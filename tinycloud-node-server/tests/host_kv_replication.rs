use anyhow::{Context, Result};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
    routing::any,
    Router,
};
use futures::io::AsyncWriteExt as _;
use rocket::figment::{providers::Serialized, Figment};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::Path as StdPath;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use time::OffsetDateTime;
use tinycloud::{
    config::{Config, StaticPeerConfig},
    storage::file_system::{FileSystemConfig, TempFileSystemStage},
};
use tinycloud_auth::{
    authorization::TinyCloudInvocation,
    ipld_core::cid::Cid,
    resolver::DID_METHODS,
    resource::SpaceId,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload as UcanPayload,
    },
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::{
    hash::hash,
    hlc::{now_ms, HlcStamp},
    host_log::{
        append_host_log_entry, blake3_bytes, HostSigner, KvReceiptPayload, HOST_LOG_KIND_RECEIPT,
    },
    keys::StaticSecret,
    sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement},
    storage::{ImmutableStaging, ImmutableWriteStore, StorageConfig},
};

fn reserve_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn did_and_vm(key: &JWK) -> (String, String) {
    let did = DID_METHODS.generate(key, "key").unwrap().to_string();
    let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
    (did, vm)
}

fn sign_delegation(
    issuer: &JWK,
    audience: &str,
    grants: &[(&str, &str)],
    parents: &[Cid],
) -> Result<(String, Cid)> {
    sign_delegation_for(issuer, audience, grants, parents, 3600)
}

fn sign_delegation_for(
    issuer: &JWK,
    audience: &str,
    grants: &[(&str, &str)],
    parents: &[Cid],
    ttl_secs: i64,
) -> Result<(String, Cid)> {
    let mut caps = Capabilities::<Value>::new();
    for (resource, ability) in grants {
        caps.with_action(
            resource.parse().unwrap(),
            ability.parse().unwrap(),
            [BTreeMap::new()],
        );
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (_, vm) = did_and_vm(issuer);
    let token = UcanPayload::<Value> {
        issuer: vm.parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now - 15) as f64)?),
        expiration: NumericDate::try_from_seconds((now + ttl_secs) as f64)?,
        nonce: Some(format!("del-{}", rand::random::<u64>())),
        facts: None,
        proof: parents.to_vec(),
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, issuer)?
    .encode()?;
    let cid = hash(token.as_bytes()).to_cid(0x55);
    Ok((token, cid))
}

fn sign_invocation(
    issuer: &JWK,
    audience: &str,
    grants: &[(&str, &str)],
    parents: &[Cid],
) -> Result<String> {
    let mut caps = Capabilities::<Value>::new();
    for (resource, ability) in grants {
        caps.with_action(
            resource.parse().unwrap(),
            ability.parse().unwrap(),
            [BTreeMap::new()],
        );
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (_, vm) = did_and_vm(issuer);
    let token = UcanPayload::<Value> {
        issuer: vm.parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now - 15) as f64)?),
        expiration: NumericDate::try_from_seconds((now + 120) as f64)?,
        nonce: Some(format!("inv-{}", rand::random::<u64>())),
        facts: None,
        proof: parents.to_vec(),
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, issuer)?
    .encode()?;
    let _ = TinyCloudInvocation::decode(&token)?;
    Ok(token)
}

fn sign_revocation(issuer: &JWK, audience: &str, cid: &Cid) -> Result<String> {
    let mut caps = Capabilities::<Value>::new();
    caps.with_action(
        format!("urn:cid:{cid}").parse().unwrap(),
        "tinycloud.delegation/revoke".parse().unwrap(),
        [BTreeMap::new()],
    );
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (_, vm) = did_and_vm(issuer);
    let token = UcanPayload::<Value> {
        issuer: vm.parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now - 15) as f64)?),
        expiration: NumericDate::try_from_seconds((now + 3600) as f64)?,
        nonce: Some(format!("rev-{}", rand::random::<u64>())),
        facts: None,
        proof: vec![],
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, issuer)?
    .encode()?;
    Ok(token)
}

#[derive(Clone)]
struct ProxyState {
    target_base: String,
    partitioned: Arc<AtomicBool>,
    client: reqwest::Client,
}

async fn spawn_proxy(
    target_port: u16,
    partitioned: Arc<AtomicBool>,
) -> Result<(u16, tokio::task::JoinHandle<()>)> {
    let port = reserve_port();
    let state = ProxyState {
        target_base: format!("http://127.0.0.1:{target_port}"),
        partitioned,
        client: reqwest::Client::new(),
    };
    async fn forward(
        State(state): State<ProxyState>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        if state.partitioned.load(Ordering::Relaxed) {
            return (StatusCode::SERVICE_UNAVAILABLE, "partitioned").into_response();
        }
        let path_q = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or(uri.path());
        let url = format!("{}{}", state.target_base, path_q);
        let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap();
        let mut req = state.client.request(req_method, &url).body(body.to_vec());
        for (name, value) in &headers {
            if name.as_str().eq_ignore_ascii_case("host")
                || name.as_str().eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            if let Ok(v) = value.to_str() {
                req = req.header(name.as_str(), v);
            }
        }
        match req.send().await {
            Ok(resp) => {
                let status =
                    StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                let mut out_headers = HeaderMap::new();
                for (name, value) in resp.headers() {
                    if let (Ok(hn), Ok(hv)) = (
                        axum::http::HeaderName::from_bytes(name.as_str().as_bytes()),
                        axum::http::HeaderValue::from_bytes(value.as_bytes()),
                    ) {
                        out_headers.insert(hn, hv);
                    }
                }
                let bytes = resp.bytes().await.unwrap_or_default();
                (status, out_headers, bytes).into_response()
            }
            Err(_) => (StatusCode::BAD_GATEWAY, "proxy error").into_response(),
        }
    }

    let app = Router::new().fallback(any(forward)).with_state(state);
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((port, handle))
}

struct RunningNode {
    base_url: String,
    db_url: String,
    dir: TempDir,
    node_did: String,
    shutdown: rocket::Shutdown,
    server: tokio::task::JoinHandle<()>,
}

async fn start_real_node(
    secret_bytes: [u8; 32],
    port: u16,
    peers: Vec<StaticPeerConfig>,
) -> Result<RunningNode> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("node.sqlite");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let mut config = Config::default();
    config.storage.datadir = dir.path().into();
    config.storage.database = Some(db_url.clone());
    config.keys = serde_json::from_value(json!({
        "type": "static",
        "secret": base64::encode_config(secret_bytes, base64::URL_SAFE_NO_PAD),
    }))?;
    config.replication.enabled = true;
    config.replication.poll_interval_ms = 120;
    config.replication.peers = peers;

    let node_did = StaticSecret::new(secret_bytes.to_vec()).unwrap().node_did();

    let figment = Figment::from(rocket::Config {
        address: "127.0.0.1".parse()?,
        port,
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::default()
    })
    .merge(Serialized::defaults(&config));

    let rocket = tinycloud::app_with_control(&figment, &config, None).await?;
    let ignited = rocket.ignite().await?;
    let shutdown = ignited.shutdown();
    let server = tokio::spawn(async move {
        let _ = ignited.launch().await;
    });

    let client = reqwest::Client::new();
    let base_url = format!("http://127.0.0.1:{port}");
    for _ in 0..50 {
        if let Ok(resp) = client.get(format!("{base_url}/healthz")).send().await {
            if resp.status().is_success() {
                return Ok(RunningNode {
                    base_url,
                    db_url,
                    dir,
                    node_did,
                    shutdown,
                    server,
                });
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("node at {base_url} did not become healthy in time")
}

async fn kv_sync_node(
    client: &reqwest::Client,
    node: &RunningNode,
    signer: &JWK,
    space: &SpaceId,
    prefix: &str,
    proof: &[Cid],
    cursor: Option<&str>,
) -> Result<Value> {
    let sync_res = space
        .clone()
        .to_resource("kv".parse()?, Some(prefix.parse()?), None, None)
        .to_string();
    let inv = sign_invocation(
        signer,
        &node.node_did,
        &[(&sync_res, "tinycloud.kv/sync")],
        proof,
    )?;
    let mut req = client
        .post(format!("{}/invoke", node.base_url))
        .header("Authorization", inv);
    if let Some(c) = cursor {
        req = req.header("x-tinycloud-cursor", c);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    anyhow::ensure!(status.is_success(), "kv/sync failed ({status}): {text}");
    Ok(serde_json::from_str(&text)?)
}

async fn kv_get_node(
    client: &reqwest::Client,
    node: &RunningNode,
    signer: &JWK,
    space: &SpaceId,
    key: &str,
    proof: &[Cid],
) -> Result<(reqwest::StatusCode, String)> {
    let res = space
        .clone()
        .to_resource("kv".parse()?, Some(key.parse()?), None, None)
        .to_string();
    let inv = sign_invocation(signer, &node.node_did, &[(&res, "tinycloud.kv/get")], proof)?;
    let resp = client
        .post(format!("{}/invoke", node.base_url))
        .header("Authorization", inv)
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    Ok((status, body))
}

async fn kv_put_node(
    client: &reqwest::Client,
    node: &RunningNode,
    signer: &JWK,
    space: &SpaceId,
    key: &str,
    value: &str,
    proof: &[Cid],
) -> Result<()> {
    let res = space
        .clone()
        .to_resource("kv".parse()?, Some(key.parse()?), None, None)
        .to_string();
    let inv = sign_invocation(signer, &node.node_did, &[(&res, "tinycloud.kv/put")], proof)?;
    let resp = client
        .post(format!("{}/invoke", node.base_url))
        .header("Authorization", inv)
        .body(value.as_bytes().to_vec())
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    anyhow::ensure!(status.is_success(), "kv/put failed ({status}): {body}");
    Ok(())
}

async fn kv_del_node(
    client: &reqwest::Client,
    node: &RunningNode,
    signer: &JWK,
    space: &SpaceId,
    key: &str,
    proof: &[Cid],
) -> Result<()> {
    let res = space
        .clone()
        .to_resource("kv".parse()?, Some(key.parse()?), None, None)
        .to_string();
    let inv = sign_invocation(signer, &node.node_did, &[(&res, "tinycloud.kv/del")], proof)?;
    let resp = client
        .post(format!("{}/invoke", node.base_url))
        .header("Authorization", inv)
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    anyhow::ensure!(status.is_success(), "kv/del failed ({status}): {body}");
    Ok(())
}

async fn count_kv_writes(db_url: &str, space: &SpaceId, key: &str) -> Result<i64> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT COUNT(*) AS cnt FROM kv_write WHERE space = ? AND key = ?",
            [space.to_string().into(), key.to_string().into()],
        ))
        .await?
        .context("count query failed")?;
    Ok(row.try_get("", "cnt")?)
}

async fn read_peer_cursor(db_url: &str, space: &SpaceId, peer_did: &str) -> Result<Option<i64>> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT last_host_seq FROM peer_cursor WHERE space = ? AND peer_did = ?",
            [space.to_string().into(), peer_did.to_string().into()],
        ))
        .await?;
    row.map(|r| r.try_get::<i64>("", "last_host_seq"))
        .transpose()
        .map_err(Into::into)
}

async fn count_delegations(db_url: &str, cid: &Cid) -> Result<i64> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let id: Vec<u8> = tinycloud_core::hash::Hash::from(*cid).into();
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT COUNT(*) AS cnt FROM delegation WHERE id = ?",
            [id.into()],
        ))
        .await?
        .context("count query failed")?;
    Ok(row.try_get("", "cnt")?)
}

async fn read_peer_anchor(
    db_url: &str,
    space: &SpaceId,
    peer_did: &str,
) -> Result<Option<Vec<u8>>> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT last_entry_hash FROM peer_cursor WHERE space = ? AND peer_did = ?",
            [space.to_string().into(), peer_did.to_string().into()],
        ))
        .await?;
    Ok(row
        .map(|r| r.try_get::<Option<Vec<u8>>>("", "last_entry_hash"))
        .transpose()?
        .flatten())
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await? {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("condition did not become true within {timeout:?}");
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
}

#[tokio::test]
async fn host_kv_replication_end_to_end() -> Result<()> {
    let secret_a = [0xA1u8; 32];
    let secret_b = [0xB2u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let node_did_b = StaticSecret::new(secret_b.to_vec()).unwrap().node_did();

    let port_a = reserve_port();
    let port_b = reserve_port();
    let partitioned = Arc::new(AtomicBool::new(false));
    let (proxy_a_port, proxy_a_handle) = spawn_proxy(port_a, partitioned.clone()).await?;
    let (proxy_b_port, proxy_b_handle) = spawn_proxy(port_b, partitioned.clone()).await?;

    let node_a = start_real_node(
        secret_a,
        port_a,
        vec![StaticPeerConfig {
            did: node_did_b.clone(),
            url: format!("http://127.0.0.1:{proxy_b_port}"),
            spaces: vec!["*".to_string()],
        }],
    )
    .await?;
    let node_b = start_real_node(
        secret_b,
        port_b,
        vec![StaticPeerConfig {
            did: node_did_a.clone(),
            url: format!("http://127.0.0.1:{proxy_a_port}"),
            spaces: vec!["*".to_string()],
        }],
    )
    .await?;

    let client = reqwest::Client::new();
    let admin_secret = "t4b-admin-test-secret";
    let prev_admin = std::env::var("TINYCLOUD_ADMIN_SECRET").ok();
    std::env::set_var("TINYCLOUD_ADMIN_SECRET", admin_secret);

    // Check /info advertises kv-host-replication-v1 on both nodes.
    for url in [&node_a.base_url, &node_b.base_url] {
        let info: Value = client
            .get(format!("{url}/info"))
            .send()
            .await?
            .json()
            .await?;
        let features = info["features"].as_array().context("features array")?;
        assert!(
            features.iter().any(|f| f == "kv-host-replication-v1"),
            "missing kv-host-replication-v1 in {features:?}"
        );
    }

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let delegate = JWK::generate_ed25519()?;
    let (delegate_did, _) = did_and_vm(&delegate);

    let space: SpaceId =
        format!("tinycloud:{}:t4b", owner_did.strip_prefix("did:").unwrap()).parse()?;
    let space_res = format!("{space}/space");
    let kv_a = format!("{space}/kv/items/a");
    let kv_k = format!("{space}/kv/items/k");
    let kv_sync_res = format!("{space}/kv/items");

    // Host space on A and B, and register delegate's KV capability ONLY on Node A initially.
    let (host_a_tok, _) = sign_delegation(
        &owner,
        &node_did_a,
        &[(&space_res, "tinycloud.space/host")],
        &[],
    )?;
    let resp = client
        .post(format!("{}/delegate", node_a.base_url))
        .header("Authorization", host_a_tok)
        .send()
        .await?;
    assert!(
        resp.status().is_success(),
        "host_a delegate failed: {}",
        resp.status()
    );

    let (host_b_tok, _) = sign_delegation(
        &owner,
        &node_did_b,
        &[(&space_res, "tinycloud.space/host")],
        &[],
    )?;
    let resp = client
        .post(format!("{}/delegate", node_b.base_url))
        .header("Authorization", host_b_tok)
        .send()
        .await?;
    assert!(
        resp.status().is_success(),
        "host_b delegate failed: {}",
        resp.status()
    );

    let (user_tok, user_cid) = sign_delegation(
        &owner,
        &delegate_did,
        &[
            (&kv_a, "tinycloud.kv/put"),
            (&kv_a, "tinycloud.kv/get"),
            (&kv_a, "tinycloud.kv/del"),
            (&kv_k, "tinycloud.kv/put"),
            (&kv_k, "tinycloud.kv/get"),
            (&kv_sync_res, "tinycloud.kv/sync"),
        ],
        &[],
    )?;
    let resp = client
        .post(format!("{}/delegate", node_a.base_url))
        .header("Authorization", &user_tok)
        .send()
        .await?;
    assert!(resp.status().is_success(), "user delegate on A failed");

    // Root owner session delegation (also on Node A + Node B) for Scenarios 3-4 after user revocation.
    let owner_session = JWK::generate_ed25519()?;
    let (owner_sess_did, _) = did_and_vm(&owner_session);
    let (owner_sess_tok, owner_sess_cid) = sign_delegation(
        &owner,
        &owner_sess_did,
        &[
            (&kv_a, "tinycloud.kv/put"),
            (&kv_a, "tinycloud.kv/get"),
            (&kv_a, "tinycloud.kv/del"),
            (&kv_sync_res, "tinycloud.kv/sync"),
        ],
        &[],
    )?;
    for base in [&node_a.base_url, &node_b.base_url] {
        let r = client
            .post(format!("{base}/delegate"))
            .header("Authorization", &owner_sess_tok)
            .send()
            .await?;
        assert!(r.status().is_success(), "owner_sess delegate failed");
    }

    // -------------------------------------------------------------------------
    // Scenario 1: Write items/a on Node A -> Node B pulls auth + blob -> get & sync
    // -------------------------------------------------------------------------
    kv_put_node(
        &client,
        &node_a,
        &delegate,
        &space,
        "items/a",
        "hello-node-a",
        &[user_cid],
    )
    .await?;

    wait_until(Duration::from_secs(6), || async {
        let (st, body) =
            kv_get_node(&client, &node_b, &delegate, &space, "items/a", &[user_cid]).await?;
        Ok(st == reqwest::StatusCode::OK && body == "hello-node-a")
    })
    .await?;

    let sync_b = kv_sync_node(
        &client,
        &node_b,
        &delegate,
        &space,
        "items",
        &[user_cid],
        None,
    )
    .await?;
    let changes_b = sync_b["changes"].as_array().context("changes array")?;
    let change_a = changes_b
        .iter()
        .find(|c| c["key"] == "items/a")
        .context("items/a in kv/sync on B")?;
    assert_eq!(change_a["deleted"], false);
    assert_eq!(change_a["originHost"], node_did_a);
    assert!(change_a["stamp"]["l"].as_i64().is_some());
    assert!(change_a["stamp"]["h"]
        .as_str()
        .is_some_and(|h| h.len() == 64));

    // Verify admin replication status works too.
    let status_resp: Value = client
        .get(format!(
            "{}/admin/replication/status?space={space}",
            node_b.base_url
        ))
        .bearer_auth(admin_secret)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(status_resp["nodeDid"], node_did_b);
    assert!(!status_resp["localHeads"].as_array().unwrap().is_empty());
    assert!(!status_resp["peerCursors"].as_array().unwrap().is_empty());

    // -------------------------------------------------------------------------
    // Scenario 2: Partition -> Conflicting writes to items/k -> Heal -> Converge + history
    // -------------------------------------------------------------------------
    partitioned.store(true, Ordering::Relaxed);

    kv_put_node(
        &client,
        &node_a,
        &delegate,
        &space,
        "items/k",
        "partition-write-a",
        &[user_cid],
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(15)).await;
    kv_put_node(
        &client,
        &node_b,
        &delegate,
        &space,
        "items/k",
        "partition-write-b",
        &[user_cid],
    )
    .await?;

    let (_, val_a) =
        kv_get_node(&client, &node_a, &delegate, &space, "items/k", &[user_cid]).await?;
    let (_, val_b) =
        kv_get_node(&client, &node_b, &delegate, &space, "items/k", &[user_cid]).await?;
    assert_eq!(val_a, "partition-write-a");
    assert_eq!(val_b, "partition-write-b");

    partitioned.store(false, Ordering::Relaxed);

    // Wait until Node A converges to the winning write ("partition-write-b") and Node B has both writes in kv_write.
    wait_until(Duration::from_secs(6), || async {
        let (st, body) =
            kv_get_node(&client, &node_a, &delegate, &space, "items/k", &[user_cid]).await?;
        let b_writes = count_kv_writes(&node_b.db_url, &space, "items/k").await?;
        let a_writes = count_kv_writes(&node_a.db_url, &space, "items/k").await?;
        Ok(st == reqwest::StatusCode::OK
            && body == "partition-write-b"
            && a_writes >= 2
            && b_writes >= 2)
    })
    .await?;

    let sync_a_after = kv_sync_node(
        &client,
        &node_a,
        &delegate,
        &space,
        "items",
        &[user_cid],
        None,
    )
    .await?;
    let sync_b_after = kv_sync_node(
        &client,
        &node_b,
        &delegate,
        &space,
        "items",
        &[user_cid],
        None,
    )
    .await?;
    let stamp_k_a = sync_a_after["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["key"] == "items/k")
        .unwrap()["stamp"]
        .clone();
    let stamp_k_b = sync_b_after["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["key"] == "items/k")
        .unwrap()["stamp"]
        .clone();
    assert_eq!(
        stamp_k_a, stamp_k_b,
        "converged stamp must match identically"
    );

    // -------------------------------------------------------------------------
    // Scenario 3: Revoke delegate on Node A -> Node B pulls auth revocation & rejects invoke
    // -------------------------------------------------------------------------
    let rev_token = sign_revocation(&owner, &node_did_a, &user_cid)?;
    let rev_resp = client
        .post(format!("{}/revoke", node_a.base_url))
        .header("Authorization", rev_token)
        .send()
        .await?;
    assert!(
        rev_resp.status().is_success(),
        "revoke failed: {}",
        rev_resp.status()
    );

    wait_until(Duration::from_secs(6), || async {
        let (st, _) =
            kv_get_node(&client, &node_b, &delegate, &space, "items/a", &[user_cid]).await?;
        Ok(st == reqwest::StatusCode::UNAUTHORIZED || st == reqwest::StatusCode::FORBIDDEN)
    })
    .await?;

    // Owner session still reads cleanly on Node B.
    let (owner_st, owner_val) = kv_get_node(
        &client,
        &node_b,
        &owner_session,
        &space,
        "items/a",
        &[owner_sess_cid],
    )
    .await?;
    assert_eq!(owner_st, reqwest::StatusCode::OK);
    assert_eq!(owner_val, "hello-node-a");

    // -------------------------------------------------------------------------
    // Scenario 4: Delete items/a on Node B -> Tombstone propagates to Node A + kv/sync deleted:true
    // -------------------------------------------------------------------------
    let cursor_before = kv_sync_node(
        &client,
        &node_a,
        &owner_session,
        &space,
        "items",
        &[owner_sess_cid],
        None,
    )
    .await?["cursor"]
        .as_str()
        .unwrap()
        .to_string();

    kv_del_node(
        &client,
        &node_b,
        &owner_session,
        &space,
        "items/a",
        &[owner_sess_cid],
    )
    .await?;

    wait_until(Duration::from_secs(6), || async {
        let (st, _) = kv_get_node(
            &client,
            &node_a,
            &owner_session,
            &space,
            "items/a",
            &[owner_sess_cid],
        )
        .await?;
        Ok(st == reqwest::StatusCode::NOT_FOUND)
    })
    .await?;

    let delta_a = kv_sync_node(
        &client,
        &node_a,
        &owner_session,
        &space,
        "items",
        &[owner_sess_cid],
        Some(&cursor_before),
    )
    .await?;
    let deleted_entry = delta_a["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["key"] == "items/a")
        .context("items/a delete in kv/sync")?;
    assert_eq!(deleted_entry["deleted"], true);
    assert_eq!(deleted_entry["originHost"], node_did_b);
    assert!(deleted_entry["stamp"]["l"].as_i64().is_some());

    // -------------------------------------------------------------------------
    // Scenario 4b: A delegation that expires before the peer pulls it is still
    // stored, and the entries after it keep replicating.
    // -------------------------------------------------------------------------
    partitioned.store(true, Ordering::Relaxed);
    let short_lived = JWK::generate_ed25519()?;
    let (short_did, _) = did_and_vm(&short_lived);
    let kv_e = format!("{space}/kv/items/e");
    let (short_tok, short_cid) =
        sign_delegation_for(&owner, &short_did, &[(&kv_e, "tinycloud.kv/put")], &[], 3)?;
    let resp = client
        .post(format!("{}/delegate", node_a.base_url))
        .header("Authorization", &short_tok)
        .send()
        .await?;
    assert!(resp.status().is_success(), "short-lived delegate failed");
    kv_put_node(
        &client,
        &node_a,
        &short_lived,
        &space,
        "items/e",
        "before-expiry",
        &[short_cid],
    )
    .await?;
    tokio::time::sleep(Duration::from_secs(4)).await;
    kv_put_node(
        &client,
        &node_a,
        &owner_session,
        &space,
        "items/a",
        "after-expiry",
        &[owner_sess_cid],
    )
    .await?;
    partitioned.store(false, Ordering::Relaxed);

    wait_until(Duration::from_secs(8), || async {
        let (st, body) = kv_get_node(
            &client,
            &node_b,
            &owner_session,
            &space,
            "items/a",
            &[owner_sess_cid],
        )
        .await?;
        Ok(st == reqwest::StatusCode::OK && body == "after-expiry")
    })
    .await?;
    assert_eq!(
        count_delegations(&node_b.db_url, &short_cid).await?,
        1,
        "expired delegation must be stored on the replica"
    );
    assert!(count_kv_writes(&node_b.db_url, &space, "items/e").await? >= 1);
    let anchor = read_peer_anchor(&node_b.db_url, &space, &node_did_a).await?;
    assert_eq!(
        anchor.map(|h| h.len()),
        Some(32),
        "peer cursor must keep the last verified entry hash"
    );

    // -------------------------------------------------------------------------
    // Scenario 5: Skewed entry (l > now + 10_000ms) is deferred without corrupting HLC or skipping
    // -------------------------------------------------------------------------
    let skew_space: SpaceId =
        format!("tinycloud:{}:skew", owner_did.strip_prefix("did:").unwrap()).parse()?;
    let skew_space_res = format!("{skew_space}/space");
    let skew_kv_future = format!("{skew_space}/kv/items/future");
    let skew_kv_honest = format!("{skew_space}/kv/items/honest");
    let skew_sync_res = format!("{skew_space}/kv/items");

    let (sh_a, _) = sign_delegation(
        &owner,
        &node_did_a,
        &[(&skew_space_res, "tinycloud.space/host")],
        &[],
    )?;
    assert!(client
        .post(format!("{}/delegate", node_a.base_url))
        .header("Authorization", sh_a)
        .send()
        .await?
        .status()
        .is_success());
    let (sh_b, _) = sign_delegation(
        &owner,
        &node_did_b,
        &[(&skew_space_res, "tinycloud.space/host")],
        &[],
    )?;
    assert!(client
        .post(format!("{}/delegate", node_b.base_url))
        .header("Authorization", sh_b)
        .send()
        .await?
        .status()
        .is_success());

    let (su_tok, su_cid) = sign_delegation(
        &owner,
        &owner_sess_did,
        &[
            (&skew_kv_future, "tinycloud.kv/get"),
            (&skew_kv_honest, "tinycloud.kv/put"),
            (&skew_kv_honest, "tinycloud.kv/get"),
            (&skew_sync_res, "tinycloud.kv/sync"),
        ],
        &[],
    )?;
    assert!(client
        .post(format!("{}/delegate", node_b.base_url))
        .header("Authorization", su_tok)
        .send()
        .await?
        .status()
        .is_success());

    // Persist a valid blob on Node A's FS store and append a genuinely signed future-skewed entry directly in Node A's host_log.
    let future_bytes = b"from-far-future";
    let fs_a = FileSystemConfig::new(node_a.dir.path().join("blocks"));
    let blocks_a = fs_a.open().await?;
    let mut stage = TempFileSystemStage.stage(&skew_space).await?;
    stage.write_all(future_bytes).await?;
    stage.close().await?;
    ImmutableWriteStore::<TempFileSystemStage>::persist(&blocks_a, &skew_space, stage, 0).await?;

    let signer_a = HostSigner::from_seed(
        StaticSecret::new(secret_a.to_vec())
            .unwrap()
            .derive_key(b"tinycloud/node/identity"),
    );
    let future_l = now_ms() + 30_000;
    let future_stamp = HlcStamp {
        l: future_l,
        c: 0,
        h: blake3_bytes(b"skew-future-op"),
    };
    let future_payload = serde_json::to_string(&KvReceiptPayload {
        op: "put".to_string(),
        key: "items/future".to_string(),
        invocation_hash_hex: hex::encode(Vec::<u8>::from(hash(b"skew-future-inv"))),
        invoker: owner_did.clone(),
        issued_at_unix: future_l / 1000,
        value_hash_hex: Some(hex::encode(blake3_bytes(future_bytes))),
        size: Some(future_bytes.len() as i64),
        generation: Some(0),
        metadata: Some(BTreeMap::new()),
        origin_host: node_did_a.clone(),
    })?;
    let conn_a = Database::connect(ConnectOptions::new(node_a.db_url.clone())).await?;
    append_host_log_entry(
        &conn_a,
        &signer_a,
        &skew_space.to_string(),
        HOST_LOG_KIND_RECEIPT,
        future_stamp,
        future_payload,
    )
    .await?;

    // Trigger immediate sync on Node B for skew_space.
    let sync_report: Value = client
        .post(format!(
            "{}/admin/replication/sync/{skew_space}",
            node_b.base_url
        ))
        .bearer_auth(admin_secret)
        .send()
        .await?
        .json()
        .await?;
    let peer_report = &sync_report["peers"][0];
    assert_eq!(
        peer_report["deferred"], 1,
        "skewed entry must be deferred: {sync_report}"
    );

    // Cursor must remain at host_seq 1 (only the local host_a auth delegation entry if seq 1, or <=1, NEVER advancing past the skewed entry's seq!).
    let cur_after_skew = read_peer_cursor(&node_b.db_url, &skew_space, &node_did_a).await?;
    assert!(
        cur_after_skew.unwrap_or(0) < 2,
        "peer_cursor must stop before skewed entry seq=2, got {cur_after_skew:?}"
    );

    // Future key must NOT be visible on Node B.
    let (fut_st, _) = kv_get_node(
        &client,
        &node_b,
        &owner_session,
        &skew_space,
        "items/future",
        &[su_cid],
    )
    .await?;
    assert_eq!(fut_st, reqwest::StatusCode::NOT_FOUND);

    // Node B's honest HLC must NOT have jumped to +30_000ms.
    let before_honest = now_ms();
    kv_put_node(
        &client,
        &node_b,
        &owner_session,
        &skew_space,
        "items/honest",
        "honest-val",
        &[su_cid],
    )
    .await?;
    let honest_sync = kv_sync_node(
        &client,
        &node_b,
        &owner_session,
        &skew_space,
        "items",
        &[su_cid],
        None,
    )
    .await?;
    let honest_l = honest_sync["changes"][0]["stamp"]["l"].as_i64().unwrap();
    assert!(
        honest_l <= before_honest + 5_000,
        "honest HLC must remain uncorrupted (honest_l={honest_l}, now={before_honest}, future_l={future_l})"
    );

    // Clean shutdown and restore env.
    if let Some(prev) = prev_admin {
        std::env::set_var("TINYCLOUD_ADMIN_SECRET", prev);
    } else {
        std::env::remove_var("TINYCLOUD_ADMIN_SECRET");
    }
    node_a.shutdown.notify();
    node_b.shutdown.notify();
    proxy_a_handle.abort();
    proxy_b_handle.abort();
    let _ = node_a.server.await;
    let _ = node_b.server.await;
    let _ = StdPath::new(node_a.dir.path());
    Ok(())
}
