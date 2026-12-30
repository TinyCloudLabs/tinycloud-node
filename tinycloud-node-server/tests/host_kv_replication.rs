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
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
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
        append_host_log_entry, blake3_bytes, compute_auth_op_hash, compute_compute_binding_op_hash,
        sign_peer_pull_ucan, AuthLogPayload, ComputeBindingLogPayload, HostSigner,
        KvReceiptPayload, HOST_LOG_KIND_AUTH, HOST_LOG_KIND_COMPUTE, HOST_LOG_KIND_RECEIPT,
    },
    keys::StaticSecret,
    sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectOptions, ConnectionTrait, Database,
        DbBackend, EntityTrait, PaginatorTrait, QueryFilter, Statement,
    },
    storage::{ImmutableStaging, ImmutableWriteStore, StorageConfig},
};
use tokio::sync::Semaphore;

mod common;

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
    blobs: BlobMode,
    client: reqwest::Client,
}

/// How a proxy answers blob downloads: [`BLOBS_FORWARD`], [`BLOBS_REFUSE`]
/// (a bare HTTP 413), or [`BLOBS_OVERSIZED`] (a body one byte over the
/// replication cap for the blob named by `oversized_digest`).
#[derive(Clone)]
struct BlobMode {
    mode: Arc<AtomicU8>,
    oversized_digest: Option<String>,
    artifacts: Option<Arc<ArtifactGate>>,
}

/// Holds compute artifact downloads back until the test lets them through.
struct ArtifactGate {
    /// Gains a permit when a download is asked for.
    asked: Semaphore,
    /// Downloads pass once this has a permit.
    open: Semaphore,
}

const BLOBS_FORWARD: u8 = 0;
const BLOBS_REFUSE: u8 = 1;
const BLOBS_OVERSIZED: u8 = 2;

async fn spawn_proxy(
    target_port: u16,
    partitioned: Arc<AtomicBool>,
) -> Result<(u16, tokio::task::JoinHandle<()>)> {
    spawn_proxy_with(
        target_port,
        partitioned,
        BlobMode {
            mode: Arc::new(AtomicU8::new(BLOBS_FORWARD)),
            oversized_digest: None,
            artifacts: None,
        },
    )
    .await
}

async fn spawn_proxy_with(
    target_port: u16,
    partitioned: Arc<AtomicBool>,
    blobs: BlobMode,
) -> Result<(u16, tokio::task::JoinHandle<()>)> {
    let port = reserve_port();
    let state = ProxyState {
        target_base: format!("http://127.0.0.1:{target_port}"),
        partitioned,
        blobs,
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
        if let Some(gate) = &state.blobs.artifacts {
            if uri.path().contains("/compute/artifacts/") {
                gate.asked.add_permits(1);
                let _open = gate.open.acquire().await;
            }
        }
        if uri.path().contains("/blob/") {
            match state.blobs.mode.load(Ordering::Relaxed) {
                BLOBS_REFUSE => {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "refused").into_response();
                }
                BLOBS_OVERSIZED
                    if state
                        .blobs
                        .oversized_digest
                        .as_deref()
                        .is_some_and(|digest| uri.path().ends_with(digest)) =>
                {
                    let body = vec![7u8; tinycloud::replicator::MAX_REPLICATED_BLOB_BYTES + 1];
                    return (StatusCode::OK, body).into_response();
                }
                _ => {}
            }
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
                // A response still arriving when the partition starts is lost too.
                if state.partitioned.load(Ordering::Relaxed) {
                    return (StatusCode::SERVICE_UNAVAILABLE, "partitioned").into_response();
                }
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
    start_real_node_with(secret_bytes, port, peers, |_| {}).await
}

async fn start_real_node_with(
    secret_bytes: [u8; 32],
    port: u16,
    peers: Vec<StaticPeerConfig>,
    configure: impl FnOnce(&mut Config),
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
    configure(&mut config);
    let db_url = config
        .storage
        .database
        .clone()
        .context("test database URL")?;
    if config.compute.enabled && config.compute.signing_deletion_ledger_path.is_none() {
        config.compute.signing_deletion_ledger_path =
            Some(dir.path().join("signing-deletions.jsonl"));
    }

    let node_did = StaticSecret::new(secret_bytes.to_vec()).unwrap().node_did();

    let figment = Figment::from(rocket::Config {
        address: "127.0.0.1".parse()?,
        port,
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::default()
    })
    .merge(Serialized::defaults(&config));

    let rocket = if config.compute.enabled {
        let worker = std::path::PathBuf::from(env!("CARGO_BIN_EXE_tinycloud-node"));
        tinycloud::app_with_compute_worker(&figment, &config, worker).await?
    } else {
        tinycloud::app_with_control(&figment, &config, None).await?
    };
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

async fn post_delegation(client: &reqwest::Client, node: &RunningNode, token: &str) -> Result<()> {
    let resp = client
        .post(format!("{}/delegate", node.base_url))
        .header("Authorization", token)
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    anyhow::ensure!(status.is_success(), "delegate failed ({status}): {body}");
    Ok(())
}

/// Host `space` on each node and post `session` a KV grant on `items` there.
async fn host_space_with_session(
    client: &reqwest::Client,
    nodes: &[&RunningNode],
    owner: &JWK,
    session_did: &str,
    space: &SpaceId,
) -> Result<Cid> {
    let space_res = format!("{space}/space");
    let items = format!("{space}/kv/items");
    for node in nodes {
        let (host_tok, _) = sign_delegation(
            owner,
            &node.node_did,
            &[(&space_res, "tinycloud.space/host")],
            &[],
        )?;
        post_delegation(client, node, &host_tok).await?;
    }
    let (session_tok, session_cid) = sign_delegation(
        owner,
        session_did,
        &[
            (&items, "tinycloud.kv/put"),
            (&items, "tinycloud.kv/get"),
            (&items, "tinycloud.kv/sync"),
        ],
        &[],
    )?;
    for node in nodes {
        post_delegation(client, node, &session_tok).await?;
    }
    Ok(session_cid)
}

async fn count_revocations_of(db_url: &str, cid: &Cid) -> Result<i64> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let id: Vec<u8> = tinycloud_core::hash::Hash::from(*cid).into();
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT COUNT(*) AS cnt FROM revocation WHERE revoked = ?",
            [id.into()],
        ))
        .await?
        .context("count query failed")?;
    Ok(row.try_get("", "cnt")?)
}

async fn count_pending_auth(db_url: &str, space: &SpaceId) -> Result<i64> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT COUNT(*) AS cnt FROM peer_pending_auth WHERE space = ?",
            [space.to_string().into()],
        ))
        .await?
        .context("count query failed")?;
    Ok(row.try_get("", "cnt")?)
}

/// Revocations this host keeps until the delegation they wait for arrives.
async fn count_pending_revocations(db_url: &str) -> Result<i64> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let row = conn
        .query_one(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT COUNT(*) AS cnt FROM pending_revocation",
        ))
        .await?
        .context("count query failed")?;
    Ok(row.try_get("", "cnt")?)
}

async fn local_head_seq(db_url: &str, space: &SpaceId, host_did: &str) -> Result<Option<i64>> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT host_seq FROM host_head WHERE space = ? AND host_did = ?",
            [space.to_string().into(), host_did.to_string().into()],
        ))
        .await?;
    row.map(|r| r.try_get::<i64>("", "host_seq"))
        .transpose()
        .map_err(Into::into)
}

fn peer(did: &str, port: u16) -> StaticPeerConfig {
    StaticPeerConfig {
        did: did.to_string(),
        url: format!("http://127.0.0.1:{port}"),
        spaces: vec!["*".to_string()],
    }
}

async fn stop_node(node: RunningNode) {
    node.shutdown.notify();
    let _ = node.server.await;
}

async fn signed_revocation_reaches_peer_after_retention(
    (source_db, peer_db): (Option<String>, Option<String>),
) -> Result<()> {
    use tinycloud_core::{db::prune_expired_delegations, hash::Hash, models};

    let (source_key, peer_key) = ([0xD1; 32], [0xD2; 32]);
    let source_did = StaticSecret::new(source_key.to_vec()).unwrap().node_did();
    let peer_did = StaticSecret::new(peer_key.to_vec()).unwrap().node_did();
    let (source_port, peer_port) = (reserve_port(), reserve_port());
    let partitioned = Arc::new(AtomicBool::new(false));
    let (proxy_port, proxy) = spawn_proxy(source_port, partitioned.clone()).await?;
    let source = start_real_node_with(
        source_key,
        source_port,
        vec![peer(&peer_did, peer_port)],
        |config| {
            if let Some(url) = source_db {
                config.storage.database = Some(url);
            }
        },
    )
    .await?;
    let replica = start_real_node_with(
        peer_key,
        peer_port,
        vec![peer(&source_did, proxy_port)],
        |config| {
            if let Some(url) = peer_db {
                config.storage.database = Some(url);
            }
        },
    )
    .await?;
    let result: Result<()> = async {
        let client = reqwest::Client::new();
        let owner = JWK::generate_ed25519()?;
        let (owner_did, _) = did_and_vm(&owner);
        let holder = JWK::generate_ed25519()?;
        let (holder_did, _) = did_and_vm(&holder);
        let space: SpaceId = format!("tinycloud:{}:retention", &owner_did[4..]).parse()?;
        let space_resource = format!("{space}/space");
        for node in [&source, &replica] {
            let (grant, _) = sign_delegation(
                &owner,
                &node.node_did,
                &[(&space_resource, "tinycloud.space/host")],
                &[],
            )?;
            post_delegation(&client, node, &grant).await?;
        }
        let resource = format!("{space}/kv/doc");
        let (grant, cid) = sign_delegation_for(
            &owner,
            &holder_did,
            &[(&resource, "tinycloud.kv/get")],
            &[],
            time::Duration::days(90).whole_seconds(),
        )?;
        let id = Hash::from(cid);
        let peer_conn = Database::connect(&replica.db_url).await?;
        post_delegation(&client, &source, &grant).await?;
        wait_until(Duration::from_secs(10), || async {
            Ok(models::delegation::Entity::find_by_id(id)
                .one(&peer_conn)
                .await?
                .is_some())
        })
        .await?;
        let (before, _) = kv_get_node(&client, &replica, &holder, &space, "doc", &[cid]).await?;
        anyhow::ensure!(
            before.is_success() || before == reqwest::StatusCode::NOT_FOUND,
            "peer did not authorize the grant: {before}"
        );

        partitioned.store(true, Ordering::Relaxed);
        let revocation = sign_revocation(&owner, &source.node_did, &cid)?;
        client
            .post(format!("{}/revoke", source.base_url))
            .header("Authorization", revocation)
            .send()
            .await?
            .error_for_status()?;
        // Advance the authorization history beyond the revocation.
        let (newer, _) =
            sign_delegation(&owner, &holder_did, &[(&resource, "tinycloud.kv/get")], &[])?;
        post_delegation(&client, &source, &newer).await?;

        let source_conn = Database::connect(&source.db_url).await?;
        let now = OffsetDateTime::now_utc() + time::Duration::days(40);
        prune_expired_delegations(
            &source_conn,
            now - time::Duration::days(30),
            now,
            time::Duration::seconds(60),
            100,
            5,
        )
        .await?;
        let revocations = || {
            models::revocation::Entity::find().filter(models::revocation::Column::Revoked.eq(id))
        };
        anyhow::ensure!(
            revocations().count(&peer_conn).await? == 0,
            "peer was not isolated"
        );
        partitioned.store(false, Ordering::Relaxed);
        wait_until(Duration::from_secs(10), || async {
            Ok(revocations().count(&peer_conn).await? == 1)
        })
        .await?;
        let (after, _) = kv_get_node(&client, &replica, &holder, &space, "doc", &[cid]).await?;
        anyhow::ensure!(
            after == reqwest::StatusCode::UNAUTHORIZED || after == reqwest::StatusCode::FORBIDDEN,
            "peer did not refuse the withdrawn grant: {after}"
        );
        Ok(())
    }
    .await;
    proxy.abort();
    stop_node(source).await;
    stop_node(replica).await;
    result
}

#[tokio::test]
async fn sqlite_signed_revocation_reaches_peer_after_retention() -> Result<()> {
    signed_revocation_reaches_peer_after_retention((None, None)).await
}

#[tokio::test]
async fn postgres_signed_revocation_reaches_peer_after_retention() -> Result<()> {
    let Some(url) =
        common::postgres_test_url("postgres_signed_revocation_reaches_peer_after_retention")
    else {
        return Ok(());
    };
    let admin = Database::connect(&url).await?;
    let schemas = [(); 2].map(|()| format!("revoke_{}", uuid::Uuid::new_v4().simple()));
    let mut scoped = Vec::new();
    for schema in &schemas {
        let mut scoped_url = reqwest::Url::parse(&url)?;
        scoped_url
            .query_pairs_mut()
            .append_pair("options", &format!("-c search_path={schema}"));
        admin
            .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
            .await?;
        scoped.push(scoped_url.to_string());
    }
    let peer = scoped.pop();
    let source = scoped.pop();
    let result = signed_revocation_reaches_peer_after_retention((source, peer)).await;
    for schema in schemas {
        admin
            .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
    }
    result
}

/// B pulls delegation D from A and revokes it. C pulls B first, while A is
/// out of reach: the revocation's target has not arrived, so C keeps the
/// revocation, and revokes D once A delivers it. The revocation is kept on
/// its own, not as a pending entry: it does not hold C's cursor, and C's
/// pending-entry retry limit (one retry here) does not apply to it.
#[tokio::test]
async fn revocation_pulled_before_its_target_applies_once_the_target_arrives() -> Result<()> {
    let secret_a = [0xC1u8; 32];
    let secret_b = [0xC2u8; 32];
    let secret_c = [0xC3u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let node_did_b = StaticSecret::new(secret_b.to_vec()).unwrap().node_did();
    let node_did_c = StaticSecret::new(secret_c.to_vec()).unwrap().node_did();
    let (port_a, port_b, port_c) = (reserve_port(), reserve_port(), reserve_port());
    let a_unreachable = Arc::new(AtomicBool::new(true));
    let (proxy_a_port, proxy_a_handle) = spawn_proxy(port_a, a_unreachable.clone()).await?;

    // Every node serves the others; C reaches A only through the proxy.
    let node_a = start_real_node(
        secret_a,
        port_a,
        vec![peer(&node_did_b, port_b), peer(&node_did_c, port_c)],
    )
    .await?;
    let node_b = start_real_node(
        secret_b,
        port_b,
        vec![peer(&node_did_a, port_a), peer(&node_did_c, port_c)],
    )
    .await?;
    let node_c = start_real_node_with(
        secret_c,
        port_c,
        vec![peer(&node_did_a, proxy_a_port), peer(&node_did_b, port_b)],
        |config| config.replication.pending_auth_max_attempts = 1,
    )
    .await?;
    let client = reqwest::Client::new();

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let space: SpaceId = format!(
        "tinycloud:{}:revoke3",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let space_res = format!("{space}/space");
    for node in [&node_a, &node_b, &node_c] {
        let (host_tok, _) = sign_delegation(
            &owner,
            &node.node_did,
            &[(&space_res, "tinycloud.space/host")],
            &[],
        )?;
        post_delegation(&client, node, &host_tok).await?;
    }

    // D is posted on A only; B pulls it.
    let delegate = JWK::generate_ed25519()?;
    let (delegate_did, _) = did_and_vm(&delegate);
    let kv_d = format!("{space}/kv/items/d");
    let (d_tok, d_cid) = sign_delegation(
        &owner,
        &delegate_did,
        &[(&kv_d, "tinycloud.kv/put"), (&kv_d, "tinycloud.kv/get")],
        &[],
    )?;
    post_delegation(&client, &node_a, &d_tok).await?;
    wait_until(Duration::from_secs(10), || async {
        Ok(count_delegations(&node_b.db_url, &d_cid).await? == 1)
    })
    .await?;

    // B revokes D; its log names the revocation but not D.
    let rev_tok = sign_revocation(&owner, &node_did_b, &d_cid)?;
    let resp = client
        .post(format!("{}/revoke", node_b.base_url))
        .header("Authorization", rev_tok)
        .send()
        .await?;
    assert!(resp.status().is_success(), "revoke on B: {}", resp.status());

    // C pulls B while A is unreachable: the revocation is kept, and C's
    // cursor on B reaches B's head without a pending entry.
    wait_until(Duration::from_secs(10), || async {
        Ok(count_pending_revocations(&node_c.db_url).await? == 1)
    })
    .await?;
    assert_eq!(count_delegations(&node_c.db_url, &d_cid).await?, 0);
    assert_eq!(count_revocations_of(&node_c.db_url, &d_cid).await?, 0);
    let b_head = local_head_seq(&node_b.db_url, &space, &node_did_b)
        .await?
        .context("B has a head")?;
    wait_until(Duration::from_secs(10), || async {
        Ok(read_peer_cursor(&node_c.db_url, &space, &node_did_b).await? == Some(b_head))
    })
    .await?;
    assert_eq!(count_pending_auth(&node_c.db_url, &space).await?, 0);

    // After the time C's one pending-entry retry takes, the revocation is
    // still kept.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(count_pending_revocations(&node_c.db_url).await?, 1);
    assert_eq!(count_delegations(&node_c.db_url, &d_cid).await?, 0);

    // A becomes reachable: C pulls D, and the kept revocation applies as D
    // is stored.
    a_unreachable.store(false, Ordering::Relaxed);
    wait_until(Duration::from_secs(15), || async {
        Ok(count_delegations(&node_c.db_url, &d_cid).await? == 1
            && count_revocations_of(&node_c.db_url, &d_cid).await? == 1
            && count_pending_revocations(&node_c.db_url).await? == 0
            && count_pending_auth(&node_c.db_url, &space).await? == 0)
    })
    .await?;

    // D no longer authorizes anything on C.
    let (status, _) = kv_get_node(&client, &node_c, &delegate, &space, "items/d", &[d_cid]).await?;
    assert!(
        status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN,
        "revoked delegation still authorizes on C: {status}"
    );

    proxy_a_handle.abort();
    stop_node(node_a).await;
    stop_node(node_b).await;
    stop_node(node_c).await;
    Ok(())
}

/// The peer has a withdrawal but not its grant, which was made while the
/// source did not replicate. A month later somebody posts the grant to the
/// peer: the default age limit still has the withdrawal, so it is refused.
async fn waiting_revocation_outlasts_a_month(peer_db: Option<String>) -> Result<()> {
    use tinycloud_core::models::pending_revocation as pending;

    let (source_key, peer_key) = ([0xD3; 32], [0xD4; 32]);
    let source_did = StaticSecret::new(source_key.to_vec()).unwrap().node_did();
    let peer_did = StaticSecret::new(peer_key.to_vec()).unwrap().node_did();
    let (source_port, peer_port) = (reserve_port(), reserve_port());
    // The databases and the values outlive a restart of their node.
    let dir = tempfile::tempdir()?;
    let peer_dir = tempfile::tempdir()?;
    let file = |name: &str| format!("sqlite://{}?mode=rwc", dir.path().join(name).display());
    let source_db = file("source.sqlite");
    let peer_db = peer_db.unwrap_or_else(|| file("peer.sqlite"));
    let start_source = async |replicates: bool| {
        let peers = vec![peer(&peer_did, peer_port)];
        start_real_node_with(source_key, source_port, peers, |config| {
            config.storage.database = Some(source_db.clone());
            config.replication.enabled = replicates;
        })
        .await
    };
    let start_peer = async || {
        let peers = vec![peer(&source_did, source_port)];
        start_real_node_with(peer_key, peer_port, peers, |config| {
            config.storage.database = Some(peer_db.clone());
            config.storage.datadir = peer_dir.path().into();
        })
        .await
    };

    let client = reqwest::Client::new();
    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let holder = JWK::generate_ed25519()?;
    let (holder_did, _) = did_and_vm(&holder);
    let space: SpaceId = format!("tinycloud:{}:waiting", &owner_did[4..]).parse()?;
    let host = async |node: &RunningNode| {
        let space = format!("{space}/space");
        let hosts = [(space.as_str(), "tinycloud.space/host")];
        let (grant, _) = sign_delegation(&owner, &node.node_did, &hosts, &[])?;
        post_delegation(&client, node, &grant).await
    };
    let doc = format!("{space}/kv/doc");
    let read = [(doc.as_str(), "tinycloud.kv/get")];
    let days = time::Duration::days(90).whole_seconds();
    let (grant, cid) = sign_delegation_for(&owner, &holder_did, &read, &[], days)?;

    let source = start_source(false).await?;
    host(&source).await?;
    post_delegation(&client, &source, &grant).await?;
    stop_node(source).await;
    let source = start_source(true).await?;
    let replica = start_peer().await?;
    host(&replica).await?;
    let revocation = sign_revocation(&owner, &source.node_did, &cid)?;
    client
        .post(format!("{}/revoke", source.base_url))
        .header("Authorization", revocation)
        .send()
        .await?
        .error_for_status()?;
    let conn = Database::connect(&peer_db).await?;
    wait_until(Duration::from_secs(10), || async {
        Ok(pending::Entity::find().count(&conn).await? == 1)
    })
    .await
    .context("the peer keeps the withdrawal")?;
    stop_node(replica).await;

    // 31 days pass. The other row is past any limit: once it is gone, the
    // clean-up at the start has run.
    let days_ago = |days| OffsetDateTime::now_utc() - time::Duration::days(days);
    pending::Entity::update_many()
        .col_expr(
            pending::Column::ReceivedAt,
            tinycloud_core::sea_orm::sea_query::Expr::value(days_ago(31)),
        )
        .exec(&conn)
        .await?;
    let old = hash(b"a withdrawal past the limit");
    pending::Entity::insert(pending::ActiveModel {
        id: Set(old),
        awaiting: Set(old),
        serialization: Set(vec![0]),
        received_at: Set(days_ago(366)),
    })
    .exec_without_returning(&conn)
    .await?;
    let replica = start_peer().await?;
    wait_until(Duration::from_secs(10), || async {
        Ok(pending::Entity::find_by_id(old).one(&conn).await?.is_none())
    })
    .await
    .context("the clean-up of the peer runs")?;

    kv_put_node(&client, &replica, &owner, &space, "doc", "value", &[]).await?;
    // Whether the peer answers the post itself with an error does not matter.
    client
        .post(format!("{}/delegate", replica.base_url))
        .header("Authorization", &grant)
        .send()
        .await?;
    let (status, body) = kv_get_node(&client, &replica, &holder, &space, "doc", &[cid]).await?;
    stop_node(source).await;
    stop_node(replica).await;
    anyhow::ensure!(
        status == reqwest::StatusCode::UNAUTHORIZED,
        "the withdrawn grant opens the peer: {status} {body}"
    );
    Ok(())
}

#[tokio::test]
async fn sqlite_waiting_revocation_outlasts_a_month() -> Result<()> {
    waiting_revocation_outlasts_a_month(None).await
}

#[tokio::test]
async fn postgres_waiting_revocation_outlasts_a_month() -> Result<()> {
    let Some(url) = common::postgres_test_url("postgres_waiting_revocation_outlasts_a_month")
    else {
        return Ok(());
    };
    let admin = Database::connect(&url).await?;
    let schema = format!("waiting_{}", uuid::Uuid::new_v4().simple());
    let mut scoped = reqwest::Url::parse(&url)?;
    scoped
        .query_pairs_mut()
        .append_pair("options", &format!("-c search_path={schema}"));
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await?;
    let result = waiting_revocation_outlasts_a_month(Some(scoped.to_string())).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    result
}

/// A value larger than a puller takes is skipped on its own: the entries
/// after it still replicate. A peer refusing a download (a bare HTTP 413) is
/// retried, not taken as "too large".
#[tokio::test]
async fn oversized_value_is_skipped_without_stalling_the_space() -> Result<()> {
    let secret_a = [0xD1u8; 32];
    let secret_b = [0xD2u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let node_did_b = StaticSecret::new(secret_b.to_vec()).unwrap().node_did();
    let (port_a, port_b) = (reserve_port(), reserve_port());
    let max = tinycloud::replicator::MAX_REPLICATED_BLOB_BYTES;
    let oversized_digest = hex::encode(blake3_bytes(&vec![7u8; max + 1]));
    let blob_mode = Arc::new(AtomicU8::new(BLOBS_REFUSE));
    // B reaches A through a proxy that answers blob downloads.
    let (proxy_a_port, proxy_a_handle) = spawn_proxy_with(
        port_a,
        Arc::new(AtomicBool::new(false)),
        BlobMode {
            mode: blob_mode.clone(),
            oversized_digest: Some(oversized_digest.clone()),
            artifacts: None,
        },
    )
    .await?;
    let node_a = start_real_node(secret_a, port_a, vec![peer(&node_did_b, port_b)]).await?;
    let node_b = start_real_node(secret_b, port_b, vec![peer(&node_did_a, proxy_a_port)]).await?;
    let client = reqwest::Client::new();

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let session = JWK::generate_ed25519()?;
    let (session_did, _) = did_and_vm(&session);
    let space: SpaceId = format!(
        "tinycloud:{}:large",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let session_cid =
        host_space_with_session(&client, &[&node_a, &node_b], &owner, &session_did, &space).await?;

    let signer_a = HostSigner::from_seed(
        StaticSecret::new(secret_a.to_vec())
            .unwrap()
            .derive_key(b"tinycloud/node/identity"),
    );
    let conn_a = Database::connect(ConnectOptions::new(node_a.db_url.clone())).await?;
    let receipt = |key: &str, value_hash: [u8; 32], size: Option<i64>| {
        serde_json::to_string(&KvReceiptPayload {
            op: "put".to_string(),
            key: key.to_string(),
            invocation_hash_hex: hex::encode(Vec::<u8>::from(hash(key.as_bytes()))),
            invoker: owner_did.clone(),
            issued_at_unix: now_ms() / 1000,
            value_hash_hex: Some(hex::encode(value_hash)),
            size,
            generation: Some(0),
            metadata: Some(BTreeMap::new()),
            origin_host: node_did_a.clone(),
        })
    };

    // A receipt that declares a size over the limit is skipped unfetched.
    append_host_log_entry(
        &conn_a,
        &signer_a,
        &space.to_string(),
        HOST_LOG_KIND_RECEIPT,
        HlcStamp {
            l: now_ms(),
            c: 0,
            h: blake3_bytes(b"declared-large"),
        },
        receipt(
            "items/declared",
            blake3_bytes(b"not stored"),
            Some(max as i64 + 1),
        )?,
    )
    .await?;
    let declared_seq = local_head_seq(&node_a.db_url, &space, &node_did_a)
        .await?
        .context("A has a head")?;

    // A receipt without a size, whose download turns out over the limit.
    let oversized_hash: [u8; 32] = hex::decode(&oversized_digest)?.try_into().unwrap();
    append_host_log_entry(
        &conn_a,
        &signer_a,
        &space.to_string(),
        HOST_LOG_KIND_RECEIPT,
        HlcStamp {
            l: now_ms(),
            c: 0,
            h: blake3_bytes(b"served-large"),
        },
        receipt("items/served", oversized_hash, None)?,
    )
    .await?;

    // A normal write after both.
    kv_put_node(
        &client,
        &node_a,
        &session,
        &space,
        "items/small",
        "small-value",
        &[session_cid],
    )
    .await?;
    let a_head = local_head_seq(&node_a.db_url, &space, &node_did_a)
        .await?
        .context("A has a head")?;

    // While downloads are refused, B skips the declared entry and waits at
    // the next one.
    wait_until(Duration::from_secs(10), || async {
        Ok(read_peer_cursor(&node_b.db_url, &space, &node_did_a).await? == Some(declared_seq))
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        read_peer_cursor(&node_b.db_url, &space, &node_did_a).await?,
        Some(declared_seq)
    );
    assert_eq!(
        count_kv_writes(&node_b.db_url, &space, "items/small").await?,
        0
    );

    // Downloads come through; the unsized value runs over the limit.
    blob_mode.store(BLOBS_OVERSIZED, Ordering::Relaxed);
    wait_until(Duration::from_secs(30), || async {
        let (status, body) = kv_get_node(
            &client,
            &node_b,
            &session,
            &space,
            "items/small",
            &[session_cid],
        )
        .await?;
        Ok(status == reqwest::StatusCode::OK
            && body == "small-value"
            && read_peer_cursor(&node_b.db_url, &space, &node_did_a).await? == Some(a_head))
    })
    .await?;
    assert_eq!(
        count_kv_writes(&node_b.db_url, &space, "items/declared").await?,
        0
    );
    assert_eq!(
        count_kv_writes(&node_b.db_url, &space, "items/served").await?,
        0
    );

    proxy_a_handle.abort();
    stop_node(node_a).await;
    stop_node(node_b).await;
    Ok(())
}

/// A pulled revocation whose target has not arrived is kept on its own, not
/// as a pending entry: it does not hold the puller's cursor, and the
/// pending-entry retry limit does not apply to it. Here C revokes P (pulled
/// from B) before it sees child Q from A, so Q is refused and A's revocation
/// of Q names a delegation C does not store; it stays kept until the age
/// limit (`pending_revocation_max_age_days`) removes it.
#[tokio::test]
async fn revocation_whose_target_does_not_arrive_is_kept_without_holding_the_cursor() -> Result<()>
{
    let secret_a = [0xF1u8; 32];
    let secret_b = [0xF2u8; 32];
    let secret_c = [0xF3u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let node_did_b = StaticSecret::new(secret_b.to_vec()).unwrap().node_did();
    let node_did_c = StaticSecret::new(secret_c.to_vec()).unwrap().node_did();
    let (port_a, port_b, port_c) = (reserve_port(), reserve_port(), reserve_port());
    let a_unreachable = Arc::new(AtomicBool::new(true));
    let (proxy_a_port, proxy_a_handle) = spawn_proxy(port_a, a_unreachable.clone()).await?;

    let node_a = start_real_node(
        secret_a,
        port_a,
        vec![peer(&node_did_b, port_b), peer(&node_did_c, port_c)],
    )
    .await?;
    let node_b = start_real_node(
        secret_b,
        port_b,
        vec![peer(&node_did_a, port_a), peer(&node_did_c, port_c)],
    )
    .await?;
    let node_c = start_real_node_with(
        secret_c,
        port_c,
        vec![peer(&node_did_a, proxy_a_port), peer(&node_did_b, port_b)],
        // Pending-entry retries span about 6 s.
        |config| config.replication.pending_auth_max_attempts = 3,
    )
    .await?;
    let client = reqwest::Client::new();

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let space: SpaceId = format!(
        "tinycloud:{}:dropped",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let space_res = format!("{space}/space");
    for node in [&node_a, &node_b, &node_c] {
        let (host_tok, _) = sign_delegation(
            &owner,
            &node.node_did,
            &[(&space_res, "tinycloud.space/host")],
            &[],
        )?;
        post_delegation(&client, node, &host_tok).await?;
    }

    // P (owner to X) is posted on B and A; Q (X to Y, under P) on A only,
    // and X revokes Q there. P goes to B first: C reaches only B, so P must
    // be in B's own log for C to get it, and a host logs only its local
    // writes. Posted to A first, B could pull P from A before the client
    // posts it to B; B then stores P without logging it, and C never sees P.
    // A may likewise pull P from B first, which is fine: A only has to hold
    // P before it takes Q.
    let x = JWK::generate_ed25519()?;
    let (x_did, _) = did_and_vm(&x);
    let y = JWK::generate_ed25519()?;
    let (y_did, _) = did_and_vm(&y);
    let kv_p = format!("{space}/kv/items/p");
    let (p_tok, p_cid) = sign_delegation(
        &owner,
        &x_did,
        &[(&kv_p, "tinycloud.kv/put"), (&kv_p, "tinycloud.kv/get")],
        &[],
    )?;
    post_delegation(&client, &node_b, &p_tok).await?;
    post_delegation(&client, &node_a, &p_tok).await?;
    // Shorter than P's lifetime so Q never outlives its parent.
    let (q_tok, q_cid) =
        sign_delegation_for(&x, &y_did, &[(&kv_p, "tinycloud.kv/get")], &[p_cid], 1800)?;
    post_delegation(&client, &node_a, &q_tok).await?;
    let revoke_q = sign_revocation(&x, &node_did_a, &q_cid)?;
    let resp = client
        .post(format!("{}/revoke", node_a.base_url))
        .header("Authorization", revoke_q)
        .send()
        .await?;
    assert!(
        resp.status().is_success(),
        "revoke Q on A: {}",
        resp.status()
    );

    // The owner revokes P on B; C pulls that while A is out of reach.
    let revoke_p = sign_revocation(&owner, &node_did_b, &p_cid)?;
    let resp = client
        .post(format!("{}/revoke", node_b.base_url))
        .header("Authorization", revoke_p)
        .send()
        .await?;
    assert!(
        resp.status().is_success(),
        "revoke P on B: {}",
        resp.status()
    );
    wait_until(Duration::from_secs(10), || async {
        Ok(count_revocations_of(&node_c.db_url, &p_cid).await? == 1)
    })
    .await
    .context("C pulls the revocation of P from B")?;

    // C pulls A: Q is refused (its parent is revoked), and the revocation
    // of Q is kept for a target C does not store. C's cursor on A reaches
    // A's head, with no pending entry left.
    a_unreachable.store(false, Ordering::Relaxed);
    let a_head = local_head_seq(&node_a.db_url, &space, &node_did_a)
        .await?
        .context("A has a head")?;
    wait_until(Duration::from_secs(20), || async {
        Ok(count_pending_revocations(&node_c.db_url).await? == 1
            && count_pending_auth(&node_c.db_url, &space).await? == 0
            && read_peer_cursor(&node_c.db_url, &space, &node_did_a).await? == Some(a_head))
    })
    .await
    .context("C keeps the revocation of Q and reaches A's head")?;
    // Past the time a pending entry would have been dropped, it is kept.
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(count_pending_revocations(&node_c.db_url).await?, 1);
    assert_eq!(count_pending_auth(&node_c.db_url, &space).await?, 0);
    assert_eq!(count_delegations(&node_c.db_url, &q_cid).await?, 0);
    assert_eq!(count_revocations_of(&node_c.db_url, &q_cid).await?, 0);

    proxy_a_handle.abort();
    stop_node(node_a).await;
    stop_node(node_b).await;
    stop_node(node_c).await;
    Ok(())
}

/// A peer that purged a space and started its log again serves a log that
/// does not extend the pulled one: the puller starts over from the new log's
/// beginning instead of failing every pass.
#[tokio::test]
async fn restarted_peer_log_is_pulled_again_from_its_start() -> Result<()> {
    let secret_a = [0xE1u8; 32];
    let secret_b = [0xE2u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let node_did_b = StaticSecret::new(secret_b.to_vec()).unwrap().node_did();
    let (port_a, port_b) = (reserve_port(), reserve_port());
    let node_a = start_real_node(secret_a, port_a, vec![peer(&node_did_b, port_b)]).await?;
    let node_b = start_real_node(secret_b, port_b, vec![peer(&node_did_a, port_a)]).await?;
    let client = reqwest::Client::new();

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let session = JWK::generate_ed25519()?;
    let (session_did, _) = did_and_vm(&session);
    let space: SpaceId = format!(
        "tinycloud:{}:restart",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let session_cid =
        host_space_with_session(&client, &[&node_a, &node_b], &owner, &session_did, &space).await?;
    for (key, value) in [("items/one", "1"), ("items/two", "2"), ("items/three", "3")] {
        kv_put_node(
            &client,
            &node_a,
            &session,
            &space,
            key,
            value,
            &[session_cid],
        )
        .await?;
    }
    let old_head = local_head_seq(&node_a.db_url, &space, &node_did_a)
        .await?
        .context("A has a head")?;
    assert!(old_head >= 3);
    wait_until(Duration::from_secs(10), || async {
        Ok(read_peer_cursor(&node_b.db_url, &space, &node_did_a).await? == Some(old_head))
    })
    .await?;

    // A's log for the space starts again, shorter than what B pulled.
    let conn_a = Database::connect(ConnectOptions::new(node_a.db_url.clone())).await?;
    for table in ["host_log", "host_head"] {
        conn_a
            .execute(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                format!("DELETE FROM {table} WHERE space = ?"),
                [space.to_string().into()],
            ))
            .await?;
    }
    kv_put_node(
        &client,
        &node_a,
        &session,
        &space,
        "items/again",
        "after-restart",
        &[session_cid],
    )
    .await?;
    assert_eq!(
        local_head_seq(&node_a.db_url, &space, &node_did_a).await?,
        Some(1)
    );

    wait_until(Duration::from_secs(10), || async {
        let (status, body) = kv_get_node(
            &client,
            &node_b,
            &session,
            &space,
            "items/again",
            &[session_cid],
        )
        .await?;
        Ok(status == reqwest::StatusCode::OK
            && body == "after-restart"
            && read_peer_cursor(&node_b.db_url, &space, &node_did_a).await? == Some(1))
    })
    .await?;

    stop_node(node_a).await;
    stop_node(node_b).await;
    Ok(())
}

/// Signs an owner delegation whose single fact object names a compute
/// binding root profile.
fn sign_compute_root_delegation(
    issuer: &JWK,
    audience: &str,
    grants: &[(&str, &str)],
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
        expiration: NumericDate::try_from_seconds((now + 3600) as f64)?,
        nonce: Some(format!("root-{}", rand::random::<u64>())),
        facts: Some(vec![json!({
            tinycloud_core::models::delegation::COMPUTE_ROOT_FACT_KEY: {
                "profile": "compute-binding-root/v1",
                "nonTransferable": true,
            }
        })]),
        proof: Vec::new(),
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, issuer)?
    .encode()?;
    let cid = hash(token.as_bytes()).to_cid(0x55);
    Ok((token, cid))
}

/// A delegation carrying the compute binding root fact replicates like any
/// delegation: the puller stores it, keeps nothing pending for it, and goes
/// on to apply the entries after it. On the peer it still authorizes nothing.
#[tokio::test]
async fn compute_binding_root_delegation_replicates_and_authorizes_nothing() -> Result<()> {
    let secret_a = [0xD1u8; 32];
    let secret_b = [0xD2u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let node_did_b = StaticSecret::new(secret_b.to_vec()).unwrap().node_did();
    let (port_a, port_b) = (reserve_port(), reserve_port());
    let node_a = start_real_node(secret_a, port_a, vec![peer(&node_did_b, port_b)]).await?;
    let node_b = start_real_node(secret_b, port_b, vec![peer(&node_did_a, port_a)]).await?;
    let client = reqwest::Client::new();

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let space: SpaceId = format!(
        "tinycloud:{}:computeroot",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let space_res = format!("{space}/space");
    for node in [&node_a, &node_b] {
        let (host_tok, _) = sign_delegation(
            &owner,
            &node.node_did,
            &[(&space_res, "tinycloud.space/host")],
            &[],
        )?;
        post_delegation(&client, node, &host_tok).await?;
    }

    let delegate = JWK::generate_ed25519()?;
    let (delegate_did, _) = did_and_vm(&delegate);
    let kv = format!("{space}/kv/items/r");
    let (root_tok, root_cid) =
        sign_compute_root_delegation(&owner, &delegate_did, &[(&kv, "tinycloud.kv/get")])?;
    // `/delegate` refuses a compute binding root, so the root is stored on A
    // directly and named in A's log the way an `auth` entry names any
    // delegation.
    let root_hash = tinycloud_core::hash::Hash::from(root_cid);
    let conn_a = Database::connect(ConnectOptions::new(node_a.db_url.clone())).await?;
    let now = OffsetDateTime::now_utc();
    for actor in [&owner_did, &delegate_did] {
        tinycloud_core::models::actor::Entity::insert(tinycloud_core::models::actor::ActiveModel {
            id: Set(actor.to_string()),
        })
        .on_conflict(
            tinycloud_core::sea_orm::sea_query::OnConflict::column(
                tinycloud_core::models::actor::Column::Id,
            )
            .do_nothing()
            .to_owned(),
        )
        .exec_without_returning(&conn_a)
        .await?;
    }
    tinycloud_core::models::delegation::ActiveModel {
        id: Set(root_hash),
        delegator: Set(owner_did.clone()),
        delegatee: Set(delegate_did.clone()),
        expiry: Set(Some(now + time::Duration::hours(1))),
        issued_at: Set(None),
        not_before: Set(Some(now - time::Duration::seconds(15))),
        facts: Set(None),
        serialization: Set(root_tok.clone().into_bytes()),
        serialization_format: Set(0),
        first_seen_at: Set(Some(now)),
    }
    .insert(&conn_a)
    .await?;
    let signer_a = HostSigner::from_seed(
        StaticSecret::new(secret_a.to_vec())
            .unwrap()
            .derive_key(b"tinycloud/node/identity"),
    );
    let payload = serde_json::to_string(&AuthLogPayload {
        auth_kind: "delegation".to_string(),
        object_id_hex: hex::encode(Vec::<u8>::from(root_hash)),
        cid: root_cid.to_string(),
    })?;
    append_host_log_entry(
        &conn_a,
        &signer_a,
        &space.to_string(),
        HOST_LOG_KIND_AUTH,
        HlcStamp {
            l: now_ms(),
            c: 0,
            h: compute_auth_op_hash(&space.to_string(), "delegation", &root_hash),
        },
        payload,
    )
    .await?;
    let (after_tok, after_cid) =
        sign_delegation(&owner, &delegate_did, &[(&kv, "tinycloud.kv/get")], &[])?;
    post_delegation(&client, &node_a, &after_tok).await?;
    assert_eq!(count_delegations(&node_a.db_url, &root_cid).await?, 1);

    let a_head = local_head_seq(&node_a.db_url, &space, &node_did_a)
        .await?
        .context("A has a head")?;
    wait_until(Duration::from_secs(15), || async {
        Ok(count_delegations(&node_b.db_url, &after_cid).await? == 1
            && read_peer_cursor(&node_b.db_url, &space, &node_did_a).await? == Some(a_head))
    })
    .await?;
    assert_eq!(count_delegations(&node_b.db_url, &root_cid).await?, 1);
    assert_eq!(count_pending_auth(&node_b.db_url, &space).await?, 0);

    // The root authorizes nothing on B.
    let (status, _) =
        kv_get_node(&client, &node_b, &delegate, &space, "items/r", &[root_cid]).await?;
    assert!(
        status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN,
        "root delegation authorizes on B: {status}"
    );

    stop_node(node_a).await;
    stop_node(node_b).await;
    Ok(())
}

/// Signs a UCAN from `issuer` to `audience` with `facts`.
fn sign_ucan_with_facts(
    issuer: &JWK,
    audience: &str,
    grants: &[(&str, &str)],
    facts: Option<Vec<Value>>,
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
    Ok(UcanPayload::<Value> {
        issuer: vm.parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now - 15) as f64)?),
        expiration: NumericDate::try_from_seconds((now + 3600) as f64)?,
        nonce: Some(format!("ucan-{}", rand::random::<u64>())),
        facts,
        proof: Vec::new(),
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, issuer)?
    .encode()?)
}

/// A guest that reads its input and writes `{"present":true}` to stdout.
fn present_guest() -> Vec<u8> {
    let body = r#"{"present":true}"#;
    wat::parse_str(format!(
        r#"
(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 256) "{}")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 512))
    (i32.store (i32.const 4) (i32.const 1024))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
    (i32.store (i32.const 0) (i32.const 256))
    (i32.store (i32.const 4) (i32.const {}))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))))
"#,
        body.replace('"', "\\\""),
        body.len()
    ))
    .unwrap()
}

async fn start_compute_node(
    secret_bytes: [u8; 32],
    port: u16,
    peers: Vec<StaticPeerConfig>,
) -> Result<RunningNode> {
    start_compute_node_with(secret_bytes, port, peers, |_| {}).await
}

async fn start_compute_node_with(
    secret_bytes: [u8; 32],
    port: u16,
    peers: Vec<StaticPeerConfig>,
    configure: impl FnOnce(&mut Config),
) -> Result<RunningNode> {
    start_real_node_with(secret_bytes, port, peers, |config| {
        config.compute.enabled = true;
        config.compute.profile = tinycloud_compute::NodeProfile::Local;
        config.compute.network_isolation =
            Some(tinycloud_compute::worker::NetworkIsolation::BestEffort);
        configure(config);
    })
    .await
}

/// Bind `binding_id` on `node` to `wasm`, with `primary` as its executing
/// host. Returns the response body.
async fn bind_on(
    client: &reqwest::Client,
    node: &RunningNode,
    owner: &JWK,
    space: &SpaceId,
    binding_id: &str,
    function_cid: &tinycloud_compute::FunctionCid,
    primary: &str,
) -> Result<Value> {
    let (status, body) = bind_request(
        client,
        node,
        owner,
        space,
        binding_id,
        function_cid,
        primary,
    )
    .await?;
    anyhow::ensure!(status.is_success(), "bind failed ({status}): {body}");
    Ok(body)
}

/// The binding root `owner` signs to `node_did` for `binding_id`, and the
/// output schema the binding names.
fn binding_root_for(
    owner: &JWK,
    node_did: &str,
    space: &SpaceId,
    binding_id: &str,
    function_cid: &tinycloud_compute::FunctionCid,
) -> Result<(String, Value, String)> {
    let schema = json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false
    });
    let schema_hash =
        serde_json::from_value::<tinycloud_compute::OutputSchema>(schema.clone())?.hash_hex();
    let public = format!("{space}/kv/public");
    let root = sign_ucan_with_facts(
        owner,
        node_did,
        &[(&public, "tinycloud.kv/get")],
        Some(vec![json!({
            tinycloud::compute::COMPUTE_ROOT_PROFILE_FACT_KEY: {
                "profile": "compute-binding-root/v1",
                "space": space.to_string(),
                "bindingId": binding_id,
                "functionCid": function_cid.to_string(),
                "outputSchemaHashHex": schema_hash,
                "nonTransferable": true,
            }
        })]),
    )?;
    Ok((root, schema, schema_hash))
}

/// `PUT` the binding; returns the status and body.
async fn bind_request(
    client: &reqwest::Client,
    node: &RunningNode,
    owner: &JWK,
    space: &SpaceId,
    binding_id: &str,
    function_cid: &tinycloud_compute::FunctionCid,
    primary: &str,
) -> Result<(reqwest::StatusCode, Value)> {
    let (owner_did, _) = did_and_vm(owner);
    let (root, schema, schema_hash) =
        binding_root_for(owner, &node.node_did, space, binding_id, function_cid)?;
    let body = json!({
        "manifest": {
            "space": space.to_string(),
            "bindingId": binding_id,
            "functionCid": function_cid.to_string(),
            "outputSchema": schema,
            "provenance": { "kind": "custom" },
            "routing": { "mode": "pinned-primary", "primary": primary },
            "resourceLimits": {},
            "readsPresentation": false,
        },
        "bindingRoot": root,
        "confirmation": {
            "functionCid": function_cid.to_string(),
            "outputSchemaHashHex": schema_hash,
            "confirmedBy": owner_did,
        },
    });
    let binding_res = format!("{space}/compute/bindings/{binding_id}");
    let auth = sign_invocation(
        owner,
        &node.node_did,
        &[(&binding_res, "tinycloud.compute/bind")],
        &[],
    )?;
    let resp = client
        .put(format!(
            "{}/{space}/compute/bindings/{binding_id}",
            node.base_url
        ))
        .header("Authorization", auth)
        .json(&body)
        .send()
        .await?;
    let status = resp.status();
    let text = resp.text().await?;
    Ok((
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    ))
}

/// Call `binding_id` through `alias` on `node`; returns status and body.
async fn invoke_on(
    client: &reqwest::Client,
    node: &RunningNode,
    owner: &JWK,
    space: &SpaceId,
    alias: &str,
    binding_id: &str,
) -> Result<(reqwest::StatusCode, Value)> {
    let binding_res = format!("{space}/compute/bindings/{binding_id}");
    let auth = sign_invocation(
        owner,
        &node.node_did,
        &[(&binding_res, "tinycloud.compute/execute")],
        &[],
    )?;
    let resp = client
        .post(format!(
            "{}/{alias}/compute/bindings/{binding_id}/invoke",
            node.base_url
        ))
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .await?;
    let status = resp.status();
    let text = resp.text().await?;
    Ok((
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    ))
}

struct StoredBinding {
    space_alias: String,
    binding_root_cid: String,
    updated_at: String,
    stamp: Option<(i64, i32, Vec<u8>)>,
}

async fn stored_binding(
    db_url: &str,
    space: &SpaceId,
    binding_id: &str,
) -> Result<Option<StoredBinding>> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT space_alias, binding_root_cid, updated_at, stamp_l, stamp_c, stamp_h \
             FROM compute_binding WHERE space_id = ? AND binding_id = ?",
            [space.to_string().into(), binding_id.to_string().into()],
        ))
        .await?;
    row.map(|r| {
        Ok(StoredBinding {
            space_alias: r.try_get("", "space_alias")?,
            binding_root_cid: r.try_get("", "binding_root_cid")?,
            updated_at: r.try_get("", "updated_at")?,
            stamp: match (
                r.try_get::<Option<i64>>("", "stamp_l")?,
                r.try_get::<Option<i32>>("", "stamp_c")?,
                r.try_get::<Option<Vec<u8>>>("", "stamp_h")?,
            ) {
                (Some(l), Some(c), Some(h)) => Some((l, c, h)),
                _ => None,
            },
        })
    })
    .transpose()
}

async fn count_rows(
    db_url: &str,
    sql: &str,
    values: Vec<tinycloud_core::sea_orm::Value>,
) -> Result<i64> {
    let conn = Database::connect(ConnectOptions::new(db_url.to_string())).await?;
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            sql,
            values,
        ))
        .await?
        .context("count query failed")?;
    Ok(row.try_get("", "cnt")?)
}

/// Compute and replication run together. A binding made on A reaches B
/// through A's host log: B stores the binding with A's alias, its root, and
/// the artifact (without A's precompiled cache). Both hosts hold the space,
/// so each runs calls itself, signs its own receipt and counts the calls in
/// its own daily counters. Once the owner revokes a host's delegation on the
/// primary, that host sends callers to the primary. A refuses a binding that names B as
/// primary; made again on B, the binding moves to B on both hosts.
#[tokio::test]
async fn compute_binding_made_on_one_host_reaches_its_peer() -> Result<()> {
    let secret_a = [0xE1u8; 32];
    let secret_b = [0xE2u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let node_did_b = StaticSecret::new(secret_b.to_vec()).unwrap().node_did();
    let (port_a, port_b) = (reserve_port(), reserve_port());
    let node_a = start_compute_node(secret_a, port_a, vec![peer(&node_did_b, port_b)]).await?;
    let node_b = start_compute_node(secret_b, port_b, vec![peer(&node_did_a, port_a)]).await?;
    let client = reqwest::Client::new();

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let space: SpaceId = format!(
        "tinycloud:{}:computerepl",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let space_res = format!("{space}/space");
    let mut host_cids = Vec::new();
    for node in [&node_a, &node_b] {
        let (host_tok, host_cid) = sign_delegation(
            &owner,
            &node.node_did,
            &[(&space_res, "tinycloud.space/host")],
            &[],
        )?;
        post_delegation(&client, node, &host_tok).await?;
        host_cids.push(host_cid);
    }
    let space_calls = |db_url: String| {
        let key = format!("space:{space}");
        async move {
            count_rows(
                &db_url,
                "SELECT COALESCE(MAX(used), 0) AS cnt FROM compute_quota_daily \
                 WHERE quota_key = ?",
                vec![key.into()],
            )
            .await
        }
    };

    let wasm = present_guest();
    let function_cid = tinycloud_compute::FunctionCid::of(&wasm);
    let artifact_res = format!("{space}/compute/artifacts/{function_cid}");
    let deploy = sign_invocation(
        &owner,
        &node_a.node_did,
        &[(&artifact_res, "tinycloud.compute/deploy")],
        &[],
    )?;
    let resp = client
        .put(format!(
            "{}/{space}/compute/artifacts/{function_cid}",
            node_a.base_url
        ))
        .header("Authorization", deploy)
        .body(wasm.clone())
        .send()
        .await?;
    anyhow::ensure!(
        resp.status().is_success(),
        "deploy failed: {}",
        resp.status()
    );

    let bound = bind_on(
        &client,
        &node_a,
        &owner,
        &space,
        "present.v1",
        &function_cid,
        &node_did_a,
    )
    .await?;
    let alias = bound["spaceAlias"].as_str().context("alias")?.to_string();
    let root_cid = bound["bindingRootCid"]
        .as_str()
        .context("root")?
        .to_string();

    wait_until(Duration::from_secs(20), || async {
        Ok(stored_binding(&node_b.db_url, &space, "present.v1")
            .await?
            .is_some())
    })
    .await?;
    let on_a = stored_binding(&node_a.db_url, &space, "present.v1")
        .await?
        .context("A holds the binding")?;
    let on_b = stored_binding(&node_b.db_url, &space, "present.v1")
        .await?
        .context("B holds the binding")?;
    assert_eq!(on_b.space_alias, alias);
    assert_eq!(on_b.binding_root_cid, root_cid);
    assert_eq!(on_b.updated_at, on_a.updated_at);
    assert_eq!(
        count_rows(
            &node_b.db_url,
            "SELECT COUNT(*) AS cnt FROM compute_binding_root \
             WHERE root_cid = ? AND space_id = ? AND binding_id = ?",
            vec![
                root_cid.clone().into(),
                space.to_string().into(),
                "present.v1".into()
            ],
        )
        .await?,
        1
    );
    assert_eq!(
        count_rows(
            &node_b.db_url,
            "SELECT COUNT(*) AS cnt FROM compute_artifact WHERE space_id = ? \
             AND function_cid = ? AND wasm_bytes = ? AND length(precompiled_bytes) = 0",
            vec![
                space.to_string().into(),
                function_cid.to_string().into(),
                wasm.clone().into()
            ],
        )
        .await?,
        1
    );
    // The root's own `auth` entry stored it in B's delegation graph, where
    // it is refused as a parent like on A.
    assert_eq!(
        count_delegations(&node_b.db_url, &root_cid.parse::<Cid>()?).await?,
        1
    );

    // B holds the space, so it runs the call itself and signs the receipt;
    // A, the primary, runs its own. Each host counts only its own calls.
    let (status, body) = invoke_on(&client, &node_b, &owner, &space, &alias, "present.v1").await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["output"]["present"], true);
    assert_eq!(body["receipt"]["nodeDid"], node_did_b.as_str());
    let (status, body) = invoke_on(&client, &node_a, &owner, &space, &alias, "present.v1").await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["output"]["present"], true);
    assert_eq!(body["receipt"]["nodeDid"], node_did_a.as_str());
    let (status, _) = invoke_on(&client, &node_b, &owner, &space, &alias, "present.v1").await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(space_calls(node_a.db_url.clone()).await?, 1);
    assert_eq!(space_calls(node_b.db_url.clone()).await?, 2);

    // A host refuses a binding whose primary is another host: the root is
    // delegated to the host that stores the binding.
    let (status, body) = bind_request(
        &client,
        &node_a,
        &owner,
        &space,
        "present.b",
        &function_cid,
        &node_did_b,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "binding_primary_not_this_node");
    assert_eq!(body["primary"], node_did_b.as_str());
    assert!(stored_binding(&node_a.db_url, &space, "present.b")
        .await?
        .is_none());

    // Moving the binding to B: it is made again on B, with B as primary and
    // a root delegated to B. The later write wins on both hosts, so the
    // binding always has a host that runs it.
    let moved = bind_on(
        &client,
        &node_b,
        &owner,
        &space,
        "present.v1",
        &function_cid,
        &node_did_b,
    )
    .await?;
    let moved_root = moved["bindingRootCid"]
        .as_str()
        .context("root")?
        .to_string();
    assert_ne!(moved_root, root_cid);
    assert_eq!(moved["spaceAlias"], alias.as_str());
    wait_until(Duration::from_secs(20), || async {
        Ok(stored_binding(&node_a.db_url, &space, "present.v1")
            .await?
            .is_some_and(|row| row.binding_root_cid == moved_root))
    })
    .await?;
    let on_a = stored_binding(&node_a.db_url, &space, "present.v1")
        .await?
        .context("A holds the binding")?;
    let on_b = stored_binding(&node_b.db_url, &space, "present.v1")
        .await?
        .context("B holds the binding")?;
    assert_eq!(on_a.stamp, on_b.stamp);
    assert!(on_a.stamp.is_some());
    let (status, body) = invoke_on(&client, &node_b, &owner, &space, &alias, "present.v1").await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["output"]["present"], true);
    assert_eq!(body["receipt"]["nodeDid"], node_did_b.as_str());
    let (status, body) = invoke_on(&client, &node_a, &owner, &space, &alias, "present.v1").await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["receipt"]["nodeDid"], node_did_a.as_str());

    // The owner revokes A's host delegation on B, the primary. A pulls the
    // revocation from B's log, no longer holds the space, and sends callers
    // to B.
    let rev_token = sign_revocation(&owner, &node_did_b, &host_cids[0])?;
    let resp = client
        .post(format!("{}/revoke", node_b.base_url))
        .header("Authorization", rev_token)
        .send()
        .await?;
    anyhow::ensure!(
        resp.status().is_success(),
        "revoke failed: {}",
        resp.status()
    );
    wait_until(Duration::from_secs(20), || async {
        let (status, _) = invoke_on(&client, &node_a, &owner, &space, &alias, "present.v1").await?;
        Ok(status == reqwest::StatusCode::MISDIRECTED_REQUEST)
    })
    .await?;
    let counted_on_a = space_calls(node_a.db_url.clone()).await?;
    let (status, body) = invoke_on(&client, &node_a, &owner, &space, &alias, "present.v1").await?;
    assert_eq!(status, reqwest::StatusCode::MISDIRECTED_REQUEST, "{body}");
    assert_eq!(body["error"], "compute_forward_required");
    assert_eq!(body["primary"], node_did_b.as_str());
    // A forwarded call is not counted.
    assert_eq!(space_calls(node_a.db_url.clone()).await?, counted_on_a);

    stop_node(node_a).await;
    stop_node(node_b).await;
    Ok(())
}

fn host_signer(secret: [u8; 32]) -> HostSigner {
    HostSigner::from_seed(
        StaticSecret::new(secret.to_vec())
            .unwrap()
            .derive_key(b"tinycloud/node/identity"),
    )
}

/// Append to `origin`'s log for `space` a `compute` entry for `binding_id`
/// that names `function_cid` and an artifact of `artifact_size_bytes`, with
/// an owner-signed root delegated to `origin`. Returns the entry's seq.
#[allow(clippy::too_many_arguments)]
async fn inject_compute_entry(
    origin: &RunningNode,
    origin_secret: [u8; 32],
    owner: &JWK,
    space: &SpaceId,
    binding_id: &str,
    function_cid: &tinycloud_compute::FunctionCid,
    artifact_size_bytes: i64,
) -> Result<i64> {
    let (owner_did, _) = did_and_vm(owner);
    let (root, schema, schema_hash) =
        binding_root_for(owner, &origin.node_did, space, binding_id, function_cid)?;
    let root_cid = hash(root.as_bytes()).to_cid(0x55).to_string();
    let manifest = json!({
        "space": space.to_string(),
        "bindingId": binding_id,
        "functionCid": function_cid.to_string(),
        "outputSchema": schema,
        "provenance": { "kind": "custom" },
        "routing": { "mode": "pinned-primary", "primary": origin.node_did },
        "resourceLimits": {},
        "readsPresentation": false,
    });
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)?
        .format(&time::format_description::well_known::Rfc3339)?;
    let payload = ComputeBindingLogPayload {
        binding_id: binding_id.to_string(),
        space_alias: format!("ca_{}", hex::encode(rand::random::<[u8; 16]>())),
        function_cid: function_cid.to_string(),
        output_schema_hash_hex: schema_hash,
        manifest_json: manifest.to_string(),
        binding_root_cid: root_cid.clone(),
        binding_root: root,
        owner_did,
        confirmed_by: None,
        created_at: now.clone(),
        updated_at: now.clone(),
        artifact_size_bytes,
    };
    let conn = Database::connect(ConnectOptions::new(origin.db_url.clone())).await?;
    append_host_log_entry(
        &conn,
        &host_signer(origin_secret),
        &space.to_string(),
        HOST_LOG_KIND_COMPUTE,
        HlcStamp {
            l: now_ms(),
            c: 0,
            h: compute_compute_binding_op_hash(&space.to_string(), binding_id, &root_cid, &now),
        },
        serde_json::to_string(&payload)?,
    )
    .await?;
    local_head_seq(&origin.db_url, space, &origin.node_did)
        .await?
        .context("origin has a head")
}

/// Store `wasm_bytes` on `node` as the artifact `function_cid` of `space`,
/// as written, without the checks the deploy route makes.
async fn store_artifact_row(
    node: &RunningNode,
    space: &SpaceId,
    function_cid: &tinycloud_compute::FunctionCid,
    wasm_bytes: &[u8],
) -> Result<()> {
    let conn = Database::connect(ConnectOptions::new(node.db_url.clone())).await?;
    conn.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO compute_artifact (space_id, function_cid, wasm_bytes, precompiled_tier, \
         precompiled_wasmtime_version, precompiled_target_triple, precompiled_bytes, \
         precompiled_mac, size_bytes, precompiled_size_bytes, created_at) \
         VALUES (?, ?, ?, '', '', '', ?, ?, ?, 0, '2026-01-01T00:00:00Z')",
        [
            space.to_string().into(),
            function_cid.to_string().into(),
            wasm_bytes.to_vec().into(),
            Vec::<u8>::new().into(),
            Vec::<u8>::new().into(),
            (wasm_bytes.len() as i64).into(),
        ],
    ))
    .await?;
    Ok(())
}

/// A space stays within this host's function limit when its owner uploads a
/// function while another one is being downloaded from a peer: the entry whose
/// function no longer fits is skipped with neither its function nor its
/// binding stored, and the entries after it still apply.
#[tokio::test]
async fn upload_during_a_replicated_download_stays_within_the_function_limit() -> Result<()> {
    let secret_a = [0xE6u8; 32];
    let secret_b = [0xE7u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let port_a = reserve_port();
    let gate = Arc::new(ArtifactGate {
        asked: Semaphore::new(0),
        open: Semaphore::new(0),
    });
    let (proxy_port, proxy) = spawn_proxy_with(
        port_a,
        Arc::new(AtomicBool::new(false)),
        BlobMode {
            mode: Arc::new(AtomicU8::new(BLOBS_FORWARD)),
            oversized_digest: None,
            artifacts: Some(gate.clone()),
        },
    )
    .await?;
    let node_b = start_compute_node_with(
        secret_b,
        reserve_port(),
        vec![peer(&node_did_a, proxy_port)],
        |config| config.compute.max_artifacts_per_space = Some(1),
    )
    .await?;
    let node_a = start_compute_node(
        secret_a,
        port_a,
        vec![peer(&node_b.node_did, reserve_port())],
    )
    .await?;
    let client = reqwest::Client::new();

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let space: SpaceId = format!(
        "tinycloud:{}:functionlimit",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let space_res = format!("{space}/space");
    for node in [&node_a, &node_b] {
        let (host_tok, _) = sign_delegation(
            &owner,
            &node.node_did,
            &[(&space_res, "tinycloud.space/host")],
            &[],
        )?;
        post_delegation(&client, node, &host_tok).await?;
    }

    let replicated = present_guest();
    let replicated_cid = tinycloud_compute::FunctionCid::of(&replicated);
    // The same guest with an empty custom section, so it has its own CID.
    let mut uploaded = present_guest();
    uploaded.extend_from_slice(&[0, 2, 1, b'x']);
    let uploaded_cid = tinycloud_compute::FunctionCid::of(&uploaded);

    store_artifact_row(&node_a, &space, &replicated_cid, &replicated).await?;
    let skipped_seq = inject_compute_entry(
        &node_a,
        secret_a,
        &owner,
        &space,
        "present.v1",
        &replicated_cid,
        replicated.len() as i64,
    )
    .await?;

    // B is downloading the function when the owner uploads another one there.
    let _asked = tokio::time::timeout(Duration::from_secs(20), gate.asked.acquire())
        .await
        .context("B asks for the artifact")??;
    let artifact_res = format!("{space}/compute/artifacts/{uploaded_cid}");
    let deploy = sign_invocation(
        &owner,
        &node_b.node_did,
        &[(&artifact_res, "tinycloud.compute/deploy")],
        &[],
    )?;
    let resp = client
        .put(format!("{}/{artifact_res}", node_b.base_url))
        .header("Authorization", deploy)
        .body(uploaded.clone())
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let later_seq = inject_compute_entry(
        &node_a,
        secret_a,
        &owner,
        &space,
        "present.v2",
        &uploaded_cid,
        uploaded.len() as i64,
    )
    .await?;
    assert!(later_seq > skipped_seq);
    gate.open.add_permits(1);

    wait_until(Duration::from_secs(20), || async {
        Ok(read_peer_cursor(&node_b.db_url, &space, &node_did_a).await? == Some(later_seq))
    })
    .await?;
    assert_eq!(
        count_rows(
            &node_b.db_url,
            "SELECT COUNT(*) AS cnt FROM compute_artifact WHERE space_id = ?",
            vec![space.to_string().into()],
        )
        .await?,
        1,
        "functions stored in the space"
    );
    assert!(stored_binding(&node_b.db_url, &space, "present.v1")
        .await?
        .is_none());
    // The later entry names the function B already holds.
    assert!(stored_binding(&node_b.db_url, &space, "present.v2")
        .await?
        .is_some());
    assert_eq!(
        count_rows(
            &node_b.db_url,
            "SELECT COUNT(*) AS cnt FROM compute_binding_root WHERE space_id = ?",
            vec![space.to_string().into()],
        )
        .await?,
        1
    );

    stop_node(node_a).await;
    stop_node(node_b).await;
    proxy.abort();
    Ok(())
}

/// A `compute` entry whose artifact does not match its CID, or whose size
/// differs from the size the entry gives, is not stored: the peer's cursor
/// stays before it and no binding, root or artifact row is written. The
/// artifact route answers replication peers only.
#[tokio::test]
async fn replicated_compute_entry_with_a_wrong_artifact_is_not_stored() -> Result<()> {
    let secret_a = [0xE3u8; 32];
    let secret_b = [0xE4u8; 32];
    let node_did_a = StaticSecret::new(secret_a.to_vec()).unwrap().node_did();
    let node_did_b = StaticSecret::new(secret_b.to_vec()).unwrap().node_did();
    let (port_a, port_b) = (reserve_port(), reserve_port());
    let node_a = start_compute_node(secret_a, port_a, vec![peer(&node_did_b, port_b)]).await?;
    let node_b = start_compute_node(secret_b, port_b, vec![peer(&node_did_a, port_a)]).await?;
    let client = reqwest::Client::new();

    let owner = JWK::generate_ed25519()?;
    let (owner_did, _) = did_and_vm(&owner);
    let wasm = present_guest();
    let function_cid = tinycloud_compute::FunctionCid::of(&wasm);
    let other_bytes = b"bytes that are not the named artifact".to_vec();

    let mut cases = Vec::new();
    for (name, served, logged_size) in [
        ("wrongcid", other_bytes.clone(), other_bytes.len() as i64),
        ("wrongsize", wasm.clone(), wasm.len() as i64 + 1),
        ("matching", wasm.clone(), wasm.len() as i64),
    ] {
        let space: SpaceId = format!(
            "tinycloud:{}:{name}",
            owner_did.strip_prefix("did:").unwrap()
        )
        .parse()?;
        let space_res = format!("{space}/space");
        for node in [&node_a, &node_b] {
            let (host_tok, _) = sign_delegation(
                &owner,
                &node.node_did,
                &[(&space_res, "tinycloud.space/host")],
                &[],
            )?;
            post_delegation(&client, node, &host_tok).await?;
        }
        store_artifact_row(&node_a, &space, &function_cid, &served).await?;
        let seq = inject_compute_entry(
            &node_a,
            secret_a,
            &owner,
            &space,
            "present.v1",
            &function_cid,
            logged_size,
        )
        .await?;
        cases.push((space, seq));
    }

    // The same entry with the artifact it names is stored.
    let (matching, matching_seq) = cases.pop().context("matching case")?;
    wait_until(Duration::from_secs(20), || async {
        Ok(
            read_peer_cursor(&node_b.db_url, &matching, &node_did_a).await? == Some(matching_seq)
                && stored_binding(&node_b.db_url, &matching, "present.v1")
                    .await?
                    .is_some(),
        )
    })
    .await?;

    for (space, seq) in &cases {
        wait_until(Duration::from_secs(20), || async {
            Ok(read_peer_cursor(&node_b.db_url, space, &node_did_a).await? == Some(seq - 1))
        })
        .await?;
    }
    // Several pull rounds later, nothing more has applied.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for (space, seq) in &cases {
        assert_eq!(
            read_peer_cursor(&node_b.db_url, space, &node_did_a).await?,
            Some(seq - 1)
        );
        assert!(stored_binding(&node_b.db_url, space, "present.v1")
            .await?
            .is_none());
        for table in ["compute_artifact", "compute_binding_root"] {
            assert_eq!(
                count_rows(
                    &node_b.db_url,
                    &format!("SELECT COUNT(*) AS cnt FROM {table} WHERE space_id = ?"),
                    vec![space.to_string().into()],
                )
                .await?,
                0,
                "{table}"
            );
        }
    }

    // The artifact route: a peer is served, anyone else is refused.
    let (space, _) = &cases[1];
    let url = format!(
        "{}/replication/spaces/{space}/compute/artifacts/{function_cid}",
        node_a.base_url
    );
    let peer_token = sign_peer_pull_ucan(&host_signer(secret_b), &node_did_a, space, 60)
        .map_err(|e| anyhow::anyhow!(e))?;
    let resp = client.get(&url).bearer_auth(&peer_token).send().await?;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.bytes().await?.as_ref(), wasm.as_slice());
    let resp = client.get(&url).send().await?;
    assert!(resp.status().is_client_error(), "{}", resp.status());
    let stranger = sign_peer_pull_ucan(&host_signer([0xE5u8; 32]), &node_did_a, space, 60)
        .map_err(|e| anyhow::anyhow!(e))?;
    let resp = client.get(&url).bearer_auth(&stranger).send().await?;
    assert!(
        resp.status() == reqwest::StatusCode::UNAUTHORIZED
            || resp.status() == reqwest::StatusCode::FORBIDDEN,
        "{}",
        resp.status()
    );

    stop_node(node_a).await;
    stop_node(node_b).await;
    Ok(())
}
