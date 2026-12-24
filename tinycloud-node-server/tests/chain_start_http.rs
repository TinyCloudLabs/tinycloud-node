//! Real HTTP handlers and databases: a delegation is usable from the latest
//! start in its chain, at every entrypoint, with the cache of stored
//! delegations off and on.
// test-ruling: TC-4850 chain_start_http.rs new test only (2026-12-24)
mod common;
#[allow(dead_code)]
#[path = "support/owner_lease.rs"]
mod setup;

use anyhow::{ensure, Context, Result};
use rocket::{
    figment::{providers::Serialized, Figment},
    http::{ContentType, Header, Status},
    local::asynchronous::Client,
};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use tinycloud_auth::{
    authorization::{HeaderEncode, TinyCloudDelegation},
    cacaos::{
        siwe::{Message, Version},
        siwe_cacao::{Header as CacaoHeader, Signature, SiweCacao},
    },
    siwe_recap::Capability,
    ssi::{claims::jwt::NumericDate, jwk::Algorithm, ucan::Payload},
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::{
    encryption_network::{
        backend::wrap_to_public_key,
        canonical::canonical_hash,
        protocol::{DECRYPT_ACTION, DECRYPT_REQUEST_TYPE},
        types::ALG_X25519_AES256GCM,
        CreateNetworkRequest, EncryptionService, Threshold,
    },
    hash::{hash, Hash},
    models::delegation,
    sea_orm::{sea_query::Expr, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Statement},
};

type Caps = Vec<(String, &'static str)>;

const MINUTE: i64 = 60;
const SESSION: u8 = 0x21;
const MIDDLE: u8 = 0x22;
const HOLDER: u8 = 0x23;

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn owner() -> (k256::ecdsa::SigningKey, [u8; 20], String) {
    let key = k256::ecdsa::SigningKey::from_bytes(&[0x11; 32].into()).unwrap();
    let pubkey = key.verifying_key().to_encoded_point(false);
    let address: [u8; 20] = Keccak256::digest(&pubkey.as_bytes()[1..])[12..]
        .try_into()
        .unwrap();
    let account = tinycloud_auth::cacaos::siwe::encode_eip55(&address);
    (key, address, format!("did:pkh:eip155:1:0x{account}"))
}

/// The owner's own grant, signed by the wallet key, with a signed start.
fn owner_grant(audience: &str, caps: &[(String, &str)], start: i64) -> Result<String> {
    let (key, address, _) = owner();
    let iso = |t: i64| {
        OffsetDateTime::from_unix_timestamp(t)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let message = Message {
        scheme: Some("https".parse()?),
        domain: "chain-start.invalid".parse()?,
        address,
        statement: None,
        uri: audience.parse()?,
        version: Version::V1,
        chain_id: 1,
        nonce: uuid::Uuid::new_v4().simple().to_string(),
        issued_at: iso(start).parse()?,
        expiration_time: Some(iso(start + 60 * MINUTE).parse()?),
        not_before: Some(iso(start).parse()?),
        request_id: None,
        resources: vec![],
    };
    let mut recap = Capability::<Value>::new();
    for (resource, action) in caps {
        recap.with_action(resource.parse()?, action.parse()?, [BTreeMap::new()]);
    }
    let message = recap.build_message(message)?;
    let (signature, recovery) = key.sign_prehash_recoverable(&message.eip191_hash()?)?;
    let mut bytes = [0; 65];
    bytes[..64].copy_from_slice(signature.to_bytes().as_ref());
    bytes[64] = u8::from(recovery) + 27;
    Ok(TinyCloudDelegation::Cacao(Box::new(SiweCacao::new(
        message.into(),
        Signature::from(bytes),
        CacaoHeader,
    )))
    .encode()?)
}

/// A UCAN from the key of `seed`: a grant, or a call when it is addressed to
/// the node.
fn ucan(
    seed: u8,
    audience: &str,
    caps: &[(String, &str)],
    proof: Option<Hash>,
    start: Option<i64>,
    end: i64,
    facts: Vec<Value>,
) -> Result<String> {
    let (key, _, method) = setup::key_for_seed(seed);
    let mut attenuation = Capabilities::<Value>::new();
    for (resource, action) in caps {
        attenuation.with_action(resource.parse()?, action.parse()?, [BTreeMap::new()]);
    }
    Ok(Payload::<Value> {
        issuer: method.parse()?,
        audience: audience.parse()?,
        not_before: start
            .map(|start| NumericDate::try_from_seconds(start as f64))
            .transpose()?,
        expiration: NumericDate::try_from_seconds(end as f64)?,
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        facts: Some(facts),
        proof: proof.iter().map(|proof| proof.to_cid(0x55)).collect(),
        attenuation,
    }
    .sign(Algorithm::EdDSA, &key)?
    .encode()?)
}

async fn post_grant(client: &Client, token: &str) -> Result<(Status, String, Hash)> {
    let event = tinycloud_core::events::Delegation::from_header_ser::<TinyCloudDelegation>(token)
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    let id = hash(event.serialized_bytes());
    let response = client
        .post("/delegate")
        .header(Header::new("Authorization", token.to_owned()))
        .dispatch()
        .await;
    let status = response.status();
    Ok((status, response.into_string().await.unwrap_or_default(), id))
}

async fn register(client: &Client, token: &str) -> Result<Hash> {
    let (status, body, id) = post_grant(client, token).await?;
    ensure!(status == Status::Ok, "register {status}: {body}");
    Ok(id)
}

/// One request of the holder.
struct Case {
    name: &'static str,
    url: String,
    /// `None` is a GET.
    body: Option<Value>,
    resource: String,
    action: &'static str,
    facts: Vec<Value>,
}

struct Requests<'a> {
    client: &'a Client,
    node: String,
    cases: Vec<Case>,
}

impl Requests<'_> {
    async fn send(&self, case: &Case, proof: Hash) -> Result<(Status, String)> {
        let auth = ucan(
            HOLDER,
            &self.node,
            &[(case.resource.clone(), case.action)],
            Some(proof),
            Some(now() - 1),
            now() + MINUTE,
            case.facts.clone(),
        )?;
        let request = match &case.body {
            None => self.client.get(case.url.clone()),
            Some(Value::String(raw)) => self.client.post(case.url.clone()).body(raw.clone()),
            Some(body) => self
                .client
                .post(case.url.clone())
                .header(ContentType::JSON)
                .body(body.to_string()),
        };
        let response = request
            .header(Header::new("Authorization", auth))
            .dispatch()
            .await;
        let status = response.status();
        Ok((status, response.into_string().await.unwrap_or_default()))
    }

    /// Every request is served (`usable`), or every one is refused.
    async fn check(&self, proof: Hash, usable: bool, when: &str) -> Result<()> {
        let mut wrong = Vec::new();
        for case in &self.cases {
            let (status, body) = self.send(case, proof).await?;
            let right = if usable {
                status == Status::Ok
            } else {
                status == Status::Unauthorized || status == Status::Forbidden
            };
            if !right {
                wrong.push(format!("{}: {status}: {body}", case.name));
            }
        }
        let state = self.state(proof).await?;
        if state != if usable { "active" } else { "unavailable" } {
            wrong.push(format!("status: {state}"));
        }
        ensure!(
            wrong.is_empty(),
            "{when}, usable={usable}: {}",
            wrong.join("; ")
        );
        Ok(())
    }

    /// What `/delegation/status` tells the holder about their own grant.
    async fn state(&self, id: Hash) -> Result<String> {
        let cid = id.to_cid(0x55).to_string();
        let auth = ucan(
            HOLDER,
            &self.node,
            &[(format!("urn:cid:{cid}"), "tinycloud.delegation/status")],
            None,
            Some(now() - 1),
            now() + MINUTE,
            vec![],
        )?;
        let response = self
            .client
            .post("/delegation/status")
            .header(Header::new("Authorization", auth))
            .header(ContentType::JSON)
            .body(json!({ "cid": cid }).to_string())
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        ensure!(status == Status::Ok, "status {status}: {body}");
        let body: Value = serde_json::from_str(&body)?;
        ensure!(
            body["active"] == json!(body["status"] == "active"),
            "{body}"
        );
        Ok(body["status"].as_str().context("status")?.to_string())
    }
}

/// Moves the stored start of one grant. Registration takes no grant that has
/// not started, so a start ahead of now reaches a node by replication.
async fn set_start(client: &Client, id: Hash, start: Option<i64>) -> Result<()> {
    let db = client.rocket().state::<tinycloud::TinyCloud>().unwrap();
    let start = start.map(|start| OffsetDateTime::from_unix_timestamp(start).unwrap());
    let updated = delegation::Entity::update_many()
        .col_expr(delegation::Column::NotBefore, Expr::value(start))
        .filter(delegation::Column::Id.eq(id))
        .exec(db.connection())
        .await?;
    ensure!(updated.rows_affected == 1, "grant row");
    Ok(())
}

/// `setup::node` with the cache of stored delegations off or on.
async fn node(url: &str, cache: bool) -> Result<(Client, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let mut config = tinycloud::config::Config::default();
    config.storage.datadir = dir.path().into();
    config.storage.database = Some(url.into());
    config.cache.auth_graph_enabled = cache;
    config.keys = serde_json::from_value(json!({
        "type": "static",
        "secret": base64::encode_config([0x42; 32], base64::URL_SAFE_NO_PAD),
    }))?;
    let figment = Figment::from(rocket::Config {
        log_level: rocket::config::LogLevel::Off,
        ..Default::default()
    })
    .merge(Serialized::defaults(&config));
    let client = Client::tracked(tinycloud::app(&figment).await?).await?;
    Ok((client, dir))
}

async fn exercise(url: &str, cache: bool) -> Result<()> {
    let (client, _dir) = node(url, cache).await?;
    let db = client.rocket().state::<tinycloud::TinyCloud>().unwrap();
    let node = db.renewal_identity().unwrap().stable_node_did.clone();
    let info = client.get("/info").dispatch().await.into_string().await;
    let info: Value = serde_json::from_str(&info.context("info")?)?;
    ensure!(
        info["features"]
            .as_array()
            .context("features")?
            .contains(&json!("delegation-inherited-start-v1")),
        "{info}"
    );
    let (_, _, owner_did) = owner();
    let account = owner_did.strip_prefix("did:").unwrap().to_string();
    let space = format!("tinycloud:{account}:start{}", uuid::Uuid::new_v4().simple());
    let peer = client
        .get(format!("/peer/generate/{space}"))
        .dispatch()
        .await
        .into_string()
        .await
        .context("peer DID")?;
    let base = now() - 2 * MINUTE;
    register(
        &client,
        &owner_grant(
            &peer,
            &[(format!("{space}/space"), "tinycloud.space/host")],
            base,
        )?,
    )
    .await?;

    let encryption = client.rocket().state::<EncryptionService>().unwrap();
    let descriptor = encryption
        .create_one_of_one_network(CreateNetworkRequest {
            name: format!("net{}", uuid::Uuid::new_v4().simple()),
            owner_did,
            threshold: Threshold::one_of_one(),
        })
        .await?;
    let network = descriptor.network_id.to_string();
    let wrapped = wrap_to_public_key(&descriptor.public_encryption_key, &[0xCD; 32])?;
    let receiver = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let receiver = base64::encode(x25519_dalek::PublicKey::from(&receiver).to_bytes());
    let encrypted = base64::encode(wrapped);
    let receiver_hash = canonical_hash(&json!(receiver));
    let encrypted_hash = canonical_hash(&json!(encrypted));
    let decrypt = json!({
        "type": DECRYPT_REQUEST_TYPE,
        "targetNode": node,
        "networkId": network,
        "alg": ALG_X25519_AES256GCM,
        "keyVersion": 1,
        "encryptedSymmetricKey": encrypted,
        "encryptedSymmetricKeyHash": encrypted_hash,
        "receiverPublicKey": receiver,
        "receiverPublicKeyHash": receiver_hash,
    });
    let decrypt_facts = json!({
        "type": DECRYPT_REQUEST_TYPE,
        "targetNode": node,
        "networkId": network,
        "alg": ALG_X25519_AES256GCM,
        "keyVersion": 1,
        "bodyHash": canonical_hash(&decrypt),
        "encryptedSymmetricKeyHash": encrypted_hash,
        "receiverPublicKeyHash": receiver_hash,
    });

    let escape = |text: &str| {
        percent_encoding::utf8_percent_encode(text, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let invoke = |name, path: &str, action, body| Case {
        name,
        url: "/invoke".into(),
        body: Some(body),
        resource: format!("{space}/{path}"),
        action,
        facts: vec![],
    };
    let sql = |action: &str, sql: &str| json!({"action": action, "sql": sql, "params": []});
    let mut cases = vec![
        invoke("kv-put", "kv/value", "tinycloud.kv/put", json!("value")),
        invoke("kv-get", "kv/value", "tinycloud.kv/get", json!("")),
        invoke(
            "sql-schema",
            "sql/main",
            "tinycloud.sql/schema",
            sql("execute", "CREATE TABLE IF NOT EXISTS t (v TEXT)"),
        ),
        invoke(
            "sql-write",
            "sql/main",
            "tinycloud.sql/write",
            sql("execute", "INSERT INTO t (v) VALUES ('a')"),
        ),
        invoke(
            "sql-read",
            "sql/main",
            "tinycloud.sql/read",
            sql("query", "SELECT v FROM t"),
        ),
        invoke(
            "capabilities-read",
            "capabilities/all",
            "tinycloud.capabilities/read",
            json!(""),
        ),
        Case {
            name: "signed-url",
            url: "/signed/kv".into(),
            body: Some(json!({
                "space": space,
                "path": "value",
                "ttlSeconds": 60,
                "contentHash": hex::encode(hash(b"value").as_ref()),
            })),
            resource: format!("{space}/kv/value"),
            action: "tinycloud.kv/get",
            facts: vec![],
        },
        Case {
            name: "hook-ticket",
            url: "/hooks/tickets".into(),
            body: Some(json!({
                "subscriptions": [{"space": space, "service": "kv", "pathPrefix": "value"}],
                "ttlSeconds": 60,
            })),
            resource: format!("{space}/hooks/kv"),
            action: "tinycloud.hooks/subscribe",
            facts: vec![],
        },
        Case {
            name: "hooks-list",
            url: format!("/hooks/webhooks?space={}&service=kv", escape(&space)),
            body: None,
            resource: format!("{space}/hooks/kv"),
            action: "tinycloud.hooks/list",
            facts: vec![],
        },
        Case {
            name: "account-query",
            url: "/delegation/query".into(),
            body: Some(json!({})),
            resource: format!("tinycloud:{account}:account/delegation"),
            action: "tinycloud.delegation/list",
            facts: vec![],
        },
    ];
    if cfg!(feature = "duckdb") {
        cases.push(invoke(
            "duckdb-schema",
            "duckdb/main",
            "tinycloud.duckdb/write",
            sql("execute", "CREATE TABLE IF NOT EXISTS t (v TEXT)"),
        ));
        cases.push(invoke(
            "duckdb-read",
            "duckdb/main",
            "tinycloud.duckdb/read",
            sql("query", "SELECT v FROM t"),
        ));
    }
    for (name, url) in [
        (
            "decrypt-direct",
            format!("/encryption/networks/{}/decrypt", escape(&network)),
        ),
        ("decrypt-invoke", "/invoke".to_string()),
    ] {
        cases.push(Case {
            name,
            url,
            body: Some(decrypt.clone()),
            resource: network.clone(),
            action: DECRYPT_ACTION,
            facts: vec![decrypt_facts.clone()],
        });
    }
    let mut caps: Caps = cases
        .iter()
        .map(|case| (case.resource.clone(), case.action))
        .collect();
    caps.sort();
    caps.dedup();
    let requests = Requests {
        client: &client,
        node,
        cases,
    };

    // The owner's grant has a signed start; the two below it have none.
    let did = |seed| setup::key_for_seed(seed).1;
    let end = base + 50 * MINUTE;
    let session = register(&client, &owner_grant(&did(SESSION), &caps, base)?).await?;
    let child = |start| {
        ucan(
            SESSION,
            &did(MIDDLE),
            &caps,
            Some(session),
            start,
            end,
            vec![],
        )
    };
    let middle = register(&client, &child(None)?).await?;
    let holder = register(
        &client,
        &ucan(MIDDLE, &did(HOLDER), &caps, Some(middle), None, end, vec![])?,
    )
    .await?;
    // Straight under the owner's grant: a two-level chain.
    let direct = register(
        &client,
        &ucan(
            SESSION,
            &did(HOLDER),
            &caps,
            Some(session),
            None,
            end,
            vec![],
        )?,
    )
    .await?;

    // A signed start before the parent's is refused, one at the parent's not.
    let (status, body, _) = post_grant(&client, &child(Some(base - 1))?).await?;
    ensure!(
        status == Status::Unauthorized,
        "a start before the parent's: {status}: {body}"
    );
    register(&client, &child(Some(base))?).await?;

    requests.check(holder, true, "started").await?;
    requests.check(direct, true, "started, two levels").await?;

    if cache {
        return exercise_cached(&requests, &caps).await;
    }
    // A stored start does not change, so the cache keeps it. Only a node
    // without one sees a start that is moved by hand.
    let stats = db.auth_graph_cache_stats();
    ensure!(
        !stats.enabled && stats.hits + stats.misses == 0,
        "{stats:?}"
    );
    let ahead = now() + 10 * MINUTE;
    for (name, id, stored) in [
        ("owner's grant ahead", session, Some(base)),
        ("middle grant ahead", middle, None),
        ("own start ahead", holder, None),
    ] {
        set_start(&client, id, Some(ahead)).await?;
        requests.check(holder, false, name).await?;
        // The two-level chain holds only the owner's grant and its own.
        requests.check(direct, id != session, name).await?;
        if id == session {
            // Nor does a chain that has not started take a new child.
            // The middle grant shows no start of its own.
            let below = ucan(MIDDLE, &did(HOLDER), &caps, Some(middle), None, end, vec![])?;
            for grant in [child(None)?, child(Some(ahead))?, below] {
                let (status, body, _) = post_grant(&client, &grant).await?;
                ensure!(
                    status == Status::Unauthorized,
                    "{name}: a new child: {status}: {body}"
                );
            }
        }
        set_start(&client, id, stored).await?;
        requests.check(holder, true, name).await?;
        requests.check(direct, true, name).await?;
    }

    // The latest start counts, wherever it is.
    set_start(&client, session, Some(ahead)).await?;
    set_start(&client, holder, Some(base)).await?;
    requests
        .check(holder, false, "own start earlier than the inherited one")
        .await?;
    Ok(())
}

/// Chains with a start a few seconds ahead, stored as from a peer. Every
/// request is refused before the start, with the chain read from the database
/// and then from the cache, and served from the same cache after it.
async fn exercise_cached(requests: &Requests<'_>, caps: &[(String, &str)]) -> Result<()> {
    let client = requests.client;
    let db = client.rocket().state::<tinycloud::TinyCloud>().unwrap();
    let did = |seed| setup::key_for_seed(seed).1;
    let past = now() - MINUTE;
    let start = now() + 20;
    let end = past + 50 * MINUTE;
    let store = |token: String| async move {
        let event =
            tinycloud_core::events::Delegation::from_header_ser::<TinyCloudDelegation>(&token)
                .map_err(|error| anyhow::anyhow!("{error:?}"))?;
        db.apply_replicated_delegation(event.serialized_bytes())
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        anyhow::Ok(hash(event.serialized_bytes()))
    };
    let mut chains = Vec::new();
    for (name, top, middle, own) in [
        ("owner's grant ahead", start, None, None),
        ("middle grant ahead", past, Some(start), None),
        ("own start ahead", past, None, Some(start)),
        (
            "own start before the inherited one",
            start,
            None,
            Some(past),
        ),
    ] {
        let session = store(owner_grant(&did(SESSION), caps, top)?).await?;
        let grant = |seed, audience: u8, proof, start| {
            ucan(seed, &did(audience), caps, Some(proof), start, end, vec![])
        };
        let middle = store(grant(SESSION, MIDDLE, session, middle)?).await?;
        let holder = store(grant(MIDDLE, HOLDER, middle, own)?).await?;
        chains.push((name, holder));
    }

    for pass in ["cold", "warm"] {
        let before = db.auth_graph_cache_stats();
        for (name, holder) in &chains {
            requests
                .check(*holder, false, &format!("{name}, {pass}"))
                .await?;
        }
        let after = db.auth_graph_cache_stats();
        ensure!(after.hits > before.hits, "{pass}: {before:?} {after:?}");
        ensure!(
            (after.misses > before.misses) == (pass == "cold"),
            "{pass}: {before:?} {after:?}"
        );
    }
    ensure!(now() < start, "the start came before the last refusal");

    while now() < start {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let before = db.auth_graph_cache_stats();
    for (name, holder) in &chains {
        requests
            .check(*holder, true, &format!("{name}, started"))
            .await?;
    }
    let after = db.auth_graph_cache_stats();
    ensure!(
        after.hits > before.hits && after.misses == before.misses,
        "started: {before:?} {after:?}"
    );
    Ok(())
}

#[tokio::test]
async fn sqlite_chain_start_reaches_every_http_entrypoint() -> Result<()> {
    sqlite(false).await
}

#[tokio::test]
async fn sqlite_cached_chain_start_reaches_every_http_entrypoint() -> Result<()> {
    sqlite(true).await
}

async fn sqlite(cache: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite:{}?mode=rwc", dir.path().join("start.db").display());
    exercise(&url, cache).await
}

#[tokio::test]
async fn postgres_chain_start_reaches_every_http_entrypoint() -> Result<()> {
    postgres("postgres_chain_start_reaches_every_http_entrypoint", false).await
}

#[tokio::test]
async fn postgres_cached_chain_start_reaches_every_http_entrypoint() -> Result<()> {
    postgres(
        "postgres_cached_chain_start_reaches_every_http_entrypoint",
        true,
    )
    .await
}

async fn postgres(test: &str, cache: bool) -> Result<()> {
    let Some(url) = common::postgres_test_url(test) else {
        return Ok(());
    };
    use tinycloud_core::sea_orm::{Database, DatabaseBackend};
    let admin = Database::connect(&url).await?;
    let schema = format!("chain_start_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute(Statement::from_string(
            DatabaseBackend::Postgres,
            format!("CREATE SCHEMA {schema}"),
        ))
        .await?;
    let mut scoped = reqwest::Url::parse(&url)?;
    scoped
        .query_pairs_mut()
        .append_pair("options", &format!("-c search_path={schema}"));
    let result = exercise(scoped.as_str(), cache).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    result
}
