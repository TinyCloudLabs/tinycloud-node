//! Real loopback HTTP and scheduler; no renewal rows or stamps are seeded.
#![cfg(feature = "renewal-test-clock")]
mod common;

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tinycloud_auth::{
    resolver::DID_METHODS,
    resource::SpaceId,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::{hash::hash, keys::StaticSecret};

struct Node(Child);
impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn token(
    key: &JWK,
    audience: &str,
    resource: &str,
    ability: &str,
    start: i64,
    end: i64,
) -> Result<String> {
    let did = DID_METHODS
        .generate(key, "key")
        .context("owner DID")?
        .to_string();
    let method = format!("{did}#{}", did.rsplit(':').next().unwrap());
    let mut caps = Capabilities::<Value>::new();
    caps.with_action(resource.parse()?, ability.parse()?, [BTreeMap::new()]);
    Ok(Payload::<Value> {
        issuer: method.parse()?,
        audience: audience.parse()?,
        not_before: Some(NumericDate::try_from_seconds(start as f64)?),
        expiration: NumericDate::try_from_seconds(end as f64)?,
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        facts: None,
        proof: vec![],
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, key)?
    .encode()?)
}

fn advance(path: &std::path::Path, now: i64) -> Result<()> {
    let next = path.with_extension("next");
    std::fs::write(&next, now.to_string())?;
    std::fs::rename(next, path)?;
    Ok(())
}

async fn exercise(database: Option<&str>) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let clock = dir.path().join("clock");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    advance(&clock, now)?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    let data = dir.path().join("data");
    let url = database
        .map(str::to_owned)
        .unwrap_or_else(|| format!("sqlite:{}", data.join("caps.db").display()));
    let config = dir.path().join("tinycloud.toml");
    std::fs::write(
        &config,
        format!(
            r#"[default]
address = "127.0.0.1"
port = {port}
[default.telemetry]
enabled = false
[default.storage]
datadir = {data:?}
database = {url:?}
[default.keys]
type = "static"
secret = "{}"
"#,
            base64::encode_config([0x42; 32], base64::URL_SAFE_NO_PAD)
        ),
    )?;
    let log = std::fs::File::create(dir.path().join("node.log"))?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_tinycloud-node"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("TINYCLOUD_")
            || name.to_string_lossy().starts_with("ROCKET_")
        {
            command.env_remove(name);
        }
    }
    let mut node = Node(
        command
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("TINYCLOUD_CONFIG_FILE", &config)
            .env("TINYCLOUD_RENEWAL_TEST_CLOCK", &clock)
            .env("ROCKET_LOG_LEVEL", "off")
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn()?,
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;
    let base = format!("http://127.0.0.1:{port}");
    let secret = StaticSecret::new(vec![0x42; 32]).unwrap();
    let ready = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(exit) = node.0.try_wait()? {
            anyhow::bail!(
                "node exited {exit}: {}",
                std::fs::read_to_string(dir.path().join("node.log"))?
            );
        }
        if let Ok(response) = client
            .get(format!("{base}/.well-known/tinycloud/node-keys"))
            .send()
            .await
        {
            let keys: Value = response.error_for_status()?.json().await?;
            ensure!(
                keys["nodeDid"] == secret.node_did(),
                "unexpected node identity"
            );
            ensure!(
                keys["renewerDid"] == secret.renewal_did(),
                "unexpected renewer identity"
            );
            ensure!(keys["renewerEpoch"] == 1, "unexpected renewer epoch");
            break;
        }
        ensure!(
            tokio::time::Instant::now() < ready,
            "node readiness timed out"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let key = JWK::generate_ed25519()?;
    let owner = DID_METHODS
        .generate(&key, "key")
        .context("owner DID")?
        .to_string();
    let holder_key = JWK::generate_ed25519()?;
    let holder = DID_METHODS
        .generate(&holder_key, "key")
        .context("holder DID")?
        .to_string();
    let space: SpaceId = format!(
        "tinycloud:{}:scheduler",
        owner.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let resource = space
        .to_resource("kv".parse()?, Some("test".parse()?), None, None)
        .to_string();
    let original = token(
        &key,
        &holder,
        &resource,
        "tinycloud.kv/get",
        now - 1,
        now + 120,
    )?;
    let cid = hash(original.as_bytes()).to_cid(0x55).to_string();
    let lease = token(
        &key,
        &secret.renewal_did(),
        &format!("urn:cid:{cid}"),
        "tinycloud.delegation/renew",
        now - 1,
        now + 240,
    )?;
    let lease_cid = hash(lease.as_bytes()).to_cid(0x55).to_string();
    for signed in [original, lease] {
        let response = client
            .post(format!("{base}/delegate"))
            .header("Authorization", signed)
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "registration {status}: {body}");
    }
    let status = || async {
        let auth = token(
            &holder_key,
            &secret.node_did(),
            &format!("urn:cid:{cid}"),
            "tinycloud.delegation/status",
            now - 1,
            now + 3600,
        )?;
        let response = client
            .post(format!("{base}/delegation/status"))
            .header("Authorization", auth)
            .json(&json!({"cid": cid}))
            .send()
            .await?;
        let code = response.status();
        let body = response.text().await?;
        ensure!(code.is_success(), "status {code}: {body}");
        Ok::<Value, anyhow::Error>(serde_json::from_str(&body)?)
    };
    let initial = status().await?;
    ensure!(
        initial["renewal_history"]
            .as_array()
            .context("history")?
            .is_empty(),
        "unexpected initial stamp: {initial}"
    );
    advance(&clock, now + 75)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let renewed = loop {
        let value = status().await?;
        if !value["renewal_history"]
            .as_array()
            .context("history")?
            .is_empty()
        {
            break value;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "scheduler did not admit stamp: {value}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    ensure!(
        renewed["effective_expiry"] == now + 196,
        "incorrect signed-period extension: {renewed}"
    );
    let stamp = &renewed["renewal_history"][0];
    let bytes = base64::decode_config(
        stamp["signed_bytes"].as_str().context("stamp bytes")?,
        base64::URL_SAFE_NO_PAD,
    )?;
    let signature = base64::decode_config(
        stamp["signature"].as_str().context("stamp signature")?,
        base64::URL_SAFE_NO_PAD,
    )?;
    let public = ed25519_dalek::SigningKey::from_bytes(
        &secret.derive_key(tinycloud_core::renewal::RENEWER_KEY_CONTEXT),
    )
    .verifying_key()
    .to_bytes();
    tinycloud_core::renewal::verify_stamp_signature(&bytes, &signature, &public)?;
    ensure!(
        hash(&bytes).to_cid(0x55).to_string() == stamp["cid"],
        "stamp CID mismatch"
    );
    advance(&clock, now + 122)?;
    let past_original = status().await?;
    ensure!(
        past_original["status"] == "active",
        "original did not survive signed expiry: {past_original}"
    );
    ensure!(
        past_original["effective_expiry"] == renewed["effective_expiry"],
        "unexpected extension before due threshold"
    );
    // At the next due threshold, the signed lease end caps the new stamp.
    advance(&clock, now + 150)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let capped = loop {
        let value = status().await?;
        if value["renewal_history"]
            .as_array()
            .context("history")?
            .len()
            >= 2
        {
            break value;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "second scheduler stamp missing: {value}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    ensure!(
        capped["effective_expiry"] == now + 240,
        "lease did not cap stamp: {capped}"
    );
    ensure!(
        capped["status"] == "active",
        "holder authority is not active: {capped}"
    );
    // Stamp `generation` is the lease's issuance generation, constant across
    // every stamp of one lease (renewal-stamp-v1.md); a verifier must not
    // require it to increase (TC-3997).
    let generations = capped["renewal_history"]
        .as_array()
        .context("history")?
        .iter()
        .map(|stamp| stamp["generation"].as_u64())
        .collect::<Vec<_>>();
    ensure!(
        generations.len() >= 2 && generations == vec![Some(1); generations.len()],
        "stamp generations of one lease differ: {capped}"
    );
    if let Some(directory) = std::env::var_os("TINYCLOUD_HISTORY_SDK_FIXTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory)?;
        let fixture = json!({
            "input": {"originalCid": cid, "leaseCid": lease_cid, "leaseExpiresAt": now + 240,
                "now": now + 150, "history": capped["renewal_history"],
                "nodeIdentity": {"nodeDid": secret.node_did(), "renewerDid": secret.renewal_did(),
                    "renewerPublicKey": base64::encode_config(public, base64::URL_SAFE_NO_PAD), "renewerEpoch": 1}},
            "originalSignedExpiry": now + 120, "expectedExpiry": capped["effective_expiry"]
        });
        let backend = if database.is_some() {
            "postgres"
        } else {
            "sqlite"
        };
        std::fs::write(
            directory.join(format!("{backend}.json")),
            serde_json::to_vec_pretty(&fixture)?,
        )?;
    }
    advance(&clock, now + 241)?;
    // Give the running scheduler another interval after the lease boundary.
    tokio::time::sleep(Duration::from_millis(75)).await;
    let expired = status().await?;
    ensure!(
        expired["status"] == "expired",
        "lease expiry did not end authority: {expired}"
    );
    ensure!(
        expired["renewal_history"] == capped["renewal_history"],
        "scheduler renewed expired lease"
    );
    Ok(())
}

#[tokio::test]
async fn scheduler_renews_over_http_then_lease_expires() -> Result<()> {
    exercise(None).await?;
    eprintln!("renewal scheduler: SQLite HTTP, signed extension, lease cap and expiry PASS");
    if let Some(url) = common::postgres_test_url("scheduler_renews_over_http_then_lease_expires") {
        use tinycloud_core::sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};
        let admin = Database::connect(&url).await?;
        let version = admin
            .query_one(Statement::from_string(
                DatabaseBackend::Postgres,
                "SHOW server_version_num",
            ))
            .await?
            .context("PG version")?
            .try_get::<String>("", "server_version_num")?;
        ensure!(
            version.starts_with("16"),
            "harness requires PostgreSQL 16, got {version}"
        );
        let schema = format!("renewal_scheduler_{}", uuid::Uuid::new_v4().simple());
        admin
            .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
            .await?;
        let mut isolated = reqwest::Url::parse(&url)?;
        isolated
            .query_pairs_mut()
            .append_pair("options", &format!("-c search_path={schema}"));
        let result = exercise(Some(isolated.as_str())).await;
        admin
            .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        result?;
        eprintln!("renewal scheduler: PostgreSQL {version} HTTP, signed extension, lease cap and expiry PASS");
    }
    Ok(())
}

// TC-3522: a scheduler tick that reaches a revoked lease, original or
// ancestor issues no stamp, while an un-revoked sibling on the same node is
// renewed by the same tick (the positive control).

/// The delegation a revoke-then-tick case revokes.
#[derive(Clone, Copy, Debug)]
enum Revoked {
    Lease,
    Original,
    Ancestor,
}

fn key_did(key: &JWK) -> Result<String> {
    Ok(DID_METHODS.generate(key, "key").context("DID")?.to_string())
}

/// `token` with one proof CID, for an original delegated through a parent.
fn token_with_proof(
    key: &JWK,
    audience: &str,
    resource: &str,
    ability: &str,
    start: i64,
    end: i64,
    proof: &str,
) -> Result<String> {
    let did = key_did(key)?;
    let method = format!("{did}#{}", did.rsplit(':').next().unwrap());
    let mut caps = Capabilities::<Value>::new();
    caps.with_action(resource.parse()?, ability.parse()?, [BTreeMap::new()]);
    Ok(Payload::<Value> {
        issuer: method.parse()?,
        audience: audience.parse()?,
        not_before: Some(NumericDate::try_from_seconds(start as f64)?),
        expiration: NumericDate::try_from_seconds(end as f64)?,
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        facts: None,
        proof: vec![proof.parse()?],
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, key)?
    .encode()?)
}

/// An original with a registered renewal lease, plus its optional parent.
struct Renewable {
    /// Signs the original and its lease.
    issuer: JWK,
    holder: JWK,
    cid: String,
    lease_cid: String,
    parent_cid: Option<String>,
}

/// A running node on the test clock. `_node` drops (and is killed) before `_dir`.
struct Harness {
    _node: Node,
    _dir: tempfile::TempDir,
    clock: std::path::PathBuf,
    client: reqwest::Client,
    base: String,
    secret: StaticSecret,
    now: i64,
}

impl Harness {
    async fn start(database: Option<&str>) -> Result<Self> {
        Self::start_behind(database, 0).await
    }

    /// [`Self::start`] with the test clock `lag` seconds behind the real one.
    async fn start_behind(database: Option<&str>, lag: i64) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let clock = dir.path().join("clock");
        let now = time::OffsetDateTime::now_utc().unix_timestamp() - lag;
        advance(&clock, now)?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        let data = dir.path().join("data");
        let url = database
            .map(str::to_owned)
            .unwrap_or_else(|| format!("sqlite:{}", data.join("caps.db").display()));
        let config = dir.path().join("tinycloud.toml");
        std::fs::write(
            &config,
            format!(
                r#"[default]
address = "127.0.0.1"
port = {port}
[default.telemetry]
enabled = false
[default.storage]
datadir = {data:?}
database = {url:?}
[default.keys]
type = "static"
secret = "{}"
"#,
                base64::encode_config([0x42; 32], base64::URL_SAFE_NO_PAD)
            ),
        )?;
        let log = std::fs::File::create(dir.path().join("node.log"))?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_tinycloud-node"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("TINYCLOUD_")
                || name.to_string_lossy().starts_with("ROCKET_")
            {
                command.env_remove(name);
            }
        }
        let mut node = Node(
            command
                .current_dir(dir.path())
                .env("HOME", dir.path())
                .env("TINYCLOUD_CONFIG_FILE", &config)
                .env("TINYCLOUD_RENEWAL_TEST_CLOCK", &clock)
                .env("ROCKET_LOG_LEVEL", "off")
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .spawn()?,
        );
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?;
        let base = format!("http://127.0.0.1:{port}");
        let ready = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(exit) = node.0.try_wait()? {
                anyhow::bail!(
                    "node exited {exit}: {}",
                    std::fs::read_to_string(dir.path().join("node.log"))?
                );
            }
            if let Ok(response) = client
                .get(format!("{base}/.well-known/tinycloud/node-keys"))
                .send()
                .await
            {
                response.error_for_status()?;
                break;
            }
            ensure!(
                tokio::time::Instant::now() < ready,
                "node readiness timed out"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(Self {
            _node: node,
            _dir: dir,
            clock,
            client,
            base,
            secret: StaticSecret::new(vec![0x42; 32]).unwrap(),
            now,
        })
    }

    async fn post(&self, path: &str, signed: String) -> Result<()> {
        let response = self
            .client
            .post(format!("{}{path}", self.base))
            .header("Authorization", signed)
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        ensure!(status.is_success(), "{path} {status}: {body}");
        Ok(())
    }

    async fn register(&self, signed: String) -> Result<String> {
        let cid = hash(signed.as_bytes()).to_cid(0x55).to_string();
        self.post("/delegate", signed).await?;
        Ok(cid)
    }

    /// Registers an original (`now - 1` to `now + 120`) and its renewal lease
    /// (to `now + 240`), as `exercise` does. `chained` delegates the original
    /// from a fresh key through a parent the owner issued to that key.
    async fn renewable(&self, owner: &JWK, resource: &str, chained: bool) -> Result<Renewable> {
        let now = self.now;
        let (issuer, parent_cid) = if chained {
            let issuer = JWK::generate_ed25519()?;
            let parent = token(
                owner,
                &key_did(&issuer)?,
                resource,
                "tinycloud.kv/get",
                now - 1,
                now + 3600,
            )?;
            (issuer, Some(self.register(parent).await?))
        } else {
            (owner.clone(), None)
        };
        self.renewable_from(issuer, parent_cid, resource).await
    }

    /// The original and lease of [`Self::renewable`], signed by `issuer` under
    /// an already registered parent, if any.
    async fn renewable_from(
        &self,
        issuer: JWK,
        parent_cid: Option<String>,
        resource: &str,
    ) -> Result<Renewable> {
        let now = self.now;
        let holder = JWK::generate_ed25519()?;
        let holder_did = key_did(&holder)?;
        let original = match &parent_cid {
            Some(parent) => token_with_proof(
                &issuer,
                &holder_did,
                resource,
                "tinycloud.kv/get",
                now - 1,
                now + 120,
                parent,
            )?,
            None => token(
                &issuer,
                &holder_did,
                resource,
                "tinycloud.kv/get",
                now - 1,
                now + 120,
            )?,
        };
        let cid = self.register(original).await?;
        let lease = token(
            &issuer,
            &self.secret.renewal_did(),
            &format!("urn:cid:{cid}"),
            "tinycloud.delegation/renew",
            now - 1,
            now + 240,
        )?;
        let lease_cid = self.register(lease).await?;
        Ok(Renewable {
            issuer,
            holder,
            cid,
            lease_cid,
            parent_cid,
        })
    }

    async fn revoke(&self, issuer: &JWK, cid: &str) -> Result<()> {
        let now = self.now;
        let auth = token(
            issuer,
            &self.secret.node_did(),
            &format!("urn:cid:{cid}"),
            "tinycloud.delegation/revoke",
            now - 1,
            now + 600,
        )?;
        self.post("/revoke", auth).await
    }

    async fn status(&self, original: &Renewable) -> Result<Value> {
        let now = self.now;
        let auth = token(
            &original.holder,
            &self.secret.node_did(),
            &format!("urn:cid:{}", original.cid),
            "tinycloud.delegation/status",
            now - 1,
            now + 3600,
        )?;
        let response = self
            .client
            .post(format!("{}/delegation/status", self.base))
            .header("Authorization", auth)
            .json(&json!({"cid": original.cid}))
            .send()
            .await?;
        let code = response.status();
        let body = response.text().await?;
        ensure!(code.is_success(), "status {code}: {body}");
        Ok(serde_json::from_str(&body)?)
    }
}

fn stamps(status: &Value) -> Result<usize> {
    Ok(status["renewal_history"]
        .as_array()
        .context("history")?
        .len())
}

async fn revoke_then_tick(database: Option<&str>, revoked: Revoked) -> Result<()> {
    let h = Harness::start(database).await?;
    let now = h.now;
    let owner = JWK::generate_ed25519()?;
    let space: SpaceId = format!(
        "tinycloud:{}:scheduler",
        key_did(&owner)?.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let resource = space
        .to_resource("kv".parse()?, Some("test".parse()?), None, None)
        .to_string();
    // Same shape for both, so the control shows this setup renews when not revoked.
    let chained = matches!(revoked, Revoked::Ancestor);
    let target = h.renewable(&owner, &resource, chained).await?;
    let control = h.renewable(&owner, &resource, chained).await?;
    for original in [&target, &control] {
        let initial = h.status(original).await?;
        ensure!(
            stamps(&initial)? == 0,
            "unexpected initial stamp: {initial}"
        );
        ensure!(
            initial["effective_expiry"] == now + 120,
            "unexpected initial effective end: {initial}"
        );
    }
    match revoked {
        Revoked::Lease => h.revoke(&target.issuer, &target.lease_cid).await?,
        Revoked::Original => h.revoke(&target.issuer, &target.cid).await?,
        Revoked::Ancestor => {
            let parent = target.parent_cid.as_deref().context("parent")?;
            h.revoke(&owner, parent).await?
        }
    }
    let before = h.status(&target).await?;
    ensure!(
        stamps(&before)? == 0,
        "stamp before the renewal point: {before}"
    );
    // Past the renewal point of both originals: the next tick is due for each.
    advance(&h.clock, now + 75)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let renewed = loop {
        let value = h.status(&control).await?;
        if stamps(&value)? > 0 {
            break value;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "scheduler did not renew the un-revoked control: {value}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    ensure!(
        renewed["effective_expiry"] == now + 196,
        "control not extended by one signed period: {renewed}"
    );
    // Let the pass that renewed the control finish and several more run at
    // the advanced clock; each of them also reached the revoked target.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let after = h.status(&target).await?;
    ensure!(
        stamps(&after)? == 0,
        "scheduler stamped after {revoked:?} revocation: {after}"
    );
    ensure!(
        after["effective_expiry"] == before["effective_expiry"],
        "{revoked:?} revocation: effective end moved from {before} to {after}"
    );
    Ok(())
}

/// Runs a case on SQLite, then on an isolated PostgreSQL 16 schema when
/// configured, as `scheduler_renews_over_http_then_lease_expires` does.
async fn revoke_then_tick_all(test: &str, revoked: Revoked) -> Result<()> {
    revoke_then_tick(None, revoked).await?;
    if let Some(url) = common::postgres_test_url(test) {
        use tinycloud_core::sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};
        let admin = Database::connect(&url).await?;
        let version = admin
            .query_one(Statement::from_string(
                DatabaseBackend::Postgres,
                "SHOW server_version_num",
            ))
            .await?
            .context("PG version")?
            .try_get::<String>("", "server_version_num")?;
        ensure!(
            version.starts_with("16"),
            "harness requires PostgreSQL 16, got {version}"
        );
        let schema = format!("renewal_revoke_tick_{}", uuid::Uuid::new_v4().simple());
        admin
            .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
            .await?;
        let mut isolated = reqwest::Url::parse(&url)?;
        isolated
            .query_pairs_mut()
            .append_pair("options", &format!("-c search_path={schema}"));
        let result = revoke_then_tick(Some(isolated.as_str()), revoked).await;
        admin
            .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        result?;
    }
    Ok(())
}

#[tokio::test]
async fn scheduler_issues_no_stamp_after_lease_revocation() -> Result<()> {
    revoke_then_tick_all(
        "scheduler_issues_no_stamp_after_lease_revocation",
        Revoked::Lease,
    )
    .await
}

#[tokio::test]
async fn scheduler_issues_no_stamp_after_original_revocation() -> Result<()> {
    revoke_then_tick_all(
        "scheduler_issues_no_stamp_after_original_revocation",
        Revoked::Original,
    )
    .await
}

#[tokio::test]
async fn scheduler_issues_no_stamp_after_ancestor_revocation() -> Result<()> {
    revoke_then_tick_all(
        "scheduler_issues_no_stamp_after_ancestor_revocation",
        Revoked::Ancestor,
    )
    .await
}

/// The `issued` query page `signer` sees for its own delegations: one
/// `tinycloud.delegation/list` capability on the signer's `.../delegation`
/// resource, signed for the node (TC-4046).
async fn issued_query_page(h: &Harness, signer: &JWK) -> Result<Value> {
    let issuer = key_did(signer)?;
    let auth = token(
        signer,
        &h.secret.node_did(),
        &format!(
            "tinycloud:{}:agent/delegation",
            issuer.strip_prefix("did:").unwrap()
        ),
        "tinycloud.delegation/list",
        h.now - 1,
        h.now + 3600,
    )?;
    query_page(h, auth, "issued").await
}

/// POST `/delegation/query` for one `direction`, authorized by `auth`.
async fn query_page(h: &Harness, auth: String, direction: &str) -> Result<Value> {
    let response = h
        .client
        .post(format!("{}/delegation/query", h.base))
        .header("Authorization", auth)
        .json(&json!({"direction": direction}))
        .send()
        .await?;
    let code = response.status();
    let body = response.text().await?;
    ensure!(code.is_success(), "query {code}: {body}");
    Ok(serde_json::from_str(&body)?)
}

/// The query record for `cid` in `page`.
fn query_record<'a>(page: &'a Value, cid: &str) -> Result<&'a Value> {
    page["items"]
        .as_array()
        .context("items")?
        .iter()
        .find(|item| item["cid"] == cid)
        .with_context(|| format!("no record for {cid}: {page}"))
}

async fn issued_query_status(h: &Harness, signer: &JWK, cid: &str) -> Result<String> {
    let page = issued_query_page(h, signer).await?;
    Ok(query_record(&page, cid)?["status"]
        .as_str()
        .context("status")?
        .to_string())
}

/// Advances the test clock to `at` and waits until `target` has `count` stamps.
async fn await_stamps(h: &Harness, target: &Renewable, at: i64, count: usize) -> Result<Value> {
    advance(&h.clock, at)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let value = h.status(target).await?;
        if stamps(&value)? >= count {
            return Ok(value);
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "scheduler did not admit stamp {count}: {value}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// A renewable grant owned by a fresh key: signed expiry `now + 120`, lease
/// end `now + 240`. Returns the owner, the grant and its resource.
async fn new_renewable(h: &Harness) -> Result<(JWK, Renewable, String)> {
    let owner = JWK::generate_ed25519()?;
    let space: SpaceId = format!(
        "tinycloud:{}:scheduler",
        key_did(&owner)?.strip_prefix("did:").unwrap()
    )
    .parse()?;
    let resource = space
        .to_resource("kv".parse()?, Some("test".parse()?), None, None)
        .to_string();
    let target = h.renewable(&owner, &resource, false).await?;
    Ok((owner, target, resource))
}

/// Two scheduler stamps: to `now + 196`, then to the lease end `now + 240`.
/// The clock ends at `now + 150`.
async fn renew_twice(h: &Harness, target: &Renewable) -> Result<()> {
    let first = await_stamps(h, target, h.now + 75, 1).await?;
    ensure!(
        first["effective_expiry"] == h.now + 196,
        "unexpected first extension: {first}"
    );
    let second = await_stamps(h, target, h.now + 150, 2).await?;
    ensure!(
        second["effective_expiry"] == h.now + 240,
        "lease did not cap stamp: {second}"
    );
    Ok(())
}

/// `delegation/status` and the `issued` query must report `expected` for the
/// renewed grant, and `stale_expected` for the never-renewed control.
async fn assert_agree(
    h: &Harness,
    owner: &JWK,
    target: &Renewable,
    stale_cid: &str,
    expected: &str,
    stale_expected: &str,
) -> Result<()> {
    let status = h.status(target).await?;
    ensure!(
        status["status"] == expected,
        "status is not {expected}: {status}"
    );
    let record = issued_query_status(h, owner, &target.cid).await?;
    ensure!(
        record == expected,
        "query says {record}, status says {expected}"
    );
    let stale = issued_query_status(h, owner, stale_cid).await?;
    ensure!(
        stale == stale_expected,
        "never-renewed grant says {stale}, expected {stale_expected}"
    );
    Ok(())
}

/// POST `/invoke` as the holder with the renewed grant as the one proof.
async fn invoke_as_holder(
    h: &Harness,
    target: &Renewable,
    resource: &str,
) -> Result<(u16, String)> {
    let auth = token_with_proof(
        &target.holder,
        &h.secret.node_did(),
        resource,
        "tinycloud.kv/get",
        h.now - 1,
        h.now + 200,
        &target.cid,
    )?;
    let response = h
        .client
        .post(format!("{}/invoke", h.base))
        .header("Authorization", auth)
        .send()
        .await?;
    let code = response.status().as_u16();
    Ok((code, response.text().await?))
}

/// TC-4046: `POST /delegation/query` must agree with `/delegation/status`
/// through a grant's whole renewal lifecycle: renewed past the original
/// signed expiry, past the lease end, and after revocation, while a
/// never-renewed grant that lapsed stays `expired`.
async fn query_status_parity(database: Option<&str>) -> Result<()> {
    let h = Harness::start(database).await?;
    let (owner, target, resource) = new_renewable(&h).await?;
    // A never-renewed grant the owner issued; it lapses at `now + 60`, before
    // the clock reaches `now + 122`.
    let stale = token(
        &owner,
        &key_did(&target.holder)?,
        &resource,
        "tinycloud.kv/get",
        h.now - 1,
        h.now + 60,
    )?;
    let stale_cid = h.register(stale).await?;
    renew_twice(&h, &target).await?;
    // Past the ORIGINAL signed expiry (now + 120): the clock is now +150,
    // after two stamps; both routes must say `active`.
    assert_agree(&h, &owner, &target, &stale_cid, "active", "expired").await?;
    // Past the lease end (now + 240): renewal can no longer hold it open.
    advance(&h.clock, h.now + 241)?;
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_agree(&h, &owner, &target, &stale_cid, "expired", "expired").await?;
    // Revocation: both routes agree on `revoked`.
    h.revoke(&target.issuer, &target.cid).await?;
    assert_agree(&h, &owner, &target, &stale_cid, "revoked", "expired").await?;
    Ok(())
}

/// `/revoke` still accepts a renewed grant whose signed expiry has passed;
/// afterwards both routes read `revoked` and the holder is refused.
async fn revoke_after_original_expiry(database: Option<&str>) -> Result<()> {
    let h = Harness::start(database).await?;
    let (owner, target, resource) = new_renewable(&h).await?;
    renew_twice(&h, &target).await?;
    // `renew_twice` leaves the clock at now + 150, past the signed expiry.
    let live = h.status(&target).await?;
    ensure!(
        live["status"] == "active",
        "renewed grant not active: {live}"
    );
    let (before_code, before_body) = invoke_as_holder(&h, &target, &resource).await?;
    ensure!(
        before_code == 404,
        "renewed authority did not reach the missing-key lookup: {before_code} {before_body}"
    );
    h.revoke(&target.issuer, &target.cid).await?;
    let status = h.status(&target).await?;
    ensure!(
        status["status"] == "revoked",
        "status not revoked: {status}"
    );
    ensure!(
        issued_query_status(&h, &owner, &target.cid).await? == "revoked",
        "query not revoked"
    );
    let (after_code, after_body) = invoke_as_holder(&h, &target, &resource).await?;
    ensure!(
        after_code == 401 && after_body.to_ascii_lowercase().contains("revoked"),
        "revoked authority was not refused: {after_code} {after_body}"
    );
    Ok(())
}

/// The query's JSON key sets are unchanged: no new field, and `expiresAt`
/// carries the renewed end of a renewed grant (TC-4848).
async fn query_json_key_sets(database: Option<&str>) -> Result<()> {
    let h = Harness::start(database).await?;
    let (owner, target, _) = new_renewable(&h).await?;
    renew_twice(&h, &target).await?;
    // `renew_twice` leaves the clock past the signed expiry.
    let keys = |value: &Value| -> Vec<String> {
        value
            .as_object()
            .expect("JSON object")
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let sorted = |names: &[&str]| -> Vec<String> {
        let mut names = names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    let page = issued_query_page(&h, &owner).await?;
    ensure!(
        keys(&page) == sorted(&["items", "schemaVersion"]),
        "page keys changed: {page}"
    );
    let record = query_record(&page, &target.cid)?;
    ensure!(record["status"] == "active", "not active: {record}");
    let active_keys = [
        "cid",
        "delegateDid",
        "delegatorDid",
        "direction",
        "expiresAt",
        "issuedAt",
        "notBefore",
        "parents",
        "resources",
        "status",
    ];
    ensure!(
        keys(record) == sorted(&active_keys),
        "active record keys changed: {record}"
    );
    ensure!(
        listed_end(record)? == h.now + 240,
        "expiresAt is not the renewed end: {record}"
    );
    h.revoke(&target.issuer, &target.cid).await?;
    let page = issued_query_page(&h, &owner).await?;
    let record = query_record(&page, &target.cid)?;
    let mut revoked_keys = active_keys.to_vec();
    revoked_keys.extend(["revokedAt", "revokedBy"]);
    ensure!(
        keys(record) == sorted(&revoked_keys),
        "revoked record keys changed: {record}"
    );
    Ok(())
}

/// A query record's `expiresAt` in Unix seconds.
fn listed_end(record: &Value) -> Result<i64> {
    Ok(time::OffsetDateTime::parse(
        record["expiresAt"].as_str().context("expiresAt")?,
        &time::format_description::well_known::Rfc3339,
    )?
    .unix_timestamp())
}

/// A `did:pkh` account: `granted` queries answer only for one.
struct Wallet {
    key: JWK,
    did: String,
}

impl Wallet {
    fn new() -> Result<Self> {
        let mut key = JWK::generate_secp256k1();
        key.algorithm = Some(Algorithm::ES256KR);
        let did = DID_METHODS
            .generate(&key, "pkh:eip155")
            .context("wallet DID")?
            .to_string();
        Ok(Self { key, did })
    }

    fn resource(&self, path: &str) -> String {
        format!(
            "tinycloud:{}:{path}",
            self.did.strip_prefix("did:").unwrap()
        )
    }

    /// `(resource, ability)` pairs signed for `audience` until `end`.
    fn token(
        &self,
        audience: &str,
        grants: &[(&str, &str)],
        start: i64,
        end: i64,
    ) -> Result<String> {
        let mut caps = Capabilities::<Value>::new();
        for (resource, ability) in grants {
            caps.with_action(resource.parse()?, ability.parse()?, [BTreeMap::new()]);
        }
        Ok(Payload::<Value> {
            issuer: format!("{}#blockchainAccountId", self.did).parse()?,
            audience: audience.parse()?,
            not_before: Some(NumericDate::try_from_seconds(start as f64)?),
            expiration: NumericDate::try_from_seconds(end as f64)?,
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts: None,
            proof: vec![],
            attenuation: caps,
        }
        .sign(Algorithm::ES256KR, &self.key)?
        .encode()?)
    }
}

/// TC-4848: `expiresAt` in both the `issued` and the `granted` page is the
/// renewed end while renewal holds a grant open, and the signed end otherwise.
async fn query_lists_renewed_end(database: Option<&str>) -> Result<()> {
    let h = Harness::start(database).await?;
    let wallet = Wallet::new()?;
    let session = JWK::generate_ed25519()?;
    let kv = wallet.resource("scheduler/kv/test");
    let list = wallet.resource("account/delegation");
    // The wallet's session key issues the grants, so the same rows are
    // `issued` for the key and `granted` for the wallet's account.
    let parent = wallet.token(
        &key_did(&session)?,
        &[
            (&kv, "tinycloud.kv/get"),
            (&list, "tinycloud.delegation/list"),
        ],
        h.now - 1,
        h.now + 3600,
    )?;
    let parent = h.register(parent).await?;
    let renewed = h
        .renewable_from(session.clone(), Some(parent.clone()), &kv)
        .await?;
    let revoked = h
        .renewable_from(session.clone(), Some(parent.clone()), &kv)
        .await?;
    // The same signed end, without a lease.
    let control = token_with_proof(
        &session,
        &key_did(&renewed.holder)?,
        &kv,
        "tinycloud.kv/get",
        h.now - 1,
        h.now + 120,
        &parent,
    )?;
    let control = h.register(control).await?;

    // Each `(cid, status, end)` must read the same in both directions.
    let check = |step: &'static str, expected: [(String, &'static str, i64); 3]| {
        let (h, wallet, session, list) = (&h, &wallet, &session, &list);
        async move {
            let auth = wallet.token(
                &h.secret.node_did(),
                &[(list, "tinycloud.delegation/list")],
                h.now - 1,
                h.now + 3600,
            )?;
            for (direction, page) in [
                ("issued", issued_query_page(h, session).await?),
                ("granted", query_page(h, auth, "granted").await?),
            ] {
                for (cid, status, end) in &expected {
                    let record = query_record(&page, cid)?;
                    ensure!(
                        record["status"] == *status && listed_end(record)? == h.now + end,
                        "{step}, {direction}: expected {status} until now + {end}, now is {}: {record}",
                        h.now
                    );
                }
            }
            anyhow::Ok(())
        }
    };
    let rows = |renewed_row: (&'static str, i64),
                revoked_row: (&'static str, i64),
                control_row: (&'static str, i64)| {
        [
            (renewed.cid.clone(), renewed_row.0, renewed_row.1),
            (revoked.cid.clone(), revoked_row.0, revoked_row.1),
            (control.clone(), control_row.0, control_row.1),
        ]
    };

    check(
        "before renewal",
        rows(("active", 120), ("active", 120), ("active", 120)),
    )
    .await?;
    for (step, at, count, end, control_status) in [
        ("first stamp", 75, 1, 196, "active"),
        ("second stamp", 150, 2, 240, "expired"),
    ] {
        for target in [&renewed, &revoked] {
            let status = await_stamps(&h, target, h.now + at, count).await?;
            ensure!(
                status["effective_expiry"] == h.now + end,
                "{step}: {status}"
            );
        }
        check(
            step,
            rows(("active", end), ("active", end), (control_status, 120)),
        )
        .await?;
    }
    h.revoke(&revoked.issuer, &revoked.cid).await?;
    check(
        "revoked while renewed",
        rows(("active", 240), ("revoked", 120), ("expired", 120)),
    )
    .await?;
    advance(&h.clock, h.now + 241)?;
    check(
        "after the lease end",
        rows(("expired", 120), ("revoked", 120), ("expired", 120)),
    )
    .await?;
    h.revoke(&renewed.issuer, &renewed.cid).await?;
    check(
        "revoked after the lease end",
        rows(("revoked", 120), ("revoked", 120), ("expired", 120)),
    )
    .await
}

/// `/delegation/status` of `cid`, asked by a party's key.
async fn status_as(h: &Harness, party: &JWK, cid: &str) -> Result<Value> {
    let auth = token(
        party,
        &h.secret.node_did(),
        &format!("urn:cid:{cid}"),
        "tinycloud.delegation/status",
        h.now - 1,
        h.now + 3600,
    )?;
    let response = h
        .client
        .post(format!("{}/delegation/status", h.base))
        .header("Authorization", auth)
        .json(&json!({"cid": cid}))
        .send()
        .await?;
    let code = response.status();
    let body = response.text().await?;
    ensure!(code.is_success(), "status {code}: {body}");
    Ok(serde_json::from_str(&body)?)
}

/// TC-4849: a child and a grandchild signed under a renewed parent list the
/// end `/delegation/status` reports, in every direction, also after the
/// parent's lease is revoked and its end moves back.
async fn query_lists_end_under_renewed_parent(database: Option<&str>) -> Result<()> {
    // `/delegate` reads the real clock, so the stamp must be due by it too
    // before a child is held to the parent's renewed end.
    let h = Harness::start_behind(database, 75).await?;
    let wallet = Wallet::new()?;
    let session = JWK::generate_ed25519()?;
    let kv = wallet.resource("scheduler/kv/test");
    let list = wallet.resource("account/delegation");
    let root = wallet.token(
        &key_did(&session)?,
        &[
            (&kv, "tinycloud.kv/get"),
            (&list, "tinycloud.delegation/list"),
        ],
        h.now - 1,
        h.now + 3600,
    )?;
    let root = h.register(root).await?;
    let parent = h.renewable_from(session.clone(), Some(root), &kv).await?;
    let renewed = await_stamps(&h, &parent, h.now + 75, 1).await?;
    ensure!(
        renewed["effective_expiry"] == h.now + 196,
        "parent not renewed: {renewed}"
    );
    // The parent's holder grants back to the wallet's session key, which
    // grants on: the account `received` the child and `granted` the grandchild.
    let child = token_with_proof(
        &parent.holder,
        &key_did(&session)?,
        &kv,
        "tinycloud.kv/get",
        h.now - 1,
        h.now + 190,
        &parent.cid,
    )?;
    let child = h.register(child).await?;
    let grandchild = token_with_proof(
        &session,
        &key_did(&JWK::generate_ed25519()?)?,
        &kv,
        "tinycloud.kv/get",
        h.now - 1,
        h.now + 185,
        &child,
    )?;
    let grandchild = h.register(grandchild).await?;

    // Expects `(list status, status, listed end)` for the child, then the
    // grandchild; `/delegation/status` has no end for a revoked chain.
    let check = |step: &'static str, expected: [(&'static str, &'static str, i64); 2]| {
        let (h, wallet, session, list) = (&h, &wallet, &session, &list);
        let (parent, child, grandchild) = (&parent, &child, &grandchild);
        async move {
            let account = |direction: &'static str| async move {
                let auth = wallet.token(
                    &h.secret.node_did(),
                    &[(list, "tinycloud.delegation/list")],
                    h.now - 1,
                    h.now + 3600,
                )?;
                query_page(h, auth, direction).await
            };
            for (cid, direction, page, (listed, status, end)) in [
                (
                    child,
                    "issued",
                    issued_query_page(h, &parent.holder).await?,
                    expected[0],
                ),
                (child, "received", account("received").await?, expected[0]),
                (
                    grandchild,
                    "issued",
                    issued_query_page(h, session).await?,
                    expected[1],
                ),
                (
                    grandchild,
                    "granted",
                    account("granted").await?,
                    expected[1],
                ),
            ] {
                let record = query_record(&page, cid)?;
                ensure!(
                    record["status"] == listed && listed_end(record)? == h.now + end,
                    "{step}, {direction}: expected {listed} until now + {end}, now is {}: {record}",
                    h.now
                );
                let reported = status_as(h, session, cid).await?;
                let current = (status != "revoked").then_some(h.now + end);
                ensure!(
                    reported["status"] == status && reported["effective_expiry"] == json!(current),
                    "{step}, {direction}: expected {status} until {current:?}: {reported}"
                );
            }
            anyhow::Ok(())
        }
    };

    check(
        "parent renewed",
        [("active", "active", 190), ("active", "active", 185)],
    )
    .await?;
    h.revoke(&parent.issuer, &parent.lease_cid).await?;
    check(
        "lease revoked",
        [("active", "active", 120), ("active", "active", 120)],
    )
    .await?;
    advance(&h.clock, h.now + 121)?;
    check(
        "after the parent's signed end",
        [("expired", "expired", 120), ("expired", "expired", 120)],
    )
    .await?;
    h.revoke(&parent.issuer, &parent.cid).await?;
    check(
        "parent revoked",
        [
            ("ancestor_revoked", "revoked", 190),
            ("ancestor_revoked", "revoked", 185),
        ],
    )
    .await
}

#[derive(Clone, Copy, Debug)]
enum QueryCase {
    Parity,
    RevokeAfterOriginalExpiry,
    KeySets,
    ListedEnd,
    ListedEndUnderParent,
}

async fn query_case(database: Option<&str>, case: QueryCase) -> Result<()> {
    match case {
        QueryCase::Parity => query_status_parity(database).await,
        QueryCase::RevokeAfterOriginalExpiry => revoke_after_original_expiry(database).await,
        QueryCase::KeySets => query_json_key_sets(database).await,
        QueryCase::ListedEnd => query_lists_renewed_end(database).await,
        QueryCase::ListedEndUnderParent => query_lists_end_under_renewed_parent(database).await,
    }
}

/// Runs a query case on SQLite, then on an isolated PostgreSQL 16 schema when
/// configured, as `revoke_then_tick_all` does.
async fn query_case_all(test: &str, case: QueryCase) -> Result<()> {
    query_case(None, case).await?;
    eprintln!("{test}: SQLite PASS");
    if let Some(url) = common::postgres_test_url(test) {
        use tinycloud_core::sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};
        let admin = Database::connect(&url).await?;
        let version = admin
            .query_one(Statement::from_string(
                DatabaseBackend::Postgres,
                "SHOW server_version_num",
            ))
            .await?
            .context("PG version")?
            .try_get::<String>("", "server_version_num")?;
        ensure!(
            version.starts_with("16"),
            "harness requires PostgreSQL 16, got {version}"
        );
        let schema = format!("renewal_query_{}", uuid::Uuid::new_v4().simple());
        admin
            .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
            .await?;
        let mut isolated = reqwest::Url::parse(&url)?;
        isolated
            .query_pairs_mut()
            .append_pair("options", &format!("-c search_path={schema}"));
        let result = query_case(Some(isolated.as_str()), case).await;
        admin
            .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        result?;
        eprintln!("{test}: PostgreSQL {version} PASS");
    }
    Ok(())
}

#[tokio::test]
async fn delegation_query_agrees_with_status_through_renewal_lifecycle() -> Result<()> {
    query_case_all(
        "delegation_query_agrees_with_status_through_renewal_lifecycle",
        QueryCase::Parity,
    )
    .await
}

#[tokio::test]
async fn revoking_renewed_grant_after_original_expiry_reads_revoked_everywhere() -> Result<()> {
    query_case_all(
        "revoking_renewed_grant_after_original_expiry_reads_revoked_everywhere",
        QueryCase::RevokeAfterOriginalExpiry,
    )
    .await
}

#[tokio::test]
async fn delegation_query_json_key_sets_unchanged_for_renewed_grant() -> Result<()> {
    query_case_all(
        "delegation_query_json_key_sets_unchanged_for_renewed_grant",
        QueryCase::KeySets,
    )
    .await
}

#[tokio::test]
async fn delegation_query_lists_the_renewed_end_in_both_directions() -> Result<()> {
    query_case_all(
        "delegation_query_lists_the_renewed_end_in_both_directions",
        QueryCase::ListedEnd,
    )
    .await
}

#[tokio::test]
async fn delegation_query_lists_the_end_status_reports_under_a_renewed_parent() -> Result<()> {
    query_case_all(
        "delegation_query_lists_the_end_status_reports_under_a_renewed_parent",
        QueryCase::ListedEndUnderParent,
    )
    .await
}

#[tokio::test]
async fn delegation_query_full_hundred_row_page_with_renewal_enabled() -> Result<()> {
    let h = Harness::start(None).await?;
    let (owner, first, resource) = new_renewable(&h).await?;
    let mut renewed = vec![first];
    for _ in 0..4 {
        renewed.push(h.renewable(&owner, &resource, false).await?);
    }
    let mut unrenewed = Vec::new();
    for _ in 0..90 {
        unrenewed.push(
            h.register(token(
                &owner,
                &key_did(&renewed[0].holder)?,
                &resource,
                "tinycloud.kv/get",
                h.now - 1,
                h.now + 120,
            )?)
            .await?,
        );
    }
    for target in &renewed {
        await_stamps(&h, target, h.now + 75, 1).await?;
    }
    for target in &renewed {
        await_stamps(&h, target, h.now + 150, 2).await?;
    }
    let issuer = key_did(&owner)?;
    let authorization = token(
        &owner,
        &h.secret.node_did(),
        &format!(
            "tinycloud:{}:agent/delegation",
            issuer.strip_prefix("did:").unwrap()
        ),
        "tinycloud.delegation/list",
        h.now - 1,
        h.now + 3600,
    )?;
    let response = h
        .client
        .post(format!("{}/delegation/query", h.base))
        .header("Authorization", authorization)
        .json(&json!({"direction": "issued", "limit": 100}))
        .send()
        .await?;
    let code = response.status();
    let body = response.text().await?;
    ensure!(code.is_success(), "query {code}: {body}");
    let page: Value = serde_json::from_str(&body)?;
    ensure!(
        page["items"].as_array().context("items")?.len() == 100,
        "{page}"
    );
    ensure!(
        page.get("nextCursor").is_none(),
        "unexpected pagination: {page}"
    );
    for target in &renewed {
        let status = h.status(target).await?;
        ensure!(status["status"] == "active", "{status}");
        ensure!(
            query_record(&page, &target.cid)?["status"] == status["status"],
            "{page}"
        );
    }
    for cid in &unrenewed {
        ensure!(query_record(&page, cid)?["status"] == "expired", "{page}");
    }
    Ok(())
}
