//! Encryption at rest with the root in the node's key provider
//! (`at_rest.root_source = "provider"`, the personal-node default), through
//! the real app on SQLite and filesystem blocks in a temp dir:
//!
//! - KV and SQL writes are stored sealed (no marker in block files or in
//!   `database_artifact` payloads) and read back as plaintext after a
//!   restart, with the root loaded from the key provider;
//! - a different root, or a missing root next to stored at-rest keys,
//!   refuses the boot (no new root is generated over stored keys);
//! - `node key backup` carries the root and `node key restore` brings the
//!   node back.

use std::path::{Path as FsPath, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};
use k256::ecdsa::SigningKey;
use rocket::{
    figment::{providers::Serialized, Figment},
    http::{ContentType, Header, Status},
    local::asynchronous::Client,
};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use tinycloud::node_control::key_provider::{
    self, EncryptedFileProvider, IdentityPurpose, KeyProvider, KeySlot,
};
use tinycloud_auth::{
    cacaos::{
        siwe::{encode_eip55, Message},
        siwe_cacao::Signature,
    },
    resource::{Path, Service, SpaceId},
    siwe_recap::Ability,
    ssi::jwk::JWK,
};
use tinycloud_sdk_wasm::{
    host::{generate_host_siwe_message, siwe_to_delegation_headers, SignedMessage},
    session::{complete_session_setup, prepare_session, Session, SignedSession},
};

const MARKER: &str = "T3A-PROVIDER-ROOT-MARKER";
const DATABASE: &str = "t3a";
const PASSPHRASE: &[u8] = b"t3a provider root passphrase";

fn config(dir: &FsPath) -> Result<tinycloud::config::Config> {
    let mut config = tinycloud::config::Config::default();
    config.storage.datadir = dir.into();
    config.storage.database = Some(format!("sqlite:{}?mode=rwc", dir.join("caps.db").display()));
    // File-backed SQL databases: the second write is saved as a WAL delta.
    config.storage.sql.memory_threshold = rocket::data::ByteUnit::from(0);
    config.keys = serde_json::from_value(json!({"type": "provider"}))?;
    config.at_rest = serde_json::from_value(json!({"mode": "encrypt", "root_source": "provider"}))?;
    Ok(config)
}

async fn node(dir: &FsPath) -> Result<Client> {
    let figment = Figment::from(rocket::Config {
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::default()
    })
    .merge(Serialized::defaults(&config(dir)?));
    Ok(Client::tracked(tinycloud::app(&figment).await?).await?)
}

async fn refused(dir: &FsPath) -> String {
    match node(dir).await {
        Ok(_) => panic!("the node booted"),
        Err(err) => format!("{err:#}"),
    }
}

fn wallet() -> Result<(SigningKey, [u8; 20], SpaceId)> {
    let key = SigningKey::from_bytes(&[121; 32].into())?;
    let public = key.verifying_key().to_encoded_point(false);
    let digest = Keccak256::digest(&public.as_bytes()[1..]);
    let address: [u8; 20] = digest[12..].try_into()?;
    let space = format!(
        "tinycloud:pkh:eip155:1:0x{}:at-rest-provider",
        encode_eip55(&address)
    )
    .parse()?;
    Ok((key, address, space))
}

fn sign(key: &SigningKey, message: &Message) -> Result<[u8; 65]> {
    let (signature, recovery) =
        key.sign_prehash_recoverable(&message.eip191_hash().map_err(|e| anyhow!("{e}"))?)?;
    let mut bytes = [0; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery.to_byte() + 27;
    Ok(bytes)
}

fn rfc3339(t: time::OffsetDateTime) -> Result<String> {
    Ok(t.format(&time::format_description::well_known::Rfc3339)?)
}

async fn delegate(client: &Client, headers: &impl serde::Serialize) -> Result<()> {
    let auth = serde_json::to_value(headers)?["Authorization"]
        .as_str()
        .map(str::to_owned)
        .context("Authorization header")?;
    let response = client
        .post("/delegate")
        .header(Header::new("Authorization", auth))
        .dispatch()
        .await;
    let status = response.status();
    ensure!(
        status == Status::Ok,
        "delegate: {status} {:?}",
        response.into_string().await
    );
    Ok(())
}

/// Host delegation for the space, then a session with KV put/get and SQL
/// admin on [`DATABASE`]. `nonce` keeps sessions of separate boots apart.
async fn session(client: &Client, nonce: &str) -> Result<Session> {
    let (wallet, address, space) = wallet()?;
    let now = time::OffsetDateTime::now_utc();
    let peer = client
        .get(format!("/peer/generate/{space}"))
        .dispatch()
        .await;
    ensure!(peer.status() == Status::Ok, "peer generation");
    let host = generate_host_siwe_message(serde_json::from_value(json!({
        "address": format!("0x{}", encode_eip55(&address)),
        "chainId": 1, "domain": "localhost",
        "issuedAt": rfc3339(now - time::Duration::minutes(1))?,
        "spaceId": space,
        "peerId": peer.into_string().await.context("peer DID")?,
    }))?)?;
    let host_signature = sign(&wallet, &host)?;
    let host: SignedMessage = serde_json::from_value(json!({
        "siwe": host.to_string(), "signature": format!("0x{}", hex::encode(host_signature)),
    }))?;
    delegate(client, &siwe_to_delegation_headers(host)).await?;

    let key = ed25519_dalek::SigningKey::from_bytes(&[122; 32]);
    let jwk: JWK = serde_json::from_value(json!({
        "kty": "OKP", "crv": "Ed25519",
        "d": base64::encode_config(key.to_bytes(), base64::URL_SAFE_NO_PAD),
        "x": base64::encode_config(key.verifying_key().to_bytes(), base64::URL_SAFE_NO_PAD),
    }))?;
    let prepared = prepare_session(serde_json::from_value(json!({
        "abilities": {
            "kv": {"": ["tinycloud.kv/put", "tinycloud.kv/get"]},
            "sql": {DATABASE: ["tinycloud.sql/admin"]},
        },
        "address": format!("0x{}", encode_eip55(&address)),
        "chainId": 1, "domain": "localhost",
        "issuedAt": rfc3339(now - time::Duration::minutes(1))?,
        "expirationTime": rfc3339(now + time::Duration::hours(1))?,
        "spaceId": space, "jwk": jwk, "nonce": nonce,
    }))?)?;
    let signature = sign(&wallet, &prepared.siwe)?;
    let session = complete_session_setup(SignedSession {
        session: prepared,
        signature: Signature::from(signature),
    })?;
    delegate(client, &session.delegation_header).await?;
    Ok(session)
}

async fn invoke(
    client: &Client,
    session: &Session,
    service: &str,
    path: &str,
    action: &str,
    body: String,
    content_type: ContentType,
) -> Result<(Status, String)> {
    let invocation = session.invoke(
        [(
            service.parse::<Service>()?,
            path.parse::<Path>()?,
            None,
            None,
            [action.parse::<Ability>()?],
        )],
        None,
    )?;
    let response = client
        .post("/invoke")
        .header(Header::new("Authorization", invocation.encode()?))
        .header(content_type)
        .body(body)
        .dispatch()
        .await;
    Ok((
        response.status(),
        response.into_string().await.unwrap_or_default(),
    ))
}

async fn kv(client: &Client, session: &Session, action: &str, body: &str) -> Result<String> {
    let (status, body) = invoke(
        client,
        session,
        "kv",
        "notes/value",
        action,
        body.to_owned(),
        ContentType::Plain,
    )
    .await?;
    ensure!(status == Status::Ok, "kv {action}: {status} {body}");
    Ok(body)
}

async fn sql(client: &Client, session: &Session, request: Value) -> Result<Value> {
    let (status, body) = invoke(
        client,
        session,
        "sql",
        DATABASE,
        "tinycloud.sql/admin",
        request.to_string(),
        ContentType::JSON,
    )
    .await?;
    ensure!(
        status == Status::Ok,
        "sql {}: {status} {body}",
        request["action"]
    );
    Ok(serde_json::from_str(&body)?)
}

fn kv_value() -> String {
    format!("{MARKER} {}", "kv ".repeat(4096))
}

fn sql_rows() -> Value {
    json!([[format!("{MARKER} one")], [format!("{MARKER} two")]])
}

async fn read_back(client: &Client, nonce: &str) -> Result<()> {
    let session = session(client, nonce).await?;
    ensure!(kv(client, &session, "tinycloud.kv/get", "").await? == kv_value());
    let read = sql(
        client,
        &session,
        json!({"action": "query", "sql": "SELECT secret FROM probe ORDER BY id", "params": []}),
    )
    .await?;
    ensure!(read["rows"] == sql_rows(), "sql rows: {}", read["rows"]);
    Ok(())
}

fn files(root: &FsPath) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle)
}

/// The block files and the stored SQL artifact parts are ciphertext.
fn assert_sealed_on_disk(dir: &FsPath) -> Result<()> {
    let blocks = files(&dir.join("blocks"));
    ensure!(
        blocks
            .iter()
            .any(|p| p.starts_with(dir.join("blocks").join("v1"))),
        "no sealed block under blocks/v1: {blocks:?}"
    );
    for path in &blocks {
        ensure!(
            !contains(&std::fs::read(path)?, MARKER.as_bytes()),
            "plaintext marker in {}",
            path.display()
        );
    }
    let db = rusqlite::Connection::open(dir.join("caps.db"))?;
    let mut statement = db.prepare(
        "SELECT payload, delta_payload, payload_encoding, delta_encoding, manifest FROM database_artifact WHERE service = 'sql'",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Option<Vec<u8>>>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(
        rows.len() == 1,
        "one SQL artifact row, found {}",
        rows.len()
    );
    let (payload, delta, payload_encoding, delta_encoding, manifest) = &rows[0];
    ensure!(*payload_encoding == Some(1), "checkpoint is not sealed");
    ensure!(manifest.is_some(), "no manifest tag");
    ensure!(!contains(payload, MARKER.as_bytes()));
    ensure!(!contains(payload, b"SQLite format 3"));
    if let Some(delta) = delta {
        ensure!(*delta_encoding == Some(1), "WAL delta is not sealed");
        ensure!(!contains(delta, MARKER.as_bytes()));
    }
    Ok(())
}

fn at_rest_root(dir: &FsPath) -> Result<Vec<u8>> {
    EncryptedFileProvider::new(dir, KeySlot::AtRestRoot)
        .load_secret()?
        .context("no at-rest root in the key provider")
}

/// Brief 3A (4).
#[tokio::test(flavor = "multi_thread")]
async fn provider_root_seals_kv_and_sql_and_refuses_a_missing_or_wrong_root() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(600), scenario())
        .await
        .context("the provider-root node test timed out")?
}

async fn scenario() -> Result<()> {
    // The identity comes from the key provider, not the environment.
    std::env::remove_var("TINYCLOUD_KEYS_SECRET");
    let temp = tempfile::tempdir()?;
    let dir = temp.path();

    // First boot: the root is generated in the key provider, next to the
    // identity, in separate files.
    {
        let client = node(dir).await?;
        let session = session(&client, "t3aboot1").await?;
        kv(&client, &session, "tinycloud.kv/put", &kv_value()).await?;
        let insert = "INSERT INTO probe (secret) VALUES (?)";
        sql(
            &client,
            &session,
            json!({"action": "batch", "statements": [
                {"sql": "CREATE TABLE probe (id INTEGER PRIMARY KEY, secret TEXT NOT NULL)", "params": []},
                {"sql": insert, "params": [format!("{MARKER} one")]},
            ]}),
        )
        .await?;
        sql(
            &client,
            &session,
            json!({"action": "batch", "statements": [
                {"sql": insert, "params": [format!("{MARKER} two")]},
            ]}),
        )
        .await?;
        read_back(&client, "t3aboot1r").await?;
    }
    let keys = dir.join("keys");
    for name in [
        "identity.key.enc",
        "kek.secret",
        "at-rest.key.enc",
        "at-rest.kek.secret",
    ] {
        ensure!(keys.join(name).exists(), "keys/{name} missing");
    }
    let root = at_rest_root(dir)?;
    ensure!(root.len() == 32);
    assert_sealed_on_disk(dir)?;

    // Restart: the same root is loaded from the key provider.
    {
        let client = node(dir).await?;
        read_back(&client, "t3aboot2").await?;
    }
    ensure!(
        at_rest_root(dir)? == root,
        "the root changed across a restart"
    );

    // Backup carries the identity and the root.
    let keys_config = config(dir)?.keys;
    let bundle = dir.join("backups").join("node-keys.bundle");
    let backup =
        key_provider::backup_identity(Some(&keys_config), dir, PASSPHRASE, Some(bundle.clone()))?;
    ensure!(backup.at_rest_root, "the backup has no at-rest root");

    // A different root does not open the stored keys: refused.
    let provider = EncryptedFileProvider::new(dir, KeySlot::AtRestRoot);
    let other: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(1))
        .collect();
    provider.store_secret(&other)?;
    let err = refused(dir).await;
    ensure!(
        err.contains("does not open the stored at-rest keys"),
        "{err}"
    );

    // Restore without --force does not replace it; with --force it does.
    let err = key_provider::restore_keys(Some(&keys_config), dir, &bundle, PASSPHRASE, false)
        .expect_err("a different root is not replaced without --force");
    ensure!(format!("{err:#}").contains("--force"), "{err:#}");
    key_provider::restore_keys(Some(&keys_config), dir, &bundle, PASSPHRASE, true)?;
    ensure!(at_rest_root(dir)? == root);
    {
        let client = node(dir).await?;
        read_back(&client, "t3aboot3").await?;
    }

    // A deleted root next to stored keys: refused, and no new root is made.
    provider.delete_secret()?;
    ensure!(
        EncryptedFileProvider::new(dir, KeySlot::Identity)
            .load_secret()?
            .is_some(),
        "deleting the at-rest root removed the identity"
    );
    let err = refused(dir).await;
    ensure!(err.contains("has no at-rest root"), "{err}");
    ensure!(!provider.has_secret(), "a new root was generated");
    let probe = key_provider::resolve_at_rest_root_state(dir, IdentityPurpose::Probe)?;
    ensure!(probe.root.is_none());

    // Restoring into the empty slot brings the node back.
    let restored = key_provider::restore_keys(Some(&keys_config), dir, &bundle, PASSPHRASE, false)?;
    ensure!(restored.at_rest_root);
    let client = node(dir).await?;
    read_back(&client, "t3aboot4").await?;
    Ok(())
}
