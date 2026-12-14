//! TC-4519: the optional node-wide limit on NEW space creation through
//! `POST /delegate`. Runs the real node (`tinycloud::app`) on in-memory SQLite.

use anyhow::{anyhow, Context, Result};
use k256::ecdsa::SigningKey;
use rocket::{
    figment::{providers::Serialized, Figment},
    http::{Header, Status},
    local::asynchronous::Client,
};
use serde_json::json;
use sha3::{Digest, Keccak256};
use tinycloud_auth::{
    cacaos::siwe::{encode_eip55, Message},
    resource::SpaceId,
};
use tinycloud_core::sea_orm::{ConnectionTrait, Statement};
use tinycloud_sdk_wasm::host::{
    generate_host_siwe_message, siwe_to_delegation_headers, SignedMessage,
};

struct Account {
    key: SigningKey,
    address: [u8; 20],
}

impl Account {
    fn new() -> Result<Self> {
        let key = SigningKey::from_bytes(&[57u8; 32].into())?;
        let public = key.verifying_key().to_encoded_point(false);
        let address: [u8; 20] = Keccak256::digest(&public.as_bytes()[1..])[12..].try_into()?;
        Ok(Self { key, address })
    }

    fn address(&self) -> String {
        format!("0x{}", encode_eip55(&self.address))
    }

    fn space(&self, name: &str) -> Result<SpaceId> {
        Ok(format!("tinycloud:pkh:eip155:1:{}:{name}", self.address()).parse()?)
    }

    fn sign(&self, message: &Message) -> Result<[u8; 65]> {
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(&message.eip191_hash().map_err(|e| anyhow!("{e}"))?)?;
        let mut bytes = [0; 65];
        bytes[..64].copy_from_slice(&signature.to_bytes());
        bytes[64] = recovery.to_byte();
        Ok(bytes)
    }

    /// `POST /delegate` of a `tinycloud.space/host` delegation issued
    /// `age_minutes` ago (a different age is a different delegation, so a
    /// repeat call is a re-host). Returns the status and body.
    async fn host(
        &self,
        client: &Client,
        space: &SpaceId,
        age_minutes: i64,
    ) -> Result<(Status, String)> {
        let peer = client
            .get(format!("/peer/generate/{space}"))
            .dispatch()
            .await
            .into_string()
            .await
            .context("peer DID")?;
        let issued = time::OffsetDateTime::now_utc() - time::Duration::minutes(age_minutes);
        let host = generate_host_siwe_message(serde_json::from_value(json!({
            "address": self.address(),
            "chainId": 1,
            "domain": "localhost",
            "issuedAt": issued.format(&time::format_description::well_known::Rfc3339)?,
            "spaceId": space,
            "peerId": peer,
        }))?)?;
        let signature = self.sign(&host)?;
        let host: SignedMessage = serde_json::from_value(json!({
            "siwe": host.to_string(), "signature": format!("0x{}", hex::encode(signature)),
        }))?;
        let headers = serde_json::to_value(siwe_to_delegation_headers(host))?;
        let authorization = headers["Authorization"]
            .as_str()
            .map(str::to_owned)
            .context("SDK delegation Authorization header")?;
        let response = client
            .post("/delegate")
            .header(Header::new("Authorization", authorization))
            .dispatch()
            .await;
        let status = response.status();
        Ok((status, response.into_string().await.unwrap_or_default()))
    }
}

async fn node(limit: Option<(u32, u32)>) -> Result<(Client, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let mut config = tinycloud::config::Config::default();
    config.storage.datadir = dir.path().into();
    config.storage.database = Some("sqlite::memory:".into());
    config.keys = serde_json::from_value(json!({
        "type": "static",
        "secret": base64::encode_config([57; 32], base64::URL_SAFE_NO_PAD),
    }))?;
    if let Some((per_minute, burst)) = limit {
        config.space_create_limit.enabled = true;
        config.space_create_limit.per_minute = per_minute;
        config.space_create_limit.burst = burst;
    }
    let figment = Figment::from(rocket::Config {
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::default()
    })
    .merge(Serialized::defaults(&config));
    Ok((Client::tracked(tinycloud::app(&figment).await?).await?, dir))
}

async fn space_rows(client: &Client) -> Result<i64> {
    let conn = client
        .rocket()
        .state::<tinycloud::TinyCloud>()
        .context("TinyCloud state")?
        .connection();
    let row = conn
        .query_one(Statement::from_string(
            conn.get_database_backend(),
            "SELECT COUNT(*) AS n FROM space".to_string(),
        ))
        .await?
        .context("count row")?;
    Ok(row.try_get("", "n")?)
}

#[tokio::test]
async fn an_empty_bucket_refuses_a_new_space_writes_nothing_and_spares_a_rehost() -> Result<()> {
    let (client, _dir) = node(Some((1, 1))).await?;
    let account = Account::new()?;
    let (first, second) = (account.space("first")?, account.space("second")?);

    let (status, body) = account.host(&client, &first, 3).await?;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(space_rows(&client).await?, 1);

    // The bucket (burst 1) is now empty: a NEW space is refused, nothing written.
    let (status, body) = account.host(&client, &second, 3).await?;
    assert_eq!(status, Status::TooManyRequests, "{body}");
    assert_eq!(body, "space_creation_rate_limited");
    assert_eq!(space_rows(&client).await?, 1);

    // A re-host of the existing space costs no token and still succeeds.
    let (status, body) = account.host(&client, &first, 2).await?;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(space_rows(&client).await?, 1);
    Ok(())
}

#[tokio::test]
async fn with_the_limit_off_every_new_space_is_hosted() -> Result<()> {
    let (client, _dir) = node(None).await?;
    let account = Account::new()?;
    for name in ["a", "b", "c"] {
        let (status, body) = account.host(&client, &account.space(name)?, 3).await?;
        assert_eq!(status, Status::Ok, "{body}");
    }
    assert_eq!(space_rows(&client).await?, 3);
    Ok(())
}
