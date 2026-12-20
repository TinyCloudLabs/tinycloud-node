//! TC-887: checkpoint parts (TC-2917) are sealed with TCE1 when at-rest is
//! on, so `encrypt` and `strict` boot with `storage.sql.chunked_artifacts` on
//! and with plaintext parts already published. Through the real app on
//! PostgreSQL. One test in its own process, since it sets process
//! environment.

mod common;

use std::path::Path;

use rocket::{
    figment::{providers::Serialized, Figment},
    local::asynchronous::Client,
};
use serde_json::{json, Value};
use tinycloud_core::sea_orm::{ConnectionTrait, Database};

const ROOT_KEY: &str = "TINYCLOUD_AT_REST_ROOT_KEY";

/// The test database URL with `schema` on the search path.
fn schema_url(url: &str, schema: &str) -> String {
    let mut url = reqwest::Url::parse(url).expect("TINYCLOUD_TEST_POSTGRES_URL is a URL");
    url.query_pairs_mut()
        .append_pair("options", &format!("-c search_path={schema}"));
    url.to_string()
}

/// Boots the app with an env root (a throwaway key, never a real one; the
/// node refuses a key of one repeated byte). The node takes the key out of
/// the environment, so each boot sets it again.
async fn boot(dir: &Path, url: &str, mode: &str, chunked: bool) -> anyhow::Result<Client> {
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    std::env::set_var(ROOT_KEY, base64::encode_config(key, base64::STANDARD));
    let mut config = tinycloud::config::Config::default();
    config.storage.datadir = dir.into();
    config.storage.database = Some(url.into());
    config.storage.sql.chunked_artifacts = chunked;
    config.storage.sql.chunked_artifact_max_bytes = rocket::data::ByteUnit::Mebibyte(1);
    config.storage.sql.chunked_account_max_bytes = rocket::data::ByteUnit::Mebibyte(1);
    config.keys = serde_json::from_value(json!({
        "type": "static",
        "secret": base64::encode_config([1u8; 32], base64::URL_SAFE_NO_PAD),
    }))?;
    config.at_rest = serde_json::from_value(json!({"root_source": "env", "mode": mode}))?;
    let figment = Figment::from(rocket::Config {
        address: "127.0.0.1".parse()?,
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::default()
    })
    .merge(Serialized::defaults(&config));
    Ok(Client::untracked(tinycloud::app(&figment).await?).await?)
}

async fn encrypting(client: &Client) -> Value {
    let res = client.get("/at-rest/status").dispatch().await;
    let status: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
    status["encrypting"].clone()
}

#[tokio::test]
async fn postgres_encrypt_and_strict_boot_with_checkpoint_parts() {
    let test = "postgres_encrypt_and_strict_boot_with_checkpoint_parts";
    let Some(base) = common::postgres_test_url(test) else {
        return;
    };
    let admin = Database::connect(base.as_str()).await.unwrap();
    let schema = format!(
        "tc887_parts_{}_{}",
        std::process::id(),
        time::OffsetDateTime::now_utc().unix_timestamp_nanos() % 1_000_000_000_000
    );
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let url = schema_url(&base, &schema);
    let dir = tempfile::tempdir().unwrap();

    // No part yet, the flag off.
    let client = boot(dir.path(), &url, "encrypt", false).await.unwrap();
    assert_eq!(encrypting(&client).await, true);
    drop(client);

    // The flag on, in both modes that seal.
    for mode in ["encrypt", "strict"] {
        let client = boot(dir.path(), &url, mode, true).await.unwrap();
        assert_eq!(encrypting(&client).await, true, "{mode}");
        drop(client);
    }

    // A plaintext part published before at-rest was on. Written through a
    // connection on the test schema's search path, as the node's own
    // connections are, so the schema's triggers resolve its tables.
    let probe = Database::connect(url.as_str()).await.unwrap();
    probe
        .execute_unprepared(&format!(
            "INSERT INTO {schema}.artifact_account(owner) VALUES ('legacy:probe'); \
             INSERT INTO {schema}.artifact_part(service,space,name,part_id,owner,size_bytes,chunk_count,state,lease_until) \
             VALUES ('sql','probe','main','part-1','legacy:probe',0,0,'published','infinity')"
        ))
        .await
        .unwrap();
    drop(probe);
    for (mode, chunked) in [
        ("encrypt", false),
        ("encrypt", true),
        ("strict", false),
        ("strict", true),
    ] {
        let client = boot(dir.path(), &url, mode, chunked).await.unwrap();
        assert_eq!(encrypting(&client).await, true, "{mode} chunked={chunked}");
        drop(client);
    }
    // Mode off is unaffected.
    drop(boot(dir.path(), &url, "off", true).await.unwrap());

    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}
