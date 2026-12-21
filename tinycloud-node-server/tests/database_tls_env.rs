//! The production compose's node environment, read from
//! `docker-compose.dstack-postgres.yaml` itself, loaded through the node's
//! provider chain (main.rs's `build_config_figment`) and resolved as at
//! startup: the deprecated `TINYCLOUD_SHARE_EMAIL__POSTGRES_TLS__SSLMODE` still
//! yields a `verify-full` policy on the node's PostgreSQL pools. Removing that
//! line from the compose fails this test. One test in its own process, since it
//! sets process environment.

use std::collections::BTreeMap;

use rocket::figment::{
    providers::{Env, Serialized},
    Figment,
};
use tinycloud::config::{Config, DatabaseTlsConfig};

/// The provider chain of main.rs's `build_config_figment`, without the TOML
/// file the compose deployment does not use.
fn load() -> Config {
    Figment::from(rocket::Config::default())
        .merge(Serialized::defaults(Config::default()))
        .merge(Env::prefixed("TINYCLOUD_").split("_").global())
        .merge(Env::prefixed("TINYCLOUD_").split("__").global())
        .extract()
        .expect("the compose environment parses")
}

/// A trust bundle for a non-fixture node identity, base64-encoded as the
/// compose seals `SHARE_TRUST_BUNDLE_BASE64`.
fn trust_bundle_base64() -> String {
    let bundle = serde_json::json!({
        "version": "tinycloud.share-email-trust-bundle/v1",
        "shareOrigin": "https://share.tinycloud.xyz",
        "returnOrigin": "https://share.tinycloud.xyz",
        "registryOrigin": "https://registry.tinycloud.xyz",
        "credentialsOrigin": "https://witness.credentials.org",
        "emailOrigin": "https://witness.credentials.org",
        "nodeOrigin": "https://node.internal.tinycloud",
        "nodeAudience": "did:web:node.internal.tinycloud",
        "nodeInvitationKid": "did:web:node.internal.tinycloud#invitation-key-1",
        "nodeInvitationPublicKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "nodeKeyVersion": 1,
        "nodeEnabled": true,
        "issuerDid": "did:web:issuer.credentials.org",
        "issuerVct": "opencredentials.email/v1",
        "issuerKid": "did:web:issuer.credentials.org#email-signing-key-1",
        "issuerPublicKey": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
        "issuerKeyVersion": 1,
        "issuerEnabled": true
    });
    base64::encode(serde_json::to_vec(&bundle).unwrap())
}

/// Values for the compose's `${NAME}` / `${NAME:?message}` interpolations,
/// as the deployment seals them. A new interpolation in the node service needs
/// an entry here.
fn sealed_value(name: &str) -> String {
    match name {
        // Sealed with sslmode=verify-full as its sole query parameter.
        "DATABASE_URL" => {
            "postgresql://tinycloud:unused@db.invalid:5432/tinycloud?sslmode=verify-full".into()
        }
        "SHARE_TRUST_BUNDLE_BASE64" => trust_bundle_base64(),
        "SQL_IDENTITY_FENCE" => "false".into(),
        "S3_BUCKET" => "tinycloud-test".into(),
        "S3_ENDPOINT" => "https://s3.invalid".into(),
        "TINYCLOUD_QUOTA_URL" => "https://quota.invalid".into(),
        "TINYCLOUD_ADMIN_SECRET" => "test-admin-secret-not-used-anywhere".into(),
        "TINYCLOUD_AT_REST_ROOT_KEY" => base64::encode("test-root-key-not-used-anywhere!"),
        "READ_AUDIT_ARCHIVE_AWS_KEY" => "test-archive-key-not-used-anywhere".into(),
        "READ_AUDIT_ARCHIVE_AWS_SECRET" => "test-archive-secret-not-used-anywhere".into(),
        other => panic!("no test value for the compose interpolation ${{{other}}}"),
    }
}

/// Interpolate `${NAME}`, `${NAME:-default}` and `${NAME:?message}` as compose
/// does, with [`sealed_value`] standing in for the sealed environment.
fn interpolate(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find("${") {
        out.push_str(&rest[..at]);
        let end = rest[at..].find('}').expect("closed interpolation") + at;
        let expr = &rest[at + 2..end];
        if let Some((_, default)) = expr.split_once(":-") {
            out.push_str(default);
        } else {
            let name = expr.split_once(":?").map_or(expr, |(name, _)| name);
            out.push_str(&sealed_value(name));
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The `TINYCLOUD_*` entries of the `tinycloud` service's `environment:` map
/// in the production compose, interpolated, except the key provider's. Parses only the block-map form
/// the compose uses (`KEY: value`, optionally quoted, one per line).
fn production_compose_node_env() -> BTreeMap<String, String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docker-compose.dstack-postgres.yaml"
    );
    let compose = std::fs::read_to_string(path).expect("read the production compose");
    let mut lines = compose.lines();
    lines
        .by_ref()
        .find(|line| *line == "  tinycloud:")
        .expect("compose has a tinycloud service");
    lines
        .by_ref()
        .take_while(|line| line.is_empty() || line.starts_with("    "))
        .find(|line| *line == "    environment:")
        .expect("the tinycloud service has an environment map");
    let mut env = BTreeMap::new();
    for line in lines {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with("      ") {
            break;
        }
        let (key, value) = trimmed
            .split_once(": ")
            .unwrap_or_else(|| panic!("unexpected environment line {trimmed:?}"));
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(value);
        // The key provider (`DstackKmsEpoch`) needs the `dstack` build and
        // its socket; it is not part of the database TLS policy.
        if key.starts_with("TINYCLOUD_") && !key.starts_with("TINYCLOUD_KEYS_") {
            env.insert(key.to_owned(), interpolate(value));
        }
    }
    env
}

#[test]
fn production_compose_tls_env_keeps_verify_full_on_the_node_database() {
    let env = production_compose_node_env();
    assert!(
        env.contains_key("TINYCLOUD_STORAGE_DATABASE"),
        "parsed the node service's environment: {env:?}"
    );
    assert_eq!(
        env.get("TINYCLOUD_SHARE_EMAIL__ENABLED")
            .map(String::as_str),
        Some("true")
    );
    for (key, value) in &env {
        std::env::set_var(key, value);
    }

    let config = load();
    assert_eq!(
        config.share_email.postgres_tls.sslmode, "verify-full",
        "the production compose sets the PostgreSQL TLS mode to verify-full"
    );
    assert_eq!(config.share_email.postgres_tls.root_cert_path, None);
    assert_eq!(config.database.tls, DatabaseTlsConfig::default());
    let resolved = tinycloud::resolve_runtime_config(&config)
        .expect("the production compose environment resolves");
    assert!(resolved.share_email.enabled);
    assert_eq!(resolved.database.tls.sslmode, "verify-full");
    assert_eq!(resolved.database.tls.root_cert_path, None);
    assert!(resolved.database.tls.enforces_verify_full());

    // The same compose with sslmode missing from the URL is still refused.
    std::env::set_var(
        "TINYCLOUD_STORAGE_DATABASE",
        "postgresql://tinycloud:unused@db.invalid:5432/tinycloud",
    );
    let error = tinycloud::resolve_runtime_config(&load())
        .expect_err("a URL without sslmode=verify-full is refused");
    assert!(
        format!("{error:#}").contains("exactly one sslmode=verify-full"),
        "{error:#}"
    );

    // The canonical setting gives the same result without the alias.
    std::env::remove_var("TINYCLOUD_SHARE_EMAIL__POSTGRES_TLS__SSLMODE");
    std::env::set_var("TINYCLOUD_DATABASE__TLS__SSLMODE", "verify-full");
    std::env::set_var("TINYCLOUD_STORAGE_DATABASE", sealed_value("DATABASE_URL"));
    let config = load();
    assert_eq!(config.database.tls.sslmode, "verify-full");
    let resolved = tinycloud::resolve_runtime_config(&config).expect("the canonical form resolves");
    assert!(resolved.database.tls.enforces_verify_full());
    let ca = tempfile::NamedTempFile::new().unwrap();
    std::env::set_var(
        "TINYCLOUD_DATABASE__TLS__ROOT_CERT_PATH",
        ca.path().display().to_string(),
    );
    let resolved = tinycloud::resolve_runtime_config(&load()).expect("with a private root");
    assert_eq!(
        resolved.database.tls.root_cert_path.as_deref(),
        Some(ca.path().to_str().unwrap())
    );
}
