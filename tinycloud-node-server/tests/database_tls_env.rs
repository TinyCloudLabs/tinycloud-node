//! The production compose's database TLS environment
//! (`docker-compose.dstack-postgres.yaml`) loaded through the node's provider
//! chain (main.rs's `build_config_figment`) and resolved as at startup: the
//! deprecated `TINYCLOUD_SHARE_EMAIL__POSTGRES_TLS__SSLMODE` still yields a
//! `verify-full` policy on the node's PostgreSQL pools. One test in its own
//! process, since it sets process environment.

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

#[test]
fn production_compose_tls_env_keeps_verify_full_on_the_node_database() {
    // docker-compose.dstack-postgres.yaml: the sealed DATABASE_URL carries
    // sslmode=verify-full as its sole query parameter, share email is on,
    // and the deprecated alias sets the mode, with no root path.
    std::env::set_var(
        "TINYCLOUD_STORAGE_DATABASE",
        "postgresql://tinycloud:unused@db.invalid:5432/tinycloud?sslmode=verify-full",
    );
    std::env::set_var("TINYCLOUD_SHARE_EMAIL__ENABLED", "true");
    std::env::set_var(
        "TINYCLOUD_SHARE_EMAIL__TRUST_BUNDLE_BASE64",
        trust_bundle_base64(),
    );
    std::env::set_var(
        "TINYCLOUD_SHARE_EMAIL__POSTGRES_TLS__SSLMODE",
        "verify-full",
    );

    let config = load();
    assert_eq!(config.share_email.postgres_tls.sslmode, "verify-full");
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
    std::env::set_var(
        "TINYCLOUD_STORAGE_DATABASE",
        "postgresql://tinycloud:unused@db.invalid:5432/tinycloud?sslmode=verify-full",
    );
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
