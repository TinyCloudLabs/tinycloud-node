//! High-level actions invoked by the CLI: `tunnel enable`, `tunnel disable`,
//! `tunnel status`.
//!
//! `enable` ensures an active OpenKey delegation (checking `auth.json` and
//! `GET /api/v1/nodes/{did}/delegation`, or running the browser approval flow)
//! and persists `tunnelEnabled` on `dataPath/link/state.json` under its advisory
//! lock. The actual WebSocket connect + compact UCAN auth handshake happens
//! inside `serve`'s tunnel task (`runtime::spawn_tunnel_task`), the same way
//! `link enable` provisions state that the LAN TLS listener picks up on next
//! `serve` (re)start.
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::path::Path;
use std::time::Duration;

use crate::link::{
    commands::{ensure_valid_auth, DEFAULT_WAIT_TIMEOUT_SECS},
    state::{self, LinkPaths, StateLock, TunnelRuntimeState},
};
use crate::node_control::key_provider::{self, IdentityPurpose};

/// Sentinel error message `read_enabled_tunnel_config` returns when the tunnel
/// flag has been turned off (e.g. a concurrent `tunnel disable`). The
/// connection loop (`tunnel::connection::run`) matches on this exact string
/// to distinguish "stop reconnecting, this is permanent until re-enabled"
/// from an ordinary retry-worthy failure.
pub const TUNNEL_DISABLED_ERROR: &str = "tunnel: disabled";

/// JSON emitted from `tunnel enable`, `tunnel disable`, and `tunnel status`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStatusReport {
    pub tunnel_enabled: bool,
    pub connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Args for `tunnel enable`.
#[derive(Debug, Clone, Default)]
pub struct TunnelEnableArgs {
    /// Override for the tunnel relay base URL (defaults to the link
    /// service's own `serviceUrl`).
    pub service_url: Option<String>,
    /// Optional requested delegation lifetime in days (1-3650, default: 365)
    /// when browser authorization is needed.
    pub days: Option<u16>,
    /// Do not block polling if authorization is required; return
    /// `DelegationRequired` with the start URL instead.
    pub no_wait: bool,
}

/// The public HTTPS URL a tunnel-enabled node is reachable at, once
/// connected: `https://<name>.tinycloud.link`.
pub fn remote_url(name: &str) -> String {
    format!("https://{name}.{}", super::REMOTE_DOMAIN_SUFFIX)
}

pub fn enable(
    data_root: &Path,
    keys: Option<&crate::config::KeysConfig>,
    args: TunnelEnableArgs,
) -> Result<TunnelStatusReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let existing_state = state::read_state(&paths)?.ok_or_else(|| {
        anyhow!(
            "link is not enabled — run `tinycloud-node node link enable <name>` first; \
             the tunnel reuses that claimed name"
        )
    })?;

    let identity_state =
        key_provider::resolve_identity_state(keys, data_root, IdentityPurpose::Backup)?;
    let secret = identity_state
        .secret
        .ok_or_else(|| anyhow!("node identity is not ready"))?;
    let node_did = identity_state
        .node_did
        .ok_or_else(|| anyhow!("node identity is not ready"))?;
    let keypair = secret.node_keypair();

    let effective_service_url = args
        .service_url
        .clone()
        .unwrap_or_else(|| existing_state.service_url.clone());
    ensure_valid_auth(
        &paths,
        None,
        &keypair,
        &node_did,
        &effective_service_url,
        Some(&existing_state.name),
        args.days,
        false,
        args.no_wait,
        Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS),
    )?;

    let _lock = StateLock::acquire(&paths)?;
    let mut link_state = state::read_state(&paths)?.ok_or_else(|| {
        anyhow!(
            "link is not enabled — run `tinycloud-node node link enable <name>` first; \
             the tunnel reuses that claimed name"
        )
    })?;

    link_state.tunnel_enabled = true;
    link_state.tunnel_service_url = args.service_url;
    state::write_state(&paths, &link_state)?;

    build_status(&paths, Some(&link_state))
}

pub fn disable(data_root: &Path) -> Result<TunnelStatusReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let _lock = StateLock::acquire(&paths)?;

    let Some(mut link_state) = state::read_state(&paths)? else {
        return Ok(disabled_report());
    };

    link_state.tunnel_enabled = false;
    state::write_state(&paths, &link_state)?;
    // Clear the runtime marker so a stale `connected: true` doesn't linger.
    // If a tunnel task is running inside `serve`, it only notices the flag
    // flipping off on its next connection attempt (`read_enabled_tunnel_config`
    // returns `TUNNEL_DISABLED_ERROR`), at which point it stops reconnecting
    // and clears this same marker itself — see `tunnel::connection::run`.
    state::remove_tunnel_runtime_state(&paths)?;

    Ok(disabled_report())
}

pub fn status(data_root: &Path) -> Result<TunnelStatusReport> {
    let paths = LinkPaths::from_data_root(data_root);
    let link_state = state::read_state(&paths)?;
    build_status(&paths, link_state.as_ref())
}

fn disabled_report() -> TunnelStatusReport {
    TunnelStatusReport {
        tunnel_enabled: false,
        connected: false,
        remote_url: None,
        service_url: None,
        last_error: None,
    }
}

fn build_status(
    paths: &LinkPaths,
    link_state: Option<&crate::link::state::LinkState>,
) -> Result<TunnelStatusReport> {
    let Some(link_state) = link_state else {
        return Ok(disabled_report());
    };
    if !link_state.tunnel_enabled {
        return Ok(disabled_report());
    }

    let runtime = state::read_tunnel_runtime_state(paths)?.unwrap_or_default();
    Ok(TunnelStatusReport {
        tunnel_enabled: true,
        connected: runtime.connected,
        remote_url: Some(remote_url(&link_state.name)),
        service_url: Some(link_state.effective_tunnel_service_url()),
        last_error: runtime.last_error,
    })
}

/// Convenience for `serve`: load link state and, if the tunnel is enabled,
/// return it — otherwise `None`.
pub fn load_enabled_state(data_root: &Path) -> Result<Option<crate::link::state::LinkState>> {
    let paths = LinkPaths::from_data_root(data_root);
    Ok(state::read_state(&paths)?.filter(|s| s.tunnel_enabled))
}

/// Record the tunnel connection's live state to disk so `service status
/// --json` / `tunnel status --json` can observe it.
pub fn record_runtime_state(data_root: &Path, state: &TunnelRuntimeState) -> Result<()> {
    let paths = LinkPaths::from_data_root(data_root);
    state::write_tunnel_runtime_state(&paths, state)
}

/// Removes the on-disk tunnel-runtime marker. Called from the connection
/// loop when it detects mid-flight that the tunnel was disabled, so its own
/// state doesn't resurrect the marker `tunnel disable` already removed.
pub fn clear_runtime_state(data_root: &Path) -> Result<()> {
    let paths = LinkPaths::from_data_root(data_root);
    state::remove_tunnel_runtime_state(&paths)
}

/// Load the enabled tunnel's `(name, effective_tunnel_service_url)` before a
/// connection attempt, failing with [`TUNNEL_DISABLED_ERROR`] if `tunnel
/// disable` turned the flag off.
pub fn read_enabled_tunnel_config(data_root: &Path) -> Result<(String, String)> {
    let paths = LinkPaths::from_data_root(data_root);
    let _lock = StateLock::acquire(&paths)?;

    let link_state =
        state::read_state(&paths)?.ok_or_else(|| anyhow!("tunnel: link state.json is missing"))?;
    if !link_state.tunnel_enabled {
        return Err(anyhow!(TUNNEL_DISABLED_ERROR));
    }

    Ok((
        link_state.name.clone(),
        link_state.effective_tunnel_service_url(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Keys;
    use crate::link::{
        state::{LinkAuthState, LinkState, AUTH_STATE_VERSION},
        LinkError,
    };
    use tempfile::tempdir;
    use tinycloud_core::keys::StaticSecret;

    fn seed_link_state(data_root: &Path, name: &str) {
        let paths = LinkPaths::from_data_root(data_root);
        let link_state = LinkState::new(
            name.to_string(),
            "https://api.tinycloud.link".to_string(),
            Some("0.0.0.0:8443".to_string()),
        );
        state::write_state(&paths, &link_state).unwrap();
    }

    fn seed_auth_state(data_root: &Path, service_url: &str, node_did: &str) {
        let paths = LinkPaths::from_data_root(data_root);
        let auth = LinkAuthState {
            version: AUTH_STATE_VERSION,
            service_url: service_url.to_string(),
            delegation_cid: "bagaaiera_test_cid".to_string(),
            root_did: "did:pkh:eip155:1:0x1111111111111111111111111111111111111111".to_string(),
            node_did: node_did.to_string(),
            issued_at: "2026-01-01T00:00:00Z".to_string(),
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            tos_version: "2026-11-01".to_string(),
        };
        state::write_auth_state(&paths, &auth).unwrap();
    }

    fn test_node_did(seed: u8) -> String {
        let encoded = base64::encode_config([seed; 32], base64::URL_SAFE_NO_PAD);
        std::env::set_var("TINYCLOUD_KEYS_SECRET", encoded);
        StaticSecret::new(vec![seed; 32]).unwrap().node_did()
    }

    #[::core::prelude::v1::test]
    fn enable_fails_without_an_existing_link_claim() {
        let _lock = crate::test_support::env_lock();
        let _guard = crate::test_support::EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([7u8; 32], base64::URL_SAFE_NO_PAD),
        );
        let tmp = tempdir().unwrap();
        let err = enable(
            tmp.path(),
            Some(&Keys::Auto.into()),
            TunnelEnableArgs::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("link is not enabled"));
    }

    #[::core::prelude::v1::test]
    fn enable_persists_flag_when_valid_auth_json_exists() {
        let _lock = crate::test_support::env_lock();
        let _guard = crate::test_support::EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([8u8; 32], base64::URL_SAFE_NO_PAD),
        );
        let node_did = test_node_did(8);
        let tmp = tempdir().unwrap();
        seed_link_state(tmp.path(), "office");
        seed_auth_state(tmp.path(), "https://api.tinycloud.link", &node_did);

        let report = enable(
            tmp.path(),
            Some(&Keys::Auto.into()),
            TunnelEnableArgs::default(),
        )
        .unwrap();
        assert!(report.tunnel_enabled);
        assert!(!report.connected);
        assert_eq!(
            report.remote_url.as_deref(),
            Some("https://office.tinycloud.link")
        );

        let paths = LinkPaths::from_data_root(tmp.path());
        let reloaded = state::read_state(&paths).unwrap().unwrap();
        assert!(reloaded.tunnel_enabled);
        assert_eq!(reloaded.name, "office");
    }

    #[::core::prelude::v1::test]
    fn enable_respects_service_url_override() {
        let _lock = crate::test_support::env_lock();
        let _guard = crate::test_support::EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([9u8; 32], base64::URL_SAFE_NO_PAD),
        );
        let node_did = test_node_did(9);
        let tmp = tempdir().unwrap();
        seed_link_state(tmp.path(), "office");
        seed_auth_state(tmp.path(), "https://staging.tinycloud.link", &node_did);

        let report = enable(
            tmp.path(),
            Some(&Keys::Auto.into()),
            TunnelEnableArgs {
                service_url: Some("https://staging.tinycloud.link".to_string()),
                days: None,
                no_wait: false,
            },
        )
        .unwrap();
        assert_eq!(
            report.service_url.as_deref(),
            Some("https://staging.tinycloud.link")
        );
    }

    #[::core::prelude::v1::test]
    fn enable_no_wait_returns_delegation_required_when_pending() {
        let _lock = crate::test_support::env_lock();
        let _guard = crate::test_support::EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([10u8; 32], base64::URL_SAFE_NO_PAD),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            use std::io::{Read, Write};
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf);
                let body = r#"{"error":"delegation_pending"}"#;
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let tmp = tempdir().unwrap();
        seed_link_state(tmp.path(), "office");
        let err = enable(
            tmp.path(),
            Some(&Keys::Auto.into()),
            TunnelEnableArgs {
                service_url: Some(format!("http://{addr}")),
                days: Some(30),
                no_wait: true,
            },
        )
        .unwrap_err();
        let _ = server_thread.join();

        let link_err = err
            .downcast_ref::<LinkError>()
            .expect("error should be LinkError::DelegationRequired");
        match link_err {
            LinkError::DelegationRequired {
                start_url: Some(url),
                ..
            } => {
                assert!(url.contains("name=office"));
                assert!(url.contains("days=30"));
            }
            other => panic!("expected DelegationRequired with start_url, got {other:?}"),
        }
    }

    #[::core::prelude::v1::test]
    fn disable_clears_flag_and_runtime_marker() {
        let _lock = crate::test_support::env_lock();
        let _guard = crate::test_support::EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([11u8; 32], base64::URL_SAFE_NO_PAD),
        );
        let node_did = test_node_did(11);
        let tmp = tempdir().unwrap();
        seed_link_state(tmp.path(), "office");
        seed_auth_state(tmp.path(), "https://api.tinycloud.link", &node_did);
        enable(
            tmp.path(),
            Some(&Keys::Auto.into()),
            TunnelEnableArgs::default(),
        )
        .unwrap();

        let paths = LinkPaths::from_data_root(tmp.path());
        state::write_tunnel_runtime_state(
            &paths,
            &TunnelRuntimeState {
                connected: true,
                last_error: None,
            },
        )
        .unwrap();

        let report = disable(tmp.path()).unwrap();
        assert!(!report.tunnel_enabled);
        assert!(!report.connected);
        assert!(state::read_tunnel_runtime_state(&paths).unwrap().is_none());

        // The link claim itself must survive `tunnel disable` — only `link disable` removes it.
        let reloaded = state::read_state(&paths).unwrap().unwrap();
        assert_eq!(reloaded.name, "office");
        assert!(!reloaded.tunnel_enabled);
    }

    #[::core::prelude::v1::test]
    fn disable_without_any_state_is_a_no_op() {
        let tmp = tempdir().unwrap();
        let report = disable(tmp.path()).unwrap();
        assert!(!report.tunnel_enabled);
    }

    #[::core::prelude::v1::test]
    fn status_reports_disabled_when_link_is_not_enabled() {
        let tmp = tempdir().unwrap();
        let report = status(tmp.path()).unwrap();
        assert!(!report.tunnel_enabled);
        assert!(!report.connected);
    }

    #[::core::prelude::v1::test]
    fn status_surfaces_runtime_connection_state() {
        let _lock = crate::test_support::env_lock();
        let _guard = crate::test_support::EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([12u8; 32], base64::URL_SAFE_NO_PAD),
        );
        let node_did = test_node_did(12);
        let tmp = tempdir().unwrap();
        seed_link_state(tmp.path(), "office");
        seed_auth_state(tmp.path(), "https://api.tinycloud.link", &node_did);
        enable(
            tmp.path(),
            Some(&Keys::Auto.into()),
            TunnelEnableArgs::default(),
        )
        .unwrap();

        let paths = LinkPaths::from_data_root(tmp.path());
        state::write_tunnel_runtime_state(
            &paths,
            &TunnelRuntimeState {
                connected: false,
                last_error: Some("delegation expired".to_string()),
            },
        )
        .unwrap();

        let report = status(tmp.path()).unwrap();
        assert!(report.tunnel_enabled);
        assert!(!report.connected);
        assert_eq!(report.last_error.as_deref(), Some("delegation expired"));
    }

    #[::core::prelude::v1::test]
    fn read_enabled_tunnel_config_requires_tunnel_enabled() {
        let _lock = crate::test_support::env_lock();
        let _guard = crate::test_support::EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([13u8; 32], base64::URL_SAFE_NO_PAD),
        );
        let node_did = test_node_did(13);
        let tmp = tempdir().unwrap();
        seed_link_state(tmp.path(), "office");
        assert!(read_enabled_tunnel_config(tmp.path()).is_err());

        seed_auth_state(tmp.path(), "https://api.tinycloud.link", &node_did);
        enable(
            tmp.path(),
            Some(&Keys::Auto.into()),
            TunnelEnableArgs::default(),
        )
        .unwrap();

        let (name, service_url) = read_enabled_tunnel_config(tmp.path()).unwrap();
        assert_eq!(name, "office");
        assert_eq!(service_url, "https://api.tinycloud.link");
    }

    #[::core::prelude::v1::test]
    fn load_enabled_state_is_none_when_tunnel_disabled() {
        let _lock = crate::test_support::env_lock();
        let _guard = crate::test_support::EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([14u8; 32], base64::URL_SAFE_NO_PAD),
        );
        let node_did = test_node_did(14);
        let tmp = tempdir().unwrap();
        seed_link_state(tmp.path(), "office");
        assert!(load_enabled_state(tmp.path()).unwrap().is_none());

        seed_auth_state(tmp.path(), "https://api.tinycloud.link", &node_did);
        enable(
            tmp.path(),
            Some(&Keys::Auto.into()),
            TunnelEnableArgs::default(),
        )
        .unwrap();
        assert!(load_enabled_state(tmp.path()).unwrap().is_some());
    }
}
