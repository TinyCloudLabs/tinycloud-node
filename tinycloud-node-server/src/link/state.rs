//! Persistence for link state (`state.json`), OpenKey delegation (`auth.json`),
//! and TLS artifacts.
//!
//! Layout (all under `dataPath/link/`):
//!   - `auth.json`           — OpenKey delegation metadata (0600), retained across `link disable`
//!   - `state.json`          — {version, name, serviceUrl, lastLanIps, certNotAfter, bind, tunnelEnabled, tunnelServiceUrl}
//!   - `tls/current`         — symlink to the active generation directory
//!   - `tls/gen-*/key.pem`   — CSR private key (0600)
//!   - `tls/gen-*/cert.pem`  — signed cert chain from the service (0600)
//!   - `listener-state.json` — last-observed LAN TLS listener bind result (see `ListenerState`)
//!   - `tunnel-state.json`   — last-observed tunnel connection state (see `TunnelRuntimeState`)
//!   - `state.lock`          — advisory lock guarding `state.json` updates
//!
//! `tunnelEnabled`/`tunnelServiceUrl` live on `state.json` alongside the
//! claimed name so `tinycloud node tunnel` reuses the name claimed by
//! `link enable` and shares one advisory lock.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

use super::DEFAULT_SERVICE_URL;

pub const LINK_DIR: &str = "link";
pub const AUTH_FILE: &str = "auth.json";
pub const AUTH_STATE_VERSION: u32 = 1;
pub const STATE_FILE: &str = "state.json";
pub const TLS_DIR: &str = "tls";
pub const TLS_KEY_FILE: &str = "key.pem";
pub const TLS_CERT_FILE: &str = "cert.pem";
pub const TLS_CURRENT_LINK: &str = "current";
const TLS_GENERATION_PREFIX: &str = "gen-";
/// Prefix of the temp symlink `private_file::temp_path` derives for `current`.
const TLS_STAGED_LINK_PREFIX: &str = ".current.tmp-";
pub const LISTENER_STATE_FILE: &str = "listener-state.json";
pub const TUNNEL_STATE_FILE: &str = "tunnel-state.json";
pub const LOCK_FILE: &str = "state.lock";

/// Persistent `auth.json` shape storing the node's OpenKey delegation metadata
/// with `0600` permissions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LinkAuthState {
    pub version: u32,
    pub service_url: String,
    pub delegation_cid: String,
    pub root_did: String,
    pub node_did: String,
    pub issued_at: String,
    pub expires_at: String,
    pub tos_version: String,
}

/// Persistent state.json shape written to disk with 0600 perms.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LinkState {
    /// Persisted schema version so we can migrate later without breaking reads.
    pub version: u32,
    /// The claimed name label (`office` in `office.local.tinycloud.link`).
    pub name: String,
    /// Service base URL — usually the default, but overridable via CLI/config.
    pub service_url: String,
    /// Last LAN IPs the node claimed. The auto-renew task re-claims when the
    /// current LAN IP set differs from this snapshot.
    pub last_lan_ips: Vec<String>,
    /// ISO-8601 UTC notAfter from the most recent cert, if any. Used to drive
    /// the "renew when <30 days from expiry" branch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<String>,
    /// Bind address the LAN TLS listener should use when `serve` starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// Whether `tinycloud node tunnel enable` has been run for this name.
    /// Requires a name already claimed via `link enable` (this same
    /// `state.json`). Old `state.json` files without this field default to
    /// `false` via `#[serde(default)]`.
    #[serde(default)]
    pub tunnel_enabled: bool,
    /// Override for the tunnel relay base URL. `None` means "use
    /// `service_url` above" (the common case — the same tinycloud.link
    /// deployment handles `/v1/names`, `/v1/certs`, and `/v1/tunnel`).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tunnel_service_url: Option<String>,
}

impl LinkState {
    pub fn new(name: String, service_url: String, bind: Option<String>) -> Self {
        Self {
            version: 1,
            name,
            service_url,
            last_lan_ips: Vec::new(),
            cert_not_after: None,
            bind,
            tunnel_enabled: false,
            tunnel_service_url: None,
        }
    }

    /// The tunnel relay base URL to use: `tunnel_service_url` if set,
    /// otherwise the same `service_url` used for claim/cert.
    pub fn effective_tunnel_service_url(&self) -> String {
        self.tunnel_service_url
            .clone()
            .unwrap_or_else(|| self.service_url.clone())
    }
}

pub struct LinkPaths {
    pub root: PathBuf,
    pub auth_path: PathBuf,
    pub state_path: PathBuf,
    pub tls_dir: PathBuf,
    pub key_path: PathBuf,
    pub cert_path: PathBuf,
    pub listener_state_path: PathBuf,
    pub tunnel_state_path: PathBuf,
    pub lock_path: PathBuf,
}

impl LinkPaths {
    pub fn from_data_root(data_root: &Path) -> Self {
        let root = data_root.join(LINK_DIR);
        let auth_path = root.join(AUTH_FILE);
        let tls_dir = root.join(TLS_DIR);
        let current_dir = tls_dir.join(TLS_CURRENT_LINK);
        let key_path = current_dir.join(TLS_KEY_FILE);
        let cert_path = current_dir.join(TLS_CERT_FILE);
        let state_path = root.join(STATE_FILE);
        let listener_state_path = root.join(LISTENER_STATE_FILE);
        let tunnel_state_path = root.join(TUNNEL_STATE_FILE);
        let lock_path = root.join(LOCK_FILE);
        Self {
            root,
            auth_path,
            state_path,
            tls_dir,
            key_path,
            cert_path,
            listener_state_path,
            tunnel_state_path,
            lock_path,
        }
    }
}

pub fn ensure_link_dirs(paths: &LinkPaths) -> Result<()> {
    fs::create_dir_all(&paths.root)
        .with_context(|| format!("failed to create {}", paths.root.display()))?;
    fs::create_dir_all(&paths.tls_dir)
        .with_context(|| format!("failed to create {}", paths.tls_dir.display()))?;
    Ok(())
}

pub fn read_auth_state(paths: &LinkPaths) -> Result<Option<LinkAuthState>> {
    match fs::read(&paths.auth_path) {
        Ok(bytes) => {
            let state: LinkAuthState = serde_json::from_slice(&bytes)
                .with_context(|| format!("failed to parse {}", paths.auth_path.display()))?;
            Ok(Some(state))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("failed to read {}", paths.auth_path.display()))?
        }
    }
}

pub fn write_auth_state(paths: &LinkPaths, state: &LinkAuthState) -> Result<()> {
    ensure_link_dirs(paths)?;
    let rendered = serde_json::to_vec_pretty(state)?;
    write_private_file(&paths.auth_path, &rendered)
}

pub fn remove_auth_state(paths: &LinkPaths) -> Result<()> {
    remove_file_if_exists(&paths.auth_path)
}

pub fn read_state(paths: &LinkPaths) -> Result<Option<LinkState>> {
    match fs::read(&paths.state_path) {
        Ok(bytes) => {
            let state: LinkState = serde_json::from_slice(&bytes)
                .with_context(|| format!("failed to parse {}", paths.state_path.display()))?;
            Ok(Some(state))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("failed to read {}", paths.state_path.display()))?
        }
    }
}

pub fn write_state(paths: &LinkPaths, state: &LinkState) -> Result<()> {
    ensure_link_dirs(paths)?;
    let rendered = serde_json::to_vec_pretty(state)?;
    write_private_file(&paths.state_path, &rendered)
}

/// Publish `key_pem` and `cert_pem` as one pair.
///
/// Both files are written (atomically, 0600) into a fresh generation
/// directory under `tls/`; the `tls/current` symlink is then renamed to point
/// at it. A reader that resolves `current` once sees either the previous pair
/// or the new pair, never a key from one and a certificate from the other.
/// A crash before the swap leaves the previous pair active and an unreferenced
/// generation directory, which the next publish removes.
pub fn write_tls_material(paths: &LinkPaths, key_pem: &str, cert_pem: &str) -> Result<()> {
    use crate::private_file::{sync_dir, temp_path};

    ensure_link_dirs(paths)?;
    let generation = new_generation_name();
    let generation_dir = paths.tls_dir.join(&generation);
    create_private_dir(&generation_dir)?;
    write_private_file(&generation_dir.join(TLS_KEY_FILE), key_pem.as_bytes())?;
    write_private_file(&generation_dir.join(TLS_CERT_FILE), cert_pem.as_bytes())?;
    sync_dir(&generation_dir)?;

    let current = paths.tls_dir.join(TLS_CURRENT_LINK);
    let staged = temp_path(&paths.tls_dir, &current);
    publish_symlink(&generation, &staged, &current)?;
    sync_dir(&paths.tls_dir)?;

    remove_stale_tls_files(paths, &generation);
    Ok(())
}

/// Read the published key and certificate from one generation.
///
/// Falls back to the pre-generation layout (`tls/key.pem`, `tls/cert.pem`)
/// when no pair has been published yet.
pub fn read_tls_material(paths: &LinkPaths) -> Result<(String, String)> {
    let current = paths.tls_dir.join(TLS_CURRENT_LINK);
    let mut attempts = 0;
    loop {
        let target = match fs::read_link(&current) {
            Ok(target) => Some(target),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(err).with_context(|| format!("failed to read {}", current.display()))
            }
        };
        let dir = match &target {
            Some(target) => paths.tls_dir.join(target),
            None => paths.tls_dir.clone(),
        };
        match read_pair(&dir) {
            Ok(pair) => return Ok(pair),
            Err(err) => {
                // A publish may have swapped `current` and removed the
                // generation we resolved; retry against the new one.
                attempts += 1;
                let moved = fs::read_link(&current).ok() != target;
                if !moved || attempts >= 3 {
                    return Err(err);
                }
            }
        }
    }
}

fn read_pair(dir: &Path) -> Result<(String, String)> {
    let key_path = dir.join(TLS_KEY_FILE);
    let cert_path = dir.join(TLS_CERT_FILE);
    let key_pem = fs::read_to_string(&key_path)
        .with_context(|| format!("failed to read {}", key_path.display()))?;
    let cert_pem = fs::read_to_string(&cert_path)
        .with_context(|| format!("failed to read {}", cert_path.display()))?;
    Ok((key_pem, cert_pem))
}

fn new_generation_name() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!("{TLS_GENERATION_PREFIX}{nanos:x}-{}", std::process::id())
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("failed to create {}", path.display()))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir(path).with_context(|| format!("failed to create {}", path.display()))
}

/// Atomically point `link` at `target` (a name relative to `link`'s directory).
#[cfg(unix)]
fn publish_symlink(target: &str, staged: &Path, link: &Path) -> Result<()> {
    // `staged` is a name this process chose; a leftover from a crashed
    // publish (same pid and counter) is ours to replace.
    let _ = fs::remove_file(staged);
    std::os::unix::fs::symlink(target, staged)
        .with_context(|| format!("failed to create {}", staged.display()))?;
    if let Err(err) = fs::rename(staged, link) {
        let _ = fs::remove_file(staged);
        return Err(err).with_context(|| format!("failed to publish {}", link.display()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn publish_symlink(_target: &str, _staged: &Path, _link: &Path) -> Result<()> {
    anyhow::bail!("TLS pair publication requires a unix platform")
}

/// Best-effort removal of superseded generations, leftover temp links and the
/// pre-generation `key.pem`/`cert.pem`. The new pair is already published, so
/// failures here are harmless.
fn remove_stale_tls_files(paths: &LinkPaths, keep: &str) {
    let Ok(entries) = fs::read_dir(&paths.tls_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if name.starts_with(TLS_GENERATION_PREFIX) && name != keep {
            let _ = fs::remove_dir_all(&path);
        } else if name == TLS_KEY_FILE
            || name == TLS_CERT_FILE
            || name.starts_with(TLS_STAGED_LINK_PREFIX)
        {
            let _ = fs::remove_file(&path);
        }
    }
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("failed to remove {}", path.display())),
    }
}

/// Remove link runtime artifacts (`state.json`, `tls/`, `listener-state.json`,
/// `tunnel-state.json`, `state.lock`) while retaining `auth.json` if present.
/// Only explicit `link revoke` removes `auth.json`.
pub fn remove_link_dir(paths: &LinkPaths) -> Result<()> {
    remove_file_if_exists(&paths.state_path)?;
    match fs::remove_dir_all(&paths.tls_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to remove {}", paths.tls_dir.display()))
        }
    }
    remove_file_if_exists(&paths.listener_state_path)?;
    remove_file_if_exists(&paths.tunnel_state_path)?;
    remove_file_if_exists(&paths.lock_path)?;
    match fs::remove_dir(&paths.root) {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err).with_context(|| format!("failed to remove {}", paths.root.display())),
    }
}

pub fn default_service_url() -> String {
    DEFAULT_SERVICE_URL.to_string()
}

/// Write `contents` to `path` atomically with mode `0600` (see
/// [`crate::private_file`]).
fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    crate::private_file::write_private_file_atomic(path, contents)
}

/// Observed bind result for the LAN TLS listener, written by `serve` and read
/// by `service status --json` so the reported `linkListener` state reflects
/// what actually happened (a failed bind) rather than being inferred purely
/// from whether the node process is running.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ListenerState {
    pub bound: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn write_listener_state(paths: &LinkPaths, state: &ListenerState) -> Result<()> {
    ensure_link_dirs(paths)?;
    let rendered = serde_json::to_vec_pretty(state)?;
    fs::write(&paths.listener_state_path, rendered)
        .with_context(|| format!("failed to write {}", paths.listener_state_path.display()))
}

pub fn read_listener_state(paths: &LinkPaths) -> Result<Option<ListenerState>> {
    match fs::read(&paths.listener_state_path) {
        Ok(bytes) => {
            let state: ListenerState = serde_json::from_slice(&bytes).with_context(|| {
                format!("failed to parse {}", paths.listener_state_path.display())
            })?;
            Ok(Some(state))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err)
            .with_context(|| format!("failed to read {}", paths.listener_state_path.display())),
    }
}

/// Observed state of the outbound tunnel WebSocket, written by the `serve`
/// tunnel task and read by `service status --json` / `tunnel status --json`
/// so the reported connection state reflects what actually happened rather
/// than being inferred purely from whether the node process is running.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TunnelRuntimeState {
    pub connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

pub fn write_tunnel_runtime_state(paths: &LinkPaths, state: &TunnelRuntimeState) -> Result<()> {
    ensure_link_dirs(paths)?;
    let rendered = serde_json::to_vec_pretty(state)?;
    fs::write(&paths.tunnel_state_path, rendered)
        .with_context(|| format!("failed to write {}", paths.tunnel_state_path.display()))
}

pub fn read_tunnel_runtime_state(paths: &LinkPaths) -> Result<Option<TunnelRuntimeState>> {
    match fs::read(&paths.tunnel_state_path) {
        Ok(bytes) => {
            let state: TunnelRuntimeState = serde_json::from_slice(&bytes).with_context(|| {
                format!("failed to parse {}", paths.tunnel_state_path.display())
            })?;
            Ok(Some(state))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err)
            .with_context(|| format!("failed to read {}", paths.tunnel_state_path.display())),
    }
}

/// Remove the tunnel runtime marker (used by `tunnel disable` so a stale
/// `connected: true` doesn't linger after the tunnel task stops).
pub fn remove_tunnel_runtime_state(paths: &LinkPaths) -> Result<()> {
    match fs::remove_file(&paths.tunnel_state_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err)
            .with_context(|| format!("failed to remove {}", paths.tunnel_state_path.display())),
    }
}

/// Advisory exclusive lock over `state.json`, held for the duration of a
/// `link enable`/`disable`/`renew` or `tunnel enable`/`disable` mutation.
/// Guards against two races: the CLI and the in-process auto-renew loop
/// mutating `state.json` concurrently, and two overlapping CLI invocations
/// doing the same.
#[cfg(unix)]
pub struct StateLock {
    _file: fs::File,
}

#[cfg(unix)]
impl StateLock {
    pub fn acquire(paths: &LinkPaths) -> Result<Self> {
        ensure_link_dirs(paths)?;
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            // The lock file's contents are never read — only its existence
            // and the `flock` held on it matter — so there's nothing to
            // preserve across opens.
            .truncate(false)
            .open(&paths.lock_path)
            .with_context(|| format!("failed to open {}", paths.lock_path.display()))?;
        use std::os::unix::io::AsRawFd;
        // SAFETY: `file` stays alive for the lifetime of the returned lock,
        // so `fd` remains valid for the `flock` call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to lock {}", paths.lock_path.display()));
        }
        Ok(Self { _file: file })
    }
}

#[cfg(not(unix))]
pub struct StateLock;

#[cfg(not(unix))]
impl StateLock {
    pub fn acquire(_paths: &LinkPaths) -> Result<Self> {
        Ok(Self)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    #[::core::prelude::v1::test]
    fn state_roundtrip_and_permissions_are_0600() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        let state = LinkState {
            version: 1,
            name: "mynode".to_string(),
            service_url: "https://api.tinycloud.link".to_string(),
            last_lan_ips: vec!["192.168.1.5".to_string()],
            cert_not_after: Some("2026-08-15T00:00:00Z".to_string()),
            bind: Some("0.0.0.0:8443".to_string()),
            tunnel_enabled: false,
            tunnel_service_url: None,
        };

        write_state(&paths, &state).unwrap();
        let mode = fs::metadata(&paths.state_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "state.json must be 0600");

        let reloaded = read_state(&paths).unwrap().unwrap();
        assert_eq!(reloaded, state);
    }

    #[::core::prelude::v1::test]
    fn auth_state_roundtrip_permissions_and_removal() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        assert!(read_auth_state(&paths).unwrap().is_none());

        let auth = LinkAuthState {
            version: AUTH_STATE_VERSION,
            service_url: "https://api.tinycloud.link".to_string(),
            delegation_cid: "bagaaiera123".to_string(),
            root_did: "did:pkh:eip155:1:0x1111111111111111111111111111111111111111".to_string(),
            node_did: "did:key:z6MkpTestNode".to_string(),
            issued_at: "2026-12-01T00:00:00Z".to_string(),
            expires_at: "2027-03-01T00:00:00Z".to_string(),
            tos_version: "2026-11-01".to_string(),
        };

        write_auth_state(&paths, &auth).unwrap();
        let mode = fs::metadata(&paths.auth_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "auth.json must be 0600");

        let reloaded = read_auth_state(&paths).unwrap().unwrap();
        assert_eq!(reloaded, auth);

        remove_auth_state(&paths).unwrap();
        assert!(read_auth_state(&paths).unwrap().is_none());
        // Removing an already-absent auth.json is a no-op.
        remove_auth_state(&paths).unwrap();
    }

    #[::core::prelude::v1::test]
    fn remove_link_dir_keeps_auth_json_while_clearing_link_state() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());

        let auth = LinkAuthState {
            version: AUTH_STATE_VERSION,
            service_url: "https://api.tinycloud.link".to_string(),
            delegation_cid: "bagaaiera123".to_string(),
            root_did: "did:key:z6MkRoot".to_string(),
            node_did: "did:key:z6MkNode".to_string(),
            issued_at: "2026-12-01T00:00:00Z".to_string(),
            expires_at: "2027-03-01T00:00:00Z".to_string(),
            tos_version: "2026-11-01".to_string(),
        };
        write_auth_state(&paths, &auth).unwrap();
        write_state(
            &paths,
            &LinkState::new("office".to_string(), default_service_url(), None),
        )
        .unwrap();
        write_tls_material(&paths, "KEY", "CERT").unwrap();
        write_listener_state(
            &paths,
            &ListenerState {
                bound: true,
                bind_addr: None,
                error: None,
            },
        )
        .unwrap();
        write_tunnel_runtime_state(
            &paths,
            &TunnelRuntimeState {
                connected: true,
                last_error: None,
            },
        )
        .unwrap();
        {
            let _lock = StateLock::acquire(&paths).unwrap();
        }

        remove_link_dir(&paths).unwrap();

        assert!(!paths.state_path.exists());
        assert!(!paths.tls_dir.exists());
        assert!(!paths.listener_state_path.exists());
        assert!(!paths.tunnel_state_path.exists());
        assert!(!paths.lock_path.exists());
        assert_eq!(read_auth_state(&paths).unwrap(), Some(auth));
    }

    #[::core::prelude::v1::test]
    fn tls_material_written_with_0600_permissions() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        write_tls_material(&paths, "-----KEY-----\n", "-----CERT-----\n").unwrap();

        for path in [&paths.key_path, &paths.cert_path] {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} must be 0600", path.display());
        }
    }

    #[::core::prelude::v1::test]
    fn legacy_state_json_with_sequence_is_ignored_cleanly() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        ensure_link_dirs(&paths).unwrap();
        fs::write(
            &paths.state_path,
            r#"{"version":1,"name":"office","serviceUrl":"https://api.tinycloud.link","sequence":7,"lastLanIps":["192.168.1.5"]}"#,
        )
        .unwrap();

        let reloaded = read_state(&paths).unwrap().unwrap();
        assert_eq!(reloaded.name, "office");
        write_state(&paths, &reloaded).unwrap();
        let written = fs::read_to_string(&paths.state_path).unwrap();
        assert!(!written.contains("sequence"));
    }

    #[::core::prelude::v1::test]
    fn missing_state_returns_none() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        assert!(read_state(&paths).unwrap().is_none());
    }

    #[::core::prelude::v1::test]
    fn listener_state_roundtrips() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        assert!(read_listener_state(&paths).unwrap().is_none());

        let state = ListenerState {
            bound: false,
            bind_addr: Some("0.0.0.0:8443".to_string()),
            error: Some("address already in use".to_string()),
        };
        write_listener_state(&paths, &state).unwrap();
        assert_eq!(read_listener_state(&paths).unwrap().unwrap(), state);
    }

    #[::core::prelude::v1::test]
    fn state_lock_can_be_reacquired_after_release() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        {
            let _lock = StateLock::acquire(&paths).unwrap();
        }
        // Dropping the first lock must release it — acquiring again must not
        // deadlock.
        let _lock = StateLock::acquire(&paths).unwrap();
    }

    #[::core::prelude::v1::test]
    fn tunnel_runtime_state_roundtrips_and_removes() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        assert!(read_tunnel_runtime_state(&paths).unwrap().is_none());

        let state = TunnelRuntimeState {
            connected: true,
            last_error: None,
        };
        write_tunnel_runtime_state(&paths, &state).unwrap();
        assert_eq!(read_tunnel_runtime_state(&paths).unwrap().unwrap(), state);

        remove_tunnel_runtime_state(&paths).unwrap();
        assert!(read_tunnel_runtime_state(&paths).unwrap().is_none());
    }

    #[::core::prelude::v1::test]
    fn old_state_json_without_tunnel_fields_defaults_to_disabled() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        ensure_link_dirs(&paths).unwrap();
        // Simulate a state.json written before TC-252 added the tunnel
        // fields — no tunnelEnabled/tunnelServiceUrl keys at all.
        fs::write(
            &paths.state_path,
            r#"{"version":1,"name":"office","serviceUrl":"https://api.tinycloud.link","sequence":2,"lastLanIps":["192.168.1.5"]}"#,
        )
        .unwrap();

        let state = read_state(&paths).unwrap().unwrap();
        assert!(!state.tunnel_enabled);
        assert_eq!(state.tunnel_service_url, None);
        assert_eq!(state.effective_tunnel_service_url(), state.service_url);
    }

    #[::core::prelude::v1::test]
    fn effective_tunnel_service_url_prefers_override() {
        let mut state = LinkState::new(
            "office".to_string(),
            "https://api.tinycloud.link".to_string(),
            None,
        );
        assert_eq!(
            state.effective_tunnel_service_url(),
            "https://api.tinycloud.link"
        );
        state.tunnel_service_url = Some("https://staging.tinycloud.link".to_string());
        assert_eq!(
            state.effective_tunnel_service_url(),
            "https://staging.tinycloud.link"
        );
    }

    fn gen_dirs(paths: &LinkPaths) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&paths.tls_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(TLS_GENERATION_PREFIX))
            .collect();
        v.sort();
        v
    }

    #[::core::prelude::v1::test]
    fn tls_pair_is_read_from_one_generation_and_old_ones_are_removed() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        write_tls_material(&paths, "KEY-1", "CERT-1").unwrap();
        write_tls_material(&paths, "KEY-2", "CERT-2").unwrap();

        assert_eq!(
            read_tls_material(&paths).unwrap(),
            ("KEY-2".to_string(), "CERT-2".to_string())
        );
        assert_eq!(fs::read_to_string(&paths.key_path).unwrap(), "KEY-2");
        assert_eq!(fs::read_to_string(&paths.cert_path).unwrap(), "CERT-2");
        assert_eq!(gen_dirs(&paths).len(), 1);
    }

    #[::core::prelude::v1::test]
    fn interrupted_publish_leaves_previous_pair_active() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        write_tls_material(&paths, "KEY-1", "CERT-1").unwrap();

        // A publish that died after writing the new key but before the swap.
        let orphan = paths.tls_dir.join("gen-orphan");
        fs::create_dir(&orphan).unwrap();
        fs::write(orphan.join(TLS_KEY_FILE), "KEY-2").unwrap();

        assert_eq!(
            read_tls_material(&paths).unwrap(),
            ("KEY-1".to_string(), "CERT-1".to_string())
        );

        write_tls_material(&paths, "KEY-3", "CERT-3").unwrap();
        assert_eq!(
            read_tls_material(&paths).unwrap(),
            ("KEY-3".to_string(), "CERT-3".to_string())
        );
        assert_eq!(gen_dirs(&paths).len(), 1, "orphan generation is removed");
    }

    #[::core::prelude::v1::test]
    fn legacy_flat_layout_is_read_then_replaced_by_a_generation() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        ensure_link_dirs(&paths).unwrap();
        fs::write(paths.tls_dir.join(TLS_KEY_FILE), "OLD-KEY").unwrap();
        fs::write(paths.tls_dir.join(TLS_CERT_FILE), "OLD-CERT").unwrap();
        assert_eq!(
            read_tls_material(&paths).unwrap(),
            ("OLD-KEY".to_string(), "OLD-CERT".to_string())
        );

        write_tls_material(&paths, "KEY", "CERT").unwrap();
        assert_eq!(
            read_tls_material(&paths).unwrap(),
            ("KEY".to_string(), "CERT".to_string())
        );
        assert!(!paths.tls_dir.join(TLS_KEY_FILE).exists());
        assert!(!paths.tls_dir.join(TLS_CERT_FILE).exists());
    }

    #[::core::prelude::v1::test]
    fn publish_survives_a_stale_staged_link_and_removes_leftovers() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        ensure_link_dirs(&paths).unwrap();
        let current = paths.tls_dir.join(TLS_CURRENT_LINK);
        let staged = paths.tls_dir.join(".current.tmp-stale");
        std::os::unix::fs::symlink("gen-missing", &staged).unwrap();
        // Same name as the one a new publish would choose.
        publish_symlink("gen-a", &staged, &current).unwrap();
        assert_eq!(fs::read_link(&current).unwrap().to_str(), Some("gen-a"));

        let leftover = paths.tls_dir.join(".current.tmp-old");
        std::os::unix::fs::symlink("gen-x", &leftover).unwrap();
        write_tls_material(&paths, "KEY", "CERT").unwrap();
        assert!(fs::symlink_metadata(&leftover).is_err());
    }
    #[::core::prelude::v1::test]
    fn generation_directory_is_private() {
        let tmp = tempdir().unwrap();
        let paths = LinkPaths::from_data_root(tmp.path());
        write_tls_material(&paths, "KEY", "CERT").unwrap();
        let dir = paths.tls_dir.join(&gen_dirs(&paths)[0]);
        assert_eq!(
            fs::metadata(dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
