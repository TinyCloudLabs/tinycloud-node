use crate::runtime;
use anyhow::{anyhow, bail, Context, Result};
use reqwest::blocking::Client as BlockingClient;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    num::NonZeroU16,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use crate::{
    config::Config,
    node_control::key_provider::{self, BackupResult},
};

use super::paths::{
    dir_to_json_string, systemd_system_group_gid, KeyBackend, LogMode, Manager, Platform, Profile,
    ProfilePaths, CONTROL_CONTRACT_VERSION, SERVICE_LABEL, SYSTEMD_SYSTEM_GROUP,
};

const NODE_BINARY_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceManifest {
    pub contract_version: String,
    pub profile: Profile,
    pub platform: Platform,
    pub manager: Manager,
    pub version: String,
    pub config_path: String,
    pub data_path: String,
    pub log_mode: LogMode,
    pub key_backend: KeyBackend,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ControlManifest {
    pub contract_version: String,
    pub host: String,
    pub port: u16,
    pub pid: Option<u32>,
    pub token_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicApi {
    pub address: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    pub contract_version: String,
    pub profile: Profile,
    pub platform: Platform,
    pub manager: Manager,
    pub state: ServiceState,
    pub pid: Option<u32>,
    pub enabled_at_login: bool,
    pub version: Option<String>,
    pub public_api: PublicApi,
    pub config_path: String,
    pub data_path: String,
    pub log_mode: Option<LogMode>,
    pub key_backend: Option<KeyBackend>,
    pub identity_ready: bool,
    pub node_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_api: Option<ControlApiAnnotation>,
    // v1-link additions — see docs/specs/node-control-plane-v1.md §3.9.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_listener: Option<LinkListenerState>,
    /// Set when the LAN TLS listener's last bind attempt failed — sourced
    /// from the on-disk listener-state marker `serve` writes, not inferred
    /// from process state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_listener_error: Option<String>,
    // TC-252 additions — see docs/specs/node-control-plane-v1.md §3.10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_connected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_remote_url: Option<String>,
    /// Set when the tunnel connection's last attempt failed — sourced from
    /// the on-disk tunnel-state marker `serve` writes, not inferred from
    /// process state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_last_error: Option<String>,
}

/// v1-link — the observed state of the LAN TLS terminator surfaced through
/// `service status --json`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LinkListenerState {
    Disabled,
    Stopped,
    Running,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceState {
    NotInstalled,
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ControlApiAnnotation {
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub contract_version: String,
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub name: String,
    pub status: DoctorCheckStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DoctorCheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone)]
pub struct DiscoveredService {
    pub manifest: ServiceManifest,
    pub paths: ProfilePaths,
}

#[derive(Debug, Clone)]
struct ControlSession {
    client: BlockingClient,
    base_url: String,
    token: String,
}

pub fn current_profile_paths() -> ProfilePaths {
    Profile::default_for_host().paths()
}

fn installed_or_current_paths() -> Result<ProfilePaths> {
    Ok(discover_installed_service()?
        .map(|installed| installed.paths)
        .unwrap_or_else(current_profile_paths))
}

fn effective_config(paths: &ProfilePaths) -> Result<Config> {
    let figment = runtime::serve_config_figment(&paths.config_path)?;
    let mut config = figment.extract::<Config>()?;
    config.storage.resolve();
    Ok(config)
}

fn identity_source_warnings(paths: &ProfilePaths, control_config: Option<&Value>) -> Vec<String> {
    let mut warnings = Vec::new();
    let static_source = match control_config {
        Some(config) => matches!(
            config
                .get("config")
                .and_then(|config| config.get("keyProvider"))
                .and_then(|key_provider| key_provider.get("backend"))
                .and_then(|backend| backend.as_str()),
            Some("static")
        ),
        None => {
            let file_static = effective_config(paths)
                .ok()
                .map(|config| matches!(config.keys.source, crate::config::Keys::Static(_)))
                .unwrap_or(false);
            let env_static = std::env::var_os("TINYCLOUD_KEYS_SECRET").is_some();
            file_static || env_static
        }
    };

    if static_source {
        warnings.push("legacy static key source is deprecated for desktop installs".into());
    }
    warnings
}

pub fn default_service_status() -> ServiceStatus {
    let paths = current_profile_paths();
    ServiceStatus {
        contract_version: CONTROL_CONTRACT_VERSION.to_string(),
        profile: paths.profile,
        platform: paths.platform,
        manager: paths.manager,
        state: ServiceState::NotInstalled,
        pid: None,
        enabled_at_login: false,
        version: Some(NODE_BINARY_VERSION.to_string()),
        public_api: public_api_from_config(&paths.config_path),
        config_path: paths.config_path_json(),
        data_path: paths.data_root_json(),
        log_mode: Some(paths.profile.log_mode()),
        key_backend: None,
        identity_ready: false,
        node_did: None,
        control_api: None,
        link_name: None,
        local_url: None,
        cert_not_after: None,
        link_listener: None,
        link_listener_error: None,
        tunnel_enabled: None,
        tunnel_connected: None,
        tunnel_remote_url: None,
        tunnel_last_error: None,
    }
}

/// Options for `node service install`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallOptions {
    /// Public API port to write into `tinycloud.toml`. `None` keeps the
    /// configured port (or the default for a fresh install).
    pub port: Option<NonZeroU16>,
}

/// Install the service for this host's profile and report its status.
pub fn install(options: InstallOptions) -> Result<ServiceStatus> {
    let paths = current_profile_paths();
    install_for_paths(&paths, options)?;
    let manifest = read_service_manifest(&paths.service_manifest_path)?;
    Ok(service_status_for_installed(DiscoveredService {
        manifest,
        paths,
    }))
}

pub fn uninstall() -> Result<()> {
    let paths = current_profile_paths();
    uninstall_for_paths(&paths)
}

pub fn start() -> Result<()> {
    let paths = load_installed_paths()?;
    start_for_paths(&paths)
}

pub fn stop() -> Result<()> {
    let paths = load_installed_paths()?;
    stop_for_paths(&paths)
}

pub fn restart() -> Result<()> {
    let paths = load_installed_paths()?;
    restart_for_paths(&paths)
}

pub fn service_status() -> Result<ServiceStatus> {
    match discover_installed_service()? {
        Some(installed) => Ok(service_status_for_installed(installed)),
        None => Ok(default_service_status()),
    }
}

pub fn node_status() -> Result<Value> {
    let session = discover_control_session()?;
    session.get_json("/v1/status")
}

pub fn node_status_body() -> Result<String> {
    let session = discover_control_session()?;
    session.get_text("/v1/status")
}

pub fn node_logs(lines: Option<u32>) -> Result<Value> {
    serde_json::from_str(&node_logs_body(lines)?).context("failed to decode node logs JSON")
}

/// The node's recent log lines.
///
/// Asks the running node's control API. When the node is stopped or has
/// crashed, the control API is unreachable and the lines come from the log
/// files on disk instead (`"offline": true`).
pub fn node_logs_body(lines: Option<u32>) -> Result<String> {
    let installed =
        discover_installed_service()?.ok_or_else(|| anyhow!("service is not installed"))?;
    node_logs_body_for_paths(&installed.paths, lines)
}

/// Lines returned when `--lines` is not given, matching the control API.
const DEFAULT_LOG_LINES: u32 = 200;

fn node_logs_body_for_paths(paths: &ProfilePaths, lines: Option<u32>) -> Result<String> {
    if let Ok(session) = discover_control_session_for_paths(paths) {
        let mut url = String::from("/v1/logs/tail");
        if let Some(lines) = lines {
            url.push_str(&format!("?lines={lines}"));
        }
        if let Some(body) = session.get_text_if_reachable(&url)? {
            return Ok(body);
        }
    }
    let tail = offline_logs_tail(paths, lines.unwrap_or(DEFAULT_LOG_LINES))?;
    Ok(serde_json::to_string(&tail)?)
}

/// `node logs` output read from disk while the node is not running.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineLogsTail {
    pub contract_version: String,
    pub source: String,
    pub offline: bool,
    pub entries: Vec<OfflineLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfflineLogEntry {
    pub stream: LogStream,
    pub message: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// The last `lines` lines of the service's stdout and stderr log files.
fn offline_logs_tail(paths: &ProfilePaths, lines: u32) -> Result<OfflineLogsTail> {
    if matches!(paths.profile.log_mode(), LogMode::Journald) {
        bail!(
            "the node is not running; its logs are in the journal: journalctl -u {}",
            service_unit_name()
        );
    }
    let lines = usize::try_from(lines).unwrap_or(usize::MAX);
    let mut entries = Vec::new();
    for (stream, path) in [
        (LogStream::Stdout, &paths.logs_file_path),
        (LogStream::Stderr, &paths.logs_error_path),
    ] {
        entries.extend(
            tail_lines(path, lines)?
                .into_iter()
                .map(|message| OfflineLogEntry { stream, message }),
        );
    }
    Ok(OfflineLogsTail {
        contract_version: CONTROL_CONTRACT_VERSION.to_string(),
        source: "file".into(),
        offline: true,
        entries,
    })
}

/// The last `count` lines of `path`, oldest first; none if the file does not
/// exist. Reads backwards from the end, so large logs cost only the tail.
fn tail_lines(path: &Path, count: usize) -> Result<Vec<String>> {
    const CHUNK: u64 = 64 * 1024;
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("failed to open {}", path.display())),
    };
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut position = file
        .seek(SeekFrom::End(0))
        .with_context(|| format!("failed to read {}", path.display()))?;
    let mut buffer: Vec<u8> = Vec::new();
    while position > 0 {
        let read = CHUNK.min(position);
        position -= read;
        let mut chunk = vec![0u8; read as usize];
        file.seek(SeekFrom::Start(position))
            .and_then(|_| file.read_exact(&mut chunk))
            .with_context(|| format!("failed to read {}", path.display()))?;
        chunk.extend_from_slice(&buffer);
        buffer = chunk;
        // One extra newline guarantees the oldest kept line is complete.
        if buffer.iter().filter(|byte| **byte == b'\n').count() > count {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buffer);
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(count);
    Ok(all[start..].iter().map(|line| line.to_string()).collect())
}

pub fn node_key_backup(passphrase: &[u8], output: Option<PathBuf>) -> Result<BackupResult> {
    let paths = installed_or_current_paths()?;
    let config = effective_config(&paths)?;
    key_provider::backup_identity(
        Some(&config.keys),
        &config.storage.datadir,
        passphrase,
        output,
    )
}

/// Enable link for this installed node — claim the name, request a cert, and
/// persist state. Signs canonical service payloads with the node's Ed25519
/// identity (same trust boundary as `node_key_backup`).
pub fn node_link_enable(
    args: crate::link::commands::EnableArgs,
) -> Result<crate::link::commands::LinkStatusReport> {
    let paths = installed_or_current_paths()?;
    let config = effective_config(&paths)?;
    crate::link::commands::enable(&config.storage.datadir, Some(&config.keys), args)
}

pub fn node_link_disable() -> Result<crate::link::commands::LinkStatusReport> {
    let paths = installed_or_current_paths()?;
    let config = effective_config(&paths)?;
    crate::link::commands::disable(&config.storage.datadir, Some(&config.keys))
}

pub fn node_link_status() -> Result<crate::link::commands::LinkStatusReport> {
    let paths = installed_or_current_paths()?;
    let config = effective_config(&paths)?;
    crate::link::commands::status(&config.storage.datadir)
}

pub fn node_link_renew() -> Result<crate::link::commands::LinkStatusReport> {
    let paths = installed_or_current_paths()?;
    let config = effective_config(&paths)?;
    crate::link::commands::renew(&config.storage.datadir, Some(&config.keys))
}

/// Enable the tunnel for this installed node. Requires an existing `link
/// enable`d name claim — see `tunnel::commands::enable`.
pub fn node_tunnel_enable(
    args: crate::tunnel::commands::TunnelEnableArgs,
) -> Result<crate::tunnel::commands::TunnelStatusReport> {
    let paths = installed_or_current_paths()?;
    let config = effective_config(&paths)?;
    crate::tunnel::commands::enable(&config.storage.datadir, args)
}

pub fn node_tunnel_disable() -> Result<crate::tunnel::commands::TunnelStatusReport> {
    let paths = installed_or_current_paths()?;
    let config = effective_config(&paths)?;
    crate::tunnel::commands::disable(&config.storage.datadir)
}

pub fn node_tunnel_status() -> Result<crate::tunnel::commands::TunnelStatusReport> {
    let paths = installed_or_current_paths()?;
    let config = effective_config(&paths)?;
    let mut report = crate::tunnel::commands::status(&config.storage.datadir)?;
    // Mirror the `tunnelConnected` pid-gate in `service_status_for_installed`
    // (see docs/specs/node-control-plane-v1.md §3.10): this standalone
    // invocation reads the same on-disk marker a possibly-dead `serve`
    // process last wrote, so an unclean exit must not be reported as
    // connected just because the marker predates the crash.
    if report.connected && !installed_service_process_is_alive()? {
        report.connected = false;
    }
    Ok(report)
}

/// Whether the process manager reports a live process for the installed
/// service, without probing the control API (that would require a network
/// round trip this status check shouldn't depend on). Returns `false` if no
/// service is installed at all.
fn installed_service_process_is_alive() -> Result<bool> {
    Ok(match discover_installed_service()? {
        Some(installed) => matches!(
            current_manager_state(&installed.paths, &installed.manifest),
            ManagerState::Running { .. }
        ),
        None => false,
    })
}

pub fn node_key_export_body() -> Result<String> {
    node_identity_body()
}

pub fn node_identity_body() -> Result<String> {
    let session = discover_control_session()?;
    session.get_text("/v1/identity")
}

pub fn node_doctor() -> Result<DoctorReport> {
    let current_paths = current_profile_paths();
    let discovered = discover_installed_service()?;
    let (paths, manifest) = match discovered {
        Some(installed) => (installed.paths, Some(installed.manifest)),
        None => (current_paths, None),
    };
    let session = discover_control_session_for_paths(&paths).ok();
    let control_config = session
        .as_ref()
        .map(|session| session.get_json("/v1/config"));
    let mut checks = Vec::new();
    let warnings = identity_source_warnings(
        &paths,
        control_config
            .as_ref()
            .and_then(|result| result.as_ref().ok()),
    );

    checks.push(check_service_install(&paths, manifest.as_ref()));
    checks.push(check_local_files(&paths, manifest.as_ref()));

    let mut control_status = DoctorCheck {
        name: "control".into(),
        status: DoctorCheckStatus::Warn,
        details: None,
    };
    if let Some(session) = session.as_ref() {
        match session.get_json("/v1/status") {
            Ok(value) => {
                control_status.status = DoctorCheckStatus::Pass;
                control_status.details = Some(value);
            }
            Err(err) => {
                control_status.details = Some(json!({"error": err.to_string()}));
            }
        }
    } else {
        control_status.details = Some(json!({"error": "control API unavailable"}));
    }

    let mut identity_status = DoctorCheck {
        name: "identity".into(),
        status: DoctorCheckStatus::Warn,
        details: None,
    };
    if let Some(session) = session.as_ref() {
        match session.get_json("/v1/identity") {
            Ok(value) => {
                identity_status.status = DoctorCheckStatus::Pass;
                identity_status.details = Some(value);
            }
            Err(err) => {
                identity_status.details = Some(json!({"error": err.to_string()}));
            }
        }
    } else {
        identity_status.details = Some(json!({"error": "control API unavailable"}));
    }

    let mut config_status = DoctorCheck {
        name: "config".into(),
        status: DoctorCheckStatus::Warn,
        details: None,
    };
    if session.is_some() {
        match control_config.as_ref() {
            Some(Ok(value)) => {
                let public_api = value
                    .get("config")
                    .and_then(|config| config.get("publicApi"))
                    .and_then(|public_api| public_api.get("address"))
                    .and_then(|value| value.as_str());

                if public_api.map(is_loopback_address).unwrap_or(false) {
                    config_status.status = DoctorCheckStatus::Pass;
                } else {
                    config_status.status = DoctorCheckStatus::Fail;
                }
                config_status.details = Some(value.clone());
            }
            Some(Err(err)) => {
                config_status.details = Some(json!({"error": err.to_string()}));
            }
            None => {
                config_status.details = Some(json!({"error": "config unavailable"}));
            }
        }
    } else {
        let public_api = public_api_from_config(&paths.config_path);
        if is_loopback_address(&public_api.address) {
            config_status.status = DoctorCheckStatus::Pass;
        } else {
            config_status.status = DoctorCheckStatus::Fail;
        }
        config_status.details = Some(json!({
            "configPath": paths.config_path.display().to_string(),
            "publicApi": {
                "address": public_api.address,
                "port": public_api.port,
            },
            "dataPath": dir_to_json_string(&paths.data_root),
        }));
    }

    checks.push(control_status);
    checks.push(identity_status);
    checks.push(config_status);

    let ok = checks
        .iter()
        .all(|check| !matches!(check.status, DoctorCheckStatus::Fail));

    Ok(DoctorReport {
        contract_version: CONTROL_CONTRACT_VERSION.to_string(),
        ok,
        checks,
        warnings,
    })
}

pub fn install_for_paths(paths: &ProfilePaths, options: InstallOptions) -> Result<()> {
    ensure_systemd_system_group(paths.profile)?;
    ensure_parent_dir(&paths.service_manifest_path)?;
    ensure_parent_dir(&paths.service_unit_path)?;
    let bootstrapped = write_bootstrap_config_if_absent(paths, options.port)?;
    if let (false, Some(port)) = (bootstrapped, options.port) {
        set_public_api_port(&paths.config_path, port)?;
    }
    if !matches!(paths.profile.log_mode(), LogMode::Journald) {
        ensure_dir(&paths.logs_root)?;
    }

    let manifest = ServiceManifest {
        contract_version: CONTROL_CONTRACT_VERSION.to_string(),
        profile: paths.profile,
        platform: paths.platform,
        manager: paths.manager,
        version: NODE_BINARY_VERSION.to_string(),
        config_path: paths.config_path_json(),
        data_path: paths.data_root_json(),
        log_mode: paths.profile.log_mode(),
        key_backend: paths.profile.key_backend(),
    };

    write_service_manifest(&paths.service_manifest_path, &manifest)?;
    write_service_unit(paths)?;
    enable_service(paths)?;
    Ok(())
}

fn ensure_systemd_system_group(profile: Profile) -> Result<()> {
    match systemd_system_group_install_step(profile, effective_uid(), systemd_system_group_gid().is_some()) {
        SystemdSystemGroupInstallStep::NotNeeded | SystemdSystemGroupInstallStep::AlreadyPresent => Ok(()),
        SystemdSystemGroupInstallStep::Create => {
            let status = Command::new("groupadd")
                .args(["--system", SYSTEMD_SYSTEM_GROUP])
                .status()
                .with_context(|| "failed to execute groupadd")?;
            if !status.success() {
                bail!(
                    "failed to create the 'tinycloud' group for systemd-system install; run `groupadd --system tinycloud` manually and retry"
                );
            }

            Ok(())
        }
        SystemdSystemGroupInstallStep::ManualStep => bail!(
            "systemd-system installs require the 'tinycloud' group. Run `sudo groupadd --system tinycloud` and retry `tinycloud-node node service install`."
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemdSystemGroupInstallStep {
    NotNeeded,
    AlreadyPresent,
    Create,
    ManualStep,
}

fn systemd_system_group_install_step(
    profile: Profile,
    effective_uid: u32,
    group_exists: bool,
) -> SystemdSystemGroupInstallStep {
    if !matches!(profile, Profile::LinuxSystem) {
        return SystemdSystemGroupInstallStep::NotNeeded;
    }

    if group_exists {
        return SystemdSystemGroupInstallStep::AlreadyPresent;
    }

    if effective_uid == 0 {
        SystemdSystemGroupInstallStep::Create
    } else {
        SystemdSystemGroupInstallStep::ManualStep
    }
}

pub fn uninstall_for_paths(paths: &ProfilePaths) -> Result<()> {
    let _ = stop_for_paths(paths);
    disable_service(paths).ok();
    remove_if_exists(&paths.service_unit_path)?;
    remove_if_exists(&paths.service_manifest_path)?;
    remove_if_exists(&paths.control_json_path)?;
    remove_if_exists(&paths.control_token_path)?;
    remove_if_exists(&paths.overlay_path)?;
    remove_dir_if_empty(&paths.runtime_dir)?;
    Ok(())
}

pub fn start_for_paths(paths: &ProfilePaths) -> Result<()> {
    match paths.manager {
        Manager::LaunchdUser | Manager::HomebrewLaunchagent => {
            if is_launchd_loaded(paths)? {
                run_launchctl(&["kickstart", "-k", &launchd_service_target(paths)])
            } else {
                run_launchctl(&[
                    "bootstrap",
                    &launchd_domain(paths),
                    &paths.service_unit_path.display().to_string(),
                ])
            }
        }
        Manager::SystemdUser => run_systemctl(&["--user", "start", &service_unit_name()]),
        Manager::SystemdSystem => run_systemctl(&["start", &service_unit_name()]),
    }
}

pub fn stop_for_paths(paths: &ProfilePaths) -> Result<()> {
    match paths.manager {
        Manager::LaunchdUser | Manager::HomebrewLaunchagent => {
            run_launchctl(&[
                "bootout",
                &launchd_domain(paths),
                &paths.service_unit_path.display().to_string(),
            ])?;
            // `bootout` returns before launchd has finished removing the
            // job; a `bootstrap` issued in that window fails. Return only
            // once the job is gone.
            wait_for_launchd_unload(paths, LAUNCHD_UNLOAD_TIMEOUT)
        }
        Manager::SystemdUser => run_systemctl(&["--user", "stop", &service_unit_name()]),
        Manager::SystemdSystem => run_systemctl(&["stop", &service_unit_name()]),
    }
}

pub fn restart_for_paths(paths: &ProfilePaths) -> Result<()> {
    match paths.manager {
        Manager::LaunchdUser | Manager::HomebrewLaunchagent => {
            if is_launchd_loaded(paths)? {
                run_launchctl(&["kickstart", "-k", &launchd_service_target(paths)])
            } else {
                start_for_paths(paths)
            }
        }
        // Reload first so a unit rewritten by a reinstall takes effect.
        Manager::SystemdUser => {
            run_systemctl(&["--user", "daemon-reload"])?;
            run_systemctl(&["--user", "restart", &service_unit_name()])
        }
        Manager::SystemdSystem => {
            run_systemctl(&["daemon-reload"])?;
            run_systemctl(&["restart", &service_unit_name()])
        }
    }
}

pub fn service_status_for_installed(installed: DiscoveredService) -> ServiceStatus {
    let DiscoveredService { manifest, paths } = installed;
    let control = probe_control_api(&manifest, &paths);
    let public_api = control
        .public_api
        .clone()
        .unwrap_or_else(|| public_api_from_config(Path::new(&manifest.config_path)));
    let contract_version = control
        .contract_version
        .clone()
        .unwrap_or_else(|| manifest.contract_version.clone());
    let version = control
        .version
        .clone()
        .or_else(|| Some(manifest.version.clone()));
    let identity_ready = if control.unavailable {
        false
    } else {
        control.identity_ready.unwrap_or(false)
    };
    let node_did = if control.unavailable {
        None
    } else {
        control.node_did.clone()
    };
    let key_backend = control.key_backend.or(Some(manifest.key_backend));
    let (state, pid, control_api) = derive_state(&manifest, &paths, &control);

    // v1-link: surface the link name / URL / cert-notAfter and listener state
    // from disk state (`state.json`) so `service status --json` can show them
    // regardless of whether the node is currently running. The listener
    // state itself is sourced from the on-disk marker `serve` writes after
    // its actual bind attempt (see `link::state::ListenerState`) rather than
    // inferred purely from `ServiceState::Running` — a bind failure inside a
    // running node process must still show up as not-running here.
    //
    // Gate on `pid.is_some()` (the process manager's view of whether a
    // process is alive) rather than `ServiceState::Running`: the latter also
    // requires the separate control-plane RPC socket to be reachable, which
    // is unrelated to whether the LAN TLS listener bound successfully. A
    // node whose control API is slow to come up (or briefly unreachable)
    // must not have its already-bound LAN listener misreported as `stopped`.
    let link_from_disk = read_link_disk_snapshot(&paths);
    let link_listener = match (pid, &link_from_disk) {
        (_, None) => Some(LinkListenerState::Disabled),
        (Some(_), Some(snapshot)) => {
            if snapshot.listener_bound == Some(true) {
                Some(LinkListenerState::Running)
            } else {
                Some(LinkListenerState::Stopped)
            }
        }
        (None, Some(_)) => Some(LinkListenerState::Stopped),
    };

    // TC-252 follow-up: `tunnelConnected` must be gated on `pid.is_some()`
    // the same way `link_listener` is above — the on-disk tunnel-runtime
    // marker (`dataPath/link/tunnel-state.json`) is written by `serve`'s
    // tunnel task and is never cleaned up on an unclean exit (crash, `kill
    // -9`), so trusting it unconditionally reports `connected: true` forever
    // after the process that wrote it is gone.
    let tunnel_connected = match (pid, &link_from_disk) {
        (_, None) => None,
        (Some(_), Some(snapshot)) => Some(snapshot.tunnel_connected),
        (None, Some(_)) => Some(false),
    };

    ServiceStatus {
        contract_version,
        profile: manifest.profile,
        platform: manifest.platform,
        manager: manifest.manager,
        state,
        pid,
        enabled_at_login: manager_enabled_at_login(manifest.manager, &paths),
        version,
        public_api,
        config_path: manifest.config_path,
        data_path: manifest.data_path,
        log_mode: Some(manifest.log_mode),
        key_backend,
        identity_ready,
        node_did,
        control_api,
        link_name: link_from_disk.as_ref().map(|s| s.name.clone()),
        local_url: link_from_disk.as_ref().map(|s| s.local_url.clone()),
        cert_not_after: link_from_disk
            .as_ref()
            .and_then(|s| s.cert_not_after.clone()),
        link_listener,
        link_listener_error: link_from_disk
            .as_ref()
            .and_then(|s| s.listener_error.clone()),
        tunnel_enabled: link_from_disk.as_ref().map(|s| s.tunnel_enabled),
        tunnel_connected,
        tunnel_remote_url: link_from_disk
            .as_ref()
            .and_then(|s| s.tunnel_remote_url.clone()),
        tunnel_last_error: link_from_disk
            .as_ref()
            .and_then(|s| s.tunnel_last_error.clone()),
    }
}

/// A compact view of link state used to enrich `service status --json`.
#[derive(Debug, Clone)]
struct LinkDiskSnapshot {
    name: String,
    local_url: String,
    cert_not_after: Option<String>,
    /// `None` if `serve` has never recorded a bind attempt (e.g. link was
    /// just enabled and `serve` hasn't restarted yet).
    listener_bound: Option<bool>,
    listener_error: Option<String>,
    /// Whether `tinycloud node tunnel enable` has been run for this name
    /// (independent of whether the tunnel is currently connected).
    tunnel_enabled: bool,
    /// Sourced from the on-disk tunnel-runtime marker `serve`'s tunnel task
    /// writes; `false` whenever `tunnel_enabled` is `false` or `serve` has
    /// never recorded a connection attempt.
    tunnel_connected: bool,
    tunnel_remote_url: Option<String>,
    tunnel_last_error: Option<String>,
}

fn read_link_disk_snapshot(paths: &ProfilePaths) -> Option<LinkDiskSnapshot> {
    let state = crate::link::commands::load_state(&paths.data_root)
        .ok()
        .flatten()?;
    let bind_port = state
        .bind
        .as_deref()
        .and_then(|bind| {
            bind.rsplit_once(':')
                .and_then(|(_, port)| port.parse().ok())
        })
        .unwrap_or(8443);
    let link_paths = crate::link::state::LinkPaths::from_data_root(&paths.data_root);
    let listener_state = crate::link::state::read_listener_state(&link_paths)
        .ok()
        .flatten();
    let tunnel_runtime = crate::link::state::read_tunnel_runtime_state(&link_paths)
        .ok()
        .flatten();
    Some(LinkDiskSnapshot {
        name: state.name.clone(),
        local_url: crate::link::local_url(&state.name, bind_port),
        cert_not_after: state.cert_not_after,
        listener_bound: listener_state.as_ref().map(|s| s.bound),
        listener_error: listener_state.and_then(|s| s.error),
        tunnel_enabled: state.tunnel_enabled,
        tunnel_connected: state.tunnel_enabled
            && tunnel_runtime.as_ref().is_some_and(|s| s.connected),
        tunnel_remote_url: state
            .tunnel_enabled
            .then(|| crate::tunnel::commands::remote_url(&state.name)),
        tunnel_last_error: tunnel_runtime.and_then(|s| s.last_error),
    })
}

fn derive_state(
    manifest: &ServiceManifest,
    paths: &ProfilePaths,
    control: &ControlProbe,
) -> (ServiceState, Option<u32>, Option<ControlApiAnnotation>) {
    let manager = current_manager_state(paths, manifest);
    match manager {
        ManagerState::NotInstalled => (ServiceState::NotInstalled, None, None),
        ManagerState::Stopped => (ServiceState::Stopped, None, None),
        ManagerState::Running { pid, age_secs } => {
            if let Some(state) = control.state.as_ref() {
                return (state.clone(), Some(pid), control.annotation.clone());
            }
            if control.unavailable {
                if age_secs.is_none_or(|age| age < 30) {
                    return (
                        ServiceState::Starting,
                        Some(pid),
                        Some(ControlApiAnnotation::Unavailable),
                    );
                }
                return (
                    ServiceState::Error,
                    Some(pid),
                    Some(ControlApiAnnotation::Unavailable),
                );
            }
            (ServiceState::Running, Some(pid), None)
        }
    }
}

#[derive(Debug, Clone)]
enum ManagerState {
    NotInstalled,
    Stopped,
    Running { pid: u32, age_secs: Option<u64> },
}

#[derive(Debug, Clone)]
struct ControlProbe {
    unavailable: bool,
    state: Option<ServiceState>,
    annotation: Option<ControlApiAnnotation>,
    contract_version: Option<String>,
    version: Option<String>,
    public_api: Option<PublicApi>,
    key_backend: Option<KeyBackend>,
    identity_ready: Option<bool>,
    node_did: Option<String>,
}

fn current_manager_state(paths: &ProfilePaths, manifest: &ServiceManifest) -> ManagerState {
    if !paths.service_unit_path.exists() && !paths.service_manifest_path.exists() {
        return ManagerState::NotInstalled;
    }

    match manifest.manager {
        Manager::LaunchdUser | Manager::HomebrewLaunchagent => {
            let output = run_command_output(&[
                "launchctl",
                "print",
                &format!("{}/{}", launchd_domain(paths), service_label()),
            ]);
            match output {
                Ok(output) => {
                    if let Some(pid) = parse_pid(&output.stdout) {
                        let age_secs = process_age(pid).ok();
                        ManagerState::Running { pid, age_secs }
                    } else {
                        ManagerState::Stopped
                    }
                }
                Err(_) => ManagerState::Stopped,
            }
        }
        Manager::SystemdUser | Manager::SystemdSystem => {
            let unit = service_unit_name();
            let output = if matches!(manifest.manager, Manager::SystemdUser) {
                run_command_output(&["systemctl", "--user", "show", "--property=MainPID", &unit])
            } else {
                run_command_output(&["systemctl", "show", "--property=MainPID", &unit])
            };
            match output {
                Ok(output) => {
                    if let Some(pid) = parse_systemd_pid(&output.stdout) {
                        if pid == 0 {
                            ManagerState::Stopped
                        } else {
                            let age_secs = process_age(pid).ok();
                            ManagerState::Running { pid, age_secs }
                        }
                    } else {
                        ManagerState::Stopped
                    }
                }
                Err(_) => ManagerState::Stopped,
            }
        }
    }
}

fn manager_enabled_at_login(manager: Manager, paths: &ProfilePaths) -> bool {
    match manager {
        Manager::LaunchdUser | Manager::HomebrewLaunchagent => {
            launchd_enabled_at_login(paths).unwrap_or(true)
        }
        Manager::SystemdUser => systemd_enabled_at_login().unwrap_or(false),
        Manager::SystemdSystem => false,
    }
}

fn launchd_enabled_at_login(paths: &ProfilePaths) -> Result<bool> {
    let output = Command::new("launchctl")
        .args(["print-disabled", &launchd_domain(paths)])
        .output()
        .with_context(|| "failed to execute launchctl")?;

    if !output.status.success() {
        bail!("launchctl print-disabled failed");
    }

    Ok(
        launchd_enabled_at_login_from_stdout(&String::from_utf8_lossy(&output.stdout))
            .unwrap_or(true),
    )
}

fn systemd_enabled_at_login() -> Result<bool> {
    let output = Command::new("systemctl")
        .args(["--user", "is-enabled", &service_unit_name()])
        .output()
        .with_context(|| "failed to execute systemctl")?;

    if !output.status.success() {
        return Ok(false);
    }

    Ok(systemd_enabled_at_login_from_stdout(
        &String::from_utf8_lossy(&output.stdout),
    ))
}

fn launchd_enabled_at_login_from_stdout(stdout: &str) -> Option<bool> {
    for line in stdout.lines() {
        if let Some((label, value)) = line.split_once("=>") {
            let label = label.trim().trim_matches('"');
            if label == SERVICE_LABEL {
                let value = value.trim();
                return match value {
                    "false" | "enabled" => Some(true),
                    "true" | "disabled" => Some(false),
                    _ => None,
                };
            }
        }
    }

    None
}

fn systemd_enabled_at_login_from_stdout(stdout: &str) -> bool {
    let state = stdout.trim();
    matches!(
        state,
        "enabled" | "enabled-runtime" | "linked" | "linked-runtime" | "alias"
    )
}

fn probe_control_api(manifest: &ServiceManifest, paths: &ProfilePaths) -> ControlProbe {
    let control_manifest = match read_control_manifest(&paths.control_json_path) {
        Ok(manifest) => manifest,
        Err(_) => {
            return ControlProbe {
                unavailable: true,
                state: None,
                annotation: Some(ControlApiAnnotation::Unavailable),
                contract_version: None,
                version: Some(manifest.version.clone()),
                public_api: None,
                key_backend: None,
                identity_ready: None,
                node_did: None,
            };
        }
    };

    let token = match fs::read_to_string(&control_manifest.token_path) {
        Ok(token) => token.trim().to_string(),
        Err(_) => {
            return ControlProbe {
                unavailable: true,
                state: None,
                annotation: Some(ControlApiAnnotation::Unavailable),
                contract_version: None,
                version: Some(manifest.version.clone()),
                public_api: None,
                key_backend: None,
                identity_ready: None,
                node_did: None,
            };
        }
    };

    let client = control_client();
    let base_url = control_base_url(&control_manifest.host, control_manifest.port);
    let session = ControlSession {
        client,
        base_url,
        token,
    };

    let status = match session.get_json("/v1/status") {
        Ok(status) => status,
        Err(_) => {
            return ControlProbe {
                unavailable: true,
                state: None,
                annotation: Some(ControlApiAnnotation::Unavailable),
                contract_version: None,
                version: Some(manifest.version.clone()),
                public_api: None,
                key_backend: None,
                identity_ready: None,
                node_did: None,
            };
        }
    };

    let version = session.get_json("/v1/version").ok();
    let identity = session.get_json("/v1/identity").ok();

    ControlProbe {
        unavailable: false,
        state: control_state(&status),
        annotation: None,
        contract_version: version
            .as_ref()
            .and_then(|value| value.get("contractVersion"))
            .and_then(|value| value.as_str())
            .map(|value| value.to_string()),
        version: version
            .as_ref()
            .and_then(|value| value.get("appVersion"))
            .and_then(|value| value.as_str())
            .map(|value| value.to_string())
            .or_else(|| Some(manifest.version.clone())),
        public_api: status.get("publicApi").and_then(public_api_from_value),
        key_backend: identity
            .as_ref()
            .and_then(|value| value.get("keyBackend"))
            .and_then(key_backend_from_value)
            .or_else(|| status.get("keyBackend").and_then(key_backend_from_value)),
        identity_ready: identity
            .as_ref()
            .and_then(|value| value.get("identityReady"))
            .and_then(|value| value.as_bool()),
        node_did: identity
            .as_ref()
            .and_then(|value| value.get("nodeDid"))
            .and_then(|value| value.as_str())
            .map(|value| value.to_string()),
    }
}

fn discover_installed_service() -> Result<Option<DiscoveredService>> {
    for profile in Profile::discovery_order_for_host() {
        let paths = profile.paths();
        if !paths.service_manifest_path.exists() {
            continue;
        }

        let manifest = read_service_manifest(&paths.service_manifest_path)?;
        return Ok(Some(DiscoveredService { manifest, paths }));
    }

    Ok(None)
}

fn load_installed_paths() -> Result<ProfilePaths> {
    if let Some(installed) = discover_installed_service()? {
        return Ok(installed.paths);
    }

    bail!("service is not installed")
}

fn discover_control_session() -> Result<ControlSession> {
    let installed =
        discover_installed_service()?.ok_or_else(|| anyhow!("service is not installed"))?;
    discover_control_session_for_paths(&installed.paths)
}

fn discover_control_session_for_paths(paths: &ProfilePaths) -> Result<ControlSession> {
    let _manifest = load_service_manifest_if_present(&paths.service_manifest_path)?
        .ok_or_else(|| anyhow!("service is not installed"))?;
    let control = read_control_manifest(&paths.control_json_path).with_context(|| {
        format!(
            "missing control discovery file at {}",
            paths.control_json_path.display()
        )
    })?;
    let token = fs::read_to_string(&control.token_path)
        .with_context(|| format!("missing control token at {}", control.token_path))?
        .trim()
        .to_string();
    let client = control_client();
    let base_url = control_base_url(&control.host, control.port);
    Ok(ControlSession {
        client,
        base_url,
        token,
    })
}

fn control_client() -> BlockingClient {
    BlockingClient::builder()
        .timeout(Duration::from_secs(2))
        .connect_timeout(Duration::from_millis(500))
        .build()
        .expect("blocking reqwest client should build")
}

fn control_base_url(host: &str, port: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("http://{host}:{port}")
}

impl ControlSession {
    /// Like [`Self::get_text`], but `None` when the control API cannot be
    /// reached at all (node stopped or crashed). An error status from a
    /// reachable control API is still an error.
    fn get_text_if_reachable(&self, path: &str) -> Result<Option<String>> {
        let url = format!("{}{}", self.base_url, path);
        let Ok(response) = self.client.get(url).bearer_auth(&self.token).send() else {
            return Ok(None);
        };
        if !response.status().is_success() {
            bail!("control API returned {}", response.status());
        }
        response
            .text()
            .map(Some)
            .context("failed to read control API body")
    }

    fn get_text(&self, path: &str) -> Result<String> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .client
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .with_context(|| "failed to reach control API")?;

        if !response.status().is_success() {
            bail!("control API returned {}", response.status());
        }

        response.text().context("failed to read control API body")
    }

    fn get_json(&self, path: &str) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .client
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .with_context(|| "failed to reach control API")?;

        if !response.status().is_success() {
            bail!("control API returned {}", response.status());
        }

        response
            .json::<Value>()
            .context("failed to decode control API JSON")
    }
}

fn control_state(value: &Value) -> Option<ServiceState> {
    value
        .get("state")
        .and_then(|value| value.as_str())
        .and_then(|value| match value {
            "not-installed" => Some(ServiceState::NotInstalled),
            "stopped" => Some(ServiceState::Stopped),
            "starting" => Some(ServiceState::Starting),
            "running" => Some(ServiceState::Running),
            "stopping" => Some(ServiceState::Stopping),
            "error" => Some(ServiceState::Error),
            _ => None,
        })
}

fn public_api_from_value(value: &Value) -> Option<PublicApi> {
    Some(PublicApi {
        address: value.get("address")?.as_str()?.to_string(),
        port: value.get("port")?.as_u64()? as u16,
    })
}

fn key_backend_from_value(value: &Value) -> Option<KeyBackend> {
    serde_json::from_value(value.clone()).ok()
}

fn default_public_api() -> PublicApi {
    PublicApi {
        address: "127.0.0.1".into(),
        port: 8081,
    }
}

pub(crate) fn public_api_from_config(config_path: impl AsRef<Path>) -> PublicApi {
    let config_path = config_path.as_ref();
    let figment = match runtime::serve_config_figment(config_path) {
        Ok(figment) => figment,
        Err(_) => return default_public_api(),
    };
    let rocket_config = match rocket::Config::try_from(figment.clone()) {
        Ok(config) => config,
        Err(err) => {
            eprintln!(
                "warning: failed to parse effective server config ({err}); reporting default public API bind"
            );
            return default_public_api();
        }
    };
    let PublicApi {
        address: default_address,
        port: default_port,
    } = default_public_api();
    let address = match figment.find_metadata(rocket::Config::ADDRESS) {
        Some(metadata) if metadata.name.as_ref() == "rocket::Config::default()" => default_address,
        _ => rocket_config.address.to_string(),
    };
    let port = match figment.find_metadata(rocket::Config::PORT) {
        Some(metadata) if metadata.name.as_ref() == "rocket::Config::default()" => default_port,
        _ => rocket_config.port,
    };

    PublicApi { address, port }
}

fn is_loopback_address(value: &str) -> bool {
    matches!(value, "127.0.0.1" | "::1" | "localhost")
}

fn service_label() -> String {
    SERVICE_LABEL.to_string()
}

fn service_unit_name() -> String {
    format!("{SERVICE_LABEL}.service")
}

fn launchd_domain(_paths: &ProfilePaths) -> String {
    format!("gui/{}", effective_uid())
}

fn launchd_service_target(paths: &ProfilePaths) -> String {
    format!("{}/{}", launchd_domain(paths), service_label())
}

fn effective_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }

    #[cfg(not(unix))]
    {
        1
    }
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    Ok(())
}

fn ensure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("failed to create {}", path.display()))
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("failed to remove {}", path.display())),
    }
}

fn remove_dir_if_empty(path: &Path) -> Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(()),
        Err(err) => Err(err).with_context(|| format!("failed to remove {}", path.display())),
    }
}

fn write_service_manifest(path: &Path, manifest: &ServiceManifest) -> Result<()> {
    let rendered = serde_json::to_string_pretty(manifest)?;
    fs::write(path, rendered).with_context(|| format!("failed to write {}", path.display()))
}

fn read_service_manifest(path: &Path) -> Result<ServiceManifest> {
    let rendered =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&rendered).with_context(|| format!("failed to parse {}", path.display()))
}

fn load_service_manifest_if_present(path: &Path) -> Result<Option<ServiceManifest>> {
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(read_service_manifest(path)?))
}

fn read_control_manifest(path: &Path) -> Result<ControlManifest> {
    let rendered =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&rendered).with_context(|| format!("failed to parse {}", path.display()))
}

/// Write the first-run `tinycloud.toml` unless one exists. Returns whether a
/// new file was written.
///
/// The public API binds loopback only. `cors = true` lets browser apps
/// (tinycloud.one, openkey.so) reach the personal node straight away.
fn write_bootstrap_config_if_absent(
    paths: &ProfilePaths,
    port: Option<NonZeroU16>,
) -> Result<bool> {
    if paths.config_path.exists() {
        return Ok(false);
    }

    ensure_parent_dir(&paths.config_path)?;
    let public_api = default_public_api();
    let address = serde_json::to_string(&public_api.address)?;
    let datadir = serde_json::to_string(&paths.data_root.display().to_string())?;
    let rendered = format!(
        "# Generated by `tinycloud-node node service install`.\n[global]\naddress = {address}\nport = {port}\nlog_level = \"normal\"\ncors = true\n\n[global.storage]\ndatadir = {datadir}\n\n[global.keys]\ntype = \"provider\"\n",
        port = port.map_or(public_api.port, NonZeroU16::get),
    );

    fs::write(&paths.config_path, rendered)
        .with_context(|| format!("failed to write {}", paths.config_path.display()))?;
    Ok(true)
}

/// Set `[global] port` in an existing `tinycloud.toml`.
///
/// The public API stays on loopback unless the file itself names another
/// address: a config without an explicit `address` gets
/// `address = "127.0.0.1"` pinned next to the new port, so neither the
/// environment nor a later default can widen the bind.
fn set_public_api_port(config_path: &Path, port: NonZeroU16) -> Result<()> {
    let rendered = fs::read_to_string(config_path)
        .with_context(|| format!("failed to read {}", config_path.display()))?;
    let updated = with_public_api_port(&rendered, port)
        .with_context(|| format!("failed to update {}", config_path.display()))?;
    fs::write(config_path, updated)
        .with_context(|| format!("failed to write {}", config_path.display()))
}

fn with_public_api_port(rendered: &str, port: NonZeroU16) -> Result<String> {
    let mut document: toml::Table = rendered.parse().context("invalid TOML")?;
    let explicit_address = ["global", "default"].iter().any(|profile| {
        document
            .get(*profile)
            .and_then(toml::Value::as_table)
            .is_some_and(|table| table.contains_key("address"))
    });
    let global = document
        .entry("global")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or_else(|| anyhow!("`global` must be a table"))?;
    global.insert("port".into(), toml::Value::Integer(port.get().into()));
    if !explicit_address {
        global.insert(
            "address".into(),
            toml::Value::String(default_public_api().address),
        );
    }
    Ok(toml::to_string(&document)?)
}

/// The executable the service unit should launch.
///
/// A Homebrew install runs from a versioned Cellar path that `brew upgrade`
/// removes. The unit points at Homebrew's stable link to the same binary
/// instead, so upgrades never leave launchd or systemd with a missing
/// program.
fn service_executable() -> Result<PathBuf> {
    let executable = std::env::current_exe().context("failed to resolve current executable")?;
    Ok(homebrew_stable_executable(&executable).unwrap_or(executable))
}

const HOMEBREW_FORMULA: &str = "tinycloud-node";

/// For `<prefix>/Cellar/tinycloud-node/<version>/bin/<exe>`, the first of
/// `<prefix>/opt/tinycloud-node/bin/<exe>` and `<prefix>/bin/<exe>` that
/// resolves to the same file. `None` outside a Cellar or when neither link
/// points at this binary.
fn homebrew_stable_executable(executable: &Path) -> Option<PathBuf> {
    let file_name = executable.file_name()?;
    let bin_dir = executable.parent()?;
    let version_dir = bin_dir.parent()?;
    let formula_dir = version_dir.parent()?;
    let cellar = formula_dir.parent()?;
    if bin_dir.file_name()? != "bin"
        || formula_dir.file_name()? != HOMEBREW_FORMULA
        || cellar.file_name()? != "Cellar"
    {
        return None;
    }
    let prefix = cellar.parent()?;
    let target = fs::canonicalize(executable).ok()?;
    [
        prefix
            .join("opt")
            .join(HOMEBREW_FORMULA)
            .join("bin")
            .join(file_name),
        prefix.join("bin").join(file_name),
    ]
    .into_iter()
    .find(|candidate| fs::canonicalize(candidate).is_ok_and(|resolved| resolved == target))
}

fn write_service_unit(paths: &ProfilePaths) -> Result<()> {
    let executable = service_executable()?;
    match paths.manager {
        Manager::LaunchdUser | Manager::HomebrewLaunchagent => {
            let xml = launchd_plist(
                &executable,
                &paths.config_path,
                &paths.logs_file_path,
                &paths.logs_error_path,
            );
            fs::write(&paths.service_unit_path, xml)
                .with_context(|| format!("failed to write {}", paths.service_unit_path.display()))
        }
        Manager::SystemdUser | Manager::SystemdSystem => {
            let unit = systemd_unit(
                &executable,
                &paths.config_path,
                &paths.logs_file_path,
                &paths.logs_error_path,
                paths.manager,
            );
            fs::write(&paths.service_unit_path, unit)
                .with_context(|| format!("failed to write {}", paths.service_unit_path.display()))
        }
    }
}

fn launchd_plist(executable: &Path, config_path: &Path, stdout: &Path, stderr: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>serve</string>
    <string>--config</string>
    <string>{config}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>Umask</key>
  <integer>63</integer>
  <key>AbandonProcessGroup</key>
  <false/>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>{stdout}</string>
  <key>StandardErrorPath</key>
  <string>{stderr}</string>
</dict>
</plist>
"#,
        label = SERVICE_LABEL,
        exe = xml_escape(executable.display().to_string()),
        config = xml_escape(config_path.display().to_string()),
        stdout = xml_escape(stdout.display().to_string()),
        stderr = xml_escape(stderr.display().to_string()),
    )
}

fn systemd_unit(
    executable: &Path,
    config_path: &Path,
    stdout: &Path,
    stderr: &Path,
    manager: Manager,
) -> String {
    let wanted_by = if matches!(manager, Manager::SystemdSystem) {
        "multi-user.target"
    } else {
        "default.target"
    };
    let credentials = if matches!(manager, Manager::SystemdSystem) {
        format!("User=root\nGroup={SYSTEMD_SYSTEM_GROUP}\n")
    } else {
        String::new()
    };
    let logging = if matches!(manager, Manager::SystemdSystem) {
        "StandardOutput=journal\nStandardError=journal\n".to_string()
    } else {
        let stdout = stdout.display().to_string();
        let stderr = stderr.display().to_string();
        format!("StandardOutput=append:{stdout}\nStandardError=append:{stderr}\n")
    };
    format!(
        "[Unit]\nDescription=TinyCloud Node\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart={} serve --config {}\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=15\nKillMode=control-group\nUMask=0077\n{}{}\n[Install]\nWantedBy={}\n",
        shell_quote(&executable.display().to_string()),
        shell_quote(&config_path.display().to_string()),
        credentials,
        logging,
        wanted_by,
    )
}

fn xml_escape(value: String) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".into();
    }
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
    {
        return value.to_string();
    }
    let escaped = value.replace('\'', "'\\''");
    format!("'{escaped}'")
}

fn enable_service(paths: &ProfilePaths) -> Result<()> {
    match paths.manager {
        Manager::LaunchdUser | Manager::HomebrewLaunchagent => run_launchctl(&[
            "enable",
            &format!("{}/{}", launchd_domain(paths), service_label()),
        ]),
        Manager::SystemdUser => {
            run_systemctl(&["--user", "daemon-reload"])?;
            run_systemctl(&["--user", "enable", &service_unit_name()])
        }
        Manager::SystemdSystem => {
            run_systemctl(&["daemon-reload"])?;
            run_systemctl(&["enable", &service_unit_name()])
        }
    }
}

fn disable_service(paths: &ProfilePaths) -> Result<()> {
    match paths.manager {
        Manager::LaunchdUser | Manager::HomebrewLaunchagent => {
            run_launchctl(&["disable", &launchd_service_target(paths)])
        }
        Manager::SystemdUser => run_systemctl(&["--user", "disable", &service_unit_name()]),
        Manager::SystemdSystem => run_systemctl(&["disable", &service_unit_name()]),
    }
}

fn run_launchctl(args: &[&str]) -> Result<()> {
    run_command("launchctl", args)
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    run_command("systemctl", args)
}

fn run_command(program: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute {program}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(anyhow!("{program} {:?} failed: {}", args, stderr.trim()))
}

fn run_command_output(args: &[&str]) -> Result<std::process::Output> {
    let (program, rest) = args
        .split_first()
        .ok_or_else(|| anyhow!("missing command"))?;
    Command::new(program)
        .args(rest)
        .output()
        .with_context(|| format!("failed to execute {program}"))
        .and_then(|output| {
            if output.status.success() {
                Ok(output)
            } else {
                Err(anyhow!(
                    "{program} {:?} failed: {}",
                    rest,
                    String::from_utf8_lossy(&output.stderr).trim()
                ))
            }
        })
}

/// How long `stop` waits for launchd to drop the job after `bootout`.
const LAUNCHD_UNLOAD_TIMEOUT: Duration = Duration::from_secs(2);

/// Poll `launchctl print` with a short backoff until the job is unloaded.
fn wait_for_launchd_unload(paths: &ProfilePaths, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut delay = Duration::from_millis(25);
    loop {
        if !is_launchd_loaded(paths)? {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            bail!(
                "launchd still has {} loaded {}ms after bootout",
                launchd_service_target(paths),
                timeout.as_millis()
            );
        }
        std::thread::sleep(delay.min(deadline - now));
        delay = (delay * 2).min(Duration::from_millis(400));
    }
}

fn is_launchd_loaded(paths: &ProfilePaths) -> Result<bool> {
    let output = Command::new("launchctl")
        .args(["print", &launchd_service_target(paths)])
        .output()
        .with_context(|| "failed to execute launchctl")?;
    Ok(output.status.success())
}

fn parse_pid(stdout: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("pid =") {
            return rest.trim().parse().ok();
        }
    }
    None
}

fn parse_systemd_pid(stdout: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MainPID=") {
            return rest.trim().parse().ok();
        }
    }
    None
}

fn process_age(pid: u32) -> Result<u64> {
    let output = Command::new("ps")
        .args(["-o", ps_elapsed_field(), "-p", &pid.to_string()])
        .output()
        .with_context(|| "failed to execute ps")?;
    if !output.status.success() {
        bail!("ps failed")
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let age = parse_process_age(text.trim()).context("failed to parse process age")?;
    Ok(age)
}

fn ps_elapsed_field() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "etime="
    }

    #[cfg(not(target_os = "macos"))]
    {
        "etimes="
    }
}

fn parse_process_age(value: &str) -> Option<u64> {
    if let Ok(age) = value.parse::<u64>() {
        return Some(age);
    }

    let (days, time_part) = match value.split_once('-') {
        Some((days, time_part)) => (days.parse::<u64>().ok()?, time_part),
        None => (0, value),
    };
    let mut parts = time_part.split(':');

    let (hours, minutes, seconds) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(minutes), Some(seconds), None, None) => (
            0,
            minutes.parse::<u64>().ok()?,
            seconds.parse::<u64>().ok()?,
        ),
        (Some(hours), Some(minutes), Some(seconds), None) => (
            hours.parse::<u64>().ok()?,
            minutes.parse::<u64>().ok()?,
            seconds.parse::<u64>().ok()?,
        ),
        _ => return None,
    };

    let mut total = days.checked_mul(24 * 60 * 60)?;
    total = total.checked_add(hours.checked_mul(60 * 60)?)?;
    total = total.checked_add(minutes.checked_mul(60)?)?;
    total.checked_add(seconds)
}

fn check_service_install(paths: &ProfilePaths, manifest: Option<&ServiceManifest>) -> DoctorCheck {
    let installed = manifest.is_some() && paths.service_manifest_path.exists();
    DoctorCheck {
        name: "service".into(),
        status: if installed {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        details: Some(json!({
            "manifestPath": paths.service_manifest_path.display().to_string(),
            "unitPath": paths.service_unit_path.display().to_string(),
            "installed": installed,
        })),
    }
}

fn check_local_files(paths: &ProfilePaths, manifest: Option<&ServiceManifest>) -> DoctorCheck {
    let config_exists = paths.config_path.exists();
    let data_exists = paths.data_root.exists();
    let runtime_exists = paths.runtime_dir.exists();
    let control_json_exists = paths.control_json_path.exists();
    let control_token_exists = paths.control_token_path.exists();
    let mut status = if config_exists && data_exists {
        DoctorCheckStatus::Pass
    } else {
        DoctorCheckStatus::Warn
    };
    let token_permission_ok = token_permissions_ok(paths, manifest);

    if manifest.is_none() {
        status = DoctorCheckStatus::Warn;
    }
    if control_token_exists && !token_permission_ok {
        status = DoctorCheckStatus::Fail;
    }
    DoctorCheck {
        name: "filesystem".into(),
        status,
        details: Some(json!({
            "configPath": paths.config_path.display().to_string(),
            "configExists": config_exists,
            "dataPath": dir_to_json_string(&paths.data_root),
            "dataExists": data_exists,
            "runtimeExists": runtime_exists,
            "controlJsonPath": paths.control_json_path.display().to_string(),
            "controlJsonExists": control_json_exists,
            "controlTokenPath": paths.control_token_path.display().to_string(),
            "controlTokenExists": control_token_exists,
            "controlTokenPermissionsOk": token_permission_ok,
        })),
    }
}

fn token_permissions_ok(paths: &ProfilePaths, manifest: Option<&ServiceManifest>) -> bool {
    if !paths.control_token_path.exists() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let metadata = match fs::metadata(&paths.control_token_path) {
            Ok(metadata) => metadata,
            Err(_) => return false,
        };

        let mode = metadata.permissions().mode() & 0o777;
        match manifest
            .map(|manifest| manifest.manager)
            .unwrap_or(paths.manager)
        {
            Manager::SystemdSystem => {
                mode == 0o640
                    && metadata.uid() == 0
                    && metadata.gid() == systemd_system_group_gid().unwrap_or(u32::MAX)
            }
            _ => mode == 0o600,
        }
    }

    #[cfg(not(unix))]
    {
        let _ = manifest;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env,
        ffi::{OsStr, OsString},
        fs,
        path::Path,
    };
    use tempfile::tempdir;

    struct EnvGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: impl AsRef<OsStr>) -> Self {
            let previous = env::var_os(key);
            env::set_var(key, value);
            Self { key, previous }
        }

        fn unset(key: &'static str) -> Self {
            let previous = env::var_os(key);
            env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => env::set_var(self.key, value),
                None => env::remove_var(self.key),
            }
        }
    }

    fn prepend_path(dir: &Path) -> EnvGuard {
        let previous = env::var_os("PATH");
        let mut rendered = dir.as_os_str().to_os_string();
        if let Some(existing) = &previous {
            rendered.push(":");
            rendered.push(existing);
        }
        env::set_var("PATH", &rendered);
        EnvGuard {
            key: "PATH",
            previous,
        }
    }

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::test_support::env_lock()
    }

    fn clear_keys_env() -> (EnvGuard, EnvGuard, EnvGuard, EnvGuard, EnvGuard) {
        (
            EnvGuard::unset("TINYCLOUD_KEYS"),
            EnvGuard::unset("TINYCLOUD_KEYS_TYPE"),
            EnvGuard::unset("TINYCLOUD_KEYS__TYPE"),
            EnvGuard::unset("TINYCLOUD_KEYS_SECRET"),
            EnvGuard::unset("TINYCLOUD_KEYS__SECRET"),
        )
    }

    #[cfg(target_os = "macos")]
    fn is_no_keychain_error(rendered: &str) -> bool {
        rendered.contains("-25291") || rendered.contains("-25307")
    }

    fn create_provider_identity(paths: &ProfilePaths) -> bool {
        match key_provider::resolve_identity_state(
            Some(&crate::config::Keys::Provider.into()),
            &paths.data_root,
            key_provider::IdentityPurpose::Serve,
        ) {
            Ok(_) => true,
            Err(err) => {
                let rendered = format!("{err:#}");
                #[cfg(target_os = "macos")]
                {
                    if is_no_keychain_error(&rendered) {
                        return false;
                    }
                }
                panic!("provider-backed first run failed: {rendered}");
            }
        }
    }

    #[cfg(target_os = "macos")]
    struct KeychainCleanup(key_provider::MacosKeychainProvider);

    #[cfg(target_os = "macos")]
    impl KeychainCleanup {
        fn for_paths(paths: &ProfilePaths) -> Self {
            Self(key_provider::MacosKeychainProvider::new(&paths.data_root))
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for KeychainCleanup {
        fn drop(&mut self) {
            use key_provider::KeyProvider as _;

            let _ = self.0.delete_secret();
        }
    }

    fn write_script(dir: &Path, name: &str, body: &str) {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&path, permissions).unwrap();
        }
    }

    #[::core::prelude::v1::test]
    fn macos_paths_use_override_root() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _guard = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());

        let paths = ProfilePaths::resolve(Profile::MacosUser);

        assert_eq!(paths.config_root, temp.path());
        assert_eq!(paths.data_root, temp.path());
        assert_eq!(paths.config_path, temp.path().join("tinycloud.toml"));
        assert_eq!(
            paths.service_manifest_path,
            temp.path().join("service.json")
        );
        assert_eq!(
            paths.service_unit_path,
            temp.path()
                .join("LaunchAgents")
                .join("xyz.tinycloud.node.plist")
        );
    }

    #[::core::prelude::v1::test]
    fn linux_user_paths_respect_xdg() {
        let _lock = env_lock();
        let config = tempdir().unwrap();
        let data = tempdir().unwrap();
        let state = tempdir().unwrap();
        let _c = EnvGuard::set("XDG_CONFIG_HOME", config.path());
        let _d = EnvGuard::set("XDG_DATA_HOME", data.path());
        let _s = EnvGuard::set("XDG_STATE_HOME", state.path());
        let _override = EnvGuard::unset("TINYCLOUD_NODE_CONFIG_ROOT");

        let paths = ProfilePaths::resolve(Profile::LinuxUser);

        assert_eq!(paths.config_root, config.path().join("tinycloud-node"));
        assert_eq!(paths.data_root, data.path().join("tinycloud-node"));
        assert_eq!(paths.logs_root, state.path().join("tinycloud-node"));
        assert_eq!(
            paths.service_manifest_path,
            config.path().join("tinycloud-node").join("service.json")
        );
    }

    #[::core::prelude::v1::test]
    fn linux_system_paths_use_system_roots_and_journald() {
        let _lock = env_lock();
        let _override = EnvGuard::unset("TINYCLOUD_NODE_CONFIG_ROOT");

        let paths = ProfilePaths::resolve(Profile::LinuxSystem);

        assert_eq!(paths.config_root, Path::new("/etc/tinycloud-node"));
        assert_eq!(paths.data_root, Path::new("/var/lib/tinycloud-node"));
        assert_eq!(paths.logs_root, Path::new("journald"));
        assert_eq!(
            paths.service_manifest_path,
            Path::new("/etc/tinycloud-node/service.json")
        );
        assert_eq!(paths.profile.log_mode(), LogMode::Journald);
        assert_eq!(paths.manager, Manager::SystemdSystem);
    }

    #[::core::prelude::v1::test]
    fn service_manifest_roundtrip() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("service.json");
        let manifest = ServiceManifest {
            contract_version: CONTROL_CONTRACT_VERSION.into(),
            profile: Profile::MacosUser,
            platform: Platform::Macos,
            manager: Manager::LaunchdUser,
            version: "1.4.2".into(),
            config_path: "/tmp/TinyCloud Node/tinycloud.toml".into(),
            data_path: "/tmp/TinyCloud Node/".into(),
            log_mode: LogMode::File,
            key_backend: KeyBackend::MacosKeychain,
        };

        write_service_manifest(&path, &manifest).unwrap();
        let decoded = read_service_manifest(&path).unwrap();

        assert_eq!(decoded, manifest);
    }

    #[::core::prelude::v1::test]
    fn public_api_from_config_uses_effective_rocket_bind() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let config = temp.path().join("tinycloud.toml");
        let data = temp.path().join("data");
        fs::create_dir_all(&data).unwrap();
        let _storage_legacy = EnvGuard::unset("TINYCLOUD_STORAGE_DATADIR");
        let _storage_canonical = EnvGuard::unset("TINYCLOUD_STORAGE__DATADIR");
        let _keys_env = clear_keys_env();
        let _address = EnvGuard::unset("TINYCLOUD_ADDRESS");
        let _port = EnvGuard::unset("TINYCLOUD_PORT");
        let _rocket_address = EnvGuard::unset("ROCKET_ADDRESS");
        let _rocket_port = EnvGuard::unset("ROCKET_PORT");
        let _rocket_config = EnvGuard::unset("ROCKET_CONFIG");
        let _rocket_profile = EnvGuard::unset("ROCKET_PROFILE");
        fs::write(
            &config,
            format!(
                "[global]\nport = 18098\n\n[global.storage]\ndatadir = \"{}\"\n",
                data.display()
            ),
        )
        .unwrap();

        let public_api = public_api_from_config(&config);

        assert_eq!(public_api.address, "127.0.0.1");
        assert_eq!(public_api.port, 18098);
    }

    #[::core::prelude::v1::test]
    fn install_writes_bootstrap_config_and_uninstall_keeps_it() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        let _storage_legacy = EnvGuard::unset("TINYCLOUD_STORAGE_DATADIR");
        let _storage_canonical = EnvGuard::unset("TINYCLOUD_STORAGE__DATADIR");
        let _keys_env = clear_keys_env();
        let _address = EnvGuard::unset("TINYCLOUD_ADDRESS");
        let _port = EnvGuard::unset("TINYCLOUD_PORT");
        let _rocket_address = EnvGuard::unset("ROCKET_ADDRESS");
        let _rocket_port = EnvGuard::unset("ROCKET_PORT");
        let _rocket_config = EnvGuard::unset("ROCKET_CONFIG");
        let _rocket_profile = EnvGuard::unset("ROCKET_PROFILE");
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        write_script(
            &bin,
            "launchctl",
            r#"#!/bin/sh
cmd="$1"
case "$cmd" in
  enable|disable|bootstrap|kickstart|bootout)
    exit 0
    ;;
  print)
    echo "service = { state = stopped }"
    exit 0
    ;;
  print-disabled)
    echo '"xyz.tinycloud.node" => false'
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::MacosUser);
        install_for_paths(&paths, InstallOptions::default()).unwrap();

        assert!(paths.config_path.exists());
        let rendered = fs::read_to_string(&paths.config_path).unwrap();
        assert!(rendered.contains("# Generated by `tinycloud-node node service install`."));
        assert!(rendered.contains("address = \"127.0.0.1\""));
        assert!(rendered.contains("port = 8081"));
        assert!(rendered.contains("log_level = \"normal\""));
        assert!(rendered.contains("cors = true"));
        assert!(rendered.contains("[global.keys]"));
        assert!(rendered.contains("type = \"provider\""));

        let installed = DiscoveredService {
            manifest: read_service_manifest(&paths.service_manifest_path).unwrap(),
            paths: paths.clone(),
        };
        let status = service_status_for_installed(installed);

        assert_eq!(status.state, ServiceState::Stopped);
        assert_eq!(status.public_api.address, "127.0.0.1");
        assert_eq!(status.public_api.port, 8081);
        assert_eq!(status.key_backend, Some(KeyBackend::MacosKeychain));
        assert!(!status.identity_ready);
        assert!(status.node_did.is_none());

        uninstall_for_paths(&paths).unwrap();

        assert!(paths.config_path.exists());
    }

    #[::core::prelude::v1::test]
    fn restart_uses_native_systemd_restart() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let home = temp.path().join("home");
        let config_home = temp.path().join("config");
        let data_home = temp.path().join("data");
        let state_home = temp.path().join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&config_home).unwrap();
        fs::create_dir_all(&data_home).unwrap();
        fs::create_dir_all(&state_home).unwrap();
        let _home = EnvGuard::set("HOME", &home);
        let _config_home = EnvGuard::set("XDG_CONFIG_HOME", &config_home);
        let _data_home = EnvGuard::set("XDG_DATA_HOME", &data_home);
        let _state_home = EnvGuard::set("XDG_STATE_HOME", &state_home);

        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let calls = temp.path().join("calls.log");
        let systemctl_script = format!(
            r#"#!/bin/sh
while [ "${{1#-}}" != "$1" ]; do
  shift
done
printf '%s\n' "$*" >> "{}"
case "$1" in
  daemon-reload|restart)
    exit 0
    ;;
  *)
    echo "unexpected systemctl command: $*" >&2
    exit 1
    ;;
esac
"#,
            calls.display(),
        );
        write_script(&bin, "systemctl", &systemctl_script);
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::LinuxUser);
        restart_for_paths(&paths).unwrap();

        let rendered = fs::read_to_string(&calls).unwrap();
        assert_eq!(
            rendered,
            format!("daemon-reload\nrestart {}\n", service_unit_name())
        );
    }

    #[::core::prelude::v1::test]
    fn restart_uses_single_native_launchd_target() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let calls = temp.path().join("calls.log");
        let launchctl_script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{}"
case "$1" in
  print|kickstart)
    exit 0
    ;;
  *)
    echo "unexpected launchctl command: $*" >&2
    exit 1
    ;;
esac
"#,
            calls.display(),
        );
        write_script(&bin, "launchctl", &launchctl_script);
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::MacosUser);
        restart_for_paths(&paths).unwrap();

        let target = launchd_service_target(&paths);
        let rendered = fs::read_to_string(&calls).unwrap();
        assert_eq!(rendered, format!("print {target}\nkickstart -k {target}\n"));
    }

    #[::core::prelude::v1::test]
    fn node_identity_body_requires_control_session() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _keys_env = clear_keys_env();

        #[cfg(target_os = "macos")]
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        #[cfg(target_os = "linux")]
        let (_home, _config_home, _data_home, _state_home) = {
            let home = temp.path().join("home");
            let config_home = temp.path().join("config");
            let data_home = temp.path().join("data");
            let state_home = temp.path().join("state");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&config_home).unwrap();
            fs::create_dir_all(&data_home).unwrap();
            fs::create_dir_all(&state_home).unwrap();
            (
                EnvGuard::set("HOME", &home),
                EnvGuard::set("XDG_CONFIG_HOME", &config_home),
                EnvGuard::set("XDG_DATA_HOME", &data_home),
                EnvGuard::set("XDG_STATE_HOME", &state_home),
            )
        };

        #[cfg(target_os = "macos")]
        let profile = Profile::MacosUser;
        #[cfg(target_os = "linux")]
        let profile = Profile::LinuxUser;
        let paths = profile.paths();

        write_bootstrap_config_if_absent(&paths, None).unwrap();
        #[cfg(target_os = "macos")]
        let _keychain_cleanup = KeychainCleanup::for_paths(&paths);
        if !create_provider_identity(&paths) {
            return;
        }

        let err = node_identity_body().unwrap_err();
        let rendered = format!("{err:#}");
        assert!(rendered.contains("service is not installed"));
    }

    #[::core::prelude::v1::test]
    fn node_doctor_does_not_use_local_identity_without_control() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _keys_env = clear_keys_env();

        #[cfg(target_os = "macos")]
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        #[cfg(target_os = "linux")]
        let (_home, _config_home, _data_home, _state_home) = {
            let home = temp.path().join("home");
            let config_home = temp.path().join("config");
            let data_home = temp.path().join("data");
            let state_home = temp.path().join("state");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&config_home).unwrap();
            fs::create_dir_all(&data_home).unwrap();
            fs::create_dir_all(&state_home).unwrap();
            (
                EnvGuard::set("HOME", &home),
                EnvGuard::set("XDG_CONFIG_HOME", &config_home),
                EnvGuard::set("XDG_DATA_HOME", &data_home),
                EnvGuard::set("XDG_STATE_HOME", &state_home),
            )
        };

        #[cfg(target_os = "macos")]
        let profile = Profile::MacosUser;
        #[cfg(target_os = "linux")]
        let profile = Profile::LinuxUser;
        let paths = profile.paths();

        write_bootstrap_config_if_absent(&paths, None).unwrap();
        #[cfg(target_os = "macos")]
        let _keychain_cleanup = KeychainCleanup::for_paths(&paths);
        if !create_provider_identity(&paths) {
            return;
        }

        let report = node_doctor().unwrap();
        let identity_check = report
            .checks
            .iter()
            .find(|check| check.name == "identity")
            .expect("identity check should be present");

        assert!(matches!(identity_check.status, DoctorCheckStatus::Warn));
        assert_eq!(
            identity_check
                .details
                .as_ref()
                .and_then(|details| details.get("error")),
            Some(&Value::String("control API unavailable".into()))
        );
        assert!(report.warnings.is_empty());
    }

    #[::core::prelude::v1::test]
    fn service_status_does_not_use_local_identity_when_control_is_unavailable() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _keys_env = clear_keys_env();

        #[cfg(target_os = "macos")]
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        #[cfg(target_os = "linux")]
        let (_home, _config_home, _data_home, _state_home) = {
            let home = temp.path().join("home");
            let config_home = temp.path().join("config");
            let data_home = temp.path().join("data");
            let state_home = temp.path().join("state");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&config_home).unwrap();
            fs::create_dir_all(&data_home).unwrap();
            fs::create_dir_all(&state_home).unwrap();
            (
                EnvGuard::set("HOME", &home),
                EnvGuard::set("XDG_CONFIG_HOME", &config_home),
                EnvGuard::set("XDG_DATA_HOME", &data_home),
                EnvGuard::set("XDG_STATE_HOME", &state_home),
            )
        };

        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();

        #[cfg(target_os = "macos")]
        write_script(
            &bin,
            "launchctl",
            r#"#!/bin/sh
cmd="$1"
case "$cmd" in
  print|kickstart|bootstrap|bootout|enable|disable)
    if [ "$cmd" = "print" ]; then
      echo "service = { state = stopped }"
    fi
    exit 0
    ;;
  print-disabled)
    echo '"xyz.tinycloud.node" => false'
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );

        #[cfg(target_os = "linux")]
        write_script(
            &bin,
            "systemctl",
            r#"#!/bin/sh
while [ "${1#-}" != "$1" ]; do
  shift
done
case "$1" in
  show)
    echo "MainPID=0"
    exit 0
    ;;
  is-enabled)
    echo "disabled"
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );

        let _path = prepend_path(&bin);

        #[cfg(target_os = "macos")]
        let profile = Profile::MacosUser;
        #[cfg(target_os = "linux")]
        let profile = Profile::LinuxUser;
        let paths = ProfilePaths::resolve(profile);
        fs::create_dir_all(paths.service_manifest_path.parent().unwrap()).unwrap();
        fs::create_dir_all(paths.service_unit_path.parent().unwrap()).unwrap();
        fs::write(&paths.service_unit_path, "").unwrap();

        let manifest = ServiceManifest {
            contract_version: CONTROL_CONTRACT_VERSION.into(),
            profile,
            platform: profile.platform(),
            manager: profile.manager(),
            version: env!("CARGO_PKG_VERSION").into(),
            config_path: paths.config_path_json(),
            data_path: paths.data_root_json(),
            log_mode: profile.log_mode(),
            key_backend: profile.key_backend(),
        };
        write_service_manifest(&paths.service_manifest_path, &manifest).unwrap();

        #[cfg(target_os = "macos")]
        let _keychain_cleanup = KeychainCleanup::for_paths(&paths);
        if !create_provider_identity(&paths) {
            return;
        }

        let installed = DiscoveredService {
            manifest,
            paths: paths.clone(),
        };
        let status = service_status_for_installed(installed);

        assert_eq!(status.state, ServiceState::Stopped);
        assert!(!status.identity_ready);
        assert!(status.node_did.is_none());
        assert_eq!(status.key_backend, Some(profile.key_backend()));
        assert_eq!(status.control_api, None);
    }

    #[::core::prelude::v1::test]
    fn bootstrap_config_parses_through_rocket_config() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        let _storage_legacy = EnvGuard::unset("TINYCLOUD_STORAGE_DATADIR");
        let _storage_canonical = EnvGuard::unset("TINYCLOUD_STORAGE__DATADIR");
        let _keys_env = clear_keys_env();
        let _address = EnvGuard::unset("TINYCLOUD_ADDRESS");
        let _port = EnvGuard::unset("TINYCLOUD_PORT");
        let _rocket_address = EnvGuard::unset("ROCKET_ADDRESS");
        let _rocket_port = EnvGuard::unset("ROCKET_PORT");
        let _rocket_config = EnvGuard::unset("ROCKET_CONFIG");
        let _rocket_profile = EnvGuard::unset("ROCKET_PROFILE");

        let paths = ProfilePaths::resolve(Profile::MacosUser);
        write_bootstrap_config_if_absent(&paths, None).unwrap();

        // The bootstrap config must be bootable from Rocket's perspective: it has to
        // survive the same figment + rocket::Config::try_from path used by
        // public_api_from_config (and by `serve --config <bootstrap>`).
        let figment = runtime::serve_config_figment(&paths.config_path).unwrap();
        rocket::Config::try_from(figment).unwrap();

        let config = runtime::serve_config_figment(&paths.config_path)
            .unwrap()
            .extract::<crate::config::Config>()
            .unwrap();
        assert_eq!(config.keys.source, crate::config::Keys::Provider);
        assert!(
            config.cors,
            "personal nodes serve browser apps from the start"
        );
    }

    #[::core::prelude::v1::test]
    fn node_doctor_warns_for_static_key_install_without_control() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _keys_env = clear_keys_env();

        #[cfg(target_os = "macos")]
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        #[cfg(target_os = "linux")]
        let (_home, _config_home, _data_home, _state_home) = {
            let home = temp.path().join("home");
            let config_home = temp.path().join("config");
            let data_home = temp.path().join("data");
            let state_home = temp.path().join("state");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&config_home).unwrap();
            fs::create_dir_all(&data_home).unwrap();
            fs::create_dir_all(&state_home).unwrap();
            (
                EnvGuard::set("HOME", &home),
                EnvGuard::set("XDG_CONFIG_HOME", &config_home),
                EnvGuard::set("XDG_DATA_HOME", &data_home),
                EnvGuard::set("XDG_STATE_HOME", &state_home),
            )
        };

        #[cfg(target_os = "macos")]
        let profile = Profile::MacosUser;
        #[cfg(target_os = "linux")]
        let profile = Profile::LinuxUser;
        let paths = profile.paths();
        fs::create_dir_all(paths.config_path.parent().unwrap()).unwrap();
        fs::write(
            &paths.config_path,
            format!(
                "[global]\naddress = \"127.0.0.1\"\nport = 8081\nlog_level = \"normal\"\n\n[global.storage]\ndatadir = \"{}\"\n\n[global.keys]\ntype = \"static\"\nsecret = \"{}\"\n",
                paths.data_root.display(),
                base64::encode_config([7u8; 32], base64::URL_SAFE_NO_PAD)
            ),
        )
        .unwrap();

        let report = node_doctor().unwrap();

        assert!(report.warnings.iter().any(
            |warning| warning == "legacy static key source is deprecated for desktop installs"
        ));
    }

    #[::core::prelude::v1::test]
    fn node_doctor_warns_for_static_env_install_without_control() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _keys_env = clear_keys_env();

        #[cfg(target_os = "macos")]
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        #[cfg(target_os = "linux")]
        let (_home, _config_home, _data_home, _state_home) = {
            let home = temp.path().join("home");
            let config_home = temp.path().join("config");
            let data_home = temp.path().join("data");
            let state_home = temp.path().join("state");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&config_home).unwrap();
            fs::create_dir_all(&data_home).unwrap();
            fs::create_dir_all(&state_home).unwrap();
            (
                EnvGuard::set("HOME", &home),
                EnvGuard::set("XDG_CONFIG_HOME", &config_home),
                EnvGuard::set("XDG_DATA_HOME", &data_home),
                EnvGuard::set("XDG_STATE_HOME", &state_home),
            )
        };

        #[cfg(target_os = "macos")]
        let profile = Profile::MacosUser;
        #[cfg(target_os = "linux")]
        let profile = Profile::LinuxUser;
        let paths = profile.paths();
        fs::create_dir_all(paths.config_path.parent().unwrap()).unwrap();
        fs::write(
            &paths.config_path,
            format!(
                "[global]\naddress = \"127.0.0.1\"\nport = 8081\nlog_level = \"normal\"\n\n[global.storage]\ndatadir = \"{}\"\n",
                paths.data_root.display()
            ),
        )
        .unwrap();
        let _static_secret = EnvGuard::set(
            "TINYCLOUD_KEYS_SECRET",
            base64::encode_config([7u8; 32], base64::URL_SAFE_NO_PAD),
        );

        let report = node_doctor().unwrap();

        assert!(report.warnings.iter().any(
            |warning| warning == "legacy static key source is deprecated for desktop installs"
        ));
    }

    #[::core::prelude::v1::test]
    fn derive_state_respects_thirty_second_grace_boundary() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let home = temp.path().join("home");
        let config_home = temp.path().join("config");
        let data_home = temp.path().join("data");
        let state_home = temp.path().join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&config_home).unwrap();
        fs::create_dir_all(&data_home).unwrap();
        fs::create_dir_all(&state_home).unwrap();
        let _home = EnvGuard::set("HOME", &home);
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &config_home);
        let _data = EnvGuard::set("XDG_DATA_HOME", &data_home);
        let _state = EnvGuard::set("XDG_STATE_HOME", &state_home);
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        write_script(
            &bin,
            "systemctl",
            r#"#!/bin/sh
while [ "${1#-}" != "$1" ]; do
  shift
done
case "$1" in
  show)
    echo "MainPID=4242"
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );
        write_script(
            &bin,
            "ps",
            r#"#!/bin/sh
printf '%s\n' "${FAKE_PS_AGE:-29}"
"#,
        );
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::LinuxUser);
        fs::create_dir_all(paths.service_manifest_path.parent().unwrap()).unwrap();
        fs::write(&paths.service_manifest_path, "{}").unwrap();
        let manifest = ServiceManifest {
            contract_version: CONTROL_CONTRACT_VERSION.into(),
            profile: Profile::LinuxUser,
            platform: Platform::Linux,
            manager: Manager::SystemdUser,
            version: "1.4.2".into(),
            config_path: paths.config_path_json(),
            data_path: paths.data_root_json(),
            log_mode: LogMode::File,
            key_backend: KeyBackend::EncryptedFile,
        };
        let unavailable = ControlProbe {
            unavailable: true,
            state: None,
            annotation: Some(ControlApiAnnotation::Unavailable),
            contract_version: None,
            version: None,
            public_api: None,
            key_backend: None,
            identity_ready: None,
            node_did: None,
        };
        let error = ControlProbe {
            unavailable: false,
            state: Some(ServiceState::Error),
            annotation: None,
            contract_version: None,
            version: None,
            public_api: None,
            key_backend: None,
            identity_ready: None,
            node_did: None,
        };

        let _age_29 = EnvGuard::set("FAKE_PS_AGE", "29");
        let (state, pid, control_api) = derive_state(&manifest, &paths, &unavailable);
        assert_eq!(state, ServiceState::Starting);
        assert_eq!(pid, Some(4242));
        assert_eq!(control_api, Some(ControlApiAnnotation::Unavailable));

        let _age_30 = EnvGuard::set("FAKE_PS_AGE", "30");
        let (state, pid, control_api) = derive_state(&manifest, &paths, &unavailable);
        assert_eq!(state, ServiceState::Error);
        assert_eq!(pid, Some(4242));
        assert_eq!(control_api, Some(ControlApiAnnotation::Unavailable));

        let (state, pid, control_api) = derive_state(&manifest, &paths, &error);
        assert_eq!(state, ServiceState::Error);
        assert_eq!(pid, Some(4242));
        assert_eq!(control_api, None);
    }

    /// Regression test for TC-250: `service status --json` used to gate the
    /// reported `linkListener` on the composite `ServiceState::Running`,
    /// which also requires the separate control-plane RPC socket to be
    /// reachable. A node whose control API never came up (no `control.json`
    /// was ever written) falls into `ServiceState::Error` once past the
    /// 30s grace period even though the LAN TLS listener genuinely bound —
    /// `linkListener` must still report `running` in that case, sourced only
    /// from the on-disk listener-state marker, not from control-API health.
    #[::core::prelude::v1::test]
    fn service_status_reports_link_listener_running_even_when_control_api_is_unavailable() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let home = temp.path().join("home");
        let config_home = temp.path().join("config");
        let data_home = temp.path().join("data");
        let state_home = temp.path().join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&config_home).unwrap();
        fs::create_dir_all(&data_home).unwrap();
        fs::create_dir_all(&state_home).unwrap();
        let _home = EnvGuard::set("HOME", &home);
        let _config = EnvGuard::set("XDG_CONFIG_HOME", &config_home);
        let _data = EnvGuard::set("XDG_DATA_HOME", &data_home);
        let _state = EnvGuard::set("XDG_STATE_HOME", &state_home);

        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        write_script(
            &bin,
            "systemctl",
            r#"#!/bin/sh
while [ "${1#-}" != "$1" ]; do
  shift
done
case "$1" in
  show)
    echo "MainPID=4242"
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );
        write_script(
            &bin,
            "ps",
            r#"#!/bin/sh
printf '%s\n' "31536000"
"#,
        );
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::LinuxUser);
        fs::create_dir_all(paths.service_manifest_path.parent().unwrap()).unwrap();
        fs::create_dir_all(paths.service_unit_path.parent().unwrap()).unwrap();
        fs::write(&paths.service_unit_path, "").unwrap();
        fs::create_dir_all(&paths.data_root).unwrap();

        // The LAN listener genuinely bound — write the on-disk marker `serve`
        // would have written after a successful synchronous bind.
        let link_paths = crate::link::state::LinkPaths::from_data_root(&paths.data_root);
        crate::link::state::write_state(
            &link_paths,
            &crate::link::state::LinkState::new(
                "mynode".to_string(),
                "https://api.tinycloud.link".to_string(),
                Some("0.0.0.0:8443".to_string()),
            ),
        )
        .unwrap();
        crate::link::state::write_listener_state(
            &link_paths,
            &crate::link::state::ListenerState {
                bound: true,
                bind_addr: Some("0.0.0.0:8443".to_string()),
                error: None,
            },
        )
        .unwrap();

        let manifest = ServiceManifest {
            contract_version: CONTROL_CONTRACT_VERSION.into(),
            profile: Profile::LinuxUser,
            platform: Platform::Linux,
            manager: Manager::SystemdUser,
            version: "1.4.2".into(),
            config_path: paths.config_path_json(),
            data_path: paths.data_root_json(),
            log_mode: LogMode::File,
            key_backend: KeyBackend::EncryptedFile,
        };

        let installed = DiscoveredService {
            manifest,
            paths: paths.clone(),
        };
        let status = service_status_for_installed(installed);

        // No control.json was ever written, so the control API probe is
        // unavailable; the process is well past the 30s grace period.
        assert_eq!(status.state, ServiceState::Error);
        assert_eq!(status.pid, Some(4242));
        // ...but the LAN listener really is up, so `linkListener` must say so.
        assert_eq!(status.link_listener, Some(LinkListenerState::Running));
        assert_eq!(status.link_listener_error, None);
    }

    #[::core::prelude::v1::test]
    fn parse_process_age_accepts_ps_elapsed_formats() {
        assert_eq!(parse_process_age("29"), Some(29));
        assert_eq!(parse_process_age("00:29"), Some(29));
        assert_eq!(parse_process_age("01:02:03"), Some(3723));
        assert_eq!(parse_process_age("1-02:03:04"), Some(93_784));
    }

    #[cfg(target_os = "macos")]
    #[::core::prelude::v1::test]
    fn process_age_uses_etime_on_macos() {
        assert_eq!(ps_elapsed_field(), "etime=");
    }

    #[cfg(not(target_os = "macos"))]
    #[::core::prelude::v1::test]
    fn process_age_uses_etimes_elsewhere() {
        assert_eq!(ps_elapsed_field(), "etimes=");
    }

    #[::core::prelude::v1::test]
    fn systemd_system_group_install_step_matches_profile_and_privilege() {
        assert_eq!(
            systemd_system_group_install_step(Profile::MacosUser, 0, false),
            SystemdSystemGroupInstallStep::NotNeeded
        );
        assert_eq!(
            systemd_system_group_install_step(Profile::LinuxUser, 0, false),
            SystemdSystemGroupInstallStep::NotNeeded
        );
        assert_eq!(
            systemd_system_group_install_step(Profile::LinuxSystem, 0, false),
            SystemdSystemGroupInstallStep::Create
        );
        assert_eq!(
            systemd_system_group_install_step(Profile::LinuxSystem, 1000, false),
            SystemdSystemGroupInstallStep::ManualStep
        );
        assert_eq!(
            systemd_system_group_install_step(Profile::LinuxSystem, 1000, true),
            SystemdSystemGroupInstallStep::AlreadyPresent
        );
    }

    #[::core::prelude::v1::test]
    fn systemd_unit_does_not_quote_append_paths() {
        let unit = systemd_unit(
            Path::new("/Applications/TinyCloud Node/bin/tinycloud-node"),
            Path::new("/Users/me/Library/Application Support/TinyCloud Node/tinycloud.toml"),
            Path::new("/Users/me/Library/Logs/TinyCloud Node/tinycloud.log"),
            Path::new("/Users/me/Library/Logs/TinyCloud Node/tinycloud.err.log"),
            Manager::SystemdUser,
        );

        assert!(unit.contains(
            "ExecStart='/Applications/TinyCloud Node/bin/tinycloud-node' serve --config '/Users/me/Library/Application Support/TinyCloud Node/tinycloud.toml'"
        ));
        assert!(unit
            .contains("StandardOutput=append:/Users/me/Library/Logs/TinyCloud Node/tinycloud.log"));
        assert!(unit.contains(
            "StandardError=append:/Users/me/Library/Logs/TinyCloud Node/tinycloud.err.log"
        ));
    }

    #[::core::prelude::v1::test]
    fn systemd_system_unit_uses_root_tinycloud_credentials() {
        let unit = systemd_unit(
            Path::new("/usr/bin/tinycloud-node"),
            Path::new("/etc/tinycloud-node/tinycloud.toml"),
            Path::new("journald"),
            Path::new("journald"),
            Manager::SystemdSystem,
        );

        assert!(unit.contains("User=root"));
        assert!(unit.contains("Group=tinycloud"));
        assert!(unit.contains("StandardOutput=journal"));
        assert!(unit.contains("StandardError=journal"));
    }

    #[::core::prelude::v1::test]
    fn status_json_shape_serializes_expected_fields() {
        let status = ServiceStatus {
            contract_version: CONTROL_CONTRACT_VERSION.into(),
            profile: Profile::MacosUser,
            platform: Platform::Macos,
            manager: Manager::LaunchdUser,
            state: ServiceState::Running,
            pid: Some(12345),
            enabled_at_login: true,
            version: Some("1.4.2".into()),
            public_api: PublicApi {
                address: "127.0.0.1".into(),
                port: 8081,
            },
            config_path: "/Users/me/Library/Application Support/TinyCloud Node/tinycloud.toml"
                .into(),
            data_path: "/Users/me/Library/Application Support/TinyCloud Node/".into(),
            log_mode: Some(LogMode::File),
            key_backend: Some(KeyBackend::MacosKeychain),
            identity_ready: true,
            node_did: Some("did:key:z6Mk...".into()),
            control_api: Some(ControlApiAnnotation::Unavailable),
            link_name: Some("mynode".into()),
            local_url: Some("https://mynode.local.tinycloud.link:8443".into()),
            cert_not_after: Some("2026-08-15T00:00:00Z".into()),
            link_listener: Some(LinkListenerState::Running),
            link_listener_error: None,
            tunnel_enabled: Some(true),
            tunnel_connected: Some(true),
            tunnel_remote_url: Some("https://mynode.tinycloud.link".into()),
            tunnel_last_error: None,
        };

        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["contractVersion"], "1.0.0");
        assert_eq!(value["profile"], "macos-user");
        assert_eq!(value["platform"], "macos");
        assert_eq!(value["manager"], "launchd-user");
        assert_eq!(value["state"], "running");
        assert_eq!(value["enabledAtLogin"], true);
        assert_eq!(value["publicApi"]["address"], "127.0.0.1");
        assert_eq!(value["publicApi"]["port"], 8081);
        assert_eq!(value["keyBackend"], "macos-keychain");
        assert_eq!(value["identityReady"], true);
        assert_eq!(value["nodeDid"], "did:key:z6Mk...");
        assert_eq!(value["controlApi"], "unavailable");
        assert_eq!(value["linkName"], "mynode");
        assert_eq!(
            value["localUrl"],
            "https://mynode.local.tinycloud.link:8443"
        );
        assert_eq!(value["certNotAfter"], "2026-08-15T00:00:00Z");
        assert_eq!(value["linkListener"], "running");
        assert_eq!(value["tunnelEnabled"], true);
        assert_eq!(value["tunnelConnected"], true);
        assert_eq!(value["tunnelRemoteUrl"], "https://mynode.tinycloud.link");
    }

    #[::core::prelude::v1::test]
    fn launchd_enabled_at_login_parser_reads_label_state() {
        let stdout = r#"
disabled services = {
		"xyz.tinycloud.node" => false
}
"#;

        assert_eq!(launchd_enabled_at_login_from_stdout(stdout), Some(true));
    }

    #[::core::prelude::v1::test]
    fn launchd_enabled_at_login_parser_reads_enabled_state() {
        let stdout = r#"
disabled services = {
		"xyz.tinycloud.node" => enabled
}
"#;

        assert_eq!(launchd_enabled_at_login_from_stdout(stdout), Some(true));
    }

    #[::core::prelude::v1::test]
    fn systemd_enabled_at_login_parser_accepts_enabled_states() {
        assert!(systemd_enabled_at_login_from_stdout("enabled\n"));
        assert!(!systemd_enabled_at_login_from_stdout("disabled\n"));
    }

    #[::core::prelude::v1::test]
    fn linux_user_paths_use_override_root() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let home = tempdir().unwrap();
        let _home = EnvGuard::set("HOME", home.path());
        let _c = EnvGuard::set("XDG_CONFIG_HOME", home.path().join("xdg-config"));
        let _d = EnvGuard::set("XDG_DATA_HOME", home.path().join("xdg-data"));
        let _s = EnvGuard::set("XDG_STATE_HOME", home.path().join("xdg-state"));
        let _guard = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());

        let paths = ProfilePaths::resolve(Profile::LinuxUser);

        assert_eq!(paths.config_root, temp.path());
        assert_eq!(paths.data_root, temp.path());
        assert_eq!(paths.logs_root, temp.path().join("logs"));
        assert_eq!(paths.config_path, temp.path().join("tinycloud.toml"));
        assert_eq!(
            paths.service_manifest_path,
            temp.path().join("service.json")
        );
        assert_eq!(
            paths.service_unit_path,
            home.path()
                .join(".config/systemd/user")
                .join("xyz.tinycloud.node.service")
        );

        // An empty override counts as unset.
        let _empty = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", "");
        let paths = ProfilePaths::resolve(Profile::LinuxUser);
        assert_eq!(
            paths.config_root,
            home.path().join("xdg-config").join("tinycloud-node")
        );
        assert_eq!(
            paths.data_root,
            home.path().join("xdg-data").join("tinycloud-node")
        );
    }

    fn fake_launchctl(bin: &Path) {
        write_script(
            bin,
            "launchctl",
            r#"#!/bin/sh
case "$1" in
  print)
    exit 1
    ;;
  print-disabled)
    echo '"xyz.tinycloud.node" => false'
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );
    }

    #[::core::prelude::v1::test]
    fn install_with_port_writes_port_and_reports_status() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        let _storage_legacy = EnvGuard::unset("TINYCLOUD_STORAGE_DATADIR");
        let _storage_canonical = EnvGuard::unset("TINYCLOUD_STORAGE__DATADIR");
        let _keys_env = clear_keys_env();
        let _address = EnvGuard::unset("TINYCLOUD_ADDRESS");
        let _port = EnvGuard::unset("TINYCLOUD_PORT");
        let _rocket_address = EnvGuard::unset("ROCKET_ADDRESS");
        let _rocket_port = EnvGuard::unset("ROCKET_PORT");
        let _rocket_config = EnvGuard::unset("ROCKET_CONFIG");
        let _rocket_profile = EnvGuard::unset("ROCKET_PROFILE");
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        fake_launchctl(&bin);
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::MacosUser);
        let options = InstallOptions {
            port: NonZeroU16::new(18123),
        };
        install_for_paths(&paths, options).unwrap();

        let rendered = fs::read_to_string(&paths.config_path).unwrap();
        assert!(rendered.contains("port = 18123"));
        assert!(rendered.contains("address = \"127.0.0.1\""));
        assert!(rendered.contains("cors = true"));

        let status = service_status_for_installed(DiscoveredService {
            manifest: read_service_manifest(&paths.service_manifest_path).unwrap(),
            paths: paths.clone(),
        });
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["publicApi"]["address"], "127.0.0.1");
        assert_eq!(value["publicApi"]["port"], 18123);
        assert_eq!(value["configPath"], paths.config_path_json());
        assert_eq!(value["dataPath"], paths.data_root_json());
        assert_eq!(value["keyBackend"], "macos-keychain");
        assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
        assert!(value["nodeDid"].is_null());

        // Reinstalling with a new port updates the existing config in place.
        install_for_paths(
            &paths,
            InstallOptions {
                port: NonZeroU16::new(18124),
            },
        )
        .unwrap();
        assert_eq!(public_api_from_config(&paths.config_path).port, 18124);

        // Reinstalling without `--port` keeps the configured port.
        install_for_paths(&paths, InstallOptions::default()).unwrap();
        assert_eq!(public_api_from_config(&paths.config_path).port, 18124);
    }

    #[::core::prelude::v1::test]
    fn port_update_pins_loopback_unless_the_config_names_an_address() {
        let port = NonZeroU16::new(9000).unwrap();

        let updated: toml::Table = with_public_api_port("[global]\nport = 8081\n", port)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(updated["global"]["port"].as_integer(), Some(9000));
        assert_eq!(updated["global"]["address"].as_str(), Some("127.0.0.1"));

        let updated: toml::Table =
            with_public_api_port("[global]\naddress = \"0.0.0.0\"\nport = 8081\n", port)
                .unwrap()
                .parse()
                .unwrap();
        assert_eq!(updated["global"]["address"].as_str(), Some("0.0.0.0"));
        assert_eq!(updated["global"]["port"].as_integer(), Some(9000));

        let updated: toml::Table = with_public_api_port(
            "[default]\naddress = \"192.168.1.5\"\n\n[global.storage]\ndatadir = \"/data\"\n",
            port,
        )
        .unwrap()
        .parse()
        .unwrap();
        assert!(updated["global"].get("address").is_none());
        assert_eq!(updated["global"]["port"].as_integer(), Some(9000));
        assert_eq!(
            updated["global"]["storage"]["datadir"].as_str(),
            Some("/data")
        );

        assert!(with_public_api_port("global = 1\n", port).is_err());
    }

    #[::core::prelude::v1::test]
    fn launchd_plist_restarts_on_failure_with_private_umask() {
        let plist = launchd_plist(
            Path::new("/opt/homebrew/opt/tinycloud-node/bin/tinycloud-node"),
            Path::new("/Users/me/Library/Application Support/TinyCloud Node/tinycloud.toml"),
            Path::new("/Users/me/Library/Logs/TinyCloud Node/tinycloud.log"),
            Path::new("/Users/me/Library/Logs/TinyCloud Node/tinycloud.err.log"),
        );
        let compact: String = plist.split_whitespace().collect();

        assert!(
            compact.contains("<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>")
        );
        assert!(compact.contains("<key>ThrottleInterval</key><integer>5</integer>"));
        assert!(compact.contains("<key>Umask</key><integer>63</integer>"));
        assert!(compact.contains("<key>AbandonProcessGroup</key><false/>"));
        assert!(compact.contains("<key>ProcessType</key><string>Background</string>"));
        assert!(compact.contains("<key>RunAtLoad</key><true/>"));
    }

    #[::core::prelude::v1::test]
    fn systemd_unit_waits_for_network_and_stops_cleanly() {
        let unit = systemd_unit(
            Path::new("/home/linuxbrew/.linuxbrew/opt/tinycloud-node/bin/tinycloud-node"),
            Path::new("/home/me/.config/tinycloud-node/tinycloud.toml"),
            Path::new("/home/me/.local/state/tinycloud-node/tinycloud.log"),
            Path::new("/home/me/.local/state/tinycloud-node/tinycloud.err.log"),
            Manager::SystemdUser,
        );
        let lines: Vec<&str> = unit.lines().collect();

        for directive in [
            "Wants=network-online.target",
            "After=network-online.target",
            "Restart=on-failure",
            "RestartSec=5",
            "TimeoutStopSec=15",
            "KillMode=control-group",
            "UMask=0077",
        ] {
            assert!(lines.contains(&directive), "missing {directive}:\n{unit}");
        }
    }

    #[cfg(unix)]
    #[::core::prelude::v1::test]
    fn homebrew_cellar_executable_resolves_to_stable_link() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let prefix = fs::canonicalize(temp.path()).unwrap();
        let keg = prefix.join("Cellar/tinycloud-node/1.26.41");
        fs::create_dir_all(keg.join("bin")).unwrap();
        let cellar_exe = keg.join("bin/tinycloud-node");
        fs::write(&cellar_exe, "").unwrap();

        // No links yet: keep the Cellar path.
        assert_eq!(homebrew_stable_executable(&cellar_exe), None);

        // `<prefix>/bin/tinycloud-node` is the fallback.
        fs::create_dir_all(prefix.join("bin")).unwrap();
        symlink(
            "../Cellar/tinycloud-node/1.26.41/bin/tinycloud-node",
            prefix.join("bin/tinycloud-node"),
        )
        .unwrap();
        assert_eq!(
            homebrew_stable_executable(&cellar_exe),
            Some(prefix.join("bin/tinycloud-node"))
        );

        // `<prefix>/opt/tinycloud-node` wins once it points at this keg.
        fs::create_dir_all(prefix.join("opt")).unwrap();
        symlink(
            "../Cellar/tinycloud-node/1.26.41",
            prefix.join("opt/tinycloud-node"),
        )
        .unwrap();
        assert_eq!(
            homebrew_stable_executable(&cellar_exe),
            Some(prefix.join("opt/tinycloud-node/bin/tinycloud-node"))
        );

        // A link to another version is not the same binary.
        let old_keg = prefix.join("Cellar/tinycloud-node/1.26.40");
        fs::create_dir_all(old_keg.join("bin")).unwrap();
        let old_exe = old_keg.join("bin/tinycloud-node");
        fs::write(&old_exe, "").unwrap();
        assert_eq!(homebrew_stable_executable(&old_exe), None);

        // Outside a Cellar nothing changes.
        assert_eq!(
            homebrew_stable_executable(&prefix.join("bin/tinycloud-node")),
            None
        );
        assert_eq!(
            homebrew_stable_executable(Path::new("/usr/bin/tinycloud-node")),
            None
        );
    }

    #[::core::prelude::v1::test]
    fn launchd_stop_waits_until_bootout_completes() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let calls = temp.path().join("calls.log");
        let prints = temp.path().join("prints");
        // The job stays visible for two `print`s after `bootout`.
        let launchctl_script = format!(
            r#"#!/bin/sh
printf '%s\n' "$1" >> "{calls}"
case "$1" in
  bootout)
    exit 0
    ;;
  print)
    count=$(cat "{prints}" 2>/dev/null || echo 0)
    count=$((count + 1))
    echo "$count" > "{prints}"
    [ "$count" -gt 2 ] && exit 113
    exit 0
    ;;
  *)
    echo "unexpected launchctl command: $*" >&2
    exit 1
    ;;
esac
"#,
            calls = calls.display(),
            prints = prints.display(),
        );
        write_script(&bin, "launchctl", &launchctl_script);
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::MacosUser);
        stop_for_paths(&paths).unwrap();

        let rendered = fs::read_to_string(&calls).unwrap();
        assert_eq!(rendered, "bootout\nprint\nprint\nprint\n");
    }

    #[::core::prelude::v1::test]
    fn launchd_unload_wait_gives_up_after_the_timeout() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        write_script(&bin, "launchctl", "#!/bin/sh\nexit 0\n");
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::MacosUser);
        let err = wait_for_launchd_unload(&paths, Duration::from_millis(100)).unwrap_err();
        assert!(format!("{err:#}").contains("still has"), "{err:#}");
    }

    #[::core::prelude::v1::test]
    fn systemd_enable_reloads_units_first() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let home = temp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let _home = EnvGuard::set("HOME", &home);
        let _override = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path().join("node"));
        let bin = temp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let calls = temp.path().join("calls.log");
        let systemctl_script = format!(
            r#"#!/bin/sh
while [ "${{1#-}}" != "$1" ]; do
  shift
done
printf '%s\n' "$*" >> "{}"
exit 0
"#,
            calls.display(),
        );
        write_script(&bin, "systemctl", &systemctl_script);
        let _path = prepend_path(&bin);

        let paths = ProfilePaths::resolve(Profile::LinuxUser);
        enable_service(&paths).unwrap();

        let rendered = fs::read_to_string(&calls).unwrap();
        assert_eq!(
            rendered,
            format!("daemon-reload\nenable {}\n", service_unit_name())
        );
    }

    #[::core::prelude::v1::test]
    fn tail_lines_returns_the_last_lines_of_large_files() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("tinycloud.log");
        let body: String = (0..20_000).map(|n| format!("line {n}\n")).collect();
        fs::write(&path, body).unwrap();

        assert_eq!(
            tail_lines(&path, 3).unwrap(),
            vec!["line 19997", "line 19998", "line 19999"]
        );
        assert_eq!(tail_lines(&path, 30_000).unwrap().len(), 20_000);
        assert!(tail_lines(&temp.path().join("missing.log"), 5)
            .unwrap()
            .is_empty());

        let unterminated = temp.path().join("partial.log");
        fs::write(&unterminated, "a\nb\nc").unwrap();
        assert_eq!(tail_lines(&unterminated, 2).unwrap(), vec!["b", "c"]);
    }

    #[::core::prelude::v1::test]
    fn node_logs_fall_back_to_disk_when_control_is_unreachable() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _config_root = EnvGuard::set("TINYCLOUD_NODE_CONFIG_ROOT", temp.path());

        let paths = ProfilePaths::resolve(Profile::MacosUser);
        fs::create_dir_all(&paths.logs_root).unwrap();
        fs::write(&paths.logs_file_path, "one\ntwo\nthree\n").unwrap();
        fs::write(&paths.logs_error_path, "oops\n").unwrap();

        // An installed node whose control discovery file is stale: nothing
        // listens on the port it names.
        let manifest = ServiceManifest {
            contract_version: CONTROL_CONTRACT_VERSION.into(),
            profile: Profile::MacosUser,
            platform: Platform::Macos,
            manager: Manager::LaunchdUser,
            version: env!("CARGO_PKG_VERSION").into(),
            config_path: paths.config_path_json(),
            data_path: paths.data_root_json(),
            log_mode: LogMode::File,
            key_backend: KeyBackend::MacosKeychain,
        };
        write_service_manifest(&paths.service_manifest_path, &manifest).unwrap();
        let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        fs::create_dir_all(&paths.runtime_dir).unwrap();
        fs::write(&paths.control_token_path, "token").unwrap();
        fs::write(
            &paths.control_json_path,
            serde_json::to_string(&ControlManifest {
                contract_version: CONTROL_CONTRACT_VERSION.into(),
                host: "127.0.0.1".into(),
                port: closed_port,
                pid: None,
                token_path: paths.control_token_path.display().to_string(),
            })
            .unwrap(),
        )
        .unwrap();

        let body = node_logs_body_for_paths(&paths, Some(2)).unwrap();
        let tail: OfflineLogsTail = serde_json::from_str(&body).unwrap();
        assert!(tail.offline);
        assert_eq!(tail.source, "file");
        assert_eq!(
            tail.entries,
            vec![
                OfflineLogEntry {
                    stream: LogStream::Stdout,
                    message: "two".into()
                },
                OfflineLogEntry {
                    stream: LogStream::Stdout,
                    message: "three".into()
                },
                OfflineLogEntry {
                    stream: LogStream::Stderr,
                    message: "oops".into()
                },
            ]
        );

        // Without any control discovery file the same fallback applies.
        fs::remove_file(&paths.control_json_path).unwrap();
        let body = node_logs_body_for_paths(&paths, None).unwrap();
        let tail: OfflineLogsTail = serde_json::from_str(&body).unwrap();
        assert_eq!(tail.entries.len(), 4);
    }

    #[::core::prelude::v1::test]
    fn offline_logs_point_journald_installs_at_the_journal() {
        let _lock = env_lock();
        let _override = EnvGuard::unset("TINYCLOUD_NODE_CONFIG_ROOT");
        let paths = ProfilePaths::resolve(Profile::LinuxSystem);
        let err = offline_logs_tail(&paths, 10).unwrap_err();
        assert!(format!("{err:#}").contains("journalctl -u xyz.tinycloud.node.service"));
    }
}
