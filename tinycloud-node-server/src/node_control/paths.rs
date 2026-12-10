use serde::{Deserialize, Serialize};
use std::{
    env,
    path::{Path, PathBuf},
};

pub const SERVICE_LABEL: &str = "xyz.tinycloud.node";
pub const CONTROL_CONTRACT_VERSION: &str = "1.0.0";
pub const SYSTEMD_SYSTEM_GROUP: &str = "tinycloud";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    MacosUser,
    LinuxUser,
    LinuxSystem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Macos,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Manager {
    HomebrewLaunchagent,
    LaunchdUser,
    SystemdUser,
    SystemdSystem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogMode {
    File,
    Journald,
    Stdout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyBackend {
    MacosKeychain,
    EncryptedFile,
    Static,
    Dstack,
}

#[derive(Debug, Clone)]
pub struct ProfilePaths {
    pub profile: Profile,
    pub platform: Platform,
    pub manager: Manager,
    pub config_root: PathBuf,
    pub data_root: PathBuf,
    pub logs_root: PathBuf,
    pub service_manifest_path: PathBuf,
    pub service_unit_path: PathBuf,
    pub config_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub overlay_path: PathBuf,
    pub control_json_path: PathBuf,
    pub control_token_path: PathBuf,
    pub logs_file_path: PathBuf,
    pub logs_error_path: PathBuf,
}

impl Profile {
    pub fn default_for_host() -> Self {
        match current_platform() {
            Platform::Macos => Self::MacosUser,
            Platform::Linux => match effective_uid() {
                0 => Self::LinuxSystem,
                _ => Self::LinuxUser,
            },
        }
    }

    pub fn platform(self) -> Platform {
        match self {
            Self::MacosUser => Platform::Macos,
            Self::LinuxUser | Self::LinuxSystem => Platform::Linux,
        }
    }

    pub fn manager(self) -> Manager {
        match self {
            Self::MacosUser => Manager::LaunchdUser,
            Self::LinuxUser => Manager::SystemdUser,
            Self::LinuxSystem => Manager::SystemdSystem,
        }
    }

    pub fn log_mode(self) -> LogMode {
        match self {
            Self::MacosUser | Self::LinuxUser => LogMode::File,
            Self::LinuxSystem => LogMode::Journald,
        }
    }

    pub fn key_backend(self) -> KeyBackend {
        match self {
            Self::MacosUser => KeyBackend::MacosKeychain,
            Self::LinuxUser | Self::LinuxSystem => KeyBackend::EncryptedFile,
        }
    }

    pub fn paths(self) -> ProfilePaths {
        ProfilePaths::resolve(self)
    }

    pub fn discovery_order_for_host() -> Vec<Self> {
        match current_platform() {
            Platform::Macos => vec![Self::MacosUser],
            Platform::Linux => match Self::default_for_host() {
                Self::LinuxUser => vec![Self::LinuxUser, Self::LinuxSystem],
                Self::LinuxSystem => vec![Self::LinuxSystem, Self::LinuxUser],
                Self::MacosUser => unreachable!(),
            },
        }
    }
}

impl ProfilePaths {
    pub fn resolve(profile: Profile) -> Self {
        let platform = profile.platform();
        let manager = profile.manager();
        let (config_root, data_root, logs_root, service_unit_root) = resolve_roots(profile);
        let config_path = config_root.join("tinycloud.toml");
        let service_manifest_path = config_root.join("service.json");
        let runtime_dir = data_root.join("runtime");
        let overlay_path = runtime_dir.join("config.override.toml");
        let control_json_path = runtime_dir.join("control.json");
        let control_token_path = runtime_dir.join("control.token");
        let (logs_file_path, logs_error_path) = match profile.log_mode() {
            LogMode::Journald => (logs_root.clone(), logs_root.clone()),
            _ => (
                logs_root.join("tinycloud.log"),
                logs_root.join("tinycloud.err.log"),
            ),
        };
        let service_unit_path = match manager {
            Manager::HomebrewLaunchagent | Manager::LaunchdUser => {
                service_unit_root.join(format!("{SERVICE_LABEL}.plist"))
            }
            Manager::SystemdUser | Manager::SystemdSystem => {
                service_unit_root.join(format!("{SERVICE_LABEL}.service"))
            }
        };

        Self {
            profile,
            platform,
            manager,
            config_root,
            data_root,
            logs_root,
            service_manifest_path,
            service_unit_path,
            config_path,
            runtime_dir,
            overlay_path,
            control_json_path,
            control_token_path,
            logs_file_path,
            logs_error_path,
        }
    }

    pub fn config_root_json(&self) -> String {
        dir_to_json_string(&self.config_root)
    }

    pub fn data_root_json(&self) -> String {
        dir_to_json_string(&self.data_root)
    }

    pub fn logs_root_json(&self) -> String {
        if matches!(self.profile.log_mode(), LogMode::Journald) {
            "journald".to_string()
        } else {
            dir_to_json_string(&self.logs_root)
        }
    }

    pub fn overlay_path_json(&self) -> String {
        self.overlay_path.display().to_string()
    }

    pub fn config_path_json(&self) -> String {
        self.config_path.display().to_string()
    }

    pub fn control_token_path_json(&self) -> String {
        self.control_token_path.display().to_string()
    }

    pub fn service_manifest_path_json(&self) -> String {
        self.service_manifest_path.display().to_string()
    }

    pub fn service_unit_path_json(&self) -> String {
        self.service_unit_path.display().to_string()
    }

    pub fn logs_file_path_json(&self) -> String {
        self.logs_file_path.display().to_string()
    }

    pub fn logs_error_path_json(&self) -> String {
        self.logs_error_path.display().to_string()
    }
}

pub fn current_platform() -> Platform {
    #[cfg(target_os = "macos")]
    {
        Platform::Macos
    }
    #[cfg(target_os = "linux")]
    {
        Platform::Linux
    }
}

/// The per-user root override (`TINYCLOUD_NODE_CONFIG_ROOT`): config, data
/// and logs all live under it. An empty value counts as unset.
fn config_root_override() -> Option<PathBuf> {
    env::var_os("TINYCLOUD_NODE_CONFIG_ROOT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn resolve_roots(profile: Profile) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    match profile {
        Profile::MacosUser => match config_root_override() {
            Some(root) => {
                let logs_root = root.join("logs");
                let service_unit_root = root.join("LaunchAgents");
                (root.clone(), root, logs_root, service_unit_root)
            }
            None => {
                let root = home_dir().join("Library/Application Support/TinyCloud Node");
                let logs_root = home_dir().join("Library/Logs/TinyCloud Node");
                let service_unit_root = home_dir().join("Library/LaunchAgents");
                (root.clone(), root, logs_root, service_unit_root)
            }
        },
        Profile::LinuxUser => {
            // The unit stays in the systemd user search path either way:
            // `systemctl --user` only finds units there.
            let service_unit_root = home_dir().join(".config/systemd/user");
            match config_root_override() {
                Some(root) => {
                    let logs_root = root.join("logs");
                    (root.clone(), root, logs_root, service_unit_root)
                }
                None => {
                    let config_root = xdg_path("XDG_CONFIG_HOME", ".config", "tinycloud-node");
                    let data_root = xdg_path("XDG_DATA_HOME", ".local/share", "tinycloud-node");
                    let logs_root = xdg_path("XDG_STATE_HOME", ".local/state", "tinycloud-node");
                    (config_root, data_root, logs_root, service_unit_root)
                }
            }
        }
        Profile::LinuxSystem => {
            let config_root = PathBuf::from("/etc/tinycloud-node");
            let data_root = PathBuf::from("/var/lib/tinycloud-node");
            let logs_root = PathBuf::from("journald");
            let service_unit_root = PathBuf::from("/etc/systemd/system");
            (config_root, data_root, logs_root, service_unit_root)
        }
    }
}

fn xdg_path(env_key: &str, fallback_parent: &str, leaf: &str) -> PathBuf {
    if let Some(value) = env::var_os(env_key) {
        return PathBuf::from(value).join(leaf);
    }

    home_dir().join(fallback_parent).join(leaf)
}

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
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

#[cfg(unix)]
pub fn systemd_system_group_gid() -> Option<u32> {
    use std::{ffi::CString, mem::MaybeUninit, ptr};

    let name = CString::new(SYSTEMD_SYSTEM_GROUP).ok()?;
    let mut result: *mut libc::group = ptr::null_mut();
    let mut group = MaybeUninit::<libc::group>::zeroed();
    let mut buffer = vec![0u8; 4096];
    let rc = unsafe {
        libc::getgrnam_r(
            name.as_ptr(),
            group.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        let group = unsafe { group.assume_init() };
        Some(group.gr_gid)
    } else {
        None
    }
}

#[cfg(not(unix))]
pub fn systemd_system_group_gid() -> Option<u32> {
    None
}

pub fn dir_to_json_string(path: &Path) -> String {
    let mut rendered = path.display().to_string();
    if !rendered.ends_with(std::path::MAIN_SEPARATOR) {
        rendered.push(std::path::MAIN_SEPARATOR);
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, ffi::OsString};

    struct EnvGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = env::var_os(key);
            env::set_var(key, value);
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

    #[::core::prelude::v1::test]
    fn macos_user_manager_stays_launchd_user_under_homebrew() {
        let _guard = EnvGuard::set("HOMEBREW_PREFIX", "/opt/homebrew");

        assert_eq!(Profile::MacosUser.manager(), Manager::LaunchdUser);
    }
}
