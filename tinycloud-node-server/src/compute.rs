//! Compute bindings on this node: the `[compute]` section, the
//! `compute-worker` subcommand, and the `/info` summary.
//!
//! Execution, admission, daily quotas and tier ceilings live in
//! `tinycloud-compute`. Each call runs in a fresh `tinycloud-node
//! compute-worker` process started by a [`WorkerSupervisor`].

use std::ffi::OsString;

use serde::Serialize;
use tinycloud_compute::worker::{NetworkIsolation, WorkerSupervisor};
use tinycloud_compute::{ComputeConfig, ComputeLimits, ExecutionTier, NodeProfile};

/// The first argument that turns `tinycloud-node` into a compute worker.
pub const WORKER_COMMAND: &str = "compute-worker";

/// `/info` feature flag set when compute is enabled.
pub const FEATURE: &str = "compute-v1";

/// The worker arguments when `args` (without the program name) start with
/// [`WORKER_COMMAND`]. `main` checks this before anything starts a thread:
/// the worker enters a new user namespace, which needs a single-threaded
/// process.
pub fn worker_args(args: &[OsString]) -> Option<&[OsString]> {
    match args.split_first() {
        Some((first, rest)) if first == WORKER_COMMAND => Some(rest),
        _ => None,
    }
}

/// The worker command line for `config`, after the program path.
pub fn worker_command_args(config: &ComputeConfig) -> [&'static str; 3] {
    [
        WORKER_COMMAND,
        "--network-isolation",
        config.effective_network_isolation().as_str(),
    ]
}

/// A supervisor that starts this executable as the compute worker.
pub fn worker_supervisor(config: &ComputeConfig) -> std::io::Result<WorkerSupervisor> {
    let exe = std::env::current_exe()?;
    Ok(WorkerSupervisor::new(exe, worker_command_args(config)))
}

/// The compute summary in `/info`.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ComputeInfo {
    pub profile: NodeProfile,
    pub execution_tier: ExecutionTier,
    pub network_isolation: NetworkIsolation,
    /// The ceilings each tier on this node applies: Free and Paid on a
    /// hosted node, the owner's ceilings on a local node.
    pub tiers: Vec<ComputeLimits>,
}

/// The `/info` summary, present only when compute is enabled.
pub fn info(config: &ComputeConfig) -> Option<ComputeInfo> {
    if !config.enabled {
        return None;
    }
    let tiers = match config.profile {
        NodeProfile::Hosted => vec![ComputeLimits::FREE, ComputeLimits::PAID],
        // Startup validation already checked these ceilings.
        NodeProfile::Local => config.local.limits().into_iter().collect(),
    };
    Some(ComputeInfo {
        profile: config.profile,
        execution_tier: config.effective_execution_tier(),
        network_isolation: config.effective_network_isolation(),
        tiers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_dispatch_needs_the_exact_first_argument() {
        let args: Vec<OsString> = ["compute-worker", "--network-isolation", "required"]
            .into_iter()
            .map(OsString::from)
            .collect();
        assert_eq!(worker_args(&args).map(<[_]>::len), Some(2));
        assert!(worker_args(&[]).is_none());
        assert!(worker_args(&[OsString::from("serve")]).is_none());
        assert!(worker_args(&[OsString::from("--compute-worker")]).is_none());
        assert!(
            worker_args(&[OsString::from("serve"), OsString::from("compute-worker")]).is_none()
        );
    }

    #[test]
    fn worker_policy_follows_profile_defaults() {
        let hosted = ComputeConfig::default();
        assert_eq!(
            worker_command_args(&hosted),
            ["compute-worker", "--network-isolation", "required"]
        );
        let local = ComputeConfig {
            profile: NodeProfile::Local,
            ..ComputeConfig::default()
        };
        assert_eq!(
            worker_command_args(&local),
            ["compute-worker", "--network-isolation", "best-effort"]
        );
        let pinned = ComputeConfig {
            profile: NodeProfile::Local,
            network_isolation: Some(NetworkIsolation::Required),
            ..ComputeConfig::default()
        };
        assert_eq!(worker_command_args(&pinned)[2], "required");
    }

    #[test]
    fn startup_refuses_inconsistent_local_ceilings() {
        let mut config = crate::config::Config::default();
        config.compute.enabled = true;
        config.compute.profile = NodeProfile::Local;
        assert!(crate::resolve_runtime_config(&config).is_ok());
        config.compute.local.max_duration_ms = Some(0);
        let error = crate::resolve_runtime_config(&config).unwrap_err();
        assert!(error.to_string().starts_with("compute: "), "{error}");
        // Hosted ceilings are fixed, so `[compute.local]` is not read there.
        config.compute.profile = NodeProfile::Hosted;
        assert!(crate::resolve_runtime_config(&config).is_ok());
    }

    #[test]
    fn compute_section_parses_from_toml() {
        use rocket::figment::providers::Format as _;
        let config: crate::config::Config = rocket::figment::Figment::new()
            .merge(rocket::figment::providers::Serialized::defaults(
                crate::config::Config::default(),
            ))
            .merge(rocket::figment::providers::Toml::string(
                "[compute]\nenabled = true\nprofile = \"local\"\nexecution_tier = \"pulley\"\n\
                 [compute.local]\ndaily_calls = 50\n",
            ))
            .extract()
            .unwrap();
        assert!(config.compute.enabled);
        assert_eq!(
            config.compute.effective_execution_tier(),
            ExecutionTier::Pulley
        );
        assert_eq!(config.compute.local.daily_calls, Some(50));
        assert_eq!(
            config.compute.effective_network_isolation(),
            NetworkIsolation::BestEffort
        );
    }

    #[test]
    fn info_is_omitted_until_enabled() {
        assert_eq!(info(&ComputeConfig::default()), None);
        let hosted = info(&ComputeConfig {
            enabled: true,
            ..ComputeConfig::default()
        })
        .unwrap();
        assert_eq!(hosted.execution_tier, ExecutionTier::Cranelift);
        assert_eq!(hosted.tiers, vec![ComputeLimits::FREE, ComputeLimits::PAID]);
        let json = serde_json::to_value(&hosted).unwrap();
        assert_eq!(json["profile"], "hosted");
        assert_eq!(json["executionTier"], "cranelift");
        assert_eq!(json["networkIsolation"], "required");
        assert_eq!(json["tiers"][0]["maxDurationMs"], 100);

        let local = info(&ComputeConfig {
            enabled: true,
            profile: NodeProfile::Local,
            ..ComputeConfig::default()
        })
        .unwrap();
        assert_eq!(local.tiers.len(), 1);
        assert_eq!(local.network_isolation, NetworkIsolation::BestEffort);
    }
}
