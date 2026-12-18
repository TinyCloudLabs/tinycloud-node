//! Per-call resource ceilings by tier, and the `[compute]` node configuration.
//!
//! | Ceiling              | Free (hosted) | Paid (hosted) | Local sovereign default |
//! |----------------------|---------------|---------------|-------------------------|
//! | Calls per space/day  | 1,000         | 100,000       | unlimited               |
//! | Wall-clock per call  | 100 ms        | 2 s           | 10 s                    |
//! | Linear memory        | 16 MiB        | 64 MiB        | 256 MiB                 |
//! | Fuel (instructions)  | 25,000,000    | 250,000,000   | 1,000,000,000           |
//!
//! Hosted nodes apply the Free or Paid ceilings by the space's billing plan.
//! A local sovereign node applies the ceilings its owner sets in
//! `[compute.local]`; every field there is optional and falls back to the
//! default column above, and the owner can lift the daily call cap and turn
//! fuel metering off.

use serde::{Deserialize, Serialize};

use crate::runtime::ExecutionTier;
use crate::worker::NetworkIsolation;

/// One mebibyte.
pub const MIB: u64 = 1024 * 1024;
/// One kibibyte.
pub const KIB: u64 = 1024;
/// The WebAssembly page size.
pub const WASM_PAGE_BYTES: u64 = 64 * KIB;
/// The largest linear memory a 32-bit WebAssembly module can address.
pub const MAX_WASM32_MEMORY_BYTES: u64 = 4 * 1024 * MIB;

/// Which ceiling set applies to a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComputeTier {
    /// Hosted node, free plan.
    Free,
    /// Hosted node, paid plan.
    Paid,
    /// Owner-run node; ceilings come from `[compute.local]`.
    LocalSovereign,
}

impl ComputeTier {
    /// The hosted tier for a billing plan id. Only `paid` selects the paid
    /// ceilings; an absent or unrecognised plan gets the Free ceilings.
    pub fn for_hosted_plan(plan: Option<&str>) -> Self {
        match plan {
            Some("paid") => ComputeTier::Paid,
            _ => ComputeTier::Free,
        }
    }
}

/// How many calls a quota key may make in one UTC day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DailyCallLimit {
    /// At most this many calls per UTC day.
    Limited(u64),
    /// No daily cap (local sovereign nodes only).
    Unlimited,
}

impl DailyCallLimit {
    /// The tighter of two limits.
    pub fn min(self, other: DailyCallLimit) -> DailyCallLimit {
        match (self, other) {
            (DailyCallLimit::Unlimited, x) | (x, DailyCallLimit::Unlimited) => x,
            (DailyCallLimit::Limited(a), DailyCallLimit::Limited(b)) => {
                DailyCallLimit::Limited(a.min(b))
            }
        }
    }
}

/// Instruction fuel for one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FuelLimit {
    /// The call traps after this much fuel.
    Metered(u64),
    /// No fuel ceiling (local sovereign nodes only); the wall-clock deadline
    /// still applies.
    Unmetered,
}

fn default_max_host_calls() -> u32 {
    ComputeLimits::FREE.max_host_calls
}

fn default_max_host_request_bytes() -> u64 {
    ComputeLimits::FREE.max_host_request_bytes
}

fn default_max_host_response_bytes() -> u64 {
    ComputeLimits::FREE.max_host_response_bytes
}

fn default_max_sql_queries() -> u32 {
    ComputeLimits::FREE.max_sql_queries
}

fn default_max_sql_rows() -> u32 {
    ComputeLimits::FREE.max_sql_rows
}

fn default_max_kv_gets() -> u32 {
    ComputeLimits::FREE.max_kv_gets
}

/// The ceilings that apply to one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputeLimits {
    pub tier: ComputeTier,
    pub daily_calls: DailyCallLimit,
    pub max_fuel: FuelLimit,
    pub max_duration_ms: u64,
    pub max_memory_bytes: u64,
    pub max_table_elements: u64,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub max_artifact_bytes: u64,
    pub max_random_bytes: u64,
    #[serde(default = "default_max_host_calls")]
    pub max_host_calls: u32,
    #[serde(default = "default_max_host_request_bytes")]
    pub max_host_request_bytes: u64,
    #[serde(default = "default_max_host_response_bytes")]
    pub max_host_response_bytes: u64,
    #[serde(default = "default_max_sql_queries")]
    pub max_sql_queries: u32,
    #[serde(default = "default_max_sql_rows")]
    pub max_sql_rows: u32,
    #[serde(default = "default_max_kv_gets")]
    pub max_kv_gets: u32,
}

impl ComputeLimits {
    /// Hosted Free tier.
    pub const FREE: ComputeLimits = ComputeLimits {
        tier: ComputeTier::Free,
        daily_calls: DailyCallLimit::Limited(1_000),
        max_fuel: FuelLimit::Metered(25_000_000),
        max_duration_ms: 100,
        max_memory_bytes: 16 * MIB,
        max_table_elements: 10_000,
        max_input_bytes: 32 * KIB,
        max_output_bytes: 32 * KIB,
        max_artifact_bytes: 4 * MIB,
        max_random_bytes: 256,
        max_host_calls: 16,
        max_host_request_bytes: 16 * KIB,
        max_host_response_bytes: 512 * KIB,
        max_sql_queries: 4,
        max_sql_rows: 1_000,
        max_kv_gets: 8,
    };

    /// Hosted Paid tier.
    pub const PAID: ComputeLimits = ComputeLimits {
        tier: ComputeTier::Paid,
        daily_calls: DailyCallLimit::Limited(100_000),
        max_fuel: FuelLimit::Metered(250_000_000),
        max_duration_ms: 2_000,
        max_memory_bytes: 64 * MIB,
        max_table_elements: 25_000,
        max_input_bytes: 256 * KIB,
        max_output_bytes: 256 * KIB,
        max_artifact_bytes: 8 * MIB,
        max_random_bytes: 1_024,
        max_host_calls: 64,
        max_host_request_bytes: 64 * KIB,
        max_host_response_bytes: 4 * MIB,
        max_sql_queries: 16,
        max_sql_rows: 1_000,
        max_kv_gets: 32,
    };

    /// Local sovereign defaults, used for every `[compute.local]` field the
    /// owner leaves unset.
    pub const LOCAL_SOVEREIGN_DEFAULT: ComputeLimits = ComputeLimits {
        tier: ComputeTier::LocalSovereign,
        daily_calls: DailyCallLimit::Unlimited,
        max_fuel: FuelLimit::Metered(1_000_000_000),
        max_duration_ms: 10_000,
        max_memory_bytes: 256 * MIB,
        max_table_elements: 100_000,
        max_input_bytes: 4 * MIB,
        max_output_bytes: 4 * MIB,
        max_artifact_bytes: 32 * MIB,
        max_random_bytes: 64 * KIB,
        max_host_calls: 256,
        max_host_request_bytes: 256 * KIB,
        max_host_response_bytes: 4 * MIB,
        max_sql_queries: 64,
        max_sql_rows: 1_000,
        max_kv_gets: 128,
    };

    /// The ceilings for a hosted tier. `LocalSovereign` returns the local
    /// defaults; use [`LocalSovereignConfig::limits`] for an owner's values.
    pub const fn for_tier(tier: ComputeTier) -> ComputeLimits {
        match tier {
            ComputeTier::Free => Self::FREE,
            ComputeTier::Paid => Self::PAID,
            ComputeTier::LocalSovereign => Self::LOCAL_SOVEREIGN_DEFAULT,
        }
    }

    /// Effective limits for a binding that requests `request`. Each requested
    /// value narrows the ceiling; a value above the ceiling is refused, so a
    /// binding can never be stored with limits the node would not honour. The
    /// result also passes [`Self::validate`], so it always allows at least
    /// one WebAssembly page.
    pub fn admit(&self, request: &ResourceRequest) -> Result<ComputeLimits, LimitsError> {
        let mut out = *self;
        if let Some(fuel) = request.max_fuel {
            if fuel == 0 {
                return Err(LimitsError::Zero("maxFuel"));
            }
            out.max_fuel = match self.max_fuel {
                FuelLimit::Metered(ceiling) if fuel > ceiling => {
                    return Err(LimitsError::AboveCeiling {
                        field: "maxFuel",
                        requested: fuel,
                        ceiling,
                    })
                }
                _ => FuelLimit::Metered(fuel),
            };
        }
        if let Some(ms) = request.max_duration_ms {
            out.max_duration_ms = narrow("maxDurationMs", ms, self.max_duration_ms)?;
        }
        if let Some(bytes) = request.max_memory_bytes {
            out.max_memory_bytes = narrow("maxMemoryBytes", bytes, self.max_memory_bytes)?;
        }
        if let Some(bytes) = request.max_output_bytes {
            out.max_output_bytes = narrow("maxOutputBytes", bytes, self.max_output_bytes)?;
        }
        if let Some(calls) = request.max_daily_calls {
            if calls == 0 {
                return Err(LimitsError::Zero("maxDailyCalls"));
            }
            if let DailyCallLimit::Limited(ceiling) = self.daily_calls {
                if calls > ceiling {
                    return Err(LimitsError::AboveCeiling {
                        field: "maxDailyCalls",
                        requested: calls,
                        ceiling,
                    });
                }
            }
            out.daily_calls = DailyCallLimit::Limited(calls);
        }
        if let Some(queries) = request.max_sql_queries {
            out.max_sql_queries = narrow(
                "maxSqlQueries",
                u64::from(queries),
                u64::from(self.max_sql_queries),
            )? as u32;
        }
        if let Some(gets) = request.max_kv_gets {
            out.max_kv_gets =
                narrow("maxKvGets", u64::from(gets), u64::from(self.max_kv_gets))? as u32;
        }
        out.validate()?;
        Ok(out)
    }

    /// Fuel to load into a store: the metered amount, or `u64::MAX` when
    /// metering is off.
    pub fn fuel_budget(&self) -> u64 {
        match self.max_fuel {
            FuelLimit::Metered(n) => n,
            FuelLimit::Unmetered => u64::MAX,
        }
    }

    /// Checks that a call can run under these limits: no ceiling is zero, and
    /// the memory ceiling is between one WebAssembly page and 4 GiB.
    pub fn validate(&self) -> Result<(), LimitsError> {
        for (field, value) in [
            ("maxDurationMs", self.max_duration_ms),
            ("maxMemoryBytes", self.max_memory_bytes),
            ("maxTableElements", self.max_table_elements),
            ("maxInputBytes", self.max_input_bytes),
            ("maxOutputBytes", self.max_output_bytes),
            ("maxArtifactBytes", self.max_artifact_bytes),
            ("maxHostCalls", u64::from(self.max_host_calls)),
            ("maxHostRequestBytes", self.max_host_request_bytes),
            ("maxHostResponseBytes", self.max_host_response_bytes),
            ("maxSqlQueries", u64::from(self.max_sql_queries)),
            ("maxSqlRows", u64::from(self.max_sql_rows)),
            ("maxKvGets", u64::from(self.max_kv_gets)),
        ] {
            if value == 0 {
                return Err(LimitsError::Zero(field));
            }
        }
        if let FuelLimit::Metered(0) = self.max_fuel {
            return Err(LimitsError::Zero("maxFuel"));
        }
        if let DailyCallLimit::Limited(0) = self.daily_calls {
            return Err(LimitsError::Zero("dailyCalls"));
        }
        if self.max_memory_bytes > MAX_WASM32_MEMORY_BYTES {
            return Err(LimitsError::AboveCeiling {
                field: "maxMemoryBytes",
                requested: self.max_memory_bytes,
                ceiling: MAX_WASM32_MEMORY_BYTES,
            });
        }
        if self.max_memory_bytes < WASM_PAGE_BYTES {
            return Err(LimitsError::BelowOnePage(self.max_memory_bytes));
        }
        Ok(())
    }
}

fn narrow(field: &'static str, requested: u64, ceiling: u64) -> Result<u64, LimitsError> {
    if requested == 0 {
        return Err(LimitsError::Zero(field));
    }
    if requested > ceiling {
        return Err(LimitsError::AboveCeiling {
            field,
            requested,
            ceiling,
        });
    }
    Ok(requested)
}

/// The resource fields of a binding manifest (`resourceLimits`). Every field
/// is optional; an absent field takes the node ceiling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fuel: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_daily_calls: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sql_queries: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_kv_gets: Option<u32>,
}

/// Errors from limit validation and admission.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LimitsError {
    #[error("{field} {requested} is above the node ceiling {ceiling}")]
    AboveCeiling {
        field: &'static str,
        requested: u64,
        ceiling: u64,
    },
    #[error("{0} must be greater than zero")]
    Zero(&'static str),
    #[error("max_memory_bytes {0} is below one WebAssembly page (65536 bytes)")]
    BelowOnePage(u64),
}

/// Which kind of node this is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeProfile {
    /// Multi-tenant hosted node: Free/Paid ceilings by billing plan.
    #[default]
    Hosted,
    /// Owner-run node: ceilings from `[compute.local]`.
    Local,
}

/// `[compute.local]`: the owner's ceilings on a local sovereign node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalSovereignConfig {
    /// Calls per space per UTC day; unset means unlimited.
    pub daily_calls: Option<u64>,
    /// Instruction fuel per call.
    pub max_fuel: Option<u64>,
    /// `false` turns fuel metering off (the wall-clock deadline still
    /// applies). Defaults to `true`.
    pub fuel_metering: Option<bool>,
    pub max_duration_ms: Option<u64>,
    pub max_memory_bytes: Option<u64>,
    pub max_table_elements: Option<u64>,
    pub max_input_bytes: Option<u64>,
    pub max_output_bytes: Option<u64>,
    pub max_artifact_bytes: Option<u64>,
    pub max_random_bytes: Option<u64>,
}

impl LocalSovereignConfig {
    /// The owner's ceilings, each unset field taking the local default.
    pub fn limits(&self) -> Result<ComputeLimits, LimitsError> {
        let d = ComputeLimits::LOCAL_SOVEREIGN_DEFAULT;
        let metered = self.fuel_metering.unwrap_or(true);
        let limits = ComputeLimits {
            tier: ComputeTier::LocalSovereign,
            daily_calls: match self.daily_calls {
                Some(n) => DailyCallLimit::Limited(n),
                None => DailyCallLimit::Unlimited,
            },
            max_fuel: if metered {
                FuelLimit::Metered(self.max_fuel.unwrap_or(match d.max_fuel {
                    FuelLimit::Metered(n) => n,
                    FuelLimit::Unmetered => u64::MAX,
                }))
            } else {
                FuelLimit::Unmetered
            },
            max_duration_ms: self.max_duration_ms.unwrap_or(d.max_duration_ms),
            max_memory_bytes: self.max_memory_bytes.unwrap_or(d.max_memory_bytes),
            max_table_elements: self.max_table_elements.unwrap_or(d.max_table_elements),
            max_input_bytes: self.max_input_bytes.unwrap_or(d.max_input_bytes),
            max_output_bytes: self.max_output_bytes.unwrap_or(d.max_output_bytes),
            max_artifact_bytes: self.max_artifact_bytes.unwrap_or(d.max_artifact_bytes),
            max_random_bytes: self.max_random_bytes.unwrap_or(d.max_random_bytes),
            max_host_calls: d.max_host_calls,
            max_host_request_bytes: d.max_host_request_bytes,
            max_host_response_bytes: d.max_host_response_bytes,
            max_sql_queries: d.max_sql_queries,
            max_sql_rows: d.max_sql_rows,
            max_kv_gets: d.max_kv_gets,
        };
        limits.validate()?;
        Ok(limits)
    }
}

/// Default maximum concurrent compile worker processes.
pub const DEFAULT_MAX_CONCURRENT_COMPILES: usize = 4;
/// Default maximum concurrent execute worker processes.
pub const DEFAULT_MAX_CONCURRENT_EXECUTIONS: usize = 16;
/// Default maximum deployed artifacts per space.
pub const DEFAULT_MAX_ARTIFACTS_PER_SPACE: usize = 64;
/// Default maximum combined artifact storage bytes (WASM + precompiled) per space.
pub const DEFAULT_MAX_SPACE_ARTIFACT_BYTES: u64 = 64 * MIB;

/// The `[compute]` section of `tinycloud.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct ComputeConfig {
    /// Turns Compute over Data on for this node.
    pub enabled: bool,
    /// `hosted` (Free/Paid by billing plan) or `local` (owner ceilings).
    pub profile: NodeProfile,
    /// Owner ceilings, read when `profile = "local"`.
    pub local: LocalSovereignConfig,
    /// Network namespace policy for `compute-worker` processes. Unset means
    /// `required` on hosted nodes and `best-effort` on local nodes.
    pub network_isolation: Option<NetworkIsolation>,
    /// `cranelift` (default) or `pulley`.
    pub execution_tier: Option<ExecutionTier>,
    /// Maximum concurrent compile worker subprocesses (defaults to 4).
    pub max_concurrent_compiles: Option<usize>,
    /// Maximum concurrent execution worker subprocesses (defaults to 16).
    pub max_concurrent_executions: Option<usize>,
    /// Maximum deployed artifacts stored per space (defaults to 64).
    pub max_artifacts_per_space: Option<usize>,
    /// Maximum total artifact bytes stored per space (defaults to 64 MiB).
    pub max_space_artifact_bytes: Option<u64>,
    /// Optional append-only deletion ledger path for node signing keys.
    #[serde(default)]
    pub signing_deletion_ledger_path: Option<std::path::PathBuf>,
    /// Configured witness audiences excluded from `kb+jwt` signing.
    #[serde(default)]
    pub witness_audiences: Vec<String>,
}

impl ComputeConfig {
    /// Checks the section at startup so a bad value stops the node with a
    /// configuration error instead of failing calls later.
    pub fn validate(&self) -> Result<(), LimitsError> {
        if self.profile == NodeProfile::Local {
            self.local.limits()?;
        }
        if self.max_concurrent_compiles == Some(0) {
            return Err(LimitsError::Zero("maxConcurrentCompiles"));
        }
        if self.max_concurrent_executions == Some(0) {
            return Err(LimitsError::Zero("maxConcurrentExecutions"));
        }
        if self.max_artifacts_per_space == Some(0) {
            return Err(LimitsError::Zero("maxArtifactsPerSpace"));
        }
        if self.max_space_artifact_bytes == Some(0) {
            return Err(LimitsError::Zero("maxSpaceArtifactBytes"));
        }
        Ok(())
    }

    /// The ceilings for a space. `plan` is the space's billing plan on hosted
    /// nodes and is ignored on local nodes.
    pub fn limits_for(&self, plan: Option<&str>) -> Result<ComputeLimits, LimitsError> {
        match self.profile {
            NodeProfile::Hosted => Ok(ComputeLimits::for_tier(ComputeTier::for_hosted_plan(plan))),
            NodeProfile::Local => self.local.limits(),
        }
    }

    /// The execution tier after defaults.
    pub fn effective_execution_tier(&self) -> ExecutionTier {
        self.execution_tier.unwrap_or_default()
    }

    /// The worker network namespace policy after profile defaults.
    pub fn effective_network_isolation(&self) -> NetworkIsolation {
        self.network_isolation.unwrap_or(match self.profile {
            NodeProfile::Hosted => NetworkIsolation::Required,
            NodeProfile::Local => NetworkIsolation::BestEffort,
        })
    }

    /// Effective concurrent compile worker cap.
    pub fn effective_max_concurrent_compiles(&self) -> usize {
        self.max_concurrent_compiles
            .unwrap_or(DEFAULT_MAX_CONCURRENT_COMPILES)
    }

    /// Effective concurrent execution worker cap.
    pub fn effective_max_concurrent_executions(&self) -> usize {
        self.max_concurrent_executions
            .unwrap_or(DEFAULT_MAX_CONCURRENT_EXECUTIONS)
    }

    /// Effective per-space artifact count cap.
    pub fn effective_max_artifacts_per_space(&self) -> usize {
        self.max_artifacts_per_space
            .unwrap_or(DEFAULT_MAX_ARTIFACTS_PER_SPACE)
    }

    /// Effective per-space artifact byte cap.
    pub fn effective_max_space_artifact_bytes(&self) -> u64 {
        self.max_space_artifact_bytes
            .unwrap_or(DEFAULT_MAX_SPACE_ARTIFACT_BYTES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_tiers_match_the_approved_ceilings() {
        let free = ComputeLimits::FREE;
        assert_eq!(free.daily_calls, DailyCallLimit::Limited(1_000));
        assert_eq!(free.max_duration_ms, 100);
        assert_eq!(free.max_memory_bytes, 16 * 1024 * 1024);
        assert_eq!(free.max_fuel, FuelLimit::Metered(25_000_000));

        let paid = ComputeLimits::PAID;
        assert_eq!(paid.daily_calls, DailyCallLimit::Limited(100_000));
        assert_eq!(paid.max_duration_ms, 2_000);
        assert_eq!(paid.max_memory_bytes, 64 * 1024 * 1024);
        assert_eq!(paid.max_fuel, FuelLimit::Metered(250_000_000));

        let local = ComputeLimits::LOCAL_SOVEREIGN_DEFAULT;
        assert_eq!(local.daily_calls, DailyCallLimit::Unlimited);
        free.validate().unwrap();
        paid.validate().unwrap();
        local.validate().unwrap();
    }

    #[test]
    fn plan_selects_tier_and_unknown_plans_get_free() {
        assert_eq!(
            ComputeTier::for_hosted_plan(Some("paid")),
            ComputeTier::Paid
        );
        assert_eq!(
            ComputeTier::for_hosted_plan(Some("free")),
            ComputeTier::Free
        );
        assert_eq!(
            ComputeTier::for_hosted_plan(Some("enterprise")),
            ComputeTier::Free
        );
        assert_eq!(ComputeTier::for_hosted_plan(None), ComputeTier::Free);
        let cfg = ComputeConfig::default();
        assert_eq!(cfg.limits_for(Some("paid")).unwrap(), ComputeLimits::PAID);
        assert_eq!(cfg.limits_for(None).unwrap(), ComputeLimits::FREE);
    }

    #[test]
    fn admit_narrows_and_refuses_above_ceiling() {
        let req = ResourceRequest {
            max_fuel: Some(5_000_000),
            max_duration_ms: Some(50),
            max_memory_bytes: Some(8 * MIB),
            max_output_bytes: Some(64),
            max_daily_calls: Some(20),
            max_sql_queries: None,
            max_kv_gets: None,
        };
        let eff = ComputeLimits::FREE.admit(&req).unwrap();
        assert_eq!(eff.max_fuel, FuelLimit::Metered(5_000_000));
        assert_eq!(eff.max_duration_ms, 50);
        assert_eq!(eff.max_memory_bytes, 8 * MIB);
        assert_eq!(eff.max_output_bytes, 64);
        assert_eq!(eff.daily_calls, DailyCallLimit::Limited(20));

        let over = ResourceRequest {
            max_duration_ms: Some(2_000),
            ..ResourceRequest::default()
        };
        assert_eq!(
            ComputeLimits::FREE.admit(&over),
            Err(LimitsError::AboveCeiling {
                field: "maxDurationMs",
                requested: 2_000,
                ceiling: 100
            })
        );
        assert_eq!(
            ComputeLimits::PAID.admit(&over).unwrap().max_duration_ms,
            2_000
        );

        let fuel_over = ResourceRequest {
            max_fuel: Some(25_000_001),
            ..ResourceRequest::default()
        };
        assert!(matches!(
            ComputeLimits::FREE.admit(&fuel_over),
            Err(LimitsError::AboveCeiling {
                field: "maxFuel",
                ..
            })
        ));
        let calls_over = ResourceRequest {
            max_daily_calls: Some(1_001),
            ..ResourceRequest::default()
        };
        assert!(matches!(
            ComputeLimits::FREE.admit(&calls_over),
            Err(LimitsError::AboveCeiling {
                field: "maxDailyCalls",
                ..
            })
        ));
        let zero = ResourceRequest {
            max_memory_bytes: Some(0),
            ..ResourceRequest::default()
        };
        assert_eq!(
            ComputeLimits::FREE.admit(&zero),
            Err(LimitsError::Zero("maxMemoryBytes"))
        );
    }

    #[test]
    fn admit_refuses_less_memory_than_one_wasm_page() {
        let memory = |bytes| ResourceRequest {
            max_memory_bytes: Some(bytes),
            ..ResourceRequest::default()
        };
        assert_eq!(
            ComputeLimits::FREE.admit(&memory(65_535)),
            Err(LimitsError::BelowOnePage(65_535))
        );
        let one_page = ComputeLimits::FREE.admit(&memory(65_536)).unwrap();
        assert_eq!(one_page.max_memory_bytes, 65_536);
    }

    #[test]
    fn local_owner_sets_ceilings_and_can_lift_caps() {
        let cfg: ComputeConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "profile": "local",
            "local": { "max_duration_ms": 60000, "max_memory_bytes": 1073741824u64, "fuel_metering": false }
        }))
        .unwrap();
        cfg.validate().unwrap();
        let limits = cfg.limits_for(Some("free")).unwrap();
        assert_eq!(limits.tier, ComputeTier::LocalSovereign);
        assert_eq!(limits.daily_calls, DailyCallLimit::Unlimited);
        assert_eq!(limits.max_fuel, FuelLimit::Unmetered);
        assert_eq!(limits.fuel_budget(), u64::MAX);
        assert_eq!(limits.max_duration_ms, 60_000);
        assert_eq!(limits.max_memory_bytes, 1024 * MIB);
        assert_eq!(
            cfg.effective_network_isolation(),
            NetworkIsolation::BestEffort
        );
        assert_eq!(cfg.effective_execution_tier(), ExecutionTier::Cranelift);
        let pulley: ComputeConfig =
            serde_json::from_value(serde_json::json!({ "execution_tier": "pulley" })).unwrap();
        assert_eq!(pulley.effective_execution_tier(), ExecutionTier::Pulley);

        // A local node accepts requests above the hosted Paid ceilings.
        let req = ResourceRequest {
            max_duration_ms: Some(30_000),
            max_daily_calls: Some(5_000_000),
            ..ResourceRequest::default()
        };
        let eff = limits.admit(&req).unwrap();
        assert_eq!(eff.max_duration_ms, 30_000);
        assert_eq!(eff.daily_calls, DailyCallLimit::Limited(5_000_000));
    }

    #[test]
    fn local_config_rejects_invalid_values() {
        let zero = LocalSovereignConfig {
            max_duration_ms: Some(0),
            ..LocalSovereignConfig::default()
        };
        assert_eq!(zero.limits(), Err(LimitsError::Zero("maxDurationMs")));
        let huge = LocalSovereignConfig {
            max_memory_bytes: Some(MAX_WASM32_MEMORY_BYTES + 1),
            ..LocalSovereignConfig::default()
        };
        assert!(matches!(
            huge.limits(),
            Err(LimitsError::AboveCeiling { .. })
        ));
        let tiny = LocalSovereignConfig {
            max_memory_bytes: Some(1024),
            ..LocalSovereignConfig::default()
        };
        assert_eq!(tiny.limits(), Err(LimitsError::BelowOnePage(1024)));
        let cfg = ComputeConfig {
            profile: NodeProfile::Local,
            local: zero,
            ..ComputeConfig::default()
        };
        assert!(cfg.validate().is_err());
        // Hosted nodes ignore [compute.local].
        let hosted = ComputeConfig {
            local: zero,
            ..ComputeConfig::default()
        };
        hosted.validate().unwrap();
        assert_eq!(
            hosted.effective_network_isolation(),
            NetworkIsolation::Required
        );
    }

    #[test]
    fn daily_limit_min() {
        use DailyCallLimit::*;
        assert_eq!(Limited(5).min(Unlimited), Limited(5));
        assert_eq!(Unlimited.min(Limited(7)), Limited(7));
        assert_eq!(Limited(5).min(Limited(3)), Limited(3));
        assert_eq!(Unlimited.min(Unlimited), Unlimited);
    }
}
