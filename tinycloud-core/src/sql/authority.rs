//! The SQL abilities one invocation holds, and the node's policy for schema
//! changes (TC-1581).
//!
//! An invocation can carry several `tinycloud.sql/*` capabilities at once (the
//! SDK sends `[write, schema]` for `execute({ schema: [...] })` and for its
//! migrations helper). Authorization therefore cannot be decided from a single
//! "preferred" ability: a data statement is judged against the data
//! abilities held, a schema-changing statement against a schema-conferring
//! ability (`schema`, `admin`, `*`), and a request that mixes the two needs both.

use prometheus::{register_int_counter_vec, IntCounterVec};
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc, LazyLock,
};

use super::types::CaveatArm;
use crate::policy_capability::ability_matches;

const ADMIN: &str = "tinycloud.sql/admin";
const SCHEMA: &str = "tinycloud.sql/schema";
const WRITE: &str = "tinycloud.sql/write";
const READ: &str = "tinycloud.sql/read";

/// Whether a schema-changing statement needs a schema-conferring ability.
///
/// Configured as `[global.storage.sql] ddl_requires_schema`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DdlPolicy {
    /// A schema-changing statement runs with `write` or `schema` (the
    /// behaviour before TC-1581).
    Off,
    /// As `Off`, but a statement that `Enforce` would refuse is counted and
    /// logged once per request, with no request content in either.
    Log,
    /// A schema-changing statement needs `schema`, `admin` or `*`.
    #[default]
    Enforce,
}

/// The statement kind recorded in `Log` mode. A closed set: it is the only
/// label on the counter and never carries a name from the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DdlKind {
    CreateTable,
    CreateView,
    CreateIndex,
    AlterTable,
    Drop,
}

impl DdlKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DdlKind::CreateTable => "create_table",
            DdlKind::CreateView => "create_view",
            DdlKind::CreateIndex => "create_index",
            DdlKind::AlterTable => "alter_table",
            DdlKind::Drop => "drop",
        }
    }
}

static DDL_LOG_COUNTER: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "tinycloud_ddl_without_schema_total",
        "Schema-changing statements that were allowed only because ddl_requires_schema is \"log\".",
        &["service", "kind"]
    )
    .expect("ddl counter should register exactly once")
});

/// Count one statement that `Enforce` would have refused.
pub fn record_ddl_without_schema(kind: DdlKind) {
    DDL_LOG_COUNTER
        .with_label_values(&["sql", kind.as_str()])
        .inc();
}

/// Current value of the `Log`-mode counter for `kind` (tests).
pub fn ddl_without_schema_count(kind: DdlKind) -> u64 {
    DDL_LOG_COUNTER
        .with_label_values(&["sql", kind.as_str()])
        .get()
}

/// Tests that run statements under `DdlPolicy::Log` bump the one process-wide
/// counter; those that read it hold this so deltas are exact.
#[cfg(test)]
pub(crate) static LOG_COUNTER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Which caveat arm refused a statement, recorded by the authorizer while the
/// statement is prepared. Clones share one cell. The arm with the highest
/// precedence wins: write, then table, then column.
#[derive(Clone, Debug, Default)]
pub struct DeniedArm(Arc<AtomicU8>);

impl DeniedArm {
    fn rank(arm: CaveatArm) -> u8 {
        match arm {
            CaveatArm::Column => 1,
            CaveatArm::Table => 2,
            CaveatArm::Write => 3,
            CaveatArm::Chain => 4,
        }
    }

    pub fn record(&self, arm: CaveatArm) {
        self.0.fetch_max(Self::rank(arm), Ordering::Relaxed);
    }

    pub fn get(&self) -> Option<CaveatArm> {
        match self.0.load(Ordering::Relaxed) {
            1 => Some(CaveatArm::Column),
            2 => Some(CaveatArm::Table),
            3 => Some(CaveatArm::Write),
            4 => Some(CaveatArm::Chain),
            _ => None,
        }
    }

    pub fn clear(&self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

impl PartialEq for DeniedArm {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl Eq for DeniedArm {}

/// Whether a request may commit a local write, as decided by the database's
/// mode and store-master lease (`design §7`). Checked by the SQLite actor
/// before the store-master counter moves and before COMMIT.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StoreMasterWriteLease {
    /// No lease applies (Postgres master, or a gate that does not lease).
    #[default]
    Unconstrained,
    /// Writes are refused: cutover, copy-back, or no valid lease.
    Denied,
    /// Writes may commit before this monotonic deadline.
    ValidUntil(std::time::Instant),
}

/// Every `tinycloud.sql/*` ability the invocation holds, plus the node's DDL
/// policy and, when the delegated-caveat rules apply to the request, the cell
/// that records which caveat arm refused a statement.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SqlAuthority {
    held: Vec<String>,
    ddl_policy: DdlPolicy,
    delegated_caveats: bool,
    denied: DeniedArm,
    store_master: bool,
    store_master_write_lease: StoreMasterWriteLease,
}

impl SqlAuthority {
    pub fn new<I, S>(held: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            held: held.into_iter().map(Into::into).collect(),
            ddl_policy: DdlPolicy::default(),
            delegated_caveats: false,
            denied: DeniedArm::default(),
            store_master: false,
            store_master_write_lease: StoreMasterWriteLease::Unconstrained,
        }
    }

    pub fn with_ddl_policy(mut self, policy: DdlPolicy) -> Self {
        self.ddl_policy = policy;
        self
    }

    pub fn ddl_policy(&self) -> DdlPolicy {
        self.ddl_policy
    }

    /// Judge the request's caveats by the delegated-caveat rules (TC-1791):
    /// names match ASCII-case-insensitively, the authorizer is the one place
    /// a `tables` / `columns` / `readOnly` restriction is decided, and it
    /// records which arm refused.
    pub fn with_delegated_caveats(mut self, enabled: bool) -> Self {
        self.delegated_caveats = enabled;
        self
    }

    pub fn delegated_caveats(&self) -> bool {
        self.delegated_caveats
    }

    /// The request runs on a store-master working copy (TC-1491 P4.2a): the
    /// actor bumps the file-backed sequence counter before COMMIT. Set by the
    /// actor, never by a caller; false everywhere else.
    pub fn with_store_master(mut self, enabled: bool) -> Self {
        self.store_master = enabled;
        self
    }

    pub fn store_master(&self) -> bool {
        self.store_master
    }

    /// The write lease a local COMMIT is checked against (`design §7`). Set
    /// by the service from the database's mode, never by a caller.
    pub fn with_store_master_write_lease(mut self, lease: StoreMasterWriteLease) -> Self {
        self.store_master_write_lease = lease;
        self
    }

    pub fn store_master_lease_valid(&self, now: std::time::Instant) -> bool {
        match self.store_master_write_lease {
            StoreMasterWriteLease::Unconstrained => true,
            StoreMasterWriteLease::Denied => false,
            StoreMasterWriteLease::ValidUntil(deadline) => now < deadline,
        }
    }

    /// Whether every local write is refused for this request.
    pub fn writes_fenced(&self) -> bool {
        matches!(self.store_master_write_lease, StoreMasterWriteLease::Denied)
    }

    /// The cell the authorizer records a refusing arm in.
    pub fn denied_arm(&self) -> &DeniedArm {
        &self.denied
    }

    fn confers(&self, required: &str) -> bool {
        self.held.iter().any(|held| ability_matches(held, required))
    }

    /// `admin` or `*`.
    pub fn is_admin(&self) -> bool {
        self.confers(ADMIN)
    }

    /// `schema`, or `admin` / `*` through the registry.
    pub fn confers_schema(&self) -> bool {
        self.confers(SCHEMA)
    }

    /// `write`, `*` or `admin`: may change data.
    pub fn confers_data_write(&self) -> bool {
        self.is_admin() || self.confers(WRITE)
    }

    /// Holds an ability that confers data access: `read` (or its `select`
    /// alias), `write`, `admin` or `*`. Only registered abilities count: an
    /// unrecognised `tinycloud.sql/*` URN confers nothing, so it neither
    /// widens nor narrows what the holder may do.
    pub fn has_non_schema_ability(&self) -> bool {
        self.is_admin() || self.confers(WRITE) || self.confers(READ)
    }

    /// Holds schema authority and nothing that confers data access, so it may
    /// run schema statements only. This is not a confers-check: `admin` holds
    /// `schema` but is not restricted here.
    pub fn is_schema_only(&self) -> bool {
        self.confers_schema() && !self.has_non_schema_ability()
    }

    /// Reads but cannot write: `read` (or `select`) without `write`, `admin` or
    /// `*`. `sql/*` implies read but must still permit writes.
    pub fn is_read_tier_only(&self) -> bool {
        self.confers(READ) && !self.confers_data_write()
    }

    /// Whether a schema-changing statement may run for this holder.
    ///
    /// `Enforce` needs a schema-conferring ability. `Log` and `Off` keep the
    /// pre-TC-1581 rule, where `write` also sufficed.
    pub fn may_change_schema(&self) -> bool {
        match self.ddl_policy {
            DdlPolicy::Enforce => self.confers_schema(),
            DdlPolicy::Log | DdlPolicy::Off => {
                self.confers_schema() || self.confers(WRITE) || self.is_admin()
            }
        }
    }

    /// The statement would be refused under `Enforce` but runs under `Log`.
    pub fn schema_change_only_by_legacy_rule(&self) -> bool {
        self.ddl_policy == DdlPolicy::Log && self.may_change_schema() && !self.confers_schema()
    }
}

impl From<&str> for SqlAuthority {
    fn from(ability: &str) -> Self {
        Self::new([ability])
    }
}

impl From<String> for SqlAuthority {
    fn from(ability: String) -> Self {
        Self::new([ability])
    }
}

impl<const N: usize> From<[&str; N]> for SqlAuthority {
    fn from(held: [&str; N]) -> Self {
        Self::new(held)
    }
}

impl From<Vec<String>> for SqlAuthority {
    fn from(held: Vec<String>) -> Self {
        Self::new(held)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(abilities: &[&str]) -> SqlAuthority {
        SqlAuthority::new(abilities.iter().copied())
    }

    #[test]
    fn schema_is_conferred_by_schema_admin_and_wildcard_only() {
        for (abilities, expected) in [
            (&["tinycloud.sql/read"][..], false),
            (&["tinycloud.sql/select"][..], false),
            (&["tinycloud.sql/write"][..], false),
            (&["tinycloud.sql/read", "tinycloud.sql/write"][..], false),
            (&["tinycloud.sql/schema"][..], true),
            (&["tinycloud.sql/write", "tinycloud.sql/schema"][..], true),
            (&["tinycloud.sql/admin"][..], true),
            (&["tinycloud.sql/*"][..], true),
            (&["tinycloud.sql/ddl"][..], false),
            (&["tinycloud.duckdb/admin"][..], false),
        ] {
            assert_eq!(held(abilities).confers_schema(), expected, "{abilities:?}");
        }
    }

    #[test]
    fn schema_does_not_confer_data_authority() {
        let schema_only = held(&["tinycloud.sql/schema"]);
        assert!(!schema_only.confers_data_write());
        assert!(!schema_only.has_non_schema_ability());
        let both = held(&["tinycloud.sql/schema", "tinycloud.sql/write"]);
        assert!(both.confers_data_write());
        assert!(both.has_non_schema_ability());
    }

    #[test]
    fn read_tier_is_exact() {
        assert!(held(&["tinycloud.sql/read"]).is_read_tier_only());
        assert!(held(&["tinycloud.sql/select"]).is_read_tier_only());
        assert!(held(&["tinycloud.sql/read", "tinycloud.sql/schema"]).is_read_tier_only());
        assert!(!held(&["tinycloud.sql/read", "tinycloud.sql/write"]).is_read_tier_only());
        assert!(!held(&["tinycloud.sql/*"]).is_read_tier_only());
        assert!(!held(&["tinycloud.sql/schema"]).is_read_tier_only());
    }

    #[test]
    fn unregistered_abilities_confer_nothing() {
        const UNREGISTERED: &str = "tinycloud.sql/not-a-registered-ability";
        let schema_alone = held(&["tinycloud.sql/schema"]);
        let with_unregistered = held(&["tinycloud.sql/schema", UNREGISTERED]);
        for authority in [&schema_alone, &with_unregistered] {
            assert!(authority.is_schema_only());
            assert!(!authority.has_non_schema_ability());
            assert!(!authority.is_read_tier_only());
            assert!(!authority.confers_data_write());
        }
        assert!(held(&["tinycloud.sql/read", UNREGISTERED]).is_read_tier_only());
        assert!(!held(&["tinycloud.sql/write", UNREGISTERED]).is_read_tier_only());
        let nothing = held(&[UNREGISTERED]);
        assert!(!nothing.is_schema_only());
        assert!(!nothing.has_non_schema_ability());
        assert!(!nothing.confers_schema());
    }

    #[test]
    fn policy_selects_who_may_change_schema() {
        let write = held(&["tinycloud.sql/write"]);
        assert!(!write
            .clone()
            .with_ddl_policy(DdlPolicy::Enforce)
            .may_change_schema());
        assert!(write
            .clone()
            .with_ddl_policy(DdlPolicy::Log)
            .may_change_schema());
        assert!(write
            .clone()
            .with_ddl_policy(DdlPolicy::Off)
            .may_change_schema());
        assert!(write
            .with_ddl_policy(DdlPolicy::Log)
            .schema_change_only_by_legacy_rule());
        let both = held(&["tinycloud.sql/write", "tinycloud.sql/schema"]);
        assert!(!both
            .with_ddl_policy(DdlPolicy::Log)
            .schema_change_only_by_legacy_rule());
        assert!(!held(&["tinycloud.sql/read"])
            .with_ddl_policy(DdlPolicy::Off)
            .may_change_schema());
    }

    #[test]
    fn policy_is_enforce_by_default_and_parses_lowercase() {
        assert_eq!(DdlPolicy::default(), DdlPolicy::Enforce);
        assert_eq!(SqlAuthority::default().ddl_policy(), DdlPolicy::Enforce);
        for (text, expected) in [
            ("\"off\"", DdlPolicy::Off),
            ("\"log\"", DdlPolicy::Log),
            ("\"enforce\"", DdlPolicy::Enforce),
        ] {
            assert_eq!(serde_json::from_str::<DdlPolicy>(text).unwrap(), expected);
        }
        assert!(serde_json::from_str::<DdlPolicy>("\"warn\"").is_err());
    }
}
