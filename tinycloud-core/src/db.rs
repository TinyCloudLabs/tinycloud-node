#[cfg(test)]
#[path = "db/cacao_terminal_mode_tests.rs"]
mod cacao_terminal_mode_tests;
#[cfg(test)]
#[path = "db/chain_start_tests.rs"]
mod chain_start_tests;
#[cfg(test)]
#[path = "db/epoch_append_tests.rs"]
mod epoch_append_tests;
#[cfg(test)]
#[path = "db/host_grant_tests.rs"]
mod host_grant_tests;
#[cfg(test)]
#[path = "db/preflight_tests.rs"]
mod preflight_tests;
#[cfg(test)]
#[path = "db/purge_readmission_tests.rs"]
mod purge_readmission_tests;
#[cfg(test)]
#[path = "db/purge_tombstone_tests.rs"]
mod purge_tombstone_tests;
#[path = "db/retention_archive.rs"]
mod retention_archive;
#[cfg(test)]
#[path = "db/retention_archive_tests.rs"]
mod retention_archive_tests;
#[path = "db/retention_prune.rs"]
mod retention_prune;
#[cfg(test)]
#[path = "db/retention_prune_tests.rs"]
mod retention_prune_tests;
#[cfg(test)]
#[path = "db/root_registry_tests.rs"]
mod root_registry_tests;
pub use retention_archive::{
    archive_and_drop_expired_pg_partitions, archive_and_prune_legacy_read_invocations,
    archive_and_prune_read_audit_event_batches, archive_manifest_status_counts,
    decrypt_read_audit_serialization, open_and_verify_part_bundle, validate_archive_key,
    validate_archive_prefix, ArchiveKeyScope, ArchiveKeySlot, ArchiveStoreError, ArchivedAbility,
    ArchivedReadAuditRow, BatchArchiveOptions, BatchArchiveReport, PartitionArchiveOptions,
    PartitionArchiveReport, PartitionIndexPart, ReadAuditArchiveManifest, ReadAuditArchiveStore,
    ReadAuditPartitionIndex, ReadAuditSerializationError, RetentionArchiveError, VerifiedObject,
    DEFAULT_MAX_PART_ROWS, DEFAULT_MAX_PART_UNCOMPRESSED_BYTES,
};
pub use retention_prune::{
    prune_expired_delegations, prune_expired_delegations_with_cursor,
    prune_expired_delegations_with_cursor_and_read_pool, prune_expired_delegations_with_read_pool,
    prune_expired_read_invocations, prune_expired_read_invocations_with,
    DiscoveryCursor as DelegationPruneCursor, ReadInvocationPruneScope,
};
#[cfg(test)]
#[path = "db/pending_revocation_tests.rs"]
mod pending_revocation_tests;
#[cfg(test)]
#[path = "db/replicated_kv_order_tests.rs"]
mod replicated_kv_order_tests;
#[cfg(test)]
#[path = "db/session_retire_tests.rs"]
mod session_retire_tests;
#[cfg(test)]
#[path = "db/signature_before_locks_tests.rs"]
mod signature_before_locks_tests;
mod space_purge;
#[cfg(test)]
#[path = "db/status_snapshot_tests.rs"]
mod status_snapshot_tests;
#[cfg(test)]
#[path = "db/ucan_identity_tests.rs"]
mod ucan_identity_tests;

use crate::admission::{sealed, AdmittedInput, AdmittedInvocation};
use crate::db_pool::RecoveringConnection;
use crate::encryption::ColumnEncryption;
use crate::events::{
    epoch_hash, Delegation, Event, HashError, Invocation, Operation, Revocation, SerializedEvent,
};
use crate::hash::Hash;
use crate::keys::{get_did_key, Secrets, StaticSecret};
use crate::migrations::Migrator;
use crate::models::*;
use crate::read_audit::ReadAuditPipeline;
use crate::relationships::*;
use crate::sql_sizes::SqlSizes;
use crate::storage::{
    either::EitherError, ByteRangeSpec, Content, HashBuffer, ImmutableDeleteStore,
    ImmutableReadStore, ImmutableStaging, ImmutableWriteStore, RangeRead, StorageSetup, StoreSize,
};
use crate::types::{
    AccountDelegationRecord, CapabilitiesReadParams, DelegationQuery, DelegationQueryDirection,
    DelegationQueryPage, DelegationQueryStatus, DelegationResource, ListFilters, Metadata,
    Resource, SpaceIdWrap,
};
use crate::util::DelegationInfo;
use rand::{rngs::OsRng, RngCore};
use sea_orm::{
    entity::prelude::*,
    error::{DbErr, RuntimeErr, SqlxError},
    query::*,
    sea_query::{Expr, ExprTrait, OnConflict, Query, SimpleExpr},
    ActiveValue::Set,
    ConnectionTrait, DatabaseTransaction, DbBackend, IntoActiveModel, TransactionTrait,
};
use sea_orm_migration::MigratorTrait;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::multihash_codetable::MultihashDigest;
use tinycloud_auth::{
    authorization::{make_invocation, EncodingError, InvocationOptions, TinyCloudDelegation},
    identity::{canonicalize_did, did_principal_matches, principal_did},
    ipld_core::cid::Cid,
    resource::{Path, SpaceId},
};

/// Most KV mutations (`kv/put` plus `kv/del` capabilities) one invocation may
/// carry (TC-732). Every row an invocation touches shares one event position,
/// and the `kv/sync` feed never splits an event across pages, so this is what
/// bounds a feed page to `limit - 1` plus one event's rows.
///
/// HTTP/1's request-header buffer (hyper: 417,792 bytes) already limits an
/// invocation to roughly 2,400 puts, so every batch that worked before this
/// cap still does; the cap is what bounds HTTP/2 over TLS, whose header list
/// may reach 16 MiB.
pub const KV_MAX_MUTATIONS_PER_INVOCATION: usize = 4096;
/// One invocation's uploads finish within 240 seconds of preflight, before
/// the five-minute orphan age. A live same-hash retry defers an older crash
/// stage until that retry finishes; repeated overlaps can extend its charge.
/// A protected legacy write holds its transaction across this upload, so the
/// pool's idle-in-transaction timeout must exceed it (TC-2954).
pub const KV_UPLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(240);
const _: () =
    assert!(KV_UPLOAD_TIMEOUT.as_secs() < crate::kv_orphans::ORPHAN_GRACE.whole_seconds() as u64);

pub const HOOK_DELIVERY_STATUS_PENDING: &str = "pending";
pub const HOOK_DELIVERY_STATUS_RETRYING: &str = "retrying";
pub const HOOK_DELIVERY_STATUS_DELIVERED: &str = "delivered";
pub const HOOK_DELIVERY_STATUS_DEAD_LETTER: &str = "dead_letter";

type KvObjectKey = (SpaceId, Path);
type KvObjectLock = tokio::sync::Mutex<()>;
type KvObjectLockRegistry = Arc<tokio::sync::Mutex<HashMap<KvObjectKey, Weak<KvObjectLock>>>>;
/// Per-space in-process sequence lock (TC-732). Taken BEFORE `BEGIN` by every
/// `event_order` sequence producer so same-space waiters queue in memory
/// instead of each holding a pool connection while blocked on the database
/// lock that `kv_sync::lock_space_sequences` takes after `BEGIN`.
type SpaceSequenceLock = tokio::sync::Mutex<()>;
type SpaceSequenceLockRegistry = Arc<tokio::sync::Mutex<HashMap<SpaceId, Weak<SpaceSequenceLock>>>>;
/// Guards returned by [`SpaceDatabase::acquire_space_sequence_guards`]; hold
/// them until the transaction commits or rolls back.
pub type SpaceSequenceGuards = Vec<tokio::sync::OwnedMutexGuard<()>>;
/// Per-delegatee in-process lock (TC-4519). On PostgreSQL the first write of
/// storing a delegation to a `did:key` takes that key's session-retire
/// advisory lock (`session_retire::lock_key`) and holds it to commit, so
/// every delegation to one delegatee runs one transaction at a time. Taken
/// BEFORE `BEGIN`, after the chain and space-sequence guards (the order the
/// database locks are taken in), those waiters queue in memory instead of
/// each holding a pool connection while blocked on the advisory lock.
type DelegateeLock = tokio::sync::Mutex<()>;
type DelegateeLockRegistry = Arc<tokio::sync::Mutex<HashMap<String, Weak<DelegateeLock>>>>;
/// Guards returned by [`SpaceDatabase::acquire_delegatee_guards`]; hold them
/// until the transaction commits or rolls back.
pub type DelegateeGuards = Vec<tokio::sync::OwnedMutexGuard<()>>;

/// Per-delegation guard protecting revocation ordering (TC-324).
///
/// Invocations take these SHARED, delegation registration and revocation take
/// them EXCLUSIVE. See [`SpaceDatabase::acquire_shared_chain_guards_for_keys`]
/// for the ordering argument this encodes.
type ChainLock = tokio::sync::RwLock<()>;
type ChainLockRegistry = Arc<tokio::sync::Mutex<HashMap<Hash, Weak<ChainLock>>>>;
/// Exclusive chain guard: held by delegation registration and revocation.
type ExclusiveChainGuard = tokio::sync::OwnedRwLockWriteGuard<()>;
/// Shared chain guard: held by invocations, which only read chain state.
type SharedChainGuard = tokio::sync::OwnedRwLockReadGuard<()>;

/// A guard or permit acquisition that waits longer than this is logged
/// (TC-2075, TC-4519).
pub(crate) const SLOW_WAIT_THRESHOLD: std::time::Duration = std::time::Duration::from_millis(500);
/// At most one slow-wait line per this interval per process and wait kind.
const SLOW_WAIT_LOG_INTERVAL_MS: u64 = 1000;
/// Target of the chain-guard slow-wait line.
const CHAIN_GUARD_LOG_TARGET: &str = "tinycloud::chain_guard";
/// Target of the space-sequence-guard slow-wait line (TC-4519).
const SPACE_GUARD_LOG_TARGET: &str = "tinycloud::space_guard";

/// Allows one slow-wait line per interval and counts the lines it withheld.
pub(crate) struct SlowWaitLimiter {
    /// Millisecond stamp of the last emitted line; `u64::MAX` before the first.
    last_emit_ms: AtomicU64,
    suppressed: AtomicU64,
}

impl SlowWaitLimiter {
    pub(crate) const fn new() -> Self {
        Self {
            last_emit_ms: AtomicU64::new(u64::MAX),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Forget the last emission, so a test sees the next line.
    #[cfg(test)]
    pub(crate) fn reset(&self) {
        self.last_emit_ms.store(u64::MAX, Ordering::Relaxed);
        self.suppressed.store(0, Ordering::Relaxed);
    }

    /// `Some(n)`: emit now; `n` lines were withheld since the last emission.
    /// `None`: withhold this one.
    pub(crate) fn admit(&self, now_ms: u64) -> Option<u64> {
        loop {
            let last = self.last_emit_ms.load(Ordering::Relaxed);
            if last != u64::MAX && now_ms.saturating_sub(last) < SLOW_WAIT_LOG_INTERVAL_MS {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if self
                .last_emit_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Some(self.suppressed.swap(0, Ordering::Relaxed));
            }
        }
    }
}

static CHAIN_GUARD_SLOW_WAIT_LIMITER: SlowWaitLimiter = SlowWaitLimiter::new();
static SPACE_GUARD_SLOW_WAIT_LIMITER: SlowWaitLimiter = SlowWaitLimiter::new();

static PROCESS_START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

pub(crate) fn process_millis() -> u64 {
    PROCESS_START.elapsed().as_millis() as u64
}

/// One warning per second per process for a chain-guard wait above
/// [`SLOW_WAIT_THRESHOLD`]. Fixed vocabulary only: no key, space, DID or
/// request data (TC-961, TC-1796, TC-2073).
fn log_slow_chain_guard_wait(kind: &'static str, elapsed: std::time::Duration, guards: usize) {
    if elapsed <= SLOW_WAIT_THRESHOLD {
        return;
    }
    emit_slow_chain_guard_wait(
        &CHAIN_GUARD_SLOW_WAIT_LIMITER,
        process_millis(),
        kind,
        elapsed,
        guards,
    );
}

fn emit_slow_chain_guard_wait(
    limiter: &SlowWaitLimiter,
    now_ms: u64,
    kind: &'static str,
    elapsed: std::time::Duration,
    guards: usize,
) {
    if let Some(suppressed) = limiter.admit(now_ms) {
        tracing::warn!(
            target: CHAIN_GUARD_LOG_TARGET,
            event = "chain_guard_slow_wait",
            kind,
            elapsed_ms = elapsed.as_millis() as u64,
            guards = guards as u64,
            suppressed,
            "chain guard wait exceeded the slow-wait threshold"
        );
    }
}

/// One warning per second per process for a space-sequence-guard wait above
/// [`SLOW_WAIT_THRESHOLD`] (TC-4519). Same data-free vocabulary as the chain
/// guard line; the wait itself is already in the request's `lock_wait_ms`.
fn log_slow_space_guard_wait(elapsed: std::time::Duration, guards: usize) {
    if elapsed <= SLOW_WAIT_THRESHOLD {
        return;
    }
    emit_slow_space_guard_wait(
        &SPACE_GUARD_SLOW_WAIT_LIMITER,
        process_millis(),
        elapsed,
        guards,
    );
}

fn emit_slow_space_guard_wait(
    limiter: &SlowWaitLimiter,
    now_ms: u64,
    elapsed: std::time::Duration,
    guards: usize,
) {
    if let Some(suppressed) = limiter.admit(now_ms) {
        tracing::warn!(
            target: SPACE_GUARD_LOG_TARGET,
            event = "space_guard_slow_wait",
            elapsed_ms = elapsed.as_millis() as u64,
            guards = guards as u64,
            suppressed,
            "space sequence guard wait exceeded the slow-wait threshold"
        );
    }
}

#[derive(Debug, Clone)]
pub struct PendingWebhookDelivery {
    pub id: String,
    pub subscription_id: String,
    pub event_id: String,
    pub payload_json: String,
    pub attempts: i64,
    pub callback_url: String,
    pub encrypted_secret: Vec<u8>,
    pub encrypted_secret_format: i16,
    pub encrypted_headers: Option<Vec<u8>>,
    pub encrypted_headers_format: i16,
    pub secret_key_id: String,
    pub subscription_active: bool,
    pub subscriber_did: String,
    pub space_id: String,
    pub target_service: String,
    pub path_prefix: Option<String>,
    /// Token of the lease this claim holds; every mark must present it.
    pub lease_token: String,
}

// The lease columns are deliberately not on the `hook_delivery` entity: older
// migrations and rows are written through that entity on schemas that predate
// the lease columns. They are addressed by name here only.
fn webhook_lease_token_column() -> sea_orm::sea_query::Alias {
    sea_orm::sea_query::Alias::new("lease_token")
}

fn webhook_lease_expires_column() -> sea_orm::sea_query::Alias {
    sea_orm::sea_query::Alias::new("lease_expires_at")
}

/// Whole-second RFC 3339 so lease timestamps compare correctly as text.
fn webhook_lease_timestamp(value: OffsetDateTime) -> String {
    value
        .replace_nanosecond(0)
        .expect("zero is a valid nanosecond")
        .format(&Rfc3339)
        .expect("current timestamps should format as RFC3339")
}

/// Due for delivery and not held under an unexpired lease.
fn webhook_claimable(now: &str, lease_now: &str) -> Condition {
    Condition::all()
        .add(
            hook_delivery::Column::Status
                .is_in([HOOK_DELIVERY_STATUS_PENDING, HOOK_DELIVERY_STATUS_RETRYING]),
        )
        .add(
            Condition::any()
                .add(hook_delivery::Column::NextAttemptAt.is_null())
                .add(hook_delivery::Column::NextAttemptAt.lte(now)),
        )
        .add(
            Condition::any()
                .add(Expr::col(webhook_lease_expires_column()).is_null())
                .add(Expr::col(webhook_lease_expires_column()).lte(lease_now)),
        )
}

/// The row is still open and `token` is its current lease.
fn webhook_lease_held(delivery_id: &str, token: &str) -> Condition {
    Condition::all()
        .add(hook_delivery::Column::Id.eq(delivery_id))
        .add(Expr::col(webhook_lease_token_column()).eq(token))
        .add(
            hook_delivery::Column::Status
                .is_in([HOOK_DELIVERY_STATUS_PENDING, HOOK_DELIVERY_STATUS_RETRYING]),
        )
}

#[derive(Debug, thiserror::Error)]
pub enum AccountDelegationQueryError {
    #[error(transparent)]
    Db(#[from] DbErr),
    #[error("delegation query invocation is not authorized")]
    Unauthorized,
    /// The `issued` cursor is not one minted for this invoker and filters.
    /// Also the answer to any malformed cursor, so a cursor from another
    /// invoker or filter cannot be told apart from garbage.
    #[error("invalid delegation query cursor")]
    InvalidCursor,
}

/// TC-409: which trust mode an invocation entered `invoke_with_options_mode`
/// under, and therefore which `Event` variant (and how much duplicate
/// verification work) it produces. `Admitted` is only reachable from an
/// `AdmittedInvocation` (owned, or borrowed by the read-only authorization
/// step), obtainable only from `AdmittedInvocation::admit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvokeMode {
    /// Untyped public entry point: signature verification runs during
    /// processing, same as always.
    Public,
    /// Pre-authorized by a trusted application protocol seam
    /// (`invoke_internal_kv_put`). Skips the full UCAN validator entirely.
    Internal,
    /// Fixed native meeting publication; the only writer of immutable snapshot keys.
    MeetingPublication,
    /// Envelope already verified once at admission. Authorization,
    /// revocation, caveat containment, and signed-time validity are still
    /// re-checked at execution; only the signature check is skipped.
    Admitted,
}

fn meeting_snapshot_write_allowed(mode: InvokeMode, path: &str) -> bool {
    mode == InvokeMode::MeetingPublication
        || !crate::sql::publication::protected_snapshot_path(path)
}

#[cfg(test)]
mod meeting_snapshot_fence_tests {
    use super::*;
    #[test]
    fn publication_snapshot_prefix_rejects_legacy_and_share_writes() {
        let path = "xyz.tinycloud.tinychat/connectors/fireflies/snapshot/source/digest";
        for mode in [
            InvokeMode::Public,
            InvokeMode::Admitted,
            InvokeMode::Internal,
        ] {
            assert!(!meeting_snapshot_write_allowed(mode, path));
        }
        assert!(meeting_snapshot_write_allowed(
            InvokeMode::MeetingPublication,
            path
        ));
        assert!(meeting_snapshot_write_allowed(
            InvokeMode::Public,
            "xyz.tinycloud.tinychat/connectors/fireflies/transcript/source"
        ));
    }
}

/// Shared by clones of one store. Cache only the query plan choice, never
/// keys or page results. Refresh both answers to notice online index changes.
#[derive(Debug, Default)]
struct ChildSeekCache {
    entry: tokio::sync::Mutex<Option<(Instant, bool)>>,
}

impl ChildSeekCache {
    async fn supported<C: ConnectionTrait>(&self, db: &C) -> Result<bool, DbErr> {
        // Serialize the infrequent refresh so concurrent listings share one probe.
        let mut entry = self.entry.lock().await;
        if let Some((expires, supported)) = *entry {
            if Instant::now() < expires {
                return Ok(supported);
            }
        }
        let supported =
            crate::migrations::m20261020_000000_current_kv_key_c_index::supports_child_seeks(db)
                .await?;
        *entry = Some((
            Instant::now() + std::time::Duration::from_secs(60),
            supported,
        ));
        Ok(supported)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextWebhookWake {
    /// At least one delivery is due and unleased right now.
    DueNow,
    /// No delivery is due now; earliest retry or lease expiry is at this time.
    RetryAt(OffsetDateTime),
    /// No pending or retrying deliveries exist.
    Idle,
}

#[derive(Debug, Clone)]
pub struct SpaceDatabase<C, B, S> {
    conn: C,
    read_conn: RecoveringConnection,
    has_separate_read_pool: bool,
    candidate_conn: RecoveringConnection,
    webhook_notify: Arc<tokio::sync::Notify>,
    auth_graph_cache: Arc<crate::auth_graph_cache::AuthGraphCache>,
    child_seeks: Arc<ChildSeekCache>,
    storage: B,
    secrets: S,
    renewal_identity: Option<crate::renewal::RenewalNodeIdentity>,
    encryption: Option<ColumnEncryption>,
    sql_sizes: SqlSizes,
    delegated_sql_caveats: bool,
    named_keys: bool,
    witness_audiences: Vec<String>,
    registry: Option<Arc<crate::registry_admission::RegistryAdmission>>,
    revocation_chain_locks: ChainLockRegistry,
    kv_object_locks: KvObjectLockRegistry,
    space_sequence_locks: SpaceSequenceLockRegistry,
    delegatee_locks: DelegateeLockRegistry,
    // SQLite lock order everywhere: per-space sequence guard, then writer
    // mutex, then BEGIN. Freeze takes only the writer mutex. PostgreSQL has no
    // writer mutex and takes its sequence guard after uploading.
    writer_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    read_audit: ReadAuditPipeline,
    read_audit_storage_mode: crate::read_audit_partition::ReadAuditStorageMode,
    database_fence_cache: Arc<crate::database_migration::EffectiveFenceCache>,
    space_purge_fence: Option<Arc<crate::space_purge_fence::SpacePurgeFence>>,
    hlc: Arc<crate::hlc::HlcClock>,
    host_signer: Arc<crate::host_log::HostSigner>,
    /// Whether local writes append to the replication `host_log`. Off unless
    /// the node replicates ([`Self::with_host_log`]).
    host_log_enabled: bool,
    /// Whether a replicated revocation that arrives before its delegation is
    /// kept ([`Self::with_pending_revocations`]). On by default.
    keep_pending_revocations: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvPrecondition {
    /// The key must not have a live value.
    DoesNotExist,
    /// The live value must have this BLAKE3 digest.
    Matches([u8; 32]),
}

fn kv_precondition_matches(precondition: KvPrecondition, current: Option<Hash>) -> bool {
    match (precondition, current) {
        (KvPrecondition::DoesNotExist, None) => true,
        (KvPrecondition::Matches(expected), Some(actual)) => actual.as_ref() == expected,
        _ => false,
    }
}

#[derive(Debug, Clone, Default)]
pub struct KvInvokeOptions {
    pub preconditions: HashMap<(SpaceId, Path), KvPrecondition>,
    pub max_response_bytes: Option<u64>,
    pub list_limit: Option<usize>,
    pub list_cursor: Option<Path>,
    /// Whether a `kv/list` also returns each key's size and modified time
    /// (`x-tinycloud-list-entries: true`, TC-2492).
    pub list_entries: bool,
    /// Parameters of a `tinycloud.kv/sync` request (TC-732). `None` reads the
    /// first page at the default limit.
    pub kv_sync: Option<crate::kv_sync::KvSyncRequest>,
    /// The invocation-replay row of a KV write (TC-2375). It is inserted in
    /// the write's own transaction, so a write that rolls back releases it
    /// and the same signed request can be sent again; one that commits keeps
    /// it, and the same request is then a replay
    /// ([`TxStoreError::InvocationReplayed`]). A read (no KV mutation, see
    /// [`kv_mutation_keys`]) spends it in its read-audit transaction instead,
    /// so a read waits for the SQLite writer once (R3, TC-321); a read that
    /// fails before its audit leaves it unspent.
    pub replay: Option<invocation_replay::Model>,
    /// TC-3217: `Some` for a batch read (every capability a `kv/get`, or
    /// every one a `kv/metadata`), holding the batch states the client
    /// already has (from `If-None-Match`; often none). The invocation answers
    /// its batch state (see [`kv_batch_state`]) after its outcomes as
    /// [`InvocationOutcome::KvBatchState`]; if that state is one of these,
    /// it reads no value and answers [`InvocationOutcome::KvBatchUnchanged`]
    /// alone. Either way it is authorized and its read audited as usual.
    pub kv_batch_if_none_match: Option<Vec<[u8; 32]>>,
    /// What the route read before the upload; see [`Preflight`].
    pub preflight: Preflight,
}

/// What a write's route already read, carried into core so the pre-checks
/// after the body upload need not read it again. Everything here is an early
/// reject or a lock key; the commit transaction takes its own authorization
/// graph and fence locks under the guards, and those stay authoritative.
#[derive(Debug, Clone, Default)]
pub struct Preflight {
    pub(crate) graph: Option<crate::auth_graph::PreflightGraph>,
    pub(crate) probes:
        Option<std::collections::BTreeMap<SpaceId, crate::space_purge_fence::SpaceProbe>>,
}

impl Preflight {
    /// The closure the route loaded when it authorized the invocation
    /// ([`SpaceDatabase::authorize_admitted_preflight`]).
    pub fn with_graph(mut self, graph: crate::auth_graph::PreflightGraph) -> Self {
        self.graph = Some(graph);
        self
    }

    /// Each invocation space's fence state, as the route probed it. Pass it
    /// only while holding the space purge leases that the route took after
    /// the probe, so that a read can use it as its fence check.
    pub fn with_probes(
        mut self,
        probes: std::collections::BTreeMap<SpaceId, crate::space_purge_fence::SpaceProbe>,
    ) -> Self {
        self.probes = Some(probes);
        self
    }
}

#[derive(Debug, Clone)]
pub struct Commit {
    pub rev: Hash,
    pub seq: i64,
    pub committed_events: Vec<Hash>,
    pub consumed_epochs: Vec<Hash>,
}

#[derive(Debug, Clone)]
pub(crate) struct TransactOutcome {
    pub(crate) result: TransactResult,
    pub(crate) webhook_enqueued: bool,
}

#[derive(Debug, Clone)]
pub struct TransactResult {
    pub commits: HashMap<SpaceId, Commit>,
    pub skipped_spaces: Vec<SpaceId>,
    /// CIDs of delegations that were processed (saved) regardless of space existence.
    /// Used to return a CID even when all spaces were skipped.
    pub delegation_cids: Vec<Hash>,
    /// The ability rows of every proof a read invocation was authorized
    /// against, as its authorization graph loaded them, so a caller can read
    /// the chain's caveats without walking it again (TC-3739). `None` on the
    /// paths that load no such graph: writes and delegations.
    pub proof_abilities: Option<HashMap<Hash, Vec<abilities::Model>>>,
}

pub type DelegationStatusSnapshot = (
    DelegationStatus,
    Option<i64>,
    Vec<crate::renewal::StampRecord>,
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationStatus {
    Active,
    Revoked,
    Expired,
    Unavailable,
}

#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum TxError<S: StorageSetup, K: Secrets> {
    #[error("database error: {0}")]
    Db(#[from] DbErr),
    #[error(transparent)]
    Ucan(#[from] tinycloud_auth::ssi::ucan::Error),
    #[error(transparent)]
    Cacao(#[from] tinycloud_auth::cacaos::siwe_cacao::VerificationError),
    #[error(transparent)]
    InvalidDelegation(#[from] delegation::DelegationError),
    #[error(transparent)]
    InvalidInvocation(invocation::InvocationError),
    #[error(transparent)]
    InvalidRevocation(#[from] revocation::RevocationError),
    #[error(transparent)]
    Renewal(#[from] crate::renewal::RenewalStoreError),
    #[error("renewal history is not authorized")]
    RenewalHistoryUnauthorized,
    #[error("Epoch Hashing Err: {0}")]
    EpochHashingErr(#[from] HashError),
    #[error(transparent)]
    Encoding(#[from] EncodingError),
    #[error(transparent)]
    StoreSetup(S::Error),
    #[error(transparent)]
    Secrets(K::Error),
    #[error("Space not found")]
    SpaceNotFound,
    #[error("space_deleted")]
    SpaceDeleted,
    #[error("space lifecycle unavailable")]
    LifecycleUnavailable,
    #[error("epoch insert failed: {0}")]
    EpochInsert(DbErr),
    #[error("Invalid delegation CID: {0}")]
    InvalidCid(String),
    #[error("encryption error: {0}")]
    Encryption(#[from] crate::encryption::EncryptionError),
    #[error("delegation-chain-traversal-limit-exceeded")]
    ChainTraversalLimitExceeded,
    #[error(transparent)]
    Registry(#[from] crate::registry_admission::RegistryError),
    /// The read's audit record was not confirmed; its data was not returned
    /// (TC-1317).
    #[error(transparent)]
    ReadAudit(#[from] crate::read_audit::ReadAuditError),
    /// A delegation or revocation pulled from a replication peer does not
    /// decode.
    #[error("invalid replicated object: {0}")]
    InvalidReplicatedObject(String),
    /// A replicated revocation waits for a delegation that is not stored, and
    /// [`pending_revocation::MAX_PENDING_REVOCATIONS`] are kept already, or
    /// [`pending_revocation::MAX_PENDING_PER_DELEGATION`] for that delegation.
    #[error("pending revocation store is full")]
    PendingRevocationsFull,
}

/// What [`SpaceDatabase::prune_pending_revocations`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingRevocationPrune {
    /// Revocations deleted.
    pub removed: u64,
    /// Revocations kept afterwards.
    pub remaining: u64,
}

/// What [`SpaceDatabase::apply_replicated_revocation`] did.
#[derive(Debug)]
pub enum ReplicatedRevocation {
    /// It applied (or was already stored).
    Applied(TransactResult),
    /// Its target delegation, or the control grant it cites, is not stored
    /// yet: it is kept and applied when that delegation is stored. `pending`
    /// revocations are kept now.
    Kept { pending: u64 },
}

/// What a replication puller does with a delegation or revocation from a
/// peer's log that did not apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicatedAuthDisposition {
    /// It can never apply here (bad signature or chain, malformed, refused
    /// for good): skip it.
    Skip,
    /// It names a delegation, parent or space that has not arrived yet: keep
    /// it and try again on later passes, up to the puller's retry limit.
    Retry,
    /// Storage failed: the page fails and is pulled again.
    Unavailable,
}

impl<S: StorageSetup, K: Secrets> TxError<S, K> {
    /// The stable code when a revocation refused the request (TC-2381).
    pub fn revocation_code(&self) -> Option<revocation::RevocationCode> {
        match self {
            Self::InvalidInvocation(error) => error.revocation_code(),
            Self::InvalidDelegation(error) => error.revocation_code(),
            _ => None,
        }
    }

    /// How a replication puller treats this refusal of a replicated
    /// delegation or revocation.
    pub fn replicated_auth_disposition(&self) -> ReplicatedAuthDisposition {
        match self {
            Self::Db(_)
            | Self::EpochInsert(_)
            | Self::StoreSetup(_)
            | Self::Secrets(_)
            | Self::LifecycleUnavailable
            | Self::Encryption(_)
            | Self::ReadAudit(_)
            | Self::Registry(crate::registry_admission::RegistryError::Unavailable) => {
                ReplicatedAuthDisposition::Unavailable
            }
            // The target or parent delegation, or the control grant that
            // authorizes the revoker, can still arrive from another log.
            Self::InvalidDelegation(delegation::DelegationError::MissingParents)
            | Self::InvalidRevocation(
                revocation::RevocationError::MissingParents
                | revocation::RevocationError::UnauthorizedRevoker(_),
            )
            | Self::SpaceNotFound
            // Past a cap a revocation is not kept: it is retried.
            | Self::PendingRevocationsFull => ReplicatedAuthDisposition::Retry,
            _ => ReplicatedAuthDisposition::Skip,
        }
    }
}

#[cfg(test)]
mod replicated_auth_disposition_tests {
    use super::*;
    use crate::keys::StaticSecret;
    use crate::registry_admission::RegistryError;
    use crate::storage::memory::MemoryStore;

    type Error = TxError<MemoryStore, StaticSecret>;

    #[test]
    fn registry_refusal_is_final_and_registry_outage_is_retried_later() {
        assert_eq!(
            Error::Registry(RegistryError::Denied).replicated_auth_disposition(),
            ReplicatedAuthDisposition::Skip
        );
        assert_eq!(
            Error::Registry(RegistryError::Unavailable).replicated_auth_disposition(),
            ReplicatedAuthDisposition::Unavailable
        );
        assert_eq!(
            Error::InvalidRevocation(revocation::RevocationError::MissingParents)
                .replicated_auth_disposition(),
            ReplicatedAuthDisposition::Retry
        );
    }

    #[test]
    fn a_revocation_past_the_pending_cap_is_retried() {
        assert_eq!(
            Error::PendingRevocationsFull.replicated_auth_disposition(),
            ReplicatedAuthDisposition::Retry
        );
    }

    #[test]
    fn compute_binding_root_refusal_is_skipped() {
        assert_eq!(
            Error::InvalidDelegation(delegation::DelegationError::ComputeRootNonTransferable)
                .replicated_auth_disposition(),
            ReplicatedAuthDisposition::Skip
        );
    }
}

#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum TxStoreError<B, S, K>
where
    B: ImmutableReadStore + ImmutableWriteStore<S> + StorageSetup,
    S: ImmutableStaging,
    S::Writable: 'static + Unpin,
    K: Secrets,
{
    #[error(transparent)]
    Tx(#[from] TxError<B, K>),
    #[error(transparent)]
    StoreRead(<B as ImmutableReadStore>::Error),
    #[error(transparent)]
    StoreWrite(<B as ImmutableWriteStore<S>>::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("Missing Input for requested action")]
    MissingInput,
    #[error("meeting snapshot keys require the native publication boundary")]
    MeetingSnapshotProtected,
    #[error("legacy meeting artifacts are frozen")]
    LegacyMeetingFrozen,
    #[error("KV blob candidate is unavailable; retry the invocation")]
    KvCandidateUnavailable,
    #[error("KV precondition failed")]
    KvPreconditionFailed,
    /// The invocation's replay row exists: it, or an identical request that
    /// committed, was already spent (TC-2375).
    #[error("duplicate invocation")]
    InvocationReplayed,
    #[error("KV response is {size} bytes, exceeding the requested limit of {limit} bytes")]
    KvResponseTooLarge { size: u64, limit: u64 },
    /// A `tinycloud.kv/list` cursor names a key outside the listed prefix.
    #[error("KV list cursor is outside the requested prefix")]
    KvListCursorOutsidePrefix,
    /// A KV invocation carries more than `KV_MAX_MUTATIONS_PER_INVOCATION`
    /// mutations (TC-732).
    #[error("a KV invocation may carry at most {max} mutations, got {count}", max = KV_MAX_MUTATIONS_PER_INVOCATION)]
    KvTooManyMutations { count: usize },
    /// A `tinycloud.kv/sync` invocation is malformed (TC-732): it must carry
    /// exactly one capability, `tinycloud.kv/sync` on a non-empty KV prefix.
    #[error("invalid kv/sync request: {0}")]
    KvSyncInvalidRequest(&'static str),
    /// The `tinycloud.kv/sync` cursor cannot be continued; the client must
    /// re-bootstrap from an empty cursor.
    #[error("kv/sync cursor requires a reset: {}", .0.as_str())]
    KvSyncResetRequired(crate::kv_sync::KvSyncResetReason),
    /// The presented `tinycloud.kv/retain` grant is refused.
    #[error("kv/sync retention grant refused: {}", .0.as_str())]
    KvSyncRetentionRefused(crate::kv_sync::KvSyncRetentionError),
    /// The invocation's KV write committed, and a read it also asked for
    /// failed after the commit (TC-2986). `/invoke` refuses an invocation
    /// that mixes the two before any work ([`kv_mixes_writes_and_reads`]), so
    /// only internal callers see this. It carries the read's error message.
    #[error("the write was saved; the read failed: {0}")]
    ReadAfterCommit(String),
}

impl<B, S, K> TxStoreError<B, S, K>
where
    B: ImmutableReadStore + ImmutableWriteStore<S> + StorageSetup,
    S: ImmutableStaging,
    S::Writable: 'static + Unpin,
    K: Secrets,
{
    /// The stable code when a revocation refused the request (TC-2381).
    pub fn revocation_code(&self) -> Option<revocation::RevocationCode> {
        match self {
            Self::Tx(error) => error.revocation_code(),
            _ => None,
        }
    }
}

impl<B, S, K> From<DbErr> for TxStoreError<B, S, K>
where
    B: ImmutableReadStore + ImmutableWriteStore<S> + StorageSetup,
    S: ImmutableStaging,
    S::Writable: 'static + Unpin,
    K: Secrets,
{
    fn from(e: DbErr) -> Self {
        TxStoreError::Tx(e.into())
    }
}

/// Build the invocation graph with this node's identity-bound renewal view.
/// Callers pass one verifier time and the connection used for authorization.
async fn invocation_authorization_graph<C: ConnectionTrait>(
    conn: &C,
    roots: &[Hash],
    identity: Option<&crate::renewal::RenewalNodeIdentity>,
    now: OffsetDateTime,
    encryption: Option<&ColumnEncryption>,
) -> Result<crate::auth_graph::AuthGraphSnapshot, invocation::Error> {
    invocation_authorization_graph_with_spaces(conn, roots, identity, now, encryption, &[]).await
}

async fn invocation_authorization_graph_with_spaces<C: ConnectionTrait>(
    conn: &C,
    roots: &[Hash],
    identity: Option<&crate::renewal::RenewalNodeIdentity>,
    now: OffsetDateTime,
    encryption: Option<&ColumnEncryption>,
    required_spaces: &[SpaceId],
) -> Result<crate::auth_graph::AuthGraphSnapshot, invocation::Error> {
    let result = crate::auth_graph::AuthGraphSnapshot::load_with_options(
        conn,
        roots,
        identity,
        now.unix_timestamp(),
        encryption,
        required_spaces,
    )
    .await;
    result.map_err(|error| match error {
        crate::auth_graph::ChainTraversalError::Db(error) => invocation::Error::Db(error),
        crate::auth_graph::ChainTraversalError::LimitExceeded => {
            invocation::InvocationError::ChainTraversalLimitExceeded.into()
        }
    })
}

/// Preserve signature verification before loading a public caller's graph.
#[allow(clippy::too_many_arguments)]
async fn verify_invocation_authorization<C: ConnectionTrait>(
    conn: &C,
    invocation: &crate::util::InvocationInfo,
    now: OffsetDateTime,
    identity: Option<&crate::renewal::RenewalNodeIdentity>,
    delegated_sql_caveats: bool,
    encryption: Option<&ColumnEncryption>,
    witness_audiences: &[String],
) -> Result<(), invocation::Error> {
    invocation::verify_invocation(&invocation.invocation).await?;
    let roots = invocation
        .parents
        .iter()
        .copied()
        .map(Hash::from)
        .collect::<Vec<_>>();
    let graph = invocation_authorization_graph(conn, &roots, identity, now, encryption).await?;
    invocation::authorize_admitted_with_witnesses(
        conn,
        invocation,
        now,
        Some(&graph),
        delegated_sql_caveats,
        witness_audiences,
    )
    .await
}

/// [`invocation_authorization_graph`] that keeps the loaded closure for reuse
/// by the rest of the same request (see [`Preflight`]). The same round trip
/// checks which of `spaces` are hosted, which spares the pre-upload hosting
/// COUNT on backends whose registration statement does not check it (R3).
#[allow(dead_code)]
async fn invocation_preflight_graph<C: ConnectionTrait>(
    conn: &C,
    roots: &[Hash],
    identity: Option<&crate::renewal::RenewalNodeIdentity>,
    now: OffsetDateTime,
    encryption: Option<&ColumnEncryption>,
    spaces: &[SpaceId],
) -> Result<crate::auth_graph::PreflightGraph, invocation::Error> {
    let identity = identity.map(|identity| {
        (
            identity.stable_node_did.as_str(),
            identity.renewer_did.as_str(),
            identity.epoch,
            now.unix_timestamp(),
        )
    });
    crate::auth_graph::PreflightGraph::load_with_spaces(conn, roots, identity, encryption, spaces)
        .await
        .map_err(|error| match error {
            crate::auth_graph::ChainTraversalError::Db(error) => invocation::Error::Db(error),
            crate::auth_graph::ChainTraversalError::LimitExceeded => {
                invocation::InvocationError::ChainTraversalLimitExceeded.into()
            }
        })
}

/// Reject unauthorized or unhosted mutations before any content upload.
/// The commit transaction repeats authorization after the sequence lock.
/// `check_hosted` is false only where the caller's registration statement
/// checks that every space exists itself.
#[allow(clippy::too_many_arguments)]
async fn authorize_mutation_preupload<C: ConnectionTrait, B: StorageSetup, K: Secrets>(
    conn: &C,
    invocation: &Invocation,
    mode: InvokeMode,
    now: OffsetDateTime,
    spaces: &[SpaceId],
    delegated_sql_caveats: bool,
    renewal_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    check_hosted: bool,
    fence: Option<&crate::space_purge_fence::SpacePurgeFence>,
    encryption: Option<&ColumnEncryption>,
    preflight: &Preflight,
    witness_audiences: &[String],
) -> Result<(), TxError<B, K>> {
    let (mode, lifecycle) =
        space_purge::probe::<B, K, _>(conn, fence, &invocation.0, mode, preflight.probes.as_ref())
            .await?;
    let mut snapshot_spaces_present = None;
    match mode {
        InvokeMode::Admitted => {
            let roots = invocation
                .0
                .parents
                .iter()
                .copied()
                .map(Hash::from)
                .collect::<Vec<_>>();
            // The route's own load of this closure, when it ran one for these
            // roots; the commit transaction loads its own under the guards.
            let loaded;
            let graph = match preflight
                .graph
                .as_ref()
                .and_then(|graph| graph.snapshot_for(&roots))
            {
                Some(graph) => graph,
                None => {
                    let check_spaces = if check_hosted && lifecycle.is_none() {
                        spaces
                    } else {
                        &[]
                    };
                    loaded = invocation_authorization_graph_with_spaces(
                        conn,
                        &roots,
                        renewal_identity,
                        now,
                        encryption,
                        check_spaces,
                    )
                    .await
                    .map_err(TxError::<B, K>::from)?;
                    &loaded
                }
            };
            invocation::authorize_admitted_with_witnesses(
                conn,
                &invocation.0,
                now,
                Some(graph),
                delegated_sql_caveats,
                witness_audiences,
            )
            .await
            .map_err(TxError::<B, K>::from)?;
            snapshot_spaces_present = graph.all_spaces_present(spaces);
        }
        InvokeMode::Public => verify_invocation_authorization(
            conn,
            &invocation.0,
            now,
            renewal_identity,
            delegated_sql_caveats,
            encryption,
            witness_audiences,
        )
        .await
        .map_err(TxError::<B, K>::from)?,
        InvokeMode::Internal | InvokeMode::MeetingPublication => {}
    }
    space_purge::refuse_absent::<B, K>(&lifecycle)?;
    if check_hosted && lifecycle.is_none() {
        let all_hosted = match snapshot_spaces_present {
            Some(present) => present,
            None => {
                space::Entity::find()
                    .filter(space::Column::Id.is_in(spaces.iter().cloned().map(SpaceIdWrap)))
                    .count(conn)
                    .await?
                    == spaces.len() as u64
            }
        };
        if !all_hosted {
            return Err(TxError::SpaceNotFound);
        }
    }
    Ok(())
}

/// How long a boot migration on PostgreSQL waits for any one lock before it
/// fails (TC-1176). Schema changes need strong table locks, which queue
/// behind any open transaction on the table and, while queued, block every
/// later query on it. A deploy can overlap the old and new containers (see the
/// pool comment in the production compose), so a legitimate holder is a short
/// transaction that 30s outlasts; a stuck session fails
/// the boot with a clear error instead of hanging it. This bounds each lock
/// wait, not how long a migration runs.
const MIGRATION_LOCK_TIMEOUT: &str = "30s";

/// Apply the schema migrations on `pool`.
///
/// On PostgreSQL sea-orm-migration runs them in one transaction; it runs
/// here inside an outer one that first lifts the pool's `statement_timeout`
/// (TC-1054), since a migration or its backfill may legitimately run for
/// minutes, and bounds every lock wait with `lock_timeout`
/// ([`MIGRATION_LOCK_TIMEOUT`]). Both are `SET LOCAL`, so they end with the
/// transaction and never reach the pooled session. The nested `BEGIN`
/// becomes a savepoint, so the migrations stay atomic as before: a lock-wait
/// failure rolls them all back, records none, and is reported as a
/// [`DbErr::Migration`].
/// This deliberately uses the raw sea-orm connection and an explicit
/// `DatabaseTransaction` with the migration exemption, not the ordinary 20s
/// client statement bound.
/// A legacy upload hold is likewise not one statement; neither path gets a
/// whole-transaction deadline.
pub async fn migrate(pool: &RecoveringConnection) -> Result<(), DbErr> {
    let conn = pool.sea_orm_connection();
    if conn.get_database_backend() != sea_orm::DatabaseBackend::Postgres {
        return Migrator::up(conn, None).await;
    }
    crate::migrations::m20261225_000000_kv_write_epoch_seq_index::build_online(conn).await;
    let mut defer_state =
        crate::migrations::m20261224_000000_retention_and_renewal_indexes::create_missing_indexes_concurrently_on_postgres(conn).await?;
    for attempt in 0..2 {
        let transaction = conn.begin().await?;
        transaction
            .execute_unprepared(crate::db_pool::EXEMPT_STATEMENT_TIMEOUT)
            .await?;
        transaction
            .execute_unprepared(&format!(
                "SET LOCAL lock_timeout = '{MIGRATION_LOCK_TIMEOUT}'"
            ))
            .await?;
        let outcome =
            crate::migrations::m20261224_000000_retention_and_renewal_indexes::scope_boot_defer(
                defer_state.clone(),
                Migrator::up(&transaction, None),
            )
            .await;
        match outcome {
            Ok(()) => {
                if defer_state.did_defer() {
                    crate::migrations::m20261224_000000_retention_and_renewal_indexes::clear_migration_record(&transaction).await?;
                }
                return transaction.commit().await;
            }
            Err(error)
                if attempt == 0
                    && crate::migrations::m20261224_000000_retention_and_renewal_indexes::is_missing_non_empty_error(&error) =>
            {
                let _ = transaction.rollback().await;
                defer_state = crate::migrations::m20261224_000000_retention_and_renewal_indexes::create_missing_indexes_concurrently_on_postgres(conn).await?;
            }
            Err(error) => return Err(migration_lock_wait_error(error)),
        }
    }
    unreachable!("migration retry loop exits within two attempts")
}

/// Name a migration's lock-wait failure (SQLSTATE 55P03, which
/// `lock_timeout` raises) so the boot error says what to fix. sea-orm-migration
/// returns the failing statement's error without the migration's name; its
/// `Applying migration` log line names it. Other errors pass through unchanged.
fn migration_lock_wait_error(error: DbErr) -> DbErr {
    let (DbErr::Conn(RuntimeErr::SqlxError(SqlxError::Database(database)))
    | DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(database)))
    | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(database)))) = &error
    else {
        return error;
    };
    if database.code().as_deref() != Some("55P03") {
        return error;
    }
    DbErr::Migration(format!(
        "a migration reached its configured lock_timeout (boot default {MIGRATION_LOCK_TIMEOUT}; \
         migrations may set a shorter limit) while waiting for a table lock; another session \
         holds a conflicting lock (SQLSTATE 55P03: {database}). Nothing \
         was applied; end that session and restart."
    ))
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    C: ConnectionTrait + Clone + Into<RecoveringConnection>,
{
    /// Open an unencrypted delegation database and complete historical CID
    /// indexing before accepting requests.
    pub async fn new(conn: C, storage: B, secrets: K) -> Result<Self, DbErr>
    where
        K: Secrets,
    {
        Self::new_with_encryption(conn, storage, secrets, None).await
    }

    /// Open a database with its column encryption key available before the
    /// historical CID backfill. Missing/wrong keys or undecodable history fail
    /// startup; signed records and proof edges are never rewritten.
    pub async fn new_with_encryption(
        conn: C,
        storage: B,
        secrets: K,
        encryption: Option<ColumnEncryption>,
    ) -> Result<Self, DbErr>
    where
        K: Secrets,
    {
        let pool: RecoveringConnection = conn.clone().into();
        // sea-orm-migration's schema manager accepts only the raw sea-orm
        // connection. Migrations run once at boot, before any request.
        migrate(&pool).await?;
        let tx = begin_write_transaction(&pool, None).await?;
        if pool.get_database_backend() == DbBackend::Postgres {
            tx.execute_unprepared(crate::db_pool::EXEMPT_STATEMENT_TIMEOUT)
                .await?;
        }
        delegation_cid_alias::backfill(&tx, encryption.as_ref()).await?;
        // Boxed: its page query would otherwise enlarge every caller's
        // future (and, unoptimized, poll frame) that opens a database.
        Box::pin(delegation_cid_alias::recompute(&tx, encryption.as_ref())).await?;
        tx.commit().await?;
        // TC-3810: backfill the `delegation_mode` side table from stored signed
        // bytes before returning, without rewriting any historical `delegation`
        // row. Backfill uses `FOR KEY SHARE SKIP LOCKED` + `lock_timeout = 2s`
        // on PostgreSQL and never fails boot: any skipped/unmarked row derives
        // the identical mode on read via `delegation_mode::derive_when_unmarked`.
        if let Err(error) = delegation_mode::backfill(&pool, encryption.as_ref()).await {
            tracing::warn!(
                error = %error,
                "delegation mode boot backfill failed; unmarked rows derive on read"
            );
        }
        let renewal_identity = match (secrets.renewal_seed(), secrets.renewal_node_did()) {
            (Some(seed), Some(stable_node_did)) => {
                let (renewer_did, epoch, _) =
                    crate::renewal::initialize_renewal_identity(&pool, seed)
                        .await
                        .map_err(|error| DbErr::Custom(error.to_string()))?;
                Some(crate::renewal::RenewalNodeIdentity {
                    stable_node_did,
                    renewer_did,
                    epoch,
                })
            }
            _ => None,
        };
        let writer_lock = (pool.get_database_backend() == sea_orm::DatabaseBackend::Sqlite)
            .then(|| Arc::new(tokio::sync::Mutex::new(())));
        let read_audit_storage_mode =
            crate::read_audit_partition::ReadAuditStorageMode::LegacyInvocation;
        let read_audit = ReadAuditPipeline::start_with_mode(
            pool.clone(),
            writer_lock.clone(),
            1,
            read_audit_storage_mode,
        );
        let host_signer = Arc::new(
            secrets
                .host_signing_seed()
                .map(crate::host_log::HostSigner::from_seed)
                .unwrap_or_else(crate::host_log::HostSigner::ephemeral),
        );
        let hlc = Arc::new(crate::hlc::HlcClock::new());
        if let Ok(Some(head)) = host_head::Entity::find()
            .order_by_desc(host_head::Column::StampL)
            .order_by_desc(host_head::Column::StampC)
            .one(&pool)
            .await
        {
            if let Ok(c) = u32::try_from(head.stamp_c) {
                hlc.seed_at_least(head.stamp_l, c);
            }
        }
        Ok(Self {
            read_conn: pool.clone(),
            has_separate_read_pool: false,
            candidate_conn: pool,
            webhook_notify: Arc::new(tokio::sync::Notify::new()),
            auth_graph_cache: Arc::new(crate::auth_graph_cache::AuthGraphCache::new(
                true,
                crate::auth_graph_cache::DEFAULT_AUTH_GRAPH_MAX_BYTES,
            )),
            child_seeks: Arc::default(),
            conn,
            storage,
            secrets,
            renewal_identity,
            encryption,
            sql_sizes: SqlSizes::default(),
            delegated_sql_caveats: false,
            space_purge_fence: None,
            named_keys: false,
            witness_audiences: Vec::new(),
            registry: None,
            revocation_chain_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            kv_object_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            space_sequence_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            delegatee_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            writer_lock,
            read_audit,
            read_audit_storage_mode,
            database_fence_cache: Arc::new(
                crate::database_migration::EffectiveFenceCache::default(),
            ),
            hlc,
            host_signer,
            host_log_enabled: false,
            keep_pending_revocations: true,
        })
    }

    /// Admit the delegated `tables` / `columns` / `readOnly` caveat form on
    /// `tinycloud.sql/*` abilities (TC-1791). Off by default: such a
    /// delegation is refused as an unsupported caveat.
    pub fn with_delegated_sql_caveats(mut self, enabled: bool) -> Self {
        self.delegated_sql_caveats = enabled;
        self
    }

    /// Serve named-key resources (keys and key prefixes): delegations that
    /// grant on them are admitted. Off by default: such a delegation is
    /// refused with `named_keys_unavailable`.
    pub fn with_named_keys(mut self, enabled: bool) -> Self {
        self.named_keys = enabled;
        self
    }

    pub fn with_witness_audiences(mut self, witness_audiences: Vec<String>) -> Self {
        self.witness_audiences = witness_audiences;
        self
    }

    pub fn with_sql_sizes(mut self, sql_sizes: SqlSizes) -> Self {
        self.sql_sizes = sql_sizes;
        self
    }

    /// Share the SQLite writer gate with control-plane transactions that use
    /// the same SeaORM connection outside `SpaceDatabase`.
    pub fn sqlite_writer_lock(&self) -> Option<Arc<tokio::sync::Mutex<()>>> {
        self.writer_lock.clone()
    }

    /// Start the artifact inventory scans behind [`Self::effective_database_fence`],
    /// so that the first request finds an answer. Does not wait for a scan.
    pub fn start_artifact_inventory(&self) {
        self.database_fence_cache.start(&self.candidate_conn);
    }

    /// Check the configured, metadata, and unmigrated-artifact SQL/DuckDB fences.
    pub async fn effective_database_fence(
        &self,
        configured: bool,
    ) -> Result<bool, crate::database_migration::MigrationError> {
        self.database_fence_cache
            .check(&self.candidate_conn, configured)
            .await
    }
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    K: Secrets,
{
    /// Whether `did` names this node's renewal key.
    fn is_renewal_key(&self, did: &str) -> bool {
        self.secrets
            .renewal_seed()
            .is_some_and(|seed| crate::renewal::is_renewal_key(seed, did))
    }

    fn local_principals(&self) -> LocalPrincipals<'_, K> {
        LocalPrincipals {
            secrets: &self.secrets,
            identity: self.host_signer.verifying_key_bytes(),
        }
    }

    /// Counts and ages of the read-audit pipeline, for metrics and logs.
    pub fn read_audit_health(&self) -> crate::read_audit::ReadAuditHealth {
        self.read_audit.health()
    }

    /// Bound how long a read waits for its audit record (TC-1317). Takes
    /// effect for waits that start afterwards.
    pub fn set_read_audit_wait(&self, wait: std::time::Duration) {
        self.read_audit.set_wait(wait);
    }

    #[cfg(test)]
    pub(crate) fn read_audit_pipeline(&self) -> &crate::read_audit::ReadAuditPipeline {
        &self.read_audit
    }

    pub async fn stage_key(&self, space_id: &SpaceId) -> Result<String, K::Error> {
        self.secrets.stage_keypair(space_id).await.map(get_did_key)
    }
    /// Returns the authorization graph's current effective end for a delegation.
    pub async fn delegation_effective_expiry(
        &self,
        target: Hash,
        verifier_now: i64,
    ) -> Result<Option<i64>, crate::renewal::RenewalStoreError>
    where
        C: ConnectionTrait,
    {
        self.delegation_window_on(&self.conn, target, verifier_now)
            .await
            .map(|(_, end)| end)
    }

    /// The latest signed start in the chain of `target`, and its effective end.
    async fn delegation_window_on<D: ConnectionTrait>(
        &self,
        conn: &D,
        target: Hash,
        verifier_now: i64,
    ) -> Result<(Option<OffsetDateTime>, Option<i64>), crate::renewal::RenewalStoreError> {
        let effective_root = crate::models::revocation::target_for_cid(conn, target)
            .await?
            .map_or(target, |delegation| delegation.id);
        let roots = [effective_root];
        let snapshot = match self.renewal_identity.as_ref() {
            Some(identity) => {
                crate::auth_graph::AuthGraphSnapshot::load_with_renewal_identity(
                    conn,
                    &roots,
                    &identity.stable_node_did,
                    &identity.renewer_did,
                    identity.epoch,
                    verifier_now,
                )
                .await
            }
            None => crate::auth_graph::AuthGraphSnapshot::load(conn, &roots).await,
        }
        .map_err(|error| match error {
            crate::models::revocation::ChainTraversalError::Db(error) => {
                crate::renewal::RenewalStoreError::Db(error)
            }
            crate::models::revocation::ChainTraversalError::LimitExceeded => {
                crate::renewal::RenewalStoreError::InvalidInput
            }
        })?;
        Ok((
            snapshot.latest_start(&effective_root),
            snapshot.effective_expiry(&effective_root),
        ))
    }
}

impl<C, B> SpaceDatabase<C, B, StaticSecret> {
    /// Node-local MAC key for opaque generic KV list cursors. The key never
    /// leaves the process and is derived from the configured node secret.
    pub fn kv_cursor_key(&self) -> [u8; 32] {
        self.secrets.derive_key(b"tinycloud/kv/list-cursor")
    }

    /// Node-local AEAD key for `tinycloud.kv/sync` cursors (TC-732). Derived
    /// from the configured node secret under its own context, so it is
    /// independent of the list-cursor MAC key.
    pub fn kv_sync_cursor_key(&self) -> [u8; 32] {
        self.secrets.derive_key(b"tinycloud/kv/sync-cursor/v1")
    }
    /// Issue a renewal stamp using this database's configured node secret.
    pub async fn issue_renewal_stamp(
        &self,
        request: crate::renewal::StampIssue,
    ) -> Result<crate::renewal::StampRecord, crate::renewal::RenewalStoreError>
    where
        C: ConnectionTrait + TransactionTrait,
    {
        let identity = self
            .renewal_identity
            .as_ref()
            .ok_or(crate::renewal::RenewalStoreError::IdentityEpoch)?;
        crate::renewal::issue_stamp(
            &self.conn,
            request,
            &self.secrets,
            identity,
            self.encryption.as_ref(),
        )
        .await
    }
}
impl<C, B, K> SpaceDatabase<C, B, K> {
    /// Apply owner renewal controls with the node's column-decryption context.
    pub async fn renewal_state_control(
        &self,
        admitted: &crate::AdmittedInvocation,
        body: &serde_json::Value,
        replay: crate::models::invocation_replay::Model,
    ) -> Result<crate::renewal::control::StateReceipt, crate::renewal::control::ControlError>
    where
        C: ConnectionTrait + TransactionTrait,
        B: StorageSetup,
        K: Secrets,
    {
        let identity =
            self.renewal_identity
                .as_ref()
                .ok_or(crate::renewal::control::ControlError(
                    "renewal_state_unavailable",
                ))?;
        if self
            .is_own_principal(
                &admitted.invocation().0.invoker,
                admitted.invocation().0.spaces(),
            )
            .await?
        {
            return Err(crate::renewal::control::ControlError(
                "unauthorized_control",
            ));
        }
        let _guard = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        crate::renewal::control::execute(
            &self.conn,
            admitted,
            body,
            replay,
            identity,
            self.encryption.as_ref(),
        )
        .await
    }

    /// Pause or resume all scheduled renewals on this node's database.
    pub async fn set_renewals_paused(
        &self,
        paused: bool,
    ) -> Result<crate::renewal::RenewalSwitch, crate::renewal::RenewalStoreError>
    where
        C: ConnectionTrait + TransactionTrait,
    {
        let _guard = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        crate::renewal::set_renewals_paused(
            &self.conn,
            paused,
            crate::renewal::verifier_now().unix_timestamp(),
        )
        .await
    }

    /// TC-3443: delete retire rows that have expired.
    pub async fn prune_session_retires(&self) -> Result<u64, DbErr>
    where
        C: ConnectionTrait,
    {
        let _guard = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        crate::models::session_retire::prune_expired(&self.conn, OffsetDateTime::now_utc()).await
    }

    /// Persisted renewal identity captured during database startup.
    pub fn renewal_identity(&self) -> Option<&crate::renewal::RenewalNodeIdentity> {
        self.renewal_identity.as_ref()
    }

    /// Enable current signed-registry hosting authorization. Unset by default.
    pub fn with_registry_admission(
        mut self,
        registry: Option<Arc<crate::registry_admission::RegistryAdmission>>,
    ) -> Self {
        self.registry = registry;
        self
    }

    /// Check hosting authority separately from the ordinary capability proof.
    pub async fn check_registry_capabilities(
        &self,
        caps: &[crate::util::Capability],
    ) -> Result<(), crate::registry_admission::RegistryError> {
        if let Some(registry) = &self.registry {
            registry.authorize_capabilities(caps).await?;
        }
        Ok(())
    }

    /// Hosting authority for direct, public, and ticket-bound data paths.
    pub async fn check_registry_space(
        &self,
        space: &SpaceId,
        write: bool,
    ) -> Result<(), crate::registry_admission::RegistryError> {
        if let Some(registry) = &self.registry {
            registry.authorize_space(space, write).await?;
        }
        Ok(())
    }

    /// The hosting admission policy, present only when explicitly configured.
    pub fn registry_admission(&self) -> Option<&Arc<crate::registry_admission::RegistryAdmission>> {
        self.registry.as_ref()
    }

    /// Raw encryption uses its own registered destination, not space membership.
    pub async fn check_registry_encryption(
        &self,
        owner: &str,
    ) -> Result<(), crate::registry_admission::RegistryError> {
        if let Some(registry) = &self.registry {
            registry.authorize_encryption(owner).await?;
        }
        Ok(())
    }

    async fn registry_registration_spaces(
        &self,
        events: &[Event],
    ) -> Result<Option<HashSet<SpaceId>>, crate::registry_admission::RegistryError> {
        let Some(registry) = &self.registry else {
            return Ok(None);
        };
        let mut spaces = None;
        for event in events {
            if let Event::Delegation(delegation) = event {
                spaces.get_or_insert_with(HashSet::new).extend(
                    registry
                        .registration_spaces(&delegation.0.capabilities)
                        .await?,
                );
            }
        }
        Ok(spaces)
    }
}

impl<C, B, K> SpaceDatabase<C, B, K> {
    /// Use `read_conn` (e.g. a PostgreSQL read replica pool) for strictly
    /// non-authoritative background discovery and read-only admin stats.
    /// Never used for auth, revocations, KV, quota, or cache fills.
    pub fn with_read_pool(
        mut self,
        read_conn: RecoveringConnection,
        has_separate_read_pool: bool,
    ) -> Self {
        self.read_conn = read_conn;
        self.has_separate_read_pool = has_separate_read_pool;
        self
    }

    /// Pool used for strictly non-authoritative background discovery and
    /// read-only admin stats. Defaults to the primary pool when unset.
    pub fn read_connection(&self) -> &RecoveringConnection {
        &self.read_conn
    }

    /// True when `read_connection()` points at a separate replica pool.
    pub fn has_separate_read_pool(&self) -> bool {
        self.has_separate_read_pool
    }

    /// Handle signaled whenever webhook deliveries are committed so the
    /// dispatcher wakes immediately without 1 Hz polling.
    pub fn webhook_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.webhook_notify)
    }

    /// Configure the bounded, sharded immutable-only authorization graph LRU cache.
    pub fn with_auth_graph_cache(mut self, enabled: bool, max_bytes: usize) -> Self {
        self.auth_graph_cache = Arc::new(crate::auth_graph_cache::AuthGraphCache::new(
            enabled, max_bytes,
        ));
        self
    }

    pub fn auth_graph_cache_stats(&self) -> crate::auth_graph_cache::AuthGraphCacheStats {
        self.auth_graph_cache.stats()
    }

    /// Set the adaptive coalescing cap for `Partitioned` read-audit batches
    /// (applied only when another flush is already in flight).
    pub fn set_read_audit_linger(&self, linger: std::time::Duration) {
        self.read_audit.set_linger(linger);
    }

    pub fn with_space_purge_fence(
        mut self,
        fence: Arc<crate::space_purge_fence::SpacePurgeFence>,
    ) -> Self {
        self.space_purge_fence = Some(fence);
        self
    }

    /// Commit read-audit batches on `pool` instead of the database's own
    /// pool (TC-4512). The reserved PostgreSQL pool runs `worker_count`
    /// independent batches concurrently; pass its connection limit so no
    /// worker waits behind another worker's stalled connection. The shared
    /// pool starts with one worker. The replaced pipeline's drain ends when
    /// dropped here; call this before the first request. SQLite always uses
    /// one worker and shares the writer lock with mutations.
    pub fn with_read_audit_pool(mut self, pool: RecoveringConnection, worker_count: usize) -> Self {
        self.read_audit = ReadAuditPipeline::start_with_mode(
            pool,
            self.writer_lock.clone(),
            worker_count,
            self.read_audit_storage_mode,
        );
        self
    }

    /// Select whether authenticated read-audit records write to the legacy
    /// `invocation` tables or the weekly partitioned `read_audit_event` table.
    pub fn with_read_audit_storage_mode(
        mut self,
        mode: crate::read_audit_partition::ReadAuditStorageMode,
    ) -> Self {
        self.read_audit_storage_mode = mode;
        self.read_audit.set_storage_mode(mode);
        self
    }

    pub fn read_audit_storage_mode(&self) -> crate::read_audit_partition::ReadAuditStorageMode {
        self.read_audit_storage_mode
    }

    pub fn space_purge_fence(&self) -> Option<&Arc<crate::space_purge_fence::SpacePurgeFence>> {
        self.space_purge_fence.as_ref()
    }

    pub fn with_host_signer(mut self, signer: crate::host_log::HostSigner) -> Self {
        self.host_signer = Arc::new(signer);
        self
    }

    pub fn host_signer(&self) -> &Arc<crate::host_log::HostSigner> {
        &self.host_signer
    }

    /// Record local KV and auth writes in the per-space `host_log` that
    /// replication peers pull. Off by default.
    pub fn with_host_log(mut self, enabled: bool) -> Self {
        self.host_log_enabled = enabled;
        self
    }

    pub fn host_log_enabled(&self) -> bool {
        self.host_log_enabled
    }

    /// Whether [`Self::apply_replicated_revocation`] keeps a revocation that
    /// arrives before its delegation (`pending_revocation`). On by default.
    /// When off, such a revocation is refused as missing its delegation and
    /// the replication puller retries it as a pending entry.
    pub fn with_pending_revocations(mut self, keep: bool) -> Self {
        self.keep_pending_revocations = keep;
        self
    }

    fn host_log_ctx(&self) -> Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)> {
        self.host_log_enabled
            .then_some((self.hlc.as_ref(), self.host_signer.as_ref()))
    }

    pub fn hlc(&self) -> &Arc<crate::hlc::HlcClock> {
        &self.hlc
    }

    /// Exposes the node's capability database for projections that are
    /// committed alongside ordinary delegation/revocation writes.
    pub fn connection(&self) -> &C {
        &self.conn
    }

    /// Column encryption configuration, if enabled on this node.
    pub fn encryption(&self) -> Option<&ColumnEncryption> {
        self.encryption.as_ref()
    }

    /// Whether a SQL capability in a delegation may carry the delegated
    /// `tables` / `columns` / `readOnly` caveat form on this node.
    pub fn delegated_sql_caveats(&self) -> bool {
        self.delegated_sql_caveats
    }

    /// Whether the issuer of a stored compute binding root still holds what
    /// it grants, by this node's delegation rules (see
    /// [`delegation::issuer_holds_grant`]).
    pub async fn compute_root_issuer_holds_grant<T: ConnectionTrait>(
        &self,
        db: &T,
        root: &DelegationInfo,
    ) -> Result<(), delegation::Error> {
        let renewal_identity = self.renewal_identity.as_ref().map(|identity| {
            (
                identity.stable_node_did.as_str(),
                identity.renewer_did.as_str(),
                identity.epoch,
            )
        });
        delegation::issuer_holds_grant(
            db,
            root,
            self.delegated_sql_caveats,
            self.named_keys,
            renewal_identity,
            self.encryption.as_ref(),
        )
        .await
    }

    /// Share the SQL/DuckDB cutover fence cache with all node data paths.
    pub fn database_fence_cache(&self) -> Arc<crate::database_migration::EffectiveFenceCache> {
        Arc::clone(&self.database_fence_cache)
    }

    /// Acquire the in-process sequence lock of every space in `spaces`, in a
    /// stable order (TC-732).
    ///
    /// Every `event_order` sequence producer takes these before `BEGIN` and
    /// holds them through commit, then takes the database-side lock with
    /// [`crate::kv_sync::lock_space_sequences`] right after `BEGIN`. The
    /// in-process lock is what keeps same-space waiters from each pinning a
    /// pool connection while they queue; the database lock is what serializes
    /// writers in different node processes. Sorting is the deadlock
    /// discipline, and callers take these after any chain or KV object
    /// guards and before the SQLite writer lock.
    pub async fn acquire_space_sequence_guards(&self, spaces: &[SpaceId]) -> SpaceSequenceGuards {
        let mut spaces = spaces.to_vec();
        spaces.sort_by_cached_key(|space| space.to_string());
        spaces.dedup();
        let locks = {
            let mut registry = self.space_sequence_locks.lock().await;
            registry.retain(|_, lock| lock.strong_count() > 0);
            spaces
                .into_iter()
                .map(|space| {
                    if let Some(lock) = registry.get(&space).and_then(Weak::upgrade) {
                        lock
                    } else {
                        let lock = Arc::new(SpaceSequenceLock::new(()));
                        registry.insert(space, Arc::downgrade(&lock));
                        lock
                    }
                })
                .collect::<Vec<_>>()
        };
        let wait_start = Instant::now();
        let mut guards = Vec::with_capacity(locks.len());
        for lock in locks {
            let timer = sqlx_core::request_telemetry::LockTimer::new();
            let guard = lock.lock_owned().await;
            drop(timer);
            guards.push(guard);
        }
        log_slow_space_guard_wait(wait_start.elapsed(), guards.len());
        guards
    }

    /// Hold the in-process lock of each retirable (`did:key`) delegatee in
    /// `dids`, in sorted order, until the transaction commits or rolls back
    /// (TC-4519). Callers take these after any chain and space-sequence
    /// guards and before the SQLite writer lock and `BEGIN`: the same order
    /// the database takes the matching locks in, so no wait cycle can form.
    /// Other DIDs take no lock.
    pub async fn acquire_delegatee_guards<'a>(
        &self,
        dids: impl IntoIterator<Item = &'a str>,
    ) -> DelegateeGuards {
        let mut dids = dids
            .into_iter()
            .filter(|did| crate::models::session_retire::is_retirable(did))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        dids.sort_unstable();
        dids.dedup();
        if dids.is_empty() {
            return Vec::new();
        }
        let locks = {
            let mut registry = self.delegatee_locks.lock().await;
            registry.retain(|_, lock| lock.strong_count() > 0);
            dids.into_iter()
                .map(|did| {
                    if let Some(lock) = registry.get(&did).and_then(Weak::upgrade) {
                        lock
                    } else {
                        let lock = Arc::new(DelegateeLock::new(()));
                        registry.insert(did, Arc::downgrade(&lock));
                        lock
                    }
                })
                .collect::<Vec<_>>()
        };
        let mut guards = Vec::with_capacity(locks.len());
        for lock in locks {
            let timer = sqlx_core::request_telemetry::LockTimer::new();
            let guard = lock.lock_owned().await;
            drop(timer);
            guards.push(guard);
        }
        guards
    }
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    C: TransactionTrait + ConnectionTrait,
{
    /// The graph transaction behind delegation, revocation and KV writes.
    /// Callers take the SQLite writer gate first.
    pub async fn begin_graph_transaction(&self) -> Result<DatabaseTransaction, DbErr> {
        begin_write_transaction(&self.conn, chain_isolation_level(&self.conn)).await
    }

    /// TC-1274 backfill: up to `limit` space IDs after `after`, in ID order.
    pub async fn epoch_head_backfill_page(
        &self,
        after: Option<&SpaceId>,
        limit: u64,
    ) -> Result<Vec<SpaceId>, DbErr> {
        let mut query = space::Entity::find().order_by_asc(space::Column::Id);
        if let Some(after) = after {
            query = query.filter(space::Column::Id.gt(SpaceIdWrap(after.clone())));
        }
        Ok(query
            .limit(limit)
            .all(&self.conn)
            .await?
            .into_iter()
            .map(|space| space.id.0)
            .collect())
    }

    /// TC-1274 backfill of one space: rewrite its cached head epochs from
    /// history unless they are provably current. Takes the space's sequence
    /// locks as a write does, so it serializes with that space's writers and
    /// holds no other space. Returns whether it rewrote the cache.
    pub async fn repair_epoch_heads(&self, space: &SpaceId) -> Result<bool, DbErr> {
        let _sequence = self
            .acquire_space_sequence_guards(std::slice::from_ref(space))
            .await;
        let _writer = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = self.begin_graph_transaction().await?;
        crate::kv_sync::lock_space_sequences(&tx, [space]).await?;
        let repaired = crate::epoch_head::repair(&tx, &SpaceIdWrap(space.clone())).await?;
        tx.commit().await?;
        Ok(repaired)
    }
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    C: TransactionTrait,
{
    /// Change the legacy artifact barrier. Freeze commit acknowledges that
    /// in-flight protected writes have committed or rolled back in the DB and
    /// no protected upload can still land afterward. Cleanup of an unreferenced,
    /// hash-fenced blob from a rolled-back write may finish after the ACK; it
    /// only deletes/refunds physical storage, never changes committed KV rows.
    pub async fn set_legacy_meeting_write_freeze(
        &self,
        space: &SpaceId,
        frozen: bool,
        expected_generation: i64,
    ) -> Result<crate::meeting_legacy_guard::FreezeStatus, crate::meeting_legacy_guard::FreezeError>
    where
        C: ConnectionTrait,
    {
        // Acknowledgement must never wait indefinitely for a stalled upload.
        // On timeout the transaction is dropped (and rolled back), so the
        // caller cannot treat a failed freeze as a drained write barrier.
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let _writer = match &self.writer_lock {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            let tx = self.begin_graph_transaction().await?;
            let status =
                crate::meeting_legacy_guard::transition(&tx, space, frozen, expected_generation)
                    .await?;
            tx.commit().await?;
            Ok(status)
        })
        .await
        .unwrap_or_else(|_| {
            Err(crate::meeting_legacy_guard::FreezeError::Db(DbErr::Custom(
                "legacy meeting freeze timed out waiting for in-flight writes".into(),
            )))
        })
    }

    pub async fn legacy_meeting_freeze_status(
        &self,
        space: &SpaceId,
    ) -> Result<crate::meeting_legacy_guard::FreezeStatus, DbErr>
    where
        C: ConnectionTrait,
    {
        crate::meeting_legacy_guard::status(&self.conn, space).await
    }

    // to allow users to make custom read queries
    pub async fn readable(&self) -> Result<DatabaseTransaction, DbErr> {
        self.conn
            .begin_with_config(None, Some(sea_orm::AccessMode::ReadOnly))
            .await
    }
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    C: ConnectionTrait,
{
    /// Run the ordinary invocation authorization kernel without recording an
    /// invocation or performing a data-plane operation.  Specialized routes
    /// (notably encryption decrypt) must call this before dispatch so they
    /// cannot authorize from asserted capabilities alone.
    pub async fn authorize_invocation(
        &self,
        invocation: &crate::util::InvocationInfo,
        now: OffsetDateTime,
    ) -> Result<(), crate::models::invocation::Error>
    where
        K: Secrets,
    {
        if self.is_renewal_key(&invocation.invoker) {
            return Err(
                crate::models::invocation::InvocationError::UnauthorizedInvoker(
                    invocation.invoker.clone(),
                )
                .into(),
            );
        }
        self.check_registry_capabilities(&invocation.capabilities)
            .await
            .map_err(invocation::InvocationError::from)?;
        verify_invocation_authorization(
            &self.conn,
            invocation,
            now,
            self.renewal_identity.as_ref(),
            self.delegated_sql_caveats,
            self.encryption.as_ref(),
            &self.witness_audiences,
        )
        .await
    }

    /// [`Self::authorize_invocation`] for an invocation whose signature and
    /// lifetime cap were already checked by [`crate::AdmittedInvocation::admit`]:
    /// re-checks signed time validity and authorizes the persisted delegation
    /// chain, again without recording anything or touching the data plane.
    pub async fn authorize_admitted(
        &self,
        invocation: &crate::AdmittedInvocation,
        now: OffsetDateTime,
    ) -> Result<(), crate::models::invocation::Error>
    where
        K: Secrets,
    {
        self.authorize_admitted_preflight(invocation, now)
            .await
            .map(|_| ())
    }

    /// [`Self::authorize_admitted`] that hands back the ancestor closure it
    /// loaded. A write passes it in its [`KvInvokeOptions::preflight`] so the
    /// pre-checks after the upload read that closure instead of loading it
    /// again; the commit transaction still loads its own.
    pub async fn authorize_admitted_preflight(
        &self,
        invocation: &crate::AdmittedInvocation,
        now: OffsetDateTime,
    ) -> Result<crate::auth_graph::PreflightGraph, crate::models::invocation::Error>
    where
        K: Secrets,
    {
        let invocation_info = &invocation.invocation().0;
        if self.is_renewal_key(&invocation_info.invoker) {
            return Err(
                crate::models::invocation::InvocationError::UnauthorizedInvoker(
                    invocation_info.invoker.clone(),
                )
                .into(),
            );
        }
        self.check_registry_capabilities(&invocation_info.capabilities)
            .await
            .map_err(invocation::InvocationError::from)?;
        let roots = invocation_info
            .parents
            .iter()
            .copied()
            .map(Hash::from)
            .collect::<Vec<_>>();
        let mut spaces = invocation_info.spaces().cloned().collect::<Vec<_>>();
        spaces.sort_unstable();
        spaces.dedup();
        let graph = match self
            .auth_graph_cache
            .try_load_preflight_with_primary_validity(
                &self.conn,
                &roots,
                self.renewal_identity.as_ref().map(|identity| {
                    (
                        identity.stable_node_did.as_str(),
                        identity.renewer_did.as_str(),
                        identity.epoch,
                        now.unix_timestamp(),
                    )
                }),
                &spaces,
            )
            .await
            .map_err(|error| match error {
                crate::auth_graph::ChainTraversalError::Db(error) => invocation::Error::Db(error),
                crate::auth_graph::ChainTraversalError::LimitExceeded => {
                    invocation::InvocationError::ChainTraversalLimitExceeded.into()
                }
            })? {
            Some(graph) => graph,
            None => {
                let identity = self.renewal_identity.as_ref().map(|identity| {
                    (
                        identity.stable_node_did.as_str(),
                        identity.renewer_did.as_str(),
                        identity.epoch,
                        now.unix_timestamp(),
                    )
                });
                let (snapshot, lock_aliases, _) = crate::auth_graph::AuthGraphSnapshot::load_rows(
                    &self.conn,
                    &roots,
                    identity,
                    self.encryption.as_ref(),
                    &spaces,
                    None,
                )
                .await
                .map_err(|error| match error {
                    crate::auth_graph::ChainTraversalError::Db(error) => {
                        invocation::Error::Db(error)
                    }
                    crate::auth_graph::ChainTraversalError::LimitExceeded => {
                        invocation::InvocationError::ChainTraversalLimitExceeded.into()
                    }
                })?;
                if self.auth_graph_cache.enabled() {
                    self.auth_graph_cache
                        .insert_nodes(snapshot.to_cached_nodes(&lock_aliases));
                }
                crate::auth_graph::PreflightGraph::from_cached(&roots, snapshot, lock_aliases)
            }
        };
        invocation::authorize_admitted_with_witnesses(
            &self.conn,
            invocation_info,
            now,
            Some(graph.snapshot()),
            self.delegated_sql_caveats,
            &self.witness_audiences,
        )
        .await?;
        Ok(graph)
    }

    /// Check the persisted revocation state for cited delegations and every
    /// ancestor, without re-admitting the invocation that minted a ticket.
    /// `None` when none is revoked; otherwise the stable code of the most
    /// specific revocation: a cited delegation itself, else a direct parent of
    /// one, else a higher ancestor (TC-2381).
    pub async fn delegation_chains_revocation(
        &self,
        roots: &[Cid],
    ) -> Result<Option<revocation::RevocationCode>, DbErr> {
        use revocation::RevocationCode;
        let roots = roots.iter().copied().map(Hash::from).collect::<Vec<_>>();
        if roots.is_empty() {
            return Ok(None);
        }
        // TC-4092: a cited delegation whose revocation a purge deleted (the
        // delegation is gone with it, so the walk below finds nothing) is
        // still revoked: signed-URL and hook tickets minted from it before the
        // revocation must not work again. TC-4366: so is a stored delegation
        // whose other encoding was revoked and purged (its canonical hash).
        if crate::models::revocation_tombstone::is_cited_tombstoned(&self.conn, &roots).await? {
            return Ok(Some(RevocationCode::DelegationRevoked));
        }
        // The shared traversal budget covers every cited root together.
        let chain_ids = revocation::ancestor_chain_ids_for_roots(&self.conn, &roots)
            .await
            .map_err(|error| DbErr::Custom(error.to_string()))?;
        // The usual answer: one check of the chain against both stores.
        if !revocation::any_revoked(&self.conn, &chain_ids).await? {
            return Ok(None);
        }
        let parents = parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Child.is_in(roots.iter().copied()))
            .all(&self.conn)
            .await?
            .into_iter()
            .map(|link| link.parent)
            .collect::<HashSet<_>>();
        let revoked_policy_roots = revocation::policy_root_states(&self.conn, &chain_ids)
            .await?
            .revoked;
        let mut found = None;
        for id in chain_ids {
            if !revoked_policy_roots.contains(&id)
                && !revocation::is_revoked(&self.conn, &id).await?
            {
                continue;
            }
            if roots.contains(&id) {
                return Ok(Some(RevocationCode::DelegationRevoked));
            }
            if parents.contains(&id) {
                found = Some(RevocationCode::ParentRevoked);
            } else if found.is_none() {
                found = Some(RevocationCode::AncestorRevoked);
            }
        }
        // The reads above only choose the code. The chain is revoked by the
        // check before them, also when a purge has deleted its rows since.
        Ok(found.or(Some(RevocationCode::AncestorRevoked)))
    }

    /// Load and reparse a delegation from its exact signed Authorization
    /// bytes. The relational row is returned only so callers can compare all
    /// projections against the signed source of truth.
    /// Database failures retain their `DbErr` source so callers can distinguish
    /// an unavailable lookup from invalid signed bytes.
    pub async fn load_signed_delegation(
        &self,
        cid: tinycloud_auth::ipld_core::cid::Cid,
    ) -> Result<Option<(delegation::Model, Delegation)>, Box<dyn std::error::Error + Send + Sync>>
    {
        let Some(row) = delegation::Entity::find_by_id(Hash::from(cid))
            .one(&self.conn)
            .await?
        else {
            return Ok(None);
        };
        let bytes = crate::encryption::maybe_decrypt(
            self.encryption.as_ref(),
            &row.serialization,
            crate::encryption::RowBinding::new(
                "delegation",
                "serialization",
                &[&Vec::<u8>::from(row.id)],
            ),
            row.serialization_format,
        )?;
        let delegation = TinyCloudDelegation::from_bytes(&bytes)?;
        let info = DelegationInfo::try_from_stored(delegation)?;
        let event = SerializedEvent(info, bytes);
        if event.content_hash() != row.id || event.content_hash() != Hash::from(cid) {
            return Err("delegation-signed-bytes-mismatch".into());
        }
        Ok(Some((row, event)))
    }

    /// List every space id known to this node (the full `space` table).
    /// Used by the admin usage endpoint to enumerate spaces without touching
    /// SQL directly.
    pub async fn list_space_ids(&self) -> Result<Vec<SpaceId>, DbErr> {
        Ok(space::Entity::find()
            .all(&self.conn)
            .await?
            .into_iter()
            .map(|s| s.id.0)
            .collect())
    }

    /// Replica-safe variant of [`Self::list_space_ids`] for `GET /admin/usage`.
    pub async fn list_space_ids_for_usage(&self) -> Result<Vec<SpaceId>, DbErr> {
        Ok(space::Entity::find()
            .all(&self.read_conn)
            .await?
            .into_iter()
            .map(|s| s.id.0)
            .collect())
    }

    /// The distinct owner addresses that hold data beyond the automatic
    /// `account` space (TC-1482), from a single aggregate statement. See
    /// [`crate::data_owners`] for exactly what is counted. Routed to the
    /// read pool when configured because this endpoint is read-only stats.
    pub async fn data_owners(&self) -> Result<Vec<String>, crate::data_owners::DataOwnersError> {
        crate::data_owners::collect(&self.read_conn).await
    }

    /// Return lifecycle-complete delegations related to the authenticated account.
    ///
    /// The account is derived from the verified invocation signer and its one
    /// current session proof. Callers cannot select another account in the query.
    pub async fn query_account_delegations(
        &self,
        invocation: &crate::util::InvocationInfo,
        query: &DelegationQuery,
    ) -> Result<DelegationQueryPage, AccountDelegationQueryError>
    where
        C: TransactionTrait,
        B: StorageSetup,
        K: Secrets,
    {
        let now = crate::renewal::verifier_now();
        verify_invocation_authorization(
            &self.conn,
            invocation,
            now,
            self.renewal_identity.as_ref(),
            self.delegated_sql_caveats,
            self.encryption.as_ref(),
            &self.witness_audiences,
        )
        .await
        .map_err(|error| match error {
            invocation::Error::Db(error) => AccountDelegationQueryError::Db(error),
            invocation::Error::InvalidInvocation(_) => AccountDelegationQueryError::Unauthorized,
        })?;
        if self
            .is_own_principal(&invocation.invoker, invocation.spaces())
            .await?
        {
            return Err(AccountDelegationQueryError::Unauthorized);
        }
        if matches!(query.direction, DelegationQueryDirection::Issued) {
            let invoker = issued_query_principal(invocation)
                .ok_or(AccountDelegationQueryError::Unauthorized)?;
            return issued_delegations_page_with_renewal(
                &self.conn,
                &invoker,
                query,
                self.renewal_identity.as_ref(),
            )
            .await;
        }
        let principal = account_query_principal(&self.conn, invocation)
            .await?
            .ok_or(AccountDelegationQueryError::Unauthorized)?;
        let account_dids = account_session_dids(&self.conn, &principal).await?;
        account_delegations_page_with_renewal(
            &self.conn,
            &account_dids,
            query,
            now,
            self.renewal_identity.as_ref(),
        )
        .await
    }

    /// Claims up to `limit` due deliveries for `lease`. One conditional UPDATE
    /// sets a fresh lease token and expiry on each row that is still due and
    /// unleased (or whose lease has expired), so two dispatchers never hold
    /// the same delivery inside one lease.
    pub async fn claim_due_webhook_deliveries(
        &self,
        limit: u64,
        lease: std::time::Duration,
    ) -> Result<Vec<PendingWebhookDelivery>, DbErr> {
        let now = OffsetDateTime::now_utc();
        let now_text = now
            .format(&Rfc3339)
            .expect("current timestamps should format as RFC3339");
        let lease_now = webhook_lease_timestamp(now);
        let lease_expires_at = webhook_lease_timestamp(now + lease);
        let token = uuid::Uuid::new_v4().to_string();

        if self.conn.get_database_backend() == DbBackend::Postgres {
            // Single-step ordered claim using FOR UPDATE SKIP LOCKED + RETURNING
            // joined with hook_subscription; timestamps compare as timestamptz
            // so mixed fractional-second RFC3339 values order accurately.
            let rows = self
                .conn
                .query_all(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "WITH claimed AS ( \
                         SELECT hd.id \
                         FROM hook_delivery hd \
                         WHERE hd.status IN ($1, $2) \
                           AND (hd.next_attempt_at IS NULL OR hd.next_attempt_at::timestamptz <= $3::timestamptz) \
                           AND (hd.lease_expires_at IS NULL OR hd.lease_expires_at::timestamptz <= $3::timestamptz) \
                         ORDER BY hd.created_at ASC, hd.attempts ASC \
                         LIMIT $4 \
                         FOR UPDATE OF hd SKIP LOCKED \
                     ), \
                     updated AS ( \
                         UPDATE hook_delivery hd \
                         SET lease_token = $5, lease_expires_at = $6 \
                         FROM claimed \
                         WHERE hd.id = claimed.id \
                         RETURNING hd.id, hd.subscription_id, hd.event_id, hd.payload_json, \
                                   hd.attempts, hd.created_at \
                     ) \
                     SELECT u.id, u.subscription_id, u.event_id, u.payload_json, u.attempts, \
                            hs.callback_url, hs.encrypted_secret, hs.encrypted_secret_format, \
                            hs.encrypted_headers, hs.encrypted_headers_format, hs.secret_key_id, \
                            hs.active AS subscription_active, hs.subscriber_did, hs.space_id, \
                            hs.target_service, hs.path_prefix \
                     FROM updated u \
                     INNER JOIN hook_subscription hs ON hs.id = u.subscription_id \
                     ORDER BY u.created_at ASC, u.attempts ASC",
                    [
                        HOOK_DELIVERY_STATUS_PENDING.into(),
                        HOOK_DELIVERY_STATUS_RETRYING.into(),
                        now_text.into(),
                        (limit as i64).into(),
                        token.clone().into(),
                        lease_expires_at.into(),
                    ],
                ))
                .await?;
            let mut claimed = Vec::with_capacity(rows.len());
            for row in rows {
                claimed.push(PendingWebhookDelivery {
                    id: row.try_get("", "id")?,
                    subscription_id: row.try_get("", "subscription_id")?,
                    event_id: row.try_get("", "event_id")?,
                    payload_json: row.try_get("", "payload_json")?,
                    attempts: row.try_get("", "attempts")?,
                    callback_url: row.try_get("", "callback_url")?,
                    encrypted_secret: row.try_get("", "encrypted_secret")?,
                    encrypted_secret_format: row.try_get("", "encrypted_secret_format")?,
                    encrypted_headers: row.try_get("", "encrypted_headers")?,
                    encrypted_headers_format: row.try_get("", "encrypted_headers_format")?,
                    secret_key_id: row.try_get("", "secret_key_id")?,
                    subscription_active: row.try_get("", "subscription_active")?,
                    subscriber_did: row.try_get("", "subscriber_did")?,
                    space_id: row.try_get("", "space_id")?,
                    target_service: row.try_get("", "target_service")?,
                    path_prefix: row.try_get("", "path_prefix")?,
                    lease_token: token.clone(),
                });
            }
            return Ok(claimed);
        }

        // The `A_id` alias keeps this poll's SQL prefix, which the PostgreSQL
        // round-trip budget test classifies as background dispatcher traffic.
        let candidates: Vec<String> = hook_delivery::Entity::find()
            .select_only()
            .column_as(hook_delivery::Column::Id, "A_id")
            .filter(webhook_claimable(&now_text, &lease_now))
            .order_by_asc(hook_delivery::Column::CreatedAt)
            .order_by_asc(hook_delivery::Column::Attempts)
            .limit(limit)
            .into_tuple()
            .all(&self.conn)
            .await?;
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        // The due/unleased predicate is re-evaluated by the UPDATE itself, so a
        // row another dispatcher claimed after the SELECT is not taken.
        hook_delivery::Entity::update_many()
            .col_expr(webhook_lease_token_column(), Expr::value(token.clone()))
            .col_expr(
                webhook_lease_expires_column(),
                Expr::value(lease_expires_at),
            )
            .filter(hook_delivery::Column::Id.is_in(candidates))
            .filter(webhook_claimable(&now_text, &lease_now))
            .exec(&self.conn)
            .await?;

        hook_delivery::Entity::find()
            .filter(Expr::col(webhook_lease_token_column()).eq(token.clone()))
            .order_by_asc(hook_delivery::Column::CreatedAt)
            .order_by_asc(hook_delivery::Column::Attempts)
            .find_also_related(hook_subscription::Entity)
            .all(&self.conn)
            .await
            .map(|rows| {
                rows.into_iter()
                    .filter_map(|(delivery, subscription)| {
                        subscription.map(|subscription| PendingWebhookDelivery {
                            id: delivery.id,
                            subscription_id: delivery.subscription_id,
                            event_id: delivery.event_id,
                            payload_json: delivery.payload_json,
                            attempts: delivery.attempts,
                            callback_url: subscription.callback_url,
                            encrypted_secret: subscription.encrypted_secret,
                            encrypted_secret_format: subscription.encrypted_secret_format,
                            encrypted_headers: subscription.encrypted_headers,
                            encrypted_headers_format: subscription.encrypted_headers_format,
                            secret_key_id: subscription.secret_key_id,
                            subscription_active: subscription.active,
                            subscriber_did: subscription.subscriber_did,
                            space_id: subscription.space_id,
                            target_service: subscription.target_service,
                            path_prefix: subscription.path_prefix,
                            lease_token: token.clone(),
                        })
                    })
                    .collect()
            })
    }

    /// Gives a claimed delivery back without changing its state, so it is
    /// claimable again at once. Returns `false`, changing nothing, when
    /// `lease_token` is no longer the row's current lease.
    pub async fn release_webhook_delivery_lease(
        &self,
        delivery_id: &str,
        lease_token: &str,
    ) -> Result<bool, DbErr> {
        let result = hook_delivery::Entity::update_many()
            .col_expr(
                webhook_lease_token_column(),
                Expr::value(Option::<String>::None),
            )
            .col_expr(
                webhook_lease_expires_column(),
                Expr::value(Option::<String>::None),
            )
            .filter(webhook_lease_held(delivery_id, lease_token))
            .exec(&self.conn)
            .await?;
        Ok(result.rows_affected == 1)
    }

    /// Extends a claimed delivery's lease to `extend` from now. Succeeds only
    /// while `lease_token` is still the row's current lease, the lease has not
    /// expired and the delivery is open; returns `false`, changing nothing,
    /// otherwise.
    pub async fn renew_webhook_delivery_lease(
        &self,
        delivery_id: &str,
        lease_token: &str,
        extend: std::time::Duration,
    ) -> Result<bool, DbErr> {
        let now = OffsetDateTime::now_utc();
        let result = hook_delivery::Entity::update_many()
            .col_expr(
                webhook_lease_expires_column(),
                Expr::value(webhook_lease_timestamp(now + extend)),
            )
            .filter(webhook_lease_held(delivery_id, lease_token))
            .filter(Expr::col(webhook_lease_expires_column()).gt(webhook_lease_timestamp(now)))
            .exec(&self.conn)
            .await?;
        Ok(result.rows_affected == 1)
    }

    /// Marks a claimed delivery delivered. Returns `false`, changing nothing,
    /// when `lease_token` is no longer the row's current lease.
    pub async fn mark_webhook_delivery_delivered(
        &self,
        delivery_id: &str,
        lease_token: &str,
        attempts: i64,
    ) -> Result<bool, DbErr> {
        let delivered_at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("current timestamps should format as RFC3339");
        let result = hook_delivery::Entity::update_many()
            .col_expr(
                hook_delivery::Column::Status,
                Expr::value(HOOK_DELIVERY_STATUS_DELIVERED),
            )
            .col_expr(hook_delivery::Column::Attempts, Expr::value(attempts))
            .col_expr(
                hook_delivery::Column::NextAttemptAt,
                Expr::value(Option::<String>::None),
            )
            .col_expr(
                hook_delivery::Column::LastError,
                Expr::value(Option::<String>::None),
            )
            .col_expr(
                hook_delivery::Column::DeliveredAt,
                Expr::value(Some(delivered_at)),
            )
            .col_expr(
                webhook_lease_token_column(),
                Expr::value(Option::<String>::None),
            )
            .col_expr(
                webhook_lease_expires_column(),
                Expr::value(Option::<String>::None),
            )
            .filter(webhook_lease_held(delivery_id, lease_token))
            .exec(&self.conn)
            .await?;
        Ok(result.rows_affected == 1)
    }

    /// Records a failed attempt on a claimed delivery. Returns `false`,
    /// changing nothing, when `lease_token` is no longer the row's current
    /// lease.
    pub async fn mark_webhook_delivery_failed(
        &self,
        delivery_id: &str,
        lease_token: &str,
        attempts: i64,
        next_attempt_at: Option<OffsetDateTime>,
        last_error: String,
        dead_letter: bool,
    ) -> Result<bool, DbErr> {
        let status = if dead_letter {
            HOOK_DELIVERY_STATUS_DEAD_LETTER
        } else {
            HOOK_DELIVERY_STATUS_RETRYING
        };
        let next_attempt_at = next_attempt_at.map(|value| {
            value
                .format(&Rfc3339)
                .expect("current timestamps should format as RFC3339")
        });
        let result = hook_delivery::Entity::update_many()
            .col_expr(hook_delivery::Column::Status, Expr::value(status))
            .col_expr(hook_delivery::Column::Attempts, Expr::value(attempts))
            .col_expr(
                hook_delivery::Column::NextAttemptAt,
                Expr::value(next_attempt_at),
            )
            .col_expr(
                hook_delivery::Column::LastError,
                Expr::value(Some(last_error)),
            )
            .col_expr(
                hook_delivery::Column::DeliveredAt,
                Expr::value(Option::<String>::None),
            )
            .col_expr(
                webhook_lease_token_column(),
                Expr::value(Option::<String>::None),
            )
            .col_expr(
                webhook_lease_expires_column(),
                Expr::value(Option::<String>::None),
            )
            .filter(webhook_lease_held(delivery_id, lease_token))
            .exec(&self.conn)
            .await?;
        Ok(result.rows_affected == 1)
    }

    pub async fn count_active_hook_subscriptions(&self, space_id: &str) -> Result<u64, DbErr> {
        hook_subscription::Entity::find()
            .filter(
                Condition::all()
                    .add(hook_subscription::Column::SpaceId.eq(space_id))
                    .add(hook_subscription::Column::Active.eq(true)),
            )
            .count(&self.conn)
            .await
    }

    pub async fn create_hook_subscription(
        &self,
        model: hook_subscription::Model,
    ) -> Result<hook_subscription::Model, DbErr> {
        hook_subscription::Entity::insert(hook_subscription::ActiveModel::from(model.clone()))
            .exec(&self.conn)
            .await?;
        Ok(model)
    }

    pub async fn enqueue_hook_deliveries(
        &self,
        models: Vec<hook_delivery::Model>,
    ) -> Result<(), DbErr> {
        if models.is_empty() {
            return Ok(());
        }

        match hook_delivery::Entity::insert_many(
            models
                .into_iter()
                .map(hook_delivery::ActiveModel::from)
                .collect::<Vec<_>>(),
        )
        .on_conflict(
            OnConflict::column(hook_delivery::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(&self.conn)
        .await
        {
            Err(DbErr::RecordNotInserted) => {}
            result => {
                result?;
                self.webhook_notify.notify_one();
            }
        }
        Ok(())
    }

    /// Compute when the webhook dispatcher next needs to wake up from the
    /// durable `hook_delivery` table. PostgreSQL evaluates timestamps as
    /// `timestamptz` so mixed fractional-second RFC3339 precision and offsets
    /// compare accurately; SQLite normalizes with exact `OffsetDateTime` parsing.
    pub async fn next_webhook_wake(&self) -> Result<NextWebhookWake, DbErr> {
        let now = OffsetDateTime::now_utc();
        if self.conn.get_database_backend() == DbBackend::Postgres {
            let now_text = now
                .format(&Rfc3339)
                .expect("current timestamps should format as RFC3339");
            let row = self
                .conn
                .query_one(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT \
                         COALESCE(BOOL_OR( \
                             (next_attempt_at IS NULL OR next_attempt_at::timestamptz <= $1::timestamptz) \
                             AND (lease_expires_at IS NULL OR lease_expires_at::timestamptz <= $1::timestamptz) \
                         ), FALSE) AS due_now, \
                         MIN(CASE \
                             WHEN (next_attempt_at IS NULL OR next_attempt_at::timestamptz <= $1::timestamptz) \
                                  AND (lease_expires_at IS NULL OR lease_expires_at::timestamptz <= $1::timestamptz) THEN NULL \
                             WHEN next_attempt_at IS NULL OR next_attempt_at::timestamptz <= $1::timestamptz THEN lease_expires_at::timestamptz \
                             ELSE next_attempt_at::timestamptz \
                         END) AS next_wake \
                     FROM hook_delivery \
                     WHERE status IN ($2, $3)",
                    [
                        now_text.into(),
                        HOOK_DELIVERY_STATUS_PENDING.into(),
                        HOOK_DELIVERY_STATUS_RETRYING.into(),
                    ],
                ))
                .await?;
            let Some(row) = row else {
                return Ok(NextWebhookWake::Idle);
            };
            if row.try_get::<bool>("", "due_now")? {
                return Ok(NextWebhookWake::DueNow);
            }
            let Some(next_wake) = row.try_get::<Option<OffsetDateTime>>("", "next_wake")? else {
                return Ok(NextWebhookWake::Idle);
            };
            return Ok(if next_wake <= now {
                NextWebhookWake::DueNow
            } else {
                NextWebhookWake::RetryAt(next_wake)
            });
        }

        let rows = self
            .conn
            .query_all(Statement::from_sql_and_values(
                self.conn.get_database_backend(),
                "SELECT next_attempt_at, lease_expires_at \
                 FROM hook_delivery \
                 WHERE status IN ($1, $2)",
                [
                    HOOK_DELIVERY_STATUS_PENDING.into(),
                    HOOK_DELIVERY_STATUS_RETRYING.into(),
                ],
            ))
            .await?;
        let mut earliest: Option<OffsetDateTime> = None;
        for row in rows {
            let next_attempt_at = row
                .try_get::<Option<String>>("", "next_attempt_at")?
                .and_then(|s| OffsetDateTime::parse(&s, &Rfc3339).ok());
            let lease_expires_at = row
                .try_get::<Option<String>>("", "lease_expires_at")?
                .and_then(|s| OffsetDateTime::parse(&s, &Rfc3339).ok());
            let attempt_due = next_attempt_at.is_none_or(|t| t <= now);
            let lease_free = lease_expires_at.is_none_or(|t| t <= now);
            if attempt_due && lease_free {
                return Ok(NextWebhookWake::DueNow);
            }
            let candidate = if attempt_due {
                lease_expires_at
            } else {
                next_attempt_at
            };
            if let Some(at) = candidate {
                earliest = Some(earliest.map_or(at, |cur| cur.min(at)));
            }
        }
        Ok(match earliest {
            Some(at) if at <= now => NextWebhookWake::DueNow,
            Some(at) => NextWebhookWake::RetryAt(at),
            None => NextWebhookWake::Idle,
        })
    }

    pub async fn list_active_hook_subscriptions(
        &self,
        space_id: &str,
        target_service: &str,
        prefix: Option<&str>,
    ) -> Result<Vec<hook_subscription::Model>, DbErr> {
        let mut query = hook_subscription::Entity::find().filter(
            Condition::all()
                .add(hook_subscription::Column::SpaceId.eq(space_id))
                .add(hook_subscription::Column::TargetService.eq(target_service))
                .add(hook_subscription::Column::Active.eq(true)),
        );

        if let Some(prefix) = prefix.and_then(normalize_hook_prefix) {
            let column = Expr::col((
                hook_subscription::Entity,
                hook_subscription::Column::PathPrefix,
            ));
            if let Some(condition) =
                prefix_condition(self.conn.get_database_backend(), column, prefix)
            {
                query = query.filter(condition);
            }
        }

        query
            .order_by_asc(hook_subscription::Column::CreatedAt)
            .all(&self.conn)
            .await
    }

    pub async fn find_hook_subscription(
        &self,
        subscription_id: &str,
    ) -> Result<Option<hook_subscription::Model>, DbErr> {
        hook_subscription::Entity::find_by_id(subscription_id.to_string())
            .one(&self.conn)
            .await
    }

    pub async fn hook_register_authority_holds(
        &self,
        holder: &str,
        space_id: &str,
        scope_path: &str,
        now: OffsetDateTime,
    ) -> Result<bool, DbErr> {
        crate::write_hooks::hook_register_authority_holds(
            &self.conn, holder, space_id, scope_path, now,
        )
        .await
    }

    pub async fn create_signed_kv_ticket(
        &self,
        model: signed_kv_ticket::Model,
    ) -> Result<signed_kv_ticket::Model, DbErr> {
        signed_kv_ticket::Entity::insert(signed_kv_ticket::ActiveModel::from(model.clone()))
            .exec(&self.conn)
            .await?;
        Ok(model)
    }

    pub async fn find_signed_kv_ticket(
        &self,
        ticket_id: &str,
    ) -> Result<Option<signed_kv_ticket::Model>, DbErr> {
        signed_kv_ticket::Entity::find_by_id(ticket_id.to_string())
            .one(&self.conn)
            .await
    }

    pub async fn deactivate_hook_subscription(&self, subscription_id: &str) -> Result<(), DbErr> {
        let Some(model) = hook_subscription::Entity::find_by_id(subscription_id.to_string())
            .one(&self.conn)
            .await?
        else {
            return Ok(());
        };

        let mut active = model.into_active_model();
        active.active = Set(false);
        active.update(&self.conn).await?;
        Ok(())
    }
}

fn normalize_hook_prefix(prefix: &str) -> Option<&str> {
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

// -----------------------------------------------------------------------------
// Retention pruning (TC-287)
//
// Terminal `hook_delivery` rows and expired `signed_kv_ticket` rows accumulate
// forever once a delivery reaches a terminal state or a ticket lapses. These
// helpers delete them in bounded batches so a large backlog never turns into a
// single unbounded DELETE that holds the writer for an unpredictable time.
//
// Both tables store timestamps as RFC3339 *strings* (see
// `list_due_webhook_deliveries` and the `signed_kv_ticket` migration), so
// callers pass a pre-formatted cutoff string and we compare lexicographically
// in SQL — matching the existing string comparisons — rather than parsing per
// row.
// -----------------------------------------------------------------------------

/// Delete `hook_delivery` rows matching `condition` in batches of `batch_rows`.
///
/// Each iteration selects a page of primary keys and deletes exactly those
/// rows, so the statement count is bounded regardless of backlog size. The loop
/// stops as soon as a page comes back shorter than `batch_rows` (or empty),
/// which guarantees termination: every full page deletes `batch_rows` matching
/// rows, monotonically shrinking the candidate set.
async fn prune_hook_deliveries_in_batches<C: ConnectionTrait>(
    conn: &C,
    condition: Condition,
    batch_rows: u64,
) -> Result<u64, DbErr> {
    if batch_rows == 0 {
        return Ok(0);
    }
    let mut deleted = 0u64;
    loop {
        let ids: Vec<String> = hook_delivery::Entity::find()
            .select_only()
            .column(hook_delivery::Column::Id)
            .filter(condition.clone())
            .limit(batch_rows)
            .into_tuple::<String>()
            .all(conn)
            .await?;
        if ids.is_empty() {
            break;
        }
        let page = ids.len() as u64;
        deleted += hook_delivery::Entity::delete_many()
            .filter(hook_delivery::Column::Id.is_in(ids))
            .exec(conn)
            .await?
            .rows_affected;
        if page < batch_rows {
            break;
        }
    }
    Ok(deleted)
}

/// Delete `hook_delivery` rows in the terminal `delivered` state whose
/// `delivered_at` is older than `delivered_before` (RFC3339). Pending/retrying
/// rows are never touched, and rows with a NULL `delivered_at` are excluded by
/// the SQL comparison — only genuinely-delivered, aged rows are removed.
pub async fn prune_delivered_hook_deliveries<C: ConnectionTrait>(
    conn: &C,
    delivered_before: &str,
    batch_rows: u64,
) -> Result<u64, DbErr> {
    prune_hook_deliveries_in_batches(
        conn,
        Condition::all()
            .add(hook_delivery::Column::Status.eq(HOOK_DELIVERY_STATUS_DELIVERED))
            .add(hook_delivery::Column::DeliveredAt.lt(delivered_before)),
        batch_rows,
    )
    .await
}

/// Delete `hook_delivery` rows in the terminal `dead_letter` state whose
/// `created_at` is older than `created_before` (RFC3339). Dead-letter rows have
/// exhausted their retries, so `created_at` is the stable age reference.
pub async fn prune_dead_letter_hook_deliveries<C: ConnectionTrait>(
    conn: &C,
    created_before: &str,
    batch_rows: u64,
) -> Result<u64, DbErr> {
    prune_hook_deliveries_in_batches(
        conn,
        Condition::all()
            .add(hook_delivery::Column::Status.eq(HOOK_DELIVERY_STATUS_DEAD_LETTER))
            .add(hook_delivery::Column::CreatedAt.lt(created_before)),
        batch_rows,
    )
    .await
}

/// Delete `signed_kv_ticket` rows whose `expires_at` is older than
/// `expired_before` (RFC3339), in batches of `batch_rows`. Same batched
/// select-then-delete shape as the hook-delivery pruners.
pub async fn prune_expired_signed_kv_tickets<C: ConnectionTrait>(
    conn: &C,
    expired_before: &str,
    batch_rows: u64,
) -> Result<u64, DbErr> {
    if batch_rows == 0 {
        return Ok(0);
    }
    let mut deleted = 0u64;
    loop {
        let ids: Vec<String> = signed_kv_ticket::Entity::find()
            .select_only()
            .column(signed_kv_ticket::Column::Id)
            .filter(signed_kv_ticket::Column::ExpiresAt.lt(expired_before))
            .limit(batch_rows)
            .into_tuple::<String>()
            .all(conn)
            .await?;
        if ids.is_empty() {
            break;
        }
        let page = ids.len() as u64;
        deleted += signed_kv_ticket::Entity::delete_many()
            .filter(signed_kv_ticket::Column::Id.is_in(ids))
            .exec(conn)
            .await?
            .rows_affected;
        if page < batch_rows {
            break;
        }
    }
    Ok(deleted)
}

/// Maximum number of raw `parent_delegation` rows scanned per batch in
/// [`prune_invocation_parent_delegations_with_cursor`]. Bounds query work even
/// when very few (or zero) unreferenced edges remain.
const PARENT_DELEGATION_SCAN_WINDOW: u64 = 1000;
/// Minimum raw `parent_delegation` rows scanned per batch so small
/// `batch_rows` values still make steady progress across sparse windows.
const PARENT_DELEGATION_MIN_SCAN_WINDOW: u64 = 500;

/// Whether `budget` (when set) has spent its sweep's wall-time budget.
fn probe_budget_spent(budget: Option<&retention_prune::SweepPacer>) -> bool {
    budget.is_some_and(retention_prune::SweepPacer::budget_spent)
}

/// Removes from `remaining` every hash found in `column` of `E`, one chunk of
/// [`retention_prune::DELETE_CHUNK_SIZE`] at a time. Returns `false`, with
/// `remaining` partly filtered, when `budget` is spent before a chunk.
async fn remove_referenced_by<C, E, Col>(
    conn: &C,
    remaining: &mut HashSet<Hash>,
    column: Col,
    extra: Option<Condition>,
    budget: Option<&retention_prune::SweepPacer>,
) -> Result<bool, DbErr>
where
    C: ConnectionTrait,
    E: EntityTrait,
    Col: ColumnTrait + Copy,
{
    let chunk_rows = retention_prune::DELETE_CHUNK_SIZE;
    remove_referenced_by_chunks::<C, E, Col>(conn, remaining, column, extra, budget, chunk_rows)
        .await
}

/// [`remove_referenced_by`] with `chunk_rows` hashes per query.
async fn remove_referenced_by_chunks<C, E, Col>(
    conn: &C,
    remaining: &mut HashSet<Hash>,
    column: Col,
    extra: Option<Condition>,
    budget: Option<&retention_prune::SweepPacer>,
    chunk_rows: usize,
) -> Result<bool, DbErr>
where
    C: ConnectionTrait,
    E: EntityTrait,
    Col: ColumnTrait + Copy,
{
    if remaining.is_empty() {
        return Ok(true);
    }
    let probe: Vec<Hash> = remaining.iter().copied().collect();
    for chunk in probe.chunks(chunk_rows) {
        if probe_budget_spent(budget) {
            return Ok(false);
        }
        let mut query = E::find()
            .select_only()
            .column(column)
            .distinct()
            .filter(column.is_in(chunk.iter().copied()));
        if let Some(ref cond) = extra {
            query = query.filter(cond.clone());
        }
        for found in query.into_tuple::<Hash>().all(conn).await? {
            remaining.remove(&found);
        }
        if remaining.is_empty() {
            break;
        }
    }
    Ok(true)
}

/// [`remove_referenced_by`] for a table without an entity.
async fn remove_raw_referenced<C: ConnectionTrait>(
    conn: &C,
    remaining: &mut HashSet<Hash>,
    table: &str,
    column: &str,
    budget: Option<&retention_prune::SweepPacer>,
) -> Result<bool, DbErr> {
    if remaining.is_empty() {
        return Ok(true);
    }
    let backend = conn.get_database_backend();
    let probe: Vec<Hash> = remaining.iter().copied().collect();
    for chunk in probe.chunks(retention_prune::DELETE_CHUNK_SIZE) {
        if probe_budget_spent(budget) {
            return Ok(false);
        }
        let placeholders = (1..=chunk.len())
            .map(|i| match backend {
                DbBackend::Postgres => format!("${i}"),
                _ => "?".to_string(),
            })
            .collect::<Vec<_>>()
            .join(",");
        let values: Vec<sea_orm::Value> = chunk.iter().copied().map(Into::into).collect();
        let sql =
            format!("SELECT DISTINCT {column} FROM {table} WHERE {column} IN ({placeholders})");
        for row in conn
            .query_all(Statement::from_sql_and_values(backend, sql, values))
            .await?
        {
            let found: Hash = row.try_get("", column)?;
            remaining.remove(&found);
        }
        if remaining.is_empty() {
            break;
        }
    }
    Ok(true)
}

/// Filter `children` down to hashes referenced by none of the 10 protected
/// tables/columns. Probes run in selectivity/index order and stop as soon as
/// `remaining` is empty so unindexed tables are skipped whenever indexed
/// checks eliminate the window.
async fn filter_unreferenced_parent_children<C: ConnectionTrait>(
    conn: &C,
    children: &[Hash],
) -> Result<HashSet<Hash>, DbErr> {
    let unreferenced = filter_unreferenced_parent_children_within(conn, children, None).await?;
    Ok(unreferenced.unwrap_or_default())
}

/// [`filter_unreferenced_parent_children`] that also checks `budget` (when
/// set) before every probe chunk. Returns `None` once the budget is spent: the
/// window is then not fully filtered and none of it may be deleted.
async fn filter_unreferenced_parent_children_within<C: ConnectionTrait>(
    conn: &C,
    children: &[Hash],
    budget: Option<&retention_prune::SweepPacer>,
) -> Result<Option<HashSet<Hash>>, DbErr> {
    let mut remaining: HashSet<Hash> = children.iter().copied().collect();
    if remaining.is_empty() {
        return Ok(Some(remaining));
    }
    // 1. event_order (indexed on event)
    if !remove_referenced_by::<_, event_order::Entity, _>(
        conn,
        &mut remaining,
        event_order::Column::Event,
        None,
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    // 2. delegation (PK)
    if !remove_referenced_by::<_, delegation::Entity, _>(
        conn,
        &mut remaining,
        delegation::Column::Id,
        None,
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    // 3. revocation (PK)
    if !remove_referenced_by::<_, revocation::Entity, _>(
        conn,
        &mut remaining,
        revocation::Column::Id,
        None,
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    // 4. kv_write (indexed on invocation)
    if !remove_referenced_by::<_, kv_write::Entity, _>(
        conn,
        &mut remaining,
        kv_write::Column::Invocation,
        None,
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    // 5. kv_delete.invocation_id (PK leading column)
    if !remove_referenced_by::<_, kv_delete::Entity, _>(
        conn,
        &mut remaining,
        kv_delete::Column::InvocationId,
        None,
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    // 6. space_purge_shared_residue (record_kind = 'invocation')
    if !remove_referenced_by::<_, space_purge_shared_residue::Entity, _>(
        conn,
        &mut remaining,
        space_purge_shared_residue::Column::RecordId,
        Some(Condition::all().add(space_purge_shared_residue::Column::RecordKind.eq("invocation"))),
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    // 7. current_kv (unindexed): every query reads the whole table, so the
    // window goes in one.
    if !remove_referenced_by_chunks::<_, current_kv::Entity, _>(
        conn,
        &mut remaining,
        current_kv::Column::Invocation,
        None,
        budget,
        PARENT_DELEGATION_SCAN_WINDOW as usize,
    )
    .await?
    {
        return Ok(None);
    }
    // 8. kv_delete.deleted_invocation_id (unindexed)
    if !remove_referenced_by::<_, kv_delete::Entity, _>(
        conn,
        &mut remaining,
        kv_delete::Column::DeletedInvocationId,
        None,
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    // 9. kv_erasure (unindexed)
    if !remove_raw_referenced(
        conn,
        &mut remaining,
        "kv_erasure",
        "delete_invocation",
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    // 10. kv_erasure_release (unindexed)
    if !remove_raw_referenced(
        conn,
        &mut remaining,
        "kv_erasure_release",
        "invocation",
        budget,
    )
    .await?
    {
        return Ok(None);
    }
    Ok(Some(remaining))
}

/// Delete `parent_delegation` edges whose `child` is not referenced by any
/// delegation, revocation, KV write/delete (`invocation_id` or
/// `deleted_invocation_id`), `current_kv`, `event_order`, `kv_erasure`,
/// `kv_erasure_release`, or `space_purge_shared_residue` (`record_kind =
/// 'invocation'`) row — i.e., unreferenced legacy read-invocation edges left
/// behind before TC-3259 — in bounded batches under the shared TC-2871 purge
/// guard (`space_purge_records::operation`).
///
/// Delegation, revocation, `current_kv`, `kv_write`/`kv_delete`,
/// `event_order`, erasure, and purge-residue edges are NEVER deleted here
/// because authorization, KV history, erasure tracking, and space-purge
/// proof-closure traversal depend on them.
pub async fn prune_invocation_parent_delegations<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    batch_rows: u64,
    max_batches: u32,
) -> Result<u64, DbErr> {
    let mut cursor = None;
    prune_invocation_parent_delegations_with_cursor(conn, batch_rows, max_batches, &mut cursor)
        .await
}

/// Cursor-resuming variant of [`prune_invocation_parent_delegations`].
///
/// Each batch scans a bounded keyset window of raw `(parent, child)` pairs
/// ordered by `(parent ASC, child ASC)` outside any transaction, filters the
/// window's distinct `child` hashes in selectivity/index order, and opens a
/// purge-guarded transaction only when at least one candidate survives.
/// Candidates are re-verified inside that transaction before point deletion
/// on `(parent, child)`.
///
/// `cursor` advances across batches and wraps back to `None` when EOF is
/// reached, keeping runtime bounded by the scan window even when no
/// unreferenced edges remain.
///
/// Purge-guarded transactions are paced like the delegation pruner's
/// ([`retention_prune::PrunePacing::default`]): they start a short pause
/// apart, the sweep ends once its wall-time budget is spent, and on
/// PostgreSQL each one sets a `lock_timeout` before the purge guard. After
/// the first window, the budget is also checked between the reference
/// probes' chunks. A transaction that reaches the lock timeout (SQLSTATE
/// `55P03`) is rolled back and the sweep ends. The rows deleted so far are returned, and `cursor` stays
/// before any window not yet deleted, so the next sweep resumes there.
pub async fn prune_invocation_parent_delegations_with_cursor<
    C: ConnectionTrait + TransactionTrait,
>(
    conn: &C,
    batch_rows: u64,
    max_batches: u32,
    cursor: &mut Option<(Hash, Hash)>,
) -> Result<u64, DbErr> {
    prune_invocation_parent_delegations_paced(
        conn,
        batch_rows,
        max_batches,
        cursor,
        retention_prune::PrunePacing::default(),
    )
    .await
}

/// [`prune_invocation_parent_delegations_with_cursor`] with explicit `pacing`.
async fn prune_invocation_parent_delegations_paced<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    batch_rows: u64,
    max_batches: u32,
    cursor: &mut Option<(Hash, Hash)>,
    pacing: retention_prune::PrunePacing,
) -> Result<u64, DbErr> {
    if batch_rows == 0 || max_batches == 0 {
        return Ok(0);
    }
    let mut pacer = retention_prune::SweepPacer::new(pacing);
    let backend = conn.get_database_backend();
    let scan_limit = batch_rows.clamp(
        PARENT_DELEGATION_MIN_SCAN_WINDOW,
        PARENT_DELEGATION_SCAN_WINDOW,
    );
    let mut deleted = 0u64;
    for index in 0..max_batches {
        if index > 0 && pacer.budget_spent() {
            break;
        }
        // Scan outside any transaction/lock using the (parent, child) PK order.
        let window: Vec<(Hash, Hash)> = match (backend, *cursor) {
            (DbBackend::Postgres, Some((last_parent, last_child))) => {
                let limit = i64::try_from(scan_limit).unwrap_or(i64::MAX);
                conn.query_all(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT parent, child FROM parent_delegation \
                     WHERE (parent, child) > ($1, $2) \
                     ORDER BY parent ASC, child ASC \
                     LIMIT $3",
                    [last_parent.into(), last_child.into(), limit.into()],
                ))
                .await?
                .into_iter()
                .map(|row| Ok((row.try_get("", "parent")?, row.try_get("", "child")?)))
                .collect::<Result<Vec<(Hash, Hash)>, DbErr>>()?
            }
            _ => {
                let mut query = parent_delegations::Entity::find().select_only().columns([
                    parent_delegations::Column::Parent,
                    parent_delegations::Column::Child,
                ]);
                if let Some((last_parent, last_child)) = *cursor {
                    query = query.filter(
                        Condition::any()
                            .add(parent_delegations::Column::Parent.gt(last_parent))
                            .add(
                                Condition::all()
                                    .add(parent_delegations::Column::Parent.eq(last_parent))
                                    .add(parent_delegations::Column::Child.gt(last_child)),
                            ),
                    );
                }
                query
                    .order_by_asc(parent_delegations::Column::Parent)
                    .order_by_asc(parent_delegations::Column::Child)
                    .limit(scan_limit)
                    .into_tuple::<(Hash, Hash)>()
                    .all(conn)
                    .await?
            }
        };

        let Some(&window_last) = window.last() else {
            *cursor = None;
            break;
        };
        let reached_eof = (window.len() as u64) < scan_limit;

        let distinct_children: Vec<Hash> = window
            .iter()
            .map(|(_, child)| *child)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        // The first window of a sweep is always filtered whole, so the
        // cursor (kept across sweeps) always moves; a later window stops
        // between probe chunks once the budget is spent, leaving the cursor
        // before it for the next sweep.
        let budget = (index > 0).then_some(&pacer);
        let Some(unreferenced) =
            filter_unreferenced_parent_children_within(conn, &distinct_children, budget).await?
        else {
            break;
        };
        let mut candidates: Vec<(Hash, Hash)> = window
            .into_iter()
            .filter(|(_, child)| unreferenced.contains(child))
            .collect();

        if candidates.is_empty() {
            *cursor = if reached_eof { None } else { Some(window_last) };
            if reached_eof {
                break;
            }
            continue;
        }

        let truncated = (candidates.len() as u64) > batch_rows;
        if truncated {
            candidates.truncate(batch_rows as usize);
        }
        let next_cursor = if truncated {
            Some(*candidates.last().unwrap())
        } else if reached_eof {
            None
        } else {
            Some(window_last)
        };

        if !pacer.admit_transaction().await {
            break;
        }
        let tx = conn.begin().await?;
        let batch_deleted = match delete_unreferenced_parent_edges(&tx, candidates).await {
            Ok(batch_deleted) => {
                tx.commit().await?;
                batch_deleted
            }
            Err(error) if retention_prune::is_lock_not_available(&error) => {
                tx.rollback().await?;
                break;
            }
            Err(error) => return Err(error),
        };
        deleted += batch_deleted;
        *cursor = next_cursor;
        if !truncated && reached_eof {
            break;
        }
    }
    Ok(deleted)
}

/// Inside the purge-guarded transaction `tx`: re-verify `candidates` and
/// delete the edges that are still unreferenced. Returns the rows deleted.
async fn delete_unreferenced_parent_edges<C: ConnectionTrait>(
    tx: &C,
    candidates: Vec<(Hash, Hash)>,
) -> Result<u64, DbErr> {
    retention_prune::set_prune_lock_timeout(tx).await?;
    crate::space_purge_records::operation(tx).await?;
    let cand_children: Vec<Hash> = candidates
        .iter()
        .map(|(_, child)| *child)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let verified = filter_unreferenced_parent_children(tx, &cand_children).await?;
    let to_delete: Vec<(Hash, Hash)> = candidates
        .into_iter()
        .filter(|(_, child)| verified.contains(child))
        .collect();
    let mut batch_deleted = 0u64;
    for chunk in to_delete.chunks(retention_prune::DELETE_CHUNK_SIZE) {
        let mut condition = Condition::any();
        for (parent, child) in chunk {
            condition = condition.add(
                Condition::all()
                    .add(parent_delegations::Column::Parent.eq(*parent))
                    .add(parent_delegations::Column::Child.eq(*child)),
            );
        }
        batch_deleted += parent_delegations::Entity::delete_many()
            .filter(condition)
            .exec(tx)
            .await?
            .rows_affected;
    }
    Ok(batch_deleted)
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    B: StoreSize,
{
    /// Total metered usage for a space: block-store (KV) bytes folded with the
    /// sum of SQL/DuckDB artifact bytes (`SqlSizes`). Returns `None` only when
    /// BOTH are absent (truly-unknown space → 404 preserved); a SQL-only space
    /// reports `Some(sql_bytes)`.
    pub async fn store_size(&self, space_id: &SpaceId) -> Result<Option<u64>, B::Error> {
        let blocks = self.storage.total_size(space_id).await?; // Option<u64>
        let sql = self.sql_sizes.space_total(space_id).await; // u64 (0 if none)
        Ok(match (blocks, sql) {
            (None, 0) => None,                                // truly absent → 404 preserved
            (blocks, sql) => Some(blocks.unwrap_or(0) + sql), // SQL-only → Some(sql)
        })
    }
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    C: ConnectionTrait,
    B: StoreSize,
{
    /// [`Self::store_size`] for the write path (TC-1578). The block store only
    /// tracks spaces it was told about this process lifetime, and an S3 store
    /// rebuilds its map at boot from objects with bytes, so a hosted space
    /// with no blocks is absent from it after a restart. When the block store
    /// has no entry, the `space` table decides: a hosted space gets a zero
    /// entry (an existing entry is never reset or lowered) and is metered
    /// from there; only a space absent from the table reports `None`, the
    /// "space not found" case. SQL/DuckDB bytes stay in `SqlSizes` and are
    /// added as in `store_size`, never duplicated into the block store.
    pub async fn store_size_or_init(
        &self,
        space_id: &SpaceId,
    ) -> Result<Option<u64>, EitherError<DbErr, B::Error>> {
        let blocks = match self
            .storage
            .total_size(space_id)
            .await
            .map_err(EitherError::B)?
        {
            Some(blocks) => Some(blocks),
            None => {
                let hosted = space::Entity::find_by_id(SpaceIdWrap(space_id.clone()))
                    .one(&self.conn)
                    .await
                    .map_err(EitherError::A)?
                    .is_some();
                if hosted {
                    Some(
                        self.storage
                            .init_size(space_id)
                            .await
                            .map_err(EitherError::B)?,
                    )
                } else {
                    None
                }
            }
        };
        let sql = self.sql_sizes.space_total(space_id).await;
        Ok(match (blocks, sql) {
            (None, 0) => None,
            (blocks, sql) => Some(blocks.unwrap_or(0) + sql),
        })
    }

    /// Boot seed (TC-1578): give every space in the `space` table a block-size
    /// entry, so a hosted space that has no blocks is metered and writable
    /// after a restart. Entries the store already has (S3/filesystem bytes)
    /// are kept as they are. Returns the number of spaces in the table. Call
    /// after migrations, before serving.
    pub async fn seed_store_sizes(&self) -> Result<usize, EitherError<DbErr, B::Error>> {
        let spaces = self.list_space_ids().await.map_err(EitherError::A)?;
        for space_id in &spaces {
            self.storage
                .init_size(space_id)
                .await
                .map_err(EitherError::B)?;
        }
        Ok(spaces.len())
    }
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    C: ConnectionTrait,
    B: ImmutableReadStore,
{
    pub async fn public_kv_get(
        &self,
        space_id: &SpaceId,
        key: &Path,
    ) -> Result<Option<(Metadata, Hash, Content<B::Readable>)>, EitherError<DbErr, B::Error>> {
        self.kv_get(space_id, key).await
    }

    pub async fn kv_get(
        &self,
        space_id: &SpaceId,
        key: &Path,
    ) -> Result<Option<(Metadata, Hash, Content<B::Readable>)>, EitherError<DbErr, B::Error>> {
        self.check_registry_space(space_id, false)
            .await
            .map_err(|e| EitherError::A(DbErr::Custom(e.to_string())))?;
        get_kv(&self.conn, &self.storage, space_id, key).await
    }

    pub async fn kv_get_range(
        &self,
        space_id: &SpaceId,
        key: &Path,
        range: ByteRangeSpec,
    ) -> Result<Option<(Metadata, Hash, RangeRead<B::Readable>)>, EitherError<DbErr, B::Error>>
    {
        self.check_registry_space(space_id, false)
            .await
            .map_err(|e| EitherError::A(DbErr::Custom(e.to_string())))?;
        let Some(entry) = get_kv_entity(&self.conn, space_id, key)
            .await
            .map_err(EitherError::A)?
        else {
            return Ok(None);
        };
        let current_kv::Model {
            metadata,
            value: hash,
            generation,
            ..
        } = entry;
        let Some(content) = self
            .storage
            .read_range(space_id, &hash, generation, range)
            .await
            .map_err(EitherError::B)?
        else {
            return Ok(None);
        };
        Ok(Some((metadata, hash, content)))
    }

    pub async fn kv_metadata_with_hash(
        &self,
        space_id: &SpaceId,
        key: &Path,
    ) -> Result<Option<(Metadata, Hash)>, DbErr> {
        self.check_registry_space(space_id, false)
            .await
            .map_err(|e| DbErr::Custom(e.to_string()))?;
        metadata_with_hash(&self.conn, space_id, key).await
    }

    pub async fn public_kv_metadata(
        &self,
        space_id: &SpaceId,
        key: &Path,
    ) -> Result<Option<Metadata>, DbErr> {
        self.check_registry_space(space_id, false)
            .await
            .map_err(|e| DbErr::Custom(e.to_string()))?;
        metadata(&self.conn, space_id, key).await
    }

    pub async fn public_kv_list(
        &self,
        space_id: &SpaceId,
        prefix: &Path,
    ) -> Result<Vec<Path>, DbErr> {
        self.check_registry_space(space_id, false)
            .await
            .map_err(|e| DbErr::Custom(e.to_string()))?;
        list(&self.conn, space_id, prefix).await
    }

    /// Return only immediate KV children, with a bounded keyset page. Share
    /// authorization calls this method after the authority bridge has checked
    /// the holder, prefix, action, and cursor binding; the database method does
    /// not make an authorization decision itself.
    pub async fn list_direct_children_bounded(
        &self,
        space_id: &SpaceId,
        prefix: &Path,
        limit: usize,
        after: Option<&Path>,
    ) -> Result<(Vec<Path>, bool, Option<Path>), DbErr> {
        self.check_registry_space(space_id, false)
            .await
            .map_err(|e| DbErr::Custom(e.to_string()))?;
        let seek = match self.conn.get_database_backend() {
            DbBackend::Postgres if limit != 0 => self.child_seeks.supported(&self.conn).await?,
            DbBackend::Sqlite => true,
            _ => false,
        };
        list_children_with_plan(&self.conn, space_id, prefix, limit, after, seek).await
    }

    /// For each of `keys`, in order, whether [`Self::kv_get`] would return a
    /// value: a live row whose stored block the store can open. Shared-folder
    /// listings call this to tell files from folders. The live rows come from
    /// one batched lookup ([`get_kv_entities`]) instead of one per key; every
    /// row found is still opened in the block store, so a row whose block is
    /// missing reports `false` and a store error is returned, as with
    /// `kv_get`.
    pub async fn kv_readable_keys(
        &self,
        space_id: &SpaceId,
        keys: &[Path],
    ) -> Result<Vec<bool>, EitherError<DbErr, B::Error>> {
        self.check_registry_space(space_id, false)
            .await
            .map_err(|e| EitherError::A(DbErr::Custom(e.to_string())))?;
        readable_kv_keys(&self.conn, &self.storage, space_id, keys).await
    }
}

impl<C, B, K> SpaceDatabase<C, B, K>
where
    C: TransactionTrait,
{
    pub async fn check_db_connection(&self) -> Result<(), DbErr> {
        // there's a `ping` method on the connection, but we can't access it from here
        // but starting a transaction should be enough to check the connection
        self.conn.begin().await.map(|_| ())
    }
}

pub type InvocationInputs<W> = HashMap<(SpaceId, Path), (Metadata, HashBuffer<W>)>;

impl<C, B, K> SpaceDatabase<C, B, K>
where
    C: TransactionTrait + ConnectionTrait,
    B: StorageSetup,
    K: Secrets,
{
    /// Acquire EXCLUSIVE guards over the ancestor closure of `roots`.
    ///
    /// Used by the writers of chain state — delegation registration and
    /// revocation. See [`Self::acquire_shared_chain_guards_for_keys`] for why
    /// invocations may take the same guards shared instead.
    async fn acquire_chain_guards(
        &self,
        roots: &[Hash],
    ) -> Result<Vec<ExclusiveChainGuard>, TxError<B, K>> {
        let keys = crate::auth_graph::load_chain_lock_ids(&self.conn, roots)
            .await
            .map_err(|error| match error {
                revocation::ChainTraversalError::Db(error) => TxError::Db(error),
                revocation::ChainTraversalError::LimitExceeded => {
                    TxError::ChainTraversalLimitExceeded
                }
            })?;
        Ok(self.acquire_exclusive_chain_guards_for_keys(keys).await)
    }

    /// Hold shared guards for the canonical ancestor identities of `roots`.
    ///
    /// These coordinate admission with delegation/revocation writers using
    /// this database and its clones. Acquire before space-sequence guards or
    /// SQL transactions, and retain through commit or rollback. Callers must
    /// still recheck effective revocation inside their admission transaction.
    pub async fn guard_delegation_chains(
        &self,
        roots: &[Hash],
    ) -> Result<Vec<SharedChainGuard>, DbErr> {
        let keys = crate::auth_graph::load_chain_lock_ids(&self.conn, roots)
            .await
            .map_err(|error| match error {
                revocation::ChainTraversalError::Db(error) => error,
                error => DbErr::Custom(error.to_string()),
            })?;
        Ok(self.acquire_shared_chain_guards_for_keys(keys).await)
    }

    /// Resolve `keys` to their per-delegation locks in a stable global order.
    ///
    /// Sorting and deduplicating here is the deadlock discipline: every
    /// acquisition — shared or exclusive — walks the key space in the same
    /// ascending order, so a task can only ever wait on a key greater than
    /// every key it already holds. That rules out a wait-for cycle regardless
    /// of which mode each participant asked for, and it is why two requests
    /// citing overlapping chains in opposite argument order cannot deadlock.
    async fn chain_locks_for_keys(&self, mut keys: Vec<Hash>) -> Vec<Arc<ChainLock>> {
        keys.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
        keys.dedup();

        let mut registry = self.revocation_chain_locks.lock().await;
        registry.retain(|_, lock| lock.strong_count() > 0);
        keys.into_iter()
            .map(|key| {
                if let Some(lock) = registry.get(&key).and_then(Weak::upgrade) {
                    lock
                } else {
                    let lock = Arc::new(ChainLock::new(()));
                    registry.insert(key, Arc::downgrade(&lock));
                    lock
                }
            })
            .collect()
    }

    /// Acquire EXCLUSIVE guards over `keys` (the full ancestor closure).
    ///
    /// Exclusion against the shared guards held by in-flight invocations is
    /// what serializes a revocation against every authorization decision made
    /// on the chain it revokes.
    async fn acquire_exclusive_chain_guards_for_keys(
        &self,
        keys: Vec<Hash>,
    ) -> Vec<ExclusiveChainGuard> {
        // Single instrumentation point for exclusive chain-guard acquisition:
        // delegate and revoke both route through here, so ChainGuardWait
        // captures the contention wait without duplicating timing per call
        // site.
        let guard_wait_start = Instant::now();
        let locks = self.chain_locks_for_keys(keys).await;
        let mut guards = Vec::with_capacity(locks.len());
        for lock in locks {
            let timer = sqlx_core::request_telemetry::LockTimer::new();
            let guard = lock.write_owned().await;
            drop(timer);
            guards.push(guard);
        }
        let elapsed = guard_wait_start.elapsed();
        crate::telemetry::observe_stage(
            crate::telemetry::InvocationStage::ChainGuardWait,
            crate::telemetry::StageOutcome::Ok,
            elapsed,
        );
        log_slow_chain_guard_wait("exclusive", elapsed, guards.len());
        guards
    }

    /// Acquire SHARED guards over `keys` (the full ancestor closure) for an
    /// invocation.
    ///
    /// An invocation only *reads* chain state: it evaluates the delegation
    /// chain and the revocation set to make an authorization decision. The
    /// rows it writes (its own invocation record, its invoked abilities and,
    /// for a KV write, the `parent_delegations` edges pointing at the
    /// delegations it cited; a read writes no edges since TC-3259) are leaves
    /// hanging off the graph — they never alter any delegation's ancestor
    /// closure, and nothing traverses the graph downward from parent to child.
    /// So two invocations on the same chain never had to exclude one another;
    /// only a writer of chain state does. That mutual exclusion between
    /// invocations was the dominant source of `chain_guard_wait` in
    /// production, because a single busy account funnels all of its traffic
    /// through one root delegation.
    ///
    /// The security invariant is unchanged: a revocation takes these same
    /// guards EXCLUSIVE and holds them through commit, so it cannot commit
    /// while an invocation is being authorized against the chain it revokes,
    /// and an invocation that starts afterwards observes the revocation.
    ///
    /// Load-bearing detail: `tokio::sync::RwLock` is write-preferring (its
    /// internal semaphore hands out permits fairly, in FIFO order). Once a
    /// revocation is queued for the write guard, newly arriving invocations
    /// queue behind it rather than joining the current read cohort. A
    /// continuous stream of invocations therefore cannot starve a pending
    /// revocation — which is what makes shared invocation guards safe as a
    /// revocation-ordering mechanism rather than merely faster.
    async fn acquire_shared_chain_guards_for_keys(&self, keys: Vec<Hash>) -> Vec<SharedChainGuard> {
        let guard_wait_start = Instant::now();
        let locks = self.chain_locks_for_keys(keys).await;
        let mut guards = Vec::with_capacity(locks.len());
        for lock in locks {
            let timer = sqlx_core::request_telemetry::LockTimer::new();
            let guard = lock.read_owned().await;
            drop(timer);
            guards.push(guard);
        }
        let elapsed = guard_wait_start.elapsed();
        crate::telemetry::observe_stage(
            crate::telemetry::InvocationStage::ChainGuardWait,
            crate::telemetry::StageOutcome::Ok,
            elapsed,
        );
        log_slow_chain_guard_wait("shared", elapsed, guards.len());
        guards
    }

    async fn acquire_kv_object_guards(
        &self,
        keys: &[(SpaceId, Path)],
    ) -> Vec<tokio::sync::OwnedMutexGuard<()>> {
        let mut keys = keys.to_vec();
        keys.sort_by(|(left_space, left_path), (right_space, right_path)| {
            left_space
                .to_string()
                .cmp(&right_space.to_string())
                .then_with(|| left_path.as_str().cmp(right_path.as_str()))
        });
        keys.dedup();

        let locks = {
            let mut registry = self.kv_object_locks.lock().await;
            registry.retain(|_, lock| lock.strong_count() > 0);
            keys.into_iter()
                .map(|key| {
                    if let Some(lock) = registry.get(&key).and_then(Weak::upgrade) {
                        lock
                    } else {
                        let lock = Arc::new(tokio::sync::Mutex::new(()));
                        registry.insert(key, Arc::downgrade(&lock));
                        lock
                    }
                })
                .collect::<Vec<_>>()
        };

        let mut guards = Vec::with_capacity(locks.len());
        for lock in locks {
            let timer = sqlx_core::request_telemetry::LockTimer::new();
            let guard = lock.lock_owned().await;
            drop(timer);
            guards.push(guard);
        }
        guards
    }

    #[cfg(test)]
    async fn transact(&self, events: Vec<Event>) -> Result<TransactResult, TxError<B, K>> {
        self.transact_verified(events, &PreVerified::default())
            .await
    }

    /// As [`Self::transact`], with the signatures `verified` holds already
    /// checked (TC-2986).
    async fn transact_verified(
        &self,
        events: Vec<Event>,
        verified: &PreVerified,
    ) -> Result<TransactResult, TxError<B, K>> {
        self.transact_verified_with_host_log(events, verified, true)
            .await
    }

    /// Refuse a delegation that grants hosting and is issued with a key this
    /// node derives itself. Each way a delegation is stored, from a client or
    /// from a peer, starts with this, before it takes a lock.
    async fn refuse_own_host_grants(&self, events: &[Event]) -> Result<(), TxError<B, K>> {
        let identity = self.host_signer.verifying_key_bytes();
        for event in events {
            if let Event::Delegation(d) = event {
                if crate::host_grant::is_issued_by_this_node(&self.secrets, identity, &d.0)
                    .await
                    .map_err(TxError::Secrets)?
                {
                    return Err(delegation::DelegationError::UnauthorizedDelegator(
                        d.0.delegator.clone(),
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    async fn transact_verified_with_host_log(
        &self,
        events: Vec<Event>,
        verified: &PreVerified,
        record_host_log: bool,
    ) -> Result<TransactResult, TxError<B, K>> {
        self.refuse_own_host_grants(&events).await?;
        let registry_spaces = self.registry_registration_spaces(&events).await?;
        let spaces = sequence_spaces(&self.conn, &events).await?;
        let _sequence_guards = self.acquire_space_sequence_guards(&spaces).await;
        let _delegatee_guards = self
            .acquire_delegatee_guards(delegation_delegatees(&events))
            .await;
        let _writer = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = self.begin_graph_transaction().await?;
        // `transact` takes the database-side sequence lock itself, first.
        let host_log_ctx = if record_host_log {
            self.host_log_ctx()
        } else {
            None
        };

        let (outcome, _) = transact_verified_with_witnesses_inner(
            &tx,
            &self.storage,
            &self.secrets,
            self.renewal_identity.as_ref(),
            events,
            self.encryption.as_ref(),
            None,
            &[],
            self.delegated_sql_caveats,
            self.named_keys,
            self.space_purge_fence.as_deref(),
            verified,
            registry_spaces.as_ref(),
            host_log_ctx,
            &self.witness_audiences,
            Some(&self.local_principals()),
            None,
        )
        .await?;

        let start = Instant::now();
        let commit_result = tx.commit().await;
        crate::telemetry::observe_stage(
            crate::telemetry::InvocationStage::EpochPersist,
            crate::telemetry::StageOutcome::from(commit_result.is_ok()),
            start.elapsed(),
        );
        commit_result?;
        if outcome.webhook_enqueued {
            self.webhook_notify.notify_one();
        }

        Ok(outcome.result)
    }

    /// Commit a KV edit after a separate policy authority transaction has
    /// authenticated and attenuated the request. This is intentionally an
    /// internal Node composition seam: it creates a local invocation record
    /// for the normal KV transaction machinery, but is not exposed as a
    /// public authorization mechanism or a second policy engine.
    pub async fn invoke_internal_kv_put<S>(
        &self,
        space: SpaceId,
        path: Path,
        metadata: Metadata,
        stage: HashBuffer<S::Writable>,
        precondition: Option<KvPrecondition>,
    ) -> Result<Hash, TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        self.invoke_internal_kv_change::<S>(
            space,
            path,
            metadata,
            Some(stage),
            precondition,
            InvokeMode::Internal,
        )
        .await
        .and_then(|hash| hash.ok_or(TxStoreError::MissingInput))
    }
    pub async fn invoke_internal_meeting_snapshot_put<S>(
        &self,
        space: SpaceId,
        path: Path,
        metadata: Metadata,
        stage: HashBuffer<S::Writable>,
        precondition: Option<KvPrecondition>,
    ) -> Result<Hash, TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        if !crate::sql::publication::protected_snapshot_path(path.as_str()) {
            return Err(TxStoreError::MeetingSnapshotProtected);
        }
        self.invoke_internal_kv_change::<S>(
            space,
            path,
            metadata,
            Some(stage),
            precondition,
            InvokeMode::MeetingPublication,
        )
        .await
        .and_then(|hash| hash.ok_or(TxStoreError::MissingInput))
    }
    pub async fn invoke_internal_meeting_snapshot_delete<S>(
        &self,
        space: SpaceId,
        path: Path,
    ) -> Result<(), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        if !crate::sql::publication::connector_owned_path(path.as_str()) {
            return Err(TxStoreError::MeetingSnapshotProtected);
        }
        self.invoke_internal_kv_change::<S>(
            space,
            path,
            Metadata(Default::default()),
            None,
            None,
            InvokeMode::MeetingPublication,
        )
        .await
        .map(|_| ())
        .or_else(|error| match error {
            TxStoreError::Tx(TxError::InvalidInvocation(
                crate::models::invocation::InvocationError::MissingKvWrite(_),
            )) => Ok(()),
            error => Err(error),
        })
    }
    async fn invoke_internal_kv_change<S>(
        &self,
        space: SpaceId,
        path: Path,
        metadata: Metadata,
        stage: Option<HashBuffer<S::Writable>>,
        precondition: Option<KvPrecondition>,
        mode: InvokeMode,
    ) -> Result<Option<Hash>, TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        let resource = space.clone().to_resource(
            "kv".parse().map_err(|_| TxStoreError::MissingInput)?,
            Some(path.clone()),
            None,
            None,
        );
        let ability = if stage.is_some() {
            "tinycloud.kv/put"
        } else {
            "tinycloud.kv/del"
        };
        let invocation = internal_invocation(vec![(
            resource,
            vec![ability.parse().map_err(|_| TxStoreError::MissingInput)?],
        )])
        .ok_or(TxStoreError::MissingInput)?;
        let mut inputs = HashMap::new();
        if let Some(stage) = stage {
            inputs.insert((space.clone(), path.clone()), (metadata, stage));
        }
        let mut options = KvInvokeOptions::default();
        if let Some(precondition) = precondition {
            let key = inputs
                .keys()
                .next()
                .cloned()
                .ok_or(TxStoreError::MissingInput)?;
            options.preconditions.insert(key, precondition);
        }
        let (_, mut outcomes) = self
            .invoke_with_options_mode(invocation, inputs, options, mode)
            .await?;
        let result = outcomes
            .drain(..)
            .find_map(|outcome| match outcome {
                InvocationOutcome::KvWrite(hash) => Some(Some(hash)),
                InvocationOutcome::KvDelete(hash) => Some(hash),
                _ => None,
            })
            .ok_or(TxStoreError::MissingInput);
        result
    }

    /// A delegation already stored answers as registered only while every
    /// space it names is live: in a space being purged or deleted it gets the
    /// purge refusal its first registration would get (TC-2871).
    async fn answer_stored_delegation(&self, delegation: &Delegation) -> Result<(), TxError<B, K>> {
        if self.space_purge_fence.is_some() {
            let tx = self.begin_graph_transaction().await?;
            space_purge::lock_delegation::<B, K>(
                &tx,
                self.space_purge_fence.as_deref(),
                delegation,
            )
            .await?;
            tx.commit().await?;
        }
        // The content-addressed row authenticates these exact signed bytes.
        for space in delegation.0.spaces() {
            crate::request_telemetry::observe_space(space);
        }
        Ok(())
    }

    pub async fn delegate(&self, delegation: Delegation) -> Result<TransactResult, TxError<B, K>> {
        self.delegate_verified(delegation, &PreVerified::default())
            .await
    }

    /// As [`Self::delegate`], with the signature `verified` holds, from
    /// [`Self::preverify_delegation`] on these exact bytes, so a caller can
    /// check it before its own reads (TC-3000). When `verified` does not
    /// cover these bytes, their signature is checked here, still before any
    /// read or lock.
    pub async fn delegate_verified(
        &self,
        delegation: Delegation,
        verified: &PreVerified,
    ) -> Result<TransactResult, TxError<B, K>> {
        if self.is_renewal_key(&delegation.0.delegator) {
            return Err(TxError::InvalidDelegation(
                delegation::DelegationError::UnauthorizedDelegator(delegation.0.delegator.clone()),
            ));
        }
        let renewal_lease = crate::renewal::lease_original_from_signed(&delegation)?.is_some();
        // TC-2986: the signature is checked before any lock, so a forged or
        // slow one never holds the guards or the spaces' write order.
        let checked;
        let verified = if verified.contains(&delegation.content_hash()) {
            verified
        } else {
            checked = self.preverify_delegation(&delegation).await?;
            &checked
        };
        let parent_hashes: Vec<Hash> = delegation
            .0
            .parents
            .iter()
            .copied()
            .map(Hash::from)
            .collect();
        let retained_hash = delegation.content_hash();
        // TC-3000: its time window and its issuer's standing are checked on
        // the pool too, so a stranger's or an expired delegation never queues
        // behind the guards and write order of the chain and spaces it names.
        let precheck = if renewal_lease {
            delegation::check_owner_renewal_lease(&delegation).map_err(TxError::from)
        } else {
            delegation::precheck_with_witnesses(
                &self.conn,
                &delegation,
                self.delegated_sql_caveats,
                self.named_keys,
                self.renewal_identity
                    .as_ref()
                    .map(|identity| identity.renewer_did.as_str()),
                self.encryption.as_ref(),
                &self.witness_audiences,
            )
            .await
            .map_err(TxError::from)
        };
        if let Err(refused) = precheck {
            // A storage failure is not a refusal: answer it as it is, so the
            // caller's retry sees the lost connection (TC-2610) rather than
            // a second read spent asking whether the bytes are stored.
            if matches!(refused, TxError::Db(_)) {
                return Err(refused);
            }
            // A delegation already stored answers as before, even once it
            // has expired: these exact signed bytes are already registered.
            // TC-3810: a terminal-parent refusal must never be turned into
            // already-registered success (e.g. a legacy child reposted after
            // reindexing its terminal CACAO parent).
            if !renewal_lease
                && !matches!(
                    refused,
                    TxError::InvalidDelegation(
                        delegation::DelegationError::TerminalParentCannotRedelegate
                    )
                )
                && delegation::Entity::find_by_id(retained_hash)
                    .one(&self.conn)
                    .await
                    .map_err(TxError::Db)?
                    .is_some()
            {
                self.answer_stored_delegation(&delegation).await?;
                return Ok(already_registered_result(retained_hash));
            }
            return Err(refused);
        }
        // Capture expected row counts before consuming the delegation.
        let expected_ability_count = delegation.0.capabilities.len() as u64;
        let expected_parent_count = parent_hashes.len() as u64;
        let roots = delegation_guard_roots(retained_hash, &parent_hashes);
        let authz_start = Instant::now();
        let chain_guards = self.acquire_chain_guards(&roots).await;
        crate::telemetry::observe_stage(
            crate::telemetry::InvocationStage::AuthorizationGraphLoad,
            crate::telemetry::StageOutcome::from(chain_guards.is_ok()),
            authz_start.elapsed(),
        );
        let _chain_guards = chain_guards?;
        // Non-authoritative fast path: if the row is already committed before
        // we begin the transaction, skip the write entirely. Correctness does
        // not depend on this check — transact() handles the idempotent case
        // atomically via DelegationRegistration::Existing inside the txn.
        match if self.registry.is_none() {
            delegation::Entity::find_by_id(retained_hash)
                .one(&self.conn)
                .await
        } else {
            Ok(None)
        } {
            Ok(Some(_)) if !renewal_lease => {
                self.answer_stored_delegation(&delegation).await?;
                return Ok(already_registered_result(retained_hash));
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(e) => return Err(TxError::Db(e)),
        }
        match self
            .transact_verified(vec![Event::Delegation(Box::new(delegation))], verified)
            .await
        {
            Err(TxError::EpochInsert(epoch_err)) => {
                if is_pk_epoch_conflict(&epoch_err) {
                    reconcile_pk_epoch_delegation(
                        &self.conn,
                        retained_hash,
                        expected_ability_count,
                        expected_parent_count,
                    )
                    .await
                } else {
                    record_epoch_reconcile_failure(EpochReconcileReason::ClassifierMiss);
                    Err(TxError::EpochInsert(epoch_err))
                }
            }
            other => other,
        }
    }

    /// TC-3810: lock-free preflight for a batch of delegations before taking
    /// chain/space/writer locks or opening a caller-owned transaction. Tracks
    /// earlier in-memory batch parents as well as already-stored parent
    /// closures, so `[T, child_of_T]` and `[child_of_stored_T]` both fail
    /// closed with `TerminalParentCannotRedelegate` before any lock or `BEGIN`.
    pub async fn precheck_delegation_batch_verified(
        &self,
        delegations: &[Delegation],
        verified: &PreVerified,
    ) -> Result<PreVerified, TxError<B, K>> {
        let mut all_verified = verified.clone();
        let mut in_batch_terminal: HashMap<Hash, bool> = HashMap::new();
        for delegation in delegations {
            if self.is_renewal_key(&delegation.0.delegator) {
                return Err(TxError::InvalidDelegation(
                    delegation::DelegationError::UnauthorizedDelegator(
                        delegation.0.delegator.clone(),
                    ),
                ));
            }
            if !all_verified.contains(&delegation.content_hash()) {
                let checked = self.preverify_delegation(delegation).await?;
                all_verified = all_verified.union(checked);
            }
            delegation::verify_time(&delegation.0.delegation).map_err(TxError::from)?;
            let mut db_parent_ids = Vec::new();
            for parent_cid in &delegation.0.parents {
                let parent_id = Hash::from(*parent_cid);
                if let Some(&is_terminal) = in_batch_terminal.get(&parent_id) {
                    if is_terminal {
                        return Err(TxError::InvalidDelegation(
                            delegation::DelegationError::TerminalParentCannotRedelegate,
                        ));
                    }
                } else {
                    db_parent_ids.push(parent_id);
                }
            }
            if !db_parent_ids.is_empty() {
                delegation::check_parent_closure_not_terminal_readonly(
                    &self.conn,
                    &db_parent_ids,
                    self.encryption.as_ref(),
                )
                .await?;
            }
            in_batch_terminal.insert(
                delegation.content_hash(),
                matches!(
                    delegation.0.delegation_mode,
                    crate::util::DelegationMode::Terminal
                ),
            );
        }
        Ok(all_verified)
    }

    /// Atomically register control-plane roots in the ordinary delegation
    /// graph.  The policy v3 tables remain indexes; the graph rows are needed
    /// so an S0 can be admitted through the same proof resolver as every
    /// other delegation.
    pub async fn delegate_batch(
        &self,
        delegations: Vec<Delegation>,
    ) -> Result<TransactResult, TxError<B, K>> {
        let verified = self
            .precheck_delegation_batch_verified(&delegations, &PreVerified::default())
            .await?;
        self.transact_verified(
            delegations
                .into_iter()
                .map(|delegation| Event::Delegation(Box::new(delegation)))
                .collect(),
            &verified,
        )
        .await
    }

    /// Register a control-plane delegation batch inside a caller-owned SQL
    /// transaction. This is used when the ordinary graph rows and their
    /// signed-byte projection indexes must commit or roll back together.
    pub async fn delegate_batch_in_transaction(
        &self,
        tx: &DatabaseTransaction,
        delegations: Vec<Delegation>,
    ) -> Result<TransactResult, TxError<B, K>> {
        self.delegate_batch_in_transaction_verified(tx, delegations, &PreVerified::default())
            .await
    }

    /// As [`Self::delegate_batch_in_transaction`], with the signatures
    /// `verified` holds checked before `tx` opened (TC-2986).
    pub async fn delegate_batch_in_transaction_verified(
        &self,
        tx: &DatabaseTransaction,
        delegations: Vec<Delegation>,
        verified: &PreVerified,
    ) -> Result<TransactResult, TxError<B, K>> {
        self.delegate_batch_in_transaction_logged(tx, delegations, verified, self.host_log_ctx())
            .await
    }

    async fn delegate_batch_in_transaction_logged(
        &self,
        tx: &DatabaseTransaction,
        delegations: Vec<Delegation>,
        verified: &PreVerified,
        host_log: Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)>,
    ) -> Result<TransactResult, TxError<B, K>> {
        if let Some(delegation) = delegations
            .iter()
            .find(|item| self.is_renewal_key(&item.0.delegator))
        {
            return Err(TxError::InvalidDelegation(
                delegation::DelegationError::UnauthorizedDelegator(delegation.0.delegator.clone()),
            ));
        }
        let events: Vec<_> = delegations
            .into_iter()
            .map(|delegation| Event::Delegation(Box::new(delegation)))
            .collect();
        self.refuse_own_host_grants(&events).await?;
        let registry_spaces = self.registry_registration_spaces(&events).await?;
        transact_verified_with_witnesses(
            tx,
            &self.storage,
            &self.secrets,
            self.renewal_identity.as_ref(),
            events,
            self.encryption.as_ref(),
            None,
            &[],
            self.delegated_sql_caveats,
            self.named_keys,
            self.space_purge_fence.as_deref(),
            verified,
            registry_spaces.as_ref(),
            host_log,
            &self.witness_audiences,
            Some(&self.local_principals()),
        )
        .await
    }

    /// Check `delegation`'s signature outside any transaction (TC-2986), for
    /// [`Self::delegate_batch_in_transaction_verified`].
    pub async fn preverify_delegation(
        &self,
        delegation: &Delegation,
    ) -> Result<PreVerified, TxError<B, K>> {
        PreVerified::delegation(&self.conn, delegation, self.encryption.as_ref()).await
    }

    /// Whether `did` is one of this node's own keys: its identity, its
    /// renewer, or the host key of one of `spaces`.
    async fn is_own_did(
        &self,
        did: &str,
        spaces: impl Iterator<Item = &SpaceId>,
    ) -> Result<bool, DbErr> {
        self.local_principals().matches(did, spaces).await
    }

    /// Whether `invocation` acts in `space` with one of this node's own keys:
    /// one signed it, or issued or received a delegation in its chain. A chain
    /// that is not complete here counts as one.
    pub async fn acts_with_own_key(
        &self,
        invocation: &crate::util::InvocationInfo,
        space: &SpaceId,
    ) -> Result<bool, DbErr> {
        if self
            .is_own_did(&invocation.invoker, std::iter::once(space))
            .await?
        {
            return Ok(true);
        }
        if invocation.parents.is_empty() {
            return Ok(false);
        }
        let proofs: Vec<Hash> = invocation.parents.iter().copied().map(Hash::from).collect();
        let graph = match invocation_authorization_graph(
            &self.conn,
            &proofs,
            self.renewal_identity.as_ref(),
            OffsetDateTime::now_utc(),
            self.encryption.as_ref(),
        )
        .await
        {
            Ok(graph) => graph,
            Err(invocation::Error::Db(error)) => return Err(error),
            Err(invocation::Error::InvalidInvocation(_)) => return Ok(true),
        };
        for id in proofs.iter().flat_map(|proof| graph.chain_ids_from(proof)) {
            let Some(link) = graph.delegation(&id) else {
                return Ok(true);
            };
            for did in [&link.delegator, &link.delegatee] {
                if self.is_own_did(did, std::iter::once(space)).await? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// [`Self::is_own_did`] for who signed a request: a host key is looked for
    /// in the spaces the request `named` and in those that granted hosting to
    /// it.
    pub async fn is_own_principal(
        &self,
        did: &str,
        named: impl Iterator<Item = &SpaceId>,
    ) -> Result<bool, DbErr> {
        self.local_principals()
            .contains(&self.conn, did, named)
            .await
    }

    /// [`Self::is_own_principal`] for a request about one stored `grant`,
    /// which names the spaces.
    async fn is_own_party(&self, did: &str, grant: Hash) -> Result<bool, DbErr> {
        self.local_principals()
            .is_party(&self.conn, did, grant)
            .await
    }

    /// Keep retire rows to session keys. Called at start, before anything is
    /// served.
    pub async fn clear_own_retires(&self) -> Result<u64, DbErr> {
        use crate::models::session_retire;
        let _writer = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let dids = || {
            session_retire::Entity::find()
                .select_only()
                .column(session_retire::Column::Did)
        };
        let retired: Vec<String> = dids().into_tuple().all(&self.conn).await?;
        if retired.is_empty() {
            return Ok(0);
        }
        let granted: Vec<(String, Resource)> = abilities::Entity::find()
            .inner_join(delegation::Entity)
            .filter(delegation::Column::Delegatee.in_subquery(dids().into_query()))
            .select_only()
            .column(delegation::Column::Delegatee)
            .column(abilities::Column::Resource)
            .distinct()
            .into_tuple()
            .all(&self.conn)
            .await?;
        let mut spaces: HashMap<&str, HashSet<&SpaceId>> = HashMap::new();
        for (did, resource) in &granted {
            if let Some(space) = resource.space() {
                spaces.entry(did).or_default().insert(space);
            }
        }
        let mut cleared = 0;
        for did in &retired {
            let spaces = spaces.get(did.as_str()).into_iter().flatten().copied();
            if self.is_own_did(did, spaces).await? {
                cleared += session_retire::Entity::delete_by_id(did.clone())
                    .exec(&self.conn)
                    .await?
                    .rows_affected;
            }
        }
        Ok(cleared)
    }

    /// TC-3443: retire the session key `did` (a bare `did:key`) for `ttl`.
    ///
    /// `carried` are root delegations to the key that the client holds and
    /// sends with its sign-out, so that a root this node has not stored yet
    /// cannot be posted later to bring the key back. There is no side door:
    /// each is admitted exactly as `POST /delegate` admits one (signature,
    /// pool-side precheck, chain guards, then `delegation::process_with`
    /// inside the transaction), and one already stored is fine as it is.
    /// Every carried delegation must be to `did`, or the whole request is
    /// refused, so one key cannot seed rows for another.
    ///
    /// The carried roots are stored inside the retire's own write
    /// transaction, before the retire reads what the key holds, so the
    /// retire counts them. If any is refused, or anything fails, nothing is
    /// written. A repeat call keeps the first retire time.
    ///
    /// A carried root that has expired is skipped (it can never be posted)
    /// and its index reported. One not valid yet is not stored (`/delegate`
    /// would refuse it too) but is covered: its signature and issuer's
    /// standing are checked as for any other, and the retire lasts at least
    /// until it expires, so posting it later finds the key retired.
    ///
    /// Locks are taken as `transact_verified` takes them: chain guards, the
    /// in-process space sequence guards, the SQLite writer lock, then, inside
    /// the transaction, the PostgreSQL space sequence locks, then the key's
    /// retire lock, then (in `retire_in`) its originals' renewal locks.
    /// `/delegate` takes a space's sequence lock before a delegatee's lock
    /// too, so the two never wait on each other in a cycle.
    pub async fn retire_session(
        &self,
        did: &str,
        ttl: time::Duration,
        carried: Vec<Delegation>,
    ) -> Result<
        crate::models::session_retire::RetireOutcome,
        crate::models::session_retire::SessionRetireError,
    >
    where
        B::Error: std::fmt::Display,
        K::Error: std::fmt::Display,
    {
        use crate::models::session_retire::{self, SessionRetireError};
        if carried.len() > session_retire::MAX_CARRIED_DELEGATIONS {
            return Err(SessionRetireError::Invalid(format!(
                "at most {} delegations may be carried",
                session_retire::MAX_CARRIED_DELEGATIONS
            )));
        }
        if let Some(index) = carried
            .iter()
            .position(|delegation| delegation.0.delegate != did)
        {
            return Err(SessionRetireError::Invalid(format!(
                "delegation {index}: its delegatee is not the retiring key"
            )));
        }
        let carried_spaces: Vec<SpaceId> = carried
            .iter()
            .flat_map(|delegation| delegation.0.spaces().cloned())
            .collect();
        // As `delegate_verified`, before any lock: the signature, then, for
        // one not already stored, its time window and issuer's standing.
        let now = OffsetDateTime::now_utc();
        let mut verified = PreVerified::default();
        let mut to_store = Vec::new();
        let mut pending_end = None;
        let mut skipped = Vec::new();
        let mut seen = HashSet::new();
        for (index, delegation) in carried.into_iter().enumerate() {
            let hash = delegation.content_hash();
            if !seen.insert(hash) {
                continue;
            }
            if delegation.0.expiry.is_some_and(|expiry| expiry <= now) {
                skipped.push(index);
                continue;
            }
            let refused =
                |error: TxError<B, K>| carried_refusal(format!("delegation {index}"), error);
            let checked = self
                .preverify_delegation(&delegation)
                .await
                .map_err(refused)?;
            verified = verified.union(checked);
            if delegation::Entity::find_by_id(hash)
                .one(&self.conn)
                .await?
                .is_some()
            {
                continue;
            }
            // As `delegate_batch_in_transaction_verified`.
            if self.is_renewal_key(&delegation.0.delegator) {
                return Err(refused(TxError::InvalidDelegation(
                    delegation::DelegationError::UnauthorizedDelegator(
                        delegation.0.delegator.clone(),
                    ),
                )));
            }
            let renewer_did = self
                .renewal_identity
                .as_ref()
                .map(|identity| identity.renewer_did.as_str());
            if delegation::verify_time(&delegation.0.delegation).is_err() {
                revocation::refuse_local_control_grant(
                    &self.conn,
                    &delegation.0,
                    &self.local_principals(),
                )
                .await
                .map_err(|error| refused(TxError::from(error)))?;
                // Not valid yet: every check but the time window, then
                // cover it without storing it.
                delegation::precheck_standing_with_witnesses(
                    &self.conn,
                    &delegation,
                    self.delegated_sql_caveats,
                    self.named_keys,
                    renewer_did,
                    self.encryption.as_ref(),
                    &self.witness_audiences,
                )
                .await
                .map_err(|error| refused(TxError::from(error)))?;
                let end = session_retire::covering(delegation.0.expiry);
                pending_end = pending_end.max(Some(end));
                continue;
            }
            // TC-1500: `check_holder` runs in `delegation::precheck` (via
            // `check_capability_rules`) and again in `process_with` below, as
            // for every other new delegation.
            delegation::precheck_with_witnesses(
                &self.conn,
                &delegation,
                self.delegated_sql_caveats,
                self.named_keys,
                renewer_did,
                self.encryption.as_ref(),
                &self.witness_audiences,
            )
            .await
            .map_err(|error| refused(TxError::from(error)))?;
            to_store.push((index, delegation));
        }
        let mut roots = Vec::new();
        for (_, delegation) in &to_store {
            let parents: Vec<Hash> = delegation
                .0
                .parents
                .iter()
                .copied()
                .map(Hash::from)
                .collect();
            roots.extend(delegation_guard_roots(delegation.content_hash(), &parents));
        }
        roots.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
        roots.dedup();
        let (indexes, events): (Vec<usize>, Vec<Event>) = to_store
            .into_iter()
            .map(|(index, delegation)| (index, Event::Delegation(Box::new(delegation))))
            .unzip();
        self.refuse_own_host_grants(&events)
            .await
            .map_err(|error| carried_refusal("delegations".to_owned(), error))?;
        let registry_spaces =
            self.registry_registration_spaces(&events)
                .await
                .map_err(|error| {
                    carried_refusal("delegations".to_owned(), TxError::<B, K>::from(error))
                })?;
        let spaces = sequence_spaces(&self.conn, &events).await?;
        let _chain_guards = self
            .acquire_chain_guards(&roots)
            .await
            .map_err(|error| carried_refusal("delegations".to_owned(), error))?;
        let _sequence_guards = self.acquire_space_sequence_guards(&spaces).await;
        let _delegatee_guards = self
            .acquire_delegatee_guards(std::iter::once(did).chain(delegation_delegatees(&events)))
            .await;
        let _writer = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = self.begin_graph_transaction().await?;
        // The space sequence locks `transact_verified` would take, first,
        // then the key's own lock; the stores below take no lock again.
        let events: Vec<(Hash, Event)> = events
            .into_iter()
            .map(|event| (event.hash(), event))
            .collect();
        let held: Vec<SpaceId> = event_spaces(&tx, &events)
            .await?
            .into_keys()
            .filter(|space| {
                registry_spaces
                    .as_ref()
                    .is_none_or(|served| served.contains(space))
            })
            .collect();
        crate::kv_sync::lock_space_sequences_not_held(&tx, held.iter(), &[]).await?;
        session_retire::lock_did(&tx, did).await?;
        // The key's lock keeps the grants read here all it holds.
        let granted: Vec<Resource> = abilities::Entity::find()
            .inner_join(delegation::Entity)
            .filter(delegation::Column::Delegatee.eq(did))
            .select_only()
            .column(abilities::Column::Resource)
            .distinct()
            .into_tuple()
            .all(&tx)
            .await?;
        let spaces = granted.iter().filter_map(|resource| resource.space());
        if self.is_own_did(did, spaces.chain(&carried_spaces)).await? {
            return Err(SessionRetireError::Invalid(
                "the issuer is not a session key".to_owned(),
            ));
        }
        for (index, (_, event)) in indexes.into_iter().zip(events) {
            transact_verified_with_witnesses(
                &tx,
                &self.storage,
                &self.secrets,
                self.renewal_identity.as_ref(),
                vec![event],
                self.encryption.as_ref(),
                None,
                &held,
                self.delegated_sql_caveats,
                self.named_keys,
                self.space_purge_fence.as_deref(),
                &verified,
                registry_spaces.as_ref(),
                self.host_log_ctx(),
                &self.witness_audiences,
                Some(&self.local_principals()),
            )
            .await
            .map_err(|error| carried_refusal(format!("delegation {index}"), error))?;
        }
        let mut outcome =
            session_retire::retire_in(&tx, did, session_retire::stored_now(), ttl, pending_end)
                .await?;
        tx.commit().await?;
        outcome.skipped = skipped;
        Ok(outcome)
    }

    pub async fn revoke(&self, revocation: Revocation) -> Result<TransactResult, TxError<B, K>> {
        // TC-2986: the signature is checked before any lock.
        let verified = PreVerified::revocation(&revocation).await?;
        // TC-3000: and its time window, target and revoker, on the pool, so a
        // stranger's or an expired revocation takes no lock.
        revocation::precheck(&self.conn, &revocation, &self.local_principals()).await?;
        let mut roots = vec![Hash::from(revocation.0.revoked)];
        roots.extend(revocation.0.parents.iter().copied().map(Hash::from));
        let revocation_start = Instant::now();
        let chain_guards = self.acquire_chain_guards(&roots).await;
        crate::telemetry::observe_stage(
            crate::telemetry::InvocationStage::RevocationWork,
            crate::telemetry::StageOutcome::from(chain_guards.is_ok()),
            revocation_start.elapsed(),
        );
        let _chain_guards = chain_guards?;
        self.transact_verified(vec![Event::Revocation(Box::new(revocation))], &verified)
            .await
    }

    pub async fn delegation_status(
        &self,
        target: Hash,
        invoker: &str,
        proofs: &[tinycloud_auth::authorization::Cid],
    ) -> Result<Option<DelegationStatus>, TxError<B, K>>
    where
        K: Secrets,
    {
        if proofs.len() > 1 {
            return Ok(None);
        }
        let Some(delegation) = revocation::target_for_cid(&self.conn, target).await? else {
            return Ok(None);
        };
        let mut roots = vec![target];
        if delegation.id != target {
            roots.push(delegation.id);
        }
        roots.extend(proofs.iter().copied().map(Hash::from));
        let _chain_guards = match self.acquire_chain_guards(&roots).await {
            Ok(guards) => guards,
            Err(TxError::ChainTraversalLimitExceeded) => {
                return Ok(Some(DelegationStatus::Unavailable));
            }
            Err(error) => return Err(error),
        };

        self.delegation_status_on(
            &self.conn,
            target,
            invoker,
            proofs,
            OffsetDateTime::now_utc().unix_timestamp(),
        )
        .await
    }

    /// Read every status response field from one database snapshot.
    pub async fn delegation_status_snapshot(
        &self,
        target: Hash,
        invoker: &str,
        proofs: &[tinycloud_auth::authorization::Cid],
        verifier_now: i64,
    ) -> Result<Option<DelegationStatusSnapshot>, TxError<B, K>> {
        self.delegation_status_snapshot_inner(
            target,
            invoker,
            proofs,
            verifier_now,
            std::future::ready(()),
        )
        .await
    }

    async fn delegation_status_snapshot_inner(
        &self,
        target: Hash,
        invoker: &str,
        proofs: &[tinycloud_auth::authorization::Cid],
        verifier_now: i64,
        after_expiry: impl std::future::Future<Output = ()> + Send,
    ) -> Result<Option<DelegationStatusSnapshot>, TxError<B, K>> {
        if proofs.len() > 1 {
            return Ok(None);
        }
        // Keep chain-lock acquisition before opening the read transaction.
        let Some(delegation) = revocation::target_for_cid(&self.conn, target).await? else {
            return Ok(None);
        };
        if self.is_own_party(invoker, delegation.id).await? {
            return Ok(None);
        }
        let mut roots = vec![target];
        if delegation.id != target {
            roots.push(delegation.id);
        }
        roots.extend(proofs.iter().copied().map(Hash::from));
        let _chain_guards = match self.acquire_chain_guards(&roots).await {
            Ok(guards) => guards,
            Err(TxError::ChainTraversalLimitExceeded) => Vec::new(),
            Err(error) => return Err(error),
        };

        let tx = match self.conn.get_database_backend() {
            DbBackend::Postgres => {
                self.conn
                    .begin_with_config(
                        Some(sea_orm::IsolationLevel::RepeatableRead),
                        Some(sea_orm::AccessMode::ReadOnly),
                    )
                    .await?
            }
            _ => self.conn.begin().await?,
        };
        let Some(status) = self
            .delegation_status_on(&tx, target, invoker, proofs, verifier_now)
            .await?
        else {
            tx.commit().await?;
            return Ok(None);
        };
        let (_, expiry) = self.delegation_window_on(&tx, target, verifier_now).await?;
        after_expiry.await;
        let history = crate::renewal::renewal_history(
            &tx,
            &target.to_cid(0x55).to_string(),
            invoker,
            proofs,
            self.encryption.as_ref(),
        )
        .await
        .map_err(|error| match error {
            crate::renewal::RenewalStoreError::Unauthorized => TxError::RenewalHistoryUnauthorized,
            error => TxError::Renewal(error),
        })?;
        tx.commit().await?;
        Ok(Some((status, expiry, history)))
    }

    /// Lock-free, single-query delegation-mode check for proof-bearing control
    /// requests such as `/delegation/status` (TC-3810): refuses if any cited
    /// leaf is `invalid` or any strict ancestor is `terminal`/`invalid`.
    pub async fn preflight_proof_modes(
        &self,
        parents: &[tinycloud_auth::authorization::Cid],
    ) -> Result<(), invocation::Error> {
        invocation::preflight_terminal_ancestors(&self.conn, parents, self.encryption.as_ref())
            .await
    }

    async fn delegation_status_on<D: ConnectionTrait>(
        &self,
        conn: &D,
        target: Hash,
        invoker: &str,
        proofs: &[tinycloud_auth::authorization::Cid],
        verifier_now: i64,
    ) -> Result<Option<DelegationStatus>, TxError<B, K>> {
        if proofs.len() > 1 {
            return Ok(None);
        }
        // A canonical CID may name a historical stored row; the requested CID
        // keeps its own authority scope, the stored row supplies the grant.
        let Some(delegation) = revocation::target_for_cid(conn, target).await? else {
            return Ok(None);
        };
        let abilities = abilities::Entity::find()
            .filter(abilities::Column::Delegation.eq(delegation.id))
            .all(conn)
            .await?;

        let authorized = match revocation::control_proof_decision_with_encryption(
            conn,
            invoker,
            proofs,
            revocation::ControlAction::Status,
            &target,
            self.encryption.as_ref(),
        )
        .await?
        {
            revocation::ControlProofDecision::DirectSigner(principal) => {
                revocation::ControlAction::Status.party_may_act(&delegation, &principal)
                    || abilities
                        .iter()
                        .any(|ability| ability.resource.owned_by(&principal))
            }
            revocation::ControlProofDecision::Scoped(control) => {
                control.authorizes_target(&target, &delegation, &abilities)
            }
            revocation::ControlProofDecision::Ungranted
            | revocation::ControlProofDecision::Denied => false,
        };
        if !authorized {
            return Ok(None);
        }

        // One read joins the generic revocation table (with its CID aliases)
        // and `policy_v3_root` over the target and its whole ancestor chain.
        match revocation::chain_revoked(conn, &target, &delegation.id).await {
            Ok(true) => return Ok(Some(DelegationStatus::Revoked)),
            Ok(false) => {}
            Err(revocation::ChainTraversalError::LimitExceeded) => {
                return Ok(Some(DelegationStatus::Unavailable));
            }
            Err(revocation::ChainTraversalError::Db(error)) => return Err(error.into()),
        }

        let now = OffsetDateTime::from_unix_timestamp(verifier_now)
            .map_err(|error| DbErr::Custom(error.to_string()))?;
        let (latest_start, effective_expiry) = self
            .delegation_window_on(conn, target, now.unix_timestamp())
            .await?;
        match effective_expiry {
            Some(end) if now.unix_timestamp() >= end => {
                return Ok(Some(DelegationStatus::Expired));
            }
            Some(_) => {}
            None => return Ok(Some(DelegationStatus::Unavailable)),
        }
        if latest_start.is_some_and(|start| now < start) {
            return Ok(Some(DelegationStatus::Unavailable));
        }
        Ok(Some(DelegationStatus::Active))
    }

    /// Check if `space` is locally known in the `space` table.
    pub async fn is_space_hosted(&self, space: &SpaceId) -> Result<bool, DbErr> {
        Ok(space::Entity::find_by_id(SpaceIdWrap(space.clone()))
            .one(&self.conn)
            .await?
            .is_some())
    }

    /// Bytes of a signed delegation or revocation for replication, read
    /// from its table (decrypting a sealed delegation) and checked against
    /// its content hash. `Ok(None)` when no such object is stored.
    pub async fn load_auth_object_bytes(
        &self,
        auth_kind: &str,
        id: Hash,
    ) -> Result<Option<Vec<u8>>, DbErr> {
        let bytes = match auth_kind {
            "delegation" => {
                let Some(row) = delegation::Entity::find_by_id(id).one(&self.conn).await? else {
                    return Ok(None);
                };
                crate::encryption::maybe_decrypt(
                    self.encryption.as_ref(),
                    &row.serialization,
                    crate::encryption::RowBinding::new(
                        "delegation",
                        "serialization",
                        &[&Vec::<u8>::from(id)],
                    ),
                    row.serialization_format,
                )
                .map_err(|e| DbErr::Custom(format!("delegation decode failed: {e}")))?
            }
            "revocation" => {
                let Some(row) = revocation::Entity::find_by_id(id).one(&self.conn).await? else {
                    return Ok(None);
                };
                row.serialization
            }
            _ => return Ok(None),
        };
        if crate::hash::hash(&bytes) != id {
            return Err(DbErr::Custom(format!(
                "stored {auth_kind} does not match its content hash"
            )));
        }
        Ok(Some(bytes))
    }

    async fn blob_generation(&self, space: &SpaceId, hash: &Hash) -> Result<i64, DbErr> {
        Ok(
            if let Some(cur) = current_kv::Entity::find()
                .filter(current_kv::Column::Space.eq(SpaceIdWrap(space.clone())))
                .filter(current_kv::Column::Value.eq(*hash))
                .one(&self.conn)
                .await?
            {
                cur.generation
            } else if let Some(w) = kv_write::Entity::find()
                .filter(kv_write::Column::Space.eq(SpaceIdWrap(space.clone())))
                .filter(kv_write::Column::Value.eq(*hash))
                .order_by_desc(kv_write::Column::Seq)
                .one(&self.conn)
                .await?
            {
                w.generation
            } else {
                0
            },
        )
    }

    /// Open a blob for streaming by content hash for `space`. The returned
    /// [`Content`] carries the stored length.
    pub async fn read_blob(
        &self,
        space: &SpaceId,
        hash: &Hash,
    ) -> Result<Option<Content<B::Readable>>, TxError<B, K>>
    where
        B: ImmutableReadStore,
    {
        let generation = self.blob_generation(space, hash).await?;
        self.storage
            .read(space, hash, generation)
            .await
            .map_err(|e| TxError::Db(DbErr::Custom(format!("blob read failed: {e}"))))
    }

    /// Read raw blob bytes by content hash for `space` from the block store.
    pub async fn read_blob_vec(
        &self,
        space: &SpaceId,
        hash: &Hash,
    ) -> Result<Option<Vec<u8>>, TxError<B, K>>
    where
        B: ImmutableReadStore,
    {
        let generation = self.blob_generation(space, hash).await?;
        self.storage
            .read_to_vec(space, hash, generation)
            .await
            .map_err(|e| TxError::Db(DbErr::Custom(format!("blob read failed: {e}"))))
    }

    /// Persist raw bytes into the space's immutable block store at generation 0.
    pub async fn persist_blob_bytes<S>(
        &self,
        staging: &S,
        space: &SpaceId,
        bytes: &[u8],
    ) -> Result<Hash, TxStoreError<B, S, K>>
    where
        B: ImmutableReadStore + ImmutableWriteStore<S> + StorageSetup,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        use futures::io::AsyncWriteExt as _;
        self.storage
            .create(space)
            .await
            .map_err(|e| TxStoreError::Tx(TxError::StoreSetup(e)))?;
        // Same ordering as `invoke`: a store that seals blocks at rest sets up
        // the space's data key before the upload.
        if self.storage.prepares() {
            ImmutableWriteStore::<S>::prepare_write(&self.storage, space)
                .await
                .map_err(TxStoreError::StoreWrite)?;
        }
        let mut stage = staging
            .stage(space)
            .await
            .map_err(|e| TxStoreError::Io(std::io::Error::other(e.to_string())))?;
        stage.write_all(bytes).await.map_err(TxStoreError::Io)?;
        stage.close().await.map_err(TxStoreError::Io)?;
        self.storage
            .persist(space, stage, 0)
            .await
            .map_err(TxStoreError::StoreWrite)
    }

    /// Whether `did` names a key this node derives itself for hosting
    /// `space`: its own identity or the space's host key.
    pub async fn is_own_host_key(&self, space: &SpaceId, did: &str) -> Result<bool, K::Error> {
        let identity = self.host_signer.verifying_key_bytes();
        crate::host_grant::is_own_key(&self.secrets, identity, did, std::iter::once(space)).await
    }

    /// Check whether `peer_did` currently holds an active, unrevoked `tinycloud.space/host`
    /// delegation for `space`.
    pub async fn has_active_host_delegation(
        &self,
        space: &SpaceId,
        peer_did: &str,
    ) -> Result<bool, DbErr> {
        let now = OffsetDateTime::now_utc();
        let own_keys = crate::host_grant::OwnHostKeys::derive(
            &self.secrets,
            space,
            self.host_signer.verifying_key_bytes(),
        )
        .await
        .map_err(|error| DbErr::Custom(format!("host key of the space: {error}")))?;
        for id in crate::host_grant::candidates(
            &self.conn,
            self.encryption.as_ref(),
            self.renewal_identity.as_ref(),
            space,
            &own_keys,
            peer_did,
            now,
        )
        .await?
        {
            if crate::host_grant::authorizes_host(
                &self.conn,
                self.encryption.as_ref(),
                self.renewal_identity.as_ref(),
                space,
                &own_keys,
                peer_did,
                id,
                now,
            )
            .await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Apply a raw signed delegation pulled from a replication peer without
    /// re-originating a local `auth` log entry.
    pub async fn apply_replicated_delegation(
        &self,
        raw_bytes: &[u8],
    ) -> Result<TransactResult, TxError<B, K>>
    where
        B: StorageSetup,
    {
        let parsed = tinycloud_auth::authorization::TinyCloudDelegation::from_bytes(raw_bytes)?;
        let info = DelegationInfo::try_from(parsed)
            .map_err(|e| TxError::InvalidReplicatedObject(format!("delegation payload: {e}")))?;
        // A compute binding root is stored like any delegation: its profile
        // fact is indexed, so it is refused as a parent or proof on this host
        // as on the host it was bound on.
        // What this node signs itself, such as a policy session, it stores
        // when it signs it. A stored copy of a peer's entry is not logged
        // again, so none comes back from there.
        let identity = self.host_signer.verifying_key_bytes();
        if !crate::host_grant::may_replicate(&info)
            || crate::host_grant::is_own_key(
                &self.secrets,
                identity,
                &info.delegator,
                info.spaces(),
            )
            .await
            .map_err(TxError::Secrets)?
        {
            return Err(delegation::DelegationError::UnauthorizedDelegator(info.delegator).into());
        }
        let delegation = Delegation::from_raw_bytes(info, raw_bytes.to_vec());
        let verified = PreVerified::replicated_delegation(&delegation).await?;
        let result = self
            .transact_verified_with_host_log(
                vec![Event::Delegation(Box::new(delegation))],
                &verified,
                false,
            )
            .await;
        if let Err(TxError::InvalidDelegation(
            delegation::DelegationError::Revoked(_)
            | delegation::DelegationError::ParentRevoked(_)
            | delegation::DelegationError::AncestorRevoked { .. },
        )) = &result
        {
            // Revoked, or below a revoked delegation: these bytes are never
            // stored, so a revocation kept for them never applies.
            self.forget_pending_revocations(raw_bytes).await;
        }
        result
    }

    /// Delete the revocations kept for the delegation `raw_bytes`, which was
    /// refused for good. Best effort: a failure leaves them to the age limit.
    async fn forget_pending_revocations(&self, raw_bytes: &[u8]) {
        let Ok((canonical, _)) =
            crate::models::delegation_cid_alias::canonical_and_twin_hash(raw_bytes)
        else {
            return;
        };
        let ids = [crate::hash::hash(raw_bytes), canonical];
        let _writer = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        match pending_revocation::forget(&self.conn, &ids).await {
            Ok(removed) => crate::telemetry::observe_pending_revocations(
                crate::telemetry::PendingRevocationOutcome::TargetRefused,
                removed,
            ),
            Err(err) => tracing::info!(%err, "kept revocations of a refused delegation stay"),
        }
    }

    /// Delete the revocations kept before `cutoff`, or all of them when
    /// `cutoff` is `None`, and return how many are kept afterwards. Sets
    /// `tinycloud_replication_pending_revocations`.
    pub async fn prune_pending_revocations(
        &self,
        cutoff: Option<OffsetDateTime>,
    ) -> Result<PendingRevocationPrune, DbErr> {
        let _writer = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let removed = pending_revocation::prune(&self.conn, cutoff).await?;
        let remaining = pending_revocation::count(&self.conn).await?;
        crate::telemetry::observe_pending_revocations(
            crate::telemetry::PendingRevocationOutcome::Expired,
            removed,
        );
        crate::telemetry::set_pending_revocations(remaining);
        Ok(PendingRevocationPrune { removed, remaining })
    }

    /// Apply a raw signed revocation pulled from a replication peer without
    /// re-originating a local `auth` log entry.
    ///
    /// A revocation whose target delegation (or the control grant it cites as
    /// proof) is not stored yet is kept in `pending_revocation` and applied
    /// when that delegation is stored ([`ReplicatedRevocation::Kept`]). Its
    /// signature is checked first; whether its revoker may revoke the target
    /// is checked when the target is stored.
    pub async fn apply_replicated_revocation(
        &self,
        raw_bytes: &[u8],
    ) -> Result<ReplicatedRevocation, TxError<B, K>>
    where
        B: StorageSetup,
    {
        let parsed = tinycloud_auth::authorization::TinyCloudRevocation::from_bytes(raw_bytes)?;
        let info = crate::util::RevocationInfo::try_from(parsed)
            .map_err(|e| TxError::InvalidReplicatedObject(format!("revocation payload: {e}")))?;
        if self
            .is_own_principal(&info.revoker, std::iter::empty())
            .await?
        {
            return Err(revocation::RevocationError::OwnKey(info.revoker).into());
        }
        let revocation = Revocation::from_raw_bytes(info, raw_bytes.to_vec());
        let verified = PreVerified::replicated_revocation(&revocation).await?;
        let kept = Revocation::from_raw_bytes(revocation.0.clone(), raw_bytes.to_vec());
        match self
            .transact_verified_with_host_log(
                vec![Event::Revocation(Box::new(revocation))],
                &verified,
                false,
            )
            .await
        {
            Ok(result) => Ok(ReplicatedRevocation::Applied(result)),
            Err(
                error @ TxError::InvalidRevocation(
                    revocation::RevocationError::MissingParents
                    | revocation::RevocationError::UnauthorizedRevoker(_),
                ),
            ) if self.keep_pending_revocations => {
                use crate::telemetry::{observe_pending_revocations, PendingRevocationOutcome};
                match self.keep_pending_revocation(&kept).await? {
                    pending_revocation::Keep::Kept { pending } => {
                        observe_pending_revocations(PendingRevocationOutcome::Kept, 1);
                        crate::telemetry::set_pending_revocations(pending);
                        Ok(ReplicatedRevocation::Kept { pending })
                    }
                    pending_revocation::Keep::NotAwaiting
                    | pending_revocation::Keep::Unsupported => Err(error),
                    pending_revocation::Keep::Full => {
                        observe_pending_revocations(PendingRevocationOutcome::Full, 1);
                        Err(TxError::PendingRevocationsFull)
                    }
                    pending_revocation::Keep::FullForDelegation => {
                        observe_pending_revocations(PendingRevocationOutcome::FullForDelegation, 1);
                        Err(TxError::PendingRevocationsFull)
                    }
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Keep a signature-checked revocation until the delegation it waits for
    /// is stored, in its own write transaction.
    async fn keep_pending_revocation(
        &self,
        revocation: &Revocation,
    ) -> Result<pending_revocation::Keep, DbErr> {
        let _writer = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = self.begin_graph_transaction().await?;
        let kept = pending_revocation::keep(&tx, revocation, OffsetDateTime::now_utc()).await?;
        tx.commit().await?;
        Ok(kept)
    }

    /// Apply a replicated KV entry under HLC drift bounds and `(l, c, h)` LWW ordering.
    /// A stored row without a stamp takes part with [`stored_kv_stamp`].
    pub async fn apply_replicated_kv_entry(
        &self,
        entry: crate::host_log::ReplicatedKvEntry,
    ) -> Result<crate::host_log::ApplyOutcome, TxError<B, K>>
    where
        B: StorageSetup,
    {
        self.apply_replicated_kv_entry_at(entry, crate::hlc::now_ms())
            .await
    }

    /// Deterministic wall-clock variant of [`Self::apply_replicated_kv_entry`].
    pub async fn apply_replicated_kv_entry_at(
        &self,
        entry: crate::host_log::ReplicatedKvEntry,
        now_ms: i64,
    ) -> Result<crate::host_log::ApplyOutcome, TxError<B, K>>
    where
        B: StorageSetup,
    {
        use crate::host_log::{
            append_host_log_entry, replicated_epoch_hash, ApplyOutcome, HoldLogPayload,
            ReplicatedKvOp, HOST_LOG_KIND_HOLD,
        };
        use sha2::{Digest as _, Sha256};

        let (db_l, db_c, db_h) = entry.stamp.to_db_tuple()?;
        if entry.stamp.l > now_ms.saturating_add(crate::hlc::MAX_FUTURE_DRIFT_MS) {
            return Ok(ApplyOutcome::DeferredClockAhead);
        }

        let _kv_object_guards = self
            .acquire_kv_object_guards(&[(entry.space.clone(), entry.key.clone())])
            .await;
        let _sequence_guards = self
            .acquire_space_sequence_guards(std::slice::from_ref(&entry.space))
            .await;
        let _writer = match &self.writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = self.begin_graph_transaction().await?;
        crate::kv_sync::lock_space_sequences(&tx, std::slice::from_ref(&entry.space)).await?;
        // A purged space stays purged: its fence refuses the entry before
        // anything below could create the space, its store or its keys.
        space_purge::lock_replicated::<B, K>(&tx, self.space_purge_fence.as_deref(), &entry.space)
            .await?;

        let space_wrap = SpaceIdWrap(entry.space.clone());
        let space_created = space::Entity::find_by_id(space_wrap.clone())
            .one(&tx)
            .await?
            .is_none();
        if space_created {
            let _ = space::Entity::insert(space::ActiveModel::from(space::Model {
                id: space_wrap.clone(),
            }))
            .on_conflict(
                OnConflict::column(space::Column::Id)
                    .do_nothing()
                    .to_owned(),
            )
            .exec(&tx)
            .await;
            self.storage
                .create(&entry.space)
                .await
                .map_err(TxError::StoreSetup)?;
            self.secrets
                .save_keypair(&entry.space)
                .await
                .map_err(TxError::Secrets)?;
        }

        match &entry.op {
            ReplicatedKvOp::Put { .. } => {
                if kv_write::Entity::find_by_id((
                    space_wrap.clone(),
                    crate::types::Path(entry.key.clone()),
                    entry.invocation_hash,
                ))
                .one(&tx)
                .await?
                .is_some()
                {
                    return Ok(ApplyOutcome::AlreadyApplied);
                }
            }
            ReplicatedKvOp::Delete => {
                let already_del_row =
                    kv_delete::Entity::find_by_id((entry.invocation_hash, space_wrap.clone()))
                        .one(&tx)
                        .await?
                        .is_some();
                let already_current_tombstone = current_kv::Entity::find_by_id((
                    space_wrap.clone(),
                    crate::types::Path(entry.key.clone()),
                ))
                .one(&tx)
                .await?
                .is_some_and(|row| row.deleted && row.invocation == entry.invocation_hash);
                if already_del_row || already_current_tombstone {
                    return Ok(ApplyOutcome::AlreadyApplied);
                }
            }
        }

        crate::space_purge_records::operation_actors(&tx, &[&entry.invoker]).await?;
        match invocation::Entity::insert(invocation::ActiveModel::from(invocation::Model {
            id: entry.invocation_hash,
            invoker: entry.invoker.clone(),
            issued_at: entry.issued_at,
            facts: None,
            serialization: entry.origin_entry_hash.to_vec(),
            serialization_format: invocation::SERIALIZATION_FORMAT_REPLICATED,
        }))
        .on_conflict(
            OnConflict::column(invocation::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(&tx)
        .await
        {
            Ok(_) | Err(DbErr::RecordNotInserted) => {}
            Err(e) => return Err(e.into()),
        }

        let existing = current_kv::Entity::find_by_id((
            space_wrap.clone(),
            crate::types::Path(entry.key.clone()),
        ))
        .one(&tx)
        .await?;
        let won_lww = match &existing {
            Some(row) => entry.stamp > stored_kv_stamp(&tx, row).await?,
            None => true,
        };

        let (write_seq, write_epoch) = if won_lww {
            let (mut max_seqs, mut heads) =
                crate::epoch_head::read(&tx, std::slice::from_ref(&space_wrap)).await?;
            let seq = max_seqs.remove(&entry.space).unwrap_or(0);
            let parents = heads.parents.remove(&entry.space).unwrap_or_default();
            let epoch =
                replicated_epoch_hash(&entry.space, &entry.origin_entry_hash, seq, &parents)
                    .map_err(|e| TxError::Db(DbErr::Custom(e)))?;
            epoch::Entity::insert(epoch::ActiveModel::from(epoch::Model {
                seq,
                id: epoch,
                space: space_wrap.clone(),
            }))
            .exec(&tx)
            .await?;
            crate::epoch_head::advance(&tx, &heads, vec![(space_wrap.clone(), epoch, seq)]).await?;
            if !parents.is_empty() {
                epoch_order::Entity::insert_many(parents.into_iter().map(|parent| {
                    epoch_order::ActiveModel::from(epoch_order::Model {
                        parent,
                        child: epoch,
                        space: space_wrap.clone(),
                    })
                }))
                .exec(&tx)
                .await?;
            }
            event_order::Entity::insert(event_order::ActiveModel::from(event_order::Model {
                event: entry.invocation_hash,
                space: space_wrap.clone(),
                seq,
                epoch,
                epoch_seq: 0,
            }))
            .exec(&tx)
            .await?;
            (Some(seq), Some(epoch))
        } else if matches!(entry.op, ReplicatedKvOp::Put { .. }) {
            let min_seq = event_order::Entity::find()
                .filter(event_order::Column::Space.eq(space_wrap.clone()))
                .select_only()
                .column_as(event_order::Column::Seq.min(), "min_seq")
                .into_tuple::<Option<i64>>()
                .one(&tx)
                .await?
                .flatten()
                .unwrap_or(0);
            let hist_seq = min_seq.min(0).saturating_sub(1);
            let hist_epoch =
                replicated_epoch_hash(&entry.space, &entry.origin_entry_hash, hist_seq, &[])
                    .map_err(|e| TxError::Db(DbErr::Custom(e)))?;
            epoch::Entity::insert(epoch::ActiveModel::from(epoch::Model {
                seq: hist_seq,
                id: hist_epoch,
                space: space_wrap.clone(),
            }))
            .exec(&tx)
            .await?;
            event_order::Entity::insert(event_order::ActiveModel::from(event_order::Model {
                event: entry.invocation_hash,
                space: space_wrap.clone(),
                seq: hist_seq,
                epoch: hist_epoch,
                epoch_seq: 0,
            }))
            .exec(&tx)
            .await?;
            (Some(hist_seq), Some(hist_epoch))
        } else {
            (None, None)
        };

        match &entry.op {
            ReplicatedKvOp::Put {
                value,
                size,
                generation,
                metadata,
            } => {
                let seq = write_seq.expect("put allocates write_seq");
                let epoch = write_epoch.expect("put allocates write_epoch");
                let write = kv_write::Model {
                    space: space_wrap.clone(),
                    key: crate::types::Path(entry.key.clone()),
                    invocation: entry.invocation_hash,
                    seq,
                    epoch,
                    epoch_seq: 0,
                    value: *value,
                    generation: *generation,
                    metadata: metadata.clone(),
                    size: Some(*size),
                    stamp_l: Some(db_l),
                    stamp_c: Some(db_c),
                    stamp_h: Some(db_h.clone()),
                    origin_host: Some(entry.origin_host.clone()),
                };
                kv_write::Entity::insert(kv_write::ActiveModel::from(write.clone()))
                    .exec(&tx)
                    .await?;
                if won_lww {
                    let current = current_kv::Model {
                        space: space_wrap.clone(),
                        key: crate::types::Path(entry.key.clone()),
                        invocation: entry.invocation_hash,
                        seq,
                        epoch,
                        epoch_seq: 0,
                        value: *value,
                        generation: *generation,
                        metadata: metadata.clone(),
                        size: Some(*size),
                        deleted: false,
                        stamp_l: Some(db_l),
                        stamp_c: Some(db_c),
                        stamp_h: Some(db_h.clone()),
                        origin_host: Some(entry.origin_host.clone()),
                    };
                    match current_kv::Entity::insert(current_kv::ActiveModel::from(current))
                        .on_conflict(
                            OnConflict::columns([
                                current_kv::Column::Space,
                                current_kv::Column::Key,
                            ])
                            .update_columns([
                                current_kv::Column::Invocation,
                                current_kv::Column::Seq,
                                current_kv::Column::Epoch,
                                current_kv::Column::EpochSeq,
                                current_kv::Column::Value,
                                current_kv::Column::Generation,
                                current_kv::Column::Metadata,
                                current_kv::Column::Size,
                                current_kv::Column::Deleted,
                                current_kv::Column::StampL,
                                current_kv::Column::StampC,
                                current_kv::Column::StampH,
                                current_kv::Column::OriginHost,
                            ])
                            .to_owned(),
                        )
                        .exec(&tx)
                        .await
                    {
                        Ok(_) | Err(DbErr::RecordNotInserted) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            ReplicatedKvOp::Delete => {
                if won_lww {
                    let seq = write_seq.expect("winning delete allocates write_seq");
                    let epoch = write_epoch.expect("winning delete allocates write_epoch");
                    let current = current_kv::Model {
                        space: space_wrap.clone(),
                        key: crate::types::Path(entry.key.clone()),
                        invocation: entry.invocation_hash,
                        seq,
                        epoch,
                        epoch_seq: 0,
                        value: existing
                            .as_ref()
                            .map(|r| r.value)
                            .unwrap_or(entry.invocation_hash),
                        generation: existing.as_ref().map(|r| r.generation).unwrap_or(0),
                        metadata: existing
                            .as_ref()
                            .map(|r| r.metadata.clone())
                            .unwrap_or_else(|| Metadata(std::collections::BTreeMap::new())),
                        size: None,
                        deleted: true,
                        stamp_l: Some(db_l),
                        stamp_c: Some(db_c),
                        stamp_h: Some(db_h.clone()),
                        origin_host: Some(entry.origin_host.clone()),
                    };
                    match current_kv::Entity::insert(current_kv::ActiveModel::from(current))
                        .on_conflict(
                            OnConflict::columns([
                                current_kv::Column::Space,
                                current_kv::Column::Key,
                            ])
                            .update_columns([
                                current_kv::Column::Invocation,
                                current_kv::Column::Seq,
                                current_kv::Column::Epoch,
                                current_kv::Column::EpochSeq,
                                current_kv::Column::Value,
                                current_kv::Column::Generation,
                                current_kv::Column::Metadata,
                                current_kv::Column::Size,
                                current_kv::Column::Deleted,
                                current_kv::Column::StampL,
                                current_kv::Column::StampC,
                                current_kv::Column::StampH,
                                current_kv::Column::OriginHost,
                            ])
                            .to_owned(),
                        )
                        .exec(&tx)
                        .await
                    {
                        Ok(_) | Err(DbErr::RecordNotInserted) => {}
                        Err(e) => return Err(e.into()),
                    }

                    if let Some(target_write) = kv_write::Entity::find()
                        .filter(kv_write::Column::Space.eq(space_wrap.clone()))
                        .filter(kv_write::Column::Key.eq(entry.key.as_str()))
                        .order_by_desc(kv_write::Column::Seq)
                        .order_by_desc(kv_write::Column::Epoch)
                        .order_by_desc(kv_write::Column::EpochSeq)
                        .one(&tx)
                        .await?
                    {
                        match kv_delete::Entity::insert(kv_delete::ActiveModel::from(
                            kv_delete::Model {
                                key: crate::types::Path(entry.key.clone()),
                                invocation_id: entry.invocation_hash,
                                space: space_wrap.clone(),
                                deleted_invocation_id: target_write.invocation,
                            },
                        ))
                        .on_conflict(
                            OnConflict::columns([
                                kv_delete::Column::InvocationId,
                                kv_delete::Column::Space,
                            ])
                            .do_nothing()
                            .to_owned(),
                        )
                        .exec(&tx)
                        .await
                        {
                            Ok(_) | Err(DbErr::RecordNotInserted) => {}
                            Err(e) => return Err(e.into()),
                        }
                    }

                    let backend = tx.get_database_backend();
                    let (sql, key_hash) = {
                        let key_hash = Sha256::digest(entry.key.as_str().as_bytes()).to_vec();
                        let stmt = match backend {
                            DbBackend::Postgres => {
                                "INSERT INTO kv_erasure
                                 (space, delete_invocation, \"key\", key_hash, delete_seq, delete_epoch, delete_epoch_seq,
                                  accepted_at, tier, tier_source, tier_reason, deadline_at, due_at)
                                 VALUES ($1,$2,$3,$4,$5,$6,$7, CURRENT_TIMESTAMP, 'unknown', 'none', 'no_entry',
                                         CURRENT_TIMESTAMP + INTERVAL '7 days', CURRENT_TIMESTAMP + INTERVAL '65 seconds')
                                 ON CONFLICT (space, delete_invocation, key_hash) DO NOTHING"
                            }
                            DbBackend::Sqlite => {
                                "INSERT INTO kv_erasure
                                 (space, delete_invocation, \"key\", key_hash, delete_seq, delete_epoch, delete_epoch_seq,
                                  accepted_at, tier, tier_source, tier_reason, deadline_at, due_at)
                                 VALUES (?,?,?,?,?,?,?, CURRENT_TIMESTAMP, 'unknown', 'none', 'no_entry',
                                         datetime('now','+7 days'), datetime('now','+65 seconds'))
                                 ON CONFLICT (space, delete_invocation, key_hash) DO NOTHING"
                            }
                            DbBackend::MySql => {
                                "INSERT IGNORE INTO kv_erasure
                                 (space, delete_invocation, `key`, key_hash, delete_seq, delete_epoch, delete_epoch_seq,
                                  accepted_at, tier, tier_source, tier_reason, deadline_at, due_at)
                                 VALUES (?,?,?,?,?,?,?, CURRENT_TIMESTAMP, 'unknown', 'none', 'no_entry',
                                         DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 7 DAY), DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 65 SECOND))"
                            }
                        };
                        (stmt, key_hash)
                    };
                    tx.execute(Statement::from_sql_and_values(
                        backend,
                        sql,
                        [
                            entry.space.to_string().into(),
                            Vec::<u8>::from(entry.invocation_hash).into(),
                            entry.key.as_str().to_owned().into(),
                            key_hash.into(),
                            seq.into(),
                            Vec::<u8>::from(epoch).into(),
                            0_i64.into(),
                        ],
                    ))
                    .await?;
                }
            }
        }

        self.hlc
            .merge(now_ms, entry.stamp.l, entry.stamp.c)
            .map_err(|e| TxError::Db(DbErr::Custom(e.to_string())))?;
        let hold_stamp = self.hlc.tick(now_ms, entry.origin_entry_hash);
        let hold_payload = serde_json::to_string(&HoldLogPayload {
            origin_host: entry.origin_host,
            origin_host_seq: entry.origin_host_seq,
            origin_entry_hash_hex: hex::encode(entry.origin_entry_hash),
            subject_kind: crate::host_log::HOST_LOG_KIND_RECEIPT.to_string(),
            key: Some(entry.key.to_string()),
            won_lww: Some(won_lww),
        })
        .map_err(|e| TxError::Db(DbErr::Custom(e.to_string())))?;
        append_host_log_entry(
            &tx,
            &self.host_signer,
            &entry.space.to_string(),
            HOST_LOG_KIND_HOLD,
            hold_stamp,
            hold_payload,
        )
        .await?;

        tx.commit().await?;
        Ok(ApplyOutcome::Applied { won_lww })
    }

    pub async fn invoke<S>(
        &self,
        invocation: Invocation,
        inputs: InvocationInputs<S::Writable>,
    ) -> Result<(TransactResult, Vec<InvocationOutcome<B::Readable>>), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        self.invoke_with_options(invocation, inputs, KvInvokeOptions::default())
            .await
    }

    /// TC-409: process an invocation whose envelope was already verified
    /// once by `AdmittedInvocation::admit`. Skips only that duplicate
    /// signature check downstream; authorization, revocation, caveat
    /// containment, and signed-time validity are still re-checked against
    /// the current database state. With `Event::AdmittedInvocation` it is
    /// the way to reach this trust mode — a caller without an
    /// `AdmittedInvocation` cannot construct one. Takes the value or, for
    /// the read-only authorization step that its retry of a lost connection
    /// runs again (TC-2346), a reference to it. A mutating invocation goes
    /// through [`Self::invoke_with_options_admitted`], which only consumes.
    pub async fn invoke_admitted<S>(
        &self,
        invocation: impl AdmittedInput,
        inputs: InvocationInputs<S::Writable>,
    ) -> Result<(TransactResult, Vec<InvocationOutcome<B::Readable>>), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        self.invoke_with_options_mode(
            sealed::Sealed::into_invocation(invocation),
            inputs,
            KvInvokeOptions::default(),
            InvokeMode::Admitted,
        )
        .await
    }

    /// [`Self::invoke_admitted`] with `options`, for the mutating KV path:
    /// it consumes the `AdmittedInvocation`, so a write cannot be run twice
    /// from one admitted value.
    pub async fn invoke_with_options_admitted<S>(
        &self,
        invocation: AdmittedInvocation,
        inputs: InvocationInputs<S::Writable>,
        options: KvInvokeOptions,
    ) -> Result<(TransactResult, Vec<InvocationOutcome<B::Readable>>), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        self.invoke_with_options_mode(
            sealed::Sealed::into_invocation(invocation),
            inputs,
            options,
            InvokeMode::Admitted,
        )
        .await
    }

    /// [`Self::invoke_with_options_admitted`] for an invocation with no KV
    /// mutation (`kv/get`, `kv/list`, `kv/metadata`, `kv/sync`), which lends
    /// the admitted value so the caller's retry owner
    /// ([`crate::db_retry::retry_owner`]) can run it again after a lost
    /// connection. The read audit is the last step: a run that fails before
    /// it has recorded nothing, and a run whose audit step fails is not a
    /// database error, so it is never retried. A mutating invocation must use
    /// [`Self::invoke_with_options_admitted`], which consumes the value.
    pub async fn invoke_read_admitted<S>(
        &self,
        invocation: impl AdmittedInput,
        inputs: InvocationInputs<S::Writable>,
        options: KvInvokeOptions,
    ) -> Result<(TransactResult, Vec<InvocationOutcome<B::Readable>>), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        let invocation = sealed::Sealed::into_invocation(invocation);
        debug_assert!(
            kv_mutation_keys(&invocation).is_empty(),
            "invoke_read_admitted is for invocations with no KV mutation"
        );
        self.invoke_with_options_mode(invocation, inputs, options, InvokeMode::Admitted)
            .await
    }

    pub async fn invoke_with_options<S>(
        &self,
        invocation: Invocation,
        inputs: InvocationInputs<S::Writable>,
        options: KvInvokeOptions,
    ) -> Result<(TransactResult, Vec<InvocationOutcome<B::Readable>>), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        self.invoke_with_options_mode(invocation, inputs, options, InvokeMode::Public)
            .await
    }

    async fn invoke_with_options_mode<S>(
        &self,
        invocation: Invocation,
        mut inputs: InvocationInputs<S::Writable>,
        options: KvInvokeOptions,
        mode: InvokeMode,
    ) -> Result<(TransactResult, Vec<InvocationOutcome<B::Readable>>), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        if self.is_renewal_key(&invocation.0.invoker) {
            return Err(TxError::InvalidInvocation(
                invocation::InvocationError::UnauthorizedInvoker(invocation.0.invoker),
            )
            .into());
        }
        self.check_registry_capabilities(&invocation.0.capabilities)
            .await
            .map_err(TxError::from)?;
        // TC-732: a `kv/sync` invocation must be exactly one capability on a
        // KV resource (the root resource is the whole-space feed); anything
        // else is rejected before any work.
        let sync_target =
            kv_sync_target(&invocation.0).map_err(TxStoreError::KvSyncInvalidRequest)?;
        // TC-732 addendum: reject a list cursor outside its prefix before any
        // side effect, not from inside the per-operation loop after puts.
        if let Some(cursor) = options.list_cursor.as_ref() {
            let outside = invocation.0.capabilities.iter().any(|cap| {
                cap.resource.tinycloud_resource().is_some_and(|resource| {
                    resource.service().as_str() == "kv"
                        && cap.ability.as_ref().as_ref() == "tinycloud.kv/list"
                        && resource
                            .path()
                            .is_some_and(|path| !kv_list_cursor_in_prefix(path, Some(cursor)))
                })
            });
            if outside {
                return Err(TxStoreError::KvListCursorOutsidePrefix);
            }
        }
        // Meeting legacy write guard: reject kv/put and kv/del on protected
        // snapshot paths unless this is the fixed publication mode.
        for cap in &invocation.0.capabilities {
            if let Some(resource) = cap.resource.tinycloud_resource() {
                let ability =
                    crate::policy_capability::resolve_alias(cap.ability.as_ref().as_ref());
                if resource.service().as_str() == "kv"
                    && matches!(ability, "tinycloud.kv/put" | "tinycloud.kv/del")
                {
                    if let Some(path) = resource.path() {
                        if !meeting_snapshot_write_allowed(mode, path.as_str()) {
                            return Err(TxStoreError::MeetingSnapshotProtected);
                        }
                    }
                }
            }
        }
        // TC-3810: verify public invocation signatures once and check modes
        // directly from the single `load_chain_lock_ids_and_modes` query below
        // (zero extra round trips) before taking chain, KV-object, space, or
        // writer locks.
        let mode = if mode == InvokeMode::Public {
            invocation::verify_invocation(&invocation.0.invocation)
                .await
                .map_err(TxError::<B, K>::from)?;
            InvokeMode::Admitted
        } else {
            mode
        };
        let roots: Vec<Hash> = invocation
            .0
            .parents
            .iter()
            .copied()
            .map(Hash::from)
            .collect();
        // A presented `kv/retain` grant (TC-732) is authorized against the
        // same chain guards as the invocation's own proofs, so a concurrent
        // revocation of it is ordered against this read.
        let mut guard_roots = roots.clone();
        guard_roots.extend(
            options
                .kv_sync
                .as_ref()
                .and_then(|sync| sync.retention_grant),
        );
        let authz_start = Instant::now();
        let closure_start = Instant::now();
        let is_non_kv_mutation = kv_mutation_keys(&invocation).is_empty();
        // A write's route loaded this closure for its first authorization;
        // the lock keys and modes come from that load when it was for exactly
        // these roots (an edge or alias never changes once stored). The
        // commit transaction below still loads its own graph under the guards.
        let shared = if guard_roots == roots {
            options
                .preflight
                .graph
                .as_ref()
                .and_then(|graph| graph.closure_with_modes(&guard_roots))
        } else {
            None
        };
        let cached = if shared.is_none() && is_non_kv_mutation {
            self.auth_graph_cache
                .try_load_closure_with_modes(&guard_roots)
        } else {
            None
        };
        let closure = match shared.or(cached) {
            Some(closure) => closure,
            None => {
                crate::auth_graph::load_chain_lock_ids_and_modes(&self.conn, &guard_roots).await
            }
        }
        .map_err(|error| match error {
            revocation::ChainTraversalError::Db(error) => TxError::Db(error),
            revocation::ChainTraversalError::LimitExceeded => TxError::ChainTraversalLimitExceeded,
        });
        crate::telemetry::observe_stage(
            crate::telemetry::InvocationStage::ChainClosureQuery,
            crate::telemetry::StageOutcome::from(closure.is_ok()),
            closure_start.elapsed(),
        );
        let closure = match closure {
            Ok(closure) => closure,
            Err(error) => {
                crate::telemetry::observe_stage(
                    crate::telemetry::InvocationStage::AuthorizationGraphLoad,
                    crate::telemetry::StageOutcome::Error,
                    authz_start.elapsed(),
                );
                return Err(TxStoreError::Tx(error));
            }
        };
        if mode == InvokeMode::Admitted {
            invocation::check_closure_modes(&self.conn, &roots, &closure, self.encryption.as_ref())
                .await
                .map_err(TxError::<B, K>::from)?;
        }
        let lock_keys = closure.nodes;
        // TC-324: invocations take the chain guards SHARED. The full ancestor
        // closure is still guarded and the guards are still held through
        // commit, so a revocation (which takes them exclusive) remains
        // serialized against this authorization decision. What is dropped is
        // invocation-vs-invocation exclusion, which the revocation-ordering
        // invariant never depended on.
        let _chain_guards = self.acquire_shared_chain_guards_for_keys(lock_keys).await;
        let mutation_keys = kv_mutation_keys(&invocation);
        if mutation_keys.len() > KV_MAX_MUTATIONS_PER_INVOCATION {
            return Err(TxStoreError::KvTooManyMutations {
                count: mutation_keys.len(),
            });
        }
        if mutation_keys.is_empty() {
            return self
                .invoke_read_only::<S>(invocation, options, mode, sync_target)
                .await;
        }
        let kv_object_guards = self.acquire_kv_object_guards(&mutation_keys).await;
        let mut stages = HashMap::new();
        let mut ops = Vec::new();
        let mut write_hashes = HashMap::new();
        // for each capability being invoked
        for cap in invocation.0.capabilities.iter() {
            match cap.resource.tinycloud_resource().and_then(|r| {
                Some((
                    r.space(),
                    r.service().as_str(),
                    // TC-119: resolve deprecated aliases to canonical so an
                    // invocation using `kv/delete` dispatches identically to
                    // `kv/del`. Identity for canonical URNs, so dispatch for
                    // every non-alias action is byte-for-byte unchanged.
                    crate::policy_capability::resolve_alias(cap.ability.as_ref().as_ref()),
                    r.path()?,
                ))
            }) {
                // stage inputs for content writes
                Some((space, "kv", "tinycloud.kv/put", path)) => {
                    let (metadata, mut stage) = inputs
                        .remove(&(space.clone(), path.clone()))
                        .ok_or(TxStoreError::MissingInput)?;

                    let value = stage.hash();
                    let size = stage.written() as i64;

                    stages.insert((space.clone(), path.clone()), stage);
                    write_hashes.insert((space.clone(), path.clone()), value);
                    // add write for tx
                    ops.push(Operation::KvWrite {
                        space: space.clone(),
                        key: path.clone(),
                        metadata,
                        value,
                        generation: 0,
                        size,
                    });
                }
                // add delete for tx
                Some((space, "kv", "tinycloud.kv/del", path)) => {
                    ops.push(Operation::KvDelete {
                        space: space.clone(),
                        key: path.clone(),
                        version: None,
                    });
                }
                _ => {}
            }
        }

        let mut legacy_spaces: Vec<_> = mutation_keys
            .iter()
            .filter(|(_, path)| crate::meeting_legacy_guard::protects(path.as_str()))
            .map(|(space, _)| space)
            .collect();
        legacy_spaces.sort_unstable();
        legacy_spaces.dedup();
        // Preserve frozen-write rejection before authorization and candidate
        // registration. This read is only a preflight; the transaction takes
        // the durable row lock before any upload below.
        for space in &legacy_spaces {
            if crate::meeting_legacy_guard::status(&self.conn, space)
                .await
                .map_err(|error| TxStoreError::Tx(TxError::Db(error)))?
                .frozen
            {
                return Err(TxStoreError::LegacyMeetingFrozen);
            }
        }
        // Check the entire invocation before creating an object in the block
        // store. The transaction below repeats authorization after acquiring
        // the sequence lock, preserving revocation and time ordering.
        let now = OffsetDateTime::now_utc();
        let mut sequence_spaces = invocation.0.spaces().cloned().collect::<Vec<_>>();
        sequence_spaces.sort_unstable();
        sequence_spaces.dedup();
        let mut blobs = write_hashes
            .iter()
            .map(|((space, _), hash)| (space.clone(), *hash))
            .collect::<Vec<_>>();
        blobs.sort_unstable();
        blobs.dedup();
        // GC ages attempts from registration, not from storage.persist.
        // This deadline also covers preparatory retries and queueing behind
        // legacy freeze locks, so no PUT may begin after its five-minute fence
        // grace could expire.
        let upload_deadline = tokio::time::Instant::now() + KV_UPLOAD_TIMEOUT;
        let mut attempt_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut attempt_bytes);
        let attempt_id = hex::encode(attempt_bytes);
        // Registration and authorization commit before any blob can be
        // persisted. A failure of the preparatory transaction is returned
        // as it is: its commit may have been applied, so it is never
        // replayed here (TC-2610).
        // SQLite's preparatory write follows sequence→writer→BEGIN and
        // releases every guard before an ordinary upload.
        let blobs = {
            let _sequence = if self.writer_lock.is_some() {
                self.acquire_space_sequence_guards(&sequence_spaces).await
            } else {
                Vec::new()
            };
            let _writer = match &self.writer_lock {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            // TC-1274: the first data write (candidate registration, then the
            // upload and the commit transaction) starts here, so the request
            // deadline cannot cut this request after this point. The sequence and writer
            // waits above stay cuttable. The handler task is never polled after
            // a cut, so this is not refused here.
            let latched = crate::request_cancel::latch();
            debug_assert!(latched, "a cut handler is not polled again");
            let prepared = Box::pin(self.register_preupload(
                &invocation,
                mode,
                now,
                &sequence_spaces,
                &blobs,
                &attempt_id,
                &options.preflight,
            ))
            .await;
            match prepared {
                Ok(generations) => generations,
                Err(TxError::Db(error)) if crate::kv_orphans::is_candidate_unavailable(&error) => {
                    return Err(TxStoreError::KvCandidateUnavailable);
                }
                Err(TxError::Db(error)) if crate::kv_orphans::is_space_not_hosted(&error) => {
                    return Err(TxError::<B, K>::SpaceNotFound.into());
                }
                Err(error) => return Err(error.into()),
            }
        };
        for op in &mut ops {
            if let Operation::KvWrite {
                space,
                value,
                generation,
                ..
            } = op
            {
                let index = blobs
                    .binary_search_by(|(s, v, _)| (s, v).cmp(&(&*space, &*value)))
                    .expect("registered generation for every staged write");
                *generation = blobs[index].2;
            }
        }
        let caps = invocation.0.capabilities.clone();
        let invoker = invocation.0.invoker.clone();
        // Extract capabilities read params from UCAN facts field
        // Facts is Vec<JsonValue>, we look for an object with capabilitiesReadParams key
        let caps_read_params: Option<CapabilitiesReadParams> = invocation
            .0
            .invocation
            .payload()
            .facts
            .as_ref()
            .and_then(|facts| {
                facts.iter().find_map(|fact| {
                    fact.as_object()
                        .and_then(|obj| obj.get("capabilitiesReadParams"))
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                })
            });
        // Keep the write-only transaction future off caller/test thread stacks:
        // its auth graph and commit state grew beyond the default debug stack.
        // Read-only invocations return above without this allocation.
        let result = Box::pin(async {
            let begin_mutation = || {
                let legacy_spaces = &legacy_spaces;
                async move {
                    let begin_start = Instant::now();
                    let tx_result = self.begin_graph_transaction().await;
                    crate::telemetry::observe_stage(
                        crate::telemetry::InvocationStage::DbTxBegin,
                        crate::telemetry::StageOutcome::from(tx_result.is_ok()),
                        begin_start.elapsed(),
                    );
                    let tx = match tx_result {
                        Ok(tx) => tx,
                        Err(error) => return Err(TxStoreError::Tx(TxError::Db(error))),
                    };
                    let locked: Result<bool, DbErr> = async {
                        // Protected legacy writes take the durable freeze
                        // row before uploading and hold it through commit.
                        for space in legacy_spaces {
                            if crate::meeting_legacy_guard::lock_writer(&tx, space).await? {
                                return Ok(true);
                            }
                        }
                        Ok(false)
                    }
                    .await;
                    match locked {
                        Ok(false) => Ok(tx),
                        Ok(true) => Err(TxStoreError::LegacyMeetingFrozen),
                        Err(error) => Err(error.into()),
                    }
                }
            };
            // TC-887: a block store with per-space state (at-rest data keys)
            // prepares the spaces this invocation writes here: after the
            // preupload transaction authorized it and checked its spaces are
            // hosted, so a refused request prepares (creates) nothing, and
            // before any upload, write lock or transaction. Under those the
            // store only looks keys up (`write_locked`).
            if self.storage.prepares() {
                self.prepare_storage::<S>(&blobs).await?;
            }
            // TC-1260: protected legacy paths hold their `lock_writer`
            // transaction across upload. Freeze ACK must wait
            // until such an in-flight write commits or aborts. Ordinary paths
            // never hold a transaction, pool connection, sequence or writer
            // lock during upload.
            let protected = !legacy_spaces.is_empty();
            // Protected writes take the sequence guards before BEGIN on every
            // backend (TC-2954). Taken after BEGIN, as PostgreSQL once did, a
            // protected writer queued for them while pinning its pooled
            // connection, behind ordinary writers that hold them and need a
            // connection for their own BEGIN. Same-space ordinary writers now
            // wait out the protected upload, holding no connection.
            let _legacy_sequence = if protected {
                self.acquire_space_sequence_guards(&sequence_spaces).await
            } else {
                Vec::new()
            };
            let _legacy_writer = if protected {
                match &self.writer_lock {
                    Some(lock) => Some(lock.lock().await),
                    None => None,
                }
            } else {
                None
            };
            let legacy_tx = if protected {
                Some(begin_mutation().await?)
            } else {
                None
            };
            if !blobs.is_empty() {
                let persisted = self.persist_registered_blobs::<S>(
                    std::mem::take(&mut stages),
                    &write_hashes,
                    &blobs,
                    upload_deadline,
                );
                // A protected upload runs under the writer lock and its
                // transaction: the store makes no key-store writes there.
                if protected {
                    crate::at_rest::write_locked(persisted).await?;
                } else {
                    persisted.await?;
                }
            }
            // Ordinary writes take the sequence guards only now, after upload
            // (SQLite: before its writer mutex and BEGIN). A protected writer
            // already holds them.
            let _sequence_guards = if protected {
                Vec::new()
            } else {
                self.acquire_space_sequence_guards(&sequence_spaces).await
            };
            let _ordinary_writer = if protected {
                None
            } else {
                match &self.writer_lock {
                    Some(lock) => Some(lock.lock().await),
                    None => None,
                }
            };
            let tx = match legacy_tx {
                Some(tx) => tx,
                None => begin_mutation().await?,
            };
            crate::kv_sync::lock_space_sequences(&tx, &sequence_spaces).await?;
            // Legacy freeze alone holds its transaction across upload. Take
            // the hash fence only now, after all external storage I/O, for
            // both legacy and ordinary writes.
            if !blobs.is_empty() {
                crate::kv_orphans::lock_candidates(&tx, &blobs, &attempt_id)
                    .await
                    .map_err(|error| {
                        if crate::kv_orphans::is_candidate_unavailable(&error) {
                            TxStoreError::KvCandidateUnavailable
                        } else {
                            error.into()
                        }
                    })?;
            }
            // TC-2375: spend the replay row in this transaction, first among
            // its statements after the locks, so every later refusal or lost
            // connection rolls it back with the write.
            if let Some(row) = options.replay.clone() {
                let inserted = invocation_replay::Entity::insert(row.into_active_model())
                    .on_conflict(
                        OnConflict::column(invocation_replay::Column::ContentHash)
                            .do_nothing()
                            .to_owned(),
                    )
                    .exec_without_returning(&tx)
                    .await?;
                if inserted == 0 {
                    return Err(TxStoreError::InvocationReplayed);
                }
            }
            // The sequence lock precedes every precondition read under READ
            // COMMITTED, including when an upload was prepared concurrently.
            // SQLite already holds its single-writer lock at BEGIN, preventing a
            // read-to-write upgrade race. Multi-space PG locks are acquired in
            // stable order to avoid cross-space deadlocks.
            // DbTxBody spans post-begin to pre-commit. The guard defaults to an
            // `error` outcome so any `?`/early return inside the transaction is
            // recorded as a failure; it is disarmed to `ok` right before commit.
            let tx_body_timer =
                crate::telemetry::StageTimer::start(crate::telemetry::InvocationStage::DbTxBody);
            let auth_graph_result = crate::auth_graph::AuthGraphSnapshot::load_with_options(
                &tx,
                &roots,
                self.renewal_identity.as_ref(),
                now.unix_timestamp(),
                self.encryption.as_ref(),
                &sequence_spaces,
            )
            .await;
            let auth_graph = match auth_graph_result {
                Ok(graph) => graph,
                Err(error) => {
                    crate::telemetry::observe_stage(
                        crate::telemetry::InvocationStage::AuthorizationGraphLoad,
                        crate::telemetry::StageOutcome::Error,
                        authz_start.elapsed(),
                    );
                    return Err(TxStoreError::Tx(match error {
                        revocation::ChainTraversalError::Db(error) => TxError::Db(error),
                        revocation::ChainTraversalError::LimitExceeded => {
                            TxError::ChainTraversalLimitExceeded
                        }
                    }));
                }
            };
            crate::telemetry::observe_stage(
                crate::telemetry::InvocationStage::AuthorizationGraphLoad,
                crate::telemetry::StageOutcome::Ok,
                authz_start.elapsed(),
            );
            // The current row is read only where it is used: to check a
            // precondition, or to answer a `kv/del` with the hash it removed.
            // A put with no precondition on its key needs no read. When more
            // than one key needs reading on PostgreSQL, fetch them in one
            // `UNNEST` statement after waiting on the sequence lock.
            let delete_keys = kv_delete_keys(&caps);
            let mut deleted_hashes = HashMap::new();
            let mut lookup_keys = Vec::new();
            let mut lookup_seen = HashSet::new();
            for key in &mutation_keys {
                if (options.preconditions.contains_key(key) || delete_keys.contains(key))
                    && lookup_seen.insert(key.clone())
                {
                    lookup_keys.push(key);
                }
            }
            let prefetched =
                if lookup_keys.len() > 1 && tx.get_database_backend() == DbBackend::Postgres {
                    Some(batch_get_kv_hashes(&tx, &lookup_keys).await?)
                } else {
                    None
                };
            for key @ (space, path) in &mutation_keys {
                let precondition = options.preconditions.get(key);
                if precondition.is_none() && !delete_keys.contains(key) {
                    continue;
                }
                let current_value = match &prefetched {
                    Some(map) => map.get(key).copied(),
                    None => get_kv_entity(&tx, space, path)
                        .await?
                        .map(|entry| entry.value),
                };
                if let Some(precondition) = precondition {
                    let matches = kv_precondition_matches(*precondition, current_value);
                    if !matches {
                        // The precondition rides unsigned beside the signed
                        // invocation. Commit the transaction so the replay
                        // row alone is spent: a leaked refused request
                        // cannot be resent without it to write another
                        // value. A failed commit is the transaction's own
                        // database error: it may or may not have committed
                        // (a lost reply), so the route reports it as an
                        // unknown outcome and the caller reads back first.
                        if options.replay.is_some() {
                            tx.commit().await?;
                        }
                        return Err(TxStoreError::KvPreconditionFailed);
                    }
                }
                if let Some(value) = current_value {
                    deleted_hashes.insert(key.clone(), value);
                }
            }
            //  verify and commit invocation and kv operations
            let event = match mode {
                InvokeMode::Internal | InvokeMode::MeetingPublication => {
                    Event::InternalInvocation(Box::new(invocation), ops)
                }
                InvokeMode::Admitted => Event::AdmittedInvocation(Box::new(invocation), ops),
                InvokeMode::Public => Event::Invocation(Box::new(invocation), ops),
            };
            let finish_ctx = (!blobs.is_empty()).then_some((blobs.as_slice(), attempt_id.as_str()));
            let (outcome, candidates_finished) = transact_with_host_log_notify_and_finish(
                &tx,
                &self.storage,
                &self.secrets,
                self.renewal_identity.as_ref(),
                vec![event],
                self.encryption.as_ref(),
                Some(&auth_graph),
                // Taken on this `tx` right after BEGIN, above.
                &sequence_spaces,
                self.delegated_sql_caveats,
                self.named_keys,
                self.space_purge_fence.as_deref(),
                None,
                self.host_log_ctx(),
                finish_ctx,
            )
            .await?;

            let pending = self
                .invocation_side_effects::<S>(&tx, &caps, &write_hashes, &deleted_hashes)
                .await?;
            if !blobs.is_empty() && !candidates_finished {
                crate::kv_orphans::finish_candidates(&tx, &blobs, &attempt_id).await?;
            }

            // Record the transaction body as successful (post-begin to
            // pre-commit) before the commit itself; commit latency is tracked
            // separately (EpochPersist on the delegate/revoke path).
            tx_body_timer.observe_ok();
            // commit tx if all side effects worked
            tx.commit().await?;
            Ok((outcome, pending))
        })
        .await;
        if result.is_err() && !blobs.is_empty() {
            // The failed transaction (including any hash locks) has ended.
            // A commit error may be outcome-unknown: the candidate fence and
            // committed-reference check distinguish that from an orphan.
            if let Err(error) =
                crate::kv_orphans::refund_failed(&self.conn, &self.storage, &blobs, &attempt_id)
                    .await
            {
                use crate::kv_orphans::CollectError;
                let error_class = match error {
                    CollectError::Database(_) => "database",
                    CollectError::Read(_) => "store_read",
                    CollectError::StageTimeout => "stage_timeout",
                    CollectError::Store(_) => "store_delete",
                };
                tracing::warn!(
                    error_class,
                    "failed to refund orphaned KV blob; periodic collector will retry"
                );
            }
        }
        let (outcome, pending) = result?;
        if outcome.webhook_enqueued {
            self.webhook_notify.notify_one();
        }
        let commit = outcome.result;
        // TC-2986: the reads run after COMMIT, holding no transaction and no
        // write lock; the shared chain guards stay, as on the read-only path.
        drop(kv_object_guards);
        let outcomes = self
            .answer_after_commit::<S>(pending, &invoker, &options, caps_read_params.as_ref())
            .await
            .map_err(|error| TxStoreError::ReadAfterCommit(error.to_string()))?;
        Ok((commit, outcomes))
    }

    /// Pre-upload authorization and candidate registration (TC-735), before
    /// any bytes reach the store. The commit transaction still repeats
    /// authorization under the sequence lock.
    ///
    /// One preparatory transaction authorizes the invocation and claims every
    /// distinct blob, committing all claims or none; a lost connection retries
    /// the whole block with the same attempt ID. On PostgreSQL each claim
    /// statement also checks that every space the invocation names exists, so
    /// an unhosted space is refused with `SpaceNotFound`, after authorization
    /// and before any upload. Without a blob to claim, and on other backends,
    /// a separate COUNT makes that check.
    ///
    /// A separate function, not inline in the caller: see
    /// [`Self::persist_registered_blobs`].
    #[allow(clippy::too_many_arguments)]
    async fn register_preupload(
        &self,
        invocation: &Invocation,
        mode: InvokeMode,
        now: OffsetDateTime,
        spaces: &[SpaceId],
        blobs: &[(SpaceId, Hash)],
        attempt_id: &str,
        preflight: &Preflight,
    ) -> Result<Vec<(SpaceId, Hash, i64)>, TxError<B, K>>
    where
        B: StorageSetup,
    {
        let tx = self.candidate_conn.begin_preparatory().await?;
        let claim_checks_hosting =
            !blobs.is_empty() && tx.get_database_backend() == DbBackend::Postgres;
        authorize_mutation_preupload::<_, B, K>(
            &tx,
            invocation,
            mode,
            now,
            spaces,
            self.delegated_sql_caveats,
            self.renewal_identity.as_ref(),
            !claim_checks_hosting,
            self.space_purge_fence.as_deref(),
            self.encryption.as_ref(),
            preflight,
            &self.witness_audiences,
        )
        .await?;
        for space in spaces {
            space_purge::lock_live::<B, K>(
                &tx,
                self.space_purge_fence.as_deref(),
                space,
                &invocation.0.invoker,
            )
            .await?;
        }
        let generations = if blobs.is_empty() {
            Vec::new()
        } else {
            crate::kv_orphans::register_candidates_hosted(&tx, blobs, attempt_id, spaces).await?
        };
        tx.commit().await?;
        Ok(generations)
    }

    /// TC-887: let the block store prepare every space a writing invocation
    /// writes, before the upload, write lock and transaction (see
    /// [`ImmutableReadStore::prepares`]). Called only after the preupload
    /// transaction authorized the invocation and found its spaces hosted.
    ///
    /// A separate function, not inline in the commit future: see
    /// [`Self::persist_registered_blobs`].
    async fn prepare_storage<S>(
        &self,
        blobs: &[(SpaceId, Hash, i64)],
    ) -> Result<(), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        // `blobs` is sorted by space.
        let mut written = blobs.iter().map(|(space, _, _)| space).collect::<Vec<_>>();
        written.dedup();
        for space in written {
            ImmutableWriteStore::<S>::prepare_write(&self.storage, space)
                .await
                .map_err(TxStoreError::StoreWrite)?;
        }
        Ok(())
    }

    /// Upload staged KV blobs under their registered generations before any
    /// sequence lock or KV transaction.
    ///
    /// A separate function, not inline in the commit future: debug builds give
    /// every awaited temporary its own stack slot, and the commit future runs
    /// the deepest request path, so the upload loop stays out of its frame.
    async fn persist_registered_blobs<S>(
        &self,
        stages: HashMap<(SpaceId, Path), HashBuffer<S::Writable>>,
        write_hashes: &HashMap<(SpaceId, Path), Hash>,
        blobs: &[(SpaceId, Hash, i64)],
        upload_deadline: tokio::time::Instant,
    ) -> Result<(), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        if tokio::time::Instant::now() >= upload_deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "KV upload deadline elapsed before persist",
            )
            .into());
        }
        tokio::time::timeout_at(upload_deadline, async {
            for (key, stage) in stages {
                let expected = write_hashes[&key];
                let (space, _) = key;
                let index = blobs
                    .binary_search_by(|(s, v, _)| (s, v).cmp(&(&space, &expected)))
                    .expect("registered generation for every staged write");
                let hash = self
                    .storage
                    .persist(&space, stage, blobs[index].2)
                    .await
                    .map_err(TxStoreError::StoreWrite)?;
                debug_assert_eq!(hash, expected);
            }
            Ok::<(), TxStoreError<B, S, K>>(())
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "KV upload timed out"))?
    }

    /// Decide the invocation's outcomes inside the KV transaction, after
    /// `transact` (TC-2986). Only what the write itself determines, and
    /// bounded row reads, run here: `kv/put` and `kv/del` outcomes,
    /// `kv/metadata`, and the live row a `kv/get` names (so it reads its own
    /// write). The block read, `kv/list` and `capabilities/read` are left
    /// for [`Self::answer_after_commit`]. Separate from the commit future for
    /// the same stack reason as [`Self::persist_registered_blobs`].
    ///
    /// Keep in step with [`kv_mixes_writes_and_reads`]: a capability that
    /// answers an outcome here must be one it counts as a read, or `/invoke`
    /// would let a write mixed with it through.
    async fn invocation_side_effects<S>(
        &self,
        tx: &DatabaseTransaction,
        caps: &[crate::util::Capability],
        write_hashes: &HashMap<(SpaceId, Path), Hash>,
        deleted_hashes: &HashMap<(SpaceId, Path), Hash>,
    ) -> Result<Vec<PendingOutcome<B::Readable>>, TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore + ImmutableDeleteStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        let mut results = Vec::new();
        for cap in caps.iter().filter_map(|c| {
            c.resource.tinycloud_resource().and_then(|r| {
                Some((
                    r.space(),
                    r.service().as_str(),
                    // TC-119: resolve deprecated aliases to canonical (see the
                    // staging loop above) — identity for canonical URNs.
                    crate::policy_capability::resolve_alias(c.ability.as_ref().as_ref()),
                    r.path()?,
                ))
            })
        }) {
            match cap {
                (space, "kv", "tinycloud.kv/get", path) => results.push(PendingOutcome::KvRead(
                    space.clone(),
                    Box::new(get_kv_entity(tx, space, path).await?),
                )),
                (space, "kv", "tinycloud.kv/list", path) => {
                    results.push(PendingOutcome::KvList(space.clone(), path.clone()))
                }
                (space, "kv", "tinycloud.kv/del", path) => {
                    // KV deletion is logical. Blobs are content-addressed and may be
                    // shared by live sibling keys or retained version history.
                    results.push(PendingOutcome::Done(InvocationOutcome::KvDelete(
                        deleted_hashes.get(&(space.clone(), path.clone())).copied(),
                    )))
                }
                (space, "kv", "tinycloud.kv/put", path) => {
                    let hash = write_hashes
                        .get(&(space.clone(), path.clone()))
                        .copied()
                        .expect("staged KV writes have a content hash");
                    results.push(PendingOutcome::Done(InvocationOutcome::KvWrite(hash)));
                }
                // A write's invocation always has more than one capability, so
                // a head here is part of a batch and gets no details (TC-2492).
                (space, "kv", "tinycloud.kv/metadata", path) => {
                    results.push(PendingOutcome::Done(InvocationOutcome::KvMetadata(
                        metadata_with_hash(tx, space, path)
                            .await?
                            .map(|(metadata, hash)| (metadata, hash, KvValueDetails::default())),
                    )))
                }
                (space, "capabilities", "tinycloud.capabilities/read", path)
                    if path.as_str() == "all" =>
                {
                    results.push(PendingOutcome::CapabilitiesRead(space.clone()))
                }
                _ => {}
            };
        }
        Ok(results)
    }

    /// Answer the reads [`Self::invocation_side_effects`] left pending, after
    /// COMMIT, on the pool (TC-2986): the block store read of a `kv/get` (no
    /// timeout on S3), `kv/list` and `capabilities/read` (unbounded in the
    /// space's size) hold no transaction, row lock or write guard. They see
    /// the committed state, this invocation's write included. A failure here
    /// comes after the write committed.
    async fn answer_after_commit<S>(
        &self,
        pending: Vec<PendingOutcome<B::Readable>>,
        invoker: &str,
        options: &KvInvokeOptions,
        caps_read_params: Option<&CapabilitiesReadParams>,
    ) -> Result<Vec<InvocationOutcome<B::Readable>>, TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        let mut results = Vec::with_capacity(pending.len());
        for outcome in pending {
            results.push(match outcome {
                PendingOutcome::Done(outcome) => outcome,
                PendingOutcome::KvRead(space, entry) => {
                    let data = match *entry {
                        Some(entry) => read_kv_entity(&self.storage, &space, entry)
                            .await
                            .map_err(TxStoreError::StoreRead)?,
                        None => None,
                    };
                    if let Some((size, limit)) = oversized_kv_response(options, data.as_ref()) {
                        return Err(TxStoreError::KvResponseTooLarge { size, limit });
                    }
                    InvocationOutcome::KvRead(data)
                }
                PendingOutcome::KvList(space, path) => {
                    let (list, truncated) = list_bounded_after(
                        &self.conn,
                        &space,
                        &path,
                        options.list_limit,
                        options.list_cursor.as_ref(),
                    )
                    .await?;
                    // A list in a write's invocation (which `/invoke` refuses)
                    // reports no size or write time (TC-2492).
                    let details = options
                        .list_entries
                        .then(|| vec![KvValueDetails::default(); list.len()]);
                    InvocationOutcome::KvList(list, truncated, None, details)
                }
                PendingOutcome::CapabilitiesRead(space) => {
                    self.capabilities_outcome::<S>(&space, invoker, caps_read_params)
                        .await?
                }
            });
        }
        Ok(results)
    }

    /// The `tinycloud.capabilities/read` answer for `space`, read on the pool.
    async fn capabilities_outcome<S>(
        &self,
        space: &SpaceId,
        invoker: &str,
        params: Option<&CapabilitiesReadParams>,
    ) -> Result<InvocationOutcome<B::Readable>, TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        Ok(match params {
            // Backward compatible: no params means return all valid delegations
            None => InvocationOutcome::OpenSessions(
                get_valid_delegations(&self.conn, space, self.encryption.as_ref()).await?,
            ),
            // List with optional filters
            Some(CapabilitiesReadParams::List { filters }) => InvocationOutcome::OpenSessions(
                get_filtered_delegations(
                    &self.conn,
                    space,
                    invoker,
                    filters.as_ref(),
                    self.encryption.as_ref(),
                )
                .await?,
            ),
            // Get the delegation chain for a specific delegation
            Some(CapabilitiesReadParams::Chain { delegation_cid }) => {
                InvocationOutcome::DelegationChain(
                    get_delegation_chain(
                        &self.conn,
                        space,
                        delegation_cid,
                        self.encryption.as_ref(),
                    )
                    .await?,
                )
            }
        })
    }

    /// Execute a successful non-mutating invocation without entering the
    /// single-writer transaction. Authorization and data access remain under
    /// the caller's shared chain guards, which are held across this call and
    /// released only after it returns; the response waits for the grouped
    /// audit commit.
    async fn invoke_read_only<S>(
        &self,
        invocation: Invocation,
        options: KvInvokeOptions,
        mode: InvokeMode,
        sync_target: Option<KvSyncTarget>,
    ) -> Result<(TransactResult, Vec<InvocationOutcome<B::Readable>>), TxStoreError<B, S, K>>
    where
        B: ImmutableWriteStore<S> + ImmutableReadStore,
        S: ImmutableStaging,
        S::Writable: 'static + Unpin,
    {
        let (mode, lifecycle) = space_purge::probe::<B, K, _>(
            &self.conn,
            self.space_purge_fence.as_deref(),
            &invocation.0,
            mode,
            options.preflight.probes.as_ref(),
        )
        .await?;
        let now = OffsetDateTime::now_utc();
        if mode != InvokeMode::Admitted {
            invocation::verify_invocation(&invocation.0.invocation)
                .await
                .map_err(TxError::<B, K>::from)?;
        }

        // Every read uses the same identity-aware graph for authorization.
        // Sync additionally includes its retention grant in that snapshot.
        let mut roots = invocation
            .0
            .parents
            .iter()
            .copied()
            .map(Hash::from)
            .collect::<Vec<_>>();
        if sync_target.is_some() {
            roots.extend(
                options
                    .kv_sync
                    .as_ref()
                    .and_then(|sync| sync.retention_grant),
            );
        }
        let mut requested_spaces_vec = invocation.0.spaces().cloned().collect::<Vec<_>>();
        requested_spaces_vec.sort_unstable();
        requested_spaces_vec.dedup();
        // A replayed read is refused before it is authorized or answered. The
        // replay row is looked up in the graph's own round trip; the spend in
        // the read audit below still decides concurrent first uses.
        let replay = options.replay.as_ref().map(|replay| replay.content_hash);
        let required_spaces: &[SpaceId] = if lifecycle.is_none() {
            &requested_spaces_vec
        } else {
            &[]
        };
        let identity = self.renewal_identity.as_ref().map(|identity| {
            (
                identity.stable_node_did.as_str(),
                identity.renewer_did.as_str(),
                identity.epoch,
                now.unix_timestamp(),
            )
        });
        let (auth_graph, replayed) = match self
            .auth_graph_cache
            .try_load_snapshot_with_primary_validity(
                &self.conn,
                &roots,
                identity,
                required_spaces,
                replay,
            )
            .await
            .map_err(|error| {
                TxError::<B, K>::from(match error {
                    crate::auth_graph::ChainTraversalError::Db(error) => {
                        invocation::Error::Db(error)
                    }
                    crate::auth_graph::ChainTraversalError::LimitExceeded => {
                        invocation::InvocationError::ChainTraversalLimitExceeded.into()
                    }
                })
            })? {
            Some((snapshot, _, replayed)) => (snapshot, replayed),
            None => {
                let (snapshot, lock_aliases, replayed) =
                    crate::auth_graph::AuthGraphSnapshot::load_rows(
                        &self.conn,
                        &roots,
                        identity,
                        self.encryption.as_ref(),
                        required_spaces,
                        replay,
                    )
                    .await
                    .map_err(|error| {
                        TxError::<B, K>::from(match error {
                            crate::auth_graph::ChainTraversalError::Db(error) => {
                                invocation::Error::Db(error)
                            }
                            crate::auth_graph::ChainTraversalError::LimitExceeded => {
                                invocation::InvocationError::ChainTraversalLimitExceeded.into()
                            }
                        })
                    })?;
                if self.auth_graph_cache.enabled() {
                    self.auth_graph_cache
                        .insert_nodes(snapshot.to_cached_nodes(&lock_aliases));
                }
                (snapshot, replayed)
            }
        };
        let replayed = match (replayed, replay) {
            (Some(replayed), _) => replayed,
            (None, Some(replay)) => invocation_replay::Entity::find_by_id(replay)
                .one(&self.conn)
                .await?
                .is_some(),
            (None, None) => false,
        };
        if replayed {
            return Err(TxStoreError::InvocationReplayed);
        }
        // The admitted path keeps its single signature verification at admission;
        // public envelopes were verified above. Both re-check time and authority.
        invocation::authorize_admitted_with_witnesses(
            &self.conn,
            &invocation.0,
            now,
            Some(&auth_graph),
            self.delegated_sql_caveats,
            &self.witness_audiences,
        )
        .await
        .map_err(TxError::<B, K>::from)?;

        space_purge::refuse_absent::<B, K>(&lifecycle)?;
        if lifecycle.is_none() && !requested_spaces_vec.is_empty() {
            let all_hosted = match auth_graph.all_spaces_present(&requested_spaces_vec) {
                Some(present) => present,
                None => {
                    space::Entity::find()
                        .filter(
                            space::Column::Id
                                .is_in(requested_spaces_vec.iter().cloned().map(SpaceIdWrap)),
                        )
                        .count(&self.conn)
                        .await?
                        == requested_spaces_vec.len() as u64
                }
            };
            if !all_hosted {
                return Err(TxError::SpaceNotFound.into());
            }
        }

        let sync_outcome = match sync_target {
            Some((space, prefix, resource)) => {
                let graph = &auth_graph;
                let request =
                    options
                        .kv_sync
                        .as_ref()
                        .ok_or(TxStoreError::KvSyncInvalidRequest(
                            "missing kv/sync request parameters",
                        ))?;
                let parents = invocation
                    .0
                    .parents
                    .iter()
                    .copied()
                    .map(Hash::from)
                    .collect::<Vec<_>>();
                let (not_before, expires_at) = crate::kv_sync::authority_window(graph, &parents);
                let retain_until = match request.retention_grant {
                    Some(grant) => crate::kv_sync::retention_until(
                        graph,
                        &grant,
                        &invocation.0.invoker,
                        &resource,
                        now,
                    )
                    .map_err(TxStoreError::KvSyncRetentionRefused)?,
                    None => None,
                };
                // Only now, with the invocation authorized, is the cursor
                // opened: an unauthorized caller gets 401/403, never 410.
                let (changes, more, cursor) =
                    crate::kv_sync::kv_sync_read(&self.conn, &space, &prefix, request)
                        .await
                        .map_err(|error| match error {
                            crate::kv_sync::KvSyncError::Db(error) => TxStoreError::from(error),
                            crate::kv_sync::KvSyncError::ResetRequired(reason) => {
                                TxStoreError::KvSyncResetRequired(reason)
                            }
                        })?;
                Some(InvocationOutcome::KvSync(Box::new(
                    crate::kv_sync::KvSyncPage {
                        space,
                        prefix,
                        changes,
                        more,
                        cursor,
                        authority: crate::kv_sync::KvSyncAuthority {
                            not_before,
                            expires_at,
                            retain_until,
                        },
                        node_did: None,
                    },
                )))
            }
            _ => None,
        };

        let caps_read_params: Option<CapabilitiesReadParams> = invocation
            .0
            .invocation
            .payload()
            .facts
            .as_ref()
            .and_then(|facts| {
                facts.iter().find_map(|fact| {
                    fact.as_object()
                        .and_then(|object| object.get("capabilitiesReadParams"))
                        .and_then(|value| serde_json::from_value(value.clone()).ok())
                })
            });
        let mut results = sync_outcome.into_iter().collect::<Vec<_>>();
        let caps = invocation
            .0
            .capabilities
            .iter()
            .filter_map(|capability| {
                capability
                    .resource
                    .tinycloud_resource()
                    .and_then(|resource| {
                        Some((
                            resource.space(),
                            resource.service().as_str(),
                            crate::policy_capability::resolve_alias(
                                capability.ability.as_ref().as_ref(),
                            ),
                            resource.path()?,
                        ))
                    })
            })
            .collect::<Vec<_>>();
        let mut kv_lookup = KvReadLookup::fetch(&self.conn, &caps).await;
        // A batch head has no per-key headers, so only a lone head pays for
        // its value's details (TC-2492).
        let lone_capability = caps.len() == 1;
        // TC-3217: a batch read looks every row up before reading any value,
        // so its state names exactly the rows it answers from.
        let mut batch_rows = None;
        if let Some(known) = options.kv_batch_if_none_match.as_ref() {
            let mut rows = Vec::with_capacity(caps.len());
            for &(space, service, ability, path) in &caps {
                if service != "kv" {
                    continue;
                }
                let row = match ability {
                    "tinycloud.kv/get" => kv_lookup
                        .entity(&self.conn, space, path)
                        .await
                        .map_err(|error| TxStoreError::Tx(error.into()))?,
                    "tinycloud.kv/metadata" => kv_lookup.entity(&self.conn, space, path).await?,
                    _ => continue,
                };
                rows.push((space, ability, path, row));
            }
            let state = kv_batch_state(&rows);
            if known.iter().any(|known| known.as_slice() == state.as_ref()) {
                results.push(InvocationOutcome::KvBatchUnchanged(state));
            } else {
                batch_rows = Some((rows.into_iter().map(|(.., row)| row), state));
            }
        }
        let unchanged = matches!(results.last(), Some(InvocationOutcome::KvBatchUnchanged(_)));
        // A live row whose content can't be read is answered as not found,
        // which its state does not describe: that answer carries no state.
        let mut unreadable = false;
        // A read refused as too large still reached its value, so it is
        // audited and spends its replay row like any other read.
        let mut too_large = None;
        for cap in caps {
            match cap {
                (_, "kv", "tinycloud.kv/get" | "tinycloud.kv/metadata", _) if unchanged => {}
                (space, "kv", "tinycloud.kv/get", path) => {
                    let row = match batch_rows.as_mut() {
                        Some((rows, _)) => rows.next().flatten(),
                        None => kv_lookup
                            .entity(&self.conn, space, path)
                            .await
                            .map_err(|error| TxStoreError::Tx(error.into()))?,
                    };
                    let data = match row {
                        Some(entry) => {
                            let data = read_kv_entity(&self.storage, space, entry)
                                .await
                                .map_err(TxStoreError::StoreRead)?;
                            unreadable |= data.is_none();
                            data
                        }
                        None => None,
                    };
                    if let Some(oversized) = oversized_kv_response(&options, data.as_ref()) {
                        too_large = Some(oversized);
                        break;
                    }
                    results.push(InvocationOutcome::KvRead(data));
                }
                (space, "kv", "tinycloud.kv/list", path) => {
                    let (list, truncated) = list_bounded_after(
                        &self.conn,
                        space,
                        path,
                        options.list_limit,
                        options.list_cursor.as_ref(),
                    )
                    .await?;
                    let details = if options.list_entries {
                        let visible = kv_details_visible(
                            &self.conn,
                            &invocation.0,
                            &auth_graph,
                            now,
                            space,
                            &list,
                        )
                        .await?;
                        let mut details = if visible.contains(&true) {
                            kv_list_details(&self.conn, space, &list).await?
                        } else {
                            vec![KvValueDetails::default(); list.len()]
                        };
                        for (details, visible) in details.iter_mut().zip(visible) {
                            if !visible {
                                *details = KvValueDetails::default();
                            }
                        }
                        Some(details)
                    } else {
                        None
                    };
                    results.push(InvocationOutcome::KvList(list, truncated, None, details));
                }
                (space, "kv", "tinycloud.kv/metadata", path) => {
                    let row = match batch_rows.as_mut() {
                        Some((rows, _)) => rows.next().flatten(),
                        None => kv_lookup.entity(&self.conn, space, path).await?,
                    };
                    let visible = match row {
                        Some(_) if lone_capability => kv_details_visible(
                            &self.conn,
                            &invocation.0,
                            &auth_graph,
                            now,
                            space,
                            std::slice::from_ref(path),
                        )
                        .await?
                        .contains(&true),
                        _ => false,
                    };
                    let metadata = match row {
                        Some(entry) if visible => Some(
                            kv_metadata_details(&self.conn, &self.storage, space, entry).await?,
                        ),
                        Some(entry) => {
                            Some((entry.metadata, entry.value, KvValueDetails::default()))
                        }
                        None => None,
                    };
                    results.push(InvocationOutcome::KvMetadata(metadata));
                }
                (space, "capabilities", "tinycloud.capabilities/read", path)
                    if path.as_str() == "all" =>
                {
                    results.push(
                        self.capabilities_outcome::<S>(
                            space,
                            &invocation.0.invoker,
                            caps_read_params.as_ref(),
                        )
                        .await?,
                    );
                }
                _ => {}
            }
        }
        if let Some((_, state)) = batch_rows.filter(|_| !unreadable) {
            results.push(InvocationOutcome::KvBatchState(state));
        }

        let read_audit_start = Instant::now();
        let record_result = self
            .read_audit
            .record_with_replay(&invocation, self.encryption.as_ref(), options.replay)
            .await;
        crate::telemetry::observe_stage(
            crate::telemetry::InvocationStage::ReadAuditWait,
            crate::telemetry::StageOutcome::from(record_result.is_ok()),
            read_audit_start.elapsed(),
        );
        if !record_result.map_err(TxError::<B, K>::from)? {
            return Err(TxStoreError::InvocationReplayed);
        }
        if let Some((size, limit)) = too_large {
            return Err(TxStoreError::KvResponseTooLarge { size, limit });
        }
        Ok((
            TransactResult {
                commits: HashMap::new(),
                skipped_spaces: Vec::new(),
                delegation_cids: Vec::new(),
                proof_abilities: Some(auth_graph.into_abilities()),
            },
            results,
        ))
    }
}

/// A node-internal invocation of `capabilities`, signed by a throwaway key
/// with no proof. Only [`InvokeMode::Internal`] and
/// [`InvokeMode::MeetingPublication`] accept it: their authorization is the
/// trusted caller's, not the invocation's.
fn internal_invocation(
    capabilities: Vec<(
        tinycloud_auth::resource::ResourceId,
        Vec<tinycloud_auth::ucan_capabilities_object::Ability>,
    )>,
) -> Option<Invocation> {
    let jwk = tinycloud_auth::ssi::jwk::JWK::generate_ed25519().ok()?;
    let mut verification_method = tinycloud_auth::resolver::DID_METHODS
        .generate(&jwk, "key")
        .ok()?
        .to_string();
    let fragment = verification_method
        .rsplit_once(':')
        .map(|(_, fragment)| fragment.to_owned())?;
    verification_method.push('#');
    verification_method.push_str(&fragment);
    let delegation = tinycloud_auth::ipld_core::cid::Cid::new_v1(
        0x55,
        tinycloud_auth::multihash_codetable::Code::Blake3_256
            .digest(b"tinycloud/native-share-internal-delegation"),
    );
    let invocation = make_invocation(
        capabilities,
        &delegation,
        &jwk,
        &verification_method,
        (OffsetDateTime::now_utc() + time::Duration::minutes(5)).unix_timestamp() as f64,
        InvocationOptions {
            proof: Some(Vec::new()),
            ..InvocationOptions::default()
        },
    )
    .ok()?;
    let info = crate::util::InvocationInfo::try_from(invocation.clone()).ok()?;
    let serialized = invocation.encode().ok()?.into_bytes();
    Some(crate::events::SerializedEvent(info, serialized))
}

/// The `(space, prefix, resource)` a `tinycloud.kv/sync` invocation reads.
type KvSyncTarget = (SpaceId, Path, Resource);

/// The target of a `tinycloud.kv/sync` invocation, or `None` when it invokes
/// no `kv/sync`. A root resource is canonicalized to an empty prefix and a
/// pathless `kv` resource, so cursors, authority, and retention describe one
/// stable whole-space feed regardless of `{space}/kv` vs `{space}/kv/`.
/// The `(space, path)` of every KV put or delete the invocation carries: what
/// makes `/invoke` run it in a write transaction (and, with
/// [`KvInvokeOptions::replay`], spend its replay row there).
pub fn kv_mutation_keys(invocation: &Invocation) -> Vec<(SpaceId, Path)> {
    invocation
        .0
        .capabilities
        .iter()
        .filter_map(|cap| {
            let resource = cap.resource.tinycloud_resource()?;
            let ability = crate::policy_capability::resolve_alias(cap.ability.as_ref().as_ref());
            if resource.service().as_str() != "kv"
                || !matches!(ability, "tinycloud.kv/put" | "tinycloud.kv/del")
            {
                return None;
            }
            Some((resource.space().clone(), resource.path()?.clone()))
        })
        .collect()
}

/// The `(space, path)` of every `kv/del` among `caps`, the keys whose current
/// row [`SpaceDatabase::invocation_side_effects`] reports as deleted.
fn kv_delete_keys(caps: &[crate::util::Capability]) -> HashSet<(SpaceId, Path)> {
    caps.iter()
        .filter_map(|cap| {
            let resource = cap.resource.tinycloud_resource()?;
            let ability = crate::policy_capability::resolve_alias(cap.ability.as_ref().as_ref());
            if resource.service().as_str() != "kv" || ability != "tinycloud.kv/del" {
                return None;
            }
            Some((resource.space().clone(), resource.path()?.clone()))
        })
        .collect()
}

/// Whether `invocation` both writes KV (a put or delete) and asks for a read
/// answer: `kv/get`, `kv/list`, `kv/metadata`, or `capabilities/read` on
/// `all`, the capabilities [`SpaceDatabase::invocation_side_effects`] answers.
/// Such an invocation answers more than one outcome, which `/invoke` cannot
/// return, so the route refuses it before any work (TC-2986). Keep in step
/// with `invocation_side_effects`: a read capability it starts answering
/// must be counted here too.
pub fn kv_mixes_writes_and_reads(invocation: &Invocation) -> bool {
    let (mut writes, mut reads) = (false, false);
    for cap in &invocation.0.capabilities {
        let Some(resource) = cap.resource.tinycloud_resource() else {
            continue;
        };
        let Some(path) = resource.path() else {
            continue;
        };
        match (
            resource.service().as_str(),
            crate::policy_capability::resolve_alias(cap.ability.as_ref().as_ref()),
        ) {
            ("kv", "tinycloud.kv/put" | "tinycloud.kv/del") => writes = true,
            ("kv", "tinycloud.kv/get" | "tinycloud.kv/list" | "tinycloud.kv/metadata") => {
                reads = true
            }
            ("capabilities", "tinycloud.capabilities/read") if path.as_str() == "all" => {
                reads = true
            }
            _ => {}
        }
    }
    writes && reads
}

fn kv_sync_target(
    invocation: &crate::util::InvocationInfo,
) -> Result<Option<KvSyncTarget>, &'static str> {
    let mut sync = invocation
        .capabilities
        .iter()
        .filter(|cap| cap.ability.as_ref().as_ref() == crate::kv_sync::KV_SYNC_ACTION);
    let Some(capability) = sync.next() else {
        return Ok(None);
    };
    if invocation.capabilities.len() != 1 {
        return Err("tinycloud.kv/sync must be the invocation's only capability");
    }
    let target = capability
        .resource
        .tinycloud_resource()
        .and_then(|resource| {
            (resource.service().as_str() == "kv"
                && resource.query().is_none()
                && resource.fragment().is_none())
            .then(|| {
                let prefix = resource
                    .path()
                    .cloned()
                    .unwrap_or_else(|| "".parse().expect("empty Path is valid"));
                let canonical_resource = Resource::TinyCloud(resource.canonicalize_kv_root());
                (resource.space().clone(), prefix, canonical_resource)
            })
        });
    match target {
        Some((space, prefix, resource)) => Ok(Some((space, prefix, resource))),
        None => Err("tinycloud.kv/sync requires a KV resource without query or fragment"),
    }
}

fn chain_isolation_level<C: ConnectionTrait>(db: &C) -> Option<sea_orm::IsolationLevel> {
    match db.get_database_backend() {
        // SQLite's default transaction mode is serializable; sqlx rejects an
        // explicit SET TRANSACTION isolation statement for SQLite.
        sea_orm::DatabaseBackend::Sqlite => None,
        sea_orm::DatabaseBackend::Postgres | sea_orm::DatabaseBackend::MySql => {
            // Revocation ordering is enforced by the chain-scoped guards held
            // through commit. SERIALIZABLE also made unrelated chains contend
            // on the shared epoch-tip read/write path, producing routine 40001
            // aborts for every authenticated operation class.
            Some(sea_orm::IsolationLevel::ReadCommitted)
        }
    }
}

/// Begin a transaction that will write to the capability database.
///
/// On SQLite the transaction begins with `BEGIN IMMEDIATE`, which takes the
/// database write lock before the transaction reads anything. A deferred
/// transaction pins its snapshot at its first read instead, and any other
/// connection that commits before its first write then makes that write fail
/// with SQLITE_BUSY_SNAPSHOT (517), which busy_timeout cannot retry (TC-899).
/// A concurrent writer (gated or not, in this process or another) waits in
/// SQLite's busy handler instead. sea-orm 1.1 cannot send a custom BEGIN, so
/// the vendored driver takes the hint from `sqlx_core::write_begin` (R3; it
/// replaces the former no-op `UPDATE epoch SET seq = seq WHERE 0` statement).
/// Other backends get exactly `begin_with_config(isolation_level, None)`.
pub async fn begin_write_transaction<C: TransactionTrait>(
    conn: &C,
    isolation_level: Option<sea_orm::IsolationLevel>,
) -> Result<DatabaseTransaction, DbErr> {
    sqlx_core::write_begin::scope(conn.begin_with_config(isolation_level, None)).await
}

/// Returns a `TransactResult` that acknowledges a delegation already durably
/// registered at `retained_hash` without creating new state.
fn already_registered_result(retained_hash: Hash) -> TransactResult {
    TransactResult {
        commits: HashMap::new(),
        skipped_spaces: Vec::new(),
        delegation_cids: vec![retained_hash],
        proof_abilities: None,
    }
}

/// Bounded, privacy-safe diagnostic reason for a failed `/delegate` epoch
/// path. Never carries identifiers, hashes, database error text, or any
/// other request/response content — only this fixed tag and an aggregate
/// count are ever observable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochReconcileReason {
    /// The epoch INSERT failed but `is_pk_epoch_conflict` did not recognize
    /// it as a pk-epoch race, so reconciliation was never attempted.
    ClassifierMiss,
    /// Reconciliation ran but found no delegation row for the retained hash.
    DelegationAbsent,
    /// Reconciliation ran but the ability row count did not match expected.
    AbilityMismatch,
    /// Reconciliation ran but the parent link count did not match expected.
    ParentMismatch,
    /// Reconciliation ran but no event_order row referenced the retained hash.
    EventOrderAbsent,
    /// A read performed during reconciliation itself returned a database error.
    ReconcileReadError,
}

impl EpochReconcileReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::ClassifierMiss => "classifier_miss",
            Self::DelegationAbsent => "delegation_absent",
            Self::AbilityMismatch => "ability_mismatch",
            Self::ParentMismatch => "parent_mismatch",
            Self::EventOrderAbsent => "event_order_absent",
            Self::ReconcileReadError => "reconcile_read_error",
        }
    }

    fn counter(self) -> &'static AtomicU64 {
        static CLASSIFIER_MISS: AtomicU64 = AtomicU64::new(0);
        static DELEGATION_ABSENT: AtomicU64 = AtomicU64::new(0);
        static ABILITY_MISMATCH: AtomicU64 = AtomicU64::new(0);
        static PARENT_MISMATCH: AtomicU64 = AtomicU64::new(0);
        static EVENT_ORDER_ABSENT: AtomicU64 = AtomicU64::new(0);
        static RECONCILE_READ_ERROR: AtomicU64 = AtomicU64::new(0);
        match self {
            Self::ClassifierMiss => &CLASSIFIER_MISS,
            Self::DelegationAbsent => &DELEGATION_ABSENT,
            Self::AbilityMismatch => &ABILITY_MISMATCH,
            Self::ParentMismatch => &PARENT_MISMATCH,
            Self::EventOrderAbsent => &EVENT_ORDER_ABSENT,
            Self::ReconcileReadError => &RECONCILE_READ_ERROR,
        }
    }

    /// Test-observable aggregate count for this reason. Never exposes any
    /// per-request identifier — only the running total.
    pub fn count(self) -> u64 {
        self.counter().load(Ordering::Relaxed)
    }
}

/// Emits the diagnostic seam for a failed `/delegate` epoch path: a stable
/// bounded reason code via `tracing` plus an in-process aggregate count.
/// Carries no identifiers, Authorization bytes, hashes, or database text.
fn record_epoch_reconcile_failure(reason: EpochReconcileReason) {
    reason.counter().fetch_add(1, Ordering::Relaxed);
    tracing::warn!(reason = reason.as_str(), "delegate epoch path failed");
}

/// Post-rollback reconciliation for a confirmed pk-epoch conflict.
///
/// After a failed epoch INSERT (pk-epoch unique violation), the transaction is
/// fully rolled back. This does one bounded read-only pass to verify that the
/// exact delegation is already durably complete — covering the delegation row,
/// abilities, parent links, and event_order presence. Returns the retained CID
/// only when all invariants hold; otherwise preserves the original EpochInsert
/// error. No writes, no retries, no sleep.
async fn reconcile_pk_epoch_delegation<C: ConnectionTrait, S: StorageSetup, K: Secrets>(
    conn: &C,
    retained_hash: Hash,
    expected_ability_count: u64,
    expected_parent_count: u64,
) -> Result<TransactResult, TxError<S, K>> {
    // 1. Delegation row must exist.
    if delegation::Entity::find_by_id(retained_hash)
        .one(conn)
        .await
        .map_err(|e| {
            record_epoch_reconcile_failure(EpochReconcileReason::ReconcileReadError);
            TxError::Db(e)
        })?
        .is_none()
    {
        record_epoch_reconcile_failure(EpochReconcileReason::DelegationAbsent);
        return Err(TxError::EpochInsert(DbErr::Custom(
            "reconcile: delegation row absent after pk-epoch rollback".to_string(),
        )));
    }

    // 2. Exact expected ability count.
    let ability_count = abilities::Entity::find()
        .filter(abilities::Column::Delegation.eq(retained_hash))
        .count(conn)
        .await
        .map_err(|e| {
            record_epoch_reconcile_failure(EpochReconcileReason::ReconcileReadError);
            TxError::Db(e)
        })?;
    if ability_count != expected_ability_count {
        record_epoch_reconcile_failure(EpochReconcileReason::AbilityMismatch);
        return Err(TxError::EpochInsert(DbErr::Custom(format!(
            "reconcile: ability count mismatch: expected {expected_ability_count} got {ability_count}"
        ))));
    }

    // 3. Exact expected parent link count.
    let parent_count = parent_delegations::Entity::find()
        .filter(parent_delegations::Column::Child.eq(retained_hash))
        .count(conn)
        .await
        .map_err(|e| {
            record_epoch_reconcile_failure(EpochReconcileReason::ReconcileReadError);
            TxError::Db(e)
        })?;
    if parent_count != expected_parent_count {
        record_epoch_reconcile_failure(EpochReconcileReason::ParentMismatch);
        return Err(TxError::EpochInsert(DbErr::Custom(format!(
            "reconcile: parent count mismatch: expected {expected_parent_count} got {parent_count}"
        ))));
    }

    // 4. At least one event_order row must reference the retained hash. Its
    //    epoch is not re-verified here: event_order.(epoch, space) carries a
    //    composite foreign key to epoch.(id, space) (see event_order::Relation
    //    in relationships/event_order.rs), so a durably committed event_order
    //    row is schema-guaranteed to reference an existing epoch row — a
    //    second read-based check here could never observe a different
    //    outcome and would only be speculative.
    let event_order_count = event_order::Entity::find()
        .filter(event_order::Column::Event.eq(retained_hash))
        .count(conn)
        .await
        .map_err(|e| {
            record_epoch_reconcile_failure(EpochReconcileReason::ReconcileReadError);
            TxError::Db(e)
        })?;
    if event_order_count == 0 {
        record_epoch_reconcile_failure(EpochReconcileReason::EventOrderAbsent);
        return Err(TxError::EpochInsert(DbErr::Custom(
            "reconcile: no event_order rows after pk-epoch rollback".to_string(),
        )));
    }

    Ok(already_registered_result(retained_hash))
}

/// TC-3443: a carried delegation's failure, for `what` ("delegation <i>").
/// Storage failures are unavailable; every other refusal makes the retire
/// request invalid.
fn carried_refusal<B: StorageSetup, K: Secrets>(
    what: String,
    error: TxError<B, K>,
) -> crate::models::session_retire::SessionRetireError
where
    B::Error: std::fmt::Display,
    K::Error: std::fmt::Display,
{
    use crate::models::session_retire::SessionRetireError;
    match error {
        TxError::Db(_)
        | TxError::EpochInsert(_)
        | TxError::StoreSetup(_)
        | TxError::Secrets(_)
        | TxError::LifecycleUnavailable
        | TxError::Encryption(_)
        | TxError::ReadAudit(_) => SessionRetireError::Unavailable(format!("{what}: {error}")),
        error => SessionRetireError::Invalid(format!("{what}: {error}")),
    }
}

/// Returns the sorted, deduplicated set of roots to lock for a delegation.
/// `retained_hash` (the delegation's own content hash) is always included so
/// that concurrent identical root delegations — which have no parents and would
/// otherwise produce an empty lock set — serialize on the same lock.
fn delegation_guard_roots(retained_hash: Hash, parent_hashes: &[Hash]) -> Vec<Hash> {
    let mut keys: Vec<Hash> = std::iter::once(retained_hash)
        .chain(parent_hashes.iter().copied())
        .collect();
    keys.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
    keys.dedup();
    keys
}

pub(crate) fn is_pk_epoch_conflict(error: &DbErr) -> bool {
    match error {
        DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(db_err)))
        | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(db_err))) => {
            let code_owned = db_err.code();
            let code = code_owned.as_deref();
            if code == Some("23505") && db_err.constraint() == Some("pk-epoch") {
                return true;
            }
            // SQLite extended code 1555 = SQLITE_CONSTRAINT_PRIMARYKEY.
            // The driver omits constraint() for SQLite; match on the table name
            // in the message ("epoch.") to exclude other tables (e.g. epoch_order).
            if matches!(code, Some("1555") | Some("2067")) && db_err.message().contains("epoch.") {
                return true;
            }
            false
        }
        _ => false,
    }
}

/// The `(size, limit)` of a `kv/get` answer larger than the caller's
/// `x-tinycloud-max-response-bytes`, if it is.
fn oversized_kv_response<R>(
    options: &KvInvokeOptions,
    data: Option<&(Metadata, Hash, Content<R>)>,
) -> Option<(u64, u64)> {
    let limit = options.max_response_bytes?;
    let size = data?.2.len();
    (size > limit).then_some((size, limit))
}

/// An outcome of an invocation that writes, as decided inside its KV
/// transaction (TC-2986): complete, or a read that
/// [`SpaceDatabase::answer_after_commit`] runs after COMMIT.
#[allow(clippy::large_enum_variant)]
enum PendingOutcome<R> {
    Done(InvocationOutcome<R>),
    /// A `kv/get`: the live row, resolved inside the transaction so the
    /// read sees this invocation's own write; its block is read after.
    KvRead(SpaceId, Box<Option<current_kv::Model>>),
    KvList(SpaceId, Path),
    CapabilitiesRead(SpaceId),
}

#[derive(Debug)]
pub enum InvocationOutcome<R> {
    /// A page of keys; with `x-tinycloud-list-entries`, also each key's
    /// details, in the same order (TC-2492).
    KvList(Vec<Path>, bool, Option<String>, Option<Vec<KvValueDetails>>),
    /// One page of the `tinycloud.kv/sync` change feed (TC-732).
    KvSync(Box<crate::kv_sync::KvSyncPage>),
    KvDelete(Option<Hash>),
    KvMetadata(Option<(Metadata, Hash, KvValueDetails)>),
    KvWrite(Hash),
    KvBatchWrite(Vec<Path>),
    /// A batch of `kv/get` or `kv/metadata` answers, in request order, with
    /// the batch state they were read from (TC-3217).
    KvBatchRead(Vec<KvBatchReadItem>, Option<Hash>),
    /// The state a batch read answered from (see [`kv_batch_state`]),
    /// following its outcomes (TC-3217).
    KvBatchState(Hash),
    /// A conditional batch read whose state the client already has: no
    /// value was read (TC-3217).
    KvBatchUnchanged(Hash),
    KvRead(Option<(Metadata, Hash, Content<R>)>),
    OpenSessions(HashMap<Hash, Delegation>),
    /// Ordered delegation chain from leaf to root, retaining exact signed bytes.
    DelegationChain(Vec<Delegation>),
    SqlResult(serde_json::Value),
    SqlExport(crate::sql::SqlExportFile),
    DuckDbResult(serde_json::Value),
    DuckDbExport(Vec<u8>),
    DuckDbArrow(Vec<u8>),
    EncryptionDecrypt(crate::encryption_network::DecryptResponseBody),
    /// `tinycloud.space/info`: the space's storage usage, rendered by the node.
    SpaceInfo(serde_json::Value),
    /// Renewal stamp response returned by the normal invocation response path.
    RenewalStamp(serde_json::Value),
}

#[derive(Debug)]
pub struct KvBatchReadItem {
    pub path: Path,
    pub value: Option<KvBatchReadValue>,
}

#[derive(Debug)]
pub struct KvBatchReadValue {
    pub metadata: Metadata,
    pub hash: Hash,
    pub data: Option<Vec<u8>>,
}

/// What the node reports about a live KV value besides its metadata
/// (TC-2492).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvValueDetails {
    /// The stored value's size in bytes, when known.
    pub size: Option<u64>,
    /// When the current value was written: the issue time of the invocation
    /// that wrote it, by the node's clock.
    pub modified: Option<OffsetDateTime>,
}

impl<S: StorageSetup, K: Secrets> From<delegation::Error> for TxError<S, K> {
    fn from(e: delegation::Error) -> Self {
        match e {
            delegation::Error::InvalidDelegation(e) => Self::InvalidDelegation(e),
            delegation::Error::Db(e) => Self::Db(e),
        }
    }
}

impl<S: StorageSetup, K: Secrets> From<invocation::InvocationError> for TxError<S, K> {
    fn from(error: invocation::InvocationError) -> Self {
        match error {
            invocation::InvocationError::Registry(error) => Self::Registry(error),
            error => Self::InvalidInvocation(error),
        }
    }
}

impl<S: StorageSetup, K: Secrets> From<invocation::Error> for TxError<S, K> {
    fn from(e: invocation::Error) -> Self {
        match e {
            invocation::Error::InvalidInvocation(e) => e.into(),
            invocation::Error::Db(e) => Self::Db(e),
        }
    }
}

impl<S: StorageSetup, K: Secrets> From<revocation::Error> for TxError<S, K> {
    fn from(e: revocation::Error) -> Self {
        match e {
            revocation::Error::InvalidRevocation(e) => Self::InvalidRevocation(e),
            revocation::Error::Db(e) => Self::Db(e),
        }
    }
}

/// The delegatees of the delegations in `events`: the DIDs whose session-retire
/// advisory lock storing them takes (TC-4519). Callers hold the matching
/// in-process guards (`acquire_delegatee_guards`) before `BEGIN`.
fn delegation_delegatees(events: &[Event]) -> impl Iterator<Item = &str> {
    events.iter().filter_map(|event| match event {
        Event::Delegation(delegation) => Some(delegation.0.delegate.as_str()),
        _ => None,
    })
}

/// Spaces whose `event_order` a transaction over `events` may append to: the
/// set `transact` locks with `kv_sync::lock_space_sequences`, computed before
/// `BEGIN` so callers can take the matching in-process guards first. A
/// superset is harmless; a missing space would let a writer escape the lock.
async fn sequence_spaces<C: ConnectionTrait>(
    db: &C,
    events: &[Event],
) -> Result<Vec<SpaceId>, DbErr> {
    let mut spaces = HashSet::new();
    let mut revoked = Vec::new();
    for event in events {
        match event {
            Event::Delegation(d) => spaces.extend(d.0.spaces().cloned()),
            Event::Invocation(i, _)
            | Event::InternalInvocation(i, _)
            | Event::AdmittedInvocation(i, _) => spaces.extend(i.0.spaces().cloned()),
            Event::Revocation(r) => revoked.push(Hash::from(r.0.revoked)),
        }
    }
    if !revoked.is_empty() {
        let mut stored = Vec::with_capacity(revoked.len());
        for target in revoked {
            stored.push(stored_revocation_target(db, target).await?);
        }
        for row in event_order::Entity::find()
            .filter(event_order::Column::Event.is_in(stored))
            .all(db)
            .await?
        {
            spaces.insert(row.space.0);
        }
    }
    Ok(spaces.into_iter().collect())
}

/// The stored delegation a revocation's signed target names: the target itself,
/// or the stored historical encoding a canonical CID resolves to. `event_order`
/// records the stored row, so the revocation is sequenced in its spaces.
async fn stored_revocation_target<C: ConnectionTrait>(db: &C, target: Hash) -> Result<Hash, DbErr> {
    Ok(revocation::target_for_cid(db, target)
        .await?
        .map(|delegation| delegation.id)
        .unwrap_or(target))
}

/// Content hashes of signed delegations and revocations whose signatures
/// were checked before their transaction opened (TC-2986). Inside it,
/// [`transact_verified`] checks only their time window, so a slow or forged
/// signature never runs under a space lock. A hash names exact signed bytes,
/// so a check cannot carry over to other bytes.
#[derive(Default, Clone)]
pub struct PreVerified {
    checked: HashSet<Hash>,
    /// Objects pulled from a replication peer's log (also in `checked`):
    /// registered without the "valid now" time check.
    replicated: HashSet<Hash>,
}

impl PreVerified {
    fn from_checked(checked: HashSet<Hash>) -> Self {
        Self {
            checked,
            replicated: HashSet::new(),
        }
    }

    pub(crate) fn contains(&self, hash: &Hash) -> bool {
        self.checked.contains(hash)
    }

    pub(crate) fn is_replicated(&self, hash: &Hash) -> bool {
        self.replicated.contains(hash)
    }

    /// Both sets of checked signatures.
    pub fn union(mut self, other: PreVerified) -> Self {
        self.checked.extend(other.checked);
        self.replicated.extend(other.replicated);
        self
    }

    /// Check a replicated delegation's signature and mark it replicated.
    async fn replicated_delegation<S: StorageSetup, K: Secrets>(
        delegation: &Delegation,
    ) -> Result<Self, TxError<S, K>> {
        delegation::check_signature(&delegation.0.delegation).await?;
        let id = delegation.content_hash();
        Ok(Self {
            checked: HashSet::from([id]),
            replicated: HashSet::from([id]),
        })
    }

    /// Check a replicated revocation's signature and mark it replicated.
    async fn replicated_revocation<S: StorageSetup, K: Secrets>(
        revocation: &Revocation,
    ) -> Result<Self, TxError<S, K>> {
        revocation::check_signature(&revocation.0.revocation).await?;
        let id = crate::hash::hash(&revocation.1);
        Ok(Self {
            checked: HashSet::from([id]),
            replicated: HashSet::from([id]),
        })
    }

    /// Check `delegation`'s signature on `db`, outside any transaction; for a
    /// renewal lease, also the signature of the original it renews.
    pub(crate) async fn delegation<C: ConnectionTrait, S: StorageSetup, K: Secrets>(
        db: &C,
        delegation: &Delegation,
        encryption: Option<&ColumnEncryption>,
    ) -> Result<Self, TxError<S, K>> {
        delegation::check_signature(&delegation.0.delegation).await?;
        let mut checked = HashSet::from([delegation.content_hash()]);
        if crate::renewal::lease_original_from_signed(delegation)?.is_some() {
            checked.insert(
                crate::renewal::preverify_lease_original(db, delegation, encryption).await?,
            );
        }
        Ok(Self::from_checked(checked))
    }

    /// Check `revocation`'s signature, outside any transaction.
    pub(crate) async fn revocation<S: StorageSetup, K: Secrets>(
        revocation: &Revocation,
    ) -> Result<Self, TxError<S, K>> {
        revocation::check_signature(&revocation.0.revocation).await?;
        Ok(Self::from_checked(HashSet::from([crate::hash::hash(
            &revocation.1,
        )])))
    }
}

async fn event_spaces<'a, C: ConnectionTrait>(
    db: &C,
    ev: &'a [(Hash, Event)],
) -> Result<HashMap<SpaceId, Vec<&'a (Hash, Event)>>, DbErr> {
    // get orderings of events listed as revoked by events in the ev list
    let mut spaces = HashMap::<SpaceId, Vec<&'a (Hash, Event)>>::new();
    let mut revoked = Vec::new();
    for (_, e) in ev {
        if let Event::Revocation(r) = e {
            let signed = Hash::from(r.0.revoked);
            revoked.push((signed, stored_revocation_target(db, signed).await?));
        }
    }
    // TC-732: `transact` now calls this before any write. Issue no read when
    // there is nothing to look up: on SQLite a read that opens the
    // transaction's snapshot ahead of its first write turns a concurrent
    // writer's commit into SQLITE_BUSY_SNAPSHOT (517) instead of a busy wait.
    let revoked_events = if revoked.is_empty() {
        Vec::new()
    } else {
        event_order::Entity::find()
            .filter(event_order::Column::Event.is_in(revoked.iter().map(|(_, stored)| *stored)))
            .all(db)
            .await?
    };
    for e in ev {
        match &e.1 {
            Event::Delegation(d) => {
                for space in d.0.spaces() {
                    let entry = spaces.entry(space.clone()).or_default();
                    if !entry.iter().any(|(h, _)| h == &e.0) {
                        entry.push(e);
                    }
                }
            }
            Event::Invocation(i, _) => {
                for space in i.0.spaces() {
                    let entry = spaces.entry(space.clone()).or_default();
                    if !entry.iter().any(|(h, _)| h == &e.0) {
                        entry.push(e);
                    }
                }
            }
            Event::InternalInvocation(i, _) => {
                for space in i.0.spaces() {
                    let entry = spaces.entry(space.clone()).or_default();
                    if !entry.iter().any(|(h, _)| h == &e.0) {
                        entry.push(e);
                    }
                }
            }
            Event::AdmittedInvocation(i, _) => {
                for space in i.0.spaces() {
                    let entry = spaces.entry(space.clone()).or_default();
                    if !entry.iter().any(|(h, _)| h == &e.0) {
                        entry.push(e);
                    }
                }
            }
            Event::Revocation(r) => {
                let signed = Hash::from(r.0.revoked);
                let Some(&(_, stored)) = revoked.iter().find(|(target, _)| *target == signed)
                else {
                    continue;
                };
                for revoked in &revoked_events {
                    if stored == revoked.event {
                        let entry = spaces.entry(revoked.space.0.clone()).or_default();
                        if !entry.iter().any(|(h, _)| h == &e.0) {
                            entry.push(e);
                        }
                    }
                }
            }
        }
    }
    Ok(spaces)
}

/// `sequence_locks_held` lists the spaces whose sequence lock the caller has
/// already taken on `db` (this same transaction) with
/// `kv_sync::lock_space_sequences`; `&[]` when it has taken none.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn transact<S: StorageSetup, K: Secrets>(
    db: &DatabaseTransaction,
    store_setup: &S,
    secrets: &K,
    node_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    events: Vec<Event>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    sequence_locks_held: &[SpaceId],
    delegated_sql_caveats: bool,
    named_keys: bool,
    fence: Option<&crate::space_purge_fence::SpacePurgeFence>,
    registry_spaces: Option<&HashSet<SpaceId>>,
) -> Result<TransactResult, TxError<S, K>> {
    transact_verified(
        db,
        store_setup,
        secrets,
        node_identity,
        events,
        encryption,
        auth_graph,
        sequence_locks_held,
        delegated_sql_caveats,
        named_keys,
        fence,
        &PreVerified::default(),
        registry_spaces,
        None,
    )
    .await
}

/// Local identities used for operations that require an owner or grant party.
pub(crate) struct LocalPrincipals<'a, K> {
    secrets: &'a K,
    identity: [u8; 32],
}

impl<K: Secrets> LocalPrincipals<'_, K> {
    async fn matches(
        &self,
        did: &str,
        spaces: impl Iterator<Item = &SpaceId>,
    ) -> Result<bool, DbErr> {
        if self
            .secrets
            .renewal_seed()
            .is_some_and(|seed| crate::renewal::is_renewal_key(seed, did))
        {
            return Ok(true);
        }
        crate::host_grant::is_own_key(self.secrets, self.identity, did, spaces)
            .await
            .map_err(|error| DbErr::Custom(format!("host key of the space: {error}")))
    }

    pub(crate) async fn contains(
        &self,
        db: &impl ConnectionTrait,
        did: &str,
        named: impl Iterator<Item = &SpaceId>,
    ) -> Result<bool, DbErr> {
        if self.matches(did, named).await? {
            return Ok(true);
        }
        let Some(did_key) = crate::did_resolution::ed25519_public_key(did).and_then(|key| {
            tinycloud_auth::share_email_evidence::ed25519_did_key_from_public_key(&key).ok()
        }) else {
            return Ok(false);
        };
        let hosted: Vec<Resource> = abilities::Entity::find()
            .inner_join(delegation::Entity)
            .filter(delegation::Column::Delegatee.eq(did_key))
            .filter(abilities::Column::Ability.eq(crate::host_grant::HOST_ABILITY))
            .select_only()
            .column(abilities::Column::Resource)
            .distinct()
            .into_tuple()
            .all(db)
            .await?;
        self.matches(did, hosted.iter().filter_map(Resource::space))
            .await
    }

    pub(crate) async fn is_party(
        &self,
        db: &impl ConnectionTrait,
        did: &str,
        grant: Hash,
    ) -> Result<bool, DbErr> {
        let resources: Vec<Resource> = abilities::Entity::find()
            .filter(abilities::Column::Delegation.eq(grant))
            .select_only()
            .column(abilities::Column::Resource)
            .distinct()
            .into_tuple()
            .all(db)
            .await?;
        self.contains(db, did, resources.iter().filter_map(Resource::space))
            .await
    }
}

type FinishBlobs<'a> = (&'a [(SpaceId, Hash, i64)], &'a str);

#[allow(clippy::too_many_arguments)]
async fn transact_with_host_log_notify_and_finish<S: StorageSetup, K: Secrets>(
    db: &DatabaseTransaction,
    store_setup: &S,
    secrets: &K,
    node_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    events: Vec<Event>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    sequence_locks_held: &[SpaceId],
    delegated_sql_caveats: bool,
    named_keys: bool,
    fence: Option<&crate::space_purge_fence::SpacePurgeFence>,
    registry_spaces: Option<&HashSet<SpaceId>>,
    host_log_ctx: Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)>,
    finish_blobs: Option<FinishBlobs<'_>>,
) -> Result<(TransactOutcome, bool), TxError<S, K>> {
    transact_verified_with_witnesses_inner(
        db,
        store_setup,
        secrets,
        node_identity,
        events,
        encryption,
        auth_graph,
        sequence_locks_held,
        delegated_sql_caveats,
        named_keys,
        fence,
        &PreVerified::default(),
        registry_spaces,
        host_log_ctx,
        &[],
        None,
        finish_blobs,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn transact_with_host_log_notify<S: StorageSetup, K: Secrets>(
    db: &DatabaseTransaction,
    store_setup: &S,
    secrets: &K,
    node_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    events: Vec<Event>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    sequence_locks_held: &[SpaceId],
    delegated_sql_caveats: bool,
    named_keys: bool,
    fence: Option<&crate::space_purge_fence::SpacePurgeFence>,
    registry_spaces: Option<&HashSet<SpaceId>>,
    host_log_ctx: Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)>,
) -> Result<TransactOutcome, TxError<S, K>> {
    transact_with_host_log_notify_and_finish(
        db,
        store_setup,
        secrets,
        node_identity,
        events,
        encryption,
        auth_graph,
        sequence_locks_held,
        delegated_sql_caveats,
        named_keys,
        fence,
        registry_spaces,
        host_log_ctx,
        None,
    )
    .await
    .map(|(outcome, _)| outcome)
}

#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn transact_with_host_log<S: StorageSetup, K: Secrets>(
    db: &DatabaseTransaction,
    store_setup: &S,
    secrets: &K,
    node_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    events: Vec<Event>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    sequence_locks_held: &[SpaceId],
    delegated_sql_caveats: bool,
    named_keys: bool,
    fence: Option<&crate::space_purge_fence::SpacePurgeFence>,
    registry_spaces: Option<&HashSet<SpaceId>>,
    host_log_ctx: Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)>,
) -> Result<TransactResult, TxError<S, K>> {
    transact_with_host_log_notify(
        db,
        store_setup,
        secrets,
        node_identity,
        events,
        encryption,
        auth_graph,
        sequence_locks_held,
        delegated_sql_caveats,
        named_keys,
        fence,
        registry_spaces,
        host_log_ctx,
    )
    .await
    .map(|outcome| outcome.result)
}

/// As [`transact`]. The signatures `verified` holds were checked before the
/// transaction (TC-2986); inside it, those events have only their time
/// window checked.
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn transact_verified<S: StorageSetup, K: Secrets>(
    db: &DatabaseTransaction,
    store_setup: &S,
    secrets: &K,
    node_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    events: Vec<Event>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    sequence_locks_held: &[SpaceId],
    delegated_sql_caveats: bool,
    named_keys: bool,
    fence: Option<&crate::space_purge_fence::SpacePurgeFence>,
    verified: &PreVerified,
    registry_spaces: Option<&HashSet<SpaceId>>,
    host_log_ctx: Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)>,
) -> Result<TransactResult, TxError<S, K>> {
    transact_verified_with_witnesses(
        db,
        store_setup,
        secrets,
        node_identity,
        events,
        encryption,
        auth_graph,
        sequence_locks_held,
        delegated_sql_caveats,
        named_keys,
        fence,
        verified,
        registry_spaces,
        host_log_ctx,
        &[],
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn transact_verified_with_witnesses<S: StorageSetup, K: Secrets>(
    db: &DatabaseTransaction,
    store_setup: &S,
    secrets: &K,
    node_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    events: Vec<Event>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    sequence_locks_held: &[SpaceId],
    delegated_sql_caveats: bool,
    named_keys: bool,
    fence: Option<&crate::space_purge_fence::SpacePurgeFence>,
    verified: &PreVerified,
    registry_spaces: Option<&HashSet<SpaceId>>,
    host_log_ctx: Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)>,
    witness_audiences: &[String],
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<TransactResult, TxError<S, K>> {
    transact_verified_with_witnesses_inner(
        db,
        store_setup,
        secrets,
        node_identity,
        events,
        encryption,
        auth_graph,
        sequence_locks_held,
        delegated_sql_caveats,
        named_keys,
        fence,
        verified,
        registry_spaces,
        host_log_ctx,
        witness_audiences,
        local_principals,
        None,
    )
    .await
    .map(|(outcome, _)| outcome.result)
}

#[allow(clippy::too_many_arguments)]
async fn transact_verified_with_witnesses_inner<S: StorageSetup, K: Secrets>(
    db: &DatabaseTransaction,
    store_setup: &S,
    secrets: &K,
    node_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    events: Vec<Event>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    sequence_locks_held: &[SpaceId],
    delegated_sql_caveats: bool,
    named_keys: bool,
    fence: Option<&crate::space_purge_fence::SpacePurgeFence>,
    verified: &PreVerified,
    registry_spaces: Option<&HashSet<SpaceId>>,
    host_log_ctx: Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)>,
    witness_audiences: &[String],
    local_principals: Option<&LocalPrincipals<'_, K>>,
    finish_blobs: Option<FinishBlobs<'_>>,
) -> Result<(TransactOutcome, bool), TxError<S, K>> {
    // for each event, get the hash and the relevent space(s)
    let event_hashes = events
        .into_iter()
        .map(|e| (e.hash(), e))
        .collect::<Vec<(Hash, Event)>>();

    // TC-732: every space this transaction may append to, then the per-space
    // sequence lock, before anything else reads. The `MAX(seq)` below must see
    // every earlier same-space commit, and no later one may commit before
    // this one: that is what makes `seq` commit-ordered on PostgreSQL.
    // A lock this transaction already holds is not asked for again (on
    // PostgreSQL that would only be a re-entrant no-op round-trip).
    let mut event_spaces = event_spaces(db, &event_hashes).await?;
    let mut registry_skipped = Vec::new();
    if let Some(served) = registry_spaces {
        event_spaces.retain(|space, _| {
            if served.contains(space) {
                true
            } else {
                registry_skipped.push(space.clone());
                false
            }
        });
    }
    crate::kv_sync::lock_space_sequences_not_held(db, event_spaces.keys(), sequence_locks_held)
        .await?;
    let renewal_seed = secrets.renewal_seed();
    let renewal_identity = node_identity.map(|identity| {
        (
            &identity.stable_node_did,
            &identity.renewer_did,
            identity.epoch,
        )
    });
    let mut renewal_lease_events = Vec::new();
    for (_, event) in &event_hashes {
        if let Event::Delegation(lease) = event {
            if crate::renewal::lease_original_from_signed(lease)?.is_some() {
                if renewal_identity.is_none() || renewal_seed.is_none() {
                    return Err(crate::renewal::RenewalStoreError::LeaseUnavailable.into());
                }
                renewal_lease_events.push(lease.as_ref());
            }
        }
    }

    // ── Atomic delegation registration ──────────────────────────────────────
    // Verify and register signed bytes before any local activation effects.
    // CID registration is global; registry admission can activate another
    // space later without changing those bytes.
    let mut registered: HashMap<Hash, delegation::DelegationRegistration> = HashMap::new();
    for (hash, event) in &event_hashes {
        if let Event::Delegation(d) = event {
            let reg = if renewal_lease_events
                .iter()
                .any(|lease| lease.content_hash() == *hash)
            {
                delegation::save_owner_renewal_lease(
                    db,
                    d,
                    encryption,
                    verified.contains(hash),
                    local_principals,
                )
                .await?
            } else if verified.is_replicated(hash) {
                delegation::process_replicated(
                    db,
                    d,
                    encryption,
                    delegated_sql_caveats,
                    named_keys,
                    local_principals,
                )
                .await?
            } else {
                delegation::process_with_witnesses(
                    db,
                    d,
                    encryption,
                    delegated_sql_caveats,
                    named_keys,
                    renewal_identity
                        .as_ref()
                        .map(|(stable_node_did, renewer_did, epoch)| {
                            (stable_node_did.as_str(), renewer_did.as_str(), *epoch)
                        }),
                    verified.contains(hash),
                    witness_audiences,
                    local_principals,
                )
                .await?
            };
            space_purge::lock_delegation::<S, K>(db, fence, d).await?;
            registered.insert(*hash, reg);
        }
    }
    if let (Some(seed), Some((stable_node_did, _, renewer_epoch))) =
        (renewal_seed, renewal_identity.as_ref())
    {
        for lease in renewal_lease_events {
            crate::renewal::register_lease(
                db,
                lease,
                seed,
                *renewer_epoch,
                stable_node_did,
                encryption,
                verified,
            )
            .await?;
        }
    }

    let mut activated_delegations: HashMap<SpaceId, HashSet<Hash>> = HashMap::new();
    if registry_spaces.is_some() && !event_spaces.is_empty() {
        let retained: Vec<_> = registered
            .values()
            .filter_map(|registration| match registration {
                delegation::DelegationRegistration::Existing(hash) => Some(*hash),
                delegation::DelegationRegistration::New(_) => None,
            })
            .collect();
        if !retained.is_empty() {
            for (space, event) in event_order::Entity::find()
                .select_only()
                .columns([event_order::Column::Space, event_order::Column::Event])
                .filter(event_order::Column::Event.is_in(retained))
                .filter(
                    event_order::Column::Space.is_in(event_spaces.keys().cloned().map(SpaceIdWrap)),
                )
                .into_tuple::<(SpaceIdWrap, Hash)>()
                .all(db)
                .await?
            {
                activated_delegations
                    .entry(space.0)
                    .or_default()
                    .insert(event);
            }
        }
    }

    // An existing CID participates only in currently admitted spaces where
    // it has never been activated. Repeated registration appends no epochs.
    let event_spaces: HashMap<SpaceId, Vec<&(Hash, Event)>> = event_spaces
        .into_iter()
        .filter_map(|(space, events)| {
            let eligible: Vec<_> = events
                .into_iter()
                .filter(|(hash, event)| {
                    !matches!(event, Event::Delegation(_))
                        || matches!(
                            registered.get(hash),
                            Some(delegation::DelegationRegistration::New(_))
                        )
                        || (registry_spaces.is_some()
                            && !activated_delegations
                                .get(&space)
                                .is_some_and(|events| events.contains(hash)))
                })
                .collect();
            if eligible.is_empty() {
                None
            } else {
                Some((space, eligible))
            }
        })
        .collect();

    // Registry hosting may activate retained grants as membership expands.
    // Unconfigured onboarding still requires a new explicit hosting grant.
    let mut new_spaces = event_hashes
        .iter()
        .filter_map(|(hash, e)| match e {
            Event::Delegation(d)
                if matches!(
                    registered.get(hash),
                    Some(delegation::DelegationRegistration::New(_))
                ) || registry_spaces.is_some() =>
            {
                Some(d.0.capabilities.iter().filter_map(|c| {
                    if let Some(served) = registry_spaces {
                        return c
                            .resource
                            .space()
                            .filter(|space| {
                                served.contains(*space)
                                    && !activated_delegations
                                        .get(*space)
                                        .is_some_and(|events| events.contains(hash))
                            })
                            .cloned()
                            .map(SpaceIdWrap);
                    }
                    match (&c.resource, c.ability.as_ref().as_ref()) {
                        (Resource::TinyCloud(r), "tinycloud.space/host")
                            if r.path().is_none()
                                && r.service().as_str() == "space"
                                && r.query().is_none()
                                && r.fragment().is_none() =>
                        {
                            Some(SpaceIdWrap(r.space().clone()))
                        }
                        _ => None,
                    }
                }))
            }
            _ => None,
        })
        .flatten()
        .collect::<Vec<SpaceIdWrap>>();
    new_spaces.dedup();

    if !new_spaces.is_empty() {
        match space::Entity::insert_many(
            new_spaces
                .iter()
                .cloned()
                .map(|id| space::Model { id })
                .map(space::ActiveModel::from),
        )
        .on_conflict(
            OnConflict::column(space::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(db)
        .await
        {
            Err(DbErr::RecordNotInserted) => (),
            r => {
                r?;
            }
        };
    }

    // For delegation-only transactions, skip spaces that don't exist yet
    // instead of failing with SpaceNotFound
    let is_delegation_only = event_hashes
        .iter()
        .all(|(_, e)| matches!(e, Event::Delegation(_)));

    let (event_spaces, skipped_spaces) = if is_delegation_only {
        let new_space_ids: HashSet<SpaceId> = new_spaces.iter().map(|s| s.0.clone()).collect();
        // Spaces that were just created via new_spaces are definitely existing
        let all_space_ids: Vec<SpaceIdWrap> = event_spaces
            .keys()
            .filter(|s| !new_space_ids.contains(s))
            .cloned()
            .map(SpaceIdWrap)
            .collect();

        let existing: HashSet<SpaceId> = if all_space_ids.is_empty() {
            HashSet::new()
        } else if let Some(present) =
            auth_graph.and_then(|g| g.present_if_all_checked(&all_space_ids))
        {
            present
        } else {
            space::Entity::find()
                .filter(space::Column::Id.is_in(all_space_ids))
                .all(db)
                .await?
                .into_iter()
                .map(|s| s.id.0)
                .collect()
        };

        // new_spaces are always existing (just inserted above)
        let existing: HashSet<SpaceId> = existing.into_iter().chain(new_space_ids).collect();

        let skipped: Vec<SpaceId> = event_spaces
            .keys()
            .filter(|s| !existing.contains(s))
            .cloned()
            .collect();

        let filtered: HashMap<_, _> = event_spaces
            .into_iter()
            .filter(|(s, _)| existing.contains(s))
            .collect();

        (filtered, skipped)
    } else {
        // Non-delegation-only txns must reference spaces that already exist
        // (or are created in this same txn via `new_spaces`). A missing space
        // is a genuine SpaceNotFound (404); checking up-front lets an FK
        // violation on the epoch insert be treated as an integrity error (500)
        // rather than silently coerced to 404.
        let new_space_ids: HashSet<SpaceId> = new_spaces.iter().map(|s| s.0.clone()).collect();
        let to_check: Vec<SpaceIdWrap> = event_spaces
            .keys()
            .filter(|s| !new_space_ids.contains(s))
            .cloned()
            .map(SpaceIdWrap)
            .collect();
        if !to_check.is_empty() {
            let existing: HashSet<SpaceId> = if let Some(present) =
                auth_graph.and_then(|g| g.present_if_all_checked(&to_check))
            {
                present
            } else {
                space::Entity::find()
                    .filter(space::Column::Id.is_in(to_check))
                    .all(db)
                    .await?
                    .into_iter()
                    .map(|s| s.id.0)
                    .collect()
            };
            if event_spaces
                .keys()
                .any(|s| !new_space_ids.contains(s) && !existing.contains(s))
            {
                tracing::error!(
                    requested_spaces = event_spaces.len(),
                    existing_spaces = existing.len(),
                    "invocation referenced a space absent from the database"
                );
                return Err(TxError::SpaceNotFound);
            }
        }
        (event_spaces, vec![])
    };
    let mut skipped_spaces = skipped_spaces;
    skipped_spaces.extend(registry_skipped);

    // If all spaces were filtered out, we still process delegations below
    // but skip epoch/event ordering creation
    if !event_spaces.is_empty() {
        // The next sequence of each space and its current heads (TC-1274):
        // O(#heads) from the `epoch_head` cache, falling back to history only
        // for a space whose cache is not provably current. Spaces with no
        // events stay absent from `max_seqs`, so the later
        // `.remove().unwrap_or(0)` still starts them at sequence 0. The
        // sequence locks taken above are held to commit.
        let head_spaces: Vec<SpaceIdWrap> = event_spaces.keys().cloned().map(SpaceIdWrap).collect();
        let (mut max_seqs, mut heads) = crate::epoch_head::read(db, &head_spaces).await?;

        // get all the orderings and associated data
        let (epoch_order, space_order, event_order, epochs) = event_spaces
            .into_iter()
            .map(|(space, events)| {
                let parents = heads.parents.remove(&space).unwrap_or_default();
                let epoch = epoch_hash(&space, &events, &parents)?;
                let seq = max_seqs.remove(&space).unwrap_or(0);
                Ok((space, (epoch, events, seq, parents)))
            })
            .collect::<Result<HashMap<_, _>, HashError>>()?
            .into_iter()
            .map(|(space, (epoch, hashes, seq, parents))| {
                (
                    parents
                        .iter()
                        .map(|parent| epoch_order::Model {
                            parent: *parent,
                            child: epoch,
                            space: space.clone().into(),
                        })
                        .collect::<Vec<epoch_order::Model>>(),
                    (
                        space.clone(),
                        (
                            seq,
                            epoch,
                            parents,
                            hashes
                                .iter()
                                .enumerate()
                                .map(|(i, (h, _))| (*h, i as i64))
                                .collect::<HashMap<_, _>>(),
                        ),
                    ),
                    hashes
                        .into_iter()
                        .enumerate()
                        .map(|(es, (hash, _))| event_order::Model {
                            event: *hash,
                            space: space.clone().into(),
                            seq,
                            epoch,
                            epoch_seq: es as i64,
                        })
                        .collect::<Vec<event_order::Model>>(),
                    epoch::Model {
                        seq,
                        id: epoch,
                        space: space.into(),
                    },
                )
            })
            .fold(
                (
                    Vec::<epoch_order::Model>::new(),
                    HashMap::<SpaceId, (i64, Hash, Vec<Hash>, HashMap<Hash, i64>)>::new(),
                    Vec::<event_order::Model>::new(),
                    Vec::<epoch::Model>::new(),
                ),
                |(mut eo, mut so, mut ev, mut ep), (eo2, order, ev2, ep2)| {
                    eo.extend(eo2);
                    ev.extend(ev2);
                    so.insert(order.0, order.1);
                    ep.push(ep2);
                    (eo, so, ev, ep)
                },
            );

        let appended = crate::epoch_head::Append {
            epochs,
            epoch_orders: epoch_order,
            event_orders: event_order,
        };
        let mut candidates_finished = false;
        let mut fused_invocation_done = false;
        let mut webhook_enqueued = false;
        let mut pending_host_logs: Vec<(String, &'static str, crate::hlc::HlcStamp, String)> =
            Vec::new();
        let now_ms = crate::hlc::now_ms();
        let issued_at_unix = now_ms / 1000;

        let can_try_full_fusion = db.get_database_backend() == sea_orm::DatabaseBackend::Postgres
            && appended.fits_one_statement()
            && event_hashes.len() == 1
            && matches!(
                event_hashes[0].1,
                Event::Invocation(_, _)
                    | Event::InternalInvocation(_, _)
                    | Event::AdmittedInvocation(_, _)
            );

        if can_try_full_fusion {
            let (hash, ref event) = event_hashes[0];
            let (inv_ref, ops_ref, is_public, is_admitted) = match event {
                Event::Invocation(i, ops) => (i, ops, true, false),
                Event::InternalInvocation(i, ops) => (i, ops, false, false),
                Event::AdmittedInvocation(i, ops) => (i, ops, false, true),
                _ => unreachable!(),
            };
            let versioned_ops: Vec<crate::events::VersionedOperation> = ops_ref
                .iter()
                .cloned()
                .map(|op| {
                    let v = space_order
                        .get(op.space())
                        .and_then(|(s, e, _, h)| Some((s, e, h.get(&hash)?)))
                        .unwrap();
                    op.version(*v.0, *v.1, *v.2)
                })
                .collect();
            let (stamps, receipts) = prepare_kv_host_logs(
                host_log_ctx,
                now_ms,
                issued_at_unix,
                hash,
                &inv_ref.0.invoker,
                ops_ref,
                &space_order,
            )?;
            let now = OffsetDateTime::now_utc();
            if let Some(payload) = invocation::prepare_fused_invocation(
                &inv_ref.0,
                &inv_ref.1,
                &versioned_ops,
                &stamps,
                encryption,
                now,
            )? {
                if is_public {
                    invocation::verify_invocation(&inv_ref.0.invocation).await?;
                } else if is_admitted {
                    inv_ref
                        .0
                        .invocation
                        .payload()
                        .validate_time(None)
                        .map_err(|_| invocation::InvocationError::InvalidTime)?;
                }
                for space in inv_ref.0.spaces() {
                    crate::request_telemetry::observe_space(space);
                }
                if is_public || is_admitted {
                    invocation::validate_with_witnesses(
                        db,
                        &inv_ref.0,
                        Some(now),
                        auth_graph,
                        delegated_sql_caveats,
                        witness_audiences,
                    )
                    .await?;
                }
                let mut binds = Vec::new();
                let (mut ctes, expected, forked) =
                    appended.append_ctes_postgres(&heads, &mut binds);
                let (inv_ctes, _) = invocation::insert_signed_records_ctes_postgres(
                    payload.model,
                    payload.abilities,
                    payload.parents,
                    &payload.writes,
                    true,
                    Some(expected.epochs),
                    &mut binds,
                );
                ctes.extend(inv_ctes);
                let mut selects = crate::epoch_head::Append::count_select_exprs(&expected);
                selects.push("(SELECT count(*)::bigint FROM inv) AS inv_inserted".to_owned());
                let finish_expected = if let Some((blobs, attempt_id)) = finish_blobs {
                    let writes_cte = (!payload.writes.is_empty()).then_some("writes_ins");
                    let (finish_ctes, count) = crate::kv_orphans::finish_candidates_ctes_postgres(
                        blobs, attempt_id, writes_cte, &mut binds,
                    );
                    ctes.extend(finish_ctes);
                    selects.push(
                        "(SELECT count(*)::bigint FROM finish_removed) AS finish_removed"
                            .to_owned(),
                    );
                    selects.push(
                        "(SELECT count(*)::bigint FROM finish_refs WHERE present) AS finish_referenced"
                            .to_owned(),
                    );
                    Some(count)
                } else {
                    None
                };
                let row = db
                    .query_one(Statement::from_sql_and_values(
                        sea_orm::DatabaseBackend::Postgres,
                        format!(
                            "WITH {} SELECT {} FROM epoch_done",
                            ctes.join(", "),
                            selects.join(", ")
                        ),
                        binds,
                    ))
                    .await
                    .map_err(
                        |error| match crate::epoch_head::Append::map_fused_error(error) {
                            crate::epoch_head::AppendError::Epoch(e) => {
                                tracing::error!(
                                    operation = "epoch_insert",
                                    error_class = "database",
                                    "epoch insert failed"
                                );
                                TxError::EpochInsert(e)
                            }
                            crate::epoch_head::AppendError::Other(e) => TxError::Db(e),
                        },
                    )?
                    .ok_or_else(|| {
                        TxError::Db(DbErr::Custom(
                            "fused commit statement returned no row".to_string(),
                        ))
                    })?;
                crate::epoch_head::Append::verify_counts(&expected, &row)?;
                let inv_inserted = row.try_get::<i64>("", "inv_inserted")? > 0;
                if let Some(finish_count) = finish_expected {
                    let referenced = row.try_get::<i64>("", "finish_referenced")?;
                    let removed = row.try_get::<i64>("", "finish_removed")?;
                    crate::kv_orphans::check_finish_counts(finish_count, referenced, removed)?;
                    candidates_finished = true;
                }
                crate::epoch_head::advance(db, &heads, forked).await?;
                if inv_inserted {
                    webhook_enqueued |= invocation::enqueue_kv_webhooks_after_fused(
                        db,
                        payload.hash,
                        &payload.invoker,
                        payload.issued_at,
                        &versioned_ops,
                    )
                    .await?;
                    pending_host_logs.extend(receipts);
                }
                let spaces = inv_ref.0.spaces().cloned().collect::<Vec<_>>();
                for space in &spaces {
                    space_purge::lock_live::<S, K>(db, fence, space, &inv_ref.0.invoker).await?;
                }
                fused_invocation_done = true;
            }
        }

        if fused_invocation_done {
            // Epoch bookkeeping, signed invocation rows, current_kv upsert, and
            // eligible orphan-candidate finish already ran in one statement.
        } else if db.get_database_backend() == sea_orm::DatabaseBackend::Postgres
            && appended.fits_one_statement()
        {
            // TC-4642: the epochs, each space's head, the epoch orderings and
            // the event orderings are one statement on PostgreSQL. Each space's
            // only head is now the epoch just appended: its parents were all of
            // the previous heads.
            appended
                .save_fused(db, &heads)
                .await
                .map_err(|error| match error {
                    crate::epoch_head::AppendError::Epoch(e) => {
                        tracing::error!(
                            operation = "epoch_insert",
                            error_class = "database",
                            "epoch insert failed"
                        );
                        TxError::EpochInsert(e)
                    }
                    crate::epoch_head::AppendError::Other(e) => TxError::Db(e),
                })?;
        } else {
            // save epochs
            epoch::Entity::insert_many(appended.epochs.into_iter().map(epoch::ActiveModel::from))
                .exec(db)
                .await
                .map_err(|e| {
                    tracing::error!(
                        operation = "epoch_insert",
                        error_class = "database",
                        "epoch insert failed"
                    );
                    TxError::EpochInsert(e)
                })?;

            // Each space's only head is now the epoch just appended: its
            // parents were all of the previous heads.
            crate::epoch_head::advance(
                db,
                &heads,
                space_order
                    .iter()
                    .map(|(space, (seq, epoch, _, _))| (SpaceIdWrap(space.clone()), *epoch, *seq))
                    .collect(),
            )
            .await?;

            // save epoch orderings
            if !appended.epoch_orders.is_empty() {
                epoch_order::Entity::insert_many(
                    appended
                        .epoch_orders
                        .into_iter()
                        .map(epoch_order::ActiveModel::from),
                )
                .exec(db)
                .await?;
            }

            // save event orderings
            event_order::Entity::insert_many(
                appended
                    .event_orders
                    .into_iter()
                    .map(event_order::ActiveModel::from),
            )
            .exec(db)
            .await?;
        }

        let mut delegation_cids = Vec::new();
        if !fused_invocation_done {
            for (hash, event) in event_hashes {
                let fence_targets = match &event {
                    Event::Invocation(i, _)
                    | Event::InternalInvocation(i, _)
                    | Event::AdmittedInvocation(i, _) => Some((
                        i.0.spaces().cloned().collect::<Vec<_>>(),
                        i.0.invoker.clone(),
                    )),
                    Event::Revocation(r) => Some((
                        space_order
                            .iter()
                            .filter(|(_, (_, _, _, hashes))| hashes.contains_key(&hash))
                            .map(|(space, _)| space.clone())
                            .collect(),
                        r.0.revoker.clone(),
                    )),
                    Event::Delegation(_) => None,
                };
                match event {
                    Event::Delegation(_) => {
                        // Already registered atomically before epoch construction.
                        // Do not call delegation::process again.
                        if let Some(reg) = registered.get(&hash) {
                            delegation_cids.push(reg.hash());
                        }
                        if let Some((clock, _)) = host_log_ctx {
                            let mut affected: Vec<&SpaceId> = space_order
                                .iter()
                                .filter(|(_, (_, _, _, hashes))| hashes.contains_key(&hash))
                                .map(|(space, _)| space)
                                .collect();
                            affected.sort_by_key(|s| s.to_string());
                            if !affected.is_empty() {
                                let object_id_hex = hex::encode(Vec::<u8>::from(hash));
                                let cid = hash.to_cid(0x55).to_string();
                                for space in affected {
                                    let space_str = space.to_string();
                                    let op_hash = crate::host_log::compute_auth_op_hash(
                                        &space_str,
                                        "delegation",
                                        &hash,
                                    );
                                    let stamp = clock.tick(now_ms, op_hash);
                                    let payload = crate::host_log::AuthLogPayload {
                                        auth_kind: "delegation".to_string(),
                                        object_id_hex: object_id_hex.clone(),
                                        cid: cid.clone(),
                                    };
                                    let payload_json = serde_json::to_string(&payload)
                                        .map_err(|e| DbErr::Custom(e.to_string()))?;
                                    pending_host_logs.push((
                                        space_str,
                                        crate::host_log::HOST_LOG_KIND_AUTH,
                                        stamp,
                                        payload_json,
                                    ));
                                }
                            }
                        }
                    }
                    Event::Invocation(i, ops) => {
                        let (stamps, receipts) = prepare_kv_host_logs(
                            host_log_ctx,
                            now_ms,
                            issued_at_unix,
                            hash,
                            &i.0.invoker,
                            &ops,
                            &space_order,
                        )?;
                        let (_, inserted, enqueued) = invocation::process_stamped_with_witnesses(
                            db,
                            *i,
                            ops.into_iter()
                                .map(|op| {
                                    let v = space_order
                                        .get(op.space())
                                        .and_then(|(s, e, _, h)| Some((s, e, h.get(&hash)?)))
                                        .unwrap();
                                    op.version(*v.0, *v.1, *v.2)
                                })
                                .collect(),
                            &stamps,
                            encryption,
                            auth_graph,
                            delegated_sql_caveats,
                            witness_audiences,
                        )
                        .await?;
                        if inserted {
                            webhook_enqueued |= enqueued;
                            pending_host_logs.extend(receipts);
                        }
                    }
                    Event::InternalInvocation(i, ops) => {
                        let (stamps, receipts) = prepare_kv_host_logs(
                            host_log_ctx,
                            now_ms,
                            issued_at_unix,
                            hash,
                            &i.0.invoker,
                            &ops,
                            &space_order,
                        )?;
                        let (_, inserted, enqueued) = invocation::process_internal_stamped(
                            db,
                            *i,
                            ops.into_iter()
                                .map(|op| {
                                    let v = space_order
                                        .get(op.space())
                                        .and_then(|(s, e, _, h)| Some((s, e, h.get(&hash)?)))
                                        .unwrap();
                                    op.version(*v.0, *v.1, *v.2)
                                })
                                .collect(),
                            &stamps,
                            encryption,
                        )
                        .await?;
                        if inserted {
                            webhook_enqueued |= enqueued;
                            pending_host_logs.extend(receipts);
                        }
                    }
                    Event::AdmittedInvocation(i, ops) => {
                        let (stamps, receipts) = prepare_kv_host_logs(
                            host_log_ctx,
                            now_ms,
                            issued_at_unix,
                            hash,
                            &i.0.invoker,
                            &ops,
                            &space_order,
                        )?;
                        let (_, inserted, enqueued) =
                            invocation::process_admitted_stamped_with_witnesses(
                                db,
                                *i,
                                ops.into_iter()
                                    .map(|op| {
                                        let v = space_order
                                            .get(op.space())
                                            .and_then(|(s, e, _, h)| Some((s, e, h.get(&hash)?)))
                                            .unwrap();
                                        op.version(*v.0, *v.1, *v.2)
                                    })
                                    .collect(),
                                &stamps,
                                encryption,
                                auth_graph,
                                delegated_sql_caveats,
                                witness_audiences,
                            )
                            .await?;
                        if inserted {
                            webhook_enqueued |= enqueued;
                            pending_host_logs.extend(receipts);
                        }
                    }
                    Event::Revocation(r) => {
                        let was_new = host_log_ctx.is_some()
                            && revocation::Entity::find_by_id(hash)
                                .one(db)
                                .await?
                                .is_none();
                        if verified.is_replicated(&hash) {
                            revocation::process_replicated(db, *r, local_principals).await?;
                        } else {
                            revocation::process_with(
                                db,
                                *r,
                                verified.contains(&hash),
                                local_principals,
                            )
                            .await?;
                        }
                        for (space, (_, _, _, hashes)) in &space_order {
                            if hashes.contains_key(&hash) {
                                crate::request_telemetry::observe_space(space);
                            }
                        }
                        if was_new {
                            if let Some((clock, _)) = host_log_ctx {
                                let mut affected: Vec<&SpaceId> = space_order
                                    .iter()
                                    .filter(|(_, (_, _, _, hashes))| hashes.contains_key(&hash))
                                    .map(|(space, _)| space)
                                    .collect();
                                affected.sort_by_key(|s| s.to_string());
                                if !affected.is_empty() {
                                    let object_id_hex = hex::encode(Vec::<u8>::from(hash));
                                    let cid = hash.to_cid(0x55).to_string();
                                    for space in affected {
                                        let space_str = space.to_string();
                                        let op_hash = crate::host_log::compute_auth_op_hash(
                                            &space_str,
                                            "revocation",
                                            &hash,
                                        );
                                        let stamp = clock.tick(now_ms, op_hash);
                                        let payload = crate::host_log::AuthLogPayload {
                                            auth_kind: "revocation".to_string(),
                                            object_id_hex: object_id_hex.clone(),
                                            cid: cid.clone(),
                                        };
                                        let payload_json = serde_json::to_string(&payload)
                                            .map_err(|e| DbErr::Custom(e.to_string()))?;
                                        pending_host_logs.push((
                                            space_str,
                                            crate::host_log::HOST_LOG_KIND_AUTH,
                                            stamp,
                                            payload_json,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                };
                if let Some((spaces, actor)) = fence_targets {
                    for space in &spaces {
                        space_purge::lock_live::<S, K>(db, fence, space, &actor).await?;
                    }
                }
            }
        } // !fused_invocation_done

        if let Some((_, signer)) = host_log_ctx {
            crate::host_log::append_host_log_entries(db, signer, pending_host_logs).await?;
        }

        for space in new_spaces {
            store_setup
                .create(&space.0)
                .await
                .map_err(TxError::StoreSetup)?;
            secrets
                .save_keypair(&space.0)
                .await
                .map_err(TxError::Secrets)?;
        }

        Ok((
            TransactOutcome {
                result: TransactResult {
                    commits: space_order
                        .into_iter()
                        .map(|(o, (seq, rev, consumed_epochs, h))| {
                            (
                                o,
                                Commit {
                                    seq,
                                    rev,
                                    consumed_epochs,
                                    committed_events: h.keys().cloned().collect(),
                                },
                            )
                        })
                        .collect(),
                    skipped_spaces,
                    delegation_cids,
                    proof_abilities: None,
                },
                webhook_enqueued,
            },
            candidates_finished,
        ))
    } else {
        // All spaces were skipped (delegation-only with no existing spaces).
        // Delegations are already registered; collect their CIDs.
        let mut delegation_cids = Vec::new();
        for (hash, event) in event_hashes {
            match event {
                Event::Delegation(_) => {
                    if let Some(reg) = registered.get(&hash) {
                        delegation_cids.push(reg.hash());
                    }
                }
                Event::Invocation(i, _ops) => {
                    invocation::process_stamped_with_witnesses(
                        db,
                        *i,
                        Vec::new(),
                        &[],
                        encryption,
                        auth_graph,
                        delegated_sql_caveats,
                        witness_audiences,
                    )
                    .await?;
                }
                Event::InternalInvocation(i, _ops) => {
                    invocation::process_internal(db, *i, Vec::new(), encryption).await?;
                }
                Event::AdmittedInvocation(i, _ops) => {
                    invocation::process_admitted_stamped_with_witnesses(
                        db,
                        *i,
                        Vec::new(),
                        &[],
                        encryption,
                        auth_graph,
                        delegated_sql_caveats,
                        witness_audiences,
                    )
                    .await?;
                }
                Event::Revocation(r) => {
                    if verified.is_replicated(&hash) {
                        revocation::process_replicated(db, *r, local_principals).await?;
                    } else {
                        revocation::process_with(
                            db,
                            *r,
                            verified.contains(&hash),
                            local_principals,
                        )
                        .await?;
                    }
                }
            };
        }

        for space in new_spaces {
            store_setup
                .create(&space.0)
                .await
                .map_err(TxError::StoreSetup)?;
            secrets
                .save_keypair(&space.0)
                .await
                .map_err(TxError::Secrets)?;
        }

        Ok((
            TransactOutcome {
                result: TransactResult {
                    commits: HashMap::new(),
                    skipped_spaces,
                    delegation_cids,
                    proof_abilities: None,
                },
                webhook_enqueued: false,
            },
            false,
        ))
    }
}

type HostLogOrderMap = HashMap<SpaceId, (i64, Hash, Vec<Hash>, HashMap<Hash, i64>)>;
type PreparedKvHostLogs = (
    Vec<Option<invocation::KvOpStamp>>,
    Vec<(String, &'static str, crate::hlc::HlcStamp, String)>,
);

/// The stamp a `current_kv` row is ordered by. A value or deletion written
/// while replication was off has none; it is ordered by the time this host
/// saved it, with counter 0 and the hash it would have been stamped with
/// ([`crate::host_log::compute_kv_op_hash`]). So a stamped write of the same
/// millisecond wins when its counter is above 0, and otherwise the greater
/// hash wins, whichever host compares them.
///
/// A row deleted here still names the deleted write, and keeps that write's
/// stamp when the deletion got none. Such a deletion is ordered by its own
/// time, and never before the stamp it left in place. Of several deletions of
/// one write the latest counts, and of equal times the greatest invocation id.
async fn stored_kv_stamp<C: ConnectionTrait>(
    db: &C,
    row: &current_kv::Model,
) -> Result<crate::hlc::HlcStamp, DbErr> {
    let stored =
        crate::hlc::HlcStamp::from_db_cols(row.stamp_l, row.stamp_c, row.stamp_h.as_deref());
    let deletion = if row.deleted {
        kv_delete::Entity::find()
            .select_only()
            .column(kv_delete::Column::InvocationId)
            .filter(kv_delete::Column::DeletedInvocationId.eq(row.invocation))
            .filter(kv_delete::Column::Space.eq(row.space.clone()))
            .filter(kv_delete::Column::Key.eq(row.key.0.as_str()))
            .inner_join(invocation::Entity)
            .order_by_desc(invocation::Column::IssuedAt)
            .order_by_desc(kv_delete::Column::InvocationId)
            .into_tuple::<Hash>()
            .one(db)
            .await?
    } else {
        None
    };
    if let (Some(stamp), None) = (stored, deletion) {
        return Ok(stamp);
    }
    let saved_by = deletion.unwrap_or(row.invocation);
    let (op, value) = if row.deleted {
        ("del", None)
    } else {
        ("put", Some(&row.value))
    };
    let h = crate::host_log::compute_kv_op_hash(
        &row.space.0.to_string(),
        row.key.0.as_str(),
        op,
        &saved_by,
        value,
    );
    if let Some(stamp) = stored.filter(|stamp| stamp.h == h) {
        return Ok(stamp);
    }
    let saved_at = invocation::Entity::find_by_id(saved_by)
        .select_only()
        .column(invocation::Column::IssuedAt)
        .into_tuple::<OffsetDateTime>()
        .one(db)
        .await?
        .ok_or_else(|| {
            DbErr::RecordNotFound("the invocation of a current KV row is not stored".to_string())
        })?;
    let saved = crate::hlc::HlcStamp {
        l: saved_at.unix_timestamp() * 1_000 + i64::from(saved_at.millisecond()),
        c: 0,
        h,
    };
    Ok(stored.map_or(saved, |stamp| stamp.max(saved)))
}

fn prepare_kv_host_logs(
    host_log_ctx: Option<(&crate::hlc::HlcClock, &crate::host_log::HostSigner)>,
    now_ms: i64,
    issued_at_unix: i64,
    invocation_hash: Hash,
    invoker: &str,
    ops: &[Operation],
    space_order: &HostLogOrderMap,
) -> Result<PreparedKvHostLogs, DbErr> {
    let Some((clock, signer)) = host_log_ctx else {
        return Ok((Vec::new(), Vec::new()));
    };
    let origin_host = signer.host_did().to_string();
    let invocation_hash_hex = hex::encode(Vec::<u8>::from(invocation_hash));
    let mut stamps = Vec::with_capacity(ops.len());
    let mut receipts = Vec::with_capacity(ops.len());
    for op in ops {
        if !space_order.contains_key(op.space()) {
            stamps.push(None);
            continue;
        }
        match op {
            Operation::KvWrite {
                space,
                key,
                value,
                generation,
                metadata,
                size,
            } => {
                let space_str = space.to_string();
                let op_hash = crate::host_log::compute_kv_op_hash(
                    &space_str,
                    key.as_str(),
                    "put",
                    &invocation_hash,
                    Some(value),
                );
                let stamp = clock.tick(now_ms, op_hash);
                stamps.push(Some(invocation::KvOpStamp {
                    stamp,
                    origin_host: origin_host.clone(),
                }));
                let payload = crate::host_log::KvReceiptPayload {
                    op: "put".to_string(),
                    key: key.to_string(),
                    invocation_hash_hex: invocation_hash_hex.clone(),
                    invoker: invoker.to_string(),
                    issued_at_unix,
                    value_hash_hex: Some(hex::encode(value.as_ref())),
                    size: Some(*size),
                    generation: Some(*generation),
                    metadata: Some(metadata.0.clone()),
                    origin_host: origin_host.clone(),
                };
                let payload_json =
                    serde_json::to_string(&payload).map_err(|e| DbErr::Custom(e.to_string()))?;
                receipts.push((
                    space_str,
                    crate::host_log::HOST_LOG_KIND_RECEIPT,
                    stamp,
                    payload_json,
                ));
            }
            Operation::KvDelete { space, key, .. } => {
                let space_str = space.to_string();
                let op_hash = crate::host_log::compute_kv_op_hash(
                    &space_str,
                    key.as_str(),
                    "del",
                    &invocation_hash,
                    None,
                );
                let stamp = clock.tick(now_ms, op_hash);
                stamps.push(Some(invocation::KvOpStamp {
                    stamp,
                    origin_host: origin_host.clone(),
                }));
                let payload = crate::host_log::KvReceiptPayload {
                    op: "del".to_string(),
                    key: key.to_string(),
                    invocation_hash_hex: invocation_hash_hex.clone(),
                    invoker: invoker.to_string(),
                    issued_at_unix,
                    value_hash_hex: None,
                    size: None,
                    generation: None,
                    metadata: None,
                    origin_host: origin_host.clone(),
                };
                let payload_json =
                    serde_json::to_string(&payload).map_err(|e| DbErr::Custom(e.to_string()))?;
                receipts.push((
                    space_str,
                    crate::host_log::HOST_LOG_KIND_RECEIPT,
                    stamp,
                    payload_json,
                ));
            }
        }
    }
    Ok((stamps, receipts))
}

async fn list<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    prefix: &Path,
) -> Result<Vec<Path>, DbErr> {
    list_bounded(db, space_id, prefix, None)
        .await
        .map(|(paths, _)| paths)
}

async fn list_bounded<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    prefix: &Path,
    limit: Option<usize>,
) -> Result<(Vec<Path>, bool), DbErr> {
    list_bounded_after(db, space_id, prefix, limit, None).await
}

/// Whether `key` lies inside the KV prefix `prefix`, by whole path segments.
///
/// This is the rule `ResourceId::extends` applies to delegation scope (and the
/// hooks `scope_extends` applies to subscriptions): a grant on `docs` covers
/// `docs` and `docs/a` but not `docsecret/x`, and a grant on `notes/` covers
/// everything that starts with `notes/`. Matching is byte-exact, so `DOCS/x` is
/// never inside `docs`.
///
/// The empty prefix covers the whole space. That is where this rule departs
/// from `ResourceId::extends`, under which an empty base path covers only the
/// empty key and keys starting with `/`. The departure is deliberate: a
/// path-less `kv/list` lists the whole space. `tinycloud.kv/sync` rejects an
/// empty prefix (TC-732), so a feed's scope never depends on the difference.
pub fn kv_prefix_covers(prefix: &str, key: &str) -> bool {
    prefix.is_empty()
        || key
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || prefix.ends_with('/') || rest.starts_with('/'))
}

/// A list cursor must name a key inside the listed prefix; no cursor is fine.
fn kv_list_cursor_in_prefix(prefix: &Path, cursor: Option<&Path>) -> bool {
    cursor.is_none_or(|cursor| kv_prefix_covers(prefix.as_str(), cursor.as_str()))
}

/// Compare arbitrary resource columns in byte order on every backend. See
/// `byte_ordered_resource` for why a column's native collation is not trusted.
///
/// A byte-ordered half-open range selects descendants without `LIKE`
/// wildcards or backend-specific escaping. For prefixes without a trailing
/// slash, also match the bare key itself.
fn prefix_condition(
    backend: DbBackend,
    column: impl Into<SimpleExpr> + Clone,
    prefix: &str,
) -> Option<Condition> {
    if prefix.is_empty() {
        return None;
    }
    let (lower, bare_prefix) = if prefix.ends_with('/') {
        (prefix.to_owned(), false)
    } else {
        (format!("{prefix}/"), true)
    };
    let upper = format!("{}0", &lower[..lower.len() - 1]);
    let descendants = Condition::all()
        .add(byte_ordered(backend, column.clone()).gte(lower))
        .add(byte_ordered(backend, column.clone()).lt(upper));
    Some(if bare_prefix {
        Condition::any()
            .add(byte_ordered(backend, column.clone()).eq(prefix))
            .add(descendants)
    } else {
        descendants
    })
}

pub(crate) fn kv_prefix_condition(backend: DbBackend, prefix: &str) -> Option<Condition> {
    prefix_condition(
        backend,
        Expr::col((current_kv::Entity, current_kv::Column::Key)),
        prefix,
    )
}

/// The `list_bounded_after` query. Paging compares (`key > after`) and orders
/// (`ORDER BY key`) in one collation -- the column's own -- inside SQL, so a
/// page boundary can never skip or repeat a key; membership is decided by the
/// byte-ordered `kv_prefix_condition`. One more row than `limit` is fetched to
/// detect truncation.
fn kv_list_statement(
    backend: DbBackend,
    space_id: &SpaceId,
    prefix: &Path,
    limit: Option<usize>,
    after: Option<&Path>,
) -> Statement {
    let mut condition = Condition::all()
        .add(Expr::col(current_kv::Column::Deleted).eq(false))
        .add(
            Expr::col((current_kv::Entity, current_kv::Column::Space))
                .eq(SpaceIdWrap(space_id.clone())),
        );
    if let Some(prefix) = kv_prefix_condition(backend, prefix.as_str()) {
        condition = condition.add(prefix);
    }
    if let Some(after) = after {
        condition = condition
            .add(Expr::col((current_kv::Entity, current_kv::Column::Key)).gt(after.as_str()));
    }
    let mut query = Query::select();
    query
        .column((current_kv::Entity, current_kv::Column::Key))
        .from(current_kv::Entity)
        .cond_where(condition)
        .order_by((current_kv::Entity, current_kv::Column::Key), Order::Asc);
    if let Some(limit) = limit {
        query.limit(limit.saturating_add(1) as u64);
    }
    backend.build(&query)
}

/// List live keys inside `prefix` (by `kv_prefix_covers`), at most `limit` of
/// them, strictly after the keyset cursor `after`. Callers validate `after`
/// against `prefix`.
async fn list_bounded_after<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    prefix: &Path,
    limit: Option<usize>,
    after: Option<&Path>,
) -> Result<(Vec<Path>, bool), DbErr> {
    let statement = kv_list_statement(db.get_database_backend(), space_id, prefix, limit, after);
    let mut list = db
        .query_all(statement)
        .await?
        .into_iter()
        .map(|row| row.try_get::<String>("", current_kv::Column::Key.as_str()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|key| key.parse())
        .collect::<Result<Vec<Path>, _>>()
        .map_err(|error| DbErr::Custom(format!("invalid persisted KV path: {error}")))?;
    let truncated = limit.is_some_and(|limit| list.len() > limit);
    if let Some(limit) = limit {
        list.truncate(limit);
    }
    Ok((list, truncated))
}

/// Walk one representative per file and one per subtree in byte order. A file
/// can also be a folder, so allow two hits per child including the lookahead.
/// A folder whose name is a prefix of the cursor can still sort after it
/// ("b/x" > "b-"). Allow one extra hit per possible cursor prefix too.
///
/// The reverse can happen at the far end of the walk: "a-" sorts before
/// "a/x", but the child "a" must come first. The only names we can have
/// missed are proper prefixes of the last name, followed there by a byte
/// below '/'. Check those folder ranges in the same statement/snapshot.
fn child_seeks(
    backend: DbBackend,
    space: &SpaceId,
    base: &str,
    limit: usize,
    after: Option<&Path>,
) -> Result<Statement, DbErr> {
    let start = after.map_or(base, Path::as_str).max(base);
    let budget = limit
        .saturating_add(1)
        .saturating_mul(2)
        .saturating_add(start.len().saturating_sub(base.len()))
        .saturating_add(1);
    // Compare and seek in the existing (space, deleted, key) byte-order index.
    // Append the smallest storable character for a strict file successor.
    // SQLite string functions stop at NUL, so use byte offsets on blobs there.
    let (param, key, width, slash, successor, text, before_slash) = match backend {
        DbBackend::Postgres => (
            "$",
            r#"key COLLATE "C""#,
            base.chars().count(),
            "strpos(substr(k, $3 + 1), '/')",
            "k || chr(1)",
            "k",
            r#"substr(k, pos + 1, 1) COLLATE "C" < '/'"#,
        ),
        DbBackend::Sqlite => (
            "?",
            "key COLLATE BINARY",
            base.len(),
            "instr(substr(CAST(k AS BLOB), ?3 + 1), x'2f')",
            "k || char(0)",
            "CAST(k AS BLOB)",
            "substr(CAST(k AS BLOB), pos + 1, 1) < x'2f'",
        ),
        DbBackend::MySql => unreachable!(),
    };
    let mut args = vec![
        SpaceIdWrap(space.clone()).into(),
        start.into(),
        i32::try_from(width)
            .map_err(|_| DbErr::Custom("KV prefix exceeds SQL substring range".into()))?
            .into(),
        (budget.min(i64::MAX as usize) as i64).into(),
    ];
    let mut scope = format!("space = {param}1 AND deleted = FALSE");
    if let Some(parent) = base.strip_suffix('/') {
        scope.push_str(&format!(" AND {key} < {param}5"));
        args.push(format!("{parent}0").into());
    }
    // On wide PostgreSQL pages a single bounded range read is cheaper than
    // seeking for every sibling. Send one representative per child (the
    // last key, so we can resume from the maximum). Only resume if the
    // raw range filled, counting distinct children toward the budget.
    let (head, seed, rows) = if backend == DbBackend::Postgres {
        (
            format!("head(k, hits) AS (
                SELECT max(k), count(*) FROM (
                    SELECT {key} AS k FROM current_kv WHERE {scope} AND {key} > $2
                    ORDER BY {key} LIMIT $4
                ) first_keys
                GROUP BY split_part(substr(k, $3 + 1), '/', 1)
            ),"),
            "SELECT max(k), count(*) FROM head HAVING sum(hits) = $4".to_owned(),
            "SELECT k AS key FROM head UNION ALL SELECT k FROM walk WHERE k > (SELECT max(k) FROM head)",
        )
    } else {
        (
            String::new(),
            format!(
                "SELECT (SELECT {key} FROM current_kv WHERE {scope} AND {key} > ?2
                     ORDER BY {key} LIMIT 1), 1"
            ),
            "SELECT k AS key FROM walk WHERE k IS NOT NULL",
        )
    };
    // A folder's descendants occupy [name + '/', name + '0'). Jump over
    // them only after seeing the slash, so punctuation siblings survive.
    // Bound probes by the immediate child alone, excluding the parent
    // and any nested suffix. For an unusually long child name,
    // finish the remaining range linearly in the same snapshot. A NULL
    // lower bound makes that last arm empty on the normal seek path.
    const MAX_BOUNDARY: usize = 512;
    let sql = format!(
        "WITH RECURSIVE {head} walk(k, n) AS (
           {seed}
           UNION ALL
           SELECT (SELECT {key} FROM current_kv WHERE {scope} AND {key} >=
                     CASE WHEN {slash} = 0 THEN {successor}
                          ELSE CAST(substr({text}, 1, {param}3 + {slash} - 1) AS TEXT) || '0' END
                   ORDER BY {key} LIMIT 1), n + 1
           FROM walk WHERE k IS NOT NULL AND n < {param}4
         ), cutoff(k, size) AS (
           SELECT k, CASE WHEN {slash} = 0 THEN length({text}) - {param}3 ELSE {slash} - 1 END
           FROM walk WHERE n = {param}4
         ), boundary(k, pos, last_pos) AS (
           SELECT k, {param}3, {param}3 + size FROM cutoff WHERE size <= {MAX_BOUNDARY}
           UNION ALL
           SELECT k, pos + 1, last_pos FROM boundary WHERE pos + 1 < last_pos
         )
         {rows}
         UNION ALL
         SELECT CAST(substr({text}, 1, pos) AS TEXT) || '/' FROM boundary
         WHERE pos < last_pos AND {before_slash}
           AND EXISTS (SELECT 1 FROM current_kv WHERE {scope}
             AND {key} >= CAST(substr({text}, 1, pos) AS TEXT) || '/'
             AND {key} < CAST(substr({text}, 1, pos) AS TEXT) || '0')
         UNION ALL
         SELECT {key} FROM current_kv WHERE {scope} AND {key} >
           (SELECT k FROM cutoff WHERE size > {MAX_BOUNDARY})"
    );
    Ok(Statement::from_sql_and_values(backend, sql, args))
}

/// Return stable direct children of a KV folder. Unlike list_bounded, this
/// never exposes descendants as if they were children and de-duplicates keys
/// that share the same folder prefix. after is an exclusive lexical keyset
/// cursor, so immutable fixtures cannot produce duplicates or skips between
/// pages. A bare connection has no store-scoped index state, so PostgreSQL
/// uses the original scan here. Share routes call the cached store method.
pub async fn list_direct_children_bounded<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    prefix: &Path,
    limit: usize,
    after: Option<&Path>,
) -> Result<(Vec<Path>, bool, Option<Path>), DbErr> {
    list_children_with_plan(
        db,
        space_id,
        prefix,
        limit,
        after,
        db.get_database_backend() == DbBackend::Sqlite,
    )
    .await
}

async fn list_children_with_plan<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    prefix: &Path,
    limit: usize,
    after: Option<&Path>,
    seek: bool,
) -> Result<(Vec<Path>, bool, Option<Path>), DbErr> {
    if limit == 0 {
        return Ok((Vec::new(), false, None));
    }
    let base = if prefix.as_str().is_empty() {
        String::new()
    } else {
        format!("{}/", prefix.as_str())
    };
    let backend = db.get_database_backend();
    let descendants = if !seek {
        list_bounded(db, space_id, prefix, None).await?.0
    } else {
        db.query_all(child_seeks(backend, space_id, &base, limit, after)?)
            .await?
            .into_iter()
            .map(|row| row.try_get::<crate::types::Path>("", "key").map(|p| p.0))
            .collect::<Result<Vec<_>, _>>()?
    };
    let mut children = std::collections::BTreeSet::new();
    for path in descendants {
        let Some(remainder) = path.as_str().strip_prefix(&base) else {
            continue;
        };
        if remainder.is_empty() {
            continue;
        }
        let child = remainder
            .split_once('/')
            .map_or(remainder, |(name, _)| name);
        let child = if base.is_empty() {
            child.to_owned()
        } else {
            format!("{base}{child}")
        };
        let child = child
            .parse::<Path>()
            .map_err(|error| DbErr::Custom(format!("invalid persisted KV path: {error}")))?;
        if after.is_none_or(|cursor| child.as_str() > cursor.as_str()) {
            children.insert(child);
        }
    }
    let mut children = children.into_iter().collect::<Vec<_>>();
    let truncated = children.len() > limit;
    if truncated {
        children.truncate(limit);
    }
    let next = truncated.then(|| children.last().cloned()).flatten();
    Ok((children, truncated, next))
}

async fn metadata<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    key: &Path,
    // TODO version: Option<(i64, Hash, i64)>,
) -> Result<Option<Metadata>, DbErr> {
    Ok(metadata_with_hash(db, space_id, key)
        .await?
        .map(|(metadata, _)| metadata))
}

async fn metadata_with_hash<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    key: &Path,
) -> Result<Option<(Metadata, Hash)>, DbErr> {
    match get_kv_entity(db, space_id, key).await? {
        Some(entry) => Ok(Some((entry.metadata, entry.value))),
        None => Ok(None),
    }
}

async fn get_kv<C: ConnectionTrait, B: ImmutableReadStore>(
    db: &C,
    store: &B,
    space_id: &SpaceId,
    key: &Path,
    // TODO version: Option<(i64, Hash, i64)>,
) -> Result<Option<(Metadata, Hash, Content<B::Readable>)>, EitherError<DbErr, B::Error>> {
    let e = match get_kv_entity(db, space_id, key)
        .await
        .map_err(EitherError::A)?
    {
        Some(entry) => entry,
        None => return Ok(None),
    };
    read_kv_entity(store, space_id, e)
        .await
        .map_err(EitherError::B)
}

/// [`SpaceDatabase::kv_readable_keys`]: one batched row lookup for all of
/// `keys`, then one block-store open per live row, in key order. MySQL keeps
/// the per-key point lookup for the reason given on [`KvReadLookup`].
async fn readable_kv_keys<C: ConnectionTrait, B: ImmutableReadStore>(
    db: &C,
    store: &B,
    space_id: &SpaceId,
    keys: &[Path],
) -> Result<Vec<bool>, EitherError<DbErr, B::Error>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let rows = if db.get_database_backend() == DbBackend::MySql {
        None
    } else {
        let start = Instant::now();
        let refs = keys.iter().collect::<Vec<_>>();
        let found = get_kv_entities(db, space_id, &refs).await;
        crate::telemetry::observe_stage(
            crate::telemetry::InvocationStage::KvIndexLookup,
            crate::telemetry::StageOutcome::from(found.is_ok()),
            start.elapsed(),
        );
        Some(found.map_err(EitherError::A)?)
    };
    let mut readable = Vec::with_capacity(keys.len());
    for key in keys {
        let row = match &rows {
            Some(rows) => rows
                .get(key.as_str())
                .map(|row| (row.value, row.generation)),
            None => get_kv_entity(db, space_id, key)
                .await
                .map_err(EitherError::A)?
                .map(|row| (row.value, row.generation)),
        };
        let Some((hash, generation)) = row else {
            readable.push(false);
            continue;
        };
        readable.push(
            store
                .read(space_id, &hash, generation)
                .await
                .map_err(EitherError::B)?
                .is_some(),
        );
    }
    Ok(readable)
}

/// The stored content of a live `current_kv` row; `None` when the block is
/// missing from the store.
async fn read_kv_entity<B: ImmutableReadStore>(
    store: &B,
    space_id: &SpaceId,
    e: current_kv::Model,
) -> Result<Option<(Metadata, Hash, Content<B::Readable>)>, B::Error> {
    let content_hash = e.value;
    let c = match store.read(space_id, &content_hash, e.generation).await? {
        Some(c) => c,
        None => return Ok(None),
    };
    Ok(Some((e.metadata, content_hash, c)))
}

/// A live row's metadata with the value's size and modified time (TC-2492).
/// A row written before sizes were recorded reports the stored object's
/// length only when the store can probe it without reading the object; a
/// probe that fails leaves the size unknown rather than failing the head.
async fn kv_metadata_details<C: ConnectionTrait, B: ImmutableReadStore>(
    db: &C,
    store: &B,
    space_id: &SpaceId,
    entry: current_kv::Model,
) -> Result<(Metadata, Hash, KvValueDetails), DbErr> {
    let size = match entry.size {
        Some(size) => u64::try_from(size).ok(),
        None => match store.size(space_id, &entry.value, entry.generation).await {
            Ok(size) => size,
            Err(error) => {
                tracing::warn!(%error, "kv head size probe failed; size omitted");
                None
            }
        },
    };
    let modified = invocation_issued_at(db, &[entry.invocation])
        .await?
        .remove(&entry.invocation);
    Ok((
        entry.metadata,
        entry.value,
        KvValueDetails { size, modified },
    ))
}

/// The issue times of the invocations `ids`, by id; an id with no row is
/// absent.
async fn invocation_issued_at<C: ConnectionTrait>(
    db: &C,
    ids: &[Hash],
) -> Result<HashMap<Hash, OffsetDateTime>, DbErr> {
    let mut issued = HashMap::with_capacity(ids.len());
    for chunk in ids.chunks(KV_LOOKUP_CHUNK) {
        let rows: Vec<(Hash, OffsetDateTime)> = invocation::Entity::find()
            .select_only()
            .column(invocation::Column::Id)
            .column(invocation::Column::IssuedAt)
            .filter(invocation::Column::Id.is_in(chunk.iter().copied()))
            .into_tuple()
            .all(db)
            .await?;
        issued.extend(rows);
    }
    Ok(issued)
}

/// Each listed key's size and modified time, in `paths` order (TC-2492). A
/// row written before sizes were recorded has no size here, and a key whose
/// row is gone by now has neither.
async fn kv_list_details<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    paths: &[Path],
) -> Result<Vec<KvValueDetails>, DbErr> {
    let rows = if db.get_database_backend() == DbBackend::MySql {
        // As in `KvReadLookup`: MySQL collations can't match rows back to
        // keys by string, so look each key up on its own.
        let mut rows = HashMap::with_capacity(paths.len());
        for path in paths {
            if let Some(row) = get_kv_entity(db, space_id, path).await? {
                rows.insert(path.as_str().to_owned(), row);
            }
        }
        rows
    } else {
        get_kv_entities(db, space_id, &paths.iter().collect::<Vec<_>>()).await?
    };
    let invocations = rows
        .values()
        .map(|row| row.invocation)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let issued = invocation_issued_at(db, &invocations).await?;
    Ok(paths
        .iter()
        .map(|path| match rows.get(path.as_str()) {
            Some(row) => KvValueDetails {
                size: row.size.and_then(|size| u64::try_from(size).ok()),
                modified: issued.get(&row.invocation).copied(),
            },
            None => KvValueDetails::default(),
        })
        .collect())
}

/// Whether the invoker may see each of `paths`' size and write time
/// (TC-2492): only as the space's owner, or holding an unexpired, unrevoked
/// `tinycloud.kv/get` that covers that key through the delegations the
/// invocation cites. Checked per key against `graph`, the snapshot the
/// invocation was authorized on, by the rules `/invoke` authorizes with: a
/// `kv/list` or `kv/metadata` grant alone reveals neither.
async fn kv_details_visible<C: ConnectionTrait>(
    db: &C,
    invocation: &crate::util::InvocationInfo,
    graph: &crate::auth_graph::AuthGraphSnapshot,
    now: OffsetDateTime,
    space: &SpaceId,
    paths: &[Path],
) -> Result<Vec<bool>, DbErr> {
    let ability: crate::types::Ability = "tinycloud.kv/get"
        .to_string()
        .try_into()
        .expect("tinycloud.kv/get is a valid ability");
    let service: tinycloud_auth::resource::Service = "kv".parse().expect("kv is a valid service");
    let mut visible = Vec::with_capacity(paths.len());
    for path in paths {
        let capability = crate::util::Capability {
            resource: Resource::TinyCloud(space.clone().to_resource(
                service.clone(),
                Some(path.clone()),
                None,
                None,
            )),
            ability: ability.clone(),
            caveats: Default::default(),
        };
        visible.push(
            match invocation::authorize_holder_with_graph(
                db,
                &invocation.invoker,
                std::slice::from_ref(&capability),
                &invocation.parents,
                now,
                graph,
            )
            .await
            {
                Ok(()) => true,
                Err(invocation::Error::Db(error)) => return Err(error),
                Err(invocation::Error::InvalidInvocation(_)) => false,
            },
        );
    }
    Ok(visible)
}

async fn batch_get_kv_hashes<C: ConnectionTrait>(
    db: &C,
    keys: &[&(SpaceId, Path)],
) -> Result<HashMap<(SpaceId, Path), Hash>, DbErr> {
    let start = Instant::now();
    let spaces = sea_orm::Value::Array(
        sea_orm::sea_query::ArrayType::String,
        Some(Box::new(
            keys.iter()
                .map(|(space, _)| space.to_string().into())
                .collect(),
        )),
    );
    let paths = sea_orm::Value::Array(
        sea_orm::sea_query::ArrayType::String,
        Some(Box::new(
            keys.iter()
                .map(|(_, path)| path.as_str().to_owned().into())
                .collect(),
        )),
    );
    let query_result = db
        .query_all(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT ck.space, ck.key, ck.value \
             FROM UNNEST($1::text[], $2::text[]) AS req(space, key) \
             JOIN current_kv AS ck \
               ON ck.space = req.space AND ck.key = req.key AND ck.deleted = false",
            [spaces, paths],
        ))
        .await;
    let rows = match query_result {
        Ok(rows) => rows,
        Err(error) => {
            crate::telemetry::observe_stage(
                crate::telemetry::InvocationStage::KvIndexLookup,
                crate::telemetry::StageOutcome::Error,
                start.elapsed(),
            );
            return Err(error);
        }
    };
    let mut out = HashMap::with_capacity(rows.len());
    for row in rows {
        let space: SpaceIdWrap = row.try_get("", "space")?;
        let key: crate::types::Path = row.try_get("", "key")?;
        let value: Hash = row.try_get("", "value")?;
        out.insert((space.0, key.0), value);
    }
    crate::telemetry::observe_stage(
        crate::telemetry::InvocationStage::KvIndexLookup,
        crate::telemetry::StageOutcome::Ok,
        start.elapsed(),
    );
    Ok(out)
}

async fn get_kv_entity<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    key: &Path,
    // TODO version: Option<(i64, Hash, i64)>,
) -> Result<Option<current_kv::Model>, DbErr> {
    let start = Instant::now();
    let query_result = current_kv::Entity::find_by_id((
        SpaceIdWrap(space_id.clone()),
        crate::types::Path(key.clone()),
    ))
    .filter(current_kv::Column::Deleted.eq(false))
    .one(db)
    .await;
    let result = match query_result {
        Ok(entry) => entry,
        Err(error) => {
            crate::telemetry::observe_stage(
                crate::telemetry::InvocationStage::KvIndexLookup,
                crate::telemetry::StageOutcome::Error,
                start.elapsed(),
            );
            return Err(error);
        }
    };
    crate::telemetry::observe_stage(
        crate::telemetry::InvocationStage::KvIndexLookup,
        crate::telemetry::StageOutcome::Ok,
        start.elapsed(),
    );
    Ok(result)
}

/// Domain separator of [`kv_batch_state`] (TC-3217).
const KV_BATCH_STATE_DOMAIN: &[u8] = b"tinycloud/kv-batch-state/v2\0";

/// TC-3217: one value naming everything a batch KV read answers: each target
/// in request order (ability, space and key) and the live row it found, by
/// its write position (`seq`, `epoch`, `epoch_seq`) and value digest, or its
/// absence. A write, a delete or a re-creation of any of those keys changes
/// the row, so an equal value means an equal answer. Computed from the rows
/// the batch already looked up: it costs no statement.
fn kv_batch_state(rows: &[(&SpaceId, &str, &Path, Option<current_kv::Model>)]) -> Hash {
    let mut preimage = KV_BATCH_STATE_DOMAIN.to_vec();
    let field = |preimage: &mut Vec<u8>, bytes: &[u8]| {
        preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        preimage.extend_from_slice(bytes);
    };
    for (space, ability, path, row) in rows {
        field(&mut preimage, ability.as_bytes());
        field(&mut preimage, space.to_string().as_bytes());
        field(&mut preimage, path.as_str().as_bytes());
        match row {
            Some(row) => {
                preimage.push(1);
                preimage.extend_from_slice(&row.seq.to_be_bytes());
                field(&mut preimage, row.epoch.as_ref());
                preimage.extend_from_slice(&row.epoch_seq.to_be_bytes());
                field(&mut preimage, row.value.as_ref());
            }
            None => preimage.push(0),
        }
    }
    crate::hash::hash(&preimage)
}

/// Most keys one `IN (...)` statement carries where there is no array
/// parameter (SQLite), well under its 32766-variable limit.
const KV_LOOKUP_CHUNK: usize = 500;

/// What a space's batched lookup found: the live rows by key, or the error
/// that the first capability of that space reports.
enum KvSpaceLookup {
    Rows(HashMap<String, current_kv::Model>),
    Failed(Option<DbErr>),
}

/// The live `current_kv` rows that a read invocation's `kv/get` and
/// `kv/metadata` capabilities name (TC-1274), fetched with one statement per
/// space instead of one per capability. Capabilities are still answered one
/// at a time in their own order, so responses, their order, and which
/// capability's error comes first are those of per-capability lookups: a
/// failed statement is held and reported by the first capability of its
/// space.
///
/// A space with a single capability, and every space on MySQL, keeps the
/// per-capability point lookup (see [`KvReadLookup::entity`]). MySQL's usual
/// collations compare keys case- and accent-insensitively, so a row cannot be
/// matched back to the key that asked for it by comparing strings.
struct KvReadLookup {
    spaces: HashMap<SpaceId, KvSpaceLookup>,
}

impl KvReadLookup {
    /// One statement per space that has at least two `kv/get` or
    /// `kv/metadata` capabilities, in order of first appearance.
    async fn fetch<C: ConnectionTrait>(db: &C, caps: &[(&SpaceId, &str, &str, &Path)]) -> Self {
        let mut spaces = HashMap::new();
        if db.get_database_backend() == DbBackend::MySql {
            return Self { spaces };
        }
        let mut wanted: Vec<(&SpaceId, usize, Vec<&Path>)> = Vec::new();
        for &(space, service, ability, path) in caps {
            if service != "kv" || !matches!(ability, "tinycloud.kv/get" | "tinycloud.kv/metadata") {
                continue;
            }
            let index = match wanted.iter().position(|(next, ..)| *next == space) {
                Some(index) => index,
                None => {
                    wanted.push((space, 0, Vec::new()));
                    wanted.len() - 1
                }
            };
            let (_, requested, keys) = &mut wanted[index];
            *requested += 1;
            if !keys.contains(&path) {
                keys.push(path);
            }
        }
        for (space, requested, keys) in wanted {
            if requested < 2 {
                continue;
            }
            let start = Instant::now();
            let found = get_kv_entities(db, space, &keys).await;
            crate::telemetry::observe_stage(
                crate::telemetry::InvocationStage::KvIndexLookup,
                crate::telemetry::StageOutcome::from(found.is_ok()),
                start.elapsed(),
            );
            spaces.insert(
                space.clone(),
                match found {
                    Ok(rows) => KvSpaceLookup::Rows(rows),
                    Err(error) => KvSpaceLookup::Failed(Some(error)),
                },
            );
        }
        Self { spaces }
    }

    /// The live row for `key` in `space`, as `get_kv_entity` would return it.
    async fn entity<C: ConnectionTrait>(
        &mut self,
        db: &C,
        space: &SpaceId,
        key: &Path,
    ) -> Result<Option<current_kv::Model>, DbErr> {
        match self.spaces.get_mut(space) {
            Some(KvSpaceLookup::Rows(rows)) => Ok(rows.get(key.as_str()).cloned()),
            Some(KvSpaceLookup::Failed(error)) => Err(error
                .take()
                .unwrap_or_else(|| DbErr::Custom("KV lookup failed".to_owned()))),
            None => get_kv_entity(db, space, key).await,
        }
    }
}

/// The PostgreSQL batch lookup: one index seek per key, whatever the plan.
///
/// TC-3211: `space = $1 AND deleted = $2 AND key = ANY($3)` is a prepared
/// statement, and after five executions PostgreSQL may switch to its generic
/// plan. With the space and the array length unknown, that plan walked the
/// whole space on `idx_current_kv_space_order` (`key` is its fifth column) and
/// checked every key against the array. In production this was about 740
/// buffer pages to return 44 rows. Joining each key from `unnest($3)` to a
/// `LIMIT 1` lateral lookup makes every plan, generic or custom, a seek on
/// `(space, deleted, key)` or the primary key. `LIMIT 1` changes no answer,
/// since `(space, key)` is the primary key, and it keeps the subquery from
/// being flattened back into a join the planner could reorder.
const KV_LOOKUP_POSTGRES: &str = r#"SELECT "c".* FROM unnest($3::text[]) AS "k"("key") CROSS JOIN LATERAL (SELECT * FROM "current_kv" WHERE "current_kv"."space" = $1 AND "current_kv"."deleted" = $2 AND "current_kv"."key" = "k"."key" LIMIT 1) AS "c""#;

/// The live rows of `keys` in `space`, by key, in one statement (PostgreSQL,
/// [`KV_LOOKUP_POSTGRES`]) or one per `KV_LOOKUP_CHUNK` keys (SQLite `IN`
/// lists). A key with no live row is absent from the map.
async fn get_kv_entities<C: ConnectionTrait>(
    db: &C,
    space_id: &SpaceId,
    keys: &[&Path],
) -> Result<HashMap<String, current_kv::Model>, DbErr> {
    let rows = match db.get_database_backend() {
        DbBackend::Postgres => {
            let keys = keys
                .iter()
                .map(|key| key.as_str().to_owned())
                .collect::<Vec<_>>();
            current_kv::Entity::find()
                .from_raw_sql(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    KV_LOOKUP_POSTGRES,
                    [
                        SpaceIdWrap(space_id.clone()).into(),
                        false.into(),
                        keys.into(),
                    ],
                ))
                .all(db)
                .await?
        }
        _ => {
            let mut rows = Vec::new();
            for chunk in keys.chunks(KV_LOOKUP_CHUNK) {
                rows.extend(
                    current_kv::Entity::find()
                        .filter(current_kv::Column::Space.eq(SpaceIdWrap(space_id.clone())))
                        .filter(current_kv::Column::Deleted.eq(false))
                        .filter(
                            current_kv::Column::Key
                                .is_in(chunk.iter().map(|key| crate::types::Path((*key).clone()))),
                        )
                        .all(db)
                        .await?,
                );
            }
            rows
        }
    };
    Ok(rows
        .into_iter()
        .map(|row| (row.key.0.as_str().to_owned(), row))
        .collect())
}

/// Half-open `[lower, upper)` bounds selecting every `ability.resource` that
/// belongs to `space_id`.
///
/// `ability.resource` is persisted through `Resource`'s `Display` impl, and a
/// TinyCloud resource always renders as
/// `{space}/{service}[/{path}][?query][#fragment]` (see `ResourceId`'s
/// `Display`). Both bounds are therefore derived from that same `Display`
/// impl, so the SQL prefix cannot drift from what the column actually holds
/// (address checksum canonicalisation, percent-encoding, and so on).
///
/// The upper bound appends U+10FFFD, the highest private-use code point.
/// Stored resources are `UriStr`-validated and therefore pure ASCII, and
/// U+10FFFD encodes as `F4 8F BF BD`, above every ASCII byte -- so under
/// **byte ordering** no resource belonging to the space can fall outside the
/// range. `byte_ordered_resource` is what guarantees the comparison actually
/// is byte-ordered; these bounds are meaningless without it.
///
/// The range is a *superset* filter, never an exact one. Callers keep the
/// exact `resource.space() == Some(space_id)` check in Rust to drop the rest.
fn space_resource_bounds(space_id: &SpaceId) -> (String, String) {
    let lower = format!("{space_id}/");
    let upper = format!("{lower}\u{10FFFD}");
    (lower, upper)
}

/// `ability.resource`, pinned to byte ordering.
///
/// Without this pin the bounds are compared using the *database's* collation,
/// and the prefix range silently means something else. Production runs
/// PostgreSQL with `en_US.UTF-8` (glibc), where U+10FFFD has no collation
/// weight at all: `{space}/` and `{space}/\u{10FFFD}` collate EQUAL, so the
/// half-open range is empty. Measured against the production database, the
/// unpinned range returned **0 rows** for a space whose true answer was
/// 55,568 -- every session would have activated with no delegations.
///
/// The byte-increment bound (`{space}0`) is no better: it fails the other way
/// on the same database, because glibc orders punctuation below digits only
/// at a lower weight level.
///
/// This is deliberately not conditional on the deployed collation. Byte
/// ordering is the only ordering under which these bounds mean what they say,
/// so it is stated unconditionally and the tests pin it.
///
/// Cost, on PostgreSQL: the pin also costs the index seek, and it does so
/// even on a C-collated database. `COLLATE "C"` carries collation OID 950,
/// while `pk-ability` was built with the column's default collation (OID
/// 100), and PostgreSQL requires an exact collation match to use an index --
/// so `ability` is scanned (measured on production: 68ms warm, 452ms cold).
/// That is still far cheaper than loading and decoding every delegation blob,
/// and it needs no migration. Recovering the seek needs an index on
/// `ability(resource)` declared `COLLATE "C"` (or `text_pattern_ops`) so its
/// OID matches, which is a migration and is deferred.
///
/// SQLite is unaffected: `COLLATE BINARY` there is the column's own
/// collation, so the range still resolves as an index seek.
fn byte_ordered_resource(backend: DbBackend) -> SimpleExpr {
    byte_ordered(
        backend,
        Expr::col((abilities::Entity, abilities::Column::Resource)),
    )
}

/// `column`, compared in byte order on `backend` (see `byte_ordered_resource`).
fn byte_ordered(backend: DbBackend, column: impl Into<SimpleExpr>) -> SimpleExpr {
    // `$1` / `?` is sea-query's per-backend placeholder for the embedded
    // column expression, not for a bound value.
    match backend {
        DbBackend::Postgres => Expr::cust_with_expr(r#"$1 COLLATE "C""#, column),
        // SQLite columns are BINARY (byte-ordered) by default; saying so
        // explicitly keeps the predicate index-usable and self-documenting.
        DbBackend::Sqlite => Expr::cust_with_expr("? COLLATE BINARY", column),
        // MySQL's binary collation name depends on the column's charset, so
        // cast instead -- that is charset-independent.
        DbBackend::MySql => Expr::cust_with_expr("CAST(? AS BINARY)", column),
    }
}

/// `delegation.id IN (SELECT delegation FROM ability WHERE <space range>)`.
///
/// A subquery rather than a predicate on the joined `ability` rows on purpose:
/// filtering the join directly would also truncate each returned delegation's
/// capability list, but callers need every capability a matching delegation
/// carries -- including capabilities in other spaces. `resource` is the
/// leading column of `ability`'s primary key, so on a byte-ordered database
/// the range resolves as an index seek with no new index.
fn delegations_touching_space(backend: DbBackend, space_id: &SpaceId) -> SimpleExpr {
    let (lower, upper) = space_resource_bounds(space_id);
    delegation::Column::Id.in_subquery(
        Query::select()
            .column(abilities::Column::Delegation)
            .from(abilities::Entity)
            .and_where(byte_ordered_resource(backend).gte(lower))
            .and_where(byte_ordered_resource(backend).lt(upper))
            .to_owned(),
    )
}

/// Reparse response projections from their signed source, preserving complete
/// proof CIDs (including codecs and order) rather than reconstructing them from
/// the graph's hash-only edges.
fn decode_stored_delegation(serialization: Vec<u8>) -> Result<Delegation, DbErr> {
    let delegation = TinyCloudDelegation::from_bytes(&serialization)
        .map_err(|_| DbErr::Custom("delegation-signed-bytes-invalid".into()))?;
    let info = DelegationInfo::try_from_stored(delegation)
        .map_err(|_| DbErr::Custom("delegation-signed-info-invalid".into()))?;
    Ok(SerializedEvent(info, serialization))
}

/// The policy roots among `rows` that the root registry holds as revoked: what
/// [`revocation::unrevoked_condition`] is for the `revocation` table. Reads
/// nothing when no row is a policy root.
async fn revoked_policy_roots_among<C: ConnectionTrait>(
    db: &C,
    rows: &[delegation::Model],
) -> Result<HashSet<Hash>, DbErr> {
    let roots = rows
        .iter()
        .filter(|row| delegation::has_policy_root_fact(row))
        .map(|row| row.id)
        .collect::<Vec<_>>();
    Ok(revocation::policy_root_states(db, &roots).await?.revoked)
}

/// Those of `rows` inside their own signed time at `now` and not ahead of the
/// latest start in their chain.
async fn ids_in_force<C: ConnectionTrait>(
    db: &C,
    rows: &[delegation::Model],
    now: OffsetDateTime,
) -> Result<HashSet<Hash>, DbErr> {
    let ids = rows
        .iter()
        .filter(|row| {
            row.expiry.is_none_or(|end| end > now) && row.not_before.is_none_or(|n| n <= now)
        })
        .map(|row| row.id)
        .collect::<Vec<_>>();
    let waiting = revocation::with_ancestor_not_started(db, &ids, now).await?;
    Ok(ids.into_iter().filter(|id| !waiting.contains(id)).collect())
}

async fn get_valid_delegations<C: ConnectionTrait, S: StorageSetup, K: Secrets>(
    db: &C,
    space_id: &SpaceId,
    encryption: Option<&ColumnEncryption>,
) -> Result<HashMap<Hash, Delegation>, TxError<S, K>> {
    let (dels, abilities): (Vec<delegation::Model>, Vec<Vec<abilities::Model>>) =
        delegation::Entity::find()
            .filter(revocation::unrevoked_condition())
            .filter(delegations_touching_space(
                db.get_database_backend(),
                space_id,
            ))
            .find_with_related(abilities::Entity)
            .all(db)
            .await?
            .into_iter()
            .unzip();
    let now = time::OffsetDateTime::now_utc();
    let revoked = revoked_policy_roots_among(db, &dels).await?;
    let in_force = ids_in_force(db, &dels, now).await?;
    dels.into_iter()
        .zip(abilities)
        .filter(|(del, _)| !revoked.contains(&del.id))
        .filter_map(|(del, ability)| {
            // `delegations_touching_space` has already narrowed this to the
            // delegations whose resources fall in the space's prefix range;
            // the space check below is the exact filter over that superset.
            if in_force.contains(&del.id)
                && ability.iter().any(|a| a.resource.space() == Some(space_id))
            {
                let serialization = match crate::encryption::maybe_decrypt(
                    encryption,
                    &del.serialization,
                    crate::encryption::RowBinding::new(
                        "delegation",
                        "serialization",
                        &[&Vec::<u8>::from(del.id)],
                    ),
                    del.serialization_format,
                ) {
                    Ok(s) => s,
                    Err(e) => return Some(Err(TxError::Encryption(e))),
                };
                Some(
                    decode_stored_delegation(serialization)
                        .map(|event| (del.id, event))
                        .map_err(TxError::Db),
                )
            } else {
                None
            }
        })
        .collect::<Result<HashMap<Hash, Delegation>, TxError<S, K>>>()
}

/// Resolve a session key DID (did:key:...) to its root PKH DID (did:pkh:...).
///
/// Session keys are delegated to from PKH DIDs. This function traverses the delegation
/// chain to find the root PKH DID that authorized the session key.
///
/// Returns the original DID if it's already a PKH DID or if no delegation chain is found.
async fn resolve_pkh_did<C: ConnectionTrait>(db: &C, did: &str) -> Result<String, DbErr> {
    let canonical_did = canonicalize_did(did).unwrap_or_else(|_| did.to_string());

    // If already a PKH DID, return it directly
    if canonical_did.starts_with("did:pkh:") {
        return Ok(canonical_did);
    }

    // Look for a delegation where this DID is the delegatee
    // The delegator would be the next step up in the chain
    let mut current_did = canonical_did.clone();
    let mut visited = std::collections::HashSet::new();

    loop {
        // Prevent infinite loops
        if !visited.insert(current_did.clone()) {
            break;
        }

        // Find a delegation where current_did is the delegatee
        let parent_delegation = delegation::Entity::find()
            .filter(delegation::Column::Delegatee.eq(&current_did))
            .one(db)
            .await?;

        match parent_delegation {
            Some(del) => {
                // Found a parent - check if it's a PKH DID
                if del.delegator.starts_with("did:pkh:") {
                    return Ok(canonicalize_did(&del.delegator).unwrap_or(del.delegator));
                }
                // Continue up the chain
                current_did = canonicalize_did(&del.delegator).unwrap_or(del.delegator);
            }
            None => {
                // No parent found - return what we have
                break;
            }
        }
    }

    // Return the original DID if we couldn't resolve to a PKH
    Ok(canonical_did)
}

async fn account_query_principal<C: ConnectionTrait>(
    db: &C,
    invocation: &crate::util::InvocationInfo,
) -> Result<Option<String>, DbErr> {
    let [capability] = invocation.capabilities.as_slice() else {
        return Ok(None);
    };
    if capability.ability.as_ref().as_ref() != "tinycloud.delegation/list" {
        return Ok(None);
    }
    let Resource::TinyCloud(resource) = &capability.resource else {
        return Ok(None);
    };
    if resource.service().as_str() != "delegation"
        || resource
            .path()
            .is_some_and(|path| !path.as_str().is_empty())
        || resource.query().is_some()
        || resource.fragment().is_some()
    {
        return Ok(None);
    }
    let principal = canonicalize_did(resource.space().did().as_str())
        .unwrap_or_else(|_| resource.space().did().as_str().to_string());
    if !principal.starts_with("did:pkh:") {
        return Ok(None);
    }
    if invocation.parents.is_empty() {
        return Ok(did_principal_matches(&principal, &invocation.invoker).then_some(principal));
    }
    if invocation.parents.len() != 1 {
        return Ok(None);
    }
    let proof_id = Hash::from(invocation.parents[0]);
    let chain_ids = match revocation::ancestor_chain_ids(db, &proof_id).await {
        Ok(ids) => ids,
        Err(revocation::ChainTraversalError::Db(error)) => return Err(error),
        Err(revocation::ChainTraversalError::LimitExceeded) => return Ok(None),
    };
    let chain = delegation::Entity::find()
        .filter(delegation::Column::Id.is_in(chain_ids.iter().copied()))
        .all(db)
        .await?;
    Ok(chain
        .iter()
        .any(|delegation| did_principal_matches(&delegation.delegator, &principal))
        .then_some(principal))
}

/// Principal of a `direction: "issued"` query (TC-2132): the invoker itself.
///
/// Exactly one `tinycloud.delegation/list` capability on
/// `<invoker DID>/delegation` (empty path, query and fragment) and no proof.
/// Nothing about the account graph is consulted, so the result can only ever
/// be the invoker's own rows. The did:pkh-only [`account_query_principal`]
/// used by the other directions is a separate path and is not affected.
fn issued_query_principal(invocation: &crate::util::InvocationInfo) -> Option<String> {
    issued_principal(
        &invocation.capabilities,
        &invocation.invoker,
        !invocation.parents.is_empty(),
    )
}

fn issued_principal(
    capabilities: &[crate::util::Capability],
    invoker: &str,
    has_proof: bool,
) -> Option<String> {
    if has_proof {
        return None;
    }
    let [capability] = capabilities else {
        return None;
    };
    if capability.ability.as_ref().as_ref() != "tinycloud.delegation/list" {
        return None;
    }
    let Resource::TinyCloud(resource) = &capability.resource else {
        return None;
    };
    if resource.service().as_str() != "delegation"
        || resource
            .path()
            .is_some_and(|path| !path.as_str().is_empty())
        || resource.query().is_some()
        || resource.fragment().is_some()
    {
        return None;
    }
    let invoker = principal_did(invoker).ok()?;
    (principal_did(resource.space().did().as_str()).ok()? == invoker).then_some(invoker)
}

const MAX_ACCOUNT_SESSION_NODES: usize = 256;
#[cfg(test)]
const ACCOUNT_SESSION_DELEGATION_PAGE_SIZE: u64 = 512;
const MAX_ACCOUNT_ANCESTOR_NODES: usize = 4096;

/// The v1.26.24 account-wide algorithm, retained only as an equivalence oracle.
#[cfg(test)]
async fn query_account_delegations_reference<C: ConnectionTrait>(
    db: &C,
    account_dids: &HashSet<String>,
    query: &DelegationQuery,
    now: OffsetDateTime,
    renewal_identity: Option<&crate::renewal::RenewalNodeIdentity>,
) -> Result<DelegationQueryPage, AccountDelegationQueryError> {
    let actors = account_dids.iter().cloned().collect::<Vec<_>>();
    let rows = delegation::Entity::find()
        .filter(
            Condition::any()
                .add(delegation::Column::Delegator.is_in(actors.clone()))
                .add(delegation::Column::Delegatee.is_in(actors)),
        )
        .find_with_related(abilities::Entity)
        .all(db)
        .await?;
    let (delegations, ability_rows): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    let roots = delegations.iter().map(|row| row.id).collect::<Vec<_>>();
    let ancestor_state = load_account_ancestor_state_with_renewal(
        db,
        &roots,
        renewal_identity,
        now.unix_timestamp(),
    )
    .await?;
    let mut records = Vec::new();
    for (delegation, abilities) in delegations.into_iter().zip(ability_rows) {
        let granted = account_dids.contains(&delegation.delegator);
        let direction = if granted { "granted" } else { "received" };
        if matches!(query.direction, DelegationQueryDirection::Granted) && !granted
            || matches!(query.direction, DelegationQueryDirection::Received) && granted
        {
            continue;
        }
        if let Some(record) = build_account_record(
            delegation,
            abilities,
            &ancestor_state,
            now,
            direction,
            query,
        )? {
            records.push(record);
        }
    }
    records.sort_by(|left, right| {
        right
            .issued_at
            .cmp(&left.issued_at)
            .then_with(|| left.cid.cmp(&right.cid))
    });
    if let Some(cursor) = query
        .decoded_cursor()
        .map_err(|_| AccountDelegationQueryError::Unauthorized)?
    {
        let Some(position) = records.iter().position(|record| record.cid == cursor) else {
            return Err(AccountDelegationQueryError::Unauthorized);
        };
        records.drain(..=position);
    }
    let limit = query.limit.unwrap_or(50) as usize;
    let next_cursor =
        (records.len() > limit).then(|| DelegationQuery::encode_cursor(&records[limit - 1].cid));
    records.truncate(limit);
    Ok(DelegationQueryPage {
        schema_version: 2,
        items: records,
        next_cursor,
    })
}

/// Pre-filtering reference for testing session DID discovery.
#[cfg(test)]
async fn account_session_dids_legacy<C: ConnectionTrait>(
    db: &C,
    principal: &str,
) -> Result<HashSet<String>, DbErr> {
    let mut account_dids = HashSet::from([principal.to_string()]);
    let mut frontier = vec![principal.to_string()];
    for _ in 0..revocation::MAX_CHAIN_TRAVERSAL_NODES {
        if frontier.is_empty() {
            return Ok(account_dids);
        }
        let mut next = Vec::new();
        for delegator in &frontier {
            let mut after = None;
            loop {
                let mut query = delegation::Entity::find()
                    .filter(delegation::Column::Delegator.eq(delegator.as_str()))
                    .order_by_asc(delegation::Column::Id)
                    .limit(ACCOUNT_SESSION_DELEGATION_PAGE_SIZE);
                if let Some(id) = after {
                    query = query.filter(delegation::Column::Id.gt(id));
                }
                let delegations = query.all(db).await?;
                let Some(last) = delegations.last() else {
                    break;
                };
                after = Some(last.id);
                let ability_rows = delegations.load_many(abilities::Entity, db).await?;
                for (delegation, abilities) in delegations.into_iter().zip(ability_rows) {
                    let controls_account = abilities.iter().any(|ability| {
                        ability.ability.as_ref().as_ref() == "tinycloud.delegation/list"
                            && ability
                                .resource
                                .tinycloud_resource()
                                .is_some_and(|resource| {
                                    resource.service().as_str() == "delegation"
                                        && resource
                                            .path()
                                            .map(|path| path.as_str().is_empty())
                                            .unwrap_or(true)
                                        && resource.query().is_none()
                                        && resource.fragment().is_none()
                                        && did_principal_matches(
                                            resource.space().did().as_str(),
                                            principal,
                                        )
                                })
                    });
                    if controls_account
                        && delegation.delegatee.starts_with("did:key:")
                        && account_dids.insert(delegation.delegatee.clone())
                    {
                        next.push(delegation.delegatee);
                        if account_dids.len() > MAX_ACCOUNT_SESSION_NODES {
                            return Err(DbErr::Custom(
                                "account-session-graph-node-limit-exceeded".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        next.sort();
        next.dedup();
        frontier = next;
    }
    Err(DbErr::Custom(
        "account-session-graph-depth-limit-exceeded".to_string(),
    ))
}

/// Only list-capability rows can extend the session graph. Query them directly
/// instead of loading every issued grant and its abilities.
async fn account_session_dids<C: ConnectionTrait>(
    db: &C,
    principal: &str,
) -> Result<HashSet<String>, DbErr> {
    let mut account_dids = HashSet::from([principal.to_string()]);
    let mut frontier = vec![principal.to_string()];
    for _ in 0..revocation::MAX_CHAIN_TRAVERSAL_NODES {
        if frontier.is_empty() {
            return Ok(account_dids);
        }
        let mut next = Vec::new();
        for delegator in &frontier {
            let rows = abilities::Entity::find()
                .filter(abilities::Column::Ability.eq("tinycloud.delegation/list"))
                .find_also_related(delegation::Entity)
                .filter(delegation::Column::Delegator.eq(delegator.as_str()))
                .filter(delegation::Column::Delegatee.like("did:key:%"))
                .all(db)
                .await?;
            for (ability, delegation) in rows {
                let Some(delegation) = delegation else {
                    continue;
                };
                let controls_account =
                    ability
                        .resource
                        .tinycloud_resource()
                        .is_some_and(|resource| {
                            resource.service().as_str() == "delegation"
                                && resource
                                    .path()
                                    .map(|path| path.as_str().is_empty())
                                    .unwrap_or(true)
                                && resource.query().is_none()
                                && resource.fragment().is_none()
                                && did_principal_matches(resource.space().did().as_str(), principal)
                        });
                if controls_account
                    && delegation.delegatee.starts_with("did:key:")
                    && account_dids.insert(delegation.delegatee.clone())
                {
                    next.push(delegation.delegatee);
                    if account_dids.len() > MAX_ACCOUNT_SESSION_NODES {
                        return Err(DbErr::Custom(
                            "account-session-graph-node-limit-exceeded".to_string(),
                        ));
                    }
                }
            }
        }
        next.sort();
        next.dedup();
        frontier = next;
    }
    Err(DbErr::Custom(
        "account-session-graph-depth-limit-exceeded".to_string(),
    ))
}

struct AccountAncestorState {
    parents: HashMap<Hash, Vec<Hash>>,
    delegations: HashMap<Hash, delegation::Model>,
    revocations: HashMap<Hash, Vec<revocation::Model>>,
    policy_revocations: HashSet<Hash>,
    /// Ancestor-capped ends from the same resolver as `/delegation/status`.
    effective_ends: HashMap<Hash, i64>,
}

struct AccountLifecycle {
    status: &'static str,
    direct_revocation: Option<revocation::Model>,
    revoked_ancestor_cid: Option<String>,
}

impl AccountAncestorState {
    fn lifecycle(&self, root: Hash, now: OffsetDateTime) -> Result<AccountLifecycle, DbErr> {
        let direct_revocation = self
            .revocations
            .get(&root)
            .and_then(|rows| rows.first())
            .cloned();
        if direct_revocation.is_some() {
            return Ok(AccountLifecycle {
                status: "revoked",
                direct_revocation,
                revoked_ancestor_cid: None,
            });
        }
        if self.policy_revocations.contains(&root) {
            return Ok(AccountLifecycle {
                status: "revoked",
                direct_revocation: None,
                revoked_ancestor_cid: None,
            });
        }

        let mut frontier = self.parents.get(&root).cloned().unwrap_or_default();
        frontier.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
        let mut visited = HashSet::from([root]);
        let mut effective_ids = vec![root];
        while !frontier.is_empty() {
            let current_level = std::mem::take(&mut frontier);
            for current in current_level {
                if !visited.insert(current) {
                    continue;
                }
                if self.policy_revocations.contains(&current) {
                    return Ok(AccountLifecycle {
                        status: "revoked",
                        direct_revocation: None,
                        revoked_ancestor_cid: Some(current.to_cid(0x55).to_string()),
                    });
                }
                if self
                    .revocations
                    .get(&current)
                    .is_some_and(|rows| !rows.is_empty())
                {
                    return Ok(AccountLifecycle {
                        status: "ancestor_revoked",
                        direct_revocation: None,
                        revoked_ancestor_cid: Some(current.to_cid(0x55).to_string()),
                    });
                }
                effective_ids.push(current);
                frontier.extend(self.parents.get(&current).cloned().unwrap_or_default());
            }
            frontier.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
            frontier.dedup();
            if visited.len() > MAX_ACCOUNT_ANCESTOR_NODES {
                return Err(DbErr::Custom(
                    "account-ancestor-graph-node-limit-exceeded".to_string(),
                ));
            }
        }

        let effective = effective_ids
            .iter()
            .filter_map(|id| self.delegations.get(id))
            .collect::<Vec<_>>();
        if effective.len() != effective_ids.len() {
            return Err(DbErr::Custom(
                "account-ancestor-delegation-missing".to_string(),
            ));
        }
        // An unverifiable renewal chain has no effective end; fail closed
        // without adding a new status to the query's vocabulary.
        let status = match self.effective_ends.get(&root) {
            Some(end) if now.unix_timestamp() < *end => {
                if effective
                    .iter()
                    .any(|row| row.not_before.is_some_and(|not_before| now < not_before))
                {
                    "pending"
                } else {
                    "active"
                }
            }
            _ => "expired",
        };
        Ok(AccountLifecycle {
            status,
            direct_revocation: None,
            revoked_ancestor_cid: None,
        })
    }

    /// The end a query record shows: the resolver's effective end, as in
    /// `/delegation/status`. A grant without one (it or an ancestor is
    /// revoked, or its renewal chain is unverifiable) keeps the signed
    /// `expiry`; its `status` says that it is not usable.
    fn listed_end(&self, id: Hash, expiry: Option<OffsetDateTime>) -> Option<OffsetDateTime> {
        crate::models::delegation::parent_end_for_child(
            self.effective_ends.get(&id).copied(),
            expiry,
        )
    }
}

/// Read the account's four-column relationship list once, then hydrate only
/// the page candidates. CID-string ties are sorted in Rust on every backend.
async fn account_delegations_page_with_renewal<C: ConnectionTrait>(
    db: &C,
    account_dids: &HashSet<String>,
    query: &DelegationQuery,
    now: OffsetDateTime,
    renewal_identity: Option<&crate::renewal::RenewalNodeIdentity>,
) -> Result<DelegationQueryPage, AccountDelegationQueryError> {
    let actors = account_dids.iter().cloned().collect::<Vec<_>>();
    let mut candidates = delegation::Entity::find()
        .select_only()
        .columns([
            delegation::Column::Id,
            delegation::Column::IssuedAt,
            delegation::Column::Delegator,
            delegation::Column::Delegatee,
        ])
        .filter(
            Condition::any()
                .add(delegation::Column::Delegator.is_in(actors.clone()))
                .add(delegation::Column::Delegatee.is_in(actors)),
        )
        .into_tuple::<(Hash, Option<OffsetDateTime>, String, String)>()
        .all(db)
        .await?
        .into_iter()
        .filter_map(|(id, issued_at, delegator, delegatee)| {
            let granted = account_dids.contains(&delegator);
            let received = !granted && account_dids.contains(&delegatee);
            let selected = match query.direction {
                DelegationQueryDirection::Granted => granted,
                DelegationQueryDirection::Received => received,
                _ => granted || received,
            };
            selected.then(|| (id, issued_at, id.to_cid(0x55).to_string()))
        })
        .collect::<Vec<_>>();
    candidates.sort_unstable_by(|(_, left_at, left_cid), (_, right_at, right_cid)| {
        right_at.cmp(left_at).then_with(|| left_cid.cmp(right_cid))
    });
    let after = if let Some(cursor) = query
        .decoded_cursor()
        .map_err(|_| AccountDelegationQueryError::Unauthorized)?
    {
        let position = candidates
            .iter()
            .position(|(_, _, cid)| cid == &cursor)
            .ok_or(AccountDelegationQueryError::Unauthorized)?;
        // A cursor excluded by either post-filter was not present in the old
        // filtered list. Check it before scanning the following page.
        if (query.status.is_some() || query.space.is_some())
            && !hydrate_account_candidates(
                db,
                &[candidates[position].0],
                account_dids,
                query,
                now,
                renewal_identity,
            )
            .await?
            .remove(&candidates[position].0)
            .flatten()
            .is_some()
        {
            return Err(AccountDelegationQueryError::Unauthorized);
        }
        position + 1
    } else {
        0
    };
    let limit = query.limit.unwrap_or(50) as usize;
    // Phase 1 reads all account candidates, but heavy work stays in bounded
    // batches. Sparse status/space filters may scan the whole account: double
    // each batch up to 1000 to bound statement overhead without a result cap.
    let filtered = query.status.is_some() || query.space.is_some();
    let mut batch_size = if filtered {
        (limit * 2).clamp(50, 200)
    } else {
        limit + 1
    };
    let mut offset = after;
    let mut records = Vec::with_capacity(limit + 1);
    while offset < candidates.len() {
        let batch = &candidates[offset..(offset + batch_size).min(candidates.len())];
        offset += batch.len();
        let ids = batch.iter().map(|(id, _, _)| *id).collect::<Vec<_>>();
        let mut hydrated =
            hydrate_account_candidates(db, &ids, account_dids, query, now, renewal_identity)
                .await?;
        for (id, _, _) in batch {
            if let Some(record) = hydrated.remove(id).flatten() {
                records.push(record);
                if records.len() > limit {
                    let next_cursor = Some(DelegationQuery::encode_cursor(&records[limit - 1].cid));
                    records.truncate(limit);
                    return Ok(DelegationQueryPage {
                        schema_version: 2,
                        items: records,
                        next_cursor,
                    });
                }
            }
        }
        if filtered {
            batch_size = (batch_size * 2).min(1000);
        }
    }
    Ok(DelegationQueryPage {
        schema_version: 2,
        items: records,
        next_cursor: None,
    })
}

async fn hydrate_account_candidates<C: ConnectionTrait>(
    db: &C,
    ids: &[Hash],
    account_dids: &HashSet<String>,
    query: &DelegationQuery,
    now: OffsetDateTime,
    renewal_identity: Option<&crate::renewal::RenewalNodeIdentity>,
) -> Result<HashMap<Hash, Option<AccountDelegationRecord>>, AccountDelegationQueryError> {
    let rows = delegation::Entity::find()
        .filter(delegation::Column::Id.is_in(ids.iter().copied()))
        .all(db)
        .await?;
    let ability_rows = rows.load_many(abilities::Entity, db).await?;
    // Invocation authorization and session DID discovery already ran. A
    // candidate's status depends on its entire ancestor/renewal closure,
    // including parents outside this account, but not on other account rows.
    // Keep the same node/depth checks while walking these page roots in full.
    let roots = rows.iter().map(|row| row.id).collect::<Vec<_>>();
    let state = load_account_ancestor_state_with_renewal(
        db,
        &roots,
        renewal_identity,
        now.unix_timestamp(),
    )
    .await?;
    let mut hydrated = HashMap::with_capacity(rows.len());
    for (row, abilities) in rows.into_iter().zip(ability_rows) {
        let direction = if account_dids.contains(&row.delegator) {
            "granted"
        } else {
            "received"
        };
        let id = row.id;
        hydrated.insert(
            id,
            build_account_record(row, abilities, &state, now, direction, query)?,
        );
    }
    Ok(hydrated)
}

/// Rows of `invoker`'s own delegations after `after`, in `id` order: a seek on
/// `idx_delegation_delegator (delegator, id)` that reads at most `limit + 1`
/// rows and never sorts.
fn issued_delegation_select(
    invoker: &str,
    after: Option<Hash>,
    limit: u64,
) -> sea_orm::Select<delegation::Entity> {
    let mut select = delegation::Entity::find()
        .filter(delegation::Column::Delegator.eq(invoker))
        .order_by_asc(delegation::Column::Id)
        .limit(limit + 1);
    if let Some(id) = after {
        select = select.filter(delegation::Column::Id.gt(id));
    }
    select
}

/// Non-renewal page loader for tests that pin its `(db, invoker, query)`
/// signature; the route goes through `issued_delegations_page_with_renewal`.
#[cfg(test)]
async fn issued_delegations_page<C: ConnectionTrait>(
    db: &C,
    invoker: &str,
    query: &DelegationQuery,
) -> Result<DelegationQueryPage, AccountDelegationQueryError> {
    issued_delegations_page_with_renewal(db, invoker, query, None).await
}

/// One page of the delegations `invoker` issued. Work is bounded by `limit`:
/// one indexed scan of at most `limit + 1` rows, then abilities and ancestor
/// state for the page's rows only. `status` and `space` filter the scanned
/// rows, so a page can be short or empty while `next_cursor` is still set;
/// only a missing `next_cursor` ends the listing.
async fn issued_delegations_page_with_renewal<C: ConnectionTrait>(
    db: &C,
    invoker: &str,
    query: &DelegationQuery,
    renewal_identity: Option<&crate::renewal::RenewalNodeIdentity>,
) -> Result<DelegationQueryPage, AccountDelegationQueryError> {
    let after = query
        .decoded_issued_cursor(invoker)
        .map_err(|_| AccountDelegationQueryError::InvalidCursor)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as usize;
    let mut rows = issued_delegation_select(invoker, after, limit as u64)
        .all(db)
        .await?;
    let has_more = rows.len() > limit;
    rows.truncate(limit);
    let Some(last) = rows.last().map(|row| row.id) else {
        return Ok(DelegationQueryPage {
            schema_version: 2,
            items: Vec::new(),
            next_cursor: None,
        });
    };
    let next_cursor = has_more.then(|| query.encode_issued_cursor(invoker, last));
    let ability_rows = rows.load_many(abilities::Entity, db).await?;
    let roots = rows.iter().map(|row| row.id).collect::<Vec<_>>();
    let now = crate::renewal::verifier_now();
    let ancestor_state = load_account_ancestor_state_with_renewal(
        db,
        &roots,
        renewal_identity,
        now.unix_timestamp(),
    )
    .await?;
    let mut items = Vec::new();
    for (delegation, ability_rows) in rows.into_iter().zip(ability_rows) {
        if let Some(record) = build_account_record(
            delegation,
            ability_rows,
            &ancestor_state,
            now,
            "granted",
            query,
        )? {
            items.push(record);
        }
    }
    Ok(DelegationQueryPage {
        schema_version: 2,
        items,
        next_cursor,
    })
}

/// Group one delegation's abilities, apply the `space` and `status` filters
/// and compute its lifecycle. `None` when a filter excludes the row.
fn build_account_record(
    delegation: delegation::Model,
    ability_rows: Vec<abilities::Model>,
    ancestor_state: &AccountAncestorState,
    now: OffsetDateTime,
    direction: &str,
    query: &DelegationQuery,
) -> Result<Option<AccountDelegationRecord>, DbErr> {
    let mut grouped: std::collections::BTreeMap<String, Vec<(String, crate::types::Caveats)>> =
        std::collections::BTreeMap::new();
    for ability in ability_rows {
        grouped
            .entry(ability.resource.to_string())
            .or_default()
            .push((ability.ability.to_string(), ability.caveats));
    }
    if let Some(space_filter) = query.space.as_deref() {
        let matches_space = grouped.keys().any(|resource| {
            resource
                .parse::<Resource>()
                .ok()
                .and_then(|resource| resource.space().cloned())
                .map(|space| {
                    space.to_string() == space_filter || space.name().as_str() == space_filter
                })
                .unwrap_or(false)
        });
        if !matches_space {
            return Ok(None);
        }
    }
    let resources = grouped
        .into_iter()
        .map(|(resource, mut entries)| {
            entries.sort_by(|left, right| {
                left.0.cmp(&right.0).then_with(|| {
                    serde_json::to_string(&left.1)
                        .unwrap_or_default()
                        .cmp(&serde_json::to_string(&right.1).unwrap_or_default())
                })
            });
            DelegationResource {
                resource,
                actions: entries.iter().map(|entry| entry.0.clone()).collect(),
                caveats: entries.into_iter().map(|entry| entry.1).collect(),
            }
        })
        .collect();

    let lifecycle = ancestor_state.lifecycle(delegation.id, now)?;
    let status_matches = match query.status {
        None => true,
        Some(DelegationQueryStatus::Active) => lifecycle.status == "active",
        Some(DelegationQueryStatus::Pending) => lifecycle.status == "pending",
        Some(DelegationQueryStatus::Expired) => lifecycle.status == "expired",
        Some(DelegationQueryStatus::Revoked) => {
            matches!(lifecycle.status, "revoked" | "ancestor_revoked")
        }
        Some(DelegationQueryStatus::AncestorRevoked) => lifecycle.status == "ancestor_revoked",
    };
    if !status_matches {
        return Ok(None);
    }

    let cid = delegation.id.to_cid(0x55).to_string();
    let mut parents = ancestor_state
        .parents
        .get(&delegation.id)
        .cloned()
        .unwrap_or_default();
    parents.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
    parents.dedup();
    Ok(Some(AccountDelegationRecord {
        cid,
        direction: direction.to_string(),
        delegator_did: delegation.delegator,
        delegate_did: delegation.delegatee,
        resources,
        parents: parents
            .into_iter()
            .map(|parent| parent.to_cid(0x55).to_string())
            .collect(),
        issued_at: delegation.issued_at,
        not_before: delegation.not_before,
        expires_at: ancestor_state.listed_end(delegation.id, delegation.expiry),
        status: lifecycle.status.to_string(),
        revoked_at: lifecycle
            .direct_revocation
            .as_ref()
            .and_then(|row| row.revoked_at),
        revoked_by: lifecycle
            .direct_revocation
            .as_ref()
            .map(|row| row.revoker.clone()),
        revoked_ancestor_cid: lifecycle.revoked_ancestor_cid,
    }))
}

/// Non-renewal loader for tests that pin its `(db, roots)` signature.
#[cfg(test)]
async fn load_account_ancestor_state<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
) -> Result<AccountAncestorState, DbErr> {
    load_account_ancestor_state_with_renewal(db, roots, None, 0).await
}

/// Loads the ancestor closure of `roots` plus each root's renewal-aware
/// effective end (TC-4046); `verifier_now` is only read with a renewal identity.
async fn load_account_ancestor_state_with_renewal<C: ConnectionTrait>(
    db: &C,
    roots: &[Hash],
    renewal_identity: Option<&crate::renewal::RenewalNodeIdentity>,
    verifier_now: i64,
) -> Result<AccountAncestorState, DbErr> {
    let mut all_ids = roots.iter().copied().collect::<HashSet<_>>();
    let mut frontier = roots.to_vec();
    let mut parents: HashMap<Hash, Vec<Hash>> = HashMap::new();
    for _ in 0..revocation::MAX_CHAIN_TRAVERSAL_NODES {
        if frontier.is_empty() {
            break;
        }
        let links = parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Child.is_in(frontier))
            .all(db)
            .await?;
        let mut next = Vec::new();
        for link in links {
            parents.entry(link.child).or_default().push(link.parent);
            if all_ids.insert(link.parent) {
                next.push(link.parent);
                if all_ids.len() > MAX_ACCOUNT_ANCESTOR_NODES {
                    return Err(DbErr::Custom(
                        "account-ancestor-graph-node-limit-exceeded".to_string(),
                    ));
                }
            }
        }
        next.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
        next.dedup();
        frontier = next;
    }
    if !frontier.is_empty() {
        return Err(DbErr::Custom(
            "account-ancestor-graph-depth-limit-exceeded".to_string(),
        ));
    }
    for values in parents.values_mut() {
        values.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
        values.dedup();
    }
    let ids = all_ids.iter().copied().collect::<Vec<_>>();
    let delegation_rows = delegation::Entity::find()
        .filter(delegation::Column::Id.is_in(ids.iter().copied()))
        .all(db)
        .await?;
    let revocation_rows = revocation::effective_rows(db, &ids).await?;
    // A root revoked under any stored encoding is revoked (TC-4366).
    let policy_revocations = revocation::policy_root_rows(db, &ids)
        .await?
        .into_iter()
        .filter_map(|(id, _, revoked)| revoked.then_some(id))
        .collect::<HashSet<_>>();
    let delegations = delegation_rows
        .into_iter()
        .map(|row| (row.id, row))
        .collect();
    let mut revocations: HashMap<Hash, Vec<revocation::Model>> = HashMap::new();
    for (id, row) in revocation_rows {
        revocations.entry(id).or_default().push(row);
    }
    for values in revocations.values_mut() {
        values.sort_by(|left, right| left.id.as_ref().cmp(right.id.as_ref()));
    }
    let effective_ends = crate::auth_graph::account_effective_ends(
        db,
        &parents,
        &delegations,
        &revocations
            .keys()
            .copied()
            .chain(policy_revocations.iter().copied())
            .collect(),
        renewal_identity,
        verifier_now,
    )
    .await?;
    Ok(AccountAncestorState {
        parents,
        delegations,
        revocations,
        policy_revocations,
        effective_ends,
    })
}

/// Get delegations with optional filters applied.
/// Filters by direction (created/received relative to invoker), path prefix, and actions.
async fn get_filtered_delegations<C: ConnectionTrait, S: StorageSetup, K: Secrets>(
    db: &C,
    space_id: &SpaceId,
    invoker: &str,
    filters: Option<&ListFilters>,
    encryption: Option<&ColumnEncryption>,
) -> Result<HashMap<Hash, Delegation>, TxError<S, K>> {
    // Resolve session key DID to PKH DID for direction filtering
    let pkh_did = resolve_pkh_did(db, invoker)
        .await
        .unwrap_or_else(|_| invoker.to_string());

    let (dels, abilities): (Vec<delegation::Model>, Vec<Vec<abilities::Model>>) =
        delegation::Entity::find()
            .filter(revocation::unrevoked_condition())
            .filter(delegations_touching_space(
                db.get_database_backend(),
                space_id,
            ))
            .find_with_related(abilities::Entity)
            .all(db)
            .await?
            .into_iter()
            .unzip();
    let now = time::OffsetDateTime::now_utc();
    let revoked = revoked_policy_roots_among(db, &dels).await?;
    let in_force = ids_in_force(db, &dels, now).await?;

    // Extract filter values
    let direction = filters.and_then(|f| f.direction.as_deref());
    let path_prefix = filters.and_then(|f| f.path.as_deref());
    let actions = filters.and_then(|f| f.actions.as_ref());

    dels.into_iter()
        .zip(abilities)
        .filter(|(del, _)| !revoked.contains(&del.id))
        .filter_map(|(del, ability)| {
            // Time validity check
            if !in_force.contains(&del.id) {
                return None;
            }

            // Space membership check. `delegations_touching_space` has already
            // narrowed this to the delegations whose resources fall in the
            // space's prefix range; this is the exact filter over that superset.
            if !ability.iter().any(|a| a.resource.space() == Some(space_id)) {
                return None;
            }

            // Direction filter (using resolved PKH DID, not session key DID)
            match direction {
                Some("created") if !did_principal_matches(&del.delegator, &pkh_did) => {
                    return None;
                }
                Some("received") if !did_principal_matches(&del.delegatee, &pkh_did) => {
                    return None;
                }
                _ => {}
            }

            // Path prefix filter
            if let Some(prefix) = path_prefix {
                let has_matching_path = ability.iter().any(|a| {
                    a.resource
                        .tinycloud_resource()
                        .and_then(|r| r.path())
                        .map(|p| p.as_str().starts_with(prefix))
                        .unwrap_or(false)
                });
                if !has_matching_path {
                    return None;
                }
            }

            // Actions filter
            if let Some(action_list) = actions {
                let has_matching_action = ability.iter().any(|a| {
                    action_list
                        .iter()
                        .any(|action| a.ability.as_ref().as_ref() == action.as_str())
                });
                if !has_matching_action {
                    return None;
                }
            }

            let serialization = match crate::encryption::maybe_decrypt(
                encryption,
                &del.serialization,
                crate::encryption::RowBinding::new(
                    "delegation",
                    "serialization",
                    &[&Vec::<u8>::from(del.id)],
                ),
                del.serialization_format,
            ) {
                Ok(s) => s,
                Err(e) => return Some(Err(TxError::Encryption(e))),
            };
            Some(
                decode_stored_delegation(serialization)
                    .map(|event| (del.id, event))
                    .map_err(TxError::Db),
            )
        })
        .collect::<Result<HashMap<Hash, Delegation>, TxError<S, K>>>()
}

/// Get the delegation chain for a specific delegation, ordered from leaf to root.
/// The chain includes the requested delegation and all its ancestors.
async fn get_delegation_chain<C: ConnectionTrait, S: StorageSetup, K: Secrets>(
    db: &C,
    space_id: &SpaceId,
    delegation_cid: &str,
    encryption: Option<&ColumnEncryption>,
) -> Result<Vec<Delegation>, TxError<S, K>> {
    use tinycloud_auth::ipld_core::cid::Cid;

    // Parse the delegation CID
    let cid: Cid = delegation_cid
        .parse()
        .map_err(|_| TxError::<S, K>::InvalidCid(delegation_cid.to_string()))?;
    let start_hash: Hash = cid.into();

    let mut chain = Vec::new();
    let mut current_hash = start_hash;
    let now = time::OffsetDateTime::now_utc();
    if !revocation::with_ancestor_not_started(db, &[start_hash], now)
        .await?
        .is_empty()
    {
        return Ok(chain);
    }

    // Traverse the chain following parent relationships
    loop {
        // Find the delegation with this hash
        let del_with_abilities = delegation::Entity::find_by_id(current_hash)
            .filter(revocation::unrevoked_condition())
            .find_with_related(abilities::Entity)
            .all(db)
            .await?;

        if del_with_abilities.is_empty() {
            break;
        }

        let (del, ability) = del_with_abilities.into_iter().next().unwrap();
        if !revoked_policy_roots_among(db, std::slice::from_ref(&del))
            .await?
            .is_empty()
        {
            break;
        }

        // Time validity check
        if !(del.expiry.map(|e| e > now).unwrap_or(true)
            && del.not_before.map(|n| n <= now).unwrap_or(true))
        {
            break;
        }

        // Space membership check
        if !ability.iter().any(|a| a.resource.space() == Some(space_id)) {
            break;
        }

        // Get parent relationships
        let parents = parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Child.eq(current_hash))
            .all(db)
            .await?;

        let serialization = crate::encryption::maybe_decrypt(
            encryption,
            &del.serialization,
            crate::encryption::RowBinding::new(
                "delegation",
                "serialization",
                &[&Vec::<u8>::from(del.id)],
            ),
            del.serialization_format,
        )?;
        chain.push(decode_stored_delegation(serialization)?);

        // Move to the first parent (if any) to continue the chain
        // Note: We follow the first parent; for multiple parents, this gives one path
        if let Some(first_parent) = parents.into_iter().next() {
            current_hash = first_parent.parent;
        } else {
            // No more parents, we've reached the root
            break;
        }
    }

    Ok(chain)
}

#[cfg(test)]
mod test {
    use crate::{keys::StaticSecret, sql_sizes::SqlSizes, storage::memory::MemoryStore};

    use super::*;
    use sea_orm::{ConnectOptions, Database, DbBackend, Statement};
    use tinycloud_auth::{
        resolver::DID_METHODS,
        ssi::{dids::DIDBuf, jwk::JWK},
    };

    async fn get_db() -> Result<SpaceDatabase<sea_orm::DbConn, MemoryStore, StaticSecret>, DbErr> {
        SpaceDatabase::new(
            Database::connect(ConnectOptions::new("sqlite::memory:".to_string())).await?,
            MemoryStore::default(),
            StaticSecret::new([0u8; 32].to_vec()).unwrap(),
        )
        .await
    }

    fn test_space_id(name: &str) -> SpaceId {
        let jwk = JWK::generate_ed25519().unwrap();
        let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
        SpaceId::new(did, name.parse().unwrap()).unwrap()
    }

    /// TC-3217: a batch state names each target's row by every field of its
    /// write position and its value digest, and an absent target by its key,
    /// so two batches that differ in any one of them never share a state.
    #[test]
    fn kv_batch_state_tells_apart_rows_that_differ_in_one_field() {
        let space = test_space_id("default");
        let (a, x, y): (Path, Path, Path) = (
            "board/a".parse().unwrap(),
            "board/x".parse().unwrap(),
            "board/y".parse().unwrap(),
        );
        let row = current_kv::Model {
            space: SpaceIdWrap(space.clone()),
            key: crate::types::Path(a.clone()),
            invocation: crate::hash::hash(b"invocation"),
            seq: 7,
            epoch: crate::hash::hash(b"epoch"),
            epoch_seq: 3,
            value: crate::hash::hash(b"a1"),
            generation: 0,
            metadata: Metadata(Default::default()),
            size: None,
            deleted: false,
            stamp_l: None,
            stamp_c: None,
            stamp_h: None,
            origin_host: None,
        };
        let get = "tinycloud.kv/get";
        let state = |rows: &[(&Path, Option<current_kv::Model>)]| {
            kv_batch_state(
                &rows
                    .iter()
                    .map(|(path, row)| (&space, get, *path, row.clone()))
                    .collect::<Vec<_>>(),
            )
        };
        let base = state(&[(&a, Some(row.clone())), (&x, None)]);
        let variants = [
            current_kv::Model {
                seq: 8,
                ..row.clone()
            },
            current_kv::Model {
                epoch: crate::hash::hash(b"other epoch"),
                ..row.clone()
            },
            current_kv::Model {
                epoch_seq: 4,
                ..row.clone()
            },
            current_kv::Model {
                value: crate::hash::hash(b"a2"),
                ..row.clone()
            },
        ];
        for variant in variants {
            assert_ne!(
                state(&[(&a, Some(variant.clone())), (&x, None)]),
                base,
                "{variant:?}"
            );
        }
        assert_ne!(state(&[(&a, None), (&x, None)]), base, "present vs absent");
        assert_ne!(
            state(&[(&a, Some(row.clone())), (&y, None)]),
            base,
            "key sets that differ only in an absent key"
        );
        assert_eq!(state(&[(&a, Some(row)), (&x, None)]), base);
    }

    #[tokio::test]
    async fn basic() {
        let _db = get_db().await.unwrap();
    }

    #[tokio::test]
    async fn space_sequence_lock_wait_counts_only_acquisition() {
        use std::time::Duration;

        let db = Arc::new(get_db().await.unwrap());
        let space = test_space_id("lock-telemetry");
        let holder_metrics = Arc::new(crate::request_telemetry::Metrics::default());
        let waiter_metrics = Arc::new(crate::request_telemetry::Metrics::default());
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let holder = {
            let db = Arc::clone(&db);
            let space = space.clone();
            let metrics = Arc::clone(&holder_metrics);
            tokio::spawn(sqlx_core::request_telemetry::scope(metrics, async move {
                let guards = db.acquire_space_sequence_guards(&[space]).await;
                held_tx.send(()).unwrap();
                release_rx.await.unwrap();
                drop(guards);
            }))
        };
        held_rx.await.unwrap();

        let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
        let waiter = {
            let db = Arc::clone(&db);
            let metrics = Arc::clone(&waiter_metrics);
            tokio::spawn(sqlx_core::request_telemetry::scope(metrics, async move {
                waiting_tx.send(()).unwrap();
                db.acquire_space_sequence_guards(&[space]).await
            }))
        };
        waiting_rx.await.unwrap();
        let hold = Duration::from_millis(50);
        tokio::time::sleep(hold).await;
        release_tx.send(()).unwrap();
        holder.await.unwrap();
        drop(waiter.await.unwrap());

        assert!(
            waiter_metrics.snapshot().lock_wait_ns >= Duration::from_millis(40).as_nanos() as u64
        );
        assert!(
            holder_metrics.snapshot().lock_wait_ns < Duration::from_millis(20).as_nanos() as u64
        );
    }

    /// TC-2492: a put records its value's size, and head and list report it
    /// with the writing invocation's issue time. A row from before sizes were
    /// recorded reports the stored length on head only through a cheap store
    /// probe, and no size in a list.
    async fn assert_kv_value_details(
        db: &SpaceDatabase<sea_orm::DbConn, MemoryStore, StaticSecret>,
        name: &str,
    ) {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;

        let space = test_space_id(name);
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let path: Path = "docs/report.txt".parse().unwrap();
        let value = b"twenty-one bytes long";
        let mut stage = HashBuffer::new(Vec::new());
        stage.write_all(value).await.unwrap();
        db.invoke_internal_kv_put::<MemoryStaging>(
            space.clone(),
            path.clone(),
            Metadata(Default::default()),
            stage,
            None,
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap();

        let row = get_kv_entity(&db.conn, &space, &path)
            .await
            .unwrap()
            .expect("the put is live");
        assert_eq!(
            row.size,
            Some(value.len() as i64),
            "the put records its size"
        );
        let issued_at = invocation::Entity::find_by_id(row.invocation)
            .one(&db.conn)
            .await
            .unwrap()
            .expect("the writing invocation is stored")
            .issued_at;
        let recorded = KvValueDetails {
            size: Some(value.len() as u64),
            modified: Some(issued_at),
        };
        let missing: Path = "docs/missing.txt".parse().unwrap();

        let (_, _, details) = kv_metadata_details(&db.conn, &db.storage, &space, row)
            .await
            .unwrap();
        assert_eq!(details, recorded);
        assert_eq!(
            kv_list_details(&db.conn, &space, &[path.clone(), missing.clone()])
                .await
                .unwrap(),
            vec![recorded.clone(), KvValueDetails::default()]
        );

        // A row written before sizes were recorded.
        current_kv::Entity::update_many()
            .col_expr(current_kv::Column::Size, Expr::value(Option::<i64>::None))
            .filter(current_kv::Column::Space.eq(SpaceIdWrap(space.clone())))
            .exec(&db.conn)
            .await
            .unwrap();
        let legacy = get_kv_entity(&db.conn, &space, &path)
            .await
            .unwrap()
            .expect("the put is live");
        assert_eq!(legacy.size, None);
        let (_, _, details) = kv_metadata_details(&db.conn, &db.storage, &space, legacy.clone())
            .await
            .unwrap();
        assert_eq!(details, recorded, "head probes the stored length");
        let unknown_size = KvValueDetails {
            size: None,
            modified: Some(issued_at),
        };
        for probe_fails in [false, true] {
            let store = UnreadableStore { probe_fails };
            let (_, _, details) = kv_metadata_details(&db.conn, &store, &space, legacy.clone())
                .await
                .unwrap();
            assert_eq!(
                details, unknown_size,
                "without a working cheap probe (failing: {probe_fails}), head reports no size \
                 and reads nothing"
            );
        }
        assert_eq!(
            kv_list_details(&db.conn, &space, &[path, missing])
                .await
                .unwrap(),
            vec![unknown_size, KvValueDetails::default()],
            "list reports no size rather than probing each value"
        );
    }

    /// A store whose object reads fail the test. Its size probe finds
    /// nothing, or fails when `probe_fails`.
    struct UnreadableStore {
        probe_fails: bool,
    }

    #[async_trait::async_trait]
    impl ImmutableReadStore for UnreadableStore {
        type Error = std::io::Error;
        type Readable = futures::io::Cursor<Vec<u8>>;
        async fn contains(
            &self,
            _space: &SpaceId,
            _hash: &Hash,
            _generation: i64,
        ) -> Result<bool, Self::Error> {
            panic!("a head must not touch the stored object")
        }
        async fn read(
            &self,
            _space: &SpaceId,
            _hash: &Hash,
            _generation: i64,
        ) -> Result<Option<Content<Self::Readable>>, Self::Error> {
            panic!("a head must not read the stored object")
        }
        async fn size(
            &self,
            _space: &SpaceId,
            _hash: &Hash,
            _generation: i64,
        ) -> Result<Option<u64>, Self::Error> {
            if self.probe_fails {
                Err(std::io::Error::other("probe refused"))
            } else {
                Ok(None)
            }
        }
        async fn read_range(
            &self,
            _space: &SpaceId,
            _hash: &Hash,
            _generation: i64,
            _range: crate::storage::ByteRangeSpec,
        ) -> Result<Option<crate::storage::RangeRead<Self::Readable>>, Self::Error> {
            panic!("a head must not read the stored object")
        }
    }

    /// TC-2492: the recorded size is the count of stored bytes, whatever
    /// length the writer declares, and a list's details come from the listed
    /// space only.
    #[tokio::test]
    async fn kv_value_size_is_the_stored_byte_count_and_stays_in_its_space() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;

        let db = get_db().await.unwrap();
        let mine = test_space_id("size-mine");
        let theirs = test_space_id("size-theirs");
        for space in [&mine, &theirs] {
            space::ActiveModel {
                id: Set(SpaceIdWrap(space.clone())),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        let path: Path = "docs/report.txt".parse().unwrap();
        for (space, value, declared) in [
            (&mine, &b"twenty-one bytes long"[..], "999"),
            (&theirs, &b"x"[..], "1"),
        ] {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(value).await.unwrap();
            db.invoke_internal_kv_put::<MemoryStaging>(
                space.clone(),
                path.clone(),
                Metadata(std::collections::BTreeMap::from([(
                    "content-length".to_string(),
                    declared.to_string(),
                )])),
                stage,
                None,
            )
            .await
            .map_err(|error| error.to_string())
            .unwrap();
        }
        let row = get_kv_entity(&db.conn, &mine, &path)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.size, Some(21), "size is the stored byte count");
        for (space, size) in [(&mine, 21), (&theirs, 1)] {
            let details = kv_list_details(&db.conn, space, std::slice::from_ref(&path))
                .await
                .unwrap();
            assert_eq!(
                details[0].size,
                Some(size),
                "details come from the listed space"
            );
        }
    }

    #[tokio::test]
    async fn sqlite_kv_value_details_report_size_and_modified_time() {
        let db = get_db().await.unwrap();
        assert_kv_value_details(&db, "sqlite-kv-value-details").await;
    }

    #[tokio::test]
    async fn postgres_kv_value_details_report_size_and_modified_time() {
        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_kv_value_details_report_size_and_modified_time",
        )
        .await
        else {
            return;
        };
        let db = SpaceDatabase::new(
            schema.conn.clone(),
            MemoryStore::default(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        assert_kv_value_details(&db, "pg-kv-value-details").await;
    }

    #[tokio::test]
    async fn renewal_identity_is_rejected_by_generic_authorization() {
        let secret = StaticSecret::new([0u8; 32].to_vec()).unwrap();
        let db = SpaceDatabase::new(
            Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
                .await
                .unwrap(),
            MemoryStore::default(),
            secret.clone(),
        )
        .await
        .unwrap();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tinycloud-node-server/tests/fixtures/renewal-lease-v1.json"
        ))
        .unwrap();
        let token = tinycloud_auth::authorization::TinyCloudInvocation::decode(
            fixture["originalToken"].as_str().unwrap(),
        )
        .unwrap();
        let mut invocation = crate::util::InvocationInfo::try_from(token).unwrap();
        invocation.invoker = secret.renewal_did();
        assert!(matches!(
            db.authorize_invocation(&invocation, OffsetDateTime::now_utc())
                .await,
            Err(invocation::Error::InvalidInvocation(
                invocation::InvocationError::UnauthorizedInvoker(_)
            ))
        ));
    }

    /// A file-backed WAL pool with the given busy timeout and size; the first
    /// pool on a file also runs the migrations.
    async fn sqlite_write_pool(
        path: &std::path::Path,
        busy_timeout: std::time::Duration,
        max_connections: u32,
    ) -> sea_orm::DbConn {
        let mut options = ConnectOptions::new(format!("sqlite:{}?mode=rwc", path.display()));
        options.max_connections(max_connections);
        options.map_sqlx_sqlite_opts(move |options| {
            options
                .pragma("journal_mode", "WAL")
                .busy_timeout(busy_timeout)
        });
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        conn
    }

    fn sqlite_error_code(error: &DbErr) -> Option<String> {
        match error {
            DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(e)))
            | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(e)))
            | DbErr::Conn(RuntimeErr::SqlxError(SqlxError::Database(e))) => {
                e.code().map(|code| code.to_string())
            }
            _ => None,
        }
    }

    fn test_actor(id: &str) -> actor::ActiveModel {
        actor::ActiveModel {
            id: Set(id.to_owned()),
        }
    }

    fn maximum_test_hash() -> Hash {
        use tinycloud_auth::multihash_codetable::{Code, MultihashDigest};

        Hash::from(Code::Blake3_256.wrap(&[0xff; 32]).unwrap())
    }

    #[tokio::test]
    async fn sqlite_write_transaction_drop_rolls_back_and_connection_is_reusable() {
        let directory = tempfile::tempdir().unwrap();
        // One connection, so every transaction below reuses it.
        let conn = sqlite_write_pool(
            &directory.path().join("caps.db"),
            std::time::Duration::from_secs(5),
            1,
        )
        .await;

        let tx = begin_write_transaction(&conn, None).await.unwrap();
        test_actor("did:key:dropped").insert(&tx).await.unwrap();
        drop(tx);

        let tx = begin_write_transaction(&conn, None).await.unwrap();
        assert!(actor::Entity::find_by_id("did:key:dropped")
            .one(&tx)
            .await
            .unwrap()
            .is_none());
        test_actor("did:key:committed").insert(&tx).await.unwrap();
        tx.commit().await.unwrap();
        assert!(actor::Entity::find_by_id("did:key:committed")
            .one(&conn)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn sqlite_write_transaction_busy_at_begin_is_a_clean_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("caps.db");
        let holder = sqlite_write_pool(&path, std::time::Duration::from_secs(5), 1).await;
        let waiter = sqlite_write_pool(&path, std::time::Duration::from_millis(100), 1).await;

        let held = begin_write_transaction(&holder, None).await.unwrap();
        let error = begin_write_transaction(&waiter, None)
            .await
            .expect_err("the write lock is held by another connection");
        assert_eq!(sqlite_error_code(&error).as_deref(), Some("5"), "{error}");
        held.commit().await.unwrap();

        // The failed begin left the waiter's only connection usable.
        let tx = begin_write_transaction(&waiter, None).await.unwrap();
        test_actor("did:key:after-busy").insert(&tx).await.unwrap();
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn sqlite_write_transaction_reserves_before_first_read() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("caps.db");
        let conn = sqlite_write_pool(&path, std::time::Duration::from_secs(5), 1).await;
        let other = sqlite_write_pool(&path, std::time::Duration::from_millis(100), 1).await;

        let tx = begin_write_transaction(&conn, None).await.unwrap();
        epoch::Entity::find().count(&tx).await.unwrap();
        let error = test_actor("did:key:other-writer")
            .insert(&other)
            .await
            .expect_err("a write transaction holds the write lock from its first statement");
        assert_eq!(sqlite_error_code(&error).as_deref(), Some("5"), "{error}");
        tx.commit().await.unwrap();
        test_actor("did:key:other-writer")
            .insert(&other)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sqlite_preupload_registration_reserves_writer_before_authorization_reads() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("candidate.db");
        let conn = sqlite_write_pool(&path, std::time::Duration::from_secs(5), 1).await;
        let collector = sqlite_write_pool(&path, std::time::Duration::from_millis(100), 1).await;
        let recovering = RecoveringConnection::new(conn);

        let prep = recovering.begin_preparatory().await.unwrap();
        epoch::Entity::find().count(&prep).await.unwrap();
        let error = test_actor("did:key:collector")
            .insert(&collector)
            .await
            .expect_err("collector cannot invalidate the preparatory read snapshot");
        assert_eq!(sqlite_error_code(&error).as_deref(), Some("5"), "{error}");
        test_actor("did:key:registration")
            .insert(&prep)
            .await
            .expect("registration after authorization remains writable");
        prep.commit().await.unwrap();
        test_actor("did:key:collector")
            .insert(&collector)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn postgres_write_transaction_is_a_plain_begin() {
        let Some(database_url) =
            crate::test_support::postgres_test_url("postgres_write_transaction_is_a_plain_begin")
        else {
            return;
        };
        let conn = Database::connect(ConnectOptions::new(database_url))
            .await
            .expect("connect to PostgreSQL test database");

        for (isolation, expected) in [
            (
                Some(sea_orm::IsolationLevel::ReadCommitted),
                "read committed",
            ),
            (None, "read committed"),
        ] {
            let tx = begin_write_transaction(&conn, isolation).await.unwrap();
            let level: String = tx
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT current_setting('transaction_isolation') AS level",
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get("", "level")
                .unwrap();
            assert_eq!(level, expected);
            // No statement ran that could have taken a table lock.
            let row_locks: i64 = tx
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT count(*) AS n FROM pg_locks WHERE pid = pg_backend_pid() \
                     AND locktype = 'relation' AND mode = 'RowExclusiveLock'",
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get("", "n")
                .unwrap();
            assert_eq!(row_locks, 0);
            tx.rollback().await.unwrap();
        }
    }

    async fn frozen_legacy_fixture() -> (
        SpaceDatabase<sea_orm::DbConn, MemoryStore, StaticSecret>,
        SpaceId,
    ) {
        let db = get_db().await.unwrap();
        let space = test_space_id("legacy-freeze");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        db.conn.execute_unprepared("CREATE TABLE IF NOT EXISTS meeting_legacy_write_guard(space TEXT PRIMARY KEY, frozen BOOLEAN NOT NULL)").await.unwrap();
        db.conn
            .execute(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "INSERT INTO meeting_legacy_write_guard(space,frozen) VALUES(?,true)",
                [space.to_string().into()],
            ))
            .await
            .unwrap();
        (db, space)
    }

    #[tokio::test]
    async fn legacy_freeze_rejects_internal_put_from_durable_guard() {
        use futures::io::AsyncWriteExt;
        let (db, space) = frozen_legacy_fixture().await;
        let mut stage = HashBuffer::new(Vec::new());
        stage
            .write_all(b"original must stay unchanged")
            .await
            .unwrap();
        let result = db
            .invoke_internal_kv_put::<crate::storage::memory::MemoryStaging>(
                space,
                "xyz.tinycloud.tinychat/connectors/fireflies/transcript/old"
                    .parse()
                    .unwrap(),
                Metadata(Default::default()),
                stage,
                None,
            )
            .await;
        assert!(
            result.is_err(),
            "persisted freeze must reject an internal legacy put"
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("legacy meeting artifacts are frozen"));
    }

    #[tokio::test]
    async fn legacy_freeze_rejects_native_cleanup_even_when_key_is_absent() {
        let (db, space) = frozen_legacy_fixture().await;
        let result = db
            .invoke_internal_meeting_snapshot_delete::<crate::storage::memory::MemoryStaging>(
                space,
                "xyz.tinycloud.tinychat/connectors/google-meet/meeting/old"
                    .parse()
                    .unwrap(),
            )
            .await;
        assert!(
            result.is_err(),
            "native cleanup must not bypass a persisted legacy freeze"
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("legacy meeting artifacts are frozen"));
    }

    fn legacy_test_invocation(space: &SpaceId, path: &Path, ability: &str) -> Invocation {
        let jwk = JWK::generate_ed25519().unwrap();
        let did = DID_METHODS.generate(&jwk, "key").unwrap().to_string();
        let verification_method = format!("{did}#{}", did.rsplit(':').next().unwrap());
        let delegation = tinycloud_auth::ipld_core::cid::Cid::new_v1(
            0x55,
            tinycloud_auth::multihash_codetable::Code::Blake3_256.digest(b"legacy-freeze-test"),
        );
        let signed = make_invocation(
            vec![(
                space
                    .clone()
                    .to_resource("kv".parse().unwrap(), Some(path.clone()), None, None),
                vec![ability.parse().unwrap()],
            )],
            &delegation,
            &jwk,
            &verification_method,
            (OffsetDateTime::now_utc() + time::Duration::minutes(5)).unix_timestamp() as f64,
            InvocationOptions {
                proof: Some(vec![]),
                ..Default::default()
            },
        )
        .unwrap();
        let encoded = signed.encode().unwrap().into_bytes();
        crate::events::SerializedEvent(
            crate::util::InvocationInfo::try_from(signed).unwrap(),
            encoded,
        )
    }

    #[tokio::test]
    async fn sqlite_prepersist_upload_does_not_invert_delegate_lock_order() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;

        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("lock-order.db").display()
        );
        let storage = LegacyPausedStore::default();
        let db = SpaceDatabase::new(
            Database::connect(url).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("sqlite-lock-order");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let writer_db = db.clone();
        let writer_space = space.clone();
        let writer = tokio::spawn(async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"paused upload").await.unwrap();
            writer_db
                .invoke_internal_kv_put::<MemoryStaging>(
                    writer_space,
                    "lock/key".parse().unwrap(),
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.entered.notified(),
        )
        .await
        .unwrap();
        let invocation =
            legacy_test_invocation(&space, &"lock/other".parse().unwrap(), "tinycloud.kv/del");
        // Keep the generic transaction live after it takes the sequence
        // guard. A one-shot poll would leave it suspended indefinitely and
        // incorrectly report a deadlock even when both paths have one order.
        let writer_gate = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            db.writer_lock.as_ref().unwrap().lock(),
        )
        .await
        .expect("ordinary upload must not hold the SQLite writer mutex");
        let delegate_db = db.clone();
        let delegate = tokio::spawn(async move {
            delegate_db
                .transact(vec![Event::InternalInvocation(
                    Box::new(invocation),
                    vec![],
                )])
                .await
                .map_err(|error| error.to_string())
        });
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let acquired = db
                    .space_sequence_locks
                    .lock()
                    .await
                    .get(&space)
                    .and_then(Weak::upgrade)
                    .is_some_and(|lock| lock.try_lock().is_err());
                if acquired {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("generic transaction must acquire the sequence before writer");
        drop(writer_gate);
        storage.release.notify_one();
        let (write, delegated) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(writer, delegate)
        })
        .await
        .expect("KV upload and generic transaction must not deadlock");
        assert!(write.unwrap().is_ok());
        assert!(delegated.unwrap().is_ok());
    }

    #[tokio::test]
    async fn sqlite_ordinary_upload_does_not_hold_writer_or_sequence() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;

        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("ordinary.db").display()
        );
        let storage = LegacyPausedStore::default();
        let db = SpaceDatabase::new(
            Database::connect(url).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("sqlite-ordinary-pool-release");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let writer_db = db.clone();
        let writer_space = space.clone();
        let writer = tokio::spawn(async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"ordinary upload").await.unwrap();
            writer_db
                .invoke_internal_kv_put::<MemoryStaging>(
                    writer_space,
                    "notes/paused".parse().unwrap(),
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.entered.notified(),
        )
        .await
        .unwrap();
        // GC can run while an ordinary S3/FS upload is in flight. The
        // attempt is newer than its five-minute grace, so it stays durable
        // until commit even though the blob has not landed yet.
        let attempts_before = crate::models::kv_orphan_attempt::Entity::find()
            .all(&db.conn)
            .await
            .unwrap();
        assert_eq!(attempts_before.len(), 1);
        assert_eq!(
            crate::kv_orphans::collect_candidates_with_progress(
                &db.conn,
                &storage,
                256,
                crate::kv_orphans::ORPHAN_GRACE,
            )
            .await
            .unwrap(),
            (0, 0)
        );
        assert_eq!(
            crate::models::kv_orphan_attempt::Entity::find()
                .all(&db.conn)
                .await
                .unwrap(),
            attempts_before
        );
        let invocation = legacy_test_invocation(
            &space,
            &"notes/deleted".parse().unwrap(),
            "tinycloud.kv/del",
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            db.transact(vec![Event::InternalInvocation(
                Box::new(invocation),
                vec![],
            )]),
        )
        .await
        .expect("SQLite writer and sequence must be free during ordinary upload")
        .map_err(|error| error.to_string())
        .unwrap();
        storage.release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(10), writer)
            .await
            .unwrap()
            .unwrap()
            .map_err(|error| error.to_string())
            .unwrap();
    }

    #[tokio::test]
    async fn unauthorized_ordinary_put_never_reaches_storage() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;

        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("unauthorized.db").display()
        );
        let storage = LegacyPausedStore::default();
        let db = SpaceDatabase::new(
            Database::connect(url).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("unauthorized-ordinary");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let path: Path = "notes/unauthorized".parse().unwrap();
        // The signed invocation presents an unregistered delegation.
        let invocation = legacy_test_invocation(&space, &path, "tinycloud.kv/put");
        let mut stage = HashBuffer::new(Vec::new());
        stage.write_all(b"unauthorized").await.unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            db.invoke::<MemoryStaging>(
                invocation,
                HashMap::from([((space, path), (Metadata(Default::default()), stage))]),
            ),
        )
        .await
        .expect("authorization should fail before persist");
        assert!(result.is_err());
        assert_eq!(storage.uploads.load(std::sync::atomic::Ordering::SeqCst), 0,);
    }

    #[tokio::test]
    async fn legacy_freeze_covers_public_admitted_put_delete_and_deprecated_delete() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;
        let (db, space) = frozen_legacy_fixture().await;
        let path: Path = "xyz.tinycloud.tinychat/connectors/fireflies/archive-copy/transcript/old"
            .parse()
            .unwrap();
        for ability in [
            "tinycloud.kv/put",
            "tinycloud.kv/del",
            "tinycloud.kv/delete",
        ] {
            for admitted in [false, true] {
                let invocation = legacy_test_invocation(&space, &path, ability);
                let mut inputs = HashMap::new();
                if ability == "tinycloud.kv/put" {
                    let mut stage = HashBuffer::new(Vec::new());
                    stage.write_all(b"replacement").await.unwrap();
                    inputs.insert(
                        (space.clone(), path.clone()),
                        (Metadata(Default::default()), stage),
                    );
                }
                let result = if admitted {
                    db.invoke_admitted::<MemoryStaging>(
                        AdmittedInvocation::admit(invocation, 600).await.unwrap(),
                        inputs,
                    )
                    .await
                } else {
                    db.invoke::<MemoryStaging>(invocation, inputs).await
                };
                assert!(
                    matches!(&result, Err(TxStoreError::LegacyMeetingFrozen)),
                    "{ability} admitted={admitted}: {:?}",
                    result
                        .as_ref()
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                );
            }
        }
    }

    #[tokio::test]
    async fn legacy_freeze_preserves_artifacts_but_allows_cursor_chat_other_space_and_native_snapshot(
    ) {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;
        let db = get_db().await.unwrap();
        let space = test_space_id("legacy-scope");
        let other = test_space_id("legacy-other");
        for id in [&space, &other] {
            space::ActiveModel {
                id: Set(SpaceIdWrap(id.clone())),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        let mut keys = vec![];
        for source in ["fireflies", "google-meet", "tinycloud-transcriber"] {
            for family in ["transcript", "meeting", "archive-copy/transcript"] {
                let path: Path = format!("xyz.tinycloud.tinychat/connectors/{source}/{family}/old")
                    .parse()
                    .unwrap();
                let mut stage = HashBuffer::new(Vec::new());
                stage.write_all(b"original exact bytes\r\n").await.unwrap();
                let hash = db
                    .invoke_internal_kv_put::<MemoryStaging>(
                        space.clone(),
                        path.clone(),
                        Metadata(Default::default()),
                        stage,
                        None,
                    )
                    .await
                    .map_err(|e| e.to_string())
                    .unwrap();
                keys.push((path, hash));
            }
        }
        db.set_legacy_meeting_write_freeze(&space, true, 0)
            .await
            .unwrap();
        for (path, hash) in keys {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"changed").await.unwrap();
            let put = db
                .invoke_internal_kv_put::<MemoryStaging>(
                    space.clone(),
                    path.clone(),
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await;
            assert!(matches!(put, Err(TxStoreError::LegacyMeetingFrozen)));
            let delete = db
                .invoke_internal_meeting_snapshot_delete::<MemoryStaging>(
                    space.clone(),
                    path.clone(),
                )
                .await;
            assert!(matches!(delete, Err(TxStoreError::LegacyMeetingFrozen)));
            assert_eq!(db.kv_get(&space, &path).await.unwrap().unwrap().1, hash);
        }
        for (id, key, native) in [
            (
                &space,
                "xyz.tinycloud.tinychat/connectors/google-meet/drive-page-token",
                false,
            ),
            (&space, "xyz.tinycloud.tinychat/chat/thread", false),
            (
                &other,
                "xyz.tinycloud.tinychat/connectors/fireflies/transcript/other",
                false,
            ),
            (
                &space,
                "xyz.tinycloud.tinychat/connectors/fireflies/snapshot/new/revision",
                true,
            ),
        ] {
            let path: Path = key.parse().unwrap();
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"allowed").await.unwrap();
            if native {
                db.invoke_internal_meeting_snapshot_put::<MemoryStaging>(
                    id.clone(),
                    path.clone(),
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|e| e.to_string())
                .unwrap();
                db.invoke_internal_meeting_snapshot_delete::<MemoryStaging>(id.clone(), path)
                    .await
                    .map_err(|e| e.to_string())
                    .unwrap();
            } else {
                db.invoke_internal_kv_put::<MemoryStaging>(
                    id.clone(),
                    path,
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|e| e.to_string())
                .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn legacy_freeze_guard_database_failure_rejects_internal_write() {
        use futures::io::AsyncWriteExt;
        let (db, space) = frozen_legacy_fixture().await;
        db.conn
            .execute_unprepared("DROP TABLE meeting_legacy_write_guard")
            .await
            .unwrap();
        assert!(db.legacy_meeting_freeze_status(&space).await.is_err());
        let mut stage = HashBuffer::new(Vec::new());
        stage.write_all(b"must not save").await.unwrap();
        let result = db
            .invoke_internal_kv_put::<crate::storage::memory::MemoryStaging>(
                space,
                "xyz.tinycloud.tinychat/connectors/fireflies/transcript/old"
                    .parse()
                    .unwrap(),
                Metadata(Default::default()),
                stage,
                None,
            )
            .await;
        assert!(matches!(result, Err(TxStoreError::Tx(TxError::Db(_)))));
    }

    #[derive(Clone, Default)]
    struct LegacyPausedStore {
        inner: MemoryStore,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        fail_after_persist: bool,
        uploads: Arc<std::sync::atomic::AtomicUsize>,
        pause_remove: bool,
        removing: Arc<tokio::sync::Notify>,
        remove_release: Arc<tokio::sync::Notify>,
    }
    #[async_trait::async_trait]
    impl StorageSetup for LegacyPausedStore {
        type Error = std::io::Error;
        async fn create(&self, space: &SpaceId) -> Result<(), Self::Error> {
            self.inner.create(space).await
        }
    }
    #[async_trait::async_trait]
    impl ImmutableReadStore for LegacyPausedStore {
        type Error = std::io::Error;
        type Readable = futures::io::Cursor<Vec<u8>>;
        async fn contains(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<bool, Self::Error> {
            self.inner.contains(space, hash, generation).await
        }
        async fn read(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<Option<Content<Self::Readable>>, Self::Error> {
            self.inner.read(space, hash, generation).await
        }
        async fn read_range(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
            range: crate::storage::ByteRangeSpec,
        ) -> Result<Option<crate::storage::RangeRead<Self::Readable>>, Self::Error> {
            self.inner.read_range(space, hash, generation, range).await
        }
    }
    #[async_trait::async_trait]
    impl ImmutableWriteStore<crate::storage::memory::MemoryStaging> for LegacyPausedStore {
        type Error = std::io::Error;
        async fn persist(
            &self,
            space: &SpaceId,
            stage: HashBuffer<Vec<u8>>,
            generation: i64,
        ) -> Result<Hash, Self::Error> {
            self.uploads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.entered.notify_one();
            self.release.notified().await;
            let hash = self.inner.persist(space, stage, generation).await?;
            if self.fail_after_persist {
                return Err(std::io::Error::other("lost upload response"));
            }
            Ok(hash)
        }
    }
    #[async_trait::async_trait]
    impl ImmutableDeleteStore for LegacyPausedStore {
        type Error = std::io::Error;

        async fn remove(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<Option<()>, Self::Error> {
            if self.pause_remove {
                self.removing.notify_one();
                self.remove_release.notified().await;
            }
            self.inner.remove(space, hash, generation).await
        }
        async fn cleanup_stages(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<(), Self::Error> {
            self.inner.cleanup_stages(space, hash, generation).await
        }
    }
    /// Records, for each storage hook, whether the SQLite writer lock was free
    /// and whether it ran inside `at_rest::write_locked`:
    /// (hook, writer lock free, inside `write_locked`).
    type HookLog = Arc<parking_lot::Mutex<Vec<(&'static str, bool, bool)>>>;
    #[derive(Clone, Default)]
    struct LockProbeStore {
        inner: MemoryStore,
        lock: Arc<std::sync::OnceLock<Arc<tokio::sync::Mutex<()>>>>,
        log: HookLog,
    }
    impl LockProbeStore {
        fn record(&self, hook: &'static str) {
            let free = self.lock.get().expect("lock installed").try_lock().is_ok();
            let scoped = crate::at_rest::in_write_lock();
            self.log.lock().push((hook, free, scoped));
        }
        fn take(&self) -> Vec<(&'static str, bool, bool)> {
            std::mem::take(&mut *self.log.lock())
        }
    }
    #[async_trait::async_trait]
    impl StorageSetup for LockProbeStore {
        type Error = std::io::Error;
        async fn create(&self, space: &SpaceId) -> Result<(), Self::Error> {
            self.inner.create(space).await
        }
    }
    #[async_trait::async_trait]
    impl ImmutableReadStore for LockProbeStore {
        type Error = std::io::Error;
        type Readable = futures::io::Cursor<Vec<u8>>;
        async fn contains(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<bool, Self::Error> {
            self.inner.contains(space, hash, generation).await
        }
        fn prepares(&self) -> bool {
            true
        }
        async fn read(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<Option<Content<Self::Readable>>, Self::Error> {
            self.record("read");
            self.inner.read(space, hash, generation).await
        }
        async fn read_range(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
            range: crate::storage::ByteRangeSpec,
        ) -> Result<Option<crate::storage::RangeRead<Self::Readable>>, Self::Error> {
            self.inner.read_range(space, hash, generation, range).await
        }
    }
    #[async_trait::async_trait]
    impl ImmutableWriteStore<crate::storage::memory::MemoryStaging> for LockProbeStore {
        type Error = std::io::Error;
        async fn prepare_write(&self, _space: &SpaceId) -> Result<(), Self::Error> {
            self.record("prepare_write");
            Ok(())
        }
        async fn persist(
            &self,
            space: &SpaceId,
            stage: HashBuffer<Vec<u8>>,
            generation: i64,
        ) -> Result<Hash, Self::Error> {
            self.record("persist");
            self.inner.persist(space, stage, generation).await
        }
    }
    #[async_trait::async_trait]
    impl ImmutableDeleteStore for LockProbeStore {
        type Error = std::io::Error;
        async fn remove(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<Option<()>, Self::Error> {
            self.inner.remove(space, hash, generation).await
        }
        async fn cleanup_stages(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<(), Self::Error> {
            self.inner.cleanup_stages(space, hash, generation).await
        }
    }

    /// A node-made invocation of `caps` (`(space, path, ability)`), as
    /// [`SpaceDatabase::invoke_internal_kv_put`] builds one.
    fn internal_test_invocation(caps: &[(&SpaceId, &Path, &str)]) -> Invocation {
        let jwk = JWK::generate_ed25519().unwrap();
        let did = DID_METHODS.generate(&jwk, "key").unwrap().to_string();
        let verification_method = format!("{did}#{}", did.rsplit(':').next().unwrap());
        let delegation = tinycloud_auth::ipld_core::cid::Cid::new_v1(
            0x55,
            tinycloud_auth::multihash_codetable::Code::Blake3_256.digest(b"prepare-probe"),
        );
        let signed = make_invocation(
            caps.iter()
                .map(|(space, path, ability)| {
                    (
                        (*space).clone().to_resource(
                            "kv".parse().unwrap(),
                            Some((*path).clone()),
                            None,
                            None,
                        ),
                        vec![ability.parse().unwrap()],
                    )
                })
                .collect::<Vec<_>>(),
            &delegation,
            &jwk,
            &verification_method,
            (OffsetDateTime::now_utc() + time::Duration::minutes(5)).unix_timestamp() as f64,
            InvocationOptions {
                proof: Some(vec![]),
                ..Default::default()
            },
        )
        .unwrap();
        let encoded = signed.encode().unwrap().into_bytes();
        crate::events::SerializedEvent(
            crate::util::InvocationInfo::try_from(signed).unwrap(),
            encoded,
        )
    }

    /// TC-887 invariant: a block store's own database writes (creating or
    /// restoring a space's at-rest data key) happen only in `prepare_write`,
    /// which runs after the preupload transaction authorized the invocation
    /// and found its spaces hosted, with the SQLite writer lock free and
    /// outside `at_rest::write_locked`. Work under the writer lock (a
    /// protected legacy upload) runs inside `write_locked`, where key
    /// providers only look keys up. A key-store write under the lock would
    /// deadlock a SQLite node. A refused invocation prepares nothing.
    #[tokio::test]
    async fn storage_prepares_spaces_after_authorization_and_before_the_writer_lock() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;
        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("probe.sqlite").display()
        );
        let storage = LockProbeStore::default();
        let db = SpaceDatabase::new(
            Database::connect(url).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let lock = db
            .sqlite_writer_lock()
            .expect("a SQLite file node has a writer lock");
        assert!(storage.lock.set(lock).is_ok());
        let stage = |bytes: &'static [u8]| async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(bytes).await.unwrap();
            stage
        };

        let unhosted = test_space_id("prepare-probe-unhosted");
        let refused = db
            .invoke_internal_kv_put::<MemoryStaging>(
                unhosted,
                "probe/value".parse().unwrap(),
                Metadata(Default::default()),
                stage(b"refused").await,
                None,
            )
            .await;
        assert!(
            matches!(refused, Err(TxStoreError::Tx(TxError::SpaceNotFound))),
            "an unhosted space is refused"
        );
        assert!(
            storage.take().is_empty(),
            "a refused invocation prepares nothing"
        );

        let space = test_space_id("prepare-probe");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        // An ordinary put uploads lock-free, outside `write_locked`.
        let a: Path = "probe/a".parse().unwrap();
        let put = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            db.invoke_internal_kv_put::<MemoryStaging>(
                space.clone(),
                a.clone(),
                Metadata(Default::default()),
                stage(b"a").await,
                None,
            ),
        )
        .await
        .expect("kv put must not hang");
        assert!(put.is_ok());
        assert_eq!(
            storage.take(),
            vec![("prepare_write", true, false), ("persist", true, false)]
        );

        // A protected legacy put uploads under the writer lock, write-locked.
        let legacy: Path = "xyz.tinycloud.tinychat/connectors/fireflies/transcript/probe"
            .parse()
            .unwrap();
        db.invoke_internal_kv_put::<MemoryStaging>(
            space.clone(),
            legacy,
            Metadata(Default::default()),
            stage(b"legacy").await,
            None,
        )
        .await
        .map_err(|e| e.to_string())
        .unwrap();
        assert_eq!(
            storage.take(),
            vec![("prepare_write", true, false), ("persist", false, true)]
        );

        // A get beside a put reads after COMMIT (TC-2986): lock-free and
        // outside `write_locked`, so the store may restore a lost key there.
        let b: Path = "probe/b".parse().unwrap();
        let invocation = internal_test_invocation(&[
            (&space, &a, "tinycloud.kv/get"),
            (&space, &b, "tinycloud.kv/put"),
        ]);
        let mut inputs = HashMap::new();
        inputs.insert(
            (space.clone(), b.clone()),
            (Metadata(Default::default()), stage(b"b").await),
        );
        let (_, outcomes) = db
            .invoke_with_options_mode::<MemoryStaging>(
                invocation,
                inputs,
                KvInvokeOptions::default(),
                InvokeMode::Internal,
            )
            .await
            .map_err(|e| e.to_string())
            .unwrap();
        assert!(outcomes
            .iter()
            .any(|o| matches!(o, InvocationOutcome::KvRead(Some(_)))));
        assert_eq!(
            storage.take(),
            vec![
                ("prepare_write", true, false),
                ("persist", true, false),
                ("read", true, false),
            ]
        );
    }

    #[tokio::test]
    async fn legacy_freeze_ack_waits_for_actual_in_flight_kv_storage_and_commit() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;
        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("native.sqlite").display()
        );
        let storage = LegacyPausedStore::default();
        let first = SpaceDatabase::new(
            Database::connect(url.clone()).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        // Independent DB pool and process-local mutex: only the durable lock can order these.
        let second = SpaceDatabase::new(
            Database::connect(url).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("legacy-actual-in-flight");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&first.conn)
        .await
        .unwrap();
        let path: Path = "xyz.tinycloud.tinychat/connectors/fireflies/transcript/inflight"
            .parse()
            .unwrap();
        let writer_space = space.clone();
        let writer_path = path.clone();
        let writer = tokio::spawn(async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"in-flight original").await.unwrap();
            first
                .invoke_internal_kv_put::<MemoryStaging>(
                    writer_space,
                    writer_path,
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|e| e.to_string())
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.entered.notified(),
        )
        .await
        .unwrap();
        let freeze_space = space.clone();
        let freeze_db = second.clone();
        let mut freeze = tokio::spawn(async move {
            freeze_db
                .set_legacy_meeting_write_freeze(&freeze_space, true, 0)
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut freeze)
                .await
                .is_err()
        );
        storage.release.notify_one();
        let original_hash = tokio::time::timeout(std::time::Duration::from_secs(10), writer)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(10), freeze)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .frozen
        );
        assert_eq!(
            second.kv_get(&space, &path).await.unwrap().unwrap().1,
            original_hash
        );
        let mut stage = HashBuffer::new(Vec::new());
        stage.write_all(b"too late").await.unwrap();
        assert!(matches!(
            second
                .invoke_internal_kv_put::<MemoryStaging>(
                    space,
                    path,
                    Metadata(Default::default()),
                    stage,
                    None
                )
                .await,
            Err(TxStoreError::LegacyMeetingFrozen)
        ));
    }

    /// A memory store whose block reads wait for `release` while `pause` is
    /// set, announcing each paused read on `reading`.
    #[derive(Clone, Default)]
    struct ReadPausedStore {
        inner: MemoryStore,
        pause: Arc<std::sync::atomic::AtomicBool>,
        reading: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }
    #[async_trait::async_trait]
    impl StorageSetup for ReadPausedStore {
        type Error = std::io::Error;
        async fn create(&self, space: &SpaceId) -> Result<(), Self::Error> {
            self.inner.create(space).await
        }
    }
    #[async_trait::async_trait]
    impl ImmutableReadStore for ReadPausedStore {
        type Error = std::io::Error;
        type Readable = futures::io::Cursor<Vec<u8>>;
        async fn contains(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<bool, Self::Error> {
            self.inner.contains(space, hash, generation).await
        }
        async fn read(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<Option<Content<Self::Readable>>, Self::Error> {
            if self.pause.load(std::sync::atomic::Ordering::SeqCst) {
                self.reading.notify_one();
                self.release.notified().await;
            }
            self.inner.read(space, hash, generation).await
        }
        async fn read_range(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
            range: crate::storage::ByteRangeSpec,
        ) -> Result<Option<crate::storage::RangeRead<Self::Readable>>, Self::Error> {
            self.inner.read_range(space, hash, generation, range).await
        }
    }
    #[async_trait::async_trait]
    impl ImmutableWriteStore<crate::storage::memory::MemoryStaging> for ReadPausedStore {
        type Error = std::io::Error;
        async fn persist(
            &self,
            space: &SpaceId,
            stage: HashBuffer<Vec<u8>>,
            generation: i64,
        ) -> Result<Hash, Self::Error> {
            self.inner.persist(space, stage, generation).await
        }
    }
    #[async_trait::async_trait]
    impl ImmutableDeleteStore for ReadPausedStore {
        type Error = std::io::Error;
        async fn remove(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<Option<()>, Self::Error> {
            self.inner.remove(space, hash, generation).await
        }
        async fn cleanup_stages(
            &self,
            space: &SpaceId,
            hash: &Hash,
            generation: i64,
        ) -> Result<(), Self::Error> {
            self.inner.cleanup_stages(space, hash, generation).await
        }
    }

    /// TC-2986: in an invocation that writes, the reads (`kv/get`'s block
    /// read, `kv/list`, `capabilities/read`) run after COMMIT. While the
    /// `kv/get` waits on the store, the invocation holds no transaction or
    /// write lock: another write to the same space completes. The reads see
    /// the committed state, this invocation's own write included.
    #[tokio::test]
    async fn a_writing_invocation_reads_after_commit_holding_no_write_lock() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::{AsyncReadExt, AsyncWriteExt};

        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("reads.sqlite").display()
        );
        let storage = ReadPausedStore::default();
        let db = SpaceDatabase::new(
            Database::connect(url).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("reads-after-commit");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let put = |db: SpaceDatabase<_, ReadPausedStore, StaticSecret>,
                   key: &'static str,
                   body: &'static [u8]| {
            let space = space.clone();
            async move {
                let mut stage = HashBuffer::new(Vec::new());
                stage.write_all(body).await.unwrap();
                db.invoke_internal_kv_put::<MemoryStaging>(
                    space,
                    key.parse().unwrap(),
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
            }
        };
        put(db.clone(), "docs/b", b"seeded").await.unwrap();

        let resource = |service: &str, path: &str| {
            space.clone().to_resource(
                service.parse().unwrap(),
                Some(path.parse().unwrap()),
                None,
                None,
            )
        };
        let ability = |name: &str| vec![name.parse().unwrap()];
        let invocation = internal_invocation(vec![
            (resource("kv", "docs/a"), ability("tinycloud.kv/put")),
            (resource("kv", "docs/b"), ability("tinycloud.kv/get")),
            (resource("kv", "docs"), ability("tinycloud.kv/list")),
            (
                resource("capabilities", "all"),
                ability("tinycloud.capabilities/read"),
            ),
        ])
        .unwrap();
        let mut stage = HashBuffer::new(Vec::new());
        stage.write_all(b"written").await.unwrap();
        let inputs = HashMap::from([(
            (space.clone(), "docs/a".parse().unwrap()),
            (Metadata(Default::default()), stage),
        )]);

        storage
            .pause
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mixed_db = db.clone();
        let mixed = tokio::spawn(async move {
            mixed_db
                .invoke_with_options_mode::<MemoryStaging>(
                    invocation,
                    inputs,
                    KvInvokeOptions::default(),
                    InvokeMode::Internal,
                )
                .await
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.reading.notified(),
        )
        .await
        .expect("the kv/get reads the store");
        // The store read is paused; another write to the same space goes
        // through, so the mixed invocation holds no write lock or transaction.
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            put(db.clone(), "docs/c", b"concurrent"),
        )
        .await
        .expect("a same-space write is not blocked by the paused read")
        .unwrap();
        storage
            .pause
            .store(false, std::sync::atomic::Ordering::SeqCst);
        storage.release.notify_one();

        let (_, outcomes) = tokio::time::timeout(std::time::Duration::from_secs(10), mixed)
            .await
            .unwrap()
            .unwrap()
            .map_err(|error| error.to_string())
            .unwrap();
        // Outcomes follow the signed capabilities' order, not this list's.
        assert_eq!(outcomes.len(), 4);
        let (mut written, mut read, mut listed, mut sessions) = (false, false, false, false);
        for outcome in outcomes {
            match outcome {
                InvocationOutcome::KvWrite(_) => written = true,
                InvocationOutcome::KvRead(Some((_, _, mut content))) => {
                    let mut body = Vec::new();
                    content.read_to_end(&mut body).await.unwrap();
                    assert_eq!(body, b"seeded");
                    read = true;
                }
                InvocationOutcome::KvList(keys, false, _, _) => {
                    let keys = keys.iter().map(Path::as_str).collect::<Vec<_>>();
                    assert!(keys.contains(&"docs/a"), "its own write: {keys:?}");
                    assert!(keys.contains(&"docs/b"), "{keys:?}");
                    listed = true;
                }
                InvocationOutcome::OpenSessions(_) => sessions = true,
                other => panic!("unexpected outcome {other:?}"),
            }
        }
        assert!(written && read && listed && sessions);
    }

    /// TC-2986 regression tests from Bobbie's #593 review (T1, T3, T4, T5):
    /// a write mixed with reads, whose reads now run after COMMIT.
    mod reads_after_commit {
        use super::*;
        use crate::storage::memory::MemoryStaging;
        use futures::io::{AsyncReadExt, AsyncWriteExt};

        type Db = SpaceDatabase<sea_orm::DbConn, ReadPausedStore, StaticSecret>;

        async fn setup(name: &str) -> (tempfile::TempDir, Db, ReadPausedStore) {
            let directory = tempfile::tempdir().unwrap();
            let url = format!(
                "sqlite://{}?mode=rwc",
                directory.path().join(format!("{name}.sqlite")).display()
            );
            let storage = ReadPausedStore::default();
            let db = SpaceDatabase::new(
                Database::connect(url).await.unwrap(),
                storage.clone(),
                StaticSecret::new(vec![0; 32]).unwrap(),
            )
            .await
            .unwrap();
            (directory, db, storage)
        }

        async fn host(db: &Db, space: &SpaceId) {
            space::ActiveModel {
                id: Set(SpaceIdWrap(space.clone())),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }

        async fn put(db: Db, space: SpaceId, key: &'static str, body: &'static [u8]) {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(body).await.unwrap();
            db.invoke_internal_kv_put::<MemoryStaging>(
                space,
                key.parse().unwrap(),
                Metadata(Default::default()),
                stage,
                None,
            )
            .await
            .map_err(|error| error.to_string())
            .unwrap();
        }

        fn res(space: &SpaceId, path: &str) -> tinycloud_auth::resource::ResourceId {
            space.clone().to_resource(
                "kv".parse().unwrap(),
                Some(path.parse().unwrap()),
                None,
                None,
            )
        }

        fn ability(name: &str) -> Vec<tinycloud_auth::ucan_capabilities_object::Ability> {
            vec![name.parse().unwrap()]
        }

        async fn inputs(
            space: &SpaceId,
            key: &str,
            body: &'static [u8],
        ) -> InvocationInputs<<MemoryStaging as ImmutableStaging>::Writable> {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(body).await.unwrap();
            HashMap::from([(
                (space.clone(), key.parse().unwrap()),
                (Metadata(Default::default()), stage),
            )])
        }

        async fn live(db: &Db, space: &SpaceId, key: &str) -> Option<Hash> {
            get_kv_entity(&db.conn, space, &key.parse().unwrap())
                .await
                .unwrap()
                .map(|entry| entry.value)
        }

        /// T1: a read that fails after COMMIT says the write was saved, and
        /// the write is applied.
        #[tokio::test]
        async fn a_read_failing_after_commit_reports_the_write_saved() {
            let (_dir, db, _storage) = setup("t1").await;
            let space = test_space_id("t1");
            host(&db, &space).await;
            put(db.clone(), space.clone(), "docs/b", b"seeded-bytes").await;
            let invocation = internal_invocation(vec![
                (res(&space, "docs/a"), ability("tinycloud.kv/put")),
                (res(&space, "docs/b"), ability("tinycloud.kv/get")),
            ])
            .unwrap();
            let result = db
                .invoke_with_options_mode::<MemoryStaging>(
                    invocation,
                    inputs(&space, "docs/a", b"written").await,
                    KvInvokeOptions {
                        max_response_bytes: Some(1),
                        ..Default::default()
                    },
                    InvokeMode::Internal,
                )
                .await;
            let Err(TxStoreError::ReadAfterCommit(error)) = result else {
                panic!("expected a read failure after commit");
            };
            assert!(
                error.contains("exceeding the requested limit"),
                "the oversized get: {error}"
            );
            assert!(live(&db, &space, "docs/a").await.is_some(), "write applied");
        }

        /// T3: while the after-COMMIT block read is in flight, a
        /// revocation's exclusive chain guard on the invocation's chain
        /// cannot be taken.
        #[tokio::test]
        async fn the_chain_guard_is_held_through_the_read_after_commit() {
            let (_dir, db, storage) = setup("t3").await;
            let space = test_space_id("t3");
            host(&db, &space).await;
            put(db.clone(), space.clone(), "docs/b", b"seeded").await;
            // A presented retention grant is a guard root, held in the same
            // chain guards as the invocation's proofs, with no stored parent.
            let grant = crate::hash::hash(b"tc2986-guard-root");
            let invocation = internal_invocation(vec![
                (res(&space, "docs/a"), ability("tinycloud.kv/put")),
                (res(&space, "docs/b"), ability("tinycloud.kv/get")),
            ])
            .unwrap();
            let keys = crate::auth_graph::load_chain_lock_ids(&db.conn, &[grant])
                .await
                .unwrap();
            assert!(!keys.is_empty());
            let options = KvInvokeOptions {
                kv_sync: Some(crate::kv_sync::KvSyncRequest {
                    limit: 1,
                    cursor: None,
                    cursor_key: [0; 32],
                    retention_grant: Some(grant),
                }),
                ..Default::default()
            };
            storage
                .pause
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let mixed_db = db.clone();
            let mixed_inputs = inputs(&space, "docs/a", b"written").await;
            let mixed = tokio::spawn(async move {
                mixed_db
                    .invoke_with_options_mode::<MemoryStaging>(
                        invocation,
                        mixed_inputs,
                        options,
                        InvokeMode::Internal,
                    )
                    .await
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            });
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                storage.reading.notified(),
            )
            .await
            .expect("the kv/get reads the store");
            assert!(
                live(&db, &space, "docs/a").await.is_some(),
                "the write committed before the paused read"
            );
            let blocked = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                db.acquire_exclusive_chain_guards_for_keys(keys),
            )
            .await
            .is_err();
            storage
                .pause
                .store(false, std::sync::atomic::Ordering::SeqCst);
            storage.release.notify_one();
            tokio::time::timeout(std::time::Duration::from_secs(10), mixed)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(
                blocked,
                "a revocation's exclusive guard waits for the read after commit"
            );
        }

        /// T4: the kv/get answers the row resolved in the transaction (the
        /// invocation's own write), even when a concurrent write to the same
        /// key commits between COMMIT and the block read.
        #[tokio::test]
        async fn a_get_after_commit_reads_the_committed_row_not_the_key() {
            let (_dir, db, storage) = setup("t4").await;
            let space = test_space_id("t4");
            host(&db, &space).await;
            put(db.clone(), space.clone(), "docs/0", b"seeded").await;
            let invocation = internal_invocation(vec![
                (res(&space, "docs/a"), ability("tinycloud.kv/put")),
                (res(&space, "docs/0"), ability("tinycloud.kv/get")),
                (res(&space, "docs/a"), ability("tinycloud.kv/get")),
            ])
            .unwrap();
            storage
                .pause
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let mixed_db = db.clone();
            let mixed_inputs = inputs(&space, "docs/a", b"v1-own-write").await;
            let mixed = tokio::spawn(async move {
                mixed_db
                    .invoke_with_options_mode::<MemoryStaging>(
                        invocation,
                        mixed_inputs,
                        KvInvokeOptions::default(),
                        InvokeMode::Internal,
                    )
                    .await
            });
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                storage.reading.notified(),
            )
            .await
            .expect("the first kv/get reads the store");
            // A same-key writer is not blocked: the object guard is dropped.
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                put(db.clone(), space.clone(), "docs/a", b"v2-concurrent"),
            )
            .await
            .expect("a same-key write completes while the read is paused");
            storage
                .pause
                .store(false, std::sync::atomic::Ordering::SeqCst);
            storage.release.notify_one();
            let (_, outcomes) = tokio::time::timeout(std::time::Duration::from_secs(10), mixed)
                .await
                .unwrap()
                .unwrap()
                .map_err(|error| error.to_string())
                .unwrap();
            let mut bodies = Vec::new();
            for outcome in outcomes {
                if let InvocationOutcome::KvRead(Some((_, hash, mut content))) = outcome {
                    let mut body = Vec::new();
                    content.read_to_end(&mut body).await.unwrap();
                    assert_eq!(
                        hash,
                        crate::hash::hash(&body),
                        "metadata hash matches bytes"
                    );
                    bodies.push(body);
                }
            }
            assert_eq!(bodies, vec![b"seeded".to_vec(), b"v1-own-write".to_vec()]);
        }

        /// T5: a public invocation that writes its own space and reads
        /// another tenant's space is refused, and nothing is written.
        #[tokio::test]
        async fn a_cross_tenant_read_in_a_write_is_refused() {
            let (_dir, db, _storage) = setup("t5").await;
            let mut jwk = JWK::generate_ed25519().unwrap();
            jwk.algorithm = Some(tinycloud_auth::ssi::jwk::Algorithm::EdDSA);
            let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
            let mine = SpaceId::new(did.clone(), "default".parse().unwrap()).unwrap();
            let theirs = test_space_id("victim");
            host(&db, &mine).await;
            host(&db, &theirs).await;
            put(db.clone(), theirs.clone(), "docs/secret", b"victim-secret").await;
            let did = did.to_string();
            let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
            let parent = tinycloud_auth::ipld_core::cid::Cid::new_v1(
                0x55,
                tinycloud_auth::multihash_codetable::Code::Blake3_256.digest(b"tc2986-none"),
            );
            let build = |caps: Vec<(
                tinycloud_auth::resource::ResourceId,
                Vec<tinycloud_auth::ucan_capabilities_object::Ability>,
            )>| {
                let signed = make_invocation(
                    caps,
                    &parent,
                    &jwk,
                    &vm,
                    (OffsetDateTime::now_utc() + time::Duration::minutes(5)).unix_timestamp()
                        as f64,
                    InvocationOptions {
                        proof: Some(Vec::new()),
                        ..Default::default()
                    },
                )
                .unwrap();
                let encoded = signed.encode().unwrap().into_bytes();
                crate::events::SerializedEvent(
                    crate::util::InvocationInfo::try_from(signed).unwrap(),
                    encoded,
                )
            };
            // Control: the owner's own mixed invocation is authorized.
            let own = db
                .invoke_with_options::<MemoryStaging>(
                    build(vec![
                        (res(&mine, "docs/a"), ability("tinycloud.kv/put")),
                        (res(&mine, "docs/a"), ability("tinycloud.kv/get")),
                    ]),
                    inputs(&mine, "docs/a", b"mine").await,
                    KvInvokeOptions::default(),
                )
                .await;
            assert!(
                own.is_ok(),
                "control: {:?}",
                own.as_ref().err().map(|error| error.to_string())
            );
            let result = db
                .invoke_with_options::<MemoryStaging>(
                    build(vec![
                        (res(&mine, "docs/x"), ability("tinycloud.kv/put")),
                        (res(&theirs, "docs/secret"), ability("tinycloud.kv/get")),
                    ]),
                    inputs(&mine, "docs/x", b"x").await,
                    KvInvokeOptions::default(),
                )
                .await;
            let leaked = match result {
                Err(_) => None,
                Ok((_, outcomes)) => {
                    let mut leaked = Some(String::new());
                    for outcome in outcomes {
                        if let InvocationOutcome::KvRead(Some((_, _, mut content))) = outcome {
                            let mut body = Vec::new();
                            content.read_to_end(&mut body).await.unwrap();
                            leaked = Some(String::from_utf8_lossy(&body).into_owned());
                        }
                    }
                    leaked
                }
            };
            assert_eq!(leaked, None, "refused, nothing read");
            assert!(
                live(&db, &mine, "docs/x").await.is_none(),
                "nothing written"
            );
        }
    }

    #[tokio::test]
    async fn postgres_ordinary_upload_releases_pool_and_sequence_before_persist() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_ordinary_upload_releases_pool_and_sequence_before_persist",
        )
        .await
        else {
            return;
        };
        let storage = LegacyPausedStore::default();
        let db = SpaceDatabase::new(
            schema.conn.clone(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("pg-ordinary-pool-release");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let pool = schema.conn.get_postgres_connection_pool();
        // The fixture's max_connections is four: reserve three and leave
        // precisely one for both preparatory and final transactions.
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(pool.acquire().await.unwrap());
        }
        let baseline = pool.size() as usize - pool.num_idle();
        let writer_db = db.clone();
        let writer_space = space.clone();
        let writer = tokio::spawn(async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"ordinary upload").await.unwrap();
            writer_db
                .invoke_internal_kv_put::<MemoryStaging>(
                    writer_space,
                    "notes/paused".parse().unwrap(),
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.entered.notified(),
        )
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if pool.size() as usize - pool.num_idle() == baseline {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("ordinary upload must release its pooled connection while paused");
        // A different same-space transaction must commit while upload is paused.
        let invocation = legacy_test_invocation(
            &space,
            &"notes/deleted".parse().unwrap(),
            "tinycloud.kv/del",
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            db.transact(vec![Event::InternalInvocation(
                Box::new(invocation),
                vec![],
            )]),
        )
        .await
        .expect("another same-space write should not wait for an ordinary upload")
        .map_err(|error| error.to_string())
        .unwrap();
        storage.release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(10), writer)
            .await
            .unwrap()
            .unwrap()
            .map_err(|error| error.to_string())
            .unwrap();
    }

    #[tokio::test]
    async fn postgres_legacy_freeze_during_slow_upload_waits_for_commit() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;
        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_legacy_freeze_during_slow_upload_waits_for_commit",
        )
        .await
        else {
            return;
        };
        let storage = LegacyPausedStore::default();
        let first = SpaceDatabase::new(
            schema.conn.clone(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let second = SpaceDatabase::new(
            schema.conn.clone(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("pg-legacy-slow-upload");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&first.conn)
        .await
        .unwrap();
        let path: Path = "xyz.tinycloud.tinychat/connectors/fireflies/transcript/slow"
            .parse()
            .unwrap();
        let writer_space = space.clone();
        let writer_path = path.clone();
        let writer = tokio::spawn(async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"slow original").await.unwrap();
            first
                .invoke_internal_kv_put::<MemoryStaging>(
                    writer_space,
                    writer_path,
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.entered.notified(),
        )
        .await
        .unwrap();
        let freeze_space = space.clone();
        let reader = second.clone();
        let mut freeze = tokio::spawn(async move {
            second
                .set_legacy_meeting_write_freeze(&freeze_space, true, 0)
                .await
        });
        let early_ack =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut freeze).await;
        storage.release.notify_one();
        let written = tokio::time::timeout(std::time::Duration::from_secs(10), writer)
            .await
            .unwrap()
            .unwrap();
        let acknowledged_while_uploading = early_ack.is_ok();
        let frozen = match early_ack {
            Ok(result) => result.unwrap().unwrap().frozen,
            Err(_) => {
                tokio::time::timeout(std::time::Duration::from_secs(10), freeze)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()
                    .frozen
            }
        };
        assert!(
            !acknowledged_while_uploading,
            "freeze acknowledged before pre-persisted write committed"
        );
        let hash = written.unwrap();
        assert!(frozen);
        assert!(storage.inner.contains(&space, &hash, 0).await.unwrap());
        assert_eq!(reader.kv_get(&space, &path).await.unwrap().unwrap().1, hash);
    }

    /// TC-2954: a protected legacy writer queues for its space's sequence
    /// guard before BEGIN, so waiting behind a same-space writer pins no
    /// pooled connection; that writer needs one for its own BEGIN.
    #[tokio::test]
    async fn postgres_legacy_writer_queues_for_the_sequence_guard_without_a_connection() {
        use crate::storage::memory::MemoryStaging;
        use futures::io::AsyncWriteExt;
        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_legacy_writer_queues_for_the_sequence_guard_without_a_connection",
        )
        .await
        else {
            return;
        };
        let storage = LegacyPausedStore::default();
        let db = SpaceDatabase::new(
            schema.conn.clone(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("pg-legacy-guard-before-begin");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let path: Path = "xyz.tinycloud.tinychat/connectors/fireflies/transcript/queued"
            .parse()
            .unwrap();
        let pool = schema.conn.get_postgres_connection_pool();
        let in_use = || pool.size() as usize - pool.num_idle();
        // Setup's connections go back to the pool on spawned tasks.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while in_use() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("setup returns its connections");
        // A same-space writer holds the guard; the upload itself never pauses.
        let guard = db
            .acquire_space_sequence_guards(std::slice::from_ref(&space))
            .await;
        storage.release.notify_one();
        let writer_db = db.clone();
        let writer_space = space.clone();
        let writer_path = path.clone();
        let writer = tokio::spawn(async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"queued legacy write").await.unwrap();
            writer_db
                .invoke_internal_kv_put::<MemoryStaging>(
                    writer_space,
                    writer_path,
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
        });
        // Long enough for the writer to register, and, were it to begin before
        // queueing, to begin and upload too.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(!writer.is_finished(), "the writer waits for the guard");
        assert_eq!(
            in_use(),
            0,
            "a writer queued for the sequence guard holds no pooled connection"
        );
        drop(guard);
        let hash = tokio::time::timeout(std::time::Duration::from_secs(10), writer)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(db.kv_get(&space, &path).await.unwrap().unwrap().1, hash);
    }

    #[tokio::test]
    async fn legacy_freeze_during_failed_upload_refunds_and_rejects_later_write_before_upload() {
        use crate::storage::{memory::MemoryStaging, StoreSize};
        use futures::io::AsyncWriteExt;
        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("native.sqlite").display()
        );
        let storage = LegacyPausedStore {
            fail_after_persist: true,
            ..Default::default()
        };
        let first = SpaceDatabase::new(
            Database::connect(url.clone()).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let second = SpaceDatabase::new(
            Database::connect(url).await.unwrap(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("legacy-failed-upload-freeze");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&first.conn)
        .await
        .unwrap();
        let path: Path = "xyz.tinycloud.tinychat/connectors/fireflies/transcript/failed"
            .parse()
            .unwrap();
        let writer_space = space.clone();
        let writer_path = path.clone();
        let writer = tokio::spawn(async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"failed upload").await.unwrap();
            first
                .invoke_internal_kv_put::<MemoryStaging>(
                    writer_space,
                    writer_path,
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.entered.notified(),
        )
        .await
        .unwrap();
        let freeze_space = space.clone();
        let freeze_db = second.clone();
        let mut freeze = tokio::spawn(async move {
            freeze_db
                .set_legacy_meeting_write_freeze(&freeze_space, true, 0)
                .await
        });
        let early_ack =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut freeze).await;
        storage.release.notify_one();
        let written = tokio::time::timeout(std::time::Duration::from_secs(10), writer)
            .await
            .unwrap()
            .unwrap();
        let acknowledged_while_uploading = early_ack.is_ok();
        let frozen = match early_ack {
            Ok(result) => result.unwrap().unwrap().frozen,
            Err(_) => {
                tokio::time::timeout(std::time::Duration::from_secs(10), freeze)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()
                    .frozen
            }
        };
        assert!(
            !acknowledged_while_uploading,
            "freeze acknowledged while upload remained in flight"
        );
        let error = written.unwrap_err();
        assert!(error.contains("lost upload response"), "{error}");
        assert!(frozen);
        let hash = crate::hash::hash(b"failed upload");
        assert!(!storage.inner.contains(&space, &hash, 0).await.unwrap());
        assert_eq!(storage.inner.total_size(&space).await.unwrap(), Some(0));
        assert_eq!(
            crate::kv_orphans::collect_candidates(&second.conn, &storage, 1, time::Duration::ZERO)
                .await
                .unwrap(),
            0,
            "immediate refund consumed candidate exactly once"
        );
        let mut late_stage = HashBuffer::new(Vec::new());
        late_stage.write_all(b"late").await.unwrap();
        assert!(matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                second.invoke_internal_kv_put::<MemoryStaging>(
                    space.clone(),
                    path,
                    Metadata(Default::default()),
                    late_stage,
                    None,
                )
            )
            .await
            .unwrap(),
            Err(TxStoreError::LegacyMeetingFrozen)
        ));
        assert_eq!(
            storage.uploads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a post-freeze write must be refused before storage.persist"
        );
        assert_eq!(storage.inner.total_size(&space).await.unwrap(), Some(0));
    }

    #[tokio::test]
    async fn postgres_legacy_freeze_ack_during_orphan_cleanup_preserves_committed_references() {
        use crate::storage::{memory::MemoryStaging, StoreSize};
        use futures::io::AsyncWriteExt;
        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_legacy_freeze_ack_during_orphan_cleanup_preserves_committed_references",
        )
        .await
        else {
            return;
        };
        let storage = LegacyPausedStore {
            fail_after_persist: true,
            pause_remove: true,
            ..Default::default()
        };
        let committed_db = SpaceDatabase::new(
            schema.conn.clone(),
            storage.inner.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let writer_db = SpaceDatabase::new(
            schema.conn.clone(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let freezer = SpaceDatabase::new(
            schema.conn.clone(),
            storage.clone(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = test_space_id("pg-freeze-orphan-cleanup");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&schema.conn)
        .await
        .unwrap();
        let kept_path: Path = "xyz.tinycloud.tinychat/connectors/fireflies/transcript/kept"
            .parse()
            .unwrap();
        let mut kept_stage = HashBuffer::new(Vec::new());
        kept_stage.write_all(b"committed").await.unwrap();
        let kept_hash = committed_db
            .invoke_internal_kv_put::<MemoryStaging>(
                space.clone(),
                kept_path.clone(),
                Metadata(Default::default()),
                kept_stage,
                None,
            )
            .await
            .map_err(|error| error.to_string())
            .unwrap();
        let before = get_kv_entity(&schema.conn, &space, &kept_path)
            .await
            .unwrap()
            .unwrap();
        let writes_before = crate::models::kv_write::Entity::find()
            .filter(crate::models::kv_write::Column::Space.eq(SpaceIdWrap(space.clone())))
            .count(&schema.conn)
            .await
            .unwrap();
        let orphan_path: Path = "xyz.tinycloud.tinychat/connectors/fireflies/transcript/orphan"
            .parse()
            .unwrap();
        let orphan_probe = orphan_path.clone();
        let orphan_hash = crate::hash::hash(b"uncommitted");
        let writer_space = space.clone();
        let mut writer = tokio::spawn(async move {
            let mut stage = HashBuffer::new(Vec::new());
            stage.write_all(b"uncommitted").await.unwrap();
            writer_db
                .invoke_internal_kv_put::<MemoryStaging>(
                    writer_space,
                    orphan_path,
                    Metadata(Default::default()),
                    stage,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
        });
        if tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.entered.notified(),
        )
        .await
        .is_err()
        {
            writer.abort();
            panic!("the protected writer did not reach the upload");
        }
        let freeze_space = space.clone();
        let mut freeze = tokio::spawn(async move {
            freezer
                .set_legacy_meeting_write_freeze(&freeze_space, true, 0)
                .await
        });
        let acknowledged_during_upload =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut freeze)
                .await
                .is_ok();
        storage.release.notify_one();
        if tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.removing.notified(),
        )
        .await
        .is_err()
        {
            storage.remove_release.notify_one();
            writer.abort();
            freeze.abort();
            panic!("the failed upload did not reach orphan cleanup");
        }
        let ack_before_cleanup =
            tokio::time::timeout(std::time::Duration::from_secs(10), &mut freeze).await;
        let orphan_still_present = storage.inner.contains(&space, &orphan_hash, 0).await;
        storage.remove_release.notify_one();
        let orphan_still_present = orphan_still_present.unwrap();
        let write_result =
            match tokio::time::timeout(std::time::Duration::from_secs(10), &mut writer).await {
                Ok(result) => result.unwrap(),
                Err(_) => {
                    writer.abort();
                    freeze.abort();
                    panic!("the failed write did not finish cleanup");
                }
            };
        let acknowledged_before_cleanup = ack_before_cleanup.is_ok();
        let frozen = match ack_before_cleanup {
            Ok(result) => result.unwrap().unwrap().frozen,
            Err(_) => {
                tokio::time::timeout(std::time::Duration::from_secs(10), freeze)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()
                    .frozen
            }
        };
        assert!(!acknowledged_during_upload);
        assert!(
            acknowledged_before_cleanup,
            "the DB abort must release the freeze barrier"
        );
        assert!(
            orphan_still_present,
            "cleanup was still pending at freeze ACK"
        );
        assert!(frozen);
        assert!(write_result.unwrap_err().contains("lost upload response"));
        let after = get_kv_entity(&schema.conn, &space, &kept_path)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((after.seq, after.value), (before.seq, before.value));
        assert_eq!(after.value, kept_hash);
        assert!(get_kv_entity(&schema.conn, &space, &orphan_probe)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            crate::models::kv_write::Entity::find()
                .filter(crate::models::kv_write::Column::Space.eq(SpaceIdWrap(space.clone())))
                .count(&schema.conn)
                .await
                .unwrap(),
            writes_before,
            "post-ACK cleanup must not mutate committed rows"
        );
        assert!(storage.inner.contains(&space, &kept_hash, 0).await.unwrap());
        assert!(!storage
            .inner
            .contains(&space, &orphan_hash, 0)
            .await
            .unwrap());
        assert_eq!(
            storage.inner.total_size(&space).await.unwrap(),
            Some(b"committed".len() as u64),
            "only the unreferenced candidate may be refunded"
        );
        assert_eq!(
            crate::kv_orphans::collect_candidates(&schema.conn, &storage, 1, time::Duration::ZERO)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn publication_cleanup_accepts_already_absent_legacy_keys() {
        use sea_orm::ActiveValue::Set;
        let db = get_db().await.map_err(|error| error.to_string()).unwrap();
        let space = test_space_id("publication-delete-absent");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .map_err(|error| error.to_string())
        .unwrap();
        let key: Path = "xyz.tinycloud.tinychat/connectors/fireflies/transcript/absent"
            .parse()
            .unwrap();
        db.invoke_internal_meeting_snapshot_delete::<crate::storage::memory::MemoryStaging>(
            space.clone(),
            key.clone(),
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap();
        db.invoke_internal_meeting_snapshot_delete::<crate::storage::memory::MemoryStaging>(
            space, key,
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    }

    async fn assert_long_key_delete_records_row(
        db: &SpaceDatabase<sea_orm::DbConn, MemoryStore, StaticSecret>,
        label: &str,
    ) {
        use futures::io::AsyncWriteExt;
        use sea_orm::ActiveValue::Set;
        let space = test_space_id(label);
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let key = format!(
            "xyz.tinycloud.tinychat/connectors/fireflies/snapshot/{}",
            "a".repeat(300)
        );
        let path: Path = key.parse().unwrap();
        let mut stage = HashBuffer::new(Vec::new());
        stage.write_all(b"long key data").await.unwrap();
        db.invoke_internal_meeting_snapshot_put::<crate::storage::memory::MemoryStaging>(
            space.clone(),
            path.clone(),
            Metadata(Default::default()),
            stage,
            None,
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap();
        db.invoke_internal_meeting_snapshot_delete::<crate::storage::memory::MemoryStaging>(
            space.clone(),
            path,
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap();
        let backend = db.conn.get_database_backend();
        let placeholder = if backend == DbBackend::Postgres {
            "$1"
        } else {
            "?"
        };
        let row = db
            .conn
            .query_one(Statement::from_sql_and_values(
                backend,
                format!("SELECT key, key_hash FROM kv_erasure WHERE space={placeholder}"),
                [space.to_string().into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<String>("", "key").unwrap(), key);
        assert_eq!(row.try_get::<Vec<u8>>("", "key_hash").unwrap().len(), 32);
    }

    #[tokio::test]
    async fn sqlite_delete_accepts_a_key_longer_than_255_characters() {
        let db = get_db().await.unwrap();
        assert_long_key_delete_records_row(&db, "erasure-long-key-sqlite").await;
    }

    #[tokio::test]
    async fn postgres_delete_accepts_a_key_longer_than_255_characters() {
        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_delete_accepts_a_key_longer_than_255_characters",
        )
        .await
        else {
            return;
        };
        let db = SpaceDatabase::new(
            schema.conn.clone(),
            MemoryStore::default(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        assert_long_key_delete_records_row(&db, "erasure-long-key-postgres").await;
    }

    #[tokio::test]
    async fn internal_delete_records_unknown_tier_while_erasure_is_off() {
        use futures::io::AsyncWriteExt;
        use sea_orm::ActiveValue::Set;
        let db = get_db().await.unwrap();
        let space = test_space_id("erasure-delete-off");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let path: Path = "xyz.tinycloud.tinychat/connectors/fireflies/snapshot/one"
            .parse()
            .unwrap();
        let mut stage = HashBuffer::new(Vec::new());
        stage.write_all(b"retained while off").await.unwrap();
        let value = db
            .invoke_internal_meeting_snapshot_put::<crate::storage::memory::MemoryStaging>(
                space.clone(),
                path.clone(),
                Metadata(Default::default()),
                stage,
                None,
            )
            .await
            .map_err(|error| error.to_string())
            .unwrap();
        db.invoke_internal_meeting_snapshot_delete::<crate::storage::memory::MemoryStaging>(
            space.clone(),
            path,
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap();
        let row = db.conn.query_one(Statement::from_sql_and_values(
            sea_orm::DbBackend::Sqlite,
            "SELECT tier, tier_source, tier_reason, \
             CAST(strftime('%s',deadline_at) AS INTEGER)-CAST(strftime('%s',accepted_at) AS INTEGER) AS window, \
             CAST(strftime('%s',deadline_at) AS INTEGER)-CAST(strftime('%s',due_at) AS INTEGER) AS margin \
             FROM kv_erasure WHERE space=?",
            [space.to_string().into()],
        )).await.unwrap().unwrap();
        assert_eq!(row.try_get::<String>("", "tier").unwrap(), "unknown");
        assert_eq!(row.try_get::<String>("", "tier_source").unwrap(), "none");
        assert_eq!(
            row.try_get::<String>("", "tier_reason").unwrap(),
            "no_entry"
        );
        assert_eq!(row.try_get::<i64>("", "window").unwrap(), 7 * 86400);
        assert_eq!(row.try_get::<i64>("", "margin").unwrap(), 86400);
        assert!(db.storage.contains(&space, &value, 0).await.unwrap());
    }

    #[test]
    fn kv_preconditions_require_the_expected_object_state() {
        let current = crate::hash::hash(b"current");
        let other = crate::hash::hash(b"other");

        assert!(kv_precondition_matches(KvPrecondition::DoesNotExist, None));
        assert!(!kv_precondition_matches(
            KvPrecondition::DoesNotExist,
            Some(current)
        ));
        assert!(kv_precondition_matches(
            KvPrecondition::Matches(current.as_ref().try_into().unwrap()),
            Some(current)
        ));
        assert!(!kv_precondition_matches(
            KvPrecondition::Matches(other.as_ref().try_into().unwrap()),
            Some(current)
        ));
        assert!(!kv_precondition_matches(
            KvPrecondition::Matches(current.as_ref().try_into().unwrap()),
            None
        ));
    }

    #[tokio::test]
    async fn kv_object_guards_serialize_the_same_key() {
        let db = get_db().await.unwrap();
        let space = test_space_id("conditional-kv-lock");
        let key: Path = "files/report.txt".parse().unwrap();
        let first = db
            .acquire_kv_object_guards(&[(space.clone(), key.clone())])
            .await;

        let contender_db = db.clone();
        let contender_space = space.clone();
        let contender_key = key.clone();
        let contender = tokio::spawn(async move {
            contender_db
                .acquire_kv_object_guards(&[(contender_space, contender_key)])
                .await
        });
        tokio::task::yield_now().await;
        assert!(!contender.is_finished());

        let unrelated = db
            .acquire_kv_object_guards(&[(space, "files/other.txt".parse().unwrap())])
            .await;
        assert_eq!(unrelated.len(), 1);

        drop(first);
        assert_eq!(contender.await.unwrap().len(), 1);
    }

    /// Seed `keys` as live KV entries in a fresh space through the real
    /// `kv_write` + `current_kv` projection path, one invocation per key
    /// (`invocation-{index}`). A repeated key overwrites the earlier write.
    async fn seed_kv_keys<C: ConnectionTrait>(conn: &C, name: &str, keys: &[&str]) -> SpaceId {
        seed_kv_keys_with_ids(conn, name, keys, "").await
    }

    /// `seed_kv_keys` with `id_prefix` on its invocation and epoch ids, so a
    /// second space can be seeded into the same database.
    async fn seed_kv_keys_with_ids<C: ConnectionTrait>(
        conn: &C,
        name: &str,
        keys: &[&str],
        id_prefix: &str,
    ) -> SpaceId {
        use sea_orm::ActiveValue::Set;

        let space = test_space_id(name);
        let actor_id = format!("did:key:{name}");
        actor::ActiveModel {
            id: Set(actor_id.clone()),
        }
        .insert(conn)
        .await
        .unwrap();
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(conn)
        .await
        .unwrap();
        for (index, key) in keys.iter().enumerate() {
            let invocation_id =
                crate::hash::hash(format!("{id_prefix}invocation-{index}").as_bytes());
            let epoch_id = crate::hash::hash(format!("{id_prefix}epoch-{index}").as_bytes());
            invocation::ActiveModel {
                id: Set(invocation_id),
                invoker: Set(actor_id.clone()),
                issued_at: Set(OffsetDateTime::now_utc()),
                facts: Set(None),
                serialization: Set(vec![index as u8]),
                serialization_format: Set(0),
            }
            .insert(conn)
            .await
            .unwrap();
            epoch::ActiveModel {
                seq: Set(index as i64),
                id: Set(epoch_id),
                space: Set(SpaceIdWrap(space.clone())),
            }
            .insert(conn)
            .await
            .unwrap();
            event_order::ActiveModel {
                seq: Set(index as i64),
                epoch: Set(epoch_id),
                epoch_seq: Set(0),
                event: Set(invocation_id),
                space: Set(SpaceIdWrap(space.clone())),
            }
            .insert(conn)
            .await
            .unwrap();
            let write = kv_write::Model {
                space: SpaceIdWrap(space.clone()),
                key: key.parse::<Path>().unwrap().into(),
                invocation: invocation_id,
                seq: index as i64,
                epoch: epoch_id,
                epoch_seq: 0,
                value: crate::hash::hash(b"shared-value"),
                generation: 0,
                metadata: Metadata(std::collections::BTreeMap::new()),
                size: None,
                stamp_l: None,
                stamp_c: None,
                stamp_h: None,
                origin_host: None,
            };
            kv_write::ActiveModel::from(write.clone())
                .insert(conn)
                .await
                .unwrap();
            invocation::upsert_current_kv(conn, write).await.unwrap();
        }
        space
    }

    /// Page through `prefix` `limit` keys at a time, following the keyset
    /// cursor, and return every page.
    async fn kv_list_pages<C: ConnectionTrait>(
        conn: &C,
        space: &SpaceId,
        prefix: &str,
        limit: usize,
    ) -> Vec<Vec<String>> {
        let prefix: Path = prefix.parse().unwrap();
        let mut pages = Vec::new();
        let mut after: Option<Path> = None;
        loop {
            assert!(
                kv_list_cursor_in_prefix(&prefix, after.as_ref()),
                "a cursor the list itself produced must be accepted"
            );
            let (paths, truncated) =
                list_bounded_after(conn, space, &prefix, Some(limit), after.as_ref())
                    .await
                    .unwrap();
            pages.push(paths.iter().map(|p| p.as_str().to_owned()).collect());
            if !truncated {
                return pages;
            }
            assert!(pages.len() <= 16, "paging did not terminate: {pages:?}");
            after = paths.last().cloned();
        }
    }

    async fn assert_child_seeks<C: ConnectionTrait>(conn: &C) {
        // More punctuation siblings than fit in the walk, before the first
        // physical row for "a". "a!" is both a file and a folder.
        let mut keys = vec![
            "a/x", "a!", "a!/x", "a!0", "a!1", "a!2", "a!3", "a!4", "a-", "a.", "a0", "b", "b/z",
            "é/y", "日本", "z/y/z", "/nested", "gone",
        ];
        if conn.get_database_backend() == DbBackend::Sqlite {
            keys.extend(["a\0", "a\0x/y"]);
        }
        let mut all = keys
            .iter()
            .map(|key| format!("é_%/{key}"))
            .collect::<Vec<_>>();
        all.extend([
            "é_%".into(),
            "é_%/".into(),
            "é_%0".into(),
            "É_%/other".into(),
            "long/a!".into(),
            "long/a!!".into(),
            "long/a!!!".into(),
            "long/a!!!!".into(),
            format!("long/a-{}", "x".repeat(600)),
            "long/a/x".into(),
            "z".into(),
        ]);
        // A whole initial range can belong to one subtree. We must
        // continue past it for lookahead, including after a cursor.
        all.extend((0..20).map(|i| format!("dense/b/{i}")));
        all.extend([
            "dense/a".into(),
            "dense/b".into(),
            "dense/c".into(),
            "dense/d".into(),
        ]);
        let space = seed_kv_keys(
            conn,
            "child-seeks",
            &all.iter().map(String::as_str).collect::<Vec<_>>(),
        )
        .await;
        conn.execute_unprepared("UPDATE current_kv SET deleted = TRUE WHERE key = 'é_%/gone'")
            .await
            .unwrap();
        for folder in ["", "é_%", "é_%/", "é_%/a", "long", "dense", "empty"] {
            let prefix: Path = folder.parse().unwrap();
            let base = if folder.is_empty() {
                String::new()
            } else {
                format!("{folder}/")
            };
            let expected = all
                .iter()
                .filter(|key| *key != "é_%/gone")
                .filter_map(|key| key.strip_prefix(&base))
                .filter(|tail| !tail.is_empty())
                .map(|tail| format!("{base}{}", tail.split('/').next().unwrap()))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            for size in [1, 2, 4, 100] {
                let mut after = None;
                let mut got = Vec::new();
                loop {
                    let (page, more, next) =
                        list_children_with_plan(conn, &space, &prefix, size, after.as_ref(), true)
                            .await
                            .unwrap();
                    assert!(page.len() <= size);
                    got.extend(page.iter().map(ToString::to_string));
                    assert_eq!(more, got.len() < expected.len(), "{got:?}");
                    assert_eq!(next, if more { page.last().cloned() } else { None });
                    if !more {
                        break;
                    }
                    assert!(next.is_some() && next > after);
                    after = next;
                }
                assert_eq!(got, expected);
            }
        }
    }

    async fn assert_child_seeks_long_paths<C: ConnectionTrait>(conn: &C) {
        let long = "x".repeat(600);
        let mut keys = Vec::new();
        for folder in [&long[..], "short"] {
            // With a one-child page, the fifth key is the cutoff. The later
            // "a/x" sorts before every "a!" child after grouping.
            keys.extend((0..4).map(|i| format!("{folder}/a!{i}")));
            if folder == "short" {
                keys.push(format!("{folder}/a-/{long}"));
            } else {
                keys.push(format!("{folder}/a-"));
            }
            keys.push(format!("{folder}/a/x"));
            keys.extend((0..16).map(|i| format!("{folder}/tail{i:02}")));
        }
        let space = seed_kv_keys(
            conn,
            "long-paths",
            &keys.iter().map(String::as_str).collect::<Vec<_>>(),
        )
        .await;
        for folder in [&long[..], "short"] {
            let prefix: Path = folder.parse().unwrap();
            let sql = child_seeks(
                conn.get_database_backend(),
                &space,
                &format!("{folder}/"),
                1,
                None,
            )
            .unwrap();
            // Five representatives and one recovered prefix. No linear tail.
            assert_eq!(conn.query_all(sql).await.unwrap().len(), 6);
            let page = list_children_with_plan(conn, &space, &prefix, 1, None, true)
                .await
                .unwrap();
            let expected = list_children_with_plan(conn, &space, &prefix, 1, None, false)
                .await
                .unwrap();
            assert_eq!(page, expected);
            assert_eq!(page.0[0].as_str(), format!("{folder}/a"));
        }
    }

    #[tokio::test]
    async fn sqlite_child_seeks_long_paths() {
        assert_child_seeks_long_paths(&get_db().await.unwrap().conn).await;
    }

    #[tokio::test]
    async fn postgres_child_seeks_long_paths() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_child_seeks_long_paths").await
        else {
            return;
        };
        assert_child_seeks_long_paths(&fixture.conn).await;
    }

    #[tokio::test]
    async fn postgres_child_seeks_cache_tracks_index_changes() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_child_seeks_cache").await
        else {
            return;
        };
        let mut db = SpaceDatabase::new(
            fixture.conn.clone(),
            MemoryStore::default(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let space = seed_kv_keys(&db.conn, "cache", &["a/1", "a/2", "b", "c"]).await;
        let root: Path = "".parse().unwrap();
        let expected = list_children_with_plan(&db.conn, &space, &root, 2, None, false)
            .await
            .unwrap();
        let probes = Arc::new(AtomicU64::new(0));
        let seeks = Arc::new(AtomicU64::new(0));
        let (p, s) = (probes.clone(), seeks.clone());
        db.conn.set_metric_callback(move |info| {
            if info.statement.sql.contains("FROM pg_class c") {
                p.fetch_add(1, Ordering::SeqCst);
            }
            if info.statement.sql.contains("WITH RECURSIVE") {
                s.fetch_add(1, Ordering::SeqCst);
            }
        });
        let clone = db.clone();
        let list = || db.list_direct_children_bounded(&space, &root, 2, None);
        let (a, b) = tokio::join!(
            list(),
            clone.list_direct_children_bounded(&space, &root, 2, None)
        );
        assert_eq!(a.unwrap(), expected);
        assert_eq!(b.unwrap(), expected);
        assert_eq!(probes.load(Ordering::SeqCst), 1);
        assert_eq!(seeks.load(Ordering::SeqCst), 2);

        // Expire the deadline directly instead of sleeping during the test.
        db.conn
            .execute_unprepared("DROP INDEX idx_current_kv_space_deleted_key_c")
            .await
            .unwrap();
        db.child_seeks.entry.lock().await.as_mut().unwrap().0 = Instant::now();
        assert_eq!(list().await.unwrap(), expected);
        assert_eq!(list().await.unwrap(), expected);
        assert_eq!(probes.load(Ordering::SeqCst), 2);
        assert_eq!(seeks.load(Ordering::SeqCst), 2);

        db.conn.execute_unprepared(r#"CREATE INDEX CONCURRENTLY idx_current_kv_space_deleted_key_c ON current_kv (space, deleted, (key COLLATE "C"))"#).await.unwrap();
        assert_eq!(list().await.unwrap(), expected);
        assert_eq!(probes.load(Ordering::SeqCst), 2);
        assert_eq!(seeks.load(Ordering::SeqCst), 2);
        db.child_seeks.entry.lock().await.as_mut().unwrap().0 = Instant::now();
        assert_eq!(list().await.unwrap(), expected);
        assert_eq!(probes.load(Ordering::SeqCst), 3);
        assert_eq!(seeks.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn sqlite_child_seeks() {
        assert_child_seeks(&get_db().await.unwrap().conn).await;
    }

    #[tokio::test]
    async fn postgres_child_seeks() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_child_seeks").await
        else {
            return;
        };
        assert!(
            crate::migrations::m20261020_000000_current_kv_key_c_index::supports_child_seeks(
                &fixture.conn
            )
            .await
            .unwrap()
        );
        assert_child_seeks(&fixture.conn).await;
    }

    #[tokio::test]
    async fn bounded_kv_list_counts_distinct_keys_in_order() {
        use sea_orm::ActiveValue::Set;

        let db = get_db().await.unwrap();
        let space = seed_kv_keys(
            &db.conn,
            "bounded-kv-list",
            &[
                "a",
                "a",
                "b",
                "c",
                "literal%key",
                "literalXkey",
                "literal_key",
                "bang!key",
                "bangXkey",
            ],
        )
        .await;
        let actor_id = "did:key:bounded-kv-list";
        let shared_value = crate::hash::hash(b"shared-value");

        let (paths, truncated) = list_bounded(&db.conn, &space, &"".parse().unwrap(), Some(2))
            .await
            .unwrap();
        assert_eq!(
            paths.iter().map(Path::as_str).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        assert!(truncated);

        let (paths, truncated) = list_bounded(&db.conn, &space, &"".parse().unwrap(), Some(3))
            .await
            .unwrap();
        assert_eq!(
            paths.iter().map(Path::as_str).collect::<Vec<_>>(),
            vec!["a", "b", "bang!key"]
        );
        assert!(truncated);
        let (children, truncated, next) =
            list_direct_children_bounded(&db.conn, &space, &"".parse().unwrap(), 2, None)
                .await
                .unwrap();
        assert_eq!(
            children.iter().map(Path::as_str).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        assert!(truncated);
        assert_eq!(next.as_ref().map(Path::as_str), Some("b"));
        let (children, truncated, _) =
            list_direct_children_bounded(&db.conn, &space, &"".parse().unwrap(), 2, next.as_ref())
                .await
                .unwrap();
        // TC-381: the seed keys sort as
        // a, b, bang!key, bangXkey, c, literal%key, literalXkey, literal_key,
        // so the page after the "b" cursor is bang!key/bangXkey. This
        // expectation still said c/literal%key: it was written before
        // `bang!key`/`bangXkey` were added to the seed set on a parallel
        // branch, and the two merged cleanly because nothing in CI ran
        // tinycloud-core's tests.
        assert_eq!(
            children.iter().map(Path::as_str).collect::<Vec<_>>(),
            vec!["bang!key", "bangXkey"]
        );
        assert!(truncated);
        assert_eq!(
            get_kv_entity(&db.conn, &space, &"b".parse().unwrap())
                .await
                .unwrap()
                .unwrap()
                .value,
            shared_value
        );
        assert_eq!(
            get_kv_entity(&db.conn, &space, &"c".parse().unwrap())
                .await
                .unwrap()
                .unwrap()
                .value,
            shared_value
        );

        // TC-731: a prefix names whole path segments, and `%`, `_` and `!`
        // are literal bytes. A partial segment lists nothing, so a `LIKE`
        // wildcard (`literal_` matching `literalXkey`) cannot leak through.
        for (prefix, expected) in [
            ("literal%key", vec!["literal%key"]),
            ("literal_key", vec!["literal_key"]),
            ("bang!key", vec!["bang!key"]),
            ("literal%", vec![]),
            ("literal_", vec![]),
            ("bang!", vec![]),
        ] {
            let (paths, truncated) =
                list_bounded(&db.conn, &space, &prefix.parse().unwrap(), Some(10))
                    .await
                    .unwrap();
            assert_eq!(
                paths.iter().map(Path::as_str).collect::<Vec<_>>(),
                expected,
                "prefix {prefix:?}"
            );
            assert!(!truncated);
        }

        let delete_invocation = crate::hash::hash(b"delete-invocation");
        invocation::ActiveModel {
            id: Set(delete_invocation),
            invoker: Set(actor_id.to_string()),
            issued_at: Set(OffsetDateTime::now_utc()),
            facts: Set(None),
            serialization: Set(vec![6]),
            serialization_format: Set(0),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        invocation::delete_current_kv_if_invocation(
            &db.conn,
            &SpaceIdWrap(space.clone()),
            "a",
            crate::hash::hash(b"invocation-1"),
            (1000, crate::hash::hash(b"delete-epoch"), 0),
        )
        .await
        .unwrap();
        kv_delete::ActiveModel {
            invocation_id: Set(delete_invocation),
            space: Set(SpaceIdWrap(space.clone())),
            key: Set("a".parse::<Path>().unwrap().into()),
            deleted_invocation_id: Set(crate::hash::hash(b"invocation-1")),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        assert!(get_kv_entity(&db.conn, &space, &"a".parse().unwrap())
            .await
            .unwrap()
            .is_none());
        let (paths, truncated) = list_bounded(&db.conn, &space, &"".parse().unwrap(), Some(10))
            .await
            .unwrap();
        assert_eq!(
            paths.iter().map(Path::as_str).collect::<Vec<_>>(),
            vec![
                "b",
                "bang!key",
                "bangXkey",
                "c",
                "literal%key",
                "literalXkey",
                "literal_key"
            ]
        );
        assert!(!truncated);
    }

    #[test]
    fn kv_prefix_covers_is_the_extends_rule() {
        for (prefix, key, covered) in [
            ("", "anything", true),
            ("", "", true),
            ("docs", "docs", true),
            ("docs", "docs/a", true),
            ("docs", "docs/a/b", true),
            ("docs", "docsecret/x", false),
            ("docs", "docs-x", false),
            ("docs", "DOCS/x", false),
            ("docs", "doc", false),
            ("docs/", "docs/a", true),
            ("docs/", "docs/", true),
            ("docs/", "docs", false),
            ("docs/", "docsecret", false),
        ] {
            assert_eq!(
                kv_prefix_covers(prefix, key),
                covered,
                "prefix {prefix:?}, key {key:?}"
            );
            if !prefix.is_empty() {
                // The listing rule must never diverge from delegation scope.
                let space = test_space_id("covers");
                let resource = |path: &str| {
                    space.clone().to_resource(
                        "kv".parse().unwrap(),
                        Some(path.parse().unwrap()),
                        None,
                        None,
                    )
                };
                assert_eq!(
                    resource(key).extends(&resource(prefix)).is_ok(),
                    covered,
                    "extends disagrees for prefix {prefix:?}, key {key:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn kv_list_prefix_is_segment_exact() {
        let db = get_db().await.unwrap();
        let space = seed_kv_keys(
            &db.conn,
            "segment-exact",
            &[
                "doc",
                "docs",
                "docs-x",
                "docs.x",
                "docs/a",
                "docs/b/c",
                "docsecret/x",
                "DOCS/x",
                "Docs",
            ],
        )
        .await;
        for (prefix, expected) in [
            ("docs", vec!["docs", "docs/a", "docs/b/c"]),
            ("docs/b", vec!["docs/b/c"]),
            ("DOCS", vec!["DOCS/x"]),
            ("docsecret", vec!["docsecret/x"]),
            ("doc", vec!["doc"]),
        ] {
            let (paths, truncated) = list_bounded(&db.conn, &space, &prefix.parse().unwrap(), None)
                .await
                .unwrap();
            assert_eq!(
                paths.iter().map(Path::as_str).collect::<Vec<_>>(),
                expected,
                "prefix {prefix:?}"
            );
            assert!(!truncated);
        }
    }

    #[tokio::test]
    async fn kv_list_trailing_slash_prefix_excludes_bare_key() {
        let db = get_db().await.unwrap();
        let space = seed_kv_keys(
            &db.conn,
            "trailing-slash",
            &["notes", "notes/a", "notes/b/c", "notesx/y", "NOTES/a"],
        )
        .await;
        let (paths, truncated) = list_bounded(&db.conn, &space, &"notes/".parse().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(
            paths.iter().map(Path::as_str).collect::<Vec<_>>(),
            vec!["notes/a", "notes/b/c"]
        );
        assert!(!truncated);
        // Page 2 of a slash-terminated prefix used to be rejected as a cursor
        // outside the prefix (500); it must now page normally.
        assert_eq!(
            kv_list_pages(&db.conn, &space, "notes/", 1).await,
            vec![vec!["notes/a"], vec!["notes/b/c"]]
        );
    }

    /// Deterministic pseudo-random numbers for the fixture mixes.
    struct Mix(u64);

    impl Mix {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    /// Two spaces holding the same key names: `live/00..30` readable,
    /// `dead/00..10` deleted (tombstoned), and `absent/00..10` never written.
    /// The rows differ between the spaces, so a lookup must not cross them.
    async fn seed_kv_lookup_fixture<C: ConnectionTrait>(conn: &C) -> Vec<(SpaceId, Vec<Path>)> {
        let mut spaces = Vec::new();
        for name in ["lookup-a", "lookup-b"] {
            let live = (0..30).map(|i| format!("live/{i:02}"));
            let dead = (0..10).map(|i| format!("dead/{i:02}"));
            let stored = live.chain(dead.clone()).collect::<Vec<_>>();
            let space = seed_kv_keys_with_ids(
                conn,
                name,
                &stored.iter().map(String::as_str).collect::<Vec<_>>(),
                &format!("{name}-"),
            )
            .await;
            for key in dead.clone() {
                current_kv::Entity::update_many()
                    .col_expr(current_kv::Column::Deleted, Expr::value(true))
                    .filter(current_kv::Column::Space.eq(SpaceIdWrap(space.clone())))
                    .filter(current_kv::Column::Key.eq(crate::types::Path(key.parse().unwrap())))
                    .exec(conn)
                    .await
                    .unwrap();
            }
            let universe = stored
                .into_iter()
                .chain((0..10).map(|i| format!("absent/{i:02}")))
                .map(|key| key.parse().unwrap())
                .collect();
            spaces.push((space, universe));
        }
        spaces
    }

    /// The batched lookup returns, for every capability of a read invocation,
    /// the row that the per-capability point lookup returns: live, deleted and
    /// absent keys, a key present in both spaces, repeated keys, `kv/get` and
    /// `kv/metadata` mixed with other capabilities, and any number of keys.
    async fn assert_kv_lookup_matches_point_lookups(conn: &sea_orm::DatabaseConnection) {
        let fixture = seed_kv_lookup_fixture(conn).await;
        let mut mix = Mix(0x9e37_79b9_7f4a_7c15);
        for trial in 0..200 {
            let mut requested = Vec::new();
            for _ in 0..1 + mix.below(120) {
                let (space, universe) = &fixture[mix.below(fixture.len())];
                let ability = match mix.below(4) {
                    0 => "tinycloud.kv/metadata",
                    1 => "tinycloud.kv/list",
                    _ => "tinycloud.kv/get",
                };
                requested.push((space, ability, &universe[mix.below(universe.len())]));
            }
            let caps = requested
                .iter()
                .map(|(space, ability, key)| (*space, "kv", *ability, *key))
                .collect::<Vec<_>>();
            let mut lookup = KvReadLookup::fetch(conn, &caps).await;
            for (space, ability, key) in requested {
                if ability == "tinycloud.kv/list" {
                    continue;
                }
                assert_eq!(
                    lookup.entity(conn, space, key).await.unwrap(),
                    get_kv_entity(conn, space, key).await.unwrap(),
                    "trial {trial}: {key} in {space}"
                );
            }
        }
    }

    /// Statements `fetch` and the lookups after it send, by shape of request.
    async fn assert_kv_lookup_statement_counts(
        conn: &mut sea_orm::DatabaseConnection,
        many_keys_statements: usize,
    ) {
        let fixture = seed_kv_lookup_fixture(conn).await;
        let counter = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&counter);
        conn.set_metric_callback(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
        });
        let conn = &*conn;
        let ((space_a, keys_a), (space_b, keys_b)) = (&fixture[0], &fixture[1]);
        let get = "tinycloud.kv/get";
        /// `(statements sent by fetch, statements sent by fetch and all lookups)`.
        async fn measure(
            conn: &sea_orm::DatabaseConnection,
            counter: &AtomicU64,
            caps: Vec<(&SpaceId, &str, &str, &Path)>,
        ) -> (u64, u64) {
            let before = counter.load(Ordering::SeqCst);
            let mut lookup = KvReadLookup::fetch(conn, &caps).await;
            let fetched = counter.load(Ordering::SeqCst) - before;
            for (space, _, _, key) in &caps {
                lookup.entity(conn, space, key).await.unwrap();
            }
            (fetched, counter.load(Ordering::SeqCst) - before)
        }

        // One statement for a whole batch of one space, and for one key asked
        // for repeatedly.
        let batch = keys_a.iter().map(|key| (space_a, "kv", get, key)).collect();
        assert_eq!(measure(conn, &counter, batch).await, (1, 1));
        let repeated = vec![(space_a, "kv", get, &keys_a[0]); 3];
        assert_eq!(measure(conn, &counter, repeated).await, (1, 1));
        // One per space, whichever of the two abilities asks.
        let two_spaces = vec![
            (space_a, "kv", get, &keys_a[0]),
            (space_b, "kv", "tinycloud.kv/metadata", &keys_b[1]),
            (space_a, "kv", "tinycloud.kv/metadata", &keys_a[2]),
            (space_b, "kv", get, &keys_b[3]),
        ];
        assert_eq!(measure(conn, &counter, two_spaces).await, (2, 2));
        // A lone capability keeps its point lookup, and capabilities that
        // are not reads of a key are not looked up at all.
        let single = vec![(space_a, "kv", get, &keys_a[0])];
        assert_eq!(measure(conn, &counter, single).await, (0, 1));
        let other = vec![
            (space_a, "kv", "tinycloud.kv/list", &keys_a[0]),
            (space_a, "sql", get, &keys_a[1]),
        ];
        assert_eq!(measure(conn, &counter, other).await, (0, 2));

        // More keys than one SQLite `IN` list takes.
        let many = (0..KV_LOOKUP_CHUNK + 20)
            .map(|i| format!("many/{i:03}").parse::<Path>().unwrap())
            .collect::<Vec<_>>();
        let caps = many.iter().map(|key| (space_a, "kv", get, key)).collect();
        assert_eq!(
            measure(conn, &counter, caps).await.0,
            many_keys_statements as u64
        );
    }

    #[tokio::test]
    async fn sqlite_kv_lookup_matches_point_lookups() {
        let db = get_db().await.unwrap();
        assert_kv_lookup_matches_point_lookups(&db.conn).await;
    }

    #[tokio::test]
    async fn sqlite_kv_lookup_statement_counts() {
        let mut conn = get_db().await.unwrap().conn;
        assert_kv_lookup_statement_counts(&mut conn, 2).await;
    }

    #[tokio::test]
    async fn postgres_kv_lookup_matches_point_lookups() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_kv_lookup_matches_point_lookups",
        )
        .await
        else {
            return;
        };
        assert_kv_lookup_matches_point_lookups(&fixture.conn).await;
    }

    #[tokio::test]
    async fn postgres_kv_lookup_statement_counts() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_kv_lookup_statement_counts")
                .await
        else {
            return;
        };
        // `unnest($3)` takes any number of keys in one statement.
        assert_kv_lookup_statement_counts(&mut fixture.conn.clone(), 1).await;
    }

    /// A block store holding only `present`; reading `broken` fails. Counts
    /// the reads it serves.
    struct ScriptedStore {
        present: HashSet<Hash>,
        broken: Option<Hash>,
        reads: AtomicU64,
    }

    #[async_trait::async_trait]
    impl ImmutableReadStore for ScriptedStore {
        type Error = std::io::Error;
        type Readable = futures::io::Cursor<Vec<u8>>;
        async fn contains(
            &self,
            _space: &SpaceId,
            hash: &Hash,
            _generation: i64,
        ) -> Result<bool, Self::Error> {
            Ok(self.present.contains(hash))
        }
        async fn read(
            &self,
            _space: &SpaceId,
            hash: &Hash,
            _generation: i64,
        ) -> Result<Option<Content<Self::Readable>>, Self::Error> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.broken == Some(*hash) {
                return Err(std::io::Error::other("store unavailable"));
            }
            Ok(self
                .present
                .contains(hash)
                .then(|| Content::new(0, futures::io::Cursor::new(Vec::new()))))
        }
        async fn read_range(
            &self,
            _space: &SpaceId,
            _hash: &Hash,
            _generation: i64,
            _range: crate::storage::ByteRangeSpec,
        ) -> Result<Option<crate::storage::RangeRead<Self::Readable>>, Self::Error> {
            unreachable!("folder classification never reads a range")
        }
    }

    /// `readable_kv_keys` answers, key for key and in order, what `get_kv`
    /// answers one key at a time: a live row with its block is readable; a
    /// live row whose block is missing, a deleted row, and a name with no row
    /// (a folder) are not; a store error is an error. It sends one row
    /// statement where the point lookups send one per key, and opens the
    /// block of every live row and of nothing else.
    async fn assert_readable_kv_keys_match_kv_get(conn: &mut sea_orm::DatabaseConnection) {
        let keys = [
            "docs/a.md",
            "docs/both",
            "docs/both/inner.md",
            "docs/gone.md",
            "docs/dead.md",
            "docs/z.md",
        ];
        let space = seed_kv_keys_with_ids(&*conn, "readable-keys", &keys, "readable-").await;
        let value = |key: &str| crate::hash::hash(format!("block:{key}").as_bytes());
        for key in keys {
            current_kv::Entity::update_many()
                .col_expr(current_kv::Column::Value, Expr::value(value(key)))
                .filter(current_kv::Column::Space.eq(SpaceIdWrap(space.clone())))
                .filter(current_kv::Column::Key.eq(crate::types::Path(key.parse().unwrap())))
                .exec(&*conn)
                .await
                .unwrap();
        }
        current_kv::Entity::update_many()
            .col_expr(current_kv::Column::Deleted, Expr::value(true))
            .filter(current_kv::Column::Space.eq(SpaceIdWrap(space.clone())))
            .filter(current_kv::Column::Key.eq(crate::types::Path("docs/dead.md".parse().unwrap())))
            .exec(&*conn)
            .await
            .unwrap();
        let store = |broken: Option<&str>| ScriptedStore {
            present: ["docs/a.md", "docs/both", "docs/dead.md", "docs/z.md"]
                .into_iter()
                .map(value)
                .collect(),
            broken: broken.map(value),
            reads: AtomicU64::new(0),
        };
        let children = [
            "docs/a.md",
            "docs/both",
            "docs/folder",
            "docs/gone.md",
            "docs/dead.md",
            "docs/z.md",
        ]
        .into_iter()
        .map(|key| key.parse::<Path>().unwrap())
        .collect::<Vec<_>>();

        let counter = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&counter);
        conn.set_metric_callback(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
        });
        let conn = &*conn;

        let point = store(None);
        let before = counter.load(Ordering::SeqCst);
        let mut expected = Vec::new();
        for key in &children {
            expected.push(get_kv(conn, &point, &space, key).await.unwrap().is_some());
        }
        let point_statements = counter.load(Ordering::SeqCst) - before;
        assert_eq!(expected, [true, true, false, false, false, true]);

        let batched = store(None);
        let before = counter.load(Ordering::SeqCst);
        let readable = readable_kv_keys(conn, &batched, &space, &children)
            .await
            .unwrap();
        let batch_statements = counter.load(Ordering::SeqCst) - before;
        assert_eq!(readable, expected);
        assert_eq!(point_statements, children.len() as u64);
        assert_eq!(batch_statements, 1);
        assert_eq!(
            batched.reads.load(Ordering::SeqCst),
            point.reads.load(Ordering::SeqCst),
            "the same blocks are opened"
        );
        assert_eq!(batched.reads.load(Ordering::SeqCst), 4);

        assert!(readable_kv_keys(conn, &store(None), &space, &[])
            .await
            .unwrap()
            .is_empty());
        let broken = store(Some("docs/z.md"));
        assert!(get_kv(conn, &broken, &space, &children[5]).await.is_err());
        assert!(matches!(
            readable_kv_keys(conn, &broken, &space, &children).await,
            Err(EitherError::B(_))
        ));
    }

    #[tokio::test]
    async fn sqlite_readable_kv_keys_match_kv_get() {
        let mut conn = get_db().await.unwrap().conn;
        assert_readable_kv_keys_match_kv_get(&mut conn).await;
    }

    #[tokio::test]
    async fn postgres_readable_kv_keys_match_kv_get() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_readable_kv_keys_match_kv_get")
                .await
        else {
            return;
        };
        assert_readable_kv_keys_match_kv_get(&mut fixture.conn.clone()).await;
    }

    /// A row lookup that fails is the listing's error, as a point lookup's is.
    #[tokio::test]
    async fn failed_readable_kv_keys_lookup_is_an_error() {
        let db = get_db().await.unwrap();
        let fixture = seed_kv_lookup_fixture(&db.conn).await;
        let (space, keys) = &fixture[0];
        db.conn.clone().close().await.unwrap();
        assert!(matches!(
            db.kv_readable_keys(space, &keys[..2]).await,
            Err(EitherError::A(_))
        ));
    }

    /// A lookup that fails is not a panic or a hang: the first capability of
    /// the space reports the error, as its own point lookup would have.
    #[tokio::test]
    async fn failed_kv_lookup_is_reported_by_the_capability_that_needed_it() {
        let db = get_db().await.unwrap();
        let fixture = seed_kv_lookup_fixture(&db.conn).await;
        let (space, keys) = &fixture[0];
        db.conn.clone().close().await.unwrap();
        let caps = vec![(space, "kv", "tinycloud.kv/get", &keys[0]); 2];
        let mut lookup = KvReadLookup::fetch(&db.conn, &caps).await;
        assert!(lookup.entity(&db.conn, space, &keys[0]).await.is_err());
    }

    #[tokio::test]
    async fn kv_list_pages_are_distinct_and_complete() {
        let db = get_db().await.unwrap();
        let space = seed_kv_keys(
            &db.conn,
            "distinct-pages",
            &["docs/b", "docsecret/x", "docs", "docs/a", "DOCS/z"],
        )
        .await;
        assert_eq!(
            kv_list_pages(&db.conn, &space, "docs", 1).await,
            vec![vec!["docs"], vec!["docs/a"], vec!["docs/b"]]
        );
        assert_eq!(
            kv_list_pages(&db.conn, &space, "docs", 2).await,
            vec![vec!["docs", "docs/a"], vec!["docs/b"]]
        );
    }

    #[test]
    fn kv_list_cursor_outside_prefix_is_rejected() {
        let path = |s: &str| s.parse::<Path>().unwrap();
        assert!(kv_list_cursor_in_prefix(&path("docs"), None));
        assert!(kv_list_cursor_in_prefix(&path("docs"), Some(&path("docs"))));
        assert!(kv_list_cursor_in_prefix(
            &path("docs"),
            Some(&path("docs/a"))
        ));
        assert!(kv_list_cursor_in_prefix(
            &path("notes/"),
            Some(&path("notes/a"))
        ));
        assert!(kv_list_cursor_in_prefix(&path(""), Some(&path("x"))));
        assert!(!kv_list_cursor_in_prefix(
            &path("docs"),
            Some(&path("docsecret/x"))
        ));
        assert!(!kv_list_cursor_in_prefix(
            &path("docs"),
            Some(&path("DOCS/x"))
        ));
    }

    #[tokio::test]
    async fn current_reads_use_projection_indexes_with_large_history() {
        use sea_orm::ActiveValue::Set;

        let db = get_db().await.unwrap();
        db.conn
            .execute(Statement::from_string(
                DbBackend::Sqlite,
                "PRAGMA foreign_keys = OFF".to_string(),
            ))
            .await
            .unwrap();
        let space = test_space_id("projection-query-plan");
        let key: Path = "needle".parse().unwrap();
        let mut writes = Vec::with_capacity(5_000);
        for seq in 0..5_000 {
            writes.push(kv_write::ActiveModel {
                space: Set(SpaceIdWrap(space.clone())),
                key: Set(key.clone().into()),
                invocation: Set(crate::hash::hash(format!("history-{seq}").as_bytes())),
                seq: Set(seq),
                epoch: Set(crate::hash::hash(b"query-plan-epoch")),
                epoch_seq: Set(0),
                value: Set(crate::hash::hash(format!("value-{seq}").as_bytes())),
                generation: Set(0),
                metadata: Set(Metadata(std::collections::BTreeMap::new())),
                size: Set(None),
                stamp_l: Set(None),
                stamp_c: Set(None),
                stamp_h: Set(None),
                origin_host: Set(None),
            });
        }
        for chunk in writes.chunks(50) {
            kv_write::Entity::insert_many(chunk.iter().cloned())
                .exec(&db.conn)
                .await
                .unwrap();
        }
        let winner = kv_write::Entity::find()
            .filter(kv_write::Column::Space.eq(SpaceIdWrap(space.clone())))
            .filter(kv_write::Column::Key.eq(key.as_str()))
            .order_by_desc(kv_write::Column::Seq)
            .one(&db.conn)
            .await
            .unwrap()
            .unwrap();
        invocation::upsert_current_kv(&db.conn, winner)
            .await
            .unwrap();

        async fn explain(conn: &sea_orm::DatabaseConnection, sql: String) -> Vec<String> {
            conn.query_all(Statement::from_string(
                DbBackend::Sqlite,
                format!("EXPLAIN QUERY PLAN {sql}"),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "detail").unwrap())
            .collect()
        }

        let space_sql = space.to_string().replace('\'', "''");
        let legacy_exact = explain(
            &db.conn,
            format!(
                "SELECT w.* FROM kv_write w LEFT JOIN kv_delete d ON w.space=d.space AND w.key=d.key AND w.invocation=d.deleted_invocation_id WHERE w.space='{space_sql}' AND w.key='needle' ORDER BY w.seq DESC,w.epoch DESC,w.epoch_seq DESC LIMIT 1"
            ),
        )
        .await;
        let current_exact = explain(
            &db.conn,
            format!("SELECT * FROM current_kv WHERE space='{space_sql}' AND key='needle' LIMIT 1"),
        )
        .await;
        let legacy_list = explain(
            &db.conn,
            format!(
                "SELECT w.key FROM kv_write w LEFT JOIN kv_delete d ON w.space=d.space AND w.key=d.key AND w.invocation=d.deleted_invocation_id WHERE w.space='{space_sql}' AND w.key LIKE 'need%' ESCAPE '!' AND d.invocation_id IS NULL AND NOT EXISTS (SELECT 1 FROM kv_write newer WHERE newer.space=w.space AND newer.key=w.key AND (newer.seq>w.seq OR (newer.seq=w.seq AND newer.epoch>w.epoch) OR (newer.seq=w.seq AND newer.epoch=w.epoch AND newer.epoch_seq>w.epoch_seq))) ORDER BY w.key LIMIT 11"
            ),
        )
        .await;
        // TC-731: plan the statement `list_bounded_after` really runs -- the
        // byte-ordered segment range plus a keyset cursor -- not a hand copy.
        let mut current_list = kv_list_statement(
            DbBackend::Sqlite,
            &space,
            &"need".parse().unwrap(),
            Some(10),
            Some(&"need/a".parse().unwrap()),
        );
        current_list.sql = format!("EXPLAIN QUERY PLAN {}", current_list.sql);
        let current_list = db
            .conn
            .query_all(current_list)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "detail").unwrap())
            .collect::<Vec<_>>();

        println!(
            "TC-271 query-plan evidence: history_rows=5000 projection_rows=1 legacy_exact={legacy_exact:?} current_exact={current_exact:?} legacy_list={legacy_list:?} current_list={current_list:?}"
        );
        assert!(legacy_exact.iter().any(|line| line.contains("kv_write")));
        assert!(legacy_list.iter().any(|line| line.contains("kv_write")));
        for plan in [&current_exact, &current_list] {
            assert!(plan.iter().any(|line| {
                line.contains("current_kv") && (line.contains("INDEX") || line.contains("PRIMARY"))
            }));
            assert!(plan
                .iter()
                .all(|line| !line.contains("kv_write") && !line.contains("kv_delete")));
        }
        assert_eq!(
            kv_write::Entity::find().count(&db.conn).await.unwrap(),
            5_000
        );
        assert_eq!(current_kv::Entity::find().count(&db.conn).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn revoke_winner_serializes_before_descendant_issue_and_use_checks() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let db = get_db().await.unwrap();
        let parent_id = crate::hash::hash(b"race-parent");
        for actor_id in ["did:key:owner", "did:key:holder"] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        delegation::ActiveModel {
            id: Set(parent_id),
            delegator: Set("did:key:owner".to_string()),
            delegatee: Set("did:key:holder".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(b"race-parent".to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        let child_id = crate::hash::hash(b"race-child");
        delegation::ActiveModel {
            id: Set(child_id),
            delegator: Set("did:key:holder".to_string()),
            delegatee: Set("did:key:holder".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(b"race-child".to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        parent_delegations::ActiveModel {
            parent: Set(parent_id),
            child: Set(child_id),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        let revoke_guard = db
            .acquire_chain_guards(&[parent_id])
            .await
            .ok()
            .expect("revoke chain lock");
        let issue_db = db.clone();
        let issue = tokio::spawn(async move {
            let _guard = issue_db
                .acquire_chain_guards(&[parent_id])
                .await
                .ok()
                .expect("issue chain lock");
            crate::models::revocation::is_revoked(&issue_db.conn, &parent_id)
                .await
                .unwrap()
        });
        let use_db = db.clone();
        let use_existing = tokio::spawn(async move {
            let _guard = use_db
                .acquire_chain_guards(&[child_id])
                .await
                .ok()
                .expect("use chain lock");
            crate::models::revocation::is_revoked(&use_db.conn, &parent_id)
                .await
                .unwrap()
        });
        tokio::task::yield_now().await;
        assert!(!issue.is_finished());
        assert!(!use_existing.is_finished());

        revocation::ActiveModel {
            id: Set(crate::hash::hash(b"race-revocation")),
            revoker: Set("did:key:owner".to_string()),
            revoked: Set(parent_id),
            serialization: Set(b"race-revocation".to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        drop(revoke_guard);

        assert!(issue.await.unwrap(), "new child check must observe revoke");
        assert!(
            use_existing.await.unwrap(),
            "existing child use check must observe revoke"
        );
    }

    #[tokio::test]
    async fn account_session_discovery_paginates_delegations_not_ability_rows() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let db = get_db().await.unwrap();
        let principal = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let principal_suffix = principal.strip_prefix("did:").unwrap();
        test_actor(principal).insert(&db.conn).await.unwrap();

        for sign_in in 0..35 {
            let session = format!("did:key:session-{sign_in:02}");
            test_actor(&session).insert(&db.conn).await.unwrap();
            for delegation_index in 0..15 {
                let id = crate::hash::hash(
                    format!("tc1195-signin-{sign_in}-{delegation_index}").as_bytes(),
                );
                let delegatee = if delegation_index == 0 {
                    session.clone()
                } else {
                    format!("did:key:recipient-{sign_in}-{delegation_index}")
                };
                if delegation_index != 0 {
                    test_actor(&delegatee).insert(&db.conn).await.unwrap();
                }
                delegation::ActiveModel {
                    id: Set(id),
                    delegator: Set(principal.to_string()),
                    delegatee: Set(delegatee),
                    expiry: Set(None),
                    issued_at: Set(None),
                    not_before: Set(None),
                    facts: Set(None),
                    serialization: Set(id.as_ref().to_vec()),
                    serialization_format: Set(0),
                    first_seen_at: Default::default(),
                }
                .insert(&db.conn)
                .await
                .unwrap();
                for ability_index in 0..6 {
                    let (resource, ability) = if delegation_index == 0 && ability_index == 0 {
                        (
                            format!("tinycloud:{principal_suffix}:default/delegation"),
                            "tinycloud.delegation/list",
                        )
                    } else {
                        (
                            format!("tinycloud:{principal_suffix}:default/kv/key-{ability_index}"),
                            "tinycloud.kv/get",
                        )
                    };
                    abilities::ActiveModel {
                        resource: Set(resource.parse().unwrap()),
                        ability: Set(ability.to_string().try_into().unwrap()),
                        delegation: Set(id),
                        caveats: Set(Default::default()),
                    }
                    .insert(&db.conn)
                    .await
                    .unwrap();
                }
            }
        }
        let later_session = "did:key:session-after-page";
        test_actor(later_session).insert(&db.conn).await.unwrap();
        let later_id = maximum_test_hash();
        delegation::ActiveModel {
            id: Set(later_id),
            delegator: Set(principal.to_string()),
            delegatee: Set(later_session.to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(later_id.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        abilities::ActiveModel {
            resource: Set(format!("tinycloud:{principal_suffix}:default/delegation")
                .parse()
                .unwrap()),
            ability: Set("tinycloud.delegation/list".to_string().try_into().unwrap()),
            delegation: Set(later_id),
            caveats: Set(Default::default()),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        let page_boundary = delegation::Entity::find()
            .filter(delegation::Column::Delegator.eq(principal))
            .order_by_asc(delegation::Column::Id)
            .limit(ACCOUNT_SESSION_DELEGATION_PAGE_SIZE)
            .all(&db.conn)
            .await
            .unwrap()
            .last()
            .unwrap()
            .id;
        assert!(
            later_id > page_boundary,
            "the control grant is after page one"
        );

        let discovered = account_session_dids(&db.conn, principal).await.unwrap();
        assert_eq!(discovered.len(), 37);
        assert!(discovered.contains(later_session));
        for sign_in in 0..35 {
            assert!(
                discovered.contains(&format!("did:key:session-{sign_in:02}")),
                "session {sign_in} was omitted"
            );
        }
    }

    #[tokio::test]
    async fn account_session_discovery_pages_past_the_edge_limit_boundary() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        for count in [1023, 1024, 1025] {
            let db = get_db().await.unwrap();
            let principal = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
            let principal_suffix = principal.strip_prefix("did:").unwrap();
            let session = "did:key:tc1195-boundary-session";
            let later_session = "did:key:tc1195-boundary-later-session";
            test_actor(principal).insert(&db.conn).await.unwrap();
            test_actor(session).insert(&db.conn).await.unwrap();
            test_actor(later_session).insert(&db.conn).await.unwrap();

            let control_id = crate::hash::hash(format!("tc1195-control-{count}").as_bytes());
            delegation::ActiveModel {
                id: Set(control_id),
                delegator: Set(principal.to_string()),
                delegatee: Set(session.to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(control_id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&db.conn)
            .await
            .unwrap();
            abilities::ActiveModel {
                resource: Set(format!("tinycloud:{principal_suffix}:default/delegation")
                    .parse()
                    .unwrap()),
                ability: Set("tinycloud.delegation/list".to_string().try_into().unwrap()),
                delegation: Set(control_id),
                caveats: Set(Default::default()),
            }
            .insert(&db.conn)
            .await
            .unwrap();

            for index in 0..count {
                let id = crate::hash::hash(format!("tc1195-grant-{count}-{index}").as_bytes());
                let delegatee = format!("did:key:tc1195-boundary-recipient-{index}");
                test_actor(&delegatee).insert(&db.conn).await.unwrap();
                delegation::ActiveModel {
                    id: Set(id),
                    delegator: Set(session.to_string()),
                    delegatee: Set(delegatee),
                    expiry: Set(None),
                    issued_at: Set(None),
                    not_before: Set(None),
                    facts: Set(None),
                    serialization: Set(id.as_ref().to_vec()),
                    serialization_format: Set(0),
                    first_seen_at: Default::default(),
                }
                .insert(&db.conn)
                .await
                .unwrap();
                abilities::ActiveModel {
                    resource: Set(
                        format!("tinycloud:{principal_suffix}:default/kv/key-{index}")
                            .parse()
                            .unwrap(),
                    ),
                    ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
                    delegation: Set(id),
                    caveats: Set(Default::default()),
                }
                .insert(&db.conn)
                .await
                .unwrap();
            }
            let later_id = maximum_test_hash();
            delegation::ActiveModel {
                id: Set(later_id),
                delegator: Set(session.to_string()),
                delegatee: Set(later_session.to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(later_id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&db.conn)
            .await
            .unwrap();
            abilities::ActiveModel {
                resource: Set(format!("tinycloud:{principal_suffix}:default/delegation")
                    .parse()
                    .unwrap()),
                ability: Set("tinycloud.delegation/list".to_string().try_into().unwrap()),
                delegation: Set(later_id),
                caveats: Set(Default::default()),
            }
            .insert(&db.conn)
            .await
            .unwrap();

            let page_boundary = delegation::Entity::find()
                .filter(delegation::Column::Delegator.eq(session))
                .order_by_asc(delegation::Column::Id)
                .limit(ACCOUNT_SESSION_DELEGATION_PAGE_SIZE)
                .all(&db.conn)
                .await
                .unwrap()
                .last()
                .unwrap()
                .id;
            assert!(
                later_id > page_boundary,
                "the control grant is after page one"
            );

            let discovered = account_session_dids(&db.conn, principal).await.unwrap();
            assert!(discovered.contains(later_session));
            assert!(
                discovered.contains(session),
                "{count} session grants must retain their session DID"
            );
            let matching_grants = delegation::Entity::find()
                .filter(delegation::Column::Delegator.eq(session))
                .find_with_related(abilities::Entity)
                .all(&db.conn)
                .await
                .unwrap();
            assert_eq!(matching_grants.len(), count + 1);
            assert!(
                matching_grants
                    .iter()
                    .all(|(_, abilities)| abilities.len() == 1),
                "{count} grants and the later control each have one ability"
            );
            assert_eq!(
                matching_grants
                    .iter()
                    .filter(|(_, abilities)| {
                        abilities[0].ability.as_ref().as_ref() == "tinycloud.kv/get"
                    })
                    .count(),
                count
            );
        }
    }

    #[tokio::test]
    async fn account_session_keyset_query_uses_composite_delegator_index() {
        let db = get_db().await.unwrap();
        let mut plan = Vec::new();
        for delegator in ["did:key:tc1195-index-a", "did:key:tc1195-index-b"] {
            let mut statement = delegation::Entity::find()
                .filter(delegation::Column::Delegator.eq(delegator))
                .filter(delegation::Column::Id.gt(crate::hash::hash(b"tc1195-cursor")))
                .order_by_asc(delegation::Column::Id)
                .limit(ACCOUNT_SESSION_DELEGATION_PAGE_SIZE)
                .build(DbBackend::Sqlite);
            statement.sql = format!("EXPLAIN QUERY PLAN {}", statement.sql);
            plan.extend(
                db.conn
                    .query_all(statement)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|row| row.try_get::<String>("", "detail").unwrap()),
            );
        }
        assert_eq!(
            plan.iter()
                .filter(|line| {
                    line.contains("idx_delegation_delegator") && line.contains("id>?")
                })
                .count(),
            2,
            "each frontier DID must use the composite cursor index: {plan:?}"
        );
        assert!(
            plan.iter()
                .all(|line| !line.contains("USE TEMP B-TREE FOR ORDER BY")),
            "per-DID pagination must not sort pages: {plan:?}"
        );
    }

    // ── TC-2132: `direction: "issued"` ─────────────────────────────────────

    /// Records every statement a query runs and how many rows it returned.
    struct RecordingConn<'a> {
        inner: &'a sea_orm::DatabaseConnection,
        log: tokio::sync::Mutex<Vec<(String, usize)>>,
    }

    impl<'a> RecordingConn<'a> {
        fn new(inner: &'a sea_orm::DatabaseConnection) -> Self {
            Self {
                inner,
                log: Default::default(),
            }
        }

        async fn statements(&self) -> Vec<(String, usize)> {
            self.log.lock().await.clone()
        }
    }

    #[async_trait::async_trait]
    impl ConnectionTrait for RecordingConn<'_> {
        fn get_database_backend(&self) -> DbBackend {
            self.inner.get_database_backend()
        }

        async fn execute(&self, stmt: Statement) -> Result<sea_orm::ExecResult, DbErr> {
            self.inner.execute(stmt).await
        }

        async fn execute_unprepared(&self, sql: &str) -> Result<sea_orm::ExecResult, DbErr> {
            self.inner.execute_unprepared(sql).await
        }

        async fn query_one(&self, stmt: Statement) -> Result<Option<sea_orm::QueryResult>, DbErr> {
            let sql = stmt.sql.clone();
            let row = self.inner.query_one(stmt).await?;
            self.log
                .lock()
                .await
                .push((sql, usize::from(row.is_some())));
            Ok(row)
        }

        async fn query_all(&self, stmt: Statement) -> Result<Vec<sea_orm::QueryResult>, DbErr> {
            let sql = stmt.sql.clone();
            let rows = self.inner.query_all(stmt).await?;
            self.log.lock().await.push((sql, rows.len()));
            Ok(rows)
        }

        fn support_returning(&self) -> bool {
            self.inner.support_returning()
        }

        fn is_mock_connection(&self) -> bool {
            self.inner.is_mock_connection()
        }
    }

    /// Insert `count` delegations issued by `issuer`, each with one ability.
    /// Returns their ids in `id` order.
    async fn seed_issued(
        db: &sea_orm::DatabaseConnection,
        issuer: &str,
        count: usize,
    ) -> Vec<Hash> {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        for did in [issuer, "did:key:tc2132-recipient"] {
            if actor::Entity::find_by_id(did)
                .one(db)
                .await
                .unwrap()
                .is_none()
            {
                actor::ActiveModel {
                    id: Set(did.to_string()),
                }
                .insert(db)
                .await
                .unwrap();
            }
        }
        let now = OffsetDateTime::now_utc();
        let ids = (0..count)
            .map(|n| crate::hash::hash(format!("tc2132-{issuer}-{n}").as_bytes()))
            .collect::<Vec<_>>();
        for chunk in ids.chunks(100) {
            delegation::Entity::insert_many(chunk.iter().map(|id| delegation::ActiveModel {
                id: Set(*id),
                delegator: Set(issuer.to_string()),
                delegatee: Set("did:key:tc2132-recipient".to_string()),
                expiry: Set(Some(now + time::Duration::hours(1))),
                issued_at: Set(Some(now)),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }))
            .exec(db)
            .await
            .unwrap();
            abilities::Entity::insert_many(chunk.iter().map(|id| abilities::ActiveModel {
                resource: Set("tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:files/kv/docs"
                    .parse()
                    .unwrap()),
                ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
                delegation: Set(*id),
                caveats: Set(Default::default()),
            }))
            .exec(db)
            .await
            .unwrap();
        }
        let mut ids = ids;
        ids.sort();
        ids
    }

    fn issued_query(limit: u16, cursor: Option<String>) -> DelegationQuery {
        DelegationQuery {
            direction: DelegationQueryDirection::Issued,
            limit: Some(limit),
            cursor,
            ..Default::default()
        }
    }

    fn cids(ids: &[Hash]) -> Vec<String> {
        ids.iter().map(|id| id.to_cid(0x55).to_string()).collect()
    }

    #[tokio::test]
    async fn issued_pages_visit_every_row_once_and_end() {
        let db = get_db().await.unwrap();
        let issuer = "did:key:tc2132-issuer-a";
        let mine = seed_issued(&db.conn, issuer, 25).await;
        seed_issued(&db.conn, "did:key:tc2132-issuer-b", 7).await;

        let mut seen = Vec::new();
        let mut sizes = Vec::new();
        let mut cursor = None;
        loop {
            let page = issued_delegations_page(&db.conn, issuer, &issued_query(10, cursor))
                .await
                .unwrap();
            sizes.push(page.items.len());
            seen.extend(page.items.into_iter().map(|item| item.cid));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(sizes, [10, 10, 5]);
        assert_eq!(seen, cids(&mine), "every row once, in id order");

        // Exactly two full pages: the second is the last, no empty third page.
        let db = get_db().await.unwrap();
        let mine = seed_issued(&db.conn, issuer, 20).await;
        let first = issued_delegations_page(&db.conn, issuer, &issued_query(10, None))
            .await
            .unwrap();
        assert_eq!(first.items.len(), 10);
        let second =
            issued_delegations_page(&db.conn, issuer, &issued_query(10, first.next_cursor))
                .await
                .unwrap();
        assert_eq!(
            second
                .items
                .iter()
                .map(|i| i.cid.clone())
                .collect::<Vec<_>>(),
            cids(&mine[10..])
        );
        assert!(second.next_cursor.is_none());
        assert!(second.items.iter().all(|item| item.direction == "granted"));
    }

    #[tokio::test]
    async fn issued_status_filter_reaches_every_match_in_bounded_queries() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let db = get_db().await.unwrap();
        let issuer = "did:key:tc2132-issuer-a";
        let mine = seed_issued(&db.conn, issuer, 1000).await;
        let revoked = mine.iter().step_by(10).copied().collect::<Vec<_>>();
        for id in &revoked {
            revocation::ActiveModel {
                id: Set(crate::hash::hash(
                    format!("tc2132-revocation-{id:?}").as_bytes(),
                )),
                revoker: Set(issuer.to_string()),
                revoked: Set(*id),
                serialization: Set(id.as_ref().to_vec()),
                revoked_at: Set(Some(OffsetDateTime::now_utc())),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }

        let recording = RecordingConn::new(&db.conn);
        let mut found = Vec::new();
        let mut pages = 0;
        let mut cursor = None;
        loop {
            let query = DelegationQuery {
                status: Some(DelegationQueryStatus::Revoked),
                ..issued_query(50, cursor)
            };
            let page = issued_delegations_page(&recording, issuer, &query)
                .await
                .unwrap();
            pages += 1;
            assert!(page.items.len() <= 50);
            assert!(page.items.iter().all(|item| item.status == "revoked"));
            found.extend(page.items.into_iter().map(|item| item.cid));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let mut expected = cids(&revoked);
        expected.sort();
        found.sort();
        assert_eq!(found, expected, "every matching row once");
        assert_eq!(pages, 20, "1000 rows scanned 50 at a time");
        let statements = recording.statements().await;
        assert!(
            statements.len() <= pages * 8,
            "bounded queries per page: {} statements over {pages} pages",
            statements.len()
        );
    }

    #[tokio::test]
    async fn issued_page_reads_at_most_limit_plus_one_delegation_rows_on_the_index() {
        let db = get_db().await.unwrap();
        let issuer = "did:key:tc2132-issuer-a";
        let mine = seed_issued(&db.conn, issuer, 120).await;
        // Many other issuers: none of their rows may be read.
        for other in 0..20 {
            seed_issued(&db.conn, &format!("did:key:tc2132-other-{other}"), 100).await;
        }

        let limit = 10u16;
        let recording = RecordingConn::new(&db.conn);
        let page = issued_delegations_page(&recording, issuer, &issued_query(limit, None))
            .await
            .unwrap();
        assert_eq!(
            page.items.iter().map(|i| i.cid.clone()).collect::<Vec<_>>(),
            cids(&mine[..limit as usize])
        );
        let statements = recording.statements().await;
        let delegation_reads = statements
            .iter()
            .filter(|(sql, _)| sql.contains("FROM \"delegation\""))
            .collect::<Vec<_>>();
        let (scan_sql, scan_rows) = delegation_reads[0];
        assert!(
            scan_sql.contains("\"delegator\" = ") && scan_sql.contains("LIMIT"),
            "{scan_sql}"
        );
        assert_eq!(*scan_rows, limit as usize + 1);
        for (sql, _) in &delegation_reads[1..] {
            assert!(
                sql.contains("WHERE \"delegation\".\"id\" IN") && !sql.contains("\"delegator\" ="),
                "only the page's ancestors may be loaded: {sql}"
            );
        }
        let delegation_rows: usize = delegation_reads.iter().map(|(_, rows)| rows).sum();
        assert!(
            delegation_rows <= 2 * limit as usize + 1,
            "{delegation_rows} delegation rows read for a page of {limit}"
        );
        assert!(
            statements.iter().all(|(sql, _)| {
                !sql.contains("\"delegatee\" IN") && !sql.contains("\"delegatee\" =")
            }),
            "no account-wide delegator-or-delegatee load"
        );

        let cursor = DelegationQuery::default().encode_issued_cursor(issuer, mine[40]);
        let after = DelegationQuery {
            cursor: Some(cursor),
            ..issued_query(limit, None)
        };
        let decoded = after.decoded_issued_cursor(issuer).unwrap();
        for after_id in [None, decoded] {
            let mut statement =
                issued_delegation_select(issuer, after_id, limit as u64).build(DbBackend::Sqlite);
            statement.sql = format!("EXPLAIN QUERY PLAN {}", statement.sql);
            let plan = db
                .conn
                .query_all(statement)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.try_get::<String>("", "detail").unwrap())
                .collect::<Vec<_>>();
            assert!(
                plan.iter()
                    .any(|line| line.contains("idx_delegation_delegator")
                        && line.contains("delegator=?")),
                "must seek the delegator index: {plan:?}"
            );
            assert!(
                plan.iter().all(|line| !line.contains("TEMP B-TREE")),
                "must not sort: {plan:?}"
            );
        }
    }

    #[tokio::test]
    async fn issued_cursor_is_bound_to_invoker_and_filters_and_never_looked_up() {
        let db = get_db().await.unwrap();
        let a = "did:key:tc2132-issuer-a";
        let b = "did:key:tc2132-issuer-b";
        let mine = seed_issued(&db.conn, a, 5).await;
        let theirs = seed_issued(&db.conn, b, 5).await;

        let first = issued_delegations_page(&db.conn, a, &issued_query(2, None))
            .await
            .unwrap();
        let cursor = first.next_cursor.unwrap();
        let b_first = issued_delegations_page(&db.conn, b, &issued_query(2, None))
            .await
            .unwrap();
        let b_cursor = b_first.next_cursor.unwrap();

        let invalid = |result: Result<DelegationQueryPage, AccountDelegationQueryError>| {
            matches!(result, Err(AccountDelegationQueryError::InvalidCursor))
        };
        // Another invoker's cursor, another filter's cursor, the legacy CID
        // cursor and plain garbage are the same error.
        for bad in [
            b_cursor,
            DelegationQuery::encode_cursor(&theirs[0].to_cid(0x55).to_string()),
            DelegationQuery::encode_cursor("garbage"),
        ] {
            assert!(invalid(
                issued_delegations_page(&db.conn, a, &issued_query(2, Some(bad))).await
            ));
        }
        let other_filter = DelegationQuery {
            status: Some(DelegationQueryStatus::Active),
            ..issued_query(2, Some(cursor.clone()))
        };
        assert!(invalid(
            issued_delegations_page(&db.conn, a, &other_filter).await
        ));
        let other_space = DelegationQuery {
            space: Some("files".to_string()),
            ..issued_query(2, Some(cursor.clone()))
        };
        assert!(invalid(
            issued_delegations_page(&db.conn, a, &other_space).await
        ));

        // Same invoker and filter: continues after the last scanned row.
        let second = issued_delegations_page(&db.conn, a, &issued_query(2, Some(cursor)))
            .await
            .unwrap();
        assert_eq!(
            second
                .items
                .iter()
                .map(|i| i.cid.clone())
                .collect::<Vec<_>>(),
            cids(&mine[2..4])
        );

        // A well-formed key is only a position among the invoker's rows: a key
        // that is another issuer's row, or no row at all, never changes the
        // kind of answer (no existence oracle).
        let template = DelegationQuery::default();
        for key in [theirs[0], crate::hash::hash(b"tc2132-no-such-row")] {
            let query = issued_query(2, Some(template.encode_issued_cursor(a, key)));
            let page = issued_delegations_page(&db.conn, a, &query).await.unwrap();
            assert!(page.items.iter().all(|item| item.delegator_did == a
                && mine
                    .iter()
                    .any(|id| id.to_cid(0x55).to_string() == item.cid)));
        }
    }

    /// A page of three issuer rows, the first of which has `ancestors` linked
    /// as a chain (`parents` = a chain, one level per ancestor) or, when
    /// `wide`, as that many direct parents.
    async fn issued_page_with_ancestors(
        ancestors: usize,
        wide: bool,
    ) -> (
        Vec<Hash>,
        Result<DelegationQueryPage, AccountDelegationQueryError>,
    ) {
        use sea_orm::ActiveValue::Set;

        let db = get_db().await.unwrap();
        let issuer = "did:key:tc2132-issuer-a";
        let mine = seed_issued(&db.conn, issuer, 3).await;
        let chain = seed_issued(&db.conn, "did:key:tc2132-ancestors", ancestors).await;
        let mut links = Vec::new();
        for (index, ancestor) in chain.iter().enumerate() {
            let child = if wide || index == 0 {
                mine[0]
            } else {
                chain[index - 1]
            };
            links.push((*ancestor, child));
        }
        for chunk in links.chunks(500) {
            parent_delegations::Entity::insert_many(chunk.iter().map(|(parent, child)| {
                parent_delegations::ActiveModel {
                    parent: Set(*parent),
                    child: Set(*child),
                }
            }))
            .exec(&db.conn)
            .await
            .unwrap();
        }
        let page = issued_delegations_page(&db.conn, issuer, &issued_query(10, None)).await;
        (mine, page)
    }

    /// The ancestor walk allows 64 levels: the row plus 63 ancestors passes,
    /// one more fails the whole page (no partial page), as on the account path.
    #[tokio::test]
    async fn issued_page_fails_whole_when_an_ancestor_chain_exceeds_the_depth_cap() {
        let (mine, page) = issued_page_with_ancestors(63, false).await;
        let page = page.expect("a chain at the cap passes");
        assert_eq!(page.items.len(), 3);
        assert_eq!(page.items[0].cid, mine[0].to_cid(0x55).to_string());
        assert_eq!(page.items[0].parents.len(), 1);

        let (_, page) = issued_page_with_ancestors(64, false).await;
        assert!(
            matches!(&page, Err(AccountDelegationQueryError::Db(DbErr::Custom(reason)))
                if reason == "account-ancestor-graph-depth-limit-exceeded"),
            "{page:?}"
        );
    }

    /// The ancestor graph allows 4096 nodes including the page's rows.
    #[tokio::test]
    async fn issued_page_fails_whole_when_the_ancestor_graph_exceeds_the_node_cap() {
        // 3 page rows + 4093 parents = 4096 nodes.
        let (_, page) = issued_page_with_ancestors(4093, true).await;
        assert_eq!(page.expect("a graph at the cap passes").items.len(), 3);

        let (_, page) = issued_page_with_ancestors(4094, true).await;
        assert!(
            matches!(&page, Err(AccountDelegationQueryError::Db(DbErr::Custom(reason)))
                if reason == "account-ancestor-graph-node-limit-exceeded"),
            "{page:?}"
        );
    }

    #[tokio::test]
    async fn issued_page_lists_a_did_pkh_issuers_own_rows() {
        let db = get_db().await.unwrap();
        let pkh = "did:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
        let mine = seed_issued(&db.conn, pkh, 4).await;
        seed_issued(&db.conn, "did:key:tc2132-issuer-b", 4).await;
        let page = issued_delegations_page(&db.conn, pkh, &issued_query(10, None))
            .await
            .unwrap();
        assert_eq!(
            page.items.iter().map(|i| i.cid.clone()).collect::<Vec<_>>(),
            cids(&mine)
        );
    }

    #[test]
    fn issued_principal_accepts_a_did_pkh_invoker_for_its_own_did_only() {
        let capability = |did: &str| crate::util::Capability {
            resource: Resource::TinyCloud(
                SpaceId::new(did.parse::<DIDBuf>().unwrap(), "default".parse().unwrap())
                    .unwrap()
                    .to_resource("delegation".parse().unwrap(), None, None, None),
            ),
            ability: "tinycloud.delegation/list".to_string().try_into().unwrap(),
            caveats: Default::default(),
        };
        let lower = "did:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
        let checksum = "did:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
        let other = "did:pkh:eip155:1:0x70997970c51812dc3a010c7d01b50e0d17dc79c8";

        // The address spelling does not matter; the result is the canonical
        // (checksummed) form that delegations store as their delegator.
        for resource_did in [lower, checksum] {
            assert_eq!(
                issued_principal(&[capability(resource_did)], &format!("{lower}#x"), false),
                Some(checksum.to_string())
            );
        }
        assert_eq!(issued_principal(&[capability(other)], lower, false), None);
        assert_eq!(issued_principal(&[capability(lower)], other, false), None);
        // A proof, or a second capability, is refused even for the own DID.
        assert_eq!(issued_principal(&[capability(lower)], lower, true), None);
        assert_eq!(
            issued_principal(&[capability(lower), capability(lower)], lower, false),
            None
        );
        assert_eq!(issued_principal(&[], lower, false), None);
    }

    #[tokio::test]
    async fn sqlite_account_cursor_index_migration_recovers_after_index_drop() {
        use sea_orm_migration::{MigrationTrait, SchemaManager};

        async fn index_columns(db: &sea_orm::DatabaseConnection) -> Vec<String> {
            db.query_all(Statement::from_string(
                DbBackend::Sqlite,
                "PRAGMA index_info('idx_delegation_delegator')".to_string(),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "name").unwrap())
            .collect()
        }

        let db = get_db().await.unwrap();
        let migration = crate::migrations::m20261015_000000_delegation_cursor_index::Migration;
        let manager = SchemaManager::new(&db.conn);
        db.conn
            .execute(Statement::from_string(
                DbBackend::Sqlite,
                "DROP INDEX idx_delegation_delegator".to_string(),
            ))
            .await
            .unwrap();
        migration.up(&manager).await.unwrap();
        assert_eq!(index_columns(&db.conn).await, ["delegator", "id"]);

        db.conn
            .execute(Statement::from_string(
                DbBackend::Sqlite,
                "DROP INDEX idx_delegation_delegator".to_string(),
            ))
            .await
            .unwrap();
        migration.down(&manager).await.unwrap();
        assert_eq!(index_columns(&db.conn).await, ["delegator"]);
    }

    #[tokio::test]
    async fn postgres_account_session_discovery_paginates_ability_fanout() {
        use sea_orm::ActiveValue::Set;

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_session_discovery_paginates_ability_fanout",
        )
        .await
        else {
            return;
        };
        let conn = &schema.conn;
        let principal = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let principal_suffix = principal.strip_prefix("did:").unwrap();
        let mut actors = vec![test_actor(principal)];
        let mut delegations = Vec::new();
        let mut ability_rows = Vec::new();

        for sign_in in 0..35 {
            let session = format!("did:key:tc1195-pg-session-{sign_in:02}");
            actors.push(test_actor(&session));
            for delegation_index in 0..15 {
                let id = crate::hash::hash(
                    format!("tc1195-pg-signin-{sign_in}-{delegation_index}").as_bytes(),
                );
                let delegatee = if delegation_index == 0 {
                    session.clone()
                } else {
                    let recipient =
                        format!("did:key:tc1195-pg-recipient-{sign_in}-{delegation_index}");
                    actors.push(test_actor(&recipient));
                    recipient
                };
                delegations.push(delegation::ActiveModel {
                    id: Set(id),
                    delegator: Set(principal.to_string()),
                    delegatee: Set(delegatee),
                    expiry: Set(None),
                    issued_at: Set(None),
                    not_before: Set(None),
                    facts: Set(None),
                    serialization: Set(id.as_ref().to_vec()),
                    serialization_format: Set(0),
                    first_seen_at: Default::default(),
                });
                for ability_index in 0..6 {
                    let (resource, ability) = if delegation_index == 0 && ability_index == 0 {
                        (
                            format!("tinycloud:{principal_suffix}:default/delegation"),
                            "tinycloud.delegation/list",
                        )
                    } else {
                        (
                            format!(
                                "tinycloud:{principal_suffix}:default/kv/key-{sign_in}-{delegation_index}-{ability_index}"
                            ),
                            "tinycloud.kv/get",
                        )
                    };
                    ability_rows.push(abilities::ActiveModel {
                        resource: Set(resource.parse().unwrap()),
                        ability: Set(ability.to_string().try_into().unwrap()),
                        delegation: Set(id),
                        caveats: Set(Default::default()),
                    });
                }
            }
        }
        let later_session = "did:key:tc1195-pg-session-after-page";
        actors.push(test_actor(later_session));
        let later_id = maximum_test_hash();
        delegations.push(delegation::ActiveModel {
            id: Set(later_id),
            delegator: Set(principal.to_string()),
            delegatee: Set(later_session.to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(later_id.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        });
        ability_rows.push(abilities::ActiveModel {
            resource: Set(format!("tinycloud:{principal_suffix}:default/delegation")
                .parse()
                .unwrap()),
            ability: Set("tinycloud.delegation/list".to_string().try_into().unwrap()),
            delegation: Set(later_id),
            caveats: Set(Default::default()),
        });
        actor::Entity::insert_many(actors).exec(conn).await.unwrap();
        delegation::Entity::insert_many(delegations)
            .exec(conn)
            .await
            .unwrap();
        abilities::Entity::insert_many(ability_rows)
            .exec(conn)
            .await
            .unwrap();

        let page_boundary = delegation::Entity::find()
            .filter(delegation::Column::Delegator.eq(principal))
            .order_by_asc(delegation::Column::Id)
            .limit(ACCOUNT_SESSION_DELEGATION_PAGE_SIZE)
            .all(conn)
            .await
            .unwrap()
            .last()
            .unwrap()
            .id;
        assert!(
            later_id > page_boundary,
            "the control grant is after page one"
        );
        let discovered = account_session_dids(conn, principal).await.unwrap();
        assert_eq!(discovered.len(), 37);
        assert!(discovered.contains(later_session));
        for sign_in in 0..35 {
            assert!(
                discovered.contains(&format!("did:key:tc1195-pg-session-{sign_in:02}")),
                "PostgreSQL omitted session {sign_in}"
            );
        }
    }

    #[tokio::test]
    async fn postgres_account_query_pages_match_reference_for_all_directions_and_filters() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_pages_match_reference_for_all_directions_and_filters",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let principal = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let sessions = (0..5)
            .map(|n| format!("did:key:tc4491-session-{n}"))
            .collect::<Vec<_>>();
        let other = "did:key:tc4491-other";
        let recipient = "did:key:tc2132-recipient";
        let ids = seed_issued(db, principal, 300).await;
        for did in sessions.iter().map(String::as_str).chain([other]) {
            actor::ActiveModel {
                id: Set(did.to_string()),
            }
            .insert(db)
            .await
            .unwrap();
        }
        let now = OffsetDateTime::now_utc();
        let mut extra = Vec::new();
        let mut controls = Vec::new();
        for (n, session) in sessions.iter().enumerate() {
            let control = crate::hash::hash(format!("tc4491-control-{n}").as_bytes());
            controls.push(control);
            extra.push((control, principal.to_string(), session.clone()));
            extra.push((
                crate::hash::hash(format!("tc4491-session-grant-{n}").as_bytes()),
                session.clone(),
                recipient.to_string(),
            ));
        }
        extra.push((
            crate::hash::hash(b"tc4491-received"),
            other.to_string(),
            principal.to_string(),
        ));
        let extra = extra
            .into_iter()
            .map(|(id, delegator, delegatee)| delegation::ActiveModel {
                id: Set(id),
                delegator: Set(delegator),
                delegatee: Set(delegatee),
                expiry: Set(Some(now + time::Duration::hours(1))),
                issued_at: Set(Some(now)),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            })
            .collect::<Vec<_>>();
        delegation::Entity::insert_many(extra)
            .exec(db)
            .await
            .unwrap();
        let resource =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default/delegation";
        abilities::Entity::insert_many(controls.iter().map(|id| abilities::ActiveModel {
            resource: Set(resource.parse().unwrap()),
            ability: Set("tinycloud.delegation/list".to_string().try_into().unwrap()),
            delegation: Set(*id),
            caveats: Set(Default::default()),
        }))
        .exec(db)
        .await
        .unwrap();
        parent_delegations::Entity::insert_many(ids[..11].windows(2).map(|link| {
            parent_delegations::ActiveModel {
                parent: Set(link[0]),
                child: Set(link[1]),
            }
        }))
        .exec(db)
        .await
        .unwrap();
        for (id, expiry, not_before) in [
            (ids[20], Some(now - time::Duration::hours(1)), None),
            (
                ids[21],
                Some(now + time::Duration::hours(2)),
                Some(now + time::Duration::hours(1)),
            ),
        ] {
            delegation::ActiveModel {
                id: Set(id),
                expiry: Set(expiry),
                not_before: Set(not_before),
                ..Default::default()
            }
            .update(db)
            .await
            .unwrap();
        }
        for id in &ids[50..58] {
            delegation::ActiveModel {
                id: Set(*id),
                issued_at: Set(None),
                ..Default::default()
            }
            .update(db)
            .await
            .unwrap();
        }
        for id in [ids[0], ids[30]] {
            revocation::ActiveModel {
                id: Set(crate::hash::hash(
                    format!("tc4491-revocation-{id:?}").as_bytes(),
                )),
                revoker: Set(principal.to_string()),
                revoked: Set(id),
                serialization: Set(id.as_ref().to_vec()),
                revoked_at: Set(Some(now)),
            }
            .insert(db)
            .await
            .unwrap();
        }
        abilities::ActiveModel {
            resource: Set(
                "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:other/kv/docs"
                    .parse()
                    .unwrap(),
            ),
            ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
            delegation: Set(ids[40]),
            caveats: Set(Default::default()),
        }
        .insert(db)
        .await
        .unwrap();
        // Without its renewal, this newest row is expired. The first page
        // must report it active after verifying the signed stamp.
        delegation::ActiveModel {
            id: Set(ids[40]),
            expiry: Set(Some(now - time::Duration::minutes(5))),
            issued_at: Set(Some(now + time::Duration::minutes(10))),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        let renewal_identity = crate::renewal::RenewalNodeIdentity {
            stable_node_did: "did:key:tc4491-node".to_string(),
            renewer_did: "did:key:tc4491-renewer".to_string(),
            epoch: 1,
        };
        let lease = crate::hash::hash(b"tc4491-lease");
        let signer = crate::renewal::RenewalSigner::from_seed(
            [9u8; 32],
            renewal_identity.stable_node_did.clone(),
            renewal_identity.epoch,
        );
        let renewal_end = OffsetDateTime::from_unix_timestamp(now.unix_timestamp() + 1800).unwrap();
        let renewal_end_text = renewal_end.format(&Rfc3339).unwrap();
        let original_cid = ids[40].to_cid(0x55).to_string();
        let lease_cid = lease.to_cid(0x55).to_string();
        let (signed_bytes, signature, _) = signer
            .sign_stamp(&original_cid, &lease_cid, 1, &lease_cid, &renewal_end_text)
            .unwrap();
        let stamp = crate::hash::hash(&signed_bytes);
        db.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$1,FALSE)",
            [Vec::<u8>::from(ids[40]).into()],
        ))
        .await
        .unwrap();
        db.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) SELECT id,$2,'active',1,$3,$4,1,now() + interval '2 hours',expiry,3600,$5 FROM delegation WHERE id=$1",
            [
                Vec::<u8>::from(ids[40]).into(),
                Vec::<u8>::from(lease).into(),
                principal.to_string().into(),
                renewal_identity.renewer_did.clone().into(),
                signer.public_key().to_vec().into(),
            ],
        ))
        .await
        .unwrap();
        db.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) VALUES ($1,$2,$3,1,$3,1,$4::timestamptz,$5,$6,$7)",
            [
                Vec::<u8>::from(stamp).into(),
                Vec::<u8>::from(ids[40]).into(),
                Vec::<u8>::from(lease).into(),
                renewal_end_text.into(),
                signed_bytes.clone().into(),
                signature.into(),
                crate::hash::hash(&signed_bytes).as_ref().to_vec().into(),
            ],
        ))
        .await
        .unwrap();
        let actors = account_session_dids(db, principal).await.unwrap();
        assert_eq!(
            actors,
            account_session_dids_legacy(db, principal).await.unwrap()
        );
        assert_eq!(actors.len(), 6);
        let query = DelegationQuery {
            limit: Some(7),
            ..Default::default()
        };
        let reference = RecordingConn::new(db);
        let old_dids = account_session_dids_legacy(&reference, principal)
            .await
            .unwrap();
        let old_page = query_account_delegations_reference(
            &reference,
            &old_dids,
            &query,
            now,
            Some(&renewal_identity),
        )
        .await
        .unwrap();
        let old_log = reference.statements().await;
        let bounded = RecordingConn::new(db);
        let new_dids = account_session_dids(&bounded, principal).await.unwrap();
        let new_page = account_delegations_page_with_renewal(
            &bounded,
            &new_dids,
            &query,
            now,
            Some(&renewal_identity),
        )
        .await
        .unwrap();
        let new_log = bounded.statements().await;
        assert_eq!(new_page.items[0].cid, original_cid);
        assert_eq!(new_page.items[0].status, "active");
        assert_eq!(
            account_delegations_page_with_renewal(db, &actors, &query, now, None)
                .await
                .unwrap()
                .items[0]
                .status,
            "expired"
        );
        assert_eq!(
            serde_json::to_value(old_page).unwrap(),
            serde_json::to_value(new_page).unwrap()
        );
        println!(
            "TC-4491 300 delegations, 5 sessions, 10-depth chain: old statements/rows = {}/{}, new = {}/{}",
            old_log.len(),
            old_log.iter().map(|(_, n)| n).sum::<usize>(),
            new_log.len(),
            new_log.iter().map(|(_, n)| n).sum::<usize>()
        );
        for direction in [
            DelegationQueryDirection::All,
            DelegationQueryDirection::Granted,
            DelegationQueryDirection::Received,
        ] {
            for status in [
                None,
                Some(DelegationQueryStatus::Active),
                Some(DelegationQueryStatus::Expired),
                Some(DelegationQueryStatus::Pending),
                Some(DelegationQueryStatus::Revoked),
                Some(DelegationQueryStatus::AncestorRevoked),
            ] {
                for space in [
                    None,
                    Some("files".to_string()),
                    Some("other".to_string()),
                    Some("missing".to_string()),
                ] {
                    for limit in [1, 2, 7, 50, 100] {
                        if status.is_some() && (limit != 7 || space.as_deref() == Some("missing")) {
                            continue;
                        }
                        let mut cursor = None;
                        loop {
                            let query = DelegationQuery {
                                direction,
                                status,
                                space: space.clone(),
                                limit: Some(limit),
                                cursor: cursor.clone(),
                            };
                            let expected =
                                query_account_delegations_reference(db, &actors, &query, now, None)
                                    .await
                                    .unwrap();
                            let actual = account_delegations_page_with_renewal(
                                db, &actors, &query, now, None,
                            )
                            .await
                            .unwrap();
                            assert_eq!(
                                serde_json::to_value(&actual).unwrap(),
                                serde_json::to_value(&expected).unwrap(),
                                "{direction:?}, {status:?}, {space:?}, limit={limit}, cursor={cursor:?}"
                            );
                            cursor = expected.next_cursor;
                            // Exercise every combination's first page, then walk
                            // complete listings for each direction at limit seven.
                            if status.is_some() || space.is_some() || limit != 7 {
                                break;
                            }
                            if cursor.is_none() {
                                break;
                            }
                        }
                    }
                }
            }
        }
        for query in [
            DelegationQuery {
                cursor: Some("!".to_string()),
                ..Default::default()
            },
            DelegationQuery {
                cursor: Some(DelegationQuery::encode_cursor(
                    &crate::hash::hash(b"tc4491-missing")
                        .to_cid(0x55)
                        .to_string(),
                )),
                ..Default::default()
            },
            DelegationQuery {
                status: Some(DelegationQueryStatus::Active),
                cursor: Some(DelegationQuery::encode_cursor(
                    &ids[20].to_cid(0x55).to_string(),
                )),
                ..Default::default()
            },
            DelegationQuery {
                direction: DelegationQueryDirection::Received,
                cursor: Some(DelegationQuery::encode_cursor(
                    &ids[40].to_cid(0x55).to_string(),
                )),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                query_account_delegations_reference(db, &actors, &query, now, None).await,
                Err(AccountDelegationQueryError::Unauthorized)
            ));
            assert!(matches!(
                account_delegations_page_with_renewal(db, &actors, &query, now, None).await,
                Err(AccountDelegationQueryError::Unauthorized)
            ));
        }
        assert_eq!(ids.len(), 300);
    }
    #[tokio::test]
    async fn postgres_account_query_page_reads_are_independent_of_account_size() {
        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_page_reads_are_independent_of_account_size",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let mut counts = Vec::new();
        for (label, size) in [("small", 50), ("large", 600)] {
            let principal = format!("did:key:tc4491-{label}");
            seed_issued(db, &principal, size).await;
            let query = DelegationQuery {
                limit: Some(7),
                ..Default::default()
            };
            let now = OffsetDateTime::now_utc();
            let old = RecordingConn::new(db);
            let actors = account_session_dids_legacy(&old, &principal).await.unwrap();
            let expected = query_account_delegations_reference(&old, &actors, &query, now, None)
                .await
                .unwrap();
            let old_log = old.statements().await;
            let new = RecordingConn::new(db);
            let actors = account_session_dids(&new, &principal).await.unwrap();
            let actual = account_delegations_page_with_renewal(&new, &actors, &query, now, None)
                .await
                .unwrap();
            let new_log = new.statements().await;
            assert_eq!(
                serde_json::to_value(actual).unwrap(),
                serde_json::to_value(expected).unwrap()
            );
            let candidate_scans = new_log
                .iter()
                .filter(|(sql, _)| {
                    sql.contains(
                        "SELECT \"delegation\".\"id\", \"delegation\".\"issued_at\", \
                         \"delegation\".\"delegator\", \"delegation\".\"delegatee\"",
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(candidate_scans.len(), 1, "one narrow account scan");
            assert_eq!(candidate_scans[0].1, size, "all light candidates are read");
            let old_rows: usize = old_log.iter().map(|(_, rows)| rows).sum();
            let new_rows: usize = new_log.iter().map(|(_, rows)| rows).sum();
            let heavy_rows = new_rows - candidate_scans[0].1;
            assert!(
                heavy_rows <= 50,
                "{size} delegations: {heavy_rows} non-candidate rows over {} statements",
                new_log.len()
            );
            counts.push((old_log.len(), new_log.len(), old_rows, new_rows, heavy_rows));
        }
        assert_eq!(
            counts[0].1, counts[1].1,
            "new statement count must not grow with the account"
        );
        assert_eq!(
            counts[0].4, counts[1].4,
            "non-candidate rows must not grow with the account"
        );
        println!("TC-4491 statement/row counts at 50 and 600 delegations: {counts:?}");
    }
    #[tokio::test]
    async fn postgres_account_query_sparse_filter_statement_growth_is_bounded() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_sparse_filter_statement_growth_is_bounded",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let mut counts = Vec::new();
        for size in [600, 5000] {
            let principal = format!("did:key:tc4491-geometric-{size}");
            let ids = seed_issued(db, &principal, size).await;
            let last = ids
                .iter()
                .copied()
                .max_by_key(|id| id.to_cid(0x55).to_string())
                .unwrap();
            let now = OffsetDateTime::now_utc();
            revocation::ActiveModel {
                id: Set(crate::hash::hash(
                    format!("tc4491-sparse-{size}").as_bytes(),
                )),
                revoker: Set(principal.clone()),
                revoked: Set(last),
                serialization: Set(last.as_ref().to_vec()),
                revoked_at: Set(Some(now)),
            }
            .insert(db)
            .await
            .unwrap();
            abilities::ActiveModel {
                resource: Set(
                    "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:other/kv/docs"
                        .parse()
                        .unwrap(),
                ),
                ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
                delegation: Set(last),
                caveats: Set(Default::default()),
            }
            .insert(db)
            .await
            .unwrap();
            let actors = HashSet::from([principal.clone()]);
            let query = DelegationQuery {
                status: Some(DelegationQueryStatus::Revoked),
                space: Some("other".to_string()),
                limit: Some(1),
                ..Default::default()
            };
            let recording = RecordingConn::new(db);
            let page =
                account_delegations_page_with_renewal(&recording, &actors, &query, now, None)
                    .await
                    .unwrap();
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].cid, last.to_cid(0x55).to_string());
            assert!(page.next_cursor.is_none());
            let log = recording.statements().await;
            let light_rows = log
                .iter()
                .filter(|(sql, _)| {
                    sql.contains(
                        "SELECT \"delegation\".\"id\", \"delegation\".\"issued_at\", \
                         \"delegation\".\"delegator\", \"delegation\".\"delegatee\"",
                    )
                })
                .map(|(_, rows)| *rows)
                .collect::<Vec<_>>();
            assert_eq!(light_rows, vec![size]);
            let heavy_rows = log.iter().map(|(_, rows)| rows).sum::<usize>() - size;
            let hydrate_queries = log
                .iter()
                .filter(|(sql, _)| {
                    sql.contains("FROM \"delegation\"") && sql.contains("\"delegation\".\"id\" IN")
                })
                .count();
            assert_eq!(hydrate_queries % 2, 0);
            let batches = hydrate_queries / 2;
            assert!(
                log.len() <= 8 * batches + 2,
                "constant statements per batch"
            );
            counts.push((size, log.len(), size, heavy_rows, batches));
        }
        println!("TC-4491 sparse status+space statements/light/heavy/batches: {counts:?}");
        for (size, statements, _, _, _) in counts {
            let doublings = (usize::BITS - (size.div_ceil(50) - 1).leading_zeros()) as usize;
            let bound = 8 * (1 + doublings + size.div_ceil(1000));
            assert!(
                statements <= bound,
                "{size} delegations required {statements} statements; bound {bound}"
            );
        }
    }

    #[tokio::test]
    async fn postgres_account_query_sparse_status_scans_geometric_batches() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_sparse_status_scans_fixed_batches",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let principal = "did:key:tc4491-sparse-status";
        let ids = seed_issued(db, principal, 120).await;
        let last = ids
            .iter()
            .copied()
            .max_by_key(|id| id.to_cid(0x55).to_string())
            .unwrap();
        revocation::ActiveModel {
            id: Set(crate::hash::hash(b"tc4491-last-revocation")),
            revoker: Set(principal.to_string()),
            revoked: Set(last),
            serialization: Set(last.as_ref().to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(db)
        .await
        .unwrap();
        let actors = HashSet::from([principal.to_string()]);
        let query = DelegationQuery {
            status: Some(DelegationQueryStatus::Revoked),
            limit: Some(1),
            ..Default::default()
        };
        let now = OffsetDateTime::now_utc();
        let expected = query_account_delegations_reference(db, &actors, &query, now, None)
            .await
            .unwrap();
        let recording = RecordingConn::new(db);
        let actual = account_delegations_page_with_renewal(&recording, &actors, &query, now, None)
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        let statements = recording.statements().await;
        let candidate_scan = statements
            .iter()
            .filter(|(sql, _)| {
                sql.contains(
                    "SELECT \"delegation\".\"id\", \"delegation\".\"issued_at\", \
                     \"delegation\".\"delegator\", \"delegation\".\"delegatee\"",
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(candidate_scan.len(), 1);
        assert_eq!(candidate_scan[0].1, 120);
        let hydrated_batches = statements
            .iter()
            .filter(|(sql, _)| {
                sql.contains("FROM \"delegation\"") && sql.contains("\"delegation\".\"id\" IN")
            })
            .map(|(_, rows)| *rows)
            .collect::<Vec<_>>();
        assert_eq!(hydrated_batches.first(), Some(&50));
        assert!(hydrated_batches.iter().all(|rows| *rows <= 1000));
    }
    #[tokio::test]
    async fn account_query_two_phase_matches_reference_on_sqlite() {
        let db = get_db().await.unwrap();
        let principal = "did:key:tc4491-sqlite-two-phase";
        seed_issued(&db.conn, principal, 12).await;
        let actors = HashSet::from([principal.to_string()]);
        let now = OffsetDateTime::now_utc();
        let mut cursor = None;
        let mut seen = Vec::new();
        for _ in 0..7 {
            let query = DelegationQuery {
                limit: Some(2),
                cursor,
                ..Default::default()
            };
            let expected =
                query_account_delegations_reference(&db.conn, &actors, &query, now, None)
                    .await
                    .unwrap();
            let actual =
                account_delegations_page_with_renewal(&db.conn, &actors, &query, now, None)
                    .await
                    .unwrap();
            assert_eq!(
                serde_json::to_value(&actual).unwrap(),
                serde_json::to_value(expected).unwrap()
            );
            seen.extend(actual.items.iter().map(|record| record.cid.clone()));
            cursor = actual.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen.len(), 12);
        assert!(cursor.is_none());
    }
    #[tokio::test]
    async fn account_query_sqlite_off_page_revoked_ancestor_and_filtered_walk() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let db = get_db().await.unwrap();
        let principal = "did:key:tc4491-sqlite-off-page";
        let ids = seed_issued(&db.conn, principal, 70).await;
        let now = OffsetDateTime::now_utc();
        for (index, id) in ids[..4].iter().enumerate() {
            delegation::ActiveModel {
                id: Set(*id),
                issued_at: Set(Some(if index == 3 {
                    now + time::Duration::hours(1)
                } else {
                    now - time::Duration::hours(1)
                })),
                ..Default::default()
            }
            .update(&db.conn)
            .await
            .unwrap();
        }
        parent_delegations::Entity::insert_many(ids[..4].windows(2).map(|pair| {
            parent_delegations::ActiveModel {
                parent: Set(pair[0]),
                child: Set(pair[1]),
            }
        }))
        .exec(&db.conn)
        .await
        .unwrap();
        revocation::ActiveModel {
            id: Set(crate::hash::hash(b"tc4491-sqlite-ancestor-revocation")),
            revoker: Set(principal.to_string()),
            revoked: Set(ids[0]),
            serialization: Set(ids[0].as_ref().to_vec()),
            revoked_at: Set(Some(now)),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        for id in std::iter::once(&ids[3]).chain(ids[10..].iter().step_by(10)) {
            abilities::ActiveModel {
                resource: Set(
                    "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:other/kv/docs"
                        .parse()
                        .unwrap(),
                ),
                ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
                delegation: Set(*id),
                caveats: Set(Default::default()),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        let actors = HashSet::from([principal.to_string()]);
        let query = DelegationQuery {
            limit: Some(2),
            ..Default::default()
        };
        let expected = query_account_delegations_reference(&db.conn, &actors, &query, now, None)
            .await
            .unwrap();
        let actual = account_delegations_page_with_renewal(&db.conn, &actors, &query, now, None)
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(&actual).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
        assert_eq!(actual.items[0].cid, ids[3].to_cid(0x55).to_string());
        assert_eq!(actual.items[0].status, "ancestor_revoked");
        assert_eq!(
            actual.items[0].revoked_ancestor_cid.as_deref(),
            Some(ids[0].to_cid(0x55).to_string().as_str())
        );
        assert!(actual.items[1].parents.is_empty());
        assert!(actual
            .items
            .iter()
            .all(|item| item.cid != ids[0].to_cid(0x55).to_string()));
        for (status, space, minimum_pages) in [
            (Some(DelegationQueryStatus::AncestorRevoked), None, 3),
            (None, Some("other".to_string()), 4),
            (
                Some(DelegationQueryStatus::AncestorRevoked),
                Some("other".to_string()),
                1,
            ),
        ] {
            let mut cursor = None;
            let mut pages = 0;
            let mut seen = HashSet::new();
            loop {
                let query = DelegationQuery {
                    status,
                    space: space.clone(),
                    limit: Some(1),
                    cursor: cursor.clone(),
                    ..Default::default()
                };
                let expected =
                    query_account_delegations_reference(&db.conn, &actors, &query, now, None)
                        .await
                        .unwrap();
                let actual =
                    account_delegations_page_with_renewal(&db.conn, &actors, &query, now, None)
                        .await
                        .unwrap();
                assert_eq!(
                    serde_json::to_value(&actual).unwrap(),
                    serde_json::to_value(&expected).unwrap(),
                    "status={status:?}, space={space:?}, cursor={cursor:?}"
                );
                for record in &actual.items {
                    assert!(seen.insert(record.cid.clone()));
                }
                cursor = actual.next_cursor;
                pages += 1;
                if cursor.is_none() {
                    break;
                }
                assert!(pages <= 70, "filtered cursor walk must terminate");
            }
            assert!(pages >= minimum_pages);
        }
    }

    #[tokio::test]
    async fn postgres_account_query_filtered_cursor_walk_matches_reference() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_filtered_cursor_walk_matches_reference",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let principal = "did:key:tc4491-filtered-walk";
        let ids = seed_issued(db, principal, 40).await;
        let now = OffsetDateTime::now_utc();
        for id in ids.iter().step_by(4) {
            abilities::ActiveModel {
                resource: Set("tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:other/kv/docs"
                    .parse()
                    .unwrap()),
                ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
                delegation: Set(*id),
                caveats: Set(Default::default()),
            }
            .insert(db)
            .await
            .unwrap();
        }
        for id in ids.iter().step_by(10) {
            revocation::ActiveModel {
                id: Set(crate::hash::hash(
                    format!("tc4491-filtered-{id:?}").as_bytes(),
                )),
                revoker: Set(principal.to_string()),
                revoked: Set(*id),
                serialization: Set(id.as_ref().to_vec()),
                revoked_at: Set(Some(now)),
            }
            .insert(db)
            .await
            .unwrap();
        }
        let actors = HashSet::from([principal.to_string()]);
        for status in [
            None,
            Some(DelegationQueryStatus::Active),
            Some(DelegationQueryStatus::Revoked),
        ] {
            for space in [None, Some("other".to_string())] {
                for limit in [1, 2, 7] {
                    let mut cursor = None;
                    let mut seen = HashSet::new();
                    for _ in 0..=40 {
                        let query = DelegationQuery {
                            status,
                            space: space.clone(),
                            limit: Some(limit),
                            cursor: cursor.clone(),
                            ..Default::default()
                        };
                        let old =
                            query_account_delegations_reference(db, &actors, &query, now, None)
                                .await
                                .unwrap();
                        let new =
                            account_delegations_page_with_renewal(db, &actors, &query, now, None)
                                .await
                                .unwrap();
                        assert_eq!(
                            serde_json::to_value(&new).unwrap(),
                            serde_json::to_value(&old).unwrap(),
                            "status={status:?}, space={space:?}, limit={limit}, cursor={cursor:?}"
                        );
                        for record in &new.items {
                            assert!(seen.insert(record.cid.clone()), "repeated page item");
                        }
                        cursor = new.next_cursor;
                        if cursor.is_none() {
                            break;
                        }
                    }
                    assert!(cursor.is_none(), "filtered listing did not terminate");
                }
            }
        }
    }
    #[tokio::test]
    async fn postgres_account_query_global_ancestor_node_limit_differs_from_page() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_global_ancestor_node_limit_differs_from_page",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let principal = "did:key:tc4491-limit-root";
        let ids = seed_issued(db, principal, MAX_ACCOUNT_ANCESTOR_NODES + 1).await;
        let outside = "did:key:tc4491-outside-ancestor";
        actor::ActiveModel {
            id: Set(outside.to_string()),
        }
        .insert(db)
        .await
        .unwrap();
        let parent = crate::hash::hash(b"tc4491-outside-ancestor");
        delegation::ActiveModel {
            id: Set(parent),
            delegator: Set(outside.to_string()),
            delegatee: Set("did:key:tc2132-recipient".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(parent.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(db)
        .await
        .unwrap();
        parent_delegations::ActiveModel {
            parent: Set(parent),
            child: Set(ids[0]),
        }
        .insert(db)
        .await
        .unwrap();
        let actors = HashSet::from([principal.to_string()]);
        let query = DelegationQuery {
            limit: Some(1),
            ..Default::default()
        };
        let now = OffsetDateTime::now_utc();
        let old = query_account_delegations_reference(db, &actors, &query, now, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &old,
                AccountDelegationQueryError::Db(DbErr::Custom(message))
                    if message == "account-ancestor-graph-node-limit-exceeded"
            ),
            "{old:?}"
        );
        let page = account_delegations_page_with_renewal(db, &actors, &query, now, None)
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.next_cursor.is_some());
    }

    #[tokio::test]
    async fn postgres_account_query_unrelated_overdepth_graph_does_not_fail_page() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_unrelated_overdepth_graph_does_not_fail_page",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let principal = "did:key:tc4491-unrelated-depth";
        let ids = seed_issued(db, principal, 10).await;
        let last = ids
            .iter()
            .copied()
            .max_by_key(|id| id.to_cid(0x55).to_string())
            .unwrap();
        let outside = "did:key:tc4491-outside-depth";
        actor::ActiveModel {
            id: Set(outside.to_string()),
        }
        .insert(db)
        .await
        .unwrap();
        let hidden = (0..=revocation::MAX_CHAIN_TRAVERSAL_NODES)
            .map(|n| crate::hash::hash(format!("tc4491-hidden-depth-{n}").as_bytes()))
            .collect::<Vec<_>>();
        delegation::Entity::insert_many(hidden.iter().map(|id| delegation::ActiveModel {
            id: Set(*id),
            delegator: Set(outside.to_string()),
            delegatee: Set("did:key:tc2132-recipient".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(id.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }))
        .exec(db)
        .await
        .unwrap();
        parent_delegations::Entity::insert_many(
            std::iter::once((last, hidden[0]))
                .chain(hidden.windows(2).map(|pair| (pair[0], pair[1])))
                .map(|(child, parent)| parent_delegations::ActiveModel {
                    parent: Set(parent),
                    child: Set(child),
                }),
        )
        .exec(db)
        .await
        .unwrap();
        let actors = HashSet::from([principal.to_string()]);
        let query = DelegationQuery {
            limit: Some(1),
            ..Default::default()
        };
        let now = OffsetDateTime::now_utc();
        let old = query_account_delegations_reference(db, &actors, &query, now, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &old,
                AccountDelegationQueryError::Db(DbErr::Custom(message))
                    if message == "account-ancestor-graph-depth-limit-exceeded"
            ),
            "{old:?}"
        );
        let page = account_delegations_page_with_renewal(db, &actors, &query, now, None)
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.next_cursor.is_some());
    }
    #[tokio::test]
    async fn postgres_account_query_sparse_deep_match_and_no_match_equal_reference() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_sparse_deep_match_and_no_match_equal_reference",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let principal = "did:key:tc4491-sparse-deep";
        let ids = seed_issued(db, principal, 120).await;
        let last = ids
            .iter()
            .copied()
            .max_by_key(|id| id.to_cid(0x55).to_string())
            .unwrap();
        let now = OffsetDateTime::now_utc();
        revocation::ActiveModel {
            id: Set(crate::hash::hash(b"tc4491-sparse-deep-revocation")),
            revoker: Set(principal.to_string()),
            revoked: Set(last),
            serialization: Set(last.as_ref().to_vec()),
            revoked_at: Set(Some(now)),
        }
        .insert(db)
        .await
        .unwrap();
        abilities::ActiveModel {
            resource: Set(
                "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:other/kv/docs"
                    .parse()
                    .unwrap(),
            ),
            ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
            delegation: Set(last),
            caveats: Set(Default::default()),
        }
        .insert(db)
        .await
        .unwrap();
        let actors = HashSet::from([principal.to_string()]);
        for (status, space, matches) in [
            (Some(DelegationQueryStatus::Revoked), Some("other"), 1),
            (
                Some(DelegationQueryStatus::AncestorRevoked),
                Some("other"),
                0,
            ),
            (None, Some("missing"), 0),
        ] {
            let query = DelegationQuery {
                status,
                space: space.map(str::to_string),
                limit: Some(1),
                ..Default::default()
            };
            let expected = query_account_delegations_reference(db, &actors, &query, now, None)
                .await
                .unwrap();
            let recording = RecordingConn::new(db);
            let actual =
                account_delegations_page_with_renewal(&recording, &actors, &query, now, None)
                    .await
                    .unwrap();
            assert_eq!(
                serde_json::to_value(&actual).unwrap(),
                serde_json::to_value(&expected).unwrap(),
                "status={status:?}, space={space:?}"
            );
            assert_eq!(actual.items.len(), matches);
            assert!(actual.next_cursor.is_none());
            if matches == 1 {
                assert_eq!(actual.items[0].cid, last.to_cid(0x55).to_string());
            }
            let hydrated_batches = recording
                .statements()
                .await
                .iter()
                .filter(|(sql, _)| {
                    sql.contains("FROM \"delegation\"") && sql.contains("\"delegation\".\"id\" IN")
                })
                .map(|(_, rows)| *rows)
                .collect::<Vec<_>>();
            assert!(
                hydrated_batches.contains(&70),
                "scan reached the final batch"
            );
            assert!(hydrated_batches.iter().all(|rows| *rows <= 1000));
        }
    }
    #[tokio::test]
    async fn postgres_account_query_page_ancestor_node_limit_is_preserved() {
        use sea_orm::ActiveValue::Set;

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_page_ancestor_node_limit_is_preserved",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let principal = "did:key:tc4491-page-ancestor-limit";
        let ids = seed_issued(db, principal, MAX_ACCOUNT_ANCESTOR_NODES + 1).await;
        let root = ids
            .iter()
            .copied()
            .min_by_key(|id| id.to_cid(0x55).to_string())
            .unwrap();
        let parents = ids.into_iter().filter(|id| *id != root).collect::<Vec<_>>();
        for chunk in parents.chunks(100) {
            parent_delegations::Entity::insert_many(chunk.iter().map(|parent| {
                parent_delegations::ActiveModel {
                    parent: Set(*parent),
                    child: Set(root),
                }
            }))
            .exec(db)
            .await
            .unwrap();
        }
        let actors = HashSet::from([principal.to_string()]);
        let query = DelegationQuery {
            limit: Some(1),
            ..Default::default()
        };
        let now = OffsetDateTime::now_utc();
        for result in [
            query_account_delegations_reference(db, &actors, &query, now, None).await,
            account_delegations_page_with_renewal(db, &actors, &query, now, None).await,
        ] {
            assert!(
                matches!(
                    &result,
                    Err(AccountDelegationQueryError::Db(DbErr::Custom(message)))
                        if message == "account-ancestor-graph-node-limit-exceeded"
                ),
                "page's own 4097-node ancestor closure must fail"
            );
        }
    }

    #[tokio::test]
    async fn postgres_account_query_deep_revoked_ancestor_on_mixed_page() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "postgres_account_query_deep_revoked_ancestor_on_mixed_page",
        )
        .await
        else {
            return;
        };
        let db = &schema.conn;
        let principal = "did:key:tc4491-root-one";
        let ids = seed_issued(db, principal, 3).await;
        let child = ids[0];
        let now = OffsetDateTime::now_utc();
        delegation::ActiveModel {
            id: Set(child),
            issued_at: Set(Some(now + time::Duration::minutes(1))),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
        let outside = "did:key:tc4491-deep-outside";
        actor::ActiveModel {
            id: Set(outside.to_string()),
        }
        .insert(db)
        .await
        .unwrap();
        let chain = (0..8)
            .map(|n| crate::hash::hash(format!("tc4491-deep-parent-{n}").as_bytes()))
            .collect::<Vec<_>>();
        delegation::Entity::insert_many(chain.iter().map(|id| delegation::ActiveModel {
            id: Set(*id),
            delegator: Set(outside.to_string()),
            delegatee: Set("did:key:tc2132-recipient".to_string()),
            expiry: Set(Some(now + time::Duration::hours(1))),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(id.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }))
        .exec(db)
        .await
        .unwrap();
        parent_delegations::Entity::insert_many(
            std::iter::once((child, chain[0]))
                .chain(chain.windows(2).map(|pair| (pair[0], pair[1])))
                .map(|(child, parent)| parent_delegations::ActiveModel {
                    parent: Set(parent),
                    child: Set(child),
                }),
        )
        .exec(db)
        .await
        .unwrap();
        revocation::ActiveModel {
            id: Set(crate::hash::hash(b"tc4491-deep-revoked-ancestor")),
            revoker: Set(outside.to_string()),
            revoked: Set(chain[6]),
            serialization: Set(chain[6].as_ref().to_vec()),
            revoked_at: Set(Some(now)),
        }
        .insert(db)
        .await
        .unwrap();
        let actors = HashSet::from([principal.to_string()]);
        let query = DelegationQuery {
            limit: Some(2),
            ..Default::default()
        };
        let expected = query_account_delegations_reference(db, &actors, &query, now, None)
            .await
            .unwrap();
        let actual = account_delegations_page_with_renewal(db, &actors, &query, now, None)
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(&actual).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
        assert_eq!(actual.items[0].cid, child.to_cid(0x55).to_string());
        assert_eq!(actual.items[0].status, "ancestor_revoked");
        assert_eq!(
            actual.items[0].revoked_ancestor_cid.as_deref(),
            Some(chain[6].to_cid(0x55).to_string().as_str())
        );
        assert_eq!(actual.items[1].status, "active");
        assert!(actual.next_cursor.is_some());
    }

    #[tokio::test]
    async fn account_query_groups_resources_and_distinguishes_ancestor_revocation() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let db = get_db().await.unwrap();
        let owner = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let recipient = "did:pkh:eip155:1:0x0000000000000000000000000000000000000002";
        for actor_id in [owner, recipient] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        let parent_id = crate::hash::hash(b"history-parent");
        let child_id = crate::hash::hash(b"history-child");
        for id in [parent_id, child_id] {
            delegation::ActiveModel {
                id: Set(id),
                delegator: Set(owner.to_string()),
                delegatee: Set(recipient.to_string()),
                expiry: Set(Some(OffsetDateTime::now_utc() + time::Duration::hours(1))),
                issued_at: Set(Some(OffsetDateTime::now_utc())),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        parent_delegations::ActiveModel {
            parent: Set(parent_id),
            child: Set(child_id),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        for (resource, action) in [
            (
                "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:files/kv/docs",
                "tinycloud.kv/get",
            ),
            (
                "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:files/sql/main",
                "tinycloud.sql/read",
            ),
        ] {
            abilities::ActiveModel {
                resource: Set(resource.parse().unwrap()),
                ability: Set(action.to_string().try_into().unwrap()),
                delegation: Set(child_id),
                caveats: Set(Default::default()),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        revocation::ActiveModel {
            id: Set(crate::hash::hash(b"history-revocation")),
            revoker: Set(owner.to_string()),
            revoked: Set(parent_id),
            serialization: Set(b"history-revocation".to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        let state = load_account_ancestor_state(&db.conn, &[child_id])
            .await
            .unwrap();
        let child = state
            .lifecycle(child_id, OffsetDateTime::now_utc())
            .unwrap();
        assert_eq!(child.status, "ancestor_revoked");
        assert_eq!(
            child.revoked_ancestor_cid,
            Some(parent_id.to_cid(0x55).to_string())
        );

        revocation::Entity::delete_by_id(crate::hash::hash(b"history-revocation"))
            .exec(&db.conn)
            .await
            .unwrap();
        delegation::ActiveModel {
            id: Set(parent_id),
            expiry: Set(Some(OffsetDateTime::now_utc() - time::Duration::hours(1))),
            ..Default::default()
        }
        .update(&db.conn)
        .await
        .unwrap();
        let state = load_account_ancestor_state(&db.conn, &[child_id])
            .await
            .unwrap();
        assert_eq!(
            state
                .lifecycle(child_id, OffsetDateTime::now_utc())
                .unwrap()
                .status,
            "expired"
        );
    }

    #[tokio::test]
    async fn unrelated_delegation_chains_do_not_serialize() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let db = get_db().await.unwrap();
        actor::ActiveModel {
            id: Set("did:key:unrelated".to_string()),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        let first = crate::hash::hash(b"first-unrelated-chain");
        let second = crate::hash::hash(b"second-unrelated-chain");
        for id in [first, second] {
            delegation::ActiveModel {
                id: Set(id),
                delegator: Set("did:key:unrelated".to_string()),
                delegatee: Set("did:key:unrelated".to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }

        let first_guard = db
            .acquire_chain_guards(&[first])
            .await
            .ok()
            .expect("first chain lock");
        let other_db = db.clone();
        let unrelated = tokio::spawn(async move {
            other_db
                .acquire_chain_guards(&[second])
                .await
                .ok()
                .expect("unrelated chain lock")
        });
        let second_guard = tokio::time::timeout(std::time::Duration::from_secs(1), unrelated)
            .await
            .expect("an unrelated chain must not wait for the first chain")
            .unwrap();

        drop(second_guard);
        drop(first_guard);
    }

    // ── TC-324: shared chain guards for invocations ─────────────────────────
    //
    // Invocations take the chain guards SHARED; delegation registration and
    // revocation take them EXCLUSIVE. The tests below pin both halves of that
    // contract: the concurrency that was bought, and the revocation ordering
    // that must survive buying it.

    type TestDb = SpaceDatabase<sea_orm::DbConn, MemoryStore, StaticSecret>;

    /// Insert a standalone delegation row and return its id.
    async fn insert_test_delegation(db: &TestDb, label: &str) -> Hash {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let id = crate::hash::hash(label.as_bytes());
        delegation::ActiveModel {
            id: Set(id),
            delegator: Set("did:key:chain-guard-owner".to_string()),
            delegatee: Set("did:key:chain-guard-holder".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(label.as_bytes().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        id
    }

    /// Build `parent <- child`, the shape every chain-scoped guard walks.
    async fn insert_test_chain(db: &TestDb, label: &str) -> (Hash, Hash) {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let parent = insert_test_delegation(db, &format!("{label}-parent")).await;
        let child = insert_test_delegation(db, &format!("{label}-child")).await;
        parent_delegations::ActiveModel {
            parent: Set(parent),
            child: Set(child),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        (parent, child)
    }

    async fn insert_chain_guard_actors(db: &TestDb) {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        for actor_id in ["did:key:chain-guard-owner", "did:key:chain-guard-holder"] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
    }

    /// Resolve the ancestor closure exactly as `invoke_with_options_mode`
    /// does, then take the guards shared — the production invocation path.
    async fn invocation_chain_keys(db: &TestDb, roots: &[Hash]) -> Vec<Hash> {
        crate::auth_graph::load_chain_lock_ids(&db.conn, roots)
            .await
            .expect("chain closure query")
    }

    async fn acquire_invocation_guards(db: &TestDb, roots: &[Hash]) -> Vec<SharedChainGuard> {
        let keys = invocation_chain_keys(db, roots).await;
        db.acquire_shared_chain_guards_for_keys(keys).await
    }

    async fn insert_test_revocation(db: &TestDb, label: &str, revoked: Hash) {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        revocation::ActiveModel {
            id: Set(crate::hash::hash(label.as_bytes())),
            revoker: Set("did:key:chain-guard-owner".to_string()),
            revoked: Set(revoked),
            serialization: Set(label.as_bytes().to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
    }

    /// Let a spawned task run far enough to block on a contended guard.
    async fn settle() {
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }

    /// Equivalent historical parents and an as-yet unregistered canonical CID
    /// must contend on the same guard as an invocation citing the signed child.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn historical_alias_revocation_waits_for_signed_child_invocation() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let db = get_db().await.unwrap();
        insert_chain_guard_actors(&db).await;
        let (legacy, child) = insert_test_chain(&db, "historical-alias-lock").await;
        let (other_legacy, _) = insert_test_chain(&db, "other-historical-alias-lock").await;
        let canonical = crate::hash::hash(b"canonical parent not registered as a delegation");
        for id in [legacy, other_legacy] {
            delegation_cid_alias::ActiveModel {
                id: Set(id),
                canonical: Set(canonical),
                encrypted: Set(false),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }

        for target in [legacy, other_legacy, canonical] {
            let in_flight = acquire_invocation_guards(&db, &[child]).await;
            let revoke_db = db.clone();
            let revoke =
                tokio::spawn(async move { revoke_db.acquire_chain_guards(&[target]).await });
            settle().await;
            assert!(
                !revoke.is_finished(),
                "equivalent ancestor revocation must wait for the signed child's invocation"
            );
            drop(in_flight);
            let guards = tokio::time::timeout(std::time::Duration::from_secs(10), revoke)
                .await
                .expect("alias revocation proceeds after the child releases its guards")
                .unwrap()
                .ok()
                .expect("alias revocation guards");
            drop(guards);
        }
    }

    /// TC-324 requirement 1: invocations sharing one root delegation must
    /// hold the chain guard at the same time, not merely all succeed.
    ///
    /// The barrier is the proof of overlap: it can only be satisfied if every
    /// task is inside the guarded section simultaneously. Under the previous
    /// exclusive mutex this test would deadlock until the timeout, because
    /// task 1 would hold the root guard while waiting for tasks that cannot
    /// acquire it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn invocations_sharing_one_root_hold_the_chain_guard_concurrently() {
        const INVOCATIONS: usize = 8;

        let db = get_db().await.unwrap();
        insert_chain_guard_actors(&db).await;
        let (_parent, child) = insert_test_chain(&db, "shared-concurrency").await;

        // Resolve the closure once so the test measures guard behaviour, not
        // SQLite pool contention.
        let keys = invocation_chain_keys(&db, &[child]).await;
        assert_eq!(
            keys.len(),
            2,
            "the full ancestor closure must still be guarded, not just the cited delegation"
        );

        let rendezvous = Arc::new(tokio::sync::Barrier::new(INVOCATIONS));
        let mut handles = Vec::with_capacity(INVOCATIONS);
        for _ in 0..INVOCATIONS {
            let db = db.clone();
            let keys = keys.clone();
            let rendezvous = rendezvous.clone();
            handles.push(tokio::spawn(async move {
                let guards = db.acquire_shared_chain_guards_for_keys(keys).await;
                // Unreachable unless every other invocation also holds the
                // shared guards right now.
                rendezvous.wait().await;
                drop(guards);
            }));
        }

        for handle in handles {
            tokio::time::timeout(std::time::Duration::from_secs(10), handle)
                .await
                .expect("invocations sharing a root delegation must overlap under the chain guard")
                .unwrap();
        }
    }

    /// TC-324 requirement 2: the revocation barrier survives shared guards,
    /// in both directions.
    ///
    /// Direction A — a revocation cannot commit while an invocation holds
    /// shared guards on the chain it revokes.
    /// Direction B — an invocation that starts after the revocation commits
    /// observes the revocation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn revocation_waits_for_in_flight_invocations_and_is_visible_after() {
        let db = get_db().await.unwrap();
        insert_chain_guard_actors(&db).await;
        let (parent, child) = insert_test_chain(&db, "revocation-barrier").await;

        // An invocation is in flight, authorizing against the chain.
        let in_flight = acquire_invocation_guards(&db, &[child]).await;

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let revoke_db = db.clone();
        let revoke = tokio::spawn(async move {
            started_tx.send(()).unwrap();
            let guards = revoke_db
                .acquire_chain_guards(&[parent])
                .await
                .ok()
                .expect("revocation chain guards");
            // The write happens under the exclusive guards, as `revoke` does.
            insert_test_revocation(&revoke_db, "revocation-barrier-revocation", parent).await;
            drop(guards);
        });

        started_rx.await.unwrap();
        settle().await;

        // Direction A. `is_finished` alone would only say the task is slow;
        // the durable check is that the revocation has not become visible.
        assert!(
            !revoke.is_finished(),
            "a revocation must wait for in-flight invocations holding shared guards on that chain"
        );
        assert!(
            !crate::models::revocation::is_revoked(&db.conn, &parent)
                .await
                .unwrap(),
            "a revocation must not commit while an invocation is being authorized against the chain"
        );

        // The in-flight invocation finishes and releases its shared guards.
        drop(in_flight);
        tokio::time::timeout(std::time::Duration::from_secs(10), revoke)
            .await
            .expect("the revocation must proceed once the shared guards are released")
            .unwrap();

        // Direction B: an invocation starting now is rejected by the chain.
        let after = acquire_invocation_guards(&db, &[child]).await;
        assert!(
            crate::models::revocation::is_revoked(&db.conn, &parent)
                .await
                .unwrap(),
            "an invocation starting after the revocation commits must observe it"
        );
        drop(after);
    }

    /// TC-324 requirement 3: delegation registration still mutually excludes
    /// against invocations on the same chain, in both orders.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn delegation_registration_excludes_invocations_on_the_same_chain() {
        let db = get_db().await.unwrap();
        insert_chain_guard_actors(&db).await;
        let (parent, child) = insert_test_chain(&db, "registration-exclusion").await;

        // Registration first: an invocation must not slip in beside it.
        let registration = db
            .acquire_chain_guards(&[parent])
            .await
            .ok()
            .expect("delegation registration chain guards");

        let keys = invocation_chain_keys(&db, &[child]).await;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let invoke_db = db.clone();
        let invoke_keys = keys.clone();
        let invoke = tokio::spawn(async move {
            started_tx.send(()).unwrap();
            invoke_db
                .acquire_shared_chain_guards_for_keys(invoke_keys)
                .await
        });
        started_rx.await.unwrap();
        settle().await;
        assert!(
            !invoke.is_finished(),
            "an invocation must not authorize against a chain while a delegation is being registered on it"
        );
        drop(registration);
        let invocation_guards = tokio::time::timeout(std::time::Duration::from_secs(10), invoke)
            .await
            .expect("the invocation must proceed once registration releases the chain")
            .unwrap();

        // Reverse order: an in-flight invocation blocks registration.
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let register_db = db.clone();
        let register = tokio::spawn(async move {
            started_tx.send(()).unwrap();
            register_db
                .acquire_chain_guards(&[parent])
                .await
                .ok()
                .expect("delegation registration chain guards")
        });
        started_rx.await.unwrap();
        settle().await;
        assert!(
            !register.is_finished(),
            "delegation registration must wait for in-flight invocations on the same chain"
        );
        drop(invocation_guards);
        tokio::time::timeout(std::time::Duration::from_secs(10), register)
            .await
            .expect("registration must proceed once the shared guards are released")
            .unwrap();
    }

    /// TC-324 requirement 4: `tokio::sync::RwLock` is write-preferring, so a
    /// revocation queued behind a continuous stream of invocations still
    /// acquires within a bounded time. This is the property that makes shared
    /// invocation guards safe rather than merely fast — without it, a busy
    /// account could hold a revocation off indefinitely.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_queued_revocation_is_not_starved_by_a_stream_of_invocations() {
        const READERS: usize = 8;

        let db = get_db().await.unwrap();
        insert_chain_guard_actors(&db).await;
        let (parent, child) = insert_test_chain(&db, "starvation").await;
        let keys = invocation_chain_keys(&db, &[child]).await;

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            let db = db.clone();
            let keys = keys.clone();
            let stop = stop.clone();
            readers.push(tokio::spawn(async move {
                let mut acquisitions = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let guards = db.acquire_shared_chain_guards_for_keys(keys.clone()).await;
                    acquisitions += 1;
                    // Hold long enough that the reader cohorts overlap, so a
                    // reader-preferring lock really would starve the writer.
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                    drop(guards);
                    tokio::task::yield_now().await;
                }
                acquisitions
            }));
        }

        // Let the invocation stream saturate the chain before queueing behind it.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let queued_at = Instant::now();
        let revocation_guards = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            db.acquire_chain_guards(&[parent]),
        )
        .await
        .expect("a revocation must not be starved by a continuous stream of invocations")
        .ok()
        .expect("revocation chain guards");
        let waited = queued_at.elapsed();

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        drop(revocation_guards);

        let mut total_acquisitions = 0u64;
        for reader in readers {
            total_acquisitions += reader.await.unwrap();
        }

        println!(
            "TC-324 starvation evidence: {total_acquisitions} shared acquisitions across \
             {READERS} concurrent invocation loops; queued revocation waited {waited:?}"
        );
        assert!(
            total_acquisitions >= READERS as u64,
            "the invocation stream must actually have been running (saw {total_acquisitions} acquisitions)"
        );
        assert!(
            waited < std::time::Duration::from_secs(2),
            "a queued revocation must acquire promptly; waited {waited:?}"
        );
    }

    /// TC-324 requirement 5: multi-chain acquisitions requested in inverse
    /// order must not deadlock, because every acquisition normalizes to the
    /// same sorted key order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inverse_order_multi_chain_acquisitions_do_not_deadlock() {
        let db = get_db().await.unwrap();
        insert_chain_guard_actors(&db).await;
        let (_first_parent, first) = insert_test_chain(&db, "inverse-order-first").await;
        let (_second_parent, second) = insert_test_chain(&db, "inverse-order-second").await;

        // The discipline itself: inverse argument order resolves to the same
        // lock sequence, so no participant can invert the acquisition order.
        let forward = db.chain_locks_for_keys(vec![first, second]).await;
        let reverse = db.chain_locks_for_keys(vec![second, first]).await;
        assert_eq!(forward.len(), 2);
        assert_eq!(reverse.len(), 2);
        assert!(
            forward
                .iter()
                .zip(reverse.iter())
                .all(|(left, right)| Arc::ptr_eq(left, right)),
            "inverse argument order must normalize to one global acquisition order"
        );
        drop(forward);
        drop(reverse);

        // And in anger: exclusive and shared acquisitions spanning both
        // chains, requested in opposing orders, repeatedly interleaved.
        let first_keys = invocation_chain_keys(&db, &[first, second]).await;
        let second_keys = invocation_chain_keys(&db, &[second, first]).await;
        for _ in 0..25 {
            let exclusive_forward = {
                let db = db.clone();
                tokio::spawn(async move { drop(db.acquire_chain_guards(&[first, second]).await) })
            };
            let exclusive_reverse = {
                let db = db.clone();
                tokio::spawn(async move { drop(db.acquire_chain_guards(&[second, first]).await) })
            };
            let shared_forward = {
                let db = db.clone();
                let keys = first_keys.clone();
                tokio::spawn(
                    async move { drop(db.acquire_shared_chain_guards_for_keys(keys).await) },
                )
            };
            let shared_reverse = {
                let db = db.clone();
                let keys = second_keys.clone();
                tokio::spawn(
                    async move { drop(db.acquire_shared_chain_guards_for_keys(keys).await) },
                )
            };

            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                exclusive_forward.await.unwrap();
                exclusive_reverse.await.unwrap();
                shared_forward.await.unwrap();
                shared_reverse.await.unwrap();
            })
            .await
            .expect("sorted key order must prevent a multi-chain lock-order inversion");
        }
    }

    /// TC-2075: the slow-wait line is process-global and rate limited, so the
    /// tests that read it take this lock and reset the limiter first.
    static SLOW_WAIT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[derive(Debug)]
    struct CapturedEvent {
        target: String,
        level: tracing::Level,
        fields: std::collections::BTreeMap<String, String>,
    }

    #[derive(Clone, Default)]
    struct EventCapture(Arc<std::sync::Mutex<Vec<CapturedEvent>>>);

    struct FieldRecorder<'a>(&'a mut std::collections::BTreeMap<String, String>);

    impl tracing::field::Visit for FieldRecorder<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventCapture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            // Migrations and other crates log on this thread too; the tests
            // read only the chain-guard target.
            if !matches!(
                event.metadata().target(),
                CHAIN_GUARD_LOG_TARGET | SPACE_GUARD_LOG_TARGET
            ) {
                return;
            }
            let mut fields = std::collections::BTreeMap::new();
            event.record(&mut FieldRecorder(&mut fields));
            self.0.lock().unwrap().push(CapturedEvent {
                target: event.metadata().target().to_string(),
                level: *event.metadata().level(),
                fields,
            });
        }
    }

    fn capture_events() -> (EventCapture, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt;
        let capture = EventCapture::default();
        let guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));
        (capture, guard)
    }

    fn reset_slow_wait_limiter() {
        CHAIN_GUARD_SLOW_WAIT_LIMITER
            .last_emit_ms
            .store(u64::MAX, Ordering::Relaxed);
        CHAIN_GUARD_SLOW_WAIT_LIMITER
            .suppressed
            .store(0, Ordering::Relaxed);
    }

    fn assert_slow_wait_line_is_allowlisted(event: &CapturedEvent, kind: &str, guards: u64) {
        assert_eq!(event.target, "tinycloud::chain_guard");
        assert_eq!(event.level, tracing::Level::WARN);
        // Exactly this vocabulary: no key, space, DID, hash or request data.
        let names: Vec<&str> = event.fields.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "elapsed_ms",
                "event",
                "guards",
                "kind",
                "message",
                "suppressed"
            ]
        );
        assert_eq!(event.fields["event"], "chain_guard_slow_wait");
        assert_eq!(
            event.fields["message"],
            "chain guard wait exceeded the slow-wait threshold"
        );
        assert_eq!(event.fields["kind"], kind);
        assert_eq!(event.fields["guards"], guards.to_string());
        assert_eq!(event.fields["suppressed"], "0");
        assert!(
            event.fields["elapsed_ms"].parse::<u64>().unwrap() >= 500,
            "elapsed_ms is the integer wait, got {:?}",
            event.fields["elapsed_ms"]
        );
    }

    /// A shared acquire queued behind a held exclusive guard (or the reverse)
    /// for `hold`, returning what was logged.
    async fn contended_chain_guard_wait(
        shared_waits: bool,
        hold: std::time::Duration,
    ) -> Vec<CapturedEvent> {
        let _serial = SLOW_WAIT_TEST_LOCK.lock().await;
        reset_slow_wait_limiter();
        let (capture, _subscriber) = capture_events();
        let db = get_db().await.unwrap();
        let keys = vec![
            crate::hash::hash(b"tc2075-guard-a"),
            crate::hash::hash(b"tc2075-guard-b"),
        ];

        let (waiter, held_exclusive, held_shared);
        if shared_waits {
            held_exclusive = Some(
                db.acquire_exclusive_chain_guards_for_keys(keys.clone())
                    .await,
            );
            held_shared = None;
            let db = db.clone();
            waiter =
                tokio::spawn(
                    async move { drop(db.acquire_shared_chain_guards_for_keys(keys).await) },
                );
        } else {
            held_exclusive = None;
            held_shared = Some(db.acquire_shared_chain_guards_for_keys(keys.clone()).await);
            let db = db.clone();
            waiter = tokio::spawn(async move {
                drop(db.acquire_exclusive_chain_guards_for_keys(keys).await)
            });
        }
        tokio::time::sleep(hold).await;
        drop(held_exclusive);
        drop(held_shared);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("the waiter is released with the guard")
            .unwrap();

        let events = std::mem::take(&mut *capture.0.lock().unwrap());
        events
    }

    #[tokio::test]
    async fn chain_guard_slow_shared_wait_logs_one_allowlisted_line() {
        let events = contended_chain_guard_wait(true, std::time::Duration::from_millis(600)).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_slow_wait_line_is_allowlisted(&events[0], "shared", 2);
    }

    #[tokio::test]
    async fn chain_guard_slow_exclusive_wait_logs_one_allowlisted_line() {
        let events = contended_chain_guard_wait(false, std::time::Duration::from_millis(600)).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_slow_wait_line_is_allowlisted(&events[0], "exclusive", 2);
    }

    #[tokio::test]
    async fn chain_guard_wait_below_the_threshold_logs_nothing() {
        for shared_waits in [true, false] {
            let events =
                contended_chain_guard_wait(shared_waits, std::time::Duration::from_millis(150))
                    .await;
            assert!(events.is_empty(), "{events:?}");
        }
    }

    /// TC-4519: a space-sequence guard queued behind a held one for `hold`,
    /// returning what was logged.
    async fn contended_space_guard_wait(hold: std::time::Duration) -> Vec<CapturedEvent> {
        let _serial = SLOW_WAIT_TEST_LOCK.lock().await;
        SPACE_GUARD_SLOW_WAIT_LIMITER
            .last_emit_ms
            .store(u64::MAX, Ordering::Relaxed);
        SPACE_GUARD_SLOW_WAIT_LIMITER
            .suppressed
            .store(0, Ordering::Relaxed);
        let (capture, _subscriber) = capture_events();
        let db = Arc::new(get_db().await.unwrap());
        let space = test_space_id("tc4519-space-guard");
        let held = db
            .acquire_space_sequence_guards(std::slice::from_ref(&space))
            .await;
        let waiter = {
            let db = Arc::clone(&db);
            tokio::spawn(async move { drop(db.acquire_space_sequence_guards(&[space]).await) })
        };
        tokio::time::sleep(hold).await;
        drop(held);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("the waiter is released with the guard")
            .unwrap();
        let events = std::mem::take(&mut *capture.0.lock().unwrap());
        events
    }

    #[tokio::test]
    async fn space_guard_slow_wait_logs_one_allowlisted_line() {
        let events = contended_space_guard_wait(std::time::Duration::from_millis(600)).await;
        assert_eq!(events.len(), 1, "{events:?}");
        let event = &events[0];
        assert_eq!(event.target, "tinycloud::space_guard");
        assert_eq!(event.level, tracing::Level::WARN);
        // Exactly this vocabulary: no key, space, DID, hash or request data.
        let names: Vec<&str> = event.fields.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            ["elapsed_ms", "event", "guards", "message", "suppressed"]
        );
        assert_eq!(event.fields["event"], "space_guard_slow_wait");
        assert_eq!(
            event.fields["message"],
            "space sequence guard wait exceeded the slow-wait threshold"
        );
        assert_eq!(event.fields["guards"], "1");
        assert_eq!(event.fields["suppressed"], "0");
        assert!(event.fields["elapsed_ms"].parse::<u64>().unwrap() >= 500);
    }

    #[tokio::test]
    async fn space_guard_wait_below_the_threshold_logs_nothing() {
        let events = contended_space_guard_wait(std::time::Duration::from_millis(150)).await;
        assert!(events.is_empty(), "{events:?}");
    }

    /// TC-4519: poll a guard future once; `None` while it is queued.
    fn poll_once<F: std::future::Future + Unpin>(future: &mut F) -> Option<F::Output> {
        use std::task::Poll;
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        match std::pin::Pin::new(future).poll(&mut cx) {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        }
    }

    #[tokio::test]
    async fn delegatee_guards_queue_same_did_key_and_release_in_order() {
        let db = get_db().await.unwrap();
        let held = db
            .acquire_delegatee_guards(["did:key:z6MkA", "did:key:z6MkB"])
            .await;
        assert_eq!(held.len(), 2);
        // Same delegatee, either argument order and with a duplicate: waits
        // (sorted acquisition, so the opposite order cannot deadlock).
        let mut same = Box::pin(db.acquire_delegatee_guards([
            "did:key:z6MkB",
            "did:key:z6MkA",
            "did:key:z6MkB",
        ]));
        assert!(poll_once(&mut same).is_none(), "same delegatee must queue");
        // Another delegatee is independent.
        let mut other = Box::pin(db.acquire_delegatee_guards(["did:key:z6MkC"]));
        assert_eq!(poll_once(&mut other).map(|g| g.len()), Some(1));
        drop(held);
        let released = poll_once(&mut same).expect("released with the first holder");
        assert_eq!(released.len(), 2);
    }

    #[tokio::test]
    async fn delegatee_guards_ignore_dids_that_take_no_retire_lock() {
        let db = get_db().await.unwrap();
        let did = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let first = db.acquire_delegatee_guards([did]).await;
        assert!(first.is_empty());
        let mut second = Box::pin(db.acquire_delegatee_guards([did]));
        assert_eq!(poll_once(&mut second).map(|g| g.len()), Some(0));
    }

    #[test]
    fn chain_guard_slow_wait_lines_are_limited_to_one_per_second() {
        let (capture, _subscriber) = capture_events();
        let limiter = SlowWaitLimiter::new();
        let wait = std::time::Duration::from_millis(900);
        let emit = |now_ms: u64| emit_slow_chain_guard_wait(&limiter, now_ms, "shared", wait, 3);

        emit(10_000);
        // A burst inside the interval, up to its last millisecond.
        for now_ms in [10_001, 10_400, 10_999, 10_999] {
            emit(now_ms);
        }
        assert_eq!(capture.0.lock().unwrap().len(), 1);
        assert_eq!(capture.0.lock().unwrap()[0].fields["suppressed"], "0");

        // The next line reports what the burst withheld, then the count resets.
        emit(11_000);
        emit(11_500);
        emit(12_000);
        let events = capture.0.lock().unwrap();
        let suppressed: Vec<&str> = events
            .iter()
            .map(|event| event.fields["suppressed"].as_str())
            .collect();
        assert_eq!(suppressed, ["0", "4", "1"]);
    }

    #[tokio::test]
    async fn postgres_concurrent_epoch_appends_do_not_serialize() {
        let Some(database_url) = crate::test_support::postgres_test_url(
            "postgres_concurrent_epoch_appends_do_not_serialize",
        ) else {
            return;
        };

        let conn = Database::connect(ConnectOptions::new(database_url))
            .await
            .expect("connect to PostgreSQL test database");
        assert_eq!(
            chain_isolation_level(&conn),
            Some(sea_orm::IsolationLevel::ReadCommitted)
        );

        let suffix = format!(
            "{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let schema = format!("tc212_{suffix}");

        conn.execute(Statement::from_string(
            DbBackend::Postgres,
            format!("CREATE SCHEMA {schema}"),
        ))
        .await
        .expect("create isolated test schema");

        let exercise: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
            let epoch_table = format!("{schema}.epoch");
            let order_table = format!("{schema}.epoch_order");

            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE TABLE {epoch_table} (id INTEGER PRIMARY KEY, space TEXT NOT NULL)"),
            ))
            .await?;
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "CREATE TABLE {order_table} (parent INTEGER NOT NULL, child INTEGER NOT NULL, \
                     space TEXT NOT NULL, PRIMARY KEY (parent, child, space))"
                ),
            ))
            .await?;
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                format!("INSERT INTO {epoch_table} (id, space) VALUES (1, 'space')"),
            ))
            .await?;

            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let append = |child: i32| {
                let conn = conn.clone();
                let barrier = Arc::clone(&barrier);
                let epoch_table = epoch_table.clone();
                let order_table = order_table.clone();
                tokio::spawn(async move {
                    let tx = conn
                        .begin_with_config(chain_isolation_level(&conn), None)
                        .await?;
                    let tips = tx
                        .query_all(Statement::from_string(
                            DbBackend::Postgres,
                            format!(
                                "SELECT epoch.id FROM {epoch_table} AS epoch \
                                 LEFT JOIN {order_table} AS ordering ON epoch.id = ordering.parent \
                                 WHERE epoch.space = 'space' AND ordering.child IS NULL"
                            ),
                        ))
                        .await?;
                    if tips.len() != 1 {
                        return Err(DbErr::Custom(format!(
                            "expected one shared epoch tip, got {}",
                            tips.len()
                        )));
                    }
                    barrier.wait().await;
                    tx.execute(Statement::from_string(
                        DbBackend::Postgres,
                        format!("INSERT INTO {epoch_table} (id, space) VALUES ({child}, 'space')"),
                    ))
                    .await?;
                    tx.execute(Statement::from_string(
                        DbBackend::Postgres,
                        format!(
                            "INSERT INTO {order_table} (parent, child, space) \
                             VALUES (1, {child}, 'space')"
                        ),
                    ))
                    .await?;
                    tx.commit().await
                })
            };

            let mut first = append(2);
            let mut second = append(3);
            match tokio::time::timeout(std::time::Duration::from_secs(15), async {
                tokio::join!(&mut first, &mut second)
            })
            .await
            {
                Ok((first, second)) => {
                    first??;
                    second??;
                }
                Err(error) => {
                    first.abort();
                    second.abort();
                    let _ = first.await;
                    let _ = second.await;
                    return Err(error.into());
                }
            }

            Ok(())
        }
        .await;

        conn.execute(Statement::from_string(
            DbBackend::Postgres,
            format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
        ))
        .await
        .expect("clean up isolated test schema");

        exercise.expect("both concurrent epoch appends committed");
    }

    #[tokio::test]
    async fn store_size_folds_sql_only_space_to_some() {
        let space = test_space_id("sql-only");
        let sql_sizes = SqlSizes::new();
        sql_sizes
            .update("sql", &space.to_string(), "main", 512)
            .await;
        let db = get_db().await.unwrap().with_sql_sizes(sql_sizes);
        // MemoryStore never saw this space, but SQL bytes exist → Some(512).
        assert_eq!(db.store_size(&space).await.unwrap(), Some(512));
    }

    #[tokio::test]
    async fn store_size_none_only_when_both_absent() {
        let space = test_space_id("untouched");
        let db = get_db().await.unwrap().with_sql_sizes(SqlSizes::new());
        assert_eq!(db.store_size(&space).await.unwrap(), None);
    }

    #[tokio::test]
    async fn list_space_ids_returns_all_created_spaces() {
        let db = get_db().await.unwrap();
        // Empty node → empty list.
        assert!(db.list_space_ids().await.unwrap().is_empty());

        let a = test_space_id("alpha");
        let b = test_space_id("beta");
        space::Entity::insert_many([
            space::ActiveModel::from(space::Model {
                id: SpaceIdWrap(a.clone()),
            }),
            space::ActiveModel::from(space::Model {
                id: SpaceIdWrap(b.clone()),
            }),
        ])
        .exec(&db.conn)
        .await
        .unwrap();

        let listed: HashSet<SpaceId> = db.list_space_ids().await.unwrap().into_iter().collect();
        assert_eq!(listed, HashSet::from([a, b]));
    }

    #[tokio::test]
    async fn sqlite_pk_epoch_conflict_matches_live_driver() {
        let db = get_db().await.unwrap();
        let space = test_space_id("pk-epoch-conflict");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        let epoch_id = crate::hash::hash(b"sqlite-pk-epoch-conflict");
        let model = epoch::ActiveModel {
            seq: Set(0),
            id: Set(epoch_id),
            space: Set(SpaceIdWrap(space.clone())),
        };

        epoch::Entity::insert(model.clone())
            .exec(&db.conn)
            .await
            .unwrap();

        let error = epoch::Entity::insert(model)
            .exec(&db.conn)
            .await
            .unwrap_err();

        // Sanitized metadata only — never print the full message
        if let DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(ref db_err)))
        | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(ref db_err))) = error
        {
            let code = db_err.code();
            let constraint = db_err.constraint();
            let msg_has_pk_epoch = db_err.message().contains("pk-epoch");
            let msg_has_epoch = db_err.message().contains("epoch");
            let msg_has_unique =
                db_err.message().contains("unique") || db_err.message().contains("UNIQUE");
            eprintln!(
                "sqlite pk-epoch conflict: code={:?} constraint={:?} msg_has_pk_epoch={} msg_has_epoch={} msg_has_unique={}",
                code, constraint, msg_has_pk_epoch, msg_has_epoch, msg_has_unique
            );
        }

        assert!(
            is_pk_epoch_conflict(&error),
            "is_pk_epoch_conflict must return true for a duplicate pk-epoch insert"
        );
    }

    #[tokio::test]
    async fn sqlite_pk_epoch_batch_conflict_matches_live_driver() {
        let db = get_db().await.unwrap();
        let space = test_space_id("pk-epoch-batch-conflict");
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        let epoch_id = crate::hash::hash(b"sqlite-pk-epoch-batch-conflict");
        let model = epoch::ActiveModel {
            seq: Set(0),
            id: Set(epoch_id),
            space: Set(SpaceIdWrap(space.clone())),
        };

        let error = epoch::Entity::insert_many([model.clone(), model])
            .exec(&db.conn)
            .await
            .unwrap_err();

        // Sanitized metadata only — never print the full message
        if let DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(ref db_err)))
        | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(ref db_err))) = error
        {
            let code = db_err.code();
            let constraint = db_err.constraint();
            let msg_has_pk_epoch = db_err.message().contains("pk-epoch");
            let msg_has_epoch_dot = db_err.message().contains("epoch.");
            let msg_has_epoch = db_err.message().contains("epoch");
            let msg_has_unique =
                db_err.message().contains("unique") || db_err.message().contains("UNIQUE");
            eprintln!(
                "sqlite pk-epoch batch conflict: code={:?} constraint={:?} msg_has_pk_epoch={} msg_has_epoch_dot={} msg_has_epoch={} msg_has_unique={}",
                code, constraint, msg_has_pk_epoch, msg_has_epoch_dot, msg_has_epoch, msg_has_unique
            );
        }

        assert!(
            is_pk_epoch_conflict(&error),
            "is_pk_epoch_conflict must return true for a batch duplicate pk-epoch insert"
        );
    }

    #[tokio::test]
    async fn epoch_insert_for_missing_space_is_fk_violation() {
        let db = get_db().await.unwrap();
        let space = test_space_id("ghost");
        // Insert an epoch row for a space that was never created. With SQLite
        // foreign keys enforced (sqlx default), this must trip the epoch->space
        // FK rather than silently succeed.
        let err = epoch::Entity::insert(epoch::ActiveModel::from(epoch::Model {
            seq: 0,
            id: crate::hash::hash(b"ghost-epoch"),
            space: SpaceIdWrap(space),
        }))
        .exec(&db.conn)
        .await
        .unwrap_err();

        match err {
            DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(db_err))) => {
                assert_eq!(
                    db_err.kind(),
                    sea_orm::sqlx::error::ErrorKind::ForeignKeyViolation,
                    "expected a foreign-key violation, got kind {:?} (code {:?})",
                    db_err.kind(),
                    db_err.code()
                );
            }
            other => panic!("expected FK database error, got {other:?}"),
        }
    }

    /// classifier_miss is the reason recorded when an EpochInsert error is
    /// *not* recognized by `is_pk_epoch_conflict` — e.g. the FK violation
    /// above, as opposed to an actual pk-epoch unique-constraint race.
    #[tokio::test]
    async fn classifier_miss_reason_recorded_for_non_pk_epoch_epoch_insert_error() {
        let db = get_db().await.unwrap();
        let space = test_space_id("classifier-miss-ghost");
        let err = epoch::Entity::insert(epoch::ActiveModel::from(epoch::Model {
            seq: 0,
            id: crate::hash::hash(b"classifier-miss-ghost-epoch"),
            space: SpaceIdWrap(space),
        }))
        .exec(&db.conn)
        .await
        .unwrap_err();

        assert!(
            !is_pk_epoch_conflict(&err),
            "an FK violation must not be classified as a pk-epoch conflict"
        );

        let before = EpochReconcileReason::ClassifierMiss.count();
        record_epoch_reconcile_failure(EpochReconcileReason::ClassifierMiss);
        assert_eq!(
            EpochReconcileReason::ClassifierMiss.count(),
            before + 1,
            "classifier_miss reason count must increment exactly once"
        );
    }

    /// reconcile_read_error is the reason recorded when a read performed
    /// during reconciliation itself fails at the database layer (as opposed
    /// to succeeding but finding a state mismatch). A live connection failure
    /// mid-reconciliation is not practical to reproduce deterministically in
    /// a unit test, so this proves the counting seam in isolation.
    #[test]
    fn reconcile_read_error_reason_count_increments() {
        let before = EpochReconcileReason::ReconcileReadError.count();
        record_epoch_reconcile_failure(EpochReconcileReason::ReconcileReadError);
        assert_eq!(
            EpochReconcileReason::ReconcileReadError.count(),
            before + 1,
            "reconcile_read_error reason count must increment exactly once"
        );
    }

    #[test]
    fn delegation_guard_roots_includes_self_and_deduplicates() {
        let h = crate::hash::hash;
        let retained = h(b"self");
        let parent_a = h(b"parent_a");
        let parent_b = h(b"parent_b");

        // Empty parent list: exactly the retained hash.
        let roots = delegation_guard_roots(retained, &[]);
        assert_eq!(roots, vec![retained]);

        // Existing parents: retained hash + both parents present.
        let roots = delegation_guard_roots(retained, &[parent_a, parent_b]);
        assert_eq!(roots.len(), 3);
        assert!(roots.contains(&retained));
        assert!(roots.contains(&parent_a));
        assert!(roots.contains(&parent_b));

        // Duplicate retained hash in parents is deduplicated.
        let roots = delegation_guard_roots(retained, &[parent_a, retained, parent_b]);
        assert_eq!(roots.len(), 3, "duplicate retained hash must be deduped");
        assert!(roots.contains(&retained));
        assert!(roots.contains(&parent_a));
        assert!(roots.contains(&parent_b));

        // Duplicate parent is deduplicated.
        let roots = delegation_guard_roots(retained, &[parent_a, parent_a]);
        assert_eq!(roots.len(), 2, "duplicate parent must be deduped");
        assert!(roots.contains(&retained));
        assert!(roots.contains(&parent_a));
    }

    // --- precheck helper and already_registered_result tests ---

    async fn insert_delegation_row(db: &sea_orm::DbConn, hash: Hash) {
        use sea_orm::ActiveModelTrait;
        for actor_id in ["did:key:a", "did:key:b"] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(db)
            .await
            .ok();
        }
        delegation::ActiveModel {
            id: Set(hash),
            delegator: Set("did:key:a".to_string()),
            delegatee: Set("did:key:b".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(hash.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(db)
        .await
        .unwrap();
    }

    // --- already_registered_result precheck tests ---

    /// A delegation row already in the database is returned as durable without
    /// going through the epoch path: commits is empty, delegation_cids contains
    /// exactly the retained hash.
    #[tokio::test]
    async fn precheck_exact_retained_hash_returns_durable_cid_without_epoch() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"precheck-exact-retained");
        insert_delegation_row(&db.conn, hash).await;

        // Simulate what delegate() does for the pre-check query.
        let row = delegation::Entity::find_by_id(hash)
            .one(&db.conn)
            .await
            .expect("query must not fail");
        assert!(row.is_some(), "row must be present");

        let result = already_registered_result(hash);
        assert!(result.commits.is_empty(), "no epoch commits expected");
        assert!(result.skipped_spaces.is_empty());
        assert_eq!(result.delegation_cids, vec![hash]);
    }

    /// A hash that has no corresponding delegation row returns None, so the
    /// pre-check falls through to the normal transact path.
    #[tokio::test]
    async fn precheck_absent_hash_does_not_short_circuit() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"precheck-absent");

        let row = delegation::Entity::find_by_id(hash)
            .one(&db.conn)
            .await
            .expect("query must not fail");
        assert!(
            row.is_none(),
            "absent hash must return None — caller proceeds to transact"
        );
    }

    /// A different hash that is present must not be confused with the retained
    /// hash: the pre-check is an exact primary-key lookup.
    #[tokio::test]
    async fn precheck_different_hash_does_not_match_retained() {
        let db = get_db().await.unwrap();
        let present_hash = crate::hash::hash(b"precheck-different-present");
        let retained_hash = crate::hash::hash(b"precheck-different-retained");
        insert_delegation_row(&db.conn, present_hash).await;

        let row = delegation::Entity::find_by_id(retained_hash)
            .one(&db.conn)
            .await
            .expect("query must not fail");
        assert!(
            row.is_none(),
            "a different hash in the table must not satisfy the retained-hash lookup"
        );
    }

    // ── Atomic registration tests ────────────────────────────────────────────

    /// When a delegation is already committed to the DB, the ON CONFLICT path
    /// returns RecordNotInserted (→ DelegationRegistration::Existing).  The
    /// transact() filter then excludes the Existing delegation from epoch/
    /// event_order construction, so no new rows are created and the same CID
    /// is returned.  This test proves the DB-level invariant; the code
    /// structural proof covers the epoch-filter gate.
    #[tokio::test]
    async fn existing_delegation_returns_same_cid_with_no_new_epoch_rows() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"existing-no-epoch-bytes");
        insert_delegation_row(&db.conn, hash).await;

        let epoch_before = epoch::Entity::find().count(&db.conn).await.unwrap();
        let event_order_before = event_order::Entity::find().count(&db.conn).await.unwrap();

        // Re-insert via ON CONFLICT DO NOTHING — mimics what delegation::process
        // (→ save()) does inside transact() for the same serialization bytes.
        let result = delegation::Entity::insert(delegation::ActiveModel {
            id: Set(hash),
            delegator: Set("did:key:a".to_string()),
            delegatee: Set("did:key:b".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(hash.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        })
        .on_conflict(
            OnConflict::column(delegation::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(&db.conn)
        .await;

        // The Existing outcome (RecordNotInserted) must be detected.
        assert!(
            matches!(result, Err(DbErr::RecordNotInserted)),
            "committed delegation re-insert must return Existing"
        );

        // No new epoch or event_order rows — the transact() filter gate on
        // DelegationRegistration::Existing prevents their creation.
        assert_eq!(
            epoch::Entity::find().count(&db.conn).await.unwrap(),
            epoch_before,
            "Existing delegation must not create a new epoch row"
        );
        assert_eq!(
            event_order::Entity::find().count(&db.conn).await.unwrap(),
            event_order_before,
            "Existing delegation must not create a new event_order row"
        );

        // The same hash (CID) is still present exactly once.
        let del_count = delegation::Entity::find()
            .filter(delegation::Column::Id.eq(hash))
            .count(&db.conn)
            .await
            .unwrap();
        assert_eq!(del_count, 1, "exactly one delegation row must remain");
    }

    /// A transaction that claims a delegation (inserts it) but is then rolled
    /// back must allow a subsequent transaction to see New again — the claim
    /// rolls back atomically with any other writes in that transaction.
    #[tokio::test]
    async fn delegation_claim_rolls_back_so_retry_is_new() {
        use sea_orm::TransactionTrait;

        let db = get_db().await.unwrap();
        let ser = b"rollback-delegation-bytes".to_vec();
        let hash = crate::hash::hash(&ser);

        for actor in ["did:key:rb-owner", "did:key:rb-delegate"] {
            actor::ActiveModel {
                id: Set(actor.to_string()),
            }
            .insert(&db.conn)
            .await
            .ok();
        }

        // Begin a transaction, insert the delegation row, then roll back.
        {
            let tx = db.conn.begin().await.unwrap();
            delegation::ActiveModel {
                id: Set(hash),
                delegator: Set("did:key:rb-owner".to_string()),
                delegatee: Set("did:key:rb-delegate".to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(ser.clone()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&tx)
            .await
            .unwrap();
            tx.rollback().await.unwrap();
        }

        // The rolled-back row must not be visible outside the transaction.
        let row = delegation::Entity::find_by_id(hash)
            .one(&db.conn)
            .await
            .unwrap();
        assert!(
            row.is_none(),
            "rolled-back delegation must not be visible after rollback"
        );

        // A retry in a new transaction must observe New (not Existing).
        let tx2 = db.conn.begin().await.unwrap();
        let retry = delegation::Entity::insert(delegation::ActiveModel {
            id: Set(hash),
            delegator: Set("did:key:rb-owner".to_string()),
            delegatee: Set("did:key:rb-delegate".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(ser),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        })
        .on_conflict(
            OnConflict::column(delegation::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(&tx2)
        .await;
        tx2.commit().await.unwrap();

        assert!(
            !matches!(retry, Err(DbErr::RecordNotInserted)),
            "retry after rollback must be New, not Existing"
        );
    }

    /// Two delegations with distinct serialization bytes produce distinct hashes
    /// and must not satisfy each other's exact-hash registration predicate.
    #[tokio::test]
    async fn distinct_delegations_do_not_satisfy_each_other() {
        use sea_orm::TransactionTrait;

        let db = get_db().await.unwrap();

        let ser_a = b"distinct-delegation-alpha".to_vec();
        let ser_b = b"distinct-delegation-beta".to_vec();
        let hash_a = crate::hash::hash(&ser_a);
        let hash_b = crate::hash::hash(&ser_b);
        assert_ne!(
            hash_a, hash_b,
            "test precondition: distinct bytes → distinct hashes"
        );

        for actor in ["did:key:dd-owner", "did:key:dd-delegate"] {
            actor::ActiveModel {
                id: Set(actor.to_string()),
            }
            .insert(&db.conn)
            .await
            .ok();
        }

        let make_model = |hash: Hash, ser: Vec<u8>| delegation::ActiveModel {
            id: Set(hash),
            delegator: Set("did:key:dd-owner".to_string()),
            delegatee: Set("did:key:dd-delegate".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(ser),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        };

        let tx = db.conn.begin().await.unwrap();
        for (hash, ser) in [(hash_a, ser_a), (hash_b, ser_b)] {
            delegation::Entity::insert(make_model(hash, ser))
                .on_conflict(
                    OnConflict::column(delegation::Column::Id)
                        .do_nothing()
                        .to_owned(),
                )
                .exec(&tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();

        let row_a = delegation::Entity::find_by_id(hash_a)
            .one(&db.conn)
            .await
            .unwrap()
            .expect("hash_a must be present");
        let row_b = delegation::Entity::find_by_id(hash_b)
            .one(&db.conn)
            .await
            .unwrap()
            .expect("hash_b must be present");

        assert_ne!(
            row_a.id, row_b.id,
            "distinct delegations must not share a primary key"
        );

        // A compound predicate using one hash against the other must return nothing.
        let cross_lookup = delegation::Entity::find_by_id(hash_b)
            .filter(delegation::Column::Id.eq(hash_a))
            .one(&db.conn)
            .await
            .unwrap();
        assert!(
            cross_lookup.is_none(),
            "hash_a must not satisfy hash_b's exact-hash predicate"
        );
    }

    // ── Reconciliation tests ─────────────────────────────────────────────────

    /// Build the complete durable state that reconcile_pk_epoch_delegation
    /// expects for a delegation that was committed by a concurrent winner.
    async fn insert_complete_delegation_state(
        db: &sea_orm::DbConn,
        retained_hash: Hash,
        space: &crate::types::SpaceIdWrap,
    ) {
        // actors
        for actor_id in ["did:key:rec-owner", "did:key:rec-delegate"] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(db)
            .await
            .ok();
        }
        // delegation row
        delegation::Entity::insert(delegation::ActiveModel {
            id: Set(retained_hash),
            delegator: Set("did:key:rec-owner".to_string()),
            delegatee: Set("did:key:rec-delegate".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(retained_hash.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        })
        .on_conflict(
            OnConflict::column(delegation::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(db)
        .await
        .ok();
        // one ability row
        abilities::Entity::insert(abilities::ActiveModel {
            delegation: Set(retained_hash),
            resource: Set("tinycloud:did:key:rec-owner:files/kv/doc".parse().unwrap()),
            ability: Set("tinycloud.kv/put".to_string().try_into().unwrap()),
            caveats: Set(Default::default()),
        })
        .exec(db)
        .await
        .unwrap();
        // space row
        space::Entity::insert(space::ActiveModel::from(space::Model { id: space.clone() }))
            .on_conflict(
                OnConflict::column(space::Column::Id)
                    .do_nothing()
                    .to_owned(),
            )
            .exec(db)
            .await
            .ok();
        // epoch row
        let epoch_id = crate::hash::hash(b"reconcile-epoch");
        epoch::Entity::insert(epoch::ActiveModel {
            seq: Set(0),
            id: Set(epoch_id),
            space: Set(space.clone()),
        })
        .on_conflict(
            OnConflict::columns([epoch::Column::Id, epoch::Column::Space])
                .do_nothing()
                .to_owned(),
        )
        .exec(db)
        .await
        .ok();
        // event_order row
        event_order::Entity::insert(event_order::ActiveModel {
            seq: Set(0),
            epoch: Set(epoch_id),
            epoch_seq: Set(0),
            event: Set(retained_hash),
            space: Set(space.clone()),
        })
        .exec(db)
        .await
        .unwrap();
    }

    /// Reconciliation succeeds when all rows are durably present and consistent.
    #[tokio::test]
    async fn reconcile_succeeds_when_state_is_complete_and_consistent() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"reconcile-complete-bytes");
        let space = crate::types::SpaceIdWrap(test_space_id("reconcile-complete"));

        insert_complete_delegation_state(&db.conn, hash, &space).await;

        let result = reconcile_pk_epoch_delegation::<_, MemoryStore, StaticSecret>(
            &db.conn, hash, 1, // one ability
            0, // zero parents
        )
        .await;

        assert!(
            result.is_ok(),
            "reconciliation must succeed when state is complete"
        );
        let tr = result.unwrap_or_else(|_| panic!("must be ok"));
        assert_eq!(
            tr.delegation_cids,
            vec![hash],
            "must return the retained CID"
        );
    }

    /// Reconciliation performs zero writes: calling it again after success still
    /// observes the same single row set (no duplicates introduced).
    #[tokio::test]
    async fn reconcile_is_read_only_zero_writes() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"reconcile-zero-writes-bytes");
        let space = crate::types::SpaceIdWrap(test_space_id("reconcile-zero-writes"));

        insert_complete_delegation_state(&db.conn, hash, &space).await;

        let del_before = delegation::Entity::find().count(&db.conn).await.unwrap();
        let ab_before = abilities::Entity::find().count(&db.conn).await.unwrap();
        let eo_before = event_order::Entity::find().count(&db.conn).await.unwrap();
        let ep_before = epoch::Entity::find().count(&db.conn).await.unwrap();

        let result =
            reconcile_pk_epoch_delegation::<_, MemoryStore, StaticSecret>(&db.conn, hash, 1, 0)
                .await;
        assert!(result.is_ok(), "reconciliation must succeed");

        assert_eq!(
            delegation::Entity::find().count(&db.conn).await.unwrap(),
            del_before,
            "reconciliation must not write delegation rows"
        );
        assert_eq!(
            abilities::Entity::find().count(&db.conn).await.unwrap(),
            ab_before,
            "reconciliation must not write ability rows"
        );
        assert_eq!(
            event_order::Entity::find().count(&db.conn).await.unwrap(),
            eo_before,
            "reconciliation must not write event_order rows"
        );
        assert_eq!(
            epoch::Entity::find().count(&db.conn).await.unwrap(),
            ep_before,
            "reconciliation must not write epoch rows"
        );
    }

    /// Negative: delegation row absent → reconciliation returns EpochInsert error.
    #[tokio::test]
    async fn reconcile_fails_when_delegation_row_absent() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"reconcile-no-deleg");
        let before = EpochReconcileReason::DelegationAbsent.count();

        let result =
            reconcile_pk_epoch_delegation::<_, MemoryStore, StaticSecret>(&db.conn, hash, 0, 0)
                .await;
        assert!(
            matches!(result, Err(TxError::EpochInsert(_))),
            "absent delegation row must return EpochInsert",
        );
        assert_eq!(
            EpochReconcileReason::DelegationAbsent.count(),
            before + 1,
            "delegation_absent reason count must increment exactly once"
        );
    }

    /// Negative: delegation row present but ability count mismatches expected.
    #[tokio::test]
    async fn reconcile_fails_when_ability_count_wrong() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"reconcile-wrong-ability-count");
        let space = crate::types::SpaceIdWrap(test_space_id("reconcile-wrong-ability"));

        insert_complete_delegation_state(&db.conn, hash, &space).await;
        let before = EpochReconcileReason::AbilityMismatch.count();
        // State has 1 ability; we claim 2 expected → mismatch.
        let result = reconcile_pk_epoch_delegation::<_, MemoryStore, StaticSecret>(
            &db.conn, hash, 2, // wrong
            0,
        )
        .await;
        assert!(
            matches!(result, Err(TxError::EpochInsert(_))),
            "ability count mismatch must return EpochInsert",
        );
        assert_eq!(
            EpochReconcileReason::AbilityMismatch.count(),
            before + 1,
            "ability_mismatch reason count must increment exactly once"
        );
    }

    /// Negative: delegation row present, ability count correct, but parent count
    /// mismatches (state has no parents, we expect one).
    #[tokio::test]
    async fn reconcile_fails_when_parent_count_wrong() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"reconcile-wrong-parent-count");
        let space = crate::types::SpaceIdWrap(test_space_id("reconcile-wrong-parent"));

        insert_complete_delegation_state(&db.conn, hash, &space).await;
        let before = EpochReconcileReason::ParentMismatch.count();
        let result = reconcile_pk_epoch_delegation::<_, MemoryStore, StaticSecret>(
            &db.conn, hash, 1, 1, // wrong: state has zero parents
        )
        .await;
        assert!(
            matches!(result, Err(TxError::EpochInsert(_))),
            "parent count mismatch must return EpochInsert",
        );
        assert_eq!(
            EpochReconcileReason::ParentMismatch.count(),
            before + 1,
            "parent_mismatch reason count must increment exactly once"
        );
    }

    /// Negative: delegation row and ability present, but no event_order row.
    #[tokio::test]
    async fn reconcile_fails_when_event_order_absent() {
        let db = get_db().await.unwrap();
        let hash = crate::hash::hash(b"reconcile-no-event-order");

        for actor_id in ["did:key:reo-owner", "did:key:reo-delegate"] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db.conn)
            .await
            .ok();
        }
        // Insert delegation and one ability — no event_order row.
        delegation::Entity::insert(delegation::ActiveModel {
            id: Set(hash),
            delegator: Set("did:key:reo-owner".to_string()),
            delegatee: Set("did:key:reo-delegate".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(hash.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        })
        .on_conflict(
            OnConflict::column(delegation::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(&db.conn)
        .await
        .ok();
        abilities::Entity::insert(abilities::ActiveModel {
            delegation: Set(hash),
            resource: Set("tinycloud:did:key:reo-owner:files/kv/doc".parse().unwrap()),
            ability: Set("tinycloud.kv/put".to_string().try_into().unwrap()),
            caveats: Set(Default::default()),
        })
        .exec(&db.conn)
        .await
        .unwrap();

        let before = EpochReconcileReason::EventOrderAbsent.count();
        let result =
            reconcile_pk_epoch_delegation::<_, MemoryStore, StaticSecret>(&db.conn, hash, 1, 0)
                .await;
        assert!(
            matches!(result, Err(TxError::EpochInsert(_))),
            "absent event_order must return EpochInsert",
        );
        assert_eq!(
            EpochReconcileReason::EventOrderAbsent.count(),
            before + 1,
            "event_order_absent reason count must increment exactly once"
        );
    }

    /// Proves the schema invariant that reconcile_pk_epoch_delegation relies
    /// on to skip a per-event_order epoch existence re-check: the composite
    /// foreign key on event_order.(epoch, space) -> epoch.(id, space) makes
    /// it impossible to durably commit an event_order row whose epoch is
    /// absent for that space. If this test ever starts failing (the insert
    /// below stops being rejected), the removed check must be restored.
    #[tokio::test]
    async fn event_order_epoch_space_fk_rejects_row_with_no_matching_epoch() {
        let db = get_db().await.unwrap();
        let space = crate::types::SpaceIdWrap(test_space_id("event-order-fk-space"));
        space::Entity::insert(space::ActiveModel::from(space::Model { id: space.clone() }))
            .exec(&db.conn)
            .await
            .unwrap();

        let missing_epoch_id = crate::hash::hash(b"event-order-fk-missing-epoch");
        let err = event_order::Entity::insert(event_order::ActiveModel {
            seq: Set(0),
            epoch: Set(missing_epoch_id),
            epoch_seq: Set(0),
            event: Set(crate::hash::hash(b"event-order-fk-event")),
            space: Set(space),
        })
        .exec(&db.conn)
        .await
        .unwrap_err();

        match err {
            DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(db_err))) => {
                assert_eq!(
                    db_err.kind(),
                    sea_orm::sqlx::error::ErrorKind::ForeignKeyViolation,
                    "expected a foreign-key violation, got kind {:?} (code {:?})",
                    db_err.kind(),
                    db_err.code()
                );
            }
            other => panic!("expected FK database error, got {other:?}"),
        }
    }

    // -------------------------------------------------------------------------
    // Retention pruning (TC-287)
    // -------------------------------------------------------------------------

    async fn fresh_retention_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1);
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        conn
    }

    fn rfc3339(instant: OffsetDateTime) -> String {
        instant.format(&Rfc3339).unwrap()
    }

    async fn insert_retention_subscription(conn: &DatabaseConnection) {
        hook_subscription::Entity::insert(hook_subscription::ActiveModel::from(
            hook_subscription::Model {
                id: "sub".to_string(),
                subscriber_did: "did:example:sub".to_string(),
                space_id: "space".to_string(),
                target_service: "kv".to_string(),
                path_prefix: None,
                abilities_json: None,
                callback_url: "https://example.com/hook".to_string(),
                encrypted_secret: vec![0u8; 4],
                encrypted_secret_format: 0,
                header_names_json: None,
                encrypted_headers: None,
                encrypted_headers_format: 0,
                secret_key_id: "kid".to_string(),
                active: true,
                created_at: rfc3339(OffsetDateTime::now_utc()),
            },
        ))
        .exec(conn)
        .await
        .unwrap();
    }

    async fn insert_retention_delivery(
        conn: &DatabaseConnection,
        id: &str,
        status: &str,
        created_at: &str,
        delivered_at: Option<&str>,
    ) {
        hook_delivery::Entity::insert(hook_delivery::ActiveModel::from(hook_delivery::Model {
            id: id.to_string(),
            subscription_id: "sub".to_string(),
            event_id: "evt".to_string(),
            payload_json: "{}".to_string(),
            status: status.to_string(),
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
            created_at: created_at.to_string(),
            delivered_at: delivered_at.map(|value| value.to_string()),
        }))
        .exec(conn)
        .await
        .unwrap();
    }

    async fn insert_retention_ticket(conn: &DatabaseConnection, id: &str, expires_at: &str) {
        signed_kv_ticket::Entity::insert(signed_kv_ticket::ActiveModel::from(
            signed_kv_ticket::Model {
                id: id.to_string(),
                issuer_did: "did:example:issuer".to_string(),
                subject_did: "did:example:subject".to_string(),
                space_id: "space".to_string(),
                path: "path".to_string(),
                service: "kv".to_string(),
                ability: "tinycloud.kv/get".to_string(),
                created_at: expires_at.to_string(),
                expires_at: expires_at.to_string(),
                invocation_expires_at: None,
                parent_expires_at: None,
                content_hash: None,
                etag: None,
                parent_cids_json: None,
            },
        ))
        .exec(conn)
        .await
        .unwrap();
    }

    async fn remaining_delivery_ids(conn: &DatabaseConnection) -> Vec<String> {
        let mut ids: Vec<String> = hook_delivery::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        ids.sort();
        ids
    }

    #[tokio::test]
    async fn retention_prune_respects_status_and_age() {
        let conn = fresh_retention_db().await;
        insert_retention_subscription(&conn).await;

        let now = OffsetDateTime::now_utc();
        let stale = rfc3339(now - time::Duration::days(60));
        let recent = rfc3339(now - time::Duration::hours(1));
        let future = rfc3339(now + time::Duration::days(60));

        // Terminal + aged: eligible for pruning.
        insert_retention_delivery(
            &conn,
            "delivered_old",
            HOOK_DELIVERY_STATUS_DELIVERED,
            &stale,
            Some(&stale),
        )
        .await;
        insert_retention_delivery(
            &conn,
            "dead_letter_old",
            HOOK_DELIVERY_STATUS_DEAD_LETTER,
            &stale,
            None,
        )
        .await;

        // Terminal but recent: retained (age not met).
        insert_retention_delivery(
            &conn,
            "delivered_recent",
            HOOK_DELIVERY_STATUS_DELIVERED,
            &recent,
            Some(&recent),
        )
        .await;
        insert_retention_delivery(
            &conn,
            "dead_letter_recent",
            HOOK_DELIVERY_STATUS_DEAD_LETTER,
            &recent,
            None,
        )
        .await;

        // Delivered status but no delivered_at timestamp: never matched by the
        // NULL-excluding SQL comparison.
        insert_retention_delivery(
            &conn,
            "delivered_no_ts",
            HOOK_DELIVERY_STATUS_DELIVERED,
            &stale,
            None,
        )
        .await;

        // Non-terminal rows: must never be touched regardless of age.
        insert_retention_delivery(
            &conn,
            "pending_old",
            HOOK_DELIVERY_STATUS_PENDING,
            &stale,
            None,
        )
        .await;
        insert_retention_delivery(
            &conn,
            "retrying_old",
            HOOK_DELIVERY_STATUS_RETRYING,
            &stale,
            None,
        )
        .await;

        // Tickets: only those whose expiry is older than the grace cutoff go.
        insert_retention_ticket(&conn, "ticket_stale", &stale).await;
        insert_retention_ticket(&conn, "ticket_recent", &recent).await;
        insert_retention_ticket(&conn, "ticket_future", &future).await;

        let delivered_cutoff = rfc3339(now - time::Duration::days(7));
        let dead_letter_cutoff = rfc3339(now - time::Duration::days(30));
        let ticket_cutoff = rfc3339(now - time::Duration::days(7));

        assert_eq!(
            prune_delivered_hook_deliveries(&conn, &delivered_cutoff, 5000)
                .await
                .unwrap(),
            1,
            "only the aged delivered row should be pruned"
        );
        assert_eq!(
            prune_dead_letter_hook_deliveries(&conn, &dead_letter_cutoff, 5000)
                .await
                .unwrap(),
            1,
            "only the aged dead_letter row should be pruned"
        );
        assert_eq!(
            prune_expired_signed_kv_tickets(&conn, &ticket_cutoff, 5000)
                .await
                .unwrap(),
            1,
            "only the long-expired ticket should be pruned"
        );

        assert_eq!(
            remaining_delivery_ids(&conn).await,
            vec![
                "dead_letter_recent".to_string(),
                "delivered_no_ts".to_string(),
                "delivered_recent".to_string(),
                "pending_old".to_string(),
                "retrying_old".to_string(),
            ],
            "pending/retrying rows and recent/timestamp-less terminal rows survive"
        );

        let mut ticket_ids: Vec<String> = signed_kv_ticket::Entity::find()
            .all(&conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        ticket_ids.sort();
        assert_eq!(
            ticket_ids,
            vec!["ticket_future".to_string(), "ticket_recent".to_string()],
            "recently-expired and not-yet-expired tickets survive"
        );
    }

    #[tokio::test]
    async fn retention_prune_batches_terminate_and_delete_everything_eligible() {
        let conn = fresh_retention_db().await;
        insert_retention_subscription(&conn).await;

        let now = OffsetDateTime::now_utc();
        let stale = rfc3339(now - time::Duration::days(60));
        for index in 0..12 {
            insert_retention_delivery(
                &conn,
                &format!("delivered_{index}"),
                HOOK_DELIVERY_STATUS_DELIVERED,
                &stale,
                Some(&stale),
            )
            .await;
        }

        let cutoff = rfc3339(now);

        // batch_rows == 0 is a guarded no-op, never an infinite loop.
        assert_eq!(
            prune_delivered_hook_deliveries(&conn, &cutoff, 0)
                .await
                .unwrap(),
            0
        );

        // batch_rows smaller than the backlog: the loop pages (5 + 5 + 2) and
        // terminates once a short page is seen, deleting every eligible row.
        assert_eq!(
            prune_delivered_hook_deliveries(&conn, &cutoff, 5)
                .await
                .unwrap(),
            12
        );
        assert!(
            hook_delivery::Entity::find()
                .all(&conn)
                .await
                .unwrap()
                .is_empty(),
            "all aged delivered rows should be gone after a batched sweep"
        );
    }

    async fn insert_test_invocation<C: ConnectionTrait>(
        conn: &C,
        id: Hash,
        actor_id: &str,
        tag: u8,
    ) {
        invocation::ActiveModel {
            id: Set(id),
            invoker: Set(actor_id.to_string()),
            issued_at: Set(OffsetDateTime::now_utc()),
            facts: Set(None),
            serialization: Set(vec![tag]),
            serialization_format: Set(0),
        }
        .insert(conn)
        .await
        .unwrap();
    }

    async fn assert_prune_invocation_parent_delegations_behavior<
        C: ConnectionTrait + TransactionTrait,
    >(
        conn: &C,
    ) {
        use crate::models::{current_kv, kv_delete, kv_write, space_purge_shared_residue};
        use crate::relationships::{event_order, invoked_abilities};
        use crate::types::{Ability, Resource};
        use std::str::FromStr;

        let backend = conn.get_database_backend();
        let actor_id = "did:key:parent-prune-test".to_string();
        actor::Entity::insert(actor::ActiveModel {
            id: Set(actor_id.clone()),
        })
        .on_conflict(
            sea_orm::sea_query::OnConflict::column(actor::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(conn)
        .await
        .unwrap();

        let sp = test_space_id("prune-parents");
        let sp_str = sp.to_string();
        space::ActiveModel {
            id: Set(SpaceIdWrap(sp.clone())),
        }
        .insert(conn)
        .await
        .unwrap();

        let epoch_id = crate::hash::hash(b"prune-parents-epoch");
        epoch::ActiveModel {
            seq: Set(1),
            id: Set(epoch_id),
            space: Set(SpaceIdWrap(sp.clone())),
        }
        .insert(conn)
        .await
        .unwrap();

        let d_root = crate::hash::hash(b"prune-parents-root");
        let d_child = crate::hash::hash(b"prune-parents-child");
        for id in [d_root, d_child] {
            delegation::ActiveModel {
                id: Set(id),
                delegator: Set(actor_id.clone()),
                delegatee: Set(actor_id.clone()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(conn)
            .await
            .unwrap();
        }
        let rev_id = crate::hash::hash(b"prune-parents-revocation");
        revocation::ActiveModel {
            id: Set(rev_id),
            revoker: Set(actor_id.clone()),
            revoked: Set(d_child),
            serialization: Set(b"rev".to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(conn)
        .await
        .unwrap();

        let inv_event_order = crate::hash::hash(b"prune-parents-inv-event-order");
        let inv_kv_write = crate::hash::hash(b"prune-parents-inv-kv-write");
        let inv_kv_delete = crate::hash::hash(b"prune-parents-inv-kv-delete");
        let inv_kv_deleted_target = crate::hash::hash(b"prune-parents-inv-kv-deleted-target");
        let inv_current_kv = crate::hash::hash(b"prune-parents-inv-current-kv");
        let inv_kv_erasure = crate::hash::hash(b"prune-parents-inv-kv-erasure");
        let inv_kv_erasure_release = crate::hash::hash(b"prune-parents-inv-kv-erasure-release");
        let inv_residue = crate::hash::hash(b"prune-parents-inv-residue");

        for (idx, inv_id) in [
            inv_event_order,
            inv_kv_write,
            inv_kv_delete,
            inv_kv_deleted_target,
            inv_current_kv,
            inv_kv_erasure,
            inv_kv_erasure_release,
            inv_residue,
        ]
        .into_iter()
        .enumerate()
        {
            insert_test_invocation(conn, inv_id, &actor_id, idx as u8).await;
        }

        // event_order (e.event = parent_delegation.child)
        event_order::ActiveModel {
            seq: Set(1),
            epoch: Set(epoch_id),
            epoch_seq: Set(1),
            event: Set(inv_event_order),
            space: Set(SpaceIdWrap(sp.clone())),
        }
        .insert(conn)
        .await
        .unwrap();

        // kv_write (w.invocation = parent_delegation.child)
        kv_write::ActiveModel {
            space: Set(SpaceIdWrap(sp.clone())),
            key: Set("k-write".parse::<Path>().unwrap().into()),
            invocation: Set(inv_kv_write),
            seq: Set(1),
            epoch: Set(epoch_id),
            epoch_seq: Set(1),
            value: Set(crate::hash::hash(b"val-write")),
            generation: Set(0),
            metadata: Set(Metadata(std::collections::BTreeMap::new())),
            size: Set(None),
            stamp_l: Set(None),
            stamp_c: Set(None),
            stamp_h: Set(None),
            origin_host: Set(None),
        }
        .insert(conn)
        .await
        .unwrap();

        // kv_delete target write + kv_delete (invocation_id and deleted_invocation_id)
        kv_write::ActiveModel {
            space: Set(SpaceIdWrap(sp.clone())),
            key: Set("k-deleted".parse::<Path>().unwrap().into()),
            invocation: Set(inv_kv_deleted_target),
            seq: Set(1),
            epoch: Set(epoch_id),
            epoch_seq: Set(1),
            value: Set(crate::hash::hash(b"val-deleted")),
            generation: Set(0),
            metadata: Set(Metadata(std::collections::BTreeMap::new())),
            size: Set(None),
            stamp_l: Set(None),
            stamp_c: Set(None),
            stamp_h: Set(None),
            origin_host: Set(None),
        }
        .insert(conn)
        .await
        .unwrap();
        kv_delete::ActiveModel {
            invocation_id: Set(inv_kv_delete),
            space: Set(SpaceIdWrap(sp.clone())),
            key: Set("k-deleted".parse::<Path>().unwrap().into()),
            deleted_invocation_id: Set(inv_kv_deleted_target),
        }
        .insert(conn)
        .await
        .unwrap();

        // current_kv (ck.invocation = parent_delegation.child)
        current_kv::ActiveModel {
            space: Set(SpaceIdWrap(sp.clone())),
            key: Set("k-current".parse::<Path>().unwrap().into()),
            invocation: Set(inv_current_kv),
            seq: Set(1),
            epoch: Set(epoch_id),
            epoch_seq: Set(1),
            value: Set(crate::hash::hash(b"val-current")),
            generation: Set(0),
            metadata: Set(Metadata(std::collections::BTreeMap::new())),
            size: Set(None),
            deleted: Set(false),
            stamp_l: Set(None),
            stamp_c: Set(None),
            stamp_h: Set(None),
            origin_host: Set(None),
        }
        .insert(conn)
        .await
        .unwrap();

        // kv_erasure (ke.delete_invocation = parent_delegation.child)
        let erasure_sql = if backend == DbBackend::Postgres {
            "INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) \
             VALUES ($1,$2,'k-erasure',$3,1,$4,1,'unknown','none','no_entry',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
        } else {
            "INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) \
             VALUES (?,?,'k-erasure',?,1,?,1,'unknown','none','no_entry',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
        };
        conn.execute(Statement::from_sql_and_values(
            backend,
            erasure_sql,
            [
                sp_str.clone().into(),
                inv_kv_erasure.into(),
                vec![0u8; 32].into(),
                epoch_id.into(),
            ],
        ))
        .await
        .unwrap();

        // kv_erasure_release (kr.invocation = parent_delegation.child)
        let release_sql = if backend == DbBackend::Postgres {
            "INSERT INTO kv_erasure_release (space,invocation,key_hash,key,released_at) VALUES ($1,$2,$3,'k-release',CURRENT_TIMESTAMP)"
        } else {
            "INSERT INTO kv_erasure_release (space,invocation,key_hash,key,released_at) VALUES (?,?,?,'k-release',CURRENT_TIMESTAMP)"
        };
        conn.execute(Statement::from_sql_and_values(
            backend,
            release_sql,
            [
                sp_str.clone().into(),
                inv_kv_erasure_release.into(),
                vec![1u8; 32].into(),
            ],
        ))
        .await
        .unwrap();

        // space_purge_shared_residue (r.record_kind = 'invocation' AND r.record_id = parent_delegation.child)
        space_purge_shared_residue::ActiveModel {
            purge_id: Set("purge-residue-test".to_string()),
            record_kind: Set("invocation".to_string()),
            record_id: Set(inv_residue),
        }
        .insert(conn)
        .await
        .unwrap();

        // Seed all 10 protected edges (MUST be preserved).
        let mut expected = vec![
            (d_child, d_root),
            (rev_id, d_root),
            (inv_event_order, d_child),
            (inv_kv_write, d_child),
            (inv_kv_delete, d_child),
            (inv_kv_deleted_target, d_child),
            (inv_current_kv, d_child),
            (inv_kv_erasure, d_child),
            (inv_kv_erasure_release, d_child),
            (inv_residue, d_child),
        ];
        for (child, parent) in &expected {
            parent_delegations::ActiveModel {
                child: Set(*child),
                parent: Set(*parent),
            }
            .insert(conn)
            .await
            .unwrap();
        }

        // Seed 5 unreferenced legacy read-invocation parent edges (including
        // invoked_abilities rows; all MUST be deleted in bounded batches).
        let read_resource = Resource::from_str(&format!("{sp_str}/kv/notes")).unwrap();
        let read_ability =
            <Ability as TryFrom<String>>::try_from("tinycloud.kv/get".to_string()).unwrap();
        for index in 0..5u8 {
            let inv_id = crate::hash::hash(&[b"prune-parents-inv-".as_slice(), &[index]].concat());
            insert_test_invocation(conn, inv_id, &actor_id, 100 + index).await;
            invoked_abilities::ActiveModel {
                invocation: Set(inv_id),
                resource: Set(read_resource.clone()),
                ability: Set(read_ability.clone()),
            }
            .insert(conn)
            .await
            .unwrap();
            parent_delegations::ActiveModel {
                child: Set(inv_id),
                parent: Set(d_child),
            }
            .insert(conn)
            .await
            .unwrap();
        }

        // Zero batch_rows or zero max_batches are guarded no-ops.
        assert_eq!(
            prune_invocation_parent_delegations(conn, 0, 10)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            prune_invocation_parent_delegations(conn, 2, 0)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            parent_delegations::Entity::find()
                .count(conn)
                .await
                .unwrap(),
            15
        );

        // Bounded run: 2 batches of 2 deletes 4 unreferenced read edges, leaving 11.
        assert_eq!(
            prune_invocation_parent_delegations(conn, 2, 2)
                .await
                .unwrap(),
            4
        );
        assert_eq!(
            parent_delegations::Entity::find()
                .count(conn)
                .await
                .unwrap(),
            11
        );

        // Second sweep cleans the last unreferenced read edge and preserves all 10 protected edges.
        assert_eq!(
            prune_invocation_parent_delegations(conn, 2, 10)
                .await
                .unwrap(),
            1
        );
        let mut remaining: Vec<(Hash, Hash)> = parent_delegations::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.child, row.parent))
            .collect();
        remaining.sort();
        expected.sort();
        assert_eq!(remaining, expected);

        // Idempotent when only protected edges remain.
        assert_eq!(
            prune_invocation_parent_delegations(conn, 2, 10)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn retention_prune_invocation_parent_delegations_preserves_protected_edges() {
        let sqlite = fresh_retention_db().await;
        assert_prune_invocation_parent_delegations_behavior(&sqlite).await;

        // Also verify kv_delete.deleted_invocation_id protection in isolation
        // (without a companion kv_write row) via SQLite with FKs disabled.
        let isolated = fresh_retention_db().await;
        isolated
            .execute_unprepared("PRAGMA foreign_keys = OFF")
            .await
            .unwrap();
        let d_root = crate::hash::hash(b"isolated-root");
        let inv_del = crate::hash::hash(b"isolated-kv-delete");
        let inv_target = crate::hash::hash(b"isolated-kv-deleted-target");
        let inv_read = crate::hash::hash(b"isolated-unreferenced-read");
        crate::models::kv_delete::ActiveModel {
            invocation_id: Set(inv_del),
            space: Set(SpaceIdWrap(test_space_id("isolated-kv-delete"))),
            key: Set("k".parse::<Path>().unwrap().into()),
            deleted_invocation_id: Set(inv_target),
        }
        .insert(&isolated)
        .await
        .unwrap();
        for child in [inv_del, inv_target, inv_read] {
            parent_delegations::ActiveModel {
                child: Set(child),
                parent: Set(d_root),
            }
            .insert(&isolated)
            .await
            .unwrap();
        }
        assert_eq!(
            prune_invocation_parent_delegations(&isolated, 10, 10)
                .await
                .unwrap(),
            1
        );
        let mut remaining: Vec<Hash> = parent_delegations::Entity::find()
            .all(&isolated)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.child)
            .collect();
        remaining.sort();
        let mut expected = vec![inv_del, inv_target];
        expected.sort();
        assert_eq!(remaining, expected);

        if let Some(pg) = crate::test_support::PostgresTestSchema::new(
            "retention_prune_invocation_parent_delegations",
        )
        .await
        {
            assert_prune_invocation_parent_delegations_behavior(&pg.conn).await;
        }
    }

    async fn assert_prune_invocation_parent_delegations_cursor_behavior<
        C: ConnectionTrait + TransactionTrait,
    >(
        conn: &C,
    ) {
        let actor_id = "did:key:parent-prune-cursor-test".to_string();
        actor::Entity::insert(actor::ActiveModel {
            id: Set(actor_id.clone()),
        })
        .on_conflict(
            sea_orm::sea_query::OnConflict::column(actor::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(conn)
        .await
        .unwrap();

        let sp = test_space_id("prune-parents-cursor");
        space::ActiveModel {
            id: Set(SpaceIdWrap(sp.clone())),
        }
        .insert(conn)
        .await
        .unwrap();
        let epoch_id = crate::hash::hash(b"prune-parents-cursor-epoch");
        epoch::ActiveModel {
            seq: Set(1),
            id: Set(epoch_id),
            space: Set(SpaceIdWrap(sp.clone())),
        }
        .insert(conn)
        .await
        .unwrap();

        // Create two parent delegations and 1,050 protected edges spanning
        // more than one PARENT_DELEGATION_SCAN_WINDOW (1,000), plus 3
        // unreferenced edges and one duplicate child across both parents.
        let p1 = crate::hash::hash(b"prune-cursor-parent-1");
        let p2 = crate::hash::hash(b"prune-cursor-parent-2");
        for id in [p1, p2] {
            delegation::ActiveModel {
                id: Set(id),
                delegator: Set(actor_id.clone()),
                delegatee: Set(actor_id.clone()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(conn)
            .await
            .unwrap();
        }

        let protected_count = 1050usize;
        let mut protected_invs = Vec::with_capacity(protected_count);
        for i in 0..protected_count {
            let label = format!("prune-cursor-prot-{i}");
            let inv_id = crate::hash::hash(label.as_bytes());
            insert_test_invocation(conn, inv_id, &actor_id, i as u8).await;
            protected_invs.push((inv_id, i as i64 + 1));
        }
        for chunk in protected_invs.chunks(200) {
            let events = chunk
                .iter()
                .map(
                    |(inv_id, seq)| crate::relationships::event_order::ActiveModel {
                        seq: Set(*seq),
                        epoch: Set(epoch_id),
                        epoch_seq: Set(*seq),
                        event: Set(*inv_id),
                        space: Set(SpaceIdWrap(sp.clone())),
                    },
                )
                .collect::<Vec<_>>();
            crate::relationships::event_order::Entity::insert_many(events)
                .exec(conn)
                .await
                .unwrap();
            let edges = chunk
                .iter()
                .map(|(inv_id, _)| parent_delegations::ActiveModel {
                    parent: Set(p1),
                    child: Set(*inv_id),
                })
                .collect::<Vec<_>>();
            parent_delegations::Entity::insert_many(edges)
                .exec(conn)
                .await
                .unwrap();
        }

        // Duplicate unreferenced child referenced by both p1 and p2.
        let shared_child = crate::hash::hash(b"prune-cursor-shared-unreferenced");
        insert_test_invocation(conn, shared_child, &actor_id, 1).await;
        parent_delegations::ActiveModel {
            parent: Set(p1),
            child: Set(shared_child),
        }
        .insert(conn)
        .await
        .unwrap();
        parent_delegations::ActiveModel {
            parent: Set(p2),
            child: Set(shared_child),
        }
        .insert(conn)
        .await
        .unwrap();

        let extra_child = crate::hash::hash(b"prune-cursor-extra-unreferenced");
        insert_test_invocation(conn, extra_child, &actor_id, 2).await;
        parent_delegations::ActiveModel {
            parent: Set(p2),
            child: Set(extra_child),
        }
        .insert(conn)
        .await
        .unwrap();

        // First call with batch_rows=1000, max_batches=1 scans 1,000 rows and
        // advances cursor past window 1 without wrapping to None.
        let mut cursor = None;
        let first_deleted =
            prune_invocation_parent_delegations_with_cursor(conn, 1000, 1, &mut cursor)
                .await
                .unwrap();
        assert!(
            cursor.is_some(),
            "cursor must remain set after a full 1000-row window"
        );

        // Second call resumes from cursor and reaches EOF, wrapping cursor back to None.
        let second_deleted =
            prune_invocation_parent_delegations_with_cursor(conn, 1000, 1, &mut cursor)
                .await
                .unwrap();
        assert_eq!(cursor, None, "cursor must wrap to None at EOF");
        assert_eq!(
            first_deleted + second_deleted,
            3,
            "all 3 unreferenced edges (including duplicate child across two parents) must be deleted"
        );
        assert_eq!(
            parent_delegations::Entity::find()
                .count(conn)
                .await
                .unwrap(),
            protected_count as u64,
            "all protected edges must remain intact"
        );

        // Empty-candidate sweep across multiple windows advances and wraps cleanly.
        let deleted_window_1 =
            prune_invocation_parent_delegations_with_cursor(conn, 1000, 1, &mut cursor)
                .await
                .unwrap();
        assert_eq!(deleted_window_1, 0);
        assert!(cursor.is_some());
        let deleted_window_2 =
            prune_invocation_parent_delegations_with_cursor(conn, 1000, 1, &mut cursor)
                .await
                .unwrap();
        assert_eq!(deleted_window_2, 0);
        assert_eq!(cursor, None);
    }

    async fn assert_prune_invocation_parent_delegations_truncation<
        C: ConnectionTrait + TransactionTrait,
    >(
        conn: &C,
    ) {
        let actor_id = "did:key:parent-prune-trunc-test".to_string();
        actor::Entity::insert(actor::ActiveModel {
            id: Set(actor_id.clone()),
        })
        .on_conflict(
            sea_orm::sea_query::OnConflict::column(actor::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(conn)
        .await
        .unwrap();
        let p = crate::hash::hash(b"prune-trunc-parent");
        delegation::ActiveModel {
            id: Set(p),
            delegator: Set(actor_id.clone()),
            delegatee: Set(actor_id.clone()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(p.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(conn)
        .await
        .unwrap();

        for i in 0..4u8 {
            let child = crate::hash::hash(&[b"prune-cursor-trunc-".as_slice(), &[i]].concat());
            insert_test_invocation(conn, child, &actor_id, 200 + i).await;
            parent_delegations::ActiveModel {
                parent: Set(p),
                child: Set(child),
            }
            .insert(conn)
            .await
            .unwrap();
        }
        let mut trunc_cursor = None;
        let del1 = prune_invocation_parent_delegations_with_cursor(conn, 2, 1, &mut trunc_cursor)
            .await
            .unwrap();
        assert_eq!(del1, 2);
        assert!(
            trunc_cursor.is_some(),
            "cursor must point to last deleted candidate when truncated within a window"
        );
        let del2 = prune_invocation_parent_delegations_with_cursor(conn, 2, 1, &mut trunc_cursor)
            .await
            .unwrap();
        assert_eq!(del2, 2);
        assert_eq!(trunc_cursor, None);
    }

    #[tokio::test]
    async fn retention_prune_invocation_parent_delegations_cursor_multi_window_sqlite_and_pg() {
        let sqlite = fresh_retention_db().await;
        assert_prune_invocation_parent_delegations_cursor_behavior(&sqlite).await;
        let sqlite_trunc = fresh_retention_db().await;
        assert_prune_invocation_parent_delegations_truncation(&sqlite_trunc).await;
        if let Some(pg) = crate::test_support::PostgresTestSchema::new(
            "retention_prune_invocation_parent_delegations_cursor",
        )
        .await
        {
            assert_prune_invocation_parent_delegations_cursor_behavior(&pg.conn).await;
        }
        if let Some(pg_trunc) = crate::test_support::PostgresTestSchema::new(
            "retention_prune_invocation_parent_delegations_trunc",
        )
        .await
        {
            assert_prune_invocation_parent_delegations_truncation(&pg_trunc.conn).await;
        }
    }

    /// Four unreferenced `parent_delegation` edges under one parent.
    async fn seed_paced_parent_edges<C: ConnectionTrait>(conn: &C, tag: &[u8]) -> Hash {
        let actor_id = "did:key:parent-prune-pacing-test".to_string();
        actor::Entity::insert(actor::ActiveModel {
            id: Set(actor_id.clone()),
        })
        .on_conflict(
            sea_orm::sea_query::OnConflict::column(actor::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec(conn)
        .await
        .unwrap();
        let parent = crate::hash::hash(&[b"prune-pacing-parent-".as_slice(), tag].concat());
        delegation::ActiveModel {
            id: Set(parent),
            delegator: Set(actor_id.clone()),
            delegatee: Set(actor_id.clone()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(parent.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(conn)
        .await
        .unwrap();
        for i in 0..4u8 {
            let child = crate::hash::hash(&[b"prune-pacing-child-".as_slice(), tag, &[i]].concat());
            insert_test_invocation(conn, child, &actor_id, 100 + i).await;
            parent_delegations::ActiveModel {
                parent: Set(parent),
                child: Set(child),
            }
            .insert(conn)
            .await
            .unwrap();
        }
        parent
    }

    async fn parent_edge_count<C: ConnectionTrait>(conn: &C, parent: Hash) -> u64 {
        parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Parent.eq(parent))
            .count(conn)
            .await
            .unwrap()
    }

    /// A spent wall-time budget ends the sweep after its first purge-guarded
    /// transaction with `Ok`; the cursor stays before the rest, which the
    /// next sweep deletes.
    async fn assert_parent_edge_prune_budget_returns_partial<
        C: ConnectionTrait + TransactionTrait,
    >(
        conn: &C,
    ) {
        let parent = seed_paced_parent_edges(conn, b"budget").await;
        let spent = retention_prune::PrunePacing {
            pause: std::time::Duration::ZERO,
            budget: std::time::Duration::ZERO,
        };
        let mut cursor = None;
        let first = prune_invocation_parent_delegations_paced(conn, 2, 5, &mut cursor, spent)
            .await
            .unwrap();
        assert_eq!(first, 2);
        assert!(
            cursor.is_some(),
            "the cursor stays before the remaining edges"
        );
        assert_eq!(parent_edge_count(conn, parent).await, 2);

        let unbounded = retention_prune::PrunePacing {
            pause: std::time::Duration::ZERO,
            budget: std::time::Duration::MAX,
        };
        let second = prune_invocation_parent_delegations_paced(conn, 2, 5, &mut cursor, unbounded)
            .await
            .unwrap();
        assert_eq!(second, 2);
        assert_eq!(cursor, None);
        assert_eq!(parent_edge_count(conn, parent).await, 0);
    }

    #[tokio::test]
    async fn retention_parent_edge_prune_budget_returns_partial_ok_sqlite_and_pg() {
        let sqlite = fresh_retention_db().await;
        assert_parent_edge_prune_budget_returns_partial(&sqlite).await;
        if let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
            "retention_parent_edge_prune_budget",
            None,
        )
        .await
        {
            assert_parent_edge_prune_budget_returns_partial(&pg.conn).await;
        }
    }

    /// Purge-guarded transactions of one sweep start the configured pause
    /// apart.
    #[tokio::test]
    async fn retention_parent_edge_prune_pauses_between_transactions_sqlite() {
        let conn = fresh_retention_db().await;
        let parent = seed_paced_parent_edges(&conn, b"pause").await;
        let pacing = retention_prune::PrunePacing {
            pause: std::time::Duration::from_millis(200),
            budget: std::time::Duration::MAX,
        };
        let mut cursor = None;
        let started = std::time::Instant::now();
        let deleted = prune_invocation_parent_delegations_paced(&conn, 2, 5, &mut cursor, pacing)
            .await
            .unwrap();
        assert_eq!(deleted, 4);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(200),
            "the second transaction waits for the pause"
        );
        assert_eq!(parent_edge_count(&conn, parent).await, 0);
    }

    /// The reference probes check a set budget before every chunk: once it
    /// is spent they return `None` (the window is not fully filtered and
    /// nothing of it may be deleted); with budget left they filter exactly
    /// like the unbudgeted probes.
    async fn assert_parent_edge_probes_stop_on_budget<C: ConnectionTrait>(conn: &C) {
        let parent = seed_paced_parent_edges(conn, b"probe-budget").await;
        let children: Vec<Hash> = parent_delegations::Entity::find()
            .select_only()
            .column(parent_delegations::Column::Child)
            .filter(parent_delegations::Column::Parent.eq(parent))
            .into_tuple::<Hash>()
            .all(conn)
            .await
            .unwrap();
        assert_eq!(children.len(), 4);

        let spent = retention_prune::SweepPacer::new(retention_prune::PrunePacing {
            pause: std::time::Duration::ZERO,
            budget: std::time::Duration::ZERO,
        });
        let stopped = filter_unreferenced_parent_children_within(conn, &children, Some(&spent))
            .await
            .unwrap();
        assert_eq!(stopped, None);

        let unbounded = retention_prune::SweepPacer::new(retention_prune::PrunePacing {
            pause: std::time::Duration::ZERO,
            budget: std::time::Duration::MAX,
        });
        let within = filter_unreferenced_parent_children_within(conn, &children, Some(&unbounded))
            .await
            .unwrap();
        let plain = filter_unreferenced_parent_children(conn, &children)
            .await
            .unwrap();
        assert_eq!(plain.len(), 4);
        assert_eq!(within, Some(plain));
        assert_eq!(parent_edge_count(conn, parent).await, 4);
    }

    #[tokio::test]
    async fn retention_parent_edge_probes_stop_on_budget_sqlite_and_pg() {
        let sqlite = fresh_retention_db().await;
        assert_parent_edge_probes_stop_on_budget(&sqlite).await;
        if let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
            "retention_parent_edge_probes_budget",
            None,
        )
        .await
        {
            assert_parent_edge_probes_stop_on_budget(&pg.conn).await;
        }
    }

    /// A full window is probed against `current_kv` in one list: a reference
    /// is found wherever it is in the window.
    async fn assert_current_kv_probe_covers_the_window<C: ConnectionTrait>(conn: &C) {
        let children: Vec<Hash> = (0..PARENT_DELEGATION_SCAN_WINDOW)
            .map(|i| crate::hash::hash(format!("current-kv-window-{i}").as_bytes()))
            .collect();
        let owner = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let space: tinycloud_auth::resource::SpaceId =
            format!("tinycloud:{}:default", owner.strip_prefix("did:").unwrap())
                .parse()
                .unwrap();
        let referenced = [0, 199, 200, 500, 999].map(|i| children[i]);
        for (i, invocation) in referenced.into_iter().enumerate() {
            current_kv::ActiveModel {
                space: Set(SpaceIdWrap(space.clone())),
                key: Set(format!("window-{i}").parse::<Path>().unwrap().into()),
                invocation: Set(invocation),
                seq: Set(1),
                epoch: Set(crate::hash::hash(b"window-epoch")),
                epoch_seq: Set(1),
                value: Set(crate::hash::hash(b"window-value")),
                generation: Set(0),
                metadata: Set(Metadata(std::collections::BTreeMap::new())),
                size: Set(None),
                deleted: Set(false),
                stamp_l: Set(None),
                stamp_c: Set(None),
                stamp_h: Set(None),
                origin_host: Set(None),
            }
            .insert(conn)
            .await
            .unwrap();
        }
        let mut expected: HashSet<Hash> = children.iter().copied().collect();
        for invocation in &referenced {
            expected.remove(invocation);
        }
        assert_eq!(expected.len(), children.len() - referenced.len());
        let unreferenced = filter_unreferenced_parent_children(conn, &children)
            .await
            .unwrap();
        assert_eq!(unreferenced, expected);
    }

    #[tokio::test]
    async fn retention_parent_edge_current_kv_probe_covers_the_window_sqlite_and_pg() {
        let sqlite = fresh_retention_db().await;
        assert_current_kv_probe_covers_the_window(&sqlite).await;
        if let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
            "retention_parent_edge_current_kv_probe",
            None,
        )
        .await
        {
            assert_current_kv_probe_covers_the_window(&pg.conn).await;
        }
    }

    /// On PostgreSQL the purge-guarded transaction waits at most its
    /// `lock_timeout` for the shared purge guard. While another session holds
    /// the exclusive lock the sweep rolls back and returns `Ok(0)` with the
    /// cursor unchanged; once the lock is released the next sweep deletes.
    #[tokio::test]
    async fn postgres_retention_parent_edge_prune_yields_on_lock_timeout() {
        let Some(pg) = crate::test_support::PostgresTestDatabase::migrated_through(
            "postgres_retention_parent_edge_prune_lock_timeout",
            None,
        )
        .await
        else {
            return;
        };
        let parent = seed_paced_parent_edges(&pg.conn, b"lock-timeout").await;

        let holder_pool = pg.connect(1).await;
        let holder = holder_pool.begin().await.unwrap();
        holder
            .execute_unprepared("SELECT pg_advisory_xact_lock(1413698384, 2871)")
            .await
            .unwrap();

        let mut cursor = None;
        let started = std::time::Instant::now();
        let deleted = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            prune_invocation_parent_delegations_with_cursor(&pg.conn, 1000, 5, &mut cursor),
        )
        .await
        .expect("the sweep returns instead of waiting for the lock")
        .expect("a lock timeout ends the sweep with Ok");
        let waited = started.elapsed();
        assert_eq!(deleted, 0);
        assert_eq!(
            cursor, None,
            "the cursor does not move past undeleted edges"
        );
        assert!(
            waited < std::time::Duration::from_secs(3),
            "the sweep returned after {waited:?}"
        );
        assert_eq!(parent_edge_count(&pg.conn, parent).await, 4);

        holder.commit().await.unwrap();
        let deleted =
            prune_invocation_parent_delegations_with_cursor(&pg.conn, 1000, 5, &mut cursor)
                .await
                .unwrap();
        assert_eq!(deleted, 4);
        assert_eq!(parent_edge_count(&pg.conn, parent).await, 0);
    }

    // ---------------------------------------------------------------------
    // TC-320: the SQL-side space filter on `ability.resource`.
    // ---------------------------------------------------------------------

    /// One delegation plus its abilities, and optionally a revocation.
    /// Resources are given as strings so the rows go through exactly the
    /// `Resource` parse/`Display` round-trip production uses.
    async fn seed_delegation<C: ConnectionTrait>(
        db: &C,
        label: &str,
        resources: &[String],
        expiry: Option<OffsetDateTime>,
        not_before: Option<OffsetDateTime>,
        revoked: bool,
    ) -> Hash {
        use crate::types::{Ability, Caveats};
        use std::collections::BTreeMap;

        let id = crate::hash::hash(label.as_bytes());
        // Actors are FK prerequisites for the delegation row.
        for actor_id in [
            format!("did:key:delegator-{label}"),
            format!("did:key:delegatee-{label}"),
        ] {
            actor::ActiveModel { id: Set(actor_id) }
                .insert(db)
                .await
                .ok();
        }
        delegation::ActiveModel {
            id: Set(id),
            delegator: Set(format!("did:key:delegator-{label}")),
            delegatee: Set(format!("did:key:delegatee-{label}")),
            expiry: Set(expiry),
            issued_at: Set(None),
            not_before: Set(not_before),
            facts: Set(None),
            serialization: Set(label.as_bytes().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(db)
        .await
        .unwrap();
        for resource in resources {
            abilities::ActiveModel {
                resource: Set(resource.parse().unwrap()),
                ability: Set(<Ability as TryFrom<String>>::try_from(
                    "tinycloud.kv/get".to_string(),
                )
                .unwrap()),
                delegation: Set(id),
                caveats: Set(Caveats(BTreeMap::new())),
            }
            .insert(db)
            .await
            .unwrap();
        }
        if revoked {
            revocation::ActiveModel {
                id: Set(crate::hash::hash(format!("revocation-{label}").as_bytes())),
                revoker: Set(format!("did:key:delegator-{label}")),
                revoked: Set(id),
                serialization: Set(label.as_bytes().to_vec()),
                revoked_at: Set(Some(OffsetDateTime::now_utc())),
            }
            .insert(db)
            .await
            .unwrap();
        }
        id
    }

    /// Delegation id -> its full sorted resource list.
    type Selection = HashMap<Hash, Vec<String>>;

    fn summarize(rows: Vec<(delegation::Model, Vec<abilities::Model>)>) -> Selection {
        rows.into_iter()
            .map(|(del, abilities)| {
                let mut resources: Vec<String> =
                    abilities.iter().map(|a| a.resource.to_string()).collect();
                resources.sort();
                (del.id, resources)
            })
            .collect()
    }

    /// The pre-TC-320 selection, verbatim: load *every* unrevoked delegation
    /// with its abilities, then filter by time and space in Rust. Kept as the
    /// parity oracle.
    async fn legacy_selection<C: ConnectionTrait>(
        db: &C,
        space_id: &SpaceId,
        now: OffsetDateTime,
    ) -> Selection {
        let rows = delegation::Entity::find()
            .left_join(revocation::Entity)
            .filter(revocation::Column::Id.is_null())
            .find_with_related(abilities::Entity)
            .all(db)
            .await
            .unwrap();
        summarize(
            rows.into_iter()
                .filter(|(del, ability)| {
                    del.expiry.map(|e| e > now).unwrap_or(true)
                        && del.not_before.map(|n| n <= now).unwrap_or(true)
                        && ability.iter().any(|a| a.resource.space() == Some(space_id))
                })
                .collect(),
        )
    }

    /// The TC-320 selection: the same thing, with the space prefix range
    /// pushed into SQL ahead of the identical Rust-side filter.
    async fn filtered_selection<C: ConnectionTrait>(
        db: &C,
        space_id: &SpaceId,
        now: OffsetDateTime,
    ) -> Selection {
        let rows = delegation::Entity::find()
            .left_join(revocation::Entity)
            .filter(revocation::Column::Id.is_null())
            .filter(delegations_touching_space(
                db.get_database_backend(),
                space_id,
            ))
            .find_with_related(abilities::Entity)
            .all(db)
            .await
            .unwrap();
        summarize(
            rows.into_iter()
                .filter(|(del, ability)| {
                    del.expiry.map(|e| e > now).unwrap_or(true)
                        && del.not_before.map(|n| n <= now).unwrap_or(true)
                        && ability.iter().any(|a| a.resource.space() == Some(space_id))
                })
                .collect(),
        )
    }

    /// Delegation ids the SQL range alone admits, with no Rust-side space
    /// filter. Shows how tight the prefix bound really is.
    async fn sql_range_only<C: ConnectionTrait>(db: &C, space_id: &SpaceId) -> HashSet<Hash> {
        delegation::Entity::find()
            .filter(delegations_touching_space(
                db.get_database_backend(),
                space_id,
            ))
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .map(|del| del.id)
            .collect()
    }

    /// Pins the prefix-range scheme itself. The upper bound deliberately is
    /// NOT the usual "increment the last byte" (`{space}0`) trick: resource
    /// strings are ordered by the *database's* collation, and under a
    /// punctuation-ignoring collation (glibc `en_US.utf8`, the `postgres:16`
    /// image default) `{space}/kv/path` sorts after `{space}0`, which would
    /// silently drop live delegations.
    #[test]
    fn space_resource_bounds_bracket_every_resource_in_the_space() {
        let jwk = JWK::generate_ed25519().unwrap();
        let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
        let foo = SpaceId::new(did.clone(), "foo".parse().unwrap()).unwrap();
        let foobar = SpaceId::new(did.clone(), "foobar".parse().unwrap()).unwrap();
        let (lower, upper) = space_resource_bounds(&foo);

        assert_eq!(lower, format!("{foo}/"));
        assert_eq!(upper, format!("{foo}/\u{10FFFD}"));

        // Every resource in the space renders as `{space}/...` and lands
        // inside the range under byte ordering.
        for suffix in ["kv/a", "kv/deep/path#list", "sql", "", "9svc", "~svc"] {
            let resource: Resource = format!("{foo}/{suffix}").parse().unwrap();
            let rendered = resource.to_string();
            assert_eq!(resource.space(), Some(&foo));
            assert!(
                rendered.as_str() >= lower.as_str() && rendered.as_str() < upper.as_str(),
                "`{rendered}` fell outside [{lower}, {upper})"
            );
        }

        // The bound is derived from the same `Display` impl that writes the
        // column, so a prefix sibling cannot be confused with the target.
        let sibling: Resource = format!("{foobar}/kv/a").parse().unwrap();
        assert_ne!(sibling.space(), Some(&foo));
        assert!(
            sibling.to_string().as_str() >= upper.as_str(),
            "`foobar` must sort outside `foo`'s byte-ordered range"
        );

        // Both of these hold under byte ordering ONLY. The comparison is
        // pinned to byte ordering by `byte_ordered_resource`; see
        // `space_filter_pins_byte_ordering_in_every_backend_dialect`.
    }

    /// Regression guard for the production incident this scheme caused before
    /// the collation pin existed.
    ///
    /// The bounds are byte-oriented, but SQL compares strings using the
    /// *database's* collation. Production runs PostgreSQL under `en_US.UTF-8`
    /// (glibc), where U+10FFFD carries no collation weight, so
    /// `{space}/\u{10FFFD}` collates EQUAL to `{space}/` and the half-open
    /// range matches nothing: the unpinned query returned 0 rows against a
    /// space whose true answer was 55,568, which would have activated every
    /// session with no delegations at all.
    ///
    /// So every dialect must state the byte ordering explicitly. Asserting on
    /// the generated SQL catches this on any machine -- notably including CI,
    /// whose `postgres:16-alpine` service is C-collated and therefore cannot
    /// reproduce the failure by behaviour alone.
    #[test]
    fn space_filter_pins_byte_ordering_in_every_backend_dialect() {
        let space = test_space_id("collation-pin");
        for (backend, expected) in [
            (DbBackend::Postgres, r#"COLLATE "C""#),
            (DbBackend::Sqlite, "COLLATE BINARY"),
            (DbBackend::MySql, "CAST("),
        ] {
            let sql = delegation::Entity::find()
                .filter(delegations_touching_space(backend, &space))
                .build(backend)
                .sql;
            println!("TC-320 {backend:?}: {sql}");
            assert!(
                sql.contains(expected),
                "{backend:?} must pin the space range to byte ordering with `{expected}`, \
                 got {sql}"
            );
            // Both bounds, not just one.
            assert_eq!(
                sql.matches(expected).count(),
                2,
                "{backend:?} must pin BOTH range bounds, got {sql}"
            );
        }
    }

    #[tokio::test]
    async fn space_filtered_delegation_selection_matches_the_full_scan() {
        let db = get_db().await.unwrap();
        let conn = &db.conn;
        let now = OffsetDateTime::now_utc();

        // Prefix-sibling spaces have to share a base DID, otherwise the two
        // space strings diverge long before the name and the range could
        // never overlap in the first place.
        let jwk = JWK::generate_ed25519().unwrap();
        let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
        let foo = SpaceId::new(did.clone(), "foo".parse().unwrap()).unwrap();
        let foobar = SpaceId::new(did.clone(), "foobar".parse().unwrap()).unwrap();
        let fo = SpaceId::new(did.clone(), "fo".parse().unwrap()).unwrap();
        let bar = SpaceId::new(did.clone(), "bar".parse().unwrap()).unwrap();
        // Same *name*, different controller.
        let other_foo = test_space_id("foo");

        let foo_live = seed_delegation(
            conn,
            "foo-live",
            &[format!("{foo}/kv/a")],
            None,
            None,
            false,
        )
        .await;
        let foo_nested = seed_delegation(
            conn,
            "foo-nested",
            &[format!("{foo}/kv/deep/path#list")],
            None,
            None,
            false,
        )
        .await;
        // Service with no path, and an empty-path service: both still render
        // as `{space}/...` and must stay inside the range.
        let foo_service_only = seed_delegation(
            conn,
            "foo-service-only",
            &[format!("{foo}/sql")],
            None,
            None,
            false,
        )
        .await;
        let foo_expired = seed_delegation(
            conn,
            "foo-expired",
            &[format!("{foo}/kv/b")],
            Some(now - time::Duration::hours(1)),
            None,
            false,
        )
        .await;
        let foo_future = seed_delegation(
            conn,
            "foo-future",
            &[format!("{foo}/kv/c")],
            None,
            Some(now + time::Duration::hours(1)),
            false,
        )
        .await;
        let foo_revoked = seed_delegation(
            conn,
            "foo-revoked",
            &[format!("{foo}/kv/d")],
            None,
            None,
            true,
        )
        .await;
        // Straddles two spaces: must appear for both, and must keep *both*
        // capabilities either way.
        let foo_and_bar = seed_delegation(
            conn,
            "foo-and-bar",
            &[format!("{foo}/kv/e"), format!("{bar}/kv/e")],
            None,
            None,
            false,
        )
        .await;
        let foobar_live = seed_delegation(
            conn,
            "foobar-live",
            &[format!("{foobar}/kv/a")],
            None,
            None,
            false,
        )
        .await;
        let fo_live =
            seed_delegation(conn, "fo-live", &[format!("{fo}/kv/a")], None, None, false).await;
        let other_foo_live = seed_delegation(
            conn,
            "other-foo-live",
            &[format!("{other_foo}/kv/a")],
            None,
            None,
            false,
        )
        .await;
        // Non-TinyCloud resource (`Resource::Other`) -- has no space at all.
        let urn_only = seed_delegation(
            conn,
            "urn-only",
            &["urn:example:thing".to_string()],
            None,
            None,
            false,
        )
        .await;
        let no_abilities = seed_delegation(conn, "no-abilities", &[], None, None, false).await;

        // Parity, space by space -- this is the contract: identical selection
        // *and* identical per-delegation capability lists.
        for (label, space) in [
            ("foo", &foo),
            ("foobar", &foobar),
            ("fo", &fo),
            ("bar", &bar),
            ("other_foo", &other_foo),
        ] {
            let legacy = legacy_selection(conn, space, now).await;
            let filtered = filtered_selection(conn, space, now).await;
            assert_eq!(
                legacy, filtered,
                "TC-320 changed the delegation set returned for space {label}"
            );
        }

        // ...and the parity is not vacuous.
        let foo_set = filtered_selection(conn, &foo, now).await;
        let foo_ids: HashSet<Hash> = foo_set.keys().copied().collect();
        assert_eq!(
            foo_ids,
            HashSet::from([foo_live, foo_nested, foo_service_only, foo_and_bar]),
            "unexpected delegation set for `foo`"
        );
        for (label, excluded) in [
            ("prefix sibling `foobar`", foobar_live),
            ("shorter prefix `fo`", fo_live),
            ("same name, other controller", other_foo_live),
            ("expired", foo_expired),
            ("not yet valid", foo_future),
            ("revoked", foo_revoked),
            ("non-TinyCloud resource", urn_only),
            ("no abilities", no_abilities),
        ] {
            assert!(!foo_ids.contains(&excluded), "{label} leaked into `foo`");
        }

        // A delegation spanning two spaces keeps its full capability list.
        // Filtering the joined `ability` rows instead of using a subquery
        // would silently truncate this to one resource.
        assert_eq!(
            foo_set.get(&foo_and_bar).map(|r| r.len()),
            Some(2),
            "cross-space delegation lost a capability when queried via `foo`"
        );
        assert_eq!(
            filtered_selection(conn, &bar, now)
                .await
                .get(&foo_and_bar)
                .map(|r| r.len()),
            Some(2),
            "cross-space delegation lost a capability when queried via `bar`"
        );

        // Under SQLite's byte-ordered collation the range is exact, so the
        // prefix sibling never even reaches Rust. On a collation that ignores
        // punctuation the range widens and the Rust-side space check above is
        // what keeps the result correct.
        let range_only = sql_range_only(conn, &foo).await;
        assert!(
            !range_only.contains(&foobar_live),
            "`foobar` must not fall inside `foo`'s byte-ordered prefix range"
        );
        assert!(
            range_only.contains(&foo_revoked),
            "the range is a space filter only -- revocation is still handled by the join"
        );
    }

    #[tokio::test]
    async fn space_filtered_delegation_lookup_searches_the_ability_primary_key() {
        let db = get_db().await.unwrap();
        let conn = &db.conn;

        // 300 delegations over 30 spaces under one controller, so the space
        // strings share a long prefix and the planner is choosing between a
        // real seek and a real scan.
        let jwk = JWK::generate_ed25519().unwrap();
        let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
        for i in 0..300 {
            let space =
                SpaceId::new(did.clone(), format!("space-{}", i % 30).parse().unwrap()).unwrap();
            seed_delegation(
                conn,
                &format!("tc320-delegation-{i}"),
                &[format!("{space}/kv/key-{i}")],
                None,
                None,
                false,
            )
            .await;
        }
        conn.execute(Statement::from_string(
            DbBackend::Sqlite,
            "ANALYZE".to_string(),
        ))
        .await
        .unwrap();

        let target = SpaceId::new(did.clone(), "space-7".parse().unwrap()).unwrap();
        let explain = |space: Option<&SpaceId>| {
            let mut query = delegation::Entity::find()
                .left_join(revocation::Entity)
                .filter(revocation::Column::Id.is_null());
            if let Some(space) = space {
                query = query.filter(delegations_touching_space(DbBackend::Sqlite, space));
            }
            let mut stmt = query
                .find_with_related(abilities::Entity)
                .build(DbBackend::Sqlite);
            stmt.sql = format!("EXPLAIN QUERY PLAN {}", stmt.sql);
            async {
                conn.query_all(stmt)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|row| row.try_get::<String>("", "detail").unwrap())
                    .collect::<Vec<String>>()
            }
        };

        // Without the space filter this is the pre-TC-320 shape: a full scan
        // of every delegation ever written.
        let before = explain(None).await;
        println!("TC-320 BEFORE (no space filter): {before:?}");
        assert!(
            before.iter().any(|line| line.contains("SCAN delegation")),
            "the unfiltered capabilities-read query should scan `delegation`, got {before:?}"
        );

        let after = explain(Some(&target)).await;
        println!("TC-320 AFTER  (space filter):    {after:?}");
        assert!(
            after
                .iter()
                .any(|line| line.contains("SEARCH") && line.contains("resource>")),
            "the space filter must resolve as an indexed range seek on `resource`, got {after:?}"
        );
        assert!(
            !after.iter().any(|line| line.contains("SCAN ability")),
            "the space filter must not full-scan `ability`, got {after:?}"
        );
        assert!(
            !after.iter().any(|line| line.contains("SCAN delegation")),
            "the space filter must not full-scan `delegation`, got {after:?}"
        );
    }

    /// The same parity contract on a real PostgreSQL server. SQLite cannot
    /// prove any of the three things this covers: that the generated subquery
    /// is valid PostgreSQL, that the U+10FFFD upper bound survives parameter
    /// binding, and that the range resolves as an index scan on `ability`'s
    /// primary key.
    ///
    /// The index assertion is gated on the database's collation on purpose.
    /// A byte-ordered (`C`) database gets an index scan; on a linguistic
    /// collation the range still filters correctly in SQL -- the Rust-side
    /// space check keeps the result exact -- but the planner cannot use the
    /// primary key for it without a `text_pattern_ops` index.
    #[tokio::test]
    async fn postgres_space_filtered_delegation_selection_matches_the_full_scan() {
        let Some(database_url) = crate::test_support::postgres_test_url(
            "postgres_space_filtered_delegation_selection_matches_the_full_scan",
        ) else {
            return;
        };

        let admin = Database::connect(ConnectOptions::new(database_url.clone()))
            .await
            .expect("connect to PostgreSQL test database");
        let schema = format!(
            "tc320_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .expect("create isolated TC-320 schema");

        let mut options = ConnectOptions::new(database_url);
        options
            .max_connections(4)
            .sqlx_logging(false)
            .set_schema_search_path(schema.clone());
        let conn = Database::connect(options)
            .await
            .expect("connect to isolated TC-320 schema");
        Migrator::up(&conn, None)
            .await
            .expect("migrate isolated TC-320 schema");

        let collation: String = admin
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT datcollate FROM pg_database WHERE datname = current_database()".to_string(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "datcollate")
            .unwrap();
        println!("TC-320 PostgreSQL collation: {collation}");

        let exercise: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
            let now = OffsetDateTime::now_utc();
            let jwk = JWK::generate_ed25519().unwrap();
            let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
            let foo = SpaceId::new(did.clone(), "foo".parse().unwrap()).unwrap();
            let foobar = SpaceId::new(did.clone(), "foobar".parse().unwrap()).unwrap();
            let bar = SpaceId::new(did.clone(), "bar".parse().unwrap()).unwrap();

            seed_delegation(
                &conn,
                "pg-foo-live",
                &[format!("{foo}/kv/a")],
                None,
                None,
                false,
            )
            .await;
            seed_delegation(
                &conn,
                "pg-foo-and-bar",
                &[format!("{foo}/kv/e"), format!("{bar}/kv/e")],
                None,
                None,
                false,
            )
            .await;
            seed_delegation(
                &conn,
                "pg-foobar-live",
                &[format!("{foobar}/kv/a")],
                None,
                None,
                false,
            )
            .await;
            // Bulk filler, inserted as raw SQL: parity is only interesting at
            // a volume where the space filter actually excludes something, and
            // realistic statistics make the logged plan representative of what
            // production does. 20k delegations across 500 spaces.
            let suffix = foo.suffix().to_string();
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                "INSERT INTO actor (id) VALUES ('did:key:tc320-bulk') \
                 ON CONFLICT DO NOTHING"
                    .to_string(),
            ))
            .await?;
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                // `1e20` is the blake3-256 multihash prefix (code 0x1e,
                // digest length 0x20); `Hash` rejects a bare 32-byte digest.
                "INSERT INTO delegation (id, delegator, delegatee, serialization) \
                 SELECT decode('1e20' || lpad(to_hex(i), 64, '0'), 'hex'), \
                        'did:key:tc320-bulk', 'did:key:tc320-bulk', '\\x00'::bytea \
                 FROM generate_series(1, 20000) i"
                    .to_string(),
            ))
            .await?;
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "INSERT INTO ability (resource, ability, delegation, caveats) \
                     SELECT 'tinycloud:{suffix}:bulk-' || (i % 500) || '/kv/key-' || i, \
                            'tinycloud.kv/get', \
                            decode('1e20' || lpad(to_hex(i), 64, '0'), 'hex'), \
                            '{{}}'::json \
                     FROM generate_series(1, 20000) i"
                ),
            ))
            .await?;
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                "ANALYZE".to_string(),
            ))
            .await?;

            for (label, space) in [("foo", &foo), ("foobar", &foobar), ("bar", &bar)] {
                assert_eq!(
                    legacy_selection(&conn, space, now).await,
                    filtered_selection(&conn, space, now).await,
                    "TC-320 changed the delegation set returned for space {label} on PostgreSQL"
                );
            }
            assert_eq!(
                filtered_selection(&conn, &foo, now).await.len(),
                2,
                "expected exactly the two `foo` delegations on PostgreSQL"
            );

            let mut stmt = delegation::Entity::find()
                .left_join(revocation::Entity)
                .filter(revocation::Column::Id.is_null())
                .filter(delegations_touching_space(DbBackend::Postgres, &foo))
                .find_with_related(abilities::Entity)
                .build(DbBackend::Postgres);
            stmt.sql = format!("EXPLAIN {}", stmt.sql);
            let plan: Vec<String> = conn
                .query_all(stmt)
                .await?
                .into_iter()
                .map(|row| row.try_get::<String>("", "QUERY PLAN").unwrap())
                .collect();
            println!("TC-320 PostgreSQL plan ({collation}): {plan:?}");

            // What matters here is that the space range is evaluated by the
            // database at all, rather than every delegation being shipped to
            // Rust and filtered there. That is the whole point of TC-320 and
            // it holds under any collation.
            assert!(
                plan.iter()
                    .any(|line| line.contains("resource") && line.contains(">=")),
                "the space range must reach the database, got {plan:?}"
            );

            // Note what is deliberately NOT asserted: an index seek.
            // `COLLATE "C"` carries collation OID 950, while `pk-ability` was
            // built with the column's default collation (OID 100) -- and
            // PostgreSQL requires an exact collation match to use an index.
            // So the pin that makes this query correct also costs the seek,
            // even on a C-collated database. Measured on production: 68ms
            // warm, 452ms cold, versus loading and decoding 28,300 delegation
            // blobs. Recovering the seek needs an index declared
            // `COLLATE "C"` (or `text_pattern_ops`) so its OID matches, which
            // is a migration and is deliberately deferred.
            // SQLite is unaffected: `COLLATE BINARY` is the column's own
            // collation there, so that plan still seeks (see
            // `space_filtered_delegation_lookup_searches_the_ability_primary_key`).
            Ok(())
        }
        .await;

        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA {schema} CASCADE"),
            ))
            .await
            .expect("drop isolated TC-320 schema");
        exercise.expect("TC-320 PostgreSQL parity");
    }

    /// End-to-end regression test for the production incident.
    ///
    /// With `ability.resource` under a collation that gives the upper-bound
    /// sentinel no weight -- exactly what glibc `en_US.UTF-8` does, and what
    /// production runs -- `{space}/\u{10FFFD}` collates EQUAL to `{space}/`,
    /// the half-open range is empty, and the space filter returns nothing.
    /// Against the production database the unpinned query returned 0 rows
    /// where the correct answer was 55,568; every session would have activated
    /// with no delegations.
    ///
    /// Without the `COLLATE "C"` pin in `byte_ordered_resource` this test
    /// fails. CI's `postgres:16-alpine` service is C-collated and so cannot
    /// reproduce the failure by behaviour alone, which is exactly why the
    /// hostile collation is constructed here rather than assumed.
    #[tokio::test]
    async fn postgres_space_filter_survives_a_collation_that_ignores_the_sentinel() {
        let Some(database_url) = crate::test_support::postgres_test_url(
            "postgres_space_filter_survives_a_collation_that_ignores_the_sentinel",
        ) else {
            return;
        };

        let admin = Database::connect(ConnectOptions::new(database_url.clone()))
            .await
            .expect("connect to PostgreSQL test database");
        let schema = format!(
            "tc320_collation_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .expect("create isolated TC-320 collation schema");

        let mut options = ConnectOptions::new(database_url);
        options
            .max_connections(4)
            .sqlx_logging(false)
            .set_schema_search_path(schema.clone());
        let conn = Database::connect(options)
            .await
            .expect("connect to isolated TC-320 collation schema");
        Migrator::up(&conn, None)
            .await
            .expect("migrate isolated TC-320 collation schema");

        let exercise: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
            // An ICU tailoring that makes U+10FFFD completely ignorable,
            // reproducing glibc's behaviour (glibc simply has no weight entry
            // for it, so it contributes nothing to the sort key).
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "CREATE COLLATION tc320_ignorable (provider = icu, locale = 'en', \
                     rules = '&[last tertiary ignorable]={}', deterministic = true)",
                    '\u{10FFFD}'
                ),
            ))
            .await?;
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                "ALTER TABLE ability ALTER COLUMN resource TYPE character varying \
                 COLLATE tc320_ignorable"
                    .to_string(),
            ))
            .await?;

            let now = OffsetDateTime::now_utc();
            let jwk = JWK::generate_ed25519().unwrap();
            let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
            let foo = SpaceId::new(did.clone(), "foo".parse().unwrap()).unwrap();
            let bar = SpaceId::new(did.clone(), "bar".parse().unwrap()).unwrap();
            seed_delegation(
                &conn,
                "cl-foo-a",
                &[format!("{foo}/kv/a")],
                None,
                None,
                false,
            )
            .await;
            seed_delegation(
                &conn,
                "cl-foo-b",
                &[format!("{foo}/sql")],
                None,
                None,
                false,
            )
            .await;
            seed_delegation(
                &conn,
                "cl-bar-a",
                &[format!("{bar}/kv/a")],
                None,
                None,
                false,
            )
            .await;

            // Prove the hazard is actually live on this column: compared with
            // the column's own collation the range is empty, exactly as it was
            // in production.
            let (lower, upper) = space_resource_bounds(&foo);
            let (lo, hi) = (lower.replace('\'', "''"), upper.replace('\'', "''"));
            let count = |sql: String| {
                let conn = &conn;
                async move {
                    conn.query_one(Statement::from_string(DbBackend::Postgres, sql))
                        .await
                        .unwrap()
                        .unwrap()
                        .try_get::<i64>("", "count")
                        .unwrap()
                }
            };
            let unpinned = count(format!(
                "SELECT count(*) FROM ability WHERE resource >= '{lo}' AND resource < '{hi}'"
            ))
            .await;
            let pinned = count(format!(
                "SELECT count(*) FROM ability WHERE resource COLLATE \"C\" >= '{lo}' \
                 AND resource COLLATE \"C\" < '{hi}'"
            ))
            .await;
            println!("TC-320 hostile collation: unpinned={unpinned} rows, pinned={pinned} rows");
            assert_eq!(
                unpinned, 0,
                "the tailored collation must reproduce the production failure, \
                 otherwise this test proves nothing"
            );
            assert_eq!(pinned, 2, "the byte-ordered range must still find `foo`");

            // The real query must be unaffected by the column's collation.
            let filtered = filtered_selection(&conn, &foo, now).await;
            assert_eq!(
                filtered,
                legacy_selection(&conn, &foo, now).await,
                "the space filter must match the full scan even under a collation that \
                 ignores the upper-bound sentinel"
            );
            assert_eq!(
                filtered.len(),
                2,
                "the space filter returned no delegations -- this is the production outage"
            );
            Ok(())
        }
        .await;

        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA {schema} CASCADE"),
            ))
            .await
            .expect("drop isolated TC-320 collation schema");
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP COLLATION IF EXISTS {schema}.tc320_ignorable"),
            ))
            .await
            .ok();
        exercise.expect("TC-320 PostgreSQL collation resilience");
    }

    /// TC-731: KV list paging and prefix membership must not depend on the
    /// `current_kv.key` collation.
    ///
    /// Under a linguistic collation (production's `en_US.UTF-8`; here ICU
    /// `en`, which CI's C-collated PG16 would otherwise hide) `docs/b` sorts
    /// before `docs/B` while byte order puts it after. The old list paged in
    /// SQL collation and then re-filtered `> cursor` in Rust byte order, so the
    /// page after `docs/b` dropped `docs/B`. Paging now compares and orders in
    /// one collation inside SQL, and membership is a byte-ordered range.
    #[tokio::test]
    async fn postgres_kv_list_paging_survives_hostile_collation() {
        let Some(database_url) = crate::test_support::postgres_test_url(
            "postgres_kv_list_paging_survives_hostile_collation",
        ) else {
            return;
        };

        let admin = Database::connect(ConnectOptions::new(database_url.clone()))
            .await
            .expect("connect to PostgreSQL test database");
        let schema = format!(
            "tc731_collation_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .expect("create isolated TC-731 collation schema");

        let mut options = ConnectOptions::new(database_url);
        options
            .max_connections(4)
            .sqlx_logging(false)
            .set_schema_search_path(schema.clone());
        let conn = Database::connect(options)
            .await
            .expect("connect to isolated TC-731 collation schema");
        Migrator::up(&conn, None)
            .await
            .expect("migrate isolated TC-731 collation schema");

        let exercise: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                "CREATE COLLATION tc731_linguistic (provider = icu, locale = 'en')".to_string(),
            ))
            .await?;
            conn.execute(Statement::from_string(
                DbBackend::Postgres,
                "ALTER TABLE current_kv ALTER COLUMN key TYPE character varying \
                 COLLATE tc731_linguistic"
                    .to_string(),
            ))
            .await?;

            let space = seed_kv_keys(
                &conn,
                "pg-hostile-collation",
                &[
                    "docs",
                    "docs/a",
                    "docs/B",
                    "docs/b",
                    "docsecret/x",
                    "DOCS/x",
                    "Docs/y",
                    "docs-x",
                ],
            )
            .await;

            // Prove the hazard is live: the column's own order is not byte
            // order, otherwise this test proves nothing.
            let column_order = conn
                .query_all(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT key FROM current_kv WHERE key IN ('docs/b', 'docs/B') ORDER BY key"
                        .to_string(),
                ))
                .await?
                .into_iter()
                .map(|row| row.try_get::<String>("", "key"))
                .collect::<Result<Vec<_>, _>>()?;
            println!("TC-731 hostile collation: column order {column_order:?}");
            assert_eq!(
                column_order,
                vec!["docs/b", "docs/B"],
                "the linguistic collation must disagree with byte order"
            );

            let expected: std::collections::BTreeSet<String> =
                ["docs", "docs/a", "docs/B", "docs/b"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
            for limit in [1, 2, 3] {
                let pages = kv_list_pages(&conn, &space, "docs", limit).await;
                let keys = pages.iter().flatten().cloned().collect::<Vec<_>>();
                let distinct = keys
                    .iter()
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(
                    distinct.len(),
                    keys.len(),
                    "limit {limit}: a key repeated across pages: {pages:?}"
                );
                assert_eq!(distinct, expected, "limit {limit}: pages {pages:?}");
            }
            Ok(())
        }
        .await;

        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA {schema} CASCADE"),
            ))
            .await
            .expect("drop isolated TC-731 collation schema");
        exercise.expect("TC-731 PostgreSQL collation resilience");
    }

    /// `EXPLAIN ANALYZE` of the `list_bounded_after` range select for
    /// `prefix`, one line per plan row.
    async fn explain_kv_list<C: ConnectionTrait>(
        conn: &C,
        space: &SpaceId,
        prefix: &str,
    ) -> String {
        let prefix: Path = prefix.parse().unwrap();
        let list = kv_list_statement(conn.get_database_backend(), space, &prefix, None, None);
        let explain = Statement::from_sql_and_values(
            conn.get_database_backend(),
            match conn.get_database_backend() {
                DbBackend::Postgres => {
                    format!(
                        "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) {}",
                        list.sql
                    )
                }
                _ => format!("EXPLAIN QUERY PLAN {}", list.sql),
            },
            list.values.expect("list statement is parameterised").0,
        );
        conn.query_all(explain)
            .await
            .unwrap()
            .into_iter()
            .map(|row| {
                row.try_get_by_index::<String>(0)
                    .or_else(|_| row.try_get::<String>("", "detail"))
                    .unwrap()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// TC-1274: the range select seeks on its byte-order key bounds.
    ///
    /// `kv_prefix_condition` compares `key COLLATE "C"`, and
    /// `idx_current_kv_space_deleted_key` is built in the column's own
    /// collation. Under a linguistic collation (production's `en_US.UTF-8`;
    /// here ICU `en`, which CI's C-collated PG16 would otherwise hide) the old
    /// index can only seek on `(space, deleted)` and filter the rest of the
    /// space's live keys. `idx_current_kv_space_deleted_key_c` makes the
    /// bounds index conditions, with no query change.
    #[tokio::test]
    async fn postgres_kv_list_range_seeks_on_the_c_collation_index() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_kv_list_range_seeks_on_the_c_collation_index",
        )
        .await
        else {
            return;
        };
        let conn = &fixture.conn;
        conn.execute(Statement::from_string(
            DbBackend::Postgres,
            "CREATE COLLATION tc1274_linguistic (provider = icu, locale = 'en')".to_string(),
        ))
        .await
        .unwrap();
        conn.execute(Statement::from_string(
            DbBackend::Postgres,
            "ALTER TABLE current_kv ALTER COLUMN key TYPE character varying \
             COLLATE tc1274_linguistic"
                .to_string(),
        ))
        .await
        .unwrap();

        let wanted: Vec<String> = (0..20).map(|i| format!("docs/{i:03}")).collect();
        let others: Vec<String> = (0..300).map(|i| format!("other/{i:03}")).collect();
        let keys: Vec<&str> = wanted.iter().chain(&others).map(String::as_str).collect();
        let space = seed_kv_keys(conn, "pg-range-index", &keys).await;
        conn.execute(Statement::from_string(
            DbBackend::Postgres,
            "ANALYZE current_kv".to_string(),
        ))
        .await
        .unwrap();

        // Planner inputs the test controls: a table this small would be
        // seq-scanned, and the test is about which index serves the range.
        // Both runs are rolled back.
        let plan = |index_present: bool, prefix: &'static str| {
            let conn = conn.clone();
            let space = space.clone();
            async move {
                let tx = conn.begin().await.unwrap();
                tx.execute_unprepared("SET LOCAL enable_seqscan = off")
                    .await
                    .unwrap();
                if !index_present {
                    tx.execute_unprepared("DROP INDEX idx_current_kv_space_deleted_key_c")
                        .await
                        .unwrap();
                }
                let plan = explain_kv_list(&tx, &space, prefix).await;
                tx.rollback().await.unwrap();
                plan
            }
        };
        for prefix in ["docs/", "docs"] {
            let before = plan(false, prefix).await;
            println!("TC-1274 plan without the C index, prefix {prefix:?}:\n{before}");
            assert!(
                before.contains("Rows Removed by Filter: 300"),
                "without the C index the whole space is filtered: {before}"
            );

            let after = plan(true, prefix).await;
            println!("TC-1274 plan with the C index, prefix {prefix:?}:\n{after}");
            assert!(
                after.contains("idx_current_kv_space_deleted_key_c"),
                "{prefix:?}: {after}"
            );
            assert!(
                after
                    .lines()
                    .any(|line| line.contains("Index Cond") && line.contains("< 'docs0'")),
                "{prefix:?}: the key bounds are Index Cond: {after}"
            );
            assert!(
                !after.contains("Rows Removed by Filter"),
                "{prefix:?}: nothing is read and discarded: {after}"
            );
            assert!(!after.contains("Seq Scan"), "{prefix:?}: {after}");
        }

        // Same answers either way.
        let listed = kv_list_pages(conn, &space, "docs", 100).await;
        assert_eq!(listed, vec![wanted]);
    }

    /// TC-3211: the batch lookup seeks each key even in PostgreSQL's generic
    /// plan, the one a prepared statement switches to after five executions.
    /// The old `key = ANY($3)` filter's generic plan walked the whole space on
    /// `idx_current_kv_space_order` and filtered every row against the array.
    #[tokio::test]
    async fn postgres_kv_batch_lookup_generic_plan_seeks_each_key() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_kv_batch_lookup_generic_plan_seeks_each_key",
        )
        .await
        else {
            return;
        };
        let conn = &fixture.conn;
        let keys: Vec<String> = (0..300).map(|i| format!("items/{i:03}")).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let space = seed_kv_keys(conn, "pg-batch-lookup-plan", &refs).await;
        conn.execute_unprepared("ANALYZE current_kv").await.unwrap();

        let tx = conn.begin().await.unwrap();
        tx.execute_unprepared("SET LOCAL plan_cache_mode = force_generic_plan")
            .await
            .unwrap();
        tx.execute_unprepared(&format!(
            "PREPARE tc3211_lookup(text, boolean, text[]) AS {KV_LOOKUP_POSTGRES}"
        ))
        .await
        .unwrap();
        let plan = tx
            .query_all(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) EXECUTE \
                     tc3211_lookup('{space}', false, ARRAY['items/007', 'items/250', 'absent'])"
                ),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get_by_index::<String>(0).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        tx.execute_unprepared("DEALLOCATE tc3211_lookup")
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        println!("TC-3211 generic plan:\n{plan}");

        assert!(
            plan.contains("Function Scan on unnest"),
            "one probe per key: {plan}"
        );
        assert!(
            plan.lines()
                .any(|line| line.contains("Index Cond") && line.contains("= k.key")),
            "each key is an index condition: {plan}"
        );
        assert!(!plan.contains("ANY"), "no array filter: {plan}");
        assert!(
            !plan.contains("idx_current_kv_space_order"),
            "the space is not walked: {plan}"
        );

        let found = get_kv_entities(
            conn,
            &space,
            &[
                &"items/007".parse().unwrap(),
                &"items/250".parse().unwrap(),
                &"absent".parse().unwrap(),
            ],
        )
        .await
        .unwrap();
        let mut found: Vec<&str> = found.keys().map(String::as_str).collect();
        found.sort_unstable();
        assert_eq!(found, ["items/007", "items/250"]);
    }

    /// TC-1274: SQLite needs no `COLLATE` index. Its `BINARY` bounds already
    /// seek on `idx_current_kv_space_deleted_key` for a prefix ending in `/`,
    /// so the migration is a no-op there. (A bare prefix is an `OR` with the
    /// exact key, which SQLite does not seek; that is unchanged here.)
    #[tokio::test]
    async fn sqlite_kv_list_range_seeks_on_the_existing_index() {
        let db = get_db().await.unwrap();
        let space = seed_kv_keys(
            &db.conn,
            "sqlite-range-index",
            &["docs/a", "docs/b", "other/a"],
        )
        .await;

        let plan = explain_kv_list(&db.conn, &space, "docs/").await;
        println!("TC-1274 SQLite plan:\n{plan}");
        assert!(
            plan.contains(
                "idx_current_kv_space_deleted_key (space=? AND deleted=? AND key>? AND key<?)"
            ),
            "{plan}"
        );
    }

    async fn assert_hook_prefix_filter(
        db: &SpaceDatabase<sea_orm::DbConn, MemoryStore, StaticSecret>,
    ) {
        let rows = [
            ("underscore_exact", "my_docs"),
            ("underscore_child", "my_docs/inner"),
            ("underscore_wildcard", "myXdocs/inner"),
            ("percent_exact", "my%docs"),
            ("percent_child", "my%docs/inner"),
            ("percent_wildcard", "myPdocs/inner"),
            ("sibling", "my_docs_archive/inner"),
        ];
        for (id, path_prefix) in rows {
            db.create_hook_subscription(hook_subscription::Model {
                id: id.to_string(),
                subscriber_did: "did:key:subscriber".to_string(),
                space_id: "tinycloud:space".to_string(),
                target_service: "kv".to_string(),
                path_prefix: Some(path_prefix.to_string()),
                abilities_json: None,
                callback_url: format!("https://example.com/{id}"),
                encrypted_secret: Vec::new(),
                encrypted_secret_format: 0,
                header_names_json: None,
                encrypted_headers: None,
                encrypted_headers_format: 0,
                secret_key_id: "primary".to_string(),
                active: true,
                created_at: id.to_string(),
            })
            .await
            .unwrap();
        }

        let mut underscore = db
            .list_active_hook_subscriptions("tinycloud:space", "kv", Some("my_docs"))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect::<Vec<_>>();
        underscore.sort();
        assert_eq!(underscore, ["underscore_child", "underscore_exact"]);

        let mut percent = db
            .list_active_hook_subscriptions("tinycloud:space", "kv", Some("my%docs"))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect::<Vec<_>>();
        percent.sort();
        assert_eq!(percent, ["percent_child", "percent_exact"]);
    }

    #[tokio::test]
    async fn active_hook_subscription_prefix_is_literal_on_sqlite() {
        let db = get_db().await.unwrap();
        assert_hook_prefix_filter(&db).await;
    }

    #[tokio::test]
    async fn active_hook_subscription_prefix_is_literal_on_postgres() {
        let Some(database_url) = crate::test_support::postgres_test_url(
            "active_hook_subscription_prefix_is_literal_on_postgres",
        ) else {
            return;
        };
        let admin = Database::connect(ConnectOptions::new(database_url.clone()))
            .await
            .expect("connect to PostgreSQL test database");
        let schema = format!(
            "tc730_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .expect("create isolated TC-730 schema");
        let mut options = ConnectOptions::new(database_url);
        options.set_schema_search_path(schema.clone());
        let exercise = async {
            let db = SpaceDatabase::new(
                Database::connect(options).await?,
                MemoryStore::default(),
                StaticSecret::new([0u8; 32].to_vec()).unwrap(),
            )
            .await?;
            assert_hook_prefix_filter(&db).await;
            Ok::<_, DbErr>(())
        }
        .await;
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA {schema} CASCADE"),
            ))
            .await
            .expect("drop isolated TC-730 schema");
        exercise.expect("TC-730 PostgreSQL literal prefix filter");
    }

    #[tokio::test]
    async fn issued_lifecycle_supports_a_full_hundred_row_page() {
        let db = get_db().await.unwrap();
        let issuer = "did:example:tc4046-page-issuer";
        let ids = seed_issued(&db.conn, issuer, 100).await;
        let page = issued_delegations_page(&db.conn, issuer, &issued_query(100, None))
            .await
            .unwrap();
        assert_eq!(
            page.items
                .iter()
                .map(|item| item.cid.clone())
                .collect::<Vec<_>>(),
            cids(&ids)
        );
        assert!(page.items.iter().all(|item| item.status == "active"));
        assert!(page.next_cursor.is_none());
    }

    /// TC-4046: `lifecycle` reads the snapshot's ancestor-capped effective
    /// ends, never the per-row signed expiry. Seeded rows exercise the
    /// never-renewed cases; the renewed-then-lease-expired chain is covered
    /// by the node's real-HTTP renewal harness.
    #[tokio::test]
    async fn account_lifecycle_uses_capped_effective_ends() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        let db = get_db().await.unwrap();
        for did in ["did:example:tc4046-issuer", "did:example:tc4046-holder"] {
            actor::ActiveModel {
                id: Set(did.to_string()),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        let now = OffsetDateTime::now_utc();
        let delegation =
            |label: &str, expiry: Option<OffsetDateTime>, not_before: Option<OffsetDateTime>| {
                let id = crate::hash::hash(label.as_bytes());
                delegation::ActiveModel {
                    id: Set(id),
                    delegator: Set("did:example:tc4046-issuer".to_string()),
                    delegatee: Set("did:example:tc4046-holder".to_string()),
                    expiry: Set(expiry),
                    issued_at: Set(Some(now - time::Duration::hours(3))),
                    not_before: Set(not_before),
                    facts: Set(None),
                    serialization: Set(label.as_bytes().to_vec()),
                    serialization_format: Set(0),
                    first_seen_at: Default::default(),
                }
            };
        let fresh = crate::hash::hash(b"tc4046-fresh");
        let expired = crate::hash::hash(b"tc4046-expired");
        let pending = crate::hash::hash(b"tc4046-pending");
        let open = crate::hash::hash(b"tc4046-open");
        let expired_parent = crate::hash::hash(b"tc4046-expired-parent");
        let capped_child = crate::hash::hash(b"tc4046-capped-child");
        for model in [
            delegation("tc4046-fresh", Some(now + time::Duration::hours(1)), None),
            delegation("tc4046-expired", Some(now - time::Duration::hours(1)), None),
            delegation(
                "tc4046-pending",
                Some(now + time::Duration::hours(2)),
                Some(now + time::Duration::hours(1)),
            ),
            delegation("tc4046-open", None, None),
            delegation(
                "tc4046-expired-parent",
                Some(now - time::Duration::minutes(30)),
                None,
            ),
            delegation(
                "tc4046-capped-child",
                Some(now + time::Duration::hours(1)),
                None,
            ),
        ] {
            model.insert(&db.conn).await.unwrap();
        }
        parent_delegations::ActiveModel {
            parent: Set(expired_parent),
            child: Set(capped_child),
        }
        .insert(&db.conn)
        .await
        .unwrap();

        let state =
            load_account_ancestor_state(&db.conn, &[fresh, expired, pending, open, capped_child])
                .await
                .unwrap();
        for (id, expected) in [
            (fresh, "active"),
            (expired, "expired"),
            (pending, "pending"),
            (open, "active"),
            // The child's own expiry is future, but the ancestor cap makes it
            // expired: the renewed view `/delegation/status` would give the
            // same answer.
            (capped_child, "expired"),
        ] {
            assert_eq!(state.lifecycle(id, now).unwrap().status, expected);
        }
    }

    /// TC-4848, TC-4849: a record's end is the resolved one, later or earlier
    /// than the signed end, and the signed one when none is resolved.
    #[test]
    fn listed_end_follows_the_resolved_end() {
        let at = |seconds| OffsetDateTime::from_unix_timestamp(seconds).unwrap();
        let id = crate::hash::hash(b"tc4848-grant");
        let state = |end: Option<i64>| AccountAncestorState {
            parents: HashMap::new(),
            delegations: HashMap::new(),
            revocations: HashMap::new(),
            policy_revocations: HashSet::new(),
            effective_ends: end.map(|end| (id, end)).into_iter().collect(),
        };
        let signed = Some(at(1_000));
        for (case, resolved, expiry, expected) in [
            ("renewed", Some(1_500), signed, Some(at(1_500))),
            ("never renewed", Some(1_000), signed, signed),
            ("capped by an ancestor", Some(700), signed, Some(at(700))),
            ("revoked or unverifiable", None, signed, signed),
            ("only an ancestor ends", Some(1_500), None, Some(at(1_500))),
            ("no end at all", Some(i64::MAX), None, None),
            ("no representable end", Some(i64::MAX), signed, signed),
        ] {
            assert_eq!(state(resolved).listed_end(id, expiry), expected, "{case}");
        }
        // A fractional signed end is not mistaken for a renewal.
        let fractional = Some(at(1_000) + time::Duration::milliseconds(500));
        assert_eq!(state(Some(1_000)).listed_end(id, fractional), fractional);
    }

    /// TC-4849: every direction of the list shows the end that
    /// `/delegation/status` computes, for each shape of the ancestor graph.
    #[tokio::test]
    async fn listed_end_equals_status_for_every_ancestor_shape() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set};

        const OTHER: &str = "did:example:tc4849-other";
        const ISSUER: &str = "did:example:tc4849-issuer";
        const HOLDER: &str = "did:example:tc4849-holder";
        let db = get_db().await.unwrap();
        for did in [OTHER, ISSUER, HOLDER] {
            actor::ActiveModel {
                id: Set(did.to_string()),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }
        let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();
        let after = |millis: i64| Some(now + time::Duration::milliseconds(millis));
        let id = |label: &str| crate::hash::hash(format!("tc4849-{label}").as_bytes());
        // `(label, signed end in ms, parents)`: ancestors, then listed grants.
        let ancestors: [(&str, Option<i64>, &[&str]); 7] = [
            ("open", None, &[]),
            ("early", Some(60_000), &[]),
            ("early-fraction", Some(60_200), &[]),
            ("late", Some(600_000), &[]),
            ("late-under-early", Some(500_000), &["early"]),
            ("revoked-parent", Some(600_000), &[]),
            ("revoked-policy-root", Some(600_000), &[]),
        ];
        // The last field is the expected listed end in ms.
        type Case = (
            &'static str,
            Option<i64>,
            &'static [&'static str],
            &'static str,
            Option<i64>,
        );
        let cases: [Case; 16] = [
            ("own", Some(300_000), &[], "active", Some(300_000)),
            (
                "own-first",
                Some(300_000),
                &["late"],
                "active",
                Some(300_000),
            ),
            (
                "parent-first",
                Some(300_000),
                &["early"],
                "active",
                Some(60_000),
            ),
            (
                "earliest-of-several",
                Some(300_000),
                &["late", "early", "open"],
                "active",
                Some(60_000),
            ),
            (
                "grandparent-first",
                Some(300_000),
                &["late-under-early"],
                "active",
                Some(60_000),
            ),
            (
                "no-end-under-early",
                None,
                &["early"],
                "active",
                Some(60_000),
            ),
            (
                "no-end-under-grandparent",
                None,
                &["late-under-early"],
                "active",
                Some(60_000),
            ),
            ("no-end-under-open", None, &["open"], "active", None),
            ("no-end", None, &[], "active", None),
            // The same second as the parent's end is the grant's own end.
            (
                "same-second",
                Some(60_500),
                &["early-fraction"],
                "active",
                Some(60_500),
            ),
            // Without a current end the signed one stays.
            (
                "revoked",
                Some(300_000),
                &["early"],
                "revoked",
                Some(300_000),
            ),
            (
                "under-revoked",
                Some(300_000),
                &["revoked-parent"],
                "ancestor_revoked",
                Some(300_000),
            ),
            (
                "one-parent-revoked",
                Some(300_000),
                &["early", "revoked-parent"],
                "ancestor_revoked",
                Some(300_000),
            ),
            // Revoked in the root registry, without a `revocation` row.
            (
                "listed-policy-root",
                Some(300_000),
                &[],
                "revoked",
                Some(300_000),
            ),
            (
                "under-policy-root",
                Some(300_000),
                &["revoked-policy-root"],
                "revoked",
                Some(300_000),
            ),
            (
                "no-end-under-policy-root",
                None,
                &["revoked-policy-root"],
                "revoked",
                None,
            ),
        ];
        let policy_roots = ["revoked-policy-root", "listed-policy-root"];
        let rows = ancestors
            .iter()
            .map(|(label, end, parents)| (*label, *end, *parents, OTHER, OTHER))
            .chain(
                cases
                    .iter()
                    .map(|(label, end, parents, _, _)| (*label, *end, *parents, ISSUER, HOLDER)),
            );
        for (label, end, parents, delegator, delegatee) in rows {
            delegation::ActiveModel {
                id: Set(id(label)),
                delegator: Set(delegator.to_string()),
                delegatee: Set(delegatee.to_string()),
                expiry: Set(end.and_then(after)),
                issued_at: Set(Some(now - time::Duration::hours(1))),
                not_before: Set(None),
                facts: Set(policy_roots.contains(&label).then(|| {
                    crate::types::Facts(std::collections::BTreeMap::from([(
                        "xyz.tinycloud.policy/root-profile".to_string(),
                        serde_json::json!({ "role": "policy-authority" }),
                    )]))
                })),
                serialization: Set(label.as_bytes().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&db.conn)
            .await
            .unwrap();
            for parent in parents {
                parent_delegations::ActiveModel {
                    parent: Set(id(parent)),
                    child: Set(id(label)),
                }
                .insert(&db.conn)
                .await
                .unwrap();
            }
        }
        for label in ["revoked", "revoked-parent"] {
            revocation::ActiveModel {
                id: Set(id(&format!("{label}-revocation"))),
                revoker: Set(ISSUER.to_string()),
                revoked: Set(id(label)),
                serialization: Set(vec![1]),
                revoked_at: Set(Some(now)),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }

        for label in policy_roots {
            crate::models::policy_v3_root::ActiveModel {
                root_cid: Set(id(label).to_cid(0x55).to_string()),
                policy_cid: Set("policy".to_string()),
                role: Set("policy-authority".to_string()),
                authorization_bytes: Set(vec![1]),
                status_checkpoint_bytes: Set(None),
                previous_checkpoint_digest_hex: Set(None),
                status_sequence: Set(0),
                admission_epoch: Set(0),
                status_checked_at: Set(None),
                status_fresh_until: Set(None),
                revoked_at: Set(Some("2026-12-24T00:00:00Z".to_string())),
                revocation_bytes: Set(None),
            }
            .insert(&db.conn)
            .await
            .unwrap();
        }

        let page = |account: &'static str, direction| {
            let conn = &db.conn;
            async move {
                let query = DelegationQuery {
                    direction,
                    ..Default::default()
                };
                let actors = HashSet::from([account.to_string()]);
                account_delegations_page_with_renewal(conn, &actors, &query, now, None)
                    .await
                    .unwrap()
            }
        };
        for (direction, page) in [
            (
                "issued",
                issued_delegations_page(&db.conn, ISSUER, &issued_query(50, None))
                    .await
                    .unwrap(),
            ),
            (
                "granted",
                page(ISSUER, DelegationQueryDirection::Granted).await,
            ),
            (
                "received",
                page(HOLDER, DelegationQueryDirection::Received).await,
            ),
        ] {
            assert_eq!(page.items.len(), cases.len(), "{direction}");
            for (label, _, _, status, expected) in &cases {
                let cid = id(label).to_cid(0x55).to_string();
                let record = page.items.iter().find(|item| item.cid == cid).unwrap();
                assert_eq!(record.status, *status, "{direction}: {label}");
                assert_eq!(
                    record.expires_at,
                    expected.and_then(after),
                    "{direction}: {label}"
                );
                let current = db
                    .delegation_effective_expiry(id(label), now.unix_timestamp())
                    .await
                    .unwrap();
                if *status == "active" {
                    // `i64::MAX` is the resolver's "no end".
                    assert_eq!(
                        record
                            .expires_at
                            .map_or(i64::MAX, |end| end.unix_timestamp()),
                        current.unwrap(),
                        "{direction}: {label}"
                    );
                } else {
                    assert_eq!(current, None, "{direction}: {label}");
                }
            }
        }
    }
}

#[cfg(test)]
mod replicated_auth_tests {
    use super::*;
    use crate::{keys::StaticSecret, storage::memory::MemoryStore};
    use sea_orm::{ConnectOptions, Database};
    use tinycloud_auth::{
        resolver::DID_METHODS,
        ssi::{
            claims::jwt::NumericDate,
            jwk::{Algorithm, JWK},
            ucan::Payload,
        },
        ucan_capabilities_object::Capabilities,
    };

    fn did_and_vm(key: &JWK) -> (String, String) {
        let did = DID_METHODS.generate(key, "key").unwrap().to_string();
        let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
        (did, vm)
    }

    /// A UCAN delegation from `issuer` to `audience` valid in
    /// `[not_before, expires)` (unix seconds).
    fn signed_delegation(
        issuer: &JWK,
        audience: &str,
        resource: &str,
        parents: &[tinycloud_auth::ipld_core::cid::Cid],
        not_before: i64,
        expires: i64,
    ) -> Vec<u8> {
        let mut caps = Capabilities::<serde_json::Value>::new();
        caps.with_action(
            resource.parse().unwrap(),
            "tinycloud.kv/get".parse().unwrap(),
            [std::collections::BTreeMap::new()],
        );
        let (_, vm) = did_and_vm(issuer);
        Payload::<serde_json::Value> {
            issuer: vm.parse().unwrap(),
            audience: audience.parse().unwrap(),
            not_before: Some(NumericDate::try_from_seconds(not_before as f64).unwrap()),
            expiration: NumericDate::try_from_seconds(expires as f64).unwrap(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts: None,
            proof: parents.to_vec(),
            attenuation: caps,
        }
        .sign(Algorithm::EdDSA, issuer)
        .unwrap()
        .encode()
        .unwrap()
        .into_bytes()
    }

    async fn stored(db: &sea_orm::DbConn, bytes: &[u8]) -> bool {
        delegation::Entity::find_by_id(crate::hash::hash(bytes))
            .one(db)
            .await
            .unwrap()
            .is_some()
    }

    /// A delegation that expired before a peer pulled it, and a child of an
    /// expired parent, are stored as-is; applying either again is a no-op.
    #[tokio::test]
    async fn replicated_delegations_are_stored_after_they_expire() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        let db = SpaceDatabase::new(
            conn.clone(),
            MemoryStore::default(),
            StaticSecret::new([0u8; 32].to_vec()).unwrap(),
        )
        .await
        .unwrap();

        let owner = JWK::generate_ed25519().unwrap();
        let (owner_did, _) = did_and_vm(&owner);
        let session = JWK::generate_ed25519().unwrap();
        let (session_did, _) = did_and_vm(&session);
        let (other_did, _) = did_and_vm(&JWK::generate_ed25519().unwrap());
        let space = format!(
            "tinycloud:{}:default",
            owner_did.strip_prefix("did:").unwrap()
        );
        let resource = format!("{space}/kv/items/x");

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let root = signed_delegation(&owner, &session_did, &resource, &[], now - 600, now - 300);
        let root_cid = crate::hash::hash(&root).to_cid(0x55);
        let child = signed_delegation(
            &session,
            &other_did,
            &resource,
            &[root_cid],
            now - 590,
            now - 310,
        );

        if let Err(error) = db.apply_replicated_delegation(&root).await {
            panic!("expired replicated delegation is stored: {error}");
        }
        if let Err(error) = db.apply_replicated_delegation(&child).await {
            panic!("child of an expired replicated parent is stored: {error}");
        }
        assert!(stored(&conn, &root).await);
        assert!(stored(&conn, &child).await);

        if let Err(error) = db.apply_replicated_delegation(&root).await {
            panic!("an already stored replicated delegation is accepted: {error}");
        }

        // The usual path still refuses the expired delegation.
        let fresh = signed_delegation(&owner, &session_did, &resource, &[], now - 600, now - 300);
        let parsed =
            tinycloud_auth::authorization::TinyCloudDelegation::from_bytes(&fresh).unwrap();
        let info = DelegationInfo::try_from(parsed).unwrap();
        assert!(db
            .delegate(Delegation::from_raw_bytes(info, fresh.clone()))
            .await
            .is_err());
        assert!(!stored(&conn, &fresh).await);
    }

    /// A UCAN delegation valid for the next ten minutes carrying `facts`.
    fn signed_delegation_with_facts(
        issuer: &JWK,
        audience: &str,
        resource: &str,
        parents: &[tinycloud_auth::ipld_core::cid::Cid],
        facts: Option<Vec<serde_json::Value>>,
    ) -> Vec<u8> {
        let mut caps = Capabilities::<serde_json::Value>::new();
        caps.with_action(
            resource.parse().unwrap(),
            "tinycloud.kv/get".parse().unwrap(),
            [std::collections::BTreeMap::new()],
        );
        let (_, vm) = did_and_vm(issuer);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        Payload::<serde_json::Value> {
            issuer: vm.parse().unwrap(),
            audience: audience.parse().unwrap(),
            not_before: Some(NumericDate::try_from_seconds((now - 60) as f64).unwrap()),
            expiration: NumericDate::try_from_seconds((now + 600) as f64).unwrap(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts,
            proof: parents.to_vec(),
            attenuation: caps,
        }
        .sign(Algorithm::EdDSA, issuer)
        .unwrap()
        .encode()
        .unwrap()
        .into_bytes()
    }

    fn compute_root_facts() -> Option<Vec<serde_json::Value>> {
        Some(vec![serde_json::json!({
            delegation::COMPUTE_ROOT_FACT_KEY: {
                "profile": "compute-binding-root/v1",
                "bindingId": "b1",
            }
        })])
    }

    fn parsed(bytes: &[u8]) -> Delegation {
        let parsed = tinycloud_auth::authorization::TinyCloudDelegation::from_bytes(bytes).unwrap();
        Delegation::from_raw_bytes(DelegationInfo::try_from(parsed).unwrap(), bytes.to_vec())
    }

    async fn host_log_rows(conn: &sea_orm::DbConn) -> usize {
        crate::models::host_log::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .len()
    }

    fn is_compute_root_refusal(
        result: Result<TransactResult, TxError<MemoryStore, StaticSecret>>,
    ) -> bool {
        matches!(
            result,
            Err(TxError::InvalidDelegation(
                delegation::DelegationError::ComputeRootNonTransferable
            ))
        )
    }

    /// A replicated compute binding root is stored, and stays refused as a
    /// parent on the host that pulled it.
    #[tokio::test]
    async fn replicated_compute_binding_root_is_stored_and_non_transferable() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        let db = SpaceDatabase::new(
            conn.clone(),
            MemoryStore::default(),
            StaticSecret::new([0u8; 32].to_vec()).unwrap(),
        )
        .await
        .unwrap();
        let owner = JWK::generate_ed25519().unwrap();
        let (owner_did, _) = did_and_vm(&owner);
        let node = JWK::generate_ed25519().unwrap();
        let (node_did, _) = did_and_vm(&node);
        let (other_did, _) = did_and_vm(&JWK::generate_ed25519().unwrap());
        let resource = format!(
            "tinycloud:{}:default/kv/items/x",
            owner_did.strip_prefix("did:").unwrap()
        );
        let root =
            signed_delegation_with_facts(&owner, &node_did, &resource, &[], compute_root_facts());
        if let Err(error) = db.apply_replicated_delegation(&root).await {
            panic!("a replicated compute binding root is stored: {error}");
        }
        assert!(stored(&conn, &root).await);
        let row = delegation::Entity::find_by_id(crate::hash::hash(&root))
            .one(&conn)
            .await
            .unwrap()
            .unwrap();
        assert!(row
            .facts
            .as_ref()
            .is_some_and(|facts| facts.0.contains_key(delegation::COMPUTE_ROOT_FACT_KEY)));

        // Neither a replicated nor a local delegation can cite it.
        let root_cid = crate::hash::hash(&root).to_cid(0x55);
        let child = signed_delegation_with_facts(&node, &other_did, &resource, &[root_cid], None);
        assert!(is_compute_root_refusal(
            db.apply_replicated_delegation(&child).await
        ));
        assert!(is_compute_root_refusal(db.delegate(parsed(&child)).await));
        assert!(!stored(&conn, &child).await);

        // An ordinary delegation from the same issuer is still applied.
        let plain = signed_delegation_with_facts(&owner, &node_did, &resource, &[], None);
        if let Err(error) = db.apply_replicated_delegation(&plain).await {
            panic!("an ordinary replicated delegation is stored: {error}");
        }
        assert!(stored(&conn, &plain).await);
    }

    /// With the host log on, a compute binding root registered in a
    /// transaction appends an `auth` entry, as an ordinary delegation does.
    #[tokio::test]
    async fn compute_binding_root_delegation_appends_host_log_entry() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        let db = SpaceDatabase::new(
            conn.clone(),
            MemoryStore::default(),
            StaticSecret::new([0u8; 32].to_vec()).unwrap(),
        )
        .await
        .unwrap()
        .with_host_log(true);
        let owner = JWK::generate_ed25519().unwrap();
        let (owner_did, _) = did_and_vm(&owner);
        let (node_did, _) = did_and_vm(&JWK::generate_ed25519().unwrap());
        let resource = format!(
            "tinycloud:{}:default/kv/items/x",
            owner_did.strip_prefix("did:").unwrap()
        );
        let space: SpaceId = format!(
            "tinycloud:{}:default",
            owner_did.strip_prefix("did:").unwrap()
        )
        .parse()
        .unwrap();
        space::ActiveModel {
            id: Set(SpaceIdWrap(space)),
        }
        .insert(&conn)
        .await
        .unwrap();

        let plain = signed_delegation_with_facts(&owner, &node_did, &resource, &[], None);
        let tx = conn.begin().await.unwrap();
        let result = db
            .delegate_batch_in_transaction_verified(
                &tx,
                vec![parsed(&plain)],
                &PreVerified::default(),
            )
            .await;
        assert!(result.is_ok(), "batch stored");
        tx.commit().await.unwrap();
        let logged = host_log_rows(&conn).await;
        assert!(
            logged > 0,
            "an ordinary delegation appends a host-log entry"
        );

        let root =
            signed_delegation_with_facts(&owner, &node_did, &resource, &[], compute_root_facts());
        let tx = conn.begin().await.unwrap();
        let result = db
            .delegate_batch_in_transaction_verified(
                &tx,
                vec![parsed(&root)],
                &PreVerified::default(),
            )
            .await;
        assert!(result.is_ok(), "batch stored");
        tx.commit().await.unwrap();
        assert!(stored(&conn, &root).await);
        assert!(host_log_rows(&conn).await > logged);
    }

    /// A stored compute binding root has its profile fact indexed and is
    /// refused as a parent, including a row stored encrypted at rest with no
    /// fact index.
    #[tokio::test]
    async fn compute_binding_root_is_never_a_parent() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        let encryption = ColumnEncryption::new([9u8; 32]);
        let db = SpaceDatabase::new_with_encryption(
            conn.clone(),
            MemoryStore::default(),
            StaticSecret::new([0u8; 32].to_vec()).unwrap(),
            Some(encryption.clone()),
        )
        .await
        .unwrap();
        let owner = JWK::generate_ed25519().unwrap();
        let (owner_did, _) = did_and_vm(&owner);
        let session = JWK::generate_ed25519().unwrap();
        let (session_did, _) = did_and_vm(&session);
        let (other_did, _) = did_and_vm(&JWK::generate_ed25519().unwrap());
        let resource = format!(
            "tinycloud:{}:default/kv/items/x",
            owner_did.strip_prefix("did:").unwrap()
        );

        let root = signed_delegation_with_facts(
            &owner,
            &session_did,
            &resource,
            &[],
            compute_root_facts(),
        );
        assert!(db.delegate(parsed(&root)).await.is_ok());
        let root_id = crate::hash::hash(&root);
        let row = delegation::Entity::find_by_id(root_id)
            .one(&conn)
            .await
            .unwrap()
            .unwrap();
        assert!(row
            .facts
            .as_ref()
            .is_some_and(|facts| facts.0.contains_key(delegation::COMPUTE_ROOT_FACT_KEY)));
        assert_ne!(row.serialization, root, "serialization is stored encrypted");

        let root_cid = root_id.to_cid(0x55);
        let child =
            signed_delegation_with_facts(&session, &other_did, &resource, &[root_cid], None);
        assert!(is_compute_root_refusal(db.delegate(parsed(&child)).await));
        let owner_child =
            signed_delegation_with_facts(&owner, &other_did, &resource, &[root_cid], None);
        assert!(is_compute_root_refusal(
            db.delegate(parsed(&owner_child)).await
        ));

        // A row stored before the fact was indexed is read from its
        // encrypted serialization.
        delegation::Entity::update_many()
            .col_expr(
                delegation::Column::Facts,
                sea_orm::sea_query::Expr::value(Option::<String>::None),
            )
            .filter(delegation::Column::Id.eq(root_id))
            .exec(&conn)
            .await
            .unwrap();
        let unindexed = delegation::Entity::find_by_id(root_id)
            .one(&conn)
            .await
            .unwrap()
            .unwrap();
        assert!(unindexed.facts.is_none());
        assert!(delegation::stored_row_is_compute_root(
            &unindexed.id,
            None,
            &unindexed.serialization,
            unindexed.serialization_format,
            Some(&encryption),
        ));
        assert!(delegation::stored_row_is_compute_root(
            &unindexed.id,
            None,
            &unindexed.serialization,
            unindexed.serialization_format,
            None,
        ));
        let child =
            signed_delegation_with_facts(&session, &other_did, &resource, &[root_cid], None);
        assert!(is_compute_root_refusal(db.delegate(parsed(&child)).await));
        assert!(!stored(&conn, &child).await);

        // An ordinary parent is still accepted. Both are signed from one
        // `now`, so the child never expires after its parent when a second
        // passes between the two signings.
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let grant = signed_delegation(&owner, &session_did, &resource, &[], now - 60, now + 600);
        assert!(db.delegate(parsed(&grant)).await.is_ok());
        let grant_cid = crate::hash::hash(&grant).to_cid(0x55);
        let child = signed_delegation(
            &session,
            &other_did,
            &resource,
            &[grant_cid],
            now - 60,
            now + 600,
        );
        assert!(db.delegate(parsed(&child)).await.is_ok());
        let grant_row = delegation::Entity::find_by_id(crate::hash::hash(&grant))
            .one(&conn)
            .await
            .unwrap()
            .unwrap();
        assert!(!delegation::stored_row_is_compute_root(
            &grant_row.id,
            grant_row.facts.as_ref(),
            &grant_row.serialization,
            grant_row.serialization_format,
            Some(&encryption),
        ));
    }
}
