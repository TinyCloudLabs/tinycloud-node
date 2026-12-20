use prometheus::{
    register_histogram_vec, register_int_counter_vec, register_int_gauge, register_int_gauge_vec,
    HistogramVec, IntCounterVec, IntGauge, IntGaugeVec,
};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        LazyLock, OnceLock,
    },
    time::{Duration, Instant},
};

mod pseudonyms;
pub use pseudonyms::{Pseudonym, Pseudonymizer};

static TELEMETRY_ENABLED: AtomicBool = AtomicBool::new(false);

/// Explicit buckets for the internal pipeline-stage histogram. Individual
/// stages (DB begin, chain-guard waits, closure queries, read-audit waits)
/// are frequently sub-millisecond, so the low end is finer than the
/// request-level histograms while still reaching two minutes for the
/// pathological tail.
pub const SPAN_BUCKETS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0,
];

fn span_histogram() -> &'static HistogramVec {
    static SPAN_HISTOGRAM: OnceLock<HistogramVec> = OnceLock::new();
    SPAN_HISTOGRAM.get_or_init(|| {
        register_histogram_vec!(
            "tinycloud_span_duration_seconds",
            "Named internal operation latencies in seconds.",
            &["span", "outcome"],
            SPAN_BUCKETS.to_vec()
        )
        .expect("span histogram should register exactly once")
    })
}

pub fn set_enabled(enabled: bool) {
    TELEMETRY_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    TELEMETRY_ENABLED.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvocationStage {
    RequestDecode,
    /// TC-326: no longer emitted by the auth-header guard, which actually
    /// measures header decode and now emits
    /// [`Self::AuthorizationHeaderDecode`] instead. TC-409 repurposes this
    /// label for the one cryptographic signature verification a successful
    /// `/invoke` performs, emitted by `AdmittedInvocation::admit`.
    InvocationSignatureVerify,
    ReplayCheck,
    AuthorizationGraphLoad,
    RevocationWork,
    KvIndexLookup,
    BlockRead,
    BlockWrite,
    EpochPersist,
    ResponseHandling,
    /// Decode of the base64url auth header into a typed event (TC-326: split
    /// out from the mislabeled `InvocationSignatureVerify`).
    AuthorizationHeaderDecode,
    /// Load of the delegation-closure edges that seed the chain guards.
    ChainClosureQuery,
    /// Time spent acquiring the per-chain mutex guards (contention wait).
    ChainGuardWait,
    /// Time spent acquiring a pooled database connection.
    DbPoolAcquire,
    /// The `BEGIN` transaction call (includes the coupled pool acquisition
    /// that sea-orm does not expose separately on the generic connection).
    DbTxBegin,
    /// Work performed inside the write transaction, from post-`BEGIN` to
    /// pre-`COMMIT`.
    DbTxBody,
    /// Wait for the durable read-audit record receipt on the read-only path.
    ReadAuditWait,
}

impl InvocationStage {
    pub const ALL: [Self; 17] = [
        Self::RequestDecode,
        Self::InvocationSignatureVerify,
        Self::ReplayCheck,
        Self::AuthorizationGraphLoad,
        Self::RevocationWork,
        Self::KvIndexLookup,
        Self::BlockRead,
        Self::BlockWrite,
        Self::EpochPersist,
        Self::ResponseHandling,
        Self::AuthorizationHeaderDecode,
        Self::ChainClosureQuery,
        Self::ChainGuardWait,
        Self::DbPoolAcquire,
        Self::DbTxBegin,
        Self::DbTxBody,
        Self::ReadAuditWait,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequestDecode => "request_decode",
            Self::InvocationSignatureVerify => "invocation_signature_verify",
            Self::ReplayCheck => "replay_check",
            Self::AuthorizationGraphLoad => "authorization_graph_load",
            Self::RevocationWork => "revocation_work",
            Self::KvIndexLookup => "kv_index_lookup",
            Self::BlockRead => "block_read",
            Self::BlockWrite => "block_write",
            Self::EpochPersist => "epoch_persist",
            Self::ResponseHandling => "response_handling",
            Self::AuthorizationHeaderDecode => "authorization_header_decode",
            Self::ChainClosureQuery => "chain_closure_query",
            Self::ChainGuardWait => "chain_guard_wait",
            Self::DbPoolAcquire => "db_pool_acquire",
            Self::DbTxBegin => "db_tx_begin",
            Self::DbTxBody => "db_tx_body",
            Self::ReadAuditWait => "read_audit_wait",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageOutcome {
    Ok,
    Error,
}

impl StageOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

impl From<bool> for StageOutcome {
    fn from(value: bool) -> Self {
        if value {
            Self::Ok
        } else {
            Self::Error
        }
    }
}

pub fn observe_span(span: &'static str, outcome: &'static str, duration: Duration) {
    if enabled() {
        span_histogram()
            .with_label_values(&[span, outcome])
            .observe(duration.as_secs_f64());
    }
}

pub fn observe_stage(stage: InvocationStage, outcome: StageOutcome, duration: Duration) {
    observe_span(stage.as_str(), outcome.as_str(), duration);
}

/// A connection-loss event on the node's database pool (TC-951). The label
/// set is fixed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DbConnectionEvent {
    /// A statement or `BEGIN` failed with a connection-class error.
    Lost,
    /// The acquire hook pinged an idle connection released before a loss.
    Revalidated,
    /// A client-side deadline dropped a pooled database operation.
    ClientStatementTimedOut,
    /// That ping failed and the connection was closed.
    RevalidationFailed,
    /// A whole `/delegate` or `/invoke` authorization operation that lost
    /// its connection before any write was run once more (TC-2346).
    OperationRetried,
    /// That retried operation succeeded.
    OperationRetrySucceeded,
    /// An operation that qualified for its retry was not retried because
    /// its first run left less than the minimum of the operation budget
    /// (TC-2346).
    OperationRetrySkippedSlow,
    /// An operation that qualified for its retry was not retried because
    /// a database overload signal is active (TC-2610).
    OperationRetrySkippedOverload,
    /// An operation that qualified for its retry was not retried because
    /// its request deadline left no room (TC-2610).
    OperationRetrySkippedDeadline,
    /// The retry attempt ran past the operation budget and was stopped
    /// (TC-2610).
    OperationRetryBudgetExpired,
}

impl DbConnectionEvent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lost => "lost",
            Self::Revalidated => "revalidated",
            Self::RevalidationFailed => "revalidation_failed",
            Self::ClientStatementTimedOut => "client_statement_timed_out",
            Self::OperationRetried => "operation_retried",
            Self::OperationRetrySucceeded => "operation_retry_succeeded",
            Self::OperationRetrySkippedSlow => "operation_retry_skipped_slow",
            Self::OperationRetrySkippedOverload => "operation_retry_skipped_overload",
            Self::OperationRetrySkippedDeadline => "operation_retry_skipped_deadline",
            Self::OperationRetryBudgetExpired => "operation_retry_budget_expired",
        }
    }
}

static DB_CONNECTION_EVENTS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "tinycloud_db_connection_events_total",
        "Database pool connection losses, statement retries and idle-connection re-validations.",
        &["event"]
    )
    .expect("db connection counter should register exactly once")
});

pub fn observe_db_connection_event(event: DbConnectionEvent) {
    if enabled() {
        DB_CONNECTION_EVENTS
            .with_label_values(&[event.as_str()])
            .inc();
    }
}

/// A sealing feature that waits while the at-rest keyring is locked (an
/// escrow node before recovery); the `feature` label of
/// `tinycloud_paused_keys_locked`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeysLockedPause {
    /// `[sql_store]` shadow uploads.
    SqlStoreShadow,
    /// The read-audit archive step of the retention sweep.
    ReadAuditArchive,
}

impl KeysLockedPause {
    pub const ALL: [Self; 2] = [Self::SqlStoreShadow, Self::ReadAuditArchive];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SqlStoreShadow => "sql_store_shadow",
            Self::ReadAuditArchive => "read_audit_archive",
        }
    }
}

static PAUSED_KEYS_LOCKED: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    let gauge = register_int_gauge_vec!(
        "tinycloud_paused_keys_locked",
        "1 while a feature is paused because the at-rest keys are locked, by feature, else 0.",
        &["feature"]
    )
    .expect("paused-keys-locked gauge should register exactly once");
    for feature in KeysLockedPause::ALL {
        gauge.with_label_values(&[feature.as_str()]).set(0);
    }
    gauge
});

/// Record whether `feature` is paused on locked at-rest keys. Set on every
/// change, whether or not telemetry is served, so the gauge is current when
/// the metrics endpoint is read.
pub fn set_paused_keys_locked(feature: KeysLockedPause, paused: bool) {
    PAUSED_KEYS_LOCKED
        .with_label_values(&[feature.as_str()])
        .set(i64::from(paused));
}

/// The current value of `tinycloud_paused_keys_locked` for `feature`.
pub fn paused_keys_locked(feature: KeysLockedPause) -> bool {
    PAUSED_KEYS_LOCKED
        .with_label_values(&[feature.as_str()])
        .get()
        != 0
}

/// What happened to a replicated revocation that arrived before the
/// delegation it waits for (`models::pending_revocation`): the `outcome`
/// label of `tinycloud_replication_pending_revocations_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingRevocationOutcome {
    /// Kept until the delegation is stored.
    Kept,
    /// Not kept: the store is at its cap. It is retried as a pending entry.
    Full,
    /// Not kept: the delegation it waits for has the most kept already.
    FullForDelegation,
    /// Applied when the delegation was stored.
    Applied,
    /// Deleted when the delegation was stored: it does not apply to it.
    Dropped,
    /// Deleted by the age limit (`replication.pending_revocation_max_age_days`).
    Expired,
    /// Deleted because the delegation it waits for was refused for good.
    TargetRefused,
}

impl PendingRevocationOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kept => "kept",
            Self::Full => "full",
            Self::FullForDelegation => "full_for_delegation",
            Self::Applied => "applied",
            Self::Dropped => "dropped",
            Self::Expired => "expired",
            Self::TargetRefused => "target_refused",
        }
    }
}

static PENDING_REVOCATIONS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "tinycloud_replication_pending_revocations_total",
        "Replicated revocations that arrived before their delegation, by outcome.",
        &["outcome"]
    )
    .expect("pending revocation counter should register exactly once")
});

static PENDING_REVOCATION_ROWS: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "tinycloud_replication_pending_revocations",
        "Replicated revocations kept until their delegation is stored."
    )
    .expect("pending revocation gauge should register exactly once")
});

/// Count `n` replicated revocations with `outcome`. `Applied` and `Dropped`
/// are counted in the transaction that stores the delegation, so a retried
/// transaction can count one twice. The one label is never a DID or a space.
pub fn observe_pending_revocations(outcome: PendingRevocationOutcome, n: u64) {
    if n > 0 {
        PENDING_REVOCATIONS
            .with_label_values(&[outcome.as_str()])
            .inc_by(n);
    }
}

/// Record how many revocations are kept (`tinycloud_replication_pending_revocations`).
/// Set when one is kept and by each age prune.
pub fn set_pending_revocations(rows: u64) {
    PENDING_REVOCATION_ROWS.set(i64::try_from(rows).unwrap_or(i64::MAX));
}

/// RAII stage timer for spans with many exit points. Defaults to an `Error`
/// outcome so that any early `?`/`return` inside the guarded region is
/// recorded as a failure; call [`StageTimer::observe_ok`] at the success
/// boundary to record `Ok` (and disarm the drop). Used for the write-tx
/// body, whose failure modes are scattered across the transaction.
#[must_use = "the stage is only observed when the timer is dropped or finished"]
pub struct StageTimer {
    stage: InvocationStage,
    start: Instant,
    armed: bool,
}

impl StageTimer {
    pub fn start(stage: InvocationStage) -> Self {
        Self {
            stage,
            start: Instant::now(),
            armed: true,
        }
    }

    /// Record the span as successful and disarm the drop-time observation.
    pub fn observe_ok(mut self) {
        observe_stage(self.stage, StageOutcome::Ok, self.start.elapsed());
        self.armed = false;
    }
}

impl Drop for StageTimer {
    fn drop(&mut self) {
        if self.armed {
            observe_stage(self.stage, StageOutcome::Error, self.start.elapsed());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_histogram_uses_fine_grained_buckets() {
        set_enabled(true);
        observe_stage(
            InvocationStage::DbTxBegin,
            StageOutcome::Ok,
            Duration::from_millis(1),
        );

        let metric = prometheus::gather()
            .into_iter()
            .find(|family| family.get_name() == "tinycloud_span_duration_seconds")
            .expect("span histogram should be registered");
        let bounds: Vec<f64> = metric.get_metric()[0]
            .get_histogram()
            .get_bucket()
            .iter()
            .map(|bucket| bucket.get_upper_bound())
            .collect();

        assert_eq!(bounds, SPAN_BUCKETS.to_vec());
    }

    #[test]
    fn all_stage_labels_are_unique_and_match_count() {
        let labels: Vec<&'static str> = InvocationStage::ALL
            .into_iter()
            .map(InvocationStage::as_str)
            .collect();
        assert_eq!(labels.len(), InvocationStage::ALL.len());
        let unique: std::collections::HashSet<&&str> = labels.iter().collect();
        assert_eq!(unique.len(), labels.len(), "stage labels must be unique");
    }

    /// Every feature has a `0` series once the gauge is touched, so a scrape
    /// shows the pause as a value rather than as a missing series, and each
    /// feature's series moves on its own. No other core test sets these.
    #[test]
    fn paused_keys_locked_gauge_reports_each_feature() {
        set_paused_keys_locked(KeysLockedPause::ReadAuditArchive, true);
        assert!(paused_keys_locked(KeysLockedPause::ReadAuditArchive));
        assert!(!paused_keys_locked(KeysLockedPause::SqlStoreShadow));
        let family = prometheus::gather()
            .into_iter()
            .find(|family| family.get_name() == "tinycloud_paused_keys_locked")
            .expect("gauge is registered");
        let mut series: Vec<(String, i64)> = family
            .get_metric()
            .iter()
            .map(|metric| {
                (
                    metric.get_label()[0].get_value().to_owned(),
                    metric.get_gauge().get_value() as i64,
                )
            })
            .collect();
        series.sort();
        assert_eq!(
            series,
            [
                ("read_audit_archive".to_owned(), 1),
                ("sql_store_shadow".to_owned(), 0)
            ]
        );
        set_paused_keys_locked(KeysLockedPause::ReadAuditArchive, false);
        assert!(!paused_keys_locked(KeysLockedPause::ReadAuditArchive));
    }
}
