use hyper::{header::CONTENT_TYPE, Body, Request, Response};
use lazy_static::lazy_static;
use prometheus::{
    register_histogram, register_histogram_vec, register_int_counter, register_int_counter_vec,
    register_int_gauge, register_int_gauge_vec, Encoder, Histogram, HistogramVec, IntCounter,
    IntCounterVec, IntGauge, IntGaugeVec, TextEncoder,
};

pub use tinycloud_core::telemetry::{
    enabled, observe_span, observe_stage, set_enabled, InvocationStage, StageOutcome,
};

/// Explicit buckets for the request-level latency histograms (route,
/// authorized-invoke, authorization). The prometheus default buckets top out
/// at 10s, which collapses everything slow into `+Inf` and hides the tail we
/// need for the scaling review; these reach five minutes.
pub const REQUEST_LATENCY_BUCKETS: &[f64] = &[
    0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 45.0, 60.0, 90.0, 120.0,
    180.0, 300.0,
];

/// Buckets for remaining-validity slack (`exp - now`) observed at successful
/// invocation validation. Short-lived session tokens cluster in the tens of
/// seconds; the ten-minute ceiling covers longer-lived delegations.
pub const VALIDITY_SLACK_BUCKETS: &[f64] = &[
    1.0, 5.0, 10.0, 15.0, 30.0, 45.0, 60.0, 90.0, 120.0, 300.0, 600.0,
];

pub fn observe_did_resolution_refused(method: &str, reason: &str) {
    DID_RESOLUTION_REFUSED
        .with_label_values(&[method, reason])
        .inc();
}

/// Count one delivery authorization refused by the rate limit. `scope` is
/// `invoker` or `global`.
pub fn observe_delivery_rate_limited(scope: &str) {
    DELIVERY_RATE_LIMITED.with_label_values(&[scope]).inc();
}

/// Count one links API response whose `Date` is more than 60 seconds from the
/// node clock.
pub fn observe_links_read_clock_skew() {
    LINKS_READ_CLOCK_SKEW.inc();
}

lazy_static! {
    pub static ref DID_RESOLUTION_REFUSED: IntCounterVec = register_int_counter_vec!(
        "tinycloud_did_resolution_refused_total",
        "UCAN issuer resolution refusals by method and reason.",
        &["method", "reason"]
    ).unwrap();
    /// Links API responses whose `Date` differs from the node clock by more
    /// than 60 seconds. No label.
    pub static ref LINKS_READ_CLOCK_SKEW: IntCounter = register_int_counter!(
        "tinycloud_links_read_clock_skew_total",
        "Links API responses whose Date header differs from the node clock by more than 60 seconds."
    ).unwrap();
    /// Delivery authorizations refused by the links-fetch rate limit. The one
    /// label is the limit that held (`invoker` or `global`): never an invoker,
    /// a link or a space.
    pub static ref DELIVERY_RATE_LIMITED: IntCounterVec = register_int_counter_vec!(
        "tinycloud_delivery_rate_limited_total",
        "Delivery authorizations refused by the links-fetch rate limit, by scope.",
        &["scope"]
    ).unwrap();
    pub static ref REQUEST_HISTOGRAM: HistogramVec = register_histogram_vec!(
        "tinycloud_http_request_duration_seconds",
        "HTTP request latencies in seconds.",
        &["method", "route", "status"],
        REQUEST_LATENCY_BUCKETS.to_vec()
    )
    .unwrap();
    pub static ref AUTHORIZED_INVOKE_HISTOGRAM: HistogramVec = register_histogram_vec!(
        "tinycloud_authorized_invoke_duration_seconds",
        "The authorized invocations latencies in seconds.",
        &["action"],
        REQUEST_LATENCY_BUCKETS.to_vec()
    )
    .unwrap();
    pub static ref AUTHORIZATION_HISTOGRAM: HistogramVec = register_histogram_vec!(
        "tinycloud_authorization_duration_seconds",
        "The authorization latencies in seconds.",
        &["request"],
        REQUEST_LATENCY_BUCKETS.to_vec()
    )
    .unwrap();
    pub static ref SIGNED_KV_BYTES: IntCounterVec = register_int_counter_vec!(
        "tinycloud_signed_kv_bytes_total",
        "Object and response bytes for successful signed KV reads.",
        &["measure"]
    )
    .unwrap();
    /// Rejections of invocations whose signed time window is invalid, split by
    /// a fixed, bounded reason label.
    pub static ref INVOCATION_TIME_REJECTIONS: IntCounterVec = register_int_counter_vec!(
        "tinycloud_invocation_time_rejections_total",
        "Invocations rejected for an invalid time window, by reason.",
        &["kind"]
    )
    .unwrap();
    /// Remaining validity (`exp - now`, seconds) at successful invocation
    /// validation.
    pub static ref INVOCATION_VALIDITY_SLACK: Histogram = register_histogram!(
        "tinycloud_invocation_validity_slack_seconds",
        "Remaining validity in seconds (exp - now) at successful invocation validation.",
        VALIDITY_SLACK_BUCKETS.to_vec()
    )
    .unwrap();
    /// Current total size of the database connection pool.
    pub static ref DB_POOL_SIZE: IntGauge = register_int_gauge!(
        "tinycloud_db_pool_size",
        "Current number of connections in the database pool."
    )
    .unwrap();
    /// Current number of idle connections in the database pool.
    pub static ref DB_POOL_IDLE: IntGauge = register_int_gauge!(
        "tinycloud_db_pool_idle",
        "Current number of idle connections in the database pool."
    )
    .unwrap();
    /// The PostgreSQL `idle_in_transaction_session_timeout` the node's pool
    /// sets on each connection, in milliseconds; 0 when it sets none (TC-3178).
    pub static ref DB_IDLE_IN_TRANSACTION_TIMEOUT_MS: IntGauge = register_int_gauge!(
        "tinycloud_db_idle_in_transaction_timeout_ms",
        "Idle-in-transaction timeout the node's PostgreSQL pool sets, in milliseconds (0: none)."
    )
    .unwrap();
    /// The PostgreSQL `statement_timeout` of the node's pool, in
    /// milliseconds; 0 when off (TC-3178).
    pub static ref DB_STATEMENT_TIMEOUT_MS: IntGauge = register_int_gauge!(
        "tinycloud_db_statement_timeout_ms",
        "Statement timeout of the node's PostgreSQL pool, in milliseconds (0: off)."
    )
    .unwrap();
    /// How the node's pool applies its statement timeout: 1 on the mode in
    /// effect (`session`, `local` or `off`), 0 on the others (TC-3178).
    pub static ref DB_STATEMENT_TIMEOUT_MODE: IntGaugeVec = register_int_gauge_vec!(
        "tinycloud_db_statement_timeout_mode",
        "Statement timeout mode of the node's PostgreSQL pool: 1 on the mode in effect.",
        &["mode"]
    )
    .unwrap();
    /// Cumulative durable read-audit records committed.
    pub static ref READ_AUDIT_RECORDS: IntCounter = register_int_counter!(
        "tinycloud_read_audit_records_total",
        "Cumulative durable read-audit records committed."
    )
    .unwrap();
    /// Cumulative durable read-audit commit batches.
    pub static ref READ_AUDIT_BATCHES: IntCounter = register_int_counter!(
        "tinycloud_read_audit_batches_total",
        "Cumulative durable read-audit commit batches."
    )
    .unwrap();
    /// Read-audit batches that failed (TC-1317).
    pub static ref READ_AUDIT_FAILED_BATCHES: IntCounter = register_int_counter!(
        "tinycloud_read_audit_failed_batches_total",
        "Read-audit commit batches that failed."
    )
    .unwrap();
    /// Read-audit records skipped because their waiter was gone (TC-1317).
    pub static ref READ_AUDIT_ABANDONED: IntCounter = register_int_counter!(
        "tinycloud_read_audit_abandoned_total",
        "Read-audit records skipped because their waiter was gone when the batch formed."
    )
    .unwrap();
    /// Reads that gave up waiting for their audit record (TC-1317).
    pub static ref READ_AUDIT_BUSY: IntCounter = register_int_counter!(
        "tinycloud_read_audit_busy_total",
        "Reads answered read_audit_busy because their audit record was not committed in time."
    )
    .unwrap();
    /// Read-audit batches abandoned at the commit bound (TC-2035).
    pub static ref READ_AUDIT_BATCH_TIMEOUTS: IntCounter = register_int_counter!(
        "tinycloud_read_audit_batch_timeout_total",
        "Read-audit commit batches abandoned because their commit did not finish within its bound."
    )
    .unwrap();
    /// Reads answered as stopped because the read-audit drain was gone.
    pub static ref READ_AUDIT_STOPPED: IntCounter = register_int_counter!(
        "tinycloud_read_audit_stopped_total",
        "Reads that failed because the read-audit drain was gone."
    )
    .unwrap();
    /// 1 once the read-audit drain is gone and nothing can commit again.
    pub static ref READ_AUDIT_DRAIN_STOPPED: IntGauge = register_int_gauge!(
        "tinycloud_read_audit_drain_stopped",
        "1 if the read-audit drain is gone and no read can be confirmed, else 0."
    )
    .unwrap();
    /// Read-audit records waiting in the queue (TC-1317).
    pub static ref READ_AUDIT_QUEUE_DEPTH: IntGauge = register_int_gauge!(
        "tinycloud_read_audit_queue_depth",
        "Read-audit records waiting in the queue."
    )
    .unwrap();
    /// How long the read-audit batch being committed has been in flight.
    pub static ref READ_AUDIT_IN_FLIGHT_MS: IntGauge = register_int_gauge!(
        "tinycloud_read_audit_in_flight_batch_age_ms",
        "Milliseconds the read-audit batch being committed has been in flight (0 if none)."
    )
    .unwrap();
    /// Invocation replay-cache rows inserted (first sighting of an invocation).
    pub static ref REPLAY_ROWS_INSERTED: IntCounter = register_int_counter!(
        "tinycloud_replay_rows_inserted_total",
        "Invocation replay-cache rows inserted (first sighting of an invocation)."
    )
    .unwrap();
    /// Invocation replay-cache inserts that conflicted with an existing row (a
    /// replayed/duplicate invocation).
    pub static ref REPLAY_ROWS_CONFLICTED: IntCounter = register_int_counter!(
        "tinycloud_replay_rows_conflicted_total",
        "Invocation replay-cache inserts that conflicted with an existing row."
    )
    .unwrap();
    /// SQL and DuckDB invocations refused because they cited more than one SQL or DuckDB proof.
    pub static ref DATABASE_MULTI_PROOF_REFUSED: IntCounter = register_int_counter!(
        "tinycloud_database_multi_proof_refused_total",
        "SQL and DuckDB invocations refused because they cited more than one SQL or DuckDB proof."
    )
    .unwrap();
    /// Free bytes an unprivileged process can still allocate on the filesystem
    /// behind each local store. The label is the store (`sql`, `duckdb`).
    pub static ref STORAGE_FREE_BYTES: IntGaugeVec = register_int_gauge_vec!(
        "tinycloud_storage_free_bytes",
        "Free bytes on the filesystem behind each local store, by store.",
        &["store"]
    )
    .unwrap();
    /// Requests answered `507 sql_disk_headroom` or `507 duckdb_disk_headroom`
    /// (any request whose error maps to it: writes, and exports or queries
    /// that hit a full disk or a spill limit). The label is the engine (`sql`,
    /// `duckdb`).
    pub static ref DISK_HEADROOM_REFUSALS: IntCounterVec = register_int_counter_vec!(
        "tinycloud_disk_headroom_refusals_total",
        "Requests refused for disk headroom, by engine.",
        &["engine"]
    )
    .unwrap();
    /// TC-887: plaintext chunked SQL artifact parts that rows still point
    /// at, by what the at-rest re-seal job does with them: `tagged` and
    /// `untagged` (on unfrozen rows with or without a manifest tag; `strict`
    /// converts only `tagged`), `frozen`, and `failing` (parts whose last
    /// copy failed, also counted in one of the others).
    pub static ref SQL_PART_RESEAL_REMAINING: IntGaugeVec = register_int_gauge_vec!(
        "tinycloud_sql_part_reseal_remaining_parts",
        "Plaintext chunked SQL artifact parts left for the at-rest re-seal job, by state.",
        &["state"]
    )
    .unwrap();
    /// TC-887: parts the re-seal job converted, and their plaintext bytes.
    pub static ref SQL_PART_RESEALED: IntCounterVec = register_int_counter_vec!(
        "tinycloud_sql_part_resealed_total",
        "Chunked SQL artifact parts the at-rest re-seal job converted, as parts and plaintext bytes.",
        &["unit"]
    )
    .unwrap();
    /// TC-887: failed part copies of the re-seal job, by reason class.
    pub static ref SQL_PART_RESEAL_FAILURES: IntCounterVec = register_int_counter_vec!(
        "tinycloud_sql_part_reseal_failures_total",
        "Failed part copies of the at-rest re-seal job, by reason.",
        &["reason"]
    )
    .unwrap();
}

/// Record one pass of the at-rest re-seal job (TC-887).
pub fn observe_sql_part_reseal(parts: usize, bytes: u64, failures: &[&'static str]) {
    if enabled() {
        SQL_PART_RESEALED
            .with_label_values(&["parts"])
            .inc_by(parts as u64);
        SQL_PART_RESEALED
            .with_label_values(&["bytes"])
            .inc_by(bytes);
        for reason in failures {
            SQL_PART_RESEAL_FAILURES.with_label_values(&[reason]).inc();
        }
    }
}

/// Set the re-seal job's remaining-part gauges (TC-887).
pub fn set_sql_part_reseal_remaining(
    counts: tinycloud_core::database_artifacts::chunks::ResealCounts,
    failing: usize,
) {
    if enabled() {
        for (state, value) in [
            ("tagged", counts.tagged),
            ("untagged", counts.untagged),
            ("frozen", counts.frozen),
            ("failing", failing as u64),
        ] {
            SQL_PART_RESEAL_REMAINING
                .with_label_values(&[state])
                .set(i64::try_from(value).unwrap_or(i64::MAX));
        }
    }
}

pub fn observe_signed_kv_transfer(object_bytes: u64, served_bytes: u64) {
    if enabled() {
        SIGNED_KV_BYTES
            .with_label_values(&["object"])
            .inc_by(object_bytes);
        SIGNED_KV_BYTES
            .with_label_values(&["served"])
            .inc_by(served_bytes);
    }
}

/// Reason an invocation's signed time window was rejected. The label set is
/// fixed and bounded (never derived from request data).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeRejection {
    Expired,
    NotYetValid,
}

impl TimeRejection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
        }
    }
}

pub fn observe_invocation_time_rejection(kind: TimeRejection) {
    if enabled() {
        INVOCATION_TIME_REJECTIONS
            .with_label_values(&[kind.as_str()])
            .inc();
    }
}

/// Record the outcome of a replay-cache insert: a fresh insert vs. a conflict
/// with an already-recorded invocation (TC-341 observability).
pub fn observe_replay_insert(inserted: bool) {
    if enabled() {
        if inserted {
            REPLAY_ROWS_INSERTED.inc();
        } else {
            REPLAY_ROWS_CONFLICTED.inc();
        }
    }
}

pub fn observe_database_multi_proof_refusal() {
    if enabled() {
        DATABASE_MULTI_PROOF_REFUSED.inc();
    }
}

pub fn observe_invocation_validity_slack(slack_seconds: f64) {
    if enabled() {
        INVOCATION_VALIDITY_SLACK.observe(slack_seconds);
    }
}

/// Update the database-pool gauges from a sampler tick.
pub fn set_db_pool_gauges(size: i64, idle: i64) {
    if enabled() {
        DB_POOL_SIZE.set(size);
        DB_POOL_IDLE.set(idle);
    }
}

/// Record the timeouts the PostgreSQL pool was built with, so an operator can
/// read back what is in effect without the startup log (TC-3178).
/// `idle_in_transaction_timeout_ms` is the value actually set: 0 when off or
/// in `local` mode. Configuration facts set once at startup, so not gated on
/// [`enabled`]: they are only served where the metrics endpoint is.
pub fn set_db_pool_timeouts(
    statement: tinycloud_core::db_pool::StatementTimeouts,
    idle_in_transaction_timeout_ms: u64,
) {
    use tinycloud_core::db_pool::StatementTimeoutMode;
    let statement_timeout_ms = match statement.mode {
        StatementTimeoutMode::Off => 0,
        StatementTimeoutMode::Session | StatementTimeoutMode::Local => statement.base.as_millis(),
    };
    DB_STATEMENT_TIMEOUT_MS.set(i64::try_from(statement_timeout_ms).unwrap_or(i64::MAX));
    DB_IDLE_IN_TRANSACTION_TIMEOUT_MS
        .set(i64::try_from(idle_in_transaction_timeout_ms).unwrap_or(i64::MAX));
    for (mode, label) in [
        (StatementTimeoutMode::Session, "session"),
        (StatementTimeoutMode::Local, "local"),
        (StatementTimeoutMode::Off, "off"),
    ] {
        DB_STATEMENT_TIMEOUT_MODE
            .with_label_values(&[label])
            .set(i64::from(statement.mode == mode));
    }
}

/// Record the free bytes behind a local store from a sampler tick.
pub fn set_storage_free_bytes(store: &str, free_bytes: u64) {
    if enabled() {
        STORAGE_FREE_BYTES
            .with_label_values(&[store])
            .set(i64::try_from(free_bytes).unwrap_or(i64::MAX));
    }
}

/// Count one write refused for disk headroom.
pub fn observe_disk_headroom_refusal(engine: &str) {
    if enabled() {
        DISK_HEADROOM_REFUSALS.with_label_values(&[engine]).inc();
    }
}

/// Advance the cumulative read-audit counters by the deltas since the
/// previous sampler tick, and set the read-audit gauges. The pipeline's
/// counts are process-cumulative and monotonic, so the counters advance by
/// monotonic increments.
pub fn observe_read_audit(
    previous: &tinycloud_core::ReadAuditHealth,
    now: &tinycloud_core::ReadAuditHealth,
) {
    if enabled() {
        READ_AUDIT_RECORDS.inc_by(now.records.saturating_sub(previous.records));
        READ_AUDIT_BATCHES.inc_by(now.batches.saturating_sub(previous.batches));
        READ_AUDIT_FAILED_BATCHES
            .inc_by(now.failed_batches.saturating_sub(previous.failed_batches));
        READ_AUDIT_ABANDONED.inc_by(now.abandoned.saturating_sub(previous.abandoned));
        READ_AUDIT_BUSY.inc_by(now.busy.saturating_sub(previous.busy));
        READ_AUDIT_BATCH_TIMEOUTS.inc_by(
            now.timed_out_batches
                .saturating_sub(previous.timed_out_batches),
        );
        READ_AUDIT_STOPPED.inc_by(now.stopped.saturating_sub(previous.stopped));
        READ_AUDIT_QUEUE_DEPTH.set(now.queue_depth as i64);
        READ_AUDIT_IN_FLIGHT_MS.set(now.in_flight_batch_age_ms as i64);
        READ_AUDIT_DRAIN_STOPPED.set(i64::from(now.drain_stopped));
    }
}

pub async fn serve_req(_req: Request<Body>) -> Result<Response<Body>, hyper::Error> {
    let encoder = TextEncoder::new();

    let metric_families = prometheus::gather();
    let mut buffer = vec![];
    encoder.encode(&metric_families, &mut buffer).unwrap();

    let response = Response::builder()
        .status(200)
        .header(CONTENT_TYPE, encoder.format_type())
        .body(Body::from(buffer))
        .unwrap();
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::Duration;

    #[test]
    fn invocation_stage_labels_are_static_and_bounded() {
        let labels: Vec<&'static str> = InvocationStage::ALL
            .into_iter()
            .map(InvocationStage::as_str)
            .collect();
        let expected = vec![
            "request_decode",
            "invocation_signature_verify",
            "replay_check",
            "authorization_graph_load",
            "revocation_work",
            "kv_index_lookup",
            "block_read",
            "block_write",
            "epoch_persist",
            "response_handling",
            "authorization_header_decode",
            "chain_closure_query",
            "chain_guard_wait",
            "db_pool_acquire",
            "db_tx_begin",
            "db_tx_body",
            "read_audit_wait",
        ];

        assert_eq!(labels, expected);
        assert_eq!(labels.iter().collect::<HashSet<_>>().len(), labels.len());
        for label in labels {
            assert!(!label.contains(' '), "{label} must not contain spaces");
            assert!(!label.contains('/'), "{label} must not contain paths");
            assert!(!label.contains(':'), "{label} must not contain DIDs/CIDs");
            assert!(
                !label.contains("trace"),
                "{label} must not contain trace IDs"
            );
            assert!(
                !label.contains("space"),
                "{label} must not contain space IDs"
            );
            assert!(!label.contains("did"), "{label} must not contain DIDs");
            assert!(!label.contains("cid"), "{label} must not contain CIDs");
            assert!(!label.contains("path"), "{label} must not contain paths");
        }
    }

    #[test]
    fn stage_histogram_registers_static_labels() {
        set_enabled(true);
        observe_stage(
            InvocationStage::RequestDecode,
            StageOutcome::Ok,
            Duration::from_millis(1),
        );

        let metric = prometheus::gather()
            .into_iter()
            .find(|family| family.get_name() == "tinycloud_span_duration_seconds")
            .expect("span histogram should be registered");
        let sample = metric
            .get_metric()
            .iter()
            .find(|entry| {
                let labels = entry.get_label();
                labels.iter().any(|label| {
                    label.get_name() == "span" && label.get_value() == "request_decode"
                }) && labels
                    .iter()
                    .any(|label| label.get_name() == "outcome" && label.get_value() == "ok")
            })
            .expect("static stage labels should be observable");

        assert!(sample.get_histogram().get_sample_count() > 0);
    }

    fn gathered_bucket_bounds(name: &str) -> Vec<f64> {
        prometheus::gather()
            .into_iter()
            .find(|family| family.get_name() == name)
            .unwrap_or_else(|| panic!("{name} should be registered"))
            .get_metric()[0]
            .get_histogram()
            .get_bucket()
            .iter()
            .map(|bucket| bucket.get_upper_bound())
            .collect()
    }

    #[test]
    fn request_level_histograms_use_explicit_latency_buckets() {
        // Touch each histogram so a series exists to read buckets from.
        REQUEST_HISTOGRAM
            .with_label_values(&["GET", "/x", "200"])
            .observe(0.001);
        AUTHORIZED_INVOKE_HISTOGRAM
            .with_label_values(&["kv/get"])
            .observe(0.001);
        AUTHORIZATION_HISTOGRAM
            .with_label_values(&["invoke"])
            .observe(0.001);

        assert_eq!(
            gathered_bucket_bounds("tinycloud_http_request_duration_seconds"),
            REQUEST_LATENCY_BUCKETS.to_vec()
        );
        assert_eq!(
            gathered_bucket_bounds("tinycloud_authorized_invoke_duration_seconds"),
            REQUEST_LATENCY_BUCKETS.to_vec()
        );
        assert_eq!(
            gathered_bucket_bounds("tinycloud_authorization_duration_seconds"),
            REQUEST_LATENCY_BUCKETS.to_vec()
        );
    }

    #[test]
    fn validity_slack_histogram_uses_configured_buckets_and_observes() {
        set_enabled(true);
        let before = INVOCATION_VALIDITY_SLACK.get_sample_count();
        observe_invocation_validity_slack(42.0);
        assert_eq!(INVOCATION_VALIDITY_SLACK.get_sample_count(), before + 1);
        assert_eq!(
            gathered_bucket_bounds("tinycloud_invocation_validity_slack_seconds"),
            VALIDITY_SLACK_BUCKETS.to_vec()
        );
    }

    #[test]
    fn time_rejection_counter_increments_by_fixed_kind() {
        set_enabled(true);
        let expired_before = INVOCATION_TIME_REJECTIONS
            .with_label_values(&["expired"])
            .get();
        let not_yet_before = INVOCATION_TIME_REJECTIONS
            .with_label_values(&["not_yet_valid"])
            .get();

        observe_invocation_time_rejection(TimeRejection::Expired);
        observe_invocation_time_rejection(TimeRejection::NotYetValid);

        assert_eq!(
            INVOCATION_TIME_REJECTIONS
                .with_label_values(&["expired"])
                .get(),
            expired_before + 1
        );
        assert_eq!(
            INVOCATION_TIME_REJECTIONS
                .with_label_values(&["not_yet_valid"])
                .get(),
            not_yet_before + 1
        );
        // The label set is fixed and bounded.
        assert_eq!(TimeRejection::Expired.as_str(), "expired");
        assert_eq!(TimeRejection::NotYetValid.as_str(), "not_yet_valid");
    }

    #[test]
    fn pool_timeout_gauges_report_the_settings_in_effect() {
        use tinycloud_core::db_pool::{StatementTimeoutMode, StatementTimeouts};
        let mode = |label: &str| DB_STATEMENT_TIMEOUT_MODE.with_label_values(&[label]).get();

        set_db_pool_timeouts(
            StatementTimeouts {
                mode: StatementTimeoutMode::Session,
                base: Duration::from_secs(30),
            },
            300_000,
        );
        assert_eq!(DB_STATEMENT_TIMEOUT_MS.get(), 30_000);
        assert_eq!(DB_IDLE_IN_TRANSACTION_TIMEOUT_MS.get(), 300_000);
        assert_eq!((mode("session"), mode("local"), mode("off")), (1, 0, 0));

        // A later pool replaces every value; exactly one mode stays set.
        set_db_pool_timeouts(
            StatementTimeouts {
                mode: StatementTimeoutMode::Local,
                base: Duration::from_millis(300),
            },
            0,
        );
        assert_eq!(DB_STATEMENT_TIMEOUT_MS.get(), 300);
        assert_eq!(DB_IDLE_IN_TRANSACTION_TIMEOUT_MS.get(), 0);
        assert_eq!((mode("session"), mode("local"), mode("off")), (0, 1, 0));

        // `off` reports no statement timeout whatever base remains configured.
        set_db_pool_timeouts(
            StatementTimeouts {
                mode: StatementTimeoutMode::Off,
                base: Duration::from_secs(30),
            },
            0,
        );
        assert_eq!(DB_STATEMENT_TIMEOUT_MS.get(), 0);
        assert_eq!((mode("session"), mode("local"), mode("off")), (0, 0, 1));
    }
}
