//! Request-local, data-free timing at SQL and pool acquisition boundaries.
//!
//! A scope installs its context for each poll, not for the lifetime of a future,
//! so unrelated tasks and migrated futures cannot inherit another request's
//! counters. Drivers with worker threads must explicitly propagate [`current`]
//! and [`enter`] at their command boundary. Detached cleanup and pool connection
//! initialization/health checks are deliberately not request SQL. The paired
//! PostgreSQL/SQLite driver patches cover raw transaction controls even when
//! SeaORM calls their transaction managers directly.

use std::cell::RefCell;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use pin_project::pin_project;

thread_local! {
    static CURRENT: RefCell<Option<Arc<Metrics>>> = const { RefCell::new(None) };
}

/// Closed labels; order is the packed representation in `slowest_statement`.
pub const STATEMENT_OPS: &[&str] = &[
    "select", "insert", "update", "delete", "begin", "commit", "rollback", "lock", "other",
];
/// Closed table labels, sorted for allocation-free lookup and schema comparison.
pub const STATEMENT_TABLES: &[&str] = &[
    "ability",
    "actor",
    "current_kv",
    "database_alias",
    "database_artifact",
    "database_identity_fence",
    "database_legacy_artifact",
    "delegation",
    "delegation_cid_alias",
    "delegation_mode",
    "encryption_audit",
    "encryption_ceremony",
    "encryption_network",
    "encryption_network_key",
    "encryption_network_member",
    "encryption_nonce",
    "epoch",
    "epoch_head",
    "epoch_order",
    "event_order",
    "hook_delivery",
    "hook_subscription",
    "invocation",
    "invocation_replay",
    "invoked_abilities",
    "kv_blob_generation",
    "kv_delete",
    "kv_orphan_attempt",
    "kv_orphan_candidate",
    "kv_write",
    "meeting_legacy_write_guard",
    "none",
    "other",
    "owner_share_policy",
    "parent_delegation",
    "policy_challenge",
    "policy_delegation",
    "policy_edge",
    "policy_issuance_audit",
    "policy_v3_challenge",
    "policy_v3_registration",
    "policy_v3_root",
    "policy_v3_session",
    "resource_purge_job",
    "resource_purge_tombstone",
    "resource_retirement_snapshot",
    "resource_review_consumption",
    "revocation",
    "revocation_tombstone",
    "seaql_migrations",
    "session_retire",
    "share_anonymous_challenge",
    "share_email_audit",
    "share_email_quota",
    "share_holder_read_jti",
    "share_invitation_authorization_jti",
    "share_policy_presentation_jti",
    "share_session_handle",
    "signed_kv_ticket",
    "space",
    "space_purge_fence",
    "space_purge_job",
    "space_purge_ledger_copy",
    "space_purge_nonce",
    "space_purge_prefix_repair",
    "space_purge_request",
    "space_purge_shared_residue",
    "space_purge_tombstone",
    "space_retirement",
    "sql_store_manifest",
    "sql_store_mode",
    "sql_store_object",
    "sql_store_owner",
    "sql_wal_mark",
];

const STATEMENT_NS_MAX: u64 = 86_400_000_000_000;
const STATEMENT_LABEL_BITS: u32 = 12;

/// How `tinycloud-core`'s fused PostgreSQL epoch append starts.
const FUSED_EPOCH_APPEND: &[u8] = b"WITH epoch_ins AS (INSERT INTO \"epoch\"";

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn statement_labels(sql: &str) -> (u8, u8) {
    let mut bytes = sql.trim_ascii_start().as_bytes();
    // The fused epoch append (TC-4642) is several CTEs, which the single-CTE
    // rule below would leave in `other/other`, the bucket for statements that
    // are not classified. It is the epoch insert first and every other row
    // depends on it, so it is labelled by that insert.
    if bytes.starts_with(FUSED_EPOCH_APPEND) {
        return (
            u8::try_from(STATEMENT_OPS.iter().position(|label| *label == "insert").unwrap())
                .unwrap(),
            u8::try_from(STATEMENT_TABLES.binary_search(&"epoch").unwrap()).unwrap(),
        );
    }
    let mut first = bytes
        .split(|byte| !byte.is_ascii_alphabetic())
        .next()
        .unwrap_or_default();
    if first.eq_ignore_ascii_case(b"WITH") {
        // A single, balanced CTE is cheap to locate. Multiple or malformed CTEs
        // remain `other` instead of guessing at keywords inside their bodies.
        if let Some(start) = bytes.iter().position(|byte| *byte == b'(') {
            let mut depth = 1u32;
            for end in start + 1..bytes.len() {
                match bytes[end] {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    bytes = bytes[end + 1..].trim_ascii_start();
                    first = bytes
                        .split(|byte| !byte.is_ascii_alphabetic())
                        .next()
                        .unwrap_or_default();
                    break;
                }
            }
        }
    }
    let op = if first.eq_ignore_ascii_case(b"SELECT") {
        "select"
    } else if first.eq_ignore_ascii_case(b"INSERT") {
        "insert"
    } else if first.eq_ignore_ascii_case(b"UPDATE") {
        "update"
    } else if first.eq_ignore_ascii_case(b"DELETE") {
        "delete"
    } else if first.eq_ignore_ascii_case(b"BEGIN") {
        "begin"
    } else if first.eq_ignore_ascii_case(b"COMMIT") || first.eq_ignore_ascii_case(b"END") {
        "commit"
    } else if first.eq_ignore_ascii_case(b"ROLLBACK") {
        "rollback"
    } else {
        "other"
    };
    let advisory = contains_ascii_case_insensitive(bytes, b"pg_advisory_lock")
        || contains_ascii_case_insensitive(bytes, b"pg_advisory_xact_lock");
    let locked = advisory
        || contains_ascii_case_insensitive(bytes, b"FOR UPDATE")
        || contains_ascii_case_insensitive(bytes, b"FOR SHARE");
    let op = if locked { "lock" } else { op };
    let table = if matches!(op, "begin" | "commit" | "rollback") || advisory {
        "none"
    } else {
        let keyword: &[u8] = match first {
            word if word.eq_ignore_ascii_case(b"UPDATE") => b"UPDATE",
            word if word.eq_ignore_ascii_case(b"INSERT") => b"INTO",
            _ => b"FROM",
        };
        let mut table = "other";
        for (index, window) in bytes.windows(keyword.len()).enumerate() {
            if !window.eq_ignore_ascii_case(keyword)
                || index > 0
                    && (bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_')
            {
                continue;
            }
            let mut start = index + keyword.len();
            if start < bytes.len() && bytes[start].is_ascii_alphanumeric() {
                continue;
            }
            while start < bytes.len() && bytes[start].is_ascii_whitespace() {
                start += 1;
            }
            if bytes.get(start) == Some(&b'"') {
                start += 1;
            }
            let end = start
                + bytes[start..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
                    .count();
            if let Ok(name) = std::str::from_utf8(&bytes[start..end]) {
                if STATEMENT_TABLES.binary_search(&name).is_ok() {
                    table = name;
                }
            }
            break;
        }
        table
    };
    (
        u8::try_from(STATEMENT_OPS.iter().position(|label| *label == op).unwrap()).unwrap(),
        u8::try_from(STATEMENT_TABLES.binary_search(&table).unwrap()).unwrap(),
    )
}

/// Data-free counters shared only by work belonging to one request.
#[derive(Default)]
pub struct Metrics {
    pool_wait_ns: AtomicU64,
    query_time_ns: AtomicU64,
    query_count: AtomicU64,
    lock_wait_ns: AtomicU64,
    sql_queue_ns: AtomicU64,
    slowest_statement: AtomicU64,
}

/// Numeric request totals. Durations are nanoseconds, never inferred aggregates.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// Actual acquisition elapsed time, including failed/cancelled waits and setup.
    pub pool_wait_ns: u64,
    /// Driver execution elapsed time; excludes acquisition, not database CPU time.
    pub query_time_ns: u64,
    /// Execution attempts, including failed attempts and awaited transaction controls.
    pub query_count: u64,
    /// Time awaiting in-process request locks (not holding them).
    pub lock_wait_ns: u64,
    /// Time awaiting a SQL database's operation lock or joined hydration.
    pub sql_queue_ns: u64,
    /// The slowest statement's elapsed nanoseconds, bounded at 24 hours.
    pub slowest_stmt_ns: Option<u64>,
    /// Closed operation label of that same statement.
    pub slowest_stmt_op: Option<&'static str>,
    /// Closed table label of that same statement.
    pub slowest_stmt_table: Option<&'static str>,
}

impl Metrics {
    /// Add completed numeric work; shared batches are non-additive across requests.
    pub fn accumulate(&self, snapshot: Snapshot) {
        self.pool_wait_ns
            .fetch_add(snapshot.pool_wait_ns, Ordering::Relaxed);
        self.query_time_ns
            .fetch_add(snapshot.query_time_ns, Ordering::Relaxed);
        self.query_count
            .fetch_add(snapshot.query_count, Ordering::Relaxed);
        self.lock_wait_ns
            .fetch_add(snapshot.lock_wait_ns, Ordering::Relaxed);
        self.sql_queue_ns
            .fetch_add(snapshot.sql_queue_ns, Ordering::Relaxed);
        if let (Some(ns), Some(op), Some(table)) = (
            snapshot.slowest_stmt_ns,
            snapshot.slowest_stmt_op,
            snapshot.slowest_stmt_table,
        ) {
            self.record_labeled_statement(
                ns,
                u8::try_from(STATEMENT_OPS.iter().position(|label| *label == op).unwrap()).unwrap(),
                u8::try_from(STATEMENT_TABLES.binary_search(&table).unwrap()).unwrap(),
            );
        }
    }

    fn record_labeled_statement(&self, ns: u64, op: u8, table: u8) {
        let packed = ns.clamp(1, STATEMENT_NS_MAX) << STATEMENT_LABEL_BITS
            | u64::from(op) << 8
            | u64::from(table);
        self.slowest_statement.fetch_max(packed, Ordering::Relaxed);
    }

    /// Record a candidate only if its elapsed time exceeds the current maximum.
    /// Classification inspects SQL only on this exceptional path; SQL is never retained.
    pub fn record_statement(&self, elapsed: Duration, sql: &str) {
        let ns = nanos(elapsed).clamp(1, STATEMENT_NS_MAX);
        if ns > self.slowest_statement.load(Ordering::Relaxed) >> STATEMENT_LABEL_BITS {
            let (op, table) = statement_labels(sql);
            self.record_labeled_statement(ns, op, table);
        }
    }

    /// Add one lock acquisition wait to this request.
    pub fn record_lock_wait(&self, elapsed: Duration) {
        self.lock_wait_ns
            .fetch_add(nanos(elapsed), Ordering::Relaxed);
    }

    /// Add one wait in a SQL database's operation-lock or hydration queue.
    pub fn record_sql_queue(&self, elapsed: Duration) {
        self.sql_queue_ns
            .fetch_add(nanos(elapsed), Ordering::Relaxed);
    }

    /// Read the current counters; completed worker commands publish before reply.
    pub fn snapshot(&self) -> Snapshot {
        let packed = self.slowest_statement.load(Ordering::Relaxed);
        Snapshot {
            pool_wait_ns: self.pool_wait_ns.load(Ordering::Relaxed),
            query_time_ns: self.query_time_ns.load(Ordering::Relaxed),
            query_count: self.query_count.load(Ordering::Relaxed),
            lock_wait_ns: self.lock_wait_ns.load(Ordering::Relaxed),
            sql_queue_ns: self.sql_queue_ns.load(Ordering::Relaxed),
            slowest_stmt_ns: (packed != 0).then_some(packed >> STATEMENT_LABEL_BITS),
            slowest_stmt_op: (packed != 0).then(|| STATEMENT_OPS[((packed >> 8) & 0xF) as usize]),
            slowest_stmt_table: (packed != 0).then(|| STATEMENT_TABLES[(packed & 0xFF) as usize]),
        }
    }
}

/// Return the context installed for the currently executing poll or worker command.
pub fn current() -> Option<Arc<Metrics>> {
    CURRENT.with(|current| current.borrow().clone())
}

/// A synchronous context guard. It must be dropped on the thread that entered it.
pub struct EnterGuard {
    previous: Option<Arc<Metrics>>,
    _not_send: PhantomData<Rc<()>>,
}

/// Install a context until the returned guard drops. Never hold it across await.
pub fn enter(metrics: Option<Arc<Metrics>>) -> EnterGuard {
    let previous = CURRENT.with(|current| current.replace(metrics));
    EnterGuard {
        previous,
        _not_send: PhantomData,
    }
}

impl Drop for EnterGuard {
    fn drop(&mut self) {
        CURRENT.with(|current| {
            current.replace(self.previous.take());
        });
    }
}

/// A future which restores thread-local state after every individual poll.
#[pin_project]
pub struct Scope<F> {
    metrics: Option<Arc<Metrics>>,
    #[pin]
    future: F,
}

/// Attribute work polled by `future` to `metrics`, without allocating a pinned box.
pub fn scope<F: Future>(metrics: Arc<Metrics>, future: F) -> Scope<F> {
    Scope {
        metrics: Some(metrics),
        future,
    }
}

pub(crate) fn unscoped<F: Future>(future: F) -> Scope<F> {
    Scope {
        metrics: None,
        future,
    }
}

impl<F: Future> Future for Scope<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let _guard = enter(this.metrics.clone());
        this.future.poll(cx)
    }
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Records exactly one attempted query when dropped, including failure/cancellation.
///
/// The captured context never changes. Pausing excludes result formatting between
/// separate synchronous database calls without turning them into extra queries.
pub struct QueryTimer<'q> {
    metrics: Option<Arc<Metrics>>,
    started: Option<Instant>,
    elapsed: Duration,
    sql: Option<&'q str>,
}

impl<'q> QueryTimer<'q> {
    /// Capture the current context and begin measuring execution without a SQL label.
    pub fn new() -> Self {
        Self::new_inner(None)
    }

    /// Capture the current context and borrow SQL only until the timer drops.
    pub fn new_with_sql(sql: &'q str) -> Self {
        Self::new_inner(Some(sql))
    }

    fn new_inner(sql: Option<&'q str>) -> Self {
        let metrics = current();
        let started = metrics.as_ref().map(|_| Instant::now());
        Self {
            metrics,
            started,
            elapsed: Duration::ZERO,
            sql,
        }
    }
    /// Stop measuring until resumed; repeated pauses are harmless.
    pub fn pause(&mut self) {
        if let Some(started) = self.started.take() {
            self.elapsed = self.elapsed.saturating_add(started.elapsed());
        }
    }

    /// Resume measuring using the originally captured context, if any.
    pub fn resume(&mut self) {
        if self.metrics.is_some() && self.started.is_none() {
            self.started = Some(Instant::now());
        }
    }
}

impl Default for QueryTimer<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for QueryTimer<'_> {
    fn drop(&mut self) {
        self.pause();
        if let Some(metrics) = &self.metrics {
            let elapsed_ns = nanos(self.elapsed);
            metrics
                .query_time_ns
                .fetch_add(elapsed_ns, Ordering::Relaxed);
            metrics.query_count.fetch_add(1, Ordering::Relaxed);
            metrics.record_statement(self.elapsed, self.sql.unwrap_or(""));
        }
    }
}

/// Cancellation-safe wait timer; captures request identity before an awaited lock.
pub struct LockTimer {
    captured: Option<(Arc<Metrics>, Instant)>,
}

impl LockTimer {
    /// Start measuring only when a request scope is active.
    pub fn new() -> Self {
        Self {
            captured: current().map(|metrics| (metrics, Instant::now())),
        }
    }
}

impl Default for LockTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LockTimer {
    fn drop(&mut self) {
        if let Some((metrics, started)) = &self.captured {
            metrics.record_lock_wait(started.elapsed());
        }
    }
}

/// Cancellation-safe timer for a request's wait in a SQL database's queue:
/// the per-database operation lock and the joined hydration. Kept apart from
/// [`LockTimer`] so a slow request names which queue it sat on.
pub struct SqlQueueTimer {
    captured: Option<(Arc<Metrics>, Instant)>,
}

impl SqlQueueTimer {
    /// Start measuring only when a request scope is active.
    pub fn new() -> Self {
        Self {
            captured: current().map(|metrics| (metrics, Instant::now())),
        }
    }
}

impl Default for SqlQueueTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SqlQueueTimer {
    fn drop(&mut self) {
        if let Some((metrics, started)) = &self.captured {
            metrics.record_sql_queue(started.elapsed());
        }
    }
}

/// Measures a real pool acquisition, including errors and cancelled waits.
pub struct PoolTimer {
    captured: Option<(Arc<Metrics>, Instant)>,
}

impl PoolTimer {
    /// Capture the request before any acquisition validation or waiting.
    pub fn new() -> Self {
        Self {
            captured: current().map(|metrics| (metrics, Instant::now())),
        }
    }
}

impl Default for PoolTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PoolTimer {
    fn drop(&mut self) {
        if let Some((metrics, started)) = &self.captured {
            metrics
                .pool_wait_ns
                .fetch_add(nanos(started.elapsed()), Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod statement_tests {
    use super::*;

    #[test]
    fn classifies_closed_statement_labels() {
        for (sql, op, table) in [
            (
                r#"SELECT "kv_write"."id" FROM "kv_write" WHERE "id" = $1"#,
                "select",
                "kv_write",
            ),
            (
                r#"INSERT INTO "event_order" ("id") VALUES ($1)"#,
                "insert",
                "event_order",
            ),
            (r#"UPDATE "space" SET "id" = $1"#, "update", "space"),
            (
                r#"DELETE FROM "delegation" WHERE "id" = $1"#,
                "delete",
                "delegation",
            ),
            ("BEGIN", "begin", "none"),
            ("COMMIT", "commit", "none"),
            ("END", "commit", "none"),
            ("ROLLBACK", "rollback", "none"),
            ("SELECT pg_advisory_xact_lock($1)", "lock", "none"),
            (r#"SELECT * FROM "kv_write" FOR UPDATE"#, "lock", "kv_write"),
            (
                r#"WITH "q" AS (SELECT 1) SELECT * FROM "kv_write""#,
                "select",
                "kv_write",
            ),
            (
                r#"WITH epoch_ins AS (INSERT INTO "epoch" ("seq","id","space") VALUES ($1,$2,$3) RETURNING "id"), epoch_done AS (SELECT count(*) AS n FROM epoch_ins), event_ins AS (INSERT INTO "event_order" ("seq") SELECT v.seq FROM epoch_done CROSS JOIN (VALUES ($4)) AS v(seq) WHERE epoch_done.n = 1) SELECT n FROM epoch_done"#,
                "insert",
                "epoch",
            ),
            (
                r#"WITH "q" AS (SELECT 1), epoch_ins AS (INSERT INTO "epoch" ("id") VALUES ($1)) SELECT 1"#,
                "other",
                "other",
            ),
            ("SELECT * FROM secret_private", "select", "other"),
            ("PRAGMA busy_timeout = 1000", "other", "other"),
        ] {
            let metrics = Metrics::default();
            metrics.record_statement(Duration::from_millis(4), sql);
            let snapshot = metrics.snapshot();
            assert_eq!(snapshot.slowest_stmt_op, Some(op), "{sql}");
            assert_eq!(snapshot.slowest_stmt_table, Some(table), "{sql}");
            assert_eq!(snapshot.slowest_stmt_ns, Some(4_000_000), "{sql}");
        }
    }

    #[test]
    fn concurrent_max_keeps_duration_and_labels_together() {
        let metrics = Arc::new(Metrics::default());
        std::thread::scope(|scope| {
            for (ms, sql) in [
                (7, "SELECT * FROM kv_write"),
                (12, "UPDATE space SET id = 1"),
            ] {
                let metrics = Arc::clone(&metrics);
                scope.spawn(move || {
                    for _ in 0..10_000 {
                        metrics.record_statement(Duration::from_millis(ms), sql);
                    }
                });
            }
        });
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.slowest_stmt_ns, Some(12_000_000));
        assert_eq!(snapshot.slowest_stmt_op, Some("update"));
        assert_eq!(snapshot.slowest_stmt_table, Some("space"));
    }
}
