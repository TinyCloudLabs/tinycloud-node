use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Instant,
};

use rocket::http::Status;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use tinycloud_core::models::invocation_replay;
use tinycloud_core::sea_orm::{
    sea_query::{ArrayType, OnConflict},
    ActiveValue::Set,
    ColumnTrait, Condition, ConnectionTrait, DbBackend, DbErr, EntityTrait, QueryFilter, Statement,
    Value,
};
use tinycloud_core::RecoveringConnection;
use tinycloud_core::{
    events::Invocation,
    hash::{hash, Hash},
    AdmittedInvocation,
};
use tokio::sync::{mpsc, oneshot, Mutex};

/// Default coalescing cap (in ms) when another replay flush is already in
/// flight. When idle (`active_flushes == 0`), flushes run immediately (0 ms).
pub const DEFAULT_READ_REPLAY_BATCH_LINGER_MS: u64 = 5;
/// Default maximum rows per batched Postgres read-only replay INSERT.
pub const DEFAULT_READ_REPLAY_MAX_BATCH_SIZE: usize = 64;
/// Default maximum approximate payload bytes per batched replay INSERT.
pub const DEFAULT_READ_REPLAY_MAX_BATCH_BYTES: usize = 64 * 1024;
/// Shared deadline bounding queue + DB flush wait for a read replay reservation.
const READ_REPLAY_SHARED_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
const READ_REPLAY_CHANNEL_CAPACITY: usize = 1024;
const READ_REPLAY_DRAIN_WORKERS: usize = 2;
const REPLAY_ENTRY_BYTES: usize = 64;

const CLOCK_SKEW_SECONDS: i64 = 60;

/// Extra slack, above the clamped retention bound, before the periodic sweep
/// treats a row as over-cap and reclaims it (TC-341). A legitimate row can
/// never exceed `now + max_lifetime_secs + CLOCK_SKEW_SECONDS`, so any positive
/// margin protects boundary rows against clock jitter while still reclaiming
/// attacker rows written before the cap existed.
const CLEANUP_OVER_CAP_MARGIN_SECONDS: i64 = CLOCK_SKEW_SECONDS;

/// `9999-12-31T23:59:59Z`, the upper bound `OffsetDateTime::from_unix_timestamp`
/// accepts. Deadlines are clamped to it so an absurd `max_lifetime_secs` config
/// cannot overflow the timestamp conversion.
const MAX_UNIX_TIMESTAMP_SECONDS: i64 = 253_402_300_799;

#[derive(Debug, thiserror::Error)]
pub enum InvocationReplayError {
    #[error("duplicate invocation")]
    Duplicate,
    #[error("invocation replay storage unavailable")]
    Database,
    /// A request-path reservation that failed: the answer already classified
    /// by `crate::routes::database_failure`.
    #[error("{body}")]
    Failed { status: Status, body: String },
    #[error("policy-session invocation is missing a nonce")]
    MissingNonce,
}

/// Tuning parameters for multi-node-safe adaptive zero-idle batched Postgres
/// read-only `invocation_replay` inserts. Every batch executes one stabilized
/// `UNNEST` `INSERT ... ON CONFLICT (content_hash) DO NOTHING RETURNING content_hash`
/// directly against shared Postgres (`synchronous_commit = on`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadReplayBatchConfig {
    pub linger: std::time::Duration,
    pub max_batch_size: usize,
    pub max_batch_bytes: usize,
}

impl Default for ReadReplayBatchConfig {
    fn default() -> Self {
        Self {
            linger: std::time::Duration::from_millis(DEFAULT_READ_REPLAY_BATCH_LINGER_MS),
            max_batch_size: DEFAULT_READ_REPLAY_MAX_BATCH_SIZE,
            max_batch_bytes: DEFAULT_READ_REPLAY_MAX_BATCH_BYTES,
        }
    }
}

struct ReadReplayCommand {
    key: Hash,
    expires_at: OffsetDateTime,
    enqueued: std::time::Instant,
    deadline: tokio::time::Instant,
    result: oneshot::Sender<Result<(), InvocationReplayError>>,
}

struct ActiveFlushGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveFlushGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Strict allow-list of strictly read-only capabilities eligible for batched
/// Postgres `invocation_replay` coalescing. Mutations, wildcards, empty
/// capability sets, and mixed invocations take the direct atomic path.
pub fn is_read_only_invocation(invocation: &Invocation) -> bool {
    !invocation.0.capabilities.is_empty()
        && invocation.0.capabilities.iter().all(|cap| {
            let Some(resource) = cap.resource.tinycloud_resource() else {
                return false;
            };
            let ability = cap.ability.as_ref().as_ref();
            match resource.service().as_str() {
                "kv" => matches!(
                    ability,
                    "tinycloud.kv/get" | "tinycloud.kv/list" | "tinycloud.kv/metadata"
                ),
                "sql" => ability == "tinycloud.sql/read",
                "duckdb" => ability == "tinycloud.duckdb/read",
                "capabilities" => ability == "tinycloud.capabilities/read",
                _ => false,
            }
        })
}

struct ReadBatcherState {
    sender: Option<mpsc::Sender<ReadReplayCommand>>,
    active_flushes: Arc<AtomicUsize>,
}

#[derive(Clone)]
pub struct InvocationReplayCache {
    conn: RecoveringConnection,
    sqlite_writer_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    read_batch_config: ReadReplayBatchConfig,
    read_batcher: Arc<parking_lot::Mutex<ReadBatcherState>>,
}

impl InvocationReplayCache {
    pub fn new(conn: impl Into<RecoveringConnection>) -> Self {
        Self {
            conn: conn.into(),
            sqlite_writer_lock: None,
            read_batch_config: ReadReplayBatchConfig::default(),
            read_batcher: Arc::new(parking_lot::Mutex::new(ReadBatcherState {
                sender: None,
                active_flushes: Arc::new(AtomicUsize::new(0)),
            })),
        }
    }

    /// Configure adaptive coalescing parameters for Postgres read-only replay
    /// inserts.
    pub fn with_read_batch_config(mut self, mut config: ReadReplayBatchConfig) -> Self {
        config.max_batch_size = config.max_batch_size.max(1);
        config.max_batch_bytes = config.max_batch_bytes.max(REPLAY_ENTRY_BYTES);
        self.read_batch_config = config;
        {
            let mut state = self.read_batcher.lock();
            state.sender = None;
            state.active_flushes = Arc::new(AtomicUsize::new(0));
        }
        self
    }

    /// Replay writes share the node's SQLite gate with delegation transactions
    /// so they cannot invalidate a transaction's read-before-write snapshot.
    pub fn with_sqlite_writer_lock(mut self, lock: Option<Arc<tokio::sync::Mutex<()>>>) -> Self {
        self.sqlite_writer_lock = lock;
        self
    }

    /// The replay row an admitted invocation spends, with the same key and
    /// clamped retention as [`Self::check_and_insert`], for a write that spends
    /// it in its own transaction (TC-2375, [`KvInvokeOptions::replay`]).
    ///
    /// [`KvInvokeOptions::replay`]: tinycloud_core::KvInvokeOptions::replay
    pub fn reservation(
        invocation: &AdmittedInvocation,
        max_lifetime_secs: u64,
    ) -> invocation_replay::Model {
        let invocation = invocation.invocation();
        invocation_replay::Model {
            content_hash: invocation.content_hash(),
            expires_at: invocation_expires_at(
                invocation,
                OffsetDateTime::now_utc(),
                max_lifetime_secs,
            ),
        }
    }

    /// [`Self::reservation`] for a policy-session invocation, keyed by
    /// invoker and nonce as [`Self::check_and_insert_invoker_nonce`] is.
    pub fn invoker_nonce_reservation(
        invocation: &Invocation,
        max_lifetime_secs: u64,
    ) -> Result<invocation_replay::Model, InvocationReplayError> {
        let nonce = invocation
            .0
            .invocation
            .payload()
            .nonce
            .as_ref()
            .ok_or(InvocationReplayError::MissingNonce)?;
        Ok(invocation_replay::Model {
            content_hash: invoker_nonce_key(&invocation.0.invoker, nonce),
            expires_at: invocation_expires_at(
                invocation,
                OffsetDateTime::now_utc(),
                max_lifetime_secs,
            ),
        })
    }

    /// Record an admitted invocation in the durable replay table.
    ///
    /// TC-409: the parameter type is `&AdmittedInvocation`, not a bare
    /// `Invocation` — the only way to obtain one is `AdmittedInvocation::admit`,
    /// which verifies the invocation's signature and enforces the lifetime cap.
    /// That makes "verified before this durable write" compile-time explicit
    /// instead of a caller obligation. The retained `expires_at` is clamped to
    /// `now + max_lifetime_secs + clock skew` so a row can never outlive the
    /// server's lifetime cap even if the (verified) expiration claims
    /// otherwise.
    pub async fn check_and_insert(
        &self,
        invocation: &AdmittedInvocation,
        max_lifetime_secs: u64,
    ) -> Result<(), InvocationReplayError> {
        let invocation = invocation.invocation();
        let start = Instant::now();
        let now = OffsetDateTime::now_utc();
        let key = invocation.content_hash();
        let expires_at = invocation_expires_at(invocation, now, max_lifetime_secs);
        let result = self.check_and_insert_key(key, expires_at).await;
        crate::prometheus::observe_stage(
            crate::prometheus::InvocationStage::ReplayCheck,
            crate::prometheus::StageOutcome::from(result.is_ok()),
            start.elapsed(),
        );
        result
    }

    /// Record a non-policy-session, strictly read-only invocation. On Postgres
    /// (without a SQLite writer lock), uses adaptive zero-idle coalescing into
    /// one stabilized `UNNEST` `INSERT ... ON CONFLICT (content_hash) DO NOTHING
    /// RETURNING content_hash` so replay rejection stays exact across multiple
    /// stateless CVMs. Non-read invocations and SQLite use [`Self::check_and_insert`].
    pub async fn check_and_insert_read(
        &self,
        invocation: &AdmittedInvocation,
        max_lifetime_secs: u64,
    ) -> Result<(), InvocationReplayError> {
        if self.conn.get_database_backend() != DbBackend::Postgres
            || self.sqlite_writer_lock.is_some()
            || !is_read_only_invocation(invocation.invocation())
        {
            return self.check_and_insert(invocation, max_lifetime_secs).await;
        }
        let inv = invocation.invocation();
        let start = Instant::now();
        let now = OffsetDateTime::now_utc();
        let key = inv.content_hash();
        let expires_at = invocation_expires_at(inv, now, max_lifetime_secs);
        let result = self.enqueue_read_replay(key, expires_at).await;
        crate::prometheus::observe_stage(
            crate::prometheus::InvocationStage::ReplayCheck,
            crate::prometheus::StageOutcome::from(result.is_ok()),
            start.elapsed(),
        );
        result
    }

    async fn enqueue_read_replay(
        &self,
        key: Hash,
        expires_at: OffsetDateTime,
    ) -> Result<(), InvocationReplayError> {
        let sender = {
            let mut state = self.read_batcher.lock();
            if let Some(existing) = state.sender.as_ref().filter(|tx| !tx.is_closed()) {
                existing.clone()
            } else {
                let (tx, rx) = mpsc::channel(READ_REPLAY_CHANNEL_CAPACITY);
                let rx = Arc::new(Mutex::new(rx));
                let active_flushes = Arc::clone(&state.active_flushes);
                for _ in 0..READ_REPLAY_DRAIN_WORKERS {
                    tokio::spawn(run_read_replay_batcher(
                        self.conn.clone(),
                        rx.clone(),
                        active_flushes.clone(),
                        self.read_batch_config,
                    ));
                }
                state.sender = Some(tx.clone());
                tx
            }
        };
        let enqueued = Instant::now();
        let deadline = tokio::time::Instant::from_std(enqueued + READ_REPLAY_SHARED_DEADLINE);
        let (result_tx, result_rx) = oneshot::channel();
        let cmd = ReadReplayCommand {
            key,
            expires_at,
            enqueued,
            deadline,
            result: result_tx,
        };
        // Timeout before enqueue guarantees nothing was sent to Postgres yet.
        match tokio::time::timeout_at(deadline, sender.send(cmd)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(InvocationReplayError::Database),
            Err(_) => {
                return Err(InvocationReplayError::Failed {
                    status: Status::ServiceUnavailable,
                    body: "unavailable_retryable: invocation replay queue saturated".to_owned(),
                });
            }
        }
        // Once queued, the worker may already have sent the INSERT: on timeout
        // report `outcome_unknown` so callers never retry an uncertain reservation
        // as fresh.
        match tokio::time::timeout_at(deadline, result_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(InvocationReplayError::Failed {
                status: Status::InternalServerError,
                body: "outcome_unknown: invocation replay worker dropped".to_owned(),
            }),
            Err(_) => Err(InvocationReplayError::Failed {
                status: Status::InternalServerError,
                body: "outcome_unknown: invocation replay deadline expired".to_owned(),
            }),
        }
    }

    /// Reserve the shared replay identity for policy-session data.  Native KV
    /// and decrypt invocations intentionally use the same invoker+nonce key;
    /// the signed body remains independently verified by the service.
    pub async fn check_and_insert_invoker_nonce(
        &self,
        invocation: &Invocation,
        max_lifetime_secs: u64,
    ) -> Result<(), InvocationReplayError> {
        let nonce = invocation
            .0
            .invocation
            .payload()
            .nonce
            .as_ref()
            .ok_or(InvocationReplayError::MissingNonce)?;
        let key = invoker_nonce_key(&invocation.0.invoker, nonce);
        let now = OffsetDateTime::now_utc();
        self.check_and_insert_key(
            key,
            invocation_expires_at(invocation, now, max_lifetime_secs),
        )
        .await
    }

    async fn check_and_insert_key(
        &self,
        key: Hash,
        expires_at: OffsetDateTime,
    ) -> Result<(), InvocationReplayError> {
        let _writer = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let inserted = invocation_replay::Entity::insert(invocation_replay::ActiveModel {
            content_hash: Set(key),
            expires_at: Set(expires_at),
        })
        .on_conflict(
            OnConflict::column(invocation_replay::Column::ContentHash)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(&self.conn)
        .await
        .map_err(|error| {
            tracing::warn!(
                error_class =
                    tinycloud_core::db_pool::transient_error_class(&error).unwrap_or("database"),
                "invocation replay insert failed"
            );
            replay_insert_failure(&error)
        })?;

        if inserted == 0 {
            crate::prometheus::observe_replay_insert(false);
            Err(InvocationReplayError::Duplicate)
        } else {
            crate::prometheus::observe_replay_insert(true);
            Ok(())
        }
    }

    /// Periodic sweep. Deletes rows that are expired (`expires_at <= now`) and
    /// rows beyond the lifetime cap (`expires_at` past `now + max_lifetime_secs`
    /// plus clock skew plus margin). The second clause reclaims over-cap rows
    /// written before the TC-341 cap shipped (or by a hostile unverified
    /// sender); once the cap is enforced no legitimate row can exceed that
    /// bound, so this is self-healing.
    pub async fn cleanup(
        &self,
        now: OffsetDateTime,
        max_lifetime_secs: u64,
    ) -> Result<u64, InvocationReplayError> {
        let _writer = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        invocation_replay::Entity::delete_many()
            .filter(
                Condition::any()
                    .add(invocation_replay::Column::ExpiresAt.lte(now))
                    .add(
                        invocation_replay::Column::ExpiresAt
                            .gt(over_cap_boundary(now, max_lifetime_secs)),
                    ),
            )
            .exec(&self.conn)
            .await
            .map(|result| result.rows_affected)
            .map_err(|error| {
                tracing::warn!(
                    error_class = tinycloud_core::db_pool::transient_error_class(&error)
                        .unwrap_or("database"),
                    "invocation replay cleanup failed"
                );
                InvocationReplayError::Database
            })
    }
}

async fn run_read_replay_batcher(
    conn: RecoveringConnection,
    receiver: Arc<Mutex<mpsc::Receiver<ReadReplayCommand>>>,
    active_flushes: Arc<AtomicUsize>,
    config: ReadReplayBatchConfig,
) {
    let max_batch = config.max_batch_size.max(1);
    let max_bytes = config.max_batch_bytes.max(REPLAY_ENTRY_BYTES);
    let mut overflow: Option<ReadReplayCommand> = None;
    loop {
        let mut rx = receiver.lock().await;
        let first = match overflow.take() {
            Some(cmd) => cmd,
            None => match rx.recv().await {
                Some(cmd) => cmd,
                None => break,
            },
        };
        let oldest_enqueued = first.enqueued;
        let mut batch_deadline = first.deadline;
        let mut batch_bytes = REPLAY_ENTRY_BYTES;
        let mut batch = vec![first];

        // Drain immediately ready work first up to row and byte caps.
        while batch.len() < max_batch && batch_bytes < max_bytes {
            match rx.try_recv() {
                Ok(cmd) => {
                    if batch_bytes.saturating_add(REPLAY_ENTRY_BYTES) > max_bytes
                        && !batch.is_empty()
                    {
                        overflow = Some(cmd);
                        break;
                    }
                    batch_deadline = batch_deadline.min(cmd.deadline);
                    batch_bytes = batch_bytes.saturating_add(REPLAY_ENTRY_BYTES);
                    batch.push(cmd);
                }
                Err(_) => break,
            }
        }

        // Adaptive zero-idle group commit: flush immediately (0 ms delay) when
        // active_flushes == 0; coalesce burst arrivals only while a flush is in
        // flight, bounded by the oldest request's linger deadline, shared replay
        // deadline, row cap, and byte cap.
        if overflow.is_none()
            && !config.linger.is_zero()
            && active_flushes.load(Ordering::Acquire) > 0
            && batch.len() < max_batch
            && batch_bytes < max_bytes
        {
            let coalesce_deadline =
                tokio::time::Instant::from_std(oldest_enqueued + config.linger).min(batch_deadline);
            while batch.len() < max_batch && batch_bytes < max_bytes {
                match rx.try_recv() {
                    Ok(cmd) => {
                        if batch_bytes.saturating_add(REPLAY_ENTRY_BYTES) > max_bytes
                            && !batch.is_empty()
                        {
                            overflow = Some(cmd);
                            break;
                        }
                        batch_deadline = batch_deadline.min(cmd.deadline);
                        batch_bytes = batch_bytes.saturating_add(REPLAY_ENTRY_BYTES);
                        batch.push(cmd);
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {
                        let wait_until = coalesce_deadline.min(batch_deadline);
                        if tokio::time::Instant::now() >= wait_until {
                            break;
                        }
                        match tokio::time::timeout_at(wait_until, rx.recv()).await {
                            Ok(Some(cmd)) => {
                                if batch_bytes.saturating_add(REPLAY_ENTRY_BYTES) > max_bytes
                                    && !batch.is_empty()
                                {
                                    overflow = Some(cmd);
                                    break;
                                }
                                batch_deadline = batch_deadline.min(cmd.deadline);
                                batch_bytes = batch_bytes.saturating_add(REPLAY_ENTRY_BYTES);
                                batch.push(cmd);
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => break,
                }
            }
        }
        drop(rx);

        // Drop already-cancelled waiters before deduplicating so a dead caller
        // cannot consume a replay row or falsely reject a live retry.
        batch.retain(|cmd| !cmd.result.is_closed());
        if batch.is_empty() {
            continue;
        }
        if tokio::time::Instant::now() >= batch_deadline {
            // Never sent to Postgres yet, so retryable 503 is exact.
            for cmd in batch {
                let _ = cmd.result.send(Err(InvocationReplayError::Failed {
                    status: Status::ServiceUnavailable,
                    body: "unavailable_retryable: invocation replay deadline elapsed before send"
                        .to_owned(),
                }));
            }
            continue;
        }

        active_flushes.fetch_add(1, Ordering::AcqRel);
        let flush_guard = ActiveFlushGuard(&active_flushes);
        let outcome = tokio::time::timeout_at(
            batch_deadline,
            tinycloud_core::sea_orm::sqlx::pool::close_on_cancel(execute_read_replay_batch(
                &conn, &batch,
            )),
        )
        .await;
        drop(flush_guard);
        match outcome {
            Ok(Ok((first_winner, inserted))) => {
                for (index, cmd) in batch.into_iter().enumerate() {
                    if first_winner.get(&cmd.key) == Some(&index) && inserted.contains(&cmd.key) {
                        crate::prometheus::observe_replay_insert(true);
                        let _ = cmd.result.send(Ok(()));
                    } else {
                        crate::prometheus::observe_replay_insert(false);
                        let _ = cmd.result.send(Err(InvocationReplayError::Duplicate));
                    }
                }
            }
            Ok(Err(error)) => {
                tracing::warn!(
                    error_class = tinycloud_core::db_pool::transient_error_class(&error)
                        .unwrap_or("database"),
                    batch_size = batch.len(),
                    "batched invocation replay insert failed"
                );
                // Fail closed: no caller in the failed batch may proceed, and
                // uncertain failures stay `outcome_unknown` (never retried fresh).
                for cmd in batch {
                    let _ = cmd.result.send(Err(replay_insert_failure(&error)));
                }
            }
            Err(_) => {
                tracing::warn!(
                    error_class = "replay_batch_timeout",
                    batch_size = batch.len(),
                    "batched invocation replay insert timed out after send"
                );
                for cmd in batch {
                    let _ = cmd.result.send(Err(InvocationReplayError::Failed {
                        status: Status::InternalServerError,
                        body: "outcome_unknown: invocation replay batch timed out".to_owned(),
                    }));
                }
            }
        }
    }
}

async fn execute_read_replay_batch(
    conn: &RecoveringConnection,
    batch: &[ReadReplayCommand],
) -> Result<(HashMap<Hash, usize>, HashSet<Hash>), DbErr> {
    let mut first_winner: HashMap<Hash, usize> = HashMap::with_capacity(batch.len());
    let mut unique_rows: Vec<(Hash, OffsetDateTime)> = Vec::with_capacity(batch.len());
    for (index, cmd) in batch.iter().enumerate() {
        if let std::collections::hash_map::Entry::Vacant(entry) = first_winner.entry(cmd.key) {
            entry.insert(index);
            unique_rows.push((cmd.key, cmd.expires_at));
        }
    }
    // Sort by PK so concurrent CVMs / batch workers lock unique index entries in one order.
    unique_rows.sort_unstable_by_key(|(key, _)| *key);

    let mut keys = Vec::with_capacity(unique_rows.len());
    let mut expiries = Vec::with_capacity(unique_rows.len());
    for (content_hash, expires_at) in unique_rows {
        keys.push(Value::Bytes(Some(Box::new(Vec::<u8>::from(content_hash)))));
        expiries.push(Value::String(Some(Box::new(
            expires_at
                .to_offset(time::UtcOffset::UTC)
                .format(&Rfc3339)
                .expect("replay expiry formats as RFC3339"),
        ))));
    }

    // Stabilized PostgreSQL UNNEST SQL shape: always 2 bind parameters
    // regardless of batch size. Keeps `synchronous_commit = on`.
    let statement = Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO invocation_replay (content_hash, expires_at) \
         SELECT u.content_hash, u.expires_at \
         FROM UNNEST($1::bytea[], $2::text[]::timestamptz[]) AS u(content_hash, expires_at) \
         ON CONFLICT (content_hash) DO NOTHING \
         RETURNING content_hash",
        [
            Value::Array(ArrayType::Bytes, Some(Box::new(keys))),
            Value::Array(ArrayType::String, Some(Box::new(expiries))),
        ],
    );
    let rows = conn.query_all(statement).await?;
    let mut inserted = HashSet::with_capacity(rows.len());
    for row in rows {
        inserted.insert(row.try_get::<Hash>("", "content_hash")?);
    }
    Ok((first_winner, inserted))
}

fn invoker_nonce_key(invoker: &str, nonce: &str) -> Hash {
    let mut preimage = b"xyz.tinycloud/invocation-replay/v1\0".to_vec();
    preimage.extend_from_slice(invoker.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(nonce.as_bytes());
    hash(&preimage)
}

/// The answer to a failed replay reservation, classified like every other
/// database failure: a transient error is a retryable `503`, a failure after
/// the insert may have been applied is `outcome_unknown`, anything else a
/// plain `500`. The reservation is an INSERT, so only a connection that was
/// never acquired is known not to have applied it.
fn replay_insert_failure(error: &DbErr) -> InvocationReplayError {
    let write_may_have_applied = !matches!(error, DbErr::ConnectionAcquire(_));
    let (status, body) = crate::routes::database_failure(
        tinycloud_core::failure_diagnostic::Service::Other,
        error,
        write_may_have_applied,
        InvocationReplayError::Database.to_string(),
    );
    InvocationReplayError::Failed { status, body }
}

impl From<InvocationReplayError> for (Status, String) {
    fn from(err: InvocationReplayError) -> Self {
        match err {
            InvocationReplayError::Duplicate => (Status::Conflict, err.to_string()),
            InvocationReplayError::Database => (Status::InternalServerError, err.to_string()),
            InvocationReplayError::Failed { status, body } => (status, body),
            InvocationReplayError::MissingNonce => (Status::Unauthorized, err.to_string()),
        }
    }
}

fn invocation_expires_at(
    invocation: &Invocation,
    now: OffsetDateTime,
    max_lifetime_secs: u64,
) -> OffsetDateTime {
    clamp_expires_at(
        invocation.0.invocation.payload().expiration.as_seconds(),
        now,
        max_lifetime_secs,
    )
}

/// Retention deadline for a replay row: the claimed expiration plus clock skew,
/// but never beyond `now + max_lifetime_secs + clock skew` (TC-341). Clamping to
/// the cap *before* adding skew means a hostile or over-long (but verified)
/// expiration cannot pin a durable row further out than the server's lifetime
/// cap. Arithmetic saturates rather than wrapping so a 1e300 expiration cannot
/// overflow.
fn clamp_expires_at(
    claimed_exp_secs: f64,
    now: OffsetDateTime,
    max_lifetime_secs: u64,
) -> OffsetDateTime {
    let max_lifetime = i64::try_from(max_lifetime_secs).unwrap_or(i64::MAX);
    let cap_secs = now.unix_timestamp().saturating_add(max_lifetime);
    let bounded_secs = saturating_seconds(claimed_exp_secs)
        .min(cap_secs)
        .saturating_add(CLOCK_SKEW_SECONDS)
        .min(MAX_UNIX_TIMESTAMP_SECONDS);
    OffsetDateTime::from_unix_timestamp(bounded_secs)
        .unwrap_or(now + Duration::seconds(CLOCK_SKEW_SECONDS))
}

/// Upper bound a legitimate replay row can carry after the lifetime cap ships:
/// `now + max_lifetime_secs + clock skew + margin`. Rows beyond this were
/// written before the cap existed (or by a hostile unverified sender) and are
/// reclaimable. Clamped to the timestamp range so an absurd config cannot
/// overflow the conversion.
fn over_cap_boundary(now: OffsetDateTime, max_lifetime_secs: u64) -> OffsetDateTime {
    let max_lifetime = i64::try_from(max_lifetime_secs).unwrap_or(i64::MAX);
    let boundary_secs = now
        .unix_timestamp()
        .saturating_add(max_lifetime)
        .saturating_add(CLOCK_SKEW_SECONDS)
        .saturating_add(CLEANUP_OVER_CAP_MARGIN_SECONDS)
        .min(MAX_UNIX_TIMESTAMP_SECONDS);
    OffsetDateTime::from_unix_timestamp(boundary_secs)
        .expect("boundary clamped into the supported timestamp range")
}

/// Saturating whole-second truncation of an `exp` claim. Rust's `f64 as i64`
/// saturates at the integer bounds (it does not wrap or panic), so a hostile
/// out-of-range expiration collapses to `i64::MAX`/`i64::MIN` rather than
/// producing a garbage deadline.
fn saturating_seconds(seconds: f64) -> i64 {
    if seconds >= i64::MAX as f64 {
        i64::MAX
    } else if seconds <= i64::MIN as f64 {
        i64::MIN
    } else {
        seconds as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tinycloud_core::hash::hash;
    use tinycloud_core::migrations::Migrator;
    use tinycloud_core::sea_orm::{
        ConnectOptions, Database, DatabaseConnection, EntityTrait, PaginatorTrait,
    };
    use tinycloud_core::sea_orm_migration::MigratorTrait;

    #[test]
    fn replay_reservation_failures_are_classified_like_other_database_failures() {
        use tinycloud_core::sea_orm::error::{ConnAcquireErr, RuntimeErr, SqlxError};
        let answer = |error: &DbErr| <(Status, String)>::from(replay_insert_failure(error));

        // No connection was acquired: nothing was written, retry is safe.
        let (status, body) = answer(&DbErr::ConnectionAcquire(ConnAcquireErr::Timeout));
        assert_eq!(status, Status::ServiceUnavailable);
        assert!(body.starts_with("unavailable_retryable:"), "{body}");

        // A connection that died under the INSERT: it may have landed.
        let lost = DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Io(std::io::Error::from(
            std::io::ErrorKind::TimedOut,
        ))));
        let (status, body) = answer(&lost);
        assert_eq!(status, Status::InternalServerError);
        assert!(body.starts_with("outcome_unknown:"), "{body}");

        // Not a transient failure: still a plain 500 with the stable text.
        let (status, body) = answer(&DbErr::Custom("boom".to_owned()));
        assert_eq!(status, Status::InternalServerError);
        assert_eq!(body, "invocation replay storage unavailable");
    }

    async fn connect_database(url: &str) -> DatabaseConnection {
        let mut options = ConnectOptions::new(url.to_owned());
        options.max_connections(1);
        options.map_sqlx_sqlite_opts(|options| {
            options
                .create_if_missing(true)
                .pragma("journal_mode", "WAL")
                .busy_timeout(std::time::Duration::from_secs(5))
        });
        Database::connect(options).await.unwrap()
    }

    async fn fresh_database() -> DatabaseConnection {
        let db = connect_database("sqlite::memory:").await;
        Migrator::up(&db, None).await.unwrap();
        db
    }

    #[tokio::test]
    async fn replay_insert_cannot_invalidate_a_delegation_write_snapshot() {
        use tinycloud_core::models::{actor, delegation};
        use tinycloud_core::sea_orm::ActiveModelTrait;
        use tinycloud_core::storage::{either::Either, StorageConfig};

        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite:{}?mode=rwc",
            directory.path().join("caps.db").display()
        );
        let connection = Database::connect(crate::sqlite_connect_options(&url))
            .await
            .unwrap();
        let storage =
            crate::storage::file_system::FileSystemConfig::new(directory.path().join("blocks"))
                .open()
                .await
                .unwrap();
        let node = crate::TinyCloud::new(
            connection.into(),
            Either::B(storage),
            tinycloud_core::keys::StaticSecret::new(vec![7u8; 64]).unwrap(),
        )
        .await
        .unwrap();
        // Reuse the production pool configuration and cache constructor without
        // starting the process-global log collector in a parallel unit suite.
        let replay = crate::node_replay_cache(&node);
        let actor_id = "did:key:sqlite-race-fixture";
        actor::ActiveModel {
            id: Set(actor_id.to_owned()),
        }
        .insert(node.connection())
        .await
        .unwrap();
        replay
            .check_and_insert_key(
                hash(b"expired-replay"),
                OffsetDateTime::now_utc() - Duration::seconds(1),
            )
            .await
            .unwrap();

        // Delegation transactions hold this gate while reading authority and
        // then writing graph rows. A replay write between those steps advances
        // SQLite's WAL and makes the older snapshot fail with code 517.
        let gate = node.sqlite_writer_lock().unwrap();
        let writer = gate.lock().await;
        let transaction = node.readable().await.unwrap();
        delegation::Entity::find()
            .count(&transaction)
            .await
            .unwrap();
        let cleanup_replay = replay.clone();
        let mut insertion = tokio::spawn(async move {
            replay
                .check_and_insert_key(
                    hash(b"concurrent-replay"),
                    OffsetDateTime::now_utc() + Duration::seconds(60),
                )
                .await
        });
        let mut cleanup =
            tokio::spawn(
                async move { cleanup_replay.cleanup(OffsetDateTime::now_utc(), 300).await },
            );
        let early =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut insertion).await;
        let early_cleanup =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut cleanup).await;

        delegation::ActiveModel {
            id: Set(hash(b"delegation-write-snapshot")),
            delegator: Set(actor_id.to_owned()),
            delegatee: Set(actor_id.to_owned()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(b"synthetic database race fixture".to_vec()),
            serialization_format: tinycloud_core::sea_orm::ActiveValue::Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&transaction)
        .await
        .expect("concurrent replay must not invalidate the delegation snapshot");
        transaction.commit().await.unwrap();
        assert!(
            early.is_err(),
            "replay insertion must wait for the node's writer gate"
        );
        assert!(
            early_cleanup.is_err(),
            "replay cleanup must wait for the node's writer gate"
        );
        drop(writer);
        insertion.await.unwrap().unwrap();
        assert_eq!(cleanup.await.unwrap().unwrap(), 1);
    }

    #[tokio::test]
    async fn duplicate_survives_new_cache_instance() {
        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("replay.sqlite").display()
        );
        let db = connect_database(&url).await;
        Migrator::up(&db, None).await.unwrap();
        let first_cache = InvocationReplayCache::new(db.clone());
        let key = hash(b"invocation");
        let now = OffsetDateTime::now_utc();

        assert!(first_cache
            .check_and_insert_key(key, now + Duration::seconds(60))
            .await
            .is_ok());
        drop(first_cache);
        db.close().await.unwrap();

        let restarted_cache = InvocationReplayCache::new(connect_database(&url).await);
        assert!(matches!(
            restarted_cache
                .check_and_insert_key(key, now + Duration::seconds(60))
                .await,
            Err(InvocationReplayError::Duplicate)
        ));
    }

    #[tokio::test]
    async fn exactly_one_concurrent_cache_instance_wins() {
        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("concurrent-replay.sqlite").display()
        );
        let first_db = connect_database(&url).await;
        Migrator::up(&first_db, None).await.unwrap();
        let second_db = connect_database(&url).await;
        let first = InvocationReplayCache::new(first_db);
        let second = InvocationReplayCache::new(second_db);
        let key = hash(b"concurrent invocation");
        let expires_at = OffsetDateTime::now_utc() + Duration::seconds(60);

        let (first_result, second_result) = tokio::join!(
            first.check_and_insert_key(key, expires_at),
            second.check_and_insert_key(key, expires_at)
        );

        assert_eq!(
            [first_result.is_ok(), second_result.is_ok()]
                .into_iter()
                .filter(|won| *won)
                .count(),
            1
        );
        assert_eq!(
            [first_result, second_result]
                .into_iter()
                .filter(|result| matches!(result, Err(InvocationReplayError::Duplicate)))
                .count(),
            1
        );
    }

    #[test]
    fn altered_body_cannot_change_invoker_nonce_replay_identity() {
        let first = invoker_nonce_key("did:key:z6MkInvoker", "nonce-405");
        let altered_body = invoker_nonce_key("did:key:z6MkInvoker", "nonce-405");
        assert_eq!(first, altered_body);
        assert_ne!(first, invoker_nonce_key("did:key:z6MkInvoker", "nonce-406"));
        assert_ne!(first, invoker_nonce_key("did:key:z6MkOther", "nonce-405"));
    }

    #[tokio::test]
    async fn cleanup_only_removes_expired_entries() {
        let db = fresh_database().await;
        let cache = InvocationReplayCache::new(db.clone());
        let now = OffsetDateTime::now_utc();
        let expired = hash(b"expired");
        let boundary = hash(b"boundary");
        let active = hash(b"active");

        cache
            .check_and_insert_key(expired, now - Duration::seconds(1))
            .await
            .unwrap();
        cache.check_and_insert_key(boundary, now).await.unwrap();
        cache
            .check_and_insert_key(active, now + Duration::seconds(1))
            .await
            .unwrap();

        assert_eq!(cache.cleanup(now, 300).await.unwrap(), 2);
        assert_eq!(
            invocation_replay::Entity::find().count(&db).await.unwrap(),
            1
        );
        assert!(invocation_replay::Entity::find_by_id(active)
            .one(&db)
            .await
            .unwrap()
            .is_some());
    }

    #[test]
    fn clamp_bounds_far_future_expirations_to_the_lifetime_cap() {
        let now = OffsetDateTime::now_utc();
        let now_secs = now.unix_timestamp();

        // A within-window expiration keeps its own deadline plus clock skew.
        let within = clamp_expires_at((now_secs + 100) as f64, now, 300);
        assert_eq!(within.unix_timestamp(), now_secs + 100 + CLOCK_SKEW_SECONDS);

        // A far-future (hostile) expiration is clamped to now + cap + skew.
        let far = clamp_expires_at(4_102_444_800.0, now, 300);
        assert_eq!(far.unix_timestamp(), now_secs + 300 + CLOCK_SKEW_SECONDS);

        // An out-of-range expiration saturates instead of overflowing.
        let hostile = clamp_expires_at(1e300, now, 300);
        assert_eq!(
            hostile.unix_timestamp(),
            now_secs + 300 + CLOCK_SKEW_SECONDS
        );
    }

    #[tokio::test]
    async fn cleanup_reclaims_over_cap_rows_and_keeps_in_window_rows() {
        let db = fresh_database().await;
        let cache = InvocationReplayCache::new(db.clone());
        let now = OffsetDateTime::now_utc();
        let max_lifetime_secs = 300u64;

        let expired = hash(b"expired");
        let in_window = hash(b"in-window");
        let over_cap = hash(b"over-cap");

        // Expired: reclaimed by the existing clause.
        cache
            .check_and_insert_key(expired, now - Duration::seconds(1))
            .await
            .unwrap();
        // At the clamped retention bound (now + cap + skew), below the sweep
        // boundary — must be retained.
        cache
            .check_and_insert_key(
                in_window,
                now + Duration::seconds(max_lifetime_secs as i64 + CLOCK_SKEW_SECONDS),
            )
            .await
            .unwrap();
        // What an unverified sender could have pinned before the cap shipped.
        cache
            .check_and_insert_key(over_cap, now + Duration::days(3650))
            .await
            .unwrap();

        assert_eq!(cache.cleanup(now, max_lifetime_secs).await.unwrap(), 2);
        assert_eq!(
            invocation_replay::Entity::find().count(&db).await.unwrap(),
            1
        );
        assert!(invocation_replay::Entity::find_by_id(in_window)
            .one(&db)
            .await
            .unwrap()
            .is_some());
        assert!(invocation_replay::Entity::find_by_id(over_cap)
            .one(&db)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn request_check_is_one_statement_with_many_active_rows() {
        let mut db = fresh_database().await;
        let cache = InvocationReplayCache::new(db.clone());
        let expires_at = OffsetDateTime::now_utc() + Duration::hours(1);

        for index in 0..1000 {
            cache
                .check_and_insert_key(hash(format!("active-{index}").as_bytes()), expires_at)
                .await
                .unwrap();
        }

        let statements = Arc::new(AtomicUsize::new(0));
        let statement_counter = Arc::clone(&statements);
        db.set_metric_callback(move |_| {
            statement_counter.fetch_add(1, Ordering::SeqCst);
        });

        InvocationReplayCache::new(db)
            .check_and_insert_key(hash(b"new invocation"), expires_at)
            .await
            .unwrap();

        assert_eq!(statements.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod write_snapshot_tests;

#[cfg(test)]
mod pr3_tests;
