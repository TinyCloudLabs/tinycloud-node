//! Durable audit journal for successful authenticated reads.
//!
//! Read requests must not enter the mutation transaction merely to record that
//! they happened. They authorize and read on ordinary database connections,
//! then wait for this pipeline to commit their immutable invocation record
//! before the response is acknowledged. Concurrent records are drained into
//! batches, with independent batches committed on separate pool connections.
//! Mutations and SQLite audit batches share the same writer lock.
//!
//! A read's record is its invoker's `actor` row, its `invocation` row, which
//! holds the signed request, and one `invoked_abilities` row per normalized
//! capability (TC-3259). KV capabilities are normalized to `<space>/kv` (so a
//! batch read writes one `invoked_abilities` row per
//! `(invocation, <space>/kv, ability)`), while `/sql/*`, `/duckdb/*`, and
//! `Resource::Other` entries stay verbatim. Unlike a mutation's record it has
//! no `parent_delegations` rows: the parents are inside the signed
//! `serialization`, and not writing them stops reads from growing that table,
//! which the permission check searches. The `invoked_abilities` rows stay
//! because they are how a read is found by its space: the TC-2871 space purge
//! seeds a space's invocations from them, and the legacy-artifact inventory
//! attributes databases from them. Legacy read records written before TC-3259
//! retain their parent edges unless pruned by the opt-in retention sweep.

use crate::{
    db_pool::{is_transient_error, transient_error_class, RecoveringConnection},
    encryption::{maybe_decrypt_cow, maybe_encrypt, ColumnEncryption, EncryptionError, RowBinding},
    events::Invocation,
    hash::Hash,
    models::{actor, invocation, invocation_replay, read_audit_event},
    read_audit_partition::{ensure_partition, iso_week_partition_for, ReadAuditStorageMode},
    relationships::invoked_abilities,
    request_telemetry::{self, Metrics, RequestContext, Snapshot},
    types::{Ability, Resource},
};
use flate2::{read::GzDecoder, Compression, GzBuilder};
use sea_orm::{
    error::{RuntimeErr, SqlxError},
    sea_query::{Alias, ArrayType, CommonTableExpression, OnConflict, WithClause},
    ActiveValue::Set,
    ConnectionTrait, DbBackend, DbErr, EntityTrait, Insert, QueryTrait, Statement,
    TransactionTrait, Value,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::sync::{
    atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::sync::{mpsc, oneshot, Mutex};

const CHANNEL_CAPACITY: usize = 1024;
const MAX_BATCH_SIZE: usize = 64;
const MAX_BATCH_BYTES: usize = 1024 * 1024;
const MAX_DECOMPRESSED_SERIALIZATION_BYTES: usize = 16 * 1024 * 1024;

/// Magic prefix identifying a deterministic gzip-compressed
/// `read_audit_event.serialization` payload (applied prior to AES-256-GCM
/// encryption). Starts with `b'T'` (`0x54`), so unencrypted legacy rows cannot
/// collide with column-encryption version bytes (`0x01`/`0x02`).
pub const READ_AUDIT_GZIP_MAGIC: &[u8; 5] = b"TCGZ\x01";

/// Default maximum coalescing window in `Partitioned` read-audit mode when
/// another batch flush is already in flight (`0 ms` delay when idle).
pub const DEFAULT_READ_AUDIT_LINGER: Duration = Duration::from_millis(15);

/// Errors returned when decrypting or decompressing a stored or archived
/// read-audit `serialization` payload.
#[derive(Debug, thiserror::Error)]
pub enum ReadAuditSerializationError {
    #[error(transparent)]
    Decrypt(#[from] EncryptionError),
    #[error("read-audit payload decompression failed: {0}")]
    Decompress(#[from] std::io::Error),
}

/// Compress a serialized read-audit invocation with deterministic gzip
/// (`mtime(0)`, `Compression::fast()`) prior to encryption. Returns `raw`
/// untouched when compression does not shrink it.
pub fn compress_read_audit_serialization(raw: &[u8]) -> Cow<'_, [u8]> {
    let mut encoder = GzBuilder::new().mtime(0).write(
        Vec::from(READ_AUDIT_GZIP_MAGIC.as_slice()),
        Compression::fast(),
    );
    if encoder.write_all(raw).is_err() {
        return Cow::Borrowed(raw);
    }
    match encoder.finish() {
        Ok(encoded) if encoded.len() < raw.len() => Cow::Owned(encoded),
        _ => Cow::Borrowed(raw),
    }
}

/// Decompress a plaintext read-audit `serialization` payload when prefixed with
/// [`READ_AUDIT_GZIP_MAGIC`]; otherwise return legacy uncompressed bytes verbatim.
pub fn decompress_read_audit_serialization(payload: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let Some(gz_body) = payload.strip_prefix(READ_AUDIT_GZIP_MAGIC) else {
        return Ok(payload.to_vec());
    };
    let mut decoder = GzDecoder::new(gz_body).take(MAX_DECOMPRESSED_SERIALIZATION_BYTES as u64 + 1);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    if out.len() > MAX_DECOMPRESSED_SERIALIZATION_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "decompressed read-audit payload exceeds maximum allowed size",
        ));
    }
    Ok(out)
}

/// Decrypt (per stored `serialization_format`) and transparently decompress a
/// stored or archived read-audit `serialization` payload.
pub fn decrypt_read_audit_serialization(
    encryption: Option<&ColumnEncryption>,
    data: &[u8],
    binding: RowBinding<'_>,
    format: i16,
) -> Result<Vec<u8>, ReadAuditSerializationError> {
    let plaintext = maybe_decrypt_cow(encryption, data, binding, format)?;
    Ok(decompress_read_audit_serialization(&plaintext)?)
}

/// What a read's audit stores: the signed request, who sent it, and the
/// capabilities it cites. The parents it cites are in `serialization`; see the
/// module docs for why they get no rows of their own.
#[derive(Debug)]
struct ReadAuditRecord {
    id: Hash,
    invoker: String,
    issued_at: OffsetDateTime,
    serialization: Vec<u8>,
    serialization_format: i16,
    abilities: Vec<(Resource, Ability)>,
    /// The read's invocation-replay row, spent in the same transaction as
    /// its record (R3): a read waits for the SQLite writer once, not twice.
    replay: Option<invocation_replay::Model>,
}

fn normalize_invoked_resource(resource: &Resource) -> Resource {
    match resource {
        Resource::TinyCloud(id) if id.service().as_str() == "kv" => Resource::TinyCloud(
            id.space()
                .clone()
                .to_resource(id.service().clone(), None, None, None),
        ),
        _ => resource.clone(),
    }
}

impl ReadAuditRecord {
    #[cfg(test)]
    fn from_invocation(
        invocation: &Invocation,
        encryption: Option<&ColumnEncryption>,
        replay: Option<invocation_replay::Model>,
    ) -> Self {
        Self::from_invocation_for_mode(
            invocation,
            encryption,
            replay,
            ReadAuditStorageMode::LegacyInvocation,
        )
    }

    fn from_invocation_for_mode(
        invocation: &Invocation,
        encryption: Option<&ColumnEncryption>,
        replay: Option<invocation_replay::Model>,
        mode: ReadAuditStorageMode,
    ) -> Self {
        let id = invocation.content_hash();
        let mut seen_abilities = HashSet::new();
        let abilities = invocation
            .0
            .capabilities
            .iter()
            .filter_map(|capability| {
                let entry = (
                    normalize_invoked_resource(&capability.resource),
                    capability.ability.clone(),
                );
                seen_abilities.insert(entry.clone()).then_some(entry)
            })
            .collect();
        let serialization = match mode {
            ReadAuditStorageMode::LegacyInvocation => maybe_encrypt(
                encryption,
                invocation.serialized_bytes(),
                RowBinding::new("invocation", "serialization", &[&Vec::<u8>::from(id)]),
            ),
            // Defer deterministic gzip compression and encryption to the
            // background batch worker so request threads do zero compression.
            ReadAuditStorageMode::Partitioned => invocation.serialized_bytes().to_vec(),
        };
        Self {
            id,
            invoker: invocation.0.invoker.clone(),
            issued_at: OffsetDateTime::now_utc(),
            serialization,
            serialization_format: if encryption.is_some() { 2 } else { 0 },
            abilities,
            replay,
        }
    }
}

/// Why a read's audit record was not confirmed (TC-1317). The read's data is
/// never returned without a confirmed record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadAuditError {
    /// The record was not confirmed within the read-audit wait bound.
    #[error("read_audit_busy: the read audit is backlogged; retry the request")]
    Busy,
    /// The record's batch failed with a transient database error; nothing
    /// of the read was returned, so a fresh request is safe.
    #[error(
        "unavailable_retryable: read audit storage temporarily unavailable; retry the request"
    )]
    Unavailable,
    /// The record's batch failed otherwise.
    #[error("read audit failed: {0}")]
    Failed(String),
    /// The pipeline is gone.
    #[error("read audit pipeline stopped")]
    Stopped,
}

struct Command {
    record: ReadAuditRecord,
    /// `Ok(false)`: the record's replay row was already spent, so nothing
    /// of it was recorded.
    committed: oneshot::Sender<Result<bool, ReadAuditError>>,
    context: Option<Arc<RequestContext>>,
    enqueued: Instant,
}

struct QueuedCommand {
    command: Command,
    /// When set, compression + encryption run on the background batch worker
    /// rather than the tokio request thread.
    pending_encryption: Option<Option<ColumnEncryption>>,
}

#[derive(Debug)]
struct PipelineStats {
    records: AtomicU64,
    batches: AtomicU64,
    failed_batches: AtomicU64,
    abandoned: AtomicU64,
    busy: AtomicU64,
    /// Batches in flight longer than [`SLOW_BATCH`], and the longest. On
    /// SQLite this includes the wait for the writer lock, not only the commit.
    slow_batches: AtomicU64,
    max_commit_ms: AtomicU64,
    /// When each worker's batch started, in ms since `epoch` plus one;
    /// zero when that worker is idle.
    in_flight_since: Vec<AtomicU64>,
    /// The longest queue wait of the last formed batch's records.
    last_queue_wait_ms: AtomicU64,
    /// The class of the latest failed batch (a fixed string).
    last_failure_class: std::sync::Mutex<&'static str>,
    /// Reads whose pipeline was gone when they queued or waited.
    stopped: AtomicU64,
    /// Batches whose commit did not finish within `batch_timeout_ms`
    /// (TC-2035); also counted in `failed_batches`.
    timed_out_batches: AtomicU64,
    /// The bound on one batch's commit, in ms.
    batch_timeout_ms: AtomicU64,
    storage_mode: AtomicU8,
    linger_ms: AtomicU64,
    active_flushes: AtomicUsize,
    epoch: Instant,
    /// Test-only fault: this pipeline's next batch commit panics.
    #[cfg(test)]
    panic_next_batch: std::sync::atomic::AtomicBool,
    /// Test-only fault: this pipeline's next batch commit never starts.
    #[cfg(test)]
    hang_next_batch: std::sync::atomic::AtomicBool,
    /// Test-only fault: this pipeline's next batch commits, then its result
    /// is never delivered (a lost response).
    #[cfg(test)]
    hang_after_persist: std::sync::atomic::AtomicBool,
}

impl Default for PipelineStats {
    fn default() -> Self {
        Self {
            records: AtomicU64::new(0),
            batches: AtomicU64::new(0),
            failed_batches: AtomicU64::new(0),
            abandoned: AtomicU64::new(0),
            busy: AtomicU64::new(0),
            slow_batches: AtomicU64::new(0),
            max_commit_ms: AtomicU64::new(0),
            in_flight_since: vec![AtomicU64::new(0)],
            last_queue_wait_ms: AtomicU64::new(0),
            last_failure_class: std::sync::Mutex::new("other"),
            stopped: AtomicU64::new(0),
            timed_out_batches: AtomicU64::new(0),
            batch_timeout_ms: AtomicU64::new(BATCH_COMMIT_TIMEOUT.as_millis() as u64),
            storage_mode: AtomicU8::new(0),
            linger_ms: AtomicU64::new(DEFAULT_READ_AUDIT_LINGER.as_millis() as u64),
            active_flushes: AtomicUsize::new(0),
            epoch: Instant::now(),
            #[cfg(test)]
            panic_next_batch: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            hang_next_batch: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            hang_after_persist: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl PipelineStats {
    fn with_workers_and_mode(workers: usize, mode: ReadAuditStorageMode) -> Self {
        let mut stats = Self::default();
        stats.set_storage_mode(mode);
        stats
            .in_flight_since
            .resize_with(workers, || AtomicU64::new(0));
        stats
    }

    fn storage_mode(&self) -> ReadAuditStorageMode {
        match self.storage_mode.load(Ordering::Acquire) {
            1 => ReadAuditStorageMode::Partitioned,
            _ => ReadAuditStorageMode::LegacyInvocation,
        }
    }

    fn set_storage_mode(&self, mode: ReadAuditStorageMode) {
        let raw = match mode {
            ReadAuditStorageMode::LegacyInvocation => 0,
            ReadAuditStorageMode::Partitioned => 1,
        };
        self.storage_mode.store(raw, Ordering::Release);
    }

    fn in_flight_age(&self) -> Duration {
        self.in_flight_since
            .iter()
            .filter_map(|since| match since.load(Ordering::Acquire) {
                0 => None,
                started => Some(
                    self.epoch
                        .elapsed()
                        .saturating_sub(Duration::from_millis(started - 1)),
                ),
            })
            .max()
            .unwrap_or_default()
    }

    fn failure_class(&self) -> &'static str {
        *self
            .last_failure_class
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A point-in-time view of the pipeline: counts and durations only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadAuditHealth {
    /// Records committed.
    pub records: u64,
    /// Batches committed.
    pub batches: u64,
    /// Batches that failed.
    pub failed_batches: u64,
    /// Records skipped because their waiter was gone when the batch formed.
    pub abandoned: u64,
    /// Waits that gave up at the bound.
    pub busy: u64,
    /// Records waiting in the queue.
    pub queue_depth: u64,
    /// How long the oldest currently committing batch has been in flight.
    pub in_flight_batch_age_ms: u64,
    /// The longest queue wait among the records of the last formed batch.
    pub last_queue_wait_ms: u64,
    /// Reads answered `Stopped` because the pipeline was gone.
    pub stopped: u64,
    /// Batches abandoned because their commit did not finish in time; each is
    /// also in `failed_batches`.
    pub timed_out_batches: u64,
    /// The drain is gone: nothing will ever commit a record again.
    pub drain_stopped: bool,
}

/// A batch in flight longer than this (the commit, plus the SQLite writer-lock
/// wait) is reported (TC-1317).
const SLOW_BATCH: Duration = Duration::from_secs(5);
/// The bound on one batch's commit, from connection acquire to its result
/// (TC-2035). An unfinished batch fails retryably and its drain moves on.
/// PostgreSQL discards the poisoned connection; SQLite does not guarantee
/// that a timed-out commit's held connection is poisoned.
///
/// It is below [`DEFAULT_READ_AUDIT_WAIT`], so a read that queued behind the
/// stuck batch is still waiting when the next batch forms, and below
/// [`STALLED_BATCH`], so the stalled-drain warning fires only if this bound
/// itself fails to end a batch (for example a SQLite writer-lock wait, which
/// it does not cover). It is above [`SLOW_BATCH`] and well above a healthy
/// commit, which is one statement.
const BATCH_COMMIT_TIMEOUT: Duration = Duration::from_secs(10);
/// A batch in flight longer than this, or a queue that waited longer than
/// [`STALLED_QUEUE_WAIT`] with no batch completing, is a stalled drain.
const STALLED_BATCH: Duration = Duration::from_secs(30);
const STALLED_QUEUE_WAIT: Duration = Duration::from_secs(10);
/// How often the watchdog looks, and how often each warning may repeat.
const WATCHDOG_TICK: Duration = Duration::from_secs(10);
const WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Default bound on a read's wait for its audit record (TC-1317).
pub const DEFAULT_READ_AUDIT_WAIT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug)]
pub(crate) struct ReadAuditPipeline {
    sender: mpsc::Sender<QueuedCommand>,
    stats: Arc<PipelineStats>,
    wait_ms: Arc<AtomicU64>,
    #[cfg(test)]
    gate: Arc<Mutex<()>>,
}

impl ReadAuditPipeline {
    #[cfg(test)]
    pub(crate) fn start(
        conn: impl Into<RecoveringConnection>,
        writer_lock: Option<Arc<Mutex<()>>>,
        worker_count: usize,
    ) -> Self {
        Self::start_with_mode(
            conn,
            writer_lock,
            worker_count,
            ReadAuditStorageMode::LegacyInvocation,
        )
    }

    pub(crate) fn start_with_mode(
        conn: impl Into<RecoveringConnection>,
        writer_lock: Option<Arc<Mutex<()>>>,
        worker_count: usize,
        mode: ReadAuditStorageMode,
    ) -> Self {
        let conn = conn.into();
        // The shared pool and SQLite's serialized writer must retain one drain.
        let workers = if writer_lock.is_some() || conn.get_database_backend() == DbBackend::Sqlite {
            1
        } else {
            worker_count.max(1)
        };
        let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let queue = Arc::new(Mutex::new(SharedQueue::new(receiver)));
        let stats = Arc::new(PipelineStats::with_workers_and_mode(workers, mode));
        #[cfg(test)]
        let gate = Arc::new(Mutex::new(()));
        for worker in 0..workers {
            tokio::spawn(run_pipeline(
                conn.clone(),
                writer_lock.clone(),
                queue.clone(),
                stats.clone(),
                worker,
                #[cfg(test)]
                gate.clone(),
            ));
        }
        tokio::spawn(run_watchdog(sender.downgrade(), stats.clone()));
        Self {
            sender,
            stats,
            wait_ms: Arc::new(AtomicU64::new(DEFAULT_READ_AUDIT_WAIT.as_millis() as u64)),
            #[cfg(test)]
            gate,
        }
    }

    /// Bound a read's wait for its audit record.
    pub(crate) fn set_wait(&self, wait: Duration) {
        self.wait_ms
            .store(wait.as_millis() as u64, Ordering::Relaxed);
    }

    /// Set the adaptive coalescing cap used only while another batch flush is
    /// already in flight (`0` disables coalescing).
    pub(crate) fn set_linger(&self, linger: Duration) {
        self.stats
            .linger_ms
            .store(linger.as_millis() as u64, Ordering::Release);
    }

    pub(crate) fn set_storage_mode(&self, mode: ReadAuditStorageMode) {
        self.stats.set_storage_mode(mode);
    }

    /// Bound one batch's commit. Tests only: they cannot wait ten seconds.
    #[cfg(test)]
    pub(crate) fn set_batch_timeout(&self, timeout: Duration) {
        self.stats
            .batch_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    /// Hold every batch before it is committed until the guard drops.
    #[cfg(test)]
    pub(crate) async fn hold_drain(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.gate.clone().lock_owned().await
    }

    #[cfg(test)]
    pub(crate) async fn record(
        &self,
        invocation: &Invocation,
        encryption: Option<&ColumnEncryption>,
    ) -> Result<(), ReadAuditError> {
        let mode = self.stats.storage_mode();
        let pending = (mode == ReadAuditStorageMode::Partitioned).then(|| encryption.cloned());
        self.submit_with_encryption(
            ReadAuditRecord::from_invocation_for_mode(invocation, encryption, None, mode),
            pending,
        )
        .await
        .map(|_| ())
    }

    /// Record a read and, in the same transaction, spend its invocation-replay
    /// row if it has one. `Ok(false)`: that row was already spent (a replay),
    /// and nothing was recorded.
    pub(crate) async fn record_with_replay(
        &self,
        invocation: &Invocation,
        encryption: Option<&ColumnEncryption>,
        replay: Option<invocation_replay::Model>,
    ) -> Result<bool, ReadAuditError> {
        let mode = self.stats.storage_mode();
        let pending = (mode == ReadAuditStorageMode::Partitioned).then(|| encryption.cloned());
        self.submit_with_encryption(
            ReadAuditRecord::from_invocation_for_mode(invocation, encryption, replay, mode),
            pending,
        )
        .await
    }

    #[cfg(test)]
    async fn enqueue(&self, record: ReadAuditRecord) -> Result<(), ReadAuditError> {
        self.submit(record).await.map(|_| ())
    }

    #[cfg(test)]
    async fn submit(&self, record: ReadAuditRecord) -> Result<bool, ReadAuditError> {
        self.submit_with_encryption(record, None).await
    }

    /// Queue `record` and wait for its commit, at most the wait bound.
    ///
    /// Giving up drops the receipt. The drain then skips the record if its
    /// batch has not formed yet, and commits it otherwise; either way nothing
    /// is confirmed to a caller whose record is not committed.
    async fn submit_with_encryption(
        &self,
        record: ReadAuditRecord,
        pending_encryption: Option<Option<ColumnEncryption>>,
    ) -> Result<bool, ReadAuditError> {
        let bound = Duration::from_millis(self.wait_ms.load(Ordering::Relaxed));
        crate::request_cancel::set_stage(crate::request_cancel::Stage::ReadAudit);
        let waited = tokio::time::timeout(bound, async {
            let (committed, receipt) = oneshot::channel();
            self.sender
                .send(QueuedCommand {
                    command: Command {
                        record,
                        committed,
                        context: request_telemetry::current(),
                        enqueued: Instant::now(),
                    },
                    pending_encryption,
                })
                .await
                .map_err(|_| ReadAuditError::Stopped)?;
            receipt.await.map_err(|_| ReadAuditError::Stopped)?
        })
        .await;
        crate::request_cancel::set_stage(crate::request_cancel::Stage::Other);
        match waited {
            Ok(Err(ReadAuditError::Stopped)) => {
                self.stats.stopped.fetch_add(1, Ordering::Relaxed);
                Err(ReadAuditError::Stopped)
            }
            Ok(outcome) => outcome,
            Err(_) => {
                self.stats.busy.fetch_add(1, Ordering::Relaxed);
                Err(ReadAuditError::Busy)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> (u64, u64) {
        (
            self.stats.records.load(Ordering::Relaxed),
            self.stats.batches.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn health(&self) -> ReadAuditHealth {
        health(&self.stats, &self.sender)
    }
}

fn health(stats: &PipelineStats, sender: &mpsc::Sender<QueuedCommand>) -> ReadAuditHealth {
    ReadAuditHealth {
        records: stats.records.load(Ordering::Relaxed),
        batches: stats.batches.load(Ordering::Relaxed),
        failed_batches: stats.failed_batches.load(Ordering::Relaxed),
        abandoned: stats.abandoned.load(Ordering::Relaxed),
        busy: stats.busy.load(Ordering::Relaxed),
        queue_depth: (sender.max_capacity() - sender.capacity()) as u64,
        in_flight_batch_age_ms: stats.in_flight_age().as_millis() as u64,
        last_queue_wait_ms: stats.last_queue_wait_ms.load(Ordering::Relaxed),
        stopped: stats.stopped.load(Ordering::Relaxed),
        timed_out_batches: stats.timed_out_batches.load(Ordering::Relaxed),
        drain_stopped: sender.is_closed(),
    }
}

/// What the waiters of a failed batch are told: a transient database error
/// is retryable (nothing of the read was returned), anything else is not.
fn batch_error(error: DbErr) -> ReadAuditError {
    if is_transient_error(&error) {
        ReadAuditError::Unavailable
    } else {
        ReadAuditError::Failed(error.to_string())
    }
}

/// The warnings the watchdog has emitted, and what it last reported.
#[derive(Default)]
struct WatchdogState {
    reported: ReadAuditHealth,
    reported_slow: u64,
    last: [Option<Instant>; 4],
    /// Batches committed, failed or skipped at the last look that moved.
    progress: u64,
    progress_at: Option<Instant>,
}

/// A drain that is stuck cannot report itself, so a separate task watches
/// it (TC-1317). Every warning carries counts and durations only, and each
/// repeats at most once per [`WARNING_INTERVAL`].
async fn run_watchdog(sender: mpsc::WeakSender<QueuedCommand>, stats: Arc<PipelineStats>) {
    let mut state = WatchdogState::default();
    let mut tick = tokio::time::interval(WATCHDOG_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // The pipeline is gone once every sender has been dropped.
        let Some(sender) = sender.upgrade() else {
            return;
        };
        let now = health(&stats, &sender);
        drop(sender);
        watch(&stats, &mut state, now, Instant::now());
    }
}

fn watch(stats: &PipelineStats, state: &mut WatchdogState, now: ReadAuditHealth, at: Instant) {
    let mut due = |kind: usize| {
        let due = state.last[kind].is_none_or(|last| at.duration_since(last) >= WARNING_INTERVAL);
        if due {
            state.last[kind] = Some(at);
        }
        due
    };
    let busy = now.busy - state.reported.busy;
    if busy > 0 && due(0) {
        tracing::warn!(
            error_class = "read_audit_busy",
            count = busy,
            queue_depth = now.queue_depth,
            last_queue_wait_ms = now.last_queue_wait_ms,
            "Read audit wait expired"
        );
        state.reported.busy = now.busy;
    }
    let slow = stats.slow_batches.load(Ordering::Relaxed);
    if slow > state.reported_slow && due(1) {
        tracing::warn!(
            error_class = "read_audit_batch_slow",
            count = slow - state.reported_slow,
            max_commit_ms = stats.max_commit_ms.swap(0, Ordering::Relaxed),
            "Read audit batch slow"
        );
        state.reported_slow = slow;
    }
    let failed = now.failed_batches - state.reported.failed_batches;
    if failed > 0 && due(2) {
        tracing::warn!(
            error_class = stats.failure_class(),
            count = failed,
            "Read audit batch failed"
        );
        state.reported.failed_batches = now.failed_batches;
    }
    // A queue that has not moved since the last look: nothing committed,
    // failed or skipped while records waited.
    let progress = now.batches + now.failed_batches + now.abandoned;
    if progress != state.progress || now.queue_depth == 0 || state.progress_at.is_none() {
        state.progress = progress;
        state.progress_at = Some(at);
    }
    let idle_for = state
        .progress_at
        .map_or(Duration::ZERO, |since| at.duration_since(since));
    let stuck_batch = Duration::from_millis(now.in_flight_batch_age_ms) >= STALLED_BATCH;
    let stuck_queue = now.queue_depth > 0 && idle_for >= STALLED_QUEUE_WAIT;
    // A dead drain: reads fail as `Stopped` and nothing will ever commit.
    let dead = now.drain_stopped || now.stopped > state.reported.stopped;
    if (stuck_batch || stuck_queue || dead) && due(3) {
        tracing::warn!(
            error_class = "read_audit_drain_stalled",
            in_flight_batch_age_ms = now.in_flight_batch_age_ms,
            queue_depth = now.queue_depth,
            queue_idle_ms = idle_for.as_millis() as u64,
            abandoned = now.abandoned,
            drain_stopped = now.drain_stopped,
            stopped = now.stopped,
            "Read audit drain stalled"
        );
        state.reported.stopped = now.stopped;
    }
}

struct ActiveFlushGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveFlushGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn prepare_batch_payloads(batch: &mut [QueuedCommand]) {
    for queued in batch {
        if let Some(encryption) = queued.pending_encryption.take() {
            let compressed =
                compress_read_audit_serialization(&queued.command.record.serialization);
            let id_bytes = Vec::<u8>::from(queued.command.record.id);
            queued.command.record.serialization = maybe_encrypt(
                encryption.as_ref(),
                &compressed,
                RowBinding::new("read_audit_event", "serialization", &[&id_bytes]),
            );
        }
    }
}

/// The queue every drain worker shares. A record that does not fit a batch's
/// byte cap waits here, not in the worker that took it: that worker commits
/// next, while an idle one would hold the queue in `recv` and never see it.
struct SharedQueue {
    receiver: mpsc::Receiver<QueuedCommand>,
    overflow: Option<QueuedCommand>,
}

impl SharedQueue {
    fn new(receiver: mpsc::Receiver<QueuedCommand>) -> Self {
        Self {
            receiver,
            overflow: None,
        }
    }
}

async fn run_pipeline(
    conn: RecoveringConnection,
    writer_lock: Option<Arc<Mutex<()>>>,
    queue: Arc<Mutex<SharedQueue>>,
    stats: Arc<PipelineStats>,
    worker: usize,
    #[cfg(test)] gate: Arc<Mutex<()>>,
) {
    loop {
        // Only batch formation owns the queue mutex; no worker holds it while
        // compressing, waiting for the writer lock, a connection, or its commit.
        let mut queue = queue.lock().await;
        let SharedQueue { receiver, overflow } = &mut *queue;
        let first = match overflow.take() {
            Some(cmd) => cmd,
            None => match receiver.recv().await {
                Some(cmd) => cmd,
                None => break,
            },
        };
        let mut batch_bytes = first.command.record.serialization.len();
        let oldest_enqueued = first.command.enqueued;
        let mut batch = vec![first];

        // Drain immediately ready work first up to row and byte caps.
        while batch.len() < MAX_BATCH_SIZE && batch_bytes < MAX_BATCH_BYTES {
            match receiver.try_recv() {
                Ok(queued) => {
                    let cmd_bytes = queued.command.record.serialization.len();
                    if batch_bytes.saturating_add(cmd_bytes) > MAX_BATCH_BYTES && !batch.is_empty()
                    {
                        *overflow = Some(queued);
                        break;
                    }
                    batch_bytes = batch_bytes.saturating_add(cmd_bytes);
                    batch.push(queued);
                }
                Err(_) => break,
            }
        }

        // Adaptive zero-idle group commit: flush immediately (0 ms delay) when
        // no flush is currently in flight; coalesce burst arrivals only while
        // active_flushes > 0 up to the oldest request's deadline, row, and byte caps.
        let mode = stats.storage_mode();
        let linger_ms = if mode == ReadAuditStorageMode::Partitioned {
            stats.linger_ms.load(Ordering::Acquire)
        } else {
            0
        };
        if overflow.is_none()
            && linger_ms > 0
            && stats.active_flushes.load(Ordering::Acquire) > 0
            && batch.len() < MAX_BATCH_SIZE
            && batch_bytes < MAX_BATCH_BYTES
        {
            let deadline =
                tokio::time::Instant::from_std(oldest_enqueued + Duration::from_millis(linger_ms));
            while batch.len() < MAX_BATCH_SIZE && batch_bytes < MAX_BATCH_BYTES {
                match receiver.try_recv() {
                    Ok(queued) => {
                        let cmd_bytes = queued.command.record.serialization.len();
                        if batch_bytes.saturating_add(cmd_bytes) > MAX_BATCH_BYTES
                            && !batch.is_empty()
                        {
                            *overflow = Some(queued);
                            break;
                        }
                        batch_bytes = batch_bytes.saturating_add(cmd_bytes);
                        batch.push(queued);
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            break;
                        }
                        match tokio::time::timeout_at(deadline, receiver.recv()).await {
                            Ok(Some(queued)) => {
                                let cmd_bytes = queued.command.record.serialization.len();
                                if batch_bytes.saturating_add(cmd_bytes) > MAX_BATCH_BYTES
                                    && !batch.is_empty()
                                {
                                    *overflow = Some(queued);
                                    break;
                                }
                                batch_bytes = batch_bytes.saturating_add(cmd_bytes);
                                batch.push(queued);
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => break,
                }
            }
        }
        drop(queue);
        let formed = Instant::now();
        let queue_wait = batch
            .iter()
            .map(|queued| formed.duration_since(queued.command.enqueued))
            .max()
            .unwrap_or_default();
        stats
            .last_queue_wait_ms
            .store(queue_wait.as_millis() as u64, Ordering::Relaxed);
        // A waiter that is already gone gave up or was cut: its read was not
        // and can never be confirmed, since its receipt is closed for good.
        // Committing its record would only spend drain time on a read nobody
        // received. A waiter that leaves after this point is still committed.
        let before = batch.len();
        batch.retain(|queued| !queued.command.committed.is_closed());
        stats
            .abandoned
            .fetch_add((before - batch.len()) as u64, Ordering::Relaxed);
        if batch.is_empty() {
            continue;
        }

        // Run pre-encryption compression + encryption off the tokio request
        // thread and before acquiring the writer lock or a database connection.
        if batch
            .iter()
            .any(|queued| queued.pending_encryption.is_some())
        {
            batch = match tokio::task::spawn_blocking(move || {
                prepare_batch_payloads(&mut batch);
                batch
            })
            .await
            {
                Ok(prepared) => prepared,
                Err(_) => {
                    stats.failed_batches.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
        }
        let batch: Vec<Command> = batch.into_iter().map(|queued| queued.command).collect();

        // In flight from here, including the SQLite writer-lock wait, so a
        // batch stuck on that lock shows as a stalled drain.
        let started = stats.epoch.elapsed();
        stats.in_flight_since[worker].store(started.as_millis() as u64 + 1, Ordering::Release);
        #[cfg(test)]
        drop(gate.lock().await);
        let _writer = match &writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        stats.active_flushes.fetch_add(1, Ordering::AcqRel);
        let flush_guard = ActiveFlushGuard(&stats.active_flushes);
        commit_batch(&conn, batch, &stats).await;
        drop(flush_guard);
        stats.in_flight_since[worker].store(0, Ordering::Release);
        let took = stats.epoch.elapsed().saturating_sub(started);
        if took >= SLOW_BATCH {
            stats.slow_batches.fetch_add(1, Ordering::Relaxed);
            stats
                .max_commit_ms
                .fetch_max(took.as_millis() as u64, Ordering::Relaxed);
        }
    }
}

/// Charge each waiting request the full physical batch, not a share of a
/// process-wide delta. These totals are non-additive across requests.
/// Queue/writer-lock waits and detached driver rollback cleanup are excluded.
async fn commit_batch(
    conn: &RecoveringConnection,
    batch: Vec<Command>,
    stats: &PipelineStats,
) -> Snapshot {
    let metrics = Arc::new(Metrics::default());
    let persisted = std::panic::AssertUnwindSafe(sqlx_core::request_telemetry::scope(
        metrics.clone(),
        async {
            #[cfg(test)]
            if stats.panic_next_batch.swap(false, Ordering::SeqCst) {
                panic!("injected read-audit batch panic");
            }
            #[cfg(test)]
            if stats.hang_next_batch.swap(false, Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            let persisted = persist_batch_with_mode(conn, &batch, stats.storage_mode()).await;
            #[cfg(test)]
            if stats.hang_after_persist.swap(false, Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            persisted
        },
    ));
    // An unfinished commit fails this batch's waiters retryably and drops
    // the future. PostgreSQL discards a poisoned connection; SQLite does
    // not guarantee that a held transaction's connection is poisoned.
    let limit = Duration::from_millis(stats.batch_timeout_ms.load(Ordering::Relaxed));
    let began = Instant::now();
    // A panic fails this batch's waiters; the drain goes on (TC-1317).
    let result = match tokio::time::timeout(
        limit,
        sqlx_core::pool::close_on_cancel(futures::FutureExt::catch_unwind(persisted)),
    )
    .await
    {
        Ok(Ok(Ok(recorded))) => Ok(recorded),
        Ok(Ok(Err(error))) => {
            let class = transient_error_class(&error).unwrap_or("other");
            *stats
                .last_failure_class
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = class;
            Err(batch_error(error))
        }
        Ok(Err(_)) => {
            *stats
                .last_failure_class
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = "panic";
            Err(ReadAuditError::Failed("read audit batch panicked".into()))
        }
        Err(_) => {
            *stats
                .last_failure_class
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = "read_audit_batch_timeout";
            stats.timed_out_batches.fetch_add(1, Ordering::Relaxed);
            // Counts and durations only: never a key or an identifier.
            tracing::warn!(
                error_class = "read_audit_batch_timeout",
                batch_size = batch.len(),
                elapsed_ms = began.elapsed().as_millis() as u64,
                timeout_ms = limit.as_millis() as u64,
                "Read audit batch timed out"
            );
            Err(ReadAuditError::Unavailable)
        }
    };
    let snapshot = metrics.snapshot();
    // At most 64 commands: scanning prior entries avoids a recipient allocation
    // and deduplicates by context identity, never by account or request UUID.
    for (index, command) in batch.iter().enumerate() {
        if let Some(context) = &command.context {
            if !batch[..index].iter().any(|previous| {
                previous
                    .context
                    .as_ref()
                    .is_some_and(|previous| Arc::ptr_eq(previous, context))
            }) {
                context.metrics().accumulate(snapshot);
            }
        }
    }
    match result {
        Ok(recorded) => {
            stats.records.fetch_add(
                recorded.iter().filter(|recorded| **recorded).count() as u64,
                Ordering::Relaxed,
            );
            stats.batches.fetch_add(1, Ordering::Relaxed);
            for (command, recorded) in batch.into_iter().zip(recorded) {
                let _ = command.committed.send(Ok(recorded));
            }
        }
        Err(error) => {
            stats.failed_batches.fetch_add(1, Ordering::Relaxed);
            for command in batch {
                let _ = command.committed.send(Err(error.clone()));
            }
        }
    }
    snapshot
}

/// Dispatch batch persistence by configured [`ReadAuditStorageMode`].
async fn persist_batch_with_mode(
    conn: &RecoveringConnection,
    batch: &[Command],
    mode: ReadAuditStorageMode,
) -> Result<Vec<bool>, DbErr> {
    match mode {
        ReadAuditStorageMode::LegacyInvocation => persist_batch(conn, batch).await,
        ReadAuditStorageMode::Partitioned => persist_partitioned_batch(conn, batch).await,
    }
}

fn is_missing_partition_error(error: &DbErr) -> bool {
    let (DbErr::Conn(RuntimeErr::SqlxError(SqlxError::Database(db_err)))
    | DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(db_err)))
    | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(db_err)))) = error
    else {
        return false;
    };
    db_err.code().as_deref() == Some("23514")
        && db_err.message().contains("no partition of relation")
}

async fn persist_partitioned_batch(
    conn: &RecoveringConnection,
    batch: &[Command],
) -> Result<Vec<bool>, DbErr> {
    match persist_partitioned_once(conn, batch).await {
        Ok(recorded) => Ok(recorded),
        Err(error)
            if conn.get_database_backend() == DbBackend::Postgres
                && is_missing_partition_error(&error) =>
        {
            let mut weeks = BTreeMap::new();
            for command in batch {
                let window = iso_week_partition_for(command.record.issued_at);
                weeks.entry(window.name.clone()).or_insert(window);
            }
            for window in weeks.into_values() {
                ensure_partition(conn, &window).await?;
            }
            persist_partitioned_once(conn, batch).await
        }
        Err(error) => Err(error),
    }
}

async fn persist_partitioned_once(
    conn: &RecoveringConnection,
    batch: &[Command],
) -> Result<Vec<bool>, DbErr> {
    if batch.iter().any(|command| command.record.replay.is_some()) {
        let tx = conn.begin().await?;
        let recorded = spend_replays(&tx, batch).await?;
        let kept = batch
            .iter()
            .zip(&recorded)
            .filter(|(_, recorded)| **recorded)
            .map(|(command, _)| &command.record);
        if let Some(inserts) = partitioned_inserts_for(kept) {
            persist_partitioned_inserts(&tx, inserts).await?;
        }
        conn.commit_transaction(tx).await?;
        return Ok(recorded);
    }
    let recorded = vec![true; batch.len()];
    if conn.get_database_backend() == DbBackend::Postgres {
        if let Some(statement) =
            postgres_partitioned_unnest_statement(batch.iter().map(|command| &command.record))
        {
            let (result, _) = crate::db_retry::retry_owner(
                "read_audit_batch",
                conn.retry_policy(),
                crate::db_retry::Replay::IdempotentStatement,
                || conn.execute(statement.clone()),
                |error: &DbErr| Some(error),
            )
            .await;
            return result.map(|_| recorded);
        }
        return Ok(recorded);
    }
    let Some(inserts) = partitioned_inserts_for(batch.iter().map(|command| &command.record)) else {
        return Ok(recorded);
    };
    let tx = conn.begin().await?;
    persist_partitioned_inserts(&tx, inserts).await?;
    conn.commit_transaction(tx).await?;
    Ok(recorded)
}

/// Stabilized PostgreSQL `UNNEST` statement shape for `read_audit_event`
/// batches: always 9 bind parameters regardless of batch size.
fn postgres_partitioned_unnest_statement<'a>(
    records: impl IntoIterator<Item = &'a ReadAuditRecord>,
) -> Option<Statement> {
    let mut seen_keys = HashSet::new();
    let mut records: Vec<&ReadAuditRecord> = records
        .into_iter()
        .filter(|record| seen_keys.insert((record.issued_at, record.id)))
        .collect();
    if records.is_empty() {
        return None;
    }
    records.sort_unstable_by_key(|record| (record.issued_at, record.id));

    let mut seen_actors = HashSet::new();
    let mut actor_ids: Vec<&str> = records
        .iter()
        .filter(|record| seen_actors.insert(record.invoker.as_str()))
        .map(|record| record.invoker.as_str())
        .collect();
    actor_ids.sort_unstable();
    let actors_val = Value::Array(
        ArrayType::String,
        Some(Box::new(
            actor_ids
                .into_iter()
                .map(|id| Value::String(Some(Box::new(id.to_owned()))))
                .collect(),
        )),
    );

    let len = records.len();
    let mut issued_at = Vec::with_capacity(len);
    let mut ids = Vec::with_capacity(len);
    let mut invokers = Vec::with_capacity(len);
    let mut spaces = Vec::with_capacity(len);
    let mut has_spaces = Vec::with_capacity(len);
    let mut abilities = Vec::with_capacity(len);
    let mut serializations = Vec::with_capacity(len);
    let mut formats = Vec::with_capacity(len);

    for record in records {
        let mut sorted_abilities: Vec<(&Resource, &Ability)> =
            record.abilities.iter().map(|(r, a)| (r, a)).collect();
        sorted_abilities.sort_unstable();
        let space = single_space_for_abilities(&sorted_abilities);
        let abilities_json = serde_json::Value::Array(
            sorted_abilities
                .into_iter()
                .map(|(resource, ability)| {
                    serde_json::json!({
                        "resource": resource.to_string(),
                        "ability": ability.to_string(),
                    })
                })
                .collect(),
        );
        issued_at.push(Value::String(Some(Box::new(
            record
                .issued_at
                .to_offset(time::UtcOffset::UTC)
                .format(&Rfc3339)
                .expect("audit timestamp formats as RFC3339"),
        ))));
        ids.push(Value::Bytes(Some(Box::new(Vec::<u8>::from(record.id)))));
        invokers.push(Value::String(Some(Box::new(record.invoker.clone()))));
        // `sea-query-binder` expects non-null elements inside `ArrayType::String`,
        // so encode `Option<String>` via an explicit presence flag array.
        match space {
            Some(s) => {
                spaces.push(Value::String(Some(Box::new(s))));
                has_spaces.push(Value::SmallInt(Some(1)));
            }
            None => {
                spaces.push(Value::String(Some(Box::new(String::new()))));
                has_spaces.push(Value::SmallInt(Some(0)));
            }
        }
        abilities.push(Value::String(Some(Box::new(
            serde_json::to_string(&abilities_json).expect("abilities JSON serializes"),
        ))));
        serializations.push(Value::Bytes(Some(Box::new(record.serialization.clone()))));
        formats.push(Value::SmallInt(Some(record.serialization_format)));
    }

    Some(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "WITH read_audit_actor AS ( \
             INSERT INTO actor (id) \
             SELECT DISTINCT u.id \
             FROM UNNEST($1::text[]) AS u(id) \
             ON CONFLICT (id) DO NOTHING \
         ) \
         INSERT INTO read_audit_event ( \
             issued_at, id, invoker, space, abilities, serialization, serialization_format \
         ) \
         SELECT u.issued_at, u.id, u.invoker, \
                CASE WHEN u.has_space = 1 THEN u.space ELSE NULL END, \
                u.abilities, u.serialization, u.serialization_format \
         FROM UNNEST( \
             $2::text[]::timestamptz[], \
             $3::bytea[], \
             $4::text[], \
             $5::text[], \
             $6::smallint[], \
             $7::text[]::jsonb[], \
             $8::bytea[], \
             $9::smallint[] \
         ) AS u(issued_at, id, invoker, space, has_space, abilities, serialization, serialization_format) \
         ON CONFLICT (issued_at, id) DO NOTHING",
        [
            actors_val,
            Value::Array(ArrayType::String, Some(Box::new(issued_at))),
            Value::Array(ArrayType::Bytes, Some(Box::new(ids))),
            Value::Array(ArrayType::String, Some(Box::new(invokers))),
            Value::Array(ArrayType::String, Some(Box::new(spaces))),
            Value::Array(ArrayType::SmallInt, Some(Box::new(has_spaces))),
            Value::Array(ArrayType::String, Some(Box::new(abilities))),
            Value::Array(ArrayType::Bytes, Some(Box::new(serializations))),
            Value::Array(ArrayType::SmallInt, Some(Box::new(formats))),
        ],
    ))
}

struct PartitionedInserts {
    actors: Insert<actor::ActiveModel>,
    events: Insert<read_audit_event::ActiveModel>,
}

fn single_space_for_abilities(abilities: &[(&Resource, &Ability)]) -> Option<String> {
    let mut only_space: Option<&tinycloud_auth::resource::SpaceId> = None;
    for (resource, _) in abilities {
        let space = resource.space()?;
        match only_space {
            None => only_space = Some(space),
            Some(existing) if existing == space => {}
            Some(_) => return None,
        }
    }
    only_space.map(ToString::to_string)
}

fn partitioned_inserts_for<'a>(
    records: impl IntoIterator<Item = &'a ReadAuditRecord>,
) -> Option<PartitionedInserts> {
    let mut seen_keys = HashSet::new();
    let mut records: Vec<&ReadAuditRecord> = records
        .into_iter()
        .filter(|record| seen_keys.insert((record.issued_at, record.id)))
        .collect();
    records.sort_unstable_by_key(|record| (record.issued_at, record.id));

    if records.is_empty() {
        return None;
    }

    let mut seen_actors = HashSet::new();
    let mut actor_ids: Vec<&str> = records
        .iter()
        .filter(|record| seen_actors.insert(record.invoker.as_str()))
        .map(|record| record.invoker.as_str())
        .collect();
    actor_ids.sort_unstable();
    let actors: Vec<actor::ActiveModel> = actor_ids
        .into_iter()
        .map(|id| actor::ActiveModel {
            id: Set(id.to_owned()),
        })
        .collect();
    let actors = actor::Entity::insert_many(actors).on_conflict(
        OnConflict::column(actor::Column::Id)
            .do_nothing()
            .to_owned(),
    );

    let events: Vec<read_audit_event::ActiveModel> = records
        .iter()
        .map(|record| {
            let mut abilities: Vec<(&Resource, &Ability)> =
                record.abilities.iter().map(|(r, a)| (r, a)).collect();
            abilities.sort_unstable();
            let space = single_space_for_abilities(&abilities);
            let abilities_json = serde_json::Value::Array(
                abilities
                    .into_iter()
                    .map(|(resource, ability)| {
                        serde_json::json!({
                            "resource": resource.to_string(),
                            "ability": ability.to_string(),
                        })
                    })
                    .collect(),
            );
            read_audit_event::ActiveModel {
                issued_at: Set(record.issued_at),
                id: Set(record.id),
                invoker: Set(record.invoker.clone()),
                space: Set(space),
                abilities: Set(abilities_json),
                serialization: Set(record.serialization.clone()),
                serialization_format: Set(record.serialization_format),
            }
        })
        .collect();
    let events = read_audit_event::Entity::insert_many(events).on_conflict(
        OnConflict::columns([
            read_audit_event::Column::IssuedAt,
            read_audit_event::Column::Id,
        ])
        .do_nothing()
        .to_owned(),
    );

    Some(PartitionedInserts { actors, events })
}

#[allow(dead_code)]
fn postgres_partitioned_single_statement(inserts: &PartitionedInserts) -> Option<Statement> {
    let mut ctes = WithClause::new();
    ctes.cte(
        CommonTableExpression::new()
            .table_name(Alias::new("read_audit_actor"))
            .query(inserts.actors.as_query().clone())
            .to_owned(),
    );
    let mut statement = inserts.events.as_query().clone();
    statement.with_cte(ctes);
    let statement = DbBackend::Postgres.build(&statement);
    let parameters = statement.values.as_ref().map_or(0, |values| values.0.len());
    (parameters <= usize::from(u16::MAX)).then_some(statement)
}

async fn persist_partitioned_inserts<C: ConnectionTrait>(
    db: &C,
    inserts: PartitionedInserts,
) -> Result<(), DbErr> {
    let PartitionedInserts { actors, events } = inserts;
    ignore_record_not_inserted(actors.exec(db).await)?;
    ignore_record_not_inserted(events.exec(db).await)?;
    Ok(())
}

/// Which of `batch`'s commands were recorded, in order: `false` for one whose
/// replay row was already spent.
async fn persist_batch(conn: &RecoveringConnection, batch: &[Command]) -> Result<Vec<bool>, DbErr> {
    if batch.iter().any(|command| command.record.replay.is_some()) {
        // The replay rows and the records of the reads that spent them
        // commit together, so a failed batch spends no replay row.
        let tx = conn.begin().await?;
        let recorded = spend_replays(&tx, batch).await?;
        let kept = batch
            .iter()
            .zip(&recorded)
            .filter(|(_, recorded)| **recorded)
            .map(|(command, _)| &command.record);
        if let Some(inserts) = audit_inserts_for(kept) {
            persist_inserts(&tx, inserts).await?;
        }
        conn.commit_transaction(tx).await?;
        return Ok(recorded);
    }
    let recorded = vec![true; batch.len()];
    let Some(inserts) = audit_inserts(batch) else {
        return Ok(recorded);
    };
    if conn.get_database_backend() == DbBackend::Postgres {
        if let Some(statement) = postgres_single_statement(&inserts) {
            // Every INSERT in the statement is `ON CONFLICT DO NOTHING` on
            // keys fixed by the batch, and the readers wait only for "the
            // rows exist", so running it again after a lost connection is a
            // no-op if the first run committed (TC-951).
            let (result, _) = crate::db_retry::retry_owner(
                "read_audit_batch",
                conn.retry_policy(),
                crate::db_retry::Replay::IdempotentStatement,
                || conn.execute(statement.clone()),
                |error: &DbErr| Some(error),
            )
            .await;
            return result.map(|_| recorded);
        }
    }
    let tx = conn.begin().await?;
    persist_inserts(&tx, inserts).await?;
    conn.commit_transaction(tx).await?;
    Ok(recorded)
}

/// Spend the replay rows of `batch` in one statement, as the route's
/// `check_and_insert` would one at a time: whichever command of a key comes
/// first in the batch spends it, and a key already in the table is a replay.
/// Which commands may be recorded, in order; a command without a replay row
/// always may.
async fn spend_replays<C: ConnectionTrait>(db: &C, batch: &[Command]) -> Result<Vec<bool>, DbErr> {
    let mut first: HashMap<Hash, usize> = HashMap::new();
    let mut rows = Vec::new();
    for (index, command) in batch.iter().enumerate() {
        if let Some(replay) = &command.record.replay {
            if let std::collections::hash_map::Entry::Vacant(entry) =
                first.entry(replay.content_hash)
            {
                entry.insert(index);
                rows.push(replay.clone());
            }
        }
    }
    // Key order, so concurrent writers lock rows in one order.
    rows.sort_unstable_by_key(|row| row.content_hash);
    let mut statement = invocation_replay::Entity::insert_many(
        rows.into_iter()
            .map(invocation_replay::ActiveModel::from)
            .collect::<Vec<_>>(),
    )
    .on_conflict(
        OnConflict::column(invocation_replay::Column::ContentHash)
            .do_nothing()
            .to_owned(),
    )
    .into_query();
    statement.returning_col(invocation_replay::Column::ContentHash);
    let statement = db.get_database_backend().build(&statement);
    let mut spent = HashSet::new();
    for row in db.query_all(statement).await? {
        spent.insert(row.try_get::<Hash>("", "content_hash")?);
    }
    Ok(batch
        .iter()
        .enumerate()
        .map(|(index, command)| match &command.record.replay {
            None => true,
            Some(replay) => {
                first.get(&replay.content_hash) == Some(&index)
                    && spent.contains(&replay.content_hash)
            }
        })
        .collect())
}

/// PostgreSQL commits the batch's INSERTs as one statement instead of
/// `BEGIN`, one statement per table and `COMMIT`. The INSERTs are exactly
/// those `persist_inserts` runs, with the same rows and `ON CONFLICT DO
/// NOTHING` targets, as data-modifying CTEs of the invocation INSERT. One
/// statement is atomic on its own, and PostgreSQL checks the foreign keys
/// between these tables (invocation to actor, invoked ability to invocation)
/// at the end of the statement, so rows inserted by a sibling CTE satisfy
/// them. PostgreSQL does not define the order in which the CTEs run, so their
/// rows may be locked in a different order than the transaction's; only two
/// writers of the same invocation id could notice, and the invocation replay
/// guard admits an invocation once.
///
/// `None` when the combined statement would bind more than the 65,535
/// parameters PostgreSQL's protocol allows (a read can cite any number of
/// capabilities); `persist_batch` then takes the transactional path.
fn postgres_single_statement(inserts: &AuditInserts) -> Option<Statement> {
    let mut ctes = WithClause::new();
    ctes.cte(
        CommonTableExpression::new()
            .table_name(Alias::new("read_audit_actor"))
            .query(inserts.actors.as_query().clone())
            .to_owned(),
    );
    if let Some(abilities) = &inserts.abilities {
        ctes.cte(
            CommonTableExpression::new()
                .table_name(Alias::new("read_audit_invoked_abilities"))
                .query(abilities.as_query().clone())
                .to_owned(),
        );
    }
    let mut statement = inserts.invocations.as_query().clone();
    statement.with_cte(ctes);
    let statement = DbBackend::Postgres.build(&statement);
    let parameters = statement.values.as_ref().map_or(0, |values| values.0.len());
    (parameters <= usize::from(u16::MAX)).then_some(statement)
}

/// The INSERTs that persist one drained batch: one `insert_many` per table.
///
/// Every VALUES list is deduplicated by its `ON CONFLICT` target before it is
/// sent. This is mandatory once rows are batched: some backends (notably
/// Postgres) reject a single `INSERT ... ON CONFLICT` whose VALUES contain the
/// same conflict key twice, and a saturated batch can legitimately carry a
/// repeated invoker (many reads by one principal) or even a repeated
/// invocation (identical concurrent reads share a content hash).
///
/// The inserts stay conflict-idempotent, carry each record's
/// already-encrypted `serialization` bytes verbatim, and re-persisting a
/// batch is a no-op.
struct AuditInserts {
    actors: Insert<actor::ActiveModel>,
    invocations: Insert<invocation::ActiveModel>,
    abilities: Option<Insert<invoked_abilities::ActiveModel>>,
}

/// `None` for a batch with no records.
fn audit_inserts(batch: &[Command]) -> Option<AuditInserts> {
    audit_inserts_for(batch.iter().map(|command| &command.record))
}

fn audit_inserts_for<'a>(
    records: impl IntoIterator<Item = &'a ReadAuditRecord>,
) -> Option<AuditInserts> {
    // Collapse repeated invocations (identical concurrent reads hash to the
    // same id) to their first occurrence so every downstream VALUES list is
    // duplicate-free at the invocation level.
    let mut seen_invocations = HashSet::new();
    let mut records: Vec<&ReadAuditRecord> = records
        .into_iter()
        .filter(|record| seen_invocations.insert(record.id))
        .collect();
    records.sort_unstable_by_key(|record| record.id);

    if records.is_empty() {
        return None;
    }

    // 1. Actors — one row per distinct invoker.
    let mut seen_actors = HashSet::new();
    let mut actor_ids: Vec<&str> = records
        .iter()
        .filter(|record| seen_actors.insert(record.invoker.as_str()))
        .map(|record| record.invoker.as_str())
        .collect();
    actor_ids.sort_unstable();
    let actors: Vec<actor::ActiveModel> = actor_ids
        .into_iter()
        .map(|id| actor::ActiveModel {
            id: Set(id.to_owned()),
        })
        .collect();
    let actors = actor::Entity::insert_many(actors).on_conflict(
        OnConflict::column(actor::Column::Id)
            .do_nothing()
            .to_owned(),
    );

    // 2. Invocations — one row per distinct invocation (records already deduped).
    let invocations: Vec<invocation::ActiveModel> = records
        .iter()
        .map(|record| invocation::ActiveModel {
            id: Set(record.id),
            invoker: Set(record.invoker.clone()),
            issued_at: Set(record.issued_at),
            facts: Set(None),
            serialization: Set(record.serialization.clone()),
            serialization_format: Set(record.serialization_format),
        })
        .collect();
    let invocations = invocation::Entity::insert_many(invocations).on_conflict(
        OnConflict::column(invocation::Column::Id)
            .do_nothing()
            .to_owned(),
    );

    // 3. Invoked abilities — every (invocation, resource, ability) across the
    //    batch, deduplicated by the full primary key.
    let mut seen_abilities = HashSet::new();
    let mut abilities: Vec<(Hash, Resource, Ability)> = records
        .iter()
        .flat_map(|record| {
            let invocation = record.id;
            record
                .abilities
                .iter()
                .map(move |(resource, ability)| (invocation, resource.clone(), ability.clone()))
        })
        .filter(|key| seen_abilities.insert(key.clone()))
        .collect();
    // Every VALUES list follows its conflict-key order regardless of which
    // worker formed it, avoiding inverted lock acquisition across batches.
    abilities.sort_unstable();
    let abilities: Vec<invoked_abilities::ActiveModel> = abilities
        .into_iter()
        .map(
            |(invocation, resource, ability)| invoked_abilities::ActiveModel {
                invocation: Set(invocation),
                resource: Set(resource),
                ability: Set(ability),
            },
        )
        .collect();
    let abilities = (!abilities.is_empty()).then(|| {
        invoked_abilities::Entity::insert_many(abilities).on_conflict(
            OnConflict::columns([
                invoked_abilities::Column::Invocation,
                invoked_abilities::Column::Resource,
                invoked_abilities::Column::Ability,
            ])
            .do_nothing()
            .to_owned(),
        )
    });

    Some(AuditInserts {
        actors,
        invocations,
        abilities,
    })
}

/// Persist a drained batch inside the caller's transaction with one statement
/// per table (SQLite, MySQL, and PostgreSQL past the parameter limit).
async fn persist_inserts<C: ConnectionTrait>(db: &C, inserts: AuditInserts) -> Result<(), DbErr> {
    let AuditInserts {
        actors,
        invocations,
        abilities,
    } = inserts;
    ignore_record_not_inserted(actors.exec(db).await)?;
    ignore_record_not_inserted(invocations.exec(db).await)?;
    if let Some(abilities) = abilities {
        ignore_record_not_inserted(abilities.exec(db).await)?;
    }
    Ok(())
}

fn ignore_record_not_inserted<T>(result: Result<T, DbErr>) -> Result<(), DbErr> {
    match result {
        Ok(_) | Err(DbErr::RecordNotInserted) => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        migrations::Migrator,
        relationships::{invoked_abilities, parent_delegations},
    };
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, PaginatorTrait};
    use sea_orm_migration::MigratorTrait;

    fn record(index: usize) -> ReadAuditRecord {
        ReadAuditRecord {
            id: crate::hash::hash(format!("read-audit-{index}").as_bytes()),
            invoker: "did:key:read-audit-test".to_string(),
            issued_at: OffsetDateTime::now_utc(),
            serialization: format!("serialized-{index}").into_bytes(),
            serialization_format: 0,
            abilities: Vec::new(),
            replay: None,
        }
    }

    async fn database(url: String, max_connections: u32) -> DatabaseConnection {
        let mut options = ConnectOptions::new(url);
        options.max_connections(max_connections);
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        conn
    }

    fn telemetry_context() -> Arc<crate::request_telemetry::RequestContext> {
        crate::request_telemetry::RequestContext::new(
            "12345678-1234-4234-8234-123456789abc".parse().unwrap(),
            Arc::new(crate::telemetry::Pseudonymizer::new(
                &crate::keys::StaticSecret::new(vec![17; 32]).unwrap(),
            )),
        )
    }

    async fn assert_batch_telemetry(fail: bool) {
        let conn = database("sqlite::memory:".to_string(), 1).await;
        if fail {
            conn.execute(Statement::from_string(
                DbBackend::Sqlite,
                "DROP TABLE invocation".to_string(),
            ))
            .await
            .unwrap();
        }
        let first = telemetry_context();
        let second = telemetry_context();
        let unrelated = telemetry_context();
        let mut batch = Vec::new();
        let mut receipts = Vec::new();
        for (index, context) in [first.clone(), second.clone(), first.clone()]
            .into_iter()
            .enumerate()
        {
            let (committed, receipt) = oneshot::channel();
            batch.push(Command {
                record: record(index),
                committed,
                context: Some(context),
                enqueued: Instant::now(),
            });
            receipts.push(receipt);
        }
        let stats = PipelineStats::default();
        // An unrelated ambient request must neither receive SQL nor become a
        // recipient of this explicitly captured batch.
        let physical = crate::request_telemetry::scope(
            unrelated.clone(),
            commit_batch(&RecoveringConnection::new(conn), batch, &stats),
        )
        .await;
        // BEGIN, actor INSERT, invocation INSERT, then COMMIT on success.
        // Failure's detached rollback is deliberately not a request query.
        assert_eq!(physical.query_count, if fail { 3 } else { 4 });
        assert!(physical.query_time_ns > 0);
        assert_eq!(first.snapshot(), physical);
        assert_eq!(second.snapshot(), physical);
        assert_eq!(unrelated.snapshot(), Default::default());
        for mut receipt in receipts {
            // Publication is complete before even a ready receipt is consumed.
            assert_eq!(receipt.try_recv().unwrap().is_err(), fail);
            assert_eq!(first.snapshot(), physical);
            assert_eq!(second.snapshot(), physical);
        }
        assert_eq!(
            stats.records.load(Ordering::Relaxed),
            if fail { 0 } else { 3 }
        );
    }

    #[tokio::test]
    async fn shared_batch_charges_physical_work_once_per_request() {
        assert_batch_telemetry(false).await;
    }

    #[tokio::test]
    async fn failed_batch_charges_physical_work_before_failure_receipt() {
        assert_batch_telemetry(true).await;
    }

    #[tokio::test]
    async fn concurrent_records_group_commit_and_are_durable() {
        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite:{}?mode=rwc",
            directory.path().join("audit.db").display()
        );
        let conn = database(url.clone(), 8).await;
        let pipeline = ReadAuditPipeline::start(conn.clone(), Some(Arc::new(Mutex::new(()))), 1);
        pipeline.set_wait(COMMIT_TEST_WAIT);

        let requests = (0..32)
            .map(|index| {
                let pipeline = pipeline.clone();
                tokio::spawn(async move { pipeline.enqueue(record(index)).await })
            })
            .collect::<Vec<_>>();
        for request in requests {
            request.await.unwrap().unwrap();
        }

        let (records, batches) = pipeline.stats();
        println!("durable read audit: {records} records in {batches} commits");
        assert_eq!(records, 32);
        assert!(
            batches < records,
            "saturated reads should use fewer commits than records"
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 32);

        drop(pipeline);
        drop(conn);
        let reopened = database(url, 1).await;
        assert_eq!(
            invocation::Entity::find().count(&reopened).await.unwrap(),
            32
        );
    }

    #[tokio::test]
    async fn wal_reader_progresses_while_audit_waits_for_writer() {
        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite:{}?mode=rwc",
            directory.path().join("concurrent.db").display()
        );
        let mut options = ConnectOptions::new(url);
        options.max_connections(4).map_sqlx_sqlite_opts(|options| {
            options
                .create_if_missing(true)
                .pragma("journal_mode", "WAL")
        });
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let writer_lock = Arc::new(Mutex::new(()));
        let pipeline = ReadAuditPipeline::start(conn.clone(), Some(writer_lock.clone()), 1);
        pipeline.set_wait(COMMIT_TEST_WAIT);
        let writer = writer_lock.lock().await;

        let audit = tokio::spawn(async move { pipeline.enqueue(record(0)).await });
        tokio::task::yield_now().await;
        assert!(!audit.is_finished());

        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            invocation::Entity::find().count(&conn),
        )
        .await
        .expect("WAL read should not wait for the writer lock")
        .unwrap();

        drop(writer);
        audit.await.unwrap().unwrap();
    }

    fn resource(uri: &str) -> Resource {
        uri.parse().expect("valid resource uri")
    }

    fn ability(uri: &str) -> Ability {
        uri.to_string().try_into().expect("valid ability")
    }

    /// A read citing one capability on a resource named after `seed`.
    fn rich_record(seed: &str, invoker: &str) -> ReadAuditRecord {
        ReadAuditRecord {
            id: crate::hash::hash(seed.as_bytes()),
            invoker: invoker.to_string(),
            issued_at: OffsetDateTime::now_utc(),
            serialization: format!("serialized-{seed}").into_bytes(),
            serialization_format: 0,
            abilities: vec![(
                resource(&format!("tinycloud:did:key:read-audit:files/kv/{seed}")),
                ability("tinycloud.kv/get"),
            )],
            replay: None,
        }
    }

    fn command(record: ReadAuditRecord) -> Command {
        let (committed, _receipt) = oneshot::channel();
        Command {
            record,
            committed,
            context: None,
            enqueued: Instant::now(),
        }
    }

    /// A `parent_delegation.parent` value must reference a real `delegation`
    /// row (enforced FK), so seed one before persisting audit records that cite
    /// it as a parent. Mirrors the delegation module's own test helper.
    async fn insert_parent_delegation(conn: &DatabaseConnection, id: Hash) {
        use crate::models::delegation;
        ignore_record_not_inserted(
            actor::Entity::insert(actor::ActiveModel {
                id: Set("did:key:parent-authority".to_string()),
            })
            .on_conflict(
                OnConflict::column(actor::Column::Id)
                    .do_nothing()
                    .to_owned(),
            )
            .exec(conn)
            .await,
        )
        .unwrap();
        delegation::Entity::insert(delegation::ActiveModel {
            id: Set(id),
            delegator: Set("did:key:parent-authority".to_string()),
            delegatee: Set("did:key:parent-authority".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(id.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        })
        .exec(conn)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn batched_persist_matches_per_record_contents_and_is_idempotent() {
        let conn = database("sqlite::memory:".to_string(), 1).await;
        assert_batched_persist_contents(&conn, persist_batch_boxed).await;
    }

    #[tokio::test]
    async fn read_audit_persists_v2_format_with_bound_ciphertext() {
        use tinycloud_auth::{
            authorization::{make_invocation, InvocationOptions},
            resolver::DID_METHODS,
            ssi::jwk::JWK,
        };

        let jwk = JWK::generate_ed25519().unwrap();
        let did = DID_METHODS.generate(&jwk, "key").unwrap().to_string();
        let verification_method = format!("{did}#{}", did.rsplit(':').next().unwrap());
        let parent = crate::hash::hash(b"audit-parent").to_cid(0x55);
        let signed = make_invocation::<Vec<ucan_capabilities_object::Ability>>(
            vec![],
            &parent,
            &jwk,
            &verification_method,
            (OffsetDateTime::now_utc() + time::Duration::minutes(5)).unix_timestamp() as f64,
            InvocationOptions {
                proof: Some(vec![]),
                ..Default::default()
            },
        )
        .unwrap();
        let plaintext = signed.encode().unwrap().into_bytes();
        let invocation = crate::events::SerializedEvent(
            crate::util::InvocationInfo::try_from(signed).unwrap(),
            plaintext.clone(),
        );
        let id = invocation.content_hash();
        for encrypted in [false, true] {
            let conn = database("sqlite::memory:".to_string(), 1).await;
            let encryption = encrypted.then(|| ColumnEncryption::new([0x42; 32]));
            let record = ReadAuditRecord::from_invocation(&invocation, encryption.as_ref(), None);
            persist_batch_boxed(&conn, &[command(record)])
                .await
                .unwrap();
            let row = invocation::Entity::find_by_id(id)
                .one(&conn)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.serialization_format, if encrypted { 2 } else { 0 });
            if encrypted {
                assert_eq!(row.serialization[0], 2);
                assert_ne!(row.serialization, plaintext);
            } else {
                assert_eq!(row.serialization, plaintext);
            }
            let id_bytes = Vec::<u8>::from(id);
            let pk = [id_bytes.as_slice()];
            let binding = RowBinding::new("invocation", "serialization", &pk);
            assert_eq!(
                crate::encryption::maybe_decrypt(
                    encryption.as_ref(),
                    &row.serialization,
                    binding,
                    row.serialization_format,
                )
                .unwrap(),
                plaintext,
            );
            if encrypted {
                assert!(crate::encryption::maybe_decrypt(
                    None,
                    &row.serialization,
                    binding,
                    row.serialization_format,
                )
                .is_err());
                assert!(crate::encryption::maybe_decrypt(
                    encryption.as_ref(),
                    &row.serialization,
                    RowBinding::new("invocation", "serialization", &[b"other row"]),
                    row.serialization_format,
                )
                .is_err());
                assert!(crate::encryption::maybe_decrypt(
                    encryption.as_ref(),
                    &plaintext,
                    binding,
                    row.serialization_format,
                )
                .is_err());
            }
        }
    }

    /// How a test persists a batch: `persist_batch` (one statement on
    /// PostgreSQL), or the transaction of per-table INSERTs it replaces there.
    type Persist = for<'a> fn(
        &'a DatabaseConnection,
        &'a [Command],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), DbErr>> + Send + 'a>,
    >;

    fn persist_batch_boxed<'a>(
        conn: &'a DatabaseConnection,
        batch: &'a [Command],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), DbErr>> + Send + 'a>> {
        Box::pin(async move {
            let pool = RecoveringConnection::new(conn.clone())
                .with_retry_window(std::time::Duration::from_secs(10));
            persist_batch(&pool, batch).await.map(|_| ())
        })
    }

    fn persist_in_transaction<'a>(
        conn: &'a DatabaseConnection,
        batch: &'a [Command],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), DbErr>> + Send + 'a>> {
        Box::pin(async move {
            let tx = conn.begin().await?;
            if let Some(inserts) = audit_inserts(batch) {
                persist_inserts(&tx, inserts).await?;
            }
            tx.commit().await
        })
    }

    /// `invoked_abilities` and `parent_delegations` rows, in that order.
    async fn derived_rows(conn: &DatabaseConnection) -> (u64, u64) {
        (
            invoked_abilities::Entity::find().count(conn).await.unwrap(),
            parent_delegations::Entity::find()
                .count(conn)
                .await
                .unwrap(),
        )
    }

    /// A batch leaves one actor per invoker, one invocation per read with its
    /// serialization verbatim, one invoked ability per capability and no
    /// parent edges (TC-3259). Persisting it again is a no-op.
    async fn assert_batched_persist_contents(conn: &DatabaseConnection, persist: Persist) {
        let conn = conn.clone();

        // Two reads by one invoker, one by another.
        let alice1 = rich_record("alice-1", "did:key:alice");
        let alice2 = rich_record("alice-2", "did:key:alice");
        let bob = rich_record("bob-1", "did:key:bob");

        let alice1_id = alice1.id;
        let alice2_id = alice2.id;
        let bob_id = bob.id;

        let batch = vec![command(alice1), command(alice2), command(bob)];
        persist(&conn, &batch).await.unwrap();

        // Actors: the duplicate invoker collapses to one row.
        let actors: HashSet<String> = actor::Entity::find()
            .all(&conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert!(actors.contains("did:key:alice"));
        assert!(actors.contains("did:key:bob"));

        // Invocations: three rows; invoker + (already-encrypted) serialization
        // are carried verbatim.
        let invocations = invocation::Entity::find().all(&conn).await.unwrap();
        assert_eq!(invocations.len(), 3);
        let by_id: std::collections::HashMap<Hash, invocation::Model> =
            invocations.into_iter().map(|row| (row.id, row)).collect();
        assert_eq!(by_id[&alice1_id].invoker, "did:key:alice");
        assert_eq!(
            by_id[&alice1_id].serialization,
            b"serialized-alice-1".to_vec()
        );
        assert_eq!(by_id[&alice2_id].invoker, "did:key:alice");
        assert_eq!(by_id[&bob_id].invoker, "did:key:bob");

        // Read audits write their invoked abilities and no parent edges.
        let abilities: HashSet<(Hash, String)> = invoked_abilities::Entity::find()
            .all(&conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.invocation, row.resource.to_string()))
            .collect();
        assert_eq!(
            abilities,
            HashSet::from([
                (
                    alice1_id,
                    "tinycloud:did:key:read-audit:files/kv/alice-1".to_string()
                ),
                (
                    alice2_id,
                    "tinycloud:did:key:read-audit:files/kv/alice-2".to_string()
                ),
                (
                    bob_id,
                    "tinycloud:did:key:read-audit:files/kv/bob-1".to_string()
                ),
            ])
        );
        assert_eq!(derived_rows(&conn).await, (3, 0));

        // Re-persisting the identical batch is a no-op (ON CONFLICT DO NOTHING).
        persist(&conn, &batch).await.unwrap();
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 3);
        assert_eq!(derived_rows(&conn).await, (3, 0));
    }

    async fn audit_rows(
        conn: &DatabaseConnection,
    ) -> (
        Vec<String>,
        Vec<(Hash, String, Vec<u8>)>,
        Vec<(Hash, String, String)>,
        Vec<(Hash, Hash)>,
    ) {
        let mut actors: Vec<String> = actor::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .filter(|id| id != "did:key:parent-authority")
            .collect();
        let mut invocations: Vec<(Hash, String, Vec<u8>)> = invocation::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.id, row.invoker, row.serialization))
            .collect();
        let mut abilities: Vec<(Hash, String, String)> = invoked_abilities::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| {
                (
                    row.invocation,
                    row.resource.to_string(),
                    row.ability.to_string(),
                )
            })
            .collect();
        let mut parents: Vec<(Hash, Hash)> = parent_delegations::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.parent, row.child))
            .collect();
        actors.sort();
        invocations.sort_by(|left, right| left.0.as_ref().cmp(right.0.as_ref()));
        abilities.sort_by(|left, right| {
            (left.0.as_ref(), &left.1, &left.2).cmp(&(right.0.as_ref(), &right.1, &right.2))
        });
        parents.sort_by(|left, right| {
            (left.0.as_ref(), left.1.as_ref()).cmp(&(right.0.as_ref(), right.1.as_ref()))
        });
        (actors, invocations, abilities, parents)
    }

    /// PostgreSQL persists a batch as one statement. The same batch persisted
    /// by the transaction of per-table INSERTs it replaced (in a second,
    /// isolated schema) leaves exactly the same rows, a failing batch leaves
    /// none of its rows on either path, and concurrent reads still group
    /// commit and are durable.
    #[tokio::test]
    async fn postgres_read_audit_batch_is_one_atomic_statement_with_unchanged_rows() {
        use crate::test_support::PostgresTestSchema;
        use std::sync::atomic::AtomicUsize;

        const TEST: &str = "postgres_read_audit_batch_is_one_atomic_statement_with_unchanged_rows";
        let Some(transactional) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        let Some(single) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        // The new actors in this batch exercise invocation -> actor within
        // one statement.
        assert_batched_persist_contents(&transactional.conn, persist_in_transaction).await;
        assert_batched_persist_contents(&single.conn, persist_batch_boxed).await;
        assert_eq!(
            audit_rows(&single.conn).await,
            audit_rows(&transactional.conn).await
        );

        // One statement per batch on PostgreSQL; the transactional path ran
        // one per table (plus BEGIN and COMMIT on the wire).
        let batch = || {
            vec![
                command(rich_record("count-1", "did:key:count")),
                command(rich_record("count-2", "did:key:count")),
            ]
        };
        for (conn, persist, expected) in [
            (&single.conn, persist_batch_boxed as Persist, 1),
            (&transactional.conn, persist_in_transaction as Persist, 3),
        ] {
            let statements = Arc::new(AtomicUsize::new(0));
            let counter = statements.clone();
            let mut counted = conn.clone();
            counted.set_metric_callback(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
            });
            persist(&counted, &batch()).await.unwrap();
            assert_eq!(statements.load(Ordering::SeqCst), expected);
        }
        assert_eq!(
            audit_rows(&single.conn).await,
            audit_rows(&transactional.conn).await
        );

        // A record the schema rejects fails after the record before it went
        // in: the whole batch fails, including its new actor and the other
        // record's rows.
        let rejected = rich_record("doomed-bad", "did:key:doomed");
        let doomed = vec![
            command(rich_record("doomed-ok", "did:key:doomed")),
            command(rich_record("doomed-bad", "did:key:doomed")),
        ];
        for (conn, persist) in [
            (&single.conn, persist_batch_boxed as Persist),
            (&transactional.conn, persist_in_transaction as Persist),
        ] {
            reject_serialization(conn, &rejected).await;
            let before = audit_rows(conn).await;
            let error = persist(conn, &doomed).await.expect_err("the batch fails");
            assert!(error.to_string().contains("check constraint"), "{error}");
            assert_eq!(audit_rows(conn).await, before);
        }

        // The pipeline itself, without a writer lock as on PostgreSQL in
        // production: concurrent reads group commit and are durable.
        let pipeline = ReadAuditPipeline::start(single.conn.clone(), None, 1);
        pipeline.set_wait(COMMIT_TEST_WAIT);
        let before = invocation::Entity::find()
            .count(&single.conn)
            .await
            .unwrap();
        let requests = (0..32)
            .map(|index| {
                let pipeline = pipeline.clone();
                tokio::spawn(async move { pipeline.enqueue(record(index)).await })
            })
            .collect::<Vec<_>>();
        for request in requests {
            request.await.unwrap().unwrap();
        }
        let (records, batches) = pipeline.stats();
        assert_eq!(records, 32);
        assert!(batches < records, "saturated reads share commits");
        assert_eq!(
            invocation::Entity::find()
                .count(&single.conn)
                .await
                .unwrap(),
            before + 32
        );
    }

    #[test]
    fn single_statement_audit_falls_back_past_the_parameter_limit() {
        let single_statement = |seed: &str, abilities: usize| {
            let get = ability("tinycloud.kv/get");
            let record = ReadAuditRecord {
                abilities: (0..abilities)
                    .map(|index| {
                        (
                            resource(&format!("tinycloud:did:key:read-audit:files/kv/{index}")),
                            get.clone(),
                        )
                    })
                    .collect(),
                ..rich_record(seed, "did:key:limit")
            };
            postgres_single_statement(&audit_inserts(&[command(record)]).unwrap())
        };

        // 7 parameters for the actor and invocation, 3 per invoked ability:
        // past 65,535 the batch takes the transactional path instead.
        let fits = (65_535 - 7) / 3;
        assert!(single_statement("at-limit", fits).is_some());
        assert!(single_statement("past-limit", fits + 1).is_none());
    }

    // PostgreSQL regressions for the read-audit pipeline as a whole (TC-951):
    // completeness under saturated, overlapping reads, and atomicity when a
    // batch fails part-way through, on the single statement and the
    // transactional path alike.

    type RowSets = (
        HashSet<String>,
        HashSet<(Hash, String, Vec<u8>)>,
        HashSet<(Hash, String, String)>,
        HashSet<(Hash, Hash)>,
    );

    async fn audit_row_sets(conn: &DatabaseConnection) -> RowSets {
        let (actors, invocations, abilities, parents) = audit_rows(conn).await;
        (
            actors.into_iter().collect(),
            invocations.into_iter().collect(),
            abilities.into_iter().collect(),
            parents.into_iter().collect(),
        )
    }

    /// The rows `reads` must leave, derived from the records alone: every
    /// invoker, one invocation per id, one invoked ability per capability and
    /// no parent edges (TC-3259).
    fn expected_rows(reads: &[ReadAuditRecord]) -> RowSets {
        let mut rows = RowSets::default();
        for read in reads {
            rows.0.insert(read.invoker.clone());
            rows.1
                .insert((read.id, read.invoker.clone(), read.serialization.clone()));
            for (resource, ability) in &read.abilities {
                rows.2
                    .insert((read.id, resource.to_string(), ability.to_string()));
            }
        }
        rows
    }

    fn union(mut left: RowSets, right: RowSets) -> RowSets {
        left.0.extend(right.0);
        left.1.extend(right.1);
        left.2.extend(right.2);
        left.3.extend(right.3);
        left
    }

    fn commands(reads: Vec<ReadAuditRecord>) -> Vec<Command> {
        reads.into_iter().map(command).collect()
    }

    async fn query_i32(conn: &impl ConnectionTrait, sql: &str, values: Vec<sea_orm::Value>) -> i32 {
        conn.query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .await
        .unwrap()
        .expect("one row")
        .try_get_by_index(0)
        .unwrap()
    }

    /// Another pool on `fixture`'s schema. It skips the ping before acquire
    /// like the node's PostgreSQL pool, so a connection the server killed is
    /// only noticed when it is returned.
    async fn schema_pool(
        test: &str,
        fixture: &DatabaseConnection,
        max_connections: u32,
    ) -> DatabaseConnection {
        let url = crate::test_support::postgres_test_url(test).expect("the fixture exists");
        let schema: String = fixture
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_schema()",
            ))
            .await
            .unwrap()
            .expect("one row")
            .try_get_by_index(0)
            .unwrap();
        let mut options = ConnectOptions::new(url);
        options
            .max_connections(max_connections)
            .test_before_acquire(false)
            .sqlx_logging(false)
            .set_schema_search_path(schema);
        Database::connect(options).await.unwrap()
    }

    /// An open transaction on its own connection holding an uncommitted
    /// `actor` row and optionally an uncommitted `invocation`, so an audit
    /// INSERT of the same key waits inside PostgreSQL until it ends.
    struct RowLock {
        tx: sea_orm::DatabaseTransaction,
        pid: i32,
    }

    async fn row_lock(conn: &DatabaseConnection, actor: &str, invocation: Option<Hash>) -> RowLock {
        let tx = conn.begin().await.unwrap();
        let pid = query_i32(&tx, "SELECT pg_backend_pid()", Vec::new()).await;
        actor::Entity::insert(actor::ActiveModel {
            id: Set(actor.to_string()),
        })
        .exec(&tx)
        .await
        .unwrap();
        if let Some(id) = invocation {
            invocation::Entity::insert(invocation::ActiveModel {
                id: Set(id),
                invoker: Set(actor.to_string()),
                issued_at: Set(OffsetDateTime::now_utc()),
                facts: Set(None),
                serialization: Set(b"held by another transaction".to_vec()),
                serialization_format: Set(0),
            })
            .exec(&tx)
            .await
            .unwrap();
        }
        RowLock { tx, pid }
    }

    /// The backend that waits on a lock held by `blocker`. Polls until one
    /// does; the deadline only turns a hang into a failure.
    async fn backend_blocked_by(observer: &DatabaseConnection, blocker: i32) -> i32 {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if let Some(row) = observer
                .query_one(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
                    [blocker.into()],
                ))
                .await
                .unwrap()
            {
                return row.try_get_by_index(0).unwrap();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no backend waits on {blocker}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// The single statement is idempotent, so `persist_batch` retries it
    /// once after its backend is terminated (TC-951); the retry waits on the
    /// same row lock from a new backend. Terminate that one too, so the
    /// batch fails after its one retry.
    async fn terminate_retry(observer: &DatabaseConnection, blocker: i32, first: i32) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let retry: i32 = loop {
            if let Some(row) = observer
                .query_one(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT pid FROM pg_stat_activity \
                     WHERE $1 = ANY(pg_blocking_pids(pid)) AND pid <> $2",
                    [blocker.into(), first.into()],
                ))
                .await
                .unwrap()
            {
                break row.try_get_by_index(0).unwrap();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the audit statement was not retried"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        terminate_backend(observer, retry).await;
    }

    async fn terminate_backend(observer: &DatabaseConnection, pid: i32) {
        let terminated: bool = observer
            .query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT pg_terminate_backend($1)",
                [pid.into()],
            ))
            .await
            .unwrap()
            .expect("one row")
            .try_get_by_index(0)
            .unwrap();
        assert!(terminated, "backend {pid} was not terminated");
    }

    /// A pipeline whose next batch, the gate read alone, waits inside
    /// PostgreSQL on another transaction's uncommitted actor row. Reads
    /// enqueued meanwhile stay in the channel, so once the gate commits the
    /// following batches are exactly consecutive runs of `MAX_BATCH_SIZE`.
    struct Stall {
        lock: RowLock,
        gate: tokio::task::JoinHandle<Result<(), ReadAuditError>>,
    }

    fn gate_read(name: &str) -> ReadAuditRecord {
        rich_record(name, &format!("did:key:{name}"))
    }

    async fn stall(
        pipeline: &ReadAuditPipeline,
        locks: &DatabaseConnection,
        observer: &DatabaseConnection,
        gate: &str,
    ) -> Stall {
        let lock = row_lock(locks, &format!("did:key:{gate}"), None).await;
        let pipeline = pipeline.clone();
        let read = gate_read(gate);
        let gate = tokio::spawn(async move { pipeline.enqueue(read).await });
        backend_blocked_by(observer, lock.pid).await;
        Stall { lock, gate }
    }

    impl Stall {
        /// Rolls the lock back, so the gate read commits.
        async fn release(self) {
            self.lock.tx.rollback().await.unwrap();
            self.gate.await.unwrap().unwrap();
        }
    }

    /// Enqueues `reads` on a stalled pipeline in this order, one task per
    /// read, all waiting at once. Returns each read's receipt.
    async fn enqueue_in_order(
        pipeline: &ReadAuditPipeline,
        reads: Vec<ReadAuditRecord>,
    ) -> Vec<tokio::task::JoinHandle<Result<(), ReadAuditError>>> {
        let queued = || CHANNEL_CAPACITY - pipeline.sender.capacity();
        let already = queued();
        let mut receipts = Vec::new();
        for read in reads {
            let sender = pipeline.clone();
            receipts.push(tokio::spawn(async move { sender.enqueue(read).await }));
            while queued() < already + receipts.len() {
                tokio::task::yield_now().await;
            }
        }
        receipts
    }

    /// One read of the overlap workload, by one of 7 invokers.
    fn overlapping_read(key: usize) -> ReadAuditRecord {
        rich_record(
            &format!("overlap-{key}"),
            &format!("did:key:reader-{}", key % 7),
        )
    }

    /// The read the `index`th request makes. Identical reads hash to one
    /// invocation id: every tenth request repeats the one before it (same
    /// batch), and from the second batch on another tenth repeats the read
    /// made one batch earlier (already committed).
    fn overlap_key(index: usize) -> usize {
        match index % 10 {
            9 => index - 1,
            5 if index >= MAX_BATCH_SIZE => index - MAX_BATCH_SIZE,
            _ => index,
        }
    }

    /// Every read through the real pipeline on PostgreSQL commits exactly the
    /// rows the transactional path commits for the same batches (run in a
    /// second, isolated schema), and every waiting read gets Ok. 200 reads
    /// queue behind a stalled batch, so they commit as exactly 64 + 64 + 64 +
    /// 8 with repeated invokers and invocations inside each batch and across
    /// batches; then 100 more run free, half of them repeating committed
    /// reads.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_read_audit_pipeline_commits_every_overlapping_read_like_the_transaction() {
        use crate::test_support::PostgresTestSchema;

        const TEST: &str =
            "postgres_read_audit_pipeline_commits_every_overlapping_read_like_the_transaction";
        const SATURATED: usize = 200;
        let Some(pipelined) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        let Some(transactional) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        let reads = |indexes: std::ops::Range<usize>| {
            indexes
                .map(|index| overlapping_read(overlap_key(index)))
                .collect::<Vec<_>>()
        };

        let pipeline =
            ReadAuditPipeline::start(schema_pool(TEST, &pipelined.conn, 4).await, None, 1);
        pipeline.set_wait(COMMIT_TEST_WAIT);
        let locks = schema_pool(TEST, &pipelined.conn, 1).await;
        let stalled = stall(&pipeline, &locks, &pipelined.conn, "overlap-gate").await;
        let receipts = enqueue_in_order(&pipeline, reads(0..SATURATED)).await;
        stalled.release().await;
        for receipt in receipts {
            receipt.await.unwrap().unwrap();
        }
        assert_eq!(
            pipeline.stats(),
            (
                1 + SATURATED as u64,
                1 + SATURATED.div_ceil(MAX_BATCH_SIZE) as u64
            )
        );

        let receipts = reads(150..250)
            .into_iter()
            .map(|read| {
                let pipeline = pipeline.clone();
                tokio::spawn(async move { pipeline.enqueue(read).await })
            })
            .collect::<Vec<_>>();
        for receipt in receipts {
            receipt.await.unwrap().unwrap();
        }
        assert_eq!(pipeline.stats().0, 1 + SATURATED as u64 + 100);

        // The transactional path, batch for batch.
        persist_in_transaction(&transactional.conn, &[command(gate_read("overlap-gate"))])
            .await
            .unwrap();
        for start in (0..SATURATED).step_by(MAX_BATCH_SIZE) {
            let batch = commands(reads(start..SATURATED.min(start + MAX_BATCH_SIZE)));
            persist_in_transaction(&transactional.conn, &batch)
                .await
                .unwrap();
        }
        for read in reads(150..250) {
            persist_in_transaction(&transactional.conn, &[command(read)])
                .await
                .unwrap();
        }

        let rows = audit_rows(&pipelined.conn).await;
        assert_eq!(rows, audit_rows(&transactional.conn).await);

        let mut all = vec![gate_read("overlap-gate")];
        all.extend(reads(0..SATURATED));
        all.extend(reads(150..250));
        let expected = expected_rows(&all);
        assert!(
            expected.1.len() < all.len(),
            "the workload repeats invocations"
        );
        assert_eq!(audit_row_sets(&pipelined.conn).await, expected);
    }

    #[derive(Clone, Copy, Debug)]
    enum Failure {
        /// A read in the middle of the batch fails a check constraint (see
        /// `reject_serialization`) once the reads before it went in.
        Rejected,
        /// The writer's backend is terminated while its INSERT of the
        /// batch's last invocation waits on another transaction's
        /// uncommitted row, after the earlier invocations went in.
        Terminated,
    }

    impl Failure {
        fn name(self) -> &'static str {
            match self {
                Failure::Rejected => "rejected",
                Failure::Terminated => "terminated",
            }
        }

        /// Text of the error every waiter must receive.
        fn error(self) -> &'static str {
            match self {
                Failure::Rejected => "check constraint",
                Failure::Terminated => "terminating connection",
            }
        }

        /// What a waiter of the failed batch is told (TC-1317): a terminated
        /// connection is a retryable failure, a constraint is not.
        fn waiter_error(self) -> &'static str {
            match self {
                Failure::Rejected => "check constraint",
                Failure::Terminated => "unavailable_retryable",
            }
        }

        fn held_invocation(self) -> Hash {
            crate::hash::hash(format!("{}-held", self.name()).as_bytes())
        }
    }

    /// The read `Failure::Rejected` fails a batch with.
    fn rejected_read() -> ReadAuditRecord {
        rich_record("rejected-doomed", "did:key:rejected-doomed")
    }

    /// A test-only check constraint on `conn`'s schema that rejects an
    /// invocation row with `record`'s serialization.
    async fn reject_serialization(conn: &DatabaseConnection, record: &ReadAuditRecord) {
        let bytes: String = record
            .serialization
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        conn.execute(Statement::from_string(
            DbBackend::Postgres,
            format!(
                "ALTER TABLE invocation ADD CONSTRAINT read_audit_test_reject \
                 CHECK (serialization <> '\\x{bytes}'::bytea)"
            ),
        ))
        .await
        .unwrap();
    }

    const COMMITTED_READ: &str = "already-committed";

    fn committed_read() -> ReadAuditRecord {
        rich_record(COMMITTED_READ, "did:key:already-committed")
    }

    /// Reads that commit on their own: new invokers, a read repeated within
    /// the batch, and a repeat of `committed_read`.
    fn valid_reads(failure: Failure) -> Vec<ReadAuditRecord> {
        let name = failure.name();
        let read = |seed: &str, invoker: &str| {
            rich_record(
                &format!("{name}-{seed}"),
                &format!("did:key:{name}-{invoker}"),
            )
        };
        vec![
            read("a", "first"),
            committed_read(),
            read("b", "second"),
            read("a", "first"),
        ]
    }

    /// `valid_reads` plus the read that makes the batch fail as `failure`
    /// says: in the middle for `Rejected`, last for `Terminated` (it is
    /// `held_invocation`, whose row the test holds).
    fn doomed_reads(failure: Failure) -> Vec<ReadAuditRecord> {
        let name = failure.name();
        let mut reads = valid_reads(failure);
        match failure {
            Failure::Rejected => reads.insert(2, rejected_read()),
            Failure::Terminated => reads.push(ReadAuditRecord {
                id: failure.held_invocation(),
                ..rich_record("held", &format!("did:key:{name}-second"))
            }),
        }
        reads
    }

    /// A batch that fails part-way commits none of its rows on PostgreSQL,
    /// and every read waiting on it gets the error. The batch carries new
    /// invokers, a read repeated within it and one already committed. It
    /// fails either by a check constraint or by the writer's backend being
    /// terminated while it waits on a row lock after inserting earlier
    /// invocations. The next batch commits, on a fresh connection after the
    /// termination. The single statement is retried once after a
    /// termination (TC-951), so it fails only when the retry's backend is
    /// terminated too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_read_audit_failed_batch_commits_nothing_and_fails_every_waiter() {
        use crate::test_support::PostgresTestSchema;

        const TEST: &str =
            "postgres_read_audit_failed_batch_commits_nothing_and_fails_every_waiter";
        let Some(fixture) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        let conn = &fixture.conn;
        reject_serialization(conn, &rejected_read()).await;
        persist_in_transaction(conn, &[command(committed_read())])
            .await
            .unwrap();
        let pipeline = ReadAuditPipeline::start(
            RecoveringConnection::new(schema_pool(TEST, conn, 4).await)
                .with_retry_window(Duration::from_secs(10)),
            None,
            1,
        );
        pipeline.set_wait(COMMIT_TEST_WAIT);
        let locks = schema_pool(TEST, conn, 2).await;

        for failure in [Failure::Terminated, Failure::Rejected] {
            let gate = format!("gate-{}", failure.name());
            let before = union(
                audit_row_sets(conn).await,
                expected_rows(&[gate_read(&gate)]),
            );
            let stats = pipeline.stats();

            let stalled = stall(&pipeline, &locks, conn, &gate).await;
            let held = match failure {
                Failure::Terminated => Some(
                    row_lock(
                        &locks,
                        "did:key:lock-holder",
                        Some(failure.held_invocation()),
                    )
                    .await,
                ),
                Failure::Rejected => None,
            };
            let reads = doomed_reads(failure);
            let waiters = reads.len();
            let receipts = enqueue_in_order(&pipeline, reads).await;
            stalled.release().await;
            if let Some(held) = &held {
                let writer = backend_blocked_by(conn, held.pid).await;
                terminate_backend(conn, writer).await;
                terminate_retry(conn, held.pid, writer).await;
            }
            let mut failed = 0;
            for receipt in receipts {
                let error = receipt
                    .await
                    .unwrap()
                    .expect_err("a read of a failed batch is not acknowledged");
                assert!(
                    error.to_string().contains(failure.waiter_error()),
                    "{failure:?}: {error}"
                );
                failed += 1;
            }
            assert_eq!(failed, waiters);
            if let Some(held) = held {
                held.tx.rollback().await.unwrap();
            }
            assert_eq!(audit_row_sets(conn).await, before, "{failure:?}");
            assert_eq!(pipeline.stats(), (stats.0 + 1, stats.1 + 1));

            // The next batch commits: the same reads without the one that
            // failed them.
            let receipts = valid_reads(failure)
                .into_iter()
                .map(|read| {
                    let pipeline = pipeline.clone();
                    tokio::spawn(async move { pipeline.enqueue(read).await })
                })
                .collect::<Vec<_>>();
            for receipt in receipts {
                receipt.await.unwrap().unwrap();
            }
            assert_eq!(
                audit_row_sets(conn).await,
                union(before, expected_rows(&valid_reads(failure))),
                "{failure:?}"
            );
        }
    }

    /// The same failing batch through `persist_batch` (one statement) and
    /// through the transaction it replaced, each in its own schema: both
    /// return the same error and leave the same rows as before, whether a
    /// check constraint fails or the backend is terminated mid-write.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_read_audit_failed_batch_fails_alike_on_both_paths() {
        use crate::test_support::PostgresTestSchema;

        const TEST: &str = "postgres_read_audit_failed_batch_fails_alike_on_both_paths";
        let mut outcomes = Vec::new();
        for (persist, retried) in [
            (persist_batch_boxed as Persist, true),
            (persist_in_transaction as Persist, false),
        ] {
            let Some(fixture) = PostgresTestSchema::new(TEST).await else {
                return;
            };
            let conn = &fixture.conn;
            reject_serialization(conn, &rejected_read()).await;
            persist_in_transaction(conn, &[command(committed_read())])
                .await
                .unwrap();
            let writer = schema_pool(TEST, conn, 1).await;
            let locks = schema_pool(TEST, conn, 1).await;

            let mut outcome = Vec::new();
            for failure in [Failure::Rejected, Failure::Terminated] {
                let before = audit_rows(conn).await;
                let held = match failure {
                    Failure::Terminated => Some(
                        row_lock(
                            &locks,
                            "did:key:lock-holder",
                            Some(failure.held_invocation()),
                        )
                        .await,
                    ),
                    Failure::Rejected => None,
                };
                let batch = commands(doomed_reads(failure));
                let writer = writer.clone();
                let persisted = tokio::spawn(async move {
                    persist(&writer, &batch).await.map_err(|e| e.to_string())
                });
                if let Some(held) = &held {
                    let backend = backend_blocked_by(conn, held.pid).await;
                    terminate_backend(conn, backend).await;
                    if retried {
                        terminate_retry(conn, held.pid, backend).await;
                    }
                }
                let error = persisted.await.unwrap().expect_err("the batch fails");
                assert!(error.contains(failure.error()), "{failure:?}: {error}");
                if let Some(held) = held {
                    held.tx.rollback().await.unwrap();
                }
                let after = audit_rows(conn).await;
                assert_eq!(after, before, "{failure:?}");
                outcome.push((failure.name(), error, after));
            }
            outcomes.push(outcome);
        }
        assert_eq!(outcomes[0], outcomes[1]);
    }

    // TC-1317: a bounded wait, abandoned records skipped, and the invariant
    // that no read is confirmed without its committed record.

    const PATIENCE: Duration = Duration::from_secs(10);
    /// Tests of commit semantics, not of the bound: a loaded host must not
    /// turn their waits into `Busy` (TC-1317 review).
    const COMMIT_TEST_WAIT: Duration = Duration::from_secs(600);

    async fn file_pipeline() -> (tempfile::TempDir, DatabaseConnection, ReadAuditPipeline) {
        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite:{}?mode=rwc",
            directory.path().join("bounded.db").display()
        );
        let conn = database(url, 4).await;
        let pipeline = ReadAuditPipeline::start(conn.clone(), Some(Arc::new(Mutex::new(()))), 1);
        (directory, conn, pipeline)
    }

    async fn committed(conn: &DatabaseConnection, index: usize) -> bool {
        invocation::Entity::find_by_id(record(index).id)
            .one(conn)
            .await
            .unwrap()
            .is_some()
    }

    async fn until(mut done: impl FnMut() -> bool) {
        tokio::time::timeout(PATIENCE, async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition must hold in time");
    }

    /// `enqueue`, failing the test rather than hanging if it never returns.
    async fn bounded(pipeline: &ReadAuditPipeline, index: usize) -> Result<(), ReadAuditError> {
        tokio::time::timeout(PATIENCE, pipeline.enqueue(record(index)))
            .await
            .expect("enqueue must return within its bound")
    }

    /// The watchdog reports a drain that stopped moving, once per interval,
    /// and stays quiet while it progresses.
    #[test]
    fn tc1317_the_watchdog_reports_a_stalled_drain_once_per_interval() {
        let stats = PipelineStats::default();
        let mut state = WatchdogState::default();
        let start = Instant::now();
        let waiting = ReadAuditHealth {
            queue_depth: 3,
            ..Default::default()
        };
        let stalled = |state: &WatchdogState| state.last[3];

        watch(&stats, &mut state, waiting, start);
        assert_eq!(stalled(&state), None, "just started waiting");
        watch(&stats, &mut state, waiting, start + STALLED_QUEUE_WAIT);
        assert_eq!(stalled(&state), Some(start + STALLED_QUEUE_WAIT));
        watch(&stats, &mut state, waiting, start + STALLED_QUEUE_WAIT * 2);
        assert_eq!(
            stalled(&state),
            Some(start + STALLED_QUEUE_WAIT),
            "rate-limited"
        );

        // A batch completes: no longer stalled, even with records queued.
        let moved = ReadAuditHealth {
            batches: 1,
            ..waiting
        };
        let later = start + STALLED_QUEUE_WAIT + WARNING_INTERVAL;
        watch(&stats, &mut state, moved, later);
        assert_eq!(stalled(&state), Some(start + STALLED_QUEUE_WAIT));

        // A batch in flight too long is stalled whatever the queue does.
        let hung = ReadAuditHealth {
            batches: 1,
            in_flight_batch_age_ms: STALLED_BATCH.as_millis() as u64,
            ..Default::default()
        };
        watch(&stats, &mut state, hung, later + Duration::from_secs(1));
        assert_eq!(stalled(&state), Some(later + Duration::from_secs(1)));
    }

    /// A drain that is gone answers every read `Stopped`, counts it, and is
    /// reported as a stalled drain until it comes back, which it never does.
    #[tokio::test]
    async fn tc1317_a_dead_drain_is_counted_and_reported() {
        let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        drop(receiver);
        let pipeline = ReadAuditPipeline {
            sender,
            stats: Arc::default(),
            wait_ms: Arc::new(AtomicU64::new(PATIENCE.as_millis() as u64)),
            gate: Arc::default(),
        };
        let stalled = |state: &WatchdogState| state.last[3];
        let mut state = WatchdogState::default();
        let start = Instant::now();

        // Dead before any read: reported on the first look.
        let idle = pipeline.health();
        assert!(idle.drain_stopped);
        assert_eq!(idle.stopped, 0);
        watch(&pipeline.stats, &mut state, idle, start);
        assert_eq!(stalled(&state), Some(start));

        for index in 0..2 {
            assert_eq!(
                bounded(&pipeline, index).await,
                Err(ReadAuditError::Stopped)
            );
        }
        let failing = pipeline.health();
        assert_eq!((failing.stopped, failing.busy), (2, 0));
        watch(&pipeline.stats, &mut state, failing, start + WATCHDOG_TICK);
        assert_eq!(stalled(&state), Some(start), "rate-limited");
        let later = start + WARNING_INTERVAL;
        watch(&pipeline.stats, &mut state, failing, later);
        assert_eq!(stalled(&state), Some(later), "still dead, reported again");
        assert_eq!(state.reported.stopped, 2);
    }

    /// A request's deadline context says the time is going to the read
    /// audit while a read waits for its record, and stops saying so once the
    /// wait ends: a deadline that cuts the wait logs `stage = read_audit`.
    #[tokio::test]
    async fn tc1317_a_read_waiting_on_its_audit_is_in_the_read_audit_stage() {
        use crate::request_cancel::{within, RequestCancel, Stage};

        let (_directory, _conn, pipeline) = file_pipeline().await;
        pipeline.set_wait(COMMIT_TEST_WAIT);
        let context = RequestCancel::new(COMMIT_TEST_WAIT);
        let held = pipeline.hold_drain().await;
        let read = tokio::spawn({
            let (pipeline, context) = (pipeline.clone(), context.clone());
            async move { within(Some(context), pipeline.enqueue(record(0))).await }
        });
        tokio::time::timeout(PATIENCE, async {
            while context.stage() != Stage::ReadAudit {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the waiting read must be in the read-audit stage");
        assert!(!read.is_finished(), "still waiting on the held drain");

        drop(held);
        let outcome = tokio::time::timeout(PATIENCE, read)
            .await
            .expect("released drain commits")
            .unwrap();
        assert_eq!(outcome, Ok(()));
        assert_eq!(context.stage(), Stage::Other);
    }

    #[tokio::test]
    async fn tc1317_a_held_drain_answers_busy_within_the_bound() {
        let (_directory, _conn, pipeline) = file_pipeline().await;
        pipeline.set_wait(Duration::from_millis(200));
        let held = pipeline.hold_drain().await;
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(PATIENCE, pipeline.enqueue(record(0)))
            .await
            .expect("the wait must end at its bound");
        assert_eq!(outcome, Err(ReadAuditError::Busy));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(pipeline.health().busy, 1);
        drop(held);
    }

    /// Records whose waiters were gone when their batch formed are skipped
    /// and counted; a waiter still waiting is always committed.
    #[tokio::test]
    async fn tc1317_abandoned_records_are_skipped_and_the_drain_recovers() {
        let (_directory, conn, pipeline) = file_pipeline().await;
        pipeline.set_wait(Duration::from_millis(100));
        let held = pipeline.hold_drain().await;

        // Record 0 is taken into a batch, which then waits at the gate.
        assert_eq!(bounded(&pipeline, 0).await, Err(ReadAuditError::Busy));
        until(|| pipeline.health().queue_depth == 0).await;
        // Records 1-5 queue behind it, and their waiters give up.
        for index in 1..=5 {
            assert_eq!(bounded(&pipeline, index).await, Err(ReadAuditError::Busy));
        }
        assert_eq!(pipeline.health().queue_depth, 5);

        drop(held);
        until(|| pipeline.health().abandoned == 5).await;
        // The batch formed before its waiter left is committed (harmless:
        // nothing was returned); the abandoned ones never reach the DB.
        until(|| pipeline.health().records == 1).await;
        assert!(committed(&conn, 0).await);
        for index in 1..=5 {
            assert!(!committed(&conn, index).await, "record {index}");
        }

        pipeline.set_wait(DEFAULT_READ_AUDIT_WAIT);
        tokio::time::timeout(PATIENCE, pipeline.enqueue(record(6)))
            .await
            .expect("a recovered drain answers at once")
            .unwrap();
        assert!(committed(&conn, 6).await);
    }

    /// The invariant: whenever `enqueue` confirms, the record is committed,
    /// including when waiters around it are cut at random points.
    #[tokio::test]
    async fn tc1317_no_read_is_confirmed_without_its_committed_record() {
        let (_directory, conn, pipeline) = file_pipeline().await;
        let held = pipeline.hold_drain().await;
        let waiters = (0..48)
            .map(|index| {
                let pipeline = pipeline.clone();
                tokio::spawn(async move {
                    // Every third waiter is cut while it waits.
                    let cut = Duration::from_millis(if index % 3 == 0 { 20 } else { 5_000 });
                    (
                        index,
                        tokio::time::timeout(cut, pipeline.enqueue(record(index))).await,
                    )
                })
            })
            .collect::<Vec<_>>();
        // Every cut waiter has gone before the drain is released.
        let (cut, staying): (Vec<_>, Vec<_>) = waiters
            .into_iter()
            .enumerate()
            .partition(|(index, _)| index % 3 == 0);
        for (_, waiter) in cut {
            let (_, outcome) = waiter.await.unwrap();
            assert!(outcome.is_err(), "a cut waiter is never confirmed");
        }
        drop(held);
        let mut confirmed = 0;
        for (_, waiter) in staying {
            let (index, outcome) = waiter.await.unwrap();
            if matches!(outcome, Ok(Ok(()))) {
                confirmed += 1;
                assert!(
                    committed(&conn, index).await,
                    "confirmed {index} uncommitted"
                );
            }
        }
        assert_eq!(confirmed, 32, "every waiter that stayed was confirmed");
        let health = pipeline.health();
        assert_eq!(
            health.records + health.abandoned,
            48,
            "each record is either committed or counted as abandoned"
        );
    }

    #[tokio::test]
    async fn tc1317_a_transient_batch_failure_is_retryable() {
        assert_eq!(
            batch_error(DbErr::ConnectionAcquire(
                sea_orm::error::ConnAcquireErr::Timeout
            )),
            ReadAuditError::Unavailable
        );
        assert!(matches!(
            batch_error(DbErr::Custom("constraint".into())),
            ReadAuditError::Failed(_)
        ));
    }

    /// A panic while committing one batch fails only that batch's waiters;
    /// the drain keeps serving.
    #[tokio::test]
    async fn tc1317_a_panicking_batch_does_not_stop_the_drain() {
        let (_directory, conn, pipeline) = file_pipeline().await;
        pipeline
            .stats
            .panic_next_batch
            .store(true, Ordering::SeqCst);
        let outcome = tokio::time::timeout(PATIENCE, pipeline.enqueue(record(0)))
            .await
            .expect("the panicking batch's waiter must be answered");
        assert!(
            matches!(outcome, Err(ReadAuditError::Failed(_))),
            "{outcome:?}"
        );
        assert_eq!(pipeline.health().failed_batches, 1);
        tokio::time::timeout(PATIENCE, pipeline.enqueue(record(1)))
            .await
            .expect("the drain survives")
            .unwrap();
        assert!(committed(&conn, 1).await);
    }

    // TC-2035: a commit that never returns must not stop the drain.

    /// A batch whose commit never returns is failed as retryable once the
    /// bound passes, never confirmed, and the next read commits.
    #[tokio::test]
    async fn tc2035_a_commit_that_never_returns_fails_retryably_and_the_drain_moves_on() {
        let (_directory, conn, pipeline) = file_pipeline().await;
        pipeline.set_batch_timeout(Duration::from_millis(200));
        pipeline.stats.hang_next_batch.store(true, Ordering::SeqCst);

        let started = Instant::now();
        let outcome = bounded(&pipeline, 0).await;
        assert_eq!(outcome, Err(ReadAuditError::Unavailable));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "answered at the commit bound, not the read wait"
        );
        assert!(!committed(&conn, 0).await);
        let health = pipeline.health();
        assert_eq!((health.timed_out_batches, health.failed_batches), (1, 1));
        assert_eq!(health.in_flight_batch_age_ms, 0);

        bounded(&pipeline, 1)
            .await
            .expect("a later read in the same pipeline commits");
        assert!(committed(&conn, 1).await);
        assert_eq!(pipeline.health().timed_out_batches, 1);
    }

    /// Records queued behind a batch that hangs are skipped once their
    /// waiters are gone, when the next batch forms after the timeout.
    #[tokio::test]
    async fn tc2035_abandoned_records_behind_a_hung_batch_are_skipped_after_the_timeout() {
        let (_directory, conn, pipeline) = file_pipeline().await;
        pipeline.set_wait(Duration::from_millis(100));
        pipeline.set_batch_timeout(Duration::from_secs(2));
        pipeline.stats.hang_next_batch.store(true, Ordering::SeqCst);

        // Record 0 forms the batch that hangs; its waiter gives up.
        assert_eq!(bounded(&pipeline, 0).await, Err(ReadAuditError::Busy));
        until(|| pipeline.health().queue_depth == 0).await;
        // Records 1-5 queue behind it and their waiters give up too.
        for index in 1..=5 {
            assert_eq!(bounded(&pipeline, index).await, Err(ReadAuditError::Busy));
        }
        assert_eq!(pipeline.health().queue_depth, 5);
        assert_eq!(pipeline.health().abandoned, 0, "the drain is stuck");

        until(|| pipeline.health().abandoned == 5).await;
        assert_eq!(pipeline.health().timed_out_batches, 1);
        for index in 0..=5 {
            assert!(!committed(&conn, index).await, "record {index}");
        }

        pipeline.set_wait(DEFAULT_READ_AUDIT_WAIT);
        bounded(&pipeline, 6).await.expect("the drain recovered");
        assert!(committed(&conn, 6).await);
    }

    /// A blocked connection occupies only its own audit worker: a second
    /// worker commits before the blocked batch fails at its bound.
    #[tokio::test]
    async fn postgres_blocked_audit_worker_does_not_hold_up_another_batch() {
        use crate::test_support::PostgresTestSchema;

        const TEST: &str = "postgres_blocked_audit_worker_does_not_hold_up_another_batch";
        let Some(schema) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        let pipeline = ReadAuditPipeline::start(schema_pool(TEST, &schema.conn, 2).await, None, 2);
        pipeline.set_wait(COMMIT_TEST_WAIT);
        pipeline.set_batch_timeout(Duration::from_secs(3));
        let Stall { lock, gate } =
            stall(&pipeline, &schema.conn, &schema.conn, "blocked-worker").await;

        let healthy = gate_read("independent-worker");
        let healthy_id = healthy.id;
        tokio::time::timeout(PATIENCE, pipeline.enqueue(healthy))
            .await
            .expect("the second worker finishes while the first is blocked")
            .unwrap();
        assert!(!gate.is_finished(), "the blocked batch was not confirmed");
        assert!(invocation::Entity::find_by_id(healthy_id)
            .one(&schema.conn)
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            tokio::time::timeout(PATIENCE, gate).await.unwrap().unwrap(),
            Err(ReadAuditError::Unavailable),
        );
        // The INSERT was sent before the batch timer dropped its future.
        // Closing the poisoned socket is asynchronous: releasing the lock
        // could still let PostgreSQL commit that autocommit statement. Its
        // outcome is unknown, but the failed waiter was never confirmed.
        assert_eq!(
            pipeline.health().records,
            1,
            "only the healthy batch was confirmed"
        );
        assert_eq!(pipeline.health().timed_out_batches, 1);
        lock.tx.rollback().await.unwrap();
    }

    /// A PostgreSQL server that completes every connection's startup and then
    /// never answers, and what it saw of its sockets.
    struct BlackHole {
        port: u16,
        accepted: Arc<AtomicU64>,
        closed: Arc<AtomicU64>,
    }

    async fn black_hole() -> BlackHole {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicU64::new(0));
        let closed = Arc::new(AtomicU64::new(0));
        let (seen_accepted, seen_closed) = (accepted.clone(), closed.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                seen_accepted.fetch_add(1, Ordering::SeqCst);
                let closed = seen_closed.clone();
                tokio::spawn(async move {
                    let mut length = [0u8; 4];
                    if stream.read_exact(&mut length).await.is_ok() {
                        // The startup message, then AuthenticationOk and
                        // ReadyForQuery. Nothing after that is ever answered.
                        let mut startup = vec![0u8; (u32::from_be_bytes(length) as usize) - 4];
                        let _ = stream.read_exact(&mut startup).await;
                        let _ = stream
                            .write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'])
                            .await;
                        let mut sink = [0u8; 4096];
                        while matches!(stream.read(&mut sink).await, Ok(read) if read > 0) {}
                    }
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        BlackHole {
            port,
            accepted,
            closed,
        }
    }

    /// A one-connection pool (so a leaked slot is visible) to `server`, with
    /// that connection already open. The release-ping bound is shortened from
    /// its 5 s default so the test is fast; it is a per-pool option.
    async fn black_hole_pool(server: &BlackHole) -> sea_orm::sqlx::PgPool {
        use sea_orm::sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

        PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .release_ping_timeout(Duration::from_millis(300))
            .test_before_acquire(false)
            .connect_with(
                PgConnectOptions::new()
                    .host("127.0.0.1")
                    .port(server.port)
                    .username("audit")
                    .database("audit")
                    .ssl_mode(PgSslMode::Disable),
            )
            .await
            .expect("the black hole completes the startup")
    }

    /// A connection that never answers fails at the client statement bound,
    /// before the longer batch bound. Its record is not confirmed. The bounded
    /// release ping closes the stalled socket and frees the one-slot pool, so
    /// the following batch can acquire a fresh connection.
    #[tokio::test]
    async fn tc2035_a_stalled_connection_is_closed_and_its_pool_slot_freed() {
        let server = black_hole().await;
        let pool = black_hole_pool(&server).await;
        let conn = sea_orm::SqlxPostgresConnector::from_sqlx_postgres_pool(pool.clone());
        let pipeline = ReadAuditPipeline::start(
            RecoveringConnection::new(conn)
                .with_client_statement_timeout(Duration::from_millis(150), "audit"),
            None,
            1,
        );
        pipeline.set_batch_timeout(Duration::from_secs(10));
        assert_eq!((pool.size(), pool.num_idle()), (1, 1));
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);

        let started = Instant::now();
        assert_eq!(
            bounded(&pipeline, 0).await,
            Err(ReadAuditError::Unavailable)
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "answered at the client statement bound, not the batch bound"
        );
        let health = pipeline.health();
        assert_eq!((health.timed_out_batches, health.failed_batches), (0, 1));
        assert_eq!(pipeline.stats.failure_class(), "statement_timeout");
        // The permit and socket recover once the release ping's bound passes.
        until(|| pool.size() == 0 && server.closed.load(Ordering::SeqCst) == 1).await;
        assert_eq!(pool.num_idle(), 0);

        // A following acquire against the (otherwise healthy) server opens a
        // new connection within the one-connection limit.
        let fresh = tokio::time::timeout(PATIENCE, pool.acquire())
            .await
            .expect("acquire must not hang")
            .expect("the freed slot serves a new connection");
        assert_eq!(pool.size(), 1);
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
        // A provably clean idle connection skips the release ping and stays
        // pooled until a subsequent statement hits the black hole and closes it.
        drop(fresh);
        until(|| pool.size() == 1 && pool.num_idle() == 1).await;
        assert_eq!(server.closed.load(Ordering::SeqCst), 1);

        // The drain went on: the next batch reuses that connection, fails at its
        // statement bound, and closes it as well.
        assert_eq!(
            bounded(&pipeline, 1).await,
            Err(ReadAuditError::Unavailable)
        );
        assert_eq!(pipeline.health().timed_out_batches, 0);
        until(|| pool.size() == 0).await;
        until(|| server.closed.load(Ordering::SeqCst) == 2).await;
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
    }

    /// A batch that did commit but whose result never arrived is failed like
    /// any timed-out batch (its read got no data), and the client's retry of
    /// the same record leaves exactly the rows a single commit would: no
    /// duplicates, no gaps. The same batch persisted twice is also a no-op.
    async fn assert_timed_out_commit_is_idempotent(conn: DatabaseConnection) {
        let first = rich_record("timeout-1", "did:key:timeout");
        let second = rich_record("timeout-2", "did:key:timeout-other");
        // `enqueue` consumes a record; rebuild the same one by content.
        let again = |record: &ReadAuditRecord| ReadAuditRecord {
            id: record.id,
            invoker: record.invoker.clone(),
            issued_at: OffsetDateTime::now_utc(),
            serialization: record.serialization.clone(),
            serialization_format: record.serialization_format,
            abilities: record.abilities.clone(),
            replay: None,
        };

        let pipeline = ReadAuditPipeline::start(conn.clone(), None, 1);
        pipeline.set_batch_timeout(Duration::from_secs(3));
        pipeline
            .stats
            .hang_after_persist
            .store(true, Ordering::SeqCst);
        let outcome = tokio::time::timeout(PATIENCE, pipeline.enqueue(again(&first)))
            .await
            .expect("the timed-out batch's waiter must be answered");
        assert_eq!(outcome, Err(ReadAuditError::Unavailable));
        // The statement had committed: over-audit, never a lost record.
        assert_eq!(
            audit_row_sets(&conn).await,
            expected_rows(std::slice::from_ref(&first))
        );

        tokio::time::timeout(PATIENCE, pipeline.enqueue(again(&second)))
            .await
            .expect("the drain moved on")
            .unwrap();
        // The client's retry of the timed-out read, and a repeat of the
        // other one.
        for record in [&first, &second] {
            tokio::time::timeout(PATIENCE, pipeline.enqueue(again(record)))
                .await
                .expect("the drain answers")
                .unwrap();
        }
        let expected = expected_rows(&[again(&first), again(&second)]);
        assert_eq!(audit_row_sets(&conn).await, expected);
        // Raw counts, in case the sets hide duplicates the schema allowed.
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 2);

        // The same batch persisted twice directly: still a no-op.
        let batch = vec![command(again(&first)), command(again(&second))];
        let recovering = RecoveringConnection::new(conn.clone());
        persist_batch(&recovering, &batch).await.unwrap();
        persist_batch(&recovering, &batch).await.unwrap();
        assert_eq!(audit_row_sets(&conn).await, expected);
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 2);
    }

    #[tokio::test]
    async fn tc2035_a_timed_out_commit_is_idempotent_on_retry() {
        let (_directory, conn, _pipeline) = file_pipeline().await;
        assert_timed_out_commit_is_idempotent(conn).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_read_audit_timed_out_commit_is_idempotent_on_retry() {
        use crate::test_support::PostgresTestSchema;

        const TEST: &str = "postgres_read_audit_timed_out_commit_is_idempotent_on_retry";
        let Some(schema) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        assert_timed_out_commit_is_idempotent(schema.conn.clone()).await;
    }

    // TC-3259: records written before read audits dropped their derived rows.

    /// A signed read as a client sends it: one capability, citing `parent`.
    fn signed_read(
        resource: &str,
        ability: &str,
        parent: &tinycloud_auth::ipld_core::cid::Cid,
    ) -> Invocation {
        use tinycloud_auth::{
            authorization::{make_invocation, InvocationOptions},
            resolver::DID_METHODS,
            resource::ResourceId,
            ssi::jwk::JWK,
        };

        let jwk = JWK::generate_ed25519().unwrap();
        let did = DID_METHODS.generate(&jwk, "key").unwrap().to_string();
        let verification_method = format!("{did}#{}", did.rsplit(':').next().unwrap());
        let signed = make_invocation(
            vec![(
                resource.parse::<ResourceId>().unwrap(),
                vec![ability.parse().unwrap()],
            )],
            parent,
            &jwk,
            &verification_method,
            (OffsetDateTime::now_utc() + time::Duration::minutes(5)).unix_timestamp() as f64,
            InvocationOptions::default(),
        )
        .unwrap();
        let encoded = signed.encode().unwrap().into_bytes();
        crate::events::SerializedEvent(
            crate::util::InvocationInfo::try_from(signed).unwrap(),
            encoded,
        )
    }

    /// The rows v1.26.9 wrote for `read`: the record a read writes now (its
    /// actor, invocation and one `invoked_abilities` row per capability) plus
    /// one `parent_delegations` row per cited delegation.
    async fn insert_full_record(conn: &DatabaseConnection, read: &Invocation) {
        let id = read.content_hash();
        persist_in_transaction(
            conn,
            &[command(ReadAuditRecord::from_invocation(read, None, None))],
        )
        .await
        .unwrap();
        parent_delegations::Entity::insert_many(read.0.parents.iter().map(|parent| {
            parent_delegations::ActiveModel {
                parent: Set(Hash::from(*parent)),
                child: Set(id),
            }
        }))
        .exec(conn)
        .await
        .unwrap();
    }

    /// Every `invoked_abilities` and `parent_delegations` row.
    async fn derived_row_sets(
        conn: &DatabaseConnection,
    ) -> (HashSet<(Hash, String, String)>, HashSet<(Hash, Hash)>) {
        let (_, _, abilities, parents) = audit_row_sets(conn).await;
        (abilities, parents)
    }

    /// A full record written before TC-3259 still reads after slim records
    /// join it: replaying the same read through the pipeline leaves its
    /// invocation row and derived rows as they were, a new read adds its
    /// invocation and invoked ability but no parent edge, and the migration
    /// inventory still attributes a legacy SQL artifact from the old record's
    /// `invoked_abilities` row.
    async fn assert_full_records_still_read(
        conn: DatabaseConnection,
        writer_lock: Option<Arc<Mutex<()>>>,
    ) {
        let parent = crate::hash::hash(b"legacy-parent").to_cid(0x55);
        insert_parent_delegation(&conn, Hash::from(parent)).await;
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default";
        let sql_resource = format!("{space}/sql/app/threads");
        let old = signed_read(&sql_resource, "tinycloud.sql/read", &parent);
        let new = signed_read(&format!("{space}/kv/notes"), "tinycloud.kv/get", &parent);
        let (old_id, new_id) = (old.content_hash(), new.content_hash());

        insert_full_record(&conn, &old).await;
        let seeded = invocation::Entity::find_by_id(old_id)
            .one(&conn)
            .await
            .unwrap()
            .expect("the old record");
        let derived = derived_row_sets(&conn).await;
        assert_eq!(
            derived,
            (
                HashSet::from([(
                    old_id,
                    sql_resource.clone(),
                    "tinycloud.sql/read".to_string()
                )]),
                HashSet::from([(Hash::from(parent), old_id)]),
            )
        );

        let pipeline = ReadAuditPipeline::start(conn.clone(), writer_lock, 1);
        pipeline.set_wait(COMMIT_TEST_WAIT);
        let (replayed, fresh) =
            tokio::join!(pipeline.record(&old, None), pipeline.record(&new, None));
        replayed.unwrap();
        fresh.unwrap();

        assert_eq!(
            invocation::Entity::find_by_id(old_id)
                .one(&conn)
                .await
                .unwrap(),
            Some(seeded),
            "the replayed read leaves the old row as it was"
        );
        let added = invocation::Entity::find_by_id(new_id)
            .one(&conn)
            .await
            .unwrap()
            .expect("the new read's invocation row");
        assert_eq!(added.serialization, new.serialized_bytes());
        assert_eq!(added.serialization_format, 0);
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 2);
        let (mut abilities, parents) = derived;
        abilities.insert((
            new_id,
            format!("{space}/kv"),
            "tinycloud.kv/get".to_string(),
        ));
        assert_eq!(
            derived_row_sets(&conn).await,
            (abilities, parents),
            "the old record's derived rows are untouched and the new read adds no parent edge"
        );

        let datadir = tempfile::tempdir().unwrap();
        let resource: crate::types::Resource = sql_resource.parse().unwrap();
        let space_dir = datadir.path().join("sql").join(
            resource
                .tinycloud_resource()
                .expect("a TinyCloud resource")
                .space()
                .to_string(),
        );
        std::fs::create_dir_all(&space_dir).unwrap();
        std::fs::write(space_dir.join("threads.db"), b"").unwrap();
        let items = crate::database_migration::inventory(&conn, datadir.path())
            .await
            .unwrap();
        let threads = items
            .iter()
            .find(|item| item.service == "sql" && item.physical_name == "threads")
            .expect("the cached legacy artifact is inventoried");
        assert_eq!(threads.paths, vec![Some("app/threads".to_string())]);
        assert_eq!(threads.classification, "unique");
    }

    #[tokio::test]
    async fn full_records_written_before_tc3259_still_read() {
        let conn = database("sqlite::memory:".to_string(), 1).await;
        assert_full_records_still_read(conn, Some(Arc::new(Mutex::new(())))).await;
    }

    /// The TC-2871 space purge (#550) seeds a space's invocations with this
    /// query and deletes what it finds. A slim read has no `event_order` row
    /// and no parent edge, so its `invoked_abilities` row is how the purge
    /// finds it: every read of the space, old or slim, must come back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_full_records_written_before_tc3259_still_read() {
        use crate::test_support::PostgresTestSchema;
        use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

        const TEST: &str = "postgres_full_records_written_before_tc3259_still_read";
        let Some(schema) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        assert_full_records_still_read(schema.conn.clone(), None).await;

        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default";
        let seeds: HashSet<Hash> = schema
            .conn
            .query_all(Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                "SELECT invocation AS id FROM invoked_abilities WHERE split_part(resource,'/',1)=$1",
                [space.into()],
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<Hash>("", "id").unwrap())
            .collect();
        let invocations: HashSet<Hash> = invocation::Entity::find()
            .all(&schema.conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(invocations.len(), 2);
        assert_eq!(
            seeds, invocations,
            "the space purge finds the slim read as it finds the full record"
        );
    }

    /// TC-4512: with the database's pool exhausted, a read's audit record still
    /// commits when the audit drain has its own pool, and does not without it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_audit_batch_commits_while_the_main_pool_is_exhausted() {
        use crate::{
            db::SpaceDatabase, keys::StaticSecret, storage::memory::MemoryStore,
            test_support::PostgresTestSchema,
        };
        use sea_orm::TransactionTrait;

        const TEST: &str = "postgres_audit_batch_commits_while_the_main_pool_is_exhausted";
        let Some(schema) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        let main = schema_pool(TEST, &schema.conn, 1).await;
        let db = SpaceDatabase::new(
            main.clone(),
            MemoryStore::default(),
            StaticSecret::new(vec![0; 32]).unwrap(),
        )
        .await
        .unwrap();
        let held = main.begin().await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(300),
                main.execute_unprepared("SELECT 1")
            )
            .await
            .is_err(),
            "the one connection of the main pool is held"
        );

        // Shared pool: the audit batch cannot get a connection.
        db.read_audit_pipeline()
            .set_wait(Duration::from_millis(500));
        assert_eq!(
            db.read_audit_pipeline()
                .enqueue(overlapping_read(1))
                .await
                .unwrap_err(),
            ReadAuditError::Busy
        );

        // Reserved pool: the same read commits.
        let db = db.with_read_audit_pool(schema_pool(TEST, &schema.conn, 2).await.into(), 2);
        db.read_audit_pipeline().set_wait(Duration::from_secs(10));
        db.read_audit_pipeline()
            .enqueue(overlapping_read(2))
            .await
            .unwrap();
        let (_, invocations, _, _) = audit_rows(&schema.conn).await;
        assert_eq!(
            invocations.len(),
            1,
            "only the reserved-pool read committed"
        );
        held.rollback().await.unwrap();
    }

    /// R3: a read's replay row is spent in its audit transaction. The first
    /// command of a key spends it; a later one in the batch, or one whose key
    /// is already spent, is a replay and records nothing; a read without a
    /// replay row is recorded as before.
    #[tokio::test]
    async fn replay_rows_are_spent_with_the_batch_and_replays_record_nothing() {
        let conn = database("sqlite::memory:".to_string(), 1).await;
        let expires_at = OffsetDateTime::now_utc() + time::Duration::minutes(5);
        let key = |seed: &str| invocation_replay::Model {
            content_hash: crate::hash::hash(seed.as_bytes()),
            expires_at,
        };
        invocation_replay::Entity::insert(invocation_replay::ActiveModel::from(key("spent")))
            .exec(&conn)
            .await
            .unwrap();
        let with_replay = |seed: &str, replay: &str| ReadAuditRecord {
            replay: Some(key(replay)),
            ..rich_record(seed, "did:key:replay")
        };
        let batch = vec![
            command(with_replay("first", "fresh")),
            command(with_replay("again", "fresh")),
            command(with_replay("replayed", "spent")),
            command(rich_record("plain", "did:key:replay")),
        ];
        let recording = RecoveringConnection::new(conn.clone());
        assert_eq!(
            persist_batch(&recording, &batch).await.unwrap(),
            vec![true, false, false, true]
        );
        let recorded: HashSet<Hash> = invocation::Entity::find()
            .all(&conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(
            recorded,
            HashSet::from([crate::hash::hash(b"first"), crate::hash::hash(b"plain")])
        );
        assert_eq!(
            invocation_replay::Entity::find()
                .count(&conn)
                .await
                .unwrap(),
            2
        );

        // Through the pipeline: the answer reaches the waiter.
        let pipeline = ReadAuditPipeline::start(conn.clone(), None, 1);
        assert_eq!(
            pipeline.submit(with_replay("late", "fresh")).await,
            Ok(false)
        );
        assert_eq!(pipeline.submit(with_replay("new", "newer")).await, Ok(true));
    }

    fn signed_multi_cap_invocation(
        capabilities: Vec<(
            tinycloud_auth::resource::iri_string::types::UriString,
            Vec<tinycloud_auth::ucan_capabilities_object::Ability>,
        )>,
    ) -> Invocation {
        use tinycloud_auth::{
            authorization::{make_invocation_from_uris, InvocationOptions},
            resolver::DID_METHODS,
            ssi::jwk::JWK,
        };

        let jwk = JWK::generate_ed25519().unwrap();
        let did = DID_METHODS.generate(&jwk, "key").unwrap().to_string();
        let verification_method = format!("{did}#{}", did.rsplit(':').next().unwrap());
        let parent = crate::hash::hash(b"batch-read-parent").to_cid(0x55);
        let signed = make_invocation_from_uris(
            capabilities,
            &parent,
            &jwk,
            &verification_method,
            (OffsetDateTime::now_utc() + time::Duration::minutes(5)).unix_timestamp() as f64,
            InvocationOptions::default(),
        )
        .unwrap();
        let encoded = signed.encode().unwrap().into_bytes();
        crate::events::SerializedEvent(
            crate::util::InvocationInfo::try_from(signed).unwrap(),
            encoded,
        )
    }

    #[tokio::test]
    async fn kv_batch_read_compacts_to_space_kv_while_preserving_serialization_and_other_resources()
    {
        use sea_orm::{ColumnTrait, QueryFilter};
        use tinycloud_auth::resource::{iri_string::types::UriString, ResourceId};

        let conn = database("sqlite::memory:".to_string(), 1).await;
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default";

        // 1. A 100-key kv/get batch writes exactly ONE invoked_abilities row (<space>/kv).
        let kv_caps = (0..100)
            .map(|i| {
                (
                    format!("{space}/kv/key-{i:03}")
                        .parse::<ResourceId>()
                        .unwrap()
                        .as_uri(),
                    vec!["tinycloud.kv/get".parse().unwrap()],
                )
            })
            .collect();
        let kv_batch = signed_multi_cap_invocation(kv_caps);
        let kv_id = kv_batch.content_hash();

        // 2. Mixed batch: 50 kv/metadata + /sql/<path> + /duckdb/<path> + urn:cid:... + urn:tinycloud:encryption:... + did:...
        let urn_cid = format!(
            "urn:cid:{}",
            crate::hash::hash(b"control-target").to_cid(0x55)
        );
        let enc_urn =
            "urn:tinycloud:encryption:did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK:default/app/k";
        let did_uri = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let sql_res = format!("{space}/sql/app/db");
        let duckdb_res = format!("{space}/duckdb/analytics");
        let mut mixed_caps: Vec<(
            UriString,
            Vec<tinycloud_auth::ucan_capabilities_object::Ability>,
        )> = (0..50)
            .map(|i| {
                (
                    format!("{space}/kv/meta-{i:03}")
                        .parse::<ResourceId>()
                        .unwrap()
                        .as_uri(),
                    vec!["tinycloud.kv/metadata".parse().unwrap()],
                )
            })
            .collect();
        mixed_caps.push((
            sql_res.parse::<ResourceId>().unwrap().as_uri(),
            vec!["tinycloud.sql/read".parse().unwrap()],
        ));
        mixed_caps.push((
            duckdb_res.parse::<ResourceId>().unwrap().as_uri(),
            vec!["tinycloud.duckdb/read".parse().unwrap()],
        ));
        mixed_caps.push((
            urn_cid.parse().unwrap(),
            vec!["tinycloud.delegation/control".parse().unwrap()],
        ));
        mixed_caps.push((
            enc_urn.parse().unwrap(),
            vec!["tinycloud.encryption/decrypt".parse().unwrap()],
        ));
        mixed_caps.push((
            did_uri.parse().unwrap(),
            vec!["tinycloud.delegation/list".parse().unwrap()],
        ));
        let mixed = signed_multi_cap_invocation(mixed_caps);
        let mixed_id = mixed.content_hash();

        let pipeline = ReadAuditPipeline::start(conn.clone(), Some(Arc::new(Mutex::new(()))), 1);
        pipeline.set_wait(COMMIT_TEST_WAIT);
        pipeline.record(&kv_batch, None).await.unwrap();
        pipeline.record(&mixed, None).await.unwrap();

        let kv_rows: Vec<(String, String)> = invoked_abilities::Entity::find()
            .filter(invoked_abilities::Column::Invocation.eq(kv_id))
            .all(&conn)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.resource.to_string(), r.ability.to_string()))
            .collect();
        assert_eq!(
            kv_rows,
            vec![(format!("{space}/kv"), "tinycloud.kv/get".to_string())],
            "100-key kv/get batch must collapse to 1 invoked_abilities row (<space>/kv)"
        );

        let stored_kv = invocation::Entity::find_by_id(kv_id)
            .one(&conn)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored_kv.serialization,
            kv_batch.serialized_bytes(),
            "invocation.serialization must preserve the verbatim signed request"
        );
        let decoded = tinycloud_auth::authorization::TinyCloudInvocation::decode(
            std::str::from_utf8(&stored_kv.serialization).unwrap(),
        )
        .unwrap();
        assert_eq!(
            crate::util::InvocationInfo::try_from(decoded)
                .unwrap()
                .capabilities
                .len(),
            100,
            "decoded serialization must retain all 100 signed capabilities"
        );

        let mixed_rows: HashSet<(String, String)> = invoked_abilities::Entity::find()
            .filter(invoked_abilities::Column::Invocation.eq(mixed_id))
            .all(&conn)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.resource.to_string(), r.ability.to_string()))
            .collect();
        assert_eq!(
            mixed_rows,
            HashSet::from([
                (format!("{space}/kv"), "tinycloud.kv/metadata".to_string()),
                (sql_res, "tinycloud.sql/read".to_string()),
                (duckdb_res, "tinycloud.duckdb/read".to_string()),
                (urn_cid, "tinycloud.delegation/control".to_string()),
                (
                    enc_urn.to_string(),
                    "tinycloud.encryption/decrypt".to_string()
                ),
                (did_uri.to_string(), "tinycloud.delegation/list".to_string()),
            ]),
            "kv/metadata compacts to <space>/kv while sql, duckdb, and Resource::Other stay verbatim"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_compacted_100_key_kv_read_audit_is_purged_by_complete_space() {
        use crate::models::{space as space_model, space_purge_job};
        use crate::space_purge_ledger::LedgerKeys;
        use crate::test_support::PostgresTestSchema;
        use crate::types::SpaceIdWrap;
        use sea_orm::{ActiveModelTrait, ColumnTrait, QueryFilter};
        use std::collections::BTreeMap;
        use tinycloud_auth::resource::ResourceId;

        const TEST: &str = "postgres_compacted_100_key_kv_read_audit_is_purged_by_complete_space";
        let Some(schema) = PostgresTestSchema::new(TEST).await else {
            return;
        };
        let conn = &schema.conn;
        let owner = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let space =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default".to_string();
        space_model::ActiveModel {
            id: Set(SpaceIdWrap(space.parse().unwrap())),
        }
        .insert(conn)
        .await
        .unwrap();

        let caps = (0..100)
            .map(|i| {
                (
                    format!("{space}/kv/key-{i:03}")
                        .parse::<ResourceId>()
                        .unwrap()
                        .as_uri(),
                    vec!["tinycloud.kv/get".parse().unwrap()],
                )
            })
            .collect();
        let batch = signed_multi_cap_invocation(caps);
        let inv_id = batch.content_hash();

        let pipeline = ReadAuditPipeline::start(conn.clone(), None, 1);
        pipeline.set_wait(COMMIT_TEST_WAIT);
        pipeline.record(&batch, None).await.unwrap();

        let ability_rows = invoked_abilities::Entity::find()
            .filter(invoked_abilities::Column::Invocation.eq(inv_id))
            .all(conn)
            .await
            .unwrap();
        assert_eq!(ability_rows.len(), 1);
        assert_eq!(ability_rows[0].resource.to_string(), format!("{space}/kv"));

        let keys = LedgerKeys::new(
            "test".into(),
            BTreeMap::from([("test".into(), vec![7; 32])]),
        )
        .unwrap();
        let purge_id = format!("{}", uuid::Uuid::from_bytes(rand::random()));
        let target = keys.target_hmac("test", "space", &space).unwrap();
        let now = OffsetDateTime::now_utc();
        space_purge_job::ActiveModel {
            purge_id: Set(purge_id.clone()),
            space: Set(Some(space.clone())),
            tombstone_hmac: Set(target.clone()),
            hmac_key_id: Set("test".into()),
            owner_hmac: Set(keys.target_hmac("test", "owner", owner).unwrap()),
            accepted_at: Set(now),
            phase: Set("objects".into()),
            fence_generation: Set(1),
            updated_at: Set(now),
            next_attempt_at: Set(now),
            attempt_count: Set(0),
            last_error_code: Set(None),
            lease_token: Set(None),
            lease_until: Set(None),
        }
        .insert(conn)
        .await
        .unwrap();
        let lease = format!("{}", uuid::Uuid::from_bytes(rand::random()));
        let job = crate::space_purge_worker::claim_specific(conn, &lease, &purge_id)
            .await
            .unwrap()
            .unwrap();
        let record = keys
            .sign(
                "test",
                "space",
                &target,
                &purge_id,
                "complete",
                now.unix_timestamp(),
            )
            .unwrap();
        assert!(crate::space_purge_worker::complete_with_encryption(
            conn, &job, &keys, &record, None
        )
        .await
        .unwrap());

        assert!(
            invocation::Entity::find_by_id(inv_id)
                .one(conn)
                .await
                .unwrap()
                .is_none(),
            "space purge must find and delete compacted <space>/kv read audit invocation"
        );
        assert_eq!(
            invoked_abilities::Entity::find()
                .filter(invoked_abilities::Column::Invocation.eq(inv_id))
                .count(conn)
                .await
                .unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod pr3_tests;
