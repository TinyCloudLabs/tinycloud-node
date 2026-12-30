use std::{
    collections::HashMap,
    future::Future,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering},
        Arc, Weak,
    },
    time::Duration,
};

use dashmap::DashMap;
use tinycloud_auth::resource::SpaceId;
use tokio::{sync::OwnedMutexGuard, time::Instant};
use tracing::Instrument;

use crate::database_artifacts::{
    read_artifact, sweep_stale_staging, ArtifactExpectation, ArtifactMeta, CacheFileSink,
    DatabaseArtifactError, DatabaseArtifactRepository,
};
use crate::db_pool::{is_transient_error, track_writes, transient_error_class};
use crate::failure_diagnostic::{
    failure_kind, FailureCode, FailureNote, Service, KIND_REQUEST_TIMEOUT,
};
use crate::{request_cancel, request_telemetry};

use super::{
    authority::{DdlPolicy, SqlAuthority, StoreMasterWriteLease},
    caveats::SqlCaveats,
    database::{spawn_service_actor, DatabaseHandle, GrowthPolicy},
    durability::{DurabilityPolicy, ReservationGuard, ReservationRefused},
    types::*,
};

static NEXT_TEMP_RESERVATION_ID: AtomicU64 = AtomicU64::new(1);

/// Per-space cap on SQL exports whose responses are still in flight.
pub const DEFAULT_MAX_IN_FLIGHT_EXPORTS_PER_SPACE: usize = 2;

/// A space's semaphore is kept only while its exports are active.
type ExportSlots = Arc<std::sync::Mutex<HashMap<String, Weak<tokio::sync::Semaphore>>>>;

struct ExportSlot {
    slots: ExportSlots,
    space: String,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Drop for ExportSlot {
    fn drop(&mut self) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(self.permit.take());
        if slots
            .get(&self.space)
            .is_some_and(|weak| weak.strong_count() == 0)
        {
            slots.remove(&self.space);
        }
    }
}

/// A durable SQLite export backed by a temporary file so large chunked exports
/// stream straight off disk without buffering the full database in RAM
/// (TC-2930 / TC-2917). Holds its [`DiskBudget`] reservation until the
/// response stream finishes or drops.
pub struct SqlExportFile {
    file: tempfile::NamedTempFile,
    len: u64,
    _disk_reservation: Option<ReservationGuard>,
    _export_slot: ExportSlot,
}

impl std::fmt::Debug for SqlExportFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlExportFile")
            .field("len", &self.len)
            .finish()
    }
}

impl SqlExportFile {
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }

    pub fn read_all(self) -> Result<Vec<u8>, SqlError> {
        std::fs::read(self.file.path()).map_err(|e| SqlError::Internal(e.to_string()))
    }

    pub fn into_async_reader(self) -> std::io::Result<SqlExportStream> {
        let std_file = self.file.reopen()?;
        Ok(SqlExportStream {
            reader: tokio::fs::File::from_std(std_file),
            _file: self.file,
            _disk_reservation: self._disk_reservation,
            _export_slot: self._export_slot,
        })
    }
}

/// Async byte stream over a [`SqlExportFile`], keeping its backing temp file,
/// disk reservation and export slot alive until the stream drops.
pub struct SqlExportStream {
    reader: tokio::fs::File,
    _file: tempfile::NamedTempFile,
    _disk_reservation: Option<ReservationGuard>,
    _export_slot: ExportSlot,
}

impl tokio::io::AsyncRead for SqlExportStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncSeek for SqlExportStream {
    fn start_seek(
        mut self: std::pin::Pin<&mut Self>,
        position: std::io::SeekFrom,
    ) -> std::io::Result<()> {
        std::pin::Pin::new(&mut self.reader).start_seek(position)
    }

    fn poll_complete(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<u64>> {
        std::pin::Pin::new(&mut self.reader).poll_complete(cx)
    }
}

fn existing_ancestor(path: &Path) -> &Path {
    path.ancestors()
        .find(|ancestor| !ancestor.as_os_str().is_empty() && ancestor.exists())
        .unwrap_or_else(|| Path::new("."))
}

const MAX_WAL_DELTA_BYTES: usize = 8 * 1024 * 1024;

/// The first 16 bytes of every SQLite main database file.
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
/// The first 4 bytes of a SQLite WAL header. The low bit of the last byte
/// selects the checksum endianness; both values are valid.
const SQLITE_WAL_MAGIC: [&[u8]; 2] = [&[0x37, 0x7f, 0x06, 0x82], &[0x37, 0x7f, 0x06, 0x83]];

/// Per-(space, db) operation lock; see [`SqlService::operation_locks`].
type OperationLock = tokio::sync::Mutex<()>;
type OperationLockRegistry =
    Arc<tokio::sync::Mutex<HashMap<(String, String), Weak<OperationLock>>>>;

/// How a hydration ended, as every caller that joined it sees it.
#[derive(Clone, Debug)]
enum HydrationOutcome {
    SpaceDeleted,
    Ready,
    Unavailable(&'static str),
    Failed(String),
    TimedOut,
    /// A local file without a saved copy could not be taken over, and what the
    /// request is answered.
    Refused(fn() -> SqlError),
    /// The stored database exceeds the artifact read limit (TC-2961).
    TooLarge,
}

use crate::database_artifacts::{ArtifactSink, DatabaseArtifact, DeltaSave};
use crate::db_retry::{retry_owner, Replay, RetryPolicy};
use async_trait::async_trait;

/// The artifact repository with its metadata read run by the retry owner
/// ([`retry_owner`]): one cancel-safe database read that writes nothing and
/// spawns nothing. The payload reads and the saves are not retried here: a
/// payload read streams into the staging sink and a save writes.
struct MetaRetry<'a> {
    inner: &'a dyn DatabaseArtifactRepository,
    policy: Option<RetryPolicy>,
}

#[async_trait]
impl DatabaseArtifactRepository for MetaRetry<'_> {
    async fn load_meta(
        &self,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
        retry_owner(
            "sql_hydration_meta",
            self.policy.clone(),
            Replay::Never,
            || self.inner.load_meta(service, space, name),
            |error: &DatabaseArtifactError| match error {
                DatabaseArtifactError::Db(error) => Some(error),
                _ => None,
            },
        )
        .await
        .0
    }

    async fn read_chunks(
        &self,
        service: &str,
        space: &str,
        name: &str,
        meta: &ArtifactMeta,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), DatabaseArtifactError> {
        self.inner
            .read_chunks(service, space, name, meta, sink)
            .await
    }

    fn max_write_bytes(&self) -> u64 {
        self.inner.max_write_bytes()
    }

    fn effective_max_write_bytes(&self, service: &str, space: &str, name: &str) -> u64 {
        self.inner.effective_max_write_bytes(service, space, name)
    }

    fn max_read_bytes(&self) -> u64 {
        self.inner.max_read_bytes()
    }

    fn chunked_checkpoints(&self, service: &str, space: &str, name: &str) -> bool {
        self.inner.chunked_checkpoints(service, space, name)
    }

    async fn prepare_copy_back(
        &self,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<crate::database_artifacts::CopyBackPrep, DatabaseArtifactError> {
        self.inner.prepare_copy_back(service, space, name).await
    }

    async fn copy_back_checkpoint_in_txn(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        min_revision: i64,
        prep: &crate::database_artifacts::CopyBackPrep,
    ) -> Result<crate::database_artifacts::ArtifactMeta, DatabaseArtifactError> {
        self.inner
            .copy_back_checkpoint_in_txn(txn, service, space, name, snapshot, min_revision, prep)
            .await
    }

    async fn save_snapshot(
        &self,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        expected: ArtifactExpectation,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        self.inner
            .save_snapshot(service, space, name, snapshot, expected)
            .await
    }

    async fn save(
        &self,
        service: &str,
        space: &str,
        name: &str,
        payload: ::bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
        self.inner
            .save(service, space, name, payload, expected)
            .await
    }

    async fn save_delta(
        &self,
        service: &str,
        space: &str,
        name: &str,
        payload: ::bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<DeltaSave, DatabaseArtifactError> {
        self.inner
            .save_delta(service, space, name, payload, expected)
            .await
    }
}

const PHASE_LOADING: u8 = 0;
const PHASE_WRITING: u8 = 1;

/// A hydration in progress: what it is doing, and how it ended once it has.
#[derive(Clone)]
struct HydrationFlight {
    phase: Arc<AtomicU8>,
    outcome: tokio::sync::watch::Receiver<Option<HydrationOutcome>>,
}

type HydrationRegistry = Arc<std::sync::Mutex<HashMap<(String, String), HydrationFlight>>>;

/// In-flight store-master hydrations, each with a receiver that turns `true`
/// once it has finished (see `store_master::StoreHydrationGuard`).
type StoreHydrationRegistry =
    Arc<std::sync::Mutex<HashMap<(String, String), tokio::sync::watch::Receiver<bool>>>>;

/// Test-only pause point: `(reached, resume)`.
#[cfg(test)]
type RecoveryPause =
    Arc<std::sync::Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>;

/// Test-only: holds the next load of a saved copy just before it replaces the
/// local files.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct LoadSeam {
    pub(crate) armed: std::sync::atomic::AtomicBool,
    /// The load is held.
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) resume: tokio::sync::Notify,
    /// Maintenance waits for a load.
    pub(crate) awaited: tokio::sync::Notify,
}

/// Test-only: holds the next blocking step of maintenance work.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct MaintenanceSeam {
    /// The step is held.
    pub(crate) reached: tokio::sync::Notify,
    /// Steps that still pass, and what the next one waits for.
    armed: std::sync::Mutex<Option<(usize, std::sync::mpsc::Receiver<()>)>>,
}

#[cfg(test)]
impl MaintenanceSeam {
    /// After `passing` more steps, the next one waits until the sender of
    /// `until` is dropped.
    pub(crate) fn arm(&self, passing: usize, until: std::sync::mpsc::Receiver<()>) {
        *self.armed.lock().unwrap() = Some((passing, until));
    }

    pub(crate) fn hold(&self) {
        let until = {
            let mut armed = self.armed.lock().unwrap();
            match armed.take() {
                Some((0, until)) => Some(until),
                Some((passing, until)) => {
                    *armed = Some((passing - 1, until));
                    None
                }
                None => None,
            }
        };
        if let Some(until) = until {
            self.reached.notify_one();
            let _ = until.recv();
        }
    }
}

/// Hydrations one [`SqlService::handle`] call may run before it gives up.
const MAX_HYDRATIONS: usize = 2;

/// Retires a hydration's registry entry and publishes how it ended (TC-1274).
///
/// Dropped without [`Self::finish`] (the hydration task panicked or its
/// runtime shut down), it still retires the entry and reports a failure, so
/// joiners get an error and the next request starts a fresh hydration instead
/// of joining a dead one.
struct RetireFlight {
    service: SqlService,
    key: (String, String),
    phase: Arc<AtomicU8>,
    sender: Option<tokio::sync::watch::Sender<Option<HydrationOutcome>>>,
}

impl RetireFlight {
    fn finish(mut self, outcome: HydrationOutcome) {
        self.retire(outcome);
    }

    fn retire(&mut self, outcome: HydrationOutcome) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        let mut flights = self
            .service
            .hydrations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Only this flight's entry: the key is never re-registered while it
        // is present, but compare anyway rather than assume.
        if flights
            .get(&self.key)
            .is_some_and(|flight| Arc::ptr_eq(&flight.phase, &self.phase))
        {
            flights.remove(&self.key);
        }
        drop(flights);
        sender.send_replace(Some(outcome));
    }
}

impl Drop for RetireFlight {
    fn drop(&mut self) {
        self.retire(HydrationOutcome::Failed(
            "database hydration ended abnormally".into(),
        ));
    }
}

/// How long a SQL request waits at each stage before it answers
/// [`SqlError::Busy`] (TC-1274). Every wait is also cut short by the request
/// deadline while the request has not started writing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlWaitBounds {
    /// The per-(space, db) operation lock.
    pub lock_wait: Duration,
    /// A caller's wait for the database's local cache to be hydrated.
    pub hydration_wait: Duration,
    /// A durable artifact load or save that the caller awaits directly.
    pub artifact_transfer: Duration,
    /// A hydration's own artifact load. It keeps going after its callers
    /// give up, so the next request finds the database warm.
    pub hydration_max: Duration,
}

impl Default for SqlWaitBounds {
    fn default() -> Self {
        Self {
            lock_wait: Duration::from_secs(30),
            hydration_wait: Duration::from_secs(30),
            artifact_transfer: Duration::from_secs(45),
            hydration_max: Duration::from_secs(600),
        }
    }
}

/// The first back-off after a whole-checkpoint save fails (TC-2961).
const CHECKPOINT_BACKOFF: Duration = Duration::from_secs(30);
/// The longest back-off: each further failure doubles it up to this.
const CHECKPOINT_BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);

/// A database whose last whole-checkpoint save failed or was refused
/// (TC-2961). Its writes are refused until `until` without reloading it, so a
/// client retrying cannot drive hydrate, write, save, fail in a loop.
#[derive(Clone, Copy)]
struct CheckpointBackoff {
    failures: u32,
    until: Instant,
    /// What a request gets until then: 507 if the save was refused by the
    /// artifact write limit, 503 if it failed.
    answer: fn() -> SqlError,
}

/// Hydration metadata kept for exactly as long as its actor's lineage.
struct LoadedLineage {
    expectation: ArtifactExpectation,
    checkpoint_size_bytes: u64,
}

type PendingActorRotations = Arc<DashMap<(String, String), (Option<String>, u64)>>;

#[derive(Clone)]
pub struct SqlService {
    databases: Arc<DashMap<(String, String), DatabaseHandle>>,
    /// The hydration in progress for each (space, db) with no live actor; see
    /// [`SqlService::handle`].
    hydrations: HydrationRegistry,
    /// Serialize execution through durable persistence, including checkpoint
    /// replacement, so another request cannot change the snapshot being saved.
    operation_locks: OperationLockRegistry,
    /// What each live actor's local database derives from, carried into every
    /// durable save so a stale actor is rejected instead of clobbering. Written
    /// on hydration (the only path that creates an actor) and after each
    /// successful save, cleared alongside the actor by `discard_local_state`.
    lineage: Arc<DashMap<(String, String), LoadedLineage>>,
    base_path: String,
    memory_threshold: u64,
    artifact_repository: Arc<dyn DatabaseArtifactRepository>,
    /// Separate from PostgreSQL artifact-transfer slots. Weak entries are
    /// removed when a space's last export body drops.
    export_slots: ExportSlots,
    max_in_flight_exports_per_space: usize,
    bounds: SqlWaitBounds,
    durability: DurabilityPolicy,
    ddl_policy: DdlPolicy,
    retry_policy: Option<RetryPolicy>,
    /// See [`CheckpointBackoff`]; kept across `discard_local_state`.
    checkpoint_backoff: Arc<DashMap<(String, String), CheckpointBackoff>>,
    /// The first back-off and its cap.
    checkpoint_backoff_bounds: (Duration, Duration),
    /// The shadow uploader's save hook (TC-1491).
    ///
    /// Defaults to [`NoopSink`](crate::sql::store::NoopSink). After a save
    /// succeeds, `persist_write` hands it the revision and checkpoint cid:
    /// metadata only, no bytes, never fails. The node runtime replaces it via
    /// [`SqlService::with_shadow`] only when `[sql_store] enabled` and the
    /// space allowlist is non-empty.
    shadow: Arc<dyn crate::sql::store::ShadowSink>,
    /// Which databases are store-master (TC-1491 P4.2a). `None` (the
    /// default) means none is: every database is served exactly as before.
    /// Not wired into the node runtime in P4.2a.
    store_gate: Option<Arc<dyn crate::sql::store::local::StoreMasterGate>>,
    /// Active store-master frontier hydrations (`TC-1491 P4.3`), enforcing
    /// single-flight coordination per `(space, db)` and returning
    /// `SqlError::Busy(SqlBusyStage::Hydration)` to concurrent requests.
    /// Each entry's receiver turns `true` when that hydration has finished,
    /// so a space purge or a restore inventory can wait for it.
    store_hydrations: StoreHydrationRegistry,
    store_hydration_config: crate::sql::store::hydrate::HydrationConfig,
    store_hydration_metrics: Arc<dyn crate::sql::store::shadow::metrics::StoreHydrationMetrics>,
    /// What the local working copies of store-master databases are known to
    /// be: checkpoint hash by file identity, WAL marks, last publish.
    local: Arc<crate::sql::store::local::LocalFiles>,
    /// Working copies of store-master databases that suffered a local
    /// `CommitFailed` (fsync/I/O error after WAL frames may have reached disk),
    /// keyed by `(space, db_name)`. Refused until an explicit integrity check
    /// (`verify_suspect_working_copy`) closes, reopens, and verifies them.
    suspect_working_copies: Arc<DashMap<(String, String), String>>,
    /// Test-only pause point in store recovery, just before it takes the
    /// lease: `(reached, resume)`.
    #[cfg(test)]
    recovery_before_lease: RecoveryPause,
    #[cfg(test)]
    pub(crate) load_seam: Arc<LoadSeam>,
    #[cfg(test)]
    pub(crate) maintenance_seam: Arc<MaintenanceSeam>,
    sql_sizes: Option<crate::sql_sizes::SqlSizes>,
    purge_fence: Option<(
        Arc<crate::space_purge_fence::SpacePurgeFence>,
        crate::db_pool::RecoveringConnection,
    )>,
    /// Pending rotated-actor backlog accounting when a `pg-master` actor was
    /// closed and replaced before `.seq` rotation completed.
    pending_actor_rotations: PendingActorRotations,
    store_backlog_bounds: Option<(Duration, u64)>,
    store_outage_deadline: Option<Duration>,
    store_master_writes_paused: Arc<std::sync::atomic::AtomicBool>,
    /// Spaces whose files under old names were noted in the log.
    old_names_noted: Arc<dashmap::DashSet<String>>,
}

impl SqlService {
    pub fn new(
        base_path: String,
        memory_threshold: u64,
        artifact_repository: Arc<dyn DatabaseArtifactRepository>,
    ) -> Self {
        Self {
            databases: Arc::new(DashMap::new()),
            hydrations: Arc::new(std::sync::Mutex::new(HashMap::new())),
            operation_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            lineage: Arc::new(DashMap::new()),
            base_path,
            memory_threshold,
            artifact_repository,
            export_slots: Arc::new(std::sync::Mutex::new(HashMap::new())),
            max_in_flight_exports_per_space: DEFAULT_MAX_IN_FLIGHT_EXPORTS_PER_SPACE,
            bounds: SqlWaitBounds::default(),
            durability: DurabilityPolicy::default(),
            ddl_policy: DdlPolicy::default(),
            retry_policy: None,
            checkpoint_backoff: Arc::new(DashMap::new()),
            checkpoint_backoff_bounds: (CHECKPOINT_BACKOFF, CHECKPOINT_BACKOFF_MAX),
            shadow: Arc::new(crate::sql::store::NoopSink),
            store_gate: None,
            store_hydrations: Arc::new(std::sync::Mutex::new(HashMap::new())),
            store_hydration_config: crate::sql::store::hydrate::HydrationConfig::default(),
            store_hydration_metrics: Arc::new(crate::sql::store::shadow::metrics::NoopMetrics),
            local: Arc::new(crate::sql::store::local::LocalFiles::default()),
            suspect_working_copies: Arc::new(DashMap::new()),
            pending_actor_rotations: Arc::new(DashMap::new()),
            #[cfg(test)]
            recovery_before_lease: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            load_seam: Arc::default(),
            #[cfg(test)]
            maintenance_seam: Arc::default(),
            sql_sizes: None,
            purge_fence: None,
            store_backlog_bounds: None,
            store_outage_deadline: None,
            store_master_writes_paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            old_names_noted: Arc::default(),
        }
    }

    /// Set how many export responses one space may hold at once. Configure
    /// before cloning the service so all requests share the same registry.
    pub fn with_max_in_flight_exports_per_space(mut self, max: usize) -> Self {
        self.max_in_flight_exports_per_space = max;
        self.export_slots = Arc::new(std::sync::Mutex::new(HashMap::new()));
        self
    }

    fn acquire_export_slot(&self, space: &SpaceId) -> Result<ExportSlot, SqlError> {
        let key = space.to_string();
        let permit = {
            let mut slots = self
                .export_slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let semaphore = match slots.get(&key).and_then(Weak::upgrade) {
                Some(existing) => existing,
                None => {
                    let semaphore = Arc::new(tokio::sync::Semaphore::new(
                        self.max_in_flight_exports_per_space,
                    ));
                    slots.insert(key.clone(), Arc::downgrade(&semaphore));
                    semaphore
                }
            };
            semaphore
                .try_acquire_owned()
                .map_err(|_| SqlError::ExportCapacityExceeded)?
        };
        Ok(ExportSlot {
            slots: Arc::clone(&self.export_slots),
            space: key,
            permit: Some(permit),
        })
    }

    /// The node's local durability policy (TC-1491): `synchronous`, the
    /// per-database size cap and the disk headroom.
    pub fn with_durability(mut self, durability: DurabilityPolicy) -> Self {
        self.durability = durability;
        self
    }

    /// The budget for retrying a hydration's artifact read after a lost
    /// connection ([`crate::db_retry::retry_owner`]). Without it a hydration
    /// is not retried.
    pub fn with_retry_policy(mut self, policy: Option<RetryPolicy>) -> Self {
        self.retry_policy = policy;
        self
    }

    /// Whether a schema-changing statement needs `tinycloud.sql/schema`
    /// (TC-1581). Defaults to [`DdlPolicy::Enforce`].
    pub fn with_ddl_policy(mut self, policy: DdlPolicy) -> Self {
        self.ddl_policy = policy;
        self
    }

    pub fn with_wait_bounds(mut self, bounds: SqlWaitBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Record committed store-master sizes into `SqlSizes` (`design §8b`).
    pub fn with_sql_sizes(mut self, sizes: crate::sql_sizes::SqlSizes) -> Self {
        self.sql_sizes = Some(sizes);
        self
    }

    /// Enforce `SpacePurgeFence` on store-master reads and writes (`design §8b`).
    pub fn with_space_purge_fence(
        mut self,
        fence: Arc<crate::space_purge_fence::SpacePurgeFence>,
        control: crate::db_pool::RecoveringConnection,
    ) -> Self {
        self.purge_fence = Some((fence, control));
        self
    }

    /// Configure the per-database un-uploaded backlog bounds (`design §5.4`).
    pub fn with_store_backlog_bounds(mut self, max_age: Duration, max_bytes: u64) -> Self {
        self.store_backlog_bounds = Some((max_age, max_bytes));
        self
    }

    /// Refuse store-master writes once an object-store outage lasts `deadline`
    /// (`design §11`).
    pub fn with_store_outage_deadline(mut self, deadline: Duration) -> Self {
        self.store_outage_deadline = Some(deadline);
        self
    }

    /// Enable the default per-database backlog bounds (120 s / 16 MiB) and
    /// default store outage deadline (120 s).
    pub fn with_default_store_backlog_bounds(mut self) -> Self {
        self.store_backlog_bounds = Some((
            crate::sql::store::local::DEFAULT_MAX_BACKLOG_AGE,
            crate::sql::store::local::DEFAULT_MAX_BACKLOG_BYTES,
        ));
        self.store_outage_deadline = Some(crate::sql::store::local::DEFAULT_STORE_OUTAGE_DEADLINE);
        self
    }

    /// Kill switch (`design §11`): refuse store-master writes with 503 while
    /// leaving reads active.
    pub fn set_store_master_writes_paused(&self, paused: bool) {
        self.store_master_writes_paused
            .store(paused, std::sync::atomic::Ordering::Release);
    }

    /// Whether store-master writes are manually paused (`design §11`).
    pub fn store_master_writes_paused(&self) -> bool {
        self.store_master_writes_paused
            .load(std::sync::atomic::Ordering::Acquire)
    }
    /// Wire the shadow uploader's save hook (TC-1491). The default is
    /// [`NoopSink`](crate::sql::store::NoopSink); the node runtime calls this
    /// after [`SqlService::new`] when `[sql_store]` is enabled with a
    /// non-empty allowlist.
    pub fn with_shadow(mut self, shadow: Arc<dyn crate::sql::store::ShadowSink>) -> Self {
        self.shadow = shadow;
        self
    }

    /// Tell the shadow uploader a save landed. Synchronous and infallible:
    /// the sink only records the head.
    fn notify_shadow(&self, space: &SpaceId, db_name: &str, revision: i64, cid: &str) {
        self.shadow.notify(crate::sql::store::Notice {
            space: space.to_string(),
            db_id: db_name.to_string(),
            revision,
            cid: cid.to_string(),
        });
    }

    /// The checkpoint back-off (TC-2961): `first` after a failed or refused
    /// whole-checkpoint save, doubling per further failure up to `max`. The
    /// node keeps the defaults (30 s, 15 min); only tests lower them. Public
    /// only for the node-server tests: wiring it to node config is a
    /// behaviour change that needs review, since a zero back-off brings back
    /// the reload-and-retry loop TC-2961 removed.
    pub fn with_checkpoint_backoff(mut self, first: Duration, max: Duration) -> Self {
        self.checkpoint_backoff_bounds = (first, max);
        self
    }

    pub async fn execute(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        ability: String,
    ) -> Result<SqlExecutionResult, SqlError> {
        self.execute_with_growth(
            space,
            db_name,
            request,
            caveats,
            SqlAuthority::from(ability).with_ddl_policy(self.ddl_policy),
            GrowthPolicy::Allow,
        )
        .await
    }

    /// As [`Self::execute`], judging each statement against every SQL ability
    /// the invocation holds (TC-1581).
    pub async fn execute_authorized(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        authority: SqlAuthority,
    ) -> Result<SqlExecutionResult, SqlError> {
        self.execute_with_growth(
            space,
            db_name,
            request,
            caveats,
            authority.with_ddl_policy(self.ddl_policy),
            GrowthPolicy::Allow,
        )
        .await
    }

    /// Execute on a full space: refuse growth of either the live database or
    /// its durable representation. Successful writes replace checkpoint + WAL
    /// without increasing charged bytes; no-ops on absent databases do not
    /// materialize a checkpoint.
    pub async fn execute_without_growth(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        ability: String,
    ) -> Result<SqlExecutionResult, SqlError> {
        self.execute_with_growth(
            space,
            db_name,
            request,
            caveats,
            SqlAuthority::from(ability).with_ddl_policy(self.ddl_policy),
            GrowthPolicy::Forbid,
        )
        .await
    }

    /// As [`Self::execute_without_growth`], judging each statement against
    /// every SQL ability the invocation holds (TC-1581).
    pub async fn execute_without_growth_authorized(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        authority: SqlAuthority,
    ) -> Result<SqlExecutionResult, SqlError> {
        self.execute_with_growth(
            space,
            db_name,
            request,
            caveats,
            authority.with_ddl_policy(self.ddl_policy),
            GrowthPolicy::Forbid,
        )
        .await
    }

    /// Execute with the owner's remaining storage budget: a write that would
    /// grow the database by more than `remaining_bytes` is rolled back before
    /// COMMIT with [`SqlError::StorageWouldGrow`].
    pub async fn execute_with_budget(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        ability: String,
        remaining_bytes: u64,
    ) -> Result<SqlExecutionResult, SqlError> {
        self.execute_with_budget_authorized(
            space,
            db_name,
            request,
            caveats,
            SqlAuthority::from(ability),
            remaining_bytes,
        )
        .await
    }

    /// As [`Self::execute_with_budget`], judging each statement against every
    /// SQL ability the invocation holds (TC-1581). This is the entry point
    /// `/invoke` uses for a write inside the owner's remaining budget.
    pub async fn execute_with_budget_authorized(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        authority: SqlAuthority,
        remaining_bytes: u64,
    ) -> Result<SqlExecutionResult, SqlError> {
        self.execute_with_growth(
            space,
            db_name,
            request,
            caveats,
            authority.with_ddl_policy(self.ddl_policy),
            GrowthPolicy::Budget(remaining_bytes),
        )
        .await
    }

    async fn execute_with_growth(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        authority: SqlAuthority,
        growth: GrowthPolicy,
    ) -> Result<SqlExecutionResult, SqlError> {
        crate::request_telemetry::observe_space(space);
        self.ensure_not_store_hydrating(space, db_name)?;
        let guard = self.acquire_operation(space, db_name).await?;
        let (space, db_name) = (space.clone(), db_name.to_string());
        self.run_locked(guard, move |service| async move {
            service
                .execute_locked(&space, &db_name, request, caveats, authority, growth)
                .await
        })
        .await
    }

    /// The body of an execute, run on the operation task under the lock.
    /// Boxed so callers such as `run_locked` and `tokio::spawn` do not inline
    /// the full SQL execution state machine onto worker stacks in debug builds.
    async fn execute_locked(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        authority: SqlAuthority,
        growth: GrowthPolicy,
    ) -> Result<SqlExecutionResult, SqlError> {
        Box::pin(self.execute_locked_inner(space, db_name, request, caveats, authority, growth))
            .await
    }

    /// Whether the configured store-master gate enforces write leases; a
    /// lease-enforcing gate never grants a write without a deadline.
    fn store_gate_enforces_leases(&self) -> bool {
        self.store_gate
            .as_ref()
            .is_some_and(|gate| gate.enforces_leases())
    }

    async fn execute_locked_inner(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        authority: SqlAuthority,
        growth: GrowthPolicy,
    ) -> Result<SqlExecutionResult, SqlError> {
        self.ensure_not_store_hydrating(space, db_name)?;
        let key = (space.to_string(), db_name.to_string());
        let mut authority = authority;
        let store_master_lease = match self.mode_access(space, db_name).await? {
            crate::sql::store::local::ModeAccess::PgMaster => None,
            crate::sql::store::local::ModeAccess::CuttingOver => {
                if request.may_mutate(caveats.as_ref()) {
                    return Err(SqlError::Unavailable);
                }
                authority = authority.with_store_master_write_lease(StoreMasterWriteLease::Denied);
                None
            }
            crate::sql::store::local::ModeAccess::CopyingBack => {
                if request.may_mutate(caveats.as_ref()) {
                    return Err(SqlError::Unavailable);
                }
                Some(StoreMasterWriteLease::Denied)
            }
            crate::sql::store::local::ModeAccess::Fenced => return Err(SqlError::Unavailable),
            crate::sql::store::local::ModeAccess::StoreMaster {
                lease_valid_for_write,
                lease_deadline,
                ..
            } => Some(match (lease_valid_for_write, lease_deadline) {
                (true, Some(deadline)) => StoreMasterWriteLease::ValidUntil(deadline),
                (true, None) if !self.store_gate_enforces_leases() => {
                    StoreMasterWriteLease::Unconstrained
                }
                _ => StoreMasterWriteLease::Denied,
            }),
        };
        if let Some(write_lease) = store_master_lease {
            return Box::pin(self.execute_store_master(
                space,
                db_name,
                request,
                caveats,
                authority,
                growth,
                write_lease,
            ))
            .await;
        }
        // TC-2961: before hydration, so a backed-off database is not reloaded.
        if request.is_write(caveats.as_ref()) {
            if let Some(error) = self.checkpoint_backoff_error(&key) {
                return Err(error);
            }
        }
        // Whatever the request still holds of the disk budget is released once
        // its outcome is known: after the durable save, or its failure.
        let _reservation = ReservationGuard::new(
            self.durability.budget.clone(),
            format!("{}/{}", key.0, key.1),
        );
        let mut handle = self.handle(space, db_name).await?;
        begin_write()?;

        let result = match handle
            .execute_authorized(
                request.clone(),
                caveats.clone(),
                authority.clone(),
                self.admitted_growth(&key, growth),
            )
            .await
        {
            Err(SqlError::Internal(ref msg)) if msg.contains("Database actor not available") => {
                // Actor is dead — remove stale entry and respawn
                tracing::warn!("Dead SQL actor detected, respawning");
                self.evict_dead_actor(&key, &handle);
                handle = self.handle(space, db_name).await?;
                handle
                    .execute_authorized(
                        request,
                        caveats,
                        authority,
                        self.admitted_growth(&key, growth),
                    )
                    .await
            }
            other => other,
        };
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                if (growth == GrowthPolicy::Forbid
                    && self.expectation(&key).await? == ArtifactExpectation::Absent)
                    // The disk failed the commit: its WAL is not to be trusted
                    // (Postgres never saw the write), so start over from it.
                    || matches!(error, SqlError::CommitFailed)
                {
                    self.discard_local_state(&key).await?;
                }
                return Err(error);
            }
        };

        if !result.write_targets.is_empty() {
            if growth == GrowthPolicy::Forbid
                && self.expectation(&key).await? == ArtifactExpectation::Absent
            {
                // The actor's guard admitted no new pages. Serializing this
                // empty database would nevertheless create a charged header.
                // Discard the transient actor and its local cache without charging it.
                self.discard_local_state(&key).await?;
                return Ok(result);
            }
            let (persisted, write_may_have_applied) =
                track_writes(self.persist_write(space, db_name, &handle, growth)).await;
            if let Err(e) = persisted {
                self.discard_local_state(&key).await?;
                // A lost connection or an expired transfer after the artifact
                // write was sent: the write may be durable, so a blind retry
                // could apply it twice (TC-1054, TC-1274).
                return Err(match e {
                    SqlError::Unavailable | SqlError::Busy(_) if write_may_have_applied => {
                        request_telemetry::note_outcome_unknown(
                            Service::Sql,
                            request_telemetry::db_hash("sql", space, db_name),
                        );
                        SqlError::OutcomeUnknown
                    }
                    e => e,
                });
            }
        }

        Ok(result)
    }

    #[cfg(test)]
    pub(crate) async fn operation_is_free(&self, space: &SpaceId, db_name: &str) -> bool {
        self.operation_lock(space, db_name).await.try_lock().is_ok()
    }

    async fn operation_lock(&self, space: &SpaceId, db_name: &str) -> Arc<OperationLock> {
        self.operation_lock_by_key((space.to_string(), db_name.to_string()))
            .await
    }

    pub(super) async fn operation_lock_by_key(&self, key: (String, String)) -> Arc<OperationLock> {
        let mut registry = self.operation_locks.lock().await;
        registry.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = registry.get(&key).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(OperationLock::new(()));
        registry.insert(key, Arc::downgrade(&lock));
        lock
    }

    /// Take the operation lock for (space, db), waiting at most the lock
    /// bound (or the request deadline).
    async fn acquire_operation(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<OwnedMutexGuard<()>, SqlError> {
        let lock = self.operation_lock(space, db_name).await;
        let _queue = sqlx_core::request_telemetry::SqlQueueTimer::new();
        self.bounded(
            (space, db_name),
            || SqlBusyStage::LockWait,
            self.bounds.lock_wait,
            lock.lock_owned(),
        )
        .await
    }

    /// Run `operation` under the operation lock on its own task (TC-1274).
    ///
    /// The task owns the guard, so a caller that goes away (its future
    /// dropped by a deadline, an aborted handler) can never stop the work
    /// midway: hydration writes, the actor's statement and the durable save
    /// that must follow it all complete, and the lock is released when they
    /// have. Before its write starts, the task stops at the request's
    /// deadline by itself (see [`begin_write`]).
    async fn run_locked<T, F, Fut>(
        &self,
        guard: OwnedMutexGuard<()>,
        operation: F,
    ) -> Result<T, SqlError>
    where
        T: Send + 'static,
        F: FnOnce(SqlService) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, SqlError>> + Send + 'static,
    {
        // The operation task outlives this future if it is dropped, so it
        // never runs inside a retry attempt (TC-2610).
        crate::db_retry::refuse_in_retry_attempt("sql_operation_task")
            .map_err(|error| SqlError::Internal(error.to_string()))?;
        let service = self.clone();
        // The operation task does not inherit task-locals: carry the
        // overload signal across the spawn.
        let overload = crate::db_retry::overload();
        let task = crate::db_retry::within_overload(
            overload,
            request_cancel::within(request_cancel::current(), async move {
                let _guard = guard;
                operation(service).await
            }),
        )
        .instrument(tracing::Span::current());
        let joined = match request_telemetry::current() {
            Some(context) => tokio::spawn(request_telemetry::scope(context, task)).await,
            None => tokio::spawn(task).await,
        };
        match joined {
            Ok(result) => result,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(error) => Err(SqlError::Internal(format!(
                "SQL operation task ended early: {error}"
            ))),
        }
    }

    /// Wait for `future` at most `bound`, or until the request deadline while
    /// the request has not started writing (TC-1274). `stage` names what
    /// was being waited on when the bound expired.
    async fn bounded<T>(
        &self,
        db: (&SpaceId, &str),
        stage: impl Fn() -> SqlBusyStage,
        bound: Duration,
        future: impl Future<Output = T>,
    ) -> Result<T, SqlError> {
        let started = Instant::now();
        let context = request_cancel::current().filter(|context| context.is_open());
        if let Some(context) = &context {
            context.set_stage(stage().into());
        }
        let bound_end = started + bound;
        let deadline = context
            .as_ref()
            .map(|context| context.deadline())
            .filter(|deadline| *deadline < bound_end);
        let waited = tokio::time::timeout_at(deadline.unwrap_or(bound_end), future).await;
        if let Some(context) = &context {
            context.set_stage(request_cancel::Stage::Other);
        }
        match (waited, context) {
            (Ok(output), _) => Ok(output),
            (Err(_), Some(context)) if deadline.is_some() => {
                context.set_stage(stage().into());
                // Logged once, by whichever of this wait and the route's
                // deadline claims the cut first.
                context.cut();
                note_busy(KIND_REQUEST_TIMEOUT, Some(db));
                Err(SqlError::RequestTimeout)
            }
            (Err(_), _) => {
                let stage = stage();
                log_busy(stage, bound, started.elapsed());
                note_busy(stage.as_str(), Some(db));
                Err(SqlError::Busy(stage))
            }
        }
    }

    /// Read-only compatibility command; the core actor rejects withdrawn mutations.
    pub async fn meeting_publication(
        &self,
        space: &SpaceId,
        command: serde_json::Value,
    ) -> Result<SqlExecutionResult, SqlError> {
        crate::request_telemetry::observe_space(space);
        self.ensure_not_store_hydrating(space, super::publication::DATABASE)?;
        let guard = self
            .acquire_operation(space, super::publication::DATABASE)
            .await?;
        let space = space.clone();
        self.run_locked(guard, move |service| async move {
            service.meeting_publication_locked(&space, command).await
        })
        .await
    }

    async fn meeting_publication_locked(
        &self,
        space: &SpaceId,
        command: serde_json::Value,
    ) -> Result<SqlExecutionResult, SqlError> {
        let db_name = super::publication::DATABASE;
        self.ensure_not_store_hydrating(space, db_name)?;
        let key = (space.to_string(), db_name.to_string());
        // A publication write is saved to the Postgres artifact below, which a
        // store-master database never touches (its working copy is the only
        // copy): refuse it there rather than write a second, divergent one.
        if command["operation"] != "capabilities" {
            match self.mode_access(space, db_name).await? {
                crate::sql::store::local::ModeAccess::PgMaster => {}
                crate::sql::store::local::ModeAccess::Fenced => {
                    return Err(SqlError::Unavailable);
                }
                crate::sql::store::local::ModeAccess::CuttingOver
                | crate::sql::store::local::ModeAccess::CopyingBack
                | crate::sql::store::local::ModeAccess::StoreMaster { .. } => {
                    return Err(SqlError::InvalidStatement(
                        "publication commands are not available on a store-master database".into(),
                    ));
                }
            }
        }
        let handle = self.handle(space, db_name).await?;
        if command["operation"] != "capabilities" && self.checkpoint_over_save_limit(&key) {
            return Err(SqlError::DatabaseReadOnlySizeLimit);
        }
        begin_write()?;
        let result = handle.publication(command).await?;
        if !result.write_targets.is_empty() {
            if let Err(error) = self
                .persist_write(space, db_name, &handle, GrowthPolicy::Allow)
                .await
            {
                self.discard_local_state(&key).await?;
                return Err(error);
            }
        }
        Ok(result)
    }

    /// Export a durable database to a temporary file without buffering the
    /// whole SQLite image in RAM (TC-2930 / TC-2917). Enforces `max_read_bytes`,
    /// reserves the temporary backup file in [`DiskBudget`], and bounds the
    /// number of responses holding files. Local disk streaming does not
    /// consume a PostgreSQL large-transfer slot.
    pub async fn export_file(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<SqlExportFile, SqlError> {
        crate::request_telemetry::observe_space(space);
        self.ensure_not_store_hydrating(space, db_name)?;
        let export_slot = self.acquire_export_slot(space)?;
        let _operation_guard = self.acquire_operation(space, db_name).await?;
        self.ensure_not_store_hydrating(space, db_name)?;
        let key = (space.to_string(), db_name.to_string());
        let max_read = self.artifact_repository.max_read_bytes();

        let export_local = match self.mode_access(space, db_name).await? {
            crate::sql::store::local::ModeAccess::Fenced => return Err(SqlError::Unavailable),
            crate::sql::store::local::ModeAccess::StoreMaster { .. }
            | crate::sql::store::local::ModeAccess::CopyingBack => true,
            crate::sql::store::local::ModeAccess::PgMaster
            | crate::sql::store::local::ModeAccess::CuttingOver => false,
        };
        if export_local {
            self.check_store_master_purge_fence(space).await?;
            let handle = self.local_handle(space, db_name).await?;
            let estimated = self.estimate_snapshot_bytes(space, db_name, &key);
            if max_read != 0 && estimated > max_read {
                return Err(SqlError::DatabaseTooLargeToLoad);
            }
            let disk_reservation = self.reserve_temp_disk("export", estimated)?;
            let file = handle.export_file().await?;
            let len = file
                .as_file()
                .metadata()
                .map_err(|e| SqlError::Internal(e.to_string()))?
                .len();
            if max_read != 0 && len > max_read {
                return Err(SqlError::DatabaseTooLargeToLoad);
            }
            return Ok(SqlExportFile {
                file,
                len,
                _disk_reservation: disk_reservation,
                _export_slot: export_slot,
            });
        }

        let load_meta = || async {
            self.bounded(
                (space, db_name),
                || SqlBusyStage::ArtifactTransfer,
                self.bounds.artifact_transfer,
                self.artifact_repository.load_meta("sql", &key.0, db_name),
            )
            .await?
            .map_err(request_artifact_error(space, db_name))
        };
        let meta = match load_meta().await? {
            Some(meta) => meta,
            None if local_file::to_take_over(&self.cache_path(space, db_name)).await? => {
                self.handle(space, db_name).await?;
                load_meta().await?.ok_or(SqlError::DatabaseNotFound)?
            }
            None => return Err(SqlError::DatabaseNotFound),
        };

        let meta_bytes = [
            meta.size_bytes,
            meta.checkpoint_size_bytes,
            meta.delta_size_bytes,
        ]
        .into_iter()
        .map(|b| u64::try_from(b).unwrap_or(0))
        .max()
        .unwrap_or(0);
        if max_read != 0 && meta_bytes > max_read {
            return Err(SqlError::DatabaseTooLargeToLoad);
        }

        // Hydrate / obtain the live actor before exporting: cold hydration
        // acquires its own large-transfer permit when needed.
        let handle = match self.databases.get(&key).map(|h| h.clone()) {
            Some(existing) => existing,
            None => self.handle(space, db_name).await?,
        };
        let export_bytes = meta_bytes.max(self.estimate_snapshot_bytes(space, db_name, &key));
        if max_read != 0 && export_bytes > max_read {
            return Err(SqlError::DatabaseTooLargeToLoad);
        }
        let disk_reservation = self.reserve_temp_disk("export", export_bytes)?;

        let file = match handle.export_file().await {
            Err(SqlError::Internal(ref msg)) if msg.contains("Database actor not available") => {
                // Actor is dead — re-hydrate before retrying the local backup.
                tracing::warn!("Dead SQL actor detected during export, removing");
                drop(disk_reservation);
                self.evict_dead_actor(&key, &handle);
                let fresh = self.handle(space, db_name).await?;
                let disk_reservation = self.reserve_temp_disk("export", export_bytes)?;
                let file = fresh.export_file().await?;
                let len = file
                    .as_file()
                    .metadata()
                    .map_err(|e| SqlError::Internal(e.to_string()))?
                    .len();
                if max_read != 0 && len > max_read {
                    return Err(SqlError::DatabaseTooLargeToLoad);
                }
                return Ok(SqlExportFile {
                    file,
                    len,
                    _disk_reservation: disk_reservation,
                    _export_slot: export_slot,
                });
            }
            other => other?,
        };
        let len = file
            .as_file()
            .metadata()
            .map_err(|e| SqlError::Internal(e.to_string()))?
            .len();
        if max_read != 0 && len > max_read {
            return Err(SqlError::DatabaseTooLargeToLoad);
        }
        Ok(SqlExportFile {
            file,
            len,
            _disk_reservation: disk_reservation,
            _export_slot: export_slot,
        })
    }

    /// Export a durable database without persisting changes. A cached actor
    /// created by a query or rejected write does not establish its existence.
    pub async fn export(&self, space: &SpaceId, db_name: &str) -> Result<Vec<u8>, SqlError> {
        self.export_file(space, db_name).await?.read_all()
    }

    /// Drop `dead` from the registry so the next `handle` hydrates a fresh
    /// actor. The registry may by now hold a LIVE replacement that a sibling
    /// request already respawned, and an unconditional remove would evict it
    /// and force another hydration per sibling; so only `dead` itself, or an
    /// entry whose actor has already exited, is removed.
    fn evict_dead_actor(&self, key: &(String, String), dead: &DatabaseHandle) {
        self.databases.remove_if(key, |_, registered| {
            registered.is_same_actor(dead) || registered.is_closed()
        });
    }

    pub fn db_name_from_path(path: Option<&str>) -> String {
        crate::database_identity::logical_name(path)
    }

    /// The pre-N2 selector, for N3's explicit legacy-artifact inventory only.
    pub fn legacy_db_name_from_path(path: Option<&str>) -> String {
        crate::database_identity::legacy_sql_name(path)
    }

    /// Resolve the live actor for `key`, hydrating the on-disk cache first if
    /// there is none.
    ///
    /// Hydration deletes and rewrites the very files a running actor reads BY
    /// PATH, and two hydrations of one database interleave their writes, so at
    /// most one hydration per (space, db) is in flight, it runs only while there
    /// is no actor, and it publishes its actor before it retires. Both
    /// properties are load-bearing: hydrating concurrently with another
    /// hydration, or under a live actor, is how a database silently reverts to
    /// an older checkpoint.
    ///
    /// The hydration runs on its own task, which no caller can cancel (its
    /// cache writes must not be orphaned, TC-1274). Callers join it: each waits
    /// at most its hydration bound and then answers busy, while the hydration
    /// keeps going under `hydration_max`, so the next request finds the
    /// database warm.
    async fn handle(&self, space: &SpaceId, db_name: &str) -> Result<DatabaseHandle, SqlError> {
        let key = (space.to_string(), db_name.to_string());
        match self.mode_access(space, db_name).await? {
            crate::sql::store::local::ModeAccess::Fenced => return Err(SqlError::Unavailable),
            crate::sql::store::local::ModeAccess::StoreMaster { .. }
            | crate::sql::store::local::ModeAccess::CopyingBack => {
                return self.local_handle(space, db_name).await;
            }
            crate::sql::store::local::ModeAccess::PgMaster
            | crate::sql::store::local::ModeAccess::CuttingOver => {}
        }
        let started = Instant::now();
        // A hydration that ends `Ready` has published its actor, but an actor
        // that cannot open its files deregisters itself at once. Hydrate at
        // most twice, as before TC-1274, rather than reload the artifact in a
        // loop while holding the operation lock.
        for _ in 0..MAX_HYDRATIONS {
            if let Some(handle) = self.databases.get(&key).map(|h| h.clone()) {
                return Ok(handle);
            }
            // A cold hydration runs on its own task, which a retry owner's
            // budget could not stop (TC-2610).
            crate::db_retry::refuse_in_retry_attempt("sql_hydration_task")
                .map_err(|error| SqlError::Internal(error.to_string()))?;
            let (flight, start) = {
                let mut flights = self
                    .hydrations
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Checked again under the registry: a hydration publishes its
                // actor before it leaves the registry.
                if let Some(handle) = self.databases.get(&key).map(|h| h.clone()) {
                    return Ok(handle);
                }
                match flights.get(&key) {
                    Some(flight) => (flight.clone(), None),
                    None => {
                        let (flight, start) = self.prepare_hydration(space, db_name);
                        flights.insert(key.clone(), flight.clone());
                        (flight, Some(start))
                    }
                }
            };
            // Spawned only after the registry lock is released: if the
            // runtime is shutting down, the task is dropped at once and its
            // guard takes that lock to retire the entry.
            if let Some(start) = start {
                start();
            }
            match self.join_hydration(flight, space, db_name).await? {
                HydrationOutcome::Ready => continue,
                HydrationOutcome::SpaceDeleted => return Err(SqlError::SpaceDeleted),
                HydrationOutcome::Unavailable(kind) => {
                    note_unavailable(kind, space, db_name);
                    return Err(SqlError::Unavailable);
                }
                HydrationOutcome::Failed(message) => return Err(SqlError::Internal(message)),
                HydrationOutcome::TooLarge => return Err(SqlError::DatabaseTooLargeToLoad),
                HydrationOutcome::Refused(answer) => return Err(answer()),
                HydrationOutcome::TimedOut => {
                    log_busy(
                        SqlBusyStage::ArtifactTransfer,
                        self.bounds.hydration_max,
                        started.elapsed(),
                    );
                    return Err(SqlError::Busy(SqlBusyStage::ArtifactTransfer));
                }
            }
        }
        if let Some(handle) = self.databases.get(&key).map(|h| h.clone()) {
            return Ok(handle);
        }
        Err(SqlError::Internal(
            "database actor did not start after hydration".into(),
        ))
    }

    /// Wait for a hydration to end, at most the hydration bound.
    async fn join_hydration(
        &self,
        flight: HydrationFlight,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<HydrationOutcome, SqlError> {
        let HydrationFlight { phase, mut outcome } = flight;
        let stage = || match phase.load(Ordering::Acquire) {
            PHASE_LOADING => SqlBusyStage::ArtifactTransfer,
            _ => SqlBusyStage::Hydration,
        };
        let _queue = sqlx_core::request_telemetry::SqlQueueTimer::new();
        let ended = self
            .bounded((space, db_name), stage, self.bounds.hydration_wait, async {
                outcome
                    .wait_for(Option::is_some)
                    .await
                    .map(|ended| ended.clone())
            })
            .await?;
        Ok(match ended {
            Ok(Some(outcome)) => outcome,
            _ => HydrationOutcome::Failed("database hydration ended without an outcome".into()),
        })
    }

    /// Prepare the hydration of (space, db) and the call that spawns it.
    /// Prepared under the registry lock; spawn it after releasing the lock.
    fn prepare_hydration(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> (HydrationFlight, impl FnOnce()) {
        let (sender, outcome) = tokio::sync::watch::channel(None);
        let phase = Arc::new(AtomicU8::new(PHASE_LOADING));
        let retire = RetireFlight {
            service: self.clone(),
            key: (space.to_string(), db_name.to_string()),
            phase: Arc::clone(&phase),
            sender: Some(sender),
        };
        let service = self.clone();
        let (space, db_name) = (space.clone(), db_name.to_string());
        // The flight task does not inherit the caller's task-locals: carry
        // the overload signal across the spawn.
        let overload = crate::db_retry::overload();
        // Boxed here, before the caller holds the unspawned task: inline, all
        // of `hydrate` is part of `handle`, and so of every `/invoke`, whose
        // future overflows the test threads' stacks in debug builds.
        let hydration = Box::pin(async move {
            let ended = service.hydrate(&space, &db_name, &retire.phase).await;
            retire.finish(ended);
        });
        let task = crate::db_retry::within_overload(overload, hydration)
            .instrument(tracing::Span::current());
        let telemetry = request_telemetry::current();
        let start = move || match telemetry {
            Some(context) => drop(tokio::spawn(request_telemetry::scope(context, task))),
            None => drop(tokio::spawn(task)),
        };
        (HydrationFlight { phase, outcome }, start)
    }

    /// Stream the durable artifact into the cache, seed it and spawn the actor.
    /// Only the streaming read is bounded (`hydration_max`): it stages temp
    /// files that a timeout simply drops, while the commit after it is local
    /// and must finish once begun.
    async fn hydrate(&self, space: &SpaceId, db_name: &str, phase: &AtomicU8) -> HydrationOutcome {
        let cache_path = self.cache_path(space, db_name);
        sweep_stale_staging(&[&cache_path, &sql_wal_path(&cache_path)]).await;
        let mut sink = CacheFileSink::new(
            "sql",
            format!("{space}/{db_name}"),
            cache_path.clone(),
            sql_wal_path(&cache_path),
            is_sqlite_database,
            is_sqlite_wal,
        );
        // Read before anything is loaded: whatever the repository holds, a
        // take-over that did not finish decides what may replace the file.
        let mut takeover = match self.pending_takeover(space, db_name).await {
            Ok(takeover) => takeover,
            Err(outcome) => return outcome,
        };
        let meta = match self.load_artifact(space, db_name, &mut sink).await {
            Ok(None) => {
                self.take_over_local_file(space, db_name, &mut takeover, &mut sink)
                    .await
            }
            loaded => loaded,
        };
        let meta = match meta {
            Ok(meta) => meta,
            Err(outcome) => return outcome,
        };
        let saved = meta.is_some();
        phase.store(PHASE_WRITING, Ordering::Release);
        let seeded = match takeover {
            Some(takeover) => {
                self.finish_takeover(space, db_name, takeover, meta, sink)
                    .await
            }
            None => self
                .seed_cache(space, db_name, meta, sink)
                .await
                .map_err(|error| hydration_failure(error, "other")),
        };
        if let Err(outcome) = seeded {
            return outcome;
        }
        self.databases
            .entry((space.to_string(), db_name.to_string()))
            .or_insert_with(|| {
                spawn_service_actor(
                    space.to_string(),
                    db_name.to_string(),
                    self.base_path.clone(),
                    self.memory_threshold,
                    self.databases.clone(),
                    self.durability.clone(),
                    saved,
                )
            });
        HydrationOutcome::Ready
    }

    /// Stream the saved copy into `sink`, at most for `hydration_max`.
    async fn load_artifact(
        &self,
        space: &SpaceId,
        db_name: &str,
        sink: &mut CacheFileSink,
    ) -> Result<Option<ArtifactMeta>, HydrationOutcome> {
        // The metadata read, the first statement of a cold hydration, is
        // retried once by the owner when its pooled connection was lost; the
        // payload reads that follow are not.
        let repository = MetaRetry {
            inner: self.artifact_repository.as_ref(),
            policy: self.retry_policy.clone(),
        };
        let load_started = Instant::now();
        let loaded = tokio::time::timeout(
            self.bounds.hydration_max,
            read_artifact(&repository, "sql", &space.to_string(), db_name, sink),
        )
        .await;
        log_slow_hydration_load(load_started.elapsed());
        match loaded {
            Ok(Ok(meta)) => Ok(meta),
            Ok(Err(error)) => {
                let kind = unavailable_kind(&error).unwrap_or("other");
                Err(hydration_failure(artifact_error_to_sql(error), kind))
            }
            Err(_) => {
                tracing::warn!(
                    service = "sql",
                    error_class = "hydration_timeout",
                    bound_ms = self.bounds.hydration_max.as_millis() as u64,
                    "Database hydration gave up loading its artifact"
                );
                Err(HydrationOutcome::TimedOut)
            }
        }
    }

    /// Replace the cache files with the verified artifact staged in `sink`.
    /// Without one, the database starts empty, unless there is a file that
    /// holds a database: that was to be taken over.
    async fn seed_cache(
        &self,
        space: &SpaceId,
        db_name: &str,
        meta: Option<ArtifactMeta>,
        mut sink: CacheFileSink,
    ) -> Result<(), SqlError> {
        let key = (space.to_string(), db_name.to_string());
        if self
            .databases
            .get(&key)
            .is_some_and(|h| h.is_store_master())
            || matches!(
                self.mode_access(space, db_name).await?,
                crate::sql::store::local::ModeAccess::StoreMaster { .. }
                    | crate::sql::store::local::ModeAccess::CopyingBack
                    | crate::sql::store::local::ModeAccess::Fenced
            )
        {
            return Err(SqlError::Unavailable);
        }
        let cache_path = self.cache_path(space, db_name);
        match meta {
            Some(meta) => {
                tracing::info!(
                    service = "sql",
                    revision = meta.revision,
                    storage_mode = %meta.storage_mode,
                    bytes = meta.checkpoint_size_bytes,
                    delta_bytes = meta.delta_size_bytes,
                    logical_bytes = meta.size_bytes,
                    content_hash = %meta.content_hash,
                    checkpoint_content_hash = %meta.checkpoint_content_hash,
                    "Loaded database artifact"
                );
                #[cfg(test)]
                if self.load_seam.armed.swap(false, Ordering::AcqRel) {
                    self.load_seam.reached.notify_one();
                    self.load_seam.resume.notified().await;
                }
                remove_sql_cache_files(&cache_path).await?;
                sink.commit()
                    .await
                    .map_err(|e| SqlError::Internal(e.to_string()))?;
                self.lineage.insert(
                    key,
                    LoadedLineage {
                        checkpoint_size_bytes: meta.checkpoint_size_bytes.max(0) as u64,
                        expectation: ArtifactExpectation::Derived {
                            revision: meta.revision,
                            checkpoint_content_hash: meta.checkpoint_content_hash,
                        },
                    },
                );
                Ok(())
            }
            None => {
                if local_file::holds_database(&cache_path).await? {
                    return Err(SqlError::Unavailable);
                }
                tracing::info!(
                    service = "sql",
                    "No durable database artifact; starting from an empty database"
                );
                remove_sql_cache_files(&cache_path).await?;
                self.lineage.insert(
                    key,
                    LoadedLineage {
                        expectation: ArtifactExpectation::Absent,
                        checkpoint_size_bytes: 0,
                    },
                );
                Ok(())
            }
        }
    }

    fn cache_path(&self, space: &SpaceId, db_name: &str) -> PathBuf {
        PathBuf::from(&self.base_path)
            .join(space.to_string())
            .join(format!("{}.db", db_name))
    }

    async fn discard_local_state(&self, key: &(String, String)) -> Result<(), SqlError> {
        // Store-master working copies hold the freshest acknowledged writes
        // and are never overwritten or deleted on discard paths (design §5.2).
        if self.databases.get(key).is_some_and(|h| h.is_store_master()) {
            return Err(SqlError::Unavailable);
        }
        if let Some(gate) = &self.store_gate {
            let db_ref = crate::sql::store::key::DbRef {
                space: &key.0,
                db_id: &key.1,
            };
            if !matches!(
                gate.mode_access(&db_ref).await,
                Ok(crate::sql::store::local::ModeAccess::PgMaster)
            ) {
                return Err(SqlError::Unavailable);
            }
        }
        // The actor and its lineage leave together: both entries are dropped
        // before shutdown is awaited, so a failing shutdown cannot leave a
        // lineage without an actor (or an actor without a lineage).
        let handle = self.databases.remove(key).map(|(_, handle)| handle);
        // Only a database with a saved copy has a file of its own here. One
        // without is in memory, and a file under its name may be the only
        // copy of its data.
        let has_saved_copy = self
            .lineage
            .remove(key)
            .is_some_and(|(_, loaded)| loaded.expectation != ArtifactExpectation::Absent);
        if let Some(handle) = handle {
            // Wait for the connection to close before unlinking its cache:
            // an exit-time flush must not race the next durable hydration.
            handle.shutdown().await?;
        }
        if !has_saved_copy {
            return Ok(());
        }
        let cache_path = PathBuf::from(&self.base_path)
            .join(&key.0)
            .join(format!("{}.db", key.1));
        remove_sql_cache_files(&cache_path).await
    }

    /// What the actor for `key` derives from.
    ///
    /// Every actor is created by `handle`, which records this during hydration,
    /// so a live actor always has an entry. A missing one means the actor
    /// outlived its record: its state cannot be asserted against the durable
    /// artifact, so it is discarded and the request fails.
    async fn expectation(&self, key: &(String, String)) -> Result<ArtifactExpectation, SqlError> {
        if let Some(expectation) = self.lineage.get(key).map(|entry| entry.expectation.clone()) {
            return Ok(expectation);
        }
        tracing::error!(
            service = "sql",
            "No recorded artifact lineage for a live database; discarding the actor"
        );
        self.discard_local_state(key).await?;
        Err(SqlError::Internal(
            "Database lineage missing for live actor".into(),
        ))
    }

    fn reserve_temp_disk(
        &self,
        kind: &str,
        bytes: u64,
    ) -> Result<Option<ReservationGuard>, SqlError> {
        if self.durability.min_free_bytes == 0 || bytes == 0 {
            return Ok(None);
        }
        let id = NEXT_TEMP_RESERVATION_ID.fetch_add(1, Ordering::Relaxed);
        let reservation_key = format!("sql-{kind}:{id}");
        let dir = existing_ancestor(Path::new(&self.base_path));
        match self.durability.budget.reserve(
            &reservation_key,
            bytes,
            0,
            self.durability.free_space.as_ref(),
            dir,
            self.durability.min_free_bytes,
        ) {
            Ok(()) => Ok(Some(ReservationGuard::new(
                Arc::clone(&self.durability.budget),
                reservation_key,
            ))),
            Err(ReservationRefused::Headroom) => Err(SqlError::DiskHeadroom),
            Err(ReservationRefused::Unknown) => Err(SqlError::Internal(
                "could not read the free disk space".into(),
            )),
        }
    }

    fn estimate_snapshot_bytes(
        &self,
        space: &SpaceId,
        db_name: &str,
        key: &(String, String),
    ) -> u64 {
        let lineage_bytes = self
            .lineage
            .get(key)
            .map_or(0, |entry| entry.checkpoint_size_bytes);
        let cache = self.cache_path(space, db_name);
        let main_bytes = std::fs::metadata(&cache).map_or(0, |m| m.len());
        let wal_bytes = std::fs::metadata(sql_wal_path(&cache)).map_or(0, |m| m.len());
        lineage_bytes.max(main_bytes.saturating_add(wal_bytes))
    }

    fn checkpoint_over_save_limit(&self, key: &(String, String)) -> bool {
        let limit = self
            .artifact_repository
            .effective_max_write_bytes("sql", &key.0, &key.1);
        limit != 0
            && self
                .lineage
                .get(key)
                .is_some_and(|entry| entry.checkpoint_size_bytes > limit)
    }

    fn admitted_growth(&self, key: &(String, String), growth: GrowthPolicy) -> GrowthPolicy {
        if self.checkpoint_over_save_limit(key) {
            GrowthPolicy::ReadOnlySaveLimit
        } else {
            growth
        }
    }

    /// The error a write to `key` gets while its checkpoint back-off lasts
    /// (TC-2961): the refusal or failure its last whole-checkpoint save met.
    fn checkpoint_backoff_error(&self, key: &(String, String)) -> Option<SqlError> {
        let backoff = *self.checkpoint_backoff.get(key)?;
        (Instant::now() < backoff.until).then(backoff.answer)
    }

    /// Start or lengthen `key`'s back-off after its whole-checkpoint save met
    /// `error`: the first back-off, doubled per further failure up to the cap.
    fn back_off_checkpoint(&self, key: &(String, String), error: &SqlError) {
        let (failures, delay) = self.back_off(key, error);
        tracing::warn!(
            service = "sql",
            failures,
            refused = matches!(
                error,
                SqlError::DatabaseSizeLimit | SqlError::StorageWouldGrow
            ),
            retry_after_ms = delay.as_millis() as u64,
            "Database checkpoint save failed; refusing its writes until the back-off ends"
        );
    }

    /// The failures of `key` so far, and how long its back-off lasts.
    fn back_off(&self, key: &(String, String), error: &SqlError) -> (u32, Duration) {
        let (first, max) = self.checkpoint_backoff_bounds;
        let failures = self
            .checkpoint_backoff
            .get(key)
            .map_or(0, |backoff| backoff.failures)
            .saturating_add(1);
        let factor = 1_u32.checked_shl(failures - 1).unwrap_or(u32::MAX);
        let delay = first.saturating_mul(factor).min(max);
        self.checkpoint_backoff.insert(
            key.clone(),
            CheckpointBackoff {
                failures,
                until: Instant::now() + delay,
                answer: refusal(error),
            },
        );
        (failures, delay)
    }

    /// [`Self::persist_write`], timed: a durable save that runs past
    /// [`ARTIFACT_SAVE_SLOW_THRESHOLD`] is logged, whether it then succeeds,
    /// fails or is cut at the `artifact_transfer` bound (TC-4519).
    async fn persist_write(
        &self,
        space: &SpaceId,
        db_name: &str,
        handle: &DatabaseHandle,
        growth: GrowthPolicy,
    ) -> Result<(), SqlError> {
        let started = Instant::now();
        let mut shape = ArtifactSaveShape::default();
        let first = self
            .lineage
            .get(&(space.to_string(), db_name.to_string()))
            .is_some_and(|loaded| loaded.expectation == ArtifactExpectation::Absent);
        let persisted = self
            .persist_write_untimed(space, db_name, handle, growth, &mut shape)
            .await;
        log_slow_artifact_save(started.elapsed(), shape);
        if first && persisted.is_ok() {
            // Now it may have a file. If the actor is gone, the next one
            // starts from the saved copy.
            let _ = handle.saved().await;
        }
        persisted
    }

    async fn persist_write_untimed(
        &self,
        space: &SpaceId,
        db_name: &str,
        handle: &DatabaseHandle,
        growth: GrowthPolicy,
        shape: &mut ArtifactSaveShape,
    ) -> Result<(), SqlError> {
        let key = (space.to_string(), db_name.to_string());
        let expected = self.expectation(&key).await?;

        if self
            .artifact_repository
            .chunked_checkpoints("sql", &key.0, db_name)
        {
            let wal = if growth != GrowthPolicy::Forbid && expected != ArtifactExpectation::Absent {
                handle.wal_snapshot(MAX_WAL_DELTA_BYTES as u64).await?
            } else {
                None
            };
            let is_wal = wal.is_some();
            let (_snapshot_disk, snapshot) = match wal {
                Some(wal) => (None, wal),
                None => {
                    // Before its first save a database has neither a saved
                    // size nor a file: only its actor knows how large it is.
                    let est = if expected == ArtifactExpectation::Absent {
                        handle.size().await?
                    } else {
                        self.estimate_snapshot_bytes(space, db_name, &key)
                    };
                    let guard = self.reserve_temp_disk("snapshot", est)?;
                    (guard, handle.snapshot().await?)
                }
            };
            let bytes = snapshot
                .as_file()
                .metadata()
                .map_err(|e| SqlError::Internal(e.to_string()))?
                .len();
            *shape = ArtifactSaveShape { bytes, wal: is_wal };
            if growth == GrowthPolicy::Forbid {
                let durable = self
                    .artifact_repository
                    .load_meta("sql", &key.0, db_name)
                    .await
                    .map_err(request_artifact_error(space, db_name))?
                    .map_or(0, |m| m.size_bytes.max(0) as u64);
                if bytes > durable {
                    return Err(SqlError::StorageWouldGrow);
                }
            }
            let outcome = self
                .bounded(
                    (space, db_name),
                    || SqlBusyStage::ArtifactTransfer,
                    self.bounds.artifact_transfer,
                    async {
                        if is_wal {
                            self.artifact_repository
                                .save_wal_snapshot(
                                    "sql",
                                    &key.0,
                                    db_name,
                                    snapshot,
                                    expected.clone(),
                                )
                                .await
                        } else {
                            self.artifact_repository
                                .save_snapshot("sql", &key.0, db_name, snapshot, expected.clone())
                                .await
                        }
                    },
                )
                .await;
            let outcome = if is_wal
                && matches!(
                    &outcome,
                    Ok(Err(DatabaseArtifactError::MissingCheckpoint
                        | DatabaseArtifactError::IncrementalPersistenceUnsupported))
                ) {
                // Copying the WAL did not checkpoint the actor. An old-format
                // base needs one complete snapshot before WAL parts can attach.
                let est = self.estimate_snapshot_bytes(space, db_name, &key);
                let _fallback_snapshot_disk = self.reserve_temp_disk("snapshot", est)?;
                let snapshot = handle.snapshot().await?;
                *shape = ArtifactSaveShape {
                    // Sizing the log line must never fail a write.
                    bytes: snapshot.as_file().metadata().map_or(0, |m| m.len()),
                    wal: false,
                };
                self.bounded(
                    (space, db_name),
                    || SqlBusyStage::ArtifactTransfer,
                    self.bounds.artifact_transfer,
                    self.artifact_repository
                        .save_snapshot("sql", &key.0, db_name, snapshot, expected),
                )
                .await
            } else {
                outcome
            };
            let saved = match outcome {
                Ok(Ok(saved)) => saved,
                Ok(Err(error)) => {
                    let lineage_conflict = matches!(
                        error,
                        DatabaseArtifactError::StaleLineage
                            | DatabaseArtifactError::ReplacementBusy
                            | DatabaseArtifactError::Frozen
                    );
                    let error = request_artifact_error(space, db_name)(error);
                    if !lineage_conflict {
                        self.back_off_checkpoint(&key, &error);
                    }
                    return Err(error);
                }
                Err(error) => {
                    self.back_off_checkpoint(&key, &error);
                    return Err(error);
                }
            };
            self.checkpoint_backoff.remove(&key);
            self.lineage.insert(
                key,
                LoadedLineage {
                    checkpoint_size_bytes: saved.checkpoint_size_bytes.max(0) as u64,
                    expectation: ArtifactExpectation::Derived {
                        revision: saved.revision,
                        checkpoint_content_hash: saved.checkpoint_content_hash.clone(),
                    },
                },
            );
            // Shadow hook (TC-1491): metadata only, on the Ok arm only.
            self.notify_shadow(
                space,
                db_name,
                saved.revision,
                &saved.checkpoint_content_hash,
            );
            return Ok(());
        }

        // Repeated DELETE/UPDATE/DROP operations can append WAL frames without
        // adding a database page. Full spaces replace checkpoint + WAL, but
        // must also bound the resulting image against the durable charge:
        // live state can include partial writes from an earlier failed request.
        let wal = if growth != GrowthPolicy::Forbid && expected != ArtifactExpectation::Absent {
            handle.wal(MAX_WAL_DELTA_BYTES as u64).await?
        } else {
            None
        };
        if let Some(wal) = wal {
            *shape = ArtifactSaveShape {
                bytes: wal.len() as u64,
                wal: true,
            };
            match self
                .bounded(
                    (space, db_name),
                    || SqlBusyStage::ArtifactTransfer,
                    self.bounds.artifact_transfer,
                    self.artifact_repository.save_delta(
                        "sql",
                        &space.to_string(),
                        db_name,
                        wal.into(),
                        expected.clone(),
                    ),
                )
                .await?
            {
                Ok(saved) => {
                    // The delta rides on the same checkpoint, so only the
                    // revision this actor is caught up to moves.
                    if let Some(mut lineage) = self.lineage.get_mut(&key) {
                        lineage.expectation = expected.advanced_to(saved.revision);
                    }
                    // Shadow hook (TC-1491), delta branch: the WAL rides on
                    // the checkpoint this actor derives from.
                    if let ArtifactExpectation::Derived {
                        checkpoint_content_hash,
                        ..
                    } = &expected
                    {
                        self.notify_shadow(space, db_name, saved.revision, checkpoint_content_hash);
                    }
                    tracing::info!(
                        service = "sql",
                        mode = "wal",
                        bytes = saved.delta_size_bytes,
                        logical_bytes = saved.size_bytes,
                        revision = saved.revision,
                        "Persisted incremental database artifact"
                    );
                    return Ok(());
                }
                Err(
                    DatabaseArtifactError::MissingCheckpoint
                    | DatabaseArtifactError::IncrementalPersistenceUnsupported,
                ) => {}
                Err(error) => return Err(request_artifact_error(space, db_name)(error)),
            }
        }

        let payload = handle.checkpoint().await?;
        let bytes = payload.len();
        *shape = ArtifactSaveShape {
            bytes: bytes as u64,
            wal: false,
        };
        if growth == GrowthPolicy::Forbid {
            let durable_bytes = self
                .bounded(
                    (space, db_name),
                    || SqlBusyStage::ArtifactTransfer,
                    self.bounds.artifact_transfer,
                    self.artifact_repository.load_meta("sql", &key.0, db_name),
                )
                .await?
                .map_err(request_artifact_error(space, db_name))?
                .map_or(0, |artifact| artifact.size_bytes.max(0) as u64);
            if bytes as u64 > durable_bytes {
                return Err(SqlError::StorageWouldGrow);
            }
        }
        let (saved, transfer_started) =
            crate::database_artifacts::track_transfer_start(self.bounded(
                (space, db_name),
                || SqlBusyStage::ArtifactTransfer,
                self.bounds.artifact_transfer,
                self.artifact_repository.save(
                    "sql",
                    &space.to_string(),
                    db_name,
                    payload.into(),
                    expected,
                ),
            ))
            .await;
        let saved = match saved {
            Ok(Ok(saved)) => saved,
            Ok(Err(error)) => {
                // A stale actor's lineage conflict is recovered by the
                // re-hydration the caller forces; it is not a save that failed.
                let lineage_conflict = matches!(
                    error,
                    DatabaseArtifactError::StaleLineage | DatabaseArtifactError::Frozen
                );
                let error = request_artifact_error(space, db_name)(error);
                if !lineage_conflict {
                    self.back_off_checkpoint(&key, &error);
                }
                return Err(error);
            }
            Err(error) => {
                // TC-2961: a save cut while still queued for its large-transfer
                // slot sent nothing; it is busy, not a failed checkpoint.
                if transfer_started {
                    self.back_off_checkpoint(&key, &error);
                }
                return Err(error);
            }
        };
        self.checkpoint_backoff.remove(&key);
        self.lineage.insert(
            key,
            LoadedLineage {
                checkpoint_size_bytes: bytes as u64,
                expectation: ArtifactExpectation::Derived {
                    revision: saved.revision,
                    checkpoint_content_hash: saved.checkpoint_content_hash.clone(),
                },
            },
        );
        // Shadow hook (TC-1491): metadata only, on the Ok arm only.
        self.notify_shadow(
            space,
            db_name,
            saved.revision,
            &saved.checkpoint_content_hash,
        );
        tracing::info!(
            service = "sql",
            mode = "checkpoint",
            bytes,
            logical_bytes = saved.size_bytes,
            revision = saved.revision,
            "Persisted database checkpoint"
        );
        Ok(())
    }
}

/// Whether `payload` carries SQLite's main-database header.
fn is_sqlite_database(payload: &[u8]) -> bool {
    payload.starts_with(SQLITE_MAGIC)
}

/// Whether `payload` carries a SQLite WAL header.
fn is_sqlite_wal(payload: &[u8]) -> bool {
    SQLITE_WAL_MAGIC
        .iter()
        .any(|magic| payload.starts_with(magic))
}

/// The files of the database at `path`: its main file, WAL and WAL index.
fn sql_cache_files(path: &Path) -> [PathBuf; 3] {
    [
        path.to_path_buf(),
        PathBuf::from(format!("{}-wal", path.display())),
        PathBuf::from(format!("{}-shm", path.display())),
    ]
}

async fn remove_sql_cache_files(path: &Path) -> Result<(), SqlError> {
    for candidate in sql_cache_files(path) {
        match tokio::fs::remove_file(&candidate).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(SqlError::Internal(e.to_string())),
        }
    }
    Ok(())
}

fn sql_wal_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

/// The fixed failure class of an artifact error that
/// [`artifact_error_to_sql`] answers `Unavailable` (TC-1796).
fn unavailable_kind(err: &DatabaseArtifactError) -> Option<&'static str> {
    match err {
        DatabaseArtifactError::Db(error) if is_transient_error(error) => Some(failure_kind(error)),
        DatabaseArtifactError::ArtifactChanged => Some("artifact_changed"),
        // No class of its own: the diagnostic classes are a fixed set.
        DatabaseArtifactError::AtRestUnavailable => Some("other"),
        _ => None,
    }
}

/// Record on the current request that a bounded wait or its deadline ended
/// it with `503` before any write began, for the node's diagnostic line
/// (TC-1796). `kind` is a [`SqlBusyStage`] name or [`KIND_REQUEST_TIMEOUT`].
fn note_busy(kind: &'static str, db: Option<(&SpaceId, &str)>) {
    request_telemetry::note_failure(FailureNote::busy(
        Service::Sql,
        kind,
        db.and_then(|(space, db_name)| request_telemetry::db_hash("sql", space, db_name)),
    ));
}

/// Record on the current request that its database (`space`, `db_name`) was
/// unavailable, for the node's diagnostic line (TC-1796).
fn note_unavailable(kind: &'static str, space: &SpaceId, db_name: &str) {
    request_telemetry::note_failure(FailureNote {
        service: Service::Sql,
        code: FailureCode::UnavailableRetryable,
        kind,
        write_may_have_applied: false,
        db_hash: request_telemetry::db_hash("sql", space, db_name),
    });
}

/// [`artifact_error_to_sql`] for an error met on the request's own task,
/// recording it on the request. A hydration runs on its own task and its
/// joiners record the outcome themselves ([`HydrationOutcome::Unavailable`]).
fn request_artifact_error<'a>(
    space: &'a SpaceId,
    db_name: &'a str,
) -> impl Fn(DatabaseArtifactError) -> SqlError + 'a {
    move |error| {
        if let Some(kind) = unavailable_kind(&error) {
            note_unavailable(kind, space, db_name);
        }
        artifact_error_to_sql(error)
    }
}

fn artifact_error_to_sql(err: DatabaseArtifactError) -> SqlError {
    match err {
        DatabaseArtifactError::StorageLimit => SqlError::DatabaseSizeLimit,
        DatabaseArtifactError::ReplacementBusy => SqlError::ReplacementBusy,
        DatabaseArtifactError::SpaceDeleted => SqlError::SpaceDeleted,
        DatabaseArtifactError::LifecycleUnavailable | DatabaseArtifactError::Frozen => {
            SqlError::Unavailable
        }
        DatabaseArtifactError::Db(ref error) if is_transient_error(error) => {
            tracing::warn!(
                service = "sql",
                error_class = transient_error_class(error).unwrap_or("other"),
                "Database artifact storage unavailable"
            );
            SqlError::Unavailable
        }
        // The row kept changing across every restart. Nothing was written, so
        // a fresh request is safe: the same answer as any contended store.
        DatabaseArtifactError::ArtifactChanged => {
            tracing::warn!(
                service = "sql",
                error_class = "artifact_changed",
                "Database artifact kept changing while it was read"
            );
            SqlError::Unavailable
        }
        DatabaseArtifactError::WriteLimitExceeded { bytes, limit } => {
            tracing::warn!(
                service = "sql",
                error_class = "artifact_write_limit",
                bytes,
                limit,
                "Database checkpoint exceeds the artifact write limit; not saved"
            );
            SqlError::DatabaseSizeLimit
        }
        DatabaseArtifactError::ReadLimitExceeded { .. } => {
            tracing::warn!(
                service = "sql",
                error_class = "artifact_read_limit",
                "Database exceeds the artifact read limit; not loaded"
            );
            SqlError::DatabaseTooLargeToLoad
        }
        // At-rest keys locked or the encrypt gate closed (TC-887): nothing
        // was written, so a later request may succeed. Integrity, unsupported
        // format and strict-mode refusals stay `Internal` below.
        DatabaseArtifactError::AtRestUnavailable => SqlError::Unavailable,
        err => SqlError::Internal(err.to_string()),
    }
}

/// The request's point of no return (TC-1274): the next step hands the
/// statement to the actor, which applies it whether or not anyone is still
/// waiting. Latch the request so its deadline can no longer answer
/// `request_timeout`, unless the deadline has already passed or cut it.
fn begin_write() -> Result<(), SqlError> {
    let Some(context) = request_cancel::current() else {
        return Ok(());
    };
    if context.is_open() && Instant::now() >= context.deadline() && context.cut() {
        note_busy(KIND_REQUEST_TIMEOUT, None);
        return Err(SqlError::RequestTimeout);
    }
    if context.latch() {
        Ok(())
    } else {
        note_busy(KIND_REQUEST_TIMEOUT, None);
        Err(SqlError::RequestTimeout)
    }
}

/// `kind` is [`unavailable_kind`] of the error behind an `Unavailable` one.
fn hydration_failure(error: SqlError, kind: &'static str) -> HydrationOutcome {
    match error {
        SqlError::Unavailable => HydrationOutcome::Unavailable(kind),
        SqlError::SpaceDeleted => HydrationOutcome::SpaceDeleted,
        SqlError::Internal(message) => HydrationOutcome::Failed(message),
        SqlError::DatabaseTooLargeToLoad => HydrationOutcome::TooLarge,
        error @ (SqlError::DatabaseSizeLimit
        | SqlError::DiskHeadroom
        | SqlError::LocalCopyUnreadable) => HydrationOutcome::Refused(refusal(&error)),
        error => HydrationOutcome::Failed(error.to_string()),
    }
}

/// The answer to requests that meet a save or take-over which failed with
/// `error`.
fn refusal(error: &SqlError) -> fn() -> SqlError {
    match error {
        SqlError::DatabaseSizeLimit | SqlError::StorageWouldGrow => || SqlError::DatabaseSizeLimit,
        SqlError::DiskHeadroom => || SqlError::DiskHeadroom,
        SqlError::LocalCopyUnreadable => || SqlError::LocalCopyUnreadable,
        _ => || SqlError::Unavailable,
    }
}

impl From<SqlBusyStage> for request_cancel::Stage {
    fn from(stage: SqlBusyStage) -> Self {
        match stage {
            SqlBusyStage::LockWait => request_cancel::Stage::LockWait,
            SqlBusyStage::Hydration => request_cancel::Stage::Hydration,
            SqlBusyStage::ArtifactTransfer => request_cancel::Stage::ArtifactTransfer,
            SqlBusyStage::StoreBacklog => request_cancel::Stage::StoreBacklog,
        }
    }
}

/// Target of the slow cold-load line (TC-4519).
const HYDRATION_LOG_TARGET: &str = "tinycloud::hydration";

/// A cold load whose artifact read takes longer than this is logged.
const HYDRATION_SLOW_LOAD_THRESHOLD: Duration = Duration::from_secs(5);

static HYDRATION_SLOW_LOAD_LIMITER: crate::db::SlowWaitLimiter = crate::db::SlowWaitLimiter::new();

/// One warning per second per process for a cold load whose artifact read
/// (PG, end to end) ran past [`HYDRATION_SLOW_LOAD_THRESHOLD`], whether it
/// then succeeded or failed. Fixed vocabulary only: no key, space, database
/// or request data. A joiner that gives up at `hydration_wait` shows as
/// `sql_busy`; this line says how long the load itself took.
fn log_slow_hydration_load(elapsed: Duration) {
    if elapsed <= HYDRATION_SLOW_LOAD_THRESHOLD {
        return;
    }
    emit_slow_hydration_load(
        &HYDRATION_SLOW_LOAD_LIMITER,
        crate::db::process_millis(),
        elapsed,
    );
}

fn emit_slow_hydration_load(limiter: &crate::db::SlowWaitLimiter, now_ms: u64, elapsed: Duration) {
    if let Some(suppressed) = limiter.admit(now_ms) {
        tracing::warn!(
            target: HYDRATION_LOG_TARGET,
            event = "hydration_slow_load",
            elapsed_ms = elapsed.as_millis() as u64,
            suppressed,
            "database hydration artifact read exceeded the slow-load threshold"
        );
    }
}

/// Target of the slow durable-save line (TC-4519).
const ARTIFACT_SAVE_LOG_TARGET: &str = "tinycloud::artifact_save";

/// A write's durable save that takes longer than this is logged.
const ARTIFACT_SAVE_SLOW_THRESHOLD: Duration = Duration::from_secs(5);

static ARTIFACT_SAVE_SLOW_LIMITER: crate::db::SlowWaitLimiter = crate::db::SlowWaitLimiter::new();

/// What a write's durable save uploaded: the size of the image it built and
/// whether it was the WAL (a delta on the stored checkpoint) or a whole
/// checkpoint. Zero bytes if the save ended before it built an image.
#[derive(Clone, Copy, Default)]
struct ArtifactSaveShape {
    bytes: u64,
    wal: bool,
}

/// One warning per second per process for a write's durable save (the
/// artifact write to PG, end to end) that ran past
/// [`ARTIFACT_SAVE_SLOW_THRESHOLD`], whether it then succeeded, failed or was
/// cut at the `artifact_transfer` bound (which answers `outcome_unknown`).
/// Fixed vocabulary and sizes only: no key, space, database or request data.
fn log_slow_artifact_save(elapsed: Duration, shape: ArtifactSaveShape) {
    if elapsed <= ARTIFACT_SAVE_SLOW_THRESHOLD {
        return;
    }
    emit_slow_artifact_save(
        &ARTIFACT_SAVE_SLOW_LIMITER,
        crate::db::process_millis(),
        elapsed,
        shape,
    );
}

fn emit_slow_artifact_save(
    limiter: &crate::db::SlowWaitLimiter,
    now_ms: u64,
    elapsed: Duration,
    shape: ArtifactSaveShape,
) {
    if let Some(suppressed) = limiter.admit(now_ms) {
        tracing::warn!(
            target: ARTIFACT_SAVE_LOG_TARGET,
            event = "artifact_save_slow",
            elapsed_ms = elapsed.as_millis() as u64,
            // Rounded up to a whole KiB: a size class, not an exact size.
            bytes = shape.bytes.div_ceil(1024).saturating_mul(1024),
            save_mode = if shape.wal { "wal" } else { "full" },
            suppressed,
            "database artifact save exceeded the slow-save threshold"
        );
    }
}

/// The typed busy event; each stage has its own fixed message so the log
/// shipper can map it to a code (`log-shipper/diagnostics.json`).
fn log_busy(stage: SqlBusyStage, bound: Duration, waited: Duration) {
    let bound_ms = bound.as_millis() as u64;
    let waited_ms = waited.as_millis() as u64;
    let stage_name = stage.as_str();
    match stage {
        SqlBusyStage::LockWait => tracing::warn!(
            service = "sql",
            error_class = "sql_busy",
            stage = stage_name,
            bound_ms,
            waited_ms,
            "SQL busy: lock wait"
        ),
        SqlBusyStage::Hydration => tracing::warn!(
            service = "sql",
            error_class = "sql_busy",
            stage = stage_name,
            bound_ms,
            waited_ms,
            "SQL busy: hydration"
        ),
        SqlBusyStage::ArtifactTransfer => tracing::warn!(
            service = "sql",
            error_class = "sql_busy",
            stage = stage_name,
            bound_ms,
            waited_ms,
            "SQL busy: artifact transfer"
        ),
        SqlBusyStage::StoreBacklog => tracing::warn!(
            service = "sql",
            error_class = "sql_busy",
            stage = stage_name,
            bound_ms,
            waited_ms,
            "SQL busy: artifact transfer"
        ),
    }
}

mod local_file;
#[cfg(test)]
mod local_file_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database_artifacts::staging_path as temp_write_path;
    use crate::{
        database_artifacts::{
            test_support::ReadAll, ArtifactMeta, ArtifactSink, DatabaseArtifact, DeltaSave,
            SeaOrmDatabaseArtifactRepository,
        },
        migrations::Migrator,
        sea_orm::{ConnectOptions, ConnectionTrait, Database, DbErr},
        sea_orm_migration::MigratorTrait,
        sql_sizes::{SizeTrackingArtifactRepository, SqlSizes},
    };
    use async_trait::async_trait;
    use std::sync::atomic::AtomicU64;
    use tempfile::TempDir;
    use tinycloud_auth::{
        resolver::DID_METHODS,
        ssi::{dids::DIDBuf, jwk::JWK},
    };

    fn test_space_id(name: &str) -> SpaceId {
        let jwk = JWK::generate_ed25519().unwrap();
        let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
        SpaceId::new(did, name.parse().unwrap()).unwrap()
    }

    async fn artifact_repository() -> Arc<SeaOrmDatabaseArtifactRepository> {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        Arc::new(SeaOrmDatabaseArtifactRepository::new(db))
    }

    #[tokio::test]
    async fn tc1491_oversized_checkpoint_is_read_only_across_reload() {
        use super::super::caveats::PreparedStatement;

        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let writer = SeaOrmDatabaseArtifactRepository::new(db.clone());
        let space = test_space_id("oversized-read-only");
        let fixture = tempfile::NamedTempFile::new().unwrap();
        let conn = rusqlite::Connection::open(fixture.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE items(v TEXT); INSERT INTO items VALUES ('original');
             CREATE TABLE padding(v BLOB); INSERT INTO padding VALUES (zeroblob(262144));",
        )
        .unwrap();
        drop(conn);
        let payload = std::fs::read(fixture.path()).unwrap();
        // An UPDATE's WAL fits this ceiling, but the stored checkpoint does not.
        let limit = 64 * 1024;
        assert!(payload.len() > limit);
        writer
            .save(
                "sql",
                &space.to_string(),
                "main",
                payload.clone().into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        writer
            .save(
                "sql",
                &space.to_string(),
                super::super::publication::DATABASE,
                payload.clone().into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(db)
                .with_max_write_bytes(limit as u64)
                .with_max_read_bytes(payload.len() as u64),
        );
        let repo = Arc::new(SizeTrackingArtifactRepository::new(repo, SqlSizes::new()));
        let before = repo
            .read_all("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        let caveats = Some(SqlCaveats {
            statements: Some(vec![PreparedStatement {
                name: "update".into(),
                sql: "UPDATE items SET v = 'changed'".into(),
            }]),
            ..Default::default()
        });
        for _ in 0..2 {
            let cache = TempDir::new().unwrap();
            let service =
                SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());
            for reload in 0..2 {
                let read = service
                    .execute(
                        &space,
                        "main",
                        SqlRequest::Query {
                            sql: "SELECT v FROM items".into(),
                            params: vec![],
                            max_rows: None,
                            max_bytes: None,
                        },
                        None,
                        "tinycloud.sql/read".into(),
                    )
                    .await
                    .unwrap();
                let SqlResponse::Query(read) = read.response else {
                    panic!("expected rows")
                };
                assert_eq!(read.rows, vec![vec![SqlValue::Text("original".into())]]);
                let path = service.cache_path(&space, "main");
                let local_before = std::fs::read(&path).unwrap();
                for request in [
                    SqlRequest::Execute {
                        sql: "UPDATE items SET v = 'changed'".into(),
                        params: vec![],
                        schema: None,
                    },
                    SqlRequest::Query {
                        sql: "WITH c AS (SELECT 1) UPDATE items SET v = 'changed' RETURNING v"
                            .into(),
                        params: vec![],
                        max_rows: None,
                        max_bytes: None,
                    },
                    SqlRequest::Batch {
                        statements: vec![SqlStatement {
                            sql: "DELETE FROM items".into(),
                            params: vec![],
                        }],
                    },
                    SqlRequest::ExecuteStatement {
                        name: "update".into(),
                        params: vec![],
                    },
                    SqlRequest::Execute {
                        sql: "SELECT 1".into(),
                        params: vec![],
                        schema: Some(vec!["CREATE TABLE forbidden(v)".into()]),
                    },
                    SqlRequest::Execute {
                        sql: "DROP TABLE items".into(),
                        params: vec![],
                        schema: None,
                    },
                    SqlRequest::Query {
                        sql: "PRAGMA user_version = 7".into(),
                        params: vec![],
                        max_rows: None,
                        max_bytes: None,
                    },
                ] {
                    let error = service
                        .execute(
                            &space,
                            "main",
                            request,
                            caveats.clone(),
                            "tinycloud.sql/admin".into(),
                        )
                        .await
                        .expect_err("oversized checkpoint admitted a mutation");
                    assert!(
                        error.to_string().contains("sql_database_size_limit"),
                        "{error}"
                    );
                    assert!(error.to_string().contains("read-only"), "{error}");
                    assert_eq!(std::fs::read(&path).unwrap(), local_before);
                    assert_eq!(std::fs::metadata(sql_wal_path(&path)).unwrap().len(), 0);
                }
                let version = service
                    .execute(
                        &space,
                        "main",
                        SqlRequest::Query {
                            sql: "PRAGMA user_version".into(),
                            params: vec![],
                            max_rows: None,
                            max_bytes: None,
                        },
                        None,
                        "tinycloud.sql/admin".into(),
                    )
                    .await
                    .unwrap();
                let SqlResponse::Query(version) = version.response else {
                    panic!("expected version")
                };
                assert_eq!(version.rows, vec![vec![SqlValue::Integer(0)]]);
                // Export remains available and contains the unchanged rows.
                let exported = service.export(&space, "main").await.unwrap();
                let exported_file = tempfile::NamedTempFile::new().unwrap();
                std::fs::write(exported_file.path(), exported).unwrap();
                let conn = rusqlite::Connection::open(exported_file.path()).unwrap();
                assert_eq!(
                    conn.query_row("SELECT v FROM items", [], |r| r.get::<_, String>(0))
                        .unwrap(),
                    "original"
                );
                drop(conn);
                service
                    .discard_local_state(&(space.to_string(), "main".into()))
                    .await
                    .unwrap();
                assert!(
                    !service
                        .lineage
                        .contains_key(&(space.to_string(), "main".into())),
                    "reload {reload}"
                );
            }
            let caps = service
                .meeting_publication(
                    &space,
                    serde_json::json!({"contractVersion":3,"operation":"capabilities"}),
                )
                .await
                .unwrap();
            assert!(matches!(caps.response, SqlResponse::Query(_)));
            for operation in ["activate", "reserve", "stage", "publish", "delete", "purge"] {
                let error = service
                    .meeting_publication(
                        &space,
                        serde_json::json!({"contractVersion":3,"operation":operation}),
                    )
                    .await
                    .expect_err("oversized publication mutation admitted");
                assert!(
                    error.to_string().contains("sql_database_size_limit"),
                    "{error}"
                );
            }
            service
                .discard_local_state(&(
                    space.to_string(),
                    super::super::publication::DATABASE.into(),
                ))
                .await
                .unwrap();
        }
        let after = repo
            .read_all("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.payload, before.payload);
        assert_eq!(after.delta_payload, before.delta_payload);
        assert_eq!(after.content_hash, before.content_hash);
    }

    #[tokio::test]
    async fn tc1491_checkpoint_at_write_limit_still_accepts_wal_writes() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let writer = SeaOrmDatabaseArtifactRepository::new(db.clone());
        let fixture = tempfile::NamedTempFile::new().unwrap();
        let conn = rusqlite::Connection::open(fixture.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE items(v); INSERT INTO items VALUES (1);
            CREATE TABLE padding(v); INSERT INTO padding VALUES (zeroblob(65536));",
        )
        .unwrap();
        drop(conn);
        let payload = std::fs::read(fixture.path()).unwrap();
        let limit = payload.len() as u64;
        let space = test_space_id("within-save-limit");
        writer
            .save(
                "sql",
                &space.to_string(),
                "main",
                payload.into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let repo = Arc::new(SeaOrmDatabaseArtifactRepository::new(db).with_max_write_bytes(limit));
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    sql: "UPDATE items SET v = 2".into(),
                    params: vec![],
                    schema: None,
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await
            .unwrap();
        let stored = repo
            .read_all("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.delta_payload.is_some(),
            "small write should use WAL persistence"
        );
        service
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
    }

    /// A recording `ShadowSink` for the save-hook tests below. (TC-1491.)
    #[derive(Debug, Default)]
    struct ProbeSink {
        notices: std::sync::Mutex<Vec<crate::sql::store::Notice>>,
    }

    impl ProbeSink {
        fn notices(&self) -> Vec<crate::sql::store::Notice> {
            self.notices.lock().unwrap().clone()
        }
    }

    impl crate::sql::store::ShadowSink for ProbeSink {
        fn notify(&self, notice: crate::sql::store::Notice) {
            // Runs inside the per-DB operation lock: sync, never awaits.
            self.notices.lock().unwrap().push(notice);
        }
    }

    async fn execute_insert(service: &SqlService, space: &SpaceId, value: &str) {
        service
            .execute(
                space,
                "main",
                SqlRequest::Execute {
                    sql: format!("INSERT INTO items (v) VALUES ('{value}')"),
                    params: vec![],
                    schema: Some(vec!["CREATE TABLE IF NOT EXISTS items (v TEXT)".into()]),
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn tc1491_save_hook_checkpoint_path_notifies_revision_and_cid() {
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc1491-notice-checkpoint");
        let sink = Arc::new(ProbeSink::default());
        let repo = artifact_repository().await;
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone())
            .with_ddl_policy(DdlPolicy::Log)
            .with_shadow(sink.clone());
        execute_insert(&service, &space, "first").await;
        let meta = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert!(!meta.has_delta(), "the first save is a checkpoint");
        assert_eq!(
            sink.notices(),
            vec![crate::sql::store::Notice {
                space: space.to_string(),
                db_id: "main".into(),
                revision: 1,
                cid: meta.checkpoint_content_hash,
            }]
        );
    }

    #[tokio::test]
    async fn tc1491_save_hook_delta_path_notifies_the_checkpoint_the_wal_rides_on() {
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc1491-notice-delta");
        let sink = Arc::new(ProbeSink::default());
        let repo = artifact_repository().await;
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone())
            .with_ddl_policy(DdlPolicy::Log)
            .with_shadow(sink.clone());
        execute_insert(&service, &space, "first").await;
        execute_insert(&service, &space, "second").await;
        let meta = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert!(meta.has_delta(), "the second save is a WAL delta");
        let notices = sink.notices();
        assert_eq!(notices.len(), 2, "one notice per save");
        assert_eq!(
            notices.iter().map(|n| n.revision).collect::<Vec<_>>(),
            vec![1, 2]
        );
        // Both name the checkpoint the artifact still rides on.
        assert!(notices
            .iter()
            .all(|n| n.cid == meta.checkpoint_content_hash && n.db_id == "main"));
    }

    #[tokio::test]
    async fn tc1491_notice_board_drops_notices_for_spaces_outside_the_allowlist() {
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc1491-notice-disallowed");
        let board = Arc::new(crate::sql::store::shadow::NoticeBoard::new(
            crate::sql::store::SpaceAllowlist::default(),
            Arc::new(crate::sql::store::shadow::metrics::NoopMetrics),
        ));
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            0,
            artifact_repository().await,
        )
        .with_ddl_policy(DdlPolicy::Log)
        .with_shadow(board.clone());
        execute_insert(&service, &space, "x").await;
        assert!(
            board.take().is_empty(),
            "an empty allowlist records nothing"
        );
    }

    #[tokio::test]
    async fn tc1491_default_noop_sink_leaves_the_persist_path_working() {
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc1491-noop-default");
        // No `with_shadow`: service defaults to NoopSink.
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            0,
            artifact_repository().await,
        )
        .with_ddl_policy(DdlPolicy::Log);
        execute_insert(&service, &space, "x").await;
        // Trivially, no panic; the hook is one call into `NoopSink::notify`.
    }

    #[tokio::test]
    async fn tc2612_failed_shutdown_still_removes_actor_and_lineage() {
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-shutdown-failure");
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            artifact_repository().await,
        );
        let key = (space.to_string(), "a".to_string());
        let handle = service.handle(&space, "a").await.unwrap();
        assert!(service.lineage.contains_key(&key));
        // Kill the actor, then re-register its dead handle so shutdown fails.
        handle.shutdown().await.unwrap();
        service.databases.insert(key.clone(), handle);

        let result = service.discard_local_state(&key).await;
        assert!(result.is_err(), "{result:?}");
        assert!(!service.databases.contains_key(&key));
        assert!(!service.lineage.contains_key(&key));
    }

    #[tokio::test]
    async fn tc4519_a_stale_dead_handle_never_evicts_a_live_replacement_actor() {
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-stale-handle-evict");
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            artifact_repository().await,
        );
        let key = (space.to_string(), "a".to_string());

        // A request holds the handle of an actor that has since died.
        let dead = service.handle(&space, "a").await.unwrap();
        dead.shutdown().await.unwrap();
        service.databases.remove(&key);
        // A sibling request already respawned the database.
        let live = service.handle(&space, "a").await.unwrap();
        assert!(!live.is_same_actor(&dead));

        // The stale request's respawn path must leave the live actor alone.
        service.evict_dead_actor(&key, &dead);
        let registered = service
            .databases
            .get(&key)
            .map(|entry| entry.clone())
            .expect("the live replacement is still registered");
        assert!(registered.is_same_actor(&live));
        assert!(!registered.is_closed());

        // When the dead actor IS the registered entry, it is still evicted and
        // the next handle hydrates a fresh actor.
        live.shutdown().await.unwrap();
        service.databases.insert(key.clone(), dead.clone());
        service.evict_dead_actor(&key, &dead);
        assert!(!service.databases.contains_key(&key));
        let fresh = service.handle(&space, "a").await.unwrap();
        assert!(!fresh.is_same_actor(&dead) && !fresh.is_same_actor(&live));
        assert!(!fresh.is_closed());
    }

    #[tokio::test]
    async fn tc2612_missing_lineage_is_an_error_and_discards_the_actor() {
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-missing-lineage");
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            artifact_repository().await,
        );
        let key = (space.to_string(), "a".to_string());
        service.handle(&space, "a").await.unwrap();
        service.lineage.remove(&key);

        let result = service
            .execute_without_growth(
                &space,
                "a",
                SqlRequest::Execute {
                    schema: None,
                    sql: "CREATE TABLE t (id INTEGER)".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await;
        assert!(matches!(result, Err(SqlError::Internal(_))), "{result:?}");
        assert!(!service.databases.contains_key(&key));
        assert!(!service.lineage.contains_key(&key));
    }

    #[tokio::test]
    async fn tc626_export_guarded_errors_discard_absent_actors() {
        for memory_threshold in [u64::MAX, 0] {
            let sizes = SqlSizes::new();
            let repo = Arc::new(SizeTrackingArtifactRepository::new(
                artifact_repository().await,
                sizes.clone(),
            ));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-rejected-export");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo.clone(),
            );
            for (name, sql) in [
                ("quota", "CREATE TABLE refused (id INTEGER)"),
                ("sql-error", "INSERT INTO missing_table VALUES (1)"),
            ] {
                let original = service.handle(&space, name).await.unwrap();
                let rejected = service
                    .execute_without_growth(
                        &space,
                        name,
                        SqlRequest::Execute {
                            schema: None,
                            sql: sql.into(),
                            params: vec![],
                        },
                        None,
                        "tinycloud.sql/admin".into(),
                    )
                    .await;
                match name {
                    "quota" => assert!(
                        matches!(rejected, Err(SqlError::StorageWouldGrow)),
                        "{rejected:?}"
                    ),
                    _ => assert!(matches!(rejected, Err(SqlError::Sqlite(_))), "{rejected:?}"),
                }
                // Rejection must close the actor, not merely remove its cache entry.
                let old_actor = original
                    .execute(
                        SqlRequest::Query {
                            sql: "SELECT 1".into(),
                            params: vec![],
                            max_rows: None,
                            max_bytes: None,
                        },
                        None,
                        "tinycloud.sql/read".into(),
                        GrowthPolicy::Allow,
                    )
                    .await;
                assert!(
                    matches!(old_actor, Err(SqlError::Internal(_))),
                    "{old_actor:?}"
                );
                assert!(matches!(
                    service.export(&space, name).await,
                    Err(SqlError::DatabaseNotFound)
                ));
                assert_eq!(sizes.space_total(&space).await, 0);
                assert!(repo
                    .read_all("sql", &space.to_string(), name)
                    .await
                    .unwrap()
                    .is_none());
            }
        }
    }

    #[tokio::test]
    async fn tc626_export_query_only_database_is_not_found() {
        for memory_threshold in [u64::MAX, 0] {
            let sizes = SqlSizes::new();
            let repo = Arc::new(SizeTrackingArtifactRepository::new(
                artifact_repository().await,
                sizes.clone(),
            ));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-query-export");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo.clone(),
            );
            let result = service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Query {
                        sql: "SELECT 1".into(),
                        params: vec![],
                        max_rows: None,
                        max_bytes: None,
                    },
                    None,
                    "tinycloud.sql/read".into(),
                )
                .await
                .unwrap();
            let SqlResponse::Query(query) = result.response else {
                panic!("query response required")
            };
            assert_eq!(query.rows, vec![vec![SqlValue::Integer(1)]]);
            assert!(matches!(
                service.export(&space, "main").await,
                Err(SqlError::DatabaseNotFound)
            ));
            assert_eq!(sizes.space_total(&space).await, 0);
            assert!(repo
                .read_all("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .is_none());
        }
    }

    #[tokio::test]
    async fn unread_large_exports_do_not_block_another_spaces_large_save() {
        let repo = artifact_repository().await;
        let export_space = test_space_id("large-export");
        let save_space = test_space_id("large-save");
        let fixture = tempfile::NamedTempFile::new().unwrap();
        let conn = rusqlite::Connection::open(fixture.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE padding (body BLOB);
             INSERT INTO padding VALUES (zeroblob(8388609));",
        )
        .unwrap();
        drop(conn);
        let payload = ::bytes::Bytes::from(std::fs::read(fixture.path()).unwrap());
        assert!(payload.len() > crate::database_artifacts::BASE_TIMEOUT_PAYLOAD_BYTES);
        repo.save(
            "sql",
            &export_space.to_string(),
            "main",
            payload.clone(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());

        // Keep both HTTP body readers alive without consuming either one.
        let first = service
            .export_file(&export_space, "main")
            .await
            .unwrap()
            .into_async_reader()
            .unwrap();
        let second = service
            .export_file(&export_space, "main")
            .await
            .unwrap()
            .into_async_reader()
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            repo.save(
                "sql",
                &save_space.to_string(),
                "main",
                payload,
                ArtifactExpectation::Absent,
            ),
        )
        .await
        .expect("another tenant's large save must not wait for unread export bodies")
        .unwrap();
        drop((first, second));
        service
            .discard_local_state(&(export_space.to_string(), "main".into()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn tc626_review_absent_noops_do_not_create_charged_artifacts() {
        for memory_threshold in [u64::MAX, 0] {
            let sizes = SqlSizes::new();
            let repo = Arc::new(SizeTrackingArtifactRepository::new(
                artifact_repository().await,
                sizes.clone(),
            ));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-absent-noops");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo.clone(),
            );
            for name in ["unused-one", "unused-two", "unused-three"] {
                service
                    .execute_without_growth(
                        &space,
                        name,
                        SqlRequest::Execute {
                            schema: None,
                            sql: "DROP TABLE IF EXISTS absent".into(),
                            params: vec![],
                        },
                        None,
                        "tinycloud.sql/admin".into(),
                    )
                    .await
                    .expect("dropping an absent table is a successful no-op");
                assert_eq!(sizes.space_total(&space).await, 0);
                assert!(repo
                    .read_all("sql", &space.to_string(), name)
                    .await
                    .unwrap()
                    .is_none());
                assert!(matches!(
                    service.export(&space, name).await,
                    Err(SqlError::DatabaseNotFound)
                ));
            }
        }
    }

    #[tokio::test]
    async fn tc626_review_serialized_growth_is_rejected_and_discarded() {
        for memory_threshold in [u64::MAX, 0] {
            let sizes = SqlSizes::new();
            let repo = Arc::new(SizeTrackingArtifactRepository::new(
                artifact_repository().await,
                sizes.clone(),
            ));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-durable-budget");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo.clone(),
            );
            service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: Some(vec!["CREATE TABLE data (id INTEGER, body TEXT)".into()]),
                        sql: "INSERT INTO data VALUES (1, 'durable')".into(),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
                .unwrap();
            let before = repo
                .read_all("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap();

            // A failing request no longer leaves a committed prefix (TC-1491),
            // so put the actor ahead of its last durable checkpoint directly:
            // the durable-size comparison must still hold against live state
            // that was never persisted.
            let actor = service.handle(&space, "main").await.unwrap();
            actor
                .execute(
                    SqlRequest::Execute {
                        schema: None,
                        sql: "INSERT INTO data VALUES (2, hex(zeroblob(65536)))".into(),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                    GrowthPolicy::Allow,
                )
                .await
                .unwrap();
            let rejected = service
                .execute_without_growth(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: None,
                        sql: "DELETE FROM data WHERE id = 1".into(),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await;
            assert!(
                matches!(rejected, Err(SqlError::StorageWouldGrow)),
                "{rejected:?}"
            );
            let after = repo
                .read_all("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(after.revision, before.revision);
            assert_eq!(after.payload, before.payload);
            assert_eq!(after.delta_payload, before.delta_payload);
            assert_eq!(sizes.space_total(&space).await, before.size_bytes as u64);

            let query = || SqlRequest::Query {
                sql: "SELECT id, body FROM data ORDER BY id".into(),
                params: vec![],
                max_rows: None,
                max_bytes: None,
            };
            let live = service
                .execute(&space, "main", query(), None, "tinycloud.sql/read".into())
                .await
                .unwrap();
            let SqlResponse::Query(live) = live.response else {
                panic!("query response required")
            };
            assert_eq!(
                live.rows,
                vec![vec![SqlValue::Integer(1), SqlValue::Text("durable".into())]]
            );
            service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: None,
                        sql: "UPDATE data SET body = 'later' WHERE id = 1".into(),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
                .unwrap();
            let cold_cache = TempDir::new().unwrap();
            let recovered = SqlService::new(
                cold_cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo,
            );
            let cold = recovered
                .execute(&space, "main", query(), None, "tinycloud.sql/read".into())
                .await
                .unwrap();
            let SqlResponse::Query(cold) = cold.response else {
                panic!("query response required")
            };
            assert_eq!(
                cold.rows,
                vec![vec![SqlValue::Integer(1), SqlValue::Text("later".into())]]
            );
        }
    }

    #[tokio::test]
    async fn sql_schema_ability_can_create_schema() {
        let repo = artifact_repository().await;
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-schema");
        let service = SqlService::new(cache.path().to_string_lossy().to_string(), u64::MAX, repo);

        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
                        .to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/schema".to_string(),
            )
            .await
            .expect("schema ability should create tables");
    }

    fn ddl(sql: &str) -> SqlRequest {
        SqlRequest::Execute {
            schema: None,
            sql: sql.to_string(),
            params: Vec::new(),
        }
    }

    async fn table_count(service: &SqlService, space: &SpaceId) -> i64 {
        let result = service
            .execute(
                space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT count(*) FROM items".to_string(),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".to_string(),
            )
            .await
            .expect("count rows");
        let SqlResponse::Query(rows) = result.response else {
            panic!("expected rows");
        };
        let SqlValue::Integer(count) = rows.rows[0][0] else {
            panic!("expected an integer");
        };
        count
    }

    /// TC-1581 through the service: `write` alone runs data statements and
    /// is refused schema-changing ones; the data it wrote is durable.
    #[tokio::test]
    async fn sql_write_alone_cannot_change_the_schema_but_writes_data() {
        let repo = artifact_repository().await;
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().to_string(), u64::MAX, repo);
        let space = test_space_id("sql-ddl-needs-schema");

        let refused = service
            .execute(
                &space,
                "main",
                ddl("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)"),
                None,
                "tinycloud.sql/write".to_string(),
            )
            .await;
        assert!(
            matches!(refused, Err(SqlError::PermissionDenied(_))),
            "{refused:?}"
        );

        service
            .execute(
                &space,
                "main",
                ddl("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)"),
                None,
                "tinycloud.sql/schema".to_string(),
            )
            .await
            .expect("schema creates the table");
        for sql in [
            "INSERT INTO items (name) VALUES ('a')",
            "UPDATE items SET name = 'b'",
            "WITH c AS (SELECT 'c' AS name) INSERT INTO items (name) SELECT name FROM c",
        ] {
            service
                .execute(
                    &space,
                    "main",
                    ddl(sql),
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await
                .unwrap_or_else(|e| panic!("write runs {sql}: {e:?}"));
        }
        for sql in [
            "DROP TABLE items",
            "ALTER TABLE items ADD COLUMN extra TEXT",
            "CREATE INDEX items_name ON items (name)",
        ] {
            let refused = service
                .execute(
                    &space,
                    "main",
                    ddl(sql),
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await;
            assert!(
                matches!(refused, Err(SqlError::PermissionDenied(_))),
                "{sql}: {refused:?}"
            );
            // A full space answers the same, not a storage error.
            let refused = service
                .execute_without_growth(
                    &space,
                    "main",
                    ddl(sql),
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await;
            assert!(
                matches!(refused, Err(SqlError::PermissionDenied(_))),
                "{sql}: {refused:?}"
            );
        }
        assert_eq!(table_count(&service, &space).await, 2);

        // Mixed `[write, schema]` request, the SDK's migration shape.
        service
            .execute_authorized(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec!["ALTER TABLE items ADD COLUMN extra TEXT".to_string()]),
                    sql: "INSERT INTO items (name, extra) VALUES ('d', 'x')".to_string(),
                    params: Vec::new(),
                },
                None,
                SqlAuthority::new(["tinycloud.sql/write", "tinycloud.sql/schema"]),
            )
            .await
            .expect("write and schema together run both statement kinds");
        assert_eq!(table_count(&service, &space).await, 3);
    }

    /// TC-1581 `ddl_requires_schema`: `off` and `log` keep the earlier rule
    /// for `write`; the default is `enforce`.
    #[tokio::test]
    async fn ddl_policy_reaches_the_actor_through_the_service() {
        let _serial = crate::sql::authority::LOG_COUNTER_LOCK.lock().await;
        use crate::sql::authority::DdlPolicy;
        for (policy, write_may_change_schema) in [
            (None, false),
            (Some(DdlPolicy::Enforce), false),
            (Some(DdlPolicy::Log), true),
            (Some(DdlPolicy::Off), true),
        ] {
            let repo = artifact_repository().await;
            let cache = TempDir::new().unwrap();
            let mut service =
                SqlService::new(cache.path().to_string_lossy().to_string(), u64::MAX, repo);
            if let Some(policy) = policy {
                service = service.with_ddl_policy(policy);
            }
            let space = test_space_id("sql-ddl-policy");
            let result = service
                .execute(
                    &space,
                    "main",
                    ddl("CREATE TABLE items (id INTEGER)"),
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await;
            assert_eq!(
                result.is_ok(),
                write_may_change_schema,
                "{policy:?}: {result:?}"
            );
        }
    }

    /// TC-1585: a `WITH … INSERT/UPDATE` is a write. It is made durable like
    /// any other write (a fresh node hydrating the artifact sees it) and
    /// reports its target tables for write hooks.
    #[tokio::test]
    async fn cte_wrapped_writes_are_durable_and_reported_as_writes() {
        let repo = artifact_repository().await;
        let cache_one = TempDir::new().unwrap();
        let cache_two = TempDir::new().unwrap();
        let space = test_space_id("sql-cte-write");
        let service = SqlService::new(
            cache_one.path().to_string_lossy().to_string(),
            u64::MAX,
            repo.clone(),
        );
        service
            .execute(
                &space,
                "main",
                ddl("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"),
                None,
                "tinycloud.sql/schema".to_string(),
            )
            .await
            .unwrap();

        for (sql, kind) in [
            (
                "WITH c AS (SELECT 'inserted' AS name) INSERT INTO items (name) SELECT name FROM c",
                "insert",
            ),
            (
                "WITH c AS (SELECT 'updated' AS name) UPDATE items SET name = (SELECT name FROM c)",
                "update",
            ),
        ] {
            let result = service
                .execute(
                    &space,
                    "main",
                    ddl(sql),
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await
                .unwrap_or_else(|e| panic!("{kind}: {e:?}"));
            assert_eq!(
                result.write_targets,
                vec![crate::write_hooks::TouchedTables::supported(vec![
                    "items".to_string()
                ])],
                "{kind} must report its target table for write hooks"
            );
            let SqlResponse::Execute(response) = result.response else {
                panic!("{kind}: expected an execute response");
            };
            assert_eq!(response.changes, 1, "{kind}");
        }
        drop(service);

        let recreated = SqlService::new(
            cache_two.path().to_string_lossy().to_string(),
            u64::MAX,
            repo,
        );
        let result = recreated
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT name FROM items".to_string(),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".to_string(),
            )
            .await
            .unwrap();
        let SqlResponse::Query(rows) = result.response else {
            panic!("expected rows");
        };
        assert_eq!(rows.rows, vec![vec![SqlValue::Text("updated".to_string())]]);
    }

    async fn pragma_value(service: &SqlService, space: &SpaceId, pragma: &str) -> SqlValue {
        let result = service
            .execute(
                space,
                "main",
                SqlRequest::Query {
                    sql: format!("PRAGMA {pragma}"),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
            .await
            .expect("admin reads a pragma");
        let SqlResponse::Query(rows) = result.response else {
            panic!("expected rows");
        };
        rows.rows[0][0].clone()
    }

    /// The connection-level PRAGMAs that request SQL must not be able to change.
    const STATE_PRAGMAS: [&str; 9] = [
        "PRAGMA writable_schema = ON",
        "PRAGMA query_only = ON",
        "PRAGMA foreign_keys = OFF",
        "PRAGMA ignore_check_constraints = ON",
        "PRAGMA recursive_triggers = ON",
        "PRAGMA max_page_count = 1",
        "PRAGMA cache_spill = 0",
        "PRAGMA soft_heap_limit = 1",
        "PRAGMA temp_store_directory = ''",
    ];

    async fn seeded_items(service: &SqlService, space: &SpaceId) {
        service
            .execute(
                space,
                "main",
                ddl("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)"),
                None,
                "tinycloud.sql/schema".to_string(),
            )
            .await
            .unwrap();
        service
            .execute(
                space,
                "main",
                ddl("INSERT INTO items (name) VALUES ('kept')"),
                None,
                "tinycloud.sql/write".to_string(),
            )
            .await
            .unwrap();
    }

    /// TC-1586: connection state is shared by every request on a database, so
    /// no request may change it. An admin may run only a short list of
    /// PRAGMAs (none of which change connection state); the rest are refused
    /// on every request path, and a later `write` request sees the opening
    /// state and cannot edit `sqlite_master`. Covers an in-memory database and
    /// one promoted to a WAL-backed file.
    #[tokio::test]
    async fn an_admin_request_cannot_change_connection_state() {
        for (name, memory_threshold) in [("sql-pragma-mem", u64::MAX), ("sql-pragma-file", 0)] {
            let repo = artifact_repository().await;
            let cache = TempDir::new().unwrap();
            let service = SqlService::new(
                cache.path().to_string_lossy().to_string(),
                memory_threshold,
                repo,
            );
            let space = test_space_id(name);
            seeded_items(&service, &space).await;
            let journal_mode = pragma_value(&service, &space, "journal_mode").await;
            let admin = || "tinycloud.sql/admin".to_string();

            for pragma in STATE_PRAGMAS {
                let query = SqlRequest::Query {
                    sql: pragma.to_string(),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                };
                let batch = SqlRequest::Batch {
                    statements: vec![SqlStatement {
                        sql: pragma.to_string(),
                        params: Vec::new(),
                    }],
                };
                let in_schema_list = SqlRequest::Execute {
                    schema: Some(vec![pragma.to_string()]),
                    sql: "SELECT 1".to_string(),
                    params: Vec::new(),
                };
                for request in [ddl(pragma), query, batch, in_schema_list] {
                    let refused = service
                        .execute(&space, "main", request, None, admin())
                        .await;
                    assert!(refused.is_err(), "{name}: {pragma}: {refused:?}");
                }
            }
            for pragma in [
                "journal_mode = DELETE",
                "journal_mode = OFF",
                "locking_mode = EXCLUSIVE",
            ] {
                let refused = service
                    .execute(
                        &space,
                        "main",
                        SqlRequest::Query {
                            sql: format!("PRAGMA {pragma}"),
                            params: Vec::new(),
                            max_rows: None,
                            max_bytes: None,
                        },
                        None,
                        admin(),
                    )
                    .await;
                assert!(refused.is_err(), "{name}: {pragma}: {refused:?}");
            }

            // A named statement is judged the same way.
            let named = Some(SqlCaveats {
                statements: Some(vec![crate::sql::caveats::PreparedStatement {
                    name: "state".into(),
                    sql: "PRAGMA writable_schema = ON".into(),
                }]),
                ..SqlCaveats::default()
            });
            let refused = service
                .execute(
                    &space,
                    "main",
                    SqlRequest::ExecuteStatement {
                        name: "state".into(),
                        params: Vec::new(),
                    },
                    named,
                    admin(),
                )
                .await;
            assert!(refused.is_err(), "{name}: named statement: {refused:?}");

            // The next request starts from the opening state.
            assert_eq!(
                pragma_value(&service, &space, "writable_schema").await,
                SqlValue::Integer(0),
                "{name}"
            );
            assert_eq!(
                pragma_value(&service, &space, "query_only").await,
                SqlValue::Integer(0),
                "{name}"
            );
            assert_eq!(
                pragma_value(&service, &space, "foreign_keys").await,
                SqlValue::Integer(1),
                "{name}"
            );
            assert_eq!(
                pragma_value(&service, &space, "journal_mode").await,
                journal_mode,
                "{name}"
            );

            // A holder of write only can write data, not the schema table.
            service
                .execute(
                    &space,
                    "main",
                    ddl("INSERT INTO items (name) VALUES ('more')"),
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await
                .unwrap_or_else(|e| panic!("{name}: write must still write data: {e:?}"));
            for sql in [
                "UPDATE sqlite_master SET name = 'renamed' WHERE name = 'items'",
                "DELETE FROM sqlite_master WHERE name = 'items'",
            ] {
                let refused = service
                    .execute(
                        &space,
                        "main",
                        ddl(sql),
                        None,
                        "tinycloud.sql/write".to_string(),
                    )
                    .await;
                assert!(
                    refused.is_err(),
                    "{name}: write must not run {sql}: {refused:?}"
                );
            }
            assert_eq!(table_count(&service, &space).await, 2, "{name}");
        }
    }

    /// TC-1586: an admin request that is allowed a PRAGMA (the database header
    /// values) leaves the connection as it found it, and the growth guard
    /// still works on the next request.
    #[tokio::test]
    async fn an_allowed_admin_pragma_leaves_the_growth_guard_working() {
        for (name, memory_threshold) in [
            ("sql-pragma-guard-mem", u64::MAX),
            ("sql-pragma-guard-file", 0),
        ] {
            let repo = artifact_repository().await;
            let cache = TempDir::new().unwrap();
            let service = SqlService::new(
                cache.path().to_string_lossy().to_string(),
                memory_threshold,
                repo,
            );
            let space = test_space_id(name);
            seeded_items(&service, &space).await;

            service
                .execute(
                    &space,
                    "main",
                    ddl("PRAGMA user_version = 7"),
                    None,
                    "tinycloud.sql/admin".to_string(),
                )
                .await
                .unwrap_or_else(|e| panic!("{name}: user_version is allowed: {e:?}"));
            assert_eq!(
                pragma_value(&service, &space, "user_version").await,
                SqlValue::Integer(7),
                "{name}"
            );
            assert_eq!(
                pragma_value(&service, &space, "foreign_keys").await,
                SqlValue::Integer(1),
                "{name}"
            );

            let grown = service
                .execute_without_growth(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: None,
                        sql: "INSERT INTO items (name) VALUES (?)".to_string(),
                        params: vec![SqlValue::Text("y".repeat(256 * 1024))],
                    },
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await;
            assert!(
                matches!(grown, Err(SqlError::StorageWouldGrow)),
                "{name}: the growth guard must still refuse growth: {grown:?}"
            );
            assert_eq!(
                table_count(&service, &space).await,
                1,
                "{name}: refused write undone"
            );
            service
                .execute_without_growth(
                    &space,
                    "main",
                    ddl("DELETE FROM items"),
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await
                .unwrap_or_else(|e| panic!("{name}: a shrinking write passes: {e:?}"));
        }
    }

    /// TC-1586: when the reset after a PRAGMA fails, the actor is retired
    /// rather than serving another request on a connection in unknown state.
    /// The next request rebuilds it from the durable copy, and nothing
    /// persisted before is lost.
    #[tokio::test]
    async fn a_failed_reset_retires_the_actor() {
        for (name, memory_threshold) in [
            ("sql-reset-fails-mem", u64::MAX),
            ("sql-reset-fails-file", 0),
        ] {
            let repo = artifact_repository().await;
            let cache = TempDir::new().unwrap();
            let service = SqlService::new(
                cache.path().to_string_lossy().to_string(),
                memory_threshold,
                repo,
            );
            let space = test_space_id(name);
            seeded_items(&service, &space).await;

            let key = (space.to_string(), "main".to_string());
            crate::sql::database::RESET_FAILURES
                .lock()
                .unwrap()
                .push(key.clone());
            let result = service
                .execute(
                    &space,
                    "main",
                    ddl("PRAGMA user_version = 5"),
                    None,
                    "tinycloud.sql/admin".to_string(),
                )
                .await;
            crate::sql::database::RESET_FAILURES
                .lock()
                .unwrap()
                .retain(|failing| *failing != key);
            assert!(
                matches!(result, Err(SqlError::Internal(_))),
                "{name}: the request must fail closed: {result:?}"
            );

            service
                .execute(
                    &space,
                    "main",
                    ddl("INSERT INTO items (name) VALUES ('after')"),
                    None,
                    "tinycloud.sql/write".to_string(),
                )
                .await
                .unwrap_or_else(|e| panic!("{name}: the next request rebuilds the actor: {e:?}"));
            assert_eq!(table_count(&service, &space).await, 2, "{name}");
        }
    }

    /// A retired actor stays registered until its connection is closed, and
    /// answers only then, so its replacement never starts beside it. A request
    /// that already waits for it fails without running.
    #[tokio::test]
    async fn a_retired_actor_closes_before_its_replacement_starts() {
        let repo = artifact_repository().await;
        let cache = TempDir::new().unwrap();
        let (closing, mut at_close) = tokio::sync::mpsc::unbounded_channel();
        let (go_on, held) = std::sync::mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let service = SqlService::new(cache.path().to_string_lossy().to_string(), 0, repo)
            .with_durability(DurabilityPolicy {
                seams: crate::sql::durability::CommitSeams {
                    before_close: Some(Arc::new(move || {
                        let _ = closing.send(());
                        let _ = held.lock().unwrap().recv();
                    })),
                    ..Default::default()
                },
                ..Default::default()
            });
        let space = test_space_id("sql-retired-closes-first");
        let key = (space.to_string(), "main".to_string());
        let registered = || service.databases.get(&key).map(|handle| handle.clone());
        seeded_items(&service, &space).await;

        for (round, failures) in [
            &crate::sql::database::RESET_FAILURES,
            &crate::sql::database::OPEN_TRANSACTIONS,
        ]
        .into_iter()
        .enumerate()
        {
            let retired = registered().unwrap();
            failures.lock().unwrap().push(key.clone());
            let request = tokio::spawn({
                let (service, space) = (service.clone(), space.clone());
                async move {
                    let sql = ddl("PRAGMA user_version = 5");
                    let ability = "tinycloud.sql/admin".to_string();
                    service.execute(&space, "main", sql, None, ability).await
                }
            });
            at_close.recv().await.unwrap();
            failures.lock().unwrap().retain(|failing| *failing != key);

            // Its connection is still open here.
            assert!(
                registered().is_some_and(|handle| handle.is_same_actor(&retired)),
                "a retired actor left the registry with its connection open"
            );
            let waiting = tokio::spawn({
                let retired = retired.clone();
                async move {
                    let sql = ddl("INSERT INTO items (name) VALUES ('waiting')");
                    let ability = "tinycloud.sql/write".to_string();
                    retired
                        .execute(sql, None, ability, GrowthPolicy::Allow)
                        .await
                }
            });
            while retired.queued() == 0 {
                tokio::task::yield_now().await;
            }
            let next = tokio::spawn({
                let (service, space) = (service.clone(), space.clone());
                async move {
                    let sql = ddl("INSERT INTO items (name) VALUES ('next')");
                    let ability = "tinycloud.sql/write".to_string();
                    service.execute(&space, "main", sql, None, ability).await
                }
            });
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            assert!(!request.is_finished() && !waiting.is_finished() && !next.is_finished());

            go_on.send(()).unwrap();
            assert!(matches!(
                request.await.unwrap(),
                Err(SqlError::Internal(reason)) if reason.starts_with("SQL connection")
            ));
            assert!(matches!(
                waiting.await.unwrap(),
                Err(SqlError::Internal(reason)) if reason == "Database actor dropped response"
            ));
            next.await.unwrap().unwrap();
            assert!(registered().is_some_and(|handle| !handle.is_same_actor(&retired)));
            // 'kept' and one 'next' for each round: 'waiting' never ran.
            assert_eq!(table_count(&service, &space).await, 2 + round as i64);
        }
    }

    /// TC-626: on a full space, writes that cannot grow the database run and
    /// a growing write is undone. Covers both an in-memory database and one
    /// promoted to a WAL-backed file (threshold 0), which is what large
    /// production databases use.
    #[tokio::test]
    async fn execute_without_growth_keeps_non_growing_writes_and_undoes_growth() {
        for (name, memory_threshold) in [("sql-growth-mem", u64::MAX), ("sql-growth-file", 0)] {
            let repo = artifact_repository().await;
            let cache = TempDir::new().unwrap();
            let space = test_space_id(name);
            let service = SqlService::new(
                cache.path().to_string_lossy().to_string(),
                memory_threshold,
                repo.clone(),
            );
            let write = |sql: &str, params: Vec<SqlValue>| SqlRequest::Execute {
                schema: None,
                sql: sql.to_string(),
                params,
            };
            let ability = || "tinycloud.sql/admin".to_string();
            for row in ["a", "b", "c"] {
                service
                    .execute(
                        &space,
                        "main",
                        SqlRequest::Execute {
                            schema: Some(vec![
                                "CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, body TEXT)"
                                    .to_string(),
                            ]),
                            sql: "INSERT INTO notes (id, body) VALUES (?, ?)".to_string(),
                            params: vec![
                                SqlValue::Text(row.into()),
                                SqlValue::Text("x".repeat(64)),
                            ],
                        },
                        None,
                        ability(),
                    )
                    .await
                    .unwrap();
            }
            let mut charged_bytes = repo
                .read_all("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap()
                .size_bytes;

            for sql in [
                "CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, body TEXT)",
                "DELETE FROM notes WHERE id = 'a'",
                "UPDATE notes SET body = 'shorter' WHERE id = 'b'",
            ] {
                service
                    .execute_without_growth(&space, "main", write(sql, vec![]), None, ability())
                    .await
                    .unwrap_or_else(|e| panic!("{name}: non-growing write must pass: {e}"));
                let artifact = repo
                    .read_all("sql", &space.to_string(), "main")
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    artifact.size_bytes <= charged_bytes,
                    "{name}: {sql} increased charged checkpoint + WAL bytes"
                );
                charged_bytes = artifact.size_bytes;
            }

            let grown = service
                .execute_without_growth(
                    &space,
                    "main",
                    write(
                        "INSERT INTO notes (id, body) VALUES ('big', ?)",
                        vec![SqlValue::Text("y".repeat(256 * 1024))],
                    ),
                    None,
                    ability(),
                )
                .await;
            assert!(
                matches!(grown, Err(SqlError::StorageWouldGrow)),
                "{name}: a growing write must be refused, got {grown:?}"
            );

            // A later successful persistence must not pick up the refused write.
            service
                .execute_without_growth(
                    &space,
                    "main",
                    write("UPDATE notes SET body = body", vec![]),
                    None,
                    ability(),
                )
                .await
                .unwrap();
            let cold_cache = TempDir::new().unwrap();
            let recreated = SqlService::new(
                cold_cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo.clone(),
            );
            for reader in [&service, &recreated] {
                let rows = reader
                    .execute(
                        &space,
                        "main",
                        SqlRequest::Query {
                            sql: "SELECT id, body FROM notes ORDER BY id".to_string(),
                            params: vec![],
                            max_rows: None,
                            max_bytes: None,
                        },
                        None,
                        "tinycloud.sql/read".to_string(),
                    )
                    .await
                    .unwrap();
                match rows.response {
                    SqlResponse::Query(query) => assert_eq!(
                        query.rows,
                        vec![
                            vec![SqlValue::Text("b".into()), SqlValue::Text("shorter".into())],
                            vec![SqlValue::Text("c".into()), SqlValue::Text("x".repeat(64))]
                        ],
                        "{name}: live and rehydrated state must retain the delete, not the refused insert"
                    ),
                    other => panic!("{name}: expected query rows, got {other:?}"),
                }
            }

            service
                .execute_without_growth(
                    &space,
                    "main",
                    write("DROP TABLE notes", vec![]),
                    None,
                    ability(),
                )
                .await
                .unwrap_or_else(|e| panic!("{name}: DROP must pass: {e}"));
            let artifact = repo
                .read_all("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap();
            assert!(
                artifact.size_bytes <= charged_bytes,
                "{name}: DROP increased charged checkpoint + WAL bytes"
            );
            let dropped_cache = TempDir::new().unwrap();
            let recreated = SqlService::new(
                dropped_cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo,
            );
            let dropped = recreated
                .execute(
                    &space,
                    "main",
                    SqlRequest::Query {
                        sql: "SELECT id FROM notes".into(),
                        params: vec![],
                        max_rows: None,
                        max_bytes: None,
                    },
                    None,
                    "tinycloud.sql/read".into(),
                )
                .await;
            assert!(
                matches!(dropped, Err(SqlError::Sqlite(_))),
                "{name}: the dropped table must remain absent after rehydration"
            );
        }
    }

    #[tokio::test]
    async fn execute_without_growth_rolls_back_growing_batch_before_rehydration() {
        for memory_threshold in [u64::MAX, 0] {
            let repo = artifact_repository().await;
            let cache = TempDir::new().unwrap();
            let cold_cache = TempDir::new().unwrap();
            let space = test_space_id("sql-growth-batch");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo.clone(),
            );
            service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: Some(vec![
                            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)".into(),
                        ]),
                        sql: "INSERT INTO notes VALUES (1, 'kept')".into(),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
                .unwrap();
            let charged_bytes = repo
                .read_all("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap()
                .size_bytes;
            for fail_after_growth in [false, true] {
                let mut statements = vec![
                    SqlStatement {
                        sql: "DELETE FROM notes".into(),
                        params: vec![],
                    },
                    SqlStatement {
                        sql: "INSERT INTO notes VALUES (2, ?)".into(),
                        params: vec![SqlValue::Text("x".repeat(256 * 1024))],
                    },
                ];
                if fail_after_growth {
                    statements.push(SqlStatement {
                        sql: "INSERT INTO notes VALUES (2, 'duplicate')".into(),
                        params: vec![],
                    });
                }
                let rejected = service
                    .execute_without_growth(
                        &space,
                        "main",
                        SqlRequest::Batch { statements },
                        None,
                        "tinycloud.sql/admin".into(),
                    )
                    .await;
                assert!(matches!(rejected, Err(SqlError::StorageWouldGrow)));
            }

            // Persist again so an escaped prefix or insertion cannot hide only
            // in the old actor's cache and disappear on cold hydration.
            service
                .execute_without_growth(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: None,
                        sql: "UPDATE notes SET body = body".into(),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
                .unwrap();
            let artifact = repo
                .read_all("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap();
            assert!(artifact.size_bytes <= charged_bytes);
            let recreated = SqlService::new(
                cold_cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo,
            );
            let result = recreated
                .execute(
                    &space,
                    "main",
                    SqlRequest::Query {
                        sql: "SELECT id, body FROM notes".into(),
                        params: vec![],
                        max_rows: None,
                        max_bytes: None,
                    },
                    None,
                    "tinycloud.sql/read".into(),
                )
                .await
                .unwrap();
            let SqlResponse::Query(query) = result.response else {
                panic!("expected query response");
            };
            assert_eq!(
                query.rows,
                vec![vec![SqlValue::Integer(1), SqlValue::Text("kept".into())]]
            );
        }
    }

    #[tokio::test]
    async fn sql_write_export_is_not_throttled_by_backup_pacing() {
        // Regression for tinycloud-node#112: handle_export paced the SQLite
        // backup at 5 pages / 250ms, capping export at ~80KB/s of database
        // size. Every write exports the full database, so a write on a ~2MB
        // database took ~25s and a production-sized (45MB) one ~9 minutes.
        let repo = artifact_repository().await;
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-export-speed");
        let service = SqlService::new(cache.path().to_string_lossy().to_string(), u64::MAX, repo);

        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "CREATE TABLE blobs (id INTEGER PRIMARY KEY, body TEXT NOT NULL)"
                        .to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/schema".to_string(),
            )
            .await
            .expect("create table");

        // Grow the database to ~2MB (1MB of random bytes hex-encoded).
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO blobs (body) VALUES (hex(randomblob(1000000)))".to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
            .await
            .expect("grow database");

        let start = std::time::Instant::now();
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO blobs (body) VALUES ('tiny')".to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
            .await
            .expect("small write");
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "small write on a ~2MB database took {elapsed:?}; the export backup must not be paced"
        );
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_save_restart_read() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_save_restart_read",
        )
        .await
        else {
            return;
        };
        let repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(Some(
                crate::database_artifacts::chunks::ChunkLimits {
                    artifact_bytes: 16 * 1024 * 1024,
                    account_bytes: 64 * 1024 * 1024,
                },
            )),
        );
        let cache_one = TempDir::new().unwrap();
        let cache_two = TempDir::new().unwrap();
        let space = test_space_id("chunked-checkpoint");
        let service = SqlService::new(
            cache_one.path().to_string_lossy().into_owned(),
            0,
            repo.clone(),
        );
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec![
                        "CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT, body BLOB)".into(),
                    ]),
                    sql: "INSERT INTO items(value,body) VALUES ('durable',randomblob(2097153))"
                        .into(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let superseded_part = fixture
            .conn
            .query_one(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT checkpoint_part_id FROM database_artifact".to_string(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<String>("", "checkpoint_part_id")
            .unwrap();
        let checkpoint_bytes: Vec<Vec<u8>> = fixture
            .conn
            .query_all(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT payload FROM artifact_chunk ORDER BY ordinal".to_string(),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get("", "payload").unwrap())
            .collect();
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO items(value,body) VALUES ('updated',x'01')".into(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let before = service.export(&space, "main").await.unwrap();
        service
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
        drop(service);
        // A fresh repository and empty local cache must use the stored parts.
        let reopened_repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(Some(
                crate::database_artifacts::chunks::ChunkLimits {
                    artifact_bytes: 16 * 1024 * 1024,
                    account_bytes: 64 * 1024 * 1024,
                },
            )),
        );
        let reopened = SqlService::new(
            cache_two.path().to_string_lossy().into_owned(),
            0,
            reopened_repo,
        );
        let result = reopened
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT value,length(body) FROM items ORDER BY id".into(),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".into(),
            )
            .await
            .unwrap();
        match result.response {
            SqlResponse::Query(query) => {
                assert_eq!(query.row_count, 2);
                assert_eq!(query.rows[0][0], SqlValue::Text("durable".into()));
                assert_eq!(query.rows[1][0], SqlValue::Text("updated".into()));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(before, reopened.export(&space, "main").await.unwrap());
        repo.reap_unused_parts(64).await.unwrap();
        let current_meta = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        let state = fixture.conn.query_one(sea_orm::Statement::from_string(
            sea_orm::DbBackend::Postgres,
            "SELECT max(octet_length(payload))::bigint AS max_bytes, count(*)::bigint AS chunks, count(*) FILTER(WHERE pg_column_compression(payload) IS NOT NULL)::bigint AS compressed FROM artifact_chunk".to_string(),
        )).await.unwrap().unwrap();
        assert_eq!(
            state.try_get::<i64>("", "chunks").unwrap(),
            ((current_meta.checkpoint_size_bytes as u64).div_ceil(1024 * 1024)
                + (current_meta.delta_size_bytes as u64).div_ceil(1024 * 1024)) as i64
        );
        let old_chunks = fixture
            .conn
            .query_one(sea_orm::Statement::from_sql_and_values(
                sea_orm::DbBackend::Postgres,
                "SELECT count(*)::bigint AS chunks FROM artifact_chunk WHERE part_id=$1",
                [superseded_part.clone().into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "chunks")
            .unwrap();
        assert_eq!(
            old_chunks,
            (current_meta.checkpoint_size_bytes as u64).div_ceil(1024 * 1024) as i64,
            "WAL publication must retain the base checkpoint"
        );
        let unchanged_bytes: Vec<Vec<u8>> = fixture
            .conn
            .query_all(sea_orm::Statement::from_sql_and_values(
                sea_orm::DbBackend::Postgres,
                "SELECT payload FROM artifact_chunk WHERE part_id=$1 ORDER BY ordinal",
                [superseded_part.clone().into()],
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get("", "payload").unwrap())
            .collect();
        assert_eq!(unchanged_bytes, checkpoint_bytes);
        assert!(state.try_get::<i64>("", "max_bytes").unwrap() <= 1024 * 1024);
        assert_eq!(state.try_get::<i64>("", "compressed").unwrap(), 0);
        let meta = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.revision, 2);
        assert!(meta.delta_size_bytes > 0);
        let old_wal: String = fixture
            .conn
            .query_one(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT delta_part_id FROM database_artifact".to_string(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "delta_part_id")
            .unwrap();
        let handle = reopened
            .databases
            .get(&(space.to_string(), "main".into()))
            .unwrap()
            .clone();
        reopened
            .persist_write(&space, "main", &handle, GrowthPolicy::Forbid)
            .await
            .unwrap();
        repo.reap_unused_parts(64).await.unwrap();
        let old_count: i64 = fixture
            .conn
            .query_one(sea_orm::Statement::from_sql_and_values(
                sea_orm::DbBackend::Postgres,
                "SELECT count(*)::bigint AS n FROM artifact_chunk WHERE part_id IN ($1,$2)",
                [superseded_part.into(), old_wal.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "n")
            .unwrap();
        assert_eq!(
            old_count, 0,
            "forced checkpoint must reclaim both old parts"
        );
        let fresh = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert!(!fresh.has_delta());
        assert_eq!(fresh.revision, 3);
        assert_eq!(before, reopened.export(&space, "main").await.unwrap());
        reopened
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_flag_off_reopen_can_write() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_flag_off_reopen_can_write",
        )
        .await
        else {
            return;
        };
        let repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(Some(
                crate::database_artifacts::chunks::ChunkLimits {
                    artifact_bytes: 1024 * 1024,
                    account_bytes: 4 * 1024 * 1024,
                },
            )),
        );
        let first = TempDir::new().unwrap();
        let second = TempDir::new().unwrap();
        let space = test_space_id("flag-off");
        let service = SqlService::new(first.path().to_string_lossy().into_owned(), 0, repo);
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec!["CREATE TABLE items(value TEXT)".into()]),
                    sql: "INSERT INTO items VALUES ('first')".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        service
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
        drop(service);
        let flag_off = Arc::new(SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()));
        assert!(flag_off.chunk_storage_active().await.unwrap());
        let reopened = SqlService::new(
            second.path().to_string_lossy().into_owned(),
            0,
            flag_off.clone(),
        );
        reopened
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO items VALUES ('second')".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let result = reopened
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT value FROM items ORDER BY rowid".into(),
                    params: vec![],
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".into(),
            )
            .await
            .unwrap();
        match result.response {
            SqlResponse::Query(query) => {
                assert_eq!(query.row_count, 2);
                assert_eq!(query.rows[1][0], SqlValue::Text("second".into()));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            flag_off
                .load_meta("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap()
                .storage_mode,
            "checkpoint-parts-v1"
        );
        reopened
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_refusal_preserves_backoff() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_refusal_preserves_backoff",
        )
        .await
        else {
            return;
        };
        let repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
                .with_chunk_limits(Some(crate::database_artifacts::chunks::ChunkLimits {
                    artifact_bytes: 1024 * 1024,
                    account_bytes: 4 * 1024 * 1024,
                }))
                .with_max_write_bytes(1),
        );
        let cache = TempDir::new().unwrap();
        let space = test_space_id("chunk-backoff");
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());
        for _ in 0..2 {
            let outcome = service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: Some(vec!["CREATE TABLE items(value TEXT)".into()]),
                        sql: "INSERT INTO items VALUES ('not saved')".into(),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await;
            assert!(
                matches!(outcome, Err(SqlError::DatabaseSizeLimit)),
                "{outcome:?}"
            );
            assert_eq!(
                service
                    .checkpoint_backoff
                    .get(&(space.to_string(), "main".into()))
                    .unwrap()
                    .failures,
                1,
                "immediate retry must not perform another failed checkpoint"
            );
        }
        assert!(repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn sql_write_survives_service_recreation_with_empty_cache() {
        let repo = artifact_repository().await;
        let cache_one = TempDir::new().unwrap();
        let cache_two = TempDir::new().unwrap();
        let space = test_space_id("sql-hydrate");

        let service = SqlService::new(
            cache_one.path().to_string_lossy().to_string(),
            u64::MAX,
            repo.clone(),
        );
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec![
                        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
                            .to_string(),
                    ]),
                    sql: "INSERT INTO items (name) VALUES (?)".to_string(),
                    params: vec![SqlValue::Text("durable".to_string())],
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
            .await
            .unwrap();
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO items (name) VALUES (?)".to_string(),
                    params: vec![SqlValue::Text("updated".to_string())],
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
            .await
            .unwrap();
        drop(service);

        let recreated = SqlService::new(
            cache_two.path().to_string_lossy().to_string(),
            u64::MAX,
            repo,
        );
        let result = recreated
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT name FROM items ORDER BY id".to_string(),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".to_string(),
            )
            .await
            .unwrap();

        match result.response {
            SqlResponse::Query(query) => {
                assert_eq!(query.row_count, 2);
                assert_eq!(query.rows[0][0], SqlValue::Text("durable".to_string()));
                assert_eq!(query.rows[1][0], SqlValue::Text("updated".to_string()));
            }
            other => panic!("expected query response, got {:?}", other),
        }

        let hydrated_path = cache_two.path().join(space.to_string()).join("main.db");
        assert!(
            hydrated_path.exists(),
            "durable artifact should hydrate cache"
        );
    }

    #[tokio::test]
    async fn file_backed_small_writes_persist_wal_not_full_database() {
        let repo = artifact_repository().await;
        let cache_one = TempDir::new().unwrap();
        let cache_two = TempDir::new().unwrap();
        let space = test_space_id("sql-wal-delta");
        let service = SqlService::new(
            cache_one.path().to_string_lossy().to_string(),
            0,
            repo.clone(),
        );

        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
                        .to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/schema".to_string(),
            )
            .await
            .unwrap();
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO items (name) VALUES ('one')".to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
            .await
            .unwrap();

        let artifact = repo
            .read_all("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(artifact.storage_mode, "checkpoint+wal");
        assert!(artifact.delta_size_bytes > 0);
        println!(
            "sql artifact persistence: checkpoint={} delta={}",
            artifact.payload.len(),
            artifact.delta_size_bytes
        );
        assert!(
            artifact.delta_size_bytes < artifact.payload.len() as i64,
            "a small write should transfer fewer bytes than the checkpoint"
        );

        // User-facing export must not reset the WAL baseline. A later delta
        // still has to contain both acknowledged writes.
        service.export(&space, "main").await.unwrap();
        let after_export = repo
            .read_all("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_export.revision, artifact.revision);
        assert_eq!(after_export.payload, artifact.payload);
        assert_eq!(after_export.delta_payload, artifact.delta_payload);
        assert_eq!(after_export.size_bytes, artifact.size_bytes);
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO items (name) VALUES ('two')".to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
            .await
            .unwrap();

        let recreated = SqlService::new(cache_two.path().to_string_lossy().to_string(), 0, repo);
        let result = recreated
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT name FROM items ORDER BY id".to_string(),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".to_string(),
            )
            .await
            .unwrap();
        match result.response {
            SqlResponse::Query(query) => {
                assert_eq!(query.row_count, 2);
                assert_eq!(query.rows[0][0], SqlValue::Text("one".to_string()));
                assert_eq!(query.rows[1][0], SqlValue::Text("two".to_string()));
            }
            other => panic!("expected query response, got {other:?}"),
        }
    }

    /// TC-887: in `encrypt` mode the durable copy of a SQL database (its
    /// checkpoint and its WAL delta) holds no SQLite bytes and no row data,
    /// and a cold cache hydrates the same rows from it. Without usable keys
    /// a read or a write answers `Unavailable` (503) and stores nothing.
    #[tokio::test]
    async fn sealed_sql_database_hydrates_a_cold_cache() {
        use crate::at_rest::{AtRestMode, DataKeyProvider, FixedKeyProvider, TestAtRestSource};
        use crate::models::database_artifact;
        use sea_orm::EntityTrait;

        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let keys: Arc<dyn DataKeyProvider> = Arc::new(FixedKeyProvider::new([9; 32]));
        let source = TestAtRestSource::new(AtRestMode::Encrypt, true, Some(keys));
        let repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(db.clone()).with_at_rest(source.clone()),
        );
        let space = test_space_id("sql-sealed");
        let marker = "tc887-sealed-row-marker";
        let query = || SqlRequest::Query {
            sql: "SELECT name FROM items ORDER BY id".to_string(),
            params: Vec::new(),
            max_rows: None,
            max_bytes: None,
        };

        let cache_one = TempDir::new().unwrap();
        let service = SqlService::new(
            cache_one.path().to_string_lossy().to_string(),
            0,
            repo.clone(),
        );
        for (sql, ability) in [
            (
                "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)".to_string(),
                "tinycloud.sql/schema",
            ),
            (
                format!("INSERT INTO items (name) VALUES ('{marker}')"),
                "tinycloud.sql/admin",
            ),
        ] {
            service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: None,
                        sql,
                        params: Vec::new(),
                    },
                    None,
                    ability.to_string(),
                )
                .await
                .unwrap();
        }
        drop(service);

        let row = database_artifact::Entity::find()
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.storage_mode, "checkpoint+wal");
        assert_eq!(
            (row.payload_encoding, row.delta_encoding),
            (Some(1), Some(1))
        );
        for stored in [&row.payload, row.delta_payload.as_ref().unwrap()] {
            assert!(!stored.starts_with(SQLITE_MAGIC));
            assert!(!stored
                .windows(marker.len())
                .any(|window| window == marker.as_bytes()));
        }

        let cache_two = TempDir::new().unwrap();
        let recreated = SqlService::new(
            cache_two.path().to_string_lossy().to_string(),
            0,
            repo.clone(),
        );
        let result = recreated
            .execute(
                &space,
                "main",
                query(),
                None,
                "tinycloud.sql/read".to_string(),
            )
            .await
            .unwrap();
        match result.response {
            SqlResponse::Query(rows) => {
                assert_eq!(rows.rows, vec![vec![SqlValue::Text(marker.to_string())]]);
            }
            other => panic!("expected query response, got {other:?}"),
        }
        drop(recreated);

        // Locked keys: the sealed database is not served.
        source.set_provider(Some(Arc::new(FixedKeyProvider::new([9; 32]).locked())));
        let cache_three = TempDir::new().unwrap();
        let locked = SqlService::new(
            cache_three.path().to_string_lossy().to_string(),
            0,
            repo.clone(),
        );
        let read = locked
            .execute(
                &space,
                "main",
                query(),
                None,
                "tinycloud.sql/read".to_string(),
            )
            .await;
        assert!(matches!(read, Err(SqlError::Unavailable)), "{read:?}");
        // The gate closed: a new database's first write is refused, not
        // stored as plaintext.
        source.set(AtRestMode::Encrypt, false);
        let write = locked
            .execute(
                &space,
                "fresh",
                SqlRequest::Execute {
                    schema: None,
                    sql: "CREATE TABLE t (id INTEGER)".to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/schema".to_string(),
            )
            .await;
        assert!(matches!(write, Err(SqlError::Unavailable)), "{write:?}");
        assert_eq!(
            database_artifact::Entity::find()
                .all(&db)
                .await
                .unwrap()
                .len(),
            1,
            "nothing stored for the refused write"
        );
    }

    #[test]
    fn hydration_temp_paths_never_collide_between_checkpoint_and_wal() {
        let database = PathBuf::from("/cache/space/main.db");
        let wal = sql_wal_path(&database);

        // The defect: `with_extension` REPLACES the last extension, so the two
        // distinct targets of one hydration mapped onto a single temp file and
        // cross-consumed each other's bytes.
        assert_eq!(
            database.with_extension("db.tmp"),
            wal.with_extension("db.tmp"),
            "this equality is the bug being fixed; if it ever stops holding the \
             regression below no longer proves anything"
        );

        let database_temp = temp_write_path(&database);
        let wal_temp = temp_write_path(&wal);
        assert_ne!(database_temp, wal_temp);
        assert_ne!(
            temp_write_path(&database),
            temp_write_path(&database),
            "two writes of one target must not share a temp path either"
        );

        // Same directory, so the rename that publishes the file stays atomic.
        assert_eq!(database_temp.parent(), database.parent());
        assert_eq!(wal_temp.parent(), wal.parent());
        // And a temp path must never be mistaken for the file it stages.
        assert_ne!(database_temp, database);
        assert_ne!(wal_temp, wal);
    }

    #[test]
    fn hydration_payload_headers_are_checked_against_their_role() {
        let database = [SQLITE_MAGIC, &[0u8; 84][..]].concat();
        let wal = [&[0x37, 0x7f, 0x06, 0x82][..], &[0u8; 28][..]].concat();
        let wal_big_endian_checksums = [&[0x37, 0x7f, 0x06, 0x83][..], &[0u8; 28][..]].concat();

        assert!(is_sqlite_database(&database));
        assert!(is_sqlite_wal(&wal));
        assert!(is_sqlite_wal(&wal_big_endian_checksums));

        // The two cross-consumption outcomes the temp-path collision produced.
        assert!(
            !is_sqlite_database(&wal),
            "WAL bytes on the database path open as a fresh empty database"
        );
        assert!(
            !is_sqlite_wal(&database),
            "checkpoint bytes on the WAL path make SQLite ignore the WAL"
        );

        assert!(!is_sqlite_database(&[]));
        assert!(!is_sqlite_wal(&[]));
        assert!(!is_sqlite_database(&SQLITE_MAGIC[..8]));
    }

    #[tokio::test]
    async fn hydration_rejects_a_checkpoint_that_is_not_a_database() {
        let repo = artifact_repository().await;
        let space = test_space_id("sql-bad-header");
        // A durable row whose payload is not a database: hydrating it would
        // hand SQLite bytes it opens as an empty database, and the next write
        // would make that emptiness durable.
        repo.save(
            "sql",
            &space.to_string(),
            "main",
            vec![0x37, 0x7f, 0x06, 0x82, 0, 0, 0, 0].into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();

        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().to_string(), u64::MAX, repo);
        let err = service
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT 1".to_string(),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".to_string(),
            )
            .await
            .expect_err("hydration must refuse a checkpoint with no SQLite header");
        assert!(
            matches!(&err, SqlError::Internal(message) if message.contains("file header")),
            "expected a loud header failure, got {err:?}"
        );
        assert!(
            !cache
                .path()
                .join(space.to_string())
                .join("main.db")
                .exists(),
            "a rejected payload must never reach the cache"
        );
    }

    /// Counts `load` calls so a test can assert how many hydrations ran.
    struct CountingArtifactRepository {
        inner: Arc<SeaOrmDatabaseArtifactRepository>,
        loads: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl DatabaseArtifactRepository for CountingArtifactRepository {
        async fn load_meta(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            self.loads.fetch_add(1, Ordering::Relaxed);
            self.inner.load_meta(service, space, name).await
        }

        async fn read_chunks(
            &self,
            service: &str,
            space: &str,
            name: &str,
            meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.inner
                .read_chunks(service, space, name, meta, sink)
                .await
        }

        async fn save(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            self.inner
                .save(service, space, name, payload, expected)
                .await
        }

        async fn save_delta(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DeltaSave, DatabaseArtifactError> {
            self.inner
                .save_delta(service, space, name, payload, expected)
                .await
        }
    }

    #[tokio::test]
    async fn concurrent_cold_reads_hydrate_the_cache_exactly_once() {
        let repo = artifact_repository().await;
        let space = test_space_id("sql-cold-stampede");
        let seed_cache = TempDir::new().unwrap();
        let seed = SqlService::new(
            seed_cache.path().to_string_lossy().to_string(),
            u64::MAX,
            repo.clone(),
        );
        seed.execute(
            &space,
            "main",
            SqlRequest::Execute {
                schema: Some(vec![
                    "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)".to_string(),
                ]),
                sql: "INSERT INTO items (name) VALUES ('durable')".to_string(),
                params: Vec::new(),
            },
            None,
            "tinycloud.sql/admin".to_string(),
        )
        .await
        .unwrap();
        drop(seed);

        // A cold service, then a stampede of readers for one database. Each
        // hydration deletes and rewrites the files the others are writing (and
        // that the actor will open), so exactly one may run.
        let loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().to_string(),
            u64::MAX,
            Arc::new(CountingArtifactRepository {
                inner: repo,
                loads: loads.clone(),
            }),
        );

        let readers = (0..8)
            .map(|_| {
                let service = service.clone();
                let space = space.clone();
                tokio::spawn(async move {
                    service
                        .execute(
                            &space,
                            "main",
                            SqlRequest::Query {
                                sql: "SELECT name FROM items".to_string(),
                                params: Vec::new(),
                                max_rows: None,
                                max_bytes: None,
                            },
                            None,
                            "tinycloud.sql/read".to_string(),
                        )
                        .await
                })
            })
            .collect::<Vec<_>>();

        for reader in readers {
            let result = reader.await.unwrap().expect("every cold reader must serve");
            match result.response {
                SqlResponse::Query(query) => assert_eq!(query.row_count, 1),
                other => panic!("expected query response, got {other:?}"),
            }
        }
        assert_eq!(
            loads.load(Ordering::Relaxed),
            1,
            "the miss -> hydrate -> spawn window must be serialized per database"
        );
    }

    /// TC-2961: a checkpoint over the artifact write limit answers 507 and is
    /// never sent; the database's writes are then refused without reloading
    /// it until a back-off ends, and each further refusal doubles the back-off.
    #[tokio::test]
    async fn a_refused_checkpoint_backs_off_writes_without_reloading() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cache = TempDir::new().unwrap();
        let mut service = SqlService::new(
            cache.path().to_string_lossy().to_string(),
            u64::MAX,
            Arc::new(CountingArtifactRepository {
                inner: Arc::new(SeaOrmDatabaseArtifactRepository::new(db).with_max_write_bytes(1)),
                loads: loads.clone(),
            }),
        );
        let first = Duration::from_millis(300);
        service.checkpoint_backoff_bounds = (first, Duration::from_secs(10));
        let space = test_space_id("sql-checkpoint-backoff");
        let write = || {
            service.execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec!["CREATE TABLE IF NOT EXISTS items (v)".to_string()]),
                    sql: "INSERT INTO items VALUES (1)".to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
        };
        let refused = |result: Result<SqlExecutionResult, SqlError>| {
            matches!(result, Err(SqlError::DatabaseSizeLimit))
        };

        assert!(refused(write().await), "the checkpoint is over the limit");
        assert_eq!(loads.load(Ordering::Relaxed), 1, "one hydration");
        assert!(refused(write().await));
        assert_eq!(loads.load(Ordering::Relaxed), 1, "backed off: not reloaded");

        tokio::time::sleep(first + Duration::from_millis(50)).await;
        assert!(
            refused(write().await),
            "tried again once the back-off ended"
        );
        assert_eq!(loads.load(Ordering::Relaxed), 2);
        // The second back-off is twice the first.
        tokio::time::sleep(first + Duration::from_millis(50)).await;
        assert!(refused(write().await));
        assert_eq!(loads.load(Ordering::Relaxed), 2, "still backed off");
        tokio::time::sleep(first).await;
        assert!(refused(write().await));
        assert_eq!(loads.load(Ordering::Relaxed), 3);
    }

    /// TC-2961: a database stored over the artifact read limit is not
    /// loaded; a read and a write to it both answer the 507 size limit, not
    /// an internal error.
    #[tokio::test]
    async fn a_database_over_the_read_limit_answers_the_size_limit() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let space = test_space_id("sql-read-limit");
        let insert = || SqlRequest::Execute {
            schema: Some(vec!["CREATE TABLE IF NOT EXISTS items (v)".to_string()]),
            sql: "INSERT INTO items VALUES (1)".to_string(),
            params: Vec::new(),
        };
        let admin = || "tinycloud.sql/admin".to_string();
        let writer_cache = TempDir::new().unwrap();
        let writer = SqlService::new(
            writer_cache.path().to_string_lossy().to_string(),
            u64::MAX,
            Arc::new(SeaOrmDatabaseArtifactRepository::new(db.clone())),
        );
        writer
            .execute(&space, "main", insert(), None, admin())
            .await
            .unwrap();

        let reader_cache = TempDir::new().unwrap();
        let reader = SqlService::new(
            reader_cache.path().to_string_lossy().to_string(),
            u64::MAX,
            Arc::new(SeaOrmDatabaseArtifactRepository::new(db).with_max_read_bytes(1)),
        );
        let read = reader
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT count(*) FROM items".into(),
                    params: vec![],
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".to_string(),
            )
            .await;
        assert!(
            matches!(read, Err(SqlError::DatabaseTooLargeToLoad)),
            "{read:?}"
        );
        let written = reader
            .execute(&space, "main", insert(), None, admin())
            .await;
        assert!(
            matches!(written, Err(SqlError::DatabaseTooLargeToLoad)),
            "{written:?}"
        );
    }

    /// Holds every load at its first part until the gate opens.
    struct StalledSink {
        entered: Arc<std::sync::atomic::AtomicUsize>,
        gate: Arc<tokio::sync::Semaphore>,
    }

    #[async_trait]
    impl ArtifactSink for StalledSink {
        fn buffers_in_memory(&self) -> bool {
            false
        }
        async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
            Ok(())
        }
        async fn begin_part(
            &mut self,
            part: crate::database_artifacts::ArtifactPart,
        ) -> Result<(), DatabaseArtifactError> {
            if part == crate::database_artifacts::ArtifactPart::Checkpoint {
                self.entered.fetch_add(1, Ordering::SeqCst);
                drop(self.gate.acquire().await.unwrap());
            }
            Ok(())
        }
        async fn write(&mut self, _bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
            Ok(())
        }
        async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
            Ok(())
        }
    }

    /// TC-2961 (Bobbie's F1): another tenant's two large loads hold both
    /// large-transfer permits. This tenant's large checkpoint save queues for
    /// a permit past `artifact_transfer`, sends nothing and is answered busy.
    /// That is not a failed checkpoint: once the permits are free, its next
    /// write goes through, with no back-off.
    #[tokio::test]
    async fn a_save_still_queued_for_a_permit_starts_no_back_off() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(db);
        let large = crate::database_artifacts::BASE_TIMEOUT_PAYLOAD_BYTES + 1;
        for name in ["h1", "h2"] {
            repo.save(
                "sql",
                "other-tenant",
                name,
                vec![1; large].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        }
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let holders: Vec<_> = ["h1", "h2"]
            .into_iter()
            .map(|name| {
                let repo = repo.clone();
                let mut sink = StalledSink {
                    entered: entered.clone(),
                    gate: gate.clone(),
                };
                tokio::spawn(async move {
                    let meta = repo
                        .load_meta("sql", "other-tenant", name)
                        .await
                        .unwrap()
                        .unwrap();
                    repo.read_chunks("sql", "other-tenant", name, &meta, &mut sink)
                        .await
                })
            })
            .collect();
        tokio::time::timeout(Duration::from_secs(10), async {
            while entered.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the holders start");

        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().to_string(),
            u64::MAX,
            Arc::new(repo.clone()),
        )
        .with_wait_bounds(SqlWaitBounds {
            artifact_transfer: Duration::from_millis(500),
            ..SqlWaitBounds::default()
        });
        let space = test_space_id("queued-save");
        let write = |table: &str, value: &str| SqlRequest::Execute {
            schema: Some(vec![format!("CREATE TABLE IF NOT EXISTS {table} (v)")]),
            sql: format!("INSERT INTO {table} VALUES ({value})"),
            params: Vec::new(),
        };
        let admin = || "tinycloud.sql/admin".to_string();
        let queued = service
            .execute(
                &space,
                "main",
                write("b", "zeroblob(9437184)"),
                None,
                admin(),
            )
            .await;
        assert!(
            matches!(queued, Err(SqlError::Busy(SqlBusyStage::ArtifactTransfer))),
            "{queued:?}"
        );

        gate.add_permits(1);
        for holder in holders {
            holder.await.unwrap().unwrap();
        }
        let next = service
            .execute(&space, "main", write("s", "1"), None, admin())
            .await;
        assert!(next.is_ok(), "no back-off: {next:?}");
    }

    /// Fails the next `failures` repository calls with `error`, then
    /// delegates.
    struct FlakyArtifactRepository {
        inner: Arc<SeaOrmDatabaseArtifactRepository>,
        failures: AtomicU64,
        error: fn() -> DbErr,
    }

    /// Performs every save, then reports the first `lost_replies` of them
    /// as lost connections: the write committed, its reply never arrived.
    struct LostReplyArtifactRepository {
        inner: Arc<SeaOrmDatabaseArtifactRepository>,
        lost_replies: AtomicU64,
    }

    impl LostReplyArtifactRepository {
        fn lose_reply(&self) -> Result<(), DatabaseArtifactError> {
            let losing = self
                .lost_replies
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if losing {
                Err(DatabaseArtifactError::Db(DbErr::Exec(
                    sea_orm::RuntimeErr::SqlxError(sea_orm::error::SqlxError::Io(
                        std::io::Error::from(std::io::ErrorKind::TimedOut),
                    )),
                )))
            } else {
                Ok(())
            }
        }
    }

    #[async_trait]
    impl DatabaseArtifactRepository for LostReplyArtifactRepository {
        async fn load_meta(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            self.inner.load_meta(service, space, name).await
        }

        async fn read_chunks(
            &self,
            service: &str,
            space: &str,
            name: &str,
            meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.inner
                .read_chunks(service, space, name, meta, sink)
                .await
        }

        async fn save(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            let saved = self
                .inner
                .save(service, space, name, payload, expected)
                .await?;
            self.lose_reply()?;
            Ok(saved)
        }

        async fn save_delta(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DeltaSave, DatabaseArtifactError> {
            let saved = self
                .inner
                .save_delta(service, space, name, payload, expected)
                .await?;
            self.lose_reply()?;
            Ok(saved)
        }
    }

    /// TC-1054 (Astra's P2): a persist whose write committed but whose reply
    /// was lost is `OutcomeUnknown`, not a retryable `Unavailable`: the write
    /// is durable, and a blind fresh retry would apply it twice.
    #[tokio::test]
    async fn a_lost_commit_reply_is_an_unknown_outcome() {
        let repo = Arc::new(LostReplyArtifactRepository {
            inner: artifact_repository().await,
            lost_replies: AtomicU64::new(0),
        });
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-lost-reply");
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        );
        let write = |value: &'static str| {
            service.execute(
                &space,
                "a",
                insert(value),
                None,
                "tinycloud.sql/admin".into(),
            )
        };
        write("first").await.unwrap();

        repo.lost_replies.store(1, Ordering::SeqCst);
        let err = write("second").await.expect_err("the reply was lost");
        assert!(matches!(err, SqlError::OutcomeUnknown), "{err:?}");
        // The write is durable: reading back (after re-hydration) shows it,
        // which is what the client must do before deciding to retry.
        let read = service
            .execute(&space, "a", count(), None, "tinycloud.sql/read".into())
            .await
            .unwrap();
        match read.response {
            SqlResponse::Query(query) => {
                assert_eq!(query.rows, vec![vec![SqlValue::Integer(2)]])
            }
            other => panic!("expected a query response, got {other:?}"),
        }
    }

    impl FlakyArtifactRepository {
        fn fail(&self) -> Result<(), DatabaseArtifactError> {
            let failing = self
                .failures
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if failing {
                Err(DatabaseArtifactError::Db((self.error)()))
            } else {
                Ok(())
            }
        }
    }

    #[async_trait]
    impl DatabaseArtifactRepository for FlakyArtifactRepository {
        async fn load_meta(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            self.fail()?;
            self.inner.load_meta(service, space, name).await
        }

        async fn read_chunks(
            &self,
            service: &str,
            space: &str,
            name: &str,
            meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.inner
                .read_chunks(service, space, name, meta, sink)
                .await
        }

        async fn save(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            self.fail()?;
            self.inner
                .save(service, space, name, payload, expected)
                .await
        }

        async fn save_delta(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DeltaSave, DatabaseArtifactError> {
            self.fail()?;
            self.inner
                .save_delta(service, space, name, payload, expected)
                .await
        }
    }

    fn insert(value: &str) -> SqlRequest {
        SqlRequest::Execute {
            schema: Some(vec![
                "CREATE TABLE IF NOT EXISTS items (name TEXT)".to_string()
            ]),
            sql: format!("INSERT INTO items (name) VALUES ('{value}')"),
            params: Vec::new(),
        }
    }

    fn count() -> SqlRequest {
        SqlRequest::Query {
            sql: "SELECT COUNT(*) FROM items".to_string(),
            params: Vec::new(),
            max_rows: None,
            max_bytes: None,
        }
    }

    /// TC-1054: a lost connection, an exhausted pool or a statement timeout
    /// on the durable store, during hydration or persistence, is a
    /// retryable `Unavailable` (503), not an internal error; the database's
    /// operation lock is released on that path, so the next request on the
    /// same database runs instead of queueing behind it.
    #[tokio::test]
    async fn transient_storage_errors_are_unavailable_and_release_the_lock() {
        let lost: fn() -> DbErr = || {
            DbErr::Exec(sea_orm::RuntimeErr::SqlxError(
                sea_orm::error::SqlxError::Io(std::io::Error::from(std::io::ErrorKind::TimedOut)),
            ))
        };
        let exhausted: fn() -> DbErr =
            || DbErr::ConnectionAcquire(sea_orm::error::ConnAcquireErr::Timeout);
        for error in [lost, exhausted] {
            let inner = artifact_repository().await;
            let repo = Arc::new(FlakyArtifactRepository {
                inner: inner.clone(),
                failures: AtomicU64::new(0),
                error,
            });
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-transient");
            let mut service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                u64::MAX,
                repo.clone(),
            );
            // Back-off off here: the TC-2961 back-off is covered by its own test.
            service.checkpoint_backoff_bounds = (Duration::ZERO, Duration::ZERO);
            // The bound is above every bounded wait on this path (lock 30 s,
            // hydration 30 s, transfer 45 s), so a slow-but-bounded stall
            // surfaces as a typed `Busy(stage)` naming the stage; only an
            // unbounded wait trips this timeout (TC-1317 review).
            let run = |db: &'static str, request: SqlRequest, ability: &'static str| {
                let service = &service;
                let space = &space;
                async move {
                    tokio::time::timeout(
                        std::time::Duration::from_secs(60),
                        service.execute(space, db, request, None, ability.to_string()),
                    )
                    .await
                    .expect("a request on a database whose last request failed must not wait")
                }
            };
            for db in ["a", "b"] {
                run(db, insert("seed"), "tinycloud.sql/admin")
                    .await
                    .unwrap();
            }

            // Persistence fails: the write is refused as retryable.
            repo.failures.store(1, Ordering::SeqCst);
            let err = run("a", insert("lost"), "tinycloud.sql/admin")
                .await
                .expect_err("a write whose persist failed must fail");
            assert!(matches!(err, SqlError::Unavailable), "{err:?}");
            // The lock was released and the failed write's local state
            // discarded: the next write on `a` re-hydrates and succeeds,
            // and `b` was never affected.
            run("a", insert("retried"), "tinycloud.sql/admin")
                .await
                .unwrap();
            run("b", count(), "tinycloud.sql/read").await.unwrap();

            // Hydration fails on a cold node: retryable, then served.
            let cold_cache = TempDir::new().unwrap();
            let cold = SqlService::new(
                cold_cache.path().to_string_lossy().into_owned(),
                u64::MAX,
                repo.clone(),
            );
            repo.failures.store(1, Ordering::SeqCst);
            let err = cold
                .execute(&space, "a", count(), None, "tinycloud.sql/read".into())
                .await
                .expect_err("a read whose hydration failed must fail");
            assert!(matches!(err, SqlError::Unavailable), "{err:?}");
            let served = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                cold.execute(&space, "a", count(), None, "tinycloud.sql/read".into()),
            )
            .await
            .expect("the hydration failure released the lock")
            .unwrap();
            match served.response {
                SqlResponse::Query(query) => {
                    assert_eq!(query.rows, vec![vec![SqlValue::Integer(2)]])
                }
                other => panic!("expected a query response, got {other:?}"),
            }
        }
    }

    #[derive(Clone, Default)]
    struct ManualClock(Arc<AtomicU64>);

    impl crate::db_retry::Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn lost_connection() -> DbErr {
        DbErr::Exec(sea_orm::RuntimeErr::SqlxError(
            sea_orm::error::SqlxError::Io(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        ))
    }

    /// A seeded database `a`, and a cold service over it (an empty cache)
    /// with the operation budget, whose artifact reads fail while
    /// `repo.failures` is above zero.
    async fn cold_service_over_a_seeded_database() -> (
        SqlService,
        Arc<FlakyArtifactRepository>,
        SpaceId,
        Vec<TempDir>,
    ) {
        let repo = Arc::new(FlakyArtifactRepository {
            inner: artifact_repository().await,
            failures: AtomicU64::new(0),
            error: lost_connection,
        });
        let space = test_space_id("sql-hydration-retry");
        let seed_cache = TempDir::new().unwrap();
        let seeder = SqlService::new(
            seed_cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        );
        seeder
            .execute(
                &space,
                "a",
                insert("seed"),
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let cold_cache = TempDir::new().unwrap();
        let cold = SqlService::new(
            cold_cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        )
        .with_retry_policy(Some(crate::db_retry::RetryPolicy::new(
            std::time::Duration::from_secs(10),
        )));
        (cold, repo, space, vec![seed_cache, cold_cache])
    }

    /// TC-2610: a cold read whose hydration meets a lost connection restarts
    /// its artifact read once, inside the request, and is served.
    #[tokio::test]
    async fn a_hydration_read_recovers_in_request_after_a_lost_connection() {
        let (cold, repo, space, _caches) = cold_service_over_a_seeded_database().await;
        repo.failures.store(1, Ordering::SeqCst);

        let served = crate::db_retry::isolate_overload(cold.execute(
            &space,
            "a",
            count(),
            None,
            "tinycloud.sql/read".into(),
        ))
        .await
        .expect("the hydration was retried and served");

        assert_eq!(repo.failures.load(Ordering::SeqCst), 0, "the loss was met");
        match served.response {
            SqlResponse::Query(query) => assert_eq!(query.rows, vec![vec![SqlValue::Integer(1)]]),
            other => panic!("expected a query response, got {other:?}"),
        }
    }

    /// TC-2610: inside the overload window the hydration read is not
    /// retried; the same loss after the window is.
    #[tokio::test]
    async fn the_overload_signal_suppresses_the_hydration_retry_until_its_window_ends() {
        use crate::db_retry::{with_overload_signal, OverloadSignal, OVERLOAD_SUPPRESS};
        let clock = ManualClock::default();
        let signal = OverloadSignal::new(clock.clone(), OVERLOAD_SUPPRESS);
        clock.0.store(1_000, Ordering::SeqCst);
        signal.stamp("request_timeout");

        clock.0.store(1_000 + 29_999, Ordering::SeqCst);
        let (cold, repo, space, _caches) = cold_service_over_a_seeded_database().await;
        repo.failures.store(1, Ordering::SeqCst);
        let inside = with_overload_signal(
            signal.clone(),
            cold.execute(&space, "a", count(), None, "tinycloud.sql/read".into()),
        )
        .await;
        assert!(
            matches!(inside, Err(SqlError::Unavailable)),
            "inside the window: not retried, {inside:?}"
        );
        assert_eq!(
            repo.failures.load(Ordering::SeqCst),
            0,
            "one loss, one read"
        );

        clock.0.store(1_000 + 30_000, Ordering::SeqCst);
        let (cold, repo, space, _caches) = cold_service_over_a_seeded_database().await;
        repo.failures.store(1, Ordering::SeqCst);
        let after = with_overload_signal(
            signal,
            cold.execute(&space, "a", count(), None, "tinycloud.sql/read".into()),
        )
        .await
        .expect("after the window the hydration is retried and served");
        assert_eq!(repo.failures.load(Ordering::SeqCst), 0);
        assert!(matches!(after.response, SqlResponse::Query(_)));
    }

    /// TC-2610: work that runs on a spawned task is refused inside a retry
    /// attempt, since the owner's budget could not stop it: the operation
    /// task of a request and a cold hydration each spawn nothing and are not
    /// retried.
    #[tokio::test]
    async fn an_attempt_wrapped_around_a_spawn_path_is_refused() {
        use crate::db_retry::{retry_owner, Replay, RetryPolicy};
        let (cold, repo, space, _caches) = cold_service_over_a_seeded_database().await;
        let policy = Some(RetryPolicy::new(std::time::Duration::from_secs(10)));
        let attempts = AtomicU64::new(0);

        let (request, _) = retry_owner(
            "test_request",
            policy.clone(),
            Replay::Never,
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                cold.execute(&space, "a", count(), None, "tinycloud.sql/read".into())
            },
            |_: &SqlError| None,
        )
        .await;
        assert!(matches!(request, Err(SqlError::Internal(_))), "{request:?}");

        let (hydration, _) = retry_owner(
            "test_hydration",
            policy,
            Replay::Never,
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                cold.handle(&space, "a")
            },
            |_: &SqlError| None,
        )
        .await;
        assert!(matches!(hydration, Err(SqlError::Internal(_))));

        assert_eq!(attempts.load(Ordering::SeqCst), 2, "each ran once");
        assert!(
            cold.databases
                .get(&(space.to_string(), "a".to_string()))
                .is_none(),
            "no hydration was started"
        );
        assert_eq!(repo.failures.load(Ordering::SeqCst), 0, "no read was made");
    }

    struct FailingArtifactRepository;

    #[async_trait]
    impl DatabaseArtifactRepository for FailingArtifactRepository {
        async fn load_meta(
            &self,
            _service: &str,
            _space: &str,
            _name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            Ok(None)
        }

        async fn read_chunks(
            &self,
            _service: &str,
            _space: &str,
            _name: &str,
            _meta: &ArtifactMeta,
            _sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            Ok(())
        }

        async fn save(
            &self,
            _service: &str,
            _space: &str,
            _name: &str,
            _payload: ::bytes::Bytes,
            _expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            Err(DatabaseArtifactError::Backend("forced failure".to_string()))
        }
    }

    #[tokio::test]
    async fn sql_write_fails_when_durable_persistence_fails() {
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-failure");
        let service = SqlService::new(
            cache.path().to_string_lossy().to_string(),
            u64::MAX,
            Arc::new(FailingArtifactRepository),
        );

        let err = service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec!["CREATE TABLE items (name TEXT NOT NULL)".to_string()]),
                    sql: "INSERT INTO items (name) VALUES ('lost')".to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".to_string(),
            )
            .await
            .expect_err("write must fail when durable save fails");

        assert!(matches!(err, SqlError::Internal(_)));
        assert!(matches!(
            service.export(&space, "main").await,
            Err(SqlError::DatabaseNotFound)
        ));
    }
    #[tokio::test]
    async fn connector_sql_durable_cas_fences_another_node_and_recovers() {
        let repo = artifact_repository().await;
        let space = test_space_id("connector-cas");
        let one = TempDir::new().unwrap();
        let two = TempDir::new().unwrap();
        let first = SqlService::new(one.path().to_string_lossy().into(), u64::MAX, repo.clone());
        let second = SqlService::new(two.path().to_string_lossy().into(), u64::MAX, repo);
        first
            .execute(
                &space,
                "connectors",
                SqlRequest::Execute {
                    sql: "INSERT INTO connector_meeting(id,title) VALUES('old','Original')".into(),
                    params: vec![],
                    schema: Some(vec![
                        "CREATE TABLE connector_meeting(id TEXT PRIMARY KEY,title TEXT)".into(),
                    ]),
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let query = || SqlRequest::Query {
            sql: "SELECT title FROM connector_meeting WHERE id='old'".into(),
            params: vec![],
            max_rows: None,
            max_bytes: None,
        };
        second
            .execute(
                &space,
                "connectors",
                query(),
                None,
                "tinycloud.sql/read".into(),
            )
            .await
            .unwrap();
        let update = |title: &str| SqlRequest::Execute {
            sql: "UPDATE connector_meeting SET title=? WHERE id='old'".into(),
            params: vec![SqlValue::Text(title.into())],
            schema: None,
        };
        first
            .execute(
                &space,
                "connectors",
                update("First"),
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        assert!(second
            .execute(
                &space,
                "connectors",
                update("Stale"),
                None,
                "tinycloud.sql/admin".into()
            )
            .await
            .is_err());
        second
            .execute(
                &space,
                "connectors",
                update("Recovered"),
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let result = second
            .execute(
                &space,
                "connectors",
                query(),
                None,
                "tinycloud.sql/read".into(),
            )
            .await
            .unwrap();
        let SqlResponse::Query(query) = result.response else {
            panic!("query result required")
        };
        assert_eq!(query.rows, vec![vec![SqlValue::Text("Recovered".into())]]);
    }

    // TC-1274: bounded waits, deadline cuts, and cancel safety.

    /// Holds `load` and the saves until their gate opens; counts loads and
    /// saves that have reached the gate.
    struct GatedArtifactRepository {
        inner: Arc<SeaOrmDatabaseArtifactRepository>,
        loads: std::sync::atomic::AtomicUsize,
        saves_waiting: std::sync::atomic::AtomicUsize,
        /// Once through the gate, `load` fails as storage being unavailable.
        fail_loads: std::sync::atomic::AtomicBool,
        load_open: tokio::sync::watch::Sender<bool>,
        save_open: tokio::sync::watch::Sender<bool>,
    }

    impl GatedArtifactRepository {
        fn new(inner: Arc<SeaOrmDatabaseArtifactRepository>) -> Arc<Self> {
            Arc::new(Self {
                inner,
                loads: Default::default(),
                saves_waiting: Default::default(),
                fail_loads: Default::default(),
                load_open: tokio::sync::watch::channel(true).0,
                save_open: tokio::sync::watch::channel(true).0,
            })
        }

        fn loads(&self) -> usize {
            self.loads.load(Ordering::SeqCst)
        }

        async fn pass(gate: &tokio::sync::watch::Sender<bool>) {
            let mut open = gate.subscribe();
            let _ = open.wait_for(|open| *open).await;
        }
    }

    #[async_trait]
    impl DatabaseArtifactRepository for GatedArtifactRepository {
        async fn load_meta(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            Self::pass(&self.load_open).await;
            if self.fail_loads.load(Ordering::SeqCst) {
                return Err(DatabaseArtifactError::Db(DbErr::ConnectionAcquire(
                    sea_orm::error::ConnAcquireErr::Timeout,
                )));
            }
            self.inner.load_meta(service, space, name).await
        }

        async fn read_chunks(
            &self,
            service: &str,
            space: &str,
            name: &str,
            meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.inner
                .read_chunks(service, space, name, meta, sink)
                .await
        }

        async fn save(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            self.saves_waiting.fetch_add(1, Ordering::SeqCst);
            Self::pass(&self.save_open).await;
            self.inner
                .save(service, space, name, payload, expected)
                .await
        }

        async fn save_delta(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DeltaSave, DatabaseArtifactError> {
            self.saves_waiting.fetch_add(1, Ordering::SeqCst);
            Self::pass(&self.save_open).await;
            self.inner
                .save_delta(service, space, name, payload, expected)
                .await
        }
    }

    fn wait_bounds(millis: u64) -> SqlWaitBounds {
        let bound = Duration::from_millis(millis);
        SqlWaitBounds {
            lock_wait: bound,
            hydration_wait: bound,
            artifact_transfer: bound,
            hydration_max: Duration::from_secs(600),
        }
    }

    /// A durable database `a` in a fresh space, holding one row.
    async fn seeded(name: &str) -> (Arc<SeaOrmDatabaseArtifactRepository>, SpaceId) {
        let repo = artifact_repository().await;
        let space = test_space_id(name);
        let cache = TempDir::new().unwrap();
        SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        )
        .execute(
            &space,
            "a",
            insert("seed"),
            None,
            "tinycloud.sql/admin".into(),
        )
        .await
        .unwrap();
        (repo, space)
    }

    fn rows(result: SqlExecutionResult) -> i64 {
        let SqlResponse::Query(query) = result.response else {
            panic!("query result required")
        };
        match query.rows[..] {
            [ref row] => match row[..] {
                [SqlValue::Integer(count)] => count,
                _ => panic!("one integer column required"),
            },
            _ => panic!("one row required"),
        }
    }

    async fn read(service: &SqlService, space: &SpaceId) -> Result<SqlExecutionResult, SqlError> {
        service
            .execute(space, "a", count(), None, "tinycloud.sql/read".into())
            .await
    }

    const PATIENCE: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn tc1274_a_held_operation_lock_answers_sql_busy_lock_wait() {
        let (repo, space) = seeded("sql-busy-lock").await;
        let cache = TempDir::new().unwrap();
        // Warm both databases under the default bounds first: the hydration
        // (disk, fsync) is not what this test asserts, only the lock wait,
        // which must not depend on how fast the disk is.
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), u64::MAX, repo);
        read(&service, &space).await.unwrap();
        service
            .execute(&space, "b", insert("w"), None, "tinycloud.sql/admin".into())
            .await
            .unwrap();
        let service = service.with_wait_bounds(wait_bounds(200));
        let held = service.operation_lock(&space, "a").await.lock_owned().await;

        let err = tokio::time::timeout(PATIENCE, read(&service, &space))
            .await
            .expect("the waiter must give up at its bound")
            .expect_err("a held lock must answer busy");
        assert!(
            matches!(err, SqlError::Busy(SqlBusyStage::LockWait)),
            "{err:?}"
        );
        assert!(err.to_string().starts_with("sql_busy: lock_wait:"), "{err}");

        // Another database in the same space is unaffected.
        service
            .execute(&space, "b", insert("x"), None, "tinycloud.sql/admin".into())
            .await
            .unwrap();
        drop(held);
        assert_eq!(rows(read(&service, &space).await.unwrap()), 1);
    }

    #[tokio::test]
    async fn a_request_queued_on_the_operation_lock_records_sql_queue_time_only() {
        use std::time::Duration;

        let (repo, space) = seeded("sql-queue-telemetry").await;
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), u64::MAX, repo);
        read(&service, &space).await.unwrap();
        let held = service.operation_lock(&space, "a").await.lock_owned().await;

        let metrics = std::sync::Arc::new(sqlx_core::request_telemetry::Metrics::default());
        let waiter = {
            let service = service.clone();
            let space = space.clone();
            let metrics = std::sync::Arc::clone(&metrics);
            tokio::spawn(sqlx_core::request_telemetry::scope(metrics, async move {
                read(&service, &space).await
            }))
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        waiter.await.unwrap().unwrap();

        let snapshot = metrics.snapshot();
        assert!(snapshot.sql_queue_ns >= Duration::from_millis(40).as_nanos() as u64);
        assert_eq!(snapshot.lock_wait_ns, 0);
    }

    #[tokio::test]
    async fn a_hydration_sweeps_temp_files_a_crashed_one_left_behind() {
        let (repo, space) = seeded("sql-sweep-orphans").await;
        let cache = TempDir::new().unwrap();
        let dir = cache.path().join(space.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        // pid 1 never matches this process's live files: a crashed hydration's.
        let orphan = dir.join("a.db.tmp.1.0");
        let orphan_wal = dir.join("a.db-wal.tmp.1.1");
        let unrelated = dir.join("b.db.tmp.1.0");
        for file in [&orphan, &orphan_wal, &unrelated] {
            std::fs::write(file, b"x").unwrap();
        }
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), u64::MAX, repo);
        assert_eq!(rows(read(&service, &space).await.unwrap()), 1);
        assert!(!orphan.exists() && !orphan_wal.exists());
        assert!(unrelated.exists(), "another database's file is not ours");
    }

    #[tokio::test]
    async fn tc1274_a_stalled_hydration_answers_busy_and_still_warms_once() {
        let (inner, space) = seeded("sql-busy-hydration").await;
        let repo = GatedArtifactRepository::new(inner);
        repo.load_open.send_replace(false);
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        )
        .with_wait_bounds(wait_bounds(200));

        for caller in ["first", "second"] {
            let err = tokio::time::timeout(PATIENCE, read(&service, &space))
                .await
                .unwrap_or_else(|_| panic!("the {caller} caller must give up at its bound"))
                .expect_err("a stalled artifact load must answer busy");
            assert!(
                matches!(err, SqlError::Busy(SqlBusyStage::ArtifactTransfer)),
                "{caller}: {err:?}"
            );
        }
        assert_eq!(repo.loads(), 1, "the second caller joined the hydration");

        // The hydration was never abandoned: once its load completes, the
        // database is warm and the next request needs no load of its own.
        repo.load_open.send_replace(true);
        let served = tokio::time::timeout(PATIENCE, async {
            loop {
                match read(&service, &space).await {
                    Ok(result) => break result,
                    Err(SqlError::Busy(_)) => tokio::time::sleep(Duration::from_millis(20)).await,
                    Err(error) => panic!("{error:?}"),
                }
            }
        })
        .await
        .expect("the hydration must complete");
        assert_eq!(rows(served), 1);
        assert_eq!(repo.loads(), 1, "exactly one hydration ran");
    }

    #[tokio::test]
    async fn tc1274_a_request_cut_by_its_deadline_releases_the_lock() {
        let (inner, space) = seeded("sql-deadline-cut").await;
        let repo = GatedArtifactRepository::new(inner);
        repo.load_open.send_replace(false);
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        )
        .with_wait_bounds(wait_bounds(30_000));

        let cut = tokio::time::timeout(
            PATIENCE,
            crate::request_cancel::run_with_deadline(
                Some(Duration::from_millis(300)),
                read(&service, &space),
            ),
        )
        .await
        .expect("the deadline must cut the request");
        assert!(
            matches!(cut, Err(crate::request_cancel::DeadlineExceeded)),
            "{cut:?}"
        );
        let lock = service.operation_lock(&space, "a").await;
        tokio::time::timeout(Duration::from_secs(2), lock.lock_owned())
            .await
            .expect("a cut request must release the operation lock");

        repo.load_open.send_replace(true);
        assert_eq!(rows(read(&service, &space).await.unwrap()), 1);
        assert_no_temp_files(cache.path());
    }

    #[tokio::test]
    async fn tc1274_a_latched_write_reports_its_true_outcome_past_the_deadline() {
        let (inner, space) = seeded("sql-deadline-latched").await;
        let repo = GatedArtifactRepository::new(inner);
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        );
        read(&service, &space).await.unwrap();

        repo.save_open.send_replace(false);
        let writer = service.clone();
        let write_space = space.clone();
        let request = tokio::spawn(crate::request_cancel::run_with_deadline(
            Some(Duration::from_millis(200)),
            async move {
                writer
                    .execute(
                        &write_space,
                        "a",
                        insert("late"),
                        None,
                        "tinycloud.sql/admin".into(),
                    )
                    .await
            },
        ));
        // The write is latched before it reaches its save; once it waits
        // there, run past the deadline before letting it finish.
        tokio::time::timeout(PATIENCE, async {
            while repo.saves_waiting.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the write must reach its save");
        tokio::time::sleep(Duration::from_millis(300)).await;
        repo.save_open.send_replace(true);
        let outcome = tokio::time::timeout(PATIENCE, request)
            .await
            .expect("the write must finish")
            .unwrap();
        assert!(matches!(outcome, Ok(Ok(_))), "{outcome:?}");
        assert_eq!(rows(read(&service, &space).await.unwrap()), 2);
    }

    #[tokio::test]
    async fn tc1274_a_dropped_caller_never_leaves_a_half_applied_write() {
        let (inner, space) = seeded("sql-dropped-writer").await;
        let repo = GatedArtifactRepository::new(inner.clone());
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        );
        read(&service, &space).await.unwrap();

        repo.save_open.send_replace(false);
        let writer = service.clone();
        let write_space = space.clone();
        let caller = tokio::spawn(async move {
            writer
                .execute(
                    &write_space,
                    "a",
                    insert("second"),
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
        });
        tokio::time::timeout(PATIENCE, async {
            while repo.saves_waiting.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the write must reach its save");
        caller.abort();
        let _ = caller.await;
        repo.save_open.send_replace(true);

        // The write the actor applied is made durable, not left live-only: a
        // cold service over the same store sees it once the save lands.
        let cold_cache = TempDir::new().unwrap();
        let cold = SqlService::new(
            cold_cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            inner,
        );
        tokio::time::timeout(PATIENCE, async {
            loop {
                let durable = rows(read(&cold, &space).await.unwrap());
                if durable == 2 {
                    break;
                }
                assert_eq!(durable, 1, "only the seed row or both rows");
                cold.discard_local_state(&(space.to_string(), "a".to_string()))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the dropped caller's write must still be persisted");
        assert_eq!(rows(read(&service, &space).await.unwrap()), 2);
    }

    /// TC-1274 B1: a save whose write statement is already on the wire when
    /// its bound expires can still commit (PostgreSQL does not cancel it), so
    /// the request must answer `outcome_unknown`, never a `sql_busy` that
    /// invites a retry applying the write twice.
    #[tokio::test]
    async fn postgres_a_save_expiring_after_its_write_was_sent_is_an_unknown_outcome() {
        use crate::sea_orm::{ConnectionTrait, TransactionTrait};
        const TEST: &str =
            "postgres_a_save_expiring_after_its_write_was_sent_is_an_unknown_outcome";
        let Some(schema) = crate::test_support::PostgresTestSchema::new(TEST).await else {
            return;
        };
        // One connection, so the delta UPDATE below is already prepared on it
        // and the timed-out save's statement is executing, not still parsing.
        let repo = Arc::new(SeaOrmDatabaseArtifactRepository::new(
            schema.connect(1).await,
        ));
        let space = test_space_id("sql-save-in-flight");
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        )
        .with_wait_bounds(SqlWaitBounds {
            artifact_transfer: Duration::from_millis(500),
            ..SqlWaitBounds::default()
        });
        for value in ["seed", "warm"] {
            service
                .execute(
                    &space,
                    "a",
                    insert(value),
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
                .unwrap();
        }

        // Readers pass; the save's UPDATE waits on the lock, already sent.
        let locker = schema.connect(1).await;
        let lock = locker.begin().await.unwrap();
        lock.execute_unprepared("LOCK TABLE database_artifact IN EXCLUSIVE MODE")
            .await
            .unwrap();
        let outcome = tokio::time::timeout(
            PATIENCE,
            service.execute(
                &space,
                "a",
                insert("once"),
                None,
                "tinycloud.sql/admin".into(),
            ),
        )
        .await;
        // Release before asserting: a failed assertion must not leave the
        // lock held while the schema is dropped.
        lock.commit().await.unwrap();
        let err = outcome
            .expect("the save's bound must expire")
            .expect_err("a save that expired must fail");
        assert!(matches!(err, SqlError::OutcomeUnknown), "{err:?}");

        // Released, the write that was in flight commits on its own.
        let cold_cache = TempDir::new().unwrap();
        let cold = SqlService::new(
            cold_cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo,
        );
        tokio::time::timeout(PATIENCE, async {
            loop {
                let durable = rows(read(&cold, &space).await.unwrap());
                if durable == 3 {
                    break;
                }
                assert_eq!(durable, 2, "the write commits once or not yet");
                cold.discard_local_state(&(space.to_string(), "a".to_string()))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the in-flight write committed, which is why it is not retryable");
    }

    /// Hydration temp files (`<file>.tmp.<pid>.<n>`) left anywhere under
    /// `dir` would mean a cache write was abandoned midway.
    fn assert_no_temp_files(dir: &Path) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                assert_no_temp_files(&path);
            } else {
                let name = path.file_name().unwrap().to_string_lossy();
                assert!(!name.contains(".tmp."), "leftover temp file {path:?}");
            }
        }
    }

    /// A hydration whose own load outlives `hydration_max` ends `TimedOut`:
    /// its callers answer busy, its registry entry is retired, and the next
    /// request starts a fresh hydration.
    #[tokio::test]
    async fn tc1274_a_hydration_past_its_own_bound_is_retired() {
        let (inner, space) = seeded("sql-hydration-max").await;
        let repo = GatedArtifactRepository::new(inner);
        repo.load_open.send_replace(false);
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        )
        .with_wait_bounds(SqlWaitBounds {
            hydration_max: Duration::from_millis(200),
            ..SqlWaitBounds::default()
        });

        let err = tokio::time::timeout(PATIENCE, read(&service, &space))
            .await
            .expect("the hydration's own bound must end the wait")
            .expect_err("a hydration that timed out must fail");
        assert!(
            matches!(err, SqlError::Busy(SqlBusyStage::ArtifactTransfer)),
            "{err:?}"
        );
        assert!(service.hydrations.lock().unwrap().is_empty());

        // The fresh hydration does real disk work (fsync); give it the
        // default bound so only the gated first attempt is bound-limited.
        let service = service.with_wait_bounds(SqlWaitBounds::default());
        repo.load_open.send_replace(true);
        assert_eq!(rows(read(&service, &space).await.unwrap()), 1);
        assert_eq!(repo.loads(), 2, "the next request hydrated afresh");
        assert_no_temp_files(cache.path());
    }

    /// Every caller that joined a hydration sees how it failed.
    #[tokio::test]
    async fn tc1274_every_joiner_sees_a_failed_hydration() {
        let (inner, space) = seeded("sql-joiners-fail").await;
        let repo = GatedArtifactRepository::new(inner);
        repo.load_open.send_replace(false);
        repo.fail_loads.store(true, Ordering::SeqCst);
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        );

        let (context, pseudonymizer) = noted_request();
        let first = tokio::spawn({
            let (service, space, context) = (service.clone(), space.clone(), context.clone());
            async move { crate::request_telemetry::scope(context, read(&service, &space)).await }
        });
        // The second caller queues behind the first on the operation lock
        // and then joins the same failed hydration, or finds it retired and
        // starts its own; either way it must fail like the first.
        tokio::time::timeout(PATIENCE, async {
            while repo.loads() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the hydration must start");
        let joiner = tokio::spawn({
            let (service, space) = (service.clone(), space.clone());
            async move {
                let flight = service
                    .hydrations
                    .lock()
                    .unwrap()
                    .get(&(space.to_string(), "a".to_string()))
                    .cloned()
                    .expect("the hydration is in flight");
                service.join_hydration(flight, &space, "a").await
            }
        });
        repo.load_open.send_replace(true);
        let first = tokio::time::timeout(PATIENCE, first)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(first, Err(SqlError::Unavailable)), "{first:?}");
        let joined = tokio::time::timeout(PATIENCE, joiner)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(joined, Ok(HydrationOutcome::Unavailable("pool_timeout"))),
            "{joined:?}"
        );
        // The caller that waited on the hydration recorded how it failed.
        assert_note(
            &context,
            &pseudonymizer,
            &space,
            (FailureCode::UnavailableRetryable, "pool_timeout", false),
            Some("a"),
        );
        assert_eq!(repo.loads(), 1, "one hydration served both");
    }

    /// Loads its artifact by panicking once, then normally.
    struct PanickingArtifactRepository {
        inner: Arc<SeaOrmDatabaseArtifactRepository>,
        panicked: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl DatabaseArtifactRepository for PanickingArtifactRepository {
        async fn load_meta(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            if !self.panicked.swap(true, Ordering::SeqCst) {
                panic!("injected hydration panic");
            }
            self.inner.load_meta(service, space, name).await
        }

        async fn read_chunks(
            &self,
            service: &str,
            space: &str,
            name: &str,
            meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.inner
                .read_chunks(service, space, name, meta, sink)
                .await
        }

        async fn save(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            self.inner
                .save(service, space, name, payload, expected)
                .await
        }

        async fn save_delta(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DeltaSave, DatabaseArtifactError> {
            self.inner
                .save_delta(service, space, name, payload, expected)
                .await
        }
    }

    /// TC-1274 M3: a hydration task that panics retires its registry entry,
    /// so the database is not wedged until the node restarts.
    #[tokio::test]
    async fn tc1274_a_panicking_hydration_does_not_wedge_the_database() {
        let (inner, space) = seeded("sql-hydration-panic").await;
        let repo = Arc::new(PanickingArtifactRepository {
            inner,
            panicked: Default::default(),
        });
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), u64::MAX, repo);

        let err = tokio::time::timeout(PATIENCE, read(&service, &space))
            .await
            .expect("a panicked hydration must not hang its caller")
            .expect_err("a panicked hydration must fail");
        assert!(matches!(err, SqlError::Internal(_)), "{err:?}");
        assert!(service.hydrations.lock().unwrap().is_empty());
        let served = tokio::time::timeout(PATIENCE, read(&service, &space))
            .await
            .expect("the next request must not join the dead hydration")
            .unwrap();
        assert_eq!(rows(served), 1);
    }

    /// A write whose deadline passed while it waited is refused at its point
    /// of no return, and nothing is applied.
    #[tokio::test]
    async fn tc1274_a_write_past_its_deadline_is_refused_before_it_starts() {
        let (repo, space) = seeded("sql-begin-write-cut").await;
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), u64::MAX, repo);
        read(&service, &space).await.unwrap();

        let context = crate::request_cancel::RequestCancel::new(Duration::ZERO);
        let err = crate::request_cancel::within(
            Some(Arc::clone(&context)),
            service.execute(
                &space,
                "a",
                insert("late"),
                None,
                "tinycloud.sql/admin".into(),
            ),
        )
        .await
        .expect_err("a write past its deadline must not start");
        assert!(matches!(err, SqlError::RequestTimeout), "{err:?}");
        assert!(!context.latch(), "the request was cut, not latched");
        assert_eq!(rows(read(&service, &space).await.unwrap()), 1);
    }

    fn noted_request() -> (
        Arc<crate::request_telemetry::RequestContext>,
        Arc<crate::telemetry::Pseudonymizer>,
    ) {
        let pseudonymizer = Arc::new(crate::telemetry::Pseudonymizer::new(
            &crate::keys::StaticSecret::new(vec![0x42; 32]).unwrap(),
        ));
        (
            crate::request_telemetry::RequestContext::new(
                uuid::Uuid::nil(),
                Arc::clone(&pseudonymizer),
            ),
            pseudonymizer,
        )
    }

    /// The request's recorded failure (TC-1796) is `expected` for the SQL
    /// service, and names database `db_name` by its keyed pseudonym only.
    fn assert_note(
        context: &crate::request_telemetry::RequestContext,
        pseudonymizer: &crate::telemetry::Pseudonymizer,
        space: &SpaceId,
        expected: (FailureCode, &str, bool),
        db_name: Option<&str>,
    ) {
        let note = context
            .failure()
            .expect("the failure is recorded on the request");
        assert_eq!(
            (
                note.service,
                note.code,
                note.kind,
                note.write_may_have_applied
            ),
            (Service::Sql, expected.0, expected.1, expected.2)
        );
        let hash = db_name.map(|name| {
            hex::encode(
                pseudonymizer
                    .db_hash("sql", space, name)
                    .unwrap()
                    .into_bytes(),
            )
        });
        assert_eq!(note.db_hash, hash);
    }

    #[tokio::test]
    async fn tc1796_a_lock_wait_records_a_busy_note() {
        let (repo, space) = seeded("sql-note-lock").await;
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), u64::MAX, repo);
        read(&service, &space).await.unwrap();
        let service = service.with_wait_bounds(wait_bounds(200));
        let held = service.operation_lock(&space, "a").await.lock_owned().await;

        let (context, pseudonymizer) = noted_request();
        let err = tokio::time::timeout(
            PATIENCE,
            crate::request_telemetry::scope(Arc::clone(&context), read(&service, &space)),
        )
        .await
        .expect("the waiter must give up at its bound")
        .expect_err("a held lock must answer busy");
        assert!(
            matches!(err, SqlError::Busy(SqlBusyStage::LockWait)),
            "{err:?}"
        );
        assert_note(
            &context,
            &pseudonymizer,
            &space,
            (FailureCode::Busy, "lock_wait", false),
            Some("a"),
        );
        drop(held);
    }

    #[tokio::test]
    async fn tc1796_a_stalled_hydration_records_a_busy_note() {
        let (inner, space) = seeded("sql-note-hydration").await;
        let repo = GatedArtifactRepository::new(inner);
        repo.load_open.send_replace(false);
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        )
        .with_wait_bounds(wait_bounds(200));

        let (context, pseudonymizer) = noted_request();
        let err = tokio::time::timeout(
            PATIENCE,
            crate::request_telemetry::scope(Arc::clone(&context), read(&service, &space)),
        )
        .await
        .expect("the caller must give up at its bound")
        .expect_err("a stalled artifact load must answer busy");
        assert!(
            matches!(err, SqlError::Busy(SqlBusyStage::ArtifactTransfer)),
            "{err:?}"
        );
        assert_note(
            &context,
            &pseudonymizer,
            &space,
            (FailureCode::Busy, "artifact_transfer", false),
            Some("a"),
        );
        repo.load_open.send_replace(true);
    }

    /// A bounded wait cut short by the request deadline records
    /// `request_timeout`, with the database it was waiting on.
    #[tokio::test]
    async fn tc1796_a_wait_cut_by_the_deadline_records_a_request_timeout_note() {
        let (inner, space) = seeded("sql-note-deadline").await;
        let repo = GatedArtifactRepository::new(inner);
        repo.load_open.send_replace(false);
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        )
        .with_wait_bounds(wait_bounds(30_000));

        let (context, pseudonymizer) = noted_request();
        let err = tokio::time::timeout(
            PATIENCE,
            crate::request_cancel::within(
                Some(crate::request_cancel::RequestCancel::new(
                    Duration::from_millis(100),
                )),
                crate::request_telemetry::scope(Arc::clone(&context), read(&service, &space)),
            ),
        )
        .await
        .expect("the deadline must cut the wait")
        .expect_err("a cut wait must fail");
        assert!(matches!(err, SqlError::RequestTimeout), "{err:?}");
        assert_note(
            &context,
            &pseudonymizer,
            &space,
            (FailureCode::Busy, KIND_REQUEST_TIMEOUT, false),
            Some("a"),
        );
        repo.load_open.send_replace(true);
    }

    /// A write refused at its point of no return records `request_timeout`;
    /// that layer does not know the database, so there is no `db_hash`.
    #[tokio::test]
    async fn tc1796_a_write_past_its_deadline_records_a_request_timeout_note() {
        let (repo, space) = seeded("sql-note-begin-write").await;
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), u64::MAX, repo);
        read(&service, &space).await.unwrap();

        let (context, pseudonymizer) = noted_request();
        let err = crate::request_cancel::within(
            Some(crate::request_cancel::RequestCancel::new(Duration::ZERO)),
            crate::request_telemetry::scope(
                Arc::clone(&context),
                service.execute(
                    &space,
                    "a",
                    insert("late"),
                    None,
                    "tinycloud.sql/admin".into(),
                ),
            ),
        )
        .await
        .expect_err("a write past its deadline must not start");
        assert!(matches!(err, SqlError::RequestTimeout), "{err:?}");
        assert_note(
            &context,
            &pseudonymizer,
            &space,
            (FailureCode::Busy, KIND_REQUEST_TIMEOUT, false),
            None,
        );
    }

    /// An artifact save whose reply was lost records the failure kind and
    /// then the unknown outcome of its write.
    #[tokio::test]
    async fn tc1796_a_lost_commit_reply_records_an_unknown_outcome_note() {
        let repo = Arc::new(LostReplyArtifactRepository {
            inner: artifact_repository().await,
            lost_replies: AtomicU64::new(0),
        });
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-note-lost-reply");
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        );
        service
            .execute(
                &space,
                "a",
                insert("first"),
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();

        repo.lost_replies.store(1, Ordering::SeqCst);
        let (context, pseudonymizer) = noted_request();
        let err = crate::request_telemetry::scope(
            Arc::clone(&context),
            service.execute(
                &space,
                "a",
                insert("second"),
                None,
                "tinycloud.sql/admin".into(),
            ),
        )
        .await
        .expect_err("the reply was lost");
        assert!(matches!(err, SqlError::OutcomeUnknown), "{err:?}");
        assert_note(
            &context,
            &pseudonymizer,
            &space,
            (FailureCode::OutcomeUnknown, "io", true),
            Some("a"),
        );
    }

    /// Counts metadata reads and the payload bytes delivered to sinks.
    struct ByteSpyRepository {
        inner: Arc<SeaOrmDatabaseArtifactRepository>,
        metas: AtomicU64,
        chunk_reads: AtomicU64,
        payload_bytes: Arc<AtomicU64>,
    }

    struct CountingSink<'a>(&'a mut dyn ArtifactSink, Arc<AtomicU64>);

    #[async_trait]
    impl ArtifactSink for CountingSink<'_> {
        fn buffers_in_memory(&self) -> bool {
            false
        }
        async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
            self.0.reset().await
        }
        async fn begin_part(
            &mut self,
            part: crate::database_artifacts::ArtifactPart,
        ) -> Result<(), DatabaseArtifactError> {
            self.0.begin_part(part).await
        }
        async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
            self.1.fetch_add(bytes.len() as u64, Ordering::SeqCst);
            self.0.write(bytes).await
        }
        async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
            self.0.finish_part().await
        }
    }

    #[async_trait]
    impl DatabaseArtifactRepository for ByteSpyRepository {
        async fn load_meta(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            self.metas.fetch_add(1, Ordering::SeqCst);
            self.inner.load_meta(service, space, name).await
        }

        async fn read_chunks(
            &self,
            service: &str,
            space: &str,
            name: &str,
            meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.chunk_reads.fetch_add(1, Ordering::SeqCst);
            let mut counting = CountingSink(sink, Arc::clone(&self.payload_bytes));
            self.inner
                .read_chunks(service, space, name, meta, &mut counting)
                .await
        }

        async fn save(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            self.inner
                .save(service, space, name, payload, expected)
                .await
        }

        async fn save_delta(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DeltaSave, DatabaseArtifactError> {
            self.inner
                .save_delta(service, space, name, payload, expected)
                .await
        }
    }

    #[tokio::test]
    async fn forbid_growth_checks_and_export_existence_read_no_payload_bytes() {
        let spy = Arc::new(ByteSpyRepository {
            inner: artifact_repository().await,
            metas: AtomicU64::new(0),
            chunk_reads: AtomicU64::new(0),
            payload_bytes: Arc::new(AtomicU64::new(0)),
        });
        let cache = TempDir::new().unwrap();
        let space = test_space_id("sql-zero-payload");
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            spy.clone(),
        );
        let write = |sql: &str| SqlRequest::Execute {
            schema: Some(vec![
                "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT)".into(),
            ]),
            sql: sql.into(),
            params: vec![],
        };
        service
            .execute(
                &space,
                "main",
                write("INSERT INTO notes VALUES (1, 'kept')"),
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let reset = || {
            spy.metas.store(0, Ordering::SeqCst);
            spy.chunk_reads.store(0, Ordering::SeqCst);
            spy.payload_bytes.store(0, Ordering::SeqCst);
        };

        // Export of a live, present database: existence from metadata alone.
        reset();
        assert!(!service.export(&space, "main").await.unwrap().is_empty());
        assert_eq!(spy.metas.load(Ordering::SeqCst), 1);
        assert_eq!(spy.chunk_reads.load(Ordering::SeqCst), 0);
        assert_eq!(spy.payload_bytes.load(Ordering::SeqCst), 0);

        // Export of a missing database.
        reset();
        assert!(matches!(
            service.export(&space, "absent").await,
            Err(SqlError::DatabaseNotFound)
        ));
        assert_eq!(spy.payload_bytes.load(Ordering::SeqCst), 0);
        assert_eq!(spy.chunk_reads.load(Ordering::SeqCst), 0);

        // A write that would grow a full space: the durable size comes from
        // metadata, not from reading the checkpoint back.
        reset();
        let rejected = service
            .execute_without_growth(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO notes VALUES (2, ?)".into(),
                    params: vec![SqlValue::Text("x".repeat(256 * 1024))],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await;
        assert!(matches!(rejected, Err(SqlError::StorageWouldGrow)));
        assert_eq!(spy.chunk_reads.load(Ordering::SeqCst), 0);
        assert_eq!(spy.payload_bytes.load(Ordering::SeqCst), 0);

        // A write that fits: it reaches the Forbid size comparison, which is
        // answered from metadata. (Warm the actor first; hydration does read.)
        service
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT COUNT(*) FROM notes".into(),
                    params: vec![],
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".into(),
            )
            .await
            .unwrap();
        reset();
        service
            .execute_without_growth(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "UPDATE notes SET body = 'kept'".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        assert!(
            spy.metas.load(Ordering::SeqCst) >= 1,
            "the Forbid path consulted the durable size"
        );
        assert_eq!(spy.chunk_reads.load(Ordering::SeqCst), 0);
        assert_eq!(spy.payload_bytes.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn hydration_rejects_a_corrupt_artifact_and_seeds_nothing() {
        use sea_orm::ConnectionTrait;
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let repo = Arc::new(SeaOrmDatabaseArtifactRepository::new(db.clone()));
        let space = test_space_id("sql-corrupt-hydration");
        let seed_cache = TempDir::new().unwrap();
        let seed = SqlService::new(
            seed_cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo.clone(),
        );
        seed.execute(
            &space,
            "main",
            SqlRequest::Execute {
                schema: Some(vec!["CREATE TABLE t (id INTEGER)".into()]),
                sql: "INSERT INTO t VALUES (1)".into(),
                params: vec![],
            },
            None,
            "tinycloud.sql/admin".into(),
        )
        .await
        .unwrap();
        // Keep the SQLite header so only the content hash can catch it.
        let stored = repo
            .read_all("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        let mut flipped = stored.payload.clone();
        *flipped.last_mut().unwrap() ^= 0xff;
        db.execute(sea_orm::Statement::from_sql_and_values(
            sea_orm::DbBackend::Sqlite,
            "UPDATE database_artifact SET payload = ?",
            [flipped.into()],
        ))
        .await
        .unwrap();

        let cold_cache = TempDir::new().unwrap();
        let cold = SqlService::new(
            cold_cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            repo,
        );
        let result = cold
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT COUNT(*) FROM t".into(),
                    params: vec![],
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".into(),
            )
            .await;
        assert!(result.is_err(), "a corrupt artifact must not hydrate");
        let leftovers: Vec<_> = walkdir_files(cold_cache.path());
        assert!(leftovers.is_empty(), "nothing seeded: {leftovers:?}");
    }

    fn walkdir_files(dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                found.extend(walkdir_files(&path));
            } else {
                found.push(path);
            }
        }
        found
    }

    /// Counts every repository call, by kind.
    struct CallCountingRepository {
        inner: Arc<SeaOrmDatabaseArtifactRepository>,
        calls: Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    impl CallCountingRepository {
        fn note(&self, call: &'static str) {
            self.calls.lock().unwrap().push(call);
        }
    }

    #[async_trait]
    impl DatabaseArtifactRepository for CallCountingRepository {
        async fn load_meta(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            self.note("load_meta");
            self.inner.load_meta(service, space, name).await
        }

        async fn read_chunks(
            &self,
            service: &str,
            space: &str,
            name: &str,
            meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.note("read_chunks");
            self.inner
                .read_chunks(service, space, name, meta, sink)
                .await
        }

        async fn save(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            self.note("save");
            self.inner
                .save(service, space, name, payload, expected)
                .await
        }

        async fn save_delta(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DeltaSave, DatabaseArtifactError> {
            self.note("save_delta");
            self.inner
                .save_delta(service, space, name, payload, expected)
                .await
        }
    }

    fn atomic_batch(statements: &[&str]) -> SqlRequest {
        SqlRequest::Batch {
            statements: statements
                .iter()
                .map(|sql| SqlStatement {
                    sql: (*sql).into(),
                    params: Vec::new(),
                })
                .collect(),
        }
    }

    async fn rows_of(service: &SqlService, space: &SpaceId, sql: &str) -> Vec<Vec<SqlValue>> {
        let result = service
            .execute(
                space,
                "main",
                SqlRequest::Query {
                    sql: sql.into(),
                    params: Vec::new(),
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".into(),
            )
            .await
            .unwrap();
        match result.response {
            SqlResponse::Query(query) => query.rows,
            other => panic!("expected a query response, got {other:?}"),
        }
    }

    /// TC-1491: a failing batch leaves the local file unchanged, writes
    /// nothing to Postgres, and the local file still equals the durable
    /// artifact after the next successful write.
    #[tokio::test]
    async fn tc1491_failed_batch_matches_what_the_durable_artifact_holds() {
        for memory_threshold in [u64::MAX, 0] {
            let repo = artifact_repository().await;
            let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-atomic-batch");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                Arc::new(CallCountingRepository {
                    inner: repo.clone(),
                    calls: calls.clone(),
                }),
            );
            let write = |sql: &'static str| {
                service.execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: None,
                        sql: sql.into(),
                        params: Vec::new(),
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
            };
            write("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL)")
                .await
                .unwrap();
            write("INSERT INTO t (v) VALUES ('durable')").await.unwrap();
            let handle = service.handle(&space, "main").await.unwrap();
            let before = handle.checkpoint().await.unwrap();

            // The failing request: no repository call at all, no local change.
            calls.lock().unwrap().clear();
            let failed = service
                .execute(
                    &space,
                    "main",
                    atomic_batch(&[
                        "INSERT INTO t (v) VALUES ('prefix-1')",
                        "UPDATE t SET v = 'prefix-2'",
                        "INSERT INTO t (v) VALUES (NULL)",
                    ]),
                    None,
                    "tinycloud.sql/write".into(),
                )
                .await;
            assert!(matches!(failed, Err(SqlError::Sqlite(_))), "{failed:?}");
            assert!(
                calls.lock().unwrap().is_empty(),
                "a rejected batch costs no repository (Postgres) round trip: {:?}",
                calls.lock().unwrap()
            );
            assert_eq!(handle.checkpoint().await.unwrap(), before);

            // A successful 3-statement batch costs exactly the one persist
            // call a single statement costs.
            calls.lock().unwrap().clear();
            service
                .execute(
                    &space,
                    "main",
                    atomic_batch(&[
                        "INSERT INTO t (v) VALUES ('next-1')",
                        "INSERT INTO t (v) VALUES ('next-2')",
                        "INSERT INTO t (v) VALUES ('next-3')",
                    ]),
                    None,
                    "tinycloud.sql/write".into(),
                )
                .await
                .unwrap();
            let persisted = calls.lock().unwrap().clone();
            assert_eq!(persisted.len(), 1, "{persisted:?}");
            assert!(
                matches!(persisted[0], "save" | "save_delta"),
                "{persisted:?}"
            );

            // What a cold node rebuilds from the repository is the local state.
            let local = rows_of(&service, &space, "SELECT id, v FROM t ORDER BY id").await;
            assert_eq!(local.len(), 4);
            assert!(!format!("{local:?}").contains("prefix"));
            let cold_cache = TempDir::new().unwrap();
            let cold = SqlService::new(
                cold_cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo,
            );
            assert_eq!(
                rows_of(&cold, &space, "SELECT id, v FROM t ORDER BY id").await,
                local
            );
        }
    }

    /// TC-1491: the budget and the disk reservation cost no Postgres round
    /// trip, and a refused write costs none at all.
    #[tokio::test]
    async fn tc1491_reservation_adds_no_repository_round_trips() {
        for memory_threshold in [u64::MAX, 0] {
            let mut sequences = Vec::new();
            for budget in [None, Some(1 << 30)] {
                let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
                let cache = TempDir::new().unwrap();
                let service = SqlService::new(
                    cache.path().to_string_lossy().into_owned(),
                    memory_threshold,
                    Arc::new(CallCountingRepository {
                        inner: artifact_repository().await,
                        calls: calls.clone(),
                    }),
                );
                let space = test_space_id("sql-reservation-trips");
                let write = |sql: &str| {
                    let request = SqlRequest::Execute {
                        schema: None,
                        sql: sql.to_string(),
                        params: Vec::new(),
                    };
                    let ability = "tinycloud.sql/admin".to_string();
                    let space = space.clone();
                    let service = service.clone();
                    async move {
                        match budget {
                            None => {
                                service
                                    .execute(&space, "main", request, None, ability)
                                    .await
                            }
                            Some(left) => {
                                service
                                    .execute_with_budget(
                                        &space, "main", request, None, ability, left,
                                    )
                                    .await
                            }
                        }
                    }
                };
                write("CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)")
                    .await
                    .unwrap();
                write("INSERT INTO t (v) VALUES (zeroblob(1000))")
                    .await
                    .unwrap();
                sequences.push(calls.lock().unwrap().clone());
            }
            assert_eq!(
                sequences[0], sequences[1],
                "a budget changes which repository calls a write makes"
            );
            // One persist per write, after the initial hydration lookup.
            let persists = sequences[0]
                .iter()
                .filter(|call| matches!(**call, "save" | "save_delta"))
                .count();
            assert_eq!(persists, 2, "{:?}", sequences[0]);
        }

        // A write the budget refuses reaches Postgres not at all, and leaves the
        // local database as it was.
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cache = TempDir::new().unwrap();
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            0,
            Arc::new(CallCountingRepository {
                inner: artifact_repository().await,
                calls: calls.clone(),
            }),
        );
        let space = test_space_id("sql-reservation-refused");
        let request = |sql: &str| SqlRequest::Execute {
            schema: None,
            sql: sql.to_string(),
            params: Vec::new(),
        };
        service
            .execute(
                &space,
                "main",
                request("CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)"),
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        calls.lock().unwrap().clear();
        let refused = service
            .execute_with_budget(
                &space,
                "main",
                request("INSERT INTO t (v) VALUES (zeroblob(500000))"),
                None,
                "tinycloud.sql/write".into(),
                4096,
            )
            .await;
        assert!(
            matches!(refused, Err(SqlError::StorageWouldGrow)),
            "{refused:?}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "{:?}",
            calls.lock().unwrap()
        );
        assert!(rows_of(&service, &space, "SELECT id FROM t")
            .await
            .is_empty());
        assert_eq!(service.durability.budget.reserved(), 0);
    }

    /// TC-1491: with the disk headroom check on, a successful write holds
    /// nothing once its save is done, except the growth the next checkpoint
    /// will cause. A save of a small WAL ships the WAL and does not
    /// checkpoint, so that growth stays held until a checkpoint runs.
    #[tokio::test]
    async fn tc1491_a_saved_write_holds_only_its_pending_checkpoint_growth() {
        let cache = TempDir::new().unwrap();
        let durability = crate::sql::durability::DurabilityPolicy {
            min_free_bytes: 1,
            ..Default::default()
        };
        let service = SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            0,
            artifact_repository().await,
        )
        .with_durability(durability);
        let space = test_space_id("sql-reservation-pending");
        let write = |sql: &str| {
            service.execute_with_budget(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: sql.to_string(),
                    params: Vec::new(),
                },
                None,
                "tinycloud.sql/admin".into(),
                1 << 30,
            )
        };
        let budget = &service.durability.budget;

        write("CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)")
            .await
            .unwrap();
        assert_eq!(budget.reserved(), 0);

        // Saved as a WAL delta: no checkpoint, so the growth is still held.
        write("INSERT INTO t (v) VALUES (zeroblob(400000))")
            .await
            .unwrap();
        let held = budget.reserved();
        assert!(held >= 390_000, "held {held}");
        write("INSERT INTO t (v) VALUES (zeroblob(10))")
            .await
            .unwrap();
        assert!(budget.reserved() >= 390_000);

        // A checkpoint puts it on the disk; a write that adds no page then
        // leaves nothing held after its save.
        let handle = service.handle(&space, "main").await.unwrap();
        handle.checkpoint().await.unwrap();
        assert_eq!(budget.reserved(), 0);
        write("INSERT INTO t (v) VALUES (zeroblob(10))")
            .await
            .unwrap();
        assert_eq!(budget.reserved(), 0);
    }

    /// TC-1491 + TC-1585: a `WITH … INSERT` is a write, so in a batch it is
    /// one of the statements that must be kept or undone with the rest. A
    /// later failure leaves nothing of it locally, writes nothing to Postgres,
    /// and a cold node rebuilt from the durable artifact agrees.
    #[tokio::test]
    async fn tc1491_nested_write_cte_in_a_failed_batch_leaves_nothing() {
        for memory_threshold in [u64::MAX, 0] {
            let repo = artifact_repository().await;
            let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-atomic-cte");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                Arc::new(CallCountingRepository {
                    inner: repo.clone(),
                    calls: calls.clone(),
                }),
            );
            let run = |request: SqlRequest| {
                service.execute(&space, "main", request, None, "tinycloud.sql/admin".into())
            };
            let batch = |statements: &[&str]| SqlRequest::Batch {
                statements: statements
                    .iter()
                    .map(|sql| SqlStatement {
                        sql: (*sql).into(),
                        params: Vec::new(),
                    })
                    .collect(),
            };
            run(SqlRequest::Execute {
                schema: None,
                sql: "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL)".into(),
                params: Vec::new(),
            })
            .await
            .unwrap();
            let handle = service.handle(&space, "main").await.unwrap();
            let before = handle.checkpoint().await.unwrap();

            calls.lock().unwrap().clear();
            let failed = run(batch(&[
                "WITH c AS (SELECT 'cte-insert' AS v) INSERT INTO t (v) SELECT v FROM c",
                "INSERT INTO t (v) VALUES (NULL)",
            ]))
            .await;
            assert!(matches!(failed, Err(SqlError::Sqlite(_))), "{failed:?}");
            assert!(
                calls.lock().unwrap().is_empty(),
                "a rejected batch costs no repository (Postgres) round trip: {:?}",
                calls.lock().unwrap()
            );
            assert_eq!(handle.checkpoint().await.unwrap(), before);
            assert!(rows_of(&service, &space, "SELECT v FROM t")
                .await
                .is_empty());

            // The same CTE write kept when the batch succeeds, and durable.
            run(batch(&[
                "WITH c AS (SELECT 'cte-insert' AS v) INSERT INTO t (v) SELECT v FROM c",
                "INSERT INTO t (v) VALUES ('plain')",
            ]))
            .await
            .unwrap();
            let local = rows_of(&service, &space, "SELECT id, v FROM t ORDER BY id").await;
            assert_eq!(local.len(), 2);
            let cold_cache = TempDir::new().unwrap();
            let cold = SqlService::new(
                cold_cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                repo,
            );
            assert_eq!(
                rows_of(&cold, &space, "SELECT id, v FROM t ORDER BY id").await,
                local
            );
        }
    }

    /// TC-1491: a single write is all-or-nothing whatever its conflict clause
    /// says. A statement that stops with `OR FAIL` or `ON CONFLICT FAIL`
    /// leaves the rows it changed first when it runs on its own; the request
    /// is one transaction, so it leaves none of them: the local file is
    /// unchanged and no repository (Postgres) call is made.
    #[tokio::test]
    async fn tc1491_a_single_write_with_fail_conflict_resolution_leaves_nothing() {
        for memory_threshold in [u64::MAX, 0] {
            let repo = artifact_repository().await;
            let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-atomic-or-fail");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                Arc::new(CallCountingRepository {
                    inner: repo,
                    calls: calls.clone(),
                }),
            );
            let run = |sql: &str, ability: &str| {
                service.execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: None,
                        sql: sql.into(),
                        params: Vec::new(),
                    },
                    None,
                    ability.into(),
                )
            };
            run(
                "CREATE TABLE u (id INTEGER PRIMARY KEY, v TEXT UNIQUE)",
                "tinycloud.sql/admin",
            )
            .await
            .unwrap();
            run(
                "INSERT INTO u VALUES (10,'x'),(11,'y'),(12,'z')",
                "tinycloud.sql/write",
            )
            .await
            .unwrap();
            let handle = service.handle(&space, "main").await.unwrap();
            let before = handle.checkpoint().await.unwrap();

            for sql in ["INSERT OR FAIL INTO u VALUES (1,'a'),(2,'b'),(1,'dup')"] {
                calls.lock().unwrap().clear();
                let failed = run(sql, "tinycloud.sql/write").await;
                assert!(
                    matches!(failed, Err(SqlError::Sqlite(_))),
                    "{sql}: {failed:?}"
                );
                assert!(
                    calls.lock().unwrap().is_empty(),
                    "{sql}: a rejected write costs no repository call"
                );
                assert_eq!(
                    rows_of(&service, &space, "SELECT count(*) FROM u").await,
                    vec![vec![SqlValue::Integer(3)]],
                    "{sql}"
                );
                assert_eq!(
                    rows_of(&service, &space, "SELECT group_concat(v) FROM u").await,
                    vec![vec![SqlValue::Text("x,y,z".into())]],
                    "{sql}"
                );
                assert!(
                    handle.checkpoint().await.unwrap() == before,
                    "{sql}: the checkpoint must not change"
                );
            }

            // The same write as a `query` request, which the classifier
            // treats as a write too.
            let failed = service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Query {
                        sql: "INSERT OR FAIL INTO u VALUES (1,'a'),(2,'b'),(1,'dup')".into(),
                        params: Vec::new(),
                        max_rows: None,
                        max_bytes: None,
                    },
                    None,
                    "tinycloud.sql/write".into(),
                )
                .await;
            assert!(failed.is_err(), "{failed:?}");
            assert!(handle.checkpoint().await.unwrap() == before);
        }
    }

    /// TC-1491: a deferred foreign key is checked when the request's
    /// transaction commits. A violation there rolls the request back: nothing
    /// is kept, the error is reported, and no repository call is made.
    #[tokio::test]
    async fn tc1491_a_deferred_constraint_failing_at_commit_leaves_nothing() {
        for memory_threshold in [u64::MAX, 0] {
            let repo = artifact_repository().await;
            let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-atomic-deferred-fk");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                Arc::new(CallCountingRepository {
                    inner: repo,
                    calls: calls.clone(),
                }),
            );
            let run = |request: SqlRequest| {
                service.execute(&space, "main", request, None, "tinycloud.sql/admin".into())
            };
            let execute = |sql: &str| SqlRequest::Execute {
                schema: None,
                sql: sql.into(),
                params: Vec::new(),
            };
            for ddl in [
                "CREATE TABLE parents (id INTEGER PRIMARY KEY)",
                "CREATE TABLE children (parent_id INTEGER REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED)",
                "INSERT INTO parents VALUES (1)",
                "INSERT INTO children VALUES (1)",
            ] {
                run(execute(ddl)).await.unwrap();
            }
            let handle = service.handle(&space, "main").await.unwrap();
            let before = handle.checkpoint().await.unwrap();

            for failing in [
                execute("DELETE FROM parents"),
                atomic_batch(&[
                    "INSERT INTO parents VALUES (2)",
                    "DELETE FROM parents WHERE id = 1",
                ]),
            ] {
                calls.lock().unwrap().clear();
                let failed = run(failing).await;
                assert!(matches!(failed, Err(SqlError::Sqlite(_))), "{failed:?}");
                assert!(
                    calls.lock().unwrap().is_empty(),
                    "a request rejected at commit costs no repository call: {:?}",
                    calls.lock().unwrap()
                );
                assert_eq!(
                    rows_of(&service, &space, "SELECT id FROM parents ORDER BY id").await,
                    vec![vec![SqlValue::Integer(1)]]
                );
                assert!(handle.checkpoint().await.unwrap() == before);
            }

            // The connection is not left inside a transaction: the next
            // request commits and is persisted.
            calls.lock().unwrap().clear();
            run(execute("DELETE FROM children")).await.unwrap();
            assert_eq!(calls.lock().unwrap().len(), 1);
            assert!(rows_of(&service, &space, "SELECT * FROM children")
                .await
                .is_empty());
        }
    }

    /// TC-1791: a request a delegated caveat refuses is refused whole. Nothing
    /// of it is kept, no repository call is made, the answer is the fixed
    /// `sql_caveat_violation: <arm>` text, and the abilities still decide first.
    #[tokio::test]
    async fn delegated_caveat_refusals_are_whole_free_and_carry_only_the_arm() {
        use crate::sql::CaveatArm;
        for memory_threshold in [u64::MAX, 0] {
            let repo = artifact_repository().await;
            let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let cache = TempDir::new().unwrap();
            let space = test_space_id("sql-delegated-caveats");
            let service = SqlService::new(
                cache.path().to_string_lossy().into_owned(),
                memory_threshold,
                Arc::new(CallCountingRepository {
                    inner: repo,
                    calls: calls.clone(),
                }),
            );
            for sql in [
                "CREATE TABLE plain (a, b)",
                "CREATE TABLE Notes (id INTEGER PRIMARY KEY, body TEXT, secret TEXT)",
                "INSERT INTO plain (a) VALUES (0)",
            ] {
                service
                    .execute(
                        &space,
                        "main",
                        SqlRequest::Execute {
                            schema: None,
                            sql: sql.into(),
                            params: Vec::new(),
                        },
                        None,
                        "tinycloud.sql/admin".into(),
                    )
                    .await
                    .unwrap();
            }
            let handle = service.handle(&space, "main").await.unwrap();
            let before = handle.checkpoint().await.unwrap();
            let run = |request: SqlRequest, caveats: SqlCaveats, held: &[&str]| {
                service.execute_authorized(
                    &space,
                    "main",
                    request,
                    Some(caveats),
                    SqlAuthority::new(held.iter().copied()).with_delegated_caveats(true),
                )
            };
            let tables = |names: &[&str]| SqlCaveats {
                tables: Some(names.iter().map(|n| n.to_string()).collect()),
                ..SqlCaveats::default()
            };
            let write = ["tinycloud.sql/write"];
            let untouched = |calls: &Arc<std::sync::Mutex<Vec<&'static str>>>| {
                assert!(
                    calls.lock().unwrap().is_empty(),
                    "a refused request costs no repository (Postgres) round trip: {:?}",
                    calls.lock().unwrap()
                );
            };

            // The refused statement last, first, and alone.
            for statements in [
                [
                    "INSERT INTO plain (a) VALUES (1)",
                    "INSERT INTO Notes (id) VALUES (9)",
                ],
                [
                    "INSERT INTO Notes (id) VALUES (9)",
                    "INSERT INTO plain (a) VALUES (1)",
                ],
            ] {
                calls.lock().unwrap().clear();
                let refused = run(atomic_batch(&statements), tables(&["plain"]), &write).await;
                let error = refused.unwrap_err();
                assert!(matches!(error, SqlError::CaveatViolation(CaveatArm::Table)));
                // Only the arm: no SQL text, table or column name.
                assert_eq!(error.to_string(), "sql_caveat_violation: table");
                untouched(&calls);
                assert_eq!(handle.checkpoint().await.unwrap(), before);
                assert_eq!(
                    rows_of(&service, &space, "SELECT a FROM plain").await,
                    vec![vec![SqlValue::Integer(0)]]
                );
            }

            // Schema statements and a write under `readOnly`: refused whole, and
            // the table the schema statement would create does not exist.
            calls.lock().unwrap().clear();
            let read_only = SqlCaveats {
                read_only: Some(true),
                ..SqlCaveats::default()
            };
            for request in [
                SqlRequest::Execute {
                    schema: Some(vec!["CREATE TABLE z (a)".into()]),
                    sql: "INSERT INTO plain (a) VALUES (1)".into(),
                    params: Vec::new(),
                },
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO plain (a) VALUES (1)".into(),
                    params: Vec::new(),
                },
            ] {
                let error = run(
                    request,
                    read_only.clone(),
                    &["tinycloud.sql/write", "tinycloud.sql/schema"],
                )
                .await
                .unwrap_err();
                assert_eq!(error.to_string(), "sql_caveat_violation: write");
            }
            untouched(&calls);
            assert_eq!(handle.checkpoint().await.unwrap(), before);
            assert!(rows_of(
                &service,
                &space,
                "SELECT name FROM sqlite_master WHERE name = 'z'"
            )
            .await
            .is_empty());

            // The column arm, also on a full space.
            let columns = SqlCaveats {
                tables: Some(vec!["Notes".into()]),
                columns: Some(vec!["body".into()]),
                ..SqlCaveats::default()
            };
            let query = |sql: &str| SqlRequest::Query {
                sql: sql.into(),
                params: Vec::new(),
                max_rows: None,
                max_bytes: None,
            };
            let error = run(query("SELECT secret FROM Notes"), columns.clone(), &write)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "sql_caveat_violation: column");
            let error = service
                .execute_without_growth_authorized(
                    &space,
                    "main",
                    query("SELECT secret FROM Notes"),
                    Some(columns.clone()),
                    SqlAuthority::new(write).with_delegated_caveats(true),
                )
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "sql_caveat_violation: column");
            untouched(&calls);

            // A read-tier grant may not write whatever the caveat lists: the
            // ability refuses first. The read follows the caveat.
            let error = run(
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO Notes (id) VALUES (9)".into(),
                    params: Vec::new(),
                },
                tables(&["Notes"]),
                &["tinycloud.sql/read"],
            )
            .await
            .unwrap_err();
            assert!(matches!(error, SqlError::ReadOnlyViolation), "{error:?}");
            assert!(run(
                query("SELECT id FROM Notes"),
                tables(&["Notes"]),
                &["tinycloud.sql/read"]
            )
            .await
            .is_ok());
            untouched(&calls);

            // A request the caveat allows is kept and persisted once.
            run(
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO plain (a) VALUES (2)".into(),
                    params: Vec::new(),
                },
                tables(&["PLAIN"]),
                &write,
            )
            .await
            .unwrap();
            assert_eq!(calls.lock().unwrap().len(), 1);
            assert_eq!(
                rows_of(&service, &space, "SELECT a FROM plain ORDER BY a").await,
                vec![vec![SqlValue::Integer(0)], vec![SqlValue::Integer(2)]]
            );
        }
    }
    #[tokio::test]
    async fn postgres_chunked_legacy_wal_falls_back_to_complete_snapshot() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_legacy_wal_falls_back_to_complete_snapshot",
        )
        .await
        else {
            return;
        };
        let first = TempDir::new().unwrap();
        let second = TempDir::new().unwrap();
        let third = TempDir::new().unwrap();
        let space = test_space_id("legacy-wal-parts");
        let legacy = Arc::new(SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()));
        let source = SqlService::new(first.path().to_string_lossy().into_owned(), 0, legacy);
        source
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec!["CREATE TABLE items(id INTEGER)".into()]),
                    sql: "INSERT INTO items VALUES (1)".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        source
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
        let repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(Some(
                crate::database_artifacts::chunks::ChunkLimits {
                    artifact_bytes: 1024 * 1024,
                    account_bytes: 4 * 1024 * 1024,
                },
            )),
        );
        let service = SqlService::new(
            second.path().to_string_lossy().into_owned(),
            0,
            repo.clone(),
        );
        for id in [2, 3] {
            service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: None,
                        sql: format!("INSERT INTO items VALUES ({id})"),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/write".into(),
                )
                .await
                .unwrap();
            let meta = repo
                .load_meta("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(meta.storage_mode, "checkpoint-parts-v1");
            assert_eq!(meta.revision, id);
            assert_eq!(
                meta.has_delta(),
                id == 3,
                "first old-format write must checkpoint before attaching WAL"
            );
            assert!(!service
                .checkpoint_backoff
                .contains_key(&(space.to_string(), "main".into())));
        }
        service
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
        let reopened = SqlService::new(third.path().to_string_lossy().into_owned(), 0, repo);
        let result = reopened
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT id FROM items ORDER BY id".into(),
                    params: vec![],
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".into(),
            )
            .await
            .unwrap();
        let SqlResponse::Query(query) = result.response else {
            panic!("query required");
        };
        assert_eq!(
            query.rows,
            vec![
                vec![SqlValue::Integer(1)],
                vec![SqlValue::Integer(2)],
                vec![SqlValue::Integer(3)]
            ]
        );
        reopened
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn postgres_chunked_replacement_contention_is_unavailable_without_backoff() {
        use sea_orm::{ConnectionTrait, DbBackend, Statement, TransactionTrait};
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_replacement_contention_is_unavailable_without_backoff",
        )
        .await
        else {
            return;
        };
        let repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(Some(
                crate::database_artifacts::chunks::ChunkLimits {
                    artifact_bytes: 1024 * 1024,
                    account_bytes: 4 * 1024 * 1024,
                },
            )),
        );
        let cache = TempDir::new().unwrap();
        let space = test_space_id("parts-busy");
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec!["CREATE TABLE items(id INTEGER)".into()]),
                    sql: "INSERT INTO items VALUES (1)".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let base = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        let mut racing = (*repo).clone();
        racing.chunk_publish_barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));
        let target = space.to_string();
        let upload = tokio::spawn(async move {
            let mut snapshot = tempfile::NamedTempFile::new().unwrap();
            std::io::Write::write_all(&mut snapshot, &[9; 1024]).unwrap();
            racing
                .save_snapshot(
                    "sql",
                    &target,
                    "main",
                    snapshot,
                    ArtifactExpectation::Derived {
                        revision: base.revision,
                        checkpoint_content_hash: base.checkpoint_content_hash,
                    },
                )
                .await
        });
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if fixture
                .conn
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT 1 FROM artifact_part WHERE state='sealed'".to_string(),
                ))
                .await
                .unwrap()
                .is_some()
            {
                break;
            }
            assert!(tokio::time::Instant::now() < until);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let write = || SqlRequest::Execute {
            schema: None,
            sql: "INSERT INTO items VALUES (2)".into(),
            params: vec![],
        };
        let refused = service
            .execute(&space, "main", write(), None, "tinycloud.sql/write".into())
            .await;
        assert!(
            matches!(refused, Err(SqlError::ReplacementBusy)),
            "{refused:?}"
        );
        assert!(!service
            .checkpoint_backoff
            .contains_key(&(space.to_string(), "main".into())));
        upload.abort();
        assert!(upload.await.unwrap_err().is_cancelled());
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let n: i64 = fixture
                .conn
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT count(*)::bigint AS n FROM artifact_part WHERE state<>'published'"
                        .to_string(),
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get("", "n")
                .unwrap();
            if n == 0 {
                break;
            }
            assert!(tokio::time::Instant::now() < until);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let locked = fixture.conn.begin().await.unwrap();
        locked
            .query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT owner FROM artifact_account WHERE owner=artifact_owner($1) FOR UPDATE",
                [space.to_string().into()],
            ))
            .await
            .unwrap();
        let busy = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            service.execute(&space, "main", write(), None, "tinycloud.sql/write".into()),
        )
        .await
        .unwrap();
        assert!(matches!(busy, Err(SqlError::ReplacementBusy)), "{busy:?}");
        assert!(!service
            .checkpoint_backoff
            .contains_key(&(space.to_string(), "main".into())));
        locked.rollback().await.unwrap();
        service
            .execute(&space, "main", write(), None, "tinycloud.sql/write".into())
            .await
            .unwrap();
        let result = service
            .execute(
                &space,
                "main",
                SqlRequest::Query {
                    sql: "SELECT count(*) FROM items".into(),
                    params: vec![],
                    max_rows: None,
                    max_bytes: None,
                },
                None,
                "tinycloud.sql/read".into(),
            )
            .await
            .unwrap();
        let SqlResponse::Query(query) = result.response else {
            panic!("query required");
        };
        assert_eq!(query.rows, vec![vec![SqlValue::Integer(2)]]);
        service
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn postgres_chunked_artifact_and_account_refusals_are_size_limits() {
        for (artifact_bytes, account_bytes) in [(1, 4 * 1024 * 1024), (4 * 1024 * 1024, 1)] {
            let Some(fixture) = crate::test_support::PostgresTestSchema::new(
                "postgres_chunked_artifact_and_account_refusals_are_size_limits",
            )
            .await
            else {
                return;
            };
            let repo = Arc::new(
                SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
                    Some(crate::database_artifacts::chunks::ChunkLimits {
                        artifact_bytes,
                        account_bytes,
                    }),
                ),
            );
            let cache = TempDir::new().unwrap();
            let space = test_space_id("parts-quota-refusal");
            let service =
                SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());
            for _ in 0..2 {
                let result = service
                    .execute(
                        &space,
                        "main",
                        SqlRequest::Execute {
                            schema: Some(vec!["CREATE TABLE items(id INTEGER)".into()]),
                            sql: "INSERT INTO items VALUES (1)".into(),
                            params: vec![],
                        },
                        None,
                        "tinycloud.sql/admin".into(),
                    )
                    .await;
                assert!(
                    matches!(result, Err(SqlError::DatabaseSizeLimit)),
                    "{result:?}"
                );
                assert_eq!(
                    service
                        .checkpoint_backoff
                        .get(&(space.to_string(), "main".into()))
                        .unwrap()
                        .failures,
                    1
                );
            }
            assert!(repo
                .load_meta("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .is_none());
        }
    }
    struct LostPartsReplyRepository(LostReplyArtifactRepository);

    #[async_trait]
    impl DatabaseArtifactRepository for LostPartsReplyRepository {
        async fn load_meta(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            self.0.inner.load_meta(service, space, name).await
        }
        async fn read_chunks(
            &self,
            service: &str,
            space: &str,
            name: &str,
            meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.0
                .inner
                .read_chunks(service, space, name, meta, sink)
                .await
        }
        fn max_write_bytes(&self) -> u64 {
            self.0.inner.max_write_bytes()
        }
        fn effective_max_write_bytes(&self, service: &str, space: &str, name: &str) -> u64 {
            self.0.inner.effective_max_write_bytes(service, space, name)
        }
        fn max_read_bytes(&self) -> u64 {
            self.0.inner.max_read_bytes()
        }
        fn chunked_checkpoints(&self, service: &str, space: &str, name: &str) -> bool {
            self.0.inner.chunked_checkpoints(service, space, name)
        }
        async fn save_snapshot(
            &self,
            service: &str,
            space: &str,
            name: &str,
            snapshot: tempfile::NamedTempFile,
            expected: ArtifactExpectation,
        ) -> Result<ArtifactMeta, DatabaseArtifactError> {
            let saved = self
                .0
                .inner
                .save_snapshot(service, space, name, snapshot, expected)
                .await?;
            self.0.lose_reply()?;
            Ok(saved)
        }
        async fn save_wal_snapshot(
            &self,
            service: &str,
            space: &str,
            name: &str,
            snapshot: tempfile::NamedTempFile,
            expected: ArtifactExpectation,
        ) -> Result<ArtifactMeta, DatabaseArtifactError> {
            let saved = self
                .0
                .inner
                .save_wal_snapshot(service, space, name, snapshot, expected)
                .await?;
            self.0.lose_reply()?;
            Ok(saved)
        }
        async fn save(
            &self,
            service: &str,
            space: &str,
            name: &str,
            payload: ::bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            self.0.save(service, space, name, payload, expected).await
        }
    }

    #[tokio::test]
    async fn postgres_chunked_lost_publish_reply_remains_outcome_unknown() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_lost_publish_reply_remains_outcome_unknown",
        )
        .await
        else {
            return;
        };
        let repo = Arc::new(LostPartsReplyRepository(LostReplyArtifactRepository {
            inner: Arc::new(
                SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
                    Some(crate::database_artifacts::chunks::ChunkLimits {
                        artifact_bytes: 1024 * 1024,
                        account_bytes: 4 * 1024 * 1024,
                    }),
                ),
            ),
            lost_replies: AtomicU64::new(0),
        }));
        let cache = TempDir::new().unwrap();
        let space = test_space_id("parts-lost-publish");
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone())
            .with_checkpoint_backoff(Duration::ZERO, Duration::ZERO);
        for id in [1, 2] {
            repo.0.lost_replies.store(1, Ordering::SeqCst);
            let result = service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Execute {
                        schema: Some(vec!["CREATE TABLE IF NOT EXISTS items(id INTEGER)".into()]),
                        sql: format!("INSERT INTO items VALUES ({id})"),
                        params: vec![],
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await;
            assert!(
                matches!(result, Err(SqlError::OutcomeUnknown)),
                "{result:?}"
            );
            // The publish committed. The response must never advertise a safe
            // retry, and a fresh cache must recover the acknowledged state.
            let result = service
                .execute(
                    &space,
                    "main",
                    SqlRequest::Query {
                        sql: "SELECT count(*) FROM items".into(),
                        params: vec![],
                        max_rows: None,
                        max_bytes: None,
                    },
                    None,
                    "tinycloud.sql/read".into(),
                )
                .await
                .unwrap();
            let SqlResponse::Query(query) = result.response else {
                panic!("query required");
            };
            assert_eq!(query.rows, vec![vec![SqlValue::Integer(id)]]);
            let meta = repo
                .load_meta("sql", &space.to_string(), "main")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(meta.has_delta(), id == 2);
        }
        service
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
    }

    /// Test-only in-memory chunked repository simulating `chunked_artifacts`
    /// with configurable single-row vs chunked write caps and `max_read_bytes`.
    struct MockChunkedArtifactRepo {
        state: std::sync::Mutex<Option<(ArtifactMeta, Vec<u8>)>>,
        chunked: std::sync::atomic::AtomicBool,
        legacy_max_write_bytes: u64,
        chunked_max_write_bytes: u64,
        max_read_bytes: u64,
        snapshot_saves: AtomicU64,
        hydrate_reads: AtomicU64,
    }

    impl MockChunkedArtifactRepo {
        fn new(
            chunked: bool,
            legacy_max_write_bytes: u64,
            chunked_max_write_bytes: u64,
            max_read_bytes: u64,
        ) -> Self {
            Self {
                state: std::sync::Mutex::new(None),
                chunked: std::sync::atomic::AtomicBool::new(chunked),
                legacy_max_write_bytes,
                chunked_max_write_bytes,
                max_read_bytes,
                snapshot_saves: AtomicU64::new(0),
                hydrate_reads: AtomicU64::new(0),
            }
        }

        fn make_meta(
            revision: i64,
            bytes: &[u8],
            storage_mode: &str,
            size_override: Option<i64>,
        ) -> ArtifactMeta {
            let cid = crate::hash::hash(bytes).to_cid(0x55).to_string();
            let size = size_override.unwrap_or(bytes.len() as i64);
            ArtifactMeta {
                revision,
                content_hash: cid.clone(),
                size_bytes: size,
                checkpoint_size_bytes: size,
                checkpoint_content_hash: cid,
                delta_content_hash: None,
                delta_size_bytes: 0,
                updated_at: String::new(),
                storage_mode: storage_mode.into(),
                backend: "test".into(),
                payload_encoding: None,
                delta_encoding: None,
                manifest: None,
            }
        }
    }

    #[async_trait]
    impl DatabaseArtifactRepository for MockChunkedArtifactRepo {
        fn max_write_bytes(&self) -> u64 {
            self.legacy_max_write_bytes
        }

        fn effective_max_write_bytes(&self, _service: &str, _space: &str, _name: &str) -> u64 {
            if self.chunked.load(Ordering::SeqCst) {
                self.chunked_max_write_bytes
            } else {
                self.legacy_max_write_bytes
            }
        }

        fn max_read_bytes(&self) -> u64 {
            self.max_read_bytes
        }

        fn chunked_checkpoints(&self, _service: &str, _space: &str, _name: &str) -> bool {
            self.chunked.load(Ordering::SeqCst)
        }

        async fn load_meta(
            &self,
            _service: &str,
            _space: &str,
            _name: &str,
        ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
            Ok(self.state.lock().unwrap().as_ref().map(|(m, _)| m.clone()))
        }

        async fn read_chunks(
            &self,
            _service: &str,
            _space: &str,
            _name: &str,
            _meta: &ArtifactMeta,
            sink: &mut dyn ArtifactSink,
        ) -> Result<(), DatabaseArtifactError> {
            self.hydrate_reads.fetch_add(1, Ordering::SeqCst);
            let bytes = self
                .state
                .lock()
                .unwrap()
                .as_ref()
                .map(|(_, b)| b.clone())
                .ok_or(DatabaseArtifactError::ArtifactChanged)?;
            sink.begin_part(crate::database_artifacts::ArtifactPart::Checkpoint)
                .await?;
            sink.size_hint(
                crate::database_artifacts::ArtifactPart::Checkpoint,
                bytes.len() as u64,
            );
            sink.write(&bytes).await?;
            sink.finish_part().await?;
            Ok(())
        }

        async fn save_snapshot(
            &self,
            _service: &str,
            _space: &str,
            _name: &str,
            snapshot: tempfile::NamedTempFile,
            _expected: ArtifactExpectation,
        ) -> Result<ArtifactMeta, DatabaseArtifactError> {
            let bytes = std::fs::read(snapshot.path())
                .map_err(|e| DatabaseArtifactError::Backend(e.to_string()))?;
            if self.chunked_max_write_bytes != 0
                && bytes.len() as u64 > self.chunked_max_write_bytes
            {
                return Err(DatabaseArtifactError::StorageLimit);
            }
            self.snapshot_saves.fetch_add(1, Ordering::SeqCst);
            let mut guard = self.state.lock().unwrap();
            let rev = guard.as_ref().map_or(1, |(m, _)| m.revision + 1);
            let meta = Self::make_meta(rev, &bytes, "checkpoint-parts-v1", None);
            *guard = Some((meta.clone(), bytes));
            Ok(meta)
        }

        async fn save_wal_snapshot(
            &self,
            _service: &str,
            _space: &str,
            _name: &str,
            _snapshot: tempfile::NamedTempFile,
            _expected: ArtifactExpectation,
        ) -> Result<ArtifactMeta, DatabaseArtifactError> {
            let guard = self.state.lock().unwrap();
            if guard
                .as_ref()
                .is_none_or(|(m, _)| m.storage_mode != "checkpoint-parts-v1")
            {
                return Err(DatabaseArtifactError::MissingCheckpoint);
            }
            // Force snapshot fallback in this mock so checkpoint_size_bytes updates cleanly.
            Err(DatabaseArtifactError::MissingCheckpoint)
        }

        async fn save(
            &self,
            _service: &str,
            _space: &str,
            _name: &str,
            payload: ::bytes::Bytes,
            _expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            let bytes = payload.to_vec();
            let mut guard = self.state.lock().unwrap();
            let rev = guard.as_ref().map_or(1, |(m, _)| m.revision + 1);
            let meta = Self::make_meta(rev, &bytes, "database-blob", None);
            *guard = Some((meta.clone(), bytes.clone()));
            Ok(DatabaseArtifact {
                payload: bytes,
                content_hash: meta.content_hash,
                revision: meta.revision,
                size_bytes: meta.size_bytes,
                updated_at: meta.updated_at,
                backend: meta.backend,
                storage_mode: meta.storage_mode,
                checkpoint_content_hash: meta.checkpoint_content_hash,
                delta_payload: None,
                delta_content_hash: None,
                delta_size_bytes: 0,
            })
        }
    }

    #[tokio::test]
    async fn chunked_checkpoint_over_legacy_write_limit_stays_writable_and_respects_chunk_ceiling()
    {
        // Legacy single-row write cap is 64 KiB, while chunked cap is 512 KiB.
        let repo = Arc::new(MockChunkedArtifactRepo::new(
            true,
            64 * 1024,
            512 * 1024,
            1024 * 1024,
        ));
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc2930-chunked-growth");
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());

        // First write grows the checkpoint past the legacy 64 KiB cap (~120 KiB).
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec![
                        "CREATE TABLE blobs(id INTEGER PRIMARY KEY, b BLOB)".into()
                    ]),
                    sql: "INSERT INTO blobs VALUES (1, zeroblob(110000))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let meta = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert!(
            meta.checkpoint_size_bytes > 64 * 1024,
            "checkpoint must exceed legacy 64 KiB cap: {}",
            meta.checkpoint_size_bytes
        );

        // Regression test for TC-2930 bug: the very next write must NOT be refused
        // with DatabaseReadOnlySizeLimit even though checkpoint > max_write_bytes().
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO blobs VALUES (2, zeroblob(8000))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await
            .unwrap();

        // Still enforces the chunked artifact ceiling if a stored checkpoint exceeds it.
        {
            let mut guard = repo.state.lock().unwrap();
            let (m, b) = guard.take().unwrap();
            *guard = Some((
                ArtifactMeta {
                    checkpoint_size_bytes: 600 * 1024,
                    size_bytes: 600 * 1024,
                    ..m
                },
                b,
            ));
        }
        service
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
        let refused = service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO blobs VALUES (3, zeroblob(100))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await;
        assert!(
            matches!(refused, Err(SqlError::DatabaseReadOnlySizeLimit)),
            "expected DatabaseReadOnlySizeLimit above chunked ceiling, got {refused:?}"
        );
    }

    #[tokio::test]
    async fn legacy_database_over_single_row_write_limit_converts_when_chunked_enabled() {
        let repo = Arc::new(MockChunkedArtifactRepo::new(
            false,
            64 * 1024,
            512 * 1024,
            1024 * 1024,
        ));
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc2930-legacy-convert");

        // Seed a legacy >64 KiB database while chunked is OFF.
        let seeder = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());
        seeder
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec![
                        "CREATE TABLE notes(id INTEGER PRIMARY KEY, b BLOB)".into()
                    ]),
                    sql: "INSERT INTO notes VALUES (1, zeroblob(110000))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let legacy_meta = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(legacy_meta.storage_mode, "database-blob");
        assert!(legacy_meta.checkpoint_size_bytes > 64 * 1024);

        // With chunked OFF, the next write is locked read-only by legacy max_write_bytes.
        let blocked = seeder
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO notes VALUES (2, zeroblob(100))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await;
        assert!(
            matches!(blocked, Err(SqlError::DatabaseReadOnlySizeLimit)),
            "expected legacy read-only lock, got {blocked:?}"
        );

        // Flip chunked ON and reopen: write is admitted, converts to checkpoint-parts-v1, and succeeds.
        repo.chunked.store(true, Ordering::SeqCst);
        let cache2 = TempDir::new().unwrap();
        let service = SqlService::new(
            cache2.path().to_string_lossy().into_owned(),
            0,
            repo.clone(),
        );
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO notes VALUES (2, zeroblob(100))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await
            .unwrap();
        let converted = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(converted.storage_mode, "checkpoint-parts-v1");
        assert_eq!(repo.snapshot_saves.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn export_file_enforces_max_read_bytes_disk_headroom_and_streams() {
        use tokio::io::AsyncReadExt;

        let repo = Arc::new(MockChunkedArtifactRepo::new(
            true,
            64 * 1024,
            512 * 1024,
            128 * 1024,
        ));
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc2930-export-guard");

        let free = Arc::new(AtomicU64::new(10 * 1024 * 1024));
        struct DynFree(Arc<AtomicU64>);
        impl crate::sql::durability::FreeSpace for DynFree {
            fn free_bytes(&self, _path: &Path) -> std::io::Result<u64> {
                Ok(self.0.load(Ordering::SeqCst))
            }
        }
        let durability = DurabilityPolicy {
            min_free_bytes: 1024 * 1024,
            free_space: Arc::new(DynFree(Arc::clone(&free))),
            ..Default::default()
        };
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone())
            .with_durability(durability);

        // Create a ~32 KiB DB (< 128 KiB max_read_bytes).
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec!["CREATE TABLE t(b BLOB)".into()]),
                    sql: "INSERT INTO t VALUES (zeroblob(20000))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();

        // 1. Disk headroom refusal: free space below min_free_bytes + export_bytes.
        free.store(1024 * 1024, Ordering::SeqCst);
        let disk_err = service.export_file(&space, "main").await;
        assert!(
            matches!(disk_err, Err(SqlError::DiskHeadroom)),
            "expected DiskHeadroom, got {disk_err:?}"
        );
        assert_eq!(service.durability.budget.reserved(), 0);
        free.store(10 * 1024 * 1024, Ordering::SeqCst);

        // 2. Streaming export holds its disk reservation until the stream drops.
        let exported = service.export_file(&space, "main").await.unwrap();
        let expected_len = exported.len();
        assert!(expected_len >= 20_000);
        assert!(service.durability.budget.reserved() > 0);
        let mut reader = exported.into_async_reader().unwrap();
        let mut streamed = Vec::new();
        reader.read_to_end(&mut streamed).await.unwrap();
        assert_eq!(streamed.len() as u64, expected_len);
        assert!(streamed.starts_with(SQLITE_MAGIC));
        drop(reader);
        assert_eq!(service.durability.budget.reserved(), 0);

        // 3. max_read_bytes refusal happens BEFORE hydration.
        {
            let mut guard = repo.state.lock().unwrap();
            let (m, b) = guard.take().unwrap();
            *guard = Some((
                ArtifactMeta {
                    size_bytes: 256 * 1024,
                    checkpoint_size_bytes: 256 * 1024,
                    ..m
                },
                b,
            ));
        }
        service
            .discard_local_state(&(space.to_string(), "main".into()))
            .await
            .unwrap();
        let reads_before = repo.hydrate_reads.load(Ordering::SeqCst);
        let too_large = service.export_file(&space, "main").await;
        assert!(
            matches!(too_large, Err(SqlError::DatabaseTooLargeToLoad)),
            "expected DatabaseTooLargeToLoad, got {too_large:?}"
        );
        assert_eq!(
            repo.hydrate_reads.load(Ordering::SeqCst),
            reads_before,
            "oversized export must fail before hydrating"
        );
    }

    #[tokio::test]
    async fn chunked_snapshot_reserves_and_releases_disk_headroom() {
        let repo = Arc::new(MockChunkedArtifactRepo::new(
            true,
            64 * 1024,
            512 * 1024,
            1024 * 1024,
        ));
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc2930-snapshot-disk");

        let free = Arc::new(AtomicU64::new(10 * 1024 * 1024));
        struct DynFree(Arc<AtomicU64>);
        impl crate::sql::durability::FreeSpace for DynFree {
            fn free_bytes(&self, _path: &Path) -> std::io::Result<u64> {
                Ok(self.0.load(Ordering::SeqCst))
            }
        }
        let durability = DurabilityPolicy {
            min_free_bytes: 1024 * 1024,
            free_space: Arc::new(DynFree(Arc::clone(&free))),
            ..Default::default()
        };
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone())
            .with_durability(durability);

        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec!["CREATE TABLE t(b BLOB)".into()]),
                    sql: "INSERT INTO t VALUES (zeroblob(40000))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        assert_eq!(service.durability.budget.reserved(), 0);

        // Shrink free space so write itself fits (small row) but snapshot copy (~44 KiB) exceeds floor.
        free.store(1024 * 1024 + 20_000, Ordering::SeqCst);
        let refused = service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO t VALUES (zeroblob(16))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await;
        assert!(
            matches!(refused, Err(SqlError::DiskHeadroom)),
            "expected DiskHeadroom when snapshot temp file cannot fit, got {refused:?}"
        );
        assert_eq!(service.durability.budget.reserved(), 0);
    }

    #[tokio::test]
    async fn postgres_chunked_writes_over_single_row_limit_and_legacy_conversion() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_writes_over_single_row_limit_and_legacy_conversion",
        )
        .await
        else {
            return;
        };
        // 1. Chunked DB grows past single-row max_write_bytes (1 MiB) and stays writable
        //    through pipelined multi-chunk uploads up to chunked_artifact_max_bytes (4 MiB).
        let repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
                .with_max_write_bytes(1024 * 1024)
                .with_max_read_bytes(4 * 1024 * 1024)
                .with_chunk_limits(Some(crate::database_artifacts::chunks::ChunkLimits {
                    artifact_bytes: 4 * 1024 * 1024,
                    account_bytes: 16 * 1024 * 1024,
                })),
        );
        let cache = TempDir::new().unwrap();
        let space = test_space_id("tc2930-pg-over-limit");
        let service = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo.clone());
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec![
                        "CREATE TABLE big(id INTEGER PRIMARY KEY, v BLOB)".into()
                    ]),
                    sql: "INSERT INTO big VALUES (1, randomblob(1600000))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let meta = repo
            .load_meta("sql", &space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.storage_mode, "checkpoint-parts-v1");
        assert!(meta.checkpoint_size_bytes > 1024 * 1024);

        // Second write after crossing 1 MiB single-row cap must succeed (not read-only).
        service
            .execute(
                &space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO big VALUES (2, randomblob(1800000))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await
            .unwrap();
        // The blobs are decimal bytes: 1.6 MB + 1.8 MB is a ~3.26 MiB file (1.5 MB + 1.6 MB
        // was 3,108,864 bytes, under 3 MiB), above three 1 MiB parts and under the 4 MiB caps.
        let exported = service.export_file(&space, "main").await.unwrap();
        assert!(
            exported.len() > 3 * 1024 * 1024,
            "exported {} bytes, expected over 3 MiB",
            exported.len()
        );
        drop(exported);

        // 2. Legacy >1 MiB DB converts to checkpoint-parts-v1 on first write when chunked is ON.
        let legacy_repo = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
                .with_max_write_bytes(4 * 1024 * 1024)
                .with_max_read_bytes(4 * 1024 * 1024),
        );
        let legacy_space = test_space_id("tc2930-pg-legacy");
        let legacy_cache = TempDir::new().unwrap();
        let legacy_service = SqlService::new(
            legacy_cache.path().to_string_lossy().into_owned(),
            0,
            legacy_repo.clone(),
        );
        legacy_service
            .execute(
                &legacy_space,
                "main",
                SqlRequest::Execute {
                    schema: Some(vec![
                        "CREATE TABLE legacy(id INTEGER PRIMARY KEY, v BLOB)".into()
                    ]),
                    sql: "INSERT INTO legacy VALUES (1, randomblob(1300000))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let before = legacy_repo
            .load_meta("sql", &legacy_space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.storage_mode, "database-blob");
        assert!(before.checkpoint_size_bytes > 1024 * 1024);

        let converted_cache = TempDir::new().unwrap();
        let converted_service = SqlService::new(
            converted_cache.path().to_string_lossy().into_owned(),
            0,
            repo.clone(),
        );
        converted_service
            .execute(
                &legacy_space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "INSERT INTO legacy VALUES (2, randomblob(1024))".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/write".into(),
            )
            .await
            .unwrap();
        let after = repo
            .load_meta("sql", &legacy_space.to_string(), "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.storage_mode, "checkpoint-parts-v1");
    }
}

mod space_purge;
mod store_master;
pub(crate) use store_master::Maintenance;
pub use store_master::{RecoveryReport, StoreRecoveryContext};

#[cfg(test)]
mod rolled_back_wal_tail;
