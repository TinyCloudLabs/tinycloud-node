//! Fenced cutover (`shadow -> store_master`), bounded copy-back
//! (`store_master -> pg_master | shadow`), and boot crash recovery
//! (`TC-1491 P4.4`, `docs/sql-store-master-design.md` §§ 5.3, 6, 8, 11, 14).

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sea_orm::{DatabaseConnection, TransactionTrait};
use tokio::sync::Semaphore;
use tracing::{info, warn};

use super::crypto::{seal_file_for_store, SealTarget};
use super::hydrate::{
    compute_seed_seq, copy_and_sync_private_file, has_stray_sibling, next_temp_file_path,
    seed_working_copy_at, HydrateStoreError, TempPathGuard,
};
use super::key::{DbRef, Lineage, ObjectKey, PublishId};
use super::local::{
    committed_wal_bytes, hash_file, seq_path, sync_file_and_directory, validate_working_copy,
};
use super::manifest::{
    now_timestamp, DbSqlManifest, ObjectRecord, PublishChain, PublishOutcome, SqlManifest,
    SEGMENT_FORMAT, SNAPSHOT_FORMAT,
};
use super::mode::{
    abort_copy_back, abort_cutting_over, all_active_nodes_support_freeze, begin_copy_back,
    begin_cutting_over, commit_store_master_cutover, complete_copy_back,
    list_modes_for_boot_recovery, read_mode, record_cutover_revision, StoreMode,
    DEFAULT_LEASE_SAFETY_MARGIN, DEFAULT_LEASE_TTL,
};
use super::object::{sha256_working_copy, SqlObjectStore, SqlStoreError};
use super::policy::SpaceAllowlist;
use super::shadow::budget::{DiskBudget, Reservation};
use super::shadow::metrics::{NoopMetrics, RestoreMetrics, RestoreResult};
use super::shadow::restore::{
    check_database, frontier_plaintext_bytes, materialise, materialise_working_copy,
    stream_frontier_to_scratch, RestoreDeps,
};
use super::shadow::scheduler::SchedulerCleanProbe;
use super::shadow::source::{PgArtifactSource, ShadowSource};
use crate::at_rest::{ciphertext_len, DataKeyProvider};
use crate::database_artifacts::{
    effective_copy_back_cap, freeze_artifact, ArtifactMeta, DatabaseArtifactError,
};
use crate::open_files::{self, SharedFile};
use crate::request_telemetry;
use crate::sql::durability::{is_present, sync_dir, Synchronous};
use crate::sql::service::{Maintenance, SqlService};
use crate::sql::storage::{open_connection, open_store_master_connection, StorageMode};
use crate::sql::types::SqlError;
use tinycloud_auth::resource::SpaceId;

/// Maximum concurrent cutover / copy-back jobs allowed on one node (`design §6`).
pub const DEFAULT_MAX_CONCURRENT_CUTOVERS: usize = 2;

/// Lookback window for active node freeze-capability checks (`design §6.1`).
pub const DEFAULT_ACTIVE_NODE_WINDOW: Duration = Duration::from_secs(300);

/// Default scratch cap used for verification if none is specified.
pub const DEFAULT_CUTOVER_SCRATCH_BYTES: u64 = 1024 * 1024 * 1024;

/// Configuration for [`CutoverCoordinator`].
#[derive(Debug, Clone)]
pub struct CutoverConfig {
    pub max_concurrent_jobs: usize,
    pub active_node_window: Duration,
    pub lease_ttl: Duration,
    pub lease_safety_margin: Duration,
    pub initial_cutovers_paused: bool,
}

impl Default for CutoverConfig {
    fn default() -> Self {
        Self {
            max_concurrent_jobs: DEFAULT_MAX_CONCURRENT_CUTOVERS,
            active_node_window: DEFAULT_ACTIVE_NODE_WINDOW,
            lease_ttl: DEFAULT_LEASE_TTL,
            lease_safety_margin: DEFAULT_LEASE_SAFETY_MARGIN,
            initial_cutovers_paused: false,
        }
    }
}

/// Destination mode after a bounded copy-back completes (`design §8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyBackTarget {
    Shadow,
    PgMaster,
}

impl CopyBackTarget {
    pub fn as_store_mode(self) -> StoreMode {
        match self {
            Self::Shadow => StoreMode::Shadow,
            Self::PgMaster => StoreMode::PgMaster,
        }
    }
}

/// Result of a completed fenced cutover (`shadow -> store_master`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutoverReport {
    pub cutover_revision: i64,
    pub epoch: i64,
    pub anchor_seq: u64,
    pub seed_seq: u64,
    pub bytes: u64,
    pub sha256: String,
    pub materialized_from_pg: bool,
}

/// Result of a completed copy-back (`store_master -> shadow | pg_master`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyBackReport {
    pub old_pg_revision: Option<i64>,
    pub local_seq: u64,
    pub new_pg_revision: i64,
    pub target: CopyBackTarget,
    pub bytes: u64,
    pub checkpoint_content_hash: String,
}

/// Summary of boot crash recovery across `sql_store_mode` rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootRecoveryReport {
    pub aborted_cutting_over: usize,
    pub reopened_store_master: usize,
    pub fenced_store_master: usize,
    pub aborted_copying_back: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum CutoverError {
    #[error("cutovers are paused")]
    CutoversPaused,
    /// The node's at-rest keyring is locked (escrow recovery pending), so
    /// objects cannot be sealed or opened. Retry after it unlocks.
    #[error("at-rest keys are locked")]
    KeysLocked,
    #[error("a cutover or copy-back is already in flight for this database")]
    AlreadyInFlight,
    #[error("object store does not enforce conditional creates")]
    StoreNotConditionalPut,
    #[error("active cluster nodes do not all support artifact freeze")]
    ActiveNodesLackFreeze,
    #[error("space is not allowlisted for sql store")]
    SpaceNotAllowlisted,
    #[error("database mode must be {expected}, found {actual}")]
    WrongMode {
        expected: &'static str,
        actual: String,
    },
    #[error("database does not belong to this node")]
    NotOwner,
    #[error("shadow uploader is not clean: {0}")]
    UploaderNotClean(String),
    #[error("restore verification failed: {0}")]
    RestoreCheckFailed(String),
    #[error("database size {size} exceeds copy-back limit {cap}")]
    SizeCapExceeded { size: u64, cap: u64 },
    #[error("local working copy verification failed: {0}")]
    LocalVerificationFailed(String),
    #[error("stale store-master seq counter {existing} is below required SEED {required}")]
    StaleSeed { existing: u64, required: u64 },
    #[error("postgres artifact changed during cutover")]
    ArtifactMovedOn,
    #[error("space purged")]
    SpaceDeleted,
    #[error("database artifact error: {0}")]
    DatabaseArtifact(String),
    #[error("mode transition error: {0}")]
    Mode(#[from] super::mode::ModeError),
    #[error("object key error: {0}")]
    Key(#[from] super::key::KeyError),
    #[error("store error: {0}")]
    Store(#[from] SqlStoreError),
    #[error("sql service error: {0}")]
    Sql(#[from] SqlError),
    #[error("control database error: {0}")]
    Database(#[from] sea_orm::DbErr),
    #[error("filesystem io error: {0}")]
    Io(String),
    #[cfg(test)]
    #[error("simulated crash at {0}")]
    SimulatedCrash(&'static str),
}

impl From<HydrateStoreError> for CutoverError {
    fn from(err: HydrateStoreError) -> Self {
        match err {
            HydrateStoreError::StaleSeed { existing, required } => {
                Self::StaleSeed { existing, required }
            }
            HydrateStoreError::Sql(err) => Self::Sql(err),
            HydrateStoreError::Io(msg) => Self::Io(msg),
            other => Self::LocalVerificationFailed(other.to_string()),
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CrashPoint {
    AfterStep2CuttingOver,
    AfterStep3Publish,
    AfterStep4Verify,
    BeforeStep5Commit,
    AfterStep5BeforeStep6,
    BeforeCopyBackCommit,
}

/// Dependencies needed to coordinate cutover, copy-back, and boot recovery.
#[derive(Clone)]
pub struct CutoverDeps {
    pub control: DatabaseConnection,
    pub store: Arc<dyn SqlObjectStore>,
    pub sql_service: SqlService,
    pub disk: Arc<DiskBudget>,
    pub node_id: String,
    pub scheduler: Option<SchedulerCleanProbe>,
    pub allowlist: SpaceAllowlist,
    pub restore_metrics: Arc<dyn RestoreMetrics>,
    pub encryption: Option<Arc<dyn DataKeyProvider>>,
}

#[cfg(test)]
type BeforeStep5Hook =
    Arc<dyn Fn(&DbRef<'_>) -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

#[cfg(test)]
type AfterWalLength = Box<dyn FnOnce() + Send>;

/// Coordinates fenced cutovers, bounded copy-backs, kill switches, and boot
/// crash recovery for one node.
#[derive(Clone)]
pub struct CutoverCoordinator {
    deps: CutoverDeps,
    config: CutoverConfig,
    in_flight: Arc<Mutex<HashSet<(String, String)>>>,
    concurrency: Arc<Semaphore>,
    cutovers_paused: Arc<AtomicBool>,
    #[cfg(test)]
    crash_at: Arc<Mutex<Option<CrashPoint>>>,
    #[cfg(test)]
    before_step5_hook: Arc<Mutex<Option<BeforeStep5Hook>>>,
    /// Runs in the next copy-back, once it knows the length of the WAL.
    #[cfg(test)]
    after_wal_length: Arc<Mutex<Option<AfterWalLength>>>,
}

/// The verified working copy, copied for its upload. The reservation has room
/// for one encrypted file next to it. The file goes before its reservation.
struct UploadCopy {
    file: tempfile::NamedTempFile,
    reservation: Reservation,
}

struct FlightGuard {
    in_flight: Arc<Mutex<HashSet<(String, String)>>>,
    key: (String, String),
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl CutoverCoordinator {
    pub fn new(deps: CutoverDeps, config: CutoverConfig) -> Self {
        let initial_paused = config.initial_cutovers_paused;
        let max_jobs = config.max_concurrent_jobs.max(1);
        Self {
            deps,
            config,
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            concurrency: Arc::new(Semaphore::new(max_jobs)),
            cutovers_paused: Arc::new(AtomicBool::new(initial_paused)),
            #[cfg(test)]
            crash_at: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            before_step5_hook: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            after_wal_length: Arc::default(),
        }
    }

    pub fn cutovers_paused(&self) -> bool {
        self.cutovers_paused.load(Ordering::Acquire)
    }

    /// Whether the at-rest keyring is configured but locked. Cutovers and
    /// copy-backs wait for it; they resume on their own once it unlocks.
    pub fn keys_locked(&self) -> bool {
        self.deps
            .encryption
            .as_ref()
            .is_some_and(|provider| provider.object_name_key().is_err())
    }

    /// Kill switch (`design §11`): stop starting new cutovers (`true`) or allow
    /// them (`false`).
    pub fn set_cutovers_paused(&self, paused: bool) {
        self.cutovers_paused.store(paused, Ordering::Release);
    }

    /// Kill switch (`design §11`): pause (`true`) or resume (`false`)
    /// store-master writes with 503 while keeping reads active.
    pub fn set_store_master_writes_paused(&self, paused: bool) {
        self.deps.sql_service.set_store_master_writes_paused(paused);
    }

    pub fn store_master_writes_paused(&self) -> bool {
        self.deps.sql_service.store_master_writes_paused()
    }

    pub fn node_id(&self) -> &str {
        &self.deps.node_id
    }

    #[cfg(test)]
    pub(crate) fn arm_crash(&self, point: Option<CrashPoint>) {
        *self
            .crash_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = point;
    }

    #[cfg(test)]
    pub(crate) fn set_before_step5_hook(&self, hook: Option<BeforeStep5Hook>) {
        *self
            .before_step5_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    #[cfg(test)]
    fn maybe_crash(&self, point: CrashPoint) -> Result<(), CutoverError> {
        let mut guard = self
            .crash_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard == Some(point) {
            *guard = None;
            let label = match point {
                CrashPoint::AfterStep2CuttingOver => "after_step2_cutting_over",
                CrashPoint::AfterStep3Publish => "after_step3_publish",
                CrashPoint::AfterStep4Verify => "after_step4_verify",
                CrashPoint::BeforeStep5Commit => "before_step5_commit",
                CrashPoint::AfterStep5BeforeStep6 => "after_step5_before_step6",
                CrashPoint::BeforeCopyBackCommit => "before_copy_back_commit",
            };
            return Err(CutoverError::SimulatedCrash(label));
        }
        Ok(())
    }

    fn acquire_flight(&self, key: (String, String)) -> Result<FlightGuard, CutoverError> {
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.insert(key.clone()) {
            return Err(CutoverError::AlreadyInFlight);
        }
        Ok(FlightGuard {
            in_flight: Arc::clone(&self.in_flight),
            key,
        })
    }

    fn manifest(&self) -> DbSqlManifest {
        let m = DbSqlManifest::new(self.deps.control.clone());
        if let Some((fence, _)) = self.deps.sql_service.space_purge_fence_pair() {
            m.with_space_purge_fence(Arc::clone(fence))
        } else {
            m
        }
    }

    fn restore_deps(&self) -> RestoreDeps {
        RestoreDeps {
            control: self.deps.control.clone(),
            store: Arc::clone(&self.deps.store),
            source: Arc::new(PgArtifactSource::new(Arc::clone(
                self.deps.sql_service.artifact_repository(),
            ))),
            disk: Arc::clone(&self.deps.disk),
            metrics: Arc::clone(&self.deps.restore_metrics),
            encryption: self.deps.encryption.clone(),
        }
    }

    fn invalidate_gate(&self, db: &DbRef<'_>) {
        if let Some(gate) = self.deps.sql_service.store_gate() {
            gate.invalidate(db);
        }
    }

    /// Execute the 6-step fenced cutover (`shadow -> cutting_over -> store_master`).
    pub async fn cutover(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<CutoverReport, CutoverError> {
        if self.cutovers_paused() {
            return Err(CutoverError::CutoversPaused);
        }
        if self.keys_locked() {
            return Err(CutoverError::KeysLocked);
        }
        let space_str = space.to_string();
        let key = (space_str.clone(), db_name.to_string());
        let _flight = self.acquire_flight(key.clone())?;
        let _permit = self
            .concurrency
            .acquire()
            .await
            .map_err(|_| CutoverError::Io("cutover concurrency limiter closed".into()))?;

        let db_ref = DbRef {
            space: &space_str,
            db_id: db_name,
        };
        let db_hash =
            request_telemetry::db_hash("sql", space, db_name).unwrap_or_else(|| "none".to_owned());

        // Step 1: Preflight.
        let initial_epoch = self.cutover_preflight(space, db_name, &db_ref).await?;

        // Step 2: Fence writes (`shadow -> cutting_over`) while reads continue.
        begin_cutting_over(
            &self.deps.control,
            &db_ref,
            initial_epoch,
            &self.deps.node_id,
            self.config.lease_ttl,
        )
        .await?;
        self.invalidate_gate(&db_ref);

        // Drain any in-flight write that passed `mode_access` prior to step 2.
        {
            let _lock = self.deps.sql_service.lock_local(space, db_name).await?;
        }

        #[cfg(test)]
        self.maybe_crash(CrashPoint::AfterStep2CuttingOver)?;

        let mut step5_committed = false;
        match self
            .cutover_steps_3_to_6(
                space,
                db_name,
                &db_ref,
                initial_epoch,
                &db_hash,
                &mut step5_committed,
            )
            .await
        {
            Ok(report) => Ok(report),
            Err(err) => {
                // Simulated crashes in tests leave control DB state intact for
                // `recover_on_boot` to verify crash recovery explicitly.
                #[cfg(test)]
                if matches!(err, CutoverError::SimulatedCrash(_)) {
                    return Err(err);
                }
                if !step5_committed {
                    if let Err(error) = self.abort_cutover_to_shadow(&db_ref, initial_epoch).await {
                        info!(
                            event = "sql_store_cutover_abort_failed",
                            %error,
                            "sql_store failed to abort cutting_over back to shadow"
                        );
                    }
                }
                Err(err)
            }
        }
    }

    /// Back to `shadow`, once the working copy is out of the way. If that
    /// fails, the database stays in `cutting_over`, where it takes no writes,
    /// until [`Self::recover_on_boot`] does the same at the next start.
    async fn abort_cutover_to_shadow(
        &self,
        db: &DbRef<'_>,
        expected_epoch: i64,
    ) -> Result<(), CutoverError> {
        self.remove_unseeded_working_copy(db).await?;
        let aborted = abort_cutting_over(&self.deps.control, db, expected_epoch).await;
        self.invalidate_gate(db);
        aborted.map_err(CutoverError::from)
    }

    /// Remove a working copy that never got its counter; one with a counter is
    /// not this cutover's and stays. Without the operation lock, or with an
    /// actor that could not be closed, nothing is touched.
    async fn remove_unseeded_working_copy(&self, db: &DbRef<'_>) -> Result<(), CutoverError> {
        let space = db
            .space
            .parse::<SpaceId>()
            .map_err(|_| CutoverError::Io("the space id cannot be read".into()))?;
        let service = &self.deps.sql_service;
        let maintenance = service.lock_for_maintenance(&space, db.db_id).await?;
        service
            .close_actor_for_maintenance_locked(&(db.space.to_owned(), db.db_id.to_owned()))
            .await?;
        let (main, _) = service.local_paths(&space, db.db_id);
        maintenance.remove_unseeded_working_copy(&main).await?;
        Ok(())
    }

    async fn cutover_preflight(
        &self,
        space: &SpaceId,
        _db_name: &str,
        db_ref: &DbRef<'_>,
    ) -> Result<i64, CutoverError> {
        self.deps
            .sql_service
            .check_store_master_purge_fence(space)
            .await
            .map_err(|err| match err {
                SqlError::SpaceDeleted => CutoverError::SpaceDeleted,
                other => CutoverError::Sql(other),
            })?;

        if !self.deps.allowlist.allows(db_ref.space) {
            return Err(CutoverError::SpaceNotAllowlisted);
        }

        if !self.deps.store.supports_conditional_put() {
            return Err(CutoverError::StoreNotConditionalPut);
        }
        if !all_active_nodes_support_freeze(&self.deps.control, self.config.active_node_window)
            .await?
        {
            return Err(CutoverError::ActiveNodesLackFreeze);
        }

        let mode_row = read_mode(&self.deps.control, db_ref)
            .await?
            .ok_or_else(|| CutoverError::WrongMode {
                expected: StoreMode::Shadow.as_str(),
                actual: StoreMode::PgMaster.as_str().to_owned(),
            })?;
        if mode_row.mode != StoreMode::Shadow {
            return Err(CutoverError::WrongMode {
                expected: StoreMode::Shadow.as_str(),
                actual: mode_row.mode.as_str().to_owned(),
            });
        }

        if let Some(scheduler) = &self.deps.scheduler {
            if !scheduler
                .is_database_clean(db_ref.space, db_ref.db_id)
                .await?
            {
                return Err(CutoverError::UploaderNotClean(
                    "shadow scheduler reports pending or blocked upload".into(),
                ));
            }
        }

        let artifacts = self.deps.sql_service.artifact_repository();
        let meta = artifacts
            .load_meta("sql", db_ref.space, db_ref.db_id)
            .await
            .map_err(map_db_artifact_err)?
            .ok_or_else(|| {
                CutoverError::UploaderNotClean("postgres holds no artifact row".into())
            })?;
        if meta.revision <= 0 {
            return Err(CutoverError::UploaderNotClean(
                "postgres artifact revision is not cut over".into(),
            ));
        }

        let frontier =
            self.manifest().current(db_ref).await?.ok_or_else(|| {
                CutoverError::UploaderNotClean("no published store frontier".into())
            })?;
        let pg_rev_u64 = u64::try_from(meta.revision)
            .map_err(|_| CutoverError::UploaderNotClean("negative postgres revision".into()))?;
        if frontier.last_seq != pg_rev_u64
            || frontier.base_checkpoint_cid != meta.checkpoint_content_hash
        {
            return Err(CutoverError::UploaderNotClean(format!(
                "manifest seq {} (cid {}) differs from postgres rev {} (cid {})",
                frontier.last_seq,
                frontier.base_checkpoint_cid,
                meta.revision,
                meta.checkpoint_content_hash
            )));
        }

        let cap = effective_copy_back_cap(&**artifacts, "sql", db_ref.space, db_ref.db_id);
        let frontier_plain_bytes = frontier_plaintext_bytes(&self.deps.control, db_ref, &frontier)
            .await
            .and_then(|n| i64::try_from(n).ok());
        let max_seen = [meta.size_bytes, meta.checkpoint_size_bytes]
            .into_iter()
            .chain(frontier_plain_bytes)
            .filter_map(|v| u64::try_from(v).ok())
            .max()
            .unwrap_or(0);
        if max_seen > cap {
            return Err(CutoverError::SizeCapExceeded {
                size: max_seen,
                cap,
            });
        }

        let restore_report = check_database(&self.restore_deps(), db_ref).await;
        if restore_report.result != RestoreResult::Ok {
            return Err(CutoverError::RestoreCheckFailed(
                restore_report
                    .reason
                    .unwrap_or_else(|| restore_report.result.label().to_owned()),
            ));
        }

        Ok(mode_row.epoch)
    }

    async fn cutover_steps_3_to_6(
        &self,
        space: &SpaceId,
        db_name: &str,
        db_ref: &DbRef<'_>,
        initial_epoch: i64,
        db_hash: &str,
        step5_committed: &mut bool,
    ) -> Result<CutoverReport, CutoverError> {
        // Step 3: Read frozen-for-writes Postgres revision `R` after drain and
        // ensure store frontier covers `R`.
        let artifacts = self.deps.sql_service.artifact_repository();
        let pg_meta = artifacts
            .load_meta("sql", db_ref.space, db_ref.db_id)
            .await
            .map_err(map_db_artifact_err)?
            .ok_or(CutoverError::ArtifactMovedOn)?;
        let frozen_rev = pg_meta.revision;
        let pg_rev_u64 = u64::try_from(frozen_rev).map_err(|_| CutoverError::ArtifactMovedOn)?;
        let pg_cid = pg_meta.checkpoint_content_hash.clone();

        let cap = effective_copy_back_cap(&**artifacts, "sql", db_ref.space, db_ref.db_id);
        let pg_size = [pg_meta.size_bytes, pg_meta.checkpoint_size_bytes]
            .into_iter()
            .filter_map(|v| u64::try_from(v).ok())
            .max()
            .unwrap_or(0);
        if pg_size > cap {
            return Err(CutoverError::SizeCapExceeded { size: pg_size, cap });
        }

        record_cutover_revision(&self.deps.control, db_ref, initial_epoch, frozen_rev).await?;

        self.ensure_store_covers_pg_revision(db_ref, &pg_meta)
            .await?;

        #[cfg(test)]
        self.maybe_crash(CrashPoint::AfterStep3Publish)?;

        // Step 4: P2 restore verification + local working copy verification
        // (materializing `< 10 MiB` in-memory databases if needed).
        let restore_report = check_database(&self.restore_deps(), db_ref).await;
        if restore_report.result != RestoreResult::Ok
            || restore_report.pg_revision != Some(frozen_rev)
            || restore_report.last_seq != Some(pg_rev_u64)
        {
            return Err(CutoverError::RestoreCheckFailed(
                restore_report
                    .reason
                    .unwrap_or_else(|| restore_report.result.label().to_owned()),
            ));
        }

        let staged = stream_frontier_to_scratch(
            &self.deps.control,
            &*self.deps.store,
            &self.deps.disk,
            db_ref,
            self.deps.encryption.as_deref(),
        )
        .await
        .map_err(|e| CutoverError::RestoreCheckFailed(e.to_string()))?;
        let pg_materialised_sha256 = staged.meta.sha256;

        let (main_path, wal_path) = self.deps.sql_service.local_paths(space, db_name);
        let (local_meta, materialized_from_pg, upload) = {
            let maintenance = self
                .deps
                .sql_service
                .lock_for_maintenance(space, db_name)
                .await?;
            self.deps
                .sql_service
                .close_actor_for_maintenance_locked(&(db_ref.space.to_owned(), db_name.to_owned()))
                .await?;
            let (local_meta, materialized_from_pg) = self
                .prepare_and_verify_local_working_copy(
                    &maintenance,
                    &main_path,
                    &wal_path,
                    &staged.db_path,
                    &pg_materialised_sha256,
                    cap,
                )
                .await?;
            drop(staged);
            // Step 5 uploads this copy, without the lock and by its path.
            let upload = self
                .copy_for_upload(&maintenance, &main_path, local_meta.bytes)
                .await?;
            (local_meta, materialized_from_pg, upload)
        };

        #[cfg(test)]
        self.maybe_crash(CrashPoint::AfterStep4Verify)?;

        let local_cid_hex = hex::encode(local_meta.sha256);

        #[cfg(test)]
        {
            let hook = self
                .before_step5_hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook(db_ref).await;
            }
        }

        // Step 5: Single control-DB transaction (freeze PG artifact, flip mode,
        // re-anchor manifest at local checkpoint hash under row lock, enforce
        // SEED precondition).
        let (grant, anchor_seq, seed_seq) = self
            .commit_cutover_step5(
                space,
                db_name,
                db_ref,
                initial_epoch,
                frozen_rev,
                &pg_cid,
                &main_path,
                upload,
                local_meta.bytes,
                local_meta.sha256,
                &pg_materialised_sha256,
                cap,
                step5_committed,
            )
            .await?;

        #[cfg(test)]
        self.maybe_crash(CrashPoint::AfterStep5BeforeStep6)?;

        // Step 6: Open gate and publish local state, and drop any cached shadow
        // machine so future uploads reload the store-master epoch frontier.
        self.deps
            .sql_service
            .open_gate_after_cutover(
                space,
                db_name,
                &local_cid_hex,
                anchor_seq,
                local_meta.bytes,
                grant.clone(),
            )
            .await;
        if let Some(sched) = &self.deps.scheduler {
            sched.invalidate_database(db_ref.space, db_name).await;
        }

        info!(
            event = "sql_store_cutover_completed",
            db_hash = %db_hash,
            cutover_revision = frozen_rev,
            anchor_seq,
            seed_seq,
            epoch = grant.epoch,
            bytes = local_meta.bytes,
            materialized_from_pg,
            "sql_store cutover completed"
        );

        Ok(CutoverReport {
            cutover_revision: frozen_rev,
            epoch: grant.epoch,
            anchor_seq,
            seed_seq,
            bytes: local_meta.bytes,
            sha256: local_cid_hex,
            materialized_from_pg,
        })
    }

    async fn ensure_store_covers_pg_revision(
        &self,
        db_ref: &DbRef<'_>,
        pg_meta: &ArtifactMeta,
    ) -> Result<(), CutoverError> {
        let pg_rev = u64::try_from(pg_meta.revision).map_err(|_| CutoverError::ArtifactMovedOn)?;
        let manifest = self.manifest();
        let current = manifest.current(db_ref).await?;
        if let Some(ref f) = current {
            if f.last_seq > pg_rev {
                return Err(CutoverError::RestoreCheckFailed(format!(
                    "manifest seq {} exceeds postgres revision {}",
                    f.last_seq, pg_rev
                )));
            }
            if f.last_seq == pg_rev && f.base_checkpoint_cid == pg_meta.checkpoint_content_hash {
                return Ok(());
            }
        }

        // Catch up store directly from Postgres artifact up to frozen `pg_meta`.
        let pg_source =
            PgArtifactSource::new(Arc::clone(self.deps.sql_service.artifact_repository()));
        let head = pg_source
            .head(db_ref)
            .await
            .map_err(|e| CutoverError::RestoreCheckFailed(e.to_string()))?
            .ok_or(CutoverError::ArtifactMovedOn)?;
        if head.revision != pg_meta.revision || head.cid != pg_meta.checkpoint_content_hash {
            return Err(CutoverError::ArtifactMovedOn);
        }

        let base_need = head.total_bytes().saturating_add(64 * 1024);
        let enc_extra = if self.deps.encryption.is_some() {
            ciphertext_len(head.checkpoint_bytes)
                .unwrap_or(u64::MAX)
                .saturating_add(ciphertext_len(head.delta_bytes).unwrap_or(u64::MAX))
        } else {
            0
        };
        let need = base_need
            .saturating_add(enc_extra)
            .min(self.deps.disk.capacity());
        self.deps
            .disk
            .ensure_dir()
            .map_err(|e| CutoverError::Io(e.to_string()))?;
        let reservation = self
            .deps
            .disk
            .try_reserve(need)
            .ok_or_else(|| CutoverError::Io("cutover scratch budget busy".into()))?;

        let lineage = current
            .as_ref()
            .filter(|f| f.base_checkpoint_cid == head.cid && head.revision > f.base_seq as i64)
            .map(|f| f.lineage.clone())
            .unwrap_or_else(Lineage::random);

        let mut records: Vec<ObjectRecord> = Vec::new();
        let needs_snapshot = current.as_ref().is_none_or(|f| {
            f.base_checkpoint_cid != head.cid || f.lineage != lineage || !head.has_delta
        });

        let base_seq = if needs_snapshot {
            let named = reservation
                .scratch()
                .map_err(|e| CutoverError::Io(e.to_string()))?;
            let std_file = named
                .as_file()
                .try_clone()
                .map_err(|e| CutoverError::Io(e.to_string()))?;
            let mut tokio_file = tokio::fs::File::from_std(std_file);
            let copied = pg_source
                .checkpoint_to(db_ref, &head.cid, &mut tokio_file)
                .await
                .map_err(|e| CutoverError::RestoreCheckFailed(e.to_string()))?;
            drop(tokio_file);
            let snap_seq = if head.has_delta {
                pg_rev.saturating_sub(1).max(1)
            } else {
                pg_rev
            };
            let cipher_named = if self.deps.encryption.is_some() {
                Some(
                    reservation
                        .scratch()
                        .map_err(|e| CutoverError::Io(e.to_string()))?,
                )
            } else {
                None
            };
            let rec = put_maybe_encrypted(
                &*self.deps.store,
                self.deps.encryption.as_deref(),
                db_ref,
                &lineage,
                SealTarget::Snapshot { at_seq: snap_seq },
                SNAPSHOT_FORMAT,
                named.path(),
                copied.bytes,
                copied.sha256,
                cipher_named.as_ref().map(|n| n.path()),
            )
            .await?;
            records.push(rec);
            snap_seq
        } else {
            current.as_ref().expect("checked").base_seq
        };

        if head.has_delta && (!needs_snapshot || pg_rev > base_seq) {
            let named = reservation
                .scratch()
                .map_err(|e| CutoverError::Io(e.to_string()))?;
            let std_file = named
                .as_file()
                .try_clone()
                .map_err(|e| CutoverError::Io(e.to_string()))?;
            let mut tokio_file = tokio::fs::File::from_std(std_file);
            let copied = pg_source
                .wal_to(db_ref, &head.head(), &mut tokio_file)
                .await
                .map_err(|e| CutoverError::RestoreCheckFailed(e.to_string()))?;
            drop(tokio_file);
            let cipher_named = if self.deps.encryption.is_some() {
                Some(
                    reservation
                        .scratch()
                        .map_err(|e| CutoverError::Io(e.to_string()))?,
                )
            } else {
                None
            };
            let rec = put_maybe_encrypted(
                &*self.deps.store,
                self.deps.encryption.as_deref(),
                db_ref,
                &lineage,
                SealTarget::Segment {
                    base_seq,
                    from_seq: base_seq + 1,
                    to_seq: pg_rev,
                },
                SEGMENT_FORMAT,
                named.path(),
                copied.bytes,
                copied.sha256,
                cipher_named.as_ref().map(|n| n.path()),
            )
            .await?;
            records.push(rec);
        }

        let expected_epoch = current.as_ref().map(|f| f.epoch);
        let expected_cid = head.cid.clone();
        let chain = PublishChain {
            objects: records,
            base_checkpoint_cid: head.cid,
            publish_id: PublishId::random(),
            now: now_timestamp(),
        };
        match manifest
            .publish_chain(db_ref, current.as_ref(), chain)
            .await?
        {
            PublishOutcome::Published(_) => Ok(()),
            PublishOutcome::Lost(Some(w))
                if w.last_seq == pg_rev
                    && w.base_checkpoint_cid == expected_cid
                    && expected_epoch.is_none_or(|ep| w.epoch == ep) =>
            {
                Ok(())
            }
            PublishOutcome::Lost(_) => Err(CutoverError::ArtifactMovedOn),
        }
    }

    async fn prepare_and_verify_local_working_copy(
        &self,
        maintenance: &Maintenance,
        main_path: &Path,
        wal_path: &Path,
        verified_pg_copy: &Path,
        expected_sha256: &[u8; 32],
        cap: u64,
    ) -> Result<(super::object::ObjectMeta, bool), CutoverError> {
        let main = main_path.to_path_buf();
        let wal = wal_path.to_path_buf();
        let staged_copy = verified_pg_copy.to_path_buf();
        let expected = *expected_sha256;

        let (materialized_from_pg, size) = maintenance
            .run(move || -> Result<(bool, u64), CutoverError> {
                let look =
                    |path: &Path| is_present(path).map_err(|e| CutoverError::Io(e.to_string()));
                if !look(&main)? {
                    let orphan = look(&seq_path(&main))?
                        || has_stray_sibling(&main).map_err(|e| CutoverError::Io(e.to_string()))?;
                    if orphan {
                        return Err(CutoverError::LocalVerificationFailed(
                            "orphan working-copy seq or sibling file next to missing main file"
                                .into(),
                        ));
                    }
                    let parent = main
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .ok_or_else(|| CutoverError::Io("target path has no parent".into()))?;
                    crate::sql::durability::create_dir_all_durable(parent)
                        .map_err(|e| CutoverError::Io(e.to_string()))?;
                    let temp_path = next_temp_file_path(parent);
                    let mut temp_guard = TempPathGuard::new(temp_path.clone());
                    let bytes = copy_and_sync_private_file(&staged_copy, &temp_path)?;
                    std::fs::hard_link(&temp_path, &main)
                        .map_err(|e| CutoverError::Io(format!("link local db: {e}")))?;
                    temp_guard.remove_now();
                    sync_dir(parent).map_err(|e| CutoverError::Io(format!("sync dir: {e}")))?;
                    return Ok((true, bytes));
                }

                materialise_working_copy(&main, look(&wal)?, true).map_err(|e| {
                    CutoverError::LocalVerificationFailed(format!("local materialise failed: {e}"))
                })?;
                let bytes = std::fs::metadata(&main)
                    .map_err(|e| CutoverError::Io(e.to_string()))?
                    .len();
                Ok((false, bytes))
            })
            .await
            .map_err(|e| CutoverError::Io(e.to_string()))??;

        if size > cap {
            return Err(CutoverError::SizeCapExceeded { size, cap });
        }
        let meta = sha256_working_copy(main_path).await?;
        if meta.sha256 != expected {
            return Err(CutoverError::LocalVerificationFailed(
                "local working copy sha256 differs from verified postgres artifact".into(),
            ));
        }

        // Convert materialized DELETE-mode copies (< 10 MiB in-memory PG backup)
        // into WAL mode [2, 2] before computing the local hash anchored in Step 5
        // so `init_working_copy` leaves exact matching bytes on disk for boot.
        let main_wal_prep = main_path.to_path_buf();
        let updated_size = maintenance
            .run(move || -> Result<u64, CutoverError> {
                let mut hdr = [0u8; 20];
                let needs_wal = {
                    let f = SharedFile::open(&main_wal_prep)
                        .map_err(|e| CutoverError::Io(e.to_string()))?;
                    let whole = f.reader().read_exact(&mut hdr).is_ok();
                    whole && hdr[18..20] != [2, 2]
                };
                if needs_wal {
                    let _opening = open_files::opening();
                    let conn = open_connection(
                        &StorageMode::File(main_wal_prep.clone()),
                        Synchronous::Full,
                    )?;
                    let busy: i64 = conn
                        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
                        .map_err(|e| CutoverError::Io(e.to_string()))?;
                    if busy != 0 {
                        return Err(CutoverError::LocalVerificationFailed(
                            "wal_checkpoint busy while converting working copy to WAL mode".into(),
                        ));
                    }
                    drop(conn);
                    sync_file_and_directory(&main_wal_prep)?;
                }
                std::fs::metadata(&main_wal_prep)
                    .map(|m| m.len())
                    .map_err(|e| CutoverError::Io(e.to_string()))
            })
            .await
            .map_err(|e| CutoverError::Io(e.to_string()))??;

        if updated_size > cap {
            return Err(CutoverError::SizeCapExceeded {
                size: updated_size,
                cap,
            });
        }
        let local_meta = if updated_size != meta.bytes || materialized_from_pg {
            sha256_working_copy(main_path).await?
        } else {
            meta
        };
        Ok((local_meta, materialized_from_pg))
    }

    /// Copy the verified working copy into the scratch budget.
    async fn copy_for_upload(
        &self,
        maintenance: &Maintenance,
        main: &Path,
        bytes: u64,
    ) -> Result<UploadCopy, CutoverError> {
        let cipher_bytes = if self.deps.encryption.is_some() {
            ciphertext_len(bytes).map_err(|_| {
                CutoverError::Store(SqlStoreError::Invalid("plaintext too large for TCE1"))
            })?
        } else {
            0
        };
        self.deps
            .disk
            .ensure_dir()
            .map_err(|e| CutoverError::Io(e.to_string()))?;
        let reservation = self
            .deps
            .disk
            .try_reserve(bytes.saturating_add(cipher_bytes))
            .ok_or_else(|| CutoverError::Io("cutover scratch budget busy".into()))?;
        let main = main.to_path_buf();
        // The task owns both, so a cancelled cutover frees them together.
        maintenance
            .run(move || {
                let file = reservation.scratch()?;
                SharedFile::open(&main)?.copy_to(&mut file.reopen()?)?;
                Ok(UploadCopy { file, reservation })
            })
            .await
            .map_err(|e| CutoverError::Io(e.to_string()))?
            .map_err(|e: std::io::Error| CutoverError::Io(e.to_string()))
    }

    /// Check that the working copy is still the uploaded one. A read since step
    /// 4 can have loaded the saved checkpoint and WAL again; those are folded as
    /// in step 4 and give the same file.
    #[allow(clippy::too_many_arguments)]
    async fn recheck_working_copy(
        &self,
        maintenance: &Maintenance,
        space: &SpaceId,
        db_name: &str,
        uploaded: &Path,
        pg_materialised_sha256: &[u8; 32],
        local_cid_hex: &str,
        cap: u64,
    ) -> Result<(), CutoverError> {
        let service = &self.deps.sql_service;
        service
            .close_actor_for_maintenance_locked(&(space.to_string(), db_name.to_owned()))
            .await?;
        let (main_path, wal_path) = service.local_paths(space, db_name);
        let main = main_path.clone();
        let current = maintenance
            .run(move || -> std::io::Result<Option<String>> {
                // Whatever is beside it is for the replay to fold or to refuse.
                let alone = is_present(&main)? && !has_stray_sibling(&main)?;
                alone.then(|| hash_file(&main)).transpose()
            })
            .await
            .map_err(|e| CutoverError::Io(e.to_string()))?
            .map_err(|e| CutoverError::Io(e.to_string()))?;
        if current.as_deref() == Some(local_cid_hex) {
            return Ok(());
        }
        let (meta, _) = self
            .prepare_and_verify_local_working_copy(
                maintenance,
                &main_path,
                &wal_path,
                uploaded,
                pg_materialised_sha256,
                cap,
            )
            .await?;
        if hex::encode(meta.sha256) != local_cid_hex {
            return Err(CutoverError::LocalVerificationFailed(
                "local working copy differs from the uploaded one".into(),
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_cutover_step5(
        &self,
        space: &SpaceId,
        db_name: &str,
        db_ref: &DbRef<'_>,
        initial_epoch: i64,
        frozen_rev: i64,
        pg_cid: &str,
        main_path: &Path,
        upload: UploadCopy,
        local_bytes: u64,
        local_sha256: [u8; 32],
        pg_materialised_sha256: &[u8; 32],
        cap: u64,
        step5_committed: &mut bool,
    ) -> Result<(super::mode::LeaseGrant, u64, u64), CutoverError> {
        let space_str = space.to_string();
        let local_cid_hex = hex::encode(local_sha256);
        let pg_rev_u64 = u64::try_from(frozen_rev).map_err(|_| CutoverError::ArtifactMovedOn)?;
        let initial_manifest = self.manifest().current(db_ref).await?;
        let mut prepared_anchor_seq = pg_rev_u64.max(initial_manifest.map_or(0, |f| f.last_seq));

        for attempt in 0..=2 {
            let new_lineage = Lineage::random();
            let cipher_named = if self.deps.encryption.is_some() {
                Some(
                    upload
                        .reservation
                        .scratch()
                        .map_err(|e| CutoverError::Io(e.to_string()))?,
                )
            } else {
                None
            };
            let rec = put_maybe_encrypted(
                &*self.deps.store,
                self.deps.encryption.as_deref(),
                db_ref,
                &new_lineage,
                SealTarget::Snapshot {
                    at_seq: prepared_anchor_seq,
                },
                SNAPSHOT_FORMAT,
                upload.file.path(),
                local_bytes,
                local_sha256,
                cipher_named.as_ref().map(|n| n.path()),
            )
            .await?;
            drop(cipher_named);
            let chain = PublishChain {
                objects: vec![rec],
                base_checkpoint_cid: local_cid_hex.clone(),
                publish_id: PublishId::random(),
                now: now_timestamp(),
            };

            let maintenance = self
                .deps
                .sql_service
                .lock_for_maintenance(space, db_name)
                .await?;
            // Before the transaction: a load needs the control database too.
            self.deps
                .sql_service
                .wait_for_load_locked(&(space_str.clone(), db_name.to_owned()))
                .await;
            let txn = self.deps.control.begin().await?;
            let outcome: Result<Step5Outcome, CutoverError> = async {
                if let Some((fence, _)) = self.deps.sql_service.space_purge_fence_pair() {
                    fence.lock_live(&txn, space).await.map_err(|e| match e {
                        crate::space_purge_fence::FenceError::Deleted => CutoverError::SpaceDeleted,
                        other => {
                            CutoverError::LocalVerificationFailed(format!("purge fence: {other:?}"))
                        }
                    })?;
                }

                let locked_frontier = DbSqlManifest::lock_frontier_in_txn(&txn, db_ref).await?;
                let manifest_last_seq = locked_frontier.as_ref().map_or(0, |f| f.last_seq);
                if manifest_last_seq > prepared_anchor_seq {
                    return Ok(Step5Outcome::RetryAnchor(manifest_last_seq.max(pg_rev_u64)));
                }

                let seed_seq = compute_seed_seq(Some(frozen_rev), manifest_last_seq)?;

                // Fail closed before mutating Postgres/mode if a stale `.seq`
                // already exists on disk below SEED, or if that cannot be told.
                if is_present(&seq_path(main_path)).map_err(|e| CutoverError::Io(e.to_string()))? {
                    let main_check = main_path.to_path_buf();
                    let existing = maintenance
                        .run(move || validate_working_copy(&main_check))
                        .await
                        .map_err(|e| CutoverError::Io(e.to_string()))??;
                    if existing < seed_seq {
                        return Err(CutoverError::StaleSeed {
                            existing,
                            required: seed_seq,
                        });
                    }
                }

                self.recheck_working_copy(
                    &maintenance,
                    space,
                    db_name,
                    upload.file.path(),
                    pg_materialised_sha256,
                    &local_cid_hex,
                    cap,
                )
                .await?;

                if !freeze_artifact(&txn, "sql", &space_str, db_name, frozen_rev, pg_cid)
                    .await
                    .map_err(map_db_artifact_err)?
                {
                    return Err(CutoverError::ArtifactMovedOn);
                }

                let grant = commit_store_master_cutover(
                    &txn,
                    db_ref,
                    initial_epoch,
                    &self.deps.node_id,
                    frozen_rev,
                    self.config.lease_ttl,
                    self.config.lease_safety_margin,
                )
                .await?;

                match self
                    .manifest()
                    .reanchor_for_cutover_in_txn(
                        &txn,
                        db_ref,
                        locked_frontier.as_ref(),
                        chain,
                        grant.epoch,
                        &self.deps.node_id,
                    )
                    .await?
                {
                    PublishOutcome::Published(_) => {}
                    PublishOutcome::Lost(_) => return Err(CutoverError::ArtifactMovedOn),
                }

                #[cfg(test)]
                self.maybe_crash(CrashPoint::BeforeStep5Commit)?;

                Ok(Step5Outcome::Committed(
                    grant,
                    prepared_anchor_seq,
                    seed_seq,
                ))
            }
            .await;

            match outcome {
                Ok(Step5Outcome::RetryAnchor(next_anchor)) if attempt < 2 => {
                    let _ = txn.rollback().await;
                    prepared_anchor_seq = next_anchor;
                    continue;
                }
                Ok(Step5Outcome::RetryAnchor(_)) => {
                    let _ = txn.rollback().await;
                    return Err(CutoverError::ArtifactMovedOn);
                }
                Ok(Step5Outcome::Committed(grant, anchor_seq, seed_seq)) => {
                    txn.commit().await?;
                    *step5_committed = true;
                    let main_seed = main_path.to_path_buf();
                    let final_seq = maintenance
                        .run(move || seed_working_copy_at(&main_seed, seed_seq))
                        .await
                        .map_err(|e| CutoverError::Io(e.to_string()))?;
                    match final_seq {
                        Ok(seq) => return Ok((grant, anchor_seq, seq)),
                        Err(err) => {
                            self.deps.sql_service.mark_working_copy_fenced(
                                &space_str,
                                db_name,
                                grant.epoch,
                                "cutover_seed_install_failed",
                            );
                            return Err(err.into());
                        }
                    }
                }
                Err(err) => {
                    let _ = txn.rollback().await;
                    return Err(err);
                }
            }
        }
        Err(CutoverError::ArtifactMovedOn)
    }

    /// Execute a bounded copy-back (`store_master -> copying_back -> shadow | pg_master`,
    /// `design §8`).
    pub async fn copy_back(
        &self,
        space: &SpaceId,
        db_name: &str,
        target: CopyBackTarget,
    ) -> Result<CopyBackReport, CutoverError> {
        if self.keys_locked() {
            return Err(CutoverError::KeysLocked);
        }
        let space_str = space.to_string();
        let key = (space_str.clone(), db_name.to_string());
        let _flight = self.acquire_flight(key.clone())?;
        let _permit = self
            .concurrency
            .acquire()
            .await
            .map_err(|_| CutoverError::Io("cutover concurrency limiter closed".into()))?;

        let db_ref = DbRef {
            space: &space_str,
            db_id: db_name,
        };
        let db_hash =
            request_telemetry::db_hash("sql", space, db_name).unwrap_or_else(|| "none".to_owned());

        let mode_row = read_mode(&self.deps.control, &db_ref)
            .await?
            .ok_or_else(|| CutoverError::WrongMode {
                expected: StoreMode::StoreMaster.as_str(),
                actual: StoreMode::PgMaster.as_str().to_owned(),
            })?;
        if mode_row.mode != StoreMode::StoreMaster {
            return Err(CutoverError::WrongMode {
                expected: StoreMode::StoreMaster.as_str(),
                actual: mode_row.mode.as_str().to_owned(),
            });
        }
        if mode_row.owner_node.as_deref() != Some(self.deps.node_id.as_str()) {
            return Err(CutoverError::NotOwner);
        }

        begin_copy_back(
            &self.deps.control,
            &db_ref,
            mode_row.epoch,
            &self.deps.node_id,
        )
        .await?;
        self.invalidate_gate(&db_ref);

        match self
            .copy_back_inner(space, db_name, &db_ref, &mode_row, target, &db_hash)
            .await
        {
            Ok(report) => Ok(report),
            Err(err) => {
                #[cfg(test)]
                if matches!(err, CutoverError::SimulatedCrash(_)) {
                    return Err(err);
                }
                match abort_copy_back(
                    &self.deps.control,
                    &db_ref,
                    mode_row.epoch,
                    &self.deps.node_id,
                )
                .await
                {
                    Ok(()) => {
                        if let Ok(grant) = super::mode::acquire_or_renew_lease(
                            &self.deps.control,
                            &db_ref,
                            &self.deps.node_id,
                            mode_row.epoch,
                            self.config.lease_ttl,
                            self.config.lease_safety_margin,
                        )
                        .await
                        {
                            if let Some(gate) = self.deps.sql_service.store_gate() {
                                gate.record_lease(&key, grant);
                            }
                        }
                    }
                    Err(error) => {
                        info!(
                            event = "sql_store_copy_back_abort_failed",
                            %error,
                            "sql_store failed to abort copying_back back to store_master"
                        );
                    }
                }
                self.invalidate_gate(&db_ref);
                Err(err)
            }
        }
    }

    async fn copy_back_inner(
        &self,
        space: &SpaceId,
        db_name: &str,
        db_ref: &DbRef<'_>,
        mode_row: &super::mode::ModeRow,
        target: CopyBackTarget,
        db_hash: &str,
    ) -> Result<CopyBackReport, CutoverError> {
        let space_str = space.to_string();
        let key = (space_str.clone(), db_name.to_string());
        let (main_path, wal_path) = self.deps.sql_service.local_paths(space, db_name);

        // Hold the per-database operation lock continuously until cleanup after
        // commit so concurrent `CopyingBack` reads cannot respawn a store-master
        // actor while local files and `.seq` are removed.
        let maintenance = self
            .deps
            .sql_service
            .lock_for_maintenance(space, db_name)
            .await?;
        self.deps
            .sql_service
            .close_actor_for_maintenance_locked(&key)
            .await?;

        let (snapshot_file, local_seq, snapshot_bytes) = {
            let main_check = main_path.clone();
            let wal_check = wal_path.clone();
            #[cfg(test)]
            let after_wal_length = self.after_wal_length.lock().unwrap().take();
            maintenance
                .run(
                    move || -> Result<(tempfile::NamedTempFile, u64, u64), CutoverError> {
                        let seq = validate_working_copy(&main_check)?;
                        let committed_len = committed_wal_bytes(&main_check).map_err(|e| {
                            CutoverError::LocalVerificationFailed(format!(
                                "committed wal probe failed: {e}"
                            ))
                        })?;
                        #[cfg(test)]
                        if let Some(run) = after_wal_length {
                            run();
                        }
                        let temp = tempfile::NamedTempFile::new()
                            .map_err(|e| CutoverError::Io(e.to_string()))?;
                        let temp_ckpt = temp.path().to_path_buf();
                        let temp_wal = PathBuf::from(format!("{}-wal", temp_ckpt.display()));
                        let temp_shm = PathBuf::from(format!("{}-shm", temp_ckpt.display()));
                        let _wal_guard = TempPathGuard::new(temp_wal.clone());
                        let _shm_guard = TempPathGuard::new(temp_shm);
                        // Through its own handle: `temp` is read from the start.
                        SharedFile::open(&main_check)
                            .and_then(|main| main.copy_to(&mut temp.reopen()?))
                            .map_err(|e| CutoverError::Io(e.to_string()))?;
                        let has_wal = committed_len > 0;
                        if has_wal {
                            let wal_in = std::fs::File::open(&wal_check)
                                .map_err(|e| CutoverError::Io(e.to_string()))?;
                            let mut wal_out = std::fs::File::create(&temp_wal)
                                .map_err(|e| CutoverError::Io(e.to_string()))?;
                            let copied =
                                std::io::copy(&mut wal_in.take(committed_len), &mut wal_out)
                                    .map_err(|e| CutoverError::Io(e.to_string()))?;
                            if copied != committed_len {
                                return Err(CutoverError::LocalVerificationFailed(
                                    "local WAL truncated before committed WAL length".into(),
                                ));
                            }
                        }
                        materialise(&temp_ckpt, has_wal, true).map_err(|e| {
                            CutoverError::LocalVerificationFailed(format!(
                                "copy-back local snapshot materialise failed: {e}"
                            ))
                        })?;
                        let bytes = std::fs::metadata(&temp_ckpt)
                            .map_err(|e| CutoverError::Io(e.to_string()))?
                            .len();
                        Ok((temp, seq, bytes))
                    },
                )
                .await
                .map_err(|e| CutoverError::Io(e.to_string()))??
        };

        let artifacts = self.deps.sql_service.artifact_repository();
        // Load artifact metadata first so `observed_chunked` is populated before
        // checking the copy-back size cap or preparing chunked storage.
        let existing_meta = artifacts
            .load_meta("sql", &space_str, db_name)
            .await
            .map_err(map_db_artifact_err)?;
        let cap = effective_copy_back_cap(&**artifacts, "sql", &space_str, db_name);
        if snapshot_bytes > cap {
            return Err(CutoverError::SizeCapExceeded {
                size: snapshot_bytes,
                cap,
            });
        }

        let prep = artifacts
            .prepare_copy_back("sql", &space_str, db_name)
            .await
            .map_err(map_db_artifact_err)?;
        let old_pg_revision = existing_meta.as_ref().map(|m| m.revision);

        let min_revision = old_pg_revision
            .unwrap_or(0)
            .max(i64::try_from(local_seq).map_err(|_| {
                CutoverError::LocalVerificationFailed("local seq exceeds i64".into())
            })?)
            .checked_add(1)
            .ok_or_else(|| CutoverError::LocalVerificationFailed("revision overflow".into()))?;

        let txn = self.deps.control.begin().await?;
        let outcome: Result<ArtifactMeta, CutoverError> = async {
            if let Some((fence, _)) = self.deps.sql_service.space_purge_fence_pair() {
                fence.lock_live(&txn, space).await.map_err(|e| match e {
                    crate::space_purge_fence::FenceError::Deleted => CutoverError::SpaceDeleted,
                    other => {
                        CutoverError::LocalVerificationFailed(format!("purge fence: {other:?}"))
                    }
                })?;
            }
            let saved = artifacts
                .copy_back_checkpoint_in_txn(
                    &txn,
                    "sql",
                    &space_str,
                    db_name,
                    snapshot_file,
                    min_revision,
                    &prep,
                )
                .await
                .map_err(map_db_artifact_err)?;
            complete_copy_back(
                &txn,
                db_ref,
                mode_row.epoch,
                &self.deps.node_id,
                target.as_store_mode(),
            )
            .await?;

            #[cfg(test)]
            self.maybe_crash(CrashPoint::BeforeCopyBackCommit)?;

            Ok(saved)
        }
        .await;

        let saved = match outcome {
            Ok(saved) => {
                txn.commit().await?;
                saved
            }
            Err(err) => {
                let _ = txn.rollback().await;
                return Err(err);
            }
        };

        self.deps
            .sql_service
            .finish_copy_back_cleanup_locked(
                &maintenance,
                space,
                db_name,
                saved.revision,
                &saved.checkpoint_content_hash,
                snapshot_bytes,
                target == CopyBackTarget::Shadow,
            )
            .await?;
        self.invalidate_gate(db_ref);
        if let Some(sched) = &self.deps.scheduler {
            sched.invalidate_database(&space_str, db_name).await;
        }
        drop(maintenance);

        info!(
            event = "sql_store_copy_back_completed",
            db_hash = %db_hash,
            old_pg_revision = ?old_pg_revision,
            local_seq,
            new_pg_revision = saved.revision,
            target = target.as_store_mode().as_str(),
            bytes = snapshot_bytes,
            "sql_store copy-back completed"
        );

        Ok(CopyBackReport {
            old_pg_revision,
            local_seq,
            new_pg_revision: saved.revision,
            target,
            bytes: snapshot_bytes,
            checkpoint_content_hash: saved.checkpoint_content_hash,
        })
    }

    /// Reconcile any interrupted cutover, interrupted post-step-5 startup, or
    /// interrupted copy-back for this node at boot (`design §6`).
    pub async fn recover_on_boot(&self) -> Result<BootRecoveryReport, CutoverError> {
        let mut report = BootRecoveryReport::default();
        let rows = list_modes_for_boot_recovery(&self.deps.control).await?;

        for (space_str, db_name, row) in rows {
            let Ok(space) = space_str.parse::<SpaceId>() else {
                continue;
            };
            let db_ref = DbRef {
                space: &space_str,
                db_id: &db_name,
            };
            let key = (space_str.clone(), db_name.clone());
            let db_hash = request_telemetry::db_hash("sql", &space, &db_name)
                .unwrap_or_else(|| "none".to_owned());

            match row.mode {
                StoreMode::CuttingOver => {
                    // Only abort rows initiated by this node or legacy rows with
                    // no provisional holder; never disturb another live node's
                    // active cutover unless unassigned.
                    let mine_or_unassigned = row.lease_holder.is_none()
                        || row.lease_holder.as_deref() == Some(self.deps.node_id.as_str());
                    if !mine_or_unassigned {
                        continue;
                    }
                    if self
                        .in_flight
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains(&key)
                    {
                        continue;
                    }
                    let maintenance = self
                        .deps
                        .sql_service
                        .lock_for_maintenance(&space, &db_name)
                        .await?;
                    self.deps
                        .sql_service
                        .close_actor_for_maintenance_locked(&key)
                        .await?;
                    let (main, _) = self.deps.sql_service.local_paths(&space, &db_name);
                    // A materialized file (and any SQLite WAL/SHM/journal siblings)
                    // without a `.seq` counter from step 4 is cleanly dropped back
                    // to Postgres shadow state.
                    maintenance.remove_unseeded_working_copy(&main).await?;
                    if abort_cutting_over(&self.deps.control, &db_ref, row.epoch)
                        .await
                        .is_ok()
                    {
                        self.invalidate_gate(&db_ref);
                        report.aborted_cutting_over += 1;
                        info!(
                            event = "sql_store_cutover_boot_aborted",
                            db_hash = %db_hash,
                            epoch = row.epoch,
                            "sql_store boot recovery aborted cutting_over to shadow"
                        );
                    }
                }
                StoreMode::StoreMaster
                    if row.owner_node.as_deref() == Some(self.deps.node_id.as_str()) =>
                {
                    if self
                        .verify_post_step5_or_restart_store_master(
                            &space, &db_name, &db_ref, &row, &db_hash,
                        )
                        .await?
                    {
                        report.reopened_store_master += 1;
                    } else {
                        report.fenced_store_master += 1;
                    }
                }
                StoreMode::CopyingBack
                    if row.owner_node.as_deref() == Some(self.deps.node_id.as_str())
                        && abort_copy_back(
                            &self.deps.control,
                            &db_ref,
                            row.epoch,
                            &self.deps.node_id,
                        )
                        .await
                        .is_ok() =>
                {
                    self.invalidate_gate(&db_ref);
                    report.aborted_copying_back += 1;
                    info!(
                        event = "sql_store_copy_back_boot_aborted",
                        db_hash = %db_hash,
                        epoch = row.epoch,
                        "sql_store boot recovery aborted copying_back to store_master"
                    );
                }
                _ => {}
            }
        }
        Ok(report)
    }

    async fn verify_post_step5_or_restart_store_master(
        &self,
        space: &SpaceId,
        db_name: &str,
        db_ref: &DbRef<'_>,
        row: &super::mode::ModeRow,
        db_hash: &str,
    ) -> Result<bool, CutoverError> {
        let maintenance = self
            .deps
            .sql_service
            .lock_for_maintenance(space, db_name)
            .await?;
        self.deps
            .sql_service
            .close_actor_for_maintenance_locked(&(db_ref.space.to_owned(), db_name.to_owned()))
            .await?;

        let frontier = self.manifest().current(db_ref).await?;
        let frontier_last_seq = frontier.as_ref().map_or(0, |f| f.last_seq);
        let min_cutover_seq = compute_seed_seq(row.cutover_revision, 0).unwrap_or(1);
        let required_seq = min_cutover_seq.max(frontier_last_seq);

        let (main_path, wal_path) = self.deps.sql_service.local_paths(space, db_name);
        let verify = maintenance
            .run({
                let main = main_path.clone();
                let wal = wal_path.clone();
                let expected_cid = frontier.as_ref().map(|f| f.base_checkpoint_cid.clone());
                move || -> Result<(u64, String, u64), &'static str> {
                    if !main.is_file() {
                        return Err("working copy missing");
                    }
                    let seq =
                        validate_working_copy(&main).map_err(|_| "invalid working copy seq")?;
                    if seq < required_seq {
                        return Err("working copy seq below frontier");
                    }
                    let cid = hash_file(&main).map_err(|_| "hash failed")?;
                    // Before the first post-cutover write (`seq == frontier_last_seq + 1`
                    // and no WAL), main file hash must still match the re-anchored
                    // cutover frontier / R.
                    let wal_empty = std::fs::metadata(&wal).map_or(true, |m| m.len() == 0);
                    if seq <= frontier_last_seq.saturating_add(1) && wal_empty {
                        if let Some(ref exp) = expected_cid {
                            if &cid != exp {
                                return Err("local working copy hash differs from frontier");
                            }
                        }
                    }
                    let _opening = open_files::opening();
                    let conn = open_store_master_connection(&StorageMode::File(main.clone()))
                        .map_err(|_| "cannot open working copy")?;
                    let ok = conn
                        .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
                        .map_err(|_| "quick_check failed")?;
                    if ok != "ok" {
                        return Err("quick_check mismatch");
                    }
                    drop(conn);
                    let bytes = std::fs::metadata(&main).map_err(|_| "stat failed")?.len();
                    Ok((seq, cid, bytes))
                }
            })
            .await
            .map_err(|e| CutoverError::Io(e.to_string()))?;

        match verify {
            Ok((local_seq, cid, bytes)) => {
                let grant = super::mode::acquire_or_renew_lease(
                    &self.deps.control,
                    db_ref,
                    &self.deps.node_id,
                    row.epoch,
                    self.config.lease_ttl,
                    self.config.lease_safety_margin,
                )
                .await?;
                let published_seq = frontier.as_ref().map_or(local_seq, |f| f.last_seq);
                let published_cid = frontier
                    .as_ref()
                    .map_or(cid.as_str(), |f| f.base_checkpoint_cid.as_str());
                self.deps
                    .sql_service
                    .open_gate_after_cutover(
                        space,
                        db_name,
                        published_cid,
                        published_seq,
                        bytes,
                        grant,
                    )
                    .await;
                info!(
                    event = "sql_store_boot_reopened",
                    db_hash = %db_hash,
                    epoch = row.epoch,
                    local_seq,
                    "sql_store boot verified store_master working copy and opened gate"
                );
                Ok(true)
            }
            Err(reason) => {
                self.deps.sql_service.mark_working_copy_fenced(
                    db_ref.space,
                    db_name,
                    row.epoch,
                    reason,
                );
                warn!(
                    db_hash = %db_hash,
                    reason,
                    "sql_store local source could not read a working copy"
                );
                Ok(false)
            }
        }
    }
}

enum Step5Outcome {
    RetryAnchor(u64),
    Committed(super::mode::LeaseGrant, u64, u64),
}

fn map_db_artifact_err(err: DatabaseArtifactError) -> CutoverError {
    match err {
        DatabaseArtifactError::SpaceDeleted => CutoverError::SpaceDeleted,
        DatabaseArtifactError::StorageLimit | DatabaseArtifactError::PayloadTooLarge(_) => {
            CutoverError::DatabaseArtifact(err.to_string())
        }
        other => CutoverError::DatabaseArtifact(other.to_string()),
    }
}

/// Shared default no-op restore metrics helper for callers constructing
/// [`CutoverDeps`] without Prometheus collectors.
pub fn default_restore_metrics() -> Arc<dyn RestoreMetrics> {
    Arc::new(NoopMetrics)
}

#[allow(clippy::too_many_arguments)]
async fn put_maybe_encrypted(
    store: &dyn SqlObjectStore,
    encryption: Option<&dyn DataKeyProvider>,
    db: &DbRef<'_>,
    lineage: &Lineage,
    target: SealTarget,
    format: &str,
    plain_path: &Path,
    plain_bytes: u64,
    plain_sha256: [u8; 32],
    cipher_scratch_path: Option<&Path>,
) -> Result<ObjectRecord, CutoverError> {
    let make_key = |sha: &[u8; 32]| -> Result<ObjectKey, CutoverError> {
        target.build_key(db, lineage, sha).map_err(Into::into)
    };
    if let Some(provider) = encryption {
        let cipher_path = cipher_scratch_path
            .ok_or_else(|| CutoverError::Io("cutover missing ciphertext scratch path".into()))?;
        let sealed = seal_file_for_store(
            provider,
            db,
            lineage,
            target,
            format,
            plain_path,
            plain_bytes,
            plain_sha256,
            cipher_path,
        )
        .await?;
        let key: ObjectKey = make_key(&sealed.cipher_sha256)?;
        store
            .put_file(&key, cipher_path, sealed.cipher_bytes)
            .await?;
        Ok(ObjectRecord::encrypted(
            key,
            format,
            sealed.cipher_bytes,
            sealed.plaintext_sha256,
            sealed.plaintext_bytes,
            now_timestamp(),
        ))
    } else {
        let key = make_key(&plain_sha256)?;
        store.put_file(&key, plain_path, plain_bytes).await?;
        Ok(ObjectRecord::plaintext(
            key,
            format,
            plain_bytes,
            now_timestamp(),
        ))
    }
}

#[cfg(test)]
mod tests;
