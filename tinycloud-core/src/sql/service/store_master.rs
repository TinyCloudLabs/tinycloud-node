//! The store-master half of [`SqlService`] (TC-1491 P4.2a, design 5.3 and 12).
//!
//! Everything here runs only for a database whose mode the
//! [`StoreMasterGate`] reports as `store_master`. With no gate (the default,
//! and the only state the node runtime builds today) none of it is reached and
//! every database is served exactly as before.
//!
//! A store-master database is never hydrated from, saved to or seeded by
//! Postgres. Its working copy is the local file; a missing or uninitialised
//! file is `Unavailable` (loss or damage), never a reason to create or
//! re-hydrate one. A failed COMMIT never discards the local state either: the
//! frames may be in the WAL (see `commit_error`). The outcome-unknown handling
//! and `quick_check` of design 5.2 are P4.2's.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tinycloud_auth::resource::SpaceId;
use tokio::sync::OwnedMutexGuard;

use super::{begin_write, log_busy, note_busy, sql_wal_path, ReservationGuard, SqlService};
use crate::database_artifacts::{effective_copy_back_cap, DatabaseArtifactError};
use crate::failure_diagnostic::Service;
use crate::open_files;
use crate::request_telemetry;
use crate::sql::database::{spawn_store_master_actor, DatabaseHandle, GrowthPolicy};
use crate::sql::durability::{is_present, DurabilityPolicy};
use crate::sql::storage::{open_store_master_connection, StorageMode};
use crate::sql::store::hydrate::{
    compute_seed_seq, ensure_target_absent, has_stray_sibling, prepare_store_hydration,
    HydrateStoreError, HydrationConfig,
};
use crate::sql::store::key::DbRef;
use crate::sql::store::local::{
    committed_wal_bytes, seq_path, validate_working_copy, LocalFiles, ModeAccess, StoreMasterGate,
    WAL_BACKSTOP_BYTES,
};
use crate::sql::store::manifest::{DbSqlManifest, SqlManifest};
use crate::sql::store::mode::{
    acquire_or_renew_lease, read_mode, reclaim_owner_lost, ReclaimSource, StoreMode,
};
use crate::sql::store::object::SqlObjectStore;
use crate::sql::store::shadow::budget::DiskBudget;
use crate::sql::store::shadow::metrics::{StoreHydrationMetrics, StoreHydrationResult};
use crate::sql::store::shadow::LocalNotice;
use crate::sql::types::{SqlBusyStage, SqlError, SqlExecutionResult, SqlRequest};
use crate::sql::{
    authority::{SqlAuthority, StoreMasterWriteLease},
    caveats::SqlCaveats,
};

/// The operation lock of one database, for maintenance of its files.
///
/// A future can be dropped at any await, but the blocking step it waits for
/// goes on. So a step that opens a connection to the files or changes them runs
/// through [`Self::run`].
pub(crate) struct Maintenance {
    operation: Arc<OwnedMutexGuard<()>>,
    #[cfg(test)]
    seam: Arc<super::MaintenanceSeam>,
}

impl Maintenance {
    /// Run `work` on a blocking thread. The lock stays taken until `work` has
    /// ended, also when the caller is dropped before that.
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, tokio::task::JoinError> {
        let operation = Arc::clone(&self.operation);
        #[cfg(test)]
        let seam = Arc::clone(&self.seam);
        tokio::task::spawn_blocking(move || {
            // A local of this closure: it goes after all that `work` holds.
            let _operation = operation;
            #[cfg(test)]
            seam.hold();
            work()
        })
        .await
    }

    /// Remove the working copy at `main` and its counter. A file that is gone
    /// already is no error, so a removal that failed halfway can be repeated.
    pub(crate) async fn remove_working_copy(&self, main: &Path) -> Result<(), SqlError> {
        self.change(main, |main| {
            remove_working_copy_files(main)?;
            remove_if_present(&seq_path(main))
        })
        .await
    }

    /// Remove the working copy at `main` if it never got a counter; one with a
    /// counter stays. An error while looking for the counter is returned, and
    /// nothing is removed.
    pub(crate) async fn remove_unseeded_working_copy(&self, main: &Path) -> Result<(), SqlError> {
        self.change(main, |main| {
            if is_present(&seq_path(main))? {
                return Ok(());
            }
            remove_working_copy_files(main)
        })
        .await
    }

    async fn change(
        &self,
        main: &Path,
        change: fn(&Path) -> std::io::Result<()>,
    ) -> Result<(), SqlError> {
        let main = main.to_path_buf();
        self.run(move || change(&main))
            .await
            .map_err(|error| SqlError::Internal(error.to_string()))?
            .map_err(|error| SqlError::Internal(error.to_string()))
    }
}

/// The main file at `main` and all that SQLite keeps beside it. The journal
/// goes first: SQLite would apply one that is left to the next main file.
fn remove_working_copy_files(main: &Path) -> std::io::Result<()> {
    remove_if_present(&PathBuf::from(format!("{}-journal", main.display())))?;
    super::sql_cache_files(main)
        .iter()
        .try_for_each(|file| remove_if_present(file))
}

fn remove_if_present(file: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// External control/object-store dependencies required for an explicit operator
/// [`SqlService::recover_from_store`] operation (`TC-1491 P4.3`).
pub struct StoreRecoveryContext {
    pub control: sea_orm::DatabaseConnection,
    pub store: Arc<dyn SqlObjectStore>,
    pub disk: Arc<DiskBudget>,
    pub node_id: String,
    pub lease_ttl: Duration,
    pub lease_safety_margin: Duration,
    pub hydration: Option<HydrationConfig>,
    pub encryption: Option<Arc<dyn crate::at_rest::DataKeyProvider>>,
}

/// Summary of an explicit store-master recovery from the object store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub frontier_seq: u64,
    pub base_seq: u64,
    pub seed_seq: u64,
    pub final_seq: u64,
    pub frozen_pg_revision: Option<i64>,
    pub epoch: i64,
    pub bytes: u64,
    pub sha256: [u8; 32],
    pub segments_verified: u64,
    pub wal_frames_replayed: u64,
    pub reclaimed_from_owner_lost: bool,
    pub loss_window_kind: &'static str,
    pub owner_lost_elapsed_secs: Option<u64>,
}

/// Holds one `(space, db)` slot of the store-hydration registry. Dropping it
/// marks the hydration finished for anyone waiting on it, then frees the slot.
pub(super) struct StoreHydrationGuard {
    registry: super::StoreHydrationRegistry,
    key: (String, String),
    done: tokio::sync::watch::Sender<bool>,
}

impl Drop for StoreHydrationGuard {
    fn drop(&mut self) {
        let _ = self.done.send(true);
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// Wait until every hydration behind `pending` has finished. A closed
/// channel means its guard is gone, which is finished too.
pub(super) async fn wait_for_store_hydrations(pending: Vec<tokio::sync::watch::Receiver<bool>>) {
    for mut done in pending {
        let _ = done.wait_for(|finished| *finished).await;
    }
}

impl SqlService {
    /// Tell the service which databases are store-master (TC-1491 P4.2a).
    /// Not called by the node runtime yet: cutover (P4.4) wires it.
    pub fn with_store_master_gate(mut self, gate: Arc<dyn StoreMasterGate>) -> Self {
        self.store_gate = Some(gate);
        self
    }

    /// Configure the bounded timeout used by store-master hydration and
    /// explicit recovery (`TC-1491 P4.3`, `design §9`).
    pub fn with_store_hydration_config(mut self, config: HydrationConfig) -> Self {
        self.store_hydration_config = config;
        self
    }

    /// Configure the metrics sink recorded for store-master hydration (`TC-1491 P4.3`).
    pub fn with_store_hydration_metrics(mut self, metrics: Arc<dyn StoreHydrationMetrics>) -> Self {
        self.store_hydration_metrics = metrics;
        self
    }

    pub(super) fn ensure_not_store_hydrating(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<(), SqlError> {
        let key = (space.to_string(), db_name.to_string());
        let active = self
            .store_hydrations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&key);
        if active {
            log_busy(
                SqlBusyStage::Hydration,
                self.store_hydration_config.timeout,
                Duration::ZERO,
            );
            note_busy(SqlBusyStage::Hydration.as_str(), Some((space, db_name)));
            return Err(SqlError::Busy(SqlBusyStage::Hydration));
        }
        Ok(())
    }

    fn try_begin_store_hydration(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<StoreHydrationGuard, SqlError> {
        let key = (space.to_string(), db_name.to_string());
        let (done, finished) = tokio::sync::watch::channel(false);
        let inserted = {
            let mut registry = self
                .store_hydrations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match registry.entry(key.clone()) {
                std::collections::hash_map::Entry::Occupied(_) => false,
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(finished);
                    true
                }
            }
        };
        if !inserted {
            log_busy(
                SqlBusyStage::Hydration,
                self.store_hydration_config.timeout,
                Duration::ZERO,
            );
            note_busy(SqlBusyStage::Hydration.as_str(), Some((space, db_name)));
            self.store_hydration_metrics
                .store_hydration(StoreHydrationResult::Busy, 0, 0.0);
            return Err(SqlError::Busy(SqlBusyStage::Hydration));
        }
        Ok(StoreHydrationGuard {
            registry: Arc::clone(&self.store_hydrations),
            key,
            done,
        })
    }

    /// The completion receivers of the store hydrations whose key matches.
    pub(super) fn store_hydrations_matching(
        &self,
        matches: impl Fn(&(String, String)) -> bool,
    ) -> Vec<((String, String), tokio::sync::watch::Receiver<bool>)> {
        self.store_hydrations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(key, _)| matches(key))
            .map(|(key, done)| (key.clone(), done.clone()))
            .collect()
    }

    /// What this service knows about its local working copies; shared with
    /// the local-file source.
    pub fn local_files(&self) -> Arc<LocalFiles> {
        self.local.clone()
    }

    /// Full mode access decision (`PgMaster`, `CuttingOver`, `CopyingBack`,
    /// `StoreMaster` with lease deadline, or `Fenced`). When the mode row
    /// cannot be read (`Err`), a lease-enforcing gate refuses the request; a
    /// gate without leases keeps serving the live actor.
    pub(super) async fn mode_access(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<ModeAccess, SqlError> {
        let Some(gate) = &self.store_gate else {
            return Ok(ModeAccess::PgMaster);
        };
        let space_text = space.to_string();
        let db = DbRef {
            space: &space_text,
            db_id: db_name,
        };
        match gate.mode_access(&db).await {
            Ok(ModeAccess::Fenced) => {
                let _ = self.close_actor(&(space_text, db_name.to_string())).await;
                Ok(ModeAccess::Fenced)
            }
            Ok(other) => Ok(other),
            Err(error) => {
                let key = (space_text, db_name.to_string());
                match self.databases.get(&key).map(|h| h.is_store_master()) {
                    Some(true) if gate.enforces_leases() => {
                        tracing::warn!(%error, "sql store mode unreadable; refusing the request");
                        Err(SqlError::Unavailable)
                    }
                    Some(true) => {
                        tracing::info!(
                            %error,
                            "sql store mode unreadable; serving the live store-master actor"
                        );
                        Ok(ModeAccess::StoreMaster {
                            epoch: 0,
                            lease_valid_for_write: true,
                            lease_deadline: None,
                        })
                    }
                    Some(false) if gate.enforces_leases() => {
                        tracing::warn!(%error, "sql store mode unreadable; refusing the request");
                        Err(SqlError::Unavailable)
                    }
                    Some(false) => {
                        tracing::info!(
                            %error,
                            "sql store mode unreadable; serving the live pg-master actor"
                        );
                        Ok(ModeAccess::PgMaster)
                    }
                    None => {
                        tracing::warn!(%error, "sql store mode unreadable; refusing the request");
                        Err(SqlError::Unavailable)
                    }
                }
            }
        }
    }

    pub(crate) async fn check_store_master_purge_fence(
        &self,
        space: &SpaceId,
    ) -> Result<(), SqlError> {
        let Some((fence, control)) = &self.purge_fence else {
            return Ok(());
        };
        match fence.check(control, space).await {
            Ok(()) => Ok(()),
            Err(crate::space_purge_fence::FenceError::Deleted) => Err(SqlError::SpaceDeleted),
            Err(
                crate::space_purge_fence::FenceError::Unavailable
                | crate::space_purge_fence::FenceError::Database(_),
            ) => Err(SqlError::Unavailable),
        }
    }

    /// The main file and the WAL of a working copy.
    pub(crate) fn local_paths(&self, space: &SpaceId, db_name: &str) -> (PathBuf, PathBuf) {
        let main = self.cache_path(space, db_name);
        let wal = sql_wal_path(&main);
        (main, wal)
    }

    pub fn artifact_repository(
        &self,
    ) -> &Arc<dyn crate::database_artifacts::DatabaseArtifactRepository> {
        &self.artifact_repository
    }

    pub fn shadow_sink(&self) -> &Arc<dyn crate::sql::store::ShadowSink> {
        &self.shadow
    }

    pub fn store_gate(&self) -> Option<&Arc<dyn StoreMasterGate>> {
        self.store_gate.as_ref()
    }

    pub(crate) fn space_purge_fence_pair(
        &self,
    ) -> Option<&(
        Arc<crate::space_purge_fence::SpacePurgeFence>,
        crate::db_pool::RecoveringConnection,
    )> {
        self.purge_fence.as_ref()
    }

    /// Wait for a load of the saved copy that is still running. It goes on
    /// without the operation lock when its callers give up, and then replaces
    /// the local files and starts an actor. The caller holds that lock, so no
    /// other load starts.
    pub(crate) async fn wait_for_load_locked(&self, key: &(String, String)) {
        let flight = self
            .hydrations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .cloned();
        if let Some(mut flight) = flight {
            #[cfg(test)]
            self.load_seam.awaited.notify_one();
            let _ = flight.outcome.wait_for(Option::is_some).await;
        }
    }

    /// Close the actor of `key`, if there is one. It stays registered until its
    /// connection is closed, also when the caller is dropped before that, so no
    /// other actor starts beside it.
    async fn close_actor(&self, key: &(String, String)) -> Result<(), SqlError> {
        let Some(handle) = self.databases.get(key).map(|handle| handle.clone()) else {
            return Ok(());
        };
        let closed = handle.shutdown().await;
        // An actor that panicked has not removed itself.
        self.databases
            .remove_if(key, |_, registered| registered.is_same_actor(&handle));
        closed
    }

    /// Close any open actor (pg-master or store-master) under the caller's held
    /// operation lock and clear its in-memory PG lineage. A load that is still
    /// running ends first.
    pub(crate) async fn close_actor_for_maintenance_locked(
        &self,
        key: &(String, String),
    ) -> Result<(), SqlError> {
        self.wait_for_load_locked(key).await;
        let closed = self.close_actor(key).await;
        self.lineage.remove(key);
        closed
    }

    /// Publish cutover state locally and open the gate after step 5 commits.
    pub(crate) async fn open_gate_after_cutover(
        &self,
        space: &SpaceId,
        db_name: &str,
        cid: &str,
        anchor_seq: u64,
        bytes: u64,
        grant: crate::sql::store::mode::LeaseGrant,
    ) {
        let space_str = space.to_string();
        let key = (space_str.clone(), db_name.to_string());
        let db_ref = DbRef {
            space: &space_str,
            db_id: db_name,
        };
        self.suspect_working_copies.remove(&key);
        self.lineage.remove(&key);
        self.local.forget(&key);
        self.local.invalidate(&key);
        self.local.set_published(&key, cid, anchor_seq);
        if let Some(sizes) = &self.sql_sizes {
            sizes.update("sql", &space_str, db_name, bytes).await;
        }
        if let Some(gate) = &self.store_gate {
            gate.invalidate(&db_ref);
            gate.record_lease(&key, grant);
        }
    }

    /// Fence a working copy after boot verification failed on a post-step-5
    /// `store_master` database.
    pub(crate) fn mark_working_copy_fenced(
        &self,
        space: &str,
        db_name: &str,
        epoch: i64,
        reason: &str,
    ) {
        let key = (space.to_string(), db_name.to_string());
        self.suspect_working_copies.insert(key, reason.to_string());
        if let Some(gate) = &self.store_gate {
            let db_ref = DbRef {
                space,
                db_id: db_name,
            };
            gate.invalidate(&db_ref);
            gate.fence_epoch(&db_ref, epoch);
        }
    }

    /// Discard local store-master working copy + seq state after copy-back commits.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn finish_copy_back_cleanup_locked(
        &self,
        maintenance: &Maintenance,
        space: &SpaceId,
        db_name: &str,
        new_revision: i64,
        checkpoint_cid: &str,
        bytes: u64,
        notify_shadow: bool,
    ) -> Result<(), SqlError> {
        let space_str = space.to_string();
        let key = (space_str.clone(), db_name.to_string());
        self.close_actor_for_maintenance_locked(&key).await?;
        let (main, _) = self.local_paths(space, db_name);
        maintenance.remove_working_copy(&main).await?;
        self.suspect_working_copies.remove(&key);
        self.pending_actor_rotations.remove(&key);
        self.local.forget(&key);
        if let Some(sizes) = &self.sql_sizes {
            sizes.update("sql", &space_str, db_name, bytes).await;
        }
        if let Some(gate) = &self.store_gate {
            let db_ref = DbRef {
                space: &space_str,
                db_id: db_name,
            };
            gate.invalidate(&db_ref);
        }
        if notify_shadow {
            self.notify_shadow(space, db_name, new_revision, checkpoint_cid);
        }
        Ok(())
    }

    /// The per-database operation lock, for the local-file source. The source
    /// holds it while it reads the files and drops it before any store call.
    pub(crate) async fn lock_local(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<OwnedMutexGuard<()>, SqlError> {
        self.acquire_operation(space, db_name).await
    }

    /// The operation lock for maintenance of the database's files.
    pub(crate) async fn lock_for_maintenance(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<Maintenance, SqlError> {
        Ok(Maintenance {
            operation: Arc::new(self.acquire_operation(space, db_name).await?),
            #[cfg(test)]
            seam: Arc::clone(&self.maintenance_seam),
        })
    }

    /// Stop the actor of `db_name`, if any, so a test can put its files back
    /// the way a restart would find them.
    #[cfg(test)]
    pub(crate) async fn stop_actor(&self, space: &SpaceId, db_name: &str) {
        let key = (space.to_string(), db_name.to_string());
        let handle = self.databases.remove(&key).map(|(_, handle)| handle);
        if let Some(handle) = handle {
            handle.shutdown().await.unwrap();
        }
    }

    /// Close a store-master actor under its operation lock after losing lease
    /// ownership or exceeding the safety margin (`design §7`).
    pub async fn close_store_master_actor(&self, space: &str, db_name: &str) {
        let key = (space.to_string(), db_name.to_string());
        let lock = self.operation_lock_by_key(key.clone()).await;
        let _guard = lock.lock().await;
        self.close_store_master_actor_locked(&key).await;
    }

    async fn close_store_master_actor_locked(&self, key: &(String, String)) {
        if self.databases.get(key).is_some_and(|h| h.is_store_master()) {
            let _ = self.close_actor(key).await;
        }
    }

    /// Whether `db_name` is currently fenced because a local `CommitFailed`
    /// left its working copy suspect pending an explicit integrity check.
    pub fn is_suspect_working_copy(&self, space: &SpaceId, db_name: &str) -> bool {
        self.suspect_working_copies
            .contains_key(&(space.to_string(), db_name.to_string()))
    }

    /// Close, reopen on a fresh SQLite handle, and verify a suspect working copy
    /// via `validate_working_copy` + optional `manifest_frontier_seq` +
    /// `PRAGMA quick_check` (design §5.2). Never modifies or deletes files.
    pub async fn verify_suspect_working_copy(
        &self,
        space: &SpaceId,
        db_name: &str,
        manifest_frontier_seq: Option<i64>,
    ) -> Result<u64, SqlError> {
        self.ensure_not_store_hydrating(space, db_name)?;
        let maintenance = self.lock_for_maintenance(space, db_name).await?;
        let key = (space.to_string(), db_name.to_string());
        let _ = self.close_actor(&key).await;
        let (main, _) = self.local_paths(space, db_name);
        let verified = maintenance
            .run(move || -> Result<u64, SqlError> {
                let seq = validate_working_copy(&main)?;
                let seq_i64 = i64::try_from(seq).map_err(|_| SqlError::Unavailable)?;
                if let Some(frontier) = manifest_frontier_seq {
                    if seq_i64 < frontier {
                        return Err(SqlError::Unavailable);
                    }
                }
                let _opening = open_files::opening();
                let conn = open_store_master_connection(&StorageMode::File(main))
                    .map_err(|_| SqlError::Unavailable)?;
                let mut stmt = conn
                    .prepare("PRAGMA quick_check")
                    .map_err(|_| SqlError::Unavailable)?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(|_| SqlError::Unavailable)?
                    .collect::<Result<Vec<String>, _>>()
                    .map_err(|_| SqlError::Unavailable)?;
                if rows.len() != 1 || rows[0] != "ok" {
                    return Err(SqlError::Unavailable);
                }
                Ok(seq)
            })
            .await
            .map_err(|error| SqlError::Internal(error.to_string()))?;
        drop(maintenance);
        match verified {
            Ok(seq) => {
                self.suspect_working_copies.remove(&key);
                self.local.invalidate(&key);
                Ok(seq)
            }
            Err(error) => {
                tracing::info!(%error, "suspect store-master working copy failed verification");
                Err(error)
            }
        }
    }

    /// Store-master writes must never outgrow the active Postgres copy-back
    /// limit (`64 MiB` pilot cap unless `chunked_checkpoints` is configured with
    /// an explicit capacity, `design §§8, 12, 13.3(a)`), respecting any tighter
    /// non-zero node durability cap.
    fn store_master_durability(&self, space: &SpaceId, db_name: &str) -> DurabilityPolicy {
        let mut policy = self.durability.clone();
        let copy_cap = effective_copy_back_cap(
            &*self.artifact_repository,
            "sql",
            &space.to_string(),
            db_name,
        );
        policy.max_database_bytes = if policy.max_database_bytes > 0 {
            policy.max_database_bytes.min(copy_cap)
        } else {
            copy_cap
        };
        policy
    }

    /// The actor of a store-master working copy, started on the existing
    /// local file. Never creates, hydrates or seeds the file. The caller
    /// holds the operation lock.
    pub(crate) async fn local_handle(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<DatabaseHandle, SqlError> {
        self.ensure_not_store_hydrating(space, db_name)?;
        let key = (space.to_string(), db_name.to_string());
        if self.suspect_working_copies.contains_key(&key) {
            return Err(SqlError::Unavailable);
        }
        let (main, _) = self.local_paths(space, db_name);
        if let Some(handle) = self.databases.get(&key).map(|h| h.clone()) {
            if !handle.is_store_master() {
                // An actor opened while Postgres was master. Its files stay; it
                // is replaced by one that does not checkpoint on close. Its own
                // close does checkpoint, folding the WAL into the main file with
                // no seq bump: the settle below makes the next store-master seq
                // account for that change and keeps folded WAL bytes in the
                // backlog accounting until a publish at or past the rotation lands.
                let pre_rotation_cid = self.current_cid(&key, space, db_name).await;
                let main_for_wal = main.clone();
                let pre_shutdown_wal_bytes = tokio::task::spawn_blocking(move || {
                    committed_wal_bytes(&main_for_wal).unwrap_or(0)
                })
                .await
                .unwrap_or(0);
                let closed = self.close_actor(&key).await;
                self.lineage.remove(&key);
                closed?;
                self.pending_actor_rotations
                    .entry(key.clone())
                    .and_modify(|entry| {
                        entry.1 = entry.1.saturating_add(pre_shutdown_wal_bytes);
                    })
                    .or_insert((pre_rotation_cid, pre_shutdown_wal_bytes));
            } else if !self.pending_actor_rotations.contains_key(&key) {
                return Ok(handle);
            }
        }
        // The counter must be there: a file without it was never cut over.
        tokio::task::spawn_blocking(move || validate_working_copy(&main))
            .await
            .map_err(|error| SqlError::Internal(error.to_string()))??;
        let policy = self.store_master_durability(space, db_name);
        let handle = self
            .databases
            .entry(key.clone())
            .or_insert_with(|| {
                spawn_store_master_actor(
                    space.to_string(),
                    db_name.to_string(),
                    self.base_path.clone(),
                    self.databases.clone(),
                    policy,
                )
            })
            .clone();
        if let Some((pre_rotation_cid, pre_shutdown_wal_bytes)) =
            self.pending_actor_rotations.get(&key).map(|e| e.clone())
        {
            // The previous actor's close changed the main file at an
            // unchanged seq, which the uploader would read as a foreign write
            // (cid_conflict). A rotation bumps the seq and truncates the WAL
            // in one step, so the file and the counter move together. Track
            // `.seq` across failures so folded WAL backlog accounting is never
            // lost even if `rotate()` errs mid-step.
            let before_seq = handle.local_state().await.map_or(0, |s| s.seq);
            let extra_wal_bytes = handle.local_state().await.map_or(0, |s| s.wal_bytes);
            self.local.invalidate(&key);
            match handle.rotate().await {
                Ok(()) => {
                    self.pending_actor_rotations.remove(&key);
                    self.local.invalidate(&key);
                    let after = handle.local_state().await?;
                    self.local.record_local_rotation(
                        &key,
                        pre_rotation_cid.as_deref(),
                        pre_shutdown_wal_bytes.saturating_add(extra_wal_bytes),
                        after.seq,
                        Instant::now(),
                    );
                }
                Err(err) => {
                    if let Ok(after) = handle.local_state().await {
                        if after.seq > before_seq {
                            self.pending_actor_rotations.remove(&key);
                            self.local.invalidate(&key);
                            self.local.record_local_rotation(
                                &key,
                                pre_rotation_cid.as_deref(),
                                pre_shutdown_wal_bytes.saturating_add(extra_wal_bytes),
                                after.seq,
                                Instant::now(),
                            );
                        }
                    }
                    return Err(err);
                }
            }
        }
        Ok(handle)
    }

    /// An execute on a store-master working copy, under the operation lock.
    /// No Postgres: no hydration, no checkpoint back-off, no durable save.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_store_master(
        &self,
        space: &SpaceId,
        db_name: &str,
        request: SqlRequest,
        caveats: Option<SqlCaveats>,
        authority: SqlAuthority,
        growth: GrowthPolicy,
        write_lease: StoreMasterWriteLease,
    ) -> Result<SqlExecutionResult, SqlError> {
        self.check_store_master_purge_fence(space).await?;
        let key = (space.to_string(), db_name.to_string());
        if self.suspect_working_copies.contains_key(&key) {
            return Err(SqlError::Unavailable);
        }
        if request.may_mutate(caveats.as_ref()) {
            if !matches!(
                write_lease,
                StoreMasterWriteLease::ValidUntil(_) | StoreMasterWriteLease::Unconstrained
            ) {
                return Err(SqlError::Unavailable);
            }
            if self.store_master_writes_paused() {
                super::log_busy(SqlBusyStage::StoreBacklog, Duration::ZERO, Duration::ZERO);
                super::note_busy("artifact_transfer", Some((space, db_name)));
                return Err(SqlError::Busy(SqlBusyStage::StoreBacklog));
            }
            if let Some(deadline) = self.store_outage_deadline {
                if self.local.store_outage_exceeded(Instant::now(), deadline) {
                    super::log_busy(SqlBusyStage::StoreBacklog, deadline, deadline);
                    super::note_busy("artifact_transfer", Some((space, db_name)));
                    return Err(SqlError::Busy(SqlBusyStage::StoreBacklog));
                }
            }
            if let Some((max_age, max_bytes)) = self.store_backlog_bounds {
                if self
                    .local
                    .backlog_exceeded(&key, Instant::now(), max_age, max_bytes)
                {
                    super::log_busy(SqlBusyStage::StoreBacklog, max_age, max_age);
                    super::note_busy("artifact_transfer", Some((space, db_name)));
                    return Err(SqlError::Busy(SqlBusyStage::StoreBacklog));
                }
            }
        }
        let _reservation = ReservationGuard::new(
            self.durability.budget.clone(),
            format!("{}/{}", key.0, key.1),
        );
        let authority = authority.with_store_master_write_lease(write_lease);
        let sets_pragma = request.has_mutating_pragma(caveats.as_ref());
        let mut handle = self.local_handle(space, db_name).await?;
        begin_write()?;
        let outcome = match handle
            .execute_authorized(request.clone(), caveats.clone(), authority.clone(), growth)
            .await
        {
            Err(SqlError::Internal(msg)) if msg.contains("Database actor not available") => {
                tracing::warn!("Dead SQL actor detected, respawning");
                self.databases.remove(&key);
                handle = self.local_handle(space, db_name).await?;
                handle
                    .execute_authorized(request, caveats, authority, growth)
                    .await
            }
            other => other,
        };
        if matches!(outcome, Err(SqlError::CommitFailed)) {
            // Design §5.1 / §5.2: never discard or touch the working copy after
            // CommitFailed; close the handle, mark the working copy suspect
            // pending close+reopen+quick_check, and answer OutcomeUnknown.
            let _ = self.close_actor(&key).await;
            self.suspect_working_copies
                .insert(key, "commit_failed".to_string());
            request_telemetry::note_outcome_unknown(
                Service::Sql,
                request_telemetry::db_hash("sql", space, db_name),
            );
            return Err(SqlError::OutcomeUnknown);
        }
        if matches!(outcome, Err(SqlError::OutcomeUnknown)) {
            // Post-commit lease safety margin elapsed during fsync: SQLite did
            // not fail COMMIT so the working copy is intact, yet we must not
            // report success cleanly (`design §7`).
            self.after_local_commit(space, db_name, &handle, false)
                .await;
            request_telemetry::note_outcome_unknown(
                Service::Sql,
                request_telemetry::db_hash("sql", space, db_name),
            );
            return Err(SqlError::OutcomeUnknown);
        }
        // A write refused for the WAL bound moved the counter (the actor
        // rotated to clear the bound): the uploader is told, like after a
        // commit, or it would keep a stale view of a database it has not
        // been asked about. The actor has already tried to rotate, so no
        // backstop here: a second rotation would move the counter twice for
        // one refusal. The WAL bytes that rotation folded into the main file
        // are recorded like the backstop's, so they stay in the backlog until
        // a publish covers them.
        if matches!(outcome, Err(SqlError::DiskHeadroom)) {
            if let Some(folded) = handle.take_refusal_rotation() {
                self.record_refusal_rotation(&key, &handle, folded).await;
            }
            self.after_local_commit(space, db_name, &handle, false)
                .await;
        }
        let result = outcome?;
        // A PRAGMA that sets a header value reports no write targets yet
        // moves the counter and the file like any other commit.
        if !result.write_targets.is_empty() || sets_pragma {
            self.after_local_commit(space, db_name, &handle, true).await;
        }
        Ok(result)
    }

    /// Record a rotation the actor ran after refusing a write for the WAL
    /// bound: `folded` committed WAL bytes moved into the main file.
    async fn record_refusal_rotation(
        &self,
        key: &(String, String),
        handle: &DatabaseHandle,
        folded: u64,
    ) {
        let pre_rotation_cid = self.local.cached_cid(key);
        self.local.invalidate(key);
        match handle.local_state().await {
            Ok(after) => self.local.record_local_rotation(
                key,
                pre_rotation_cid.as_deref(),
                folded,
                after.seq,
                Instant::now(),
            ),
            Err(error) => {
                tracing::info!(%error, "store-master refusal rotation: local state unreadable");
            }
        }
    }

    /// Tell the uploader a write committed (or moved the counter). Never
    /// fails the request: the write is durable locally, and a missed notice
    /// is found again by the uploader's recovery scan. `backstop` is false
    /// for a refused write, whose actor has rotated already.
    async fn after_local_commit(
        &self,
        space: &SpaceId,
        db_name: &str,
        handle: &DatabaseHandle,
        backstop: bool,
    ) {
        let mut state = match handle.local_state().await {
            Ok(state) => state,
            Err(error) => {
                tracing::info!(%error, "store-master commit: local state unreadable");
                return;
            }
        };
        // The backstop for a database the uploader does not serve (not
        // allowlisted, over the cap): fold the WAL in and truncate it here,
        // under the operation lock this request still holds, before it grows
        // to the write refusal.
        if backstop && state.wal_bytes >= WAL_BACKSTOP_BYTES {
            let key = (space.to_string(), db_name.to_string());
            let pre_rotation_cid = self.current_cid(&key, space, db_name).await;
            let pre_rotation_wal_bytes = state.wal_bytes;
            match handle.rotate().await {
                Ok(()) => {
                    self.local.invalidate(&key);
                    match handle.local_state().await {
                        Ok(after) => {
                            self.local.record_local_rotation(
                                &key,
                                pre_rotation_cid.as_deref(),
                                pre_rotation_wal_bytes,
                                after.seq,
                                Instant::now(),
                            );
                            state = after;
                        }
                        Err(error) => {
                            tracing::info!(%error, "store-master backstop: local state unreadable");
                            return;
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "store-master backstop rotation failed");
                }
            }
        }
        let key = (space.to_string(), db_name.to_string());
        let Some(cid) = self.current_cid(&key, space, db_name).await else {
            tracing::info!("store-master commit: checkpoint hash unreadable");
            return;
        };
        let Ok(seq) = i64::try_from(state.seq) else {
            return;
        };
        let ahead_bytes = self.local.record_local_commit(
            &key,
            state.seq,
            &cid,
            state.wal_bytes,
            state.main_bytes,
            Instant::now(),
        );
        if let Some(sizes) = &self.sql_sizes {
            sizes
                .update(
                    "sql",
                    &key.0,
                    &key.1,
                    state.main_bytes.saturating_add(state.wal_bytes),
                )
                .await;
        }
        self.shadow.notify_local(LocalNotice {
            space: key.0,
            db_id: key.1,
            seq,
            cid,
            ahead_bytes,
        });
    }

    /// The checkpoint hash of the working copy's main file, `None` when it
    /// cannot be read.
    async fn current_cid(
        &self,
        key: &(String, String),
        space: &SpaceId,
        db_name: &str,
    ) -> Option<String> {
        let (main, _) = self.local_paths(space, db_name);
        let files = self.local.clone();
        let hash_key = key.clone();
        match tokio::task::spawn_blocking(move || files.checkpoint_cid(&hash_key, &main)).await {
            Ok(Ok(cid)) => Some(cid),
            _ => None,
        }
    }

    /// Explicitly recover a `store_master` or `owner_lost` database from its
    /// published store frontier into its local working-copy directory
    /// (`TC-1491 P4.3`, `docs/sql-store-master-design.md` §5.2, §5.3, §7).
    ///
    /// Never runs automatically on request paths. Coordinates single-flight via
    /// the hydration registry (returning `SqlError::Busy(SqlBusyStage::Hydration)`
    /// to concurrent callers), enforces [`HydrationConfig`] timeout and
    /// **NAMED PRECONDITION `SEED`** (`max(frozen_pg_revision, last_seq) + 1`),
    /// reclaims `owner_lost` (or renews same-owner lease), and logs privacy-safe
    /// frontier and loss-window metadata.
    pub async fn recover_from_store(
        &self,
        space: &SpaceId,
        db_name: &str,
        ctx: &StoreRecoveryContext,
    ) -> Result<RecoveryReport, SqlError> {
        let started = Instant::now();
        self.check_store_master_purge_fence(space).await?;
        let _flight = self.try_begin_store_hydration(space, db_name)?;

        let result = self
            .recover_from_store_locked(space, db_name, ctx, started)
            .await;
        if let Err(ref err) = result {
            let outcome = match err {
                SqlError::Busy(SqlBusyStage::Hydration) => StoreHydrationResult::TimedOut,
                _ => StoreHydrationResult::Failed,
            };
            self.store_hydration_metrics.store_hydration(
                outcome,
                0,
                started.elapsed().as_secs_f64(),
            );
        }
        result
    }

    async fn recover_from_store_locked(
        &self,
        space: &SpaceId,
        db_name: &str,
        ctx: &StoreRecoveryContext,
        started: Instant,
    ) -> Result<RecoveryReport, SqlError> {
        let space_str = space.to_string();
        let db_ref = DbRef {
            space: &space_str,
            db_id: db_name,
        };
        let db_hash =
            request_telemetry::db_hash("sql", space, db_name).unwrap_or_else(|| "0".repeat(64));

        let key = (space_str.clone(), db_name.to_owned());

        // 1. Short lock to close any actor and verify we do not overwrite an
        // intact working copy (or install beside an orphan `.db.seq`), then
        // drop the lock so concurrent requests hit single-flight `Hydration`
        // instead of blocking on `lock_wait`.
        let main_path = {
            let _guard = self.lock_local(space, db_name).await?;
            self.close_store_master_actor_locked(&key).await;
            let (main_path, _wal_path) = self.local_paths(space, db_name);
            if main_path.exists() {
                tracing::warn!(
                    db_hash = %db_hash,
                    "sql_store local source could not read a working copy"
                );
                return Err(SqlError::Internal(
                    "a local database file already sits at the store-master path".into(),
                ));
            }
            if seq_path(&main_path).exists() {
                tracing::warn!(
                    db_hash = %db_hash,
                    "sql_store local source could not read a working copy"
                );
                return Err(HydrateStoreError::OrphanSeqFile.into_sql_error());
            }
            if has_stray_sibling(&main_path).map_err(|e| SqlError::Internal(e.to_string()))? {
                tracing::warn!(
                    db_hash = %db_hash,
                    "sql_store local source could not read a working copy"
                );
                return Err(HydrateStoreError::StraySibling.into_sql_error());
            }
            main_path
        };

        // 2. Validate mode row + compute frozen Postgres revision before download.
        let initial_mode = read_mode(&ctx.control, &db_ref)
            .await
            .map_err(|_| SqlError::Unavailable)?
            .ok_or(SqlError::Unavailable)?;
        let reclaimed_from_owner_lost = match initial_mode.mode {
            StoreMode::OwnerLost => true,
            StoreMode::StoreMaster => {
                if initial_mode.owner_node.as_deref() != Some(ctx.node_id.as_str()) {
                    tracing::warn!(
                        db_hash = %db_hash,
                        "sql store mode unreadable; refusing the request"
                    );
                    return Err(SqlError::Unavailable);
                }
                false
            }
            StoreMode::PgMaster
            | StoreMode::Shadow
            | StoreMode::CuttingOver
            | StoreMode::CopyingBack => {
                return Err(SqlError::Unavailable);
            }
        };

        let pg_revision = match self
            .artifact_repository
            .load_meta("sql", &space_str, db_name)
            .await
        {
            Ok(Some(meta)) => Some(meta.revision),
            Ok(None) => None,
            Err(DatabaseArtifactError::SpaceDeleted) => return Err(SqlError::SpaceDeleted),
            // SEED needs the frozen Postgres revision; without a readable
            // artifact row it cannot be computed, so recovery refuses.
            Err(_) => {
                tracing::warn!(
                    db_hash = %db_hash,
                    "sql store mode unreadable; refusing the request"
                );
                return Err(SqlError::Unavailable);
            }
        };
        let frozen_pg_revision = [pg_revision, initial_mode.cutover_revision]
            .into_iter()
            .flatten()
            .max();
        let owner_lost_elapsed_secs = if reclaimed_from_owner_lost {
            elapsed_secs_since_rfc3339(&initial_mode.mode_changed_at)
        } else {
            None
        };
        let loss_window_kind = if reclaimed_from_owner_lost {
            "owner_lost_unbounded_after_frontier"
        } else {
            "same_owner_unbounded_after_frontier"
        };

        // 3. Stream, verify SHA-256 + integrity, and compute SEED outside lock.
        let config = ctx.hydration.unwrap_or(self.store_hydration_config);
        let prepared = match prepare_store_hydration(
            &ctx.control,
            &*ctx.store,
            &ctx.disk,
            &db_ref,
            frozen_pg_revision,
            config,
            ctx.encryption.as_deref(),
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(HydrateStoreError::TimedOut(bound)) => {
                tracing::warn!(
                    service = "sql",
                    error_class = "hydration_timeout",
                    bound_ms = bound.as_millis() as u64,
                    "Database hydration gave up loading its artifact"
                );
                return Err(SqlError::Busy(SqlBusyStage::Hydration));
            }
            Err(err) => {
                tracing::warn!(
                    db_hash = %db_hash,
                    error = %err,
                    "sql_store local source could not read a working copy"
                );
                return Err(err.into_sql_error());
            }
        };

        let frontier_cid = prepared.base_checkpoint_cid().to_owned();
        let expected_seed = compute_seed_seq(frozen_pg_revision, prepared.frontier_seq())
            .map_err(HydrateStoreError::into_sql_error)?;
        debug_assert_eq!(expected_seed, prepared.seed_seq());

        // 4. Re-lock, then confirm nothing moved while the download ran: the
        // purge fence, the time budget, the mode row (mode, epoch, owner and
        // cutover revision exactly as read in step 2), the manifest frontier
        // the staged copy was restored from, and an empty target. Only then
        // take the lease at the step-2 epoch, and only with the lease held
        // place the files, so a lost race or a control-DB error leaves
        // nothing on disk.
        let _guard = self.lock_local(space, db_name).await?;
        self.check_store_master_purge_fence(space).await?;
        self.close_store_master_actor_locked(&key).await;

        let remaining = config.timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            tracing::warn!(
                service = "sql",
                error_class = "hydration_timeout",
                bound_ms = config.timeout.as_millis() as u64,
                "Database hydration gave up loading its artifact"
            );
            return Err(SqlError::Busy(SqlBusyStage::Hydration));
        }

        let current_mode = read_mode(&ctx.control, &db_ref)
            .await
            .map_err(|_| SqlError::Unavailable)?
            .ok_or(SqlError::Unavailable)?;
        if current_mode.mode != initial_mode.mode
            || current_mode.epoch != initial_mode.epoch
            || current_mode.owner_node != initial_mode.owner_node
            || current_mode.cutover_revision != initial_mode.cutover_revision
        {
            tracing::warn!(
                db_hash = %db_hash,
                "sql store mode unreadable; refusing the request"
            );
            return Err(SqlError::Unavailable);
        }

        let current_frontier = DbSqlManifest::new(ctx.control.clone())
            .current(&db_ref)
            .await
            .map_err(|_| SqlError::Unavailable)?;
        if current_frontier.as_ref() != Some(prepared.frontier()) {
            tracing::warn!(
                db_hash = %db_hash,
                "sql store mode unreadable; refusing the request"
            );
            return Err(SqlError::Unavailable);
        }

        if let Err(err) = ensure_target_absent(&main_path, None) {
            tracing::warn!(
                db_hash = %db_hash,
                error = %err,
                "sql_store local source could not read a working copy"
            );
            return Err(err.into_sql_error());
        }

        #[cfg(test)]
        {
            let pause = self.recovery_before_lease.lock().unwrap().clone();
            if let Some((reached, resume)) = pause {
                reached.notify_one();
                resume.notified().await;
            }
        }

        let grant = if reclaimed_from_owner_lost {
            reclaim_owner_lost(
                &ctx.control,
                &db_ref,
                initial_mode.epoch,
                &ctx.node_id,
                ReclaimSource::StoreFrontier,
                ctx.lease_ttl,
                ctx.lease_safety_margin,
            )
            .await
        } else {
            acquire_or_renew_lease(
                &ctx.control,
                &db_ref,
                &ctx.node_id,
                initial_mode.epoch,
                ctx.lease_ttl,
                ctx.lease_safety_margin,
            )
            .await
        }
        .map_err(|e| {
            tracing::warn!(
                db_hash = %db_hash,
                error = %e,
                "sql store mode unreadable; refusing the request"
            );
            SqlError::Unavailable
        })?;

        // The lease is ours from here. If the install fails, the database is
        // store-master on this node with no working copy: requests are refused
        // until a retried recovery installs one, and the cached gate entry is
        // dropped so nothing serves from the old decision.
        let installed = match prepared.install(&main_path).await {
            Ok(installed) => installed,
            Err(err) => {
                if let Some(gate) = &self.store_gate {
                    gate.invalidate(&db_ref);
                }
                tracing::warn!(
                    db_hash = %db_hash,
                    error = %err,
                    "sql_store local source could not read a working copy"
                );
                return Err(err.into_sql_error());
            }
        };

        self.suspect_working_copies.remove(&key);
        // The working copy is new: nothing remembered about the old one (its
        // hash, WAL marks, pending commits or lineage) applies to it.
        self.lineage.remove(&key);
        self.local.forget(&key);
        self.local.invalidate(&key);
        self.local
            .set_published(&key, &frontier_cid, installed.frontier_seq);
        if let Some(sizes) = &self.sql_sizes {
            sizes
                .update("sql", &space_str, db_name, installed.bytes)
                .await;
        }
        if let Some(gate) = &self.store_gate {
            gate.invalidate(&db_ref);
            gate.record_lease(&key, grant.clone());
        }

        self.store_hydration_metrics.store_hydration(
            StoreHydrationResult::Ok,
            installed.bytes,
            started.elapsed().as_secs_f64(),
        );

        // Principle #7 / design §11: emit only hash, seqs, epoch, byte counts, and loss-window kind.
        tracing::info!(
            event = "sql_store_recovered_from_store",
            db_hash = %db_hash,
            frontier_seq = installed.frontier_seq,
            base_seq = installed.base_seq,
            seed_seq = installed.seed_seq,
            final_seq = installed.final_seq,
            epoch = grant.epoch,
            bytes = installed.bytes,
            segments_verified = installed.segments_verified,
            wal_frames_replayed = installed.wal_frames_replayed,
            reclaimed_from_owner_lost,
            loss_window_kind,
            owner_lost_elapsed_secs,
            "sql_store recovered from object store"
        );

        Ok(RecoveryReport {
            frontier_seq: installed.frontier_seq,
            base_seq: installed.base_seq,
            seed_seq: installed.seed_seq,
            final_seq: installed.final_seq,
            frozen_pg_revision,
            epoch: grant.epoch,
            bytes: installed.bytes,
            sha256: installed.sha256,
            segments_verified: installed.segments_verified,
            wal_frames_replayed: installed.wal_frames_replayed,
            reclaimed_from_owner_lost,
            loss_window_kind,
            owner_lost_elapsed_secs,
        })
    }
}

fn elapsed_secs_since_rfc3339(ts: &str) -> Option<u64> {
    let parsed =
        time::OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339).ok()?;
    let elapsed = time::OffsetDateTime::now_utc() - parsed;
    u64::try_from(elapsed.whole_seconds().max(0)).ok()
}

#[cfg(test)]
mod tests;
