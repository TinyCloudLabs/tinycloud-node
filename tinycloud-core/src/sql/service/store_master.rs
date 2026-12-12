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

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use tinycloud_auth::resource::SpaceId;
use tokio::sync::OwnedMutexGuard;

use super::{begin_write, sql_wal_path, ReservationGuard, SqlService};
use crate::failure_diagnostic::Service;
use crate::request_telemetry;
use crate::sql::database::{spawn_store_master_actor, DatabaseHandle, GrowthPolicy};
use crate::sql::storage::{open_store_master_connection, StorageMode};
use crate::sql::store::key::DbRef;
use crate::sql::store::local::{
    validate_working_copy, LocalFiles, ModeAccess, StoreMasterGate, WAL_BACKSTOP_BYTES,
};
use crate::sql::store::shadow::LocalNotice;
use crate::sql::types::{SqlBusyStage, SqlError, SqlExecutionResult, SqlRequest};
use crate::sql::{
    authority::{SqlAuthority, StoreMasterWriteLease},
    caveats::SqlCaveats,
};

impl SqlService {
    /// Tell the service which databases are store-master (TC-1491 P4.2a).
    /// Not called by the node runtime yet: cutover (P4.4) wires it.
    pub fn with_store_master_gate(mut self, gate: Arc<dyn StoreMasterGate>) -> Self {
        self.store_gate = Some(gate);
        self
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
                let key = (space_text, db_name.to_string());
                if let Some((_, stale)) = self.databases.remove(&key) {
                    let _ = stale.shutdown().await;
                }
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

    pub(super) async fn check_store_master_purge_fence(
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

    /// The per-database operation lock, for the local-file source. The source
    /// holds it while it reads the files and drops it before any store call.
    pub(crate) async fn lock_local(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<OwnedMutexGuard<()>, SqlError> {
        self.acquire_operation(space, db_name).await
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
        if let Some((_, handle)) = self.databases.remove_if(&key, |_, h| h.is_store_master()) {
            let _ = handle.shutdown().await;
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
        let guard = self.acquire_operation(space, db_name).await?;
        let key = (space.to_string(), db_name.to_string());
        if let Some((_, handle)) = self.databases.remove(&key) {
            let _ = handle.shutdown().await;
        }
        let (main, _) = self.local_paths(space, db_name);
        let verified = tokio::task::spawn_blocking(move || -> Result<u64, SqlError> {
            let seq = validate_working_copy(&main)?;
            let seq_i64 = i64::try_from(seq).map_err(|_| SqlError::Unavailable)?;
            if let Some(frontier) = manifest_frontier_seq {
                if seq_i64 < frontier {
                    return Err(SqlError::Unavailable);
                }
            }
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
        drop(guard);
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

    /// The actor of a store-master working copy, started on the existing
    /// local file. Never creates, hydrates or seeds the file. The caller
    /// holds the operation lock.
    pub(crate) async fn local_handle(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<DatabaseHandle, SqlError> {
        let key = (space.to_string(), db_name.to_string());
        if self.suspect_working_copies.contains_key(&key) {
            return Err(SqlError::Unavailable);
        }
        let mut replaced = false;
        if let Some(handle) = self.databases.get(&key).map(|h| h.clone()) {
            if handle.is_store_master() {
                return Ok(handle);
            }
            // An actor opened while Postgres was master. Its files stay; it
            // is replaced by one that does not checkpoint on close. Its own
            // close does checkpoint, folding the WAL into the main file with
            // no seq bump: the settle below makes the next store-master seq
            // account for that change.
            self.databases.remove(&key);
            self.lineage.remove(&key);
            handle.shutdown().await?;
            replaced = true;
        }
        let (main, _) = self.local_paths(space, db_name);
        // The counter must be there: a file without it was never cut over.
        tokio::task::spawn_blocking(move || validate_working_copy(&main))
            .await
            .map_err(|error| SqlError::Internal(error.to_string()))??;
        let handle = self
            .databases
            .entry(key.clone())
            .or_insert_with(|| {
                spawn_store_master_actor(
                    space.to_string(),
                    db_name.to_string(),
                    self.base_path.clone(),
                    self.databases.clone(),
                    self.durability.clone(),
                )
            })
            .clone();
        if replaced {
            // The previous actor's close changed the main file at an
            // unchanged seq, which the uploader would read as a foreign write
            // (cid_conflict). A rotation bumps the seq and truncates the WAL
            // in one step, so the file and the counter move together. If it
            // fails the request fails; the next write's bump gives the file a
            // new seq anyway, so this self-heals, loudly, rather than
            // publishing a wrong lineage.
            self.local.invalidate(&key);
            handle.rotate().await?;
            self.local.invalidate(&key);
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
            if let Some((_, stale)) = self.databases.remove(&key) {
                let _ = stale.shutdown().await;
            }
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
}

#[cfg(test)]
mod tests;
