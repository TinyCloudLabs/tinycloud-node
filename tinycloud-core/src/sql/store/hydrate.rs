//! Store-master working-copy hydration and Postgres cutover materialization
//! (`TC-1491 P4.3`, `docs/sql-store-master-design.md` sections 5.2, 5.3, 5.5, 9).
//!
//! Responsibilities:
//! - Stream a database's published frontier (base snapshot + cumulative/delta
//!   WAL segments) through [`restore::stream_frontier_to_scratch`] under a
//!   [`DiskBudget`] reservation, verifying SHA-256 on every object and
//!   running header checks, `wal_checkpoint(TRUNCATE)`, and
//!   `PRAGMA integrity_check`.
//! - Compute and enforce **NAMED PRECONDITION `SEED`**:
//!   `SEED = max(frozen_pg_revision, manifest_last_seq) + 1`, refusing stale
//!   `<db>.db.seq` counters fail-closed via [`local::validate_working_copy`].
//! - Install `<db>.db` and `<db>.db.seq` atomically (`fsync` main file,
//!   [`local::init_working_copy`], `fsync` directory), never leaving a main
//!   file without its seq file and never overwriting an intact working copy.
//! - Materialize a Postgres artifact (`< 10 MiB` inline `database-blob` or
//!   `>= 10 MiB` chunked/WAL) into an initialized working copy at `SEED`.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sea_orm::DatabaseConnection;

use super::key::DbRef;
use super::local::{
    init_working_copy, is_seq_already_exists_error, read_seq, seq_path, validate_working_copy,
};
use super::object::{private_file_options, SqlObjectStore};
use super::shadow::budget::DiskBudget;
use super::shadow::restore::{
    materialise, stream_frontier_to_scratch, MaterialisedFrontier, RestoreFrontierError,
};
use crate::at_rest::DataKeyProvider;
use crate::database_artifacts::{
    read_artifact, CacheFileSink, DatabaseArtifactError, DatabaseArtifactRepository,
};
use crate::sql::durability::{create_dir_all_durable, is_present, sync_dir};
use crate::sql::types::{SqlBusyStage, SqlError};

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const SQLITE_WAL_MAGIC: [&[u8]; 2] = [&[0x37, 0x7f, 0x06, 0x82], &[0x37, 0x7f, 0x06, 0x83]];
const COPY_BUF_BYTES: usize = 64 * 1024;

/// Default timeout covering store-master frontier hydration (`design §9`).
pub const DEFAULT_STORE_HYDRATION_TIMEOUT: Duration = Duration::from_secs(600);
/// Minimum configurable store hydration timeout.
pub const MIN_STORE_HYDRATION_TIMEOUT: Duration = Duration::from_millis(50);
/// Maximum configurable store hydration timeout.
pub const MAX_STORE_HYDRATION_TIMEOUT: Duration = Duration::from_secs(3_600);

/// Bounded configuration for store-master hydration and artifact materialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HydrationConfig {
    pub timeout: Duration,
}

impl Default for HydrationConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_STORE_HYDRATION_TIMEOUT,
        }
    }
}

impl HydrationConfig {
    /// Construct a validated [`HydrationConfig`], rejecting zero or out-of-range
    /// timeouts.
    pub fn new(timeout: Duration) -> Result<Self, HydrateStoreError> {
        if timeout < MIN_STORE_HYDRATION_TIMEOUT || timeout > MAX_STORE_HYDRATION_TIMEOUT {
            return Err(HydrateStoreError::InvalidConfig(format!(
                "hydration timeout {:?} must be within {:?}..={:?}",
                timeout, MIN_STORE_HYDRATION_TIMEOUT, MAX_STORE_HYDRATION_TIMEOUT
            )));
        }
        Ok(Self { timeout })
    }

    /// Construct a [`HydrationConfig`] clamped cleanly within supported bounds.
    pub fn bounded(timeout: Duration) -> Self {
        Self {
            timeout: timeout.clamp(MIN_STORE_HYDRATION_TIMEOUT, MAX_STORE_HYDRATION_TIMEOUT),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HydrateStoreError {
    #[error("invalid hydration configuration: {0}")]
    InvalidConfig(String),
    #[error("no published frontier: {0}")]
    NoFrontier(String),
    #[error("disk budget exhausted: {0}")]
    DiskBudget(String),
    #[error("store frontier unreadable: {0}")]
    Unreadable(String),
    #[error("an intact or existing working copy already sits at the target path")]
    WorkingCopyExists,
    #[error("a store-master seq file exists without a valid working copy")]
    OrphanSeqFile,
    #[error("a -wal, -shm or -journal file sits next to the missing working copy")]
    StraySibling,
    #[error(
        "stale store-master seq counter {existing} is below required SEED {required}; failing closed"
    )]
    StaleSeed { existing: u64, required: u64 },
    #[error("store hydration timed out after {0:?}")]
    TimedOut(Duration),
    #[error("postgres artifact error: {0}")]
    DatabaseArtifact(String),
    #[error("postgres artifact revision {actual} does not match expected {expected}")]
    ArtifactRevisionMismatch { expected: i64, actual: i64 },
    #[error("working-copy IO failed: {0}")]
    Io(String),
    #[error("working-copy validation failed: {0}")]
    Sql(SqlError),
}

impl HydrateStoreError {
    pub fn into_sql_error(self) -> SqlError {
        match self {
            Self::TimedOut(_) => SqlError::Busy(SqlBusyStage::Hydration),
            Self::Sql(err) => err,
            other => SqlError::Internal(other.to_string()),
        }
    }
}

impl From<RestoreFrontierError> for HydrateStoreError {
    fn from(err: RestoreFrontierError) -> Self {
        match err {
            RestoreFrontierError::NoFrontier(msg) => Self::NoFrontier(msg),
            RestoreFrontierError::DiskBudget(msg) => Self::DiskBudget(msg),
            RestoreFrontierError::Unreadable(msg) => Self::Unreadable(msg),
        }
    }
}

/// Summary returned after [`hydrate_from_store`] installs `<db>.db` and `<db>.db.seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydrateFromStoreReport {
    pub frontier_seq: u64,
    pub base_seq: u64,
    pub seed_seq: u64,
    pub final_seq: u64,
    pub bytes: u64,
    pub sha256: [u8; 32],
    pub base_checkpoint_cid: String,
    pub segments_verified: u64,
    pub wal_frames_replayed: u64,
    pub elapsed: Duration,
}

/// Summary returned after [`materialize_pg_artifact_to_working_copy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedPgReport {
    pub pg_revision: i64,
    pub manifest_last_seq: u64,
    pub seed_seq: u64,
    pub final_seq: u64,
    pub bytes: u64,
    pub checkpoint_content_hash: String,
    pub storage_mode: String,
    pub had_wal_delta: bool,
}

/// Compute **NAMED PRECONDITION `SEED`** (`design §5.3`):
/// `SEED = max(frozen_pg_revision, manifest_last_seq) + 1`.
pub fn compute_seed_seq(
    frozen_pg_revision: Option<i64>,
    manifest_last_seq: u64,
) -> Result<u64, HydrateStoreError> {
    let pg_rev = match frozen_pg_revision {
        None => 0u64,
        Some(rev) => u64::try_from(rev).map_err(|_| {
            HydrateStoreError::Unreadable(format!(
                "frozen postgres revision {rev} is negative and cannot form SEED"
            ))
        })?,
    };
    pg_rev
        .max(manifest_last_seq)
        .checked_add(1)
        .ok_or_else(|| HydrateStoreError::Unreadable("SEED sequence counter overflowed u64".into()))
}

/// Initialize `<db>.db.seq` at `seed_seq` or fail closed when a pre-existing seq
/// counter sits below `seed_seq` (`design §5.3`).
///
/// Calls [`init_working_copy`]; if the `.seq` file already exists, calls
/// [`validate_working_copy`] and accepts ONLY when `counter >= seed_seq`. Any
/// stale `.seq` below `seed_seq` or damaged working copy is refused without
/// deleting or resetting `.seq`.
pub fn seed_working_copy_at(db_path: &Path, seed_seq: u64) -> Result<u64, HydrateStoreError> {
    match init_working_copy(db_path, seed_seq) {
        Ok(()) => Ok(seed_seq),
        Err(err) if is_seq_already_exists_error(&err) => {
            let counter = validate_working_copy(db_path).map_err(HydrateStoreError::Sql)?;
            if counter >= seed_seq {
                Ok(counter)
            } else {
                Err(HydrateStoreError::StaleSeed {
                    existing: counter,
                    required: seed_seq,
                })
            }
        }
        Err(err) => Err(HydrateStoreError::Sql(err)),
    }
}

/// Staged, verified store frontier ready to be atomically installed into a
/// target store-master working copy directory.
pub struct PreparedStoreHydration {
    staged: MaterialisedFrontier,
    seed_seq: u64,
    started: Instant,
}

impl PreparedStoreHydration {
    /// The manifest frontier the staged copy was restored from.
    pub fn frontier(&self) -> &super::manifest::Frontier {
        &self.staged.frontier
    }

    pub fn frontier_seq(&self) -> u64 {
        self.staged.frontier.last_seq
    }

    pub fn base_seq(&self) -> u64 {
        self.staged.frontier.base_seq
    }

    pub fn seed_seq(&self) -> u64 {
        self.seed_seq
    }

    pub fn bytes(&self) -> u64 {
        self.staged.meta.bytes
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.staged.meta.sha256
    }

    pub fn base_checkpoint_cid(&self) -> &str {
        &self.staged.frontier.base_checkpoint_cid
    }

    pub fn segments_verified(&self) -> u64 {
        self.staged.segments_verified
    }

    pub fn wal_frames_replayed(&self) -> u64 {
        self.staged.wal_frames_replayed
    }

    /// Atomically place `<db>.db` and `<db>.db.seq` at `target_db_path`.
    pub async fn install(
        self,
        target_db_path: &Path,
    ) -> Result<HydrateFromStoreReport, HydrateStoreError> {
        let frontier_seq = self.staged.frontier.last_seq;
        let base_seq = self.staged.frontier.base_seq;
        let seed_seq = self.seed_seq;
        let sha256 = self.staged.meta.sha256;
        let base_checkpoint_cid = self.staged.frontier.base_checkpoint_cid.clone();
        let segments_verified = self.staged.segments_verified;
        let wal_frames_replayed = self.staged.wal_frames_replayed;
        let started = self.started;
        let target = target_db_path.to_path_buf();

        let (bytes, final_seq) = tokio::task::spawn_blocking(move || {
            let staged_guard = self.staged;
            install_materialised_db_with_seed(&staged_guard.db_path, &target, seed_seq)
        })
        .await
        .map_err(|_| HydrateStoreError::Io("working-copy install task failed".into()))??;

        Ok(HydrateFromStoreReport {
            frontier_seq,
            base_seq,
            seed_seq,
            final_seq,
            bytes,
            sha256,
            base_checkpoint_cid,
            segments_verified,
            wal_frames_replayed,
            elapsed: started.elapsed(),
        })
    }
}

/// Stream, verify, and replay `db`'s published frontier into scratch space
/// under `config.timeout`, computing `SEED = max(frozen_pg_revision, last_seq) + 1`.
pub async fn prepare_store_hydration(
    control: &DatabaseConnection,
    store: &dyn SqlObjectStore,
    disk: &Arc<DiskBudget>,
    db: &DbRef<'_>,
    frozen_pg_revision: Option<i64>,
    config: HydrationConfig,
    encryption: Option<&dyn DataKeyProvider>,
) -> Result<PreparedStoreHydration, HydrateStoreError> {
    let started = Instant::now();
    let staged = tokio::time::timeout(
        config.timeout,
        stream_frontier_to_scratch(control, store, disk, db, encryption),
    )
    .await
    .map_err(|_| HydrateStoreError::TimedOut(config.timeout))??;

    let seed_seq = compute_seed_seq(frozen_pg_revision, staged.frontier.last_seq)?;
    Ok(PreparedStoreHydration {
        staged,
        seed_seq,
        started,
    })
}

/// Stream a database frontier from `store` into scratch, verify SHA-256 + SQLite
/// integrity, compute `SEED = max(frozen_pg_revision, frontier.last_seq) + 1`,
/// and atomically install `<db>.db` + `<db>.db.seq` at `target_db_path`.
///
/// Never overwrites an intact working copy, never leaves `<db>.db` without
/// `<db>.db.seq`, and cleans up all scratch/staging files on error or timeout.
#[allow(clippy::too_many_arguments)]
pub async fn hydrate_from_store(
    control: &DatabaseConnection,
    store: &dyn SqlObjectStore,
    disk: &Arc<DiskBudget>,
    db: &DbRef<'_>,
    target_db_path: &Path,
    frozen_pg_revision: Option<i64>,
    config: HydrationConfig,
    encryption: Option<&dyn DataKeyProvider>,
) -> Result<HydrateFromStoreReport, HydrateStoreError> {
    ensure_target_absent(target_db_path, None)?;

    // `prepare_store_hydration` bounds the download by `config.timeout`. The
    // install that follows runs to completion once started: it is checked
    // against the remaining budget first and never cancelled midway, so a
    // timeout can never leave its blocking task linking files in the
    // background.
    let started = Instant::now();
    let prepared = prepare_store_hydration(
        control,
        store,
        disk,
        db,
        frozen_pg_revision,
        config,
        encryption,
    )
    .await?;
    if config.timeout.saturating_sub(started.elapsed()).is_zero() {
        return Err(HydrateStoreError::TimedOut(config.timeout));
    }
    prepared.install(target_db_path).await
}

/// Materialize a Postgres `database_artifact` (`< 10 MiB` inline
/// `database-blob` or `>= 10 MiB` chunked/WAL artifact) into a clean
/// file-backed store-master working copy at `target_db_path` seeded with
/// `SEED = max(pg_revision, manifest_last_seq) + 1` (`design §5.5`, `§5.3`).
pub async fn materialize_pg_artifact_to_working_copy(
    artifacts: &dyn DatabaseArtifactRepository,
    space: &str,
    db_name: &str,
    target_db_path: &Path,
    expected_revision: Option<i64>,
    manifest_last_seq: u64,
    config: HydrationConfig,
) -> Result<MaterializedPgReport, HydrateStoreError> {
    ensure_target_absent(target_db_path, None)?;
    let parent = target_db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| HydrateStoreError::Io("target path has no parent directory".into()))?
        .to_path_buf();
    create_dir_all_durable(&parent).map_err(|e| HydrateStoreError::Io(e.to_string()))?;

    let staging_dir = tempfile::Builder::new()
        .prefix(".pg-materialize-")
        .tempdir_in(&parent)
        .map_err(|e| HydrateStoreError::Io(format!("staging tempdir: {e}")))?;
    let staged_ckpt = staging_dir.path().join("db");
    let staged_wal = PathBuf::from(format!("{}-wal", staged_ckpt.display()));

    let started = Instant::now();
    let meta = tokio::time::timeout(config.timeout, async {
        let mut sink = CacheFileSink::new(
            "sql",
            format!("{space}/{db_name}"),
            staged_ckpt.clone(),
            staged_wal.clone(),
            is_sqlite_database,
            is_sqlite_wal,
        );
        let meta = read_artifact(artifacts, "sql", space, db_name, &mut sink)
            .await
            .map_err(map_artifact_error)?
            .ok_or_else(|| {
                HydrateStoreError::DatabaseArtifact("postgres holds no artifact".into())
            })?;
        if let Some(expected) = expected_revision {
            if meta.revision != expected {
                return Err(HydrateStoreError::ArtifactRevisionMismatch {
                    expected,
                    actual: meta.revision,
                });
            }
        }
        sink.commit()
            .await
            .map_err(|e| HydrateStoreError::Io(format!("staging commit: {e}")))?;
        Ok::<_, HydrateStoreError>(meta)
    })
    .await
    .map_err(|_| HydrateStoreError::TimedOut(config.timeout))??;

    let remaining = config.timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(HydrateStoreError::TimedOut(config.timeout));
    }

    let seed_seq = compute_seed_seq(Some(meta.revision), manifest_last_seq)?;
    let has_wal_delta = meta.has_delta();
    let target = target_db_path.to_path_buf();

    let (bytes, final_seq) =
        tokio::task::spawn_blocking(move || -> Result<(u64, u64), HydrateStoreError> {
            let _keep_dir = staging_dir;
            materialise(&staged_ckpt, has_wal_delta, true)
                .map_err(|e| HydrateStoreError::Unreadable(format!("postgres artifact: {e}")))?;
            install_materialised_db_with_seed(&staged_ckpt, &target, seed_seq)
        })
        .await
        .map_err(|_| HydrateStoreError::Io("postgres materialize task failed".into()))??;

    Ok(MaterializedPgReport {
        pg_revision: meta.revision,
        manifest_last_seq,
        seed_seq,
        final_seq,
        bytes,
        checkpoint_content_hash: meta.checkpoint_content_hash,
        storage_mode: meta.storage_mode,
        had_wal_delta: has_wal_delta,
    })
}

/// Refuse to install at `target_db_path` unless nothing of a working copy sits
/// there: no main file, no `.seq` counter, and no `-wal`, `-shm` or `-journal`
/// file that SQLite would pick up beside a freshly linked main file.
pub(crate) fn ensure_target_absent(
    target_db_path: &Path,
    seed_seq: Option<u64>,
) -> Result<(), HydrateStoreError> {
    let seq = seq_path(target_db_path);
    if target_db_path.exists() {
        if let (Some(required), Ok(existing)) = (seed_seq, validate_working_copy(target_db_path)) {
            if existing < required {
                return Err(HydrateStoreError::StaleSeed { existing, required });
            }
        }
        return Err(HydrateStoreError::WorkingCopyExists);
    }
    if seq.exists() {
        if let (Some(required), Ok(existing)) = (seed_seq, read_seq(target_db_path)) {
            if existing < required {
                return Err(HydrateStoreError::StaleSeed { existing, required });
            }
        }
        return Err(HydrateStoreError::OrphanSeqFile);
    }
    if has_stray_sibling(target_db_path).map_err(|e| HydrateStoreError::Io(e.to_string()))? {
        return Err(HydrateStoreError::StraySibling);
    }
    Ok(())
}

/// Whether a `-wal`, `-shm` or `-journal` file sits next to `db_path`.
pub(crate) fn has_stray_sibling(db_path: &Path) -> std::io::Result<bool> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = db_path.as_os_str().to_owned();
        name.push(suffix);
        if is_present(Path::new(&name))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Stream-copy a verified materialized SQLite file into a temp file beside
/// `target_db_path`, `fsync` it, link it atomically to `target_db_path`,
/// initialize/verify `<db>.db.seq` at `seed_seq`, and `fsync` the directory.
fn install_materialised_db_with_seed(
    staged_db: &Path,
    target_db_path: &Path,
    seed_seq: u64,
) -> Result<(u64, u64), HydrateStoreError> {
    ensure_target_absent(target_db_path, Some(seed_seq))?;

    let parent = target_db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| HydrateStoreError::Io("target path has no parent directory".into()))?;
    create_dir_all_durable(parent).map_err(|e| HydrateStoreError::Io(e.to_string()))?;

    let temp_path = next_temp_file_path(parent);
    let mut temp_guard = TempPathGuard::new(temp_path.clone());

    let bytes = copy_and_sync_private_file(staged_db, &temp_path)?;

    match std::fs::hard_link(&temp_path, target_db_path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            return Err(HydrateStoreError::WorkingCopyExists);
        }
        Err(err) => return Err(HydrateStoreError::Io(format!("link target db: {err}"))),
    }
    temp_guard.remove_now();

    match seed_working_copy_at(target_db_path, seed_seq) {
        Ok(final_seq) => {
            sync_dir(parent).map_err(|e| HydrateStoreError::Io(format!("sync dir: {e}")))?;
            Ok((bytes, final_seq))
        }
        Err(err) => {
            // Never leave an un-sequenced main file behind when `.seq` was never linked.
            if !seq_path(target_db_path).exists() {
                let _ = std::fs::remove_file(target_db_path);
                let _ = sync_dir(parent);
            }
            Err(err)
        }
    }
}

pub(crate) fn copy_and_sync_private_file(
    src: &Path,
    dest: &Path,
) -> Result<u64, HydrateStoreError> {
    let mut input =
        File::open(src).map_err(|e| HydrateStoreError::Io(format!("open staged: {e}")))?;
    let mut options = private_file_options();
    options.create_new(true);
    let mut output = options
        .open(dest)
        .map_err(|e| HydrateStoreError::Io(format!("create staged target: {e}")))?;
    let mut buf = [0u8; COPY_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let read = input
            .read(&mut buf)
            .map_err(|e| HydrateStoreError::Io(format!("read staged: {e}")))?;
        if read == 0 {
            break;
        }
        output
            .write_all(&buf[..read])
            .map_err(|e| HydrateStoreError::Io(format!("write temp db: {e}")))?;
        total += read as u64;
    }
    output
        .sync_all()
        .map_err(|e| HydrateStoreError::Io(format!("fsync temp db: {e}")))?;
    Ok(total)
}

pub(crate) fn next_temp_file_path(parent: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".hydrating-{}-{id}.tmp", std::process::id()))
}

pub(crate) struct TempPathGuard {
    path: Option<PathBuf>,
}

impl TempPathGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn remove_now(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

pub(crate) fn is_sqlite_database(payload: &[u8]) -> bool {
    payload.starts_with(SQLITE_MAGIC)
}

pub(crate) fn is_sqlite_wal(payload: &[u8]) -> bool {
    SQLITE_WAL_MAGIC
        .iter()
        .any(|magic| payload.starts_with(magic))
}

pub(crate) fn map_artifact_error(err: DatabaseArtifactError) -> HydrateStoreError {
    match err {
        DatabaseArtifactError::SpaceDeleted => HydrateStoreError::Sql(SqlError::SpaceDeleted),
        other => HydrateStoreError::DatabaseArtifact(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::database_artifacts::{
        ArtifactExpectation, DatabaseArtifactRepository, SeaOrmDatabaseArtifactRepository,
    };
    use crate::migrations::Migrator;
    use crate::sql::storage::{open_store_master_connection, StorageMode};
    use crate::sql::store::key::{Lineage, ObjectKey, PublishId};
    use crate::sql::store::local::{
        bump_seq, fail_next_directory_sync_after_link, hash_file, read_seq,
    };
    use crate::sql::store::manifest::{
        now_timestamp, DbSqlManifest, ObjectRecord, PublishChain, PublishOutcome, SqlManifest,
        SNAPSHOT_FORMAT,
    };
    use crate::sql::store::object::{
        sha256_file, ObjectMeta, ObjectRange, PutOutcome, SqlStoreError,
    };
    use crate::sql::store::MemorySqlObjectStore;
    use crate::storage::ByteRangeSpec;
    use bytes::Bytes;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;
    use tempfile::TempDir;

    const SPACE: &str = "tinycloud:pkh:eip155:1:0xAbCd://default";

    async fn control_db() -> DatabaseConnection {
        let mut opts = ConnectOptions::new("sqlite::memory:".to_string());
        opts.max_connections(1).sqlx_logging(false);
        let conn = Database::connect(opts).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        conn
    }

    fn populate_sqlite_file(path: &Path, rows: usize, payload_len: usize) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE items (id INTEGER PRIMARY KEY, body BLOB NOT NULL);",
        )
        .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        let payload = vec![0x5au8; payload_len];
        {
            let mut stmt = tx
                .prepare("INSERT INTO items (id, body) VALUES (?1, ?2)")
                .unwrap();
            for i in 0..rows {
                stmt.execute(rusqlite::params![i as i64, &payload]).unwrap();
            }
        }
        tx.commit().unwrap();
        conn.close().unwrap();
    }

    fn export_sqlite_bytes(conn: &rusqlite::Connection) -> Vec<u8> {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let mut dst = rusqlite::Connection::open(tmp.path()).unwrap();
            let backup = rusqlite::backup::Backup::new(conn, &mut dst).unwrap();
            backup
                .run_to_completion(i32::MAX, Duration::ZERO, None)
                .unwrap();
        }
        std::fs::read(tmp.path()).unwrap()
    }

    async fn publish_snapshot_at_seq(
        control: &DatabaseConnection,
        store: &dyn SqlObjectStore,
        db: &DbRef<'_>,
        lineage: &Lineage,
        snapshot_path: &Path,
        at_seq: u64,
    ) -> (ObjectMeta, ObjectKey, String) {
        let meta = sha256_file(snapshot_path).await.unwrap();
        let cid = hash_file(snapshot_path).unwrap();
        let key = ObjectKey::snapshot(db, lineage, at_seq, &meta.sha256).unwrap();
        store
            .put_file(&key, snapshot_path, meta.bytes)
            .await
            .unwrap();
        let manifest = DbSqlManifest::new(control.clone());
        let outcome = manifest
            .publish_chain(
                db,
                None,
                PublishChain {
                    objects: vec![ObjectRecord::plaintext(
                        key.clone(),
                        SNAPSHOT_FORMAT,
                        meta.bytes,
                        now_timestamp(),
                    )],
                    base_checkpoint_cid: cid.clone(),
                    publish_id: PublishId::random(),
                    now: now_timestamp(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(outcome, PublishOutcome::Published(_)));
        (meta, key, cid)
    }

    #[tokio::test]
    async fn seed_test_1_post_restore_first_write_seq_exceeds_frozen_pg_and_manifest_last_seq() {
        let dir = TempDir::new().unwrap();
        let src_db = dir.path().join("source.db");
        populate_sqlite_file(&src_db, 20, 64);

        let control = control_db().await;
        let store = MemorySqlObjectStore::default();
        let disk = DiskBudget::new(dir.path().join("scratch"), 16 * 1024 * 1024);
        let db = DbRef {
            space: SPACE,
            db_id: "main",
        };
        let lineage = Lineage::random();

        // Explicit §5.3 invariant case: manifest.last_seq (12) > frozen_pg_revision (5).
        let frozen_pg_revision = Some(5i64);
        publish_snapshot_at_seq(&control, &store, &db, &lineage, &src_db, 12).await;

        let target_db = dir.path().join("working").join("db");
        let report = hydrate_from_store(
            &control,
            &store,
            &disk,
            &db,
            &target_db,
            frozen_pg_revision,
            HydrationConfig::default(),
            None,
        )
        .await
        .expect("hydrate_from_store should succeed");

        assert_eq!(report.frontier_seq, 12);
        assert_eq!(report.seed_seq, 13, "SEED = max(5, 12) + 1 = 13");
        assert_eq!(report.final_seq, 13);
        assert_eq!(validate_working_copy(&target_db).unwrap(), 13);

        // First subsequent local write on the restored working copy bumps seq
        // BEFORE committing: the write receives seq == 14 > 13 > 12 > 5.
        let conn = open_store_master_connection(&StorageMode::File(target_db.clone())).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO items (id, body) VALUES (999, X'ABCD');")
            .unwrap();
        let write_seq = bump_seq(&target_db).unwrap();
        conn.execute_batch("COMMIT;").unwrap();
        assert!(
            write_seq > report.seed_seq,
            "first write seq {write_seq} must exceed seed ({})",
            report.seed_seq
        );
        assert!(
            write_seq > 12,
            "first write seq {write_seq} must exceed manifest_last_seq (12)"
        );
        assert!(
            write_seq > 5,
            "first write seq {write_seq} must exceed frozen_pg (5)"
        );
        assert_eq!(write_seq, 14);
        assert_eq!(read_seq(&target_db).unwrap(), 14);
    }

    #[tokio::test]
    async fn seed_test_2_stale_seq_counter_below_seed_fails_closed() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("working").join("db");
        create_dir_all_durable(db_path.parent().unwrap()).unwrap();
        populate_sqlite_file(&db_path, 5, 32);

        // Simulate a crash right after hard-linking `.db.seq` with stale seq = 5
        // (failed directory fsync post-link fault).
        fail_next_directory_sync_after_link();
        let init_err = init_working_copy(&db_path, 5).expect_err("post-link dir sync fault");
        assert!(!is_seq_already_exists_error(&init_err));
        assert!(seq_path(&db_path).exists(), "seq file remains on disk");
        assert_eq!(validate_working_copy(&db_path).unwrap(), 5);

        // Required SEED for a frontier at 12 (or PG rev 12) is 13.
        let seed_seq = compute_seed_seq(Some(5), 12).unwrap();
        assert_eq!(seed_seq, 13);

        let err = seed_working_copy_at(&db_path, seed_seq)
            .expect_err("stale seq < SEED must fail closed");
        assert!(
            matches!(
                err,
                HydrateStoreError::StaleSeed {
                    existing: 5,
                    required: 13
                }
            ),
            "unexpected error: {err:?}"
        );
        // Never resets, guesses, or deletes the stale `.seq` file.
        assert_eq!(read_seq(&db_path).unwrap(), 5);

        // Full hydrate_from_store against that stale working copy also fails closed.
        let src_db = dir.path().join("src.db");
        populate_sqlite_file(&src_db, 5, 32);
        let control = control_db().await;
        let store = MemorySqlObjectStore::default();
        let disk = DiskBudget::new(dir.path().join("scratch"), 16 * 1024 * 1024);
        let db = DbRef {
            space: SPACE,
            db_id: "main",
        };
        publish_snapshot_at_seq(&control, &store, &db, &Lineage::random(), &src_db, 12).await;
        let hydrate_err = hydrate_from_store(
            &control,
            &store,
            &disk,
            &db,
            &db_path,
            Some(5),
            HydrationConfig::default(),
            None,
        )
        .await
        .expect_err("hydrate_from_store must fail closed on stale seq < SEED");
        assert!(
            matches!(hydrate_err, HydrateStoreError::WorkingCopyExists),
            "unexpected error: {hydrate_err:?}"
        );
        assert_eq!(read_seq(&db_path).unwrap(), 5);

        // Check case where main db is missing while stale `.seq` (5) sits on disk:
        std::fs::remove_file(&db_path).unwrap();
        let orphan_err = hydrate_from_store(
            &control,
            &store,
            &disk,
            &db,
            &db_path,
            Some(5),
            HydrationConfig::default(),
            None,
        )
        .await
        .expect_err("orphan stale seq must fail closed without creating un-sequenced db");
        assert!(matches!(
            orphan_err,
            HydrateStoreError::StaleSeed {
                existing: 5,
                required: 13
            } | HydrateStoreError::OrphanSeqFile
        ));
        assert!(
            !db_path.exists(),
            "must never create main db when seq fails"
        );
        assert_eq!(read_seq(&db_path).unwrap(), 5);
    }

    #[tokio::test]
    async fn hydrate_from_store_never_overwrites_intact_working_copy() {
        let dir = TempDir::new().unwrap();
        let src_db = dir.path().join("src.db");
        populate_sqlite_file(&src_db, 10, 128);

        let control = control_db().await;
        let store = MemorySqlObjectStore::default();
        let disk = DiskBudget::new(dir.path().join("scratch"), 16 * 1024 * 1024);
        let db = DbRef {
            space: SPACE,
            db_id: "main",
        };
        publish_snapshot_at_seq(&control, &store, &db, &Lineage::random(), &src_db, 8).await;

        let target = dir.path().join("working").join("db");
        create_dir_all_durable(target.parent().unwrap()).unwrap();
        populate_sqlite_file(&target, 2, 16);
        init_working_copy(&target, 25).unwrap();
        let original_bytes = std::fs::read(&target).unwrap();

        let err = hydrate_from_store(
            &control,
            &store,
            &disk,
            &db,
            &target,
            None,
            HydrationConfig::default(),
            None,
        )
        .await
        .expect_err("intact working copy must never be overwritten");
        assert!(
            matches!(err, HydrateStoreError::WorkingCopyExists),
            "unexpected error: {err:?}"
        );
        assert_eq!(std::fs::read(&target).unwrap(), original_bytes);
        assert_eq!(validate_working_copy(&target).unwrap(), 25);
    }

    struct SlowObjectStore {
        delay: Duration,
        inner: MemorySqlObjectStore,
    }

    #[async_trait::async_trait]
    impl SqlObjectStore for SlowObjectStore {
        async fn put_file(
            &self,
            key: &ObjectKey,
            path: &Path,
            size: u64,
        ) -> Result<PutOutcome, SqlStoreError> {
            self.inner.put_file(key, path, size).await
        }

        async fn get_to_file(
            &self,
            key: &ObjectKey,
            dest: &Path,
            max_bytes: u64,
        ) -> Result<Option<ObjectMeta>, SqlStoreError> {
            tokio::time::sleep(self.delay).await;
            self.inner.get_to_file(key, dest, max_bytes).await
        }

        async fn get_range(
            &self,
            key: &ObjectKey,
            range: ByteRangeSpec,
        ) -> Result<Option<ObjectRange>, SqlStoreError> {
            self.inner.get_range(key, range).await
        }

        async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, SqlStoreError> {
            self.inner.head(key).await
        }
    }

    #[tokio::test]
    async fn hydrate_from_store_respects_timeout_and_leaves_disk_clean() {
        let dir = TempDir::new().unwrap();
        let src_db = dir.path().join("src.db");
        populate_sqlite_file(&src_db, 5, 64);

        let control = control_db().await;
        let inner = MemorySqlObjectStore::default();
        let disk = DiskBudget::new(dir.path().join("scratch"), 16 * 1024 * 1024);
        let db = DbRef {
            space: SPACE,
            db_id: "main",
        };
        publish_snapshot_at_seq(&control, &inner, &db, &Lineage::random(), &src_db, 4).await;

        let slow = SlowObjectStore {
            delay: Duration::from_secs(2),
            inner,
        };
        let target = dir.path().join("working").join("db");
        let cfg = HydrationConfig::new(Duration::from_millis(60)).unwrap();
        let err = hydrate_from_store(&control, &slow, &disk, &db, &target, None, cfg, None)
            .await
            .expect_err("slow download must hit timeout");
        assert!(
            matches!(err, HydrateStoreError::TimedOut(d) if d == Duration::from_millis(60)),
            "unexpected error: {err:?}"
        );
        assert!(!target.exists());
        assert!(!seq_path(&target).exists());
        assert_eq!(disk.reserved(), 0, "disk reservation released on timeout");
    }

    /// End-to-end P4.3 restore drill covering BOTH:
    /// 1) `< 10 MiB` in-memory-origin (`database-blob`) Postgres database ->
    ///    materialized working copy -> snapshot published -> hydrated -> data &
    ///    `seq` match; AND
    /// 2) `>= 10 MiB` chunked/file-backed Postgres database -> materialized
    ///    working copy -> snapshot published -> hydrated -> data & `seq` match.
    #[tokio::test]
    async fn restore_drill_covers_small_in_memory_blob_and_large_chunked_file_backed_dbs() {
        let dir = TempDir::new().unwrap();
        let control = control_db().await;
        let repo = SeaOrmDatabaseArtifactRepository::new(control.clone());
        let store = MemorySqlObjectStore::default();
        let disk = DiskBudget::new(dir.path().join("scratch"), 128 * 1024 * 1024);

        // --- Case A: < 10 MiB in-memory-origin (`database-blob`) ---
        let mem_conn = rusqlite::Connection::open_in_memory().unwrap();
        mem_conn
            .execute_batch(
                "CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
                 INSERT INTO kv VALUES ('alpha', 101), ('beta', 202);",
            )
            .unwrap();
        let small_bytes = export_sqlite_bytes(&mem_conn);
        assert!(small_bytes.len() < 10 * 1024 * 1024);
        let small_saved = repo
            .save(
                "sql",
                SPACE,
                "small_mem",
                Bytes::from(small_bytes),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        assert_eq!(small_saved.storage_mode, "database-blob");

        let small_wc = dir.path().join("wc_small").join("db");
        let mat_small = materialize_pg_artifact_to_working_copy(
            &repo,
            SPACE,
            "small_mem",
            &small_wc,
            Some(small_saved.revision),
            0,
            HydrationConfig::default(),
        )
        .await
        .expect("materialize <10 MiB inline blob");
        assert_eq!(mat_small.seed_seq, (small_saved.revision as u64) + 1);
        assert_eq!(
            validate_working_copy(&small_wc).unwrap(),
            mat_small.seed_seq
        );

        // Publish materialized copy to object store, then hydrate onto a fresh node dir.
        let small_db_ref = DbRef {
            space: SPACE,
            db_id: "small_mem",
        };
        publish_snapshot_at_seq(
            &control,
            &store,
            &small_db_ref,
            &Lineage::random(),
            &small_wc,
            mat_small.final_seq,
        )
        .await;
        let small_restored = dir.path().join("restored_small").join("db");
        let small_hydrated = hydrate_from_store(
            &control,
            &store,
            &disk,
            &small_db_ref,
            &small_restored,
            Some(small_saved.revision),
            HydrationConfig::default(),
            None,
        )
        .await
        .expect("hydrate restored <10 MiB DB");
        assert_eq!(small_hydrated.frontier_seq, mat_small.final_seq);
        assert_eq!(small_hydrated.seed_seq, mat_small.final_seq + 1);
        assert_eq!(
            validate_working_copy(&small_restored).unwrap(),
            small_hydrated.final_seq
        );
        {
            let check_conn =
                open_store_master_connection(&StorageMode::File(small_restored.clone())).unwrap();
            let mut rows = BTreeMap::new();
            let mut stmt = check_conn
                .prepare("SELECT k, v FROM kv ORDER BY k")
                .unwrap();
            for row in stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .unwrap()
            {
                let (k, v) = row.unwrap();
                rows.insert(k, v);
            }
            assert_eq!(rows.get("alpha"), Some(&101));
            assert_eq!(rows.get("beta"), Some(&202));
        }

        // --- Case B: >= 10 MiB file-backed / WAL-delta DB ---
        let large_src = dir.path().join("large_src.db");
        // 16 rows * 700 KiB = ~11.2 MiB > 10 MiB threshold.
        populate_sqlite_file(&large_src, 16, 700 * 1024);
        {
            let conn = rusqlite::Connection::open(&large_src).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
            conn.close().unwrap();
        }
        assert!(std::fs::metadata(&large_src).unwrap().len() >= 10 * 1024 * 1024);
        let large_base_bytes = std::fs::read(&large_src).unwrap();
        let base_saved = repo
            .save(
                "sql",
                SPACE,
                "large_db",
                Bytes::from(large_base_bytes),
                ArtifactExpectation::Absent,
            )
            .await
            .expect("save >=10 MiB base artifact");
        assert!(base_saved.size_bytes >= 10 * 1024 * 1024);

        // Append a WAL delta on top of the >= 10 MiB checkpoint and read it while open.
        let wal_bytes = {
            let conn = rusqlite::Connection::open(&large_src).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 INSERT INTO items (id, body) VALUES (1000, zeroblob(4096));",
            )
            .unwrap();
            let bytes = std::fs::read(format!("{}-wal", large_src.display())).unwrap();
            conn.close().unwrap();
            bytes
        };
        assert!(!wal_bytes.is_empty());
        let delta_saved = repo
            .save_delta(
                "sql",
                SPACE,
                "large_db",
                Bytes::from(wal_bytes),
                ArtifactExpectation::Derived {
                    revision: base_saved.revision,
                    checkpoint_content_hash: base_saved.checkpoint_content_hash.clone(),
                },
            )
            .await
            .expect("save WAL delta on >=10 MiB base");

        let large_wc = dir.path().join("wc_large").join("db");
        let mat_large = materialize_pg_artifact_to_working_copy(
            &repo,
            SPACE,
            "large_db",
            &large_wc,
            Some(delta_saved.revision),
            0,
            HydrationConfig::default(),
        )
        .await
        .expect("materialize >=10 MiB DB + WAL delta");
        assert!(mat_large.bytes >= 10 * 1024 * 1024);
        assert!(mat_large.had_wal_delta);
        assert_eq!(
            validate_working_copy(&large_wc).unwrap(),
            mat_large.seed_seq
        );

        let large_db_ref = DbRef {
            space: SPACE,
            db_id: "large_db",
        };
        publish_snapshot_at_seq(
            &control,
            &store,
            &large_db_ref,
            &Lineage::random(),
            &large_wc,
            mat_large.final_seq,
        )
        .await;
        let large_restored = dir.path().join("restored_large").join("db");
        let large_hydrated = hydrate_from_store(
            &control,
            &store,
            &disk,
            &large_db_ref,
            &large_restored,
            Some(delta_saved.revision),
            HydrationConfig::default(),
            None,
        )
        .await
        .expect("hydrate restored >=10 MiB DB");
        assert!(large_hydrated.bytes >= 10 * 1024 * 1024);
        assert_eq!(large_hydrated.seed_seq, mat_large.final_seq + 1);
        assert_eq!(
            validate_working_copy(&large_restored).unwrap(),
            large_hydrated.final_seq
        );
        {
            let check_conn =
                open_store_master_connection(&StorageMode::File(large_restored)).unwrap();
            let count: i64 = check_conn
                .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 17);
        }
    }

    #[test]
    fn ensure_target_absent_refuses_a_stray_sibling_beside_a_missing_working_copy() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("main.db");
        ensure_target_absent(&target, None).unwrap();
        for suffix in ["-wal", "-shm", "-journal"] {
            let stray = PathBuf::from(format!("{}{suffix}", target.display()));
            std::fs::write(&stray, b"left over").unwrap();
            assert!(
                matches!(
                    ensure_target_absent(&target, None),
                    Err(HydrateStoreError::StraySibling)
                ),
                "{suffix} must be refused"
            );
            // Nothing is deleted: the stray file is left for an operator.
            assert!(stray.exists());
            assert!(!target.exists());
            std::fs::remove_file(&stray).unwrap();
        }
        ensure_target_absent(&target, None).unwrap();
    }

    #[test]
    fn ensure_target_absent_refuses_a_sibling_it_cannot_look_for() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("main.db");
        for suffix in ["-wal", "-shm", "-journal"] {
            let stray = PathBuf::from(format!("{}{suffix}", target.display()));
            let _failed = crate::sql::durability::FailedLookup::of(stray);
            assert!(
                matches!(
                    ensure_target_absent(&target, None),
                    Err(HydrateStoreError::Io(_))
                ),
                "went on without a look for {suffix}"
            );
        }
        ensure_target_absent(&target, None).unwrap();
    }

    #[test]
    fn an_artifact_read_for_a_deleted_space_keeps_its_meaning() {
        assert!(matches!(
            map_artifact_error(DatabaseArtifactError::SpaceDeleted).into_sql_error(),
            SqlError::SpaceDeleted
        ));
    }
}
