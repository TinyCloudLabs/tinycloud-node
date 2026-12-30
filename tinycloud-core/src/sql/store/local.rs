//! The local working copy of a store-master SQL database (TC-1491 P4.2a,
//! design sections 5.3 and 12).
//!
//! Everything here is inert until a database's `sql_store_mode` row says
//! `store_master`; no cutover exists yet, so nothing in production reaches it.
//!
//! - **Sequence counter, bump-before-write.** The counter lives in its own
//!   file next to the database ([`seq_path`]), not in the database. The actor
//!   bumps it and fsyncs it ([`bump_seq`]) after a write's statements have
//!   run and BEFORE that write commits. SQLite cannot commit atomically
//!   across two files in WAL mode, so the counter and the data are never in
//!   one commit; the order is what keeps the invariant: **a `seq` is never
//!   reused for different bytes; gaps are allowed.** A crash after the bump
//!   and before the commit leaves the counter ahead of the data (a gap); a
//!   crash after the commit leaves both. The revision the uploader publishes
//!   is read from this file under the operation lock ([`read_seq`]).
//!   (Nothing in the database file is the node's: the counter is a separate
//!   file, so user SQL has no name to shadow, rename or read it by.)
//! - **Checkpoint identity.** The manifest lineage anchor
//!   (`base_checkpoint_cid`) is, for a store-master database, the lowercase
//!   hex SHA-256 of the local main file (the checkpoint) at the moment it was
//!   published as a snapshot. The column keeps its meaning (the hash of the
//!   checkpoint bytes the snapshot object holds); only the bytes' origin
//!   changes from the Postgres artifact to the local file, because the
//!   Postgres artifact no longer moves. [`LocalFiles`] caches that hash by
//!   file identity so a commit never rehashes an unchanged file.
//! - **Pilot cap.** [`PILOT_CAP_BYTES`] (Sam, 2026-11-23): a store-master
//!   database whose checkpoint exceeds 64 MiB is refused by the source, which
//!   keeps the Postgres copy-back as the rollback.
//! - **Window.** [`WINDOW`] and [`WINDOW_BYTES`] (Sam, 2026-11-23): the
//!   store may lag the local file by 60 s or 8 MiB, whichever comes first.
//!   There is no wait-for-store on commit.
//!
//! No code here changes a database's mode, owner or epoch. A takeover of a
//! database after its owner is lost stays a manual operator action behind an
//! expired lease and a logged loss (P4.2c); nothing in this slice takes over.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use sha2::{Digest, Sha256};

use super::key::DbRef;
use super::mode::{
    acquire_or_renew_lease, read_mode, LeaseGrant, ModeError, ModeRow, StoreMode,
    DEFAULT_LEASE_SAFETY_MARGIN, DEFAULT_LEASE_TTL,
};
use super::shadow::DbKey;
use crate::database_artifacts::WalMark;
use crate::db_pool::RecoveringConnection;
use crate::models::sql_store_mode as mode_row;
use crate::open_files::{self, SharedFile, READ_BUFFER};
use crate::sql::storage::{open_store_master_connection, StorageMode};
use crate::sql::types::SqlError;

/// The largest checkpoint a store-master database may have during the pilot.
pub const PILOT_CAP_BYTES: u64 = 64 * 1024 * 1024;

/// The store may lag the local file by this many bytes ...
pub const WINDOW_BYTES: u64 = 8 * 1024 * 1024;

/// ... or by this long, whichever comes first.
pub const WINDOW: Duration = Duration::from_secs(60);

/// Store-master write admission ceiling for un-uploaded local age (`design §5.4`:
/// 2 windows = 120 s).
pub const DEFAULT_MAX_BACKLOG_AGE: Duration = Duration::from_secs(120);

/// Store-master write admission ceiling for un-uploaded local bytes (`design §5.4`:
/// 2 x 8 MiB window = 16 MiB).
pub const DEFAULT_MAX_BACKLOG_BYTES: u64 = 2 * WINDOW_BYTES;

/// Default store-outage deadline (`2 x 60 s` window) after which store-master
/// writes are refused while an object-store outage persists (`design §5.4`, `§11`).
pub const DEFAULT_STORE_OUTAGE_DEADLINE: Duration = Duration::from_secs(120);

/// A write is refused (retryable, nothing applied) once the WAL holds this
/// many bytes. The uploader rotates at [`WINDOW_BYTES`]; reaching this means
/// it is not keeping up, or never runs for this database (not allowlisted,
/// over the cap). It bounds the disk a stalled database can take.
pub const WAL_REFUSE_BYTES: u64 = 64 * 1024 * 1024;

/// A rotation is also taken by the commit path, not only by the uploader, once
/// the WAL holds this many bytes. It is the backstop for a database nobody
/// uploads (a space that is not allowlisted, or whose checkpoint is over the
/// cap): its WAL is folded in and truncated instead of growing to the refusal
/// above. The uploader rotates far earlier ([`rotation_threshold`]).
pub const WAL_BACKSTOP_BYTES: u64 = 48 * 1024 * 1024;

/// Every rotation publishes the whole main file as a snapshot, so the upload
/// cost of a write is the WAL it carries plus, once per rotation, the main
/// file. A rotation therefore waits until the WAL is at least
/// `main / SNAPSHOT_AMPLIFICATION_CAP`, which keeps the snapshot bytes at or
/// under that many times the bytes written (measured in the shadow tests).
pub const SNAPSHOT_AMPLIFICATION_CAP: u64 = 2;

/// The WAL size at which the uploader rotates a database whose main file is
/// `main_bytes`: the 8 MiB window for a small database, growing with the main
/// file up to half the pilot cap.
pub fn rotation_threshold(main_bytes: u64) -> u64 {
    (main_bytes / SNAPSHOT_AMPLIFICATION_CAP)
        .clamp(WINDOW_BYTES, PILOT_CAP_BYTES / SNAPSHOT_AMPLIFICATION_CAP)
}

/// Marks kept per database: the frontier's and the head's need only the last
/// two; a few more absorb a retried job.
const MARKS_KEPT: usize = 8;

/// Whether a checkpoint of `bytes` is within the pilot cap (inclusive).
pub fn within_pilot_cap(bytes: u64) -> bool {
    bytes <= PILOT_CAP_BYTES
}

/// The length of the WAL of the working copy at `main` through its last
/// COMMITTED frame, in bytes (0 when none).
///
/// The `-wal` file can be longer: a write that outgrows the page cache puts
/// frames into it before its COMMIT, and when it rolls back they stay in the
/// file as a dead tail until a checkpoint resets it. The size limits (the
/// backstop and the refusal), the rotation trigger and the bytes-behind figure
/// judge what is committed, never the file: a rolled-back spill is not data
/// anyone has to upload, and rotating (republishing the whole main file) over
/// it would only amplify.
///
/// Read from the WAL index SQLite keeps next to the file (`<main>-shm`,
/// documented at sqlite.org/walformat.html): its header holds the committed
/// frame count and the page size, 48 bytes read, no scan. When the index is
/// not there, unreadable, not two equal copies of an initialised header, or
/// names more than the file holds, the WAL is scanned instead
/// ([`committed_wal_len`](super::shadow::restore::committed_wal_len)).
pub fn committed_wal_bytes(main: &Path) -> std::io::Result<u64> {
    let mut wal = main.as_os_str().to_owned();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    if let Some(len) = wal_index_len(main) {
        let on_disk = match std::fs::metadata(&wal) {
            Ok(meta) => meta.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error),
        };
        if len <= on_disk {
            return Ok(len);
        }
    }
    super::shadow::restore::committed_wal_len(&wal)
}

/// The committed WAL length the WAL index header names, or `None` when the
/// header cannot be trusted. Layout (WalIndexHdr, native byte order, written
/// twice): version u32 = 3007000, unused u32, change counter u32, isInit u8,
/// bigEndCksum u8, page size u16 (1 = 65536), mxFrame u32, then more.
fn wal_index_len(main: &Path) -> Option<u64> {
    let mut shm = main.as_os_str().to_owned();
    shm.push("-shm");
    // SQLite keeps locks on this file too.
    let index = SharedFile::open(Path::new(&shm)).ok()?;
    let mut both = [0u8; 96];
    index.reader().read_exact(&mut both).ok()?;
    if both[..48] != both[48..] {
        return None;
    }
    let header = &both[..48];
    let word = |at: usize| u32::from_ne_bytes(header[at..at + 4].try_into().expect("4 bytes"));
    if word(0) != 3_007_000 || header[12] != 1 {
        return None;
    }
    let page = match u16::from_ne_bytes([header[14], header[15]]) {
        1 => 65_536,
        n => u64::from(n),
    };
    if !(512..=65_536).contains(&page) || !page.is_power_of_two() {
        return None;
    }
    Some(match u64::from(word(16)) {
        0 => 0,
        frames => 32 + frames * (24 + page),
    })
}

fn sqlite(error: rusqlite::Error) -> SqlError {
    SqlError::Internal(error.to_string())
}

/// Where the counter of the working copy whose main file is `main` lives.
pub fn seq_path(main: &Path) -> PathBuf {
    let mut path = main.as_os_str().to_owned();
    path.push(".seq");
    PathBuf::from(path)
}

/// The counter file is one 16-byte record: the counter (little-endian) and
/// the first 8 bytes of SHA-256 over a tag and the counter. A record that
/// does not check (a torn write, a hand edit) is refused, never repaired:
/// guessing a counter could reissue one.
const SEQ_RECORD_LEN: usize = 16;

fn seq_record(seq: u64) -> [u8; SEQ_RECORD_LEN] {
    let mut record = [0u8; SEQ_RECORD_LEN];
    record[..8].copy_from_slice(&seq.to_le_bytes());
    let digest = Sha256::new()
        .chain_update(b"tinycloud-store-seq-v1")
        .chain_update(seq.to_le_bytes())
        .finalize();
    record[8..].copy_from_slice(&digest[..8]);
    record
}

fn parse_seq_record(bytes: &[u8]) -> Result<u64, SqlError> {
    let bytes: &[u8; SEQ_RECORD_LEN] = bytes
        .try_into()
        .map_err(|_| SqlError::Internal("the store-master seq file has the wrong length".into()))?;
    let seq = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
    if seq_record(seq) != *bytes {
        return Err(SqlError::Internal(
            "the store-master seq file does not check".into(),
        ));
    }
    Ok(seq)
}

fn io(error: std::io::Error) -> SqlError {
    SqlError::Internal(error.to_string())
}

fn seq_io(error: std::io::Error) -> SqlError {
    if error.kind() == std::io::ErrorKind::NotFound {
        SqlError::Internal("the store-master seq file is missing".into())
    } else {
        io(error)
    }
}

/// The counter of the working copy whose main file is `main`, read from its
/// seq file. Fails when the file is missing or does not check.
pub fn read_seq(main: &Path) -> Result<u64, SqlError> {
    let bytes = std::fs::read(seq_path(main)).map_err(seq_io)?;
    parse_seq_record(&bytes)
}

/// Count one more write (or rotation): move the counter forward by one and
/// fsync it (the file, then its directory), then return the new value. The
/// caller commits its write only after this returns. At `i64::MAX` it
/// refuses instead of overflowing (revisions are stored as signed integers
/// downstream).
///
/// The record is rewritten in place and synced with `fdatasync`; its length
/// never changes. It is 16 bytes, inside one sector, so a crash leaves the
/// old record or the new one; a torn one is refused by [`read_seq`], which
/// stops the database rather than reissue a revision. The directory is
/// synced too, so the file's entry is durable whatever happened to it
/// before (the bump itself changes no entry).
pub fn bump_seq(main: &Path) -> Result<u64, SqlError> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(seq_path(main))
        .map_err(seq_io)?;
    let mut bytes = Vec::with_capacity(SEQ_RECORD_LEN);
    file.read_to_end(&mut bytes).map_err(io)?;
    let seq = parse_seq_record(&bytes)?;
    if seq >= i64::MAX as u64 {
        return Err(SqlError::Internal("store-master seq is exhausted".into()));
    }
    let next = seq + 1;
    file.seek(SeekFrom::Start(0)).map_err(io)?;
    file.write_all(&seq_record(next)).map_err(io)?;
    file.sync_data().map_err(io)?;
    if let Some(parent) = main.parent() {
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(io)?;
    }
    Ok(next)
}

/// Turn an existing local database file into a store-master working copy:
/// fold the WAL into the main file, so the file's hash is the lineage anchor,
/// make that file (and its directory entry) durable, and only then create the
/// seq file at `start_seq` (at cutover: above the frozen Postgres revision),
/// atomically: a temp file, fsynced, linked into place. A crash mid-run leaves
/// no seq file or the whole one, and never a seq file in front of a main file
/// that was not yet on disk. Refuses `0` (the uploader's revisions start at 1)
/// and refuses to run twice. The caller (the cutover job, P4.4) holds the
/// database's operation lock with no actor open. Init expects that contract
/// and does not rely on it for its own counter: if two calls ever overlap, at
/// most one returns `Ok` (fails closed) and the counter is that call's
/// `start_seq`.
///
/// An `Err` returned after the link (the directory fsync failed) leaves the
/// seq file in place: a retry is refused with "already exists", so the caller
/// checks the counter with [`validate_working_copy`] after any such refusal
/// and requires it to be `>= SEED` (design 5.3), else it refuses.
pub fn init_working_copy(path: &Path, start_seq: u64) -> Result<(), SqlError> {
    let start = i64::try_from(start_seq)
        .ok()
        .filter(|seq| *seq >= 1)
        .ok_or_else(|| SqlError::Internal("store-master seq must start at 1 or more".into()))?;
    let _opening = open_files::opening();
    let conn = open_store_master_connection(&StorageMode::File(path.to_path_buf()))?;
    let busy: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .map_err(sqlite)?;
    if busy != 0 {
        return Err(SqlError::Internal("Database checkpoint is busy".into()));
    }
    // The seq file is the fence that lets this database be served. It must not
    // be durable before the file it fences: SQLite's checkpoint syncs the main
    // file under `synchronous=FULL`, but that is SQLite's business, so the
    // file and its directory are synced here, before the link, whatever the
    // pragma said.
    sync_file_and_directory(path)?;
    let seq = seq_path(path);
    // Written whole to a temp file, fsynced, then linked into place and the
    // directory fsynced: a crash leaves no seq file (the database stays fenced
    // and this can be run again) or the whole one, never a short one. The temp
    // name is this call's own (process, counter, random): another call, or a
    // file an earlier run died with, is never ours to remove or to link. A
    // leftover temp file is harmless (it is not the counter) and is not swept
    // here, because a sweep could remove a concurrent call's file. `hard_link`
    // refuses when the seq file exists, so a second run never replaces a
    // counter and the loser of a race sees `AlreadyExists`, never the
    // winner's number.
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = std::path::PathBuf::from(format!(
        "{}.tmp.{}.{}.{:016x}",
        seq.display(),
        std::process::id(),
        CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        rand::random::<u64>()
    ));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io)?;
    let linked = write_and_link(file, &tmp, &seq, start as u64);
    // Best effort, on success and on every failure after the temp file was
    // created: it is never the counter, and a leftover one is harmless. Its
    // removal is not why an `Err` is returned.
    let _ = std::fs::remove_file(&tmp);
    linked
}

/// Write the seq record into this call's temp file, fsync it, link it into
/// place as the seq file and fsync the directory, in that order. Once the link
/// succeeded the only error left is the directory fsync.
fn write_and_link(
    mut file: std::fs::File,
    tmp: &Path,
    seq: &Path,
    start: u64,
) -> Result<(), SqlError> {
    file.write_all(&seq_record(start)).map_err(io)?;
    file.sync_all().map_err(io)?;
    drop(file);
    std::fs::hard_link(tmp, seq).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            SqlError::Internal("the store-master seq file already exists".into())
        } else {
            io(error)
        }
    })?;
    #[cfg(test)]
    if FAIL_DIRECTORY_SYNC_AFTER_LINK.with(std::cell::Cell::take) {
        return Err(io(std::io::Error::other(
            "injected directory fsync failure",
        )));
    }
    sync_directory_of(seq)
}

#[cfg(test)]
thread_local! {
    /// Test fault: the next `init_working_copy` on this thread fails its
    /// directory fsync right after the seq file was linked.
    static FAIL_DIRECTORY_SYNC_AFTER_LINK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail_next_directory_sync_after_link() {
    FAIL_DIRECTORY_SYNC_AFTER_LINK.with(|f| f.set(true));
}

/// Whether `err` is the "seq file already exists" refusal from [`init_working_copy`].
pub fn is_seq_already_exists_error(err: &SqlError) -> bool {
    matches!(err, SqlError::Internal(msg) if msg == "the store-master seq file already exists")
}

/// fsync `path` and the directory that holds it.
pub(super) fn sync_file_and_directory(path: &Path) -> Result<(), SqlError> {
    SharedFile::open(path)
        .and_then(|file| file.sync_all())
        .map_err(io)?;
    sync_directory_of(path)
}

fn sync_directory_of(path: &Path) -> Result<(), SqlError> {
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(io)?;
    }
    Ok(())
}

/// The counter of the working copy at `path`, read without an actor. Fails
/// when the main file is missing or the counter was never initialised: such a
/// database is fenced, never created or re-seeded.
pub fn validate_working_copy(path: &Path) -> Result<u64, SqlError> {
    if !path.is_file() {
        return Err(SqlError::Unavailable);
    }
    read_seq(path)
}

/// SHA-256 (lowercase hex) of a whole file, which an open database can use.
pub fn hash_file(path: &Path) -> std::io::Result<String> {
    hash(SharedFile::open(path)?.reader())
}

/// [`hash_file`] of a private copy that no connection has open.
pub(crate) fn hash_private_file(path: &Path) -> std::io::Result<String> {
    hash(std::fs::File::open(path)?)
}

fn hash(mut reader: impl Read) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; READ_BUFFER];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// SHA-256 of the first `len` bytes of a file; `None` if it is shorter.
pub fn hash_prefix(path: &Path, len: u64) -> std::io::Result<Option<[u8; 32]>> {
    let file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut reader = file.take(len);
    let mut buffer = vec![0u8; 1 << 20];
    let mut seen = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        seen += read as u64;
    }
    Ok((seen == len).then(|| hasher.finalize().into()))
}

/// What the actor reports about its working copy, read right after a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalState {
    /// The in-file counter.
    pub seq: u64,
    /// Length of the committed part of the `-wal` file (0 when absent or
    /// empty): [`committed_wal_bytes`], not the file's size.
    pub wal_bytes: u64,
    /// Length of the main file, the checkpoint.
    pub main_bytes: u64,
}

/// Mode-driven request routing decision (`design §4`, `§6`, `§7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeAccess {
    PgMaster,
    /// Cutover in progress: writes refused 503; reads still served from Postgres/local cache.
    CuttingOver,
    /// Copy-back in progress: writes refused 503; reads/exports served only from the store-master working copy.
    CopyingBack,
    StoreMaster {
        epoch: i64,
        lease_valid_for_write: bool,
        lease_deadline: Option<Instant>,
    },
    Fenced,
}

/// Which database mode a request is served under. The one place the mode is
/// consulted: `None` gate (the default) means every database is served
/// exactly as before.
#[async_trait]
pub trait StoreMasterGate: Send + Sync {
    /// Whether the mode row says `store_master`. An error refuses the request
    /// (retryable); a node that cannot read the row never guesses.
    async fn is_store_master(&self, db: &DbRef<'_>) -> Result<bool, ModeError>;

    /// Every database whose mode row says `store_master`, for the uploader's
    /// startup and periodic recovery scan.
    async fn store_master_databases(&self) -> Result<Vec<DbKey>, ModeError>;

    /// Full mode access decision (pg-master, cutting-over, copying-back,
    /// store-master with lease deadline, or permanently fenced).
    async fn mode_access(&self, db: &DbRef<'_>) -> Result<ModeAccess, ModeError> {
        if self.is_store_master(db).await? {
            Ok(ModeAccess::StoreMaster {
                epoch: 1,
                lease_valid_for_write: true,
                lease_deadline: None,
            })
        } else {
            Ok(ModeAccess::PgMaster)
        }
    }

    /// Epoch owned by this node when serving `db` in `store_master`, sourced
    /// exclusively from the mode row / lease, never from the manifest (`design §7`).
    async fn store_master_epoch(&self, _db: &DbRef<'_>) -> Result<Option<i64>, ModeError> {
        Ok(None)
    }

    /// Local node identity owning store-master leases/working copies when known.
    fn owner_node(&self) -> Option<&str> {
        None
    }

    /// Whether reads/shadow scans should treat Postgres as the source (`PgMaster` or `CuttingOver`).
    async fn is_pg_master_source(&self, db: &DbRef<'_>) -> Result<bool, ModeError> {
        Ok(matches!(
            self.mode_access(db).await?,
            ModeAccess::PgMaster | ModeAccess::CuttingOver
        ))
    }

    /// Permanently fence `db` on this node after observing a higher epoch on
    /// the mode row or manifest (`design §7`).
    fn fence_epoch(&self, _db: &DbRef<'_>, _observed_higher_epoch: i64) {}

    /// Invalidate any cached mode or lease state for `db`.
    fn invalidate(&self, _db: &DbRef<'_>) {}

    /// Invalidate all cached mode/lease/fence state belonging to `space` (e.g. on space purge).
    fn invalidate_space(&self, _space: &str) {}

    /// Whether this gate enforces store-master write leases on unreadable
    /// control-DB fallbacks (`LeasedModeGate` = `true`).
    fn enforces_leases(&self) -> bool {
        false
    }

    /// Record a freshly reclaimed/acquired lease grant after store recovery so
    /// subsequent local writes can proceed immediately.
    fn record_lease(&self, _key: &super::shadow::DbKey, _grant: super::mode::LeaseGrant) {}
}

/// [`StoreMasterGate`] over the control database's `sql_store_mode`.
///
/// Reads the row on every call without a lease check; use [`LeasedModeGate`]
/// when enforcing lease expiry, owner matching, and epoch fencing.
pub struct ControlModeGate {
    control: RecoveringConnection,
    owner_node: Option<String>,
}

impl ControlModeGate {
    pub fn new(control: impl Into<RecoveringConnection>) -> Self {
        Self {
            control: control.into(),
            owner_node: None,
        }
    }

    pub fn with_owner_node(mut self, owner_node: impl Into<String>) -> Self {
        self.owner_node = Some(owner_node.into());
        self
    }
}

#[async_trait]
impl StoreMasterGate for ControlModeGate {
    async fn is_store_master(&self, db: &DbRef<'_>) -> Result<bool, ModeError> {
        Ok(read_mode(&self.control, db)
            .await?
            .is_some_and(|row| row.mode == StoreMode::StoreMaster))
    }

    async fn store_master_databases(&self) -> Result<Vec<DbKey>, ModeError> {
        let mut query = mode_row::Entity::find()
            .filter(mode_row::Column::Mode.eq(StoreMode::StoreMaster.as_str()));
        if let Some(owner) = &self.owner_node {
            query = query.filter(mode_row::Column::OwnerNode.eq(owner.clone()));
        }
        let rows = query
            .all(&self.control)
            .await
            .map_err(|error| ModeError::Db(error.to_string()))?;
        Ok(rows.into_iter().map(|r| (r.space, r.db_id)).collect())
    }

    async fn mode_access(&self, db: &DbRef<'_>) -> Result<ModeAccess, ModeError> {
        match read_mode(&self.control, db).await? {
            None => Ok(ModeAccess::PgMaster),
            Some(row) => match row.mode {
                StoreMode::PgMaster | StoreMode::Shadow => Ok(ModeAccess::PgMaster),
                StoreMode::CuttingOver => Ok(ModeAccess::CuttingOver),
                StoreMode::CopyingBack => {
                    if let Some(expected) = &self.owner_node {
                        if row.owner_node.as_deref() != Some(expected.as_str()) {
                            return Ok(ModeAccess::Fenced);
                        }
                    }
                    Ok(ModeAccess::CopyingBack)
                }
                StoreMode::OwnerLost => Ok(ModeAccess::Fenced),
                StoreMode::StoreMaster => {
                    if let Some(expected) = &self.owner_node {
                        if row.owner_node.as_deref() != Some(expected.as_str()) {
                            return Ok(ModeAccess::Fenced);
                        }
                    }
                    Ok(ModeAccess::StoreMaster {
                        epoch: row.epoch,
                        lease_valid_for_write: true,
                        lease_deadline: None,
                    })
                }
            },
        }
    }

    async fn store_master_epoch(&self, db: &DbRef<'_>) -> Result<Option<i64>, ModeError> {
        Ok(read_mode(&self.control, db)
            .await?
            .filter(|row| {
                row.mode == StoreMode::StoreMaster
                    && self
                        .owner_node
                        .as_deref()
                        .is_none_or(|expected| row.owner_node.as_deref() == Some(expected))
            })
            .map(|row| row.epoch))
    }

    fn owner_node(&self) -> Option<&str> {
        self.owner_node.as_deref()
    }
}

#[derive(Clone)]
struct CachedMode {
    row: ModeRow,
    lease: Option<LeaseGrant>,
    _checked_at: Instant,
}

/// Lease-enforcing [`StoreMasterGate`] with monotonic lease caching and
/// sticky higher-epoch fencing (`design §7`).
pub struct LeasedModeGate {
    conn: RecoveringConnection,
    node_id: String,
    ttl: Duration,
    safety_margin: Duration,
    cache: Mutex<HashMap<DbKey, CachedMode>>,
    leases: Mutex<HashMap<DbKey, LeaseGrant>>,
    fenced_epochs: Mutex<HashMap<DbKey, i64>>,
}

impl LeasedModeGate {
    pub fn new(conn: impl Into<RecoveringConnection>, node_id: impl Into<String>) -> Self {
        Self {
            conn: conn.into(),
            node_id: node_id.into(),
            ttl: DEFAULT_LEASE_TTL,
            safety_margin: DEFAULT_LEASE_SAFETY_MARGIN,
            cache: Mutex::new(HashMap::new()),
            leases: Mutex::new(HashMap::new()),
            fenced_epochs: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_lease_bounds(mut self, ttl: Duration, safety_margin: Duration) -> Self {
        self.ttl = ttl;
        self.safety_margin = safety_margin;
        self
    }

    fn key(db: &DbRef<'_>) -> DbKey {
        (db.space.to_owned(), db.db_id.to_owned())
    }

    /// Install a freshly acquired lease grant (for cutover, reclaim, or tests)
    /// and clear any fence at a strictly lower epoch.
    pub fn record_lease_grant(&self, key: DbKey, grant: LeaseGrant) {
        let mut fenced = self
            .fenced_epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if fenced.get(&key).is_some_and(|fe| *fe < grant.epoch) {
            fenced.remove(&key);
        }
        if fenced.get(&key).is_some_and(|fe| *fe >= grant.epoch) {
            return;
        }
        drop(fenced);

        let epoch = grant.epoch;
        let holder = grant.holder.clone();
        let expires_at = grant.expires_at.clone();
        self.leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.clone(), grant.clone());
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(
            key,
            CachedMode {
                row: ModeRow {
                    mode: StoreMode::StoreMaster,
                    epoch,
                    owner_node: Some(holder.clone()),
                    lease_holder: Some(holder),
                    lease_expires_at: Some(expires_at),
                    mode_changed_at: String::new(),
                    cutover_revision: None,
                    owner_lost_evidence: None,
                },
                lease: Some(grant),
                _checked_at: Instant::now(),
            },
        );
    }

    pub fn is_fenced(&self, key: &DbKey) -> bool {
        self.fenced_epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(key)
    }

    /// Renew the lease for `db` at `expected_epoch`. On `Stale`, invalidates
    /// cached state and fences if the control row moved to a higher epoch or
    /// another owner (`design §7`). On transient control-DB errors, preserves a
    /// cached lease only while its monotonic `safe_until` has not elapsed.
    pub async fn renew_lease(
        &self,
        db: &DbRef<'_>,
        expected_epoch: i64,
    ) -> Result<LeaseGrant, ModeError> {
        let key = Self::key(db);
        match acquire_or_renew_lease(
            &self.conn,
            db,
            &self.node_id,
            expected_epoch,
            self.ttl,
            self.safety_margin,
        )
        .await
        {
            Ok(grant) => {
                self.record_lease_grant(key, grant.clone());
                Ok(grant)
            }
            Err(ModeError::Stale) => {
                self.invalidate(db);
                if let Ok(Some(row)) = read_mode(&self.conn, db).await {
                    if row.epoch > expected_epoch
                        || (row.mode == StoreMode::StoreMaster
                            && row.owner_node.as_deref() != Some(self.node_id.as_str()))
                    {
                        self.fence_epoch(db, row.epoch.max(expected_epoch + 1));
                    }
                } else {
                    self.fence_epoch(db, expected_epoch + 1);
                }
                Err(ModeError::Stale)
            }
            Err(other) => {
                let still_valid = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&key)
                    .and_then(|c| c.lease.as_ref())
                    .is_some_and(|g| g.epoch == expected_epoch && g.is_valid_at(Instant::now()));
                if !still_valid {
                    self.invalidate(db);
                }
                Err(other)
            }
        }
    }

    /// Renew all owned `store_master` leases known from the local cache and,
    /// when `include_control_scan` is set, the control database's
    /// `sql_store_mode` rows. Returns keys whose lease was lost (`Stale`) or
    /// failed past its monotonic safety margin so the caller can close open
    /// actors (`design §7`).
    pub async fn renew_owned_leases(&self, include_control_scan: bool) -> Vec<DbKey> {
        let mut targets: HashMap<DbKey, i64> = HashMap::new();
        {
            let fenced = self
                .fenced_epochs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (key, cached) in cache.iter() {
                if cached.row.mode == StoreMode::StoreMaster
                    && cached.row.owner_node.as_deref() == Some(self.node_id.as_str())
                    && !fenced.get(key).is_some_and(|fe| *fe >= cached.row.epoch)
                {
                    targets.insert(key.clone(), cached.row.epoch);
                }
            }
        }
        if include_control_scan {
            if let Ok(rows) = mode_row::Entity::find()
                .filter(mode_row::Column::Mode.eq(StoreMode::StoreMaster.as_str()))
                .filter(mode_row::Column::OwnerNode.eq(self.node_id.clone()))
                .all(&self.conn)
                .await
            {
                let fenced = self
                    .fenced_epochs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for row in rows {
                    let key = (row.space, row.db_id);
                    if !fenced.get(&key).is_some_and(|fe| *fe >= row.epoch) {
                        targets.entry(key).or_insert(row.epoch);
                    }
                }
            }
        }

        let mut lost = Vec::new();
        for (key, epoch) in targets {
            let db = DbRef {
                space: &key.0,
                db_id: &key.1,
            };
            match self.renew_lease(&db, epoch).await {
                Ok(_) => {}
                Err(ModeError::Stale) => lost.push(key),
                Err(_) => {
                    let valid = self
                        .cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&key)
                        .and_then(|c| c.lease.as_ref())
                        .is_some_and(|g| g.epoch == epoch && g.is_valid_at(Instant::now()));
                    if !valid {
                        self.invalidate(&db);
                        lost.push(key);
                    }
                }
            }
        }
        lost
    }
}

/// Spawn the periodic store-master lease heartbeat renewal task (`design §7`).
///
/// Renews owned leases every `interval` (`DEFAULT_LEASE_RENEW_INTERVAL` = 10 s),
/// invokes `on_lost(key)` whenever renewal returns `Stale` or fails past its
/// safety margin so open actors are closed cleanly, and stops when `shutdown` fires.
pub fn spawn_lease_heartbeat<F, Fut>(
    gate: Arc<LeasedModeGate>,
    interval: Duration,
    include_control_scan: bool,
    mut on_lost: F,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(DbKey) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    tokio::spawn(async move {
        let start = tokio::time::Instant::now() + interval;
        let mut ticker = tokio::time::interval_at(start, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = ticker.tick() => {
                    let lost = gate.renew_owned_leases(include_control_scan).await;
                    for key in lost {
                        on_lost(key).await;
                    }
                }
            }
        }
    })
}

#[async_trait]
impl StoreMasterGate for LeasedModeGate {
    async fn is_store_master(&self, db: &DbRef<'_>) -> Result<bool, ModeError> {
        Ok(matches!(
            self.mode_access(db).await?,
            ModeAccess::StoreMaster { .. }
        ))
    }

    async fn store_master_databases(&self) -> Result<Vec<DbKey>, ModeError> {
        let rows = mode_row::Entity::find()
            .filter(mode_row::Column::Mode.eq(StoreMode::StoreMaster.as_str()))
            .filter(mode_row::Column::OwnerNode.eq(self.node_id.clone()))
            .all(&self.conn)
            .await
            .map_err(|error| ModeError::Db(error.to_string()))?;
        let fenced = self
            .fenced_epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(rows
            .into_iter()
            .filter(|r| {
                !fenced
                    .get(&(r.space.clone(), r.db_id.clone()))
                    .is_some_and(|fe| *fe >= r.epoch)
            })
            .map(|r| (r.space, r.db_id))
            .collect())
    }

    async fn mode_access(&self, db: &DbRef<'_>) -> Result<ModeAccess, ModeError> {
        let key = Self::key(db);
        let now = Instant::now();
        let fenced_epoch = self
            .fenced_epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .copied();

        if let Some(cached) = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned()
        {
            if fenced_epoch.is_some_and(|fe| fe >= cached.row.epoch) {
                return Ok(ModeAccess::Fenced);
            }
            if cached.row.mode == StoreMode::StoreMaster
                && cached.row.owner_node.as_deref() == Some(self.node_id.as_str())
            {
                if let Some(grant) = &cached.lease {
                    if grant.epoch == cached.row.epoch && grant.is_valid_at(now) {
                        return Ok(ModeAccess::StoreMaster {
                            epoch: cached.row.epoch,
                            lease_valid_for_write: true,
                            lease_deadline: Some(grant.safe_until),
                        });
                    }
                }
            }
        }

        let row = match read_mode(&self.conn, db).await {
            Ok(row) => row,
            // A fenced database stays fenced whatever the control database
            // can tell us; only an unfenced one surfaces the read error.
            Err(_) if fenced_epoch.is_some() => return Ok(ModeAccess::Fenced),
            Err(error) => return Err(error),
        };
        let Some(row) = row else {
            return Ok(ModeAccess::PgMaster);
        };

        match row.mode {
            StoreMode::PgMaster | StoreMode::Shadow => {
                self.leases
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key);
                if fenced_epoch.is_some_and(|fe| fe <= row.epoch) {
                    self.fenced_epochs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&key);
                }
                if fenced_epoch.is_some_and(|fe| fe > row.epoch) {
                    Ok(ModeAccess::Fenced)
                } else {
                    Ok(ModeAccess::PgMaster)
                }
            }
            StoreMode::CuttingOver => {
                self.leases
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key);
                if fenced_epoch.is_some_and(|fe| fe >= row.epoch) {
                    Ok(ModeAccess::Fenced)
                } else {
                    Ok(ModeAccess::CuttingOver)
                }
            }
            StoreMode::CopyingBack => {
                if fenced_epoch.is_some_and(|fe| fe >= row.epoch)
                    || row.owner_node.as_deref() != Some(self.node_id.as_str())
                {
                    self.fence_epoch(db, row.epoch);
                    Ok(ModeAccess::Fenced)
                } else {
                    Ok(ModeAccess::CopyingBack)
                }
            }
            StoreMode::OwnerLost => {
                self.leases
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key);
                Ok(ModeAccess::Fenced)
            }
            StoreMode::StoreMaster => {
                if fenced_epoch.is_some_and(|fe| fe >= row.epoch) {
                    return Ok(ModeAccess::Fenced);
                }
                if row.owner_node.as_deref() != Some(self.node_id.as_str()) {
                    self.fence_epoch(db, row.epoch);
                    return Ok(ModeAccess::Fenced);
                }
                let grant = {
                    let mut leases = self
                        .leases
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match leases.get(&key) {
                        Some(g)
                            if g.epoch == row.epoch
                                && g.holder == self.node_id
                                && row.lease_holder.as_deref() == Some(self.node_id.as_str()) =>
                        {
                            Some(g.clone())
                        }
                        Some(_) => {
                            leases.remove(&key);
                            None
                        }
                        None => None,
                    }
                };
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let lease_valid_for_write = grant.as_ref().is_some_and(|g| g.is_valid_at(now));
                let lease_deadline = grant.as_ref().map(|g| g.safe_until);
                let epoch = row.epoch;
                cache.insert(
                    key,
                    CachedMode {
                        row,
                        lease: grant,
                        _checked_at: now,
                    },
                );
                Ok(ModeAccess::StoreMaster {
                    epoch,
                    lease_valid_for_write,
                    lease_deadline,
                })
            }
        }
    }

    async fn store_master_epoch(&self, db: &DbRef<'_>) -> Result<Option<i64>, ModeError> {
        match self.mode_access(db).await? {
            ModeAccess::StoreMaster { epoch, .. } => Ok(Some(epoch)),
            _ => Ok(None),
        }
    }

    fn fence_epoch(&self, db: &DbRef<'_>, observed_higher_epoch: i64) {
        let key = Self::key(db);
        let mut fenced = self
            .fenced_epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fenced
            .entry(key.clone())
            .and_modify(|e| *e = (*e).max(observed_higher_epoch))
            .or_insert(observed_higher_epoch);
        drop(fenced);
        self.leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }

    fn invalidate(&self, db: &DbRef<'_>) {
        let key = Self::key(db);
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }

    fn owner_node(&self) -> Option<&str> {
        Some(&self.node_id)
    }

    fn invalidate_space(&self, space: &str) {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|key, _| key.0 != space);
        self.leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|key, _| key.0 != space);
        self.fenced_epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|key, _| key.0 != space);
    }

    fn enforces_leases(&self) -> bool {
        true
    }

    fn record_lease(&self, key: &DbKey, grant: LeaseGrant) {
        self.record_lease_grant(key.clone(), grant);
    }
}

/// Identity of a file as far as a cached hash may trust it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    len: u64,
    modified: Option<std::time::SystemTime>,
    inode: u64,
}

impl FileId {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(meta);
        #[cfg(not(unix))]
        let inode = 0;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            inode,
        }
    }
}

/// Where the last successful publish of a database ended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Published {
    cid: String,
    wal_end_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingCommit {
    seq: u64,
    cid: String,
    wal_bytes: u64,
    main_bytes: u64,
    at: Instant,
}

#[derive(Default)]
struct Entry {
    cid: Option<(FileId, String)>,
    marks: Vec<WalMark>,
    published: Option<Published>,
    pending_commits: VecDeque<PendingCommit>,
    oldest_unpublished_at: Option<Instant>,
    unpublished_bytes: u64,
    /// Un-uploaded WAL bytes that local rotations folded into the main file
    /// since the last publish that covers them.
    rotated_unpublished_bytes: u64,
    /// The counter value right after the most recent such rotation.
    last_rotation_seq: Option<u64>,
}

/// Per-database memory of the local working copies: the checkpoint hash by
/// file identity, the WAL marks the source recorded, and where the last
/// publish ended. All of it is a cache: losing it (a restart) costs a rehash
/// and a cumulative segment instead of a delta, never correctness.
#[derive(Default)]
pub struct LocalFiles {
    entries: Mutex<HashMap<DbKey, Entry>>,
    /// Timestamp when the current uninterrupted object-store outage began.
    store_outage_since: Mutex<Option<Instant>>,
}

impl LocalFiles {
    fn with<T>(&self, key: &DbKey, f: impl FnOnce(&mut Entry) -> T) -> T {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(entries.entry(key.clone()).or_default())
    }

    /// The hash of the main file at `path`, rehashed only when its identity
    /// (length, mtime, inode) changed or [`Self::invalidate`] ran. Blocking:
    /// call from `spawn_blocking`.
    pub fn checkpoint_cid(&self, key: &DbKey, path: &Path) -> std::io::Result<String> {
        let id = FileId::of(&std::fs::metadata(path)?);
        if let Some(cid) = self.with(key, |e| {
            e.cid
                .as_ref()
                .filter(|(cached, _)| *cached == id)
                .map(|(_, cid)| cid.clone())
        }) {
            return Ok(cid);
        }
        let cid = hash_file(path)?;
        // The file may have moved while it was hashed; the next call sees a
        // different identity then.
        let after = FileId::of(&std::fs::metadata(path)?);
        if after == id {
            self.with(key, |e| e.cid = Some((id, cid.clone())));
        }
        Ok(cid)
    }

    /// The last checkpoint hash cached for `key`, whatever file it was read
    /// from: the main file's hash before a rotation that has already run.
    pub fn cached_cid(&self, key: &DbKey) -> Option<String> {
        self.with(key, |e| e.cid.as_ref().map(|(_, cid)| cid.clone()))
    }

    /// Forget the cached hash (the main file is about to change or was
    /// replaced).
    pub fn invalidate(&self, key: &DbKey) {
        self.with(key, |e| e.cid = None);
    }

    /// Forget everything known about the databases of `space`: its working
    /// copies were deleted (a purge), and a space of the same id created later
    /// must not inherit a hash, a WAL mark or a published position.
    pub fn forget_space(&self, space: &str) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|key, _| key.0 != space);
    }

    /// Forget everything known about one database: its working copy was
    /// replaced wholesale (a recovery), so no hash, WAL mark, published
    /// position or pending commit of the old file applies to the new one.
    pub fn forget(&self, key: &DbKey) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(key);
    }

    /// Record the start of an uninterrupted object-store outage at `now`
    /// (idempotent until [`Self::clear_store_outage`] runs).
    pub fn record_store_outage(&self, now: Instant) {
        let mut guard = self
            .store_outage_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get_or_insert(now);
    }

    /// Clear the active object-store outage timer once a store operation succeeds.
    pub fn clear_store_outage(&self) {
        *self
            .store_outage_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// When the current object-store outage began, if any.
    pub fn store_outage_since(&self) -> Option<Instant> {
        *self
            .store_outage_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether an active object-store outage has persisted at least `deadline`
    /// by `now`.
    pub fn store_outage_exceeded(&self, now: Instant, deadline: Duration) -> bool {
        let guard = self
            .store_outage_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.is_some_and(|since| now.saturating_duration_since(since) >= deadline)
    }

    /// Whether anything is remembered about the databases of `space`.
    #[cfg(test)]
    pub fn knows_space(&self, space: &str) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .any(|key| key.0 == space)
    }

    /// Remember where the WAL of `mark.revision` ended.
    pub fn record_mark(&self, key: &DbKey, mark: WalMark) {
        self.with(key, |e| {
            e.marks.retain(|m| m.revision != mark.revision);
            e.marks.push(mark);
            if e.marks.len() > MARKS_KEPT {
                e.marks.remove(0);
            }
        });
    }

    /// The marks recorded for `revisions`.
    pub fn marks(&self, key: &DbKey, revisions: &[i64]) -> Vec<WalMark> {
        self.with(key, |e| {
            e.marks
                .iter()
                .filter(|m| revisions.contains(&m.revision))
                .cloned()
                .collect()
        })
    }

    fn ahead_bytes_for(
        published: Option<&Published>,
        cid: &str,
        wal_bytes: u64,
        main_bytes: u64,
    ) -> u64 {
        match published {
            Some(p) if p.cid == cid => wal_bytes.saturating_sub(p.wal_end_bytes),
            _ => main_bytes.saturating_add(wal_bytes),
        }
    }

    /// Un-uploaded bytes for the backlog bound (`design §5.4`): the WAL past
    /// the last publish on the same checkpoint, or, on another checkpoint,
    /// the WAL plus what local rotations folded in unpublished. Unlike
    /// [`Self::ahead_bytes_for`], an already-published main file is never
    /// counted, so a large healthy database is not held back by its size.
    fn backlog_bytes_for(
        published: Option<&Published>,
        rotated_unpublished_bytes: u64,
        cid: &str,
        wal_bytes: u64,
    ) -> u64 {
        match published {
            Some(p) if p.cid == cid => wal_bytes.saturating_sub(p.wal_end_bytes),
            _ => rotated_unpublished_bytes.saturating_add(wal_bytes),
        }
    }

    /// A local rotation folded the WAL into the main file and moved the
    /// counter to `post_rotation_seq`. The part of that WAL not yet uploaded
    /// stays in the backlog until a publish at or past the rotation lands.
    pub fn record_local_rotation(
        &self,
        key: &DbKey,
        pre_rotation_cid: Option<&str>,
        pre_rotation_wal_bytes: u64,
        post_rotation_seq: u64,
        now: Instant,
    ) {
        self.with(key, |e| {
            let unuploaded = match (&e.published, pre_rotation_cid) {
                (Some(p), Some(cid)) if p.cid == cid => {
                    pre_rotation_wal_bytes.saturating_sub(p.wal_end_bytes)
                }
                _ => pre_rotation_wal_bytes,
            };
            e.rotated_unpublished_bytes = e.rotated_unpublished_bytes.saturating_add(unuploaded);
            e.last_rotation_seq = Some(post_rotation_seq);
            e.unpublished_bytes = e.rotated_unpublished_bytes;
            if e.unpublished_bytes > 0 {
                e.oldest_unpublished_at.get_or_insert(now);
            }
        });
    }

    /// A publish landed: its snapshot hash and the WAL bytes it carried.
    /// Databases this registry has never read are ignored, so a Postgres
    /// database's publish leaves no entry behind.
    pub fn set_published(&self, key: &DbKey, cid: &str, seq: u64) {
        let Ok(revision) = i64::try_from(seq) else {
            return;
        };
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = entries.get_mut(key) else {
            return;
        };
        let wal_end_bytes = entry
            .marks
            .iter()
            .find(|m| m.revision == revision && m.checkpoint_content_hash == cid)
            .map(|m| m.wal_end_bytes)
            .or_else(|| {
                entry
                    .pending_commits
                    .iter()
                    .find(|c| c.seq == seq && c.cid == cid)
                    .map(|c| c.wal_bytes)
            })
            .unwrap_or(0);
        // Only a publish at or past the rotation carries the folded bytes; an
        // earlier one landing late (same pre-rotation checkpoint) does not.
        if entry.last_rotation_seq.is_none_or(|rot| seq >= rot) {
            entry.rotated_unpublished_bytes = 0;
            entry.last_rotation_seq = None;
        }
        entry.published = Some(Published {
            cid: cid.to_owned(),
            wal_end_bytes,
        });
        while entry.pending_commits.front().is_some_and(|c| c.seq <= seq) {
            entry.pending_commits.pop_front();
        }
        if let Some(last) = entry.pending_commits.back() {
            entry.unpublished_bytes = Self::backlog_bytes_for(
                entry.published.as_ref(),
                entry.rotated_unpublished_bytes,
                &last.cid,
                last.wal_bytes,
            );
            entry.oldest_unpublished_at = entry.pending_commits.front().map(|c| c.at);
        } else {
            let latest_mark_wal_end = entry
                .marks
                .iter()
                .filter(|m| m.checkpoint_content_hash == cid && m.revision > revision)
                .map(|m| m.wal_end_bytes)
                .max()
                .unwrap_or(wal_end_bytes);
            let remaining = latest_mark_wal_end
                .saturating_sub(wal_end_bytes)
                .saturating_add(entry.rotated_unpublished_bytes);
            entry.unpublished_bytes = remaining;
            if remaining == 0 {
                entry.oldest_unpublished_at = None;
            }
        }
    }

    /// Record a committed local write `(seq, cid, wal_bytes, main_bytes)` at `now`,
    /// returning the current `ahead_bytes` (the uploader's wake-up figure)
    /// and advancing the unpublished queue by the backlog figure
    /// ([`Self::backlog_bytes_for`]) cleanly when partial publishes land
    /// (`design §5.4`).
    pub fn record_local_commit(
        &self,
        key: &DbKey,
        seq: u64,
        cid: &str,
        wal_bytes: u64,
        main_bytes: u64,
        now: Instant,
    ) -> u64 {
        self.with(key, |e| {
            let ahead = Self::ahead_bytes_for(e.published.as_ref(), cid, wal_bytes, main_bytes);
            let backlog = Self::backlog_bytes_for(
                e.published.as_ref(),
                e.rotated_unpublished_bytes,
                cid,
                wal_bytes,
            );
            if backlog > 0 {
                if let Some(last) = e.pending_commits.back_mut().filter(|c| c.seq == seq) {
                    last.cid = cid.to_owned();
                    last.wal_bytes = wal_bytes;
                    last.main_bytes = main_bytes;
                } else {
                    e.pending_commits.push_back(PendingCommit {
                        seq,
                        cid: cid.to_owned(),
                        wal_bytes,
                        main_bytes,
                        at: now,
                    });
                }
                e.oldest_unpublished_at = e.pending_commits.front().map(|c| c.at);
            } else {
                e.pending_commits.clear();
                e.oldest_unpublished_at = None;
            }
            e.unpublished_bytes = backlog;
            ahead
        })
    }

    /// Record local un-uploaded backlog bytes for `key` (`design §5.4`),
    /// preserving the oldest unpublished commit timestamp while bytes remain.
    pub fn record_local_backlog(&self, key: &DbKey, unpublished_bytes: u64, now: Instant) {
        self.with(key, |e| {
            e.unpublished_bytes = unpublished_bytes;
            if unpublished_bytes == 0 {
                e.pending_commits.clear();
                e.oldest_unpublished_at = None;
            } else {
                e.oldest_unpublished_at.get_or_insert(now);
            }
        });
    }

    /// Whether either the per-database un-uploaded byte limit or age limit has
    /// been reached (`design §5.4`), checked before starting a write.
    pub fn backlog_exceeded(
        &self,
        key: &DbKey,
        now: Instant,
        max_age: Duration,
        max_bytes: u64,
    ) -> bool {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = entries.get(key) else {
            return false;
        };
        if max_bytes > 0 && entry.unpublished_bytes >= max_bytes {
            return true;
        }
        max_age > Duration::ZERO
            && entry
                .oldest_unpublished_at
                .is_some_and(|oldest| now.saturating_duration_since(oldest) >= max_age)
    }

    /// Bytes the store is behind by, as far as this process knows: the WAL
    /// bytes past the last publish on the same checkpoint, or the whole
    /// checkpoint plus WAL when the checkpoint changed or nothing has been
    /// published since the process started.
    pub fn ahead_bytes(&self, key: &DbKey, cid: &str, wal_bytes: u64, main_bytes: u64) -> u64 {
        self.with(key, |e| {
            Self::ahead_bytes_for(e.published.as_ref(), cid, wal_bytes, main_bytes)
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod rig;
