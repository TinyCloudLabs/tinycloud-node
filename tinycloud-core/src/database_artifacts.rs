use std::{future::Future, sync::Arc};
pub mod chunks;
#[cfg(test)]
mod fenced_delta_tests;
#[cfg(feature = "sqlite")]
mod sqlite;

use async_trait::async_trait;
use sea_orm::{
    sea_query::{Expr, Func, OnConflict},
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, QueryFilter, QuerySelect, SqlErr,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    at_rest::{
        self, AtRestMode, AtRestSource, AtRestView, BlobIdentity, DataKey, DataKeyError,
        DataKeyProvider, EnvelopeError, Header, PayloadEncoding, SegmentOpener, SqlManifestPart,
        HEADER_LEN,
    },
    hash::{hash, Blake3Hasher},
    models::{database_artifact, sql_wal_mark},
};

#[derive(Debug, Clone)]
pub struct DatabaseArtifact {
    pub payload: Vec<u8>,
    pub content_hash: String,
    pub revision: i64,
    pub size_bytes: i64,
    pub updated_at: String,
    pub backend: String,
    pub storage_mode: String,
    pub checkpoint_content_hash: String,
    pub delta_payload: Option<Vec<u8>>,
    pub delta_content_hash: Option<String>,
    pub delta_size_bytes: i64,
}

/// What the caller's local database state derives from, asserted at save time.
///
/// The revision compare-and-swap below is a CONCURRENCY guard only: both saves
/// re-read the current revision, so a writer that is merely *stale* — an actor
/// holding a database it hydrated from an older checkpoint, running alone —
/// reads the current revision, matches it, and overwrites the newer durable
/// state. Carrying the base the caller actually derives from turns that into a
/// lineage check the stale writer cannot pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactExpectation {
    /// No lineage assertion: replace whatever is durable. For callers that
    /// deliberately overwrite unrelated content (DuckDB `import_db`).
    Any,
    /// The caller derives from NO durable artifact, so it may only create one.
    /// A row appearing in the meantime means the caller's empty database would
    /// clobber content it never read.
    Absent,
    /// The caller derives from exactly this checkpoint. `checkpoint_content_hash`
    /// (not `content_hash`) is the anchor: a WAL delta advances the revision and
    /// the logical hash while leaving the base checkpoint — and therefore the
    /// bytes the caller actually hydrated — unchanged.
    Derived {
        revision: i64,
        checkpoint_content_hash: String,
    },
}

impl ArtifactExpectation {
    /// The expectation a caller carries after committing `revision` on top of
    /// the same base checkpoint (a WAL delta save).
    pub fn advanced_to(&self, revision: i64) -> Self {
        match self {
            Self::Derived {
                checkpoint_content_hash,
                ..
            } => Self::Derived {
                revision,
                checkpoint_content_hash: checkpoint_content_hash.clone(),
            },
            other => other.clone(),
        }
    }

    /// Reject before touching durable state when the base is already known to
    /// differ. The atomic check is the update's `WHERE` clause or, for `Absent`,
    /// the create's primary key. Details: TC-2214
    fn check(&self, existing: Option<(i64, &str)>) -> Result<(), DatabaseArtifactError> {
        let conflict = match (self, existing) {
            (Self::Any, _) => false,
            (Self::Absent, existing) => existing.is_some(),
            (Self::Derived { .. }, None) => true,
            (
                Self::Derived {
                    revision,
                    checkpoint_content_hash,
                },
                Some((current_revision, current_hash)),
            ) => *revision != current_revision || checkpoint_content_hash != current_hash,
        };
        if conflict {
            return Err(DatabaseArtifactError::StaleLineage);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaSave {
    pub revision: i64,
    pub size_bytes: i64,
    pub delta_size_bytes: i64,
}

/// Where the stored WAL of one revision ended (`sql_wal_mark`, contract 4.5).
/// The shadow uploader carves the bytes between two marks of one checkpoint
/// out of the cumulative WAL and uploads only those.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalMark {
    pub revision: i64,
    pub checkpoint_content_hash: String,
    /// Length of the stored WAL at `revision`.
    pub wal_end_bytes: u64,
    /// SHA-256 of the WAL bytes `[0, wal_end_bytes)`.
    pub wal_prefix_sha256: [u8; 32],
}

#[derive(Debug, thiserror::Error)]
pub enum DatabaseArtifactError {
    #[error("space_deleted")]
    SpaceDeleted,
    #[error("space lifecycle unavailable")]
    LifecycleUnavailable,
    #[error("database artifact storage error: {0}")]
    Db(DbErr),
    #[error("artifact storage limit reached")]
    StorageLimit,
    #[error("database artifact replacement is in progress")]
    ReplacementBusy,
    #[error("database artifact is frozen")]
    Frozen,
    #[error("database artifact payload too large: {0} bytes")]
    PayloadTooLarge(u64),
    /// A payload larger than the repository's single-statement write limit
    /// (TC-2961). Refused before any statement; nothing was written.
    #[error("database artifact payload of {bytes} bytes exceeds the {limit}-byte write limit")]
    WriteLimitExceeded { bytes: u64, limit: u64 },
    /// A stored part larger than the repository's read limit (TC-2961).
    /// Refused before any payload byte was read.
    #[error("database artifact {part} exceeds the read limit")]
    ReadLimitExceeded { part: &'static str },
    #[error("database artifact backend error: {0}")]
    Backend(String),
    #[error("database artifact checkpoint is missing")]
    MissingCheckpoint,
    #[error("database artifact backend does not support incremental persistence")]
    IncrementalPersistenceUnsupported,
    #[error("database artifact was written from a superseded checkpoint")]
    StaleLineage,
    #[error("database artifact changed while it was being read")]
    ArtifactChanged,
    #[error("database artifact {part} failed its content hash")]
    HashMismatch { part: &'static str },
    #[error("database artifact {part} is {actual} bytes, expected {expected}")]
    SizeMismatch {
        part: &'static str,
        expected: u64,
        actual: u64,
    },
    /// The sink handed to [`DatabaseArtifactRepository::read_chunks`] refused
    /// the bytes; the message is the sink's own.
    #[error("{0}")]
    Sink(String),
    /// The at-rest keys a sealed write or read needs are not available now:
    /// locked, the encrypt gate closed, or the key store failed. Nothing was
    /// written and nothing was read as plaintext. Callers answer 503.
    #[error("database artifact at-rest keys are unavailable")]
    AtRestUnavailable,
    /// A sealed part did not open: tampered, truncated, moved from another
    /// artifact, revision or space, or naming a key its space never had.
    /// Never read as legacy plaintext. Callers answer 500.
    #[error("database artifact {part} failed its at-rest integrity check")]
    AtRestIntegrity { part: &'static str },
    /// A part stored in a later at-rest format than this build reads. The
    /// marker is unauthenticated, so this fails closed exactly like an
    /// integrity failure. Callers answer 500.
    #[error("database artifact {part} uses unsupported at-rest format version {version}; upgrade the node")]
    AtRestUnsupported { part: &'static str, version: u8 },
    /// A legacy plaintext part read in `strict` mode. Callers answer 500.
    #[error("database artifact {part} is legacy plaintext, which strict at-rest mode refuses")]
    LegacyPlaintextRefused { part: &'static str },
}

/// A key-store failure while reading a sealed part. A key the space never
/// had is an integrity failure of the part; anything else means the keys
/// are unavailable now.
fn read_key_error(part: ArtifactPart, error: DataKeyError) -> DatabaseArtifactError {
    key_error_at(part.as_str(), error)
}

/// [`read_key_error`] for a sealed item named `role`.
fn key_error_at(role: &'static str, error: DataKeyError) -> DatabaseArtifactError {
    match error {
        DataKeyError::UnknownKey { .. } | DataKeyError::SpacePurged => {
            tracing::info!(
                role,
                "Sealed database artifact names a data key its space does not have"
            );
            DatabaseArtifactError::AtRestIntegrity { part: role }
        }
        error => {
            tracing::info!(role, %error, "At-rest keys unavailable for a sealed database artifact");
            DatabaseArtifactError::AtRestUnavailable
        }
    }
}

/// An envelope failure on a sealed part: `Unsupported` keeps its operator
/// message, everything else is an integrity failure. Both fail closed.
fn envelope_error(part: ArtifactPart, error: EnvelopeError) -> DatabaseArtifactError {
    envelope_error_at(part.as_str(), error)
}

/// [`envelope_error`] for a sealed item named `role`.
fn envelope_error_at(role: &'static str, error: EnvelopeError) -> DatabaseArtifactError {
    match error {
        EnvelopeError::Unsupported { version } => {
            tracing::info!(
                role,
                version,
                "Database artifact uses an unsupported at-rest format; upgrade the node"
            );
            DatabaseArtifactError::AtRestUnsupported {
                part: role,
                version,
            }
        }
        error => {
            tracing::info!(role, %error, "Database artifact failed its at-rest integrity check");
            DatabaseArtifactError::AtRestIntegrity { part: role }
        }
    }
}

impl From<DbErr> for DatabaseArtifactError {
    fn from(error: DbErr) -> Self {
        use sea_orm::error::{RuntimeErr, SqlxError};
        let (replacement_busy, frozen) = match &error {
            DbErr::Conn(RuntimeErr::SqlxError(SqlxError::Database(error)))
            | DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(error)))
            | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(error))) => (
                error.code().as_deref() == Some("TC001") && error.message() == "TC2917_BUSY",
                error.code().as_deref() == Some("TC002")
                    || error.message().contains("TC1491_FROZEN"),
            ),
            _ => (false, error.to_string().contains("TC1491_FROZEN")),
        };
        if frozen {
            Self::Frozen
        } else if replacement_busy {
            Self::ReplacementBusy
        } else if error.to_string().contains("TC2917_QUOTA") {
            Self::StorageLimit
        } else if error.to_string().contains("TC2917_LAYOUT") {
            Self::StaleLineage
        } else {
            Self::Db(error)
        }
    }
}

/// The stored metadata of one artifact row: everything but the payload bytes.
///
/// Reading it never touches the `payload` / `delta_payload` columns, so its
/// cost is independent of the artifact's size. It is what an existence check
/// or a size comparison needs, and what [`DatabaseArtifactRepository::read_chunks`]
/// pins a streamed read to.
///
/// At rest (TC-887): sizes and hashes here describe the PLAINTEXT database
/// file whatever the encoding, so quota and growth checks read them as
/// before; they are also part of what a sealed part is bound to. A TCE1 part
/// stores `at_rest::ciphertext_len(size)` bytes, which the streamed read
/// slices and decodes before hashing.
#[derive(Debug, Clone, PartialEq, Eq, sea_orm::FromQueryResult)]
pub struct ArtifactMeta {
    pub revision: i64,
    pub size_bytes: i64,
    pub content_hash: String,
    pub checkpoint_content_hash: String,
    pub checkpoint_size_bytes: i64,
    pub delta_content_hash: Option<String>,
    pub delta_size_bytes: i64,
    pub updated_at: String,
    pub storage_mode: String,
    pub backend: String,
    /// How `payload` is stored (`at_rest::PayloadEncoding::from_column`).
    pub payload_encoding: Option<i16>,
    /// How `delta_payload` is stored.
    pub delta_encoding: Option<i16>,
    /// The row's manifest tag (80 bytes when present): checked before any
    /// part is read (`docs/at-rest/INTERFACES.md` §8).
    pub manifest: Option<Vec<u8>>,
}

impl ArtifactMeta {
    /// Whether the row carries a WAL delta next to its checkpoint.
    pub fn has_delta(&self) -> bool {
        self.delta_content_hash.is_some()
    }
}

/// Which stored column a streamed byte range belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactPart {
    Checkpoint,
    Wal,
}

impl ArtifactPart {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Checkpoint => "checkpoint",
            Self::Wal => "wal",
        }
    }
}

/// Where [`DatabaseArtifactRepository::read_chunks`] delivers the artifact.
///
/// Calls for one attempt arrive as `begin_part(Checkpoint)`, `write`*,
/// `finish_part`, then, when the row has a delta, the same for `Wal`. A part
/// with no bytes still gets `begin_part` and `finish_part`. Nothing the sink
/// received is final until the caller's own commit step: a sink must be able to
/// `reset` and take the whole sequence again (a changed row restarts the read),
/// and must publish nothing before its caller says the read succeeded.
#[async_trait]
pub trait ArtifactSink: Send {
    /// Discard everything received so far; a new attempt is about to begin.
    async fn reset(&mut self) -> Result<(), DatabaseArtifactError>;
    async fn begin_part(&mut self, part: ArtifactPart) -> Result<(), DatabaseArtifactError>;
    /// The stored size of the part just begun, for sinks that buffer it.
    fn size_hint(&mut self, _part: ArtifactPart, _bytes: u64) {}
    async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError>;
    async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError>;
    /// Whether the sink holds the whole artifact in memory. Such a read of a
    /// large artifact waits for a large-transfer slot in either layout. There
    /// is no default: a sink that wraps another forwards the inner answer.
    fn buffers_in_memory(&self) -> bool;
}

/// The most [`MemorySink`] allocates ahead of the bytes it is given.
const MAX_SIZE_HINT_BYTES: u64 = 64 * 1024 * 1024;

/// An [`ArtifactSink`] that keeps the bytes in memory, for callers that return
/// the whole artifact anyway (a DuckDB export) and for tests.
#[derive(Debug, Default)]
pub struct MemorySink {
    pub checkpoint: Vec<u8>,
    pub wal: Option<Vec<u8>>,
    current: Option<ArtifactPart>,
}

#[async_trait]
impl ArtifactSink for MemorySink {
    async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
        *self = Self::default();
        Ok(())
    }

    async fn begin_part(&mut self, part: ArtifactPart) -> Result<(), DatabaseArtifactError> {
        self.current = Some(part);
        if part == ArtifactPart::Wal {
            self.wal = Some(Vec::new());
        }
        Ok(())
    }

    fn buffers_in_memory(&self) -> bool {
        true
    }

    fn size_hint(&mut self, part: ArtifactPart, bytes: u64) {
        let target = match part {
            ArtifactPart::Checkpoint => Some(&mut self.checkpoint),
            ArtifactPart::Wal => self.wal.as_mut(),
        };
        if let Some(target) = target {
            // The hint comes from stored metadata. A corrupt value must not
            // abort the node (`reserve_exact` panics or aborts on overflow or
            // a failed allocation), so cap it and treat a refusal as no hint.
            let hint = usize::try_from(bytes.min(MAX_SIZE_HINT_BYTES)).unwrap_or(0);
            let _ = target.try_reserve_exact(hint);
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
        match self.current {
            Some(ArtifactPart::Checkpoint) => self.checkpoint.extend_from_slice(bytes),
            Some(ArtifactPart::Wal) => self
                .wal
                .get_or_insert_with(Vec::new)
                .extend_from_slice(bytes),
            None => return Err(DatabaseArtifactError::Sink("write outside a part".into())),
        }
        Ok(())
    }

    async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
        self.current = None;
        Ok(())
    }
}

/// Passes one part through to `inner` and drops the other
/// ([`DatabaseArtifactRepository::read_part_chunks`]'s default).
struct OnePartSink<'a> {
    part: ArtifactPart,
    active: bool,
    inner: &'a mut dyn ArtifactSink,
}

#[async_trait]
impl ArtifactSink for OnePartSink<'_> {
    async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
        self.active = false;
        self.inner.reset().await
    }

    async fn begin_part(&mut self, part: ArtifactPart) -> Result<(), DatabaseArtifactError> {
        self.active = part == self.part;
        if self.active {
            self.inner.begin_part(part).await?;
        }
        Ok(())
    }

    fn size_hint(&mut self, part: ArtifactPart, bytes: u64) {
        if part == self.part {
            self.inner.size_hint(part, bytes);
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
        if self.active {
            self.inner.write(bytes).await?;
        }
        Ok(())
    }

    async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
        if std::mem::take(&mut self.active) {
            self.inner.finish_part().await?;
        }
        Ok(())
    }

    fn buffers_in_memory(&self) -> bool {
        self.inner.buffers_in_memory()
    }
}

/// An [`ArtifactSink`] that stages the checkpoint and WAL as temp files next
/// to their final paths: nothing is visible at a final path until
/// [`CacheFileSink::commit`], which the caller runs only after
/// [`read_artifact`] succeeded. Dropping the sink (a failed, abandoned or
/// timed-out hydration) removes whatever was staged.
///
/// The leading bytes of each part are checked with the given validators before
/// the part is accepted, so a payload the database engine would misread (and
/// silently revert to empty) is refused.
pub struct CacheFileSink {
    service: &'static str,
    label: String,
    checkpoint_path: std::path::PathBuf,
    wal_path: std::path::PathBuf,
    valid_checkpoint: fn(&[u8]) -> bool,
    valid_wal: fn(&[u8]) -> bool,
    current: Option<StagedPart>,
    staged: Vec<(std::path::PathBuf, std::path::PathBuf)>,
}

struct StagedPart {
    part: ArtifactPart,
    temp: std::path::PathBuf,
    file: tokio::fs::File,
    validated: bool,
}

impl CacheFileSink {
    pub fn new(
        service: &'static str,
        label: String,
        checkpoint_path: std::path::PathBuf,
        wal_path: std::path::PathBuf,
        valid_checkpoint: fn(&[u8]) -> bool,
        valid_wal: fn(&[u8]) -> bool,
    ) -> Self {
        Self {
            service,
            label,
            checkpoint_path,
            wal_path,
            valid_checkpoint,
            valid_wal,
            current: None,
            staged: Vec::new(),
        }
    }

    fn io(error: std::io::Error) -> DatabaseArtifactError {
        DatabaseArtifactError::Sink(error.to_string())
    }

    fn validator(&self, part: ArtifactPart) -> fn(&[u8]) -> bool {
        match part {
            ArtifactPart::Checkpoint => self.valid_checkpoint,
            ArtifactPart::Wal => self.valid_wal,
        }
    }

    fn validate(&self, part: ArtifactPart, head: &[u8]) -> Result<(), DatabaseArtifactError> {
        if (self.validator(part))(head) {
            return Ok(());
        }
        tracing::error!(
            service = self.service,
            role = part.as_str(),
            "Durable database artifact does not carry the expected file header; refusing to hydrate"
        );
        Err(DatabaseArtifactError::Sink(format!(
            "database artifact {} for {} does not carry the expected file header",
            part.as_str(),
            self.label
        )))
    }

    /// The staged checkpoint, if nothing else is staged with it.
    pub(crate) fn staged_checkpoint_alone(&self) -> Option<&std::path::Path> {
        match self.staged.as_slice() {
            [(temp, path)] if *path == self.checkpoint_path => Some(temp),
            _ => None,
        }
    }

    fn discard(&mut self) {
        if let Some(current) = self.current.take() {
            let _ = std::fs::remove_file(&current.temp);
            release_staging(&current.temp);
        }
        for (temp, _) in self.staged.drain(..) {
            let _ = std::fs::remove_file(&temp);
            release_staging(&temp);
        }
    }

    /// Move the staged files to their final paths. The caller has already
    /// removed the stale cache files they replace.
    pub async fn commit(&mut self) -> std::io::Result<()> {
        // Renamed entries leave `staged`; on failure every one still in it
        // (the failing temp included) is removed by `discard`.
        let mut dirs = std::collections::BTreeSet::new();
        while let Some((temp, path)) = self.staged.first().cloned() {
            if let Err(error) = tokio::fs::rename(&temp, &path).await {
                self.discard();
                return Err(error);
            }
            release_staging(&temp);
            self.staged.remove(0);
            if let Some(parent) = path.parent() {
                dirs.insert(parent.to_path_buf());
            }
        }
        // The parts were synced before the rename; the rename itself is only
        // durable once its directory is (TC-1491).
        for dir in dirs {
            tokio::fs::File::open(&dir).await?.sync_all().await?;
        }
        Ok(())
    }
}

impl Drop for CacheFileSink {
    fn drop(&mut self) {
        self.discard();
    }
}

/// Staging files this process has created and not yet published or removed.
/// The sweep never touches these, so it cannot race a live write whose pid
/// matches a dead process's (pid reuse) or a write of another task.
fn live_staging() -> &'static std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>> {
    static LIVE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
    > = std::sync::OnceLock::new();
    LIVE.get_or_init(Default::default)
}

/// A temp sibling of `path`, unique per call, registered as live until
/// [`release_staging`].
pub(crate) fn staging_path(path: &std::path::Path) -> std::path::PathBuf {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // Appended to the whole path, never `with_extension`: `main.db` and
    // `main.db-wal` must not share a temp name.
    let temp = std::path::PathBuf::from(format!(
        "{}.tmp.{}.{}",
        path.display(),
        std::process::id(),
        NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    live_staging()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(temp.clone());
    temp
}

/// The staging file at `temp` was published or removed: the sweep may take it
/// from here on (a no-op if it is already gone).
pub(crate) fn release_staging(temp: &std::path::Path) {
    live_staging()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(temp);
}

#[cfg(feature = "duckdb")]
/// Releases a [`staging_path`] when dropped, whichever way its writer ends.
pub(crate) struct StagingRelease(pub(crate) std::path::PathBuf);

#[cfg(feature = "duckdb")]
impl Drop for StagingRelease {
    fn drop(&mut self) {
        release_staging(&self.0);
    }
}

/// Remove the `<final>.tmp.<pid>.<n>` files a crashed hydration left beside
/// each of `finals`: exactly this sink's temp-name pattern, and never a file
/// this process still has in flight. A directory with that name is a DuckDB
/// spill directory an evicted actor moved aside, and is removed with its
/// contents. Run before a hydration begins, under the database's hydration
/// exclusion.
pub(crate) async fn sweep_stale_staging(finals: &[&std::path::Path]) {
    for path in finals {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let prefix = format!("{}.tmp.", name.to_string_lossy());
        let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let file_name = entry.file_name();
            let Some(rest) = file_name
                .to_string_lossy()
                .strip_prefix(&prefix)
                .map(str::to_owned)
            else {
                continue;
            };
            let is_staging = matches!(
                rest.split_once('.'),
                Some((pid, id))
                    if !pid.is_empty()
                        && !id.is_empty()
                        && pid.bytes().all(|b| b.is_ascii_digit())
                        && id.bytes().all(|b| b.is_ascii_digit())
            );
            let temp = entry.path();
            let live = live_staging()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&temp);
            if !is_staging || live {
                continue;
            }
            let removed = match entry.file_type().await {
                Ok(kind) if kind.is_dir() => tokio::fs::remove_dir_all(&temp).await,
                _ => tokio::fs::remove_file(&temp).await,
            };
            if removed.is_ok() {
                tracing::info!(
                    "Removed a staging file left by an interrupted hydration or cleanup"
                );
            }
        }
    }
}

#[async_trait]
impl ArtifactSink for CacheFileSink {
    fn buffers_in_memory(&self) -> bool {
        false
    }

    async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
        self.discard();
        Ok(())
    }

    async fn begin_part(&mut self, part: ArtifactPart) -> Result<(), DatabaseArtifactError> {
        let path = match part {
            ArtifactPart::Checkpoint => self.checkpoint_path.clone(),
            ArtifactPart::Wal => self.wal_path.clone(),
        };
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(Self::io)?;
        }
        let temp = staging_path(&path);
        let file = match tokio::fs::File::create(&temp).await {
            Ok(file) => file,
            Err(error) => {
                release_staging(&temp);
                return Err(Self::io(error));
            }
        };
        self.current = Some(StagedPart {
            part,
            temp,
            file,
            validated: false,
        });
        Ok(())
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
        use tokio::io::AsyncWriteExt;
        let Some(current) = self.current.as_ref() else {
            return Err(DatabaseArtifactError::Sink("write outside a part".into()));
        };
        // The first slice holds every header the validators look at.
        if !current.validated {
            self.validate(current.part, bytes)?;
        }
        let current = self.current.as_mut().expect("checked above");
        current.validated = true;
        current.file.write_all(bytes).await.map_err(Self::io)
    }

    async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
        let Some(current) = self.current.as_ref() else {
            return Err(DatabaseArtifactError::Sink("no part to finish".into()));
        };
        // An empty part never saw a write; it is judged as the empty header.
        if !current.validated {
            self.validate(current.part, &[])?;
        }
        let StagedPart {
            part, temp, file, ..
        } = self.current.take().expect("checked above");
        if let Err(error) = file.sync_all().await {
            let _ = tokio::fs::remove_file(&temp).await;
            release_staging(&temp);
            return Err(Self::io(error));
        }
        drop(file);
        let path = match part {
            ArtifactPart::Checkpoint => self.checkpoint_path.clone(),
            ArtifactPart::Wal => self.wal_path.clone(),
        };
        self.staged.push((temp, path));
        Ok(())
    }
}

/// Read an artifact into `sink` in bounded slices, restarting when the row
/// changes underneath the read.
///
/// Returns the metadata the delivered bytes belong to, or `None` when there is
/// no such artifact (the sink is reset). A concurrent save between two
/// slices surfaces from [`DatabaseArtifactRepository::read_chunks`] as
/// [`DatabaseArtifactError::ArtifactChanged`]; the sink is `reset` and the read
/// restarts from fresh metadata, at most [`ARTIFACT_READ_RETRIES`] times, so a
/// sink never ends up holding a checkpoint of one revision and a WAL of
/// another.
pub async fn read_artifact<R: DatabaseArtifactRepository + ?Sized>(
    repository: &R,
    service: &str,
    space: &str,
    name: &str,
    sink: &mut dyn ArtifactSink,
) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
    let mut retries = 0;
    loop {
        let Some(meta) = repository.load_meta(service, space, name).await? else {
            sink.reset().await?;
            return Ok(None);
        };
        sink.reset().await?;
        match repository
            .read_chunks(service, space, name, &meta, sink)
            .await
        {
            Ok(()) => return Ok(Some(meta)),
            Err(DatabaseArtifactError::ArtifactChanged) if retries < ARTIFACT_READ_RETRIES => {
                retries += 1;
                tracing::info!(
                    service,
                    retries,
                    "Database artifact changed mid-read; restarting"
                );
            }
            Err(error) => return Err(error),
        }
    }
}

#[async_trait]
pub trait DatabaseArtifactRepository: Send + Sync {
    /// Largest single-statement save payload; zero disables the limit.
    fn max_write_bytes(&self) -> u64 {
        DEFAULT_MAX_ARTIFACT_WRITE_BYTES
    }

    /// Largest checkpoint size permitted for saves to `(service, space, name)`;
    /// zero disables the pre-execution save limit.
    ///
    /// Legacy single-statement saves are bounded by [`Self::max_write_bytes`].
    /// Chunked saves split the checkpoint into 1 MiB statements, so their
    /// ceiling is the configured chunked artifact limit rather than the
    /// single-statement cap (TC-2930 / TC-2917).
    fn effective_max_write_bytes(&self, service: &str, space: &str, name: &str) -> u64 {
        if self.chunked_checkpoints(service, space, name) {
            0
        } else {
            self.max_write_bytes()
        }
    }

    /// Largest stored part or export payload permitted; zero disables the limit.
    fn max_read_bytes(&self) -> u64 {
        DEFAULT_MAX_ARTIFACT_READ_BYTES
    }

    /// The artifact's stored metadata, with no payload bytes read.
    ///
    /// One cheap statement whatever the artifact's size: use it for existence
    /// checks and size comparisons, never `read_chunks`.
    async fn load_meta(
        &self,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError>;

    /// Stream the stored checkpoint, then the WAL delta when `meta` has one,
    /// into `sink` in slices of at most [`ARTIFACT_CHUNK_BYTES`]; an artifact
    /// of at most [`BASE_TIMEOUT_PAYLOAD_BYTES`] stored bytes is one slice per
    /// part.
    ///
    /// For single-row artifacts, PostgreSQL reads each slice with `substr`.
    /// SQLite reads larger parts with incremental BLOB reads, releasing each
    /// snapshot before it passes a slice to the sink. Each read checks the
    /// supplied revision and checkpoint hash; SQLite rechecks them after
    /// streaming a multi-slice part. A row that moved on yields
    /// [`DatabaseArtifactError::ArtifactChanged`].
    ///
    /// The checkpoint is hashed while it streams and compared to
    /// `checkpoint_content_hash`, the WAL to `delta_content_hash`, and the row's
    /// logical `content_hash` to what those imply; any mismatch is an error and
    /// the caller must discard what the sink received. Prefer [`read_artifact`],
    /// which also handles the restart.
    ///
    /// TC-887: chunking applies to the STORED bytes. A TCE1 part is decoded
    /// as it streams, one 64 KiB segment at a time, so the sink receives and
    /// the hashes cover the plaintext database file. Whether a part is
    /// sealed comes from its encoding column, never from its bytes.
    async fn read_chunks(
        &self,
        service: &str,
        space: &str,
        name: &str,
        meta: &ArtifactMeta,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), DatabaseArtifactError>;

    /// Stream one stored part of the row `meta` describes into `sink`:
    /// `begin_part(part)`, `write`*, `finish_part`, nothing for the other
    /// part. The bytes are verified against the part's stored hash, and a row
    /// that moved on yields [`DatabaseArtifactError::ArtifactChanged`], as in
    /// [`Self::read_chunks`]. Asking for the WAL of a row without a delta is
    /// an error.
    ///
    /// The default reads the whole artifact and drops the other part; a
    /// backend that can read one column on its own overrides it.
    async fn read_part_chunks(
        &self,
        service: &str,
        space: &str,
        name: &str,
        meta: &ArtifactMeta,
        part: ArtifactPart,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), DatabaseArtifactError> {
        if part == ArtifactPart::Wal && !meta.has_delta() {
            return Err(DatabaseArtifactError::Sink(
                "the artifact has no WAL delta".into(),
            ));
        }
        let mut only = OnePartSink {
            part,
            active: false,
            inner: sink,
        };
        self.read_chunks(service, space, name, meta, &mut only)
            .await
    }

    fn chunked_checkpoints(&self, _service: &str, _space: &str, _name: &str) -> bool {
        false
    }

    async fn save_snapshot(
        &self,
        _service: &str,
        _space: &str,
        _name: &str,
        _snapshot: tempfile::NamedTempFile,
        _expected: ArtifactExpectation,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        Err(DatabaseArtifactError::IncrementalPersistenceUnsupported)
    }

    /// Persist an owned cumulative WAL against the caller's exact checkpoint.
    async fn save_wal_snapshot(
        &self,
        _service: &str,
        _space: &str,
        _name: &str,
        _snapshot: tempfile::NamedTempFile,
        _expected: ArtifactExpectation,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        Err(DatabaseArtifactError::IncrementalPersistenceUnsupported)
    }

    async fn prepare_copy_back(
        &self,
        _service: &str,
        _space: &str,
        _name: &str,
    ) -> Result<CopyBackPrep, DatabaseArtifactError> {
        Ok(CopyBackPrep::none())
    }

    /// Atomically unfreeze and persist a full checkpoint snapshot into Postgres
    /// inside the caller's open transaction `txn` with `revision >= min_revision`
    /// (`TC-1491 P4.4`, `design §8`).
    #[allow(clippy::too_many_arguments)]
    async fn copy_back_checkpoint_in_txn(
        &self,
        _txn: &sea_orm::DatabaseTransaction,
        _service: &str,
        _space: &str,
        _name: &str,
        _snapshot: tempfile::NamedTempFile,
        _min_revision: i64,
        _prep: &CopyBackPrep,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        Err(DatabaseArtifactError::IncrementalPersistenceUnsupported)
    }

    async fn save(
        &self,
        service: &str,
        space: &str,
        name: &str,
        payload: ::bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<DatabaseArtifact, DatabaseArtifactError>;

    async fn save_delta(
        &self,
        _service: &str,
        _space: &str,
        _name: &str,
        _payload: ::bytes::Bytes,
        _expected: ArtifactExpectation,
    ) -> Result<DeltaSave, DatabaseArtifactError> {
        Err(DatabaseArtifactError::IncrementalPersistenceUnsupported)
    }

    /// The WAL marks `save_delta` stored for `revisions` of the artifact, with
    /// no payload byte read. A revision with no mark, or a row that fails
    /// validation, is left out: a repository that records no marks cannot say
    /// where a WAL ended, and the shadow uploader then publishes cumulative
    /// segments.
    async fn load_wal_marks(
        &self,
        _service: &str,
        _space: &str,
        _name: &str,
        _revisions: &[i64],
    ) -> Result<Vec<WalMark>, DatabaseArtifactError> {
        Ok(Vec::new())
    }
}

/// Maximum stored part size for the small-read fast path, and the SQL WAL
/// delta bound (8 MiB). On PostgreSQL these small statements use the pool's
/// base statement timeout. A whole checkpoint larger than this is saved in
/// one statement up to the write limit (TC-2961).
pub const BASE_TIMEOUT_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// The large-read slice size. PostgreSQL uses one statement per slice under
/// its base statement timeout. SQLite bounds the individual pool operations
/// with the configured client deadline, not a server-side statement timeout.
pub const ARTIFACT_CHUNK_BYTES: usize = 4 * 1024 * 1024;

// The ordinary slice path was faster for warm midsize parts. Use incremental
// SQLite BLOBs only above that crossover; the slice/buffer bound stays 4 MiB.
#[cfg(feature = "sqlite")]
const SQLITE_SLICE_READ_MAX_BYTES: usize = 2 * BASE_TIMEOUT_PAYLOAD_BYTES;

/// How many times [`read_artifact`] restarts a read whose row changed.
pub const ARTIFACT_READ_RETRIES: usize = 2;

/// The default largest payload one artifact save sends in a single statement
/// (TC-2961). A whole checkpoint travels as one `bytea` parameter, and the
/// server needs a multiple of it in memory; one tenant's large database must
/// not be able to take down the shared primary. Larger saves are refused
/// until artifacts are stored in bounded parts (TC-2917).
pub const DEFAULT_MAX_ARTIFACT_WRITE_BYTES: u64 = 64 * 1024 * 1024;

/// Default read limit for each artifact part (checkpoint or WAL delta).
/// Oversized parts are refused before hydration (TC-2961).
pub const DEFAULT_MAX_ARTIFACT_READ_BYTES: u64 = 64 * 1024 * 1024;

/// How many artifact transfers larger than [`BASE_TIMEOUT_PAYLOAD_BYTES`]
/// (whole-checkpoint saves, loads of a large database) one repository runs
/// at once (TC-2961), so several large databases cannot stack their memory
/// on the shared primary. Further ones wait, holding no database connection.
pub const MAX_CONCURRENT_LARGE_TRANSFERS: usize = 2;

/// Target of the large-transfer slow-wait line (TC-4519).
const LARGE_TRANSFER_LOG_TARGET: &str = "tinycloud::large_transfer";

static LARGE_TRANSFER_SLOW_WAIT_LIMITER: crate::db::SlowWaitLimiter =
    crate::db::SlowWaitLimiter::new();

/// One warning per second per process for a wait on the large-transfer
/// permits above [`crate::db::SLOW_WAIT_THRESHOLD`]. Fixed vocabulary only:
/// no key, space, database or request data.
fn log_slow_large_transfer_wait(elapsed: std::time::Duration) {
    if elapsed <= crate::db::SLOW_WAIT_THRESHOLD {
        return;
    }
    emit_slow_large_transfer_wait(
        &LARGE_TRANSFER_SLOW_WAIT_LIMITER,
        crate::db::process_millis(),
        elapsed,
    );
}

fn emit_slow_large_transfer_wait(
    limiter: &crate::db::SlowWaitLimiter,
    now_ms: u64,
    elapsed: std::time::Duration,
) {
    if let Some(suppressed) = limiter.admit(now_ms) {
        tracing::warn!(
            target: LARGE_TRANSFER_LOG_TARGET,
            event = "large_transfer_slow_wait",
            elapsed_ms = elapsed.as_millis() as u64,
            suppressed,
            "large transfer permit wait exceeded the slow-wait threshold"
        );
    }
}

tokio::task_local! {
    /// Set once a save has its large-transfer slot (or needs none); see
    /// [`track_transfer_start`].
    static TRANSFER_STARTED: std::sync::Arc<std::sync::atomic::AtomicBool>;
}

/// Run `transfer` and report whether a save inside it got past its wait for
/// a large-transfer slot (TC-2961). A save cut while still queued for a slot
/// sent nothing: it is busy, not a failed checkpoint.
pub async fn track_transfer_start<F: Future>(transfer: F) -> (F::Output, bool) {
    let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let output = TRANSFER_STARTED.scope(started.clone(), transfer).await;
    (output, started.load(std::sync::atomic::Ordering::Acquire))
}

/// The stored metadata a full checkpoint save is checked against.
struct CurrentArtifact {
    revision: i64,
    size_bytes: i64,
    checkpoint_content_hash: String,
    frozen: bool,
}

#[derive(Default)]
struct ArtifactReadPermit<'a> {
    _transfer: Option<tokio::sync::SemaphorePermit<'a>>,
    #[cfg(feature = "sqlite")]
    sqlite: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
}

#[derive(Clone)]
pub struct SeaOrmDatabaseArtifactRepository {
    purge_fence: Option<std::sync::Arc<crate::space_purge_fence::SpacePurgeFence>>,
    conn: crate::db_pool::RecoveringConnection,
    sqlite_writer_lock: Option<std::sync::Arc<tokio::sync::Mutex<()>>>,
    /// The largest payload a save sends; 0 = no limit (local tests only).
    max_write_bytes: u64,
    /// The largest stored part a read loads; 0 = no limit.
    max_read_bytes: u64,
    /// Permits for transfers over [`BASE_TIMEOUT_PAYLOAD_BYTES`]; shared by
    /// every clone of this repository.
    large_transfers: std::sync::Arc<tokio::sync::Semaphore>,
    chunk_limits: Option<chunks::ChunkLimits>,
    observed_chunked: std::sync::Arc<dashmap::DashSet<(String, String, String)>>,
    /// The node's at-rest state, read per operation; `None` is mode `off`
    /// with no keys.
    at_rest: Option<Arc<dyn AtRestSource>>,
    /// Set once the strict-mode re-seal pass finds no plaintext checkpoint
    /// or WAL part left on any row; `strict` then refuses plaintext parts
    /// (TC-887).
    /// Shared by every clone and by repositories given the same flag.
    parts_resealed: Arc<std::sync::atomic::AtomicBool>,
    /// Test-only rendezvous seam (see [`wait_at_race_barrier`]) that lets two
    /// writers read the same base revision before either commits, so the
    /// full-checkpoint CAS conflict path can be exercised deterministically.
    #[cfg(test)]
    race_barrier: Option<std::sync::Arc<tokio::sync::Barrier>>,
    #[cfg(test)]
    pub(crate) chunk_publish_barrier: Option<std::sync::Arc<tokio::sync::Barrier>>,
    #[cfg(test)]
    chunk_reclaim_paused: bool,
}

impl SeaOrmDatabaseArtifactRepository {
    pub fn new(conn: impl Into<crate::db_pool::RecoveringConnection>) -> Self {
        Self {
            purge_fence: None,
            conn: conn.into(),
            sqlite_writer_lock: None,
            max_write_bytes: DEFAULT_MAX_ARTIFACT_WRITE_BYTES,
            max_read_bytes: DEFAULT_MAX_ARTIFACT_READ_BYTES,
            large_transfers: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_LARGE_TRANSFERS,
            )),
            chunk_limits: None,
            observed_chunked: Default::default(),
            at_rest: None,
            parts_resealed: Default::default(),
            #[cfg(test)]
            race_barrier: None,
            #[cfg(test)]
            chunk_publish_barrier: None,
            #[cfg(test)]
            chunk_reclaim_paused: false,
        }
    }

    pub fn with_chunk_limits(mut self, limits: Option<chunks::ChunkLimits>) -> Self {
        self.chunk_limits = limits;
        self
    }
    pub fn with_space_purge_fence(
        mut self,
        fence: Option<std::sync::Arc<crate::space_purge_fence::SpacePurgeFence>>,
    ) -> Self {
        self.purge_fence = fence;
        self
    }
    async fn check_space_read(&self, space: &str) -> Result<(), DatabaseArtifactError> {
        if let Some(fence) = &self.purge_fence {
            let space = space
                .parse()
                .map_err(|_| DatabaseArtifactError::LifecycleUnavailable)?;
            fence
                .check(&self.conn, &space)
                .await
                .map_err(artifact_fence_error)?;
        }
        Ok(())
    }
    /// Where a metadata write runs. With a purge fence, the write and the
    /// fence's live lock share one transaction, so a purge cannot fence and
    /// delete the space between them (TC-2871). Open it immediately before
    /// the write statement and commit right after: no read and no chunk
    /// upload runs inside it (TC-2961). Without a fence the write stays one
    /// autocommit statement on the pool.
    async fn write_scope(&self, space: &str) -> Result<FencedWrite, DatabaseArtifactError> {
        use sea_orm::TransactionTrait;
        let Some(fence) = &self.purge_fence else {
            return Ok(FencedWrite::Pool(self.conn.clone()));
        };
        let space = space
            .parse()
            .map_err(|_| DatabaseArtifactError::LifecycleUnavailable)?;
        let tx = self.conn.begin().await?;
        fence
            .lock_live(&tx, &space)
            .await
            .map_err(artifact_fence_error)?;
        Ok(FencedWrite::Transaction(tx))
    }

    /// [`Self::write_scope`] that is always one transaction, so the artifact
    /// statement and the WAL-mark statements commit together (contract 4.5).
    /// The transaction spans only those short statements: no read and no
    /// chunk upload runs inside it (TC-2961). Not used on the PostgreSQL pool
    /// without a purge fence: see [`Self::single_statement_marks`].
    async fn marked_write_scope(&self, space: &str) -> Result<FencedWrite, DatabaseArtifactError> {
        use sea_orm::TransactionTrait;
        if self.purge_fence.is_some() {
            return self.write_scope(space).await;
        }
        Ok(FencedWrite::Transaction(self.conn.begin().await?))
    }

    /// On the PostgreSQL pool without a purge fence, an artifact write and
    /// its WAL-mark change are ONE autocommit statement (a data-modifying
    /// CTE), not a transaction. The pool's statement timeout, its retry
    /// classification and its "did the write apply" tracking are defined
    /// over a single autocommit write statement (TC-1054): a `BEGIN` would
    /// change all three. A statement is atomic, so the mark still commits
    /// with the WAL it describes (contract 4.5). SQLite, which has no
    /// data-modifying CTE and no statement timeout, keeps the transaction.
    fn single_statement_marks(&self) -> bool {
        use sea_orm::ConnectionTrait;
        self.purge_fence.is_none()
            && self.conn.get_database_backend() == sea_orm::DatabaseBackend::Postgres
    }

    /// Run one data-modifying CTE that ends in `SELECT count(*)` of the
    /// artifact rows it wrote, and return that count.
    async fn rows_written(&self, sql: &str, values: Vec<sea_orm::Value>) -> Result<i64, DbErr> {
        use sea_orm::ConnectionTrait;
        let row = self
            .conn
            .query_one(sea_orm::Statement::from_sql_and_values(
                sea_orm::DatabaseBackend::Postgres,
                sql,
                values,
            ))
            .await?
            .ok_or_else(|| DbErr::Custom("a write statement returned no row".to_string()))?;
        row.try_get_by_index::<i64>(0)
    }

    /// PostgreSQL, no fence: the checkpoint write and the drop of the old
    /// checkpoint's WAL marks in one statement. Returns the rows written
    /// (1 on success, 0 when the compare-and-swap found another revision).
    #[allow(clippy::too_many_arguments)]
    async fn checkpoint_one_statement(
        &self,
        key: (&str, &str, &str),
        base: Option<(i64, &str)>,
        revision: i64,
        stored: StoredPart<'_>,
        content_hash: &str,
        size_bytes: i64,
        now: &str,
    ) -> Result<i64, DbErr> {
        use sea_orm::Value;
        let (service, space, name) = key;
        let drop_marks = r#""gone" AS (DELETE FROM "sql_wal_mark" WHERE "service" = $1 AND "space" = $2 AND "name" = $3 AND EXISTS (SELECT 1 FROM "written") RETURNING 1)"#;
        let mut values: Vec<Value> = vec![
            service.into(),
            space.into(),
            name.into(),
            revision.into(),
            content_hash.into(),
            stored.bytes.to_vec().into(),
            size_bytes.into(),
            now.into(),
            stored.encoding.into(),
            stored.manifest.map(<[u8]>::to_vec).into(),
        ];
        let sql = match base {
            // Compare-and-swap on the (revision, checkpoint) the save read.
            Some((base_revision, base_checkpoint)) => {
                values.push(base_revision.into());
                values.push(base_checkpoint.into());
                format!(
                    r#"WITH "written" AS (UPDATE "database_artifact" SET "revision" = $4, "content_hash" = $5, "payload" = $6, "size_bytes" = $7, "backend" = 'storage.database', "storage_mode" = 'database-blob', "updated_at" = $8, "checkpoint_size_bytes" = $7, "checkpoint_content_hash" = $5, "delta_payload" = NULL, "delta_content_hash" = NULL, "delta_size_bytes" = 0, "payload_encoding" = $9, "delta_encoding" = NULL, "manifest" = $10 WHERE "service" = $1 AND "space" = $2 AND "name" = $3 AND "revision" = $11 AND "checkpoint_content_hash" = $12 AND "frozen" = FALSE RETURNING 1), {drop_marks} SELECT (SELECT count(*) FROM "written")::bigint"#
                )
            }
            None => format!(
                r#"WITH "written" AS (INSERT INTO "database_artifact" ("service", "space", "name", "revision", "content_hash", "payload", "size_bytes", "backend", "storage_mode", "created_at", "updated_at", "checkpoint_size_bytes", "checkpoint_content_hash", "delta_payload", "delta_content_hash", "delta_size_bytes", "payload_encoding", "delta_encoding", "manifest") VALUES ($1, $2, $3, $4, $5, $6, $7, 'storage.database', 'database-blob', $8, $8, $7, $5, NULL, NULL, 0, $9, NULL, $10) RETURNING 1), {drop_marks} SELECT (SELECT count(*) FROM "written")::bigint"#
            ),
        };
        self.rows_written(&sql, values).await
    }

    /// PostgreSQL, no fence: the WAL delta write and its mark in one
    /// statement. `delta` is the plaintext WAL the mark describes; `stored`
    /// is what the row keeps (TC-887). Returns the rows written (1 on success, 0 when the
    /// compare-and-swap found another revision).
    #[allow(clippy::too_many_arguments)]
    async fn delta_one_statement(
        &self,
        key: (&str, &str, &str),
        base: (i64, &str),
        revision: i64,
        delta: &[u8],
        stored: StoredPart<'_>,
        logical_content_hash: &str,
        delta_content_hash: &str,
        size_bytes: i64,
        now: &str,
    ) -> Result<i64, DbErr> {
        let (service, space, name) = key;
        let delta_size_bytes = i64::try_from(delta.len()).unwrap_or(i64::MAX);
        let sql = r#"WITH "written" AS (UPDATE "database_artifact" SET "revision" = $4, "content_hash" = $5, "delta_payload" = $6, "delta_content_hash" = $7, "delta_size_bytes" = $8, "size_bytes" = $9, "storage_mode" = 'checkpoint+wal', "updated_at" = $10, "delta_encoding" = $14, "manifest" = $15 WHERE "service" = $1 AND "space" = $2 AND "name" = $3 AND "revision" = $11 AND "checkpoint_content_hash" = $12 AND "frozen" = FALSE RETURNING 1), "marked" AS (INSERT INTO "sql_wal_mark" ("service", "space", "name", "revision", "checkpoint_content_hash", "wal_end_bytes", "wal_prefix_sha256") SELECT $1::text, $2::text, $3::text, $4::bigint, $12::text, $8::bigint, $13::text FROM "written" ON CONFLICT ("service", "space", "name", "revision") DO UPDATE SET "checkpoint_content_hash" = EXCLUDED."checkpoint_content_hash", "wal_end_bytes" = EXCLUDED."wal_end_bytes", "wal_prefix_sha256" = EXCLUDED."wal_prefix_sha256" RETURNING 1) SELECT (SELECT count(*) FROM "written")::bigint"#;
        self.rows_written(
            sql,
            vec![
                service.into(),
                space.into(),
                name.into(),
                revision.into(),
                logical_content_hash.into(),
                stored.bytes.to_vec().into(),
                delta_content_hash.into(),
                delta_size_bytes.into(),
                size_bytes.into(),
                now.into(),
                base.0.into(),
                base.1.into(),
                sha256_hex(delta).into(),
                stored.encoding.into(),
                stored.manifest.map(<[u8]>::to_vec).into(),
            ],
        )
        .await
    }

    /// The mark of a WAL delta: where the stored WAL ends at `revision`, and
    /// the SHA-256 of its bytes. Written in the transaction of the delta.
    async fn insert_wal_mark(
        scope: &FencedWrite,
        key: (&str, &str, &str),
        revision: i64,
        checkpoint_content_hash: &str,
        delta: &[u8],
    ) -> Result<(), DbErr> {
        let (service, space, name) = key;
        sql_wal_mark::Entity::insert(sql_wal_mark::ActiveModel {
            service: Set(service.to_string()),
            space: Set(space.to_string()),
            name: Set(name.to_string()),
            revision: Set(revision),
            checkpoint_content_hash: Set(checkpoint_content_hash.to_string()),
            wal_end_bytes: Set(i64::try_from(delta.len()).unwrap_or(i64::MAX)),
            wal_prefix_sha256: Set(sha256_hex(delta)),
        })
        .on_conflict(
            OnConflict::columns([
                sql_wal_mark::Column::Service,
                sql_wal_mark::Column::Space,
                sql_wal_mark::Column::Name,
                sql_wal_mark::Column::Revision,
            ])
            .update_columns([
                sql_wal_mark::Column::CheckpointContentHash,
                sql_wal_mark::Column::WalEndBytes,
                sql_wal_mark::Column::WalPrefixSha256,
            ])
            .to_owned(),
        )
        .exec_without_returning(scope)
        .await
        .map(|_| ())
    }

    /// PostgreSQL `save_delta` for a caller that derives from exactly
    /// `base` = (revision, checkpoint hash), in at-rest mode `off`: it
    /// writes a plaintext delta and clears the row's manifest tag, as the
    /// read-then-write path does in that mode (TC-887). The compare-and-swap UPDATE
    /// computes the new size from the row's own checkpoint size and returns
    /// it, so the row is not read first (one round trip fewer than read, then
    /// write). The next revision and the logical hash follow from `base`: the
    /// update only matches a row that has exactly that revision and checkpoint.
    ///
    /// The artifact write and its WAL mark are ONE autocommit statement.
    /// With a purge fence the statement also ensures and `FOR SHARE`-locks
    /// the fence rows (TC-2871) and the UPDATE only matches while none is
    /// fenced, so the lock is taken before the write and held until the
    /// statement's transaction commits (TC-4642: this was a transaction of
    /// `BEGIN`, the lock statements, the UPDATE, the mark and `COMMIT`).
    /// A fence row the statement could not see yet (first use of an owner or
    /// space) makes it write nothing; it is run once more, when the rows its
    /// first run inserted are visible.
    ///
    /// A miss says why from the statement's own snapshot of the row, taken
    /// before it waited on any concurrent writer: a row that differs from
    /// `base` is a stale lineage; one that matches it was changed in between,
    /// which is the concurrent-update conflict. A fenced space is reported
    /// before either.
    async fn save_delta_cas(
        &self,
        key: (&str, &str, &str),
        base: (i64, &str),
        payload: &[u8],
    ) -> Result<DeltaSave, DatabaseArtifactError> {
        use sea_orm::ConnectionTrait;
        let (service, space, name) = key;
        let delta_size_bytes = i64::try_from(payload.len())
            .map_err(|_| DatabaseArtifactError::PayloadTooLarge(payload.len() as u64))?;
        let delta_content_hash = hash(payload).to_cid(0x55).to_string();
        let logical_content_hash = hash(format!("{}:{}", base.1, delta_content_hash).as_bytes())
            .to_cid(0x55)
            .to_string();
        let revision = base.0 + 1;
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("current timestamps should format as RFC3339");
        let fence = match &self.purge_fence {
            Some(fence) => {
                let space = space
                    .parse()
                    .map_err(|_| DatabaseArtifactError::LifecycleUnavailable)?;
                Some(
                    fence
                        .lock_live_ctes(&space, 13)
                        .map_err(artifact_fence_error)?,
                )
            }
            None => None,
        };
        let (fence_ctes, fence_guard, fence_columns) = match &fence {
            Some(fence) => (
                format!(", {}", fence.ctes),
                format!(" AND {}", fence.clear_condition()),
                format!(
                    ", {}",
                    crate::space_purge_fence::FenceLockCtes::SEEN_COLUMNS
                ),
            ),
            None => Default::default(),
        };
        let sql = format!(
            r#"WITH "current" AS (SELECT "revision", "checkpoint_content_hash", "frozen" FROM "database_artifact" WHERE "service" = $1 AND "space" = $2 AND "name" = $3){fence_ctes}, "written" AS (UPDATE "database_artifact" SET "revision" = $4, "content_hash" = $5, "delta_payload" = $6, "delta_content_hash" = $7, "delta_size_bytes" = $8, "size_bytes" = "checkpoint_size_bytes" + $8, "storage_mode" = 'checkpoint+wal', "updated_at" = $9, "delta_encoding" = NULL, "manifest" = NULL WHERE "service" = $1 AND "space" = $2 AND "name" = $3 AND "revision" = $10 AND "checkpoint_content_hash" = $11 AND "frozen" = FALSE{fence_guard} RETURNING "size_bytes"), "marked" AS (INSERT INTO "sql_wal_mark" ("service", "space", "name", "revision", "checkpoint_content_hash", "wal_end_bytes", "wal_prefix_sha256") SELECT $1::text, $2::text, $3::text, $4::bigint, $11::text, $8::bigint, $12::text FROM "written" ON CONFLICT ("service", "space", "name", "revision") DO UPDATE SET "checkpoint_content_hash" = EXCLUDED."checkpoint_content_hash", "wal_end_bytes" = EXCLUDED."wal_end_bytes", "wal_prefix_sha256" = EXCLUDED."wal_prefix_sha256" RETURNING 1) SELECT (SELECT count(*) FROM "written")::bigint, (SELECT "size_bytes" FROM "written"), (SELECT "revision" FROM "current"), (SELECT "checkpoint_content_hash" FROM "current"), (SELECT "frozen" FROM "current"){fence_columns}"#
        );
        let mut binds: Vec<sea_orm::Value> = vec![
            service.into(),
            space.into(),
            name.into(),
            revision.into(),
            logical_content_hash.into(),
            payload.to_vec().into(),
            delta_content_hash.into(),
            delta_size_bytes.into(),
            now.into(),
            base.0.into(),
            base.1.into(),
            sha256_hex(payload).into(),
        ];
        if let Some(fence) = &fence {
            binds.extend(fence.binds.iter().cloned());
        }
        let statement =
            sea_orm::Statement::from_sql_and_values(sea_orm::DatabaseBackend::Postgres, sql, binds);
        let mut runs = 0;
        let row = loop {
            let row = self
                .conn
                .query_one(statement.clone())
                .await?
                .ok_or_else(|| DbErr::Custom("a write statement returned no row".to_string()))?;
            let Some(fence) = &fence else {
                break row;
            };
            runs += 1;
            let complete = fence
                .verdict(row.try_get_by_index(5)?, row.try_get_by_index(6)?)
                .map_err(artifact_fence_error)?;
            if complete {
                break row;
            }
            if runs == 2 {
                return Err(DatabaseArtifactError::LifecycleUnavailable);
            }
        };
        if row.try_get_by_index::<i64>(0)? != 1 {
            if row.try_get_by_index::<Option<bool>>(4)? == Some(true) {
                return Err(DatabaseArtifactError::Frozen);
            }
            let current = (
                row.try_get_by_index::<Option<i64>>(2)?,
                row.try_get_by_index::<Option<String>>(3)?,
            );
            return Err(match current {
                (Some(revision), Some(hash)) if revision == base.0 && hash == base.1 => {
                    DatabaseArtifactError::Backend(
                        "concurrent database artifact update".to_string(),
                    )
                }
                (Some(_), Some(_)) => DatabaseArtifactError::StaleLineage,
                _ => DatabaseArtifactError::MissingCheckpoint,
            });
        }
        let size_bytes = row
            .try_get_by_index::<Option<i64>>(1)?
            .ok_or_else(|| DbErr::Custom("a written artifact returned no size".to_string()))?;
        Ok(DeltaSave {
            revision,
            size_bytes,
            delta_size_bytes,
        })
    }

    /// Seal and open parts by the node's at-rest state (TC-887). Mode `off`
    /// stores plaintext exactly as without it; any other mode seals every
    /// part it writes or fails the write, never falling back to plaintext.
    pub fn with_at_rest(mut self, source: Arc<dyn AtRestSource>) -> Self {
        self.at_rest = Some(source);
        self
    }

    /// Share whether `strict`'s re-seal completion record (TC-887) has been
    /// seen with the node's other repositories, so each refuses plaintext
    /// parts once one of them has seen or stored it (see
    /// [`Self::reseal_plaintext_parts`]).
    pub fn with_parts_resealed(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.parts_resealed = flag;
        self
    }

    /// Whether this process has seen or stored `strict`'s re-seal completion
    /// record (see [`Self::reseal_plaintext_parts`]).
    pub fn parts_resealed(&self) -> bool {
        self.parts_resealed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn at_rest_view(&self) -> AtRestView {
        self.at_rest
            .as_ref()
            .map_or_else(AtRestView::off, |source| source.view())
    }

    /// The key a write in `space` seals with, or `None` in mode `off`.
    ///
    /// Runs before the SQLite writer lock: `current_key` may create the
    /// space's data key, which writes the key store, and the key store
    /// takes that lock on SQLite.
    async fn write_key(&self, space: &str) -> Result<Option<DataKey>, DatabaseArtifactError> {
        let view = self.at_rest_view();
        if view.mode == AtRestMode::Off {
            return Ok(None);
        }
        let provider = match view.provider {
            Some(provider) if view.encrypting => provider,
            _ => {
                tracing::warn!("Database artifact write refused: at-rest encryption is not on");
                return Err(DatabaseArtifactError::AtRestUnavailable);
            }
        };
        match provider.current_key(space).await {
            Ok(key) => Ok(Some(key)),
            Err(error) => {
                tracing::warn!(%error, "Database artifact write refused: no at-rest data key");
                Err(DatabaseArtifactError::AtRestUnavailable)
            }
        }
    }
    /// Share the node's SQLite gate: artifact writes use the capability DB and
    /// must not advance its WAL beneath a delegation transaction's snapshot.
    pub fn with_sqlite_writer_lock(
        mut self,
        lock: Option<std::sync::Arc<tokio::sync::Mutex<()>>>,
    ) -> Self {
        self.sqlite_writer_lock = lock;
        self
    }

    /// Refuse saves larger than `max_write_bytes` (TC-2961); 0 turns the
    /// limit off, for local tests only.
    pub fn with_max_write_bytes(mut self, max_write_bytes: u64) -> Self {
        self.max_write_bytes = max_write_bytes;
        self
    }

    /// Refuse reads of a database whose stored checkpoint or WAL delta is
    /// larger than `max_read_bytes` (TC-2961); 0 turns the limit off.
    pub fn with_max_read_bytes(mut self, max_read_bytes: u64) -> Self {
        self.max_read_bytes = max_read_bytes;
        self
    }

    /// A permit for a transfer of `bytes`, when it is a large one.
    async fn large_transfer_permit(&self, bytes: u64) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.acquire_large_transfer(bytes, || self.large_transfers.acquire())
            .await
    }

    async fn read_transfer_permit(&self, bytes: u64, _largest_part: u64) -> ArtifactReadPermit<'_> {
        #[cfg(feature = "sqlite")]
        if self.conn.get_database_backend() == DbBackend::Sqlite
            && _largest_part > SQLITE_SLICE_READ_MAX_BYTES as u64
        {
            return ArtifactReadPermit {
                _transfer: None,
                // A cancelled read must retain its permit until any in-flight
                // blocking slice has closed its SQLite read transaction.
                sqlite: self
                    .acquire_large_transfer(bytes, || self.large_transfers.clone().acquire_owned())
                    .await
                    .map(Arc::new),
            };
        }
        ArtifactReadPermit {
            _transfer: self.large_transfer_permit(bytes).await,
            #[cfg(feature = "sqlite")]
            sqlite: None,
        }
    }

    async fn acquire_large_transfer<T, F>(
        &self,
        bytes: u64,
        acquire: impl FnOnce() -> F,
    ) -> Option<T>
    where
        F: Future<Output = Result<T, tokio::sync::AcquireError>>,
    {
        if bytes <= BASE_TIMEOUT_PAYLOAD_BYTES as u64 {
            return None;
        }
        // TC-4519: the wait for one of the node-wide permits is in the
        // request's `lock_wait_ms` and, past the threshold, in a slow-wait line.
        let wait_start = std::time::Instant::now();
        let timer = sqlx_core::request_telemetry::LockTimer::new();
        let permit = acquire()
            .await
            .expect("the large-transfer semaphore is never closed");
        drop(timer);
        log_slow_large_transfer_wait(wait_start.elapsed());
        Some(permit)
    }

    fn check_write(&self, bytes: usize) -> Result<(), DatabaseArtifactError> {
        let bytes = bytes as u64;
        if self.max_write_bytes != 0 && bytes > self.max_write_bytes {
            return Err(DatabaseArtifactError::WriteLimitExceeded {
                bytes,
                limit: self.max_write_bytes,
            });
        }
        Ok(())
    }

    #[cfg(test)]
    fn with_race_barrier_for_test(mut self, barrier: std::sync::Arc<tokio::sync::Barrier>) -> Self {
        self.race_barrier = Some(barrier);
        self
    }

    /// Park at the shared test barrier (SQLite only, matching the other
    /// CAS-conflict tests) after reading the current revision and before the
    /// conditional update, so a concurrent writer can bump the revision in
    /// between and drive this writer's compare-and-swap to zero rows.
    #[cfg(test)]
    async fn wait_at_race_barrier(&self) {
        use sea_orm::ConnectionTrait;
        if self.conn.get_database_backend() == sea_orm::DbBackend::Sqlite {
            if let Some(barrier) = &self.race_barrier {
                barrier.wait().await;
            }
        }
    }
}

fn artifact_fence_error(error: crate::space_purge_fence::FenceError) -> DatabaseArtifactError {
    match error {
        crate::space_purge_fence::FenceError::Deleted => DatabaseArtifactError::SpaceDeleted,
        crate::space_purge_fence::FenceError::Unavailable => {
            DatabaseArtifactError::LifecycleUnavailable
        }
        crate::space_purge_fence::FenceError::Database(error) => DatabaseArtifactError::Db(error),
    }
}

/// A [`SeaOrmDatabaseArtifactRepository::write_scope`]: the pool, or the
/// short transaction that holds the purge fence's live lock.
enum FencedWrite {
    Pool(crate::db_pool::RecoveringConnection),
    Transaction(sea_orm::DatabaseTransaction),
}

impl FencedWrite {
    async fn commit(self) -> Result<(), DbErr> {
        match self {
            Self::Pool(_) => Ok(()),
            Self::Transaction(transaction) => transaction.commit().await,
        }
    }

    /// Ends the transaction now. Dropping it only queues the rollback, so
    /// its row locks would outlive the write that failed.
    async fn rollback(self) -> Result<(), DbErr> {
        match self {
            Self::Pool(_) => Ok(()),
            Self::Transaction(transaction) => transaction.rollback().await,
        }
    }
}

#[async_trait]
impl sea_orm::ConnectionTrait for FencedWrite {
    fn get_database_backend(&self) -> sea_orm::DatabaseBackend {
        match self {
            Self::Pool(conn) => conn.get_database_backend(),
            Self::Transaction(transaction) => transaction.get_database_backend(),
        }
    }

    async fn execute(&self, stmt: sea_orm::Statement) -> Result<sea_orm::ExecResult, DbErr> {
        match self {
            Self::Pool(conn) => conn.execute(stmt).await,
            Self::Transaction(transaction) => transaction.execute(stmt).await,
        }
    }

    async fn execute_unprepared(&self, sql: &str) -> Result<sea_orm::ExecResult, DbErr> {
        match self {
            Self::Pool(conn) => conn.execute_unprepared(sql).await,
            Self::Transaction(transaction) => transaction.execute_unprepared(sql).await,
        }
    }

    async fn query_one(
        &self,
        stmt: sea_orm::Statement,
    ) -> Result<Option<sea_orm::QueryResult>, DbErr> {
        match self {
            Self::Pool(conn) => conn.query_one(stmt).await,
            Self::Transaction(transaction) => transaction.query_one(stmt).await,
        }
    }

    async fn query_all(
        &self,
        stmt: sea_orm::Statement,
    ) -> Result<Vec<sea_orm::QueryResult>, DbErr> {
        match self {
            Self::Pool(conn) => conn.query_all(stmt).await,
            Self::Transaction(transaction) => transaction.query_all(stmt).await,
        }
    }

    fn support_returning(&self) -> bool {
        match self {
            Self::Pool(conn) => conn.support_returning(),
            Self::Transaction(transaction) => transaction.support_returning(),
        }
    }

    fn is_mock_connection(&self) -> bool {
        match self {
            Self::Pool(conn) => conn.is_mock_connection(),
            Self::Transaction(transaction) => transaction.is_mock_connection(),
        }
    }
}

/// One part as a write stores it: its bytes (sealed or plaintext), their
/// encoding column, and the row's manifest tag (TC-887).
#[derive(Clone, Copy)]
struct StoredPart<'a> {
    bytes: &'a [u8],
    encoding: Option<i16>,
    manifest: Option<&'a [u8]>,
}

#[derive(Clone, Copy)]
struct ArtifactKey<'a> {
    service: &'a str,
    space: &'a str,
    name: &'a str,
}

/// What one stored part's TCE1 ciphertext is bound to
/// (`docs/at-rest/INTERFACES.md` §4): the row's key and the part's plaintext
/// hash and size, and for a WAL the revision that wrote it and the checkpoint
/// it applies to. A part moved to another row, revision or checkpoint does
/// not open. Owned, so sealing can run off the async runtime.
enum PartBinding {
    Checkpoint {
        service: String,
        space: String,
        name: String,
        content_hash: String,
        size_bytes: u64,
    },
    Wal {
        service: String,
        space: String,
        name: String,
        revision: i64,
        checkpoint_content_hash: String,
        delta_content_hash: String,
    },
}

impl PartBinding {
    fn checkpoint(key: &ArtifactKey<'_>, content_hash: &str, size_bytes: i64) -> Self {
        Self::Checkpoint {
            service: key.service.to_owned(),
            space: key.space.to_owned(),
            name: key.name.to_owned(),
            content_hash: content_hash.to_owned(),
            size_bytes: u64::try_from(size_bytes).unwrap_or(0),
        }
    }

    fn wal(
        key: &ArtifactKey<'_>,
        revision: i64,
        checkpoint_content_hash: &str,
        delta_content_hash: &str,
    ) -> Self {
        Self::Wal {
            service: key.service.to_owned(),
            space: key.space.to_owned(),
            name: key.name.to_owned(),
            revision,
            checkpoint_content_hash: checkpoint_content_hash.to_owned(),
            delta_content_hash: delta_content_hash.to_owned(),
        }
    }

    /// The binding of `part` of the row `meta` describes.
    fn of(key: &ArtifactKey<'_>, meta: &ArtifactMeta, part: ArtifactPart) -> Self {
        match part {
            ArtifactPart::Checkpoint => Self::checkpoint(
                key,
                &meta.checkpoint_content_hash,
                meta.checkpoint_size_bytes,
            ),
            ArtifactPart::Wal => Self::wal(
                key,
                meta.revision,
                &meta.checkpoint_content_hash,
                meta.delta_content_hash.as_deref().unwrap_or_default(),
            ),
        }
    }

    fn identity(&self) -> BlobIdentity<'_> {
        match self {
            Self::Checkpoint {
                service,
                space,
                name,
                content_hash,
                size_bytes,
            } => BlobIdentity::SqlCheckpoint {
                service,
                space,
                name,
                checkpoint_content_hash: content_hash,
                checkpoint_size_bytes: *size_bytes,
            },
            Self::Wal {
                service,
                space,
                name,
                revision,
                checkpoint_content_hash,
                delta_content_hash,
            } => BlobIdentity::SqlWal {
                service,
                space,
                name,
                revision: *revision,
                checkpoint_content_hash,
                delta_content_hash,
            },
        }
    }
}

/// A row's manifest (`docs/at-rest/INTERFACES.md` §8): its revision, logical
/// hash and size, and for each part it holds the plaintext hash, size and
/// encoding. A sealed write stores a tag for it in `manifest` (a TCE1 seal
/// of nothing under this identity, so a key-bound MAC); a read checks the
/// tag before any part. A dropped delta, a part or metadata from another
/// revision, or a changed encoding then fails as integrity instead of
/// reading as some other database.
struct RowManifest<'a> {
    key: ArtifactKey<'a>,
    revision: i64,
    content_hash: &'a str,
    size_bytes: i64,
    checkpoint: SqlManifestPart<'a>,
    delta: Option<SqlManifestPart<'a>>,
}

impl<'a> RowManifest<'a> {
    fn of_meta(key: ArtifactKey<'a>, meta: &'a ArtifactMeta) -> Self {
        Self {
            key,
            revision: meta.revision,
            content_hash: &meta.content_hash,
            size_bytes: meta.size_bytes,
            checkpoint: SqlManifestPart {
                content_hash: &meta.checkpoint_content_hash,
                size_bytes: meta.checkpoint_size_bytes,
                encoding: meta.payload_encoding,
            },
            delta: meta
                .delta_content_hash
                .as_deref()
                .map(|content_hash| SqlManifestPart {
                    content_hash,
                    size_bytes: meta.delta_size_bytes,
                    encoding: meta.delta_encoding,
                }),
        }
    }

    fn of_row(row: &'a database_artifact::Model) -> Self {
        Self {
            key: ArtifactKey {
                service: &row.service,
                space: &row.space,
                name: &row.name,
            },
            revision: row.revision,
            content_hash: &row.content_hash,
            size_bytes: row.size_bytes,
            checkpoint: SqlManifestPart {
                content_hash: &row.checkpoint_content_hash,
                size_bytes: row.checkpoint_size_bytes,
                encoding: row.payload_encoding,
            },
            delta: row
                .delta_content_hash
                .as_deref()
                .map(|content_hash| SqlManifestPart {
                    content_hash,
                    size_bytes: row.delta_size_bytes,
                    encoding: row.delta_encoding,
                }),
        }
    }

    fn identity(&self) -> BlobIdentity<'_> {
        BlobIdentity::SqlManifest {
            service: self.key.service,
            space: self.key.space,
            name: self.key.name,
            revision: self.revision,
            content_hash: self.content_hash,
            size_bytes: self.size_bytes,
            checkpoint: self.checkpoint,
            delta: self.delta,
        }
    }

    /// The tag a sealed write stores with the row.
    fn seal(&self, key: &DataKey) -> Result<Vec<u8>, DatabaseArtifactError> {
        // `seal` refuses only a plaintext past the TCE1 limit; this one is empty.
        at_rest::seal(key, &self.identity(), Vec::new())
            .map_err(|_| DatabaseArtifactError::PayloadTooLarge(0))
    }

    /// Checks the row's stored `tag` against this manifest, before any part
    /// is read. Only mode `off` writes a row without a tag: one with no
    /// sealed part, or a delta written in `off` over a sealed checkpoint (that
    /// legacy delta is as unauthenticated as any legacy part, and `strict`
    /// refuses it). Any other row without a tag fails as integrity.
    async fn verify(
        &self,
        tag: Option<&[u8]>,
        keys: Option<&dyn DataKeyProvider>,
    ) -> Result<(), DatabaseArtifactError> {
        const ROLE: &str = "manifest";
        // An unknown or invalid encoding keeps its own error.
        let checkpoint = PayloadEncoding::from_column(self.checkpoint.encoding)
            .map_err(|error| envelope_error(ArtifactPart::Checkpoint, error))?;
        let delta = self
            .delta
            .map(|delta| {
                PayloadEncoding::from_column(delta.encoding)
                    .map_err(|error| envelope_error(ArtifactPart::Wal, error))
            })
            .transpose()?;
        let Some(tag) = tag else {
            return match (checkpoint, delta) {
                (PayloadEncoding::LegacyPlaintext, None)
                | (_, Some(PayloadEncoding::LegacyPlaintext)) => Ok(()),
                _ => {
                    tracing::info!(
                        role = ROLE,
                        "Database artifact has sealed parts but no manifest tag"
                    );
                    Err(DatabaseArtifactError::AtRestIntegrity { part: ROLE })
                }
            };
        };
        let Some(keys) = keys else {
            tracing::info!(
                role = ROLE,
                "Sealed database artifact read with no at-rest keys configured"
            );
            return Err(DatabaseArtifactError::AtRestUnavailable);
        };
        let header = Header::parse(tag).map_err(|error| envelope_error_at(ROLE, error))?;
        let data_key = keys
            .key(self.key.space, header.dek_id())
            .await
            .map_err(|error| key_error_at(ROLE, error))?;
        let opened = at_rest::open(&data_key, &self.identity(), tag.to_vec())
            .map_err(|error| envelope_error_at(ROLE, error))?;
        if !opened.is_empty() {
            return Err(envelope_error_at(ROLE, EnvelopeError::Integrity));
        }
        Ok(())
    }
}

/// Room for sealing a part of `len` plaintext bytes in place.
fn sealed_capacity(len: usize) -> Result<usize, DatabaseArtifactError> {
    at_rest::ciphertext_len(len as u64)
        .ok()
        .and_then(|stored| usize::try_from(stored).ok())
        .ok_or(DatabaseArtifactError::PayloadTooLarge(len as u64))
}

/// Seal one part off the async runtime (a checkpoint can be tens of MiB).
/// `plaintext` should already have [`sealed_capacity`], so sealing in place
/// neither reallocates nor copies.
async fn seal_part(
    key: DataKey,
    binding: PartBinding,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, DatabaseArtifactError> {
    let len = plaintext.len() as u64;
    tokio::task::spawn_blocking(move || at_rest::seal(&key, &binding.identity(), plaintext))
        .await
        .map_err(|error| DatabaseArtifactError::Backend(error.to_string()))?
        // `seal` refuses only a plaintext past the TCE1 size limit.
        .map_err(|_| DatabaseArtifactError::PayloadTooLarge(len))
}

/// Turns one part's stored bytes into its plaintext as they stream. Legacy
/// plaintext passes through; a TCE1 part is opened one authenticated 64 KiB
/// segment at a time, so at most one segment is buffered. What it hands on
/// is what the sink receives and the content hash covers.
enum PartDecoder {
    Plain,
    /// Collecting the 64-byte header, which names the data key.
    Header {
        header: Vec<u8>,
        provider: Arc<dyn DataKeyProvider>,
        binding: PartBinding,
        plaintext_len: u64,
    },
    Sealed(Box<SegmentOpener>),
}

impl PartDecoder {
    async fn feed(
        &mut self,
        part: ArtifactPart,
        space: &str,
        mut stored: &[u8],
        hasher: &mut Blake3Hasher,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), DatabaseArtifactError> {
        if let Self::Header {
            header,
            provider,
            binding,
            plaintext_len,
        } = self
        {
            let take = (HEADER_LEN - header.len()).min(stored.len());
            header.extend_from_slice(&stored[..take]);
            stored = &stored[take..];
            if header.len() < HEADER_LEN {
                return Ok(());
            }
            let parsed = Header::parse(header).map_err(|error| envelope_error(part, error))?;
            // The row's plaintext size is part of the stored length already
            // read; a header that disagrees is refused before any key lookup.
            // The segments authenticate the header either way.
            if parsed.plaintext_len() != *plaintext_len {
                return Err(envelope_error(part, EnvelopeError::Integrity));
            }
            let key = provider
                .key(space, parsed.dek_id())
                .await
                .map_err(|error| read_key_error(part, error))?;
            let opener = SegmentOpener::new(&key, &binding.identity(), &parsed)
                .map_err(|error| envelope_error(part, error))?;
            *self = Self::Sealed(Box::new(opener));
        }
        match self {
            Self::Plain => {
                hasher.update(stored);
                sink.write(stored).await
            }
            Self::Sealed(opener) => {
                while let Some(plain) = opener
                    .push(&mut stored)
                    .map_err(|error| envelope_error(part, error))?
                {
                    // An empty part is one empty segment; like a legacy
                    // empty part, the sink sees no write.
                    if !plain.is_empty() {
                        hasher.update(plain);
                        sink.write(plain).await?;
                    }
                }
                Ok(())
            }
            Self::Header { .. } => Ok(()),
        }
    }

    /// Every stored byte was fed: a sealed part must have opened completely.
    fn finish(&self, part: ArtifactPart) -> Result<(), DatabaseArtifactError> {
        match self {
            Self::Plain => Ok(()),
            Self::Header { .. } => Err(envelope_error(part, EnvelopeError::Integrity)),
            Self::Sealed(opener) => opener.finish().map_err(|error| envelope_error(part, error)),
        }
    }
}

/// The plaintext of one whole stored part, for [`open_row`].
async fn open_whole(
    key: &ArtifactKey<'_>,
    part: ArtifactPart,
    encoding: Option<i16>,
    stored: Vec<u8>,
    binding: PartBinding,
    keys: Option<&dyn DataKeyProvider>,
) -> Result<Vec<u8>, DatabaseArtifactError> {
    match PayloadEncoding::from_column(encoding).map_err(|error| envelope_error(part, error))? {
        PayloadEncoding::LegacyPlaintext => Ok(stored),
        PayloadEncoding::Tce1 => {
            let Some(keys) = keys else {
                return Err(DatabaseArtifactError::AtRestUnavailable);
            };
            let header = Header::parse(&stored).map_err(|error| envelope_error(part, error))?;
            let data_key = keys
                .key(key.space, header.dek_id())
                .await
                .map_err(|error| read_key_error(part, error))?;
            at_rest::open(&data_key, &binding.identity(), stored)
                .map_err(|error| envelope_error(part, error))
        }
    }
}

/// The plaintext checkpoint and WAL of a whole stored row, for the offline
/// tool that inspects designated local snapshots (the node itself only
/// streams). Legacy parts come back as stored. The row's manifest tag is
/// checked first, as on a streamed read; sealed parts need `keys` and are
/// opened and authenticated, or the call fails: ciphertext is never
/// returned as a database file.
pub async fn open_row(
    row: database_artifact::Model,
    keys: Option<&dyn DataKeyProvider>,
) -> Result<(Vec<u8>, Option<Vec<u8>>), DatabaseArtifactError> {
    RowManifest::of_row(&row)
        .verify(row.manifest.as_deref(), keys)
        .await?;
    let key = ArtifactKey {
        service: &row.service,
        space: &row.space,
        name: &row.name,
    };
    let checkpoint = open_whole(
        &key,
        ArtifactPart::Checkpoint,
        row.payload_encoding,
        row.payload,
        PartBinding::checkpoint(
            &key,
            &row.checkpoint_content_hash,
            row.checkpoint_size_bytes,
        ),
        keys,
    )
    .await?;
    // Whether there is a WAL is the authenticated metadata's answer; a
    // stored column that disagrees is a tampered row, never a smaller or a
    // larger database.
    let wal = match (row.delta_content_hash.as_deref(), row.delta_payload) {
        (Some(delta_hash), Some(delta)) => Some(
            open_whole(
                &key,
                ArtifactPart::Wal,
                row.delta_encoding,
                delta,
                PartBinding::wal(&key, row.revision, &row.checkpoint_content_hash, delta_hash),
                keys,
            )
            .await?,
        ),
        (None, None) => None,
        _ => {
            return Err(DatabaseArtifactError::AtRestIntegrity {
                part: ArtifactPart::Wal.as_str(),
            })
        }
    };
    Ok((checkpoint, wal))
}

impl SeaOrmDatabaseArtifactRepository {
    /// Stream one payload column into `sink`, decode and hash it, and return
    /// the plaintext's CID.
    async fn read_part(
        &self,
        key: &ArtifactKey<'_>,
        meta: &ArtifactMeta,
        part: ArtifactPart,
        view: &AtRestView,
        sink: &mut dyn ArtifactSink,
        _permit: &ArtifactReadPermit<'_>,
    ) -> Result<String, DatabaseArtifactError> {
        let (column, size_bytes, expected_hash, encoding) = match part {
            ArtifactPart::Checkpoint => (
                database_artifact::Column::Payload,
                meta.checkpoint_size_bytes,
                meta.checkpoint_content_hash.as_str(),
                meta.payload_encoding,
            ),
            ArtifactPart::Wal => (
                database_artifact::Column::DeltaPayload,
                meta.delta_size_bytes,
                meta.delta_content_hash.as_deref().unwrap_or_default(),
                meta.delta_encoding,
            ),
        };
        let plaintext_len = u64::try_from(size_bytes).unwrap_or(0);
        // Legacy or sealed is the column's answer, decided before any byte.
        let mut decoder = match PayloadEncoding::from_column(encoding)
            .map_err(|error| envelope_error(part, error))?
        {
            PayloadEncoding::LegacyPlaintext if !view.legacy_readable() => {
                tracing::info!(
                    role = part.as_str(),
                    "Legacy plaintext database artifact refused in strict at-rest mode"
                );
                return Err(DatabaseArtifactError::LegacyPlaintextRefused {
                    part: part.as_str(),
                });
            }
            PayloadEncoding::LegacyPlaintext => PartDecoder::Plain,
            PayloadEncoding::Tce1 => {
                let Some(provider) = view.provider.clone() else {
                    tracing::info!(
                        role = part.as_str(),
                        "Sealed database artifact read with no at-rest keys configured"
                    );
                    return Err(DatabaseArtifactError::AtRestUnavailable);
                };
                PartDecoder::Header {
                    header: Vec::with_capacity(HEADER_LEN),
                    provider,
                    binding: PartBinding::of(key, meta, part),
                    plaintext_len,
                }
            }
        };
        // A sealed part stores exactly `ciphertext_len(size)` bytes. Its last
        // slice asks for one byte more: bytes appended past that length, or
        // a part cut short, fail as integrity.
        let sealed = !matches!(decoder, PartDecoder::Plain);
        let expected_len = if sealed {
            at_rest::ciphertext_len(plaintext_len).map_err(|error| envelope_error(part, error))?
        } else {
            plaintext_len
        };
        // A small artifact is read in one slice per part. Larger ones keep
        // each transfer to a 4 MiB slice.
        // Gated on the part's own stored size as well, so inconsistent
        // metadata can never ask for a slice past the budget.
        let budget = BASE_TIMEOUT_PAYLOAD_BYTES as u64;
        let slice_bytes = if meta.size_bytes <= budget as i64 && expected_len <= budget {
            expected_len.max(1)
        } else {
            ARTIFACT_CHUNK_BYTES as u64
        };
        let mut hasher = Blake3Hasher::new();
        sink.begin_part(part).await?;
        sink.size_hint(part, plaintext_len);
        #[cfg(feature = "sqlite")]
        let sqlite_row = || {
            use database_artifact::Column;
            database_artifact::Entity::find()
                .select_only()
                .filter(Column::Service.eq(key.service))
                .filter(Column::Space.eq(key.space))
                .filter(Column::Name.eq(key.name))
                .filter(Column::Revision.eq(meta.revision))
                .filter(Column::CheckpointContentHash.eq(meta.checkpoint_content_hash.as_str()))
        };
        #[cfg(feature = "sqlite")]
        let sqlite_multi_slice =
            self.conn.get_database_backend() == DbBackend::Sqlite && expected_len > slice_bytes;
        #[cfg(feature = "sqlite")]
        let mut sqlite = (sqlite_multi_slice && plaintext_len > SQLITE_SLICE_READ_MAX_BYTES as u64)
            .then(|| sqlite::PartReader::new(key, meta, part, expected_len));

        let mut offset = 0_u64;
        while offset < expected_len {
            let len = (expected_len - offset).min(slice_bytes);
            #[cfg(feature = "sqlite")]
            if let Some(reader) = &mut sqlite {
                let slice = reader
                    .read(&self.conn, offset, len, sealed, _permit.sqlite.clone())
                    .await?;
                decoder
                    .feed(part, key.space, slice, &mut hasher, sink)
                    .await?;
                offset += len;
                continue;
            }
            let ask = if sealed && offset + len == expected_len {
                len + 1
            } else {
                len
            };
            #[cfg(feature = "sqlite")]
            let ask = if !sealed && sqlite_multi_slice && offset + len == expected_len {
                len + 1
            } else {
                ask
            };
            // `substr` is 1-based and takes int4 on PostgreSQL.
            let start = i32::try_from(offset + 1)
                .map_err(|_| DatabaseArtifactError::PayloadTooLarge(expected_len))?;
            let slice = database_artifact::Entity::find()
                .select_only()
                .expr(
                    Func::cust("substr")
                        .arg(Expr::col(column))
                        .arg(start)
                        .arg(ask as i32),
                )
                .filter(database_artifact::Column::Service.eq(key.service))
                .filter(database_artifact::Column::Space.eq(key.space))
                .filter(database_artifact::Column::Name.eq(key.name))
                .filter(database_artifact::Column::Revision.eq(meta.revision))
                .filter(
                    database_artifact::Column::CheckpointContentHash
                        .eq(meta.checkpoint_content_hash.as_str()),
                )
                .into_tuple::<Option<Vec<u8>>>()
                .one(&self.conn)
                .await?;
            // No row: the artifact was replaced or deleted since `meta`.
            let Some(slice) = slice else {
                return Err(DatabaseArtifactError::ArtifactChanged);
            };
            let slice = slice.unwrap_or_default();
            if slice.len() as u64 != len {
                if sealed {
                    tracing::info!(
                        role = part.as_str(),
                        expected = expected_len,
                        "Sealed database artifact part is not its sealed length"
                    );
                    return Err(DatabaseArtifactError::AtRestIntegrity {
                        part: part.as_str(),
                    });
                }
                let actual = offset + slice.len() as u64;
                #[cfg(feature = "sqlite")]
                let actual = if sqlite_multi_slice {
                    use sea_orm::QueryTrait;
                    // In the slice path the last read looks one byte beyond
                    // the declared part. Report the full length on mismatch.
                    let query = sqlite_row()
                        .expr(Func::cust("length").arg(Expr::col(column)))
                        .build(DbBackend::Sqlite);
                    let row = self
                        .conn
                        .query_one_sqlite_read(query)
                        .await?
                        .ok_or(DatabaseArtifactError::ArtifactChanged)?;
                    row.try_get_by_index::<Option<i64>>(0)?.unwrap_or(0) as u64
                } else {
                    actual
                };
                return Err(DatabaseArtifactError::SizeMismatch {
                    part: part.as_str(),
                    expected: expected_len,
                    actual,
                });
            }
            decoder
                .feed(part, key.space, &slice, &mut hasher, sink)
                .await?;
            offset += len;
        }
        #[cfg(feature = "sqlite")]
        if sqlite_multi_slice {
            drop(sqlite);
            if sqlite_row()
                .column(database_artifact::Column::Revision)
                .into_tuple::<i64>()
                .one(&self.conn)
                .await?
                .is_none()
            {
                return Err(DatabaseArtifactError::ArtifactChanged);
            }
        }
        decoder.finish(part)?;
        let actual = hasher.finalize().to_cid(0x55).to_string();
        if actual != expected_hash {
            return Err(DatabaseArtifactError::HashMismatch {
                part: part.as_str(),
            });
        }
        sink.finish_part().await?;
        Ok(actual)
    }

    pub async fn is_artifact_frozen_on<C: sea_orm::ConnectionTrait>(
        db: &C,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<bool, DatabaseArtifactError> {
        use database_artifact::Column;
        let frozen = database_artifact::Entity::find_by_id((
            service.to_string(),
            space.to_string(),
            name.to_string(),
        ))
        .select_only()
        .column(Column::Frozen)
        .into_tuple::<bool>()
        .one(db)
        .await?;
        Ok(frozen.unwrap_or(false))
    }

    pub(crate) async fn is_artifact_frozen(
        &self,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<bool, DatabaseArtifactError> {
        Self::is_artifact_frozen_on(&self.conn, service, space, name).await
    }
}

/// Freeze the Postgres `database_artifact` row at `(revision, checkpoint_content_hash)`
/// so Postgres writes (`database_artifact` updates and `artifact_part` inserts)
/// are blocked by both repository guards and the Postgres freeze trigger (TC-1491).
/// Returns `Ok(true)` if the row is now frozen at that exact head (including when
/// already frozen at the same head), or `Ok(false)` if missing or moved past that head.
pub async fn freeze_artifact<C: sea_orm::ConnectionTrait>(
    conn: &C,
    service: &str,
    space: &str,
    name: &str,
    revision: i64,
    checkpoint_content_hash: &str,
) -> Result<bool, DatabaseArtifactError> {
    use database_artifact::Column;
    use sea_orm::{sea_query::Expr, ColumnTrait, EntityTrait, QueryFilter, QuerySelect};

    let updated = database_artifact::Entity::update_many()
        .col_expr(Column::Frozen, Expr::value(true))
        .filter(Column::Service.eq(service))
        .filter(Column::Space.eq(space))
        .filter(Column::Name.eq(name))
        .filter(Column::Revision.eq(revision))
        .filter(Column::CheckpointContentHash.eq(checkpoint_content_hash))
        .filter(Column::Frozen.eq(false))
        .exec(conn)
        .await?;
    if updated.rows_affected == 1 {
        return Ok(true);
    }

    let existing = database_artifact::Entity::find_by_id((
        service.to_string(),
        space.to_string(),
        name.to_string(),
    ))
    .select_only()
    .column(Column::Revision)
    .column(Column::CheckpointContentHash)
    .column(Column::Frozen)
    .into_tuple::<(i64, String, bool)>()
    .one(conn)
    .await?;

    Ok(matches!(
        existing,
        Some((rev, hash, true)) if rev == revision && hash == checkpoint_content_hash
    ))
}

/// Opaque preparation state fetched before opening a copy-back transaction
/// (at-rest data key, chunked storage configuration).
#[derive(Clone, Default)]
pub struct CopyBackPrep {
    data_key: Option<crate::at_rest::DataKey>,
}

impl CopyBackPrep {
    pub fn none() -> Self {
        Self { data_key: None }
    }
}

/// Effective Postgres copy-back artifact size cap (`64 MiB` pilot cap unless
/// `chunked_artifacts` is enabled with an explicit non-zero artifact cap).
pub fn effective_copy_back_cap(
    repo: &dyn DatabaseArtifactRepository,
    service: &str,
    space: &str,
    name: &str,
) -> u64 {
    const PILOT_CAP: u64 = 64 * 1024 * 1024;
    if repo.chunked_checkpoints(service, space, name) {
        let cap = repo.effective_max_write_bytes(service, space, name);
        if cap > 0 {
            return cap;
        }
    }
    let legacy = repo.max_write_bytes();
    if legacy > 0 {
        legacy.min(PILOT_CAP)
    } else {
        PILOT_CAP
    }
}

/// Unfreeze a frozen Postgres `database_artifact` row (for bounded copy-back or
/// rollback recovery, TC-1491). Returns `Ok(true)` if a frozen row was unfrozen.
pub async fn unfreeze_artifact<C: sea_orm::ConnectionTrait>(
    conn: &C,
    service: &str,
    space: &str,
    name: &str,
) -> Result<bool, DatabaseArtifactError> {
    use database_artifact::Column;
    use sea_orm::{sea_query::Expr, ColumnTrait, EntityTrait, QueryFilter};

    let updated = database_artifact::Entity::update_many()
        .col_expr(Column::Frozen, Expr::value(false))
        .filter(Column::Service.eq(service))
        .filter(Column::Space.eq(space))
        .filter(Column::Name.eq(name))
        .filter(Column::Frozen.eq(true))
        .exec(conn)
        .await?;
    Ok(updated.rows_affected > 0)
}

#[async_trait]
impl DatabaseArtifactRepository for SeaOrmDatabaseArtifactRepository {
    async fn load_meta(
        &self,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
        use database_artifact::Column;
        self.check_space_read(space).await?;
        let meta = database_artifact::Entity::find_by_id((
            service.to_string(),
            space.to_string(),
            name.to_string(),
        ))
        .select_only()
        .column(Column::Revision)
        .column(Column::SizeBytes)
        .column(Column::ContentHash)
        .column(Column::CheckpointContentHash)
        .column(Column::CheckpointSizeBytes)
        .column(Column::DeltaContentHash)
        .column(Column::DeltaSizeBytes)
        .column(Column::UpdatedAt)
        .column(Column::StorageMode)
        .column(Column::Backend)
        .column(Column::PayloadEncoding)
        .column(Column::DeltaEncoding)
        .column(Column::Manifest)
        .into_model::<ArtifactMeta>()
        .one(&self.conn)
        .await?;
        let key = (service.to_string(), space.to_string(), name.to_string());
        if meta
            .as_ref()
            .is_some_and(|m| m.storage_mode == "checkpoint-parts-v1")
        {
            self.observed_chunked.insert(key);
        } else {
            self.observed_chunked.remove(&key);
        }
        Ok(meta)
    }

    async fn read_chunks(
        &self,
        service: &str,
        space: &str,
        name: &str,
        meta: &ArtifactMeta,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), DatabaseArtifactError> {
        self.check_space_read(space).await?;
        // Parts stream in bounded statements: the whole-artifact read cap and
        // the large-transfer permit below are for the single-row layout.
        if self
            .read_chunk_layout(service, space, name, meta, None, sink)
            .await?
        {
            return Ok(());
        }
        // TC-2961: refuse an oversized database before any slice is read.
        if self.max_read_bytes != 0 {
            for (part, bytes) in [
                (ArtifactPart::Checkpoint, meta.checkpoint_size_bytes),
                (ArtifactPart::Wal, meta.delta_size_bytes),
            ] {
                if u64::try_from(bytes).unwrap_or(0) > self.max_read_bytes {
                    return Err(DatabaseArtifactError::ReadLimitExceeded {
                        part: part.as_str(),
                    });
                }
            }
        }
        let total = u64::try_from(
            meta.checkpoint_size_bytes
                .saturating_add(meta.delta_size_bytes),
        )
        .unwrap_or(0);
        let largest_part =
            u64::try_from(meta.checkpoint_size_bytes.max(meta.delta_size_bytes)).unwrap_or(0);
        let permit = self.read_transfer_permit(total, largest_part).await;
        let key = ArtifactKey {
            service,
            space,
            name,
        };
        // One view for both parts: the mode and keys a read sees. The
        // manifest tag is checked before any byte reaches the sink.
        let view = self.at_rest_view();
        RowManifest::of_meta(key, meta)
            .verify(meta.manifest.as_deref(), view.provider.as_deref())
            .await?;
        let checkpoint = self
            .read_part(&key, meta, ArtifactPart::Checkpoint, &view, sink, &permit)
            .await?;
        let logical = match &meta.delta_content_hash {
            Some(delta_hash) => {
                self.read_part(&key, meta, ArtifactPart::Wal, &view, sink, &permit)
                    .await?;
                hash(format!("{checkpoint}:{delta_hash}").as_bytes())
                    .to_cid(0x55)
                    .to_string()
            }
            None => checkpoint,
        };
        if logical != meta.content_hash {
            return Err(DatabaseArtifactError::HashMismatch { part: "content" });
        }
        Ok(())
    }

    async fn read_part_chunks(
        &self,
        service: &str,
        space: &str,
        name: &str,
        meta: &ArtifactMeta,
        part: ArtifactPart,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), DatabaseArtifactError> {
        self.check_space_read(space).await?;
        // The chunked layout streams one part on its own: the shadow source
        // reads the checkpoint and the WAL separately, even of a row that has both.
        if self
            .read_chunk_layout(service, space, name, meta, Some(part), sink)
            .await?
        {
            return Ok(());
        }
        let size_bytes = match part {
            ArtifactPart::Checkpoint => meta.checkpoint_size_bytes,
            ArtifactPart::Wal if meta.has_delta() => meta.delta_size_bytes,
            ArtifactPart::Wal => {
                return Err(DatabaseArtifactError::Sink(
                    "the artifact has no WAL delta".into(),
                ))
            }
        };
        let bytes = u64::try_from(size_bytes).unwrap_or(0);
        if self.max_read_bytes != 0 && bytes > self.max_read_bytes {
            return Err(DatabaseArtifactError::ReadLimitExceeded {
                part: part.as_str(),
            });
        }
        let permit = self.read_transfer_permit(bytes, bytes).await;
        let key = ArtifactKey {
            service,
            space,
            name,
        };
        // The manifest tag is checked before any byte reaches the sink, as in
        // `read_chunks`.
        let view = self.at_rest_view();
        RowManifest::of_meta(key, meta)
            .verify(meta.manifest.as_deref(), view.provider.as_deref())
            .await?;
        self.read_part(&key, meta, part, &view, sink, &permit)
            .await?;
        Ok(())
    }

    fn chunked_checkpoints(&self, service: &str, space: &str, name: &str) -> bool {
        self.chunk_limits.is_some()
            || self
                .observed_chunked
                .contains(&(service.into(), space.into(), name.into()))
    }

    fn max_write_bytes(&self) -> u64 {
        self.max_write_bytes
    }

    fn effective_max_write_bytes(&self, service: &str, space: &str, name: &str) -> u64 {
        if self.chunked_checkpoints(service, space, name) {
            self.chunk_limits.map_or(0, |limits| limits.artifact_bytes)
        } else {
            self.max_write_bytes
        }
    }

    fn max_read_bytes(&self) -> u64 {
        self.max_read_bytes
    }

    async fn save_snapshot(
        &self,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        expected: ArtifactExpectation,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        self.write_chunk_snapshot(service, space, name, snapshot, expected)
            .await
    }

    async fn save_wal_snapshot(
        &self,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        expected: ArtifactExpectation,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        self.write_chunk_file(service, space, name, snapshot, expected, ArtifactPart::Wal)
            .await
    }

    async fn prepare_copy_back(
        &self,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<CopyBackPrep, DatabaseArtifactError> {
        if self.conn.get_database_backend() == DbBackend::Postgres
            && self.chunked_checkpoints(service, space, name)
        {
            self.configure_chunked_storage().await?;
        }
        // Both layouts seal with the same key: parts chunk by chunk.
        let data_key = self.write_key(space).await?;
        Ok(CopyBackPrep { data_key })
    }

    async fn copy_back_checkpoint_in_txn(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        min_revision: i64,
        prep: &CopyBackPrep,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        use std::io::Read;
        let size = snapshot
            .as_file()
            .metadata()
            .map_err(artifact_io_error)?
            .len();
        let cap = effective_copy_back_cap(self, service, space, name);
        if size > cap || size > i64::MAX as u64 {
            return Err(DatabaseArtifactError::StorageLimit);
        }
        let _large = self.large_transfer_permit(size).await;
        unfreeze_artifact(txn, service, space, name).await?;

        let existing = database_artifact::Entity::find_by_id((
            service.to_string(),
            space.to_string(),
            name.to_string(),
        ))
        .select_only()
        .column(database_artifact::Column::Revision)
        .column(database_artifact::Column::CheckpointContentHash)
        .column(database_artifact::Column::StorageMode)
        .into_tuple::<(i64, String, String)>()
        .one(txn)
        .await?;

        let existing_is_chunked = existing
            .as_ref()
            .is_some_and(|(_, _, mode)| mode == "checkpoint-parts-v1");
        if txn.get_database_backend() == DbBackend::Postgres
            && (self.chunked_checkpoints(service, space, name) || existing_is_chunked)
        {
            return self
                .write_chunk_snapshot_in_txn(
                    txn,
                    service,
                    space,
                    name,
                    snapshot,
                    min_revision,
                    prep.data_key.clone(),
                )
                .await;
        }

        let size_usize =
            usize::try_from(size).map_err(|_| DatabaseArtifactError::PayloadTooLarge(size))?;
        self.check_write(size_usize)?;
        let mut payload = Vec::with_capacity(size_usize);
        snapshot
            .as_file()
            .try_clone()
            .map_err(artifact_io_error)?
            .read_to_end(&mut payload)
            .map_err(artifact_io_error)?;
        let size_bytes = payload.len() as i64;
        let content_hash = hash(&payload).to_cid(0x55).to_string();
        let (stored, encoding) = match &prep.data_key {
            None => (payload, PayloadEncoding::LegacyPlaintext),
            Some(data_key) => {
                let mut plaintext = Vec::with_capacity(sealed_capacity(payload.len())?);
                plaintext.extend_from_slice(&payload);
                let binding = PartBinding::checkpoint(
                    &ArtifactKey {
                        service,
                        space,
                        name,
                    },
                    &content_hash,
                    size_bytes,
                );
                (
                    seal_part(data_key.clone(), binding, plaintext).await?,
                    PayloadEncoding::Tce1,
                )
            }
        };

        let revision = existing
            .as_ref()
            .map_or(min_revision, |(rev, _, _)| (*rev + 1).max(min_revision));
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("current timestamps should format as RFC3339");
        let manifest = prep
            .data_key
            .as_ref()
            .map(|data_key| {
                RowManifest {
                    key: ArtifactKey {
                        service,
                        space,
                        name,
                    },
                    revision,
                    content_hash: &content_hash,
                    size_bytes,
                    checkpoint: SqlManifestPart {
                        content_hash: &content_hash,
                        size_bytes,
                        encoding: encoding.to_column(),
                    },
                    delta: None,
                }
                .seal(data_key)
            })
            .transpose()?;

        match existing {
            Some(_) => {
                let update = database_artifact::Entity::update_many()
                    .col_expr(database_artifact::Column::Revision, Expr::value(revision))
                    .col_expr(
                        database_artifact::Column::ContentHash,
                        Expr::value(content_hash.clone()),
                    )
                    .col_expr(database_artifact::Column::Payload, Expr::value(stored))
                    .col_expr(
                        database_artifact::Column::PayloadEncoding,
                        Expr::value(encoding.to_column()),
                    )
                    .col_expr(
                        database_artifact::Column::SizeBytes,
                        Expr::value(size_bytes),
                    )
                    .col_expr(
                        database_artifact::Column::Backend,
                        Expr::value("storage.database"),
                    )
                    .col_expr(
                        database_artifact::Column::StorageMode,
                        Expr::value("database-blob"),
                    )
                    .col_expr(
                        database_artifact::Column::UpdatedAt,
                        Expr::value(now.clone()),
                    )
                    .col_expr(
                        database_artifact::Column::CheckpointSizeBytes,
                        Expr::value(size_bytes),
                    )
                    .col_expr(
                        database_artifact::Column::CheckpointContentHash,
                        Expr::value(content_hash.clone()),
                    )
                    .col_expr(
                        database_artifact::Column::DeltaPayload,
                        Expr::value(Option::<Vec<u8>>::None),
                    )
                    .col_expr(
                        database_artifact::Column::DeltaContentHash,
                        Expr::value(Option::<String>::None),
                    )
                    .col_expr(
                        database_artifact::Column::DeltaSizeBytes,
                        Expr::value(0_i64),
                    )
                    .col_expr(
                        database_artifact::Column::DeltaEncoding,
                        Expr::value(Option::<i16>::None),
                    )
                    .col_expr(database_artifact::Column::Frozen, Expr::value(false))
                    .col_expr(database_artifact::Column::Manifest, Expr::value(manifest))
                    .filter(database_artifact::Column::Service.eq(service))
                    .filter(database_artifact::Column::Space.eq(space))
                    .filter(database_artifact::Column::Name.eq(name))
                    .filter(database_artifact::Column::Frozen.eq(false))
                    .exec(txn)
                    .await?;
                if update.rows_affected != 1 {
                    return Err(DatabaseArtifactError::Backend(
                        "concurrent database artifact update".to_string(),
                    ));
                }
            }
            None => {
                database_artifact::ActiveModel {
                    service: Set(service.to_string()),
                    space: Set(space.to_string()),
                    name: Set(name.to_string()),
                    revision: Set(revision),
                    content_hash: Set(content_hash.clone()),
                    payload: Set(stored),
                    size_bytes: Set(size_bytes),
                    backend: Set("storage.database".to_string()),
                    storage_mode: Set("database-blob".to_string()),
                    created_at: Set(now.clone()),
                    updated_at: Set(now.clone()),
                    checkpoint_size_bytes: Set(size_bytes),
                    checkpoint_content_hash: Set(content_hash.clone()),
                    delta_payload: Set(None),
                    delta_content_hash: Set(None),
                    delta_size_bytes: Set(0),
                    frozen: Set(false),
                    payload_encoding: Set(encoding.to_column()),
                    delta_encoding: Set(None),
                    manifest: Set(manifest),
                }
                .insert(txn)
                .await?;
            }
        }
        drop_wal_marks_on(txn, service, space, name).await?;
        Ok(ArtifactMeta {
            revision,
            size_bytes,
            content_hash: content_hash.clone(),
            checkpoint_content_hash: content_hash,
            checkpoint_size_bytes: size_bytes,
            delta_content_hash: None,
            delta_size_bytes: 0,
            updated_at: now,
            storage_mode: "database-blob".into(),
            backend: "storage.database".into(),
            payload_encoding: encoding.to_column(),
            delta_encoding: None,
            manifest: None,
        })
    }

    async fn save(
        &self,
        service: &str,
        space: &str,
        name: &str,
        payload: ::bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
        // TC-2961: before the writer lock, the hash and any statement.
        self.check_write(payload.len())?;
        // Before the writer lock: a waiting save holds nothing else.
        let _large = self.large_transfer_permit(payload.len() as u64).await;
        let _ = TRANSFER_STARTED.try_with(|started| {
            started.store(true, std::sync::atomic::Ordering::Release);
        });
        self.ensure_legacy_write(service, space, name).await?;
        // Before the writer lock: preparing the space's key may write the
        // key store, which takes that lock on SQLite.
        let data_key = self.write_key(space).await?;
        let size_bytes = i64::try_from(payload.len())
            .map_err(|_| DatabaseArtifactError::PayloadTooLarge(payload.len() as u64))?;
        // Hash and size stay those of the plaintext, sealed or not.
        let content_hash = hash(&payload).to_cid(0x55).to_string();
        let (stored, encoding) = match &data_key {
            None => (payload.to_vec(), PayloadEncoding::LegacyPlaintext),
            Some(data_key) => {
                let mut plaintext = Vec::with_capacity(sealed_capacity(payload.len())?);
                plaintext.extend_from_slice(&payload);
                let binding = PartBinding::checkpoint(
                    &ArtifactKey {
                        service,
                        space,
                        name,
                    },
                    &content_hash,
                    size_bytes,
                );
                (
                    seal_part(data_key.clone(), binding, plaintext).await?,
                    PayloadEncoding::Tce1,
                )
            }
        };
        let _writer = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("current timestamps should format as RFC3339");

        // One autocommit statement per step, never a transaction (TC-2961): a
        // transaction held open while a whole checkpoint uploads pins a pooled
        // connection and its row lock for the whole transfer. The metadata
        // read is its own statement; the write below re-checks what it read.
        // For Absent, the primary key on the create below asserts absence
        // atomically. Details: TC-2214
        let existing = if expected == ArtifactExpectation::Absent {
            None
        } else {
            // Only the metadata the CAS and the shrink warning need: reading the
            // stored checkpoint back would move it a second time.
            database_artifact::Entity::find_by_id((
                service.to_string(),
                space.to_string(),
                name.to_string(),
            ))
            .select_only()
            .column(database_artifact::Column::Revision)
            .column(database_artifact::Column::SizeBytes)
            .column(database_artifact::Column::CheckpointContentHash)
            .column(database_artifact::Column::Frozen)
            .into_tuple::<(i64, i64, String, bool)>()
            .one(&self.conn)
            .await?
            .map(
                |(revision, size_bytes, checkpoint_content_hash, frozen)| CurrentArtifact {
                    revision,
                    size_bytes,
                    checkpoint_content_hash,
                    frozen,
                },
            )
        };

        if existing.as_ref().is_some_and(|model| model.frozen) {
            return Err(DatabaseArtifactError::Frozen);
        }

        expected.check(
            existing
                .as_ref()
                .map(|model| (model.revision, model.checkpoint_content_hash.as_str())),
        )?;

        // A full checkpoint that is a fraction of the content it replaces is
        // the shape of a database that reverted to an older (or empty) state
        // and re-anchored on it. Legitimate causes exist — VACUUM, a large
        // DELETE, WAL compaction — so this warns rather than rejects.
        if let Some(previous) = existing.as_ref() {
            if previous.size_bytes > 0 && size_bytes.saturating_mul(2) < previous.size_bytes {
                tracing::warn!(
                    service,
                    revision = previous.revision,
                    previous_logical_bytes = previous.size_bytes,
                    bytes = size_bytes,
                    "Database checkpoint shrank sharply against the artifact it replaces"
                );
            }
        }

        let revision = existing
            .as_ref()
            .map(|model| model.revision + 1)
            .unwrap_or(1);
        // The new row's manifest tag when sealing; mode `off` clears it.
        let manifest = data_key
            .as_ref()
            .map(|data_key| {
                RowManifest {
                    key: ArtifactKey {
                        service,
                        space,
                        name,
                    },
                    revision,
                    content_hash: &content_hash,
                    size_bytes,
                    checkpoint: SqlManifestPart {
                        content_hash: &content_hash,
                        size_bytes,
                        encoding: encoding.to_column(),
                    },
                    delta: None,
                }
                .seal(data_key)
            })
            .transpose()?;

        // Barrier seam (tests only): lets a second writer observe the same base
        // revision before either commits, exercising the CAS conflict path.
        #[cfg(test)]
        self.wait_at_race_barrier().await;
        if self.single_statement_marks() {
            let base = existing
                .as_ref()
                .map(|model| (model.revision, model.checkpoint_content_hash.as_str()));
            let written = self
                .checkpoint_one_statement(
                    (service, space, name),
                    base,
                    revision,
                    StoredPart {
                        bytes: &stored,
                        encoding: encoding.to_column(),
                        manifest: manifest.as_deref(),
                    },
                    &content_hash,
                    size_bytes,
                    &now,
                )
                .await
                .map_err(|error| {
                    // The composite primary key is the only unique constraint:
                    // a unique violation on an Absent INSERT means another
                    // writer created the artifact first. Details: TC-2214
                    if existing.is_none()
                        && expected == ArtifactExpectation::Absent
                        && matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_)))
                    {
                        DatabaseArtifactError::StaleLineage
                    } else {
                        error.into()
                    }
                })?;
            if written != 1 {
                if self.is_artifact_frozen(service, space, name).await? {
                    return Err(DatabaseArtifactError::Frozen);
                }
                return Err(DatabaseArtifactError::Backend(
                    "concurrent database artifact update".to_string(),
                ));
            }
            return Ok(DatabaseArtifact {
                payload: payload.to_vec(),
                content_hash: content_hash.clone(),
                revision,
                size_bytes,
                updated_at: now,
                backend: "storage.database".to_string(),
                storage_mode: "database-blob".to_string(),
                checkpoint_content_hash: content_hash,
                delta_payload: None,
                delta_content_hash: None,
                delta_size_bytes: 0,
            });
        }
        let scope = self.marked_write_scope(space).await?;

        match existing.as_ref() {
            Some(existing) => {
                // Compare-and-swap on the (revision, checkpoint) this save read.
                // That alone is a CONCURRENCY guard: it catches a writer whose
                // base was superseded between this read and this update, and
                // nothing else — a save re-reads the row every time, so a writer
                // running alone always matches whatever is current no matter how
                // stale its own database is. The lineage assertion checked above
                // is what rejects that writer; pairing the two here is what makes
                // the assertion atomic. Callers surface the conflict and force
                // actor rehydration rather than retry.
                let update = database_artifact::Entity::update_many()
                    .col_expr(database_artifact::Column::Revision, Expr::value(revision))
                    .col_expr(
                        database_artifact::Column::ContentHash,
                        Expr::value(content_hash.clone()),
                    )
                    .col_expr(database_artifact::Column::Payload, Expr::value(stored))
                    .col_expr(
                        database_artifact::Column::PayloadEncoding,
                        Expr::value(encoding.to_column()),
                    )
                    .col_expr(
                        database_artifact::Column::SizeBytes,
                        Expr::value(size_bytes),
                    )
                    .col_expr(
                        database_artifact::Column::Backend,
                        Expr::value("storage.database"),
                    )
                    .col_expr(
                        database_artifact::Column::StorageMode,
                        Expr::value("database-blob"),
                    )
                    .col_expr(
                        database_artifact::Column::UpdatedAt,
                        Expr::value(now.clone()),
                    )
                    .col_expr(
                        database_artifact::Column::CheckpointSizeBytes,
                        Expr::value(size_bytes),
                    )
                    .col_expr(
                        database_artifact::Column::CheckpointContentHash,
                        Expr::value(content_hash.clone()),
                    )
                    .col_expr(
                        database_artifact::Column::DeltaPayload,
                        Expr::value(Option::<Vec<u8>>::None),
                    )
                    .col_expr(
                        database_artifact::Column::DeltaContentHash,
                        Expr::value(Option::<String>::None),
                    )
                    .col_expr(
                        database_artifact::Column::DeltaSizeBytes,
                        Expr::value(0_i64),
                    )
                    .col_expr(
                        database_artifact::Column::DeltaEncoding,
                        Expr::value(Option::<i16>::None),
                    )
                    .col_expr(database_artifact::Column::Manifest, Expr::value(manifest))
                    .filter(database_artifact::Column::Service.eq(service))
                    .filter(database_artifact::Column::Space.eq(space))
                    .filter(database_artifact::Column::Name.eq(name))
                    .filter(database_artifact::Column::Revision.eq(existing.revision))
                    .filter(
                        database_artifact::Column::CheckpointContentHash
                            .eq(existing.checkpoint_content_hash.clone()),
                    )
                    .filter(database_artifact::Column::Frozen.eq(false))
                    .exec(&scope)
                    .await?;
                if update.rows_affected != 1 {
                    if Self::is_artifact_frozen_on(&scope, service, space, name).await? {
                        return Err(DatabaseArtifactError::Frozen);
                    }
                    return Err(DatabaseArtifactError::Backend(
                        "concurrent database artifact update".to_string(),
                    ));
                }
            }
            None => {
                database_artifact::ActiveModel {
                    service: Set(service.to_string()),
                    space: Set(space.to_string()),
                    name: Set(name.to_string()),
                    revision: Set(revision),
                    content_hash: Set(content_hash.clone()),
                    payload: Set(stored),
                    size_bytes: Set(size_bytes),
                    backend: Set("storage.database".to_string()),
                    storage_mode: Set("database-blob".to_string()),
                    created_at: Set(now.clone()),
                    updated_at: Set(now.clone()),
                    checkpoint_size_bytes: Set(size_bytes),
                    checkpoint_content_hash: Set(content_hash.clone()),
                    delta_payload: Set(None),
                    delta_content_hash: Set(None),
                    delta_size_bytes: Set(0),
                    frozen: Set(false),
                    payload_encoding: Set(encoding.to_column()),
                    delta_encoding: Set(None),
                    manifest: Set(manifest),
                }
                .insert(&scope)
                .await
                .map_err(|error| {
                    // For this table the composite primary key is the only unique
                    // constraint; translate a unique violation only for this Absent
                    // INSERT. Details: TC-2214
                    if expected == ArtifactExpectation::Absent
                        && matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_)))
                    {
                        DatabaseArtifactError::StaleLineage
                    } else {
                        error.into()
                    }
                })?;
            }
        }
        // A new checkpoint truncates the WAL, so the marks of the old one go.
        drop_wal_marks(&scope, service, space, name).await?;
        scope.commit().await?;

        Ok(DatabaseArtifact {
            payload: payload.to_vec(),
            content_hash: content_hash.clone(),
            revision,
            size_bytes,
            updated_at: now,
            backend: "storage.database".to_string(),
            storage_mode: "database-blob".to_string(),
            checkpoint_content_hash: content_hash,
            delta_payload: None,
            delta_content_hash: None,
            delta_size_bytes: 0,
        })
    }

    async fn save_delta(
        &self,
        service: &str,
        space: &str,
        name: &str,
        payload: ::bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<DeltaSave, DatabaseArtifactError> {
        self.check_write(payload.len())?;
        self.ensure_legacy_write(service, space, name).await?;
        // Before the writer lock: preparing the space's key may write the
        // key store, which takes that lock on SQLite.
        let data_key = self.write_key(space).await?;
        let _writer = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        // PostgreSQL, a caller that derives from a known checkpoint: the
        // lineage check, the size and the write are one statement; no read
        // of the row first. A sealed delta takes the path below, whose
        // manifest needs the checkpoint's stored size and encoding.
        if data_key.is_none()
            && sea_orm::ConnectionTrait::get_database_backend(&self.conn)
                == sea_orm::DatabaseBackend::Postgres
        {
            if let ArtifactExpectation::Derived {
                revision,
                checkpoint_content_hash,
            } = &expected
            {
                return self
                    .save_delta_cas(
                        (service, space, name),
                        (*revision, checkpoint_content_hash),
                        &payload,
                    )
                    .await;
            }
        }
        let existing = database_artifact::Entity::find_by_id((
            service.to_string(),
            space.to_string(),
            name.to_string(),
        ))
        .select_only()
        .column(database_artifact::Column::Revision)
        .column(database_artifact::Column::CheckpointSizeBytes)
        .column(database_artifact::Column::CheckpointContentHash)
        .column(database_artifact::Column::PayloadEncoding)
        .column(database_artifact::Column::Frozen)
        .into_tuple::<(i64, i64, String, Option<i16>, bool)>()
        .one(&self.conn)
        .await?
        .ok_or(DatabaseArtifactError::MissingCheckpoint)?;

        if existing.4 {
            return Err(DatabaseArtifactError::Frozen);
        }

        // A WAL is only replayable against the checkpoint it was built on, so
        // an actor that hydrated from a different one must not attach its delta
        // here — the resulting (checkpoint, WAL) pair would not describe any
        // database that ever existed.
        expected.check(Some((existing.0, existing.2.as_str())))?;

        let delta_size_bytes = i64::try_from(payload.len())
            .map_err(|_| DatabaseArtifactError::PayloadTooLarge(payload.len() as u64))?;
        let delta_content_hash = hash(&payload).to_cid(0x55).to_string();
        let logical_content_hash =
            hash(format!("{}:{}", existing.2, delta_content_hash).as_bytes())
                .to_cid(0x55)
                .to_string();
        let size_bytes = existing
            .1
            .checked_add(delta_size_bytes)
            .ok_or(DatabaseArtifactError::PayloadTooLarge(u64::MAX))?;
        let revision = existing.0 + 1;
        // Hash and size above stay those of the plaintext; the sealed WAL is
        // bound to the revision it is written at and the checkpoint it
        // applies to.
        let (stored, encoding) = match &data_key {
            None => (payload.to_vec(), PayloadEncoding::LegacyPlaintext),
            Some(data_key) => {
                let mut plaintext = Vec::with_capacity(sealed_capacity(payload.len())?);
                plaintext.extend_from_slice(&payload);
                let binding = PartBinding::wal(
                    &ArtifactKey {
                        service,
                        space,
                        name,
                    },
                    revision,
                    &existing.2,
                    &delta_content_hash,
                );
                (
                    seal_part(data_key.clone(), binding, plaintext).await?,
                    PayloadEncoding::Tce1,
                )
            }
        };
        // The row's new manifest tag when sealing; mode `off` clears it. Its
        // checkpoint fields are the columns read above (the update below is
        // pinned to that revision and checkpoint hash); a checkpoint whose
        // stored size or encoding disagrees still fails its own read checks.
        let manifest = data_key
            .as_ref()
            .map(|data_key| {
                RowManifest {
                    key: ArtifactKey {
                        service,
                        space,
                        name,
                    },
                    revision,
                    content_hash: &logical_content_hash,
                    size_bytes,
                    checkpoint: SqlManifestPart {
                        content_hash: &existing.2,
                        size_bytes: existing.1,
                        encoding: existing.3,
                    },
                    delta: Some(SqlManifestPart {
                        content_hash: &delta_content_hash,
                        size_bytes: delta_size_bytes,
                        encoding: encoding.to_column(),
                    }),
                }
                .seal(data_key)
            })
            .transpose()?;
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("current timestamps should format as RFC3339");
        if self.single_statement_marks() {
            let written = self
                .delta_one_statement(
                    (service, space, name),
                    (existing.0, existing.2.as_str()),
                    revision,
                    &payload,
                    StoredPart {
                        bytes: &stored,
                        encoding: encoding.to_column(),
                        manifest: manifest.as_deref(),
                    },
                    &logical_content_hash,
                    &delta_content_hash,
                    size_bytes,
                    &now,
                )
                .await?;
            if written != 1 {
                if self.is_artifact_frozen(service, space, name).await? {
                    return Err(DatabaseArtifactError::Frozen);
                }
                return Err(DatabaseArtifactError::Backend(
                    "concurrent database artifact update".to_string(),
                ));
            }
            return Ok(DeltaSave {
                revision,
                size_bytes,
                delta_size_bytes,
            });
        }
        let scope = self.marked_write_scope(space).await?;

        let update = database_artifact::Entity::update_many()
            .col_expr(database_artifact::Column::Revision, Expr::value(revision))
            .col_expr(
                database_artifact::Column::ContentHash,
                Expr::value(logical_content_hash.clone()),
            )
            .col_expr(
                database_artifact::Column::DeltaPayload,
                Expr::value(Some(stored)),
            )
            .col_expr(
                database_artifact::Column::DeltaEncoding,
                Expr::value(encoding.to_column()),
            )
            .col_expr(
                database_artifact::Column::DeltaContentHash,
                Expr::value(Some(delta_content_hash.clone())),
            )
            .col_expr(
                database_artifact::Column::DeltaSizeBytes,
                Expr::value(delta_size_bytes),
            )
            .col_expr(
                database_artifact::Column::SizeBytes,
                Expr::value(size_bytes),
            )
            .col_expr(
                database_artifact::Column::StorageMode,
                Expr::value("checkpoint+wal"),
            )
            .col_expr(database_artifact::Column::UpdatedAt, Expr::value(now))
            .col_expr(database_artifact::Column::Manifest, Expr::value(manifest))
            .filter(database_artifact::Column::Service.eq(service))
            .filter(database_artifact::Column::Space.eq(space))
            .filter(database_artifact::Column::Name.eq(name))
            .filter(database_artifact::Column::Revision.eq(existing.0))
            .filter(database_artifact::Column::CheckpointContentHash.eq(existing.2.clone()))
            .filter(database_artifact::Column::Frozen.eq(false))
            .exec(&scope)
            .await?;
        if update.rows_affected != 1 {
            if Self::is_artifact_frozen_on(&scope, service, space, name).await? {
                return Err(DatabaseArtifactError::Frozen);
            }
            return Err(DatabaseArtifactError::Backend(
                "concurrent database artifact update".to_string(),
            ));
        }

        // The mark commits with the WAL it describes: where the stored WAL
        // ends at this revision, and the SHA-256 of its bytes.
        Self::insert_wal_mark(
            &scope,
            (service, space, name),
            revision,
            &existing.2,
            &payload,
        )
        .await?;

        scope.commit().await?;
        Ok(DeltaSave {
            revision,
            size_bytes,
            delta_size_bytes,
        })
    }

    async fn load_wal_marks(
        &self,
        service: &str,
        space: &str,
        name: &str,
        revisions: &[i64],
    ) -> Result<Vec<WalMark>, DatabaseArtifactError> {
        use sql_wal_mark::Column;
        if revisions.is_empty() {
            return Ok(Vec::new());
        }
        self.check_space_read(space).await?;
        let rows = sql_wal_mark::Entity::find()
            .filter(Column::Service.eq(service))
            .filter(Column::Space.eq(space))
            .filter(Column::Name.eq(name))
            .filter(Column::Revision.is_in(revisions.iter().copied()))
            .all(&self.conn)
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                Some(WalMark {
                    revision: row.revision,
                    checkpoint_content_hash: row.checkpoint_content_hash,
                    wal_end_bytes: u64::try_from(row.wal_end_bytes).ok()?,
                    wal_prefix_sha256: hex::decode(&row.wal_prefix_sha256).ok()?.try_into().ok()?,
                })
            })
            .collect())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn artifact_io_error(error: std::io::Error) -> DatabaseArtifactError {
    DatabaseArtifactError::Backend(error.to_string())
}

/// Delete every WAL mark of the artifact on `conn`.
async fn drop_wal_marks_on<C: sea_orm::ConnectionTrait>(
    conn: &C,
    service: &str,
    space: &str,
    name: &str,
) -> Result<(), DbErr> {
    sql_wal_mark::Entity::delete_many()
        .filter(sql_wal_mark::Column::Service.eq(service))
        .filter(sql_wal_mark::Column::Space.eq(space))
        .filter(sql_wal_mark::Column::Name.eq(name))
        .exec(conn)
        .await?;
    Ok(())
}

/// Delete every WAL mark of the artifact in `scope`'s transaction.
async fn drop_wal_marks(
    scope: &FencedWrite,
    service: &str,
    space: &str,
    name: &str,
) -> Result<(), DbErr> {
    drop_wal_marks_on(scope, service, space, name).await
}

/// Test-only whole-artifact read built on the public streaming API, so tests
/// can assert on payload bytes. There is deliberately no such method on the
/// repository: the node never reads a whole row.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    #[async_trait]
    pub(crate) trait ReadAll {
        async fn read_all(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<DatabaseArtifact>, DatabaseArtifactError>;
    }

    #[async_trait]
    impl<T: DatabaseArtifactRepository + ?Sized> ReadAll for T {
        async fn read_all(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<Option<DatabaseArtifact>, DatabaseArtifactError> {
            let mut sink = MemorySink::default();
            let Some(meta) = read_artifact(self, service, space, name, &mut sink).await? else {
                return Ok(None);
            };
            Ok(Some(DatabaseArtifact {
                payload: sink.checkpoint,
                content_hash: meta.content_hash,
                revision: meta.revision,
                size_bytes: meta.size_bytes,
                updated_at: meta.updated_at,
                backend: meta.backend,
                storage_mode: meta.storage_mode,
                checkpoint_content_hash: meta.checkpoint_content_hash,
                delta_payload: sink.wal,
                delta_content_hash: meta.delta_content_hash,
                delta_size_bytes: meta.delta_size_bytes,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::ReadAll;
    use super::*;
    use crate::migrations::{
        m20261118_010000_artifact_payload_encoding::Migration as ArtifactEncodingMigration,
        Migrator,
    };
    use sea_orm::{ConnectOptions, Database, Statement};
    use sea_orm_migration::{MigrationTrait, MigratorTrait, SchemaManager};

    #[tokio::test]
    async fn delta_save_replaces_wal_and_checkpoint_clears_it() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn);

        repo.save(
            "sql",
            "space",
            "main",
            vec![1; 100].into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let delta = repo
            .save_delta(
                "sql",
                "space",
                "main",
                vec![2; 12].into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
        assert_eq!(delta.revision, 2);
        assert_eq!(delta.size_bytes, 112);
        assert_eq!(delta.delta_size_bytes, 12);

        let loaded = repo
            .read_all("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.payload, vec![1; 100]);
        assert_eq!(loaded.delta_payload, Some(vec![2; 12]));
        assert_eq!(loaded.storage_mode, "checkpoint+wal");

        repo.save(
            "sql",
            "space",
            "main",
            vec![3; 80].into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let checkpoint = repo
            .read_all("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.size_bytes, 80);
        assert_eq!(checkpoint.delta_size_bytes, 0);
        assert_eq!(checkpoint.delta_payload, None);
    }

    /// The failure the revision compare-and-swap cannot see: one writer, no
    /// concurrency, holding a database built on a superseded checkpoint.
    #[tokio::test]
    async fn stale_lineage_save_is_rejected_with_no_concurrent_writer() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn);

        let base = repo
            .save(
                "sql",
                "space",
                "main",
                vec![1; 100].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let stale = ArtifactExpectation::Derived {
            revision: base.revision,
            checkpoint_content_hash: base.checkpoint_content_hash.clone(),
        };

        // A live actor advances the database. The stale actor's base is now gone.
        let current = repo
            .save("sql", "space", "main", vec![2; 200].into(), stale.clone())
            .await
            .unwrap();
        assert_eq!(current.revision, 2);

        // The stale actor runs ALONE and re-reads the row, so the revision CAS
        // it performs matches whatever is current — only the lineage it carries
        // says its 100 bytes never derived from these 200.
        let err = repo
            .save("sql", "space", "main", vec![1; 100].into(), stale.clone())
            .await
            .expect_err("a save from a superseded checkpoint must not commit");
        assert!(
            matches!(err, DatabaseArtifactError::StaleLineage),
            "expected a lineage rejection, got {err:?}"
        );
        let err = repo
            .save_delta("sql", "space", "main", vec![9; 12].into(), stale)
            .await
            .expect_err("a WAL built on a superseded checkpoint must not attach");
        assert!(
            matches!(err, DatabaseArtifactError::StaleLineage),
            "expected a lineage rejection, got {err:?}"
        );

        let loaded = repo
            .read_all("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.revision, 2);
        assert_eq!(loaded.payload, vec![2; 200]);
        assert_eq!(loaded.delta_payload, None);

        // The guard rejects only supersession: the caller that is actually
        // caught up still commits.
        repo.save(
            "sql",
            "space",
            "main",
            vec![3; 300].into(),
            ArtifactExpectation::Derived {
                revision: current.revision,
                checkpoint_content_hash: current.checkpoint_content_hash,
            },
        )
        .await
        .expect("a caller on the current checkpoint must still commit");
    }

    /// The other half of the same defect: a database that hydrated from nothing
    /// (an empty one) must not overwrite a row that appeared meanwhile.
    #[tokio::test]
    async fn save_expecting_no_artifact_is_rejected_once_one_exists() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn);

        repo.save(
            "sql",
            "space",
            "main",
            vec![1; 4096].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();

        let err = repo
            .save(
                "sql",
                "space",
                "main",
                vec![0; 8].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .expect_err("an empty database must not clobber durable content");
        assert!(
            matches!(err, DatabaseArtifactError::StaleLineage),
            "expected a lineage rejection, got {err:?}"
        );

        let loaded = repo
            .read_all("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.revision, 1);
        assert_eq!(loaded.payload, vec![1; 4096]);
    }

    /// TC-2961: a payload over the write limit is refused before anything is
    /// written, full checkpoint or WAL delta; one at the limit is saved; the
    /// node's default limit is on.
    #[tokio::test]
    async fn a_payload_over_the_write_limit_is_refused_and_nothing_is_written() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        assert_eq!(
            SeaOrmDatabaseArtifactRepository::new(conn.clone()).max_write_bytes,
            DEFAULT_MAX_ARTIFACT_WRITE_BYTES
        );
        let repo = SeaOrmDatabaseArtifactRepository::new(conn).with_max_write_bytes(4096);
        let refused = |result: Result<_, DatabaseArtifactError>| {
            matches!(
                result,
                Err(DatabaseArtifactError::WriteLimitExceeded {
                    bytes: 4097,
                    limit: 4096
                })
            )
        };

        let over = repo
            .save(
                "sql",
                "space",
                "main",
                vec![1; 4097].into(),
                ArtifactExpectation::Absent,
            )
            .await;
        assert!(refused(over.map(drop)), "the checkpoint is over the limit");
        assert!(repo
            .load_meta("sql", "space", "main")
            .await
            .unwrap()
            .is_none());

        let saved = repo
            .save(
                "sql",
                "space",
                "main",
                vec![1; 4096].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let delta = repo
            .save_delta(
                "sql",
                "space",
                "main",
                vec![2; 4097].into(),
                ArtifactExpectation::Derived {
                    revision: saved.revision,
                    checkpoint_content_hash: saved.checkpoint_content_hash,
                },
            )
            .await;
        assert!(refused(delta.map(drop)), "the delta is over the limit");
        let meta = repo
            .load_meta("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!((meta.revision, meta.delta_size_bytes), (1, 0));
    }

    /// TC-2961: a stored checkpoint or WAL delta over the read limit is
    /// refused before the sink receives anything; one at the limit is read.
    #[tokio::test]
    async fn a_part_over_the_read_limit_is_refused_before_anything_is_read() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        assert_eq!(
            SeaOrmDatabaseArtifactRepository::new(conn.clone()).max_read_bytes,
            DEFAULT_MAX_ARTIFACT_READ_BYTES
        );
        let repo = SeaOrmDatabaseArtifactRepository::new(conn).with_max_read_bytes(4096);
        let read = |name: &'static str| {
            let repo = repo.clone();
            async move {
                let meta = repo.load_meta("sql", "space", name).await.unwrap().unwrap();
                let mut sink = MemorySink::default();
                let result = repo
                    .read_chunks("sql", "space", name, &meta, &mut sink)
                    .await;
                (result, sink)
            }
        };

        repo.save(
            "sql",
            "space",
            "big",
            vec![1; 4097].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let (result, sink) = read("big").await;
        assert!(
            matches!(
                result,
                Err(DatabaseArtifactError::ReadLimitExceeded { part: "checkpoint" })
            ),
            "{result:?}"
        );
        assert!(sink.checkpoint.is_empty() && sink.wal.is_none());

        let saved = repo
            .save(
                "sql",
                "space",
                "wal",
                vec![1; 4096].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let (result, sink) = read("wal").await;
        result.unwrap();
        assert_eq!(sink.checkpoint.len(), 4096, "at the limit is read");
        repo.save_delta(
            "sql",
            "space",
            "wal",
            vec![2; 4097].into(),
            ArtifactExpectation::Derived {
                revision: saved.revision,
                checkpoint_content_hash: saved.checkpoint_content_hash,
            },
        )
        .await
        .unwrap();
        let (result, sink) = read("wal").await;
        assert!(
            matches!(
                result,
                Err(DatabaseArtifactError::ReadLimitExceeded { part: "wal" })
            ),
            "{result:?}"
        );
        assert!(sink.checkpoint.is_empty() && sink.wal.is_none());
    }

    /// Holds every transfer at its first part until the gate opens.
    struct GatedSink {
        entered: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        gate: std::sync::Arc<tokio::sync::Semaphore>,
    }

    #[async_trait]
    impl ArtifactSink for GatedSink {
        fn buffers_in_memory(&self) -> bool {
            false
        }
        async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
            Ok(())
        }
        async fn begin_part(&mut self, part: ArtifactPart) -> Result<(), DatabaseArtifactError> {
            if part == ArtifactPart::Checkpoint {
                self.entered
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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

    /// TC-2961: at most [`MAX_CONCURRENT_LARGE_TRANSFERS`] transfers over
    /// 8 MiB run at once; the next one starts when one of them ends, and a
    /// small one is never held back by them.
    #[tokio::test]
    async fn large_transfers_run_at_most_two_at_a_time() {
        use std::sync::{atomic::Ordering, Arc};

        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn);
        let large = BASE_TIMEOUT_PAYLOAD_BYTES + 1;
        repo.save(
            "sql",
            "space",
            "large",
            vec![1; large].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        repo.save(
            "sql",
            "space",
            "small",
            vec![1; 16].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let read = |name: &'static str| {
            let repo = repo.clone();
            let mut sink = GatedSink {
                entered: entered.clone(),
                gate: gate.clone(),
            };
            tokio::spawn(async move {
                let meta = repo.load_meta("sql", "space", name).await.unwrap().unwrap();
                repo.read_chunks("sql", "space", name, &meta, &mut sink)
                    .await
            })
        };
        let wait_for = |count: usize| {
            let entered = entered.clone();
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    while entered.load(Ordering::SeqCst) < count {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("transfers did not start");
            }
        };

        let readers: Vec<_> = (0..3).map(|_| read("large")).collect();
        wait_for(2).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(entered.load(Ordering::SeqCst), 2, "the third waits");
        let small = read("small");
        wait_for(3).await;

        // Each sink hands its gate permit back, so one lets every transfer
        // through in turn; the third large one enters when a slot frees.
        gate.add_permits(1);
        small.await.unwrap().unwrap();
        for reader in readers {
            reader.await.unwrap().unwrap();
        }
        assert_eq!(entered.load(Ordering::SeqCst), 4);
    }

    /// Collects the large-transfer slow-wait lines of the current thread.
    #[derive(Clone, Default)]
    struct LargeTransferLines(
        Arc<std::sync::Mutex<Vec<std::collections::BTreeMap<String, String>>>>,
    );

    struct LineFields<'a>(&'a mut std::collections::BTreeMap<String, String>);

    impl tracing::field::Visit for LineFields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LargeTransferLines {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().target() != LARGE_TRANSFER_LOG_TARGET {
                return;
            }
            let mut fields = std::collections::BTreeMap::new();
            event.record(&mut LineFields(&mut fields));
            self.0.lock().unwrap().push(fields);
        }
    }

    /// TC-4519: a large transfer queued on the node-wide permits is timed in
    /// the request's `lock_wait_ns` and, past the threshold, logged once with
    /// a data-free line; an immediate permit adds neither.
    #[tokio::test]
    async fn a_large_transfer_waiting_for_a_permit_is_timed_and_logged() {
        use tracing_subscriber::layer::SubscriberExt;

        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn);
        let large = (BASE_TIMEOUT_PAYLOAD_BYTES + 1) as u64;
        LARGE_TRANSFER_SLOW_WAIT_LIMITER.reset();
        let lines = LargeTransferLines::default();
        let _subscriber =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));

        // Free permits: no wait recorded, nothing logged.
        let free = Arc::new(sqlx_core::request_telemetry::Metrics::default());
        {
            let repo = repo.clone();
            let free = Arc::clone(&free);
            tokio::spawn(sqlx_core::request_telemetry::scope(free, async move {
                let _permit = repo.large_transfer_permit(large).await;
            }))
            .await
            .unwrap();
        }
        assert!(free.snapshot().lock_wait_ns < 100_000_000);
        assert!(lines.0.lock().unwrap().is_empty());

        // Both permits held for 600 ms: the waiter's wait is recorded.
        let held = repo
            .large_transfers
            .acquire_many(MAX_CONCURRENT_LARGE_TRANSFERS as u32)
            .await
            .unwrap();
        let waited = Arc::new(sqlx_core::request_telemetry::Metrics::default());
        let waiter = {
            let repo = repo.clone();
            let waited = Arc::clone(&waited);
            tokio::spawn(sqlx_core::request_telemetry::scope(waited, async move {
                let _permit = repo.large_transfer_permit(large).await;
            }))
        };
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        drop(held);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("the waiter is released with the permits")
            .unwrap();

        assert!(waited.snapshot().lock_wait_ns >= 500_000_000);
        let lines = lines.0.lock().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let names: Vec<&str> = lines[0].keys().map(String::as_str).collect();
        assert_eq!(names, ["elapsed_ms", "event", "message", "suppressed"]);
        assert_eq!(lines[0]["event"], "large_transfer_slow_wait");
        assert_eq!(
            lines[0]["message"],
            "large transfer permit wait exceeded the slow-wait threshold"
        );
        assert_eq!(lines[0]["suppressed"], "0");
        assert!(lines[0]["elapsed_ms"].parse::<u64>().unwrap() >= 500);
    }

    /// The node's statement timeouts (TC-1054), as a save on PostgreSQL runs
    /// under them.
    fn node_statement_timeouts() -> crate::db_pool::StatementTimeouts {
        crate::db_pool::StatementTimeouts {
            mode: crate::db_pool::StatementTimeoutMode::Local,
            base: std::time::Duration::from_secs(30),
        }
    }

    /// TC-2961: two large saves stalled mid-upload (their CAS UPDATE blocked
    /// on a row lock another session holds) keep both permits until they
    /// finish, so a third large load waits; both permits come back after.
    #[tokio::test]
    async fn postgres_large_saves_hold_their_permits_through_the_upload() {
        use sea_orm::{QueryFilter, QuerySelect, TransactionTrait};
        use std::{
            sync::{atomic::Ordering, Arc},
            time::Duration,
        };
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_large_saves_hold_their_permits_through_the_upload",
        )
        .await
        else {
            return;
        };
        let conn = crate::db_pool::RecoveringConnection::new(fixture.connect(4).await)
            .with_statement_timeouts(node_statement_timeouts());
        let repo = SeaOrmDatabaseArtifactRepository::new(conn);
        let large = BASE_TIMEOUT_PAYLOAD_BYTES + 1;
        let mut bases = Vec::new();
        for name in ["s1", "s2", "r"] {
            let saved = repo
                .save(
                    "sql",
                    "t",
                    name,
                    vec![1; large].into(),
                    ArtifactExpectation::Absent,
                )
                .await
                .unwrap();
            bases.push((name, saved.revision, saved.checkpoint_content_hash));
        }
        let competitor = fixture.connect(1).await;
        let tx = competitor.begin().await.unwrap();
        database_artifact::Entity::find()
            .filter(database_artifact::Column::Name.is_in(["s1", "s2"]))
            .select_only()
            .column(database_artifact::Column::Name)
            .lock_exclusive()
            .into_tuple::<String>()
            .all(&tx)
            .await
            .unwrap();
        let savers: Vec<_> = bases[..2]
            .iter()
            .cloned()
            .map(|(name, revision, checkpoint_content_hash)| {
                let repo = repo.clone();
                tokio::spawn(async move {
                    repo.save(
                        "sql",
                        "t",
                        name,
                        vec![2; large].into(),
                        ArtifactExpectation::Derived {
                            revision,
                            checkpoint_content_hash,
                        },
                    )
                    .await
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            savers.iter().all(|saver| !saver.is_finished()),
            "both saves are stalled in their UPDATE"
        );
        assert_eq!(
            repo.large_transfers.available_permits(),
            0,
            "stalled uploads still hold their permits"
        );
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader = {
            let repo = repo.clone();
            let mut sink = GatedSink {
                entered: entered.clone(),
                gate: Arc::new(tokio::sync::Semaphore::new(1)),
            };
            tokio::spawn(async move {
                let meta = repo.load_meta("sql", "t", "r").await.unwrap().unwrap();
                repo.read_chunks("sql", "t", "r", &meta, &mut sink).await
            })
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            entered.load(Ordering::SeqCst),
            0,
            "a third large load waits"
        );
        tx.rollback().await.unwrap();
        for saver in savers {
            tokio::time::timeout(Duration::from_secs(20), saver)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(20), reader)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(repo.large_transfers.available_permits(), 2);
    }

    /// TC-2961: with both permits held by stalled large loads, a large save
    /// waits, and while it waits a small save on the same ONE-connection
    /// pool still runs: the waiter pins no pooled connection and no bulk
    /// transaction.
    #[tokio::test]
    async fn postgres_a_large_save_waiting_for_a_permit_holds_no_connection() {
        use std::{
            sync::{atomic::Ordering, Arc},
            time::Duration,
        };
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_a_large_save_waiting_for_a_permit_holds_no_connection",
        )
        .await
        else {
            return;
        };
        let conn = crate::db_pool::RecoveringConnection::new(fixture.connect(1).await)
            .with_statement_timeouts(node_statement_timeouts());
        let repo = SeaOrmDatabaseArtifactRepository::new(conn);
        let large = BASE_TIMEOUT_PAYLOAD_BYTES + 1;
        for name in ["h1", "h2"] {
            repo.save(
                "sql",
                "other",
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
                let mut sink = GatedSink {
                    entered: entered.clone(),
                    gate: gate.clone(),
                };
                tokio::spawn(async move {
                    let meta = repo.load_meta("sql", "other", name).await.unwrap().unwrap();
                    repo.read_chunks("sql", "other", name, &meta, &mut sink)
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
        assert_eq!(repo.large_transfers.available_permits(), 0);

        let saver = {
            let repo = repo.clone();
            tokio::spawn(async move {
                repo.save(
                    "sql",
                    "victim",
                    "big",
                    vec![2; large].into(),
                    ArtifactExpectation::Absent,
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!saver.is_finished(), "the third large transfer waits");
        tokio::time::timeout(
            Duration::from_secs(5),
            repo.save(
                "sql",
                "victim",
                "small",
                vec![3; 16].into(),
                ArtifactExpectation::Absent,
            ),
        )
        .await
        .expect("a waiting large save does not pin the only pooled connection")
        .unwrap();

        gate.add_permits(1);
        for holder in holders {
            holder.await.unwrap().unwrap();
        }
        tokio::time::timeout(Duration::from_secs(20), saver)
            .await
            .expect("the waiting save runs once a permit frees")
            .unwrap()
            .unwrap();
        assert_eq!(repo.large_transfers.available_permits(), 2);
    }

    /// TC-2961: both limits compare the same stored bytes. A checkpoint
    /// exactly at the write limit is readable under an equal read limit; a
    /// read limit below it refuses it (startup refuses that configuration);
    /// a read limit of 0 is off.
    #[tokio::test]
    async fn the_read_and_write_limits_compare_the_same_stored_bytes() {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn)
            .with_max_write_bytes(4096)
            .with_max_read_bytes(4096);
        repo.save(
            "sql",
            "s",
            "at",
            vec![1; 4096].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let meta = repo.load_meta("sql", "s", "at").await.unwrap().unwrap();
        assert_eq!(meta.checkpoint_size_bytes, 4096);
        let mut sink = MemorySink::default();
        repo.read_chunks("sql", "s", "at", &meta, &mut sink)
            .await
            .unwrap();

        let lower = repo.clone().with_max_read_bytes(4095);
        let mut sink = MemorySink::default();
        assert!(matches!(
            lower.read_chunks("sql", "s", "at", &meta, &mut sink).await,
            Err(DatabaseArtifactError::ReadLimitExceeded { .. })
        ));

        let off = repo.clone().with_max_read_bytes(0);
        let mut sink = MemorySink::default();
        off.read_chunks("sql", "s", "at", &meta, &mut sink)
            .await
            .unwrap();
        assert_eq!(sink.checkpoint.len(), 4096);
    }

    #[tokio::test]
    async fn postgres_absent_create_refuses_an_existing_or_racing_row() {
        use sea_orm::{ConnectionTrait, DbBackend, Statement, TransactionTrait};
        use std::time::Duration;

        let Some(fixture) = crate::test_support::PostgresTestSchema::migrated_through(
            "postgres_absent_create_refuses_an_existing_or_racing_row",
            None,
        )
        .await
        else {
            return;
        };
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        let competitor = fixture.connect(1).await;
        let tx = competitor.begin().await.unwrap();
        let pid: i32 = tx
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT pg_backend_pid()",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap();
        let payload = vec![7; 4096];
        let content_hash = hash(&payload).to_cid(0x55).to_string();
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
        let winner = database_artifact::ActiveModel {
            service: Set("sql".to_string()),
            space: Set("space".to_string()),
            name: Set("main".to_string()),
            revision: Set(1),
            content_hash: Set(content_hash.clone()),
            payload: Set(payload.clone()),
            size_bytes: Set(payload.len() as i64),
            backend: Set("storage.database".to_string()),
            storage_mode: Set("database-blob".to_string()),
            created_at: Set(now.clone()),
            updated_at: Set(now),
            checkpoint_size_bytes: Set(payload.len() as i64),
            checkpoint_content_hash: Set(content_hash),
            delta_payload: Set(None),
            delta_content_hash: Set(None),
            delta_size_bytes: Set(0),
            frozen: Set(false),
            payload_encoding: Set(None),
            delta_encoding: Set(None),
            manifest: Set(None),
        }
        .insert(&tx)
        .await
        .unwrap();
        let saver = repo.clone();
        let mut save = tokio::spawn(async move {
            saver
                .save(
                    "sql",
                    "space",
                    "main",
                    vec![0; 8].into(),
                    ArtifactExpectation::Absent,
                )
                .await
        });
        let blocked = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if fixture
                    .conn
                    .query_one(Statement::from_sql_and_values(
                        DbBackend::Postgres,
                        "SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
                        [pid.into()],
                    ))
                    .await?
                    .is_some()
                {
                    return Ok::<_, DbErr>(());
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        let committed = tx.commit().await;
        let result = tokio::time::timeout(Duration::from_secs(10), &mut save).await;
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                save.abort();
                let _ = save.await;
                panic!("artifact save did not finish after competitor release: {error}");
            }
        };
        committed.unwrap();
        blocked
            .expect("save must wait for the uncommitted creator")
            .unwrap();
        let result = result.unwrap();
        assert!(
            matches!(result, Err(DatabaseArtifactError::StaleLineage)),
            "expected StaleLineage after the competing create committed, got {result:?}"
        );
        let stored = database_artifact::Entity::find_by_id((
            "sql".to_string(),
            "space".to_string(),
            "main".to_string(),
        ))
        .one(&fixture.conn)
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stored, winner);
        let loaded = repo
            .read_all("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.revision, 1);
        assert_eq!(loaded.payload, payload);
        assert_eq!(
            repo.load_meta("sql", "space", "main")
                .await
                .unwrap()
                .unwrap(),
            ArtifactMeta {
                revision: winner.revision,
                size_bytes: winner.size_bytes,
                content_hash: winner.content_hash,
                checkpoint_content_hash: winner.checkpoint_content_hash,
                checkpoint_size_bytes: winner.checkpoint_size_bytes,
                delta_content_hash: winner.delta_content_hash,
                delta_size_bytes: winner.delta_size_bytes,
                updated_at: winner.updated_at,
                storage_mode: winner.storage_mode,
                backend: winner.backend,
                payload_encoding: None,
                delta_encoding: None,
                manifest: None,
            }
        );

        repo.save(
            "sql",
            "space",
            "empty",
            vec![].into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let empty_before = repo.load_meta("sql", "space", "empty").await.unwrap();
        let result = repo
            .save(
                "sql",
                "space",
                "empty",
                vec![9; 8].into(),
                ArtifactExpectation::Absent,
            )
            .await;
        assert!(
            matches!(result, Err(DatabaseArtifactError::StaleLineage)),
            "expected StaleLineage for an existing zero-byte row, got {result:?}"
        );
        assert_eq!(
            repo.load_meta("sql", "space", "empty").await.unwrap(),
            empty_before
        );
        let empty = repo
            .read_all("sql", "space", "empty")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(empty.revision, 1);
        assert_eq!(empty.payload, Vec::<u8>::new());
        competitor.close().await.unwrap();
    }

    #[tokio::test]
    async fn stale_full_checkpoint_save_conflicts_and_preserves_newer_revision() {
        // One shared in-memory database (single pooled connection) so two cloned
        // repositories race against the same rows. Per-statement pool acquisition
        // means neither holds the connection while parked at the barrier.
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1);
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn);

        // Seed the checkpoint both writers will read as their base (revision 1).
        let seeded = repo
            .save(
                "sql",
                "space",
                "main",
                vec![1; 100].into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
        assert_eq!(seeded.revision, 1);

        // Both writers read revision 1, rendezvous at the barrier, then attempt
        // the full-checkpoint update. Exactly one wins the compare-and-swap; the
        // stale loser must fail without clobbering the winner's committed state.
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let first = repo
            .clone()
            .with_race_barrier_for_test(std::sync::Arc::clone(&barrier));
        let second = repo
            .clone()
            .with_race_barrier_for_test(std::sync::Arc::clone(&barrier));

        let (a, b) = tokio::join!(
            first.save(
                "sql",
                "space",
                "main",
                vec![2; 80].into(),
                ArtifactExpectation::Any
            ),
            second.save(
                "sql",
                "space",
                "main",
                vec![3; 60].into(),
                ArtifactExpectation::Any
            ),
        );

        let (winner, loser_err) = match (a, b) {
            (Ok(win), Err(err)) => (win, err),
            (Err(err), Ok(win)) => (win, err),
            other => panic!("expected exactly one success and one conflict, got {other:?}"),
        };
        assert!(
            matches!(&loser_err, DatabaseArtifactError::Backend(message)
                if message == "concurrent database artifact update"),
            "stale checkpoint must fail with the concurrent-update conflict, got {loser_err:?}"
        );
        assert_eq!(
            winner.revision, 2,
            "winner commits the single next revision"
        );

        // The stale writer must not have clobbered: durable state is the winner's
        // payload at revision 2, never the loser's bytes.
        let loaded = repo
            .read_all("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.revision, 2);
        assert_eq!(
            loaded.payload, winner.payload,
            "stale writer must not overwrite the winner's checkpoint"
        );
    }

    // ---- bounded streaming reads (TC-822) ----

    use sea_orm::{ConnectionTrait, DatabaseConnection};
    use std::sync::{Arc, Mutex};

    const CHUNK: usize = ARTIFACT_CHUNK_BYTES;

    /// The replacement (checkpoint, optional WAL) a disturbance saves.
    type Disturb = fn(usize) -> (Vec<u8>, Option<Vec<u8>>);

    fn bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// A migrated in-memory SQLite repository plus a log of every statement
    /// it sends, the "counting connection" of the round-trip assertions.
    async fn spied_repo() -> (
        SeaOrmDatabaseArtifactRepository,
        DatabaseConnection,
        Arc<Mutex<Vec<String>>>,
    ) {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1);
        let mut conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let statements = Arc::new(Mutex::new(Vec::new()));
        let log = statements.clone();
        conn.set_metric_callback(move |info| {
            log.lock().unwrap().push(info.statement.sql.clone());
        });
        (
            SeaOrmDatabaseArtifactRepository::new(conn.clone()),
            conn,
            statements,
        )
    }

    #[tokio::test]
    async fn checkpoint_and_wal_round_trip_across_slice_boundaries() {
        let (repo, _conn, _) = spied_repo().await;
        let sizes = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK + 1];
        let deltas = [None, Some(1), Some(CHUNK), Some(CHUNK + 1)];
        for (index, len) in sizes.into_iter().enumerate() {
            for (delta_index, delta) in deltas.into_iter().enumerate() {
                let name = format!("db-{index}-{delta_index}");
                let payload = bytes(len, 1);
                repo.save(
                    "sql",
                    "space",
                    &name,
                    payload.clone().into(),
                    ArtifactExpectation::Any,
                )
                .await
                .unwrap();
                let wal = delta.map(|len| bytes(len, 2));
                if let Some(wal) = &wal {
                    repo.save_delta(
                        "sql",
                        "space",
                        &name,
                        wal.clone().into(),
                        ArtifactExpectation::Any,
                    )
                    .await
                    .unwrap();
                }

                let mut sink = MemorySink::default();
                read_artifact(&repo, "sql", "space", &name, &mut sink)
                    .await
                    .unwrap()
                    .expect("the artifact exists");
                assert_eq!(sink.checkpoint, payload, "{name}: checkpoint");
                assert_eq!(sink.wal, wal, "{name}: wal");
            }
        }
    }

    #[tokio::test]
    async fn metadata_and_absence_never_select_payload_columns() {
        let (repo, _conn, statements) = spied_repo().await;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(CHUNK + 5, 3).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        repo.save_delta(
            "sql",
            "space",
            "main",
            bytes(9, 4).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();

        statements.lock().unwrap().clear();
        let meta = repo
            .load_meta("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.revision, 2);
        assert_eq!(meta.checkpoint_size_bytes, (CHUNK + 5) as i64);
        assert_eq!(meta.delta_size_bytes, 9);
        assert_eq!(meta.size_bytes, (CHUNK + 14) as i64);
        assert_eq!(meta.storage_mode, "checkpoint+wal");
        assert!(repo
            .load_meta("sql", "space", "absent")
            .await
            .unwrap()
            .is_none());

        let seen = statements.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        // The encoding columns are metadata; the payload columns are not.
        assert!(
            seen.iter()
                .all(|sql| !sql.contains("\"payload\"") && !sql.contains("\"delta_payload\"")),
            "a metadata read must not touch payload columns: {seen:?}"
        );

        // Reading an absent artifact through the streaming helper stops at the
        // metadata too.
        statements.lock().unwrap().clear();
        let mut sink = MemorySink::default();
        assert!(read_artifact(&repo, "sql", "space", "absent", &mut sink)
            .await
            .unwrap()
            .is_none());
        assert_eq!(statements.lock().unwrap().len(), 1);
    }

    /// Replaces the row once per attempt at a chosen point in the read.
    struct RaceSink<'a> {
        inner: MemorySink,
        repo: &'a SeaOrmDatabaseArtifactRepository,
        disturbances_left: usize,
        disturbed_this_attempt: bool,
        disturb: Disturb,
        attempts: usize,
        before_first_slice: bool,
        received_bytes: usize,
    }

    impl RaceSink<'_> {
        async fn replace_once(&mut self) {
            if self.disturbances_left > 0 && !self.disturbed_this_attempt {
                self.disturbed_this_attempt = true;
                self.disturbances_left -= 1;
                let (checkpoint, wal) = (self.disturb)(self.disturbances_left);
                self.repo
                    .save(
                        "sql",
                        "space",
                        "main",
                        checkpoint.into(),
                        ArtifactExpectation::Any,
                    )
                    .await
                    .unwrap();
                if let Some(wal) = wal {
                    self.repo
                        .save_delta("sql", "space", "main", wal.into(), ArtifactExpectation::Any)
                        .await
                        .unwrap();
                }
            }
        }
    }

    #[async_trait]
    impl ArtifactSink for RaceSink<'_> {
        fn buffers_in_memory(&self) -> bool {
            false
        }
        async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
            self.attempts += 1;
            self.disturbed_this_attempt = false;
            self.inner.reset().await
        }
        async fn begin_part(&mut self, part: ArtifactPart) -> Result<(), DatabaseArtifactError> {
            self.inner.begin_part(part).await?;
            if self.before_first_slice {
                self.replace_once().await;
            }
            Ok(())
        }
        async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
            self.inner.write(bytes).await?;
            self.received_bytes += bytes.len();
            if !self.before_first_slice {
                self.replace_once().await;
            }
            Ok(())
        }
        async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
            self.inner.finish_part().await
        }
    }

    fn race_sink(
        repo: &SeaOrmDatabaseArtifactRepository,
        disturbances: usize,
        disturb: Disturb,
    ) -> RaceSink<'_> {
        RaceSink {
            inner: MemorySink::default(),
            repo,
            disturbances_left: disturbances,
            disturbed_this_attempt: false,
            disturb,
            attempts: 0,
            before_first_slice: false,
            received_bytes: 0,
        }
    }

    #[tokio::test]
    async fn a_row_replaced_after_metadata_restarts_before_delivering_bytes() {
        let (repo, _conn, _) = spied_repo().await;
        let len = SQLITE_SLICE_READ_MAX_BYTES + 1;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(len, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();

        // begin_part runs after the metadata lookup and before fetching payload.
        let mut sink = race_sink(&repo, 1, |_| {
            (bytes(SQLITE_SLICE_READ_MAX_BYTES + 1, 2), None)
        });
        sink.before_first_slice = true;
        let meta = read_artifact(&repo, "sql", "space", "main", &mut sink)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.revision, 2);
        assert_eq!(sink.inner.checkpoint, bytes(len, 2));
        assert_eq!(
            sink.received_bytes, len,
            "only the new revision reached the sink"
        );
    }

    #[tokio::test]
    async fn a_row_replaced_mid_read_restarts_and_never_mixes_revisions() {
        let (repo, _conn, _) = spied_repo().await;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(SQLITE_SLICE_READ_MAX_BYTES + 7, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let replacement = bytes(CHUNK + 3, 9);
        let wal = bytes(11, 8);

        let mut sink = race_sink(&repo, 1, |_| (bytes(CHUNK + 3, 9), Some(bytes(11, 8))));
        let meta = read_artifact(&repo, "sql", "space", "main", &mut sink)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sink.attempts, 2, "one restart");
        assert_eq!(meta.revision, 3, "save, save, then the WAL delta");
        assert_eq!(sink.inner.checkpoint, replacement, "only the new revision");
        assert_eq!(sink.inner.wal, Some(wal));
    }

    #[tokio::test]
    async fn a_wal_only_change_mid_read_also_restarts() {
        let (repo, _conn, _) = spied_repo().await;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(SQLITE_SLICE_READ_MAX_BYTES + 1, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        repo.save_delta(
            "sql",
            "space",
            "main",
            bytes(5, 2).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();

        // The checkpoint hash is untouched by a delta, so the revision guard
        // is what catches this.
        struct DeltaRace<'a>(RaceSink<'a>, bool);
        #[async_trait]
        impl ArtifactSink for DeltaRace<'_> {
            fn buffers_in_memory(&self) -> bool {
                false
            }
            async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
                self.0.reset().await
            }
            async fn begin_part(
                &mut self,
                part: ArtifactPart,
            ) -> Result<(), DatabaseArtifactError> {
                self.0.begin_part(part).await
            }
            async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
                self.0.inner.write(bytes).await?;
                if !self.1 {
                    self.1 = true;
                    self.0
                        .repo
                        .save_delta(
                            "sql",
                            "space",
                            "main",
                            vec![7; 6].into(),
                            ArtifactExpectation::Any,
                        )
                        .await
                        .unwrap();
                }
                Ok(())
            }
            async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
                self.0.finish_part().await
            }
        }
        let mut sink = DeltaRace(race_sink(&repo, 0, |_| unreachable!()), false);
        let meta = read_artifact(&repo, "sql", "space", "main", &mut sink)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.revision, 3);
        assert_eq!(sink.0.attempts, 2);
        assert_eq!(sink.0.inner.wal, Some(vec![7; 6]));
        assert_eq!(
            sink.0.inner.checkpoint,
            bytes(SQLITE_SLICE_READ_MAX_BYTES + 1, 1)
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sqlite_blob_slices_keep_the_selected_snapshot_until_delivery() {
        use sea_orm::sqlx::sqlite::SqliteJournalMode;

        async fn rowid(conn: &DatabaseConnection) -> i64 {
            conn.query_one(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT rowid FROM database_artifact",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap()
        }

        let dir = tempfile::tempdir().unwrap();
        let mut options = ConnectOptions::new(format!(
            "sqlite:{}?mode=rwc",
            dir.path().join("caps.db").display()
        ));
        options
            .max_connections(2)
            .map_sqlx_sqlite_opts(|opts| opts.journal_mode(SqliteJournalMode::Wal));
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone());
        let len = SQLITE_SLICE_READ_MAX_BYTES + CHUNK + 1;
        let original = bytes(len, 1);
        let last = (len - 1) / CHUNK;
        let mut wrong_prefixes = Vec::new();

        for slice in [0, last / 2, last] {
            repo.save(
                "sql",
                "space",
                "main",
                original.clone().into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
            let meta = repo
                .load_meta("sql", "space", "main")
                .await
                .unwrap()
                .unwrap();
            let writer_conn = conn.clone();
            let runtime = tokio::runtime::Handle::current();
            let hook: Box<dyn FnOnce() + Send> = Box::new(move || {
                runtime.block_on(async {
                    let before = rowid(&writer_conn).await;
                    writer_conn
                        .execute_unprepared("DELETE FROM database_artifact")
                        .await
                        .unwrap();
                    let writer = SeaOrmDatabaseArtifactRepository::new(writer_conn.clone());
                    writer
                        .save(
                            "sql",
                            "space",
                            "main",
                            bytes(len, 2).into(),
                            ArtifactExpectation::Any,
                        )
                        .await
                        .unwrap();
                    assert_eq!(
                        rowid(&writer_conn).await,
                        before,
                        "the replacement reuses the rowid"
                    );
                });
            });
            let mut sink = MemorySink::default();
            let result = sqlite::BEFORE_BLOB_OPEN
                .scope(
                    (slice * CHUNK, std::cell::RefCell::new(Some(hook))),
                    repo.read_chunks("sql", "space", "main", &meta, &mut sink),
                )
                .await;
            assert!(
                matches!(result, Err(DatabaseArtifactError::ArtifactChanged)),
                "slice {slice}: {result:?}"
            );
            let delivered = ((slice + 1) * CHUNK).min(len);
            if sink.checkpoint != original[..delivered] {
                wrong_prefixes.push(slice);
            }
        }
        assert!(
            wrong_prefixes.is_empty(),
            "delivered bytes did not match the selected snapshot at slices {wrong_prefixes:?}"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sqlite_blob_read_delivers_nothing_for_an_older_wal_revision() {
        let (repo, _conn, _) = spied_repo().await;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(SQLITE_SLICE_READ_MAX_BYTES + 1, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        repo.save_delta(
            "sql",
            "space",
            "main",
            vec![2; 5].into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let meta = repo
            .load_meta("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        repo.save_delta(
            "sql",
            "space",
            "main",
            vec![3; 5].into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();

        let mut sink = MemorySink::default();
        let result = repo
            .read_chunks("sql", "space", "main", &meta, &mut sink)
            .await;
        assert!(
            sink.checkpoint.is_empty() && sink.wal.as_ref().is_none_or(Vec::is_empty),
            "the stale attempt delivered {} checkpoint bytes and {} WAL bytes",
            sink.checkpoint.len(),
            sink.wal.as_ref().map_or(0, Vec::len)
        );
        assert!(
            matches!(result, Err(DatabaseArtifactError::ArtifactChanged)),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn a_row_that_keeps_changing_gives_up_after_the_retries() {
        let (repo, _conn, _) = spied_repo().await;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(2 * CHUNK + 1, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let mut sink = race_sink(&repo, 10, |left| (bytes(2 * CHUNK + 1, left as u8), None));
        let error = read_artifact(&repo, "sql", "space", "main", &mut sink)
            .await
            .expect_err("every attempt is overtaken");
        assert!(
            matches!(error, DatabaseArtifactError::ArtifactChanged),
            "{error:?}"
        );
        assert_eq!(sink.attempts, 1 + ARTIFACT_READ_RETRIES);
    }

    fn dir_names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn cache_sink(dir: &std::path::Path) -> CacheFileSink {
        CacheFileSink::new(
            "sql",
            "space/main".to_string(),
            dir.join("main.db"),
            dir.join("main.db-wal"),
            |_| true,
            |_| true,
        )
    }

    #[tokio::test]
    async fn a_cache_file_is_never_seeded_from_a_mixed_read() {
        let (repo, _conn, _) = spied_repo().await;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(2 * CHUNK + 7, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut files = cache_sink(dir.path());

        // Overtaken after the first slice of the old checkpoint reached the
        // temp file; the restart must rewrite it from the new revision.
        struct Overtaken<'a>(
            &'a mut CacheFileSink,
            &'a SeaOrmDatabaseArtifactRepository,
            bool,
        );
        #[async_trait]
        impl ArtifactSink for Overtaken<'_> {
            fn buffers_in_memory(&self) -> bool {
                false
            }
            async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
                self.0.reset().await
            }
            async fn begin_part(
                &mut self,
                part: ArtifactPart,
            ) -> Result<(), DatabaseArtifactError> {
                self.0.begin_part(part).await
            }
            async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
                self.0.write(bytes).await?;
                if !self.2 {
                    self.2 = true;
                    self.1
                        .save(
                            "sql",
                            "space",
                            "main",
                            vec![5; CHUNK + 2].into(),
                            ArtifactExpectation::Any,
                        )
                        .await
                        .unwrap();
                }
                Ok(())
            }
            async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
                self.0.finish_part().await
            }
        }
        read_artifact(
            &repo,
            "sql",
            "space",
            "main",
            &mut Overtaken(&mut files, &repo, false),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            dir_names(dir.path())
                .iter()
                .all(|name| name.contains(".tmp.")),
            "nothing is published before commit: {:?}",
            dir_names(dir.path())
        );
        files.commit().await.unwrap();
        assert_eq!(dir_names(dir.path()), ["main.db"]);
        assert_eq!(
            std::fs::read(dir.path().join("main.db")).unwrap(),
            vec![5; CHUNK + 2]
        );
    }

    #[tokio::test]
    async fn sqlite_checkpoint_rejects_bytes_beyond_its_verified_length() {
        let (repo, conn, _) = spied_repo().await;
        for len in [2 * CHUNK + 1, SQLITE_SLICE_READ_MAX_BYTES + 1] {
            let mut checkpoint = bytes(len, 7);
            repo.save(
                "sql",
                "space",
                "main",
                checkpoint.clone().into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();

            // Appended bytes leave the declared prefix's digest unchanged.
            checkpoint.extend_from_slice(&[0xff; 37]);
            database_artifact::Entity::update_many()
                .col_expr(database_artifact::Column::Payload, Expr::value(checkpoint))
                .exec(&conn)
                .await
                .unwrap();

            let mut sink = MemorySink::default();
            let err = read_artifact(&repo, "sql", "space", "main", &mut sink)
                .await
                .expect_err("the whole stored value must match the declared length");
            assert!(
                matches!(
                    err,
                    DatabaseArtifactError::SizeMismatch {
                        part: "checkpoint",
                        expected,
                        actual,
                    } if expected == len as u64 && actual == len as u64 + 37
                ),
                "{err:?}"
            );
        }
    }

    #[tokio::test]
    async fn paused_sqlite_artifact_read_allows_checkpoint_and_timeout() {
        use sea_orm::{DbBackend, Statement};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("caps.db");
        let mut options = ConnectOptions::new(format!("sqlite:{}?mode=rwc", path.display()));
        options.max_connections(1).map_sqlx_sqlite_opts(|opts| {
            use sea_orm::sqlx::sqlite::{SqliteJournalMode, SqliteSynchronous};
            opts.journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Off)
                .pragma("wal_autocheckpoint", "0")
        });
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone());
        let len = SQLITE_SLICE_READ_MAX_BYTES + 1;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(len, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();

        struct PausedSink {
            files: CacheFileSink,
            first_slice: Option<tokio::sync::oneshot::Sender<()>>,
        }

        #[async_trait]
        impl ArtifactSink for PausedSink {
            fn buffers_in_memory(&self) -> bool {
                false
            }

            async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
                self.files.reset().await
            }

            async fn begin_part(
                &mut self,
                part: ArtifactPart,
            ) -> Result<(), DatabaseArtifactError> {
                self.files.begin_part(part).await
            }

            async fn write(&mut self, input: &[u8]) -> Result<(), DatabaseArtifactError> {
                self.files.write(input).await?;
                self.first_slice.take().unwrap().send(()).unwrap();
                std::future::pending().await
            }

            async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
                self.files.finish_part().await
            }
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let (entered, reader_paused) = tokio::sync::oneshot::channel();
        let mut sink = PausedSink {
            files: cache_sink(cache_dir.path()),
            first_slice: Some(entered),
        };
        let mut read = Box::pin(read_artifact(&repo, "sql", "space", "main", &mut sink));
        tokio::select! {
            entered = reader_paused => entered.unwrap(),
            result = &mut read => panic!("read completed while the sink was paused: {result:?}"),
            _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => panic!("read never reached the sink"),
        }
        let replacement = bytes(len, 42);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            repo.save(
                "sql",
                "space",
                "main",
                replacement.clone().into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
            let checkpoint = conn
                .query_one(Statement::from_string(
                    DbBackend::Sqlite,
                    "PRAGMA wal_checkpoint(TRUNCATE)".to_string(),
                ))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(checkpoint.try_get_by_index::<i64>(0).unwrap(), 0);
            assert_eq!(checkpoint.try_get_by_index::<i64>(1).unwrap(), 0);
        })
        .await
        .expect("a paused sink must not hold the only connection or pin the WAL");

        assert!(tokio::time::timeout(std::time::Duration::ZERO, read)
            .await
            .is_err());
        drop(sink);
        assert!(dir_names(cache_dir.path()).is_empty());

        let mut recovered = MemorySink::default();
        read_artifact(&repo, "sql", "space", "main", &mut recovered)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.checkpoint, replacement);
    }

    #[tokio::test]
    async fn corrupt_artifact_bytes_are_rejected_and_nothing_is_seeded() {
        let (repo, conn, _) = spied_repo().await;
        let len = CHUNK + 10;
        repo.save(
            "sql",
            "space",
            "main",
            bytes(len, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        repo.save_delta(
            "sql",
            "space",
            "main",
            bytes(20, 2).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();

        for (what, sql, part) in [
            (
                "checkpoint flipped, same length",
                format!("UPDATE database_artifact SET payload = zeroblob({len})"),
                "checkpoint",
            ),
            (
                "wal flipped, same length",
                "UPDATE database_artifact SET delta_payload = zeroblob(20)".to_string(),
                "wal",
            ),
        ] {
            // Restore a good row before each corruption.
            repo.save(
                "sql",
                "space",
                "main",
                bytes(len, 1).into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
            repo.save_delta(
                "sql",
                "space",
                "main",
                bytes(20, 2).into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
            conn.execute_unprepared(&sql).await.unwrap();

            let dir = tempfile::tempdir().unwrap();
            let mut sink = cache_sink(dir.path());
            let error = read_artifact(&repo, "sql", "space", "main", &mut sink)
                .await
                .expect_err(what);
            assert!(
                matches!(&error, DatabaseArtifactError::HashMismatch { part: got } if *got == part),
                "{what}: {error:?}"
            );
            drop(sink);
            assert_eq!(
                dir_names(dir.path()),
                Vec::<String>::new(),
                "{what}: nothing left behind"
            );
        }

        // A stored size that disagrees with the bytes is refused too.
        repo.save(
            "sql",
            "space",
            "main",
            bytes(len, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        conn.execute_unprepared("UPDATE database_artifact SET payload = zeroblob(10)")
            .await
            .unwrap();
        let error = read_artifact(&repo, "sql", "space", "main", &mut MemorySink::default())
            .await
            .expect_err("short payload");
        assert!(
            matches!(error, DatabaseArtifactError::SizeMismatch { .. }),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn the_cache_sink_checks_the_leading_bytes_of_each_part() {
        let (repo, _conn, _) = spied_repo().await;
        repo.save(
            "sql",
            "space",
            "main",
            b"MAGIC-body".to_vec().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut sink = CacheFileSink::new(
            "sql",
            "space/main".to_string(),
            dir.path().join("main.db"),
            dir.path().join("main.db-wal"),
            |head| head.starts_with(b"OTHER"),
            |_| true,
        );
        let error = read_artifact(&repo, "sql", "space", "main", &mut sink)
            .await
            .expect_err("wrong header");
        assert!(
            error.to_string().contains("expected file header"),
            "{error}"
        );
        drop(sink);
        assert!(dir_names(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn postgres_slices_round_trip_at_chunk_boundaries_and_detect_changes() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::migrated_through(
            "postgres_slices_round_trip_at_chunk_boundaries_and_detect_changes",
            None,
        )
        .await
        else {
            return;
        };
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        for (index, len) in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1].into_iter().enumerate() {
            for (delta_index, delta) in [None, Some(1), Some(CHUNK + 1)].into_iter().enumerate() {
                let name = format!("db-{index}-{delta_index}");
                let payload = bytes(len, 1);
                repo.save(
                    "sql",
                    "space",
                    &name,
                    payload.clone().into(),
                    ArtifactExpectation::Any,
                )
                .await
                .unwrap();
                let wal = delta.map(|len| bytes(len, 2));
                if let Some(wal) = &wal {
                    repo.save_delta(
                        "sql",
                        "space",
                        &name,
                        wal.clone().into(),
                        ArtifactExpectation::Any,
                    )
                    .await
                    .unwrap();
                }
                let mut sink = MemorySink::default();
                read_artifact(&repo, "sql", "space", &name, &mut sink)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(sink.checkpoint, payload, "{name}: checkpoint");
                assert_eq!(sink.wal, wal, "{name}: wal");
            }
        }

        // Mid-read replacement restarts on Postgres too.
        repo.save(
            "sql",
            "space",
            "main",
            bytes(2 * CHUNK + 7, 1).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let mut sink = race_sink(&repo, 1, |_| (bytes(CHUNK + 3, 9), None));
        read_artifact(&repo, "sql", "space", "main", &mut sink)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sink.attempts, 2);
        assert_eq!(sink.inner.checkpoint, bytes(CHUNK + 3, 9));

        // And so does corruption.
        fixture
            .conn
            .execute_unprepared("UPDATE database_artifact SET payload = decode(repeat('00', 8), 'hex') || substr(payload, 9) WHERE name = 'main'")
            .await
            .unwrap();
        let error = read_artifact(&repo, "sql", "space", "main", &mut MemorySink::default())
            .await
            .expect_err("corrupt");
        assert!(
            matches!(error, DatabaseArtifactError::HashMismatch { .. }),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn postgres_external_artifact_storage_preserves_streamed_bytes() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::migrated_through(
            "postgres_external_artifact_storage_preserves_streamed_bytes",
            None,
        )
        .await
        else {
            return;
        };
        let settings = fixture.conn.query_all(sea_orm::Statement::from_string(
            sea_orm::DbBackend::Postgres,
            "SELECT attstorage::text AS storage FROM pg_attribute WHERE attrelid = 'database_artifact'::regclass AND attname IN ('payload', 'delta_payload')".to_string(),
        )).await.unwrap();
        assert_eq!(settings.len(), 2);
        for setting in settings {
            assert_eq!(setting.try_get::<String>("", "storage").unwrap(), "e");
        }
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        for len in [0, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK + 1] {
            let name = format!("external-{len}");
            let payload = bytes(len, 3);
            let wal = bytes(len, 4);
            repo.save(
                "sql",
                "space",
                &name,
                payload.clone().into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
            repo.save_delta(
                "sql",
                "space",
                &name,
                wal.clone().into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
            let mut sink = MemorySink::default();
            read_artifact(&repo, "sql", "space", &name, &mut sink)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(sink.checkpoint, payload);
            assert_eq!(sink.wal, Some(wal));
        }
        let compressed = fixture.conn.query_one(sea_orm::Statement::from_string(
            sea_orm::DbBackend::Postgres,
            "SELECT count(*)::bigint AS count FROM database_artifact WHERE pg_column_compression(payload) IS NOT NULL OR pg_column_compression(delta_payload) IS NOT NULL".to_string(),
        )).await.unwrap().unwrap();
        assert_eq!(compressed.try_get::<i64>("", "count").unwrap(), 0);
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut found: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        found
    }

    async fn stage_both(sink: &mut CacheFileSink) {
        for (part, body) in [
            (ArtifactPart::Checkpoint, b"cp"),
            (ArtifactPart::Wal, b"wl"),
        ] {
            sink.begin_part(part).await.unwrap();
            sink.write(body).await.unwrap();
            sink.finish_part().await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_failed_commit_leaves_no_staged_temp_files() {
        for blocked in ["main.db", "main.db-wal"] {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = cache_sink(dir.path());
            stage_both(&mut sink).await;
            // A non-empty directory at the destination makes the rename fail.
            let target = dir.path().join(blocked);
            std::fs::create_dir(&target).unwrap();
            std::fs::write(target.join("occupied"), b"x").unwrap();

            sink.commit().await.unwrap_err();

            assert!(
                names(dir.path()).iter().all(|name| !name.contains(".tmp.")),
                "{blocked}: {:?}",
                names(dir.path())
            );
            drop(sink);
            assert!(names(dir.path()).iter().all(|name| !name.contains(".tmp.")));
        }
    }

    #[tokio::test]
    async fn the_sweep_removes_only_orphaned_staging_files() {
        let dir = tempfile::tempdir().unwrap();
        let orphans = ["main.db.tmp.4242.0", "main.db-wal.tmp.4242.7"];
        let kept = [
            "main.db",
            "main.db-wal",
            "other.db.tmp.4242.0",
            "main.db.tmp.abc.def",
            "main.db.tmp.1",
            "main.db.tmp.",
            "main.db.tmpx.1.2",
        ];
        for name in orphans.iter().chain(kept.iter()) {
            std::fs::write(dir.path().join(name), b"x").unwrap();
        }
        // A hydration in progress: one part still streaming, one finished.
        let mut live = cache_sink(dir.path());
        live.begin_part(ArtifactPart::Checkpoint).await.unwrap();
        live.write(b"cp").await.unwrap();
        live.finish_part().await.unwrap();
        live.begin_part(ArtifactPart::Wal).await.unwrap();
        let live_files: Vec<String> = names(dir.path())
            .into_iter()
            .filter(|name| name.contains(&format!(".tmp.{}.", std::process::id())))
            .collect();
        assert_eq!(live_files.len(), 2, "{live_files:?}");

        let main = dir.path().join("main.db");
        let wal = dir.path().join("main.db-wal");
        sweep_stale_staging(&[&main, &wal]).await;

        let left = names(dir.path());
        for name in orphans {
            assert!(!left.iter().any(|n| n == name), "{name} survived: {left:?}");
        }
        for name in kept.iter().map(|n| n.to_string()).chain(live_files) {
            assert!(left.contains(&name), "{name} was removed: {left:?}");
        }

        // Once the hydration ends, its files are no longer protected.
        drop(live);
        assert!(names(dir.path())
            .iter()
            .all(|n| !n.contains(&format!(".tmp.{}.", std::process::id()))));
    }

    /// A corrupt size in the artifact metadata is only a hint: it must not
    /// abort or panic the node, and the bytes still arrive intact.
    #[tokio::test]
    async fn tc1491_memory_sink_survives_an_absurd_size_hint() {
        for hint in [
            u64::MAX,
            usize::MAX as u64,
            (isize::MAX as u64) + 1,
            1 << 62,
            1 << 40,
        ] {
            let mut sink = MemorySink::default();
            sink.begin_part(ArtifactPart::Checkpoint).await.unwrap();
            sink.size_hint(ArtifactPart::Checkpoint, hint);
            sink.write(b"SQLite format 3\0").await.unwrap();
            sink.write(b"checkpoint").await.unwrap();
            sink.finish_part().await.unwrap();
            sink.begin_part(ArtifactPart::Wal).await.unwrap();
            sink.size_hint(ArtifactPart::Wal, hint);
            sink.write(b"wal").await.unwrap();
            sink.finish_part().await.unwrap();
            assert_eq!(sink.checkpoint, b"SQLite format 3\0checkpoint", "{hint}");
            assert_eq!(sink.wal.as_deref(), Some(&b"wal"[..]), "{hint}");
            assert!(
                sink.checkpoint.capacity() <= 64 * 1024 * 1024 + 64,
                "a hint of {hint} reserved {} bytes",
                sink.checkpoint.capacity()
            );
        }
    }

    // ---- TC-1491 P3: WAL marks ------------------------------------------

    async fn marks_repo() -> (
        sea_orm::DatabaseConnection,
        SeaOrmDatabaseArtifactRepository,
    ) {
        let conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&conn, None).await.unwrap();
        (conn.clone(), SeaOrmDatabaseArtifactRepository::new(conn))
    }

    fn wal_sha256(wal: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(wal).into()
    }

    async fn marks_of(repo: &SeaOrmDatabaseArtifactRepository, name: &str) -> Vec<WalMark> {
        let mut marks = repo
            .load_wal_marks("sql", "space", name, &[1, 2, 3, 4, 99])
            .await
            .unwrap();
        marks.sort_by_key(|m| m.revision);
        marks
    }

    #[tokio::test]
    async fn each_delta_save_writes_the_mark_of_the_wal_it_stored() {
        let (_conn, repo) = marks_repo().await;
        let base = repo
            .save(
                "sql",
                "space",
                "main",
                vec![1; 100].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let derived = |revision| ArtifactExpectation::Derived {
            revision,
            checkpoint_content_hash: base.checkpoint_content_hash.clone(),
        };
        let wal1 = vec![2u8; 12];
        let mut wal2 = wal1.clone();
        wal2.extend([3u8; 20]);
        for (wal, revision) in [(&wal1, 1), (&wal2, 2)] {
            repo.save_delta(
                "sql",
                "space",
                "main",
                wal.clone().into(),
                derived(revision),
            )
            .await
            .unwrap();
        }
        let mark = |revision, wal: &Vec<u8>| WalMark {
            revision,
            checkpoint_content_hash: base.checkpoint_content_hash.clone(),
            wal_end_bytes: wal.len() as u64,
            wal_prefix_sha256: wal_sha256(wal),
        };
        // The checkpoint's own revision has no mark; each delta has its own.
        assert_eq!(
            marks_of(&repo, "main").await,
            vec![mark(2, &wal1), mark(3, &wal2)]
        );
        assert!(marks_of(&repo, "other").await.is_empty());
        assert!(repo
            .load_wal_marks("sql", "space", "main", &[])
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn postgres_delta_cte_wal_marks_round_trip() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_delta_cte_wal_marks_round_trip")
                .await
        else {
            return;
        };
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        let base = repo
            .save(
                "sql",
                "cte-space",
                "cte-db",
                b"checkpoint".to_vec().into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let wal = b"wal-mark-cte-readback";
        let saved = repo
            .save_delta(
                "sql",
                "cte-space",
                "cte-db",
                wal.to_vec().into(),
                ArtifactExpectation::Derived {
                    revision: base.revision,
                    checkpoint_content_hash: base.checkpoint_content_hash.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(saved.revision, base.revision + 1);
        assert_eq!(
            sql_wal_mark::Entity::find()
                .all(&fixture.conn)
                .await
                .unwrap(),
            vec![sql_wal_mark::Model {
                service: "sql".into(),
                space: "cte-space".into(),
                name: "cte-db".into(),
                revision: saved.revision,
                checkpoint_content_hash: base.checkpoint_content_hash.clone(),
                wal_end_bytes: wal.len() as i64,
                wal_prefix_sha256: hex::encode(wal_sha256(wal)),
            }]
        );
        assert_eq!(
            repo.load_wal_marks(
                "sql",
                "cte-space",
                "cte-db",
                &[base.revision, saved.revision, saved.revision + 1],
            )
            .await
            .unwrap(),
            vec![WalMark {
                revision: saved.revision,
                checkpoint_content_hash: base.checkpoint_content_hash,
                wal_end_bytes: wal.len() as u64,
                wal_prefix_sha256: wal_sha256(wal),
            }]
        );
    }

    /// TC-4642: a PostgreSQL WAL-delta save for a caller that derives from a
    /// known checkpoint does not read the row first; the compare-and-swap
    /// UPDATE returns the new size. A base that is not the stored one is still
    /// refused with the lineage error and writes nothing, and a row that is not
    /// there is still a missing checkpoint. Run for the single-statement pool
    /// path and for the purge-fence transaction path.
    #[tokio::test]
    async fn postgres_delta_save_checks_its_base_in_the_update() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_delta_save_checks_its_base_in_the_update",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000002:delta-cas";
        let keys = std::sync::Arc::new(
            crate::space_purge_ledger::LedgerKeys::new(
                "test".into(),
                std::collections::BTreeMap::from([("test".into(), vec![7; 32])]),
            )
            .unwrap(),
        );
        let fence =
            std::sync::Arc::new(crate::space_purge_fence::SpacePurgeFence::new(keys.clone()));
        fence.set_serving_ready(true);
        let pool = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        let fenced = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_space_purge_fence(Some(fence));
        for (label, repo) in [("pool", pool), ("fence", fenced)] {
            let name = label;
            let base = repo
                .save(
                    "sql",
                    space,
                    name,
                    b"checkpoint".to_vec().into(),
                    ArtifactExpectation::Absent,
                )
                .await
                .unwrap();
            let derived = |revision: i64, checkpoint: &str| ArtifactExpectation::Derived {
                revision,
                checkpoint_content_hash: checkpoint.to_string(),
            };
            let saved = repo
                .save_delta(
                    "sql",
                    space,
                    name,
                    b"first-wal".to_vec().into(),
                    derived(base.revision, &base.checkpoint_content_hash),
                )
                .await
                .unwrap();
            assert_eq!(saved.revision, base.revision + 1, "{label}");
            assert_eq!(saved.delta_size_bytes, 9, "{label}");
            assert_eq!(saved.size_bytes, 10 + 9, "{label}: checkpoint plus the WAL");
            let row = |name: &'static str| {
                let conn = fixture.conn.clone();
                async move {
                    database_artifact::Entity::find_by_id((
                        "sql".to_string(),
                        space.to_string(),
                        name.to_string(),
                    ))
                    .one(&conn)
                    .await
                    .unwrap()
                    .unwrap()
                }
            };
            let stored = row(name).await;
            assert_eq!(stored.revision, saved.revision, "{label}");
            assert_eq!(stored.size_bytes, saved.size_bytes, "{label}");
            assert_eq!(stored.delta_payload.as_deref(), Some(&b"first-wal"[..]));

            // The revision the caller read is no longer current.
            let err = repo
                .save_delta(
                    "sql",
                    space,
                    name,
                    b"stale-revision".to_vec().into(),
                    derived(base.revision, &base.checkpoint_content_hash),
                )
                .await
                .expect_err("a delta on a superseded revision must not attach");
            assert!(
                matches!(err, DatabaseArtifactError::StaleLineage),
                "{label}: {err:?}"
            );
            // The revision is current but the checkpoint it hydrated is not.
            let err = repo
                .save_delta(
                    "sql",
                    space,
                    name,
                    b"stale-checkpoint".to_vec().into(),
                    derived(saved.revision, "another-checkpoint"),
                )
                .await
                .expect_err("a delta on another checkpoint must not attach");
            assert!(
                matches!(err, DatabaseArtifactError::StaleLineage),
                "{label}: {err:?}"
            );
            assert_eq!(row(name).await, stored, "{label}: nothing was written");

            let err = repo
                .save_delta(
                    "sql",
                    space,
                    "never-saved",
                    b"wal".to_vec().into(),
                    derived(1, "checkpoint"),
                )
                .await
                .expect_err("a delta needs a checkpoint to attach to");
            assert!(
                matches!(err, DatabaseArtifactError::MissingCheckpoint),
                "{label}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn postgres_cas_lost_delta_cte_writes_no_wal_marks() {
        use sea_orm::{ConnectionTrait, DbBackend, Statement, TransactionTrait};
        use std::time::Duration;

        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_cas_lost_delta_cte_writes_no_wal_marks",
        )
        .await
        else {
            return;
        };
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        for (name, change) in [
            ("revision", "revision = revision + 1"),
            ("checkpoint", "checkpoint_content_hash = 'other-checkpoint'"),
        ] {
            let base = repo
                .save(
                    "sql",
                    "space",
                    name,
                    b"checkpoint".to_vec().into(),
                    ArtifactExpectation::Absent,
                )
                .await
                .unwrap();
            let competitor = fixture.connect(1).await;
            let holder = competitor.begin().await.unwrap();
            let pid: i32 = holder
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT pg_backend_pid()",
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get_by_index(0)
                .unwrap();
            holder
                .execute(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    format!("UPDATE database_artifact SET {change} WHERE name = $1"),
                    [name.into()],
                ))
                .await
                .unwrap();
            let winner = database_artifact::Entity::find_by_id((
                "sql".to_string(),
                "space".to_string(),
                name.to_string(),
            ))
            .one(&holder)
            .await
            .unwrap()
            .unwrap();

            // The metadata read sees the committed base; only the CTE waits
            // on the competing update, then rechecks its CAS after commit.
            let saver = repo.clone();
            let mut save = tokio::spawn(async move {
                saver
                    .save_delta(
                        "sql",
                        "space",
                        name,
                        b"losing-wal".to_vec().into(),
                        ArtifactExpectation::Derived {
                            revision: base.revision,
                            checkpoint_content_hash: base.checkpoint_content_hash,
                        },
                    )
                    .await
            });
            let blocked = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if fixture
                        .conn
                        .query_one(Statement::from_sql_and_values(
                            DbBackend::Postgres,
                            "SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
                            [pid.into()],
                        ))
                        .await?
                        .is_some()
                    {
                        return Ok::<_, DbErr>(());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            // Release the lock even if observing the blocked CTE timed out.
            let committed = holder.commit().await;
            let result = match tokio::time::timeout(Duration::from_secs(10), &mut save).await {
                Ok(result) => result.unwrap(),
                Err(error) => {
                    save.abort();
                    let _ = save.await;
                    panic!("{name}: delta save did not finish after competitor release: {error}");
                }
            };
            committed.unwrap();
            blocked
                .expect("delta CTE must wait for the competing update")
                .unwrap();
            assert!(
                matches!(&result, Err(DatabaseArtifactError::Backend(message))
                    if message == "concurrent database artifact update"),
                "{name}: {result:?}"
            );
            assert_eq!(
                database_artifact::Entity::find_by_id((
                    "sql".to_string(),
                    "space".to_string(),
                    name.to_string(),
                ))
                .one(&fixture.conn)
                .await
                .unwrap()
                .unwrap(),
                winner,
                "{name}: the competing row must stand"
            );
            assert!(marks_of(&repo, name).await.is_empty(), "{name}");
            assert!(
                sql_wal_mark::Entity::find()
                    .all(&fixture.conn)
                    .await
                    .unwrap()
                    .is_empty(),
                "{name}: a CAS-lost CTE must insert no mark"
            );
        }
    }

    #[tokio::test]
    async fn a_checkpoint_save_drops_the_marks_of_the_artifact_it_replaces() {
        let (_conn, repo) = marks_repo().await;
        for name in ["main", "other"] {
            let base = repo
                .save(
                    "sql",
                    "space",
                    name,
                    vec![1; 100].into(),
                    ArtifactExpectation::Absent,
                )
                .await
                .unwrap();
            repo.save_delta(
                "sql",
                "space",
                name,
                vec![2; 12].into(),
                ArtifactExpectation::Derived {
                    revision: 1,
                    checkpoint_content_hash: base.checkpoint_content_hash,
                },
            )
            .await
            .unwrap();
            assert_eq!(marks_of(&repo, name).await.len(), 1);
        }
        repo.save(
            "sql",
            "space",
            "main",
            vec![3; 80].into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        assert!(marks_of(&repo, "main").await.is_empty());
        assert_eq!(marks_of(&repo, "other").await.len(), 1, "only its own");
    }

    #[tokio::test]
    async fn a_rejected_delta_save_leaves_no_mark() {
        let (_conn, repo) = marks_repo().await;
        let base = repo
            .save(
                "sql",
                "space",
                "main",
                vec![1; 100].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        repo.save(
            "sql",
            "space",
            "main",
            vec![2; 100].into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let err = repo
            .save_delta(
                "sql",
                "space",
                "main",
                vec![3; 12].into(),
                ArtifactExpectation::Derived {
                    revision: 2,
                    checkpoint_content_hash: base.checkpoint_content_hash,
                },
            )
            .await
            .expect_err("a delta on a superseded checkpoint is refused");
        assert!(
            matches!(err, DatabaseArtifactError::StaleLineage),
            "{err:?}"
        );
        assert!(marks_of(&repo, "main").await.is_empty());
    }

    #[tokio::test]
    async fn a_mark_row_that_cannot_be_read_back_is_not_returned() {
        let (conn, repo) = marks_repo().await;
        let row = |revision: i64, wal_end_bytes: i64, wal_prefix_sha256: &str| {
            sql_wal_mark::ActiveModel {
                service: Set("sql".into()),
                space: Set("space".into()),
                name: Set("main".into()),
                revision: Set(revision),
                checkpoint_content_hash: Set("cid".into()),
                wal_end_bytes: Set(wal_end_bytes),
                wal_prefix_sha256: Set(wal_prefix_sha256.into()),
            }
        };
        let valid = "ab".repeat(32);
        for model in [
            row(1, 10, &valid),
            row(2, -1, &valid),
            row(3, 10, "not-hex"),
            row(4, 10, &"ab".repeat(31)),
        ] {
            sql_wal_mark::Entity::insert(model)
                .exec(&conn)
                .await
                .unwrap();
        }
        assert_eq!(
            marks_of(&repo, "main").await,
            vec![WalMark {
                revision: 1,
                checkpoint_content_hash: "cid".into(),
                wal_end_bytes: 10,
                wal_prefix_sha256: [0xab; 32],
            }]
        );
    }

    #[tokio::test]
    async fn freeze_and_unfreeze_block_every_save_path_and_enforce_cas_on_sqlite_single_connection()
    {
        use std::io::Write;
        use std::sync::Arc;

        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();

        let keys = Arc::new(
            crate::space_purge_ledger::LedgerKeys::new(
                "test".into(),
                std::collections::BTreeMap::from([("test".into(), vec![7; 32])]),
            )
            .unwrap(),
        );
        let fence = Arc::new(crate::space_purge_fence::SpacePurgeFence::new(keys));
        fence.set_serving_ready(true);
        let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone())
            .with_space_purge_fence(Some(fence.clone()));
        assert!(
            !repo.single_statement_marks(),
            "SpacePurgeFence opens a write DatabaseTransaction scope on max_connections(1)"
        );

        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000011:freeze";
        let initial = repo
            .save(
                "sql",
                space,
                "main",
                vec![1u8; 64].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();

        // CAS mismatch on freeze_artifact is rejected.
        assert!(!freeze_artifact(
            &conn,
            "sql",
            space,
            "main",
            initial.revision + 1,
            &initial.checkpoint_content_hash,
        )
        .await
        .unwrap());
        assert!(
            !freeze_artifact(&conn, "sql", space, "main", initial.revision, "wrong-hash")
                .await
                .unwrap()
        );

        // Two concurrent saves rendezvous at the barrier before marked_write_scope;
        // the loser enters marked_write_scope, gets rows_affected=0, and calls
        // is_artifact_frozen_on(&scope) inside the open DatabaseTransaction without
        // deadlocking on max_connections(1).
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let racer_a = repo
            .clone()
            .with_race_barrier_for_test(Arc::clone(&barrier));
        let racer_b = repo
            .clone()
            .with_race_barrier_for_test(Arc::clone(&barrier));
        let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(
                racer_a.save(
                    "sql",
                    space,
                    "main",
                    vec![2u8; 64].into(),
                    ArtifactExpectation::Any,
                ),
                racer_b.save(
                    "sql",
                    space,
                    "main",
                    vec![20u8; 64].into(),
                    ArtifactExpectation::Any,
                ),
            )
        })
        .await
        .expect("open-scope freeze check must not deadlock max_connections(1)");
        let winner = match (a, b) {
            (Ok(win), Err(DatabaseArtifactError::Backend(msg)))
            | (Err(DatabaseArtifactError::Backend(msg)), Ok(win))
                if msg == "concurrent database artifact update" =>
            {
                win
            }
            other => panic!("expected one winner and one concurrent conflict, got {other:?}"),
        };

        assert!(freeze_artifact(
            &conn,
            "sql",
            space,
            "main",
            winner.revision,
            &winner.checkpoint_content_hash,
        )
        .await
        .unwrap());

        // Idempotent freeze at same head returns Ok(true).
        assert!(freeze_artifact(
            &conn,
            "sql",
            space,
            "main",
            winner.revision,
            &winner.checkpoint_content_hash,
        )
        .await
        .unwrap());

        // Every SQLite save method refuses while frozen without deadlocking.
        assert!(matches!(
            repo.save(
                "sql",
                space,
                "main",
                vec![3u8; 64].into(),
                ArtifactExpectation::Any
            )
            .await,
            Err(DatabaseArtifactError::Frozen)
        ));
        assert!(matches!(
            repo.save_delta(
                "sql",
                space,
                "main",
                vec![4u8; 16].into(),
                ArtifactExpectation::Derived {
                    revision: winner.revision,
                    checkpoint_content_hash: winner.checkpoint_content_hash.clone(),
                },
            )
            .await,
            Err(DatabaseArtifactError::Frozen)
        ));
        let mut snap = tempfile::NamedTempFile::new().unwrap();
        snap.write_all(&[5u8; 64]).unwrap();
        assert!(matches!(
            repo.save_snapshot("sql", space, "main", snap, ArtifactExpectation::Any)
                .await,
            Err(DatabaseArtifactError::IncrementalPersistenceUnsupported)
        ));
        let mut wal = tempfile::NamedTempFile::new().unwrap();
        wal.write_all(&[6u8; 16]).unwrap();
        assert!(matches!(
            repo.save_wal_snapshot(
                "sql",
                space,
                "main",
                wal,
                ArtifactExpectation::Derived {
                    revision: winner.revision,
                    checkpoint_content_hash: winner.checkpoint_content_hash.clone(),
                },
            )
            .await,
            Err(DatabaseArtifactError::IncrementalPersistenceUnsupported)
        ));

        // Unfreeze restores all writes cleanly.
        assert!(unfreeze_artifact(&conn, "sql", space, "main")
            .await
            .unwrap());
        assert!(!unfreeze_artifact(&conn, "sql", space, "main")
            .await
            .unwrap());

        let saved2 = repo
            .save(
                "sql",
                space,
                "main",
                vec![7u8; 64].into(),
                ArtifactExpectation::Derived {
                    revision: winner.revision,
                    checkpoint_content_hash: winner.checkpoint_content_hash,
                },
            )
            .await
            .unwrap();
        assert_eq!(saved2.revision, winner.revision + 1);
        let delta2 = repo
            .save_delta(
                "sql",
                space,
                "main",
                vec![8u8; 16].into(),
                ArtifactExpectation::Derived {
                    revision: saved2.revision,
                    checkpoint_content_hash: saved2.checkpoint_content_hash.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(delta2.revision, saved2.revision + 1);
    }

    #[tokio::test]
    async fn postgres_every_save_path_rejects_frozen_including_chunked() {
        use crate::database_artifacts::chunks::{ChunkLimits, CHUNK_BYTES};
        use std::io::Write;
        use std::sync::Arc;

        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_every_save_path_rejects_frozen_including_chunked",
        )
        .await
        else {
            return;
        };
        let conn = &fixture.conn;

        let blob_space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000012:blob";
        let chunk_space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000012:chunk";

        let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone());
        let blob = repo
            .save(
                "sql",
                blob_space,
                "main",
                vec![1u8; 64].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        assert!(freeze_artifact(
            conn,
            "sql",
            blob_space,
            "main",
            blob.revision,
            &blob.checkpoint_content_hash,
        )
        .await
        .unwrap());
        assert!(matches!(
            repo.save(
                "sql",
                blob_space,
                "main",
                vec![2u8; 64].into(),
                ArtifactExpectation::Any
            )
            .await,
            Err(DatabaseArtifactError::Frozen)
        ));
        let chunk_repo = repo.clone().with_chunk_limits(Some(ChunkLimits {
            artifact_bytes: (CHUNK_BYTES * 2) as u64,
            account_bytes: (CHUNK_BYTES * 8) as u64,
        }));
        let blob_expected = ArtifactExpectation::Derived {
            revision: blob.revision,
            checkpoint_content_hash: blob.checkpoint_content_hash.clone(),
        };
        assert!(matches!(
            repo.save_delta(
                "sql",
                blob_space,
                "main",
                vec![3u8; 16].into(),
                blob_expected.clone()
            )
            .await,
            Err(DatabaseArtifactError::Frozen)
        ));
        let mut snap = tempfile::NamedTempFile::new().unwrap();
        snap.write_all(&[4u8; 64]).unwrap();
        assert!(matches!(
            chunk_repo
                .save_snapshot("sql", blob_space, "main", snap, blob_expected.clone())
                .await,
            Err(DatabaseArtifactError::Frozen)
        ));
        let mut wal = tempfile::NamedTempFile::new().unwrap();
        wal.write_all(&[5u8; 16]).unwrap();
        assert!(matches!(
            chunk_repo
                .save_wal_snapshot("sql", blob_space, "main", wal, blob_expected)
                .await,
            Err(DatabaseArtifactError::Frozen)
        ));

        // Chunked (`checkpoint-parts-v1`) save_snapshot, save_wal_snapshot, AND open-scope publish race!
        let mut snap1 = tempfile::NamedTempFile::new().unwrap();
        snap1.write_all(&vec![6u8; CHUNK_BYTES]).unwrap();
        let meta = chunk_repo
            .save_snapshot(
                "sql",
                chunk_space,
                "main",
                snap1,
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        assert_eq!(meta.storage_mode, "checkpoint-parts-v1");

        // Race save_snapshot until chunk_publish_barrier (right before scope UPDATE), freeze while waiting!
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut racing = chunk_repo.clone();
        racing.chunk_publish_barrier = Some(Arc::clone(&barrier));
        let rev = meta.revision;
        let hash = meta.checkpoint_content_hash.clone();
        let chunk_task = tokio::spawn(async move {
            let mut snap2 = tempfile::NamedTempFile::new().unwrap();
            snap2.write_all(&vec![7u8; CHUNK_BYTES]).unwrap();
            racing
                .save_snapshot(
                    "sql",
                    chunk_space,
                    "main",
                    snap2,
                    ArtifactExpectation::Derived {
                        revision: rev,
                        checkpoint_content_hash: hash,
                    },
                )
                .await
        });
        // Wait until the replacing part is sealed and paused at chunk_publish_barrier.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let ready = conn
                .query_one(sea_orm::Statement::from_sql_and_values(
                    sea_orm::DatabaseBackend::Postgres,
                    "SELECT 1 AS ready FROM artifact_part WHERE service = 'sql' AND space = $1 AND replacing AND state = 'sealed'",
                    vec![chunk_space.into()],
                ))
                .await
                .unwrap()
                .is_some();
            if ready {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for sealed replacement part"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(freeze_artifact(
            conn,
            "sql",
            chunk_space,
            "main",
            meta.revision,
            &meta.checkpoint_content_hash,
        )
        .await
        .unwrap());
        barrier.wait().await;
        let res = chunk_task.await.unwrap();
        assert!(matches!(res, Err(DatabaseArtifactError::Frozen)), "{res:?}");

        let mut wal2 = tempfile::NamedTempFile::new().unwrap();
        wal2.write_all(&[9u8; 32]).unwrap();
        assert!(matches!(
            chunk_repo
                .save_wal_snapshot(
                    "sql",
                    chunk_space,
                    "main",
                    wal2,
                    ArtifactExpectation::Derived {
                        revision: meta.revision,
                        checkpoint_content_hash: meta.checkpoint_content_hash.clone(),
                    },
                )
                .await,
            Err(DatabaseArtifactError::Frozen)
        ));

        assert!(unfreeze_artifact(conn, "sql", chunk_space, "main")
            .await
            .unwrap());
        let mut snap3 = tempfile::NamedTempFile::new().unwrap();
        snap3.write_all(&vec![8u8; CHUNK_BYTES]).unwrap();
        let after = chunk_repo
            .save_snapshot(
                "sql",
                chunk_space,
                "main",
                snap3,
                ArtifactExpectation::Derived {
                    revision: meta.revision,
                    checkpoint_content_hash: meta.checkpoint_content_hash,
                },
            )
            .await
            .unwrap();
        assert_eq!(after.revision, meta.revision + 1);
    }

    // ---- sealed at rest (TC-887) ----

    use crate::at_rest::{
        ciphertext_len, AtRestMode, DataKeyProvider, FixedKeyProvider, TestAtRestSource,
    };

    const SQLITE_HEADER: &[u8] = b"SQLite format 3\0";
    const WAL_HEADER: &[u8] = &[0x37, 0x7f, 0x06, 0x82, 0, 0x2d, 0xe2, 0x18];
    const MARKER: &[u8] = b"tc887-sql-artifact-marker";

    fn keys() -> Arc<dyn DataKeyProvider> {
        Arc::new(FixedKeyProvider::new([7; 32]))
    }

    /// A database-shaped part: the engine's file header, then filler with a
    /// marker in it.
    fn database_bytes(header: &[u8], len: usize, seed: u8) -> Vec<u8> {
        let mut out = bytes(len, seed);
        out[..header.len()].copy_from_slice(header);
        out[100..100 + MARKER.len()].copy_from_slice(MARKER);
        out
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn cid(bytes: &[u8]) -> String {
        hash(bytes).to_cid(0x55).to_string()
    }

    async fn sqlite_conn() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1);
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        conn
    }

    fn at_rest_repo(
        conn: &DatabaseConnection,
        mode: AtRestMode,
    ) -> (SeaOrmDatabaseArtifactRepository, Arc<TestAtRestSource>) {
        let source = TestAtRestSource::new(mode, mode != AtRestMode::Off, Some(keys()));
        let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone()).with_at_rest(source.clone());
        (repo, source)
    }

    #[tokio::test]
    async fn artifact_encoding_rollback_refuses_sealed_rows() {
        let conn = sqlite_conn().await;
        let (repo, _source) = at_rest_repo(&conn, AtRestMode::Encrypt);
        let checkpoint = database_bytes(SQLITE_HEADER, 4096, 3);
        repo.save(
            "sql",
            "space",
            "main",
            checkpoint.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let before = stored_row(&conn, "space", "main").await.unwrap();
        assert_eq!(before.payload_encoding, Some(1));

        let manager = SchemaManager::new(&conn);
        assert!(matches!(
            ArtifactEncodingMigration.down(&manager).await,
            Err(DbErr::Migration(_))
        ));
        assert_eq!(stored_row(&conn, "space", "main").await.unwrap(), before);
        assert_eq!(hydrate(&repo, "space", "main").await, (checkpoint, None));
    }

    #[tokio::test]
    async fn artifact_encoding_rollback_refuses_each_nonnull_metadata_field() {
        use database_artifact::Column;

        for column in [
            Column::PayloadEncoding,
            Column::DeltaEncoding,
            Column::Manifest,
        ] {
            let conn = sqlite_conn().await;
            let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone());
            repo.save(
                "sql",
                "space",
                "main",
                vec![1, 2, 3].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
            let value = match column {
                Column::Manifest => Expr::value(Vec::<u8>::new()),
                _ => Expr::value(99_i16),
            };
            database_artifact::Entity::update_many()
                .col_expr(column, value)
                .exec(&conn)
                .await
                .unwrap();
            let before = stored_row(&conn, "space", "main").await.unwrap();

            assert!(matches!(
                ArtifactEncodingMigration
                    .down(&SchemaManager::new(&conn))
                    .await,
                Err(DbErr::Migration(_))
            ));
            assert_eq!(stored_row(&conn, "space", "main").await.unwrap(), before);
        }
    }

    #[tokio::test]
    async fn artifact_encoding_rollback_preserves_plaintext_rows() {
        let conn = sqlite_conn().await;
        let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone());
        let checkpoint = database_bytes(SQLITE_HEADER, 4096, 3);
        repo.save(
            "sql",
            "space",
            "main",
            checkpoint.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();

        let manager = SchemaManager::new(&conn);
        ArtifactEncodingMigration.down(&manager).await.unwrap();
        for column in ["payload_encoding", "delta_encoding", "manifest"] {
            assert!(!manager
                .has_column("database_artifact", column)
                .await
                .unwrap());
        }
        let row = conn
            .query_one(Statement::from_string(
                conn.get_database_backend(),
                "SELECT payload FROM database_artifact".to_owned(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<Vec<u8>>("", "payload").unwrap(), checkpoint);
    }

    /// The stored row, payload bytes included.
    async fn stored_row(
        conn: &DatabaseConnection,
        space: &str,
        name: &str,
    ) -> Option<database_artifact::Model> {
        database_artifact::Entity::find_by_id(("sql".to_owned(), space.to_owned(), name.to_owned()))
            .one(conn)
            .await
            .unwrap()
    }

    /// Overwrite the stored parts of `space/name` with `row`'s, the way
    /// someone with write access to the database could.
    async fn put_parts(
        conn: &DatabaseConnection,
        space: &str,
        name: &str,
        row: &database_artifact::Model,
    ) {
        use database_artifact::Column;
        database_artifact::Entity::update_many()
            .col_expr(Column::Payload, Expr::value(row.payload.clone()))
            .col_expr(Column::PayloadEncoding, Expr::value(row.payload_encoding))
            .col_expr(Column::DeltaPayload, Expr::value(row.delta_payload.clone()))
            .col_expr(Column::DeltaEncoding, Expr::value(row.delta_encoding))
            .filter(Column::Service.eq("sql"))
            .filter(Column::Space.eq(space))
            .filter(Column::Name.eq(name))
            .exec(conn)
            .await
            .unwrap();
    }

    /// Reads `space/name` into a cache sink that checks the real file headers,
    /// as hydration does, and publishes it.
    async fn hydrate(
        repo: &SeaOrmDatabaseArtifactRepository,
        space: &str,
        name: &str,
    ) -> (Vec<u8>, Option<Vec<u8>>) {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = CacheFileSink::new(
            "sql",
            format!("{space}/{name}"),
            dir.path().join("main.db"),
            dir.path().join("main.db-wal"),
            |head| head.starts_with(SQLITE_HEADER),
            |head| head.starts_with(WAL_HEADER),
        );
        read_artifact(repo, "sql", space, name, &mut sink)
            .await
            .unwrap()
            .expect("the artifact exists");
        sink.commit().await.unwrap();
        (
            std::fs::read(dir.path().join("main.db")).unwrap(),
            std::fs::read(dir.path().join("main.db-wal")).ok(),
        )
    }

    /// A read that must fail; whatever the sink staged is gone afterwards.
    async fn read_error(
        repo: &SeaOrmDatabaseArtifactRepository,
        space: &str,
        name: &str,
    ) -> DatabaseArtifactError {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = cache_sink(dir.path());
        let error = read_artifact(repo, "sql", space, name, &mut sink)
            .await
            .expect_err("must not read");
        drop(sink);
        assert!(
            dir_names(dir.path()).is_empty(),
            "{error:?}: staged bytes left"
        );
        error
    }

    /// Saves a multi-MiB checkpoint and a WAL delta sealed, and checks what
    /// reached the database and what a hydration gets back. The read is
    /// sliced at 4 MiB, which never falls on a 64 KiB segment boundary of
    /// the stored (ciphertext) bytes.
    async fn assert_sealed_round_trip(
        repo: &SeaOrmDatabaseArtifactRepository,
        conn: &DatabaseConnection,
    ) {
        let checkpoint = database_bytes(SQLITE_HEADER, 2 * CHUNK + 70_001, 1);
        let wal = database_bytes(WAL_HEADER, 200_003, 2);
        repo.save(
            "sql",
            "space",
            "main",
            checkpoint.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let saved = repo
            .save_delta(
                "sql",
                "space",
                "main",
                wal.clone().into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
        assert_eq!(saved.delta_size_bytes, wal.len() as i64);

        let row = stored_row(conn, "space", "main").await.unwrap();
        assert_eq!(
            (row.payload_encoding, row.delta_encoding),
            (Some(1), Some(1))
        );
        let delta = row.delta_payload.as_deref().unwrap();
        for (stored, plain) in [(&row.payload[..], &checkpoint), (delta, &wal)] {
            assert!(stored.starts_with(b"TCE1"));
            assert!(!stored.starts_with(SQLITE_HEADER) && !stored.starts_with(WAL_HEADER));
            assert!(!contains(stored, MARKER), "plaintext reached the database");
            assert_eq!(
                stored.len() as u64,
                ciphertext_len(plain.len() as u64).unwrap()
            );
        }
        // Sizes and hashes stay those of the plaintext: quota, growth checks
        // and lineage read them unchanged.
        assert_eq!(row.checkpoint_size_bytes, checkpoint.len() as i64);
        assert_eq!(row.delta_size_bytes, wal.len() as i64);
        assert_eq!(row.size_bytes, (checkpoint.len() + wal.len()) as i64);
        assert_eq!(row.checkpoint_content_hash, cid(&checkpoint));
        assert_eq!(row.delta_content_hash, Some(cid(&wal)));
        let meta = repo
            .load_meta("sql", "space", "main")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.size_bytes, (checkpoint.len() + wal.len()) as i64);
        assert_eq!(
            (meta.payload_encoding, meta.delta_encoding),
            (Some(1), Some(1))
        );

        assert_eq!(
            hydrate(repo, "space", "main").await,
            (checkpoint, Some(wal))
        );
    }

    #[tokio::test]
    async fn sealed_parts_hold_no_plaintext_and_hydrate_exactly() {
        let conn = sqlite_conn().await;
        let (repo, source) = at_rest_repo(&conn, AtRestMode::Encrypt);
        assert_sealed_round_trip(&repo, &conn).await;

        // Sealed parts are read whenever the keys exist, in every mode.
        let expected = hydrate(&repo, "space", "main").await;
        for mode in [AtRestMode::Off, AtRestMode::Strict] {
            source.set(mode, false);
            assert_eq!(hydrate(&repo, "space", "main").await, expected, "{mode:?}");
        }

        // An empty database seals and reads back as empty.
        source.set(AtRestMode::Encrypt, true);
        repo.save(
            "sql",
            "space",
            "empty",
            ::bytes::Bytes::new(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let row = stored_row(&conn, "space", "empty").await.unwrap();
        assert_eq!(row.payload_encoding, Some(1));
        assert_eq!(row.payload.len() as u64, ciphertext_len(0).unwrap());
        let mut sink = MemorySink::default();
        read_artifact(&repo, "sql", "space", "empty", &mut sink)
            .await
            .unwrap()
            .unwrap();
        assert!(sink.checkpoint.is_empty() && sink.wal.is_none());
    }

    #[tokio::test]
    async fn postgres_sealed_parts_round_trip_and_refuse_a_moved_part() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::migrated_through(
            "postgres_sealed_parts_round_trip_and_refuse_a_moved_part",
            None,
        )
        .await
        else {
            return;
        };
        let (repo, _source) = at_rest_repo(&fixture.conn, AtRestMode::Encrypt);
        assert_sealed_round_trip(&repo, &fixture.conn).await;

        // The same database saved in another space: equal hash and size, but
        // its ciphertext does not open as this space's.
        let checkpoint = database_bytes(SQLITE_HEADER, 2 * CHUNK + 70_001, 1);
        repo.save(
            "sql",
            "other",
            "main",
            checkpoint.into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let mut moved = stored_row(&fixture.conn, "space", "main").await.unwrap();
        moved.payload = stored_row(&fixture.conn, "other", "main")
            .await
            .unwrap()
            .payload;
        put_parts(&fixture.conn, "space", "main", &moved).await;
        assert!(matches!(
            read_error(&repo, "space", "main").await,
            DatabaseArtifactError::AtRestIntegrity { part: "checkpoint" }
        ));
    }

    #[tokio::test]
    async fn off_writes_plaintext_and_legacy_parts_read_unless_strict() {
        let conn = sqlite_conn().await;
        let (repo, source) = at_rest_repo(&conn, AtRestMode::Off);
        let checkpoint = database_bytes(SQLITE_HEADER, 70_000, 3);
        let wal = database_bytes(WAL_HEADER, 5_000, 4);

        // Mode `off` stores the bytes as given, keys or not.
        repo.save(
            "sql",
            "space",
            "main",
            checkpoint.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let row = stored_row(&conn, "space", "main").await.unwrap();
        assert_eq!(row.payload, checkpoint);
        assert_eq!((row.payload_encoding, row.delta_encoding), (None, None));

        // In `encrypt` a legacy checkpoint still reads, and a new WAL delta
        // on top of it is sealed on its own.
        source.set(AtRestMode::Encrypt, true);
        assert_eq!(
            hydrate(&repo, "space", "main").await,
            (checkpoint.clone(), None)
        );
        repo.save_delta(
            "sql",
            "space",
            "main",
            wal.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let row = stored_row(&conn, "space", "main").await.unwrap();
        assert_eq!(row.payload, checkpoint);
        assert_eq!((row.payload_encoding, row.delta_encoding), (None, Some(1)));
        assert_eq!(
            hydrate(&repo, "space", "main").await,
            (checkpoint.clone(), Some(wal.clone()))
        );

        // `strict` refuses the legacy checkpoint instead of serving it.
        source.set(AtRestMode::Strict, true);
        assert!(matches!(
            read_error(&repo, "space", "main").await,
            DatabaseArtifactError::LegacyPlaintextRefused { part: "checkpoint" }
        ));
        // A full save seals it, and the delta it replaces goes with it.
        repo.save(
            "sql",
            "space",
            "main",
            checkpoint.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let row = stored_row(&conn, "space", "main").await.unwrap();
        assert_eq!((row.payload_encoding, row.delta_encoding), (Some(1), None));
        assert_eq!(hydrate(&repo, "space", "main").await, (checkpoint, None));

        // Back in `off`, a full save over a sealed row is plaintext again.
        source.set(AtRestMode::Off, false);
        repo.save(
            "sql",
            "space",
            "main",
            wal.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let row = stored_row(&conn, "space", "main").await.unwrap();
        assert_eq!((row.payload.clone(), row.payload_encoding), (wal, None));
    }

    #[tokio::test]
    async fn without_unlocked_keys_writes_fail_and_change_nothing() {
        let conn = sqlite_conn().await;
        let (repo, source) = at_rest_repo(&conn, AtRestMode::Off);
        let checkpoint = database_bytes(SQLITE_HEADER, 9_000, 5);
        repo.save(
            "sql",
            "space",
            "main",
            checkpoint.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let before = stored_row(&conn, "space", "main").await.unwrap();

        let locked: Arc<dyn DataKeyProvider> = Arc::new(FixedKeyProvider::new([7; 32]).locked());
        for (mode, encrypting, provider) in [
            // The gate is closed: the mode asks for sealing, nothing can seal.
            (AtRestMode::Encrypt, false, Some(keys())),
            (AtRestMode::Strict, false, Some(keys())),
            // No keyring at all.
            (AtRestMode::Encrypt, true, None),
            // The keys are locked.
            (AtRestMode::Encrypt, true, Some(locked.clone())),
        ] {
            source.set(mode, encrypting);
            source.set_provider(provider);
            let case = format!("{mode:?} encrypting={encrypting}");
            assert!(
                matches!(
                    repo.save(
                        "sql",
                        "space",
                        "new",
                        checkpoint.clone().into(),
                        ArtifactExpectation::Any
                    )
                    .await,
                    Err(DatabaseArtifactError::AtRestUnavailable)
                ),
                "{case}"
            );
            assert!(stored_row(&conn, "space", "new").await.is_none(), "{case}");
            assert!(
                matches!(
                    repo.save(
                        "sql",
                        "space",
                        "main",
                        checkpoint.clone().into(),
                        ArtifactExpectation::Any
                    )
                    .await,
                    Err(DatabaseArtifactError::AtRestUnavailable)
                ),
                "{case}"
            );
            assert!(
                matches!(
                    repo.save_delta(
                        "sql",
                        "space",
                        "main",
                        vec![1; 64].into(),
                        ArtifactExpectation::Any
                    )
                    .await,
                    Err(DatabaseArtifactError::AtRestUnavailable)
                ),
                "{case}"
            );
            assert_eq!(
                stored_row(&conn, "space", "main").await.unwrap(),
                before,
                "{case}: the row is untouched"
            );
        }

        // A sealed row is not served while its keys are locked or absent.
        source.set(AtRestMode::Encrypt, true);
        source.set_provider(Some(keys()));
        repo.save(
            "sql",
            "space",
            "sealed",
            checkpoint.into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        for provider in [Some(locked), None] {
            source.set_provider(provider);
            assert!(matches!(
                read_error(&repo, "space", "sealed").await,
                DatabaseArtifactError::AtRestUnavailable
            ));
        }
    }

    #[tokio::test]
    async fn tampered_or_moved_sealed_parts_are_integrity_errors() {
        let conn = sqlite_conn().await;
        let (repo, _source) = at_rest_repo(&conn, AtRestMode::Encrypt);
        let checkpoint = database_bytes(SQLITE_HEADER, 3 * 65_536 + 17, 6);
        let wal = database_bytes(WAL_HEADER, 40_000, 7);
        for (space, name) in [("space", "main"), ("other", "main"), ("space", "copy")] {
            repo.save(
                "sql",
                space,
                name,
                checkpoint.clone().into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
        }
        repo.save_delta(
            "sql",
            "space",
            "main",
            wal.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let good = stored_row(&conn, "space", "main").await.unwrap();
        let other_space = stored_row(&conn, "other", "main").await.unwrap().payload;
        let other_name = stored_row(&conn, "space", "copy").await.unwrap().payload;

        let tampered = |edit: &dyn Fn(&mut database_artifact::Model)| {
            let mut row = good.clone();
            edit(&mut row);
            row
        };
        let flip = |bytes: &mut Vec<u8>, at: usize| bytes[at] ^= 1;
        type Expect = fn(&DatabaseArtifactError) -> bool;
        let cases: Vec<(&str, database_artifact::Model, Expect)> = vec![
            (
                "checkpoint byte flipped in its second segment",
                tampered(&|row| flip(&mut row.payload, 64 + 65_536 + 16 + 5)),
                |e| {
                    matches!(
                        e,
                        DatabaseArtifactError::AtRestIntegrity { part: "checkpoint" }
                    )
                },
            ),
            (
                "checkpoint header flipped",
                tampered(&|row| flip(&mut row.payload, 30)),
                |e| {
                    matches!(
                        e,
                        DatabaseArtifactError::AtRestIntegrity { part: "checkpoint" }
                    )
                },
            ),
            (
                "wal byte flipped",
                tampered(&|row| flip(row.delta_payload.as_mut().unwrap(), 1_000)),
                |e| matches!(e, DatabaseArtifactError::AtRestIntegrity { part: "wal" }),
            ),
            (
                "checkpoint of the same database in another space",
                tampered(&|row| row.payload = other_space.clone()),
                |e| {
                    matches!(
                        e,
                        DatabaseArtifactError::AtRestIntegrity { part: "checkpoint" }
                    )
                },
            ),
            (
                "checkpoint of the same database under another name",
                tampered(&|row| row.payload = other_name.clone()),
                |e| {
                    matches!(
                        e,
                        DatabaseArtifactError::AtRestIntegrity { part: "checkpoint" }
                    )
                },
            ),
            (
                "a later format generation",
                tampered(&|row| row.payload_encoding = Some(2)),
                |e| {
                    matches!(
                        e,
                        DatabaseArtifactError::AtRestUnsupported {
                            part: "checkpoint",
                            version: 2
                        }
                    )
                },
            ),
            (
                "an invalid encoding",
                tampered(&|row| row.delta_encoding = Some(0)),
                |e| matches!(e, DatabaseArtifactError::AtRestIntegrity { part: "wal" }),
            ),
            (
                // Claiming legacy never turns ciphertext into data: the
                // manifest binds each part's encoding.
                "sealed bytes marked legacy",
                tampered(&|row| row.payload_encoding = None),
                |e| {
                    matches!(
                        e,
                        DatabaseArtifactError::AtRestIntegrity { part: "manifest" }
                    )
                },
            ),
        ];
        for (what, row, expected) in cases {
            put_parts(&conn, "space", "main", &row).await;
            let error = read_error(&repo, "space", "main").await;
            assert!(expected(&error), "{what}: {error:?}");
        }
        put_parts(&conn, "space", "main", &good).await;
        assert_eq!(
            hydrate(&repo, "space", "main").await,
            (checkpoint, Some(wal.clone()))
        );

        // The same WAL saved again at the next revision: the older revision's
        // ciphertext does not open in its place.
        repo.save_delta("sql", "space", "main", wal.into(), ArtifactExpectation::Any)
            .await
            .unwrap();
        let mut replayed = stored_row(&conn, "space", "main").await.unwrap();
        assert_eq!(replayed.revision, good.revision + 1);
        replayed.delta_payload = good.delta_payload.clone();
        put_parts(&conn, "space", "main", &replayed).await;
        let error = read_error(&repo, "space", "main").await;
        assert!(
            matches!(
                error,
                DatabaseArtifactError::AtRestIntegrity { part: "wal" }
            ),
            "{error:?}"
        );
    }

    /// Sets `edit`'s columns on `space/name` directly, the way someone with
    /// write access to the database could.
    async fn rewrite_row(
        conn: &DatabaseConnection,
        space: &str,
        name: &str,
        edit: impl FnOnce(
            sea_orm::UpdateMany<database_artifact::Entity>,
        ) -> sea_orm::UpdateMany<database_artifact::Entity>,
    ) {
        use database_artifact::Column;
        let update = edit(database_artifact::Entity::update_many())
            .filter(Column::Service.eq("sql"))
            .filter(Column::Space.eq(space))
            .filter(Column::Name.eq(name))
            .exec(conn)
            .await
            .unwrap();
        assert_eq!(update.rows_affected, 1);
    }

    /// The WAL delta of a sealed row is dropped in the database: delta
    /// columns cleared, the unkeyed logical hash and size reset to the
    /// checkpoint's, revision kept. A cold read must fail as integrity, never
    /// hand back the checkpoint alone (which would silently lose the rows the
    /// delta committed).
    #[tokio::test]
    async fn a_dropped_wal_delta_fails_integrity_instead_of_a_partial_read() {
        for mode in [AtRestMode::Encrypt, AtRestMode::Strict] {
            let conn = sqlite_conn().await;
            let (repo, _source) = at_rest_repo(&conn, mode);
            let checkpoint = database_bytes(SQLITE_HEADER, 70_000, 21);
            let wal = database_bytes(WAL_HEADER, 9_000, 22);
            repo.save(
                "sql",
                "space",
                "main",
                checkpoint.clone().into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
            repo.save_delta("sql", "space", "main", wal.into(), ArtifactExpectation::Any)
                .await
                .unwrap();
            let row = stored_row(&conn, "space", "main").await.unwrap();
            assert_eq!(row.revision, 2);
            rewrite_row(&conn, "space", "main", |update| {
                use database_artifact::Column;
                update
                    .col_expr(Column::DeltaPayload, Expr::value(Option::<Vec<u8>>::None))
                    .col_expr(Column::DeltaEncoding, Expr::value(Option::<i16>::None))
                    .col_expr(
                        Column::DeltaContentHash,
                        Expr::value(Option::<String>::None),
                    )
                    .col_expr(Column::DeltaSizeBytes, Expr::value(0_i64))
                    .col_expr(Column::ContentHash, Expr::value(cid(&checkpoint)))
                    .col_expr(Column::SizeBytes, Expr::value(checkpoint.len() as i64))
                    .col_expr(Column::StorageMode, Expr::value("database-blob"))
            })
            .await;
            // A cold read: a repository that never saw the row.
            let (cold, _source) = at_rest_repo(&conn, mode);
            let error = read_error(&cold, "space", "main").await;
            assert!(
                matches!(
                    error,
                    DatabaseArtifactError::AtRestIntegrity { part: "manifest" }
                ),
                "{mode:?}: {error:?}"
            );
            // Clearing the manifest tag as well makes it a row with a sealed
            // part and no tag, which only a tampered row is.
            rewrite_row(&conn, "space", "main", |update| {
                update.col_expr(
                    database_artifact::Column::Manifest,
                    Expr::value(Option::<Vec<u8>>::None),
                )
            })
            .await;
            let error = read_error(&cold, "space", "main").await;
            assert!(
                matches!(
                    error,
                    DatabaseArtifactError::AtRestIntegrity { part: "manifest" }
                ),
                "{mode:?}, no tag: {error:?}"
            );
            // The offline whole-row read refuses it too.
            let row = stored_row(&conn, "space", "main").await.unwrap();
            assert!(matches!(
                open_row(row, Some(keys().as_ref())).await,
                Err(DatabaseArtifactError::AtRestIntegrity { part: "manifest" })
            ));
        }
    }

    /// The authenticated metadata says whether the row has a WAL delta; the
    /// stored column must agree. Clearing only the WAL bytes, or storing WAL
    /// bytes on a row whose metadata has none, leaves a valid manifest: a
    /// streamed read follows the metadata, and the whole-row read refuses.
    #[tokio::test]
    async fn a_wal_column_that_disagrees_with_the_authenticated_metadata_fails_integrity() {
        let conn = sqlite_conn().await;
        let (repo, _source) = at_rest_repo(&conn, AtRestMode::Encrypt);
        let checkpoint = database_bytes(SQLITE_HEADER, 70_000, 41);
        repo.save(
            "sql",
            "space",
            "main",
            checkpoint.into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        repo.save_delta(
            "sql",
            "space",
            "main",
            database_bytes(WAL_HEADER, 9_000, 42).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let lone = database_bytes(SQLITE_HEADER, 70_000, 43);
        repo.save(
            "sql",
            "lone",
            "main",
            lone.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let stray_wal = stored_row(&conn, "space", "main")
            .await
            .unwrap()
            .delta_payload;
        for (space, wal) in [("space", None), ("lone", stray_wal)] {
            rewrite_row(&conn, space, "main", |update| {
                update.col_expr(
                    database_artifact::Column::DeltaPayload,
                    Expr::value(wal.clone()),
                )
            })
            .await;
            let (cold, _source) = at_rest_repo(&conn, AtRestMode::Encrypt);
            if space == "space" {
                let error = read_error(&cold, space, "main").await;
                assert!(
                    matches!(
                        error,
                        DatabaseArtifactError::AtRestIntegrity { part: "wal" }
                    ),
                    "{space}, streamed: {error:?}"
                );
            } else {
                // A streamed read follows the metadata: it serves the
                // authenticated checkpoint and never reads the stray bytes.
                assert_eq!(hydrate(&cold, space, "main").await, (lone.clone(), None));
            }
            let row = stored_row(&conn, space, "main").await.unwrap();
            let opened = open_row(row, Some(keys().as_ref())).await;
            assert!(
                matches!(
                    opened,
                    Err(DatabaseArtifactError::AtRestIntegrity { part: "wal" })
                ),
                "{space}, whole row: {:?}",
                opened.map(|(checkpoint, wal)| (checkpoint.len(), wal.map(|wal| wal.len())))
            );
        }
    }

    /// Parts and revisions from another point of the row's history do not
    /// read in place of the current ones.
    #[tokio::test]
    async fn a_part_or_revision_from_another_revision_fails_integrity() {
        let conn = sqlite_conn().await;
        let (repo, _source) = at_rest_repo(&conn, AtRestMode::Encrypt);
        let first = database_bytes(SQLITE_HEADER, 70_000, 31);
        let second = database_bytes(SQLITE_HEADER, 80_000, 32);
        repo.save(
            "sql",
            "space",
            "main",
            first.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let old = stored_row(&conn, "space", "main").await.unwrap();
        repo.save_delta(
            "sql",
            "space",
            "main",
            database_bytes(WAL_HEADER, 4_000, 33).into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        repo.save(
            "sql",
            "space",
            "main",
            second.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let current = stored_row(&conn, "space", "main").await.unwrap();
        assert_eq!((old.revision, current.revision), (1, 3));

        // Revision 1's checkpoint and its metadata, at revision 3.
        rewrite_row(&conn, "space", "main", |update| {
            use database_artifact::Column;
            update
                .col_expr(Column::Payload, Expr::value(old.payload.clone()))
                .col_expr(Column::ContentHash, Expr::value(old.content_hash.clone()))
                .col_expr(
                    Column::CheckpointContentHash,
                    Expr::value(old.checkpoint_content_hash.clone()),
                )
                .col_expr(Column::SizeBytes, Expr::value(old.size_bytes))
                .col_expr(
                    Column::CheckpointSizeBytes,
                    Expr::value(old.checkpoint_size_bytes),
                )
        })
        .await;
        let error = read_error(&repo, "space", "main").await;
        assert!(
            matches!(
                error,
                DatabaseArtifactError::AtRestIntegrity { part: "manifest" }
            ),
            "older checkpoint: {error:?}"
        );

        // The current parts under another revision number.
        put_parts(&conn, "space", "main", &current).await;
        rewrite_row(&conn, "space", "main", |update| {
            use database_artifact::Column;
            update
                .col_expr(
                    Column::ContentHash,
                    Expr::value(current.content_hash.clone()),
                )
                .col_expr(
                    Column::CheckpointContentHash,
                    Expr::value(current.checkpoint_content_hash.clone()),
                )
                .col_expr(Column::SizeBytes, Expr::value(current.size_bytes))
                .col_expr(
                    Column::CheckpointSizeBytes,
                    Expr::value(current.checkpoint_size_bytes),
                )
                .col_expr(Column::Revision, Expr::value(7_i64))
        })
        .await;
        let error = read_error(&repo, "space", "main").await;
        assert!(
            matches!(
                error,
                DatabaseArtifactError::AtRestIntegrity { part: "manifest" }
            ),
            "another revision: {error:?}"
        );
        rewrite_row(&conn, "space", "main", |update| {
            update.col_expr(database_artifact::Column::Revision, Expr::value(3_i64))
        })
        .await;
        assert_eq!(hydrate(&repo, "space", "main").await, (second, None));
    }

    /// Rows written in mode `off`, and legacy rows from before encryption,
    /// carry nothing sealed and still read: legacy parts in `off` and
    /// `encrypt`, a legacy checkpoint under a sealed delta, and a sealed
    /// checkpoint under a delta written in `off`.
    #[tokio::test]
    async fn legacy_and_off_rows_still_read() {
        let conn = sqlite_conn().await;
        let (repo, source) = at_rest_repo(&conn, AtRestMode::Off);
        let checkpoint = database_bytes(SQLITE_HEADER, 70_000, 41);
        let wal = database_bytes(WAL_HEADER, 6_000, 42);
        repo.save(
            "sql",
            "space",
            "legacy",
            checkpoint.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        repo.save_delta(
            "sql",
            "space",
            "legacy",
            wal.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let both = (checkpoint.clone(), Some(wal.clone()));
        for (mode, encrypting) in [(AtRestMode::Off, false), (AtRestMode::Encrypt, true)] {
            source.set(mode, encrypting);
            assert_eq!(hydrate(&repo, "space", "legacy").await, both, "{mode:?}");
        }

        // A legacy checkpoint, then a delta sealed in `encrypt`.
        source.set(AtRestMode::Off, false);
        repo.save(
            "sql",
            "space",
            "mixed",
            checkpoint.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        source.set(AtRestMode::Encrypt, true);
        repo.save_delta(
            "sql",
            "space",
            "mixed",
            wal.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        assert_eq!(hydrate(&repo, "space", "mixed").await, both);
        source.set(AtRestMode::Off, false);
        assert_eq!(hydrate(&repo, "space", "mixed").await, both);

        // A sealed checkpoint, then a delta written in `off`.
        source.set(AtRestMode::Encrypt, true);
        repo.save(
            "sql",
            "space",
            "back",
            checkpoint.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        source.set(AtRestMode::Off, false);
        repo.save_delta(
            "sql",
            "space",
            "back",
            wal.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let row = stored_row(&conn, "space", "back").await.unwrap();
        assert_eq!((row.payload_encoding, row.delta_encoding), (Some(1), None));
        for (mode, encrypting) in [(AtRestMode::Off, false), (AtRestMode::Encrypt, true)] {
            source.set(mode, encrypting);
            assert_eq!(hydrate(&repo, "space", "back").await, both, "{mode:?}");
        }
    }

    /// A sealed part stores exactly `ciphertext_len(size)` bytes: bytes
    /// appended to it, or a part cut short, are integrity failures.
    #[tokio::test]
    async fn a_sealed_part_of_the_wrong_stored_length_fails_integrity() {
        let conn = sqlite_conn().await;
        let (repo, _source) = at_rest_repo(&conn, AtRestMode::Encrypt);
        let checkpoint = database_bytes(SQLITE_HEADER, BASE_TIMEOUT_PAYLOAD_BYTES + 1, 51);
        let wal = database_bytes(WAL_HEADER, 5_000, 52);
        repo.save(
            "sql",
            "space",
            "main",
            checkpoint.clone().into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        repo.save_delta(
            "sql",
            "space",
            "main",
            wal.clone().into(),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        let good = stored_row(&conn, "space", "main").await.unwrap();
        type Edit = fn(&mut database_artifact::Model);
        let edits: [(&str, &str, Edit); 3] = [
            ("bytes appended to the checkpoint", "checkpoint", |row| {
                row.payload.extend_from_slice(&[0x5a; 37])
            }),
            ("bytes appended to the wal", "wal", |row| {
                row.delta_payload.as_mut().unwrap().push(0)
            }),
            ("checkpoint cut short", "checkpoint", |row| {
                row.payload.pop();
            }),
        ];
        for (what, part, edit) in edits {
            let mut row = good.clone();
            edit(&mut row);
            put_parts(&conn, "space", "main", &row).await;
            let error = read_error(&repo, "space", "main").await;
            assert!(
                matches!(&error, DatabaseArtifactError::AtRestIntegrity { part: p } if *p == part),
                "{what}: {error:?}"
            );
            let error = open_row(row, Some(keys().as_ref())).await.unwrap_err();
            assert!(
                matches!(&error, DatabaseArtifactError::AtRestIntegrity { part: p } if *p == part),
                "{what}, whole row: {error:?}"
            );
        }
        put_parts(&conn, "space", "main", &good).await;
        assert_eq!(
            hydrate(&repo, "space", "main").await,
            (checkpoint, Some(wal))
        );
    }
}
