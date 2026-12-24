//! Verified, client-side-encrypted S3 archival and fail-closed deletion for Option B
//! read-audit retention.
//!
//! All read-audit records (owner self-reads and delegated reads) stay in PostgreSQL for
//! the configured hot retention window (at least 7 days). Closed older partitions and
//! bounded fallback batches are streamed through gzip -> `TCE1` AES-256-GCM into bounded
//! temporary files, uploaded via streaming `put_file` with `if_none_match("*")` and
//! SHA-256 checksums, verified via `HeadObject` (or streaming `GetObject` when HEAD omits
//! checksums), recorded in `read_audit_archive_manifest`, and only then detached/dropped
//! or row-deleted.
//!
//! S3 object keys, `.manifest.json` files, and `.index.json` partition indexes never
//! contain plaintext space IDs, DIDs, or resource URIs—only `ObjectNameKey`-derived
//! HMAC tags and slot `(space_tag, dek_id)` pairs so purging any referenced space
//! cryptographically shreds every single-space and multi-space bundle referencing it.

use super::retention_prune::{
    delete_archived_markers, DELETE_CHUNK_SIZE, INVOCATION_EXCLUSION_SQL,
};
use crate::at_rest::{
    archive_multi_space_tag, archive_part_tag, archive_unscoped_tag,
    derive_multi_space_archive_key, derive_unscoped_archive_key, space_tag, BlobIdentity, DataKey,
    DataKeyError, DataKeyProvider, DecryptReader, DekId, EncryptReader, EnvelopeError, Header,
    ObjectNameKey, HEADER_LEN,
};
use crate::hash::Hash;
use crate::models::{
    invocation, read_audit_archive_manifest, read_audit_archived_invocation, read_audit_event,
};
use crate::read_audit_partition::{
    detach_partition_concurrently, drop_detached_partition, is_valid_partition_name,
    list_detached_weekly_partitions, list_expired_closed_partitions, pg_quote_ident,
};
use crate::relationships::{invoked_abilities, parent_delegations};
use crate::space_purge_fence::{FenceError, SpacePurgeFence};
use crate::types::Resource;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::{read::GzDecoder, write::GzEncoder, Compression, GzBuilder};
use futures::io::AsyncReadExt as _;
use sea_orm::{
    sea_query::{Condition, Expr, OnConflict},
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use tempfile::NamedTempFile;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

const ARCHIVE_SCHEMA_VERSION: u32 = 2;
const MIN_ARCHIVE_PAGE_ROWS: u64 = 100;
const STREAM_BUF_LEN: usize = 64 * 1024;
const MAX_OPEN_SCOPE_WRITERS: usize = 32;

/// Default maximum archived records per S3 part bundle (`25_000`).
pub const DEFAULT_MAX_PART_ROWS: u64 = 25_000;
/// Default maximum uncompressed JSONL bytes per S3 part bundle (`32 MiB`).
pub const DEFAULT_MAX_PART_UNCOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;

/// The `invocation` row has no current listing in
/// `read_audit_archived_invocation`: it is not listed, or its listing names a
/// manifest that is no longer `verified` or `dropped` (or no longer exists).
/// The latter is archived again and its listing replaced, so it does not stay
/// behind both the archiver and the read-audit prune. The inner condition is
/// the prune's `ARCHIVED_INVOCATION_SQL` (`retention_prune.rs`).
const NOT_ARCHIVED_INVOCATION_SQL: &str = "\
    NOT EXISTS (SELECT 1 FROM read_audit_archived_invocation a \
                WHERE a.invocation_id = invocation.id \
                AND (a.archive_id IS NULL OR EXISTS (\
                    SELECT 1 FROM read_audit_archive_manifest m \
                    WHERE m.archive_id = a.archive_id \
                    AND m.status IN ('verified', 'dropped'))))";

/// Verified metadata returned by [`ReadAuditArchiveStore::verify_object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedObject {
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// Errors returned by an archive object store backend.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveStoreError {
    #[error("invalid archive object key: {0}")]
    InvalidKey(String),
    #[error("archive object conflict: {0}")]
    Conflict(String),
    #[error("archive object integrity mismatch for {key}: expected {expected}, got {actual}")]
    IntegrityMismatch {
        key: String,
        expected: String,
        actual: String,
    },
    #[error("archive object not found: {0}")]
    NotFound(String),
    #[error("archive store error: {0}")]
    Backend(String),
}

/// Errors returned by read-audit archival and fail-closed deletion.
#[derive(Debug, thiserror::Error)]
pub enum RetentionArchiveError {
    #[error(transparent)]
    Db(#[from] DbErr),
    #[error(transparent)]
    Store(#[from] ArchiveStoreError),
    #[error(transparent)]
    Serialize(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("archive key error: {0}")]
    Key(#[from] DataKeyError),
    #[error("archive envelope error: {0}")]
    Envelope(#[from] EnvelopeError),
    #[error("archive crypto error: {0}")]
    Crypto(String),
    #[error("invalid archive prefix: {0}")]
    InvalidPrefix(String),
    #[error("invalid partition name: {0}")]
    InvalidPartition(String),
    #[error("archive integrity check failed: {0}")]
    Integrity(String),
    #[error("invalid archive configuration: {0}")]
    InvalidConfig(String),
}

/// Object-storage contract for immutable, checksum-verified read-audit archives.
#[async_trait]
pub trait ReadAuditArchiveStore: Send + Sync {
    async fn put_object(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
        sha256_b64: &str,
        sha256_hex: &str,
    ) -> Result<(), ArchiveStoreError>;

    async fn put_file(
        &self,
        key: &str,
        path: &Path,
        content_type: &str,
        sha256_b64: &str,
        sha256_hex: &str,
        expected_bytes: u64,
    ) -> Result<(), ArchiveStoreError>;

    async fn verify_object(
        &self,
        key: &str,
        expected_bytes: u64,
        expected_sha256_hex: &str,
    ) -> Result<VerifiedObject, ArchiveStoreError>;

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, ArchiveStoreError>;
}

/// Validate and normalize a read-audit S3 key prefix (ensuring trailing `/`).
pub fn validate_archive_prefix(prefix: &str) -> Result<String, String> {
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.starts_with('/') {
        return Err("archive prefix must be 1..=256 characters and must not start with '/'".into());
    }
    let normalized = if trimmed.ends_with('/') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/")
    };
    let core = normalized.trim_end_matches('/');
    for segment in core.split('/') {
        if segment.is_empty()
            || segment.starts_with('.')
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err("archive prefix contains invalid path segments or characters".into());
        }
    }
    Ok(normalized)
}

/// Validate an archive object key prior to storage I/O.
pub fn validate_archive_key(key: &str) -> Result<(), ArchiveStoreError> {
    if key.is_empty() || key.len() > 1024 || key.starts_with('/') || key.ends_with('/') {
        return Err(ArchiveStoreError::InvalidKey(key.to_owned()));
    }
    for segment in key.split('/') {
        if segment.is_empty()
            || segment.starts_with('.')
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(ArchiveStoreError::InvalidKey(key.to_owned()));
        }
    }
    Ok(())
}

/// Normalized capability entry stored inside an archived read-audit record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ArchivedAbility {
    pub resource: String,
    pub ability: String,
}

/// Single read-audit record serialized as one JSON line inside an encrypted part bundle.
/// Preserves `serialization` as stored (encrypted v2 rows stay encrypted inside TCE1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedReadAuditRow {
    pub source_table: String,
    pub id_hex: String,
    pub invoker: String,
    pub issued_at_rfc3339: String,
    pub issued_at_unix_ns: i128,
    pub abilities: Vec<ArchivedAbility>,
    pub serialization_b64: String,
    pub serialization_format: i16,
    pub row_binding_table: String,
}

/// Scope classification for a part bundle's `TCE1` encryption key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveKeyScope {
    SingleSpace,
    MultiSpace,
    Unscoped,
}

/// Opaque space key reference inside a `.manifest.json` sidecar (never contains plaintext space IDs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveKeySlot {
    pub space_tag: String,
    pub dek_id: u32,
}

/// Sidecar manifest describing one encrypted `.jsonl.gz.tce1` part bundle.
/// Contains zero plaintext space IDs, DIDs, or resource URIs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadAuditArchiveManifest {
    pub schema_version: u32,
    pub archive_id: String,
    pub source_kind: String,
    pub partition_name: Option<String>,
    pub scope_kind: ArchiveKeyScope,
    pub scope_tag: String,
    pub part_index: u32,
    pub key_slots: Vec<ArchiveKeySlot>,
    pub window_start_rfc3339: String,
    pub window_end_rfc3339: String,
    pub row_count: u64,
    pub uncompressed_bytes: u64,
    pub gzip_bytes: u64,
    pub encrypted_bytes: u64,
    pub content_sha256: String,
    pub gzip_sha256: String,
    pub encrypted_sha256: String,
    pub row_id_digest: String,
    pub object_key: String,
    pub manifest_key: String,
}

/// Summary of one uploaded part inside a partition-level `.index.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionIndexPart {
    pub scope_kind: ArchiveKeyScope,
    pub scope_tag: String,
    pub part_index: u32,
    pub row_count: u64,
    pub compressed_bytes: u64,
    pub compressed_sha256: String,
    pub row_id_digest: String,
    pub object_key: String,
    pub manifest_key: String,
}

/// Partition-level index written after all scope parts for a closed PG weekly partition
/// have been uploaded and verified. Uses only opaque `scope_tag` identifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadAuditPartitionIndex {
    pub schema_version: u32,
    pub partition_name: String,
    pub window_start_rfc3339: String,
    pub window_end_rfc3339: String,
    pub total_row_count: u64,
    pub rows_archived: u64,
    pub rows_skipped_purged: u64,
    pub partition_row_id_digest: String,
    pub parts: Vec<PartitionIndexPart>,
    pub index_key: String,
}

/// Options for [`archive_and_drop_expired_pg_partitions`].
#[derive(Clone, Debug)]
pub struct PartitionArchiveOptions {
    pub older_than: OffsetDateTime,
    pub prefix: String,
    pub max_partitions_per_sweep: u32,
    pub drop_after_verify: bool,
    pub page_rows: u64,
    pub max_part_rows: u64,
    pub max_part_uncompressed_bytes: u64,
}

impl Default for PartitionArchiveOptions {
    fn default() -> Self {
        Self {
            older_than: OffsetDateTime::now_utc(),
            prefix: "read-audit/v1/".to_owned(),
            max_partitions_per_sweep: 4,
            drop_after_verify: false,
            page_rows: 1000,
            max_part_rows: DEFAULT_MAX_PART_ROWS,
            max_part_uncompressed_bytes: DEFAULT_MAX_PART_UNCOMPRESSED_BYTES,
        }
    }
}

/// Summary returned by [`archive_and_drop_expired_pg_partitions`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartitionArchiveReport {
    pub partitions_archived: u64,
    pub partitions_dropped: u64,
    pub rows_archived: u64,
    pub rows_skipped_purged: u64,
    pub compressed_bytes_archived: u64,
}

/// Options for batch archival/pruning functions.
#[derive(Clone, Debug)]
pub struct BatchArchiveOptions {
    pub older_than: OffsetDateTime,
    pub prefix: String,
    pub batch_rows: u64,
    pub max_batches_per_sweep: u32,
    pub drop_after_verify: bool,
    pub max_part_rows: u64,
    pub max_part_uncompressed_bytes: u64,
}

impl Default for BatchArchiveOptions {
    fn default() -> Self {
        Self {
            older_than: OffsetDateTime::now_utc(),
            prefix: "read-audit/v1/".to_owned(),
            batch_rows: 2000,
            max_batches_per_sweep: 10,
            drop_after_verify: false,
            max_part_rows: DEFAULT_MAX_PART_ROWS,
            max_part_uncompressed_bytes: DEFAULT_MAX_PART_UNCOMPRESSED_BYTES,
        }
    }
}

/// Summary returned by batch archive/prune operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchArchiveReport {
    pub batches_archived: u64,
    pub rows_archived: u64,
    pub rows_skipped_purged: u64,
    pub rows_deleted: u64,
    pub compressed_bytes_archived: u64,
}

struct SyncAsyncRead<R>(R);

impl<R: Read + Unpin> futures::io::AsyncRead for SyncAsyncRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(self.0.read(buf))
    }
}

fn sha256_hex_and_b64(bytes: &[u8]) -> (String, String) {
    let digest = Sha256::digest(bytes);
    (hex::encode(digest), STANDARD.encode(digest))
}

fn hash_file_streaming(file: &mut File) -> Result<(u64, String, String), std::io::Error> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; STREAM_BUF_LEN];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    file.seek(SeekFrom::Start(0))?;
    let digest = hasher.finalize();
    Ok((total, hex::encode(digest), STANDARD.encode(digest)))
}

fn format_utc_rfc3339(ts: OffsetDateTime) -> Result<String, RetentionArchiveError> {
    ts.to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|error| RetentionArchiveError::Integrity(format!("format timestamp: {error}")))
}

/// Compute a deterministic SHA-256 digest over ordered `(issued_at_unix_ns, id_hex)` pairs.
pub fn compute_row_id_digest<'a>(rows: impl IntoIterator<Item = (i128, &'a str)>) -> String {
    let mut hasher = Sha256::new();
    for (issued_ns, id_hex) in rows {
        hasher.update(format!("{issued_ns}:{id_hex}\n").as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn parse_abilities_json(
    value: serde_json::Value,
) -> Result<Vec<ArchivedAbility>, RetentionArchiveError> {
    let mut abilities: Vec<ArchivedAbility> = match value {
        serde_json::Value::Array(_) => serde_json::from_value(value)?,
        serde_json::Value::String(raw) => serde_json::from_str(&raw)?,
        _ => Vec::new(),
    };
    abilities.sort();
    Ok(abilities)
}

fn extract_spaces_from_abilities(abilities: &[ArchivedAbility]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for ability in abilities {
        if let Ok(resource) = ability.resource.parse::<Resource>() {
            if let Some(space) = resource.space() {
                set.insert(space.to_string());
            }
        }
    }
    set.into_iter().collect()
}

#[derive(Clone)]
struct PreparedScope {
    scope_kind: ArchiveKeyScope,
    scope_tag: String,
    key_slots: Vec<ArchiveKeySlot>,
    dek: DataKey,
}

enum ScopeResolution {
    Purged,
    Sealed(PreparedScope),
}

async fn check_fence_for_spaces<C: ConnectionTrait>(
    conn: &C,
    purge_fence: Option<&SpacePurgeFence>,
    spaces: &[String],
) -> Result<bool, RetentionArchiveError> {
    let Some(fence) = purge_fence else {
        return Ok(false);
    };
    for space in spaces {
        if let Ok(space_id) = space.parse::<tinycloud_auth::resource::SpaceId>() {
            match fence.check(conn, &space_id).await {
                Ok(()) => {}
                Err(FenceError::Deleted) => return Ok(true),
                Err(FenceError::Unavailable) => {
                    return Err(RetentionArchiveError::Crypto(
                        "space purge fence unavailable".into(),
                    ))
                }
                Err(FenceError::Database(e)) => return Err(RetentionArchiveError::Db(e)),
            }
        }
    }
    Ok(false)
}

async fn resolve_scope_encryption<C: ConnectionTrait>(
    conn: &C,
    spaces: &[String],
    provider: &dyn DataKeyProvider,
    nk: &ObjectNameKey,
    purge_fence: Option<&SpacePurgeFence>,
) -> Result<ScopeResolution, RetentionArchiveError> {
    if spaces.is_empty() {
        return Ok(ScopeResolution::Sealed(PreparedScope {
            scope_kind: ArchiveKeyScope::Unscoped,
            scope_tag: archive_unscoped_tag(nk),
            key_slots: Vec::new(),
            dek: derive_unscoped_archive_key(nk),
        }));
    }

    if check_fence_for_spaces(conn, purge_fence, spaces).await? {
        return Ok(ScopeResolution::Purged);
    }

    if spaces.len() == 1 {
        let space = &spaces[0];
        let dek = match provider.current_key(space).await {
            Ok(dek) => dek,
            Err(DataKeyError::SpacePurged) => return Ok(ScopeResolution::Purged),
            Err(e) => return Err(RetentionArchiveError::Key(e)),
        };
        let tag = space_tag(nk, space);
        let key_slots = vec![ArchiveKeySlot {
            space_tag: tag.clone(),
            dek_id: dek.id().get(),
        }];
        return Ok(ScopeResolution::Sealed(PreparedScope {
            scope_kind: ArchiveKeyScope::SingleSpace,
            scope_tag: tag,
            key_slots,
            dek,
        }));
    }

    let mut tagged: Vec<(String, &str)> = spaces
        .iter()
        .map(|s| (space_tag(nk, s), s.as_str()))
        .collect();
    tagged.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

    let mut keys: Vec<(String, DataKey)> = Vec::with_capacity(tagged.len());
    for (tag, space) in &tagged {
        let dek = match provider.current_key(space).await {
            Ok(dek) => dek,
            Err(DataKeyError::SpacePurged) => return Ok(ScopeResolution::Purged),
            Err(e) => return Err(RetentionArchiveError::Key(e)),
        };
        keys.push((tag.clone(), dek));
    }

    let slot_refs: Vec<(&str, &DataKey)> =
        keys.iter().map(|(tag, dk)| (tag.as_str(), dk)).collect();
    let derived_dek = derive_multi_space_archive_key(&slot_refs);
    let tag_strs: Vec<&str> = keys.iter().map(|(tag, _)| tag.as_str()).collect();
    let multi_tag = archive_multi_space_tag(nk, &tag_strs);
    let key_slots = keys
        .iter()
        .map(|(tag, dk)| ArchiveKeySlot {
            space_tag: tag.clone(),
            dek_id: dk.id().get(),
        })
        .collect();

    Ok(ScopeResolution::Sealed(PreparedScope {
        scope_kind: ArchiveKeyScope::MultiSpace,
        scope_tag: multi_tag,
        key_slots,
        dek: derived_dek,
    }))
}

struct PartStreamWriter {
    scope: PreparedScope,
    part_index: u32,
    gz_temp: NamedTempFile,
    gz_encoder: GzEncoder<BufWriter<File>>,
    row_count: u64,
    uncompressed_bytes: u64,
    content_hasher: Sha256,
    id_hasher: Sha256,
    line_buf: Vec<u8>,
    window_start: Option<OffsetDateTime>,
    window_end: Option<OffsetDateTime>,
    /// `(id, issued_at)` of the rows written, for the legacy archive ledger
    /// (filled by [`upload_scoped_batch`] only).
    row_keys: Vec<(Hash, OffsetDateTime)>,
}

impl PartStreamWriter {
    fn new(scope: PreparedScope, part_index: u32) -> Result<Self, RetentionArchiveError> {
        let gz_temp = NamedTempFile::new()?;
        let writer_handle = gz_temp.reopen()?;
        let gz_encoder = GzBuilder::new()
            .mtime(0)
            .write(BufWriter::new(writer_handle), Compression::default());
        Ok(Self {
            scope,
            part_index,
            gz_temp,
            gz_encoder,
            row_count: 0,
            uncompressed_bytes: 0,
            content_hasher: Sha256::new(),
            id_hasher: Sha256::new(),
            line_buf: Vec::with_capacity(1024),
            window_start: None,
            window_end: None,
            row_keys: Vec::new(),
        })
    }

    fn write_row(
        &mut self,
        row: &ArchivedReadAuditRow,
        row_ts: OffsetDateTime,
    ) -> Result<(), RetentionArchiveError> {
        self.line_buf.clear();
        serde_json::to_writer(&mut self.line_buf, row)?;
        self.line_buf.push(b'\n');

        self.content_hasher.update(&self.line_buf);
        self.uncompressed_bytes += self.line_buf.len() as u64;
        self.gz_encoder.write_all(&self.line_buf)?;

        let id_entry = format!("{}:{}\n", row.issued_at_unix_ns, row.id_hex);
        self.id_hasher.update(id_entry.as_bytes());
        self.row_count += 1;

        let utc_ts = row_ts.to_offset(UtcOffset::UTC);
        match self.window_start {
            None => self.window_start = Some(utc_ts),
            Some(prev) if utc_ts < prev => self.window_start = Some(utc_ts),
            _ => {}
        }
        match self.window_end {
            None => self.window_end = Some(utc_ts),
            Some(prev) if utc_ts > prev => self.window_end = Some(utc_ts),
            _ => {}
        }
        Ok(())
    }

    async fn finish_and_upload<C: ConnectionTrait>(
        self,
        conn: &C,
        store: &dyn ReadAuditArchiveStore,
        nk: &ObjectNameKey,
        target: PartUploadTarget<'_>,
    ) -> Result<UploadedPartResult, RetentionArchiveError> {
        let mut inner = self.gz_encoder.finish()?;
        inner.flush()?;
        drop(inner);

        let mut gz_file = self.gz_temp.reopen()?;
        let (gzip_bytes, gzip_sha256, _) =
            tokio::task::spawn_blocking(move || hash_file_streaming(&mut gz_file))
                .await
                .map_err(|e| RetentionArchiveError::Crypto(format!("hash task failed: {e}")))??;

        let content_sha256 = hex::encode(self.content_hasher.finalize());
        let row_id_digest = hex::encode(self.id_hasher.finalize());
        let part_tag = archive_part_tag(nk, &self.scope.scope_tag, self.part_index, &gzip_sha256);

        let (window_start, window_end) = match target.fixed_window {
            Some((s, e)) => (s.to_offset(UtcOffset::UTC), e.to_offset(UtcOffset::UTC)),
            None => (
                self.window_start.expect("part must have >= 1 row"),
                self.window_end.expect("part must have >= 1 row"),
            ),
        };

        let expected_part_segment = format!(
            "/{}/part-{:04}-{part_tag}-",
            self.scope.scope_tag, self.part_index
        );
        if let Some(partition) = target.partition_name {
            if !is_valid_partition_name(partition) {
                return Err(RetentionArchiveError::InvalidPartition(
                    partition.to_owned(),
                ));
            }
        }

        // If an active `'verified'` manifest already exists for this exact content + scope + part,
        // verify it via HeadObject and reuse it without re-encrypting under a fresh TCE1 salt.
        let candidates = read_audit_archive_manifest::Entity::find()
            .filter(read_audit_archive_manifest::Column::Status.eq("verified"))
            .filter(read_audit_archive_manifest::Column::SourceKind.eq(target.source_kind))
            .filter(read_audit_archive_manifest::Column::RowCount.eq(self.row_count as i64))
            .filter(read_audit_archive_manifest::Column::RowIdDigest.eq(&row_id_digest))
            .filter(read_audit_archive_manifest::Column::ContentSha256.eq(&content_sha256))
            .all(conn)
            .await?;
        for existing in candidates {
            if existing.partition_name.as_deref() != target.partition_name
                || !existing.object_key.contains(&expected_part_segment)
            {
                continue;
            }
            let verified_bytes = u64::try_from(existing.compressed_bytes).map_err(|_| {
                RetentionArchiveError::Integrity("negative stored compressed_bytes".into())
            })?;
            let verified_obj = store
                .verify_object(
                    &existing.object_key,
                    verified_bytes,
                    &existing.compressed_sha256,
                )
                .await?;
            if verified_obj.size_bytes == verified_bytes
                && verified_obj.sha256_hex == existing.compressed_sha256
            {
                return Ok(UploadedPartResult {
                    archive_id: existing.archive_id,
                    index_part: PartitionIndexPart {
                        scope_kind: self.scope.scope_kind,
                        scope_tag: self.scope.scope_tag,
                        part_index: self.part_index,
                        row_count: self.row_count,
                        compressed_bytes: verified_bytes,
                        compressed_sha256: existing.compressed_sha256,
                        row_id_digest,
                        object_key: existing.object_key,
                        manifest_key: existing.manifest_key,
                    },
                    row_count: self.row_count,
                    encrypted_bytes: verified_bytes,
                });
            }
        }

        // Stream `.jsonl.gz` -> `EncryptReader` -> second `NamedTempFile` (`.tce1`) in 64 KiB chunks.
        let mut gz_for_enc = self.gz_temp.reopen()?;
        gz_for_enc.seek(SeekFrom::Start(0))?;
        let tce_temp = NamedTempFile::new()?;
        let tce_path = tce_temp.path().to_owned();
        let tce_writer = tce_temp.reopen()?;

        let dek = self.scope.dek.clone();
        let scope_tag_owned = self.scope.scope_tag.clone();
        let part_tag_owned = part_tag.clone();
        let part_idx = self.part_index;
        let gzip_sha_owned = gzip_sha256.clone();

        let (encrypted_bytes, encrypted_sha256, encrypted_sha256_b64) =
            tokio::task::spawn_blocking(
                move || -> Result<(u64, String, String), RetentionArchiveError> {
                    let blob_id = BlobIdentity::ReadAuditArchive {
                        scope_tag: &scope_tag_owned,
                        part_tag: &part_tag_owned,
                        part_index: part_idx,
                        gzip_sha256: &gzip_sha_owned,
                    };
                    let mut reader = EncryptReader::new(
                        &dek,
                        &blob_id,
                        gzip_bytes,
                        SyncAsyncRead(std::io::BufReader::with_capacity(
                            STREAM_BUF_LEN,
                            gz_for_enc,
                        )),
                    )?;
                    let mut writer = BufWriter::with_capacity(STREAM_BUF_LEN, tce_writer);
                    let mut hasher = Sha256::new();
                    let mut total = 0u64;
                    let mut buf = vec![0u8; STREAM_BUF_LEN];
                    loop {
                        let n =
                            futures::executor::block_on(reader.read(&mut buf)).map_err(|e| {
                                RetentionArchiveError::Crypto(format!("tce1 encrypt stream: {e}"))
                            })?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        writer.write_all(&buf[..n])?;
                        total += n as u64;
                    }
                    writer.flush()?;
                    let digest = hasher.finalize();
                    Ok((total, hex::encode(digest), STANDARD.encode(digest)))
                },
            )
            .await
            .map_err(|e| RetentionArchiveError::Crypto(format!("encrypt task failed: {e}")))??;

        let enc_short = &encrypted_sha256[..16];
        let (archive_id, object_key, manifest_key) = match target.partition_name {
            Some(partition) => (
                format!(
                    "{}:{partition}:{}:p{}:{part_tag}:{enc_short}",
                    target.source_kind, self.scope.scope_tag, self.part_index
                ),
                format!(
                    "{}partitions/{partition}/{}/part-{:04}-{part_tag}-{enc_short}.jsonl.gz.tce1",
                    target.prefix, self.scope.scope_tag, self.part_index
                ),
                format!(
                    "{}partitions/{partition}/{}/part-{:04}-{part_tag}-{enc_short}.manifest.json",
                    target.prefix, self.scope.scope_tag, self.part_index
                ),
            ),
            None => {
                let start_tag = window_start.unix_timestamp();
                let end_tag = window_end.unix_timestamp();
                let subdir = if target.source_kind == "legacy_invocation_batch" {
                    "legacy-invocations"
                } else {
                    "read-audit-batches"
                };
                (
                    format!(
                        "{}:{start_tag}:{end_tag}:{}:p{}:{part_tag}:{enc_short}",
                        target.source_kind, self.scope.scope_tag, self.part_index
                    ),
                    format!(
                        "{}{subdir}/{start_tag}-{end_tag}/{}/part-{:04}-{part_tag}-{enc_short}.jsonl.gz.tce1",
                        target.prefix, self.scope.scope_tag, self.part_index
                    ),
                    format!(
                        "{}{subdir}/{start_tag}-{end_tag}/{}/part-{:04}-{part_tag}-{enc_short}.manifest.json",
                        target.prefix, self.scope.scope_tag, self.part_index
                    ),
                )
            }
        };

        validate_archive_key(&object_key)?;
        validate_archive_key(&manifest_key)?;

        let manifest = ReadAuditArchiveManifest {
            schema_version: ARCHIVE_SCHEMA_VERSION,
            archive_id: archive_id.clone(),
            source_kind: target.source_kind.to_owned(),
            partition_name: target.partition_name.map(str::to_owned),
            scope_kind: self.scope.scope_kind.clone(),
            scope_tag: self.scope.scope_tag.clone(),
            part_index: self.part_index,
            key_slots: self.scope.key_slots.clone(),
            window_start_rfc3339: format_utc_rfc3339(window_start)?,
            window_end_rfc3339: format_utc_rfc3339(window_end)?,
            row_count: self.row_count,
            uncompressed_bytes: self.uncompressed_bytes,
            gzip_bytes,
            encrypted_bytes,
            content_sha256: content_sha256.clone(),
            gzip_sha256,
            encrypted_sha256: encrypted_sha256.clone(),
            row_id_digest: row_id_digest.clone(),
            object_key: object_key.clone(),
            manifest_key: manifest_key.clone(),
        };

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let (manifest_sha_hex, manifest_sha_b64) = sha256_hex_and_b64(&manifest_bytes);

        store
            .put_file(
                &object_key,
                &tce_path,
                "application/octet-stream",
                &encrypted_sha256_b64,
                &encrypted_sha256,
                encrypted_bytes,
            )
            .await?;

        drop(tce_temp);
        drop(self.gz_temp);

        store
            .put_object(
                &manifest_key,
                &manifest_bytes,
                "application/json",
                &manifest_sha_b64,
                &manifest_sha_hex,
            )
            .await?;

        let verified_obj = store
            .verify_object(&object_key, encrypted_bytes, &encrypted_sha256)
            .await?;
        if verified_obj.size_bytes != encrypted_bytes || verified_obj.sha256_hex != encrypted_sha256
        {
            return Err(RetentionArchiveError::Integrity(
                "archive object verification returned unexpected size or digest".into(),
            ));
        }

        let readback = store.get_object(&manifest_key).await?;
        let (readback_sha, _) = sha256_hex_and_b64(&readback);
        if readback.len() != manifest_bytes.len() || readback_sha != manifest_sha_hex {
            return Err(RetentionArchiveError::Integrity(
                "manifest readback digest mismatch".into(),
            ));
        }
        let parsed_manifest: ReadAuditArchiveManifest = serde_json::from_slice(&readback)?;
        if parsed_manifest != manifest {
            return Err(RetentionArchiveError::Integrity(
                "manifest readback content mismatch".into(),
            ));
        }

        let insert =
            read_audit_archive_manifest::Entity::insert(read_audit_archive_manifest::ActiveModel {
                archive_id: Set(archive_id.clone()),
                source_kind: Set(target.source_kind.to_owned()),
                partition_name: Set(target.partition_name.map(str::to_owned)),
                window_start: Set(window_start),
                window_end: Set(window_end),
                row_count: Set(self.row_count as i64),
                uncompressed_bytes: Set(self.uncompressed_bytes as i64),
                compressed_bytes: Set(encrypted_bytes as i64),
                content_sha256: Set(content_sha256),
                compressed_sha256: Set(encrypted_sha256.clone()),
                row_id_digest: Set(row_id_digest.clone()),
                object_key: Set(object_key.clone()),
                manifest_key: Set(manifest_key.clone()),
                status: Set("verified".to_owned()),
                archived_at: Set(OffsetDateTime::now_utc().to_offset(UtcOffset::UTC)),
                dropped_at: Set(None),
            })
            .on_conflict(
                OnConflict::column(read_audit_archive_manifest::Column::ArchiveId)
                    .do_nothing()
                    .to_owned(),
            );
        match insert.exec(conn).await {
            Ok(_) | Err(DbErr::RecordNotInserted) => {}
            Err(error) => return Err(error.into()),
        }

        Ok(UploadedPartResult {
            archive_id,
            index_part: PartitionIndexPart {
                scope_kind: manifest.scope_kind,
                scope_tag: manifest.scope_tag,
                part_index: self.part_index,
                row_count: self.row_count,
                compressed_bytes: encrypted_bytes,
                compressed_sha256: encrypted_sha256,
                row_id_digest,
                object_key,
                manifest_key,
            },
            row_count: self.row_count,
            encrypted_bytes,
        })
    }
}

#[derive(Clone, Copy)]
struct PartUploadTarget<'a> {
    source_kind: &'a str,
    partition_name: Option<&'a str>,
    prefix: &'a str,
    fixed_window: Option<(OffsetDateTime, OffsetDateTime)>,
}

struct UploadedPartResult {
    archive_id: String,
    index_part: PartitionIndexPart,
    row_count: u64,
    encrypted_bytes: u64,
}

async fn mark_manifests_dropped_by_ids<C: ConnectionTrait>(
    conn: &C,
    archive_ids: &[String],
    dropped_at: OffsetDateTime,
) -> Result<(), DbErr> {
    if archive_ids.is_empty() {
        return Ok(());
    }
    let dropped_utc = Some(dropped_at.to_offset(UtcOffset::UTC));
    for chunk in archive_ids.chunks(DELETE_CHUNK_SIZE) {
        read_audit_archive_manifest::Entity::update_many()
            .col_expr(
                read_audit_archive_manifest::Column::Status,
                Expr::value("dropped"),
            )
            .col_expr(
                read_audit_archive_manifest::Column::DroppedAt,
                Expr::value(dropped_utc),
            )
            .filter(read_audit_archive_manifest::Column::ArchiveId.is_in(chunk.iter().cloned()))
            .exec(conn)
            .await?;
    }
    Ok(())
}

async fn mark_partition_manifests_dropped<C: ConnectionTrait>(
    conn: &C,
    partition_name: &str,
    dropped_at: OffsetDateTime,
) -> Result<(), DbErr> {
    read_audit_archive_manifest::Entity::update_many()
        .col_expr(
            read_audit_archive_manifest::Column::Status,
            Expr::value("dropped"),
        )
        .col_expr(
            read_audit_archive_manifest::Column::DroppedAt,
            Expr::value(Some(dropped_at.to_offset(UtcOffset::UTC))),
        )
        .filter(read_audit_archive_manifest::Column::SourceKind.eq("pg_partition"))
        .filter(read_audit_archive_manifest::Column::PartitionName.eq(partition_name))
        .filter(read_audit_archive_manifest::Column::Status.eq("verified"))
        .exec(conn)
        .await?;
    Ok(())
}

pub use crate::read_audit::{decrypt_read_audit_serialization, ReadAuditSerializationError};

/// Decrypt and verify an encrypted `.jsonl.gz.tce1` archive part bundle against its manifest
/// and the caller's known live space identifiers.
///
/// Missing or purged spaces fail with [`DataKeyError::SpacePurged`] (or [`DataKeyError::UnknownKey`]).
/// Each returned row preserves `serialization_b64` and `serialization_format` verbatim so
/// already-archived uncompressed rows stay byte-compatible; call
/// [`decrypt_read_audit_serialization`] to decrypt and transparently unwrap `TCGZ\x01`-prefixed
/// pre-encryption-compressed `read_audit_event` payloads.
pub async fn open_and_verify_part_bundle(
    encrypted_bytes: &[u8],
    manifest: &ReadAuditArchiveManifest,
    provider: &dyn DataKeyProvider,
    known_spaces: &[&str],
) -> Result<Vec<ArchivedReadAuditRow>, RetentionArchiveError> {
    if encrypted_bytes.len() as u64 != manifest.encrypted_bytes {
        return Err(RetentionArchiveError::Integrity(format!(
            "encrypted size mismatch: expected {}, got {}",
            manifest.encrypted_bytes,
            encrypted_bytes.len()
        )));
    }
    let (actual_enc_sha, _) = sha256_hex_and_b64(encrypted_bytes);
    if actual_enc_sha != manifest.encrypted_sha256 {
        return Err(RetentionArchiveError::Integrity(format!(
            "encrypted sha256 mismatch: expected {}, got {actual_enc_sha}",
            manifest.encrypted_sha256
        )));
    }

    let nk = provider.object_name_key()?;
    let tag_to_space: HashMap<String, &str> = known_spaces
        .iter()
        .map(|s| (space_tag(&nk, s), *s))
        .collect();

    let dek = match manifest.scope_kind {
        ArchiveKeyScope::SingleSpace => {
            if manifest.key_slots.len() != 1 {
                return Err(RetentionArchiveError::Integrity(
                    "single-space manifest must carry exactly 1 key slot".into(),
                ));
            }
            let slot = &manifest.key_slots[0];
            if slot.space_tag != manifest.scope_tag {
                return Err(RetentionArchiveError::Integrity(
                    "single-space manifest scope_tag mismatches key slot".into(),
                ));
            }
            let space = tag_to_space
                .get(&slot.space_tag)
                .ok_or(DataKeyError::SpacePurged)?;
            provider.key(space, DekId::new(slot.dek_id)).await?
        }
        ArchiveKeyScope::MultiSpace => {
            if manifest.key_slots.len() < 2 {
                return Err(RetentionArchiveError::Integrity(
                    "multi-space manifest must carry >= 2 key slots".into(),
                ));
            }
            let mut slot_keys = Vec::with_capacity(manifest.key_slots.len());
            for slot in &manifest.key_slots {
                let space = tag_to_space
                    .get(&slot.space_tag)
                    .ok_or(DataKeyError::SpacePurged)?;
                let dk = provider.key(space, DekId::new(slot.dek_id)).await?;
                slot_keys.push((slot.space_tag.as_str(), dk));
            }
            let tag_strs: Vec<&str> = slot_keys.iter().map(|(t, _)| *t).collect();
            if archive_multi_space_tag(&nk, &tag_strs) != manifest.scope_tag {
                return Err(RetentionArchiveError::Integrity(
                    "multi-space scope_tag mismatch".into(),
                ));
            }
            let refs: Vec<(&str, &DataKey)> = slot_keys.iter().map(|(t, dk)| (*t, dk)).collect();
            derive_multi_space_archive_key(&refs)
        }
        ArchiveKeyScope::Unscoped => {
            if !manifest.key_slots.is_empty() || manifest.scope_tag != archive_unscoped_tag(&nk) {
                return Err(RetentionArchiveError::Integrity(
                    "unscoped manifest scope mismatch".into(),
                ));
            }
            derive_unscoped_archive_key(&nk)
        }
    };

    let expected_part_tag = archive_part_tag(
        &nk,
        &manifest.scope_tag,
        manifest.part_index,
        &manifest.gzip_sha256,
    );
    let expected_fragment = format!(
        "/{}/part-{:04}-{expected_part_tag}-",
        manifest.scope_tag, manifest.part_index
    );
    if !manifest.object_key.contains(&expected_fragment) {
        return Err(RetentionArchiveError::Integrity(
            "manifest object_key mismatches authenticated scope/part tag".into(),
        ));
    }

    let blob_id = BlobIdentity::ReadAuditArchive {
        scope_tag: &manifest.scope_tag,
        part_tag: &expected_part_tag,
        part_index: manifest.part_index,
        gzip_sha256: &manifest.gzip_sha256,
    };

    let header = Header::parse(encrypted_bytes)?;
    if header.dek_id() != dek.id() {
        return Err(RetentionArchiveError::Envelope(EnvelopeError::KeyMismatch));
    }
    let body_slice = encrypted_bytes
        .get(HEADER_LEN..)
        .ok_or_else(|| RetentionArchiveError::Integrity("truncated TCE1 header".into()))?;
    if encrypted_bytes.len() as u64 != header.ciphertext_len() {
        return Err(RetentionArchiveError::Envelope(EnvelopeError::Integrity));
    }
    let mut dec_reader = DecryptReader::new(
        &dek,
        &blob_id,
        &header,
        futures::io::Cursor::new(body_slice),
    )?;
    let mut gz_bytes = Vec::with_capacity(manifest.gzip_bytes as usize);
    let mut chunk = [0u8; STREAM_BUF_LEN];
    loop {
        let n = dec_reader
            .read(&mut chunk)
            .await
            .map_err(|e| RetentionArchiveError::Crypto(format!("tce1 decrypt stream: {e}")))?;
        if n == 0 {
            break;
        }
        gz_bytes.extend_from_slice(&chunk[..n]);
    }

    if gz_bytes.len() as u64 != manifest.gzip_bytes {
        return Err(RetentionArchiveError::Integrity(format!(
            "gzip size mismatch: expected {}, got {}",
            manifest.gzip_bytes,
            gz_bytes.len()
        )));
    }
    let (actual_gzip_sha, _) = sha256_hex_and_b64(&gz_bytes);
    if actual_gzip_sha != manifest.gzip_sha256 {
        return Err(RetentionArchiveError::Integrity(format!(
            "gzip sha256 mismatch: expected {}, got {actual_gzip_sha}",
            manifest.gzip_sha256
        )));
    }

    let mut decoder = GzDecoder::new(gz_bytes.as_slice());
    let mut decompressed = Vec::with_capacity(manifest.uncompressed_bytes as usize);
    decoder.read_to_end(&mut decompressed)?;

    if decompressed.len() as u64 != manifest.uncompressed_bytes {
        return Err(RetentionArchiveError::Integrity(format!(
            "uncompressed size mismatch: expected {}, got {}",
            manifest.uncompressed_bytes,
            decompressed.len()
        )));
    }
    let (actual_content_sha, _) = sha256_hex_and_b64(&decompressed);
    if actual_content_sha != manifest.content_sha256 {
        return Err(RetentionArchiveError::Integrity(format!(
            "content sha256 mismatch: expected {}, got {actual_content_sha}",
            manifest.content_sha256
        )));
    }

    let mut rows = Vec::with_capacity(manifest.row_count as usize);
    for line in decompressed.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        rows.push(serde_json::from_slice::<ArchivedReadAuditRow>(line)?);
    }
    if rows.len() as u64 != manifest.row_count {
        return Err(RetentionArchiveError::Integrity(format!(
            "row count mismatch: expected {}, got {}",
            manifest.row_count,
            rows.len()
        )));
    }
    let actual_digest = compute_row_id_digest(
        rows.iter()
            .map(|r| (r.issued_at_unix_ns, r.id_hex.as_str())),
    );
    if actual_digest != manifest.row_id_digest {
        return Err(RetentionArchiveError::Integrity(format!(
            "row_id_digest mismatch: expected {}, got {actual_digest}",
            manifest.row_id_digest
        )));
    }
    Ok(rows)
}

async fn compute_pg_partition_count_and_digest<C: ConnectionTrait>(
    conn: &C,
    partition_name: &str,
    page_rows: u64,
) -> Result<(u64, String), RetentionArchiveError> {
    if !is_valid_partition_name(partition_name) {
        return Err(RetentionArchiveError::InvalidPartition(
            partition_name.to_owned(),
        ));
    }
    let quoted = pg_quote_ident(partition_name);
    let page_limit = page_rows.max(MIN_ARCHIVE_PAGE_ROWS) as i64;
    let mut cursor: Option<(OffsetDateTime, Hash)> = None;
    let mut count = 0u64;
    let mut hasher = Sha256::new();

    loop {
        let statement = match cursor {
            None => Statement::from_sql_and_values(
                DbBackend::Postgres,
                format!(
                    "SELECT issued_at, id FROM {quoted} \
                     ORDER BY issued_at ASC, id ASC LIMIT $1"
                ),
                [page_limit.into()],
            ),
            Some((last_ts, last_id)) => Statement::from_sql_and_values(
                DbBackend::Postgres,
                format!(
                    "SELECT issued_at, id FROM {quoted} \
                     WHERE (issued_at, id) > ($1, $2) \
                     ORDER BY issued_at ASC, id ASC LIMIT $3"
                ),
                [last_ts.into(), last_id.into(), page_limit.into()],
            ),
        };
        let batch = conn.query_all(statement).await?;
        let fetched = batch.len() as i64;
        if batch.is_empty() {
            break;
        }
        for row in batch {
            let issued_at: OffsetDateTime = row.try_get("", "issued_at")?;
            let id: Hash = row.try_get("", "id")?;
            cursor = Some((issued_at, id));
            let issued_ns = issued_at.to_offset(UtcOffset::UTC).unix_timestamp_nanos();
            let id_hex = hex::encode(id.as_ref());
            hasher.update(format!("{issued_ns}:{id_hex}\n").as_bytes());
            count += 1;
        }
        if fetched < page_limit {
            break;
        }
    }
    Ok((count, hex::encode(hasher.finalize())))
}

async fn try_reuse_verified_pg_partition<C: ConnectionTrait>(
    conn: &C,
    store: &dyn ReadAuditArchiveStore,
    prefix: &str,
    window: &crate::read_audit_partition::IsoWeekPartition,
    total_row_count: u64,
    partition_row_id_digest: &str,
) -> Result<Option<(u64, u64, u64)>, RetentionArchiveError> {
    let verified_db = read_audit_archive_manifest::Entity::find()
        .filter(read_audit_archive_manifest::Column::SourceKind.eq("pg_partition"))
        .filter(read_audit_archive_manifest::Column::PartitionName.eq(&window.name))
        .filter(read_audit_archive_manifest::Column::Status.eq("verified"))
        .all(conn)
        .await?;
    if verified_db.is_empty() {
        return Ok(None);
    }

    let expected_index_key = format!(
        "{prefix}partitions/{}/index-{}.index.json",
        window.name,
        &partition_row_id_digest[..16]
    );
    let raw_index = match store.get_object(&expected_index_key).await {
        Ok(bytes) => bytes,
        Err(ArchiveStoreError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let parsed_index: ReadAuditPartitionIndex = serde_json::from_slice(&raw_index)?;
    if parsed_index.partition_name != window.name
        || parsed_index.total_row_count != total_row_count
        || parsed_index.partition_row_id_digest != partition_row_id_digest
        || parsed_index.index_key != expected_index_key
    {
        return Ok(None);
    }

    if parsed_index.parts.is_empty() {
        // Empty partition or 100%-purged partition recorded as a single index marker row.
        let marker = verified_db.iter().find(|m| {
            m.object_key == expected_index_key && m.row_id_digest == partition_row_id_digest
        });
        let Some(marker) = marker else {
            return Ok(None);
        };
        let marker_bytes = u64::try_from(marker.compressed_bytes).map_err(|_| {
            RetentionArchiveError::Integrity("negative index marker compressed_bytes".into())
        })?;
        store
            .verify_object(&marker.object_key, marker_bytes, &marker.compressed_sha256)
            .await?;
        return Ok(Some((
            parsed_index.rows_archived,
            parsed_index.rows_skipped_purged,
            marker_bytes,
        )));
    }

    let db_by_key: HashMap<&str, &read_audit_archive_manifest::Model> = verified_db
        .iter()
        .map(|m| (m.object_key.as_str(), m))
        .collect();
    let mut total_compressed = 0u64;
    for part in &parsed_index.parts {
        let Some(db_row) = db_by_key.get(part.object_key.as_str()) else {
            return Ok(None);
        };
        if db_row.compressed_bytes != part.compressed_bytes as i64
            || db_row.compressed_sha256 != part.compressed_sha256
            || db_row.row_id_digest != part.row_id_digest
        {
            return Ok(None);
        }
        store
            .verify_object(
                &part.object_key,
                part.compressed_bytes,
                &part.compressed_sha256,
            )
            .await?;
        total_compressed += part.compressed_bytes;
    }

    Ok(Some((
        parsed_index.rows_archived,
        parsed_index.rows_skipped_purged,
        total_compressed,
    )))
}

struct PgPartitionUploadSummary {
    rows_archived: u64,
    rows_skipped_purged: u64,
    compressed_bytes: u64,
}

#[allow(clippy::too_many_arguments)]
async fn stream_and_upload_pg_partition<C: ConnectionTrait>(
    conn: &C,
    store: &dyn ReadAuditArchiveStore,
    provider: &dyn DataKeyProvider,
    nk: &ObjectNameKey,
    purge_fence: Option<&SpacePurgeFence>,
    prefix: &str,
    window: &crate::read_audit_partition::IsoWeekPartition,
    sql_page_rows: u64,
    max_part_rows: u64,
    max_part_uncompressed_bytes: u64,
    total_row_count: u64,
    partition_row_id_digest: &str,
) -> Result<PgPartitionUploadSummary, RetentionArchiveError> {
    if !is_valid_partition_name(&window.name) {
        return Err(RetentionArchiveError::InvalidPartition(window.name.clone()));
    }
    let quoted = pg_quote_ident(&window.name);
    let page_limit = sql_page_rows.max(MIN_ARCHIVE_PAGE_ROWS) as i64;
    let target = PartUploadTarget {
        source_kind: "pg_partition",
        partition_name: Some(&window.name),
        prefix,
        fixed_window: Some((window.start, window.end)),
    };

    let mut uploaded_parts = Vec::new();
    let mut rows_archived = 0u64;
    let mut rows_skipped_purged = 0u64;
    let mut compressed_bytes = 0u64;

    // 1. Stream each distinct single-space value (`space IS NOT NULL`) via `idx_read_audit_event_space`.
    let mut last_space: Option<String> = None;
    loop {
        let next_space_stmt = match &last_space {
            None => Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "SELECT space FROM {quoted} WHERE space IS NOT NULL \
                     ORDER BY space ASC LIMIT 1"
                ),
            ),
            Some(prev) => Statement::from_sql_and_values(
                DbBackend::Postgres,
                format!(
                    "SELECT space FROM {quoted} WHERE space IS NOT NULL AND space > $1 \
                     ORDER BY space ASC LIMIT 1"
                ),
                [prev.clone().into()],
            ),
        };
        let Some(row) = conn.query_one(next_space_stmt).await? else {
            break;
        };
        let space: String = row.try_get("", "space")?;
        last_space = Some(space.clone());

        let scope = match resolve_scope_encryption(
            conn,
            std::slice::from_ref(&space),
            provider,
            nk,
            purge_fence,
        )
        .await?
        {
            ScopeResolution::Purged => {
                let count_stmt = Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    format!("SELECT count(*) AS n FROM {quoted} WHERE space = $1"),
                    [space.into()],
                );
                let n: i64 = conn
                    .query_one(count_stmt)
                    .await?
                    .map(|r| r.try_get("", "n"))
                    .transpose()?
                    .unwrap_or(0);
                rows_skipped_purged += n.max(0) as u64;
                continue;
            }
            ScopeResolution::Sealed(s) => s,
        };

        let mut part_index = 1u32;
        let mut writer: Option<PartStreamWriter> = None;
        let mut cursor: Option<(OffsetDateTime, Hash)> = None;
        loop {
            let stmt = match cursor {
                None => Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    format!(
                        "SELECT issued_at, id, invoker, abilities, serialization, serialization_format \
                         FROM {quoted} WHERE space = $1 \
                         ORDER BY issued_at ASC, id ASC LIMIT $2"
                    ),
                    [space.clone().into(), page_limit.into()],
                ),
                Some((last_ts, last_id)) => Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    format!(
                        "SELECT issued_at, id, invoker, abilities, serialization, serialization_format \
                         FROM {quoted} WHERE space = $1 AND (issued_at, id) > ($2, $3) \
                         ORDER BY issued_at ASC, id ASC LIMIT $4"
                    ),
                    [
                        space.clone().into(),
                        last_ts.into(),
                        last_id.into(),
                        page_limit.into(),
                    ],
                ),
            };
            let batch = conn.query_all(stmt).await?;
            let fetched = batch.len() as i64;
            if batch.is_empty() {
                break;
            }
            for db_row in batch {
                let issued_at: OffsetDateTime = db_row.try_get("", "issued_at")?;
                let id: Hash = db_row.try_get("", "id")?;
                let invoker: String = db_row.try_get("", "invoker")?;
                let abilities_raw: serde_json::Value = db_row.try_get("", "abilities")?;
                let serialization: Vec<u8> = db_row.try_get("", "serialization")?;
                let serialization_format: i16 = db_row.try_get("", "serialization_format")?;
                cursor = Some((issued_at, id));

                let utc = issued_at.to_offset(UtcOffset::UTC);
                let archived = ArchivedReadAuditRow {
                    source_table: "read_audit_event".to_owned(),
                    id_hex: hex::encode(id.as_ref()),
                    invoker,
                    issued_at_rfc3339: format_utc_rfc3339(utc)?,
                    issued_at_unix_ns: utc.unix_timestamp_nanos(),
                    abilities: parse_abilities_json(abilities_raw)?,
                    serialization_b64: STANDARD.encode(serialization),
                    serialization_format,
                    row_binding_table: "read_audit_event".to_owned(),
                };

                let w = match writer.take() {
                    Some(w) => w,
                    None => PartStreamWriter::new(scope.clone(), part_index)?,
                };
                let mut w = w;
                w.write_row(&archived, utc)?;
                if w.row_count >= max_part_rows
                    || w.uncompressed_bytes >= max_part_uncompressed_bytes
                {
                    let res = w.finish_and_upload(conn, store, nk, target).await?;
                    rows_archived += res.row_count;
                    compressed_bytes += res.encrypted_bytes;
                    uploaded_parts.push(res.index_part);
                    part_index = part_index.saturating_add(1);
                    writer = None;
                } else {
                    writer = Some(w);
                }
            }
            if fetched < page_limit {
                break;
            }
        }
        if let Some(w) = writer {
            let res = w.finish_and_upload(conn, store, nk, target).await?;
            rows_archived += res.row_count;
            compressed_bytes += res.encrypted_bytes;
            uploaded_parts.push(res.index_part);
        }
    }

    // 2. Stream `space IS NULL` rows (multi-space & unscoped) via keyset pagination.
    let mut null_cursor: Option<(OffsetDateTime, Hash)> = None;
    let mut next_part_idx_by_tag: HashMap<String, u32> = HashMap::new();
    let mut active_spools: BTreeMap<String, PartStreamWriter> = BTreeMap::new();
    let mut scope_cache: HashMap<Vec<String>, ScopeResolution> = HashMap::new();

    loop {
        let stmt = match null_cursor {
            None => Statement::from_sql_and_values(
                DbBackend::Postgres,
                format!(
                    "SELECT issued_at, id, invoker, abilities, serialization, serialization_format \
                     FROM {quoted} WHERE space IS NULL \
                     ORDER BY issued_at ASC, id ASC LIMIT $1"
                ),
                [page_limit.into()],
            ),
            Some((last_ts, last_id)) => Statement::from_sql_and_values(
                DbBackend::Postgres,
                format!(
                    "SELECT issued_at, id, invoker, abilities, serialization, serialization_format \
                     FROM {quoted} WHERE space IS NULL AND (issued_at, id) > ($1, $2) \
                     ORDER BY issued_at ASC, id ASC LIMIT $3"
                ),
                [last_ts.into(), last_id.into(), page_limit.into()],
            ),
        };
        let batch = conn.query_all(stmt).await?;
        let fetched = batch.len() as i64;
        if batch.is_empty() {
            break;
        }
        for db_row in batch {
            let issued_at: OffsetDateTime = db_row.try_get("", "issued_at")?;
            let id: Hash = db_row.try_get("", "id")?;
            let invoker: String = db_row.try_get("", "invoker")?;
            let abilities_raw: serde_json::Value = db_row.try_get("", "abilities")?;
            let serialization: Vec<u8> = db_row.try_get("", "serialization")?;
            let serialization_format: i16 = db_row.try_get("", "serialization_format")?;
            null_cursor = Some((issued_at, id));

            let abilities = parse_abilities_json(abilities_raw)?;
            let spaces = extract_spaces_from_abilities(&abilities);
            if !scope_cache.contains_key(&spaces) {
                let res =
                    resolve_scope_encryption(conn, &spaces, provider, nk, purge_fence).await?;
                if scope_cache.len() >= 1024 {
                    scope_cache.clear();
                }
                scope_cache.insert(spaces.clone(), res);
            }
            let scope = match scope_cache.get(&spaces).expect("populated") {
                ScopeResolution::Purged => {
                    rows_skipped_purged += 1;
                    continue;
                }
                ScopeResolution::Sealed(s) => s.clone(),
            };

            let utc = issued_at.to_offset(UtcOffset::UTC);
            let archived = ArchivedReadAuditRow {
                source_table: "read_audit_event".to_owned(),
                id_hex: hex::encode(id.as_ref()),
                invoker,
                issued_at_rfc3339: format_utc_rfc3339(utc)?,
                issued_at_unix_ns: utc.unix_timestamp_nanos(),
                abilities,
                serialization_b64: STANDARD.encode(serialization),
                serialization_format,
                row_binding_table: "read_audit_event".to_owned(),
            };

            if !active_spools.contains_key(&scope.scope_tag)
                && active_spools.len() >= MAX_OPEN_SCOPE_WRITERS
            {
                if let Some((evict_tag, evict_writer)) = active_spools.pop_first() {
                    let res = evict_writer
                        .finish_and_upload(conn, store, nk, target)
                        .await?;
                    rows_archived += res.row_count;
                    compressed_bytes += res.encrypted_bytes;
                    uploaded_parts.push(res.index_part);
                    let entry = next_part_idx_by_tag.entry(evict_tag).or_insert(1);
                    *entry = entry.saturating_add(1);
                }
            }

            let scope_tag_key = scope.scope_tag.clone();
            let mut w = match active_spools.remove(&scope_tag_key) {
                Some(w) => w,
                None => {
                    let part_idx = *next_part_idx_by_tag
                        .entry(scope_tag_key.clone())
                        .or_insert(1);
                    PartStreamWriter::new(scope, part_idx)?
                }
            };
            w.write_row(&archived, utc)?;
            if w.row_count >= max_part_rows || w.uncompressed_bytes >= max_part_uncompressed_bytes {
                let res = w.finish_and_upload(conn, store, nk, target).await?;
                rows_archived += res.row_count;
                compressed_bytes += res.encrypted_bytes;
                uploaded_parts.push(res.index_part);
                let entry = next_part_idx_by_tag.entry(scope_tag_key).or_insert(1);
                *entry = entry.saturating_add(1);
            } else {
                active_spools.insert(scope_tag_key, w);
            }
        }
        if fetched < page_limit {
            break;
        }
    }

    for (_tag, w) in active_spools {
        let res = w.finish_and_upload(conn, store, nk, target).await?;
        rows_archived += res.row_count;
        compressed_bytes += res.encrypted_bytes;
        uploaded_parts.push(res.index_part);
    }

    // 3. Upload and verify the partition-level `.index.json`.
    let index_key = format!(
        "{prefix}partitions/{}/index-{}.index.json",
        window.name,
        &partition_row_id_digest[..16]
    );
    validate_archive_key(&index_key)?;
    let has_no_parts = uploaded_parts.is_empty();
    let index = ReadAuditPartitionIndex {
        schema_version: ARCHIVE_SCHEMA_VERSION,
        partition_name: window.name.clone(),
        window_start_rfc3339: format_utc_rfc3339(window.start)?,
        window_end_rfc3339: format_utc_rfc3339(window.end)?,
        total_row_count,
        rows_archived,
        rows_skipped_purged,
        partition_row_id_digest: partition_row_id_digest.to_owned(),
        parts: uploaded_parts,
        index_key: index_key.clone(),
    };
    let index_bytes = serde_json::to_vec_pretty(&index)?;
    let (index_sha_hex, index_sha_b64) = sha256_hex_and_b64(&index_bytes);
    store
        .put_object(
            &index_key,
            &index_bytes,
            "application/json",
            &index_sha_b64,
            &index_sha_hex,
        )
        .await?;
    let verified_idx = store
        .verify_object(&index_key, index_bytes.len() as u64, &index_sha_hex)
        .await?;
    if verified_idx.size_bytes != index_bytes.len() as u64
        || verified_idx.sha256_hex != index_sha_hex
    {
        return Err(RetentionArchiveError::Integrity(
            "partition index verification size or digest mismatch".into(),
        ));
    }
    let idx_readback = store.get_object(&index_key).await?;
    if sha256_hex_and_b64(&idx_readback).0 != index_sha_hex {
        return Err(RetentionArchiveError::Integrity(
            "partition index readback digest mismatch".into(),
        ));
    }
    let parsed_idx: ReadAuditPartitionIndex = serde_json::from_slice(&idx_readback)?;
    if parsed_idx != index {
        return Err(RetentionArchiveError::Integrity(
            "partition index readback content mismatch".into(),
        ));
    }

    // Record a DB marker row only when the partition had 0 parts (empty or 100%-purged),
    // keeping 1-part partitions at 1 manifest row and guaranteeing Stage 2/3 tracking for empty partitions.
    if has_no_parts {
        let marker_id = format!(
            "pg_partition:{}:index:{}",
            window.name,
            &partition_row_id_digest[..16]
        );
        let idx_len = index_bytes.len() as i64;
        compressed_bytes += index_bytes.len() as u64;
        let insert =
            read_audit_archive_manifest::Entity::insert(read_audit_archive_manifest::ActiveModel {
                archive_id: Set(marker_id),
                source_kind: Set("pg_partition".to_owned()),
                partition_name: Set(Some(window.name.clone())),
                window_start: Set(window.start.to_offset(UtcOffset::UTC)),
                window_end: Set(window.end.to_offset(UtcOffset::UTC)),
                row_count: Set(total_row_count as i64),
                uncompressed_bytes: Set(idx_len),
                compressed_bytes: Set(idx_len),
                content_sha256: Set(index_sha_hex.clone()),
                compressed_sha256: Set(index_sha_hex),
                row_id_digest: Set(partition_row_id_digest.to_owned()),
                object_key: Set(index_key.clone()),
                manifest_key: Set(index_key),
                status: Set("verified".to_owned()),
                archived_at: Set(OffsetDateTime::now_utc().to_offset(UtcOffset::UTC)),
                dropped_at: Set(None),
            })
            .on_conflict(
                OnConflict::column(read_audit_archive_manifest::Column::ArchiveId)
                    .do_nothing()
                    .to_owned(),
            );
        match insert.exec(conn).await {
            Ok(_) | Err(DbErr::RecordNotInserted) => {}
            Err(error) => return Err(error.into()),
        }
    }

    Ok(PgPartitionUploadSummary {
        rows_archived,
        rows_skipped_purged,
        compressed_bytes,
    })
}

async fn verified_pg_partition_timestamps<C: ConnectionTrait>(
    conn: &C,
) -> Result<HashMap<String, OffsetDateTime>, RetentionArchiveError> {
    let rows = read_audit_archive_manifest::Entity::find()
        .select_only()
        .column(read_audit_archive_manifest::Column::PartitionName)
        .column(read_audit_archive_manifest::Column::ArchivedAt)
        .filter(read_audit_archive_manifest::Column::SourceKind.eq("pg_partition"))
        .filter(read_audit_archive_manifest::Column::Status.eq("verified"))
        .into_tuple::<(Option<String>, OffsetDateTime)>()
        .all(conn)
        .await?;
    let mut latest: HashMap<String, OffsetDateTime> = HashMap::new();
    for (name, archived_at) in rows {
        let Some(name) = name else {
            continue;
        };
        latest
            .entry(name)
            .and_modify(|existing| {
                if archived_at > *existing {
                    *existing = archived_at;
                }
            })
            .or_insert(archived_at);
    }
    Ok(latest)
}

async fn touch_verified_pg_partition_timestamp<C: ConnectionTrait>(
    conn: &C,
    partition_name: &str,
) -> Result<(), RetentionArchiveError> {
    let now = OffsetDateTime::now_utc().to_offset(UtcOffset::UTC);
    read_audit_archive_manifest::Entity::update_many()
        .col_expr(
            read_audit_archive_manifest::Column::ArchivedAt,
            Expr::value(now),
        )
        .filter(read_audit_archive_manifest::Column::SourceKind.eq("pg_partition"))
        .filter(read_audit_archive_manifest::Column::PartitionName.eq(partition_name))
        .filter(read_audit_archive_manifest::Column::Status.eq("verified"))
        .exec(conn)
        .await?;
    Ok(())
}

/// Archive expired closed PostgreSQL weekly `read_audit_event` partitions to S3
/// using streaming encryption (`TCE1`) and per-space crypto-shredding, verify
/// upload size + SHA-256 + manifest readback, and when `drop_after_verify` is true,
/// detach concurrently, re-verify frozen partition count + `row_id_digest`, and drop.
pub async fn archive_and_drop_expired_pg_partitions<C: ConnectionTrait>(
    conn: &C,
    store: &dyn ReadAuditArchiveStore,
    provider: &dyn DataKeyProvider,
    purge_fence: Option<&SpacePurgeFence>,
    opts: &PartitionArchiveOptions,
) -> Result<PartitionArchiveReport, RetentionArchiveError> {
    if conn.get_database_backend() != DbBackend::Postgres || opts.max_partitions_per_sweep == 0 {
        return Ok(PartitionArchiveReport::default());
    }
    let nk = provider.object_name_key()?;
    let prefix =
        validate_archive_prefix(&opts.prefix).map_err(RetentionArchiveError::InvalidPrefix)?;
    let page_rows = opts.page_rows.max(MIN_ARCHIVE_PAGE_ROWS);
    let max_part_rows = opts.max_part_rows.max(1);
    let max_part_uncompressed_bytes = opts.max_part_uncompressed_bytes.max(1);

    let mut candidates = Vec::new();
    for window in list_detached_weekly_partitions(conn).await? {
        if window.end <= opts.older_than {
            candidates.push((window, false, false));
        }
    }
    for attached in list_expired_closed_partitions(conn, opts.older_than).await? {
        candidates.push((attached.window, true, attached.detach_pending));
    }

    // Prioritize detached / unverified weeks ahead of already-verified weeks
    // so verify-only sweeps cannot starve newer expired weeks behind the first
    // `max_partitions_per_sweep` entries. Already-verified weeks rotate by
    // oldest verification timestamp so late rows are still re-checked across
    // restarts without an in-memory cursor.
    let verified_last_at = verified_pg_partition_timestamps(conn).await?;
    candidates.sort_by_key(|(window, is_attached, detach_pending)| {
        if !*is_attached || *detach_pending {
            (0u8, OffsetDateTime::UNIX_EPOCH, window.start)
        } else if let Some(last_verified) = verified_last_at.get(&window.name) {
            (2u8, *last_verified, window.start)
        } else {
            (1u8, OffsetDateTime::UNIX_EPOCH, window.start)
        }
    });
    candidates.truncate(opts.max_partitions_per_sweep as usize);

    let mut report = PartitionArchiveReport::default();
    for (window, is_attached, detach_pending) in candidates {
        let (mut expected_total_rows, mut expected_digest) =
            compute_pg_partition_count_and_digest(conn, &window.name, page_rows).await?;

        if let Some((reused_archived, reused_skipped, reused_bytes)) =
            try_reuse_verified_pg_partition(
                conn,
                store,
                &prefix,
                &window,
                expected_total_rows,
                &expected_digest,
            )
            .await?
        {
            if !opts.drop_after_verify {
                touch_verified_pg_partition_timestamp(conn, &window.name).await?;
            }
            report.partitions_archived += 1;
            report.rows_archived += reused_archived;
            report.rows_skipped_purged += reused_skipped;
            report.compressed_bytes_archived += reused_bytes;
        } else {
            let summary = stream_and_upload_pg_partition(
                conn,
                store,
                provider,
                &nk,
                purge_fence,
                &prefix,
                &window,
                page_rows,
                max_part_rows,
                max_part_uncompressed_bytes,
                expected_total_rows,
                &expected_digest,
            )
            .await?;
            report.partitions_archived += 1;
            report.rows_archived += summary.rows_archived;
            report.rows_skipped_purged += summary.rows_skipped_purged;
            report.compressed_bytes_archived += summary.compressed_bytes;
        }

        if !opts.drop_after_verify {
            continue;
        }

        if is_attached {
            detach_partition_concurrently(conn, &window.name, detach_pending).await?;
        }

        let (frozen_count, frozen_digest) =
            compute_pg_partition_count_and_digest(conn, &window.name, page_rows).await?;
        if frozen_count != expected_total_rows || frozen_digest != expected_digest {
            let refreshed = stream_and_upload_pg_partition(
                conn,
                store,
                provider,
                &nk,
                purge_fence,
                &prefix,
                &window,
                page_rows,
                max_part_rows,
                max_part_uncompressed_bytes,
                frozen_count,
                &frozen_digest,
            )
            .await?;
            let (post_count, post_digest) =
                compute_pg_partition_count_and_digest(conn, &window.name, page_rows).await?;
            if post_count != frozen_count || post_digest != frozen_digest {
                return Err(RetentionArchiveError::Integrity(format!(
                    "detached partition {} changed unexpectedly during re-archive",
                    window.name
                )));
            }
            expected_total_rows = frozen_count;
            expected_digest = frozen_digest;
            let _ = (expected_total_rows, expected_digest);
            report.rows_archived += refreshed.rows_archived;
            report.rows_skipped_purged += refreshed.rows_skipped_purged;
            report.compressed_bytes_archived += refreshed.compressed_bytes;
        }

        drop_detached_partition(conn, &window.name).await?;
        mark_partition_manifests_dropped(conn, &window.name, OffsetDateTime::now_utc()).await?;
        report.partitions_dropped += 1;
    }

    Ok(report)
}

struct BatchUploadCtx<'a> {
    store: &'a dyn ReadAuditArchiveStore,
    provider: &'a dyn DataKeyProvider,
    nk: &'a ObjectNameKey,
    purge_fence: Option<&'a SpacePurgeFence>,
    source_kind: &'a str,
    prefix: &'a str,
    window_start: OffsetDateTime,
    window_end: OffsetDateTime,
    max_part_rows: u64,
    max_part_uncompressed_bytes: u64,
    /// List every archived (and purged-space) invocation in
    /// `read_audit_archived_invocation` as soon as its part is verified.
    record_archived: bool,
}

/// One row for [`upload_scoped_batch`]: its id, the archived record, its UTC
/// timestamp, and the space it names when the source table stores one.
type BatchRow = (Hash, ArchivedReadAuditRow, OffsetDateTime, Option<String>);

async fn upload_scoped_batch<C: ConnectionTrait>(
    conn: &C,
    ctx: &BatchUploadCtx<'_>,
    rows: Vec<BatchRow>,
) -> Result<(Vec<String>, u64, u64, u64), RetentionArchiveError> {
    let target = PartUploadTarget {
        source_kind: ctx.source_kind,
        partition_name: None,
        prefix: ctx.prefix,
        fixed_window: Some((ctx.window_start, ctx.window_end)),
    };
    let mut active_spools: BTreeMap<String, PartStreamWriter> = BTreeMap::new();
    let mut next_part_idx_by_tag: HashMap<String, u32> = HashMap::new();
    let mut scope_cache: HashMap<Vec<String>, ScopeResolution> = HashMap::new();
    let mut archive_ids = Vec::new();
    let mut rows_archived = 0u64;
    let mut rows_skipped_purged = 0u64;
    let mut compressed_bytes = 0u64;
    let mut purged_keys = Vec::new();

    for (id, archived, utc_ts, hint_space) in rows {
        let spaces = match hint_space {
            Some(s) => vec![s],
            None => extract_spaces_from_abilities(&archived.abilities),
        };
        if !scope_cache.contains_key(&spaces) {
            let res =
                resolve_scope_encryption(conn, &spaces, ctx.provider, ctx.nk, ctx.purge_fence)
                    .await?;
            scope_cache.insert(spaces.clone(), res);
        }
        let scope = match scope_cache.get(&spaces).expect("populated") {
            ScopeResolution::Purged => {
                rows_skipped_purged += 1;
                if ctx.record_archived {
                    purged_keys.push((id, utc_ts));
                }
                continue;
            }
            ScopeResolution::Sealed(s) => s.clone(),
        };

        if !active_spools.contains_key(&scope.scope_tag)
            && active_spools.len() >= MAX_OPEN_SCOPE_WRITERS
        {
            if let Some((evict_tag, evict_writer)) = active_spools.pop_first() {
                let res = finish_batch_part(conn, ctx, target, evict_writer).await?;
                rows_archived += res.row_count;
                compressed_bytes += res.encrypted_bytes;
                archive_ids.push(res.archive_id);
                let entry = next_part_idx_by_tag.entry(evict_tag).or_insert(1);
                *entry = entry.saturating_add(1);
            }
        }

        let scope_tag_key = scope.scope_tag.clone();
        let mut w = match active_spools.remove(&scope_tag_key) {
            Some(w) => w,
            None => {
                let part_idx = *next_part_idx_by_tag
                    .entry(scope_tag_key.clone())
                    .or_insert(1);
                PartStreamWriter::new(scope, part_idx)?
            }
        };
        w.write_row(&archived, utc_ts)?;
        if ctx.record_archived {
            w.row_keys.push((id, utc_ts));
        }
        if w.row_count >= ctx.max_part_rows
            || w.uncompressed_bytes >= ctx.max_part_uncompressed_bytes
        {
            let res = finish_batch_part(conn, ctx, target, w).await?;
            rows_archived += res.row_count;
            compressed_bytes += res.encrypted_bytes;
            archive_ids.push(res.archive_id);
            let entry = next_part_idx_by_tag.entry(scope_tag_key).or_insert(1);
            *entry = entry.saturating_add(1);
        } else {
            active_spools.insert(scope_tag_key, w);
        }
    }

    for (_tag, w) in active_spools {
        let res = finish_batch_part(conn, ctx, target, w).await?;
        rows_archived += res.row_count;
        compressed_bytes += res.encrypted_bytes;
        archive_ids.push(res.archive_id);
    }
    if ctx.record_archived {
        record_archived_invocations(conn, None, &purged_keys).await?;
    }

    Ok((
        archive_ids,
        rows_archived,
        rows_skipped_purged,
        compressed_bytes,
    ))
}

/// Upload and verify one batch part, then (when `ctx.record_archived`) list
/// its rows in `read_audit_archived_invocation` under the verified manifest.
async fn finish_batch_part<C: ConnectionTrait>(
    conn: &C,
    ctx: &BatchUploadCtx<'_>,
    target: PartUploadTarget<'_>,
    mut writer: PartStreamWriter,
) -> Result<UploadedPartResult, RetentionArchiveError> {
    let row_keys = std::mem::take(&mut writer.row_keys);
    let res = writer
        .finish_and_upload(conn, ctx.store, ctx.nk, target)
        .await?;
    if ctx.record_archived {
        record_archived_invocations(conn, Some(&res.archive_id), &row_keys).await?;
    }
    Ok(res)
}

/// Insert `read_audit_archived_invocation` rows for `keys`. An invocation
/// already listed is listed again under `archive_id`: the archiver selects
/// only rows without a current listing (`NOT_ARCHIVED_INVOCATION_SQL`), so
/// the entry replaced is one whose manifest left `verified`/`dropped`.
async fn record_archived_invocations<C: ConnectionTrait>(
    conn: &C,
    archive_id: Option<&str>,
    keys: &[(Hash, OffsetDateTime)],
) -> Result<(), DbErr> {
    let recorded_at = OffsetDateTime::now_utc();
    for chunk in keys.chunks(DELETE_CHUNK_SIZE) {
        let insert = read_audit_archived_invocation::Entity::insert_many(chunk.iter().map(
            |(id, issued_at)| read_audit_archived_invocation::ActiveModel {
                invocation_id: Set(*id),
                issued_at: Set(issued_at.to_offset(UtcOffset::UTC)),
                archive_id: Set(archive_id.map(str::to_owned)),
                recorded_at: Set(recorded_at),
            },
        ))
        .on_conflict(
            OnConflict::column(read_audit_archived_invocation::Column::InvocationId)
                .update_columns([
                    read_audit_archived_invocation::Column::IssuedAt,
                    read_audit_archived_invocation::Column::ArchiveId,
                    read_audit_archived_invocation::Column::RecordedAt,
                ])
                .to_owned(),
        );
        match insert.exec(conn).await {
            Ok(_) | Err(DbErr::RecordNotInserted) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Non-PostgreSQL fallback (SQLite / MySQL): archive `read_audit_event` rows older
/// than `older_than` in bounded encrypted batches, verify on S3, and delete only
/// verified keys when `drop_after_verify` is true.
pub async fn archive_and_prune_read_audit_event_batches<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    store: &dyn ReadAuditArchiveStore,
    provider: &dyn DataKeyProvider,
    purge_fence: Option<&SpacePurgeFence>,
    opts: &BatchArchiveOptions,
) -> Result<BatchArchiveReport, RetentionArchiveError> {
    if opts.batch_rows == 0 || opts.max_batches_per_sweep == 0 {
        return Ok(BatchArchiveReport::default());
    }
    let nk = provider.object_name_key()?;
    let prefix =
        validate_archive_prefix(&opts.prefix).map_err(RetentionArchiveError::InvalidPrefix)?;
    let max_part_rows = opts.max_part_rows.max(1);
    let max_part_uncompressed_bytes = opts.max_part_uncompressed_bytes.max(1);
    let mut report = BatchArchiveReport::default();
    let mut cursor: Option<(OffsetDateTime, Hash)> = None;

    for _ in 0..opts.max_batches_per_sweep {
        let mut query = read_audit_event::Entity::find()
            .filter(read_audit_event::Column::IssuedAt.lt(opts.older_than));
        if let Some((last_ts, last_id)) = cursor {
            query = query.filter(
                Condition::any()
                    .add(read_audit_event::Column::IssuedAt.gt(last_ts))
                    .add(
                        Condition::all()
                            .add(read_audit_event::Column::IssuedAt.eq(last_ts))
                            .add(read_audit_event::Column::Id.gt(last_id)),
                    ),
            );
        }
        let batch = query
            .order_by_asc(read_audit_event::Column::IssuedAt)
            .order_by_asc(read_audit_event::Column::Id)
            .limit(opts.batch_rows)
            .all(conn)
            .await?;

        if batch.is_empty() {
            break;
        }
        let fetched = batch.len() as u64;
        let window_start = batch
            .first()
            .expect("non-empty batch")
            .issued_at
            .to_offset(UtcOffset::UTC);
        let window_end = batch
            .last()
            .expect("non-empty batch")
            .issued_at
            .to_offset(UtcOffset::UTC);
        let last_key = batch
            .last()
            .map(|r| (r.issued_at, r.id))
            .expect("non-empty batch");

        let mut archived_rows = Vec::with_capacity(batch.len());
        let mut keys = Vec::with_capacity(batch.len());
        for row in batch {
            keys.push((row.issued_at, row.id));
            let utc = row.issued_at.to_offset(UtcOffset::UTC);
            let hint_space = row.space.clone();
            archived_rows.push((
                row.id,
                ArchivedReadAuditRow {
                    source_table: "read_audit_event".to_owned(),
                    id_hex: hex::encode(row.id.as_ref()),
                    invoker: row.invoker,
                    issued_at_rfc3339: format_utc_rfc3339(utc)?,
                    issued_at_unix_ns: utc.unix_timestamp_nanos(),
                    abilities: parse_abilities_json(row.abilities)?,
                    serialization_b64: STANDARD.encode(row.serialization),
                    serialization_format: row.serialization_format,
                    row_binding_table: "read_audit_event".to_owned(),
                },
                utc,
                hint_space,
            ));
        }

        let (archive_ids, rows_archived, rows_skipped_purged, compressed_bytes) =
            upload_scoped_batch(
                conn,
                &BatchUploadCtx {
                    store,
                    provider,
                    nk: &nk,
                    purge_fence,
                    source_kind: "read_audit_event_batch",
                    prefix: &prefix,
                    window_start,
                    window_end,
                    max_part_rows,
                    max_part_uncompressed_bytes,
                    record_archived: false,
                },
                archived_rows,
            )
            .await?;

        if !archive_ids.is_empty() {
            report.batches_archived += 1;
        }
        report.rows_archived += rows_archived;
        report.rows_skipped_purged += rows_skipped_purged;
        report.compressed_bytes_archived += compressed_bytes;

        if opts.drop_after_verify {
            let tx = conn.begin().await?;
            let mut batch_deleted = 0u64;
            for chunk in keys.chunks(DELETE_CHUNK_SIZE) {
                let mut cond = Condition::any();
                for (ts, id) in chunk {
                    cond = cond.add(
                        Condition::all()
                            .add(read_audit_event::Column::IssuedAt.eq(*ts))
                            .add(read_audit_event::Column::Id.eq(*id)),
                    );
                }
                batch_deleted += read_audit_event::Entity::delete_many()
                    .filter(cond)
                    .exec(&tx)
                    .await?
                    .rows_affected;
            }
            mark_manifests_dropped_by_ids(&tx, &archive_ids, OffsetDateTime::now_utc()).await?;
            tx.commit().await?;
            report.rows_deleted += batch_deleted;
        } else {
            cursor = Some(last_key);
        }

        if fetched < opts.batch_rows {
            break;
        }
    }

    Ok(report)
}

/// Option B backlog drain for the legacy `invocation` table: archive unreferenced
/// read invocations older than `older_than` (preserving all writes, deletes,
/// ordering, erasures, shared residue, and `invocation_replay`), encrypt with `TCE1`,
/// verify on S3, and delete only verified rows when `drop_after_verify` is true.
///
/// When `drop_after_verify` is false the archived rows stay, and each one is
/// listed in `read_audit_archived_invocation` once its part is verified (rows
/// of a purged space, which have nothing to archive, with no archive id).
/// Listed rows are not selected again, so successive sweeps work through the
/// backlog, and the `retention.read_audit_days` prune
/// ([`super::ReadInvocationPruneScope::ArchivedOnly`]) deletes only listed
/// rows. With `drop_after_verify` nothing is listed (the rows are deleted in
/// the same sweep) and the listing of every row deleted is removed.
pub async fn archive_and_prune_legacy_read_invocations<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    store: &dyn ReadAuditArchiveStore,
    provider: &dyn DataKeyProvider,
    purge_fence: Option<&SpacePurgeFence>,
    opts: &BatchArchiveOptions,
) -> Result<BatchArchiveReport, RetentionArchiveError> {
    if opts.batch_rows == 0 || opts.max_batches_per_sweep == 0 {
        return Ok(BatchArchiveReport::default());
    }
    let nk = provider.object_name_key()?;
    let prefix =
        validate_archive_prefix(&opts.prefix).map_err(RetentionArchiveError::InvalidPrefix)?;
    let max_part_rows = opts.max_part_rows.max(1);
    let max_part_uncompressed_bytes = opts.max_part_uncompressed_bytes.max(1);
    let mut report = BatchArchiveReport::default();
    let mut cursor: Option<(OffsetDateTime, Hash)> = None;

    for _ in 0..opts.max_batches_per_sweep {
        let mut query = invocation::Entity::find()
            .filter(invocation::Column::IssuedAt.lt(opts.older_than))
            .filter(
                invocation::Column::SerializationFormat
                    .ne(invocation::SERIALIZATION_FORMAT_REPLICATED),
            )
            .filter(Expr::cust(INVOCATION_EXCLUSION_SQL));
        if !opts.drop_after_verify {
            // Already archived and listed: kept for the read-audit prune.
            query = query.filter(Expr::cust(NOT_ARCHIVED_INVOCATION_SQL));
        }
        if let Some((last_ts, last_id)) = cursor {
            query = query.filter(
                Condition::any()
                    .add(invocation::Column::IssuedAt.gt(last_ts))
                    .add(
                        Condition::all()
                            .add(invocation::Column::IssuedAt.eq(last_ts))
                            .add(invocation::Column::Id.gt(last_id)),
                    ),
            );
        }
        let batch = query
            .order_by_asc(invocation::Column::IssuedAt)
            .order_by_asc(invocation::Column::Id)
            .limit(opts.batch_rows)
            .all(conn)
            .await?;

        if batch.is_empty() {
            break;
        }
        let fetched = batch.len() as u64;
        let window_start = batch
            .first()
            .expect("non-empty batch")
            .issued_at
            .to_offset(UtcOffset::UTC);
        let window_end = batch
            .last()
            .expect("non-empty batch")
            .issued_at
            .to_offset(UtcOffset::UTC);
        let last_key = batch
            .last()
            .map(|r| (r.issued_at, r.id))
            .expect("non-empty batch");

        let ids: Vec<Hash> = batch.iter().map(|r| r.id).collect();
        let mut abilities_by_inv: HashMap<Hash, Vec<ArchivedAbility>> = HashMap::new();
        for chunk in ids.chunks(DELETE_CHUNK_SIZE) {
            let rows = invoked_abilities::Entity::find()
                .filter(invoked_abilities::Column::Invocation.is_in(chunk.iter().copied()))
                .all(conn)
                .await?;
            for row in rows {
                abilities_by_inv
                    .entry(row.invocation)
                    .or_default()
                    .push(ArchivedAbility {
                        resource: row.resource.to_string(),
                        ability: row.ability.to_string(),
                    });
            }
        }

        let mut archived_rows = Vec::with_capacity(batch.len());
        for row in batch {
            let utc = row.issued_at.to_offset(UtcOffset::UTC);
            let mut abilities = abilities_by_inv.remove(&row.id).unwrap_or_default();
            abilities.sort();
            archived_rows.push((
                row.id,
                ArchivedReadAuditRow {
                    source_table: "invocation".to_owned(),
                    id_hex: hex::encode(row.id.as_ref()),
                    invoker: row.invoker,
                    issued_at_rfc3339: format_utc_rfc3339(utc)?,
                    issued_at_unix_ns: utc.unix_timestamp_nanos(),
                    abilities,
                    serialization_b64: STANDARD.encode(row.serialization),
                    serialization_format: row.serialization_format,
                    row_binding_table: "invocation".to_owned(),
                },
                utc,
                None,
            ));
        }

        let (archive_ids, rows_archived, rows_skipped_purged, compressed_bytes) =
            upload_scoped_batch(
                conn,
                &BatchUploadCtx {
                    store,
                    provider,
                    nk: &nk,
                    purge_fence,
                    source_kind: "legacy_invocation_batch",
                    prefix: &prefix,
                    window_start,
                    window_end,
                    max_part_rows,
                    max_part_uncompressed_bytes,
                    record_archived: !opts.drop_after_verify,
                },
                archived_rows,
            )
            .await?;

        if !archive_ids.is_empty() {
            report.batches_archived += 1;
        }
        report.rows_archived += rows_archived;
        report.rows_skipped_purged += rows_skipped_purged;
        report.compressed_bytes_archived += compressed_bytes;

        if opts.drop_after_verify {
            let tx = conn.begin().await?;
            crate::space_purge_records::operation(&tx).await?;
            let mut batch_deleted = 0u64;
            for chunk in ids.chunks(DELETE_CHUNK_SIZE) {
                // Re-check every exclusion predicate under the purge operation lock
                // so a concurrently linked invocation is never deleted.
                let safe_ids: Vec<Hash> = invocation::Entity::find()
                    .select_only()
                    .column(invocation::Column::Id)
                    .filter(invocation::Column::Id.is_in(chunk.iter().copied()))
                    .filter(invocation::Column::IssuedAt.lt(opts.older_than))
                    .filter(
                        invocation::Column::SerializationFormat
                            .ne(invocation::SERIALIZATION_FORMAT_REPLICATED),
                    )
                    .filter(Expr::cust(INVOCATION_EXCLUSION_SQL))
                    .into_tuple::<Hash>()
                    .all(&tx)
                    .await?;
                if safe_ids.is_empty() {
                    continue;
                }
                invoked_abilities::Entity::delete_many()
                    .filter(invoked_abilities::Column::Invocation.is_in(safe_ids.iter().copied()))
                    .exec(&tx)
                    .await?;
                parent_delegations::Entity::delete_many()
                    .filter(parent_delegations::Column::Child.is_in(safe_ids.iter().copied()))
                    .exec(&tx)
                    .await?;
                batch_deleted += invocation::Entity::delete_many()
                    .filter(invocation::Column::Id.is_in(safe_ids.iter().copied()))
                    .exec(&tx)
                    .await?
                    .rows_affected;
                // Listed by an earlier sweep without `drop_after_verify`.
                delete_archived_markers(&tx, &safe_ids).await?;
            }
            mark_manifests_dropped_by_ids(&tx, &archive_ids, OffsetDateTime::now_utc()).await?;
            tx.commit().await?;
            report.rows_deleted += batch_deleted;
        } else {
            cursor = Some(last_key);
        }

        if fetched < opts.batch_rows {
            break;
        }
    }

    Ok(report)
}

/// Summary helper for diagnostics and tests: map manifest status -> count.
pub async fn archive_manifest_status_counts<C: ConnectionTrait>(
    conn: &C,
) -> Result<BTreeMap<String, i64>, DbErr> {
    let rows = read_audit_archive_manifest::Entity::find()
        .all(conn)
        .await?;
    let mut counts = BTreeMap::new();
    for row in rows {
        *counts.entry(row.status).or_insert(0) += 1;
    }
    Ok(counts)
}

#[cfg(test)]
mod rotation_tests {
    use super::*;
    use crate::at_rest::FixedKeyProvider;
    use crate::models::{actor, read_audit_archive_manifest, read_audit_event};
    use crate::read_audit_partition::{ensure_weekly_partitions, iso_week_partition_for};
    use crate::test_support::PostgresTestSchema;
    use sea_orm::{ActiveModelTrait, EntityTrait};
    use std::sync::{Arc, Mutex};
    use time::{Duration, Month};

    #[derive(Default, Clone)]
    struct TestMemoryStore {
        objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }

    #[async_trait]
    impl ReadAuditArchiveStore for TestMemoryStore {
        async fn put_object(
            &self,
            key: &str,
            bytes: &[u8],
            _content_type: &str,
            _sha256_b64: &str,
            _sha256_hex: &str,
        ) -> Result<(), ArchiveStoreError> {
            self.objects
                .lock()
                .unwrap()
                .entry(key.to_owned())
                .or_insert_with(|| bytes.to_vec());
            Ok(())
        }

        async fn put_file(
            &self,
            key: &str,
            path: &Path,
            _content_type: &str,
            _sha256_b64: &str,
            _sha256_hex: &str,
            _expected_bytes: u64,
        ) -> Result<(), ArchiveStoreError> {
            let bytes =
                std::fs::read(path).map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            self.objects
                .lock()
                .unwrap()
                .entry(key.to_owned())
                .or_insert(bytes);
            Ok(())
        }

        async fn verify_object(
            &self,
            key: &str,
            expected_size: u64,
            expected_sha256_hex: &str,
        ) -> Result<VerifiedObject, ArchiveStoreError> {
            let bytes = self
                .objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| ArchiveStoreError::NotFound(key.to_owned()))?;
            let (sha, _) = sha256_hex_and_b64(&bytes);
            if bytes.len() as u64 != expected_size || sha != expected_sha256_hex {
                return Err(ArchiveStoreError::IntegrityMismatch {
                    key: key.to_owned(),
                    expected: expected_sha256_hex.to_owned(),
                    actual: sha,
                });
            }
            Ok(VerifiedObject {
                size_bytes: bytes.len() as u64,
                sha256_hex: sha,
            })
        }

        async fn get_object(&self, key: &str) -> Result<Vec<u8>, ArchiveStoreError> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| ArchiveStoreError::NotFound(key.to_owned()))
        }
    }

    async fn insert_event(conn: &impl ConnectionTrait, label: &[u8], ts: OffsetDateTime) {
        let id = crate::hash::hash(label);
        let did = format!("did:key:{}", hex::encode(id));
        let _ = actor::ActiveModel {
            id: Set(did.clone()),
        }
        .insert(conn)
        .await;
        read_audit_event::ActiveModel {
            issued_at: Set(ts.to_offset(UtcOffset::UTC)),
            id: Set(id),
            invoker: Set(did),
            space: Set(None),
            abilities: Set(serde_json::json!([])),
            serialization: Set(label.to_vec()),
            serialization_format: Set(0),
        }
        .insert(conn)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn postgres_archive_rotates_three_expired_weeks_catches_late_row_across_restart() {
        let Some(pg) = PostgresTestSchema::new("pg_archive_rotation_three_weeks").await else {
            return;
        };
        let conn = &pg.conn;

        let w1_ts = OffsetDateTime::new_utc(
            time::Date::from_calendar_date(2026, Month::November, 2).unwrap(),
            time::Time::from_hms(12, 0, 0).unwrap(),
        );
        let w2_ts = w1_ts + Duration::days(7);
        let w3_ts = w1_ts + Duration::days(14);
        let cutoff = w3_ts + Duration::days(14);

        ensure_weekly_partitions(conn, w3_ts, 2, 0).await.unwrap();
        let w1 = iso_week_partition_for(w1_ts);
        let w2 = iso_week_partition_for(w2_ts);
        let w3 = iso_week_partition_for(w3_ts);

        insert_event(conn, b"rot-w1-a", w1_ts).await;
        insert_event(conn, b"rot-w2-a", w2_ts).await;
        insert_event(conn, b"rot-w3-a", w3_ts).await;

        let store = TestMemoryStore::default();
        let provider = FixedKeyProvider::new([0x33u8; 32]);
        let opts = PartitionArchiveOptions {
            older_than: cutoff,
            prefix: "read-audit/rot".into(),
            max_partitions_per_sweep: 2,
            drop_after_verify: false,
            page_rows: 100,
            ..Default::default()
        };

        // Sweep 1: verifies w1 and w2 (limit 2).
        let r1 = archive_and_drop_expired_pg_partitions(conn, &store, &provider, None, &opts)
            .await
            .unwrap();
        assert_eq!(r1.partitions_archived, 2);

        let verified_names = || async {
            read_audit_archive_manifest::Entity::find()
                .filter(read_audit_archive_manifest::Column::SourceKind.eq("pg_partition"))
                .filter(read_audit_archive_manifest::Column::Status.eq("verified"))
                .all(conn)
                .await
                .unwrap()
                .into_iter()
                .filter_map(|m| m.partition_name)
                .collect::<std::collections::BTreeSet<_>>()
        };
        let after_1 = verified_names().await;
        assert!(after_1.contains(&w1.name));
        assert!(after_1.contains(&w2.name));
        assert!(!after_1.contains(&w3.name));

        // Sweep 2 (after simulated restart—zero in-memory state): w3 must be
        // prioritized ahead of already-verified w1/w2 so it is never starved.
        let r2 = archive_and_drop_expired_pg_partitions(conn, &store, &provider, None, &opts)
            .await
            .unwrap();
        assert_eq!(r2.partitions_archived, 2);
        let after_2 = verified_names().await;
        assert!(after_2.contains(&w3.name), "w3 was starved: {after_2:?}");

        // Insert a late row into w3 and run bounded rotating sweeps across
        // simulated restarts until w3 is revalidated and re-archived with 2 rows.
        insert_event(conn, b"rot-w3-late", w3_ts + Duration::hours(1)).await;
        let mut saw_refreshed_w3 = false;
        for _ in 0..3 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            archive_and_drop_expired_pg_partitions(conn, &store, &provider, None, &opts)
                .await
                .unwrap();
            let w3_rows = read_audit_archive_manifest::Entity::find()
                .filter(read_audit_archive_manifest::Column::SourceKind.eq("pg_partition"))
                .filter(read_audit_archive_manifest::Column::PartitionName.eq(&w3.name))
                .filter(read_audit_archive_manifest::Column::Status.eq("verified"))
                .all(conn)
                .await
                .unwrap();
            if w3_rows.iter().any(|m| m.row_count == 2) {
                saw_refreshed_w3 = true;
                break;
            }
        }
        assert!(
            saw_refreshed_w3,
            "rotating revalidation did not re-archive late row in w3"
        );
    }
}
