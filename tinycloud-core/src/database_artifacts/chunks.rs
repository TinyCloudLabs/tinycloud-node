//! Opt-in checkpoint persistence with bounded statements and immutable parts.
use super::*;
use futures::stream::{FuturesUnordered, StreamExt};
use rand::RngCore;
use sea_orm::{ConnectionTrait, DbBackend, FromQueryResult, Statement, Value};
use std::collections::HashMap;
use std::sync::LazyLock;
use tinycloud_auth::resource::SpaceId;
use tokio::io::AsyncReadExt;

pub const CHUNK_BYTES: usize = 1024 * 1024;
/// Bounded concurrent 1 MiB chunk inserts per chunked upload (TC-2930 / TC-2917).
/// Paired with `large_transfer_permit` (2 slots), keeps concurrent chunk inserts
/// at most 8 connections while cutting 320 MiB save latency well below 45s.
pub const CHUNK_UPLOAD_CONCURRENCY: usize = 4;
const CHUNK_LEASE_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
const CONFIGURE_LOCK_TIMEOUT_RETRIES: usize = 5;
/// Lock waits a failed upload's cleanup retries, sleeping 25 ms doubling to
/// 800 ms between them (about 7 s in all).
const UPLOAD_CLEANUP_LOCK_RETRIES: u32 = 12;
const UPLOAD_CLEANUP_RETRY_BASE: std::time::Duration = std::time::Duration::from_millis(25);
/// How long a write spends freeing its own database's retired parts before
/// it reserves its part, and freeing the owner's other unused parts (before
/// it reserves, and again after it publishes). A pass stops between
/// statements once its time is up (`reap_parts`).
const PREDECESSOR_REAP_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
const OWNER_REAP_BUDGET: std::time::Duration = std::time::Duration::from_millis(100);

fn is_lock_timeout_db_err(error: &sea_orm::DbErr) -> bool {
    let message = error.to_string();
    message.contains("55P03") || message.contains("lock timeout")
}

#[derive(Debug, Clone, Copy)]
pub struct ChunkLimits {
    pub artifact_bytes: u64,
    pub account_bytes: u64,
}

fn statement(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Postgres, sql, values)
}

const REAP_CANDIDATE: &str = "SELECT owner,service,space,name,part_id FROM artifact_part p WHERE state<>'published' AND lease_until<=statement_timestamp() AND NOT EXISTS(SELECT 1 FROM database_artifact d WHERE d.service=p.service AND d.space=p.space AND d.name=p.name AND (d.checkpoint_part_id=p.part_id OR d.delta_part_id=p.part_id)) ORDER BY lease_until LIMIT 1";
const OWNER_REAP_CANDIDATE: &str = "SELECT owner,service,space,name,part_id FROM artifact_part p WHERE owner=$1 AND state<>'published' AND lease_until<=statement_timestamp() AND NOT EXISTS(SELECT 1 FROM database_artifact d WHERE d.service=p.service AND d.space=p.space AND d.name=p.name AND (d.checkpoint_part_id=p.part_id OR d.delta_part_id=p.part_id)) ORDER BY lease_until LIMIT 1";

const DATABASE_REAP_CANDIDATE: &str = "SELECT owner,service,space,name,part_id FROM artifact_part p WHERE service=$1 AND space=$2 AND name=$3 AND state<>'published' AND lease_until<=statement_timestamp() AND NOT EXISTS(SELECT 1 FROM database_artifact d WHERE d.service=p.service AND d.space=p.space AND d.name=p.name AND (d.checkpoint_part_id=p.part_id OR d.delta_part_id=p.part_id)) ORDER BY lease_until LIMIT 1";

/// `candidate` (a scoped `*_REAP_CANDIDATE`) and `artifact_reap_one` on what
/// it finds, in one statement. It returns no row when nothing is due;
/// `more` says that another call may find work, in this part or the next.
fn reap_next(candidate: &str) -> String {
    let due = candidate
        .replacen("part_id FROM", "part_id,chunk_count,lease_until FROM", 1)
        .replace("LIMIT 1", "LIMIT 2");
    format!(
        "WITH due AS MATERIALIZED ({due}),
 next AS MATERIALIZED (SELECT * FROM due ORDER BY lease_until LIMIT 1)
SELECT artifact_reap_one(service,space,name,part_id) AS progress,
 (chunk_count>1 OR (SELECT count(*) FROM due)>1) AS more FROM next"
    )
}

static OWNER_REAP_NEXT: LazyLock<String> = LazyLock::new(|| reap_next(OWNER_REAP_CANDIDATE));
static DATABASE_REAP_NEXT: LazyLock<String> = LazyLock::new(|| reap_next(DATABASE_REAP_CANDIDATE));

/// Everything a save reads before it reserves its part ([`SaveState`]), in
/// one round trip. `$1..$3` are the artifact's key, `$4` its owner, `$5` and
/// `$6` the node's account and artifact limits.
static SAVE_STATE: LazyLock<String> = LazyLock::new(|| {
    let owner_candidate = OWNER_REAP_CANDIDATE.replace("$1", "$4");
    format!(
        "SELECT (s.account_limit=$5 AND s.artifact_limit=$6) AS limits_set,
 EXISTS(SELECT 1 FROM artifact_account WHERE owner=$4) AS has_account,
 EXISTS({DATABASE_REAP_CANDIDATE}) AS database_due,
 EXISTS({owner_candidate}) AS owner_due,
 d.revision IS NOT NULL AS stored,COALESCE(d.frozen,false) AS frozen,
 d.revision,d.size_bytes,d.content_hash,d.checkpoint_content_hash,d.checkpoint_size_bytes,
 d.delta_content_hash,d.delta_size_bytes,d.updated_at,d.storage_mode,d.backend,
 d.payload_encoding,d.delta_encoding,d.manifest,
 c.part_id AS checkpoint_part_id,c.encoding AS checkpoint_encoding
FROM artifact_storage_settings s
LEFT JOIN database_artifact d ON d.service=$1 AND d.space=$2 AND d.name=$3
LEFT JOIN artifact_part c ON (c.service,c.space,c.name,c.part_id)=(d.service,d.space,d.name,d.checkpoint_part_id)
WHERE s.id=1"
    )
});

/// What a save finds before it reserves its part.
struct SaveState {
    /// The stored limits are the node's.
    limits_set: bool,
    /// The owner has its row in the quota ledger.
    has_account: bool,
    /// A retired part of this database, or an unused one of its owner, can
    /// be freed.
    database_due: bool,
    owner_due: bool,
    frozen: bool,
    meta: Option<ArtifactMeta>,
    checkpoint: Option<CheckpointPart>,
}

/// The checkpoint part a WAL publishes over.
struct CheckpointPart {
    part_id: String,
    encoding: Option<i16>,
    /// The row carries no manifest tag.
    untagged: bool,
}

/// `artifact_part.encoding` of a part whose chunks are each one TCE1 blob
/// (TC-887). `NULL` is a legacy plaintext part.
const SEALED_PART: i16 = 1;

/// Moves a part from `uploading` to `sealed` once every chunk is stored. The
/// stored bytes are the plaintext's, or for a sealed part its chunks' TCE1
/// length (`artifact_part_stored_bytes`).
const SEAL_PART_STATE: &str = r#"
UPDATE artifact_part p SET state='sealed',content_hash=$5
WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='uploading'
 AND (SELECT count(*) FROM artifact_chunk c WHERE
 (c.service,c.space,c.name,c.part_id)=(p.service,p.space,p.name,p.part_id))=p.chunk_count
 AND (SELECT COALESCE(sum(octet_length(payload)),0) FROM artifact_chunk c WHERE
 (c.service,c.space,c.name,c.part_id)=(p.service,p.space,p.name,p.part_id))
   =artifact_part_stored_bytes(p.size_bytes,p.encoding)
"#;

const INSERT_CHUNK: &str = "INSERT INTO artifact_chunk(service,space,name,part_id,ordinal,payload) SELECT $1,$2,$3,$4,$5,$6 FROM artifact_part WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='uploading'";

/// [`INSERT_CHUNK`] and [`SEAL_PART_STATE`] in one statement, for a part of
/// one chunk. Its reservation is already committed. The new chunk is not
/// visible to the outer statement, so its size comes from the insert itself;
/// the part's only ordinal is 0, so no other chunk of it can exist.
const INSERT_ONLY_CHUNK_AND_SEAL: &str = r#"
WITH chunk AS (
 INSERT INTO artifact_chunk(service,space,name,part_id,ordinal,payload)
 SELECT $1,$2,$3,$4,0,$5 FROM artifact_part
 WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='uploading' AND chunk_count=1
 RETURNING octet_length(payload)::bigint AS bytes)
UPDATE artifact_part p SET state='sealed',content_hash=$6
WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='uploading'
 AND (SELECT bytes FROM chunk)=artifact_part_stored_bytes(p.size_bytes,p.encoding)
"#;

/// A publish and the drop of the old WAL's marks in one statement, which
/// returns the rows `write` wrote. It first locks the owner's account and the
/// sealed part, in that order, and neither unless `still` holds.
fn publish_statement(still: &str, write: &str) -> String {
    format!(
        "WITH owner_lock AS MATERIALIZED (SELECT owner FROM artifact_account
 WHERE owner=(SELECT owner FROM artifact_part WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4)
  AND {still} FOR UPDATE),
 ready AS (SELECT p.part_id FROM artifact_part p CROSS JOIN owner_lock
 WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='sealed' FOR UPDATE OF p),
 written AS ({write} RETURNING 1),
 gone AS (DELETE FROM sql_wal_mark WHERE service=$1 AND space=$2 AND name=$3 AND EXISTS(SELECT 1 FROM written))
SELECT count(*) FROM written"
    )
}

/// The row a WAL publishes over is still the one its save read: a save that
/// was overtaken gives up without waiting for its owner's account.
const WAL_BASE_UNCHANGED: &str = "EXISTS(SELECT 1 FROM database_artifact WHERE service=$1 AND space=$2 AND name=$3 AND revision=$10 AND checkpoint_content_hash=$11 AND checkpoint_part_id=$14)";

/// What each chunk of a sealed part is bound to
/// (`docs/at-rest/INTERFACES.md` §4): the row's key, the part's kind, id,
/// plaintext size and chunk count, and the chunk's position. A chunk moved to
/// another row, part or position, or a part cut short, does not open.
struct ChunkBinding {
    service: String,
    space: String,
    name: String,
    kind: ArtifactPart,
    part_id: String,
    size_bytes: u64,
    chunk_count: u32,
}

impl ChunkBinding {
    fn new(
        service: &str,
        space: &str,
        name: &str,
        kind: ArtifactPart,
        part_id: &str,
        size_bytes: u64,
    ) -> Result<Arc<Self>, DatabaseArtifactError> {
        let chunk_count = u32::try_from(size_bytes.div_ceil(CHUNK_BYTES as u64))
            .map_err(|_| DatabaseArtifactError::StorageLimit)?;
        Ok(Arc::new(Self {
            service: service.to_owned(),
            space: space.to_owned(),
            name: name.to_owned(),
            kind,
            part_id: part_id.to_owned(),
            size_bytes,
            chunk_count,
        }))
    }

    fn identity(&self, ordinal: u32) -> BlobIdentity<'_> {
        BlobIdentity::SqlPartChunk {
            service: &self.service,
            space: &self.space,
            name: &self.name,
            kind: self.kind.as_str(),
            part_id: &self.part_id,
            part_size_bytes: self.size_bytes,
            chunk_count: self.chunk_count,
            ordinal,
        }
    }
}

/// A buffer for one chunk's plaintext, with room to seal it in place.
fn chunk_buffer() -> Vec<u8> {
    let mut buffer = Vec::with_capacity(sealed_capacity(CHUNK_BYTES).unwrap_or(CHUNK_BYTES));
    buffer.resize(CHUNK_BYTES, 0);
    buffer
}

/// The next chunk's plaintext from `file`; empty at its end.
async fn read_chunk(file: &mut tokio::fs::File) -> Result<Vec<u8>, DatabaseArtifactError> {
    let mut buffer = chunk_buffer();
    let mut used = 0;
    while used < buffer.len() {
        let n = file.read(&mut buffer[used..]).await.map_err(io_error)?;
        if n == 0 {
            break;
        }
        used += n;
    }
    buffer.truncate(used);
    Ok(buffer)
}

/// The bytes stored for one chunk: its plaintext, or with `key` its TCE1
/// seal, made off the async runtime.
async fn stored_chunk(
    key: Option<&DataKey>,
    binding: &Arc<ChunkBinding>,
    ordinal: i32,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, DatabaseArtifactError> {
    let Some(key) = key else {
        return Ok(plaintext);
    };
    let ordinal = u32::try_from(ordinal).map_err(|_| DatabaseArtifactError::StorageLimit)?;
    let (key, binding) = (key.clone(), binding.clone());
    let len = plaintext.len() as u64;
    tokio::task::spawn_blocking(move || at_rest::seal(&key, &binding.identity(ordinal), plaintext))
        .await
        .map_err(|error| DatabaseArtifactError::Backend(error.to_string()))?
        // `seal` refuses only a plaintext past the TCE1 size limit.
        .map_err(|_| DatabaseArtifactError::PayloadTooLarge(len))
}

/// The stored length of a chunk of `plain` plaintext bytes.
fn stored_chunk_len(plain: u64, sealed: bool) -> Result<u64, DatabaseArtifactError> {
    if !sealed {
        return Ok(plain);
    }
    at_rest::ciphertext_len(plain).map_err(|_| DatabaseArtifactError::PayloadTooLarge(plain))
}

/// Opens the chunks of one sealed part, fetching its data key once.
struct ChunkOpener {
    provider: Arc<dyn DataKeyProvider>,
    binding: Arc<ChunkBinding>,
    key: Option<DataKey>,
}

impl ChunkOpener {
    /// Chunk `ordinal`'s plaintext of `plaintext_len` bytes from its stored
    /// bytes. A wrong length, key, row, part or position fails as integrity.
    async fn open(
        &mut self,
        ordinal: i32,
        stored: Vec<u8>,
        plaintext_len: u64,
    ) -> Result<Vec<u8>, DatabaseArtifactError> {
        let kind = self.binding.kind;
        let integrity = || envelope_error(kind, EnvelopeError::Integrity);
        if Some(stored.len() as u64) != at_rest::ciphertext_len(plaintext_len).ok() {
            return Err(integrity());
        }
        let header = Header::parse(&stored).map_err(|error| envelope_error(kind, error))?;
        if header.plaintext_len() != plaintext_len {
            return Err(integrity());
        }
        let key = match &self.key {
            Some(key) if key.id() == header.dek_id() => key.clone(),
            _ => {
                let key = self
                    .provider
                    .key(&self.binding.space, header.dek_id())
                    .await
                    .map_err(|error| read_key_error(kind, error))?;
                self.key = Some(key.clone());
                key
            }
        };
        let ordinal = u32::try_from(ordinal).map_err(|_| integrity())?;
        let binding = self.binding.clone();
        let plaintext = tokio::task::spawn_blocking(move || {
            at_rest::open(&key, &binding.identity(ordinal), stored)
        })
        .await
        .map_err(|error| DatabaseArtifactError::Backend(error.to_string()))?
        .map_err(|error| envelope_error(kind, error))?;
        if plaintext.len() as u64 != plaintext_len {
            return Err(integrity());
        }
        Ok(plaintext)
    }
}

/// The state of [`SeaOrmDatabaseArtifactRepository::reseal_plaintext_parts`]
/// across passes: where the walk over plaintext parts is, the pace it copies
/// at, and the parts that failed and when to try them again.
pub struct ResealState {
    /// The last part visited, `(service, space, name, part_id)`; `None` at
    /// the start of a walk.
    cursor: Option<[String; 4]>,
    retries: HashMap<String, ResealRetry>,
    pacer: Pacer,
    /// Test hook: signalled before the swap, which then waits to be resumed.
    #[cfg(test)]
    before_swap: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
}

/// A part whose last copy failed.
struct ResealRetry {
    failures: u32,
    retry_at: std::time::Instant,
    /// The part, or its row, cannot be read as stored (its manifest, size or
    /// hash does not match): it does not keep `strict` from recording that
    /// conversion is complete, since reads of it fail either way.
    unreadable: bool,
}

/// Most failed parts tracked at once; past it a failing part is tried again
/// on the next walk.
const RESEAL_RETRIES_TRACKED: usize = 4096;
/// The first wait after a failure; it doubles per failure up to
/// [`RESEAL_RETRY_MAX`].
const RESEAL_RETRY_BASE: std::time::Duration = std::time::Duration::from_secs(10);
const RESEAL_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(3600);
/// Candidates read per statement, and the most one pass looks at beyond the
/// parts it copies (parts waiting to be retried are passed over).
const RESEAL_BATCH: u64 = 64;
const RESEAL_SCAN_LIMIT: usize = 512;
/// The `state` a completion record covers (`BlobIdentity::SqlPartReseal`).
const STRICT_COMPLETE: &str = "strict-complete";

impl ResealState {
    /// Copies at most `bytes_per_second` of plaintext per second, on average.
    pub fn new(bytes_per_second: u64) -> Self {
        Self {
            cursor: None,
            retries: HashMap::new(),
            pacer: Pacer::new(bytes_per_second),
            #[cfg(test)]
            before_swap: None,
        }
    }

    /// Parts whose last copy failed for a reason other than contention.
    pub fn failing_parts(&self) -> usize {
        self.retries.len()
    }

    fn due(&self, part_id: &str, now: std::time::Instant) -> bool {
        self.retries
            .get(part_id)
            .is_none_or(|retry| retry.retry_at <= now)
    }

    /// Records a failed copy and returns how many times it has failed.
    fn failed(&mut self, part_id: &str, unreadable: bool) -> u32 {
        if !self.retries.contains_key(part_id) && self.retries.len() >= RESEAL_RETRIES_TRACKED {
            return 1;
        }
        let retry = self
            .retries
            .entry(part_id.to_owned())
            .or_insert(ResealRetry {
                failures: 0,
                retry_at: std::time::Instant::now(),
                unreadable,
            });
        retry.failures = retry.failures.saturating_add(1);
        retry.unreadable = unreadable;
        let wait = RESEAL_RETRY_BASE
            .saturating_mul(2u32.saturating_pow(retry.failures.saturating_sub(1).min(16)))
            .min(RESEAL_RETRY_MAX);
        retry.retry_at = std::time::Instant::now() + wait;
        retry.failures
    }

    fn unreadable(&self, part_id: &str) -> bool {
        self.retries
            .get(part_id)
            .is_some_and(|retry| retry.unreadable)
    }
}

/// A token bucket over copied plaintext bytes, with room for one chunk.
struct Pacer {
    bytes_per_second: u64,
    available: f64,
    refilled: std::time::Instant,
}

impl Pacer {
    fn new(bytes_per_second: u64) -> Self {
        Self {
            bytes_per_second,
            available: CHUNK_BYTES as f64,
            refilled: std::time::Instant::now(),
        }
    }

    /// Waits until `bytes` more may be copied.
    async fn take(&mut self, bytes: u64) {
        if self.bytes_per_second == 0 {
            return;
        }
        let rate = self.bytes_per_second as f64;
        let now = std::time::Instant::now();
        self.available = (self.available + now.duration_since(self.refilled).as_secs_f64() * rate)
            .min((CHUNK_BYTES as f64).max(rate));
        self.refilled = now;
        self.available -= bytes as f64;
        if self.available < 0.0 {
            tokio::time::sleep(std::time::Duration::from_secs_f64(-self.available / rate)).await;
        }
    }
}

/// What one pass of [`SeaOrmDatabaseArtifactRepository::reseal_plaintext_parts`]
/// did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResealProgress {
    /// Parts converted.
    pub parts: usize,
    /// Their plaintext bytes.
    pub bytes: u64,
    /// One reason class per part that failed (see [`reseal_failure_class`]).
    pub failures: Vec<&'static str>,
    /// No part this mode converts is left. In `strict`, the completion
    /// record is stored and every plaintext part is refused from now on.
    pub complete: bool,
}

/// Plaintext parts that rows still point at, by what the re-seal pass does
/// with them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResealCounts {
    /// On unfrozen rows with a manifest tag: converted in `encrypt` and
    /// `strict`.
    pub tagged: u64,
    /// On unfrozen rows without one (written in mode `off`): converted in
    /// `encrypt`; refused, and left as they are, in `strict`.
    pub untagged: u64,
    /// On frozen rows: converted once the row is unfrozen.
    pub frozen: u64,
}

/// A log- and metric-safe class for why a part's copy failed. Carries no
/// data, space or name.
pub fn reseal_failure_class(error: &DatabaseArtifactError) -> &'static str {
    match error {
        DatabaseArtifactError::ReplacementBusy => "busy",
        DatabaseArtifactError::ArtifactChanged => "changed",
        DatabaseArtifactError::HashMismatch { .. } => "hash_mismatch",
        DatabaseArtifactError::SizeMismatch { .. } => "size_mismatch",
        DatabaseArtifactError::AtRestIntegrity { .. } => "integrity",
        DatabaseArtifactError::AtRestUnavailable => "keys_unavailable",
        DatabaseArtifactError::Db(_) => "database",
        _ => "other",
    }
}

/// The key of `strict`'s completion record: derived from the deployment's
/// object-name key, so one key per deployment (`docs/at-rest/INTERFACES.md`
/// §4).
fn strict_record_key(view: &AtRestView) -> Result<DataKey, DatabaseArtifactError> {
    let nk = view
        .provider
        .as_ref()
        .ok_or(DatabaseArtifactError::AtRestUnavailable)?
        .object_name_key()
        .map_err(|_| DatabaseArtifactError::AtRestUnavailable)?;
    Ok(at_rest::derive_sql_part_reseal_key(&nk))
}

/// The manifest tag (`docs/at-rest/INTERFACES.md` §8) a parts row stores:
/// `None` without a key (mode `off`).
fn parts_row_tag(
    key: Option<&DataKey>,
    manifest: &RowManifest<'_>,
) -> Result<Option<Vec<u8>>, DatabaseArtifactError> {
    key.map(|key| manifest.seal(key)).transpose()
}

impl SeaOrmDatabaseArtifactRepository {
    pub(super) async fn ensure_legacy_write(
        &self,
        service: &str,
        _space: &str,
        _name: &str,
    ) -> Result<(), DatabaseArtifactError> {
        if self.conn.get_database_backend() != DbBackend::Postgres {
            return Ok(());
        }
        if self.chunk_limits.is_some() && service == "sql" {
            return Err(DatabaseArtifactError::IncrementalPersistenceUnsupported);
        }
        Ok(())
    }

    pub async fn configure_chunked_storage(&self) -> Result<(), DatabaseArtifactError> {
        if let Some(limits) = self.chunk_limits {
            let mut attempt = 0usize;
            loop {
                let result = self
                    .conn
                    .execute(statement(
                        "SELECT artifact_enable($1,$2)",
                        vec![
                            (limits.account_bytes.min(i64::MAX as u64) as i64).into(),
                            (limits.artifact_bytes.min(i64::MAX as u64) as i64).into(),
                        ],
                    ))
                    .await;
                match result {
                    Ok(_) => break,
                    Err(error)
                        if attempt < CONFIGURE_LOCK_TIMEOUT_RETRIES
                            && is_lock_timeout_db_err(&error) =>
                    {
                        attempt += 1;
                        // Named by the log shipper as `sql_artifact_storage_unavailable` (TC-3284);
                        // the stage and SQLSTATE stay in the local line, not the shipped event.
                        tracing::warn!(
                            service = "sql",
                            stage = "artifact_enable",
                            error_class = "sqlstate_55P03",
                            attempt,
                            max_attempts = CONFIGURE_LOCK_TIMEOUT_RETRIES,
                            "Database artifact storage unavailable"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(500 * attempt as u64))
                            .await;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(())
    }

    pub async fn chunk_storage_active(&self) -> Result<bool, DatabaseArtifactError> {
        if self.conn.get_database_backend() != DbBackend::Postgres {
            return Ok(false);
        }
        Ok(self
            .conn
            .query_one(statement(
                "SELECT account_limit>0 AS active FROM artifact_storage_settings WHERE id=1",
                vec![],
            ))
            .await?
            .is_some_and(|row| row.try_get::<bool>("", "active").unwrap_or(false)))
    }

    /// Each call frees at most one payload chunk per statement. Selection is
    /// advisory; the database rechecks pointers and takes the owner/part locks.
    pub async fn reap_unused_parts(&self, max_steps: usize) -> Result<(), DatabaseArtifactError> {
        let mut excluded_owners: Vec<String> = Vec::new();
        let mut last_error = None;
        for _ in 0..max_steps {
            let mut sql = REAP_CANDIDATE.to_string();
            let mut values: Vec<Value> = vec![];
            if !excluded_owners.is_empty() {
                let parameters = (1..=excluded_owners.len())
                    .map(|n| format!("${n}"))
                    .collect::<Vec<_>>()
                    .join(",");
                sql = sql.replace(" ORDER BY lease_until LIMIT 1",
                    &format!(" AND NOT (p.owner=ANY(ARRAY[{parameters}]::text[])) ORDER BY lease_until LIMIT 1"));
                values.extend(excluded_owners.iter().cloned().map(Into::into));
            }
            let Some(row) = self.conn.query_one(statement(&sql, values)).await? else {
                break;
            };
            let owner: String = row.try_get("", "owner")?;
            let values = vec![
                row.try_get::<String>("", "service")?.into(),
                row.try_get::<String>("", "space")?.into(),
                row.try_get::<String>("", "name")?.into(),
                row.try_get::<String>("", "part_id")?.into(),
            ];
            match self
                .conn
                .query_one(statement(
                    "SELECT artifact_reap_one($1,$2,$3,$4) AS progress",
                    values,
                ))
                .await
            {
                Ok(Some(row)) => {
                    let _progress = row.try_get::<bool>("", "progress")?;
                }
                Ok(None) => {
                    excluded_owners.push(owner);
                    last_error = Some(DatabaseArtifactError::ArtifactChanged);
                }
                Err(error) => {
                    // A locked or broken owner cannot end another owner's
                    // collection pass. Report one error after making progress.
                    excluded_owners.push(owner);
                    last_error = Some(error.into());
                }
            }
        }
        if let Some(error) = last_error {
            return Err(error);
        }
        Ok(())
    }

    /// Test helper (TC-4520): [`Self::reap_unused_parts`] that tries again when
    /// a pass fails on `artifact_reap_one`'s 50 ms `lock_timeout` (SQLSTATE
    /// 55P03), which a concurrent writer or the shared CI Postgres can trip.
    /// Any other error, and a lock timeout that outlasts the attempts, is
    /// returned unchanged.
    #[cfg(test)]
    pub(crate) async fn reap_unused_parts_after_lock_timeouts(
        &self,
        max_steps: usize,
    ) -> Result<(), DatabaseArtifactError> {
        let mut attempts = 0;
        loop {
            match self.reap_unused_parts(max_steps).await {
                Err(DatabaseArtifactError::Db(error))
                    if attempts < 20 && {
                        let message = error.to_string();
                        message.contains("55P03") || message.contains("lock timeout")
                    } =>
                {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                result => return result,
            }
        }
    }

    async fn reap_owner_best_effort(&self, owner: &str) {
        // A request never pays another owner's cleanup bill. The background
        // collector completes larger passes independently of request success.
        let _ = self
            .reap_owned_parts(
                &OWNER_REAP_NEXT,
                vec![owner.into()],
                16,
                tokio::time::Instant::now() + OWNER_REAP_BUDGET,
            )
            .await;
    }

    /// Frees up to `max_steps` payload chunks of one owner's unused parts,
    /// each picked and freed by one `reap_next` statement. A failed
    /// statement ends the pass: every part in its scope has the same owner.
    ///
    /// The pass stops between statements once `deadline` is past. Do not
    /// bound it by dropping its future instead: a statement cut off on the
    /// client keeps running on the server, and `artifact_reap_one` then holds
    /// the owner's account row after this returns. The owner's next write or
    /// pass waits 50 ms for that row and fails (55P03, or `ReplacementBusy`
    /// from `artifact_reserve_part`). Each statement waits at most 50 ms for
    /// a lock, so a pass ends about one statement after its deadline.
    async fn reap_owned_parts(
        &self,
        reap_next: &str,
        scope: Vec<Value>,
        max_steps: usize,
        deadline: tokio::time::Instant,
    ) -> Result<(), DatabaseArtifactError> {
        for _ in 0..max_steps {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let Some(row) = self
                .conn
                .query_one(statement(reap_next, scope.clone()))
                .await?
            else {
                break;
            };
            if row.try_get::<bool>("", "progress")? && !row.try_get::<bool>("", "more")? {
                break;
            }
        }
        Ok(())
    }

    /// Reads [`SaveState`], after the purge fence's check for the space.
    async fn save_state(
        &self,
        service: &str,
        space: &str,
        name: &str,
        owner: &str,
        limits: ChunkLimits,
    ) -> Result<SaveState, DatabaseArtifactError> {
        self.check_space_read(space).await?;
        let row = self
            .conn
            .query_one(statement(
                &SAVE_STATE,
                vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    owner.into(),
                    (limits.account_bytes.min(i64::MAX as u64) as i64).into(),
                    (limits.artifact_bytes.min(i64::MAX as u64) as i64).into(),
                ],
            ))
            .await?
            .ok_or(DatabaseArtifactError::IncrementalPersistenceUnsupported)?;
        let meta = if row.try_get::<bool>("", "stored")? {
            Some(ArtifactMeta::from_query_result(&row, "")?)
        } else {
            None
        };
        let key = (service.to_string(), space.to_string(), name.to_string());
        if meta
            .as_ref()
            .is_some_and(|m| m.storage_mode == "checkpoint-parts-v1")
        {
            self.observed_chunked.insert(key);
        } else {
            self.observed_chunked.remove(&key);
        }
        let checkpoint = match row.try_get::<Option<String>>("", "checkpoint_part_id")? {
            Some(part_id) => Some(CheckpointPart {
                part_id,
                encoding: row.try_get("", "checkpoint_encoding")?,
                untagged: meta.as_ref().is_none_or(|m| m.manifest.is_none()),
            }),
            None => None,
        };
        Ok(SaveState {
            limits_set: row.try_get("", "limits_set")?,
            has_account: row.try_get("", "has_account")?,
            database_due: row.try_get("", "database_due")?,
            owner_due: row.try_get("", "owner_due")?,
            frozen: row.try_get("", "frozen")?,
            meta,
            checkpoint,
        })
    }

    pub(super) async fn write_chunk_snapshot(
        &self,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        expected: ArtifactExpectation,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        self.write_chunk_file(
            service,
            space,
            name,
            snapshot,
            expected,
            ArtifactPart::Checkpoint,
        )
        .await
    }

    /// Persist a full chunked checkpoint inside an active Postgres
    /// copy-back transaction at `revision >= min_revision`. Assumes `txn` has
    /// already unfrozen any existing `database_artifact` row. With
    /// `data_key` (at-rest on) the part is sealed chunk by chunk.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn write_chunk_snapshot_in_txn(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        min_revision: i64,
        data_key: Option<DataKey>,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        if txn.get_database_backend() != DbBackend::Postgres {
            return Err(DatabaseArtifactError::IncrementalPersistenceUnsupported);
        }
        let limits = match self.chunk_limits {
            Some(limits) => limits,
            None => {
                let row = txn
                    .query_one(statement(
                        "SELECT account_limit,artifact_limit FROM artifact_storage_settings WHERE id=1",
                        vec![],
                    ))
                    .await?
                    .ok_or(DatabaseArtifactError::IncrementalPersistenceUnsupported)?;
                ChunkLimits {
                    artifact_bytes: row.try_get::<i64>("", "artifact_limit")?.max(0) as u64,
                    account_bytes: row.try_get::<i64>("", "account_limit")?.max(0) as u64,
                }
            }
        };
        let size = snapshot.as_file().metadata().map_err(io_error)?.len();
        if limits.artifact_bytes == 0
            || limits.account_bytes == 0
            || size > limits.artifact_bytes
            || size > i64::MAX as u64
        {
            return Err(DatabaseArtifactError::StorageLimit);
        }
        let space_id: SpaceId = space
            .parse()
            .map_err(|_| DatabaseArtifactError::Backend("invalid artifact space".into()))?;
        let owner = space_id.did().to_string();
        let current = database_artifact::Entity::find_by_id((
            service.to_string(),
            space.to_string(),
            name.to_string(),
        ))
        .select_only()
        .column(database_artifact::Column::Revision)
        .column(database_artifact::Column::CheckpointContentHash)
        .into_tuple::<(i64, String)>()
        .one(txn)
        .await?;

        let mut random = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let part_id = hex::encode(random);
        let count = i32::try_from(size.div_ceil(CHUNK_BYTES as u64))
            .map_err(|_| DatabaseArtifactError::StorageLimit)?;
        let binding = ChunkBinding::new(
            service,
            space,
            name,
            ArtifactPart::Checkpoint,
            &part_id,
            size,
        )?;
        let encoding = data_key.as_ref().map(|_| SEALED_PART);
        txn.execute(statement(
            "INSERT INTO artifact_account(owner) VALUES($1) ON CONFLICT DO NOTHING",
            vec![owner.clone().into()],
        ))
        .await?;
        let reserved = txn
            .query_one(statement(
                "SELECT artifact_reserve_part($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::smallint) AS admitted",
                vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    part_id.clone().into(),
                    owner.clone().into(),
                    (size as i64).into(),
                    count.into(),
                    current.as_ref().map(|(r, _)| *r).into(),
                    current.as_ref().map(|(_, h)| h.clone()).into(),
                    false.into(),
                    encoding.into(),
                ],
            ))
            .await?
            .ok_or(DatabaseArtifactError::ArtifactChanged)?;
        if !reserved.try_get::<bool>("", "admitted")? {
            return Err(DatabaseArtifactError::StorageLimit);
        }

        let mut file = tokio::fs::File::open(snapshot.path())
            .await
            .map_err(io_error)?;
        let mut hasher = Blake3Hasher::new();
        let mut total = 0u64;
        let mut ordinal = 0i32;
        loop {
            let mut buffer = chunk_buffer();
            let mut used = 0;
            while used < buffer.len() {
                let n = file.read(&mut buffer[used..]).await.map_err(io_error)?;
                if n == 0 {
                    break;
                }
                used += n;
            }
            if used == 0 {
                break;
            }
            total += used as u64;
            if total > size {
                return Err(DatabaseArtifactError::StorageLimit);
            }
            buffer.truncate(used);
            hasher.update(&buffer);
            let payload = stored_chunk(data_key.as_ref(), &binding, ordinal, buffer).await?;
            let inserted = txn
                .execute(statement(
                    INSERT_CHUNK,
                    vec![
                        service.into(),
                        space.into(),
                        name.into(),
                        part_id.clone().into(),
                        ordinal.into(),
                        payload.into(),
                    ],
                ))
                .await?;
            if inserted.rows_affected() != 1 {
                return Err(DatabaseArtifactError::ArtifactChanged);
            }
            ordinal += 1;
        }
        if total != size || ordinal != count {
            return Err(DatabaseArtifactError::SizeMismatch {
                part: ArtifactPart::Checkpoint.as_str(),
                expected: size,
                actual: total,
            });
        }
        let cid = hasher.finalize().to_cid(0x55).to_string();
        let sealed = txn
            .execute(statement(
                SEAL_PART_STATE,
                vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    part_id.clone().into(),
                    cid.clone().into(),
                ],
            ))
            .await?;
        if sealed.rows_affected() != 1 {
            return Err(DatabaseArtifactError::ArtifactChanged);
        }
        let revision = current
            .as_ref()
            .map_or(min_revision, |(r, _)| (r + 1).max(min_revision));
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("timestamp");
        let tag = parts_row_tag(
            data_key.as_ref(),
            &RowManifest {
                key: ArtifactKey {
                    service,
                    space,
                    name,
                },
                revision,
                content_hash: &cid,
                size_bytes: size as i64,
                checkpoint: SqlManifestPart {
                    content_hash: &cid,
                    size_bytes: size as i64,
                    encoding,
                },
                delta: None,
            },
        )?;
        let sql = if current.is_some() {
            r#"WITH owner_lock AS MATERIALIZED (SELECT owner FROM artifact_account
 WHERE owner=(SELECT owner FROM artifact_part WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4) FOR UPDATE),
 ready AS (SELECT p.part_id FROM artifact_part p CROSS JOIN owner_lock
 WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='sealed' FOR UPDATE OF p)
UPDATE database_artifact SET checkpoint_part_id=$4,delta_part_id=NULL,
 revision=$5,content_hash=$6,checkpoint_content_hash=$6,size_bytes=$7,
 checkpoint_size_bytes=$7,payload=''::bytea,delta_payload=NULL,
 delta_content_hash=NULL,delta_size_bytes=0,storage_mode='checkpoint-parts-v1',
 payload_encoding=NULL,delta_encoding=NULL,manifest=$9,frozen=false,
 layout_generation=layout_generation+1,updated_at=$8
WHERE service=$1 AND space=$2 AND name=$3
 AND NOT frozen
 AND EXISTS(SELECT 1 FROM ready)"#
        } else {
            r#"WITH owner_lock AS MATERIALIZED (SELECT owner FROM artifact_account
 WHERE owner=(SELECT owner FROM artifact_part WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4) FOR UPDATE),
 ready AS (SELECT p.part_id FROM artifact_part p CROSS JOIN owner_lock
 WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='sealed' FOR UPDATE OF p)
INSERT INTO database_artifact(service,space,name,checkpoint_part_id,revision,content_hash,
 checkpoint_content_hash,size_bytes,checkpoint_size_bytes,payload,backend,storage_mode,
 created_at,updated_at,delta_size_bytes,frozen,layout_generation,manifest)
SELECT $1,$2,$3,$4,$5,$6,$6,$7,$7,''::bytea,'storage.database','checkpoint-parts-v1',$8,$8,0,false,1,$9
FROM ready ON CONFLICT DO NOTHING"#
        };
        if txn
            .execute(statement(
                sql,
                vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    part_id.into(),
                    revision.into(),
                    cid.clone().into(),
                    (size as i64).into(),
                    now.clone().into(),
                    tag.clone().into(),
                ],
            ))
            .await?
            .rows_affected()
            != 1
        {
            return Err(DatabaseArtifactError::ArtifactChanged);
        }
        drop_wal_marks_on(txn, service, space, name).await?;
        Ok(ArtifactMeta {
            revision,
            size_bytes: size as i64,
            content_hash: cid.clone(),
            checkpoint_content_hash: cid,
            checkpoint_size_bytes: size as i64,
            delta_content_hash: None,
            delta_size_bytes: 0,
            updated_at: now,
            storage_mode: "checkpoint-parts-v1".into(),
            backend: "storage.database".into(),
            payload_encoding: None,
            delta_encoding: None,
            manifest: tag,
        })
    }

    pub(super) async fn write_chunk_file(
        &self,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        expected: ArtifactExpectation,
        kind: ArtifactPart,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        if self.conn.get_database_backend() != DbBackend::Postgres {
            return Err(DatabaseArtifactError::IncrementalPersistenceUnsupported);
        }
        if kind == ArtifactPart::Wal && !matches!(expected, ArtifactExpectation::Derived { .. }) {
            return Err(DatabaseArtifactError::StaleLineage);
        }
        let limits = match self.chunk_limits {
            Some(limits) => limits,
            None => {
                let row=self.conn.query_one(statement("SELECT account_limit,artifact_limit FROM artifact_storage_settings WHERE id=1",vec![]))
                    .await?.ok_or(DatabaseArtifactError::IncrementalPersistenceUnsupported)?;
                ChunkLimits {
                    artifact_bytes: row.try_get::<i64>("", "artifact_limit")?.max(0) as u64,
                    account_bytes: row.try_get::<i64>("", "account_limit")?.max(0) as u64,
                }
            }
        };
        let size = snapshot.as_file().metadata().map_err(io_error)?.len();
        if limits.artifact_bytes == 0
            || limits.account_bytes == 0
            || size > limits.artifact_bytes
            || size > i64::MAX as u64
        {
            return Err(DatabaseArtifactError::StorageLimit);
        }
        // The key comes first: a write in a mode other than `off` seals every
        // chunk or fails, never falling back to plaintext (TC-887).
        let data_key = self.write_key(space).await?;
        let encoding = data_key.as_ref().map(|_| SEALED_PART);
        // One statement sends one stored chunk.
        let largest_chunk = stored_chunk_len(size.min(CHUNK_BYTES as u64), data_key.is_some())?;
        self.check_write(usize::try_from(largest_chunk).unwrap_or(usize::MAX))?;
        let space_id: SpaceId = space
            .parse()
            .map_err(|_| DatabaseArtifactError::Backend("invalid artifact space".into()))?;
        let owner = space_id.did().to_string();
        let _large = self.large_transfer_permit(size).await;
        let _ = TRANSFER_STARTED.try_with(|started| {
            started.store(true, std::sync::atomic::Ordering::Release);
        });
        let mut state = self
            .save_state(service, space, name, &owner, limits)
            .await?;
        if !state.limits_set {
            self.configure_chunked_storage().await?;
            state = self
                .save_state(service, space, name, &owner, limits)
                .await?;
        }
        let unused_parts = state.database_due || state.owner_due;
        if state.database_due {
            // Prioritize this database's retired predecessor over the shared
            // collector. Active uploads retain their lease and are never stolen.
            let _ = self
                .reap_owned_parts(
                    &DATABASE_REAP_NEXT,
                    vec![service.into(), space.into(), name.into()],
                    4096,
                    tokio::time::Instant::now() + PREDECESSOR_REAP_BUDGET,
                )
                .await;
        }
        if state.owner_due {
            self.reap_owner_best_effort(&owner).await;
        }
        if unused_parts {
            state = self
                .save_state(service, space, name, &owner, limits)
                .await?;
        }
        let SaveState {
            has_account,
            frozen,
            meta: current,
            checkpoint: mut known_checkpoint,
            ..
        } = state;
        if frozen {
            return Err(DatabaseArtifactError::Frozen);
        }
        expected.check(
            current
                .as_ref()
                .map(|m| (m.revision, m.checkpoint_content_hash.as_str())),
        )?;
        if kind == ArtifactPart::Wal
            && current
                .as_ref()
                .is_none_or(|m| m.storage_mode != "checkpoint-parts-v1")
        {
            return Err(DatabaseArtifactError::MissingCheckpoint);
        }
        let logical_size = if kind == ArtifactPart::Wal {
            size.checked_add(current.as_ref().unwrap().checkpoint_size_bytes.max(0) as u64)
                .ok_or(DatabaseArtifactError::StorageLimit)?
        } else {
            size
        };
        if logical_size > limits.artifact_bytes || logical_size > i64::MAX as u64 {
            return Err(DatabaseArtifactError::StorageLimit);
        }
        let mut random = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let part_id = hex::encode(random);
        let count = i32::try_from(size.div_ceil(CHUNK_BYTES as u64))
            .map_err(|_| DatabaseArtifactError::StorageLimit)?;
        let binding = ChunkBinding::new(service, space, name, kind, &part_id, size)?;
        if !has_account {
            self.conn
                .execute(statement(
                    "INSERT INTO artifact_account(owner) VALUES($1) ON CONFLICT DO NOTHING",
                    vec![owner.clone().into()],
                ))
                .await?;
        }
        let mut cleanup = UploadCleanup {
            repo: self.clone(),
            service: service.into(),
            space: space.into(),
            name: name.into(),
            part_id: part_id.clone(),
            armed: true,
        };
        let reserved = self
            .conn
            .query_one(statement(
                "SELECT artifact_reserve_part($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::smallint) AS admitted",
                vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    part_id.clone().into(),
                    owner.clone().into(),
                    (size as i64).into(),
                    count.into(),
                    current.as_ref().map(|m| m.revision).into(),
                    current
                        .as_ref()
                        .map(|m| m.checkpoint_content_hash.clone())
                        .into(),
                    (kind == ArtifactPart::Wal).into(),
                    encoding.into(),
                ],
            ))
            .await?
            .ok_or(DatabaseArtifactError::ArtifactChanged)?;
        if !reserved.try_get::<bool>("", "admitted")? {
            cleanup.armed = false;
            return Err(DatabaseArtifactError::StorageLimit);
        }

        let mut file = tokio::fs::File::open(snapshot.path())
            .await
            .map_err(io_error)?;
        let mut hasher = Blake3Hasher::new();
        let mut total = 0u64;
        let mut ordinal = 0i32;
        let mut last_lease_refresh = std::time::Instant::now();
        let mut in_flight = FuturesUnordered::new();
        let mut only_chunk = None;
        loop {
            let buffer = read_chunk(&mut file).await?;
            if buffer.is_empty() {
                break;
            }
            total += buffer.len() as u64;
            if total > size {
                return Err(DatabaseArtifactError::StorageLimit);
            }
            hasher.update(&buffer);
            if count == 1 {
                // Sent with the seal, once its hash is known.
                only_chunk = Some(buffer);
                ordinal += 1;
                continue;
            }
            // Periodically refresh the 120s upload lease between waves rather than
            // taking an exclusive row lock on `artifact_part` on every chunk insert.
            if last_lease_refresh.elapsed() >= CHUNK_LEASE_REFRESH_INTERVAL {
                while let Some(res) = in_flight.next().await {
                    res?;
                }
                let refreshed = self
                    .conn
                    .execute(statement(
                        "UPDATE artifact_part SET lease_until=clock_timestamp()+interval '120 seconds' WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='uploading'",
                        vec![
                            service.into(),
                            space.into(),
                            name.into(),
                            part_id.clone().into(),
                        ],
                    ))
                    .await?;
                if refreshed.rows_affected() != 1 {
                    return Err(DatabaseArtifactError::ArtifactChanged);
                }
                last_lease_refresh = std::time::Instant::now();
            }
            let conn = self.conn.clone();
            let svc = service.to_string();
            let spc = space.to_string();
            let nm = name.to_string();
            let pid = part_id.clone();
            let ord = ordinal;
            let chunk_key = data_key.clone();
            let chunk_binding = binding.clone();
            in_flight.push(async move {
                let payload = stored_chunk(chunk_key.as_ref(), &chunk_binding, ord, buffer).await?;
                let inserted = conn
                    .execute(statement(
                        INSERT_CHUNK,
                        vec![
                            svc.into(),
                            spc.into(),
                            nm.into(),
                            pid.into(),
                            ord.into(),
                            payload.into(),
                        ],
                    ))
                    .await?;
                if inserted.rows_affected() != 1 {
                    return Err(DatabaseArtifactError::ArtifactChanged);
                }
                Ok::<(), DatabaseArtifactError>(())
            });
            ordinal += 1;
            if in_flight.len() >= CHUNK_UPLOAD_CONCURRENCY {
                if let Some(res) = in_flight.next().await {
                    res?;
                }
            }
        }
        while let Some(res) = in_flight.next().await {
            res?;
        }
        if total != size || ordinal != count {
            return Err(DatabaseArtifactError::SizeMismatch {
                part: kind.as_str(),
                expected: size,
                actual: total,
            });
        }
        let cid = hasher.finalize().to_cid(0x55).to_string();
        let mut values: Vec<Value> = vec![
            service.into(),
            space.into(),
            name.into(),
            part_id.clone().into(),
        ];
        let seal = match only_chunk {
            Some(plaintext) => {
                values.push(
                    stored_chunk(data_key.as_ref(), &binding, 0, plaintext)
                        .await?
                        .into(),
                );
                INSERT_ONLY_CHUNK_AND_SEAL
            }
            None => SEAL_PART_STATE,
        };
        values.push(cid.clone().into());
        let sealed = self.conn.execute(statement(seal, values)).await?;
        if sealed.rows_affected() != 1 {
            return Err(DatabaseArtifactError::ArtifactChanged);
        }
        let revision = current.as_ref().map_or(1, |m| m.revision + 1);
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("timestamp");
        #[cfg(test)]
        if let Some(barrier) = &self.chunk_publish_barrier {
            barrier.wait().await;
        }
        // One metadata-only statement is the acknowledgement boundary. Parts
        // are already durable and sealed; no transaction spans the transfer.
        // It also drops the old WAL's marks. With a purge fence, only this
        // statement and the fence's live lock share a transaction (TC-2871).
        let checkpoint_hash = if kind == ArtifactPart::Wal {
            current.as_ref().unwrap().checkpoint_content_hash.clone()
        } else {
            cid.clone()
        };
        let content_hash = if kind == ArtifactPart::Wal {
            hash(format!("{checkpoint_hash}:{cid}").as_bytes())
                .to_cid(0x55)
                .to_string()
        } else {
            cid.clone()
        };
        let checkpoint_size = if kind == ArtifactPart::Wal {
            current.as_ref().unwrap().checkpoint_size_bytes
        } else {
            size as i64
        };
        let scope = self.write_scope(space).await?;
        // The account and part locks this takes are released before the
        // upload's cleanup runs, which waits on them only briefly.
        let published = async {
            // A WAL's manifest records the encoding of the checkpoint part it
            // applies to, read before the upload. A re-seal can swap that part
            // for its sealed copy at the same revision while this upload runs;
            // the publish then finds another part, and is retried with the
            // copy's encoding.
            let mut attempts = 0;
            loop {
                let mut known = false;
                let checkpoint_part = if kind != ArtifactPart::Wal {
                    None
                } else if let Some(checkpoint) = known_checkpoint.take() {
                    known = true;
                    Some(checkpoint)
                } else {
                    let previous = current.as_ref().unwrap();
                    let Some(row) = scope
                        .query_one(statement(
                            "SELECT d.checkpoint_part_id,p.encoding,d.manifest IS NULL AS untagged FROM database_artifact d JOIN artifact_part p ON (p.service,p.space,p.name,p.part_id)=(d.service,d.space,d.name,d.checkpoint_part_id) WHERE d.service=$1 AND d.space=$2 AND d.name=$3 AND d.revision=$4 AND d.checkpoint_content_hash=$5",
                            vec![
                                service.into(),
                                space.into(),
                                name.into(),
                                previous.revision.into(),
                                checkpoint_hash.clone().into(),
                            ],
                        ))
                        .await?
                    else {
                        if Self::is_artifact_frozen_on(&scope, service, space, name).await? {
                            return Err(DatabaseArtifactError::Frozen);
                        }
                        return Err(DatabaseArtifactError::StaleLineage);
                    };
                    Some(CheckpointPart {
                        part_id: row.try_get("", "checkpoint_part_id")?,
                        encoding: row.try_get("", "encoding")?,
                        untagged: row.try_get("", "untagged")?,
                    })
                };
                if let Some(checkpoint) = &checkpoint_part {
                    // `strict` tags a WAL only over a checkpoint it would read:
                    // sealed, or plaintext on a tagged row before conversion is
                    // recorded.
                    let view = self.at_rest_view();
                    if !view.legacy_readable()
                        && checkpoint.encoding.is_none()
                        && (checkpoint.untagged || self.strict_reseal_recorded(&view).await?)
                    {
                        if known {
                            // It may have been sealed since.
                            continue;
                        }
                        return Err(DatabaseArtifactError::LegacyPlaintextRefused {
                            part: "checkpoint",
                        });
                    }
                }
                let tag = parts_row_tag(
                    data_key.as_ref(),
                    &RowManifest {
                        key: ArtifactKey {
                            service,
                            space,
                            name,
                        },
                        revision,
                        content_hash: &content_hash,
                        size_bytes: logical_size as i64,
                        checkpoint: SqlManifestPart {
                            content_hash: &checkpoint_hash,
                            size_bytes: checkpoint_size,
                            encoding: checkpoint_part.as_ref().map_or(encoding, |c| c.encoding),
                        },
                        delta: (kind == ArtifactPart::Wal).then_some(SqlManifestPart {
                            content_hash: &cid,
                            size_bytes: size as i64,
                            encoding,
                        }),
                    },
                )?;
                let mut values: Vec<Value> = vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    part_id.clone().into(),
                    revision.into(),
                    cid.clone().into(),
                    (size as i64).into(),
                    now.clone().into(),
                    tag.clone().into(),
                ];
                let (still, write) = if let Some(checkpoint) = checkpoint_part {
                    let previous = current.as_ref().unwrap();
                    values.extend([
                        previous.revision.into(),
                        checkpoint_hash.clone().into(),
                        content_hash.clone().into(),
                        (logical_size as i64).into(),
                        checkpoint.part_id.into(),
                    ]);
                    (
                        WAL_BASE_UNCHANGED,
                        r#"UPDATE database_artifact SET delta_part_id=$4,revision=$5,delta_content_hash=$6,
     delta_size_bytes=$7,updated_at=$8,content_hash=$12,size_bytes=$13,
     delta_payload=NULL,manifest=$9,layout_generation=layout_generation+1
    WHERE service=$1 AND space=$2 AND name=$3 AND revision=$10 AND checkpoint_content_hash=$11
     AND checkpoint_part_id=$14 AND storage_mode='checkpoint-parts-v1'
     AND NOT frozen
     AND EXISTS(SELECT 1 FROM ready)"#,
                    )
                } else if let Some(previous) = &current {
                    values.extend([
                        previous.revision.into(),
                        previous.checkpoint_content_hash.clone().into(),
                    ]);
                    (
                        "true",
                        r#"UPDATE database_artifact SET checkpoint_part_id=$4,delta_part_id=NULL,
     revision=$5,content_hash=$6,checkpoint_content_hash=$6,size_bytes=$7,
     checkpoint_size_bytes=$7,payload=''::bytea,delta_payload=NULL,
     delta_content_hash=NULL,delta_size_bytes=0,storage_mode='checkpoint-parts-v1',
     payload_encoding=NULL,delta_encoding=NULL,manifest=$9,
     layout_generation=layout_generation+1,updated_at=$8
    WHERE service=$1 AND space=$2 AND name=$3 AND revision=$10 AND checkpoint_content_hash=$11
     AND NOT frozen
     AND EXISTS(SELECT 1 FROM ready)"#,
                    )
                } else {
                    (
                        "true",
                        r#"INSERT INTO database_artifact(service,space,name,checkpoint_part_id,revision,content_hash,
     checkpoint_content_hash,size_bytes,checkpoint_size_bytes,payload,backend,storage_mode,
     created_at,updated_at,delta_size_bytes,layout_generation,manifest)
    SELECT $1,$2,$3,$4,$5,$6,$6,$7,$7,''::bytea,'storage.database','checkpoint-parts-v1',$8,$8,0,1,$9
    FROM ready ON CONFLICT DO NOTHING"#,
                    )
                };
                // Either publish replaces the stored WAL, so the old WAL's marks go. A checkpoint
                // truncates the WAL; a chunked WAL part is cumulative and writes no mark of its own,
                // so shadow reads of a chunked database use the whole-WAL `wal-cum-v1` format
                // (safe, but uploads the whole WAL each time).
                let sql = publish_statement(still, write);
                let written = scope
                    .query_one(statement(&sql, values))
                    .await?
                    .ok_or(DatabaseArtifactError::ArtifactChanged)?
                    .try_get_by_index::<i64>(0)?;
                if written == 1 {
                    return Ok::<_, DatabaseArtifactError>(tag);
                }
                if Self::is_artifact_frozen_on(&scope, service, space, name).await? {
                    return Err(DatabaseArtifactError::Frozen);
                }
                attempts += 1;
                if kind != ArtifactPart::Wal || attempts >= 3 {
                    return Err(DatabaseArtifactError::StaleLineage);
                }
            }
        }
        .await;
        let tag = match published {
            Ok(tag) => tag,
            Err(error) => {
                let _ = scope.rollback().await;
                return Err(error);
            }
        };
        scope.commit().await?;
        cleanup.armed = false;
        // Reclamation is outside the publish statement. If this pass cannot
        // finish, the periodic collector keeps the bytes charged until freed.
        // A save that retired no part and found none unused has nothing to free.
        let retired = current
            .as_ref()
            .is_some_and(|m| kind == ArtifactPart::Checkpoint || m.has_delta());
        #[cfg(test)]
        let reclaim = !self.chunk_reclaim_paused;
        #[cfg(not(test))]
        let reclaim = true;
        if reclaim && (retired || unused_parts) {
            self.reap_owner_best_effort(&owner).await;
        }
        Ok(ArtifactMeta {
            revision,
            size_bytes: logical_size as i64,
            content_hash,
            checkpoint_content_hash: checkpoint_hash,
            checkpoint_size_bytes: checkpoint_size,
            delta_content_hash: (kind == ArtifactPart::Wal).then_some(cid),
            delta_size_bytes: if kind == ArtifactPart::Wal {
                size as i64
            } else {
                0
            },
            updated_at: now,
            storage_mode: "checkpoint-parts-v1".into(),
            backend: "storage.database".into(),
            // A parts row keeps its encodings on its parts (TC-887).
            payload_encoding: None,
            delta_encoding: None,
            manifest: tag,
        })
    }

    /// Streams the parts row. `only` limits the read to one part (the shadow
    /// source reads the checkpoint and the WAL separately); `None` delivers the
    /// checkpoint and then the WAL, if any.
    pub(super) async fn read_chunk_layout(
        &self,
        service: &str,
        space: &str,
        name: &str,
        meta: &ArtifactMeta,
        only: Option<ArtifactPart>,
        sink: &mut dyn ArtifactSink,
    ) -> Result<bool, DatabaseArtifactError> {
        if self.conn.get_database_backend() != DbBackend::Postgres
            || meta.storage_mode != "checkpoint-parts-v1"
        {
            return Ok(false);
        }
        // Parts stream in bounded statements, so the single-row read cap does
        // not apply. A sink that keeps the whole artifact in memory still
        // holds it all at once, like a single-row read (TC-2961).
        let _large = if sink.buffers_in_memory() {
            let total = match only {
                Some(ArtifactPart::Checkpoint) => meta.checkpoint_size_bytes,
                Some(ArtifactPart::Wal) => meta.delta_size_bytes,
                None => meta
                    .checkpoint_size_bytes
                    .saturating_add(meta.delta_size_bytes),
            };
            self.large_transfer_permit(u64::try_from(total).unwrap_or(0))
                .await
        } else {
            None
        };
        let row=self.conn.query_one(statement(
            "SELECT checkpoint_part_id,delta_part_id,revision,checkpoint_content_hash,layout_generation,manifest FROM database_artifact WHERE service=$1 AND space=$2 AND name=$3",
            vec![service.into(),space.into(),name.into()],
        )).await?.ok_or(DatabaseArtifactError::ArtifactChanged)?;
        let generation: i64 = row.try_get("", "layout_generation")?;
        let checkpoint: Option<String> = row.try_get("", "checkpoint_part_id")?;
        let wal: Option<String> = row.try_get("", "delta_part_id")?;
        let tag: Option<Vec<u8>> = row.try_get("", "manifest")?;
        // A row with no checkpoint part is a legacy row (a legacy row replaced
        // the parts row after `meta` was read): read it as one. The legacy
        // read's revision/hash guard restarts a stale read.
        let Some(checkpoint) = checkpoint else {
            return Ok(false);
        };
        if row.try_get::<i64>("", "revision")? != meta.revision
            || row.try_get::<String>("", "checkpoint_content_hash")? != meta.checkpoint_content_hash
            || wal.is_some() != meta.has_delta()
        {
            return Err(DatabaseArtifactError::ArtifactChanged);
        }
        let mut parts = vec![(
            ArtifactPart::Checkpoint,
            checkpoint.clone(),
            meta.checkpoint_size_bytes,
            meta.checkpoint_content_hash.clone(),
        )];
        if let Some(part) = &wal {
            parts.push((
                ArtifactPart::Wal,
                part.clone(),
                meta.delta_size_bytes,
                meta.delta_content_hash
                    .clone()
                    .ok_or(DatabaseArtifactError::ArtifactChanged)?,
            ));
        }
        // Every part's record first: the manifest tag covers both parts'
        // encodings and is checked before any byte reaches the sink.
        let mut encodings = Vec::with_capacity(parts.len());
        for (_, part, size, cid) in &parts {
            let record=self.conn.query_one(statement(
                "SELECT size_bytes,chunk_count,content_hash,encoding FROM artifact_part WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='published'",
                vec![service.into(),space.into(),name.into(),part.clone().into()],
            )).await?.ok_or(DatabaseArtifactError::ArtifactChanged)?;
            let count = record.try_get::<i32>("", "chunk_count")?;
            if *size < 0
                || record.try_get::<i64>("", "size_bytes")? != *size
                || record.try_get::<String>("", "content_hash")? != *cid
                || count as u64 != (*size as u64).div_ceil(CHUNK_BYTES as u64)
            {
                return Err(DatabaseArtifactError::ArtifactChanged);
            }
            encodings.push(record.try_get::<Option<i16>>("", "encoding")?);
        }
        let view = self.at_rest_view();
        let mut manifest = RowManifest::of_meta(
            ArtifactKey {
                service,
                space,
                name,
            },
            meta,
        );
        manifest.checkpoint.encoding = encodings[0];
        if let Some(delta) = manifest.delta.as_mut() {
            delta.encoding = encodings.get(1).copied().flatten();
        }
        manifest
            .verify(tag.as_deref(), view.provider.as_deref())
            .await?;
        // `strict` refuses the plaintext parts of a row without a manifest
        // tag, which only mode `off` writes, and once its completion record is
        // stored, every plaintext part, as it refuses legacy single-row
        // payloads. Until then it reads the plaintext parts of a tagged row,
        // which the re-seal pass converts (TC-887).
        let refuse_plaintext = !view.legacy_readable()
            && encodings.iter().any(Option::is_none)
            && (tag.is_none() || self.strict_reseal_recorded(&view).await?);
        let mut reads = Vec::with_capacity(parts.len());
        for ((kind, part, size, cid), encoding) in parts.into_iter().zip(encodings) {
            if only.is_some_and(|only| only != kind) {
                continue;
            }
            let opener = match PayloadEncoding::from_column(encoding)
                .map_err(|error| envelope_error(kind, error))?
            {
                PayloadEncoding::LegacyPlaintext if refuse_plaintext => {
                    tracing::info!(
                        role = kind.as_str(),
                        "Plaintext checkpoint part refused in strict at-rest mode"
                    );
                    return Err(DatabaseArtifactError::LegacyPlaintextRefused {
                        part: kind.as_str(),
                    });
                }
                PayloadEncoding::LegacyPlaintext => None,
                PayloadEncoding::Tce1 => {
                    let Some(provider) = view.provider.clone() else {
                        tracing::info!(
                            role = kind.as_str(),
                            "Sealed database artifact read with no at-rest keys configured"
                        );
                        return Err(DatabaseArtifactError::AtRestUnavailable);
                    };
                    Some(ChunkOpener {
                        provider,
                        binding: ChunkBinding::new(service, space, name, kind, &part, size as u64)?,
                        key: None,
                    })
                }
            };
            reads.push((kind, part, size, cid, opener));
        }
        if reads.is_empty() {
            return Err(DatabaseArtifactError::Sink(
                "the artifact has no WAL delta".into(),
            ));
        }
        for (kind, part, size, cid, mut opener) in reads {
            let count = (size as u64).div_ceil(CHUNK_BYTES as u64) as i32;
            sink.begin_part(kind).await?;
            sink.size_hint(kind, size as u64);
            let mut hasher = Blake3Hasher::new();
            let mut total = 0u64;
            for ordinal in 0..count {
                let row=self.conn.query_one(statement(
                    "SELECT payload FROM artifact_chunk WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND ordinal=$5",
                    vec![service.into(),space.into(),name.into(),part.clone().into(),ordinal.into()],
                )).await?.ok_or(DatabaseArtifactError::ArtifactChanged)?;
                let bytes: Vec<u8> = row.try_get("", "payload")?;
                let expected = (size as u64 - total).min(CHUNK_BYTES as u64);
                let bytes = match opener.as_mut() {
                    Some(opener) => opener.open(ordinal, bytes, expected).await?,
                    None if bytes.len() as u64 != expected => {
                        return Err(DatabaseArtifactError::SizeMismatch {
                            part: kind.as_str(),
                            expected,
                            actual: bytes.len() as u64,
                        });
                    }
                    None => bytes,
                };
                hasher.update(&bytes);
                sink.write(&bytes).await?;
                total += bytes.len() as u64;
            }
            if hasher.finalize().to_cid(0x55).to_string() != cid {
                tracing::warn!(
                    event = "artifact_part_hash_mismatch",
                    "Artifact part integrity check failed"
                );
                return Err(DatabaseArtifactError::HashMismatch {
                    part: kind.as_str(),
                });
            }
            sink.finish_part().await?;
        }
        let logical = match &meta.delta_content_hash {
            Some(delta) => hash(format!("{}:{delta}", meta.checkpoint_content_hash).as_bytes())
                .to_cid(0x55)
                .to_string(),
            None => meta.checkpoint_content_hash.clone(),
        };
        if logical != meta.content_hash {
            return Err(DatabaseArtifactError::HashMismatch { part: "content" });
        }
        let unchanged=self.conn.query_one(statement(
            "SELECT 1 AS present FROM database_artifact WHERE service=$1 AND space=$2 AND name=$3 AND revision=$4 AND checkpoint_content_hash=$5 AND checkpoint_part_id=$6 AND layout_generation=$7 AND delta_part_id IS NOT DISTINCT FROM $8",
            vec![service.into(),space.into(),name.into(),meta.revision.into(),meta.checkpoint_content_hash.clone().into(),checkpoint.into(),generation.into(),wal.into()],
        )).await?.is_some();
        if !unchanged {
            return Err(DatabaseArtifactError::ArtifactChanged);
        }
        Ok(true)
    }

    /// The re-seal pass (TC-887): converts up to `max_parts` published
    /// plaintext checkpoint or WAL parts into sealed copies, one part at a
    /// time, at the pace `state` sets.
    ///
    /// A copy holds the same plaintext (its hash is checked against the
    /// part's before it is published) and is swapped in at the same revision
    /// with a new manifest tag; a write that lands first wins and the copy is
    /// dropped. The copy is charged its stored bytes with no quota check, so
    /// a full account still converts; the overlap ends when the collector
    /// frees the plaintext part. A part that fails is tried again after a
    /// wait that doubles per failure, up to an hour.
    ///
    /// What is converted depends on the mode:
    /// - `encrypt` converts every plaintext part of an unfrozen row, like any
    ///   write it makes after reading the row.
    /// - `strict` converts only the plaintext parts of unfrozen rows whose
    ///   manifest tag verifies: those were written by a node holding the
    ///   space's key. A row without a tag is not converted (strict refuses
    ///   it). Once a walk finds no such part left on any row, frozen ones
    ///   included, the pass stores the completion record
    ///   (`artifact_part_strict`) and every repository sharing this one's
    ///   flag, and every node that reads the record, refuses plaintext parts
    ///   from then on.
    ///
    /// A frozen row (SQL store cutover) is converted once it is unfrozen.
    pub async fn reseal_plaintext_parts(
        &self,
        state: &mut ResealState,
        max_parts: usize,
    ) -> Result<ResealProgress, DatabaseArtifactError> {
        let mut progress = ResealProgress::default();
        if self.conn.get_database_backend() != DbBackend::Postgres {
            self.parts_resealed
                .store(true, std::sync::atomic::Ordering::Release);
            progress.complete = true;
            return Ok(progress);
        }
        let view = self.at_rest_view();
        if view.mode == AtRestMode::Off || !view.encrypting {
            return Err(DatabaseArtifactError::AtRestUnavailable);
        }
        let strict = view.mode == AtRestMode::Strict;
        if strict && self.strict_reseal_recorded(&view).await? {
            progress.complete = true;
            return Ok(progress);
        }
        let mut scanned = 0usize;
        while progress.parts + progress.failures.len() < max_parts && scanned < RESEAL_SCAN_LIMIT {
            let (after, values): (&str, Vec<Value>) = match &state.cursor {
                None => ("", vec![]),
                Some([service, space, name, part]) => (
                    " AND (d.service,d.space,d.name,p.part_id)>($1,$2,$3,$4)",
                    vec![
                        service.clone().into(),
                        space.clone().into(),
                        name.clone().into(),
                        part.clone().into(),
                    ],
                ),
            };
            let sql = format!(
                "SELECT d.service,d.space,d.name,p.part_id FROM artifact_part p JOIN database_artifact d \
                 ON (d.service,d.space,d.name)=(p.service,p.space,p.name) \
                 AND p.part_id IN (d.checkpoint_part_id,d.delta_part_id) \
                 WHERE p.encoding IS NULL AND p.state='published' AND NOT d.frozen{}{after} \
                 ORDER BY d.service,d.space,d.name,p.part_id LIMIT {RESEAL_BATCH}",
                if strict { " AND d.manifest IS NOT NULL" } else { "" },
            );
            let batch = self.conn.query_all(statement(&sql, values)).await?;
            if batch.is_empty() {
                // The walk is over: start again on the next pass.
                state.cursor = None;
                progress.complete = self.reseal_walk_complete(state, strict, &view).await?;
                break;
            }
            for row in batch {
                let key: [String; 4] = [
                    row.try_get("", "service")?,
                    row.try_get("", "space")?,
                    row.try_get("", "name")?,
                    row.try_get("", "part_id")?,
                ];
                scanned += 1;
                let due = state.due(&key[3], std::time::Instant::now());
                state.cursor = Some(key.clone());
                if !due {
                    if scanned >= RESEAL_SCAN_LIMIT {
                        break;
                    }
                    continue;
                }
                let [service, space, name, part_id] = &key;
                match self
                    .reseal_part(service, space, name, part_id, strict, state)
                    .await
                {
                    Ok(Some(bytes)) => {
                        state.retries.remove(part_id);
                        progress.parts += 1;
                        progress.bytes += bytes;
                    }
                    // The row moved on, or the part was taken first: the next
                    // walk sees the row as it is then.
                    Ok(None) => {}
                    Err(DatabaseArtifactError::AtRestUnavailable) => {
                        return Err(DatabaseArtifactError::AtRestUnavailable)
                    }
                    Err(error) => {
                        let class = reseal_failure_class(&error);
                        progress.failures.push(class);
                        let unreadable = matches!(
                            error,
                            DatabaseArtifactError::HashMismatch { .. }
                                | DatabaseArtifactError::SizeMismatch { .. }
                                | DatabaseArtifactError::AtRestIntegrity { .. }
                        );
                        if matches!(class, "busy" | "changed") {
                            // Contention: the next walk tries again.
                        } else {
                            let failures = state.failed(part_id, unreadable);
                            if unreadable {
                                tracing::warn!(
                                    event = "artifact_part_hash_mismatch",
                                    stage = "artifact_part_reseal",
                                    error_class = class,
                                    failures,
                                    "Artifact part integrity check failed"
                                );
                            } else {
                                // Named by the log shipper as `sql_artifact_storage_unavailable`.
                                tracing::warn!(
                                    service = service.as_str(),
                                    stage = "artifact_part_reseal",
                                    error_class = class,
                                    failures,
                                    "Database artifact storage unavailable"
                                );
                            }
                        }
                    }
                }
                if progress.parts + progress.failures.len() >= max_parts
                    || scanned >= RESEAL_SCAN_LIMIT
                {
                    break;
                }
            }
        }
        Ok(progress)
    }

    /// At the end of a walk: whether no part this mode converts is left,
    /// apart from parts that cannot be read as stored. In `strict` that is
    /// recorded (`artifact_part_strict`).
    async fn reseal_walk_complete(
        &self,
        state: &ResealState,
        strict: bool,
        view: &AtRestView,
    ) -> Result<bool, DatabaseArtifactError> {
        let unreadable = state
            .retries
            .values()
            .filter(|retry| retry.unreadable)
            .count();
        let sql = format!(
            "SELECT p.part_id FROM artifact_part p JOIN database_artifact d \
             ON (d.service,d.space,d.name)=(p.service,p.space,p.name) \
             AND p.part_id IN (d.checkpoint_part_id,d.delta_part_id) \
             WHERE p.encoding IS NULL AND p.state='published'{} LIMIT {}",
            if strict {
                " AND d.manifest IS NOT NULL"
            } else {
                ""
            },
            unreadable + 1,
        );
        let left = self.conn.query_all(statement(&sql, vec![])).await?;
        for row in &left {
            if !state.unreadable(&row.try_get::<String>("", "part_id")?) {
                return Ok(false);
            }
        }
        if strict {
            self.record_strict_reseal(view).await?;
        }
        Ok(true)
    }

    /// Plaintext parts rows still point at (see [`ResealCounts`]).
    pub async fn reseal_counts(&self) -> Result<ResealCounts, DatabaseArtifactError> {
        if self.conn.get_database_backend() != DbBackend::Postgres {
            return Ok(ResealCounts::default());
        }
        let row = self
            .conn
            .query_one(statement(
                "SELECT count(*) FILTER (WHERE NOT d.frozen AND d.manifest IS NOT NULL) AS tagged,\
                 count(*) FILTER (WHERE NOT d.frozen AND d.manifest IS NULL) AS untagged,\
                 count(*) FILTER (WHERE d.frozen) AS frozen \
                 FROM artifact_part p JOIN database_artifact d \
                 ON (d.service,d.space,d.name)=(p.service,p.space,p.name) \
                 AND p.part_id IN (d.checkpoint_part_id,d.delta_part_id) \
                 WHERE p.encoding IS NULL AND p.state='published'",
                vec![],
            ))
            .await?
            .ok_or(DatabaseArtifactError::ArtifactChanged)?;
        let count = |column: &str| -> Result<u64, DatabaseArtifactError> {
            Ok(u64::try_from(row.try_get::<i64>("", column)?).unwrap_or(0))
        };
        Ok(ResealCounts {
            tagged: count("tagged")?,
            untagged: count("untagged")?,
            frozen: count("frozen")?,
        })
    }

    /// Whether `strict`'s completion record is stored and valid (or this
    /// process has seen one). Once seen, it stays seen for the process.
    pub(super) async fn strict_reseal_recorded(
        &self,
        view: &AtRestView,
    ) -> Result<bool, DatabaseArtifactError> {
        if self
            .parts_resealed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(true);
        }
        if self.conn.get_database_backend() != DbBackend::Postgres {
            return Ok(false);
        }
        let Some(row) = self
            .conn
            .query_one(statement(
                "SELECT tag FROM artifact_part_strict WHERE id=1",
                vec![],
            ))
            .await?
        else {
            return Ok(false);
        };
        let tag: Vec<u8> = row.try_get("", "tag")?;
        let key = strict_record_key(view)?;
        let valid = tokio::task::spawn_blocking(move || {
            at_rest::open(
                &key,
                &BlobIdentity::SqlPartReseal {
                    state: STRICT_COMPLETE,
                },
                tag,
            )
            .is_ok_and(|opened| opened.is_empty())
        })
        .await
        .map_err(|error| DatabaseArtifactError::Backend(error.to_string()))?;
        if !valid {
            tracing::info!(
                role = "strict_record",
                "Stored strict re-seal record does not verify; the re-seal pass runs again"
            );
            return Ok(false);
        }
        self.parts_resealed
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(true)
    }

    /// Stores `strict`'s completion record, replacing one that does not
    /// verify, and refuses plaintext parts in this process from now on.
    async fn record_strict_reseal(&self, view: &AtRestView) -> Result<(), DatabaseArtifactError> {
        let key = strict_record_key(view)?;
        let tag = at_rest::seal(
            &key,
            &BlobIdentity::SqlPartReseal {
                state: STRICT_COMPLETE,
            },
            Vec::new(),
        )
        .map_err(|_| DatabaseArtifactError::PayloadTooLarge(0))?;
        self.conn
            .execute(statement(
                "INSERT INTO artifact_part_strict(id,tag) VALUES(1,$1) \
                 ON CONFLICT (id) DO UPDATE SET tag=EXCLUDED.tag,recorded_at=statement_timestamp()",
                vec![tag.into()],
            ))
            .await?;
        self.parts_resealed
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Converts one plaintext part and returns its plaintext size; `None`
    /// when the row moved on first, or (`strict`) has no manifest tag.
    async fn reseal_part(
        &self,
        service: &str,
        space: &str,
        name: &str,
        old_part: &str,
        strict: bool,
        state: &mut ResealState,
    ) -> Result<Option<u64>, DatabaseArtifactError> {
        let Some(row) = self
            .conn
            .query_one(statement(
                "SELECT d.revision,d.layout_generation,d.manifest,d.checkpoint_part_id,d.delta_part_id,\
                 c.encoding AS checkpoint_encoding,w.encoding AS delta_encoding,o.size_bytes,o.content_hash,o.owner \
                 FROM database_artifact d \
                 JOIN artifact_part c ON (c.service,c.space,c.name,c.part_id)=(d.service,d.space,d.name,d.checkpoint_part_id) \
                 LEFT JOIN artifact_part w ON (w.service,w.space,w.name,w.part_id)=(d.service,d.space,d.name,d.delta_part_id) \
                 JOIN artifact_part o ON (o.service,o.space,o.name,o.part_id)=(d.service,d.space,d.name,$4) \
                 WHERE d.service=$1 AND d.space=$2 AND d.name=$3 AND NOT d.frozen \
                 AND o.state='published' AND o.encoding IS NULL",
                vec![service.into(), space.into(), name.into(), old_part.into()],
            ))
            .await?
        else {
            return Ok(None);
        };
        let revision: i64 = row.try_get("", "revision")?;
        let generation: i64 = row.try_get("", "layout_generation")?;
        let tag: Option<Vec<u8>> = row.try_get("", "manifest")?;
        if strict && tag.is_none() {
            return Ok(None);
        }
        let checkpoint_part: String = row.try_get("", "checkpoint_part_id")?;
        let delta_part: Option<String> = row.try_get("", "delta_part_id")?;
        let checkpoint_encoding: Option<i16> = row.try_get("", "checkpoint_encoding")?;
        let delta_encoding: Option<i16> = row.try_get("", "delta_encoding")?;
        let size: i64 = row.try_get("", "size_bytes")?;
        let part_hash: String = row.try_get("", "content_hash")?;
        let owner: String = row.try_get("", "owner")?;
        let kind = if checkpoint_part == old_part {
            ArtifactPart::Checkpoint
        } else if delta_part.as_deref() == Some(old_part) {
            ArtifactPart::Wal
        } else {
            return Ok(None);
        };
        let Some(meta) = self.load_meta(service, space, name).await? else {
            return Ok(None);
        };
        let (expected_hash, expected_size) = match kind {
            ArtifactPart::Checkpoint => (
                Some(meta.checkpoint_content_hash.as_str()),
                meta.checkpoint_size_bytes,
            ),
            ArtifactPart::Wal => (meta.delta_content_hash.as_deref(), meta.delta_size_bytes),
        };
        if meta.revision != revision
            || meta.storage_mode != "checkpoint-parts-v1"
            || meta.has_delta() != delta_part.is_some()
            || expected_hash != Some(part_hash.as_str())
            || expected_size != size
            || size < 0
        {
            return Ok(None);
        }
        let view = self.at_rest_view();
        let key = ArtifactKey {
            service,
            space,
            name,
        };
        // The row as stored must verify before it is tagged again, so a pass
        // never turns a changed row into an authenticated one. In `strict`
        // the row also carries a tag (checked above): its plaintext parts were
        // recorded by a node holding the space's key. A row without one was
        // written in mode `off` and is refused, not converted. `encrypt`
        // reads such a row and converts it like any write it makes.
        let mut stored = RowManifest::of_meta(key, &meta);
        stored.checkpoint.encoding = checkpoint_encoding;
        if let Some(delta) = stored.delta.as_mut() {
            delta.encoding = delta_encoding;
        }
        stored
            .verify(tag.as_deref(), view.provider.as_deref())
            .await?;
        let Some(data_key) = self.write_key(space).await? else {
            return Err(DatabaseArtifactError::AtRestUnavailable);
        };
        let mut resealed = RowManifest::of_meta(key, &meta);
        resealed.checkpoint.encoding = if kind == ArtifactPart::Checkpoint {
            Some(SEALED_PART)
        } else {
            checkpoint_encoding
        };
        if let Some(delta) = resealed.delta.as_mut() {
            delta.encoding = if kind == ArtifactPart::Wal {
                Some(SEALED_PART)
            } else {
                delta_encoding
            };
        }
        let new_tag = resealed.seal(&data_key)?;

        let mut random = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let part_id = hex::encode(random);
        let size = size as u64;
        let binding = ChunkBinding::new(service, space, name, kind, &part_id, size)?;
        let mut cleanup = UploadCleanup {
            repo: self.clone(),
            service: service.into(),
            space: space.into(),
            name: name.into(),
            part_id: part_id.clone(),
            armed: true,
        };
        let reserved = self
            .conn
            .query_one(statement(
                "SELECT artifact_reserve_reseal($1,$2,$3,$4,$5) AS admitted",
                vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    part_id.clone().into(),
                    old_part.into(),
                ],
            ))
            .await?
            .ok_or(DatabaseArtifactError::ArtifactChanged)?;
        if !reserved.try_get::<bool>("", "admitted")? {
            cleanup.armed = false;
            return Ok(None);
        }
        let count = binding.chunk_count as i32;
        let mut hasher = Blake3Hasher::new();
        let mut total = 0u64;
        let mut last_lease_refresh = std::time::Instant::now();
        for ordinal in 0..count {
            if last_lease_refresh.elapsed() >= CHUNK_LEASE_REFRESH_INTERVAL {
                let refreshed = self
                    .conn
                    .execute(statement(
                        "UPDATE artifact_part SET lease_until=clock_timestamp()+interval '120 seconds' WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='uploading'",
                        vec![
                            service.into(),
                            space.into(),
                            name.into(),
                            part_id.clone().into(),
                        ],
                    ))
                    .await?;
                if refreshed.rows_affected() != 1 {
                    return Err(DatabaseArtifactError::ArtifactChanged);
                }
                last_lease_refresh = std::time::Instant::now();
            }
            let row = self
                .conn
                .query_one(statement(
                    "SELECT payload FROM artifact_chunk WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND ordinal=$5",
                    vec![
                        service.into(),
                        space.into(),
                        name.into(),
                        old_part.into(),
                        ordinal.into(),
                    ],
                ))
                .await?
                .ok_or(DatabaseArtifactError::ArtifactChanged)?;
            let plaintext: Vec<u8> = row.try_get("", "payload")?;
            let expected = (size - total).min(CHUNK_BYTES as u64);
            state.pacer.take(expected).await;
            if plaintext.len() as u64 != expected {
                return Err(DatabaseArtifactError::SizeMismatch {
                    part: kind.as_str(),
                    expected,
                    actual: plaintext.len() as u64,
                });
            }
            hasher.update(&plaintext);
            total += expected;
            let mut buffer = Vec::with_capacity(sealed_capacity(plaintext.len())?);
            buffer.extend_from_slice(&plaintext);
            drop(plaintext);
            let payload = stored_chunk(Some(&data_key), &binding, ordinal, buffer).await?;
            let inserted = self
                .conn
                .execute(statement(
                    INSERT_CHUNK,
                    vec![
                        service.into(),
                        space.into(),
                        name.into(),
                        part_id.clone().into(),
                        ordinal.into(),
                        payload.into(),
                    ],
                ))
                .await?;
            if inserted.rows_affected() != 1 {
                return Err(DatabaseArtifactError::ArtifactChanged);
            }
        }
        // The pass logs a mismatch with its failure count.
        if hasher.finalize().to_cid(0x55).to_string() != part_hash {
            return Err(DatabaseArtifactError::HashMismatch {
                part: kind.as_str(),
            });
        }
        let sealed = self
            .conn
            .execute(statement(
                SEAL_PART_STATE,
                vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    part_id.clone().into(),
                    part_hash.into(),
                ],
            ))
            .await?;
        if sealed.rows_affected() != 1 {
            return Err(DatabaseArtifactError::ArtifactChanged);
        }
        #[cfg(test)]
        if let Some((reached, resume)) = &state.before_swap {
            reached.notify_one();
            resume.notified().await;
        }
        // The same revision and content: the WAL marks stay.
        let scope = self.marked_write_scope(space).await?;
        let published = scope
            .execute(statement(
                r#"WITH owner_lock AS MATERIALIZED (SELECT owner FROM artifact_account
 WHERE owner=(SELECT owner FROM artifact_part WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4) FOR UPDATE),
 ready AS (SELECT p.part_id FROM artifact_part p CROSS JOIN owner_lock
 WHERE service=$1 AND space=$2 AND name=$3 AND part_id=$4 AND state='sealed' FOR UPDATE OF p)
UPDATE database_artifact SET
 checkpoint_part_id=CASE WHEN checkpoint_part_id=$5 THEN $4 ELSE checkpoint_part_id END,
 delta_part_id=CASE WHEN delta_part_id=$5 THEN $4 ELSE delta_part_id END,
 manifest=$6,layout_generation=layout_generation+1
WHERE service=$1 AND space=$2 AND name=$3 AND revision=$7 AND layout_generation=$8
 AND (checkpoint_part_id=$5 OR delta_part_id=$5)
 AND NOT frozen
 AND EXISTS(SELECT 1 FROM ready)"#,
                vec![
                    service.into(),
                    space.into(),
                    name.into(),
                    part_id.clone().into(),
                    old_part.into(),
                    new_tag.into(),
                    revision.into(),
                    generation.into(),
                ],
            ))
            .await;
        // As for a write: no lock outlives a swap that did not happen.
        let published = match published {
            Ok(result) if result.rows_affected() == 1 => true,
            Ok(_) => false,
            Err(error) => {
                let _ = scope.rollback().await;
                return Err(error.into());
            }
        };
        if !published {
            let _ = scope.rollback().await;
            return Ok(None);
        }
        scope.commit().await?;
        cleanup.armed = false;
        self.reap_owner_best_effort(&owner).await;
        Ok(Some(size))
    }
}

struct UploadCleanup {
    repo: SeaOrmDatabaseArtifactRepository,
    service: String,
    space: String,
    name: String,
    part_id: String,
    armed: bool,
}
impl Drop for UploadCleanup {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let repo = self.repo.clone();
        let values: Vec<Value> = vec![
            self.service.clone().into(),
            self.space.clone().into(),
            self.name.clone().into(),
            self.part_id.clone().into(),
        ];
        runtime.spawn(async move {
            // Publication may have committed despite a lost response: the
            // database checks references before permitting any deletion.
            // `artifact_reap_one` waits 50 ms for the owner's account row,
            // which another write of the same owner can hold. Until it is
            // freed this part keeps its charge and, for a replacement, blocks
            // the next one, so a lock wait is retried; the collector takes
            // the part when its lease ends if the retries run out.
            let mut lock_waits = 0;
            let mut steps = 0;
            while steps < 2048 {
                let row = match repo
                    .conn
                    .query_one(statement(
                        "SELECT artifact_reap_one($1,$2,$3,$4,true) AS progress",
                        values.clone(),
                    ))
                    .await
                {
                    Ok(Some(row)) => row,
                    Err(error)
                        if is_lock_timeout_db_err(&error)
                            && lock_waits < UPLOAD_CLEANUP_LOCK_RETRIES =>
                    {
                        tokio::time::sleep(UPLOAD_CLEANUP_RETRY_BASE * (1 << lock_waits.min(5)))
                            .await;
                        lock_waits += 1;
                        continue;
                    }
                    _ => break,
                };
                if row.try_get::<bool>("", "progress").ok() != Some(true) {
                    break;
                }
                steps += 1;
            }
        });
    }
}

fn io_error(error: std::io::Error) -> DatabaseArtifactError {
    DatabaseArtifactError::Sink(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// How long [`await_staged`] waits for an upload that is still running to
    /// stage its part. An upload that ends early fails the wait at once, so
    /// this only guards against a hang and must cover a slow, loaded runner.
    const STAGE_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

    fn snapshot(bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(bytes).unwrap();
        file
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_owner_reservations_and_integrity() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_owner_reservations_and_integrity",
        )
        .await
        else {
            return;
        };
        let first = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:one";
        let second = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:two";
        let legacy = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        legacy
            .save(
                "sql",
                first,
                "legacy",
                vec![1; 128].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let repo = legacy.clone().with_chunk_limits(Some(ChunkLimits {
            artifact_bytes: CHUNK_BYTES as u64,
            account_bytes: (CHUNK_BYTES + 128) as u64,
        }));
        let payload = vec![7; CHUNK_BYTES];
        let (a, b) = tokio::join!(
            repo.save_snapshot(
                "sql",
                first,
                "main",
                snapshot(&payload),
                ArtifactExpectation::Absent
            ),
            repo.save_snapshot(
                "sql",
                second,
                "main",
                snapshot(&payload),
                ArtifactExpectation::Absent
            ),
        );
        assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
        let (space, refused_space, meta) = match (a, b) {
            (
                Ok(meta),
                Err(DatabaseArtifactError::StorageLimit | DatabaseArtifactError::ReplacementBusy),
            ) => (first, second, meta),
            (
                Err(DatabaseArtifactError::StorageLimit | DatabaseArtifactError::ReplacementBusy),
                Ok(meta),
            ) => (second, first, meta),
            other => panic!("unexpected {other:?}"),
        };
        // Contention can refuse the racing reservation before it checks quota.
        // Once the winner has published, capacity must refuse the other space.
        assert!(matches!(
            repo.save_snapshot(
                "sql",
                refused_space,
                "main",
                snapshot(&payload),
                ArtifactExpectation::Absent,
            )
            .await,
            Err(DatabaseArtifactError::StorageLimit)
        ));
        let reserved = fixture
            .conn
            .query_one(statement(
                "SELECT reserved_bytes FROM artifact_account",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "reserved_bytes")
            .unwrap();
        assert_eq!(reserved, CHUNK_BYTES as i64);
        let mut sink = MemorySink::default();
        read_artifact(&repo, "sql", space, "main", &mut sink)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sink.checkpoint, payload);
        assert!(matches!(
            legacy
                .save(
                    "sql",
                    space,
                    "main",
                    vec![1].into(),
                    ArtifactExpectation::Any
                )
                .await,
            Err(DatabaseArtifactError::StaleLineage)
        ));
        let immutable = fixture
            .conn
            .execute_unprepared("UPDATE artifact_chunk SET payload=decode('00','hex')")
            .await;
        assert!(immutable.is_err(), "sealed bytes must be immutable");
        // Simulate storage corruption under the fixture's administrative role.
        fixture.conn.execute_unprepared("ALTER TABLE artifact_chunk DISABLE TRIGGER artifact_chunk_guard; UPDATE artifact_chunk SET payload=set_byte(payload,0,8); ALTER TABLE artifact_chunk ENABLE TRIGGER artifact_chunk_guard;").await.unwrap();
        let error = repo
            .read_chunks("sql", space, "main", &meta, &mut MemorySink::default())
            .await
            .unwrap_err();
        assert!(
            matches!(error, DatabaseArtifactError::HashMismatch { .. }),
            "{error:?}"
        );
    }
    // ---- sealed parts (TC-887) ----

    fn sealed_source(
        mode: crate::at_rest::AtRestMode,
        encrypting: bool,
    ) -> Arc<crate::at_rest::TestAtRestSource> {
        crate::at_rest::TestAtRestSource::new(
            mode,
            encrypting,
            Some(Arc::new(crate::at_rest::FixedKeyProvider::new([7; 32]))),
        )
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// Each part's encoding, and whether its stored chunks add up to what
    /// `artifact_part_stored_bytes` charges for it.
    async fn parts_by_hash(
        fixture: &crate::test_support::PostgresTestSchema,
    ) -> Vec<(String, Option<i16>, bool)> {
        fixture
            .conn
            .query_all(statement(
                "SELECT p.content_hash,p.encoding,\
                 artifact_part_stored_bytes(p.size_bytes,p.encoding)=\
                 COALESCE((SELECT sum(octet_length(c.payload)) FROM artifact_chunk c \
                 WHERE (c.service,c.space,c.name,c.part_id)=(p.service,p.space,p.name,p.part_id)),0) AS balanced \
                 FROM artifact_part p WHERE p.state='published' ORDER BY p.content_hash",
                vec![],
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| {
                (
                    row.try_get("", "content_hash").unwrap(),
                    row.try_get("", "encoding").unwrap(),
                    row.try_get("", "balanced").unwrap(),
                )
            })
            .collect()
    }

    async fn stored_bytes(fixture: &crate::test_support::PostgresTestSchema, sql: &str) -> i64 {
        fixture
            .conn
            .query_one(statement(&format!("SELECT ({sql})::bigint AS n"), vec![]))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "n")
            .unwrap()
    }

    /// The SQL charge for a sealed part matches the envelope's own size for
    /// each of its chunks.
    #[tokio::test]
    async fn postgres_sealed_part_stored_bytes_match_the_envelope() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_sealed_part_stored_bytes_match_the_envelope",
        )
        .await
        else {
            return;
        };
        let frame = 64 * 1024;
        for size in [
            0,
            1,
            frame - 1,
            frame,
            frame + 1,
            CHUNK_BYTES - 1,
            CHUNK_BYTES,
            CHUNK_BYTES + 1,
            3 * CHUNK_BYTES + 17,
            320 * CHUNK_BYTES,
        ] {
            let mut sealed = 0u64;
            let mut left = size;
            while left > 0 {
                let chunk = left.min(CHUNK_BYTES);
                sealed += crate::at_rest::ciphertext_len(chunk as u64).unwrap();
                left -= chunk;
            }
            assert_eq!(
                stored_bytes(
                    &fixture,
                    &format!("artifact_part_stored_bytes({size},1::smallint)")
                )
                .await,
                sealed as i64,
                "size {size}"
            );
            assert_eq!(
                stored_bytes(
                    &fixture,
                    &format!("artifact_part_stored_bytes({size},NULL)")
                )
                .await,
                size as i64
            );
        }
        assert!(
            fixture
                .conn
                .execute_unprepared(
                    "SELECT artifact_reserve_part('sql','s','n','p','o',1,1,'checkpoint',false,false,2::smallint)"
                )
                .await
                .is_err(),
            "an unknown encoding is refused"
        );
    }

    /// `encrypt` seals every part it writes, reads the plaintext parts written
    /// before it was on, and charges each part what it stores.
    #[tokio::test]
    async fn postgres_encrypt_seals_parts_and_reads_plaintext_ones() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_encrypt_seals_parts_and_reads_plaintext_ones",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:seal";
        let source = sealed_source(AtRestMode::Off, false);
        let mut repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_at_rest(source.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 8 * CHUNK_BYTES as u64,
            }));
        repo.chunk_reclaim_paused = true;
        let expectation = |meta: &ArtifactMeta| ArtifactExpectation::Derived {
            revision: meta.revision,
            checkpoint_content_hash: meta.checkpoint_content_hash.clone(),
        };
        // A plaintext checkpoint from before at-rest was on.
        let checkpoint = pattern(CHUNK_BYTES + 17, 1);
        let first = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&checkpoint),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        assert_eq!(parts_by_hash(&fixture).await.len(), 1);
        assert_eq!(parts_by_hash(&fixture).await[0].1, None);
        // A sealed WAL on top of it.
        source.set(AtRestMode::Encrypt, true);
        let wal = pattern(CHUNK_BYTES + 23, 2);
        let second = repo
            .save_wal_snapshot("sql", space, "main", snapshot(&wal), expectation(&first))
            .await
            .unwrap();
        assert_eq!(second.size_bytes, (checkpoint.len() + wal.len()) as i64);
        let parts = parts_by_hash(&fixture).await;
        let wal_hash = second.delta_content_hash.clone().unwrap();
        for (hash, encoding, balanced) in &parts {
            assert!(balanced, "{hash}");
            let sealed = *hash == wal_hash;
            assert_eq!(*encoding, sealed.then_some(SEALED_PART), "{hash}");
        }
        let plaintext_in_chunks: bool = fixture
            .conn
            .query_one(statement(
                "SELECT bool_or(position($1 in payload)>0) AS found FROM artifact_chunk c \
                 JOIN artifact_part p USING (service,space,name,part_id) WHERE p.encoding=1",
                vec![wal[..64].to_vec().into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "found")
            .unwrap();
        assert!(!plaintext_in_chunks, "a sealed part stores no plaintext");
        let sealed_wal = stored_bytes(
            &fixture,
            &format!("artifact_part_stored_bytes({},1::smallint)", wal.len()),
        )
        .await;
        assert!(sealed_wal > wal.len() as i64);
        assert_eq!(
            ledger(&fixture).await,
            (checkpoint.len() as i64 + sealed_wal, 0),
            "the account is charged the bytes each part stores"
        );
        let mut sink = MemorySink::default();
        read_artifact(&repo, "sql", space, "main", &mut sink)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sink.checkpoint, checkpoint);
        assert_eq!(sink.wal.as_ref(), Some(&wal));
        // A sealed checkpoint replaces both; strict reads it.
        let replacement = pattern(2 * CHUNK_BYTES + 5, 3);
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&replacement),
            expectation(&second),
        )
        .await
        .unwrap();
        source.set(AtRestMode::Strict, true);
        let mut sink = MemorySink::default();
        read_artifact(&repo, "sql", space, "main", &mut sink)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sink.checkpoint, replacement);
        assert_eq!(sink.wal, None);
        repo.chunk_reclaim_paused = false;
        repo.reap_unused_parts(64).await.unwrap();
        let parts = parts_by_hash(&fixture).await;
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].1, Some(SEALED_PART));
        let sealed_replacement = stored_bytes(
            &fixture,
            &format!(
                "artifact_part_stored_bytes({},1::smallint)",
                replacement.len()
            ),
        )
        .await;
        assert_eq!(ledger(&fixture).await, (sealed_replacement, 0));
        // Mode off cannot open sealed parts without the keys.
        source.set(AtRestMode::Off, false);
        source.set_provider(None);
        assert!(matches!(
            read_artifact(&repo, "sql", space, "main", &mut MemorySink::default()).await,
            Err(DatabaseArtifactError::AtRestUnavailable)
        ));
    }

    /// A sealed chunk is bound to its row, part and position: a changed,
    /// reordered or transplanted chunk, or a part relabelled as plaintext,
    /// fails to read.
    #[tokio::test]
    async fn postgres_tampered_or_swapped_sealed_parts_are_rejected() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_tampered_or_swapped_sealed_parts_are_rejected",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:tamper";
        let source = sealed_source(AtRestMode::Encrypt, true);
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_at_rest(source.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 8 * CHUNK_BYTES as u64,
            }));
        let main = pattern(2 * CHUNK_BYTES + 5, 4);
        let other = pattern(2 * CHUNK_BYTES + 5, 5);
        for (name, payload) in [("main", &main), ("other", &other)] {
            repo.save_snapshot(
                "sql",
                space,
                name,
                snapshot(payload),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        }
        let read = || async {
            let mut sink = MemorySink::default();
            read_artifact(&repo, "sql", space, "main", &mut sink)
                .await
                .map(|meta| meta.map(|_| sink.checkpoint))
        };
        assert_eq!(read().await.unwrap().unwrap(), main);
        let saved = "CREATE TABLE saved_chunks AS SELECT * FROM artifact_chunk";
        let restore =
            "DELETE FROM artifact_chunk; INSERT INTO artifact_chunk SELECT * FROM saved_chunks";
        // Simulate storage tampering under the fixture's administrative role.
        let tamper = |sql: &str| {
            format!(
                "ALTER TABLE artifact_chunk DISABLE TRIGGER artifact_chunk_guard; {sql}; \
                 ALTER TABLE artifact_chunk ENABLE TRIGGER artifact_chunk_guard;"
            )
        };
        fixture.conn.execute_unprepared(saved).await.unwrap();
        for (case, sql) in [
            (
                "a changed byte",
                "UPDATE artifact_chunk SET payload=set_byte(payload,100,get_byte(payload,100) # 1) \
                 WHERE name='main' AND ordinal=1",
            ),
            (
                "swapped positions",
                "UPDATE artifact_chunk c SET payload=s.payload FROM saved_chunks s \
                 WHERE c.name='main' AND s.name='main' AND c.ordinal IN (0,1) \
                 AND s.ordinal=1-c.ordinal",
            ),
            (
                "a chunk from another artifact's part",
                "UPDATE artifact_chunk c SET payload=s.payload FROM saved_chunks s \
                 WHERE c.name='main' AND s.name='other' AND c.ordinal=0 AND s.ordinal=0",
            ),
        ] {
            fixture.conn.execute_unprepared(&tamper(sql)).await.unwrap();
            let error = read().await.unwrap_err();
            assert!(
                matches!(
                    error,
                    DatabaseArtifactError::AtRestIntegrity { part: "checkpoint" }
                ),
                "{case}: {error:?}"
            );
            fixture
                .conn
                .execute_unprepared(&tamper(restore))
                .await
                .unwrap();
            assert_eq!(read().await.unwrap().unwrap(), main, "{case}: restored");
        }
        // Relabelling the sealed part as plaintext breaks the row's manifest.
        fixture
            .conn
            .execute_unprepared(
                "ALTER TABLE artifact_part DISABLE TRIGGER USER; \
                 UPDATE artifact_part SET encoding=NULL WHERE name='main'; \
                 ALTER TABLE artifact_part ENABLE TRIGGER USER;",
            )
            .await
            .unwrap();
        let error = read().await.unwrap_err();
        assert!(
            matches!(error, DatabaseArtifactError::AtRestIntegrity { .. }),
            "{error:?}"
        );
    }

    fn derived(meta: &ArtifactMeta) -> ArtifactExpectation {
        ArtifactExpectation::Derived {
            revision: meta.revision,
            checkpoint_content_hash: meta.checkpoint_content_hash.clone(),
        }
    }

    fn freeze(space: &str, frozen: bool) -> String {
        format!("UPDATE database_artifact SET frozen={frozen} WHERE space='{space}'")
    }

    async fn read_parts(
        repo: &SeaOrmDatabaseArtifactRepository,
        space: &str,
    ) -> Result<(ArtifactMeta, MemorySink), DatabaseArtifactError> {
        let mut sink = MemorySink::default();
        let meta = read_artifact(repo, "sql", space, "main", &mut sink)
            .await?
            .expect("the row exists");
        Ok((meta, sink))
    }

    /// Runs passes of `max_parts` until one completes; a pass that only met
    /// contention is run again, as the node's job does. Returns the passes.
    async fn reseal_until_complete(
        repo: &SeaOrmDatabaseArtifactRepository,
        state: &mut ResealState,
        max_parts: usize,
    ) -> usize {
        let mut passes = 0;
        loop {
            passes += 1;
            assert!(passes < 64, "the re-seal pass does not finish");
            match repo.reseal_plaintext_parts(state, max_parts).await {
                Ok(progress) if progress.complete => return passes,
                Ok(progress) => assert!(
                    progress
                        .failures
                        .iter()
                        .all(|class| matches!(*class, "busy" | "changed")),
                    "{progress:?}"
                ),
                Err(DatabaseArtifactError::ReplacementBusy) => {}
                Err(error) => panic!("{error:?}"),
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// Reaps until only `parts` parts are left.
    async fn reap_down_to(
        repo: &SeaOrmDatabaseArtifactRepository,
        fixture: &crate::test_support::PostgresTestSchema,
        parts: i64,
    ) {
        let bound = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            repo.reap_unused_parts_after_lock_timeouts(64)
                .await
                .unwrap();
            let left = stored_bytes(fixture, "SELECT count(*) FROM artifact_part").await;
            if left == parts {
                return;
            }
            assert!(
                tokio::time::Instant::now() < bound,
                "{left} parts left, expected {parts}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    async fn retry_busy<T>(
        mut write: impl FnMut() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, DatabaseArtifactError>> + Send>,
        >,
    ) -> Result<T, DatabaseArtifactError> {
        for _ in 0..100 {
            match write().await {
                Err(DatabaseArtifactError::ReplacementBusy) => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                other => return other,
            }
        }
        Err(DatabaseArtifactError::ReplacementBusy)
    }

    /// `encrypt` converts every plaintext part of unfrozen rows, tagged or
    /// not, at the same revision, even for a full account. A frozen row
    /// waits until it is unfrozen. `encrypt` stores no completion record.
    #[tokio::test]
    async fn postgres_encrypt_reseals_plaintext_parts_of_a_full_account() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_encrypt_reseals_plaintext_parts_of_a_full_account",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:reseal";
        let source = sealed_source(AtRestMode::Off, false);
        let checkpoint = pattern(CHUNK_BYTES + 17, 6);
        let wal = pattern(127, 7);
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_at_rest(source.clone())
            .with_parts_resealed(flag.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                // Full once both parts are written.
                account_bytes: (checkpoint.len() + wal.len()) as u64,
            }));
        let first = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&checkpoint),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let second = repo
            .save_wal_snapshot("sql", space, "main", snapshot(&wal), derived(&first))
            .await
            .unwrap();
        source.set(AtRestMode::Encrypt, true);
        fixture
            .conn
            .execute_unprepared(&freeze(space, true))
            .await
            .unwrap();
        let mut state = ResealState::new(0);
        assert_eq!(
            repo.reseal_plaintext_parts(&mut state, 16).await.unwrap(),
            ResealProgress::default(),
            "a frozen row is not converted and keeps the pass from completing"
        );
        assert_eq!(
            repo.reseal_counts().await.unwrap(),
            ResealCounts {
                frozen: 2,
                ..Default::default()
            }
        );
        fixture
            .conn
            .execute_unprepared(&freeze(space, false))
            .await
            .unwrap();
        assert_eq!(
            repo.reseal_counts().await.unwrap(),
            ResealCounts {
                untagged: 2,
                ..Default::default()
            }
        );
        let passes = reseal_until_complete(&repo, &mut state, 1).await;
        assert!(passes >= 2, "one part per pass");
        assert_eq!(repo.reseal_counts().await.unwrap(), ResealCounts::default());
        assert!(!flag.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            stored_bytes(&fixture, "SELECT count(*) FROM artifact_part_strict").await,
            0
        );
        // The same revision and content, now sealed.
        let (meta, sink) = read_parts(&repo, space).await.unwrap();
        assert_eq!(meta.revision, second.revision);
        assert_eq!(meta.content_hash, second.content_hash);
        assert_eq!(sink.checkpoint, checkpoint);
        assert_eq!(sink.wal.as_ref(), Some(&wal));
        reap_down_to(&repo, &fixture, 2).await;
        let parts = parts_by_hash(&fixture).await;
        assert!(parts
            .iter()
            .all(|(_, encoding, balanced)| *encoding == Some(SEALED_PART) && *balanced));
        let sealed = stored_bytes(
            &fixture,
            &format!(
                "artifact_part_stored_bytes({},1::smallint)+artifact_part_stored_bytes({},1::smallint)",
                checkpoint.len(),
                wal.len()
            ),
        )
        .await;
        assert_eq!(
            ledger(&fixture).await,
            (sealed, 0),
            "the plaintext parts' charge is released once they are reaped"
        );
        // The account is over its cap now that its parts are sealed; a write
        // of the same size still lands, a larger one does not.
        let same = pattern(wal.len(), 8);
        let next = retry_busy(|| {
            let (repo, same, meta) = (repo.clone(), same.clone(), meta.clone());
            Box::pin(async move {
                repo.save_wal_snapshot("sql", space, "main", snapshot(&same), derived(&meta))
                    .await
            })
        })
        .await
        .unwrap();
        assert!(next.revision > meta.revision);
        let grown = pattern(wal.len() + 1, 9);
        let refused = retry_busy(|| {
            let (repo, grown, next) = (repo.clone(), grown.clone(), next.clone());
            Box::pin(async move {
                repo.save_wal_snapshot("sql", space, "main", snapshot(&grown), derived(&next))
                    .await
            })
        })
        .await;
        assert!(
            matches!(refused, Err(DatabaseArtifactError::StorageLimit)),
            "{refused:?}"
        );
    }

    /// `strict` converts only the plaintext parts of rows whose manifest tag
    /// verifies, and refuses the plaintext parts of a row without one from
    /// the start (such a row is what mode `off`, or a part inserted without
    /// the space's key, leaves). Once a walk finds no tagged plaintext part
    /// left it stores its completion record: from then on this process, and
    /// any process that starts later, refuses every plaintext part. A record
    /// that does not verify is not accepted; the pass stores it again.
    #[tokio::test]
    async fn postgres_strict_converts_tagged_rows_and_records_completion() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_strict_converts_tagged_rows_and_records_completion",
        )
        .await
        else {
            return;
        };
        let space = |name: &str| {
            format!("tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:{name}")
        };
        let (tagged, untagged, wal_over_plain, late) = (
            space("tagged"),
            space("untagged"),
            space("wal_over_plain"),
            space("late"),
        );
        let source = sealed_source(AtRestMode::Off, false);
        let limits = Some(ChunkLimits {
            artifact_bytes: 8 * CHUNK_BYTES as u64,
            account_bytes: 64 * CHUNK_BYTES as u64,
        });
        let repository = |flag: Arc<std::sync::atomic::AtomicBool>| {
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
                .with_at_rest(source.clone())
                .with_parts_resealed(flag)
                .with_chunk_limits(limits)
        };
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let repo = repository(flag.clone());
        let checkpoint = pattern(CHUNK_BYTES + 17, 6);
        let wal = pattern(127, 7);
        let save = |space: String, payload: Vec<u8>, after: Option<ArtifactMeta>| {
            let repo = repo.clone();
            async move {
                match after {
                    None => {
                        repo.save_snapshot(
                            "sql",
                            &space,
                            "main",
                            snapshot(&payload),
                            ArtifactExpectation::Absent,
                        )
                        .await
                    }
                    Some(meta) => {
                        repo.save_wal_snapshot(
                            "sql",
                            &space,
                            "main",
                            snapshot(&payload),
                            derived(&meta),
                        )
                        .await
                    }
                }
                .unwrap()
            }
        };
        // Mode off writes untagged rows of plaintext parts.
        let tagged_first = save(tagged.clone(), checkpoint.clone(), None).await;
        let untagged_meta = save(untagged.clone(), checkpoint.clone(), None).await;
        // `encrypt` tags a row over its plaintext checkpoint.
        source.set(AtRestMode::Encrypt, true);
        let tagged_meta = save(tagged.clone(), wal.clone(), Some(tagged_first)).await;
        let wal_first = save(wal_over_plain.clone(), checkpoint.clone(), None).await;
        // A plaintext WAL over a sealed checkpoint leaves the row untagged.
        source.set(AtRestMode::Off, false);
        save(wal_over_plain.clone(), wal.clone(), Some(wal_first)).await;
        source.set(AtRestMode::Strict, true);
        let refused = |part: &'static str| {
            move |result: Result<(ArtifactMeta, MemorySink), DatabaseArtifactError>| {
                matches!(
                    result,
                    Err(DatabaseArtifactError::LegacyPlaintextRefused { part: found }) if found == part
                )
            }
        };
        // Before completion the tagged row reads; untagged rows never do.
        let (_, sink) = read_parts(&repo, &tagged).await.unwrap();
        assert_eq!(sink.checkpoint, checkpoint);
        assert_eq!(sink.wal.as_ref(), Some(&wal));
        assert!(refused("checkpoint")(read_parts(&repo, &untagged).await));
        assert!(refused("wal")(read_parts(&repo, &wal_over_plain).await));
        // Nor does strict tag a WAL over an untagged plaintext checkpoint.
        assert!(matches!(
            repo.save_wal_snapshot(
                "sql",
                &untagged,
                "main",
                snapshot(&wal),
                derived(&untagged_meta)
            )
            .await,
            Err(DatabaseArtifactError::LegacyPlaintextRefused { part: "checkpoint" })
        ));
        assert_eq!(
            repo.reseal_counts().await.unwrap(),
            ResealCounts {
                tagged: 1,
                untagged: 2,
                frozen: 0
            }
        );
        // A frozen tagged row keeps the pass from completing.
        fixture
            .conn
            .execute_unprepared(&freeze(&tagged, true))
            .await
            .unwrap();
        let mut state = ResealState::new(0);
        assert_eq!(
            repo.reseal_plaintext_parts(&mut state, 16).await.unwrap(),
            ResealProgress::default()
        );
        assert!(!flag.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            stored_bytes(&fixture, "SELECT count(*) FROM artifact_part_strict").await,
            0
        );
        fixture
            .conn
            .execute_unprepared(&freeze(&tagged, false))
            .await
            .unwrap();
        reseal_until_complete(&repo, &mut state, 1).await;
        assert!(flag.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            stored_bytes(&fixture, "SELECT count(*) FROM artifact_part_strict").await,
            1
        );
        // The untagged rows' parts are left as they are, and refused.
        assert_eq!(
            repo.reseal_counts().await.unwrap(),
            ResealCounts {
                tagged: 0,
                untagged: 2,
                frozen: 0
            }
        );
        assert!(refused("checkpoint")(read_parts(&repo, &untagged).await));
        assert!(refused("wal")(read_parts(&repo, &wal_over_plain).await));
        let (meta, sink) = read_parts(&repo, &tagged).await.unwrap();
        assert_eq!(meta.revision, tagged_meta.revision);
        assert_eq!(sink.checkpoint, checkpoint);
        assert_eq!(sink.wal.as_ref(), Some(&wal));

        // A tagged row with a plaintext part written after completion.
        source.set(AtRestMode::Off, false);
        let late_first = save(late.clone(), checkpoint.clone(), None).await;
        source.set(AtRestMode::Encrypt, true);
        save(late.clone(), wal.clone(), Some(late_first)).await;
        source.set(AtRestMode::Strict, true);
        // A restarted process reads the record and refuses it.
        let restarted_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let restarted = repository(restarted_flag.clone());
        assert!(refused("checkpoint")(read_parts(&restarted, &late).await));
        assert!(restarted_flag.load(std::sync::atomic::Ordering::SeqCst));
        // Its pass does not start converting again.
        assert_eq!(
            restarted
                .reseal_plaintext_parts(&mut ResealState::new(0), 16)
                .await
                .unwrap(),
            ResealProgress {
                complete: true,
                ..Default::default()
            }
        );
        assert_eq!(repo.reseal_counts().await.unwrap().tagged, 1);

        // A changed record is not accepted, so the pass runs again and
        // stores a valid one.
        fixture
            .conn
            .execute_unprepared(
                "UPDATE artifact_part_strict SET \
                 tag=set_byte(tag,octet_length(tag)-1,get_byte(tag,octet_length(tag)-1) # 1)",
            )
            .await
            .unwrap();
        let changed = repository(Arc::new(std::sync::atomic::AtomicBool::new(false)));
        assert!(!changed
            .strict_reseal_recorded(&changed.at_rest_view())
            .await
            .unwrap());
        reseal_until_complete(&changed, &mut ResealState::new(0), 16).await;
        assert_eq!(repo.reseal_counts().await.unwrap().tagged, 0);
        let checked = repository(Arc::new(std::sync::atomic::AtomicBool::new(false)));
        assert!(checked
            .strict_reseal_recorded(&checked.at_rest_view())
            .await
            .unwrap());
        assert!(refused("checkpoint")(read_parts(&checked, &untagged).await));
        let (_, sink) = read_parts(&checked, &late).await.unwrap();
        assert_eq!(sink.checkpoint, checkpoint);
    }

    /// A write that lands while a re-seal copy waits to be swapped in wins:
    /// the swap finds the row moved on, and the copy is dropped with its
    /// charge.
    #[tokio::test]
    async fn postgres_reseal_yields_to_a_racing_write() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_reseal_yields_to_a_racing_write",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:race";
        let source = sealed_source(AtRestMode::Off, false);
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_at_rest(source.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 64 * CHUNK_BYTES as u64,
            }));
        let first = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&pattern(CHUNK_BYTES + 17, 12)),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        source.set(AtRestMode::Encrypt, true);
        let reached = Arc::new(tokio::sync::Notify::new());
        let resume = Arc::new(tokio::sync::Notify::new());
        let mut state = ResealState::new(0);
        state.before_swap = Some((reached.clone(), resume.clone()));
        let pass = tokio::spawn({
            let repo = repo.clone();
            async move { repo.reseal_plaintext_parts(&mut state, 1).await }
        });
        reached.notified().await;
        let replacement = pattern(CHUNK_BYTES + 3, 13);
        let written = retry_busy(|| {
            let (repo, replacement, first) = (repo.clone(), replacement.clone(), first.clone());
            Box::pin(async move {
                repo.save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&replacement),
                    derived(&first),
                )
                .await
            })
        })
        .await
        .unwrap();
        resume.notify_one();
        let progress = pass.await.unwrap().unwrap();
        assert_eq!(progress.parts, 0, "{progress:?}");
        assert!(progress.failures.is_empty(), "{progress:?}");
        let (meta, sink) = read_parts(&repo, space).await.unwrap();
        assert_eq!(meta.revision, written.revision);
        assert_eq!(sink.checkpoint, replacement);
        reap_down_to(&repo, &fixture, 1).await;
        let parts = parts_by_hash(&fixture).await;
        assert_eq!(parts[0].1, Some(SEALED_PART));
        let sealed = stored_bytes(
            &fixture,
            &format!(
                "artifact_part_stored_bytes({},1::smallint)",
                replacement.len()
            ),
        )
        .await;
        assert_eq!(ledger(&fixture).await, (sealed, 0));
    }

    /// TC-4642: a WAL save reads the checkpoint's part before its upload. A
    /// re-seal that swaps the checkpoint and records completion meanwhile
    /// does not refuse the save, whose tag names the sealed copy.
    #[tokio::test]
    async fn postgres_wal_save_publishes_over_a_checkpoint_resealed_meanwhile() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_wal_save_publishes_over_a_checkpoint_resealed_meanwhile",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:swap";
        for mode in [AtRestMode::Encrypt, AtRestMode::Strict] {
            fixture
                .conn
                .execute_unprepared("DELETE FROM database_artifact")
                .await
                .unwrap();
            let source = sealed_source(AtRestMode::Off, false);
            let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
                .with_at_rest(source.clone())
                .with_chunk_limits(Some(ChunkLimits {
                    artifact_bytes: 8 * CHUNK_BYTES as u64,
                    account_bytes: 64 * CHUNK_BYTES as u64,
                }));
            let first = repo
                .save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&pattern(4096, 3)),
                    ArtifactExpectation::Absent,
                )
                .await
                .unwrap();
            // `encrypt` tags the row over its plaintext checkpoint.
            source.set(AtRestMode::Encrypt, true);
            let second = repo
                .save_wal_snapshot("sql", space, "main", snapshot(&[5; 90]), derived(&first))
                .await
                .unwrap();
            source.set(mode, true);
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let mut racing = repo.clone();
            racing.chunk_publish_barrier = Some(barrier.clone());
            let mut upload = tokio::spawn(async move {
                racing
                    .save_wal_snapshot("sql", space, "main", snapshot(&[6; 70]), derived(&second))
                    .await
            });
            await_replacement(&fixture, &mut upload).await;
            reseal_until_complete(&repo, &mut ResealState::new(0), 8).await;
            barrier.wait().await;
            let saved = upload.await.unwrap().unwrap();
            source.set(AtRestMode::Strict, true);
            let (meta, sink) = read_parts(&repo, space).await.unwrap();
            assert_eq!(meta, saved, "{mode:?}");
            assert_eq!(sink.checkpoint, pattern(4096, 3));
            assert_eq!(sink.wal.unwrap(), [6; 70]);
        }
    }

    /// A re-seal copy left behind by a process that stopped mid-copy keeps
    /// its charge until its lease runs out; the collector then frees it and
    /// a later pass converts the part.
    #[tokio::test]
    async fn postgres_reseal_copy_left_mid_copy_is_reaped_after_its_lease() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_reseal_copy_left_mid_copy_is_reaped_after_its_lease",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:crash";
        let copy = "0000000000000000000000000000c0de";
        let source = sealed_source(AtRestMode::Off, false);
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_at_rest(source.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 64 * CHUNK_BYTES as u64,
            }));
        let checkpoint = pattern(2 * CHUNK_BYTES + 5, 10);
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&checkpoint),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        source.set(AtRestMode::Encrypt, true);
        // The copy is reserved and its first chunk written; then the process
        // stops.
        let admitted: bool = fixture
            .conn
            .query_one(statement(
                "SELECT artifact_reserve_reseal('sql',$1,'main',$2,\
                 (SELECT checkpoint_part_id FROM database_artifact WHERE space=$1)) AS admitted",
                vec![space.into(), copy.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "admitted")
            .unwrap();
        assert!(admitted);
        fixture
            .conn
            .execute(statement(
                INSERT_CHUNK,
                vec![
                    "sql".into(),
                    space.into(),
                    "main".into(),
                    copy.into(),
                    0i32.into(),
                    vec![1u8; 64].into(),
                ],
            ))
            .await
            .unwrap();
        let sealed = stored_bytes(
            &fixture,
            &format!(
                "artifact_part_stored_bytes({},1::smallint)",
                checkpoint.len()
            ),
        )
        .await;
        assert_eq!(
            ledger(&fixture).await,
            (checkpoint.len() as i64 + sealed, 0)
        );
        // While its lease holds, the collector leaves it.
        repo.reap_unused_parts_after_lock_timeouts(64)
            .await
            .unwrap();
        assert_eq!(
            stored_bytes(&fixture, "SELECT count(*) FROM artifact_part").await,
            2
        );
        fixture
            .conn
            .execute(statement(
                "UPDATE artifact_part SET lease_until=clock_timestamp()-interval '1 second' \
                 WHERE part_id=$1",
                vec![copy.into()],
            ))
            .await
            .unwrap();
        reap_down_to(&repo, &fixture, 1).await;
        assert_eq!(ledger(&fixture).await, (checkpoint.len() as i64, 0));
        reseal_until_complete(&repo, &mut ResealState::new(0), 16).await;
        reap_down_to(&repo, &fixture, 1).await;
        let parts = parts_by_hash(&fixture).await;
        assert_eq!(parts[0].1, Some(SEALED_PART));
        assert!(parts[0].2);
        assert_eq!(ledger(&fixture).await, (sealed, 0));
        let (_, sink) = read_parts(&repo, space).await.unwrap();
        assert_eq!(sink.checkpoint, checkpoint);
    }

    /// A part whose stored bytes do not match its hash fails its copy: the
    /// pass reports it, waits before trying it again, and does not count it
    /// as left to convert. The failed copy is dropped.
    #[tokio::test]
    async fn postgres_reseal_backs_off_a_part_that_fails_its_hash() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_reseal_backs_off_a_part_that_fails_its_hash",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:mismatch";
        let source = sealed_source(AtRestMode::Off, false);
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_at_rest(source.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 64 * CHUNK_BYTES as u64,
            }));
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&pattern(CHUNK_BYTES + 17, 11)),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        // Simulate storage corruption under the fixture's administrative role.
        fixture
            .conn
            .execute_unprepared(
                "ALTER TABLE artifact_chunk DISABLE TRIGGER artifact_chunk_guard; \
                 UPDATE artifact_chunk SET payload=set_byte(payload,0,get_byte(payload,0) # 1) \
                 WHERE ordinal=0; \
                 ALTER TABLE artifact_chunk ENABLE TRIGGER artifact_chunk_guard;",
            )
            .await
            .unwrap();
        source.set(AtRestMode::Encrypt, true);
        let mut state = ResealState::new(0);
        let progress = repo.reseal_plaintext_parts(&mut state, 16).await.unwrap();
        assert_eq!(progress.parts, 0);
        assert_eq!(progress.failures, vec!["hash_mismatch"]);
        assert_eq!(state.failing_parts(), 1);
        // Not tried again yet; nothing else is left to convert.
        assert_eq!(
            repo.reseal_plaintext_parts(&mut state, 16).await.unwrap(),
            ResealProgress {
                complete: true,
                ..Default::default()
            }
        );
        assert_eq!(state.failing_parts(), 1);
        assert_eq!(repo.reseal_counts().await.unwrap().untagged, 1);
        reap_down_to(&repo, &fixture, 1).await;
        assert_eq!(ledger(&fixture).await, ((CHUNK_BYTES + 17) as i64, 0));
    }

    /// A rewrite no larger than what it replaces is admitted when sealing
    /// it puts a full account over its cap; a larger one is not.
    #[tokio::test]
    async fn postgres_encrypt_admits_a_same_size_rewrite_at_cap() {
        use crate::at_rest::AtRestMode;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_encrypt_admits_a_same_size_rewrite_at_cap",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:cap";
        let size = CHUNK_BYTES + 17;
        let source = sealed_source(AtRestMode::Off, false);
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_at_rest(source.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: size as u64,
            }));
        let first = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&pattern(size, 14)),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        source.set(AtRestMode::Encrypt, true);
        let same = pattern(size, 15);
        let second = repo
            .save_snapshot("sql", space, "main", snapshot(&same), derived(&first))
            .await
            .unwrap();
        let (_, sink) = read_parts(&repo, space).await.unwrap();
        assert_eq!(sink.checkpoint, same);
        let grown = pattern(size + 1, 16);
        let refused = retry_busy(|| {
            let (repo, grown, second) = (repo.clone(), grown.clone(), second.clone());
            Box::pin(async move {
                repo.save_snapshot("sql", space, "main", snapshot(&grown), derived(&second))
                    .await
            })
        })
        .await;
        assert!(
            matches!(refused, Err(DatabaseArtifactError::StorageLimit)),
            "{refused:?}"
        );
    }

    /// The pacer lets one chunk through at once and then holds the rate.
    #[tokio::test]
    async fn reseal_pacer_holds_its_rate() {
        let mut pacer = Pacer::new(4 * CHUNK_BYTES as u64);
        let started = std::time::Instant::now();
        pacer.take(CHUNK_BYTES as u64).await;
        assert!(started.elapsed() < std::time::Duration::from_millis(200));
        pacer.take(2 * CHUNK_BYTES as u64).await;
        assert!(started.elapsed() >= std::time::Duration::from_millis(400));
        let mut unpaced = Pacer::new(0);
        let started = std::time::Instant::now();
        unpaced.take(u64::MAX / 2).await;
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }

    /// A failed upload frees its reservation itself, also while another
    /// write of the same owner holds the account row for longer than one
    /// lock wait. Until then its part, a replacement, refuses the next write.
    #[tokio::test]
    async fn postgres_failed_upload_cleanup_waits_out_an_account_lock() {
        use sea_orm::TransactionTrait;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_failed_upload_cleanup_waits_out_an_account_lock",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:cleanup";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 8192,
            }),
        );
        let first = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[1; 128]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let mut racing = repo.clone();
        racing.chunk_publish_barrier = Some(barrier.clone());
        let expected = derived(&first);
        let mut upload = tokio::spawn(async move {
            racing
                .save_wal_snapshot("sql", space, "main", snapshot(&[2; 64]), expected)
                .await
        });
        await_staged(
            &fixture,
            "SELECT 1 AS ready FROM artifact_part WHERE state='sealed'",
            &mut upload,
        )
        .await;
        // The row moves on under the upload, which then publishes nothing.
        fixture
            .conn
            .execute_unprepared(
                "ALTER TABLE database_artifact DISABLE TRIGGER artifact_metadata_guard; \
                 ALTER TABLE database_artifact DISABLE TRIGGER artifact_layout_guard; \
                 UPDATE database_artifact SET revision=revision+1; \
                 ALTER TABLE database_artifact ENABLE TRIGGER artifact_layout_guard; \
                 ALTER TABLE database_artifact ENABLE TRIGGER artifact_metadata_guard;",
            )
            .await
            .unwrap();
        let holder = fixture.conn.begin().await.unwrap();
        holder
            .execute_unprepared("SELECT 1 FROM artifact_account FOR UPDATE")
            .await
            .unwrap();
        barrier.wait().await;
        let outcome = upload.await.unwrap();
        assert!(
            matches!(outcome, Err(DatabaseArtifactError::StaleLineage)),
            "{outcome:?}"
        );
        // Several of the cleanup's 50 ms lock waits pass.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        holder.commit().await.unwrap();
        // No collector runs: the cleanup frees the part and its charge.
        let bound = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let left = stored_bytes(&fixture, "SELECT count(*) FROM artifact_part").await;
            if left == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < bound,
                "{left} parts left; the failed upload still holds its reservation"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            stored_bytes(&fixture, "SELECT reserved_bytes FROM artifact_account").await,
            128
        );
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&[3; 128]),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
    }

    /// What a statement of a save does, for the tests that follow one.
    fn save_step(sql: &str) -> &'static str {
        for (text, step) in [
            ("AS limits_set", "state"),
            ("INSERT INTO artifact_account", "account"),
            ("artifact_reserve_part", "reserve"),
            ("RETURNING octet_length(payload)", "chunk and seal"),
            ("INSERT INTO artifact_chunk", "chunk"),
            ("SET state='sealed'", "seal"),
            ("database_artifact SET", "publish"),
            ("INSERT INTO database_artifact", "publish"),
            ("artifact_reap_one", "free"),
        ] {
            if sql.contains(text) {
                return step;
            }
        }
        panic!("unexpected statement in a save: {sql}")
    }

    /// TC-4642: the statements of a save, each one round trip outside any
    /// transaction. The reservation always precedes the first chunk, and the
    /// replaced parts are freed after the publish.
    #[tokio::test]
    async fn postgres_chunked_save_round_trips() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_chunked_save_round_trips").await
        else {
            return;
        };
        let steps = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = steps.clone();
        let mut conn = fixture.connect(4).await;
        conn.set_metric_callback(move |info| {
            log.lock().unwrap().push(save_step(&info.statement.sql));
        });
        let repo =
            SeaOrmDatabaseArtifactRepository::new(conn).with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 64 << 20,
                account_bytes: 256 << 20,
            }));
        let collector = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_chunk_limits(repo.chunk_limits);
        collector.configure_chunked_storage().await.unwrap();
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:trips";
        let taken = || std::mem::take(&mut *steps.lock().unwrap());

        let mut meta = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[1; 128]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        assert_eq!(
            taken(),
            ["state", "account", "reserve", "chunk and seal", "publish"]
        );
        // The first WAL replaces nothing; every later one frees the last.
        let mut expected = vec!["state", "reserve", "chunk and seal", "publish"];
        for byte in 2..5 {
            meta = repo
                .save_wal_snapshot("sql", space, "main", snapshot(&[byte; 64]), derived(&meta))
                .await
                .unwrap();
            assert_eq!(taken(), expected);
            expected = vec!["state", "reserve", "chunk and seal", "publish", "free"];
            // The next save finds nothing left over from this one.
            collector
                .reap_unused_parts_after_lock_timeouts(16)
                .await
                .unwrap();
        }
        // Three chunks over a one-chunk checkpoint and its WAL.
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&pattern(2 * CHUNK_BYTES + 5, 7)),
            derived(&meta),
        )
        .await
        .unwrap();
        // Freeing both has a time limit; what is left is the collector's.
        let taken = taken();
        let (save, freed) = taken.split_at(7);
        assert_eq!(
            save,
            ["state", "reserve", "chunk", "chunk", "chunk", "seal", "publish"]
        );
        assert!(matches!(freed, ["free"] | ["free", "free"]), "{freed:?}");
    }

    /// TC-4642: after every single statement of a save the database holds the
    /// old content or the new one, every stored part is charged exactly once,
    /// and a save that starts from there leaves only its own charge.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn postgres_chunked_save_is_consistent_after_every_statement() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_save_is_consistent_after_every_statement",
        )
        .await
        else {
            return;
        };
        let limits = Some(ChunkLimits {
            artifact_bytes: 1024,
            account_bytes: 8192,
        });
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:steps";
        let repo =
            SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(limits);
        let mut meta = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[1; 128]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        for (stops_after, last) in ["state", "reserve", "chunk and seal", "publish", "free"]
            .into_iter()
            .enumerate()
        {
            meta = repo
                .save_wal_snapshot("sql", space, "main", snapshot(&[2; 64]), derived(&meta))
                .await
                .unwrap();
            repo.reap_unused_parts_after_lock_timeouts(16)
                .await
                .unwrap();
            // A thread with its own runtime and connections that parks for
            // good after the statement, so nothing else of the save runs.
            let mut conn = fixture.connect(2).await;
            let (parked, reached) = tokio::sync::oneshot::channel();
            let parked = std::sync::Mutex::new(Some(parked));
            let sent = std::sync::atomic::AtomicUsize::new(0);
            conn.set_metric_callback(move |info| {
                if sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == stops_after {
                    let parked = parked.lock().unwrap().take().unwrap();
                    parked.send(save_step(&info.statement.sql)).unwrap();
                    loop {
                        std::thread::park();
                    }
                }
            });
            let node = SeaOrmDatabaseArtifactRepository::new(conn).with_chunk_limits(limits);
            let expected = derived(&meta);
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(node.save_wal_snapshot(
                        "sql",
                        space,
                        "main",
                        snapshot(&[3; 32]),
                        expected,
                    ))
            });
            assert_eq!(reached.await.unwrap(), last);

            let (stored, content) = read_parts(&repo, space).await.unwrap();
            let published = stops_after >= 3;
            assert_eq!(stored.revision, meta.revision + i64::from(published));
            assert_eq!(content.checkpoint, [1; 128], "after {last}");
            let wal = if published { vec![3; 32] } else { vec![2; 64] };
            assert_eq!(content.wal.unwrap(), wal, "after {last}");
            let charged = "SELECT reserved_bytes FROM artifact_account";
            assert_eq!(
                stored_bytes(&fixture, charged).await,
                stored_bytes(
                    &fixture,
                    "SELECT sum(artifact_part_stored_bytes(size_bytes,encoding)) FROM artifact_part"
                )
                .await,
                "after {last}"
            );

            fixture
                .conn
                .execute_unprepared(
                    "UPDATE artifact_part SET lease_until=clock_timestamp()-interval '1 second' \
                     WHERE state<>'published'",
                )
                .await
                .unwrap();
            meta = repo
                .save_wal_snapshot("sql", space, "main", snapshot(&[4; 48]), derived(&stored))
                .await
                .unwrap();
            repo.reap_unused_parts_after_lock_timeouts(16)
                .await
                .unwrap();
            assert_eq!(ledger(&fixture).await, (128 + 48, 0), "after {last}");
            assert_eq!(
                stored_bytes(&fixture, "SELECT count(*) FROM artifact_chunk").await,
                2
            );
        }
    }

    /// Reserves a part of `size` bytes for a new database and stores `chunks`,
    /// whatever their lengths.
    async fn staged_part(
        conn: &sea_orm::DatabaseConnection,
        space: &str,
        name: &str,
        part: &str,
        size: i64,
        encoding: Option<i16>,
        chunks: &[usize],
    ) {
        let key = || -> Vec<Value> { vec!["sql".into(), space.into(), name.into(), part.into()] };
        let mut values = key();
        values.extend([
            size.into(),
            ((size as usize).div_ceil(CHUNK_BYTES) as i32).into(),
            encoding.into(),
        ]);
        let reserved = conn
            .query_one(statement(
                "SELECT artifact_reserve_part($1,$2,$3,$4,artifact_owner($2),$5,$6,NULL,NULL,false,$7::smallint) AS admitted",
                values,
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(reserved.try_get::<bool>("", "admitted").unwrap());
        for (ordinal, len) in chunks.iter().enumerate() {
            let mut values = key();
            values.extend([(ordinal as i32).into(), vec![7u8; *len].into()]);
            let stored = conn.execute(statement(INSERT_CHUNK, values)).await.unwrap();
            assert_eq!(stored.rows_affected(), 1);
        }
    }

    /// TC-4642: a part is sealed only when its stored bytes are exactly the
    /// reserved ones, neither fewer nor more, by both statements that seal.
    #[tokio::test]
    async fn postgres_chunked_part_seals_only_with_the_reserved_bytes() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_part_seals_only_with_the_reserved_bytes",
        )
        .await
        else {
            return;
        };
        let conn = &fixture.conn;
        SeaOrmDatabaseArtifactRepository::new(conn.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 64 * CHUNK_BYTES as u64,
            }))
            .configure_chunked_storage()
            .await
            .unwrap();
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:seal";
        conn.execute(statement(
            "INSERT INTO artifact_account(owner) VALUES(artifact_owner($1))",
            vec![space.into()],
        ))
        .await
        .unwrap();
        // One sealed chunk of 64 plaintext bytes stores 64 + 64 + 16.
        for (encoding, reserved) in [(None, 64usize), (Some(SEALED_PART), 144)] {
            for (len, seals) in [
                (reserved - 1, false),
                (reserved + 1, false),
                (reserved, true),
            ] {
                let part = format!("one-{encoding:?}-{len}");
                staged_part(conn, space, &part, &part, 64, encoding, &[]).await;
                let sealed = conn
                    .execute(statement(
                        INSERT_ONLY_CHUNK_AND_SEAL,
                        vec![
                            "sql".into(),
                            space.into(),
                            part.clone().into(),
                            part.clone().into(),
                            vec![7u8; len].into(),
                            "hash".into(),
                        ],
                    ))
                    .await
                    .unwrap();
                assert_eq!(sealed.rows_affected(), u64::from(seals), "{part}");
            }
        }
        for (last, seals) in [(4, false), (6, false), (5, true)] {
            let part = format!("two-{last}");
            staged_part(
                conn,
                space,
                &part,
                &part,
                CHUNK_BYTES as i64 + 5,
                None,
                &[CHUNK_BYTES, last],
            )
            .await;
            let sealed = conn
                .execute(statement(
                    SEAL_PART_STATE,
                    vec![
                        "sql".into(),
                        space.into(),
                        part.clone().into(),
                        part.clone().into(),
                        "hash".into(),
                    ],
                ))
                .await
                .unwrap();
            assert_eq!(sealed.rows_affected(), u64::from(seals), "{part}");
        }
    }

    /// TC-4642: a save whose publish finds another writer's database changes
    /// nothing of it, and keeps the marks of the WAL stored there.
    #[tokio::test]
    async fn postgres_chunked_publish_after_another_writer_keeps_its_wal_marks() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_publish_after_another_writer_keeps_its_wal_marks",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:kept-marks";
        let winner = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 8192,
            }),
        );
        winner.configure_chunked_storage().await.unwrap();
        // Two first saves of one database; the other one waits to publish.
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let mut other = winner.clone();
        other.chunk_publish_barrier = Some(barrier.clone());
        let mut upload = tokio::spawn(async move {
            other
                .save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[9; 40]),
                    ArtifactExpectation::Absent,
                )
                .await
        });
        await_staged(
            &fixture,
            "SELECT 1 AS ready FROM artifact_part WHERE state='sealed'",
            &mut upload,
        )
        .await;
        let first = winner
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[1; 128]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let stored = winner
            .save_wal_snapshot("sql", space, "main", snapshot(&[2; 64]), derived(&first))
            .await
            .unwrap();
        fixture
            .conn
            .execute(statement(
                "INSERT INTO sql_wal_mark(service,space,name,revision,checkpoint_content_hash,wal_end_bytes,wal_prefix_sha256) VALUES('sql',$1,'main',$2,$3,64,$4)",
                vec![
                    space.into(),
                    stored.revision.into(),
                    stored.checkpoint_content_hash.clone().into(),
                    "ab".repeat(32).into(),
                ],
            ))
            .await
            .unwrap();

        barrier.wait().await;
        let outcome = upload.await.unwrap();
        assert!(
            matches!(outcome, Err(DatabaseArtifactError::StaleLineage)),
            "{outcome:?}"
        );
        let marks = fixture
            .conn
            .query_one(statement(
                "SELECT count(*) AS marks FROM sql_wal_mark WHERE space=$1",
                vec![space.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "marks")
            .unwrap();
        assert_eq!(marks, 1);
        let (meta, content) = read_parts(&winner, space).await.unwrap();
        assert_eq!(meta, stored);
        assert_eq!(content.checkpoint, vec![1; 128]);
        assert_eq!(content.wal.unwrap(), vec![2; 64]);
    }

    /// TC-4642: one pass frees every unused part of its scope, chunk by
    /// chunk, and no part outside it.
    #[tokio::test]
    async fn postgres_chunked_free_pass_ends_only_when_its_scope_is_free() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_free_pass_ends_only_when_its_scope_is_free",
        )
        .await
        else {
            return;
        };
        let conn = &fixture.conn;
        let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone()).with_chunk_limits(Some(
            ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 64 * CHUNK_BYTES as u64,
            },
        ));
        repo.configure_chunked_storage().await.unwrap();
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:free";
        let owner = space.parse::<SpaceId>().unwrap().did().to_string();
        conn.execute(statement(
            "INSERT INTO artifact_account(owner) VALUES($1)",
            vec![owner.clone().into()],
        ))
        .await
        .unwrap();
        for name in ["main", "other"] {
            // The part of one chunk is the older one, so that a pass has to go
            // on after a part that is done and after a chunk of one that is not.
            let one = format!("{name}-one");
            staged_part(conn, space, name, &one, 64, None, &[64]).await;
            let three = format!("{name}-three");
            let size = 2 * CHUNK_BYTES + 5;
            let chunks = [CHUNK_BYTES, CHUNK_BYTES, 5];
            staged_part(conn, space, name, &three, size as i64, None, &chunks).await;
        }
        conn.execute_unprepared(
            "UPDATE artifact_part SET lease_until=clock_timestamp()-CASE WHEN chunk_count=1 THEN interval '2 minutes' ELSE interval '1 minute' END",
        )
        .await
        .unwrap();
        let left = || async {
            conn.query_all(statement(
                "SELECT part_id FROM artifact_part ORDER BY 1",
                vec![],
            ))
            .await
            .unwrap()
            .iter()
            .map(|row| row.try_get::<String>("", "part_id").unwrap())
            .collect::<Vec<_>>()
        };
        let soon = || tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        assert_eq!(left().await.len(), 4);
        repo.reap_owned_parts(
            &DATABASE_REAP_NEXT,
            vec!["sql".into(), space.into(), "main".into()],
            64,
            soon(),
        )
        .await
        .unwrap();
        assert_eq!(left().await, ["other-one", "other-three"]);
        repo.reap_owned_parts(&OWNER_REAP_NEXT, vec![owner.into()], 64, soon())
            .await
            .unwrap();
        assert!(left().await.is_empty());
        assert_eq!(ledger(&fixture).await, (0, 0));
    }

    /// TC-4642: two nodes save over the same revision at once. One publishes,
    /// the other is refused, and only the winner's bytes stay charged.
    #[tokio::test]
    async fn postgres_chunked_two_writers_publish_one_save_and_one_charge() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_two_writers_publish_one_save_and_one_charge",
        )
        .await
        else {
            return;
        };
        let node = |conn| {
            SeaOrmDatabaseArtifactRepository::new(conn).with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 8192,
            }))
        };
        let (left, right) = (
            node(fixture.connect(2).await),
            node(fixture.connect(2).await),
        );
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:writers";
        let mut meta = left
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[1; 128]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        for round in 1..=20u8 {
            let expected = ArtifactExpectation::Derived {
                revision: meta.revision,
                checkpoint_content_hash: meta.checkpoint_content_hash.clone(),
            };
            let (a, b) = tokio::join!(
                left.save_wal_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[round; 40]),
                    expected.clone()
                ),
                right.save_wal_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[100 + round; 60]),
                    expected
                ),
            );
            let (won, wal) = match (a, b) {
                (Ok(won), Err(_)) => (won, vec![round; 40]),
                (Err(_), Ok(won)) => (won, vec![100 + round; 60]),
                other => panic!("round {round}: {other:?}"),
            };
            assert_eq!(won.revision, meta.revision + 1);
            let (stored, content) = read_parts(&left, space).await.unwrap();
            assert_eq!(stored, won);
            assert_eq!(content.wal.unwrap(), wal, "round {round}");
            // A refused upload that had reserved frees its part by itself, and
            // the collector what neither save freed within its time.
            let bound = tokio::time::Instant::now() + STAGE_BOUND;
            while ledger(&fixture).await != (128 + wal.len() as i64, 0) {
                assert!(
                    tokio::time::Instant::now() < bound,
                    "round {round}: {:?}",
                    ledger(&fixture).await
                );
                let _ = left.reap_unused_parts(16).await;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            meta = won;
        }
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_publish_cas_race_and_reclamation() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_publish_cas_race_and_reclamation",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:race";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 8192,
            }),
        );
        let legacy = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        let base = legacy
            .save(
                "sql",
                space,
                "main",
                vec![0; 128].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let expected = ArtifactExpectation::Derived {
            revision: base.revision,
            checkpoint_content_hash: base.checkpoint_content_hash,
        };
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let mut racing = repo.clone();
        racing.chunk_publish_barrier = Some(barrier.clone());
        let mut upload = tokio::spawn(async move {
            racing
                .save_snapshot("sql", space, "main", snapshot(&[1; 128]), expected)
                .await
        });
        await_staged(
            &fixture,
            "SELECT 1 AS ready FROM artifact_part WHERE state='sealed'",
            &mut upload,
        )
        .await;
        let second = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[2; 128]),
                ArtifactExpectation::Any,
            )
            .await;
        assert!(
            matches!(second, Err(DatabaseArtifactError::ReplacementBusy)),
            "second replacement must refuse: {second:?}"
        );
        // Administrative failure injection changes the base after reservation,
        // modelling a late stale publication independently of the credit fence.
        fixture.conn.execute_unprepared("ALTER TABLE database_artifact DISABLE TRIGGER artifact_metadata_guard; UPDATE database_artifact SET revision=revision+1; ALTER TABLE database_artifact ENABLE TRIGGER artifact_metadata_guard;").await.unwrap();
        barrier.wait().await;
        let outcome = upload.await.unwrap();
        assert!(
            matches!(outcome, Err(DatabaseArtifactError::StaleLineage)),
            "stale publication was admitted: {outcome:?}"
        );
        // The stale upload's cleanup runs in the background. Its part still
        // marks the row as being replaced, so wait until it is gone: past
        // this point every write must be admitted.
        reap_down_to(&repo, &fixture, 0).await;
        // Replacements must not accumulate quota charges or deleted bytes.
        for byte in 3..15 {
            repo.save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[byte; 128]),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
        }
        repo.reap_unused_parts(256).await.unwrap();
        let reserved = fixture
            .conn
            .query_one(statement(
                "SELECT reserved_bytes FROM artifact_account",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "reserved_bytes")
            .unwrap();
        assert_eq!(reserved, 128);
        fixture
            .conn
            .execute_unprepared("DELETE FROM database_artifact")
            .await
            .unwrap();
        repo.reap_unused_parts(64).await.unwrap();
        let state=fixture.conn.query_one(statement("SELECT reserved_bytes,(SELECT count(*)::bigint FROM artifact_chunk) AS chunks FROM artifact_account",vec![])).await.unwrap().unwrap();
        assert_eq!(state.try_get::<i64>("", "reserved_bytes").unwrap(), 0);
        assert_eq!(state.try_get::<i64>("", "chunks").unwrap(), 0);
        // A process crash after reservation/first chunk: the next pass fences
        // the expired upload, deletes it and releases its charge.
        fixture.conn.execute_unprepared(&format!("UPDATE artifact_account SET reserved_bytes=512; INSERT INTO artifact_part(service,space,name,part_id,owner,size_bytes,chunk_count,lease_until) SELECT 'sql','{space}','crashed','0123456789abcdef',owner,512,1,clock_timestamp()-interval '1 second' FROM artifact_account; INSERT INTO artifact_chunk SELECT service,space,name,part_id,0,decode(repeat('00',512),'hex') FROM artifact_part;")).await.unwrap();
        repo.reap_unused_parts(64).await.unwrap();
        assert_eq!(
            fixture
                .conn
                .query_one(statement(
                    "SELECT reserved_bytes FROM artifact_account",
                    vec![]
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get::<i64>("", "reserved_bytes")
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_exact_owner_and_legacy_duckdb_quota() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_exact_owner_and_legacy_duckdb_quota",
        )
        .await
        else {
            return;
        };
        let parent = "tinycloud:web:example.com:notes";
        let child = "tinycloud:web:example.com:alice:notes";
        let legacy = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        for space in [parent, child] {
            legacy
                .save(
                    "duckdb",
                    space,
                    "main",
                    vec![1; 600].into(),
                    ArtifactExpectation::Absent,
                )
                .await
                .unwrap();
        }
        let repo = legacy.clone().with_chunk_limits(Some(ChunkLimits {
            artifact_bytes: 1024,
            account_bytes: 1000,
        }));
        repo.configure_chunked_storage().await.unwrap();
        let owners = fixture
            .conn
            .query_all(statement(
                "SELECT owner,legacy_bytes FROM artifact_account ORDER BY owner",
                vec![],
            ))
            .await
            .unwrap();
        assert_eq!(owners.len(), 2);
        assert_eq!(
            owners[0].try_get::<String>("", "owner").unwrap(),
            "did:web:example.com"
        );
        assert_eq!(
            owners[1].try_get::<String>("", "owner").unwrap(),
            "did:web:example.com:alice"
        );
        assert!(owners
            .iter()
            .all(|row| row.try_get::<i64>("", "legacy_bytes").unwrap() == 600));
        legacy
            .save(
                "duckdb",
                parent,
                "second",
                vec![2; 400].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let refused = legacy
            .save(
                "duckdb",
                parent,
                "third",
                vec![3; 1].into(),
                ArtifactExpectation::Absent,
            )
            .await;
        assert!(
            matches!(refused, Err(DatabaseArtifactError::StorageLimit)),
            "{refused:?}"
        );
        legacy
            .save(
                "duckdb",
                child,
                "second",
                vec![4; 400].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn postgres_chunked_checkpoint_cancelled_upload_releases_reservation() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_cancelled_upload_releases_reservation",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:cancel";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 1024,
            }),
        );
        let mut blocked = repo.clone();
        blocked.chunk_publish_barrier = Some(std::sync::Arc::new(tokio::sync::Barrier::new(2)));
        let mut upload = tokio::spawn(async move {
            blocked
                .save_snapshot(
                    "sql",
                    space,
                    "cancelled",
                    snapshot(&[9; 512]),
                    ArtifactExpectation::Absent,
                )
                .await
        });
        await_staged(
            &fixture,
            "SELECT 1 AS ready FROM artifact_part WHERE state='sealed'",
            &mut upload,
        )
        .await;
        upload.abort();
        assert!(upload.await.unwrap_err().is_cancelled());
        let bound = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let charge = fixture
                .conn
                .query_one(statement(
                    "SELECT reserved_bytes FROM artifact_account",
                    vec![],
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get::<i64>("", "reserved_bytes")
                .unwrap();
            if charge == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < bound,
                "cancelled reservation was not released"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(repo
            .load_meta("sql", space, "cancelled")
            .await
            .unwrap()
            .is_none());
        repo.save_snapshot(
            "sql",
            space,
            "retry",
            snapshot(&[10; 1024]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn postgres_chunked_checkpoint_at_quota_replacement_credit() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_at_quota_replacement_credit",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:credit";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 512,
            }),
        );
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&[1; 512]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let grow = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[2; 513]),
                ArtifactExpectation::Any,
            )
            .await;
        assert!(
            matches!(grow, Err(DatabaseArtifactError::StorageLimit)),
            "{grow:?}"
        );
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let mut blocked = repo.clone();
        blocked.chunk_publish_barrier = Some(barrier.clone());
        let mut shrink = tokio::spawn(async move {
            blocked
                .save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[3; 256]),
                    ArtifactExpectation::Any,
                )
                .await
        });
        await_replacement(&fixture, &mut shrink).await;
        let second = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[4; 128]),
                ArtifactExpectation::Any,
            )
            .await;
        assert!(matches!(
            second,
            Err(DatabaseArtifactError::ReplacementBusy)
        ));
        // Pending shrinkage cannot fund another database, then be aborted.
        let other = repo
            .save_snapshot(
                "sql",
                space,
                "other",
                snapshot(&[5; 1]),
                ArtifactExpectation::Absent,
            )
            .await;
        assert!(matches!(other, Err(DatabaseArtifactError::StorageLimit)));
        barrier.wait().await;
        assert_eq!(shrink.await.unwrap().unwrap().size_bytes, 256);
        repo.save_snapshot(
            "sql",
            space,
            "other",
            snapshot(&[6; 256]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let row = fixture
            .conn
            .query_one(statement(
                "SELECT reserved_bytes,credit_bytes FROM artifact_account",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "reserved_bytes").unwrap(), 512);
        assert_eq!(row.try_get::<i64>("", "credit_bytes").unwrap(), 0);
    }
    async fn ledger(fixture: &crate::test_support::PostgresTestSchema) -> (i64, i64) {
        let row = fixture
            .conn
            .query_one(statement(
                "SELECT reserved_bytes,credit_bytes FROM artifact_account",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap();
        (
            row.try_get("", "reserved_bytes").unwrap(),
            row.try_get("", "credit_bytes").unwrap(),
        )
    }

    async fn await_replacement<T: std::fmt::Debug>(
        fixture: &crate::test_support::PostgresTestSchema,
        upload: &mut tokio::task::JoinHandle<T>,
    ) {
        await_staged(
            fixture,
            "SELECT 1 AS ready FROM artifact_part WHERE replacing AND state='sealed'",
            upload,
        )
        .await;
    }

    /// Waits until `staged`, a query, returns a row: the spawned `upload`
    /// has sealed its part and waits at its publish barrier. If the upload
    /// ends first, this fails at once with the upload's outcome, so a write
    /// that was refused is reported as such rather than as a timeout.
    async fn await_staged<T: std::fmt::Debug>(
        fixture: &crate::test_support::PostgresTestSchema,
        staged: &str,
        upload: &mut tokio::task::JoinHandle<T>,
    ) {
        let started = tokio::time::Instant::now();
        loop {
            if fixture
                .conn
                .query_one(statement(staged, vec![]))
                .await
                .unwrap()
                .is_some()
            {
                return;
            }
            if upload.is_finished() {
                panic!(
                    "the upload ended before it staged its part: {:?}",
                    upload.await
                );
            }
            assert!(
                started.elapsed() < STAGE_BOUND,
                "the upload is still running but has not staged its part after {:?}",
                started.elapsed()
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_shrink_abort_and_staging_crash() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_shrink_abort_and_staging_crash",
        )
        .await
        else {
            return;
        };
        let space =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:abort-credit";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 512,
            }),
        );
        let base = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[1; 512]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        for _ in 0..3 {
            let mut blocked = repo.clone();
            blocked.chunk_publish_barrier = Some(std::sync::Arc::new(tokio::sync::Barrier::new(2)));
            let mut upload = tokio::spawn(async move {
                blocked
                    .save_snapshot(
                        "sql",
                        space,
                        "main",
                        snapshot(&[2; 256]),
                        ArtifactExpectation::Any,
                    )
                    .await
            });
            await_replacement(&fixture, &mut upload).await;
            assert_eq!(ledger(&fixture).await, (768, 256));
            upload.abort();
            assert!(upload.await.unwrap_err().is_cancelled());
            let bound = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while ledger(&fixture).await != (512, 0) {
                assert!(tokio::time::Instant::now() < bound);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        // An owner process disappears after a partial chunk upload; there is
        // no Rust drop guard in the crashed process to do this cleanup.
        let owner = space.parse::<SpaceId>().unwrap().did().to_string();
        let admitted = fixture
            .conn
            .query_one(statement(
                "SELECT artifact_reserve('sql',$1,'main','crashed-credit',$2,256,1,$3,$4) AS ok",
                vec![
                    space.into(),
                    owner.into(),
                    base.revision.into(),
                    base.checkpoint_content_hash.into(),
                ],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<bool>("", "ok")
            .unwrap();
        assert!(admitted);
        fixture.conn.execute(statement("INSERT INTO artifact_chunk SELECT service,space,name,part_id,0,$1 FROM artifact_part WHERE part_id='crashed-credit'",vec![vec![3u8;128].into()])).await.unwrap();
        repo.reap_unused_parts(64).await.unwrap();
        assert_eq!(
            ledger(&fixture).await,
            (768, 256),
            "unexpired upload stays charged"
        );
        fixture.conn.execute_unprepared("UPDATE artifact_part SET lease_until=clock_timestamp()-interval '1 second' WHERE part_id='crashed-credit'").await.unwrap();
        repo.reap_unused_parts(64).await.unwrap();
        assert_eq!(ledger(&fixture).await, (512, 0));
        assert!(fixture
            .conn
            .query_one(statement(
                "SELECT 1 FROM artifact_chunk WHERE part_id='crashed-credit'",
                vec![]
            ))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_delete_during_staging_fences_publish() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_delete_during_staging_fences_publish",
        )
        .await
        else {
            return;
        };
        let space =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:delete-credit";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 512,
            }),
        );
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&[1; 512]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let mut blocked = repo.clone();
        blocked.chunk_publish_barrier = Some(barrier.clone());
        let mut upload = tokio::spawn(async move {
            blocked
                .save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[2; 256]),
                    ArtifactExpectation::Any,
                )
                .await
        });
        await_replacement(&fixture, &mut upload).await;
        fixture
            .conn
            .execute_unprepared("DELETE FROM database_artifact")
            .await
            .unwrap();
        assert_eq!(
            ledger(&fixture).await,
            (768, 0),
            "all physical parts stay charged after deletion"
        );
        barrier.wait().await;
        assert!(matches!(
            upload.await.unwrap(),
            Err(DatabaseArtifactError::StaleLineage)
        ));
        // Drop cleanup and the collector may contend on the owner's row.
        // A bounded collection pass is best effort; require eventual reclamation.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while ledger(&fixture).await != (0, 0) {
                let _ = repo.reap_unused_parts(64).await;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("deleted and aborted parts must release all quota");
        assert_eq!(ledger(&fixture).await, (0, 0));
        assert!(repo
            .load_meta("sql", space, "main")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_publish_credit_waits_for_physical_deletion() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_publish_credit_waits_for_physical_deletion",
        )
        .await
        else {
            return;
        };
        let space =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:physical-credit";
        let old = CHUNK_BYTES + 64;
        let new = 256 * 1024;
        let mut repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 2 * CHUNK_BYTES as u64,
                account_bytes: old as u64,
            }));
        repo.chunk_reclaim_paused = true;
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&vec![1; old]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let old_part = fixture
            .conn
            .query_one(statement(
                "SELECT checkpoint_part_id FROM database_artifact",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<String>("", "checkpoint_part_id")
            .unwrap();
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&vec![2; new]),
            ArtifactExpectation::Any,
        )
        .await
        .unwrap();
        assert_eq!(ledger(&fixture).await, ((old + new) as i64, new as i64));
        let args = vec![
            "sql".into(),
            space.into(),
            "main".into(),
            old_part.clone().into(),
        ];
        fixture
            .conn
            .query_one(statement(
                "SELECT artifact_reap_one($1,$2,$3,$4)",
                args.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(
            ledger(&fixture).await,
            ((old + new) as i64, new as i64),
            "partial deletion must not free quota"
        );
        fixture
            .conn
            .query_one(statement("SELECT artifact_reap_one($1,$2,$3,$4)", args))
            .await
            .unwrap();
        assert_eq!(ledger(&fixture).await, (new as i64, 0));
        assert!(fixture
            .conn
            .query_one(statement(
                "SELECT 1 FROM artifact_chunk WHERE part_id=$1",
                vec![old_part.into()]
            ))
            .await
            .unwrap()
            .is_none());
        repo.save_snapshot(
            "sql",
            space,
            "other",
            snapshot(&vec![3; old - new]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn postgres_chunked_checkpoint_over_cap_owner_can_shrink() {
        for initially_chunked in [false, true] {
            let Some(fixture) = crate::test_support::PostgresTestSchema::new(
                "postgres_chunked_checkpoint_over_cap_owner_can_shrink",
            )
            .await
            else {
                return;
            };
            let space =
                "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:over-cap";
            let legacy = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
            if initially_chunked {
                let initial = legacy.clone().with_chunk_limits(Some(ChunkLimits {
                    artifact_bytes: 1024,
                    account_bytes: 1024,
                }));
                initial
                    .save_snapshot(
                        "sql",
                        space,
                        "main",
                        snapshot(&[1; 512]),
                        ArtifactExpectation::Absent,
                    )
                    .await
                    .unwrap();
            } else {
                legacy
                    .save(
                        "sql",
                        space,
                        "main",
                        vec![1; 512].into(),
                        ArtifactExpectation::Absent,
                    )
                    .await
                    .unwrap();
            }
            let capped = legacy.with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 128,
            }));
            capped.configure_chunked_storage().await.unwrap();
            capped
                .save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[2; 512]),
                    ArtifactExpectation::Any,
                )
                .await
                .unwrap();
            capped
                .save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[3; 400]),
                    ArtifactExpectation::Any,
                )
                .await
                .unwrap();
            let growth = capped
                .save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[4; 401]),
                    ArtifactExpectation::Any,
                )
                .await;
            assert!(matches!(growth, Err(DatabaseArtifactError::StorageLimit)));
            capped
                .save_snapshot(
                    "sql",
                    space,
                    "main",
                    snapshot(&[5; 128]),
                    ArtifactExpectation::Any,
                )
                .await
                .unwrap();
            capped.reap_unused_parts(64).await.unwrap();
            assert_eq!(ledger(&fixture).await, (128, 0));
        }
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_multi_chunk_abort_keeps_charge_until_gone() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_multi_chunk_abort_keeps_charge_until_gone",
        )
        .await
        else {
            return;
        };
        let space =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:abort-chunks";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 4 * CHUNK_BYTES as u64,
                account_bytes: 4 * CHUNK_BYTES as u64,
            }),
        );
        let base = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&vec![1; CHUNK_BYTES]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let owner = space.parse::<SpaceId>().unwrap().did().to_string();
        let stage_size = 2 * CHUNK_BYTES + 64;
        let admitted = fixture
            .conn
            .query_one(statement(
                "SELECT artifact_reserve('sql',$1,'main','multi-abort',$2,$3,3,$4,$5) AS ok",
                vec![
                    space.into(),
                    owner.into(),
                    (stage_size as i64).into(),
                    base.revision.into(),
                    base.checkpoint_content_hash.into(),
                ],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<bool>("", "ok")
            .unwrap();
        assert!(admitted);
        for (ordinal, size) in [CHUNK_BYTES, CHUNK_BYTES, 64].into_iter().enumerate() {
            fixture.conn.execute(statement("INSERT INTO artifact_chunk SELECT service,space,name,part_id,$1,$2 FROM artifact_part WHERE part_id='multi-abort'",vec![(ordinal as i32).into(),vec![2u8;size].into()])).await.unwrap();
        }
        for remaining in [2, 1] {
            fixture
                .conn
                .query_one(statement(
                    "SELECT artifact_reap_one('sql',$1,'main','multi-abort',true)",
                    vec![space.into()],
                ))
                .await
                .unwrap();
            assert_eq!(
                ledger(&fixture).await,
                ((CHUNK_BYTES + stage_size) as i64, CHUNK_BYTES as i64)
            );
            let n = fixture
                .conn
                .query_one(statement(
                    "SELECT count(*)::bigint AS n FROM artifact_chunk WHERE part_id='multi-abort'",
                    vec![],
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get::<i64>("", "n")
                .unwrap();
            assert_eq!(n, remaining);
        }
        fixture
            .conn
            .query_one(statement(
                "SELECT artifact_reap_one('sql',$1,'main','multi-abort',true)",
                vec![space.into()],
            ))
            .await
            .unwrap();
        assert_eq!(ledger(&fixture).await, (CHUNK_BYTES as i64, 0));
        assert!(fixture
            .conn
            .query_one(statement(
                "SELECT 1 FROM artifact_chunk WHERE part_id='multi-abort'",
                vec![]
            ))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_concurrent_legacy_quota_is_atomic() {
        use sea_orm::TransactionTrait;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_concurrent_legacy_quota_is_atomic",
        )
        .await
        else {
            return;
        };
        let first = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:legacy-one";
        let second = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:legacy-two";
        let legacy = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        for i in 0..8 {
            legacy
                .save(
                    if i % 2 == 0 { "sql" } else { "duckdb" },
                    if i % 2 == 0 { first } else { second },
                    &format!("db-{i}"),
                    vec![].into(),
                    ArtifactExpectation::Absent,
                )
                .await
                .unwrap();
        }
        legacy
            .clone()
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 512,
            }))
            .configure_chunked_storage()
            .await
            .unwrap();
        let blocker = fixture.connect(1).await;
        let held = blocker.begin().await.unwrap();
        held.query_one(statement(
            "SELECT owner FROM artifact_account FOR UPDATE",
            vec![],
        ))
        .await
        .unwrap();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let tasks = (0..8)
            .map(|i| {
                let repo = legacy.clone();
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    repo.save(
                        if i % 2 == 0 { "sql" } else { "duckdb" },
                        if i % 2 == 0 { first } else { second },
                        &format!("db-{i}"),
                        vec![7; 256].into(),
                        ArtifactExpectation::Any,
                    )
                    .await
                })
            })
            .collect::<Vec<_>>();
        let observer = fixture.connect(1).await;
        let bound = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let n=observer.query_one(statement("SELECT count(DISTINCT l.pid)::bigint AS n FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE l.relation='artifact_account'::regclass AND l.mode='RowExclusiveLock' AND l.granted AND a.wait_event_type='Lock'",vec![])).await.unwrap().unwrap().try_get::<i64>("","n").unwrap();
            if n >= 4 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < bound,
                "legacy writers did not overlap at owner lock: {n}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        held.rollback().await.unwrap();
        let mut admitted = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => admitted += 1,
                Err(DatabaseArtifactError::StorageLimit) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(
            admitted, 2,
            "concurrent legacy quota check admitted too many writes"
        );
        let state=fixture.conn.query_one(statement("SELECT legacy_bytes,(SELECT sum(size_bytes)::bigint FROM database_artifact) AS live FROM artifact_account",vec![])).await.unwrap().unwrap();
        assert_eq!(state.try_get::<i64>("", "legacy_bytes").unwrap(), 512);
        assert_eq!(state.try_get::<i64>("", "live").unwrap(), 512);
    }

    #[tokio::test]
    async fn postgres_chunked_checkpoint_reclaim_is_owner_scoped_and_best_effort() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_reclaim_is_owner_scoped_and_best_effort",
        )
        .await
        else {
            return;
        };
        let space =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:isolated-reap";
        let owner = space.parse::<SpaceId>().unwrap().did().to_string();
        let other = "did:pkh:eip155:1:0x0000000000000000000000000000000000000002";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 4096,
            }),
        );
        repo.configure_chunked_storage().await.unwrap();
        fixture
            .conn
            .execute(statement(
                "INSERT INTO artifact_account(owner) VALUES($1)",
                vec![other.into()],
            ))
            .await
            .unwrap();
        fixture.conn.execute(statement("INSERT INTO artifact_part(service,space,name,part_id,owner,size_bytes,chunk_count,state,lease_until) SELECT 'sql','synthetic-published','db-'||n,'part-'||n,$1,0,0,'published',clock_timestamp()-interval '1 year' FROM generate_series(1,100000) AS n",vec![other.into()])).await.unwrap();
        fixture.conn.execute(statement("INSERT INTO artifact_part(service,space,name,part_id,owner,size_bytes,chunk_count,state,lease_until) SELECT 'sql','synthetic-deleting','db-'||n,'garbage-'||n,$1,0,0,'deleting',clock_timestamp()-interval '1 day' FROM generate_series(1,4096) AS n",vec![other.into()])).await.unwrap();
        fixture
            .conn
            .execute_unprepared("ANALYZE artifact_part")
            .await
            .unwrap();
        let plan = fixture
            .conn
            .query_all(statement(
                &format!("EXPLAIN (ANALYZE,TIMING OFF) {OWNER_REAP_CANDIDATE}"),
                vec![owner.clone().into()],
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "QUERY PLAN").unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(plan.contains("artifact_part_reap_owner"), "{plan}");
        assert!(!plan.contains("Seq Scan on artifact_part"), "{plan}");
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&[1; 64]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let n = fixture
            .conn
            .query_one(statement(
                "SELECT count(*)::bigint AS n FROM artifact_part WHERE owner=$1",
                vec![other.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "n")
            .unwrap();
        assert_eq!(n, 104096, "writer reclaimed another owner's parts");
        // Real database failure injection: a failing collector must not fail
        // a write with sufficient quota, even for its own owner's garbage.
        fixture.conn.execute(statement("INSERT INTO artifact_part(service,space,name,part_id,owner,size_bytes,chunk_count,state,lease_until) VALUES('sql',$1,'broken','bad-reap',$2,0,0,'deleting',clock_timestamp())",vec![space.into(),owner.into()])).await.unwrap();
        fixture.conn.execute_unprepared("CREATE OR REPLACE FUNCTION artifact_reap_one(p_service text,p_space text,p_name text,p_id text,abort_upload boolean DEFAULT false) RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic collector failure'; END $$").await.unwrap();
        repo.save_snapshot(
            "sql",
            space,
            "second",
            snapshot(&[2; 64]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn postgres_chunked_checkpoint_honours_single_statement_cap() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_checkpoint_honours_single_statement_cap",
        )
        .await
        else {
            return;
        };
        let space =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:statement-cap";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 4 * CHUNK_BYTES as u64,
                account_bytes: 8 * CHUNK_BYTES as u64,
            }),
        );
        let refused = repo
            .clone()
            .with_max_write_bytes(4096)
            .save_snapshot(
                "sql",
                space,
                "refused",
                snapshot(&vec![1; 4097]),
                ArtifactExpectation::Absent,
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(DatabaseArtifactError::WriteLimitExceeded {
                    bytes: 4097,
                    limit: 4096
                })
            ),
            "{refused:?}"
        );
        // The complete artifact may exceed the statement cap: each bounded
        // chunk must obey it, as well as the separate artifact/account limits.
        let saved = repo
            .with_max_write_bytes(CHUNK_BYTES as u64)
            .save_snapshot(
                "sql",
                space,
                "streamed",
                snapshot(&vec![2; CHUNK_BYTES + 1]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        assert_eq!(saved.size_bytes, CHUNK_BYTES as i64 + 1);
    }

    /// Counts the bytes a read delivers without holding them.
    #[derive(Default)]
    struct CountingSink {
        bytes: u64,
    }

    #[async_trait]
    impl ArtifactSink for CountingSink {
        fn buffers_in_memory(&self) -> bool {
            false
        }
        async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
            self.bytes = 0;
            Ok(())
        }
        async fn begin_part(&mut self, _part: ArtifactPart) -> Result<(), DatabaseArtifactError> {
            Ok(())
        }
        async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
            self.bytes += bytes.len() as u64;
            Ok(())
        }
        async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn postgres_chunked_read_is_not_held_to_the_single_row_read_cap() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_read_is_not_held_to_the_single_row_read_cap",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:read-cap";
        let over = DEFAULT_MAX_ARTIFACT_READ_BYTES as usize + 1;
        // Seed a single-row artifact over the default read cap with the write
        // cap off, as an older node could have stored it.
        SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_max_write_bytes(0)
            .save(
                "sql",
                space,
                "legacy",
                vec![3; over].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 2 * over as u64,
                account_bytes: 4 * over as u64,
            }),
        );
        repo.save_snapshot(
            "sql",
            space,
            "parts",
            snapshot(&vec![4; over]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();

        let mut parts = CountingSink::default();
        read_artifact(&repo, "sql", space, "parts", &mut parts)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parts.bytes, over as u64);

        let legacy =
            read_artifact(&repo, "sql", space, "legacy", &mut CountingSink::default()).await;
        assert!(
            matches!(legacy, Err(DatabaseArtifactError::ReadLimitExceeded { .. })),
            "{legacy:?}"
        );
    }

    #[tokio::test]
    async fn postgres_chunked_in_memory_read_waits_for_a_large_transfer_slot() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_in_memory_read_waits_for_a_large_transfer_slot",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:permit";
        let size = BASE_TIMEOUT_PAYLOAD_BYTES + 1;
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 2 * size as u64,
                account_bytes: 4 * size as u64,
            }),
        );
        repo.save_snapshot(
            "sql",
            space,
            "main",
            snapshot(&vec![5; size]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        let held: Vec<_> = (0..MAX_CONCURRENT_LARGE_TRANSFERS)
            .map(|_| repo.large_transfers.try_acquire().unwrap())
            .collect();

        // A streaming sink holds no more than a statement's bytes: no slot.
        let mut streamed = CountingSink::default();
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            read_artifact(&repo, "sql", space, "main", &mut streamed),
        )
        .await
        .expect("a streaming read waited for a transfer slot")
        .unwrap()
        .unwrap();
        assert_eq!(streamed.bytes, size as u64);

        // A sink holding the whole artifact waits until a slot frees.
        let waiting = {
            let repo = repo.clone();
            tokio::spawn(async move {
                let mut sink = MemorySink::default();
                read_artifact(&repo, "sql", space, "main", &mut sink)
                    .await
                    .map(|_| sink.checkpoint.len())
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !waiting.is_finished(),
            "an in-memory read took no transfer slot"
        );
        drop(held);
        assert_eq!(waiting.await.unwrap().unwrap(), size);
    }

    /// A row that reads as parts but turns out legacy falls back without
    /// holding a parts slot, and the legacy read keeps its own cap and slot.
    #[tokio::test]
    async fn postgres_chunked_fallback_to_legacy_holds_no_parts_slot() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_fallback_to_legacy_holds_no_parts_slot",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:fallback";
        let size = BASE_TIMEOUT_PAYLOAD_BYTES + 1;
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        repo.save(
            "sql",
            space,
            "fb",
            vec![7; size].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        // The metadata says parts while the row holds a single payload: the
        // state a read sees when a parts row is replaced by a legacy one
        // between its metadata and row reads.
        fixture
            .conn
            .execute_unprepared(
                "UPDATE database_artifact SET storage_mode = 'checkpoint-parts-v1' \
                 WHERE name = 'fb'",
            )
            .await
            .unwrap();

        // One slot free: an in-memory fallback completes, which it could not
        // if the parts slot were still held when the legacy read takes its own.
        let held: Vec<_> = (0..MAX_CONCURRENT_LARGE_TRANSFERS - 1)
            .map(|_| repo.large_transfers.try_acquire().unwrap())
            .collect();
        let mut sink = MemorySink::default();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            read_artifact(&repo, "sql", space, "fb", &mut sink),
        )
        .await
        .expect("the fallback held the parts slot into the legacy read")
        .unwrap()
        .unwrap();
        assert_eq!(sink.checkpoint.len(), size);
        assert_eq!(repo.large_transfers.available_permits(), 1);
        drop(held);

        // No slot free: even a streaming fallback waits for the legacy slot.
        let held: Vec<_> = (0..MAX_CONCURRENT_LARGE_TRANSFERS)
            .map(|_| repo.large_transfers.try_acquire().unwrap())
            .collect();
        let waiting = {
            let repo = repo.clone();
            tokio::spawn(async move {
                let mut sink = CountingSink::default();
                read_artifact(&repo, "sql", space, "fb", &mut sink)
                    .await
                    .map(|_| sink.bytes)
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!waiting.is_finished(), "the legacy fallback took no slot");
        drop(held);
        let read = tokio::time::timeout(std::time::Duration::from_secs(30), waiting)
            .await
            .expect("the fallback did not finish once a slot freed");
        assert_eq!(read.unwrap().unwrap(), size as u64);

        // The single-row read cap still applies to the fallback.
        let capped = repo.clone().with_max_read_bytes(size as u64 - 1);
        let refused =
            read_artifact(&capped, "sql", space, "fb", &mut CountingSink::default()).await;
        assert!(
            matches!(
                refused,
                Err(DatabaseArtifactError::ReadLimitExceeded { .. })
            ),
            "{refused:?}"
        );
        assert_eq!(
            repo.large_transfers.available_permits(),
            MAX_CONCURRENT_LARGE_TRANSFERS
        );
    }

    #[tokio::test]
    async fn postgres_chunked_wal_lifecycle_quota_and_integrity() {
        use crate::database_artifacts::test_support::ReadAll;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_wal_lifecycle_quota_and_integrity",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:wal";
        let mut repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 8 * CHUNK_BYTES as u64,
            }));
        repo.chunk_reclaim_paused = true;
        let checkpoint = vec![1; CHUNK_BYTES + 17];
        let first = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&checkpoint),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let expectation = |meta: &ArtifactMeta| ArtifactExpectation::Derived {
            revision: meta.revision,
            checkpoint_content_hash: meta.checkpoint_content_hash.clone(),
        };
        let wal = vec![2; CHUNK_BYTES + 23];
        let second = repo
            .save_wal_snapshot("sql", space, "main", snapshot(&wal), expectation(&first))
            .await
            .unwrap();
        assert_eq!(
            second.checkpoint_content_hash,
            first.checkpoint_content_hash
        );
        assert_eq!(second.size_bytes, (checkpoint.len() + wal.len()) as i64);
        let durable = repo.read_all("sql", space, "main").await.unwrap().unwrap();
        assert_eq!(durable.payload, checkpoint);
        assert_eq!(durable.delta_payload.as_ref(), Some(&wal));
        assert!(matches!(
            repo.save_wal_snapshot("sql", space, "main", snapshot(&[9]), expectation(&first))
                .await,
            Err(DatabaseArtifactError::StaleLineage)
        ));
        assert!(matches!(
            repo.save_wal_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[9]),
                ArtifactExpectation::Any
            )
            .await,
            Err(DatabaseArtifactError::StaleLineage)
        ));
        let smaller = vec![3; 127];
        let third = repo
            .save_wal_snapshot(
                "sql",
                space,
                "main",
                snapshot(&smaller),
                expectation(&second),
            )
            .await
            .unwrap();
        assert_eq!(
            ledger(&fixture).await,
            (
                (checkpoint.len() + wal.len() + smaller.len()) as i64,
                smaller.len() as i64
            )
        );
        let previous_wal: String = fixture
            .conn
            .query_one(statement(
                "SELECT part_id FROM artifact_part WHERE content_hash=$1",
                vec![second.delta_content_hash.clone().unwrap().into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "part_id")
            .unwrap();
        fixture
            .conn
            .execute(statement(
                "SELECT artifact_reap_one('sql',$1,'main',$2)",
                vec![space.into(), previous_wal.into()],
            ))
            .await
            .unwrap();
        assert_eq!(
            ledger(&fixture).await,
            (
                (checkpoint.len() + wal.len() + smaller.len()) as i64,
                smaller.len() as i64
            ),
            "a deleted prefix does not release the old WAL's charge or credit"
        );
        repo.reap_unused_parts(64).await.unwrap();
        assert_eq!(
            ledger(&fixture).await,
            ((checkpoint.len() + smaller.len()) as i64, 0)
        );
        let replacement = vec![4; CHUNK_BYTES + 7];
        let fourth = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&replacement),
                expectation(&third),
            )
            .await
            .unwrap();
        assert!(!fourth.has_delta());
        let credit = replacement.len().min(checkpoint.len() + smaller.len()) as i64;
        assert_eq!(
            ledger(&fixture).await,
            (
                (checkpoint.len() + smaller.len() + replacement.len()) as i64,
                credit
            )
        );
        // Delete the checkpoint first. Its overlapping credit is released
        // with its byte charge; the remaining old WAL stays fully charged.
        let old: String = fixture
            .conn
            .query_one(statement(
                "SELECT part_id FROM artifact_part WHERE content_hash=$1",
                vec![first.checkpoint_content_hash.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "part_id")
            .unwrap();
        for _ in 0..2 {
            fixture
                .conn
                .execute(statement(
                    "SELECT artifact_reap_one('sql',$1,'main',$2)",
                    vec![space.into(), old.clone().into()],
                ))
                .await
                .unwrap();
        }
        assert_eq!(
            ledger(&fixture).await,
            ((smaller.len() + replacement.len()) as i64, 0)
        );
        repo.reap_unused_parts(64).await.unwrap();
        assert_eq!(ledger(&fixture).await, (replacement.len() as i64, 0));
        assert_eq!(
            repo.read_all("sql", space, "main")
                .await
                .unwrap()
                .unwrap()
                .payload,
            replacement
        );
        // An authorized test mutation corrupts the WAL; reads refuse it.
        let fifth = repo
            .save_wal_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[5; 127]),
                expectation(&fourth),
            )
            .await
            .unwrap();
        fixture
            .conn
            .execute_unprepared("ALTER TABLE artifact_chunk DISABLE TRIGGER artifact_chunk_guard")
            .await
            .unwrap();
        fixture.conn.execute(statement("UPDATE artifact_chunk SET payload=decode(repeat('00',127),'hex') WHERE part_id=(SELECT delta_part_id FROM database_artifact)",vec![])).await.unwrap();
        fixture
            .conn
            .execute_unprepared("ALTER TABLE artifact_chunk ENABLE TRIGGER artifact_chunk_guard")
            .await
            .unwrap();
        let mut sink = MemorySink::default();
        assert!(matches!(
            repo.read_chunks("sql", space, "main", &fifth, &mut sink)
                .await,
            Err(DatabaseArtifactError::HashMismatch { part: "wal" })
        ));
    }
    #[tokio::test]
    async fn postgres_chunked_wal_combined_limits_and_publish_fence() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_wal_combined_limits_and_publish_fence",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:wal-cap";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 1024,
                account_bytes: 4096,
            }),
        );
        let expectation = |meta: &ArtifactMeta| ArtifactExpectation::Derived {
            revision: meta.revision,
            checkpoint_content_hash: meta.checkpoint_content_hash.clone(),
        };
        let first = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[1; 768]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        assert!(matches!(
            repo.save_wal_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[2; 257]),
                expectation(&first)
            )
            .await,
            Err(DatabaseArtifactError::StorageLimit)
        ));
        let second = repo
            .save_wal_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[2; 256]),
                expectation(&first),
            )
            .await
            .unwrap();
        assert_eq!(ledger(&fixture).await, (1024, 0));
        let third = repo
            .save_wal_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[3; 128]),
                expectation(&second),
            )
            .await
            .unwrap();
        repo.reap_unused_parts_after_lock_timeouts(64)
            .await
            .unwrap();
        assert_eq!(ledger(&fixture).await, (896, 0));
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let mut racing = repo.clone();
        racing.chunk_publish_barrier = Some(barrier.clone());
        let expected = expectation(&third);
        let mut upload = tokio::spawn(async move {
            racing
                .save_wal_snapshot("sql", space, "main", snapshot(&[4; 64]), expected)
                .await
        });
        await_replacement(&fixture, &mut upload).await;
        // Administrative injection advances the durable revision after seal.
        fixture.conn.execute_unprepared("ALTER TABLE database_artifact DISABLE TRIGGER artifact_layout_guard; UPDATE database_artifact SET revision=revision+1; ALTER TABLE database_artifact ENABLE TRIGGER artifact_layout_guard;").await.unwrap();
        barrier.wait().await;
        let outcome = upload.await.unwrap();
        assert!(
            matches!(outcome, Err(DatabaseArtifactError::StaleLineage)),
            "{outcome:?}"
        );
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while ledger(&fixture).await != (896, 0) {
            repo.reap_unused_parts_after_lock_timeouts(64)
                .await
                .unwrap();
            assert!(tokio::time::Instant::now() < until);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let durable = repo.load_meta("sql", space, "main").await.unwrap().unwrap();
        assert_eq!(durable.delta_content_hash, third.delta_content_hash);
        assert_eq!(durable.revision, third.revision + 1);
    }
    #[tokio::test]
    async fn postgres_chunked_abort_after_committed_publish_keeps_all_chunks() {
        use crate::database_artifacts::test_support::ReadAll;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_abort_after_committed_publish_keeps_all_chunks",
        )
        .await
        else {
            return;
        };
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:committed";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone()).with_chunk_limits(
            Some(ChunkLimits {
                artifact_bytes: 4 * CHUNK_BYTES as u64,
                account_bytes: 8 * CHUNK_BYTES as u64,
            }),
        );
        let bytes = vec![7; 2 * CHUNK_BYTES + 17];
        let saved = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&bytes),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let part: String = fixture
            .conn
            .query_one(statement(
                "SELECT checkpoint_part_id FROM database_artifact",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "checkpoint_part_id")
            .unwrap();
        // Observe that the real Drop abort worker ran before checking durability.
        // Three chunks ensure a part FK cannot mask deletion of a prefix.
        fixture
            .conn
            .execute_unprepared(
                r#"
CREATE TABLE cleanup_attempt(id integer);
ALTER FUNCTION artifact_reap_one(text,text,text,text,boolean) RENAME TO artifact_reap_checked;
CREATE FUNCTION artifact_reap_one(a text,b text,c text,d text,abort_upload boolean DEFAULT false)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO cleanup_attempt VALUES(1);
 RETURN artifact_reap_checked(a,b,c,d,abort_upload);
END $$;
"#,
            )
            .await
            .unwrap();
        // Models cancellation after commit but before its response disarmed the
        // upload guard. Use the production Drop path, not a separate collector.
        drop(UploadCleanup {
            repo: repo.clone(),
            service: "sql".into(),
            space: space.into(),
            name: "main".into(),
            part_id: part,
            armed: true,
        });
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let n: i64 = fixture
                .conn
                .query_one(statement(
                    "SELECT count(*)::bigint AS n FROM cleanup_attempt",
                    vec![],
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get("", "n")
                .unwrap();
            if n > 0 {
                break;
            }
            assert!(tokio::time::Instant::now() < until, "abort worker must run");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let durable = repo.read_all("sql", space, "main").await.unwrap().unwrap();
        assert_eq!(durable.revision, saved.revision);
        assert_eq!(durable.payload, bytes);
        assert_eq!(ledger(&fixture).await, (saved.size_bytes, 0));
        let n: i64 = fixture
            .conn
            .query_one(statement(
                "SELECT count(*)::bigint AS n FROM artifact_chunk",
                vec![],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "n")
            .unwrap();
        assert_eq!(n, 3);
    }

    #[tokio::test]
    async fn postgres_chunked_predecessor_progress_ignores_locked_owner() {
        use sea_orm::TransactionTrait;
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_predecessor_progress_ignores_locked_owner",
        )
        .await
        else {
            return;
        };
        let a = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:flood";
        let b = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000002:live";
        let mut repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 64 * CHUNK_BYTES as u64,
                account_bytes: 256 * CHUNK_BYTES as u64,
            }));
        repo.chunk_reclaim_paused = true;
        repo.save_snapshot(
            "sql",
            a,
            "main",
            snapshot(&[1]),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
        fixture.conn.execute(statement("INSERT INTO artifact_part(service,space,name,part_id,owner,size_bytes,chunk_count,state,lease_until) SELECT 'sql',$1,'garbage',md5(g::text),artifact_owner($1),1,1,'uploading','2000-01-01'::timestamptz FROM generate_series(1,1000)g",vec![a.into()])).await.unwrap();
        fixture.conn.execute(statement("INSERT INTO artifact_chunk(service,space,name,part_id,ordinal,payload) SELECT service,space,name,part_id,0,decode('01','hex') FROM artifact_part WHERE space=$1 AND name='garbage'",vec![a.into()])).await.unwrap();
        fixture
            .conn
            .execute(statement(
                "UPDATE artifact_part SET state='deleting' WHERE space=$1 AND name='garbage'",
                vec![a.into()],
            ))
            .await
            .unwrap();
        fixture.conn.execute(statement("UPDATE artifact_account SET reserved_bytes=reserved_bytes+1000 WHERE owner=artifact_owner($1)",vec![a.into()])).await.unwrap();
        let first = repo
            .save_snapshot(
                "sql",
                b,
                "main",
                snapshot(&vec![2; 40 * CHUNK_BYTES + 17]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let second = repo
            .save_snapshot(
                "sql",
                b,
                "main",
                snapshot(&[3; 1024]),
                ArtifactExpectation::Derived {
                    revision: first.revision,
                    checkpoint_content_hash: first.checkpoint_content_hash,
                },
            )
            .await
            .unwrap();
        let locked = fixture.conn.begin().await.unwrap();
        locked
            .query_one(statement(
                "SELECT owner FROM artifact_account WHERE owner=artifact_owner($1) FOR UPDATE",
                vec![a.into()],
            ))
            .await
            .unwrap();
        // More than an inline pass remains, but this writer must not wait on
        // another owner's locked/flooded collector queue.
        let third = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                match repo
                    .save_snapshot(
                        "sql",
                        b,
                        "main",
                        snapshot(&[4; 4096]),
                        ArtifactExpectation::Derived {
                            revision: second.revision,
                            checkpoint_content_hash: second.checkpoint_content_hash.clone(),
                        },
                    )
                    .await
                {
                    Ok(meta) => break meta,
                    // A bounded pass can leave this database's own predecessor
                    // pending. Retry it without collecting the locked owner.
                    Err(DatabaseArtifactError::ReplacementBusy) => {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("unexpected {error:?}"),
                }
            }
        })
        .await
        .expect("this database's predecessor must make progress");
        assert_eq!(third.revision, 3);
        // A global pass reports the locked owner after continuing other work.
        assert!(repo.reap_unused_parts(128).await.is_err());
        let state=fixture.conn.query_one(statement("SELECT (SELECT count(*) FROM artifact_part WHERE space=$1 AND state='deleting')::bigint AS garbage,(SELECT reserved_bytes-credit_bytes FROM artifact_account WHERE owner=artifact_owner($1))::bigint AS charged",vec![b.into()])).await.unwrap().unwrap();
        assert_eq!(state.try_get::<i64>("", "garbage").unwrap(), 0);
        assert_eq!(state.try_get::<i64>("", "charged").unwrap(), 4096);
        let untouched:i64=fixture.conn.query_one(statement("SELECT count(*)::bigint AS n FROM artifact_chunk WHERE space=$1 AND name='garbage'",vec![a.into()])).await.unwrap().unwrap().try_get("","n").unwrap();
        assert_eq!(untouched, 1000);
        locked.rollback().await.unwrap();
    }
    #[tokio::test]
    async fn postgres_chunked_flag_off_legacy_writes_do_not_update_parts() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_flag_off_legacy_writes_do_not_update_parts",
        )
        .await
        else {
            return;
        };
        let space =
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:legacy-no-parts";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone());
        // Statement triggers run even for zero-row UPDATEs. Foreign-key
        // relation locks are inherited from the original schema and are not
        // evidence that the publication function issued a payload-table query.
        fixture
            .conn
            .execute_unprepared(
                r#"
CREATE FUNCTION reject_legacy_part_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'unexpected parts UPDATE on legacy write'; END $$;
CREATE TRIGGER reject_legacy_part_update BEFORE UPDATE ON artifact_part
 FOR EACH STATEMENT EXECUTE FUNCTION reject_legacy_part_update();
"#,
            )
            .await
            .unwrap();
        let first = repo
            .save(
                "sql",
                space,
                "main",
                vec![1; 128].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        repo.save_delta(
            "sql",
            space,
            "main",
            vec![2; 128].into(),
            ArtifactExpectation::Derived {
                revision: first.revision,
                checkpoint_content_hash: first.checkpoint_content_hash,
            },
        )
        .await
        .unwrap();
    }

    /// A WAL publish is a fenced write, like a checkpoint publish (TC-2871):
    /// a purge that fences the space while the WAL part uploads wins. The
    /// publish then leaves the row on the WAL it had, and the new part is
    /// reaped, so the purge's reap never finds a part the row points at. A
    /// publish ahead of the fence drops the marks of the WAL it replaces.
    #[tokio::test]
    async fn postgres_chunked_wal_publish_races_a_purge_fence() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_chunked_wal_publish_races_a_purge_fence",
        )
        .await
        else {
            return;
        };
        use sea_orm::TransactionTrait;
        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:wal-fence"
            .parse::<SpaceId>()
            .unwrap()
            .to_string();
        let space = space.as_str();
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
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 8 * CHUNK_BYTES as u64,
                account_bytes: 8 * CHUNK_BYTES as u64,
            }))
            .with_space_purge_fence(Some(fence.clone()));
        let expectation = |meta: &ArtifactMeta| ArtifactExpectation::Derived {
            revision: meta.revision,
            checkpoint_content_hash: meta.checkpoint_content_hash.clone(),
        };
        let first = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[1; 64]),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        // A mark of the WAL the next one replaces.
        fixture
            .conn
            .execute(statement(
                "INSERT INTO sql_wal_mark(service,space,name,revision,checkpoint_content_hash,wal_end_bytes,wal_prefix_sha256) VALUES($1,$2,$3,$4,$5,$6,$7)",
                vec![
                    "sql".into(),
                    space.into(),
                    "main".into(),
                    first.revision.into(),
                    first.checkpoint_content_hash.clone().into(),
                    1i64.into(),
                    "ab".repeat(32).into(),
                ],
            ))
            .await
            .unwrap();
        let marks = || async {
            fixture
                .conn
                .query_one(statement(
                    "SELECT count(*) AS marks FROM sql_wal_mark WHERE space=$1",
                    vec![space.into()],
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get::<i64>("", "marks")
                .unwrap()
        };
        assert_eq!(marks().await, 1);
        let second = repo
            .save_wal_snapshot(
                "sql",
                space,
                "main",
                snapshot(&[2; 32]),
                expectation(&first),
            )
            .await
            .unwrap();
        assert_eq!(
            marks().await,
            0,
            "the publish drops the replaced WAL's marks"
        );

        // The next WAL is uploaded and sealed; before it publishes, the purge
        // fences the space, as its accept transaction does.
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let mut blocked = repo.clone();
        blocked.chunk_publish_barrier = Some(barrier.clone());
        let expected = expectation(&second);
        let owned_space = space.to_string();
        let mut racing = tokio::spawn(async move {
            blocked
                .save_wal_snapshot("sql", &owned_space, "main", snapshot(&[3; 48]), expected)
                .await
        });
        await_staged(
            &fixture,
            "SELECT 1 AS sealed FROM artifact_part WHERE state='sealed'",
            &mut racing,
        )
        .await;
        let tx = fixture.conn.begin().await.unwrap();
        fence
            .fence_hmac(
                &tx,
                "space",
                "test",
                &keys.target_hmac("test", "space", space).unwrap(),
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        barrier.wait().await;
        let outcome = racing.await.unwrap();
        assert!(
            matches!(outcome, Err(DatabaseArtifactError::SpaceDeleted)),
            "{outcome:?}"
        );

        let row = fixture
            .conn
            .query_one(statement(
                "SELECT revision,delta_content_hash FROM database_artifact WHERE space=$1 AND name='main'",
                vec![space.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "revision").unwrap(), second.revision);
        assert_eq!(
            row.try_get::<Option<String>>("", "delta_content_hash")
                .unwrap(),
            second.delta_content_hash
        );
        // The part the refused publish uploaded is nobody's: it is reaped.
        let bound = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let unreferenced = fixture
                .conn
                .query_one(statement(
                    "SELECT count(*) AS parts FROM artifact_part p WHERE NOT EXISTS (SELECT 1 FROM database_artifact d WHERE d.checkpoint_part_id=p.part_id OR d.delta_part_id=p.part_id)",
                    vec![],
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get::<i64>("", "parts")
                .unwrap();
            if unreferenced == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < bound,
                "{unreferenced} unreferenced parts"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn lock_timeout_error_detection_matches_sqlstate_55p03() {
        assert!(is_lock_timeout_db_err(&sea_orm::DbErr::Custom(
            "error returned from database: 55P03: canceling statement due to lock timeout".into()
        )));
        assert!(is_lock_timeout_db_err(&sea_orm::DbErr::Custom(
            "canceling statement due to lock timeout".into()
        )));
        assert!(!is_lock_timeout_db_err(&sea_orm::DbErr::Custom(
            "23505: duplicate key value violates unique constraint".into()
        )));
    }

    #[tokio::test]
    async fn postgres_chunked_ceiling_65_128_320_mib_and_inventory_reconciles() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_chunked_ceiling_65_128_320_mib")
                .await
        else {
            return;
        };

        fn streamed_pattern_file(len: usize, seed: u8) -> (tempfile::NamedTempFile, String) {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            let mut hasher = Blake3Hasher::new();
            let mut block = vec![0u8; CHUNK_BYTES];
            let mut written = 0usize;
            let mut idx = 0usize;
            while written < len {
                let take = (len - written).min(block.len());
                block[..take].fill(seed.wrapping_add(idx as u8));
                file.write_all(&block[..take]).unwrap();
                hasher.update(&block[..take]);
                written += take;
                idx += 1;
            }
            file.as_file().sync_data().unwrap();
            (file, hasher.finalize().to_cid(0x55).to_string())
        }

        #[derive(Default)]
        struct HashingSink {
            bytes: u64,
            hasher: Blake3Hasher,
        }

        #[async_trait]
        impl ArtifactSink for HashingSink {
            fn buffers_in_memory(&self) -> bool {
                false
            }
            async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
                self.bytes = 0;
                self.hasher = Blake3Hasher::new();
                Ok(())
            }
            async fn begin_part(
                &mut self,
                _part: ArtifactPart,
            ) -> Result<(), DatabaseArtifactError> {
                Ok(())
            }
            async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
                self.bytes += bytes.len() as u64;
                self.hasher.update(bytes);
                Ok(())
            }
            async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
                Ok(())
            }
        }

        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:ceiling";
        let owner = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let repo = SeaOrmDatabaseArtifactRepository::new(fixture.conn.clone())
            .with_max_write_bytes(DEFAULT_MAX_ARTIFACT_WRITE_BYTES)
            .with_max_read_bytes(320 * 1024 * 1024)
            .with_chunk_limits(Some(ChunkLimits {
                artifact_bytes: 320 * 1024 * 1024,
                account_bytes: 4 * 1024 * 1024 * 1024,
            }));

        // 65 MiB checkpoint (crosses legacy 64 MiB single-statement cap).
        let t65 = std::time::Instant::now();
        let (f65, _cid65) = streamed_pattern_file(65 * 1024 * 1024, 1);
        let m65 = repo
            .save_snapshot("sql", space, "main", f65, ArtifactExpectation::Absent)
            .await
            .unwrap();
        let d65 = t65.elapsed();
        assert_eq!(m65.size_bytes, 65 * 1024 * 1024);
        assert_eq!(m65.storage_mode, "checkpoint-parts-v1");

        // 128 MiB checkpoint + 2 MiB WAL delta.
        let t128 = std::time::Instant::now();
        let (f128, _cid128) = streamed_pattern_file(128 * 1024 * 1024, 2);
        let m128 = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                f128,
                ArtifactExpectation::Derived {
                    revision: m65.revision,
                    checkpoint_content_hash: m65.checkpoint_content_hash.clone(),
                },
            )
            .await
            .unwrap();
        let d128 = t128.elapsed();
        assert_eq!(m128.size_bytes, 128 * 1024 * 1024);
        assert_eq!(m128.storage_mode, "checkpoint-parts-v1");

        repo.reap_unused_parts_after_lock_timeouts(2048)
            .await
            .unwrap();

        let twal = std::time::Instant::now();
        let (fwal, _cidwal) = streamed_pattern_file(2 * 1024 * 1024, 3);
        let mwal = repo
            .save_wal_snapshot(
                "sql",
                space,
                "main",
                fwal,
                ArtifactExpectation::Derived {
                    revision: m128.revision,
                    checkpoint_content_hash: m128.checkpoint_content_hash.clone(),
                },
            )
            .await
            .unwrap();
        let dwal = twal.elapsed();
        assert_eq!(mwal.size_bytes, 130 * 1024 * 1024);
        assert_eq!(mwal.storage_mode, "checkpoint-parts-v1");

        // 320 MiB checkpoint (exact production artifact ceiling).
        let t320 = std::time::Instant::now();
        let (f320, cid320) = streamed_pattern_file(320 * 1024 * 1024, 4);
        let m320 = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                f320,
                ArtifactExpectation::Derived {
                    revision: mwal.revision,
                    checkpoint_content_hash: mwal.checkpoint_content_hash.clone(),
                },
            )
            .await
            .unwrap();
        let d320 = t320.elapsed();
        assert_eq!(m320.size_bytes, 320 * 1024 * 1024);
        assert_eq!(m320.storage_mode, "checkpoint-parts-v1");
        assert_eq!(m320.checkpoint_content_hash, cid320);

        // Streamed read-back of the full 320 MiB artifact.
        let tread = std::time::Instant::now();
        let mut sink = HashingSink::default();
        repo.read_chunks("sql", space, "main", &m320, &mut sink)
            .await
            .unwrap();
        let dread = tread.elapsed();
        assert_eq!(sink.bytes, 320 * 1024 * 1024);
        assert_eq!(sink.hasher.finalize().to_cid(0x55).to_string(), cid320);

        // Reap all retired parts and reconcile metadata-only inventory.
        repo.reap_unused_parts_after_lock_timeouts(2048)
            .await
            .unwrap();
        let inv = fixture
            .conn
            .query_one(statement(
                "SELECT a.legacy_bytes::bigint AS legacy_bytes, \
                 (a.reserved_bytes - a.credit_bytes)::bigint AS quota_bytes, \
                 (SELECT COALESCE(sum(octet_length(c.payload)),0)::bigint \
                  FROM artifact_chunk c JOIN artifact_part stored \
                  USING (service,space,name,part_id) WHERE stored.owner=a.owner) AS stored_chunk_bytes, \
                 COALESCE(sum(p.size_bytes) FILTER (WHERE p.state='uploading'),0)::bigint AS uploading_bytes, \
                 COALESCE(sum(p.size_bytes) FILTER ( \
                   WHERE p.state IN ('sealed','deleting') AND NOT EXISTS ( \
                     SELECT 1 FROM database_artifact d WHERE d.service=p.service \
                       AND d.space=p.space AND d.name=p.name \
                       AND (d.checkpoint_part_id=p.part_id OR d.delta_part_id=p.part_id) \
                   )),0)::bigint AS retained_bytes \
                 FROM artifact_account a LEFT JOIN artifact_part p ON p.owner=a.owner \
                 WHERE a.owner=$1 \
                 GROUP BY a.owner,a.legacy_bytes,a.reserved_bytes,a.credit_bytes",
                vec![owner.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(inv.try_get::<i64>("", "legacy_bytes").unwrap(), 0);
        assert_eq!(inv.try_get::<i64>("", "quota_bytes").unwrap(), 335_544_320);
        assert_eq!(
            inv.try_get::<i64>("", "stored_chunk_bytes").unwrap(),
            335_544_320
        );
        assert_eq!(inv.try_get::<i64>("", "uploading_bytes").unwrap(), 0);
        assert_eq!(inv.try_get::<i64>("", "retained_bytes").unwrap(), 0);

        eprintln!(
            "TC-2917 ceiling timings: 65MiB={}ms 128MiB={}ms wal2MiB={}ms 320MiB={}ms read320MiB={}ms",
            d65.as_millis(),
            d128.as_millis(),
            dwal.as_millis(),
            d320.as_millis(),
            dread.as_millis()
        );

        // Clean up the large test row and reap its chunks so CI Postgres stays light.
        fixture
            .conn
            .execute(statement(
                "DELETE FROM database_artifact WHERE service='sql' AND space=$1 AND name='main'",
                vec![space.into()],
            ))
            .await
            .unwrap();
        repo.reap_unused_parts_after_lock_timeouts(2048)
            .await
            .unwrap();
    }
}
