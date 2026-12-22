//! Explicit migration from pre-N2 physical names to full-path identities.
//! The durable artifact and its checkpoint/WAL columns are never rewritten.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
    time::Duration,
};

use futures::FutureExt;
use rand::Rng;
use sea_orm::{
    sea_query::{Expr, Query, SimpleExpr},
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait, IdenStatic, Iterable,
    QueryFilter, QuerySelect, TransactionTrait,
};
use sea_orm_migration::SchemaManager;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx_core::request_telemetry::LockTimer;
use tokio::{sync::watch, task::AbortHandle, time::Instant};

use crate::{
    at_rest::DataKeyProvider,
    database_artifacts::{open_row, DatabaseArtifactError},
    database_identity::{legacy_duckdb_name, legacy_sql_name, logical_name},
    db_pool::{transient_error_class, CLIENT_STATEMENT_TIMEOUT},
    models::{
        abilities, database_alias, database_artifact, database_identity_fence,
        database_legacy_artifact,
    },
    relationships::invoked_abilities,
    types::Resource,
};

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error(transparent)]
    Database(#[from] DbErr),
    /// [`EffectiveFenceCache`] has no successful scan yet. Retryable.
    #[error("SQL is temporarily unavailable, retry")]
    InventoryPending,
    /// The last successful scan of [`EffectiveFenceCache`] is too old to use.
    /// Retryable.
    #[error("SQL is temporarily unavailable, retry")]
    InventoryExpired,
    #[error("invalid service, space, path or physical name")]
    InvalidIdentity,
    #[error("legacy artifact is not quarantined or does not exist")]
    MissingLegacyArtifact,
    #[error("digest artifact or another alias already occupies this logical identity")]
    Collision,
    #[error("physical artifact is already assigned to another identity")]
    AlreadyAssigned,
    #[error("quarantined legacy artifact is unreachable without an explicit alias")]
    Quarantined,
    #[error("SQL/DuckDB identity fence is not enabled in metadata")]
    FenceRequired,
    #[error("inventory cannot alias this legacy name: {0}")]
    InvalidInventory(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("checkpoint failed: {0}")]
    Checkpoint(String),
    #[error("artifact is sealed at rest and could not be opened: {0}")]
    SealedArtifact(#[source] DatabaseArtifactError),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TableFingerprint {
    pub name: String,
    pub schema_hash: String,
    pub row_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactFingerprint {
    pub schema_hash: String,
    pub tables: Vec<TableFingerprint>,
}

/// Fields read from production artifact rows. This deliberately excludes both
/// bytea payload columns, even when the row is very large.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactMetadata {
    pub revision: i64,
    pub size_bytes: i64,
    pub checkpoint_content_hash: String,
    pub checkpoint_size_bytes: i64,
    pub delta_content_hash: Option<String>,
    pub delta_size_bytes: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InventoryItem {
    pub service: String,
    pub space: String,
    pub physical_name: String,
    pub durable: bool,
    pub cached: bool,
    pub paths: Vec<Option<String>>,
    pub classification: String,
    pub collision: bool,
    pub metadata: Option<ArtifactMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_fingerprint: Option<ArtifactFingerprint>,
}

fn hash_schema(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn fingerprint_sqlite(path: &Path) -> Result<ArtifactFingerprint, MigrationError> {
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
    let mut statement = db.prepare("SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
    let schemas: Vec<(String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?
        .collect::<Result<_, _>>()
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
    let mut tables = Vec::new();
    for (name, schema) in schemas {
        let sql = format!("SELECT COUNT(*) FROM {}", quote_identifier(&name));
        let row_count = db
            .query_row(&sql, [], |row| row.get(0))
            .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
        tables.push(TableFingerprint {
            name,
            schema_hash: hash_schema(&schema),
            row_count,
        });
    }
    let schema_hash = hash_schema(
        &serde_json::to_string(
            &tables
                .iter()
                .map(|t| (&t.name, &t.schema_hash))
                .collect::<Vec<_>>(),
        )
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?,
    );
    Ok(ArtifactFingerprint {
        schema_hash,
        tables,
    })
}

#[cfg(feature = "duckdb")]
fn fingerprint_duckdb(path: &Path) -> Result<ArtifactFingerprint, MigrationError> {
    let db = crate::duckdb::storage::open_offline_connection(path)
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
    let mut statement = db.prepare("SELECT table_schema, table_name FROM information_schema.tables WHERE table_type='BASE TABLE' AND table_schema NOT IN ('information_schema', 'pg_catalog') ORDER BY table_schema, table_name")
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
    let names: Vec<(String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?
        .collect::<Result<_, _>>()
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
    let mut tables = Vec::new();
    for (schema, name) in names {
        let columns: Vec<(String, String, String)> = db.prepare("SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema=?1 AND table_name=?2 ORDER BY ordinal_position")
            .map_err(|e| MigrationError::Checkpoint(e.to_string()))?
            .query_map(duckdb::params![schema, name], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| MigrationError::Checkpoint(e.to_string()))?
            .collect::<Result<_, _>>().map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
        let sql = format!(
            "SELECT COUNT(*) FROM {}.{}",
            quote_identifier(&schema),
            quote_identifier(&name)
        );
        let row_count = db
            .query_row(&sql, [], |row| row.get(0))
            .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
        tables.push(TableFingerprint {
            name: format!("{schema}.{name}"),
            schema_hash: hash_schema(&format!("{columns:?}")),
            row_count,
        });
    }
    let schema_hash = hash_schema(
        &serde_json::to_string(
            &tables
                .iter()
                .map(|t| (&t.name, &t.schema_hash))
                .collect::<Vec<_>>(),
        )
        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?,
    );
    Ok(ArtifactFingerprint {
        schema_hash,
        tables,
    })
}

fn artifact_metadata_query(
    service: &str,
    space: &str,
    name: &str,
) -> sea_orm::Select<database_artifact::Entity> {
    database_artifact::Entity::find_by_id((service.to_owned(), space.to_owned(), name.to_owned()))
        .select_only()
        .column(database_artifact::Column::Revision)
        .column(database_artifact::Column::SizeBytes)
        .column(database_artifact::Column::CheckpointContentHash)
        .column(database_artifact::Column::CheckpointSizeBytes)
        .column(database_artifact::Column::DeltaContentHash)
        .column(database_artifact::Column::DeltaSizeBytes)
}

fn artifact_identity_query() -> sea_orm::Select<database_artifact::Entity> {
    database_artifact::Entity::find()
        .filter(database_artifact::Column::Service.is_in(["sql", "duckdb"]))
        .select_only()
        .column(database_artifact::Column::Service)
        .column(database_artifact::Column::Space)
        .column(database_artifact::Column::Name)
}

/// SQL/DuckDB artifacts with no registered legacy row, digest names included.
fn unregistered_artifact_query() -> sea_orm::Select<database_artifact::Entity> {
    use database_artifact::{Column as Artifact, Entity as ArtifactTable};
    use database_legacy_artifact::{Column as Legacy, Entity as LegacyTable};
    artifact_identity_query().filter(
        Expr::exists(
            Query::select()
                .expr(Expr::value(1))
                .from(LegacyTable)
                .and_where(
                    Expr::col((LegacyTable, Legacy::Service))
                        .equals((ArtifactTable, Artifact::Service)),
                )
                .and_where(
                    Expr::col((LegacyTable, Legacy::Space))
                        .equals((ArtifactTable, Artifact::Space)),
                )
                .and_where(
                    Expr::col((LegacyTable, Legacy::PhysicalName))
                        .equals((ArtifactTable, Artifact::Name)),
                )
                .to_owned(),
        )
        .not(),
    )
}

/// [`is_digest_name`] as a database predicate, so the database leaves out the digest names
/// instead of returning them all. It may only ever match names that `is_digest_name` accepts:
/// a match hides the row from the scan. A row it does not match still goes through
/// `is_digest_name`, so missing one only costs a returned row.
///
/// `None` where string comparison cannot be made exact.
fn digest_name_filter(backend: sea_orm::DatabaseBackend) -> Option<SimpleExpr> {
    match backend {
        // `ltrim` strips every leading character of the set, so nothing is left only if all 64
        // are lowercase hex. This is about three times cheaper than the regular expression.
        sea_orm::DatabaseBackend::Postgres => Some(Expr::cust(
            r#"("database_artifact"."name" COLLATE "C" = 'v2n' OR (octet_length("database_artifact"."name") = 67 AND left("database_artifact"."name", 3) COLLATE "C" = 'v2d' AND ltrim(substr("database_artifact"."name", 4), '0123456789abcdef') COLLATE "C" = ''))"#,
        )),
        // GLOB is always case-sensitive and compares code points. Like `substr`, it stops at an
        // embedded NUL, but here all 67 characters must match first, and the byte length rules
        // out anything after them.
        sea_orm::DatabaseBackend::Sqlite => Some(Expr::cust(format!(
            r#"("database_artifact"."name" COLLATE BINARY = 'v2n' OR (length(CAST("database_artifact"."name" AS BLOB)) = 67 AND "database_artifact"."name" GLOB 'v2d{}'))"#,
            "[0-9a-f]".repeat(64)
        ))),
        sea_orm::DatabaseBackend::MySql => None,
    }
}

fn artifact_name_query(
    service: &str,
    space: &str,
    name: &str,
) -> sea_orm::Select<database_artifact::Entity> {
    database_artifact::Entity::find_by_id((service.to_owned(), space.to_owned(), name.to_owned()))
        .select_only()
        .column(database_artifact::Column::Name)
}

async fn fingerprint<C: ConnectionTrait>(
    conn: &C,
    service: &str,
    space: &str,
    name: &str,
) -> Result<Option<ArtifactMetadata>, MigrationError> {
    let row: Option<(i64, i64, String, i64, Option<String>, i64)> =
        artifact_metadata_query(service, space, name)
            .into_tuple()
            .one(conn)
            .await?;
    Ok(row.map(
        |(
            revision,
            size_bytes,
            checkpoint_content_hash,
            checkpoint_size_bytes,
            delta_content_hash,
            delta_size_bytes,
        )| ArtifactMetadata {
            revision,
            size_bytes,
            checkpoint_content_hash,
            checkpoint_size_bytes,
            delta_content_hash,
            delta_size_bytes,
        },
    ))
}

/// Reads artifact bytes only for an explicitly designated local snapshot.
/// Production-facing inventory, apply, report, and verify never call this.
/// A part sealed at rest is opened with `keys`; without them it is refused,
/// never fingerprinted as ciphertext. `encoded` says whether the snapshot
/// has the encoding columns; one taken before them holds only plaintext.
async fn offline_fingerprint<C: ConnectionTrait>(
    conn: &C,
    datadir: &Path,
    service: &str,
    space: &str,
    name: &str,
    encoded: bool,
    keys: Option<&dyn DataKeyProvider>,
) -> Result<Option<ArtifactFingerprint>, MigrationError> {
    use database_artifact::Column;
    let mut select = database_artifact::Entity::find_by_id((
        service.to_owned(),
        space.to_owned(),
        name.to_owned(),
    ))
    .select_only()
    .columns(Column::iter().filter(|column| {
        !matches!(
            column,
            Column::PayloadEncoding | Column::DeltaEncoding | Column::Manifest
        )
    }));
    for column in [Column::PayloadEncoding, Column::DeltaEncoding] {
        select = if encoded {
            select.column(column)
        } else {
            select.expr_as(Expr::value(Option::<i16>::None), column.as_str())
        };
    }
    select = if encoded {
        select.column(Column::Manifest)
    } else {
        select.expr_as(
            Expr::value(Option::<Vec<u8>>::None),
            Column::Manifest.as_str(),
        )
    };
    let row = select
        .into_model::<database_artifact::Model>()
        .one(conn)
        .await?;
    let temp = tempfile::tempdir()?;
    let suffix = if service == "sql" { ".db" } else { ".duckdb" };
    let path = temp.path().join(format!("artifact{suffix}"));
    if let Some(row) = row {
        let (payload, delta) = open_row(row, keys)
            .await
            .map_err(MigrationError::SealedArtifact)?;
        std::fs::write(&path, payload)?;
        if let Some(delta) = delta {
            let wal = if service == "sql" {
                format!("{}-wal", path.display())
            } else {
                format!("{}.wal", path.display())
            };
            std::fs::write(wal, delta)?;
        }
    } else {
        let cache = datadir
            .join(service)
            .join(space)
            .join(format!("{name}{suffix}"));
        if !cache.exists() {
            return Ok(None);
        }
        std::fs::copy(&cache, &path)?;
        let wal_suffix = if service == "sql" { "-wal" } else { ".wal" };
        let source_wal = format!("{}{wal_suffix}", cache.display());
        if Path::new(&source_wal).exists() {
            std::fs::copy(source_wal, format!("{}{wal_suffix}", path.display()))?;
        }
    }
    if service == "sql" {
        fingerprint_sqlite(&path).map(Some)
    } else {
        #[cfg(feature = "duckdb")]
        {
            fingerprint_duckdb(&path).map(Some)
        }
        #[cfg(not(feature = "duckdb"))]
        {
            Err(MigrationError::Checkpoint(
                "rebuild the CLI with --features duckdb".into(),
            ))
        }
    }
}

/// Full schema and row-count inspection is limited to an operator-designated
/// local snapshot. The caller must enforce that boundary before invoking it.
/// DuckDB snapshots undergo the same locked native policy and stored-code audit
/// as node connections, while retaining the offline tool's native memory default.
/// `keys` opens artifacts sealed at rest; with `None` a sealed artifact is an
/// error.
pub async fn offline_inventory(
    conn: &DatabaseConnection,
    datadir: &Path,
    keys: Option<&dyn DataKeyProvider>,
) -> Result<Vec<InventoryItem>, MigrationError> {
    let mut items = inventory(conn, datadir).await?;
    let encoded = SchemaManager::new(conn)
        .has_column("database_artifact", "payload_encoding")
        .await?;
    for item in &mut items {
        item.offline_fingerprint = offline_fingerprint(
            conn,
            datadir,
            &item.service,
            &item.space,
            &item.physical_name,
            encoded,
            keys,
        )
        .await?;
    }
    Ok(items)
}

/// Only N2's exact on-disk spellings are excluded. A malformed prefix is
/// still inventoried and fenced, rather than silently treated as migrated.
pub fn is_digest_name(name: &str) -> bool {
    name == "v2n"
        || (name.len() == 67
            && name.starts_with("v2d")
            && name[3..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

pub async fn set_fence(conn: &DatabaseConnection, enabled: bool) -> Result<(), MigrationError> {
    if !enabled && has_unmigrated_artifacts(conn).await? {
        return Err(MigrationError::FenceRequired);
    }
    let tx = conn.begin().await?;
    database_identity_fence::Entity::delete_by_id(1)
        .exec(&tx)
        .await?;
    database_identity_fence::ActiveModel {
        id: Set(1),
        enabled: Set(enabled),
    }
    .insert(&tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn metadata_fenced<C: ConnectionTrait>(conn: &C) -> Result<bool, MigrationError> {
    Ok(database_identity_fence::Entity::find_by_id(1)
        .one(conn)
        .await?
        .is_some_and(|row| row.enabled))
}

pub async fn require_fence<C: ConnectionTrait>(conn: &C) -> Result<(), MigrationError> {
    if metadata_fenced(conn).await? {
        Ok(())
    } else {
        Err(MigrationError::FenceRequired)
    }
}

pub async fn has_unmigrated_artifacts<C: ConnectionTrait>(
    conn: &C,
) -> Result<bool, MigrationError> {
    Ok(scan_unmigrated_artifacts(conn).await?.unmigrated)
}

struct ArtifactScan {
    unmigrated: bool,
    /// Rows the database returned.
    rows: usize,
}

async fn scan_unmigrated_artifacts<C: ConnectionTrait>(conn: &C) -> Result<ArtifactScan, DbErr> {
    let Some(digest_name) = digest_name_filter(conn.get_database_backend()) else {
        // MySQL's usual collations compare strings case- and accent-insensitively, so a
        // database-side match could hide an artifact the exact comparison below would flag.
        return scan_unmigrated_artifacts_exact(conn).await;
    };
    // PostgreSQL (deterministic collations) and SQLite (BINARY) compare these keys byte for
    // byte, so one anti-join replaces transferring both tables. There is no `LIMIT`: it would
    // make the answer rest on the database predicate alone instead of on `is_digest_name`.
    let unregistered: Vec<(String, String, String)> = unregistered_artifact_query()
        .filter(digest_name.not())
        .into_tuple()
        .all(conn)
        .await?;
    Ok(ArtifactScan {
        unmigrated: unregistered.iter().any(|row| !is_digest_name(&row.2)),
        rows: unregistered.len(),
    })
}

async fn scan_unmigrated_artifacts_exact<C: ConnectionTrait>(
    conn: &C,
) -> Result<ArtifactScan, DbErr> {
    let registered: BTreeSet<(String, String, String)> = database_legacy_artifact::Entity::find()
        .select_only()
        .column(database_legacy_artifact::Column::Service)
        .column(database_legacy_artifact::Column::Space)
        .column(database_legacy_artifact::Column::PhysicalName)
        .into_tuple::<(String, String, String)>()
        .all(conn)
        .await?
        .into_iter()
        .collect();
    let rows: Vec<(String, String, String)> =
        artifact_identity_query().into_tuple().all(conn).await?;
    Ok(ArtifactScan {
        unmigrated: rows
            .iter()
            .any(|row| !is_digest_name(&row.2) && !registered.contains(row)),
        rows: registered.len() + rows.len(),
    })
}

/// The age up to which `EffectiveFenceCache` normally uses a legacy-artifact
/// scan (TC-1274).
///
/// This was 1 s, so while the durable fence was off every SQL/DuckDB request
/// more than 1 s after the last one re-ran `has_unmigrated_artifacts`, an
/// anti-join over every artifact row (~12% of the database's query CPU).
///
/// A background task scans again at half this age, so while scans succeed no
/// request meets an older answer. When they fail or are slow, the last scan
/// decides, by its result and its age (`Inventory::verdict`):
/// - `false` ("no unregistered legacy artifact") is used until it is
///   `LEGACY_SCAN_MAX_AGE` (15 min) old. Then requests get a retryable 503
///   until a scan succeeds.
/// - `true` is used until a later scan succeeds and returns `false`. It never
///   expires and never gives way to an older `false`.
/// - With no successful scan since the start, requests wait briefly for the
///   running one, then get a retryable 503.
///
/// Ages count from the start of the last successful scan. A failed, timed-out
/// or cancelled scan changes neither the answer nor its age.
///
/// Why this staleness is safe:
/// - **What the boolean gates.** `true` (a SQL/DuckDB artifact with a
///   non-digest name and no `database_legacy_artifact` row) makes every
///   SQL/DuckDB `/invoke`, and the share-email SQL store, answer 503 before
///   any database is touched. `false` lets the request on to `resolve`, which
///   reads `database_legacy_artifact` and `database_alias` live on every
///   request, quarantines a registered legacy name or routes it through its
///   alias. The cached value is only a tripwire for artifacts nobody has
///   inventoried yet.
/// - **The operator's fence is never cached.** The configured fence and the
///   durable `database_identity_fence` row are read on every call before the
///   cache. `fence on` takes effect at once, and `apply`, `set_alias` and
///   `clear_alias` all require that row, so every migration step runs behind a
///   live fence. `set_fence(false)` runs its own uncached scan.
/// - **What turns `false` into `true`.** Artifact names come from
///   `logical_name` (an N2 digest) or from an alias, which `resolve` returns
///   only when its legacy row is registered; the legacy selector exists for
///   N3's inventory only. So only a row this binary does not write, from an
///   older release or a restore, changes the answer. The next successful scan
///   reports it.
/// - **Stale `true` is fail-closed.** After the last legacy artifact is
///   registered, requests keep getting a 503 until the next successful scan,
///   and only while the durable fence is off.
/// - **Restarts and instances.** The cache lives in the process
///   (`SpaceDatabase`) and starts empty; the node starts the first scan at
///   boot, before it serves requests, and does not wait for it. A migration
///   run or the `tinycloud-sql-identity` CLI is another process and does not
///   invalidate it; nothing above needs that. Nodes sharing one database each
///   hold their own entry, with the same bounds.
pub const LEGACY_SCAN_TTL: Duration = Duration::from_secs(60);

/// The oldest `false` a request may still use while scans fail or are slow.
const LEGACY_SCAN_MAX_AGE: Duration = Duration::from_secs(15 * 60);

/// The longest a request waits for the first successful scan.
const LEGACY_SCAN_FIRST_WAIT: Duration = Duration::from_secs(2);

/// Age at which the background task replaces an answer. The other half of the
/// TTL leaves room for one scan that runs into the 20 s client statement limit
/// and a retry after it.
const LEGACY_SCAN_REFRESH_AGE: Duration = Duration::from_secs(LEGACY_SCAN_TTL.as_secs() / 2);

/// Bound on one scan, including its wait for a pool connection. Above the 20 s
/// client statement limit, so a slow scan is not cut short by this one.
const LEGACY_SCAN_LIMIT: Duration = Duration::from_secs(30);

/// Pause after a failed scan before jitter, doubled per consecutive failure up
/// to `LEGACY_SCAN_BACKOFF_MAX`. Also the least pause after a successful scan.
const LEGACY_SCAN_BACKOFF: Duration = Duration::from_secs(1);
const LEGACY_SCAN_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Every failed scan from this age of the last successful one on also logs
/// `artifact_inventory_stale`.
const LEGACY_SCAN_STALE_AGE: Duration = Duration::from_secs(5 * 60);

/// The result of one successful scan.
#[derive(Clone, Copy, Debug)]
struct InventoryAnswer {
    /// The scan's start; the answer's age counts from here.
    started: Instant,
    unmigrated: bool,
}

#[derive(Debug, Default)]
struct Inventory {
    /// The last successful scan.
    answer: Option<InventoryAnswer>,
    /// Consecutive failed scans since then.
    failures: u32,
    /// The background task is pausing after a failed scan.
    backing_off: bool,
    /// When the first scan of this process started.
    first_scan: Option<Instant>,
    /// The channel that announces each finished scan (closed once the
    /// background task is gone), and the handle that stops the task.
    refresher: Option<(watch::Receiver<()>, AbortHandle)>,
    /// Requests that waited for the scan now running, and since when.
    waiters: usize,
    waiting_since: Option<Instant>,
}

impl Inventory {
    /// What a request gets from the last scans: whether it is fenced, or a
    /// retryable error. `None` means it waits for the running scan. This is the
    /// only place that decides how a missing or old answer is treated.
    fn verdict(&self) -> Option<Result<bool, MigrationError>> {
        match self.answer {
            Some(answer) if answer.unmigrated => Some(Ok(true)),
            Some(answer) if answer.started.elapsed() <= LEGACY_SCAN_MAX_AGE => Some(Ok(false)),
            Some(_) => Some(Err(MigrationError::InventoryExpired)),
            None if self.backing_off => Some(Err(MigrationError::InventoryPending)),
            None => None,
        }
    }

    /// Age of the last successful scan, or of the first scan while none has
    /// succeeded.
    fn age(&self) -> Duration {
        self.answer
            .map(|answer| answer.started)
            .or(self.first_scan)
            .map_or(Duration::ZERO, |since| since.elapsed())
    }
}

/// Caches only the expensive legacy-artifact inventory. The durable metadata
/// fence is read on every check, so turning it on takes effect even while an
/// earlier "unfenced" inventory result is cached.
///
/// The scans run in one background task per cache, which [`Self::start`] or the
/// first request starts and which runs until the cache is dropped. So at most
/// one scan runs at a time, on one pool connection, and a dropped request
/// neither cancels a scan nor strands the other requests waiting for it. The
/// state lock is never held across an await.
#[derive(Debug, Default)]
pub struct EffectiveFenceCache {
    inventory: Arc<parking_lot::Mutex<Inventory>>,
}

impl Drop for EffectiveFenceCache {
    /// The task only reads, so it can stop at any point.
    fn drop(&mut self) {
        if let Some((_, task)) = &self.inventory.lock().refresher {
            task.abort();
        }
    }
}

impl EffectiveFenceCache {
    /// Start scanning in the background, unless that already runs. Returns
    /// without waiting for a scan.
    pub fn start<C>(&self, conn: &C)
    where
        C: ConnectionTrait + Clone + Send + 'static,
    {
        self.ensure_refresher(&mut self.inventory.lock(), conn);
    }

    /// Check the configured and the durable fence on every call, then the
    /// cached inventory (`Inventory::verdict`).
    pub async fn check<C>(&self, conn: &C, configured: bool) -> Result<bool, MigrationError>
    where
        C: ConnectionTrait + Clone + Send + 'static,
    {
        if configured || metadata_fenced(conn).await? {
            return Ok(true);
        }
        let mut scanned = {
            let mut inventory = self.inventory.lock();
            self.ensure_refresher(&mut inventory, conn);
            if let Some(verdict) = inventory.verdict() {
                return verdict;
            }
            inventory.waiters += 1;
            inventory.waiting_since.get_or_insert_with(Instant::now);
            let (scanned, _) = inventory.refresher.as_ref().expect("started above");
            let mut scanned = scanned.clone();
            // Scans are announced under this lock, so the next change is the
            // scan that runs now.
            scanned.mark_unchanged();
            scanned
        };
        let _wait = LockTimer::new();
        let first_scan = async {
            // An error means the task is gone; the next request starts another.
            while scanned.changed().await.is_ok() {
                if let Some(verdict) = self.inventory.lock().verdict() {
                    return verdict;
                }
            }
            Err(MigrationError::InventoryPending)
        };
        tokio::time::timeout(LEGACY_SCAN_FIRST_WAIT, first_scan)
            .await
            .unwrap_or(Err(MigrationError::InventoryPending))
    }

    /// Start the background task if there is none, or if it is gone (its
    /// runtime has shut down).
    fn ensure_refresher<C>(&self, inventory: &mut Inventory, conn: &C)
    where
        C: ConnectionTrait + Clone + Send + 'static,
    {
        let running = inventory
            .refresher
            .as_ref()
            .is_some_and(|(scanned, _)| scanned.has_changed().is_ok());
        if running {
            return;
        }
        let (announce, scanned) = watch::channel(());
        let task = tokio::spawn(refresh_inventory(
            Arc::clone(&self.inventory),
            announce,
            conn.clone(),
        ));
        inventory.refresher = Some((scanned, task.abort_handle()));
        inventory.backing_off = false;
    }
}

/// The background task of [`EffectiveFenceCache`]: scan, record, pause.
async fn refresh_inventory<C: ConnectionTrait>(
    inventory: Arc<parking_lot::Mutex<Inventory>>,
    announce: watch::Sender<()>,
    conn: C,
) {
    loop {
        let started = Instant::now();
        inventory.lock().first_scan.get_or_insert(started);
        // The timeout drops the scan, so its connection must not be reused.
        let scan = sqlx_core::pool::close_on_cancel(
            std::panic::AssertUnwindSafe(scan_unmigrated_artifacts(&conn)).catch_unwind(),
        );
        let result = match tokio::time::timeout(LEGACY_SCAN_LIMIT, scan).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(DbErr::Custom("artifact inventory scan panicked".into())),
            Err(_) => Err(DbErr::Custom(CLIENT_STATEMENT_TIMEOUT.into())),
        };
        let next = {
            let mut inventory = inventory.lock();
            record_scan(&mut inventory, started, result);
            announce.send_replace(());
            if inventory.failures == 0 {
                (started + LEGACY_SCAN_REFRESH_AGE).max(Instant::now() + LEGACY_SCAN_BACKOFF)
            } else {
                Instant::now() + scan_backoff(inventory.failures)
            }
        };
        tokio::time::sleep_until(next).await;
        inventory.lock().backing_off = false;
    }
}

/// The pause after the `failures`th consecutive failure: between half and all
/// of the doubled, capped base.
fn scan_backoff(failures: u32) -> Duration {
    let base = LEGACY_SCAN_BACKOFF
        .saturating_mul(2u32.saturating_pow(failures.saturating_sub(1)))
        .min(LEGACY_SCAN_BACKOFF_MAX);
    base.mul_f64(rand::thread_rng().gen_range(0.5..=1.0))
}

/// Record and log one finished scan. Only a successful one changes the answer.
/// The log lines carry counts, durations and fixed words only.
fn record_scan(inventory: &mut Inventory, started: Instant, result: Result<ArtifactScan, DbErr>) {
    let duration_ms = started.elapsed().as_millis() as u64;
    let waiters = std::mem::take(&mut inventory.waiters) as u64;
    let longest_wait_ms = inventory.waiting_since.take().map_or(0, |since| {
        since.elapsed().min(LEGACY_SCAN_FIRST_WAIT).as_millis() as u64
    });
    match result {
        Ok(scan) => {
            inventory.answer = Some(InventoryAnswer {
                started,
                unmigrated: scan.unmigrated,
            });
            let failures = std::mem::take(&mut inventory.failures) as u64;
            tracing::info!(
                event = "artifact_inventory_scan",
                outcome = if scan.unmigrated {
                    "unregistered"
                } else {
                    "clear"
                },
                duration_ms,
                rows = scan.rows as u64,
                waiters,
                longest_wait_ms,
                failures,
                "artifact inventory scanned"
            );
        }
        Err(error) => {
            inventory.failures = inventory.failures.saturating_add(1);
            inventory.backing_off = true;
            let error_class = transient_error_class(&error).unwrap_or("other");
            let failures = inventory.failures as u64;
            let age = inventory.age();
            let age_ms = age.as_millis() as u64;
            tracing::info!(
                event = "artifact_inventory_scan",
                outcome = "failed",
                error_class,
                duration_ms,
                waiters,
                longest_wait_ms,
                failures,
                age_ms,
                "artifact inventory scan failed"
            );
            if age >= LEGACY_SCAN_STALE_AGE {
                tracing::info!(
                    event = "artifact_inventory_stale",
                    error_class,
                    failures,
                    age_ms,
                    "artifact inventory is stale"
                );
            }
        }
    }
}

fn legacy_name(service: &str, path: Option<&str>) -> String {
    if service == "duckdb" {
        legacy_duckdb_name(path)
    } else {
        legacy_sql_name(path)
    }
}

async fn artifact_exists<C: sea_orm::ConnectionTrait>(
    conn: &C,
    service: &str,
    space: &str,
    name: &str,
) -> Result<bool, DbErr> {
    Ok(artifact_name_query(service, space, name)
        .into_tuple::<String>()
        .one(conn)
        .await?
        .is_some())
}

/// Scan durable rows and local cache files, then attribute each old artifact
/// using both stored grants and recorded invocations. A cache-only file is
/// reported, but cannot be aliased until its durable artifact is recovered.
pub async fn inventory(
    conn: &DatabaseConnection,
    datadir: &Path,
) -> Result<Vec<InventoryItem>, MigrationError> {
    let aliases_exist = SchemaManager::new(conn).has_table("database_alias").await?;
    inventory_in(conn, datadir, aliases_exist).await
}

async fn inventory_in<C: ConnectionTrait>(
    conn: &C,
    datadir: &Path,
    aliases_exist: bool,
) -> Result<Vec<InventoryItem>, MigrationError> {
    let rows: Vec<(String, String, String)> =
        artifact_identity_query().into_tuple().all(conn).await?;
    let mut artifacts: BTreeMap<(String, String, String), (bool, bool)> = BTreeMap::new();
    for (service, space, name) in rows {
        if !is_digest_name(&name) {
            artifacts.entry((service, space, name)).or_default().0 = true;
        }
    }
    for (service, extension) in [("sql", ".db"), ("duckdb", ".duckdb")] {
        let root = datadir.join(service);
        if !root.exists() {
            continue;
        }
        for space_entry in std::fs::read_dir(root)? {
            let space_entry = space_entry?;
            if !space_entry.file_type()?.is_dir() {
                continue;
            }
            let space = space_entry.file_name().to_string_lossy().into_owned();
            for entry in std::fs::read_dir(space_entry.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let filename = entry.file_name().to_string_lossy().into_owned();
                let name = filename.strip_suffix(extension).or_else(|| {
                    if service == "sql" {
                        filename
                            .strip_suffix(".db-wal")
                            .or_else(|| filename.strip_suffix(".db-shm"))
                    } else {
                        filename.strip_suffix(".duckdb.wal")
                    }
                });
                if let Some(name) = name.filter(|name| !is_digest_name(name)) {
                    artifacts
                        .entry((service.to_owned(), space.clone(), name.to_owned()))
                        .or_default()
                        .1 = true;
                }
            }
        }
    }
    let mut history: BTreeMap<(String, String, String), BTreeSet<Option<String>>> = BTreeMap::new();
    let grants: Vec<Resource> = abilities::Entity::find()
        .filter(
            abilities::Column::Resource
                .contains("/sql")
                .or(abilities::Column::Resource.contains("/duckdb")),
        )
        .select_only()
        .column(abilities::Column::Resource)
        .into_tuple()
        .all(conn)
        .await?;
    let invocations: Vec<Resource> = invoked_abilities::Entity::find()
        .filter(
            invoked_abilities::Column::Resource
                .contains("/sql")
                .or(invoked_abilities::Column::Resource.contains("/duckdb")),
        )
        .select_only()
        .column(invoked_abilities::Column::Resource)
        .into_tuple()
        .all(conn)
        .await?;
    for resource in grants.into_iter().chain(invocations) {
        let Some(id) = resource.tinycloud_resource() else {
            continue;
        };
        let service = id.service().as_str();
        if service != "sql" && service != "duckdb" {
            continue;
        }
        let path = id.path().map(|p| p.as_str().to_owned());
        let name = legacy_name(service, path.as_deref());
        history
            .entry((service.to_owned(), id.space().to_string(), name))
            .or_default()
            .insert(path);
    }
    let mut result = Vec::new();
    for ((service, space, physical_name), (durable, cached)) in artifacts {
        let paths: Vec<_> = history
            .remove(&(service.clone(), space.clone(), physical_name.clone()))
            .unwrap_or_default()
            .into_iter()
            .collect();
        let classification = match paths.len() {
            0 => "unattributed",
            1 => "unique",
            _ => "ambiguous",
        };
        let collision = if paths.len() == 1 {
            let digest = logical_name(paths[0].as_deref());
            let existing = if aliases_exist {
                database_alias::Entity::find_by_id((service.clone(), space.clone(), digest.clone()))
                    .one(conn)
                    .await?
            } else {
                None
            };
            let physical_alias = if aliases_exist {
                database_alias::Entity::find()
                    .filter(database_alias::Column::Service.eq(&service))
                    .filter(database_alias::Column::Space.eq(&space))
                    .filter(database_alias::Column::PhysicalName.eq(&physical_name))
                    .one(conn)
                    .await?
            } else {
                None
            };
            artifact_exists(conn, &service, &space, &digest).await?
                || existing.is_some_and(|alias| {
                    alias.physical_name != physical_name || alias.path != paths[0]
                })
                || physical_alias
                    .is_some_and(|alias| alias.logical_name != digest || alias.path != paths[0])
        } else {
            false
        };
        result.push(InventoryItem {
            metadata: fingerprint(conn, &service, &space, &physical_name).await?,
            offline_fingerprint: None,
            service,
            space,
            physical_name,
            durable,
            cached,
            paths,
            classification: classification.to_owned(),
            collision,
        });
    }
    Ok(result)
}

/// One point lookup that `resolve` depends on. Each tag names exactly one of
/// the lookups `resolve_sequential` issues, with the same `WHERE` predicate, so
/// the database's own comparison rules decide every match as before. Rust only
/// checks which tags came back; it never compares names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolveLookup {
    /// `database_alias` by (service, space, logical_name = digest).
    Alias,
    /// `database_artifact` by (service, space, name = digest).
    DigestArtifact,
    /// `database_legacy_artifact` by the alias's physical name.
    AliasLegacy,
    /// `database_artifact` by the alias's physical name.
    AliasArtifact,
    /// `database_legacy_artifact` by the pre-N2 name of `path`.
    OldLegacy,
    /// Any `database_alias` whose physical name is the pre-N2 name of `path`.
    OldAlias,
    /// `database_legacy_artifact` by a short (slash-free) `path`.
    ShortLegacy,
    /// `database_legacy_artifact` by `default`, for a pathless database.
    DefaultLegacy,
    /// `database_legacy_artifact` by the digest itself.
    DigestLegacy,
}

impl ResolveLookup {
    const ALL: [Self; 9] = [
        Self::Alias,
        Self::DigestArtifact,
        Self::AliasLegacy,
        Self::AliasArtifact,
        Self::OldLegacy,
        Self::OldAlias,
        Self::ShortLegacy,
        Self::DefaultLegacy,
        Self::DigestLegacy,
    ];

    fn tag(self) -> &'static str {
        match self {
            Self::Alias => "alias",
            Self::DigestArtifact => "digest_artifact",
            Self::AliasLegacy => "alias_legacy",
            Self::AliasArtifact => "alias_artifact",
            Self::OldLegacy => "old_legacy",
            Self::OldAlias => "old_alias",
            Self::ShortLegacy => "short_legacy",
            Self::DefaultLegacy => "default_legacy",
            Self::DigestLegacy => "digest_legacy",
        }
    }
}

/// Every lookup `resolve` may need, as one `UNION ALL` statement: one branch
/// per lookup, each tagged and each with the predicate its own query used to
/// have. The two alias-dependent lookups read the alias's physical name with
/// the same primary-key lookup, as a subquery. Artifact branches select only
/// `name`, never a payload column.
fn resolve_query(
    service: &str,
    space: &str,
    path: Option<&str>,
) -> sea_orm::sea_query::SelectStatement {
    use database_alias::{Column as AliasColumn, Entity as AliasTable};
    use database_artifact::{Column as ArtifactColumn, Entity as ArtifactTable};
    use database_legacy_artifact::{Column as LegacyColumn, Entity as LegacyTable};
    use sea_orm::sea_query::{
        Alias, Expr, IntoIden, Query, SelectStatement, SimpleExpr, UnionType,
    };

    /// `SELECT '<tag>' AS lookup, <value> AS name FROM <table>
    ///  WHERE service = $service AND space = $space AND <name>`
    fn branch<T: IntoIden + Copy + 'static, C: IntoIden + Copy + 'static>(
        lookup: ResolveLookup,
        table: T,
        [service_column, space_column, value_column]: [C; 3],
        (service, space): (&str, &str),
        name: SimpleExpr,
    ) -> SelectStatement {
        Query::select()
            .expr_as(Expr::val(lookup.tag()), Alias::new("lookup"))
            .expr_as(Expr::col((table, value_column)), Alias::new("name"))
            .from(table)
            .and_where(Expr::col((table, service_column)).eq(service))
            .and_where(Expr::col((table, space_column)).eq(space))
            .and_where(name)
            .to_owned()
    }

    let key = (service, space);
    let digest = logical_name(path);
    let old_name = legacy_name(service, path);
    let alias = [
        AliasColumn::Service,
        AliasColumn::Space,
        AliasColumn::PhysicalName,
    ];
    let artifact = [
        ArtifactColumn::Service,
        ArtifactColumn::Space,
        ArtifactColumn::Name,
    ];
    let legacy = [
        LegacyColumn::Service,
        LegacyColumn::Space,
        LegacyColumn::PhysicalName,
    ];
    let alias_logical = Expr::col((AliasTable, AliasColumn::LogicalName)).eq(digest.as_str());
    let alias_physical = || Expr::col((AliasTable, AliasColumn::PhysicalName));
    let artifact_name = || Expr::col((ArtifactTable, ArtifactColumn::Name));
    let legacy_name = || Expr::col((LegacyTable, LegacyColumn::PhysicalName));
    // The alias's physical name, by the alias primary key (at most one row).
    let alias_target = Query::select()
        .column((AliasTable, AliasColumn::PhysicalName))
        .from(AliasTable)
        .and_where(Expr::col((AliasTable, AliasColumn::Service)).eq(service))
        .and_where(Expr::col((AliasTable, AliasColumn::Space)).eq(space))
        .and_where(alias_logical.clone())
        .to_owned();

    let mut query = branch(ResolveLookup::Alias, AliasTable, alias, key, alias_logical);
    let mut branches = vec![
        branch(
            ResolveLookup::DigestArtifact,
            ArtifactTable,
            artifact,
            key,
            artifact_name().eq(digest.as_str()),
        ),
        branch(
            ResolveLookup::AliasLegacy,
            LegacyTable,
            legacy,
            key,
            legacy_name().in_subquery(alias_target.clone()),
        ),
        branch(
            ResolveLookup::AliasArtifact,
            ArtifactTable,
            artifact,
            key,
            artifact_name().in_subquery(alias_target),
        ),
        branch(
            ResolveLookup::OldLegacy,
            LegacyTable,
            legacy,
            key,
            legacy_name().eq(old_name.as_str()),
        ),
        branch(
            ResolveLookup::OldAlias,
            AliasTable,
            alias,
            key,
            alias_physical().eq(old_name.as_str()),
        ),
    ];
    if let Some(short_name) = path.filter(|p| !p.contains('/')) {
        branches.push(branch(
            ResolveLookup::ShortLegacy,
            LegacyTable,
            legacy,
            key,
            legacy_name().eq(short_name),
        ));
    }
    if path.is_none() {
        branches.push(branch(
            ResolveLookup::DefaultLegacy,
            LegacyTable,
            legacy,
            key,
            legacy_name().eq("default"),
        ));
    }
    branches.push(branch(
        ResolveLookup::DigestLegacy,
        LegacyTable,
        legacy,
        key,
        legacy_name().eq(digest.as_str()),
    ));
    for next in branches {
        query.union(UnionType::All, next);
    }
    query
}

/// Resolve only through an explicit alias, or to an unreserved N2 digest.
///
/// On PostgreSQL and SQLite all lookups run as one statement
/// (`resolve_query`); the decision below is `resolve_sequential`'s, in the
/// same precedence. MySQL keeps `resolve_sequential`: the single statement
/// compares the alias's physical name column to column and unions `name`
/// columns of three tables, and MySQL tables created at different times may
/// carry different collations.
pub async fn resolve<C: ConnectionTrait>(
    conn: &C,
    service: &str,
    space: &str,
    path: Option<&str>,
) -> Result<String, MigrationError> {
    if conn.get_database_backend() == sea_orm::DatabaseBackend::MySql {
        return resolve_sequential(conn, service, space, path).await;
    }
    let digest = logical_name(path);
    let rows = conn
        .query_all(
            conn.get_database_backend()
                .build(&resolve_query(service, space, path)),
        )
        .await?;
    let mut alias_physical_name = None;
    let mut found = BTreeSet::new();
    for row in rows {
        let tag: String = row.try_get("", "lookup")?;
        let Some(lookup) = ResolveLookup::ALL.into_iter().find(|l| l.tag() == tag) else {
            return Err(DbErr::Custom(format!("unexpected resolve lookup tag {tag}")).into());
        };
        if lookup == ResolveLookup::Alias {
            alias_physical_name = Some(row.try_get::<String>("", "name")?);
        }
        found.insert(lookup.tag());
    }
    let found = |lookup: ResolveLookup| found.contains(lookup.tag());

    if let Some(physical_name) = alias_physical_name {
        if found(ResolveLookup::DigestArtifact) {
            return Err(MigrationError::Collision);
        }
        if !found(ResolveLookup::AliasLegacy) || !found(ResolveLookup::AliasArtifact) {
            return Err(MigrationError::MissingLegacyArtifact);
        }
        return Ok(physical_name);
    }
    // A short legacy spelling is reserved even though its N2 digest differs.
    // This makes attempted access to both mapped and unresolved old names an
    // explicit rejection, rather than allowing an apparently empty database.
    if found(ResolveLookup::OldLegacy) && !found(ResolveLookup::OldAlias) {
        return Err(MigrationError::Quarantined);
    }
    if path.is_some_and(|p| !p.contains('/')) && found(ResolveLookup::ShortLegacy) {
        return Err(MigrationError::Quarantined);
    }
    if path.is_none() && found(ResolveLookup::DefaultLegacy) {
        return Err(MigrationError::Quarantined);
    }
    if found(ResolveLookup::DigestLegacy) {
        return Err(MigrationError::Quarantined);
    }
    Ok(digest)
}

/// `resolve` as one statement per lookup, as shipped in 1.20.x. MySQL still
/// uses it, and the single-statement `resolve` is tested against it.
async fn resolve_sequential<C: ConnectionTrait>(
    conn: &C,
    service: &str,
    space: &str,
    path: Option<&str>,
) -> Result<String, MigrationError> {
    let digest = logical_name(path);
    if let Some(alias) =
        database_alias::Entity::find_by_id((service.to_owned(), space.to_owned(), digest.clone()))
            .one(conn)
            .await?
    {
        if artifact_exists(conn, service, space, &digest).await? {
            return Err(MigrationError::Collision);
        }
        if database_legacy_artifact::Entity::find_by_id((
            service.to_owned(),
            space.to_owned(),
            alias.physical_name.clone(),
        ))
        .one(conn)
        .await?
        .is_none()
            || !artifact_exists(conn, service, space, &alias.physical_name).await?
        {
            return Err(MigrationError::MissingLegacyArtifact);
        }
        return Ok(alias.physical_name);
    }
    // A short legacy spelling is reserved even though its N2 digest differs.
    // This makes attempted access to both mapped and unresolved old names an
    // explicit rejection, rather than allowing an apparently empty database.
    let old_name = legacy_name(service, path);
    if database_legacy_artifact::Entity::find_by_id((
        service.to_owned(),
        space.to_owned(),
        old_name.clone(),
    ))
    .one(conn)
    .await?
    .is_some()
        && database_alias::Entity::find()
            .filter(database_alias::Column::Service.eq(service))
            .filter(database_alias::Column::Space.eq(space))
            .filter(database_alias::Column::PhysicalName.eq(&old_name))
            .one(conn)
            .await?
            .is_none()
    {
        return Err(MigrationError::Quarantined);
    }
    if let Some(short_name) = path.filter(|p| !p.contains('/')) {
        if database_legacy_artifact::Entity::find_by_id((
            service.to_owned(),
            space.to_owned(),
            short_name.to_owned(),
        ))
        .one(conn)
        .await?
        .is_some()
        {
            return Err(MigrationError::Quarantined);
        }
    }
    if path.is_none()
        && database_legacy_artifact::Entity::find_by_id((
            service.to_owned(),
            space.to_owned(),
            "default".to_owned(),
        ))
        .one(conn)
        .await?
        .is_some()
    {
        return Err(MigrationError::Quarantined);
    }
    if database_legacy_artifact::Entity::find_by_id((
        service.to_owned(),
        space.to_owned(),
        digest.clone(),
    ))
    .one(conn)
    .await?
    .is_some()
    {
        return Err(MigrationError::Quarantined);
    }
    Ok(digest)
}

fn validate(
    service: &str,
    space: &str,
    path: Option<&str>,
    physical: &str,
) -> Result<(), MigrationError> {
    if !matches!(service, "sql" | "duckdb")
        || legacy_name(service, path) != physical
        || physical.contains('/')
        || physical.contains('\\')
        || physical.contains('\0')
        || physical.contains("..")
        || space.parse::<tinycloud_auth::resource::SpaceId>().is_err()
    {
        return Err(MigrationError::InvalidIdentity);
    }
    let uri = match path {
        Some(path) => format!("{space}/{service}/{path}"),
        None => format!("{space}/{service}"),
    };
    let id: tinycloud_auth::resource::ResourceId =
        uri.parse().map_err(|_| MigrationError::InvalidIdentity)?;
    if id.path().map(|p| p.as_str()) != path || id.query().is_some() || id.fragment().is_some() {
        return Err(MigrationError::InvalidIdentity);
    }
    Ok(())
}

/// Mark every old artifact quarantined and insert unique aliases atomically.
/// Any collision refuses the whole transaction. Re-running is idempotent.
pub async fn apply_inventory(
    conn: &DatabaseConnection,
    items: &[InventoryItem],
) -> Result<(), MigrationError> {
    let tx = conn.begin().await?;
    apply_inventory_in(&tx, items).await?;
    tx.commit().await?;
    Ok(())
}

pub fn validate_inventory(items: &[InventoryItem]) -> Result<(), MigrationError> {
    for item in items {
        if item.collision {
            return Err(MigrationError::Collision);
        }
        // Even an unresolved artifact must be called out during dry-run if
        // no future authorized mapping could pass set_alias_in.
        if item.physical_name.contains('/')
            || item.physical_name.contains('\\')
            || item.physical_name.contains('\0')
            || item.physical_name.contains("..")
        {
            return Err(MigrationError::InvalidInventory(format!(
                "{}/{}/{}",
                item.service, item.space, item.physical_name
            )));
        }
        if item.classification == "unique" && item.durable {
            validate(
                &item.service,
                &item.space,
                item.paths[0].as_deref(),
                &item.physical_name,
            )
            .map_err(|_| {
                MigrationError::InvalidInventory(format!(
                    "{}/{}/{}",
                    item.service, item.space, item.physical_name
                ))
            })?;
        }
    }
    Ok(())
}

pub async fn apply(
    conn: &DatabaseConnection,
    datadir: &Path,
) -> Result<Vec<InventoryItem>, MigrationError> {
    let tx = conn.begin().await?;
    require_fence(&tx).await?;
    let items = inventory_in(&tx, datadir, true).await?;
    validate_inventory(&items)?;
    apply_inventory_in(&tx, &items).await?;
    tx.commit().await?;
    Ok(items)
}

async fn apply_inventory_in<C: ConnectionTrait>(
    conn: &C,
    items: &[InventoryItem],
) -> Result<(), MigrationError> {
    validate_inventory(items)?;
    for item in items {
        if database_legacy_artifact::Entity::find_by_id((
            item.service.clone(),
            item.space.clone(),
            item.physical_name.clone(),
        ))
        .one(conn)
        .await?
        .is_none()
        {
            database_legacy_artifact::ActiveModel {
                service: Set(item.service.clone()),
                space: Set(item.space.clone()),
                physical_name: Set(item.physical_name.clone()),
            }
            .insert(conn)
            .await?;
        }
    }
    for item in items {
        if item.classification == "unique" && item.durable {
            set_alias_in(
                conn,
                &item.service,
                &item.space,
                item.paths[0].as_deref(),
                &item.physical_name,
            )
            .await?;
        }
    }
    Ok(())
}

async fn set_alias_in<C: sea_orm::ConnectionTrait>(
    conn: &C,
    service: &str,
    space: &str,
    path: Option<&str>,
    physical: &str,
) -> Result<(), MigrationError> {
    validate(service, space, path, physical)?;
    let digest = logical_name(path);
    if database_legacy_artifact::Entity::find_by_id((
        service.to_owned(),
        space.to_owned(),
        physical.to_owned(),
    ))
    .one(conn)
    .await?
    .is_none()
        || !artifact_exists(conn, service, space, physical).await?
    {
        return Err(MigrationError::MissingLegacyArtifact);
    }
    if artifact_exists(conn, service, space, &digest).await? {
        return Err(MigrationError::Collision);
    }
    if let Some(existing) =
        database_alias::Entity::find_by_id((service.to_owned(), space.to_owned(), digest.clone()))
            .one(conn)
            .await?
    {
        return if existing.physical_name == physical && existing.path.as_deref() == path {
            Ok(())
        } else {
            Err(MigrationError::Collision)
        };
    }
    if database_alias::Entity::find()
        .filter(database_alias::Column::Service.eq(service))
        .filter(database_alias::Column::Space.eq(space))
        .filter(database_alias::Column::PhysicalName.eq(physical))
        .one(conn)
        .await?
        .is_some()
    {
        return Err(MigrationError::AlreadyAssigned);
    }
    database_alias::ActiveModel {
        service: Set(service.to_owned()),
        space: Set(space.to_owned()),
        logical_name: Set(digest),
        path: Set(path.map(str::to_owned)),
        physical_name: Set(physical.to_owned()),
    }
    .insert(conn)
    .await?;
    Ok(())
}

/// Assign an ambiguous or unattributed artifact only after operator approval.
pub async fn set_alias(
    conn: &DatabaseConnection,
    service: &str,
    space: &str,
    path: Option<&str>,
    physical: &str,
) -> Result<(), MigrationError> {
    let tx = conn.begin().await?;
    require_fence(&tx).await?;
    set_alias_in(&tx, service, space, path, physical).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn clear_alias(
    conn: &DatabaseConnection,
    service: &str,
    space: &str,
    path: Option<&str>,
) -> Result<(), MigrationError> {
    validate(service, space, path, &legacy_name(service, path))?;
    let tx = conn.begin().await?;
    require_fence(&tx).await?;
    database_alias::Entity::delete_by_id((
        service.to_owned(),
        space.to_owned(),
        logical_name(path),
    ))
    .exec(&tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn aliases(
    conn: &DatabaseConnection,
) -> Result<Vec<database_alias::Model>, MigrationError> {
    if !SchemaManager::new(conn).has_table("database_alias").await? {
        return Ok(Vec::new());
    }
    Ok(database_alias::Entity::find().all(conn).await?)
}

/// Return the durable quarantine registry for an operator report.
pub async fn quarantined(
    conn: &DatabaseConnection,
) -> Result<Vec<database_legacy_artifact::Model>, MigrationError> {
    if !SchemaManager::new(conn)
        .has_table("database_legacy_artifact")
        .await?
    {
        return Ok(Vec::new());
    }
    Ok(database_legacy_artifact::Entity::find().all(conn).await?)
}

/// Checkpoint every local cache with the node stopped. Artifact rows and
/// their durable checkpoint/delta columns are untouched. Built without the
/// `duckdb` feature, this refuses a directory containing DuckDB files.
/// DuckDB caches must pass the node's native policy and stored-code audit before
/// checkpointing; the tool preserves DuckDB's native default memory limit.
pub fn checkpoint_cache(datadir: &Path) -> Result<(usize, usize), MigrationError> {
    let mut sqlite_count = 0;
    #[cfg(feature = "duckdb")]
    let mut duckdb_count = 0;
    #[cfg(not(feature = "duckdb"))]
    let duckdb_count = 0;
    for (service, suffix) in [("duckdb", ".duckdb"), ("sql", ".db")] {
        let root = datadir.join(service);
        if !root.exists() {
            continue;
        }
        for space_entry in std::fs::read_dir(root)? {
            let space_entry = space_entry?;
            if !space_entry.file_type()?.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(space_entry.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file()
                    || !entry.file_name().to_string_lossy().ends_with(suffix)
                {
                    continue;
                }
                if service == "sql" {
                    let db = rusqlite::Connection::open_with_flags(
                        entry.path(),
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
                    )
                    .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
                    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                        .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
                    sqlite_count += 1;
                } else {
                    #[cfg(feature = "duckdb")]
                    {
                        let db = crate::duckdb::storage::open_offline_connection(&entry.path())
                            .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
                        db.execute_batch("CHECKPOINT;")
                            .map_err(|e| MigrationError::Checkpoint(e.to_string()))?;
                        duckdb_count += 1;
                    }
                    #[cfg(not(feature = "duckdb"))]
                    return Err(MigrationError::Checkpoint(
                        "rebuild the CLI with --features duckdb".into(),
                    ));
                }
            }
        }
    }
    Ok((sqlite_count, duckdb_count))
}

#[cfg(test)]
mod tests {
    use super::*;

    use sea_orm::QueryTrait;

    /// TC-887: the offline tool fingerprints the database a sealed row holds
    /// when it has keys, and refuses the row without them instead of reading
    /// ciphertext as a database.
    #[tokio::test]
    async fn offline_fingerprint_opens_sealed_rows_only_with_keys() {
        use crate::at_rest::{AtRestMode, DataKeyProvider, FixedKeyProvider, TestAtRestSource};
        use crate::database_artifacts::{
            ArtifactExpectation, DatabaseArtifactRepository, SeaOrmDatabaseArtifactRepository,
        };
        use crate::migrations::Migrator;
        use sea_orm_migration::MigratorTrait;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("source.db");
        rusqlite::Connection::open(&file)
            .unwrap()
            .execute_batch(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT);
                 INSERT INTO items (body) VALUES ('a'), ('b');",
            )
            .unwrap();
        let payload = std::fs::read(&file).unwrap();
        let expected = fingerprint_sqlite(&file).unwrap();

        let conn = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let keys: Arc<dyn DataKeyProvider> = Arc::new(FixedKeyProvider::new([3; 32]));
        SeaOrmDatabaseArtifactRepository::new(conn.clone())
            .with_at_rest(TestAtRestSource::new(
                AtRestMode::Encrypt,
                true,
                Some(keys.clone()),
            ))
            .save(
                "sql",
                "space",
                "sealed",
                payload.clone().into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();
        SeaOrmDatabaseArtifactRepository::new(conn.clone())
            .save(
                "sql",
                "space",
                "legacy",
                payload.into(),
                ArtifactExpectation::Any,
            )
            .await
            .unwrap();

        let datadir = dir.path().join("data");
        assert_eq!(
            offline_fingerprint(
                &conn,
                &datadir,
                "sql",
                "space",
                "sealed",
                true,
                Some(keys.as_ref())
            )
            .await
            .unwrap(),
            Some(expected.clone())
        );
        assert!(matches!(
            offline_fingerprint(&conn, &datadir, "sql", "space", "sealed", true, None).await,
            Err(MigrationError::SealedArtifact(
                DatabaseArtifactError::AtRestUnavailable
            ))
        ));
        assert_eq!(
            offline_fingerprint(&conn, &datadir, "sql", "space", "legacy", true, None)
                .await
                .unwrap(),
            Some(expected)
        );
    }

    #[test]
    fn production_inventory_queries_never_select_artifact_payloads() {
        for backend in [
            sea_orm::DatabaseBackend::Postgres,
            sea_orm::DatabaseBackend::Sqlite,
        ] {
            for sql in [
                artifact_identity_query().build(backend).to_string(),
                unregistered_artifact_query().build(backend).to_string(),
                artifact_name_query("sql", "space", "threads")
                    .build(backend)
                    .to_string(),
                artifact_metadata_query("sql", "space", "threads")
                    .build(backend)
                    .to_string(),
            ] {
                assert!(!sql.contains("\"payload\""), "{sql}");
                assert!(!sql.contains("\"delta_payload\""), "{sql}");
            }
            let sql = artifact_metadata_query("sql", "space", "threads")
                .build(backend)
                .to_string();
            for field in [
                "revision",
                "size_bytes",
                "checkpoint_content_hash",
                "checkpoint_size_bytes",
                "delta_content_hash",
                "delta_size_bytes",
            ] {
                assert!(sql.contains(field), "{sql}");
            }
        }
    }

    async fn assert_unregistered_scan(conn: &DatabaseConnection) {
        let artifact = |space: &str, name: &str| database_artifact::ActiveModel {
            service: Set("sql".into()),
            space: Set(space.into()),
            name: Set(name.into()),
            revision: Set(1),
            content_hash: Set("fixture".into()),
            payload: Set(vec![]),
            size_bytes: Set(0),
            backend: Set("sqlite".into()),
            storage_mode: Set("database-blob".into()),
            created_at: Set("2026-01-01T00:00:00Z".into()),
            updated_at: Set("2026-01-01T00:00:00Z".into()),
            checkpoint_size_bytes: Set(0),
            checkpoint_content_hash: Set("fixture".into()),
            delta_payload: Set(None),
            delta_content_hash: Set(None),
            delta_size_bytes: Set(0),
            frozen: Set(false),
            payload_encoding: Set(None),
            delta_encoding: Set(None),
            manifest: Set(None),
        };
        let legacy = |space: &str, name: &str| database_legacy_artifact::ActiveModel {
            service: Set("sql".into()),
            space: Set(space.into()),
            physical_name: Set(name.into()),
        };
        artifact("a", &format!("v2d{}", "0".repeat(64)))
            .insert(conn)
            .await
            .unwrap();
        artifact("a", "v2n").insert(conn).await.unwrap();
        assert!(!has_unmigrated_artifacts(conn).await.unwrap(), "digests");
        artifact("a", "threads").insert(conn).await.unwrap();
        // Another space, or another spelling, does not register it.
        legacy("b", "threads").insert(conn).await.unwrap();
        legacy("a", "Threads").insert(conn).await.unwrap();
        assert!(
            has_unmigrated_artifacts(conn).await.unwrap(),
            "unregistered"
        );
        legacy("a", "threads").insert(conn).await.unwrap();
        assert!(!has_unmigrated_artifacts(conn).await.unwrap(), "registered");
    }

    #[tokio::test]
    async fn unregistered_scan_ignores_digests_and_registered_legacy_names() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let dir = tempfile::tempdir().unwrap();
        let conn = Database::connect(format!(
            "sqlite:{}?mode=rwc",
            dir.path().join("caps.db").display()
        ))
        .await
        .unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        assert_unregistered_scan(&conn).await;
    }

    /// Drops the isolated schema when the test ends, including while a failed assertion unwinds.
    struct PostgresSchemaGuard {
        url: String,
        schema: String,
    }

    impl Drop for PostgresSchemaGuard {
        fn drop(&mut self) {
            use sea_orm::{ConnectOptions, Database, DbBackend, Statement};
            let (url, schema) = (self.url.clone(), self.schema.clone());
            let dropped = std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("schema drop runtime")
                    .block_on(async move {
                        Database::connect(ConnectOptions::new(url))
                            .await?
                            .execute(Statement::from_string(
                                DbBackend::Postgres,
                                format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
                            ))
                            .await
                            .map(|_| ())
                    })
            })
            .join();
            if !matches!(dropped, Ok(Ok(()))) {
                eprintln!("failed to drop isolated schema {}", self.schema);
            }
        }
    }

    /// Connects to `TINYCLOUD_TEST_POSTGRES_URL` inside a fresh, migrated schema that the guard
    /// drops. `None` when the URL is unset and the gate does not allow a connection.
    async fn migrated_postgres_schema(
        test: &str,
    ) -> Option<(PostgresSchemaGuard, DatabaseConnection)> {
        use sea_orm::{ConnectOptions, Database, DbBackend, Statement};
        use sea_orm_migration::MigratorTrait;

        let url = crate::test_support::postgres_test_url(test)?;
        let schema = format!(
            "tc780_scan_{}_{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        Database::connect(ConnectOptions::new(url.clone()))
            .await
            .unwrap()
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .unwrap();
        let guard = PostgresSchemaGuard {
            url: url.clone(),
            schema: schema.clone(),
        };
        let mut options = ConnectOptions::new(url);
        options.set_schema_search_path(schema);
        let conn = Database::connect(options).await.unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        Some((guard, conn))
    }

    #[tokio::test]
    async fn postgres_unregistered_scan_ignores_digests_and_registered_legacy_names() {
        let Some((_guard, conn)) = migrated_postgres_schema(
            "postgres_unregistered_scan_ignores_digests_and_registered_legacy_names",
        )
        .await
        else {
            return;
        };
        assert_unregistered_scan(&conn).await;
        conn.close().await.unwrap();
    }

    type ArtifactKey = (String, String, String);

    fn key(service: &str, space: &str, name: &str) -> ArtifactKey {
        (service.into(), space.into(), name.into())
    }

    /// The pre-anti-join scan from main (41785e6), frozen as the oracle: load every registered
    /// legacy key and every SQL/DuckDB artifact key, then compare them exactly in Rust. Returns
    /// the unregistered keys (digest names included, as the anti-join returns them) and the
    /// old decision.
    async fn old_unregistered_scan(conn: &DatabaseConnection) -> (Vec<ArtifactKey>, bool) {
        let registered: BTreeSet<ArtifactKey> = database_legacy_artifact::Entity::find()
            .select_only()
            .column(database_legacy_artifact::Column::Service)
            .column(database_legacy_artifact::Column::Space)
            .column(database_legacy_artifact::Column::PhysicalName)
            .into_tuple::<ArtifactKey>()
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .collect();
        let rows: Vec<ArtifactKey> = database_artifact::Entity::find()
            .filter(database_artifact::Column::Service.is_in(["sql", "duckdb"]))
            .select_only()
            .column(database_artifact::Column::Service)
            .column(database_artifact::Column::Space)
            .column(database_artifact::Column::Name)
            .into_tuple()
            .all(conn)
            .await
            .unwrap();
        let fenced = rows
            .iter()
            .any(|row| !is_digest_name(&row.2) && !registered.contains(row));
        let mut unregistered: Vec<ArtifactKey> = rows
            .into_iter()
            .filter(|row| !registered.contains(row))
            .collect();
        unregistered.sort();
        (unregistered, fenced)
    }

    /// The anti-join must return exactly the oracle's rows, as a multiset (a rewrite that
    /// duplicated or dropped a row fails), and `has_unmigrated_artifacts` must decide the same.
    /// Returns the non-digest rows the decision rests on.
    async fn assert_scan_matches_old_scan(
        conn: &DatabaseConnection,
        phase: &str,
    ) -> BTreeSet<ArtifactKey> {
        let (old, old_fenced) = old_unregistered_scan(conn).await;
        let mut new: Vec<ArtifactKey> = unregistered_artifact_query()
            .into_tuple()
            .all(conn)
            .await
            .unwrap();
        new.sort();
        if new != old {
            let (old_set, new_set): (BTreeSet<_>, BTreeSet<_>) =
                (old.iter().collect(), new.iter().collect());
            panic!(
                "{phase}: anti-join rows differ from the old scan (old {} rows, new {} rows)\n\
                 only old: {:?}\nonly new: {:?}",
                old.len(),
                new.len(),
                old_set.difference(&new_set).collect::<Vec<_>>(),
                new_set.difference(&old_set).collect::<Vec<_>>(),
            );
        }
        assert_eq!(
            has_unmigrated_artifacts(conn).await.unwrap(),
            old_fenced,
            "{phase}: decision"
        );
        new.into_iter()
            .filter(|row| !is_digest_name(&row.2))
            .collect()
    }

    async fn insert_scan_artifacts(conn: &DatabaseConnection, keys: &[ArtifactKey]) {
        for chunk in keys.chunks(100) {
            database_artifact::Entity::insert_many(chunk.iter().map(|(service, space, name)| {
                database_artifact::ActiveModel {
                    service: Set(service.clone()),
                    space: Set(space.clone()),
                    name: Set(name.clone()),
                    revision: Set(1),
                    content_hash: Set("fixture".into()),
                    payload: Set(vec![]),
                    size_bytes: Set(0),
                    backend: Set("sqlite".into()),
                    storage_mode: Set("database-blob".into()),
                    created_at: Set("2026-01-01T00:00:00Z".into()),
                    updated_at: Set("2026-01-01T00:00:00Z".into()),
                    checkpoint_size_bytes: Set(0),
                    checkpoint_content_hash: Set("fixture".into()),
                    delta_payload: Set(None),
                    delta_content_hash: Set(None),
                    delta_size_bytes: Set(0),
                    frozen: Set(false),
                    payload_encoding: Set(None),
                    delta_encoding: Set(None),
                    manifest: Set(None),
                }
            }))
            .exec(conn)
            .await
            .unwrap();
        }
    }

    async fn insert_scan_legacy(conn: &DatabaseConnection, keys: &[ArtifactKey]) {
        for chunk in keys.chunks(100) {
            database_legacy_artifact::Entity::insert_many(chunk.iter().map(
                |(service, space, name)| database_legacy_artifact::ActiveModel {
                    service: Set(service.clone()),
                    space: Set(space.clone()),
                    physical_name: Set(name.clone()),
                },
            ))
            .exec(conn)
            .await
            .unwrap();
        }
    }

    /// TC-780/TC-951: differential check of the `NOT EXISTS` anti-join against the old
    /// Rust-side scan, phase by phase over several hundred rows of mixed fixtures.
    async fn assert_unregistered_scan_matches_old_scan(conn: &DatabaseConnection) {
        const SERVICES: [&str; 2] = ["sql", "duckdb"];
        let spaces: Vec<String> = (0..6)
            .map(|i| format!("tinycloud:pkh:eip155:1:0x{i:040x}:default"))
            .collect();
        let digest = |seed: u64| format!("v2d{:064x}", seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let each_store = || {
            SERVICES
                .iter()
                .flat_map(|service| spaces.iter().map(move |space| (*service, space.as_str())))
        };

        // Empty tables.
        assert!(assert_scan_matches_old_scan(conn, "empty").await.is_empty());

        // Legacy rows whose artifact does not exist register nothing and fence nothing.
        let orphans: Vec<ArtifactKey> = each_store()
            .flat_map(|(service, space)| {
                (0..25).map(move |i| key(service, space, &format!("orphan-{i}")))
            })
            .collect();
        insert_scan_legacy(conn, &orphans).await;
        assert!(assert_scan_matches_old_scan(conn, "legacy only")
            .await
            .is_empty());

        // Registered legacy names, digest names (registered and not), and artifacts of other
        // services that the scan must ignore whatever their names.
        let mut artifacts = Vec::new();
        let mut legacy = Vec::new();
        for (n, (service, space)) in (0u64..).zip(each_store()) {
            for i in 0..20 {
                artifacts.push(key(service, space, &format!("db-{i}")));
                legacy.push(key(service, space, &format!("db-{i}")));
            }
            artifacts.push(key(service, space, "v2n"));
            for i in 0..7 {
                let name = digest(n * 100 + i + 1);
                artifacts.push(key(service, space, &name));
                if i < 2 {
                    legacy.push(key(service, space, &name));
                }
            }
        }
        for space in &spaces {
            for service in ["kv", "SQL", "DuckDB", "sqlite", "sql "] {
                artifacts.push(key(service, space, "threads"));
                artifacts.push(key(service, space, "never-registered"));
            }
        }
        insert_scan_artifacts(conn, &artifacts).await;
        insert_scan_legacy(conn, &legacy).await;
        assert!(
            assert_scan_matches_old_scan(conn, "registered and digests")
                .await
                .is_empty(),
            "only digest names are unregistered so far"
        );

        // Names that are unregistered, including ones registered only under another spelling,
        // space or service. Both scans compare exactly, so every one of them fences.
        let (a, b) = (spaces[0].as_str(), spaces[1].as_str());
        let mut unregistered: Vec<ArtifactKey> = each_store()
            .flat_map(|(service, space)| {
                (0..10).map(move |i| key(service, space, &format!("fresh-{i}")))
            })
            .collect();
        let mut variant_legacy = Vec::new();
        for (artifact, registered_as) in [
            // Case and whitespace variants of registered names, both directions.
            ("DB-3", "db-3"),
            ("db-4 ", "db-4"),
            (" db-5", "db-5"),
            ("db-6\t", "db-6"),
            ("threads", "Threads"),
            ("notes", "notes "),
            ("notes2", "NOTES2"),
            // Unicode: NFC vs NFD, and case folding beyond ASCII.
            ("caf\u{e9}", "cafe\u{301}"),
            ("stra\u{df}e", "STRASSE"),
            ("\u{c4}rger", "\u{e4}rger"),
            // Near-misses of the `v2n` digest spelling.
            ("v2N", "v2n"),
            ("v2n ", "v2n"),
        ] {
            unregistered.push(key("sql", a, artifact));
            variant_legacy.push(key("sql", a, registered_as));
        }
        // Near-misses of the `v2d<64 lowercase hex>` digest spelling.
        for name in [
            format!("v2d{}", "a".repeat(63) + "A"),
            format!("v2d{}", "0".repeat(63)),
            format!("v2d{}", "0".repeat(65)),
            format!("V2d{}", "0".repeat(64)),
            format!("v2d{}g", "0".repeat(63)),
        ] {
            unregistered.push(key("duckdb", a, &name));
        }
        // The same name registered in another space, a differently spelled space, or another
        // service.
        for (name, other) in [
            ("shared", key("sql", b, "shared")),
            ("upper-space", key("sql", &a.to_uppercase(), "upper-space")),
            ("other-service", key("duckdb", a, "other-service")),
            ("cased-service", key("SQL", a, "cased-service")),
            ("noise-service", key("kv", a, "noise-service")),
        ] {
            unregistered.push(key("sql", a, name));
            variant_legacy.push(other);
        }
        variant_legacy.sort();
        variant_legacy.dedup();
        variant_legacy.retain(|row| !legacy.contains(row));
        insert_scan_artifacts(conn, &unregistered).await;
        insert_scan_legacy(conn, &variant_legacy).await;
        let found = assert_scan_matches_old_scan(conn, "unregistered names").await;
        assert_eq!(
            found,
            unregistered.iter().cloned().collect::<BTreeSet<_>>(),
            "exactly the unregistered non-digest names fence"
        );

        // Registering all but one still fences; registering the last one clears it.
        let (last, rest) = unregistered.split_last().unwrap();
        insert_scan_legacy(conn, rest).await;
        let found = assert_scan_matches_old_scan(conn, "one left").await;
        assert_eq!(found, BTreeSet::from([last.clone()]));
        insert_scan_legacy(conn, std::slice::from_ref(last)).await;
        assert!(assert_scan_matches_old_scan(conn, "all registered")
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn unregistered_scan_matches_the_old_scan() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let dir = tempfile::tempdir().unwrap();
        let conn = Database::connect(format!(
            "sqlite:{}?mode=rwc",
            dir.path().join("caps.db").display()
        ))
        .await
        .unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        assert_unregistered_scan_matches_old_scan(&conn).await;
    }

    #[tokio::test]
    async fn postgres_unregistered_scan_matches_the_old_scan() {
        let Some((_guard, conn)) =
            migrated_postgres_schema("postgres_unregistered_scan_matches_the_old_scan").await
        else {
            return;
        };
        assert_unregistered_scan_matches_old_scan(&conn).await;
        conn.close().await.unwrap();
    }

    /// Let `by` pass on the tokio clock without sleeping. The clock runs normally again
    /// afterwards, so that real database calls do not race paused timers.
    async fn pass_time(by: Duration) {
        tokio::time::pause();
        tokio::time::advance(by).await;
        tokio::time::resume();
    }

    /// Let the answer reach the refresh age, and wait for the background task to replace it.
    async fn next_scan(cache: &EffectiveFenceCache) {
        let last = cache.inventory.lock().answer.unwrap().started;
        pass_time(LEGACY_SCAN_REFRESH_AGE).await;
        wait_for(cache, |inventory| inventory.answer.unwrap().started != last).await;
    }

    /// Wait, in real time, for the background task's next database call.
    async fn wait_for(cache: &EffectiveFenceCache, reached: impl Fn(&Inventory) -> bool) {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !reached(&cache.inventory.lock()) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the background task scans again");
    }

    /// The scan is reused until its refresh age, measured on the monotonic clock from the
    /// start of the scan, and then re-run in the background, within `LEGACY_SCAN_TTL`.
    #[tokio::test]
    async fn effective_fence_reuses_a_legacy_scan_for_the_ttl_and_rescans_after_it() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let conn = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        let cache = EffectiveFenceCache::default();

        assert!(!cache.check(&conn, false).await.unwrap());
        artifact("sql", "test-space", "threads")
            .insert(&conn)
            .await
            .unwrap();

        const EARLY: Duration = Duration::from_secs(5);
        pass_time(LEGACY_SCAN_REFRESH_AGE - EARLY).await;
        assert!(
            !cache.check(&conn, false).await.unwrap(),
            "a scan younger than the refresh age is reused"
        );

        let first_scan = cache.inventory.lock().answer.unwrap().started;
        next_scan(&cache).await;
        assert!(
            cache.check(&conn, false).await.unwrap(),
            "a scan past the refresh age is re-run and sees the new artifact"
        );
        let answer = cache.inventory.lock().answer.unwrap();
        assert!(answer.unmigrated);
        assert!(
            answer.started.elapsed() < Duration::from_secs(5),
            "the re-run is timestamped now"
        );
        assert!(answer.started - first_scan < LEGACY_SCAN_TTL);
    }

    #[tokio::test]
    async fn effective_fence_caches_legacy_scan_but_observes_metadata_fence_live() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let dir = tempfile::tempdir().unwrap();
        let conn = Database::connect(format!(
            "sqlite:{}?mode=rwc",
            dir.path().join("caps.db").display()
        ))
        .await
        .unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        let cache = EffectiveFenceCache::default();
        assert!(!cache.check(&conn, false).await.unwrap());
        database_artifact::ActiveModel {
            service: Set("sql".into()),
            space: Set("test-space".into()),
            name: Set("threads".into()),
            revision: Set(1),
            content_hash: Set("fixture".into()),
            payload: Set(vec![]),
            size_bytes: Set(0),
            backend: Set("sqlite".into()),
            storage_mode: Set("database-blob".into()),
            created_at: Set("2026-01-01T00:00:00Z".into()),
            updated_at: Set("2026-01-01T00:00:00Z".into()),
            checkpoint_size_bytes: Set(0),
            checkpoint_content_hash: Set("fixture".into()),
            delta_payload: Set(None),
            delta_content_hash: Set(None),
            delta_size_bytes: Set(0),
            frozen: Set(false),
            payload_encoding: Set(None),
            delta_encoding: Set(None),
            manifest: Set(None),
        }
        .insert(&conn)
        .await
        .unwrap();
        assert!(!cache.check(&conn, false).await.unwrap(), "scan is cached");
        next_scan(&cache).await;
        assert!(
            cache.check(&conn, false).await.unwrap(),
            "unmigrated artifact fences"
        );
        database_legacy_artifact::ActiveModel {
            service: Set("sql".into()),
            space: Set("test-space".into()),
            physical_name: Set("threads".into()),
        }
        .insert(&conn)
        .await
        .unwrap();
        next_scan(&cache).await;
        assert!(
            !cache.check(&conn, false).await.unwrap(),
            "migration clears auto fence"
        );
        set_fence(&conn, true).await.unwrap();
        assert!(
            cache.check(&conn, false).await.unwrap(),
            "metadata fence bypasses cached false"
        );
        set_fence(&conn, false).await.unwrap();
        assert!(!cache.check(&conn, false).await.unwrap());
        assert!(
            cache.check(&conn, true).await.unwrap(),
            "configured fence is immediate"
        );
    }

    /// A connection whose fence row is absent and whose inventory scan is scripted. It does no
    /// I/O, so tests can run on the paused clock.
    #[derive(Clone, Debug)]
    struct ScriptedScans(Arc<Script>);

    #[derive(Debug)]
    struct Script {
        behavior: parking_lot::Mutex<Behavior>,
        /// Start time of every scan.
        starts: parking_lot::Mutex<Vec<Instant>>,
        running: std::sync::atomic::AtomicUsize,
        most_running: std::sync::atomic::AtomicUsize,
    }

    #[derive(Clone, Copy, Debug)]
    enum Behavior {
        Succeed(Duration),
        Fail(Duration),
        Hang,
        Panic,
    }

    impl ScriptedScans {
        fn new(behavior: Behavior) -> Self {
            Self(Arc::new(Script {
                behavior: parking_lot::Mutex::new(behavior),
                starts: Default::default(),
                running: Default::default(),
                most_running: Default::default(),
            }))
        }

        fn set(&self, behavior: Behavior) {
            *self.0.behavior.lock() = behavior;
        }

        fn scans(&self) -> usize {
            self.0.starts.lock().len()
        }

        fn most_running(&self) -> usize {
            self.0
                .most_running
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Seconds between the starts of consecutive scans.
        fn gaps(&self) -> Vec<u64> {
            let starts = self.0.starts.lock();
            starts
                .windows(2)
                .map(|pair| (pair[1] - pair[0]).as_secs())
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl ConnectionTrait for ScriptedScans {
        fn get_database_backend(&self) -> sea_orm::DatabaseBackend {
            sea_orm::DatabaseBackend::Sqlite
        }

        async fn execute(&self, _: sea_orm::Statement) -> Result<sea_orm::ExecResult, DbErr> {
            unreachable!("the fence check only reads")
        }

        async fn execute_unprepared(&self, _: &str) -> Result<sea_orm::ExecResult, DbErr> {
            unreachable!("the fence check only reads")
        }

        async fn query_one(
            &self,
            _: sea_orm::Statement,
        ) -> Result<Option<sea_orm::QueryResult>, DbErr> {
            Ok(None)
        }

        async fn query_all(
            &self,
            _: sea_orm::Statement,
        ) -> Result<Vec<sea_orm::QueryResult>, DbErr> {
            use std::sync::atomic::Ordering::SeqCst;

            struct Running<'a>(&'a Script);
            impl Drop for Running<'_> {
                fn drop(&mut self) {
                    self.0.running.fetch_sub(1, SeqCst);
                }
            }

            self.0.starts.lock().push(Instant::now());
            let running = self.0.running.fetch_add(1, SeqCst) + 1;
            self.0.most_running.fetch_max(running, SeqCst);
            let _running = Running(&self.0);
            let behavior = *self.0.behavior.lock();
            match behavior {
                Behavior::Succeed(after) => {
                    tokio::time::sleep(after).await;
                    Ok(vec![])
                }
                Behavior::Fail(after) => {
                    tokio::time::sleep(after).await;
                    Err(DbErr::Custom("scripted failure".into()))
                }
                Behavior::Hang => std::future::pending().await,
                Behavior::Panic => panic!("scripted panic"),
            }
        }
    }

    const fn secs(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    /// One request per second from each of two spaces, for five minutes of scans that each take
    /// 20 s, the client statement limit. None waits once the first answer exists.
    #[tokio::test(start_paused = true)]
    async fn requests_do_not_wait_for_a_slow_scan_once_an_answer_exists() {
        let conn = ScriptedScans::new(Behavior::Succeed(secs(20)));
        let cache = EffectiveFenceCache::default();
        while cache.check(&conn, false).await.is_err() {
            tokio::time::sleep(secs(1)).await;
        }

        for second in 0..300 {
            let asked = Instant::now();
            let (first_space, second_space) =
                tokio::join!(cache.check(&conn, false), cache.check(&conn, false));
            assert!(!first_space.unwrap() && !second_space.unwrap());
            assert_eq!(
                asked.elapsed(),
                Duration::ZERO,
                "a request {second} s after the first answer waited for a scan"
            );
            tokio::time::sleep(secs(1)).await;
        }
        assert!(conn.scans() >= 10, "{} scans", conn.scans());
        assert_eq!(conn.most_running(), 1);
        // Each scan starts at the refresh age, so it finishes before the last answer is 60 s old.
        assert!(conn.gaps().iter().all(|gap| *gap == 30));
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_first_requests_share_one_scan() {
        let conn = ScriptedScans::new(Behavior::Succeed(secs(1)));
        let cache = EffectiveFenceCache::default();
        let began = Instant::now();
        let answers = futures::future::join_all((0..500).map(|_| cache.check(&conn, false))).await;
        assert!(answers.into_iter().all(|answer| !answer.unwrap()));
        assert_eq!((began.elapsed(), conn.scans()), (secs(1), 1));
    }

    /// Without a successful scan a request waits at most 2 s and then gets a retryable error,
    /// never a guess. The scan goes on, and later requests use its result.
    #[tokio::test(start_paused = true)]
    async fn a_request_waits_at_most_two_seconds_for_the_first_scan() {
        let conn = ScriptedScans::new(Behavior::Succeed(secs(20)));
        let cache = EffectiveFenceCache::default();
        let began = Instant::now();
        for asked_at in [0, 5, 17] {
            tokio::time::sleep_until(began + secs(asked_at)).await;
            let answer = cache.check(&conn, false).await;
            assert!(matches!(answer, Err(MigrationError::InventoryPending)));
            assert_eq!(began.elapsed(), secs(asked_at + 2));
        }
        // 1.5 s before the scan ends: this request still gets its result.
        tokio::time::sleep(Duration::from_millis(500) - Duration::from_millis(1)).await;
        assert!(!cache.check(&conn, false).await.unwrap());
        assert_eq!((began.elapsed(), conn.scans()), (secs(20), 1));
    }

    /// `start` scans before any request and does not wait for the scan.
    #[tokio::test(start_paused = true)]
    async fn start_scans_ahead_of_the_first_request() {
        let conn = ScriptedScans::new(Behavior::Succeed(secs(5)));
        let cache = EffectiveFenceCache::default();
        let began = Instant::now();
        cache.start(&conn);
        cache.start(&conn);
        assert_eq!(began.elapsed(), Duration::ZERO);
        tokio::time::sleep(secs(5)).await;
        assert!(!cache.check(&conn, false).await.unwrap());
        assert_eq!((began.elapsed(), conn.scans()), (secs(5), 1));

        // It keeps the answer fresh without any request.
        tokio::time::sleep(secs(3600)).await;
        assert!(!cache.check(&conn, false).await.unwrap());
        assert_eq!(began.elapsed(), secs(3605));
        assert!(cache.inventory.lock().age() < LEGACY_SCAN_TTL);
    }

    /// Dropping the request that started the scan, or any other waiter, neither cancels nor
    /// restarts it.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_request_leaves_the_scan_to_the_others() {
        let conn = ScriptedScans::new(Behavior::Succeed(Duration::from_millis(1500)));
        let cache = EffectiveFenceCache::default();
        let (dropped, kept) = tokio::join!(
            tokio::time::timeout(secs(1), cache.check(&conn, false)),
            cache.check(&conn, false),
        );
        assert!(dropped.is_err());
        assert!(!kept.unwrap());
        assert_eq!(conn.scans(), 1);

        // With every waiter gone the scan still completes and serves the next request.
        let conn = ScriptedScans::new(Behavior::Succeed(Duration::from_millis(1500)));
        let cache = EffectiveFenceCache::default();
        tokio::time::timeout(secs(1), cache.check(&conn, false))
            .await
            .unwrap_err();
        tokio::time::sleep(secs(1)).await;
        let asked = Instant::now();
        assert!(!cache.check(&conn, false).await.unwrap());
        assert_eq!((asked.elapsed(), conn.scans()), (Duration::ZERO, 1));
    }

    /// Requests get a failed first scan's error at once, and only the background task retries.
    #[tokio::test(start_paused = true)]
    async fn failed_first_scans_are_shared_and_backed_off() {
        let conn = ScriptedScans::new(Behavior::Fail(secs(1)));
        let cache = EffectiveFenceCache::default();
        let began = Instant::now();
        let answers = futures::future::join_all((0..50).map(|_| cache.check(&conn, false))).await;
        for answer in answers {
            assert!(matches!(answer, Err(MigrationError::InventoryPending)));
        }
        assert_eq!((began.elapsed(), conn.scans()), (secs(1), 1));
        cache.check(&conn, false).await.unwrap_err();
        assert_eq!((began.elapsed(), conn.scans()), (secs(1), 1));

        while conn.scans() < 12 {
            cache.check(&conn, false).await.unwrap_err();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let starts = conn.0.starts.lock().clone();
        for (pair, base) in starts
            .windows(2)
            .zip([1, 2, 4, 8, 16, 32, 60, 60, 60, 60, 60])
        {
            let pause = pair[1] - pair[0] - secs(1);
            // Timers have millisecond resolution.
            assert!(
                pause >= secs(base) / 2 && pause <= secs(base) + Duration::from_millis(2),
                "{pause:?} for {base} s"
            );
        }
        assert_eq!(conn.most_running(), 1);

        conn.set(Behavior::Succeed(secs(1)));
        tokio::time::sleep(LEGACY_SCAN_BACKOFF_MAX + secs(3)).await;
        assert!(!cache.check(&conn, false).await.unwrap());
        assert_eq!(cache.inventory.lock().failures, 0);
    }

    #[test]
    fn the_scan_backoff_has_jitter_and_a_cap() {
        for (failures, base) in [(1, 1), (2, 2), (6, 32), (7, 60), (40, 60), (u32::MAX, 60)] {
            let pauses: BTreeSet<Duration> = (0..200).map(|_| scan_backoff(failures)).collect();
            assert!(*pauses.first().unwrap() >= secs(base) / 2);
            assert!(*pauses.last().unwrap() <= secs(base));
            assert!(pauses.len() > 100, "{failures} failures");
        }
    }

    /// While scans fail, hang or panic, the last `false` is used until 15 minutes after its
    /// scan STARTED, without waiting, and refused from then on. A failed scan does not renew it.
    #[tokio::test(start_paused = true)]
    async fn a_false_answer_is_used_for_fifteen_minutes_from_its_scan_start() {
        for broken in [
            Behavior::Fail(secs(0)),
            Behavior::Fail(secs(20)),
            Behavior::Hang,
            Behavior::Panic,
        ] {
            let conn = ScriptedScans::new(Behavior::Succeed(secs(1)));
            let cache = EffectiveFenceCache::default();
            assert!(!cache.check(&conn, false).await.unwrap());
            let scanned = conn.0.starts.lock()[0];
            conn.set(broken);
            while scanned.elapsed() < secs(1200) {
                let asked = Instant::now();
                let answer = cache.check(&conn, false).await;
                assert_eq!(asked.elapsed(), Duration::ZERO, "{broken:?} waited");
                if asked - scanned <= LEGACY_SCAN_MAX_AGE {
                    assert!(!answer.unwrap(), "{broken:?} at {:?}", asked - scanned);
                } else {
                    assert!(
                        matches!(answer, Err(MigrationError::InventoryExpired)),
                        "{broken:?} at {:?}",
                        asked - scanned
                    );
                }
                assert_eq!(cache.inventory.lock().answer.unwrap().started, scanned);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            assert!(conn.scans() > 10, "{broken:?} keeps being retried");
            assert_eq!(conn.most_running(), 1);

            conn.set(Behavior::Succeed(secs(1)));
            tokio::time::sleep(LEGACY_SCAN_LIMIT + LEGACY_SCAN_BACKOFF_MAX + secs(2)).await;
            assert!(!cache.check(&conn, false).await.unwrap(), "{broken:?}");
        }
    }

    /// The answer changes at exactly 15 minutes.
    #[tokio::test(start_paused = true)]
    async fn the_verdict_follows_the_last_successful_scan() {
        let aged = |unmigrated, age: Duration| Inventory {
            answer: Some(InventoryAnswer {
                started: Instant::now() - age,
                unmigrated,
            }),
            ..Default::default()
        };
        tokio::time::advance(secs(1_000_000)).await;
        let ms = Duration::from_millis(1);
        for age in [secs(0), secs(60), secs(61), LEGACY_SCAN_MAX_AGE] {
            assert!(matches!(aged(false, age).verdict(), Some(Ok(false))));
        }
        for age in [LEGACY_SCAN_MAX_AGE + ms, secs(100_000)] {
            assert!(matches!(
                aged(false, age).verdict(),
                Some(Err(MigrationError::InventoryExpired))
            ));
        }
        for age in [secs(0), secs(61), LEGACY_SCAN_MAX_AGE + ms, secs(100_000)] {
            assert!(matches!(aged(true, age).verdict(), Some(Ok(true))));
        }
        assert!(Inventory::default().verdict().is_none());
        let failed = Inventory {
            backing_off: true,
            ..Default::default()
        };
        assert!(matches!(
            failed.verdict(),
            Some(Err(MigrationError::InventoryPending))
        ));
    }

    /// A refresh that fails at the 20 s client statement limit leaves time for a retry before
    /// the answer is 60 s old.
    #[tokio::test(start_paused = true)]
    async fn one_timed_out_refresh_is_retried_within_the_ttl() {
        let conn = ScriptedScans::new(Behavior::Succeed(secs(1)));
        let cache = EffectiveFenceCache::default();
        cache.check(&conn, false).await.unwrap();
        conn.set(Behavior::Fail(secs(20)));
        for _ in 0..120 {
            if conn.scans() == 2 {
                conn.set(Behavior::Succeed(secs(5)));
            }
            assert!(!cache.check(&conn, false).await.unwrap());
            assert!(cache.inventory.lock().age() < LEGACY_SCAN_TTL);
            tokio::time::sleep(secs(1)).await;
        }
        assert!(conn.scans() >= 4);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_cache_stops_its_background_task() {
        let conn = ScriptedScans::new(Behavior::Succeed(secs(1)));
        // While it pauses, and in the middle of a scan.
        for wait in [Duration::from_millis(4500), Duration::from_millis(29_500)] {
            let cache = EffectiveFenceCache::default();
            cache.check(&conn, false).await.unwrap();
            tokio::time::sleep(wait).await;
            let scans = conn.scans();
            drop(cache);
            tokio::time::sleep(secs(120)).await;
            assert_eq!(conn.scans(), scans);
            assert_eq!(Arc::strong_count(&conn.0), 1, "its connection is released");
        }
        assert_eq!(conn.0.running.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(conn.scans(), 3, "the second cache was stopped mid-scan");
    }

    /// A background task that is gone, as after its runtime shut down, strands nobody: its
    /// waiters fail, and the next request starts another.
    #[tokio::test(start_paused = true)]
    async fn a_lost_background_task_is_replaced() {
        let conn = ScriptedScans::new(Behavior::Hang);
        let cache = EffectiveFenceCache::default();
        let began = Instant::now();
        let (waiter, ()) = tokio::join!(cache.check(&conn, false), async {
            tokio::time::sleep(secs(1)).await;
            cache.inventory.lock().refresher.as_ref().unwrap().1.abort();
        });
        assert!(matches!(waiter, Err(MigrationError::InventoryPending)));
        assert_eq!(began.elapsed(), secs(1));

        conn.set(Behavior::Succeed(secs(1)));
        assert!(!cache.check(&conn, false).await.unwrap());
        assert_eq!(conn.most_running(), 1);
    }

    /// With real rows: `true` holds while scans fail, whatever its age, and neither gives way to
    /// the `false` before it nor expires. The live fence row wins over a cached `false`.
    #[tokio::test]
    async fn a_true_answer_holds_until_a_scan_returns_false() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let conn = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        let cache = EffectiveFenceCache::default();
        assert!(!cache.check(&conn, false).await.unwrap());

        // A cached `false`: the durable and the configured fence still win at once.
        set_fence(&conn, true).await.unwrap();
        assert!(cache.check(&conn, false).await.unwrap());
        set_fence(&conn, false).await.unwrap();
        assert!(!cache.check(&conn, false).await.unwrap());
        assert!(cache.check(&conn, true).await.unwrap());

        artifact("sql", "test-space", "threads")
            .insert(&conn)
            .await
            .unwrap();
        next_scan(&cache).await;
        assert!(cache.check(&conn, false).await.unwrap());

        // Registering the artifact is not enough while scans fail: the scan reads a table that
        // the fence row does not need.
        legacy("sql", "test-space", "threads")
            .insert(&conn)
            .await
            .unwrap();
        conn.execute_unprepared("ALTER TABLE database_artifact RENAME TO moved")
            .await
            .unwrap();
        for failures in 1..=4 {
            // Past the pause after any failure, and four times this is past 15 minutes.
            pass_time(secs(300)).await;
            wait_for(&cache, |inventory| inventory.failures >= failures).await;
            assert!(cache.check(&conn, false).await.unwrap());
        }
        assert!(cache.inventory.lock().age() > LEGACY_SCAN_MAX_AGE);

        conn.execute_unprepared("ALTER TABLE moved RENAME TO database_artifact")
            .await
            .unwrap();
        pass_time(LEGACY_SCAN_BACKOFF_MAX).await;
        wait_for(&cache, |inventory| inventory.failures == 0).await;
        assert!(!cache.check(&conn, false).await.unwrap());
    }

    /// Turning the durable fence on takes effect at once, also while scans fail and requests
    /// run on an old `false`.
    #[tokio::test]
    async fn the_durable_fence_wins_over_an_old_false_answer() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let conn = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        let cache = EffectiveFenceCache::default();
        assert!(!cache.check(&conn, false).await.unwrap());
        conn.execute_unprepared("ALTER TABLE database_artifact RENAME TO moved")
            .await
            .unwrap();
        pass_time(LEGACY_SCAN_STALE_AGE).await;
        wait_for(&cache, |inventory| inventory.failures > 0).await;
        assert!(cache.inventory.lock().age() > LEGACY_SCAN_TTL);
        assert!(!cache.check(&conn, false).await.unwrap());
        set_fence(&conn, true).await.unwrap();
        assert!(cache.check(&conn, false).await.unwrap());
    }

    /// An error reading the live fence row refuses the request even with a cached `false`.
    #[tokio::test]
    async fn a_fence_row_read_error_is_not_covered_by_a_cached_answer() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let conn = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        let cache = EffectiveFenceCache::default();
        assert!(!cache.check(&conn, false).await.unwrap());
        conn.execute_unprepared("DROP TABLE database_identity_fence")
            .await
            .unwrap();
        assert!(matches!(
            cache.check(&conn, false).await,
            Err(MigrationError::Database(_))
        ));
    }

    /// One line per scan, and one more per failed scan once the last answer is 5 minutes old,
    /// with counts, durations and fixed words only.
    #[tokio::test(start_paused = true)]
    async fn each_scan_logs_counts_and_durations() {
        use tracing_subscriber::layer::SubscriberExt;

        #[derive(Clone, Default)]
        struct Lines(Arc<parking_lot::Mutex<Vec<String>>>);
        struct Line(String);
        impl tracing::field::Visit for Line {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{}={value:?} ", field.name()));
            }
        }
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let mut line = Line(format!("{} ", event.metadata().level()));
                event.record(&mut line);
                if line.0.contains("artifact_inventory_") {
                    self.0.lock().push(line.0.trim_end().to_owned());
                }
            }
        }

        // While only one subscriber is alive, `tracing` asks whichever thread first reaches a
        // log line whether it is wanted, which can be another test's. A second one avoids that.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let lines = Lines::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
        let conn = ScriptedScans::new(Behavior::Succeed(Duration::from_millis(1500)));
        let cache = EffectiveFenceCache::default();
        let (first, second) = tokio::join!(cache.check(&conn, false), async {
            tokio::time::sleep(secs(1)).await;
            cache.check(&conn, false).await
        });
        assert!(!first.unwrap() && !second.unwrap());
        conn.set(Behavior::Fail(secs(2)));
        tokio::time::sleep(secs(31)).await;
        assert_eq!(
            *lines.0.lock(),
            [
                "INFO message=artifact inventory scanned event=\"artifact_inventory_scan\" \
                 outcome=\"clear\" duration_ms=1500 rows=0 waiters=2 longest_wait_ms=1500 \
                 failures=0",
                "INFO message=artifact inventory scan failed event=\"artifact_inventory_scan\" \
                 outcome=\"failed\" error_class=\"other\" duration_ms=2000 waiters=0 \
                 longest_wait_ms=0 failures=1 age_ms=32000",
            ]
        );

        let stale = |line: &String| line.contains("artifact_inventory_stale");
        while cache.inventory.lock().age() < LEGACY_SCAN_STALE_AGE {
            assert!(!lines.0.lock().iter().any(stale));
            tokio::time::sleep(secs(1)).await;
        }
        tokio::time::sleep(LEGACY_SCAN_BACKOFF_MAX + secs(3)).await;
        let line = lines.0.lock().iter().find(|line| stale(line)).cloned();
        let line = line.expect("logged at the first failure after five minutes");
        assert!(
            line.starts_with(
                "INFO message=artifact inventory is stale event=\"artifact_inventory_stale\" \
                 error_class=\"other\" failures="
            ),
            "{line}"
        );
    }

    /// Names around the digest spellings: every length near 67, and at every position of a
    /// digest a character that is not lowercase hex.
    fn digest_name_candidates(with_nul: bool) -> BTreeSet<String> {
        let digest = format!("v2d{}", "0123456789abcdef".repeat(4));
        let mut names: BTreeSet<String> = [
            "v2n",
            "v2N",
            "V2n",
            "V2N",
            "v2n ",
            " v2n",
            "v2n\n",
            "v2nn",
            "v2",
            "v2d",
            "v2d ",
            "x",
            "%",
            "_",
            "threads",
            "v2d%",
            "caf\u{e9}",
        ]
        .map(String::from)
        .into();
        for seed in 0..32u64 {
            names.insert(logical_name(Some(&format!("web/{seed}"))));
        }
        for fill in [
            "0", "9", "a", "f", "g", "A", "F", " ", "\u{e9}", "\u{ff10}", "\u{661}",
        ] {
            for len in [0, 1, 21, 22, 31, 32, 62, 63, 64, 65, 66, 128] {
                names.insert(format!("v2d{}", fill.repeat(len)));
            }
        }
        // 67 bytes in fewer characters, and 67 characters in more bytes.
        names.insert(format!("v2d{}\u{e9}", "a".repeat(62)));
        names.insert(format!("v2d{}\u{e9}", "a".repeat(63)));
        for prefix in ["V2d", "v2D", "v2e", "v2n", "v3d", " v2", "2vd", "d2v"] {
            names.insert(format!("{prefix}{}", &digest[3..]));
        }
        for wrapped in [" ", "\n", "\t", "\r\n", "0", "a"] {
            names.insert(format!("{digest}{wrapped}"));
            names.insert(format!("{wrapped}{digest}"));
            names.insert(format!("{}{wrapped}", &digest[..66]));
        }
        let mut others = vec![
            '/', ':', '@', '`', 'g', 'z', 'A', 'F', 'G', 'O', 'l', ' ', '\n', '.', '-', '[', ']',
            '^', '*', '?', '\\', '\'', '\u{e9}', '\u{ff11}', '\u{ff41}', '\u{430}',
        ];
        if with_nul {
            others.push('\0');
            names.insert("v2n\0".into());
            names.insert(format!("{digest}\0"));
            names.insert(format!("{digest}\0threads"));
            for digits in [0, 1, 10, 63] {
                names.insert(format!(
                    "{}\0{}",
                    &digest[..3 + digits],
                    "x".repeat(63 - digits)
                ));
            }
        }
        for at in 0..digest.len() {
            for other in &others {
                names.insert(format!("{}{other}{}", &digest[..at], &digest[at + 1..]));
            }
        }
        names
    }

    /// The database predicate must match exactly the names `is_digest_name` accepts. A name it
    /// matched beyond those would be an artifact the scan never sees.
    async fn assert_digest_filter_is_exact(conn: &DatabaseConnection) {
        let backend = conn.get_database_backend();
        let candidates = digest_name_candidates(backend == sea_orm::DatabaseBackend::Sqlite);
        let keys: Vec<ArtifactKey> = candidates
            .iter()
            .map(|name| key("sql", "test-space", name))
            .collect();
        insert_scan_artifacts(conn, &keys).await;
        let filter = || digest_name_filter(backend).unwrap();
        let names = |condition: SimpleExpr| async move {
            artifact_identity_query()
                .filter(condition)
                .into_tuple::<ArtifactKey>()
                .all(conn)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.2)
                .collect::<BTreeSet<_>>()
        };
        let (digests, others): (BTreeSet<_>, BTreeSet<_>) = candidates
            .into_iter()
            .partition(|name| is_digest_name(name));
        assert!(digests.len() > 32 && others.len() > 1500);
        let left_out = names(filter()).await;
        assert_eq!(
            left_out.difference(&digests).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "names hidden from the scan"
        );
        assert_eq!(left_out, digests);
        assert_eq!(names(filter().not()).await, others);

        // The scan itself returns the others only, and nothing once they are registered.
        let scan = scan_unmigrated_artifacts(conn).await.unwrap();
        assert_eq!((scan.unmigrated, scan.rows), (true, others.len()));
        let others: Vec<ArtifactKey> = others
            .iter()
            .map(|name| key("sql", "test-space", name))
            .collect();
        let (last, rest) = others.split_last().unwrap();
        insert_scan_legacy(conn, rest).await;
        let scan = scan_unmigrated_artifacts(conn).await.unwrap();
        assert_eq!((scan.unmigrated, scan.rows), (true, 1));
        insert_scan_legacy(conn, std::slice::from_ref(last)).await;
        let scan = scan_unmigrated_artifacts(conn).await.unwrap();
        assert_eq!((scan.unmigrated, scan.rows), (false, 0));
    }

    #[tokio::test]
    async fn digest_filter_matches_exactly_the_digest_names() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let conn = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        assert_digest_filter_is_exact(&conn).await;
    }

    #[tokio::test]
    async fn postgres_digest_filter_matches_exactly_the_digest_names() {
        let Some((_guard, conn)) =
            migrated_postgres_schema("postgres_digest_filter_matches_exactly_the_digest_names")
                .await
        else {
            return;
        };
        assert_digest_filter_is_exact(&conn).await;
        conn.close().await.unwrap();
    }

    #[test]
    fn only_exact_n2_names_are_excluded_and_invalid_legacy_names_fail_preview() {
        let digest = logical_name(Some("web/threads"));
        assert!(is_digest_name(&digest));
        assert!(is_digest_name("v2n"));
        assert!(!is_digest_name("v2dnot-a-digest"));
        assert!(!is_digest_name("v2dABC"));
        let jwk = tinycloud_auth::ssi::jwk::JWK::generate_ed25519().unwrap();
        let did = tinycloud_auth::resolver::DID_METHODS
            .generate(&jwk, "key")
            .unwrap();
        let space =
            tinycloud_auth::resource::SpaceId::new(did, "preview".parse().unwrap()).unwrap();
        let item = InventoryItem {
            service: "sql".into(),
            space: space.to_string(),
            physical_name: "notes..v2".into(),
            durable: true,
            cached: false,
            paths: vec![Some("web/notes..v2".into())],
            classification: "unique".into(),
            collision: false,
            metadata: None,
            offline_fingerprint: None,
        };
        assert!(matches!(
            validate_inventory(std::slice::from_ref(&item)),
            Err(MigrationError::InvalidInventory(_))
        ));
        let mut unattributed = item;
        unattributed.classification = "unattributed".into();
        unattributed.paths.clear();
        assert!(matches!(
            validate_inventory(&[unattributed]),
            Err(MigrationError::InvalidInventory(_))
        ));
    }

    #[test]
    fn checkpoint_scans_space_caches_without_renaming_files() {
        let root = tempfile::tempdir().unwrap();
        let sql_dir = root.path().join("sql").join("space");
        std::fs::create_dir_all(&sql_dir).unwrap();
        let sql_path = sql_dir.join("threads.db");
        let db = rusqlite::Connection::open(&sql_path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('row');",
        )
        .unwrap();
        drop(db);
        #[cfg(feature = "duckdb")]
        {
            let duck_dir = root.path().join("duckdb").join("space");
            std::fs::create_dir_all(&duck_dir).unwrap();
            let duck = duckdb::Connection::open(duck_dir.join("default.duckdb")).unwrap();
            duck.execute_batch("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('row');")
                .unwrap();
        }
        let counts = checkpoint_cache(root.path()).unwrap();
        assert_eq!(counts.0, 1);
        #[cfg(feature = "duckdb")]
        assert_eq!(counts.1, 1);
        #[cfg(not(feature = "duckdb"))]
        assert_eq!(counts.1, 0);
        assert!(sql_path.exists());
    }

    /// `resolve`'s outcome as a comparable value. Every fixture below is
    /// expected to resolve or to fail with one of these three errors.
    fn resolve_outcome(result: Result<String, MigrationError>) -> String {
        match result {
            Ok(name) => format!("ok:{name}"),
            Err(MigrationError::Collision) => "collision".into(),
            Err(MigrationError::MissingLegacyArtifact) => "missing-legacy-artifact".into(),
            Err(MigrationError::Quarantined) => "quarantined".into(),
            Err(other) => panic!("unexpected resolve error: {other:?}"),
        }
    }

    fn artifact(service: &str, space: &str, name: &str) -> database_artifact::ActiveModel {
        database_artifact::ActiveModel {
            service: Set(service.into()),
            space: Set(space.into()),
            name: Set(name.into()),
            revision: Set(1),
            content_hash: Set("fixture".into()),
            payload: Set(vec![]),
            size_bytes: Set(0),
            backend: Set("sqlite".into()),
            storage_mode: Set("database-blob".into()),
            created_at: Set("2026-01-01T00:00:00Z".into()),
            updated_at: Set("2026-01-01T00:00:00Z".into()),
            checkpoint_size_bytes: Set(0),
            checkpoint_content_hash: Set("fixture".into()),
            delta_payload: Set(None),
            delta_content_hash: Set(None),
            delta_size_bytes: Set(0),
            frozen: Set(false),
            payload_encoding: Set(None),
            delta_encoding: Set(None),
            manifest: Set(None),
        }
    }

    fn legacy(service: &str, space: &str, name: &str) -> database_legacy_artifact::ActiveModel {
        database_legacy_artifact::ActiveModel {
            service: Set(service.into()),
            space: Set(space.into()),
            physical_name: Set(name.into()),
        }
    }

    fn alias(
        service: &str,
        space: &str,
        path: Option<&str>,
        physical: &str,
    ) -> database_alias::ActiveModel {
        database_alias::ActiveModel {
            service: Set(service.into()),
            space: Set(space.into()),
            logical_name: Set(logical_name(path)),
            path: Set(path.map(str::to_owned)),
            physical_name: Set(physical.into()),
        }
    }

    /// Asserts each `(path, expected)` through both resolvers.
    async fn assert_resolves(
        conn: &DatabaseConnection,
        service: &str,
        space: &str,
        step: &str,
        expected: &[(Option<&str>, String)],
    ) {
        for (path, expected) in expected {
            let single = resolve_outcome(resolve(conn, service, space, *path).await);
            let sequential = resolve_outcome(resolve_sequential(conn, service, space, *path).await);
            assert_eq!(
                single, sequential,
                "{service}/{step}/{path:?}: single vs sequential"
            );
            assert_eq!(&single, expected, "{service}/{step}/{path:?}");
        }
    }

    /// Every branch of `resolve`, checked against the statement-per-lookup
    /// oracle and against the outcome each branch is meant to produce. Each
    /// case gets its own space, and unrelated rows in other spaces and
    /// services must not change any outcome.
    ///
    /// These tables have no time-bounded or status column: a database identity
    /// cannot expire, and a legacy row's presence is its quarantine. The only
    /// lifecycle transitions are the rows themselves appearing or going away,
    /// so the cases below also cover an alias withdrawn by `clear_alias`
    /// (the old artifact stays registered), an alias whose legacy row or
    /// artifact is gone, and a legacy row with no artifact (cache-only).
    async fn assert_resolve_matches_sequential(conn: &DatabaseConnection) {
        enum Row<'a> {
            Artifact(&'a str),
            Legacy(&'a str),
            Alias(Option<&'a str>, &'a str),
        }
        use Row::{Alias, Artifact, Legacy};
        let threads = logical_name(Some("app/threads"));
        let digest_of = |path: Option<&str>| format!("ok:{}", logical_name(path));
        // (case, path, rows in the case's own space, expected outcome)
        let cases: Vec<(&str, Option<&str>, Vec<Row>, String)> = vec![
            (
                "miss",
                Some("app/threads"),
                vec![],
                digest_of(Some("app/threads")),
            ),
            (
                "miss-short",
                Some("threads"),
                vec![],
                digest_of(Some("threads")),
            ),
            ("miss-pathless", None, vec![], "ok:v2n".into()),
            (
                "alias-hit",
                Some("app/threads"),
                vec![
                    Alias(Some("app/threads"), "threads"),
                    Legacy("threads"),
                    Artifact("threads"),
                ],
                "ok:threads".into(),
            ),
            (
                "alias-hit-pathless",
                None,
                vec![
                    Alias(None, "default"),
                    Legacy("default"),
                    Artifact("default"),
                ],
                "ok:default".into(),
            ),
            (
                "alias-collides-with-digest-artifact",
                Some("app/threads"),
                vec![
                    Alias(Some("app/threads"), "threads"),
                    Legacy("threads"),
                    Artifact("threads"),
                    Artifact(&threads),
                ],
                "collision".into(),
            ),
            (
                "alias-without-legacy-row",
                Some("app/threads"),
                vec![Alias(Some("app/threads"), "threads"), Artifact("threads")],
                "missing-legacy-artifact".into(),
            ),
            (
                "alias-without-artifact",
                Some("app/threads"),
                vec![Alias(Some("app/threads"), "threads"), Legacy("threads")],
                "missing-legacy-artifact".into(),
            ),
            (
                // Only the alias for this path counts: another alias's legacy
                // row and artifact do not satisfy it.
                "alias-checks-only-its-own-physical-name",
                Some("app/threads"),
                vec![
                    Alias(Some("app/threads"), "threads"),
                    Alias(Some("other/notes"), "notes"),
                    Legacy("notes"),
                    Artifact("notes"),
                ],
                "missing-legacy-artifact".into(),
            ),
            (
                "alias-collision-is-checked-before-missing-legacy",
                Some("app/threads"),
                vec![Alias(Some("app/threads"), "threads"), Artifact(&threads)],
                "collision".into(),
            ),
            (
                "alias-hit-wins-over-reserved-names",
                Some("app/threads"),
                vec![
                    Alias(Some("app/threads"), "threads"),
                    Legacy("threads"),
                    Artifact("threads"),
                    Legacy(&threads),
                ],
                "ok:threads".into(),
            ),
            (
                "legacy-old-name",
                Some("app/threads"),
                vec![Legacy("threads")],
                "quarantined".into(),
            ),
            (
                "legacy-old-name-aliased-by-another-path",
                Some("app/threads"),
                vec![Legacy("threads"), Alias(Some("other/threads"), "threads")],
                digest_of(Some("app/threads")),
            ),
            (
                "legacy-short-name",
                Some("notes"),
                vec![Legacy("notes")],
                "quarantined".into(),
            ),
            (
                // The old-name check passes (an alias maps "notes"), so only
                // the short-name check can reject it.
                "legacy-short-name-behind-an-aliased-old-name",
                Some("notes"),
                vec![Legacy("notes"), Alias(Some("other/notes"), "notes")],
                "quarantined".into(),
            ),
            (
                "legacy-default",
                None,
                vec![Legacy("default")],
                "quarantined".into(),
            ),
            (
                // Likewise: only the pathless "default" check can reject it.
                "legacy-default-behind-an-aliased-old-name",
                None,
                vec![Legacy("default"), Alias(Some("other/db"), "default")],
                "quarantined".into(),
            ),
            (
                "legacy-default-does-not-reserve-a-path",
                Some("app/threads"),
                vec![Legacy("default")],
                digest_of(Some("app/threads")),
            ),
            (
                "legacy-digest-name",
                Some("app/threads"),
                vec![Legacy(&threads)],
                "quarantined".into(),
            ),
            (
                "case-variant-is-another-name",
                Some("app/threads"),
                vec![Legacy("Threads"), Alias(Some("app/Threads"), "Threads")],
                digest_of(Some("app/threads")),
            ),
            // Append new cases: the statement-count test names spaces by index.
            (
                // The state `clear_alias` leaves: the old artifact is still
                // registered and still exists, but nothing maps it.
                "cleared-alias-leaves-old-name-quarantined",
                Some("app/threads"),
                vec![Legacy("threads"), Artifact("threads")],
                "quarantined".into(),
            ),
            (
                "cleared-pathless-alias-leaves-default-quarantined",
                None,
                vec![Legacy("default"), Artifact("default")],
                "quarantined".into(),
            ),
            (
                "alias-with-neither-legacy-row-nor-artifact",
                Some("app/threads"),
                vec![Alias(Some("app/threads"), "threads")],
                "missing-legacy-artifact".into(),
            ),
            (
                "pathless-alias-with-neither-legacy-row-nor-artifact",
                None,
                vec![Alias(None, "default")],
                "missing-legacy-artifact".into(),
            ),
            (
                // Without the alias, the "default" row would quarantine it.
                "pathless-alias-without-artifact-is-missing-not-quarantined",
                None,
                vec![Alias(None, "default"), Legacy("default")],
                "missing-legacy-artifact".into(),
            ),
            (
                "alias-without-legacy-row-is-missing-not-quarantined-by-digest-name",
                Some("app/threads"),
                vec![
                    Alias(Some("app/threads"), "threads"),
                    Artifact("threads"),
                    Legacy(&threads),
                ],
                "missing-legacy-artifact".into(),
            ),
            (
                "short-path-alias-hit-wins-over-short-name-reservation",
                Some("notes"),
                vec![
                    Alias(Some("notes"), "notes"),
                    Legacy("notes"),
                    Artifact("notes"),
                ],
                "ok:notes".into(),
            ),
            (
                "short-path-alias-without-artifact-is-missing-not-quarantined",
                Some("notes"),
                vec![Alias(Some("notes"), "notes"), Legacy("notes")],
                "missing-legacy-artifact".into(),
            ),
            (
                // Only raw writes can produce this (`set_alias` insists on the
                // old name); the alias still decides, and the unmapped old
                // name does not quarantine it.
                "alias-to-another-physical-name",
                Some("app/threads"),
                vec![
                    Alias(Some("app/threads"), "notes"),
                    Legacy("notes"),
                    Artifact("notes"),
                    Legacy("threads"),
                ],
                "ok:notes".into(),
            ),
            (
                "alias-to-its-own-digest-collides",
                Some("app/threads"),
                vec![
                    Alias(Some("app/threads"), &threads),
                    Legacy(&threads),
                    Artifact(&threads),
                ],
                "collision".into(),
            ),
            (
                "alias-to-its-own-digest-without-artifact",
                Some("app/threads"),
                vec![Alias(Some("app/threads"), &threads), Legacy(&threads)],
                "missing-legacy-artifact".into(),
            ),
            (
                "alias-collision-is-checked-before-missing-artifact",
                Some("app/threads"),
                vec![
                    Alias(Some("app/threads"), "threads"),
                    Legacy("threads"),
                    Artifact(&threads),
                ],
                "collision".into(),
            ),
            (
                "pathless-alias-collides-with-v2n-artifact",
                None,
                vec![
                    Alias(None, "default"),
                    Legacy("default"),
                    Artifact("default"),
                    Artifact("v2n"),
                ],
                "collision".into(),
            ),
            (
                // An N2 database: a digest artifact is a collision only for an alias.
                "digest-artifact-without-alias",
                Some("app/threads"),
                vec![Artifact(&threads)],
                digest_of(Some("app/threads")),
            ),
            (
                "digest-artifact-behind-quarantined-old-name",
                Some("app/threads"),
                vec![Artifact(&threads), Legacy("threads")],
                "quarantined".into(),
            ),
            (
                // Its old name is "default" in both services, unlike app/threads.
                "legacy-default-reserves-a-path-ending-in-default",
                Some("x/default"),
                vec![Legacy("default")],
                "quarantined".into(),
            ),
            (
                "legacy-v2n-reserves-the-pathless-database",
                None,
                vec![Legacy("v2n")],
                "quarantined".into(),
            ),
            (
                // An empty old name: SQL's old name is "", DuckDB's is
                // "default", and both see "" as the short name.
                "legacy-empty-name-reserves-the-empty-path",
                Some(""),
                vec![Legacy("")],
                "quarantined".into(),
            ),
        ];

        let mut checked = 0;
        for service in ["sql", "duckdb"] {
            // Rows for every case's names, but in other spaces and the other
            // service: none of them may change an outcome.
            let noise_service = if service == "sql" { "duckdb" } else { "sql" };
            for (index, (_, _, rows, _)) in cases.iter().enumerate() {
                for (noise_service, noise_space) in [
                    (noise_service, format!("{service}-case-{index}")),
                    (service, format!("{service}-noise-{index}")),
                ] {
                    for row in rows {
                        match row {
                            Artifact(name) => artifact(noise_service, &noise_space, name)
                                .insert(conn)
                                .await
                                .map(|_| ()),
                            Legacy(name) => legacy(noise_service, &noise_space, name)
                                .insert(conn)
                                .await
                                .map(|_| ()),
                            Alias(path, physical) => {
                                alias(noise_service, &noise_space, *path, physical)
                                    .insert(conn)
                                    .await
                                    .map(|_| ())
                            }
                        }
                        .unwrap();
                    }
                }
            }
            for (index, (case, path, rows, expected)) in cases.iter().enumerate() {
                let space = format!("{service}-case-{index}");
                // Before the case's own rows exist, both see a plain miss.
                for before in [
                    resolve(conn, service, &space, *path).await,
                    resolve_sequential(conn, service, &space, *path).await,
                ] {
                    assert_eq!(
                        resolve_outcome(before),
                        digest_of(*path),
                        "{service}/{case} before its rows exist"
                    );
                }
                for row in rows {
                    match row {
                        Artifact(name) => artifact(service, &space, name)
                            .insert(conn)
                            .await
                            .map(|_| ()),
                        Legacy(name) => {
                            legacy(service, &space, name).insert(conn).await.map(|_| ())
                        }
                        Alias(path, physical) => alias(service, &space, *path, physical)
                            .insert(conn)
                            .await
                            .map(|_| ()),
                    }
                    .unwrap();
                }
                let single = resolve_outcome(resolve(conn, service, &space, *path).await);
                let sequential =
                    resolve_outcome(resolve_sequential(conn, service, &space, *path).await);
                assert_eq!(single, sequential, "{service}/{case}: single vs sequential");
                assert_eq!(&single, expected, "{service}/{case}");
                checked += 1;
            }
        }
        assert_eq!(checked, 2 * cases.len());

        // DuckDB maps an unsafe name to "default", so its short-name check is
        // the only one that sees the name itself.
        let space = "duckdb-unsafe-short-name";
        legacy("duckdb", space, "a..b").insert(conn).await.unwrap();
        assert_eq!(legacy_name("duckdb", Some("a..b")), "default");
        for result in [
            resolve(conn, "duckdb", space, Some("a..b")).await,
            resolve_sequential(conn, "duckdb", space, Some("a..b")).await,
        ] {
            assert_eq!(resolve_outcome(result), "quarantined");
        }

        // The rows as the production writers leave them. `apply_inventory`
        // registers every old artifact, including a cache-only one with no
        // artifact row, and aliases each durable one with a unique path.
        // `clear_alias` withdraws an alias, the nearest thing this schema has
        // to revocation; `set_alias` re-targets the old artifact.
        let jwk = tinycloud_auth::ssi::jwk::JWK::generate_ed25519().unwrap();
        let did = tinycloud_auth::resolver::DID_METHODS
            .generate(&jwk, "key")
            .unwrap();
        let lifecycle = tinycloud_auth::resource::SpaceId::new(did, "lifecycle".parse().unwrap())
            .unwrap()
            .to_string();
        let digest = |path: &str| format!("ok:{}", logical_name(Some(path)));
        set_fence(conn, true).await.unwrap();
        for service in ["sql", "duckdb"] {
            let item = |physical: &str, path: &str, durable: bool| InventoryItem {
                service: service.into(),
                space: lifecycle.clone(),
                physical_name: physical.into(),
                durable,
                cached: !durable,
                paths: vec![Some(path.into())],
                classification: "unique".into(),
                collision: false,
                metadata: None,
                offline_fingerprint: None,
            };
            artifact(service, &lifecycle, "threads")
                .insert(conn)
                .await
                .unwrap();
            apply_inventory(
                conn,
                &[
                    item("threads", "app/threads", true),
                    item("notes", "app/notes", false),
                ],
            )
            .await
            .unwrap();
            assert_resolves(
                conn,
                service,
                &lifecycle,
                "applied",
                &[
                    (Some("app/threads"), "ok:threads".into()),
                    (Some("other/threads"), digest("other/threads")),
                    (Some("threads"), "quarantined".into()),
                    // Registered, but its artifact exists only in a cache.
                    (Some("app/notes"), "quarantined".into()),
                    (None, "ok:v2n".into()),
                ],
            )
            .await;

            clear_alias(conn, service, &lifecycle, Some("app/threads"))
                .await
                .unwrap();
            assert_resolves(
                conn,
                service,
                &lifecycle,
                "cleared",
                &[
                    (Some("app/threads"), "quarantined".into()),
                    (Some("other/threads"), "quarantined".into()),
                    (Some("threads"), "quarantined".into()),
                ],
            )
            .await;

            set_alias(conn, service, &lifecycle, Some("other/threads"), "threads")
                .await
                .unwrap();
            // A cache-only artifact cannot be aliased, so no production
            // writer leaves an alias without its artifact.
            assert!(matches!(
                set_alias(conn, service, &lifecycle, Some("app/notes"), "notes").await,
                Err(MigrationError::MissingLegacyArtifact)
            ));
            assert_resolves(
                conn,
                service,
                &lifecycle,
                "re-targeted",
                &[
                    (Some("other/threads"), "ok:threads".into()),
                    (Some("app/threads"), digest("app/threads")),
                    (Some("threads"), "quarantined".into()),
                    (Some("app/notes"), "quarantined".into()),
                ],
            )
            .await;
        }
    }

    /// `resolve` against `resolve_sequential` on pseudo-random table states.
    /// Each state is one fresh space holding rows of both services, named from
    /// a small alphabet: every old name and every digest of `PATHS`. Every path
    /// is then resolved in both services. An alias usually points at its own
    /// old name and usually brings that legacy row and artifact along, so
    /// alias hits, collisions and missing legacy artifacts are common, not only
    /// quarantines and plain misses. Earlier states' rows sit in other spaces.
    async fn assert_resolve_matches_sequential_on_random_states(conn: &DatabaseConnection) {
        use rand::{rngs::StdRng, Rng, SeedableRng};

        const SEED: u64 = 0x0951;
        const STATES: usize = 300;
        // A pathless database, short and nested paths, two paths sharing an
        // old name, a case variant, a nested path whose old name is
        // "default", a DuckDB-unsafe name, an empty path and a trailing slash.
        const PATHS: [Option<&str>; 10] = [
            None,
            Some("threads"),
            Some("app/threads"),
            Some("other/threads"),
            Some("app/Threads"),
            Some("notes"),
            Some("x/default"),
            Some("a..b"),
            Some(""),
            Some("app/"),
        ];
        let names: Vec<String> = PATHS
            .iter()
            .flat_map(|path| {
                [
                    legacy_name("sql", *path),
                    legacy_name("duckdb", *path),
                    logical_name(*path),
                ]
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let mut rng = StdRng::seed_from_u64(SEED);
        let mut outcomes: BTreeMap<&str, usize> = BTreeMap::new();
        for state in 0..STATES {
            let space = format!("random-{state}");
            let mut described = Vec::new();
            let tx = conn.begin().await.unwrap();
            for service in ["sql", "duckdb"] {
                let mut artifacts = BTreeSet::new();
                let mut legacies = BTreeSet::new();
                let mut aliases = BTreeMap::new();
                for name in &names {
                    if rng.gen_bool(0.15) {
                        artifacts.insert(name.clone());
                    }
                    if rng.gen_bool(0.15) {
                        legacies.insert(name.clone());
                    }
                }
                for path in PATHS {
                    if !rng.gen_bool(0.3) {
                        continue;
                    }
                    let physical = if rng.gen_bool(0.6) {
                        legacy_name(service, path)
                    } else {
                        names[rng.gen_range(0..names.len())].clone()
                    };
                    // A physical name belongs to at most one alias.
                    if aliases.values().any(|taken| *taken == physical) {
                        continue;
                    }
                    if rng.gen_bool(0.7) {
                        legacies.insert(physical.clone());
                    }
                    if rng.gen_bool(0.7) {
                        artifacts.insert(physical.clone());
                    }
                    aliases.insert(path, physical);
                }
                for name in &artifacts {
                    artifact(service, &space, name).insert(&tx).await.unwrap();
                }
                for name in &legacies {
                    legacy(service, &space, name).insert(&tx).await.unwrap();
                }
                for (path, physical) in &aliases {
                    alias(service, &space, *path, physical)
                        .insert(&tx)
                        .await
                        .unwrap();
                }
                described.push(format!(
                    "{service}: artifacts {artifacts:?}, legacy {legacies:?}, aliases {aliases:?}"
                ));
            }
            tx.commit().await.unwrap();

            for service in ["sql", "duckdb"] {
                for path in PATHS {
                    let single = resolve_outcome(resolve(conn, service, &space, path).await);
                    let sequential =
                        resolve_outcome(resolve_sequential(conn, service, &space, path).await);
                    assert_eq!(
                        single, sequential,
                        "seed {SEED:#x} state {state} {service} {path:?}: {described:#?}"
                    );
                    let kind = match single.strip_prefix("ok:") {
                        Some(name) if name == logical_name(path) => "digest",
                        Some(_) => "alias",
                        None => match single.as_str() {
                            "collision" => "collision",
                            "missing-legacy-artifact" => "missing-legacy-artifact",
                            _ => "quarantined",
                        },
                    };
                    *outcomes.entry(kind).or_default() += 1;
                }
            }
        }
        // The generator must reach every outcome often, or the comparison
        // above proves little.
        for kind in [
            "digest",
            "alias",
            "collision",
            "missing-legacy-artifact",
            "quarantined",
        ] {
            assert!(
                outcomes.get(kind).copied().unwrap_or(0) >= 100,
                "too few {kind} outcomes: {outcomes:?}"
            );
        }
    }

    #[test]
    fn resolve_query_never_selects_artifact_payloads() {
        use sea_orm::DatabaseBackend;

        for backend in [
            DatabaseBackend::Postgres,
            DatabaseBackend::Sqlite,
            DatabaseBackend::MySql,
        ] {
            for path in [Some("app/threads"), Some("threads"), None] {
                let sql = backend
                    .build(&resolve_query("sql", "space", path))
                    .to_string();
                assert!(!sql.contains("payload"), "{sql}");
                // Alias, digest artifact, the alias's legacy row and artifact, the
                // old name, any alias of the old name, the digest as a legacy
                // name; plus the short name or "default" when they apply.
                let branches = if path == Some("app/threads") { 7 } else { 8 };
                assert_eq!(sql.matches("UNION ALL").count(), branches - 1, "{sql}");
            }
        }
    }

    #[tokio::test]
    async fn single_statement_resolve_matches_sequential_resolve() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let dir = tempfile::tempdir().unwrap();
        let mut conn = Database::connect(format!(
            "sqlite:{}?mode=rwc",
            dir.path().join("caps.db").display()
        ))
        .await
        .unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        assert_resolve_matches_sequential(&conn).await;

        // One statement per resolve, whichever branch decides it: a miss, an
        // alias hit, the short-name check and the pathless "default" check.
        let statements = Arc::new(AtomicUsize::new(0));
        let counter = statements.clone();
        conn.set_metric_callback(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let miss = format!("ok:{}", logical_name(Some("app/threads")));
        for (space, path, expected) in [
            ("sql-case-0", Some("app/threads"), miss.as_str()),
            ("sql-case-3", Some("app/threads"), "ok:threads"),
            ("sql-case-14", Some("notes"), "quarantined"),
            ("sql-case-16", None, "quarantined"),
        ] {
            let before = statements.load(Ordering::SeqCst);
            let outcome = resolve_outcome(resolve(&conn, "sql", space, path).await);
            assert_eq!(statements.load(Ordering::SeqCst) - before, 1, "{space}");
            assert_eq!(outcome, expected, "{space}");
        }
    }

    #[tokio::test]
    async fn postgres_single_statement_resolve_matches_sequential_resolve() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_single_statement_resolve_matches_sequential_resolve",
        )
        .await
        else {
            return;
        };
        assert_resolve_matches_sequential(&fixture.conn).await;
    }

    #[tokio::test]
    async fn single_statement_resolve_matches_sequential_resolve_on_random_states() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let dir = tempfile::tempdir().unwrap();
        let conn = Database::connect(format!(
            "sqlite:{}?mode=rwc",
            dir.path().join("caps.db").display()
        ))
        .await
        .unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        assert_resolve_matches_sequential_on_random_states(&conn).await;
    }

    #[tokio::test]
    async fn postgres_single_statement_resolve_matches_sequential_resolve_on_random_states() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_single_statement_resolve_matches_sequential_resolve_on_random_states",
        )
        .await
        else {
            return;
        };
        assert_resolve_matches_sequential_on_random_states(&fixture.conn).await;
    }
}
