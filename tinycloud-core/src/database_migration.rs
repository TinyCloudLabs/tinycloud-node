//! Explicit migration from pre-N2 physical names to full-path identities.
//! The durable artifact and its checkpoint/WAL columns are never rewritten.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

use sea_orm::{
    sea_query::{Expr, Query},
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait, IdenStatic, Iterable,
    QueryFilter, QuerySelect, TransactionTrait,
};
use sea_orm_migration::SchemaManager;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    at_rest::DataKeyProvider,
    database_artifacts::{open_row, DatabaseArtifactError},
    database_identity::{legacy_duckdb_name, legacy_sql_name, logical_name},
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

/// SQL/DuckDB artifacts with no registered legacy row. Digest names are still in the result;
/// `has_unmigrated_artifacts` excludes them with the exact `is_digest_name` rule.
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
    if conn.get_database_backend() == sea_orm::DatabaseBackend::MySql {
        // MySQL's usual collations compare strings case- and accent-insensitively, so a
        // database-side match could hide an artifact the exact comparison below would flag.
        return has_unmigrated_artifacts_exact(conn).await;
    }
    // PostgreSQL (deterministic collations) and SQLite (BINARY) compare these keys byte for
    // byte, so one anti-join replaces transferring both tables on every check.
    let unregistered: Vec<(String, String, String)> =
        unregistered_artifact_query().into_tuple().all(conn).await?;
    Ok(unregistered.iter().any(|row| !is_digest_name(&row.2)))
}

async fn has_unmigrated_artifacts_exact<C: ConnectionTrait>(
    conn: &C,
) -> Result<bool, MigrationError> {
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
    Ok(rows
        .into_iter()
        .any(|row| !is_digest_name(&row.2) && !registered.contains(&row)))
}

/// How long `EffectiveFenceCache` reuses a legacy-artifact scan (TC-1274).
///
/// This was 1 s, so while the durable fence was off every SQL/DuckDB request
/// more than 1 s after the last one re-ran `has_unmigrated_artifacts`, an
/// anti-join over every artifact row (~12% of the database's query CPU).
///
/// Why 60 s of staleness is safe:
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
/// - **Stale `false` (the unsafe direction) needs a writer this binary does
///   not have.** Artifact names come from `logical_name` (an N2 digest) or
///   from an alias, which `resolve` returns only when its legacy row is
///   registered; the legacy selector exists for N3's inventory only. So the
///   answer turns from `false` to `true` only if an older release or a restore
///   writes an unregistered legacy artifact. For up to 60 s requests for that
///   path then resolve to its digest name (an empty database) instead of
///   503. That is the 1 s window made longer, and it overwrites nothing. A
///   digest artifact created in the window makes the later `apply` fail with
///   `Collision` for the operator to resolve.
/// - **Stale `true` is fail-closed.** After the last legacy artifact is
///   registered, requests keep getting a retryable 503 for at most 60 s, and
///   only while the durable fence is off.
/// - **Restarts and instances.** The cache lives in the process
///   (`SpaceDatabase`) and starts empty, so a restarted node scans on its
///   first request. A migration run or the `tinycloud-sql-identity` CLI is
///   another process and does not invalidate it; nothing above needs that.
///   Nodes sharing one database each hold their own entry, each at most 60 s
///   stale. Entries are aged from the start of their scan.
pub const LEGACY_SCAN_TTL: Duration = Duration::from_secs(60);

/// Caches only the expensive legacy-artifact inventory. The durable metadata
/// fence is read on every check, so turning it on takes effect even while an
/// earlier "unfenced" inventory result is cached.
#[derive(Debug)]
pub struct EffectiveFenceCache {
    legacy: tokio::sync::Mutex<Option<(Instant, bool)>>,
    ttl: Duration,
}

impl Default for EffectiveFenceCache {
    fn default() -> Self {
        Self {
            legacy: tokio::sync::Mutex::new(None),
            ttl: LEGACY_SCAN_TTL,
        }
    }
}

impl EffectiveFenceCache {
    /// Check the durable fence on every call and refresh the legacy scan after its TTL.
    pub async fn check<C: ConnectionTrait>(
        &self,
        conn: &C,
        configured: bool,
    ) -> Result<bool, MigrationError> {
        if configured || metadata_fenced(conn).await? {
            return Ok(true);
        }
        let mut cached = self.legacy.lock().await;
        if let Some((checked_at, fenced)) = *cached {
            if checked_at.elapsed() < self.ttl {
                return Ok(fenced);
            }
        }
        let scan_started = Instant::now();
        let fenced = has_unmigrated_artifacts(conn).await?;
        *cached = Some((scan_started, fenced));
        Ok(fenced)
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

    /// The scan is reused for `LEGACY_SCAN_TTL`, measured on the monotonic
    /// clock from the start of the scan, and re-run after it. The entry's
    /// timestamp is moved instead of sleeping the TTL.
    #[tokio::test]
    async fn effective_fence_reuses_a_legacy_scan_for_the_ttl_and_rescans_after_it() {
        use sea_orm::Database;
        use sea_orm_migration::MigratorTrait;

        let conn = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        let cache = EffectiveFenceCache::default();
        let aged = |age: Duration| Instant::now().checked_sub(age).expect("monotonic clock");

        assert!(!cache.check(&conn, false).await.unwrap());
        artifact("sql", "test-space", "threads")
            .insert(&conn)
            .await
            .unwrap();

        cache.legacy.lock().await.as_mut().unwrap().0 =
            aged(LEGACY_SCAN_TTL - Duration::from_secs(5));
        assert!(
            !cache.check(&conn, false).await.unwrap(),
            "a scan younger than the TTL is reused"
        );

        cache.legacy.lock().await.as_mut().unwrap().0 =
            aged(LEGACY_SCAN_TTL + Duration::from_secs(1));
        assert!(
            cache.check(&conn, false).await.unwrap(),
            "a scan older than the TTL is re-run and sees the new artifact"
        );
        let (checked_at, fenced) = cache.legacy.lock().await.unwrap();
        assert!(fenced);
        assert!(
            checked_at.elapsed() < Duration::from_secs(5),
            "the re-run is timestamped now"
        );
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
        let cache = EffectiveFenceCache {
            legacy: tokio::sync::Mutex::new(None),
            ttl: Duration::from_secs(60),
        };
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
        cache.legacy.lock().await.as_mut().unwrap().0 = Instant::now() - Duration::from_secs(61);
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
        cache.legacy.lock().await.as_mut().unwrap().0 = Instant::now() - Duration::from_secs(61);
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
