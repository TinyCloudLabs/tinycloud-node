//! Persistent storage for admitted Asymmetric Compute credential bindings
//! (`compute_credential_binding`).

use sea_orm::{ConnectionTrait, DbBackend, DbErr, EntityTrait, Statement, TransactionTrait};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::{
    identity::canonicalize_principal,
    resource::{Path as ResourcePath, SpaceId},
};

use crate::{
    db::begin_write_transaction, db_pool::RecoveringConnection, models::compute_credential_binding,
    signing_keys::key_id::validate_key_path,
};

pub const MAX_WASM_BINDING_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeBindingRecord {
    pub space: String,
    pub binding_id: String,
    pub owner_did: String,
    pub key_path: String,
    pub credential_kv_path: String,
    pub function_cid: String,
    pub wasm_bytes: Vec<u8>,
    pub precompiled_bytes: Vec<u8>,
    pub wasmtime_version: String,
    pub target_triple: String,
    pub execution_tier: String,
    pub artifact_mac: Vec<u8>,
    pub policy_json: String,
    pub output_schema_json: String,
    pub limits_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Error)]
pub enum ComputeBindingError {
    #[error("invalid compute binding input: {0}")]
    InvalidInput(&'static str),
    #[error("compute binding not found")]
    NotFound,
    #[error("database error: {0}")]
    Db(#[from] DbErr),
}

pub fn validate_binding_id(binding_id: &str) -> Result<&str, ComputeBindingError> {
    if binding_id.is_empty()
        || binding_id.len() > 128
        || !binding_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || binding_id == "."
        || binding_id == ".."
    {
        return Err(ComputeBindingError::InvalidInput(
            "binding_id must be 1..=128 URL-safe identifier characters",
        ));
    }
    Ok(binding_id)
}

pub fn validate_credential_kv_path(raw: &str) -> Result<String, ComputeBindingError> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.contains(['\\', '*', '%'])
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ComputeBindingError::InvalidInput(
            "credential_kv_path contains invalid characters",
        ));
    }
    let parsed = trimmed.parse::<ResourcePath>().map_err(|_| {
        ComputeBindingError::InvalidInput("credential_kv_path must be a canonical KV path")
    })?;
    let canon = parsed.as_str().trim_start_matches('/').to_string();
    let mut segs = canon.split('/');
    let Some(first) = segs.next() else {
        return Err(ComputeBindingError::InvalidInput(
            "credential_kv_path must start with credentials/",
        ));
    };
    if first != "credentials"
        || segs.next().is_none()
        || canon
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || canon.len() > 255
    {
        return Err(ComputeBindingError::InvalidInput(
            "credential_kv_path must be under credentials/<path>",
        ));
    }
    Ok(canon)
}

fn canonicalize_space(space: &str) -> Result<String, ComputeBindingError> {
    space
        .parse::<SpaceId>()
        .map(|s| s.to_string())
        .map_err(|_| ComputeBindingError::InvalidInput("space must be a valid SpaceId"))
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[derive(Clone)]
pub struct ComputeBindingStore {
    db: RecoveringConnection,
}

impl ComputeBindingStore {
    pub fn new(db: RecoveringConnection) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &RecoveringConnection {
        &self.db
    }

    pub async fn put_binding(
        &self,
        record: ComputeBindingRecord,
    ) -> Result<ComputeBindingRecord, ComputeBindingError> {
        put_binding(&self.db, record).await
    }

    pub async fn get_binding(
        &self,
        space: &str,
        binding_id: &str,
    ) -> Result<ComputeBindingRecord, ComputeBindingError> {
        get_binding(&self.db, space, binding_id).await
    }
}

pub async fn put_binding_in_tx<C: ConnectionTrait>(
    conn: &C,
    mut record: ComputeBindingRecord,
) -> Result<ComputeBindingRecord, ComputeBindingError> {
    record.space = canonicalize_space(&record.space)?;
    validate_binding_id(&record.binding_id)?;
    record.owner_did = canonicalize_principal(&record.owner_did)
        .map_err(|_| ComputeBindingError::InvalidInput("owner_did must be a valid DID"))?;
    validate_key_path(&record.key_path)
        .map_err(|_| ComputeBindingError::InvalidInput("key_path is invalid"))?;
    record.credential_kv_path = validate_credential_kv_path(&record.credential_kv_path)?;
    if record.function_cid.trim().is_empty() || record.function_cid.len() > 256 {
        return Err(ComputeBindingError::InvalidInput(
            "function_cid must be non-empty",
        ));
    }
    if record.wasm_bytes.is_empty() || record.wasm_bytes.len() > MAX_WASM_BINDING_BYTES {
        return Err(ComputeBindingError::InvalidInput(
            "wasm_bytes must be non-empty and within 4 MiB",
        ));
    }

    let now = now_rfc3339();
    record.updated_at = now.clone();

    let backend = conn.get_database_backend();
    let existing = compute_credential_binding::Entity::find_by_id((
        record.space.clone(),
        record.binding_id.clone(),
    ))
    .one(conn)
    .await?;
    let created_at = existing
        .map(|row| row.created_at)
        .unwrap_or_else(|| now.clone());
    record.created_at = created_at.clone();

    conn.execute(Statement::from_sql_and_values(
        backend,
        upsert_binding_sql(backend),
        [
            record.space.clone().into(),
            record.binding_id.clone().into(),
            record.owner_did.clone().into(),
            record.key_path.clone().into(),
            record.credential_kv_path.clone().into(),
            record.function_cid.clone().into(),
            record.wasm_bytes.clone().into(),
            record.precompiled_bytes.clone().into(),
            record.wasmtime_version.clone().into(),
            record.target_triple.clone().into(),
            record.execution_tier.clone().into(),
            record.artifact_mac.clone().into(),
            record.policy_json.clone().into(),
            record.output_schema_json.clone().into(),
            record.limits_json.clone().into(),
            created_at.into(),
            record.updated_at.clone().into(),
        ],
    ))
    .await?;
    Ok(record)
}

/// Columns the upsert writes, in bind order; the first two are the key.
const BINDING_COLUMNS: [&str; 17] = [
    "space",
    "binding_id",
    "owner_did",
    "key_path",
    "credential_kv_path",
    "function_cid",
    "wasm_bytes",
    "precompiled_bytes",
    "wasmtime_version",
    "target_triple",
    "execution_tier",
    "artifact_mac",
    "policy_json",
    "output_schema_json",
    "limits_json",
    "created_at",
    "updated_at",
];

/// The binding upsert for `backend`: every column but the key and
/// `created_at` takes the new value when the binding exists. MySQL spells
/// it `ON DUPLICATE KEY UPDATE col = VALUES(col)` with `?` placeholders.
fn upsert_binding_sql(backend: DbBackend) -> String {
    let columns = BINDING_COLUMNS.join(", ");
    let updated = BINDING_COLUMNS[2..]
        .iter()
        .filter(|column| **column != "created_at");
    if backend == DbBackend::MySql {
        let placeholders = vec!["?"; BINDING_COLUMNS.len()].join(", ");
        let set = updated
            .map(|column| format!("{column} = VALUES({column})"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "INSERT INTO compute_credential_binding ({columns}) VALUES ({placeholders}) \
             ON DUPLICATE KEY UPDATE {set}"
        )
    } else {
        let placeholders = (1..=BINDING_COLUMNS.len())
            .map(|n| format!("${n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let set = updated
            .map(|column| format!("{column} = excluded.{column}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "INSERT INTO compute_credential_binding ({columns}) VALUES ({placeholders}) \
             ON CONFLICT (space, binding_id) DO UPDATE SET {set}"
        )
    }
}

pub async fn put_binding<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    record: ComputeBindingRecord,
) -> Result<ComputeBindingRecord, ComputeBindingError> {
    let tx = begin_write_transaction(conn, None).await?;
    let saved = put_binding_in_tx(&tx, record).await?;
    tx.commit().await?;
    Ok(saved)
}

pub async fn get_binding<C: ConnectionTrait>(
    conn: &C,
    space: &str,
    binding_id: &str,
) -> Result<ComputeBindingRecord, ComputeBindingError> {
    let canonical_space = canonicalize_space(space)?;
    validate_binding_id(binding_id)?;
    let row =
        compute_credential_binding::Entity::find_by_id((canonical_space, binding_id.to_string()))
            .one(conn)
            .await?
            .ok_or(ComputeBindingError::NotFound)?;
    Ok(ComputeBindingRecord {
        space: row.space,
        binding_id: row.binding_id,
        owner_did: row.owner_did,
        key_path: row.key_path,
        credential_kv_path: row.credential_kv_path,
        function_cid: row.function_cid,
        wasm_bytes: row.wasm_bytes,
        precompiled_bytes: row.precompiled_bytes,
        wasmtime_version: row.wasmtime_version,
        target_triple: row.target_triple,
        execution_tier: row.execution_tier,
        artifact_mac: row.artifact_mac,
        policy_json: row.policy_json,
        output_schema_json: row.output_schema_json,
        limits_json: row.limits_json,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    async fn put_and_get_canonicalize_space_and_preserve_created_at() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        assert_put_and_get_round_trip(&db).await;
        assert_full_size_binding_round_trip(&db).await;
    }

    #[test]
    fn upsert_renders_for_every_backend() {
        let set = "owner_did = VALUES(owner_did), key_path = VALUES(key_path), \
                   credential_kv_path = VALUES(credential_kv_path), \
                   function_cid = VALUES(function_cid), wasm_bytes = VALUES(wasm_bytes), \
                   precompiled_bytes = VALUES(precompiled_bytes), \
                   wasmtime_version = VALUES(wasmtime_version), \
                   target_triple = VALUES(target_triple), \
                   execution_tier = VALUES(execution_tier), \
                   artifact_mac = VALUES(artifact_mac), policy_json = VALUES(policy_json), \
                   output_schema_json = VALUES(output_schema_json), \
                   limits_json = VALUES(limits_json), updated_at = VALUES(updated_at)";
        let columns = "space, binding_id, owner_did, key_path, credential_kv_path, \
                       function_cid, wasm_bytes, precompiled_bytes, wasmtime_version, \
                       target_triple, execution_tier, artifact_mac, policy_json, \
                       output_schema_json, limits_json, created_at, updated_at";
        assert_eq!(
            upsert_binding_sql(DbBackend::MySql),
            format!(
                "INSERT INTO compute_credential_binding ({columns}) VALUES ({}) \
                 ON DUPLICATE KEY UPDATE {set}",
                ["?"; 17].join(", ")
            )
        );
        for backend in [DbBackend::Postgres, DbBackend::Sqlite] {
            let sql = upsert_binding_sql(backend);
            assert!(sql.contains("VALUES ($1, $2, $3,"), "{sql}");
            assert!(sql.contains("$17)"), "{sql}");
            assert!(
                sql.contains(
                    "ON CONFLICT (space, binding_id) DO UPDATE SET owner_did = excluded.owner_did,"
                ),
                "{sql}"
            );
            assert!(sql.ends_with("updated_at = excluded.updated_at"), "{sql}");
            assert!(!sql.contains("created_at = "), "{sql}");
        }
    }

    /// Not run in CI (no MySQL service): set `TINYCLOUD_TEST_MYSQL_URL` to a
    /// disposable server. The table comes from its own migration and the one
    /// that widens its payload columns on MySQL, since the full migrator does
    /// not run on MySQL.
    #[tokio::test]
    async fn mysql_put_and_get_canonicalize_space_and_preserve_created_at() {
        use sea_orm_migration::{MigrationTrait, SchemaManager};

        let Some(fixture) = crate::test_support::MySqlTestDatabase::new(
            "mysql_put_and_get_canonicalize_space_and_preserve_created_at",
            &[],
        )
        .await
        else {
            return;
        };
        let manager = SchemaManager::new(&fixture.conn);
        crate::migrations::m20261217_000002_signing_keys::Migration
            .up(&manager)
            .await
            .expect("create compute_credential_binding");
        crate::migrations::m20261220_020000_compute_mysql_payload_columns::Migration
            .up(&manager)
            .await
            .expect("widen compute_credential_binding");
        assert_put_and_get_round_trip(&fixture.conn).await;
        assert_full_size_binding_round_trip(&fixture.conn).await;
    }

    /// A module at the 4 MiB cap, a larger precompiled artifact and JSON
    /// documents longer than 255 characters come back unchanged.
    async fn assert_full_size_binding_round_trip(db: &sea_orm::DatabaseConnection) {
        let wasm_bytes: Vec<u8> = (0..MAX_WASM_BINDING_BYTES)
            .map(|i| (i % 251) as u8)
            .collect();
        let precompiled_bytes: Vec<u8> = (0..2 * MAX_WASM_BINDING_BYTES)
            .map(|i| (i % 241) as u8)
            .collect();
        let json = |field: &str| format!("{{\"{field}\":\"{}\"}}", "j".repeat(70_000));
        let record = ComputeBindingRecord {
            space: "tinycloud:pkh:eip155:1:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:app"
                .to_string(),
            binding_id: "full-size".to_string(),
            owner_did: "did:pkh:eip155:1:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            key_path: "apps/demo/email".to_string(),
            credential_kv_path: "credentials/apps/demo/email".to_string(),
            function_cid: "bafy-full-size".to_string(),
            wasm_bytes: wasm_bytes.clone(),
            precompiled_bytes: precompiled_bytes.clone(),
            wasmtime_version: "51.0.2".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            execution_tier: "cranelift".to_string(),
            artifact_mac: vec![0xaa; 32],
            policy_json: json("policy"),
            output_schema_json: json("schema"),
            limits_json: json("limits"),
            created_at: String::new(),
            updated_at: String::new(),
        };
        put_binding(db, record.clone()).await.unwrap();
        let fetched = get_binding(db, &record.space, "full-size").await.unwrap();
        assert_eq!(fetched.wasm_bytes, wasm_bytes);
        assert_eq!(fetched.precompiled_bytes, precompiled_bytes);
        assert_eq!(fetched.policy_json, record.policy_json);
        assert_eq!(fetched.output_schema_json, record.output_schema_json);
        assert_eq!(fetched.limits_json, record.limits_json);
    }

    async fn assert_put_and_get_round_trip(db: &sea_orm::DatabaseConnection) {
        let raw_space = "tinycloud:pkh:eip155:1:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:app";
        let owner = "did:pkh:eip155:1:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let initial = ComputeBindingRecord {
            space: raw_space.to_string(),
            binding_id: "email-domain".to_string(),
            owner_did: owner.to_string(),
            key_path: "apps/demo/email".to_string(),
            credential_kv_path: "credentials/apps/demo/email".to_string(),
            function_cid: "bafy1".to_string(),
            wasm_bytes: vec![0x00, 0x61, 0x73, 0x6d],
            precompiled_bytes: vec![0x01, 0x02],
            wasmtime_version: "51.0.2".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            execution_tier: "cranelift".to_string(),
            artifact_mac: vec![0xaa; 32],
            policy_json: "{}".to_string(),
            output_schema_json: "{}".to_string(),
            limits_json: "{}".to_string(),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let saved = put_binding(db, initial).await.unwrap();
        assert_eq!(
            saved.space,
            "tinycloud:pkh:eip155:1:0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa:app"
        );
        let fetched = get_binding(db, raw_space, "email-domain").await.unwrap();
        assert_eq!(fetched.function_cid, "bafy1");
        assert_eq!(fetched.credential_kv_path, "credentials/apps/demo/email");
        assert_eq!(fetched.created_at, saved.created_at);

        assert!(validate_credential_kv_path("apps/demo/email").is_err());
        assert!(validate_credential_kv_path("credentials").is_err());
        assert!(validate_credential_kv_path("credentials/../secret").is_err());
        assert_eq!(
            validate_credential_kv_path("/credentials/email/primary").unwrap(),
            "credentials/email/primary"
        );

        let updated = put_binding(
            db,
            ComputeBindingRecord {
                function_cid: "bafy2".to_string(),
                ..saved.clone()
            },
        )
        .await
        .unwrap();
        assert_eq!(updated.created_at, saved.created_at);
        assert_eq!(updated.function_cid, "bafy2");
    }
}
