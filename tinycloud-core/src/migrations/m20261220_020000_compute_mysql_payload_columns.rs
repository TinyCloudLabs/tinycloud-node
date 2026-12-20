//! Full-size compute payload columns on MySQL.
//!
//! On MySQL, sea-query renders `binary()` as BINARY(1), `blob()` as a 64 KiB
//! BLOB, `string()` as VARCHAR(255) and `text()` as a 64 KiB TEXT, so
//! `m20261217_000001_compute_phase2a` and `m20261217_000002_signing_keys`
//! created columns there too small for a module, a precompiled module, its
//! MAC, a binding authorization or a binding's JSON documents. This migration
//! widens them to LONGBLOB (BLOB for the MAC) and LONGTEXT, keeping NOT NULL.
//! Both shipped migrations stay as released.
//!
//! PostgreSQL and SQLite: `up` returns before issuing any statement; their
//! columns already hold full-size values.
//!
//! MySQL: `up` reads the current column types from `information_schema` and
//! alters only the columns that differ, so re-running it changes nothing.
//! Widening keeps every stored value. `down` is a no-op on every backend:
//! narrowing could truncate stored payloads, and an older node reads the wider
//! columns as before.

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

/// The columns this migration widens on MySQL, with their MySQL target type.
/// Every one is NOT NULL in the migration that created it.
pub(crate) const WIDENED: &[(&str, &[(&str, &str)])] = &[
    (
        "compute_artifact",
        &[
            ("wasm_bytes", "longblob"),
            ("precompiled_bytes", "longblob"),
            ("precompiled_mac", "blob"),
        ],
    ),
    (
        "compute_binding_root",
        &[("authorization_bytes", "longblob")],
    ),
    ("compute_binding", &[("manifest_json", "longtext")]),
    (
        "compute_credential_binding",
        &[
            ("wasm_bytes", "longblob"),
            ("precompiled_bytes", "longblob"),
            ("policy_json", "longtext"),
            ("output_schema_json", "longtext"),
            ("limits_json", "longtext"),
        ],
    ),
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::MySql {
            return Ok(());
        }
        let db = manager.get_connection();
        for (table, columns) in WIDENED {
            let current = mysql_column_types(db, table).await?;
            if let Some(sql) = widen_statement(table, columns, &current) {
                db.execute_unprepared(&sql).await?;
            }
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

/// `(column, data_type)` for `table` in the current MySQL database; empty
/// when the table does not exist.
pub(crate) async fn mysql_column_types<C: ConnectionTrait>(
    db: &C,
    table: &str,
) -> Result<Vec<(String, String)>, DbErr> {
    let rows = db
        .query_all(Statement::from_sql_and_values(
            DbBackend::MySql,
            "SELECT COLUMN_NAME AS column_name, DATA_TYPE AS data_type \
             FROM information_schema.COLUMNS \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?",
            [table.into()],
        ))
        .await?;
    rows.iter()
        .map(|row| {
            Ok((
                row.try_get::<String>("", "column_name")?,
                row.try_get::<String>("", "data_type")?,
            ))
        })
        .collect()
}

/// The `ALTER TABLE` that brings `table`'s listed `columns` to their target
/// types, given its `current` `(column, data_type)` pairs, or `None` when
/// nothing differs. Columns the table does not have are left alone.
pub(crate) fn widen_statement(
    table: &str,
    columns: &[(&str, &str)],
    current: &[(String, String)],
) -> Option<String> {
    let changes: Vec<String> = columns
        .iter()
        .filter(|(column, target)| {
            current
                .iter()
                .any(|(name, ty)| name == column && !ty.eq_ignore_ascii_case(target))
        })
        .map(|(column, target)| format!("MODIFY COLUMN `{column}` {target} NOT NULL"))
        .collect();
    (!changes.is_empty()).then(|| format!("ALTER TABLE `{table}` {}", changes.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{
        m20261217_000001_compute_phase2a, m20261217_000002_signing_keys,
        m20261220_000000_compute_binding_stamp, Migrator,
    };
    use sea_orm::{ConnectOptions, Database, DatabaseConnection};
    use sea_orm_migration::MigratorTrait;

    async fn sqlite() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        Database::connect(options).await.unwrap()
    }

    async fn registered(conn: &DatabaseConnection, backend: DbBackend) -> i64 {
        conn.query_one(Statement::from_string(
            backend,
            format!(
                "SELECT count(*) AS n FROM seaql_migrations WHERE version = '{}'",
                Migration.name()
            ),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get::<i64>("", "n")
        .unwrap()
    }

    async fn deregister(conn: &DatabaseConnection, backend: DbBackend) {
        conn.execute(Statement::from_string(
            backend,
            format!(
                "DELETE FROM seaql_migrations WHERE version = '{}'",
                Migration.name()
            ),
        ))
        .await
        .unwrap();
    }

    /// Every table and index definition in a SQLite database.
    async fn sqlite_schema(conn: &DatabaseConnection) -> Vec<String> {
        conn.query_all(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT type || ' ' || name || ' ' || coalesce(sql, '') AS d \
             FROM sqlite_master WHERE name <> 'seaql_migrations' ORDER BY type, name"
                .to_string(),
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "d").unwrap())
        .collect()
    }

    /// The compute tables' columns and types in the PostgreSQL search path.
    async fn postgres_compute_columns(conn: &DatabaseConnection) -> Vec<String> {
        conn.query_all(Statement::from_string(
            DbBackend::Postgres,
            "SELECT table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable AS d \
             FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name IN \
             ('compute_artifact', 'compute_binding_root', 'compute_binding', \
              'compute_credential_binding') ORDER BY table_name, ordinal_position"
                .to_string(),
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "d").unwrap())
        .collect()
    }

    /// Rollback proof for `ops/rollback/additive-migrations.json`: off MySQL
    /// the migration changes no schema, so with its `seaql_migrations` row
    /// removed the database is exactly what the previous image expects.
    /// Running it again changes nothing, and upgrading again re-registers it.
    /// (PostgreSQL: `postgres_up_changes_no_column`.)
    #[tokio::test]
    async fn is_a_no_op_off_mysql_and_up_reregisters_after_deregistration() {
        let conn = sqlite().await;
        let through_previous = Migrator::migrations()
            .iter()
            .position(|m| m.name() == Migration.name())
            .expect("registered") as u32;
        Migrator::up(&conn, Some(through_previous)).await.unwrap();
        let before = sqlite_schema(&conn).await;
        assert!(before
            .iter()
            .any(|d| d.starts_with("table compute_credential_binding ")));

        Migrator::up(&conn, None).await.unwrap();
        assert_eq!(registered(&conn, DbBackend::Sqlite).await, 1);
        let after = sqlite_schema(&conn).await;
        // Only the forward-only tail after this migration may add anything.
        for definition in &before {
            assert!(after.contains(definition), "changed: {definition}");
        }

        // The operator's rollback step: deregister. Nothing else to undo.
        deregister(&conn, DbBackend::Sqlite).await;
        assert_eq!(registered(&conn, DbBackend::Sqlite).await, 0);
        Migration.up(&SchemaManager::new(&conn)).await.unwrap();
        assert_eq!(sqlite_schema(&conn).await, after);

        Migrator::up(&conn, None).await.unwrap();
        assert_eq!(registered(&conn, DbBackend::Sqlite).await, 1);
        assert_eq!(sqlite_schema(&conn).await, after);
    }

    #[tokio::test]
    async fn postgres_up_changes_no_column() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_up_changes_no_column").await
        else {
            return;
        };
        let before = postgres_compute_columns(&fixture.conn).await;
        assert!(before.contains(&"compute_artifact.wasm_bytes bytea NO".to_string()));
        deregister(&fixture.conn, DbBackend::Postgres).await;
        Migration
            .up(&SchemaManager::new(&fixture.conn))
            .await
            .unwrap();
        assert_eq!(postgres_compute_columns(&fixture.conn).await, before);
        Migrator::up(&fixture.conn, None).await.unwrap();
        assert_eq!(registered(&fixture.conn, DbBackend::Postgres).await, 1);
    }

    fn current(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(c, t)| (String::from(*c), String::from(*t)))
            .collect()
    }

    #[test]
    fn follows_the_shipped_compute_migrations_and_precedes_forward_only_tail() {
        let migrations = Migrator::migrations();
        let position_of = |name: &str| {
            migrations
                .iter()
                .position(|m| m.name() == name)
                .unwrap_or_else(|| panic!("{name} must be registered in Migrator"))
        };
        let this_pos = position_of(Migration.name());
        assert!(position_of("m20261217_000001_compute_phase2a") < this_pos);
        assert!(position_of("m20261217_000002_signing_keys") < this_pos);
        let tail = [
            "m20261113_020000_artifact_chunk_wal",
            "m20261113_030000_artifact_part_lifecycle",
            "m20261220_000000_artifact_part_encoding",
        ];
        for (offset, name) in tail.iter().enumerate() {
            assert_eq!(position_of(name), migrations.len() - tail.len() + offset);
        }
        assert!(this_pos < migrations.len() - tail.len());
    }

    #[test]
    fn widen_statement_alters_only_columns_that_differ() {
        let (table, columns) = WIDENED[0];
        assert_eq!(
            widen_statement(
                table,
                columns,
                &current(&[
                    ("space_id", "varchar"),
                    ("wasm_bytes", "binary"),
                    ("precompiled_bytes", "LONGBLOB"),
                    ("precompiled_mac", "binary"),
                ]),
            )
            .as_deref(),
            Some(
                "ALTER TABLE `compute_artifact` MODIFY COLUMN `wasm_bytes` longblob NOT NULL, \
                 MODIFY COLUMN `precompiled_mac` blob NOT NULL"
            )
        );
        assert_eq!(
            widen_statement(
                table,
                columns,
                &current(&[
                    ("wasm_bytes", "longblob"),
                    ("precompiled_bytes", "longblob"),
                    ("precompiled_mac", "blob"),
                ]),
            ),
            None
        );
        // A missing table (no columns) or column is left alone.
        assert_eq!(widen_statement(table, columns, &[]), None);
    }

    #[test]
    fn widened_columns_exist_in_their_models() {
        use crate::models::{
            compute_artifact, compute_binding, compute_binding_root, compute_credential_binding,
        };
        use sea_orm::{IdenStatic, Iterable};

        fn names<E: sea_orm::EntityTrait>() -> (String, Vec<String>) {
            (
                E::default().table_name().to_string(),
                E::Column::iter().map(|c| c.as_str().to_string()).collect(),
            )
        }
        let models = [
            names::<compute_artifact::Entity>(),
            names::<compute_binding_root::Entity>(),
            names::<compute_binding::Entity>(),
            names::<compute_credential_binding::Entity>(),
        ];
        for (table, columns) in WIDENED {
            let (_, model) = models
                .iter()
                .find(|(name, _)| name == table)
                .unwrap_or_else(|| panic!("no model for {table}"));
            for (column, _) in *columns {
                assert!(model.iter().any(|c| c == column), "{table}.{column}");
            }
        }
    }

    /// Not run in CI (no MySQL service): set `TINYCLOUD_TEST_MYSQL_URL` to a
    /// disposable server. The shipped compute migrations, then this one
    /// (twice), since the full migrator does not run on MySQL.
    #[tokio::test]
    async fn mysql_widens_the_shipped_compute_columns_and_stores_full_size_payloads() {
        let Some(fixture) = crate::test_support::MySqlTestDatabase::new(
            "mysql_widens_the_shipped_compute_columns_and_stores_full_size_payloads",
            &[],
        )
        .await
        else {
            return;
        };
        let mgr = SchemaManager::new(&fixture.conn);
        m20261217_000001_compute_phase2a::Migration
            .up(&mgr)
            .await
            .unwrap();
        m20261217_000002_signing_keys::Migration
            .up(&mgr)
            .await
            .unwrap();
        m20261220_000000_compute_binding_stamp::Migration
            .up(&mgr)
            .await
            .unwrap();
        let type_of = |types: &[(String, String)], column: &str| {
            types
                .iter()
                .find(|(name, _)| name == column)
                .map(|(_, ty)| ty.to_ascii_lowercase())
                .unwrap_or_else(|| panic!("no column {column}"))
        };
        let artifact = mysql_column_types(&fixture.conn, "compute_artifact")
            .await
            .unwrap();
        assert_eq!(type_of(&artifact, "wasm_bytes"), "binary");
        let credential = mysql_column_types(&fixture.conn, "compute_credential_binding")
            .await
            .unwrap();
        assert_eq!(type_of(&credential, "policy_json"), "varchar");

        Migration.up(&mgr).await.unwrap();
        Migration.up(&mgr).await.unwrap();
        for (table, columns) in WIDENED {
            let types = mysql_column_types(&fixture.conn, table).await.unwrap();
            for (column, target) in *columns {
                assert_eq!(type_of(&types, column), *target, "{table}.{column}");
            }
            assert_eq!(widen_statement(table, columns, &types), None, "{table}");
        }
        let nullable = fixture
            .conn
            .query_one(Statement::from_string(
                DbBackend::MySql,
                "SELECT count(*) AS n FROM information_schema.COLUMNS \
                 WHERE TABLE_SCHEMA = DATABASE() AND IS_NULLABLE = 'YES' AND TABLE_NAME IN \
                 ('compute_artifact', 'compute_binding_root', 'compute_credential_binding') \
                 AND COLUMN_NAME IN ('wasm_bytes', 'precompiled_bytes', 'precompiled_mac', \
                 'authorization_bytes', 'policy_json', 'output_schema_json', 'limits_json')"
                    .to_string(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "n")
            .unwrap();
        assert_eq!(nullable, 0);
        assert_payloads_round_trip(&fixture.conn).await;
    }

    /// A module and precompiled artifact above MySQL's 64 KiB BLOB, its MAC,
    /// a large authorization and manifest come back byte for byte.
    async fn assert_payloads_round_trip(db: &DatabaseConnection) {
        use crate::models::{compute_artifact, compute_binding, compute_binding_root};
        use sea_orm::{ActiveModelTrait, EntityTrait, Set};

        let wasm: Vec<u8> = (0..5 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let precompiled: Vec<u8> = (0..9 * 1024 * 1024).map(|i| (i % 241) as u8).collect();
        let mac = vec![0xa5; 32];
        compute_artifact::ActiveModel {
            space_id: Set("space".into()),
            function_cid: Set("bafy-large".into()),
            wasm_bytes: Set(wasm.clone()),
            precompiled_tier: Set("cranelift".into()),
            precompiled_wasmtime_version: Set("51.0.2".into()),
            precompiled_target_triple: Set("x86_64-unknown-linux-gnu".into()),
            precompiled_bytes: Set(precompiled.clone()),
            precompiled_mac: Set(mac.clone()),
            size_bytes: Set(wasm.len() as i64),
            precompiled_size_bytes: Set(precompiled.len() as i64),
            created_at: Set("2026-12-20T00:00:00Z".into()),
        }
        .insert(db)
        .await
        .unwrap();
        let artifact = compute_artifact::Entity::find_by_id(("space".into(), "bafy-large".into()))
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(artifact.wasm_bytes, wasm);
        assert_eq!(artifact.precompiled_bytes, precompiled);
        assert_eq!(artifact.precompiled_mac, mac);

        let authorization: Vec<u8> = (0..256 * 1024).map(|i| (i % 239) as u8).collect();
        compute_binding_root::ActiveModel {
            root_cid: Set("bafy-root".into()),
            space_id: Set("space".into()),
            binding_id: Set("binding".into()),
            owner_did: Set("did:key:owner".into()),
            authorization_bytes: Set(authorization.clone()),
            created_at: Set("2026-12-20T00:00:00Z".into()),
        }
        .insert(db)
        .await
        .unwrap();
        let root = compute_binding_root::Entity::find_by_id("bafy-root".to_string())
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(root.authorization_bytes, authorization);

        let manifest_json = format!("{{\"doc\":\"{}\"}}", "m".repeat(256 * 1024));
        compute_binding::ActiveModel {
            space_id: Set("space".into()),
            binding_id: Set("binding".into()),
            space_alias: Set("alias".into()),
            function_cid: Set("bafy-large".into()),
            output_schema_hash_hex: Set("00".into()),
            manifest_json: Set(manifest_json.clone()),
            binding_root_cid: Set("bafy-root".into()),
            owner_did: Set("did:key:owner".into()),
            confirmed_by: Set(None),
            created_at: Set("2026-12-20T00:00:00Z".into()),
            updated_at: Set("2026-12-20T00:00:00Z".into()),
            stamp_l: Set(None),
            stamp_c: Set(None),
            stamp_h: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        let binding = compute_binding::Entity::find_by_id(("space".into(), "binding".into()))
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(binding.manifest_json, manifest_json);
    }
}
