//! Compute over Data Phase 2a tables: `compute_artifact`, `compute_binding`,
//! `compute_binding_root`, and `compute_quota_daily`.

use sea_orm::DbBackend;
use sea_orm_migration::prelude::*;

use crate::models::{compute_artifact, compute_binding, compute_binding_root, compute_quota_daily};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        manager.create_table(artifact_table(backend)).await?;
        manager.create_table(binding_root_table(backend)).await?;
        if !mysql_has_index(
            manager,
            "compute_binding_root",
            "idx_compute_binding_root_space",
        )
        .await?
        {
            manager
                .create_index(
                    Index::create()
                        .name("idx_compute_binding_root_space")
                        .if_not_exists()
                        .table(compute_binding_root::Entity)
                        .col(compute_binding_root::Column::SpaceId)
                        .col(compute_binding_root::Column::BindingId)
                        .to_owned(),
                )
                .await?;
        }
        manager.create_table(binding_table(backend)).await?;
        if !mysql_has_index(
            manager,
            "compute_binding",
            "idx_compute_binding_space_alias",
        )
        .await?
        {
            manager
                .create_index(
                    Index::create()
                        .name("idx_compute_binding_space_alias")
                        .if_not_exists()
                        .unique()
                        .table(compute_binding::Entity)
                        .col(compute_binding::Column::SpaceAlias)
                        .to_owned(),
                )
                .await?;
        }
        if !mysql_has_index(manager, "compute_binding", "idx_compute_binding_root_cid").await? {
            manager
                .create_index(
                    Index::create()
                        .name("idx_compute_binding_root_cid")
                        .if_not_exists()
                        .table(compute_binding::Entity)
                        .col(compute_binding::Column::BindingRootCid)
                        .to_owned(),
                )
                .await?;
        }
        manager.create_table(quota_daily_table()).await?;
        if !mysql_has_index(
            manager,
            "compute_quota_daily",
            "idx_compute_quota_daily_space",
        )
        .await?
        {
            manager
                .create_index(
                    Index::create()
                        .name("idx_compute_quota_daily_space")
                        .if_not_exists()
                        .table(compute_quota_daily::Entity)
                        .col(compute_quota_daily::Column::SpaceId)
                        .to_owned(),
                )
                .await?;
        }
        if !mysql_has_index(
            manager,
            "compute_quota_daily",
            "idx_compute_quota_daily_day",
        )
        .await?
        {
            manager
                .create_index(
                    Index::create()
                        .name("idx_compute_quota_daily_day")
                        .if_not_exists()
                        .table(compute_quota_daily::Entity)
                        .col(compute_quota_daily::Column::UtcDay)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(compute_quota_daily::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(compute_binding::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(compute_binding_root::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(compute_artifact::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

/// Whether MySQL already has this index. MySQL has no `CREATE INDEX IF NOT
/// EXISTS`, so `up` checks there to stay re-runnable as on the other backends.
async fn mysql_has_index(
    manager: &SchemaManager<'_>,
    table: &str,
    name: &str,
) -> Result<bool, DbErr> {
    Ok(
        manager.get_database_backend() == DbBackend::MySql
            && manager.has_index(table, name).await?,
    )
}

/// `def` with the MySQL type `mysql` there and, on PostgreSQL and SQLite, the
/// type `other` sets. MySQL renders `binary()` as BINARY(1), `blob()` as a
/// 64 KiB BLOB and `text()` as a 64 KiB TEXT, too small for these payloads.
fn typed(
    mut def: ColumnDef,
    backend: DbBackend,
    mysql: &'static str,
    other: fn(&mut ColumnDef) -> &mut ColumnDef,
) -> ColumnDef {
    if backend == DbBackend::MySql {
        def.custom(Alias::new(mysql));
    } else {
        other(&mut def);
    }
    def
}

fn artifact_table(backend: DbBackend) -> TableCreateStatement {
    use compute_artifact::Column as C;
    Table::create()
        .table(compute_artifact::Entity)
        .if_not_exists()
        .col(ColumnDef::new(C::SpaceId).string().not_null())
        .col(ColumnDef::new(C::FunctionCid).string().not_null())
        .col(
            typed(
                ColumnDef::new(C::WasmBytes),
                backend,
                "longblob",
                ColumnDef::binary,
            )
            .not_null(),
        )
        .col(ColumnDef::new(C::PrecompiledTier).string().not_null())
        .col(
            ColumnDef::new(C::PrecompiledWasmtimeVersion)
                .string()
                .not_null(),
        )
        .col(
            ColumnDef::new(C::PrecompiledTargetTriple)
                .string()
                .not_null(),
        )
        .col(
            typed(
                ColumnDef::new(C::PrecompiledBytes),
                backend,
                "longblob",
                ColumnDef::binary,
            )
            .not_null(),
        )
        .col(
            typed(
                ColumnDef::new(C::PrecompiledMac),
                backend,
                "blob",
                ColumnDef::binary,
            )
            .not_null(),
        )
        .col(ColumnDef::new(C::SizeBytes).big_integer().not_null())
        .col(
            ColumnDef::new(C::PrecompiledSizeBytes)
                .big_integer()
                .not_null(),
        )
        .col(ColumnDef::new(C::CreatedAt).string().not_null())
        .primary_key(Index::create().col(C::SpaceId).col(C::FunctionCid))
        .to_owned()
}

fn binding_root_table(backend: DbBackend) -> TableCreateStatement {
    use compute_binding_root::Column as C;
    Table::create()
        .table(compute_binding_root::Entity)
        .if_not_exists()
        .col(ColumnDef::new(C::RootCid).string().not_null())
        .col(ColumnDef::new(C::SpaceId).string().not_null())
        .col(ColumnDef::new(C::BindingId).string().not_null())
        .col(ColumnDef::new(C::OwnerDid).string().not_null())
        .col(
            typed(
                ColumnDef::new(C::AuthorizationBytes),
                backend,
                "longblob",
                ColumnDef::binary,
            )
            .not_null(),
        )
        .col(ColumnDef::new(C::CreatedAt).string().not_null())
        .primary_key(Index::create().col(C::RootCid))
        .to_owned()
}

fn binding_table(backend: DbBackend) -> TableCreateStatement {
    use compute_binding::Column as C;
    Table::create()
        .table(compute_binding::Entity)
        .if_not_exists()
        .col(ColumnDef::new(C::SpaceId).string().not_null())
        .col(ColumnDef::new(C::BindingId).string().not_null())
        .col(ColumnDef::new(C::SpaceAlias).string().not_null())
        .col(ColumnDef::new(C::FunctionCid).string().not_null())
        .col(ColumnDef::new(C::OutputSchemaHashHex).string().not_null())
        .col(
            typed(
                ColumnDef::new(C::ManifestJson),
                backend,
                "longtext",
                ColumnDef::text,
            )
            .not_null(),
        )
        .col(ColumnDef::new(C::BindingRootCid).string().not_null())
        .col(ColumnDef::new(C::OwnerDid).string().not_null())
        .col(ColumnDef::new(C::ConfirmedBy).string().null())
        .col(ColumnDef::new(C::CreatedAt).string().not_null())
        .col(ColumnDef::new(C::UpdatedAt).string().not_null())
        .primary_key(Index::create().col(C::SpaceId).col(C::BindingId))
        .to_owned()
}

fn quota_daily_table() -> TableCreateStatement {
    use compute_quota_daily::Column as C;
    Table::create()
        .table(compute_quota_daily::Entity)
        .if_not_exists()
        .col(ColumnDef::new(C::QuotaKey).string().not_null())
        .col(ColumnDef::new(C::UtcDay).big_integer().not_null())
        .col(ColumnDef::new(C::SpaceId).string().not_null())
        .col(ColumnDef::new(C::Used).big_integer().not_null())
        .primary_key(Index::create().col(C::QuotaKey).col(C::UtcDay))
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, DbBackend};
    use sea_orm_migration::MigratorTrait;

    #[test]
    fn compute_migration_precedes_forward_only_tail_and_renders_all_backends() {
        let migrations = Migrator::migrations();
        let pos = migrations
            .iter()
            .position(|m| m.name() == "m20261217_000001_compute_phase2a")
            .expect("m20261217_000001 registered");
        assert!(pos < migrations.len() - 2);
        assert_eq!(
            migrations[migrations.len() - 2].name(),
            "m20261113_020000_artifact_chunk_wal"
        );
        assert_eq!(
            migrations[migrations.len() - 1].name(),
            "m20261113_030000_artifact_part_lifecycle"
        );
        for backend in [DbBackend::Postgres, DbBackend::Sqlite, DbBackend::MySql] {
            for (table, name) in [
                (artifact_table(backend), "compute_artifact"),
                (binding_root_table(backend), "compute_binding_root"),
                (binding_table(backend), "compute_binding"),
                (quota_daily_table(), "compute_quota_daily"),
            ] {
                let ddl = match backend {
                    DbBackend::Postgres => table.to_string(PostgresQueryBuilder),
                    DbBackend::Sqlite => table.to_string(SqliteQueryBuilder),
                    DbBackend::MySql => table.to_string(MysqlQueryBuilder),
                };
                assert!(ddl.contains(name), "{backend:?}: {ddl}");
                assert!(ddl.contains("PRIMARY KEY"), "{backend:?}: {ddl}");
            }
        }
    }

    #[test]
    fn payload_columns_are_long_on_mysql_and_unchanged_elsewhere() {
        let mysql = [
            artifact_table(DbBackend::MySql),
            binding_root_table(DbBackend::MySql),
            binding_table(DbBackend::MySql),
        ]
        .map(|table| table.to_string(MysqlQueryBuilder))
        .join("\n");
        for column in [
            "`wasm_bytes` longblob NOT NULL",
            "`precompiled_bytes` longblob NOT NULL",
            "`precompiled_mac` blob NOT NULL",
            "`authorization_bytes` longblob NOT NULL",
            "`manifest_json` longtext NOT NULL",
        ] {
            assert!(mysql.contains(column), "{column}: {mysql}");
        }
        assert!(!mysql.contains("binary("), "{mysql}");
        let postgres = artifact_table(DbBackend::Postgres).to_string(PostgresQueryBuilder);
        assert!(
            postgres.contains("\"wasm_bytes\" bytea NOT NULL"),
            "{postgres}"
        );
        let sqlite = artifact_table(DbBackend::Sqlite).to_string(SqliteQueryBuilder);
        assert!(
            sqlite.contains("\"wasm_bytes\" blob(1) NOT NULL"),
            "{sqlite}"
        );
        let manifest = binding_table(DbBackend::Postgres).to_string(PostgresQueryBuilder);
        assert!(
            manifest.contains("\"manifest_json\" text NOT NULL"),
            "{manifest}"
        );
    }

    /// Not run in CI (no MySQL service): set `TINYCLOUD_TEST_MYSQL_URL` to a
    /// disposable server. This migration alone, since the full migrator does
    /// not run on MySQL.
    #[tokio::test]
    async fn mysql_up_is_rerunnable_stores_full_size_payloads_and_down_reverses_cleanly() {
        let Some(fixture) = crate::test_support::MySqlTestDatabase::new(
            "mysql_up_is_rerunnable_stores_full_size_payloads_and_down_reverses_cleanly",
            &[],
        )
        .await
        else {
            return;
        };
        let mgr = SchemaManager::new(&fixture.conn);
        Migration.up(&mgr).await.unwrap();
        Migration.up(&mgr).await.unwrap();
        for (table, index) in [
            ("compute_binding_root", "idx_compute_binding_root_space"),
            ("compute_binding", "idx_compute_binding_space_alias"),
            ("compute_binding", "idx_compute_binding_root_cid"),
            ("compute_quota_daily", "idx_compute_quota_daily_space"),
            ("compute_quota_daily", "idx_compute_quota_daily_day"),
        ] {
            assert!(mgr.has_index(table, index).await.unwrap(), "{index}");
        }
        assert_payloads_round_trip(&fixture.conn).await;
        Migration.down(&mgr).await.unwrap();
        for table in [
            "compute_artifact",
            "compute_binding",
            "compute_binding_root",
            "compute_quota_daily",
        ] {
            assert!(!mgr.has_table(table).await.unwrap(), "remaining {table}");
        }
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

    #[tokio::test]
    async fn sqlite_up_is_idempotent_and_down_reverses_cleanly() {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        let db: DatabaseConnection = Database::connect(options).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        Migrator::up(&db, None).await.unwrap();

        let mgr = SchemaManager::new(&db);
        for table in [
            "compute_artifact",
            "compute_binding",
            "compute_binding_root",
            "compute_quota_daily",
        ] {
            assert!(mgr.has_table(table).await.unwrap(), "missing {table}");
        }
        assert!(mgr
            .has_index("compute_binding", "idx_compute_binding_space_alias")
            .await
            .unwrap());
        assert!(mgr
            .has_index("compute_binding", "idx_compute_binding_root_cid")
            .await
            .unwrap());
        assert!(mgr
            .has_index("compute_quota_daily", "idx_compute_quota_daily_space")
            .await
            .unwrap());

        Migration.down(&mgr).await.unwrap();
        for table in [
            "compute_artifact",
            "compute_binding",
            "compute_binding_root",
            "compute_quota_daily",
        ] {
            assert!(!mgr.has_table(table).await.unwrap(), "remaining {table}");
        }

        Migration.up(&mgr).await.unwrap();
        for table in [
            "compute_artifact",
            "compute_binding",
            "compute_binding_root",
            "compute_quota_daily",
        ] {
            assert!(mgr.has_table(table).await.unwrap(), "recreated {table}");
        }
    }
}
