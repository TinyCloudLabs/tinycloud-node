//! Compute over Data Phase 2a tables: `compute_artifact`, `compute_binding`,
//! `compute_binding_root`, and `compute_quota_daily`.

use sea_orm_migration::prelude::*;

use crate::models::{compute_artifact, compute_binding, compute_binding_root, compute_quota_daily};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.create_table(artifact_table()).await?;
        manager.create_table(binding_root_table()).await?;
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
        manager.create_table(binding_table()).await?;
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
        manager.create_table(quota_daily_table()).await?;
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
        manager
            .create_index(
                Index::create()
                    .name("idx_compute_quota_daily_day")
                    .if_not_exists()
                    .table(compute_quota_daily::Entity)
                    .col(compute_quota_daily::Column::UtcDay)
                    .to_owned(),
            )
            .await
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

fn artifact_table() -> TableCreateStatement {
    use compute_artifact::Column as C;
    Table::create()
        .table(compute_artifact::Entity)
        .if_not_exists()
        .col(ColumnDef::new(C::SpaceId).string().not_null())
        .col(ColumnDef::new(C::FunctionCid).string().not_null())
        .col(ColumnDef::new(C::WasmBytes).binary().not_null())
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
        .col(ColumnDef::new(C::PrecompiledBytes).binary().not_null())
        .col(ColumnDef::new(C::PrecompiledMac).binary().not_null())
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

fn binding_root_table() -> TableCreateStatement {
    use compute_binding_root::Column as C;
    Table::create()
        .table(compute_binding_root::Entity)
        .if_not_exists()
        .col(ColumnDef::new(C::RootCid).string().not_null())
        .col(ColumnDef::new(C::SpaceId).string().not_null())
        .col(ColumnDef::new(C::BindingId).string().not_null())
        .col(ColumnDef::new(C::OwnerDid).string().not_null())
        .col(ColumnDef::new(C::AuthorizationBytes).binary().not_null())
        .col(ColumnDef::new(C::CreatedAt).string().not_null())
        .primary_key(Index::create().col(C::RootCid))
        .to_owned()
}

fn binding_table() -> TableCreateStatement {
    use compute_binding::Column as C;
    Table::create()
        .table(compute_binding::Entity)
        .if_not_exists()
        .col(ColumnDef::new(C::SpaceId).string().not_null())
        .col(ColumnDef::new(C::BindingId).string().not_null())
        .col(ColumnDef::new(C::SpaceAlias).string().not_null())
        .col(ColumnDef::new(C::FunctionCid).string().not_null())
        .col(ColumnDef::new(C::OutputSchemaHashHex).string().not_null())
        .col(ColumnDef::new(C::ManifestJson).text().not_null())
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
        assert!(pos < migrations.len() - 3);
        assert_eq!(
            migrations[migrations.len() - 3].name(),
            "m20261113_020000_artifact_chunk_wal"
        );
        assert_eq!(
            migrations[migrations.len() - 2].name(),
            "m20261113_030000_artifact_part_lifecycle"
        );
        assert_eq!(
            migrations[migrations.len() - 1].name(),
            "m20261220_000000_artifact_part_encoding"
        );
        for backend in [DbBackend::Postgres, DbBackend::Sqlite, DbBackend::MySql] {
            for (table, name) in [
                (artifact_table(), "compute_artifact"),
                (binding_root_table(), "compute_binding_root"),
                (binding_table(), "compute_binding"),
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
