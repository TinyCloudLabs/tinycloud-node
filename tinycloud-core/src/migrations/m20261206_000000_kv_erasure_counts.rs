//! TC-2471 PR-1: record accepted deletes; no release or erasure is enabled.
use sea_orm_migration::prelude::*;

#[derive(Iden)]
enum KvErasure {
    Table,
    Space,
    DeleteInvocation,
    Key,
    KeyHash,
    DeleteSeq,
    DeleteEpoch,
    DeleteEpochSeq,
    AcceptedAt,
    Tier,
    TierSource,
    TierReason,
    DeadlineAt,
    DueAt,
    RestampedAt,
    ReleasedAt,
    FencedAt,
    KeptLive,
    KeptHistory,
    Attempts,
    LastErrorCode,
}

#[derive(Iden)]
enum KvErasureRelease {
    Table,
    Space,
    Invocation,
    KeyHash,
    Key,
    ReleasedAt,
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        manager.create_table(table_definition(backend)).await?;
        manager
            .create_table(release_table_definition(backend))
            .await?;
        if backend == sea_orm::DbBackend::MySql {
            if !manager.has_index("kv_erasure", "kv_erasure_due").await? {
                manager
                    .create_index(
                        Index::create()
                            .name("kv_erasure_due")
                            .table(KvErasure::Table)
                            .col(KvErasure::ReleasedAt)
                            .col(KvErasure::DueAt)
                            .to_owned(),
                    )
                    .await?;
            }
        } else {
            manager
                .get_connection()
                .execute_unprepared(
                    "CREATE INDEX IF NOT EXISTS kv_erasure_due ON kv_erasure ((released_at IS NULL), due_at)",
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (table, reason) in [
            ("kv_erasure", "accepted-delete clocks"),
            ("kv_erasure_release", "released history"),
        ] {
            if manager.has_table(table).await?
                && manager
                    .get_connection()
                    .query_one(sea_orm::Statement::from_string(
                        manager.get_database_backend(),
                        format!("SELECT 1 FROM {table} LIMIT 1"),
                    ))
                    .await?
                    .is_some()
            {
                return Err(DbErr::Custom(format!(
                    "kv_erasure rollback refused: {reason} is present"
                )));
            }
        }
        if manager.has_table("kv_erasure_release").await? {
            manager
                .drop_table(Table::drop().table(KvErasureRelease::Table).to_owned())
                .await?;
        }
        if manager.has_table("kv_erasure").await? {
            manager
                .drop_table(Table::drop().table(KvErasure::Table).to_owned())
                .await?;
        }
        Ok(())
    }
}

fn table_definition(backend: sea_orm::DbBackend) -> TableCreateStatement {
    use KvErasure as C;
    let mut invocation = ColumnDef::new(C::DeleteInvocation);
    let mut epoch = ColumnDef::new(C::DeleteEpoch);
    let mut key_hash = ColumnDef::new(C::KeyHash);
    if backend == sea_orm::DbBackend::MySql {
        invocation.var_binary(34);
        epoch.var_binary(34);
        key_hash.var_binary(32);
    } else {
        invocation.binary();
        epoch.binary();
        key_hash.binary();
    }
    let mut table = Table::create();
    table
        .table(C::Table)
        .if_not_exists()
        .col(ColumnDef::new(C::Space).string_len(255).not_null())
        .col(invocation.not_null())
        .col(ColumnDef::new(C::Key).text().not_null())
        .col(key_hash.not_null())
        .col(ColumnDef::new(C::DeleteSeq).big_integer().not_null())
        .col(epoch.not_null())
        .col(ColumnDef::new(C::DeleteEpochSeq).big_integer().not_null())
        .col(
            ColumnDef::new(C::AcceptedAt)
                .timestamp_with_time_zone()
                .not_null()
                .default(Expr::cust("CURRENT_TIMESTAMP")),
        )
        .col(ColumnDef::new(C::Tier).string_len(16).not_null())
        .col(ColumnDef::new(C::TierSource).string_len(16).not_null())
        .col(ColumnDef::new(C::TierReason).string_len(32).not_null())
        .col(
            ColumnDef::new(C::DeadlineAt)
                .timestamp_with_time_zone()
                .not_null(),
        )
        .col(
            ColumnDef::new(C::DueAt)
                .timestamp_with_time_zone()
                .not_null(),
        )
        .col(
            ColumnDef::new(C::RestampedAt)
                .timestamp_with_time_zone()
                .null(),
        )
        .col(
            ColumnDef::new(C::ReleasedAt)
                .timestamp_with_time_zone()
                .null(),
        )
        .col(
            ColumnDef::new(C::FencedAt)
                .timestamp_with_time_zone()
                .null(),
        )
        .col(
            ColumnDef::new(C::KeptLive)
                .big_integer()
                .not_null()
                .default(0),
        )
        .col(
            ColumnDef::new(C::KeptHistory)
                .big_integer()
                .not_null()
                .default(0),
        )
        .col(
            ColumnDef::new(C::Attempts)
                .big_integer()
                .not_null()
                .default(0),
        )
        .col(ColumnDef::new(C::LastErrorCode).string_len(64).null())
        .primary_key(
            Index::create()
                .col(C::Space)
                .col(C::DeleteInvocation)
                .col(C::KeyHash),
        )
        .check(Expr::cust("tier IN ('free','paid','unknown')"))
        .check(Expr::cust("tier_source IN ('billing_cache','none')"))
        .check(Expr::cust(
            "tier_reason IN ('verified_paid','verified_free','verified_unmapped','no_entry',\
             'no_entry_after_restart','stale_invalidated','refresh_failed','too_old','degraded',\
             'plan_absent','override','env_default','unbilled_node','internal')",
        ))
        .to_owned()
}

fn release_table_definition(backend: sea_orm::DbBackend) -> TableCreateStatement {
    use KvErasureRelease as C;
    let mut invocation = ColumnDef::new(C::Invocation);
    let mut key_hash = ColumnDef::new(C::KeyHash);
    if backend == sea_orm::DbBackend::MySql {
        invocation.var_binary(34);
        key_hash.var_binary(32);
    } else {
        invocation.binary();
        key_hash.binary();
    }
    Table::create()
        .table(C::Table)
        .if_not_exists()
        .col(ColumnDef::new(C::Space).string_len(255).not_null())
        .col(invocation.not_null())
        .col(key_hash.not_null())
        .col(ColumnDef::new(C::Key).text().not_null())
        .col(
            ColumnDef::new(C::ReleasedAt)
                .timestamp_with_time_zone()
                .null(),
        )
        .primary_key(
            Index::create()
                .col(C::Space)
                .col(C::Invocation)
                .col(C::KeyHash),
        )
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm_migration::MigratorTrait;

    #[test]
    fn erasure_migration_precedes_forward_only_tail_and_renders_all_backends() {
        let migrations = Migrator::migrations();
        let erasure_pos = migrations
            .iter()
            .position(|m| m.name() == "m20261206_000000_kv_erasure_counts")
            .expect("m20261206 registered");
        assert!(erasure_pos < migrations.len() - 3);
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
        for backend in [
            sea_orm::DbBackend::Postgres,
            sea_orm::DbBackend::Sqlite,
            sea_orm::DbBackend::MySql,
        ] {
            for (table, name, invocation) in [
                (table_definition(backend), "kv_erasure", "delete_invocation"),
                (
                    release_table_definition(backend),
                    "kv_erasure_release",
                    "invocation",
                ),
            ] {
                let ddl = match backend {
                    sea_orm::DbBackend::Postgres => {
                        table.to_string(sea_orm_migration::sea_query::PostgresQueryBuilder)
                    }
                    sea_orm::DbBackend::Sqlite => {
                        table.to_string(sea_orm_migration::sea_query::SqliteQueryBuilder)
                    }
                    sea_orm::DbBackend::MySql => {
                        table.to_string(sea_orm_migration::sea_query::MysqlQueryBuilder)
                    }
                };
                assert!(ddl.contains(name), "{backend:?}");
                assert!(ddl.contains(invocation), "{backend:?}");
                assert!(ddl.contains("PRIMARY KEY"), "{backend:?}");
            }
        }
    }

    #[tokio::test]
    async fn empty_sqlite_migration_can_roll_back_and_reapply() {
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);
        Migration.down(&manager).await.unwrap();
        assert!(!manager.has_table("kv_erasure").await.unwrap());
        assert!(!manager.has_table("kv_erasure_release").await.unwrap());
        assert!(!manager.has_column("kv_write", "released_at").await.unwrap());
        Migration.up(&manager).await.unwrap();
        assert!(manager.has_table("kv_erasure").await.unwrap());
        assert!(manager.has_table("kv_erasure_release").await.unwrap());
        assert!(!manager.has_column("kv_write", "released_at").await.unwrap());
    }

    #[tokio::test]
    async fn empty_postgres_migration_can_roll_back_and_reapply() {
        let Some(schema) = crate::test_support::PostgresTestSchema::new(
            "empty_postgres_erasure_migration_rollback",
        )
        .await
        else {
            return;
        };
        let manager = SchemaManager::new(&schema.conn);
        Migration.down(&manager).await.unwrap();
        assert!(!manager.has_table("kv_erasure").await.unwrap());
        assert!(!manager.has_table("kv_erasure_release").await.unwrap());
        assert!(!manager.has_column("kv_write", "released_at").await.unwrap());
        Migration.up(&manager).await.unwrap();
        assert!(manager.has_table("kv_erasure").await.unwrap());
        assert!(manager.has_table("kv_erasure_release").await.unwrap());
        assert!(!manager.has_column("kv_write", "released_at").await.unwrap());
    }

    #[tokio::test]
    async fn rollback_refuses_to_discard_accepted_delete_clocks() {
        use sea_orm::ConnectionTrait;
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute_unprepared(
            "INSERT INTO kv_erasure
             (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,
              tier,tier_source,tier_reason,deadline_at,due_at)
             VALUES ('space',x'01','key',zeroblob(32),1,x'01',1,
                     'unknown','none','no_entry',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
        )
        .await
        .unwrap();
        let manager = SchemaManager::new(&db);
        assert!(Migration.down(&manager).await.is_err());
        assert!(manager.has_table("kv_erasure").await.unwrap());
    }

    #[tokio::test]
    async fn rollback_refuses_to_discard_release_markers() {
        use sea_orm::ConnectionTrait;
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute_unprepared(
            "INSERT INTO kv_erasure_release (space,invocation,key_hash,key,released_at)
             VALUES ('space',x'01',zeroblob(32),'key',CURRENT_TIMESTAMP)",
        )
        .await
        .unwrap();
        let manager = SchemaManager::new(&db);
        assert!(Migration.down(&manager).await.is_err());
        assert!(manager.has_table("kv_erasure_release").await.unwrap());
        assert!(manager.has_table("kv_erasure").await.unwrap());
    }
}
