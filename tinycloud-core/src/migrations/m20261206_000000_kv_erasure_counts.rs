//! TC-2471 PR-1: record accepted deletes; no release or erasure is enabled.
use sea_orm_migration::prelude::*;

#[derive(Iden)]
enum KvErasure {
    Table,
    Space,
    DeleteInvocation,
    Key,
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

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        if !manager.has_column("kv_write", "released_at").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new("kv_write"))
                        .add_column(
                            ColumnDef::new(Alias::new("released_at"))
                                .timestamp_with_time_zone()
                                .null(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        manager.create_table(table_definition(backend)).await?;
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

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Custom(
            "kv_erasure is fix-forward only: rollback would lose accepted-delete clocks".into(),
        ))
    }
}

fn table_definition(backend: sea_orm::DbBackend) -> TableCreateStatement {
    use KvErasure as C;
    let mut invocation = ColumnDef::new(C::DeleteInvocation);
    let mut epoch = ColumnDef::new(C::DeleteEpoch);
    if backend == sea_orm::DbBackend::MySql {
        invocation.var_binary(34);
        epoch.var_binary(34);
    } else {
        invocation.binary();
        epoch.binary();
    }
    let mut table = Table::create();
    table
        .table(C::Table)
        .if_not_exists()
        .col(ColumnDef::new(C::Space).string_len(255).not_null())
        .col(invocation.not_null())
        .col(ColumnDef::new(C::Key).string_len(255).not_null())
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
                .col(C::Key),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm_migration::MigratorTrait;

    #[test]
    fn last_migration_renders_the_erasure_table_for_every_backend() {
        assert_eq!(
            Migrator::migrations().last().unwrap().name(),
            "m20261206_000000_kv_erasure_counts"
        );
        for backend in [
            sea_orm::DbBackend::Postgres,
            sea_orm::DbBackend::Sqlite,
            sea_orm::DbBackend::MySql,
        ] {
            let table = table_definition(backend);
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
            assert!(ddl.contains("kv_erasure"), "{backend:?}");
            assert!(ddl.contains("delete_invocation"), "{backend:?}");
            assert!(ddl.contains("PRIMARY KEY"), "{backend:?}");
        }
    }
}
