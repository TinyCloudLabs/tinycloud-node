use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum OperatorAllowlist {
    Table,
    OwnerDid,
    Label,
    Status,
    MaxStorageBytes,
    MaxSpaces,
    GraceUntil,
    AcceptanceJson,
    EvictionJson,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum OperatorSpaceQuota {
    Table,
    SpaceId,
    LimitBytes,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum RenewalLeaseStop {
    Table,
    LeaseCid,
    OriginalCanonical,
    LeaseExpiry,
    RecordedAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        manager
            .create_table(operator_allowlist_table(backend))
            .await?;
        manager
            .create_table(operator_space_quota_table(backend))
            .await?;
        manager
            .create_table(renewal_lease_stop_table(backend))
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_renewal_lease_stop_original_canonical")
                    .if_not_exists()
                    .table(RenewalLeaseStop::Table)
                    .col(RenewalLeaseStop::OriginalCanonical)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(RenewalLeaseStop::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(OperatorSpaceQuota::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(OperatorAllowlist::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

fn string_pk(col: impl Iden + 'static, backend: sea_orm::DbBackend) -> ColumnDef {
    let mut def = ColumnDef::new(col);
    if backend == sea_orm::DbBackend::MySql {
        def.string_len(255);
    } else {
        def.text();
    }
    def.not_null().primary_key().to_owned()
}

fn binary_col(col: impl Iden + 'static, backend: sea_orm::DbBackend) -> ColumnDef {
    let mut def = ColumnDef::new(col);
    if backend == sea_orm::DbBackend::MySql {
        def.var_binary(255);
    } else {
        def.binary();
    }
    def
}

pub fn operator_allowlist_table(backend: sea_orm::DbBackend) -> TableCreateStatement {
    use OperatorAllowlist as C;
    let mut table = Table::create();
    table
        .table(C::Table)
        .if_not_exists()
        .col(string_pk(C::OwnerDid, backend))
        .col(ColumnDef::new(C::Label).text())
        .col(ColumnDef::new(C::Status).text().not_null())
        .col(ColumnDef::new(C::MaxStorageBytes).big_integer())
        .col(ColumnDef::new(C::MaxSpaces).integer())
        .col(ColumnDef::new(C::GraceUntil).timestamp_with_time_zone())
        .col(ColumnDef::new(C::AcceptanceJson).text())
        .col(ColumnDef::new(C::EvictionJson).text())
        .col(
            ColumnDef::new(C::CreatedAt)
                .timestamp_with_time_zone()
                .not_null(),
        )
        .col(
            ColumnDef::new(C::UpdatedAt)
                .timestamp_with_time_zone()
                .not_null(),
        );
    table.to_owned()
}

pub fn operator_space_quota_table(backend: sea_orm::DbBackend) -> TableCreateStatement {
    use OperatorSpaceQuota as C;
    Table::create()
        .table(C::Table)
        .if_not_exists()
        .col(string_pk(C::SpaceId, backend))
        .col(ColumnDef::new(C::LimitBytes).big_integer().not_null())
        .col(
            ColumnDef::new(C::UpdatedAt)
                .timestamp_with_time_zone()
                .not_null(),
        )
        .to_owned()
}

pub fn renewal_lease_stop_table(backend: sea_orm::DbBackend) -> TableCreateStatement {
    use RenewalLeaseStop as C;
    Table::create()
        .table(C::Table)
        .if_not_exists()
        .col(binary_col(C::LeaseCid, backend).not_null().primary_key())
        .col(binary_col(C::OriginalCanonical, backend).not_null())
        .col(ColumnDef::new(C::LeaseExpiry).timestamp_with_time_zone())
        .col(
            ColumnDef::new(C::RecordedAt)
                .timestamp_with_time_zone()
                .not_null(),
        )
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement};
    use sea_orm_migration::MigratorTrait;

    async fn sqlite() -> sea_orm::DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        Database::connect(options).await.unwrap()
    }

    async fn table_exists(conn: &sea_orm::DatabaseConnection, name: &str) -> bool {
        let row = conn
            .query_one(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name=?",
                [name.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        row.try_get::<i64>("", "n").unwrap() > 0
    }

    #[test]
    fn migration_precedes_forward_only_tail_and_renders_all_backends() {
        let migrations = Migrator::migrations();
        assert_eq!(
            migrations[migrations.len() - 3].name(),
            "m20261210_000000_operator_hosting_and_lease_stop"
        );
        assert_eq!(
            migrations[migrations.len() - 2].name(),
            "m20261113_020000_artifact_chunk_wal"
        );
        assert_eq!(
            migrations[migrations.len() - 1].name(),
            "m20261113_030000_artifact_part_lifecycle"
        );
        for backend in [
            sea_orm::DbBackend::Postgres,
            sea_orm::DbBackend::Sqlite,
            sea_orm::DbBackend::MySql,
        ] {
            for stmt in [
                operator_allowlist_table(backend),
                operator_space_quota_table(backend),
                renewal_lease_stop_table(backend),
            ] {
                let sql = match backend {
                    sea_orm::DbBackend::Postgres => {
                        stmt.to_string(sea_orm::sea_query::PostgresQueryBuilder)
                    }
                    sea_orm::DbBackend::Sqlite => {
                        stmt.to_string(sea_orm::sea_query::SqliteQueryBuilder)
                    }
                    sea_orm::DbBackend::MySql => {
                        stmt.to_string(sea_orm::sea_query::MysqlQueryBuilder)
                    }
                };
                assert!(!sql.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn up_twice_is_a_no_op_and_down_drops_the_tables() {
        let conn = sqlite().await;
        Migrator::up(&conn, None).await.unwrap();
        let manager = SchemaManager::new(&conn);
        Migration.up(&manager).await.unwrap();
        for tbl in [
            "operator_allowlist",
            "operator_space_quota",
            "renewal_lease_stop",
        ] {
            assert!(table_exists(&conn, tbl).await, "missing {tbl}");
        }
        Migration.down(&manager).await.unwrap();
        for tbl in [
            "operator_allowlist",
            "operator_space_quota",
            "renewal_lease_stop",
        ] {
            assert!(!table_exists(&conn, tbl).await, "{tbl} not dropped");
        }
    }
}
