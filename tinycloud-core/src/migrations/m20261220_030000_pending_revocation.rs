//! `pending_revocation`: revocations pulled from a replication peer before
//! the delegation they wait for is stored. They are applied when it is stored
//! (see `models::pending_revocation`).
//!
//! One new, empty table with one index of its own, no foreign key, no index
//! on any existing table and no backfill. Re-run is a no-op (IF NOT EXISTS).
//! The four columns hold content hashes, the signed revocation bytes and a
//! time; there is no DID, space or resource column (see the model).
//!
//! `down` drops the table. Rollback: drain `pending_revocation` first (see
//! docs/releasing.md); the rollback allowlist requires it to be empty.

use sea_orm_migration::prelude::*;

use crate::models::pending_revocation as pending;

const AWAITING_INDEX: &str = "idx_pending_revocation_awaiting";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(pending_revocation_table(manager.get_database_backend()))
            .await?;
        manager
            .create_index(
                Index::create()
                    .name(AWAITING_INDEX)
                    .table(pending::Entity)
                    .col(pending::Column::Awaiting)
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(pending::Entity).if_exists().to_owned())
            .await
    }
}

/// Public so tests can render the DDL for every backend.
pub fn pending_revocation_table(backend: sea_orm::DbBackend) -> TableCreateStatement {
    use pending::Column as C;
    let hash = |column: C| {
        let mut def = ColumnDef::new(column);
        if backend == sea_orm::DbBackend::MySql {
            def.var_binary(255);
        } else {
            def.binary();
        }
        def.not_null();
        def
    };
    let mut serialization = ColumnDef::new(C::Serialization);
    if backend == sea_orm::DbBackend::MySql {
        serialization.blob();
    } else {
        serialization.binary();
    }
    Table::create()
        .table(pending::Entity)
        .if_not_exists()
        .col(hash(C::Id).primary_key())
        .col(hash(C::Awaiting))
        .col(serialization.not_null())
        .col(
            ColumnDef::new(C::ReceivedAt)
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

    async fn columns(conn: &sea_orm::DatabaseConnection) -> Vec<String> {
        conn.query_all(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT name FROM pragma_table_info('pending_revocation') ORDER BY cid".to_string(),
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect()
    }

    async fn indexes(conn: &sea_orm::DatabaseConnection) -> Vec<String> {
        conn.query_all(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT name FROM sqlite_master WHERE type = 'index' \
             AND tbl_name = 'pending_revocation' AND name NOT LIKE 'sqlite_%'"
                .to_string(),
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect()
    }

    #[tokio::test]
    async fn pending_revocation_up_is_rerunnable_and_down_drops_the_table() {
        let conn = sqlite().await;
        Migrator::up(&conn, None).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        // The migration alone, re-run, is a no-op (IF NOT EXISTS).
        Migration.up(&SchemaManager::new(&conn)).await.unwrap();
        // Exactly these four columns: no DID, space or resource, ever. The
        // purge table inventory relies on it.
        assert_eq!(
            columns(&conn).await,
            ["id", "awaiting", "serialization", "received_at"]
        );
        assert_eq!(indexes(&conn).await, [AWAITING_INDEX]);
        Migration.down(&SchemaManager::new(&conn)).await.unwrap();
        assert!(columns(&conn).await.is_empty());
        // Down is idempotent (IF EXISTS), and up recreates the table.
        Migration.down(&SchemaManager::new(&conn)).await.unwrap();
        Migration.up(&SchemaManager::new(&conn)).await.unwrap();
        assert_eq!(columns(&conn).await.len(), 4);
        assert_eq!(indexes(&conn).await, [AWAITING_INDEX]);
    }

    #[test]
    fn every_backend_creates_the_table_if_absent() {
        for backend in [DbBackend::Postgres, DbBackend::Sqlite, DbBackend::MySql] {
            let ddl = match backend {
                DbBackend::Postgres => pending_revocation_table(backend)
                    .to_string(sea_orm_migration::sea_query::PostgresQueryBuilder),
                DbBackend::Sqlite => pending_revocation_table(backend)
                    .to_string(sea_orm_migration::sea_query::SqliteQueryBuilder),
                DbBackend::MySql => pending_revocation_table(backend)
                    .to_string(sea_orm_migration::sea_query::MysqlQueryBuilder),
            };
            assert!(ddl.contains("IF NOT EXISTS"), "{ddl}");
            assert!(ddl.contains("PRIMARY KEY"), "{ddl}");
        }
    }
}
