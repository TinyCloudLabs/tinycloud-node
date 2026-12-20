//! `read_audit_archived_invocation`: the legacy invocations the read-audit
//! archiver has archived, so `retention.read_audit_days` can run together with
//! `retention.read_audit_archive.archive_legacy_invocations` and delete only
//! archived rows (see the model).
//!
//! One new, empty table with one index on itself, no foreign key, no lock on
//! an existing table and no backfill: rows archived before this migration are
//! not listed, so the read-audit prune keeps them until the archiver lists
//! them again (it archives them on its next sweep) or deletes them itself
//! (`drop_after_verify`). Re-run is a no-op (IF NOT EXISTS).
//!
//! `down` drops the table. The previous image refuses the two settings
//! together, so a rollback must also unset one of them.

use sea_orm_migration::prelude::*;

use crate::models::read_audit_archived_invocation as archived;

#[derive(DeriveMigrationName)]
pub struct Migration;

pub const ISSUED_AT_INDEX: &str = "idx_read_audit_archived_invocation_issued_at";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(archived_table(manager.get_database_backend()))
            .await?;
        manager.create_index(issued_at_index()).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(archived::Entity).if_exists().to_owned())
            .await
    }
}

/// Public so tests can render the DDL for every backend.
pub fn archived_table(backend: sea_orm::DbBackend) -> TableCreateStatement {
    use archived::Column as C;
    let mut invocation_id = ColumnDef::new(C::InvocationId);
    if backend == sea_orm::DbBackend::MySql {
        invocation_id.var_binary(255);
    } else {
        invocation_id.binary();
    }
    Table::create()
        .table(archived::Entity)
        .if_not_exists()
        .col(invocation_id.not_null().primary_key())
        .col(
            ColumnDef::new(C::IssuedAt)
                .timestamp_with_time_zone()
                .not_null(),
        )
        .col(ColumnDef::new(C::ArchiveId).string_len(255))
        .col(
            ColumnDef::new(C::RecordedAt)
                .timestamp_with_time_zone()
                .not_null(),
        )
        .to_owned()
}

fn issued_at_index() -> IndexCreateStatement {
    Index::create()
        .if_not_exists()
        .name(ISSUED_AT_INDEX)
        .table(archived::Entity)
        .col(archived::Column::IssuedAt)
        .col(archived::Column::InvocationId)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement};
    use sea_orm_migration::MigratorTrait;

    fn position_of(name: &str) -> usize {
        Migrator::migrations()
            .iter()
            .position(|m| m.name() == name)
            .unwrap_or_else(|| panic!("{name} must be registered in Migrator"))
    }

    async fn sqlite() -> sea_orm::DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        Database::connect(options).await.unwrap()
    }

    async fn columns(conn: &sea_orm::DatabaseConnection) -> Vec<String> {
        conn.query_all(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT name FROM pragma_table_info('read_audit_archived_invocation') ORDER BY cid"
                .to_string(),
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect()
    }

    #[test]
    fn migration_follows_partitioned_archive_and_precedes_forward_only_tail() {
        let migrations = Migrator::migrations();
        let this_pos = position_of(Migration.name());
        let prev_pos = position_of("m20261214_000000_read_audit_partitioned_archive");
        let tail = [
            "m20261113_020000_artifact_chunk_wal",
            "m20261113_030000_artifact_part_lifecycle",
            "m20261220_000000_artifact_part_encoding",
        ];
        assert!(prev_pos < this_pos);
        for (offset, name) in tail.iter().enumerate() {
            assert_eq!(position_of(name), migrations.len() - tail.len() + offset);
        }
        assert!(this_pos < migrations.len() - tail.len());
    }

    #[tokio::test]
    async fn up_twice_is_a_no_op_and_down_drops_the_table() {
        let conn = sqlite().await;
        Migrator::up(&conn, None).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let mgr = SchemaManager::new(&conn);
        // The migration alone, re-run, is a no-op (IF NOT EXISTS).
        Migration.up(&mgr).await.unwrap();
        // Exactly these four columns: no DID, space or resource, ever. The
        // purge table inventory relies on it.
        assert_eq!(
            columns(&conn).await,
            ["invocation_id", "issued_at", "archive_id", "recorded_at"]
        );
        assert!(mgr
            .has_index("read_audit_archived_invocation", ISSUED_AT_INDEX)
            .await
            .unwrap());
        Migration.down(&mgr).await.unwrap();
        assert!(columns(&conn).await.is_empty());
        // Down is idempotent (IF EXISTS), and up recreates the table.
        Migration.down(&mgr).await.unwrap();
        Migration.up(&mgr).await.unwrap();
        assert_eq!(columns(&conn).await.len(), 4);
    }

    async fn count(conn: &sea_orm::DatabaseConnection, sql: String) -> i64 {
        conn.query_one(Statement::from_string(DbBackend::Sqlite, sql))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "n")
            .unwrap()
    }

    /// Rollback proof for `ops/rollback/additive-migrations.json`: with the
    /// table empty (the allowlist precondition) and its `seaql_migrations`
    /// row removed, the schema is what the previous image expects plus one
    /// table it never reads, with no foreign key in either direction.
    /// Upgrading again re-registers the migration and leaves the table as is.
    #[tokio::test]
    async fn deregistered_table_is_inert_and_up_reregisters_it() {
        let conn = sqlite().await;
        Migrator::up(&conn, None).await.unwrap();
        let registered = format!(
            "SELECT count(*) AS n FROM seaql_migrations WHERE version = '{}'",
            Migration.name()
        );
        assert_eq!(count(&conn, registered.clone()).await, 1);
        let foreign_keys = "SELECT count(*) AS n FROM sqlite_master m, \
             pragma_foreign_key_list(m.name) f WHERE m.type = 'table' \
             AND (m.name = 'read_audit_archived_invocation' \
             OR f.\"table\" = 'read_audit_archived_invocation')";
        assert_eq!(count(&conn, foreign_keys.to_string()).await, 0);

        // The operator's rollback step: deregister, leaving the table.
        conn.execute(Statement::from_string(
            DbBackend::Sqlite,
            format!(
                "DELETE FROM seaql_migrations WHERE version = '{}'",
                Migration.name()
            ),
        ))
        .await
        .unwrap();
        assert_eq!(count(&conn, registered.clone()).await, 0);
        assert_eq!(columns(&conn).await.len(), 4);

        // Upgrading again finds the table, changes nothing, re-registers.
        Migrator::up(&conn, None).await.unwrap();
        assert_eq!(count(&conn, registered).await, 1);
        assert_eq!(
            columns(&conn).await,
            ["invocation_id", "issued_at", "archive_id", "recorded_at"]
        );
        assert!(SchemaManager::new(&conn)
            .has_index("read_audit_archived_invocation", ISSUED_AT_INDEX)
            .await
            .unwrap());
    }

    #[test]
    fn every_backend_creates_the_table_if_absent() {
        for backend in [DbBackend::Postgres, DbBackend::Sqlite, DbBackend::MySql] {
            let ddl = match backend {
                DbBackend::Postgres => archived_table(backend)
                    .to_string(sea_orm_migration::sea_query::PostgresQueryBuilder),
                DbBackend::Sqlite => archived_table(backend)
                    .to_string(sea_orm_migration::sea_query::SqliteQueryBuilder),
                DbBackend::MySql => archived_table(backend)
                    .to_string(sea_orm_migration::sea_query::MysqlQueryBuilder),
            };
            assert!(ddl.contains("IF NOT EXISTS"), "{ddl}");
            assert!(ddl.contains("PRIMARY KEY"), "{ddl}");
        }
    }
}
