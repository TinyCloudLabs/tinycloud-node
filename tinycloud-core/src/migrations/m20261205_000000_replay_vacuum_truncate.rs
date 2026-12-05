//! Turn off autovacuum's trailing-page truncation on `invocation_replay`
//! (TC-4519).
//!
//! `invocation_replay` is a queue-shaped table: every request inserts one row
//! and the 60 s cleanup deletes the expired ones, so after a vacuum its tail
//! pages are often empty. By default VACUUM then truncates them, which takes
//! an ACCESS EXCLUSIVE lock on the table; every INSERT waits for it and the
//! truncation itself is not interruptible once it starts. The table is small
//! and its size is steady, so the pages the truncation would hand back are
//! reused by the next inserts anyway.
//!
//! `ALTER TABLE ... SET (vacuum_truncate = false)` only changes a storage
//! parameter: no row or page is touched, and the lock it takes
//! (SHARE UPDATE EXCLUSIVE) lets reads, INSERTs and DELETEs continue. It runs
//! once, at migration time. The parameter exists from PostgreSQL 12; an older
//! server, SQLite and MySQL skip it, so the migration is inert there. Re-run
//! is a no-op.
//!
//! `down` resets the parameter to the server default.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

/// `vacuum_truncate` is a table storage parameter from PostgreSQL 12.
const MIN_SERVER_VERSION_NUM: i64 = 120_000;

async fn supports_vacuum_truncate(manager: &SchemaManager<'_>) -> Result<bool, DbErr> {
    use sea_orm::{ConnectionTrait, Statement};
    if manager.get_database_backend() != sea_orm::DbBackend::Postgres {
        return Ok(false);
    }
    let row = manager
        .get_connection()
        .query_one(Statement::from_string(
            sea_orm::DbBackend::Postgres,
            "SELECT current_setting('server_version_num')::bigint AS version".to_owned(),
        ))
        .await?;
    let version: i64 = match row {
        Some(row) => row.try_get("", "version")?,
        None => return Ok(false),
    };
    Ok(version >= MIN_SERVER_VERSION_NUM)
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !supports_vacuum_truncate(manager).await? {
            return Ok(());
        }
        manager
            .get_connection()
            .execute_unprepared("ALTER TABLE invocation_replay SET (vacuum_truncate = false)")
            .await
            .map(|_| ())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !supports_vacuum_truncate(manager).await? {
            return Ok(());
        }
        manager
            .get_connection()
            .execute_unprepared("ALTER TABLE invocation_replay RESET (vacuum_truncate)")
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement};

    async fn reloptions(db: &sea_orm::DatabaseConnection) -> Option<Vec<String>> {
        db.query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT reloptions FROM pg_class \
             WHERE oid = to_regclass('invocation_replay')"
                .to_owned(),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "reloptions")
        .unwrap()
    }

    #[tokio::test]
    async fn postgres_sets_vacuum_truncate_off_reapplies_and_resets() {
        let Some(url) = crate::test_support::postgres_test_url(
            "postgres_sets_vacuum_truncate_off_reapplies_and_resets",
        ) else {
            return;
        };
        let admin = Database::connect(url.clone()).await.unwrap();
        let schema = format!(
            "tc4519_vt_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .unwrap();
        let mut options = ConnectOptions::new(url);
        options.set_schema_search_path(schema.clone());
        let db = Database::connect(options).await.unwrap();

        // The full migration line leaves the parameter off.
        Migrator::up(&db, None).await.unwrap();
        assert_eq!(
            reloptions(&db).await,
            Some(vec!["vacuum_truncate=false".to_owned()])
        );

        // Running it again changes nothing and does not fail.
        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await.unwrap();
        assert_eq!(
            reloptions(&db).await,
            Some(vec!["vacuum_truncate=false".to_owned()])
        );

        // `down` restores the server default; the rows are untouched.
        db.execute_unprepared(
            "INSERT INTO invocation_replay (content_hash, expires_at) VALUES ('\\x01', now())",
        )
        .await
        .unwrap();
        Migration.down(&manager).await.unwrap();
        assert_eq!(reloptions(&db).await, None);
        let rows = db
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT count(*)::bigint AS n FROM invocation_replay".to_owned(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "n")
            .unwrap();
        assert_eq!(rows, 1);

        drop(db);
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA {schema} CASCADE"),
            ))
            .await
            .unwrap();
    }
}
