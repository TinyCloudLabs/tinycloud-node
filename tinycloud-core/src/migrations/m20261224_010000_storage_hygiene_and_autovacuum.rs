//! PostgreSQL storage compression and autovacuum tuning for high-churn and
//! large catalog tables.
//!
//! All changes are metadata-only (`ALTER TABLE ... SET (...)` and
//! `ALTER COLUMN ... SET COMPRESSION lz4`) and take a `SHARE UPDATE EXCLUSIVE`
//! lock, which allows concurrent reads and DML writes. Each statement runs
//! inside a savepoint under a short `lock_timeout` so an active concurrent
//! maintenance operation cannot stall startup.
//!
//! Missing tables, missing columns, tables not owned by the running role,
//! PostgreSQL versions before 14 (or builds without LZ4 support), SQLite, and
//! MySQL are skipped cleanly. Re-running `up` is idempotent. `down` is a
//! no-op so operator-tuned storage options are preserved across rollbacks.

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const MIN_COMPRESSION_VERSION_NUM: i64 = 140_000;
const ALTER_LOCK_TIMEOUT: &str = "2s";
const SAVEPOINT: &str = "storage_hygiene_alter";

struct TableStorageSpec {
    table: &'static str,
    table_options: Option<&'static str>,
    toast_options: Option<&'static str>,
    lz4_columns: &'static [&'static str],
}

const TOAST_OPTIONS: &str =
    "toast.autovacuum_vacuum_scale_factor = 0.01, toast.autovacuum_vacuum_threshold = 25";

const SPECS: &[TableStorageSpec] = &[
    TableStorageSpec {
        table: "database_artifact",
        table_options: Some(
            "autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_threshold = 25, \
             autovacuum_analyze_scale_factor = 0.01",
        ),
        toast_options: Some(TOAST_OPTIONS),
        lz4_columns: &["payload", "delta_payload"],
    },
    TableStorageSpec {
        table: "artifact_chunk",
        table_options: None,
        toast_options: Some(TOAST_OPTIONS),
        lz4_columns: &["payload"],
    },
    TableStorageSpec {
        table: "current_kv",
        table_options: Some(
            "autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.01",
        ),
        toast_options: None,
        lz4_columns: &[],
    },
    TableStorageSpec {
        table: "parent_delegation",
        table_options: Some("autovacuum_vacuum_cost_delay = 10"),
        toast_options: None,
        lz4_columns: &[],
    },
    TableStorageSpec {
        table: "invoked_abilities",
        table_options: Some("autovacuum_vacuum_cost_delay = 10"),
        toast_options: None,
        lz4_columns: &[],
    },
    TableStorageSpec {
        table: "invocation",
        table_options: Some("autovacuum_vacuum_cost_delay = 10"),
        toast_options: None,
        lz4_columns: &[],
    },
    TableStorageSpec {
        table: "delegation",
        table_options: Some("autovacuum_vacuum_cost_delay = 10"),
        toast_options: None,
        lz4_columns: &[],
    },
    TableStorageSpec {
        table: "ability",
        table_options: Some("autovacuum_vacuum_cost_delay = 10"),
        toast_options: None,
        lz4_columns: &[],
    },
];

struct TableMeta {
    has_toast: bool,
    can_alter: bool,
}

async fn table_meta<C: ConnectionTrait>(conn: &C, table: &str) -> Result<Option<TableMeta>, DbErr> {
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT (c.reltoastrelid <> 0) AS has_toast,
                    ((SELECT r.rolsuper FROM pg_roles r WHERE r.rolname = current_user)
                     OR pg_has_role(current_user, c.relowner, 'USAGE')) AS can_alter
             FROM pg_class c
             WHERE c.oid = to_regclass($1)",
            [table.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(TableMeta {
        has_toast: row.try_get("", "has_toast")?,
        can_alter: row.try_get("", "can_alter")?,
    }))
}

async fn column_exists<C: ConnectionTrait>(
    conn: &C,
    table: &str,
    column: &str,
) -> Result<bool, DbErr> {
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT EXISTS (
                 SELECT 1 FROM pg_attribute a
                 WHERE a.attrelid = to_regclass($1)
                   AND a.attname = $2
                   AND a.attnum > 0
                   AND NOT a.attisdropped
             ) AS present",
            [table.into(), column.into()],
        ))
        .await?
        .ok_or_else(|| DbErr::Migration(format!("{table}.{column} probe returned no row")))?;
    row.try_get("", "present")
}

async fn server_version_num<C: ConnectionTrait>(conn: &C) -> Result<i64, DbErr> {
    let row = conn
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT current_setting('server_version_num')::bigint AS version".to_owned(),
        ))
        .await?
        .ok_or_else(|| DbErr::Migration("server_version_num probe returned no row".to_owned()))?;
    row.try_get("", "version")
}

fn pg_sqlstate(err: &DbErr) -> Option<&str> {
    let (DbErr::Conn(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))
    | DbErr::Exec(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))
    | DbErr::Query(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))) = err
    else {
        return None;
    };
    match db.code() {
        Some(std::borrow::Cow::Borrowed(code)) => Some(code),
        Some(std::borrow::Cow::Owned(_)) => None,
        None => None,
    }
}

fn is_skippable_alter_error(err: &DbErr, allow_feature_not_supported: bool) -> bool {
    let (DbErr::Conn(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))
    | DbErr::Exec(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))
    | DbErr::Query(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))) = err
    else {
        return false;
    };
    match db.code().as_deref() {
        Some("55P03" | "40P01" | "42501") => true,
        Some("0A000") if allow_feature_not_supported => true,
        _ => false,
    }
}

async fn run_alter_in_savepoint<C: ConnectionTrait>(
    conn: &C,
    table: &str,
    sql: &str,
    allow_feature_not_supported: bool,
) -> Result<(), DbErr> {
    conn.execute_unprepared(&format!("SAVEPOINT {SAVEPOINT}"))
        .await?;
    let outcome = async {
        conn.execute_unprepared(&format!("SET LOCAL lock_timeout = '{ALTER_LOCK_TIMEOUT}'"))
            .await?;
        conn.execute_unprepared(sql).await
    }
    .await;
    match outcome {
        Ok(_) => {
            conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                .await?;
            Ok(())
        }
        Err(err) => {
            conn.execute_unprepared(&format!("ROLLBACK TO SAVEPOINT {SAVEPOINT}"))
                .await?;
            conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                .await?;
            if is_skippable_alter_error(&err, allow_feature_not_supported) {
                let code = pg_sqlstate(&err).unwrap_or("other");
                tracing::info!(
                    table,
                    sqlstate = code,
                    "skipping storage hygiene ALTER TABLE statement"
                );
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

async fn restore_lock_timeout<C: ConnectionTrait>(
    conn: &C,
    outer_timeout: &str,
) -> Result<(), DbErr> {
    conn.execute(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT set_config('lock_timeout', $1, true)",
        [outer_timeout.to_owned().into()],
    ))
    .await?;
    Ok(())
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::Postgres {
            return Ok(());
        }
        let conn = manager.get_connection();
        let supports_lz4 = server_version_num(conn).await? >= MIN_COMPRESSION_VERSION_NUM;
        let outer_timeout: String = conn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_setting('lock_timeout') AS value".to_owned(),
            ))
            .await?
            .ok_or_else(|| DbErr::Migration("lock_timeout probe returned no row".to_owned()))?
            .try_get("", "value")?;

        let result: Result<(), DbErr> = async {
            for spec in SPECS {
                let Some(meta) = table_meta(conn, spec.table).await? else {
                    tracing::info!(
                        table = spec.table,
                        "skipping storage hygiene for absent table"
                    );
                    continue;
                };
                if !meta.can_alter {
                    tracing::info!(
                        table = spec.table,
                        "skipping storage hygiene for table not owned by current role"
                    );
                    continue;
                }
                if supports_lz4 {
                    for col in spec.lz4_columns {
                        if !column_exists(conn, spec.table, col).await? {
                            tracing::info!(
                                table = spec.table,
                                column = *col,
                                "skipping lz4 compression for absent column"
                            );
                            continue;
                        }
                        let sql = format!(
                            "ALTER TABLE {} ALTER COLUMN {col} SET COMPRESSION lz4",
                            spec.table
                        );
                        run_alter_in_savepoint(conn, spec.table, &sql, true).await?;
                    }
                }
                if let Some(opts) = spec.table_options {
                    let sql = format!("ALTER TABLE {} SET ({opts})", spec.table);
                    run_alter_in_savepoint(conn, spec.table, &sql, false).await?;
                }
                if let Some(toast_opts) = spec.toast_options {
                    if meta.has_toast {
                        let sql = format!("ALTER TABLE {} SET ({toast_opts})", spec.table);
                        run_alter_in_savepoint(conn, spec.table, &sql, false).await?;
                    }
                }
            }
            Ok(())
        }
        .await;

        let restore = restore_lock_timeout(conn, &outer_timeout).await;
        result?;
        restore
    }

    /// Keeps the tuned storage options and compression settings intact across
    /// rollbacks so operator-managed settings are never reverted.
    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use crate::test_support::{PostgresTestDatabase, PostgresTestSchema};
    use sea_orm::{Database, TransactionTrait};
    use sea_orm_migration::MigratorTrait;

    fn steps_before_this() -> u32 {
        Migrator::migrations()
            .iter()
            .position(|m| m.name() == Migration.name())
            .expect("registered") as u32
    }

    async fn reloptions(db: &impl ConnectionTrait, table: &str) -> Vec<String> {
        db.query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT reloptions FROM pg_class WHERE oid = to_regclass($1)",
            [table.into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get::<Option<Vec<String>>>("", "reloptions")
        .unwrap()
        .unwrap_or_default()
    }

    async fn toast_reloptions(db: &impl ConnectionTrait, table: &str) -> Option<Vec<String>> {
        let row = db
            .query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT t.reloptions
                 FROM pg_class c
                 JOIN pg_class t ON t.oid = c.reltoastrelid
                 WHERE c.oid = to_regclass($1) AND c.reltoastrelid <> 0",
                [table.into()],
            ))
            .await
            .unwrap()?;
        row.try_get::<Option<Vec<String>>>("", "reloptions")
            .unwrap()
    }

    async fn attcompression(db: &impl ConnectionTrait, table: &str, column: &str) -> String {
        db.query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT a.attcompression::text AS comp
             FROM pg_attribute a
             WHERE a.attrelid = to_regclass($1) AND a.attname = $2",
            [table.into(), column.into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "comp")
        .unwrap()
    }

    #[test]
    fn migration_precedes_forward_only_tail() {
        let migrations = Migrator::migrations();
        let pos = migrations
            .iter()
            .position(|m| m.name() == Migration.name())
            .expect("registered");
        assert!(pos < migrations.len() - 3);
        assert_eq!(
            migrations[migrations.len() - 3].name(),
            "m20261113_020000_artifact_chunk_wal"
        );
    }

    #[tokio::test]
    async fn sqlite_migration_is_a_no_op() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await.unwrap();
        Migration.down(&manager).await.unwrap();
    }

    #[tokio::test]
    async fn postgres_applies_storage_hygiene_and_autovacuum_idempotently() {
        let Some(fixture) = PostgresTestSchema::new("postgres_storage_hygiene_idempotent").await
        else {
            return;
        };
        let db = &fixture.conn;

        let replay = reloptions(db, "invocation_replay").await;
        assert_eq!(replay, vec!["vacuum_truncate=false"]);

        let artifact = reloptions(db, "database_artifact").await;
        for opt in [
            "autovacuum_vacuum_scale_factor=0.01",
            "autovacuum_vacuum_threshold=25",
            "autovacuum_analyze_scale_factor=0.01",
        ] {
            assert!(
                artifact.iter().any(|v| v == opt),
                "database_artifact missing {opt}: {artifact:?}"
            );
        }
        for table in ["database_artifact", "artifact_chunk"] {
            if let Some(toast) = toast_reloptions(db, table).await {
                for opt in [
                    "autovacuum_vacuum_scale_factor=0.01",
                    "autovacuum_vacuum_threshold=25",
                ] {
                    assert!(
                        toast.iter().any(|v| v == opt),
                        "{table} toast missing {opt}: {toast:?}"
                    );
                }
            }
        }
        if server_version_num(db).await.unwrap() >= MIN_COMPRESSION_VERSION_NUM {
            assert_eq!(
                attcompression(db, "database_artifact", "payload").await,
                "l"
            );
            assert_eq!(
                attcompression(db, "database_artifact", "delta_payload").await,
                "l"
            );
            assert_eq!(attcompression(db, "artifact_chunk", "payload").await, "l");
        }

        let current_kv = reloptions(db, "current_kv").await;
        for opt in [
            "autovacuum_vacuum_scale_factor=0.02",
            "autovacuum_analyze_scale_factor=0.01",
        ] {
            assert!(
                current_kv.iter().any(|v| v == opt),
                "current_kv missing {opt}: {current_kv:?}"
            );
        }
        assert!(
            !current_kv.iter().any(|v| v.starts_with("fillfactor=")),
            "current_kv must not set fillfactor: {current_kv:?}"
        );

        for table in [
            "parent_delegation",
            "invoked_abilities",
            "invocation",
            "delegation",
            "ability",
        ] {
            let opts = reloptions(db, table).await;
            assert!(
                opts.iter().any(|v| v == "autovacuum_vacuum_cost_delay=10"),
                "{table} missing autovacuum_vacuum_cost_delay=10: {opts:?}"
            );
        }

        // Re-running up and down is idempotent and preserves tuned settings.
        let manager = SchemaManager::new(db);
        let tx = db.begin().await.unwrap();
        tx.execute_unprepared("SET LOCAL lock_timeout = '30s'")
            .await
            .unwrap();
        Migration.up(&SchemaManager::new(&tx)).await.unwrap();
        let after_timeout: String = tx
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_setting('lock_timeout') AS value".to_owned(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "value")
            .unwrap();
        assert_eq!(after_timeout, "30s");
        tx.commit().await.unwrap();
        Migration.down(&manager).await.unwrap();
        assert!(reloptions(db, "current_kv")
            .await
            .iter()
            .any(|v| v == "autovacuum_vacuum_scale_factor=0.02"));
    }

    #[tokio::test]
    async fn postgres_skips_locked_table_and_restores_lock_timeout() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_storage_hygiene_locked_table",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let holder = fixture.conn.begin().await.unwrap();
        holder
            .execute_unprepared("LOCK TABLE current_kv IN SHARE UPDATE EXCLUSIVE MODE")
            .await
            .unwrap();

        let migrator = fixture.connect(1).await;
        let tx = migrator.begin().await.unwrap();
        tx.execute_unprepared("SET LOCAL lock_timeout = '30s'")
            .await
            .unwrap();
        let started = std::time::Instant::now();
        Migration.up(&SchemaManager::new(&tx)).await.unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        let after_timeout: String = tx
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_setting('lock_timeout') AS value".to_owned(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "value")
            .unwrap();
        assert_eq!(after_timeout, "30s");
        tx.commit().await.unwrap();
        holder.rollback().await.unwrap();

        // Other tables still got their options even while current_kv was locked.
        assert!(reloptions(&fixture.conn, "delegation")
            .await
            .iter()
            .any(|v| v == "autovacuum_vacuum_cost_delay=10"));
    }

    #[tokio::test]
    async fn postgres_storage_hygiene_up_reregisters_after_deregistration() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_storage_hygiene_reregister",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        crate::db::migrate(&db.clone().into()).await.unwrap();
        let before_current_kv = reloptions(db, "current_kv").await;
        let before_artifact = reloptions(db, "database_artifact").await;
        assert_eq!(
            reloptions(db, "invocation_replay").await,
            vec!["vacuum_truncate=false"]
        );

        db.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "DELETE FROM seaql_migrations WHERE version = $1",
            [Migration.name().into()],
        ))
        .await
        .unwrap();
        let recorded = || async {
            db.query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT COUNT(*) AS n FROM seaql_migrations WHERE version = $1",
                [Migration.name().into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "n")
            .unwrap()
        };
        assert_eq!(recorded().await, 0);

        crate::db::migrate(&db.clone().into()).await.unwrap();
        assert_eq!(recorded().await, 1);
        assert_eq!(reloptions(db, "current_kv").await, before_current_kv);
        assert_eq!(reloptions(db, "database_artifact").await, before_artifact);
        assert_eq!(
            reloptions(db, "invocation_replay").await,
            vec!["vacuum_truncate=false"]
        );
    }
}
