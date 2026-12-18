use crate::models::{host_head, host_log, peer_cursor, peer_pending_auth};
use sea_orm::{ConnectionTrait, DbBackend, Schema, Statement};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const STAMP_TABLES: [&str; 2] = ["current_kv", "kv_write"];

#[derive(Clone, Copy)]
enum StampCol {
    StampL,
    StampC,
    StampH,
    OriginHost,
}

impl StampCol {
    const ALL: [Self; 4] = [Self::StampL, Self::StampC, Self::StampH, Self::OriginHost];

    fn name(self) -> &'static str {
        match self {
            Self::StampL => "stamp_l",
            Self::StampC => "stamp_c",
            Self::StampH => "stamp_h",
            Self::OriginHost => "origin_host",
        }
    }

    fn column_def(self) -> ColumnDef {
        let mut def = ColumnDef::new(Alias::new(self.name()));
        match self {
            Self::StampL => def.big_integer(),
            Self::StampC => def.integer(),
            Self::StampH => def.binary(),
            Self::OriginHost => def.text(),
        };
        def.null();
        def
    }

    fn postgres_type(self) -> &'static str {
        match self {
            Self::StampL => "BIGINT",
            Self::StampC => "INTEGER",
            Self::StampH => "BYTEA",
            Self::OriginHost => "TEXT",
        }
    }
}

/// Longest one `ALTER TABLE` waits for its table lock on PostgreSQL before it
/// gives up and is retried, so a long-running reader or writer on
/// `current_kv` / `kv_write` never queues every later KV write behind the
/// migration for the boot transaction's whole `lock_timeout`.
const ALTER_LOCK_TIMEOUT: &str = "2s";
const ALTER_ATTEMPTS: u32 = 5;

/// Run `sql` on PostgreSQL in a savepoint under [`ALTER_LOCK_TIMEOUT`],
/// retrying up to [`ALTER_ATTEMPTS`] times when it fails (a lock wait that
/// timed out rolls back only the savepoint). The transaction's own
/// `lock_timeout` is restored afterwards.
async fn postgres_alter_with_retry(manager: &SchemaManager<'_>, sql: &str) -> Result<(), DbErr> {
    const SAVEPOINT: &str = "host_log_and_hlc_alter";
    let conn = manager.get_connection();
    let outer_timeout: String = conn
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT current_setting('lock_timeout') AS value".to_string(),
        ))
        .await?
        .ok_or_else(|| DbErr::Migration("lock_timeout probe returned no row".to_string()))?
        .try_get("", "value")?;
    let mut last_err = None;
    for attempt in 0..ALTER_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(250 * u64::from(attempt))).await;
        }
        conn.execute_unprepared(&format!("SAVEPOINT {SAVEPOINT}"))
            .await?;
        let altered = async {
            conn.execute_unprepared(&format!("SET LOCAL lock_timeout = '{ALTER_LOCK_TIMEOUT}'"))
                .await?;
            conn.execute_unprepared(sql).await
        }
        .await;
        match altered {
            Ok(_) => {
                conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                    .await?;
                last_err = None;
                break;
            }
            Err(err) => {
                conn.execute_unprepared(&format!("ROLLBACK TO SAVEPOINT {SAVEPOINT}"))
                    .await?;
                conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                    .await?;
                last_err = Some(err);
            }
        }
    }
    // `SET LOCAL` outlives the released savepoint: give the migration
    // transaction its own timeout back.
    conn.execute(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT set_config('lock_timeout', $1, true)",
        [outer_timeout.into()],
    ))
    .await?;
    match last_err {
        None => Ok(()),
        Some(err) => Err(err),
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() == DbBackend::Postgres {
            // One ALTER per table, and only when a column is missing: each
            // takes its ACCESS EXCLUSIVE lock once, under a short lock
            // timeout, and adding nullable columns is a catalog-only change.
            // A table that already has every column (a fresh install builds
            // it from the current entity) is not locked at all.
            for table in STAMP_TABLES {
                let mut adds = Vec::new();
                for col in StampCol::ALL {
                    if !manager.has_column(table, col.name()).await? {
                        adds.push(format!(
                            "ADD COLUMN IF NOT EXISTS {} {} NULL",
                            col.name(),
                            col.postgres_type()
                        ));
                    }
                }
                if adds.is_empty() {
                    continue;
                }
                postgres_alter_with_retry(
                    manager,
                    &format!("ALTER TABLE {table} {}", adds.join(", ")),
                )
                .await?;
            }
        } else {
            // Fresh installs construct `current_kv` and `kv_write` from the
            // current entities, so each nullable column is added individually
            // when missing (SQLite permits one ADD COLUMN per ALTER TABLE).
            for table in STAMP_TABLES {
                for col in StampCol::ALL {
                    if !manager.has_column(table, col.name()).await? {
                        manager
                            .alter_table(
                                Table::alter()
                                    .table(Alias::new(table))
                                    .add_column(col.column_def())
                                    .to_owned(),
                            )
                            .await?;
                    }
                }
            }
        }

        let schema = Schema::new(manager.get_database_backend());
        manager
            .create_table(
                schema
                    .create_table_from_entity(host_log::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(host_head::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(peer_cursor::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(peer_pending_auth::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        // A `peer_cursor` created before it recorded the verified anchor.
        if !manager.has_column("peer_cursor", "last_entry_hash").await? {
            if manager.get_database_backend() == DbBackend::Postgres {
                postgres_alter_with_retry(
                    manager,
                    "ALTER TABLE peer_cursor ADD COLUMN IF NOT EXISTS last_entry_hash BYTEA NULL",
                )
                .await?;
            } else {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Alias::new("peer_cursor"))
                            .add_column(
                                ColumnDef::new(Alias::new("last_entry_hash"))
                                    .binary()
                                    .null(),
                            )
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_table("peer_pending_auth").await? {
            manager
                .drop_table(Table::drop().table(peer_pending_auth::Entity).to_owned())
                .await?;
        }
        if manager.has_table("peer_cursor").await? {
            manager
                .drop_table(Table::drop().table(peer_cursor::Entity).to_owned())
                .await?;
        }
        if manager.has_table("host_head").await? {
            manager
                .drop_table(Table::drop().table(host_head::Entity).to_owned())
                .await?;
        }
        if manager.has_table("host_log").await? {
            manager
                .drop_table(Table::drop().table(host_log::Entity).to_owned())
                .await?;
        }
        for table in STAMP_TABLES {
            for col in StampCol::ALL.into_iter().rev() {
                if manager.has_column(table, col.name()).await? {
                    manager
                        .alter_table(
                            Table::alter()
                                .table(Alias::new(table))
                                .drop_column(Alias::new(col.name()))
                                .to_owned(),
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use crate::test_support::PostgresTestDatabase;
    use sea_orm::{ConnectOptions, Database, DbConn, TransactionTrait};
    use sea_orm_migration::MigratorTrait;

    fn steps_before_this() -> u32 {
        Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == Migration.name())
            .unwrap() as u32
    }

    /// `up` alone, in a transaction under a 30 s `lock_timeout`, as at boot.
    /// Returns the `lock_timeout` in force when `up` returned.
    async fn run_up(db: &DbConn) -> String {
        let transaction = db.begin().await.unwrap();
        transaction
            .execute_unprepared("SET LOCAL lock_timeout = '30s'")
            .await
            .unwrap();
        Migration
            .up(&SchemaManager::new(&transaction))
            .await
            .unwrap();
        let timeout = transaction
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_setting('lock_timeout') AS value".to_string(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "value")
            .unwrap();
        transaction.commit().await.unwrap();
        timeout
    }

    async fn assert_all_columns(db: &DbConn) {
        let manager = SchemaManager::new(db);
        for table in STAMP_TABLES {
            for col in StampCol::ALL {
                assert!(
                    manager.has_column(table, col.name()).await.unwrap(),
                    "{table}.{}",
                    col.name()
                );
            }
        }
        assert!(manager
            .has_column("peer_cursor", "last_entry_hash")
            .await
            .unwrap());
    }

    /// A schema from before this migration: the init migration builds
    /// `current_kv` / `kv_write` from today's entities, so the stamp columns
    /// are dropped to stand in for an upgraded install.
    async fn drop_stamp_columns(db: &DbConn) {
        for table in STAMP_TABLES {
            let drops = StampCol::ALL
                .iter()
                .map(|col| format!("DROP COLUMN IF EXISTS {}", col.name()))
                .collect::<Vec<_>>()
                .join(", ");
            db.execute_unprepared(&format!("ALTER TABLE {table} {drops}"))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn postgres_host_log_migration_adds_columns_and_restores_lock_timeout() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_host_log_migration_adds_columns_and_restores_lock_timeout",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        drop_stamp_columns(&fixture.conn).await;
        assert_eq!(run_up(&fixture.conn).await, "30s");
        assert_all_columns(&fixture.conn).await;
        // Idempotent: a second run finds every column present.
        assert_eq!(run_up(&fixture.conn).await, "30s");
        assert_all_columns(&fixture.conn).await;
    }

    /// A transaction holding `kv_write` makes the first ALTER time out after
    /// the short per-attempt lock timeout; the migration retries and
    /// succeeds once the lock is released, instead of waiting out the boot
    /// transaction's whole timeout.
    #[tokio::test]
    async fn postgres_host_log_migration_retries_a_lock_timeout() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_host_log_migration_retries_a_lock_timeout",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        drop_stamp_columns(&fixture.conn).await;
        let holder = fixture.conn.begin().await.unwrap();
        holder
            .execute_unprepared("LOCK TABLE kv_write IN ACCESS SHARE MODE")
            .await
            .unwrap();
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(3_000)).await;
            holder.commit().await.unwrap();
        });
        let started = std::time::Instant::now();
        assert_eq!(run_up(&fixture.conn).await, "30s");
        assert!(started.elapsed() >= std::time::Duration::from_millis(2_000));
        release.await.unwrap();
        assert_all_columns(&fixture.conn).await;
    }

    /// When the stamp columns already exist the migration takes no lock on
    /// `current_kv` / `kv_write`: an open write on both does not hold it up.
    #[tokio::test]
    async fn postgres_host_log_migration_skips_tables_that_have_the_columns() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_host_log_migration_skips_tables_that_have_the_columns",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let holder = fixture.conn.begin().await.unwrap();
        holder
            .execute_unprepared("LOCK TABLE kv_write, current_kv IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let started = std::time::Instant::now();
        assert_eq!(run_up(&fixture.conn).await, "30s");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(1_500),
            "{:?}",
            started.elapsed()
        );
        holder.rollback().await.unwrap();
        assert_all_columns(&fixture.conn).await;
    }

    #[tokio::test]
    async fn host_log_and_hlc_migration_is_reversible() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);

        for table in STAMP_TABLES {
            for col in StampCol::ALL {
                assert!(manager.has_column(table, col.name()).await.unwrap());
            }
        }
        for table in ["host_log", "host_head", "peer_cursor", "peer_pending_auth"] {
            assert!(manager.has_table(table).await.unwrap());
        }

        // Apply again cleanly (down then up for this migration).
        Migration.down(&manager).await.unwrap();
        for table in ["host_log", "host_head", "peer_cursor", "peer_pending_auth"] {
            assert!(!manager.has_table(table).await.unwrap());
        }
        Migration.up(&manager).await.unwrap();
        for table in ["host_log", "host_head", "peer_cursor", "peer_pending_auth"] {
            assert!(manager.has_table(table).await.unwrap());
        }
        for table in STAMP_TABLES {
            for col in StampCol::ALL {
                assert!(manager.has_column(table, col.name()).await.unwrap());
            }
        }
    }
}
