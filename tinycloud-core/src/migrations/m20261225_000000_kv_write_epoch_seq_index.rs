//! `idx_kv_write_epoch_seq` on `kv_write (epoch, epoch_seq)`: the index behind
//! the foreign key `kv_write (epoch, epoch_seq, space)` to `event_order`.
//!
//! Deleting an `event_order` row makes the database look for `kv_write` rows
//! that still point at it. No other index starts with these columns, so
//! without this one the check reads every `kv_write` row of the space. An
//! `(epoch, epoch_seq)` pair names very few rows, so `space` is not a key
//! column.
//!
//! **The index is performance-only.** The node boots and serves without it.
//!
//! PostgreSQL:
//!
//! - [`build_online`] runs before the migration transaction at every boot
//!   ([`crate::db::migrate`]), in autocommit mode on a connection of its own.
//!   When the table has rows and the index is missing, it runs `CREATE INDEX
//!   CONCURRENTLY`, which does not block writers. An index left invalid by an
//!   interrupted build is dropped and built again. A build another session is
//!   running and a relation of this name with another shape are left alone.
//!   Each lock wait of the build ends after [`BUILD_LOCK_TIMEOUT`]. A failure is logged and
//!   the boot goes on; the next boot tries again, also when this migration is
//!   already recorded.
//! - `up` creates the index on an empty table and never touches a table with
//!   rows.
//!
//! SQLite: `up` creates the index. MySQL: nothing to do, InnoDB keeps an index
//! for every foreign key.

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const INDEX: &str = "idx_kv_write_epoch_seq";
const CREATE_SQL: &str =
    "CREATE INDEX IF NOT EXISTS idx_kv_write_epoch_seq ON kv_write (epoch, epoch_seq)";
#[cfg(feature = "postgres")]
const CREATE_CONCURRENTLY_SQL: &str =
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_write_epoch_seq ON kv_write (epoch, epoch_seq)";

/// Longest wait for a lock of the build on an empty table, inside the
/// migration transaction. Later writers queue behind a waiting `CREATE INDEX`.
const CREATE_LOCK_TIMEOUT: &str = "2s";
/// Longest single lock wait of the online build and of the removal of an
/// invalid index. It also bounds the waits for older transactions. Writers are
/// not blocked meanwhile. Longer than the default `deadlock_timeout` of 1 s,
/// after which PostgreSQL cancels an autovacuum that is in the way.
#[cfg(feature = "postgres")]
const BUILD_LOCK_TIMEOUT: &str = "2s";
/// The same for removing what a build that just gave up left behind. If this
/// gives up too, the next boot removes it.
#[cfg(feature = "postgres")]
const CLEANUP_LOCK_TIMEOUT: &str = "500ms";

/// `state` is `missing`, `valid`, `invalid` or `wrong_shape`; `has_rows` is
/// whether `kv_write` has any row; `busy` is whether another session holds a
/// lock on `kv_write` that an index build takes or conflicts with. No row when
/// there is no `kv_write` table yet.
const STATE_SQL: &str = "
SELECT CASE
         WHEN c.oid IS NULL THEN 'missing'
         WHEN NOT COALESCE(
                c.relkind = 'i'
                AND i.indrelid = t.oid
                AND am.amname = 'btree'
                AND i.indexprs IS NULL
                AND i.indpred IS NULL
                AND i.indnatts = i.indnkeyatts
                AND 0 = ALL (i.indoption::int2[])
                AND ARRAY(SELECT a.attname::text
                          FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                          LEFT JOIN pg_attribute a
                            ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                          ORDER BY k.ord) = ARRAY['epoch', 'epoch_seq'],
                false) THEN 'wrong_shape'
         WHEN i.indisvalid AND i.indisready AND i.indislive THEN 'valid'
         ELSE 'invalid'
       END AS state,
       EXISTS (SELECT 1 FROM kv_write) AS has_rows,
       EXISTS (SELECT 1 FROM pg_locks l
               WHERE l.relation = t.oid
                 AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
                 AND l.granted
                 AND l.pid <> pg_backend_pid()
                 AND l.mode IN ('ShareUpdateExclusiveLock', 'ShareLock', 'ShareRowExclusiveLock',
                                'ExclusiveLock', 'AccessExclusiveLock')) AS busy
FROM pg_class t
LEFT JOIN pg_class c ON c.relname = 'idx_kv_write_epoch_seq' AND c.relnamespace = t.relnamespace
LEFT JOIN pg_index i ON i.indexrelid = c.oid
LEFT JOIN pg_am am ON am.oid = c.relam
WHERE t.oid = to_regclass('kv_write')";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IndexState {
    Missing,
    Valid,
    /// The right shape, but not valid, ready and live: an interrupted or a
    /// running online build.
    Invalid,
    /// Another relation or another index under this name.
    WrongShape,
}

struct TableState {
    index: IndexState,
    has_rows: bool,
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    busy: bool,
}

async fn postgres_state<C: ConnectionTrait>(conn: &C) -> Result<Option<TableState>, DbErr> {
    // `EXISTS (SELECT 1 FROM kv_write)` does not parse without the table.
    let table = conn
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT to_regclass('kv_write') IS NOT NULL AS present".to_string(),
        ))
        .await?;
    let present = match table {
        Some(row) => row.try_get::<bool>("", "present")?,
        None => false,
    };
    if !present {
        return Ok(None);
    }
    let Some(row) = conn
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            STATE_SQL.to_string(),
        ))
        .await?
    else {
        return Ok(None);
    };
    let index = match row.try_get::<String>("", "state")?.as_str() {
        "missing" => IndexState::Missing,
        "valid" => IndexState::Valid,
        "invalid" => IndexState::Invalid,
        _ => IndexState::WrongShape,
    };
    Ok(Some(TableState {
        index,
        has_rows: row.try_get("", "has_rows")?,
        busy: row.try_get("", "busy")?,
    }))
}

fn log_not_built(reason: &'static str) {
    tracing::info!(
        event = "kv_write_epoch_index_not_built",
        index = INDEX,
        reason,
        "an index on kv_write is not in place; the node keeps serving and retention sweeps read more rows (docs/releasing.md, section Foreign key index on kv_write)"
    );
}

/// Builds the index online when `kv_write` has rows and lacks it. Never fails:
/// the index is performance-only.
#[cfg(feature = "postgres")]
pub(crate) async fn build_online(conn: &sea_orm::DatabaseConnection) {
    let state = match postgres_state(conn).await {
        Ok(Some(state)) => state,
        Ok(None) => return,
        Err(_) => return log_not_built("probe_failed"),
    };
    match state.index {
        IndexState::Valid => return,
        IndexState::WrongShape => return log_not_built("wrong_shape"),
        // Empty tables are left to `up`.
        IndexState::Missing if !state.has_rows => return,
        IndexState::Invalid if state.busy => return log_not_built("build_in_progress"),
        IndexState::Missing | IndexState::Invalid => {}
    }
    if build_on_own_connection(conn, state.index == IndexState::Invalid)
        .await
        .is_ok()
    {
        return;
    }
    log_not_built("build_failed");
    // An interrupted build leaves an invalid index, which every write still
    // maintains.
    if let Ok(Some(left)) = postgres_state(conn).await {
        if left.index == IndexState::Invalid && !left.busy {
            let _ = drop_on_own_connection(conn).await;
        }
    }
}

#[cfg(not(feature = "postgres"))]
pub(crate) async fn build_online(_conn: &sea_orm::DatabaseConnection) {}

#[cfg(feature = "postgres")]
async fn build_on_own_connection(
    conn: &sea_orm::DatabaseConnection,
    drop_first: bool,
) -> Result<(), sea_orm::sqlx::Error> {
    let drop_sql = format!("DROP INDEX CONCURRENTLY IF EXISTS {INDEX}");
    let mut statements = vec![CREATE_CONCURRENTLY_SQL];
    if drop_first {
        statements.insert(0, &drop_sql);
    }
    run_on_own_connection(conn, BUILD_LOCK_TIMEOUT, &statements).await
}

#[cfg(feature = "postgres")]
async fn drop_on_own_connection(
    conn: &sea_orm::DatabaseConnection,
) -> Result<(), sea_orm::sqlx::Error> {
    let drop_sql = format!("DROP INDEX CONCURRENTLY IF EXISTS {INDEX}");
    run_on_own_connection(conn, CLEANUP_LOCK_TIMEOUT, &[&drop_sql]).await
}

/// Runs `statements` one by one in autocommit mode, without a statement
/// timeout, on a connection detached from the pool so its settings never reach
/// a request.
#[cfg(feature = "postgres")]
async fn run_on_own_connection(
    conn: &sea_orm::DatabaseConnection,
    lock_timeout: &str,
    statements: &[&str],
) -> Result<(), sea_orm::sqlx::Error> {
    use sea_orm::sqlx::Connection as _;

    let mut own = conn
        .get_postgres_connection_pool()
        .acquire()
        .await?
        .detach();
    own.set_client_statement_timeout(None, "migration", |_, _, _| {});
    let result = async {
        let lock_timeout = format!("SET lock_timeout = '{lock_timeout}'");
        for statement in ["SET statement_timeout = 0", &lock_timeout]
            .iter()
            .chain(statements)
        {
            sea_orm::sqlx::query(statement).execute(&mut own).await?;
        }
        Ok(())
    }
    .await;
    let _ = own.close().await;
    result
}

/// Creates the index on the empty table, in a savepoint with a short
/// `lock_timeout`, so that a failed build leaves the transaction usable.
/// `false` means it was not built.
async fn try_create_on_empty_table<C: ConnectionTrait>(conn: &C) -> Result<bool, DbErr> {
    let outer_timeout: String = conn
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT current_setting('lock_timeout') AS value".to_string(),
        ))
        .await?
        .ok_or_else(|| DbErr::Migration("lock_timeout probe returned no row".to_string()))?
        .try_get("", "value")?;
    conn.execute_unprepared("SAVEPOINT kv_write_epoch_index")
        .await?;
    let built = async {
        conn.execute_unprepared(&format!("SET LOCAL lock_timeout = '{CREATE_LOCK_TIMEOUT}'"))
            .await?;
        conn.execute_unprepared(CREATE_SQL).await
    }
    .await
    .is_ok();
    if !built {
        conn.execute_unprepared("ROLLBACK TO SAVEPOINT kv_write_epoch_index")
            .await?;
    }
    conn.execute_unprepared("RELEASE SAVEPOINT kv_write_epoch_index")
        .await?;
    // `SET LOCAL` outlives a released savepoint.
    conn.execute(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT set_config('lock_timeout', $1, true)",
        [outer_timeout.into()],
    ))
    .await?;
    Ok(built)
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        match manager.get_database_backend() {
            DbBackend::Sqlite => {
                conn.execute_unprepared(CREATE_SQL).await?;
            }
            DbBackend::Postgres => {
                if let Some(state) = postgres_state(conn).await? {
                    if state.index == IndexState::Missing
                        && !state.has_rows
                        && !try_create_on_empty_table(conn).await?
                    {
                        log_not_built("build_failed");
                    }
                }
            }
            DbBackend::MySql => {}
        }
        Ok(())
    }

    /// Keeps the index. It may be operator-built, and the previous release runs
    /// with it.
    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use crate::test_support::events::{capture_events_from, CapturedEvent};
    use crate::test_support::PostgresTestDatabase;
    use sea_orm::{Database, DbConn, TransactionTrait};
    use sea_orm_migration::MigratorTrait;
    use std::time::Duration;

    /// The check the foreign key makes for each deleted `event_order` row.
    const KEY_CHECK: &str = "SELECT 1 FROM kv_write \
        WHERE epoch = '\\x1e20' AND epoch_seq = 7 AND space = 'space-a'";

    /// A database as of the migration before this one, of its own: `CREATE
    /// INDEX CONCURRENTLY` waits for every open transaction of its database.
    async fn before_this(test: &str) -> Option<PostgresTestDatabase> {
        let steps = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == Migration.name())
            .unwrap() as u32;
        PostgresTestDatabase::migrated_through(test, Some(steps)).await
    }

    async fn index_state(db: &DbConn) -> IndexState {
        postgres_state(db).await.unwrap().unwrap().index
    }

    /// The relation holding the index name, to tell a kept one from a new one.
    async fn index_oid(db: &DbConn) -> i64 {
        scalar(
            db,
            "SELECT 'idx_kv_write_epoch_seq'::regclass::oid::int8 AS n",
        )
        .await
    }

    async fn scalar(db: &DbConn, sql: &str) -> i64 {
        db.query_one(Statement::from_string(DbBackend::Postgres, sql.to_string()))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "n")
            .unwrap()
    }

    async fn recorded(db: &DbConn) -> i64 {
        let name = Migration.name().to_string();
        scalar(
            db,
            &format!("SELECT COUNT(*) AS n FROM seaql_migrations WHERE version = '{name}'"),
        )
        .await
    }

    /// Rows of one space. Foreign keys are off for the table: the rows they
    /// point at are not what is tested.
    async fn insert_writes(db: &DbConn, rows: u32) {
        db.execute_unprepared("ALTER TABLE kv_write DISABLE TRIGGER ALL")
            .await
            .unwrap();
        db.execute_unprepared(&format!(
            "INSERT INTO kv_write (space, key, invocation, seq, epoch, epoch_seq, value, metadata) \
             SELECT 'space-a', 'k/' || n, decode(md5('i' || n), 'hex'), n, \
                    decode(md5('e' || n), 'hex'), 0, decode(md5('v' || n), 'hex'), '{{}}' \
             FROM generate_series(1, {rows}) AS n"
        ))
        .await
        .unwrap();
    }

    /// The production entry point, giving up after `seconds`. Returns the
    /// `reason` events it logged.
    async fn boot(db: &DbConn, seconds: u64) -> Vec<CapturedEvent> {
        let run = async {
            tokio::time::timeout(
                Duration::from_secs(seconds),
                crate::db::migrate(&db.clone().into()),
            )
            .await
            .expect("boot waited behind another session")
            .unwrap()
        };
        capture_events_from(tracing::Level::INFO, "kv_write_epoch_index_", run)
            .await
            .1
    }

    fn assert_reason(events: &[CapturedEvent], reason: &str) {
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(events[0].fields.contains(reason), "{events:?}");
    }

    async fn open_writer(db: &DbConn) -> sea_orm::DatabaseTransaction {
        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE kv_write IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        writer
    }

    #[tokio::test]
    async fn sqlite_kv_write_epoch_index_serves_the_key_check() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        Migration.up(&SchemaManager::new(&db)).await.unwrap();
        let plan = db
            .query_one(Statement::from_string(
                DbBackend::Sqlite,
                "EXPLAIN QUERY PLAN SELECT 1 FROM kv_write \
                 WHERE epoch = x'1e20' AND epoch_seq = 7 AND space = 'space-a'"
                    .to_string(),
            ))
            .await
            .unwrap()
            .unwrap();
        let detail: String = plan.try_get("", "detail").unwrap();
        assert!(detail.contains(INDEX), "{detail}");
    }

    #[test]
    fn kv_write_epoch_index_statement_is_documented() {
        let docs = include_str!("../../../docs/releasing.md");
        let online = CREATE_SQL.replace("CREATE INDEX", "CREATE INDEX CONCURRENTLY");
        #[cfg(feature = "postgres")]
        assert_eq!(online, CREATE_CONCURRENTLY_SQL);
        assert!(docs.contains(&format!("{online};")));
    }

    /// Empty table: created in the migration transaction, whose `lock_timeout`
    /// is unchanged. A second boot keeps the index.
    #[tokio::test]
    async fn postgres_kv_write_epoch_index_is_created_on_an_empty_table() {
        let Some(fixture) = before_this("kv_write_epoch_index_empty").await else {
            return;
        };
        let db = &fixture.conn;
        assert_eq!(index_state(db).await, IndexState::Missing);
        let transaction = db.begin().await.unwrap();
        transaction
            .execute_unprepared("SET LOCAL lock_timeout = '30s'")
            .await
            .unwrap();
        Migration
            .up(&SchemaManager::new(&transaction))
            .await
            .unwrap();
        let timeout: String = transaction
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_setting('lock_timeout') AS value".to_string(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "value")
            .unwrap();
        assert_eq!(timeout, "30s");
        transaction.commit().await.unwrap();
        assert_eq!(index_state(db).await, IndexState::Valid);
        let oid = index_oid(db).await;
        assert!(boot(db, 20).await.is_empty());
        assert_eq!(index_oid(db).await, oid);
        assert_eq!(recorded(db).await, 1);
    }

    /// Table with rows: `up` alone leaves it alone, a boot builds the index
    /// online, and the key check then uses it instead of reading the space.
    #[tokio::test]
    async fn postgres_kv_write_epoch_index_is_built_online_and_serves_the_key_check() {
        let Some(fixture) = before_this("kv_write_epoch_index_online").await else {
            return;
        };
        let db = &fixture.conn;
        insert_writes(db, 5000).await;
        db.execute_unprepared("ANALYZE kv_write").await.unwrap();
        Migration.up(&SchemaManager::new(db)).await.unwrap();
        assert_eq!(index_state(db).await, IndexState::Missing);

        assert!(boot(db, 20).await.is_empty());
        assert_eq!(index_state(db).await, IndexState::Valid);
        assert_eq!(recorded(db).await, 1);
        let plan = db
            .query_all(Statement::from_string(
                DbBackend::Postgres,
                format!("EXPLAIN {KEY_CHECK}"),
            ))
            .await
            .unwrap()
            .iter()
            .map(|row| row.try_get::<String>("", "QUERY PLAN").unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(plan.contains(INDEX), "{plan}");
    }

    /// An open write transaction holds the online build up: the build gives up,
    /// the node boots, and the next boot builds the index although the
    /// migration is already recorded.
    #[tokio::test]
    async fn postgres_kv_write_epoch_index_build_gives_up_and_the_next_boot_retries() {
        let Some(fixture) = before_this("kv_write_epoch_index_gives_up").await else {
            return;
        };
        let db = &fixture.conn;
        insert_writes(db, 10).await;
        let writer = open_writer(db).await;
        let migrator = fixture.connect(2).await;
        assert_reason(&boot(&migrator, 20).await, "build_failed");
        writer.rollback().await.unwrap();
        assert_ne!(index_state(db).await, IndexState::Valid);
        assert_eq!(recorded(db).await, 1);

        assert!(boot(&migrator, 20).await.is_empty());
        assert_eq!(index_state(db).await, IndexState::Valid);
    }

    /// What an interrupted build leaves behind is dropped and built again.
    #[tokio::test]
    async fn postgres_kv_write_epoch_index_invalid_is_rebuilt() {
        let Some(fixture) = before_this("kv_write_epoch_index_invalid").await else {
            return;
        };
        let db = &fixture.conn;
        insert_writes(db, 10).await;
        db.execute_unprepared(CREATE_SQL).await.unwrap();
        // Needs a superuser, as the CI and local test roles are.
        db.execute_unprepared(
            "UPDATE pg_index SET indisvalid = false \
             WHERE indexrelid = 'idx_kv_write_epoch_seq'::regclass",
        )
        .await
        .unwrap();
        let oid = index_oid(db).await;
        assert_eq!(index_state(db).await, IndexState::Invalid);
        assert!(boot(db, 20).await.is_empty());
        assert_eq!(index_state(db).await, IndexState::Valid);
        assert_ne!(index_oid(db).await, oid);
    }

    /// A build another session is running is neither waited for nor dropped.
    #[tokio::test]
    async fn postgres_kv_write_epoch_index_running_build_is_left_alone() {
        let Some(fixture) = before_this("kv_write_epoch_index_running").await else {
            return;
        };
        let db = &fixture.conn;
        insert_writes(db, 10).await;
        let writer = open_writer(db).await;
        let builder = fixture.connect(1).await;
        let build = tokio::spawn(async move {
            builder
                .execute_unprepared(&CREATE_SQL.replace("INDEX IF", "INDEX CONCURRENTLY IF"))
                .await
                .map(drop)
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while index_state(db).await == IndexState::Missing {
            assert!(tokio::time::Instant::now() < deadline, "never started");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let oid = index_oid(db).await;
        let migrator = fixture.connect(2).await;
        assert_reason(&boot(&migrator, 10).await, "build_in_progress");
        writer.rollback().await.unwrap();
        build.await.unwrap().unwrap();
        assert_eq!(index_state(db).await, IndexState::Valid);
        assert_eq!(index_oid(db).await, oid);
    }

    /// Another definition under the name is reported and kept.
    #[tokio::test]
    async fn postgres_kv_write_epoch_index_wrong_shape_is_left_alone() {
        let Some(fixture) = before_this("kv_write_epoch_index_shape").await else {
            return;
        };
        let db = &fixture.conn;
        insert_writes(db, 10).await;
        for definition in [
            "(epoch)",
            "(epoch_seq, epoch)",
            "(epoch, epoch_seq, space)",
            "(epoch DESC, epoch_seq)",
            "(epoch, epoch_seq) WHERE seq > 0",
            "(epoch) INCLUDE (epoch_seq)",
        ] {
            db.execute_unprepared(&format!("DROP INDEX IF EXISTS {INDEX}"))
                .await
                .unwrap();
            db.execute_unprepared(&format!("CREATE INDEX {INDEX} ON kv_write {definition}"))
                .await
                .unwrap();
            let oid = index_oid(db).await;
            assert_reason(&boot(db, 20).await, "wrong_shape");
            assert_eq!(index_oid(db).await, oid, "{definition}");
        }
    }

    /// A role that may not create the index still boots.
    #[tokio::test]
    async fn postgres_kv_write_epoch_index_refused_build_boots() {
        let Some(fixture) = before_this("kv_write_epoch_index_refused").await else {
            return;
        };
        let db = &fixture.conn;
        insert_writes(db, 10).await;
        // An event trigger refuses the statement as a missing privilege would.
        db.execute_unprepared(
            "CREATE FUNCTION refuse() RETURNS event_trigger LANGUAGE plpgsql AS \
             $$ BEGIN IF current_query() LIKE '%idx_kv_write_epoch_seq%' THEN \
                RAISE EXCEPTION 'refused' USING ERRCODE = '42501'; END IF; END $$; \
             CREATE EVENT TRIGGER refuse ON ddl_command_start \
             WHEN TAG IN ('CREATE INDEX') EXECUTE FUNCTION refuse()",
        )
        .await
        .unwrap();
        assert_reason(&boot(db, 20).await, "build_failed");
        assert_eq!(index_state(db).await, IndexState::Missing);
        assert_eq!(recorded(db).await, 1);
    }

    /// After the migration's record is removed so the previous release starts,
    /// the next deploy records it again and keeps the index.
    #[tokio::test]
    async fn postgres_kv_write_epoch_seq_index_up_reregisters_after_deregistration() {
        let Some(fixture) = before_this("kv_write_epoch_index_reregisters").await else {
            return;
        };
        let db = &fixture.conn;
        assert!(boot(db, 20).await.is_empty());
        insert_writes(db, 10).await;
        let oid = index_oid(db).await;
        db.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "DELETE FROM seaql_migrations WHERE version = $1",
            [Migration.name().into()],
        ))
        .await
        .unwrap();
        assert_eq!(recorded(db).await, 0);
        assert!(boot(db, 20).await.is_empty());
        assert_eq!(recorded(db).await, 1);
        assert_eq!(index_oid(db).await, oid);
    }
}
