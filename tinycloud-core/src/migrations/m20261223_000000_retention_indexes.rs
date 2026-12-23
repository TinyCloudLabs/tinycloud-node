//! Three indexes for the retention sweep's reads:
//!
//! - `idx_delegation_expiry_id`: expired delegations in `(expiry, id)` order;
//! - `idx_revocation_revoked_at`: revocations past the grace period;
//! - `idx_kv_delete_deleted_invocation`: whether a KV delete names an
//!   invocation as the one it deleted.
//!
//! **The indexes are performance-only.** The node boots and serves without
//! them, so this migration never builds one on a table with rows and never
//! fails boot because one is missing or broken. It is the same contract as
//! `m20261026_000000_kv_write_space_value_index`. On PostgreSQL, `up` reads
//! `pg_index` for each index's exact name and:
//!
//! 1. valid, ready and live, with the right shape: does nothing;
//! 2. missing and the table empty (a fresh or test database): creates it,
//!    which is instant on an empty table;
//! 3. missing and the table not empty: does **not** create it (a plain
//!    `CREATE INDEX` blocks every write to the table until the boot
//!    transaction ends) and logs `retention_index_missing`;
//! 4. right shape but invalid, not ready or not live (a failed or running
//!    `CREATE INDEX CONCURRENTLY`): logs `retention_index_invalid`;
//! 5. this name with another shape: logs `retention_index_wrong_shape`.
//!
//! In every case the migration is recorded as applied. An index an operator
//! builds later, with the statements in `docs/releasing.md`, is used by the
//! planner as soon as it is valid. The log text is constant.
//!
//! SQLite and MySQL: nothing to do.

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

/// A plain ascending btree index with default operator classes.
struct RetentionIndex {
    name: &'static str,
    table: &'static str,
    /// Key columns, comma-separated without spaces.
    columns: &'static str,
    /// Partial-index predicate, as `pg_get_expr` prints it.
    predicate: Option<&'static str>,
}

const INDEXES: [RetentionIndex; 3] = [
    RetentionIndex {
        name: "idx_kv_delete_deleted_invocation",
        table: "kv_delete",
        columns: "deleted_invocation_id",
        predicate: None,
    },
    RetentionIndex {
        name: "idx_delegation_expiry_id",
        table: "delegation",
        columns: "expiry,id",
        predicate: Some("(expiry IS NOT NULL)"),
    },
    RetentionIndex {
        name: "idx_revocation_revoked_at",
        table: "revocation",
        columns: "revoked_at",
        predicate: Some("(revoked_at IS NOT NULL)"),
    },
];

/// Longest the build on an empty table waits for a lock. Later writers queue
/// behind a waiting `CREATE INDEX`, so this is kept short, and a timeout skips
/// the index instead of failing boot.
const CREATE_LOCK_TIMEOUT: &str = "2s";

const EVENT_MISSING: &str = "retention_index_missing";
const EVENT_INVALID: &str = "retention_index_invalid";
const EVENT_WRONG_SHAPE: &str = "retention_index_wrong_shape";

const MISSING_MESSAGE: &str = "a retention index is missing; the node keeps serving and retention \
sweeps read more rows until an operator builds it with CREATE INDEX CONCURRENTLY \
(docs/releasing.md, section Retention indexes)";
const INVALID_MESSAGE: &str = "a retention index is invalid or still being built; the node keeps \
serving and retention sweeps read more rows. If no CREATE INDEX CONCURRENTLY is running, drop it \
and build it again (docs/releasing.md, section Retention indexes)";
const WRONG_SHAPE_MESSAGE: &str = "a retention index exists with the wrong definition; the node \
keeps serving and retention sweeps read more rows. Drop it and build it again \
(docs/releasing.md, section Retention indexes)";

/// Why an index was not built: constant values only.
const REASON_TABLE_NOT_EMPTY: &str = "table_not_empty";
const REASON_BUILD_FAILED: &str = "build_failed";

impl RetentionIndex {
    /// `<name> ON <table> (<columns>) [WHERE <predicate>]`.
    fn definition(&self) -> String {
        let columns = self.columns.replace(',', ", ");
        let predicate = self
            .predicate
            .map(|predicate| format!(" WHERE {predicate}"))
            .unwrap_or_default();
        format!("{} ON {} ({columns}){predicate}", self.name, self.table)
    }

    /// The DDL `up` runs when the index is absent and its table is empty.
    fn create_sql(&self) -> String {
        format!("CREATE INDEX IF NOT EXISTS {}", self.definition())
    }
}

/// What the current schema holds under an index's name.
#[derive(Debug, PartialEq, Eq)]
enum IndexState {
    /// No relation has that name.
    Missing,
    /// A valid, ready and live index of the right shape.
    Valid,
    /// The right shape, but not valid, ready and live.
    Invalid,
    /// Anything else with that name.
    WrongShape,
}

/// Classify `index` on PostgreSQL. The right shape is a btree on its table
/// over exactly its columns, ascending, with default operator classes, each
/// column in its own collation, no expressions or included columns, and
/// exactly its predicate.
async fn postgres_index_state(
    manager: &SchemaManager<'_>,
    index: &RetentionIndex,
) -> Result<IndexState, DbErr> {
    let row = manager
        .get_connection()
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT COALESCE(i.indisvalid AND i.indisready AND i.indislive, false) AS usable,
                    COALESCE(
                        c.relkind = 'i'
                        AND i.indrelid = $2::regclass
                        AND am.amname = 'btree'
                        AND i.indexprs IS NULL
                        AND i.indnatts = i.indnkeyatts
                        AND pg_get_expr(i.indpred, i.indrelid) IS NOT DISTINCT FROM $4
                        AND array_to_string(ARRAY(
                            SELECT a.attname::text
                            FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                            LEFT JOIN pg_attribute a
                              ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                            ORDER BY k.ord), ',') = $3
                        AND 0 = ALL (i.indoption::int2[])
                        AND (SELECT bool_and(oc.opcdefault)
                             FROM unnest(i.indclass::oid[]) AS k(opclass)
                             JOIN pg_opclass oc ON oc.oid = k.opclass)
                        AND (SELECT bool_and(k.coll = a.attcollation)
                             FROM unnest(i.indcollation::oid[]) WITH ORDINALITY AS k(coll, ord)
                             JOIN unnest(i.indkey::int2[]) WITH ORDINALITY AS kk(attnum, ord)
                               ON kk.ord = k.ord
                             JOIN pg_attribute a
                               ON a.attrelid = i.indrelid AND a.attnum = kk.attnum),
                        false) AS shaped
             FROM pg_class c
             LEFT JOIN pg_index i ON i.indexrelid = c.oid
             LEFT JOIN pg_am am ON am.oid = c.relam
             WHERE c.relname = $1
               AND c.relnamespace = (SELECT relnamespace FROM pg_class WHERE oid = $2::regclass)",
            [
                index.name.into(),
                index.table.into(),
                index.columns.into(),
                index.predicate.into(),
            ],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(IndexState::Missing);
    };
    let shaped: bool = row.try_get("", "shaped")?;
    let usable: bool = row.try_get("", "usable")?;
    Ok(match (shaped, usable) {
        (true, true) => IndexState::Valid,
        (true, false) => IndexState::Invalid,
        (false, _) => IndexState::WrongShape,
    })
}

/// Whether `table` has any row. An `EXISTS` probe stops at the first row and
/// takes only an ACCESS SHARE lock, which no writer conflicts with.
async fn table_is_empty(manager: &SchemaManager<'_>, table: &str) -> Result<bool, DbErr> {
    let row = manager
        .get_connection()
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            format!("SELECT EXISTS (SELECT 1 FROM {table}) AS present"),
        ))
        .await?
        .ok_or_else(|| DbErr::Migration("table probe returned no row".to_string()))?;
    Ok(!row.try_get::<bool>("", "present")?)
}

/// Build `index` on its empty table. The build runs in a savepoint with a
/// short `lock_timeout`, so a writer that appears between the probe and the
/// build, or a role that may not create indexes on the table, leaves the
/// transaction usable: `Ok(false)` means "skipped", never a failed boot.
async fn try_create_on_empty_table(
    manager: &SchemaManager<'_>,
    index: &RetentionIndex,
) -> Result<bool, DbErr> {
    const SAVEPOINT: &str = "retention_index";
    let conn = manager.get_connection();
    let outer_timeout: String = conn
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT current_setting('lock_timeout') AS value".to_string(),
        ))
        .await?
        .ok_or_else(|| DbErr::Migration("lock_timeout probe returned no row".to_string()))?
        .try_get("", "value")?;
    conn.execute_unprepared(&format!("SAVEPOINT {SAVEPOINT}"))
        .await?;
    let built = async {
        conn.execute_unprepared(&format!("SET LOCAL lock_timeout = '{CREATE_LOCK_TIMEOUT}'"))
            .await?;
        conn.execute_unprepared(&index.create_sql()).await
    }
    .await;
    if built.is_err() {
        conn.execute_unprepared(&format!("ROLLBACK TO SAVEPOINT {SAVEPOINT}"))
            .await?;
    }
    conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
        .await?;
    if built.is_ok() {
        // `SET LOCAL` outlives the released savepoint: give the migration
        // transaction its own timeout back.
        conn.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT set_config('lock_timeout', $1, true)",
            [outer_timeout.into()],
        ))
        .await?;
    }
    Ok(built.is_ok())
}

fn log_missing(index: &RetentionIndex, reason: &'static str) {
    tracing::info!(
        event = EVENT_MISSING,
        index = index.name,
        reason,
        "{MISSING_MESSAGE}"
    );
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::Postgres {
            return Ok(());
        }
        for index in &INDEXES {
            match postgres_index_state(manager, index).await? {
                IndexState::Valid => {}
                IndexState::Invalid => {
                    tracing::info!(
                        event = EVENT_INVALID,
                        index = index.name,
                        "{INVALID_MESSAGE}"
                    );
                }
                IndexState::WrongShape => {
                    tracing::info!(
                        event = EVENT_WRONG_SHAPE,
                        index = index.name,
                        "{WRONG_SHAPE_MESSAGE}"
                    );
                }
                IndexState::Missing => {
                    if !table_is_empty(manager, index.table).await? {
                        log_missing(index, REASON_TABLE_NOT_EMPTY);
                    } else if !try_create_on_empty_table(manager, index).await? {
                        log_missing(index, REASON_BUILD_FAILED);
                    }
                }
            }
        }
        Ok(())
    }

    /// Keeps the indexes. They may be operator-built, and the previous release
    /// benefits from them too.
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
    use sea_orm::{ConnectionTrait, Database, DbBackend, DbConn, Statement, TransactionTrait};
    use sea_orm_migration::MigratorTrait;
    use std::time::Duration;

    /// The statements in `docs/releasing.md`, which are the ones an operator
    /// runs, in autocommit, before the deploy that carries this migration.
    const OPERATOR_STATEMENTS: [&str; 3] = [
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_delete_deleted_invocation \
         ON kv_delete (deleted_invocation_id)",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_delegation_expiry_id \
         ON delegation (expiry, id) WHERE expiry IS NOT NULL",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_revocation_revoked_at \
         ON revocation (revoked_at) WHERE revoked_at IS NOT NULL",
    ];

    /// A value the logs must never show.
    const CANARY: &str = "secret-canary";

    /// A database as of the previous release, in a database of its own: some
    /// tests here run `CREATE INDEX CONCURRENTLY`, which waits for every open
    /// transaction of its database (`PostgresTestDatabase`).
    async fn before_this(test: &str) -> Option<PostgresTestDatabase> {
        let steps = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == Migration.name())
            .unwrap() as u32;
        PostgresTestDatabase::migrated_through(test, Some(steps)).await
    }

    /// `(oid, indisvalid)` of the index `name`, or `None` if absent.
    async fn postgres_index(db: &DbConn, name: &str) -> Option<(i64, bool)> {
        let row = db
            .query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT c.oid::int8 AS oid, i.indisvalid AS valid
                 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = $1",
                [name.into()],
            ))
            .await
            .unwrap()?;
        Some((
            row.try_get("", "oid").unwrap(),
            row.try_get("", "valid").unwrap(),
        ))
    }

    async fn all_indexes(db: &DbConn) -> Vec<Option<(i64, bool)>> {
        let mut found = Vec::new();
        for index in &INDEXES {
            found.push(postgres_index(db, index.name).await);
        }
        found
    }

    /// The production entry point (one outer transaction), giving up after
    /// `seconds`.
    async fn boot(db: &DbConn, seconds: u64) {
        tokio::time::timeout(
            Duration::from_secs(seconds),
            crate::db::migrate(&db.clone().into()),
        )
        .await
        .expect("boot waited behind an open transaction")
        .unwrap();
    }

    /// `up` alone, in a transaction under the boot's 30 s `lock_timeout`.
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

    async fn events_of<F: std::future::Future>(run: F) -> (F::Output, Vec<CapturedEvent>) {
        capture_events_from(tracing::Level::INFO, "retention_index_", run).await
    }

    async fn recorded(db: &DbConn) -> i64 {
        db.query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT COUNT(*) AS n FROM seaql_migrations WHERE version = $1",
            [Migration.name().into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "n")
        .unwrap()
    }

    /// One row in each of the three tables. Foreign keys are off for them: the
    /// rows they point at are not what is tested.
    async fn insert_rows(db: &DbConn) {
        for index in &INDEXES {
            db.execute_unprepared(&format!("ALTER TABLE {} DISABLE TRIGGER ALL", index.table))
                .await
                .unwrap();
        }
        for insert in [
            format!(
                "INSERT INTO kv_delete (invocation_id, space, key, deleted_invocation_id) \
                 VALUES ('\\x1e20', '{CANARY}', 'k', '\\x1e20')"
            ),
            format!(
                "INSERT INTO delegation (id, delegator, delegatee, expiry, serialization) \
                 VALUES ('\\x1e20', '{CANARY}', 'did:b', now(), '\\x00')"
            ),
            format!(
                "INSERT INTO revocation (id, revoker, revoked, serialization, revoked_at) \
                 VALUES ('\\x1e20', '{CANARY}', '\\x1e20', '\\x00', now())"
            ),
        ] {
            db.execute_unprepared(&insert).await.unwrap();
        }
    }

    /// A transaction mid-write on all three tables. `ROW EXCLUSIVE` conflicts
    /// with the `SHARE` lock a `CREATE INDEX` takes, so a build would queue
    /// behind it.
    async fn open_writer(db: &DbConn) -> sea_orm::DatabaseTransaction {
        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared(
                "LOCK TABLE kv_delete, delegation, revocation IN ROW EXCLUSIVE MODE",
            )
            .await
            .unwrap();
        writer
    }

    /// Exactly one event `name` for each of `indexes`, in order.
    fn assert_events(
        events: &[CapturedEvent],
        name: &str,
        message: &str,
        indexes: &[&RetentionIndex],
        field: &str,
        label: &str,
    ) {
        assert_eq!(events.len(), indexes.len(), "{label}: {events:?}");
        for (event, index) in events.iter().zip(indexes) {
            assert_eq!(event.event, name, "{label}");
            assert_eq!(event.level, tracing::Level::INFO, "{label}");
            assert_eq!(event.message, message, "{label}");
            assert!(event.fields.contains(index.name), "{label}: {event:?}");
            assert!(event.fields.contains(field), "{label}: {event:?}");
            assert!(!event.fields.contains(CANARY), "{label}: {event:?}");
        }
    }

    fn every_index() -> Vec<&'static RetentionIndex> {
        INDEXES.iter().collect()
    }

    #[tokio::test]
    async fn sqlite_migration_is_a_no_op() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        for index in &INDEXES {
            let found = db
                .query_all(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "SELECT name FROM sqlite_master WHERE name = ?",
                    [index.name.into()],
                ))
                .await
                .unwrap();
            assert!(found.is_empty(), "{}", index.name);
        }
    }

    /// The documented statements, the ones `up` runs and the definitions the
    /// check accepts are the same.
    #[test]
    fn documented_statements_match_the_definitions() {
        let docs = include_str!("../../../docs/releasing.md");
        for (index, statement) in INDEXES.iter().zip(OPERATOR_STATEMENTS) {
            assert!(docs.contains(&format!("{statement};")), "{statement}");
            assert_eq!(
                index.create_sql().replace(['(', ')'], ""),
                statement
                    .replace("CONCURRENTLY ", "")
                    .replace(['(', ')'], "")
            );
        }
    }

    /// Missing on empty tables: created, with nothing logged and the boot
    /// transaction's own `lock_timeout` back; a second run changes nothing.
    #[tokio::test]
    async fn postgres_retention_indexes_missing_on_empty_tables_are_created() {
        let Some(fixture) =
            before_this("postgres_retention_indexes_missing_on_empty_tables_are_created").await
        else {
            return;
        };
        let db = &fixture.conn;
        assert_eq!(all_indexes(db).await, [None; 3]);

        let (timeout, events) = events_of(run_up(db)).await;
        assert_eq!(timeout, "30s");
        assert!(events.is_empty(), "{events:?}");
        let created = all_indexes(db).await;
        assert!(
            created
                .iter()
                .all(|index| index.is_some_and(|(_, valid)| valid)),
            "{created:?}"
        );

        let (_, events) = events_of(async {
            run_up(db).await;
            boot(db, 20).await;
        })
        .await;
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(all_indexes(db).await, created);
        assert_eq!(recorded(db).await, 1);
    }

    /// Missing on empty tables while a writer holds them: each build gives up
    /// after `CREATE_LOCK_TIMEOUT` and the node boots.
    #[tokio::test]
    async fn postgres_retention_indexes_failed_build_is_logged_and_boots() {
        let Some(fixture) =
            before_this("postgres_retention_indexes_failed_build_is_logged_and_boots").await
        else {
            return;
        };
        let db = &fixture.conn;
        let writer = open_writer(db).await;
        let migrator = fixture.connect(1).await;

        let (timeout, events) = events_of(async {
            let timeout = run_up(&migrator).await;
            boot(&migrator, 25).await;
            timeout
        })
        .await;
        writer.rollback().await.unwrap();

        assert_eq!(timeout, "30s");
        assert_eq!(all_indexes(db).await, [None; 3]);
        assert_eq!(recorded(db).await, 1);
        let twice = [every_index(), every_index()].concat();
        assert_events(
            &events,
            EVENT_MISSING,
            MISSING_MESSAGE,
            &twice,
            REASON_BUILD_FAILED,
            "build failed",
        );
    }

    /// Missing on tables with rows: nothing is built, an open writer does not
    /// hold up the boot, and the operator's build afterwards is accepted.
    #[tokio::test]
    async fn postgres_retention_indexes_missing_on_tables_with_rows_are_logged() {
        let Some(fixture) =
            before_this("postgres_retention_indexes_missing_on_tables_with_rows_are_logged").await
        else {
            return;
        };
        let db = &fixture.conn;
        insert_rows(db).await;
        let writer = open_writer(db).await;
        let migrator = fixture.connect(1).await;

        let (_, events) = events_of(boot(&migrator, 5)).await;
        writer.rollback().await.unwrap();
        assert_eq!(all_indexes(db).await, [None; 3]);
        assert_eq!(recorded(db).await, 1);
        assert_events(
            &events,
            EVENT_MISSING,
            MISSING_MESSAGE,
            &every_index(),
            REASON_TABLE_NOT_EMPTY,
            "rows",
        );

        for statement in OPERATOR_STATEMENTS {
            db.execute_unprepared(statement).await.unwrap();
        }
        let built = all_indexes(db).await;
        let (_, events) = events_of(async {
            boot(db, 20).await;
            run_up(db).await;
        })
        .await;
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(all_indexes(db).await, built);
    }

    /// Built by an operator before the deploy: kept as they are, nothing
    /// logged, and an open writer does not hold up the boot.
    #[tokio::test]
    async fn postgres_retention_indexes_valid_are_kept_without_a_lock() {
        let Some(fixture) =
            before_this("postgres_retention_indexes_valid_are_kept_without_a_lock").await
        else {
            return;
        };
        let db = &fixture.conn;
        insert_rows(db).await;
        for statement in OPERATOR_STATEMENTS {
            db.execute_unprepared(statement).await.unwrap();
        }
        let built = all_indexes(db).await;
        assert!(
            built
                .iter()
                .all(|index| index.is_some_and(|(_, valid)| valid)),
            "{built:?}"
        );
        let writer = open_writer(db).await;
        let migrator = fixture.connect(1).await;

        let (_, events) = events_of(boot(&migrator, 5)).await;
        writer.rollback().await.unwrap();
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(all_indexes(db).await, built);
        assert_eq!(recorded(db).await, 1);
    }

    /// The right shape but not valid, ready and live: logged, neither dropped
    /// nor rebuilt, on empty tables and on tables with rows, and an open
    /// writer does not hold up the boot.
    #[tokio::test]
    async fn postgres_retention_indexes_invalid_are_logged_and_left() {
        let Some(fixture) =
            before_this("postgres_retention_indexes_invalid_are_logged_and_left").await
        else {
            return;
        };
        let db = &fixture.conn;
        for (flag, populated) in [
            ("indisvalid", false),
            ("indisready", false),
            ("indislive", false),
            ("indisvalid", true),
        ] {
            let label = format!("{flag} populated {populated}");
            if populated {
                insert_rows(db).await;
            }
            for index in &INDEXES {
                db.execute_unprepared(&format!("DROP INDEX IF EXISTS {}", index.name))
                    .await
                    .unwrap();
                db.execute_unprepared(&index.create_sql()).await.unwrap();
                // What a failed CONCURRENTLY build leaves behind. Needs a
                // superuser, as the CI and local test roles are.
                db.execute_unprepared(&format!(
                    "UPDATE pg_index SET {flag} = false WHERE indexrelid = '{}'::regclass",
                    index.name
                ))
                .await
                .unwrap();
            }
            let left = all_indexes(db).await;

            let (_, events) = events_of(run_up(db)).await;

            let expected = every_index();
            assert_events(
                &events,
                EVENT_INVALID,
                INVALID_MESSAGE,
                &expected,
                "",
                &label,
            );
            assert_eq!(all_indexes(db).await, left, "{label}: rebuilt");
        }

        let writer = open_writer(db).await;
        let migrator = fixture.connect(1).await;
        let (_, events) = events_of(boot(&migrator, 5)).await;
        writer.rollback().await.unwrap();
        assert_eq!(events.len(), 3, "{events:?}");
        assert_eq!(recorded(db).await, 1);
    }

    /// After an operator removes this migration's record so the previous release
    /// starts again, the next deploy of this one records it again and leaves
    /// the indexes as they are.
    #[tokio::test]
    async fn postgres_retention_indexes_up_reregisters_after_deregistration() {
        let Some(fixture) =
            before_this("postgres_retention_indexes_up_reregisters_after_deregistration").await
        else {
            return;
        };
        let db = &fixture.conn;
        boot(db, 20).await;
        insert_rows(db).await;
        let built = all_indexes(db).await;
        db.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "DELETE FROM seaql_migrations WHERE version = $1",
            [Migration.name().into()],
        ))
        .await
        .unwrap();
        assert_eq!(recorded(db).await, 0);

        let (_, events) = events_of(boot(db, 20)).await;
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(recorded(db).await, 1);
        assert_eq!(all_indexes(db).await, built);
    }

    /// An operator's `CREATE INDEX CONCURRENTLY` still running, held in its
    /// first wait by an open write: the node boots without waiting for it, and
    /// the build then finishes valid.
    #[tokio::test]
    async fn postgres_retention_indexes_build_in_progress_is_left_alone() {
        for (position, statement) in OPERATOR_STATEMENTS.into_iter().enumerate() {
            let index = &INDEXES[position];
            let Some(fixture) =
                before_this("postgres_retention_indexes_build_in_progress_is_left_alone").await
            else {
                return;
            };
            let db = &fixture.conn;
            insert_rows(db).await;
            for (other, statement) in OPERATOR_STATEMENTS.into_iter().enumerate() {
                if other != position {
                    db.execute_unprepared(statement).await.unwrap();
                }
            }
            let writer = open_writer(db).await;
            let builder = fixture.connect(1).await;
            let build =
                tokio::spawn(async move { builder.execute_unprepared(statement).await.map(drop) });
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while postgres_index(db, index.name).await.is_none() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "build never started"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(!postgres_index(db, index.name).await.unwrap().1);
            let migrator = fixture.connect(1).await;

            let (_, events) = events_of(boot(&migrator, 5)).await;
            writer.rollback().await.unwrap();
            build.await.unwrap().unwrap();

            assert_events(
                &events,
                EVENT_INVALID,
                INVALID_MESSAGE,
                &[index],
                "",
                index.name,
            );
            assert_eq!(recorded(db).await, 1);
            assert!(postgres_index(db, index.name).await.unwrap().1);
        }
    }

    /// Another definition, another table or another kind of relation under one
    /// of the names: logged and left alone, on empty tables and on tables with
    /// rows, and an open writer does not hold up the boot.
    #[tokio::test]
    async fn postgres_retention_indexes_wrong_shape_is_logged_and_left() {
        let Some(fixture) =
            before_this("postgres_retention_indexes_wrong_shape_is_logged_and_left").await
        else {
            return;
        };
        let db = &fixture.conn;
        let [kv_delete, delegation, revocation] = &INDEXES;
        let expiry = "WHERE expiry IS NOT NULL";
        let cases: Vec<(&RetentionIndex, String)> = [
            (kv_delete, "ON kv_delete (invocation_id)".to_string()),
            (
                kv_delete,
                "ON kv_delete (deleted_invocation_id, space)".to_string(),
            ),
            (
                kv_delete,
                "ON kv_delete (deleted_invocation_id) WHERE deleted_invocation_id IS NOT NULL"
                    .to_string(),
            ),
            (
                kv_delete,
                "ON kv_delete USING hash (deleted_invocation_id)".to_string(),
            ),
            (delegation, "ON delegation (expiry, id)".to_string()),
            (delegation, format!("ON delegation (id, expiry) {expiry}")),
            (delegation, format!("ON delegation (expiry) {expiry}")),
            (
                delegation,
                format!("ON delegation (expiry DESC, id) {expiry}"),
            ),
            (
                delegation,
                format!("ON delegation (expiry, (id || ''::bytea)) {expiry}"),
            ),
            (
                delegation,
                format!("ON delegation (expiry) INCLUDE (id) {expiry}"),
            ),
            (
                delegation,
                "ON delegation (expiry, id) WHERE expiry IS NULL".to_string(),
            ),
            (revocation, "ON revocation (revoked_at)".to_string()),
            (
                revocation,
                "ON revocation (revoked) WHERE revoked_at IS NOT NULL".to_string(),
            ),
            (
                revocation,
                "ON other_revocation (revoked_at) WHERE revoked_at IS NOT NULL".to_string(),
            ),
        ]
        .into_iter()
        .map(|(index, definition)| {
            let statement = format!("CREATE INDEX {} {definition}", index.name);
            (index, statement)
        })
        .chain([(
            delegation,
            format!("CREATE TABLE {} (id int)", delegation.name),
        )])
        .collect();
        db.execute_unprepared("CREATE TABLE other_revocation (revoked_at timestamptz)")
            .await
            .unwrap();
        let relation = |name: &'static str| async move {
            db.query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT oid::int8 AS oid, relkind::text AS kind FROM pg_class WHERE relname = $1",
                [name.into()],
            ))
            .await
            .unwrap()
            .map(|row| {
                (
                    row.try_get::<i64>("", "oid").unwrap(),
                    row.try_get::<String>("", "kind").unwrap(),
                )
            })
        };
        run_up(db).await;
        for populated in [false, true] {
            if populated {
                insert_rows(db).await;
            }
            for (index, setup) in &cases {
                db.execute_unprepared(&format!("DROP INDEX {}", index.name))
                    .await
                    .unwrap();
                db.execute_unprepared(setup).await.unwrap();
                let left = relation(index.name).await;

                let (_, events) = events_of(run_up(db)).await;

                assert_events(
                    &events,
                    EVENT_WRONG_SHAPE,
                    WRONG_SHAPE_MESSAGE,
                    &[index],
                    "",
                    setup,
                );
                assert_eq!(relation(index.name).await, left, "{setup}");
                let kind = if left.unwrap().1 == "i" {
                    "INDEX"
                } else {
                    "TABLE"
                };
                db.execute_unprepared(&format!("DROP {kind} {}", index.name))
                    .await
                    .unwrap();
                db.execute_unprepared(&index.create_sql()).await.unwrap();
            }
        }

        // Through the real boot, recorded as applied.
        let (index, setup) = &cases[4];
        db.execute_unprepared(&format!("DROP INDEX {}", index.name))
            .await
            .unwrap();
        db.execute_unprepared(setup).await.unwrap();
        let writer = open_writer(db).await;
        let migrator = fixture.connect(1).await;
        let (_, events) = events_of(boot(&migrator, 5)).await;
        writer.rollback().await.unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(recorded(db).await, 1);
    }
}
