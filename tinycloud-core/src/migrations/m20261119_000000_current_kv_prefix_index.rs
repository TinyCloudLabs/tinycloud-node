//! TC-737: optional byte-ordered `(space, key)` seeks for quiet-prefix sync.
//! PostgreSQL boots without this performance index on a populated table. An
//! empty-table build has the same bounded savepoint policy as TC-1274; operators
//! build populated tables concurrently, outside boot (docs/releasing.md).

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const INDEX: &str = "idx_current_kv_space_key_c";
const CREATE_INDEX_SQL: &str =
    "CREATE INDEX IF NOT EXISTS idx_current_kv_space_key_c ON current_kv (space, key COLLATE \"C\")";
const EVENT_MISSING: &str = "current_kv_prefix_index_missing";
const EVENT_INVALID: &str = "current_kv_prefix_index_invalid";
const EVENT_WRONG_SHAPE: &str = "current_kv_prefix_index_wrong_shape";
const MISSING_MESSAGE: &str = "idx_current_kv_space_key_c is missing; the node keeps serving and \
quiet-prefix KV sync polls are slower until an operator builds it with CREATE INDEX CONCURRENTLY \
(docs/releasing.md, TC-737)";
const INVALID_MESSAGE: &str = "idx_current_kv_space_key_c is invalid or still being built; the node \
keeps serving and quiet-prefix KV sync polls are slower. If no CREATE INDEX CONCURRENTLY is running, \
run DROP INDEX CONCURRENTLY idx_current_kv_space_key_c; then rebuild it as in docs/releasing.md, TC-737";
const WRONG_SHAPE_MESSAGE: &str =
    "idx_current_kv_space_key_c exists with the wrong definition; the \
node keeps serving and quiet-prefix KV sync polls are slower. Run DROP INDEX CONCURRENTLY \
idx_current_kv_space_key_c; then rebuild it as in docs/releasing.md, TC-737";

#[derive(Debug, PartialEq, Eq)]
enum IndexState {
    Missing,
    Valid,
    Invalid,
    WrongShape,
}

async fn postgres_index_state(manager: &SchemaManager<'_>) -> Result<IndexState, DbErr> {
    let row = manager
        .get_connection()
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT c.relkind::text AS kind,
                    COALESCE(i.indrelid = 'current_kv'::regclass, false) AS on_table,
                    COALESCE(i.indisvalid AND i.indisready AND i.indislive, false) AS usable,
                    am.amname::text AS method,
                    i.indpred IS NULL AND i.indexprs IS NULL
                        AND i.indnatts = i.indnkeyatts AS plain,
                    array_to_string(ARRAY(
                        SELECT a.attname::text
                        FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                        LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                        ORDER BY k.ord), ',') AS columns,
                    (SELECT n.nspname::text || '.' || co.collname::text
                     FROM unnest(i.indcollation::oid[]) WITH ORDINALITY AS k(coll, ord)
                     JOIN pg_collation co ON co.oid = k.coll
                     JOIN pg_namespace n ON n.oid = co.collnamespace
                     WHERE k.ord = 2) AS key_collation,
                    COALESCE((SELECT bool_and(oc.opcdefault)
                              FROM unnest(i.indclass::oid[]) AS k(opclass)
                              JOIN pg_opclass oc ON oc.oid = k.opclass), false) AS default_opclasses,
                    array_to_string(i.indoption::int2[], ',') AS options,
                    COALESCE((SELECT bool_and(k.coll = a.attcollation)
                              FROM unnest(i.indcollation::oid[]) WITH ORDINALITY AS k(coll, ord)
                              JOIN unnest(i.indkey::int2[]) WITH ORDINALITY AS kk(attnum, ord)
                                ON kk.ord = k.ord
                              JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = kk.attnum
                              WHERE k.ord = 1), false) AS lead_collation_matches_column
             FROM pg_class c
             LEFT JOIN pg_index i ON i.indexrelid = c.oid
             LEFT JOIN pg_am am ON am.oid = c.relam
             WHERE c.relname = $1
               AND c.relnamespace = (SELECT relnamespace FROM pg_class
                                     WHERE oid = 'current_kv'::regclass)",
            [INDEX.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(IndexState::Missing);
    };
    let kind: String = row.try_get("", "kind")?;
    let on_table: bool = row.try_get("", "on_table")?;
    let usable: bool = row.try_get("", "usable")?;
    let method: Option<String> = row.try_get("", "method")?;
    let plain: Option<bool> = row.try_get("", "plain")?;
    let columns: Option<String> = row.try_get("", "columns")?;
    let key_collation: Option<String> = row.try_get("", "key_collation")?;
    let default_opclasses: bool = row.try_get("", "default_opclasses")?;
    let options: Option<String> = row.try_get("", "options")?;
    let lead_collation_matches_column: bool = row.try_get("", "lead_collation_matches_column")?;
    let shaped = kind == "i"
        && on_table
        && method.as_deref() == Some("btree")
        && plain == Some(true)
        && columns.as_deref() == Some("space,key")
        && key_collation.as_deref() == Some("pg_catalog.C")
        && default_opclasses
        && options.as_deref() == Some("0,0")
        && lead_collation_matches_column;
    Ok(match (shaped, usable) {
        (true, true) => IndexState::Valid,
        (true, false) => IndexState::Invalid,
        (false, _) => IndexState::WrongShape,
    })
}

async fn current_kv_is_empty(manager: &SchemaManager<'_>) -> Result<bool, DbErr> {
    let row = manager
        .get_connection()
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT EXISTS (SELECT 1 FROM current_kv) AS present",
        ))
        .await?
        .ok_or_else(|| DbErr::Migration("current_kv probe returned no row".into()))?;
    Ok(!row.try_get::<bool>("", "present")?)
}

/// A racing writer or failed build must not abort the boot transaction.
async fn try_create_on_empty_table(manager: &SchemaManager<'_>) -> Result<bool, DbErr> {
    let conn = manager.get_connection();
    let outer_timeout: String = conn
        .query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT current_setting('lock_timeout') AS value",
        ))
        .await?
        .ok_or_else(|| DbErr::Migration("lock_timeout probe returned no row".into()))?
        .try_get("", "value")?;
    conn.execute_unprepared("SAVEPOINT current_kv_prefix_index")
        .await?;
    let built = async {
        conn.execute_unprepared("SET LOCAL lock_timeout = '2s'")
            .await?;
        conn.execute_unprepared(CREATE_INDEX_SQL).await
    }
    .await;
    if built.is_err() {
        conn.execute_unprepared("ROLLBACK TO SAVEPOINT current_kv_prefix_index")
            .await?;
    }
    conn.execute_unprepared("RELEASE SAVEPOINT current_kv_prefix_index")
        .await?;
    if built.is_ok() {
        conn.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT set_config('lock_timeout', $1, true)",
            [outer_timeout.into()],
        ))
        .await?;
    }
    Ok(built.is_ok())
}

fn warn_missing(reason: &'static str) {
    tracing::warn!(
        event = EVENT_MISSING,
        index = INDEX,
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
        match postgres_index_state(manager).await? {
            IndexState::Valid => {}
            IndexState::Invalid => {
                tracing::warn!(event = EVENT_INVALID, index = INDEX, "{INVALID_MESSAGE}");
            }
            IndexState::WrongShape => {
                tracing::error!(
                    event = EVENT_WRONG_SHAPE,
                    index = INDEX,
                    "{WRONG_SHAPE_MESSAGE}"
                );
            }
            IndexState::Missing => {
                if !current_kv_is_empty(manager).await? {
                    warn_missing("table_not_empty");
                } else if !try_create_on_empty_table(manager).await? {
                    warn_missing("build_failed");
                }
            }
        }
        Ok(())
    }

    /// Like TC-1274, keep an operator-built index on rollback.
    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use crate::test_support::events::capture_events;
    use crate::test_support::PostgresTestDatabase;
    use sea_orm::{DbConn, TransactionTrait};
    use sea_orm_migration::MigratorTrait;
    use std::time::Duration;

    const OPERATOR_CREATE_SQL: &str = "CREATE INDEX CONCURRENTLY IF NOT EXISTS \
idx_current_kv_space_key_c ON current_kv (space, key COLLATE \"C\")";

    async fn before_this(test: &str) -> Option<PostgresTestDatabase> {
        let steps = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == Migration.name())
            .unwrap() as u32;
        PostgresTestDatabase::migrated_through(test, Some(steps)).await
    }

    async fn boot(db: &DbConn) -> Result<(), DbErr> {
        crate::db::migrate(&db.clone().into()).await
    }

    async fn recorded(db: &DbConn) -> i64 {
        db.query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT count(*) AS n FROM seaql_migrations WHERE version = $1",
            [Migration.name().into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "n")
        .unwrap()
    }

    async fn index_oid(db: &DbConn) -> Option<i64> {
        db.query_one(Statement::from_string(
            DbBackend::Postgres,
            "SELECT indexrelid::int8 AS oid FROM pg_index \
             WHERE indexrelid = to_regclass('idx_current_kv_space_key_c')",
        ))
        .await
        .unwrap()
        .map(|row| row.try_get("", "oid").unwrap())
    }

    #[tokio::test]
    async fn postgres_empty_table_build_wait_is_bounded_and_boots() {
        let Some(fixture) =
            before_this("postgres_empty_table_build_wait_is_bounded_and_boots").await
        else {
            return;
        };
        let db = &fixture.conn;
        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE current_kv IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let migrator = fixture.connect(1).await;
        let (result, events) = capture_events(
            "current_kv_prefix_index_",
            tokio::time::timeout(Duration::from_secs(10), boot(&migrator)),
        )
        .await;
        writer.rollback().await.unwrap();
        result
            .expect("boot waited indefinitely for an empty-table build")
            .unwrap();
        assert_eq!(index_oid(db).await, None);
        assert_eq!(recorded(db).await, 1);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].event, EVENT_MISSING);
        assert_eq!(events[0].message, MISSING_MESSAGE);
        assert!(events[0].fields.contains("reason=\"build_failed\""));
    }

    #[tokio::test]
    async fn postgres_index_down_and_up_keep_the_existing_index() {
        let Some(fixture) = before_this("postgres_index_down_and_up_keep_the_existing_index").await
        else {
            return;
        };
        let db = &fixture.conn;
        boot(db).await.unwrap();
        assert_eq!(
            postgres_index_state(&SchemaManager::new(db)).await.unwrap(),
            IndexState::Valid
        );
        let oid = index_oid(db).await.unwrap();
        Migrator::down(db, Some(1)).await.unwrap();
        assert_eq!(recorded(db).await, 0);
        assert_eq!(index_oid(db).await, Some(oid));
        Migrator::up(db, Some(1)).await.unwrap();
        assert_eq!(recorded(db).await, 1);
        assert_eq!(index_oid(db).await, Some(oid));
    }

    #[tokio::test]
    async fn postgres_populated_boot_records_without_building_or_retrying() {
        let Some(fixture) =
            before_this("postgres_populated_boot_records_without_building_or_retrying").await
        else {
            return;
        };
        let db = &fixture.conn;
        db.execute_unprepared("ALTER TABLE current_kv DISABLE TRIGGER ALL")
            .await
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO current_kv (space, key, invocation, seq, epoch, epoch_seq, value, metadata, deleted) \
             VALUES ('space-a', 'private-key-canary', '\\x1e20', 1, '\\x1e20', 0, '\\x1e20', '{}', false)",
        )
        .await
        .unwrap();
        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE current_kv IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let migrator = fixture.connect(1).await;
        let (result, events) = capture_events(
            "current_kv_prefix_index_",
            tokio::time::timeout(Duration::from_secs(5), boot(&migrator)),
        )
        .await;
        writer.rollback().await.unwrap();
        result.expect("populated boot waited for a writer").unwrap();
        assert_eq!(index_oid(db).await, None);
        assert_eq!(recorded(db).await, 1);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].event, EVENT_MISSING);
        assert_eq!(events[0].message, MISSING_MESSAGE);
        assert!(events[0].fields.contains("reason=\"table_not_empty\""));
        assert!(!events[0].fields.contains("private-key-canary"));
        let (result, events) = capture_events("current_kv_prefix_index_", boot(db)).await;
        result.unwrap();
        assert!(
            events.is_empty(),
            "recorded migration must not retry: {events:?}"
        );
        db.execute_unprepared(OPERATOR_CREATE_SQL).await.unwrap();
        assert_eq!(
            postgres_index_state(&SchemaManager::new(db)).await.unwrap(),
            IndexState::Valid
        );
    }

    #[tokio::test]
    async fn postgres_invalid_index_is_kept_for_operator_recovery() {
        let Some(fixture) =
            before_this("postgres_invalid_index_is_kept_for_operator_recovery").await
        else {
            return;
        };
        let db = &fixture.conn;
        db.execute_unprepared(CREATE_INDEX_SQL).await.unwrap();
        db.execute_unprepared(
            "UPDATE pg_index SET indisvalid = false \
             WHERE indexrelid = 'idx_current_kv_space_key_c'::regclass",
        )
        .await
        .unwrap();
        let oid = index_oid(db).await.unwrap();
        let (result, events) = capture_events("current_kv_prefix_index_", boot(db)).await;
        result.unwrap();
        assert_eq!(recorded(db).await, 1);
        assert_eq!(index_oid(db).await, Some(oid));
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].event, EVENT_INVALID);
        assert_eq!(events[0].message, INVALID_MESSAGE);
        db.execute_unprepared("DROP INDEX CONCURRENTLY idx_current_kv_space_key_c")
            .await
            .unwrap();
        db.execute_unprepared(OPERATOR_CREATE_SQL).await.unwrap();
        assert_eq!(
            postgres_index_state(&SchemaManager::new(db)).await.unwrap(),
            IndexState::Valid
        );
    }
}
