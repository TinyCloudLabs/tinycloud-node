//! Lock-safe additive indexes for retention sweeps and scheduled delegation
//! renewals.
//!
//! Operators may pre-build these indexes online on non-empty PostgreSQL
//! deployments outside any transaction:
//! - `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_current_kv_invocation ON current_kv (invocation);`
//! - `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_erasure_delete_invocation ON kv_erasure (delete_invocation);`
//! - `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_erasure_release_invocation ON kv_erasure_release (invocation);`
//! - `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_renewal_lease_active_epoch ON renewal_lease (renewer_did, renewer_epoch, lease_expiry) WHERE state = 'active';`
//!
//! On PostgreSQL, `up` inspects `pg_attribute` and `pg_index` for every index
//! first and refuses to run a blocking `CREATE INDEX` (which takes a `SHARE`
//! lock) whenever a target table is non-empty and its index is absent, still
//! building, invalid, or mis-shaped. When a table is empty (fresh install or
//! test schema), or on SQLite / MySQL, `up` creates the missing index directly.
//!
//! [`crate::db::migrate`] runs missing non-empty PostgreSQL index builds in
//! autocommit mode on a dedicated, detached, untimed connection (no leaked
//! `SET statement_timeout = 0` into the shared pool). If a concurrent build
//! encounters a transient lock conflict (`55P03` / `40P01`) or an existing
//! index build in progress, any newly created invalid index from that attempt
//! is dropped concurrently, the migration is **not** recorded in
//! `seaql_migrations`, and the next boot retries automatically. Direct
//! `Migrator::up` calls and non-transient errors (such as `42501`) always fail
//! closed. `down` is a no-op so rollback never drops operator-created indexes.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Clone, Copy, Debug)]
struct IndexSpec {
    name: &'static str,
    table: &'static str,
    columns: &'static [&'static str],
    columns_csv: &'static str,
    predicate: Option<&'static str>,
    pg_predicate_expr: Option<&'static str>,
}

const INDEXES: &[IndexSpec] = &[
    IndexSpec {
        name: "idx_current_kv_invocation",
        table: "current_kv",
        columns: &["invocation"],
        columns_csv: "invocation",
        predicate: None,
        pg_predicate_expr: None,
    },
    IndexSpec {
        name: "idx_kv_erasure_delete_invocation",
        table: "kv_erasure",
        columns: &["delete_invocation"],
        columns_csv: "delete_invocation",
        predicate: None,
        pg_predicate_expr: None,
    },
    IndexSpec {
        name: "idx_kv_erasure_release_invocation",
        table: "kv_erasure_release",
        columns: &["invocation"],
        columns_csv: "invocation",
        predicate: None,
        pg_predicate_expr: None,
    },
    IndexSpec {
        name: "idx_renewal_lease_active_epoch",
        table: "renewal_lease",
        columns: &["renewer_did", "renewer_epoch", "lease_expiry"],
        columns_csv: "renewer_did,renewer_epoch,lease_expiry",
        predicate: Some("state = 'active'"),
        pg_predicate_expr: Some("((state)::text = 'active'::text)"),
    },
];

fn create_index_sql(spec: &IndexSpec, backend: DbBackend, concurrently: bool) -> String {
    let cols = spec.columns.join(", ");
    match backend {
        DbBackend::Postgres => {
            let concurrent = if concurrently { "CONCURRENTLY " } else { "" };
            let where_clause = spec
                .predicate
                .map(|pred| format!(" WHERE {pred}"))
                .unwrap_or_default();
            format!(
                "CREATE INDEX {concurrent}IF NOT EXISTS {} ON {} ({cols}){where_clause}",
                spec.name, spec.table
            )
        }
        DbBackend::Sqlite => {
            let where_clause = spec
                .predicate
                .map(|pred| format!(" WHERE {pred}"))
                .unwrap_or_default();
            format!(
                "CREATE INDEX IF NOT EXISTS {} ON {} ({cols}){where_clause}",
                spec.name, spec.table
            )
        }
        DbBackend::MySql => {
            // MySQL does not support partial indexes; create the full index.
            format!("CREATE INDEX {} ON {} ({cols})", spec.name, spec.table)
        }
    }
}

fn describe_expected_shape(spec: &IndexSpec) -> String {
    match spec.predicate {
        Some(pred) => format!(
            "btree index on {} ({}) WHERE {pred}",
            spec.table,
            spec.columns.join(", ")
        ),
        None => format!(
            "plain btree index on {} ({})",
            spec.table,
            spec.columns.join(", ")
        ),
    }
}

/// Error prefix emitted when one or more target tables are non-empty and their
/// indexes are missing (and none are building, invalid, or mis-shaped).
/// [`crate::db::migrate`] matches this sentinel to build the missing indexes
/// online in autocommit mode via `CREATE INDEX CONCURRENTLY IF NOT EXISTS` and
/// retry the migration transaction once.
pub(crate) const MISSING_NON_EMPTY_SENTINEL: &str =
    "retention_and_renewal_indexes_missing_non_empty:";

/// Short `lock_timeout` used for empty-table index creation inside the
/// migration transaction.
const CREATE_LOCK_TIMEOUT: &str = "2s";
/// Shorter `lock_timeout` for pre-transaction concurrent builds so a
/// long-held writer defers promptly without stalling startup.
#[cfg(feature = "postgres")]
const PRE_TX_LOCK_TIMEOUT: &str = "1s";
/// Shorter `lock_timeout` when cleaning up an invalid leftover created by
/// phase 1 of our own timed-out concurrent build, so cleanup never stalls boot
/// behind the same open transaction.
#[cfg(feature = "postgres")]
const DROP_INVALID_LOCK_TIMEOUT: &str = "250ms";

/// Tracks transient deferrals within a single [`crate::db::migrate`] attempt
/// so the migration is never stamped in `seaql_migrations` when an index
/// remains missing.
#[derive(Clone, Debug, Default)]
pub(crate) struct BootDeferState {
    deferred_indexes: Arc<BTreeSet<&'static str>>,
    left_invalid_indexes: Arc<BTreeSet<&'static str>>,
    did_defer: Arc<AtomicBool>,
}

impl BootDeferState {
    pub(crate) fn new(
        deferred_indexes: BTreeSet<&'static str>,
        left_invalid_indexes: BTreeSet<&'static str>,
    ) -> Self {
        Self {
            deferred_indexes: Arc::new(deferred_indexes),
            left_invalid_indexes: Arc::new(left_invalid_indexes),
            did_defer: Arc::new(AtomicBool::new(false)),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.deferred_indexes.is_empty() && self.left_invalid_indexes.is_empty()
    }

    pub(crate) fn did_defer(&self) -> bool {
        self.did_defer.load(Ordering::Acquire)
    }

    fn allows_defer(&self, index_name: &str) -> bool {
        self.deferred_indexes.contains(index_name)
    }

    fn allows_left_invalid_defer(&self, index_name: &str) -> bool {
        self.left_invalid_indexes.contains(index_name)
    }

    fn mark_deferred(&self) {
        self.did_defer.store(true, Ordering::Release);
    }
}

tokio::task_local! {
    static BOOT_DEFER_STATE: BootDeferState;
}

/// Run `future` with `state` visible only to [`Migration::up`] during
/// [`crate::db::migrate`]. Direct `Migrator::up` calls have no scope and
/// always fail closed.
pub(crate) async fn scope_boot_defer<F: Future>(state: BootDeferState, future: F) -> F::Output {
    BOOT_DEFER_STATE.scope(state, future).await
}

fn try_defer_index(index_name: &str) -> bool {
    BOOT_DEFER_STATE
        .try_with(|state| {
            if state.allows_defer(index_name) {
                state.mark_deferred();
                true
            } else {
                false
            }
        })
        .unwrap_or(false)
}

fn try_defer_left_invalid_index(index_name: &str) -> bool {
    BOOT_DEFER_STATE
        .try_with(|state| {
            if state.allows_left_invalid_defer(index_name) {
                state.mark_deferred();
                true
            } else {
                false
            }
        })
        .unwrap_or(false)
}

fn try_defer_empty_lock_error() -> bool {
    BOOT_DEFER_STATE
        .try_with(|state| {
            state.mark_deferred();
            true
        })
        .unwrap_or(false)
}

/// Remove this migration's row from `seaql_migrations` inside the active
/// migration transaction when [`BootDeferState::did_defer`] is true, ensuring
/// the next boot retries building the deferred indexes.
pub(crate) async fn clear_migration_record<C: ConnectionTrait>(conn: &C) -> Result<(), DbErr> {
    conn.execute(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "DELETE FROM seaql_migrations WHERE version = $1",
        [Migration.name().into()],
    ))
    .await?;
    Ok(())
}

enum IndexCheck {
    PresentValid,
    MissingOnEmpty,
    MissingOnNonEmpty(String),
    OtherIssue(String),
}

async fn missing_table_columns<C: ConnectionTrait>(
    conn: &C,
    spec: &IndexSpec,
) -> Result<Vec<&'static str>, DbErr> {
    let cols: Vec<String> = spec.columns.iter().map(|c| (*c).to_owned()).collect();
    let rows = conn
        .query_all(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT a.attname::text AS name
             FROM pg_attribute a
             WHERE a.attrelid = to_regclass($1)
               AND a.attname = ANY($2)
               AND a.attnum > 0
               AND NOT a.attisdropped",
            [spec.table.into(), cols.into()],
        ))
        .await?;
    let present: BTreeSet<String> = rows
        .into_iter()
        .map(|row| row.try_get::<String>("", "name"))
        .collect::<Result<_, _>>()?;
    Ok(spec
        .columns
        .iter()
        .copied()
        .filter(|col| !present.contains(*col))
        .collect())
}

/// Inspect `spec` on PostgreSQL.
async fn check_postgres_index(
    manager: &SchemaManager<'_>,
    spec: &IndexSpec,
) -> Result<IndexCheck, DbErr> {
    let conn = manager.get_connection();
    let missing_cols = missing_table_columns(conn, spec).await?;
    if !missing_cols.is_empty() {
        return Ok(IndexCheck::OtherIssue(format!(
            "{} cannot be verified or built because {}.{} is missing",
            spec.name,
            spec.table,
            missing_cols.join(", ")
        )));
    }
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT c.relkind::text AS kind,
                    COALESCE(i.indrelid = to_regclass($2), false) AS on_table,
                    COALESCE(i.indisvalid AND i.indisready AND i.indislive, false) AS usable,
                    am.amname::text AS method,
                    i.indexprs IS NULL AND i.indnatts = i.indnkeyatts AS plain_cols,
                    pg_get_expr(i.indpred, i.indrelid) AS predicate,
                    array_to_string(ARRAY(
                        SELECT a.attname
                        FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                        ORDER BY k.ord), ',') AS columns,
                    EXISTS (
                        SELECT 1 FROM pg_stat_progress_create_index p
                        WHERE p.index_relid = c.oid
                           OR (p.relid IS NULL AND EXISTS (
                                   SELECT 1 FROM pg_locks l
                                   WHERE l.pid = p.pid AND l.granted
                                     AND l.database = (SELECT oid FROM pg_database
                                                       WHERE datname = current_database())
                                     AND l.relation = to_regclass($2)
                                     AND l.mode = 'ShareUpdateExclusiveLock'))
                    ) AS building
             FROM pg_class c
             LEFT JOIN pg_index i ON i.indexrelid = c.oid
             LEFT JOIN pg_am am ON am.oid = c.relam
             WHERE c.relname = $1
               AND c.relnamespace = (SELECT relnamespace FROM pg_class
                                     WHERE oid = to_regclass($2))",
            [spec.name.into(), spec.table.into()],
        ))
        .await?;

    let Some(row) = row else {
        let present_row = conn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                format!("SELECT EXISTS (SELECT 1 FROM {}) AS present", spec.table),
            ))
            .await?
            .ok_or_else(|| {
                DbErr::Migration(format!("{} emptiness probe returned no row", spec.table))
            })?;
        let non_empty: bool = present_row.try_get("", "present")?;
        if non_empty {
            let create_sql = create_index_sql(spec, DbBackend::Postgres, true);
            return Ok(IndexCheck::MissingOnNonEmpty(format!(
                "{} is non-empty and {} is missing. Creating it inside a migration transaction \
                 takes a SHARE lock and blocks writers. Run `{create_sql};` outside any \
                 transaction, verify pg_index.indisvalid is true, and restart.",
                spec.table, spec.name
            )));
        }
        return Ok(IndexCheck::MissingOnEmpty);
    };

    let kind: String = row.try_get("", "kind")?;
    let on_table: bool = row.try_get("", "on_table")?;
    let usable: bool = row.try_get("", "usable")?;
    let method: Option<String> = row.try_get("", "method")?;
    let plain_cols: Option<bool> = row.try_get("", "plain_cols")?;
    let predicate: Option<String> = row.try_get("", "predicate")?;
    let columns: Option<String> = row.try_get("", "columns")?;
    let building: bool = row.try_get("", "building")?;

    let predicate_matches = match spec.pg_predicate_expr {
        None => predicate.is_none(),
        Some(expected) => predicate.as_deref() == Some(expected),
    };
    let shaped = kind == "i"
        && on_table
        && method.as_deref() == Some("btree")
        && plain_cols == Some(true)
        && columns.as_deref() == Some(spec.columns_csv)
        && predicate_matches;

    if shaped && usable {
        return Ok(IndexCheck::PresentValid);
    }
    if shaped && building {
        return Ok(IndexCheck::OtherIssue(format!(
            "{} is still being built (a CREATE INDEX CONCURRENTLY is in progress). Nothing was \
             applied. Wait for the build to finish, check that pg_index.indisvalid is true, and \
             restart.",
            spec.name
        )));
    }
    let problem = if shaped {
        "is not usable (indisvalid, indisready and indislive are not all true: a failed or \
         interrupted CREATE INDEX CONCURRENTLY)"
            .to_string()
    } else {
        format!(
            "is not a {} (relkind {kind}, on {}: {on_table}, method {method:?}, \
             columns {columns:?}, predicate {predicate:?}, plain columns: {plain_cols:?})",
            describe_expected_shape(spec),
            spec.table
        )
    };
    if shaped && !building && try_defer_left_invalid_index(spec.name) {
        tracing::info!(
            index = spec.name,
            table = spec.table,
            "deferring cleanup of invalid index left by timed-out concurrent build"
        );
        return Ok(IndexCheck::PresentValid);
    }
    let create_sql = create_index_sql(spec, DbBackend::Postgres, true);
    Ok(IndexCheck::OtherIssue(format!(
        "{} {problem}. Nothing was applied. Run `DROP INDEX CONCURRENTLY {};` then \
         `{create_sql};`, check pg_index.indisvalid, and restart.",
        spec.name, spec.name
    )))
}

fn is_transient_lock_error(err: &DbErr) -> bool {
    let (DbErr::Conn(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))
    | DbErr::Exec(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))
    | DbErr::Query(sea_orm::RuntimeErr::SqlxError(sea_orm::SqlxError::Database(db)))) = err
    else {
        return false;
    };
    matches!(db.code().as_deref(), Some("40P01" | "55P03"))
}

#[cfg(feature = "postgres")]
fn is_sqlx_transient_lock_error(err: &sea_orm::sqlx::Error) -> bool {
    matches!(
        err,
        sea_orm::sqlx::Error::Database(db) if matches!(db.code().as_deref(), Some("40P01" | "55P03"))
    )
}

async fn read_lock_timeout<C: ConnectionTrait>(conn: &C) -> Result<String, DbErr> {
    conn.query_one(Statement::from_string(
        DbBackend::Postgres,
        "SELECT current_setting('lock_timeout') AS value".to_string(),
    ))
    .await?
    .ok_or_else(|| DbErr::Migration("lock_timeout probe returned no row".to_string()))?
    .try_get("", "value")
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

/// Build an empty-table index inside a savepoint with a short `lock_timeout`
/// so a concurrent writer that arrives after the emptiness probe rolls back
/// only the savepoint. Only transient lock errors (`55P03` / `40P01`) return
/// `Ok(false)`; permission errors (`42501`) and all other errors propagate.
/// The caller owns saving and restoring the outer transaction's `lock_timeout`.
async fn try_create_on_empty_postgres_table<C: ConnectionTrait>(
    conn: &C,
    spec: &IndexSpec,
) -> Result<bool, DbErr> {
    const SAVEPOINT: &str = "retention_renewal_index";
    conn.execute_unprepared(&format!("SAVEPOINT {SAVEPOINT}"))
        .await?;
    let built = async {
        conn.execute_unprepared(&format!("SET LOCAL lock_timeout = '{CREATE_LOCK_TIMEOUT}'"))
            .await?;
        conn.execute_unprepared(&create_index_sql(spec, DbBackend::Postgres, false))
            .await
    }
    .await;
    match built {
        Ok(_) => {
            conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                .await?;
            Ok(true)
        }
        Err(err) => {
            conn.execute_unprepared(&format!("ROLLBACK TO SAVEPOINT {SAVEPOINT}"))
                .await?;
            conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                .await?;
            if is_transient_lock_error(&err) {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
}

#[cfg(feature = "postgres")]
async fn is_migration_pending_on_pg_conn(
    pg_conn: &mut sea_orm::sqlx::postgres::PgConnection,
) -> Result<bool, DbErr> {
    use sea_orm::sqlx::Row as _;

    let table_row =
        sea_orm::sqlx::query("SELECT to_regclass('seaql_migrations') IS NOT NULL AS present")
            .fetch_one(&mut *pg_conn)
            .await
            .map_err(|err| DbErr::Migration(format!("seaql_migrations probe failed: {err}")))?;
    let present: bool = table_row
        .try_get("present")
        .map_err(|err| DbErr::Migration(format!("seaql_migrations probe decode failed: {err}")))?;
    if !present {
        return Ok(false);
    }
    let applied_row = sea_orm::sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM seaql_migrations WHERE version = $1) AS applied",
    )
    .bind(Migration.name())
    .fetch_one(&mut *pg_conn)
    .await
    .map_err(|err| DbErr::Migration(format!("seaql_migrations version probe failed: {err}")))?;
    let applied: bool = applied_row.try_get("applied").map_err(|err| {
        DbErr::Migration(format!("seaql_migrations version decode failed: {err}"))
    })?;
    Ok(!applied)
}

#[cfg(feature = "postgres")]
async fn drop_own_invalid_index_if_present(
    pg_conn: &mut sea_orm::sqlx::postgres::PgConnection,
    spec: &IndexSpec,
) -> bool {
    use sea_orm::sqlx::Row as _;
    let query = sea_orm::sqlx::query(
        "SELECT n.nspname::text AS schema_name,
                COALESCE(i.indisvalid AND i.indisready AND i.indislive, false) AS usable,
                EXISTS (
                    SELECT 1 FROM pg_stat_progress_create_index p
                    WHERE p.pid <> pg_backend_pid()
                      AND p.index_relid = c.oid
                ) AS other_building
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         LEFT JOIN pg_index i ON i.indexrelid = c.oid
         WHERE c.relname = $1
           AND c.relnamespace = (SELECT relnamespace FROM pg_class
                                 WHERE oid = to_regclass($2))",
    )
    .bind(spec.name)
    .bind(spec.table);
    let Ok(Some(row)) = query.fetch_optional(&mut *pg_conn).await else {
        return true;
    };
    let schema_name: String = match row.try_get("schema_name") {
        Ok(v) => v,
        Err(_) => return false,
    };
    let usable: bool = row.try_get("usable").unwrap_or(true);
    let other_building: bool = row.try_get("other_building").unwrap_or(true);
    if usable || other_building {
        return false;
    }
    let quoted_schema = schema_name.replace('"', "\"\"");
    let quoted_name = spec.name.replace('"', "\"\"");
    let drop_sql =
        format!("DROP INDEX CONCURRENTLY IF EXISTS \"{quoted_schema}\".\"{quoted_name}\"");
    let _ = sea_orm::sqlx::query(&format!("SET lock_timeout = '{DROP_INVALID_LOCK_TIMEOUT}'"))
        .execute(&mut *pg_conn)
        .await;
    let dropped = sea_orm::sqlx::query(&drop_sql)
        .execute(&mut *pg_conn)
        .await
        .is_ok();
    let _ = sea_orm::sqlx::query(&format!("SET lock_timeout = '{PRE_TX_LOCK_TIMEOUT}'"))
        .execute(&mut *pg_conn)
        .await;
    dropped
}

/// Build any missing indexes from [`INDEXES`] online in autocommit mode on a
/// dedicated, detached, untimed PostgreSQL connection so `SET statement_timeout
/// = 0` never leaks into the shared request pool. Leaves wrong-shape or
/// actively building relations untouched so the migration's `pg_index` check
/// still fails closed. If a prior interrupted build left an exact-shape,
/// non-building invalid index, drops and rebuilds it concurrently.
///
/// Returns a [`BootDeferState`] naming any indexes deferred solely because an
/// active index build / DDL lock was already in progress or a concurrent build
/// hit a transient lock error (`55P03` / `40P01`). When a newly started build
/// fails transiently and did not exist before our attempt, any invalid
/// leftover created by phase 1 is dropped concurrently when locks allow (or
/// recorded in `left_invalid_indexes` so this boot finishes without stamping
/// `seaql_migrations` and the next boot cleans it up and rebuilds).
#[cfg(feature = "postgres")]
pub(crate) async fn create_missing_indexes_concurrently_on_postgres(
    conn: &sea_orm::DatabaseConnection,
) -> Result<BootDeferState, DbErr> {
    use sea_orm::sqlx::{Connection as _, Row as _};

    let pool_conn = conn
        .get_postgres_connection_pool()
        .acquire()
        .await
        .map_err(|err| {
            DbErr::Migration(format!("failed to acquire migration connection: {err}"))
        })?;
    // Detach so timeout exemptions applied below can never return to the shared pool.
    let mut pg_conn = pool_conn.detach();
    pg_conn.set_client_statement_timeout(None, "migration", |_, _, _| {});

    let result = async {
        // Run each SET as its own autocommit statement (never inside a tx block).
        sea_orm::sqlx::query("SET statement_timeout = 0")
            .execute(&mut pg_conn)
            .await
            .map_err(|err| {
                DbErr::Migration(format!("failed to exempt pre-tx statement_timeout: {err}"))
            })?;
        sea_orm::sqlx::query(&format!("SET lock_timeout = '{PRE_TX_LOCK_TIMEOUT}'"))
            .execute(&mut pg_conn)
            .await
            .map_err(|err| DbErr::Migration(format!("failed to set pre-tx lock_timeout: {err}")))?;

        if !is_migration_pending_on_pg_conn(&mut pg_conn).await? {
            return Ok(BootDeferState::default());
        }

        let mut deferred = BTreeSet::new();
        let mut left_invalid = BTreeSet::new();
        for spec in INDEXES {
            let cols: Vec<String> = spec.columns.iter().map(|c| (*c).to_owned()).collect();
            let state_row = sea_orm::sqlx::query(
                "SELECT (to_regclass($2) IS NOT NULL) AS table_exists,
                        (SELECT count(*)::int8 FROM pg_attribute a
                         WHERE a.attrelid = to_regclass($2)
                           AND a.attname = ANY($3)
                           AND a.attnum > 0
                           AND NOT a.attisdropped) AS present_cols,
                        c.relkind::text AS kind,
                        n.nspname::text AS schema_name,
                        COALESCE(i.indrelid = to_regclass($2), false) AS on_table,
                        COALESCE(i.indisvalid AND i.indisready AND i.indislive, false) AS usable,
                        am.amname::text AS method,
                        i.indexprs IS NULL AND i.indnatts = i.indnkeyatts AS plain_cols,
                        pg_get_expr(i.indpred, i.indrelid) AS predicate,
                        array_to_string(ARRAY(
                            SELECT a.attname
                            FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                            ORDER BY k.ord), ',') AS columns,
                        EXISTS (
                            SELECT 1 FROM pg_stat_progress_create_index p
                            WHERE p.pid <> pg_backend_pid()
                              AND (p.index_relid = c.oid
                                   OR p.relid = to_regclass($2)
                                   OR (p.relid IS NULL AND EXISTS (
                                           SELECT 1 FROM pg_locks l
                                           WHERE l.pid = p.pid
                                             AND l.granted
                                             AND l.database = (SELECT oid FROM pg_database
                                                               WHERE datname = current_database())
                                             AND l.relation = to_regclass($2)
                                             AND l.mode = 'ShareUpdateExclusiveLock')))
                        ) AS active_build,
                        EXISTS (
                            SELECT 1 FROM pg_locks l
                            WHERE l.pid <> pg_backend_pid()
                              AND l.granted
                              AND l.database = (SELECT oid FROM pg_database
                                                WHERE datname = current_database())
                              AND l.relation = to_regclass($2)
                              AND l.mode IN (
                                  'ShareUpdateExclusiveLock',
                                  'ShareLock',
                                  'ShareRowExclusiveLock',
                                  'ExclusiveLock',
                                  'AccessExclusiveLock'
                              )
                        ) AS conflicting_lock
                 FROM (SELECT 1) AS one
                 LEFT JOIN pg_class c
                   ON c.relname = $1
                  AND c.relnamespace = (SELECT relnamespace FROM pg_class
                                        WHERE oid = to_regclass($2))
                 LEFT JOIN pg_namespace n ON n.oid = c.relnamespace
                 LEFT JOIN pg_index i ON i.indexrelid = c.oid
                 LEFT JOIN pg_am am ON am.oid = c.relam",
            )
            .bind(spec.name)
            .bind(spec.table)
            .bind(&cols)
            .fetch_one(&mut pg_conn)
            .await
            .map_err(|err| DbErr::Migration(format!("{} index probe failed: {err}", spec.table)))?;

            let table_exists: bool = state_row.try_get("table_exists").map_err(|err| {
                DbErr::Migration(format!("{} table_exists decode failed: {err}", spec.table))
            })?;
            let present_cols: i64 = state_row.try_get("present_cols").map_err(|err| {
                DbErr::Migration(format!("{} present_cols decode failed: {err}", spec.table))
            })?;
            if !table_exists || present_cols != spec.columns.len() as i64 {
                continue;
            }
            let kind: Option<String> = state_row.try_get("kind").unwrap_or(None);
            let active_build: bool = state_row.try_get("active_build").unwrap_or(false);
            let conflicting_lock: bool = state_row.try_get("conflicting_lock").unwrap_or(false);
            if let Some(kind) = kind {
                let on_table: bool = state_row.try_get("on_table").unwrap_or(false);
                let usable: bool = state_row.try_get("usable").unwrap_or(false);
                let method: Option<String> = state_row.try_get("method").unwrap_or(None);
                let plain_cols: Option<bool> = state_row.try_get("plain_cols").unwrap_or(None);
                let predicate: Option<String> = state_row.try_get("predicate").unwrap_or(None);
                let columns: Option<String> = state_row.try_get("columns").unwrap_or(None);
                let predicate_matches = match spec.pg_predicate_expr {
                    None => predicate.is_none(),
                    Some(expected) => predicate.as_deref() == Some(expected),
                };
                let shaped = kind == "i"
                    && on_table
                    && method.as_deref() == Some("btree")
                    && plain_cols == Some(true)
                    && columns.as_deref() == Some(spec.columns_csv)
                    && predicate_matches;
                if !shaped || usable || active_build || conflicting_lock {
                    continue;
                }
                // Exact-shape, non-building invalid leftover from a prior
                // interrupted concurrent build: drop it concurrently so we can
                // rebuild it cleanly. Never touch active builds or wrong shapes.
                let schema_name: String = state_row.try_get("schema_name").unwrap_or_default();
                let quoted_schema = schema_name.replace('"', "\"\"");
                let quoted_name = spec.name.replace('"', "\"\"");
                let drop_sql = format!(
                    "DROP INDEX CONCURRENTLY IF EXISTS \"{quoted_schema}\".\"{quoted_name}\""
                );
                if let Err(err) = sea_orm::sqlx::query(&drop_sql).execute(&mut pg_conn).await {
                    if is_sqlx_transient_lock_error(&err) {
                        left_invalid.insert(spec.name);
                        continue;
                    }
                    return Err(DbErr::Migration(format!(
                        "online invalid-index cleanup failed for {} (`{drop_sql};`): {err}",
                        spec.name
                    )));
                }
            }

            // Empty tables are indexed inside the migration transaction.
            let present_row = sea_orm::sqlx::query(&format!(
                "SELECT EXISTS (SELECT 1 FROM {}) AS present",
                spec.table
            ))
            .fetch_one(&mut pg_conn)
            .await
            .map_err(|err| {
                DbErr::Migration(format!("{} emptiness probe failed: {err}", spec.table))
            })?;
            let non_empty: bool = present_row.try_get("present").map_err(|err| {
                DbErr::Migration(format!("{} emptiness decode failed: {err}", spec.table))
            })?;
            if !non_empty {
                continue;
            }

            // Check only DDL-conflicting locks and active index builds; normal
            // RowExclusiveLock DML does NOT cause concurrent builds to be skipped.
            if active_build || conflicting_lock {
                tracing::info!(
                    index = spec.name,
                    table = spec.table,
                    active_build,
                    conflicting_lock,
                    "deferring concurrent index build until conflicting DDL finishes"
                );
                deferred.insert(spec.name);
                continue;
            }

            let sql = create_index_sql(spec, DbBackend::Postgres, true);
            if let Err(err) = sea_orm::sqlx::query(&sql).execute(&mut pg_conn).await {
                if is_sqlx_transient_lock_error(&err) {
                    // Index did not exist before our attempt; clean up any
                    // invalid leftover created by phase 1 of our own build.
                    let dropped = drop_own_invalid_index_if_present(&mut pg_conn, spec).await;
                    tracing::info!(
                        index = spec.name,
                        table = spec.table,
                        dropped_invalid = dropped,
                        "deferring concurrent index build after transient lock wait"
                    );
                    if dropped {
                        deferred.insert(spec.name);
                    } else {
                        left_invalid.insert(spec.name);
                    }
                    continue;
                }
                return Err(DbErr::Migration(format!(
                    "online index build failed for {} (`{sql};`): {err}. Run `{sql};` as the \
                     table owner outside any transaction, verify pg_index.indisvalid is true, \
                     and restart.",
                    spec.name
                )));
            }
        }
        Ok(BootDeferState::new(deferred, left_invalid))
    }
    .await;

    let _ = pg_conn.close().await;
    result
}

#[cfg(not(feature = "postgres"))]
pub(crate) async fn create_missing_indexes_concurrently_on_postgres(
    _conn: &sea_orm::DatabaseConnection,
) -> Result<BootDeferState, DbErr> {
    Ok(BootDeferState::default())
}

/// Returns `true` when `error` indicates only missing indexes on non-empty
/// tables (safe to self-heal with [`create_missing_indexes_concurrently_on_postgres`]).
pub(crate) fn is_missing_non_empty_error(error: &DbErr) -> bool {
    matches!(error, DbErr::Migration(msg) if msg.starts_with(MISSING_NON_EMPTY_SENTINEL))
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        let mut to_create = Vec::new();
        let mut missing_non_empty = Vec::new();
        let mut other_issues = Vec::new();

        for spec in INDEXES {
            match backend {
                DbBackend::Postgres => match check_postgres_index(manager, spec).await? {
                    IndexCheck::PresentValid => {}
                    IndexCheck::MissingOnEmpty => to_create.push(spec),
                    IndexCheck::MissingOnNonEmpty(message) => {
                        if !try_defer_index(spec.name) {
                            missing_non_empty.push(message);
                        }
                    }
                    IndexCheck::OtherIssue(message) => other_issues.push(message),
                },
                DbBackend::MySql => {
                    if !manager.has_index(spec.table, spec.name).await? {
                        to_create.push(spec);
                    }
                }
                DbBackend::Sqlite => {
                    to_create.push(spec);
                }
            }
        }

        if !other_issues.is_empty() {
            other_issues.extend(missing_non_empty);
            return Err(DbErr::Migration(other_issues.join("\n")));
        }
        if !missing_non_empty.is_empty() {
            return Err(DbErr::Migration(format!(
                "{MISSING_NON_EMPTY_SENTINEL}\n{}",
                missing_non_empty.join("\n")
            )));
        }

        let conn = manager.get_connection();
        if backend == DbBackend::Postgres && !to_create.is_empty() {
            let outer_timeout = read_lock_timeout(conn).await?;
            let batch_result = async {
                for spec in to_create {
                    if !try_create_on_empty_postgres_table(conn, spec).await? {
                        if !try_defer_empty_lock_error() {
                            return Err(DbErr::Migration(format!(
                                "{} could not be created on empty {} due to a transient lock \
                                 timeout; retry startup once the conflicting lock clears.",
                                spec.name, spec.table
                            )));
                        }
                        tracing::info!(
                            index = spec.name,
                            table = spec.table,
                            "deferring empty-table index build after transient lock wait"
                        );
                    }
                }
                Ok(())
            }
            .await;
            let restore = restore_lock_timeout(conn, &outer_timeout).await;
            batch_result?;
            restore?;
        } else {
            for spec in to_create {
                conn.execute_unprepared(&create_index_sql(spec, backend, false))
                    .await?;
            }
        }
        Ok(())
    }

    /// Keeps the indexes intact across rollbacks so operator-created indexes
    /// are never dropped.
    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use crate::test_support::{PostgresTestDatabase, PostgresTestSchema};
    use sea_orm::{ConnectionTrait, Database, DbBackend, DbConn, Statement, TransactionTrait};
    use sea_orm_migration::MigratorTrait;

    fn position_of(name: &str) -> u32 {
        Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == name)
            .unwrap() as u32
    }

    fn steps_before_this() -> u32 {
        position_of(Migration.name())
    }

    async fn migrate(db: &DbConn) -> Result<(), DbErr> {
        crate::db::migrate(&db.clone().into()).await
    }

    async fn postgres_index(
        db: &DbConn,
        spec: &IndexSpec,
    ) -> Option<(u32, bool, String, Option<String>)> {
        let row = db
            .query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT c.oid::int8 AS oid,
                        i.indisvalid AS valid,
                        array_to_string(ARRAY(
                            SELECT a.attname FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                            ORDER BY k.ord), ',') AS columns,
                        pg_get_expr(i.indpred, i.indrelid) AS predicate
                 FROM pg_index i
                 JOIN pg_class c ON c.oid = i.indexrelid
                 WHERE i.indrelid = to_regclass($2) AND c.relname = $1",
                [spec.name.into(), spec.table.into()],
            ))
            .await
            .unwrap()?;
        Some((
            row.try_get::<i64>("", "oid").unwrap() as u32,
            row.try_get("", "valid").unwrap(),
            row.try_get("", "columns").unwrap(),
            row.try_get("", "predicate").unwrap(),
        ))
    }

    async fn recorded(db: &DbConn) -> i64 {
        db.query_one(Statement::from_string(
            DbBackend::Postgres,
            format!(
                "SELECT COUNT(*) AS n FROM seaql_migrations WHERE version = '{}'",
                Migration.name()
            ),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get::<i64>("", "n")
        .unwrap()
    }

    async fn seed_current_kv_and_renewal_lease(db: &DbConn) {
        db.execute_unprepared("ALTER TABLE current_kv DISABLE TRIGGER ALL")
            .await
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO current_kv (space, key, invocation, seq, epoch, epoch_seq, value, \
             metadata, deleted) VALUES ('tinycloud:key:z:default', 'k', '\\x1e20', 1, \
             '\\x1e20', 0, '\\x1e20', '{}', false)",
        )
        .await
        .unwrap();
        db.execute_unprepared("ALTER TABLE current_kv ENABLE TRIGGER ALL")
            .await
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, \
             grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, \
             audience_public_key) VALUES ('\\x1e20', '\\x1e21', 'active', 1, 'did:key:zGrantor', \
             'did:key:zRenewer', 1, now(), now(), 60, '\\x1e22')",
        )
        .await
        .unwrap();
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

    #[test]
    fn generated_sql_matches_all_backends() {
        let pg_expected = [
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_current_kv_invocation ON current_kv (invocation)",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_erasure_delete_invocation ON kv_erasure (delete_invocation)",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_erasure_release_invocation ON kv_erasure_release (invocation)",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_renewal_lease_active_epoch ON renewal_lease (renewer_did, renewer_epoch, lease_expiry) WHERE state = 'active'",
        ];
        for (spec, expected) in INDEXES.iter().zip(pg_expected) {
            assert_eq!(create_index_sql(spec, DbBackend::Postgres, true), expected);
            assert_eq!(
                create_index_sql(spec, DbBackend::Postgres, false),
                expected.replace("CONCURRENTLY ", "")
            );
            assert_eq!(
                create_index_sql(spec, DbBackend::Sqlite, false),
                expected.replace("CONCURRENTLY ", "")
            );
            let mysql = create_index_sql(spec, DbBackend::MySql, false);
            assert!(!mysql.contains("WHERE"), "MySQL must omit WHERE: {mysql}");
            assert!(!mysql.contains("IF NOT EXISTS"), "{mysql}");
        }
    }

    #[tokio::test]
    async fn sqlite_creates_all_four_indexes_and_down_is_noop() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);
        for spec in INDEXES {
            assert!(
                manager.has_index(spec.table, spec.name).await.unwrap(),
                "missing {}",
                spec.name
            );
        }

        // down() is a safe no-op and preserves all four indexes.
        Migration.down(&manager).await.unwrap();
        for spec in INDEXES {
            assert!(
                manager.has_index(spec.table, spec.name).await.unwrap(),
                "dropped unexpectedly {}",
                spec.name
            );
        }

        // Re-running up is idempotent.
        Migration.up(&manager).await.unwrap();
        for spec in INDEXES {
            assert!(
                manager.has_index(spec.table, spec.name).await.unwrap(),
                "missing after re-up {}",
                spec.name
            );
        }
    }

    #[tokio::test]
    async fn postgres_empty_database_creates_all_four_valid_indexes() {
        let Some(fixture) =
            PostgresTestSchema::new("postgres_empty_database_creates_all_four_valid_indexes").await
        else {
            return;
        };
        for spec in INDEXES {
            let (_, valid, columns, predicate) = postgres_index(&fixture.conn, spec)
                .await
                .unwrap_or_else(|| panic!("missing {}", spec.name));
            assert!(valid, "{} invalid", spec.name);
            assert_eq!(columns, spec.columns_csv, "{}", spec.name);
            assert_eq!(
                predicate.as_deref(),
                spec.pg_predicate_expr,
                "{} predicate mismatch",
                spec.name
            );
        }
    }

    #[tokio::test]
    async fn postgres_non_empty_tables_fail_with_concurrently_guidance_then_accept_online_builds() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_ret_ren_indexes_non_empty",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        seed_current_kv_and_renewal_lease(db).await;

        let err = Migrator::up(db, Some(steps_before_this() + 1))
            .await
            .unwrap_err();
        assert!(is_missing_non_empty_error(&err), "{err}");
        let err_text = err.to_string();
        assert!(err_text.contains("idx_current_kv_invocation"), "{err_text}");
        assert!(
            err_text.contains("idx_renewal_lease_active_epoch"),
            "{err_text}"
        );
        assert!(err_text.contains("CREATE INDEX CONCURRENTLY"), "{err_text}");
        assert!(
            !err_text.contains("idx_kv_erasure_delete_invocation"),
            "{err_text}"
        );
        assert!(
            !err_text.contains("idx_kv_erasure_release_invocation"),
            "{err_text}"
        );
        assert_eq!(recorded(db).await, 0);

        for spec in INDEXES {
            db.execute_unprepared(&create_index_sql(spec, DbBackend::Postgres, true))
                .await
                .unwrap();
        }
        let oids: Vec<u32> = {
            let mut out = Vec::new();
            for spec in INDEXES {
                out.push(postgres_index(db, spec).await.unwrap().0);
            }
            out
        };

        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE current_kv, renewal_lease IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let migrator = fixture.connect(1).await;
        let migrated =
            tokio::time::timeout(std::time::Duration::from_secs(5), migrate(&migrator)).await;
        writer.rollback().await.unwrap();
        migrated
            .expect("migration blocked behind open row-exclusive writers")
            .unwrap();

        assert_eq!(recorded(db).await, 1);
        for (spec, oid) in INDEXES.iter().zip(oids) {
            let (after_oid, valid, columns, predicate) = postgres_index(db, spec).await.unwrap();
            assert_eq!(after_oid, oid, "{}", spec.name);
            assert!(valid, "{}", spec.name);
            assert_eq!(columns, spec.columns_csv, "{}", spec.name);
            assert_eq!(
                predicate.as_deref(),
                spec.pg_predicate_expr,
                "{}",
                spec.name
            );
        }
    }

    #[tokio::test]
    async fn postgres_db_migrate_self_heals_non_empty_tables_concurrently() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_ret_ren_indexes_self_heal",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        seed_current_kv_and_renewal_lease(db).await;

        migrate(db).await.unwrap();

        assert_eq!(recorded(db).await, 1);
        for spec in INDEXES {
            let (_, valid, columns, predicate) = postgres_index(db, spec).await.unwrap();
            assert!(valid, "{}", spec.name);
            assert_eq!(columns, spec.columns_csv, "{}", spec.name);
            assert_eq!(
                predicate.as_deref(),
                spec.pg_predicate_expr,
                "{}",
                spec.name
            );
        }
    }

    #[tokio::test]
    async fn postgres_pre_tx_exempts_timeouts_without_leaking_to_pool() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_ret_ren_indexes_timeout_exempt",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        seed_current_kv_and_renewal_lease(&fixture.conn).await;

        // Make one online build outlast the pool's timeouts on any machine: an
        // event trigger holds it for 1.5s, and the pool allows 1s. The limits
        // also cover the transaction's BEGIN and the statement that lifts them,
        // so they must leave those ordinary round trips enough time.
        const LIMIT: std::time::Duration = std::time::Duration::from_secs(1);
        fixture
            .conn
            .execute_unprepared(
                "CREATE SEQUENCE slowed_builds;
                 CREATE FUNCTION slow_build() RETURNS event_trigger LANGUAGE plpgsql AS $$
                 BEGIN
                     IF current_query() LIKE
                         'CREATE INDEX CONCURRENTLY % idx_current_kv_invocation %' THEN
                         PERFORM pg_sleep(1.5);
                         PERFORM nextval('slowed_builds');
                     END IF;
                 END $$;
                 CREATE EVENT TRIGGER slow_build ON ddl_command_start
                     WHEN TAG IN ('CREATE INDEX') EXECUTE FUNCTION slow_build();",
            )
            .await
            .unwrap();

        // Build a pool with a 1s server statement_timeout and a 1s driver timeout.
        let base_url = crate::test_support::postgres_test_url(
            "postgres_pre_tx_exempts_timeouts_without_leaking_to_pool",
        )
        .unwrap();
        let db_url = {
            let (prefix, rest) = base_url.split_once("://").unwrap();
            let (authority, path_and_query) = rest.split_once('/').unwrap();
            let query = path_and_query
                .split_once('?')
                .map(|(_, q)| format!("?{q}"))
                .unwrap_or_default();
            format!("{prefix}://{authority}/{}{query}", fixture.name())
        };
        let pool = sea_orm::sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .after_connect(|conn, _meta| {
                Box::pin(async move {
                    sea_orm::sqlx::Executor::execute(&mut *conn, "SET statement_timeout = '1s'")
                        .await?;
                    conn.set_client_statement_timeout(
                        Some(LIMIT),
                        "test_timeout_exempt",
                        |_, _, _| {},
                    );
                    Ok(())
                })
            })
            .connect(&db_url)
            .await
            .unwrap();
        let pool_check = pool.clone();
        let db = sea_orm::SqlxPostgresConnector::from_sqlx_postgres_pool(pool);
        migrate(&db).await.unwrap();

        assert_eq!(recorded(&fixture.conn).await, 1);
        for spec in INDEXES {
            assert!(
                postgres_index(&fixture.conn, spec).await.unwrap().1,
                "{}",
                spec.name
            );
        }

        let slowed = fixture
            .conn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT is_called FROM slowed_builds",
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(
            slowed.try_get::<bool>("", "is_called").unwrap(),
            "no online build outlasted the pool's timeouts"
        );

        // The pooled connection must still carry the server timeout (never leaked 0).
        use sea_orm::sqlx::{Connection as _, Row as _};
        let mut pooled = pool_check.acquire().await.unwrap();
        let timeout: String = sea_orm::sqlx::query("SHOW statement_timeout")
            .fetch_one(&mut *pooled)
            .await
            .unwrap()
            .get(0);
        assert_eq!(timeout, "1s");

        // And the driver timeout: with the server one off, it still ends a slow
        // statement in a transaction.
        sea_orm::sqlx::query("SET statement_timeout = 0")
            .execute(&mut *pooled)
            .await
            .unwrap();
        let mut tx = pooled.begin().await.unwrap();
        let err = sea_orm::sqlx::query("SELECT pg_sleep(1.5)")
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("client_statement_timeout"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn postgres_rejects_wrong_predicate_or_invalid_index() {
        let Some(fixture) = PostgresTestSchema::migrated_through(
            "postgres_ret_ren_indexes_bad_shape",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        db.execute_unprepared(
            "CREATE INDEX idx_renewal_lease_active_epoch \
             ON renewal_lease (renewer_did, renewer_epoch, lease_expiry)",
        )
        .await
        .unwrap();
        db.execute_unprepared("CREATE INDEX idx_current_kv_invocation ON current_kv (key)")
            .await
            .unwrap();
        db.execute_unprepared(
            "CREATE INDEX idx_kv_erasure_delete_invocation ON kv_erasure (delete_invocation)",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "UPDATE pg_index SET indisvalid = false \
             WHERE indexrelid = 'idx_kv_erasure_delete_invocation'::regclass",
        )
        .await
        .unwrap();

        let err = Migrator::up(db, Some(steps_before_this() + 1))
            .await
            .unwrap_err();
        assert!(!is_missing_non_empty_error(&err), "{err}");
        let err = err.to_string();
        assert!(err.contains("idx_renewal_lease_active_epoch"), "{err}");
        assert!(err.contains("idx_current_kv_invocation"), "{err}");
        assert!(err.contains("idx_kv_erasure_delete_invocation"), "{err}");
        assert!(err.contains("DROP INDEX CONCURRENTLY"), "{err}");
        assert_eq!(recorded(db).await, 0);
    }

    #[tokio::test]
    async fn postgres_other_issue_takes_precedence_over_missing_non_empty() {
        let Some(fixture) = PostgresTestSchema::migrated_through(
            "postgres_ret_ren_indexes_precedence",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        seed_current_kv_and_renewal_lease(db).await;
        // Invalid idx_current_kv_invocation (OtherIssue) alongside missing index
        // on non-empty renewal_lease (MissingOnNonEmpty).
        db.execute_unprepared("CREATE INDEX idx_current_kv_invocation ON current_kv (key)")
            .await
            .unwrap();

        let err = Migrator::up(db, Some(steps_before_this() + 1))
            .await
            .unwrap_err();
        assert!(
            !is_missing_non_empty_error(&err),
            "OtherIssue must take precedence over MissingOnNonEmpty: {err}"
        );
        let text = err.to_string();
        assert!(text.contains("idx_current_kv_invocation"), "{text}");
        assert!(text.contains("idx_renewal_lease_active_epoch"), "{text}");
        assert_eq!(recorded(db).await, 0);
    }

    #[tokio::test]
    async fn postgres_one_of_four_indexes_mid_build_reports_still_being_built() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_ret_ren_indexes_self_mid_build",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        db.execute_unprepared("ALTER TABLE current_kv DISABLE TRIGGER ALL")
            .await
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO current_kv (space, key, invocation, seq, epoch, epoch_seq, value, \
             metadata, deleted) VALUES ('tinycloud:key:z:default', 'k', '\\x1e20', 1, \
             '\\x1e20', 0, '\\x1e20', '{}', false)",
        )
        .await
        .unwrap();

        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE current_kv IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let builder = fixture.connect(1).await;
        let build = tokio::spawn(async move {
            builder
                .execute_unprepared(&create_index_sql(&INDEXES[0], DbBackend::Postgres, true))
                .await
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while postgres_index(db, &INDEXES[0]).await.is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "concurrent build for idx_current_kv_invocation never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        let err = Migrator::up(db, Some(steps_before_this() + 1))
            .await
            .unwrap_err();
        writer.rollback().await.unwrap();
        build.await.unwrap().unwrap();

        assert!(!is_missing_non_empty_error(&err), "{err}");
        let text = err.to_string();
        assert!(text.contains("idx_current_kv_invocation"), "{text}");
        assert!(text.contains("still being built"), "{text}");
        assert_eq!(recorded(db).await, 0);
    }

    #[tokio::test]
    async fn postgres_skips_active_build_without_stamping_then_retries_on_next_boot() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_ret_ren_indexes_active_build",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        db.execute_unprepared("ALTER TABLE current_kv DISABLE TRIGGER ALL")
            .await
            .unwrap();
        db.execute_unprepared(
            "INSERT INTO current_kv (space, key, invocation, seq, epoch, epoch_seq, value, \
             metadata, deleted) VALUES ('tinycloud:key:z:default', 'k', '\\x1e20', 1, \
             '\\x1e20', 0, '\\x1e20', '{}', false)",
        )
        .await
        .unwrap();

        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE current_kv IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let builder = fixture.connect(1).await;
        let build = tokio::spawn(async move {
            builder
                .execute_unprepared(
                    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_test_active_kv_build ON current_kv (space)",
                )
                .await
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let started = db
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT to_regclass('idx_test_active_kv_build') IS NOT NULL AS present"
                        .to_string(),
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get::<bool>("", "present")
                .unwrap();
            if started {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "concurrent build never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        let migrator = fixture.connect(1).await;
        let migrated =
            tokio::time::timeout(std::time::Duration::from_secs(5), migrate(&migrator)).await;
        writer.rollback().await.unwrap();
        build.await.unwrap().unwrap();

        migrated
            .expect("migration blocked or deadlocked against active concurrent build")
            .unwrap();
        // Deferred migration must NOT be stamped in seaql_migrations.
        assert_eq!(recorded(db).await, 0);
        assert!(postgres_index(db, &INDEXES[0]).await.is_none());

        // Next boot retries automatically, builds the missing index, and stamps.
        migrate(&migrator).await.unwrap();
        assert_eq!(recorded(db).await, 1);
        assert!(postgres_index(db, &INDEXES[0]).await.unwrap().1);
    }

    #[tokio::test]
    async fn postgres_empty_table_helper_restores_lock_timeout_on_success_and_timeout() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_ret_ren_indexes_lock_timeout_restore",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;

        // Success path restores outer 30s lock_timeout.
        let tx = db.begin().await.unwrap();
        tx.execute_unprepared("SET LOCAL lock_timeout = '30s'")
            .await
            .unwrap();
        let outer = read_lock_timeout(&tx).await.unwrap();
        assert_eq!(outer, "30s");
        assert!(try_create_on_empty_postgres_table(&tx, &INDEXES[0])
            .await
            .unwrap());
        restore_lock_timeout(&tx, &outer).await.unwrap();
        assert_eq!(read_lock_timeout(&tx).await.unwrap(), "30s");
        tx.rollback().await.unwrap();

        // Transient lock-timeout path returns Ok(false) and restores outer 30s lock_timeout.
        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE current_kv IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let migrator = fixture.connect(1).await;
        let tx = migrator.begin().await.unwrap();
        tx.execute_unprepared("SET LOCAL lock_timeout = '30s'")
            .await
            .unwrap();
        let outer = read_lock_timeout(&tx).await.unwrap();
        assert_eq!(outer, "30s");
        let started = std::time::Instant::now();
        let built = try_create_on_empty_postgres_table(&tx, &INDEXES[0])
            .await
            .unwrap();
        assert!(!built);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        restore_lock_timeout(&tx, &outer).await.unwrap();
        assert_eq!(read_lock_timeout(&tx).await.unwrap(), "30s");
        tx.rollback().await.unwrap();
        writer.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn postgres_missing_column_guard_avoids_42703() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_ret_ren_indexes_missing_col",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        db.execute_unprepared("ALTER TABLE renewal_lease DROP COLUMN renewer_epoch")
            .await
            .unwrap();
        let deferred = create_missing_indexes_concurrently_on_postgres(db)
            .await
            .unwrap();
        assert!(deferred.is_empty());

        let manager = SchemaManager::new(db);
        let lease_spec = INDEXES
            .iter()
            .find(|spec| spec.name == "idx_renewal_lease_active_epoch")
            .unwrap();
        match check_postgres_index(&manager, lease_spec).await.unwrap() {
            IndexCheck::OtherIssue(msg) => assert!(msg.contains("renewer_epoch"), "{msg}"),
            _ => panic!("expected OtherIssue for dropped renewer_epoch column"),
        }
    }

    #[tokio::test]
    async fn postgres_retention_and_renewal_indexes_up_reregisters_after_deregistration() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_ret_ren_indexes_reregister",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        migrate(db).await.unwrap();
        seed_current_kv_and_renewal_lease(db).await;
        let oids: Vec<u32> = {
            let mut out = Vec::new();
            for spec in INDEXES {
                out.push(postgres_index(db, spec).await.unwrap().0);
            }
            out
        };

        db.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "DELETE FROM seaql_migrations WHERE version = $1",
            [Migration.name().into()],
        ))
        .await
        .unwrap();
        assert_eq!(recorded(db).await, 0);

        migrate(db).await.unwrap();
        assert_eq!(recorded(db).await, 1);
        for (spec, oid) in INDEXES.iter().zip(oids) {
            let (after_oid, valid, columns, predicate) = postgres_index(db, spec).await.unwrap();
            assert_eq!(after_oid, oid, "{}", spec.name);
            assert!(valid, "{}", spec.name);
            assert_eq!(columns, spec.columns_csv, "{}", spec.name);
            assert_eq!(
                predicate.as_deref(),
                spec.pg_predicate_expr,
                "{}",
                spec.name
            );
        }
    }
}
