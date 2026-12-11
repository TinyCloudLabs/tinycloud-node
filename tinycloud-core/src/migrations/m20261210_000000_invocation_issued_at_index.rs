//! Lock-safe index on `invocation (issued_at)` for bounded read-audit
//! retention sweeps.
//!
//! Operators pre-build this index online on non-empty Postgres deployments
//! outside any transaction:
//! `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_invocation_issued_at ON invocation (issued_at);`
//!
//! On PostgreSQL, `up` inspects `pg_index` first and refuses to run a blocking
//! `CREATE INDEX` (which takes a `SHARE` lock) when `invocation` is non-empty
//! and the index is absent, still building, invalid, or mis-shaped. When the
//! table is empty (fresh install or test schema), or on SQLite / MySQL, `up`
//! creates the index directly.

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

use crate::models::invocation;

#[derive(DeriveMigrationName)]
pub struct Migration;

const INDEX: &str = "idx_invocation_issued_at";

fn create_index() -> IndexCreateStatement {
    Index::create()
        .name(INDEX)
        .table(invocation::Entity)
        .col(invocation::Column::IssuedAt)
        .if_not_exists()
        .to_owned()
}

/// Inspect [`INDEX`] on PostgreSQL. Returns `Ok(true)` when a valid, ready,
/// live plain btree index on `invocation (issued_at)` already exists in
/// `invocation`'s schema, `Ok(false)` when no index of that name exists AND
/// `invocation` is empty, and `Err(DbErr::Migration(_))` whenever operator
/// `CREATE INDEX CONCURRENTLY` action or waiting is required.
async fn postgres_index_present(manager: &SchemaManager<'_>) -> Result<bool, DbErr> {
    let conn = manager.get_connection();
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT c.relkind::text AS kind,
                    COALESCE(i.indrelid = 'invocation'::regclass, false) AS on_table,
                    COALESCE(i.indisvalid AND i.indisready AND i.indislive, false) AS usable,
                    am.amname::text AS method,
                    i.indpred IS NULL AND i.indexprs IS NULL
                        AND i.indnatts = i.indnkeyatts AS plain,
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
                                     AND l.relation = 'invocation'::regclass
                                     AND l.mode = 'ShareUpdateExclusiveLock'))
                    ) AS building
             FROM pg_class c
             LEFT JOIN pg_index i ON i.indexrelid = c.oid
             LEFT JOIN pg_am am ON am.oid = c.relam
             WHERE c.relname = $1
               AND c.relnamespace = (SELECT relnamespace FROM pg_class
                                     WHERE oid = 'invocation'::regclass)",
            [INDEX.into()],
        ))
        .await?;
    let Some(row) = row else {
        let present_row = conn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT EXISTS (SELECT 1 FROM invocation) AS present".to_string(),
            ))
            .await?
            .ok_or_else(|| DbErr::Migration("invocation emptiness probe returned no row".into()))?;
        let non_empty: bool = present_row.try_get("", "present")?;
        if non_empty {
            return Err(DbErr::Migration(format!(
                "invocation is non-empty and {INDEX} is missing. Creating it inside a migration \
                 transaction takes a SHARE lock and blocks writers. Run `CREATE INDEX CONCURRENTLY \
                 IF NOT EXISTS {INDEX} ON invocation (issued_at);` outside any transaction, verify \
                 pg_index.indisvalid is true, and restart."
            )));
        }
        return Ok(false);
    };

    let kind: String = row.try_get("", "kind")?;
    let on_table: bool = row.try_get("", "on_table")?;
    let usable: bool = row.try_get("", "usable")?;
    let method: Option<String> = row.try_get("", "method")?;
    let plain: Option<bool> = row.try_get("", "plain")?;
    let columns: Option<String> = row.try_get("", "columns")?;
    let building: bool = row.try_get("", "building")?;
    let shaped = kind == "i"
        && on_table
        && method.as_deref() == Some("btree")
        && plain == Some(true)
        && columns.as_deref() == Some("issued_at");
    if shaped && usable {
        return Ok(true);
    }
    if shaped && building {
        return Err(DbErr::Migration(format!(
            "{INDEX} is still being built (a CREATE INDEX CONCURRENTLY is in progress). Nothing \
             was applied. Wait for the build to finish, check that pg_index.indisvalid is true, \
             and restart."
        )));
    }
    let problem = if shaped {
        "is not usable (indisvalid, indisready and indislive are not all true: a failed or \
         interrupted CREATE INDEX CONCURRENTLY)"
            .to_string()
    } else {
        format!(
            "is not a plain btree index on invocation (issued_at) \
             (relkind {kind}, on invocation: {on_table}, method {method:?}, \
             columns {columns:?}, no predicate or expressions: {plain:?})"
        )
    };
    Err(DbErr::Migration(format!(
        "{INDEX} {problem}. Nothing was applied. Run `DROP INDEX CONCURRENTLY {INDEX};` then \
         `CREATE INDEX CONCURRENTLY {INDEX} ON invocation (issued_at);`, check \
         pg_index.indisvalid, and restart."
    )))
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let present = match manager.get_database_backend() {
            DbBackend::Postgres => postgres_index_present(manager).await?,
            DbBackend::MySql => manager.has_index("invocation", INDEX).await?,
            DbBackend::Sqlite => false,
        };
        if present {
            return Ok(());
        }
        manager.create_index(create_index()).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_index("invocation", INDEX).await? {
            manager
                .drop_index(
                    Index::drop()
                        .name(INDEX)
                        .table(invocation::Entity)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash;
    use crate::migrations::Migrator;
    use crate::models::{actor, invocation};
    use crate::test_support::{PostgresTestDatabase, PostgresTestSchema};
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectionTrait, Database, DbBackend, DbConn,
        Statement, TransactionTrait,
    };
    use sea_orm_migration::MigratorTrait;
    use time::OffsetDateTime;

    fn position_of(name: &str) -> u32 {
        Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == name)
            .unwrap() as u32
    }

    fn steps_before_this() -> u32 {
        position_of(Migration.name())
    }

    async fn seed_invocation<C: ConnectionTrait>(db: &C, label: &[u8]) {
        let invoker = format!("did:key:{}", hex::encode(hash(label)));
        actor::ActiveModel {
            id: Set(invoker.clone()),
        }
        .insert(db)
        .await
        .unwrap();
        invocation::ActiveModel {
            id: Set(hash(label)),
            invoker: Set(invoker),
            issued_at: Set(OffsetDateTime::now_utc()),
            facts: Set(None),
            serialization: Set(label.to_vec()),
            serialization_format: Set(0),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn migrate(db: &DbConn) -> Result<(), DbErr> {
        crate::db::migrate(&db.clone().into()).await
    }

    async fn postgres_index(db: &DbConn) -> Option<(u32, bool, String)> {
        let row = db
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "SELECT c.oid::int8 AS oid, i.indisvalid AS valid,
                            array_to_string(ARRAY(
                                SELECT a.attname FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                                JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                                ORDER BY k.ord), ',') AS columns
                     FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
                     WHERE i.indrelid = 'invocation'::regclass AND c.relname = '{INDEX}'"
                ),
            ))
            .await
            .unwrap()?;
        Some((
            row.try_get::<i64>("", "oid").unwrap() as u32,
            row.try_get("", "valid").unwrap(),
            row.try_get("", "columns").unwrap(),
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

    #[test]
    fn generated_create_index_statements() {
        assert_eq!(
            create_index().to_string(PostgresQueryBuilder),
            r#"CREATE INDEX IF NOT EXISTS "idx_invocation_issued_at" ON "invocation" ("issued_at")"#
        );
        assert_eq!(
            create_index().to_string(SqliteQueryBuilder),
            r#"CREATE INDEX IF NOT EXISTS "idx_invocation_issued_at" ON "invocation" ("issued_at")"#
        );
        assert_eq!(
            create_index().to_string(MysqlQueryBuilder),
            "CREATE INDEX `idx_invocation_issued_at` ON `invocation` (`issued_at`)"
        );
    }

    #[tokio::test]
    async fn sqlite_fresh_database_creates_and_rolls_back_idx_invocation_issued_at() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);
        assert!(manager.has_index("invocation", INDEX).await.unwrap());

        Migration.down(&manager).await.unwrap();
        assert!(!manager.has_index("invocation", INDEX).await.unwrap());

        Migration.up(&manager).await.unwrap();
        assert!(manager.has_index("invocation", INDEX).await.unwrap());
    }

    #[tokio::test]
    async fn postgres_empty_database_gets_valid_idx_invocation_issued_at() {
        let Some(fixture) =
            PostgresTestSchema::new("postgres_empty_database_gets_valid_idx_invocation_issued_at")
                .await
        else {
            return;
        };
        let (_, valid, columns) = postgres_index(&fixture.conn).await.unwrap();
        assert!(valid);
        assert_eq!(columns, "issued_at");
    }

    #[tokio::test]
    async fn postgres_non_empty_without_index_fails_and_advises_concurrently() {
        let Some(fixture) = PostgresTestSchema::migrated_through(
            "postgres_non_empty_without_index_fails_and_advises_concurrently",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        seed_invocation(db, b"existing-invocation").await;

        let err = migrate(db).await.unwrap_err().to_string();
        assert!(err.contains("CREATE INDEX CONCURRENTLY"), "{err}");
        assert!(err.contains(INDEX), "{err}");
        assert_eq!(recorded(db).await, 0);

        // Once the operator builds the index concurrently, migration succeeds.
        db.execute_unprepared(&format!(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS {INDEX} ON invocation (issued_at)"
        ))
        .await
        .unwrap();
        migrate(db).await.unwrap();
        assert_eq!(recorded(db).await, 1);
        assert!(postgres_index(db).await.unwrap().1);
    }

    #[tokio::test]
    async fn postgres_operator_built_index_is_kept_without_blocking_writers() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_inv_issued_at_operator_kept",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        seed_invocation(db, b"op-built-inv").await;
        db.execute_unprepared(&format!(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS {INDEX} ON invocation (issued_at)"
        ))
        .await
        .unwrap();
        let (oid, valid, _) = postgres_index(db).await.unwrap();
        assert!(valid);

        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE invocation IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let migrator = fixture.connect(1).await;
        let migrated =
            tokio::time::timeout(std::time::Duration::from_secs(5), migrate(&migrator)).await;
        writer.rollback().await.unwrap();
        migrated
            .expect("migration blocked behind open invocation writer")
            .unwrap();

        let (after, valid, columns) = postgres_index(db).await.unwrap();
        assert_eq!(after, oid);
        assert!(valid);
        assert_eq!(columns, "issued_at");
    }

    #[tokio::test]
    async fn postgres_unusable_operator_index_fails_the_migration() {
        for (definition, unset) in [
            ("(issued_at)", Some("indisvalid")),
            ("(issued_at)", Some("indisready")),
            ("(issued_at)", Some("indislive")),
            ("(invoker)", None),
        ] {
            let Some(fixture) = PostgresTestSchema::migrated_through(
                "postgres_inv_unusable_operator_index",
                Some(steps_before_this()),
            )
            .await
            else {
                return;
            };
            let db = &fixture.conn;
            db.execute_unprepared(&format!("CREATE INDEX {INDEX} ON invocation {definition}"))
                .await
                .unwrap();
            if let Some(flag) = unset {
                db.execute_unprepared(&format!(
                    "UPDATE pg_index SET {flag} = false WHERE indexrelid = '{INDEX}'::regclass"
                ))
                .await
                .unwrap();
            }

            let err = migrate(db).await.unwrap_err().to_string();
            assert!(err.contains(INDEX), "{err}");
            assert!(err.contains("DROP INDEX CONCURRENTLY"), "{err}");
            assert_eq!(recorded(db).await, 0);
        }
    }

    #[tokio::test]
    async fn postgres_index_build_in_progress_says_wait() {
        let test = "postgres_inv_index_build_in_progress";
        for restricted in [false, true] {
            let Some(fixture) =
                PostgresTestDatabase::migrated_through(test, Some(steps_before_this())).await
            else {
                return;
            };
            let db = &fixture.conn;
            let schema: String = db
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    "SELECT current_schema() AS s".to_string(),
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get("", "s")
                .unwrap();
            let role = format!("{}_node", fixture.name());

            let writer = db.begin().await.unwrap();
            writer
                .execute_unprepared("LOCK TABLE invocation IN ROW EXCLUSIVE MODE")
                .await
                .unwrap();
            let builder = fixture.connect(1).await;
            let build = tokio::spawn(async move {
                builder
                    .execute_unprepared(&format!(
                        "CREATE INDEX CONCURRENTLY {INDEX} ON invocation (issued_at)"
                    ))
                    .await
            });
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            while postgres_index(db).await.is_none() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "build never started"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert!(!postgres_index(db).await.unwrap().1);

            let migrator = fixture.connect(1).await;
            if restricted {
                for statement in [
                    format!("CREATE ROLE {role} NOLOGIN"),
                    format!("GRANT USAGE, CREATE ON SCHEMA {schema} TO {role}"),
                    format!("GRANT SELECT ON seaql_migrations TO {role}"),
                    format!("SET ROLE {role}"),
                ] {
                    migrator.execute_unprepared(&statement).await.unwrap();
                }
            }
            let error = migrate(&migrator).await.unwrap_err().to_string();
            writer.rollback().await.unwrap();
            build.await.unwrap().unwrap();
            if restricted {
                drop(migrator);
                for statement in [format!("DROP OWNED BY {role}"), format!("DROP ROLE {role}")] {
                    db.execute_unprepared(&statement).await.unwrap();
                }
            }

            assert!(error.contains("still being built"), "{error}");
            assert!(!error.contains("DROP INDEX"), "{error}");
            assert_eq!(recorded(db).await, 0);
            migrate(db).await.unwrap();
            assert_eq!(recorded(db).await, 1);
            assert!(postgres_index(db).await.unwrap().1);
        }
    }
}
