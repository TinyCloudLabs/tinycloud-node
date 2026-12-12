//! Consolidate redundant B-tree indexes on `epoch_order` and PostgreSQL
//! `ability` by reordering their primary keys to subsume their secondary
//! indexes:
//!
//! - `epoch_order` (all backends): change primary key from
//!   `(parent, child, space)` to `(space, parent, child)` and drop
//!   `idx_epoch_order_space_parent_child`.
//! - `ability` (PostgreSQL only): change primary key from
//!   `(resource, ability, delegation)` to `(delegation, ability, resource)` and
//!   drop `idx_ability_delegation_ability`. SQLite keeps `ability`'s original
//!   primary key so `delegations_touching_space` continues to seek `pk-ability`.
//!
//! On non-empty PostgreSQL deployments, operators first build the target
//! unique indexes online via `CREATE UNIQUE INDEX CONCURRENTLY`:
//! - `idx_epoch_order_pk_space_parent_child ON epoch_order (space, parent, child)`
//! - `idx_ability_pk_delegation_ability_resource ON ability (delegation, ability, resource)`
//!
//! `up` inspects `pg_constraint` / `pg_index`, swaps each primary key via
//! `ADD CONSTRAINT ... PRIMARY KEY USING INDEX` (metadata-only swap, no index
//! scan), and drops the subsumed secondary index. On non-empty tables without
//! the pre-built unique index, `up` fails before touching any lock with the
//! exact `CREATE UNIQUE INDEX CONCURRENTLY` command.

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

use crate::{models::abilities, relationships::epoch_order};

#[derive(DeriveMigrationName)]
pub struct Migration;

const EPOCH_ORDER_TABLE: &str = "epoch_order";
const EPOCH_ORDER_TARGET_COLS_CSV: &str = "space,parent,child";
const EPOCH_ORDER_TARGET_COLS_SQL: &str = "space, parent, child";
const EPOCH_ORDER_LEGACY_COLS_CSV: &str = "parent,child,space";
const EPOCH_ORDER_LEGACY_COLS_SQL: &str = "parent, child, space";
const EPOCH_ORDER_PREBUILT_IDX: &str = "idx_epoch_order_pk_space_parent_child";
const EPOCH_ORDER_LEGACY_IDX: &str = "idx_epoch_order_space_parent_child";
const EPOCH_ORDER_PK_NAME: &str = "pk-epoch_order";

const ABILITY_TABLE: &str = "ability";
const ABILITY_TARGET_COLS_CSV: &str = "delegation,ability,resource";
const ABILITY_TARGET_COLS_SQL: &str = "delegation, ability, resource";
const ABILITY_LEGACY_COLS_CSV: &str = "resource,ability,delegation";
const ABILITY_LEGACY_COLS_SQL: &str = "resource, ability, delegation";
const ABILITY_PREBUILT_IDX: &str = "idx_ability_pk_delegation_ability_resource";
const ABILITY_LEGACY_IDX: &str = "idx_ability_delegation_ability";
const ABILITY_PK_NAME: &str = "pk-ability";

struct PgConsolidateSpec {
    table: &'static str,
    target_cols_csv: &'static str,
    target_cols_sql: &'static str,
    prebuilt_idx: &'static str,
    legacy_idx: &'static str,
    target_pk_name: &'static str,
}

fn pg_quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

async fn pg_current_pk(
    conn: &SchemaManagerConnection<'_>,
    table: &str,
) -> Result<Option<(String, String)>, DbErr> {
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT c.conname::text AS conname,
                    array_to_string(ARRAY(
                        SELECT a.attname::text
                        FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                        ORDER BY k.ord
                    ), ',') AS columns
             FROM pg_constraint c
             JOIN pg_index i ON i.indexrelid = c.conindid
             WHERE c.conrelid = $1::regclass AND c.contype = 'p'",
            [table.into()],
        ))
        .await?;
    Ok(match row {
        Some(row) => Some((row.try_get("", "conname")?, row.try_get("", "columns")?)),
        None => None,
    })
}

async fn pg_unique_index_ready(
    manager: &SchemaManager<'_>,
    table: &str,
    index_name: &str,
    cols_csv: &str,
    cols_sql: &str,
) -> Result<bool, DbErr> {
    let conn = manager.get_connection();
    let row = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT c.relkind::text AS kind,
                    COALESCE(i.indrelid = $1::regclass, false) AS on_table,
                    COALESCE(i.indisunique, false) AS is_unique,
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
                                     AND l.relation = $1::regclass
                                     AND l.mode = 'ShareUpdateExclusiveLock'))
                    ) AS building
             FROM pg_class c
             LEFT JOIN pg_index i ON i.indexrelid = c.oid
             LEFT JOIN pg_am am ON am.oid = c.relam
             WHERE c.relname = $2
               AND c.relnamespace = (SELECT relnamespace FROM pg_class
                                     WHERE oid = $1::regclass)",
            [table.into(), index_name.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };

    let kind: String = row.try_get("", "kind")?;
    let on_table: bool = row.try_get("", "on_table")?;
    let is_unique: bool = row.try_get("", "is_unique")?;
    let usable: bool = row.try_get("", "usable")?;
    let method: Option<String> = row.try_get("", "method")?;
    let plain: Option<bool> = row.try_get("", "plain")?;
    let columns: Option<String> = row.try_get("", "columns")?;
    let building: bool = row.try_get("", "building")?;
    let shaped = kind == "i"
        && on_table
        && is_unique
        && method.as_deref() == Some("btree")
        && plain == Some(true)
        && columns.as_deref() == Some(cols_csv);
    if shaped && usable {
        return Ok(true);
    }
    if shaped && building {
        return Err(DbErr::Migration(format!(
            "{index_name} is still being built (a CREATE UNIQUE INDEX CONCURRENTLY is in \
             progress). Nothing was applied. Wait for the build to finish, check that \
             pg_index.indisvalid is true, and restart."
        )));
    }
    let problem = if shaped {
        "is not usable (indisvalid, indisready and indislive are not all true: a failed or \
         interrupted CREATE UNIQUE INDEX CONCURRENTLY)"
            .to_string()
    } else {
        format!(
            "is not a plain unique btree index on {table} ({cols_sql}) \
             (relkind {kind}, on {table}: {on_table}, unique: {is_unique}, method {method:?}, \
             columns {columns:?}, no predicate or expressions: {plain:?})"
        )
    };
    Err(DbErr::Migration(format!(
        "{index_name} {problem}. Nothing was applied. Run `DROP INDEX CONCURRENTLY {index_name};` \
         then `CREATE UNIQUE INDEX CONCURRENTLY {index_name} ON {table} ({cols_sql});`, check \
         pg_index.indisvalid, and restart."
    )))
}

async fn pg_consolidate_pk(
    manager: &SchemaManager<'_>,
    spec: PgConsolidateSpec,
) -> Result<(), DbErr> {
    let conn = manager.get_connection();
    let existing_pk = pg_current_pk(conn, spec.table).await?;
    if let Some((_, ref cols)) = existing_pk {
        if cols == spec.target_cols_csv {
            if manager.has_index(spec.table, spec.legacy_idx).await? {
                conn.execute_unprepared(&format!(
                    "DROP INDEX IF EXISTS {}",
                    pg_quote_ident(spec.legacy_idx)
                ))
                .await?;
            }
            return Ok(());
        }
    }

    let ready = pg_unique_index_ready(
        manager,
        spec.table,
        spec.prebuilt_idx,
        spec.target_cols_csv,
        spec.target_cols_sql,
    )
    .await?;
    if !ready {
        let present_row = conn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "SELECT EXISTS (SELECT 1 FROM {}) AS present",
                    pg_quote_ident(spec.table)
                ),
            ))
            .await?
            .ok_or_else(|| {
                DbErr::Migration(format!("{} emptiness probe returned no row", spec.table))
            })?;
        let non_empty: bool = present_row.try_get("", "present")?;
        if non_empty {
            return Err(DbErr::Migration(format!(
                "{} is non-empty and {} is missing. Building it inside a migration transaction \
                 takes a SHARE lock and blocks writers. Run `CREATE UNIQUE INDEX CONCURRENTLY \
                 IF NOT EXISTS {} ON {} ({});` outside any transaction, verify \
                 pg_index.indisvalid is true, and restart.",
                spec.table, spec.prebuilt_idx, spec.prebuilt_idx, spec.table, spec.target_cols_sql
            )));
        }
        conn.execute_unprepared(&format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS {} ON {} ({})",
            pg_quote_ident(spec.prebuilt_idx),
            pg_quote_ident(spec.table),
            spec.target_cols_sql
        ))
        .await?;
    }

    conn.execute_unprepared(&pg_swap_pk_sql(
        spec.table,
        existing_pk.as_ref().map(|(name, _)| name.as_str()),
        spec.target_pk_name,
        spec.prebuilt_idx,
        spec.legacy_idx,
    ))
    .await?;
    Ok(())
}

/// The primary-key swap as one `DO` block, matching `m20261113_000000`:
/// `lock_timeout` is 500ms for the swap and each attempt is a
/// subtransaction, so a lock timeout releases its locks and retries (three
/// attempts, then the error fails the migration). The caller's setting is
/// restored afterwards.
fn pg_swap_pk_sql(
    table: &str,
    existing_pk: Option<&str>,
    target_pk: &str,
    prebuilt_idx: &str,
    legacy_idx: &str,
) -> String {
    let table = pg_quote_ident(table);
    let drop_existing = existing_pk
        .map(|name| {
            format!(
                "ALTER TABLE {table} DROP CONSTRAINT {};",
                pg_quote_ident(name)
            )
        })
        .unwrap_or_default();
    format!(
        r#"
DO $$
DECLARE previous_timeout text := current_setting('lock_timeout');
BEGIN
    PERFORM set_config('lock_timeout', '500ms', true);
    FOR attempt IN 1..3 LOOP
        BEGIN
            {drop_existing}
            ALTER TABLE {table} ADD CONSTRAINT {} PRIMARY KEY USING INDEX {};
            DROP INDEX IF EXISTS {};
            EXIT;
        EXCEPTION WHEN lock_not_available THEN
            IF attempt = 3 THEN
                RAISE;
            END IF;
            PERFORM pg_sleep(0.1);
        END;
    END LOOP;
    PERFORM set_config('lock_timeout', previous_timeout, true);
END $$;
"#,
        pg_quote_ident(target_pk),
        pg_quote_ident(prebuilt_idx),
        pg_quote_ident(legacy_idx),
    )
}

struct PgRestoreSpec {
    table: &'static str,
    target_cols_csv: &'static str,
    legacy_cols_csv: &'static str,
    legacy_cols_sql: &'static str,
    temp_unique_idx: &'static str,
    pk_name: &'static str,
    recreate_idx_name: &'static str,
    recreate_idx_sql: &'static str,
}

async fn pg_restore_pk(manager: &SchemaManager<'_>, spec: PgRestoreSpec) -> Result<(), DbErr> {
    let conn = manager.get_connection();
    let existing_pk = pg_current_pk(conn, spec.table).await?;
    if let Some((current_name, cols)) = existing_pk {
        if cols == spec.target_cols_csv {
            conn.execute_unprepared(&format!(
                "CREATE UNIQUE INDEX IF NOT EXISTS {} ON {} ({})",
                pg_quote_ident(spec.temp_unique_idx),
                pg_quote_ident(spec.table),
                spec.legacy_cols_sql,
            ))
            .await?;
            conn.execute_unprepared(&format!(
                "ALTER TABLE {} DROP CONSTRAINT {}",
                pg_quote_ident(spec.table),
                pg_quote_ident(&current_name)
            ))
            .await?;
            conn.execute_unprepared(&format!(
                "ALTER TABLE {} ADD CONSTRAINT {} PRIMARY KEY USING INDEX {}",
                pg_quote_ident(spec.table),
                pg_quote_ident(spec.pk_name),
                pg_quote_ident(spec.temp_unique_idx)
            ))
            .await?;
        } else if cols != spec.legacy_cols_csv {
            return Err(DbErr::Migration(format!(
                "unexpected primary key ({cols}) on {} during rollback",
                spec.table
            )));
        }
    }
    conn.execute_unprepared(&format!(
        "CREATE INDEX IF NOT EXISTS {} ON {} ({})",
        pg_quote_ident(spec.recreate_idx_name),
        pg_quote_ident(spec.table),
        spec.recreate_idx_sql,
    ))
    .await?;
    Ok(())
}

async fn sqlite_pk_columns(
    conn: &SchemaManagerConnection<'_>,
    table: &str,
) -> Result<Vec<String>, DbErr> {
    let mut rows = conn
        .query_all(Statement::from_string(
            DbBackend::Sqlite,
            format!("PRAGMA table_info('{table}')"),
        ))
        .await?
        .into_iter()
        .filter_map(|row| {
            let pk = row.try_get::<i64>("", "pk").ok()?;
            if pk > 0 {
                let name = row.try_get::<String>("", "name").ok()?;
                Some((pk, name))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|(pk, _)| *pk);
    Ok(rows.into_iter().map(|(_, name)| name).collect())
}

async fn sqlite_rebuild_epoch_order_on<C: ConnectionTrait>(
    conn: &C,
    pk_cols_sql: &str,
) -> Result<(), DbErr> {
    const TMP: &str = "epoch_order_pk_rebuild";
    conn.execute_unprepared(&format!("DROP TABLE IF EXISTS {TMP}"))
        .await
        .map_err(|e| DbErr::Migration(format!("sqlite_rebuild drop tmp: {e}")))?;
    conn.execute_unprepared(&format!(
        "CREATE TABLE {TMP} (
            parent BLOB NOT NULL,
            child BLOB NOT NULL,
            space TEXT NOT NULL,
            PRIMARY KEY ({pk_cols_sql}),
            FOREIGN KEY (parent, space) REFERENCES epoch (id, space),
            FOREIGN KEY (child, space) REFERENCES epoch (id, space),
            FOREIGN KEY (space) REFERENCES space (id)
        )"
    ))
    .await
    .map_err(|e| DbErr::Migration(format!("sqlite_rebuild create tmp: {e}")))?;
    conn.execute_unprepared(&format!(
        "INSERT INTO {TMP} (parent, child, space) SELECT parent, child, space FROM epoch_order"
    ))
    .await
    .map_err(|e| DbErr::Migration(format!("sqlite_rebuild copy: {e}")))?;
    conn.execute_unprepared("DROP TABLE epoch_order")
        .await
        .map_err(|e| DbErr::Migration(format!("sqlite_rebuild drop epoch_order: {e}")))?;
    conn.execute_unprepared(&format!("ALTER TABLE {TMP} RENAME TO epoch_order"))
        .await
        .map_err(|e| DbErr::Migration(format!("sqlite_rebuild rename: {e}")))?;
    Ok(())
}

async fn sqlite_rebuild_epoch_order(
    conn: &SchemaManagerConnection<'_>,
    pk_cols_sql: &str,
) -> Result<(), DbErr> {
    use sea_orm::TransactionTrait;
    match conn {
        SchemaManagerConnection::Connection(db) => {
            let tx = db.begin().await?;
            sqlite_rebuild_epoch_order_on(&tx, pk_cols_sql).await?;
            tx.commit().await
        }
        SchemaManagerConnection::Transaction(tx) => {
            sqlite_rebuild_epoch_order_on(*tx, pk_cols_sql).await
        }
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        match manager.get_database_backend() {
            DbBackend::Postgres => {
                pg_consolidate_pk(
                    manager,
                    PgConsolidateSpec {
                        table: EPOCH_ORDER_TABLE,
                        target_cols_csv: EPOCH_ORDER_TARGET_COLS_CSV,
                        target_cols_sql: EPOCH_ORDER_TARGET_COLS_SQL,
                        prebuilt_idx: EPOCH_ORDER_PREBUILT_IDX,
                        legacy_idx: EPOCH_ORDER_LEGACY_IDX,
                        target_pk_name: EPOCH_ORDER_PK_NAME,
                    },
                )
                .await?;
                pg_consolidate_pk(
                    manager,
                    PgConsolidateSpec {
                        table: ABILITY_TABLE,
                        target_cols_csv: ABILITY_TARGET_COLS_CSV,
                        target_cols_sql: ABILITY_TARGET_COLS_SQL,
                        prebuilt_idx: ABILITY_PREBUILT_IDX,
                        legacy_idx: ABILITY_LEGACY_IDX,
                        target_pk_name: ABILITY_PK_NAME,
                    },
                )
                .await?;
            }
            DbBackend::Sqlite => {
                let conn = manager.get_connection();
                let pk_cols = sqlite_pk_columns(conn, EPOCH_ORDER_TABLE).await?;
                if pk_cols != ["space", "parent", "child"] {
                    sqlite_rebuild_epoch_order(conn, EPOCH_ORDER_TARGET_COLS_SQL).await?;
                } else if manager
                    .has_index(EPOCH_ORDER_TABLE, EPOCH_ORDER_LEGACY_IDX)
                    .await?
                {
                    manager
                        .drop_index(
                            Index::drop()
                                .name(EPOCH_ORDER_LEGACY_IDX)
                                .table(epoch_order::Entity)
                                .to_owned(),
                        )
                        .await?;
                }
            }
            DbBackend::MySql => {
                let conn = manager.get_connection();
                conn.execute_unprepared(
                    "ALTER TABLE `epoch_order` DROP PRIMARY KEY, ADD PRIMARY KEY (`space`, `parent`, `child`)",
                )
                .await?;
                if manager
                    .has_index(EPOCH_ORDER_TABLE, EPOCH_ORDER_LEGACY_IDX)
                    .await?
                {
                    manager
                        .drop_index(
                            Index::drop()
                                .name(EPOCH_ORDER_LEGACY_IDX)
                                .table(epoch_order::Entity)
                                .to_owned(),
                        )
                        .await?;
                }
            }
        }
        let _ = abilities::Entity;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        match manager.get_database_backend() {
            DbBackend::Postgres => {
                pg_restore_pk(
                    manager,
                    PgRestoreSpec {
                        table: EPOCH_ORDER_TABLE,
                        target_cols_csv: EPOCH_ORDER_TARGET_COLS_CSV,
                        legacy_cols_csv: EPOCH_ORDER_LEGACY_COLS_CSV,
                        legacy_cols_sql: EPOCH_ORDER_LEGACY_COLS_SQL,
                        temp_unique_idx: "idx_epoch_order_pk_legacy_restore",
                        pk_name: EPOCH_ORDER_PK_NAME,
                        recreate_idx_name: EPOCH_ORDER_LEGACY_IDX,
                        recreate_idx_sql: EPOCH_ORDER_TARGET_COLS_SQL,
                    },
                )
                .await?;
                pg_restore_pk(
                    manager,
                    PgRestoreSpec {
                        table: ABILITY_TABLE,
                        target_cols_csv: ABILITY_TARGET_COLS_CSV,
                        legacy_cols_csv: ABILITY_LEGACY_COLS_CSV,
                        legacy_cols_sql: ABILITY_LEGACY_COLS_SQL,
                        temp_unique_idx: "idx_ability_pk_legacy_restore",
                        pk_name: ABILITY_PK_NAME,
                        recreate_idx_name: ABILITY_LEGACY_IDX,
                        recreate_idx_sql: "delegation, ability",
                    },
                )
                .await?;
            }
            DbBackend::Sqlite => {
                let conn = manager.get_connection();
                let pk_cols = sqlite_pk_columns(conn, EPOCH_ORDER_TABLE).await?;
                if pk_cols != ["parent", "child", "space"] {
                    sqlite_rebuild_epoch_order(conn, EPOCH_ORDER_LEGACY_COLS_SQL).await?;
                }
                manager
                    .create_index(
                        Index::create()
                            .name(EPOCH_ORDER_LEGACY_IDX)
                            .table(epoch_order::Entity)
                            .col(epoch_order::Column::Space)
                            .col(epoch_order::Column::Parent)
                            .col(epoch_order::Column::Child)
                            .if_not_exists()
                            .to_owned(),
                    )
                    .await?;
            }
            DbBackend::MySql => {
                let conn = manager.get_connection();
                conn.execute_unprepared(
                    "ALTER TABLE `epoch_order` DROP PRIMARY KEY, ADD PRIMARY KEY (`parent`, `child`, `space`)",
                )
                .await?;
                if !manager
                    .has_index(EPOCH_ORDER_TABLE, EPOCH_ORDER_LEGACY_IDX)
                    .await?
                {
                    manager
                        .create_index(
                            Index::create()
                                .name(EPOCH_ORDER_LEGACY_IDX)
                                .table(epoch_order::Entity)
                                .col(epoch_order::Column::Space)
                                .col(epoch_order::Column::Parent)
                                .col(epoch_order::Column::Child)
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
    use crate::hash::{hash, Hash};
    use crate::migrations::Migrator;
    use crate::models::{actor, delegation, epoch, space};
    use crate::test_support::{PostgresTestDatabase, PostgresTestSchema};
    use crate::types::{Ability, Caveats, Resource, SpaceIdWrap};
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectionTrait, Database, DbBackend, DbConn,
        EntityTrait, Statement, TransactionTrait,
    };
    use sea_orm_migration::MigratorTrait;
    use tinycloud_auth::{
        resolver::DID_METHODS,
        resource::SpaceId,
        ssi::{dids::DIDBuf, jwk::JWK},
    };

    fn steps_before_this() -> u32 {
        Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == Migration.name())
            .unwrap() as u32
    }

    fn test_space_id(name: &str) -> SpaceId {
        let jwk = JWK::generate_ed25519().unwrap();
        let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
        SpaceId::new(did, name.parse().unwrap()).unwrap()
    }

    async fn migrate(db: &DbConn) -> Result<(), DbErr> {
        crate::db::migrate(&db.clone().into()).await
    }

    async fn seed_epoch_order(db: &DbConn) -> (SpaceIdWrap, Hash, Hash) {
        let space = SpaceIdWrap(test_space_id("consolidate-eo"));
        space::Entity::insert(space::ActiveModel {
            id: Set(space.clone()),
        })
        .exec(db)
        .await
        .unwrap();
        let e0 = hash(b"e0");
        let e1 = hash(b"e1");
        epoch::Entity::insert_many([
            epoch::ActiveModel {
                seq: Set(0),
                id: Set(e0),
                space: Set(space.clone()),
            },
            epoch::ActiveModel {
                seq: Set(1),
                id: Set(e1),
                space: Set(space.clone()),
            },
        ])
        .exec(db)
        .await
        .unwrap();
        epoch_order::ActiveModel {
            parent: Set(e0),
            child: Set(e1),
            space: Set(space.clone()),
        }
        .insert(db)
        .await
        .unwrap();
        (space, e0, e1)
    }

    async fn seed_ability(db: &DbConn) -> Hash {
        let actor_did = format!("did:key:{}", hex::encode(hash(b"ability-actor")));
        let _ = actor::ActiveModel {
            id: Set(actor_did.clone()),
        }
        .insert(db)
        .await;
        let del_id = hash(b"ability-delegation");
        delegation::ActiveModel {
            id: Set(del_id),
            delegator: Set(actor_did.clone()),
            delegatee: Set(actor_did),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(b"del".to_vec()),
            serialization_format: Set(0),
            first_seen_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        let space = test_space_id("consolidate-ab");
        let resource: Resource = format!("{space}/kv/k").parse().unwrap();
        let ability =
            <Ability as TryFrom<String>>::try_from("tinycloud.kv/get".to_string()).unwrap();
        abilities::ActiveModel {
            resource: Set(resource),
            ability: Set(ability),
            delegation: Set(del_id),
            caveats: Set(Caveats::default()),
        }
        .insert(db)
        .await
        .unwrap();
        del_id
    }

    async fn pg_pk_cols(db: &DbConn, table: &str) -> Vec<String> {
        let row = db
            .query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT array_to_string(ARRAY(
                    SELECT a.attname::text
                    FROM pg_constraint c
                    JOIN pg_index i ON i.indexrelid = c.conindid
                    JOIN unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord) ON true
                    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                    WHERE c.conrelid = $1::regclass AND c.contype = 'p'
                    ORDER BY k.ord
                 ), ',') AS cols",
                [table.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        let cols: String = row.try_get("", "cols").unwrap();
        cols.split(',').map(str::to_string).collect()
    }

    async fn sqlite_index_names(db: &DbConn, table: &str) -> Vec<String> {
        db.query_all(Statement::from_string(
            DbBackend::Sqlite,
            format!("PRAGMA index_list('{table}')"),
        ))
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.try_get::<String>("", "name").unwrap())
        .collect()
    }

    #[tokio::test]
    async fn sqlite_consolidates_epoch_order_only_and_preserves_ability() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);

        let eo_pk = sqlite_pk_columns(manager.get_connection(), EPOCH_ORDER_TABLE)
            .await
            .unwrap();
        assert_eq!(eo_pk, vec!["space", "parent", "child"]);
        assert!(
            !sqlite_index_names(&db, EPOCH_ORDER_TABLE)
                .await
                .contains(&EPOCH_ORDER_LEGACY_IDX.to_string()),
            "redundant epoch_order secondary index should be dropped on SQLite"
        );

        let ab_pk = sqlite_pk_columns(manager.get_connection(), ABILITY_TABLE)
            .await
            .unwrap();
        assert_eq!(
            ab_pk,
            vec!["resource", "ability", "delegation"],
            "ability PK must remain untouched on SQLite"
        );
        assert!(
            sqlite_index_names(&db, ABILITY_TABLE)
                .await
                .contains(&ABILITY_LEGACY_IDX.to_string()),
            "idx_ability_delegation_ability must remain intact on SQLite"
        );

        // Verify rollback and re-apply preserve data cleanly.
        let (space, e0, e1) = seed_epoch_order(&db).await;
        Migration.down(&manager).await.unwrap();
        assert_eq!(
            sqlite_pk_columns(manager.get_connection(), EPOCH_ORDER_TABLE)
                .await
                .unwrap(),
            vec!["parent", "child", "space"]
        );
        assert!(sqlite_index_names(&db, EPOCH_ORDER_TABLE)
            .await
            .contains(&EPOCH_ORDER_LEGACY_IDX.to_string()));
        Migration.up(&manager).await.unwrap();
        assert_eq!(
            sqlite_pk_columns(manager.get_connection(), EPOCH_ORDER_TABLE)
                .await
                .unwrap(),
            vec!["space", "parent", "child"]
        );
        let row = epoch_order::Entity::find_by_id((e0, e1, space))
            .one(&db)
            .await
            .unwrap();
        assert!(row.is_some());
    }

    #[tokio::test]
    async fn postgres_empty_database_consolidates_both_epoch_order_and_ability() {
        let Some(fixture) = PostgresTestSchema::new(
            "postgres_empty_database_consolidates_both_epoch_order_and_ability",
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        let manager = SchemaManager::new(db);
        assert_eq!(
            pg_pk_cols(db, EPOCH_ORDER_TABLE).await,
            vec!["space", "parent", "child"]
        );
        assert_eq!(
            pg_pk_cols(db, ABILITY_TABLE).await,
            vec!["delegation", "ability", "resource"]
        );
        assert!(!manager
            .has_index(EPOCH_ORDER_TABLE, EPOCH_ORDER_LEGACY_IDX)
            .await
            .unwrap());
        assert!(!manager
            .has_index(ABILITY_TABLE, ABILITY_LEGACY_IDX)
            .await
            .unwrap());

        // Roll back and re-apply cleanly on empty Postgres schema.
        Migration.down(&manager).await.unwrap();
        assert_eq!(
            pg_pk_cols(db, EPOCH_ORDER_TABLE).await,
            vec!["parent", "child", "space"]
        );
        assert_eq!(
            pg_pk_cols(db, ABILITY_TABLE).await,
            vec!["resource", "ability", "delegation"]
        );
        assert!(manager
            .has_index(EPOCH_ORDER_TABLE, EPOCH_ORDER_LEGACY_IDX)
            .await
            .unwrap());
        assert!(manager
            .has_index(ABILITY_TABLE, ABILITY_LEGACY_IDX)
            .await
            .unwrap());

        Migration.up(&manager).await.unwrap();
        assert_eq!(
            pg_pk_cols(db, EPOCH_ORDER_TABLE).await,
            vec!["space", "parent", "child"]
        );
        assert_eq!(
            pg_pk_cols(db, ABILITY_TABLE).await,
            vec!["delegation", "ability", "resource"]
        );
        assert!(!manager
            .has_index(EPOCH_ORDER_TABLE, EPOCH_ORDER_LEGACY_IDX)
            .await
            .unwrap());
        assert!(!manager
            .has_index(ABILITY_TABLE, ABILITY_LEGACY_IDX)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn postgres_non_empty_requires_concurrent_unique_indexes_then_swaps_cleanly() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_consolidate_non_empty_concurrently",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        let (space, e0, e1) = seed_epoch_order(db).await;
        let del_id = seed_ability(db).await;

        // Without pre-built unique index on non-empty epoch_order, migration fails lock-safely.
        let err = migrate(db).await.unwrap_err().to_string();
        assert!(err.contains("CREATE UNIQUE INDEX CONCURRENTLY"), "{err}");
        assert!(err.contains(EPOCH_ORDER_PREBUILT_IDX), "{err}");

        // Build epoch_order unique index; now ability (non-empty) asks for its unique index.
        db.execute_unprepared(&format!(
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS {EPOCH_ORDER_PREBUILT_IDX} \
             ON epoch_order (space, parent, child)"
        ))
        .await
        .unwrap();
        let err = migrate(db).await.unwrap_err().to_string();
        assert!(err.contains("CREATE UNIQUE INDEX CONCURRENTLY"), "{err}");
        assert!(err.contains(ABILITY_PREBUILT_IDX), "{err}");

        // Build ability unique index; now migration completes cleanly and preserves all rows!
        db.execute_unprepared(&format!(
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS {ABILITY_PREBUILT_IDX} \
             ON ability (delegation, ability, resource)"
        ))
        .await
        .unwrap();
        migrate(db).await.unwrap();

        let manager = SchemaManager::new(db);
        assert_eq!(
            pg_pk_cols(db, EPOCH_ORDER_TABLE).await,
            vec!["space", "parent", "child"]
        );
        assert_eq!(
            pg_pk_cols(db, ABILITY_TABLE).await,
            vec!["delegation", "ability", "resource"]
        );
        assert!(!manager
            .has_index(EPOCH_ORDER_TABLE, EPOCH_ORDER_LEGACY_IDX)
            .await
            .unwrap());
        assert!(!manager
            .has_index(ABILITY_TABLE, ABILITY_LEGACY_IDX)
            .await
            .unwrap());
        assert!(epoch_order::Entity::find_by_id((e0, e1, space))
            .one(db)
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            abilities::Entity::find()
                .all(db)
                .await
                .unwrap()
                .into_iter()
                .filter(|r| r.delegation == del_id)
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn postgres_in_progress_unique_index_build_says_wait() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_consolidate_in_progress_wait",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        seed_epoch_order(db).await;

        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared("LOCK TABLE epoch_order IN ROW EXCLUSIVE MODE")
            .await
            .unwrap();
        let builder = fixture.connect(1).await;
        let build = tokio::spawn(async move {
            builder
                .execute_unprepared(&format!(
                    "CREATE UNIQUE INDEX CONCURRENTLY {EPOCH_ORDER_PREBUILT_IDX} \
                     ON epoch_order (space, parent, child)"
                ))
                .await
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let exists = db
                .query_one(Statement::from_string(
                    DbBackend::Postgres,
                    format!(
                        "SELECT 1 FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid \
                         WHERE i.indrelid = 'epoch_order'::regclass \
                           AND c.relname = '{EPOCH_ORDER_PREBUILT_IDX}'"
                    ),
                ))
                .await
                .unwrap()
                .is_some();
            if exists {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "build did not start"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let migrator = fixture.connect(1).await;
        let error = migrate(&migrator).await.unwrap_err().to_string();
        writer.rollback().await.unwrap();
        build.await.unwrap().unwrap();

        assert!(error.contains("still being built"), "{error}");
        assert!(!error.contains("DROP INDEX"), "{error}");

        migrate(db).await.unwrap();
        assert_eq!(
            pg_pk_cols(db, EPOCH_ORDER_TABLE).await,
            vec!["space", "parent", "child"]
        );
    }

    #[test]
    fn pk_swap_bounds_lock_wait_and_restores_setting() {
        let sql = pg_swap_pk_sql(
            EPOCH_ORDER_TABLE,
            Some("old-pk"),
            EPOCH_ORDER_PK_NAME,
            EPOCH_ORDER_PREBUILT_IDX,
            EPOCH_ORDER_LEGACY_IDX,
        );
        let set = sql
            .find("set_config('lock_timeout', '500ms', true)")
            .expect("lock_timeout set");
        let drop = sql.find("DROP CONSTRAINT \"old-pk\"").expect("drop");
        let add = sql.find("PRIMARY KEY USING INDEX").expect("add");
        let restore = sql
            .find("set_config('lock_timeout', previous_timeout, true)")
            .expect("restore");
        assert!(set < drop && drop < add && add < restore, "{sql}");
        assert!(sql.contains("EXCEPTION WHEN lock_not_available"), "{sql}");
        assert!(sql.contains("FOR attempt IN 1..3"), "{sql}");
        assert!(!pg_swap_pk_sql("t", None, "pk", "idx", "legacy").contains("DROP CONSTRAINT"));
    }

    #[tokio::test]
    async fn postgres_pk_swap_times_out_under_a_held_lock_then_retries_cleanly() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_consolidate_pk_swap_lock_timeout",
            Some(steps_before_this()),
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;

        // An open reader holds ACCESS SHARE on epoch_order, which conflicts
        // only with the swap's ACCESS EXCLUSIVE lock.
        let reader = fixture.connect(1).await;
        let reader_tx = reader.begin().await.unwrap();
        reader_tx
            .execute_unprepared("LOCK TABLE epoch_order IN ACCESS SHARE MODE")
            .await
            .unwrap();

        let migrator = fixture.connect(1).await;
        let started = std::time::Instant::now();
        let error = tokio::time::timeout(std::time::Duration::from_secs(30), migrate(&migrator))
            .await
            .expect("swap waits a bounded time")
            .unwrap_err()
            .to_string();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        assert!(error.contains("lock timeout"), "{error}");
        reader_tx.rollback().await.unwrap();

        migrate(db).await.unwrap();
        assert_eq!(
            pg_pk_cols(db, EPOCH_ORDER_TABLE).await,
            vec!["space", "parent", "child"]
        );
        assert_eq!(
            pg_pk_cols(db, ABILITY_TABLE).await,
            vec!["delegation", "ability", "resource"]
        );
        let timeout = db
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_setting('lock_timeout') AS t".to_owned(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<String>("", "t")
            .unwrap();
        assert_eq!(timeout, "0", "session lock_timeout unchanged");
    }
}
