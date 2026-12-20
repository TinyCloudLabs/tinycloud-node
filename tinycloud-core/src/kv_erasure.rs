//! Read-only, rollback-only estimates of due delete erasure. No release or fence API.
use std::collections::HashSet;

use sea_orm::{ConnectionTrait, DbBackend, DbErr, IsolationLevel, Statement, TransactionTrait};
use tinycloud_auth::resource::SpaceId;

use crate::{hash::Hash, storage::ImmutableReadStore};

const PAGE: usize = 64;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DryRunCounts {
    pub rows_due: u64,
    pub writes: u64,
    pub blobs: u64,
    pub bytes: u64,
    pub kept_live: u64,
    pub kept_history: u64,
    pub tier_free: u64,
    pub tier_paid: u64,
    pub tier_unknown: u64,
}

/// Position of the last due row counted on a full page. Retained only in the worker's memory.
#[derive(Debug)]
pub struct DryRunCursor {
    due_at: String,
    space: String,
    delete_invocation: Hash,
    key: String,
    /// The MySQL page order's last column (see [`claim_sql`]); `None` elsewhere.
    key_hash: Option<Vec<u8>>,
}

/// The ordered page of due rows after `cursor`, locked `FOR UPDATE SKIP
/// LOCKED` where the backend has row locks (SQLite takes its writer claim
/// with an UPDATE first).
///
/// MySQL orders the page by `kv_erasure_due` plus the primary key InnoDB
/// appends to it, `(due_at, space, delete_invocation, key_hash)`, so the
/// locking read walks that index and stops at the page: an ORDER BY the
/// index cannot serve would sort, and InnoDB locks every due row it reads
/// for the sort. The cursor's `due_at` is the column cast to text and is
/// cast back for the comparison.
fn claim_sql(backend: DbBackend, after_cursor: bool) -> String {
    match backend {
        DbBackend::Postgres => {
            let after = if after_cursor {
                "AND (due_at, space, delete_invocation, key) > ($1::timestamptz, $2, $3, $4) "
            } else {
                ""
            };
            format!("SELECT space, delete_invocation, key, tier, due_at::text AS cursor_due_at FROM kv_erasure WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP {after}ORDER BY due_at, space, delete_invocation, key LIMIT {PAGE} FOR UPDATE SKIP LOCKED")
        }
        DbBackend::MySql => {
            let after = if after_cursor {
                "AND due_at >= CAST(? AS DATETIME(6)) AND (due_at, space, delete_invocation, key_hash) > (CAST(? AS DATETIME(6)), ?, ?, ?) "
            } else {
                ""
            };
            format!("SELECT space, delete_invocation, `key`, key_hash, tier, CAST(due_at AS CHAR) AS cursor_due_at FROM kv_erasure FORCE INDEX (kv_erasure_due) WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP {after}ORDER BY due_at, space, delete_invocation, key_hash LIMIT {PAGE} FOR UPDATE SKIP LOCKED")
        }
        DbBackend::Sqlite => {
            format!("SELECT space, delete_invocation, key, tier, due_at AS cursor_due_at FROM kv_erasure WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP {}ORDER BY due_at, space, delete_invocation, key LIMIT {PAGE}", sqlite_after(after_cursor))
        }
    }
}

fn sqlite_after(after_cursor: bool) -> &'static str {
    if after_cursor {
        "AND (due_at, space, delete_invocation, key) > (?, ?, ?, ?) "
    } else {
        ""
    }
}

/// The cursor's values in the order [`claim_sql`] binds them.
fn cursor_values(backend: DbBackend, cursor: &DryRunCursor) -> Vec<sea_orm::Value> {
    let mut values = vec![cursor.due_at.clone().into()];
    if backend == DbBackend::MySql {
        values.push(cursor.due_at.clone().into());
        values.push(cursor.space.clone().into());
        values.push(cursor.delete_invocation.into());
        values.push(cursor.key_hash.clone().unwrap_or_default().into());
    } else {
        values.push(cursor.space.clone().into());
        values.push(cursor.delete_invocation.into());
        values.push(cursor.key.clone().into());
    }
    values
}

/// Writes a due row releases: its key's writes up to the delete, less those
/// already released. Placeholders are `$n` on PostgreSQL and `?` elsewhere.
fn writes_sql(backend: DbBackend) -> &'static str {
    match backend {
        DbBackend::Postgres => "SELECT w.invocation, w.value, w.generation FROM kv_write w JOIN kv_erasure e ON e.space=w.space AND e.key=w.key WHERE e.space=$1 AND e.delete_invocation=$2 AND e.key=$3 AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.key=w.key AND r.released_at IS NOT NULL) AND (w.seq,w.epoch,w.epoch_seq) <= (e.delete_seq,e.delete_epoch,e.delete_epoch_seq)",
        DbBackend::MySql => "SELECT w.invocation, w.value, w.generation FROM kv_write w JOIN kv_erasure e ON e.space=w.space AND e.`key`=w.`key` WHERE e.space=? AND e.delete_invocation=? AND e.`key`=? AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.`key`=w.`key` AND r.released_at IS NOT NULL) AND (w.seq,w.epoch,w.epoch_seq) <= (e.delete_seq,e.delete_epoch,e.delete_epoch_seq)",
        DbBackend::Sqlite => "SELECT w.invocation, w.value, w.generation FROM kv_write w JOIN kv_erasure e ON e.space=w.space AND e.key=w.key WHERE e.space=? AND e.delete_invocation=? AND e.key=? AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.key=w.key AND r.released_at IS NOT NULL) AND (w.seq,w.epoch,w.epoch_seq) <= (e.delete_seq,e.delete_epoch,e.delete_epoch_seq)",
    }
}

/// Live current entries still holding a blob.
fn live_sql(backend: DbBackend) -> &'static str {
    match backend {
        DbBackend::Postgres => "SELECT COUNT(*) AS n FROM current_kv WHERE space=$1 AND value=$2 AND generation=$3 AND deleted=false",
        DbBackend::MySql | DbBackend::Sqlite => "SELECT COUNT(*) AS n FROM current_kv WHERE space=? AND value=? AND generation=? AND deleted=false",
    }
}

/// Unreleased writes of a blob, which keep it in history.
fn history_sql(backend: DbBackend) -> &'static str {
    match backend {
        DbBackend::Postgres => "SELECT w.key, w.invocation FROM kv_write w WHERE w.space=$1 AND w.value=$2 AND w.generation=$3 AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.key=w.key AND r.released_at IS NOT NULL)",
        DbBackend::MySql => "SELECT w.`key`, w.invocation FROM kv_write w WHERE w.space=? AND w.value=? AND w.generation=? AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.`key`=w.`key` AND r.released_at IS NOT NULL)",
        DbBackend::Sqlite => "SELECT w.key, w.invocation FROM kv_write w WHERE w.space=? AND w.value=? AND w.generation=? AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.key=w.key AND r.released_at IS NOT NULL)",
    }
}

/// Count one bounded page of due deletes. Database work is rolled back before
/// probing the block store, so neither row locks nor SQLite's transaction span I/O.
/// One delete can have unbounded historical blobs: a 64-row pass does not
/// strictly bound store stat calls. A per-blob resume cursor must be added
/// before production dry_run to bound I/O without undercounting bytes.
pub async fn dry_run<C, S>(
    conn: &C,
    store: &S,
    cursor: Option<&DryRunCursor>,
) -> Result<(DryRunCounts, Option<DryRunCursor>), DbErr>
where
    C: ConnectionTrait + TransactionTrait,
    S: ImmutableReadStore,
{
    let backend = conn.get_database_backend();
    // InnoDB's REPEATABLE READ would also lock the index gaps the page scan
    // crosses, holding up delete recording; READ COMMITTED locks the claimed
    // rows only, as on PostgreSQL.
    let isolation = (backend == DbBackend::MySql).then_some(IsolationLevel::ReadCommitted);
    let tx = conn.begin_with_config(isolation, None).await?;
    let estimate = async {
        if backend == DbBackend::Sqlite {
            // Hold the writer claim only while counting this ordered page, never during stat.
            let update = format!("UPDATE kv_erasure SET attempts=attempts WHERE rowid IN (SELECT rowid FROM kv_erasure WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP {}ORDER BY due_at, space, delete_invocation, key LIMIT {PAGE})", sqlite_after(cursor.is_some()));
            if let Some(cursor) = cursor {
                tx.execute(Statement::from_sql_and_values(
                    backend,
                    update,
                    cursor_values(backend, cursor),
                ))
                .await?;
            } else {
                tx.execute(Statement::from_string(backend, update)).await?;
            }
        }
        let claim = claim_sql(backend, cursor.is_some());
        let due = if let Some(cursor) = cursor {
            tx.query_all(Statement::from_sql_and_values(
                backend,
                claim,
                cursor_values(backend, cursor),
            ))
            .await?
        } else {
            tx.query_all(Statement::from_string(backend, claim)).await?
        };
        let next = if due.len() == PAGE {
            let last = due.last().expect("full page has a last row");
            Some(DryRunCursor {
                due_at: last.try_get("", "cursor_due_at")?,
                space: last.try_get("", "space")?,
                delete_invocation: last.try_get("", "delete_invocation")?,
                key: last.try_get("", "key")?,
                key_hash: if backend == DbBackend::MySql {
                    Some(last.try_get("", "key_hash")?)
                } else {
                    None
                },
            })
        } else {
            None
        };
        let mut counts = DryRunCounts { rows_due: due.len() as u64, ..Default::default() };
        let mut released = HashSet::new();
        let mut blobs = HashSet::new();
        for row in due {
            let space: String = row.try_get("", "space")?;
            let invocation: Hash = row.try_get("", "delete_invocation")?;
            let key: String = row.try_get("", "key")?;
            let tier: String = row.try_get("", "tier")?;
            match tier.as_str() {
                "free" => counts.tier_free += 1,
                "paid" => counts.tier_paid += 1,
                "unknown" => counts.tier_unknown += 1,
                _ => return Err(DbErr::Custom("invalid kv erasure tier".into())),
            }
            let sql = writes_sql(backend);
            for write in tx.query_all(Statement::from_sql_and_values(backend, sql, [space.clone().into(), invocation.into(), key.clone().into()])).await? {
                let written_by: Hash = write.try_get("", "invocation")?;
                let value: Hash = write.try_get("", "value")?;
                let generation: i64 = write.try_get("", "generation")?;
                if released.insert((space.clone(), key.clone(), written_by)) {
                    counts.writes += 1;
                }
                blobs.insert((space.clone(), value, generation));
            }
        }
        let mut to_stat = Vec::new();
        for (space, value, generation) in blobs {
            let live_sql = live_sql(backend);
            let values = [space.clone().into(), value.into(), generation.into()];
            let live = tx.query_one(Statement::from_sql_and_values(backend, live_sql, values)).await?.ok_or_else(|| DbErr::Custom("kv live count missing".into()))?;
            if live.try_get::<i64>("", "n")? > 0 {
                counts.kept_live += 1;
                continue;
            }
            let history_sql = history_sql(backend);
            let values = [space.clone().into(), value.into(), generation.into()];
            let history = tx.query_all(Statement::from_sql_and_values(backend, history_sql, values)).await?;
            let mut held_by_history = false;
            for row in history {
                let key: String = row.try_get("", "key")?;
                let invocation: Hash = row.try_get("", "invocation")?;
                if !released.contains(&(space.clone(), key, invocation)) {
                    held_by_history = true;
                    break;
                }
            }
            if held_by_history {
                counts.kept_history += 1;
                continue;
            }
            to_stat.push((space, value, generation));
        }
        Ok((counts, to_stat, next))
    }.await;
    // Rollback consumes the transaction and releases its pooled connection
    // before any store stat, including remote S3 HEAD requests.
    tx.rollback().await?;
    let (mut counts, to_stat, next) = estimate?;
    for (space, value, generation) in to_stat {
        let space_id = space
            .parse::<SpaceId>()
            .map_err(|_| DbErr::Custom("invalid kv erasure space".into()))?;
        if let Some(bytes) = store
            .size(&space_id, &value, generation)
            .await
            .map_err(|_| DbErr::Custom("kv erasure stat unavailable".into()))?
        {
            counts.blobs += 1;
            counts.bytes += bytes;
        }
    }
    Ok((counts, next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash;
    use crate::migrations::Migrator;
    use crate::storage::{
        memory::MemoryStore, HashBuffer, ImmutableReadStore, ImmutableWriteStore,
    };
    use futures::io::AsyncWriteExt;
    use sea_orm::{ActiveValue::Set, ConnectOptions, Database, EntityTrait};
    use sea_orm_migration::MigratorTrait;
    use sha2::{Digest, Sha256};
    use tinycloud_auth::{resolver::DID_METHODS, ssi::jwk::JWK};

    async fn assert_dry_run_counts(db: &sea_orm::DatabaseConnection) {
        let backend = db.get_database_backend();
        let did = DID_METHODS
            .generate(&JWK::generate_ed25519().unwrap(), "key")
            .unwrap();
        let space = SpaceId::new(did, "files".parse().unwrap()).unwrap();
        let store = MemoryStore::default();
        let mut staged = HashBuffer::new(Vec::new());
        staged.write_all(b"actual stored bytes").await.unwrap();
        let value = store.persist(&space, staged, 0).await.unwrap();
        let invocation = hash(b"delete");
        let epoch = hash(b"epoch");
        let w = hash(b"write");
        if backend == DbBackend::Postgres {
            use crate::models::{
                actor, epoch as epoch_model, invocation as invocation_model, space as space_model,
            };
            use crate::relationships::event_order;
            use crate::types::SpaceIdWrap;
            let actor_id = "did:key:erasure-test".to_owned();
            actor::Entity::insert(actor::ActiveModel {
                id: Set(actor_id.clone()),
            })
            .exec(db)
            .await
            .unwrap();
            space_model::Entity::insert(space_model::ActiveModel {
                id: Set(SpaceIdWrap(space.clone())),
            })
            .exec(db)
            .await
            .unwrap();
            invocation_model::Entity::insert(invocation_model::ActiveModel {
                id: Set(w),
                invoker: Set(actor_id),
                issued_at: Set(time::OffsetDateTime::now_utc()),
                facts: Set(None),
                serialization: Set(vec![1]),
                serialization_format: Default::default(),
            })
            .exec(db)
            .await
            .unwrap();
            epoch_model::Entity::insert(epoch_model::ActiveModel {
                seq: Set(1),
                id: Set(epoch),
                space: Set(SpaceIdWrap(space.clone())),
            })
            .exec(db)
            .await
            .unwrap();
            event_order::Entity::insert(event_order::ActiveModel {
                seq: Set(1),
                epoch: Set(epoch),
                epoch_seq: Set(1),
                event: Set(w),
                space: Set(SpaceIdWrap(space.clone())),
            })
            .exec(db)
            .await
            .unwrap();
        }
        // SQLite also accepts MySQL's backtick quoting of the reserved `key`.
        let query = if backend == DbBackend::Postgres {
            "INSERT INTO kv_write (space,key,invocation,seq,epoch,epoch_seq,value,metadata,generation,size) VALUES ($1,'key',$2,1,$3,1,$4,'{}',0,NULL)"
        } else {
            "INSERT INTO kv_write (space,`key`,invocation,seq,epoch,epoch_seq,value,metadata,generation,size) VALUES (?,'key',?,1,?,1,?,'{}',0,NULL)"
        };
        db.execute(Statement::from_sql_and_values(
            backend,
            query,
            [
                space.to_string().into(),
                w.into(),
                epoch.into(),
                value.into(),
            ],
        ))
        .await
        .unwrap();
        let query = match backend {
            DbBackend::Postgres => "INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES ($1,$2,'key',decode(repeat('00',32),'hex'),2,$3,2,'unknown','none','no_entry',CURRENT_TIMESTAMP + INTERVAL '7 days',CURRENT_TIMESTAMP - INTERVAL '1 day')",
            DbBackend::MySql => "INSERT INTO kv_erasure (space,delete_invocation,`key`,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES (?,?,'key',UNHEX(REPEAT('00',32)),2,?,2,'unknown','none','no_entry',CURRENT_TIMESTAMP + INTERVAL 7 DAY,CURRENT_TIMESTAMP - INTERVAL 1 DAY)",
            DbBackend::Sqlite => "INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES (?,?,'key',zeroblob(32),2,?,2,'unknown','none','no_entry',datetime('now','+7 days'),datetime('now','-1 day'))",
        };
        db.execute(Statement::from_sql_and_values(
            backend,
            query,
            [space.to_string().into(), invocation.into(), epoch.into()],
        ))
        .await
        .unwrap();
        let (result, cursor) = dry_run(db, &store, None).await.unwrap();
        assert!(cursor.is_none());
        assert_eq!(
            result,
            DryRunCounts {
                rows_due: 1,
                writes: 1,
                blobs: 1,
                bytes: 19,
                tier_unknown: 1,
                ..Default::default()
            }
        );
        let marker_sql = if backend == DbBackend::Postgres {
            "INSERT INTO kv_erasure_release (space,invocation,key_hash,key,released_at) VALUES ($1,$2,$3,'key',NULL)"
        } else {
            "INSERT INTO kv_erasure_release (space,invocation,key_hash,`key`,released_at) VALUES (?,?,?,'key',NULL)"
        };
        db.execute(Statement::from_sql_and_values(
            backend,
            marker_sql,
            [
                space.to_string().into(),
                w.into(),
                Sha256::digest(b"key").to_vec().into(),
            ],
        ))
        .await
        .unwrap();
        assert_eq!(dry_run(db, &store, None).await.unwrap().0, result);
        db.execute(Statement::from_sql_and_values(
            backend,
            if backend == DbBackend::Postgres {
                "UPDATE kv_erasure_release SET released_at=CURRENT_TIMESTAMP WHERE space=$1 AND key='key'"
            } else {
                "UPDATE kv_erasure_release SET released_at=CURRENT_TIMESTAMP WHERE space=? AND `key`='key'"
            },
            [space.to_string().into()],
        ))
        .await
        .unwrap();
        assert_eq!(
            dry_run(db, &store, None).await.unwrap().0,
            DryRunCounts {
                rows_due: 1,
                tier_unknown: 1,
                ..Default::default()
            }
        );
        let row = db
            .query_one(Statement::from_string(
                backend,
                "SELECT COUNT(*) AS n FROM kv_erasure_release WHERE released_at IS NOT NULL",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "n").unwrap(), 1);
        let row = db
            .query_one(Statement::from_string(
                backend,
                "SELECT COUNT(*) AS n FROM kv_orphan_candidate WHERE deleting_at IS NOT NULL",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "n").unwrap(), 0);
        assert!(store.contains(&space, &value, 0).await.unwrap());
    }

    async fn assert_dry_run_pages_without_writing(db: &sea_orm::DatabaseConnection) {
        let backend = db.get_database_backend();
        let store = MemoryStore::default();
        for i in 0..65 {
            let due = if backend == DbBackend::Postgres {
                "TIMESTAMPTZ '2000-01-01 00:00:00+00'"
            } else {
                "'2000-01-01 00:00:00'"
            };
            let key = format!("key-{i:03}");
            let key_hash = format!("{i:02x}").repeat(32);
            let sql = if backend == DbBackend::Postgres {
                format!("INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES ('space',$1,$2,decode('{key_hash}','hex'),1,$3,1,$4,'none','no_entry',CURRENT_TIMESTAMP, {due})")
            } else {
                format!("INSERT INTO kv_erasure (space,delete_invocation,`key`,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES ('space',?,?,X'{key_hash}',1,?,1,?,'none','no_entry',CURRENT_TIMESTAMP, {due})")
            };
            let tier = if i == 64 { "paid" } else { "free" };
            db.execute(Statement::from_sql_and_values(
                backend,
                sql,
                [
                    hash(b"delete").into(),
                    key.into(),
                    hash(b"epoch").into(),
                    tier.into(),
                ],
            ))
            .await
            .unwrap();
        }

        let (first, cursor) = dry_run(db, &store, None).await.unwrap();
        assert_eq!(first.rows_due, 64);
        assert_eq!(first.tier_free, 64);
        assert_eq!(first.tier_paid, 0);
        // A claimed row can disappear before the next tick; keyset paging must still advance.
        db.execute(Statement::from_string(
            backend,
            if backend == DbBackend::Postgres {
                "DELETE FROM kv_erasure WHERE key='key-063'"
            } else {
                "DELETE FROM kv_erasure WHERE `key`='key-063'"
            },
        ))
        .await
        .unwrap();
        let (second, end) = dry_run(db, &store, cursor.as_ref()).await.unwrap();
        assert_eq!(second.rows_due, 1);
        assert_eq!(second.tier_paid, 1);
        assert!(end.is_none());
        let (restart, _) = dry_run(db, &store, None).await.unwrap();
        assert_eq!(restart.rows_due, 64);

        let row = db
            .query_one(Statement::from_string(
                backend,
                "SELECT COUNT(*) AS n FROM kv_erasure WHERE released_at IS NULL AND attempts=0",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "n").unwrap(), 64);
    }

    #[tokio::test]
    async fn sqlite_dry_run_pages_past_64_due_rows_without_mutating_them() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_owned()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        assert_dry_run_pages_without_writing(&db).await;
    }

    #[tokio::test]
    async fn postgres_dry_run_pages_past_64_due_rows_without_mutating_them() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_dry_run_pages_past_64_due_rows_without_mutating_them",
        )
        .await
        else {
            return;
        };
        assert_dry_run_pages_without_writing(&fixture.conn).await;
    }

    #[tokio::test]
    async fn sqlite_dry_run_counts_stored_bytes_without_releasing() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_owned()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute(Statement::from_string(
            DbBackend::Sqlite,
            "PRAGMA foreign_keys=OFF",
        ))
        .await
        .unwrap();
        assert_dry_run_counts(&db).await;
    }

    #[tokio::test]
    async fn postgres_dry_run_counts_stored_bytes_without_releasing() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_dry_run_counts_stored_bytes_without_releasing",
        )
        .await
        else {
            return;
        };
        assert_dry_run_counts(&fixture.conn).await;
    }

    #[test]
    fn mysql_statements_quote_key_and_page_by_the_due_index() {
        let first = claim_sql(DbBackend::MySql, false);
        assert_eq!(
            first,
            "SELECT space, delete_invocation, `key`, key_hash, tier, CAST(due_at AS CHAR) AS cursor_due_at \
             FROM kv_erasure FORCE INDEX (kv_erasure_due) \
             WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP \
             ORDER BY due_at, space, delete_invocation, key_hash LIMIT 64 FOR UPDATE SKIP LOCKED"
        );
        let next = claim_sql(DbBackend::MySql, true);
        assert_eq!(
            next,
            "SELECT space, delete_invocation, `key`, key_hash, tier, CAST(due_at AS CHAR) AS cursor_due_at \
             FROM kv_erasure FORCE INDEX (kv_erasure_due) \
             WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP \
             AND due_at >= CAST(? AS DATETIME(6)) \
             AND (due_at, space, delete_invocation, key_hash) > (CAST(? AS DATETIME(6)), ?, ?, ?) \
             ORDER BY due_at, space, delete_invocation, key_hash LIMIT 64 FOR UPDATE SKIP LOCKED"
        );
        let cursor = DryRunCursor {
            due_at: "2000-01-01 00:00:00".into(),
            space: "space".into(),
            delete_invocation: hash(b"delete"),
            key: "key".into(),
            key_hash: Some(vec![7; 32]),
        };
        let binds = cursor_values(DbBackend::MySql, &cursor);
        assert_eq!(binds.len(), next.matches('?').count());
        assert_eq!(binds[0], binds[1]);
        assert_eq!(binds[4], sea_orm::Value::from(vec![7u8; 32]));
        for backend in [DbBackend::Postgres, DbBackend::Sqlite] {
            let sql = claim_sql(backend, true);
            let placeholders = if backend == DbBackend::Postgres {
                sql.matches('$').count()
            } else {
                sql.matches('?').count()
            };
            assert_eq!(cursor_values(backend, &cursor).len(), placeholders, "{sql}");
            assert!(!sql.contains('`'), "{sql}");
        }

        for sql in [
            writes_sql(DbBackend::MySql),
            live_sql(DbBackend::MySql),
            history_sql(DbBackend::MySql),
        ] {
            assert!(!sql.contains('$'), "{sql}");
            // Every `key` column is quoted: it is reserved in MySQL.
            assert_eq!(
                sql.matches("key").count(),
                sql.matches("`key`").count(),
                "{sql}"
            );
        }
        assert_eq!(writes_sql(DbBackend::MySql).matches('?').count(), 3);
        assert_eq!(live_sql(DbBackend::MySql).matches('?').count(), 3);
        assert_eq!(history_sql(DbBackend::MySql).matches('?').count(), 3);
    }

    /// The production `kv_erasure` tables (its MySQL migration) and hand DDL
    /// mirroring the KV tables dry run reads: the full migrator does not run
    /// on MySQL.
    async fn mysql_fixture(test: &str) -> Option<crate::test_support::MySqlTestDatabase> {
        use sea_orm_migration::{MigrationTrait, SchemaManager};

        let fixture = crate::test_support::MySqlTestDatabase::new(
            test,
            &[
                "CREATE TABLE kv_write (
                    space VARCHAR(255) NOT NULL, `key` VARCHAR(255) NOT NULL,
                    invocation VARBINARY(34) NOT NULL, seq BIGINT NOT NULL,
                    epoch VARBINARY(34) NOT NULL, epoch_seq BIGINT NOT NULL,
                    value VARBINARY(34) NOT NULL, metadata TEXT NOT NULL,
                    generation BIGINT NOT NULL DEFAULT 0, size BIGINT NULL,
                    PRIMARY KEY (space, `key`, invocation), INDEX (space, value))",
                "CREATE TABLE current_kv (
                    space VARCHAR(255) NOT NULL, `key` VARCHAR(255) NOT NULL,
                    value VARBINARY(34) NOT NULL, generation BIGINT NOT NULL DEFAULT 0,
                    deleted BOOLEAN NOT NULL DEFAULT FALSE, seq BIGINT NOT NULL DEFAULT 0,
                    PRIMARY KEY (space, `key`), INDEX (space, value))",
                "CREATE TABLE kv_orphan_candidate (
                    space VARCHAR(191) NOT NULL, value VARBINARY(34) NOT NULL,
                    generation BIGINT NOT NULL, created_at DATETIME(6) NOT NULL,
                    deleting_at DATETIME(6) NULL, deletion_bytes BIGINT NULL,
                    PRIMARY KEY (space, value))",
            ],
        )
        .await?;
        crate::migrations::m20261206_000000_kv_erasure_counts::Migration
            .up(&SchemaManager::new(&fixture.conn))
            .await
            .expect("create kv_erasure tables");
        Some(fixture)
    }

    /// Not run in CI (no MySQL service): set `TINYCLOUD_TEST_MYSQL_URL` to a
    /// disposable server.
    #[tokio::test]
    async fn mysql_dry_run_counts_stored_bytes_without_releasing() {
        let Some(fixture) =
            mysql_fixture("mysql_dry_run_counts_stored_bytes_without_releasing").await
        else {
            return;
        };
        assert_dry_run_counts(&fixture.conn).await;
    }

    /// Not run in CI (no MySQL service): set `TINYCLOUD_TEST_MYSQL_URL` to a
    /// disposable server.
    #[tokio::test]
    async fn mysql_dry_run_pages_past_64_due_rows_without_mutating_them() {
        let Some(fixture) =
            mysql_fixture("mysql_dry_run_pages_past_64_due_rows_without_mutating_them").await
        else {
            return;
        };
        assert_dry_run_pages_without_writing(&fixture.conn).await;
    }
}
