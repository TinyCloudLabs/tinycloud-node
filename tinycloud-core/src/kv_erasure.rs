//! Read-only, rollback-only estimates of due delete erasure. No release or fence API.
use std::collections::{BTreeSet, HashSet};
use std::ops::Bound;

use sea_orm::{ConnectionTrait, DbBackend, DbErr, Statement, TransactionTrait};
use tinycloud_auth::resource::SpaceId;

use crate::{hash::Hash, storage::ImmutableReadStore};

const PAGE: usize = 64;
/// Upper bound on block-store `size` requests issued per dry-run tick.
pub const MAX_BLOBS_PER_TICK: usize = 256;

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

#[derive(Debug, Clone, PartialEq, Eq)]
struct RowPosition {
    due_at: String,
    space: String,
    delete_invocation: Hash,
    key: String,
}

impl RowPosition {
    fn same_delete(&self, other: &Self) -> bool {
        self.space == other.space
            && self.delete_invocation == other.delete_invocation
            && self.key == other.key
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct BlobKey {
    space: String,
    value: Hash,
    generation: i64,
}

#[derive(Debug, Clone)]
struct InProgressRow {
    row: RowPosition,
    blob_after: BlobKey,
}

/// Position of the last due row or in-progress blob counted on a bounded tick.
/// Retained only in the worker's memory.
#[derive(Debug, Clone)]
pub struct DryRunCursor {
    after_row: RowPosition,
    in_progress: Option<InProgressRow>,
}

/// Count one bounded page of due deletes. Database work is rolled back before
/// probing the block store, so neither row locks nor SQLite's transaction span I/O.
/// Both the database scan (`PAGE`) and block-store `size` calls (`MAX_BLOBS_PER_TICK`)
/// are bounded per tick via [`dry_run_with_limits`].
pub async fn dry_run<C, S>(
    conn: &C,
    store: &S,
    cursor: Option<&DryRunCursor>,
) -> Result<(DryRunCounts, Option<DryRunCursor>), DbErr>
where
    C: ConnectionTrait + TransactionTrait,
    S: ImmutableReadStore,
{
    dry_run_with_limits(conn, store, cursor, PAGE, MAX_BLOBS_PER_TICK).await
}

/// Count due deletes bounded by both `row_limit` rows and `blob_limit` block-store
/// `size` requests per tick. Resumes in-progress deleted keys via `DryRunCursor`
/// without double-counting `rows_due`, `tier_*`, or `writes`.
pub async fn dry_run_with_limits<C, S>(
    conn: &C,
    store: &S,
    cursor: Option<&DryRunCursor>,
    row_limit: usize,
    blob_limit: usize,
) -> Result<(DryRunCounts, Option<DryRunCursor>), DbErr>
where
    C: ConnectionTrait + TransactionTrait,
    S: ImmutableReadStore,
{
    if row_limit == 0 || blob_limit == 0 {
        return Err(DbErr::Custom(
            "kv_erasure dry_run limits must be positive".into(),
        ));
    }
    let backend = conn.get_database_backend();
    if backend == DbBackend::MySql {
        return Err(DbErr::Custom("kv_erasure dry_run excludes MySQL".into()));
    }
    let resume_in_progress = cursor.and_then(|c| c.in_progress.as_ref());
    let anchor_row = resume_in_progress
        .map(|ip| &ip.row)
        .or_else(|| cursor.map(|c| &c.after_row));
    let cmp_op = if resume_in_progress.is_some() {
        ">="
    } else {
        ">"
    };

    let tx = conn.begin().await?;
    let estimate = async {
        let sqlite_after = if anchor_row.is_some() {
            format!("AND (due_at, space, delete_invocation, key) {cmp_op} (?, ?, ?, ?)")
        } else {
            String::new()
        };
        if backend == DbBackend::Sqlite {
            // Hold the writer claim only while counting this ordered page, never during stat.
            let update = format!(
                "UPDATE kv_erasure SET attempts=attempts WHERE rowid IN (SELECT rowid FROM kv_erasure WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP {sqlite_after} ORDER BY due_at, space, delete_invocation, key LIMIT {row_limit})"
            );
            if let Some(anchor) = anchor_row {
                tx.execute(Statement::from_sql_and_values(
                    backend,
                    update,
                    [
                        anchor.due_at.clone().into(),
                        anchor.space.clone().into(),
                        anchor.delete_invocation.into(),
                        anchor.key.clone().into(),
                    ],
                ))
                .await?;
            } else {
                tx.execute(Statement::from_string(backend, update)).await?;
            }
        }
        let claim = if backend == DbBackend::Postgres {
            let after = if anchor_row.is_some() {
                format!("AND (due_at, space, delete_invocation, key) {cmp_op} ($1::timestamptz, $2, $3, $4)")
            } else {
                String::new()
            };
            format!(
                "SELECT space, delete_invocation, key, tier, due_at::text AS cursor_due_at FROM kv_erasure WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP {after} ORDER BY due_at, space, delete_invocation, key LIMIT {row_limit} FOR UPDATE SKIP LOCKED"
            )
        } else {
            format!(
                "SELECT space, delete_invocation, key, tier, due_at AS cursor_due_at FROM kv_erasure WHERE released_at IS NULL AND due_at <= CURRENT_TIMESTAMP {sqlite_after} ORDER BY due_at, space, delete_invocation, key LIMIT {row_limit}"
            )
        };
        let due = if let Some(anchor) = anchor_row {
            tx.query_all(Statement::from_sql_and_values(
                backend,
                claim,
                [
                    anchor.due_at.clone().into(),
                    anchor.space.clone().into(),
                    anchor.delete_invocation.into(),
                    anchor.key.clone().into(),
                ],
            ))
            .await?
        } else {
            tx.query_all(Statement::from_string(backend, claim)).await?
        };
        let due_count = due.len();
        let due_full_page = due_count == row_limit;

        let mut counts = DryRunCounts::default();
        let mut released_this_tick: HashSet<(String, String, Hash)> = HashSet::new();
        let mut seen_blobs_this_tick: HashSet<BlobKey> = HashSet::new();
        let mut to_stat: Vec<BlobKey> = Vec::new();
        let mut early_cursor: Option<DryRunCursor> = None;
        let mut last_completed_row: Option<RowPosition> = None;

        for (idx, row) in due.into_iter().enumerate() {
            let row_pos = RowPosition {
                due_at: row.try_get("", "cursor_due_at")?,
                space: row.try_get("", "space")?,
                delete_invocation: row.try_get("", "delete_invocation")?,
                key: row.try_get("", "key")?,
            };
            let tier: String = row.try_get("", "tier")?;
            let resumed = resume_in_progress.filter(|ip| row_pos.same_delete(&ip.row));
            if resumed.is_none() {
                counts.rows_due += 1;
                match tier.as_str() {
                    "free" => counts.tier_free += 1,
                    "paid" => counts.tier_paid += 1,
                    "unknown" => counts.tier_unknown += 1,
                    _ => return Err(DbErr::Custom("invalid kv erasure tier".into())),
                }
            }

            let sql = if backend == DbBackend::Postgres {
                "SELECT w.invocation, w.value, w.generation FROM kv_write w JOIN kv_erasure e ON e.space=w.space AND e.key=w.key WHERE e.space=$1 AND e.delete_invocation=$2 AND e.key=$3 AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.key=w.key AND r.released_at IS NOT NULL) AND (w.seq,w.epoch,w.epoch_seq) <= (e.delete_seq,e.delete_epoch,e.delete_epoch_seq)"
            } else {
                "SELECT w.invocation, w.value, w.generation FROM kv_write w JOIN kv_erasure e ON e.space=w.space AND e.key=w.key WHERE e.space=? AND e.delete_invocation=? AND e.key=? AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.key=w.key AND r.released_at IS NOT NULL) AND (w.seq,w.epoch,w.epoch_seq) <= (e.delete_seq,e.delete_epoch,e.delete_epoch_seq)"
            };
            let mut candidate_blobs: BTreeSet<BlobKey> = BTreeSet::new();
            for write in tx
                .query_all(Statement::from_sql_and_values(
                    backend,
                    sql,
                    [
                        row_pos.space.clone().into(),
                        row_pos.delete_invocation.into(),
                        row_pos.key.clone().into(),
                    ],
                ))
                .await?
            {
                let written_by: Hash = write.try_get("", "invocation")?;
                let value: Hash = write.try_get("", "value")?;
                let generation: i64 = write.try_get("", "generation")?;
                let inserted = released_this_tick.insert((
                    row_pos.space.clone(),
                    row_pos.key.clone(),
                    written_by,
                ));
                if inserted && resumed.is_none() {
                    counts.writes += 1;
                }
                candidate_blobs.insert(BlobKey {
                    space: row_pos.space.clone(),
                    value,
                    generation,
                });
            }

            let range_start = match resumed {
                Some(ip) => Bound::Excluded(&ip.blob_after),
                None => Bound::Unbounded,
            };
            let mut blob_iter = candidate_blobs
                .range::<BlobKey, _>((range_start, Bound::Unbounded))
                .peekable();
            while let Some(blob) = blob_iter.next() {
                if !seen_blobs_this_tick.insert(blob.clone()) {
                    continue;
                }
                let live_sql = if backend == DbBackend::Postgres {
                    "SELECT COUNT(*) AS n FROM current_kv WHERE space=$1 AND value=$2 AND generation=$3 AND deleted=false"
                } else {
                    "SELECT COUNT(*) AS n FROM current_kv WHERE space=? AND value=? AND generation=? AND deleted=false"
                };
                let values = [
                    blob.space.clone().into(),
                    blob.value.into(),
                    blob.generation.into(),
                ];
                let live = tx
                    .query_one(Statement::from_sql_and_values(backend, live_sql, values))
                    .await?
                    .ok_or_else(|| DbErr::Custom("kv live count missing".into()))?;
                if live.try_get::<i64>("", "n")? > 0 {
                    counts.kept_live += 1;
                    continue;
                }
                let history_sql = if backend == DbBackend::Postgres {
                    "SELECT w.key, w.invocation FROM kv_write w WHERE w.space=$1 AND w.value=$2 AND w.generation=$3 AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.key=w.key AND r.released_at IS NOT NULL)"
                } else {
                    "SELECT w.key, w.invocation FROM kv_write w WHERE w.space=? AND w.value=? AND w.generation=? AND NOT EXISTS (SELECT 1 FROM kv_erasure_release r WHERE r.space=w.space AND r.invocation=w.invocation AND r.key=w.key AND r.released_at IS NOT NULL)"
                };
                let values = [
                    blob.space.clone().into(),
                    blob.value.into(),
                    blob.generation.into(),
                ];
                let history = tx
                    .query_all(Statement::from_sql_and_values(backend, history_sql, values))
                    .await?;
                let mut held_by_history = false;
                for hrow in history {
                    let hkey: String = hrow.try_get("", "key")?;
                    let hinv: Hash = hrow.try_get("", "invocation")?;
                    if !released_this_tick.contains(&(blob.space.clone(), hkey, hinv)) {
                        held_by_history = true;
                        break;
                    }
                }
                if held_by_history {
                    counts.kept_history += 1;
                    continue;
                }
                to_stat.push(blob.clone());
                if to_stat.len() >= blob_limit {
                    if blob_iter.peek().is_some() {
                        early_cursor = Some(DryRunCursor {
                            after_row: row_pos.clone(),
                            in_progress: Some(InProgressRow {
                                row: row_pos.clone(),
                                blob_after: blob.clone(),
                            }),
                        });
                    } else if idx + 1 < due_count || due_full_page {
                        early_cursor = Some(DryRunCursor {
                            after_row: row_pos.clone(),
                            in_progress: None,
                        });
                    }
                    break;
                }
            }

            if early_cursor.is_some() {
                break;
            }
            if to_stat.len() >= blob_limit && (idx + 1 < due_count || due_full_page) {
                early_cursor = Some(DryRunCursor {
                    after_row: row_pos.clone(),
                    in_progress: None,
                });
                break;
            }
            last_completed_row = Some(row_pos);
        }

        let next = if early_cursor.is_some() {
            early_cursor
        } else if due_full_page {
            last_completed_row.map(|after_row| DryRunCursor {
                after_row,
                in_progress: None,
            })
        } else {
            None
        };
        Ok((counts, to_stat, next))
    }
    .await;
    // Rollback consumes the transaction and releases its pooled connection
    // before any store stat, including remote S3 HEAD requests.
    tx.rollback().await?;
    let (mut counts, to_stat, next) = estimate?;
    for blob in to_stat {
        let space_id = blob
            .space
            .parse::<SpaceId>()
            .map_err(|_| DbErr::Custom("invalid kv erasure space".into()))?;
        if let Some(bytes) = store
            .size(&space_id, &blob.value, blob.generation)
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
        let query = if backend == DbBackend::Postgres {
            "INSERT INTO kv_write (space,key,invocation,seq,epoch,epoch_seq,value,metadata,generation,size) VALUES ($1,'key',$2,1,$3,1,$4,'{}',0,NULL)"
        } else {
            "INSERT INTO kv_write (space,key,invocation,seq,epoch,epoch_seq,value,metadata,generation,size) VALUES (?,'key',?,1,?,1,?,'{}',0,NULL)"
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
        let query = if backend == DbBackend::Postgres {
            "INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES ($1,$2,'key',decode(repeat('00',32),'hex'),2,$3,2,'unknown','none','no_entry',CURRENT_TIMESTAMP + INTERVAL '7 days',CURRENT_TIMESTAMP - INTERVAL '1 day')"
        } else {
            "INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES (?,?,'key',zeroblob(32),2,?,2,'unknown','none','no_entry',datetime('now','+7 days'),datetime('now','-1 day'))"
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
            "INSERT INTO kv_erasure_release (space,invocation,key_hash,key,released_at) VALUES (?,?,?,'key',NULL)"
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
                "UPDATE kv_erasure_release SET released_at=CURRENT_TIMESTAMP WHERE space=? AND key='key'"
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

    struct CountingStore<S> {
        inner: S,
        size_calls: std::sync::atomic::AtomicUsize,
    }

    impl<S> CountingStore<S> {
        fn new(inner: S) -> Self {
            Self {
                inner,
                size_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn take_size_calls(&self) -> usize {
            self.size_calls
                .swap(0, std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[async_trait::async_trait]
    impl<S: ImmutableReadStore + Sync> ImmutableReadStore for CountingStore<S> {
        type Error = S::Error;
        type Readable = S::Readable;

        async fn contains(
            &self,
            space: &SpaceId,
            id: &Hash,
            generation: i64,
        ) -> Result<bool, Self::Error> {
            self.inner.contains(space, id, generation).await
        }

        async fn read(
            &self,
            space: &SpaceId,
            id: &Hash,
            generation: i64,
        ) -> Result<Option<crate::storage::Content<Self::Readable>>, Self::Error> {
            self.inner.read(space, id, generation).await
        }

        async fn size(
            &self,
            space: &SpaceId,
            id: &Hash,
            generation: i64,
        ) -> Result<Option<u64>, Self::Error> {
            self.size_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.size(space, id, generation).await
        }

        async fn read_range(
            &self,
            space: &SpaceId,
            id: &Hash,
            generation: i64,
            range: crate::storage::ByteRangeSpec,
        ) -> Result<Option<crate::storage::RangeRead<Self::Readable>>, Self::Error> {
            self.inner.read_range(space, id, generation, range).await
        }
    }

    #[tokio::test]
    async fn sqlite_dry_run_resumes_large_history_across_ticks_within_blob_budget() {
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

        let did = DID_METHODS
            .generate(&JWK::generate_ed25519().unwrap(), "key")
            .unwrap();
        let space = SpaceId::new(did, "history".parse().unwrap()).unwrap();
        let inner = MemoryStore::default();
        let epoch = hash(b"epoch");

        let mut expected_bytes = 0u64;
        for i in 0..7u64 {
            let payload = format!("blob-payload-{i:02}-{}", "x".repeat(i as usize));
            expected_bytes += payload.len() as u64;
            let mut staged = HashBuffer::new(Vec::new());
            staged.write_all(payload.as_bytes()).await.unwrap();
            let value = inner.persist(&space, staged, 0).await.unwrap();
            let write_inv = hash(format!("write-{i}").as_bytes());
            let seq = (i + 1) as i64;
            db.execute(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "INSERT INTO kv_write (space,key,invocation,seq,epoch,epoch_seq,value,metadata,generation,size) VALUES (?,'large-key',?,?,?, ?, ?, '{}', 0, NULL)",
                [
                    space.to_string().into(),
                    write_inv.into(),
                    seq.into(),
                    epoch.into(),
                    seq.into(),
                    value.into(),
                ],
            ))
            .await
            .unwrap();
        }
        let del_inv = hash(b"delete-large-key");
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES (?,?,'large-key',zeroblob(32),10,?,10,'paid','none','no_entry',datetime('now','+7 days'),datetime('now','-1 day'))",
            [space.to_string().into(), del_inv.into(), epoch.into()],
        ))
        .await
        .unwrap();

        let store = CountingStore::new(inner);
        let (single, single_next) = dry_run_with_limits(&db, &store, None, 64, 64)
            .await
            .unwrap();
        assert!(single_next.is_none());
        assert_eq!(store.take_size_calls(), 7);
        assert_eq!(
            single,
            DryRunCounts {
                rows_due: 1,
                writes: 7,
                blobs: 7,
                bytes: expected_bytes,
                tier_paid: 1,
                ..Default::default()
            }
        );

        let mut summed = DryRunCounts::default();
        let mut cursor = None;
        let mut ticks = 0;
        loop {
            ticks += 1;
            let (tick_counts, next) = dry_run_with_limits(&db, &store, cursor.as_ref(), 64, 2)
                .await
                .unwrap();
            let calls = store.take_size_calls();
            assert!(calls <= 2, "tick {ticks} executed {calls} stat calls (> 2)");
            if ticks > 1 {
                assert_eq!(tick_counts.rows_due, 0);
                assert_eq!(tick_counts.tier_paid, 0);
                assert_eq!(tick_counts.writes, 0);
            }
            summed.rows_due += tick_counts.rows_due;
            summed.writes += tick_counts.writes;
            summed.blobs += tick_counts.blobs;
            summed.bytes += tick_counts.bytes;
            summed.kept_live += tick_counts.kept_live;
            summed.kept_history += tick_counts.kept_history;
            summed.tier_free += tick_counts.tier_free;
            summed.tier_paid += tick_counts.tier_paid;
            summed.tier_unknown += tick_counts.tier_unknown;
            cursor = next;
            if cursor.is_none() {
                break;
            }
            assert!(ticks < 10, "resume loop did not terminate");
        }
        assert_eq!(ticks, 4);
        assert_eq!(summed, single);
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
                format!("INSERT INTO kv_erasure (space,delete_invocation,key,key_hash,delete_seq,delete_epoch,delete_epoch_seq,tier,tier_source,tier_reason,deadline_at,due_at) VALUES ('space',?,?,X'{key_hash}',1,?,1,?,'none','no_entry',CURRENT_TIMESTAMP, {due})")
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
            "DELETE FROM kv_erasure WHERE key='key-063'",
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
}
