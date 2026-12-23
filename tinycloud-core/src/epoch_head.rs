//! TC-1274: per-space head epochs without scanning history.
//!
//! A new epoch's parents are all of its space's current heads: the epochs
//! with no child in `epoch_order`. Finding them with the `epoch` /
//! `epoch_order` anti-join costs O(history) on every write. `epoch_head`
//! caches them instead, and `transact` rewrites a space's rows, under the
//! space's sequence lock, to the one epoch it just appended.
//!
//! The cache is trusted only when it is provably current. Every epoch is
//! appended under the space's sequence lock with
//! `seq = MAX(event_order.seq) + 1` (TC-732), so it outranks every existing
//! epoch, including those appended by releases that never write
//! `epoch_head`. Rows written under the lock are exact at that moment, and
//! the newest epoch is always a head (its child would have a larger `seq`).
//! So the rows are still exact if and only if their largest `seq` is the
//! space's largest. Otherwise the space falls back to the anti-join once and
//! the caller rewrites its rows. Correctness never depends on a backfill
//! having run, or on every writer maintaining the table.
//!
//! Heads are returned in `id` (byte) order. The anti-join had no order, and
//! the parent order only feeds the hash of a new merge epoch; nothing
//! re-derives an epoch hash from its parents.

use std::collections::HashMap;

use sea_orm::error::SqlxError;
use sea_orm::{
    sea_query::{Alias, Expr, JoinType, Order, Query},
    ColumnTrait, ConnectionTrait, DatabaseBackend, DbErr, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, RuntimeErr, Statement, Value,
};

use crate::hash::Hash;
use crate::models::{epoch, epoch_head};
use crate::relationships::{epoch_order, event_order};
use crate::types::SpaceIdWrap;

#[cfg(test)]
mod fused_tests;

/// The next `seq` of `space`: one past its largest `event_order.seq`, or
/// `None` for a space with no events yet. `transact` computes the same value.
async fn next_seq<C: ConnectionTrait>(db: &C, space: &SpaceIdWrap) -> Result<Option<i64>, DbErr> {
    let max = event_order::Entity::find()
        .filter(event_order::Column::Space.eq(space.clone()))
        .select_only()
        .column_as(event_order::Column::Seq.max(), "max_seq")
        .into_tuple::<Option<i64>>()
        .one(db)
        .await?
        .flatten();
    max.map(|seq| {
        seq.checked_add(1)
            .ok_or_else(|| DbErr::Custom(format!("event_order seq overflow in space {}", space.0)))
    })
    .transpose()
}

/// Whether cached heads with these seqs are exact for a space whose next seq
/// is `next` (see the module docs).
fn is_current(cached: &[(Hash, i64)], next: Option<i64>) -> bool {
    match (cached.iter().map(|(_, seq)| *seq).max(), next) {
        (None, None) => true,
        (Some(newest), Some(next)) => newest.checked_add(1) == Some(next),
        _ => false,
    }
}

/// The heads of `spaces` from history: the anti-join `transact` used to run
/// on every write. O(history); with `idx_epoch_order_space_parent_child` it
/// is two index-only range scans per space.
async fn heads_from_history<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceIdWrap],
) -> Result<Vec<(SpaceIdWrap, Hash, i64)>, DbErr> {
    epoch::Entity::find()
        .select_only()
        .left_join(epoch_order::Entity)
        .filter(epoch::Column::Space.is_in(spaces.iter().cloned()))
        .filter(epoch_order::Column::Child.is_null())
        .column(epoch::Column::Space)
        .column(epoch::Column::Id)
        .column(epoch::Column::Seq)
        .order_by_asc(epoch::Column::Space)
        .order_by_asc(epoch::Column::Id)
        .into_tuple::<(SpaceIdWrap, Hash, i64)>()
        .all(db)
        .await
}

async fn cached_heads<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceIdWrap],
) -> Result<HashMap<SpaceIdWrap, Vec<(Hash, i64)>>, DbErr> {
    let mut cached: HashMap<SpaceIdWrap, Vec<(Hash, i64)>> = HashMap::new();
    for row in epoch_head::Entity::find()
        .filter(epoch_head::Column::Space.is_in(spaces.iter().cloned()))
        .order_by_asc(epoch_head::Column::Space)
        .order_by_asc(epoch_head::Column::Id)
        .all(db)
        .await?
    {
        cached.entry(row.space).or_default().push((row.id, row.seq));
    }
    Ok(cached)
}

/// `space`'s next seq (as [`next_seq`]) and its cached heads (as
/// [`cached_heads`]) in one statement (R3): the ungrouped `MAX` subquery keeps
/// its backward index probe, and the outer `LEFT JOIN` yields one row even
/// when nothing is cached.
async fn next_seq_and_cached<C: ConnectionTrait>(
    db: &C,
    space: &SpaceIdWrap,
) -> Result<(Option<i64>, Vec<(Hash, i64)>), DbErr> {
    let max_seq = Alias::new("max_seq");
    let newest = Alias::new("newest");
    let mut max = Query::select();
    max.expr_as(Expr::col(event_order::Column::Seq).max(), max_seq.clone())
        .from(event_order::Entity)
        .and_where(Expr::col(event_order::Column::Space).eq(space.clone()));
    let mut query = Query::select();
    query
        .column((newest.clone(), max_seq.clone()))
        .column((epoch_head::Entity, epoch_head::Column::Id))
        .column((epoch_head::Entity, epoch_head::Column::Seq))
        .from_subquery(max, newest)
        .join(
            JoinType::LeftJoin,
            epoch_head::Entity,
            Expr::col((epoch_head::Entity, epoch_head::Column::Space)).eq(space.clone()),
        )
        .order_by((epoch_head::Entity, epoch_head::Column::Id), Order::Asc);
    let mut next = None;
    let mut cached = Vec::new();
    for row in db
        .query_all(db.get_database_backend().build(&query))
        .await?
    {
        if let Some(seq) = row.try_get::<Option<i64>>("", "max_seq")? {
            next = Some(seq.checked_add(1).ok_or_else(|| {
                DbErr::Custom(format!("event_order seq overflow in space {}", space.0))
            })?);
        }
        if let (Some(id), Some(seq)) = (
            row.try_get::<Option<Hash>>("", "id")?,
            row.try_get::<Option<i64>>("", "seq")?,
        ) {
            cached.push((id, seq));
        }
    }
    Ok((next, cached))
}

/// The heads `transact` builds on, read under the sequence locks of `spaces`.
pub(crate) struct Heads {
    /// The current heads of each space, in `id` order; a space without
    /// epochs is absent.
    pub(crate) parents: HashMap<SpaceIdWrap, Vec<Hash>>,
    /// How many cache rows each space has now (absent: none).
    cached_rows: HashMap<SpaceIdWrap, usize>,
}

type Cached = HashMap<SpaceIdWrap, Vec<(Hash, i64)>>;

/// The next `seq` of each of `spaces` (absent for a space with no events) and
/// the heads `transact` builds on, read under the sequence locks of `spaces`.
///
/// On PostgreSQL the largest `seq` of every space and its cached heads are one
/// statement (TC-4642), where each was a statement of its own. It runs after
/// the sequence locks, as a statement of its own: its snapshot is taken then,
/// so it sees every commit of an earlier holder of a lock. Other backends read
/// one statement per space via [`next_seq_and_cached`].
pub(crate) async fn read<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceIdWrap],
) -> Result<(HashMap<SpaceIdWrap, i64>, Heads), DbErr> {
    if db.get_database_backend() == DatabaseBackend::Postgres {
        let (next_seqs, cached) = read_fused(db, spaces).await?;
        let heads = plan_heads(db, spaces, &next_seqs, cached).await?;
        return Ok((next_seqs, heads));
    }
    let mut next_seqs = HashMap::new();
    let mut cached = Cached::new();
    for space in spaces {
        if cached.contains_key(space) {
            continue;
        }
        let (next, rows) = next_seq_and_cached(db, space).await?;
        if let Some(next) = next {
            next_seqs.insert(space.clone(), next);
        }
        cached.insert(space.clone(), rows);
    }
    let heads = plan_heads(db, spaces, &next_seqs, cached).await?;
    Ok((next_seqs, heads))
}

/// [`read`] on PostgreSQL: one row per cached head, or one row with no head
/// for a space without any. `MAX(seq)` stays an ungrouped scalar subquery per
/// space, which gets the same backward index probe as the standalone query.
/// No cast and no `AS alias(columns)`, so the db pool still classifies it as
/// read-only.
async fn read_fused<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceIdWrap],
) -> Result<(HashMap<SpaceIdWrap, i64>, Cached), DbErr> {
    let mut next_seqs = HashMap::new();
    let mut cached = Cached::new();
    if spaces.is_empty() {
        return Ok((next_seqs, cached));
    }
    let values = (1..=spaces.len())
        .map(|i| format!("(${i})"))
        .collect::<Vec<_>>()
        .join(",");
    let rows = db
        .query_all(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            format!(
                "SELECT v.column1 AS space, \
                 (SELECT MAX(eo.seq) FROM event_order AS eo WHERE eo.space = v.column1) AS max_seq, \
                 h.id AS head_id, h.seq AS head_seq \
                 FROM (VALUES {values}) AS v \
                 LEFT JOIN epoch_head AS h ON h.space = v.column1 \
                 ORDER BY v.column1, h.id"
            ),
            spaces.iter().cloned().map(Value::from),
        ))
        .await?;
    for row in rows {
        let space = row.try_get_by_index::<SpaceIdWrap>(0)?;
        if let Some(max) = row.try_get_by_index::<Option<i64>>(1)? {
            let next = max.checked_add(1).ok_or_else(|| {
                DbErr::Custom(format!("event_order seq overflow in space {}", space.0))
            })?;
            next_seqs.insert(space.clone(), next);
        }
        if let Some(id) = row.try_get_by_index::<Option<Hash>>(2)? {
            let seq = row.try_get_by_index::<i64>(3)?;
            cached.entry(space).or_default().push((id, seq));
        }
    }
    Ok((next_seqs, cached))
}

/// The current heads of each of `spaces`. `next_seqs` holds each space's next
/// seq as `transact` computed it (absent for a space with no events). The
/// caller holds the sequence lock of every space and, after appending one
/// epoch per space, records them with [`advance`].
#[cfg(test)]
pub(crate) async fn current<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceIdWrap],
    next_seqs: &HashMap<SpaceIdWrap, i64>,
) -> Result<Heads, DbErr> {
    let cached = cached_heads(db, spaces).await?;
    plan_heads(db, spaces, next_seqs, cached).await
}

/// The heads of `spaces` given their `cached` rows: the cache where it is
/// provably current, the anti-join for a space where it is not.
async fn plan_heads<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceIdWrap],
    next_seqs: &HashMap<SpaceIdWrap, i64>,
    mut cached: Cached,
) -> Result<Heads, DbErr> {
    let mut parents = HashMap::new();
    let mut cached_rows = HashMap::new();
    let mut stale = Vec::new();
    for space in spaces {
        let rows = cached.remove(space).unwrap_or_default();
        if !rows.is_empty() {
            cached_rows.insert(space.clone(), rows.len());
        }
        if is_current(&rows, next_seqs.get(space).copied()) {
            if !rows.is_empty() {
                parents.insert(space.clone(), rows.into_iter().map(|(id, _)| id).collect());
            }
        } else {
            stale.push(space.clone());
        }
    }
    if !stale.is_empty() {
        for (space, id, _) in heads_from_history(db, &stale).await? {
            parents.entry(space).or_insert_with(Vec::new).push(id);
        }
    }
    Ok(Heads {
        parents,
        cached_rows,
    })
}

/// Everything `transact` appends to the epoch tables: one epoch per space, the
/// edges from its parents, and an ordering row for each of its events.
pub(crate) struct Append {
    pub(crate) epochs: Vec<epoch::Model>,
    pub(crate) epoch_orders: Vec<epoch_order::Model>,
    pub(crate) event_orders: Vec<event_order::Model>,
}

/// Which step of an [`Append`] failed, as far as `transact` tells them apart:
/// the `epoch` insert (any failure the database does not pin on another
/// table's row, see `is_epoch_error`) is the one a retried delegation
/// reconciles; a failed edge or event row and the row-count gate are plain.
pub(crate) enum AppendError {
    Epoch(DbErr),
    Other(DbErr),
}

/// Most bind values one fused statement carries; PostgreSQL allows 65535.
/// Larger appends take the per-table inserts, as before.
const MAX_FUSED_BINDS: usize = 30_000;

/// Expected row counts verified across every CTE of a fused epoch append.
pub(crate) struct AppendExpected {
    pub(crate) epochs: usize,
    pub(crate) head_inserted: usize,
    pub(crate) head_updated: usize,
    pub(crate) orders: usize,
    pub(crate) events: usize,
}

fn push_array(
    binds: &mut Vec<Value>,
    array_type: sea_orm::sea_query::ArrayType,
    items: Vec<Value>,
) -> usize {
    binds.push(Value::Array(array_type, Some(Box::new(items))));
    binds.len()
}

impl Append {
    /// Whether one statement can carry every row: per space 3 binds for the
    /// epoch and 3 for its head, 3 per edge, 5 per event.
    pub(crate) fn fits_one_statement(&self) -> bool {
        self.epochs.len() * 6 + self.epoch_orders.len() * 3 + self.event_orders.len() * 5
            <= MAX_FUSED_BINDS
    }

    /// Build the PostgreSQL CTEs for this append using fixed typed `UNNEST`
    /// shapes, returning the CTE SQL fragments, expected row counts, and any
    /// forked spaces that still require `advance` delete-and-insert.
    pub(crate) fn append_ctes_postgres(
        &self,
        heads: &Heads,
        binds: &mut Vec<Value>,
    ) -> (Vec<String>, AppendExpected, Vec<(SpaceIdWrap, Hash, i64)>) {
        use sea_orm::sea_query::ArrayType;
        let expected_epochs = self.epochs.len();
        let (mut fresh_spaces, mut fresh_ids, mut fresh_seqs) =
            (Vec::new(), Vec::new(), Vec::new());
        let (mut moved_spaces, mut moved_ids, mut moved_seqs) =
            (Vec::new(), Vec::new(), Vec::new());
        let mut forked = Vec::new();
        for epoch in &self.epochs {
            match heads.cached_rows.get(&epoch.space).copied().unwrap_or(0) {
                0 => {
                    fresh_spaces.push(Value::from(epoch.space.clone()));
                    fresh_ids.push(Value::from(epoch.id));
                    fresh_seqs.push(Value::from(epoch.seq));
                }
                1 => {
                    moved_spaces.push(Value::from(epoch.space.clone()));
                    moved_ids.push(Value::from(epoch.id));
                    moved_seqs.push(Value::from(epoch.seq));
                }
                _ => forked.push((epoch.space.clone(), epoch.id, epoch.seq)),
            }
        }
        let fresh_len = fresh_spaces.len();
        let moved_len = moved_spaces.len();
        let order_len = self.epoch_orders.len();
        let event_len = self.event_orders.len();

        let ep_seqs = push_array(
            binds,
            ArrayType::BigInt,
            self.epochs.iter().map(|e| Value::from(e.seq)).collect(),
        );
        let ep_ids = push_array(
            binds,
            ArrayType::Bytes,
            self.epochs.iter().map(|e| Value::from(e.id)).collect(),
        );
        let ep_spaces = push_array(
            binds,
            ArrayType::String,
            self.epochs
                .iter()
                .map(|e| Value::from(e.space.clone()))
                .collect(),
        );
        let mut ctes = vec![
            format!(
                r#"epoch_ins AS (INSERT INTO "epoch" ("seq","id","space") SELECT v."seq",v."id",v."space" FROM UNNEST(${ep_seqs}::bigint[],${ep_ids}::bytea[],${ep_spaces}::text[]) AS v("seq","id","space") RETURNING "id")"#
            ),
            "epoch_done AS (SELECT count(*) AS n FROM epoch_ins)".to_owned(),
        ];
        if fresh_len > 0 {
            let s = push_array(binds, ArrayType::String, fresh_spaces);
            let i = push_array(binds, ArrayType::Bytes, fresh_ids);
            let q = push_array(binds, ArrayType::BigInt, fresh_seqs);
            ctes.push(format!(
                r#"head_ins AS (INSERT INTO "epoch_head" ("space","id","seq") SELECT v."space",v."id",v."seq" FROM epoch_done CROSS JOIN UNNEST(${s}::text[],${i}::bytea[],${q}::bigint[]) AS v("space","id","seq") WHERE epoch_done.n = {expected_epochs} RETURNING 1)"#
            ));
        }
        if moved_len > 0 {
            let s = push_array(binds, ArrayType::String, moved_spaces);
            let i = push_array(binds, ArrayType::Bytes, moved_ids);
            let q = push_array(binds, ArrayType::BigInt, moved_seqs);
            ctes.push(format!(
                r#"head_upd AS (UPDATE "epoch_head" AS h SET "id" = v."id", "seq" = v."seq" FROM epoch_done CROSS JOIN UNNEST(${s}::text[],${i}::bytea[],${q}::bigint[]) AS v("space","id","seq") WHERE h."space" = v."space" AND epoch_done.n = {expected_epochs} RETURNING 1)"#
            ));
        }
        if order_len > 0 {
            let p = push_array(
                binds,
                ArrayType::Bytes,
                self.epoch_orders
                    .iter()
                    .map(|edge| Value::from(edge.parent))
                    .collect(),
            );
            let c = push_array(
                binds,
                ArrayType::Bytes,
                self.epoch_orders
                    .iter()
                    .map(|edge| Value::from(edge.child))
                    .collect(),
            );
            let s = push_array(
                binds,
                ArrayType::String,
                self.epoch_orders
                    .iter()
                    .map(|edge| Value::from(edge.space.clone()))
                    .collect(),
            );
            ctes.push(format!(
                r#"order_ins AS (INSERT INTO "epoch_order" ("parent","child","space") SELECT v."parent",v."child",v."space" FROM epoch_done CROSS JOIN UNNEST(${p}::bytea[],${c}::bytea[],${s}::text[]) AS v("parent","child","space") WHERE epoch_done.n = {expected_epochs} RETURNING 1)"#
            ));
        }
        if event_len > 0 {
            let q = push_array(
                binds,
                ArrayType::BigInt,
                self.event_orders
                    .iter()
                    .map(|ev| Value::from(ev.seq))
                    .collect(),
            );
            let ep = push_array(
                binds,
                ArrayType::Bytes,
                self.event_orders
                    .iter()
                    .map(|ev| Value::from(ev.epoch))
                    .collect(),
            );
            let eq = push_array(
                binds,
                ArrayType::BigInt,
                self.event_orders
                    .iter()
                    .map(|ev| Value::from(ev.epoch_seq))
                    .collect(),
            );
            let ev = push_array(
                binds,
                ArrayType::Bytes,
                self.event_orders
                    .iter()
                    .map(|ev| Value::from(ev.event))
                    .collect(),
            );
            let s = push_array(
                binds,
                ArrayType::String,
                self.event_orders
                    .iter()
                    .map(|ev| Value::from(ev.space.clone()))
                    .collect(),
            );
            ctes.push(format!(
                r#"event_ins AS (INSERT INTO "event_order" ("seq","epoch","epoch_seq","event","space") SELECT v."seq",v."epoch",v."epoch_seq",v."event",v."space" FROM epoch_done CROSS JOIN UNNEST(${q}::bigint[],${ep}::bytea[],${eq}::bigint[],${ev}::bytea[],${s}::text[]) AS v("seq","epoch","epoch_seq","event","space") WHERE epoch_done.n = {expected_epochs} RETURNING 1)"#
            ));
        }
        (
            ctes,
            AppendExpected {
                epochs: expected_epochs,
                head_inserted: fresh_len,
                head_updated: moved_len,
                orders: order_len,
                events: event_len,
            },
            forked,
        )
    }

    pub(crate) fn count_select_exprs(expected: &AppendExpected) -> Vec<String> {
        let count_or_zero = |n: usize, cte: &str, alias: &str| {
            if n > 0 {
                format!("(SELECT count(*)::bigint FROM {cte}) AS {alias}")
            } else {
                format!("0::bigint AS {alias}")
            }
        };
        vec![
            "epoch_done.n::bigint AS epoch_inserted".to_owned(),
            count_or_zero(expected.head_inserted, "head_ins", "head_inserted"),
            count_or_zero(expected.head_updated, "head_upd", "head_updated"),
            count_or_zero(expected.orders, "order_ins", "order_inserted"),
            count_or_zero(expected.events, "event_ins", "event_inserted"),
        ]
    }

    pub(crate) fn verify_counts(
        expected: &AppendExpected,
        row: &sea_orm::QueryResult,
    ) -> Result<(), DbErr> {
        let epoch_inserted = row.try_get::<i64>("", "epoch_inserted")?;
        let head_inserted = row.try_get::<i64>("", "head_inserted")?;
        let head_updated = row.try_get::<i64>("", "head_updated")?;
        let order_inserted = row.try_get::<i64>("", "order_inserted")?;
        let event_inserted = row.try_get::<i64>("", "event_inserted")?;
        if usize::try_from(epoch_inserted) != Ok(expected.epochs) {
            return Err(DbErr::Custom(format!(
                "epoch insert wrote {epoch_inserted} of {} rows",
                expected.epochs
            )));
        }
        if usize::try_from(head_inserted) != Ok(expected.head_inserted) {
            return Err(DbErr::Custom(format!(
                "epoch_head insert wrote {head_inserted} of {} rows",
                expected.head_inserted
            )));
        }
        if usize::try_from(head_updated) != Ok(expected.head_updated) {
            return Err(DbErr::Custom(format!(
                "epoch_head update wrote {head_updated} of {} rows",
                expected.head_updated
            )));
        }
        if usize::try_from(order_inserted) != Ok(expected.orders) {
            return Err(DbErr::Custom(format!(
                "epoch_order insert wrote {order_inserted} of {} rows",
                expected.orders
            )));
        }
        if usize::try_from(event_inserted) != Ok(expected.events) {
            return Err(DbErr::Custom(format!(
                "event_order insert wrote {event_inserted} of {} rows",
                expected.events
            )));
        }
        Ok(())
    }

    /// PostgreSQL: the `epoch` rows, each space's `epoch_head` row, the
    /// `epoch_order` edges and the `event_order` rows in ONE statement
    /// (TC-4642), verifying every CTE's written row count (caller must run in
    /// a transaction so a mismatch rolls back the whole statement).
    ///
    /// The epoch insert comes first: `epoch_done` counts what it returned, and
    /// every other insert selects from that one row, so none of them starts
    /// before the epoch insert has finished and a duplicate epoch is the error
    /// reported, as it was when the epoch was its own statement. They also
    /// write only if it inserted every epoch asked for; otherwise the
    /// statement writes nothing else and the append fails. Every foreign key
    /// is checked at the end of the statement, after all rows are in.
    /// The head follows `advance`: a space with no cached row inserts one, a
    /// space with one cached row updates it. A space with several cached rows
    /// (a fork) keeps `advance`'s delete-and-insert, after the statement.
    /// The caller holds every space's sequence lock, and `heads` was read after
    /// it, so the cached row counts are exact.
    pub(crate) async fn save_fused<C: ConnectionTrait>(
        self,
        db: &C,
        heads: &Heads,
    ) -> Result<(), AppendError> {
        let mut binds: Vec<Value> = Vec::new();
        let (ctes, expected, forked) = self.append_ctes_postgres(heads, &mut binds);
        let selects = Self::count_select_exprs(&expected).join(", ");
        let row = db
            .query_one(Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                format!("WITH {} SELECT {selects} FROM epoch_done", ctes.join(", ")),
                binds,
            ))
            .await
            .map_err(|error| {
                if is_epoch_error(&error) {
                    AppendError::Epoch(error)
                } else {
                    AppendError::Other(error)
                }
            })?
            .ok_or_else(|| {
                AppendError::Other(DbErr::Custom(
                    "a write statement returned no row".to_string(),
                ))
            })?;
        Self::verify_counts(&expected, &row).map_err(AppendError::Other)?;
        advance(db, heads, forked).await.map_err(AppendError::Other)
    }

    pub(crate) fn map_fused_error(error: DbErr) -> AppendError {
        if is_epoch_error(&error) {
            AppendError::Epoch(error)
        } else {
            AppendError::Other(error)
        }
    }
}

/// Whether a failed fused append is reported as the `epoch` insert failing,
/// as the separate `epoch` insert's every error was (`TxError::EpochInsert`:
/// the delegation path's reconcile and its classifier-miss metric, the "epoch
/// insert failed" log). It is, unless the database names a row of another
/// table as the one that failed: a lost connection, a statement timeout
/// (57014) or a cancel cannot be told apart from the epoch insert failing and
/// stay one, and so do the duplicate primary key (`pk-epoch`) and the foreign
/// key to `space`. A failed `epoch_order` or `event_order` row, which was
/// plain `TxError::Db`, still is.
fn is_epoch_error(error: &DbErr) -> bool {
    let (DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(error)))
    | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(error)))) = error
    else {
        return true;
    };
    error.constraint() == Some("pk-epoch")
        || !matches!(error.table(), Some(table) if table != "epoch")
}

/// Record each `(space, id, seq)` as its space's only head: the epoch just
/// appended, whose parents were all of the space's heads. One statement per
/// space in the usual case of one cached row.
pub(crate) async fn advance<C: ConnectionTrait>(
    db: &C,
    heads: &Heads,
    appended: Vec<(SpaceIdWrap, Hash, i64)>,
) -> Result<(), DbErr> {
    for (space, id, seq) in appended {
        match heads.cached_rows.get(&space).copied().unwrap_or(0) {
            0 => insert(db, [(space, id, seq)]).await?,
            1 => {
                epoch_head::Entity::update_many()
                    .col_expr(epoch_head::Column::Id, Expr::value(id))
                    .col_expr(epoch_head::Column::Seq, Expr::value(seq))
                    .filter(epoch_head::Column::Space.eq(space))
                    .exec(db)
                    .await?;
            }
            _ => replace(db, std::slice::from_ref(&space), [(space.clone(), id, seq)]).await?,
        }
    }
    Ok(())
}

async fn insert<C: ConnectionTrait>(
    db: &C,
    heads: impl IntoIterator<Item = (SpaceIdWrap, Hash, i64)>,
) -> Result<(), DbErr> {
    let rows = heads
        .into_iter()
        .map(|(space, id, seq)| epoch_head::ActiveModel {
            space: sea_orm::Set(space),
            id: sea_orm::Set(id),
            seq: sea_orm::Set(seq),
        })
        .collect::<Vec<_>>();
    if !rows.is_empty() {
        epoch_head::Entity::insert_many(rows).exec(db).await?;
    }
    Ok(())
}

/// Make `heads` (`(space, id, seq)`) the only cached heads of `spaces`.
async fn replace<C: ConnectionTrait>(
    db: &C,
    spaces: &[SpaceIdWrap],
    heads: impl IntoIterator<Item = (SpaceIdWrap, Hash, i64)>,
) -> Result<(), DbErr> {
    epoch_head::Entity::delete_many()
        .filter(epoch_head::Column::Space.is_in(spaces.iter().cloned()))
        .exec(db)
        .await?;
    insert(db, heads).await
}

/// Backfill one space: if its cached heads are not provably current, rewrite
/// them from history. Returns whether it rewrote them. The caller holds the
/// space's sequence lock.
pub(crate) async fn repair<C: ConnectionTrait>(db: &C, space: &SpaceIdWrap) -> Result<bool, DbErr> {
    let spaces = std::slice::from_ref(space);
    let next = next_seq(db, space).await?;
    let cached = cached_heads(db, spaces)
        .await?
        .remove(space)
        .unwrap_or_default();
    if is_current(&cached, next) {
        return Ok(false);
    }
    let heads = heads_from_history(db, spaces).await?;
    replace(db, spaces, heads).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::migrate;
    use crate::hash::hash;
    use crate::keys::StaticSecret;
    use crate::kv_sync::tests::{host, run, sqlite_db, Op, Owner, TestDb};
    use crate::migrations::Migrator;
    use crate::models::space;
    use crate::storage::memory::MemoryStore;
    use crate::test_support::{PostgresTestDatabase, PostgresTestSchema};
    use crate::SpaceDatabase;
    use sea_orm::{DatabaseConnection, TransactionTrait};
    use sea_orm_migration::MigratorTrait;
    use tinycloud_auth::resource::SpaceId;

    async fn postgres_db(fixture: &PostgresTestSchema) -> TestDb {
        SpaceDatabase::new(
            fixture.connect(15).await,
            MemoryStore::default(),
            StaticSecret::new([0u8; 32].to_vec()).unwrap(),
        )
        .await
        .unwrap()
    }

    fn wrap(space: &SpaceId) -> SpaceIdWrap {
        SpaceIdWrap(space.clone())
    }

    /// The cached heads of `space`, in id order.
    async fn cached(db: &DatabaseConnection, space: &SpaceId) -> Vec<Hash> {
        cached_heads(db, &[wrap(space)])
            .await
            .unwrap()
            .remove(&wrap(space))
            .unwrap_or_default()
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    /// The true heads of `space`, from history, in id order.
    async fn truth(db: &DatabaseConnection, space: &SpaceId) -> Vec<Hash> {
        heads_from_history(db, &[wrap(space)])
            .await
            .unwrap()
            .into_iter()
            .map(|(_, id, _)| id)
            .collect()
    }

    /// The epoch with the largest seq in `space`.
    async fn newest(db: &DatabaseConnection, space: &SpaceId) -> epoch::Model {
        epoch::Entity::find()
            .filter(epoch::Column::Space.eq(wrap(space)))
            .order_by_desc(epoch::Column::Seq)
            .one(db)
            .await
            .unwrap()
            .unwrap()
    }

    /// The parents recorded for `child`, in id order.
    async fn parents_of(db: &DatabaseConnection, space: &SpaceId, child: Hash) -> Vec<Hash> {
        let mut parents: Vec<Hash> = epoch_order::Entity::find()
            .filter(epoch_order::Column::Space.eq(wrap(space)))
            .filter(epoch_order::Column::Child.eq(child))
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .map(|edge| edge.parent)
            .collect();
        parents.sort();
        parents
    }

    /// Append an epoch the way a release without `epoch_head` (v1.20.x)
    /// does: `epoch`, `epoch_order` and `event_order` rows only.
    async fn old_writer_append(
        db: &DatabaseConnection,
        space: &SpaceId,
        parents: &[Hash],
        seq: i64,
        tag: &str,
    ) -> Hash {
        let id = hash(format!("tc1274-old-writer-epoch-{tag}").as_bytes());
        epoch::Entity::insert(epoch::ActiveModel {
            seq: sea_orm::Set(seq),
            id: sea_orm::Set(id),
            space: sea_orm::Set(wrap(space)),
        })
        .exec(db)
        .await
        .unwrap();
        for parent in parents {
            epoch_order::Entity::insert(epoch_order::ActiveModel {
                parent: sea_orm::Set(*parent),
                child: sea_orm::Set(id),
                space: sea_orm::Set(wrap(space)),
            })
            .exec(db)
            .await
            .unwrap();
        }
        event_order::Entity::insert(event_order::ActiveModel {
            seq: sea_orm::Set(seq),
            epoch: sea_orm::Set(id),
            epoch_seq: sea_orm::Set(0),
            event: sea_orm::Set(hash(format!("tc1274-old-writer-event-{tag}").as_bytes())),
            space: sea_orm::Set(wrap(space)),
        })
        .exec(db)
        .await
        .unwrap();
        id
    }

    /// After every write the cache holds exactly the epoch just appended,
    /// which is also the only head in history, and that epoch's parent is the
    /// previous head.
    async fn heads_follow_every_write(db: &TestDb) {
        let conn = db.connection();
        let owner = Owner::generate();
        host(db, &owner).await;
        let mut previous = Vec::new();
        for (round, key) in ["a", "b", "a", "c"].into_iter().enumerate() {
            run(db, &owner, &[Op::Put(key, b"value")]).await;
            let head = newest(conn, &owner.space).await;
            assert_eq!(head.seq, round as i64);
            assert_eq!(
                cached(conn, &owner.space).await,
                vec![head.id],
                "round {round}"
            );
            assert_eq!(
                truth(conn, &owner.space).await,
                vec![head.id],
                "round {round}"
            );
            assert_eq!(parents_of(conn, &owner.space, head.id).await, previous);
            previous = vec![head.id];
        }
    }

    #[tokio::test]
    async fn sqlite_heads_follow_every_write() {
        heads_follow_every_write(&sqlite_db().await).await;
    }

    #[tokio::test]
    async fn postgres_heads_follow_every_write() {
        let Some(fixture) = PostgresTestSchema::new("postgres_heads_follow_every_write").await
        else {
            return;
        };
        heads_follow_every_write(&postgres_db(&fixture).await).await;
    }

    /// A release that does not maintain `epoch_head` appends several epochs,
    /// ending in a fork (two epochs with the same parent and seq, as
    /// concurrent pre-TC-732 writers left). The next new-release write must
    /// take exactly the history's heads as parents, in id order, not the
    /// stale cached head, and leave only itself cached.
    async fn old_writer_history_with_a_fork_is_detected(db: &TestDb) {
        let conn = db.connection();
        let owner = Owner::generate();
        host(db, &owner).await;
        run(db, &owner, &[Op::Put("a", b"new release")]).await;
        let first = newest(conn, &owner.space).await;
        assert_eq!(cached(conn, &owner.space).await, vec![first.id]);

        let second = old_writer_append(conn, &owner.space, &[first.id], 1, "second").await;
        let third = old_writer_append(conn, &owner.space, &[second], 2, "third").await;
        let fork_a = old_writer_append(conn, &owner.space, &[third], 3, "fork-a").await;
        let fork_b = old_writer_append(conn, &owner.space, &[third], 3, "fork-b").await;
        let mut fork = vec![fork_a, fork_b];
        fork.sort();
        assert_eq!(truth(conn, &owner.space).await, fork);
        assert_eq!(
            cached(conn, &owner.space).await,
            vec![first.id],
            "cache is stale"
        );

        let tx = conn.begin().await.unwrap();
        let (next, heads) = read(&tx, &[wrap(&owner.space)]).await.unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(next, HashMap::from([(wrap(&owner.space), 4)]));
        assert_eq!(
            heads.parents.get(&wrap(&owner.space)),
            Some(&fork),
            "id order"
        );

        run(db, &owner, &[Op::Put("b", b"new release again")]).await;
        let merge = newest(conn, &owner.space).await;
        assert_eq!(merge.seq, 4);
        assert_eq!(parents_of(conn, &owner.space, merge.id).await, fork);
        assert_eq!(cached(conn, &owner.space).await, vec![merge.id]);
        assert_eq!(truth(conn, &owner.space).await, vec![merge.id]);
    }

    #[tokio::test]
    async fn sqlite_old_writer_history_with_a_fork_is_detected() {
        old_writer_history_with_a_fork_is_detected(&sqlite_db().await).await;
    }

    #[tokio::test]
    async fn postgres_old_writer_history_with_a_fork_is_detected() {
        let Some(fixture) =
            PostgresTestSchema::new("postgres_old_writer_history_with_a_fork_is_detected").await
        else {
            return;
        };
        old_writer_history_with_a_fork_is_detected(&postgres_db(&fixture).await).await;
    }

    /// Writers in two node processes (separate pools and in-process locks)
    /// race on one space. The history stays one chain and the cache ends
    /// holding exactly its single head.
    #[tokio::test]
    async fn postgres_concurrent_writers_keep_exactly_one_head() {
        let Some(fixture) =
            PostgresTestSchema::new("postgres_concurrent_writers_keep_exactly_one_head").await
        else {
            return;
        };
        let nodes = [postgres_db(&fixture).await, postgres_db(&fixture).await];
        let owner = std::sync::Arc::new(Owner::generate());
        host(&nodes[0], &owner).await;
        const WRITES: usize = 24;
        let writes = (0..WRITES).map(|i| {
            let db = nodes[i % 2].clone();
            let owner = owner.clone();
            async move {
                let key = format!("k{i}");
                run(&db, &owner, &[Op::Put(&key, b"v")]).await;
            }
        });
        futures::future::join_all(writes).await;

        let conn = nodes[0].connection();
        let head = newest(conn, &owner.space).await;
        assert_eq!(head.seq, WRITES as i64 - 1);
        assert_eq!(truth(conn, &owner.space).await, vec![head.id]);
        assert_eq!(cached(conn, &owner.space).await, vec![head.id]);
        let edges = epoch_order::Entity::find()
            .filter(epoch_order::Column::Space.eq(wrap(&owner.space)))
            .all(conn)
            .await
            .unwrap();
        assert_eq!(edges.len(), WRITES - 1, "one chain, no fork");
    }

    /// A database upgraded from v1.20.6 has history but an empty cache.
    /// Repair makes every space's cache exact, including a forked space, and
    /// a second pass changes nothing.
    async fn repair_fills_upgraded_history_once(db: &TestDb) {
        let conn = db.connection();
        let (linear, forked) = (Owner::generate(), Owner::generate());
        for owner in [&linear, &forked] {
            host(db, owner).await;
            run(db, owner, &[Op::Put("a", b"1")]).await;
            run(db, owner, &[Op::Put("b", b"2")]).await;
        }
        let base = newest(conn, &forked.space).await;
        old_writer_append(conn, &forked.space, &[base.id], 2, "upgrade-fork-a").await;
        old_writer_append(conn, &forked.space, &[base.id], 2, "upgrade-fork-b").await;
        // As left by v1.20.6, which has no epoch_head.
        epoch_head::Entity::delete_many().exec(conn).await.unwrap();
        let empty = HostedNoHistory::new(db).await;

        for (owner, expected) in [(&linear.space, true), (&forked.space, true)] {
            assert!(cached(conn, owner).await.is_empty());
            assert_eq!(db.repair_epoch_heads(owner).await.unwrap(), expected);
            assert_eq!(cached(conn, owner).await, truth(conn, owner).await);
        }
        assert_eq!(cached(conn, &forked.space).await.len(), 2);
        assert!(
            !db.repair_epoch_heads(&empty.0).await.unwrap(),
            "nothing to do"
        );
        for owner in [&linear.space, &forked.space] {
            let before = cached(conn, owner).await;
            assert!(!db.repair_epoch_heads(owner).await.unwrap(), "idempotent");
            assert_eq!(cached(conn, owner).await, before);
        }
        // A write on the backfilled fork merges both heads and leaves one.
        let fork = cached(conn, &forked.space).await;
        run(db, &forked, &[Op::Put("merge", b"3")]).await;
        let merge = newest(conn, &forked.space).await;
        assert_eq!(parents_of(conn, &forked.space, merge.id).await, fork);
        assert_eq!(cached(conn, &forked.space).await, vec![merge.id]);
    }

    /// A hosted space with no writes yet.
    struct HostedNoHistory(SpaceId);

    impl HostedNoHistory {
        async fn new(db: &TestDb) -> Self {
            let owner = Owner::generate();
            host(db, &owner).await;
            Self(owner.space)
        }
    }

    #[tokio::test]
    async fn sqlite_repair_fills_upgraded_history_once() {
        repair_fills_upgraded_history_once(&sqlite_db().await).await;
    }

    #[tokio::test]
    async fn postgres_repair_fills_upgraded_history_once() {
        let Some(fixture) =
            PostgresTestSchema::new("postgres_repair_fills_upgraded_history_once").await
        else {
            return;
        };
        repair_fills_upgraded_history_once(&postgres_db(&fixture).await).await;
    }

    /// The backfill and writers on another node interleave on one space,
    /// starting from a stale cache. Every repair runs under the space's
    /// lock, so the cache ends exact.
    #[tokio::test]
    async fn postgres_repair_concurrent_with_writers_ends_exact() {
        let Some(fixture) =
            PostgresTestSchema::new("postgres_repair_concurrent_with_writers_ends_exact").await
        else {
            return;
        };
        let (writer, backfill) = (postgres_db(&fixture).await, postgres_db(&fixture).await);
        let owner = std::sync::Arc::new(Owner::generate());
        host(&writer, &owner).await;
        run(&writer, &owner, &[Op::Put("seed", b"v")]).await;
        epoch_head::Entity::delete_many()
            .exec(writer.connection())
            .await
            .unwrap();

        let writes = {
            let owner = owner.clone();
            async move {
                for i in 0..12 {
                    let key = format!("k{i}");
                    run(&writer, &owner, &[Op::Put(&key, b"v")]).await;
                }
                writer
            }
        };
        let repairs = async {
            let mut repaired = 0;
            for _ in 0..12 {
                repaired += backfill.repair_epoch_heads(&owner.space).await.unwrap() as usize;
                tokio::task::yield_now().await;
            }
            repaired
        };
        let (writer, _) = tokio::join!(writes, repairs);

        let conn = writer.connection();
        let head = newest(conn, &owner.space).await;
        assert_eq!(head.seq, 12);
        assert_eq!(truth(conn, &owner.space).await, vec![head.id]);
        assert_eq!(cached(conn, &owner.space).await, vec![head.id]);
    }

    /// Upgrading a v1.20.6 database, with history and with the operator's
    /// online `epoch_order (space, parent, child)` index (TC-1274 PR A)
    /// already built, adds the empty table at boot; the backfill and the next
    /// write then pick the history's exact heads.
    #[tokio::test]
    async fn postgres_v1_20_6_upgrade_with_operator_index() {
        let test = "postgres_v1_20_6_upgrade_with_operator_index";
        let v1_20_6 = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == "m20261007_010000_database_identity_fence")
            .unwrap() as u32
            + 1;
        let Some(fixture) = PostgresTestDatabase::migrated_through(test, Some(v1_20_6)).await
        else {
            return;
        };
        let conn = &fixture.conn;
        let (linear, forked) = (Owner::generate(), Owner::generate());
        for owner in [&linear, &forked] {
            space::Entity::insert(space::ActiveModel {
                id: sea_orm::Set(wrap(&owner.space)),
            })
            .exec(conn)
            .await
            .unwrap();
            let root =
                old_writer_append(conn, &owner.space, &[], 0, &format!("{}-0", owner.space)).await;
            old_writer_append(
                conn,
                &owner.space,
                &[root],
                1,
                &format!("{}-1", owner.space),
            )
            .await;
        }
        let base = newest(conn, &forked.space).await;
        old_writer_append(conn, &forked.space, &[base.id], 2, "v1206-fork-a").await;
        old_writer_append(conn, &forked.space, &[base.id], 2, "v1206-fork-b").await;
        conn.execute_unprepared(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_epoch_order_space_parent_child \
             ON epoch_order (space, parent, child)",
        )
        .await
        .unwrap();
        conn.execute_unprepared(
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_epoch_order_pk_space_parent_child \
             ON epoch_order (space, parent, child)",
        )
        .await
        .unwrap();

        migrate(&conn.clone().into()).await.unwrap();

        let db: TestDb = SpaceDatabase::new(
            fixture.connect(15).await,
            MemoryStore::default(),
            StaticSecret::new([0u8; 32].to_vec()).unwrap(),
        )
        .await
        .unwrap();
        assert!(db.repair_epoch_heads(&linear.space).await.unwrap());
        assert_eq!(
            cached(conn, &linear.space).await,
            truth(conn, &linear.space).await
        );
        let fork = truth(conn, &forked.space).await;
        assert_eq!(fork.len(), 2);
        // The forked space is left to its next write (no backfill yet).
        run(&db, &forked, &[Op::Put("after", b"upgrade")]).await;
        let merge = newest(conn, &forked.space).await;
        assert_eq!(parents_of(conn, &forked.space, merge.id).await, fork);
        assert_eq!(cached(conn, &forked.space).await, vec![merge.id]);
    }

    #[tokio::test]
    async fn backfill_pages_every_space_in_id_order() {
        let db = sqlite_db().await;
        let mut spaces = Vec::new();
        for _ in 0..5 {
            let owner = Owner::generate();
            host(&db, &owner).await;
            spaces.push(owner.space);
        }
        spaces.sort_by_key(|space| space.to_string());
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let page = db
                .epoch_head_backfill_page(after.as_ref(), 2)
                .await
                .unwrap();
            if page.is_empty() {
                break;
            }
            assert!(page.len() <= 2);
            after = page.last().cloned();
            seen.extend(page);
        }
        assert_eq!(seen, spaces);
    }

    #[test]
    fn cache_is_current_only_when_it_holds_the_newest_seq() {
        let id = hash(b"head");
        assert!(is_current(&[], None), "no history, nothing cached");
        assert!(!is_current(&[], Some(1)), "history, nothing cached");
        assert!(!is_current(&[(id, 0)], None), "cached heads, no history");
        assert!(is_current(&[(id, 4)], Some(5)));
        assert!(!is_current(&[(id, 3)], Some(5)), "another writer appended");
        assert!(is_current(&[(id, 2), (hash(b"fork"), 4)], Some(5)));
        assert!(!is_current(&[(id, i64::MAX)], Some(i64::MIN)));
    }
}
