//! Revocations pulled from a replication peer before the delegation they
//! revoke (or the control grant they cite as proof) is stored here.
//!
//! A peer's log can deliver a revocation before its target: the target may
//! come later from another peer, or after a long outage. The revocation's
//! signature is checked when it is pulled; the rest of its standing (is the
//! revoker allowed to revoke this delegation?) needs the delegation, so it is
//! checked when the delegation is stored. Until then the signed bytes are kept
//! here, keyed by the content hash of the delegation they wait for. Storing
//! that delegation applies the revocation in the same transaction
//! ([`settle`]), so the delegation is never stored without it. A revocation
//! whose revoker turns out not to be allowed to revoke the delegation is
//! dropped then, and the delegation stays valid.
//!
//! The four columns are the whole table: no DID, space, owner or resource
//! column, so `space_purge_table_inventory` needs no classification. The
//! signed bytes are the same bytes a `revocation` row stores.

use sea_orm::{
    entity::prelude::*, sea_query::OnConflict, ConnectionTrait, DatabaseBackend, QueryOrder,
};
use time::OffsetDateTime;

use crate::events::Revocation;
use crate::hash::{hash, Hash};
use crate::models::revocation;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "pending_revocation")]
pub struct Model {
    /// The content hash of the signed revocation bytes.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Hash,
    /// The delegation it waits for: its target as the revocation names it,
    /// or the control grant it cites as proof once the target is stored.
    #[sea_orm(indexed)]
    pub awaiting: Hash,
    /// The signed revocation bytes, as pulled.
    pub serialization: Vec<u8>,
    /// When this host first kept it. The revoker's control grant, if any, is
    /// checked for its validity window at this time.
    pub received_at: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

/// Most revocations kept at once. Past it a revocation is not kept: the
/// replication puller retries it as a pending entry.
pub const MAX_PENDING_REVOCATIONS: u64 = 100_000;

/// Most revocations kept for one delegation. Past it a revocation is not
/// kept, as past [`MAX_PENDING_REVOCATIONS`]. Storing a delegation settles
/// the rows kept for its stored id and for its canonical hash, so this bounds
/// the work [`settle`] adds to the transaction that stores it.
pub const MAX_PENDING_PER_DELEGATION: u64 = 16;

/// The first key of the PostgreSQL transaction advisory locks that order
/// keeping a revocation with storing the delegation it waits for. It differs
/// from the first key of every other two-key advisory lock this crate takes.
pub(crate) const LOCK_NAMESPACE: i32 = 1_413_698_385;

/// The second key of the lock for the delegation `awaiting`. Storing a
/// delegation takes the locks of its stored id and canonical hash shared, in
/// the statement that writes its actors; keeping a revocation, or moving it
/// to wait for another delegation, takes the lock of that delegation
/// exclusive and then checks whether the delegation is stored. So either the
/// keeper sees the delegation, or the delegation's transaction sees the kept
/// row. Locks are per delegation, so a keeper only waits for (and only
/// delays) transactions storing the delegation it waits for; two delegations
/// whose keys collide only share a lock.
pub(crate) fn lock_key(awaiting: &Hash) -> i32 {
    let digest = awaiting.as_ref();
    let mut key = [0u8; 4];
    let n = digest.len().min(4);
    key[..n].copy_from_slice(&digest[..n]);
    i32::from_be_bytes(key)
}

/// The shared locks of `count` keys, bound as parameters from `$first`, as a
/// materialized CTE of one row.
pub(crate) fn shared_guard_cte(first: usize, count: usize) -> String {
    let keys = (first..first + count)
        .map(|index| format!("(${index}::int4)"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "pending_revocation_guard AS MATERIALIZED (SELECT \
         count(pg_advisory_xact_lock_shared({LOCK_NAMESPACE}, keys.k)) \
         FROM (VALUES {keys}) AS keys(k))"
    )
}

/// Take the exclusive lock of the delegation `awaiting` (PostgreSQL only).
pub(crate) async fn lock<C: ConnectionTrait>(db: &C, awaiting: &Hash) -> Result<(), DbErr> {
    if db.get_database_backend() == DatabaseBackend::Postgres {
        db.execute(sea_orm::Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            format!("SELECT pg_advisory_xact_lock({LOCK_NAMESPACE}, $1::int4)"),
            [lock_key(awaiting).into()],
        ))
        .await?;
    }
    Ok(())
}

/// What a revocation waits for, checked under that delegation's lock: `None`
/// once nothing it needs is missing. A revocation waits first for its target,
/// then for its proof, so this takes at most two locks.
async fn awaited_locked<C: ConnectionTrait>(
    db: &C,
    info: &crate::util::RevocationInfo,
) -> Result<Option<Hash>, DbErr> {
    let mut locked: Vec<Hash> = Vec::new();
    loop {
        let Some(awaiting) = revocation::awaited_delegation(db, info).await? else {
            return Ok(None);
        };
        if db.get_database_backend() != DatabaseBackend::Postgres
            || locked.contains(&awaiting)
            || locked.len() >= 2
        {
            return Ok(Some(awaiting));
        }
        // Read committed: the check after the lock sees a delegation whose
        // transaction held it.
        lock(db, &awaiting).await?;
        locked.push(awaiting);
    }
}

/// What [`keep`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// Kept (or already kept); `pending` revocations are kept now.
    Kept { pending: u64 },
    /// Nothing it needs is missing: its target and proof are stored.
    NotAwaiting,
    /// [`MAX_PENDING_REVOCATIONS`] are kept already.
    Full,
    /// [`MAX_PENDING_PER_DELEGATION`] are kept already for the delegation it
    /// waits for.
    FullForDelegation,
    /// This backend does not keep revocations (MySQL, see [`keep`]).
    Unsupported,
}

/// Keep `revocation`, whose signature the caller checked, until the
/// delegation it waits for is stored. Runs in its own write transaction,
/// which takes no lock before the [`lock_key`] lock of that delegation.
///
/// MySQL is refused: it has no equivalent of the PostgreSQL advisory locks
/// that order keeping with storing the delegation (and no SQLite writer
/// lock), so a revocation kept there could miss a delegation stored at the
/// same time. On MySQL the caller retries the revocation as a pending entry.
pub(crate) async fn keep<C: ConnectionTrait>(
    db: &C,
    revocation: &Revocation,
    now: OffsetDateTime,
) -> Result<Keep, DbErr> {
    if db.get_database_backend() == DatabaseBackend::MySql {
        return Ok(Keep::Unsupported);
    }
    let Some(awaiting) = awaited_locked(db, &revocation.0).await? else {
        return Ok(Keep::NotAwaiting);
    };
    let id = hash(revocation.serialized_bytes());
    let pending = count(db).await?;
    if Entity::find_by_id(id).one(db).await?.is_some() {
        return Ok(Keep::Kept { pending });
    }
    if pending >= MAX_PENDING_REVOCATIONS {
        return Ok(Keep::Full);
    }
    // Under the lock of `awaiting` (PostgreSQL) or the writer lock (SQLite),
    // so this count cannot grow before the insert.
    if awaiting_count(db, awaiting).await? >= MAX_PENDING_PER_DELEGATION {
        return Ok(Keep::FullForDelegation);
    }
    match Entity::insert(ActiveModel {
        id: sea_orm::ActiveValue::Set(id),
        awaiting: sea_orm::ActiveValue::Set(awaiting),
        serialization: sea_orm::ActiveValue::Set(revocation.serialized_bytes().to_vec()),
        received_at: sea_orm::ActiveValue::Set(now),
    })
    .on_conflict(OnConflict::column(Column::Id).do_nothing().to_owned())
    .exec_without_returning(db)
    .await
    {
        Ok(_) | Err(DbErr::RecordNotInserted) => {}
        Err(error) => return Err(error),
    }
    Ok(Keep::Kept {
        pending: pending + 1,
    })
}

/// How many revocations are kept.
pub(crate) async fn count<C: ConnectionTrait>(db: &C) -> Result<u64, DbErr> {
    Entity::find().count(db).await
}

async fn awaiting_count<C: ConnectionTrait>(db: &C, awaiting: Hash) -> Result<u64, DbErr> {
    Entity::find()
        .filter(Column::Awaiting.eq(awaiting))
        .count(db)
        .await
}

/// Delete the revocations kept before `cutoff` (all of them when `cutoff` is
/// `None`). Returns how many were deleted.
pub(crate) async fn prune<C: ConnectionTrait>(
    db: &C,
    cutoff: Option<OffsetDateTime>,
) -> Result<u64, DbErr> {
    let mut delete = Entity::delete_many();
    if let Some(cutoff) = cutoff {
        delete = delete.filter(Column::ReceivedAt.lt(cutoff));
    }
    Ok(delete.exec(db).await?.rows_affected)
}

/// Delete the revocations waiting for the delegation `ids` (its stored id
/// and its canonical hash), which was refused for good: it can never be
/// stored, so they can never apply. Returns how many were deleted.
pub(crate) async fn forget<C: ConnectionTrait>(db: &C, ids: &[Hash]) -> Result<u64, DbErr> {
    Ok(Entity::delete_many()
        .filter(Column::Awaiting.is_in(ids.iter().copied()))
        .exec(db)
        .await?
        .rows_affected)
}

/// Whether a revocation kept here waits for one of `ids`, as an expression
/// for a statement that already runs (see `delegation::save`).
pub(crate) fn awaits_statement(ids: &[Hash]) -> sea_orm::sea_query::SimpleExpr {
    Expr::exists(
        sea_orm::sea_query::Query::select()
            .expr(Expr::val(1))
            .from(Entity)
            .and_where(Expr::col(Column::Awaiting).is_in(ids.iter().copied()))
            .to_owned(),
    )
}

/// The delegation `ids` (its stored id and its canonical hash) was stored in
/// this transaction, with its abilities and parents: apply each revocation
/// waiting for it. One whose revoker may revoke it is stored as a
/// `revocation` row; one still waiting for its control grant waits for that
/// instead, unless that grant has [`MAX_PENDING_PER_DELEGATION`] kept
/// already; any other is dropped, and the delegation stays valid. At most
/// twice [`MAX_PENDING_PER_DELEGATION`] rows wait for `ids`. Returns how many
/// were applied.
pub(crate) async fn settle<C: ConnectionTrait>(db: &C, ids: &[Hash]) -> Result<u64, DbErr> {
    let rows = Entity::find()
        .filter(Column::Awaiting.is_in(ids.iter().copied()))
        .order_by_asc(Column::Id)
        .all(db)
        .await?;
    let (mut applied, mut dropped) = (0, 0);
    for row in rows {
        let Some(revocation) = decode(&row.serialization) else {
            // Rows are written only from bytes that decoded, so this needs
            // a changed decoder; logged like the other drops below.
            tracing::info!("a kept revocation no longer decodes; it is dropped");
            Entity::delete_by_id(row.id).exec(db).await?;
            dropped += 1;
            continue;
        };
        let info = revocation.0.clone();
        let mut verdict =
            revocation::process_pending(db, revocation.clone(), row.received_at).await;
        let mut next = None;
        if matches!(verdict, Err(revocation::Error::InvalidRevocation(_))) {
            // Still waiting, now for its control grant, as in `keep`.
            next = awaited_locked(db, &info).await?;
            if next.is_none() {
                // Nothing is missing (the grant may have been stored while
                // this transaction waited for its lock): check it again.
                verdict = revocation::process_pending(db, revocation, row.received_at).await;
            }
        }
        match (verdict, next) {
            (Ok(_), _) => {
                Entity::delete_by_id(row.id).exec(db).await?;
                applied += 1;
            }
            (Err(revocation::Error::Db(error)), _) => return Err(error),
            (Err(revocation::Error::InvalidRevocation(_)), Some(next)) if next == row.awaiting => {}
            (Err(revocation::Error::InvalidRevocation(_)), Some(next))
                if awaiting_count(db, next).await? < MAX_PENDING_PER_DELEGATION =>
            {
                Entity::update_many()
                    .col_expr(Column::Awaiting, Expr::value(next))
                    .filter(Column::Id.eq(row.id))
                    .exec(db)
                    .await?;
            }
            (Err(revocation::Error::InvalidRevocation(_)), Some(_)) => {
                tracing::info!(
                    "a kept revocation waits for a control grant that has the most kept \
                     revocations already; it is dropped"
                );
                Entity::delete_by_id(row.id).exec(db).await?;
                dropped += 1;
            }
            (Err(revocation::Error::InvalidRevocation(_)), None) => {
                tracing::info!(
                    "a kept revocation does not apply to the delegation it waited for; \
                     it is dropped and the delegation stays valid"
                );
                Entity::delete_by_id(row.id).exec(db).await?;
                dropped += 1;
            }
        }
    }
    crate::telemetry::observe_pending_revocations(
        crate::telemetry::PendingRevocationOutcome::Applied,
        applied,
    );
    crate::telemetry::observe_pending_revocations(
        crate::telemetry::PendingRevocationOutcome::Dropped,
        dropped,
    );
    Ok(applied)
}

fn decode(bytes: &[u8]) -> Option<Revocation> {
    let parsed = tinycloud_auth::authorization::TinyCloudRevocation::from_bytes(bytes).ok()?;
    let info = crate::util::RevocationInfo::try_from(parsed).ok()?;
    Some(Revocation::from_raw_bytes(info, bytes.to_vec()))
}
