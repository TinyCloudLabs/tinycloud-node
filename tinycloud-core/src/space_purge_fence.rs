//! Shared operation lifetimes and transaction-level permanent space fences.
use crate::{models::space_purge_fence as state, space_purge_ledger::LedgerKeys};
use sea_orm::{
    sea_query::{Alias, Expr, OnConflict, Query},
    ActiveModelTrait,
    ActiveValue::Set,
    Condition, ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, EntityTrait,
    QuerySelect, Statement, Value,
};
use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
};
use tinycloud_auth::resource::SpaceId;
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

#[cfg(test)]
mod fused_lock_tests;

/// The CTEs [`SpacePurgeFence::lock_live_ctes`] built, their bind values and
/// how many active-key rows a complete lock sees.
pub(crate) struct FenceLockCtes {
    pub(crate) ctes: String,
    pub(crate) lock_cte: String,
    pub(crate) binds: Vec<Value>,
    active: i64,
}

impl FenceLockCtes {
    /// What the statement saw: `fenced` rows that are fenced or past
    /// generation zero, and `active` rows under the active key. A fenced row
    /// is [`FenceError::Deleted`]. `Ok(false)` says an active row was not
    /// visible, so nothing is locked yet.
    pub(crate) fn verdict(&self, fenced: i64, active: i64) -> Result<bool, FenceError> {
        if fenced > 0 {
            return Err(FenceError::Deleted);
        }
        Ok(active >= self.active)
    }

    /// A boolean SQL condition over `fence_rows`: every active-key row was
    /// seen and none is fenced. A write guarded by it only runs once the
    /// identities are locked and live.
    pub(crate) fn clear_condition(&self) -> String {
        format!(
            r#"(SELECT count(*) FROM "fence_rows" WHERE "active") >= {} AND NOT EXISTS (SELECT 1 FROM "fence_rows" WHERE "fenced" OR "generation" <> 0)"#,
            self.active
        )
    }

    /// Two `bigint` scalar subqueries over `fence_rows`, for
    /// [`Self::verdict`]: the fenced rows, then the active rows.
    pub(crate) const SEEN_COLUMNS: &'static str = r#"(SELECT count(*) FROM "fence_rows" WHERE "fenced" OR "generation" <> 0)::bigint, (SELECT count(*) FROM "fence_rows" WHERE "active")::bigint"#;
}

#[derive(Debug, thiserror::Error)]
pub enum FenceError {
    #[error("space deleted")]
    Deleted,
    #[error("space purge fence unavailable")]
    Unavailable,
    #[error(transparent)]
    Database(#[from] DbErr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceProbe {
    pub exists: bool,
    pub fenced: bool,
}

struct SpaceReadScope {
    _admission: OwnedRwLockReadGuard<()>,
    _owners: Vec<OwnedRwLockReadGuard<()>>,
    _spaces: Vec<OwnedRwLockReadGuard<()>>,
}
pub struct SpaceOperation {
    _scope: Arc<SpaceReadScope>,
    space: SpaceId,
    generation: i64,
}

pub(crate) enum PurgePermit {
    Operation { _guard: OwnedRwLockReadGuard<()> },
    Restore { _barrier: Arc<RestoreBarrier> },
}
pub(crate) struct RestoreBarrier {
    _guard: OwnedRwLockWriteGuard<()>,
    gate: Arc<RwLock<()>>,
}
/// Exclusive admission barrier for reconciliation before service resumes.
#[derive(Clone)]
pub struct RestoreDrain {
    barrier: Arc<RestoreBarrier>,
}
pub struct CollectorOperation {
    _admission: OwnedRwLockReadGuard<()>,
    _collector: OwnedRwLockReadGuard<()>,
}

/// Holding this value drains admitted operations and the orphan collector.
/// The executor must additionally close SQL actors and streaming response leases.
pub struct PurgeDrain {
    _admission: PurgePermit,
    _space: OwnedRwLockWriteGuard<()>,
    _collector: OwnedRwLockWriteGuard<()>,
    _owner_shared: Option<OwnedRwLockReadGuard<()>>,
    _owner_exclusive: Option<OwnedRwLockWriteGuard<()>>,
    space: SpaceId,
}
impl PurgeDrain {
    pub fn space(&self) -> &SpaceId {
        &self.space
    }
}

pub struct SpacePurgeFence {
    keys: Arc<LedgerKeys>,
    serving_ready: AtomicBool,
    locks: Mutex<BTreeMap<String, Weak<RwLock<()>>>>,
    collector: Arc<RwLock<()>>,
    operations: Arc<RwLock<()>>,
}
impl fmt::Debug for SpacePurgeFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpacePurgeFence")
    }
}
impl SpacePurgeFence {
    pub fn new(keys: Arc<LedgerKeys>) -> Self {
        Self {
            keys,
            serving_ready: AtomicBool::new(false),
            locks: Mutex::new(BTreeMap::new()),
            collector: Arc::new(RwLock::new(())),
            operations: Arc::new(RwLock::new(())),
        }
    }
    fn lock(&self, key: String) -> Arc<RwLock<()>> {
        let mut locks = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(RwLock::new(()));
        locks.insert(key, Arc::downgrade(&lock));
        lock
    }
    /// Rows that fence `space`: any owner or space identity, under every
    /// active HMAC key, that is fenced or has a nonzero generation.
    fn fenced_select(
        &self,
        space: &SpaceId,
    ) -> Result<sea_orm::sea_query::SelectStatement, FenceError> {
        let mut identities = Condition::any();
        for (kind, target) in [
            ("owner", space.did().as_str().to_owned()),
            ("space", space.to_string()),
        ] {
            for key_id in self.keys.key_ids() {
                let digest = self
                    .keys
                    .target_hmac(key_id, kind, &target)
                    .map_err(|_| FenceError::Unavailable)?;
                identities = identities.add(
                    Condition::all()
                        .add(Expr::col(state::Column::Kind).eq(kind))
                        .add(Expr::col(state::Column::TargetHmac).eq(digest))
                        .add(Expr::col(state::Column::HmacKeyId).eq(key_id)),
                );
            }
        }
        let mut fenced = Query::select();
        fenced
            .expr(Expr::val(1))
            .from(state::Entity)
            .cond_where(identities)
            .cond_where(
                Condition::any()
                    .add(Expr::col(state::Column::Fenced).eq(true))
                    .add(Expr::col(state::Column::Generation).ne(0)),
            );
        Ok(fenced)
    }
    /// Both absent and fenced paths load the same two facts in one statement.
    pub async fn probe<C: ConnectionTrait>(
        &self,
        conn: &C,
        space: &SpaceId,
    ) -> Result<SpaceProbe, FenceError> {
        if !self.serving_ready.load(Ordering::Acquire) {
            return Err(FenceError::Unavailable);
        }
        let fenced = self.fenced_select(space)?;
        let mut exists = Query::select();
        exists
            .expr(Expr::val(1))
            .from(crate::models::space::Entity)
            .and_where(Expr::col(crate::models::space::Column::Id).eq(space.to_string()));
        let mut query = Query::select();
        query
            .expr_as(Expr::exists(exists), Alias::new("present"))
            .expr_as(Expr::exists(fenced), Alias::new("fenced"));
        let row = conn
            .query_one(conn.get_database_backend().build(&query))
            .await?
            .ok_or(FenceError::Unavailable)?;
        Ok(SpaceProbe {
            exists: row.try_get("", "present")?,
            fenced: row.try_get("", "fenced")?,
        })
    }
    /// Signature verification precedes admission; this lifetime does not grant
    /// authority. The caller still evaluates the grant before accessing data.
    pub async fn admit<C: ConnectionTrait>(
        &self,
        conn: &C,
        space: &SpaceId,
    ) -> Result<SpaceOperation, FenceError> {
        self.admit_many(conn, std::slice::from_ref(space))
            .await?
            .pop()
            .ok_or(FenceError::Unavailable)
    }
    /// Acquire each owner/global lock once, avoiding read-after-writer queue
    /// deadlocks in an invocation spanning multiple spaces of the same owner.
    pub async fn admit_many<C: ConnectionTrait>(
        &self,
        conn: &C,
        requested: &[SpaceId],
    ) -> Result<Vec<SpaceOperation>, FenceError> {
        let spaces: std::collections::BTreeSet<_> = requested.iter().cloned().collect();
        for space in &spaces {
            self.check(conn, space).await?;
        }
        self.admit_unfenced(conn, requested).await
    }
    /// [`Self::admit_many`] for a caller that has just read each space's
    /// state with [`Self::probe`] and found it unfenced. That read is the
    /// fail-fast fence check `admit_many` makes before it waits for the
    /// locks; it orders nothing, so it is not repeated. The check that does
    /// order this request against a purge is the one made after the shared
    /// admission, owner and space locks are held, and it stays.
    pub async fn admit_unfenced<C: ConnectionTrait>(
        &self,
        conn: &C,
        requested: &[SpaceId],
    ) -> Result<Vec<SpaceOperation>, FenceError> {
        let spaces: std::collections::BTreeSet<_> = requested.iter().cloned().collect();
        if spaces.is_empty() {
            return Ok(Vec::new());
        }
        let admission = self.operations.clone().read_owned().await;
        let owners: std::collections::BTreeSet<_> =
            spaces.iter().map(|space| space.did().to_string()).collect();
        let mut owner_guards = Vec::new();
        for owner in owners {
            owner_guards.push(self.lock(format!("owner:{owner}")).read_owned().await);
        }
        let mut space_guards = Vec::new();
        for space in &spaces {
            space_guards.push(self.lock(format!("space:{space}")).read_owned().await);
        }
        for space in &spaces {
            self.check(conn, space).await?;
        }
        let scope = Arc::new(SpaceReadScope {
            _admission: admission,
            _owners: owner_guards,
            _spaces: space_guards,
        });
        Ok(spaces
            .into_iter()
            .map(|space| SpaceOperation {
                _scope: scope.clone(),
                space,
                generation: 0,
            })
            .collect())
    }
    /// Called by bootstrap/reconciliation after the independent ledger has verified.
    pub fn set_serving_ready(&self, ready: bool) {
        self.serving_ready.store(ready, Ordering::Release);
    }
    pub async fn check<C: ConnectionTrait>(
        &self,
        conn: &C,
        space: &SpaceId,
    ) -> Result<(), FenceError> {
        if !self.serving_ready.load(Ordering::Acquire) {
            return Err(FenceError::Unavailable);
        }
        self.check_state(conn, space).await
    }
    /// One statement: is any owner/space fence identity (under every active
    /// key) fenced or past generation zero? Same predicate `probe` reports as
    /// `fenced`; the lookups are one `EXISTS`, not a read per identity and key.
    async fn check_state<C: ConnectionTrait>(
        &self,
        conn: &C,
        space: &SpaceId,
    ) -> Result<(), FenceError> {
        let mut query = Query::select();
        query.expr_as(
            Expr::exists(self.fenced_select(space)?),
            Alias::new("fenced"),
        );
        let row = conn
            .query_one(conn.get_database_backend().build(&query))
            .await?
            .ok_or(FenceError::Unavailable)?;
        if row.try_get::<bool>("", "fenced")? {
            return Err(FenceError::Deleted);
        }
        Ok(())
    }
    async fn ensure<C: ConnectionTrait>(
        &self,
        conn: &C,
        kind: &str,
        target: &str,
    ) -> Result<(String, Vec<u8>, String), FenceError> {
        let key_id = self.keys.active_key_id().to_owned();
        let digest = self
            .keys
            .target_hmac(&key_id, kind, target)
            .map_err(|_| FenceError::Unavailable)?;
        let id = (kind.to_owned(), digest.clone(), key_id.clone());
        state::Entity::insert(state::ActiveModel {
            kind: Set(kind.into()),
            target_hmac: Set(digest),
            hmac_key_id: Set(key_id),
            generation: Set(0),
            fenced: Set(false),
        })
        .on_conflict(
            OnConflict::columns([
                state::Column::Kind,
                state::Column::TargetHmac,
                state::Column::HmacKeyId,
            ])
            .do_nothing()
            .to_owned(),
        )
        .exec_without_returning(conn)
        .await?;
        Ok(id)
    }
    /// The lock is held by the caller's metadata transaction until commit.
    /// Permanent fences have generation >= 1; admitted live operations use 0.
    pub async fn recheck(
        &self,
        tx: &DatabaseTransaction,
        operation: &SpaceOperation,
    ) -> Result<(), FenceError> {
        if operation.generation != 0 {
            return Err(FenceError::Deleted);
        }
        self.lock_live(tx, &operation.space).await
    }
    /// Ensure the owner and space fence rows exist and lock every identity's
    /// row `FOR SHARE` until the transaction ends, refusing a fenced space.
    /// On PostgreSQL this is ONE statement ([`Self::lock_live_ctes`]), run at
    /// the point the per-row statements ran; the other backends keep one
    /// ensure and one locking read per identity.
    pub async fn lock_live(
        &self,
        tx: &DatabaseTransaction,
        space: &SpaceId,
    ) -> Result<(), FenceError> {
        if !self.serving_ready.load(Ordering::Acquire) {
            return Err(FenceError::Unavailable);
        }
        if tx.get_database_backend() == DatabaseBackend::Postgres {
            let fence = self.lock_live_ctes(space, 1)?;
            // An active identity's row is not visible to the statement that
            // inserted it, or that waited for a concurrent insert: the
            // second statement locks what is there now, as the per-row path
            // did. It runs the first time a space or owner is seen. If it
            // is short too, nothing is locked and the write is refused:
            // a missing row never means "not fenced".
            for ctes in [&fence.ctes, &fence.lock_cte] {
                let rows = tx
                    .query_all(Statement::from_sql_and_values(
                        DatabaseBackend::Postgres,
                        format!(
                            r#"WITH {ctes} SELECT "active", "fenced", "generation" FROM "fence_rows""#
                        ),
                        fence.binds.clone(),
                    ))
                    .await?;
                let mut fenced = 0;
                let mut active = 0;
                for row in &rows {
                    if row.try_get_by_index::<bool>(1)? || row.try_get_by_index::<i64>(2)? != 0 {
                        fenced += 1;
                    }
                    if row.try_get_by_index::<bool>(0)? {
                        active += 1;
                    }
                }
                if fence.verdict(fenced, active)? {
                    return Ok(());
                }
            }
            return Err(FenceError::Unavailable);
        }
        for (kind, target) in self.identities(space) {
            self.ensure(tx, kind, &target).await?;
            self.lock_identity(tx, kind, &target).await?;
        }
        Ok(())
    }
    fn identities(&self, space: &SpaceId) -> [(&'static str, String); 2] {
        [
            ("owner", space.did().as_str().to_owned()),
            ("space", space.to_string()),
        ]
    }
    /// `FOR SHARE` the row of `target` under every key, refusing a fenced one.
    async fn lock_identity(
        &self,
        tx: &DatabaseTransaction,
        kind: &str,
        target: &str,
    ) -> Result<(), FenceError> {
        for key_id in self.keys.key_ids() {
            let digest = self
                .keys
                .target_hmac(key_id, kind, target)
                .map_err(|_| FenceError::Unavailable)?;
            if state::Entity::find_by_id((kind.to_owned(), digest, key_id.to_owned()))
                .lock_shared()
                .one(tx)
                .await?
                .is_some_and(|row| row.fenced || row.generation != 0)
            {
                return Err(FenceError::Deleted);
            }
        }
        Ok(())
    }
    /// PostgreSQL: the two CTEs of the live lock, for one statement that
    /// reads `fence_rows` (columns `active`, `fenced`, `generation`).
    /// `fence_ensured` inserts the owner and space rows under the active key
    /// when missing; `fence_rows` locks `FOR SHARE` the rows of every
    /// identity under every key, owner before space and keys ascending, the
    /// order the per-row path locked them in (`LockRows` sits above the
    /// sort). Placeholders start at `$first_bind`.
    ///
    /// All parts of a statement share one snapshot, so a row inserted by the
    /// statement itself, or by a transaction that committed after the
    /// statement began (the insert waits for it), is not seen by `fence_rows`:
    /// the caller must treat fewer `active` rows than
    /// [`FenceLockCtes::verdict`] expects as "not locked yet" and lock them
    /// with a following statement, and must not write before then.
    pub(crate) fn lock_live_ctes(
        &self,
        space: &SpaceId,
        first_bind: usize,
    ) -> Result<FenceLockCtes, FenceError> {
        if !self.serving_ready.load(Ordering::Acquire) {
            return Err(FenceError::Unavailable);
        }
        let active_key_id = self.keys.active_key_id();
        let mut binds: Vec<Value> = Vec::new();
        let mut ensure_rows = Vec::new();
        let mut lock_rows = Vec::new();
        let mut active = 0;
        for (kind, target) in self.identities(space) {
            for key_id in self.keys.key_ids() {
                let digest = self
                    .keys
                    .target_hmac(key_id, kind, &target)
                    .map_err(|_| FenceError::Unavailable)?;
                let at = first_bind + binds.len();
                binds.push(kind.into());
                binds.push(digest.into());
                binds.push(key_id.into());
                let is_active = key_id == active_key_id;
                if is_active {
                    active += 1;
                    ensure_rows.push(format!("(${at},${},${},0,false)", at + 1, at + 2));
                }
                lock_rows.push(format!(
                    "({},${at},${},${},{is_active})",
                    lock_rows.len() + 1,
                    at + 1,
                    at + 2,
                ));
            }
        }
        let lock_cte = format!(
            r#""fence_rows" AS MATERIALIZED (SELECT w."active", f."fenced", f."generation" FROM "space_purge_fence" f JOIN (VALUES {}) AS w("ord", "kind", "target_hmac", "hmac_key_id", "active") ON f."kind" = w."kind" AND f."target_hmac" = w."target_hmac" AND f."hmac_key_id" = w."hmac_key_id" ORDER BY w."ord" FOR SHARE OF f)"#,
            lock_rows.join(", "),
        );
        let ctes = format!(
            r#""fence_ensured" AS (INSERT INTO "space_purge_fence" ("kind", "target_hmac", "hmac_key_id", "generation", "fenced") VALUES {} ON CONFLICT ("kind", "target_hmac", "hmac_key_id") DO NOTHING), {lock_cte}"#,
            ensure_rows.join(", "),
        );
        Ok(FenceLockCtes {
            ctes,
            lock_cte,
            binds,
            active,
        })
    }
    pub async fn retirement_drain(&self, owner: &str) -> OwnedRwLockWriteGuard<()> {
        self.lock(format!("owner:{owner}")).write_owned().await
    }
    async fn owner_retired<C: ConnectionTrait>(
        &self,
        conn: &C,
        owner: &str,
    ) -> Result<bool, FenceError> {
        for key_id in self.keys.key_ids() {
            let digest = self
                .keys
                .target_hmac(key_id, "owner", owner)
                .map_err(|_| FenceError::Unavailable)?;
            if state::Entity::find_by_id(("owner".to_owned(), digest, key_id.to_owned()))
                .one(conn)
                .await?
                .is_some_and(|row| row.fenced || row.generation != 0)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// Resolve only the recipients in the caller's candidates. The scalar
    /// subquery probes the full fence primary key for each digest under every
    /// configured key. The database never receives the recipient names.
    pub(crate) async fn retired_recipients<C: ConnectionTrait>(
        &self,
        conn: &C,
        recipients: HashSet<&str>,
    ) -> Result<HashSet<String>, DbErr> {
        use std::fmt::Write as _;
        const PROBES: usize = 200;

        let names: Vec<_> = recipients
            .into_iter()
            .filter_map(|name| {
                tinycloud_auth::identity::principal_did(name)
                    .ok()
                    .map(|did| (name, did))
            })
            .collect();
        let db = conn.get_database_backend();
        let mut retired = HashSet::new();
        for key_id in self.keys.key_ids() {
            for chunk in names.chunks(PROBES) {
                let mut sql = String::from("WITH wanted(slot, digest) AS (");
                let mut params: Vec<Value> = Vec::with_capacity(chunk.len() + 1);
                for (i, (_, did)) in chunk.iter().enumerate() {
                    if i != 0 {
                        sql.push_str(" UNION ALL ");
                    }
                    match db {
                        DatabaseBackend::Postgres => write!(sql, "SELECT {i}, ${}::bytea", i + 1),
                        _ => write!(sql, "SELECT {i}, ?"),
                    }
                    .expect("writing to a String");
                    params.push(
                        self.keys
                            .target_hmac(key_id, "owner", did)
                            .map_err(|_| DbErr::Custom("owner fence key unavailable".into()))?
                            .into(),
                    );
                }
                sql.push_str(
                    ") SELECT slot FROM wanted WHERE ( \
                    SELECT fenced OR generation <> 0 FROM space_purge_fence \
                    WHERE kind = 'owner' AND target_hmac = wanted.digest AND hmac_key_id = ",
                );
                match db {
                    DatabaseBackend::Postgres => {
                        write!(sql, "${}", params.len() + 1).expect("writing to a String")
                    }
                    _ => sql.push('?'),
                }
                sql.push_str(" LIMIT 1)");
                params.push(key_id.into());
                for row in conn
                    .query_all(Statement::from_sql_and_values(db, sql, params))
                    .await?
                {
                    let slot: i32 = row.try_get("", "slot")?;
                    let (name, _) = &chunk[slot as usize];
                    if !retired.contains(*name) {
                        retired.insert((*name).to_owned());
                    }
                }
            }
        }
        Ok(retired)
    }
    /// Serializes owner lifecycle requests, quota accounting and retirement.
    pub async fn lock_owner(
        &self,
        tx: &DatabaseTransaction,
        owner: &str,
    ) -> Result<(), FenceError> {
        let id = self.ensure(tx, "owner", owner).await?;
        state::Entity::find_by_id(id)
            .lock_exclusive()
            .one(tx)
            .await?
            .ok_or(FenceError::Unavailable)?;
        Ok(())
    }
    /// Import or create a permanent authenticated fence. Never clears a fence.
    pub async fn fence_hmac(
        &self,
        tx: &DatabaseTransaction,
        kind: &str,
        key_id: &str,
        digest: &[u8],
    ) -> Result<i64, FenceError> {
        if !matches!(kind, "owner" | "space" | "resource")
            || digest.len() != 32
            || !self.keys.key_ids().any(|id| id == key_id)
        {
            return Err(FenceError::Unavailable);
        }
        let id = (kind.to_owned(), digest.to_vec(), key_id.to_owned());
        state::Entity::insert(state::ActiveModel {
            kind: Set(kind.into()),
            target_hmac: Set(digest.to_vec()),
            hmac_key_id: Set(key_id.into()),
            generation: Set(0),
            fenced: Set(false),
        })
        .on_conflict(
            OnConflict::columns([
                state::Column::Kind,
                state::Column::TargetHmac,
                state::Column::HmacKeyId,
            ])
            .do_nothing()
            .to_owned(),
        )
        .exec_without_returning(tx)
        .await?;
        let row = state::Entity::find_by_id(id)
            .lock_exclusive()
            .one(tx)
            .await?
            .ok_or(FenceError::Unavailable)?;
        let generation = row.generation.max(1);
        let mut update: state::ActiveModel = row.into();
        update.generation = Set(generation);
        update.fenced = Set(true);
        update.update(tx).await?;
        Ok(generation)
    }
    /// The background collector holds this for a bounded collection pass.
    pub async fn collector_operation(&self) -> CollectorOperation {
        let admission = self.operations.clone().read_owned().await;
        let collector = self.collector.clone().read_owned().await;
        CollectorOperation {
            _admission: admission,
            _collector: collector,
        }
    }
    /// Management callers hold this before owner locks or external publication.
    pub async fn lifecycle_operation(&self) -> OwnedRwLockReadGuard<()> {
        self.operations.clone().read_owned().await
    }
    pub async fn restore_drain(&self) -> RestoreDrain {
        self.set_serving_ready(false);
        let guard = self.operations.clone().write_owned().await;
        RestoreDrain {
            barrier: Arc::new(RestoreBarrier {
                _guard: guard,
                gate: self.operations.clone(),
            }),
        }
    }
    pub async fn drain<C: ConnectionTrait>(
        &self,
        conn: &C,
        space: &SpaceId,
    ) -> Result<PurgeDrain, FenceError> {
        let guard = self.operations.clone().read_owned().await;
        self.drain_with_permit(conn, space, PurgePermit::Operation { _guard: guard })
            .await
    }
    pub fn validate_restore_drain(&self, restore: &RestoreDrain) -> Result<(), FenceError> {
        if self.serving_ready.load(Ordering::Acquire)
            || !Arc::ptr_eq(&restore.barrier.gate, &self.operations)
        {
            return Err(FenceError::Unavailable);
        }
        Ok(())
    }
    pub async fn drain_during_restore<C: ConnectionTrait>(
        &self,
        conn: &C,
        space: &SpaceId,
        restore: &RestoreDrain,
    ) -> Result<PurgeDrain, FenceError> {
        if !Arc::ptr_eq(&restore.barrier.gate, &self.operations) {
            return Err(FenceError::Unavailable);
        }
        self.drain_with_permit(
            conn,
            space,
            PurgePermit::Restore {
                _barrier: restore.barrier.clone(),
            },
        )
        .await
    }
    async fn drain_with_permit<C: ConnectionTrait>(
        &self,
        conn: &C,
        space: &SpaceId,
        admission: PurgePermit,
    ) -> Result<PurgeDrain, FenceError> {
        if !matches!(
            self.check_state(conn, space).await,
            Err(FenceError::Deleted)
        ) {
            return Err(FenceError::Unavailable);
        }
        let collector = self.collector.clone().write_owned().await;
        let owner_lock = self.lock(format!("owner:{}", space.did()));
        let owner_shared = owner_lock.clone().read_owned().await;
        let (owner_shared, owner_exclusive) =
            if self.owner_retired(conn, space.did().as_str()).await? {
                drop(owner_shared);
                (None, Some(owner_lock.write_owned().await))
            } else {
                (Some(owner_shared), None)
            };
        let guard = self.lock(format!("space:{space}")).write_owned().await;
        Ok(PurgeDrain {
            _admission: admission,
            _space: guard,
            _collector: collector,
            _owner_shared: owner_shared,
            _owner_exclusive: owner_exclusive,
            space: space.clone(),
        })
    }
}

impl SpacePurgeFence {
    async fn check_resource_state<C: ConnectionTrait>(
        &self,
        conn: &C,
        resource: &crate::resource_purge_fence::ResourceTarget,
    ) -> Result<(), FenceError> {
        for (kind, target) in resource.targets() {
            for key_id in self.keys.key_ids() {
                let digest = self
                    .keys
                    .target_hmac(key_id, kind, target)
                    .map_err(|_| FenceError::Unavailable)?;
                if state::Entity::find_by_id((kind.to_owned(), digest, key_id.to_owned()))
                    .one(conn)
                    .await?
                    .is_some_and(|row| row.fenced || row.generation != 0)
                {
                    return Err(FenceError::Deleted);
                }
            }
        }
        Ok(())
    }
    pub async fn check_resource<C: ConnectionTrait>(
        &self,
        conn: &C,
        resource: &crate::resource_purge_fence::ResourceTarget,
    ) -> Result<(), FenceError> {
        if !self.serving_ready.load(Ordering::Acquire) {
            return Err(FenceError::Unavailable);
        }
        self.check_resource_state(conn, resource).await
    }
    pub async fn admit_resource<C: ConnectionTrait>(
        &self,
        conn: &C,
        resource: &crate::resource_purge_fence::ResourceTarget,
    ) -> Result<crate::resource_purge_fence::ResourceOperation, FenceError> {
        self.check_resource(conn, resource).await?;
        let admission = self.operations.clone().read_owned().await;
        let owner = self
            .lock(format!("owner:{}", resource.owner_did()))
            .read_owned()
            .await;
        let guard = self
            .lock(format!("resource:{}", resource.as_str()))
            .read_owned()
            .await;
        self.check_resource(conn, resource).await?;
        Ok(crate::resource_purge_fence::ResourceOperation {
            _admission: admission,
            _owner: owner,
            _resource: guard,
            target: resource.clone(),
        })
    }
    pub async fn recheck_resource(
        &self,
        tx: &DatabaseTransaction,
        operation: &crate::resource_purge_fence::ResourceOperation,
    ) -> Result<(), FenceError> {
        if !self.serving_ready.load(Ordering::Acquire) {
            return Err(FenceError::Unavailable);
        }
        for (kind, target) in operation.target.targets() {
            self.ensure(tx, kind, target).await?;
            for key_id in self.keys.key_ids() {
                let digest = self
                    .keys
                    .target_hmac(key_id, kind, target)
                    .map_err(|_| FenceError::Unavailable)?;
                if state::Entity::find_by_id((kind.to_owned(), digest, key_id.to_owned()))
                    .lock_shared()
                    .one(tx)
                    .await?
                    .is_some_and(|row| row.fenced || row.generation != 0)
                {
                    return Err(FenceError::Deleted);
                }
            }
        }
        Ok(())
    }
    pub async fn drain_resource<C: ConnectionTrait>(
        &self,
        conn: &C,
        resource: &crate::resource_purge_fence::ResourceTarget,
    ) -> Result<crate::resource_purge_fence::ResourcePurgeDrain, FenceError> {
        let guard = self.operations.clone().read_owned().await;
        self.drain_resource_with_permit(conn, resource, PurgePermit::Operation { _guard: guard })
            .await
    }
    pub async fn drain_resource_during_restore<C: ConnectionTrait>(
        &self,
        conn: &C,
        resource: &crate::resource_purge_fence::ResourceTarget,
        restore: &RestoreDrain,
    ) -> Result<crate::resource_purge_fence::ResourcePurgeDrain, FenceError> {
        if !Arc::ptr_eq(&restore.barrier.gate, &self.operations) {
            return Err(FenceError::Unavailable);
        }
        self.drain_resource_with_permit(
            conn,
            resource,
            PurgePermit::Restore {
                _barrier: restore.barrier.clone(),
            },
        )
        .await
    }
    async fn drain_resource_with_permit<C: ConnectionTrait>(
        &self,
        conn: &C,
        resource: &crate::resource_purge_fence::ResourceTarget,
        admission: PurgePermit,
    ) -> Result<crate::resource_purge_fence::ResourcePurgeDrain, FenceError> {
        if !matches!(
            self.check_resource_state(conn, resource).await,
            Err(FenceError::Deleted)
        ) {
            return Err(FenceError::Unavailable);
        }
        let owner = self
            .lock(format!("owner:{}", resource.owner_did()))
            .write_owned()
            .await;
        let guard = self
            .lock(format!("resource:{}", resource.as_str()))
            .write_owned()
            .await;
        Ok(crate::resource_purge_fence::ResourcePurgeDrain {
            _admission: admission,
            _owner: owner,
            _resource: guard,
            target: resource.clone(),
        })
    }
}
