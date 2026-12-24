//! Bounded read-audit invocation and expired/revoked leaf delegation pruners.
//! With legacy read-audit archiving on, the invocation pruner deletes only
//! rows the archiver has already archived ([`ReadInvocationPruneScope`]).
//! The delegation pruner also deletes the `event_order` history entries of
//! the delegations and revocations it deletes.

use crate::hash::Hash;
use crate::models::{
    abilities, delegation, delegation_cid_alias, delegation_mode, invocation, owner_share_policy,
    policy_delegation, policy_edge, policy_v3_registration, policy_v3_root, policy_v3_session,
    read_audit_archived_invocation as archived_invocation, revocation, space_purge_shared_residue,
};
use crate::relationships::{invoked_abilities, parent_delegations};
use sea_orm::{
    error::{RuntimeErr, SqlxError},
    sea_query::{Condition, Expr},
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, EntityTrait, ExecResult,
    QueryFilter, QueryOrder, QueryResult, QuerySelect, QueryTrait, Statement, TransactionTrait,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use time::OffsetDateTime;
use tinycloud_auth::ipld_core::cid::Cid;

#[path = "retention_prune_postgres.rs"]
mod postgres;
#[cfg(test)]
pub(super) use postgres::approvals_both_ways;

pub(super) const DELETE_CHUNK_SIZE: usize = 200;

/// Part 2B: an `invocation` row a read-audit prune or the legacy archiver may
/// touch has no reference from a write, a delete, the current KV state, the
/// ordering history, an erasure, or purge shared residue.
pub(super) const INVOCATION_EXCLUSION_SQL: &str = "\
    NOT EXISTS (SELECT 1 FROM kv_write w WHERE w.invocation = invocation.id) \
    AND NOT EXISTS (SELECT 1 FROM kv_delete d WHERE d.invocation_id = invocation.id) \
    AND NOT EXISTS (SELECT 1 FROM kv_delete d2 WHERE d2.deleted_invocation_id = invocation.id) \
    AND NOT EXISTS (SELECT 1 FROM current_kv ck WHERE ck.invocation = invocation.id) \
    AND NOT EXISTS (SELECT 1 FROM event_order e WHERE e.event = invocation.id) \
    AND NOT EXISTS (SELECT 1 FROM kv_erasure ke WHERE ke.delete_invocation = invocation.id) \
    AND NOT EXISTS (SELECT 1 FROM kv_erasure_release kr WHERE kr.invocation = invocation.id) \
    AND NOT EXISTS (SELECT 1 FROM space_purge_shared_residue r \
                    WHERE r.record_kind = 'invocation' AND r.record_id = invocation.id)";

/// The `invocation` row is listed in `read_audit_archived_invocation` with a
/// verified (or since dropped) manifest, or with no manifest because the
/// archiver found a space it names purged and had nothing to archive.
const ARCHIVED_INVOCATION_SQL: &str = "\
    EXISTS (SELECT 1 FROM read_audit_archived_invocation a \
            WHERE a.invocation_id = invocation.id \
            AND (a.archive_id IS NULL OR EXISTS (\
                SELECT 1 FROM read_audit_archive_manifest m \
                WHERE m.archive_id = a.archive_id AND m.status IN ('verified', 'dropped'))))";

/// Which expired read invocations the `retention.read_audit_days` prune may
/// delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadInvocationPruneScope {
    /// Every unreferenced read invocation past the cutoff
    /// (`retention.read_audit_days` without legacy archiving).
    #[default]
    Unreferenced,
    /// Only unreferenced read invocations past the cutoff that the legacy
    /// archiver has already archived (`read_audit_archived_invocation` row
    /// whose manifest is verified or dropped, or a purged-space row with
    /// nothing to archive). Used whenever
    /// `retention.read_audit_archive.archive_legacy_invocations` is on, even
    /// in a sweep whose archive step failed or did not run: a row not yet in
    /// the archive stays until a later sweep archives it.
    ArchivedOnly,
}

/// Bounded deletion of unreferenced `invocation` rows older than `older_than`
/// under [`crate::space_purge_records::operation`].
///
/// Deletes in FK order (`invoked_abilities` -> `parent_delegation WHERE child`
/// -> `invocation`) only rows with `issued_at < older_than` having no
/// references in `kv_write`, `kv_delete` (`invocation_id` or
/// `deleted_invocation_id`), `current_kv`, `event_order`, `kv_erasure`,
/// `kv_erasure_release`, or `space_purge_shared_residue`. Never modifies
/// `invocation_replay` (`spend_replays`).
pub async fn prune_expired_read_invocations<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    older_than: OffsetDateTime,
    batch_rows: u64,
    max_batches: u32,
) -> Result<u64, DbErr> {
    prune_expired_read_invocations_with(
        conn,
        older_than,
        batch_rows,
        max_batches,
        ReadInvocationPruneScope::Unreferenced,
    )
    .await
}

/// [`prune_expired_read_invocations`] limited to `scope`. With
/// [`ReadInvocationPruneScope::ArchivedOnly`] the candidates are read from
/// `read_audit_archived_invocation` by its `issued_at` index (so unarchived
/// rows are never scanned) and every predicate is re-checked on the
/// `invocation` row under the purge operation lock. Either scope also deletes
/// the `read_audit_archived_invocation` rows of the invocations it deletes.
pub async fn prune_expired_read_invocations_with<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    older_than: OffsetDateTime,
    batch_rows: u64,
    max_batches: u32,
    scope: ReadInvocationPruneScope,
) -> Result<u64, DbErr> {
    if batch_rows == 0 || max_batches == 0 {
        return Ok(0);
    }
    match scope {
        ReadInvocationPruneScope::Unreferenced => {
            prune_unreferenced_read_invocations(conn, older_than, batch_rows, max_batches).await
        }
        ReadInvocationPruneScope::ArchivedOnly => {
            prune_archived_read_invocations(conn, older_than, batch_rows, max_batches).await
        }
    }
}

async fn prune_unreferenced_read_invocations<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    older_than: OffsetDateTime,
    batch_rows: u64,
    max_batches: u32,
) -> Result<u64, DbErr> {
    let mut deleted = 0u64;
    for _ in 0..max_batches {
        let tx = conn.begin().await?;
        crate::space_purge_records::operation(&tx).await?;
        let ids: Vec<Hash> = invocation::Entity::find()
            .select_only()
            .column(invocation::Column::Id)
            .filter(invocation::Column::IssuedAt.lt(older_than))
            .filter(Expr::cust(INVOCATION_EXCLUSION_SQL))
            .order_by_asc(invocation::Column::IssuedAt)
            .order_by_asc(invocation::Column::Id)
            .limit(batch_rows)
            .into_tuple::<Hash>()
            .all(&tx)
            .await?;

        if ids.is_empty() {
            tx.commit().await?;
            break;
        }
        let fetched = ids.len() as u64;
        let mut batch_deleted = 0u64;
        for chunk in ids.chunks(DELETE_CHUNK_SIZE) {
            batch_deleted += delete_read_invocations(&tx, chunk).await?;
            delete_archived_markers(&tx, chunk).await?;
        }
        tx.commit().await?;
        deleted += batch_deleted;
        if fetched < batch_rows {
            break;
        }
    }
    Ok(deleted)
}

async fn prune_archived_read_invocations<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    older_than: OffsetDateTime,
    batch_rows: u64,
    max_batches: u32,
) -> Result<u64, DbErr> {
    let mut deleted = 0u64;
    let mut cursor: Option<(OffsetDateTime, Hash)> = None;
    for _ in 0..max_batches {
        let tx = conn.begin().await?;
        crate::space_purge_records::operation(&tx).await?;
        let mut query = archived_invocation::Entity::find()
            .select_only()
            .column(archived_invocation::Column::IssuedAt)
            .column(archived_invocation::Column::InvocationId)
            .filter(archived_invocation::Column::IssuedAt.lt(older_than));
        if let Some((last_ts, last_id)) = cursor {
            query = query.filter(
                Condition::any()
                    .add(archived_invocation::Column::IssuedAt.gt(last_ts))
                    .add(
                        Condition::all()
                            .add(archived_invocation::Column::IssuedAt.eq(last_ts))
                            .add(archived_invocation::Column::InvocationId.gt(last_id)),
                    ),
            );
        }
        let candidates: Vec<(OffsetDateTime, Hash)> = query
            .order_by_asc(archived_invocation::Column::IssuedAt)
            .order_by_asc(archived_invocation::Column::InvocationId)
            .limit(batch_rows)
            .into_tuple()
            .all(&tx)
            .await?;
        let Some(last) = candidates.last().copied() else {
            tx.commit().await?;
            break;
        };
        let fetched = candidates.len() as u64;
        cursor = Some(last);
        let candidate_ids: Vec<Hash> = candidates.into_iter().map(|(_, id)| id).collect();
        let mut batch_deleted = 0u64;
        for chunk in candidate_ids.chunks(DELETE_CHUNK_SIZE) {
            let present: HashSet<Hash> = invocation::Entity::find()
                .select_only()
                .column(invocation::Column::Id)
                .filter(invocation::Column::Id.is_in(chunk.iter().copied()))
                .into_tuple::<Hash>()
                .all(&tx)
                .await?
                .into_iter()
                .collect();
            let safe_ids: Vec<Hash> = invocation::Entity::find()
                .select_only()
                .column(invocation::Column::Id)
                .filter(invocation::Column::Id.is_in(chunk.iter().copied()))
                .filter(invocation::Column::IssuedAt.lt(older_than))
                .filter(Expr::cust(INVOCATION_EXCLUSION_SQL))
                .filter(Expr::cust(ARCHIVED_INVOCATION_SQL))
                .into_tuple::<Hash>()
                .all(&tx)
                .await?;
            // Markers of invocations already deleted by another path go too.
            let mut markers: Vec<Hash> = chunk
                .iter()
                .copied()
                .filter(|id| !present.contains(id))
                .collect();
            if !safe_ids.is_empty() {
                batch_deleted += delete_read_invocations(&tx, &safe_ids).await?;
                markers.extend(safe_ids);
            }
            delete_archived_markers(&tx, &markers).await?;
        }
        tx.commit().await?;
        deleted += batch_deleted;
        if fetched < batch_rows {
            break;
        }
    }
    Ok(deleted)
}

/// Delete `ids` from `invocation` and its FK children; returns the
/// `invocation` rows deleted.
async fn delete_read_invocations<C: ConnectionTrait>(tx: &C, ids: &[Hash]) -> Result<u64, DbErr> {
    invoked_abilities::Entity::delete_many()
        .filter(invoked_abilities::Column::Invocation.is_in(ids.iter().copied()))
        .exec(tx)
        .await?;
    parent_delegations::Entity::delete_many()
        .filter(parent_delegations::Column::Child.is_in(ids.iter().copied()))
        .exec(tx)
        .await?;
    Ok(invocation::Entity::delete_many()
        .filter(invocation::Column::Id.is_in(ids.iter().copied()))
        .exec(tx)
        .await?
        .rows_affected)
}

/// Delete the `read_audit_archived_invocation` rows of `ids`.
pub(super) async fn delete_archived_markers<C: ConnectionTrait>(
    tx: &C,
    ids: &[Hash],
) -> Result<(), DbErr> {
    if ids.is_empty() {
        return Ok(());
    }
    archived_invocation::Entity::delete_many()
        .filter(archived_invocation::Column::InvocationId.is_in(ids.iter().copied()))
        .exec(tx)
        .await?;
    Ok(())
}

/// Discovery pages read per batch (outside the purge lock).
const DISCOVERY_PAGES_PER_BATCH: u32 = 4;

/// CID codecs under which policy tables record a delegation hash.
const POLICY_CID_CODECS: [u64; 2] = [0x55, 0x71];

/// Whole families deleted per exclusive purge-lock transaction. Each group
/// takes the lock, reloads and re-checks its own families, and commits, so
/// one lock hold covers a bounded amount of work at any `batch_rows`.
pub(super) const FAMILIES_PER_LOCK: usize = 5;

/// Pause between two purge-lock transactions of one sweep, so shared-lock
/// holders are admitted between groups.
pub(super) const INTER_GROUP_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);

/// Soft wall-time budget of one sweep. Checked between batches, between
/// discovery pages (before each page's read, family load and pre-check) and
/// between lock transactions; the remaining work is left for the next sweep.
pub(super) const SWEEP_WALL_TIME_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// PostgreSQL lock wait cap of a prune transaction, set before its purge lock.
pub(super) const PRUNE_LOCK_TIMEOUT_SQL: &str = "SET LOCAL lock_timeout = '2s'";

/// PostgreSQL cap on one statement of a prune transaction, set once it holds
/// the purge lock.
const PRUNE_STATEMENT_TIMEOUT_SQL: &str = "SET LOCAL statement_timeout = '500ms'";

/// How long after taking the purge lock a prune transaction may still start a
/// statement. With [`PRUNE_STATEMENT_TIMEOUT_SQL`] this bounds how long the
/// exclusive lock is held.
const PRUNE_LOCK_HOLD_BUDGET: std::time::Duration = std::time::Duration::from_millis(500);

/// A sweep ends once this many families in a row reached the time limit on
/// their own: whatever slows them down is likely to slow down the rest too,
/// and each further try would make request writers wait for nothing.
pub(super) const MAX_SET_ASIDE_IN_A_ROW: usize = 3;

/// Message of the error a [`BoundedHold`] returns once its budget is spent.
const LOCK_HOLD_SPENT: &str = "prune lock hold budget spent";

/// Pacing of one prune sweep: the pause between lock transactions and the
/// soft wall-time budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PrunePacing {
    pub(super) pause: std::time::Duration,
    pub(super) budget: std::time::Duration,
}

impl Default for PrunePacing {
    fn default() -> Self {
        Self {
            pause: INTER_GROUP_PAUSE,
            budget: SWEEP_WALL_TIME_BUDGET,
        }
    }
}

/// Tracks one sweep against its [`PrunePacing`].
pub(super) struct SweepPacer {
    pacing: PrunePacing,
    started: tokio::time::Instant,
    transactions: usize,
    /// Most families the next lock transaction may take. Halved each time one
    /// reaches its time limit.
    group_limit: usize,
    /// Families that reached the time limit on their own.
    set_aside: HashSet<Hash>,
    /// Families set aside since rows were last deleted.
    set_aside_in_a_row: usize,
}

impl SweepPacer {
    pub(super) fn new(pacing: PrunePacing) -> Self {
        Self {
            pacing,
            started: tokio::time::Instant::now(),
            transactions: 0,
            group_limit: usize::MAX,
            set_aside: HashSet::new(),
            set_aside_in_a_row: 0,
        }
    }

    /// Whether the sweep has used its wall-time budget.
    pub(super) fn budget_spent(&self) -> bool {
        self.started.elapsed() >= self.pacing.budget
    }

    /// Called before each lock transaction. The first transaction of a sweep
    /// always starts; a later one first checks the budget (returning `false`
    /// once it is spent) and then waits for the pause.
    pub(super) async fn admit_transaction(&mut self) -> bool {
        if self.transactions > 0 {
            if self.budget_spent() {
                return false;
            }
            if !self.pacing.pause.is_zero() {
                tokio::time::sleep(self.pacing.pause).await;
            }
        }
        self.transactions += 1;
        true
    }
}

/// Bounds the purge-lock wait of the transaction `tx` (PostgreSQL only).
pub(super) async fn set_prune_lock_timeout<C: ConnectionTrait>(tx: &C) -> Result<(), DbErr> {
    if tx.get_database_backend() == DbBackend::Postgres {
        tx.execute_unprepared(PRUNE_LOCK_TIMEOUT_SQL).await?;
    }
    Ok(())
}

/// SQLSTATE `55P03` (`lock_not_available`), raised when `lock_timeout` elapses.
pub(super) fn is_lock_not_available(error: &DbErr) -> bool {
    has_sqlstate(error, "55P03")
}

/// Whether a lock transaction ended at its time limit: SQLSTATE `57014`
/// (`query_canceled`), raised when `statement_timeout` elapses, or a spent
/// [`BoundedHold`].
fn is_lock_hold_spent(error: &DbErr) -> bool {
    has_sqlstate(error, "57014")
        || matches!(error, DbErr::Custom(message) if message == LOCK_HOLD_SPENT)
}

fn has_sqlstate(error: &DbErr, sqlstate: &str) -> bool {
    let (DbErr::Conn(RuntimeErr::SqlxError(SqlxError::Database(database)))
    | DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(database)))
    | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(database)))) = error
    else {
        return false;
    };
    database.code().as_deref() == Some(sqlstate)
}

/// A transaction that refuses to start a statement after `until`.
struct BoundedHold<'a> {
    tx: &'a DatabaseTransaction,
    until: tokio::time::Instant,
}

impl BoundedHold<'_> {
    fn check(&self) -> Result<(), DbErr> {
        if tokio::time::Instant::now() >= self.until {
            return Err(DbErr::Custom(LOCK_HOLD_SPENT.to_owned()));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl ConnectionTrait for BoundedHold<'_> {
    fn get_database_backend(&self) -> DbBackend {
        self.tx.get_database_backend()
    }

    async fn execute(&self, stmt: Statement) -> Result<ExecResult, DbErr> {
        self.check()?;
        self.tx.execute(stmt).await
    }

    async fn execute_unprepared(&self, sql: &str) -> Result<ExecResult, DbErr> {
        self.check()?;
        self.tx.execute_unprepared(sql).await
    }

    async fn query_one(&self, stmt: Statement) -> Result<Option<QueryResult>, DbErr> {
        self.check()?;
        self.tx.query_one(stmt).await
    }

    async fn query_all(&self, stmt: Statement) -> Result<Vec<QueryResult>, DbErr> {
        self.check()?;
        self.tx.query_all(stmt).await
    }

    fn support_returning(&self) -> bool {
        self.tx.support_returning()
    }
}

fn discovery_page_rows(batch_rows: u64) -> u64 {
    batch_rows.clamp(100, 1000)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Member {
    id: Hash,
    delegatee: String,
    expiry: Option<OffsetDateTime>,
}

/// Every stored encoding sharing one canonical hash. Families are admitted,
/// verified and deleted as a unit.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AliasFamily {
    key: Hash,
    /// The canonical hash, every alias id and every stored member id.
    hashes: BTreeSet<Hash>,
    /// Stored `delegation` rows, ordered by id.
    members: Vec<Member>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ApprovedFamily {
    family: AliasFamily,
    effective_expiry: Option<OffsetDateTime>,
    /// Ids of the revocations of any family hash.
    revocations: Vec<Hash>,
    first_revoked_at: Option<OffsetDateTime>,
    /// Every member is past its expiry and grace, with no renewal running.
    ended: bool,
}

impl ApprovedFamily {
    fn has_member(&self, id: &Hash) -> bool {
        self.family.members.iter().any(|m| m.id == *id)
    }

    /// Whether the family is revoked and could still be used if it were
    /// stored again.
    fn needs_tombstone(&self, tombstone_floor: OffsetDateTime) -> bool {
        !self.revocations.is_empty()
            && self
                .effective_expiry
                .is_none_or(|exp| exp >= tombstone_floor)
    }

    pub(super) fn member_ids(&self) -> Vec<Hash> {
        self.family.members.iter().map(|m| m.id).collect()
    }
}

/// Discovery position of the expired-delegation prune, kept across the batches
/// of one sweep and, by a caller that passes the same value again
/// ([`prune_expired_delegations_with_cursor`]), across sweeps.
///
/// PostgreSQL discovery has two branches, each with a position of its own:
/// revoked delegations in `id` order and expired ones in `(expiry, id)` order.
/// Elsewhere one walk in `id` order covers both and uses the first position.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryCursor {
    after_id: Option<Hash>,
    /// Nothing is left after `after_id`.
    ids_done: bool,
    after_expired: Option<(OffsetDateTime, Hash)>,
    /// Nothing is left after `after_expired`.
    expired_done: bool,
    /// Keys of families whose deletion reached its time limit. Each is left
    /// out until both branches, as either can lead to it, have started from
    /// the front again.
    set_aside: HashMap<Hash, RestartedBranches>,
    /// Families set aside in the current or last sweep.
    set_aside_in_sweep: u64,
    /// See [`Self::keep_revoked_until_expiry`].
    keep_revoked: bool,
}

/// The branches that started from the front since a family was set aside.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RestartedBranches {
    ids: bool,
    expired: bool,
}

impl DiscoveryCursor {
    /// With `keep`, a revoked delegation and its revocation are only pruned
    /// once the delegation has also expired past grace. A replicating host
    /// serves the revocation to its peers from its log: a peer that has not
    /// read it yet would keep the delegation active until it expires. One
    /// without an expiry is then never pruned.
    pub fn keep_revoked_until_expiry(mut self, keep: bool) -> Self {
        self.keep_revoked = keep;
        self
    }

    /// Whether this sweep has read everything there is to read.
    fn exhausted(&self) -> bool {
        self.ids_done && self.expired_done
    }

    /// Families whose deletion reached its time limit in the last sweep that
    /// used this cursor, also one that ended with an error.
    pub fn set_aside_in_last_sweep(&self) -> u64 {
        self.set_aside_in_sweep
    }

    fn set_aside(&mut self, keys: impl IntoIterator<Item = Hash>) {
        for key in keys {
            self.set_aside.insert(key, RestartedBranches::default());
            self.set_aside_in_sweep += 1;
        }
    }

    /// Starts a sweep: a branch the last one read to its end starts from the
    /// front, any other continues where it stopped.
    fn rewind_finished(&mut self) {
        let (ids, expired) = (self.ids_done, self.expired_done);
        if ids {
            self.after_id = None;
            self.ids_done = false;
        }
        if expired {
            self.after_expired = None;
            self.expired_done = false;
        }
        self.set_aside.retain(|_, restarted| {
            restarted.ids |= ids;
            restarted.expired |= expired;
            !(restarted.ids && restarted.expired)
        });
    }
}

/// One page of discovery, at most `page_rows` rows over both branches. No row
/// is in both.
#[derive(Debug, Default)]
pub(super) struct DiscoveredPage {
    /// Rows of the `id`-ordered branch, ascending by id.
    pub(super) ids: Vec<Hash>,
    /// Rows of the expired branch, ascending by `(expiry, id)`.
    pub(super) expired: Vec<(OffsetDateTime, Hash)>,
    /// `ids` reaches the end of its branch.
    pub(super) ids_done: bool,
    /// `expired` reaches the end of its branch.
    pub(super) expired_done: bool,
}

impl DiscoveredPage {
    pub(super) fn len(&self) -> usize {
        self.ids.len() + self.expired.len()
    }

    /// The candidate ids, `ids` first.
    pub(super) fn seeds(&self) -> impl Iterator<Item = Hash> + '_ {
        self.ids
            .iter()
            .copied()
            .chain(self.expired.iter().map(|(_, id)| *id))
    }

    /// Moves `cursor` past the seed at `index` of [`Self::seeds`]. Only that
    /// seed's own branch moves.
    pub(super) fn advance(&self, cursor: &mut DiscoveryCursor, index: usize) {
        match index.checked_sub(self.ids.len()) {
            None => cursor.after_id = Some(self.ids[index]),
            Some(expired) => cursor.after_expired = Some(self.expired[expired]),
        }
    }

    /// Records in `cursor` the branches this page reads to their end. Called
    /// once every seed is evaluated.
    pub(super) fn finish(&self, cursor: &mut DiscoveryCursor) {
        cursor.ids_done |= self.ids_done;
        cursor.expired_done |= self.expired_done;
    }
}

#[derive(Debug, Default)]
pub(super) struct SelectedBatch {
    pub(super) families: Vec<ApprovedFamily>,
    pub(super) scanned: u64,
    /// Discovery ended early because the sweep budget was spent. Each branch
    /// of the cursor stays before its first row not yet evaluated.
    pub(super) stopped: bool,
}

/// Budget gate for the discovery of one batch. With `pacer` set, a page
/// stops before its read, its family load and its pre-check once the sweep
/// budget is spent; the first page is exempt when `first_page_exempt` is
/// set, so every sweep makes progress.
#[derive(Clone, Copy)]
struct DiscoveryBudget<'a> {
    pacer: Option<&'a SweepPacer>,
    first_page_exempt: bool,
}

impl DiscoveryBudget<'_> {
    fn spent(&self, page: u32) -> bool {
        if self.first_page_exempt && page == 0 {
            return false;
        }
        self.pacer.is_some_and(SweepPacer::budget_spent)
    }
}

#[derive(Clone, Debug)]
struct StampRow {
    original_canonical: Hash,
    lease_cid: Hash,
    new_end: OffsetDateTime,
}

#[derive(Clone, Debug)]
struct LeaseRow {
    original_canonical: Hash,
    lease_cid: Hash,
    state: String,
    lease_expiry: OffsetDateTime,
}

#[derive(Clone, Debug)]
struct RevocationRow {
    id: Hash,
    revoked: Hash,
    revoked_at: Option<OffsetDateTime>,
}

fn insert_cid_hash(set: &mut HashSet<Hash>, value: &str) {
    if let Ok(cid) = value.parse::<Cid>() {
        set.insert(Hash::from(cid));
    }
}

/// The CID strings under which a policy table can record one of `hashes`.
fn policy_cid_strings<'a>(hashes: impl IntoIterator<Item = &'a Hash>) -> Vec<String> {
    hashes
        .into_iter()
        .flat_map(|hash| {
            POLICY_CID_CODECS
                .iter()
                .map(move |codec| hash.to_cid(*codec).to_string())
        })
        .collect()
}

/// Every CID string in `columns` of the `E` rows where any of `columns`
/// holds one of `values`: one query per table.
async fn policy_table_hits<C, E>(
    conn: &C,
    columns: &[E::Column],
    values: &[String],
    hits: &mut HashSet<Hash>,
) -> Result<(), DbErr>
where
    C: ConnectionTrait,
    E: EntityTrait,
{
    let mut condition = Condition::any();
    for column in columns {
        condition = condition.add(column.is_in(values.iter().cloned()));
    }
    let statement = E::find()
        .select_only()
        .columns(columns.iter().copied())
        .filter(condition)
        .build(conn.get_database_backend());
    for row in conn.query_all(statement).await? {
        for index in 0..columns.len() {
            if let Some(value) = row.try_get_by_index::<Option<String>>(index)? {
                insert_cid_hash(hits, &value);
            }
        }
    }
    Ok(())
}

/// Hashes among `hashes` that a policy table references, looked up by their
/// CID strings rather than by reading whole tables.
async fn load_policy_references<C: ConnectionTrait>(
    conn: &C,
    hashes: &[Hash],
) -> Result<HashSet<Hash>, DbErr> {
    let mut hits = HashSet::new();
    for chunk in hashes.chunks(DELETE_CHUNK_SIZE / POLICY_CID_CODECS.len()) {
        let values = policy_cid_strings(chunk);
        policy_table_hits::<_, policy_v3_root::Entity>(
            conn,
            &[
                policy_v3_root::Column::RootCid,
                policy_v3_root::Column::PolicyCid,
            ],
            &values,
            &mut hits,
        )
        .await?;
        policy_table_hits::<_, policy_v3_session::Entity>(
            conn,
            &[
                policy_v3_session::Column::SessionCid,
                policy_v3_session::Column::PolicyCid,
            ],
            &values,
            &mut hits,
        )
        .await?;
        policy_table_hits::<_, policy_v3_registration::Entity>(
            conn,
            &[
                policy_v3_registration::Column::PolicyCid,
                policy_v3_registration::Column::PolicyRootCid,
                policy_v3_registration::Column::EnforcementRootCid,
            ],
            &values,
            &mut hits,
        )
        .await?;
        policy_table_hits::<_, owner_share_policy::Entity>(
            conn,
            &[
                owner_share_policy::Column::PolicyCid,
                owner_share_policy::Column::RegistrationCid,
                owner_share_policy::Column::OwnerDelegationCid,
                owner_share_policy::Column::EnforcementDelegationCid,
            ],
            &values,
            &mut hits,
        )
        .await?;
        policy_table_hits::<_, policy_delegation::Entity>(
            conn,
            &[policy_delegation::Column::DelegationCid],
            &values,
            &mut hits,
        )
        .await?;
        policy_table_hits::<_, policy_edge::Entity>(
            conn,
            &[
                policy_edge::Column::ChildCid,
                policy_edge::Column::ParentCid,
            ],
            &values,
            &mut hits,
        )
        .await?;
    }
    Ok(hits)
}

/// The alias families of `seeds`, in first-seen order, with every stored
/// member of each family.
async fn load_families<C: ConnectionTrait>(
    conn: &C,
    seeds: &[Hash],
) -> Result<Vec<AliasFamily>, DbErr> {
    let mut alias_rows = Vec::new();
    for chunk in seeds.chunks(DELETE_CHUNK_SIZE) {
        alias_rows.extend(
            delegation_cid_alias::Entity::find()
                .filter(
                    Condition::any()
                        .add(delegation_cid_alias::Column::Id.is_in(chunk.iter().copied()))
                        .add(delegation_cid_alias::Column::Canonical.is_in(chunk.iter().copied())),
                )
                .all(conn)
                .await?,
        );
    }
    let canonicals: Vec<Hash> = alias_rows
        .iter()
        .map(|row| row.canonical)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for chunk in canonicals.chunks(DELETE_CHUNK_SIZE) {
        alias_rows.extend(
            delegation_cid_alias::Entity::find()
                .filter(delegation_cid_alias::Column::Canonical.is_in(chunk.iter().copied()))
                .all(conn)
                .await?,
        );
    }
    let aliases: Vec<(Hash, Hash)> = alias_rows
        .iter()
        .map(|row| (row.id, row.canonical))
        .collect();
    let grouped = group_hashes(seeds, &aliases);

    let all: Vec<Hash> = grouped
        .iter()
        .flat_map(|(_, hashes)| hashes.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut stored = HashMap::with_capacity(all.len());
    for chunk in all.chunks(DELETE_CHUNK_SIZE) {
        for (id, delegatee, expiry) in delegation::Entity::find()
            .select_only()
            .columns([
                delegation::Column::Id,
                delegation::Column::Delegatee,
                delegation::Column::Expiry,
            ])
            .filter(delegation::Column::Id.is_in(chunk.iter().copied()))
            .into_tuple::<(Hash, String, Option<OffsetDateTime>)>()
            .all(conn)
            .await?
        {
            stored.insert(
                id,
                Member {
                    id,
                    delegatee,
                    expiry,
                },
            );
        }
    }

    Ok(with_members(grouped, &stored))
}

/// The canonical hash and all hashes of the family of each of `seeds`, in
/// first-seen order. `aliases` holds `(id, canonical)` rows: at least those
/// naming a seed and those sharing a canonical hash with one.
fn group_hashes(seeds: &[Hash], aliases: &[(Hash, Hash)]) -> Vec<(Hash, BTreeSet<Hash>)> {
    let canonical_for_id: HashMap<Hash, Hash> = aliases.iter().copied().collect();
    let mut encodings: HashMap<Hash, BTreeSet<Hash>> = HashMap::new();
    for &(id, canonical) in aliases {
        encodings.entry(canonical).or_default().insert(id);
    }

    let mut order = Vec::new();
    let mut by_key: HashMap<Hash, BTreeSet<Hash>> = HashMap::new();
    for &seed in seeds {
        let key = canonical_for_id.get(&seed).copied().unwrap_or(seed);
        let hashes = by_key.entry(key).or_insert_with(|| {
            order.push(key);
            BTreeSet::from([key])
        });
        hashes.insert(seed);
        if let Some(ids) = encodings.get(&key) {
            hashes.extend(ids.iter().copied());
        }
    }
    order
        .into_iter()
        .map(|key| (key, by_key.remove(&key).unwrap_or_default()))
        .collect()
}

/// The families of `grouped`, with their members among the `stored` rows.
fn with_members(
    grouped: Vec<(Hash, BTreeSet<Hash>)>,
    stored: &HashMap<Hash, Member>,
) -> Vec<AliasFamily> {
    grouped
        .into_iter()
        .map(|(key, hashes)| AliasFamily {
            key,
            members: hashes
                .iter()
                .filter_map(|hash| stored.get(hash).cloned())
                .collect(),
            hashes,
        })
        .collect()
}

async fn load_renewal_rows<C: ConnectionTrait>(
    conn: &C,
    keys: &[Hash],
) -> Result<(Vec<StampRow>, Vec<LeaseRow>), DbErr> {
    if keys.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let backend = conn.get_database_backend();
    let mut stamps = Vec::new();
    let mut leases = Vec::new();
    for chunk in keys.chunks(DELETE_CHUNK_SIZE) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(",");
        let values: Vec<sea_orm::Value> = chunk
            .iter()
            .copied()
            .map(|h| Vec::<u8>::from(h).into())
            .collect();
        for row in conn
            .query_all(Statement::from_sql_and_values(
                backend,
                format!(
                    "SELECT original_canonical, lease_cid, new_end \
                     FROM renewal_stamp \
                     WHERE original_canonical IN ({placeholders}) OR lease_cid IN ({placeholders})"
                ),
                values.clone(),
            ))
            .await?
        {
            stamps.push(StampRow {
                original_canonical: row.try_get("", "original_canonical")?,
                lease_cid: row.try_get("", "lease_cid")?,
                new_end: row.try_get("", "new_end")?,
            });
        }
        for row in conn
            .query_all(Statement::from_sql_and_values(
                backend,
                format!(
                    "SELECT original_canonical, lease_cid, state, lease_expiry \
                     FROM renewal_lease \
                     WHERE original_canonical IN ({placeholders}) OR lease_cid IN ({placeholders})"
                ),
                values,
            ))
            .await?
        {
            leases.push(LeaseRow {
                original_canonical: row.try_get("", "original_canonical")?,
                lease_cid: row.try_get("", "lease_cid")?,
                state: row.try_get("", "state")?,
                lease_expiry: row.try_get("", "lease_expiry")?,
            });
        }
    }
    Ok((stamps, leases))
}

fn hash_values(hashes: &[Hash]) -> (String, Vec<sea_orm::Value>) {
    let placeholders = (1..=hashes.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(",");
    let values = hashes
        .iter()
        .copied()
        .map(|h| Vec::<u8>::from(h).into())
        .collect();
    (placeholders, values)
}

/// Hashes among `events` with an `event_order` entry at its space's newest
/// `seq`. Materializes candidate `event_order` rows, probes the newest `seq`
/// once per distinct space, and joins back while preserving all ties at the
/// newest `seq`.
pub(super) async fn load_history_heads<C: ConnectionTrait>(
    conn: &C,
    events: &[Hash],
) -> Result<HashSet<Hash>, DbErr> {
    let backend = conn.get_database_backend();
    let materialized = if backend == DbBackend::Postgres {
        " AS MATERIALIZED"
    } else {
        " AS"
    };
    let mut heads = HashSet::new();
    for chunk in events.chunks(DELETE_CHUNK_SIZE) {
        let (placeholders, values) = hash_values(chunk);
        for row in conn
            .query_all(Statement::from_sql_and_values(
                backend,
                format!(
                    "WITH candidates{materialized} ( \
                         SELECT e.event, e.space, e.seq \
                         FROM event_order e \
                         WHERE e.event IN ({placeholders}) \
                     ), \
                     spaces AS ( \
                         SELECT DISTINCT space FROM candidates \
                     ), \
                     space_heads AS ( \
                         SELECT s.space, \
                                (SELECT MAX(m.seq) FROM event_order m WHERE m.space = s.space) AS max_seq \
                         FROM spaces s \
                     ) \
                     SELECT DISTINCT c.event \
                     FROM candidates c \
                     JOIN space_heads h ON h.space = c.space \
                     WHERE c.seq >= h.max_seq"
                ),
                values,
            ))
            .await?
        {
            heads.insert(row.try_get::<Hash>("", "event")?);
        }
    }
    Ok(heads)
}

/// Deletes the `event_order` entries of `events`, in chunks. Materializes
/// candidate rows, probes the newest `seq` once per distinct space on the
/// primary transaction, and repeats the strict older-than check (`seq <
/// max_seq`) at delete time so all ties at the newest `seq` stay intact.
pub(super) async fn delete_history_entries<C: ConnectionTrait>(
    conn: &C,
    events: &[Hash],
) -> Result<u64, DbErr> {
    let backend = conn.get_database_backend();
    let mut deleted = 0u64;
    for chunk in events.chunks(DELETE_CHUNK_SIZE) {
        let (placeholders, values) = hash_values(chunk);
        let sql = if backend == DbBackend::Postgres {
            format!(
                "WITH candidates AS MATERIALIZED ( \
                     SELECT e.space, e.epoch, e.epoch_seq, e.seq \
                     FROM event_order e \
                     WHERE e.event IN ({placeholders}) \
                 ), \
                 spaces AS ( \
                     SELECT DISTINCT space FROM candidates \
                 ), \
                 space_heads AS ( \
                     SELECT s.space, \
                            (SELECT MAX(m.seq) FROM event_order m WHERE m.space = s.space) AS max_seq \
                     FROM spaces s \
                 ) \
                 DELETE FROM event_order \
                 USING candidates c \
                 JOIN space_heads h ON h.space = c.space \
                 WHERE event_order.space = c.space \
                   AND event_order.epoch = c.epoch \
                   AND event_order.epoch_seq = c.epoch_seq \
                   AND c.seq < h.max_seq"
            )
        } else {
            format!(
                "WITH candidates AS ( \
                     SELECT e.space, e.epoch, e.epoch_seq, e.seq \
                     FROM event_order e \
                     WHERE e.event IN ({placeholders}) \
                 ), \
                 spaces AS ( \
                     SELECT DISTINCT space FROM candidates \
                 ), \
                 space_heads AS ( \
                     SELECT s.space, \
                            (SELECT MAX(m.seq) FROM event_order m WHERE m.space = s.space) AS max_seq \
                     FROM spaces s \
                 ) \
                 DELETE FROM event_order \
                 WHERE (space, epoch, epoch_seq) IN ( \
                     SELECT c.space, c.epoch, c.epoch_seq \
                     FROM candidates c \
                     JOIN space_heads h ON h.space = c.space \
                     WHERE c.seq < h.max_seq \
                 )"
            )
        };
        deleted += conn
            .execute(Statement::from_sql_and_values(backend, sql, values))
            .await?
            .rows_affected();
    }
    Ok(deleted)
}

async fn delete_renewal_rows_for_keys<C: ConnectionTrait>(
    conn: &C,
    keys: &[Hash],
) -> Result<(), DbErr> {
    if keys.is_empty() {
        return Ok(());
    }
    let backend = conn.get_database_backend();
    for chunk in keys.chunks(DELETE_CHUNK_SIZE) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(",");
        let values: Vec<sea_orm::Value> = chunk
            .iter()
            .copied()
            .map(|h| Vec::<u8>::from(h).into())
            .collect();
        for table in ["renewal_stamp", "renewal_lease"] {
            conn.execute(Statement::from_sql_and_values(
                backend,
                format!(
                    "DELETE FROM {table} \
                     WHERE lease_cid IN ({placeholders}) OR original_canonical IN ({placeholders})"
                ),
                values.clone(),
            ))
            .await?;
        }
    }
    Ok(())
}

/// The rows the guards look at, for a set of families.
#[derive(Debug, Default)]
struct GuardFacts {
    /// Guard 1: hashes that are the parent of an edge.
    parents_with_children: HashSet<Hash>,
    /// Guard 2: revocations of a family hash.
    revocations: Vec<RevocationRow>,
    /// Guard 2: renewal rows naming a family hash.
    stamps: Vec<StampRow>,
    leases: Vec<LeaseRow>,
    /// Guard 3: hashes a policy table references.
    policy_refs: HashSet<Hash>,
    /// Guard 4: family hashes and revocation ids in shared purge residue.
    residue: HashSet<Hash>,
    /// Guard 5: members granting `tinycloud.delegation/list`.
    list_granters: HashSet<Hash>,
    /// Guard 6: family hashes and revocation ids at their space's newest
    /// sequence.
    history_heads: HashSet<Hash>,
}

impl GuardFacts {
    /// `family` if it passes every guard but the fifth, which needs rows
    /// outside the family. One failing member keeps the whole family. Facts
    /// about other families make no difference.
    fn approve(
        &self,
        family: AliasFamily,
        expired_before: OffsetDateTime,
    ) -> Option<ApprovedFamily> {
        if family.members.is_empty() {
            return None;
        }
        if family.hashes.iter().any(|h| {
            self.parents_with_children.contains(h)
                || self.policy_refs.contains(h)
                || self.residue.contains(h)
                || self.history_heads.contains(h)
        }) {
            return None;
        }
        let revocations: Vec<&RevocationRow> = self
            .revocations
            .iter()
            .filter(|r| family.hashes.contains(&r.revoked))
            .collect();
        if revocations
            .iter()
            .any(|r| self.residue.contains(&r.id) || self.history_heads.contains(&r.id))
        {
            return None;
        }

        let in_family = |a: &Hash, b: &Hash| family.hashes.contains(a) || family.hashes.contains(b);
        let stamps: Vec<&StampRow> = self
            .stamps
            .iter()
            .filter(|s| in_family(&s.original_canonical, &s.lease_cid))
            .collect();
        let leases: Vec<&LeaseRow> = self
            .leases
            .iter()
            .filter(|l| in_family(&l.original_canonical, &l.lease_cid))
            .collect();

        let revoked_past_grace = revocations
            .iter()
            .any(|r| r.revoked_at.is_some_and(|at| at < expired_before));
        let expired_past_grace = family
            .members
            .iter()
            .all(|m| m.expiry.is_some_and(|exp| exp < expired_before));
        let has_active_stamp = stamps.iter().any(|s| s.new_end >= expired_before);
        let has_active_lease = leases
            .iter()
            .any(|l| l.state != "revoked" && l.lease_expiry >= expired_before);
        let ended = expired_past_grace && !has_active_stamp && !has_active_lease;
        if !revoked_past_grace && !ended {
            return None;
        }

        let effective_expiry = if family.members.iter().any(|m| m.expiry.is_none()) {
            None
        } else {
            family
                .members
                .iter()
                .filter_map(|m| m.expiry)
                .chain(stamps.iter().map(|s| s.new_end))
                .chain(leases.iter().map(|l| l.lease_expiry))
                .max()
        };
        Some(ApprovedFamily {
            effective_expiry,
            first_revoked_at: revocations.iter().filter_map(|r| r.revoked_at).min(),
            revocations: revocations.iter().map(|r| r.id).collect(),
            ended,
            family,
        })
    }
}

/// The families that pass every guard, in input order. A family is approved
/// only when every member passes; one failing member keeps the whole family.
async fn evaluate_families<C: ConnectionTrait>(
    conn: &C,
    families: Vec<AliasFamily>,
    expired_before: OffsetDateTime,
) -> Result<Vec<ApprovedFamily>, DbErr> {
    if families.is_empty() {
        return Ok(Vec::new());
    }
    let facts = load_guard_facts(conn, &families).await?;
    let mut approved = Vec::new();
    for family in families {
        let Some(item) = facts.approve(family, expired_before) else {
            continue;
        };
        // Guard 5: wait while a list grantee still delegates outside the family.
        let ids = item.member_ids();
        let mut still_delegates = false;
        for member in item
            .family
            .members
            .iter()
            .filter(|m| facts.list_granters.contains(&m.id))
        {
            if delegation::Entity::find()
                .select_only()
                .column(delegation::Column::Id)
                .filter(delegation::Column::Delegator.eq(&member.delegatee))
                .filter(delegation::Column::Id.is_not_in(ids.iter().copied()))
                .limit(1)
                .into_tuple::<Hash>()
                .one(conn)
                .await?
                .is_some()
            {
                still_delegates = true;
                break;
            }
        }
        if !still_delegates {
            approved.push(item);
        }
    }
    Ok(approved)
}

/// Reads the [`GuardFacts`] of `families`.
async fn load_guard_facts<C: ConnectionTrait>(
    conn: &C,
    families: &[AliasFamily],
) -> Result<GuardFacts, DbErr> {
    let all_hashes: Vec<Hash> = families
        .iter()
        .flat_map(|f| f.hashes.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let member_ids: Vec<Hash> = families
        .iter()
        .flat_map(|f| f.members.iter().map(|m| m.id))
        .collect();

    // Guard 1: leaf-only across the family.
    let mut parents_with_children = HashSet::new();
    for chunk in all_hashes.chunks(DELETE_CHUNK_SIZE) {
        parents_with_children.extend(
            parent_delegations::Entity::find()
                .select_only()
                .column(parent_delegations::Column::Parent)
                .filter(parent_delegations::Column::Parent.is_in(chunk.iter().copied()))
                .into_tuple::<Hash>()
                .all(conn)
                .await?,
        );
    }

    // Guard 3: policy references, by the family's CID strings.
    let policy_refs = load_policy_references(conn, &all_hashes).await?;

    // Guard 2 inputs: revocations of any family hash, and renewal rows.
    let mut revocations = Vec::new();
    for chunk in all_hashes.chunks(DELETE_CHUNK_SIZE) {
        for (id, revoked, revoked_at) in revocation::Entity::find()
            .select_only()
            .columns([
                revocation::Column::Id,
                revocation::Column::Revoked,
                revocation::Column::RevokedAt,
            ])
            .filter(revocation::Column::Revoked.is_in(chunk.iter().copied()))
            .into_tuple::<(Hash, Hash, Option<OffsetDateTime>)>()
            .all(conn)
            .await?
        {
            revocations.push(RevocationRow {
                id,
                revoked,
                revoked_at,
            });
        }
    }
    let (stamps, leases) = load_renewal_rows(conn, &all_hashes).await?;

    // Guard 4: shared purge residue, keyed by delegation hashes and by the
    // ids of their revocations.
    let mut residue_keys = all_hashes.clone();
    residue_keys.extend(revocations.iter().map(|r| r.id));
    let mut residue = HashSet::new();
    for chunk in residue_keys.chunks(DELETE_CHUNK_SIZE) {
        residue.extend(
            space_purge_shared_residue::Entity::find()
                .select_only()
                .column(space_purge_shared_residue::Column::RecordId)
                .filter(
                    space_purge_shared_residue::Column::RecordKind
                        .is_in(["delegation", "revocation"]),
                )
                .filter(space_purge_shared_residue::Column::RecordId.is_in(chunk.iter().copied()))
                .into_tuple::<Hash>()
                .all(conn)
                .await?,
        );
    }

    // Guard 6 input: history entries at their space's newest sequence, for
    // family hashes and the ids of their revocations.
    let history_heads = load_history_heads(conn, &residue_keys).await?;

    // Guard 5 input: members granting `tinycloud.delegation/list`.
    let mut list_granters = HashSet::new();
    for chunk in member_ids.chunks(DELETE_CHUNK_SIZE) {
        list_granters.extend(
            abilities::Entity::find()
                .select_only()
                .column(abilities::Column::Delegation)
                .filter(abilities::Column::Delegation.is_in(chunk.iter().copied()))
                .filter(abilities::Column::Ability.eq("tinycloud.delegation/list"))
                .into_tuple::<Hash>()
                .all(conn)
                .await?,
        );
    }

    Ok(GuardFacts {
        parents_with_children,
        revocations,
        stamps,
        leases,
        policy_refs,
        residue,
        list_granters,
        history_heads,
    })
}

/// Load and expand all `delegation` candidate IDs revoked strictly before
/// `expired_before`, sorted ascending by serialized `bytea` bytes so slicing
/// matches PostgreSQL `ORDER BY id ASC` / `id > $cursor` order for every
/// multihash prefix.
pub(super) async fn load_revoked_delegation_candidates<C: ConnectionTrait>(
    conn: &C,
    expired_before: OffsetDateTime,
) -> Result<Vec<Hash>, DbErr> {
    let revoked_targets: HashSet<Hash> = revocation::Entity::find()
        .select_only()
        .column(revocation::Column::Revoked)
        .distinct()
        .filter(revocation::Column::RevokedAt.lt(expired_before))
        .into_tuple::<Hash>()
        .all(conn)
        .await?
        .into_iter()
        .collect();
    if revoked_targets.is_empty() {
        return Ok(Vec::new());
    }

    let targets_vec: Vec<Hash> = revoked_targets.iter().copied().collect();
    let mut all_canonicals = revoked_targets.clone();
    for chunk in targets_vec.chunks(DELETE_CHUNK_SIZE) {
        all_canonicals.extend(
            delegation_cid_alias::Entity::find()
                .select_only()
                .column(delegation_cid_alias::Column::Canonical)
                .distinct()
                .filter(delegation_cid_alias::Column::Id.is_in(chunk.iter().copied()))
                .into_tuple::<Hash>()
                .all(conn)
                .await?,
        );
    }

    let canonicals_vec: Vec<Hash> = all_canonicals.iter().copied().collect();
    let mut candidates = all_canonicals;
    for chunk in canonicals_vec.chunks(DELETE_CHUNK_SIZE) {
        candidates.extend(
            delegation_cid_alias::Entity::find()
                .select_only()
                .column(delegation_cid_alias::Column::Id)
                .distinct()
                .filter(delegation_cid_alias::Column::Canonical.is_in(chunk.iter().copied()))
                .into_tuple::<Hash>()
                .all(conn)
                .await?,
        );
    }

    let mut ordered: Vec<Hash> = candidates.into_iter().collect();
    ordered.sort_by_cached_key(|h| Vec::<u8>::from(*h));
    ordered.dedup();
    Ok(ordered)
}

fn discover_page_base_query() -> sea_orm::Select<delegation::Entity> {
    delegation::Entity::find()
        .select_only()
        .column(delegation::Column::Id)
        .filter(Expr::cust(
            "NOT EXISTS (SELECT 1 FROM parent_delegation p WHERE p.parent = delegation.id) \
             AND NOT EXISTS ( \
                 SELECT 1 FROM space_purge_shared_residue r \
                 WHERE r.record_id = delegation.id \
                   AND r.record_kind IN ('delegation', 'revocation') \
             )",
        ))
}

/// Expired rows after `after_expired`, selecting `(id, expiry)` in
/// `(expiry, id)` order, which `idx_delegation_expiry_id` returns without a
/// sort. A row without an expiry is never expired and is not returned.
pub(super) fn discover_page_branch_a_query(
    after_expired: Option<(OffsetDateTime, Hash)>,
    expired_before: OffsetDateTime,
    page_rows: u64,
) -> sea_orm::Select<delegation::Entity> {
    let mut query = discover_page_base_query()
        .column(delegation::Column::Expiry)
        .filter(delegation::Column::Expiry.lt(expired_before));
    if let Some((expiry, id)) = after_expired {
        query = query.filter(
            Expr::tuple([
                Expr::col(delegation::Column::Expiry.as_column_ref()).into(),
                Expr::col(delegation::Column::Id.as_column_ref()).into(),
            ])
            .gt(Expr::tuple([Expr::value(expiry), Expr::value(id)])),
        );
    }
    query
        .order_by_asc(delegation::Column::Expiry)
        .order_by_asc(delegation::Column::Id)
        .limit(page_rows)
}

/// Split discovery used on PostgreSQL, without any correlated `revocation`
/// subquery. Each branch continues from its own position in `cursor`:
///
/// - revoked: `revoked_candidates` after `after_id`, probed by primary key in
///   chunks of [`DELETE_CHUNK_SIZE`], keeping rows that are not expired (a row
///   without an expiry is only found here);
/// - expired: [`discover_page_branch_a_query`].
///
/// The revoked branch gets at most half of `page_rows` while the expired one
/// has rows left, so neither holds up the other.
pub(super) async fn discover_page_split<C: ConnectionTrait>(
    conn: &C,
    cursor: &DiscoveryCursor,
    expired_before: OffsetDateTime,
    page_rows: u64,
    revoked_candidates: &[Hash],
) -> Result<DiscoveredPage, DbErr> {
    let mut page = DiscoveredPage {
        ids_done: cursor.ids_done,
        expired_done: cursor.expired_done,
        ..Default::default()
    };
    if !cursor.ids_done {
        let revoked_rows = if cursor.expired_done {
            page_rows
        } else {
            page_rows.div_ceil(2)
        } as usize;
        let tail = match cursor.after_id {
            Some(after_id) => {
                let after = Vec::<u8>::from(after_id);
                let start = revoked_candidates.partition_point(|h| Vec::<u8>::from(*h) <= after);
                &revoked_candidates[start..]
            }
            None => revoked_candidates,
        };
        page.ids_done = true;
        for chunk in tail.chunks(DELETE_CHUNK_SIZE) {
            if page.ids.len() >= revoked_rows {
                page.ids_done = false;
                break;
            }
            page.ids.extend(
                discover_page_base_query()
                    .filter(delegation::Column::Id.is_in(chunk.iter().copied()))
                    .filter(
                        Condition::any()
                            .add(delegation::Column::Expiry.is_null())
                            .add(delegation::Column::Expiry.gte(expired_before)),
                    )
                    .order_by_asc(delegation::Column::Id)
                    .into_tuple::<Hash>()
                    .all(conn)
                    .await?,
            );
        }
        if page.ids.len() > revoked_rows {
            page.ids.truncate(revoked_rows);
            page.ids_done = false;
        }
    }
    let expired_rows = page_rows - page.ids.len() as u64;
    if !cursor.expired_done && expired_rows > 0 {
        page.expired =
            discover_page_branch_a_query(cursor.after_expired, expired_before, expired_rows)
                .into_tuple::<(Hash, OffsetDateTime)>()
                .all(conn)
                .await?
                .into_iter()
                .map(|(id, expiry)| (expiry, id))
                .collect();
        page.expired_done = (page.expired.len() as u64) < expired_rows;
    }
    Ok(page)
}

/// One page of candidates after `cursor`. The SQL filters are a cheap
/// prefilter; [`evaluate_families`] decides.
async fn discover_page<C: ConnectionTrait>(
    conn: &C,
    cursor: &DiscoveryCursor,
    expired_before: OffsetDateTime,
    page_rows: u64,
    revoked_candidates: &[Hash],
) -> Result<DiscoveredPage, DbErr> {
    if conn.get_database_backend() == DbBackend::Postgres {
        return discover_page_split(conn, cursor, expired_before, page_rows, revoked_candidates)
            .await;
    }
    let mut query = discover_page_base_query();
    if let Some(after_id) = cursor.after_id {
        query = query.filter(delegation::Column::Id.gt(after_id));
    }
    let ids = query
        .order_by_asc(delegation::Column::Id)
        .limit(page_rows)
        .into_tuple::<Hash>()
        .all(conn)
        .await?;
    Ok(DiscoveredPage {
        ids_done: (ids.len() as u64) < page_rows,
        ids,
        expired: Vec::new(),
        expired_done: true,
    })
}

/// Discovery for one batch, outside any transaction: reads at most
/// `max_pages` pages of `page_rows` rows from `cursor`, and returns whole
/// approved families totalling at most `batch_rows` stored rows (a single
/// family larger than `batch_rows` is returned on its own). A family that
/// does not fit leaves its branch of the cursor before it for the next batch.
#[cfg(test)]
pub(super) async fn select_batch<C: ConnectionTrait>(
    conn: &C,
    cursor: &mut DiscoveryCursor,
    expired_before: OffsetDateTime,
    batch_rows: u64,
    page_rows: u64,
    max_pages: u32,
) -> Result<SelectedBatch, DbErr> {
    let revoked_candidates = if conn.get_database_backend() == DbBackend::Postgres {
        load_revoked_delegation_candidates(conn, expired_before).await?
    } else {
        Vec::new()
    };
    select_batch_with_revoked(
        conn,
        cursor,
        expired_before,
        batch_rows,
        page_rows,
        max_pages,
        &revoked_candidates,
        DiscoveryBudget {
            pacer: None,
            first_page_exempt: false,
        },
    )
    .await
}

/// [`select_batch`] stopping once `pacer`'s budget is spent. The first page
/// runs regardless when `first_page_exempt` is set.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn select_batch_budgeted<C: ConnectionTrait>(
    conn: &C,
    cursor: &mut DiscoveryCursor,
    expired_before: OffsetDateTime,
    batch_rows: u64,
    page_rows: u64,
    max_pages: u32,
    pacer: &SweepPacer,
    first_page_exempt: bool,
) -> Result<SelectedBatch, DbErr> {
    let revoked_candidates = if conn.get_database_backend() == DbBackend::Postgres {
        load_revoked_delegation_candidates(conn, expired_before).await?
    } else {
        Vec::new()
    };
    select_batch_with_revoked(
        conn,
        cursor,
        expired_before,
        batch_rows,
        page_rows,
        max_pages,
        &revoked_candidates,
        DiscoveryBudget {
            pacer: Some(pacer),
            first_page_exempt,
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn select_batch_with_revoked<C: ConnectionTrait>(
    conn: &C,
    cursor: &mut DiscoveryCursor,
    expired_before: OffsetDateTime,
    batch_rows: u64,
    page_rows: u64,
    max_pages: u32,
    revoked_candidates: &[Hash],
    budget: DiscoveryBudget<'_>,
) -> Result<SelectedBatch, DbErr> {
    let mut batch = SelectedBatch::default();
    let mut rows = 0u64;
    let mut admitted = HashSet::new();
    for page_index in 0..max_pages {
        if cursor.exhausted() {
            break;
        }
        if budget.spent(page_index) {
            batch.stopped = true;
            break;
        }
        let page =
            discover_page(conn, cursor, expired_before, page_rows, revoked_candidates).await?;
        batch.scanned += page.len() as u64;
        let seeds: Vec<Hash> = page.seeds().collect();
        if seeds.is_empty() {
            page.finish(cursor);
            break;
        }
        // The cursor moves past a row of this page only once it is evaluated,
        // so a page dropped here is read again by a later batch or sweep.
        if budget.spent(page_index) {
            batch.stopped = true;
            break;
        }
        let families = load_families(conn, &seeds).await?;
        if budget.spent(page_index) {
            batch.stopped = true;
            break;
        }
        let mut approved: Vec<Option<ApprovedFamily>> =
            evaluate_families(conn, families, expired_before)
                .await?
                .into_iter()
                .filter(|item| item.ended || !cursor.keep_revoked)
                .map(Some)
                .collect();
        let mut family_of = HashMap::new();
        for (index, item) in approved.iter().enumerate() {
            if let Some(item) = item {
                for hash in &item.family.hashes {
                    family_of.insert(*hash, index);
                }
            }
        }
        let mut full = false;
        for (position, seed) in seeds.iter().enumerate() {
            if let Some(&index) = family_of.get(seed) {
                if let Some(item) = approved[index].as_ref() {
                    let size = item.family.members.len() as u64;
                    if !admitted.contains(&item.family.key) {
                        if rows > 0 && rows + size > batch_rows {
                            full = true;
                            break;
                        }
                        admitted.insert(item.family.key);
                        rows += size;
                        if let Some(item) = approved[index].take() {
                            batch.families.push(item);
                        }
                    }
                }
            }
            page.advance(cursor, position);
        }
        if full {
            break;
        }
        page.finish(cursor);
        if rows >= batch_rows {
            break;
        }
    }
    Ok(batch)
}

/// Deletes `families` in short transactions of at most [`FAMILIES_PER_LOCK`]
/// whole families, each under the exclusive purge lock. Each family is
/// reloaded and every guard re-checked inside its transaction; a family that
/// no longer passes is left whole.
#[cfg(test)]
pub(super) async fn prune_families<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    families: &[ApprovedFamily],
    expired_before: OffsetDateTime,
    tombstone_floor: OffsetDateTime,
) -> Result<u64, DbErr> {
    let (deleted, _) = prune_families_in_groups(
        conn,
        families,
        expired_before,
        tombstone_floor,
        FAMILIES_PER_LOCK,
    )
    .await?;
    Ok(deleted)
}

/// [`prune_families`] with `families_per_lock` whole families per lock
/// transaction. Returns the rows deleted and the transactions committed.
#[cfg(test)]
pub(super) async fn prune_families_in_groups<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    families: &[ApprovedFamily],
    expired_before: OffsetDateTime,
    tombstone_floor: OffsetDateTime,
    families_per_lock: usize,
) -> Result<(u64, usize), DbErr> {
    let mut pacer = SweepPacer::new(PrunePacing {
        pause: std::time::Duration::ZERO,
        budget: std::time::Duration::MAX,
    });
    let groups = prune_families_paced(
        conn,
        families,
        expired_before,
        tombstone_floor,
        families_per_lock,
        &mut pacer,
    )
    .await?;
    Ok((groups.deleted, groups.transactions))
}

/// What [`prune_families_paced`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct GroupsOutcome {
    /// `delegation` rows deleted.
    pub(super) deleted: u64,
    /// Lock transactions committed.
    pub(super) transactions: usize,
    /// The sweep ended early: its budget was spent, a purge-lock wait reached
    /// `lock_timeout`, or [`MAX_SET_ASIDE_IN_A_ROW`] families were set aside.
    pub(super) stopped: bool,
}

/// [`prune_families_in_groups`] under `pacer`: pauses between lock
/// transactions, stops once the sweep budget is spent, and stops when a lock
/// transaction yields on `lock_timeout`. A group that reaches its time limit
/// is retried in halves; a family that reaches it alone is set aside in
/// `pacer` and the sweep goes on, unless it was the last of
/// [`MAX_SET_ASIDE_IN_A_ROW`].
pub(super) async fn prune_families_paced<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    families: &[ApprovedFamily],
    expired_before: OffsetDateTime,
    tombstone_floor: OffsetDateTime,
    families_per_lock: usize,
    pacer: &mut SweepPacer,
) -> Result<GroupsOutcome, DbErr> {
    let mut outcome = GroupsOutcome::default();
    let mut rest = families;
    while !rest.is_empty() {
        let size = families_per_lock
            .min(pacer.group_limit)
            .clamp(1, rest.len());
        let (group, later) = rest.split_at(size);
        if !pacer.admit_transaction().await {
            outcome.stopped = true;
            break;
        }
        match prune_family_group(conn, group, expired_before, tombstone_floor).await? {
            GroupResult::Deleted(deleted) => {
                outcome.deleted += deleted;
                outcome.transactions += 1;
                if deleted > 0 {
                    pacer.set_aside_in_a_row = 0;
                }
                rest = later;
            }
            GroupResult::HoldSpent if size > 1 => pacer.group_limit = size / 2,
            GroupResult::HoldSpent => {
                pacer.set_aside.insert(group[0].family.key);
                pacer.set_aside_in_a_row += 1;
                if pacer.set_aside_in_a_row >= MAX_SET_ASIDE_IN_A_ROW {
                    outcome.stopped = true;
                    break;
                }
                rest = later;
            }
            GroupResult::LockTimeout => {
                outcome.stopped = true;
                break;
            }
        }
    }
    Ok(outcome)
}

/// How one lock transaction ended. Unless `Deleted`, it was rolled back with
/// nothing deleted.
enum GroupResult {
    /// Committed, with this many `delegation` rows deleted.
    Deleted(u64),
    /// The wait for the purge lock reached `lock_timeout`.
    LockTimeout,
    /// The purge lock was held up to its time limit.
    HoldSpent,
}

/// Deletes one group in its own lock transaction.
async fn prune_family_group<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    families: &[ApprovedFamily],
    expired_before: OffsetDateTime,
    tombstone_floor: OffsetDateTime,
) -> Result<GroupResult, DbErr> {
    if families.is_empty() {
        return Ok(GroupResult::Deleted(0));
    }
    let tx = conn.begin().await?;
    let result = if tx.get_database_backend() == DbBackend::Postgres {
        postgres::prune_family_group_in(&tx, families, expired_before, tombstone_floor).await
    } else {
        prune_family_group_in(&tx, families, expired_before, tombstone_floor).await
    };
    match result {
        Ok(deleted) => {
            tx.commit().await?;
            Ok(GroupResult::Deleted(deleted))
        }
        Err(error) if is_lock_not_available(&error) => {
            tx.rollback().await?;
            Ok(GroupResult::LockTimeout)
        }
        Err(error) if is_lock_hold_spent(&error) => {
            tx.rollback().await?;
            Ok(GroupResult::HoldSpent)
        }
        Err(error) => Err(error),
    }
}

/// The body of one transaction on a database without the purge lock: one
/// statement for each guard and table. The PostgreSQL one is
/// [`postgres::prune_family_group_in`].
async fn prune_family_group_in(
    tx: &DatabaseTransaction,
    families: &[ApprovedFamily],
    expired_before: OffsetDateTime,
    tombstone_floor: OffsetDateTime,
) -> Result<u64, DbErr> {
    let seeds: Vec<Hash> = families.iter().flat_map(|f| f.member_ids()).collect();
    let reloaded = load_families(tx, &seeds).await?;
    let approved = evaluate_families(tx, reloaded, expired_before).await?;
    if approved.is_empty() {
        return Ok(0);
    }

    // Tombstones before aliases, renewal rows or revocations go.
    let tombstones: Vec<_> = approved
        .iter()
        .filter(|item| item.needs_tombstone(tombstone_floor))
        .map(|item| {
            (
                item.family.members[0].id,
                item.first_revoked_at,
                Some(item.effective_expiry),
            )
        })
        .collect();
    for chunk in tombstones.chunks(DELETE_CHUNK_SIZE) {
        crate::space_purge_records::insert_tombstones_with_expiry(tx, chunk.to_vec()).await?;
    }

    let member_ids: Vec<Hash> = approved.iter().flat_map(|f| f.member_ids()).collect();
    let family_hashes: Vec<Hash> = approved
        .iter()
        .flat_map(|f| f.family.hashes.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    delete_renewal_rows_for_keys(tx, &family_hashes).await?;

    for chunk in member_ids.chunks(DELETE_CHUNK_SIZE) {
        abilities::Entity::delete_many()
            .filter(abilities::Column::Delegation.is_in(chunk.iter().copied()))
            .exec(tx)
            .await?;
        parent_delegations::Entity::delete_many()
            .filter(parent_delegations::Column::Child.is_in(chunk.iter().copied()))
            .exec(tx)
            .await?;
        delegation_mode::Entity::delete_many()
            .filter(delegation_mode::Column::DelegationId.is_in(chunk.iter().copied()))
            .exec(tx)
            .await?;
    }
    for chunk in family_hashes.chunks(DELETE_CHUNK_SIZE) {
        delete_history_entries(tx, chunk).await?;
        delegation_cid_alias::Entity::delete_many()
            .filter(delegation_cid_alias::Column::Id.is_in(chunk.iter().copied()))
            .exec(tx)
            .await?;
        let rev_ids: Vec<Hash> = revocation::Entity::find()
            .select_only()
            .column(revocation::Column::Id)
            .filter(revocation::Column::Revoked.is_in(chunk.iter().copied()))
            .into_tuple::<Hash>()
            .all(tx)
            .await?;
        for rev_chunk in rev_ids.chunks(DELETE_CHUNK_SIZE) {
            delete_history_entries(tx, rev_chunk).await?;
            parent_delegations::Entity::delete_many()
                .filter(parent_delegations::Column::Child.is_in(rev_chunk.iter().copied()))
                .exec(tx)
                .await?;
            revocation::Entity::delete_many()
                .filter(revocation::Column::Id.is_in(rev_chunk.iter().copied()))
                .exec(tx)
                .await?;
        }
    }
    let mut deleted = 0u64;
    for chunk in member_ids.chunks(DELETE_CHUNK_SIZE) {
        deleted += delegation::Entity::delete_many()
            .filter(delegation::Column::Id.is_in(chunk.iter().copied()))
            .exec(tx)
            .await?
            .rows_affected;
    }
    Ok(deleted)
}

/// Bounded deletion of expired or revoked leaf `delegation` rows past grace.
///
/// Each batch has two phases:
/// - Discovery ([`select_batch_with_revoked`]), outside any transaction: at most
///   `4 * clamp(batch_rows, 100, 1000)` rows are read from a cursor that
///   advances across the sweep, grouped into `delegation_cid_alias` families
///   (every stored encoding sharing a canonical hash) and pre-checked. On
///   PostgreSQL expired rows are read in `(expiry, id)` order and revoked ones
///   in `id` order ([`discover_page_split`]).
/// - Deletion ([`prune_families_paced`]): short transactions of at most
///   [`FAMILIES_PER_LOCK`] whole families, each under the exclusive
///   [`crate::space_purge_records::lock`], reload each family, re-check every
///   guard and delete whole families only. On PostgreSQL a transaction does
///   the re-check in one statement and the deletes in another, so the number
///   of round trips under the lock does not depend on the families
///   ([`postgres`]).
///
/// Pacing ([`PrunePacing::default`]): lock transactions are
/// [`INTER_GROUP_PAUSE`] apart, and the sweep ends once it has run for
/// [`SWEEP_WALL_TIME_BUDGET`] (checked between batches, before each
/// discovery page's read, family load and pre-check after the sweep's first
/// page, and between lock transactions). On PostgreSQL each lock transaction first sets
/// [`PRUNE_LOCK_TIMEOUT_SQL`]; a transaction that reaches it (SQLSTATE
/// `55P03`) is rolled back and the sweep ends. Either way the rows deleted so
/// far are returned and the rest is left for the next sweep. Once it holds the
/// lock, each statement is bounded by [`PRUNE_STATEMENT_TIMEOUT_SQL`] and none
/// starts after [`PRUNE_LOCK_HOLD_BUDGET`]; a transaction that reaches either
/// limit is rolled back and its families are retried in smaller groups. A
/// family that reaches it alone is set aside in the cursor, so later sweeps go
/// on to other families first. The sweep ends once
/// [`MAX_SET_ASIDE_IN_A_ROW`] families in a row are set aside.
///
/// A family is pruned only when every member passes all guards:
/// 1. Leaf-only: no family hash is a `parent_delegation.parent`.
/// 2. Expired past `expired_before` with no `renewal_stamp.new_end >=
///    expired_before` and no non-revoked `renewal_lease.lease_expiry >=
///    expired_before` (matching any family hash on `original_canonical` /
///    `lease_cid`); or revoked past grace (`revoked_at < expired_before`),
///    unless [`DiscoveryCursor::keep_revoked_until_expiry`] is set.
///    Revoked families whose effective expiry (the latest of the stored
///    expiry, stamp `new_end` and lease expiry) is unset or at least `now -
///    max_expiry_skew` get revocation tombstones carrying that effective
///    expiry before any row is deleted.
/// 3. Not referenced by `policy_v3_root`, `policy_v3_session`,
///    `policy_v3_registration`, `owner_share_policy`, `policy_delegation`, or
///    `policy_edge` (looked up by the family's CID strings).
/// 4. Not referenced by `space_purge_shared_residue`, neither by a family
///    hash nor by the id of a revocation of one.
/// 5. If granting `tinycloud.delegation/list`, skipped while `delegatee` still
///    appears as `delegator` on any delegation outside the family.
/// 6. No `event_order` entry of a family hash or of a revocation of one is at
///    its space's newest `seq` (the next event's `seq` derives from it); such
///    a family is pruned by a later sweep once a newer event lands.
/// 7. Deletes in FK order: tombstones -> `renewal_stamp` -> `renewal_lease` ->
///    `ability` -> `parent_delegation WHERE child` -> `delegation_mode` ->
///    `event_order` (family hashes) -> `delegation_cid_alias` ->
///    `event_order` (revocation ids) -> `revocation` -> `delegation`.
///    `epoch` and `epoch_order` rows stay, so each space keeps its sequence.
///    On PostgreSQL these are parts of one statement, and the foreign keys
///    are checked at its end.
///
/// A batch holds at most `batch_rows` stored rows unless a single family is
/// larger; families are never split across batches.
pub async fn prune_expired_delegations<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    expired_before: OffsetDateTime,
    now: OffsetDateTime,
    max_expiry_skew: time::Duration,
    batch_rows: u64,
    max_batches: u32,
) -> Result<u64, DbErr> {
    prune_expired_delegations_with_read_pool(
        conn,
        conn,
        expired_before,
        now,
        max_expiry_skew,
        batch_rows,
        max_batches,
    )
    .await
}

/// Like [`prune_expired_delegations`], running read-only candidate discovery
/// against `read_conn` (falling back to `conn` on replica read error) while
/// keeping all purge locks, authoritative re-checks, tombstones, and deletes
/// strictly on `conn`.
pub async fn prune_expired_delegations_with_read_pool<
    R: ConnectionTrait,
    C: ConnectionTrait + TransactionTrait,
>(
    read_conn: &R,
    conn: &C,
    expired_before: OffsetDateTime,
    now: OffsetDateTime,
    max_expiry_skew: time::Duration,
    batch_rows: u64,
    max_batches: u32,
) -> Result<u64, DbErr> {
    prune_expired_delegations_with_cursor_and_read_pool(
        read_conn,
        conn,
        expired_before,
        now,
        max_expiry_skew,
        batch_rows,
        max_batches,
        &mut DiscoveryCursor::default(),
    )
    .await
}

/// [`prune_expired_delegations`] continuing from `cursor`, so a sweep that
/// ends before it has read everything is continued by the next one instead of
/// starting over at rows that are being kept. A part read to its end starts
/// from the front again in the next sweep. The cursor only passes a batch
/// once its deletion has run to the end.
pub async fn prune_expired_delegations_with_cursor<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    expired_before: OffsetDateTime,
    now: OffsetDateTime,
    max_expiry_skew: time::Duration,
    batch_rows: u64,
    max_batches: u32,
    cursor: &mut DiscoveryCursor,
) -> Result<u64, DbErr> {
    prune_expired_delegations_with_cursor_and_read_pool(
        conn,
        conn,
        expired_before,
        now,
        max_expiry_skew,
        batch_rows,
        max_batches,
        cursor,
    )
    .await
}

/// Like [`prune_expired_delegations_with_cursor`], running read-only candidate
/// discovery against `read_conn` (falling back to `conn` on replica read
/// error) while keeping all purge locks, authoritative re-checks, tombstones,
/// and deletes strictly on `conn`.
#[allow(clippy::too_many_arguments)]
pub async fn prune_expired_delegations_with_cursor_and_read_pool<
    R: ConnectionTrait,
    C: ConnectionTrait + TransactionTrait,
>(
    read_conn: &R,
    conn: &C,
    expired_before: OffsetDateTime,
    now: OffsetDateTime,
    max_expiry_skew: time::Duration,
    batch_rows: u64,
    max_batches: u32,
    cursor: &mut DiscoveryCursor,
) -> Result<u64, DbErr> {
    prune_expired_delegations_paced_from_with_read_pool(
        read_conn,
        conn,
        expired_before,
        now,
        max_expiry_skew,
        batch_rows,
        max_batches,
        PrunePacing::default(),
        cursor,
    )
    .await
}

/// [`prune_expired_delegations`] with explicit `pacing`.
#[cfg(test)]
pub(super) async fn prune_expired_delegations_paced<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    expired_before: OffsetDateTime,
    now: OffsetDateTime,
    max_expiry_skew: time::Duration,
    batch_rows: u64,
    max_batches: u32,
    pacing: PrunePacing,
) -> Result<u64, DbErr> {
    prune_expired_delegations_paced_from_with_read_pool(
        conn,
        conn,
        expired_before,
        now,
        max_expiry_skew,
        batch_rows,
        max_batches,
        pacing,
        &mut DiscoveryCursor::default(),
    )
    .await
}

/// [`prune_expired_delegations_with_cursor`] with explicit `pacing`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn prune_expired_delegations_paced_from<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    expired_before: OffsetDateTime,
    now: OffsetDateTime,
    max_expiry_skew: time::Duration,
    batch_rows: u64,
    max_batches: u32,
    pacing: PrunePacing,
    cursor: &mut DiscoveryCursor,
) -> Result<u64, DbErr> {
    prune_expired_delegations_paced_from_with_read_pool(
        conn,
        conn,
        expired_before,
        now,
        max_expiry_skew,
        batch_rows,
        max_batches,
        pacing,
        cursor,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn prune_expired_delegations_paced_from_with_read_pool<
    R: ConnectionTrait,
    C: ConnectionTrait + TransactionTrait,
>(
    read_conn: &R,
    conn: &C,
    expired_before: OffsetDateTime,
    now: OffsetDateTime,
    max_expiry_skew: time::Duration,
    batch_rows: u64,
    max_batches: u32,
    pacing: PrunePacing,
    cursor: &mut DiscoveryCursor,
) -> Result<u64, DbErr> {
    cursor.set_aside_in_sweep = 0;
    if batch_rows == 0 || max_batches == 0 {
        return Ok(0);
    }
    let mut pacer = SweepPacer::new(pacing);
    let tombstone_floor = now - max_expiry_skew;
    let page_rows = discovery_page_rows(batch_rows);
    let mut use_primary = false;
    let revoked_candidates = if read_conn.get_database_backend() == DbBackend::Postgres
        && !cursor.keep_revoked
    {
        match load_revoked_delegation_candidates(read_conn, expired_before).await {
            Ok(candidates) => candidates,
            Err(error) => {
                use_primary = true;
                tracing::info!(
                    error_class = crate::db_pool::transient_error_class(&error).unwrap_or("database"),
                    "retention: read-pool revoked-candidate discovery failed; falling back to primary"
                );
                load_revoked_delegation_candidates(conn, expired_before).await?
            }
        }
    } else {
        Vec::new()
    };
    cursor.rewind_finished();
    let mut deleted = 0u64;
    for index in 0..max_batches {
        if index > 0 && pacer.budget_spent() {
            break;
        }
        // The first page of a sweep always runs, so every sweep makes
        // progress; later pages stop once the budget is spent.
        let mut next = cursor.clone();
        let batch = if use_primary {
            select_batch_with_revoked(
                conn,
                &mut next,
                expired_before,
                batch_rows,
                page_rows,
                DISCOVERY_PAGES_PER_BATCH,
                &revoked_candidates,
                DiscoveryBudget {
                    pacer: Some(&pacer),
                    first_page_exempt: index == 0,
                },
            )
            .await?
        } else {
            match select_batch_with_revoked(
                read_conn,
                &mut next,
                expired_before,
                batch_rows,
                page_rows,
                DISCOVERY_PAGES_PER_BATCH,
                &revoked_candidates,
                DiscoveryBudget {
                    pacer: Some(&pacer),
                    first_page_exempt: index == 0,
                },
            )
            .await
            {
                Ok(batch) => batch,
                Err(error) => {
                    use_primary = true;
                    next = cursor.clone();
                    tracing::info!(
                        error_class =
                            crate::db_pool::transient_error_class(&error).unwrap_or("database"),
                        "retention: read-pool delegation discovery failed; falling back to primary"
                    );
                    select_batch_with_revoked(
                        conn,
                        &mut next,
                        expired_before,
                        batch_rows,
                        page_rows,
                        DISCOVERY_PAGES_PER_BATCH,
                        &revoked_candidates,
                        DiscoveryBudget {
                            pacer: Some(&pacer),
                            first_page_exempt: index == 0,
                        },
                    )
                    .await?
                }
            }
        };
        if batch.families.is_empty() {
            *cursor = next;
            if cursor.exhausted() || batch.stopped {
                break;
            }
            continue;
        }
        let families: Vec<ApprovedFamily> = batch
            .families
            .into_iter()
            .filter(|item| !cursor.set_aside.contains_key(&item.family.key))
            .collect();
        let groups = prune_families_paced(
            conn,
            &families,
            expired_before,
            tombstone_floor,
            FAMILIES_PER_LOCK,
            &mut pacer,
        )
        .await;
        if !pacer.set_aside.is_empty() {
            tracing::info!(
                families = pacer.set_aside.len(),
                "retention: set aside delegation families that reached the time limit"
            );
            cursor.set_aside(pacer.set_aside.drain());
        }
        let groups = groups?;
        deleted += groups.deleted;
        if groups.stopped {
            // Some of this batch was not deleted: read it again next time.
            break;
        }
        next.set_aside.clone_from(&cursor.set_aside);
        next.set_aside_in_sweep = cursor.set_aside_in_sweep;
        *cursor = next;
        if batch.stopped {
            break;
        }
    }
    Ok(deleted)
}

#[cfg(test)]
pub(super) async fn load_renewal_rows_for_test<C: ConnectionTrait>(
    conn: &C,
    keys: &[Hash],
) -> (usize, usize) {
    let backend = conn.get_database_backend();
    let placeholders = (1..=keys.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(",");
    let values: Vec<sea_orm::Value> = keys
        .iter()
        .copied()
        .map(|h| Vec::<u8>::from(h).into())
        .collect();
    let stamps = conn
        .query_all(Statement::from_sql_and_values(
            backend,
            format!(
                "SELECT 1 FROM renewal_stamp \
                 WHERE original_canonical IN ({placeholders}) OR lease_cid IN ({placeholders})"
            ),
            values.clone(),
        ))
        .await
        .unwrap()
        .len();
    let leases = conn
        .query_all(Statement::from_sql_and_values(
            backend,
            format!(
                "SELECT 1 FROM renewal_lease \
                 WHERE original_canonical IN ({placeholders}) OR lease_cid IN ({placeholders})"
            ),
            values,
        ))
        .await
        .unwrap()
        .len();
    (stamps, leases)
}
