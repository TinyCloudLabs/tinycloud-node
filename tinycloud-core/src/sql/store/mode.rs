//! The per-database mode record and its state machine (TC-1491 P4.1, design
//! section 4, contract 4.6).
//!
//! One `sql_store_mode` row per SQL database says where it is mastered. An
//! absent row means [`StoreMode::PgMaster`]. [`rule`] is the transition
//! table as a pure function; [`transition_row`] applies one transition as a
//! single conditional statement on the control database. Nothing outside
//! tests calls either yet: every database stays `pg_master` or `shadow`, and
//! no request path reads the row.
//!
//! | From | To | Epoch | `owner_node` |
//! |---|---|---|---|
//! | (no row) / pg_master | shadow | keep | keep |
//! | shadow | pg_master | keep | keep |
//! | shadow | cutting_over | keep | keep |
//! | cutting_over | store_master | +1 | set to the claimant |
//! | cutting_over | shadow | keep | keep |
//! | store_master | copying_back | keep | keep |
//! | copying_back | pg_master | keep | cleared |
//! | copying_back | store_master | keep | keep |
//! | store_master | owner_lost | +1 | keep |
//! | owner_lost | store_master | +1 | set to the claimant |
//!
//! Every other pair, a mode to itself included, is refused with
//! [`ModeError::Illegal`]. The guards in the design's table (preconditions,
//! restore checks, size guard, lease expiry) belong to the callers that
//! arrive with P4.2-P4.4; this module enforces the pairs, the epoch and the
//! compare-and-set.

use std::time::{Duration, Instant};

use sea_orm::{
    sea_query::{Expr, OnConflict},
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, SqlErr,
};
use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};

use super::key::DbRef;
use super::manifest::{canonical_timestamp_from, check_db, now_timestamp};
use crate::models::{
    sql_store_manifest as manifest, sql_store_mode as row, sql_store_node_version as node_version,
};

/// Longest `owner_node` the `varchar(255)` column holds.
const MAX_OWNER_CHARS: usize = 255;

/// Longest `version` the `varchar(64)` column in `sql_store_node_version` holds.
const MAX_VERSION_CHARS: usize = 64;

/// Default lease TTL held by a store-master owner (`design §7`).
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30);

/// Default background heartbeat renewal interval for a store-master lease (`design §7`).
pub const DEFAULT_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);

/// Default monotonic safety margin subtracted from lease TTL before stopping acks (`design §7`).
pub const DEFAULT_LEASE_SAFETY_MARGIN: Duration = Duration::from_secs(5);

/// Default clock-skew safety margin waited past `lease_expires_at` before marking `owner_lost` (`design §7`).
pub const DEFAULT_CLAIM_CLOCK_SKEW_MARGIN: Duration = Duration::from_secs(5);

/// Where one SQL database is mastered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoreMode {
    /// Postgres is master; no store copy. Also what an absent row means.
    PgMaster,
    /// Postgres is master; the store holds an advisory copy.
    Shadow,
    /// A cutover is in flight; writes are fenced.
    CuttingOver,
    /// The store is the durable master; one node holds the working copy.
    StoreMaster,
    /// A copy back to Postgres is in flight.
    CopyingBack,
    /// The owner's lease expired; an operator has to decide who claims.
    OwnerLost,
}

impl StoreMode {
    pub const ALL: [Self; 6] = [
        Self::PgMaster,
        Self::Shadow,
        Self::CuttingOver,
        Self::StoreMaster,
        Self::CopyingBack,
        Self::OwnerLost,
    ];

    /// The value stored in `sql_store_mode.mode`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PgMaster => "pg_master",
            Self::Shadow => "shadow",
            Self::CuttingOver => "cutting_over",
            Self::StoreMaster => "store_master",
            Self::CopyingBack => "copying_back",
            Self::OwnerLost => "owner_lost",
        }
    }

    /// The mode a stored value names; `None` for anything else.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.as_str() == value)
    }
}

impl std::fmt::Display for StoreMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a legal transition does to `owner_node`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerChange {
    Keep,
    /// Set to the claiming node, which the caller must name.
    Set,
    Clear,
}

/// What a legal transition does to the row besides changing its mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effect {
    pub bumps_epoch: bool,
    pub owner: OwnerChange,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ModeError {
    /// The pair is not in the transition table.
    #[error("sql store mode transition {from} -> {to} is not allowed")]
    Illegal { from: StoreMode, to: StoreMode },
    /// The row is not in the expected mode and epoch (or, for a first
    /// transition, already exists). Nothing was changed.
    #[error("sql store mode row is not in the expected mode and epoch")]
    Stale,
    /// The stored mode is not one this binary knows. Refused, never guessed.
    #[error("sql store mode row holds an unknown mode")]
    Unknown,
    #[error("sql store mode request is invalid: {0}")]
    Invalid(&'static str),
    #[error("sql store mode database error: {0}")]
    Db(String),
}

impl From<sea_orm::DbErr> for ModeError {
    fn from(error: sea_orm::DbErr) -> Self {
        Self::Db(error.to_string())
    }
}

/// The transition table of design section 4.
pub fn rule(from: StoreMode, to: StoreMode) -> Result<Effect, ModeError> {
    use OwnerChange::{Clear, Keep, Set};
    use StoreMode::*;
    let (bumps_epoch, owner) = match (from, to) {
        (PgMaster, Shadow)
        | (Shadow, PgMaster)
        | (Shadow, CuttingOver)
        | (CuttingOver, Shadow)
        | (StoreMaster, CopyingBack)
        | (CopyingBack, StoreMaster) => (false, Keep),
        (CuttingOver, StoreMaster) | (OwnerLost, StoreMaster) => (true, Set),
        (StoreMaster, OwnerLost) => (true, Keep),
        (CopyingBack, PgMaster) => (false, Clear),
        _ => return Err(ModeError::Illegal { from, to }),
    };
    Ok(Effect { bumps_epoch, owner })
}

/// The row as the caller last read it: the compare half of the CAS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    pub mode: StoreMode,
    pub epoch: i64,
}

/// One database's mode row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeRow {
    pub mode: StoreMode,
    pub epoch: i64,
    pub owner_node: Option<String>,
    pub lease_holder: Option<String>,
    pub lease_expires_at: Option<String>,
    pub mode_changed_at: String,
    pub cutover_revision: Option<i64>,
    pub owner_lost_evidence: Option<String>,
}

/// A granted or renewed store-master lease along with its local monotonic
/// safety deadline (`safe_until`, `design §7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseGrant {
    pub epoch: i64,
    pub holder: String,
    pub expires_at: String,
    pub safe_until: Instant,
}

impl LeaseGrant {
    /// Whether the monotonic deadline `safe_until` is still strictly in the future.
    pub fn is_valid_at(&self, now: Instant) -> bool {
        now < self.safe_until
    }
}

impl ModeRow {
    pub fn expected(&self) -> Expected {
        Expected {
            mode: self.mode,
            epoch: self.epoch,
        }
    }
}

fn check(db: &DbRef<'_>) -> Result<(), ModeError> {
    check_db(db).map_err(|_| ModeError::Invalid("space or database id is invalid"))
}

/// The mode row of `db`; `None` means no row, which is `pg_master`. A row
/// whose mode this binary does not know is [`ModeError::Unknown`].
pub async fn read_mode<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
) -> Result<Option<ModeRow>, ModeError> {
    check(db)?;
    let Some(model) = row::Entity::find_by_id((db.space.to_owned(), db.db_id.to_owned()))
        .one(conn)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(ModeRow {
        mode: StoreMode::parse(&model.mode).ok_or(ModeError::Unknown)?,
        epoch: model.epoch,
        owner_node: model.owner_node,
        lease_holder: model.lease_holder,
        lease_expires_at: model.lease_expires_at,
        mode_changed_at: model.mode_changed_at,
        cutover_revision: model.cutover_revision,
        owner_lost_evidence: model.owner_lost_evidence,
    }))
}

fn duration_to_time(duration: Duration) -> Result<TimeDuration, ModeError> {
    TimeDuration::try_from(duration).map_err(|_| ModeError::Invalid("duration out of range"))
}

fn validate_holder(holder: &str) -> Result<(), ModeError> {
    if holder.is_empty() {
        return Err(ModeError::Invalid("owner node id is empty"));
    }
    if holder.chars().count() > MAX_OWNER_CHARS {
        return Err(ModeError::Invalid("owner node id too long"));
    }
    Ok(())
}

/// Record or heartbeat a node's software version and artifact-freeze capability
/// in `sql_store_node_version` (`design §6.1`).
pub async fn record_node_version<C: ConnectionTrait>(
    conn: &C,
    node_id: &str,
    version: &str,
    supports_artifact_freeze: bool,
) -> Result<(), ModeError> {
    validate_holder(node_id)?;
    if version.is_empty() {
        return Err(ModeError::Invalid("node version is empty"));
    }
    if version.chars().count() > MAX_VERSION_CHARS {
        return Err(ModeError::Invalid("node version too long"));
    }
    let model = node_version::ActiveModel {
        node_id: Set(node_id.to_owned()),
        version: Set(version.to_owned()),
        supports_artifact_freeze: Set(supports_artifact_freeze),
        last_seen_at: Set(now_timestamp()),
    };
    node_version::Entity::insert(model)
        .on_conflict(
            OnConflict::column(node_version::Column::NodeId)
                .update_columns([
                    node_version::Column::Version,
                    node_version::Column::SupportsArtifactFreeze,
                    node_version::Column::LastSeenAt,
                ])
                .to_owned(),
        )
        .exec(conn)
        .await?;
    Ok(())
}

/// Returns `true` only when at least one active node was seen within
/// `active_window` AND every active node reports `supports_artifact_freeze`
/// (`design §6.1`).
pub async fn all_active_nodes_support_freeze<C: ConnectionTrait>(
    conn: &C,
    active_window: Duration,
) -> Result<bool, ModeError> {
    let window = duration_to_time(active_window)?;
    let cutoff = OffsetDateTime::now_utc() - window;
    let rows = node_version::Entity::find().all(conn).await?;
    let mut active_count = 0usize;
    for entry in rows {
        let Ok(seen) = OffsetDateTime::parse(&entry.last_seen_at, &Rfc3339) else {
            return Ok(false);
        };
        if seen >= cutoff {
            if !entry.supports_artifact_freeze {
                return Ok(false);
            }
            active_count += 1;
        }
    }
    Ok(active_count > 0)
}

/// Acquire or renew a store-master lease for `holder` at `expected_epoch`
/// (`design §7`). Captures the monotonic `Instant` before the database round
/// trip so `safe_until` never overstates remaining lease lifetime.
pub async fn acquire_or_renew_lease<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    holder: &str,
    expected_epoch: i64,
    ttl: Duration,
    safety_margin: Duration,
) -> Result<LeaseGrant, ModeError> {
    check(db)?;
    validate_holder(holder)?;
    let ttl_time = duration_to_time(ttl)?;
    let started = Instant::now();
    let expires_at = canonical_timestamp_from(OffsetDateTime::now_utc() + ttl_time);
    let safe_until = started + ttl.saturating_sub(safety_margin);

    let updated = row::Entity::update_many()
        .col_expr(row::Column::LeaseHolder, Expr::value(holder.to_owned()))
        .col_expr(row::Column::LeaseExpiresAt, Expr::value(expires_at.clone()))
        .filter(row::Column::Space.eq(db.space))
        .filter(row::Column::DbId.eq(db.db_id))
        .filter(row::Column::Mode.eq(StoreMode::StoreMaster.as_str()))
        .filter(row::Column::Epoch.eq(expected_epoch))
        .filter(row::Column::OwnerNode.eq(holder))
        .exec(conn)
        .await?;

    if updated.rows_affected == 1 {
        Ok(LeaseGrant {
            epoch: expected_epoch,
            holder: holder.to_owned(),
            expires_at,
            safe_until,
        })
    } else {
        Err(ModeError::Stale)
    }
}

/// Mark a `store_master` database `owner_lost` (bumping `epoch` by 1 and
/// clearing its lease, `design §7`). Refused until `lease_expires_at +
/// clock_skew_margin` has elapsed unless non-empty `provably_stopped_evidence`
/// is supplied.
pub async fn mark_owner_lost<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
    clock_skew_margin: Duration,
    provably_stopped_evidence: Option<&str>,
) -> Result<i64, ModeError> {
    check(db)?;
    let current = read_mode(conn, db).await?.ok_or(ModeError::Stale)?;
    if current.mode != StoreMode::StoreMaster || current.epoch != expected_epoch {
        return Err(ModeError::Stale);
    }
    let trimmed_evidence = provably_stopped_evidence
        .map(str::trim)
        .filter(|e| !e.is_empty());
    let expected_expires = if trimmed_evidence.is_none() {
        let Some(raw_expires) = current.lease_expires_at.clone() else {
            return Err(ModeError::Invalid(
                "lease has not expired past clock skew margin",
            ));
        };
        let expires = OffsetDateTime::parse(&raw_expires, &Rfc3339)
            .map_err(|_| ModeError::Invalid("lease has not expired past clock skew margin"))?;
        let skew = duration_to_time(clock_skew_margin)?;
        if OffsetDateTime::now_utc() < expires + skew {
            return Err(ModeError::Invalid(
                "lease has not expired past clock skew margin",
            ));
        }
        Some(raw_expires)
    } else {
        None
    };

    let mut update = row::Entity::update_many()
        .col_expr(
            row::Column::Mode,
            Expr::value(StoreMode::OwnerLost.as_str()),
        )
        .col_expr(row::Column::Epoch, Expr::col(row::Column::Epoch).add(1))
        .col_expr(
            row::Column::LeaseHolder,
            Expr::value(Option::<String>::None),
        )
        .col_expr(
            row::Column::LeaseExpiresAt,
            Expr::value(Option::<String>::None),
        )
        .col_expr(
            row::Column::OwnerLostEvidence,
            Expr::value(trimmed_evidence.map(str::to_owned)),
        )
        .col_expr(row::Column::ModeChangedAt, Expr::value(now_timestamp()))
        .filter(row::Column::Space.eq(db.space))
        .filter(row::Column::DbId.eq(db.db_id))
        .filter(row::Column::Mode.eq(StoreMode::StoreMaster.as_str()))
        .filter(row::Column::Epoch.eq(expected_epoch));
    if let Some(raw_expires) = expected_expires {
        update = update.filter(row::Column::LeaseExpiresAt.eq(raw_expires));
    }
    let updated = update.exec(conn).await?;

    if updated.rows_affected == 1 {
        Ok(expected_epoch + 1)
    } else {
        Err(ModeError::Stale)
    }
}

/// Recovery source chosen when reclaiming an `owner_lost` database (`design §7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimSource {
    /// Same owner still holds an intact local working copy at `local_seq`.
    /// Permitted only when `claimant == owner_node` and
    /// `local_seq >= frontier.last_seq`.
    IntactDisk { local_seq: u64 },
    /// Claim cleanly from the latest published store frontier.
    StoreFrontier,
}

/// Claim or reclaim an `owner_lost` database into `store_master` (`owner_lost
/// -> store_master`, `epoch + 1`, sets `owner_node`, clears `owner_lost_evidence`,
/// and grants a fresh lease).
pub async fn reclaim_owner_lost<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
    claimant: &str,
    source: ReclaimSource,
    ttl: Duration,
    safety_margin: Duration,
) -> Result<LeaseGrant, ModeError> {
    check(db)?;
    validate_holder(claimant)?;
    let ttl_time = duration_to_time(ttl)?;
    if let ReclaimSource::IntactDisk { local_seq } = source {
        let current = read_mode(conn, db).await?.ok_or(ModeError::Stale)?;
        if current.mode != StoreMode::OwnerLost || current.epoch != expected_epoch {
            return Err(ModeError::Stale);
        }
        if current.owner_node.as_deref() != Some(claimant) {
            return Err(ModeError::Invalid(
                "intact-disk reclaim requires the same owner_node",
            ));
        }
        if let Some(frontier) =
            manifest::Entity::find_by_id((db.space.to_owned(), db.db_id.to_owned()))
                .one(conn)
                .await?
        {
            let frontier_last_seq = u64::try_from(frontier.last_seq)
                .map_err(|_| ModeError::Invalid("manifest last_seq is negative"))?;
            if local_seq < frontier_last_seq {
                return Err(ModeError::Invalid(
                    "local working copy seq is behind published manifest frontier",
                ));
            }
        }
    }
    let started = Instant::now();
    let now_utc = OffsetDateTime::now_utc();
    let now_str = canonical_timestamp_from(now_utc);
    let expires_at = canonical_timestamp_from(now_utc + ttl_time);
    let safe_until = started + ttl.saturating_sub(safety_margin);

    let mut update = row::Entity::update_many()
        .col_expr(
            row::Column::Mode,
            Expr::value(StoreMode::StoreMaster.as_str()),
        )
        .col_expr(row::Column::Epoch, Expr::col(row::Column::Epoch).add(1))
        .col_expr(
            row::Column::OwnerNode,
            Expr::value(Some(claimant.to_owned())),
        )
        .col_expr(
            row::Column::LeaseHolder,
            Expr::value(Some(claimant.to_owned())),
        )
        .col_expr(
            row::Column::LeaseExpiresAt,
            Expr::value(Some(expires_at.clone())),
        )
        .col_expr(
            row::Column::OwnerLostEvidence,
            Expr::value(Option::<String>::None),
        )
        .col_expr(row::Column::ModeChangedAt, Expr::value(now_str))
        .filter(row::Column::Space.eq(db.space))
        .filter(row::Column::DbId.eq(db.db_id))
        .filter(row::Column::Mode.eq(StoreMode::OwnerLost.as_str()))
        .filter(row::Column::Epoch.eq(expected_epoch));
    if matches!(source, ReclaimSource::IntactDisk { .. }) {
        update = update.filter(row::Column::OwnerNode.eq(claimant));
    }
    let updated = update.exec(conn).await?;

    if updated.rows_affected == 1 {
        Ok(LeaseGrant {
            epoch: expected_epoch + 1,
            holder: claimant.to_owned(),
            expires_at,
            safe_until,
        })
    } else {
        Err(ModeError::Stale)
    }
}

/// Moves `db` from `expected` to `to` and returns the row's new epoch.
///
/// `expected = None` means "no row": the only legal move is to `shadow`, an
/// insert at epoch 0 that changes nothing if any row exists
/// ([`insert_absent`]). Otherwise one `UPDATE … WHERE mode = :from AND
/// epoch = :e` that must change exactly one row. Either way a miss is
/// [`ModeError::Stale`] and nothing changed. `owner` names the claiming
/// node, required exactly when the transition sets `owner_node`.
pub async fn transition_row<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected: Option<Expected>,
    to: StoreMode,
    owner: Option<&str>,
) -> Result<i64, ModeError> {
    check(db)?;
    let from = expected.map_or(StoreMode::PgMaster, |e| e.mode);
    let effect = rule(from, to)?;
    match (effect.owner, owner) {
        (OwnerChange::Set, Some(node)) if !node.is_empty() => {
            if node.chars().count() > MAX_OWNER_CHARS {
                return Err(ModeError::Invalid("owner node id too long"));
            }
        }
        (OwnerChange::Set, _) => {
            return Err(ModeError::Invalid("entering store_master needs an owner"))
        }
        (_, Some(_)) => {
            return Err(ModeError::Invalid(
                "only entering store_master sets an owner",
            ))
        }
        (_, None) => {}
    }
    let now = now_timestamp();
    let Some(expected) = expected else {
        let first = row::ActiveModel {
            space: Set(db.space.to_owned()),
            db_id: Set(db.db_id.to_owned()),
            mode: Set(to.as_str().to_owned()),
            epoch: Set(0),
            owner_node: Set(None),
            lease_holder: Set(None),
            lease_expires_at: Set(None),
            mode_changed_at: Set(now),
            cutover_revision: Set(None),
            owner_lost_evidence: Set(None),
        };
        let plain = conn.get_database_backend() == DbBackend::MySql;
        return if insert_absent(conn, first, plain).await? {
            Ok(0)
        } else {
            Err(ModeError::Stale)
        };
    };
    let epoch = if effect.bumps_epoch {
        expected
            .epoch
            .checked_add(1)
            .ok_or(ModeError::Invalid("epoch exhausted"))?
    } else {
        expected.epoch
    };
    use row::Column as C;
    let mut update = row::Entity::update_many()
        .col_expr(C::Mode, Expr::value(to.as_str()))
        .col_expr(C::Epoch, Expr::value(epoch))
        .col_expr(C::ModeChangedAt, Expr::value(now));
    update = match effect.owner {
        OwnerChange::Keep => update,
        OwnerChange::Set => update
            .col_expr(C::OwnerNode, Expr::value(owner.map(str::to_owned)))
            .col_expr(C::OwnerLostEvidence, Expr::value(Option::<String>::None)),
        OwnerChange::Clear => update.col_expr(C::OwnerNode, Expr::value(Option::<String>::None)),
    };
    let changed = update
        .filter(C::Space.eq(db.space))
        .filter(C::DbId.eq(db.db_id))
        .filter(C::Mode.eq(from.as_str()))
        .filter(C::Epoch.eq(expected.epoch))
        .exec(conn)
        .await?
        .rows_affected;
    if changed == 1 {
        Ok(epoch)
    } else {
        Err(ModeError::Stale)
    }
}

/// Begin fenced cutover (`shadow -> cutting_over`) while recording the
/// initiating node as the provisional fence holder (`design §6`).
pub async fn begin_cutting_over<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
    initiator: &str,
    lease_ttl: Duration,
) -> Result<(), ModeError> {
    check(db)?;
    validate_holder(initiator)?;
    let ttl_time = duration_to_time(lease_ttl)?;
    let now_utc = OffsetDateTime::now_utc();
    let now_str = canonical_timestamp_from(now_utc);
    let expires_at = canonical_timestamp_from(now_utc + ttl_time);
    use row::Column as C;
    let changed = row::Entity::update_many()
        .col_expr(C::Mode, Expr::value(StoreMode::CuttingOver.as_str()))
        .col_expr(C::LeaseHolder, Expr::value(Some(initiator.to_owned())))
        .col_expr(C::LeaseExpiresAt, Expr::value(Some(expires_at)))
        .col_expr(C::CutoverRevision, Expr::value(Option::<i64>::None))
        .col_expr(C::ModeChangedAt, Expr::value(now_str))
        .filter(C::Space.eq(db.space))
        .filter(C::DbId.eq(db.db_id))
        .filter(C::Mode.eq(StoreMode::Shadow.as_str()))
        .filter(C::Epoch.eq(expected_epoch))
        .exec(conn)
        .await?
        .rows_affected;
    if changed == 1 {
        Ok(())
    } else {
        Err(ModeError::Stale)
    }
}

/// Record the frozen Postgres artifact revision `R` on an in-flight
/// `cutting_over` mode row (`design §6` step 3).
pub async fn record_cutover_revision<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
    revision: i64,
) -> Result<(), ModeError> {
    check(db)?;
    use row::Column as C;
    let changed = row::Entity::update_many()
        .col_expr(C::CutoverRevision, Expr::value(Some(revision)))
        .filter(C::Space.eq(db.space))
        .filter(C::DbId.eq(db.db_id))
        .filter(C::Mode.eq(StoreMode::CuttingOver.as_str()))
        .filter(C::Epoch.eq(expected_epoch))
        .exec(conn)
        .await?
        .rows_affected;
    if changed == 1 {
        Ok(())
    } else {
        Err(ModeError::Stale)
    }
}

/// Abort a fenced cutover cleanly back to `shadow`, clearing any tentative
/// `cutover_revision` or provisional holder (`design §6`).
pub async fn abort_cutting_over<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
) -> Result<(), ModeError> {
    check(db)?;
    use row::Column as C;
    let changed = row::Entity::update_many()
        .col_expr(C::Mode, Expr::value(StoreMode::Shadow.as_str()))
        .col_expr(C::CutoverRevision, Expr::value(Option::<i64>::None))
        .col_expr(C::LeaseHolder, Expr::value(Option::<String>::None))
        .col_expr(C::LeaseExpiresAt, Expr::value(Option::<String>::None))
        .col_expr(C::ModeChangedAt, Expr::value(now_timestamp()))
        .filter(C::Space.eq(db.space))
        .filter(C::DbId.eq(db.db_id))
        .filter(C::Mode.eq(StoreMode::CuttingOver.as_str()))
        .filter(C::Epoch.eq(expected_epoch))
        .exec(conn)
        .await?
        .rows_affected;
    if changed == 1 {
        Ok(())
    } else {
        Err(ModeError::Stale)
    }
}

/// Atomically complete step 5 of fenced cutover (`cutting_over -> store_master`,
/// `epoch + 1`, `owner_node`, `cutover_revision`, and lease grant, `design §6`).
pub async fn commit_store_master_cutover<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
    owner: &str,
    cutover_revision: i64,
    ttl: Duration,
    safety_margin: Duration,
) -> Result<LeaseGrant, ModeError> {
    check(db)?;
    validate_holder(owner)?;
    let ttl_time = duration_to_time(ttl)?;
    let next_epoch = expected_epoch
        .checked_add(1)
        .ok_or(ModeError::Invalid("epoch exhausted"))?;
    let started = Instant::now();
    let now_utc = OffsetDateTime::now_utc();
    let now_str = canonical_timestamp_from(now_utc);
    let expires_at = canonical_timestamp_from(now_utc + ttl_time);
    let safe_until = started + ttl.saturating_sub(safety_margin);
    use row::Column as C;
    let changed = row::Entity::update_many()
        .col_expr(C::Mode, Expr::value(StoreMode::StoreMaster.as_str()))
        .col_expr(C::Epoch, Expr::value(next_epoch))
        .col_expr(C::OwnerNode, Expr::value(Some(owner.to_owned())))
        .col_expr(C::LeaseHolder, Expr::value(Some(owner.to_owned())))
        .col_expr(C::LeaseExpiresAt, Expr::value(Some(expires_at.clone())))
        .col_expr(C::CutoverRevision, Expr::value(Some(cutover_revision)))
        .col_expr(C::OwnerLostEvidence, Expr::value(Option::<String>::None))
        .col_expr(C::ModeChangedAt, Expr::value(now_str))
        .filter(C::Space.eq(db.space))
        .filter(C::DbId.eq(db.db_id))
        .filter(C::Mode.eq(StoreMode::CuttingOver.as_str()))
        .filter(C::Epoch.eq(expected_epoch))
        .exec(conn)
        .await?
        .rows_affected;
    if changed == 1 {
        Ok(LeaseGrant {
            epoch: next_epoch,
            holder: owner.to_owned(),
            expires_at,
            safe_until,
        })
    } else {
        Err(ModeError::Stale)
    }
}

/// Begin fenced copy-back (`store_master -> copying_back`, `design §8`).
pub async fn begin_copy_back<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
    owner: &str,
) -> Result<(), ModeError> {
    check(db)?;
    validate_holder(owner)?;
    use row::Column as C;
    let changed = row::Entity::update_many()
        .col_expr(C::Mode, Expr::value(StoreMode::CopyingBack.as_str()))
        .col_expr(C::ModeChangedAt, Expr::value(now_timestamp()))
        .filter(C::Space.eq(db.space))
        .filter(C::DbId.eq(db.db_id))
        .filter(C::Mode.eq(StoreMode::StoreMaster.as_str()))
        .filter(C::Epoch.eq(expected_epoch))
        .filter(C::OwnerNode.eq(owner))
        .exec(conn)
        .await?
        .rows_affected;
    if changed == 1 {
        Ok(())
    } else {
        Err(ModeError::Stale)
    }
}

/// Complete copy-back (`copying_back -> pg_master` or `shadow`) inside the
/// atomic copy-back commit transaction (`design §8`).
pub async fn complete_copy_back<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
    owner: &str,
    target: StoreMode,
) -> Result<(), ModeError> {
    check(db)?;
    validate_holder(owner)?;
    if !matches!(target, StoreMode::PgMaster | StoreMode::Shadow) {
        return Err(ModeError::Illegal {
            from: StoreMode::CopyingBack,
            to: target,
        });
    }
    let now_str = now_timestamp();
    use row::Column as C;
    let changed = row::Entity::update_many()
        .col_expr(C::Mode, Expr::value(StoreMode::PgMaster.as_str()))
        .col_expr(C::OwnerNode, Expr::value(Option::<String>::None))
        .col_expr(C::LeaseHolder, Expr::value(Option::<String>::None))
        .col_expr(C::LeaseExpiresAt, Expr::value(Option::<String>::None))
        .col_expr(C::CutoverRevision, Expr::value(Option::<i64>::None))
        .col_expr(C::OwnerLostEvidence, Expr::value(Option::<String>::None))
        .col_expr(C::ModeChangedAt, Expr::value(now_str))
        .filter(C::Space.eq(db.space))
        .filter(C::DbId.eq(db.db_id))
        .filter(C::Mode.eq(StoreMode::CopyingBack.as_str()))
        .filter(C::Epoch.eq(expected_epoch))
        .filter(C::OwnerNode.eq(owner))
        .exec(conn)
        .await?
        .rows_affected;
    if changed != 1 {
        return Err(ModeError::Stale);
    }
    if target == StoreMode::Shadow {
        transition_row(
            conn,
            db,
            Some(Expected {
                mode: StoreMode::PgMaster,
                epoch: expected_epoch,
            }),
            StoreMode::Shadow,
            None,
        )
        .await?;
    }
    Ok(())
}

/// Roll back an aborted or failed copy-back cleanly (`copying_back -> store_master`).
pub async fn abort_copy_back<C: ConnectionTrait>(
    conn: &C,
    db: &DbRef<'_>,
    expected_epoch: i64,
    owner: &str,
) -> Result<(), ModeError> {
    check(db)?;
    validate_holder(owner)?;
    use row::Column as C;
    let changed = row::Entity::update_many()
        .col_expr(C::Mode, Expr::value(StoreMode::StoreMaster.as_str()))
        .col_expr(C::ModeChangedAt, Expr::value(now_timestamp()))
        .filter(C::Space.eq(db.space))
        .filter(C::DbId.eq(db.db_id))
        .filter(C::Mode.eq(StoreMode::CopyingBack.as_str()))
        .filter(C::Epoch.eq(expected_epoch))
        .filter(C::OwnerNode.eq(owner))
        .exec(conn)
        .await?
        .rows_affected;
    if changed == 1 {
        Ok(())
    } else {
        Err(ModeError::Stale)
    }
}

/// List all `cutting_over`, `copying_back`, and `store_master` rows for boot
/// recovery inspection (`design §6`).
pub async fn list_modes_for_boot_recovery<C: ConnectionTrait>(
    conn: &C,
) -> Result<Vec<(String, String, ModeRow)>, ModeError> {
    let rows = row::Entity::find()
        .filter(row::Column::Mode.is_in([
            StoreMode::CuttingOver.as_str(),
            StoreMode::CopyingBack.as_str(),
            StoreMode::StoreMaster.as_str(),
        ]))
        .all(conn)
        .await?;
    rows.into_iter()
        .map(|model| {
            let mode = StoreMode::parse(&model.mode).ok_or(ModeError::Unknown)?;
            Ok((
                model.space,
                model.db_id,
                ModeRow {
                    mode,
                    epoch: model.epoch,
                    owner_node: model.owner_node,
                    lease_holder: model.lease_holder,
                    lease_expires_at: model.lease_expires_at,
                    mode_changed_at: model.mode_changed_at,
                    cutover_revision: model.cutover_revision,
                    owner_lost_evidence: model.owner_lost_evidence,
                },
            ))
        })
        .collect()
}

/// Inserts `first` if the database has no row; `false` if one exists.
///
/// Postgres and SQLite: `INSERT … ON CONFLICT DO NOTHING`, decided by the row
/// count (a raw key violation would abort an enclosing Postgres
/// transaction). MySQL (`plain`): sea-query renders `DO NOTHING` as `ON
/// DUPLICATE KEY UPDATE`, and sqlx's `CLIENT_FOUND_ROWS` counts a duplicate
/// as one row, so the count cannot tell an insert from an existing row. There
/// a plain `INSERT` runs instead, and its key violation means the row exists
/// (as `database_artifacts` does for an absent artifact, TC-2214). A failed
/// statement does not abort a MySQL transaction.
async fn insert_absent<C: ConnectionTrait>(
    conn: &C,
    first: row::ActiveModel,
    plain: bool,
) -> Result<bool, ModeError> {
    let insert = row::Entity::insert(first);
    if plain {
        return match insert.exec_without_returning(conn).await {
            Ok(_) => Ok(true),
            Err(error) if matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
                Ok(false)
            }
            Err(error) => Err(error.into()),
        };
    }
    let inserted = insert
        .on_conflict(
            OnConflict::columns([row::Column::Space, row::Column::DbId])
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(conn)
        .await?;
    Ok(inserted == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use proptest::prelude::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, DbBackend, Statement};
    use sea_orm_migration::MigratorTrait;
    use StoreMode::*;

    /// Design section 4's table, written out independently of [`rule`]:
    /// (from, to, epoch bumps, owner change).
    const SECTION_4: [(StoreMode, StoreMode, bool, OwnerChange); 10] = [
        (PgMaster, Shadow, false, OwnerChange::Keep),
        (Shadow, PgMaster, false, OwnerChange::Keep),
        (Shadow, CuttingOver, false, OwnerChange::Keep),
        (CuttingOver, StoreMaster, true, OwnerChange::Set),
        (CuttingOver, Shadow, false, OwnerChange::Keep),
        (StoreMaster, CopyingBack, false, OwnerChange::Keep),
        (CopyingBack, PgMaster, false, OwnerChange::Clear),
        (CopyingBack, StoreMaster, false, OwnerChange::Keep),
        (StoreMaster, OwnerLost, true, OwnerChange::Keep),
        (OwnerLost, StoreMaster, true, OwnerChange::Set),
    ];

    fn spec(from: StoreMode, to: StoreMode) -> Option<Effect> {
        SECTION_4
            .iter()
            .find(|(f, t, _, _)| (*f, *t) == (from, to))
            .map(|&(_, _, bumps_epoch, owner)| Effect { bumps_epoch, owner })
    }

    const DB: DbRef<'static> = DbRef {
        space: "tinycloud:pkh:eip155:1:0xabc:default",
        db_id: "main",
    };
    const NODE: &str = "node-a";

    async fn sqlite() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        conn
    }

    fn owner_for(from: StoreMode, to: StoreMode) -> Option<&'static str> {
        matches!(spec(from, to), Some(e) if e.owner == OwnerChange::Set).then_some(NODE)
    }

    #[test]
    fn every_pair_matches_section_4() {
        let mut legal = 0;
        for from in StoreMode::ALL {
            for to in StoreMode::ALL {
                match spec(from, to) {
                    Some(effect) => {
                        legal += 1;
                        assert_eq!(rule(from, to), Ok(effect), "{from} -> {to}");
                    }
                    None => assert_eq!(
                        rule(from, to),
                        Err(ModeError::Illegal { from, to }),
                        "{from} -> {to}"
                    ),
                }
            }
        }
        assert_eq!(legal, SECTION_4.len());
    }

    #[test]
    fn stored_names_round_trip_and_fit_the_column() {
        for mode in StoreMode::ALL {
            assert_eq!(StoreMode::parse(mode.as_str()), Some(mode));
            assert!(mode.as_str().len() <= 16);
        }
        assert_eq!(StoreMode::parse("store-master"), None);
        assert_eq!(StoreMode::parse(""), None);
    }

    #[tokio::test]
    async fn absent_row_reads_as_none_and_only_shadow_creates_one() {
        let conn = sqlite().await;
        assert_eq!(read_mode(&conn, &DB).await, Ok(None));
        for to in [PgMaster, CuttingOver, StoreMaster, CopyingBack, OwnerLost] {
            assert_eq!(
                transition_row(&conn, &DB, None, to, owner_for(PgMaster, to)).await,
                Err(ModeError::Illegal { from: PgMaster, to })
            );
        }
        assert_eq!(read_mode(&conn, &DB).await, Ok(None));
        assert_eq!(transition_row(&conn, &DB, None, Shadow, None).await, Ok(0));
        // A second first transition (a concurrent allowlist) loses.
        assert_eq!(
            transition_row(&conn, &DB, None, Shadow, None).await,
            Err(ModeError::Stale)
        );
        let row = read_mode(&conn, &DB).await.unwrap().unwrap();
        assert_eq!((row.mode, row.epoch, row.owner_node), (Shadow, 0, None));
    }

    #[tokio::test]
    async fn owner_is_required_exactly_when_entering_store_master() {
        let conn = sqlite().await;
        let e = transition_row(&conn, &DB, None, Shadow, None)
            .await
            .unwrap();
        let shadow = Expected {
            mode: Shadow,
            epoch: e,
        };
        assert_eq!(
            transition_row(&conn, &DB, Some(shadow), CuttingOver, Some(NODE)).await,
            Err(ModeError::Invalid(
                "only entering store_master sets an owner"
            ))
        );
        let e = transition_row(&conn, &DB, Some(shadow), CuttingOver, None)
            .await
            .unwrap();
        let cutting = Expected {
            mode: CuttingOver,
            epoch: e,
        };
        for owner in [None, Some("")] {
            assert_eq!(
                transition_row(&conn, &DB, Some(cutting), StoreMaster, owner).await,
                Err(ModeError::Invalid("entering store_master needs an owner"))
            );
        }
        let long = "n".repeat(MAX_OWNER_CHARS + 1);
        assert_eq!(
            transition_row(&conn, &DB, Some(cutting), StoreMaster, Some(&long)).await,
            Err(ModeError::Invalid("owner node id too long"))
        );
        assert_eq!(
            read_mode(&conn, &DB).await.unwrap().unwrap().mode,
            CuttingOver
        );
    }

    #[tokio::test]
    async fn an_unknown_stored_mode_is_refused() {
        let conn = sqlite().await;
        transition_row(&conn, &DB, None, Shadow, None)
            .await
            .unwrap();
        conn.execute(Statement::from_string(
            DbBackend::Sqlite,
            "UPDATE sql_store_mode SET mode = 'evicted'".to_string(),
        ))
        .await
        .unwrap();
        assert_eq!(read_mode(&conn, &DB).await, Err(ModeError::Unknown));
    }

    /// Drives `DB` from no row to `store_master` at epoch 1.
    async fn to_store_master(conn: &DatabaseConnection) -> ModeRow {
        let e = transition_row(conn, &DB, None, Shadow, None).await.unwrap();
        let e = transition_row(
            conn,
            &DB,
            Some(Expected {
                mode: Shadow,
                epoch: e,
            }),
            CuttingOver,
            None,
        )
        .await
        .unwrap();
        let cutting = Expected {
            mode: CuttingOver,
            epoch: e,
        };
        transition_row(conn, &DB, Some(cutting), StoreMaster, Some(NODE))
            .await
            .unwrap();
        read_mode(conn, &DB).await.unwrap().unwrap()
    }

    fn first_row() -> row::ActiveModel {
        row::ActiveModel {
            space: Set(DB.space.to_owned()),
            db_id: Set(DB.db_id.to_owned()),
            mode: Set(Shadow.as_str().to_owned()),
            epoch: Set(0),
            owner_node: Set(None),
            lease_holder: Set(None),
            lease_expires_at: Set(None),
            mode_changed_at: Set(now_timestamp()),
            cutover_revision: Set(None),
            owner_lost_evidence: Set(None),
        }
    }

    /// Both insert forms, the ON CONFLICT one and MySQL's plain one (run here
    /// on SQLite, whose key violation maps to the same `SqlErr`), insert into
    /// an empty table and report an existing `store_master` row as present
    /// without touching it. MySQL itself is not in this repo's test harness.
    #[tokio::test]
    async fn insert_absent_never_reports_an_existing_row_as_inserted() {
        for plain in [false, true] {
            let conn = sqlite().await;
            assert_eq!(insert_absent(&conn, first_row(), plain).await, Ok(true));
            conn.execute(Statement::from_string(
                DbBackend::Sqlite,
                "DELETE FROM sql_store_mode".to_string(),
            ))
            .await
            .unwrap();
            let before = to_store_master(&conn).await;
            assert_eq!(
                insert_absent(&conn, first_row(), plain).await,
                Ok(false),
                "plain={plain}"
            );
            assert_eq!(read_mode(&conn, &DB).await.unwrap(), Some(before));
        }
    }

    /// One attempted transition of the random walk.
    #[derive(Debug, Clone, Copy)]
    struct Attempt {
        to: StoreMode,
        /// Present a CAS token that does not match the row.
        stale: bool,
    }

    fn attempts() -> impl Strategy<Value = Vec<Attempt>> {
        prop::collection::vec(
            (
                prop::sample::select(StoreMode::ALL.to_vec()),
                prop::bool::weighted(0.2),
            )
                .prop_map(|(to, stale)| Attempt { to, stale }),
            1..40,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// A random walk of attempted transitions against SQLite matches
        /// the section 4 model: a legal pair with the current token applies
        /// with the table's epoch and owner effect, an illegal pair is
        /// `Illegal`, a stale token is refused, and a refusal never changes
        /// the row.
        #[test]
        fn random_walk_matches_the_section_4_model(walk in attempts()) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let conn = sqlite().await;
                let mut model: Option<ModeRow> = None;
                for Attempt { to, stale } in walk {
                    let from = model.as_ref().map_or(PgMaster, |r| r.mode);
                    let expected = match (&model, stale) {
                        (Some(row), false) => Some(row.expected()),
                        (Some(row), true) => Some(Expected { mode: row.mode, epoch: row.epoch + 1 }),
                        (None, false) => None,
                        // Claims a pg_master row that does not exist.
                        (None, true) => Some(Expected { mode: PgMaster, epoch: 0 }),
                    };
                    let result =
                        transition_row(&conn, &DB, expected, to, owner_for(from, to)).await;
                    match spec(from, to) {
                        None => prop_assert_eq!(result, Err(ModeError::Illegal { from, to })),
                        Some(_) if stale => prop_assert_eq!(result, Err(ModeError::Stale)),
                        Some(effect) => {
                            let before = model.as_ref().map_or(0, |r| r.epoch);
                            let epoch = before + i64::from(effect.bumps_epoch);
                            prop_assert_eq!(result, Ok(epoch));
                            let owner_node = match effect.owner {
                                OwnerChange::Keep => model.as_ref().and_then(|r| r.owner_node.clone()),
                                OwnerChange::Set => Some(NODE.to_owned()),
                                OwnerChange::Clear => None,
                            };
                            model = Some(ModeRow {
                                mode: to,
                                epoch,
                                owner_node,
                                lease_holder: None,
                                lease_expires_at: None,
                                mode_changed_at: String::new(),
                                cutover_revision: None,
                                owner_lost_evidence: None,
                            });
                        }
                    }
                    let stored = read_mode(&conn, &DB).await.unwrap();
                    prop_assert_eq!(
                        stored.map(|r| (r.mode, r.epoch, r.owner_node)),
                        model.as_ref().map(|r| (r.mode, r.epoch, r.owner_node.clone()))
                    );
                }
                Ok(())
            })?;
        }
    }

    #[tokio::test]
    async fn record_node_version_upserts_and_gate_checks_active_window() {
        let conn = sqlite().await;
        assert!(
            !all_active_nodes_support_freeze(&conn, Duration::from_secs(60))
                .await
                .unwrap()
        );

        record_node_version(&conn, "node-a", "1.3.0", true)
            .await
            .unwrap();
        assert!(
            all_active_nodes_support_freeze(&conn, Duration::from_secs(60))
                .await
                .unwrap()
        );

        // An active old node blocking freeze fails the gate.
        record_node_version(&conn, "node-b", "1.2.9", false)
            .await
            .unwrap();
        assert!(
            !all_active_nodes_support_freeze(&conn, Duration::from_secs(60))
                .await
                .unwrap()
        );

        // Upgrade node-b in place (upsert).
        record_node_version(&conn, "node-b", "1.3.0", true)
            .await
            .unwrap();
        assert!(
            all_active_nodes_support_freeze(&conn, Duration::from_secs(60))
                .await
                .unwrap()
        );

        // Stale inactive node reporting false is outside the active window.
        let stale_ts = canonical_timestamp_from(OffsetDateTime::now_utc() - TimeDuration::hours(2));
        node_version::Entity::insert(node_version::ActiveModel {
            node_id: Set("node-old".to_owned()),
            version: Set("1.0.0".to_owned()),
            supports_artifact_freeze: Set(false),
            last_seen_at: Set(stale_ts),
        })
        .exec(&conn)
        .await
        .unwrap();
        assert!(
            all_active_nodes_support_freeze(&conn, Duration::from_secs(60))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn lease_acquire_renew_and_mark_owner_lost_skew_guard_and_evidence() {
        let conn = sqlite().await;
        let row = to_store_master(&conn).await;
        let epoch = row.epoch;

        let grant = acquire_or_renew_lease(
            &conn,
            &DB,
            NODE,
            epoch,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!((grant.epoch, grant.holder.as_str()), (epoch, NODE));
        assert!(grant.is_valid_at(Instant::now()));

        // Wrong owner or stale epoch cannot acquire/renew.
        assert_eq!(
            acquire_or_renew_lease(
                &conn,
                &DB,
                "node-b",
                epoch,
                Duration::from_secs(30),
                Duration::from_secs(5),
            )
            .await,
            Err(ModeError::Stale)
        );
        assert_eq!(
            acquire_or_renew_lease(
                &conn,
                &DB,
                NODE,
                epoch + 1,
                Duration::from_secs(30),
                Duration::from_secs(5),
            )
            .await,
            Err(ModeError::Stale)
        );

        // Active lease cannot be marked owner_lost without evidence before skew margin.
        assert!(matches!(
            mark_owner_lost(&conn, &DB, epoch, DEFAULT_CLAIM_CLOCK_SKEW_MARGIN, None).await,
            Err(ModeError::Invalid(_))
        ));

        // With explicit provably-stopped evidence, mark_owner_lost succeeds early and persists evidence.
        let lost_epoch = mark_owner_lost(
            &conn,
            &DB,
            epoch,
            DEFAULT_CLAIM_CLOCK_SKEW_MARGIN,
            Some("cvm-terminated:uid-99"),
        )
        .await
        .unwrap();
        assert_eq!(lost_epoch, epoch + 1);
        let stored = read_mode(&conn, &DB).await.unwrap().unwrap();
        assert_eq!(stored.mode, OwnerLost);
        assert_eq!(stored.lease_holder, None);
        assert_eq!(stored.lease_expires_at, None);
        assert_eq!(
            stored.owner_lost_evidence.as_deref(),
            Some("cvm-terminated:uid-99")
        );

        // Reclaim clears evidence, then test expiry + skew margin without evidence.
        let reclaimed = reclaim_owner_lost(
            &conn,
            &DB,
            lost_epoch,
            NODE,
            ReclaimSource::StoreFrontier,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(reclaimed.epoch, lost_epoch + 1);

        // Backdate lease_expires_at within skew margin -> still refused.
        let near_expired =
            canonical_timestamp_from(OffsetDateTime::now_utc() - TimeDuration::seconds(2));
        row::Entity::update_many()
            .col_expr(row::Column::LeaseExpiresAt, Expr::value(near_expired))
            .filter(row::Column::Space.eq(DB.space))
            .filter(row::Column::DbId.eq(DB.db_id))
            .exec(&conn)
            .await
            .unwrap();
        assert!(matches!(
            mark_owner_lost(&conn, &DB, reclaimed.epoch, Duration::from_secs(10), None).await,
            Err(ModeError::Invalid(_))
        ));

        // Past lease_expires_at + clock_skew_margin -> allowed without evidence.
        let expired =
            canonical_timestamp_from(OffsetDateTime::now_utc() - TimeDuration::seconds(20));
        row::Entity::update_many()
            .col_expr(row::Column::LeaseExpiresAt, Expr::value(expired))
            .filter(row::Column::Space.eq(DB.space))
            .filter(row::Column::DbId.eq(DB.db_id))
            .exec(&conn)
            .await
            .unwrap();
        let next_lost = mark_owner_lost(&conn, &DB, reclaimed.epoch, Duration::from_secs(5), None)
            .await
            .unwrap();
        let stored2 = read_mode(&conn, &DB).await.unwrap().unwrap();
        assert_eq!((stored2.mode, stored2.epoch), (OwnerLost, next_lost));
        assert_eq!(stored2.owner_lost_evidence, None);
    }

    #[tokio::test]
    async fn reclaim_owner_lost_enforces_same_owner_intact_disk_seq_and_clears_evidence() {
        let conn = sqlite().await;
        let row = to_store_master(&conn).await;
        let lost_epoch =
            mark_owner_lost(&conn, &DB, row.epoch, Duration::ZERO, Some("node-halted"))
                .await
                .unwrap();

        manifest::Entity::insert(manifest::ActiveModel {
            space: Set(DB.space.to_owned()),
            db_id: Set(DB.db_id.to_owned()),
            lineage: Set("00000000-0000-0000-0000-000000000001".into()),
            epoch: Set(row.epoch),
            revision: Set(0),
            base_snapshot_key: Set("sql/s/main/00000000-0000-0000-0000-000000000001/s1".into()),
            base_seq: Set(10),
            base_checkpoint_cid: Set("cid-10".into()),
            last_seq: Set(15),
            publish_id: Set("pub-1".into()),
            published_at: Set(now_timestamp()),
            frontier_bytes: Set(128),
        })
        .exec(&conn)
        .await
        .unwrap();

        // Foreign claimant cannot intact-disk reclaim.
        assert!(matches!(
            reclaim_owner_lost(
                &conn,
                &DB,
                lost_epoch,
                "node-b",
                ReclaimSource::IntactDisk { local_seq: 20 },
                Duration::from_secs(30),
                Duration::from_secs(5),
            )
            .await,
            Err(ModeError::Invalid(_))
        ));

        // Same owner with stale disk (`local_seq < frontier.last_seq`) is refused.
        assert!(matches!(
            reclaim_owner_lost(
                &conn,
                &DB,
                lost_epoch,
                NODE,
                ReclaimSource::IntactDisk { local_seq: 14 },
                Duration::from_secs(30),
                Duration::from_secs(5),
            )
            .await,
            Err(ModeError::Invalid(_))
        ));

        // Same owner with `local_seq >= frontier.last_seq` succeeds and clears evidence.
        let grant = reclaim_owner_lost(
            &conn,
            &DB,
            lost_epoch,
            NODE,
            ReclaimSource::IntactDisk { local_seq: 15 },
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!((grant.epoch, grant.holder.as_str()), (lost_epoch + 1, NODE));
        let stored = read_mode(&conn, &DB).await.unwrap().unwrap();
        assert_eq!(stored.mode, StoreMaster);
        assert_eq!(stored.owner_lost_evidence, None);

        // Foreign claim via StoreFrontier moves owner cleanly.
        let lost2 = mark_owner_lost(&conn, &DB, grant.epoch, Duration::ZERO, Some("reaped"))
            .await
            .unwrap();
        let grant2 = reclaim_owner_lost(
            &conn,
            &DB,
            lost2,
            "node-b",
            ReclaimSource::StoreFrontier,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(
            (grant2.epoch, grant2.holder.as_str()),
            (lost2 + 1, "node-b")
        );
        let stored2 = read_mode(&conn, &DB).await.unwrap().unwrap();
        assert_eq!(stored2.owner_node.as_deref(), Some("node-b"));
        assert_eq!(stored2.owner_lost_evidence, None);
    }
}
