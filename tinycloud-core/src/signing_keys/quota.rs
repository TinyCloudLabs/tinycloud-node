//! Bounded, persistent quota tracking for signing capabilities and compute bindings.
//!
//! Stores counters in `signing_quota` on SQLite, PostgreSQL and MySQL so restarts
//! and fresh sub-delegations against an already-used ancestor grant never reset
//! accumulated usage.
//!
//! The number of rows is bounded per owner, and the apps of one owner share
//! that room: see `count_new_rows`.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, QueryFilter, Statement,
    TransactionTrait,
};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::identity::canonicalize_principal;
use tokio::sync::Mutex;

use crate::{
    db::begin_write_transaction, db_pool::RecoveringConnection, models::signing_quota,
    renewal::RenewalNodeIdentity,
};

use super::renewed::{grant_key, grant_window, retained_counters};

/// Maximum number of quota and accounting rows belonging to one owner.
pub const MAX_QUOTA_ROWS_PER_OWNER: usize = 60_000;

/// Rows kept free for each row allocated to one app.
const FREE_ROWS_PER_APP_ROW: usize = 4;

/// An app's rows are counted per expiry period of this many seconds. A row
/// leaves the count at the end of the period it expires in.
const EXPIRY_PERIOD_SECS: i64 = 60;

/// 9999-12-31T23:59:59Z, the expiry of rows that do not expire.
const NO_EXPIRY_UNIX: i64 = 253_402_300_799;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaCharge {
    pub quota_key: String,
    pub max_invocations: u64,
    pub expires_at_unix: Option<i64>,
}

#[derive(Debug, Error)]
pub enum SigningQuotaError {
    #[error("invalid quota key or owner: {0}")]
    InvalidInput(&'static str),
    #[error("invocation quota exceeded")]
    Exceeded,
    #[error("owner quota registry limit reached")]
    RegistryFull,
    #[error("database error: {0}")]
    Db(#[from] DbErr),
}

#[derive(Clone)]
pub struct SigningQuotaStore {
    db: RecoveringConnection,
    sqlite_writer_lock: Option<Arc<Mutex<()>>>,
    renewal_identity: Option<Arc<RenewalNodeIdentity>>,
}

impl SigningQuotaStore {
    pub fn new(db: RecoveringConnection) -> Self {
        let sqlite_writer_lock =
            (db.get_database_backend() == DbBackend::Sqlite).then(|| Arc::new(Mutex::new(())));
        Self {
            db,
            sqlite_writer_lock,
            renewal_identity: None,
        }
    }

    /// The node identity that verifies this store's grant renewals.
    pub fn with_renewal_identity(mut self, identity: Option<&RenewalNodeIdentity>) -> Self {
        self.renewal_identity = identity.cloned().map(Arc::new);
        self
    }

    pub fn with_sqlite_writer_lock(mut self, lock: Option<Arc<Mutex<()>>>) -> Self {
        if self.db.get_database_backend() == DbBackend::Sqlite && lock.is_some() {
            self.sqlite_writer_lock = lock;
        }
        self
    }

    pub async fn consume_all(
        &self,
        owner_did: &str,
        app_principals: &BTreeSet<String>,
        charges: &[QuotaCharge],
        now_unix: i64,
    ) -> Result<(), SigningQuotaError> {
        let _guard = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        consume_with_renewals(
            &self.db,
            owner_did,
            app_principals,
            charges,
            now_unix,
            self.renewal_identity.as_deref(),
        )
        .await
    }
}

fn format_rfc3339(unix_secs: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix_secs)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn parse_rfc3339(value: &str) -> Result<i64, DbErr> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map(OffsetDateTime::unix_timestamp)
        .map_err(|error| DbErr::Type(error.to_string()))
}

fn normalize_charges(
    charges: &[QuotaCharge],
) -> Result<Vec<(String, u64, i64)>, SigningQuotaError> {
    // Collapse duplicate keys with the tightest ceiling and sort keys to
    // prevent row-lock deadlocks across concurrent transactions.
    let mut collapsed: BTreeMap<String, (u64, i64)> = BTreeMap::new();
    for charge in charges {
        let key = charge.quota_key.trim();
        if key.is_empty() || key.len() > 512 {
            return Err(SigningQuotaError::InvalidInput(
                "quota_key must be 1..=512 characters",
            ));
        }
        if charge.max_invocations == 0 {
            return Err(SigningQuotaError::Exceeded);
        }
        let exp = charge.expires_at_unix.unwrap_or(NO_EXPIRY_UNIX);
        collapsed
            .entry(key.to_string())
            .and_modify(|(existing_max, existing_exp)| {
                if charge.max_invocations < *existing_max {
                    *existing_max = charge.max_invocations;
                }
                *existing_exp = exp.max(*existing_exp);
            })
            .or_insert((charge.max_invocations, exp));
    }
    Ok(collapsed.into_iter().map(|(k, (m, e))| (k, m, e)).collect())
}

/// Takes one invocation from every charge, or from none of them.
///
/// `app_principals` are the canonical audiences of the signing chain's root
/// grants. Rows created by the call count against each audience, across all
/// its roots and bindings. Direct owner calls supply an empty set.
pub async fn consume_all<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    owner_did: &str,
    app_principals: &BTreeSet<String>,
    charges: &[QuotaCharge],
    now_unix: i64,
) -> Result<(), SigningQuotaError> {
    consume_with_renewals(conn, owner_did, app_principals, charges, now_unix, None).await
}

async fn consume_with_renewals<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    owner_did: &str,
    app_principals: &BTreeSet<String>,
    charges: &[QuotaCharge],
    now_unix: i64,
    renewal_identity: Option<&RenewalNodeIdentity>,
) -> Result<(), SigningQuotaError> {
    let normalized = normalize_charges(charges)?;
    if normalized.is_empty() {
        return Ok(());
    }
    let owner = canonicalize_principal(owner_did)
        .map_err(|_| SigningQuotaError::InvalidInput("owner_did must be a valid DID"))?;
    let now_str = format_rfc3339(now_unix);

    let backend = conn.get_database_backend();
    let mysql = backend == DbBackend::MySql;
    // Counts after the owner lock must observe the previous holder's commit,
    // including on InnoDB, whose default is REPEATABLE READ.
    let isolation =
        (backend != DbBackend::Sqlite).then_some(sea_orm::IsolationLevel::ReadCommitted);
    let tx = begin_write_transaction(conn, isolation).await?;
    lock_owner(&tx, &owner, now_unix).await?;
    // Rows to count, by the end of the period they expire in.
    let mut new_rows: BTreeMap<i64, i64> = BTreeMap::new();
    // Live periods that an extended counter moves out of in this call.
    let mut moved_from: BTreeMap<i64, i64> = BTreeMap::new();

    for (quota_key, max_invocations, signed_end) in &normalized {
        let mut expires_at_unix = *signed_end;
        if expires_at_unix <= now_unix {
            if let Some((identity, (id, _))) = renewal_identity.zip(grant_key(quota_key)) {
                expires_at_unix = grant_window(&tx, identity, id, now_unix)
                    .await?
                    .and_then(|graph| graph.effective_expiry(&id))
                    .filter(|end| *end > now_unix)
                    .ok_or(SigningQuotaError::Exceeded)?;
            }
        }
        let max_i64 = i64::try_from(*max_invocations).unwrap_or(i64::MAX);
        let expires_at = format_rfc3339(expires_at_unix);
        // Atomic increment against an existing row below its ceiling. The
        // UPDATE locks the row and reads its latest committed count on every
        // backend, so two callers never both take the last invocation.
        if increment_below_ceiling(&tx, quota_key, max_i64, &expires_at, &now_str).await? {
            continue;
        }

        let existing = signing_quota::Entity::find_by_id(quota_key.clone())
            .one(&tx)
            .await?;
        if existing
            .as_ref()
            .is_some_and(|row| row.used_count >= max_i64)
        {
            return Err(SigningQuotaError::Exceeded);
        }
        let new_period = period_end(expires_at_unix);
        match existing {
            None => *new_rows.entry(new_period).or_default() += 1,
            Some(row) => {
                let old_period = period_end(parse_rfc3339(&row.expires_at)?);
                if new_period > old_period {
                    *new_rows.entry(new_period).or_default() += 1;
                    if old_period > now_unix {
                        *moved_from.entry(old_period).or_default() += 1;
                    }
                }
            }
        }

        if mysql {
            // MySQL's upsert has no WHERE, and with the client's found-rows
            // flag its affected-row count cannot tell an insert from an
            // unchanged row. Create the row at zero (a concurrent creator's
            // row is kept and locked), then take one invocation with the same
            // conditional UPDATE. A refusal rolls the zero row back.
            tx.execute(Statement::from_sql_and_values(
                backend,
                "INSERT INTO signing_quota (quota_key, owner_did, used_count, expires_at, updated_at)
                 VALUES (?, ?, 0, ?, ?)
                 ON DUPLICATE KEY UPDATE
                     expires_at = CASE WHEN expires_at < VALUES(expires_at) THEN VALUES(expires_at) ELSE expires_at END",
                [
                    quota_key.clone().into(),
                    owner.clone().into(),
                    expires_at.clone().into(),
                    now_str.clone().into(),
                ],
            ))
            .await?;
            if !increment_below_ceiling(&tx, quota_key, max_i64, &expires_at, &now_str).await? {
                return Err(SigningQuotaError::Exceeded);
            }
            continue;
        }

        let inserted = tx
            .execute(Statement::from_sql_and_values(
                backend,
                "INSERT INTO signing_quota (quota_key, owner_did, used_count, expires_at, updated_at)
                 VALUES ($1, $2, 1, $3, $4)
                 ON CONFLICT (quota_key) DO UPDATE
                 SET used_count = signing_quota.used_count + 1,
                     updated_at = excluded.updated_at,
                     expires_at = CASE WHEN signing_quota.expires_at < excluded.expires_at THEN excluded.expires_at ELSE signing_quota.expires_at END
                 WHERE signing_quota.used_count < $5",
                [
                    quota_key.clone().into(),
                    owner.clone().into(),
                    expires_at.into(),
                    now_str.clone().into(),
                    max_i64.into(),
                ],
            ))
            .await?
            .rows_affected();
        if inserted != 1 {
            return Err(SigningQuotaError::Exceeded);
        }
    }

    if !new_rows.is_empty() {
        if let Some(identity) = renewal_identity {
            refresh_expired_grants(&tx, identity, &owner, now_unix, &now_str).await?;
        }
        let charged = normalized.iter().map(|(key, _, _)| key.as_str());
        delete_expired(&tx, &owner, charged, &now_str).await?;
        count_new_rows(
            &tx,
            &owner,
            app_principals,
            &new_rows,
            &moved_from,
            now_unix,
            &now_str,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Locks `owner`'s quota rows, given the canonical DID, until the transaction
/// ends. One persistent row per owner orders everything that writes them,
/// first uses and other processes included, so take it before any other row.
/// Returns that row's key.
pub(crate) async fn lock_owner<C: ConnectionTrait>(
    tx: &C,
    owner: &str,
    now_unix: i64,
) -> Result<String, DbErr> {
    let key = format!(
        "owner:{}",
        hex::encode(crate::hash::hash(owner.as_bytes()).as_ref())
    );
    let now = format_rfc3339(now_unix);
    add_row_count(tx, &key, owner, 0, NO_EXPIRY_UNIX, &now).await?;
    Ok(key)
}

/// Move any counter that is still in force to its grant's current period,
/// without taking a use. It might belong to an app other than the caller's.
async fn refresh_expired_grants<C: ConnectionTrait>(
    tx: &C,
    identity: &RenewalNodeIdentity,
    owner: &str,
    now_unix: i64,
    now: &str,
) -> Result<(), DbErr> {
    for retained in retained_counters(tx, identity, owner, now_unix, now).await? {
        let end = format_rfc3339(retained.end);
        signing_quota::Entity::update_many()
            .col_expr(
                signing_quota::Column::ExpiresAt,
                sea_orm::sea_query::Expr::value(end),
            )
            .filter(signing_quota::Column::QuotaKey.eq(&retained.key))
            .exec(tx)
            .await?;
        let period = period_end(retained.end);
        let previous_period = period_end(parse_rfc3339(&retained.previous_expiry)?);
        if period <= previous_period {
            continue;
        }
        for app in retained.apps {
            let app = app_hash(owner, &app);
            if previous_period > now_unix {
                sub_row_count(tx, &period_key(&app, previous_period), 1, now).await?;
            }
            add_row_count(tx, &period_key(&app, period), owner, 1, period, now).await?;
        }
    }
    Ok(())
}

/// Deletes `owner`'s expired rows, except the counters in `charged`, which the
/// current call uses.
async fn delete_expired<C: ConnectionTrait>(
    tx: &C,
    owner: &str,
    charged: impl Iterator<Item = &str>,
    now: &str,
) -> Result<(), DbErr> {
    let backend = tx.get_database_backend();
    let mut values: Vec<sea_orm::Value> = vec![owner.into(), now.into()];
    values.extend(charged.map(Into::into));
    let mark = |n: usize| match backend {
        DbBackend::MySql => "?".to_string(),
        _ => format!("${n}"),
    };
    let kept: Vec<_> = (3..=values.len()).map(mark).collect();
    let sql = format!(
        "DELETE FROM signing_quota
         WHERE owner_did = {} AND expires_at <= {} AND quota_key NOT IN ({})",
        mark(1),
        mark(2),
        kept.join(", ")
    );
    tx.execute(Statement::from_sql_and_values(backend, sql, values))
        .await?;
    Ok(())
}

/// The end of the expiry period that `expires_at_unix` falls in.
fn period_end(expires_at_unix: i64) -> i64 {
    let periods =
        (expires_at_unix.clamp(0, NO_EXPIRY_UNIX) + EXPIRY_PERIOD_SECS - 1) / EXPIRY_PERIOD_SECS;
    (periods * EXPIRY_PERIOD_SECS).min(NO_EXPIRY_UNIX)
}

/// Counts `new_rows`, given by the end of their expiry period, against each
/// root audience, and refuses them when the owner or an app has no room left.
/// One app may have one live row per [`FREE_ROWS_PER_APP_ROW`] rows that stay
/// free for the owner, across all its roots and bindings. Existing counters
/// stay usable when that allocation is taken, up to their expiry.
///
/// An app's live rows are the sum of its rows `rows:<app>:<period end>`. Each
/// expires with its period, so an expired counter leaves the count within
/// [`EXPIRY_PERIOD_SECS`]. These rows count toward the owner total like any
/// other, which bounds them however widely an app spreads its expiries.
///
/// Rows written before apps were counted are in the owner total only.
///
/// The caller holds the owner lock through commit, making both bounds exact.
async fn count_new_rows<C: ConnectionTrait>(
    tx: &C,
    owner: &str,
    app_principals: &BTreeSet<String>,
    new_rows: &BTreeMap<i64, i64>,
    moved_from: &BTreeMap<i64, i64>,
    now_unix: i64,
    now: &str,
) -> Result<(), SigningQuotaError> {
    let backend = tx.get_database_backend();
    let mysql = backend == DbBackend::MySql;
    // A range over the primary key. Its bounds and every key between them
    // differ only in twelve digits, which sort alike in every collation.
    let sql = if mysql {
        "SELECT CAST(COALESCE(SUM(used_count), 0) AS SIGNED) AS n FROM signing_quota
         WHERE quota_key > ? AND quota_key <= ?"
    } else {
        "SELECT CAST(COALESCE(SUM(used_count), 0) AS BIGINT) AS n FROM signing_quota
         WHERE quota_key > $1 AND quota_key <= $2"
    };
    let mut most_rows = 0;
    for app in app_principals {
        let app = app_hash(owner, app);
        let key = |period_end: i64| period_key(&app, period_end);
        for (&period_end, &count) in moved_from {
            sub_row_count(tx, &key(period_end), count, now).await?;
        }
        for (&period_end, &count) in new_rows {
            add_row_count(tx, &key(period_end), owner, count, period_end, now).await?;
        }
        let live = tx
            .query_one(Statement::from_sql_and_values(
                backend,
                sql,
                [key(now_unix.max(0)).into(), key(NO_EXPIRY_UNIX).into()],
            ))
            .await?
            .ok_or_else(|| DbErr::Custom("signing_quota sum returned no row".into()))?
            .try_get::<i64>("", "n")?;
        most_rows = most_rows.max(live);
    }

    let sql = if mysql {
        "SELECT count(*) AS n FROM signing_quota WHERE owner_did = ?"
    } else {
        "SELECT count(*) AS n FROM signing_quota WHERE owner_did = $1"
    };
    let total = tx
        .query_one(Statement::from_sql_and_values(backend, sql, [owner.into()]))
        .await?
        .ok_or_else(|| DbErr::Custom("signing_quota count returned no row".into()))?
        .try_get::<i64>("", "n")?;
    let free = MAX_QUOTA_ROWS_PER_OWNER as i64 - total;
    if free < 0 || most_rows > free / FREE_ROWS_PER_APP_ROW as i64 {
        return Err(SigningQuotaError::RegistryFull);
    }
    Ok(())
}

fn app_hash(owner: &str, app: &str) -> String {
    // The pair is distinct even when an app serves several owners.
    hex::encode(crate::hash::hash(format!("{owner}\0{app}").as_bytes()).as_ref())
}

fn period_key(app_hash: &str, end: i64) -> String {
    format!("rows:{app_hash}:{end:012}")
}

/// Subtracts `count` from an accounting row, removing it when its count
/// reaches zero. A no-op when the row does not exist.
async fn sub_row_count<C: ConnectionTrait>(
    tx: &C,
    key: &str,
    count: i64,
    now: &str,
) -> Result<(), DbErr> {
    let backend = tx.get_database_backend();
    let (delete_sql, update_sql) = if backend == DbBackend::MySql {
        (
            "DELETE FROM signing_quota WHERE quota_key = ? AND used_count <= ?",
            "UPDATE signing_quota SET used_count = used_count - ?, updated_at = ?
             WHERE quota_key = ? AND used_count > ?",
        )
    } else {
        (
            "DELETE FROM signing_quota WHERE quota_key = $1 AND used_count <= $2",
            "UPDATE signing_quota SET used_count = used_count - $1, updated_at = $2
             WHERE quota_key = $3 AND used_count > $4",
        )
    };
    let deleted = tx
        .execute(Statement::from_sql_and_values(
            backend,
            delete_sql,
            [key.into(), count.into()],
        ))
        .await?
        .rows_affected();
    if deleted == 0 {
        tx.execute(Statement::from_sql_and_values(
            backend,
            update_sql,
            [count.into(), now.into(), key.into(), count.into()],
        ))
        .await?;
    }
    Ok(())
}

/// Upserts an accounting row, holding its exclusive lock until transaction
/// end. One key always has the same expiry.
async fn add_row_count<C: ConnectionTrait>(
    tx: &C,
    key: &str,
    owner: &str,
    count: i64,
    expires_at_unix: i64,
    now: &str,
) -> Result<(), DbErr> {
    let backend = tx.get_database_backend();
    let sql = if backend == DbBackend::MySql {
        "INSERT INTO signing_quota (quota_key, owner_did, used_count, expires_at, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
             used_count = used_count + VALUES(used_count),
             updated_at = VALUES(updated_at)"
    } else {
        "INSERT INTO signing_quota (quota_key, owner_did, used_count, expires_at, updated_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (quota_key) DO UPDATE
         SET used_count = signing_quota.used_count + excluded.used_count,
             updated_at = excluded.updated_at"
    };
    tx.execute(Statement::from_sql_and_values(
        backend,
        sql,
        [
            key.into(),
            owner.into(),
            count.into(),
            format_rfc3339(expires_at_unix).into(),
            now.into(),
        ],
    ))
    .await?;
    Ok(())
}

/// Adds one use to `quota_key` if it is below `max` and lasts until
/// `expires_at`. Returns whether the row was incremented.
async fn increment_below_ceiling<C: ConnectionTrait>(
    tx: &C,
    quota_key: &str,
    max: i64,
    expires_at: &str,
    now: &str,
) -> Result<bool, DbErr> {
    let backend = tx.get_database_backend();
    let statement = if backend == DbBackend::MySql {
        Statement::from_sql_and_values(
            backend,
            "UPDATE signing_quota
             SET used_count = used_count + 1, updated_at = ?
             WHERE quota_key = ? AND used_count < ? AND expires_at >= ?",
            [now.into(), quota_key.into(), max.into(), expires_at.into()],
        )
    } else {
        Statement::from_sql_and_values(
            backend,
            "UPDATE signing_quota
             SET used_count = used_count + 1, updated_at = $1
             WHERE quota_key = $2 AND used_count < $3 AND expires_at >= $4",
            [now.into(), quota_key.into(), max.into(), expires_at.into()],
        )
    };
    Ok(tx.execute(statement).await?.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    async fn quota_persists_across_fresh_subdelegations() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();

        let owner = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111";
        let root_charge = QuotaCharge {
            quota_key: "grant:bafyroot1".to_string(),
            max_invocations: 2,
            expires_at_unix: Some(2_000_000_000),
        };
        let sub_a = QuotaCharge {
            quota_key: "grant:bafysub_a".to_string(),
            max_invocations: 2,
            expires_at_unix: Some(2_000_000_000),
        };
        let sub_b = QuotaCharge {
            quota_key: "grant:bafysub_b".to_string(),
            max_invocations: 2,
            expires_at_unix: Some(2_000_000_000),
        };

        consume_all(
            &db,
            owner,
            &BTreeSet::new(),
            &[sub_a.clone(), root_charge.clone()],
            1_900_000_000,
        )
        .await
        .unwrap();
        consume_all(
            &db,
            owner,
            &BTreeSet::new(),
            &[sub_b.clone(), root_charge.clone()],
            1_900_000_001,
        )
        .await
        .unwrap();

        // A third sub-delegation under the same root grant fails because root used_count == 2.
        let sub_c = QuotaCharge {
            quota_key: "grant:bafysub_c".to_string(),
            max_invocations: 2,
            expires_at_unix: Some(2_000_000_000),
        };
        let err = consume_all(
            &db,
            owner,
            &BTreeSet::new(),
            &[sub_c, root_charge.clone()],
            1_900_000_002,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SigningQuotaError::Exceeded), "{err}");

        // Atomic rollback ensures sub_c was not incremented when root_charge exceeded.
        assert!(
            signing_quota::Entity::find_by_id("grant:bafysub_c".to_string())
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }

    const ROOT_LIMIT: u64 = 3;

    /// Many first uses race for one root grant (no row yet) and each charges
    /// a sub-grant of its own: exactly `ROOT_LIMIT` succeed, the rest are
    /// refused as exhausted rather than failing, and refused calls leave no
    /// sub-grant row behind.
    async fn assert_concurrent_first_uses_are_exact(db: sea_orm::DatabaseConnection) {
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        let owner = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111";
        let mut tasks = Vec::new();
        for i in 0..24 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                let charges = [
                    QuotaCharge {
                        quota_key: format!("grant:sub_{i:02}"),
                        max_invocations: 2,
                        expires_at_unix: Some(2_000_000_000),
                    },
                    QuotaCharge {
                        quota_key: "grant:root".to_string(),
                        max_invocations: ROOT_LIMIT,
                        expires_at_unix: Some(2_000_000_000),
                    },
                ];
                let roots = BTreeSet::from(["root".to_string()]);
                store
                    .consume_all(owner, &roots, &charges, 1_900_000_000)
                    .await
            }));
        }
        let mut admitted = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(()) => admitted += 1,
                Err(SigningQuotaError::Exceeded) => {}
                Err(other) => panic!("unexpected quota failure: {other}"),
            }
        }
        assert_eq!(admitted, ROOT_LIMIT);

        let rows = signing_quota::Entity::find().all(&db).await.unwrap();
        let root = rows
            .iter()
            .find(|row| row.quota_key == "grant:root")
            .unwrap();
        assert_eq!(root.used_count, ROOT_LIMIT as i64);
        let subs: Vec<_> = rows
            .iter()
            .filter(|row| row.quota_key.starts_with("grant:sub_"))
            .collect();
        assert_eq!(subs.len() as u64, ROOT_LIMIT);
        assert!(subs.iter().all(|row| row.used_count == 1));

        // The root is spent for later callers too.
        let err = store
            .consume_all(
                owner,
                &BTreeSet::from(["root".to_string()]),
                &[QuotaCharge {
                    quota_key: "grant:root".to_string(),
                    max_invocations: ROOT_LIMIT,
                    expires_at_unix: Some(2_000_000_000),
                }],
                1_900_000_001,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, SigningQuotaError::Exceeded), "{err}");
    }

    const OWNER: &str = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111";
    const NOW: i64 = 1_900_000_000;
    const EXPIRY: i64 = 2_000_000_000;

    fn grant(cid: &str, max_invocations: u64) -> QuotaCharge {
        QuotaCharge {
            quota_key: format!("grant:{cid}"),
            max_invocations,
            expires_at_unix: Some(EXPIRY),
        }
    }

    /// One call under root grant `root`: charges the root and each of `subs`.
    async fn call(
        store: &SigningQuotaStore,
        root: &str,
        root_max: u64,
        subs: &[QuotaCharge],
        now: i64,
    ) -> Result<(), SigningQuotaError> {
        let mut charges = subs.to_vec();
        charges.push(grant(root, root_max));
        let app = if root.starts_with("busy") {
            "busy"
        } else {
            root
        };
        let roots = BTreeSet::from([app.to_string()]);
        store.consume_all(OWNER, &roots, &charges, now).await
    }

    async fn all_rows(db: &sea_orm::DatabaseConnection) -> Vec<signing_quota::Model> {
        let mut rows = signing_quota::Entity::find().all(db).await.unwrap();
        rows.sort_unstable_by(|a, b| a.quota_key.cmp(&b.quota_key));
        rows
    }

    /// Calls under `root` that each bring fresh sub-grants, from four callers
    /// at once, until not even one more sub-grant is accepted.
    async fn fill(store: &SigningQuotaStore, root: &str) {
        call(store, root, 10_000, &[], NOW).await.unwrap();
        let mut tasks = Vec::new();
        for caller in 0..4 {
            let (store, root) = (store.clone(), root.to_string());
            tasks.push(tokio::spawn(async move {
                for per_call in [200, 1] {
                    for n in 0.. {
                        let subs: Vec<_> = (0..per_call)
                            .map(|i| grant(&format!("{root}-{caller}-{per_call}-{n}-{i}"), 10_000))
                            .collect();
                        match call(&store, &root, 10_000, &subs, NOW).await {
                            Ok(()) => {}
                            Err(SigningQuotaError::RegistryFull) => break,
                            Err(other) => panic!("unexpected quota failure: {other}"),
                        }
                    }
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    }

    /// One app takes its allocation, then tries several more root grants and
    /// bindings. Another app's direct and nested grants still sign.
    async fn assert_root_grants_leave_room_for_others(
        db: sea_orm::DatabaseConnection,
        roots: usize,
    ) {
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        fill(&store, "busy0").await;
        let before = all_rows(&db).await;
        for n in 1..=roots {
            let err = call(&store, &format!("busy{n}"), 10_000, &[], NOW)
                .await
                .unwrap_err();
            assert!(matches!(err, SigningQuotaError::RegistryFull), "{err}");
            let binding = QuotaCharge {
                quota_key: format!("binding:space:{n}"),
                max_invocations: 10_000,
                expires_at_unix: None,
            };
            let err = call(&store, "busy0", 10_000, &[binding], NOW)
                .await
                .unwrap_err();
            assert!(matches!(err, SigningQuotaError::RegistryFull), "{err}");
        }
        assert_eq!(all_rows(&db).await, before);
        assert!(before.len() >= 10_001);
        assert!(all_rows(&db).await.len() <= MAX_QUOTA_ROWS_PER_OWNER);
        call(&store, "busy0", 10_000, &[], NOW).await.unwrap();

        call(&store, "sibling", 10_000, &[], NOW).await.unwrap();
        for n in 0..50 {
            let sub = grant(&format!("sibling-sub{n}"), 1);
            call(&store, "sibling", 10_000, &[sub], NOW).await.unwrap();
        }
        assert!(all_rows(&db).await.len() <= MAX_QUOTA_ROWS_PER_OWNER);
    }

    /// Lifetime of the short-lived sub-grants below, in seconds.
    const SHORT: i64 = 60;

    /// One app with a long root grant and a non-expiring binding, both used up
    /// and replaced every 10,000 calls, brings `per_call` fresh short-lived
    /// sub-grants with each of `calls` calls, one call a second. Returns the
    /// time after the last call.
    async fn sign_with_short_lived_subgrants(
        store: &SigningQuotaStore,
        calls: i64,
        per_call: usize,
    ) -> i64 {
        for n in 0..calls {
            let now = NOW + n;
            let mut charges: Vec<_> = (0..per_call)
                .map(|i| QuotaCharge {
                    quota_key: format!("grant:short-{n}-{i}"),
                    max_invocations: 1,
                    expires_at_unix: Some(now + SHORT),
                })
                .collect();
            charges.push(QuotaCharge {
                quota_key: format!("binding:space:{}", n / 10_000),
                max_invocations: 10_000,
                expires_at_unix: None,
            });
            let root = format!("busy{}", n / 10_000);
            if let Err(err) = call(store, &root, 10_000, &charges, now).await {
                panic!("call {n} of {calls}: {err}");
            }
        }
        NOW + calls
    }

    #[tokio::test]
    async fn an_app_signs_with_any_number_of_short_lived_subgrants_over_time() {
        let db = sqlite_db().await;
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        sign_with_short_lived_subgrants(&store, 15_000, 2).await;
        let rows = all_rows(&db).await.len();
        assert!(rows < 300, "{rows}");
    }

    /// Sub-grants that expired leave the app its whole allocation; the same
    /// number alive at once fills it, a sibling still signs, and the app gets
    /// its room back when they expire.
    async fn assert_allocation_follows_live_rows(db: sea_orm::DatabaseConnection) {
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        let now = sign_with_short_lived_subgrants(&store, 200, 100).await + 2 * SHORT;

        let mut live = 0;
        for per_call in [200, 1] {
            for n in 0.. {
                let subs: Vec<_> = (0..per_call)
                    .map(|i| QuotaCharge {
                        quota_key: format!("grant:live-{per_call}-{n}-{i}"),
                        max_invocations: 1,
                        expires_at_unix: Some(now + SHORT),
                    })
                    .collect();
                match call(&store, "busy0", 10_000, &subs, now).await {
                    Ok(()) => live += per_call,
                    Err(SigningQuotaError::RegistryFull) => break,
                    Err(other) => panic!("unexpected quota failure: {other}"),
                }
            }
        }
        // One fifth of the owner's rows, less a few accounting rows.
        assert!((11_990..=11_999).contains(&live), "{live}");
        call(&store, "busy0", 10_000, &[], now).await.unwrap();
        call(&store, "sibling", 10_000, &[grant("sibling-sub", 1)], now)
            .await
            .unwrap();
        assert!(all_rows(&db).await.len() <= MAX_QUOTA_ROWS_PER_OWNER);

        let now = now + 2 * SHORT;
        call(&store, "busy0", 10_000, &[grant("again", 1)], now)
            .await
            .unwrap();
        assert!(all_rows(&db).await.len() < 20);
    }

    #[tokio::test]
    async fn sqlite_allocation_follows_live_rows() {
        assert_allocation_follows_live_rows(sqlite_db().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_allocation_follows_live_rows() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_allocation_follows_live_rows")
                .await
        else {
            return;
        };
        assert_allocation_follows_live_rows(fixture.connect(4).await).await;
    }

    /// Not run in CI, like the MySQL tests below.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql_allocation_follows_live_rows() {
        let Some(fixture) = crate::test_support::MySqlTestDatabase::new(
            "mysql_allocation_follows_live_rows",
            &[MYSQL_TABLE],
        )
        .await
        else {
            return;
        };
        assert_allocation_follows_live_rows(fixture.connect(4).await).await;
    }

    async fn sqlite_db() -> sea_orm::DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        db
    }

    /// Counters from an earlier version, with no app allocation attached.
    async fn seed(db: &sea_orm::DatabaseConnection, count: usize, expires_at: i64) {
        let (prefix, key, numbers) = match db.get_database_backend() {
            DbBackend::Sqlite => (
                format!("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count})"),
                "'grant:earlier' || i",
                "n".to_string(),
            ),
            DbBackend::Postgres => (
                String::new(),
                "'grant:earlier' || i",
                format!("generate_series(1, {count}) AS n(i)"),
            ),
            DbBackend::MySql => {
                let digits = "(SELECT 0 AS i UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)";
                (
                    String::new(),
                    "CONCAT('grant:earlier', i)",
                    format!("(SELECT a.i + 10*b.i + 100*c.i + 1000*d.i + 10000*e.i + 1 AS i FROM {digits} a CROSS JOIN {digits} b CROSS JOIN {digits} c CROSS JOIN {digits} d CROSS JOIN {digits} e) n"),
                )
            }
        };
        db.execute_unprepared(&format!(
            "{prefix}
             INSERT INTO signing_quota (quota_key, owner_did, used_count, expires_at, updated_at)
             SELECT {key}, '{OWNER}', 1, '{}', '{}' FROM {numbers} WHERE i <= {count}",
            format_rfc3339(expires_at),
            format_rfc3339(NOW),
        ))
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqlite_root_grants_leave_room_for_others() {
        let db = sqlite_db().await;
        assert_root_grants_leave_room_for_others(db, 3).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_root_grants_leave_room_for_others() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_root_grants_leave_room_for_others",
        )
        .await
        else {
            return;
        };
        assert_root_grants_leave_room_for_others(fixture.connect(8).await, 1).await;
    }

    /// Not run in CI, like the MySQL test below.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql_root_grants_leave_room_for_others() {
        let Some(fixture) = crate::test_support::MySqlTestDatabase::new(
            "mysql_root_grants_leave_room_for_others",
            &[MYSQL_TABLE],
        )
        .await
        else {
            return;
        };
        assert_root_grants_leave_room_for_others(fixture.connect(8).await, 1).await;
    }

    #[tokio::test]
    async fn owner_with_ten_thousand_earlier_counters_can_use_new_grants() {
        let db = sqlite_db().await;
        seed(&db, 10_000, EXPIRY).await;
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        for n in 0..50 {
            let sub = grant(&format!("new-sub{n}"), 1);
            call(&store, "new", 10_000, &[sub], NOW).await.unwrap();
        }
    }

    async fn assert_owner_bound_and_expiry(db: sea_orm::DatabaseConnection) {
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        call(&store, "known", 10_000, &[], NOW).await.unwrap();
        let used = all_rows(&db).await.len();
        seed(&db, MAX_QUOTA_ROWS_PER_OWNER - used - 6, NOW + 10).await;

        let mut tasks = Vec::new();
        for n in 0..24 {
            // Independent store instances: the database, not a local mutex,
            // serializes these owner calls.
            let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
            tasks.push(tokio::spawn(async move {
                store
                    .consume_all(
                        OWNER,
                        &BTreeSet::new(),
                        &[grant(&format!("direct{n}"), 1)],
                        NOW,
                    )
                    .await
            }));
        }
        let mut admitted = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(()) => admitted += 1,
                Err(SigningQuotaError::RegistryFull) => {}
                Err(err) => panic!("unexpected quota failure: {err}"),
            }
        }
        assert_eq!(admitted, 6);
        assert_eq!(all_rows(&db).await.len(), MAX_QUOTA_ROWS_PER_OWNER);
        let err = call(&store, "late", 10_000, &[], NOW).await.unwrap_err();
        assert!(matches!(err, SigningQuotaError::RegistryFull), "{err}");
        call(&store, "known", 10_000, &[], NOW).await.unwrap();

        call(&store, "late", 10_000, &[], NOW + 10).await.unwrap();
        assert!(all_rows(&db).await.len() < 20);
    }

    #[tokio::test]
    async fn owner_row_total_is_bounded_and_expired_rows_make_room() {
        assert_owner_bound_and_expiry(sqlite_db().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_owner_row_total_and_expiry() {
        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("postgres_owner_row_total_and_expiry")
                .await
        else {
            return;
        };
        assert_owner_bound_and_expiry(fixture.connect(8).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql_owner_row_total_and_expiry() {
        let Some(fixture) = crate::test_support::MySqlTestDatabase::new(
            "mysql_owner_row_total_and_expiry",
            &[MYSQL_TABLE],
        )
        .await
        else {
            return;
        };
        assert_owner_bound_and_expiry(fixture.connect(8).await).await;
    }

    #[tokio::test]
    async fn fresh_subdelegations_reach_the_grant_limit_before_a_sibling_signs() {
        let db = sqlite_db().await;
        seed(&db, 9_994, EXPIRY).await;
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        for n in 0..5 {
            call(
                &store,
                "first",
                5,
                &[grant(&format!("first-sub{n}"), 5)],
                NOW,
            )
            .await
            .unwrap();
        }
        let err = call(&store, "first", 5, &[grant("first-extra", 5)], NOW)
            .await
            .unwrap_err();
        assert!(matches!(err, SigningQuotaError::Exceeded), "{err}");
        call(&store, "sibling", 5, &[], NOW).await.unwrap();
        assert!(all_rows(&db).await.len() <= MAX_QUOTA_ROWS_PER_OWNER);
    }

    /// An app that gives every sub-grant an expiry period of its own needs an
    /// accounting row for each. Those are bounded too, leave room for a
    /// sibling, and go with their periods.
    #[tokio::test]
    async fn widely_spread_expiries_are_bounded() {
        let db = sqlite_db().await;
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        let mut live: i64 = 0;
        for per_call in [100, 1] {
            loop {
                let subs: Vec<_> = (live + 1..=live + per_call)
                    .map(|n| QuotaCharge {
                        quota_key: format!("grant:spread-{n}"),
                        max_invocations: 1,
                        expires_at_unix: Some(NOW + n * EXPIRY_PERIOD_SECS),
                    })
                    .collect();
                match call(&store, "busy0", 10_000, &subs, NOW).await {
                    Ok(()) => live += per_call,
                    Err(SigningQuotaError::RegistryFull) => break,
                    Err(other) => panic!("unexpected quota failure: {other}"),
                }
            }
        }
        assert!((9_990..10_000).contains(&live), "{live}");
        assert!(all_rows(&db).await.len() < 20_000);
        call(&store, "sibling", 10_000, &[grant("sibling-sub", 1)], NOW)
            .await
            .unwrap();

        let later = NOW + 9_000 * EXPIRY_PERIOD_SECS;
        call(&store, "busy0", 10_000, &[grant("later", 1)], later)
            .await
            .unwrap();
        let rows = all_rows(&db).await.len();
        assert!(rows < 2_020, "{rows}");
    }

    /// A counter whose expiry is extended keeps its uses and moves to its new
    /// period without losing or double-counting its app row, and the accounting
    /// row a new period adds is subject to the owner bound.
    #[tokio::test]
    async fn an_extended_counter_keeps_its_uses_and_is_counted_until_its_new_expiry() {
        let db = sqlite_db().await;
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        let app = BTreeSet::from(["app".to_string()]);
        let until = |key: &str, max: u64, expires_at: i64| {
            [QuotaCharge {
                expires_at_unix: Some(expires_at),
                ..grant(key, max)
            }]
        };
        let counted = |rows: &[signing_quota::Model]| -> Vec<(i64, String)> {
            rows.iter()
                .filter(|row| row.quota_key.starts_with("rows:"))
                .map(|row| (row.used_count, row.expires_at.clone()))
                .collect()
        };
        let (first, second) = (period_end(NOW + 60), period_end(NOW + 6_000));
        assert!(
            NOW + 70 <= first,
            "same-period extension stays inside first"
        );

        store
            .consume_all(OWNER, &app, &until("extended", 4, NOW + 60), NOW)
            .await
            .unwrap();
        // Extending within the same expiry period does not double-count.
        store
            .consume_all(OWNER, &app, &until("extended", 4, NOW + 70), NOW + 61)
            .await
            .unwrap();
        assert_eq!(counted(&all_rows(&db).await), [(1, format_rfc3339(first))]);

        // A second counter shares `first`; moving `extended` to `second` while
        // `first` is still live decrements `first` from 2 to 1 and adds 1 to `second`.
        store
            .consume_all(OWNER, &app, &until("peer", 2, NOW + 65), NOW + 62)
            .await
            .unwrap();
        assert_eq!(counted(&all_rows(&db).await), [(2, format_rfc3339(first))]);

        store
            .consume_all(OWNER, &app, &until("extended", 4, NOW + 6_000), NOW + 71)
            .await
            .unwrap();
        assert_eq!(
            counted(&all_rows(&db).await),
            [(1, format_rfc3339(first)), (1, format_rfc3339(second))]
        );

        let direct = |key: &str, now| {
            let (store, charge) = (store.clone(), grant(key, 1));
            async move {
                store
                    .consume_all(OWNER, &BTreeSet::new(), &[charge], now)
                    .await
            }
        };
        direct("cleans", first).await.unwrap();
        let rows = all_rows(&db).await;
        assert_eq!(counted(&rows), [(1, format_rfc3339(second))]);
        let extended = |rows: &[signing_quota::Model]| {
            rows.iter()
                .find(|row| row.quota_key == "grant:extended")
                .map(|row| (row.used_count, row.expires_at.clone()))
        };
        assert_eq!(extended(&rows), Some((3, format_rfc3339(NOW + 6_000))));

        // With the owner's table full, a further period finds no room; the
        // counter itself still takes its last use, and no more.
        seed(&db, MAX_QUOTA_ROWS_PER_OWNER - rows.len(), EXPIRY).await;
        let err = store
            .consume_all(OWNER, &app, &until("extended", 4, NOW + 9_000), first)
            .await
            .unwrap_err();
        assert!(matches!(err, SigningQuotaError::RegistryFull), "{err}");
        assert_eq!(extended(&all_rows(&db).await), extended(&rows));
        store
            .consume_all(OWNER, &app, &until("extended", 4, NOW + 6_000), first)
            .await
            .unwrap();
        let err = store
            .consume_all(OWNER, &app, &until("extended", 4, NOW + 6_000), first)
            .await
            .unwrap_err();
        assert!(matches!(err, SigningQuotaError::Exceeded), "{err}");
        assert_eq!(all_rows(&db).await.len(), MAX_QUOTA_ROWS_PER_OWNER);
    }

    /// A counter `grant:extended` with a limit of two and one use, which
    /// expires ten seconds after `NOW`.
    async fn use_once_until_shortly_after_now(store: &SigningQuotaStore) {
        let charge = QuotaCharge {
            expires_at_unix: Some(NOW + 10),
            ..grant("extended", 2)
        };
        let app = BTreeSet::from(["app".to_string()]);
        store
            .consume_all(OWNER, &app, &[charge], NOW)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn expired_rows_make_room_for_a_call_that_extends_a_counter() {
        let db = sqlite_db().await;
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        use_once_until_shortly_after_now(&store).await;
        let used = all_rows(&db).await.len();
        seed(&db, MAX_QUOTA_ROWS_PER_OWNER - used, NOW + 10).await;

        let app = BTreeSet::from(["app".to_string()]);
        store
            .consume_all(OWNER, &app, &[grant("extended", 2)], NOW + 100)
            .await
            .unwrap();
        assert!(all_rows(&db).await.len() < 10);
    }

    #[tokio::test]
    async fn clean_up_keeps_every_counter_of_the_call_it_runs_in() {
        let db = sqlite_db().await;
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        use_once_until_shortly_after_now(&store).await;

        // The counter has expired when a call brings it together with a new
        // grant, whose key sorts before it.
        let app = BTreeSet::from(["app".to_string()]);
        let charges = [grant("a-new", 5), grant("extended", 2)];
        store
            .consume_all(OWNER, &app, &charges, NOW + 100)
            .await
            .unwrap();
        let err = store
            .consume_all(OWNER, &app, &charges, NOW + 100)
            .await
            .unwrap_err();
        assert!(matches!(err, SigningQuotaError::Exceeded), "{err}");
    }

    #[tokio::test]
    async fn every_cap_in_a_chain_is_exact() {
        let db = sqlite_db().await;
        let store = SigningQuotaStore::new(RecoveringConnection::from(db.clone()));
        let refused = |result: Result<(), SigningQuotaError>| {
            assert!(
                matches!(result, Err(SigningQuotaError::Exceeded)),
                "{result:?}"
            );
        };

        // Direct: exactly the root's own cap.
        for _ in 0..3 {
            call(&store, "direct", 3, &[], NOW).await.unwrap();
        }
        refused(call(&store, "direct", 3, &[], NOW).await);

        // root 6 > middle 4 > leaf 2: each level's cap refuses on its own.
        let middle = grant("middle", 4);
        let nested = |n: u32| [grant(&format!("leaf{n}"), 2), middle.clone()];
        for _ in 0..2 {
            call(&store, "nested", 6, &nested(1), NOW).await.unwrap();
        }
        refused(call(&store, "nested", 6, &nested(1), NOW).await);
        for _ in 0..2 {
            call(&store, "nested", 6, &nested(2), NOW).await.unwrap();
        }
        let before = all_rows(&db).await;
        refused(call(&store, "nested", 6, &nested(3), NOW).await);
        assert_eq!(all_rows(&db).await, before);
        for _ in 0..2 {
            call(&store, "nested", 6, &[], NOW).await.unwrap();
        }
        refused(call(&store, "nested", 6, &[], NOW).await);
        refused(call(&store, "nested", 6, &[grant("other", 6)], NOW).await);

        let binding = QuotaCharge {
            quota_key: "binding:space:one".into(),
            max_invocations: 1,
            expires_at_unix: None,
        };
        call(
            &store,
            "binding-root",
            5,
            std::slice::from_ref(&binding),
            NOW,
        )
        .await
        .unwrap();
        refused(call(&store, "binding-root", 5, &[binding], NOW).await);
        let duplicates = [grant("duplicate", 3), grant("duplicate", 1)];
        call(&store, "duplicate-root", 5, &duplicates, NOW)
            .await
            .unwrap();
        refused(call(&store, "duplicate-root", 5, &duplicates, NOW).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqlite_concurrent_first_uses_admit_exactly_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite:{}?mode=rwc", dir.path().join("quota.db").display());
        let mut options = ConnectOptions::new(url);
        options.max_connections(4).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        assert_concurrent_first_uses_are_exact(db).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_concurrent_first_uses_admit_exactly_the_limit() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_concurrent_first_uses_admit_exactly_the_limit",
        )
        .await
        else {
            return;
        };
        assert_concurrent_first_uses_are_exact(fixture.connect(8).await).await;
    }

    /// Mirrors the migrated MySQL columns.
    const MYSQL_TABLE: &str = "CREATE TABLE signing_quota (
        quota_key VARCHAR(255) NOT NULL PRIMARY KEY,
        owner_did VARCHAR(255) NOT NULL,
        used_count BIGINT NOT NULL,
        expires_at VARCHAR(255) NOT NULL,
        updated_at VARCHAR(255) NOT NULL,
        INDEX idx_signing_quota_owner_did (owner_did),
        INDEX idx_signing_quota_expires_at (expires_at))";

    /// Not run in CI (no MySQL service): set `TINYCLOUD_TEST_MYSQL_URL` to a
    /// disposable server.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql_concurrent_first_uses_admit_exactly_the_limit() {
        let Some(fixture) = crate::test_support::MySqlTestDatabase::new(
            "mysql_concurrent_first_uses_admit_exactly_the_limit",
            &[MYSQL_TABLE],
        )
        .await
        else {
            return;
        };
        assert_concurrent_first_uses_are_exact(fixture.connect(8).await).await;
    }
}
