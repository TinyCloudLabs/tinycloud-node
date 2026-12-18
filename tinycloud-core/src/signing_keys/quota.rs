//! Bounded, persistent quota tracking for signing capabilities and compute bindings.
//!
//! Stores counters in `signing_quota` across SQLite and PostgreSQL so restarts
//! and fresh sub-delegations against an already-used ancestor grant never reset
//! accumulated usage.

use std::{collections::BTreeMap, sync::Arc};

use sea_orm::{ConnectionTrait, DbBackend, DbErr, EntityTrait, Statement, TransactionTrait};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::identity::canonicalize_principal;
use tokio::sync::Mutex;

use crate::{db::begin_write_transaction, db_pool::RecoveringConnection, models::signing_quota};

pub const MAX_QUOTA_ROWS_PER_OWNER: usize = 10_000;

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
}

impl SigningQuotaStore {
    pub fn new(db: RecoveringConnection) -> Self {
        let sqlite_writer_lock =
            (db.get_database_backend() == DbBackend::Sqlite).then(|| Arc::new(Mutex::new(())));
        Self {
            db,
            sqlite_writer_lock,
        }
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
        charges: &[QuotaCharge],
        now_unix: i64,
    ) -> Result<(), SigningQuotaError> {
        let _guard = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        consume_all(&self.db, owner_did, charges, now_unix).await
    }
}

fn format_rfc3339(unix_secs: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix_secs)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn normalize_charges(
    charges: &[QuotaCharge],
) -> Result<Vec<(String, u64, String)>, SigningQuotaError> {
    // Collapse duplicate keys with the tightest ceiling and sort keys to
    // prevent row-lock deadlocks across concurrent transactions.
    let mut collapsed: BTreeMap<String, (u64, String)> = BTreeMap::new();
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
        let exp = match charge.expires_at_unix {
            Some(ts) => format_rfc3339(ts),
            None => "9999-12-31T23:59:59Z".to_string(),
        };
        collapsed
            .entry(key.to_string())
            .and_modify(|(existing_max, existing_exp)| {
                if charge.max_invocations < *existing_max {
                    *existing_max = charge.max_invocations;
                }
                if exp > *existing_exp {
                    *existing_exp = exp.clone();
                }
            })
            .or_insert((charge.max_invocations, exp));
    }
    Ok(collapsed.into_iter().map(|(k, (m, e))| (k, m, e)).collect())
}

pub async fn consume_all<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    owner_did: &str,
    charges: &[QuotaCharge],
    now_unix: i64,
) -> Result<(), SigningQuotaError> {
    let normalized = normalize_charges(charges)?;
    if normalized.is_empty() {
        return Ok(());
    }
    let owner = canonicalize_principal(owner_did)
        .map_err(|_| SigningQuotaError::InvalidInput("owner_did must be a valid DID"))?;
    let now_str = format_rfc3339(now_unix);

    let backend = conn.get_database_backend();
    let tx = begin_write_transaction(conn, None).await?;
    let mut cleaned_expired = false;

    for (quota_key, max_invocations, expires_at) in normalized {
        let max_i64 = i64::try_from(max_invocations).unwrap_or(i64::MAX);
        // Optimistic atomic increment against an existing row.
        let updated = tx
            .execute(Statement::from_sql_and_values(
                backend,
                "UPDATE signing_quota
                 SET used_count = used_count + 1,
                     updated_at = $1,
                     expires_at = CASE WHEN expires_at < $2 THEN $2 ELSE expires_at END
                 WHERE quota_key = $3 AND used_count < $4",
                [
                    now_str.clone().into(),
                    expires_at.clone().into(),
                    quota_key.clone().into(),
                    max_i64.into(),
                ],
            ))
            .await?
            .rows_affected();
        if updated == 1 {
            continue;
        }

        if signing_quota::Entity::find_by_id(quota_key.clone())
            .one(&tx)
            .await?
            .is_some()
        {
            return Err(SigningQuotaError::Exceeded);
        }

        if !cleaned_expired {
            tx.execute(Statement::from_sql_and_values(
                backend,
                "DELETE FROM signing_quota WHERE owner_did = $1 AND expires_at <= $2",
                [owner.clone().into(), now_str.clone().into()],
            ))
            .await?;
            cleaned_expired = true;
        }

        let count_row = tx
            .query_one(Statement::from_sql_and_values(
                backend,
                "SELECT count(*) AS n FROM signing_quota WHERE owner_did = $1",
                [owner.clone().into()],
            ))
            .await?
            .ok_or_else(|| DbErr::Custom("signing_quota count returned no row".into()))?;
        let current_rows =
            usize::try_from(count_row.try_get::<i64>("", "n")?).unwrap_or(usize::MAX);
        if current_rows >= MAX_QUOTA_ROWS_PER_OWNER {
            return Err(SigningQuotaError::RegistryFull);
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
                    quota_key.into(),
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

    tx.commit().await?;
    Ok(())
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
            &[sub_a.clone(), root_charge.clone()],
            1_900_000_000,
        )
        .await
        .unwrap();
        consume_all(
            &db,
            owner,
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
        let err = consume_all(&db, owner, &[sub_c, root_charge.clone()], 1_900_000_002)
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
}
