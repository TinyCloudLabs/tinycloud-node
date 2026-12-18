//! Exact daily invocation counters.
//!
//! Counters are keyed by `(quota_key, utc_day)`. [`QuotaLedger::try_consume_all`]
//! checks and increments every key for a call in one transaction: either all
//! counters move by one or none do, so a refused call never uses up another
//! key's budget and concurrent calls never overshoot a limit.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::limits::DailyCallLimit;

const SECS_PER_DAY: u64 = 86_400;

/// A UTC calendar day, counted from the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UtcDay(pub u64);

impl UtcDay {
    /// The day containing `unix_secs`.
    pub fn from_unix_secs(unix_secs: u64) -> Self {
        UtcDay(unix_secs / SECS_PER_DAY)
    }

    /// The day containing `t`; times before the epoch map to day 0.
    pub fn from_system_time(t: SystemTime) -> Self {
        Self::from_unix_secs(t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))
    }

    /// The day containing the current time.
    pub fn today() -> Self {
        Self::from_system_time(SystemTime::now())
    }

    /// Seconds until this day ends, measured from `now`.
    pub fn seconds_until_reset(&self, now: SystemTime) -> u64 {
        let end = (self.0 + 1) * SECS_PER_DAY;
        let now = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        end.saturating_sub(now)
    }
}

/// The name of one counter.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct QuotaKey(String);

impl QuotaKey {
    /// All compute calls in a space.
    pub fn space(space: &str) -> Self {
        QuotaKey(format!("space:{space}"))
    }

    /// Calls to one binding.
    pub fn binding(space: &str, binding_id: &str) -> Self {
        QuotaKey(format!("binding:{space}/{binding_id}"))
    }

    /// Calls to one binding by one caller. The caller's DID is stored as a
    /// Blake3 digest so the counter table holds no caller identifiers.
    pub fn principal(space: &str, binding_id: &str, principal: &str) -> Self {
        let digest = blake3::hash(principal.as_bytes());
        QuotaKey(format!(
            "principal:{space}/{binding_id}/{}",
            digest.to_hex()
        ))
    }

    /// The stored key.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for QuotaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The result of a consume attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuotaDecision {
    /// Every counter moved by one.
    Granted,
    /// `key` is at `limit` for the day; no counter moved.
    Exhausted { key: QuotaKey, limit: u64 },
}

/// Counter storage failure.
#[derive(Debug, thiserror::Error)]
pub enum QuotaError {
    #[error("quota store: {0}")]
    Store(#[from] rusqlite::Error),
    #[error("quota store lock poisoned")]
    Poisoned,
}

/// Daily counters.
pub trait QuotaLedger: Send + Sync {
    /// Atomically checks every `(key, limit)` for `day` and, if all are below
    /// their limits, increments each by one. Unlimited keys are counted but
    /// never refuse.
    fn try_consume_all(
        &self,
        day: UtcDay,
        keys: &[(QuotaKey, DailyCallLimit)],
    ) -> Result<QuotaDecision, QuotaError>;

    /// Calls counted for `key` on `day`.
    fn used(&self, day: UtcDay, key: &QuotaKey) -> Result<u64, QuotaError>;
}

impl<L: QuotaLedger + ?Sized> QuotaLedger for std::sync::Arc<L> {
    fn try_consume_all(
        &self,
        day: UtcDay,
        keys: &[(QuotaKey, DailyCallLimit)],
    ) -> Result<QuotaDecision, QuotaError> {
        (**self).try_consume_all(day, keys)
    }

    fn used(&self, day: UtcDay, key: &QuotaKey) -> Result<u64, QuotaError> {
        (**self).used(day, key)
    }
}

/// In-process counters, for tests and single-process local nodes.
#[derive(Default)]
pub struct MemoryQuotaLedger {
    counters: Mutex<HashMap<(QuotaKey, UtcDay), u64>>,
}

impl QuotaLedger for MemoryQuotaLedger {
    fn try_consume_all(
        &self,
        day: UtcDay,
        keys: &[(QuotaKey, DailyCallLimit)],
    ) -> Result<QuotaDecision, QuotaError> {
        let mut map = self.counters.lock().map_err(|_| QuotaError::Poisoned)?;
        for (key, limit) in keys {
            if let DailyCallLimit::Limited(limit) = *limit {
                let used = map.get(&(key.clone(), day)).copied().unwrap_or(0);
                if used >= limit {
                    return Ok(QuotaDecision::Exhausted {
                        key: key.clone(),
                        limit,
                    });
                }
            }
        }
        for (key, _) in keys {
            *map.entry((key.clone(), day)).or_insert(0) += 1;
        }
        Ok(QuotaDecision::Granted)
    }

    fn used(&self, day: UtcDay, key: &QuotaKey) -> Result<u64, QuotaError> {
        let map = self.counters.lock().map_err(|_| QuotaError::Poisoned)?;
        Ok(map.get(&(key.clone(), day)).copied().unwrap_or(0))
    }
}

/// SQLite counters in the `compute_quota_counter` table. Each consume runs in
/// a `BEGIN IMMEDIATE` transaction, so counts stay exact across threads and
/// across processes that share the database file.
pub struct SqliteQuotaLedger {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS compute_quota_counter (
    quota_key TEXT NOT NULL,
    utc_day INTEGER NOT NULL,
    used INTEGER NOT NULL,
    PRIMARY KEY (quota_key, utc_day)
) WITHOUT ROWID";

impl SqliteQuotaLedger {
    /// Opens (and creates) the counter table in the database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, QuotaError> {
        Self::from_connection(Connection::open(path)?)
    }

    /// An in-memory database.
    pub fn open_in_memory() -> Result<Self, QuotaError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self, QuotaError> {
        conn.busy_timeout(Duration::from_secs(30))?;
        let mut last_err = None;
        for attempt in 0..20 {
            match conn.execute_batch(&format!(
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; {SCHEMA};"
            )) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(err) if is_sqlite_busy(&err) && attempt + 1 < 20 => {
                    last_err = Some(err);
                    std::thread::sleep(Duration::from_millis(((attempt % 8) + 1) * 5));
                }
                Err(err) => return Err(err.into()),
            }
        }
        if let Some(err) = last_err {
            return Err(err.into());
        }
        Ok(SqliteQuotaLedger {
            conn: Mutex::new(conn),
        })
    }

    /// Deletes counters for days before `day`. Returns the rows removed.
    pub fn prune_before(&self, day: UtcDay) -> Result<usize, QuotaError> {
        let conn = self.conn.lock().map_err(|_| QuotaError::Poisoned)?;
        Ok(conn.execute(
            "DELETE FROM compute_quota_counter WHERE utc_day < ?1",
            params![to_sql_day(day)],
        )?)
    }
}

fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

fn to_sql_day(day: UtcDay) -> i64 {
    i64::try_from(day.0).unwrap_or(i64::MAX)
}

impl QuotaLedger for SqliteQuotaLedger {
    fn try_consume_all(
        &self,
        day: UtcDay,
        keys: &[(QuotaKey, DailyCallLimit)],
    ) -> Result<QuotaDecision, QuotaError> {
        let mut conn = self.conn.lock().map_err(|_| QuotaError::Poisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sql_day = to_sql_day(day);
        for (key, limit) in keys {
            if let DailyCallLimit::Limited(limit) = *limit {
                let used: i64 = tx
                    .query_row(
                        "SELECT used FROM compute_quota_counter WHERE quota_key = ?1 AND utc_day = ?2",
                        params![key.as_str(), sql_day],
                        |row| row.get(0),
                    )
                    .optional()?
                    .unwrap_or(0);
                if u64::try_from(used).unwrap_or(u64::MAX) >= limit {
                    // Dropping the transaction rolls it back.
                    return Ok(QuotaDecision::Exhausted {
                        key: key.clone(),
                        limit,
                    });
                }
            }
        }
        for (key, _) in keys {
            tx.execute(
                "INSERT INTO compute_quota_counter (quota_key, utc_day, used) VALUES (?1, ?2, 1)
                 ON CONFLICT (quota_key, utc_day) DO UPDATE SET used = used + 1",
                params![key.as_str(), sql_day],
            )?;
        }
        tx.commit()?;
        Ok(QuotaDecision::Granted)
    }

    fn used(&self, day: UtcDay, key: &QuotaKey) -> Result<u64, QuotaError> {
        let conn = self.conn.lock().map_err(|_| QuotaError::Poisoned)?;
        let used: Option<i64> = conn
            .query_row(
                "SELECT used FROM compute_quota_counter WHERE quota_key = ?1 AND utc_day = ?2",
                params![key.as_str(), to_sql_day(day)],
                |row| row.get(0),
            )
            .optional()?;
        Ok(used.map_or(0, |u| u64::try_from(u).unwrap_or(0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    fn hammer<L: QuotaLedger + 'static>(
        ledgers: Vec<Arc<L>>,
        limit: u64,
        threads: usize,
        per_thread: usize,
    ) -> u64 {
        let granted = Arc::new(AtomicU64::new(0));
        let day = UtcDay(20_000);
        let handles: Vec<_> = (0..threads)
            .map(|i| {
                let ledger = ledgers[i % ledgers.len()].clone();
                let granted = granted.clone();
                std::thread::spawn(move || {
                    let keys = [
                        (QuotaKey::space("space-1"), DailyCallLimit::Limited(limit)),
                        (
                            QuotaKey::binding("space-1", "geo"),
                            DailyCallLimit::Unlimited,
                        ),
                    ];
                    for _ in 0..per_thread {
                        if ledger.try_consume_all(day, &keys).unwrap() == QuotaDecision::Granted {
                            granted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        granted.load(Ordering::Relaxed)
    }

    #[test]
    fn memory_ledger_is_exact_under_contention() {
        let ledger = Arc::new(MemoryQuotaLedger::default());
        assert_eq!(hammer(vec![ledger.clone()], 1_000, 16, 100), 1_000);
        let day = UtcDay(20_000);
        assert_eq!(
            ledger.used(day, &QuotaKey::space("space-1")).unwrap(),
            1_000
        );
        assert_eq!(
            ledger
                .used(day, &QuotaKey::binding("space-1", "geo"))
                .unwrap(),
            1_000
        );
    }

    #[test]
    fn sqlite_ledger_is_exact_across_connections() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quota.db");
        let a = Arc::new(SqliteQuotaLedger::open(&path).unwrap());
        let b = Arc::new(SqliteQuotaLedger::open(&path).unwrap());
        assert_eq!(hammer(vec![a.clone(), b.clone()], 250, 8, 50), 250);
        let day = UtcDay(20_000);
        assert_eq!(a.used(day, &QuotaKey::space("space-1")).unwrap(), 250);
        assert_eq!(
            b.used(day, &QuotaKey::binding("space-1", "geo")).unwrap(),
            250
        );
    }

    #[test]
    fn refused_calls_move_no_counter_and_days_roll_over() {
        let ledger = SqliteQuotaLedger::open_in_memory().unwrap();
        let space = QuotaKey::space("s");
        let binding = QuotaKey::binding("s", "b");
        let keys = [
            (space.clone(), DailyCallLimit::Limited(5)),
            (binding.clone(), DailyCallLimit::Limited(2)),
        ];
        let d = UtcDay(10);
        assert_eq!(
            ledger.try_consume_all(d, &keys).unwrap(),
            QuotaDecision::Granted
        );
        assert_eq!(
            ledger.try_consume_all(d, &keys).unwrap(),
            QuotaDecision::Granted
        );
        assert_eq!(
            ledger.try_consume_all(d, &keys).unwrap(),
            QuotaDecision::Exhausted {
                key: binding.clone(),
                limit: 2
            }
        );
        assert_eq!(ledger.used(d, &space).unwrap(), 2);
        assert_eq!(
            ledger.try_consume_all(UtcDay(11), &keys).unwrap(),
            QuotaDecision::Granted
        );
        assert_eq!(ledger.used(UtcDay(11), &binding).unwrap(), 1);
        assert_eq!(ledger.prune_before(UtcDay(11)).unwrap(), 2);
        assert_eq!(ledger.used(d, &space).unwrap(), 0);
    }

    #[test]
    fn unlimited_keys_count_but_never_refuse() {
        let ledger = MemoryQuotaLedger::default();
        let key = QuotaKey::space("local");
        for _ in 0..5_000 {
            assert_eq!(
                ledger
                    .try_consume_all(UtcDay(1), &[(key.clone(), DailyCallLimit::Unlimited)])
                    .unwrap(),
                QuotaDecision::Granted
            );
        }
        assert_eq!(ledger.used(UtcDay(1), &key).unwrap(), 5_000);
    }

    #[test]
    fn day_boundaries_and_caller_keys() {
        assert_eq!(UtcDay::from_unix_secs(86_399), UtcDay(0));
        assert_eq!(UtcDay::from_unix_secs(86_400), UtcDay(1));
        let now = UNIX_EPOCH + Duration::from_secs(86_400 + 3_600);
        assert_eq!(
            UtcDay::from_system_time(now).seconds_until_reset(now),
            82_800
        );
        let k = QuotaKey::principal("s", "b", "did:key:z6Mkcaller");
        assert!(!k.as_str().contains("did:key"));
        assert_eq!(k, QuotaKey::principal("s", "b", "did:key:z6Mkcaller"));
        assert_ne!(k, QuotaKey::principal("s", "b", "did:key:z6Mkother"));
    }
}
