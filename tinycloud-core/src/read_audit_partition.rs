//! Weekly UTC partitioning for PostgreSQL `read_audit_event`.
//!
//! Each weekly partition covers one Monday-to-Monday UTC ISO week (`[start, end)`)
//! and is named `read_audit_event_wYYYYwWW`. No `DEFAULT` partition is created so
//! attaching new weekly partitions never scans existing rows, and expired closed
//! partitions detach concurrently (`DETACH PARTITION ... CONCURRENTLY`) and drop
//! (`DROP TABLE`) with bounded `lock_timeout` after archive verification.

use sea_orm::{ConnectionTrait, DbBackend, DbErr, Statement};
use serde::{Deserialize, Serialize};
use time::{
    format_description::well_known::Rfc3339, Date, Duration, OffsetDateTime, PrimitiveDateTime,
    Time, UtcOffset, Weekday,
};

const PARTITION_PREFIX: &str = "read_audit_event_w";
const LOCK_TIMEOUT: &str = "500ms";

/// Where successful authenticated read-audit records are persisted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ReadAuditStorageMode {
    /// Legacy shared `invocation` + `invoked_abilities` + `actor` tables.
    #[default]
    LegacyInvocation,
    /// Weekly range-partitioned `read_audit_event` table (Option B).
    Partitioned,
}

/// One UTC Monday-to-Monday ISO week partition window `[start, end)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsoWeekPartition {
    pub name: String,
    pub iso_year: i32,
    pub iso_week: u8,
    pub start: OffsetDateTime,
    pub end: OffsetDateTime,
}

/// An attached child partition of `read_audit_event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachedPartition {
    pub window: IsoWeekPartition,
    pub detach_pending: bool,
}

/// Quote a PostgreSQL identifier safely.
pub(crate) fn pg_quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Compute the UTC Monday-to-Monday ISO-week partition covering `ts`.
pub fn iso_week_partition_for(ts: OffsetDateTime) -> IsoWeekPartition {
    let utc = ts.to_offset(UtcOffset::UTC);
    let date = utc.date();
    let days_from_monday = i64::from(date.weekday().number_days_from_monday());
    let monday = date - Duration::days(days_from_monday);
    let start = PrimitiveDateTime::new(monday, Time::MIDNIGHT).assume_utc();
    let end = start + Duration::days(7);
    let (iso_year, iso_week, _) = monday.to_iso_week_date();
    let name = format!("{PARTITION_PREFIX}{iso_year:04}w{iso_week:02}");
    IsoWeekPartition {
        name,
        iso_year,
        iso_week,
        start,
        end,
    }
}

/// Parse and validate a deterministic weekly partition name (`read_audit_event_wYYYYwWW`).
pub fn parse_partition_name(name: &str) -> Option<IsoWeekPartition> {
    let rest = name.strip_prefix(PARTITION_PREFIX)?;
    let bytes = rest.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'w' {
        return None;
    }
    if !bytes[..4].iter().all(u8::is_ascii_digit) || !bytes[5..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let iso_year: i32 = rest[..4].parse().ok()?;
    let iso_week: u8 = rest[5..].parse().ok()?;
    if !(1970..=9999).contains(&iso_year) || !(1..=53).contains(&iso_week) {
        return None;
    }
    let monday = Date::from_iso_week_date(iso_year, iso_week, Weekday::Monday).ok()?;
    let start = PrimitiveDateTime::new(monday, Time::MIDNIGHT).assume_utc();
    let end = start + Duration::days(7);
    Some(IsoWeekPartition {
        name: name.to_owned(),
        iso_year,
        iso_week,
        start,
        end,
    })
}

/// Strict syntax and calendar validation for weekly partition identifiers.
pub fn is_valid_partition_name(name: &str) -> bool {
    parse_partition_name(name).is_some()
}

/// Return contiguous UTC weekly windows from `now - past_weeks` through `now + future_weeks`.
pub fn iso_week_windows_around(
    now: OffsetDateTime,
    past_weeks: u32,
    future_weeks: u32,
) -> Vec<IsoWeekPartition> {
    let current = iso_week_partition_for(now);
    let past = i64::from(past_weeks);
    let future = i64::from(future_weeks);
    (-past..=future)
        .map(|offset| iso_week_partition_for(current.start + Duration::days(offset * 7)))
        .collect()
}

/// Ensure weekly partitions exist around `now` on PostgreSQL (`[now - past_weeks, now + future_weeks]`).
/// Returns the number of partitions newly created; returns `Ok(0)` on non-PostgreSQL backends.
pub async fn ensure_weekly_partitions<C: ConnectionTrait>(
    conn: &C,
    now: OffsetDateTime,
    past_weeks: u32,
    future_weeks: u32,
) -> Result<u64, DbErr> {
    ensure_weekly_partitions_after(conn, now, past_weeks, future_weeks, None).await
}

/// Ensure weekly partitions exist around `now` on PostgreSQL, skipping any past
/// window whose exclusive upper bound is already `<= min_window_end`.
pub async fn ensure_weekly_partitions_after<C: ConnectionTrait>(
    conn: &C,
    now: OffsetDateTime,
    past_weeks: u32,
    future_weeks: u32,
    min_window_end: Option<OffsetDateTime>,
) -> Result<u64, DbErr> {
    if conn.get_database_backend() != DbBackend::Postgres {
        return Ok(0);
    }
    let mut created = 0u64;
    for window in iso_week_windows_around(now, past_weeks, future_weeks) {
        if min_window_end.is_some_and(|cutoff| window.end <= cutoff) {
            continue;
        }
        if ensure_partition(conn, &window).await? {
            created += 1;
        }
    }
    Ok(created)
}

/// Ensure the weekly partition containing `ts` exists on PostgreSQL.
/// Returns `Ok(true)` if newly created, `Ok(false)` if already present or non-PostgreSQL.
pub async fn ensure_partition_for_timestamp<C: ConnectionTrait>(
    conn: &C,
    ts: OffsetDateTime,
) -> Result<bool, DbErr> {
    if conn.get_database_backend() != DbBackend::Postgres {
        return Ok(false);
    }
    let window = iso_week_partition_for(ts);
    ensure_partition(conn, &window).await
}

async fn pg_table_exists<C: ConnectionTrait>(conn: &C, name: &str) -> Result<bool, DbErr> {
    Ok(conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT 1 FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = current_schema() AND c.relname = $1",
            [name.into()],
        ))
        .await?
        .is_some())
}

/// Create a single weekly partition on PostgreSQL with bounded `lock_timeout`
/// and three retries on `lock_not_available`.
pub async fn ensure_partition<C: ConnectionTrait>(
    conn: &C,
    window: &IsoWeekPartition,
) -> Result<bool, DbErr> {
    if conn.get_database_backend() != DbBackend::Postgres {
        return Ok(false);
    }
    if !is_valid_partition_name(&window.name) {
        return Err(DbErr::Custom(format!(
            "invalid read_audit_event partition name: {}",
            window.name
        )));
    }
    if pg_table_exists(conn, &window.name).await? {
        return Ok(false);
    }

    let start_str = window
        .start
        .to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|error| DbErr::Custom(format!("format partition start: {error}")))?;
    let end_str = window
        .end
        .to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|error| DbErr::Custom(format!("format partition end: {error}")))?;
    if start_str.contains('\'')
        || end_str.contains('\'')
        || start_str.contains('$')
        || end_str.contains('$')
    {
        return Err(DbErr::Custom("invalid partition timestamp format".into()));
    }

    let quoted_name = pg_quote_ident(&window.name);
    let ddl = format!(
        "CREATE TABLE IF NOT EXISTS {quoted_name} PARTITION OF read_audit_event \
         FOR VALUES FROM ('{start_str}') TO ('{end_str}')"
    );
    let block = format!(
        r#"
DO $$
DECLARE previous_timeout text := current_setting('lock_timeout');
BEGIN
    PERFORM set_config('lock_timeout', '{LOCK_TIMEOUT}', true);
    FOR attempt IN 1..3 LOOP
        BEGIN
            EXECUTE $ddl${ddl}$ddl$;
            EXIT;
        EXCEPTION
            WHEN duplicate_table OR unique_violation THEN
                EXIT;
            WHEN lock_not_available THEN
                IF attempt = 3 THEN
                    RAISE;
                END IF;
                PERFORM pg_sleep(0.1);
        END;
    END LOOP;
    PERFORM set_config('lock_timeout', previous_timeout, true);
END $$;
"#
    );
    conn.execute(Statement::from_string(DbBackend::Postgres, block))
        .await?;
    Ok(true)
}

/// List attached weekly child partitions of `read_audit_event`, sorted oldest-first.
pub async fn list_attached_weekly_partitions<C: ConnectionTrait>(
    conn: &C,
) -> Result<Vec<AttachedPartition>, DbErr> {
    if conn.get_database_backend() != DbBackend::Postgres {
        return Ok(Vec::new());
    }
    let rows = conn
        .query_all(Statement::from_string(
            DbBackend::Postgres,
            "SELECT c.relname::text AS name,
                    i.inhdetachpending AS detach_pending,
                    pg_get_expr(c.relpartbound, c.oid)::text AS partbound
             FROM pg_inherits i
             JOIN pg_class p ON p.oid = i.inhparent
             JOIN pg_class c ON c.oid = i.inhrelid
             JOIN pg_namespace n ON n.oid = p.relnamespace
             WHERE n.nspname = current_schema()
               AND c.relnamespace = p.relnamespace
               AND p.relname = 'read_audit_event'"
                .to_string(),
        ))
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let name: String = row.try_get("", "name")?;
        let detach_pending: bool = row.try_get("", "detach_pending")?;
        let partbound: Option<String> = row.try_get("", "partbound")?;
        let is_range = partbound
            .as_deref()
            .is_some_and(|expr| expr.starts_with("FOR VALUES FROM"));
        if !is_range {
            continue;
        }
        if let Some(window) = parse_partition_name(&name) {
            out.push(AttachedPartition {
                window,
                detach_pending,
            });
        }
    }
    out.sort_by_key(|part| part.window.start);
    Ok(out)
}

/// List detached weekly partition tables in the current schema (e.g., if a
/// prior sweep detached a partition concurrently and exited before dropping it).
pub async fn list_detached_weekly_partitions<C: ConnectionTrait>(
    conn: &C,
) -> Result<Vec<IsoWeekPartition>, DbErr> {
    if conn.get_database_backend() != DbBackend::Postgres {
        return Ok(Vec::new());
    }
    let rows = conn
        .query_all(Statement::from_string(
            DbBackend::Postgres,
            "SELECT c.relname::text AS name
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = current_schema()
               AND c.relkind IN ('r', 'p')
               AND c.relname LIKE 'read_audit_event_w%'
               AND NOT EXISTS (
                   SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid
               )"
            .to_string(),
        ))
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let name: String = row.try_get("", "name")?;
        if let Some(window) = parse_partition_name(&name) {
            out.push(window);
        }
    }
    out.sort_by_key(|part| part.start);
    Ok(out)
}

/// Attached partitions whose entire week ended at or before `older_than`,
/// ordered oldest-first. A partition overlapping `older_than` (`window.end > older_than`)
/// is never eligible so all reads inside the retention window remain in PostgreSQL.
pub async fn list_expired_closed_partitions<C: ConnectionTrait>(
    conn: &C,
    older_than: OffsetDateTime,
) -> Result<Vec<AttachedPartition>, DbErr> {
    let attached = list_attached_weekly_partitions(conn).await?;
    Ok(attached
        .into_iter()
        .filter(|part| part.window.end <= older_than)
        .collect())
}

/// Detach an expired weekly partition concurrently on PostgreSQL.
///
/// Must be called outside any explicit transaction block (`conn` directly, not
/// a `DatabaseTransaction`). If `detach_pending` is true (from an interrupted
/// prior `DETACH CONCURRENTLY`), finalizes the pending detach.
pub async fn detach_partition_concurrently<C: ConnectionTrait>(
    conn: &C,
    partition_name: &str,
    detach_pending: bool,
) -> Result<(), DbErr> {
    if conn.get_database_backend() != DbBackend::Postgres {
        return Err(DbErr::Custom(
            "detach_partition_concurrently requires PostgreSQL".into(),
        ));
    }
    if !is_valid_partition_name(partition_name) {
        return Err(DbErr::Custom(format!(
            "invalid read_audit_event partition name: {partition_name}"
        )));
    }
    let quoted = pg_quote_ident(partition_name);
    let mode = if detach_pending {
        "FINALIZE"
    } else {
        "CONCURRENTLY"
    };
    let sql = format!("ALTER TABLE read_audit_event DETACH PARTITION {quoted} {mode}");
    match conn
        .execute(Statement::from_string(DbBackend::Postgres, sql))
        .await
    {
        Ok(_) => Ok(()),
        Err(error) if !detach_pending => {
            // If a concurrent run left `inhdetachpending = true`, finalize it.
            let pending = list_attached_weekly_partitions(conn)
                .await?
                .into_iter()
                .find(|part| part.window.name == partition_name);
            match pending {
                Some(part) if part.detach_pending => {
                    let finalize_sql =
                        format!("ALTER TABLE read_audit_event DETACH PARTITION {quoted} FINALIZE");
                    conn.execute(Statement::from_string(DbBackend::Postgres, finalize_sql))
                        .await?;
                    Ok(())
                }
                None => Ok(()),
                Some(_) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

/// Drop an already-detached weekly partition table with bounded `lock_timeout`.
/// Refuses to drop a table that is still attached in `pg_inherits`.
pub async fn drop_detached_partition<C: ConnectionTrait>(
    conn: &C,
    partition_name: &str,
) -> Result<(), DbErr> {
    if conn.get_database_backend() != DbBackend::Postgres {
        return Err(DbErr::Custom(
            "drop_detached_partition requires PostgreSQL".into(),
        ));
    }
    if !is_valid_partition_name(partition_name) {
        return Err(DbErr::Custom(format!(
            "invalid read_audit_event partition name: {partition_name}"
        )));
    }
    let still_attached = conn
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT 1 FROM pg_inherits i
             JOIN pg_class c ON c.oid = i.inhrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = current_schema() AND c.relname = $1",
            [partition_name.into()],
        ))
        .await?
        .is_some();
    if still_attached {
        return Err(DbErr::Custom(format!(
            "refusing to drop attached partition {partition_name}"
        )));
    }

    let quoted = pg_quote_ident(partition_name);
    let block = format!(
        r#"
DO $$
DECLARE previous_timeout text := current_setting('lock_timeout');
BEGIN
    PERFORM set_config('lock_timeout', '{LOCK_TIMEOUT}', true);
    FOR attempt IN 1..3 LOOP
        BEGIN
            EXECUTE $ddl$DROP TABLE IF EXISTS {quoted}$ddl$;
            EXIT;
        EXCEPTION WHEN lock_not_available THEN
            IF attempt = 3 THEN
                RAISE;
            END IF;
            PERFORM pg_sleep(0.1);
        END;
    END LOOP;
    PERFORM set_config('lock_timeout', previous_timeout, true);
END $$;
"#
    );
    conn.execute(Statement::from_string(DbBackend::Postgres, block))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::format_description::well_known::Rfc3339;

    #[tokio::test]
    async fn postgres_ensure_weekly_partitions_after_skips_expired_windows() {
        let Some(pg) =
            crate::test_support::PostgresTestSchema::new("pg_skip_expired_partitions").await
        else {
            return;
        };
        let now = OffsetDateTime::parse("2026-12-16T15:00:00Z", &Rfc3339).unwrap();
        let cutoff = OffsetDateTime::parse("2026-12-09T00:00:00Z", &Rfc3339).unwrap();
        ensure_weekly_partitions_after(&pg.conn, now, 1, 1, Some(cutoff))
            .await
            .unwrap();
        let attached = list_attached_weekly_partitions(&pg.conn).await.unwrap();
        assert!(!attached.iter().any(|p| p.window.end <= cutoff));
        assert!(attached.iter().any(|p| p.window.end > cutoff));
    }
}
