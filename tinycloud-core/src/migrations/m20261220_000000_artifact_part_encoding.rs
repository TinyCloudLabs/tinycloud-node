use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

/// Longest one attempt waits for a table lock.
const LOCK_TIMEOUT: &str = "500ms";
/// Attempts before the boot fails; waits of 250 ms, 500 ms, 1 s and 2 s
/// between them.
const ATTEMPTS: u32 = 5;
const RETRY_BASE: std::time::Duration = std::time::Duration::from_millis(250);
const SAVEPOINT: &str = "artifact_part_encoding";

/// SQLSTATE 55P03, which `lock_timeout` raises.
fn is_lock_timeout(error: &DbErr) -> bool {
    let message = error.to_string();
    message.contains("55P03") || message.contains("lock timeout")
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::Postgres {
            return Ok(());
        }
        let conn = manager.get_connection();
        let previous: String = conn
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SHOW lock_timeout".to_string(),
            ))
            .await?
            .ok_or_else(|| DbErr::Migration("missing lock timeout".into()))?
            .try_get("", "lock_timeout")?;
        // Each attempt waits at most `LOCK_TIMEOUT` for its table locks and
        // rolls back only its savepoint when that runs out, so a short
        // transaction on the artifact tables delays the boot instead of
        // failing it. Other errors fail at once.
        let mut result = Ok(());
        for attempt in 1..=ATTEMPTS {
            conn.execute_unprepared(&format!("SAVEPOINT {SAVEPOINT}"))
                .await?;
            let applied = async {
                conn.execute_unprepared(&format!("SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'"))
                    .await?;
                conn.execute_unprepared(include_str!("../database_artifacts/part_encoding.sql"))
                    .await
            }
            .await;
            match applied {
                Ok(_) => {
                    conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                        .await?;
                    result = Ok(());
                    break;
                }
                Err(error) => {
                    conn.execute_unprepared(&format!("ROLLBACK TO SAVEPOINT {SAVEPOINT}"))
                        .await?;
                    conn.execute_unprepared(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                        .await?;
                    let retry = attempt < ATTEMPTS && is_lock_timeout(&error);
                    result = Err(error);
                    if !retry {
                        break;
                    }
                    tracing::info!(
                        attempt,
                        "Artifact part encoding migration is waiting for a table lock; retrying"
                    );
                    tokio::time::sleep(RETRY_BASE * 2u32.pow(attempt - 1)).await;
                }
            }
        }
        // `SET LOCAL` outlives the released savepoint: give the migration
        // transaction its own timeout back.
        conn.execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT set_config('lock_timeout', $1, true)",
            [previous.into()],
        ))
        .await?;
        result?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::Postgres {
            return Ok(());
        }
        Err(DbErr::Migration(
            "artifact part encoding is forward-only".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::PostgresTestDatabase;
    use sea_orm::TransactionTrait;

    /// A transaction holding `artifact_part` makes the first attempt time
    /// out; the migration waits, tries again once the lock is released and
    /// gives the boot transaction its own `lock_timeout` back.
    #[tokio::test]
    async fn postgres_artifact_part_encoding_retries_a_lock_timeout() {
        let Some(fixture) = PostgresTestDatabase::migrated_through(
            "postgres_artifact_part_encoding_retries_a_lock_timeout",
            None,
        )
        .await
        else {
            return;
        };
        let holder = fixture.conn.begin().await.unwrap();
        holder
            .execute_unprepared("LOCK TABLE artifact_part IN ACCESS SHARE MODE")
            .await
            .unwrap();
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
            holder.commit().await.unwrap();
        });
        let started = std::time::Instant::now();
        let transaction = fixture.conn.begin().await.unwrap();
        transaction
            .execute_unprepared("SET LOCAL lock_timeout = '30s'")
            .await
            .unwrap();
        Migration
            .up(&SchemaManager::new(&transaction))
            .await
            .unwrap();
        let timeout: String = transaction
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_setting('lock_timeout') AS value".to_string(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "value")
            .unwrap();
        transaction.commit().await.unwrap();
        assert_eq!(timeout, "30s");
        assert!(started.elapsed() >= std::time::Duration::from_millis(1_000));
        release.await.unwrap();
    }
}
