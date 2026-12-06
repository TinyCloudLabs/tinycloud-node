//! TC-2471 PR-1: record accepted deletes; no release or erasure is enabled.
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        if backend == sea_orm::DbBackend::MySql {
            // PR-1 is PostgreSQL/SQLite only. Keep the existing MySQL schema intact.
            return Ok(());
        }
        if !manager.has_column("kv_write", "released_at").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new("kv_write"))
                        .add_column(
                            ColumnDef::new(Alias::new("released_at"))
                                .timestamp_with_time_zone()
                                .null(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        let (blob, timestamp) = if backend == sea_orm::DbBackend::Postgres {
            ("BYTEA", "TIMESTAMPTZ")
        } else {
            ("BLOB", "TIMESTAMP")
        };
        manager
            .get_connection()
            .execute_unprepared(&format!(
                "CREATE TABLE IF NOT EXISTS kv_erasure (
                    space TEXT NOT NULL, delete_invocation {blob} NOT NULL, key TEXT NOT NULL,
                    delete_seq BIGINT NOT NULL, delete_epoch {blob} NOT NULL,
                    delete_epoch_seq BIGINT NOT NULL,
                    accepted_at {timestamp} NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    tier TEXT NOT NULL CHECK (tier IN ('free','paid','unknown')),
                    tier_source TEXT NOT NULL CHECK (tier_source IN ('billing_cache','none')),
                    tier_reason TEXT NOT NULL CHECK (tier_reason IN (
                      'verified_paid','verified_free','verified_unmapped','no_entry',
                      'no_entry_after_restart','stale_invalidated','refresh_failed','too_old',
                      'degraded','plan_absent','override','env_default','unbilled_node','internal')),
                    deadline_at {timestamp} NOT NULL, due_at {timestamp} NOT NULL,
                    restamped_at {timestamp}, released_at {timestamp}, fenced_at {timestamp},
                    kept_live BIGINT NOT NULL DEFAULT 0, kept_history BIGINT NOT NULL DEFAULT 0,
                    attempts BIGINT NOT NULL DEFAULT 0, last_error_code TEXT,
                    PRIMARY KEY (space, delete_invocation, key)
                )"
            ))
            .await?;
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE INDEX IF NOT EXISTS kv_erasure_due ON kv_erasure ((released_at IS NULL), due_at)",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Custom(
            "kv_erasure is fix-forward only: rollback would lose accepted-delete clocks".into(),
        ))
    }
}
