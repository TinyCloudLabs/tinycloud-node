//! Replication bookkeeping added after `m20261210_010000_host_log_and_hlc`:
//! the per-peer set of `auth` entries waiting to be retried, and the stamp of
//! the last entry pulled from each peer.
use crate::models::peer_pending_auth;
use sea_orm::{ConnectionTrait, DbBackend, Schema};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const CURSOR_STAMP_COLUMNS: [&str; 2] = ["last_stamp_l", "last_stamp_c"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(manager.get_database_backend());
        manager
            .create_table(
                schema
                    .create_table_from_entity(peer_pending_auth::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        for column in CURSOR_STAMP_COLUMNS {
            if manager.has_column("peer_cursor", column).await? {
                continue;
            }
            if manager.get_database_backend() == DbBackend::Postgres {
                manager
                    .get_connection()
                    .execute_unprepared(&format!(
                        "ALTER TABLE peer_cursor ADD COLUMN IF NOT EXISTS {column} BIGINT NULL"
                    ))
                    .await?;
            } else {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Alias::new("peer_cursor"))
                            .add_column(ColumnDef::new(Alias::new(column)).big_integer().null())
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_table("peer_pending_auth").await? {
            manager
                .drop_table(Table::drop().table(peer_pending_auth::Entity).to_owned())
                .await?;
        }
        for column in CURSOR_STAMP_COLUMNS.into_iter().rev() {
            if manager.has_table("peer_cursor").await?
                && manager.has_column("peer_cursor", column).await?
            {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Alias::new("peer_cursor"))
                            .drop_column(Alias::new(column))
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    /// A database migrated by a build that had `peer_cursor` without the
    /// stamp columns and no `peer_pending_auth` table gets both.
    #[tokio::test]
    async fn sqlite_upgrade_adds_pending_table_and_cursor_stamp() {
        let mut opts = ConnectOptions::new("sqlite::memory:".to_string());
        opts.max_connections(1);
        let db = Database::connect(opts).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);
        Migration.down(&manager).await.unwrap();
        assert!(!manager.has_table("peer_pending_auth").await.unwrap());
        for column in CURSOR_STAMP_COLUMNS {
            assert!(!manager.has_column("peer_cursor", column).await.unwrap());
        }
        Migration.up(&manager).await.unwrap();
        assert!(manager.has_table("peer_pending_auth").await.unwrap());
        for column in CURSOR_STAMP_COLUMNS {
            assert!(manager.has_column("peer_cursor", column).await.unwrap());
        }
        // Idempotent.
        Migration.up(&manager).await.unwrap();
    }
}
