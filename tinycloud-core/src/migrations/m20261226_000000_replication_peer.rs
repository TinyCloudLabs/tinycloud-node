//! `replication_peer`: the nodes this node remembers for each space (see
//! `models::replication_peer`).
//!
//! One new, empty table with no foreign key, no index on any existing table
//! and no backfill. Re-run is a no-op (IF NOT EXISTS). `down` drops the table.
use crate::models::replication_peer;
use sea_orm::Schema;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(manager.get_database_backend());
        manager
            .create_table(
                schema
                    .create_table_from_entity(replication_peer::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(replication_peer::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    async fn replication_peer_up_is_rerunnable_and_down_drops_the_table() {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let manager = SchemaManager::new(&conn);
        Migration.up(&manager).await.unwrap();
        for column in [
            "space",
            "peer_did",
            "host_did",
            "url",
            "status",
            "first_seen",
            "last_seen",
        ] {
            assert!(manager
                .has_column("replication_peer", column)
                .await
                .unwrap());
        }
        Migration.down(&manager).await.unwrap();
        Migration.down(&manager).await.unwrap();
        assert!(!manager.has_table("replication_peer").await.unwrap());
        Migration.up(&manager).await.unwrap();
        assert!(manager.has_table("replication_peer").await.unwrap());
    }
}
