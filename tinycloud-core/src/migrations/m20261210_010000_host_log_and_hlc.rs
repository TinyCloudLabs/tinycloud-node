use crate::models::{host_head, host_log, peer_cursor};
use sea_orm::Schema;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const STAMP_TABLES: [&str; 2] = ["current_kv", "kv_write"];

#[derive(Clone, Copy)]
enum StampCol {
    StampL,
    StampC,
    StampH,
    OriginHost,
}

impl StampCol {
    const ALL: [Self; 4] = [Self::StampL, Self::StampC, Self::StampH, Self::OriginHost];

    fn name(self) -> &'static str {
        match self {
            Self::StampL => "stamp_l",
            Self::StampC => "stamp_c",
            Self::StampH => "stamp_h",
            Self::OriginHost => "origin_host",
        }
    }

    fn column_def(self) -> ColumnDef {
        let mut def = ColumnDef::new(Alias::new(self.name()));
        match self {
            Self::StampL => def.big_integer(),
            Self::StampC => def.integer(),
            Self::StampH => def.binary(),
            Self::OriginHost => def.text(),
        };
        def.null();
        def
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Fresh installs construct `current_kv` and `kv_write` from the current
        // entities, so each nullable column is added individually when missing
        // (SQLite permits one ADD COLUMN per ALTER TABLE statement).
        for table in STAMP_TABLES {
            for col in StampCol::ALL {
                if !manager.has_column(table, col.name()).await? {
                    manager
                        .alter_table(
                            Table::alter()
                                .table(Alias::new(table))
                                .add_column(col.column_def())
                                .to_owned(),
                        )
                        .await?;
                }
            }
        }

        let schema = Schema::new(manager.get_database_backend());
        manager
            .create_table(
                schema
                    .create_table_from_entity(host_log::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(host_head::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(peer_cursor::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_table("peer_cursor").await? {
            manager
                .drop_table(Table::drop().table(peer_cursor::Entity).to_owned())
                .await?;
        }
        if manager.has_table("host_head").await? {
            manager
                .drop_table(Table::drop().table(host_head::Entity).to_owned())
                .await?;
        }
        if manager.has_table("host_log").await? {
            manager
                .drop_table(Table::drop().table(host_log::Entity).to_owned())
                .await?;
        }
        for table in STAMP_TABLES {
            for col in StampCol::ALL.into_iter().rev() {
                if manager.has_column(table, col.name()).await? {
                    manager
                        .alter_table(
                            Table::alter()
                                .table(Alias::new(table))
                                .drop_column(Alias::new(col.name()))
                                .to_owned(),
                        )
                        .await?;
                }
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

    #[tokio::test]
    async fn host_log_and_hlc_migration_is_reversible() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);

        for table in STAMP_TABLES {
            for col in StampCol::ALL {
                assert!(manager.has_column(table, col.name()).await.unwrap());
            }
        }
        for table in ["host_log", "host_head", "peer_cursor"] {
            assert!(manager.has_table(table).await.unwrap());
        }

        // Apply again cleanly (down then up for this migration).
        Migration.down(&manager).await.unwrap();
        for table in ["host_log", "host_head", "peer_cursor"] {
            assert!(!manager.has_table(table).await.unwrap());
        }
        Migration.up(&manager).await.unwrap();
        for table in ["host_log", "host_head", "peer_cursor"] {
            assert!(manager.has_table(table).await.unwrap());
        }
        for table in STAMP_TABLES {
            for col in StampCol::ALL {
                assert!(manager.has_column(table, col.name()).await.unwrap());
            }
        }
    }
}
