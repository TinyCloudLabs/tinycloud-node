//! Adds the hybrid logical clock stamp of the last write to `compute_binding`
//! (`stamp_l`, `stamp_c`, `stamp_h`). Hosts that replicate a space order
//! competing binding writes by this stamp. The columns are nullable: a row
//! written before this migration has no stamp and orders below any stamped
//! write.
use sea_orm::{ConnectionTrait, DbBackend};
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const TABLE: &str = "compute_binding";

/// `(column, PostgreSQL type)`.
const STAMP_COLUMNS: [(&str, &str); 3] = [
    ("stamp_l", "BIGINT"),
    ("stamp_c", "INTEGER"),
    ("stamp_h", "BYTEA"),
];

fn column_def(column: &str) -> ColumnDef {
    let mut def = ColumnDef::new(Alias::new(column));
    match column {
        "stamp_l" => def.big_integer(),
        "stamp_c" => def.integer(),
        _ => def.blob(),
    };
    def.null();
    def
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (column, pg_type) in STAMP_COLUMNS {
            if manager.has_column(TABLE, column).await? {
                continue;
            }
            if manager.get_database_backend() == DbBackend::Postgres {
                manager
                    .get_connection()
                    .execute_unprepared(&format!(
                        "ALTER TABLE {TABLE} ADD COLUMN IF NOT EXISTS {column} {pg_type} NULL"
                    ))
                    .await?;
            } else {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Alias::new(TABLE))
                            .add_column(column_def(column))
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_table(TABLE).await? {
            return Ok(());
        }
        for (column, _) in STAMP_COLUMNS.into_iter().rev() {
            if manager.has_column(TABLE, column).await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Alias::new(TABLE))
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

    /// A database migrated without the stamp columns gets them, `up` can run
    /// again, and the migration sits ahead of the forward-only tail.
    #[tokio::test]
    async fn sqlite_upgrade_adds_nullable_binding_stamp() {
        let mut opts = ConnectOptions::new("sqlite::memory:".to_string());
        opts.max_connections(1);
        let db = Database::connect(opts).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let manager = SchemaManager::new(&db);
        Migration.down(&manager).await.unwrap();
        for (column, _) in STAMP_COLUMNS {
            assert!(!manager.has_column(TABLE, column).await.unwrap());
        }
        Migration.up(&manager).await.unwrap();
        for (column, _) in STAMP_COLUMNS {
            assert!(manager.has_column(TABLE, column).await.unwrap());
        }
        Migration.up(&manager).await.unwrap();

        let migrations = Migrator::migrations();
        let pos = migrations
            .iter()
            .position(|m| m.name() == Migration.name())
            .expect("listed");
        assert!(pos < migrations.len() - 3);
    }
}
