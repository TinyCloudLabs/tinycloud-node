//! Partitioned read-audit event log (`read_audit_event`) and S3 archive manifest
//! ledger (`read_audit_archive_manifest`).
//!
//! Creates brand-new tables with zero locks on existing tables (`invocation`,
//! `invoked_abilities`, `parent_delegation`, `kv_write`, `kv_delete`). On
//! PostgreSQL, `read_audit_event` is range-partitioned by `issued_at` with no
//! pre-created child partitions and no `DEFAULT` partition so future weekly
//! partitions attach without scanning existing data.

use crate::models::{read_audit_archive_manifest, read_audit_event};
use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::{ConnectionTrait, DbBackend, Statement};

#[derive(DeriveMigrationName)]
pub struct Migration;

const ID_INDEX: &str = "idx_read_audit_event_id";
const SPACE_INDEX: &str = "idx_read_audit_event_space";
const INVOKER_INDEX: &str = "idx_read_audit_event_invoker";
const MANIFEST_STATUS_INDEX: &str = "idx_read_audit_archive_manifest_status_partition";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        match backend {
            DbBackend::Postgres => {
                let conn = manager.get_connection();
                conn.execute(Statement::from_string(
                    DbBackend::Postgres,
                    "CREATE TABLE IF NOT EXISTS read_audit_event (
                        issued_at TIMESTAMPTZ NOT NULL,
                        id BYTEA NOT NULL,
                        invoker TEXT NOT NULL,
                        space TEXT,
                        abilities JSONB NOT NULL,
                        serialization BYTEA NOT NULL,
                        serialization_format SMALLINT NOT NULL DEFAULT 0,
                        PRIMARY KEY (issued_at, id)
                    ) PARTITION BY RANGE (issued_at)"
                        .to_string(),
                ))
                .await?;
                conn.execute(Statement::from_string(
                    DbBackend::Postgres,
                    format!("CREATE INDEX IF NOT EXISTS {ID_INDEX} ON read_audit_event (id)"),
                ))
                .await?;
                conn.execute(Statement::from_string(
                    DbBackend::Postgres,
                    format!(
                        "CREATE INDEX IF NOT EXISTS {SPACE_INDEX} ON read_audit_event (space, issued_at, id)"
                    ),
                ))
                .await?;
                conn.execute(Statement::from_string(
                    DbBackend::Postgres,
                    format!(
                        "CREATE INDEX IF NOT EXISTS {INVOKER_INDEX} ON read_audit_event (invoker)"
                    ),
                ))
                .await?;
            }
            DbBackend::Sqlite | DbBackend::MySql => {
                manager
                    .create_table(
                        Table::create()
                            .table(read_audit_event::Entity)
                            .if_not_exists()
                            .col(
                                ColumnDef::new(read_audit_event::Column::IssuedAt)
                                    .timestamp_with_time_zone()
                                    .not_null(),
                            )
                            .col(
                                ColumnDef::new(read_audit_event::Column::Id)
                                    .binary_len(32)
                                    .not_null(),
                            )
                            .col(
                                ColumnDef::new(read_audit_event::Column::Invoker)
                                    .text()
                                    .not_null(),
                            )
                            .col(
                                ColumnDef::new(read_audit_event::Column::Space)
                                    .text()
                                    .null(),
                            )
                            .col(
                                ColumnDef::new(read_audit_event::Column::Abilities)
                                    .json()
                                    .not_null(),
                            )
                            .col(
                                ColumnDef::new(read_audit_event::Column::Serialization)
                                    .binary()
                                    .not_null(),
                            )
                            .col(
                                ColumnDef::new(read_audit_event::Column::SerializationFormat)
                                    .small_integer()
                                    .not_null()
                                    .default(0),
                            )
                            .primary_key(
                                Index::create()
                                    .col(read_audit_event::Column::IssuedAt)
                                    .col(read_audit_event::Column::Id),
                            )
                            .to_owned(),
                    )
                    .await?;
                manager
                    .create_index(
                        Index::create()
                            .if_not_exists()
                            .name(ID_INDEX)
                            .table(read_audit_event::Entity)
                            .col(read_audit_event::Column::Id)
                            .to_owned(),
                    )
                    .await?;
                manager
                    .create_index(
                        Index::create()
                            .if_not_exists()
                            .name(SPACE_INDEX)
                            .table(read_audit_event::Entity)
                            .col(read_audit_event::Column::Space)
                            .col(read_audit_event::Column::IssuedAt)
                            .col(read_audit_event::Column::Id)
                            .to_owned(),
                    )
                    .await?;
                manager
                    .create_index(
                        Index::create()
                            .if_not_exists()
                            .name(INVOKER_INDEX)
                            .table(read_audit_event::Entity)
                            .col(read_audit_event::Column::Invoker)
                            .to_owned(),
                    )
                    .await?;
            }
        }

        manager
            .create_table(
                Table::create()
                    .table(read_audit_archive_manifest::Entity)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::ArchiveId)
                            .string_len(255)
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::SourceKind)
                            .string_len(64)
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::PartitionName)
                            .string_len(128)
                            .null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::WindowStart)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::WindowEnd)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::RowCount)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::UncompressedBytes)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::CompressedBytes)
                            .big_integer()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::ContentSha256)
                            .string_len(64)
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::CompressedSha256)
                            .string_len(64)
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::RowIdDigest)
                            .string_len(64)
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::ObjectKey)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::ManifestKey)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::Status)
                            .string_len(32)
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::ArchivedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(read_audit_archive_manifest::Column::DroppedAt)
                            .timestamp_with_time_zone()
                            .null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name(MANIFEST_STATUS_INDEX)
                    .table(read_audit_archive_manifest::Entity)
                    .col(read_audit_archive_manifest::Column::Status)
                    .col(read_audit_archive_manifest::Column::PartitionName)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(read_audit_archive_manifest::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        match manager.get_database_backend() {
            DbBackend::Postgres => {
                manager
                    .get_connection()
                    .execute(Statement::from_string(
                        DbBackend::Postgres,
                        "DROP TABLE IF EXISTS read_audit_event CASCADE".to_string(),
                    ))
                    .await?;
            }
            DbBackend::Sqlite | DbBackend::MySql => {
                manager
                    .drop_table(
                        Table::drop()
                            .table(read_audit_event::Entity)
                            .if_exists()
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
    use crate::test_support::PostgresTestSchema;
    use sea_orm::{Database, DbBackend, Statement};
    use sea_orm_migration::MigratorTrait;

    fn position_of(name: &str) -> usize {
        Migrator::migrations()
            .iter()
            .position(|m| m.name() == name)
            .unwrap_or_else(|| panic!("{name} must be registered in Migrator"))
    }

    #[test]
    fn migration_follows_m20261211_and_precedes_forward_only_tail() {
        let migrations = Migrator::migrations();
        let this_pos = position_of(Migration.name());
        let prev_pos = position_of("m20261211_010000_consolidate_epoch_order_and_ability_pks");
        let tail_wal = position_of("m20261113_020000_artifact_chunk_wal");
        let tail_part = position_of("m20261113_030000_artifact_part_lifecycle");
        assert!(prev_pos < this_pos);
        assert!(this_pos < tail_wal);
        assert!(this_pos < tail_part);
        assert!(this_pos < migrations.len() - 2);
    }

    #[tokio::test]
    async fn sqlite_up_is_idempotent_and_down_reverses_cleanly() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let steps_before = position_of(Migration.name()) as u32;
        Migrator::up(&db, Some(steps_before)).await.unwrap();
        let mgr = SchemaManager::new(&db);

        assert!(!mgr.has_table("read_audit_event").await.unwrap());
        assert!(!mgr.has_table("read_audit_archive_manifest").await.unwrap());

        Migration.up(&mgr).await.unwrap();
        assert!(mgr.has_table("read_audit_event").await.unwrap());
        assert!(mgr.has_table("read_audit_archive_manifest").await.unwrap());
        assert!(mgr.has_index("read_audit_event", ID_INDEX).await.unwrap());
        assert!(mgr
            .has_index("read_audit_event", SPACE_INDEX)
            .await
            .unwrap());
        assert!(mgr
            .has_index("read_audit_event", INVOKER_INDEX)
            .await
            .unwrap());
        assert!(mgr
            .has_index("read_audit_archive_manifest", MANIFEST_STATUS_INDEX)
            .await
            .unwrap());

        // Idempotent second run.
        Migration.up(&mgr).await.unwrap();

        Migration.down(&mgr).await.unwrap();
        assert!(!mgr.has_table("read_audit_event").await.unwrap());
        assert!(!mgr.has_table("read_audit_archive_manifest").await.unwrap());
    }

    #[tokio::test]
    async fn postgres_creates_range_partitioned_read_audit_event_and_manifest() {
        let Some(fixture) =
            PostgresTestSchema::new("m20261214_read_audit_partitioned_archive").await
        else {
            return;
        };
        let db = &fixture.conn;
        let row = db
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT c.relkind::text AS relkind, p.partstrat::text AS partstrat
                 FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 JOIN pg_partitioned_table p ON p.partrelid = c.oid
                 WHERE n.nspname = current_schema() AND c.relname = 'read_audit_event'"
                    .to_string(),
            ))
            .await
            .unwrap()
            .expect("read_audit_event must be a partitioned table");
        assert_eq!(row.try_get::<String>("", "relkind").unwrap(), "p");
        assert_eq!(row.try_get::<String>("", "partstrat").unwrap(), "r");

        let child_count: i64 = db
            .query_one(Statement::from_string(
                DbBackend::Postgres,
                "SELECT count(*) AS n
                 FROM pg_inherits i
                 JOIN pg_class parent ON parent.oid = i.inhparent
                 JOIN pg_namespace n ON n.oid = parent.relnamespace
                 WHERE n.nspname = current_schema() AND parent.relname = 'read_audit_event'"
                    .to_string(),
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "n")
            .unwrap();
        assert_eq!(
            child_count, 0,
            "migration must leave zero child or DEFAULT partitions"
        );

        let mgr = SchemaManager::new(db);
        assert!(mgr.has_index("read_audit_event", ID_INDEX).await.unwrap());
        assert!(mgr
            .has_index("read_audit_event", SPACE_INDEX)
            .await
            .unwrap());
        assert!(mgr
            .has_index("read_audit_event", INVOKER_INDEX)
            .await
            .unwrap());
        assert!(mgr
            .has_index("read_audit_archive_manifest", MANIFEST_STATUS_INDEX)
            .await
            .unwrap());

        // Attach a test partition and verify down() drops everything cleanly.
        db.execute(Statement::from_string(
            DbBackend::Postgres,
            "CREATE TABLE read_audit_event_w2026w01
             PARTITION OF read_audit_event
             FOR VALUES FROM ('2025-12-29T00:00:00Z') TO ('2026-01-05T00:00:00Z')"
                .to_string(),
        ))
        .await
        .unwrap();

        Migration.down(&mgr).await.unwrap();
        assert!(!mgr.has_table("read_audit_event").await.unwrap());
        assert!(!mgr.has_table("read_audit_archive_manifest").await.unwrap());
    }
}
