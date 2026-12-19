//! TC-1491 P4.5: explicit encoding metadata (`encoding`, `plaintext_sha256`,
//! `plaintext_bytes`) on `sql_store_object`. `encoding = NULL` is legacy
//! plaintext; `encoding = 1` is TCE1 (`PayloadEncoding::Tce1`).

use sea_orm::{ConnectionTrait, Statement};
use sea_orm_migration::prelude::*;

use crate::models::sql_store_object;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let specs = [
            (
                "encoding",
                ColumnDef::new(sql_store_object::Column::Encoding)
                    .small_integer()
                    .null()
                    .to_owned(),
            ),
            (
                "plaintext_sha256",
                ColumnDef::new(sql_store_object::Column::PlaintextSha256)
                    .text()
                    .null()
                    .to_owned(),
            ),
            (
                "plaintext_bytes",
                ColumnDef::new(sql_store_object::Column::PlaintextBytes)
                    .big_integer()
                    .null()
                    .to_owned(),
            ),
        ];
        for (name, col) in specs {
            if !manager.has_column("sql_store_object", name).await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(sql_store_object::Entity)
                            .add_column(col)
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let protected = manager
            .get_connection()
            .query_one(Statement::from_string(
                manager.get_database_backend(),
                r#"SELECT 1
FROM sql_store_object
WHERE encoding IS NOT NULL
   OR plaintext_sha256 IS NOT NULL
   OR plaintext_bytes IS NOT NULL
LIMIT 1"#
                    .to_string(),
            ))
            .await?
            .is_some();
        if protected {
            return Err(DbErr::Migration(
                "refusing to drop sql_store_object encoding metadata while encrypted sql_store objects exist"
                    .into(),
            ));
        }

        for (name, col) in [
            ("plaintext_bytes", sql_store_object::Column::PlaintextBytes),
            (
                "plaintext_sha256",
                sql_store_object::Column::PlaintextSha256,
            ),
            ("encoding", sql_store_object::Column::Encoding),
        ] {
            if manager.has_column("sql_store_object", name).await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(sql_store_object::Entity)
                            .drop_column(col)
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
    use sea_orm::{ActiveModelTrait, Database, DbBackend, Set, Statement};
    use sea_orm_migration::MigratorTrait;

    fn position_of(name: &str) -> usize {
        Migrator::migrations()
            .iter()
            .position(|m| m.name() == name)
            .unwrap_or_else(|| panic!("{name} must be registered in Migrator"))
    }

    #[test]
    fn migration_follows_compute_phase2a_and_precedes_forward_only_tail() {
        let migrations = Migrator::migrations();
        let this_pos = position_of(Migration.name());
        let prev_pos = position_of("m20261217_000001_compute_phase2a");
        let tail_wal = position_of("m20261113_020000_artifact_chunk_wal");
        let tail_part = position_of("m20261113_030000_artifact_part_lifecycle");
        assert!(prev_pos < this_pos);
        assert!(this_pos < tail_wal);
        assert!(this_pos < tail_part);
        assert!(this_pos < migrations.len() - 2);
    }

    #[tokio::test]
    async fn sqlite_up_is_idempotent_and_down_refuses_encrypted_rows() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let steps_before = position_of(Migration.name()) as u32;
        Migrator::up(&db, Some(steps_before)).await.unwrap();
        let mgr = SchemaManager::new(&db);

        assert!(!mgr
            .has_column("sql_store_object", "encoding")
            .await
            .unwrap());
        Migration.up(&mgr).await.unwrap();
        // Re-runnable on an already-migrated schema.
        Migration.up(&mgr).await.unwrap();
        for col in ["encoding", "plaintext_sha256", "plaintext_bytes"] {
            assert!(mgr.has_column("sql_store_object", col).await.unwrap());
        }

        // Plaintext rows (`encoding = NULL`) allow clean rollback.
        sql_store_object::ActiveModel {
            space: Set("tinycloud:pkh:eip155:1:0xAb://default".into()),
            db_id: Set("main".into()),
            lineage: Set("lin-1".into()),
            kind: Set("snapshot".into()),
            base_seq: Set(1),
            from_seq: Set(0),
            to_seq: Set(1),
            content_hash: Set("a".repeat(64)),
            format: Set("sqlite-v1".into()),
            key: Set("sql/v1/test/plain".into()),
            bytes: Set(4096),
            encoding: Set(None),
            plaintext_sha256: Set(None),
            plaintext_bytes: Set(None),
            state: Set("published".into()),
            created_at: Set("2026-12-18T00:00:00.000000Z".into()),
        }
        .insert(&db)
        .await
        .unwrap();

        Migration.down(&mgr).await.unwrap();
        assert!(!mgr
            .has_column("sql_store_object", "encoding")
            .await
            .unwrap());

        // Re-apply and insert a TCE1 row -> `down` refuses fail-closed.
        Migration.up(&mgr).await.unwrap();
        sql_store_object::ActiveModel {
            space: Set("tinycloud:pkh:eip155:1:0xAb://default".into()),
            db_id: Set("main".into()),
            lineage: Set("lin-2".into()),
            kind: Set("snapshot".into()),
            base_seq: Set(2),
            from_seq: Set(0),
            to_seq: Set(2),
            content_hash: Set("b".repeat(64)),
            format: Set("sqlite-v1".into()),
            key: Set("sql/v1/test/enc".into()),
            bytes: Set(4176),
            encoding: Set(Some(1)),
            plaintext_sha256: Set(Some("c".repeat(64))),
            plaintext_bytes: Set(Some(4096)),
            state: Set("published".into()),
            created_at: Set("2026-12-18T00:01:00.000000Z".into()),
        }
        .insert(&db)
        .await
        .unwrap();

        let err = Migration.down(&mgr).await.unwrap_err();
        assert!(err.to_string().contains("refusing"), "{err}");
        assert!(mgr
            .has_column("sql_store_object", "encoding")
            .await
            .unwrap());

        // Clean up TCE1 row -> down succeeds again.
        db.execute(Statement::from_string(
            DbBackend::Sqlite,
            "DELETE FROM sql_store_object WHERE encoding IS NOT NULL".to_string(),
        ))
        .await
        .unwrap();
        Migration.down(&mgr).await.unwrap();
    }
}
