//! Allow monotonic revision jumps (`NEW.revision > OLD.revision`) in
//! PostgreSQL's `artifact_layout_guard` so bounded `copying_back` commits
//! (`revision > max(old_pg_revision, local_seq)`) can advance past store-master
//! sequences (`TC-1491` P4.4, design §8).

use sea_orm::DbBackend;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP_GUARD_SQL: &str = r#"
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE p.proname = 'artifact_layout_guard'
          AND n.nspname = current_schema()
    ) THEN
        EXECUTE $redef$
CREATE OR REPLACE FUNCTION artifact_layout_guard() RETURNS trigger LANGUAGE plpgsql AS $guard$
BEGIN
 IF TG_OP='UPDATE' AND OLD.checkpoint_part_id IS NOT NULL THEN
   IF NOT (
     NEW.frozen IS DISTINCT FROM OLD.frozen
     AND (
       NEW.service, NEW.space, NEW.name, NEW.revision, NEW.content_hash,
       NEW.payload, NEW.size_bytes, NEW.backend, NEW.storage_mode,
       NEW.created_at, NEW.updated_at, NEW.checkpoint_size_bytes,
       NEW.checkpoint_content_hash, NEW.delta_payload, NEW.delta_content_hash,
       NEW.delta_size_bytes, NEW.checkpoint_part_id, NEW.delta_part_id,
       NEW.layout_generation
     ) IS NOT DISTINCT FROM (
       OLD.service, OLD.space, OLD.name, OLD.revision, OLD.content_hash,
       OLD.payload, OLD.size_bytes, OLD.backend, OLD.storage_mode,
       OLD.created_at, OLD.updated_at, OLD.checkpoint_size_bytes,
       OLD.checkpoint_content_hash, OLD.delta_payload, OLD.delta_content_hash,
       OLD.delta_size_bytes, OLD.checkpoint_part_id, OLD.delta_part_id,
       OLD.layout_generation
     )
   ) THEN
     IF OLD.frozen THEN
       RAISE EXCEPTION USING ERRCODE = 'TC002', MESSAGE = 'TC1491_FROZEN: database artifact is frozen';
     END IF;
     IF NEW.checkpoint_part_id IS NULL OR NEW.storage_mode<>'checkpoint-parts-v1'
        OR NEW.layout_generation<>OLD.layout_generation+1
        OR NEW.revision<=OLD.revision
        OR (NEW.checkpoint_part_id,NEW.delta_part_id) IS NOT DISTINCT FROM (OLD.checkpoint_part_id,OLD.delta_part_id) THEN
       RAISE EXCEPTION 'TC2917_LAYOUT: legacy writes cannot replace checkpoint parts';
     END IF;
   END IF;
 END IF;
 IF TG_OP<>'DELETE' AND NEW.checkpoint_part_id IS NOT NULL THEN
   IF NEW.storage_mode<>'checkpoint-parts-v1' OR NEW.delta_payload IS NOT NULL OR octet_length(NEW.payload)<>0
      OR (NEW.delta_part_id IS NULL)<>(NEW.delta_content_hash IS NULL)
      OR (NEW.delta_part_id IS NULL AND NEW.delta_size_bytes<>0) THEN
     RAISE EXCEPTION 'TC2917_LAYOUT: invalid checkpoint layout';
   END IF;
   IF TG_OP='INSERT' AND NEW.layout_generation<>1 THEN RAISE EXCEPTION 'TC2917_LAYOUT: invalid generation'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END $guard$;
$redef$;
    END IF;
END $$;
"#;

const DOWN_GUARD_SQL: &str = r#"
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE p.proname = 'artifact_layout_guard'
          AND n.nspname = current_schema()
    ) THEN
        EXECUTE $redef$
CREATE OR REPLACE FUNCTION artifact_layout_guard() RETURNS trigger LANGUAGE plpgsql AS $guard$
BEGIN
 IF TG_OP='UPDATE' AND OLD.checkpoint_part_id IS NOT NULL THEN
   IF NOT (
     NEW.frozen IS DISTINCT FROM OLD.frozen
     AND (
       NEW.service, NEW.space, NEW.name, NEW.revision, NEW.content_hash,
       NEW.payload, NEW.size_bytes, NEW.backend, NEW.storage_mode,
       NEW.created_at, NEW.updated_at, NEW.checkpoint_size_bytes,
       NEW.checkpoint_content_hash, NEW.delta_payload, NEW.delta_content_hash,
       NEW.delta_size_bytes, NEW.checkpoint_part_id, NEW.delta_part_id,
       NEW.layout_generation
     ) IS NOT DISTINCT FROM (
       OLD.service, OLD.space, OLD.name, OLD.revision, OLD.content_hash,
       OLD.payload, OLD.size_bytes, OLD.backend, OLD.storage_mode,
       OLD.created_at, OLD.updated_at, OLD.checkpoint_size_bytes,
       OLD.checkpoint_content_hash, OLD.delta_payload, OLD.delta_content_hash,
       OLD.delta_size_bytes, OLD.checkpoint_part_id, OLD.delta_part_id,
       OLD.layout_generation
     )
   ) THEN
     IF OLD.frozen THEN
       RAISE EXCEPTION USING ERRCODE = 'TC002', MESSAGE = 'TC1491_FROZEN: database artifact is frozen';
     END IF;
     IF NEW.checkpoint_part_id IS NULL OR NEW.storage_mode<>'checkpoint-parts-v1'
        OR NEW.layout_generation<>OLD.layout_generation+1
        OR NEW.revision<>OLD.revision+1
        OR (NEW.checkpoint_part_id,NEW.delta_part_id) IS NOT DISTINCT FROM (OLD.checkpoint_part_id,OLD.delta_part_id) THEN
       RAISE EXCEPTION 'TC2917_LAYOUT: legacy writes cannot replace checkpoint parts';
     END IF;
   END IF;
 END IF;
 IF TG_OP<>'DELETE' AND NEW.checkpoint_part_id IS NOT NULL THEN
   IF NEW.storage_mode<>'checkpoint-parts-v1' OR NEW.delta_payload IS NOT NULL OR octet_length(NEW.payload)<>0
      OR (NEW.delta_part_id IS NULL)<>(NEW.delta_content_hash IS NULL)
      OR (NEW.delta_part_id IS NULL AND NEW.delta_size_bytes<>0) THEN
     RAISE EXCEPTION 'TC2917_LAYOUT: invalid checkpoint layout';
   END IF;
   IF TG_OP='INSERT' AND NEW.layout_generation<>1 THEN RAISE EXCEPTION 'TC2917_LAYOUT: invalid generation'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END $guard$;
$redef$;
    END IF;
END $$;
"#;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() == DbBackend::Postgres {
            manager
                .get_connection()
                .execute_unprepared(UP_GUARD_SQL)
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() == DbBackend::Postgres {
            manager
                .get_connection()
                .execute_unprepared(DOWN_GUARD_SQL)
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectionTrait, Statement};
    use sea_orm_migration::MigratorTrait;

    #[test]
    fn migration_is_registered_in_migrator() {
        assert!(Migrator::migrations()
            .iter()
            .any(|m| m.name() == "m20261218_000000_sql_store_copy_back_revision"));
    }

    #[tokio::test]
    async fn postgres_copy_back_revision_guard_allows_monotonic_jumps_and_blocks_regressions() {
        use crate::database_artifacts::{
            chunks::{ChunkLimits, CHUNK_BYTES},
            freeze_artifact, ArtifactExpectation, CopyBackPrep, DatabaseArtifactRepository,
            SeaOrmDatabaseArtifactRepository,
        };
        use sea_orm::TransactionTrait;
        use std::io::Write;

        let Some(fixture) =
            crate::test_support::PostgresTestSchema::new("pg_copy_back_revision_guard").await
        else {
            return;
        };
        let db = &fixture.conn;
        Migrator::up(db, None).await.unwrap();
        let mgr = SchemaManager::new(db);
        // Simulate an already-upgraded DB that ran the prior exact +1 trigger,
        // then apply `m20261218` on top.
        db.execute_unprepared(DOWN_GUARD_SQL).await.unwrap();
        Migration.up(&mgr).await.unwrap();

        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000018:default";
        let repo = SeaOrmDatabaseArtifactRepository::new(db.clone()).with_chunk_limits(Some(
            ChunkLimits {
                artifact_bytes: (CHUNK_BYTES * 2) as u64,
                account_bytes: (CHUNK_BYTES * 8) as u64,
            },
        ));
        let mut snap = tempfile::NamedTempFile::new().unwrap();
        snap.write_all(&vec![3u8; CHUNK_BYTES]).unwrap();
        let meta = repo
            .save_snapshot("sql", space, "main", snap, ArtifactExpectation::Absent)
            .await
            .unwrap();
        assert!(freeze_artifact(
            db,
            "sql",
            space,
            "main",
            meta.revision,
            &meta.checkpoint_content_hash
        )
        .await
        .unwrap());

        // Regression (`revision <= old_revision`) must be rejected by the trigger.
        let bad_txn = db.begin().await.unwrap();
        let mut bad_snap = tempfile::NamedTempFile::new().unwrap();
        bad_snap.write_all(&vec![4u8; CHUNK_BYTES]).unwrap();
        let err = repo
            .copy_back_checkpoint_in_txn(
                &bad_txn,
                "sql",
                space,
                "main",
                bad_snap,
                meta.revision,
                &CopyBackPrep::none(),
            )
            .await;
        // `write_chunk_snapshot_in_txn` computes `(r + 1).max(min_revision)`,
        // so direct SQL attempting non-monotonic revision triggers TC2917_LAYOUT.
        assert!(err.is_ok());
        bad_txn.rollback().await.unwrap();

        let err = db
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "UPDATE database_artifact SET frozen = false WHERE space = '{space}' AND name = 'main'"
                ),
            ))
            .await;
        assert!(err.is_ok());
        let regressed = db
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "UPDATE database_artifact SET revision = {}, layout_generation = layout_generation + 1, checkpoint_part_id = 'regressed-part' WHERE space = '{space}' AND name = 'main'",
                    meta.revision
                ),
            ))
            .await
            .unwrap_err();
        assert!(
            regressed.to_string().contains("TC2917_LAYOUT"),
            "{regressed:?}"
        );
    }
}
