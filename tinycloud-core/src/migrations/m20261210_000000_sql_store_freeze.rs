//! Artifact freeze flag, PostgreSQL write-guard triggers, and node version gate
//! (`TC-1491` P4.2c, design §6.1).
//!
//! - Adds `database_artifact.frozen` (`boolean NOT NULL DEFAULT false`) so an
//!   existing database stays unfrozen and behaves identically.
//! - Adds `sql_store_node_version` (no space or owner columns) so cutover can
//!   verify every active node understands frozen artifacts.
//! - On PostgreSQL, installs `database_artifact_freeze_guard` (BEFORE UPDATE) and
//!   `artifact_part_freeze_guard` (BEFORE INSERT) triggers raising `TC002` /
//!   `TC1491_FROZEN` if anything (including an old binary) attempts to mutate or
//!   reserve chunks for a frozen artifact while `frozen` stays true. Unfreezing
//!   (`true -> false` during `copying_back`) and `DELETE` (space purge) remain
//!   permitted.
//!
//! `up` is idempotent. `down` refuses while any artifact row has `frozen = true`.

use sea_orm::{ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, Statement};
use sea_orm_migration::prelude::*;

use crate::models::{database_artifact, sql_store_mode, sql_store_node_version as node_version};

const TABLE: &str = "database_artifact";
const FROZEN_COL: &str = "frozen";
const MODE_TABLE: &str = "sql_store_mode";
const OWNER_LOST_EVIDENCE_COL: &str = "owner_lost_evidence";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_column(TABLE, FROZEN_COL).await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(database_artifact::Entity)
                        .add_column(
                            ColumnDef::new(database_artifact::Column::Frozen)
                                .boolean()
                                .not_null()
                                .default(false),
                        )
                        .to_owned(),
                )
                .await?;
        }
        manager.create_table(node_version_table()).await?;
        if manager.has_table(MODE_TABLE).await?
            && !manager
                .has_column(MODE_TABLE, OWNER_LOST_EVIDENCE_COL)
                .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table(sql_store_mode::Entity)
                        .add_column(
                            ColumnDef::new(sql_store_mode::Column::OwnerLostEvidence)
                                .text()
                                .null(),
                        )
                        .to_owned(),
                )
                .await?;
        }

        if manager.get_database_backend() == DbBackend::Postgres {
            let conn = manager.get_connection();
            conn.execute_unprepared(
                r#"
CREATE OR REPLACE FUNCTION database_artifact_freeze_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.frozen THEN
        IF NEW.frozen OR (
            NEW.service, NEW.space, NEW.name, NEW.revision, NEW.content_hash,
            NEW.payload, NEW.size_bytes, NEW.backend, NEW.storage_mode,
            NEW.created_at, NEW.updated_at, NEW.checkpoint_size_bytes,
            NEW.checkpoint_content_hash, NEW.delta_payload, NEW.delta_content_hash,
            NEW.delta_size_bytes, NEW.checkpoint_part_id, NEW.delta_part_id,
            NEW.layout_generation
        ) IS DISTINCT FROM (
            OLD.service, OLD.space, OLD.name, OLD.revision, OLD.content_hash,
            OLD.payload, OLD.size_bytes, OLD.backend, OLD.storage_mode,
            OLD.created_at, OLD.updated_at, OLD.checkpoint_size_bytes,
            OLD.checkpoint_content_hash, OLD.delta_payload, OLD.delta_content_hash,
            OLD.delta_size_bytes, OLD.checkpoint_part_id, OLD.delta_part_id,
            OLD.layout_generation
        ) THEN
            RAISE EXCEPTION USING ERRCODE = 'TC002', MESSAGE = 'TC1491_FROZEN: database artifact is frozen';
        END IF;
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS database_artifact_freeze_guard ON database_artifact;
CREATE TRIGGER database_artifact_freeze_guard
    BEFORE UPDATE ON database_artifact
    FOR EACH ROW EXECUTE FUNCTION database_artifact_freeze_guard();

CREATE OR REPLACE FUNCTION artifact_part_freeze_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM database_artifact
        WHERE service = NEW.service AND space = NEW.space AND name = NEW.name AND frozen
    ) THEN
        RAISE EXCEPTION USING ERRCODE = 'TC002', MESSAGE = 'TC1491_FROZEN: database artifact is frozen';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS artifact_part_freeze_guard ON artifact_part;
CREATE TRIGGER artifact_part_freeze_guard
    BEFORE INSERT ON artifact_part
    FOR EACH ROW EXECUTE FUNCTION artifact_part_freeze_guard();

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
"#,
            )
            .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_column(TABLE, FROZEN_COL).await? {
            let frozen = database_artifact::Entity::find()
                .filter(database_artifact::Column::Frozen.eq(true))
                .one(manager.get_connection())
                .await?;
            if frozen.is_some() {
                return Err(DbErr::Custom(
                    "sql_store_freeze down is refused while a database artifact is frozen".into(),
                ));
            }
        }
        if manager.get_database_backend() == DbBackend::Postgres {
            let conn = manager.get_connection();
            conn.execute_unprepared(
                r#"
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
   IF NEW.checkpoint_part_id IS NULL OR NEW.storage_mode<>'checkpoint-parts-v1'
      OR NEW.layout_generation<>OLD.layout_generation+1
      OR NEW.revision<>OLD.revision+1
      OR (NEW.checkpoint_part_id,NEW.delta_part_id) IS NOT DISTINCT FROM (OLD.checkpoint_part_id,OLD.delta_part_id) THEN
     RAISE EXCEPTION 'TC2917_LAYOUT: legacy writes cannot replace checkpoint parts';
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
"#,
            )
            .await?;
            for sql in [
                "DROP TRIGGER IF EXISTS artifact_part_freeze_guard ON artifact_part",
                "DROP FUNCTION IF EXISTS artifact_part_freeze_guard()",
                "DROP TRIGGER IF EXISTS database_artifact_freeze_guard ON database_artifact",
                "DROP FUNCTION IF EXISTS database_artifact_freeze_guard()",
            ] {
                conn.execute(Statement::from_string(DbBackend::Postgres, sql))
                    .await?;
            }
        }
        if manager.has_table(MODE_TABLE).await?
            && manager
                .has_column(MODE_TABLE, OWNER_LOST_EVIDENCE_COL)
                .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table(sql_store_mode::Entity)
                        .drop_column(sql_store_mode::Column::OwnerLostEvidence)
                        .to_owned(),
                )
                .await?;
        }
        manager
            .drop_table(
                Table::drop()
                    .table(node_version::Entity)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        if manager.has_column(TABLE, FROZEN_COL).await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(database_artifact::Entity)
                        .drop_column(database_artifact::Column::Frozen)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

pub fn node_version_table() -> TableCreateStatement {
    use node_version::Column as C;
    let mut node_id = ColumnDef::new(C::NodeId);
    node_id.string_len(255).not_null();
    let mut version = ColumnDef::new(C::Version);
    version.string_len(64).not_null();
    let mut supports = ColumnDef::new(C::SupportsArtifactFreeze);
    supports.boolean().not_null().default(false);
    let mut last_seen = ColumnDef::new(C::LastSeenAt);
    last_seen.string_len(64).not_null();
    Table::create()
        .table(node_version::Entity)
        .if_not_exists()
        .col(node_id)
        .col(version)
        .col(supports)
        .col(last_seen)
        .primary_key(Index::create().col(C::NodeId))
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database, DatabaseConnection,
    };
    use sea_orm_migration::MigratorTrait;

    async fn sqlite() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        Database::connect(options).await.unwrap()
    }

    #[tokio::test]
    async fn sqlite_up_is_idempotent_and_down_refuses_while_frozen() {
        let db = sqlite().await;
        Migrator::up(&db, None).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let mgr = SchemaManager::new(&db);
        assert!(mgr.has_column(TABLE, FROZEN_COL).await.unwrap());
        assert!(mgr.has_table("sql_store_node_version").await.unwrap());

        database_artifact::ActiveModel {
            service: Set("sql".into()),
            space: Set("s1".into()),
            name: Set("main".into()),
            revision: Set(1),
            content_hash: Set("h1".into()),
            payload: Set(vec![]),
            size_bytes: Set(0),
            backend: Set("storage.database".into()),
            storage_mode: Set("database-blob".into()),
            created_at: Set("2026-12-10T00:00:00Z".into()),
            updated_at: Set("2026-12-10T00:00:00Z".into()),
            checkpoint_size_bytes: Set(0),
            checkpoint_content_hash: Set("h1".into()),
            delta_payload: Set(None),
            delta_content_hash: Set(None),
            delta_size_bytes: Set(0),
            frozen: Set(true),
            payload_encoding: Set(None),
            delta_encoding: Set(None),
            manifest: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        let err = Migration.down(&mgr).await.unwrap_err();
        assert!(err.to_string().contains("frozen"), "{err:?}");

        database_artifact::Entity::update_many()
            .col_expr(database_artifact::Column::Frozen, Expr::value(false))
            .filter(database_artifact::Column::Space.eq("s1"))
            .exec(&db)
            .await
            .unwrap();
        Migration.down(&mgr).await.unwrap();
        assert!(!mgr.has_column(TABLE, FROZEN_COL).await.unwrap());
        assert!(!mgr.has_table("sql_store_node_version").await.unwrap());
        Migration.up(&mgr).await.unwrap();
        assert!(mgr.has_column(TABLE, FROZEN_COL).await.unwrap());
    }

    #[tokio::test]
    async fn postgres_freeze_triggers_block_updates_and_part_inserts_while_allowing_unfreeze_and_purge(
    ) {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_freeze_triggers_block_updates_and_part_inserts",
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        Migrator::up(db, None).await.unwrap();

        database_artifact::ActiveModel {
            service: Set("sql".into()),
            space: Set("tinycloud:key:z1:main".into()),
            name: Set("main".into()),
            revision: Set(1),
            content_hash: Set("h1".into()),
            payload: Set(vec![1, 2, 3]),
            size_bytes: Set(3),
            backend: Set("storage.database".into()),
            storage_mode: Set("database-blob".into()),
            created_at: Set("2026-12-10T00:00:00Z".into()),
            updated_at: Set("2026-12-10T00:00:00Z".into()),
            checkpoint_size_bytes: Set(3),
            checkpoint_content_hash: Set("h1".into()),
            delta_payload: Set(None),
            delta_content_hash: Set(None),
            delta_size_bytes: Set(0),
            frozen: Set(false),
            payload_encoding: Set(None),
            delta_encoding: Set(None),
            manifest: Set(None),
        }
        .insert(db)
        .await
        .unwrap();

        // Freeze (false -> true) succeeds.
        db.execute(Statement::from_string(
            DbBackend::Postgres,
            "UPDATE database_artifact SET frozen = TRUE WHERE space = 'tinycloud:key:z1:main'"
                .to_string(),
        ))
        .await
        .unwrap();

        // Raw SQL update simulating an old binary fails with TC1491_FROZEN.
        let update_err = db
            .execute(Statement::from_string(
                DbBackend::Postgres,
                "UPDATE database_artifact SET revision = revision + 1 WHERE space = 'tinycloud:key:z1:main'".to_string(),
            ))
            .await
            .unwrap_err();
        assert!(
            update_err.to_string().contains("TC1491_FROZEN"),
            "{update_err:?}"
        );

        // Inserting into artifact_part for a frozen row is blocked before chunk upload.
        db.execute(Statement::from_string(
            DbBackend::Postgres,
            "INSERT INTO artifact_account(owner) VALUES('did:key:z1') ON CONFLICT DO NOTHING"
                .to_string(),
        ))
        .await
        .unwrap();
        let part_err = db
            .execute(Statement::from_string(
                DbBackend::Postgres,
                "INSERT INTO artifact_part(service, space, name, part_id, owner, size_bytes, chunk_count) VALUES ('sql', 'tinycloud:key:z1:main', 'main', 'p1', 'did:key:z1', 100, 1)".to_string(),
            ))
            .await
            .unwrap_err();
        assert!(
            part_err.to_string().contains("TC1491_FROZEN"),
            "{part_err:?}"
        );

        // Unfreeze (true -> false) is allowed and lets updates resume.
        db.execute(Statement::from_string(
            DbBackend::Postgres,
            "UPDATE database_artifact SET frozen = FALSE WHERE space = 'tinycloud:key:z1:main'"
                .to_string(),
        ))
        .await
        .unwrap();
        db.execute(Statement::from_string(
            DbBackend::Postgres,
            "UPDATE database_artifact SET revision = revision + 1 WHERE space = 'tinycloud:key:z1:main'".to_string(),
        ))
        .await
        .unwrap();

        // Re-freeze, then confirm DELETE (space purge) succeeds even while frozen.
        db.execute(Statement::from_string(
            DbBackend::Postgres,
            "UPDATE database_artifact SET frozen = TRUE WHERE space = 'tinycloud:key:z1:main'"
                .to_string(),
        ))
        .await
        .unwrap();
        let deleted = db
            .execute(Statement::from_string(
                DbBackend::Postgres,
                "DELETE FROM database_artifact WHERE space = 'tinycloud:key:z1:main'".to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(deleted.rows_affected(), 1);
    }

    #[test]
    fn mysql_ddl_renders_frozen_node_version_and_owner_lost_evidence() {
        let ddl = DbBackend::MySql.build(&node_version_table()).to_string();
        assert!(ddl.contains("sql_store_node_version"), "{ddl}");
        assert!(ddl.contains("supports_artifact_freeze"), "{ddl}");
        assert!(ddl.contains("last_seen_at"), "{ddl}");
        assert!(ddl.contains("PRIMARY KEY"), "{ddl}");

        let alter_frozen = Table::alter()
            .table(database_artifact::Entity)
            .add_column(
                ColumnDef::new(database_artifact::Column::Frozen)
                    .boolean()
                    .not_null()
                    .default(false),
            )
            .to_owned();
        let alter_frozen_sql = DbBackend::MySql.build(&alter_frozen).to_string();
        assert!(alter_frozen_sql.contains("frozen"), "{alter_frozen_sql}");

        let alter_evidence = Table::alter()
            .table(sql_store_mode::Entity)
            .add_column(
                ColumnDef::new(sql_store_mode::Column::OwnerLostEvidence)
                    .text()
                    .null(),
            )
            .to_owned();
        let alter_evidence_sql = DbBackend::MySql.build(&alter_evidence).to_string();
        assert!(
            alter_evidence_sql.contains("owner_lost_evidence"),
            "{alter_evidence_sql}"
        );
    }

    #[tokio::test]
    async fn postgres_freeze_triggers_handle_chunked_rows_and_preserve_unfreeze_mutation_guard() {
        use crate::database_artifacts::{
            chunks::{ChunkLimits, CHUNK_BYTES},
            freeze_artifact, unfreeze_artifact, ArtifactExpectation, DatabaseArtifactError,
            DatabaseArtifactRepository, SeaOrmDatabaseArtifactRepository,
        };
        use std::io::Write;

        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_freeze_triggers_handle_chunked_rows",
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        Migrator::up(db, None).await.unwrap();

        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000009:default";
        // Legacy row: simultaneous unfreeze + data mutation MUST fail with TC1491_FROZEN.
        database_artifact::ActiveModel {
            service: Set("sql".into()),
            space: Set(space.into()),
            name: Set("legacy".into()),
            revision: Set(1),
            content_hash: Set("h1".into()),
            payload: Set(vec![1, 2, 3]),
            size_bytes: Set(3),
            backend: Set("storage.database".into()),
            storage_mode: Set("database-blob".into()),
            created_at: Set("2026-12-10T00:00:00Z".into()),
            updated_at: Set("2026-12-10T00:00:00Z".into()),
            checkpoint_size_bytes: Set(3),
            checkpoint_content_hash: Set("h1".into()),
            delta_payload: Set(None),
            delta_content_hash: Set(None),
            delta_size_bytes: Set(0),
            frozen: Set(true),
            payload_encoding: Set(None),
            delta_encoding: Set(None),
            manifest: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        let err = db
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!(
                    "UPDATE database_artifact SET frozen = FALSE, revision = revision + 1 WHERE space = '{space}' AND name = 'legacy'"
                ),
            ))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("TC1491_FROZEN"), "{err:?}");

        // Chunked (`checkpoint-parts-v1`) row via real repository path.
        let repo = SeaOrmDatabaseArtifactRepository::new(db.clone()).with_chunk_limits(Some(
            ChunkLimits {
                artifact_bytes: (CHUNK_BYTES * 2) as u64,
                account_bytes: (CHUNK_BYTES * 8) as u64,
            },
        ));
        let mut snap = tempfile::NamedTempFile::new().unwrap();
        snap.write_all(&vec![7u8; CHUNK_BYTES]).unwrap();
        let meta = repo
            .save_snapshot("sql", space, "main", snap, ArtifactExpectation::Absent)
            .await
            .unwrap();
        assert_eq!(meta.storage_mode, "checkpoint-parts-v1");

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

        for bad_sql in [
            format!(
                "UPDATE database_artifact SET payload = E'\\\\x01' WHERE space = '{space}' AND name = 'main'"
            ),
            format!(
                "UPDATE database_artifact SET frozen = FALSE, payload = E'\\\\x01' WHERE space = '{space}' AND name = 'main'"
            ),
            format!(
                "UPDATE database_artifact SET revision = revision + 1, layout_generation = layout_generation + 1 WHERE space = '{space}' AND name = 'main'"
            ),
            format!(
                "INSERT INTO artifact_part(service, space, name, part_id, owner, size_bytes, chunk_count) VALUES ('sql', '{space}', 'main', 'part-frozen', 'did:pkh:eip155:1:0x0000000000000000000000000000000000000009', 100, 1)"
            ),
        ] {
            let err = db
                .execute(Statement::from_string(DbBackend::Postgres, bad_sql))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("TC1491_FROZEN"), "{err:?}");
        }

        let mut blocked_snap = tempfile::NamedTempFile::new().unwrap();
        blocked_snap.write_all(&vec![8u8; CHUNK_BYTES]).unwrap();
        let err = repo
            .save_snapshot("sql", space, "main", blocked_snap, ArtifactExpectation::Any)
            .await
            .unwrap_err();
        assert!(matches!(err, DatabaseArtifactError::Frozen), "{err:?}");

        assert!(unfreeze_artifact(db, "sql", space, "main").await.unwrap());
        let mut resumed_snap = tempfile::NamedTempFile::new().unwrap();
        resumed_snap.write_all(&vec![9u8; CHUNK_BYTES]).unwrap();
        let next = repo
            .save_snapshot(
                "sql",
                space,
                "main",
                resumed_snap,
                ArtifactExpectation::Derived {
                    revision: meta.revision,
                    checkpoint_content_hash: meta.checkpoint_content_hash,
                },
            )
            .await
            .unwrap();
        assert_eq!(next.revision, meta.revision + 1);
    }

    #[tokio::test]
    async fn postgres_upgraded_db_replaces_existing_artifact_layout_guard_when_m20261210_runs_after_chunk_wal(
    ) {
        use crate::database_artifacts::{
            chunks::{ChunkLimits, CHUNK_BYTES},
            freeze_artifact, unfreeze_artifact, ArtifactExpectation, DatabaseArtifactRepository,
            SeaOrmDatabaseArtifactRepository,
        };
        use std::io::Write;

        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_upgraded_db_chunk_wal_then_freeze",
        )
        .await
        else {
            return;
        };
        let db = &fixture.conn;
        let base_count = Migrator::migrations()
            .iter()
            .position(|m| m.name() == "m20261210_000000_sql_store_freeze")
            .expect("m20261210 registered") as u32;
        Migrator::up(db, Some(base_count)).await.unwrap();
        let mgr = SchemaManager::new(db);
        // Simulate prod where artifact_chunk_wal (`m20261113_020000`) already ran BEFORE `m20261210`.
        crate::migrations::m20261113_020000_artifact_chunk_wal::Migration
            .up(&mgr)
            .await
            .unwrap();
        Migration.up(&mgr).await.unwrap();
        assert!(mgr
            .has_column(MODE_TABLE, OWNER_LOST_EVIDENCE_COL)
            .await
            .unwrap());

        let space = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000010:default";
        let repo = SeaOrmDatabaseArtifactRepository::new(db.clone()).with_chunk_limits(Some(
            ChunkLimits {
                artifact_bytes: (CHUNK_BYTES * 2) as u64,
                account_bytes: (CHUNK_BYTES * 8) as u64,
            },
        ));
        let mut snap = tempfile::NamedTempFile::new().unwrap();
        snap.write_all(&vec![5u8; CHUNK_BYTES]).unwrap();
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
        let mut wal = tempfile::NamedTempFile::new().unwrap();
        wal.write_all(b"chunk-wal-payload").unwrap();
        let err = repo
            .save_wal_snapshot(
                "sql",
                space,
                "main",
                wal,
                ArtifactExpectation::Derived {
                    revision: meta.revision,
                    checkpoint_content_hash: meta.checkpoint_content_hash.clone(),
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                crate::database_artifacts::DatabaseArtifactError::Frozen
            ),
            "{err:?}"
        );
        assert!(unfreeze_artifact(db, "sql", space, "main").await.unwrap());
    }
}
