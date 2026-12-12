use std::{collections::BTreeMap, sync::Arc};
use tinycloud::{
    space_purge_executor::{PhaseOutcome, SpacePurgeExecutor, SqlPurgeStore},
    storage::{
        file_system::FileSystemConfig,
        purge_ledger::{FsPurgeLedger, PurgeLedger, PurgeLedgerStore},
        sql_object::{purge::SqlPhysicalPrefix, FsSqlObjectStore},
    },
    BlockStores,
};
use tinycloud_auth::resource::SpaceId;
use tinycloud_core::{
    database_artifacts::SeaOrmDatabaseArtifactRepository,
    migrations::Migrator,
    sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement, TransactionTrait},
    sea_orm_migration::MigratorTrait,
    space_purge_fence::SpacePurgeFence,
    space_purge_ledger::LedgerKeys,
    space_purge_worker::claim_specific,
    sql::{SqlRequest, SqlService},
    storage::{either::Either, StorageConfig},
};

// test-ruling: TC-2871 ledger out of the data bucket (Naomi 11-18): the accepted
// record goes to the executor's own `ledger` (a separate directory), not into
// the block store.
#[tokio::test]
async fn postgres_filesystem_executor_drains_defers_claims_and_resumes_exact_prefixes() {
    let Ok(url) = std::env::var("TINYCLOUD_TEST_POSTGRES_URL") else {
        return;
    };
    let admin = Database::connect(&url).await.unwrap();
    let schema = format!("purge_executor_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = ConnectOptions::new(url);
    options.set_schema_search_path(schema.clone());
    let db = Database::connect(options).await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let blocks_root = root.path().join("blocks");
    let cache_root = root.path().join("cache");
    let sql_root = root.path().join("sql-store");
    let blocks: BlockStores = Either::B(FileSystemConfig::new(&blocks_root).open().await.unwrap());
    let ledger_root = root.path().join("purge-ledger");
    let ledger = PurgeLedger::Local(FsPurgeLedger::new(ledger_root.clone()).unwrap());
    let sql_store = FsSqlObjectStore::open(sql_root.clone(), &blocks_root).unwrap();
    let repository = Arc::new(SeaOrmDatabaseArtifactRepository::new(db.clone()));
    let sql = SqlService::new(
        cache_root.to_string_lossy().into_owned(),
        0,
        repository.clone(),
    );
    let a: SpaceId = "tinycloud:pkh:eip155:1:0x1111111111111111111111111111111111111111:files"
        .parse()
        .unwrap();
    let b: SpaceId = "tinycloud:pkh:eip155:1:0x2222222222222222222222222222222222222222:files"
        .parse()
        .unwrap();
    for space in [&a, &b] {
        sql.execute(
            space,
            "main",
            SqlRequest::Execute {
                sql: "CREATE TABLE entries(id INTEGER)".into(),
                params: vec![],
                schema: None,
            },
            None,
            "tinycloud.sql/admin".into(),
        )
        .await
        .unwrap();
        let kv = blocks_root.join(space.suffix()).join(space.name().as_str());
        std::fs::create_dir_all(&kv).unwrap();
        let physical = sql_root
            .join(SqlPhysicalPrefix::for_space(space).as_str())
            .join("db/lineage/snap");
        std::fs::create_dir_all(&physical).unwrap();
        let count = if space == &a { 260 } else { 1 };
        for n in 0..count {
            std::fs::write(kv.join(format!("{n}")), b"kv bytes").unwrap();
            std::fs::write(physical.join(format!("{n}")), b"sql bytes").unwrap();
        }
    }
    let keys = Arc::new(
        LedgerKeys::new(
            "test".into(),
            BTreeMap::from([("test".into(), vec![11; 32])]),
        )
        .unwrap(),
    );
    let fence = SpacePurgeFence::new(keys.clone());
    let digest = keys.target_hmac("test", "space", &a.to_string()).unwrap();
    let owner_digest = keys.target_hmac("test", "owner", a.did().as_str()).unwrap();
    let purge_id = uuid::Uuid::new_v4().to_string();
    let accepted = keys
        .sign(
            "test",
            "space",
            &digest,
            &purge_id,
            "purging",
            time::OffsetDateTime::now_utc().unix_timestamp() - 600,
        )
        .unwrap();
    let accepted = keys
        .with_prefixes(
            accepted,
            vec![
                keys.prefix_hmac(
                    "test",
                    "kv-filesystem",
                    &format!("{}/{}/", a.suffix(), a.name()),
                )
                .unwrap(),
                keys.prefix_hmac(
                    "test",
                    "sql-filesystem",
                    SqlPhysicalPrefix::for_space(&a).as_str(),
                )
                .unwrap(),
                keys.prefix_hmac("test", "sqlite-cache", &format!("{a}/"))
                    .unwrap(),
            ],
        )
        .unwrap();
    let accepted_at = time::OffsetDateTime::from_unix_timestamp(accepted.timestamp).unwrap();
    ledger
        .append_purge_record(
            &accepted.object_key().unwrap(),
            &accepted.to_bytes().unwrap(),
        )
        .await
        .unwrap();
    let tx = db.begin().await.unwrap();
    let generation = fence
        .fence_hmac(&tx, "space", "test", &digest)
        .await
        .unwrap();
    tx.execute(Statement::from_sql_and_values(DbBackend::Postgres,
        "INSERT INTO space_purge_job(purge_id,space,tombstone_hmac,hmac_key_id,owner_hmac,accepted_at,phase,fence_generation,updated_at,next_attempt_at,attempt_count) VALUES($1,$2,$3,'test',$5,$6,'drain',$4,clock_timestamp(),clock_timestamp(),0)",
        [purge_id.clone().into(),a.to_string().into(),digest.clone().into(),generation.into(),owner_digest.into(),accepted_at.into()])).await.unwrap();
    tinycloud_core::space_purge_ledger_copy::retain(
        &tx,
        &keys,
        &accepted.object_key().unwrap(),
        &accepted.to_bytes().unwrap(),
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    db.execute(Statement::from_sql_and_values(DbBackend::Postgres,"INSERT INTO kv_orphan_attempt(space,value,attempt_id,generation,created_at) VALUES($1,$2,'in-flight',1,clock_timestamp())",[a.to_string().into(),vec![1u8;32].into()])).await.unwrap();
    let drain = fence.drain(&db, &a).await.unwrap();
    let executor = SpacePurgeExecutor {
        db: &db,
        blocks: &blocks,
        ledger: &ledger,
        sql: &sql,
        #[cfg(feature = "duckdb")]
        duckdb: None,
        sql_objects: Some(SqlPurgeStore::FileSystem(&sql_store)),
        keys: &keys,
        encryption: None,
        at_rest_keyring: None,
    };
    let recent = claim_specific(&db, &uuid::Uuid::new_v4().to_string(), &purge_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        executor.execute_claimed(&recent, &drain).await.unwrap(),
        PhaseOutcome::Deferred
    );
    assert!(blocks_root
        .join(a.suffix())
        .join(a.name().as_str())
        .join("0")
        .exists());
    assert!(cache_root.join(a.to_string()).exists());
    db.execute(Statement::from_sql_and_values(DbBackend::Postgres,"UPDATE kv_orphan_attempt SET created_at=clock_timestamp()-INTERVAL '10 minutes' WHERE space=$1",[a.to_string().into()])).await.unwrap();
    db.execute(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE space_purge_job SET next_attempt_at=clock_timestamp() WHERE purge_id=$1",
        [purge_id.clone().into()],
    ))
    .await
    .unwrap();
    for phase in ["drain", "database", "access"] {
        let job = claim_specific(&db, &uuid::Uuid::new_v4().to_string(), &purge_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.phase, phase);
        assert_eq!(
            executor.execute_claimed(&job, &drain).await.unwrap(),
            PhaseOutcome::Advanced
        );
    }
    assert!(!cache_root.join(a.to_string()).exists());
    assert!(cache_root.join(b.to_string()).exists());
    let first = claim_specific(&db, &uuid::Uuid::new_v4().to_string(), &purge_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.phase, "objects");
    assert_eq!(
        executor.execute_claimed(&first, &drain).await.unwrap(),
        PhaseOutcome::MoreObjects
    );
    let still_claimed: i64 = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT count(*) AS n FROM kv_orphan_attempt WHERE space=$1",
            [a.to_string().into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "n")
        .unwrap();
    assert_eq!(still_claimed, 1);
    drop(drain);
    drop(blocks);
    drop(ledger);
    // Rebuild transport, service registries and guards from durable state after
    // a successful batch, with neither an object cursor nor the old lease.
    let blocks: BlockStores = Either::B(FileSystemConfig::new(&blocks_root).open().await.unwrap());
    let ledger = PurgeLedger::Local(FsPurgeLedger::new(ledger_root).unwrap());
    let resumed_sql = SqlService::new(cache_root.to_string_lossy().into_owned(), 0, repository);
    let resumed_fence = SpacePurgeFence::new(keys.clone());
    let drain = resumed_fence.drain(&db, &a).await.unwrap();
    let executor = SpacePurgeExecutor {
        db: &db,
        blocks: &blocks,
        ledger: &ledger,
        sql: &resumed_sql,
        #[cfg(feature = "duckdb")]
        duckdb: None,
        sql_objects: Some(SqlPurgeStore::FileSystem(&sql_store)),
        keys: &keys,
        encryption: None,
        at_rest_keyring: None,
    };
    let mut complete = false;
    for _ in 0..12 {
        let job = claim_specific(&db, &uuid::Uuid::new_v4().to_string(), &purge_id)
            .await
            .unwrap()
            .unwrap();
        match executor.execute_claimed(&job, &drain).await.unwrap() {
            PhaseOutcome::Complete => {
                complete = true;
                break;
            }
            PhaseOutcome::MoreObjects => {}
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert!(complete);
    assert_eq!(
        executor.execute_claimed(&first, &drain).await.unwrap(),
        PhaseOutcome::LeaseLost
    );
    assert_eq!(
        std::fs::read(
            blocks_root
                .join(b.suffix())
                .join(b.name().as_str())
                .join("0")
        )
        .unwrap(),
        b"kv bytes"
    );
    assert_eq!(
        std::fs::read(
            sql_root
                .join(SqlPhysicalPrefix::for_space(&b).as_str())
                .join("db/lineage/snap/0")
        )
        .unwrap(),
        b"sql bytes"
    );
    let job = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT phase,space FROM space_purge_job WHERE purge_id=$1",
            [purge_id.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.try_get::<String>("", "phase").unwrap(), "complete");
    assert!(job
        .try_get::<Option<String>>("", "space")
        .unwrap()
        .is_none());
    assert!(sql.export(&b, "main").await.is_ok());
    sql.drain_and_evict_space(&b).await.unwrap();
    drop(drain);
    db.close().await.unwrap();
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

#[tokio::test]
async fn postgres_space_purge_during_store_master_clears_db_objects_local_and_gate() {
    use tinycloud_core::sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    use tinycloud_core::sql::store::local::{
        init_working_copy, seq_path, LeasedModeGate, StoreMasterGate,
    };
    use tinycloud_core::sql::store::manifest::{
        DbSqlManifest, PublishChain, PublishOutcome, SqlManifest,
    };
    use tinycloud_core::sql::store::mode::{transition_row, Expected, StoreMode};
    use tinycloud_core::sql::store::{DbRef, Lineage, ObjectKey, ObjectRecord, PublishId};
    use tinycloud_core::sql_sizes::SqlSizes;

    let Ok(url) = std::env::var("TINYCLOUD_TEST_POSTGRES_URL") else {
        return;
    };
    let admin = Database::connect(&url).await.unwrap();
    let schema = format!("purge_sm_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = ConnectOptions::new(url);
    options.set_schema_search_path(schema.clone());
    let db = Database::connect(options).await.unwrap();
    Migrator::up(&db, None).await.unwrap();

    let root = tempfile::tempdir().unwrap();
    let blocks_root = root.path().join("blocks");
    let cache_root = root.path().join("cache");
    let sql_root = root.path().join("sql-store");
    let blocks: BlockStores = Either::B(FileSystemConfig::new(&blocks_root).open().await.unwrap());
    let ledger = PurgeLedger::Local(FsPurgeLedger::new(root.path().join("purge-ledger")).unwrap());
    let sql_store = FsSqlObjectStore::open(sql_root.clone(), &blocks_root).unwrap();
    let repository = Arc::new(SeaOrmDatabaseArtifactRepository::new(db.clone()));

    let keys = Arc::new(
        LedgerKeys::new(
            "test".into(),
            BTreeMap::from([("test".into(), vec![13; 32])]),
        )
        .unwrap(),
    );
    let fence = Arc::new(SpacePurgeFence::new(keys.clone()));
    fence.set_serving_ready(true);

    let space: SpaceId = "tinycloud:pkh:eip155:1:0x3333333333333333333333333333333333333333:sm"
        .parse()
        .unwrap();
    let space_str = space.to_string();
    let db_ref = DbRef {
        space: &space_str,
        db_id: "main",
    };

    let e = transition_row(&db, &db_ref, None, StoreMode::Shadow, None)
        .await
        .unwrap();
    let e = transition_row(
        &db,
        &db_ref,
        Some(Expected {
            mode: StoreMode::Shadow,
            epoch: e,
        }),
        StoreMode::CuttingOver,
        None,
    )
    .await
    .unwrap();
    let epoch = transition_row(
        &db,
        &db_ref,
        Some(Expected {
            mode: StoreMode::CuttingOver,
            epoch: e,
        }),
        StoreMode::StoreMaster,
        Some("node-a"),
    )
    .await
    .unwrap();

    let gate = Arc::new(LeasedModeGate::new(db.clone(), "node-a"));
    gate.renew_lease(&db_ref, epoch).await.unwrap();
    let sizes = SqlSizes::new();
    let sql = SqlService::new(cache_root.to_string_lossy().into_owned(), 0, repository)
        .with_store_master_gate(gate.clone())
        .with_sql_sizes(sizes.clone())
        .with_space_purge_fence(fence.clone(), db.clone().into());

    let main_path = cache_root.join(space.to_string()).join("main.db");
    std::fs::create_dir_all(main_path.parent().unwrap()).unwrap();
    rusqlite::Connection::open(&main_path)
        .unwrap()
        .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(x INT)")
        .unwrap();
    init_working_copy(&main_path, 5).unwrap();
    sql.execute(
        &space,
        "main",
        SqlRequest::Execute {
            sql: "INSERT INTO t VALUES (42)".into(),
            params: vec![],
            schema: None,
        },
        None,
        "tinycloud.sql/admin".into(),
    )
    .await
    .unwrap();
    assert!(sizes.space_total(&space).await > 0);
    assert!(main_path.exists());
    assert!(seq_path(&main_path).exists());

    // Upload a store-master object and manifest row, plus write physical object file.
    let physical = sql_root
        .join(SqlPhysicalPrefix::for_space(&space).as_str())
        .join("main/lineage/snap");
    std::fs::create_dir_all(&physical).unwrap();
    std::fs::write(physical.join("s5"), b"snapshot-bytes").unwrap();
    let manifest = DbSqlManifest::new(db.clone()).with_space_purge_fence(fence.clone());
    let l = Lineage::random();
    let snap_key = ObjectKey::snapshot(&db_ref, &l, 6, &[0xbb; 32]).unwrap();
    assert!(matches!(
        manifest
            .publish_chain_at_epoch(
                &db_ref,
                None,
                PublishChain {
                    objects: vec![ObjectRecord {
                        key: snap_key.clone(),
                        format: "sqlite-v1".into(),
                        bytes: 14,
                        created_at: "2026-12-10T00:00:00Z".into(),
                    }],
                    base_checkpoint_cid: "cid-6".into(),
                    publish_id: PublishId::random(),
                    now: "2026-12-10T00:00:00Z".into(),
                },
                epoch,
                "node-a",
            )
            .await
            .unwrap(),
        PublishOutcome::Published(_)
    ));

    // Seed sticky gate entry to verify purge clears gate cache/fence too.
    gate.fence_epoch(&db_ref, epoch);
    assert!(gate.is_fenced(&(space.to_string(), "main".to_string())));

    // Run real Postgres purge across drain -> database -> objects -> completion.
    let digest = keys
        .target_hmac("test", "space", &space.to_string())
        .unwrap();
    let owner_digest = keys
        .target_hmac("test", "owner", space.did().as_str())
        .unwrap();
    let purge_id = uuid::Uuid::new_v4().to_string();
    let accepted = keys
        .sign(
            "test",
            "space",
            &digest,
            &purge_id,
            "purging",
            time::OffsetDateTime::now_utc().unix_timestamp() - 600,
        )
        .unwrap();
    let accepted = keys
        .with_prefixes(
            accepted,
            vec![
                keys.prefix_hmac(
                    "test",
                    "kv-filesystem",
                    &format!("{}/{}/", space.suffix(), space.name()),
                )
                .unwrap(),
                keys.prefix_hmac(
                    "test",
                    "sql-filesystem",
                    SqlPhysicalPrefix::for_space(&space).as_str(),
                )
                .unwrap(),
                keys.prefix_hmac("test", "sqlite-cache", &format!("{space}/"))
                    .unwrap(),
            ],
        )
        .unwrap();
    let accepted_at = time::OffsetDateTime::from_unix_timestamp(accepted.timestamp).unwrap();
    ledger
        .append_purge_record(
            &accepted.object_key().unwrap(),
            &accepted.to_bytes().unwrap(),
        )
        .await
        .unwrap();
    let tx = db.begin().await.unwrap();
    let generation = fence
        .fence_hmac(&tx, "space", "test", &digest)
        .await
        .unwrap();
    tx.execute(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO space_purge_job(purge_id,space,tombstone_hmac,hmac_key_id,owner_hmac,accepted_at,phase,fence_generation,updated_at,next_attempt_at,attempt_count) VALUES($1,$2,$3,'test',$5,$6,'drain',$4,clock_timestamp(),clock_timestamp(),0)",
        [purge_id.clone().into(), space.to_string().into(), digest.into(), generation.into(), owner_digest.into(), accepted_at.into()],
    ))
    .await
    .unwrap();
    tinycloud_core::space_purge_ledger_copy::retain(
        &tx,
        &keys,
        &accepted.object_key().unwrap(),
        &accepted.to_bytes().unwrap(),
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let drain = fence.drain(&db, &space).await.unwrap();
    let executor = SpacePurgeExecutor {
        db: &db,
        blocks: &blocks,
        ledger: &ledger,
        sql: &sql,
        #[cfg(feature = "duckdb")]
        duckdb: None,
        sql_objects: Some(SqlPurgeStore::FileSystem(&sql_store)),
        keys: &keys,
        encryption: None,
        at_rest_keyring: None,
    };
    let mut complete = false;
    for _ in 0..8 {
        let job = claim_specific(&db, &uuid::Uuid::new_v4().to_string(), &purge_id)
            .await
            .unwrap()
            .unwrap();
        match executor.execute_claimed(&job, &drain).await.unwrap() {
            PhaseOutcome::Complete => {
                complete = true;
                break;
            }
            PhaseOutcome::MoreObjects | PhaseOutcome::Advanced => {}
            other => panic!("unexpected purge outcome {other:?}"),
        }
    }
    assert!(complete);

    // Every local, object, gate, size, and control-DB residue must be gone.
    assert!(!cache_root.join(space.to_string()).exists());
    assert!(!sql_root
        .join(SqlPhysicalPrefix::for_space(&space).as_str())
        .exists());
    assert_eq!(sizes.space_total(&space).await, 0);
    assert!(!gate.is_fenced(&(space.to_string(), "main".to_string())));
    assert_eq!(
        tinycloud_core::models::sql_store_mode::Entity::find()
            .filter(tinycloud_core::models::sql_store_mode::Column::Space.eq(space.to_string()))
            .all(&db)
            .await
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        tinycloud_core::models::sql_store_manifest::Entity::find()
            .filter(tinycloud_core::models::sql_store_manifest::Column::Space.eq(space.to_string()))
            .all(&db)
            .await
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        tinycloud_core::models::sql_store_object::Entity::find()
            .filter(tinycloud_core::models::sql_store_object::Column::Space.eq(space.to_string()))
            .all(&db)
            .await
            .unwrap()
            .len(),
        0
    );

    // Resurrection attempts (local write OR store manifest publish) must fail.
    assert!(sql
        .execute(
            &space,
            "main",
            SqlRequest::Execute {
                sql: "INSERT INTO t VALUES (99)".into(),
                params: vec![],
                schema: None,
            },
            None,
            "tinycloud.sql/admin".into(),
        )
        .await
        .is_err());
    assert!(manifest
        .record_object(
            &db_ref,
            &ObjectRecord {
                key: snap_key,
                format: "sqlite-v1".into(),
                bytes: 14,
                created_at: "2026-12-10T00:01:00Z".into(),
            },
        )
        .await
        .is_err());
    assert!(!main_path.exists());

    drop(drain);
    db.close().await.unwrap();
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}
