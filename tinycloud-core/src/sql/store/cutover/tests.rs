use super::*;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Instant;

use async_trait::async_trait;
use sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection, EntityTrait};
use sea_orm_migration::MigratorTrait;
use tempfile::TempDir;

use crate::database_artifacts::{
    chunks::ChunkLimits, unfreeze_artifact, ArtifactExpectation, DatabaseArtifactRepository,
    SeaOrmDatabaseArtifactRepository,
};
use crate::migrations::Migrator;
use crate::models::sql_store_manifest as manifest_row;
#[cfg(target_os = "linux")]
use crate::sql::durability::FailedLookup;
use crate::sql::store::local::{
    validate_working_copy, LeasedModeGate, StoreMasterGate, PILOT_CAP_BYTES, WINDOW_BYTES,
};
use crate::sql::store::manifest::DbSqlManifest;
use crate::sql::store::memory::MemorySqlObjectStore;
use crate::sql::store::mode::{record_node_version, transition_row};
use crate::sql::store::shadow::budget::DiskBudget;
use crate::sql::store::shadow::local::{LocalFileSource, RoutedSource};
use crate::sql::store::shadow::machine::Policy;
use crate::sql::store::shadow::metrics::NoopMetrics;
use crate::sql::store::shadow::scheduler::{
    spawn_with_mode_gate, SchedulerConfig, SchedulerHandle,
};
use crate::sql::store::shadow::source::PgArtifactSource;
use crate::sql::store::shadow::NoticeBoard;
use crate::sql::store::{ObjectMeta, ObjectRange, PutOutcome, SpaceAllowlist};
use crate::sql::types::{SqlBusyStage, SqlRequest, SqlResponse, SqlValue};
use crate::storage::ByteRangeSpec;
use crate::test_support::PostgresTestSchema;

const DB: &str = "main";
const NODE_A: &str = "node-a";
const ADMIN: &str = "tinycloud.sql/admin";

struct NonConditionalStore {
    inner: MemorySqlObjectStore,
    conditional: AtomicBool,
}

impl NonConditionalStore {
    fn new(conditional: bool) -> Self {
        Self {
            inner: MemorySqlObjectStore::default(),
            conditional: AtomicBool::new(conditional),
        }
    }
}

#[async_trait]
impl SqlObjectStore for NonConditionalStore {
    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
    ) -> Result<PutOutcome, SqlStoreError> {
        self.inner.put_file(key, path, size).await
    }

    async fn get_to_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        max_bytes: u64,
    ) -> Result<Option<ObjectMeta>, SqlStoreError> {
        self.inner.get_to_file(key, path, max_bytes).await
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        range: ByteRangeSpec,
    ) -> Result<Option<ObjectRange>, SqlStoreError> {
        self.inner.get_range(key, range).await
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, SqlStoreError> {
        self.inner.head(key).await
    }

    fn supports_conditional_put(&self) -> bool {
        self.conditional.load(AtomicOrdering::Acquire)
    }
}

struct MockChunkedRepo {
    control: DatabaseConnection,
    inner: Arc<SeaOrmDatabaseArtifactRepository>,
    chunked_cap: Arc<std::sync::atomic::AtomicU64>,
}

#[async_trait]
impl DatabaseArtifactRepository for MockChunkedRepo {
    fn max_write_bytes(&self) -> u64 {
        self.inner.max_write_bytes()
    }

    fn effective_max_write_bytes(&self, _service: &str, _space: &str, _name: &str) -> u64 {
        self.chunked_cap.load(AtomicOrdering::Acquire)
    }

    fn max_read_bytes(&self) -> u64 {
        0
    }

    fn chunked_checkpoints(&self, _service: &str, _space: &str, _name: &str) -> bool {
        self.chunked_cap.load(AtomicOrdering::Acquire) > 0
    }

    async fn load_meta(
        &self,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<Option<ArtifactMeta>, DatabaseArtifactError> {
        self.inner.load_meta(service, space, name).await
    }

    async fn read_chunks(
        &self,
        service: &str,
        space: &str,
        name: &str,
        meta: &ArtifactMeta,
        sink: &mut dyn crate::database_artifacts::ArtifactSink,
    ) -> Result<(), DatabaseArtifactError> {
        self.inner
            .read_chunks(service, space, name, meta, sink)
            .await
    }

    async fn save(
        &self,
        service: &str,
        space: &str,
        name: &str,
        payload: bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<crate::database_artifacts::DatabaseArtifact, DatabaseArtifactError> {
        self.inner
            .save(service, space, name, payload, expected)
            .await
    }

    async fn save_snapshot(
        &self,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        expected: ArtifactExpectation,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        use std::io::Read;
        let mut bytes = Vec::new();
        snapshot
            .as_file()
            .try_clone()
            .map_err(|e| DatabaseArtifactError::Backend(e.to_string()))?
            .read_to_end(&mut bytes)
            .map_err(|e| DatabaseArtifactError::Backend(e.to_string()))?;
        self.inner
            .save(service, space, name, bytes::Bytes::from(bytes), expected)
            .await?;
        self.inner
            .load_meta(service, space, name)
            .await?
            .ok_or_else(|| DatabaseArtifactError::Backend("saved snapshot metadata missing".into()))
    }

    async fn prepare_copy_back(
        &self,
        service: &str,
        space: &str,
        name: &str,
    ) -> Result<crate::database_artifacts::CopyBackPrep, DatabaseArtifactError> {
        self.inner.prepare_copy_back(service, space, name).await
    }

    async fn copy_back_checkpoint_in_txn(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        service: &str,
        space: &str,
        name: &str,
        snapshot: tempfile::NamedTempFile,
        min_revision: i64,
        prep: &crate::database_artifacts::CopyBackPrep,
    ) -> Result<ArtifactMeta, DatabaseArtifactError> {
        use std::io::Read;
        let size = snapshot
            .as_file()
            .metadata()
            .map_err(|e| DatabaseArtifactError::Backend(e.to_string()))?
            .len();
        let cap = self.chunked_cap.load(AtomicOrdering::Acquire);
        if cap > 0 && size > cap {
            return Err(DatabaseArtifactError::StorageLimit);
        }
        let mut bytes = Vec::with_capacity(size as usize);
        snapshot
            .as_file()
            .try_clone()
            .map_err(|e| DatabaseArtifactError::Backend(e.to_string()))?
            .read_to_end(&mut bytes)
            .map_err(|e| DatabaseArtifactError::Backend(e.to_string()))?;
        let _ = prep;
        unfreeze_artifact(txn, service, space, name).await?;
        let repo_unlimited = SeaOrmDatabaseArtifactRepository::new(self.control.clone())
            .with_max_write_bytes(0)
            .with_chunk_limits(Some(crate::database_artifacts::chunks::ChunkLimits {
                artifact_bytes: cap,
                account_bytes: 0,
            }));
        // Perform direct update via `SeaOrmDatabaseArtifactRepository` with 0 cap.
        let mut tmp = tempfile::NamedTempFile::new()
            .map_err(|e| DatabaseArtifactError::Backend(e.to_string()))?;
        std::io::Write::write_all(&mut tmp, &bytes)
            .map_err(|e| DatabaseArtifactError::Backend(e.to_string()))?;
        repo_unlimited
            .copy_back_checkpoint_in_txn(
                txn,
                service,
                space,
                name,
                tmp,
                min_revision,
                &crate::database_artifacts::CopyBackPrep::none(),
            )
            .await
    }
}

struct Rig {
    _dir: TempDir,
    _pg_schema: Option<PostgresTestSchema>,
    control: DatabaseConnection,
    repo: Arc<SeaOrmDatabaseArtifactRepository>,
    store: Arc<MemorySqlObjectStore>,
    gate: Arc<LeasedModeGate>,
    disk: Arc<DiskBudget>,
    space: SpaceId,
    base: PathBuf,
    board: Arc<NoticeBoard>,
}

impl Rig {
    async fn sqlite(name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        let control = Database::connect(options).await.unwrap();
        Migrator::up(&control, None).await.unwrap();
        Self::from_conn(dir, None, control, name).await
    }

    async fn postgres(name: &str) -> Option<Self> {
        let pg_schema = PostgresTestSchema::new(name).await?;
        let control = pg_schema.conn.clone();
        Migrator::up(&control, None).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        Some(Self::from_conn(dir, Some(pg_schema), control, name).await)
    }

    async fn from_conn(
        dir: TempDir,
        pg_schema: Option<PostgresTestSchema>,
        control: DatabaseConnection,
        name: &str,
    ) -> Self {
        record_node_version(&control, NODE_A, "1.0.0", true)
            .await
            .unwrap();
        let suffix: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let space: SpaceId =
            format!("tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:{suffix}")
                .parse()
                .unwrap();
        let base = dir.path().join("sql-data");
        std::fs::create_dir_all(&base).unwrap();
        let repo = Arc::new(SeaOrmDatabaseArtifactRepository::new(control.clone()));
        let store = Arc::new(MemorySqlObjectStore::default());
        let gate = Arc::new(LeasedModeGate::new(control.clone(), NODE_A));
        let disk = DiskBudget::new(dir.path().join("scratch"), DEFAULT_CUTOVER_SCRATCH_BYTES);
        disk.ensure_dir().unwrap();
        let board = Arc::new(NoticeBoard::new(
            SpaceAllowlist::new([space.to_string()]),
            Arc::new(NoopMetrics),
        ));
        Self {
            _dir: dir,
            _pg_schema: pg_schema,
            control,
            repo,
            store,
            gate,
            disk,
            space,
            base,
            board,
        }
    }

    fn db_ref(&self) -> (String, DbRef<'_>) {
        let s = self.space.to_string();
        (
            s.clone(),
            DbRef {
                space: Box::leak(s.into_boxed_str()),
                db_id: DB,
            },
        )
    }

    fn service_with_repo(
        &self,
        memory_threshold: u64,
        repo: Arc<dyn DatabaseArtifactRepository>,
    ) -> SqlService {
        SqlService::new(
            self.base.to_string_lossy().into_owned(),
            memory_threshold,
            repo,
        )
        .with_shadow(self.board.clone())
        .with_store_master_gate(self.gate.clone())
        .with_default_store_backlog_bounds()
    }

    fn service(&self, memory_threshold: u64) -> SqlService {
        self.service_with_repo(memory_threshold, self.repo.clone())
    }

    fn coordinator(
        &self,
        sql_service: SqlService,
        scheduler: Option<&SchedulerHandle>,
    ) -> CutoverCoordinator {
        self.coordinator_with_allowlist(
            sql_service,
            scheduler,
            SpaceAllowlist::new([self.space.to_string()]),
        )
    }

    fn coordinator_with_allowlist(
        &self,
        sql_service: SqlService,
        scheduler: Option<&SchedulerHandle>,
        allowlist: SpaceAllowlist,
    ) -> CutoverCoordinator {
        CutoverCoordinator::new(
            CutoverDeps {
                control: self.control.clone(),
                store: self.store.clone(),
                sql_service,
                disk: self.disk.clone(),
                node_id: NODE_A.to_string(),
                scheduler: scheduler.map(SchedulerHandle::clean_probe),
                allowlist,
                restore_metrics: default_restore_metrics(),
                encryption: None,
            },
            CutoverConfig::default(),
        )
    }

    async fn spawn_scheduler(&self, sql_service: &SqlService) -> SchedulerHandle {
        let pg = PgArtifactSource::new(self.repo.clone());
        let local = LocalFileSource::new(sql_service.clone(), self.gate.clone());
        let source = Arc::new(RoutedSource::new(pg, local));
        let deps = crate::sql::store::shadow::scheduler::ShadowDeps {
            control: self.control.clone(),
            manifest: Arc::new(DbSqlManifest::new(self.control.clone())),
            store: self.store.clone(),
            source,
            disk: self.disk.clone(),
            board: self.board.clone(),
            metrics: Arc::new(NoopMetrics),
            encryption: None,
        };
        let cfg = SchedulerConfig {
            policy: Policy {
                interval: Duration::ZERO,
                backoff_base: Duration::from_millis(10),
                backoff_max: Duration::from_millis(50),
            },
            tick: Duration::from_millis(5),
            scan_every: Duration::from_millis(20),
            ..Default::default()
        };
        spawn_with_mode_gate(deps, cfg, self.gate.clone())
    }

    async fn set_shadow_mode(&self) {
        let s = self.space.to_string();
        let db = DbRef {
            space: &s,
            db_id: DB,
        };
        transition_row(&self.control, &db, None, StoreMode::Shadow, None)
            .await
            .unwrap();
        self.gate.invalidate(&db);
    }

    async fn wait_for_clean(&self, scheduler: &SchedulerHandle, target_rev: i64) {
        let s = self.space.to_string();
        let db = DbRef {
            space: &s,
            db_id: DB,
        };
        let manifest = DbSqlManifest::new(self.control.clone());
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(f) = manifest.current(&db).await.unwrap() {
                    if f.last_seq >= target_rev as u64
                        && scheduler.is_database_clean(&s, DB).await.unwrap_or(false)
                    {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("shadow scheduler reached clean frontier");
    }
}

async fn exec_sql(service: &SqlService, space: &SpaceId, sql: &str) -> Result<(), SqlError> {
    service
        .execute(
            space,
            DB,
            SqlRequest::Execute {
                sql: sql.to_owned(),
                params: vec![],
                schema: None,
            },
            None,
            ADMIN.into(),
        )
        .await
        .map(|_| ())
}

async fn query_i64(service: &SqlService, space: &SpaceId, sql: &str) -> Result<i64, SqlError> {
    let res = service
        .execute(
            space,
            DB,
            SqlRequest::Query {
                sql: sql.to_owned(),
                params: vec![],
                max_bytes: None,
                max_rows: None,
            },
            None,
            ADMIN.into(),
        )
        .await?;
    let SqlResponse::Query(rows) = res.response else {
        panic!("expected query response");
    };
    let SqlValue::Integer(n) = rows.rows[0][0] else {
        panic!("expected integer count");
    };
    Ok(n)
}

async fn seed_shadow_db(rig: &Rig, service: &SqlService, rows: usize) -> (SchedulerHandle, i64) {
    rig.set_shadow_mode().await;
    let scheduler = rig.spawn_scheduler(service).await;
    exec_sql(
        service,
        &rig.space,
        "CREATE TABLE IF NOT EXISTS items (v TEXT)",
    )
    .await
    .unwrap();
    for i in 0..rows {
        exec_sql(
            service,
            &rig.space,
            &format!("INSERT INTO items (v) VALUES ('row-{i}')"),
        )
        .await
        .unwrap();
    }
    let meta = rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .unwrap();
    rig.wait_for_clean(&scheduler, meta.revision).await;
    (scheduler, meta.revision)
}

#[tokio::test]
async fn cutover_preflight_enforces_conditional_put_mode_nodes_clean_and_size_cap() {
    let rig = Rig::sqlite("preflight").await;
    let service = rig.service(0);
    let (_s_hold, db_ref) = rig.db_ref();

    // 1. Wrong mode (PgMaster) fails preflight.
    exec_sql(
        &service,
        &rig.space,
        "CREATE TABLE IF NOT EXISTS items (v TEXT)",
    )
    .await
    .unwrap();
    let coord = rig.coordinator(service.clone(), None);
    let err = coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(matches!(err, CutoverError::WrongMode { .. }), "{err:?}");

    // Transition to Shadow and catch up store frontier.
    let (scheduler, rev) = seed_shadow_db(&rig, &service, 2).await;

    // Verify writes/reads in preflight test.
    // (`seed_shadow_db` uses CREATE TABLE IF NOT EXISTS.)
    // 2. Non-conditional object store (`CheckThenWrite` / §14) must be refused.
    let non_cond_store = Arc::new(NonConditionalStore::new(false));
    let non_cond_coord = CutoverCoordinator::new(
        CutoverDeps {
            control: rig.control.clone(),
            store: non_cond_store,
            sql_service: service.clone(),
            disk: rig.disk.clone(),
            node_id: NODE_A.to_string(),
            scheduler: Some(scheduler.clean_probe()),
            allowlist: SpaceAllowlist::new([rig.space.to_string()]),
            restore_metrics: default_restore_metrics(),
            encryption: None,
        },
        CutoverConfig::default(),
    );
    let err = non_cond_coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(
        matches!(err, CutoverError::StoreNotConditionalPut),
        "{err:?}"
    );

    // 3. Active node without artifact freeze capability refuses preflight.
    record_node_version(&rig.control, "node-old", "0.9.0", false)
        .await
        .unwrap();
    let coord = rig.coordinator(service.clone(), Some(&scheduler));
    let err = coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(
        matches!(err, CutoverError::ActiveNodesLackFreeze),
        "{err:?}"
    );

    // Mark node-old inactive (stale timestamp) so cluster freeze check passes.
    rig.control
        .execute_unprepared(
            "UPDATE sql_store_node_version SET last_seen_at = '2020-01-01T00:00:00Z' WHERE node_id = 'node-old'",
        )
        .await
        .unwrap();

    // 4. Size-cap preflight: repository with tighter max write cap rejects.
    let capped_repo = Arc::new(
        SeaOrmDatabaseArtifactRepository::new(rig.control.clone()).with_max_write_bytes(1024),
    );
    let capped_service = rig.service_with_repo(0, capped_repo);
    let capped_coord = rig.coordinator(capped_service, Some(&scheduler));
    let err = capped_coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(
        matches!(err, CutoverError::SizeCapExceeded { .. }),
        "{err:?}"
    );

    // 5. Cutovers paused kill switch refuses before preflight/mode touch.
    coord.set_cutovers_paused(true);
    let err = coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(matches!(err, CutoverError::CutoversPaused), "{err:?}");
    coord.set_cutovers_paused(false);

    // 6. Clean cutover succeeds after preflight conditions are green.
    let report = coord.cutover(&rig.space, DB).await.unwrap();
    assert_eq!(report.cutover_revision, rev);
    let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
    assert_eq!(mode.mode, StoreMode::StoreMaster);

    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn cutover_and_copy_back_round_trip_file_backed_and_in_memory_databases() {
    // Part A: File-backed database (memory_threshold = 0) with PG WAL delta.
    let rig = Rig::sqlite("roundtrip-file").await;
    let service = rig.service(0);
    let (_s_hold, db_ref) = rig.db_ref();
    let (scheduler, rev) = seed_shadow_db(&rig, &service, 3).await;
    let coord = rig.coordinator(service.clone(), Some(&scheduler));

    let report = coord.cutover(&rig.space, DB).await.unwrap();
    assert!(!report.materialized_from_pg);
    assert_eq!(report.cutover_revision, rev);
    assert!(SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
        &rig.control,
        "sql",
        &rig.space.to_string(),
        DB
    )
    .await
    .unwrap());

    // Writes succeed under store_master, bumping seq > SEED.
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('after-cutover')",
    )
    .await
    .unwrap();
    assert_eq!(
        query_i64(&service, &rig.space, "SELECT count(*) FROM items")
            .await
            .unwrap(),
        4
    );
    let (main_path, _) = service.local_paths(&rig.space, DB);
    let local_seq = validate_working_copy(&main_path).unwrap();
    assert!(local_seq > report.seed_seq);

    // Copy back to `Shadow` with monotonic PG revision > max(old_rev, local_seq).
    let cb = coord
        .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
        .await
        .unwrap();
    assert_eq!(cb.old_pg_revision, Some(rev));
    assert_eq!(cb.local_seq, local_seq);
    assert!(cb.new_pg_revision > rev.max(local_seq as i64));
    assert!(!SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
        &rig.control,
        "sql",
        &rig.space.to_string(),
        DB
    )
    .await
    .unwrap());
    let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
    assert_eq!(mode.mode, StoreMode::Shadow);
    assert_eq!(mode.owner_node, None);
    assert!(!main_path.exists());
    assert!(!seq_path(&main_path).exists());

    // Writes resume against Postgres in Shadow mode.
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('back-in-pg')",
    )
    .await
    .unwrap();
    assert_eq!(
        query_i64(&service, &rig.space, "SELECT count(*) FROM items")
            .await
            .unwrap(),
        5
    );
    let _ = scheduler.drain(Duration::from_secs(1)).await;

    // Part B: < 10 MiB in-memory database is materialized to file-backed working copy at cutover.
    let rig_mem = Rig::sqlite("roundtrip-mem").await;
    let service_mem = rig_mem.service(10 * 1024 * 1024);
    let (scheduler_mem, rev_mem) = seed_shadow_db(&rig_mem, &service_mem, 2).await;
    let (mem_main, _) = service_mem.local_paths(&rig_mem.space, DB);
    assert!(
        !mem_main.exists(),
        "in-memory DB has no cache file prior to cutover"
    );

    let coord_mem = rig_mem.coordinator(service_mem.clone(), Some(&scheduler_mem));
    let report_mem = coord_mem.cutover(&rig_mem.space, DB).await.unwrap();
    assert!(report_mem.materialized_from_pg);
    assert_eq!(report_mem.cutover_revision, rev_mem);
    assert!(mem_main.is_file());
    assert!(seq_path(&mem_main).is_file());
    exec_sql(
        &service_mem,
        &rig_mem.space,
        "INSERT INTO items (v) VALUES ('mem-cutover-write')",
    )
    .await
    .unwrap();
    assert_eq!(
        query_i64(&service_mem, &rig_mem.space, "SELECT count(*) FROM items")
            .await
            .unwrap(),
        3
    );

    // Copy back to `PgMaster` clears owner and switches cleanly.
    let cb_pg = coord_mem
        .copy_back(&rig_mem.space, DB, CopyBackTarget::PgMaster)
        .await
        .unwrap();
    assert!(cb_pg.new_pg_revision > report_mem.cutover_revision);
    let (_s_hold2, mem_ref) = rig_mem.db_ref();
    let mode_pg = read_mode(&rig_mem.control, &mem_ref)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mode_pg.mode, StoreMode::PgMaster);
    assert_eq!(mode_pg.owner_node, None);
    let _ = scheduler_mem.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn cutover_fences_writes_during_cutting_over_while_reads_continue_and_rejects_local_hash_mismatch(
) {
    let rig = Rig::sqlite("fence-and-mismatch").await;
    let service = rig.service(0);
    let (_s_hold, db_ref) = rig.db_ref();
    let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
    let coord = rig.coordinator(service.clone(), Some(&scheduler));

    // Verify reads proceed and writes fail with Unavailable during `cutting_over`.
    coord.arm_crash(Some(CrashPoint::AfterStep2CuttingOver));
    let crashed = coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(matches!(crashed, CutoverError::SimulatedCrash(_)));
    let write_err = exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('blocked')",
    )
    .await
    .unwrap_err();
    assert!(matches!(write_err, SqlError::Unavailable), "{write_err:?}");
    let read_ok = query_i64(&service, &rig.space, "SELECT count(*) FROM items")
        .await
        .unwrap();
    assert_eq!(read_ok, 2);

    // Boot recovery rolls back cleanly to shadow.
    let boot = coord.recover_on_boot().await.unwrap();
    assert_eq!(boot.aborted_cutting_over, 1);

    // Wait for scheduler clean, corrupt local cache file after closing actor,
    // and ensure Step 4 hash verification aborts cleanly back to `shadow`.
    let meta = rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .unwrap();
    rig.wait_for_clean(&scheduler, meta.revision).await;
    assert_eq!(
        query_i64(&service, &rig.space, "SELECT count(*) FROM items")
            .await
            .unwrap(),
        2
    );
    service.stop_actor(&rig.space, DB).await;
    let (main_path, _) = service.local_paths(&rig.space, DB);
    let mut bytes = std::fs::read(&main_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&main_path, bytes).unwrap();

    let err = coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(
        matches!(err, CutoverError::LocalVerificationFailed(_)),
        "{err:?}"
    );
    let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
    assert_eq!(mode.mode, StoreMode::Shadow);
    assert!(!SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
        &rig.control,
        "sql",
        &rig.space.to_string(),
        DB
    )
    .await
    .unwrap());
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn cutover_crash_matrix_all_points_recover_cleanly_on_boot() {
    let (_s_hold_dummy, _) = (String::new(), ());

    // 1, 2, 3: Crashes at step 2, step 3/4, and before step 5 commits all
    // recover cleanly back to `shadow` with Postgres unfrozen and writable.
    for (idx, point) in [
        CrashPoint::AfterStep2CuttingOver,
        CrashPoint::AfterStep3Publish,
        CrashPoint::AfterStep4Verify,
        CrashPoint::BeforeStep5Commit,
    ]
    .into_iter()
    .enumerate()
    {
        let rig = Rig::sqlite(&format!("crash-matrix-{idx}")).await;
        let service = rig.service(10 * 1024 * 1024);
        let (_s_hold, db_ref) = rig.db_ref();
        let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.arm_crash(Some(point));
        let err = coord.cutover(&rig.space, DB).await.unwrap_err();
        assert!(matches!(err, CutoverError::SimulatedCrash(_)), "{err:?}");

        let mode_mid = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
        assert_eq!(mode_mid.mode, StoreMode::CuttingOver);
        assert!(!SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
            &rig.control,
            "sql",
            &rig.space.to_string(),
            DB
        )
        .await
        .unwrap());

        // Simulate restart with fresh service & coordinator.
        let fresh_gate = Arc::new(LeasedModeGate::new(rig.control.clone(), NODE_A));
        let fresh_service = SqlService::new(
            rig.base.to_string_lossy().into_owned(),
            10 * 1024 * 1024,
            rig.repo.clone(),
        )
        .with_shadow(rig.board.clone())
        .with_store_master_gate(fresh_gate);
        let fresh_coord = CutoverCoordinator::new(
            CutoverDeps {
                control: rig.control.clone(),
                store: rig.store.clone(),
                sql_service: fresh_service.clone(),
                disk: rig.disk.clone(),
                node_id: NODE_A.to_string(),
                scheduler: None,
                allowlist: SpaceAllowlist::new([rig.space.to_string()]),
                restore_metrics: default_restore_metrics(),
                encryption: None,
            },
            CutoverConfig::default(),
        );
        let boot = fresh_coord.recover_on_boot().await.unwrap();
        assert_eq!(boot.aborted_cutting_over, 1);

        let mode_after = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
        assert_eq!(mode_after.mode, StoreMode::Shadow);
        exec_sql(
            &fresh_service,
            &rig.space,
            "INSERT INTO items (v) VALUES ('recovered')",
        )
        .await
        .unwrap();
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }

    // 4a: Crash after step 5 commits, before step 6, with intact matching file -> opens gate.
    {
        let rig = Rig::sqlite("crash-step5-open").await;
        let service = rig.service(0);
        let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.arm_crash(Some(CrashPoint::AfterStep5BeforeStep6));
        let err = coord.cutover(&rig.space, DB).await.unwrap_err();
        assert!(matches!(err, CutoverError::SimulatedCrash(_)));

        let fresh_gate = Arc::new(LeasedModeGate::new(rig.control.clone(), NODE_A));
        let fresh_service =
            SqlService::new(rig.base.to_string_lossy().into_owned(), 0, rig.repo.clone())
                .with_shadow(rig.board.clone())
                .with_store_master_gate(fresh_gate);
        let fresh_coord = rig.coordinator(fresh_service.clone(), None);
        let boot = fresh_coord.recover_on_boot().await.unwrap();
        assert_eq!(boot.reopened_store_master, 1);
        assert_eq!(boot.fenced_store_master, 0);

        exec_sql(
            &fresh_service,
            &rig.space,
            "INSERT INTO items (v) VALUES ('post-boot-open')",
        )
        .await
        .unwrap();
        assert_eq!(
            query_i64(&fresh_service, &rig.space, "SELECT count(*) FROM items")
                .await
                .unwrap(),
            3
        );
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }

    // 4b: Crash after step 5 commits, before step 6, with missing local file -> fences.
    {
        let rig = Rig::sqlite("crash-step5-missing").await;
        let service = rig.service(0);
        let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.arm_crash(Some(CrashPoint::AfterStep5BeforeStep6));
        let _ = coord.cutover(&rig.space, DB).await.unwrap_err();

        let (main_path, _) = service.local_paths(&rig.space, DB);
        std::fs::remove_file(&main_path).unwrap();

        let fresh_gate = Arc::new(LeasedModeGate::new(rig.control.clone(), NODE_A));
        let fresh_service =
            SqlService::new(rig.base.to_string_lossy().into_owned(), 0, rig.repo.clone())
                .with_shadow(rig.board.clone())
                .with_store_master_gate(fresh_gate);
        let fresh_coord = rig.coordinator(fresh_service.clone(), None);
        let boot = fresh_coord.recover_on_boot().await.unwrap();
        assert_eq!(boot.fenced_store_master, 1);
        let err = query_i64(&fresh_service, &rig.space, "SELECT count(*) FROM items")
            .await
            .unwrap_err();
        assert!(matches!(err, SqlError::Unavailable), "{err:?}");
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }

    // 4c: Crash after step 5 commits, before step 6, with mismatched local file -> fences.
    {
        let rig = Rig::sqlite("crash-step5-mismatch").await;
        let service = rig.service(0);
        let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.arm_crash(Some(CrashPoint::AfterStep5BeforeStep6));
        let _ = coord.cutover(&rig.space, DB).await.unwrap_err();

        let (main_path, _) = service.local_paths(&rig.space, DB);
        let mut bytes = std::fs::read(&main_path).unwrap();
        bytes[100] ^= 0xff;
        std::fs::write(&main_path, bytes).unwrap();

        let fresh_gate = Arc::new(LeasedModeGate::new(rig.control.clone(), NODE_A));
        let fresh_service =
            SqlService::new(rig.base.to_string_lossy().into_owned(), 0, rig.repo.clone())
                .with_shadow(rig.board.clone())
                .with_store_master_gate(fresh_gate);
        let fresh_coord = rig.coordinator(fresh_service.clone(), None);
        let boot = fresh_coord.recover_on_boot().await.unwrap();
        assert_eq!(boot.fenced_store_master, 1);
        let err = exec_sql(
            &fresh_service,
            &rig.space,
            "INSERT INTO items (v) VALUES ('nope')",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SqlError::Unavailable), "{err:?}");
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }

    // 4d & 4e: `< 10 MiB` in-memory database materialized to disk matches WAL-mode
    // hash on both `AfterStep5BeforeStep6` crash recovery AND clean reboot with
    // zero post-cutover writes.
    for crash_after_step5 in [true, false] {
        let label = if crash_after_step5 {
            "crash-step5-inmem"
        } else {
            "reboot-clean-inmem"
        };
        let rig = Rig::sqlite(label).await;
        let service = rig.service(10 * 1024 * 1024);
        let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        if crash_after_step5 {
            coord.arm_crash(Some(CrashPoint::AfterStep5BeforeStep6));
            let err = coord.cutover(&rig.space, DB).await.unwrap_err();
            assert!(matches!(err, CutoverError::SimulatedCrash(_)));
        } else {
            let report = coord.cutover(&rig.space, DB).await.unwrap();
            assert!(report.materialized_from_pg);
        }

        let fresh_gate = Arc::new(LeasedModeGate::new(rig.control.clone(), NODE_A));
        let fresh_service =
            SqlService::new(rig.base.to_string_lossy().into_owned(), 0, rig.repo.clone())
                .with_shadow(rig.board.clone())
                .with_store_master_gate(fresh_gate);
        let fresh_coord = rig.coordinator(fresh_service.clone(), None);
        let boot = fresh_coord.recover_on_boot().await.unwrap();
        assert_eq!(boot.reopened_store_master, 1, "{label}");
        assert_eq!(boot.fenced_store_master, 0, "{label}");

        exec_sql(
            &fresh_service,
            &rig.space,
            "INSERT INTO items (v) VALUES ('inmem-boot-ok')",
        )
        .await
        .unwrap();
        assert_eq!(
            query_i64(&fresh_service, &rig.space, "SELECT count(*) FROM items")
                .await
                .unwrap(),
            3
        );
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn seed_test_1_first_write_after_cutover_strictly_exceeds_max_pg_rev_and_manifest_last_seq() {
    let rig = Rig::sqlite("seed-test-1").await;
    let service = rig.service(0);
    let (scheduler, rev) = seed_shadow_db(&rig, &service, 2).await;
    assert!(rev < 12);
    let coord = rig.coordinator(service.clone(), Some(&scheduler));

    // Advance manifest_last_seq ahead of Postgres revision `rev` under the
    // lineage lock just before step 5 commits (`manifest_last_seq = 12 > rev`).
    let ctrl = rig.control.clone();
    coord.set_before_step5_hook(Some(Arc::new(move |db| {
        let ctrl = ctrl.clone();
        let space = db.space.to_owned();
        let db_id = db.db_id.to_owned();
        Box::pin(async move {
            use sea_orm::{sea_query::Expr, ColumnTrait, QueryFilter};
            manifest_row::Entity::update_many()
                .col_expr(manifest_row::Column::LastSeq, Expr::value(12_i64))
                .filter(manifest_row::Column::Space.eq(&space))
                .filter(manifest_row::Column::DbId.eq(&db_id))
                .exec(&ctrl)
                .await
                .unwrap();
        })
    })));

    let report = coord.cutover(&rig.space, DB).await.unwrap();
    assert_eq!(report.anchor_seq, 12);
    assert_eq!(report.seed_seq, 13, "SEED = max({rev}, 12) + 1 = 13");

    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('seed-write')",
    )
    .await
    .unwrap();
    let (main_path, _) = service.local_paths(&rig.space, DB);
    let first_write_seq = validate_working_copy(&main_path).unwrap();
    assert!(
        first_write_seq > report.seed_seq && first_write_seq > 12 && first_write_seq > rev as u64,
        "first write seq {first_write_seq} must strictly exceed SEED={} and manifest_last_seq=12",
        report.seed_seq
    );
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn seed_test_2_stale_seq_file_below_seed_is_refused_fail_closed() {
    let rig = Rig::sqlite("seed-test-2").await;
    let service = rig.service(0);
    let (_s_hold, db_ref) = rig.db_ref();
    let (scheduler, rev) = seed_shadow_db(&rig, &service, 3).await;
    assert!(rev >= 3);
    let coord = rig.coordinator(service.clone(), Some(&scheduler));

    // Plant a stale `.seq` file on disk (`< SEED = rev + 1`) right before step 5.
    let (main_path, _) = service.local_paths(&rig.space, DB);
    let stale_seq_file = seq_path(&main_path);
    coord.set_before_step5_hook(Some(Arc::new(move |_| {
        let main_path = main_path.clone();
        Box::pin(async move {
            crate::sql::store::local::init_working_copy(&main_path, 1).unwrap();
        })
    })));

    let err = coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(
        matches!(
            err,
            CutoverError::StaleSeed {
                existing: 1,
                required
            } if required == rev as u64 + 1
        ),
        "{err:?}"
    );
    // Must fail closed without flipping mode, freezing PG, or overwriting stale seq.
    let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
    assert_eq!(mode.mode, StoreMode::Shadow);
    assert!(!SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
        &rig.control,
        "sql",
        &rig.space.to_string(),
        DB
    )
    .await
    .unwrap());
    assert_eq!(
        validate_working_copy(&service.local_paths(&rig.space, DB).0).unwrap(),
        1
    );
    let _ = stale_seq_file;
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn copy_back_size_gate_refusal_chunked_override_and_crash_recovery() {
    // 1. Copy-back past 64 MiB non-chunked pilot cap refuses and aborts cleanly to store_master.
    {
        let rig = Rig::sqlite("cb-over-64mib").await;
        let chunked_cap = Arc::new(std::sync::atomic::AtomicU64::new(96 * 1024 * 1024));
        let repo = Arc::new(MockChunkedRepo {
            control: rig.control.clone(),
            inner: rig.repo.clone(),
            chunked_cap: Arc::clone(&chunked_cap),
        });
        let service = rig
            .service_with_repo(0, repo)
            .with_store_backlog_bounds(Duration::from_secs(600), 128 * 1024 * 1024);
        let (_s_hold, db_ref) = rig.db_ref();
        let (scheduler, _) = seed_shadow_db(&rig, &service, 1).await;
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.cutover(&rig.space, DB).await.unwrap();

        // Grow above PILOT_CAP_BYTES (64 MiB) while chunked capacity allows it,
        // then turn chunking off before copy-back to test the 64 MiB pilot gate.
        for _ in 0..3 {
            exec_sql(
                &service,
                &rig.space,
                "INSERT INTO items (v) VALUES (zeroblob(24117248))",
            )
            .await
            .unwrap();
        }
        chunked_cap.store(0, AtomicOrdering::Release);
        let err = coord
            .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
            .await
            .unwrap_err();
        assert!(
            matches!(err, CutoverError::SizeCapExceeded { size, cap } if size > PILOT_CAP_BYTES && cap == PILOT_CAP_BYTES),
            "{err:?}"
        );
        // Mode rolled back to StoreMaster cleanly and working copy still serves.
        let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
        assert_eq!(mode.mode, StoreMode::StoreMaster);
        assert_eq!(
            query_i64(&service, &rig.space, "SELECT count(*) FROM items")
                .await
                .unwrap(),
            4
        );
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }

    // 2. Chunked artifact repo with explicit capacity admits > 64 MiB copy-back and refuses above its cap.
    {
        let rig = Rig::sqlite("cb-chunked-cap").await;
        let chunked_cap = Arc::new(std::sync::atomic::AtomicU64::new(96 * 1024 * 1024));
        let chunked_repo = Arc::new(MockChunkedRepo {
            control: rig.control.clone(),
            inner: rig.repo.clone(),
            chunked_cap: Arc::clone(&chunked_cap),
        });
        let service = rig
            .service_with_repo(0, chunked_repo)
            .with_store_backlog_bounds(Duration::from_secs(600), 128 * 1024 * 1024);
        rig.set_shadow_mode().await;
        exec_sql(&service, &rig.space, "CREATE TABLE items (v BLOB)")
            .await
            .unwrap();
        let meta = rig
            .repo
            .load_meta("sql", &rig.space.to_string(), DB)
            .await
            .unwrap()
            .unwrap();
        let scheduler = rig.spawn_scheduler(&service).await;
        rig.wait_for_clean(&scheduler, meta.revision).await;

        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.cutover(&rig.space, DB).await.unwrap();
        for _ in 0..3 {
            exec_sql(
                &service,
                &rig.space,
                "INSERT INTO items (v) VALUES (zeroblob(24117248))",
            )
            .await
            .unwrap();
        }
        chunked_cap.store(68 * 1024 * 1024, AtomicOrdering::Release);
        let over_err = coord
            .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
            .await
            .unwrap_err();
        assert!(
            matches!(over_err, CutoverError::SizeCapExceeded { cap, .. } if cap == 68 * 1024 * 1024),
            "{over_err:?}"
        );
        chunked_cap.store(96 * 1024 * 1024, AtomicOrdering::Release);
        let cb = coord
            .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
            .await
            .unwrap();
        assert!(cb.bytes > PILOT_CAP_BYTES);
        assert!(!SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
            &rig.control,
            "sql",
            &rig.space.to_string(),
            DB
        )
        .await
        .unwrap());
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }

    // 3. Copy-back crash before commit recovers cleanly to `store_master` on boot.
    {
        let rig = Rig::sqlite("cb-crash-recover").await;
        let service = rig.service(0);
        let (_s_hold, db_ref) = rig.db_ref();
        let (scheduler, rev) = seed_shadow_db(&rig, &service, 2).await;
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.cutover(&rig.space, DB).await.unwrap();
        exec_sql(
            &service,
            &rig.space,
            "INSERT INTO items (v) VALUES ('keep-local')",
        )
        .await
        .unwrap();

        coord.arm_crash(Some(CrashPoint::BeforeCopyBackCommit));
        let err = coord
            .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
            .await
            .unwrap_err();
        assert!(matches!(err, CutoverError::SimulatedCrash(_)));
        let mode_mid = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
        assert_eq!(mode_mid.mode, StoreMode::CopyingBack);
        assert!(SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
            &rig.control,
            "sql",
            &rig.space.to_string(),
            DB
        )
        .await
        .unwrap());

        let boot = coord.recover_on_boot().await.unwrap();
        assert_eq!(boot.aborted_copying_back, 1);
        let mode_after = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
        assert_eq!(mode_after.mode, StoreMode::StoreMaster);
        let meta = rig
            .repo
            .load_meta("sql", &rig.space.to_string(), DB)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.revision, rev);
        assert_eq!(
            query_i64(&service, &rig.space, "SELECT count(*) FROM items")
                .await
                .unwrap(),
            3
        );
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn single_flight_and_kill_switch_store_outage_deadline_refuse_writes_with_503() {
    let rig = Rig::sqlite("kill-switches").await;
    let service = rig
        .service(0)
        .with_store_backlog_bounds(Duration::from_secs(60), 2 * WINDOW_BYTES)
        .with_store_outage_deadline(Duration::from_millis(25));
    let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
    let coord = rig.coordinator(service.clone(), Some(&scheduler));
    coord.cutover(&rig.space, DB).await.unwrap();

    // Kill switch (b) manual write pause -> 503 Busy(StoreBacklog) while reads work.
    coord.set_store_master_writes_paused(true);
    let err = exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('paused')",
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, SqlError::Busy(SqlBusyStage::StoreBacklog)),
        "{err:?}"
    );
    assert_eq!(
        query_i64(&service, &rig.space, "SELECT count(*) FROM items")
            .await
            .unwrap(),
        2
    );
    coord.set_store_master_writes_paused(false);

    // Kill switch (b) store outage deadline -> 503 Busy(StoreBacklog) until cleared.
    service
        .local_files()
        .record_store_outage(Instant::now() - Duration::from_secs(5));
    let err = exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('outage')",
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, SqlError::Busy(SqlBusyStage::StoreBacklog)),
        "{err:?}"
    );
    service.local_files().clear_store_outage();
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('recovered')",
    )
    .await
    .unwrap();

    // Single-flight: concurrent cutover/copy-back on the same DB returns AlreadyInFlight.
    let (_s_hold, _) = rig.db_ref();
    let _held = coord
        .acquire_flight((rig.space.to_string(), DB.to_string()))
        .unwrap();
    let err = coord
        .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
        .await
        .unwrap_err();
    assert!(matches!(err, CutoverError::AlreadyInFlight), "{err:?}");
    drop(_held);

    // Kill switch (c): copy_back recovers DB back to Postgres.
    let cb = coord
        .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
        .await
        .unwrap();
    assert!(cb.new_pg_revision > cb.local_seq as i64);
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn postgres_cutover_freeze_seed_and_chunked_copy_back() {
    let Some(rig) = Rig::postgres("pg_cutover_seed_cb").await else {
        return;
    };
    let chunked_repo = Arc::new((*rig.repo).clone().with_chunk_limits(Some(ChunkLimits {
        artifact_bytes: 128 * 1024 * 1024,
        account_bytes: 512 * 1024 * 1024,
    })));
    let service = rig.service_with_repo(0, chunked_repo);
    let (scheduler, rev) = seed_shadow_db(&rig, &service, 3).await;
    let coord = rig.coordinator(service.clone(), Some(&scheduler));

    let report = coord.cutover(&rig.space, DB).await.unwrap();
    assert_eq!(report.cutover_revision, rev);
    assert!(SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
        &rig.control,
        "sql",
        &rig.space.to_string(),
        DB
    )
    .await
    .unwrap());

    // Postgres freeze trigger blocks direct save while frozen.
    let frozen_save = service
        .artifact_repository()
        .save(
            "sql",
            &rig.space.to_string(),
            DB,
            bytes::Bytes::from_static(b"blocked"),
            ArtifactExpectation::Any,
        )
        .await;
    assert!(frozen_save.is_err());

    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('pg-store-master')",
    )
    .await
    .unwrap();
    let cb = coord
        .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
        .await
        .unwrap();
    assert!(cb.new_pg_revision > cb.local_seq as i64);
    assert!(!SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
        &rig.control,
        "sql",
        &rig.space.to_string(),
        DB
    )
    .await
    .unwrap());

    // Writes resume cleanly on Postgres after chunked atomic unfreeze + copy-back.
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('pg-resumed')",
    )
    .await
    .unwrap();
    assert_eq!(
        query_i64(&service, &rig.space, "SELECT count(*) FROM items")
            .await
            .unwrap(),
        5
    );
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn live_scheduler_uploads_post_cutover_store_master_writes_without_self_fencing() {
    let rig = Rig::sqlite("mf1-live-scheduler").await;
    let service = rig.service(0);
    let (scheduler, _rev) = seed_shadow_db(&rig, &service, 2).await;
    let coord = rig.coordinator(service.clone(), Some(&scheduler));

    // Step 1 cached the shadow epoch (0) inside Scheduler's DbMachine before
    // commit_cutover_step5 advanced manifest + mode to epoch 1.
    let report = coord.cutover(&rig.space, DB).await.unwrap();
    assert!(report.epoch >= 1);

    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('first-post-cutover-upload')",
    )
    .await
    .unwrap();
    let (main_path, _) = service.local_paths(&rig.space, DB);
    let post_write_seq = validate_working_copy(&main_path).unwrap();
    rig.wait_for_clean(&scheduler, post_write_seq as i64).await;

    // Database must NOT self-fence: subsequent writes and reads still succeed.
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('second-after-async-upload')",
    )
    .await
    .unwrap();
    assert_eq!(
        query_i64(&service, &rig.space, "SELECT count(*) FROM items")
            .await
            .unwrap(),
        4
    );
    let post_second_seq = validate_working_copy(&main_path).unwrap();
    rig.wait_for_clean(&scheduler, post_second_seq as i64).await;
    // SQLite holds its locks after the cutover and the uploads.
    #[cfg(target_os = "linux")]
    assert!(crate::test_support::process_locks(&main_path));
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn copy_back_to_shadow_allows_subsequent_shadow_uploads_and_second_cutover() {
    let rig = Rig::sqlite("mf2-shadow-second-cutover").await;
    let service = rig.service(0);
    let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
    let coord = rig.coordinator(service.clone(), Some(&scheduler));

    let first = coord.cutover(&rig.space, DB).await.unwrap();
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('first-sm-write')",
    )
    .await
    .unwrap();
    let cb = coord
        .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
        .await
        .unwrap();
    assert_eq!(cb.target, CopyBackTarget::Shadow);

    // Back in Shadow at epoch >= 1: write to Postgres, let Scheduler upload to
    // clean, and run a second cutover cleanly.
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('pg-shadow-write')",
    )
    .await
    .unwrap();
    let meta = rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .unwrap();
    assert!(meta.revision > cb.new_pg_revision);
    rig.wait_for_clean(&scheduler, meta.revision).await;

    let second = coord.cutover(&rig.space, DB).await.unwrap();
    assert!(second.epoch > first.epoch);
    assert_eq!(second.cutover_revision, meta.revision);
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('second-sm-write')",
    )
    .await
    .unwrap();
    assert_eq!(
        query_i64(&service, &rig.space, "SELECT count(*) FROM items")
            .await
            .unwrap(),
        5
    );
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn postgres_checkpoint_parts_v1_cutover_and_copy_back_without_chunk_limits() {
    use crate::database_artifacts::chunks::CHUNK_BYTES;
    use std::io::Write;

    let Some(rig) = Rig::postgres("pg_ckpt_parts_cb").await else {
        return;
    };
    let seeded_repo = Arc::new((*rig.repo).clone().with_chunk_limits(Some(ChunkLimits {
        artifact_bytes: 128 * 1024 * 1024,
        account_bytes: 512 * 1024 * 1024,
    })));
    seeded_repo.configure_chunked_storage().await.unwrap();

    // Seed a genuine `checkpoint-parts-v1` SQLite artifact (`>= CHUNK_BYTES`).
    let temp_dir = tempfile::tempdir().unwrap();
    let seed_db = temp_dir.path().join("seed.db");
    {
        let conn = rusqlite::Connection::open(&seed_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, v BLOB NOT NULL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO items (v) VALUES (?1)",
            [vec![7u8; CHUNK_BYTES]],
        )
        .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_db).unwrap();
    let mut snap = tempfile::NamedTempFile::new().unwrap();
    snap.write_all(&seed_bytes).unwrap();
    let meta = seeded_repo
        .save_snapshot(
            "sql",
            &rig.space.to_string(),
            DB,
            snap,
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
    assert_eq!(meta.storage_mode, "checkpoint-parts-v1");

    let service_seeded = rig.service_with_repo(0, seeded_repo.clone());
    rig.set_shadow_mode().await;
    let scheduler = rig.spawn_scheduler(&service_seeded).await;
    rig.wait_for_clean(&scheduler, meta.revision).await;

    let coord_seeded = rig.coordinator(service_seeded, Some(&scheduler));
    coord_seeded.cutover(&rig.space, DB).await.unwrap();

    // Now build a fresh node repository WITHOUT `chunk_limits` configured; `copy_back_inner`
    // must still call `load_meta` before `prepare_copy_back` and preserve `checkpoint-parts-v1`
    // without triggering TC2917_LAYOUT.
    let unconfigured_repo = Arc::new(SeaOrmDatabaseArtifactRepository::new(rig.control.clone()));
    let service_unconfigured = rig.service_with_repo(0, unconfigured_repo.clone());
    exec_sql(
        &service_unconfigured,
        &rig.space,
        "INSERT INTO items (v) VALUES (X'deadbeef')",
    )
    .await
    .unwrap();
    let coord_unconfigured = rig.coordinator(service_unconfigured.clone(), Some(&scheduler));
    let cb = coord_unconfigured
        .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
        .await
        .unwrap();
    let meta_after = unconfigured_repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(meta_after.storage_mode, "checkpoint-parts-v1");
    assert_eq!(meta_after.revision, cb.new_pg_revision);
    assert_eq!(
        query_i64(
            &service_unconfigured,
            &rig.space,
            "SELECT count(*) FROM items"
        )
        .await
        .unwrap(),
        2
    );
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn copy_back_ignores_uncommitted_wal_tail_and_preflight_enforces_allowlist_and_empty_delta_and_abort_cleanup(
) {
    use std::io::Write;

    // 1. Copy-back slices `-wal` at `committed_wal_bytes` so dead rolled-back spill
    //    bytes past the last valid frame never fail `materialise`.
    {
        let rig = Rig::sqlite("cb-wal-spill-tail").await;
        let service = rig.service(0);
        let (scheduler, _) = seed_shadow_db(&rig, &service, 2).await;
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.cutover(&rig.space, DB).await.unwrap();
        exec_sql(
            &service,
            &rig.space,
            "INSERT INTO items (v) VALUES ('committed-before-spill')",
        )
        .await
        .unwrap();
        service.stop_actor(&rig.space, DB).await;
        let (_, wal_path) = service.local_paths(&rig.space, DB);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .unwrap();
        f.write_all(&[0x5au8; 4120 * 2]).unwrap();
        f.flush().unwrap();

        let cb = coord
            .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
            .await
            .unwrap();
        assert_eq!(cb.target, CopyBackTarget::Shadow);
        assert_eq!(
            query_i64(&service, &rig.space, "SELECT count(*) FROM items")
                .await
                .unwrap(),
            3
        );
        let _ = scheduler.drain(Duration::from_secs(1)).await;
    }

    // 2. Allowlist refusal + empty-delta manifest gap + Step 4 abort sibling cleanup.
    {
        let rig = Rig::sqlite("allowlist-empty-delta-cleanup").await;
        let service = rig.service(0);
        let (scheduler, rev) = seed_shadow_db(&rig, &service, 2).await;

        let empty_coord = rig.coordinator_with_allowlist(
            service.clone(),
            Some(&scheduler),
            SpaceAllowlist::default(),
        );
        let denied = empty_coord.cutover(&rig.space, DB).await.unwrap_err();
        assert!(
            matches!(denied, CutoverError::SpaceNotAllowlisted),
            "{denied:?}"
        );

        // Plant an orphan `-wal` file next to missing `main.db` before Step 4 so verification fails,
        // abort cleans up SQLite siblings, and retrying with clean directory succeeds.
        service.stop_actor(&rig.space, DB).await;
        let (main_path, wal_path) = service.local_paths(&rig.space, DB);
        let main_bytes = std::fs::read(&main_path).unwrap();
        std::fs::remove_file(&main_path).unwrap();
        std::fs::write(&wal_path, b"stale-wal").unwrap();
        let coord = rig.coordinator(service.clone(), Some(&scheduler));
        let step4_err = coord.cutover(&rig.space, DB).await.unwrap_err();
        assert!(
            matches!(step4_err, CutoverError::LocalVerificationFailed(_)),
            "{step4_err:?}"
        );
        assert!(
            !wal_path.exists(),
            "abort must remove leftover -wal sibling"
        );

        // Drain the background scheduler before mutating PG out-of-band so it
        // does not race the direct `ensure_store_covers_pg_revision` assertion.
        let _ = scheduler.drain(Duration::from_secs(1)).await;

        // Advance Postgres artifact revision with identical checkpoint CID and no delta
        // (`!head.has_delta` while manifest `last_seq < pg_rev`) and confirm
        // `ensure_store_covers_pg_revision` publishes a fresh snapshot rather
        // than building an empty PublishChain.
        let prev_meta = service
            .artifact_repository()
            .load_meta("sql", &rig.space.to_string(), DB)
            .await
            .unwrap()
            .unwrap();
        let saved = service
            .artifact_repository()
            .save(
                "sql",
                &rig.space.to_string(),
                DB,
                bytes::Bytes::from(main_bytes),
                ArtifactExpectation::Derived {
                    revision: rev,
                    checkpoint_content_hash: prev_meta.checkpoint_content_hash,
                },
            )
            .await
            .unwrap();
        assert!(saved.revision > rev);
        let saved_meta = service
            .artifact_repository()
            .load_meta("sql", &rig.space.to_string(), DB)
            .await
            .unwrap()
            .unwrap();
        let (_, db_ref) = rig.db_ref();
        let no_sched_coord = rig.coordinator(service.clone(), None);
        no_sched_coord
            .ensure_store_covers_pg_revision(&db_ref, &saved_meta)
            .await
            .unwrap();
        let scheduler2 = rig.spawn_scheduler(&service).await;
        rig.wait_for_clean(&scheduler2, saved.revision).await;

        let coord2 = rig.coordinator(service.clone(), Some(&scheduler2));
        let ok = coord2.cutover(&rig.space, DB).await.unwrap();
        assert_eq!(ok.cutover_revision, saved.revision);
        let _ = scheduler2.drain(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn p45_encrypted_cutover_and_recover_from_store_round_trip() {
    let rig = Rig::sqlite("p45-encrypted-cutover").await;
    rig.set_shadow_mode().await;
    let provider = Arc::new(crate::at_rest::FixedKeyProvider::new([0x66; 32]));
    let service = rig.service(0);
    let pg = PgArtifactSource::new(rig.repo.clone());
    let local = LocalFileSource::new(service.clone(), rig.gate.clone());
    let source = Arc::new(RoutedSource::new(pg, local));
    let scheduler = spawn_with_mode_gate(
        crate::sql::store::shadow::scheduler::ShadowDeps {
            control: rig.control.clone(),
            manifest: Arc::new(DbSqlManifest::new(rig.control.clone())),
            store: rig.store.clone(),
            source,
            disk: rig.disk.clone(),
            board: rig.board.clone(),
            metrics: Arc::new(NoopMetrics),
            encryption: Some(provider.clone()),
        },
        SchedulerConfig {
            policy: Policy {
                interval: Duration::ZERO,
                backoff_base: Duration::from_millis(10),
                backoff_max: Duration::from_millis(50),
            },
            tick: Duration::from_millis(5),
            scan_every: Duration::from_millis(20),
            ..Default::default()
        },
        rig.gate.clone(),
    );

    exec_sql(&service, &rig.space, "CREATE TABLE items (v TEXT NOT NULL)")
        .await
        .unwrap();
    exec_sql(&service, &rig.space, "INSERT INTO items (v) VALUES ('one')")
        .await
        .unwrap();
    exec_sql(&service, &rig.space, "INSERT INTO items (v) VALUES ('two')")
        .await
        .unwrap();
    let rev = rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .unwrap()
        .revision;
    rig.wait_for_clean(&scheduler, rev).await;

    let coord = CutoverCoordinator::new(
        CutoverDeps {
            control: rig.control.clone(),
            store: rig.store.clone(),
            sql_service: service.clone(),
            disk: rig.disk.clone(),
            node_id: NODE_A.to_string(),
            scheduler: Some(scheduler.clean_probe()),
            allowlist: SpaceAllowlist::new([rig.space.to_string()]),
            restore_metrics: default_restore_metrics(),
            encryption: Some(provider.clone()),
        },
        CutoverConfig::default(),
    );
    let report = coord.cutover(&rig.space, DB).await.unwrap();
    assert!(report.seed_seq > rev as u64);

    let (main_path, _) = service.local_paths(&rig.space, DB);
    let (_, db_ref) = rig.db_ref();
    let objects = DbSqlManifest::new(rig.control.clone())
        .list_objects(&db_ref, Some(crate::sql::store::ObjectState::Published))
        .await
        .unwrap();
    assert!(!objects.is_empty());
    for rec in &objects {
        assert_eq!(rec.encoding, crate::at_rest::PayloadEncoding::Tce1);
        let raw = rig.store.bytes(rec.key.as_str()).unwrap();
        assert_eq!(&raw[0..4], b"TCE1");
        assert!(!raw
            .windows(b"SQLite format 3".len())
            .any(|w| w == b"SQLite format 3"));
    }

    // Remove local working copy and verify `recover_from_store` fails without key
    // and succeeds cleanly with the unlocked provider.
    let _ = scheduler.drain(Duration::from_secs(1)).await;
    service.stop_actor(&rig.space, DB).await;
    let _ = std::fs::remove_file(&main_path);
    let _ = std::fs::remove_file(crate::sql::store::local::seq_path(&main_path));
    let _ = std::fs::remove_file(format!("{}-wal", main_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", main_path.display()));

    let missing_key_ctx = crate::sql::service::StoreRecoveryContext {
        control: rig.control.clone(),
        store: rig.store.clone(),
        disk: rig.disk.clone(),
        node_id: NODE_A.to_owned(),
        lease_ttl: Duration::from_secs(30),
        lease_safety_margin: Duration::from_secs(5),
        hydration: None,
        encryption: None,
    };
    assert!(service
        .recover_from_store(&rig.space, DB, &missing_key_ctx)
        .await
        .is_err());

    let ok_ctx = crate::sql::service::StoreRecoveryContext {
        encryption: Some(provider),
        ..missing_key_ctx
    };
    let recovered = service
        .recover_from_store(&rig.space, DB, &ok_ctx)
        .await
        .unwrap();
    assert!(recovered.seed_seq >= report.seed_seq);
    exec_sql(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('three')",
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn cutover_preflight_checks_plaintext_size_not_ciphertext_overhead() {
    let rig = Rig::sqlite("p45-preflight-plain-cap").await;
    rig.set_shadow_mode().await;
    let provider = Arc::new(crate::at_rest::FixedKeyProvider::new([0x77; 32]));
    let seed_service = rig.service(0);
    exec_sql(
        &seed_service,
        &rig.space,
        "CREATE TABLE items (v TEXT NOT NULL)",
    )
    .await
    .unwrap();
    exec_sql(
        &seed_service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('hello')",
    )
    .await
    .unwrap();
    let meta = rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .unwrap();
    let exact_plain_cap = u64::try_from(meta.size_bytes.max(meta.checkpoint_size_bytes)).unwrap();
    seed_service.stop_actor(&rig.space, DB).await;

    // Limit max write bytes to exact plaintext size, while encrypted frontier carries TCE1 overhead.
    let capped_repo = Arc::new(
        SeaOrmDatabaseArtifactRepository::new(rig.control.clone())
            .with_max_write_bytes(exact_plain_cap),
    );
    let service = rig.service_with_repo(0, capped_repo);
    let pg = PgArtifactSource::new(rig.repo.clone());
    let local = LocalFileSource::new(service.clone(), rig.gate.clone());
    let source = Arc::new(RoutedSource::new(pg, local));
    let scheduler = spawn_with_mode_gate(
        crate::sql::store::shadow::scheduler::ShadowDeps {
            control: rig.control.clone(),
            manifest: Arc::new(DbSqlManifest::new(rig.control.clone())),
            store: rig.store.clone(),
            source,
            disk: rig.disk.clone(),
            board: rig.board.clone(),
            metrics: Arc::new(NoopMetrics),
            encryption: Some(provider.clone()),
        },
        SchedulerConfig {
            policy: Policy {
                interval: Duration::ZERO,
                backoff_base: Duration::from_millis(10),
                backoff_max: Duration::from_millis(50),
            },
            tick: Duration::from_millis(5),
            scan_every: Duration::from_millis(20),
            ..Default::default()
        },
        rig.gate.clone(),
    );
    rig.wait_for_clean(&scheduler, meta.revision).await;

    let (_, db_ref) = rig.db_ref();
    let frontier = DbSqlManifest::new(rig.control.clone())
        .current(&db_ref)
        .await
        .unwrap()
        .unwrap();
    assert!(
        frontier.frontier_bytes > exact_plain_cap,
        "encrypted frontier {} must exceed plaintext cap {exact_plain_cap}",
        frontier.frontier_bytes
    );

    let coord = CutoverCoordinator::new(
        CutoverDeps {
            control: rig.control.clone(),
            store: rig.store.clone(),
            sql_service: service,
            disk: rig.disk.clone(),
            node_id: NODE_A.to_string(),
            scheduler: Some(scheduler.clean_probe()),
            allowlist: SpaceAllowlist::new([rig.space.to_string()]),
            restore_metrics: default_restore_metrics(),
            encryption: Some(provider),
        },
        CutoverConfig::default(),
    );
    coord.cutover(&rig.space, DB).await.unwrap();
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

/// A provider that starts locked, like an escrow node waiting for recovery,
/// and unlocks in place when the holders' shares arrive.
struct UnlockableKeys {
    inner: crate::at_rest::FixedKeyProvider,
    locked: AtomicBool,
}

#[async_trait]
impl crate::at_rest::DataKeyProvider for UnlockableKeys {
    async fn current_key(
        &self,
        space: &str,
    ) -> Result<crate::at_rest::DataKey, crate::at_rest::DataKeyError> {
        if self.locked.load(AtomicOrdering::Acquire) {
            return Err(crate::at_rest::DataKeyError::Locked);
        }
        self.inner.current_key(space).await
    }

    async fn key(
        &self,
        space: &str,
        dek_id: crate::at_rest::DekId,
    ) -> Result<crate::at_rest::DataKey, crate::at_rest::DataKeyError> {
        if self.locked.load(AtomicOrdering::Acquire) {
            return Err(crate::at_rest::DataKeyError::Locked);
        }
        self.inner.key(space, dek_id).await
    }

    fn object_name_key(
        &self,
    ) -> Result<crate::at_rest::ObjectNameKey, crate::at_rest::DataKeyError> {
        if self.locked.load(AtomicOrdering::Acquire) {
            return Err(crate::at_rest::DataKeyError::Locked);
        }
        self.inner.object_name_key()
    }
}

/// A node that boots with its at-rest keyring locked keeps serving SQL: shadow
/// uploads, cutovers and copy-backs wait, nothing is uploaded unencrypted, and
/// everything resumes once the keyring unlocks without a restart.
#[tokio::test]
async fn locked_keys_pause_shadow_uploads_and_cutovers_until_unlock() {
    let rig = Rig::sqlite("locked-keys-pause").await;
    rig.set_shadow_mode().await;
    let keys = Arc::new(UnlockableKeys {
        inner: crate::at_rest::FixedKeyProvider::new([0x5a; 32]),
        locked: AtomicBool::new(true),
    });
    let provider: Arc<dyn crate::at_rest::DataKeyProvider> = keys.clone();
    let service = rig.service(0);
    let pg = PgArtifactSource::new(rig.repo.clone());
    let local = LocalFileSource::new(service.clone(), rig.gate.clone());
    let source = Arc::new(RoutedSource::new(pg, local));
    let scheduler = spawn_with_mode_gate(
        crate::sql::store::shadow::scheduler::ShadowDeps {
            control: rig.control.clone(),
            manifest: Arc::new(DbSqlManifest::new(rig.control.clone())),
            store: rig.store.clone(),
            source,
            disk: rig.disk.clone(),
            board: rig.board.clone(),
            metrics: Arc::new(NoopMetrics),
            encryption: Some(provider.clone()),
        },
        SchedulerConfig {
            policy: Policy {
                interval: Duration::ZERO,
                backoff_base: Duration::from_millis(10),
                backoff_max: Duration::from_millis(50),
            },
            tick: Duration::from_millis(5),
            scan_every: Duration::from_millis(20),
            ..Default::default()
        },
        rig.gate.clone(),
    );

    // Writes succeed while the keys are locked.
    exec_sql(&service, &rig.space, "CREATE TABLE items (v TEXT NOT NULL)")
        .await
        .unwrap();
    exec_sql(&service, &rig.space, "INSERT INTO items (v) VALUES ('one')")
        .await
        .unwrap();
    let rev = rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .unwrap()
        .revision;

    // Many scheduler ticks pass; nothing is uploaded, sealed or plaintext.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (s, db_ref) = rig.db_ref();
    let manifest = DbSqlManifest::new(rig.control.clone());
    assert!(manifest
        .list_objects(&db_ref, None)
        .await
        .unwrap()
        .is_empty());
    assert!(!scheduler.is_database_clean(&s, DB).await.unwrap_or(false));

    let coord = CutoverCoordinator::new(
        CutoverDeps {
            control: rig.control.clone(),
            store: rig.store.clone(),
            sql_service: service.clone(),
            disk: rig.disk.clone(),
            node_id: NODE_A.to_string(),
            scheduler: Some(scheduler.clean_probe()),
            allowlist: SpaceAllowlist::new([rig.space.to_string()]),
            restore_metrics: default_restore_metrics(),
            encryption: Some(provider.clone()),
        },
        CutoverConfig::default(),
    );
    assert!(coord.keys_locked());
    let err = coord.cutover(&rig.space, DB).await.unwrap_err();
    assert!(matches!(err, CutoverError::KeysLocked), "{err:?}");
    let err = coord
        .copy_back(&rig.space, DB, CopyBackTarget::Shadow)
        .await
        .unwrap_err();
    assert!(matches!(err, CutoverError::KeysLocked), "{err:?}");
    // The paused state is derived from the keys; the operator kill switch
    // is untouched.
    assert!(!coord.cutovers_paused());

    // Escrow recovery unlocks the keyring in place: uploads and cutovers
    // resume without a restart, and every object is sealed.
    keys.locked.store(false, AtomicOrdering::Release);
    rig.wait_for_clean(&scheduler, rev).await;
    assert!(!coord.keys_locked());
    let report = coord.cutover(&rig.space, DB).await.unwrap();
    assert!(report.seed_seq > rev as u64);
    let objects = manifest.list_objects(&db_ref, None).await.unwrap();
    assert!(!objects.is_empty());
    for rec in &objects {
        assert_eq!(rec.encoding, crate::at_rest::PayloadEncoding::Tce1);
    }
    let _ = scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
type AfterUpload = Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>;

/// Remembers every upload: its file, and whether this process has locks on the
/// working copy before and after it.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct RecordingStore {
    inner: Arc<MemorySqlObjectStore>,
    main: PathBuf,
    uploads: Mutex<Vec<PathBuf>>,
    locks: Mutex<Vec<(bool, bool)>>,
    /// Runs once, when the next upload is stored.
    after_upload: Mutex<Option<AfterUpload>>,
    /// Uploads never end.
    stall: AtomicBool,
}

#[cfg(target_os = "linux")]
#[async_trait]
impl SqlObjectStore for RecordingStore {
    async fn put_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        size: u64,
    ) -> Result<PutOutcome, SqlStoreError> {
        use crate::test_support::process_locks;
        self.uploads.lock().unwrap().push(path.to_owned());
        if self.stall.load(AtomicOrdering::Acquire) {
            std::future::pending::<()>().await;
        }
        let before = process_locks(&self.main);
        let outcome = self.inner.put_file(key, path, size).await;
        self.locks
            .lock()
            .unwrap()
            .push((before, process_locks(&self.main)));
        let after_upload = self.after_upload.lock().unwrap().take();
        if let Some(after_upload) = after_upload {
            after_upload().await;
        }
        outcome
    }

    async fn get_to_file(
        &self,
        key: &ObjectKey,
        path: &Path,
        max_bytes: u64,
    ) -> Result<Option<ObjectMeta>, SqlStoreError> {
        self.inner.get_to_file(key, path, max_bytes).await
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        range: ByteRangeSpec,
    ) -> Result<Option<ObjectRange>, SqlStoreError> {
        self.inner.get_range(key, range).await
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, SqlStoreError> {
        self.inner.head(key).await
    }

    fn supports_conditional_put(&self) -> bool {
        true
    }
}

/// A shadow database, ready for a cutover through a [`RecordingStore`].
#[cfg(target_os = "linux")]
struct UploadRig {
    rig: Rig,
    service: SqlService,
    scheduler: SchedulerHandle,
    store: Arc<RecordingStore>,
    coord: CutoverCoordinator,
    main: PathBuf,
}

#[cfg(target_os = "linux")]
impl UploadRig {
    async fn new(name: &str, encrypted: bool, rows: usize) -> Self {
        Self::with_threshold(name, encrypted, rows, 0).await
    }

    async fn with_threshold(name: &str, encrypted: bool, rows: usize, threshold: u64) -> Self {
        let rig = Rig::sqlite(name).await;
        let service = rig.service(threshold);
        let (scheduler, _) = seed_shadow_db(&rig, &service, rows).await;
        let (main, _) = service.local_paths(&rig.space, DB);
        let store = Arc::new(RecordingStore {
            inner: rig.store.clone(),
            main: main.clone(),
            ..Default::default()
        });
        let mut coord = rig.coordinator(service.clone(), Some(&scheduler));
        coord.deps.store = store.clone();
        // Apart from the scratch files of the uploader, which goes on working.
        coord.deps.disk = DiskBudget::new(
            rig._dir.path().join("cutover-scratch"),
            DEFAULT_CUTOVER_SCRATCH_BYTES,
        );
        coord.deps.disk.ensure_dir().unwrap();
        coord.deps.encryption = encrypted.then(|| {
            Arc::new(crate::at_rest::FixedKeyProvider::new([0x66; 32]))
                as Arc<dyn crate::at_rest::DataKeyProvider>
        });
        Self {
            rig,
            service,
            scheduler,
            store,
            coord,
            main,
        }
    }

    fn after_upload<F>(&self, run: impl FnOnce() -> F + Send + 'static)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        *self.store.after_upload.lock().unwrap() = Some(Box::new(|| Box::pin(run())));
    }

    /// The state in which a cutover fails before its last transaction.
    async fn begin_cutting_over(&self) -> i64 {
        let (_, db) = self.rig.db_ref();
        let control = &self.rig.control;
        let epoch = read_mode(control, &db).await.unwrap().unwrap().epoch;
        begin_cutting_over(control, &db, epoch, NODE_A, DEFAULT_LEASE_TTL)
            .await
            .unwrap();
        self.coord.invalidate_gate(&db);
        epoch
    }

    async fn mode(&self) -> StoreMode {
        let (_, db) = self.rig.db_ref();
        let row = read_mode(&self.rig.control, &db).await.unwrap();
        row.unwrap().mode
    }

    /// Reads go on during a cutover, so one can open the database again
    /// between the check of the working copy and its upload.
    fn read_before_the_upload(&self, rows: i64) {
        let (service, space, main) = (
            self.service.clone(),
            self.rig.space.clone(),
            self.main.clone(),
        );
        self.coord.set_before_step5_hook(Some(Arc::new(move |_| {
            let (service, space, main) = (service.clone(), space.clone(), main.clone());
            Box::pin(async move {
                let read = query_i64(&service, &space, "SELECT count(*) FROM items").await;
                assert_eq!(read.unwrap(), rows);
                assert!(crate::test_support::process_locks(&main));
            })
        })));
    }

    /// The working copy is the checkpoint that the manifest names.
    async fn assert_anchored(&self) {
        let (_, db) = self.rig.db_ref();
        let manifest = DbSqlManifest::new(self.rig.control.clone());
        let frontier = manifest.current(&db).await.unwrap().unwrap();
        assert_eq!(frontier.base_checkpoint_cid, hash_file(&self.main).unwrap());
    }

    fn scratch_files(&self) -> usize {
        std::fs::read_dir(self.rig._dir.path().join("cutover-scratch"))
            .unwrap()
            .count()
    }

    fn assert_no_scratch(&self, after: &str) {
        assert_eq!(self.scratch_files(), 0, "{after}");
        assert_eq!(self.coord.deps.disk.reserved(), 0, "{after}");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_uploads_a_copy_and_keeps_the_locks_of_an_open_database() {
    for encrypted in [false, true] {
        let up = UploadRig::new(&format!("upload-copy-{encrypted}"), encrypted, 0).await;
        up.read_before_the_upload(0);
        // The first attempt loses to a manifest that moved on.
        let control = up.rig.control.clone();
        up.after_upload(|| async move {
            use sea_orm::sea_query::Expr;
            manifest_row::Entity::update_many()
                .col_expr(manifest_row::Column::LastSeq, Expr::value(12_i64))
                .exec(&control)
                .await
                .unwrap();
        });
        let report = up.coord.cutover(&up.rig.space, DB).await.unwrap();
        assert_eq!(report.anchor_seq, 12);
        let locks = up.store.locks.lock().unwrap().clone();
        assert_eq!(locks[0], (true, true), "encrypted: {encrypted}");

        let uploads = up.store.uploads.lock().unwrap().clone();
        assert_eq!(uploads.len(), 2);
        assert!(!uploads.contains(&up.main));
        if !encrypted {
            assert_eq!(uploads[0], uploads[1], "one copy for every attempt");
        }
        up.assert_no_scratch("a cutover");
        up.assert_anchored().await;
        exec_sql(&up.service, &up.rig.space, "INSERT INTO items VALUES ('a')")
            .await
            .unwrap();
        let _ = up.scheduler.drain(Duration::from_secs(1)).await;
    }
}

/// A read during a cutover loads the saved database again: a checkpoint and a
/// WAL, or the copy of one that was in memory.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_during_a_cutover_do_not_change_its_working_copy() {
    for (threshold, has_delta) in [(0, true), (10 << 20, false)] {
        let name = format!("reads-in-cutover-{has_delta}");
        let up = UploadRig::with_threshold(&name, false, 3, threshold).await;
        let meta = up
            .rig
            .repo
            .load_meta("sql", &up.rig.space.to_string(), DB)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.delta_size_bytes > 0, has_delta);
        up.read_before_the_upload(3);
        let (service, space) = (up.service.clone(), up.rig.space.clone());
        up.after_upload(|| async move {
            service.stop_actor(&space, DB).await;
            let read = query_i64(&service, &space, "SELECT count(*) FROM items").await;
            assert_eq!(read.unwrap(), 3);
        });
        let report = up.coord.cutover(&up.rig.space, DB).await;
        assert!(report.is_ok(), "delta {has_delta}: {report:?}");
        up.assert_anchored().await;
        up.assert_no_scratch("a cutover");
        exec_sql(&up.service, &up.rig.space, "INSERT INTO items VALUES ('a')")
            .await
            .unwrap();
        let rows = query_i64(&up.service, &up.rig.space, "SELECT count(*) FROM items").await;
        assert_eq!(rows.unwrap(), 4);
        let _ = up.scheduler.drain(Duration::from_secs(1)).await;
    }
}

/// A read gives up while the saved database is loaded, and the load goes on
/// without it. The cutover waits for its end before it checks the working copy.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_waits_for_a_load_whose_reader_gave_up() {
    let up = UploadRig::new("load-in-cutover", false, 3).await;
    let seam = up.service.load_seam.clone();
    let impatient = up
        .service
        .clone()
        .with_wait_bounds(crate::sql::service::SqlWaitBounds {
            hydration_wait: Duration::from_millis(50),
            ..Default::default()
        });
    let space = up.rig.space.clone();
    up.after_upload(|| async move {
        impatient
            .load_seam
            .armed
            .store(true, AtomicOrdering::Release);
        let read = query_i64(&impatient, &space, "SELECT count(*) FROM items").await;
        assert!(matches!(read, Err(SqlError::Busy(_))), "{read:?}");
    });
    let mut cutover = Box::pin(up.coord.cutover(&up.rig.space, DB));
    tokio::select! {
        ended = &mut cutover => panic!("nothing was loaded: {ended:?}"),
        () = seam.reached.notified() => {}
    }
    tokio::select! {
        ended = &mut cutover => panic!("ended before the load: {ended:?}"),
        () = seam.awaited.notified() => {}
    }
    seam.resume.notify_one();
    let report = cutover.await;
    assert!(report.is_ok(), "{report:?}");
    up.assert_anchored().await;
    exec_sql(&up.service, &up.rig.space, "INSERT INTO items VALUES ('a')")
        .await
        .unwrap();
    let rows = query_i64(&up.service, &up.rig.space, "SELECT count(*) FROM items").await;
    assert_eq!(rows.unwrap(), 4);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

/// Drops `job` while one of its steps on the files is held. The operation lock
/// stays taken until that step has ended.
#[cfg(target_os = "linux")]
async fn drop_while_held<T: std::fmt::Debug>(
    up: &UploadRig,
    job: impl Future<Output = T>,
    go_on: std::sync::mpsc::Sender<()>,
) {
    let mut job = Box::pin(job);
    tokio::select! {
        ended = &mut job => panic!("nothing was held: {ended:?}"),
        () = up.service.maintenance_seam.reached.notified() => {}
    }
    drop(job);
    let free = up.service.operation_is_free(&up.rig.space, DB).await;
    drop(go_on);
    assert!(!free, "the lock was free while the work went on");
    up.service.lock_local(&up.rig.space, DB).await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_dropped_in_its_first_replay_keeps_the_lock() {
    let up = UploadRig::new("dropped-in-step-4", false, 1).await;
    let (go_on, until) = std::sync::mpsc::channel();
    up.service.maintenance_seam.arm(0, until);
    drop_while_held(&up, up.coord.cutover(&up.rig.space, DB), go_on).await;
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_dropped_in_its_last_check_keeps_the_lock() {
    let up = UploadRig::new("dropped-in-step-5", false, 1).await;
    let (go_on, until) = std::sync::mpsc::channel();
    let seam = up.service.maintenance_seam.clone();
    up.after_upload(|| async move { seam.arm(0, until) });
    drop_while_held(&up, up.coord.cutover(&up.rig.space, DB), go_on).await;
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_back_dropped_in_its_cleanup_keeps_the_lock() {
    let up = UploadRig::new("dropped-in-copy-back", false, 1).await;
    up.coord.cutover(&up.rig.space, DB).await.unwrap();
    let (go_on, until) = std::sync::mpsc::channel();
    // Its first step reads the working copy, its second one removes it.
    up.service.maintenance_seam.arm(1, until);
    let job = up
        .coord
        .copy_back(&up.rig.space, DB, CopyBackTarget::Shadow);
    drop_while_held(&up, job, go_on).await;
    assert_eq!(up.mode().await, StoreMode::Shadow);
    assert!(!up.main.exists() && !seq_path(&up.main).exists());
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
fn beside(main: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", main.display()))
}

#[cfg(target_os = "linux")]
fn is_left_beside(main: &Path) -> bool {
    ["-wal", "-shm", "-journal"]
        .iter()
        .any(|suffix| beside(main, suffix).exists())
}

/// A counter that cannot be looked up is not a missing one.
#[cfg(target_os = "linux")]
async fn cannot_look_for_the_counter(name: &str, at_the_next_start: bool) {
    let up = UploadRig::new(name, false, 1).await;
    let epoch = up.begin_cutting_over().await;
    let (_, db) = up.rig.db_ref();
    let failed = FailedLookup::of(seq_path(&up.main));

    let ended = if at_the_next_start {
        up.coord.recover_on_boot().await.map(drop)
    } else {
        up.coord.abort_cutover_to_shadow(&db, epoch).await
    };
    assert!(up.main.exists(), "removed without a look at the counter");
    assert_eq!(up.mode().await, StoreMode::CuttingOver);
    let error = ended.unwrap_err().to_string();
    assert!(error.contains("injected lookup failure"), "{error}");

    drop(failed);
    let report = up.coord.recover_on_boot().await.unwrap();
    assert_eq!(report.aborted_cutting_over, 1);
    assert!(!up.main.exists());
    assert_eq!(up.mode().await, StoreMode::Shadow);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abort_that_cannot_look_for_the_counter_removes_nothing() {
    cannot_look_for_the_counter("abort-counter-unknown", false).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_that_cannot_look_for_the_counter_removes_nothing() {
    cannot_look_for_the_counter("recovery-counter-unknown", true).await;
}

/// The last check of a cutover, with something in its way that came after the
/// upload. It fails before the commit, so Postgres is not frozen.
#[cfg(target_os = "linux")]
async fn is_not_committed(
    name: &str,
    in_the_way: impl FnOnce(&Path) -> Option<FailedLookup> + Send + 'static,
    otherwise: &str,
    because: &str,
) -> (UploadRig, Option<FailedLookup>) {
    let up = UploadRig::new(name, false, 1).await;
    let (keep, kept) = std::sync::mpsc::channel();
    let main = up.main.clone();
    up.after_upload(|| async move { keep.send(in_the_way(&main)).unwrap() });
    let ended = up.coord.cutover(&up.rig.space, DB).await;
    assert!(up.mode().await != StoreMode::StoreMaster, "{otherwise}");
    let error = ended.unwrap_err().to_string();
    assert!(error.contains(because), "{error}");
    assert!(!SeaOrmDatabaseArtifactRepository::is_artifact_frozen_on(
        &up.rig.control,
        "sql",
        &up.rig.space.to_string(),
        DB
    )
    .await
    .unwrap());
    (up, kept.recv().unwrap())
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_that_cannot_look_for_the_counter_does_not_commit() {
    // The counter of another database, below what this cutover would set.
    let other = tempfile::tempdir().unwrap();
    let other = other.path().join("other.db");
    rusqlite::Connection::open(&other)
        .unwrap()
        .execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t(v)")
        .unwrap();
    crate::sql::store::local::init_working_copy(&other, 1).unwrap();
    let counter = std::fs::read(seq_path(&other)).unwrap();
    let planted = counter.clone();

    let (up, _failed) = is_not_committed(
        "last-check-counter",
        move |main| {
            std::fs::write(seq_path(main), planted).unwrap();
            Some(FailedLookup::of(seq_path(main)))
        },
        "committed without a look at the counter",
        "injected lookup failure",
    )
    .await;
    assert_eq!(up.mode().await, StoreMode::CuttingOver);
    assert_eq!(std::fs::read(seq_path(&up.main)).unwrap(), counter);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_that_cannot_look_for_the_wal_does_not_commit() {
    let (up, _failed) = is_not_committed(
        "last-check-wal",
        |main| Some(FailedLookup::of(beside(main, "-wal"))),
        "committed without a look for a WAL",
        "injected lookup failure",
    )
    .await;
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_does_not_commit_beside_a_journal() {
    let (up, _) = is_not_committed(
        "last-check-journal",
        |main| {
            std::fs::write(beside(main, "-journal"), b"left over").unwrap();
            None
        },
        "committed beside a journal",
        "-journal file sits next to the database",
    )
    .await;
    assert!(!is_left_beside(&up.main));
    assert_eq!(up.mode().await, StoreMode::Shadow);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

/// Without a main file the cutover places one, but not beside something it
/// cannot look for.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_that_cannot_look_for_a_journal_places_no_main_file() {
    let up = UploadRig::new("place-journal-unknown", false, 1).await;
    up.service.stop_actor(&up.rig.space, DB).await;
    std::fs::remove_file(&up.main).unwrap();
    assert!(!is_left_beside(&up.main));
    let _failed = FailedLookup::of(beside(&up.main, "-journal"));
    let ended = up.coord.cutover(&up.rig.space, DB).await;
    assert!(
        up.mode().await != StoreMode::StoreMaster,
        "committed without a look for a journal"
    );
    let error = ended.unwrap_err().to_string();
    assert!(error.contains("injected lookup failure"), "{error}");
    assert!(!up.main.exists());
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

/// The last writes are in the WAL. A copy-back that cannot open it saves
/// nothing and removes nothing.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_back_that_loses_its_wal_saves_nothing() {
    let up = UploadRig::new("copy-back-wal", false, 1).await;
    let space = up.rig.space.to_string();
    up.coord.cutover(&up.rig.space, DB).await.unwrap();
    // The uploader would open the database while its WAL is away. It and each
    // of its jobs hold the store; without them only the rig's two holders do.
    let drained = up.scheduler.drain(Duration::from_secs(60)).await;
    assert_eq!(drained.abandoned_jobs, 0);
    assert_eq!(Arc::strong_count(&up.rig.store), 2, "an upload goes on");
    exec_sql(&up.service, &up.rig.space, "INSERT INTO items VALUES ('a')")
        .await
        .unwrap();
    let rows = || query_i64(&up.service, &up.rig.space, "SELECT count(*) FROM items");
    let written = rows().await.unwrap();
    let saved = || async {
        let meta = up.rig.repo.load_meta("sql", &space, DB).await;
        let meta = meta.unwrap().unwrap();
        (meta.revision, meta.checkpoint_content_hash)
    };
    let before = saved().await;

    let (wal, away) = (beside(&up.main, "-wal"), beside(&up.main, "-away"));
    let moved = (wal.clone(), away.clone());
    *up.coord.after_wal_length.lock().unwrap() =
        Some(Box::new(move || std::fs::rename(moved.0, moved.1).unwrap()));
    let ended = up
        .coord
        .copy_back(&up.rig.space, DB, CopyBackTarget::Shadow)
        .await;
    assert!(saved().await == before, "saved without the WAL");
    ended.unwrap_err();
    let (_, db) = up.rig.db_ref();
    let mode = read_mode(&up.rig.control, &db).await.unwrap().unwrap().mode;
    assert_eq!(mode, StoreMode::StoreMaster);
    assert!(up.main.exists() && seq_path(&up.main).exists());

    std::fs::rename(away, wal).unwrap();
    assert_eq!(rows().await.unwrap(), written);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abort_leaves_no_journal() {
    let up = UploadRig::new("abort-journal", false, 1).await;
    let epoch = up.begin_cutting_over().await;
    let (_, db) = up.rig.db_ref();
    std::fs::write(beside(&up.main, "-journal"), b"left over").unwrap();
    let ended = up.coord.abort_cutover_to_shadow(&db, epoch).await;
    assert!(!is_left_beside(&up.main), "a journal was left");
    ended.unwrap();
    assert_eq!(up.mode().await, StoreMode::Shadow);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

/// The main file is gone, but the WAL cannot be removed: the mode stays, and
/// the next start removes the rest.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abort_that_removed_only_a_part_is_repeated_at_the_next_start() {
    let up = UploadRig::new("abort-part", false, 1).await;
    let epoch = up.begin_cutting_over().await;
    let (_, db) = up.rig.db_ref();
    up.service.stop_actor(&up.rig.space, DB).await;
    let wal = beside(&up.main, "-wal");
    std::fs::create_dir(&wal).unwrap();
    let ended = up.coord.abort_cutover_to_shadow(&db, epoch).await;
    let mode = up.mode().await;
    assert!(
        mode == StoreMode::CuttingOver,
        "in {mode:?} although a file was left"
    );
    ended.unwrap_err();
    assert!(!up.main.exists());

    std::fs::remove_dir(&wal).unwrap();
    std::fs::write(&wal, b"left over").unwrap();
    let report = up.coord.recover_on_boot().await.unwrap();
    assert_eq!(report.aborted_cutting_over, 1);
    assert!(!is_left_beside(&up.main));
    assert_eq!(up.mode().await, StoreMode::Shadow);
    let rows = query_i64(&up.service, &up.rig.space, "SELECT count(*) FROM items").await;
    assert_eq!(rows.unwrap(), 1);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

/// Without the operation lock an abort changes neither the files nor the mode.
/// With it, the working copy is gone and the database is back in `shadow`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abort_without_the_lock_leaves_the_files_alone() {
    use crate::test_support::process_locks;
    let mut up = UploadRig::new("abort-without-lock", false, 1).await;
    let epoch = up.begin_cutting_over().await;
    let (_, db) = up.rig.db_ref();
    let files = || {
        let wal = std::fs::read(beside(&up.main, "-wal"));
        (hash_file(&up.main).ok(), wal.ok())
    };
    let before = files();
    assert!(process_locks(&up.main), "a database is open");

    let operation = up.service.lock_local(&up.rig.space, DB).await.unwrap();
    let hurried = up
        .service
        .clone()
        .with_wait_bounds(crate::sql::service::SqlWaitBounds {
            lock_wait: Duration::ZERO,
            ..Default::default()
        });
    let patient = std::mem::replace(&mut up.coord.deps.sql_service, hurried);
    let ended = up.coord.abort_cutover_to_shadow(&db, epoch).await;
    assert!(
        files() == before && process_locks(&up.main),
        "touched without the lock"
    );
    ended.unwrap_err();
    assert_eq!(up.mode().await, StoreMode::CuttingOver);

    drop(operation);
    up.coord.deps.sql_service = patient;
    up.coord.abort_cutover_to_shadow(&db, epoch).await.unwrap();
    assert!(!up.main.exists());
    assert_eq!(up.mode().await, StoreMode::Shadow);
    let rows = query_i64(&up.service, &up.rig.space, "SELECT count(*) FROM items").await;
    assert_eq!(rows.unwrap(), 1);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

/// An abort that could not close the actor removes nothing and leaves the mode
/// to the recovery at the next start.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abort_with_an_actor_that_does_not_close_is_left_to_the_next_start() {
    use crate::sql::durability::{CommitSeams, DurabilityPolicy};
    let mut up = UploadRig::new("abort-without-close", false, 1).await;
    let epoch = up.begin_cutting_over().await;
    let (_, db) = up.rig.db_ref();
    // A read opens the database again, with an actor that panics at its end.
    up.service.stop_actor(&up.rig.space, DB).await;
    let fragile = up.service.clone().with_durability(DurabilityPolicy {
        seams: CommitSeams {
            before_close: Some(Arc::new(|| std::panic::resume_unwind(Box::new(())))),
            ..Default::default()
        },
        ..Default::default()
    });
    let rows = query_i64(&fragile, &up.rig.space, "SELECT count(*) FROM items").await;
    assert_eq!(rows.unwrap(), 1);
    up.coord.deps.sql_service = fragile;

    let ended = up.coord.abort_cutover_to_shadow(&db, epoch).await;
    assert!(
        up.main.exists(),
        "removed although the actor was not closed"
    );
    ended.unwrap_err();
    assert_eq!(up.mode().await, StoreMode::CuttingOver);

    up.coord.deps.sql_service = up.service.clone();
    let report = up.coord.recover_on_boot().await.unwrap();
    assert_eq!(report.aborted_cutting_over, 1);
    assert!(!up.main.exists());
    assert_eq!(up.mode().await, StoreMode::Shadow);
    let rows = query_i64(&up.service, &up.rig.space, "SELECT count(*) FROM items").await;
    assert_eq!(rows.unwrap(), 1);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_working_copy_that_differs_from_the_upload_is_refused() {
    let up = UploadRig::new("changed-in-cutover", false, 1).await;
    let main = up.main.clone();
    up.after_upload(|| async move {
        let conn = rusqlite::Connection::open(main).unwrap();
        conn.execute_batch("INSERT INTO items VALUES ('not saved')")
            .unwrap();
    });
    let refused = up.coord.cutover(&up.rig.space, DB).await;
    assert!(
        matches!(refused, Err(CutoverError::LocalVerificationFailed(_))),
        "{refused:?}"
    );
    assert!(!seq_path(&up.main).exists());
    up.assert_no_scratch("a refusal");
    // The database is back in Postgres, and the next cutover goes through.
    let rows = || query_i64(&up.service, &up.rig.space, "SELECT count(*) FROM items");
    assert_eq!(rows().await.unwrap(), 1);
    up.coord.cutover(&up.rig.space, DB).await.unwrap();
    assert_eq!(rows().await.unwrap(), 1);
    let _ = up.scheduler.drain(Duration::from_secs(1)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cutover_that_ends_early_leaves_no_scratch_files() {
    for encrypted in [false, true] {
        let up = UploadRig::new(&format!("early-end-{encrypted}"), encrypted, 0).await;
        up.coord.arm_crash(Some(CrashPoint::BeforeStep5Commit));
        up.coord.cutover(&up.rig.space, DB).await.unwrap_err();
        up.assert_no_scratch("an error");
        up.coord.recover_on_boot().await.unwrap();

        up.coord.arm_crash(None);
        up.store.uploads.lock().unwrap().clear();
        up.store.stall.store(true, AtomicOrdering::Release);
        let cutover = tokio::spawn({
            let (coord, space) = (up.coord.clone(), up.rig.space.clone());
            async move { coord.cutover(&space, DB).await.map(|_| ()) }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            while up.store.uploads.lock().unwrap().is_empty() {
                assert!(!cutover.is_finished());
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("step 5 uploads");
        // The copy, and room for one encrypted file next to it.
        let size = std::fs::metadata(&up.main).unwrap().len();
        let cipher = if encrypted {
            ciphertext_len(size).unwrap()
        } else {
            0
        };
        assert_eq!(up.coord.deps.disk.reserved(), size + cipher);
        assert_eq!(up.scratch_files(), 1 + usize::from(encrypted));
        cutover.abort();
        assert!(cutover.await.unwrap_err().is_cancelled());
        up.assert_no_scratch("a cancelled cutover");
        let _ = up.scheduler.drain(Duration::from_secs(1)).await;
    }
}
