//! A database file on this node that has no saved copy may be the only copy of
//! its data (TC-4952): it is taken over, and never lost.

use super::*;
use crate::{
    database_artifacts::{
        chunks::ChunkLimits, ArtifactPart, ArtifactSink, DatabaseArtifact, DeltaSave,
        SeaOrmDatabaseArtifactRepository, BASE_TIMEOUT_PAYLOAD_BYTES,
    },
    migrations::Migrator,
    sea_orm::{ConnectOptions, Database, DatabaseConnection},
    sea_orm_migration::MigratorTrait,
    space_purge_fence::SpacePurgeFence,
    space_purge_ledger::LedgerKeys,
    sql::{
        durability::{CommitSeams, FreeSpace},
        store::{Notice, ShadowSink},
    },
};
use std::sync::{atomic::AtomicUsize, Mutex};
use tempfile::TempDir;
use tinycloud_auth::{
    resolver::DID_METHODS,
    ssi::{dids::DIDBuf, jwk::JWK},
};

const DB: &str = "main";
const COUNT: &str = "SELECT count(*) FROM t";

fn space() -> SpaceId {
    let jwk = JWK::generate_ed25519().unwrap();
    let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
    SpaceId::new(did, "local-file".parse().unwrap()).unwrap()
}

/// A node database without any saved copy, like one restored from a backup
/// that is older than the app database.
async fn empty_node_database() -> DatabaseConnection {
    let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
        .await
        .unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

async fn empty_repository() -> Arc<SeaOrmDatabaseArtifactRepository> {
    Arc::new(SeaOrmDatabaseArtifactRepository::new(
        empty_node_database().await,
    ))
}

fn service_with(cache: &TempDir, repo: Arc<dyn DatabaseArtifactRepository>) -> SqlService {
    SqlService::new(cache.path().to_string_lossy().into_owned(), 10 << 20, repo)
}

async fn service(cache: &TempDir) -> SqlService {
    service_with(cache, empty_repository().await)
}

fn request(sql: &str) -> SqlRequest {
    if sql.starts_with("SELECT") {
        SqlRequest::Query {
            sql: sql.into(),
            params: vec![],
            max_rows: None,
            max_bytes: None,
        }
    } else {
        SqlRequest::Execute {
            schema: None,
            sql: sql.into(),
            params: vec![],
        }
    }
}

async fn run(
    service: &SqlService,
    space: &SpaceId,
    sql: &str,
) -> Result<SqlExecutionResult, SqlError> {
    service
        .execute(space, DB, request(sql), None, "tinycloud.sql/admin".into())
        .await
}

async fn rows(service: &SqlService, space: &SpaceId) -> i64 {
    match run(service, space, COUNT).await.unwrap().response {
        SqlResponse::Query(query) => match query.rows[0][0] {
            SqlValue::Integer(rows) => rows,
            ref other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

async fn stop(service: &SqlService, space: &SpaceId, name: &str) {
    let handle = service
        .databases
        .get(&(space.to_string(), name.to_string()))
        .map(|handle| handle.clone());
    if let Some(handle) = handle {
        handle.shutdown().await.unwrap();
    }
}

/// The main file and the WAL, byte for byte.
fn bytes(path: &Path) -> [Option<Vec<u8>>; 2] {
    [path.to_path_buf(), sql_wal_path(path)].map(|file| std::fs::read(file).ok())
}

/// Write a database file with one row, as a node that has stopped left it:
/// closed properly, or killed with the row still in the WAL.
fn left_behind(path: &Path, killed: bool) {
    left_behind_with(path, killed, "INSERT INTO t VALUES (7)");
}

fn left_behind_with(path: &Path, killed: bool, insert: &str) {
    let scratch = TempDir::new().unwrap();
    let source = scratch.path().join("source.db");
    let conn = rusqlite::Connection::open(&source).unwrap();
    conn.pragma_update(None, "journal_mode", "wal").unwrap();
    conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    let fold_in = || {
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap()
    };
    conn.execute_batch("CREATE TABLE t(i INTEGER)").unwrap();
    fold_in();
    conn.execute_batch(insert).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    if killed {
        std::fs::copy(sql_wal_path(&source), sql_wal_path(path)).unwrap();
    } else {
        fold_in();
    }
    std::fs::copy(&source, path).unwrap();
}

type Hook = Box<
    dyn Fn() -> futures::future::BoxFuture<'static, Result<(), DatabaseArtifactError>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct Notices(Mutex<Vec<Notice>>);

impl ShadowSink for Notices {
    fn notify(&self, notice: Notice) {
        self.0.lock().unwrap().push(notice);
    }
}

/// The real repository, with something happening right before each whole save.
struct AtSave {
    inner: Arc<SeaOrmDatabaseArtifactRepository>,
    before: Hook,
    saves: Arc<AtomicUsize>,
    lose_reply: bool,
}

#[async_trait]
impl DatabaseArtifactRepository for AtSave {
    fn effective_max_write_bytes(&self, service: &str, space: &str, name: &str) -> u64 {
        self.inner.effective_max_write_bytes(service, space, name)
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
        sink: &mut dyn ArtifactSink,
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
        payload: ::bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        (self.before)().await?;
        let saved = self
            .inner
            .save(service, space, name, payload, expected)
            .await?;
        if self.lose_reply {
            return Err(DatabaseArtifactError::Backend("lost save reply".into()));
        }
        Ok(saved)
    }
    async fn save_delta(
        &self,
        service: &str,
        space: &str,
        name: &str,
        payload: ::bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<DeltaSave, DatabaseArtifactError> {
        self.inner
            .save_delta(service, space, name, payload, expected)
            .await
    }
}

fn at_save(
    inner: Arc<SeaOrmDatabaseArtifactRepository>,
    before: Hook,
) -> (Arc<AtSave>, Arc<AtomicUsize>) {
    let saves = Arc::new(AtomicUsize::new(0));
    let repo = Arc::new(AtSave {
        inner,
        before,
        saves: saves.clone(),
        lose_reply: false,
    });
    (repo, saves)
}

/// Whatever comes first for the database finds its data, and it is saved.
#[tokio::test]
async fn every_first_request_takes_the_file_over() {
    #[derive(Debug, Clone, Copy)]
    enum First {
        Read,
        Write,
        Batch,
        FullSpace,
        Export,
    }
    for killed in [false, true] {
        for first in [
            First::Read,
            First::Write,
            First::Batch,
            First::FullSpace,
            First::Export,
        ] {
            let (cache, space) = (TempDir::new().unwrap(), space());
            let repo = empty_repository().await;
            let service = service_with(&cache, repo.clone());
            left_behind(&service.cache_path(&space, DB), killed);

            let admin = || "tinycloud.sql/admin".to_string();
            let insert = "INSERT INTO t VALUES (8)";
            let expected = match first {
                First::Read => {
                    // A read stays a read: nothing for hooks to report.
                    let read = run(&service, &space, COUNT).await.unwrap();
                    assert!(read.write_targets.is_empty());
                    1
                }
                First::Write => {
                    run(&service, &space, insert).await.unwrap();
                    2
                }
                First::Batch => {
                    let statement = SqlStatement {
                        sql: insert.into(),
                        params: vec![],
                    };
                    let batch = SqlRequest::Batch {
                        statements: vec![statement.clone(), statement],
                    };
                    service
                        .execute(&space, DB, batch, None, admin())
                        .await
                        .unwrap();
                    3
                }
                First::FullSpace => {
                    service
                        .execute_without_growth(&space, DB, request("DELETE FROM t"), None, admin())
                        .await
                        .unwrap();
                    0
                }
                First::Export => {
                    let export = service.export(&space, DB).await.unwrap();
                    let file = cache.path().join("export.db");
                    std::fs::write(&file, export).unwrap();
                    let conn = rusqlite::Connection::open(&file).unwrap();
                    let rows: i64 = conn.query_row(COUNT, [], |row| row.get(0)).unwrap();
                    assert_eq!(rows, 1, "killed={killed}");
                    1
                }
            };
            assert_eq!(
                rows(&service, &space).await,
                expected,
                "{first:?}, killed={killed}"
            );
            // Another node, or this one without its files, has it too.
            let elsewhere = TempDir::new().unwrap();
            let reopened = service_with(&elsewhere, repo);
            assert_eq!(
                rows(&reopened, &space).await,
                expected,
                "saved after {first:?}, killed={killed}"
            );
            stop(&service, &space, DB).await;
            stop(&reopened, &space, DB).await;
        }
    }
}

/// As on a node that saves databases in parts.
#[tokio::test]
async fn postgres_a_file_is_taken_over_in_parts() {
    let Some(schema) =
        crate::test_support::PostgresTestSchema::new("postgres_a_file_is_taken_over_in_parts")
            .await
    else {
        return;
    };
    let repo = Arc::new(
        SeaOrmDatabaseArtifactRepository::new(schema.conn.clone()).with_chunk_limits(Some(
            ChunkLimits {
                artifact_bytes: 16 << 20,
                account_bytes: 64 << 20,
            },
        )),
    );
    let (cache, space) = (TempDir::new().unwrap(), space());
    let service = service_with(&cache, repo.clone());
    left_behind(&service.cache_path(&space, DB), true);
    assert_eq!(rows(&service, &space).await, 1);
    let meta = repo
        .load_meta("sql", &space.to_string(), DB)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(meta.storage_mode, "checkpoint-parts-v1");
    run(&service, &space, "INSERT INTO t VALUES (8)")
        .await
        .unwrap();
    let elsewhere = TempDir::new().unwrap();
    let reopened = service_with(&elsewhere, repo);
    assert_eq!(rows(&reopened, &space).await, 2);
    stop(&service, &space, DB).await;
    stop(&reopened, &space, DB).await;
}

/// The file is byte for byte the same until its data is saved, and two
/// requests at once save it once and both see its data.
#[tokio::test]
async fn the_file_is_untouched_until_it_is_saved_once() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let path = service(&cache).await.cache_path(&space, DB);
    left_behind(&path, true);
    let original = bytes(&path);
    let (repo, saves) = at_save(
        empty_repository().await,
        Box::new({
            let (path, original) = (path.clone(), original.clone());
            move || {
                assert_eq!(bytes(&path), original, "changed before the save");
                Box::pin(async {
                    tokio::task::yield_now().await;
                    Ok(())
                })
            }
        }),
    );
    let notices = Arc::new(Notices::default());
    let service = service_with(&cache, repo.clone()).with_shadow(notices.clone());
    let (one, two) = tokio::join!(rows(&service, &space), rows(&service, &space));
    assert_eq!((one, two), (1, 1));
    assert_eq!(saves.load(Ordering::SeqCst), 1);
    let space_key = space.to_string();
    let saved = repo
        .load_meta("sql", &space_key, DB)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        *notices.0.lock().unwrap(),
        [Notice {
            space: space_key,
            db_id: DB.into(),
            revision: saved.revision,
            cid: saved.checkpoint_content_hash,
        }]
    );
    // The take-over is over: later writes do not bring it back on a restart.
    run(&service, &space, "INSERT INTO t VALUES (8)")
        .await
        .unwrap();
    stop(&service, &space, DB).await;
    let reopened = service_with(&cache, repo);
    assert_eq!(rows(&reopened, &space).await, 2);
    stop(&reopened, &space, DB).await;
}

/// Another copy is saved, or the space is deleted, between the look for a
/// saved copy and the save: the file is not saved over it and stays.
#[tokio::test]
async fn a_file_is_saved_only_as_the_first_copy_of_a_live_space() {
    for deleted in [false, true] {
        let (cache, space) = (TempDir::new().unwrap(), space());
        let conn = empty_node_database().await;
        let keys = Arc::new(
            LedgerKeys::new(
                "test".into(),
                std::collections::BTreeMap::from([("test".into(), vec![7; 32])]),
            )
            .unwrap(),
        );
        let fence = Arc::new(SpacePurgeFence::new(keys.clone()));
        fence.set_serving_ready(true);
        let real = Arc::new(
            SeaOrmDatabaseArtifactRepository::new(conn.clone())
                .with_space_purge_fence(Some(fence.clone())),
        );
        let competing = TempDir::new().unwrap();
        let other_path = competing.path().join("other.db");
        left_behind_with(&other_path, false, "INSERT INTO t VALUES (1), (2)");
        let other_payload = ::bytes::Bytes::from(std::fs::read(other_path).unwrap());
        let (repo, _) = at_save(
            real.clone(),
            Box::new({
                let (space, real) = (space.clone(), real.clone());
                let cache_root = cache.path().to_string_lossy().into_owned();
                move || {
                    let (space, real) = (space.clone(), real.clone());
                    let (conn, fence, keys) = (conn.clone(), fence.clone(), keys.clone());
                    let other_payload = other_payload.clone();
                    let cache_root = cache_root.clone();
                    Box::pin(async move {
                        if deleted {
                            use crate::sea_orm::TransactionTrait;
                            let digest = keys
                                .target_hmac("test", "space", &space.to_string())
                                .unwrap();
                            let tx = conn.begin().await.unwrap();
                            fence
                                .fence_hmac(&tx, "space", "test", &digest)
                                .await
                                .unwrap();
                            tx.commit().await.unwrap();
                        } else {
                            real.save(
                                "sql",
                                &space.to_string(),
                                DB,
                                other_payload,
                                ArtifactExpectation::Absent,
                            )
                            .await
                            .unwrap();
                            // No reply to the first opener yet. Even a fresh
                            // service inspecting this cache must not adopt the winner.
                            let cold = SqlService::new(cache_root, 10 << 20, real);
                            assert!(matches!(
                                cold.export(&space, DB).await,
                                Err(SqlError::Unavailable)
                            ));
                        }
                        Ok(())
                    })
                }
            }),
        );
        let service = service_with(&cache, repo);
        let path = service.cache_path(&space, DB);
        left_behind(&path, true);
        let original = bytes(&path);
        let refused = run(&service, &space, COUNT).await;
        assert!(
            matches!(
                (deleted, &refused),
                (true, Err(SqlError::SpaceDeleted)) | (false, Err(SqlError::Unavailable))
            ),
            "deleted={deleted}: {refused:?}"
        );
        assert_eq!(bytes(&path), original, "deleted={deleted}");

        if deleted {
            service.drain_and_evict_space(&space).await.unwrap();
            assert!(!path.parent().unwrap().exists());
            let reopened = service_with(&cache, real);
            assert!(matches!(
                run(&reopened, &space, COUNT).await,
                Err(SqlError::SpaceDeleted)
            ));
            assert!(!path.exists());
        } else {
            // The winning copy is valid and different. A cold node with no
            // local file sees it, but it cannot overwrite our original pair.
            let elsewhere = TempDir::new().unwrap();
            let winner = service_with(&elsewhere, real.clone());
            assert_eq!(rows(&winner, &space).await, 2);
            stop(&winner, &space, DB).await;
            assert!(matches!(
                run(&service, &space, COUNT).await,
                Err(SqlError::Unavailable)
            ));
            assert!(matches!(
                service.export(&space, DB).await,
                Err(SqlError::Unavailable)
            ));
            assert_eq!(bytes(&path), original);

            drop(service);
            let reopened = service_with(&cache, real);
            assert!(matches!(
                reopened.export(&space, DB).await,
                Err(SqlError::Unavailable)
            ));
            assert!(matches!(
                run(&reopened, &space, COUNT).await,
                Err(SqlError::Unavailable)
            ));
            assert_eq!(bytes(&path), original);
        }
    }
}

#[tokio::test]
async fn a_lost_save_reply_recovers_only_the_image_that_was_published() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let real = empty_repository().await;
    let notices = Arc::new(Notices::default());
    let repo = Arc::new(AtSave {
        inner: real.clone(),
        before: Box::new(|| Box::pin(async { Ok(()) })),
        saves: Arc::default(),
        lose_reply: true,
    });
    let service = service_with(&cache, repo).with_shadow(notices.clone());
    let path = service.cache_path(&space, DB);
    left_behind(&path, true);
    let original = bytes(&path);
    assert!(matches!(
        run(&service, &space, COUNT).await,
        Err(SqlError::Unavailable)
    ));
    assert_eq!(bytes(&path), original);
    assert!(notices.0.lock().unwrap().is_empty());

    drop(service);
    let reopened = service_with(&cache, real).with_shadow(notices.clone());
    assert_eq!(rows(&reopened, &space).await, 1);
    assert_eq!(notices.0.lock().unwrap().len(), 1);
    stop(&reopened, &space, DB).await;
}

/// A row that makes a database larger than what SQLite reads in plain slices:
/// its saved copy is read through incremental BLOB reads.
const LARGE_ROW: usize = 2 * BASE_TIMEOUT_PAYLOAD_BYTES + (1 << 20);

fn large_row() -> String {
    format!("INSERT INTO t VALUES (randomblob({LARGE_ROW}))")
}

fn stored_row(path: &Path) -> Vec<u8> {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("SELECT i FROM t WHERE typeof(i) = 'blob'", [], |row| {
        row.get(0)
    })
    .unwrap()
}

#[tokio::test]
async fn a_large_file_is_taken_over_through_incremental_reads() {
    for killed in [false, true] {
        let (cache, space) = (TempDir::new().unwrap(), space());
        let (repo, saves) = at_save(
            empty_repository().await,
            Box::new(|| Box::pin(async { Ok(()) })),
        );
        let service = service_with(&cache, repo.clone());
        let path = service.cache_path(&space, DB);
        left_behind_with(&path, killed, &large_row());
        // Opening a database can change it, so look at a copy.
        let scratch = TempDir::new().unwrap();
        let look = scratch.path().join("look.db");
        std::fs::copy(&path, &look).unwrap();
        if killed {
            std::fs::copy(sql_wal_path(&path), sql_wal_path(&look)).unwrap();
        }
        let expected = stored_row(&look);

        assert_eq!(rows(&service, &space).await, 1, "killed={killed}");
        assert_eq!(saves.load(Ordering::SeqCst), 1);
        assert!(!path.with_extension("db.takeover").exists());
        let saved = repo
            .load_meta("sql", &space.to_string(), DB)
            .await
            .unwrap()
            .unwrap();
        assert!(saved.checkpoint_size_bytes > LARGE_ROW as i64);
        stop(&service, &space, DB).await;
        assert!(stored_row(&path) == expected, "killed={killed}");

        let elsewhere = TempDir::new().unwrap();
        let reopened = service_with(&elsewhere, repo);
        assert_eq!(rows(&reopened, &space).await, 1);
        stop(&reopened, &space, DB).await;
        let read_back = stored_row(&reopened.cache_path(&space, DB));
        assert!(read_back == expected, "read back, killed={killed}");
    }
}

/// The real repository, in which another copy replaces the saved one while it
/// is being read, after the first slice.
struct ReplacedMidRead {
    inner: Arc<SeaOrmDatabaseArtifactRepository>,
    other: Mutex<Option<::bytes::Bytes>>,
}

struct ReplaceAfterSlice<'a> {
    sink: &'a mut dyn ArtifactSink,
    repo: &'a ReplacedMidRead,
    space: &'a str,
}

#[async_trait]
impl ArtifactSink for ReplaceAfterSlice<'_> {
    async fn reset(&mut self) -> Result<(), DatabaseArtifactError> {
        self.sink.reset().await
    }
    async fn begin_part(&mut self, part: ArtifactPart) -> Result<(), DatabaseArtifactError> {
        self.sink.begin_part(part).await
    }
    fn size_hint(&mut self, part: ArtifactPart, bytes: u64) {
        self.sink.size_hint(part, bytes);
    }
    async fn write(&mut self, bytes: &[u8]) -> Result<(), DatabaseArtifactError> {
        self.sink.write(bytes).await?;
        let other = self.repo.other.lock().unwrap().take();
        if let Some(other) = other {
            self.repo
                .inner
                .save("sql", self.space, DB, other, ArtifactExpectation::Any)
                .await
                .unwrap();
        }
        Ok(())
    }
    async fn finish_part(&mut self) -> Result<(), DatabaseArtifactError> {
        self.sink.finish_part().await
    }
    fn buffers_in_memory(&self) -> bool {
        self.sink.buffers_in_memory()
    }
}

#[async_trait]
impl DatabaseArtifactRepository for ReplacedMidRead {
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
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), DatabaseArtifactError> {
        let mut sink = ReplaceAfterSlice {
            sink,
            repo: self,
            space,
        };
        self.inner
            .read_chunks(service, space, name, meta, &mut sink)
            .await
    }
    async fn save(
        &self,
        service: &str,
        space: &str,
        name: &str,
        payload: ::bytes::Bytes,
        expected: ArtifactExpectation,
    ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
        self.inner
            .save(service, space, name, payload, expected)
            .await
    }
}

/// The read starts over with the copy that is there now. It is whole and
/// valid, but not this file's image, so it does not take the file's place.
#[tokio::test]
async fn a_copy_replaced_during_the_read_back_leaves_the_file_alone() {
    let (cache, elsewhere, space) = (TempDir::new().unwrap(), TempDir::new().unwrap(), space());
    let other = elsewhere.path().join("other.db");
    left_behind_with(&other, false, &format!("{}, (1)", large_row()));
    let real = empty_repository().await;
    let repo = Arc::new(ReplacedMidRead {
        inner: real.clone(),
        other: Mutex::new(Some(std::fs::read(&other).unwrap().into())),
    });
    let service = service_with(&cache, repo.clone());
    let path = service.cache_path(&space, DB);
    left_behind_with(&path, true, &large_row());
    let original = bytes(&path);

    let refused = run(&service, &space, COUNT).await;
    assert!(matches!(refused, Err(SqlError::Unavailable)), "{refused:?}");
    assert!(repo.other.lock().unwrap().is_none(), "never replaced");
    assert!(bytes(&path) == original, "the file changed");
    drop(service);

    let reopened = service_with(&cache, real.clone());
    let refused = run(&reopened, &space, COUNT).await;
    assert!(matches!(refused, Err(SqlError::Unavailable)), "{refused:?}");
    assert!(bytes(&path) == original, "the file changed after a restart");

    let cold = TempDir::new().unwrap();
    let winner = service_with(&cold, real);
    assert_eq!(rows(&winner, &space).await, 2, "the other copy is whole");
    stop(&winner, &space, DB).await;
}

/// A first save gave no answer and arrives only after a retry has prepared
/// other bytes from the same originals, as another SQLite version does. It is
/// this node's own image and opens; a foreign copy in its place never does.
#[tokio::test]
async fn a_late_first_save_opens_after_a_retry_prepared_other_bytes() {
    for foreign in [false, true] {
        let (cache, elsewhere, space) = (TempDir::new().unwrap(), TempDir::new().unwrap(), space());
        let real = empty_repository().await;
        let (silent, _) = at_save(
            real.clone(),
            Box::new(|| {
                Box::pin(async { Err(DatabaseArtifactError::Backend("no answer".into())) })
            }),
        );
        let service = service_with(&cache, silent);
        let path = service.cache_path(&space, DB);
        left_behind(&path, true);
        let original = bytes(&path);
        assert!(run(&service, &space, COUNT).await.is_err());
        drop(service);

        // The same database in other bytes: the image the first try named.
        let (whole, first) = (
            elsewhere.path().join("whole.db"),
            elsewhere.path().join("first.db"),
        );
        left_behind(&whole, false);
        rusqlite::Connection::open(&whole)
            .unwrap()
            .execute("VACUUM INTO ?1", [first.to_str().unwrap()])
            .unwrap();
        let first_hash = crate::sql::store::local::hash_file(&first).unwrap();
        let image = path.with_extension("db.takeover").join("image");
        assert_ne!(
            std::fs::read_to_string(&image).unwrap().trim_end(),
            first_hash
        );
        std::fs::write(&image, &first_hash).unwrap();
        let other = elsewhere.path().join("other.db");
        left_behind_with(&other, false, "INSERT INTO t VALUES (1), (2)");
        let late = std::fs::read(if foreign { &other } else { &first }).unwrap();

        let (repo, _) = at_save(
            real.clone(),
            Box::new({
                let (space, real) = (space.to_string(), real.clone());
                move || {
                    let (space, real) = (space.clone(), real.clone());
                    let late = ::bytes::Bytes::from(late.clone());
                    Box::pin(async move {
                        real.save("sql", &space, DB, late, ArtifactExpectation::Absent)
                            .await
                            .map(|_| ())
                    })
                }
            }),
        );
        let service = service_with(&cache, repo);
        let refused = run(&service, &space, COUNT).await;
        assert!(matches!(refused, Err(SqlError::Unavailable)), "{refused:?}");
        assert_eq!(bytes(&path), original);
        drop(service);

        for _ in 0..2 {
            let reopened = service_with(&cache, real.clone());
            if foreign {
                let refused = run(&reopened, &space, COUNT).await;
                assert!(matches!(refused, Err(SqlError::Unavailable)), "{refused:?}");
                assert_eq!(bytes(&path), original);
            } else {
                assert_eq!(rows(&reopened, &space).await, 1);
                stop(&reopened, &space, DB).await;
            }
        }
    }
}

/// Moving the record of a take-over away, with the node stopped, chooses the
/// saved copy; the originals stay complete in the moved folder.
#[tokio::test]
async fn moving_a_takeover_away_chooses_the_saved_copy() {
    let (cache, elsewhere, space) = (TempDir::new().unwrap(), TempDir::new().unwrap(), space());
    let real = empty_repository().await;
    let other = elsewhere.path().join("other.db");
    left_behind_with(&other, false, "INSERT INTO t VALUES (1), (2)");
    let payload = ::bytes::Bytes::from(std::fs::read(other).unwrap());
    let (repo, _) = at_save(
        real.clone(),
        Box::new({
            let (space, real) = (space.to_string(), real.clone());
            move || {
                let (space, real, payload) = (space.clone(), real.clone(), payload.clone());
                Box::pin(async move {
                    real.save("sql", &space, DB, payload, ArtifactExpectation::Absent)
                        .await
                        .map(|_| ())
                })
            }
        }),
    );
    let service = service_with(&cache, repo);
    let path = service.cache_path(&space, DB);
    left_behind(&path, true);
    assert!(matches!(
        run(&service, &space, COUNT).await,
        Err(SqlError::Unavailable)
    ));
    drop(service);

    let kept = elsewhere.path().join("kept");
    std::fs::rename(path.with_extension("db.takeover"), &kept).unwrap();
    let reopened = service_with(&cache, real);
    assert_eq!(rows(&reopened, &space).await, 2, "the saved copy");
    stop(&reopened, &space, DB).await;
    let conn = rusqlite::Connection::open(kept.join("original.db")).unwrap();
    let rows: i64 = conn.query_row(COUNT, [], |row| row.get(0)).unwrap();
    assert_eq!(rows, 1, "the local copy, with the row from its WAL");
}

#[tokio::test]
async fn an_unreadable_takeover_guard_blocks_even_a_valid_artifact() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let real = empty_repository().await;
    let service = service_with(&cache, real.clone());
    let path = service.cache_path(&space, DB);
    left_behind(&path, true);
    let original = bytes(&path);
    let other = TempDir::new().unwrap();
    let other_path = other.path().join("other.db");
    left_behind_with(&other_path, false, "INSERT INTO t VALUES (1), (2)");
    real.save(
        "sql",
        &space.to_string(),
        DB,
        std::fs::read(other_path).unwrap().into(),
        ArtifactExpectation::Absent,
    )
    .await
    .unwrap();
    // A non-directory cannot be read as the takeover record.
    std::fs::write(path.with_extension("db.takeover"), b"invalid").unwrap();
    assert!(matches!(
        service.export(&space, DB).await,
        Err(SqlError::Unavailable)
    ));
    assert!(matches!(
        run(&service, &space, COUNT).await,
        Err(SqlError::Unavailable)
    ));
    assert_eq!(bytes(&path), original);
}

#[tokio::test]
async fn a_failed_install_keeps_the_original_pair_for_a_restart() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let real = empty_repository().await;
    let service = service_with(&cache, real);
    let path = service.cache_path(&space, DB);
    left_behind(&path, true);
    let original = bytes(&path);
    // Fails the old-cache cleanup after processing the main file and WAL.
    let shm = path.with_extension("db-shm");
    std::fs::create_dir(&shm).unwrap();
    assert!(run(&service, &space, COUNT).await.is_err());
    std::fs::remove_dir(shm).unwrap();
    drop(service);

    // Reopen against the same starting state (no saved copy) to prove the
    // original WAL row remains recoverable from local files alone.
    let reopened = service_with(&cache, empty_repository().await);
    assert_eq!(rows(&reopened, &space).await, 1);
    assert!(original[1].as_ref().is_some_and(|wal| !wal.is_empty()));
    stop(&reopened, &space, DB).await;
}

#[tokio::test]
async fn folding_the_wal_must_not_exceed_the_save_limit() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let path = service(&cache).await.cache_path(&space, DB);
    left_behind_with(&path, true, "INSERT INTO t VALUES (zeroblob(65536))");
    let original = bytes(&path);
    let limit = original[0].as_ref().unwrap().len() as u64 + 4096;
    let real = Arc::new(
        SeaOrmDatabaseArtifactRepository::new(empty_node_database().await)
            .with_max_write_bytes(limit),
    );
    let (repo, saves) = at_save(real, Box::new(|| Box::pin(async { Ok(()) })));
    let service = service_with(&cache, repo);
    let refused = run(&service, &space, COUNT).await;
    assert!(
        matches!(refused, Err(SqlError::DatabaseSizeLimit)),
        "{refused:?}"
    );
    assert_eq!(saves.load(Ordering::SeqCst), 0);
    assert_eq!(bytes(&path), original);
}

#[tokio::test]
async fn first_chunked_checkpoint_reserves_the_in_memory_database_size() {
    let Some(schema) = crate::test_support::PostgresTestSchema::new(
        "first_chunked_checkpoint_reserves_the_in_memory_database_size",
    )
    .await
    else {
        return;
    };
    struct Free(AtomicU64);
    impl FreeSpace for Free {
        fn free_bytes(&self, _: &Path) -> std::io::Result<u64> {
            Ok(self.0.load(Ordering::SeqCst))
        }
    }

    let (cache, space) = (TempDir::new().unwrap(), space());
    let repo = Arc::new(
        SeaOrmDatabaseArtifactRepository::new(schema.conn.clone()).with_chunk_limits(Some(
            ChunkLimits {
                artifact_bytes: 16 << 20,
                account_bytes: 64 << 20,
            },
        )),
    );
    let free = Arc::new(Free(AtomicU64::new(16 << 20)));
    let service = service_with(&cache, repo.clone()).with_durability(DurabilityPolicy {
        min_free_bytes: 1 << 20,
        free_space: free.clone(),
        seams: CommitSeams {
            before_response: Some(Arc::new(move || {
                free.0.store((1 << 20) + 4096, Ordering::SeqCst)
            })),
            ..Default::default()
        },
        ..Default::default()
    });
    let refused = service
        .execute(
            &space,
            DB,
            SqlRequest::Execute {
                schema: Some(vec!["CREATE TABLE t(data BLOB)".into()]),
                sql: "INSERT INTO t VALUES (zeroblob(65536))".into(),
                params: vec![],
            },
            None,
            "tinycloud.sql/admin".into(),
        )
        .await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );
    assert!(repo
        .load_meta("sql", &space.to_string(), DB)
        .await
        .unwrap()
        .is_none());
    assert!(!service.cache_path(&space, DB).exists());
}

/// A file that cannot be taken over stays as it is, and every request says so,
/// at once and later.
#[tokio::test]
async fn a_file_that_cannot_be_taken_over_stays() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let service = service(&cache).await;
    let path = service.cache_path(&space, DB);
    let mut damaged = {
        left_behind(&path, false);
        std::fs::read(&path).unwrap()
    };
    let half = damaged.len() / 2;
    damaged[half..].fill(0x5a);
    for content in [b"not a database".to_vec(), damaged] {
        let service = service_with(&cache, empty_repository().await);
        std::fs::write(&path, &content).unwrap();
        for sql in ["SELECT 1", "CREATE TABLE u(i INTEGER)", "SELECT 1"] {
            let refused = run(&service, &space, sql).await;
            assert!(
                matches!(refused, Err(SqlError::LocalCopyUnreadable)),
                "{sql}: {refused:?}"
            );
        }
        let refused = service.export(&space, DB).await;
        assert!(matches!(refused, Err(SqlError::LocalCopyUnreadable)));
        assert_eq!(std::fs::read(&path).unwrap(), content);
    }

    // Too large to be saved.
    left_behind(&path, false);
    let original = bytes(&path);
    let limited = Arc::new(
        SeaOrmDatabaseArtifactRepository::new(empty_node_database().await).with_max_write_bytes(16),
    );
    let refused = run(&service_with(&cache, limited), &space, COUNT).await;
    assert!(
        matches!(refused, Err(SqlError::DatabaseSizeLimit)),
        "{refused:?}"
    );
    assert_eq!(bytes(&path), original);

    // The counter of a store-master database lies beside it.
    std::fs::write(crate::sql::store::local::seq_path(&path), b"").unwrap();
    let service = service_with(&cache, empty_repository().await);
    let refused = run(&service, &space, COUNT).await;
    assert!(matches!(refused, Err(SqlError::Unavailable)), "{refused:?}");
    assert_eq!(bytes(&path), original);
}

#[tokio::test]
async fn takeover_requires_disk_room_for_the_database_and_wal() {
    struct Free(u64);
    impl FreeSpace for Free {
        fn free_bytes(&self, _: &Path) -> std::io::Result<u64> {
            Ok(self.0)
        }
    }

    let (cache, space) = (TempDir::new().unwrap(), space());
    let service = service(&cache).await;
    let path = service.cache_path(&space, DB);
    left_behind(&path, true);
    let original = bytes(&path);
    let service = service.with_durability(DurabilityPolicy {
        min_free_bytes: 4096,
        free_space: Arc::new(Free(4096 + original[0].as_ref().unwrap().len() as u64)),
        ..Default::default()
    });
    let refused = run(&service, &space, COUNT).await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );
    assert_eq!(bytes(&path), original);
    assert!(service
        .artifact_repository
        .load_meta("sql", &space.to_string(), DB)
        .await
        .unwrap()
        .is_none());
}

/// `/invoke` holds these futures whatever it is asked for, so what opening a
/// database takes must not be part of them: debug builds copy them on the
/// 2 MiB test thread stack several times over.
#[tokio::test]
async fn opening_a_database_stays_out_of_the_callers_future() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let service = service(&cache).await;
    let handle = std::mem::size_of_val(&service.handle(&space, DB));
    let export = std::mem::size_of_val(&service.export_file(&space, DB));
    assert!(handle <= 4 * 1024, "SqlService::handle: {handle} bytes");
    assert!(
        export <= 6 * 1024,
        "SqlService::export_file: {export} bytes"
    );
}

/// A failed first save must not discard a file that arrived while the
/// unsaved actor was still in memory.
#[tokio::test]
async fn discarding_an_unsaved_database_leaves_a_file_alone() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let path = service(&cache).await.cache_path(&space, DB);
    let original = Arc::new(Mutex::new(None));
    let real = empty_repository().await;
    let (repo, saves) = at_save(
        real.clone(),
        Box::new({
            let (path, original) = (path.clone(), original.clone());
            move || {
                assert!(!path.exists());
                left_behind(&path, true);
                *original.lock().unwrap() = Some(bytes(&path));
                Box::pin(async { Err(DatabaseArtifactError::LifecycleUnavailable) })
            }
        }),
    );
    let service = service_with(&cache, repo);
    let refused = run(&service, &space, "CREATE TABLE u(i INTEGER)").await;
    assert!(matches!(refused, Err(SqlError::Unavailable)), "{refused:?}");
    assert_eq!(saves.load(Ordering::SeqCst), 1);
    assert_eq!(Some(bytes(&path)), *original.lock().unwrap());
    assert!(!service
        .databases
        .contains_key(&(space.to_string(), DB.into())));

    let reopened = service_with(&cache, real);
    assert_eq!(rows(&reopened, &space).await, 1);
    stop(&reopened, &space, DB).await;
}

/// Before its first save, a database leaves no file, so a crash there leaves
/// nothing that could be taken for the only copy later. After it, a database
/// above the memory threshold has one.
#[tokio::test]
async fn an_unsaved_first_write_leaves_no_file() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let path: Arc<Mutex<Option<PathBuf>>> = Arc::default();
    let seen: Arc<Mutex<Vec<bool>>> = Arc::default();
    let service = SqlService::new(
        cache.path().to_string_lossy().into_owned(),
        0, // the smallest database moves to a file
        empty_repository().await,
    )
    .with_durability(DurabilityPolicy {
        seams: CommitSeams {
            // The write is committed locally, and nothing is saved yet.
            before_response: Some(Arc::new({
                let (path, seen) = (path.clone(), seen.clone());
                move || {
                    let path = path.lock().unwrap().clone().unwrap();
                    seen.lock().unwrap().push(path.exists());
                }
            })),
            ..Default::default()
        },
        ..Default::default()
    });
    *path.lock().unwrap() = Some(service.cache_path(&space, DB));

    run(&service, &space, "CREATE TABLE t(i INTEGER)")
        .await
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), [false], "a file before the save");
    assert!(service.cache_path(&space, DB).exists());
    run(&service, &space, "INSERT INTO t VALUES (7)")
        .await
        .unwrap();
    assert_eq!(rows(&service, &space).await, 1);
    stop(&service, &space, DB).await;
}

/// A first save that fails leaves no file either, and the next write starts
/// from an empty database.
#[tokio::test]
async fn a_failed_first_save_leaves_no_file() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let limited =
        SeaOrmDatabaseArtifactRepository::new(empty_node_database().await).with_max_write_bytes(16);
    let service = SqlService::new(
        cache.path().to_string_lossy().into_owned(),
        0,
        Arc::new(limited),
    );
    let refused = run(&service, &space, "CREATE TABLE t(i INTEGER)").await;
    assert!(matches!(refused, Err(SqlError::DatabaseSizeLimit)));
    assert!(!service.cache_path(&space, DB).exists());
    assert!(run(&service, &space, COUNT).await.is_err());
    stop(&service, &space, DB).await;
}

/// Deleting a space removes such a file with everything else of the space.
#[tokio::test]
async fn deleting_a_space_removes_a_file_without_a_saved_copy() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let service = service(&cache).await;
    let path = service.cache_path(&space, DB);
    left_behind(&path, true);
    service.drain_and_evict_space(&space).await.unwrap();
    assert!(!path.parent().unwrap().exists());
}

/// A database that never existed starts empty, also beside what an
/// interrupted removal left, and a file under an old name stays.
#[tokio::test]
async fn a_new_database_starts_empty() {
    let (cache, space) = (TempDir::new().unwrap(), space());
    let service = service(&cache).await;
    let name = SqlService::db_name_from_path(Some("app/data"));
    let path = service.cache_path(&space, &name);
    left_behind(&path, true);
    std::fs::remove_file(&path).unwrap();
    let old = service.cache_path(&space, "data");
    left_behind(&old, false);
    let original = bytes(&old);

    let tables = request("SELECT count(*) FROM sqlite_master");
    let answer = service
        .execute(&space, &name, tables, None, "tinycloud.sql/admin".into())
        .await
        .unwrap();
    let SqlResponse::Query(query) = answer.response else {
        panic!("a query")
    };
    assert!(matches!(query.rows[0][0], SqlValue::Integer(0)));
    assert_eq!(bytes(&old), original);
    stop(&service, &space, &name).await;
}
