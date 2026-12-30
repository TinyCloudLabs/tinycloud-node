//! A database actor beside other programs that use its files.

use std::os::unix::fs::MetadataExt;

use super::*;
use crate::test_support::{process_locks, OutsideProgram};

struct Rig {
    dir: tempfile::TempDir,
    actor: DatabaseHandle,
    written: i64,
}

impl Rig {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let actor = spawn(&dir);
        let mut rig = Self {
            dir,
            actor,
            written: 0,
        };
        execute(&rig.actor, "CREATE TABLE t (v INTEGER)").await;
        rig.write().await;
        rig
    }

    fn main(&self) -> PathBuf {
        self.dir.path().join("space").join("main.db")
    }

    fn wal(&self) -> PathBuf {
        restore::wal_path(&self.main())
    }

    async fn write(&mut self) {
        self.written += 1;
        execute(
            &self.actor,
            &format!("INSERT INTO t VALUES ({})", self.written),
        )
        .await;
    }

    /// What a restore of the saved checkpoint and delta holds.
    async fn assert_restores(&self, checkpoint: &Path) {
        let delta = self
            .actor
            .wal_snapshot(u64::MAX)
            .await
            .unwrap()
            .expect("the WAL of this connection has the later writes");
        let restored = self.dir.path().join("restored.db");
        std::fs::copy(checkpoint, &restored).unwrap();
        std::fs::copy(delta.path(), restore::wal_path(&restored)).unwrap();
        assert_eq!(rows(&restored), self.written);
        for file in [restore::wal_path(&restored), restored] {
            let _ = std::fs::remove_file(file);
        }
    }
}

fn spawn(dir: &tempfile::TempDir) -> DatabaseHandle {
    spawn_actor(
        "space".into(),
        "main".into(),
        dir.path().to_str().unwrap().into(),
        0,
        Arc::new(DashMap::new()),
    )
}

async fn execute(actor: &DatabaseHandle, sql: &str) {
    let request = SqlRequest::Execute {
        schema: None,
        sql: sql.into(),
        params: vec![],
    };
    actor
        .execute(
            request,
            None,
            "tinycloud.sql/admin".into(),
            GrowthPolicy::Allow,
        )
        .await
        .unwrap();
}

fn rows(database: &Path) -> i64 {
    rusqlite::Connection::open(database)
        .unwrap()
        .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_programs_leave_the_wal_of_an_open_database() {
    let mut rig = Rig::new().await;
    let checkpoint = rig.actor.snapshot().await.unwrap();
    assert!(process_locks(&rig.main()), "after a whole copy");
    rig.write().await;
    let inode = std::fs::metadata(rig.wal()).unwrap().ino();

    let mut other = OutsideProgram::start(&rig.main());
    let steps = [
        "SELECT count(*) FROM t",
        "CREATE TABLE theirs (v); INSERT INTO theirs VALUES (1)",
    ];
    for statement in steps {
        assert_eq!(other.tell("open"), "ok");
        assert_eq!(other.tell(statement), "ok");
        rig.write().await;
        // While it is connected, and after it is gone.
        rig.assert_restores(checkpoint.path()).await;
        assert_eq!(other.tell("close"), "ok");
        rig.write().await;
        rig.assert_restores(checkpoint.path()).await;
        assert_eq!(
            std::fs::metadata(rig.wal()).unwrap().ino(),
            inode,
            "the same WAL file"
        );
    }

    let whole = rig.actor.checkpoint().await.unwrap();
    assert!(process_locks(&rig.main()), "after a whole checkpoint");
    let restored = rig.dir.path().join("whole.db");
    std::fs::write(&restored, whole).unwrap();
    assert_eq!(rows(&restored), rig.written);
    rig.actor.shutdown().await.unwrap();
    assert_eq!(rows(&rig.main()), rig.written);
}

/// SQLite locks its WAL index as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_look_at_the_wal_index_keeps_its_locks() {
    let rig = Rig::new().await;
    let index = PathBuf::from(format!("{}-shm", rig.main().display()));
    assert!(process_locks(&index));
    assert!(local_copy::committed_wal_bytes(&rig.main()).unwrap() > 0);
    assert!(process_locks(&index));
}

/// Two actors have the same file open, and one of them closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_actor_that_closes_leaves_the_locks_of_another() {
    let mut rig = Rig::new().await;
    rig.actor.snapshot().await.unwrap();
    let old = std::mem::replace(&mut rig.actor, spawn(&rig.dir));
    rig.write().await;
    rig.actor.snapshot().await.unwrap();
    old.shutdown().await.unwrap();
    assert!(process_locks(&rig.main()));

    let mut other = OutsideProgram::start(&rig.main());
    assert_eq!(other.tell("open"), "ok");
    assert_eq!(other.tell("SELECT count(*) FROM t"), "ok");
    assert_eq!(other.tell("close"), "ok");
    rig.write().await;
    assert!(std::fs::metadata(rig.wal()).unwrap().len() > 0);
    rig.actor.shutdown().await.unwrap();
    assert!(!process_locks(&rig.main()));
    assert_eq!(rows(&rig.main()), rig.written);
}
