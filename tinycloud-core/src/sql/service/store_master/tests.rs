//! TC-1491 P4.2a: the store-master half of the SQL service.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::FutureExt;

use rusqlite::Connection;

use crate::sql::authority::DdlPolicy;
use crate::sql::database::{spawn_actor, GrowthPolicy};
use crate::sql::durability::{CommitSeams, DurabilityPolicy};
use crate::sql::service::SqlService;
use crate::sql::store::key::DbRef;
use crate::sql::store::local::rig::{
    count, fill_wal_past_refuse_bound, insert, query, run, ProbeSink, Rig, DB,
};
use crate::sql::store::local::{
    hash_file, read_seq, seq_path, validate_working_copy, StoreMasterGate, PILOT_CAP_BYTES,
    WAL_BACKSTOP_BYTES, WAL_REFUSE_BYTES, WINDOW_BYTES,
};
use crate::sql::store::mode::ModeError;
use crate::sql::store::policy::SpaceAllowlist;
use crate::sql::store::shadow::metrics::NoopMetrics;
use crate::sql::store::shadow::NoticeBoard;
use crate::sql::types::SqlRequest;
use crate::sql::types::{SqlError, SqlValue};

fn plain() -> DurabilityPolicy {
    DurabilityPolicy::default()
}

fn key(rig: &Rig) -> (String, String) {
    (rig.space.to_string(), DB.to_string())
}

/// The counter and the row count of a database image copied at an instant, as
/// SQLite recovers them on the next open (a crash at that instant). The
/// counter is the image's seq file.
fn recovered(dir: &Path) -> (u64, i64) {
    let main = dir.join("main.db");
    let rows = Connection::open(&main)
        .unwrap()
        .query_row("SELECT count(*) FROM items", [], |r| r.get(0))
        .unwrap();
    (read_seq(&main).unwrap(), rows)
}

/// Copy the main file, the WAL and the seq file of `main` into `dir`, the way
/// a crash at this instant leaves them.
fn crash_image(main: &Path, dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::copy(main, dir.join("main.db")).unwrap();
    let wal = PathBuf::from(format!("{}-wal", main.display()));
    if wal.exists() {
        std::fs::copy(&wal, dir.join("main.db-wal")).unwrap();
    }
    std::fs::copy(seq_path(main), dir.join("main.db.seq")).unwrap();
}

type Images = Arc<Mutex<Vec<(&'static str, PathBuf)>>>;

/// A policy whose two commit seams take a crash image each: `before` runs
/// after the write's statements and its counter bump, immediately before
/// COMMIT; `after` runs immediately after it.
fn crash_policy(rig: &Rig, out: &Path) -> (DurabilityPolicy, Images) {
    let taken = Arc::new(Mutex::new(Vec::<(&'static str, PathBuf)>::new()));
    let n = Arc::new(AtomicUsize::new(0));
    let snapshot = |label: &'static str| {
        let main = rig.main_path();
        let (out, taken, n) = (out.to_path_buf(), taken.clone(), n.clone());
        Arc::new(move || {
            let dir = out.join(format!("{}-{label}", n.fetch_add(1, Ordering::SeqCst)));
            crash_image(&main, &dir);
            taken.lock().unwrap().push((label, dir));
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let policy = DurabilityPolicy {
        seams: CommitSeams {
            before_commit: Some(snapshot("before")),
            after_commit: Some(snapshot("after")),
            ..CommitSeams::default()
        },
        ..DurabilityPolicy::default()
    };
    (policy, taken)
}

/// A rig whose working copy is a crash image: the main file, WAL and seq file
/// are put in place as they were, nothing else (no shm, no hydration).
async fn rig_from_image(name: &str, image: &Path) -> Rig {
    let rig = Rig::new(name).await;
    let main = rig.main_path();
    std::fs::create_dir_all(main.parent().unwrap()).unwrap();
    std::fs::copy(image.join("main.db"), &main).unwrap();
    if image.join("main.db-wal").exists() {
        std::fs::copy(image.join("main.db-wal"), rig.wal_path()).unwrap();
    }
    std::fs::copy(image.join("main.db.seq"), seq_path(&main)).unwrap();
    rig.make_store_master().await;
    rig
}

#[tokio::test]
async fn every_write_counts_once_and_a_read_does_not() {
    let rig = Rig::new("seq-counts").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let sink = Arc::new(ProbeSink::default());
    let service = rig.service_with_copy_cap(sink.clone(), plain(), 256 * 1024 * 1024);

    insert(&service, &rig.space, "a").await.unwrap();
    insert(&service, &rig.space, "b").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 2);
    insert(&service, &rig.space, "c").await.unwrap();

    let seqs: Vec<i64> = sink.notices().iter().map(|n| n.seq).collect();
    assert_eq!(
        seqs,
        [11, 12, 13],
        "one notice per write, none for the read"
    );
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 13);
}

#[tokio::test]
async fn a_rejected_write_leaves_the_counter_and_the_data_alone() {
    let rig = Rig::new("seq-rollback").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let sink = Arc::new(ProbeSink::default());
    let service = rig.service_with_copy_cap(sink.clone(), plain(), 256 * 1024 * 1024);

    insert(&service, &rig.space, "a").await.unwrap();
    // NOT NULL violation: the statement fails, the transaction rolls back.
    assert!(
        run(&service, &rig.space, "INSERT INTO items (v) VALUES (NULL)")
            .await
            .is_err()
    );
    // A batch whose last statement fails undoes the ones before it too.
    assert!(run(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES ('x'); INSERT INTO items (v) VALUES (NULL)"
    )
    .await
    .is_err());

    assert_eq!(count(&service, &rig.space).await, 1);
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 11);
    insert(&service, &rig.space, "b").await.unwrap();
    assert_eq!(
        sink.notices().last().map(|n| n.seq),
        Some(12),
        "the failed writes consumed no seq"
    );
}

#[tokio::test]
async fn a_restart_continues_the_counter_and_never_reissues_a_seq() {
    let rig = Rig::new("seq-restart").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let first = Arc::new(ProbeSink::default());
    {
        let service = rig.service(first.clone(), plain());
        for v in ["a", "b", "c"] {
            insert(&service, &rig.space, v).await.unwrap();
        }
    }
    // A new service on the same directory: new actor, new registry, nothing
    // carried in memory (the process died).
    let second = Arc::new(ProbeSink::default());
    let service = rig.service(second.clone(), plain());
    assert_eq!(
        count(&service, &rig.space).await,
        3,
        "acknowledged writes are all there"
    );
    insert(&service, &rig.space, "d").await.unwrap();

    let mut all: Vec<i64> = first.notices().iter().map(|n| n.seq).collect();
    all.extend(second.notices().iter().map(|n| n.seq));
    assert_eq!(all, [11, 12, 13, 14], "contiguous, each seq issued once");
}

#[tokio::test]
async fn the_counter_is_bumped_and_on_disk_before_its_write_commits() {
    // (1) The order. At the before-commit seam the seq file already holds the
    // write's number while the write is not yet in the database; at the
    // after-commit seam both are. The fsync itself is a `sync_data` in
    // `bump_seq` (read from the code, not observable from here).
    let rig = Rig::new("seq-order").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;

    let seen = Arc::new(Mutex::new(Vec::<(&'static str, u64)>::new()));
    let probe = |label: &'static str| {
        let (main, seen) = (rig.main_path(), seen.clone());
        Arc::new(move || {
            let rows: i64 = Connection::open(&main)
                .unwrap()
                .query_row("SELECT count(*) FROM items", [], |r| r.get(0))
                .unwrap();
            seen.lock()
                .unwrap()
                .push((label, read_seq(&main).unwrap() * 1000 + rows as u64));
        }) as Arc<dyn Fn() + Send + Sync>
    };
    let policy = DurabilityPolicy {
        seams: CommitSeams {
            before_commit: Some(probe("before")),
            after_commit: Some(probe("after")),
            ..CommitSeams::default()
        },
        ..DurabilityPolicy::default()
    };
    let service = rig.service(Arc::new(ProbeSink::default()), policy);
    for v in ["a", "b"] {
        insert(&service, &rig.space, v).await.unwrap();
    }
    // counter * 1000 + rows visible to another connection
    assert_eq!(
        *seen.lock().unwrap(),
        [
            ("before", 11_000), // bumped to 11, no row yet
            ("after", 11_001),  // committed
            ("before", 12_001),
            ("after", 12_002),
        ]
    );
}

#[tokio::test]
async fn a_crash_after_the_bump_and_before_the_write_commits_leaves_a_gap_and_no_reuse() {
    let rig = Rig::new("seq-crash-gap").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let out = tempfile::tempdir().unwrap();
    let (policy, taken) = crash_policy(&rig, out.path());
    let service = rig.service(Arc::new(ProbeSink::default()), policy);
    for v in ["a", "b", "c"] {
        insert(&service, &rig.space, v).await.unwrap();
    }
    assert_eq!(count(&service, &rig.space).await, 3);

    let taken = taken.lock().unwrap().clone();
    assert_eq!(
        taken.len(),
        6,
        "a before and an after per write, none for the read"
    );
    let before: Vec<&PathBuf> = taken
        .iter()
        .filter(|(l, _)| *l == "before")
        .map(|(_, d)| d)
        .collect();
    for (i, dir) in before.iter().enumerate() {
        let write = i as u64 + 1;
        // The write is not there; its number already is: one ahead, a gap.
        assert_eq!(
            recovered(dir),
            (10 + write, write as i64 - 1),
            "crash before commit {write}"
        );
    }

    // Restart on the second crash image (rows a; counter already at 12). The
    // next write must not be numbered 12: that number was taken by the write
    // that never committed. It gets 13.
    let restarted = rig_from_image("seq-crash-gap-restart", before[1]).await;
    let sink = Arc::new(ProbeSink::default());
    let service = restarted.service(sink.clone(), plain());
    assert_eq!(count(&service, &restarted.space).await, 1);
    insert(&service, &restarted.space, "next").await.unwrap();
    assert_eq!(sink.notices().last().unwrap().seq, 13, "12 is not reissued");
    assert_eq!(count(&service, &restarted.space).await, 2);
    assert_eq!(validate_working_copy(&restarted.main_path()).unwrap(), 13);
}

#[tokio::test]
async fn a_crash_after_the_commit_has_the_data_and_its_counter_together() {
    let rig = Rig::new("seq-crash-after").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let out = tempfile::tempdir().unwrap();
    let (policy, taken) = crash_policy(&rig, out.path());
    let service = rig.service(Arc::new(ProbeSink::default()), policy);
    for v in ["a", "b", "c"] {
        insert(&service, &rig.space, v).await.unwrap();
    }
    let after: Vec<PathBuf> = taken
        .lock()
        .unwrap()
        .iter()
        .filter(|(l, _)| *l == "after")
        .map(|(_, d)| d.clone())
        .collect();
    assert_eq!(after.len(), 3);
    for (i, dir) in after.iter().enumerate() {
        let write = i as u64 + 1;
        assert_eq!(
            recovered(dir),
            (10 + write, write as i64),
            "crash after commit {write}"
        );
    }
    // And a restart on one of them continues from its counter.
    let restarted = rig_from_image("seq-crash-after-restart", &after[1]).await;
    let sink = Arc::new(ProbeSink::default());
    let service = restarted.service(sink.clone(), plain());
    insert(&service, &restarted.space, "next").await.unwrap();
    assert_eq!(sink.notices().last().unwrap().seq, 13);
    assert_eq!(count(&service, &restarted.space).await, 3);
}

#[tokio::test]
async fn a_crash_in_the_middle_of_a_write_leaves_the_data_as_it_was_and_no_reuse() {
    let rig = Rig::new("seq-crash-mid").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let out = tempfile::tempdir().unwrap();
    let (policy, taken) = crash_policy(&rig, out.path());
    let service = rig.service(Arc::new(ProbeSink::default()), policy);
    insert(&service, &rig.space, "small").await.unwrap();

    // A write larger than the page cache: its pages are in the WAL before it
    // commits, so the image taken just before COMMIT holds uncommitted frames
    // (a crash in the middle of the write).
    run(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES (zeroblob(6000000))",
    )
    .await
    .unwrap();
    let taken = taken.lock().unwrap().clone();
    let (label, mid) = &taken[2];
    assert_eq!(*label, "before");
    let committed_wal = std::fs::metadata(taken[1].1.join("main.db-wal"))
        .unwrap()
        .len();
    let mid_wal = std::fs::metadata(mid.join("main.db-wal")).unwrap().len();
    assert!(
        mid_wal > committed_wal + 1_000_000,
        "the write's pages are already in the WAL ({mid_wal} vs {committed_wal})"
    );
    // Recovery drops the uncommitted frames: one row, the counter one ahead.
    assert_eq!(recovered(mid), (12, 1));

    // A restart numbers its next write 13.
    let restarted = rig_from_image("seq-crash-mid-restart", mid).await;
    let sink = Arc::new(ProbeSink::default());
    let service = restarted.service(sink.clone(), plain());
    insert(&service, &restarted.space, "next").await.unwrap();
    assert_eq!(sink.notices().last().unwrap().seq, 13);
    assert_eq!(count(&service, &restarted.space).await, 2);
}

#[tokio::test]
async fn the_seq_a_notice_carries_is_read_from_the_seq_file() {
    // (2) The revision handed on comes from the file, not from memory: a
    // counter moved from outside is what the next notice reports.
    let rig = Rig::new("seq-from-file").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let sink = Arc::new(ProbeSink::default());
    let service = rig.service_with_copy_cap(sink.clone(), plain(), 256 * 1024 * 1024);
    insert(&service, &rig.space, "a").await.unwrap();
    assert_eq!(sink.notices().last().unwrap().seq, 11);

    for _ in 0..3 {
        crate::sql::store::local::bump_seq(&rig.main_path()).unwrap();
    }
    insert(&service, &rig.space, "b").await.unwrap();
    assert_eq!(sink.notices().last().unwrap().seq, 15);
}

#[tokio::test]
async fn closing_an_idle_actor_neither_checkpoints_nor_deletes_the_wal() {
    let rig = Rig::new("idle-exit").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&service, &rig.space, "a").await.unwrap();
    insert(&service, &rig.space, "b").await.unwrap();

    let main_before = hash_file(&rig.main_path()).unwrap();
    let wal_before = std::fs::read(rig.wal_path()).unwrap();
    assert!(!wal_before.is_empty());
    // What the idle timeout does: the actor leaves and drops its connection.
    let handle = service.databases.get(&key(&rig)).unwrap().clone();
    handle.shutdown().await.unwrap();

    assert_eq!(hash_file(&rig.main_path()).unwrap(), main_before);
    assert_eq!(std::fs::read(rig.wal_path()).unwrap(), wal_before);
    // The next request restarts the actor on the same files.
    assert_eq!(count(&service, &rig.space).await, 2);
}

#[tokio::test]
async fn a_store_master_database_never_touches_the_postgres_artifact() {
    let rig = Rig::new("no-pg").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&service, &rig.space, "a").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 1);
    service.export(&rig.space, DB).await.unwrap();

    use crate::database_artifacts::DatabaseArtifactRepository;
    assert!(rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_missing_working_copy_is_unavailable_and_is_never_created() {
    let rig = Rig::new("no-file").await;
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    assert!(matches!(
        insert(&service, &rig.space, "a").await,
        Err(SqlError::Unavailable)
    ));
    assert!(matches!(
        query(&service, &rig.space, "SELECT 1").await,
        Err(SqlError::Unavailable)
    ));
    assert!(!rig.main_path().exists(), "nothing was created or hydrated");
}

/// Below `memory_threshold` a database is in memory: it has no file at all and
/// its only durability is the Postgres artifact. Routed to the store-master
/// path it is refused (`Unavailable`), exactly like a lost working copy: the
/// path never creates, hydrates or seeds a file, so the artifact is neither
/// read into a file nor changed. Cutting such a database over has to CREATE
/// the working copy first (design 5.5).
#[tokio::test]
async fn an_in_memory_database_under_a_store_master_gate_is_refused_and_never_materialised() {
    use crate::database_artifacts::DatabaseArtifactRepository;
    let rig = Rig::new("in-memory").await;
    let below_the_threshold = u64::MAX;
    {
        // Postgres master, small database: served in memory, saved as an artifact.
        let postgres_master = SqlService::new(rig.base(), below_the_threshold, rig.repo.clone())
            .with_durability(plain());
        run(
            &postgres_master,
            &rig.space,
            "CREATE TABLE items (v TEXT NOT NULL)",
        )
        .await
        .unwrap();
        insert(&postgres_master, &rig.space, "a").await.unwrap();
    }
    assert!(
        !rig.main_path().exists(),
        "an in-memory database has no file"
    );
    let saved = rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap();
    assert!(saved.is_some(), "its only copy is the Postgres artifact");

    rig.make_store_master().await;
    let service = SqlService::new(rig.base(), below_the_threshold, rig.repo.clone())
        .with_durability(plain())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(rig.gate());
    assert!(matches!(
        insert(&service, &rig.space, "b").await,
        Err(SqlError::Unavailable)
    ));
    assert!(matches!(
        query(&service, &rig.space, "SELECT count(*) FROM items").await,
        Err(SqlError::Unavailable)
    ));
    assert!(!rig.main_path().exists(), "no file was created or hydrated");
    assert_eq!(
        rig.repo
            .load_meta("sql", &rig.space.to_string(), DB)
            .await
            .unwrap(),
        saved,
        "the Postgres artifact was not touched"
    );
}

#[tokio::test]
async fn a_file_without_the_counter_is_refused_not_adopted() {
    let rig = Rig::new("no-counter").await;
    let path = rig.main_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE items (v TEXT NOT NULL)")
        .unwrap();
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    assert!(insert(&service, &rig.space, "a").await.is_err());
}

#[tokio::test]
async fn a_user_table_with_the_old_counters_name_is_an_ordinary_table() {
    // The counter is not in the database, so no name is the node's.
    let rig = Rig::new("no-reserved").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let sink = Arc::new(ProbeSink::default());
    let service = rig.service_with_copy_cap(sink.clone(), plain(), 256 * 1024 * 1024);
    insert(&service, &rig.space, "a").await.unwrap();

    run(
        &service,
        &rig.space,
        "CREATE TABLE tinycloud_internal_store_seq (id INTEGER PRIMARY KEY, seq INTEGER)",
    )
    .await
    .unwrap();
    run(
        &service,
        &rig.space,
        "INSERT INTO tinycloud_internal_store_seq VALUES (1, 99)",
    )
    .await
    .unwrap();
    run(
        &service,
        &rig.space,
        "UPDATE tinycloud_internal_store_seq SET seq = 1000",
    )
    .await
    .unwrap();
    // Three more writes, counted by the file and by nothing the user holds.
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 14);
    assert_eq!(sink.notices().last().unwrap().seq, 14);
}

#[tokio::test]
async fn user_sql_cannot_reach_or_replace_the_seq_file() {
    // The seq file is not a database the user can open or write: ATTACH and
    // VACUUM INTO (the two ways SQL names a file) are refused, whatever the
    // ability, and the file is byte for byte as it was.
    let rig = Rig::new("seq-unreachable").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&service, &rig.space, "a").await.unwrap();
    let seq = seq_path(&rig.main_path());
    let before = std::fs::read(&seq).unwrap();
    let name = seq.display();
    let relative = seq.file_name().unwrap().to_string_lossy().to_string();

    for sql in [
        format!("ATTACH DATABASE '{name}' AS s"),
        format!("ATTACH '{relative}' AS s"),
        format!("VACUUM INTO '{name}'"),
        format!("VACUUM main INTO '{name}'"),
        format!("VACUUM INTO '{relative}'"),
    ] {
        let result = run(&service, &rig.space, &sql).await;
        let queried = query(&service, &rig.space, &sql).await;
        assert!(
            result.is_err() && queried.is_err(),
            "{sql}: {result:?} {queried:?}"
        );
        assert_eq!(std::fs::read(&seq).unwrap(), before, "{sql}");
    }
    insert(&service, &rig.space, "b").await.unwrap();
    assert_eq!(read_seq(&rig.main_path()).unwrap(), 12);
}

#[tokio::test]
async fn no_database_or_space_name_makes_a_path_that_is_another_ones_seq_file() {
    // A database's seq file is `<name>.db.seq`; every file of a database is
    // `<name>.db`, `<name>.db-wal`, `<name>.db-shm` or `<name>.db.seq`, so
    // these four never meet across names, however the names are built.
    let rig = Rig::new("seq-names").await;
    let names = [
        "x",
        "x.db",
        "x.db.seq",
        "x.seq",
        "x-wal",
        "x.db-wal",
        "x.db-shm",
        "x.db.db",
        "x.db.db.seq",
        "main",
        "main.db",
    ];
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    let mut seen = std::collections::HashMap::new();
    for name in names {
        let (main, wal) = service.local_paths(&rig.space, name);
        let shm = PathBuf::from(format!("{}-shm", main.display()));
        let seq = seq_path(&main);
        for (kind, path) in [("main", main), ("wal", wal), ("shm", shm), ("seq", seq)] {
            if let Some(other) = seen.insert(path.clone(), format!("{name} {kind}")) {
                panic!("{} is both {other} and {name} {kind}", path.display());
            }
        }
        // And always beside its database, never in another directory.
        assert_eq!(
            seq_path(&service.local_paths(&rig.space, name).0).parent(),
            service.local_paths(&rig.space, name).0.parent()
        );
    }
    assert_eq!(seen.len(), names.len() * 4);
}

#[tokio::test]
async fn a_missing_or_damaged_seq_file_refuses_every_write_and_is_never_reset() {
    // The two files disagree about whether the database exists: a main file
    // with no usable seq file. Every write is refused and rolled back, a
    // cold start refuses to open the database at all, and nothing is
    // recreated, repaired or reset to a number: the file stays as found.
    let rig = Rig::new("seq-damaged").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&service, &rig.space, "a").await.unwrap();
    let seq = seq_path(&rig.main_path());
    let good = std::fs::read(&seq).unwrap();

    for damage in [Some(vec![0u8; 5]), Some(vec![0u8; 16]), None] {
        match &damage {
            Some(bytes) => std::fs::write(&seq, bytes).unwrap(),
            None => std::fs::remove_file(&seq).unwrap(),
        }
        assert!(
            insert(&service, &rig.space, "x").await.is_err(),
            "a running actor, {damage:?}"
        );
        let cold = rig.service(Arc::new(ProbeSink::default()), plain());
        assert!(
            insert(&cold, &rig.space, "x").await.is_err(),
            "cold, {damage:?}"
        );
        assert!(query(&cold, &rig.space, "SELECT count(*) FROM items")
            .await
            .is_err());
        match &damage {
            Some(bytes) => assert_eq!(&std::fs::read(&seq).unwrap(), bytes),
            None => assert!(!seq.exists(), "never recreated"),
        }
    }

    // Put the real file back: nothing was committed meanwhile, and the
    // counter carries on from where it was.
    std::fs::write(&seq, &good).unwrap();
    assert_eq!(count(&service, &rig.space).await, 1);
    insert(&service, &rig.space, "b").await.unwrap();
    assert_eq!(read_seq(&rig.main_path()).unwrap(), 12);
}

#[tokio::test]
async fn without_a_gate_or_a_mode_row_a_database_is_served_as_before() {
    use crate::database_artifacts::DatabaseArtifactRepository;

    // No gate at all (the default): the reserved prefix is an ordinary name
    // and the durable artifact is Postgres's.
    let rig = Rig::new("pg-default").await;
    let service = SqlService::new(rig.base(), 0, rig.repo.clone()).with_ddl_policy(DdlPolicy::Log);
    run(
        &service,
        &rig.space,
        "CREATE TABLE tinycloud_internal_mine (a INTEGER)",
    )
    .await
    .unwrap();
    run(
        &service,
        &rig.space,
        "INSERT INTO tinycloud_internal_mine (a) VALUES (1)",
    )
    .await
    .unwrap();
    assert!(rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .is_some());

    // A gate whose rows say nothing about this database: the same.
    let rig = Rig::new("pg-gated").await;
    let service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_ddl_policy(DdlPolicy::Log)
        .with_store_master_gate(rig.gate());
    run(
        &service,
        &rig.space,
        "CREATE TABLE tinycloud_internal_mine (a INTEGER)",
    )
    .await
    .unwrap();
    assert!(matches!(
        query(
            &service,
            &rig.space,
            "SELECT count(*) FROM tinycloud_internal_mine"
        )
        .await
        .unwrap()[0][0],
        SqlValue::Integer(0)
    ));
    assert!(rig
        .repo
        .load_meta("sql", &rig.space.to_string(), DB)
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn the_byte_window_is_reported_with_each_commit_and_marks_the_database_urgent() {
    let rig = Rig::new("window").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let board = Arc::new(NoticeBoard::new(
        SpaceAllowlist::new([rig.space.to_string()]),
        Arc::new(NoopMetrics),
    ));
    let service = rig.service(board.clone(), plain());

    insert(&service, &rig.space, "small").await.unwrap();
    assert!(
        board.take_urgent().is_empty(),
        "a small write is not urgent"
    );
    let head = board.take().remove(&key(&rig)).unwrap();
    assert_eq!(head.revision, 11);
    assert_eq!(head.cid, hash_file(&rig.main_path()).unwrap());

    // One write that carries more than the 8 MiB window into the WAL.
    let big = (WINDOW_BYTES + 1024 * 1024) as i64;
    run(
        &service,
        &rig.space,
        &format!("INSERT INTO items (v) VALUES (zeroblob({big}))"),
    )
    .await
    .unwrap();
    assert!(board.take_urgent().contains(&key(&rig)));
    assert_eq!(board.take().remove(&key(&rig)).unwrap().revision, 12);
}

#[tokio::test]
async fn a_temp_table_cannot_stand_in_for_the_counter() {
    let rig = Rig::new("temp-shadow").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let sink = Arc::new(ProbeSink::default());
    let service = rig.service_with_copy_cap(sink.clone(), plain(), 256 * 1024 * 1024);
    insert(&service, &rig.space, "a").await.unwrap();

    // The exact statements of the review: temp.x holds a made-up seq of 3 and
    // is renamed to the counter's name, so an unqualified lookup would find it.
    let _ = run(
        &service,
        &rig.space,
        "CREATE TEMP TABLE x(id INTEGER PRIMARY KEY, seq INTEGER)",
    )
    .await;
    let _ = run(&service, &rig.space, "INSERT INTO temp.x VALUES(1,3)").await;
    // With the counter in its own file this statement is just a rename of a
    // temp table; it is neither refused nor able to reach the counter.
    let _ = run(
        &service,
        &rig.space,
        "ALTER TABLE temp.x RENAME TO tinycloud_internal_store_seq",
    )
    .await;
    insert(&service, &rig.space, "b").await.unwrap();

    // Statements that only touch temp tables are not counted, so a notice can
    // repeat a seq; none may carry temp's 3, and the last is the second write.
    let seqs: Vec<i64> = sink.notices().iter().map(|n| n.seq).collect();
    assert!(seqs.iter().all(|s| (11..=12).contains(s)), "{seqs:?}");
    assert_eq!(
        seqs.last(),
        Some(&12),
        "the file's counter, whatever temp holds"
    );
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 12);
}

#[tokio::test]
async fn a_write_at_the_top_of_the_counter_is_refused_and_the_file_still_opens() {
    let rig = Rig::new("seq-top").await;
    rig.create_working_copy(i64::MAX as u64 - 1);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    insert(&service, &rig.space, "a").await.unwrap();
    assert!(insert(&service, &rig.space, "b").await.is_err());
    assert_eq!(
        count(&service, &rig.space).await,
        1,
        "the refused write left no row"
    );
    assert_eq!(
        validate_working_copy(&rig.main_path()).unwrap(),
        i64::MAX as u64
    );
}

#[tokio::test]
async fn a_write_is_refused_once_the_wal_holds_64_mib_and_resumes_after_a_rotation() {
    let rig = Rig::new("wal-refuse").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    // A reader holding an old snapshot keeps the checkpoint busy, so the
    // commit path's backstop rotation cannot truncate (and does not fail the
    // write that asked for it). Nothing else drains this WAL: no uploader.
    insert(&service, &rig.space, "first").await.unwrap();
    let reader = Connection::open(rig.main_path()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM items")
        .unwrap();
    fill_wal_past_refuse_bound(&service, &rig.space).await;
    assert!(std::fs::metadata(rig.wal_path()).unwrap().len() >= WAL_REFUSE_BYTES);

    let refused = insert(&service, &rig.space, "more").await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );
    assert_eq!(count(&service, &rig.space).await, 2, "reads still work");
    let refused_at = validate_working_copy(&rig.main_path()).unwrap();

    drop(reader);
    let handle = service.local_handle(&rig.space, DB).await.unwrap();
    handle.rotate().await.unwrap();
    insert(&service, &rig.space, "after").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 3);
    assert!(
        validate_working_copy(&rig.main_path()).unwrap() > refused_at,
        "the refused write did not count"
    );
}

#[tokio::test]
async fn the_wal_a_refused_write_folds_in_stays_in_the_backlog_until_published() {
    let rig = Rig::new("wal-refuse-backlog").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    let key = key(&rig);

    // The reader keeps the commit path's backstop from truncating the big
    // write's WAL; it is gone by the next write, so that write's refusal
    // rotates.
    insert(&service, &rig.space, "first").await.unwrap();
    let reader = Connection::open(rig.main_path()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM items")
        .unwrap();
    fill_wal_past_refuse_bound(&service, &rig.space).await;
    drop(reader);
    let refused = insert(&service, &rig.space, "more").await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::metadata(rig.wal_path()).unwrap().len(),
        0,
        "the refusal's own rotation emptied the WAL"
    );

    // Nothing was published: the folded bytes are still owed to the store,
    // by size and by age.
    let now = std::time::Instant::now();
    assert!(service
        .local
        .backlog_exceeded(&key, now, std::time::Duration::ZERO, WAL_REFUSE_BYTES));
    assert!(service.local.backlog_exceeded(
        &key,
        now + std::time::Duration::from_secs(1),
        std::time::Duration::from_millis(1),
        0
    ));
    let handle = service.local_handle(&rig.space, DB).await.unwrap();
    assert_eq!(handle.take_refusal_rotation(), None, "taken once");

    // A publish at or past the rotation covers them.
    let seq = validate_working_copy(&rig.main_path()).unwrap();
    let cid = service
        .local
        .checkpoint_cid(&key, &rig.main_path())
        .unwrap();
    service.local.set_published(&key, &cid, seq);
    assert!(!service.local.backlog_exceeded(
        &key,
        std::time::Instant::now(),
        std::time::Duration::ZERO,
        1
    ));
}

/// Free space that can be taken away: a `DiskHeadroom` refusal that has
/// nothing to do with the WAL.
struct Room(AtomicBool);

impl crate::sql::durability::FreeSpace for Room {
    fn free_bytes(&self, _: &Path) -> std::io::Result<u64> {
        Ok(if self.0.load(Ordering::SeqCst) {
            u64::MAX / 2
        } else {
            0
        })
    }
}

#[tokio::test]
async fn a_refusal_below_the_wal_bound_does_not_rotate() {
    let rig = Rig::new("refuse-no-room").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let room = Arc::new(Room(AtomicBool::new(true)));
    let policy = DurabilityPolicy {
        min_free_bytes: 1 << 20,
        free_space: room.clone(),
        ..plain()
    };
    let service = rig.service(Arc::new(ProbeSink::default()), policy);
    insert(&service, &rig.space, "a").await.unwrap();
    insert(&service, &rig.space, "b").await.unwrap();
    let seq = validate_working_copy(&rig.main_path()).unwrap();
    let wal = std::fs::metadata(rig.wal_path()).unwrap().len();
    assert!(wal > 0);

    // The disk has no room: the write is refused for that, far below the
    // WAL bound. A rotation here would republish the whole file and spend a
    // second seq for nothing; the refused write's own count is the only one.
    room.0.store(false, Ordering::SeqCst);
    let refused = insert(&service, &rig.space, "c").await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );
    assert_eq!(
        validate_working_copy(&rig.main_path()).unwrap(),
        seq + 1,
        "the refused write's own count, and no rotation on top of it"
    );
    assert_eq!(
        std::fs::metadata(rig.wal_path()).unwrap().len(),
        wal,
        "the WAL was not truncated"
    );

    room.0.store(true, Ordering::SeqCst);
    insert(&service, &rig.space, "d").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 3);
}

/// A refusal at the bound while a reader holds the checkpoint: the actor
/// tries to rotate, and that is the only attempt. The service does not rotate
/// again behind it, or the counter would move twice for one refusal.
#[tokio::test]
async fn a_refusal_with_the_checkpoint_busy_moves_the_counter_once() {
    let rig = Rig::new("refuse-busy-once").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&service, &rig.space, "first").await.unwrap();
    let reader = Connection::open(rig.main_path()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM items")
        .unwrap();
    fill_wal_past_refuse_bound(&service, &rig.space).await;

    let before = validate_working_copy(&rig.main_path()).unwrap();
    let refused = insert(&service, &rig.space, "refused").await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );
    assert_eq!(
        validate_working_copy(&rig.main_path()).unwrap(),
        before + 1,
        "one refusal, one rotation attempt, one bump"
    );
    drop(reader);
}

/// The actor clears the bound by itself: asked directly, with no service
/// around it, a refused write has rotated by the time it answers.
#[tokio::test]
async fn the_actor_rotates_after_a_refusal_with_no_service_behind_it() {
    let rig = Rig::new("actor-rotates").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&service, &rig.space, "first").await.unwrap();
    let reader = Connection::open(rig.main_path()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM items")
        .unwrap();
    fill_wal_past_refuse_bound(&service, &rig.space).await;
    drop(reader);

    let handle = service.local_handle(&rig.space, DB).await.unwrap();
    let refused = handle
        .execute_authorized(
            SqlRequest::Execute {
                sql: "INSERT INTO items (v) VALUES ('x')".into(),
                params: vec![],
                schema: None,
            },
            None,
            "tinycloud.sql/admin".into(),
            GrowthPolicy::Allow,
        )
        .await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::metadata(rig.wal_path()).unwrap().len(),
        0,
        "the actor's own rotation truncated the WAL"
    );
}

/// A gate with a mode per database name, and a switch that makes every read
/// of it fail.
#[derive(Default)]
struct SwitchGate {
    modes: Mutex<HashMap<String, bool>>,
    down: AtomicBool,
}

impl SwitchGate {
    fn with(modes: &[(&str, bool)]) -> Arc<Self> {
        Arc::new(Self {
            modes: Mutex::new(modes.iter().map(|(n, m)| (n.to_string(), *m)).collect()),
            down: AtomicBool::new(false),
        })
    }
    fn set(&self, name: &str, mode: bool) {
        self.modes.lock().unwrap().insert(name.to_string(), mode);
    }
    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }
}

#[async_trait]
impl StoreMasterGate for SwitchGate {
    async fn is_store_master(&self, db: &DbRef<'_>) -> Result<bool, ModeError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(ModeError::Db("the control database is down".into()));
        }
        Ok(*self.modes.lock().unwrap().get(db.db_id).unwrap_or(&false))
    }
    async fn store_master_databases(
        &self,
    ) -> Result<Vec<crate::sql::store::shadow::DbKey>, ModeError> {
        Ok(Vec::new())
    }
}

fn switched(rig: &Rig, sink: Arc<ProbeSink>, gate: Arc<SwitchGate>) -> SqlService {
    SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_ddl_policy(DdlPolicy::Log)
        .with_shadow(sink)
        .with_store_master_gate(gate)
}

async fn run_on(service: &SqlService, rig: &Rig, db: &str, sql: &str) -> Result<(), SqlError> {
    service
        .execute(
            &rig.space,
            db,
            SqlRequest::Execute {
                sql: sql.to_owned(),
                params: vec![],
                schema: None,
            },
            None,
            "tinycloud.sql/admin".into(),
        )
        .await
        .map(|_| ())
}

#[tokio::test]
async fn a_write_path_truncates_the_wal_of_a_database_nobody_uploads() {
    // No uploader and no allowlist entry: nothing but the commit path can
    // shrink this WAL. The checkpoint ends past the pilot cap, so the same
    // run is the over-the-cap case: such a database is not published, and
    // must not take the disk either.
    let rig = Rig::new("backstop").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let sink = Arc::new(ProbeSink::default());
    let service = rig.service_with_copy_cap(sink.clone(), plain(), 256 * 1024 * 1024);

    let blob = 25 * 1024 * 1024;
    let mut max_wal = 0;
    for n in 1..=4 {
        run(
            &service,
            &rig.space,
            &format!("INSERT INTO items (v) VALUES (zeroblob({blob}))"),
        )
        .await
        .unwrap();
        let wal = std::fs::metadata(rig.wal_path()).map_or(0, |m| m.len());
        max_wal = max_wal.max(wal);
        if n % 2 == 0 {
            assert_eq!(wal, 0, "write {n}: the WAL was folded in and truncated");
        } else {
            assert!(wal > 0 && wal < WAL_BACKSTOP_BYTES, "write {n}: {wal}");
        }
    }
    assert!(max_wal < WAL_BACKSTOP_BYTES);
    let main = std::fs::metadata(rig.main_path()).unwrap().len();
    assert!(main > PILOT_CAP_BYTES, "over the cap: {main}");
    assert_eq!(count(&service, &rig.space).await, 4, "nothing was lost");
    // Two writes per rotation: 10 -> 11, 12, rotation 13 -> 14, 15, 16.
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 16);
    // What the uploader is told follows the rotation, not the stale WAL.
    let last = sink.notices().pop().unwrap();
    assert_eq!((last.seq, last.ahead_bytes), (16, main));
}

#[tokio::test]
async fn a_database_with_a_live_actor_is_still_served_when_the_mode_cannot_be_read() {
    let rig = Rig::new("gate-down").await;
    rig.create_working_copy(10);
    let gate = SwitchGate::with(&[(DB, true), ("pg", false)]);
    let service = switched(&rig, Arc::new(ProbeSink::default()), gate.clone());

    // One database of each mode, both warm.
    insert(&service, &rig.space, "a").await.unwrap();
    run_on(&service, &rig, "pg", "CREATE TABLE t (a INTEGER)")
        .await
        .unwrap();
    run_on(&service, &rig, "pg", "INSERT INTO t (a) VALUES (1)")
        .await
        .unwrap();

    gate.set_down(true);
    insert(&service, &rig.space, "b").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 2);
    run_on(&service, &rig, "pg", "INSERT INTO t (a) VALUES (2)")
        .await
        .unwrap();

    // A database with no actor would have to be opened without knowing its
    // mode: refused, retryable, and nothing is created for it.
    let cold = run_on(&service, &rig, "cold", "CREATE TABLE t (a INTEGER)").await;
    assert!(matches!(cold, Err(SqlError::Unavailable)), "{cold:?}");
    assert!(!rig.main_path().with_file_name("cold.db").exists());

    gate.set_down(false);
    run_on(&service, &rig, "cold", "CREATE TABLE t (a INTEGER)")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_publication_command_on_a_store_master_database_is_refused_not_saved_to_postgres() {
    use crate::database_artifacts::DatabaseArtifactRepository;
    use crate::sql::publication::DATABASE as PUBLICATION;

    let rig = Rig::new("publication").await;
    let gate = SwitchGate::with(&[(PUBLICATION, true)]);
    let service = switched(&rig, Arc::new(ProbeSink::default()), gate);
    let space = rig.space.to_string();

    for operation in ["activate", "reserve", "stage", "publish", "delete", "purge"] {
        let refused = service
            .meeting_publication(
                &rig.space,
                serde_json::json!({"contractVersion": 3, "operation": operation}),
            )
            .await;
        assert!(
            matches!(refused, Err(SqlError::InvalidStatement(_))),
            "{operation}: {refused:?}"
        );
    }
    assert!(
        rig.repo
            .load_meta("sql", &space, PUBLICATION)
            .await
            .unwrap()
            .is_none(),
        "no artifact was written for it"
    );
    assert!(
        !service
            .databases
            .contains_key(&(space, PUBLICATION.to_string())),
        "no actor was opened for it"
    );
}

#[tokio::test]
async fn a_purge_deletes_the_working_copy_and_everything_the_uploader_remembers_of_it() {
    let rig = Rig::new("purge").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&service, &rig.space, "a").await.unwrap();
    let space = rig.space.to_string();
    assert!(service.local_files().knows_space(&space));
    assert!(service.databases.contains_key(&key(&rig)));

    service.drain_and_evict_space(&rig.space).await.unwrap();

    assert!(!rig.main_path().exists() && !rig.wal_path().exists());
    assert!(!service.databases.contains_key(&key(&rig)), "actor closed");
    assert!(
        !service.local_files().knows_space(&space),
        "a space created later under this id inherits no hash, mark or position"
    );
    // Nothing brings it back: a request is unavailable and creates no file.
    let after = insert(&service, &rig.space, "b").await;
    assert!(matches!(after, Err(SqlError::Unavailable)), "{after:?}");
    assert!(!rig.main_path().exists());
}

#[tokio::test]
async fn replacing_an_actor_that_checkpoints_on_close_moves_the_counter_past_what_it_changed() {
    let rig = Rig::new("replace").await;
    rig.create_working_copy(10);
    let gate = SwitchGate::with(&[(DB, false)]);
    let sink = Arc::new(ProbeSink::default());
    let service = switched(&rig, sink.clone(), gate.clone());

    // The cutover left the counter in the file, but an actor opened while
    // Postgres was master is still serving it (P4.4 closes it first; this is
    // the order it must not be able to get wrong). It writes, and on close it
    // will fold its WAL into the main file with no counter bump.
    let old = spawn_actor(
        rig.space.to_string(),
        DB.to_string(),
        rig.base(),
        0,
        service.databases.clone(),
    );
    service.databases.insert(key(&rig), old.clone());
    old.execute_authorized(
        SqlRequest::Execute {
            sql: "INSERT INTO items (v) VALUES ('old')".into(),
            params: vec![],
            schema: None,
        },
        None,
        "tinycloud.sql/admin".into(),
        GrowthPolicy::Allow,
    )
    .await
    .unwrap();
    assert_eq!(read_seq(&rig.main_path()).unwrap(), 10, "it does not count");

    gate.set(DB, true);
    insert(&service, &rig.space, "new").await.unwrap();

    assert_eq!(count(&service, &rig.space).await, 2, "nothing was lost");
    assert!(service.databases.get(&key(&rig)).unwrap().is_store_master());
    // 10: the old actor's close changed the file; 11: the settle that
    // accounts for it; 12: the write.
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 12);
    assert_eq!(sink.notices().last().unwrap().seq, 12);
    let wal = std::fs::metadata(rig.wal_path()).map_or(0, |m| m.len());
    assert!(wal > 0, "the write after the settle is in the WAL");
}

// ---- the WAL bound judges what is committed, and clears itself ----------------------

/// A write that spills past the page cache and fails on its second row: its
/// frames are in the WAL file, none of it is committed.
async fn spill_and_roll_back(service: &SqlService, rig: &Rig, bytes: u64) {
    let result = run(
        service,
        &rig.space,
        &format!("INSERT INTO items (v) VALUES (zeroblob({bytes})), (NULL)"),
    )
    .await;
    assert!(result.is_err(), "the second row must fail the write");
}

#[tokio::test]
async fn a_rolled_back_spill_past_the_bound_does_not_lock_writes_out() {
    let rig = Rig::new("spill-lockout").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service =
        rig.service_with_copy_cap(Arc::new(ProbeSink::default()), plain(), 256 * 1024 * 1024);
    insert(&service, &rig.space, "a").await.unwrap();

    spill_and_roll_back(&service, &rig, WAL_REFUSE_BYTES + 6 * 1024 * 1024).await;
    assert!(
        std::fs::metadata(rig.wal_path()).unwrap().len() >= WAL_REFUSE_BYTES,
        "the dead tail alone is past the bound, the case that locked a database out"
    );
    let before = validate_working_copy(&rig.main_path()).unwrap();

    for v in ["b", "c"] {
        insert(&service, &rig.space, v).await.unwrap();
    }
    assert_eq!(count(&service, &rig.space).await, 3);
    // Two writes, two numbers: no refusal, no rotation, nothing re-counted.
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), before + 2);
}

#[tokio::test]
async fn a_rolled_back_spill_is_not_bytes_the_store_is_behind_by() {
    let rig = Rig::new("spill-not-urgent").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let board = Arc::new(NoticeBoard::new(
        SpaceAllowlist::new([rig.space.to_string()]),
        Arc::new(NoopMetrics),
    ));
    let service = rig.service(board.clone(), plain());
    insert(&service, &rig.space, "a").await.unwrap();
    let _ = board.take();

    // More than the 8 MiB window of rolled-back frames in the file, then one
    // small commit: before, the notice said "9 MiB behind" and the database
    // was urgent (the 60 s window skipped, a whole snapshot republished).
    spill_and_roll_back(&service, &rig, WINDOW_BYTES + 4 * 1024 * 1024).await;
    assert!(std::fs::metadata(rig.wal_path()).unwrap().len() > WINDOW_BYTES);
    insert(&service, &rig.space, "b").await.unwrap();
    assert!(
        board.take_urgent().is_empty(),
        "dead frames are not bytes to upload"
    );
}

#[tokio::test]
async fn a_write_refused_at_the_bound_clears_the_bound_itself_and_the_retry_succeeds() {
    let rig = Rig::new("bound-clears").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let sink = Arc::new(ProbeSink::default());
    let service = rig.service(sink.clone(), plain());

    // A reader holding an old snapshot keeps the checkpoint busy, so neither
    // the commit path's backstop rotation nor the refusal's can truncate. No
    // uploader runs.
    insert(&service, &rig.space, "first").await.unwrap();
    let reader = Connection::open(rig.main_path()).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM items")
        .unwrap();
    fill_wal_past_refuse_bound(&service, &rig.space).await;
    let refused = insert(&service, &rig.space, "while the reader holds").await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );

    // The reader goes away. The next write is refused once more, and that
    // refusal rotates; nothing else is asked for.
    drop(reader);
    let refused = insert(&service, &rig.space, "refused, and rotates").await;
    assert!(
        matches!(refused, Err(SqlError::DiskHeadroom)),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::metadata(rig.wal_path()).unwrap().len(),
        0,
        "the refusal's rotation truncated the WAL"
    );
    assert_eq!(
        sink.notices().last().unwrap().seq,
        read_seq(&rig.main_path()).unwrap() as i64,
        "the uploader was told about the rotation"
    );
    insert(&service, &rig.space, "retry").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 3);
}

// ---- P4.2: local working copy is never discarded or overwritten (design §5.2) ------

#[tokio::test]
async fn idle_exit_reopens_existing_working_copy_without_touching_postgres() {
    let rig = Rig::new("p42-idle-exit").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let policy = DurabilityPolicy {
        idle_timeout: std::time::Duration::from_millis(50),
        ..DurabilityPolicy::default()
    };
    let service = rig.service(Arc::new(ProbeSink::default()), policy);

    insert(&service, &rig.space, "before-idle").await.unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while service.databases.contains_key(&key(&rig)) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "idle actor did not exit"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    insert(&service, &rig.space, "after-idle").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 2);
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 12);
    assert!(
        crate::database_artifacts::DatabaseArtifactRepository::load_meta(
            rig.repo.as_ref(),
            "sql",
            &rig.space.to_string(),
            DB,
        )
        .await
        .unwrap()
        .is_none(),
        "Postgres artifact was never created or read"
    );
}

#[tokio::test]
async fn restart_reopens_existing_working_copy_with_acknowledged_writes() {
    let rig = Rig::new("p42-restart").await;
    rig.create_working_copy(20);
    rig.make_store_master().await;

    {
        let first = rig.service(Arc::new(ProbeSink::default()), plain());
        insert(&first, &rig.space, "persisted-1").await.unwrap();
        insert(&first, &rig.space, "persisted-2").await.unwrap();
        first.stop_actor(&rig.space, DB).await;
    }

    let restarted = rig.service(Arc::new(ProbeSink::default()), plain());
    assert_eq!(count(&restarted, &rig.space).await, 2);
    insert(&restarted, &rig.space, "persisted-3").await.unwrap();
    assert_eq!(count(&restarted, &rig.space).await, 3);
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 23);
}

/// Whoever closes an actor for maintenance can be dropped while its connection
/// closes. Until that is done the actor stays registered, so no other starts.
#[tokio::test]
async fn an_actor_stays_registered_until_its_connection_is_closed() {
    let rig = Rig::new("maintenance-dropped").await;
    rig.create_working_copy(30);
    rig.make_store_master().await;
    let (closing, mut at_close) = tokio::sync::mpsc::unbounded_channel();
    let (go_on, held) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(held);
    let policy = DurabilityPolicy {
        seams: CommitSeams {
            before_close: Some(Arc::new(move || {
                let _ = closing.send(());
                let _ = held.lock().unwrap().recv();
            })),
            ..Default::default()
        },
        ..plain()
    };
    let service = rig.service(Arc::new(ProbeSink::default()), policy);
    let key = key(&rig);
    insert(&service, &rig.space, "kept").await.unwrap();
    let actor = service.databases.get(&key).unwrap().clone();

    let maintenance = tokio::spawn({
        let (service, space, key) = (service.clone(), rig.space.clone(), key.clone());
        async move {
            let _operation = service.lock_local(&space, DB).await.unwrap();
            service.close_actor_for_maintenance_locked(&key).await
        }
    });
    at_close.recv().await.unwrap();
    maintenance.abort();
    assert!(maintenance.await.unwrap_err().is_cancelled());
    let registered = service
        .databases
        .get(&key)
        .is_some_and(|handle| handle.is_same_actor(&actor));
    // From here on nothing is held any more.
    drop(go_on);
    assert!(registered, "not registered, with its connection open");

    while service.databases.contains_key(&key) {
        tokio::task::yield_now().await;
    }
    assert_eq!(count(&service, &rig.space).await, 1);
}

/// An actor that panics closes its connection before anybody hears of its end.
#[tokio::test]
async fn a_panicking_actor_closes_before_its_caller_hears_of_it() {
    let rig = Rig::new("panicking-actor").await;
    rig.create_working_copy(30);
    rig.make_store_master().await;
    let (closing, mut at_close) = tokio::sync::mpsc::unbounded_channel();
    let (go_on, held) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(held);
    let policy = DurabilityPolicy {
        seams: CommitSeams {
            before_close: Some(Arc::new(|| std::panic::resume_unwind(Box::new(())))),
            unwinding: Some(Arc::new(move || {
                let _ = closing.send(());
                let _ = held.lock().unwrap().recv();
            })),
            ..Default::default()
        },
        ..plain()
    };
    let service = rig.service(Arc::new(ProbeSink::default()), policy);
    let key = key(&rig);
    insert(&service, &rig.space, "kept").await.unwrap();

    let mut maintenance = Box::pin(service.close_actor_for_maintenance_locked(&key));
    // The sender of its answer is gone before the hook runs. So the first poll
    // after that shows whether its loss alone ends the wait.
    let early = tokio::select! {
        biased;
        _ = at_close.recv() => maintenance.as_mut().now_or_never().is_some(),
        _ = &mut maintenance => true,
    };
    let registered = service.databases.contains_key(&key);
    drop(go_on);
    assert!(!early, "heard of it before the connection was closed");
    assert!(registered);

    assert!(maintenance.await.is_err());
    #[cfg(target_os = "linux")]
    assert!(!crate::test_support::process_locks(&rig.main_path()));
    assert!(!service.databases.contains_key(&key));
    assert_eq!(count(&service, &rig.space).await, 1);
}

#[tokio::test]
async fn dead_worker_respawn_reopens_working_copy_without_seed_cache() {
    let rig = Rig::new("p42-dead-respawn").await;
    rig.create_working_copy(30);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    insert(&service, &rig.space, "alive").await.unwrap();
    let dead = service.databases.get(&key(&rig)).unwrap().clone();
    dead.shutdown().await.unwrap();
    // Re-insert the shut-down handle so `execute_store_master` hits the
    // dead-actor respawn branch on the next request.
    service.databases.insert(key(&rig), dead);

    insert(&service, &rig.space, "after-respawn").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 2);
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 32);
}

#[tokio::test]
async fn reset_failure_retire_reopens_working_copy_with_acknowledged_writes() {
    let rig = Rig::new("p42-reset-retire").await;
    rig.create_working_copy(40);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    insert(&service, &rig.space, "before-retire").await.unwrap();
    let k = key(&rig);
    crate::sql::database::RESET_FAILURES
        .lock()
        .unwrap()
        .push(k.clone());
    let retired = run(&service, &rig.space, "PRAGMA user_version = 7;").await;
    crate::sql::database::RESET_FAILURES
        .lock()
        .unwrap()
        .retain(|entry| entry != &k);
    assert!(matches!(retired, Err(SqlError::Internal(_))), "{retired:?}");
    assert!(!service.databases.contains_key(&k));

    assert_eq!(count(&service, &rig.space).await, 1);
    insert(&service, &rig.space, "after-retire").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 2);
    // 40 init -> 41 (`before-retire`) -> 42 (`PRAGMA user_version = 7` write before reset-retire) -> 43 (`after-retire`).
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 43);
}

#[tokio::test]
async fn commit_failed_returns_outcome_unknown_keeps_file_marks_suspect_and_recovers_after_quick_check(
) {
    let rig = Rig::new("p42-commit-failed").await;
    rig.create_working_copy(50);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    insert(&service, &rig.space, "prior-row").await.unwrap();
    let main = rig.main_path();
    crate::sql::database::COMMIT_FAILURES
        .lock()
        .unwrap()
        .push(main.clone());

    let err = insert(&service, &rig.space, "commit-failed-row")
        .await
        .unwrap_err();
    assert!(matches!(err, SqlError::OutcomeUnknown), "{err:?}");
    assert!(main.is_file(), "working copy must never be deleted");
    assert!(service.is_suspect_working_copy(&rig.space, DB));
    assert!(!service.databases.contains_key(&key(&rig)));

    // Both reads and writes are fenced while the working copy is suspect.
    assert!(matches!(
        query(&service, &rig.space, "SELECT count(*) FROM items").await,
        Err(SqlError::Unavailable)
    ));
    assert!(matches!(
        insert(&service, &rig.space, "blocked-while-suspect").await,
        Err(SqlError::Unavailable)
    ));

    // Verification refuses when the seq is behind the published frontier.
    let seq = validate_working_copy(&main).unwrap();
    assert!(matches!(
        service
            .verify_suspect_working_copy(&rig.space, DB, Some((seq + 1) as i64))
            .await,
        Err(SqlError::Unavailable)
    ));
    assert!(service.is_suspect_working_copy(&rig.space, DB));

    // Close + reopen + PRAGMA quick_check with valid frontier clears the fence.
    let verified_seq = service
        .verify_suspect_working_copy(&rig.space, DB, Some(seq as i64))
        .await
        .unwrap();
    assert_eq!(verified_seq, seq);
    assert!(!service.is_suspect_working_copy(&rig.space, DB));

    assert_eq!(count(&service, &rig.space).await, 1);
    insert(&service, &rig.space, "resumed").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 2);
}

#[tokio::test]
async fn suspect_working_copy_with_corrupt_file_fails_quick_check_and_stays_fenced() {
    let rig = Rig::new("p42-corrupt-suspect").await;
    rig.create_working_copy(60);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    insert(&service, &rig.space, "seed").await.unwrap();
    let main = rig.main_path();
    crate::sql::database::COMMIT_FAILURES
        .lock()
        .unwrap()
        .push(main.clone());
    assert!(matches!(
        insert(&service, &rig.space, "fails").await,
        Err(SqlError::OutcomeUnknown)
    ));
    assert!(service.is_suspect_working_copy(&rig.space, DB));

    // Corrupt the main SQLite database header bytes; quick_check must fail
    // without deleting or modifying the file, keeping the fence active.
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(&main).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(b"NOT_A_VALID_SQLITE_HEADER_BYTES!").unwrap();
        f.sync_all().unwrap();
    }
    let check = service
        .verify_suspect_working_copy(&rig.space, DB, None)
        .await;
    assert!(matches!(check, Err(SqlError::Unavailable)), "{check:?}");
    assert!(service.is_suspect_working_copy(&rig.space, DB));
    assert!(main.is_file());
}

#[tokio::test]
async fn export_on_store_master_reads_local_working_copy_not_frozen_postgres() {
    let rig = Rig::new("p42-export").await;
    rig.create_working_copy(70);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    insert(&service, &rig.space, "exported-local-only")
        .await
        .unwrap();
    let bytes = service.export(&rig.space, DB).await.unwrap();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), &bytes).unwrap();
    let conn = Connection::open(tmp.path()).unwrap();
    let val: String = conn
        .query_row("SELECT v FROM items", [], |row| row.get(0))
        .unwrap();
    assert_eq!(val, "exported-local-only");
}

#[tokio::test]
async fn discard_local_state_refuses_to_delete_store_master_working_copy() {
    let rig = Rig::new("p42-no-discard").await;
    rig.create_working_copy(80);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    insert(&service, &rig.space, "keep-me").await.unwrap();
    let err = service.discard_local_state(&key(&rig)).await.unwrap_err();
    assert!(matches!(err, SqlError::Unavailable), "{err:?}");
    assert!(rig.main_path().is_file());
    assert_eq!(count(&service, &rig.space).await, 1);
}

#[tokio::test]
async fn expired_lease_refuses_pre_commit_on_allow_and_forbid_growth_policies() {
    use crate::sql::store::local::LeasedModeGate;
    use crate::sql::store::mode::acquire_or_renew_lease;
    use std::time::Duration;

    for (label, forbid) in [("allow", false), ("forbid", true)] {
        let rig = Rig::new(&format!("p42c-precommit-{label}")).await;
        rig.create_working_copy(10);
        rig.make_store_master().await;

        let space_str = rig.space.to_string();
        let db = DbRef {
            space: &space_str,
            db_id: DB,
        };
        let gate = Arc::new(
            LeasedModeGate::new(rig.control.clone(), "node-a")
                .with_lease_bounds(Duration::from_millis(80), Duration::from_millis(20)),
        );
        let initial_grant = acquire_or_renew_lease(
            &rig.control,
            &db,
            "node-a",
            1,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        gate.record_lease_grant((space_str.clone(), DB.to_string()), initial_grant);
        let sink = Arc::new(ProbeSink::default());
        let service = SqlService::new(rig.base(), 0, rig.repo.clone())
            .with_shadow(sink.clone())
            .with_store_master_gate(gate.clone());

        // Seed 1 padded row while lease is valid so GrowthPolicy::Forbid can perform an in-place UPDATE.
        service
            .execute(
                &rig.space,
                DB,
                SqlRequest::Execute {
                    sql: "INSERT INTO items (v) VALUES ('seed-00000000')".into(),
                    params: vec![],
                    schema: None,
                },
                None,
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap();
        let seq_before = validate_working_copy(&rig.main_path()).unwrap();

        // Install a short-lived lease via gate bounds and let its safety margin expire.
        gate.renew_lease(&db, 1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(90)).await;
        // Check DB write refusal across both Allow (`run_transaction`) and Forbid (`handle_message_without_growth_ctx`).
        let write_req = |sql: &str| SqlRequest::Execute {
            sql: sql.into(),
            params: vec![],
            schema: None,
        };
        let err = if !forbid {
            service
                .execute(
                    &rig.space,
                    DB,
                    write_req("INSERT INTO items (v) VALUES ('refused')"),
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
        } else {
            service
                .execute_without_growth(
                    &rig.space,
                    DB,
                    write_req("UPDATE items SET v = 'fail-00000000' WHERE v = 'seed-00000000'"),
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
        }
        .unwrap_err();
        assert!(
            matches!(err, SqlError::Unavailable),
            "{label}: expected Unavailable, got {err:?}"
        );
        // Reads continue to work under store_master even when write lease is invalid.
        assert_eq!(count(&service, &rig.space).await, 1);
        assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), seq_before);

        // Renewing restores writes on both policies.
        let renewed = acquire_or_renew_lease(
            &rig.control,
            &db,
            "node-a",
            1,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        gate.record_lease_grant((space_str, DB.to_string()), renewed);
        if !forbid {
            service
                .execute(
                    &rig.space,
                    DB,
                    write_req("INSERT INTO items (v) VALUES ('ok-after-renew')"),
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
                .unwrap();
            assert_eq!(count(&service, &rig.space).await, 2);
        } else {
            service
                .execute_without_growth(
                    &rig.space,
                    DB,
                    write_req("UPDATE items SET v = 'same-00000000' WHERE v = 'seed-00000000'"),
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
                .unwrap();
            assert_eq!(
                query(&service, &rig.space, "SELECT v FROM items")
                    .await
                    .unwrap(),
                vec![vec![SqlValue::Text("same-00000000".into())]]
            );
        }
    }
}

#[tokio::test]
async fn lease_expiring_during_commit_fsync_returns_outcome_unknown_on_allow_and_forbid() {
    use crate::sql::store::local::LeasedModeGate;
    use std::time::Duration;

    for (label, forbid) in [("allow", false), ("forbid", true)] {
        let rig = Rig::new(&format!("p42c-postcommit-{label}")).await;
        rig.create_working_copy(20);
        rig.make_store_master().await;

        let space_str = rig.space.to_string();
        let db = DbRef {
            space: &space_str,
            db_id: DB,
        };
        let gate = Arc::new(
            LeasedModeGate::new(rig.control.clone(), "node-a")
                .with_lease_bounds(Duration::from_secs(30), Duration::from_secs(5)),
        );
        gate.renew_lease(&db, 1).await.unwrap();

        // Seed 1 padded row first with a fast policy so `Forbid` UPDATE doesn't grow page_count.
        let seed_service = SqlService::new(rig.base(), 0, rig.repo.clone())
            .with_shadow(Arc::new(ProbeSink::default()))
            .with_store_master_gate(gate.clone());
        insert(&seed_service, &rig.space, "seed-00000000")
            .await
            .unwrap();
        seed_service.stop_actor(&rig.space, DB).await;

        let short_gate = Arc::new(
            LeasedModeGate::new(rig.control.clone(), "node-a")
                .with_lease_bounds(Duration::from_millis(120), Duration::from_millis(20)),
        );
        short_gate.renew_lease(&db, 1).await.unwrap();
        let policy = DurabilityPolicy {
            seams: CommitSeams {
                // Simulate COMMIT fsync taking long enough that the monotonic
                // lease deadline expires before COMMIT returns/after_commit completes.
                after_commit: Some(Arc::new(|| {
                    std::thread::sleep(Duration::from_millis(150));
                })),
                ..CommitSeams::default()
            },
            ..DurabilityPolicy::default()
        };
        let service = SqlService::new(rig.base(), 0, rig.repo.clone())
            .with_durability(policy)
            .with_shadow(Arc::new(ProbeSink::default()))
            .with_store_master_gate(short_gate.clone());

        let err = if !forbid {
            service
                .execute(
                    &rig.space,
                    DB,
                    SqlRequest::Execute {
                        sql: "INSERT INTO items (v) VALUES ('fsync-slow')".into(),
                        params: vec![],
                        schema: None,
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
        } else {
            service
                .execute_without_growth(
                    &rig.space,
                    DB,
                    SqlRequest::Execute {
                        sql: "UPDATE items SET v = 'slow-00000000' WHERE v = 'seed-00000000'"
                            .into(),
                        params: vec![],
                        schema: None,
                    },
                    None,
                    "tinycloud.sql/admin".into(),
                )
                .await
        }
        .unwrap_err();
        assert!(
            matches!(err, SqlError::OutcomeUnknown),
            "{label}: expected OutcomeUnknown, got {err:?}"
        );
        // Working copy was NOT discarded and NOT marked corrupt suspect (COMMIT itself succeeded).
        assert!(!service.is_suspect_working_copy(&rig.space, DB));
        if !forbid {
            assert_eq!(count(&service, &rig.space).await, 2);
        } else {
            assert_eq!(
                query(&service, &rig.space, "SELECT v FROM items")
                    .await
                    .unwrap(),
                vec![vec![SqlValue::Text("slow-00000000".into())]]
            );
        }
    }
}

#[tokio::test]
async fn copying_back_serves_idle_actor_reads_and_exports_from_local_copy_while_refusing_writes_and_seed_cache(
) {
    use crate::database_artifacts::CacheFileSink;
    use crate::sql::service::sql_wal_path;
    use crate::sql::store::local::ControlModeGate;
    use crate::sql::store::mode::{transition_row, Expected, StoreMode};

    let rig = Rig::new("p42c-copying-back").await;
    rig.create_working_copy(30);
    rig.make_store_master().await;
    let gate = Arc::new(ControlModeGate::new(rig.control.clone()).with_owner_node("node-a"));
    let service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(gate.clone());

    insert(&service, &rig.space, "only-on-local-store-master")
        .await
        .unwrap();
    // Stop actor so CopyingBack arrives when actor is idle!
    service.stop_actor(&rig.space, DB).await;
    let space_str = rig.space.to_string();
    transition_row(
        &rig.control,
        &DbRef {
            space: &space_str,
            db_id: DB,
        },
        Some(Expected {
            mode: StoreMode::StoreMaster,
            epoch: 1,
        }),
        StoreMode::CopyingBack,
        None,
    )
    .await
    .unwrap();

    // Writes refused during CopyingBack.
    let write_err = insert(&service, &rig.space, "blocked-write")
        .await
        .unwrap_err();
    assert!(matches!(write_err, SqlError::Unavailable), "{write_err:?}");

    // Reads on idle actor open the local working copy (NOT PG/empty cache) and return local rows!
    assert_eq!(count(&service, &rig.space).await, 1);
    let rows = query(&service, &rig.space, "SELECT v FROM items")
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![vec![SqlValue::Text("only-on-local-store-master".into())]]
    );

    // Export on CopyingBack reads local working copy too.
    let exported = service.export(&rig.space, DB).await.unwrap();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), &exported).unwrap();
    let val: String = Connection::open(tmp.path())
        .unwrap()
        .query_row("SELECT v FROM items", [], |r| r.get(0))
        .unwrap();
    assert_eq!(val, "only-on-local-store-master");

    // seed_cache MUST refuse CopyingBack rather than overwriting the working copy.
    let main_path = rig.main_path();
    let sink = CacheFileSink::new(
        "sql",
        format!("{space_str}/{DB}"),
        main_path.clone(),
        sql_wal_path(&main_path),
        super::super::is_sqlite_database,
        super::super::is_sqlite_wal,
    );
    let seed_err = service
        .seed_cache(&rig.space, DB, None, sink)
        .await
        .unwrap_err();
    assert!(matches!(seed_err, SqlError::Unavailable), "{seed_err:?}");
    assert_eq!(count(&service, &rig.space).await, 1);

    // Foreign node observing CopyingBack gets Fenced (503).
    let foreign_gate =
        Arc::new(ControlModeGate::new(rig.control.clone()).with_owner_node("node-b"));
    let foreign_service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(foreign_gate);
    let err = foreign_service
        .execute(
            &rig.space,
            DB,
            SqlRequest::Query {
                sql: "SELECT count(*) FROM items".into(),
                params: vec![],
                max_bytes: None,
                max_rows: None,
            },
            None,
            "tinycloud.sql/admin".into(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SqlError::Unavailable), "{err:?}");
}

#[tokio::test]
async fn store_backlog_limit_returns_store_backlog_busy_stage_and_records_sql_sizes() {
    use crate::sql::store::local::LeasedModeGate;
    use crate::sql::types::SqlBusyStage;
    use crate::sql_sizes::SqlSizes;
    use std::time::Duration;

    let rig = Rig::new("p42c-backlog-sizes").await;
    rig.create_working_copy(40);
    rig.make_store_master().await;
    let space_str = rig.space.to_string();
    let db = DbRef {
        space: &space_str,
        db_id: DB,
    };
    let gate = Arc::new(LeasedModeGate::new(rig.control.clone(), "node-a"));
    gate.renew_lease(&db, 1).await.unwrap();
    let sizes = SqlSizes::new();
    let service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(gate)
        .with_sql_sizes(sizes.clone())
        .with_store_backlog_bounds(Duration::from_secs(60), 1);

    // First write commits cleanly and updates SqlSizes post-commit.
    insert(&service, &rig.space, "first-commit").await.unwrap();
    let total = sizes.space_total(&rig.space).await;
    assert!(
        total > 1,
        "store-master commit must update SqlSizes: {total}"
    );

    // Second write sees unpublished backlog >= 1 byte -> Busy(StoreBacklog) 503.
    let err = insert(&service, &rig.space, "blocked-by-backlog")
        .await
        .unwrap_err();
    assert!(
        matches!(err, SqlError::Busy(SqlBusyStage::StoreBacklog)),
        "{err:?}"
    );
    assert_eq!(SqlBusyStage::StoreBacklog.as_str(), "store_backlog");
}

#[tokio::test]
async fn space_purge_during_store_master_removes_local_files_seq_sizes_gate_and_prevents_resurrection(
) {
    use crate::migrations::Migrator;
    use crate::space_purge_fence::SpacePurgeFence;
    use crate::space_purge_ledger::LedgerKeys;
    use crate::sql::store::local::LeasedModeGate;
    use crate::sql::store::manifest::{
        DbSqlManifest, PublishChain, PublishOutcome, SqlManifest, SNAPSHOT_FORMAT,
    };
    use crate::sql::store::{Lineage, ObjectKey, ObjectRecord, PublishId};
    use crate::sql_sizes::SqlSizes;
    use sea_orm::TransactionTrait;
    use sea_orm_migration::MigratorTrait;
    use std::time::Duration;

    let rig = Rig::new("p42c-purge").await;
    rig.create_working_copy(50);
    rig.make_store_master().await;

    let keys = Arc::new(
        LedgerKeys::new(
            "test".into(),
            std::collections::BTreeMap::from([("test".into(), vec![9; 32])]),
        )
        .unwrap(),
    );
    let fence = Arc::new(SpacePurgeFence::new(keys.clone()));
    fence.set_serving_ready(true);
    let gate = Arc::new(LeasedModeGate::new(rig.control.clone(), "node-a"));
    let space_str = rig.space.to_string();
    let db = DbRef {
        space: &space_str,
        db_id: DB,
    };
    gate.renew_lease(&db, 1).await.unwrap();
    let sizes = SqlSizes::new();
    let sink = Arc::new(ProbeSink::default());
    let service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(sink.clone())
        .with_store_master_gate(gate.clone())
        .with_sql_sizes(sizes.clone())
        .with_space_purge_fence(fence.clone(), rig.control.clone().into());

    insert(&service, &rig.space, "doomed").await.unwrap();
    assert!(sizes.space_total(&rig.space).await > 0);
    assert!(rig.main_path().exists());
    assert!(seq_path(&rig.main_path()).exists());

    // Verify StoreMasterGate::invalidate_space clears cached leases & sticky fences.
    gate.fence_epoch(&db, 1);
    assert!(gate.is_fenced(&(rig.space.to_string(), DB.to_string())));
    gate.invalidate_space(&rig.space.to_string());
    assert!(!gate.is_fenced(&(rig.space.to_string(), DB.to_string())));
    let grant = crate::sql::store::mode::acquire_or_renew_lease(
        &rig.control,
        &db,
        "node-a",
        1,
        Duration::from_secs(30),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    gate.record_lease_grant((rig.space.to_string(), DB.to_string()), grant);

    let manifest = DbSqlManifest::new(rig.control.clone()).with_space_purge_fence(fence.clone());
    let l = Lineage::random();
    let snap_key = ObjectKey::snapshot(&db, &l, 51, &[0xaa; 32]).unwrap();
    let PublishOutcome::Published(_) = manifest
        .publish_chain_at_epoch(
            &db,
            None,
            PublishChain {
                objects: vec![ObjectRecord::plaintext(
                    snap_key.clone(),
                    SNAPSHOT_FORMAT,
                    32,
                    "2026-12-10T00:00:00Z",
                )],
                base_checkpoint_cid: "cid-51".into(),
                publish_id: PublishId::random(),
                now: "2026-12-10T00:00:00Z".into(),
            },
            1,
            "node-a",
        )
        .await
        .unwrap()
    else {
        panic!("expected store-master publish to succeed before purge");
    };

    // Fence space as deleting/deleted (`fence_hmac`), then evict via `drain_and_evict_space`.
    let digest = keys
        .target_hmac("test", "space", &rig.space.to_string())
        .unwrap();
    let tx = rig.control.begin().await.unwrap();
    fence
        .fence_hmac(&tx, "space", "test", &digest)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    gate.fence_epoch(&db, 2);
    assert!(gate.is_fenced(&(rig.space.to_string(), DB.to_string())));
    service.drain_and_evict_space(&rig.space).await.unwrap();
    assert!(!rig.main_path().exists());
    assert!(!seq_path(&rig.main_path()).exists());
    assert_eq!(sizes.space_total(&rig.space).await, 0);
    assert!(
        !gate.is_fenced(&(rig.space.to_string(), DB.to_string())),
        "drain_and_evict_space must invalidate StoreMasterGate entries for purged space"
    );

    // Neither local SQL writes nor manifest publishes can resurrect the purged space.
    let err = insert(&service, &rig.space, "resurrect").await.unwrap_err();
    assert!(
        matches!(err, SqlError::Unavailable | SqlError::SpaceDeleted),
        "{err:?}"
    );
    let man_err = manifest
        .record_object(
            &db,
            &ObjectRecord::plaintext(snap_key, SNAPSHOT_FORMAT, 32, "2026-12-10T00:01:00Z"),
        )
        .await
        .unwrap_err();
    assert!(man_err.to_string().contains("purged"), "{man_err:?}");
    assert!(!rig.main_path().exists());

    let _ = Migrator::migrations().len();
}

use crate::sql::store::local::ModeAccess;

/// A gate that answers one fixed mode access, with or without leases.
struct FixedGate {
    access: ModeAccess,
    leases: bool,
}

#[async_trait]
impl StoreMasterGate for FixedGate {
    async fn is_store_master(&self, _db: &DbRef<'_>) -> Result<bool, ModeError> {
        Ok(matches!(
            self.access,
            ModeAccess::StoreMaster { .. } | ModeAccess::CopyingBack
        ))
    }
    async fn store_master_databases(
        &self,
    ) -> Result<Vec<crate::sql::store::shadow::DbKey>, ModeError> {
        Ok(Vec::new())
    }
    async fn mode_access(&self, _db: &DbRef<'_>) -> Result<ModeAccess, ModeError> {
        Ok(self.access)
    }
    fn enforces_leases(&self) -> bool {
        self.leases
    }
}

fn fixed(rig: &Rig, sink: Arc<ProbeSink>, access: ModeAccess, leases: bool) -> SqlService {
    SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(sink)
        .with_store_master_gate(Arc::new(FixedGate { access, leases }))
}

/// `user_version` as the main file and its WAL hold it, read without
/// writing anything (a read-only connection never checkpoints).
fn file_user_version(path: &Path) -> i64 {
    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

fn far_lease() -> ModeAccess {
    ModeAccess::StoreMaster {
        epoch: 1,
        lease_valid_for_write: true,
        lease_deadline: Some(std::time::Instant::now() + std::time::Duration::from_secs(600)),
    }
}

#[tokio::test]
async fn setting_a_pragma_value_needs_a_valid_write_lease_and_reporting_it_does_not() {
    let unleased = ModeAccess::StoreMaster {
        epoch: 1,
        lease_valid_for_write: false,
        lease_deadline: None,
    };
    let no_deadline = ModeAccess::StoreMaster {
        epoch: 1,
        lease_valid_for_write: true,
        lease_deadline: None,
    };
    for (label, access) in [
        ("cutting-over", ModeAccess::CuttingOver),
        ("copying-back", ModeAccess::CopyingBack),
        ("unleased", unleased),
        ("no-deadline", no_deadline),
    ] {
        let rig = Rig::new(&format!("pragma-fence-{label}")).await;
        let cutting_over = matches!(access, ModeAccess::CuttingOver);
        if cutting_over {
            // Cutover starts from a saved PostgreSQL artifact, not an
            // otherwise unclaimed store-master working copy.
            let pg = SqlService::new(rig.base(), 0, rig.repo.clone());
            run(&pg, &rig.space, "CREATE TABLE t(i INTEGER)")
                .await
                .unwrap();
            pg.handle(&rig.space, DB)
                .await
                .unwrap()
                .shutdown()
                .await
                .unwrap();
        } else {
            rig.create_working_copy(10);
        }
        let sink = Arc::new(ProbeSink::default());
        let service = fixed(&rig, sink.clone(), access, true);

        for sql in ["PRAGMA user_version = 7", "PRAGMA main.user_version(7)"] {
            let refused = run(&service, &rig.space, sql).await;
            assert!(
                matches!(refused, Err(SqlError::Unavailable)),
                "{label}: {sql}: {refused:?}"
            );
        }
        assert_eq!(file_user_version(&rig.main_path()), 0, "{label}");
        if !cutting_over {
            assert_eq!(
                validate_working_copy(&rig.main_path()).unwrap(),
                10,
                "{label}"
            );
        }
        assert!(sink.notices().is_empty(), "{label}");

        // The reporting form is a read and is still served.
        assert_eq!(
            query(&service, &rig.space, "PRAGMA user_version")
                .await
                .unwrap(),
            vec![vec![SqlValue::Integer(0)]],
            "{label}"
        );
    }
}

#[tokio::test]
async fn setting_a_pragma_value_under_a_valid_lease_counts_as_a_write_and_notifies_the_uploader() {
    let rig = Rig::new("pragma-leased").await;
    rig.create_working_copy(10);
    let sink = Arc::new(ProbeSink::default());
    let service = fixed(&rig, sink.clone(), far_lease(), true);

    run(&service, &rig.space, "PRAGMA user_version = 7")
        .await
        .unwrap();
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 11);
    assert_eq!(
        query(&service, &rig.space, "PRAGMA user_version")
            .await
            .unwrap(),
        vec![vec![SqlValue::Integer(7)]]
    );
    let seqs: Vec<i64> = sink.notices().iter().map(|n| n.seq).collect();
    assert_eq!(seqs, [11], "one notice for the header write");
}

/// A PRAGMA value set by a named statement from the caveats, or by a
/// `schema` entry of an `Execute`, is the same header write as one sent as
/// the request's own SQL.
fn pragma_shapes() -> Vec<(&'static str, SqlRequest, Option<crate::sql::SqlCaveats>)> {
    let named = crate::sql::SqlCaveats {
        statements: Some(vec![crate::sql::caveats::PreparedStatement {
            name: "set_version".into(),
            sql: "PRAGMA user_version = 7".into(),
        }]),
        ..Default::default()
    };
    vec![
        (
            "named-statement",
            SqlRequest::ExecuteStatement {
                name: "set_version".into(),
                params: vec![],
            },
            Some(named),
        ),
        (
            "schema-entry",
            SqlRequest::Execute {
                sql: "SELECT 1 WHERE 0".into(),
                params: vec![],
                schema: Some(vec!["PRAGMA user_version = 7".into()]),
            },
            None,
        ),
    ]
}

#[tokio::test]
async fn a_pragma_value_set_by_a_named_statement_or_schema_entry_is_fenced_and_notifies() {
    let unleased = ModeAccess::StoreMaster {
        epoch: 1,
        lease_valid_for_write: false,
        lease_deadline: None,
    };
    for (label, request, caveats) in pragma_shapes() {
        for (access_label, access) in [
            ("cutting-over", ModeAccess::CuttingOver),
            ("unleased", unleased),
        ] {
            let rig = Rig::new(&format!("pragma-shape-{label}-{access_label}")).await;
            rig.create_working_copy(10);
            let sink = Arc::new(ProbeSink::default());
            let service = fixed(&rig, sink.clone(), access, true);
            let refused = service
                .execute(
                    &rig.space,
                    DB,
                    request.clone(),
                    caveats.clone(),
                    "tinycloud.sql/admin".into(),
                )
                .await;
            assert!(
                matches!(refused, Err(SqlError::Unavailable)),
                "{label}/{access_label}: {refused:?}"
            );
            assert_eq!(file_user_version(&rig.main_path()), 0, "{label}");
            assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 10);
            assert!(sink.notices().is_empty(), "{label}/{access_label}");
        }

        let rig = Rig::new(&format!("pragma-shape-{label}-leased")).await;
        rig.create_working_copy(10);
        let sink = Arc::new(ProbeSink::default());
        let service = fixed(&rig, sink.clone(), far_lease(), true);
        service
            .execute(
                &rig.space,
                DB,
                request.clone(),
                caveats.clone(),
                "tinycloud.sql/admin".into(),
            )
            .await
            .unwrap_or_else(|error| panic!("{label}: {error:?}"));
        assert_eq!(file_user_version(&rig.main_path()), 7, "{label}");
        assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 11);
        let seqs: Vec<i64> = sink.notices().iter().map(|n| n.seq).collect();
        assert_eq!(seqs, [11], "{label}: one notice for the header write");
    }
}

#[tokio::test]
async fn setting_a_pragma_value_is_held_back_by_the_store_backlog_like_any_write() {
    use crate::sql::types::SqlBusyStage;

    let rig = Rig::new("pragma-backlog").await;
    rig.create_working_copy(10);
    let sink = Arc::new(ProbeSink::default());
    let service = fixed(&rig, sink.clone(), far_lease(), true)
        .with_store_backlog_bounds(std::time::Duration::from_secs(60), 1);

    insert(&service, &rig.space, "a").await.unwrap();
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 11);
    let refused = run(&service, &rig.space, "PRAGMA user_version = 7").await;
    assert!(
        matches!(refused, Err(SqlError::Busy(SqlBusyStage::StoreBacklog))),
        "{refused:?}"
    );
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 11);
    assert_eq!(
        query(&service, &rig.space, "PRAGMA user_version")
            .await
            .unwrap(),
        vec![vec![SqlValue::Integer(0)]]
    );
}

#[tokio::test]
async fn a_denied_write_lease_refuses_every_commit_on_a_postgres_master_actor() {
    use crate::sql::authority::{SqlAuthority, StoreMasterWriteLease};

    let rig = Rig::new("denied-pg-actor").await;
    let databases = Arc::new(dashmap::DashMap::new());
    let handle = spawn_actor(rig.space.to_string(), "pg".into(), rig.base(), 0, databases);
    let exec = |sql: &str, authority: SqlAuthority, growth: GrowthPolicy| {
        let handle = handle.clone();
        let request = SqlRequest::Execute {
            sql: sql.to_owned(),
            params: vec![],
            schema: None,
        };
        async move {
            handle
                .execute_authorized(request, None, authority, growth)
                .await
        }
    };
    let admin = || SqlAuthority::from("tinycloud.sql/admin");
    exec("CREATE TABLE t (a INTEGER)", admin(), GrowthPolicy::Allow)
        .await
        .unwrap();
    exec("INSERT INTO t (a) VALUES (1)", admin(), GrowthPolicy::Allow)
        .await
        .unwrap();

    let denied = || admin().with_store_master_write_lease(StoreMasterWriteLease::Denied);
    assert!(denied().writes_fenced());
    for (sql, growth) in [
        ("INSERT INTO t (a) VALUES (2)", GrowthPolicy::Allow),
        ("UPDATE t SET a = 3", GrowthPolicy::Forbid),
        ("PRAGMA user_version = 7", GrowthPolicy::Allow),
        ("PRAGMA user_version = 7", GrowthPolicy::Forbid),
    ] {
        let refused = exec(sql, denied(), growth).await;
        assert!(
            matches!(refused, Err(SqlError::Unavailable)),
            "{sql} {growth:?}: {refused:?}"
        );
    }
    let rows = handle
        .execute_authorized(
            SqlRequest::Query {
                sql: "SELECT a, (SELECT user_version FROM pragma_user_version) FROM t".into(),
                params: vec![],
                max_rows: None,
                max_bytes: None,
            },
            None,
            denied(),
            GrowthPolicy::Allow,
        )
        .await
        .unwrap();
    match rows.response {
        crate::sql::types::SqlResponse::Query(q) => assert_eq!(
            q.rows,
            vec![vec![SqlValue::Integer(1), SqlValue::Integer(0)]]
        ),
        other => panic!("not a query response: {other:?}"),
    }
}

/// Fill the working copy's main file with `bytes` of data, checkpointed, so
/// the database is large while its WAL is empty.
fn grow_main_file(rig: &Rig, bytes: u64) {
    let conn = Connection::open(rig.main_path()).unwrap();
    conn.execute_batch(&format!("INSERT INTO items (v) VALUES (zeroblob({bytes}))"))
        .unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
}

#[tokio::test]
async fn a_large_database_takes_writes_under_the_default_backlog_cap_until_unuploaded_bytes_reach_it(
) {
    use crate::sql::store::local::DEFAULT_MAX_BACKLOG_BYTES;
    use crate::sql::types::SqlBusyStage;

    let rig = Rig::new("backlog-large-db").await;
    rig.create_working_copy(10);
    grow_main_file(&rig, DEFAULT_MAX_BACKLOG_BYTES + 1024 * 1024);
    rig.make_store_master().await;
    let main = std::fs::metadata(rig.main_path()).unwrap().len();
    assert!(main > DEFAULT_MAX_BACKLOG_BYTES, "{main}");

    let service = rig
        .service(Arc::new(ProbeSink::default()), plain())
        .with_default_store_backlog_bounds();
    insert(&service, &rig.space, "a").await.unwrap();
    insert(&service, &rig.space, "b").await.unwrap();

    // A restart forgets what was published; the main file is still not
    // counted as bytes the store is behind by.
    service.stop_actor(&rig.space, DB).await;
    drop(service);
    let service = rig
        .service(Arc::new(ProbeSink::default()), plain())
        .with_default_store_backlog_bounds();
    insert(&service, &rig.space, "c").await.unwrap();
    insert(&service, &rig.space, "d").await.unwrap();

    // Un-uploaded WAL past the cap holds the next write back.
    run(
        &service,
        &rig.space,
        &format!("INSERT INTO items (v) VALUES (zeroblob({DEFAULT_MAX_BACKLOG_BYTES}))"),
    )
    .await
    .unwrap();
    let refused = insert(&service, &rig.space, "held").await;
    assert!(
        matches!(refused, Err(SqlError::Busy(SqlBusyStage::StoreBacklog))),
        "{refused:?}"
    );

    // A publish that catches up clears it.
    let seq = validate_working_copy(&rig.main_path()).unwrap();
    let cid = hash_file(&rig.main_path()).unwrap();
    service.local_files().set_published(&key(&rig), &cid, seq);
    insert(&service, &rig.space, "after-publish").await.unwrap();
    assert_eq!(count(&service, &rig.space).await, 7);
}

#[tokio::test]
async fn a_backstop_rotation_keeps_unuploaded_bytes_in_the_backlog_until_a_publish_past_it() {
    use crate::sql::store::local::DEFAULT_MAX_BACKLOG_BYTES;
    use std::time::{Duration, Instant};

    let rig = Rig::new("backlog-rotation").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let service = rig.service(Arc::new(ProbeSink::default()), plain());

    let blob = 25 * 1024 * 1024;
    for _ in 0..2 {
        run(
            &service,
            &rig.space,
            &format!("INSERT INTO items (v) VALUES (zeroblob({blob}))"),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        std::fs::metadata(rig.wal_path()).map_or(0, |m| m.len()),
        0,
        "the second write's backstop folded the WAL in"
    );
    let files = service.local_files();
    let exceeded = |files: &crate::sql::store::local::LocalFiles| {
        files.backlog_exceeded(
            &key(&rig),
            Instant::now(),
            Duration::ZERO,
            DEFAULT_MAX_BACKLOG_BYTES,
        )
    };
    assert!(exceeded(&files), "the folded WAL was never uploaded");

    let seq = validate_working_copy(&rig.main_path()).unwrap();
    let cid = hash_file(&rig.main_path()).unwrap();
    files.set_published(&key(&rig), &cid, seq);
    assert!(!exceeded(&files));
}

#[tokio::test]
async fn a_lease_enforcing_gate_refuses_a_live_actor_when_the_mode_cannot_be_read() {
    use crate::sql::store::local::LeasedModeGate;
    use crate::sql::store::mode::acquire_or_renew_lease;
    use sea_orm::ConnectionTrait;
    use std::time::Duration;

    // Fenced, then the control database fails: the gate stays fenced and the
    // service closes the actor.
    let rig = Rig::new("leased-down-fenced").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let space = rig.space.to_string();
    let db = DbRef {
        space: &space,
        db_id: DB,
    };
    let gate = Arc::new(LeasedModeGate::new(rig.control.clone(), "node-a"));
    gate.renew_lease(&db, 1).await.unwrap();
    let service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(gate.clone());
    insert(&service, &rig.space, "a").await.unwrap();
    assert!(service.databases.contains_key(&key(&rig)));
    gate.fence_epoch(&db, 1);
    rig.control
        .execute_unprepared("DROP TABLE sql_store_mode")
        .await
        .unwrap();
    let refused = insert(&service, &rig.space, "b").await;
    assert!(matches!(refused, Err(SqlError::Unavailable)), "{refused:?}");
    assert!(!service.databases.contains_key(&key(&rig)));

    // An expired lease, then the control database fails: reads and writes
    // are both refused rather than served from the live actor.
    let rig = Rig::new("leased-down-expired").await;
    rig.create_working_copy(10);
    rig.make_store_master().await;
    let space = rig.space.to_string();
    let db = DbRef {
        space: &space,
        db_id: DB,
    };
    let gate = Arc::new(
        LeasedModeGate::new(rig.control.clone(), "node-a")
            .with_lease_bounds(Duration::from_millis(80), Duration::from_millis(20)),
    );
    let grant = acquire_or_renew_lease(
        &rig.control,
        &db,
        "node-a",
        1,
        Duration::from_secs(30),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    gate.record_lease_grant((space.clone(), DB.to_string()), grant);
    let service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(gate.clone());
    insert(&service, &rig.space, "a").await.unwrap();
    gate.renew_lease(&db, 1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(90)).await;
    rig.control
        .execute_unprepared("DROP TABLE sql_store_mode")
        .await
        .unwrap();
    let write = insert(&service, &rig.space, "b").await;
    assert!(matches!(write, Err(SqlError::Unavailable)), "{write:?}");
    let read = query(&service, &rig.space, "SELECT count(*) FROM items").await;
    assert!(matches!(read, Err(SqlError::Unavailable)), "{read:?}");
}

#[tokio::test]
async fn lease_enforcing_gate_refuses_live_pg_master_actor_when_mode_unreadable() {
    use crate::sql::store::local::LeasedModeGate;
    use sea_orm::ConnectionTrait;

    let rig = Rig::new("pg-actor-mode-unreadable").await;
    let space = rig.space.to_string();
    let db = DbRef {
        space: &space,
        db_id: DB,
    };
    let gate = Arc::new(LeasedModeGate::new(rig.control.clone(), "node-a"));
    let service =
        SqlService::new(rig.base(), 0, rig.repo.clone()).with_store_master_gate(gate.clone());

    run(&service, &rig.space, "CREATE TABLE items (v TEXT)")
        .await
        .unwrap();
    insert(&service, &rig.space, "pg-row").await.unwrap();
    let live = service.databases.get(&key(&rig)).unwrap();
    assert!(!live.is_store_master());
    drop(live);

    gate.invalidate(&db);
    rig.control
        .execute_unprepared("DROP TABLE sql_store_mode")
        .await
        .unwrap();

    let write = insert(&service, &rig.space, "refused").await;
    assert!(matches!(write, Err(SqlError::Unavailable)), "{write:?}");
    let read = query(&service, &rig.space, "SELECT count(*) FROM items").await;
    assert!(matches!(read, Err(SqlError::Unavailable)), "{read:?}");
}

#[tokio::test]
async fn replaced_pg_master_actor_rotation_records_folded_wal_backlog() {
    use crate::sql::store::local::init_working_copy;
    use crate::sql::types::SqlBusyStage;
    use std::time::{Duration, Instant};

    let rig = Rig::new("pg-actor-replaced-rotation").await;
    let sink = Arc::new(ProbeSink::default());
    let gate = rig.gate();
    let service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(sink)
        .with_store_master_gate(gate.clone())
        .with_store_backlog_bounds(Duration::from_secs(600), 512 * 1024);

    // Seed table in PgMaster, establish a valid working-copy counter at 10,
    // then reopen the pg-master actor and leave > 512 KiB of committed WAL
    // frames open inside its SQLite WAL before store-master takes over.
    run(&service, &rig.space, "CREATE TABLE items (v BLOB)")
        .await
        .unwrap();
    service.stop_actor(&rig.space, DB).await;
    init_working_copy(&rig.main_path(), 10).unwrap();

    run(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES (zeroblob(1048576))",
    )
    .await
    .unwrap();
    let old_actor = service.databases.get(&key(&rig)).unwrap().clone();
    assert!(!old_actor.is_store_master());

    rig.make_store_master().await;
    let space_str = rig.space.to_string();
    gate.invalidate(&DbRef {
        space: &space_str,
        db_id: DB,
    });

    // First store-master write swaps the pg-master actor out and rotates.
    run(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES (zeroblob(16))",
    )
    .await
    .unwrap();

    // The ~1 MiB WAL folded during the pg-master actor swap must be accounted
    // for in the store backlog right away, refusing the next write.
    assert!(
        service.local_files().backlog_exceeded(
            &key(&rig),
            Instant::now(),
            Duration::ZERO,
            512 * 1024
        ),
        "folded WAL bytes from replaced pg-master actor must stay in backlog"
    );
    let refused = run(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES (zeroblob(16))",
    )
    .await;
    assert!(
        matches!(refused, Err(SqlError::Busy(SqlBusyStage::StoreBacklog))),
        "{refused:?}"
    );

    // Late publish before the rotation seq must NOT clear the backlog, whereas
    // publishing at the post-rotation seq clears it.
    let seq = validate_working_copy(&rig.main_path()).unwrap();
    let cid = hash_file(&rig.main_path()).unwrap();
    service
        .local_files()
        .set_published(&key(&rig), "stale-cid", 10);
    assert!(
        service.local_files().backlog_exceeded(
            &key(&rig),
            Instant::now(),
            Duration::ZERO,
            512 * 1024
        ),
        "publish prior to replaced-actor rotation must not clear folded backlog"
    );
    service.local_files().set_published(&key(&rig), &cid, seq);
    assert!(!service.local_files().backlog_exceeded(
        &key(&rig),
        Instant::now(),
        Duration::ZERO,
        512 * 1024
    ));
}

#[derive(Default)]
struct RecordedHydrationMetrics {
    counts: Mutex<
        Vec<(
            crate::sql::store::shadow::metrics::StoreHydrationResult,
            u64,
        )>,
    >,
}

impl crate::sql::store::shadow::metrics::StoreHydrationMetrics for RecordedHydrationMetrics {
    fn store_hydration(
        &self,
        result: crate::sql::store::shadow::metrics::StoreHydrationResult,
        bytes: u64,
        _seconds: f64,
    ) {
        self.counts.lock().unwrap().push((result, bytes));
    }
}

#[derive(Default, Clone)]
struct LogCapture {
    lines: Arc<Mutex<Vec<String>>>,
}

struct CaptureLayer(LogCapture);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CaptureLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        struct LineVisitor(String);
        impl tracing::field::Visit for LineVisitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{}={:?};", field.name(), value));
            }
        }
        let mut visitor = LineVisitor(String::new());
        event.record(&mut visitor);
        self.0.lines.lock().unwrap().push(visitor.0);
    }
}

async fn publish_local_copy_to_store(
    rig: &Rig,
    store: &dyn crate::sql::store::object::SqlObjectStore,
    at_seq: u64,
    owner: &str,
) -> String {
    use crate::sql::store::{
        manifest::{
            now_timestamp, DbSqlManifest, ObjectRecord, PublishChain, PublishOutcome, SqlManifest,
            SNAPSHOT_FORMAT,
        },
        object::sha256_file,
        Lineage, ObjectKey, PublishId,
    };
    let tmp = tempfile::NamedTempFile::new().unwrap();
    {
        let src = Connection::open(rig.main_path()).unwrap();
        let mut dst = Connection::open(tmp.path()).unwrap();
        let backup = rusqlite::backup::Backup::new(&src, &mut dst).unwrap();
        backup
            .run_to_completion(i32::MAX, std::time::Duration::ZERO, None)
            .unwrap();
    }
    let meta = sha256_file(tmp.path()).await.unwrap();
    let cid = hash_file(tmp.path()).unwrap();
    let db_ref = DbRef {
        space: &rig.space.to_string(),
        db_id: DB,
    };
    let key = ObjectKey::snapshot(&db_ref, &Lineage::random(), at_seq, &meta.sha256).unwrap();
    store.put_file(&key, tmp.path(), meta.bytes).await.unwrap();
    let manifest = DbSqlManifest::new(rig.control.clone());
    let out = manifest
        .publish_chain_at_epoch(
            &db_ref,
            None,
            PublishChain {
                objects: vec![ObjectRecord::plaintext(
                    key,
                    SNAPSHOT_FORMAT,
                    meta.bytes,
                    now_timestamp(),
                )],
                base_checkpoint_cid: cid.clone(),
                publish_id: PublishId::random(),
                now: now_timestamp(),
            },
            1,
            owner,
        )
        .await
        .unwrap();
    assert!(matches!(out, PublishOutcome::Published(_)));
    cid
}

struct BarrierObjectStore {
    inner: crate::sql::store::MemorySqlObjectStore,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    gated: AtomicBool,
}

#[async_trait]
impl crate::sql::store::object::SqlObjectStore for BarrierObjectStore {
    async fn put_file(
        &self,
        key: &crate::sql::store::ObjectKey,
        path: &Path,
        size: u64,
    ) -> Result<crate::sql::store::PutOutcome, crate::sql::store::SqlStoreError> {
        self.inner.put_file(key, path, size).await
    }

    async fn get_to_file(
        &self,
        key: &crate::sql::store::ObjectKey,
        dest: &Path,
        max_bytes: u64,
    ) -> Result<Option<crate::sql::store::ObjectMeta>, crate::sql::store::SqlStoreError> {
        if self.gated.load(Ordering::Acquire) {
            self.entered.notify_waiters();
            self.release.notified().await;
        }
        self.inner.get_to_file(key, dest, max_bytes).await
    }

    async fn get_range(
        &self,
        key: &crate::sql::store::ObjectKey,
        range: crate::storage::ByteRangeSpec,
    ) -> Result<Option<crate::sql::store::object::ObjectRange>, crate::sql::store::SqlStoreError>
    {
        self.inner.get_range(key, range).await
    }

    async fn head(
        &self,
        key: &crate::sql::store::ObjectKey,
    ) -> Result<Option<crate::sql::store::ObjectMeta>, crate::sql::store::SqlStoreError> {
        self.inner.head(key).await
    }
}

#[tokio::test]
async fn p43_missing_working_copy_never_auto_hydrates_and_recover_from_store_reclaims_owner_lost() {
    use crate::database_artifacts::{
        freeze_artifact, ArtifactExpectation, DatabaseArtifactRepository,
    };
    use crate::sql::store::hydrate::HydrationConfig;
    use crate::sql::store::local::LeasedModeGate;
    use crate::sql::store::mode::{
        mark_owner_lost, read_mode, transition_row, Expected, StoreMode,
    };
    use crate::sql::store::shadow::budget::DiskBudget;
    use crate::sql::store::MemorySqlObjectStore;
    use std::time::Duration;
    use tracing_subscriber::layer::SubscriberExt;

    let rig = Rig::new("p43-recover").await;
    rig.create_working_copy(9);

    // Populate a frozen Postgres artifact at revision 3 (< manifest_last_seq 10)
    // to verify SEED = max(frozen_pg_revision, manifest_last_seq) + 1 = 11.
    let space_str = rig.space.to_string();
    let exported = std::fs::read(rig.main_path()).unwrap();
    let a1 = rig
        .repo
        .save(
            "sql",
            &space_str,
            DB,
            bytes::Bytes::from(exported.clone()),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
    let a2 = rig
        .repo
        .save(
            "sql",
            &space_str,
            DB,
            bytes::Bytes::from(exported.clone()),
            ArtifactExpectation::Derived {
                revision: a1.revision,
                checkpoint_content_hash: a1.checkpoint_content_hash,
            },
        )
        .await
        .unwrap();
    let a3 = rig
        .repo
        .save(
            "sql",
            &space_str,
            DB,
            bytes::Bytes::from(exported),
            ArtifactExpectation::Derived {
                revision: a2.revision,
                checkpoint_content_hash: a2.checkpoint_content_hash,
            },
        )
        .await
        .unwrap();
    assert_eq!(a3.revision, 3);
    assert!(freeze_artifact(
        &rig.control,
        "sql",
        &space_str,
        DB,
        a3.revision,
        &a3.checkpoint_content_hash,
    )
    .await
    .unwrap());

    // Move mode to store_master under "owner-a", write "before-loss", snapshot at seq 10.
    let db_ref = DbRef {
        space: &space_str,
        db_id: DB,
    };
    let e0 = transition_row(&rig.control, &db_ref, None, StoreMode::Shadow, None)
        .await
        .unwrap();
    let e1 = transition_row(
        &rig.control,
        &db_ref,
        Some(Expected {
            mode: StoreMode::Shadow,
            epoch: e0,
        }),
        StoreMode::CuttingOver,
        None,
    )
    .await
    .unwrap();
    transition_row(
        &rig.control,
        &db_ref,
        Some(Expected {
            mode: StoreMode::CuttingOver,
            epoch: e1,
        }),
        StoreMode::StoreMaster,
        Some("owner-a"),
    )
    .await
    .unwrap();

    let sink_a = Arc::new(ProbeSink::default());
    let svc_a = rig.service(sink_a, plain());
    insert(&svc_a, &rig.space, "before-loss").await.unwrap();
    svc_a.stop_actor(&rig.space, DB).await;

    let store = Arc::new(MemorySqlObjectStore::default());
    publish_local_copy_to_store(&rig, &*store, 10, "owner-a").await;

    // Simulate owner loss and complete wipe of local working copy files.
    mark_owner_lost(
        &rig.control,
        &db_ref,
        1,
        Duration::ZERO,
        Some("owner_heartbeat_expired"),
    )
    .await
    .unwrap();
    for path in [rig.main_path(), seq_path(&rig.main_path()), rig.wal_path()] {
        let _ = std::fs::remove_file(path);
    }

    // Build replacement service on owner-b with LeasedModeGate + recorded metrics.
    let gate_b = Arc::new(LeasedModeGate::new(rig.control.clone(), "owner-b"));
    let metrics = Arc::new(RecordedHydrationMetrics::default());
    let sink_b = Arc::new(ProbeSink::default());
    let svc_b = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_durability(plain())
        .with_shadow(sink_b)
        .with_store_master_gate(gate_b)
        .with_store_hydration_metrics(metrics.clone());

    // Never auto-hydrates on normal read/write requests (even while owner_lost or
    // same-node store_master with missing files).
    assert!(matches!(
        query(&svc_b, &rig.space, "SELECT count(*) FROM items").await,
        Err(SqlError::Unavailable)
    ));
    assert!(matches!(
        insert(&svc_b, &rig.space, "no-auto-hydrate").await,
        Err(SqlError::Unavailable)
    ));
    assert!(!rig.main_path().exists());
    assert!(!seq_path(&rig.main_path()).exists());

    // Capture structured recovery logs cleanly without PII or db/space plaintext.
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::registry().with(CaptureLayer(capture.clone()));
    // With a single registered dispatcher, tracing-core lets whichever thread
    // first reaches a callsite decide its interest from that thread's own
    // default. Other tests reach these callsites from their own threads, so a
    // second dispatcher stays registered to make every callsite's interest
    // account for this thread's subscriber.
    let _second_dispatch = tracing::Dispatch::new(tracing_subscriber::registry());
    let _sub_guard = tracing::subscriber::set_default(subscriber);

    let ctx = super::StoreRecoveryContext {
        control: rig.control.clone(),
        store: store.clone(),
        disk: DiskBudget::new(rig.dir.path().join("recovery-scratch"), 32 * 1024 * 1024),
        node_id: "owner-b".to_owned(),
        lease_ttl: Duration::from_secs(30),
        lease_safety_margin: Duration::from_secs(5),
        hydration: Some(HydrationConfig::default()),
        encryption: None,
    };
    let report = svc_b
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .expect("explicit recover_from_store should succeed");

    assert_eq!(report.frontier_seq, 10);
    assert_eq!(report.frozen_pg_revision, Some(3));
    assert_eq!(report.seed_seq, 11);
    assert_eq!(report.final_seq, 11);
    assert_eq!(report.epoch, 3);
    assert!(report.reclaimed_from_owner_lost);
    assert_eq!(
        report.loss_window_kind,
        "owner_lost_unbounded_after_frontier"
    );
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 11);

    let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
    assert_eq!(mode.mode, StoreMode::StoreMaster);
    assert_eq!(mode.epoch, 3);
    assert_eq!(mode.owner_node.as_deref(), Some("owner-b"));
    assert_eq!(mode.owner_lost_evidence, None);

    // Check emitted structured trace event has frontier_seq & loss-window, NO space/db/SQL PII.
    let recorded_lines = capture.lines.lock().unwrap().join("\n");
    assert!(
        recorded_lines.contains("sql_store_recovered_from_store"),
        "{recorded_lines}"
    );
    assert!(
        recorded_lines.contains("frontier_seq=10"),
        "{recorded_lines}"
    );
    assert!(
        recorded_lines.contains("loss_window_kind=\"owner_lost_unbounded_after_frontier\""),
        "{recorded_lines}"
    );
    assert!(
        !recorded_lines.contains(&space_str),
        "must not log space plaintext"
    );
    assert!(
        !recorded_lines.contains("before-loss"),
        "must not log SQL payload"
    );

    // Restored rows are present, and first post-recovery local write gets seq = 12 > 11 > 10 > 3.
    assert_eq!(count(&svc_b, &rig.space).await, 1);
    insert(&svc_b, &rig.space, "after-recovery").await.unwrap();
    assert_eq!(count(&svc_b, &rig.space).await, 2);
    assert_eq!(read_seq(&rig.main_path()).unwrap(), 12);

    assert_eq!(
        metrics.counts.lock().unwrap().as_slice(),
        &[(
            crate::sql::store::shadow::metrics::StoreHydrationResult::Ok,
            report.bytes
        )]
    );
}

#[tokio::test]
async fn p43_single_flight_hydration_returns_busy_hydration_to_concurrent_requests() {
    use crate::sql::store::local::LeasedModeGate;
    use crate::sql::store::mode::mark_owner_lost;
    use crate::sql::store::shadow::budget::DiskBudget;
    use crate::sql::store::shadow::metrics::StoreHydrationResult;
    use crate::sql::store::MemorySqlObjectStore;
    use std::time::Duration;

    let rig = Rig::new("p43-single-flight").await;
    rig.create_working_copy(5);
    rig.make_store_master().await;

    let space_str = rig.space.to_string();
    let db_ref = DbRef {
        space: &space_str,
        db_id: DB,
    };

    let svc_seed = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&svc_seed, &rig.space, "v1").await.unwrap();
    svc_seed.stop_actor(&rig.space, DB).await;

    let store = Arc::new(BarrierObjectStore {
        inner: MemorySqlObjectStore::default(),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        gated: AtomicBool::new(false),
    });
    publish_local_copy_to_store(&rig, &*store, 6, "node-a").await;

    // Transition to owner_lost and remove local working copy.
    mark_owner_lost(&rig.control, &db_ref, 1, Duration::ZERO, Some("disk_loss"))
        .await
        .unwrap();
    for path in [rig.main_path(), seq_path(&rig.main_path()), rig.wal_path()] {
        let _ = std::fs::remove_file(path);
    }
    store.gated.store(true, Ordering::Release);

    let metrics = Arc::new(RecordedHydrationMetrics::default());
    let gate = Arc::new(LeasedModeGate::new(rig.control.clone(), "node-b"));
    let svc = Arc::new(
        SqlService::new(rig.base(), 0, rig.repo.clone())
            .with_durability(plain())
            .with_shadow(Arc::new(ProbeSink::default()))
            .with_store_master_gate(gate)
            .with_store_hydration_metrics(metrics.clone()),
    );
    let ctx = Arc::new(super::StoreRecoveryContext {
        control: rig.control.clone(),
        store: store.clone(),
        disk: DiskBudget::new(rig.dir.path().join("sf-scratch"), 32 * 1024 * 1024),
        node_id: "node-b".to_owned(),
        lease_ttl: Duration::from_secs(30),
        lease_safety_margin: Duration::from_secs(5),
        hydration: None,
        encryption: None,
    });

    // Spawn single-flight hydration and wait until it enters object-store download.
    let svc_bg = Arc::clone(&svc);
    let ctx_bg = Arc::clone(&ctx);
    let space_bg = rig.space.clone();
    let entered = store.entered.notified();
    let recovery =
        tokio::spawn(async move { svc_bg.recover_from_store(&space_bg, DB, &ctx_bg).await });
    entered.await;

    // Concurrent reads, writes, exports, and second recovery all return
    // SqlError::Busy(SqlBusyStage::Hydration) immediately instead of hanging.
    let read_err = query(&svc, &rig.space, "SELECT count(*) FROM items")
        .await
        .expect_err("concurrent read during hydration must return Busy(Hydration)");
    assert!(
        matches!(
            read_err,
            SqlError::Busy(crate::sql::types::SqlBusyStage::Hydration)
        ),
        "unexpected err: {read_err:?}"
    );

    let write_err = insert(&svc, &rig.space, "concurrent-write")
        .await
        .expect_err("concurrent write during hydration must return Busy(Hydration)");
    assert!(
        matches!(
            write_err,
            SqlError::Busy(crate::sql::types::SqlBusyStage::Hydration)
        ),
        "unexpected err: {write_err:?}"
    );

    let export_err = svc
        .export(&rig.space, DB)
        .await
        .expect_err("concurrent export during hydration must return Busy(Hydration)");
    assert!(
        matches!(
            export_err,
            SqlError::Busy(crate::sql::types::SqlBusyStage::Hydration)
        ),
        "unexpected err: {export_err:?}"
    );

    let second_rec = svc
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .expect_err("concurrent recover_from_store must fail single-flight with Busy(Hydration)");
    assert!(
        matches!(
            second_rec,
            SqlError::Busy(crate::sql::types::SqlBusyStage::Hydration)
        ),
        "unexpected err: {second_rec:?}"
    );

    // Release active hydration and verify everything finishes cleanly.
    store.release.notify_waiters();
    let report = recovery
        .await
        .unwrap()
        .expect("recovery should finish cleanly");
    assert_eq!(report.frontier_seq, 6);
    assert_eq!(count(&svc, &rig.space).await, 1);

    let recorded = metrics.counts.lock().unwrap();
    assert!(recorded
        .iter()
        .any(|(r, _)| *r == StoreHydrationResult::Busy));
    assert!(recorded.iter().any(|(r, _)| *r == StoreHydrationResult::Ok));
}

#[tokio::test]
async fn p43_recovery_timeout_releases_flight_slot_cleans_disk_and_allows_retry() {
    use crate::sql::store::hydrate::HydrationConfig;
    use crate::sql::store::local::LeasedModeGate;
    use crate::sql::store::mode::mark_owner_lost;
    use crate::sql::store::shadow::budget::DiskBudget;
    use crate::sql::store::shadow::metrics::StoreHydrationResult;
    use crate::sql::store::MemorySqlObjectStore;
    use std::time::Duration;

    struct DelayedStore {
        inner: MemorySqlObjectStore,
        delay_ms: std::sync::atomic::AtomicU64,
    }

    #[async_trait]
    impl crate::sql::store::object::SqlObjectStore for DelayedStore {
        async fn put_file(
            &self,
            key: &crate::sql::store::ObjectKey,
            path: &Path,
            size: u64,
        ) -> Result<crate::sql::store::PutOutcome, crate::sql::store::SqlStoreError> {
            self.inner.put_file(key, path, size).await
        }

        async fn get_to_file(
            &self,
            key: &crate::sql::store::ObjectKey,
            dest: &Path,
            max_bytes: u64,
        ) -> Result<Option<crate::sql::store::ObjectMeta>, crate::sql::store::SqlStoreError>
        {
            let ms = self.delay_ms.load(Ordering::Acquire);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            self.inner.get_to_file(key, dest, max_bytes).await
        }

        async fn get_range(
            &self,
            key: &crate::sql::store::ObjectKey,
            range: crate::storage::ByteRangeSpec,
        ) -> Result<Option<crate::sql::store::object::ObjectRange>, crate::sql::store::SqlStoreError>
        {
            self.inner.get_range(key, range).await
        }

        async fn head(
            &self,
            key: &crate::sql::store::ObjectKey,
        ) -> Result<Option<crate::sql::store::ObjectMeta>, crate::sql::store::SqlStoreError>
        {
            self.inner.head(key).await
        }
    }

    let rig = Rig::new("p43-timeout").await;
    rig.create_working_copy(5);
    rig.make_store_master().await;
    let svc_seed = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&svc_seed, &rig.space, "timed-row").await.unwrap();
    svc_seed.stop_actor(&rig.space, DB).await;

    let store = Arc::new(DelayedStore {
        inner: MemorySqlObjectStore::default(),
        delay_ms: std::sync::atomic::AtomicU64::new(0),
    });
    publish_local_copy_to_store(&rig, &*store, 7, "node-a").await;

    let space_str = rig.space.to_string();
    let db_ref = DbRef {
        space: &space_str,
        db_id: DB,
    };
    mark_owner_lost(&rig.control, &db_ref, 1, Duration::ZERO, Some("disk_loss"))
        .await
        .unwrap();
    for path in [rig.main_path(), seq_path(&rig.main_path()), rig.wal_path()] {
        let _ = std::fs::remove_file(path);
    }

    let metrics = Arc::new(RecordedHydrationMetrics::default());
    let disk = DiskBudget::new(rig.dir.path().join("to-scratch"), 32 * 1024 * 1024);
    let svc = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_durability(plain())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(Arc::new(LeasedModeGate::new(rig.control.clone(), "node-b")))
        .with_store_hydration_config(HydrationConfig::new(Duration::from_millis(60)).unwrap())
        .with_store_hydration_metrics(metrics.clone());

    store.delay_ms.store(1500, Ordering::Release);
    let mut ctx = super::StoreRecoveryContext {
        control: rig.control.clone(),
        store: store.clone(),
        disk: disk.clone(),
        node_id: "node-b".to_owned(),
        lease_ttl: Duration::from_secs(30),
        lease_safety_margin: Duration::from_secs(5),
        hydration: None,
        encryption: None,
    };

    let err = svc
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .expect_err("slow recovery must time out");
    assert!(
        matches!(
            err,
            SqlError::Busy(crate::sql::types::SqlBusyStage::Hydration)
        ),
        "unexpected err: {err:?}"
    );
    assert!(!rig.main_path().exists());
    assert!(!seq_path(&rig.main_path()).exists());
    assert_eq!(disk.reserved(), 0);
    // The timeout may have struck before the scratch directory was made.
    let scratch = std::fs::read_dir(rig.dir.path().join("to-scratch"));
    assert_eq!(scratch.map_or(0, Iterator::count), 0);

    // Next attempt (with store healthy again) proves the single-flight guard was freed.
    // A slot still held refuses at once, so the retry needs no short timeout.
    store.delay_ms.store(0, Ordering::Release);
    ctx.hydration = Some(HydrationConfig::default());
    let report = svc.recover_from_store(&rig.space, DB, &ctx).await.unwrap();
    assert_eq!(report.frontier_seq, 7);
    assert_eq!(count(&svc, &rig.space).await, 1);

    let recorded = metrics.counts.lock().unwrap();
    assert_eq!(recorded[0].0, StoreHydrationResult::TimedOut);
    assert_eq!(recorded[1].0, StoreHydrationResult::Ok);
}

#[tokio::test]
async fn p43_recover_from_store_refuses_purged_space_without_materialising() {
    use crate::space_purge_fence::SpacePurgeFence;
    use crate::space_purge_ledger::LedgerKeys;
    use crate::sql::store::shadow::budget::DiskBudget;
    use crate::sql::store::MemorySqlObjectStore;
    use sea_orm::TransactionTrait;
    use std::time::Duration;

    let rig = Rig::new("p43-purged").await;
    rig.create_working_copy(5);
    rig.make_store_master().await;
    let svc_seed = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&svc_seed, &rig.space, "purged-row").await.unwrap();
    svc_seed.stop_actor(&rig.space, DB).await;
    let store = Arc::new(MemorySqlObjectStore::default());
    publish_local_copy_to_store(&rig, &*store, 6, "node-a").await;
    for path in [rig.main_path(), seq_path(&rig.main_path()), rig.wal_path()] {
        let _ = std::fs::remove_file(path);
    }

    let keys = Arc::new(
        LedgerKeys::new(
            "test".into(),
            std::collections::BTreeMap::from([("test".into(), vec![9; 32])]),
        )
        .unwrap(),
    );
    let fence = Arc::new(SpacePurgeFence::new(keys.clone()));
    fence.set_serving_ready(true);
    let svc = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_durability(plain())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(rig.gate())
        .with_space_purge_fence(fence.clone(), rig.control.clone().into());

    let digest = keys
        .target_hmac("test", "space", &rig.space.to_string())
        .unwrap();
    let tx = rig.control.begin().await.unwrap();
    fence
        .fence_hmac(&tx, "space", "test", &digest)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let ctx = super::StoreRecoveryContext {
        control: rig.control.clone(),
        store,
        disk: DiskBudget::new(rig.dir.path().join("purged-scratch"), 32 * 1024 * 1024),
        node_id: "node-a".to_owned(),
        lease_ttl: Duration::from_secs(30),
        lease_safety_margin: Duration::from_secs(5),
        hydration: None,
        encryption: None,
    };
    let err = svc
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SqlError::SpaceDeleted),
        "unexpected err: {err:?}"
    );
    assert!(!rig.main_path().exists());
    assert!(!seq_path(&rig.main_path()).exists());
}

#[tokio::test]
async fn p43_recover_from_store_fails_closed_on_orphan_seq_without_downloading() {
    use crate::sql::store::local::{init_working_copy, read_seq, LeasedModeGate};
    use crate::sql::store::mode::mark_owner_lost;
    use crate::sql::store::shadow::budget::DiskBudget;
    use crate::sql::store::shadow::metrics::StoreHydrationResult;
    use crate::sql::store::MemorySqlObjectStore;
    use std::time::Duration;

    struct CountingObjectStore {
        inner: MemorySqlObjectStore,
        get_calls: AtomicUsize,
        head_calls: AtomicUsize,
    }

    #[async_trait]
    impl crate::sql::store::object::SqlObjectStore for CountingObjectStore {
        async fn put_file(
            &self,
            key: &crate::sql::store::ObjectKey,
            path: &Path,
            size: u64,
        ) -> Result<crate::sql::store::PutOutcome, crate::sql::store::SqlStoreError> {
            self.inner.put_file(key, path, size).await
        }

        async fn get_to_file(
            &self,
            key: &crate::sql::store::ObjectKey,
            dest: &Path,
            max_bytes: u64,
        ) -> Result<Option<crate::sql::store::ObjectMeta>, crate::sql::store::SqlStoreError>
        {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_to_file(key, dest, max_bytes).await
        }

        async fn get_range(
            &self,
            key: &crate::sql::store::ObjectKey,
            range: crate::storage::ByteRangeSpec,
        ) -> Result<Option<crate::sql::store::object::ObjectRange>, crate::sql::store::SqlStoreError>
        {
            self.inner.get_range(key, range).await
        }

        async fn head(
            &self,
            key: &crate::sql::store::ObjectKey,
        ) -> Result<Option<crate::sql::store::ObjectMeta>, crate::sql::store::SqlStoreError>
        {
            self.head_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.head(key).await
        }
    }

    let rig = Rig::new("p43-orphan-seq").await;
    rig.create_working_copy(5);
    rig.make_store_master().await;
    let svc_seed = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&svc_seed, &rig.space, "persisted-row")
        .await
        .unwrap();
    svc_seed.stop_actor(&rig.space, DB).await;

    let store = Arc::new(CountingObjectStore {
        inner: MemorySqlObjectStore::default(),
        get_calls: AtomicUsize::new(0),
        head_calls: AtomicUsize::new(0),
    });
    publish_local_copy_to_store(&rig, &*store, 6, "node-a").await;

    let space_str = rig.space.to_string();
    let db_ref = DbRef {
        space: &space_str,
        db_id: DB,
    };
    mark_owner_lost(&rig.control, &db_ref, 1, Duration::ZERO, Some("disk_loss"))
        .await
        .unwrap();

    // Leave an orphan `<db>.db.seq` on disk while `<db>.db` is missing.
    let _ = std::fs::remove_file(rig.main_path());
    let _ = std::fs::remove_file(rig.wal_path());
    if !seq_path(&rig.main_path()).exists() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let conn = Connection::open(tmp.path()).unwrap();
        conn.execute_batch("CREATE TABLE t (id INTEGER);").unwrap();
        conn.close().unwrap();
        init_working_copy(tmp.path(), 6).unwrap();
        std::fs::copy(seq_path(tmp.path()), seq_path(&rig.main_path())).unwrap();
    }
    let expected_seq = read_seq(&rig.main_path()).unwrap();
    assert!(!rig.main_path().exists());
    assert!(seq_path(&rig.main_path()).exists());

    let metrics = Arc::new(RecordedHydrationMetrics::default());
    let svc = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_durability(plain())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(Arc::new(LeasedModeGate::new(rig.control.clone(), "node-b")))
        .with_store_hydration_metrics(metrics.clone());
    let ctx = super::StoreRecoveryContext {
        control: rig.control.clone(),
        store: store.clone(),
        disk: DiskBudget::new(rig.dir.path().join("orphan-scratch"), 32 * 1024 * 1024),
        node_id: "node-b".to_owned(),
        lease_ttl: Duration::from_secs(30),
        lease_safety_margin: Duration::from_secs(5),
        hydration: None,
        encryption: None,
    };

    let err = svc
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .expect_err("orphan .db.seq must fail closed before downloading from store");
    assert!(
        matches!(
            err,
            SqlError::Internal(ref msg)
                if msg == "a store-master seq file exists without a valid working copy"
        ),
        "unexpected err: {err:?}"
    );
    assert_eq!(
        store.get_calls.load(Ordering::SeqCst),
        0,
        "must fail closed before any object-store download"
    );
    assert_eq!(
        store.head_calls.load(Ordering::SeqCst),
        0,
        "must fail closed before any object-store head call"
    );
    assert!(!rig.main_path().exists(), "must not create main db");
    assert_eq!(read_seq(&rig.main_path()).unwrap(), expected_seq);
    assert_eq!(
        metrics.counts.lock().unwrap().as_slice(),
        &[(StoreHydrationResult::Failed, 0)]
    );
}

/// A store-master database written by `node-a`, published to the store at
/// `seq`, then lost: the mode row is `owner_lost` at epoch 2 and none of its
/// local files are left.
async fn p43_lost_database(name: &str, seq: u64) -> (Rig, Arc<BarrierObjectStore>) {
    use crate::sql::store::mode::mark_owner_lost;
    use std::time::Duration;

    let rig = Rig::new(name).await;
    rig.create_working_copy(5);
    rig.make_store_master().await;
    let seed = rig.service(Arc::new(ProbeSink::default()), plain());
    insert(&seed, &rig.space, "kept-row").await.unwrap();
    seed.stop_actor(&rig.space, DB).await;

    let store = Arc::new(BarrierObjectStore {
        inner: crate::sql::store::MemorySqlObjectStore::default(),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        gated: AtomicBool::new(false),
    });
    publish_local_copy_to_store(&rig, &*store, seq, "node-a").await;

    let space = rig.space.to_string();
    let db_ref = DbRef {
        space: &space,
        db_id: DB,
    };
    let epoch = mark_owner_lost(&rig.control, &db_ref, 1, Duration::ZERO, Some("disk_loss"))
        .await
        .unwrap();
    assert_eq!(epoch, 2);
    for path in [rig.main_path(), seq_path(&rig.main_path()), rig.wal_path()] {
        let _ = std::fs::remove_file(path);
    }
    (rig, store)
}

fn p43_recovery_service(rig: &Rig, node: &str) -> SqlService {
    use crate::sql::store::local::LeasedModeGate;
    SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_durability(plain())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(Arc::new(LeasedModeGate::new(rig.control.clone(), node)))
}

fn p43_recovery_context(
    rig: &Rig,
    store: Arc<dyn crate::sql::store::object::SqlObjectStore>,
    node: &str,
    disk: Arc<crate::sql::store::shadow::budget::DiskBudget>,
) -> super::StoreRecoveryContext {
    use std::time::Duration;
    super::StoreRecoveryContext {
        control: rig.control.clone(),
        store,
        disk,
        node_id: node.to_owned(),
        lease_ttl: Duration::from_secs(30),
        lease_safety_margin: Duration::from_secs(5),
        hydration: None,
        encryption: None,
    }
}

fn p43_scratch(rig: &Rig, name: &str) -> Arc<crate::sql::store::shadow::budget::DiskBudget> {
    crate::sql::store::shadow::budget::DiskBudget::new(rig.dir.path().join(name), 32 * 1024 * 1024)
}

/// None of the files of a working copy exists.
fn assert_no_working_copy_files(rig: &Rig) {
    let main = rig.main_path();
    for path in [
        main.clone(),
        seq_path(&main),
        rig.wal_path(),
        PathBuf::from(format!("{}-shm", main.display())),
        PathBuf::from(format!("{}-journal", main.display())),
    ] {
        assert!(!path.exists(), "{} must not exist", path.display());
    }
}

fn p43_no_store_hydrations(svc: &SqlService) -> bool {
    svc.store_hydrations.lock().unwrap().is_empty()
}

/// Pause `svc`'s next recovery just before it takes the lease; returns
/// `(reached, resume)`.
fn p43_pause_before_lease(
    svc: &SqlService,
) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let reached = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    *svc.recovery_before_lease.lock().unwrap() = Some((reached.clone(), resume.clone()));
    (reached, resume)
}

#[tokio::test]
async fn p43_recovery_that_loses_the_reclaim_race_leaves_no_files_and_retries_cleanly() {
    use crate::sql::store::mode::StoreMode;
    use crate::sql::store::mode::{mark_owner_lost, read_mode, reclaim_owner_lost, ReclaimSource};
    use std::time::Duration;

    let (rig, store) = p43_lost_database("p43-reclaim-race", 6).await;
    let space = rig.space.to_string();
    let db_ref = DbRef {
        space: &space,
        db_id: DB,
    };
    let svc = Arc::new(p43_recovery_service(&rig, "node-b"));
    let disk = p43_scratch(&rig, "race-scratch");
    let ctx = Arc::new(p43_recovery_context(
        &rig,
        store.clone(),
        "node-b",
        disk.clone(),
    ));

    // node-b passes every check, then node-c reclaims the database first.
    let (reached, resume) = p43_pause_before_lease(&svc);
    let svc_bg = Arc::clone(&svc);
    let ctx_bg = Arc::clone(&ctx);
    let space_bg = rig.space.clone();
    let recovery =
        tokio::spawn(async move { svc_bg.recover_from_store(&space_bg, DB, &ctx_bg).await });
    reached.notified().await;
    let won = reclaim_owner_lost(
        &rig.control,
        &db_ref,
        2,
        "node-c",
        ReclaimSource::StoreFrontier,
        Duration::from_secs(30),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(won.epoch, 3);
    resume.notify_one();

    let err = recovery
        .await
        .unwrap()
        .expect_err("the lost race must refuse");
    assert!(matches!(err, SqlError::Unavailable), "{err:?}");
    assert_no_working_copy_files(&rig);
    assert_eq!(disk.reserved(), 0);
    assert!(p43_no_store_hydrations(&svc));
    let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
    assert_eq!(mode.mode, StoreMode::StoreMaster);
    assert_eq!(mode.epoch, 3);
    assert_eq!(mode.owner_node.as_deref(), Some("node-c"));

    // While node-c owns it, a retry on node-b refuses and still writes nothing.
    *svc.recovery_before_lease.lock().unwrap() = None;
    let err = svc
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .expect_err("a database another node owns is not recovered");
    assert!(matches!(err, SqlError::Unavailable), "{err:?}");
    assert_no_working_copy_files(&rig);

    // Once node-c is lost too, node-b recovers with no cleanup in between.
    mark_owner_lost(&rig.control, &db_ref, 3, Duration::ZERO, Some("disk_loss"))
        .await
        .unwrap();
    let report = svc.recover_from_store(&rig.space, DB, &ctx).await.unwrap();
    assert_eq!(report.frontier_seq, 6);
    assert_eq!(report.seed_seq, 7);
    assert_eq!(report.epoch, 5);
    assert_eq!(validate_working_copy(&rig.main_path()).unwrap(), 7);
    assert_eq!(count(&svc, &rig.space).await, 1);
    assert_eq!(disk.reserved(), 0);
}

#[tokio::test]
async fn p43_recovery_refuses_when_the_mode_epoch_moves_during_download() {
    use crate::sql::store::mode::StoreMode;
    use crate::sql::store::mode::{mark_owner_lost, read_mode, reclaim_owner_lost, ReclaimSource};
    use std::time::Duration;

    let (rig, store) = p43_lost_database("p43-epoch-moves", 6).await;
    let space = rig.space.to_string();
    let db_ref = DbRef {
        space: &space,
        db_id: DB,
    };
    let svc = Arc::new(p43_recovery_service(&rig, "node-b"));
    let disk = p43_scratch(&rig, "epoch-scratch");
    let ctx = Arc::new(p43_recovery_context(
        &rig,
        store.clone(),
        "node-b",
        disk.clone(),
    ));

    store.gated.store(true, Ordering::Release);
    let entered = store.entered.notified();
    let svc_bg = Arc::clone(&svc);
    let ctx_bg = Arc::clone(&ctx);
    let space_bg = rig.space.clone();
    let recovery =
        tokio::spawn(async move { svc_bg.recover_from_store(&space_bg, DB, &ctx_bg).await });
    entered.await;

    // While the download runs, node-c takes the database and is then lost
    // again: the mode reads `owner_lost` once more, two epochs later.
    reclaim_owner_lost(
        &rig.control,
        &db_ref,
        2,
        "node-c",
        ReclaimSource::StoreFrontier,
        Duration::from_secs(30),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let epoch = mark_owner_lost(&rig.control, &db_ref, 3, Duration::ZERO, Some("disk_loss"))
        .await
        .unwrap();
    assert_eq!(epoch, 4);
    tokio::time::sleep(Duration::from_millis(50)).await;
    store.release.notify_waiters();

    let err = recovery
        .await
        .unwrap()
        .expect_err("a moved epoch must refuse");
    assert!(matches!(err, SqlError::Unavailable), "{err:?}");
    assert_no_working_copy_files(&rig);
    assert_eq!(disk.reserved(), 0);
    assert!(p43_no_store_hydrations(&svc));
    let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
    assert_eq!(mode.mode, StoreMode::OwnerLost);
    assert_eq!(
        mode.epoch, 4,
        "the refused recovery must not take the lease"
    );
}

#[tokio::test]
async fn p43_recovery_refuses_when_the_manifest_frontier_moves_during_download() {
    use crate::sql::store::mode::{read_mode, StoreMode};
    use sea_orm::ConnectionTrait;
    use std::time::Duration;

    let (rig, store) = p43_lost_database("p43-frontier-moves", 6).await;
    let space = rig.space.to_string();
    let db_ref = DbRef {
        space: &space,
        db_id: DB,
    };
    let svc = Arc::new(p43_recovery_service(&rig, "node-b"));
    let disk = p43_scratch(&rig, "frontier-scratch");
    let ctx = Arc::new(p43_recovery_context(
        &rig,
        store.clone(),
        "node-b",
        disk.clone(),
    ));

    store.gated.store(true, Ordering::Release);
    let entered = store.entered.notified();
    let svc_bg = Arc::clone(&svc);
    let ctx_bg = Arc::clone(&ctx);
    let space_bg = rig.space.clone();
    let recovery =
        tokio::spawn(async move { svc_bg.recover_from_store(&space_bg, DB, &ctx_bg).await });
    entered.await;

    // The frontier moves on while the mode row stays exactly as it was read.
    rig.control
        .execute_unprepared("UPDATE sql_store_manifest SET last_seq = last_seq + 5")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    store.release.notify_waiters();

    let err = recovery
        .await
        .unwrap()
        .expect_err("a moved frontier must refuse");
    assert!(matches!(err, SqlError::Unavailable), "{err:?}");
    assert_no_working_copy_files(&rig);
    assert_eq!(disk.reserved(), 0);
    assert!(p43_no_store_hydrations(&svc));
    let mode = read_mode(&rig.control, &db_ref).await.unwrap().unwrap();
    assert_eq!(mode.mode, StoreMode::OwnerLost);
    assert_eq!(
        mode.epoch, 2,
        "the refused recovery must not take the lease"
    );
}

#[tokio::test]
async fn p43_space_purge_waits_for_an_in_flight_recovery_and_leaves_nothing_behind() {
    use crate::space_purge_fence::SpacePurgeFence;
    use crate::space_purge_ledger::LedgerKeys;
    use sea_orm::TransactionTrait;
    use std::time::Duration;

    let (rig, store) = p43_lost_database("p43-purge-race", 6).await;
    let keys = Arc::new(
        LedgerKeys::new(
            "test".into(),
            std::collections::BTreeMap::from([("test".into(), vec![9; 32])]),
        )
        .unwrap(),
    );
    let fence = Arc::new(SpacePurgeFence::new(keys.clone()));
    fence.set_serving_ready(true);
    let svc = Arc::new(
        p43_recovery_service(&rig, "node-b")
            .with_space_purge_fence(fence.clone(), rig.control.clone().into()),
    );
    let disk = p43_scratch(&rig, "purge-scratch");
    let ctx = Arc::new(p43_recovery_context(
        &rig,
        store.clone(),
        "node-b",
        disk.clone(),
    ));

    // The recovery passes its last fence check, then the purge fences the
    // space and starts evicting it.
    let (reached, resume) = p43_pause_before_lease(&svc);
    let svc_bg = Arc::clone(&svc);
    let ctx_bg = Arc::clone(&ctx);
    let space_bg = rig.space.clone();
    let recovery =
        tokio::spawn(async move { svc_bg.recover_from_store(&space_bg, DB, &ctx_bg).await });
    reached.notified().await;

    let digest = keys
        .target_hmac("test", "space", &rig.space.to_string())
        .unwrap();
    let tx = rig.control.begin().await.unwrap();
    fence
        .fence_hmac(&tx, "space", "test", &digest)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let svc_purge = Arc::clone(&svc);
    let space_purge = rig.space.clone();
    let purge = tokio::spawn(async move { svc_purge.drain_and_evict_space(&space_purge).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !purge.is_finished(),
        "the purge must wait for the in-flight recovery"
    );

    resume.notify_one();
    recovery
        .await
        .unwrap()
        .expect("the recovery past its fence check completes");
    purge.await.unwrap().expect("the purge completes after it");

    assert_no_working_copy_files(&rig);
    assert!(!rig.main_path().parent().unwrap().exists());
    assert!(p43_no_store_hydrations(&svc));
    assert!(!svc.local.knows_space(&rig.space.to_string()));
    assert!(!svc
        .databases
        .iter()
        .any(|e| e.key().0 == rig.space.to_string()));
    assert!(!svc
        .lineage
        .iter()
        .any(|e| e.key().0 == rig.space.to_string()));
    assert_eq!(disk.reserved(), 0);

    // And the purged space stays gone.
    let err = svc
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .expect_err("a purged space is not recovered");
    assert!(matches!(err, SqlError::SpaceDeleted), "{err:?}");
    assert_no_working_copy_files(&rig);
}

#[tokio::test]
async fn p43_recovery_refuses_when_artifact_metadata_cannot_be_read() {
    use sea_orm::ConnectionTrait;

    let (rig, store) = p43_lost_database("p43-meta-error", 6).await;
    let svc = p43_recovery_service(&rig, "node-b");
    let disk = p43_scratch(&rig, "meta-scratch");
    let ctx = p43_recovery_context(&rig, store.clone(), "node-b", disk.clone());

    rig.control
        .execute_unprepared("ALTER TABLE database_artifact RENAME TO database_artifact_away")
        .await
        .unwrap();
    let err = svc
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .expect_err("SEED cannot be computed without the artifact row");
    assert!(matches!(err, SqlError::Unavailable), "{err:?}");
    assert_no_working_copy_files(&rig);
    assert_eq!(disk.reserved(), 0);
    assert!(p43_no_store_hydrations(&svc));

    rig.control
        .execute_unprepared("ALTER TABLE database_artifact_away RENAME TO database_artifact")
        .await
        .unwrap();
    let report = svc.recover_from_store(&rig.space, DB, &ctx).await.unwrap();
    assert_eq!(report.frontier_seq, 6);
    assert_eq!(disk.reserved(), 0);
}

#[tokio::test]
async fn p43_recovery_refuses_a_stray_wal_beside_the_missing_working_copy() {
    let (rig, store) = p43_lost_database("p43-stray-wal", 6).await;
    let svc = p43_recovery_service(&rig, "node-b");
    let disk = p43_scratch(&rig, "stray-scratch");
    let ctx = p43_recovery_context(&rig, store.clone(), "node-b", disk.clone());

    std::fs::write(rig.wal_path(), b"left over").unwrap();
    let err = svc
        .recover_from_store(&rig.space, DB, &ctx)
        .await
        .expect_err("a stray -wal must refuse");
    assert!(
        matches!(
            err,
            SqlError::Internal(ref msg)
                if msg == "a -wal, -shm or -journal file sits next to the missing working copy"
        ),
        "{err:?}"
    );
    assert!(!rig.main_path().exists());
    assert!(!seq_path(&rig.main_path()).exists());
    assert_eq!(std::fs::read(rig.wal_path()).unwrap(), b"left over");
    assert_eq!(disk.reserved(), 0);
}

#[tokio::test]
async fn p43_recovery_forgets_what_was_remembered_about_the_lost_copy() {
    use crate::database_artifacts::ArtifactExpectation;
    use std::time::{Duration, Instant};

    let (rig, store) = p43_lost_database("p43-stale-entry", 6).await;
    let svc = p43_recovery_service(&rig, "node-b");
    let disk = p43_scratch(&rig, "stale-scratch");
    let ctx = p43_recovery_context(&rig, store.clone(), "node-b", disk.clone());
    let key = key(&rig);

    // What this process remembers of the lost file: a commit past the
    // store frontier that was never uploaded, and a lineage entry.
    let then = Instant::now();
    svc.local
        .record_local_commit(&key, 40, "lost-copy", 4 * 1024 * 1024, 0, then);
    svc.lineage.insert(
        key.clone(),
        super::super::LoadedLineage {
            expectation: ArtifactExpectation::Absent,
            checkpoint_size_bytes: 0,
        },
    );
    let later = then + Duration::from_secs(3_600);
    assert!(svc
        .local
        .backlog_exceeded(&key, later, Duration::from_secs(1), 1));

    let report = svc.recover_from_store(&rig.space, DB, &ctx).await.unwrap();
    assert_eq!(report.frontier_seq, 6);
    assert!(
        !svc.local
            .backlog_exceeded(&key, later, Duration::from_secs(1), 1),
        "nothing of the lost copy may count against the recovered one"
    );
    assert!(!svc.lineage.contains_key(&key));
    insert(&svc, &rig.space, "after-recovery").await.unwrap();
    assert_eq!(count(&svc, &rig.space).await, 2);
}

#[tokio::test]
async fn store_master_precommit_growth_guard_clamps_to_pilot_cap_and_allows_chunked_override() {
    use crate::database_artifacts::{
        ArtifactExpectation, ArtifactMeta, ArtifactSink, CopyBackPrep, DatabaseArtifact,
        DatabaseArtifactError, DatabaseArtifactRepository, SeaOrmDatabaseArtifactRepository,
    };

    struct ToggleChunkedRepo {
        inner: Arc<SeaOrmDatabaseArtifactRepository>,
        chunked_cap: Arc<std::sync::atomic::AtomicU64>,
    }

    #[async_trait]
    impl DatabaseArtifactRepository for ToggleChunkedRepo {
        fn max_write_bytes(&self) -> u64 {
            self.inner.max_write_bytes()
        }

        fn effective_max_write_bytes(&self, _service: &str, _space: &str, _name: &str) -> u64 {
            self.chunked_cap.load(Ordering::Acquire)
        }

        fn max_read_bytes(&self) -> u64 {
            self.inner.max_read_bytes()
        }

        fn chunked_checkpoints(&self, _service: &str, _space: &str, _name: &str) -> bool {
            self.chunked_cap.load(Ordering::Acquire) > 0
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
            payload: bytes::Bytes,
            expected: ArtifactExpectation,
        ) -> Result<DatabaseArtifact, DatabaseArtifactError> {
            self.inner
                .save(service, space, name, payload, expected)
                .await
        }

        async fn prepare_copy_back(
            &self,
            service: &str,
            space: &str,
            name: &str,
        ) -> Result<CopyBackPrep, DatabaseArtifactError> {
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
            prep: &CopyBackPrep,
        ) -> Result<ArtifactMeta, DatabaseArtifactError> {
            self.inner
                .copy_back_checkpoint_in_txn(
                    txn,
                    service,
                    space,
                    name,
                    snapshot,
                    min_revision,
                    prep,
                )
                .await
        }
    }

    // 1. Both default unlimited (0) and production 320 MiB node caps clamp
    //    store-master writes at the 64 MiB pilot cap pre-commit.
    for (label, node_cap) in [("sm-cap-zero", 0_u64), ("sm-cap-320mib", 320 * 1024 * 1024)] {
        let rig = Rig::new(label).await;
        rig.create_working_copy(10);
        rig.make_store_master().await;
        let service = SqlService::new(rig.base(), 0, rig.repo.clone())
            .with_shadow(Arc::new(ProbeSink::default()))
            .with_store_master_gate(rig.gate())
            .with_durability(DurabilityPolicy {
                max_database_bytes: node_cap,
                ..plain()
            });
        for _ in 0..2 {
            run(
                &service,
                &rig.space,
                "INSERT INTO items (v) VALUES (zeroblob(24117248))",
            )
            .await
            .unwrap();
        }
        let refused = run(
            &service,
            &rig.space,
            "INSERT INTO items (v) VALUES (zeroblob(24117248))",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(refused, SqlError::DatabaseSizeLimit),
            "{label}: expected DatabaseSizeLimit, got {refused:?}"
        );
        assert_eq!(count(&service, &rig.space).await, 2);
    }

    // 2. Chunked copy-back repo with explicit 96 MiB capacity admits > 64 MiB writes.
    {
        let rig = Rig::new("sm-cap-chunked").await;
        rig.create_working_copy(10);
        rig.make_store_master().await;
        let chunked = Arc::new(ToggleChunkedRepo {
            inner: rig.repo.clone(),
            chunked_cap: Arc::new(std::sync::atomic::AtomicU64::new(96 * 1024 * 1024)),
        });
        let service = SqlService::new(rig.base(), 0, chunked)
            .with_shadow(Arc::new(ProbeSink::default()))
            .with_store_master_gate(rig.gate())
            .with_durability(DurabilityPolicy {
                max_database_bytes: 320 * 1024 * 1024,
                ..plain()
            });
        for _ in 0..3 {
            run(
                &service,
                &rig.space,
                "INSERT INTO items (v) VALUES (zeroblob(24117248))",
            )
            .await
            .unwrap();
        }
        assert_eq!(count(&service, &rig.space).await, 3);
        let file_bytes = std::fs::metadata(rig.main_path()).unwrap().len()
            + std::fs::metadata(rig.wal_path())
                .map(|m| m.len())
                .unwrap_or(0);
        assert!(file_bytes > PILOT_CAP_BYTES);
    }
}

#[tokio::test]
async fn pending_actor_rotation_persists_if_local_handle_retries_after_rotate() {
    use crate::sql::store::local::init_working_copy;
    use std::time::{Duration, Instant};

    let rig = Rig::new("pending-rotation-retry").await;
    let service = SqlService::new(rig.base(), 0, rig.repo.clone())
        .with_shadow(Arc::new(ProbeSink::default()))
        .with_store_master_gate(rig.gate())
        .with_store_backlog_bounds(Duration::from_secs(600), 256 * 1024);

    run(&service, &rig.space, "CREATE TABLE items (v BLOB)")
        .await
        .unwrap();
    service.stop_actor(&rig.space, DB).await;
    init_working_copy(&rig.main_path(), 5).unwrap();
    run(
        &service,
        &rig.space,
        "INSERT INTO items (v) VALUES (zeroblob(524288))",
    )
    .await
    .unwrap();

    // Simulate a replaced-actor shutdown whose `.seq` rotation remained pending
    // until the replacement store-master actor finishes rotating.
    let key = (rig.space.to_string(), DB.to_string());
    rig.make_store_master().await;
    service.local_handle(&rig.space, DB).await.unwrap();
    assert!(service.pending_actor_rotations.get(&key).is_none());
    assert!(
        service
            .local_files()
            .backlog_exceeded(&key, Instant::now(), Duration::ZERO, 256 * 1024),
        "rotation backlog must be recorded cleanly"
    );
}
