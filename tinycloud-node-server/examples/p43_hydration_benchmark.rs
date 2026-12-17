//! P4.3 exit-criterion hydration benchmark (`docs/sql-store-master-design.md` §14).
//!
//! Measures hydration of 64 MiB, 128 MiB, and 300 MiB SQLite databases
//! (base snapshot + cumulative and delta WAL segments) from `FsSqlObjectStore`
//! with a SQLite or PostgreSQL control database.
//!
//! Running `prepare` and `hydrate-*` as separate OS processes keeps peak RSS
//! (`VmHWM` / `/usr/bin/time -v` max RSS) isolated strictly to hydration,
//! replay, integrity verification, atomic working-copy installation, and
//! `PRAGMA quick_check`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use rusqlite::Connection;
use tinycloud::storage::sql_object::FsSqlObjectStore;
use tinycloud_auth::resource::SpaceId;
use tinycloud_core::database_artifacts::{
    freeze_artifact, ArtifactExpectation, DatabaseArtifactRepository,
    SeaOrmDatabaseArtifactRepository,
};
use tinycloud_core::migrations::Migrator;
use tinycloud_core::sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement,
};
use tinycloud_core::sea_orm_migration::MigratorTrait;
use tinycloud_core::sql::durability::DurabilityPolicy;
use tinycloud_core::sql::service::{SqlService, StoreRecoveryContext};
use tinycloud_core::sql::storage::{open_store_master_connection, StorageMode};
use tinycloud_core::sql::store::hydrate::{
    compute_seed_seq, prepare_store_hydration, HydrationConfig,
};
use tinycloud_core::sql::store::key::{DbRef, Lineage, ObjectKey, PublishId};
use tinycloud_core::sql::store::local::{hash_file, validate_working_copy, LeasedModeGate};
use tinycloud_core::sql::store::manifest::{
    now_timestamp, DbSqlManifest, ObjectRecord, PublishChain, PublishOutcome, SqlManifest,
};
use tinycloud_core::sql::store::mode::{mark_owner_lost, transition_row, Expected, StoreMode};
use tinycloud_core::sql::store::object::{sha256_file, SqlObjectStore};
use tinycloud_core::sql::store::shadow::budget::DiskBudget;
use tinycloud_core::sql::store::shadow::restore::committed_wal_len;
use tinycloud_core::sql::store::NoopSink;

const BENCH_SPACE: &str = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:bench";
const BENCH_DB: &str = "bench";
const NODE_A: &str = "bench-node-a";
const NODE_B: &str = "bench-node-b";

const SNAPSHOT_FORMAT: &str = "sqlite-v1";
const SEGMENT_FORMAT: &str = "wal-cum-v1";
const DELTA_FORMAT: &str = "wal-delta-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlKind {
    Sqlite,
    Postgres,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Prepare,
    HydrateService,
    HydrateBreakdown,
    Cleanup,
}

struct Args {
    size_mib: u64,
    work_dir: PathBuf,
    phase: Phase,
    control: ControlKind,
    pg_url: Option<String>,
    pg_schema: Option<String>,
}

fn parse_args() -> Result<Args> {
    let mut size_mib = None;
    let mut work_dir = None;
    let mut phase = None;
    let mut control = ControlKind::Sqlite;
    let mut pg_url = std::env::var("TINYCLOUD_TEST_POSTGRES_URL").ok();
    let mut pg_schema = None;

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .with_context(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--size-mib" => size_mib = Some(val.parse::<u64>()?),
            "--work-dir" => work_dir = Some(PathBuf::from(val)),
            "--phase" => {
                phase = Some(match val.as_str() {
                    "prepare" => Phase::Prepare,
                    "hydrate-service" => Phase::HydrateService,
                    "hydrate-breakdown" => Phase::HydrateBreakdown,
                    "cleanup" => Phase::Cleanup,
                    other => bail!("unknown --phase {other}"),
                })
            }
            "--control" => {
                control = match val.as_str() {
                    "sqlite" => ControlKind::Sqlite,
                    "postgres" => ControlKind::Postgres,
                    other => bail!("unknown --control {other}"),
                }
            }
            "--pg-url" => pg_url = Some(val),
            "--pg-schema" => pg_schema = Some(val),
            other => bail!("unknown flag {other}"),
        }
    }

    Ok(Args {
        size_mib: size_mib.unwrap_or(64),
        work_dir: work_dir.context("--work-dir is required")?,
        phase: phase.context("--phase is required")?,
        control,
        pg_url,
        pg_schema,
    })
}

fn fill_deterministic_bytes(buf: &mut [u8], seed: u64) {
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    for chunk in buf.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
}

fn size_plan(size_mib: u64) -> Result<(u64, u64, u64)> {
    // (base_snapshot_mib, seg1_wal_mib, seg2_wal_mib)
    match size_mib {
        64 => Ok((56, 4, 4)),
        128 => Ok((112, 8, 8)),
        300 => Ok((268, 16, 16)),
        other => bail!("unsupported --size-mib {other}; expected 64, 128, or 300"),
    }
}

async fn connect_control(args: &Args, create_schema: bool) -> Result<DatabaseConnection> {
    match args.control {
        ControlKind::Sqlite => {
            let db_file = args.work_dir.join("control.sqlite");
            if let Some(parent) = db_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let url = format!("sqlite://{}?mode=rwc", db_file.display());
            let mut opts = ConnectOptions::new(url);
            opts.max_connections(4).sqlx_logging(false);
            let conn = Database::connect(opts).await?;
            if create_schema {
                Migrator::up(&conn, None).await?;
            }
            Ok(conn)
        }
        ControlKind::Postgres => {
            let base_url = args
                .pg_url
                .as_deref()
                .context("--pg-url or TINYCLOUD_TEST_POSTGRES_URL required for postgres")?;
            let schema = args
                .pg_schema
                .as_deref()
                .context("--pg-schema required for postgres")?;
            if !schema
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                bail!("invalid schema name");
            }
            if create_schema {
                let admin = Database::connect(base_url).await?;
                admin
                    .execute(Statement::from_string(
                        DbBackend::Postgres,
                        format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
                    ))
                    .await?;
                admin
                    .execute(Statement::from_string(
                        DbBackend::Postgres,
                        format!("CREATE SCHEMA {schema}"),
                    ))
                    .await?;
            }
            let mut parsed = reqwest::Url::parse(base_url)?;
            parsed
                .query_pairs_mut()
                .append_pair("options", &format!("-c search_path={schema}"));
            let mut opts = ConnectOptions::new(parsed.to_string());
            opts.max_connections(4).sqlx_logging(false);
            let conn = Database::connect(opts).await?;
            if create_schema {
                Migrator::up(&conn, None).await?;
            }
            Ok(conn)
        }
    }
}

async fn cleanup_pg_schema(args: &Args) -> Result<()> {
    if args.control == ControlKind::Postgres {
        let base_url = args
            .pg_url
            .as_deref()
            .context("--pg-url or TINYCLOUD_TEST_POSTGRES_URL required for postgres")?;
        let schema = args
            .pg_schema
            .as_deref()
            .context("--pg-schema required for postgres")?;
        if !schema
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            bail!("invalid schema name");
        }
        let admin = Database::connect(base_url).await?;
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
            ))
            .await?;
    }
    Ok(())
}

fn read_proc_status_kib() -> (Option<u64>, Option<u64>) {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let mut vm_hwm = None;
    let mut vm_rss = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            vm_hwm = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    (vm_hwm, vm_rss)
}

fn write_fixture_meta(path: &Path, entries: &[(&str, String)]) -> Result<()> {
    let mut out = String::new();
    for (k, v) in entries {
        out.push_str(&format!("{k}={v}\n"));
    }
    std::fs::write(path, out)?;
    Ok(())
}

fn read_fixture_meta(path: &Path) -> Result<HashMap<String, String>> {
    let text = std::fs::read_to_string(path)?;
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    Ok(map)
}

fn copy_file_range(src: &Path, dst: &Path, start: u64, len: u64) -> Result<()> {
    let mut input = File::open(src)?;
    input.seek(SeekFrom::Start(start))?;
    let mut output = File::create(dst)?;
    let mut remaining = len;
    let mut buf = vec![0u8; 256 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = input.read(&mut buf[..to_read])?;
        if n == 0 {
            bail!("unexpected EOF slicing WAL segment");
        }
        output.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    output.sync_all()?;
    Ok(())
}

async fn run_prepare(args: &Args) -> Result<()> {
    if args.work_dir.exists() {
        std::fs::remove_dir_all(&args.work_dir)?;
    }
    std::fs::create_dir_all(&args.work_dir)?;

    let (base_mib, seg1_mib, seg2_mib) = size_plan(args.size_mib)?;
    let control = connect_control(args, true).await?;
    let store = FsSqlObjectStore::open(
        args.work_dir.join("sql-store"),
        &args.work_dir.join("blocks"),
    )?;

    let src_dir = args.work_dir.join("src");
    std::fs::create_dir_all(&src_dir)?;
    let src_db = src_dir.join("source.db");

    // 1. Populate the base SQLite database up to ~base_mib.
    let blob_len: usize = 16 * 1024;
    let base_target_bytes = base_mib * 1024 * 1024;
    let mut next_id: i64 = 1;
    let mut blob = vec![0u8; blob_len];

    let conn = Connection::open(&src_db)?;
    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = OFF;
         CREATE TABLE items (
             id INTEGER PRIMARY KEY,
             tag TEXT NOT NULL,
             body BLOB NOT NULL
         );
         CREATE INDEX idx_items_tag ON items(tag);",
    )?;
    {
        let tx = conn.unchecked_transaction()?;
        let mut stmt = tx.prepare("INSERT INTO items (id, tag, body) VALUES (?1, ?2, ?3)")?;
        // ~16 KiB payload + index/row overhead ≈ 16.4 KiB/row.
        let approx_rows = (base_target_bytes / (blob_len as u64 + 128)).max(1);
        for _ in 0..approx_rows {
            fill_deterministic_bytes(&mut blob, next_id as u64);
            let tag = format!("k-{:08}", next_id);
            stmt.execute(rusqlite::params![next_id, tag, &blob])?;
            next_id += 1;
        }
        drop(stmt);
        tx.commit()?;
    }
    // Switch to WAL mode and checkpoint(TRUNCATE) so base snapshot header records WAL mode.
    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         PRAGMA wal_checkpoint(TRUNCATE);",
    )?;
    conn.close().map_err(|(_, e)| e)?;

    let snap_path = src_dir.join("base.snap");
    std::fs::copy(&src_db, &snap_path)?;
    let snap_meta = sha256_file(&snap_path).await?;
    let snap_cid = hash_file(&snap_path)?;

    // 2. Append WAL transactions while keeping connection open and autocheckpoint off.
    let wal_file = PathBuf::from(format!("{}-wal", src_db.display()));
    let conn = Connection::open(&src_db)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         PRAGMA synchronous = FULL;",
    )?;

    let seg1_target = seg1_mib * 1024 * 1024;
    let seg2_target = seg2_mib * 1024 * 1024;
    let rows_per_tx_seg1 = ((seg1_target / 5) / (blob_len as u64 + 128)).max(1);
    let rows_per_tx_seg2 = ((seg2_target / 5) / (blob_len as u64 + 128)).max(1);

    for _tx_idx in 0..5 {
        let tx = conn.unchecked_transaction()?;
        let mut stmt = tx.prepare("INSERT INTO items (id, tag, body) VALUES (?1, ?2, ?3)")?;
        for _ in 0..rows_per_tx_seg1 {
            fill_deterministic_bytes(&mut blob, next_id as u64);
            let tag = format!("k-{:08}", next_id);
            stmt.execute(rusqlite::params![next_id, tag, &blob])?;
            next_id += 1;
        }
        drop(stmt);
        tx.commit()?;
    }
    let seg1_len = committed_wal_len(&wal_file)?;
    if seg1_len == 0 {
        bail!("seg1 committed_wal_len == 0");
    }
    let seg1_path = src_dir.join("seg1.wal");
    copy_file_range(&wal_file, &seg1_path, 0, seg1_len)?;

    for _tx_idx in 0..5 {
        let tx = conn.unchecked_transaction()?;
        let mut stmt = tx.prepare("INSERT INTO items (id, tag, body) VALUES (?1, ?2, ?3)")?;
        for _ in 0..rows_per_tx_seg2 {
            fill_deterministic_bytes(&mut blob, next_id as u64);
            let tag = format!("k-{:08}", next_id);
            stmt.execute(rusqlite::params![next_id, tag, &blob])?;
            next_id += 1;
        }
        drop(stmt);
        tx.commit()?;
    }
    let seg2_total_len = committed_wal_len(&wal_file)?;
    if seg2_total_len <= seg1_len {
        bail!("seg2 committed_wal_len did not advance");
    }
    let seg2_len = seg2_total_len - seg1_len;
    let seg2_path = src_dir.join("seg2.wal");
    copy_file_range(&wal_file, &seg2_path, seg1_len, seg2_len)?;

    let expected_rows = next_id - 1;
    drop(conn);

    // 3. Upload snapshot + WAL segments to FsSqlObjectStore and publish frontier.
    let seg1_meta = sha256_file(&seg1_path).await?;
    let seg2_meta = sha256_file(&seg2_path).await?;

    let db_ref = DbRef {
        space: BENCH_SPACE,
        db_id: BENCH_DB,
    };
    let lineage = Lineage::random();
    let base_seq: u64 = 10;
    let seg1_to: u64 = 15;
    let frontier_seq: u64 = 20;

    let snap_key = ObjectKey::snapshot(&db_ref, &lineage, base_seq, &snap_meta.sha256)?;
    let seg1_key = ObjectKey::segment(&db_ref, &lineage, base_seq, 11, seg1_to, &seg1_meta.sha256)?;
    let seg2_key = ObjectKey::segment(
        &db_ref,
        &lineage,
        base_seq,
        seg1_to + 1,
        frontier_seq,
        &seg2_meta.sha256,
    )?;

    store
        .put_file(&snap_key, &snap_path, snap_meta.bytes)
        .await?;
    store
        .put_file(&seg1_key, &seg1_path, seg1_meta.bytes)
        .await?;
    store
        .put_file(&seg2_key, &seg2_path, seg2_meta.bytes)
        .await?;

    // Save and freeze a small Postgres/control artifact to exercise frozen_pg_revision SEED logic.
    let repo = SeaOrmDatabaseArtifactRepository::new(control.clone());
    let dummy_conn = Connection::open_in_memory()?;
    dummy_conn.execute_batch("CREATE TABLE p (id INTEGER PRIMARY KEY);")?;
    let dummy_file = tempfile::NamedTempFile::new()?;
    {
        let mut dst = Connection::open(dummy_file.path())?;
        let backup = rusqlite::backup::Backup::new(&dummy_conn, &mut dst)?;
        backup.run_to_completion(i32::MAX, Duration::ZERO, None)?;
    }
    let dummy_bytes = std::fs::read(dummy_file.path())?;
    let pg_saved = repo
        .save(
            "sql",
            BENCH_SPACE,
            BENCH_DB,
            Bytes::from(dummy_bytes),
            ArtifactExpectation::Absent,
        )
        .await?;
    assert!(
        freeze_artifact(
            &control,
            "sql",
            BENCH_SPACE,
            BENCH_DB,
            pg_saved.revision,
            &pg_saved.checkpoint_content_hash,
        )
        .await?
    );

    // Move mode Shadow -> CuttingOver -> StoreMaster (NODE_A, epoch 1) -> OwnerLost (epoch 2).
    let e0 = transition_row(&control, &db_ref, None, StoreMode::Shadow, None).await?;
    let e1 = transition_row(
        &control,
        &db_ref,
        Some(Expected {
            mode: StoreMode::Shadow,
            epoch: e0,
        }),
        StoreMode::CuttingOver,
        None,
    )
    .await?;
    let e2 = transition_row(
        &control,
        &db_ref,
        Some(Expected {
            mode: StoreMode::CuttingOver,
            epoch: e1,
        }),
        StoreMode::StoreMaster,
        Some(NODE_A),
    )
    .await?;

    let manifest = DbSqlManifest::new(control.clone());
    let outcome = manifest
        .publish_chain_at_epoch(
            &db_ref,
            None,
            PublishChain {
                objects: vec![
                    ObjectRecord {
                        key: snap_key,
                        format: SNAPSHOT_FORMAT.to_owned(),
                        bytes: snap_meta.bytes,
                        created_at: now_timestamp(),
                    },
                    ObjectRecord {
                        key: seg1_key,
                        format: SEGMENT_FORMAT.to_owned(),
                        bytes: seg1_meta.bytes,
                        created_at: now_timestamp(),
                    },
                    ObjectRecord {
                        key: seg2_key,
                        format: DELTA_FORMAT.to_owned(),
                        bytes: seg2_meta.bytes,
                        created_at: now_timestamp(),
                    },
                ],
                base_checkpoint_cid: snap_cid,
                publish_id: PublishId::random(),
                now: now_timestamp(),
            },
            e2,
            NODE_A,
        )
        .await?;
    assert!(matches!(outcome, PublishOutcome::Published(_)));

    mark_owner_lost(&control, &db_ref, e2, Duration::ZERO, Some("bench_prepare")).await?;

    // Clean up source generation files before hydration runs so disk cache isn't inflated by src/.
    std::fs::remove_dir_all(&src_dir)?;

    let total_frontier_bytes = snap_meta.bytes + seg1_meta.bytes + seg2_meta.bytes;
    let expected_seed = compute_seed_seq(Some(pg_saved.revision), frontier_seq)?;

    write_fixture_meta(
        &args.work_dir.join("fixture.txt"),
        &[
            ("size_mib", args.size_mib.to_string()),
            ("snapshot_bytes", snap_meta.bytes.to_string()),
            ("seg1_bytes", seg1_meta.bytes.to_string()),
            ("seg2_bytes", seg2_meta.bytes.to_string()),
            ("total_frontier_bytes", total_frontier_bytes.to_string()),
            ("base_seq", base_seq.to_string()),
            ("frontier_seq", frontier_seq.to_string()),
            ("frozen_pg_revision", pg_saved.revision.to_string()),
            ("expected_seed", expected_seed.to_string()),
            ("expected_rows", expected_rows.to_string()),
        ],
    )?;

    println!(
        "PREPARED size_mib={} snapshot_bytes={} seg1_bytes={} seg2_bytes={} total_frontier_bytes={} expected_rows={} frozen_pg_revision={} frontier_seq={} expected_seed={}",
        args.size_mib,
        snap_meta.bytes,
        seg1_meta.bytes,
        seg2_meta.bytes,
        total_frontier_bytes,
        expected_rows,
        pg_saved.revision,
        frontier_seq,
        expected_seed
    );
    Ok(())
}

fn spawn_disk_peak_sampler(
    disk: Arc<DiskBudget>,
) -> (Arc<AtomicBool>, Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(0));
    let stop_c = Arc::clone(&stop);
    let peak_c = Arc::clone(&peak);
    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(1));
        loop {
            let cur = disk.reserved();
            peak_c.fetch_max(cur, Ordering::Relaxed);
            if stop_c.load(Ordering::Acquire) {
                break;
            }
            interval.tick().await;
        }
    });
    (stop, peak, handle)
}

fn verify_installed_db(db_path: &Path, expected_seq: u64, expected_rows: i64) -> Result<Duration> {
    let actual_seq = validate_working_copy(db_path)?;
    if actual_seq != expected_seq {
        bail!("seq mismatch: expected {expected_seq}, got {actual_seq}");
    }
    let qc_start = Instant::now();
    let conn = open_store_master_connection(&StorageMode::File(db_path.to_path_buf()))?;
    let mut stmt = conn.prepare("PRAGMA quick_check")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<String>, _>>()?;
    drop(stmt);
    if rows != ["ok"] {
        bail!("PRAGMA quick_check failed: {rows:?}");
    }
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))?;
    if count != expected_rows {
        bail!("row count mismatch: expected {expected_rows}, got {count}");
    }
    conn.close().map_err(|(_, e)| e)?;
    Ok(qc_start.elapsed())
}

async fn run_hydrate_service(args: &Args) -> Result<()> {
    let meta = read_fixture_meta(&args.work_dir.join("fixture.txt"))?;
    let total_frontier_bytes: u64 = meta["total_frontier_bytes"].parse()?;
    let expected_seed: u64 = meta["expected_seed"].parse()?;
    let expected_rows: i64 = meta["expected_rows"].parse()?;

    let control = connect_control(args, false).await?;
    let store: Arc<dyn SqlObjectStore> = Arc::new(FsSqlObjectStore::open(
        args.work_dir.join("sql-store"),
        &args.work_dir.join("blocks"),
    )?);

    let service_base = args.work_dir.join("node-service-data");
    if service_base.exists() {
        std::fs::remove_dir_all(&service_base)?;
    }
    std::fs::create_dir_all(&service_base)?;
    let scratch_dir = args.work_dir.join("scratch-service");
    if scratch_dir.exists() {
        std::fs::remove_dir_all(&scratch_dir)?;
    }

    let disk = DiskBudget::new(&scratch_dir, 2 * 1024 * 1024 * 1024);
    let repo = Arc::new(SeaOrmDatabaseArtifactRepository::new(control.clone()));
    let gate = Arc::new(LeasedModeGate::new(control.clone(), NODE_B));
    let svc = SqlService::new(service_base.to_string_lossy().into_owned(), 0, repo)
        .with_durability(DurabilityPolicy::default())
        .with_shadow(Arc::new(NoopSink))
        .with_store_master_gate(gate)
        .with_store_hydration_config(HydrationConfig::default());

    let space: SpaceId = BENCH_SPACE.parse()?;
    let ctx = StoreRecoveryContext {
        control: control.clone(),
        store,
        disk: disk.clone(),
        node_id: NODE_B.to_owned(),
        lease_ttl: Duration::from_secs(30),
        lease_safety_margin: Duration::from_secs(5),
        hydration: Some(HydrationConfig::default()),
    };

    let (stop, peak_scratch, sampler) = spawn_disk_peak_sampler(disk.clone());
    let started = Instant::now();
    let report = svc.recover_from_store(&space, BENCH_DB, &ctx).await?;
    let hydrate_elapsed = started.elapsed();
    stop.store(true, Ordering::Release);
    let _ = sampler.await;

    let (vm_hwm_after_hydrate, vm_rss_after_hydrate) = read_proc_status_kib();
    if disk.reserved() != 0 {
        bail!("disk reservation leaked: {}", disk.reserved());
    }

    assert_eq!(report.seed_seq, expected_seed);
    assert_eq!(report.final_seq, expected_seed);
    assert_eq!(
        compute_seed_seq(report.frozen_pg_revision, report.frontier_seq)?,
        report.seed_seq
    );

    let installed_db = service_base
        .join(BENCH_SPACE)
        .join(format!("{BENCH_DB}.db"));
    let qc_elapsed = verify_installed_db(&installed_db, expected_seed, expected_rows)?;
    let (vm_hwm_final, vm_rss_final) = read_proc_status_kib();

    println!(
        "BENCH_SERVICE size_mib={} control={:?} total_frontier_bytes={} installed_bytes={} segments_verified={} wal_frames_replayed={} hydrate_ms={:.3} quick_check_ms={:.3} peak_scratch_reserved={} vm_hwm_kib={} vm_rss_kib={} vm_hwm_final_kib={} vm_rss_final_kib={} frozen_pg_revision={:?} frontier_seq={} seed_seq={} quick_check=ok",
        args.size_mib,
        args.control,
        total_frontier_bytes,
        report.bytes,
        report.segments_verified,
        report.wal_frames_replayed,
        hydrate_elapsed.as_secs_f64() * 1000.0,
        qc_elapsed.as_secs_f64() * 1000.0,
        peak_scratch.load(Ordering::Relaxed),
        vm_hwm_after_hydrate.unwrap_or(0),
        vm_rss_after_hydrate.unwrap_or(0),
        vm_hwm_final.unwrap_or(0),
        vm_rss_final.unwrap_or(0),
        report.frozen_pg_revision,
        report.frontier_seq,
        report.seed_seq,
    );
    Ok(())
}

async fn run_hydrate_breakdown(args: &Args) -> Result<()> {
    let meta = read_fixture_meta(&args.work_dir.join("fixture.txt"))?;
    let total_frontier_bytes: u64 = meta["total_frontier_bytes"].parse()?;
    let frozen_pg_revision: i64 = meta["frozen_pg_revision"].parse()?;
    let expected_seed: u64 = meta["expected_seed"].parse()?;
    let expected_rows: i64 = meta["expected_rows"].parse()?;

    let control = connect_control(args, false).await?;
    let store = FsSqlObjectStore::open(
        args.work_dir.join("sql-store"),
        &args.work_dir.join("blocks"),
    )?;
    let scratch_dir = args.work_dir.join("scratch-breakdown");
    if scratch_dir.exists() {
        std::fs::remove_dir_all(&scratch_dir)?;
    }
    let disk = DiskBudget::new(&scratch_dir, 2 * 1024 * 1024 * 1024);

    let target_dir = args.work_dir.join("breakdown-target");
    if target_dir.exists() {
        std::fs::remove_dir_all(&target_dir)?;
    }
    std::fs::create_dir_all(&target_dir)?;
    let target_db = target_dir.join("bench.db");

    let db_ref = DbRef {
        space: BENCH_SPACE,
        db_id: BENCH_DB,
    };

    let (stop, peak_scratch, sampler) = spawn_disk_peak_sampler(disk.clone());
    let total_start = Instant::now();
    let prep_start = Instant::now();
    let prepared = prepare_store_hydration(
        &control,
        &store,
        &disk,
        &db_ref,
        Some(frozen_pg_revision),
        HydrationConfig::default(),
    )
    .await?;
    let prepare_elapsed = prep_start.elapsed();

    let install_start = Instant::now();
    let report = prepared.install(&target_db).await?;
    let install_elapsed = install_start.elapsed();
    let total_elapsed = total_start.elapsed();
    stop.store(true, Ordering::Release);
    let _ = sampler.await;

    if disk.reserved() != 0 {
        bail!("disk reservation leaked: {}", disk.reserved());
    }
    assert_eq!(report.seed_seq, expected_seed);
    let (vm_hwm_after_install, vm_rss_after_install) = read_proc_status_kib();
    let qc_elapsed = verify_installed_db(&target_db, expected_seed, expected_rows)?;
    let (vm_hwm_final, vm_rss_final) = read_proc_status_kib();

    println!(
        "BENCH_BREAKDOWN size_mib={} control={:?} total_frontier_bytes={} installed_bytes={} segments_verified={} wal_frames_replayed={} prepare_ms={:.3} install_ms={:.3} total_ms={:.3} quick_check_ms={:.3} peak_scratch_reserved={} vm_hwm_kib={} vm_rss_kib={} vm_hwm_final_kib={} vm_rss_final_kib={} seed_seq={} quick_check=ok",
        args.size_mib,
        args.control,
        total_frontier_bytes,
        report.bytes,
        report.segments_verified,
        report.wal_frames_replayed,
        prepare_elapsed.as_secs_f64() * 1000.0,
        install_elapsed.as_secs_f64() * 1000.0,
        total_elapsed.as_secs_f64() * 1000.0,
        qc_elapsed.as_secs_f64() * 1000.0,
        peak_scratch.load(Ordering::Relaxed),
        vm_hwm_after_install.unwrap_or(0),
        vm_rss_after_install.unwrap_or(0),
        vm_hwm_final.unwrap_or(0),
        vm_rss_final.unwrap_or(0),
        report.seed_seq,
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = parse_args()?;
    match args.phase {
        Phase::Prepare => run_prepare(&args).await,
        Phase::HydrateService => run_hydrate_service(&args).await,
        Phase::HydrateBreakdown => run_hydrate_breakdown(&args).await,
        Phase::Cleanup => cleanup_pg_schema(&args).await,
    }
}
