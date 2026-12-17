//! Shared-folder listing benchmark (ignored by default).
//!
//! Drives `TinyCloudKvStore::list_direct_children`, the listing the native
//! share route serves, against a persisted fixture so two builds can be
//! measured on identical data:
//!
//! ```text
//! TC_LIST_BENCH_DIR=/var/tmp/bench-sqlite \
//! TC_LIST_BENCH_DB='sqlite:/var/tmp/bench-sqlite/caps.db?mode=rwc' \
//!   cargo test -p tinycloud-node --lib -- --ignored --exact \
//!   share_email::listing_bench::shared_folder_listing_bench --nocapture
//! ```
//!
//! The first run seeds the fixture (a wide folder, a deep folder and
//! unrelated keys in one space); later runs reuse it. Each scenario reports
//! per-request statements, rows those statements return, block reads and
//! latency percentiles as one JSON line per scenario.

use super::*;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};
use tinycloud_core::{
    keys::StaticSecret,
    sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectOptions, ConnectionTrait, Database,
        DatabaseConnection, Statement,
    },
    storage::{either::Either, ImmutableStaging, StorageConfig as _, StorageSetup as _},
    types::SpaceIdWrap,
};

const WIDE_CHILDREN: usize = 2_000;
const DEEP_CHILDREN: usize = 100;
const DEEP_DESCENDANTS: usize = 40;
const NOISE_KEYS: usize = 10_000;
const PAGE: usize = 100;

fn wide_child(i: usize) -> String {
    format!("wide/c{i:04}")
}

fn deep_child(i: usize) -> String {
    format!("deep/c{i:03}")
}

/// Every key the fixture writes. Even wide children are files, odd ones are
/// folders. Deep children alternate the same way, each folder holding a
/// chain of descendants, and every tenth deep child is both a file and a
/// folder.
fn fixture_keys() -> Vec<String> {
    let mut keys = Vec::new();
    for i in 0..WIDE_CHILDREN {
        if i % 2 == 0 {
            keys.push(wide_child(i));
        } else {
            keys.push(format!("{}/x.md", wide_child(i)));
        }
    }
    for i in 0..DEEP_CHILDREN {
        if i % 2 == 0 || i % 10 == 0 {
            keys.push(deep_child(i));
        }
        if i % 2 == 1 || i % 10 == 0 {
            let mut dir = deep_child(i);
            for depth in 0..DEEP_DESCENDANTS {
                if depth % 4 == 0 {
                    dir = format!("{dir}/l{depth}");
                }
                keys.push(format!("{dir}/f{depth:02}.md"));
            }
        }
    }
    for i in 0..NOISE_KEYS {
        keys.push(format!("noise/n{i:05}.md"));
    }
    keys
}

struct Probe {
    statements: AtomicU64,
    capture: AtomicBool,
    captured: Mutex<Vec<Statement>>,
}

fn span_count(span: &str) -> u64 {
    prometheus::gather()
        .iter()
        .filter(|family| family.get_name() == "tinycloud_span_duration_seconds")
        .flat_map(|family| family.get_metric())
        .filter(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.get_name() == "span" && label.get_value() == span)
        })
        .map(|metric| metric.get_histogram().get_sample_count())
        .sum()
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    let index = ((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[index].as_secs_f64() * 1_000.0
}

async fn open(
    dir: &std::path::Path,
    url: &str,
    probe: Arc<Probe>,
) -> (DatabaseConnection, Arc<TinyCloud>) {
    let mut options = ConnectOptions::new(url.to_owned());
    options.max_connections(8).sqlx_logging(false);
    let mut db = Database::connect(options).await.unwrap();
    db.set_metric_callback(move |info| {
        probe.statements.fetch_add(1, Ordering::SeqCst);
        if probe.capture.load(Ordering::SeqCst) {
            probe.captured.lock().unwrap().push(info.statement.clone());
        }
    });
    let storage = crate::storage::file_system::FileSystemConfig::new(dir.join("blocks"))
        .open()
        .await
        .unwrap();
    let tinycloud = TinyCloud::new(
        db.clone().into(),
        Either::B(storage),
        StaticSecret::new(vec![0u8; 32]).unwrap(),
    )
    .await
    .unwrap_or_else(|_| panic!("open TinyCloud"));
    (db, Arc::new(tinycloud))
}

async fn seed(dir: &std::path::Path, db: &DatabaseConnection, tinycloud: &TinyCloud) -> String {
    let did_file = dir.join("space.did");
    if dir.join("seeded").exists() {
        return std::fs::read_to_string(did_file).unwrap();
    }
    let jwk = tinycloud_auth::ssi::jwk::JWK::generate_ed25519().unwrap();
    let did = tinycloud_auth::resolver::DID_METHODS
        .generate(&jwk, "key")
        .unwrap();
    let space_id =
        tinycloud_auth::resource::SpaceId::new(did.clone(), "default".parse().unwrap()).unwrap();
    crate::storage::file_system::FileSystemConfig::new(dir.join("blocks"))
        .open()
        .await
        .unwrap()
        .create(&space_id)
        .await
        .unwrap();
    tinycloud_core::models::space::ActiveModel {
        id: Set(SpaceIdWrap(space_id.clone())),
    }
    .insert(db)
    .await
    .unwrap();
    let staging = crate::BlockStage::from(crate::config::StagingStorage::Memory);
    for key in fixture_keys() {
        let mut stage = staging.stage(&space_id).await.unwrap();
        stage.write_all(key.as_bytes()).await.unwrap();
        stage.flush().await.unwrap();
        tinycloud
            .invoke_internal_kv_put::<crate::BlockStage>(
                space_id.clone(),
                key.parse().unwrap(),
                tinycloud_core::types::Metadata(Default::default()),
                stage,
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("seed {key}: {error}"));
    }
    std::fs::write(&did_file, did.to_string()).unwrap();
    std::fs::write(dir.join("seeded"), b"").unwrap();
    did.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: needs TC_LIST_BENCH_DIR and TC_LIST_BENCH_DB"]
async fn shared_folder_listing_bench() {
    let dir = std::path::PathBuf::from(std::env::var("TC_LIST_BENCH_DIR").unwrap());
    let url = std::env::var("TC_LIST_BENCH_DB").unwrap();
    let iterations = std::env::var("TC_LIST_BENCH_ITERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(300usize);
    let label = std::env::var("TC_LIST_BENCH_LABEL").unwrap_or_default();
    std::fs::create_dir_all(&dir).unwrap();
    tinycloud_core::telemetry::set_enabled(true);
    let probe = Arc::new(Probe {
        statements: AtomicU64::new(0),
        capture: AtomicBool::new(false),
        captured: Mutex::new(Vec::new()),
    });
    let (db, tinycloud) = open(&dir, &url, Arc::clone(&probe)).await;
    let did = seed(&dir, &db, &tinycloud).await;
    let store = TinyCloudKvStore {
        tinycloud,
        space_name: "default".to_owned(),
    };
    let space = Did::parse(did).unwrap();
    let scenarios = [
        ("wide-first", "wide", None),
        (
            "wide-late",
            "wide",
            Some(wide_child(WIDE_CHILDREN - PAGE - 1)),
        ),
        ("deep-first", "deep", None),
        ("deep-late", "deep", Some(deep_child(DEEP_CHILDREN / 2 - 1))),
    ];
    for (name, prefix, after) in scenarios {
        let prefix = Path::parse(prefix).unwrap();
        let after = after.map(|after| Path::parse(after).unwrap());
        let list = || store.list_direct_children(&space, &prefix, PAGE, after.as_ref());

        let (entries, truncated, _) = list().await.unwrap();
        let files = entries.iter().filter(|entry| entry.kind == "file").count();
        let signature = entries
            .iter()
            .map(|entry| format!("{}:{}", entry.path.as_str(), entry.kind))
            .collect::<Vec<_>>()
            .join(",");
        let digest = hex::encode(&Sha256::digest(signature.as_bytes())[..8]);

        probe.captured.lock().unwrap().clear();
        probe.capture.store(true, Ordering::SeqCst);
        list().await.unwrap();
        probe.capture.store(false, Ordering::SeqCst);
        let captured = std::mem::take(&mut *probe.captured.lock().unwrap());
        let mut rows = 0usize;
        for statement in &captured {
            rows += db.query_all(statement.clone()).await.unwrap().len();
        }

        for _ in 0..20 {
            list().await.unwrap();
        }
        let statements_before = probe.statements.load(Ordering::SeqCst);
        let reads_before = span_count("block_read");
        let lookups_before = span_count("kv_index_lookup");
        let mut samples = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let start = Instant::now();
            list().await.unwrap();
            samples.push(start.elapsed());
        }
        let per = |delta: u64| delta as f64 / iterations as f64;
        let statements = per(probe.statements.load(Ordering::SeqCst) - statements_before);
        let block_reads = per(span_count("block_read") - reads_before);
        let index_lookups = per(span_count("kv_index_lookup") - lookups_before);
        samples.sort();
        let mean =
            samples.iter().map(Duration::as_secs_f64).sum::<f64>() * 1_000.0 / samples.len() as f64;
        println!(
            "LISTING_BENCH {}",
            json!({
                "label": label,
                "backend": format!("{:?}", db.get_database_backend()),
                "scenario": name,
                "entries": entries.len(),
                "files": files,
                "truncated": truncated,
                "answer": digest,
                "statements": statements,
                "rows": rows,
                "block_reads": block_reads,
                "kv_index_lookups": index_lookups,
                "iterations": iterations,
                "p50_ms": percentile(&samples, 0.50),
                "p95_ms": percentile(&samples, 0.95),
                "mean_ms": mean,
            })
        );
    }
}
