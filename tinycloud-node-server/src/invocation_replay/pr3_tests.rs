use super::*;
use tinycloud_auth::authorization::{make_invocation_from_uris, InvocationOptions};
use tinycloud_auth::resource::ResourceId;
use tinycloud_auth::ssi::jwk::JWK;
use tinycloud_core::sea_orm::{ConnectOptions, Database, DbBackend, Statement};
use tinycloud_core::sea_orm_migration::MigratorTrait;

fn signed_invocation(resource: &str, ability: &str) -> Invocation {
    let key = JWK::generate_ed25519().unwrap();
    let did = tinycloud_auth::resolver::DID_METHODS
        .generate(&key, "key")
        .unwrap()
        .to_string();
    let method = format!("{did}#{}", did.rsplit(':').next().unwrap());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let parent = hash(b"replay-parent").to_cid(0x55);
    let inv = make_invocation_from_uris(
        [(
            resource.parse::<ResourceId>().unwrap().as_uri(),
            [ability.parse().unwrap()],
        )],
        &parent,
        &key,
        &method,
        (now + 300) as f64,
        InvocationOptions {
            nonce: Some(format!("urn:uuid:{}", uuid::Uuid::new_v4())),
            ..Default::default()
        },
    )
    .unwrap();
    let encoded = inv.encode().unwrap();
    Invocation::from_header_ser::<tinycloud_auth::authorization::TinyCloudInvocation>(&encoded)
        .unwrap()
}

#[test]
fn is_read_only_invocation_enforces_strict_allowlist() {
    let space = "tinycloud:key:z6MkReplayAllow:files";
    assert!(is_read_only_invocation(&signed_invocation(
        &format!("{space}/kv/a"),
        "tinycloud.kv/get"
    )));
    assert!(is_read_only_invocation(&signed_invocation(
        &format!("{space}/kv/a"),
        "tinycloud.kv/list"
    )));
    assert!(is_read_only_invocation(&signed_invocation(
        &format!("{space}/kv/a"),
        "tinycloud.kv/metadata"
    )));
    assert!(is_read_only_invocation(&signed_invocation(
        &format!("{space}/sql/db"),
        "tinycloud.sql/read"
    )));
    assert!(is_read_only_invocation(&signed_invocation(
        &format!("{space}/duckdb/db"),
        "tinycloud.duckdb/read"
    )));
    assert!(!is_read_only_invocation(&signed_invocation(
        &format!("{space}/kv/a"),
        "tinycloud.kv/put"
    )));
    assert!(!is_read_only_invocation(&signed_invocation(
        &format!("{space}/kv/a"),
        "tinycloud.kv/del"
    )));
    assert!(!is_read_only_invocation(&signed_invocation(
        &format!("{space}/sql/db"),
        "tinycloud.sql/write"
    )));
}

async fn pg_schema() -> Option<(tinycloud_core::sea_orm::DatabaseConnection, String)> {
    let url = std::env::var("TINYCLOUD_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())?;
    if std::env::var("TINYCLOUD_ALLOW_LOCAL_PG").as_deref() != Ok("1")
        && std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
    {
        return None;
    }
    let schema = format!(
        "tc_replay_pr3_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    let admin = Database::connect(ConnectOptions::new(url.clone()))
        .await
        .unwrap();
    admin
        .execute(Statement::from_string(
            DbBackend::Postgres,
            format!("CREATE SCHEMA {schema}"),
        ))
        .await
        .unwrap();
    let mut opts = ConnectOptions::new(url);
    opts.max_connections(4)
        .set_schema_search_path(schema.clone());
    let db = Database::connect(opts).await.unwrap();
    tinycloud_core::migrations::Migrator::up(&db, None)
        .await
        .unwrap();
    Some((db, schema))
}

#[tokio::test]
async fn postgres_adaptive_replay_batcher_zero_idle_16_burst_and_exact_winners() {
    let Some((db, schema)) = pg_schema().await else {
        return;
    };
    let cache =
        InvocationReplayCache::new(db.clone()).with_read_batch_config(ReadReplayBatchConfig {
            linger: std::time::Duration::from_millis(500),
            max_batch_size: 64,
            max_batch_bytes: 64 * 1024,
        });
    let now = OffsetDateTime::now_utc();
    let exp = now + Duration::seconds(60);

    // Idle single request flushes immediately (0 ms delay, never waits 500 ms linger).
    let start = Instant::now();
    cache
        .enqueue_read_replay(hash(b"idle-replay-1"), exp)
        .await
        .unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_millis(250),
        "idle replay flush waited for linger: {:?}",
        start.elapsed()
    );

    // Duplicate key across sequential batches fails closed with Duplicate.
    let err = cache
        .enqueue_read_replay(hash(b"idle-replay-1"), exp)
        .await
        .unwrap_err();
    assert!(matches!(err, InvocationReplayError::Duplicate));

    // 16-read burst including duplicate keys: exact unique winners succeed,
    // duplicates fail with Duplicate, and stabilized UNNEST inserts cleanly.
    let mut handles = Vec::new();
    for i in 0..16u32 {
        let c = cache.clone();
        let key = hash(&i.to_le_bytes());
        handles.push(tokio::spawn(async move {
            c.enqueue_read_replay(key, exp).await
        }));
    }
    let dup_key = hash(&3u32.to_le_bytes());
    let dup_c = cache.clone();
    let dup_handle = tokio::spawn(async move { dup_c.enqueue_read_replay(dup_key, exp).await });
    let mut ok_count = 0usize;
    let mut dup_count = 0usize;
    for h in handles.into_iter().chain(std::iter::once(dup_handle)) {
        match h.await.unwrap() {
            Ok(()) => ok_count += 1,
            Err(InvocationReplayError::Duplicate) => dup_count += 1,
            Err(other) => panic!("unexpected replay error: {other:?}"),
        }
    }
    assert_eq!((ok_count, dup_count), (16, 1));

    // Clean up throwaway schema.
    db.execute(Statement::from_string(
        DbBackend::Postgres,
        format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
    ))
    .await
    .unwrap();
}

#[test]
fn replay_batch_rows_honor_both_caps() {
    for (max_batch_size, max_batch_bytes, rows) in [
        (0, 0, 1),
        (512, 0, 1),
        (512, 63, 1),
        (512, 64, 1),
        (512, 127, 1),
        (512, 128, 2),
        (0, usize::MAX, 1),
        (1, usize::MAX, 1),
        (512, usize::MAX, 512),
        (usize::MAX, 640, 10),
    ] {
        let config = ReadReplayBatchConfig {
            linger: std::time::Duration::ZERO,
            max_batch_size,
            max_batch_bytes,
        };
        assert_eq!(
            config.max_rows(),
            rows,
            "size {max_batch_size}, bytes {max_batch_bytes}"
        );
    }
}

/// With a byte cap of two entries, queued requests are split over several
/// batches and each still gets its own answer.
#[tokio::test]
async fn postgres_replay_batches_split_at_a_small_byte_cap() {
    let Some((db, schema)) = pg_schema().await else {
        return;
    };
    let cache =
        InvocationReplayCache::new(db.clone()).with_read_batch_config(ReadReplayBatchConfig {
            linger: std::time::Duration::from_millis(5),
            max_batch_size: 64,
            max_batch_bytes: 2 * REPLAY_ENTRY_BYTES,
        });
    let exp = OffsetDateTime::now_utc() + Duration::seconds(60);
    let mut handles = Vec::new();
    // 20 keys, each sent twice.
    for i in 0..40u32 {
        let c = cache.clone();
        let key = hash(&(i % 20).to_le_bytes());
        handles.push(tokio::spawn(async move {
            c.enqueue_read_replay(key, exp).await
        }));
    }
    let (mut won, mut duplicate) = (0, 0);
    for handle in handles {
        match handle.await.unwrap() {
            Ok(()) => won += 1,
            Err(InvocationReplayError::Duplicate) => duplicate += 1,
            Err(other) => panic!("unexpected replay error: {other:?}"),
        }
    }
    assert_eq!((won, duplicate), (20, 20));
    db.execute(Statement::from_string(
        DbBackend::Postgres,
        format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
    ))
    .await
    .unwrap();
}

/// A caller that left with its deadline spent does not fail the live callers
/// that share its batch.
#[tokio::test]
async fn postgres_replay_batch_ignores_the_deadline_of_a_caller_that_left() {
    let Some((db, schema)) = pg_schema().await else {
        return;
    };
    let exp = OffsetDateTime::now_utc() + Duration::seconds(60);
    let command = |label: &[u8], deadline| {
        let (result, answer) = oneshot::channel();
        let command = ReadReplayCommand {
            key: hash(label),
            expires_at: exp,
            enqueued: Instant::now(),
            deadline,
            result,
        };
        (command, answer)
    };
    let now = tokio::time::Instant::now();
    let (left, left_answer) = command(b"replay-left", now);
    let (live, live_answer) = command(b"replay-live", now + std::time::Duration::from_secs(30));
    drop(left_answer);
    let (sender, receiver) = mpsc::channel(2);
    assert!(sender.send(left).await.is_ok());
    assert!(sender.send(live).await.is_ok());
    drop(sender);
    run_read_replay_batcher(
        db.clone().into(),
        Arc::new(Mutex::new(receiver)),
        Arc::new(AtomicUsize::new(0)),
        ReadReplayBatchConfig::default(),
    )
    .await;
    live_answer.await.unwrap().unwrap();
    db.execute(Statement::from_string(
        DbBackend::Postgres,
        format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
    ))
    .await
    .unwrap();
}
