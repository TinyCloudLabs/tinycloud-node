use super::*;
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;

pub(crate) async fn remember_for(cache: &QuotaCache, space: &SpaceId, limit: u64) {
    let remembered = cache.remembered.as_ref().unwrap();
    remembered.put(&space.to_string(), limit).await;
    remembered.flush_for_test().await.unwrap();
}

/// One real HTTP answer held until the test releases it.
pub(crate) async fn held_service(
    body: impl Into<String>,
    status: u16,
) -> (
    String,
    oneshot::Receiver<()>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let body = body.into();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (arrived, arrival) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        super::test::read_request(&mut stream).await;
        let _ = arrived.send(());
        let _ = released.await;
        let response = format!(
            "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
    });
    (url, arrival, release, server)
}

#[tokio::test]
async fn restart_serves_a_remembered_limit_while_the_lookup_runs() {
    let dir = tempfile::tempdir().unwrap();
    let (url, arrived, release, server) = held_service(r#"{"storage_limit_bytes":400}"#, 200).await;
    let sid = super::test::space(1);
    let cache = QuotaCache::new(None, Some(url.clone())).with_remembered_limits(dir.path());
    remember_for(&cache, &sid, 500).await;
    drop(cache);
    let restarted = QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path());
    let limit = restarted.limit_for_write(&sid).await;
    assert_eq!(
        limit,
        WriteLimit {
            limit: Some(ByteUnit::Byte(500)),
            confirmed: false
        }
    );
    arrived.await.unwrap();
    release.send(()).unwrap();
    assert_eq!(
        restarted.answered_limit(&sid).await,
        WriteLimit::confirmed(Some(ByteUnit::Byte(400)))
    );
    server.await.unwrap();
}

#[tokio::test]
async fn concurrent_cold_calls_share_the_lookup() {
    let (url, arrived, release, server) = held_service(r#"{"storage_limit_bytes":500}"#, 200).await;
    let cache = Arc::new(QuotaCache::new(None, Some(url)));
    let sid = super::test::space(1);
    let mut callers = Vec::new();
    for _ in 0..8 {
        let (cache, sid) = (cache.clone(), sid.clone());
        callers.push(tokio::spawn(
            async move { cache.answered_limit(&sid).await },
        ));
    }
    arrived.await.unwrap();
    tokio::task::yield_now().await;
    assert!(callers.iter().all(|call| !call.is_finished()));
    release.send(()).unwrap();
    for caller in callers {
        assert_eq!(
            caller.await.unwrap(),
            WriteLimit::confirmed(Some(ByteUnit::Byte(500)))
        );
    }
    server.await.unwrap();
}

#[tokio::test]
async fn failed_lookup_without_a_remembered_value_is_unlimited_like_the_compose_default() {
    // The compose supplies no storage.limit; Config's default and the shipped
    // tinycloud.toml both leave it absent. This assertion pins the real default.
    let default = crate::config::Config::default().storage.limit;
    assert_eq!(default, None);
    let (url, arrived, release, server) = held_service("", 503).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(QuotaCache::new(default, Some(url)).with_remembered_limits(dir.path()));
    let task_cache = cache.clone();
    let task = tokio::spawn(async move { task_cache.answered_limit(&super::test::space(1)).await });
    arrived.await.unwrap();
    release.send(()).unwrap();
    assert_eq!(task.await.unwrap(), WriteLimit::confirmed(None));
    let remembered = cache.remembered.as_ref().unwrap();
    assert_eq!(
        remembered.get(&super::test::space(1).to_string()).await,
        None,
        "no fallback is remembered"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn failed_lookup_keeps_the_remembered_limit_unconfirmed() {
    let (url, arrived, release, server) = held_service("", 503).await;
    let dir = tempfile::tempdir().unwrap();
    let sid = super::test::space(1);
    let cache = Arc::new(QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path()));
    remember_for(&cache, &sid, 1).await;
    let task_cache = cache.clone();
    let task = tokio::spawn(async move { task_cache.answered_limit(&sid).await });
    arrived.await.unwrap();
    release.send(()).unwrap();
    assert_eq!(
        task.await.unwrap(),
        WriteLimit {
            limit: Some(ByteUnit::Byte(1)),
            confirmed: false
        }
    );
    assert_eq!(
        cache.get_limit(&super::test::space(1)).await,
        Some(ByteUnit::Byte(1))
    );
    server.await.unwrap();
}

#[tokio::test]
async fn forgetting_waits_for_a_running_lookup_then_erases_memory_disk_and_override() {
    let (url, arrived, release, server) = held_service(r#"{"storage_limit_bytes":500}"#, 200).await;
    let dir = tempfile::tempdir().unwrap();
    let sid = super::test::space(1);
    let key = sid.to_string();
    let cache = Arc::new(QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path()));
    remember_for(&cache, &sid, 1).await;
    cache.limit_for_write(&sid).await;
    arrived.await.unwrap();
    cache.set_limit(&sid, 700).await;
    assert_eq!(
        cache.get_limit(&sid).await,
        Some(ByteUnit::Byte(700)),
        "override first"
    );
    let (forget_cache, forget_sid) = (cache.clone(), sid.clone());
    let forgetting = tokio::spawn(async move { forget_cache.forget_space(&forget_sid).await });
    tokio::task::yield_now().await;
    assert!(!forgetting.is_finished());
    release.send(()).unwrap();
    forgetting.await.unwrap().unwrap();
    server.await.unwrap();
    for _ in 0..2 {
        assert_eq!(cache.get_cached_remote(&sid).await, None);
        assert_eq!(cache.get_override(&sid).await, None);
        assert_eq!(cache.remembered.as_ref().unwrap().get(&key).await, None);
        cache.forget_space(&sid).await.unwrap();
    }
    cache.forget_space(&super::test::space(2)).await.unwrap();
    // The same space can be used again: no tombstone or per-space generation
    // is kept for every space ever erased.
    cache.set_limit(&sid, 900).await;
    assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(900)));
}

#[tokio::test]
async fn cache_entries_are_bounded_without_forgetting_their_known_limits_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let cache = QuotaCache::new(None, Some(super::test::DEAD_URL.into()))
        .with_remembered_limits(dir.path());
    for n in 0..MAX_REMOTE_ENTRIES + 1 {
        let sid = format!("tinycloud:key:test:s{n}");
        cache.seed_remote(&sid, Some(n as u64), false).await;
    }
    // Record a fetch, the production insertion path, into the full cache.
    record_fetch(
        &cache.remote,
        &cache.generations,
        "tinycloud:key:test:last",
        0,
        Some(RemoteQuota {
            limit_bytes: 42,
            account: None,
        }),
    )
    .await;
    assert!(cache.remote.read().await.len() <= MAX_REMOTE_ENTRIES);
}

#[tokio::test]
async fn forgetting_also_discards_a_cold_lookup_waiting_for_a_slot() {
    let (url, arrived, release, server) = held_service(r#"{"storage_limit_bytes":500}"#, 200).await;
    let dir = tempfile::tempdir().unwrap();
    let sid = super::test::space(1);
    let cache = Arc::new(QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path()));
    let slots = cache
        .lookup_slots
        .clone()
        .acquire_many_owned(MAX_LOOKUPS as u32)
        .await
        .unwrap();
    let (waiting, key) = (cache.clone(), sid.to_string());
    let mut fetch = tokio::spawn(async move { waiting.fetch_and_record(&key).await });
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut fetch)
        .await
        .is_err());
    cache.forget_space(&sid).await.unwrap();
    drop(slots);
    arrived.await.unwrap();
    release.send(()).unwrap();
    fetch.await.unwrap();
    server.await.unwrap();
    assert_eq!(cache.get_cached_remote(&sid).await, None);
    assert_eq!(
        cache
            .remembered
            .as_ref()
            .unwrap()
            .get(&sid.to_string())
            .await,
        None
    );
}

#[tokio::test]
async fn cold_lookups_after_a_restart_are_bounded_across_spaces() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (arrived, arrival) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let count = MAX_LOOKUPS + 4;
    let server = tokio::spawn(async move {
        let mut streams = Vec::new();
        for _ in 0..MAX_LOOKUPS {
            let (mut stream, _) = listener.accept().await.unwrap();
            super::test::read_request(&mut stream).await;
            streams.push(stream);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "no extra lookup while the admitted ones are waiting"
        );
        arrived.send(()).unwrap();
        released.await.unwrap();
        let reply = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"storage_limit_bytes\":500}";
        for mut stream in streams {
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
        for _ in MAX_LOOKUPS..count {
            let (mut stream, _) = listener.accept().await.unwrap();
            super::test::read_request(&mut stream).await;
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let cache = Arc::new(QuotaCache::new(None, Some(url)));
    let tasks: Vec<_> = (0..count)
        .map(|n| {
            let cache = cache.clone();
            tokio::spawn(async move { cache.get_limit(&super::test::space(n as u8)).await })
        })
        .collect();
    arrival.await.unwrap();
    release.send(()).unwrap();
    for task in tasks {
        assert_eq!(task.await.unwrap(), Some(ByteUnit::Byte(500)));
    }
    server.await.unwrap();
}
