use super::test::space;
use super::*;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;

/// What a write that arrives now is checked against first.
pub(crate) async fn limit_for_write(cache: &QuotaCache, space: &SpaceId) -> WriteLimit {
    cache.save_limit(space).limit().await
}

/// What a write that fits no limit is refused on in the end.
pub(crate) async fn answered_limit(cache: &QuotaCache, space: &SpaceId) -> WriteLimit {
    let mut save = cache.save_limit(space);
    let mut limit = save.limit().await;
    while !limit.confirmed {
        match save.answer().await {
            Some(answer) => limit = answer,
            None => break,
        }
    }
    limit
}

pub(crate) async fn remember_for(cache: &QuotaCache, space: &SpaceId, limit: u64) {
    let remembered = cache.remembered.as_ref().unwrap();
    remembered.put(&space.to_string(), limit).await;
}

/// Write the file now rather than within [`remembered`]'s interval.
async fn flush(cache: &QuotaCache) {
    let remembered = cache.remembered.as_ref().unwrap();
    remembered.flush_for_test().await.unwrap();
}

async fn is_remembered(cache: &QuotaCache, space: &SpaceId) -> bool {
    let remembered = cache.remembered.as_ref().unwrap();
    remembered.get(&space.to_string()).await.is_some()
}

fn answered(limit: u64) -> WriteLimit {
    WriteLimit::confirmed(Some(ByteUnit::Byte(limit)))
}

fn unconfirmed(limit: u64) -> WriteLimit {
    WriteLimit {
        confirmed: false,
        ..answered(limit)
    }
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
        let _ = stream.write_all(response(status, &body).as_bytes()).await;
    });
    (url, arrival, release, server)
}

fn response(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// What [`Billing`] answers, fixed when the request arrives.
#[derive(Clone, Copy)]
pub(crate) enum Reply {
    Limit(u64),
    Unavailable,
    Never,
}

/// A quota service that answers any number of lookups.
pub(crate) struct Billing {
    pub url: String,
    /// The reply, and how long it takes.
    pub reply: Arc<Mutex<(Reply, Duration)>>,
    /// All lookups, those running, and the most that ran at once.
    pub calls: Arc<AtomicUsize>,
    pub peak: Arc<AtomicUsize>,
}

impl Billing {
    pub(crate) async fn new(reply: Reply, millis: u64) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let billing = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            reply: Arc::new(Mutex::new((reply, Duration::from_millis(millis)))),
            calls: Arc::default(),
            peak: Arc::default(),
        };
        let (reply, calls, peak) = (
            billing.reply.clone(),
            billing.calls.clone(),
            billing.peak.clone(),
        );
        let running = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (reply, delay) = *reply.lock().unwrap();
                calls.fetch_add(1, Ordering::SeqCst);
                peak.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let running = running.clone();
                tokio::spawn(async move {
                    super::test::read_request(&mut stream).await;
                    tokio::time::sleep(delay).await;
                    let response = match reply {
                        Reply::Limit(limit) => {
                            response(200, &format!(r#"{{"storage_limit_bytes":{limit}}}"#))
                        }
                        Reply::Unavailable => response(503, ""),
                        Reply::Never => {
                            // Until the node gives up and closes.
                            let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                            String::new()
                        }
                    };
                    running.fetch_sub(1, Ordering::SeqCst);
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        billing
    }

    /// Wait until `count` lookups have arrived, then see that no more do.
    pub(crate) async fn asked(&self, count: usize) {
        let calls = || self.calls.load(Ordering::SeqCst);
        let arrived = async {
            while calls() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let arrived = tokio::time::timeout(Duration::from_secs(20), arrived).await;
        assert!(arrived.is_ok(), "{} of {count} lookups", calls());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(calls(), count, "no burst");
    }

    pub(crate) fn now(&self, reply: Reply, millis: u64) {
        *self.reply.lock().unwrap() = (reply, Duration::from_millis(millis));
    }

    fn cache(&self, dir: &tempfile::TempDir) -> QuotaCache {
        QuotaCache::new(None, Some(self.url.clone())).with_remembered_limits(dir.path())
    }
}

/// `check` for each of `spaces` at once, and how long the slowest took.
async fn all_at_once<F>(
    cache: &QuotaCache,
    spaces: std::ops::Range<u8>,
    check: impl Fn(QuotaCache, SpaceId) -> F,
) -> (Vec<WriteLimit>, Duration)
where
    F: Future<Output = WriteLimit> + Send + 'static,
{
    let started = Instant::now();
    let checks: Vec<_> = spaces
        .map(|n| tokio::spawn(check(cache.clone(), space(n))))
        .collect();
    let limits = futures::future::join_all(checks).await;
    let limits = limits.into_iter().map(|limit| limit.unwrap()).collect();
    (limits, started.elapsed())
}

#[tokio::test]
async fn restart_serves_a_remembered_limit_while_the_lookup_runs() {
    let dir = tempfile::tempdir().unwrap();
    let (url, arrived, release, server) = held_service(r#"{"storage_limit_bytes":400}"#, 200).await;
    let sid = space(1);
    let cache = QuotaCache::new(None, Some(url.clone())).with_remembered_limits(dir.path());
    remember_for(&cache, &sid, 500).await;
    flush(&cache).await;
    drop(cache);
    let restarted = QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path());
    assert_eq!(limit_for_write(&restarted, &sid).await, unconfirmed(500));
    arrived.await.unwrap();
    release.send(()).unwrap();
    assert_eq!(restarted.get_limit(&sid).await, Some(ByteUnit::Byte(400)));
    assert_eq!(limit_for_write(&restarted, &sid).await, answered(400));
    server.await.unwrap();
}

/// Billing hangs right after a restart, with more spaces than lookups may run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_save_never_waits_for_a_turn_to_ask() {
    let billing = Billing::new(Reply::Never, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = billing.cache(&dir);
    for n in 0..120 {
        remember_for(&cache, &space(n), 500).await;
    }
    let fits = |cache: QuotaCache, sid| async move { limit_for_write(&cache, &sid).await };
    let (limits, slowest) = all_at_once(&cache, 0..120, fits).await;
    assert!(limits.iter().all(|limit| *limit == unconfirmed(500)));
    assert!(slowest < Duration::from_secs(2), "fits: {slowest:?}");
    billing.asked(BACKGROUND_LOOKUPS).await;

    // Writes that would be refused, half of them to spaces nothing is known
    // about, while those lookups hold every background slot.
    let waits = |cache: QuotaCache, sid| async move { answered_limit(&cache, &sid).await };
    let ((limits, slowest), ()) = tokio::join!(
        all_at_once(&cache, 60..180, waits),
        billing.asked(BACKGROUND_LOOKUPS + AWAITED_LOOKUPS)
    );
    let (known, unknown) = limits.split_at(60);
    assert!(known.iter().all(|limit| *limit == unconfirmed(500)));
    assert!(unknown
        .iter()
        .all(|limit| *limit == WriteLimit::confirmed(None)));
    assert!(
        slowest < FETCH_TIMEOUT + Duration::from_secs(2),
        "{slowest:?}"
    );
}

#[tokio::test]
async fn activity_on_another_space_does_not_discard_a_lookup() {
    let billing = Billing::new(Reply::Limit(1), 200).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = billing.cache(&dir);
    let (lowered, other) = (space(1), space(2));
    remember_for(&cache, &lowered, 1000).await;
    assert_eq!(limit_for_write(&cache, &lowered).await, unconfirmed(1000));
    billing.asked(1).await;
    cache.remove_limit(&other).await;
    cache.forget_space(&other).await.unwrap();
    let running = cache.active_space(lowered.to_string()).running();
    if let Some(mut lookup) = running {
        lookup.answer.wait_for(Option::is_some).await.unwrap();
    }
    assert_eq!(limit_for_write(&cache, &lowered).await, answered(1));
    billing.asked(1).await;
    assert!(
        cache.active.lock().unwrap().is_empty(),
        "nothing is kept per space once nobody uses it"
    );
}

#[tokio::test]
async fn an_upgrade_during_a_lookup_counts_for_the_next_save() {
    let billing = Billing::new(Reply::Limit(10), 1500).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = billing.cache(&dir);
    let sid = space(1);
    remember_for(&cache, &sid, 10).await;
    let (before_cache, before_sid) = (cache.clone(), sid.clone());
    let before = tokio::spawn(async move { answered_limit(&before_cache, &before_sid).await });
    billing.asked(1).await;
    billing.now(Reply::Limit(1000), 0);
    let retries = (0..8).map(|_| answered_limit(&cache, &sid));
    for limit in futures::future::join_all(retries).await {
        assert_eq!(limit, answered(1000), "asked before the upgrade");
    }
    assert_eq!(before.await.unwrap(), answered(10));
    assert_eq!(
        billing.calls.load(Ordering::SeqCst),
        2,
        "eight retries share one new lookup"
    );
}

/// 40 spaces were refused during an outage. All count again within seconds of
/// its end, without anyone saving, and without a burst.
#[tokio::test]
async fn after_an_outage_every_raised_limit_counts_within_seconds() {
    let billing = Billing::new(Reply::Unavailable, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = billing.cache(&dir);
    for n in 0..40 {
        remember_for(&cache, &space(n), 10).await;
        assert_eq!(answered_limit(&cache, &space(n)).await, unconfirmed(10));
        cache.refused_unconfirmed(&space(n));
    }
    let during = billing.calls.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let probes = billing.calls.load(Ordering::SeqCst) - during;
    assert!((1..=4).contains(&probes), "{probes} in 5 s of an outage");
    billing.now(Reply::Limit(1000), 500);
    let back = Instant::now();
    for n in 0..40 {
        while !limit_for_write(&cache, &space(n)).await.confirmed {
            assert!(back.elapsed() < Duration::from_secs(12), "space {n} waits");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let peak = billing.peak.load(Ordering::SeqCst);
    assert!(peak <= BACKGROUND_LOOKUPS, "{peak} at once");
}

#[tokio::test]
async fn retries_go_on_while_every_slot_is_taken() {
    let billing = Billing::new(Reply::Unavailable, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = billing.cache(&dir);
    let sid = space(1);
    remember_for(&cache, &sid, 10).await;
    assert_eq!(answered_limit(&cache, &sid).await, unconfirmed(10));
    cache.refused_unconfirmed(&sid);
    // They hang past the first retry.
    billing.now(Reply::Never, 0);
    for n in 100..100 + BACKGROUND_LOOKUPS as u8 {
        remember_for(&cache, &space(n), 500).await;
        limit_for_write(&cache, &space(n)).await;
    }
    tokio::time::sleep(RETRY_INTERVAL + Duration::from_millis(300)).await;
    billing.now(Reply::Limit(1000), 0);
    let back = Instant::now();
    while !limit_for_write(&cache, &sid).await.confirmed {
        assert!(back.elapsed() < Duration::from_secs(8), "gave up");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn concurrent_cold_calls_share_the_lookup() {
    let (url, arrived, release, server) = held_service(r#"{"storage_limit_bytes":500}"#, 200).await;
    let cache = Arc::new(QuotaCache::new(None, Some(url)));
    let sid = space(1);
    let mut callers = Vec::new();
    for _ in 0..8 {
        let (cache, sid) = (cache.clone(), sid.clone());
        callers.push(tokio::spawn(async move {
            limit_for_write(&cache, &sid).await.limit
        }));
    }
    arrived.await.unwrap();
    tokio::task::yield_now().await;
    assert!(callers.iter().all(|call| !call.is_finished()));
    release.send(()).unwrap();
    for caller in callers {
        assert_eq!(caller.await.unwrap(), Some(ByteUnit::Byte(500)));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn failed_lookup_without_a_remembered_value_is_unlimited_like_the_compose_default() {
    // The compose supplies no storage.limit; Config's default and the shipped
    // tinycloud.toml both leave it absent. This assertion pins the real default.
    let default = crate::config::Config::default().storage.limit;
    assert_eq!(default, None);
    let billing = Billing::new(Reply::Unavailable, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = billing.cache(&dir);
    assert_eq!(
        answered_limit(&cache, &space(1)).await,
        WriteLimit::confirmed(None)
    );
    assert!(
        !is_remembered(&cache, &space(1)).await,
        "no fallback is remembered"
    );
}

#[tokio::test]
async fn failed_lookup_keeps_the_remembered_limit_unconfirmed() {
    let billing = Billing::new(Reply::Unavailable, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let sid = space(1);
    let cache = billing.cache(&dir);
    remember_for(&cache, &sid, 1).await;
    assert_eq!(answered_limit(&cache, &sid).await, unconfirmed(1));
    assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(1)));
}

#[tokio::test]
async fn a_lookup_running_when_its_space_is_forgotten_stores_nothing() {
    let (url, arrived, release, server) = held_service(r#"{"storage_limit_bytes":500}"#, 200).await;
    let dir = tempfile::tempdir().unwrap();
    let sid = space(1);
    let cache = QuotaCache::new(None, Some(url)).with_remembered_limits(dir.path());
    remember_for(&cache, &sid, 1).await;
    limit_for_write(&cache, &sid).await;
    let mut running = cache.active_space(sid.to_string()).running().unwrap();
    arrived.await.unwrap();
    cache.set_limit(&sid, 700).await;
    let limit = cache.get_limit(&sid).await;
    assert_eq!(limit, Some(ByteUnit::Byte(700)), "override first");
    let forgetting = {
        let (cache, sid) = (cache.clone(), sid.clone());
        tokio::spawn(async move { cache.forget_space(&sid).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    release.send(()).unwrap();
    forgetting.await.unwrap().unwrap();
    server.await.unwrap();
    let answer = running.answer.wait_for(Option::is_some).await;
    assert_eq!(answer.unwrap().unwrap().limit, Some(500), "it did answer");
    for _ in 0..2 {
        assert_eq!(cache.get_cached_remote(&sid).await, None);
        assert_eq!(cache.get_override(&sid).await, None);
        assert!(!is_remembered(&cache, &sid).await);
        cache.forget_space(&sid).await.unwrap();
    }
    cache.forget_space(&space(2)).await.unwrap();
}

/// The writes began before `forget_space` was called; one had not read what is
/// known yet, one has its refusal still to confirm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_save_that_began_before_forgetting_does_not_bring_the_space_back() {
    let billing = Billing::new(Reply::Limit(400), 0).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = billing.cache(&dir);
    let sid = space(1);
    remember_for(&cache, &sid, 500).await;
    let held = cache.remote.write().await;
    let (save_cache, save_sid) = (cache.clone(), sid.clone());
    let save = tokio::spawn(async move { answered_limit(&save_cache, &save_sid).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (forget_cache, forget_sid) = (cache.clone(), sid.clone());
    let forgetting = tokio::spawn(async move { forget_cache.forget_space(&forget_sid).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(held);
    forgetting.await.unwrap().unwrap();
    let limit = save.await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(cache.get_cached_remote(&sid).await, None);
    assert!(!is_remembered(&cache, &sid).await);
    assert!(
        !limit.confirmed,
        "it is retried, neither refused nor let through"
    );

    // Opened again, the space works like any other.
    assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(400)));
    assert_eq!(limit_for_write(&cache, &sid).await, answered(400));
    assert!(is_remembered(&cache, &sid).await);
}

#[tokio::test]
async fn forgetting_works_without_a_quota_service() {
    let billing = Billing::new(Reply::Unavailable, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let sid = space(1);
    let cache = billing.cache(&dir);
    remember_for(&cache, &sid, 500).await;
    flush(&cache).await;
    let file = dir.path().join("limits");
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 80, "one entry");
    let without = QuotaCache::new(None, None).with_remembered_limits(dir.path());
    without.forget_space(&sid).await.unwrap();
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 32, "none");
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
    let mut remote = cache.remote.write().await;
    let quota = RemoteQuota {
        limit_bytes: 42,
        account: None,
    };
    record_fetch(
        &mut remote,
        "tinycloud:key:test:last",
        Instant::now(),
        Some(quota),
    );
    assert!(remote.len() <= MAX_REMOTE_ENTRIES);
}
