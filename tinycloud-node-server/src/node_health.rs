//! TC-4464: one `node health` line a minute, and one `node job health` line
//! per background job that has run, so a slowdown can be read from Better
//! Stack without the private metrics port.
//!
//! Counts and durations only: process CPU and RSS, the tokio runtime, the
//! requests in flight, the main database pool, and each background job's
//! passes. The log sidecar ships exactly these fields (log-shipper/health.mjs)
//! and drops the line if any differs.
//!
//! TC-4519: a third line, `node host health`, reports the guest's CPU split
//! (user, system, iowait, steal, idle), run queue and this process's thread
//! count from `/proc`, so a stall can be told apart as host CPU starvation,
//! disk wait or steal. It is its own line so the two above keep their fields.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use tinycloud_core::db_pool::RecoveringConnection;

/// The log target of both lines. It is not a module path, so no other line
/// in the node can carry it by accident.
pub(crate) const NODE_HEALTH_TARGET: &str = "tinycloud::node_health";

/// How often [`Sampler::report`] runs.
pub(crate) const NODE_HEALTH_PERIOD: Duration = Duration::from_secs(60);

/// The background jobs whose passes are reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    ArtifactParts,
    Renewal,
    ReplayCleanup,
    KvOrphans,
    Retention,
    WebhookDispatch,
}

impl Job {
    pub(crate) const ALL: [Job; 6] = [
        Job::ArtifactParts,
        Job::Renewal,
        Job::ReplayCleanup,
        Job::KvOrphans,
        Job::Retention,
        Job::WebhookDispatch,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Job::ArtifactParts => "artifact_parts",
            Job::Renewal => "renewal",
            Job::ReplayCleanup => "replay_cleanup",
            Job::KvOrphans => "kv_orphans",
            Job::Retention => "retention",
            Job::WebhookDispatch => "webhook_dispatch",
        }
    }
}

/// Whether a job pass succeeded.
pub(crate) trait PassOutcome {
    fn succeeded(&self) -> bool;
}

impl<T, E> PassOutcome for Result<T, E> {
    fn succeeded(&self) -> bool {
        self.is_ok()
    }
}

impl PassOutcome for bool {
    fn succeeded(&self) -> bool {
        *self
    }
}

/// A pass cut at `limit`: it succeeded only when it finished in time and its
/// own result is `Ok`. A timed-out pass and a pass that failed inside the
/// limit both count as failures.
pub(crate) async fn bounded<T, E>(
    limit: Duration,
    pass: impl Future<Output = Result<T, E>>,
) -> bool {
    matches!(tokio::time::timeout(limit, pass).await, Ok(Ok(_)))
}

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// One job's passes since the previous report. Written by the job's own loop
/// (one pass at a time) and read by the one sampler.
struct JobCounters {
    seen: AtomicBool,
    runs: AtomicU64,
    failures: AtomicU64,
    last_ns: AtomicU64,
    max_ns: AtomicU64,
    /// Nanoseconds after [`EPOCH`], plus one, at which the pass in progress
    /// started; 0 when none is.
    running_since: AtomicU64,
}

/// One job's report line.
#[derive(Debug, PartialEq, Eq)]
struct JobSample {
    runs: u64,
    failures: u64,
    last_ms: u64,
    max_ms: u64,
    running_ms: u64,
}

impl JobCounters {
    const fn new() -> Self {
        Self {
            seen: AtomicBool::new(false),
            runs: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            last_ns: AtomicU64::new(0),
            max_ns: AtomicU64::new(0),
            running_since: AtomicU64::new(0),
        }
    }

    async fn track<F>(&self, pass: F) -> F::Output
    where
        F: Future,
        F::Output: PassOutcome,
    {
        /// Clears the running mark however the pass ends, a drop included.
        struct Running<'a>(&'a AtomicU64);
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                self.0.store(0, Ordering::Relaxed);
            }
        }

        self.seen.store(true, Ordering::Relaxed);
        let started = Instant::now();
        self.running_since.store(
            nanos(started.saturating_duration_since(*EPOCH)) + 1,
            Ordering::Relaxed,
        );
        let _running = Running(&self.running_since);
        let outcome = pass.await;
        let elapsed = nanos(started.elapsed());
        self.runs.fetch_add(1, Ordering::Relaxed);
        if !outcome.succeeded() {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        self.last_ns.store(elapsed, Ordering::Relaxed);
        self.max_ns.fetch_max(elapsed, Ordering::Relaxed);
        outcome
    }

    /// `None` until the job's first pass starts. A job that is off never
    /// starts, so it never reports.
    fn take(&self, now: Instant) -> Option<JobSample> {
        if !self.seen.load(Ordering::Relaxed) {
            return None;
        }
        let since = self.running_since.load(Ordering::Relaxed);
        let running_ms = match since {
            0 => 0,
            since => millis(
                now.saturating_duration_since(*EPOCH)
                    .saturating_sub(Duration::from_nanos(since - 1)),
            ),
        };
        Some(JobSample {
            runs: self.runs.swap(0, Ordering::Relaxed),
            failures: self.failures.swap(0, Ordering::Relaxed),
            last_ms: millis(Duration::from_nanos(self.last_ns.load(Ordering::Relaxed))),
            max_ms: millis(Duration::from_nanos(self.max_ns.swap(0, Ordering::Relaxed))),
            running_ms,
        })
    }
}

static JOBS: [JobCounters; Job::ALL.len()] = [const { JobCounters::new() }; Job::ALL.len()];

/// Run one pass of `job`, counting it, its duration and whether it failed.
/// A pass dropped before it finishes (shutdown) is not counted.
pub(crate) async fn track<F>(job: Job, pass: F) -> F::Output
where
    F: Future,
    F::Output: PassOutcome,
{
    JOBS[job as usize].track(pass).await
}

/// Requests in flight now, and the most since the previous report.
struct InFlightCounter {
    now: AtomicU64,
    max: AtomicU64,
}

impl InFlightCounter {
    const fn new() -> Self {
        Self {
            now: AtomicU64::new(0),
            max: AtomicU64::new(0),
        }
    }

    fn enter(&'static self) -> InFlight {
        let now = self.now.fetch_add(1, Ordering::Relaxed) + 1;
        self.max.fetch_max(now, Ordering::Relaxed);
        InFlight(self)
    }

    /// The count now and the most since the previous call, which restarts
    /// the maximum from the count now.
    fn take(&self) -> (u64, u64) {
        let now = self.now.load(Ordering::Relaxed);
        let max = self.max.swap(now, Ordering::Relaxed).max(now);
        (now, max)
    }
}

static IN_FLIGHT: InFlightCounter = InFlightCounter::new();

/// One request in flight, from the tracing fairing's `on_request` until the
/// request is dropped, whether or not a response was written.
pub(crate) struct InFlight(&'static InFlightCounter);

impl InFlight {
    pub(crate) fn enter() -> Self {
        IN_FLIGHT.enter()
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Process CPU time, user and system.
fn cpu_times() -> Option<(Duration, Duration)> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `usage` is a valid, writable `rusage`; getrusage only writes it.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: getrusage returned 0, so it filled `usage`.
    let usage = unsafe { usage.assume_init() };
    let time = |value: libc::timeval| {
        Duration::from_secs(u64::try_from(value.tv_sec).unwrap_or(0))
            + Duration::from_micros(u64::try_from(value.tv_usec).unwrap_or(0))
    };
    Some((time(usage.ru_utime), time(usage.ru_stime)))
}

/// Resident set size from `/proc/self/status`; 0 where it is unreadable
/// (outside Linux).
fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .trim()
                    .strip_suffix("kB")?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
        })
        .map_or(0, |kib| kib.saturating_mul(1024))
}

/// The main database pool: its configured maximum, its connections, and its
/// cumulative acquisition counts.
#[derive(Clone, Copy, Default)]
struct PoolReading {
    max: u32,
    size: u32,
    idle: u32,
    waiting: u64,
    acquired: u64,
    timed_out: u64,
    cancelled: u64,
    failed: u64,
    wait: Duration,
    wait_max: Duration,
}

fn read_pool(conn: &RecoveringConnection) -> PoolReading {
    use tinycloud_core::sea_orm::{ConnectionTrait, DatabaseBackend};

    macro_rules! read {
        ($pool:expr) => {{
            let pool = $pool;
            let stats = pool.acquire_stats();
            PoolReading {
                max: pool.options().get_max_connections(),
                size: pool.size(),
                idle: u32::try_from(pool.num_idle()).unwrap_or(u32::MAX),
                waiting: stats.waiting,
                acquired: stats.acquired,
                timed_out: stats.timed_out,
                cancelled: stats.cancelled,
                failed: stats.failed,
                wait: stats.wait,
                wait_max: pool.take_acquire_wait_max(),
            }
        }};
    }
    let db = conn.sea_orm_connection();
    match db.get_database_backend() {
        DatabaseBackend::Postgres => read!(db.get_postgres_connection_pool()),
        DatabaseBackend::Sqlite => read!(db.get_sqlite_connection_pool()),
        DatabaseBackend::MySql => read!(db.get_mysql_connection_pool()),
    }
}

/// The tokio runtime: workers, live tasks, the global queue, and the total
/// time workers spent busy.
#[derive(Clone, Copy, Default)]
struct RuntimeReading {
    workers: u64,
    tasks: u64,
    global_queue: u64,
    busy: Duration,
}

fn read_runtime() -> RuntimeReading {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return RuntimeReading::default();
    };
    let metrics = handle.metrics();
    let workers = metrics.num_workers();
    RuntimeReading {
        workers: workers as u64,
        tasks: metrics.num_alive_tasks() as u64,
        global_queue: metrics.global_queue_depth() as u64,
        busy: (0..workers)
            .map(|worker| metrics.worker_total_busy_duration(worker))
            .sum(),
    }
}

/// The guest's CPU time and run queue (TC-4519): the aggregate `cpu` line of
/// `/proc/stat` in clock ticks since boot, the number of `cpuN` lines, and
/// the `procs_running` / `procs_blocked` counts now (the reader itself is one
/// of the running). A slow node with low process CPU but a long run queue,
/// iowait or steal is starved by the host, not slow in its own code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HostStat {
    cpus: u64,
    /// `user` + `nice`.
    user: u64,
    /// `system` + `irq` + `softirq`.
    system: u64,
    idle: u64,
    iowait: u64,
    steal: u64,
    running: u64,
    blocked: u64,
}

/// Parse `/proc/stat`. `guest` and `guest_nice` are already inside `user` and
/// `nice`, so they are not added again. `None` when the aggregate line is
/// missing or any number on a line it reads is malformed.
fn parse_proc_stat(text: &str) -> Option<HostStat> {
    let mut stat = HostStat::default();
    let mut aggregate = false;
    for line in text.lines() {
        let mut parts = line.split_ascii_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        match name {
            "cpu" => {
                let ticks: Vec<u64> = parts.map(|part| part.parse().ok()).collect::<Option<_>>()?;
                if ticks.len() < 4 {
                    return None;
                }
                let tick = |index: usize| ticks.get(index).copied().unwrap_or(0);
                stat.user = tick(0).saturating_add(tick(1));
                stat.system = tick(2).saturating_add(tick(5)).saturating_add(tick(6));
                stat.idle = tick(3);
                stat.iowait = tick(4);
                stat.steal = tick(7);
                aggregate = true;
            }
            "procs_running" => stat.running = parts.next()?.parse().ok()?,
            "procs_blocked" => stat.blocked = parts.next()?.parse().ok()?,
            _ => {
                if name.strip_prefix("cpu").is_some_and(|rest| {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                }) {
                    stat.cpus += 1;
                }
            }
        }
    }
    aggregate.then_some(stat)
}

fn read_host() -> Option<HostStat> {
    parse_proc_stat(&std::fs::read_to_string("/proc/stat").ok()?)
}

/// `Threads:` of `/proc/self/status`: every OS thread of this process, which
/// includes the tokio blocking pool and any DuckDB threads.
fn parse_threads(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:")?.trim().parse().ok())
}

fn proc_threads() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| parse_threads(&status))
        .unwrap_or(0)
}

/// Per mille of `total`, rounded down: five shares may sum to 995..=1000.
fn permille(part: u64, total: u64) -> u64 {
    part.saturating_mul(1000).checked_div(total).unwrap_or(0)
}

/// The previous report's cumulative readings, so each line carries deltas.
pub(crate) struct Sampler {
    at: Instant,
    cpu: Option<(Duration, Duration)>,
    busy: Duration,
    pool: PoolReading,
    host: Option<HostStat>,
}

impl Sampler {
    /// Take the baselines the first report's deltas are measured from.
    pub(crate) fn new(conn: &RecoveringConnection) -> Self {
        let pool = read_pool(conn);
        Self {
            at: Instant::now(),
            cpu: cpu_times(),
            busy: read_runtime().busy,
            pool,
            host: read_host(),
        }
    }

    /// Log one `node health` line, and one `node job health` line per job
    /// that has started.
    pub(crate) fn report(&mut self, conn: &RecoveringConnection) {
        let now = Instant::now();
        let cpu = cpu_times();
        let (cpu_user, cpu_sys) = match (self.cpu, cpu) {
            (Some((user0, sys0)), Some((user, sys))) => {
                (user.saturating_sub(user0), sys.saturating_sub(sys0))
            }
            _ => (Duration::ZERO, Duration::ZERO),
        };
        let runtime = read_runtime();
        let pool = read_pool(conn);
        let host = read_host();
        let (in_flight, in_flight_max) = IN_FLIGHT.take();
        let last = std::mem::replace(
            self,
            Self {
                at: now,
                cpu,
                busy: runtime.busy,
                pool,
                host,
            },
        );
        // A counter below its baseline means the pool was rebuilt: count from 0.
        let delta = |now: u64, before: u64| now.checked_sub(before).unwrap_or(now);
        ::tracing::info!(
            target: NODE_HEALTH_TARGET,
            interval_ms = millis(now.saturating_duration_since(last.at)),
            cpu_user_ms = millis(cpu_user),
            cpu_sys_ms = millis(cpu_sys),
            rss_bytes = rss_bytes(),
            tokio_workers = runtime.workers,
            tokio_tasks = runtime.tasks,
            tokio_global_queue = runtime.global_queue,
            tokio_busy_ms = millis(runtime.busy.saturating_sub(last.busy)),
            in_flight,
            in_flight_max,
            pool_max = pool.max,
            pool_size = pool.size,
            pool_idle = pool.idle,
            pool_in_use = pool.size.saturating_sub(pool.idle),
            pool_waiting = pool.waiting,
            pool_acquired = delta(pool.acquired, last.pool.acquired),
            pool_timed_out = delta(pool.timed_out, last.pool.timed_out),
            pool_cancelled = delta(pool.cancelled, last.pool.cancelled),
            pool_failed = delta(pool.failed, last.pool.failed),
            pool_wait_total_ms =
                millis(pool.wait.checked_sub(last.pool.wait).unwrap_or(pool.wait)),
            pool_wait_max_ms = millis(pool.wait_max),
            "node health"
        );
        if let (Some(before), Some(after)) = (last.host, host) {
            log_host(
                &before,
                &after,
                now.saturating_duration_since(last.at),
                proc_threads(),
            );
        }
        for job in Job::ALL {
            if let Some(sample) = JOBS[job as usize].take(now) {
                log_job(job, &sample);
            }
        }
    }
}

fn log_job(job: Job, sample: &JobSample) {
    ::tracing::info!(
        target: NODE_HEALTH_TARGET,
        job = job.as_str(),
        runs = sample.runs,
        failures = sample.failures,
        last_ms = sample.last_ms,
        max_ms = sample.max_ms,
        running_ms = sample.running_ms,
        "node job health"
    );
}

/// TC-4519: one `node host health` line: how the guest's CPU time split over
/// the interval and how many threads were runnable or blocked. Counts only.
fn log_host(before: &HostStat, after: &HostStat, interval: Duration, threads: u64) {
    let tick = |now: u64, then: u64| now.saturating_sub(then);
    let user = tick(after.user, before.user);
    let system = tick(after.system, before.system);
    let idle = tick(after.idle, before.idle);
    let iowait = tick(after.iowait, before.iowait);
    let steal = tick(after.steal, before.steal);
    let total = user + system + idle + iowait + steal;
    ::tracing::info!(
        target: NODE_HEALTH_TARGET,
        interval_ms = millis(interval),
        host_cpus = after.cpus,
        host_cpu_user_permille = permille(user, total),
        host_cpu_system_permille = permille(system, total),
        host_cpu_iowait_permille = permille(iowait, total),
        host_cpu_steal_permille = permille(steal, total),
        host_cpu_idle_permille = permille(idle, total),
        host_procs_running = after.running,
        host_procs_blocked = after.blocked,
        proc_threads = threads,
        "node host health"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// A field list the shipper declares in log-shipper/health.mjs, as the
    /// one-line JSON array it is written as.
    fn shipped(name: &str) -> Vec<String> {
        let prefix = format!("export const {name} = Object.freeze(");
        let line = include_str!("../../log-shipper/health.mjs")
            .lines()
            .find_map(|line| line.strip_prefix(prefix.as_str())?.strip_suffix(");"))
            .unwrap_or_else(|| panic!("health.mjs declares {name} on one line"));
        serde_json::from_str(line).unwrap()
    }

    fn keys(event: &Value) -> Vec<String> {
        let mut keys: Vec<String> = event["fields"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|key| *key != "message")
            .cloned()
            .collect();
        keys.sort_unstable();
        keys
    }

    async fn sqlite() -> RecoveringConnection {
        let db = tinycloud_core::sea_orm::Database::connect("sqlite::memory:")
            .await
            .unwrap();
        RecoveringConnection::new(db)
    }

    /// The lines carry exactly the integer fields the shipper admits, on its
    /// target and messages, and job names from its closed set; anything else
    /// would be dropped by the sidecar.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lines_carry_exactly_the_fields_the_shipper_admits() {
        let conn = sqlite().await;
        let mut sampler = Sampler::new(&conn);
        track(Job::Renewal, async { Ok::<_, ()>(()) })
            .await
            .unwrap();
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(captured.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || sampler.report(&conn));

        let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let events: Vec<Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let health = events
            .iter()
            .find(|event| event["fields"]["message"] == "node health")
            .expect("one node health line");
        assert_eq!(health["target"], NODE_HEALTH_TARGET);
        assert_eq!(health["level"], "INFO");
        let mut counters = shipped("NODE_HEALTH_COUNTERS");
        counters.sort_unstable();
        assert_eq!(keys(health), counters);
        for counter in &counters {
            assert!(health["fields"][counter].is_u64(), "{counter}: {health}");
        }
        assert_eq!(health["fields"]["pool_max"], 1, "{health}");
        assert!(health["fields"]["tokio_workers"].as_u64().unwrap() >= 2);

        let jobs: Vec<&Value> = events
            .iter()
            .filter(|event| event["fields"]["message"] == "node job health")
            .collect();
        assert!(!jobs.is_empty(), "{output}");
        let mut job_fields = shipped("NODE_JOB_COUNTERS");
        job_fields.push("job".into());
        job_fields.sort_unstable();
        let schema: Value =
            serde_json::from_str(include_str!("../../log-shipper/fields.json")).unwrap();
        let names = &schema["services"]["tinycloud-node"]["fields"]["job"]["values"];
        for event in &jobs {
            assert_eq!(event["target"], NODE_HEALTH_TARGET);
            assert_eq!(keys(event), job_fields, "{event}");
            assert!(
                names.as_array().unwrap().contains(&event["fields"]["job"]),
                "{event}"
            );
        }
        let declared: Vec<&str> = Job::ALL.iter().map(|job| job.as_str()).collect();
        assert_eq!(names, &serde_json::json!(declared));
    }

    /// Passes, failures and durations reset each report; the last duration
    /// stays; a job is silent until its first pass; a pass in progress shows
    /// its age; a dropped pass is not counted.
    #[tokio::test]
    async fn job_counters_cover_one_report_window() {
        static JOB: JobCounters = JobCounters::new();
        assert_eq!(JOB.take(Instant::now()), None);

        JOB.track(async { Ok::<_, ()>(()) }).await.unwrap();
        JOB.track(async {
            tokio::time::sleep(Duration::from_millis(15)).await;
            false
        })
        .await;
        let sample = JOB.take(Instant::now()).unwrap();
        assert_eq!((sample.runs, sample.failures, sample.running_ms), (2, 1, 0));
        assert!(sample.max_ms >= 15 && sample.last_ms >= 15, "{sample:?}");

        let idle = JOB.take(Instant::now()).unwrap();
        assert_eq!((idle.runs, idle.failures, idle.max_ms), (0, 0, 0));
        assert_eq!(
            idle.last_ms, sample.last_ms,
            "the last pass's duration stays"
        );

        let mut pending = Box::pin(JOB.track(std::future::pending::<bool>()));
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::sleep(Duration::from_millis(15)).await;
        let running = JOB.take(Instant::now()).unwrap();
        assert!(running.running_ms >= 15, "{running:?}");
        drop(pending);
        let after = JOB.take(Instant::now()).unwrap();
        assert_eq!((after.runs, after.running_ms), (0, 0));
    }

    /// A bounded pass is a failure when it errs inside its limit as well as
    /// when it runs past it (TC-4464 review: an inner `Err` counted as a
    /// success when only the timeout was checked).
    #[tokio::test]
    async fn a_bounded_pass_fails_on_an_inner_error_and_on_its_timeout() {
        static JOB: JobCounters = JobCounters::new();
        let limit = Duration::from_millis(20);

        assert!(JOB.track(bounded(limit, async { Ok::<_, ()>(()) })).await);
        assert!(
            !JOB.track(bounded(limit, async { Err::<(), _>("reap failed") }))
                .await
        );
        assert!(
            !JOB.track(bounded(limit, async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok::<_, ()>(())
            }))
            .await
        );
        let sample = JOB.take(Instant::now()).unwrap();
        assert_eq!((sample.runs, sample.failures), (3, 2), "{sample:?}");
    }

    /// The in-flight maximum covers the window and restarts from the count
    /// at the report, and every guard gives its request back.
    #[test]
    fn in_flight_counts_requests_until_they_drop() {
        static COUNTER: InFlightCounter = InFlightCounter::new();
        let first = COUNTER.enter();
        let second = COUNTER.enter();
        drop(first);
        assert_eq!(COUNTER.take(), (1, 2));
        assert_eq!(COUNTER.take(), (1, 1));
        drop(second);
        assert_eq!(COUNTER.take(), (0, 1));
        assert_eq!(COUNTER.take(), (0, 0));
    }

    const PROC_STAT: &str = "cpu  100 10 50 800 20 5 15 10 7 3\n\
        cpu0 50 5 25 400 10 2 8 5 0 0\n\
        cpu1 50 5 25 400 10 3 7 5 7 3\n\
        intr 1 2 3\n\
        procs_running 4\n\
        procs_blocked 2\n";

    /// `guest` is not counted twice; `nice` joins user and irq/softirq join
    /// system; the per-CPU lines are counted, not summed; a kernel without
    /// the newer columns reads them as 0; a malformed number or a missing
    /// aggregate line reads nothing rather than a wrong split.
    #[test]
    fn proc_stat_parses_into_the_cpu_split_and_run_queue() {
        assert_eq!(
            parse_proc_stat(PROC_STAT),
            Some(HostStat {
                cpus: 2,
                user: 110,
                system: 70,
                idle: 800,
                iowait: 20,
                steal: 10,
                running: 4,
                blocked: 2,
            })
        );
        assert_eq!(
            parse_proc_stat("cpu 1 0 1 2\ncpu0 1 0 1 2\n"),
            Some(HostStat {
                cpus: 1,
                user: 1,
                system: 1,
                idle: 2,
                ..HostStat::default()
            })
        );
        assert_eq!(parse_proc_stat("cpu 1 x 1 2 3\n"), None);
        assert_eq!(parse_proc_stat("cpu 1 2 3\n"), None);
        assert_eq!(parse_proc_stat("cpu0 1 0 1 2\nprocs_running 1\n"), None);
        assert_eq!(parse_proc_stat("cpu 1 0 1 2\nprocs_running x\n"), None);
        assert_eq!(
            parse_threads("Name:\tnode\nThreads:\t17\nVmRSS: 5 kB\n"),
            Some(17)
        );
        assert_eq!(parse_threads("Name:\tnode\n"), None);
    }

    /// The host line carries exactly the integer fields the shipper admits,
    /// each share is the interval's delta over the total ticks, and an
    /// interval with no ticks reads 0 rather than dividing by zero.
    #[test]
    fn the_host_line_carries_the_shipped_fields_and_interval_shares() {
        let before = parse_proc_stat(PROC_STAT).unwrap();
        let after = HostStat {
            user: before.user + 100,
            system: before.system + 100,
            idle: before.idle + 700,
            iowait: before.iowait + 50,
            steal: before.steal + 50,
            running: 9,
            blocked: 3,
            ..before
        };
        let line = |before: &HostStat, after: &HostStat| {
            let captured = Captured::default();
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_writer(captured.clone())
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                log_host(before, after, Duration::from_millis(60_250), 41)
            });
            let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
            serde_json::from_str::<Value>(output.trim()).unwrap()
        };
        let event = line(&before, &after);
        assert_eq!(event["target"], NODE_HEALTH_TARGET);
        assert_eq!(event["level"], "INFO");
        assert_eq!(event["fields"]["message"], "node host health");
        let mut counters = shipped("NODE_HOST_COUNTERS");
        counters.sort_unstable();
        assert_eq!(keys(&event), counters);
        for counter in &counters {
            assert!(event["fields"][counter].is_u64(), "{counter}: {event}");
        }
        let fields = &event["fields"];
        assert_eq!(fields["interval_ms"], 60_250);
        assert_eq!(fields["host_cpus"], 2);
        assert_eq!(fields["host_cpu_user_permille"], 100);
        assert_eq!(fields["host_cpu_system_permille"], 100);
        assert_eq!(fields["host_cpu_iowait_permille"], 50);
        assert_eq!(fields["host_cpu_steal_permille"], 50);
        assert_eq!(fields["host_cpu_idle_permille"], 700);
        assert_eq!(fields["host_procs_running"], 9);
        assert_eq!(fields["host_procs_blocked"], 3);
        assert_eq!(fields["proc_threads"], 41);

        let idle = line(&before, &before);
        assert_eq!(idle["fields"]["host_cpu_idle_permille"], 0);
        assert_eq!(idle["fields"]["host_cpu_user_permille"], 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_running_process_can_be_read() {
        let host = read_host().expect("/proc/stat parses");
        assert!(host.cpus >= 1 && host.idle > 0, "{host:?}");
        assert!(proc_threads() >= 1);
    }
}
