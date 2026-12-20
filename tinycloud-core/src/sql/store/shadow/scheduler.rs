//! The shadow uploader's IO shell (TC-1491 P1): one task that steps the
//! per-database machines and runs their uploads.
//!
//! - Inputs: hook notices (drained from the [`NoticeBoard`] on its wake-up),
//!   the lag scan (once at startup, which is how bootstrap begins, then every
//!   `scan_every`), a periodic tick, and upload completions.
//! - Uploads run as jobs on a `JoinSet`. A job reads the artifact head,
//!   plans with [`plan_publish`] (and [`plan_delta`] for a segment), reserves
//!   scratch disk and upload bytes, streams the checkpoint and/or WAL (or
//!   the WAL delta) into scratch files, puts them, and
//!   publishes the chain in one control-database transaction. Its result
//!   comes back to the machine as `Published`, `Lost` or `Failed`.
//! - Limits: one byte semaphore (charged with the job's size before it
//!   streams), one PG-concurrency semaphore (held only around PG calls), a
//!   per-database daily byte budget, and one breaker for infrastructure
//!   failures that withholds the tick permit while open.
//! - Drain: stop scheduling, wait for in-flight jobs up to a deadline, and
//!   report each database's `last_seq` against its target revision.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sea_orm::DatabaseConnection;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use super::budget::{DiskBudget, Reservation};
use super::machine::{
    plan_delta, plan_publish, step, ArtifactHead, BlockReason, Command, DbMachine, DeltaPlan,
    Event, Failure, Head, LineagePick, Phase, Policy, PolicyReason, PublishPlan, Work,
    DELTA_MIN_WAL_BYTES,
};
use super::metrics::{PublishResult, ShadowMetrics, UploadResult};
use super::scan::scan_space;
use super::source::{Copied, ShadowSource, SourceError};
use super::{DbKey, NoticeBoard};
use crate::at_rest::{ciphertext_len, DataKeyProvider};
use crate::sql::store::crypto::{seal_file_for_store, SealTarget};
use crate::sql::store::key::{DbRef, Lineage, ObjectKey, PublishId};
use crate::sql::store::local::{ModeAccess, StoreMasterGate};
use crate::sql::store::manifest::{
    now_timestamp, segment_format, Frontier, ObjectRecord, PublishChain, PublishOutcome,
    SqlManifest,
};
use crate::sql::store::object::{SqlObjectStore, SqlStoreError};

/// Everything the scheduler and its jobs talk to.
pub struct ShadowDeps {
    /// The control database the lag scan reads.
    pub control: DatabaseConnection,
    pub manifest: Arc<dyn SqlManifest>,
    pub store: Arc<dyn SqlObjectStore>,
    pub source: Arc<dyn ShadowSource>,
    pub disk: Arc<DiskBudget>,
    pub board: Arc<NoticeBoard>,
    pub metrics: Arc<dyn ShadowMetrics>,
    pub encryption: Option<Arc<dyn DataKeyProvider>>,
}

#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub policy: Policy,
    /// How often every machine is ticked.
    pub tick: Duration,
    /// How often the lag scan runs after the startup scan.
    pub scan_every: Duration,
    /// Rows per lag-scan statement.
    pub scan_page: u64,
    /// Upload jobs running at once.
    pub max_jobs: usize,
    /// Bytes the running jobs may stream at once.
    pub upload_bytes: u64,
    /// PG calls (artifact reads, manifest publishes, scans) at once.
    pub pg_concurrency: usize,
    /// Bytes one database may publish per UTC day; 0 is unlimited.
    pub daily_upload_byte_budget: u64,
    /// Consecutive infrastructure failures that open the breaker.
    pub breaker_failures: u32,
    pub breaker_cooldown: Duration,
    /// A cumulative WAL smaller than this is uploaded whole instead of as a
    /// delta (`plan_delta`).
    pub delta_min_wal_bytes: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            policy: Policy::default(),
            tick: Duration::from_secs(1),
            scan_every: Duration::from_secs(300),
            scan_page: 500,
            max_jobs: 4,
            upload_bytes: 64 * 1024 * 1024,
            pg_concurrency: 2,
            daily_upload_byte_budget: 0,
            breaker_failures: 5,
            breaker_cooldown: Duration::from_secs(60),
            delta_min_wal_bytes: DELTA_MIN_WAL_BYTES,
        }
    }
}

/// One database at drain time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbDrain {
    pub space: String,
    pub db_id: String,
    pub last_seq: Option<u64>,
    pub target_revision: Option<i64>,
    pub phase: &'static str,
}

impl DbDrain {
    /// The frontier covers the newest revision the uploader learned of.
    pub fn caught_up(&self) -> bool {
        match (self.last_seq, self.target_revision) {
            (_, None) => true,
            (Some(seq), Some(rev)) => i64::try_from(seq).is_ok_and(|seq| seq >= rev),
            (None, Some(_)) => false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrainReport {
    /// Sorted by `(space, db_id)`.
    pub databases: Vec<DbDrain>,
    /// Jobs still running at the deadline; they were aborted.
    pub abandoned_jobs: usize,
}

enum SchedulerCommand {
    Clean(DbKey, oneshot::Sender<bool>),
    Invalidate(DbKey, oneshot::Sender<()>),
}

/// Lightweight, cloneable handle for querying whether a database's shadow/store
/// upload machine is currently `Clean` or invalidating its cached frontier
/// after a mode transition, without extending `SchedulerHandle`'s shutdown
/// lifetime.
#[derive(Clone)]
pub struct SchedulerCleanProbe {
    query: mpsc::UnboundedSender<SchedulerCommand>,
}

impl SchedulerCleanProbe {
    pub async fn is_database_clean(&self, space: &str, db_id: &str) -> Result<bool, SqlStoreError> {
        let (tx, rx) = oneshot::channel();
        self.query
            .send(SchedulerCommand::Clean(
                (space.to_owned(), db_id.to_owned()),
                tx,
            ))
            .map_err(|_| SqlStoreError::Invalid("shadow scheduler is not running"))?;
        rx.await
            .map_err(|_| SqlStoreError::Invalid("shadow scheduler dropped clean query"))
    }

    pub async fn invalidate_database(&self, space: &str, db_id: &str) {
        let (tx, rx) = oneshot::channel();
        if self
            .query
            .send(SchedulerCommand::Invalidate(
                (space.to_owned(), db_id.to_owned()),
                tx,
            ))
            .is_ok()
        {
            let _ = rx.await;
        }
    }
}

/// The running scheduler. Dropping it without [`Self::drain`] aborts it.
pub struct SchedulerHandle {
    stop: Option<oneshot::Sender<Duration>>,
    query: mpsc::UnboundedSender<SchedulerCommand>,
    task: JoinHandle<DrainReport>,
}

impl SchedulerHandle {
    /// Return a cloneable clean-status probe that does not extend scheduler ownership.
    pub fn clean_probe(&self) -> SchedulerCleanProbe {
        SchedulerCleanProbe {
            query: self.query.clone(),
        }
    }

    /// Query whether `db` is currently tracked as `Clean` (`Work::None`, not in
    /// flight, not backing off, not blocked) with no pending notices.
    pub async fn is_database_clean(&self, space: &str, db_id: &str) -> Result<bool, SqlStoreError> {
        self.clean_probe().is_database_clean(space, db_id).await
    }

    /// Drop any cached upload state for `db` so the next upload or query
    /// reloads its current frontier from `sql_store_manifest`.
    pub async fn invalidate_database(&self, space: &str, db_id: &str) {
        self.clean_probe().invalidate_database(space, db_id).await;
    }

    /// Stop scheduling, give in-flight jobs up to `deadline`, and report.
    pub async fn drain(mut self, deadline: Duration) -> DrainReport {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(deadline);
        }
        (&mut self.task).await.unwrap_or_default()
    }
}

impl Drop for SchedulerHandle {
    fn drop(&mut self) {
        if self.stop.is_some() {
            self.task.abort();
        }
    }
}

/// Start the scheduler on the current runtime.
pub fn spawn(deps: ShadowDeps, config: SchedulerConfig) -> SchedulerHandle {
    spawn_with_mode_gate_opt(deps, config, None)
}

/// Start the scheduler with an explicit store-master gate so uploads use the
/// node's owned mode-row epoch and fence permanently if the manifest moves to
/// a higher epoch (`design §7`).
pub fn spawn_with_mode_gate(
    deps: ShadowDeps,
    config: SchedulerConfig,
    mode_gate: Arc<dyn StoreMasterGate>,
) -> SchedulerHandle {
    spawn_with_mode_gate_opt(deps, config, Some(mode_gate))
}

fn spawn_with_mode_gate_opt(
    deps: ShadowDeps,
    config: SchedulerConfig,
    mode_gate: Option<Arc<dyn StoreMasterGate>>,
) -> SchedulerHandle {
    let (stop, stopped) = oneshot::channel();
    let (query_tx, query_rx) = mpsc::unbounded_channel();
    let scheduler = Scheduler::new_with_mode_gate(deps, config, mode_gate);
    SchedulerHandle {
        stop: Some(stop),
        query: query_tx,
        task: tokio::spawn(scheduler.run(stopped, query_rx)),
    }
}

/// What a job needs, shared by every job.
struct JobDeps {
    manifest: Arc<dyn SqlManifest>,
    store: Arc<dyn SqlObjectStore>,
    source: Arc<dyn ShadowSource>,
    disk: Arc<DiskBudget>,
    metrics: Arc<dyn ShadowMetrics>,
    encryption: Option<Arc<dyn DataKeyProvider>>,
    mode_gate: Option<Arc<dyn StoreMasterGate>>,
    pg: Semaphore,
    bytes: Semaphore,
    /// `bytes`' capacity in KiB permits.
    bytes_kib: u32,
    /// See [`SchedulerConfig::delta_min_wal_bytes`].
    delta_min_wal_bytes: u64,
}

impl JobDeps {
    /// KiB permits for `bytes`, capped at the whole semaphore so one large
    /// upload waits for every other one instead of never starting.
    fn charge(&self, bytes: u64) -> u32 {
        u32::try_from(bytes.div_ceil(1024))
            .unwrap_or(u32::MAX)
            .clamp(1, self.bytes_kib)
    }
}

#[derive(Debug)]
struct Uploaded {
    outcome: PublishOutcome,
    bytes: u64,
    observed: Head,
}

#[derive(Debug)]
enum JobError {
    Policy(PolicyReason),
    /// Retried with backoff; `infra` failures feed the breaker. `observed`
    /// is a newer head the job saw (the source moved on).
    Transient {
        infra: bool,
        observed: Option<Head>,
    },
    /// The artifact is below the frontier (a PG restore).
    Regressed(Head),
}

struct JobDone {
    key: DbKey,
    work: Work,
    have: Option<Frontier>,
    result: Result<Uploaded, JobError>,
}

/// Consecutive infrastructure failures, and how long the breaker stays open.
#[derive(Debug, Default)]
struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
}

impl Breaker {
    fn is_open(&mut self, now: Instant) -> bool {
        match self.open_until {
            Some(until) if now < until => true,
            Some(_) => {
                self.open_until = None;
                false
            }
            None => false,
        }
    }
}

/// Bytes published per database in the current UTC day.
#[derive(Debug)]
struct Spend {
    day: time::Date,
    bytes: HashMap<DbKey, u64>,
}

struct Scheduler {
    deps: Arc<JobDeps>,
    control: DatabaseConnection,
    board: Arc<NoticeBoard>,
    config: SchedulerConfig,
    machines: HashMap<DbKey, DbMachine>,
    pending_invalidations: HashSet<DbKey>,
    deferred_targets: HashMap<DbKey, Head>,
    jobs: JoinSet<JobDone>,
    running: HashMap<tokio::task::Id, (DbKey, Work, Option<Frontier>)>,
    breaker: Breaker,
    spend: Spend,
    last_scan: Option<Instant>,
    /// Uploads are paused because the at-rest keyring is locked.
    keys_locked: bool,
}

impl Scheduler {
    fn new_with_mode_gate(
        deps: ShadowDeps,
        config: SchedulerConfig,
        mode_gate: Option<Arc<dyn StoreMasterGate>>,
    ) -> Self {
        let bytes_kib = u32::try_from(config.upload_bytes.div_ceil(1024))
            .unwrap_or(u32::MAX)
            .clamp(1, Semaphore::MAX_PERMITS as u32);
        Self {
            deps: Arc::new(JobDeps {
                manifest: deps.manifest,
                store: deps.store,
                source: deps.source,
                disk: deps.disk,
                metrics: deps.metrics,
                encryption: deps.encryption,
                mode_gate,
                pg: Semaphore::new(config.pg_concurrency.max(1)),
                bytes: Semaphore::new(bytes_kib as usize),
                bytes_kib,
                delta_min_wal_bytes: config.delta_min_wal_bytes,
            }),
            control: deps.control,
            board: deps.board,
            machines: HashMap::new(),
            pending_invalidations: HashSet::new(),
            deferred_targets: HashMap::new(),
            jobs: JoinSet::new(),
            running: HashMap::new(),
            breaker: Breaker::default(),
            spend: Spend {
                day: time::OffsetDateTime::now_utc().date(),
                bytes: HashMap::new(),
            },
            last_scan: None,
            keys_locked: false,
            config,
        }
    }

    /// Whether uploads must wait for the at-rest keyring. A node that booted
    /// locked (escrow recovery pending) keeps its provider; sealing would
    /// fail, so no upload starts until the keys unlock. Logged once per
    /// change and reported as `tinycloud_paused_keys_locked{feature=
    /// "sql_store_shadow"}`.
    fn uploads_wait_for_keys(&mut self) -> bool {
        let locked = self
            .deps
            .encryption
            .as_ref()
            .is_some_and(|provider| provider.object_name_key().is_err());
        if locked != self.keys_locked {
            self.keys_locked = locked;
            crate::telemetry::set_paused_keys_locked(
                crate::telemetry::KeysLockedPause::SqlStoreShadow,
                locked,
            );
            if locked {
                tracing::info!(
                    event = "sql_store_shadow_paused_keys_locked",
                    "sql_store shadow uploads paused: at-rest keys are locked"
                );
            } else {
                tracing::info!(
                    event = "sql_store_shadow_resumed_keys_unlocked",
                    "sql_store shadow uploads resumed: at-rest keys are unlocked"
                );
            }
        }
        locked
    }

    async fn run(
        mut self,
        mut stop: oneshot::Receiver<Duration>,
        mut queries: mpsc::UnboundedReceiver<SchedulerCommand>,
    ) -> DrainReport {
        let mut tick = tokio::time::interval(self.config.tick.max(Duration::from_millis(1)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let deadline = loop {
            tokio::select! {
                deadline = &mut stop => break deadline.unwrap_or_default(),
                Some(cmd) = queries.recv() => {
                    match cmd {
                        SchedulerCommand::Clean(key, reply) => {
                            self.absorb_deferred().await;
                            self.absorb_notices().await;
                            let in_flight = self.pending_invalidations.contains(&key);
                            let clean = if !in_flight && self.ensure(&key).await {
                                self.machines.get(&key).is_some_and(|machine| {
                                    matches!(machine.phase, Phase::Clean)
                                        && machine.work() == Work::None
                                        && !machine.in_flight()
                                })
                            } else {
                                false
                            };
                            let _ = reply.send(clean);
                        }
                        SchedulerCommand::Invalidate(key, reply) => {
                            self.deferred_targets.remove(&key);
                            if self.running.values().any(|(k, _, _)| k == &key) {
                                // Keep `machine` (`Phase::InFlight`) intact until
                                // the running job completes in `finish` so two jobs
                                // for the same DB never run concurrently.
                                self.pending_invalidations.insert(key);
                            } else {
                                self.machines.remove(&key);
                            }
                            let _ = reply.send(());
                        }
                    }
                }
                () = self.board.notified() => {
                    self.absorb_deferred().await;
                    self.absorb_notices().await;
                }
                Some(done) = self.jobs.join_next_with_id(), if !self.jobs.is_empty() => {
                    self.finish(done);
                    self.absorb_deferred().await;
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    if self
                        .last_scan
                        .is_none_or(|at| now.duration_since(at) >= self.config.scan_every)
                    {
                        self.scan().await;
                        self.last_scan = Some(Instant::now());
                    }
                    self.absorb_deferred().await;
                    self.absorb_notices().await;
                    self.tick(Instant::now());
                }
            }
        };
        self.drain(deadline).await
    }

    /// Feed one event to a machine and act on its commands.
    fn feed(&mut self, key: &DbKey, event: Event, now: Instant) {
        let Some(machine) = self.machines.get_mut(key) else {
            return;
        };
        let commands = step(machine, event, now, &self.config.policy);
        self.act(key, commands);
    }

    fn act(&mut self, key: &DbKey, commands: Vec<Command>) {
        for command in commands {
            match command {
                Command::Blocked(reason) => {
                    self.deps.metrics.blocked(reason.label());
                    if reason == BlockReason::Regressed {
                        self.deps.metrics.regressed();
                    }
                    tracing::warn!(
                        reason = reason.label(),
                        "sql_store shadow upload blocked for a database"
                    );
                }
                Command::Upload { work, have, .. } => self.start(key.clone(), work, have),
            }
        }
    }

    fn start(&mut self, key: DbKey, work: Work, have: Option<Frontier>) {
        let budget_left = match self.config.daily_upload_byte_budget {
            0 => None,
            budget => Some(budget.saturating_sub(self.spend.bytes.get(&key).copied().unwrap_or(0))),
        };
        let deps = self.deps.clone();
        let job_key = key.clone();
        let job_have = have.clone();
        let handle = self.jobs.spawn(async move {
            let started = Instant::now();
            let result = upload(&deps, &job_key, job_have.as_ref(), budget_left).await;
            deps.metrics
                .record_cycle_seconds("upload", started.elapsed().as_secs_f64());
            JobDone {
                key: job_key,
                work,
                have: job_have,
                result,
            }
        });
        self.running.insert(handle.id(), (key, work, have));
    }

    fn finish(&mut self, done: Result<(tokio::task::Id, JobDone), tokio::task::JoinError>) {
        let now = Instant::now();
        let done = match done {
            Ok((id, done)) => {
                self.running.remove(&id);
                done
            }
            Err(error) => {
                // A panicked or aborted job: retry it like a transient failure.
                let Some((key, work, have)) = self.running.remove(&error.id()) else {
                    return;
                };
                JobDone {
                    key,
                    work,
                    have,
                    result: Err(JobError::Transient {
                        infra: false,
                        observed: None,
                    }),
                }
            }
        };
        let kind = done.work.label();
        let key = done.key;
        if self.pending_invalidations.remove(&key) {
            if let Some(target) = self.machines.remove(&key).and_then(|m| m.target) {
                self.deferred_targets.insert(key, target);
            }
            return;
        }
        match done.result {
            Ok(uploaded) => {
                self.breaker.failures = 0;
                self.deps.source.note_upload_recovered();
                self.feed(&key, Event::Scanned(uploaded.observed), now);
                match uploaded.outcome {
                    PublishOutcome::Published(frontier) => {
                        self.deps.source.published(
                            &DbRef {
                                space: &key.0,
                                db_id: &key.1,
                            },
                            &frontier,
                        );
                        *self.spend.bytes.entry(key.clone()).or_default() += uploaded.bytes;
                        self.deps
                            .metrics
                            .upload(kind, UploadResult::Ok, uploaded.bytes);
                        self.deps.metrics.publish(PublishResult::Published);
                        self.feed(&key, Event::Published(frontier), now);
                    }
                    PublishOutcome::Lost(current) => {
                        if uploaded.bytes > 0 {
                            self.deps
                                .metrics
                                .upload(kind, UploadResult::CasLost, uploaded.bytes);
                            self.deps.metrics.publish(PublishResult::Lost);
                        }
                        self.feed(&key, Event::Lost(current), now);
                    }
                }
            }
            Err(JobError::Policy(reason)) => {
                self.deps.metrics.upload(kind, UploadResult::Blocked, 0);
                self.feed(&key, Event::Failed(Failure::Policy(reason)), now);
            }
            Err(JobError::Regressed(head)) => {
                self.deps.metrics.upload(kind, UploadResult::Blocked, 0);
                self.feed(&key, Event::Regressed(head), now);
                // The completion that applies the deferred block.
                self.feed(&key, Event::Lost(done.have), now);
            }
            Err(JobError::Transient { infra, observed }) => {
                let result = if infra {
                    UploadResult::StoreError
                } else {
                    UploadResult::SourceError
                };
                self.deps.metrics.upload(kind, result, 0);
                if infra {
                    self.deps.source.note_infra_outage();
                    self.breaker.failures = self.breaker.failures.saturating_add(1);
                    if self.breaker.failures >= self.config.breaker_failures.max(1) {
                        self.breaker.open_until = Some(now + self.config.breaker_cooldown);
                        self.breaker.failures = 0;
                    }
                }
                if let Some(head) = observed {
                    self.feed(&key, Event::Scanned(head), now);
                }
                self.feed(&key, Event::Failed(Failure::Transient), now);
            }
        }
    }

    /// A machine for `key`, created on its manifest row when new. `None`
    /// when the row cannot be read now (the lag scan retries later).
    async fn ensure(&mut self, key: &DbKey) -> bool {
        if self.machines.contains_key(key) {
            return true;
        }
        let current = {
            let _pg = self.deps.pg.acquire().await;
            self.deps
                .manifest
                .current(&DbRef {
                    space: &key.0,
                    db_id: &key.1,
                })
                .await
        };
        match current {
            Ok(have) => {
                self.machines.insert(key.clone(), DbMachine::new(have));
                true
            }
            Err(error) => {
                tracing::warn!(%error, "sql_store shadow could not read a manifest row");
                false
            }
        }
    }

    async fn absorb_deferred(&mut self) {
        for (key, head) in std::mem::take(&mut self.deferred_targets) {
            if self.ensure(&key).await {
                self.feed(&key, Event::Scanned(head), Instant::now());
            }
        }
    }

    async fn absorb_notices(&mut self) {
        // Urgent first: a notice marks its database urgent before it records
        // its head, so every urgent key taken here has its head in `take`
        // below or in an earlier round.
        let urgent = self.board.take_urgent();
        for (key, head) in self.board.take() {
            if self.ensure(&key).await {
                self.feed(&key, Event::Notified(head), Instant::now());
            }
        }
        for key in urgent {
            if let Some(machine) = self.machines.get_mut(&key) {
                machine.expedite(Instant::now(), &self.config.policy);
            }
        }
    }

    /// The lag scan over every allowlisted space.
    async fn scan(&mut self) {
        let started = Instant::now();
        let spaces: Vec<String> = self.board.allowlist().spaces().map(str::to_owned).collect();
        for space in spaces {
            let drift = {
                let _pg = self.deps.pg.acquire().await;
                scan_space(&self.control, &space, self.config.scan_page).await
            };
            let drift = match drift {
                Ok(drift) => drift,
                Err(error) => {
                    tracing::warn!(%error, "sql_store shadow lag scan failed");
                    continue;
                }
            };
            for row in drift {
                let db = DbRef {
                    space: &space,
                    db_id: &row.db_id,
                };
                if !self.deps.source.scan_applies(&db).await {
                    continue;
                }
                let key = (space.clone(), row.db_id.clone());
                let regressed = row.regressed();
                self.machines
                    .entry(key.clone())
                    .or_insert_with(|| DbMachine::new(row.have.clone()));
                let event = if regressed {
                    Event::Regressed(row.head)
                } else {
                    Event::Scanned(row.head)
                };
                self.feed(&key, event, Instant::now());
            }
        }
        for (key, head) in self.deps.source.local_heads().await {
            if self.board.allowlist().allows(&key.0) && self.ensure(&key).await {
                // A local file whose revision is below the published frontier
                // is a volume that went back (an older seq file or main file
                // put in place): the next writes would reuse numbers the
                // store already holds. Block the database, as for a Postgres
                // restore; never publish under a reused number.
                let behind = self
                    .machines
                    .get(&key)
                    .and_then(|m| m.last_seq())
                    .is_some_and(|last| head.revision < i64::try_from(last).unwrap_or(i64::MAX));
                let event = if behind {
                    Event::Regressed(head)
                } else {
                    Event::Scanned(head)
                };
                self.feed(&key, event, Instant::now());
            }
        }
        self.deps
            .metrics
            .record_cycle_seconds("scan", started.elapsed().as_secs_f64());
    }

    fn tick(&mut self, now: Instant) {
        self.roll_day(now);
        let open = self.breaker.is_open(now);
        self.deps.metrics.breaker_open(open);
        let keys_locked = self.uploads_wait_for_keys();
        let keys: Vec<DbKey> = self.machines.keys().cloned().collect();
        for key in keys {
            let permit = !open && !keys_locked && self.jobs.len() < self.config.max_jobs.max(1);
            self.feed(&key, Event::Tick { permit }, now);
        }
        let dirty = self
            .machines
            .values()
            .filter_map(|m| match m.phase {
                Phase::Dirty { since, .. } => Some(since),
                _ => None,
            })
            .collect::<Vec<_>>();
        self.deps.metrics.dirty_databases(dirty.len() as u64);
        self.deps.metrics.oldest_dirty_age_seconds(
            dirty
                .iter()
                .map(|since| now.saturating_duration_since(*since).as_secs_f64())
                .fold(0.0, f64::max),
        );
        let held = self.deps.bytes_kib as usize - self.deps.bytes.available_permits();
        self.deps.metrics.inflight_bytes(held as u64 * 1024);
    }

    /// A new UTC day resets the spend and releases budget blocks.
    fn roll_day(&mut self, now: Instant) {
        let today = time::OffsetDateTime::now_utc().date();
        if today == self.spend.day {
            return;
        }
        self.spend = Spend {
            day: today,
            bytes: HashMap::new(),
        };
        let blocked: Vec<DbKey> = self
            .machines
            .iter()
            .filter(|(_, m)| {
                m.phase
                    == Phase::Blocked {
                        reason: BlockReason::Policy(PolicyReason::DailyBudget),
                    }
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in blocked {
            self.feed(&key, Event::Released, now);
        }
    }

    async fn drain(mut self, deadline: Duration) -> DrainReport {
        let finished = tokio::time::timeout(deadline, async {
            while let Some(done) = self.jobs.join_next_with_id().await {
                self.finish(done);
            }
        })
        .await;
        let abandoned_jobs = if finished.is_err() {
            self.jobs.len()
        } else {
            0
        };
        self.jobs.abort_all();
        let mut databases: Vec<DbDrain> = self
            .machines
            .iter()
            .map(|((space, db_id), m)| DbDrain {
                space: space.clone(),
                db_id: db_id.clone(),
                last_seq: m.last_seq(),
                target_revision: m.target.as_ref().map(|t| t.revision),
                phase: m.phase.label(),
            })
            .collect();
        databases.sort_by(|a, b| (&a.space, &a.db_id).cmp(&(&b.space, &b.db_id)));
        for db in databases.iter().filter(|db| !db.caught_up()) {
            tracing::warn!(
                last_seq = db.last_seq,
                target_revision = db.target_revision,
                phase = db.phase,
                "sql_store shadow drained behind PG"
            );
        }
        DrainReport {
            databases,
            abandoned_jobs,
        }
    }
}

/// How many times a WAL read restarts on a row that only gained revisions.
const WAL_READ_RETRIES: usize = 3;

fn source_failure(error: SourceError) -> JobError {
    match error {
        SourceError::Gone => JobError::Policy(PolicyReason::SourceGone),
        SourceError::TooLarge => JobError::Policy(PolicyReason::TooLarge),
        SourceError::Unreadable(_) => JobError::Policy(PolicyReason::Refused),
        SourceError::MovedOn => JobError::Transient {
            infra: false,
            observed: None,
        },
        SourceError::Transient(_) => JobError::Transient {
            infra: true,
            observed: None,
        },
    }
}

fn store_failure(error: SqlStoreError) -> JobError {
    match error {
        SqlStoreError::Key(_)
        | SqlStoreError::Conflict
        | SqlStoreError::BodyMismatch
        | SqlStoreError::Oversize
        | SqlStoreError::EncryptionIntegrity(_)
        | SqlStoreError::EncryptionKeyPurged(_)
        | SqlStoreError::Invalid(_) => JobError::Policy(PolicyReason::Refused),
        SqlStoreError::ObjectNotUploaded => JobError::Transient {
            infra: false,
            observed: None,
        },
        SqlStoreError::Backend(_)
        | SqlStoreError::File(_)
        | SqlStoreError::Manifest(_)
        | SqlStoreError::EncryptionUnavailable(_) => JobError::Transient {
            infra: true,
            observed: None,
        },
    }
}

fn scratch_failure(_: std::io::Error) -> JobError {
    JobError::Transient {
        infra: true,
        observed: None,
    }
}

/// A scratch file and the async handle the source writes through.
async fn scratch(
    reservation: &Reservation,
) -> Result<(tempfile::TempPath, tokio::fs::File), JobError> {
    let named = reservation.scratch().map_err(scratch_failure)?;
    let file = named.as_file().try_clone().map_err(scratch_failure)?;
    Ok((named.into_temp_path(), tokio::fs::File::from_std(file)))
}

/// Bytes a plan streams for `head`.
fn plan_bytes(plan: &PublishPlan, head: &ArtifactHead) -> u64 {
    match plan {
        PublishPlan::Chain {
            segment_to: Some(_),
            ..
        } => head.total_bytes(),
        PublishPlan::Chain { .. } => head.checkpoint_bytes,
        PublishPlan::Segment { .. } => head.delta_bytes,
    }
}

fn plan_upload_bytes(encrypted: bool, plan: &PublishPlan, head: &ArtifactHead) -> u64 {
    if !encrypted {
        return plan_bytes(plan, head);
    }
    let ceil = |n: u64| ciphertext_len(n).unwrap_or(u64::MAX);
    match plan {
        PublishPlan::Chain {
            segment_to: Some(_),
            ..
        } => ceil(head.checkpoint_bytes).saturating_add(ceil(head.delta_bytes)),
        PublishPlan::Chain { .. } => ceil(head.checkpoint_bytes),
        PublishPlan::Segment { .. } => ceil(head.delta_bytes),
    }
}

fn plan_scratch_bytes(encrypted: bool, plan: &PublishPlan, head: &ArtifactHead) -> u64 {
    if !encrypted {
        return plan_bytes(plan, head);
    }
    let ceil = |n: u64| ciphertext_len(n).unwrap_or(u64::MAX);
    match plan {
        PublishPlan::Chain {
            segment_to: Some(_),
            ..
        } => {
            let ckpt_p = head.checkpoint_bytes;
            let ckpt_c = ceil(ckpt_p);
            let wal_p = head.delta_bytes;
            let wal_c = ceil(wal_p);
            ckpt_p
                .saturating_add(ckpt_c)
                .max(ckpt_c.saturating_add(wal_p).saturating_add(wal_c))
        }
        PublishPlan::Chain { .. } => head
            .checkpoint_bytes
            .saturating_add(ceil(head.checkpoint_bytes)),
        PublishPlan::Segment { .. } => head.delta_bytes.saturating_add(ceil(head.delta_bytes)),
    }
}

#[allow(clippy::too_many_arguments)]
async fn prepare_object_upload(
    deps: &JobDeps,
    reservation: &Reservation,
    db: &DbRef<'_>,
    lineage: &Lineage,
    target: SealTarget,
    format: &str,
    plain_path: tempfile::TempPath,
    plain_bytes: u64,
    plain_sha256: [u8; 32],
) -> Result<(ObjectRecord, tempfile::TempPath), JobError> {
    let make_key = |sha: &[u8; 32]| -> Result<ObjectKey, JobError> {
        target
            .build_key(db, lineage, sha)
            .map_err(|e| store_failure(e.into()))
    };
    if let Some(provider) = &deps.encryption {
        let (cipher_path, cipher_file) = scratch(reservation).await?;
        drop(cipher_file);
        let sealed = seal_file_for_store(
            &**provider,
            db,
            lineage,
            target,
            format,
            &plain_path,
            plain_bytes,
            plain_sha256,
            &cipher_path,
        )
        .await
        .map_err(store_failure)?;
        drop(plain_path);
        let key: ObjectKey = make_key(&sealed.cipher_sha256)?;
        Ok((
            ObjectRecord::encrypted(
                key,
                format,
                sealed.cipher_bytes,
                sealed.plaintext_sha256,
                sealed.plaintext_bytes,
                now_timestamp(),
            ),
            cipher_path,
        ))
    } else {
        let key: ObjectKey = make_key(&plain_sha256)?;
        Ok((
            ObjectRecord::plaintext(key, format, plain_bytes, now_timestamp()),
            plain_path,
        ))
    }
}

/// Is `head` below the frontier (contract 11.7)?
fn below(have: Option<&Frontier>, head: &ArtifactHead) -> bool {
    have.is_some_and(|f| {
        let last = i64::try_from(f.last_seq).unwrap_or(i64::MAX);
        head.revision < last || (head.revision == last && head.cid != f.base_checkpoint_cid)
    })
}

/// The WAL bytes since the frontier, as a delta: when the artifact's marks
/// allow one ([`plan_delta`]) and the stored WAL still matches them. `None`
/// publishes the cumulative WAL instead, which is right whenever the marks
/// are missing, stale or disagree with the stored bytes, and heals a gap.
async fn wal_delta(
    deps: &JobDeps,
    db: &DbRef<'_>,
    have: &Frontier,
    head: &ArtifactHead,
    reservation: &Reservation,
) -> Result<Option<(tempfile::TempPath, Copied, DeltaPlan)>, JobError> {
    let Ok(last) = i64::try_from(have.last_seq) else {
        return Ok(None);
    };
    let marks = {
        let _pg = deps.pg.acquire().await;
        deps.source.wal_marks(db, &[last, head.revision]).await
    }
    .map_err(source_failure)?;
    let Some(delta) = plan_delta(have, head, &marks, deps.delta_min_wal_bytes) else {
        return Ok(None);
    };
    let (path, mut file) = scratch(reservation).await?;
    let read = {
        let _pg = deps.pg.acquire().await;
        deps.source
            .wal_delta_to(db, &head.head(), &delta, &mut file)
            .await
    };
    match read {
        Ok(Some(copied)) => Ok(Some((path, copied, delta))),
        Ok(None) | Err(SourceError::MovedOn) => Ok(None),
        Err(error) => Err(source_failure(error)),
    }
}

/// One upload job.
async fn upload(
    deps: &JobDeps,
    key: &DbKey,
    have: Option<&Frontier>,
    budget_left: Option<u64>,
) -> Result<Uploaded, JobError> {
    let db = DbRef {
        space: &key.0,
        db_id: &key.1,
    };
    let store_master = if let Some(gate) = &deps.mode_gate {
        match gate.mode_access(&db).await {
            Ok(ModeAccess::Fenced) => return Err(JobError::Policy(PolicyReason::Refused)),
            Ok(ModeAccess::CopyingBack) => {
                return Err(JobError::Transient {
                    infra: false,
                    observed: None,
                })
            }
            Ok(ModeAccess::StoreMaster {
                epoch,
                lease_valid_for_write,
                ..
            }) => {
                if !lease_valid_for_write {
                    return Err(JobError::Transient {
                        infra: false,
                        observed: None,
                    });
                }
                let Some(owner) = gate.owner_node().map(str::to_owned) else {
                    return Err(JobError::Policy(PolicyReason::Refused));
                };
                if let Some(frontier) = have {
                    if frontier.epoch > epoch {
                        gate.fence_epoch(&db, frontier.epoch);
                        return Err(JobError::Policy(PolicyReason::Refused));
                    }
                }
                Some((epoch, owner))
            }
            Ok(ModeAccess::PgMaster | ModeAccess::CuttingOver) => None,
            Err(_) => {
                return Err(JobError::Transient {
                    infra: false,
                    observed: None,
                })
            }
        }
    } else {
        None
    };
    let refreshed_have: Option<Frontier>;
    let have = if store_master
        .as_ref()
        .is_some_and(|(epoch, _)| have.is_some_and(|f| f.epoch < *epoch))
    {
        // This node (or a cutover) advanced the database to a newer owned
        // store-master epoch since the scheduler cached `have`. Reload the
        // anchored manifest frontier instead of racing CAS with a stale epoch.
        let _pg = deps.pg.acquire().await;
        match deps.manifest.current(&db).await {
            Ok(current) => {
                refreshed_have = current;
                if let (Some((epoch, _)), Some(frontier), Some(gate)) =
                    (&store_master, &refreshed_have, &deps.mode_gate)
                {
                    if frontier.epoch > *epoch {
                        gate.fence_epoch(&db, frontier.epoch);
                        return Err(JobError::Policy(PolicyReason::Refused));
                    }
                }
                refreshed_have.as_ref()
            }
            Err(_) => {
                return Err(JobError::Transient {
                    infra: false,
                    observed: None,
                })
            }
        }
    } else {
        have
    };
    let mut head = {
        let _pg = deps.pg.acquire().await;
        deps.source.head(&db).await
    }
    .map_err(source_failure)?
    .ok_or(JobError::Policy(PolicyReason::SourceGone))?;
    if below(have, &head) {
        return Err(JobError::Regressed(head.head()));
    }
    let Some(plan) = plan_publish(have, &head) else {
        // The frontier already covers PG: reload it.
        return Ok(Uploaded {
            outcome: PublishOutcome::Lost(have.cloned()),
            bytes: 0,
            observed: head.head(),
        });
    };
    let upload_bytes = plan_upload_bytes(deps.encryption.is_some(), &plan, &head);
    let reserve = plan_scratch_bytes(deps.encryption.is_some(), &plan, &head);
    if budget_left.is_some_and(|left| upload_bytes > left) {
        return Err(JobError::Policy(PolicyReason::DailyBudget));
    }
    if reserve > deps.disk.capacity() {
        return Err(JobError::Policy(PolicyReason::TooLarge));
    }
    let reservation = deps.disk.try_reserve(reserve).ok_or(JobError::Transient {
        infra: false,
        observed: None,
    })?;
    let _streaming = deps
        .bytes
        .acquire_many(deps.charge(upload_bytes))
        .await
        .expect("the upload byte semaphore is never closed");

    // (record, scratch path) per object, in publish order.
    let mut objects: Vec<(ObjectRecord, tempfile::TempPath)> = Vec::new();
    let (lineage, base_seq, segment) = match plan {
        PublishPlan::Chain {
            lineage,
            snapshot_at,
            segment_to,
        } => {
            let lineage = match (lineage, have) {
                (LineagePick::Same, Some(f)) => f.lineage.clone(),
                _ => Lineage::random(),
            };
            let (path, mut file) = scratch(&reservation).await?;
            let copied = {
                let _pg = deps.pg.acquire().await;
                deps.source.checkpoint_to(&db, &head.cid, &mut file).await
            }
            .map_err(source_failure)?;
            drop(file);
            objects.push(
                prepare_object_upload(
                    deps,
                    &reservation,
                    &db,
                    &lineage,
                    SealTarget::Snapshot {
                        at_seq: snapshot_at,
                    },
                    "sqlite-v1",
                    path,
                    copied.bytes,
                    copied.sha256,
                )
                .await?,
            );
            (lineage, snapshot_at, segment_to.is_some())
        }
        PublishPlan::Segment { base_seq, .. } => {
            let Some(f) = have else {
                return Err(JobError::Policy(PolicyReason::Refused));
            };
            (f.lineage.clone(), base_seq, true)
        }
    };
    if segment {
        // A segment on the frontier's own chain may carry only the WAL bytes
        // since the frontier; every other publish carries the cumulative WAL.
        let delta = match (plan, have) {
            (PublishPlan::Segment { .. }, Some(f)) => {
                wal_delta(deps, &db, f, &head, &reservation).await?
            }
            _ => None,
        };
        let (path, copied, from_seq, to_seq) = match delta {
            Some((path, copied, delta)) => (path, copied, delta.from_seq, delta.to_seq),
            None => {
                let mut retries = 0;
                let (path, copied) = loop {
                    let (path, mut file) = scratch(&reservation).await?;
                    let read = {
                        let _pg = deps.pg.acquire().await;
                        deps.source.wal_to(&db, &head.head(), &mut file).await
                    };
                    match read {
                        Ok(copied) => break (path, copied),
                        Err(SourceError::MovedOn) if retries < WAL_READ_RETRIES => {
                            retries += 1;
                            // Only a WAL that grew on the same checkpoint is
                            // retried here; anything else goes back to the
                            // machine.
                            let now = {
                                let _pg = deps.pg.acquire().await;
                                deps.source.head(&db).await
                            }
                            .map_err(source_failure)?
                            .ok_or(JobError::Policy(PolicyReason::SourceGone))?;
                            let fits = objects
                                .first()
                                .map_or(0, |(record, _)| record.bytes)
                                .saturating_add(now.delta_bytes)
                                .saturating_add(if deps.encryption.is_some() {
                                    ciphertext_len(now.delta_bytes).unwrap_or(u64::MAX)
                                } else {
                                    0
                                })
                                <= reservation.bytes();
                            if now.cid != head.cid || !now.has_delta || !fits {
                                return Err(JobError::Transient {
                                    infra: false,
                                    observed: Some(now.head()),
                                });
                            }
                            head = now;
                        }
                        Err(error) => return Err(source_failure(error)),
                    }
                };
                let to_seq = u64::try_from(head.revision)
                    .map_err(|_| JobError::Policy(PolicyReason::Refused))?;
                (path, copied, base_seq + 1, to_seq)
            }
        };
        let format = segment_format(base_seq, from_seq);
        objects.push(
            prepare_object_upload(
                deps,
                &reservation,
                &db,
                &lineage,
                SealTarget::Segment {
                    base_seq,
                    from_seq,
                    to_seq,
                },
                format,
                path,
                copied.bytes,
                copied.sha256,
            )
            .await?,
        );
    }

    let mut streamed = 0u64;
    for (record, path) in &objects {
        deps.store
            .put_file(&record.key, path, record.bytes)
            .await
            .map_err(store_failure)?;
        streamed += record.bytes;
    }
    let publish_result = {
        let _pg = deps.pg.acquire().await;
        let chain = PublishChain {
            objects: objects.into_iter().map(|(record, _)| record).collect(),
            base_checkpoint_cid: head.cid.clone(),
            publish_id: PublishId::random(),
            now: now_timestamp(),
        };
        match &store_master {
            Some((epoch, owner)) => {
                deps.manifest
                    .publish_chain_at_epoch(&db, have, chain, *epoch, owner)
                    .await
            }
            None => deps.manifest.publish_chain(&db, have, chain).await,
        }
    };
    let outcome = match publish_result {
        Ok(outcome) => outcome,
        Err(SqlStoreError::Invalid(_)) if store_master.is_some() => {
            if let (Some(gate), Some((epoch, _))) = (&deps.mode_gate, &store_master) {
                gate.fence_epoch(&db, *epoch);
            }
            return Err(JobError::Policy(PolicyReason::Refused));
        }
        Err(err) => return Err(store_failure(err)),
    };
    if let (Some(gate), Some((epoch, _)), PublishOutcome::Lost(ref winner)) =
        (&deps.mode_gate, &store_master, &outcome)
    {
        gate.invalidate(&db);
        let access = gate.mode_access(&db).await;
        let same_owner_same_epoch = matches!(
            access,
            Ok(ModeAccess::StoreMaster {
                epoch: current_epoch,
                ..
            }) if current_epoch == *epoch
        ) && winner.as_ref().is_none_or(|w| w.epoch <= *epoch);
        if same_owner_same_epoch {
            return Ok(Uploaded {
                outcome: PublishOutcome::Lost(winner.clone()),
                bytes: 0,
                observed: head.head(),
            });
        }
        let should_fence = !matches!(access, Ok(ModeAccess::PgMaster | ModeAccess::CopyingBack));
        if should_fence {
            let observed_epoch = winner.as_ref().map(|w| w.epoch).unwrap_or(0).max(*epoch);
            gate.fence_epoch(&db, observed_epoch);
        }
        return Err(JobError::Policy(PolicyReason::Refused));
    }
    Ok(Uploaded {
        outcome,
        bytes: streamed,
        observed: head.head(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database_artifacts::{
        ArtifactExpectation, DatabaseArtifactRepository, SeaOrmDatabaseArtifactRepository,
    };
    use crate::sql::store::manifest::DbSqlManifest;
    use crate::sql::store::memory::MemorySqlObjectStore;
    use crate::sql::store::object::sha256;
    use crate::sql::store::policy::SpaceAllowlist;
    use crate::sql::store::shadow::metrics::NoopMetrics;
    use crate::sql::store::shadow::source::tests::{repository, saved, SPACE};
    use crate::sql::store::shadow::source::{Copied, PgArtifactSource};
    use crate::sql::store::shadow::{Notice, ShadowSink};
    use crate::sql::store::ObjectKind;

    struct Rig {
        repo: Arc<SeaOrmDatabaseArtifactRepository>,
        manifest: Arc<DbSqlManifest>,
        store: Arc<MemorySqlObjectStore>,
        board: Arc<NoticeBoard>,
        _scratch: tempfile::TempDir,
    }

    fn fast() -> SchedulerConfig {
        SchedulerConfig {
            policy: Policy {
                interval: Duration::ZERO,
                backoff_base: Duration::from_millis(10),
                backoff_max: Duration::from_millis(50),
            },
            tick: Duration::from_millis(5),
            scan_every: Duration::from_secs(3600),
            scan_page: 2,
            ..SchedulerConfig::default()
        }
    }

    async fn rig(source: Option<Arc<dyn ShadowSource>>) -> (Rig, SchedulerHandle) {
        let (conn, repo) = repository().await;
        let manifest = Arc::new(DbSqlManifest::new(conn.clone()));
        let store = Arc::new(MemorySqlObjectStore::default());
        let board = Arc::new(NoticeBoard::new(
            SpaceAllowlist::new([SPACE.to_string()]),
            Arc::new(NoopMetrics),
        ));
        let scratch = tempfile::tempdir().unwrap();
        // Artifacts saved before the scheduler starts are found by the
        // startup scan, so callers save first and start second.
        let rig = Rig {
            repo: repo.clone(),
            manifest: manifest.clone(),
            store: store.clone(),
            board: board.clone(),
            _scratch: scratch,
        };
        let handle = spawn(
            ShadowDeps {
                control: conn,
                manifest,
                store,
                source: source.unwrap_or_else(|| Arc::new(PgArtifactSource::new(repo))),
                disk: DiskBudget::new(rig._scratch.path(), 1 << 20),
                board,
                metrics: Arc::new(NoopMetrics),
                encryption: None,
            },
            fast(),
        );
        (rig, handle)
    }

    const MAIN: DbRef<'static> = DbRef {
        space: SPACE,
        db_id: "main",
    };

    async fn wait_for_seq(manifest: &DbSqlManifest, seq: u64) -> Frontier {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(f) = manifest.current(&MAIN).await.unwrap() {
                    if f.last_seq >= seq {
                        return f;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the frontier reaches the revision")
    }

    fn segment_of(rig: &Rig, f: &Frontier, records: &[ObjectRecord]) -> Vec<u8> {
        let segment = records
            .iter()
            .find(|r| r.key.kind() == ObjectKind::Segment && r.key.to_seq() == f.last_seq)
            .expect("the frontier's segment is recorded");
        assert_eq!(segment.key.base_seq(), f.base_seq);
        assert_eq!(segment.key.from_seq(), f.base_seq + 1);
        rig.store.bytes(segment.key.as_str()).unwrap()
    }

    async fn save_delta(rig: &Rig, wal: &'static [u8], revision: i64, cid: &str) -> i64 {
        rig.repo
            .save_delta(
                "sql",
                SPACE,
                "main",
                bytes::Bytes::from_static(wal),
                ArtifactExpectation::Derived {
                    revision,
                    checkpoint_content_hash: cid.into(),
                },
            )
            .await
            .unwrap()
            .revision
    }

    fn notify(rig: &Rig, revision: i64, cid: &str) {
        rig.board.notify(Notice {
            space: SPACE.into(),
            db_id: "main".into(),
            revision,
            cid: cid.into(),
        });
    }

    #[tokio::test]
    async fn bootstrap_then_segments_then_a_new_checkpoint_converge_to_the_pg_head() {
        let (conn, repo) = repository().await;
        let meta = saved(&repo, "main", b"checkpoint-1", &[b"wal-a", b"wal-ab"]).await;
        assert_eq!(meta.revision, 3);
        // Re-rig on the same database: the startup scan bootstraps it.
        let manifest = Arc::new(DbSqlManifest::new(conn.clone()));
        let store = Arc::new(MemorySqlObjectStore::default());
        let board = Arc::new(NoticeBoard::new(
            SpaceAllowlist::new([SPACE.to_string()]),
            Arc::new(NoopMetrics),
        ));
        let scratch = tempfile::tempdir().unwrap();
        let handle = spawn(
            ShadowDeps {
                control: conn,
                manifest: manifest.clone(),
                store: store.clone(),
                source: Arc::new(PgArtifactSource::new(repo.clone())),
                disk: DiskBudget::new(scratch.path(), 1 << 20),
                board: board.clone(),
                metrics: Arc::new(NoopMetrics),
                encryption: None,
            },
            fast(),
        );
        let rig = Rig {
            repo,
            manifest,
            store,
            board,
            _scratch: scratch,
        };

        // Bootstrap with a delta: exact checkpoint bytes at at_seq 0, then
        // the cumulative WAL as the segment 1..=3.
        let f = wait_for_seq(&rig.manifest, 3).await;
        assert_eq!((f.base_seq, f.last_seq), (0, 3));
        assert_eq!(f.base_checkpoint_cid, meta.checkpoint_content_hash);
        assert_eq!(
            rig.store.bytes(&f.base_snapshot_key).unwrap(),
            b"checkpoint-1"
        );
        let records = rig.manifest.list_objects(&MAIN, None).await.unwrap();
        assert_eq!(segment_of(&rig, &f, &records), b"wal-ab");

        // A WAL save on the same checkpoint: a segment on the same base.
        let cid = meta.checkpoint_content_hash.clone();
        let revision = save_delta(&rig, b"wal-abc", 3, &cid).await;
        notify(&rig, revision, &cid);
        let f2 = wait_for_seq(&rig.manifest, 4).await;
        assert_eq!((f2.lineage.clone(), f2.base_seq), (f.lineage.clone(), 0));
        let records = rig.manifest.list_objects(&MAIN, None).await.unwrap();
        assert_eq!(segment_of(&rig, &f2, &records), b"wal-abc");

        // A new checkpoint without a WAL: a snapshot at its revision.
        let saved = rig
            .repo
            .save(
                "sql",
                SPACE,
                "main",
                bytes::Bytes::from_static(b"checkpoint-2"),
                ArtifactExpectation::Derived {
                    revision: 4,
                    checkpoint_content_hash: cid,
                },
            )
            .await
            .unwrap();
        notify(&rig, saved.revision, &saved.checkpoint_content_hash);
        let f3 = wait_for_seq(&rig.manifest, 5).await;
        assert_eq!((f3.base_seq, f3.last_seq), (5, 5));
        assert_eq!(f3.lineage, f.lineage, "same lineage");
        assert_eq!(
            rig.store.bytes(&f3.base_snapshot_key).unwrap(),
            b"checkpoint-2"
        );

        let report = handle.drain(Duration::from_secs(5)).await;
        assert_eq!(report.abandoned_jobs, 0);
        assert_eq!(
            report.databases,
            vec![DbDrain {
                space: SPACE.into(),
                db_id: "main".into(),
                last_seq: Some(5),
                target_revision: Some(5),
                phase: "clean",
            }]
        );
        assert!(report.databases[0].caught_up());
    }

    #[tokio::test]
    async fn a_checkpoint_without_a_delta_bootstraps_at_its_revision() {
        let (rig, handle) = rig(None).await;
        // Saved after the startup scan: only the notice brings it in.
        let saved = rig
            .repo
            .save(
                "sql",
                SPACE,
                "main",
                bytes::Bytes::from_static(b"only"),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        notify(&rig, saved.revision, &saved.checkpoint_content_hash);
        let f = wait_for_seq(&rig.manifest, 1).await;
        assert_eq!((f.base_seq, f.last_seq), (1, 1));
        assert_eq!(rig.store.bytes(&f.base_snapshot_key).unwrap(), b"only");
        assert_eq!(
            f.base_snapshot_key,
            ObjectKey::snapshot(&MAIN, &f.lineage, 1, &sha256(b"only"))
                .unwrap()
                .as_str()
        );
        let report = handle.drain(Duration::from_secs(5)).await;
        assert!(report.databases.iter().all(DbDrain::caught_up));
    }

    /// A source whose checkpoint reads never finish.
    struct Stalled(PgArtifactSource);

    #[async_trait::async_trait]
    impl ShadowSource for Stalled {
        async fn head(&self, db: &DbRef<'_>) -> Result<Option<ArtifactHead>, SourceError> {
            self.0.head(db).await
        }
        async fn checkpoint_to(
            &self,
            _: &DbRef<'_>,
            _: &str,
            _: &mut tokio::fs::File,
        ) -> Result<Copied, SourceError> {
            std::future::pending().await
        }
        async fn wal_to(
            &self,
            db: &DbRef<'_>,
            head: &Head,
            file: &mut tokio::fs::File,
        ) -> Result<Copied, SourceError> {
            self.0.wal_to(db, head, file).await
        }
        async fn wal_marks(
            &self,
            db: &DbRef<'_>,
            revisions: &[i64],
        ) -> Result<Vec<crate::database_artifacts::WalMark>, SourceError> {
            self.0.wal_marks(db, revisions).await
        }
        async fn wal_delta_to(
            &self,
            db: &DbRef<'_>,
            head: &Head,
            delta: &DeltaPlan,
            file: &mut tokio::fs::File,
        ) -> Result<Option<Copied>, SourceError> {
            self.0.wal_delta_to(db, head, delta, file).await
        }
    }

    #[tokio::test]
    async fn drain_stops_at_its_deadline_and_reports_who_is_behind() {
        let (conn, repo) = repository().await;
        let meta = saved(&repo, "main", b"ck", &[]).await;
        let handle = spawn(
            ShadowDeps {
                control: conn.clone(),
                manifest: Arc::new(DbSqlManifest::new(conn)),
                store: Arc::new(MemorySqlObjectStore::default()),
                source: Arc::new(Stalled(PgArtifactSource::new(repo))),
                disk: DiskBudget::new(std::env::temp_dir(), 1 << 20),
                board: Arc::new(NoticeBoard::new(
                    SpaceAllowlist::new([SPACE.to_string()]),
                    Arc::new(NoopMetrics),
                )),
                metrics: Arc::new(NoopMetrics),
                encryption: None,
            },
            fast(),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        let report = handle.drain(Duration::from_millis(50)).await;
        assert_eq!(report.abandoned_jobs, 1);
        assert_eq!(
            report.databases,
            vec![DbDrain {
                space: SPACE.into(),
                db_id: "main".into(),
                last_seq: None,
                target_revision: Some(meta.revision),
                phase: "in_flight",
            }]
        );
        assert!(!report.databases[0].caught_up());
    }

    #[tokio::test]
    async fn store_master_stale_node_lost_cas_fences_without_retry_or_lineage_switch() {
        use crate::sql::store::local::{LeasedModeGate, StoreMasterGate};
        use crate::sql::store::mode::{
            mark_owner_lost, reclaim_owner_lost, transition_row, Expected, ReclaimSource, StoreMode,
        };
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

        let (conn, repo) = repository().await;
        let e = transition_row(&conn, &MAIN, None, StoreMode::Shadow, None)
            .await
            .unwrap();
        let e = transition_row(
            &conn,
            &MAIN,
            Some(Expected {
                mode: StoreMode::Shadow,
                epoch: e,
            }),
            StoreMode::CuttingOver,
            None,
        )
        .await
        .unwrap();
        let epoch1 = transition_row(
            &conn,
            &MAIN,
            Some(Expected {
                mode: StoreMode::CuttingOver,
                epoch: e,
            }),
            StoreMode::StoreMaster,
            Some("node-a"),
        )
        .await
        .unwrap();

        let gate_a = Arc::new(LeasedModeGate::new(conn.clone(), "node-a"));
        gate_a.renew_lease(&MAIN, epoch1).await.unwrap();

        let manifest = Arc::new(DbSqlManifest::new(conn.clone()));
        let store = Arc::new(MemorySqlObjectStore::default());
        let board = Arc::new(NoticeBoard::new(
            SpaceAllowlist::new([SPACE.to_string()]),
            Arc::new(NoopMetrics),
        ));
        let scratch = tempfile::tempdir().unwrap();

        let s1 = repo
            .save(
                "sql",
                SPACE,
                "main",
                bytes::Bytes::from_static(b"v1"),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let handle = spawn_with_mode_gate(
            ShadowDeps {
                control: conn.clone(),
                manifest: manifest.clone(),
                store: store.clone(),
                source: Arc::new(PgArtifactSource::new(repo.clone())),
                disk: DiskBudget::new(scratch.path(), 1 << 20),
                board: board.clone(),
                metrics: Arc::new(NoopMetrics),
                encryption: None,
            },
            fast(),
            gate_a.clone(),
        );
        let f1 = wait_for_seq(&manifest, s1.revision as u64).await;
        assert_eq!(f1.epoch, epoch1);

        // Now move ownership to node-b BEFORE node-b has published anything;
        // gate_a still caches its monotonic lease until control is checked!
        let ep_lost = mark_owner_lost(&conn, &MAIN, epoch1, Duration::ZERO, Some("stopped"))
            .await
            .unwrap();
        reclaim_owner_lost(
            &conn,
            &MAIN,
            ep_lost,
            "node-b",
            ReclaimSource::StoreFrontier,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        // Trigger node-a's uploader via a new revision: node-a's cached lease
        // lets upload attempt `publish_chain_at_epoch`, which loses against
        // `sql_store_mode` even while manifest still sits at epoch 1!
        let s2 = repo
            .save(
                "sql",
                SPACE,
                "main",
                bytes::Bytes::from_static(b"v2-by-stale-node-a"),
                ArtifactExpectation::Derived {
                    revision: s1.revision,
                    checkpoint_content_hash: s1.checkpoint_content_hash,
                },
            )
            .await
            .unwrap();
        notify(
            &Rig {
                repo: repo.clone(),
                manifest: manifest.clone(),
                store: store.clone(),
                board: board.clone(),
                _scratch: tempfile::tempdir().unwrap(),
            },
            s2.revision,
            &s2.checkpoint_content_hash,
        );

        // Wait until gate_a fences locally.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if gate_a.is_fenced(&(SPACE.to_string(), "main".to_string())) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("stale CAS loss fences node-a");

        assert_eq!(gate_a.mode_access(&MAIN).await.unwrap(), ModeAccess::Fenced);
        // Manifest must NOT have switched lineage or published v2.
        let after = manifest.current(&MAIN).await.unwrap().unwrap();
        assert_eq!(after.lineage, f1.lineage);
        assert_eq!(after.last_seq, f1.last_seq);

        // Even another notice cannot cause a retry or LineageSwitch once fenced.
        let s3 = repo
            .save(
                "sql",
                SPACE,
                "main",
                bytes::Bytes::from_static(b"v3-never-published"),
                ArtifactExpectation::Derived {
                    revision: s2.revision,
                    checkpoint_content_hash: s2.checkpoint_content_hash,
                },
            )
            .await
            .unwrap();
        board.notify_local(crate::sql::store::shadow::LocalNotice {
            space: SPACE.to_string(),
            db_id: "main".to_string(),
            seq: s3.revision,
            cid: s3.checkpoint_content_hash.clone(),
            ahead_bytes: 16,
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        let rows = crate::models::sql_store_manifest::Entity::find()
            .filter(crate::models::sql_store_manifest::Column::Space.eq(SPACE))
            .all(&conn)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].last_seq, f1.last_seq as i64);
        assert_eq!(rows[0].lineage, f1.lineage.to_string());

        let _ = handle.drain(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn store_master_copying_back_and_expired_lease_pause_uploads_without_fencing() {
        use crate::sql::store::local::{LeasedModeGate, StoreMasterGate};
        use crate::sql::store::mode::{transition_row, Expected, StoreMode};

        let (conn, repo) = repository().await;
        let e = transition_row(&conn, &MAIN, None, StoreMode::Shadow, None)
            .await
            .unwrap();
        let e = transition_row(
            &conn,
            &MAIN,
            Some(Expected {
                mode: StoreMode::Shadow,
                epoch: e,
            }),
            StoreMode::CuttingOver,
            None,
        )
        .await
        .unwrap();
        let epoch1 = transition_row(
            &conn,
            &MAIN,
            Some(Expected {
                mode: StoreMode::CuttingOver,
                epoch: e,
            }),
            StoreMode::StoreMaster,
            Some("node-a"),
        )
        .await
        .unwrap();

        let gate = Arc::new(LeasedModeGate::new(conn.clone(), "node-a"));
        let manifest = Arc::new(DbSqlManifest::new(conn.clone()));
        let store = Arc::new(MemorySqlObjectStore::default());
        let board = Arc::new(NoticeBoard::new(
            SpaceAllowlist::new([SPACE.to_string()]),
            Arc::new(NoopMetrics),
        ));
        let scratch = tempfile::tempdir().unwrap();

        // Save r1 BEFORE lease is acquired -> uploader pauses without fencing!
        let r1 = repo
            .save(
                "sql",
                SPACE,
                "main",
                bytes::Bytes::from_static(b"paused-without-lease"),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        let handle = spawn_with_mode_gate(
            ShadowDeps {
                control: conn.clone(),
                manifest: manifest.clone(),
                store: store.clone(),
                source: Arc::new(PgArtifactSource::new(repo.clone())),
                disk: DiskBudget::new(scratch.path(), 1 << 20),
                board: board.clone(),
                metrics: Arc::new(NoopMetrics),
                encryption: None,
            },
            fast(),
            gate.clone(),
        );
        board.notify_local(crate::sql::store::shadow::LocalNotice {
            space: SPACE.to_string(),
            db_id: "main".to_string(),
            seq: r1.revision,
            cid: r1.checkpoint_content_hash.clone(),
            ahead_bytes: 16,
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(manifest.current(&MAIN).await.unwrap().is_none());
        assert!(!gate.is_fenced(&(SPACE.to_string(), "main".to_string())));

        // Now acquire lease -> upload proceeds cleanly!
        gate.renew_lease(&MAIN, epoch1).await.unwrap();
        board.notify_local(crate::sql::store::shadow::LocalNotice {
            space: SPACE.to_string(),
            db_id: "main".to_string(),
            seq: r1.revision,
            cid: r1.checkpoint_content_hash.clone(),
            ahead_bytes: 16,
        });
        let f1 = wait_for_seq(&manifest, r1.revision as u64).await;
        assert_eq!(f1.epoch, epoch1);

        // Transition to CopyingBack and invalidate gate -> uploads pause transiently, not fenced!
        transition_row(
            &conn,
            &MAIN,
            Some(Expected {
                mode: StoreMode::StoreMaster,
                epoch: epoch1,
            }),
            StoreMode::CopyingBack,
            None,
        )
        .await
        .unwrap();
        gate.invalidate(&MAIN);
        assert_eq!(
            gate.mode_access(&MAIN).await.unwrap(),
            ModeAccess::CopyingBack
        );
        assert!(!gate.is_fenced(&(SPACE.to_string(), "main".to_string())));

        let _ = handle.drain(Duration::from_secs(2)).await;
    }
}
