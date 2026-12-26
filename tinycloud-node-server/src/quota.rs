use rocket::data::ByteUnit;
use rocket::http::Status;
use rocket::response::{self, Responder};
use rocket::serde::json::Json;
use rocket::Request;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tinycloud_auth::resource::SpaceId;
use tokio::sync::{watch, RwLock};

mod remembered;
#[cfg(test)]
pub(crate) mod restart_tests;
use remembered::RememberedLimits;

/// Billing's `GET /api/quota/<space>` answer. Only `storage_limit_bytes` is
/// required; the account fields arrived with TC-627 and are absent on older
/// billing deployments.
#[derive(Deserialize, Debug, Clone)]
pub struct QuotaInfo {
    pub storage_limit_bytes: u64,
    /// The owner's usage summed over all of their spaces.
    #[serde(default)]
    pub total_used: Option<u64>,
    /// The owner's plan budget.
    #[serde(default)]
    pub account_limit_bytes: Option<u64>,
    /// The plan tier id, e.g. `free` or `paid`.
    #[serde(default)]
    pub plan: Option<String>,
    /// Billing could not compute every space's usage, so `total_used` is a
    /// lower bound.
    #[serde(default)]
    pub degraded: Option<bool>,
}

impl QuotaInfo {
    /// Account totals, when billing supplied both numbers and computed them
    /// from every space. A degraded answer under-counts, so it is dropped
    /// rather than shown.
    fn account(self) -> Option<AccountUsage> {
        if self.degraded == Some(true) {
            return None;
        }
        Some(AccountUsage {
            used_bytes: self.total_used?,
            limit_bytes: self.account_limit_bytes?,
            plan: self.plan,
        })
    }
}

/// The owner's account-wide storage, as last reported by billing.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountUsage {
    pub used_bytes: u64,
    pub limit_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
}

/// What a successful quota fetch yields.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RemoteQuota {
    limit_bytes: u64,
    account: Option<AccountUsage>,
}

/// Where every storage surface sends the owner to free space or upgrade.
pub const MANAGE_STORAGE_URL: &str = "https://account.tinycloud.xyz/storage";

/// One space's metered usage against its effective limit (`None` = no limit).
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SpaceStorage {
    pub used_bytes: u64,
    pub limit_bytes: Option<u64>,
}

/// The owner usage read (`tinycloud.space/info`): the space's numbers, the
/// account totals when billing supplied them, and where to manage storage.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StorageUsage {
    pub space: SpaceStorage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountUsage>,
    pub manage_url: &'static str,
}

/// Which storage boundary refused a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageRejectionKind {
    /// The space is full (HTTP 402).
    QuotaExceeded,
    /// This write is larger than what is left (HTTP 413).
    LimitReached,
}

/// A write refused because it would grow storage past the space's limit.
///
/// Responds with the shared TC-619 JSON body. `message` keeps the sentence
/// the node always sent, so clients that match `Used: X bytes, Limit: Y
/// bytes` against the raw text keep working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRejection {
    pub kind: StorageRejectionKind,
    pub space: SpaceId,
    pub used_bytes: u64,
    pub limit_bytes: u64,
    pub account: Option<AccountUsage>,
    /// `limit_bytes` is from before a restart and the quota service cannot be
    /// asked: the write may be allowed, so the answer is "retry", not "full".
    pub unconfirmed: bool,
}

impl StorageRejection {
    /// Construct a space rejection before optional billing enrichment.
    pub fn new(
        kind: StorageRejectionKind,
        space: &SpaceId,
        used_bytes: u64,
        limit_bytes: u64,
    ) -> Self {
        Self {
            kind,
            space: space.clone(),
            used_bytes,
            limit_bytes,
            account: None,
            unconfirmed: false,
        }
    }

    /// HTTP status associated with this storage boundary.
    pub fn status(&self) -> Status {
        match self.kind {
            StorageRejectionKind::QuotaExceeded => Status::new(402),
            StorageRejectionKind::LimitReached => Status::PayloadTooLarge,
        }
    }

    /// Preserve the legacy storage-error sentence for existing clients.
    pub fn message(&self) -> String {
        let lead = match self.kind {
            StorageRejectionKind::QuotaExceeded => "Storage quota exceeded",
            StorageRejectionKind::LimitReached => "Write exceeds remaining storage",
        };
        format!(
            "{lead}. Used: {} bytes, Limit: {} bytes",
            self.used_bytes, self.limit_bytes
        )
    }
}

#[derive(Serialize)]
struct StorageRejectionBody<'a> {
    error: &'static str,
    message: String,
    space: SpaceStorage,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<&'a AccountUsage>,
}

impl<'r> Responder<'r, 'static> for StorageRejection {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        let body = StorageRejectionBody {
            error: match self.kind {
                StorageRejectionKind::QuotaExceeded => "storage_quota_exceeded",
                StorageRejectionKind::LimitReached => "storage_limit_reached",
            },
            message: self.message(),
            space: SpaceStorage {
                used_bytes: self.used_bytes,
                limit_bytes: Some(self.limit_bytes),
            },
            account: self.account.as_ref(),
        };
        (self.status(), Json(body)).respond_to(request)
    }
}

/// How long a remote quota answer is served without triggering a background
/// refresh. Matches the billing sidecar's own usage-cache TTL.
const FRESH_TTL: Duration = Duration::from_secs(60);
/// After a failed fetch with no known value, wait this long before retrying
/// so an unavailable quota service is not hammered once per write.
const FAILURE_BACKOFF: Duration = Duration::from_secs(30);
/// Budget for the single blocking fetch on first sight of a space. Writes to
/// already-seen spaces never wait on the quota service (stale-while-revalidate),
/// so this is the worst-case latency the quota system can add to a write.
const FETCH_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// While writes are refused on an unconfirmed limit, the node keeps asking the
/// quota service: one lookup at a time, this long after one that failed.
const RETRY_INTERVAL: Duration = Duration::from_secs(2);
/// At most one log line per interval about such refusals; it carries how many
/// were left out since the last one.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
struct RemoteEntry {
    /// `None` = the last fetch failed and no prior value is known (negative
    /// cache); serve the env default until `FAILURE_BACKOFF` elapses.
    quota: Option<RemoteQuota>,
    fetched_at: Instant,
    /// Set by `remove_limit` (billing invalidation after a plan change): the
    /// value is served one more time while a refresh runs in the background.
    stale: bool,
    /// The most recent failed refresh of an already-known value. This keeps
    /// stale writes from repeatedly retrying an unavailable quota service.
    last_failure: Option<Instant>,
    /// `quota` is from before this start, and no lookup has succeeded since.
    unconfirmed: bool,
}

/// The limit a write is checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteLimit {
    /// `None` = no limit.
    pub limit: Option<ByteUnit>,
    /// False for a limit from before a restart that the quota service has not
    /// answered for yet. A write that fits it is admitted; before refusing
    /// one, ask [`QuotaCache::answered_limit`].
    pub confirmed: bool,
}

impl WriteLimit {
    /// A configured limit or an answer learned since this start.
    pub fn confirmed(limit: Option<ByteUnit>) -> Self {
        Self {
            limit,
            confirmed: true,
        }
    }
}

#[allow(clippy::unnecessary_map_or)] // Keep D1's no-failure-or-backoff-elapsed policy explicit.
fn should_spawn_refresh(
    stale: bool,
    fetched_at_elapsed: Duration,
    last_failure_elapsed: Option<Duration>,
) -> bool {
    (stale && last_failure_elapsed.map_or(true, |elapsed| elapsed >= FAILURE_BACKOFF))
        || (!stale && fetched_at_elapsed >= FRESH_TTL)
}

/// A global invalidation generation needs no permanent per-space bookkeeping.
/// An unrelated invalidation may discard a fetch too; its next read refetches.
type Generations = Arc<std::sync::atomic::AtomicU64>;

fn generation_of(generations: &Generations, _key: &str) -> u64 {
    generations.load(std::sync::atomic::Ordering::SeqCst)
}

/// Remote entries kept in memory, separate from the compact on-disk bound.
const MAX_REMOTE_ENTRIES: usize = 10_000;
/// Simultaneous lookups, including cold ones after a restart.
const MAX_LOOKUPS: usize = 16;

/// A clone shares its limits with the original.
#[derive(Clone)]
pub struct QuotaCache {
    /// Admin-set overrides (`PUT /admin/quota/<space>`). Checked before the
    /// quota service and never expired. NOTE: these are in-memory only and
    /// do not survive a node restart — re-apply after deploys, or use the
    /// billing sidecar for durable limits.
    overrides: Arc<RwLock<HashMap<String, u64>>>,
    /// Values learned from the quota service, with freshness metadata.
    remote: Arc<RwLock<HashMap<String, RemoteEntry>>>,
    /// Per-space invalidation generation, bumped by `remove_limit`. A fetch
    /// captures it when it starts and its result is discarded if it changed.
    generations: Generations,
    /// Spaces with a lookup in flight (dedupe guard). The receiver yields the
    /// limit it learned, `None` if it failed.
    inflight: Arc<std::sync::Mutex<HashMap<String, watch::Receiver<Option<u64>>>>>,
    /// The limits known before this start.
    remembered: Option<Arc<RememberedLimits>>,
    lookup_slots: Arc<tokio::sync::Semaphore>,
    /// Spaces [`Self::refused_unconfirmed`] is asking the quota service about.
    retrying: Arc<std::sync::Mutex<HashSet<String>>>,
    /// Held by the one retry that may run; whether the last one failed.
    retry_turn: Arc<tokio::sync::Mutex<bool>>,
    /// When refusals were last logged, and how many were not since.
    refusals: Arc<std::sync::Mutex<(Option<Instant>, u64)>>,
    default_limit: Option<ByteUnit>,
    quota_url: Option<String>,
    client: Option<reqwest::Client>,
    /// Sent as `Authorization: Bearer <secret>` on quota fetches so billing
    /// can require the node's service credential (TC-627).
    service_secret: Option<Arc<str>>,
    request_id_origin_allowed: bool,
}

impl QuotaCache {
    pub fn new(default_limit: Option<ByteUnit>, quota_url: Option<String>) -> Self {
        let client = quota_url.as_ref().map(|_| {
            reqwest::Client::builder()
                .timeout(FETCH_TIMEOUT)
                .connect_timeout(CONNECT_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("failed to build quota reqwest client")
        });
        Self {
            overrides: Arc::new(RwLock::new(HashMap::new())),
            remote: Arc::new(RwLock::new(HashMap::new())),
            generations: Generations::default(),
            inflight: Arc::default(),
            remembered: None,
            lookup_slots: Arc::new(tokio::sync::Semaphore::new(MAX_LOOKUPS)),
            retrying: Arc::default(),
            retry_turn: Arc::new(tokio::sync::Mutex::new(true)),
            refusals: Arc::default(),
            default_limit,
            quota_url,
            client,
            service_secret: None,
            request_id_origin_allowed: false,
        }
    }

    /// Authenticate quota fetches with the node's service secret. An empty
    /// secret is treated as none.
    pub fn with_service_secret(mut self, secret: Option<String>) -> Self {
        self.service_secret = secret.filter(|s| !s.is_empty()).map(Arc::from);
        self
    }

    /// Keep the limits the quota service gives in a file in `dir`, a directory
    /// of its own, so that the first write to a space after a restart need not
    /// wait for it.
    pub fn with_remembered_limits(mut self, dir: &Path) -> Self {
        self.remembered = self
            .quota_url
            .is_some()
            .then(|| RememberedLimits::open(dir));
        self
    }

    pub(crate) fn with_request_id_origins(
        mut self,
        origins: &crate::tracing::RequestIdOrigins,
    ) -> Self {
        self.request_id_origin_allowed = self
            .quota_url
            .as_deref()
            .is_some_and(|url| origins.allows(url));
        self
    }

    fn propagated_request_id(&self) -> Option<uuid::Uuid> {
        if self.request_id_origin_allowed {
            tinycloud_core::request_telemetry::current().map(|context| context.request_id())
        } else {
            None
        }
    }

    /// Get the effective storage limit for a space.
    ///
    /// Priority: admin override → remote quota service → env default → None.
    ///
    /// The remote lookup never blocks a write for a space that has been seen
    /// before: fresh values are served directly, stale values are served
    /// while a refresh runs in the background, and a failed fetch keeps the
    /// last known limit, else the env default (fail-open — a billing hiccup
    /// must not deny writes). The first call for a space after a start waits
    /// for one bounded (`FETCH_TIMEOUT`) fetch, shared by concurrent callers,
    /// so paid limits above the env default apply from the first byte. Writes
    /// avoid that wait through [`Self::limit_for_write`].
    pub async fn get_limit(&self, space_id: &SpaceId) -> Option<ByteUnit> {
        self.answered_limit(space_id).await.limit
    }

    /// As [`Self::get_limit`], also saying whether the limit is confirmed.
    pub async fn answered_limit(&self, space_id: &SpaceId) -> WriteLimit {
        self.resolve_storage_limit(space_id, true).await
    }

    /// As [`Self::answered_limit`], but without waiting when a limit from
    /// before the restart is known: the lookup then runs alongside the write.
    pub async fn limit_for_write(&self, space_id: &SpaceId) -> WriteLimit {
        self.resolve_storage_limit(space_id, false).await
    }

    async fn resolve_storage_limit(&self, space_id: &SpaceId, wait: bool) -> WriteLimit {
        tinycloud_core::request_telemetry::observe_space(space_id);
        let key = space_id.to_string();

        {
            let overrides = self.overrides.read().await;
            if let Some(&limit) = overrides.get(&key) {
                return WriteLimit::confirmed(Some(ByteUnit::Byte(limit)));
            }
        }

        if self.quota_url.is_none() || self.client.is_none() {
            return WriteLimit::confirmed(self.default_limit);
        }

        // Borrow account metadata: a warm save needs no cloned plan string.
        let read = |entry: &RemoteEntry| {
            (
                entry.quota.as_ref().map(|quota| quota.limit_bytes),
                entry.fetched_at,
                entry.stale,
                entry.last_failure,
                entry.unconfirmed,
            )
        };
        let mut entry = self.remote.read().await.get(&key).map(read);
        if entry.is_none() {
            entry = self.recall(&key).await.as_ref().map(read);
        }
        let Some((limit, fetched_at, stale, last_failure, unconfirmed)) = entry else {
            let learned = self.fetch_and_record(&key).await.map(ByteUnit::Byte);
            return WriteLimit::confirmed(learned.or(self.default_limit));
        };
        let Some(known) = limit.map(ByteUnit::Byte) else {
            if fetched_at.elapsed() >= FAILURE_BACKOFF {
                self.spawn_refresh(key);
            }
            return WriteLimit::confirmed(self.default_limit);
        };
        if should_spawn_refresh(
            stale,
            fetched_at.elapsed(),
            last_failure.map(|failure| failure.elapsed()),
        ) {
            if wait && unconfirmed {
                return self.lookup_answer(&key).await;
            } else if self.spawn_refresh(key.clone()).is_none() && unconfirmed {
                // A restart never sends more than MAX_LOOKUPS at once. If
                // all slots are held, wait rather than serve an unconfirmed
                // value without a lookup running for it.
                return self.lookup_answer(&key).await;
            }
        }
        WriteLimit {
            limit: Some(known),
            confirmed: !unconfirmed,
        }
    }

    async fn lookup_answer(&self, key: &str) -> WriteLimit {
        if let Some(limit) = self.fetch_and_record(key).await {
            return WriteLimit::confirmed(Some(ByteUnit::Byte(limit)));
        }
        // The failure policy lives in record_fetch, not in this caller's
        // pre-fetch snapshot: dropping an unconfirmed entry there restores
        // the default here too.
        let remote = self.remote.read().await;
        let entry = remote.get(key);
        WriteLimit {
            limit: entry
                .and_then(|e| e.quota.as_ref())
                .map(|quota| ByteUnit::Byte(quota.limit_bytes))
                .or(self.default_limit),
            confirmed: entry.is_none_or(|entry| !entry.unconfirmed),
        }
    }

    /// Cache the limit known before this start, if any, as a stale one.
    async fn recall(&self, key: &str) -> Option<RemoteEntry> {
        let limit_bytes = self.remembered.as_ref()?.get(key).await?;
        let mut remote = self.remote.write().await;
        bound_remote(&mut remote, key);
        let entry = remote.entry(key.to_string()).or_insert(RemoteEntry {
            quota: Some(RemoteQuota {
                limit_bytes,
                account: None,
            }),
            fetched_at: Instant::now(),
            stale: true,
            last_failure: None,
            unconfirmed: true,
        });
        Some(entry.clone())
    }

    /// Report a write refused on an unconfirmed limit: count it in the log,
    /// and keep asking the quota service until it answers for this space, so
    /// that a raised limit counts soon after the service is back.
    pub fn refused_unconfirmed(&self, space_id: &SpaceId) {
        {
            let mut refusals = self.refusals.lock().expect("quota refusals lock");
            let (logged, suppressed) = *refusals;
            if logged.is_some_and(|at| at.elapsed() < REFUSAL_LOG_INTERVAL) {
                refusals.1 += 1;
            } else {
                *refusals = (Some(Instant::now()), 0);
                tracing::warn!(
                    suppressed,
                    "quota service returned no answer since the start; refused a write over the last known limit"
                );
            }
        }
        let key = space_id.to_string();
        let mut retrying = self.retrying.lock().expect("quota retrying lock");
        if !retrying.insert(key.clone()) {
            return;
        }
        let cache = self.clone();
        tokio::spawn(async move {
            loop {
                let mut failing = cache.retry_turn.lock().await;
                if *failing {
                    tokio::time::sleep(RETRY_INTERVAL).await;
                }
                let Some(mut lookup) = cache.lookup_if_unconfirmed(&key).await else {
                    break;
                };
                *failing = lookup.changed().await.is_err() || lookup.borrow().is_none();
            }
            let mut retrying = cache.retrying.lock().expect("quota retrying lock");
            retrying.remove(&key);
        });
    }

    /// Under the `remote` lock, so that [`Self::forget_space`] either sees the
    /// lookup or has already removed the entry.
    async fn lookup_if_unconfirmed(&self, key: &str) -> Option<watch::Receiver<Option<u64>>> {
        let remote = self.remote.read().await;
        remote.get(key).filter(|entry| entry.unconfirmed)?;
        self.spawn_refresh(key.to_string())
    }

    /// Erase what is known about a space: its remembered limit on disk, its
    /// limit in memory and its admin override. Waits for a running lookup
    /// (`FETCH_TIMEOUT` at most), so that it cannot bring the entry back; the
    /// caller prevents new ones. `Ok` when there is nothing to erase. On `Err`
    /// the limit may still be on disk: call again.
    pub async fn forget_space(&self, space_id: &SpaceId) -> std::io::Result<()> {
        let key = space_id.to_string();
        loop {
            if let Some(mut lookup) = self.running_lookup(&key) {
                if lookup.changed().await.is_err() {
                    // It ended without cleaning up after itself.
                    self.inflight
                        .lock()
                        .expect("quota inflight lock")
                        .remove(&key);
                }
                continue;
            }
            let mut remote = self.remote.write().await;
            if self.running_lookup(&key).is_none() {
                remote.remove(&key);
                // Also discard a cold lookup already waiting for a slot.
                self.generations
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                break;
            }
        }
        self.overrides.write().await.remove(&key);
        match &self.remembered {
            Some(remembered) => remembered.forget(&key).await,
            None => Ok(()),
        }
    }

    fn running_lookup(&self, key: &str) -> Option<watch::Receiver<Option<u64>>> {
        let inflight = self.inflight.lock().expect("quota inflight lock");
        inflight.get(key).cloned()
    }

    /// The account totals billing last reported for this space's owner, if
    /// any. Local read only: call [`Self::get_limit`] first to populate it.
    pub async fn account_usage(&self, space_id: &SpaceId) -> Option<AccountUsage> {
        self.remote
            .read()
            .await
            .get(&space_id.to_string())
            .and_then(|e| e.quota.as_ref())
            .and_then(|q| q.account.clone())
    }

    /// Wait for a lookup of this space, the one in flight or a new one.
    /// `None` = it failed.
    async fn fetch_and_record(&self, key: &str) -> Option<u64> {
        let generation = generation_of(&self.generations, key);
        let mut lookup = match self.spawn_refresh(key.to_string()) {
            Some(lookup) => lookup,
            None => {
                let slot = self.lookup_slots.clone().acquire_owned().await.ok()?;
                self.start_lookup(key.to_string(), slot, generation)?
            }
        };
        lookup.changed().await.ok()?;
        let limit = *lookup.borrow();
        limit
    }

    /// Look a space's limit up in the background and record the outcome,
    /// deduplicating concurrent lookups for the same space.
    fn spawn_refresh(&self, key: String) -> Option<watch::Receiver<Option<u64>>> {
        if let Some(lookup) = self.running_lookup(&key) {
            return Some(lookup);
        }
        let slot = self.lookup_slots.clone().try_acquire_owned().ok()?;
        let generation = generation_of(&self.generations, &key);
        self.start_lookup(key, slot, generation)
    }

    fn start_lookup(
        &self,
        key: String,
        slot: tokio::sync::OwnedSemaphorePermit,
        generation: u64,
    ) -> Option<watch::Receiver<Option<u64>>> {
        let (client, url) = (self.client.clone()?, self.quota_url.clone()?);
        let (answer, lookup) = watch::channel(None);
        {
            let mut inflight = self.inflight.lock().expect("quota inflight lock");
            if let Some(running) = inflight.get(&key) {
                return Some(running.clone());
            }
            inflight.insert(key.clone(), lookup.clone());
        }
        let remote = self.remote.clone();
        let generations = self.generations.clone();
        let inflight = self.inflight.clone();
        let remembered = self.remembered.clone();
        let secret = self.service_secret.clone();
        // Correlate the deferred HTTP fetch without retaining the request's DB
        // counters: a cache refresh is not synchronous request DB work.
        let request_id = self.propagated_request_id();
        tokio::spawn(async move {
            let _slot = slot;
            let fetched = fetch_remote(&client, &url, secret.as_deref(), &key, request_id).await;
            let limit = fetched.as_ref().map(|q| q.limit_bytes);
            let recorded = record_fetch(&remote, &generations, &key, generation, fetched).await;
            if let (true, Some(limit), Some(remembered)) = (recorded, limit, remembered) {
                remembered.put(&key, limit).await;
            }
            inflight.lock().expect("quota inflight lock").remove(&key);
            answer.send_replace(limit);
        });
        Some(lookup)
    }

    /// Set an admin override. In-memory only: overrides are lost on restart.
    pub async fn set_limit(&self, space_id: &SpaceId, limit_bytes: u64) {
        let mut overrides = self.overrides.write().await;
        overrides.insert(space_id.to_string(), limit_bytes);
    }

    /// Remove an admin override and mark any remote-cached value stale so the
    /// next write triggers a background refresh (the billing sidecar calls
    /// this after a plan change). Returns true if an override or a cached
    /// remote value existed.
    pub async fn remove_limit(&self, space_id: &SpaceId) -> bool {
        let key = space_id.to_string();
        let had_override = self.overrides.write().await.remove(&key).is_some();
        let mut remote = self.remote.write().await;
        // Bumped under the remote write lock so `record_fetch` observes the
        // new generation before it can install an older fetch's result.
        self.generations
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let had_remote = match remote.get_mut(&key) {
            Some(entry) => {
                entry.stale = true;
                true
            }
            None => false,
        };
        had_override || had_remote
    }

    pub async fn get_override(&self, space_id: &SpaceId) -> Option<u64> {
        let overrides = self.overrides.read().await;
        overrides.get(&space_id.to_string()).copied()
    }

    /// The last limit learned from the quota service, if any (stale or not).
    /// Local read only — safe for the admin endpoint the quota service calls
    /// back into (no recursion).
    pub async fn get_cached_remote(&self, space_id: &SpaceId) -> Option<u64> {
        self.remote
            .read()
            .await
            .get(&space_id.to_string())
            .and_then(|e| e.quota.as_ref().map(|q| q.limit_bytes))
    }

    pub async fn list_overrides(&self) -> HashMap<String, u64> {
        let overrides = self.overrides.read().await;
        overrides.clone()
    }

    pub fn default_limit(&self) -> Option<ByteUnit> {
        self.default_limit
    }

    pub fn quota_url(&self) -> Option<&str> {
        self.quota_url.as_deref()
    }

    #[cfg(test)]
    async fn seed_remote(&self, key: &str, limit_bytes: Option<u64>, stale: bool) {
        self.remote.write().await.insert(
            key.to_string(),
            RemoteEntry {
                quota: limit_bytes.map(|limit_bytes| RemoteQuota {
                    limit_bytes,
                    account: None,
                }),
                fetched_at: Instant::now(),
                stale,
                last_failure: None,
                unconfirmed: false,
            },
        );
    }

    #[cfg(test)]
    async fn remote_entry(&self, key: &str) -> Option<(Option<u64>, bool)> {
        self.remote
            .read()
            .await
            .get(key)
            .map(|e| (e.quota.as_ref().map(|q| q.limit_bytes), e.stale))
    }
}

async fn fetch_remote(
    client: &reqwest::Client,
    url: &str,
    secret: Option<&str>,
    key: &str,
    request_id: Option<uuid::Uuid>,
) -> Option<RemoteQuota> {
    // Encode only the space key, not the operator-controlled base URL.
    // Cache/override keys remain the original SpaceId string.
    let mut request = client.get(format!(
        "{}/api/quota/{}",
        url,
        percent_encoding::utf8_percent_encode(key, percent_encoding::NON_ALPHANUMERIC),
    ));
    if let Some(id) = request_id {
        let mut encoded = [0; 36];
        request = request.header("x-request-id", &*id.hyphenated().encode_lower(&mut encoded));
    }
    if let Some(secret) = secret {
        request = request.bearer_auth(secret);
    }
    match request.send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<QuotaInfo>().await {
            Ok(info) => Some(RemoteQuota {
                limit_bytes: info.storage_limit_bytes,
                account: info.account(),
            }),
            Err(_) => {
                tracing::warn!(
                    error_class = "decode",
                    "quota service returned an invalid body"
                );
                None
            }
        },
        Ok(resp) => {
            tracing::warn!(
                status = resp.status().as_u16(),
                "quota service returned an error, using fallback"
            );
            None
        }
        Err(error) => {
            tracing::debug!(
                timed_out = error.is_timeout(),
                "quota service unavailable, using fallback"
            );
            None
        }
    }
}

/// Record a fetch outcome. A failure never erases a previously known limit:
/// the old value stays (marked refreshed-at-now, still stale) so writes keep
/// using the last-known limit rather than snapping to the env default.
///
/// `generation` is the invalidation generation captured when the fetch
/// started; if `remove_limit` has run since, the outcome is discarded so the
/// invalidation's stale mark survives and the next read refetches. Returns
/// whether it was recorded.
async fn record_fetch(
    remote: &Arc<RwLock<HashMap<String, RemoteEntry>>>,
    generations: &Generations,
    key: &str,
    generation: u64,
    fetched: Option<RemoteQuota>,
) -> bool {
    let mut guard = remote.write().await;
    if generation_of(generations, key) != generation {
        return false;
    }
    let entry = match fetched {
        Some(quota) => RemoteEntry {
            quota: Some(quota),
            fetched_at: Instant::now(),
            stale: false,
            last_failure: None,
            unconfirmed: false,
        },
        // This also keeps a limit from before the restart. To fall back to the
        // env default there instead, drop `unconfirmed` entries here.
        None => match guard.remove(key).filter(|e| e.quota.is_some()) {
            Some(previous) => RemoteEntry {
                fetched_at: Instant::now(),
                stale: true,
                last_failure: Some(Instant::now()),
                ..previous
            },
            None => RemoteEntry {
                quota: None,
                fetched_at: Instant::now(),
                stale: false,
                last_failure: None,
                unconfirmed: false,
            },
        },
    };
    bound_remote(&mut guard, key);
    guard.insert(key.to_string(), entry);
    true
}

/// Evict a tenth at a time, longest untouched first, to amortize selection.
/// Losing an entry never invents a limit: the next read is a cold lookup or
/// restores a remembered value.
fn bound_remote(remote: &mut HashMap<String, RemoteEntry>, key: &str) {
    if remote.len() < MAX_REMOTE_ENTRIES || remote.contains_key(key) {
        return;
    }
    let count = MAX_REMOTE_ENTRIES / 10;
    let mut oldest: Vec<_> = remote
        .iter()
        .map(|(key, entry)| (entry.fetched_at, key))
        .collect();
    oldest.select_nth_unstable(count - 1);
    let keys: Vec<_> = oldest[..count]
        .iter()
        .map(|(_, key)| (*key).clone())
        .collect();
    for key in keys {
        remote.remove(&key);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(super) fn space(n: u8) -> SpaceId {
        format!("tinycloud:pkh:eip155:1:0x7BD63AA37326a64d458559F44432103e3d6eEDE9:s{n}")
            .parse()
            .expect("valid space id")
    }

    // Unroutable per RFC 5737 (TEST-NET-1): connects fail fast and never
    // succeed, exercising the failure paths without a live service.
    pub(super) const DEAD_URL: &str = "http://192.0.2.1:1";

    #[tokio::test]
    async fn first_sight_http_success_is_parsed_and_cached() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local listener");
        let quota_url = format!(
            "http://{}",
            listener.local_addr().expect("listener address")
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept quota request");
            let body = r#"{"storage_limit_bytes":500}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write quota response");
            stream.shutdown().await.expect("close quota response");
            listener
        });

        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(quota_url));
        let sid = space(1);
        let key = sid.to_string();

        assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(500)));
        let listener = server.await.expect("quota server task");
        assert_eq!(cache.remote_entry(&key).await, Some((Some(500), false)));
        assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(500)));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "the fresh cached entry must avoid a second network request",
        );
    }

    pub(super) async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let len = stream.read(&mut buffer).await.expect("read request");
                assert_ne!(len, 0, "request ended before its headers");
                request.extend_from_slice(&buffer[..len]);
                assert!(request.len() <= 65536, "request headers too large");
            }
            String::from_utf8(request).expect("HTTP request")
        })
        .await
        .expect("request headers timed out")
    }

    #[tokio::test]
    async fn billing_redirect_never_requests_target_or_forwards_bearer() {
        for same_origin in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind quota listener");
            let quota_addr = listener.local_addr().unwrap();
            let target = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind redirect target");
            let target_addr = if same_origin {
                quota_addr
            } else {
                target.local_addr().unwrap()
            };
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept quota request");
                let first_request = read_request(&mut stream).await;
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .expect("write redirect");
                drop(stream);
                let target = if same_origin { listener } else { target };
                let redirected_request = match tokio::time::timeout(
                    Duration::from_millis(500),
                    target.accept(),
                )
                .await
                {
                    Ok(Ok((mut stream, _))) => {
                        let request = read_request(&mut stream).await;
                        let body = r#"{"storage_limit_bytes":900}"#;
                        stream
                                .write_all(
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                    .as_bytes(),
                                )
                                .await
                                .expect("write redirected response");
                        Some(request)
                    }
                    Err(_) => None,
                    Ok(Err(err)) => panic!("redirect target accept failed: {err}"),
                };
                (first_request, redirected_request)
            });
            let cache = QuotaCache::new(
                Some(ByteUnit::Byte(100)),
                Some(format!("http://{quota_addr}")),
            )
            .with_service_secret(Some("quota-test-service-secret".into()));
            let sid = space(1);
            let limit = cache.get_limit(&sid).await;
            let (first_request, redirected_request) = server.await.expect("quota server");
            assert!(first_request
                .to_ascii_lowercase()
                .contains("\r\nauthorization: bearer quota-test-service-secret\r\n"));
            assert!(
                redirected_request.is_none(),
                "no redirect target may receive a request or bearer (same_origin={same_origin}): {redirected_request:?}",
            );
            assert_eq!(limit, Some(ByteUnit::Byte(100)), "redirect uses fallback");
            assert_eq!(
                cache.remote_entry(&sid.to_string()).await,
                Some((None, false))
            );
        }
    }

    #[test]
    fn account_totals_need_both_numbers_and_a_complete_billing_answer() {
        let account = |body: &str| {
            serde_json::from_str::<QuotaInfo>(body)
                .expect("valid quota body")
                .account()
        };
        assert_eq!(account(r#"{"storage_limit_bytes":0}"#), None);
        assert_eq!(
            account(r#"{"storage_limit_bytes":0,"total_used":5}"#),
            None,
            "an old billing without account_limit_bytes has no account totals"
        );
        assert_eq!(
            account(
                r#"{"storage_limit_bytes":0,"total_used":5,"account_limit_bytes":9,"plan":"free","degraded":true}"#
            ),
            None,
            "a degraded total under-counts and must not be shown"
        );
        assert_eq!(
            account(r#"{"storage_limit_bytes":0,"total_used":5,"account_limit_bytes":9}"#),
            Some(AccountUsage {
                used_bytes: 5,
                limit_bytes: 9,
                plan: None,
            })
        );
    }

    #[tokio::test]
    async fn refresh_decision_respects_failure_backoff_and_invalidation() {
        assert!(!should_spawn_refresh(
            true,
            Duration::from_secs(0),
            Some(FAILURE_BACKOFF - Duration::from_millis(1)),
        ));
        assert!(should_spawn_refresh(
            true,
            Duration::from_secs(0),
            Some(FAILURE_BACKOFF),
        ));
        assert!(should_spawn_refresh(true, Duration::from_secs(0), None));
        assert!(!should_spawn_refresh(false, Duration::from_secs(0), None));
    }

    #[tokio::test]
    async fn recent_failed_stale_refresh_does_not_spawn() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local listener");
        let cache = QuotaCache::new(
            Some(ByteUnit::Byte(100)),
            Some(format!(
                "http://{}",
                listener.local_addr().expect("listener address")
            )),
        );
        let sid = space(1);
        let key = sid.to_string();
        cache.seed_remote(&key, Some(500), false).await;
        record_fetch(&cache.remote, &cache.generations, &key, 0, None).await;

        assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(500)));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "a recent failed refresh must suppress another background fetch",
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_stale_refresh_spawns_only_one_background_fetch() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local listener");
        let quota_url = format!(
            "http://{}",
            listener.local_addr().expect("listener address")
        );
        let server = tokio::spawn(async move {
            // Start the duplicate-request window after the first connection,
            // not before client construction (which can be slow in a full suite).
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("refresh must connect")
                .expect("accept refresh");
            assert!(
                tokio::time::timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err(),
                "only one refresh request should be in flight for a stale key",
            );
            let body = r#"{"storage_limit_bytes":500}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });

        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(quota_url));
        let sid = space(1);
        let key = sid.to_string();
        cache.seed_remote(&key, Some(500), true).await;

        let attempts = futures::future::join_all((0..8).map(|_| {
            let cache = &cache;
            let sid = sid.clone();
            async move { cache.get_limit(&sid).await }
        }))
        .await;

        assert!(
            attempts
                .into_iter()
                .all(|result| result == Some(ByteUnit::Byte(500))),
            "stale cached reads must still serve the last known limit",
        );

        server.await.expect("quota server task");
    }

    #[tokio::test]
    async fn override_beats_remote_and_default() {
        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(DEAD_URL.into()));
        let sid = space(1);
        cache.seed_remote(&sid.to_string(), Some(200), false).await;
        cache.set_limit(&sid, 300).await;
        assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(300)));
    }

    #[tokio::test]
    async fn no_quota_url_falls_back_to_default() {
        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), None);
        assert_eq!(cache.get_limit(&space(1)).await, Some(ByteUnit::Byte(100)));
    }

    #[tokio::test]
    async fn stale_remote_value_still_served_not_blocked() {
        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(DEAD_URL.into()));
        let sid = space(1);
        cache.seed_remote(&sid.to_string(), Some(500), true).await;
        // Stale value is served immediately; the refresh happens off-path.
        assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(500)));
    }

    #[tokio::test]
    async fn first_sight_fetch_failure_falls_open_and_negative_caches() {
        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(DEAD_URL.into()));
        let sid = space(1);
        assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(100)));
        // Failure recorded as a negative entry: subsequent writes inside the
        // backoff window use the default without re-fetching.
        let entry = cache.remote_entry(&sid.to_string()).await;
        assert_eq!(entry, Some((None, false)));
        assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(100)));
    }

    #[tokio::test]
    async fn failed_refresh_keeps_last_known_limit() {
        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(DEAD_URL.into()));
        let sid = space(1);
        let key = sid.to_string();
        cache.seed_remote(&key, Some(500), false).await;
        // Simulate a refresh failing after a value was known.
        record_fetch(&cache.remote, &cache.generations, &key, 0, None).await;
        assert_eq!(cache.remote_entry(&key).await, Some((Some(500), true)));
        assert_eq!(cache.get_limit(&sid).await, Some(ByteUnit::Byte(500)));
    }

    #[tokio::test]
    async fn remove_limit_drops_override_and_marks_remote_stale() {
        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(DEAD_URL.into()));
        let sid = space(1);
        let key = sid.to_string();
        cache.set_limit(&sid, 300).await;
        cache.seed_remote(&key, Some(500), false).await;
        assert!(cache.remove_limit(&sid).await);
        assert_eq!(cache.get_override(&sid).await, None);
        assert_eq!(cache.remote_entry(&key).await, Some((Some(500), true)));
        // Nothing left to remove except the (kept) stale remote entry.
        assert!(cache.remove_limit(&sid).await);
    }

    #[tokio::test]
    async fn limit_removal_during_inflight_fetch_discards_late_result() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local listener");
        let quota_url = format!("http://{}", listener.local_addr().expect("address"));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept quota request");
            let _ = read_request(&mut stream).await;
            accepted_tx.send(()).ok();
            release_rx.await.ok();
            let body = r#"{"storage_limit_bytes":500}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.expect("write");
            stream.shutdown().await.ok();
        });

        let cache = Arc::new(QuotaCache::new(Some(ByteUnit::Byte(100)), Some(quota_url)));
        let sid = space(1);
        let key = sid.to_string();
        cache.seed_remote(&key, Some(300), true).await;

        let refreshing = cache.clone();
        let refresh_key = key.clone();
        let fetch = tokio::spawn(async move { refreshing.fetch_and_record(&refresh_key).await });
        accepted_rx.await.expect("fetch reached the server");

        // Invalidate while the fetch is pending, then let the fetch finish.
        assert!(cache.remove_limit(&sid).await);
        release_tx.send(()).ok();
        fetch.await.expect("fetch task");
        server.await.expect("server task");

        // The late 500 must not replace the entry or clear its stale mark.
        assert_eq!(cache.remote_entry(&key).await, Some((Some(300), true)));
    }

    #[tokio::test]
    async fn fetch_started_after_removal_is_recorded() {
        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(DEAD_URL.into()));
        let sid = space(1);
        let key = sid.to_string();
        cache.seed_remote(&key, Some(300), false).await;
        cache.remove_limit(&sid).await;
        let generation = generation_of(&cache.generations, &key);
        let quota = RemoteQuota {
            limit_bytes: 700,
            account: None,
        };
        record_fetch(
            &cache.remote,
            &cache.generations,
            &key,
            generation,
            Some(quota),
        )
        .await;
        assert_eq!(cache.remote_entry(&key).await, Some((Some(700), false)));
    }

    #[tokio::test]
    async fn remove_limit_on_unknown_space_is_false() {
        let cache = QuotaCache::new(None, Some(DEAD_URL.into()));
        assert!(!cache.remove_limit(&space(9)).await);
    }
}
