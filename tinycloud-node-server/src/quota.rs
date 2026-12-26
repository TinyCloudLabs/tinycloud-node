use rocket::data::ByteUnit;
use rocket::http::Status;
use rocket::response::{self, Responder};
use rocket::serde::json::Json;
use rocket::Request;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tinycloud_auth::resource::SpaceId;
use tokio::sync::{watch, Notify, RwLock, Semaphore};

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
/// The longest a write waits for the quota service in all, and the longest one
/// lookup takes once it is sent. Writes to spaces with a known limit that they
/// fit in never wait (stale-while-revalidate).
const FETCH_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// While writes are refused on an unconfirmed limit, the node keeps asking the
/// quota service: about one space per interval until it answers, then about all
/// of them at once, within [`BACKGROUND_LOOKUPS`].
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
    /// answered for yet, and for the answer to a lookup that began before the
    /// write arrived. A write that fits it is admitted; before refusing one,
    /// ask [`SaveLimit::answer`].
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

/// What a lookup learned; no `limit` = it failed.
#[derive(Clone, Copy)]
struct Answer {
    asked_at: Instant,
    limit: Option<u64>,
}

/// A lookup that is running or waiting for its turn.
#[derive(Clone)]
struct Lookup {
    answer: watch::Receiver<Option<Answer>>,
    /// Told when a write waits for it: it then no longer queues behind the
    /// lookups nobody waits for.
    awaited: Arc<Notify>,
}

impl Lookup {
    /// It panicked: it ended without leaving [`LookupState::Running`].
    fn died(&self) -> bool {
        self.answer.has_changed().is_err()
    }
}

enum LookupState {
    Idle,
    /// Only this lookup may record its answer, so replacing the state is what
    /// invalidates it, and nothing else.
    Running(Lookup),
    /// [`QuotaCache::forget_space`] ran: whoever still uses this space's limit
    /// stores nothing about it any more. Later users share a new one.
    Forgotten,
}

type ActiveSpaces = Arc<std::sync::Mutex<HashMap<String, Weak<ActiveSpace>>>>;

/// What the writes and the lookup using one space's limit right now share. It
/// goes with the last of them, so nothing is kept for every space ever seen.
struct ActiveSpace {
    key: String,
    lookup: std::sync::Mutex<LookupState>,
    active: ActiveSpaces,
}

impl ActiveSpace {
    fn lookup(&self) -> std::sync::MutexGuard<'_, LookupState> {
        self.lookup.lock().expect("quota lookup lock")
    }

    fn running(&self) -> Option<Lookup> {
        match &*self.lookup() {
            LookupState::Running(lookup) if !lookup.died() => Some(lookup.clone()),
            _ => None,
        }
    }

    fn is_forgotten(&self) -> bool {
        matches!(*self.lookup(), LookupState::Forgotten)
    }
}

impl Drop for ActiveSpace {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            // Unless another one has taken its place.
            if active.get(&self.key).is_some_and(|s| s.strong_count() == 0) {
                active.remove(&self.key);
            }
        }
    }
}

/// Remote entries kept in memory, separate from the compact on-disk bound.
/// Lookups wait for their turn for at most this many spaces.
const MAX_REMOTE_ENTRIES: usize = 10_000;
/// Simultaneous lookups that no write waits for, such as those that confirm
/// the remembered limits after a restart.
const BACKGROUND_LOOKUPS: usize = 16;
/// Simultaneous further lookups that a write waits for.
const AWAITED_LOOKUPS: usize = 64;

/// The limit as one write sees it; see [`QuotaCache::save_limit`].
pub struct SaveLimit<'a> {
    cache: &'a QuotaCache,
    space: Arc<ActiveSpace>,
    /// Only a lookup that began after this may refuse the write, so that a
    /// limit raised before it counts. `None` = any will do.
    arrived: Option<Instant>,
    /// When it stops waiting for the quota service; set by the first wait.
    deadline: Option<tokio::time::Instant>,
}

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
    /// The spaces whose limit is being used or looked up right now.
    active: ActiveSpaces,
    /// The limits known before this start.
    remembered: Option<Arc<RememberedLimits>>,
    background_lookups: Arc<Semaphore>,
    awaited_lookups: Arc<Semaphore>,
    /// Spaces [`Self::refused_unconfirmed`] is asking the quota service about.
    /// A task does so while there are any.
    retrying: Arc<std::sync::Mutex<HashSet<String>>>,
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
            active: Arc::default(),
            remembered: None,
            background_lookups: Arc::new(Semaphore::new(BACKGROUND_LOOKUPS)),
            awaited_lookups: Arc::new(Semaphore::new(AWAITED_LOOKUPS)),
            retrying: Arc::default(),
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
    /// wait for it. Without a quota service, the file is only cleaned up.
    pub fn with_remembered_limits(mut self, dir: &Path) -> Self {
        self.remembered = Some(RememberedLimits::open(dir));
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
    /// avoid that wait through [`Self::save_limit`].
    pub async fn get_limit(&self, space_id: &SpaceId) -> Option<ByteUnit> {
        let mut reader = SaveLimit {
            arrived: None,
            ..self.save_limit(space_id)
        };
        let known = reader.limit().await;
        if known.confirmed {
            return known.limit;
        }
        reader.answer().await.unwrap_or(known).limit
    }

    /// The limit for one write. Call it when the write arrives; it looks
    /// nothing up yet.
    pub fn save_limit(&self, space_id: &SpaceId) -> SaveLimit<'_> {
        tinycloud_core::request_telemetry::observe_space(space_id);
        SaveLimit {
            cache: self,
            space: self.active_space(space_id.to_string()),
            arrived: Some(Instant::now()),
            deadline: None,
        }
    }

    fn active_space(&self, key: String) -> Arc<ActiveSpace> {
        let mut active = self.active.lock().expect("active spaces lock");
        if let Some(space) = active.get(&key).and_then(Weak::upgrade) {
            return space;
        }
        let space = Arc::new(ActiveSpace {
            key: key.clone(),
            lookup: std::sync::Mutex::new(LookupState::Idle),
            active: self.active.clone(),
        });
        active.insert(key, Arc::downgrade(&space));
        space
    }

    /// The limit that needs no quota service: an admin override, or the env
    /// default if no service is configured.
    async fn configured_limit(&self, key: &str) -> Option<WriteLimit> {
        if let Some(&limit) = self.overrides.read().await.get(key) {
            return Some(WriteLimit::confirmed(Some(ByteUnit::Byte(limit))));
        }
        (self.quota_url.is_none() || self.client.is_none())
            .then(|| WriteLimit::confirmed(self.default_limit))
    }

    /// The limit known without waiting; a lookup starts if one is due. `None`
    /// = nothing is known about this space.
    async fn known_limit(&self, space: &Arc<ActiveSpace>) -> Option<WriteLimit> {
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
        let mut entry = self.remote.read().await.get(&space.key).map(read);
        if entry.is_none() {
            entry = self.recall(space).await.as_ref().map(read);
        }
        let (limit, fetched_at, stale, last_failure, unconfirmed) = entry?;
        let Some(limit) = limit else {
            if fetched_at.elapsed() >= FAILURE_BACKOFF {
                self.look_up(space);
            }
            return Some(WriteLimit::confirmed(self.default_limit));
        };
        if should_spawn_refresh(
            stale,
            fetched_at.elapsed(),
            last_failure.map(|failure| failure.elapsed()),
        ) {
            self.look_up(space);
        }
        Some(WriteLimit {
            limit: Some(ByteUnit::Byte(limit)),
            confirmed: !unconfirmed,
        })
    }

    /// Cache the limit known before this start, if any, as a stale one.
    async fn recall(&self, space: &ActiveSpace) -> Option<RemoteEntry> {
        let remembered = self.remembered.as_ref()?;
        remembered.loaded().await;
        // Read under this lock, so that `forget_space` is either not yet
        // through with this space or seen here.
        let mut remote = self.remote.write().await;
        if space.is_forgotten() {
            return None;
        }
        if let Some(entry) = remote.get(&space.key) {
            return Some(entry.clone());
        }
        let entry = RemoteEntry {
            quota: Some(RemoteQuota {
                limit_bytes: remembered.get(&space.key).await?,
                account: None,
            }),
            fetched_at: Instant::now(),
            stale: true,
            last_failure: None,
            unconfirmed: true,
        };
        bound_remote(&mut remote, &space.key);
        remote.insert(space.key.clone(), entry.clone());
        Some(entry)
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
        let mut retrying = self.retrying.lock().expect("quota retrying lock");
        if retrying.len() >= MAX_REMOTE_ENTRIES {
            return;
        }
        let asking = !retrying.is_empty();
        retrying.insert(space_id.to_string());
        if !asking {
            tokio::spawn(self.clone().confirm_refused());
        }
    }

    /// Ask the quota service about the spaces in `retrying` until it has
    /// answered for each.
    async fn confirm_refused(self) {
        let mut answering = false;
        for round in 0_usize.. {
            if !answering {
                tokio::time::sleep(RETRY_INTERVAL).await;
            }
            let mut spaces = self.still_unconfirmed().await;
            if spaces.is_empty() {
                return;
            }
            if !answering {
                // In turn, so that one space it fails for does not hide that
                // it answers for the others.
                spaces = vec![spaces.swap_remove(round % spaces.len())];
            }
            let lookups: Vec<_> = spaces.iter().filter_map(|s| self.look_up(s)).collect();
            answering = false;
            for mut lookup in lookups {
                let answer = lookup.answer.wait_for(Option::is_some).await;
                answering |= answer.is_ok_and(|a| a.is_some_and(|a| a.limit.is_some()));
            }
        }
    }

    /// Drop the spaces from `retrying` that need no lookup any more. When none
    /// is left, [`Self::confirm_refused`] ends and the next refusal starts it.
    async fn still_unconfirmed(&self) -> Vec<Arc<ActiveSpace>> {
        // Under this lock, so that `forget_space` sees the spaces returned.
        let remote = self.remote.read().await;
        let mut retrying = self.retrying.lock().expect("quota retrying lock");
        retrying.retain(|key| remote.get(key).is_some_and(|entry| entry.unconfirmed));
        retrying
            .iter()
            .map(|key| self.active_space(key.clone()))
            .collect()
    }

    /// Erase what is known about a space: its remembered limit on disk, its
    /// limit in memory and its admin override. Writes and lookups that began
    /// before cannot bring any of it back, whatever they learn later; the
    /// caller prevents new ones. `Ok` when there is nothing to erase. On `Err`
    /// the limit may still be on disk: call again.
    pub async fn forget_space(&self, space_id: &SpaceId) -> std::io::Result<()> {
        let key = space_id.to_string();
        {
            let mut remote = self.remote.write().await;
            let before = self.active.lock().expect("active spaces lock").remove(&key);
            if let Some(space) = before.and_then(|space| space.upgrade()) {
                *space.lookup() = LookupState::Forgotten;
            }
            remote.remove(&key);
        }
        self.overrides.write().await.remove(&key);
        match &self.remembered {
            Some(remembered) => remembered.forget(&key).await,
            None => Ok(()),
        }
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

    /// Look a space's limit up in the background and record the outcome, or
    /// return the lookup already under way for it. `None` if there can be none.
    fn look_up(&self, space: &Arc<ActiveSpace>) -> Option<Lookup> {
        let (client, url) = (self.client.clone()?, self.quota_url.clone()?);
        let (answered, answer) = watch::channel(None);
        let lookup = Lookup {
            answer,
            awaited: Arc::default(),
        };
        {
            let mut state = space.lookup();
            match &*state {
                LookupState::Forgotten => return None,
                LookupState::Running(running) if !running.died() => return Some(running.clone()),
                _ => {}
            }
            if self.active.lock().expect("active spaces lock").len() > MAX_REMOTE_ENTRIES {
                return None;
            }
            *state = LookupState::Running(lookup.clone());
        }
        // Correlate the deferred HTTP fetch without retaining the request's DB
        // counters: a cache refresh is not synchronous request DB work.
        let request_id = self.propagated_request_id();
        let (cache, space, mine) = (self.clone(), space.clone(), lookup.clone());
        tokio::spawn(async move {
            let _slot = tokio::select! {
                slot = cache.background_lookups.acquire() => slot,
                slot = async {
                    mine.awaited.notified().await;
                    cache.awaited_lookups.acquire().await
                } => slot,
            };
            let asked_at = Instant::now();
            let secret = cache.service_secret.as_deref();
            let fetched = fetch_remote(&client, &url, secret, &space.key, request_id).await;
            let limit = fetched.as_ref().map(|quota| quota.limit_bytes);
            cache.record(&space, &mine, asked_at, fetched).await;
            answered.send_replace(Some(Answer { asked_at, limit }));
        });
        Some(lookup)
    }

    /// Record what `lookup` learned, in memory and to be remembered, unless it
    /// was invalidated since it began.
    async fn record(
        &self,
        space: &ActiveSpace,
        lookup: &Lookup,
        asked_at: Instant,
        fetched: Option<RemoteQuota>,
    ) {
        if let Some(remembered) = &self.remembered {
            remembered.loaded().await;
        }
        // Held until all is stored: invalidating takes it too.
        let mut remote = self.remote.write().await;
        {
            let mut state = space.lookup();
            match &*state {
                LookupState::Running(it) if it.answer.same_channel(&lookup.answer) => {
                    *state = LookupState::Idle;
                }
                _ => return,
            }
        }
        let limit = fetched.as_ref().map(|quota| quota.limit_bytes);
        record_fetch(&mut remote, &space.key, asked_at, fetched);
        if let (Some(limit), Some(remembered)) = (limit, &self.remembered) {
            remembered.put(&space.key, limit).await;
        }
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
        // Under the remote write lock, so that a running lookup of this space
        // cannot install an answer from before the change.
        let space = self
            .active
            .lock()
            .expect("active spaces lock")
            .get(&key)
            .cloned();
        if let Some(space) = space.and_then(|space| space.upgrade()) {
            *space.lookup() = LookupState::Idle;
        }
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

impl SaveLimit<'_> {
    /// The limit to check the write against. Waits only if none is known.
    pub async fn limit(&mut self) -> WriteLimit {
        if let Some(limit) = self.cache.configured_limit(&self.space.key).await {
            return limit;
        }
        if let Some(limit) = self.cache.known_limit(&self.space).await {
            return limit;
        }
        if let Some(limit) = self.answer().await {
            return limit;
        }
        if self.space.is_forgotten() {
            // The space was erased under this write: have it retried.
            return WriteLimit {
                limit: Some(ByteUnit::Byte(0)),
                confirmed: false,
            };
        }
        WriteLimit::confirmed(self.cache.default_limit)
    }

    /// What the quota service says, for a write that the limit it has, not
    /// `confirmed`, would refuse. If this is not `confirmed` either and still
    /// refuses it, ask again. `None` = no answer: it failed lately, or this
    /// write has waited [`FETCH_TIMEOUT`] in all.
    pub async fn answer(&mut self) -> Option<WriteLimit> {
        let mut backing_off = false;
        if let Some(entry) = self.cache.remote.read().await.get(&self.space.key) {
            let answered = !entry.stale && !entry.unconfirmed;
            if let (true, Some(quota)) = (answered, &entry.quota) {
                if Some(entry.fetched_at) >= self.arrived {
                    return Some(WriteLimit::confirmed(Some(quota.limit_bytes.into())));
                }
            }
            let failure = entry.last_failure.map(|failure| failure.elapsed());
            backing_off = failure.is_some_and(|elapsed| elapsed < FAILURE_BACKOFF);
        }
        let mut lookup = if backing_off {
            self.space.running()?
        } else {
            self.cache.look_up(&self.space)?
        };
        lookup.awaited.notify_one();
        let deadline = *self
            .deadline
            .get_or_insert_with(|| tokio::time::Instant::now() + FETCH_TIMEOUT);
        let answer = lookup.answer.wait_for(Option::is_some);
        let answer = (*tokio::time::timeout_at(deadline, answer).await.ok()?.ok()?)?;
        Some(WriteLimit {
            limit: Some(answer.limit?.into()),
            confirmed: Some(answer.asked_at) >= self.arrived,
        })
    }
}

/// Record a fetch outcome. A failure never erases a previously known limit:
/// the old value stays (marked refreshed-at-now, still stale) so writes keep
/// using the last-known limit rather than snapping to the env default.
fn record_fetch(
    remote: &mut HashMap<String, RemoteEntry>,
    key: &str,
    asked_at: Instant,
    fetched: Option<RemoteQuota>,
) {
    let entry = match fetched {
        Some(quota) => RemoteEntry {
            quota: Some(quota),
            fetched_at: asked_at,
            stale: false,
            last_failure: None,
            unconfirmed: false,
        },
        // This also keeps a limit from before the restart. To fall back to the
        // env default there instead, drop `unconfirmed` entries here.
        None => match remote.remove(key).filter(|e| e.quota.is_some()) {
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
    bound_remote(remote, key);
    remote.insert(key.to_string(), entry);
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
        record_fetch(&mut *cache.remote.write().await, &key, Instant::now(), None);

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
        record_fetch(&mut *cache.remote.write().await, &key, Instant::now(), None);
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

        let mut fetch = cache.look_up(&cache.active_space(key.clone())).unwrap();
        accepted_rx.await.expect("fetch reached the server");

        // Invalidate while the fetch is pending, then let the fetch finish.
        assert!(cache.remove_limit(&sid).await);
        release_tx.send(()).ok();
        let answer = fetch.answer.wait_for(Option::is_some).await;
        assert_eq!(answer.expect("fetch task").unwrap().limit, Some(500));
        server.await.expect("server task");

        // The late 500 must not replace the entry or clear its stale mark.
        assert_eq!(cache.remote_entry(&key).await, Some((Some(300), true)));
    }

    #[tokio::test]
    async fn fetch_started_after_removal_is_recorded() {
        let (url, _, release, server) =
            restart_tests::held_service(r#"{"storage_limit_bytes":700}"#, 200).await;
        let cache = QuotaCache::new(Some(ByteUnit::Byte(100)), Some(url));
        let sid = space(1);
        let key = sid.to_string();
        cache.seed_remote(&key, Some(300), false).await;
        cache.remove_limit(&sid).await;
        release.send(()).unwrap();
        let mut fetch = cache.look_up(&cache.active_space(key.clone())).unwrap();
        fetch.answer.wait_for(Option::is_some).await.unwrap();
        server.await.unwrap();
        assert_eq!(cache.remote_entry(&key).await, Some((Some(700), false)));
    }

    #[tokio::test]
    async fn remove_limit_on_unknown_space_is_false() {
        let cache = QuotaCache::new(None, Some(DEAD_URL.into()));
        assert!(!cache.remove_limit(&space(9)).await);
    }
}
