use anyhow::{bail, Context, Result};
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tinycloud_auth::identity::did_principal_matches;
use tinycloud_auth::resource::{Path, SpaceId};
use tinycloud_compute::ComputeConfig;
use tinycloud_core::db::TxError;
use tinycloud_core::hash::Hash;
use tinycloud_core::hlc::{now_ms, HlcStamp, MAX_FUTURE_DRIFT_MS};
use tinycloud_core::host_grant::plain_did;
use tinycloud_core::host_log::{
    blake3_bytes, hash_from_blake3_digest, prune_host_log, sign_peer_pull_ucan,
    upsert_peer_cursor_at, verify_log_chain, verify_restarted_log, ApplyOutcome, AuthLogPayload,
    ComputeBindingLogPayload, HostHead, HostLogEntry, HostLogVerifyError, KvReceiptPayload,
    ReplicatedKvEntry, ReplicatedKvOp, HOST_LOG_KIND_AUTH, HOST_LOG_KIND_COMPUTE,
    HOST_LOG_KIND_HOLD, HOST_LOG_KIND_RECEIPT,
};
use tinycloud_core::keys::StaticSecret;
use tinycloud_core::models::{
    compute_artifact, delegation as delegation_model, peer_cursor, peer_pending_auth,
    space as space_model,
};
use tinycloud_core::registry_admission::{RegistryAdmission, RegistryError};
use tinycloud_core::replication_peers::{self, PeerStatus};
use tinycloud_core::sea_orm::{
    sea_query::OnConflict, ActiveValue, ColumnTrait, DbErr, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect,
};
use tinycloud_core::space_purge_fence::{FenceError, SpaceOperation};
use tinycloud_core::types::Metadata;
use tinycloud_core::{PendingRevocationPrune, ReplicatedAuthDisposition, ReplicatedRevocation};
use tokio::sync::Mutex;

use crate::config::ReplicationConfig;
use crate::egress::{EgressError, EgressPolicy, SendError};
use crate::quota::QuotaCache;
use crate::routes::compute::{
    check_replicated_binding, store_replicated_binding, ReplicatedBindingOutcome,
};
use crate::routes::public::is_public_space;
use crate::{BlockStage, BlockStores, TinyCloud};

#[cfg(test)]
mod log_page_tests;
pub mod peer_token;
pub mod peers;

/// Largest blob a peer serves or pulls through replication.
pub const MAX_REPLICATED_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// How long a Registry v2 peer list for a space is reused.
const PEER_CACHE_TTL: Duration = Duration::from_secs(60);
/// How long a Registry v2 lookup that could not be answered is remembered
/// as "no peers".
const PEER_CACHE_ERROR_TTL: Duration = Duration::from_secs(10);
/// Cached spaces kept at most; expired entries are dropped first.
const PEER_CACHE_MAX_SPACES: usize = 10_000;
/// Registry lookups a sync pass has in flight at once.
const PEER_LOOKUP_CONCURRENCY: usize = 8;
/// Registry lookups one requesting host may cause per window (cache misses).
const ISSUER_LOOKUPS_PER_WINDOW: u32 = 10;
/// Registry lookups all requesting hosts together may cause per window.
const TOTAL_LOOKUPS_PER_WINDOW: u32 = 120;
const LOOKUP_WINDOW: Duration = Duration::from_secs(60);
/// How often the host log retention sweep runs.
const PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Connect timeout of every replication request.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Whole-request timeout of a log page request.
const LOG_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a blob download waits for the response headers or for its next
/// chunk. A download that keeps receiving data has no overall limit.
const BLOB_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// `auth` entries kept for retry per space and peer. When it is full, the
/// peer cursor stops before the next entry that would need a slot, until
/// pending entries apply or run out of retries
/// (`pending_auth_max_attempts`).
const MAX_PENDING_AUTH: usize = 64;
/// Entries asked for per log page.
const PAGE_LIMIT: u64 = 100;
/// Largest log page answer a pull reads. A page past it is asked for again
/// with fewer entries.
const MAX_LOG_PAGE_BYTES: usize = 32 * 1024 * 1024;
/// Largest refusal of a log page a pull reads, and the revocations it applies
/// from one.
const MAX_REFUSAL_BYTES: usize = 1024 * 1024;
const MAX_REFUSAL_REVOCATIONS: usize = 32;
/// How long one pass pulls from a peer whose address came from a peer record.
/// The next pass continues where it stopped.
const PEER_PASS_LIMIT: Duration = Duration::from_secs(2 * 60);
/// How long the entries of one page apply before the owner's permission for
/// the peer is looked up again.
const PEER_RECHECK_INTERVAL: Duration = Duration::from_secs(1);
/// Longest wait between two retries of one pending `auth` entry.
const MAX_PENDING_RETRY_DELAY_SECS: i64 = 600;

/// What a round of pending `auth` retries did.
#[derive(Default)]
struct RetryOutcome {
    applied: usize,
    skipped: usize,
}

/// A replicated value larger than [`MAX_REPLICATED_BLOB_BYTES`].
#[derive(Debug)]
struct BlobTooLarge;

impl std::fmt::Display for BlobTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "replicated value exceeds {MAX_REPLICATED_BLOB_BYTES} bytes"
        )
    }
}

impl std::error::Error for BlobTooLarge {}

/// A log page answer larger than the pull reads.
#[derive(Debug)]
struct LogPageTooLarge;

impl std::fmt::Display for LogPageTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer log page is larger than this node reads")
    }
}

impl std::error::Error for LogPageTooLarge {}

/// The body of `resp`, or [`LogPageTooLarge`] past `limit` bytes.
async fn read_log_page_body(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    if resp.content_length().is_some_and(|len| len > limit as u64) {
        return Err(LogPageTooLarge.into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("failed reading the peer log answer")?
    {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(LogPageTooLarge.into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The log page in `body`, with no more than the `limit` entries asked for.
fn parse_log_page(body: &[u8], limit: u64) -> Result<LogResponse> {
    let page: LogResponse =
        serde_json::from_slice(body).context("invalid peer log JSON response")?;
    if page.entries.len() as u64 > limit {
        bail!("peer log page has more than the {limit} entries asked for");
    }
    Ok(page)
}

/// Ask `fetch` for a page of `limit` entries, and for fewer while the answer
/// is larger than this node reads. Also returns how many were asked for.
async fn fitting_log_page<T, F, Fut>(mut limit: u64, fetch: F) -> Result<(u64, T)>
where
    F: Fn(u64) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    loop {
        match fetch(limit).await {
            Err(err) if limit > 1 && err.is::<LogPageTooLarge>() => limit = (limit / 10).max(1),
            page => return Ok((limit, page?)),
        }
    }
}

/// How many entries to ask for after a page of `asked` entries came in
/// `bytes`: more again once ten times as many should fit.
fn next_page_limit(asked: u64, bytes: usize) -> u64 {
    if bytes <= MAX_LOG_PAGE_BYTES / 10 {
        asked.saturating_mul(10).min(PAGE_LIMIT)
    } else {
        asked
    }
}

/// What applying a page's `auth` entries left to do.
#[derive(Default)]
struct AuthIngest {
    applied: usize,
    skipped: usize,
    /// Revocations kept until the delegation they wait for is stored.
    kept: usize,
    /// Entries whose target, parent or space has not arrived yet.
    retry: Vec<(i64, AuthLogPayload)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadResponse {
    pub head: Option<HostHead>,
}

/// Signed bytes of a delegation or revocation named by an `auth` log entry.
/// The puller checks them against the entry's `object_id_hex`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogAuthObject {
    pub auth_kind: String,
    pub cid: String,
    pub raw_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogResponse {
    /// Head signed for the page's last entry; for an empty page, the log's
    /// current head.
    pub head: Option<HostHead>,
    pub entries: Vec<HostLogEntry>,
    pub auth_objects: Vec<LogAuthObject>,
}

/// Refusal of a log page to a host whose approval the owner revoked: the
/// signed revocations, so that host learns of them.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokedResponse {
    pub revocations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSyncOutcome {
    pub peer_did: String,
    pub peer_url: String,
    pub fetched: usize,
    pub applied: usize,
    pub deferred: usize,
    /// `auth` entries whose object could not be applied here and was skipped.
    #[serde(default)]
    pub skipped: usize,
    /// Delegations and revocations among `applied`.
    #[serde(default)]
    pub auth_applied: usize,
    pub last_host_seq: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSpaceReport {
    pub space: String,
    pub peers: Vec<PeerSyncOutcome>,
    /// The space was purged here; nothing is pulled for it.
    #[serde(default)]
    pub purged: bool,
}

/// Whether a requesting host may pull a space's log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerAuthorization {
    Authorized,
    Denied,
    /// The owner revoked the host's approval. Holds the signed revocations.
    Revoked(Vec<Vec<u8>>),
    /// The answer needs a Registry v2 lookup and the requester spent its
    /// lookup budget.
    RateLimited,
}

/// Pull-based symmetric multi-host KV + auth replicator.
#[derive(Clone)]
pub struct Replicator {
    inner: Arc<ReplicatorInner>,
}

/// Where a peer is reached, and who said so.
#[derive(Clone, Debug)]
pub struct PeerAddress {
    url: String,
    /// The address came from a peer record, not from this node's
    /// configuration or the node registry: it is checked before every use.
    recorded: bool,
}

impl PeerAddress {
    fn trusted(url: &str) -> Self {
        Self {
            url: url.trim_end_matches('/').to_string(),
            recorded: false,
        }
    }

    fn recorded(url: &str) -> Self {
        Self {
            url: url.trim_end_matches('/').to_string(),
            recorded: true,
        }
    }
}

impl std::fmt::Display for PeerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.url)
    }
}

struct CachedPeers {
    expires: Instant,
    peers: Vec<(String, String)>,
}

#[derive(Default)]
struct LookupBudget {
    window_start: Option<Instant>,
    total: u32,
    per_issuer: HashMap<String, u32>,
}

impl LookupBudget {
    /// Spend one lookup for `issuer`; `false` when its or the total budget
    /// for the current window is used up.
    fn try_spend(&mut self, issuer: &str, now: Instant) -> bool {
        if self
            .window_start
            .is_none_or(|start| now.duration_since(start) >= LOOKUP_WINDOW)
        {
            self.window_start = Some(now);
            self.total = 0;
            self.per_issuer.clear();
        }
        if self.total >= TOTAL_LOOKUPS_PER_WINDOW {
            return false;
        }
        let spent = self.per_issuer.entry(issuer.to_string()).or_insert(0);
        if *spent >= ISSUER_LOOKUPS_PER_WINDOW {
            return false;
        }
        *spent += 1;
        self.total += 1;
        true
    }
}

/// The limits of the spaces hosted here, as their users have them.
struct SpaceLimits {
    quota: QuotaCache,
    public_space_bytes: u64,
    compute: ComputeConfig,
}

struct ReplicatorInner {
    tinycloud: TinyCloud,
    staging: BlockStage,
    config: ReplicationConfig,
    registry: Option<Arc<RegistryAdmission>>,
    client: reqwest::Client,
    space_locks: Mutex<HashMap<SpaceId, Arc<Mutex<()>>>>,
    peer_cache: Mutex<HashMap<SpaceId, CachedPeers>>,
    lookup_budget: Mutex<LookupBudget>,
    /// Remembered peers that did not answer, by space and DID, and when to
    /// try them again.
    peer_backoff: Mutex<HashMap<peers::PeerKey, peers::Backoff>>,
    /// New peer records per space and approved DID.
    register_budget: Mutex<peers::RegisterBudget>,
    /// `None` only without [`Replicator::with_space_limits`].
    space_limits: Option<SpaceLimits>,
    egress: Arc<EgressPolicy>,
    /// `replication.public_url`, checked and normalized.
    public_url: Option<String>,
}

impl Replicator {
    pub fn new(
        tinycloud: TinyCloud,
        staging: BlockStage,
        config: ReplicationConfig,
        egress: Arc<EgressPolicy>,
    ) -> Result<Self> {
        let public_url = config
            .public_url
            .as_deref()
            .map(|url| peers::normalize_peer_url(url, config.allow_private_peer_addresses))
            .transpose()
            .map_err(|message| anyhow::anyhow!("invalid replication.public_url: {message}"))?;
        let registry = if let Some(existing) = tinycloud.registry_admission() {
            Some(existing.clone())
        } else if let Some(url) = config.registry_url.as_deref() {
            let admission =
                RegistryAdmission::new(url, tinycloud.host_signer().host_did().to_owned())
                    .context("invalid replication.registry_url")?;
            Some(Arc::new(admission))
        } else {
            None
        };
        if config.enabled {
            let unused = config.peers.iter().filter(|peer| peer.spaces.is_empty());
            let unused = unused.count();
            if unused > 0 {
                tracing::info!(
                    peers = unused,
                    "replication peers have no spaces; list space IDs or \"*\" to replicate with them"
                );
            }
        }
        // No whole-request timeout: log requests set their own, and a blob
        // download is bounded by how long it waits for its next chunk.
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .context("failed to build replicator HTTP client")?;
        Ok(Self {
            inner: Arc::new(ReplicatorInner {
                tinycloud,
                staging,
                config,
                registry,
                client,
                space_locks: Mutex::new(HashMap::new()),
                peer_cache: Mutex::new(HashMap::new()),
                lookup_budget: Mutex::new(LookupBudget::default()),
                peer_backoff: Mutex::new(HashMap::new()),
                register_budget: Mutex::new(peers::RegisterBudget::default()),
                space_limits: None,
                egress,
                public_url,
            }),
        })
    }

    /// Keep what peers send within the limits of each space. Called once,
    /// before the replicator is shared.
    pub fn with_space_limits(
        mut self,
        quota: QuotaCache,
        public_space_bytes: u64,
        compute: ComputeConfig,
    ) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect("the replicator is not shared yet");
        inner.space_limits = Some(SpaceLimits {
            quota,
            public_space_bytes,
            compute,
        });
        self
    }

    /// Refuse `size` more bytes for `space` when they pass its limit.
    async fn check_storage(&self, space: &SpaceId, size: u64) -> Result<()> {
        let Some(limits) = &self.inner.space_limits else {
            return Ok(());
        };
        let limit = if is_public_space(space) {
            limits.public_space_bytes
        } else {
            match limits.quota.get_limit(space).await {
                Some(limit) => limit.as_u64(),
                None => return Ok(()),
            }
        };
        let used = self
            .inner
            .tinycloud
            .store_size_or_init(space)
            .await
            .map_err(|_| anyhow::anyhow!("failed reading the space's storage size"))?
            .unwrap_or(0);
        if used.saturating_add(size) > limit {
            bail!("the space reached its storage limit on this node");
        }
        Ok(())
    }

    pub fn config(&self) -> &ReplicationConfig {
        &self.inner.config
    }

    pub fn registry(&self) -> Option<&Arc<RegistryAdmission>> {
        self.inner.registry.as_ref()
    }

    /// Registry v2 peers of `space`, cached for [`PEER_CACHE_TTL`]. A cache
    /// miss on behalf of a requesting host (`issuer`) spends from its lookup
    /// budget; `None` when that budget is used up.
    async fn registry_peers(
        &self,
        space: &SpaceId,
        issuer: Option<&str>,
    ) -> Option<Vec<(String, String)>> {
        let Some(reg) = &self.inner.registry else {
            return Some(Vec::new());
        };
        let now = Instant::now();
        if let Some(cached) = self.inner.peer_cache.lock().await.get(space) {
            if cached.expires > now {
                return Some(cached.peers.clone());
            }
        }
        if let Some(issuer) = issuer {
            if !self.inner.lookup_budget.lock().await.try_spend(issuer, now) {
                return None;
            }
        }
        let (peers, ttl) = match reg.space_peers(space).await {
            Ok(peers) => (peers, PEER_CACHE_TTL),
            // The owner has no record: the space has no other hosts, which
            // is as settled an answer as a record that lists none.
            Err(RegistryError::Denied) => (Vec::new(), PEER_CACHE_TTL),
            Err(RegistryError::Unavailable) => (Vec::new(), PEER_CACHE_ERROR_TTL),
        };
        let mut cache = self.inner.peer_cache.lock().await;
        if cache.len() >= PEER_CACHE_MAX_SPACES {
            let now = Instant::now();
            cache.retain(|_, cached| cached.expires > now);
            if cache.len() >= PEER_CACHE_MAX_SPACES {
                cache.clear();
            }
        }
        cache.insert(
            space.clone(),
            CachedPeers {
                expires: Instant::now() + ttl,
                peers: peers.clone(),
            },
        );
        Some(peers)
    }

    /// Whether the node registry's record for `space` lists this node as
    /// one of its hosts; `None` when no registry is configured. The answer
    /// comes from the peer cache, so a change to the owner's record is seen
    /// within [`PEER_CACHE_TTL`]. A lookup that cannot be answered counts as
    /// not listed.
    pub async fn registry_lists_this_node(&self, space: &SpaceId) -> Option<bool> {
        self.inner.registry.as_ref()?;
        let self_did = self.inner.tinycloud.host_signer().host_did();
        let peers = self.registry_peers(space, None).await.unwrap_or_default();
        Some(
            peers
                .iter()
                .any(|(did, _)| did_principal_matches(did, self_did)),
        )
    }

    /// The signed revocations when the owner of `space` revoked their
    /// approval of `peer_did` as a host and gave no other. This wins over a
    /// static peer entry and over the registry. An answer that cannot be read
    /// counts as revoked.
    async fn revoked_approval(&self, space: &SpaceId, peer_did: &str) -> Option<Vec<Vec<u8>>> {
        self.inner
            .tinycloud
            .revoked_host_approval(space, peer_did)
            .await
            .unwrap_or_else(|_| {
                tracing::info!("could not read host approvals");
                Some(Vec::new())
            })
    }

    /// Check whether `peer_did` holds a host delegation for `space`, is a
    /// static peer for it, or is registered for it in Registry v2. A peer the
    /// owner blocked is refused before any of these, and a peer whose host
    /// delegation was revoked needs a new one. A host delegation alone is not
    /// enough while `require_peer_approval` is on and the owner has not
    /// accepted the peer.
    pub async fn is_authorized_peer_for_space(
        &self,
        space: &SpaceId,
        peer_did: &str,
    ) -> PeerAuthorization {
        let space_str = space.to_string();
        let db = self.inner.tinycloud.connection();
        let blocked = match replication_peers::blocked(db, &space_str).await {
            Ok(blocked) => blocked,
            // A block that cannot be read must not be passed over.
            Err(err) => {
                tracing::info!(kind = failure_kind(&err), "peer record lookup failed");
                return PeerAuthorization::Denied;
            }
        };
        if blocked.contains(peer_did) {
            return PeerAuthorization::Denied;
        }
        let grant = self
            .inner
            .tinycloud
            .usable_host_grant(space, peer_did, &blocked)
            .await;
        if let Ok(Some(grant)) = grant {
            if self
                .admit_approved_host(space, peer_did, grant.approved_did())
                .await
            {
                return PeerAuthorization::Authorized;
            }
        }
        if let Some(revocations) = self.revoked_approval(space, peer_did).await {
            return PeerAuthorization::Revoked(revocations);
        }
        if self
            .inner
            .config
            .peers
            .iter()
            .any(|peer| did_principal_matches(&peer.did, peer_did) && peer.covers(&space_str))
        {
            return PeerAuthorization::Authorized;
        }
        if self.inner.registry.is_none() {
            return PeerAuthorization::Denied;
        }
        match self.registry_peers(space, Some(peer_did)).await {
            None => PeerAuthorization::RateLimited,
            Some(peers)
                if peers
                    .iter()
                    .any(|(did, _)| did_principal_matches(did, peer_did)) =>
            {
                PeerAuthorization::Authorized
            }
            Some(_) => PeerAuthorization::Denied,
        }
    }

    async fn space_lock(&self, space: &SpaceId) -> Arc<Mutex<()>> {
        let mut guard = self.inner.space_locks.lock().await;
        guard
            .entry(space.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn discover_peers(&self, space: &SpaceId) -> Vec<(String, PeerAddress)> {
        let self_did = self.inner.tinycloud.host_signer().host_did();
        let space_str = space.to_string();
        let mut peers: BTreeMap<String, PeerAddress> = BTreeMap::new();

        let db = self.inner.tinycloud.connection();
        let records = match replication_peers::list(db, &space_str).await {
            Ok(records) => records,
            Err(err) => {
                let kind = failure_kind(&err);
                tracing::info!(kind, "peer records could not be read; nothing is pulled");
                return Vec::new();
            }
        };
        let blocked: HashSet<String> = records
            .iter()
            .filter(|record| record.peer_status() == PeerStatus::Blocked)
            .map(|record| record.peer_did.clone())
            .collect();
        peers.extend(self.recorded_peers(space, &records, &blocked).await);

        for (did, url) in self.registry_peers(space, None).await.unwrap_or_default() {
            if !did_principal_matches(&did, self_did) && !url.is_empty() {
                peers.insert(did, PeerAddress::trusted(&url));
            }
        }

        for peer in &self.inner.config.peers {
            if peer.did.is_empty()
                || peer.url.is_empty()
                || did_principal_matches(&peer.did, self_did)
            {
                continue;
            }
            if peer.covers(&space_str) {
                peers.insert(peer.did.clone(), PeerAddress::trusted(&peer.url));
            }
        }

        peers.retain(|did, _| !blocked.contains(plain_did(did)));
        let mut discovered = Vec::with_capacity(peers.len());
        for (did, address) in peers {
            if self.revoked_approval(space, &did).await.is_none() {
                discovered.push((did, address));
            }
        }
        discovered
    }

    pub async fn sync_space_once(&self, space: &SpaceId) -> Result<SyncSpaceReport> {
        let peers = self.discover_peers(space).await;
        self.sync_space_with(space, peers).await
    }

    async fn sync_space_with(
        &self,
        space: &SpaceId,
        peers: Vec<(String, PeerAddress)>,
    ) -> Result<SyncSpaceReport> {
        let lock = self.space_lock(space).await;
        let _guard = lock.lock().await;
        if self.space_purged(space).await? {
            return Ok(SyncSpaceReport {
                space: space.to_string(),
                peers: Vec::new(),
                purged: true,
            });
        }
        let mut outcomes = Vec::with_capacity(peers.len());
        for (peer_did, peer_url) in &peers {
            let outcome = match self.sync_peer_space(space, peer_did, peer_url).await {
                Ok(o) => o,
                Err(err) => PeerSyncOutcome {
                    peer_did: peer_did.clone(),
                    peer_url: peer_url.to_string(),
                    fetched: 0,
                    applied: 0,
                    deferred: 0,
                    skipped: 0,
                    auth_applied: 0,
                    last_host_seq: 0,
                    error: Some(sync_failure(peer_url, &err)),
                },
            };
            outcomes.push(outcome);
        }
        // A delegation or revocation that applied in this pass can be what
        // pending entries were waiting for: retry them all once more now,
        // whatever their backoff.
        if outcomes.iter().any(|outcome| outcome.auth_applied > 0) {
            for (outcome, (_, peer_url)) in outcomes
                .iter_mut()
                .zip(&peers)
                .filter(|(outcome, _)| outcome.error.is_none())
            {
                match self
                    .retry_pending_auth(space, &outcome.peer_did, peer_url, true)
                    .await
                {
                    Ok(retried) => {
                        outcome.applied += retried.applied;
                        outcome.auth_applied += retried.applied;
                        outcome.skipped += retried.skipped;
                    }
                    Err(err) => outcome.error = Some(sync_failure(peer_url, &err)),
                }
            }
        }
        Ok(SyncSpaceReport {
            space: space.to_string(),
            peers: outcomes,
            purged: false,
        })
    }

    /// Whether `space` was purged here. A purged space is never pulled
    /// again.
    async fn space_purged(&self, space: &SpaceId) -> Result<bool> {
        let Some(fence) = self.inner.tinycloud.space_purge_fence() else {
            return Ok(false);
        };
        match fence.probe(self.inner.tinycloud.connection(), space).await {
            Ok(probe) => Ok(probe.fenced),
            Err(err) => bail!("space lifecycle unavailable: {err}"),
        }
    }

    /// Admit a replicated write to `space` through its purge fence: a purge
    /// waits for the returned operation, and a purged space is refused.
    async fn admit_space(&self, space: &SpaceId) -> Result<Option<SpaceOperation>> {
        let Some(fence) = self.inner.tinycloud.space_purge_fence() else {
            return Ok(None);
        };
        match fence.admit(self.inner.tinycloud.connection(), space).await {
            Ok(operation) => Ok(Some(operation)),
            Err(FenceError::Deleted) => bail!("space was purged on this node"),
            Err(err) => bail!("space lifecycle unavailable: {err}"),
        }
    }

    /// Spaces that can have configured peers: those a static peer lists, and,
    /// when a static peer takes every space (`"*"`) or a registry is configured,
    /// the spaces hosted here and those already pulled.
    async fn candidate_spaces(&self) -> Result<BTreeSet<SpaceId>> {
        let mut spaces: BTreeSet<SpaceId> = BTreeSet::new();
        for peer in &self.inner.config.peers {
            for space_str in &peer.spaces {
                if let Ok(parsed) = space_str.parse::<SpaceId>() {
                    spaces.insert(parsed);
                }
            }
        }
        let open_ended = self.inner.registry.is_some()
            || self.inner.config.peers.iter().any(|peer| peer.all_spaces());
        if open_ended {
            let conn = self.inner.tinycloud.connection();
            for row in space_model::Entity::find().all(conn).await? {
                spaces.insert(row.id.0);
            }
            for cursor in peer_cursor::Entity::find().all(conn).await? {
                if let Ok(parsed) = cursor.space.parse::<SpaceId>() {
                    spaces.insert(parsed);
                }
            }
        }
        Ok(spaces)
    }

    /// One pass over every space and peer.
    pub async fn sync_all_once(&self) -> Result<Vec<SyncSpaceReport>> {
        let mut reports = self.sync_configured_once().await?;
        reports.extend(self.sync_recorded_once().await?);
        Ok(reports)
    }

    /// One pass over the peers from this node's configuration and the node
    /// registry.
    async fn sync_configured_once(&self) -> Result<Vec<SyncSpaceReport>> {
        let spaces = self.candidate_spaces().await?;
        // Peers are looked up a few spaces at a time, in space order, so a
        // pass over many spaces is not one registry round trip per space.
        let mut lookups = stream::iter(spaces)
            .map(|space| async move {
                let mut peers = self.discover_peers(&space).await;
                peers.retain(|(_, address)| !address.recorded);
                (space, peers)
            })
            .buffered(PEER_LOOKUP_CONCURRENCY);
        let mut reports = Vec::new();
        while let Some((space, peers)) = lookups.next().await {
            if peers.is_empty() {
                continue;
            }
            match self.sync_space_with(&space, peers).await {
                Ok(report) => reports.push(report),
                Err(err) => {
                    let kind = failure_kind(err.as_ref());
                    tracing::info!(kind, "host-replicator space pass failed");
                }
            }
        }
        Ok(reports)
    }

    /// Delete host log entries older than `log_retention_days` (never each
    /// log's newest). No-op when retention is `0`.
    pub async fn prune_once(&self) -> Result<u64> {
        let days = self.inner.config.log_retention_days;
        if days == 0 {
            return Ok(0);
        }
        let retention_ms =
            i64::try_from(days.saturating_mul(24 * 60 * 60 * 1000)).unwrap_or(i64::MAX);
        let cutoff = now_ms().saturating_sub(retention_ms);
        Ok(prune_host_log(self.inner.tinycloud.connection(), cutoff).await?)
    }

    /// Delete kept revocations (`pending_revocation`) older than
    /// `pending_revocation_max_age_days`, or all of them when
    /// `keep_pending_revocations` is off.
    pub async fn prune_pending_revocations_once(&self) -> Result<PendingRevocationPrune> {
        let config = &self.inner.config;
        let cutoff = config.keep_pending_revocations.then(|| {
            let days = config.pending_revocation_max_age_days.max(1);
            let age = i64::try_from(days.saturating_mul(24 * 60 * 60)).unwrap_or(i64::MAX);
            OffsetDateTime::now_utc()
                .checked_sub(time::Duration::seconds(age))
                .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        });
        Ok(self
            .inner
            .tinycloud
            .prune_pending_revocations(cutoff)
            .await?)
    }

    pub async fn run_loop(&self, mut shutdown: rocket::Shutdown) {
        let period = Duration::from_millis(self.inner.config.poll_interval_ms.max(50));
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut prune = tokio::time::interval(PRUNE_INTERVAL);
        prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(err) = self.sync_configured_once().await {
                        let kind = failure_kind(err.as_ref());
                        tracing::info!(kind, "host-replicator sync pass failed");
                    }
                }
                _ = prune.tick() => {
                    match self.prune_once().await {
                        Ok(0) => {}
                        Ok(removed) => tracing::info!(removed, "host log entries pruned"),
                        Err(err) => {
                            let kind = failure_kind(err.as_ref());
                            tracing::info!(kind, "host log pruning failed");
                        }
                    }
                    match self.prune_pending_revocations_once().await {
                        Ok(prune) if prune.removed > 0 => tracing::info!(
                            removed = prune.removed,
                            remaining = prune.remaining,
                            "kept revocations pruned"
                        ),
                        Ok(_) => {}
                        Err(err) => {
                            let kind = failure_kind(err.as_ref());
                            tracing::info!(kind, "kept revocation pruning failed");
                        }
                    }
                }
                _ = &mut shutdown => break,
            }
        }
    }

    async fn sync_peer_space(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &PeerAddress,
    ) -> Result<PeerSyncOutcome> {
        let conn = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let stored = peer_cursor::Entity::find_by_id((space_str.clone(), peer_did.to_string()))
            .one(conn)
            .await?;
        // The last entry hash verified for this peer anchors the next page.
        // A cursor without one (written before it was recorded) starts over:
        // applying a pulled entry twice is a no-op.
        let (mut cursor, mut anchor, mut cursor_stamp) = match stored {
            Some(row) if row.last_host_seq > 0 => {
                match row
                    .last_entry_hash
                    .as_deref()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                {
                    Some(hash) => {
                        let stamp = row.last_stamp_l.zip(
                            row.last_stamp_c
                                .and_then(|counter| u32::try_from(counter).ok()),
                        );
                        (row.last_host_seq, Some(hash), stamp)
                    }
                    None => (0, None, None),
                }
            }
            _ => (0, None, None),
        };

        let mut total_fetched = 0usize;
        let mut total_applied = 0usize;
        let mut total_auth_applied = 0usize;
        let mut total_deferred = 0usize;
        let mut total_skipped = 0usize;

        let retried = self
            .retry_pending_auth(space, peer_did, peer_url, false)
            .await?;
        total_applied += retried.applied;
        total_auth_applied += retried.applied;
        total_skipped += retried.skipped;

        let mut restarted = false;
        let mut page_limit = PAGE_LIMIT;
        // Any owner can add a recorded peer: a slow one gets its turn, not
        // the whole time. The cursor keeps what it brought.
        let deadline = peer_url.recorded.then(|| Instant::now() + PEER_PASS_LIMIT);
        let time_is_up = || deadline.is_some_and(|deadline| Instant::now() >= deadline);
        loop {
            if total_fetched > 0 && time_is_up() {
                break;
            }
            let (mut asked, page) = fitting_log_page(page_limit, |limit| {
                self.fetch_log_page(space, peer_did, peer_url, cursor, limit)
            })
            .await?;
            let Some((log_page, bytes)) = page else {
                tracing::info!(
                    after_seq = cursor,
                    "peer pruned the host log entries this node still needs; \
                     replication from it stays behind until resynced"
                );
                bail!("peer log pruned after host_seq {cursor}");
            };
            page_limit = next_page_limit(asked, bytes);

            // The whole page must chain from the verified anchor to a head
            // the peer signed for its last entry before any of it applies.
            let log_page = match verify_log_chain(
                &space_str,
                peer_did,
                cursor,
                anchor,
                &log_page.entries,
                log_page.head.as_ref(),
            ) {
                Ok(()) => log_page,
                Err(err) if !restarted && restart_suspected(&err, cursor, &log_page) => {
                    // The peer may have purged the space and started its log
                    // again. Nothing is reset unless the start of that new
                    // log verifies against its signed head and is newer than
                    // what was pulled.
                    let (fresh_asked, fresh) = self
                        .verified_restarted_log(
                            space,
                            peer_did,
                            peer_url,
                            cursor,
                            anchor,
                            cursor_stamp,
                        )
                        .await
                        .map_err(|restart_err| {
                            anyhow::Error::new(err)
                                .context(format!("peer log verification failed ({restart_err:#})"))
                        })?;
                    tracing::info!(
                        previous_host_seq = cursor,
                        "peer host log was started again; pulling it from the beginning"
                    );
                    let _operation = self.admit_space(space).await?;
                    peer_pending_auth::Entity::delete_many()
                        .filter(peer_pending_auth::Column::Space.eq(space_str.as_str()))
                        .filter(peer_pending_auth::Column::PeerDid.eq(peer_did))
                        .exec(conn)
                        .await?;
                    upsert_peer_cursor_at(conn, &space_str, peer_did, &peer_url.url, 0, None, None)
                        .await?;
                    cursor = 0;
                    anchor = None;
                    cursor_stamp = None;
                    restarted = true;
                    asked = fresh_asked;
                    page_limit = fresh_asked;
                    fresh
                }
                Err(err) => {
                    return Err(anyhow::Error::new(err).context("peer log verification failed"));
                }
            };

            if log_page.entries.is_empty() {
                break;
            }
            total_fetched += log_page.entries.len();

            // The owner may have blocked or cancelled the peer while it
            // answered. Nothing it sent applies after that.
            self.check_still_a_peer(space, peer_did, peer_url).await?;
            let mut checked = Instant::now();
            let ingest = self
                .ingest_auth_objects(space, peer_url, &log_page.entries, &log_page.auth_objects)
                .await?;
            total_applied += ingest.applied;
            total_auth_applied += ingest.applied;
            total_skipped += ingest.skipped;
            if ingest.applied > 0 {
                // The page may have carried the owner's cancellation.
                self.check_still_a_peer(space, peer_did, peer_url).await?;
                checked = Instant::now();
            }
            // Entries that can still apply are kept for a later pass; with
            // no room left, the cursor stops before the first that does not
            // fit.
            let hold_at = self
                .record_pending_auth(space, peer_did, ingest.retry)
                .await?;

            let mut advance_to = cursor;
            let mut advance_hash = anchor;
            let mut advance_stamp = cursor_stamp;
            let mut stop = false;
            let mut failure = None;

            for entry in &log_page.entries {
                if hold_at.is_some_and(|seq| entry.host_seq >= seq) {
                    tracing::info!(
                        host_seq = entry.host_seq,
                        "replication from this peer waits for its pending auth entries"
                    );
                    stop = true;
                    break;
                }
                if time_is_up() {
                    stop = true;
                    break;
                }
                if checked.elapsed() >= PEER_RECHECK_INTERVAL {
                    if let Err(err) = self.check_still_a_peer(space, peer_did, peer_url).await {
                        failure = Some(err);
                        break;
                    }
                    checked = Instant::now();
                }
                match entry.kind.as_str() {
                    HOST_LOG_KIND_AUTH | HOST_LOG_KIND_HOLD => {
                        advance_to = entry.host_seq;
                        advance_hash = Some(entry.entry_hash);
                        advance_stamp = Some(stamp_key(&entry.stamp));
                    }
                    HOST_LOG_KIND_RECEIPT => {
                        let outcome =
                            match serde_json::from_str::<KvReceiptPayload>(&entry.payload_json) {
                                Ok(receipt) => {
                                    self.apply_receipt(space, entry, receipt, peer_did, peer_url)
                                        .await
                                }
                                Err(err) => {
                                    Err(anyhow::Error::new(err)
                                        .context("malformed KV receipt payload"))
                                }
                            };
                        match outcome {
                            Ok(ApplyOutcome::DeferredClockAhead) => {
                                // Info level until the log schema registers a
                                // replication event_code for warn lines.
                                tracing::info!(
                                    host_seq = entry.host_seq,
                                    entry_stamp_ms = entry.stamp.l,
                                    max_future_drift_ms = MAX_FUTURE_DRIFT_MS,
                                    "peer log entry is stamped ahead of this node's clock; \
                                     replication from this peer waits until the clock catches up"
                                );
                                total_deferred += 1;
                                stop = true;
                                break;
                            }
                            Ok(ApplyOutcome::Applied { .. } | ApplyOutcome::AlreadyApplied) => {
                                advance_to = entry.host_seq;
                                advance_hash = Some(entry.entry_hash);
                                advance_stamp = Some(stamp_key(&entry.stamp));
                                total_applied += 1;
                            }
                            Err(err) if err.downcast_ref::<BlobTooLarge>().is_some() => {
                                tracing::info!(
                                    host_seq = entry.host_seq,
                                    max_bytes = MAX_REPLICATED_BLOB_BYTES,
                                    "skipping replicated KV value larger than this node pulls"
                                );
                                advance_to = entry.host_seq;
                                advance_hash = Some(entry.entry_hash);
                                advance_stamp = Some(stamp_key(&entry.stamp));
                                total_skipped += 1;
                            }
                            Err(err) => {
                                failure = Some(err.context(format!(
                                    "failed applying peer log entry {}",
                                    entry.host_seq
                                )));
                                break;
                            }
                        }
                    }
                    HOST_LOG_KIND_COMPUTE => {
                        match self
                            .apply_compute_entry(space, entry, peer_did, peer_url)
                            .await
                        {
                            Ok(ComputeEntryOutcome::DeferredClockAhead) => {
                                tracing::info!(
                                    host_seq = entry.host_seq,
                                    entry_stamp_ms = entry.stamp.l,
                                    max_future_drift_ms = MAX_FUTURE_DRIFT_MS,
                                    "peer log entry is stamped ahead of this node's clock; \
                                     replication from this peer waits until the clock catches up"
                                );
                                total_deferred += 1;
                                stop = true;
                                break;
                            }
                            Ok(outcome) => {
                                advance_to = entry.host_seq;
                                advance_hash = Some(entry.entry_hash);
                                advance_stamp = Some(stamp_key(&entry.stamp));
                                if outcome == ComputeEntryOutcome::Applied {
                                    total_applied += 1;
                                } else {
                                    total_skipped += 1;
                                }
                            }
                            Err(err) => {
                                failure = Some(err.context(format!(
                                    "failed applying peer log entry {}",
                                    entry.host_seq
                                )));
                                break;
                            }
                        }
                    }
                    other => {
                        failure = Some(anyhow::anyhow!(
                            "unknown host log entry kind {other} at {}",
                            entry.host_seq
                        ));
                        break;
                    }
                }
            }

            // Keep what applied even when a later entry of the page failed.
            if advance_to > cursor {
                let _operation = self.admit_space(space).await?;
                upsert_peer_cursor_at(
                    conn,
                    &space_str,
                    peer_did,
                    &peer_url.url,
                    advance_to,
                    advance_hash,
                    advance_stamp,
                )
                .await?;
                cursor = advance_to;
                anchor = advance_hash;
                cursor_stamp = advance_stamp;
            }
            if let Some(err) = failure {
                return Err(err);
            }

            if stop || (log_page.entries.len() as u64) < asked {
                break;
            }
        }

        Ok(PeerSyncOutcome {
            peer_did: peer_did.to_string(),
            peer_url: peer_url.to_string(),
            fetched: total_fetched,
            applied: total_applied,
            deferred: total_deferred,
            skipped: total_skipped,
            auth_applied: total_auth_applied,
            last_host_seq: cursor,
            error: None,
        })
    }

    /// One page of the peer's log for `space` after `after_seq`, with its size
    /// in bytes; `None` when the peer pruned the entries after it.
    async fn fetch_log_page(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &PeerAddress,
        after_seq: i64,
        limit: u64,
    ) -> Result<Option<(LogResponse, usize)>> {
        let token = sign_peer_pull_ucan(self.inner.tinycloud.host_signer(), peer_did, space, 60)
            .map_err(|e| anyhow::anyhow!(e))?;
        let path = format!("/replication/spaces/{space}/log?after_seq={after_seq}&limit={limit}");
        let resp = self
            .peer_get(peer_url, &path, &token, Some(LOG_REQUEST_TIMEOUT))
            .await?;
        if resp.status() == reqwest::StatusCode::GONE {
            return Ok(None);
        }
        if resp.status() == reqwest::StatusCode::FORBIDDEN {
            let body = read_log_page_body(resp, MAX_REFUSAL_BYTES).await?;
            self.apply_refusal(&body).await?;
            bail!("peer log HTTP 403 Forbidden");
        }
        if !resp.status().is_success() {
            bail!("peer log HTTP {}", resp.status());
        }
        let body = read_log_page_body(resp, MAX_LOG_PAGE_BYTES).await?;
        Ok(Some((parse_log_page(&body, limit)?, body.len())))
    }

    /// Apply the revocations a peer's refusal names: they ended this node's
    /// approval, and it gets no log entry with them any more. Each is checked
    /// like one from the log. An answer without any is an ordinary refusal.
    async fn apply_refusal(&self, body: &[u8]) -> Result<()> {
        let Ok(refusal) = serde_json::from_slice::<RevokedResponse>(body) else {
            return Ok(());
        };
        let tinycloud = &self.inner.tinycloud;
        for raw in refusal.revocations.iter().take(MAX_REFUSAL_REVOCATIONS) {
            let Ok(bytes) = base64::decode_config(raw, base64::URL_SAFE_NO_PAD) else {
                continue;
            };
            let id = tinycloud_core::hash::hash(&bytes);
            let stored = tinycloud.load_auth_object_bytes("revocation", id).await?;
            if stored.is_some() {
                continue;
            }
            match tinycloud.apply_replicated_revocation(&bytes).await {
                Ok(_) => tracing::info!("applied a revocation of this node's approval"),
                Err(_) => tracing::info!("revocation in a peer's refusal not applied"),
            }
        }
        Ok(())
    }

    /// The first page of a log the peer started again for `space`, verified
    /// from its start to the head the peer signed for it, and newer than the
    /// entry this node last verified from the peer.
    async fn verified_restarted_log(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &PeerAddress,
        cursor: i64,
        anchor: Option<[u8; 32]>,
        cursor_stamp: Option<(i64, u32)>,
    ) -> Result<(u64, LogResponse)> {
        let (Some(anchor), Some(stamp)) = (anchor, cursor_stamp) else {
            bail!("no verified entry stamp recorded for this peer to compare a new log with");
        };
        let (asked, page) = fitting_log_page(PAGE_LIMIT, |limit| {
            self.fetch_log_page(space, peer_did, peer_url, 0, limit)
        })
        .await?;
        let (page, _) = page.context("peer pruned the start of its log")?;
        verify_restarted_log(
            &space.to_string(),
            peer_did,
            cursor,
            anchor,
            stamp,
            &page.entries,
            page.head.as_ref(),
        )?;
        Ok((asked, page))
    }

    /// Apply the delegations and revocations a verified page's `auth`
    /// entries name. An object that can never apply here (missing, not
    /// matching its entry, or refused for good) is logged and skipped; one
    /// whose target, parent or space has not arrived yet is returned for a
    /// later retry. A storage failure fails the page.
    async fn ingest_auth_objects(
        &self,
        space: &SpaceId,
        peer_url: &PeerAddress,
        entries: &[HostLogEntry],
        auth_objects: &[LogAuthObject],
    ) -> Result<AuthIngest> {
        let mut delegations: Vec<(i64, AuthLogPayload, Vec<u8>)> = Vec::new();
        let mut revocations: Vec<(i64, AuthLogPayload, Vec<u8>)> = Vec::new();
        let mut ingest = AuthIngest::default();

        for entry in entries.iter().filter(|e| e.kind == HOST_LOG_KIND_AUTH) {
            let Ok(auth) = serde_json::from_str::<AuthLogPayload>(&entry.payload_json) else {
                skip_auth_entry(entry.host_seq, "invalid auth payload");
                ingest.skipped += 1;
                continue;
            };
            let bytes = match auth_object_bytes(&auth, auth_objects) {
                Ok(bytes) => bytes,
                Err(reason) => {
                    skip_auth_entry(entry.host_seq, reason);
                    ingest.skipped += 1;
                    continue;
                }
            };
            match auth.auth_kind.as_str() {
                "delegation" => delegations.push((entry.host_seq, auth, bytes)),
                "revocation" => revocations.push((entry.host_seq, auth, bytes)),
                _ => {
                    skip_auth_entry(entry.host_seq, "unknown kind");
                    ingest.skipped += 1;
                }
            }
        }

        // Fixed-point passes so parents listed after their children still
        // resolve; whatever still fails afterwards is settled by its error.
        let mut pending = delegations;
        loop {
            let mut deferred = Vec::new();
            let mut errors = Vec::new();
            let before = pending.len();
            for (seq, auth, raw) in pending {
                match self
                    .inner
                    .tinycloud
                    .apply_peer_delegation(space, &raw, peer_url.recorded)
                    .await
                {
                    Ok(_) => ingest.applied += 1,
                    Err(err) => {
                        errors.push((err.replicated_auth_disposition(), err.to_string()));
                        deferred.push((seq, auth, raw));
                    }
                }
            }
            if deferred.is_empty() {
                break;
            }
            if deferred.len() == before {
                for ((seq, auth, _), (disposition, err)) in deferred.into_iter().zip(errors) {
                    settle_auth_failure(seq, auth, disposition, &err, &mut ingest)?;
                }
                break;
            }
            pending = deferred;
        }

        for (seq, auth, raw) in revocations {
            match self.apply_revocation(peer_url, &raw).await {
                Ok(ReplicatedRevocation::Applied(_)) => ingest.applied += 1,
                Ok(ReplicatedRevocation::Kept { pending }) => {
                    kept_revocation(seq, pending);
                    ingest.kept += 1;
                }
                Err(err) => {
                    let disposition = err.replicated_auth_disposition();
                    settle_auth_failure(seq, auth, disposition, &err.to_string(), &mut ingest)?;
                }
            }
        }
        Ok(ingest)
    }

    /// Apply a revocation from a peer. One from a peer any owner can add
    /// waits only in that peer's own pending set, not among the revocations
    /// kept for all.
    async fn apply_revocation(
        &self,
        peer_url: &PeerAddress,
        raw: &[u8],
    ) -> std::result::Result<ReplicatedRevocation, TxError<BlockStores, StaticSecret>> {
        let tinycloud = &self.inner.tinycloud;
        if peer_url.recorded {
            tinycloud.apply_peer_revocation(raw).await
        } else {
            tinycloud.apply_replicated_revocation(raw).await
        }
    }

    /// Keep `retry` for later passes, as far as the pending set of
    /// `(space, peer)` has room. Returns the `host_seq` of the first entry
    /// that did not fit: the cursor must stay before it.
    async fn record_pending_auth(
        &self,
        space: &SpaceId,
        peer_did: &str,
        retry: Vec<(i64, AuthLogPayload)>,
    ) -> Result<Option<i64>> {
        if retry.is_empty() {
            return Ok(None);
        }
        let conn = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        // A purge waits for these rows, and a purged space gets none.
        let _operation = self.admit_space(space).await?;
        let stored: BTreeSet<i64> = peer_pending_auth::Entity::find()
            .filter(peer_pending_auth::Column::Space.eq(space_str.as_str()))
            .filter(peer_pending_auth::Column::PeerDid.eq(peer_did))
            .all(conn)
            .await?
            .into_iter()
            .map(|row| row.host_seq)
            .collect();
        let mut room = MAX_PENDING_AUTH.saturating_sub(stored.len());
        let mut retry = retry;
        retry.sort_by_key(|(seq, _)| *seq);
        let now = OffsetDateTime::now_utc();
        for (seq, auth) in retry {
            if stored.contains(&seq) {
                continue;
            }
            if room == 0 {
                return Ok(Some(seq));
            }
            peer_pending_auth::Entity::insert(peer_pending_auth::ActiveModel {
                space: ActiveValue::Set(space_str.clone()),
                peer_did: ActiveValue::Set(peer_did.to_string()),
                host_seq: ActiveValue::Set(seq),
                auth_kind: ActiveValue::Set(auth.auth_kind),
                cid: ActiveValue::Set(auth.cid),
                object_id_hex: ActiveValue::Set(auth.object_id_hex),
                attempts: ActiveValue::Set(0),
                created_at: ActiveValue::Set(now),
                updated_at: ActiveValue::Set(now),
            })
            .on_conflict(
                OnConflict::columns([
                    peer_pending_auth::Column::Space,
                    peer_pending_auth::Column::PeerDid,
                    peer_pending_auth::Column::HostSeq,
                ])
                .do_nothing()
                .to_owned(),
            )
            .exec_without_returning(conn)
            .await?;
            tracing::info!(
                host_seq = seq,
                "replicated auth entry waits for its target; it is retried on later passes"
            );
            room -= 1;
        }
        Ok(None)
    }

    /// Retry the pending `auth` entries pulled from `peer_did` for `space`
    /// whose backoff has passed, or all of them with `force`. Delegations go
    /// first; once one applies, every pending revocation is retried in the
    /// same round. Each object is fetched again from the peer and checked
    /// against the content hash its verified entry carried. An entry still
    /// waiting after `pending_auth_max_attempts` scheduled retries is
    /// dropped.
    async fn retry_pending_auth(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &PeerAddress,
        force: bool,
    ) -> Result<RetryOutcome> {
        let conn = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let now = OffsetDateTime::now_utc();
        let rows: Vec<peer_pending_auth::Model> = peer_pending_auth::Entity::find()
            .filter(peer_pending_auth::Column::Space.eq(space_str.as_str()))
            .filter(peer_pending_auth::Column::PeerDid.eq(peer_did))
            .order_by_asc(peer_pending_auth::Column::HostSeq)
            .all(conn)
            .await?;
        let (delegations, revocations): (Vec<_>, Vec<_>) = rows
            .into_iter()
            .partition(|row| row.auth_kind != "revocation");

        let mut outcome = RetryOutcome::default();
        let mut delegation_applied = false;
        for row in delegations {
            if !force && !pending_retry_due(&row, now) {
                continue;
            }
            if self
                .retry_pending_row(space, peer_did, peer_url, &row, now, &mut outcome)
                .await?
            {
                delegation_applied = true;
            }
        }
        for row in revocations {
            if !force && !delegation_applied && !pending_retry_due(&row, now) {
                continue;
            }
            self.retry_pending_row(space, peer_did, peer_url, &row, now, &mut outcome)
                .await?;
        }
        Ok(outcome)
    }

    /// Retry one pending entry; `true` when it applied. A retry counts
    /// towards the entry's limit only when its backoff had passed.
    async fn retry_pending_row(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &PeerAddress,
        row: &peer_pending_auth::Model,
        now: OffsetDateTime,
        outcome: &mut RetryOutcome,
    ) -> Result<bool> {
        let conn = self.inner.tinycloud.connection();
        let key = (space.to_string(), peer_did.to_string(), row.host_seq);
        let Some(bytes) = self
            .fetch_pending_object(space, peer_did, peer_url, row)
            .await?
        else {
            skip_auth_entry(row.host_seq, "auth object no longer served by peer");
            peer_pending_auth::Entity::delete_by_id(key)
                .exec(conn)
                .await?;
            outcome.skipped += 1;
            return Ok(false);
        };
        self.check_still_a_peer(space, peer_did, peer_url).await?;
        let result = if row.auth_kind == "delegation" {
            self.inner
                .tinycloud
                .apply_peer_delegation(space, &bytes, peer_url.recorded)
                .await
                .map(|_| ())
        } else {
            match self.apply_revocation(peer_url, &bytes).await {
                Ok(ReplicatedRevocation::Applied(_)) => Ok(()),
                // Kept until its delegation is stored: it no longer needs
                // this entry, nor a retry limit.
                Ok(ReplicatedRevocation::Kept { pending }) => {
                    kept_revocation(row.host_seq, pending);
                    peer_pending_auth::Entity::delete_by_id(key)
                        .exec(conn)
                        .await?;
                    return Ok(false);
                }
                Err(err) => Err(err),
            }
        };
        let err = match result {
            Ok(()) => {
                peer_pending_auth::Entity::delete_by_id(key)
                    .exec(conn)
                    .await?;
                outcome.applied += 1;
                return Ok(true);
            }
            Err(err) => err,
        };
        match err.replicated_auth_disposition() {
            ReplicatedAuthDisposition::Skip => {
                skip_auth_entry(row.host_seq, "not applied");
                peer_pending_auth::Entity::delete_by_id(key)
                    .exec(conn)
                    .await?;
                outcome.skipped += 1;
            }
            ReplicatedAuthDisposition::Retry if pending_retry_due(row, now) => {
                let attempts = row.attempts.saturating_add(1);
                let max_attempts = self.inner.config.pending_auth_max_attempts;
                if u32::try_from(attempts).unwrap_or(u32::MAX) >= max_attempts {
                    skip_auth_entry(row.host_seq, "still not applied after the last retry");
                    peer_pending_auth::Entity::delete_by_id(key)
                        .exec(conn)
                        .await?;
                    outcome.skipped += 1;
                } else {
                    peer_pending_auth::Entity::update_many()
                        .col_expr(
                            peer_pending_auth::Column::Attempts,
                            tinycloud_core::sea_orm::sea_query::Expr::value(attempts),
                        )
                        .col_expr(
                            peer_pending_auth::Column::UpdatedAt,
                            tinycloud_core::sea_orm::sea_query::Expr::value(
                                OffsetDateTime::now_utc(),
                            ),
                        )
                        .filter(peer_pending_auth::Column::Space.eq(key.0))
                        .filter(peer_pending_auth::Column::PeerDid.eq(key.1))
                        .filter(peer_pending_auth::Column::HostSeq.eq(key.2))
                        .exec(conn)
                        .await?;
                }
            }
            // An early retry, forced by something else applying, leaves the
            // entry's schedule as it was.
            ReplicatedAuthDisposition::Retry => {}
            ReplicatedAuthDisposition::Unavailable => {
                bail!(
                    "failed applying pending {} at host_seq {}: {err}",
                    row.auth_kind,
                    row.host_seq
                );
            }
        }
        Ok(false)
    }

    /// The signed object of a pending `auth` entry, fetched again with the
    /// one-entry log page that names it. `None` when the peer no longer
    /// serves it or serves other bytes.
    async fn fetch_pending_object(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &PeerAddress,
        row: &peer_pending_auth::Model,
    ) -> Result<Option<Vec<u8>>> {
        let after_seq = row.host_seq.saturating_sub(1);
        let Some((page, _)) = self
            .fetch_log_page(space, peer_did, peer_url, after_seq, 1)
            .await?
        else {
            return Ok(None);
        };
        let auth = AuthLogPayload {
            auth_kind: row.auth_kind.clone(),
            object_id_hex: row.object_id_hex.clone(),
            cid: row.cid.clone(),
        };
        Ok(auth_object_bytes(&auth, &page.auth_objects).ok())
    }

    async fn apply_receipt(
        &self,
        space: &SpaceId,
        entry: &HostLogEntry,
        receipt: KvReceiptPayload,
        peer_did: &str,
        peer_url: &PeerAddress,
    ) -> Result<ApplyOutcome> {
        if entry.stamp.l > now_ms().saturating_add(MAX_FUTURE_DRIFT_MS) {
            return Ok(ApplyOutcome::DeferredClockAhead);
        }
        let key: Path = receipt
            .key
            .parse()
            .with_context(|| format!("invalid KV key path {}", receipt.key))?;
        let inv_bytes = hex::decode(receipt.invocation_hash_hex.as_bytes())
            .context("invalid invocation_hash_hex")?;
        let invocation_hash = Hash::try_from(inv_bytes).context("invalid invocation multihash")?;
        let issued_at = OffsetDateTime::from_unix_timestamp(receipt.issued_at_unix)
            .unwrap_or_else(|_| OffsetDateTime::now_utc());

        let mut fetched_blob = None;
        let op = match receipt.op.as_str() {
            "put" => {
                let hex_digest = receipt
                    .value_hash_hex
                    .context("KV put receipt missing value_hash_hex")?;
                let digest_vec =
                    hex::decode(hex_digest.as_bytes()).context("invalid value_hash_hex")?;
                let digest: [u8; 32] = digest_vec
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("value_hash_hex must decode to 32 bytes"))?;
                let value_hash =
                    hash_from_blake3_digest(&digest).map_err(|e| anyhow::anyhow!(e))?;
                let local_blob = self
                    .inner
                    .tinycloud
                    .read_blob_vec(space, &value_hash)
                    .await
                    .map_err(|_| anyhow::anyhow!("failed reading local blob {hex_digest}"))?;
                let actual_blob_len = match local_blob {
                    Some(existing) => existing.len() as i64,
                    None => {
                        if receipt
                            .size
                            .is_some_and(|size| size > MAX_REPLICATED_BLOB_BYTES as i64)
                        {
                            return Err(BlobTooLarge.into());
                        }
                        let size = receipt.size.and_then(|size| u64::try_from(size).ok());
                        self.check_storage(space, size.unwrap_or(1)).await?;
                        let bytes = self
                            .fetch_and_verify_blob(
                                space,
                                peer_did,
                                peer_url,
                                &hex_digest,
                                &digest,
                                receipt.size,
                            )
                            .await?;
                        let len = bytes.len() as i64;
                        fetched_blob = Some(bytes);
                        len
                    }
                };
                if let Some(expected_size) = receipt.size {
                    if expected_size < 0 || actual_blob_len != expected_size {
                        bail!("replicated blob size mismatch for {hex_digest}");
                    }
                }
                let size = receipt.size.unwrap_or(actual_blob_len);
                let generation = receipt.generation.unwrap_or(0);
                let metadata = Metadata(receipt.metadata.unwrap_or_default());
                ReplicatedKvOp::Put {
                    value: value_hash,
                    size,
                    generation,
                    metadata,
                }
            }
            "del" => ReplicatedKvOp::Delete,
            other => bail!("unknown KV receipt op: {other}"),
        };

        // Admitted only now, so a purge does not wait for a download; it
        // waits for the write below, and a purged space is refused.
        let _operation = self.admit_space(space).await?;
        if let Some(bytes) = fetched_blob {
            self.check_storage(space, bytes.len() as u64).await?;
            self.inner
                .tinycloud
                .persist_blob_bytes(&self.inner.staging, space, &bytes)
                .await
                .map_err(|e| anyhow::anyhow!("failed persisting replicated blob: {e}"))?;
        }

        let replicated = ReplicatedKvEntry {
            space: space.clone(),
            origin_host: receipt.origin_host,
            origin_host_seq: entry.host_seq,
            origin_entry_hash: entry.entry_hash,
            key,
            stamp: entry.stamp,
            invocation_hash,
            invoker: receipt.invoker,
            issued_at,
            op,
        };
        self.inner
            .tinycloud
            .apply_replicated_kv_entry(replicated)
            .await
            .map_err(|e| anyhow::anyhow!("failed applying replicated KV entry: {e}"))
    }

    /// Download and check a replicated value. Only a value whose receipt
    /// gives no size and whose download runs over the cap is
    /// [`BlobTooLarge`]; every other failure, a refusal by the peer included,
    /// is retried on a later pass.
    async fn fetch_and_verify_blob(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &PeerAddress,
        hex_digest: &str,
        expected_digest: &[u8; 32],
        expected_size: Option<i64>,
    ) -> Result<Vec<u8>> {
        let token = sign_peer_pull_ucan(self.inner.tinycloud.host_signer(), peer_did, space, 60)
            .map_err(|e| anyhow::anyhow!(e))?;
        let path = format!("/replication/spaces/{space}/blob/{hex_digest}");
        let request = self.peer_get(peer_url, &path, &token, None);
        let resp = tokio::time::timeout(BLOB_IDLE_TIMEOUT, request)
            .await
            .map_err(|_| {
                anyhow::anyhow!("GET {peer_url}{path} timed out waiting for a response")
            })??;
        if !resp.status().is_success() {
            bail!("peer blob HTTP {}", resp.status());
        }
        let limit = match expected_size {
            Some(size) => usize::try_from(size)
                .ok()
                .filter(|size| *size <= MAX_REPLICATED_BLOB_BYTES)
                .with_context(|| format!("invalid replicated blob size for {hex_digest}"))?,
            None => MAX_REPLICATED_BLOB_BYTES,
        };
        if resp.content_length().is_some_and(|len| len > limit as u64) {
            if expected_size.is_some() {
                bail!("replicated blob size mismatch for {hex_digest}");
            }
            return Err(BlobTooLarge.into());
        }
        let mut resp = resp;
        let mut bytes = Vec::new();
        loop {
            let chunk = tokio::time::timeout(BLOB_IDLE_TIMEOUT, resp.chunk())
                .await
                .map_err(|_| anyhow::anyhow!("replicated blob download stalled for {hex_digest}"))?
                .context("failed streaming replicated blob")?;
            let Some(chunk) = chunk else {
                break;
            };
            if bytes.len().saturating_add(chunk.len()) > limit {
                if expected_size.is_some() {
                    bail!("replicated blob size mismatch for {hex_digest}");
                }
                return Err(BlobTooLarge.into());
            }
            bytes.extend_from_slice(&chunk);
        }
        if &blake3_bytes(&bytes) != expected_digest {
            bail!("replicated blob blake3 digest mismatch for {hex_digest}");
        }
        Ok(bytes)
    }
}

/// What applying a peer's `compute` entry did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComputeEntryOutcome {
    /// The binding is stored, or this host already holds it or a later
    /// version.
    Applied,
    /// The entry can never apply here; it is logged and passed over.
    Skipped,
    /// The entry is stamped further ahead of this node's clock than
    /// `MAX_FUTURE_DRIFT_MS`; the cursor stops before it.
    DeferredClockAhead,
}

impl Replicator {
    /// Store the compute binding a peer's `compute` entry names, with its
    /// root and, when this host has none, its artifact. An entry that can
    /// never apply here is skipped; a download or storage failure, or a root
    /// whose parents have not arrived, is an error, and the page is pulled
    /// again on a later pass.
    async fn apply_compute_entry(
        &self,
        space: &SpaceId,
        entry: &HostLogEntry,
        peer_did: &str,
        peer_url: &PeerAddress,
    ) -> Result<ComputeEntryOutcome> {
        let tinycloud = &self.inner.tinycloud;
        let now = now_ms();
        if entry.stamp.l > now.saturating_add(MAX_FUTURE_DRIFT_MS) {
            return Ok(ComputeEntryOutcome::DeferredClockAhead);
        }
        let Ok(payload) = serde_json::from_str::<ComputeBindingLogPayload>(&entry.payload_json)
        else {
            skip_compute_entry(entry.host_seq, "invalid compute payload");
            return Ok(ComputeEntryOutcome::Skipped);
        };
        let limits = self.inner.space_limits.as_ref();
        if peer_url.recorded && limits.is_some_and(|limits| !limits.compute.enabled) {
            skip_compute_entry(entry.host_seq, "compute is off on this node");
            return Ok(ComputeEntryOutcome::Skipped);
        }
        let binding = match check_replicated_binding(tinycloud, space, peer_did, &payload).await? {
            Ok(binding) => binding,
            Err(reason) => {
                skip_compute_entry(entry.host_seq, &reason);
                return Ok(ComputeEntryOutcome::Skipped);
            }
        };

        let present =
            compute_artifact::Entity::find_by_id((space.to_string(), payload.function_cid.clone()))
                .select_only()
                .column(compute_artifact::Column::SpaceId)
                .into_tuple::<String>()
                .one(tinycloud.connection())
                .await?
                .is_some();
        let wasm_bytes = if present {
            None
        } else {
            if peer_url.recorded {
                let size = u64::try_from(payload.artifact_size_bytes).unwrap_or(u64::MAX);
                if let Err(reason) = self
                    .check_compute_limits(space, &payload.function_cid, size)
                    .await?
                {
                    skip_compute_entry(entry.host_seq, &reason);
                    return Ok(ComputeEntryOutcome::Skipped);
                }
                self.check_storage(space, size).await?;
            }
            match self
                .fetch_compute_artifact(
                    space,
                    peer_did,
                    peer_url,
                    &binding.function_cid,
                    payload.artifact_size_bytes,
                )
                .await?
            {
                Some(bytes) => Some(bytes),
                None => {
                    skip_compute_entry(entry.host_seq, "artifact unavailable from peer");
                    return Ok(ComputeEntryOutcome::Skipped);
                }
            }
        };

        // The root's own `auth` entry usually stored it already; a root that
        // was stored on the peer before replication was on arrives here. A
        // root this host refuses leaves the binding unstored.
        let root_hash = binding.root.content_hash();
        if delegation_model::Entity::find_by_id(root_hash)
            .one(tinycloud.connection())
            .await?
            .is_none()
        {
            let raw = payload.binding_root.as_bytes();
            let stored = tinycloud.apply_peer_delegation(space, raw, peer_url.recorded);
            if let Err(err) = stored.await {
                match err.replicated_auth_disposition() {
                    ReplicatedAuthDisposition::Unavailable => {
                        bail!("failed storing replicated binding root: {err}");
                    }
                    ReplicatedAuthDisposition::Retry => {
                        bail!("replicated binding root waits for its parents: {err}");
                    }
                    ReplicatedAuthDisposition::Skip => {
                        skip_compute_entry(entry.host_seq, "binding root is refused on this host");
                        return Ok(ComputeEntryOutcome::Skipped);
                    }
                }
            }
        }

        let _operation = self.admit_space(space).await?;
        let outcome = store_replicated_binding(
            tinycloud,
            space,
            &payload,
            &binding,
            entry.stamp,
            wasm_bytes,
        )
        .await?;
        // Within the drift bound, checked above: a later write here orders
        // after this one.
        let _ = tinycloud.hlc().merge(now, entry.stamp.l, entry.stamp.c);
        match outcome {
            ReplicatedBindingOutcome::Applied | ReplicatedBindingOutcome::Kept => {
                Ok(ComputeEntryOutcome::Applied)
            }
            ReplicatedBindingOutcome::RootConflict => {
                skip_compute_entry(
                    entry.host_seq,
                    "binding root is stored here for another binding",
                );
                Ok(ComputeEntryOutcome::Skipped)
            }
        }
    }

    /// Whether an artifact of `size` bytes fits what this node lets the
    /// space's users deploy; the inner error says why not.
    async fn check_compute_limits(
        &self,
        space: &SpaceId,
        function_cid: &str,
        size: u64,
    ) -> Result<std::result::Result<(), String>> {
        let Some(limits) = &self.inner.space_limits else {
            return Ok(Ok(()));
        };
        let tier = crate::compute::limits_for_space(&limits.compute, space, &limits.quota)
            .await
            .map_err(anyhow::Error::msg)?;
        if size > tier.max_artifact_bytes {
            return Ok(Err("artifact is larger than this node takes".into()));
        }
        Ok(crate::routes::compute::check_artifact_fits(
            self.inner.tinycloud.connection(),
            &limits.compute,
            &space.to_string(),
            function_cid,
            size,
        )
        .await?)
    }

    /// Download the WebAssembly artifact `function_cid` of `space` from the
    /// peer and check it against its CID. `None` when the peer has no such
    /// artifact or it is larger than this node pulls.
    async fn fetch_compute_artifact(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &PeerAddress,
        function_cid: &tinycloud_compute::FunctionCid,
        expected_size: i64,
    ) -> Result<Option<Vec<u8>>> {
        let Some(limit) = usize::try_from(expected_size)
            .ok()
            .filter(|size| *size <= MAX_REPLICATED_BLOB_BYTES)
        else {
            return Ok(None);
        };
        let token = sign_peer_pull_ucan(self.inner.tinycloud.host_signer(), peer_did, space, 60)
            .map_err(|e| anyhow::anyhow!(e))?;
        let path = format!("/replication/spaces/{space}/compute/artifacts/{function_cid}");
        let request = self.peer_get(peer_url, &path, &token, None);
        let resp = tokio::time::timeout(BLOB_IDLE_TIMEOUT, request)
            .await
            .map_err(|_| {
                anyhow::anyhow!("GET {peer_url}{path} timed out waiting for a response")
            })??;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            bail!("peer compute artifact HTTP {}", resp.status());
        }
        if resp.content_length().is_some_and(|len| len != limit as u64) {
            bail!("replicated compute artifact size mismatch for {function_cid}");
        }
        let mut resp = resp;
        let mut bytes = Vec::new();
        loop {
            let chunk = tokio::time::timeout(BLOB_IDLE_TIMEOUT, resp.chunk())
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "replicated compute artifact download stalled for {function_cid}"
                    )
                })?
                .context("failed streaming replicated compute artifact")?;
            let Some(chunk) = chunk else {
                break;
            };
            if bytes.len().saturating_add(chunk.len()) > limit {
                bail!("replicated compute artifact size mismatch for {function_cid}");
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() != limit || !function_cid.matches(&bytes) {
            bail!("replicated compute artifact does not match {function_cid}");
        }
        Ok(Some(bytes))
    }
}

/// What kind of failure `error` is, for the log. Its own text can name a
/// space, a node or an address, and production logs are public (TC-961).
fn failure_kind(error: &(dyn std::error::Error + 'static)) -> &'static str {
    let mut next = Some(error);
    while let Some(error) = next {
        let request = match error.downcast_ref::<SendError>() {
            Some(SendError::Policy(_)) => return "address",
            Some(SendError::Timeout) => return "timeout",
            Some(SendError::Transport(error)) => Some(error),
            _ => error.downcast_ref::<reqwest::Error>(),
        };
        if let Some(error) = request {
            return match error {
                error if error.is_timeout() => "timeout",
                error if error.is_connect() => "connection",
                _ => "request",
            };
        }
        if error.is::<EgressError>() {
            return "address";
        }
        if error.is::<DbErr>() {
            return "storage";
        }
        if error.is::<HostLogVerifyError>() {
            return "log verification";
        }
        next = error.source();
    }
    "other"
}

/// The error a sync report carries. For a remembered peer the log gets its
/// kind; the report itself never reaches the log.
fn sync_failure(peer: &PeerAddress, error: &anyhow::Error) -> String {
    if peer.recorded {
        let kind = failure_kind(error.as_ref());
        tracing::info!(kind, "remembered peer sync failed");
    }
    format!("{error:#}")
}

/// Log a `compute` entry that can never apply here; the cursor moves past it.
fn skip_compute_entry(host_seq: i64, reason: &str) {
    tracing::info!(host_seq, reason, "skipping replicated compute binding");
}

/// The signed bytes an `auth` entry names, checked against the content hash
/// its verified entry carries.
fn auth_object_bytes(
    auth: &AuthLogPayload,
    auth_objects: &[LogAuthObject],
) -> std::result::Result<Vec<u8>, &'static str> {
    let object = auth_objects
        .iter()
        .find(|obj| obj.cid == auth.cid && obj.auth_kind == auth.auth_kind)
        .ok_or("auth object not served by peer")?;
    let bytes = base64::decode_config(&object.raw_b64, base64::URL_SAFE_NO_PAD)
        .map_err(|_| "invalid auth object encoding")?;
    if hex::encode(Vec::<u8>::from(tinycloud_core::hash::hash(&bytes))) != auth.object_id_hex {
        return Err("auth object does not match its log entry");
    }
    Ok(bytes)
}

/// Settle an `auth` entry whose object did not apply.
fn settle_auth_failure(
    host_seq: i64,
    auth: AuthLogPayload,
    disposition: ReplicatedAuthDisposition,
    err: &str,
    ingest: &mut AuthIngest,
) -> Result<()> {
    match disposition {
        ReplicatedAuthDisposition::Skip => {
            skip_auth_entry(host_seq, "not applied");
            ingest.skipped += 1;
        }
        ReplicatedAuthDisposition::Retry => ingest.retry.push((host_seq, auth)),
        ReplicatedAuthDisposition::Unavailable => {
            bail!(
                "failed applying {} at host_seq {host_seq}: {err}",
                auth.auth_kind
            );
        }
    }
    Ok(())
}

/// Whether a pending entry's backoff since its last retry has passed: a
/// new entry is due at once, then after 2, 4, 8, ... seconds, capped.
fn pending_retry_due(row: &peer_pending_auth::Model, now: OffsetDateTime) -> bool {
    if row.attempts <= 0 {
        return true;
    }
    let delay = 1i64
        .checked_shl(row.attempts.min(20) as u32)
        .unwrap_or(i64::MAX)
        .min(MAX_PENDING_RETRY_DELAY_SECS);
    (now - row.updated_at).whole_seconds() >= delay
}

/// Whether a page that failed verification can come from a log the peer
/// started again (purged and re-created the space): its first entry does not
/// link to the entry the cursor stands on, or the log is now shorter. The
/// new log is verified from its start before anything is reset.
fn restart_suspected(err: &HostLogVerifyError, after_seq: i64, page: &LogResponse) -> bool {
    if after_seq == 0 {
        return false;
    }
    match err {
        HostLogVerifyError::BrokenPrevHash { host_seq } => *host_seq == after_seq + 1,
        HostLogVerifyError::HeadMismatch => page.entries.is_empty(),
        _ => false,
    }
}

/// The ordering part (`l`, `c`) of an entry stamp.
fn stamp_key(stamp: &HlcStamp) -> (i64, u32) {
    (stamp.l, stamp.c)
}

/// A pulled revocation whose delegation is not stored yet was kept, to be
/// applied when that delegation is stored.
fn kept_revocation(host_seq: i64, pending: u64) {
    tracing::info!(
        host_seq,
        pending,
        "kept replicated revocation until its delegation arrives"
    );
}

fn skip_auth_entry(host_seq: i64, reason: &'static str) {
    tracing::info!(host_seq, reason, "skipping replicated auth entry");
}
