use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tinycloud_auth::identity::did_principal_matches;
use tinycloud_auth::resource::{Path, SpaceId};
use tinycloud_core::hash::Hash;
use tinycloud_core::hlc::{now_ms, MAX_FUTURE_DRIFT_MS};
use tinycloud_core::host_log::{
    blake3_bytes, hash_from_blake3_digest, prune_host_log, sign_peer_pull_ucan, upsert_peer_cursor,
    verify_log_chain, ApplyOutcome, AuthLogPayload, HostHead, HostLogEntry, KvReceiptPayload,
    ReplicatedKvEntry, ReplicatedKvOp, HOST_LOG_KIND_AUTH, HOST_LOG_KIND_HOLD,
    HOST_LOG_KIND_RECEIPT,
};
use tinycloud_core::models::{peer_cursor, space as space_model};
use tinycloud_core::registry_admission::RegistryAdmission;
use tinycloud_core::sea_orm::EntityTrait;
use tinycloud_core::types::Metadata;
use tokio::sync::Mutex;

use crate::config::ReplicationConfig;
use crate::{BlockStage, TinyCloud};

/// Largest blob a peer serves or pulls through replication.
pub const MAX_REPLICATED_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// How long a Registry v2 peer list for a space is reused.
const PEER_CACHE_TTL: Duration = Duration::from_secs(60);
/// How long a failed Registry v2 lookup is remembered as "no peers".
const PEER_CACHE_ERROR_TTL: Duration = Duration::from_secs(10);
/// Cached spaces kept at most; expired entries are dropped first.
const PEER_CACHE_MAX_SPACES: usize = 10_000;
/// Registry lookups one requesting host may cause per window (cache misses).
const ISSUER_LOOKUPS_PER_WINDOW: u32 = 10;
/// Registry lookups all requesting hosts together may cause per window.
const TOTAL_LOOKUPS_PER_WINDOW: u32 = 120;
const LOOKUP_WINDOW: Duration = Duration::from_secs(60);
/// How often the host log retention sweep runs.
const PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);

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
    pub last_host_seq: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSpaceReport {
    pub space: String,
    pub peers: Vec<PeerSyncOutcome>,
}

/// Whether a requesting host may pull a space's log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAuthorization {
    Authorized,
    Denied,
    /// The answer needs a Registry v2 lookup and the requester spent its
    /// lookup budget.
    RateLimited,
}

/// Pull-based symmetric multi-host KV + auth replicator.
#[derive(Clone)]
pub struct Replicator {
    inner: Arc<ReplicatorInner>,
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

struct ReplicatorInner {
    tinycloud: TinyCloud,
    staging: BlockStage,
    config: ReplicationConfig,
    registry: Option<Arc<RegistryAdmission>>,
    client: reqwest::Client,
    space_locks: Mutex<HashMap<SpaceId, Arc<Mutex<()>>>>,
    peer_cache: Mutex<HashMap<SpaceId, CachedPeers>>,
    lookup_budget: Mutex<LookupBudget>,
}

impl Replicator {
    pub fn new(
        tinycloud: TinyCloud,
        staging: BlockStage,
        config: ReplicationConfig,
    ) -> Result<Self> {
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
            for peer in config.peers.iter().filter(|peer| peer.spaces.is_empty()) {
                tracing::info!(
                    peer_did = %peer.did,
                    "replication peer has no spaces; list space IDs or \"*\" to replicate with it"
                );
            }
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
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
            }),
        })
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
            Err(_) => (Vec::new(), PEER_CACHE_ERROR_TTL),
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

    /// Check whether `peer_did` holds a host delegation for `space`, is a
    /// static peer for it, or is registered for it in Registry v2.
    pub async fn is_authorized_peer_for_space(
        &self,
        space: &SpaceId,
        peer_did: &str,
    ) -> PeerAuthorization {
        if self
            .inner
            .tinycloud
            .has_active_host_delegation(space, peer_did)
            .await
            .unwrap_or(false)
        {
            return PeerAuthorization::Authorized;
        }
        let space_str = space.to_string();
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

    pub async fn discover_peers(&self, space: &SpaceId) -> Vec<(String, String)> {
        let self_did = self.inner.tinycloud.host_signer().host_did();
        let space_str = space.to_string();
        let mut peers: BTreeMap<String, String> = BTreeMap::new();

        for (did, url) in self.registry_peers(space, None).await.unwrap_or_default() {
            if !did_principal_matches(&did, self_did) && !url.is_empty() {
                peers.insert(did, url.trim_end_matches('/').to_string());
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
                peers.insert(peer.did.clone(), peer.url.trim_end_matches('/').to_string());
            }
        }

        peers.into_iter().collect()
    }

    pub async fn sync_space_once(&self, space: &SpaceId) -> Result<SyncSpaceReport> {
        let peers = self.discover_peers(space).await;
        self.sync_space_with(space, peers).await
    }

    async fn sync_space_with(
        &self,
        space: &SpaceId,
        peers: Vec<(String, String)>,
    ) -> Result<SyncSpaceReport> {
        let lock = self.space_lock(space).await;
        let _guard = lock.lock().await;
        let mut outcomes = Vec::with_capacity(peers.len());
        for (peer_did, peer_url) in peers {
            let outcome = match self.sync_peer_space(space, &peer_did, &peer_url).await {
                Ok(o) => o,
                Err(err) => PeerSyncOutcome {
                    peer_did,
                    peer_url,
                    fetched: 0,
                    applied: 0,
                    deferred: 0,
                    skipped: 0,
                    last_host_seq: 0,
                    error: Some(format!("{err:#}")),
                },
            };
            outcomes.push(outcome);
        }
        Ok(SyncSpaceReport {
            space: space.to_string(),
            peers: outcomes,
        })
    }

    /// Spaces that can have peers: those a static peer lists, and, when a
    /// static peer takes every space (`"*"`) or a registry is configured,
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

    pub async fn sync_all_once(&self) -> Result<Vec<SyncSpaceReport>> {
        let spaces = self.candidate_spaces().await?;
        let mut reports = Vec::new();
        for space in spaces {
            let peers = self.discover_peers(&space).await;
            if peers.is_empty() {
                continue;
            }
            reports.push(self.sync_space_with(&space, peers).await?);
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

    pub async fn run_loop(&self, mut shutdown: rocket::Shutdown) {
        let period = Duration::from_millis(self.inner.config.poll_interval_ms.max(50));
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut prune = tokio::time::interval(PRUNE_INTERVAL);
        prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(err) = self.sync_all_once().await {
                        tracing::info!(%err, "host-replicator sync pass failed");
                    }
                }
                _ = prune.tick() => {
                    match self.prune_once().await {
                        Ok(0) => {}
                        Ok(removed) => tracing::info!(removed, "host log entries pruned"),
                        Err(err) => tracing::info!(%err, "host log pruning failed"),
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
        peer_url: &str,
    ) -> Result<PeerSyncOutcome> {
        let conn = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let stored = peer_cursor::Entity::find_by_id((space_str.clone(), peer_did.to_string()))
            .one(conn)
            .await?;
        // The last entry hash verified for this peer anchors the next page.
        // A cursor without one (written before it was recorded) starts over:
        // applying a pulled entry twice is a no-op.
        let (mut cursor, mut anchor) = match stored {
            Some(row) if row.last_host_seq > 0 => {
                match row
                    .last_entry_hash
                    .as_deref()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                {
                    Some(hash) => (row.last_host_seq, Some(hash)),
                    None => (0, None),
                }
            }
            _ => (0, None),
        };

        let mut total_fetched = 0usize;
        let mut total_applied = 0usize;
        let mut total_deferred = 0usize;
        let mut total_skipped = 0usize;

        const PAGE_LIMIT: u64 = 100;
        loop {
            let token =
                sign_peer_pull_ucan(self.inner.tinycloud.host_signer(), peer_did, space, 60)
                    .map_err(|e| anyhow::anyhow!(e))?;
            let url = format!(
                "{peer_url}/replication/spaces/{space_str}/log?after_seq={cursor}&limit={PAGE_LIMIT}"
            );
            let resp = self
                .inner
                .client
                .get(&url)
                .bearer_auth(&token)
                .send()
                .await
                .with_context(|| format!("GET {url} failed"))?;
            if resp.status() == reqwest::StatusCode::GONE {
                tracing::info!(
                    peer_did,
                    after_seq = cursor,
                    "peer pruned the host log entries this node still needs; \
                     replication from it stays behind until resynced"
                );
                bail!("peer log pruned after host_seq {cursor}");
            }
            if !resp.status().is_success() {
                bail!("peer log HTTP {}", resp.status());
            }
            let log_page: LogResponse = resp
                .json()
                .await
                .context("invalid peer log JSON response")?;

            // The whole page must chain from the verified anchor to a head
            // the peer signed for its last entry before any of it applies.
            verify_log_chain(
                &space_str,
                peer_did,
                cursor,
                anchor,
                &log_page.entries,
                log_page.head.as_ref(),
            )
            .context("peer log verification failed")?;

            if log_page.entries.is_empty() {
                break;
            }
            total_fetched += log_page.entries.len();

            let (auth_applied, auth_skipped) = self
                .ingest_auth_objects(peer_did, &log_page.entries, &log_page.auth_objects)
                .await;
            total_applied += auth_applied;
            total_skipped += auth_skipped;

            let mut advance_to = cursor;
            let mut advance_hash = anchor;
            let mut hit_deferred = false;
            let mut failure = None;

            for entry in &log_page.entries {
                match entry.kind.as_str() {
                    HOST_LOG_KIND_AUTH | HOST_LOG_KIND_HOLD => {
                        advance_to = entry.host_seq;
                        advance_hash = Some(entry.entry_hash);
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
                                    peer_did,
                                    host_seq = entry.host_seq,
                                    entry_stamp_ms = entry.stamp.l,
                                    max_future_drift_ms = MAX_FUTURE_DRIFT_MS,
                                    "peer log entry is stamped ahead of this node's clock; \
                                     replication from this peer waits until the clock catches up"
                                );
                                total_deferred += 1;
                                hit_deferred = true;
                                break;
                            }
                            Ok(ApplyOutcome::Applied { .. } | ApplyOutcome::AlreadyApplied) => {
                                advance_to = entry.host_seq;
                                advance_hash = Some(entry.entry_hash);
                                total_applied += 1;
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
                upsert_peer_cursor(
                    conn,
                    &space_str,
                    peer_did,
                    peer_url,
                    advance_to,
                    advance_hash,
                )
                .await?;
                cursor = advance_to;
                anchor = advance_hash;
            }
            if let Some(err) = failure {
                return Err(err);
            }

            if hit_deferred || (log_page.entries.len() as u64) < PAGE_LIMIT {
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
            last_host_seq: cursor,
            error: None,
        })
    }

    /// Apply the delegations and revocations a verified page's `auth`
    /// entries name. One object that cannot apply here (missing, not
    /// matching its entry, or refused) is logged and skipped: it never
    /// holds back the page. Returns `(applied, skipped)`.
    async fn ingest_auth_objects(
        &self,
        peer_did: &str,
        entries: &[HostLogEntry],
        auth_objects: &[LogAuthObject],
    ) -> (usize, usize) {
        let mut delegations: Vec<(i64, Vec<u8>)> = Vec::new();
        let mut revocations: Vec<(i64, Vec<u8>)> = Vec::new();
        let mut skipped = 0usize;

        for entry in entries.iter().filter(|e| e.kind == HOST_LOG_KIND_AUTH) {
            match auth_object_bytes(entry, auth_objects) {
                Ok((kind, bytes)) if kind == "delegation" => {
                    delegations.push((entry.host_seq, bytes))
                }
                Ok((kind, bytes)) if kind == "revocation" => {
                    revocations.push((entry.host_seq, bytes))
                }
                Ok((kind, _)) => {
                    skip_auth_entry(peer_did, entry.host_seq, &format!("unknown kind {kind}"));
                    skipped += 1;
                }
                Err(reason) => {
                    skip_auth_entry(peer_did, entry.host_seq, &reason);
                    skipped += 1;
                }
            }
        }

        // Fixed-point passes so parents listed after their children still
        // resolve; whatever still fails afterwards is skipped.
        let mut applied = 0usize;
        let mut pending = delegations;
        loop {
            let mut deferred = Vec::new();
            let mut errors = Vec::new();
            let before = pending.len();
            for (seq, raw) in pending {
                match self.inner.tinycloud.apply_replicated_delegation(&raw).await {
                    Ok(_) => applied += 1,
                    Err(err) => {
                        errors.push(err.to_string());
                        deferred.push((seq, raw));
                    }
                }
            }
            if deferred.is_empty() {
                break;
            }
            if deferred.len() == before {
                for ((seq, _), err) in deferred.iter().zip(errors) {
                    skip_auth_entry(peer_did, *seq, &format!("delegation not applied: {err}"));
                }
                skipped += deferred.len();
                break;
            }
            pending = deferred;
        }

        for (seq, raw) in revocations {
            match self.inner.tinycloud.apply_replicated_revocation(&raw).await {
                Ok(_) => applied += 1,
                Err(err) => {
                    skip_auth_entry(peer_did, seq, &format!("revocation not applied: {err}"));
                    skipped += 1;
                }
            }
        }
        (applied, skipped)
    }

    async fn apply_receipt(
        &self,
        space: &SpaceId,
        entry: &HostLogEntry,
        receipt: KvReceiptPayload,
        peer_did: &str,
        peer_url: &str,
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
                        let bytes = self
                            .fetch_and_verify_blob(space, peer_did, peer_url, &hex_digest, &digest)
                            .await?;
                        let len = bytes.len() as i64;
                        self.inner
                            .tinycloud
                            .persist_blob_bytes(&self.inner.staging, space, &bytes)
                            .await
                            .map_err(|e| {
                                anyhow::anyhow!("failed persisting replicated blob: {e}")
                            })?;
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

    async fn fetch_and_verify_blob(
        &self,
        space: &SpaceId,
        peer_did: &str,
        peer_url: &str,
        hex_digest: &str,
        expected_digest: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let token = sign_peer_pull_ucan(self.inner.tinycloud.host_signer(), peer_did, space, 60)
            .map_err(|e| anyhow::anyhow!(e))?;
        let url = format!("{peer_url}/replication/spaces/{space}/blob/{hex_digest}");
        let resp = self
            .inner
            .client
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))?;
        if !resp.status().is_success() {
            bail!("peer blob HTTP {}", resp.status());
        }
        if let Some(content_len) = resp.content_length() {
            if content_len > MAX_REPLICATED_BLOB_BYTES as u64 {
                bail!("replicated blob exceeds maximum size for {hex_digest}");
            }
        }
        let mut resp = resp;
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("failed streaming replicated blob")?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_REPLICATED_BLOB_BYTES {
                bail!("replicated blob exceeds maximum size for {hex_digest}");
            }
            bytes.extend_from_slice(&chunk);
        }
        if &blake3_bytes(&bytes) != expected_digest {
            bail!("replicated blob blake3 digest mismatch for {hex_digest}");
        }
        Ok(bytes)
    }
}

/// The signed bytes a verified `auth` entry names, checked against the
/// content hash the entry carries.
fn auth_object_bytes(
    entry: &HostLogEntry,
    auth_objects: &[LogAuthObject],
) -> std::result::Result<(String, Vec<u8>), String> {
    let auth: AuthLogPayload = serde_json::from_str(&entry.payload_json)
        .map_err(|_| "invalid auth payload".to_string())?;
    let object = auth_objects
        .iter()
        .find(|obj| obj.cid == auth.cid && obj.auth_kind == auth.auth_kind)
        .ok_or_else(|| "auth object not served by peer".to_string())?;
    let bytes = base64::decode_config(&object.raw_b64, base64::URL_SAFE_NO_PAD)
        .map_err(|_| "invalid auth object encoding".to_string())?;
    if hex::encode(Vec::<u8>::from(tinycloud_core::hash::hash(&bytes))) != auth.object_id_hex {
        return Err("auth object does not match its log entry".to_string());
    }
    Ok((auth.auth_kind, bytes))
}

fn skip_auth_entry(peer_did: &str, host_seq: i64, reason: &str) {
    tracing::info!(peer_did, host_seq, reason, "skipping replicated auth entry");
}
