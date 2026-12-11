use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tinycloud_auth::identity::did_principal_matches;
use tinycloud_auth::resource::{Path, SpaceId};
use tinycloud_core::hash::Hash;
use tinycloud_core::hlc::{now_ms, MAX_FUTURE_DRIFT_MS};
use tinycloud_core::host_log::{
    blake3_bytes, hash_from_blake3_digest, sign_peer_pull_ucan, upsert_peer_cursor,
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

const MAX_REPLICATED_BLOB_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadResponse {
    pub head: Option<HostHead>,
}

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

/// Pull-based symmetric multi-host KV + auth replicator.
#[derive(Clone)]
pub struct Replicator {
    inner: Arc<ReplicatorInner>,
}

type LastHashMap = HashMap<(String, String), (i64, [u8; 32])>;

struct ReplicatorInner {
    tinycloud: TinyCloud,
    staging: BlockStage,
    config: ReplicationConfig,
    registry: Option<Arc<RegistryAdmission>>,
    client: reqwest::Client,
    space_locks: Mutex<HashMap<SpaceId, Arc<Mutex<()>>>>,
    last_hashes: Mutex<LastHashMap>,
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
                last_hashes: Mutex::new(HashMap::new()),
            }),
        })
    }

    pub fn config(&self) -> &ReplicationConfig {
        &self.inner.config
    }

    pub fn registry(&self) -> Option<&Arc<RegistryAdmission>> {
        self.inner.registry.as_ref()
    }

    /// Check whether `peer_did` is configured statically or registered in Registry v2 for `space`.
    pub async fn is_authorized_peer_for_space(&self, space: &SpaceId, peer_did: &str) -> bool {
        if self
            .inner
            .tinycloud
            .has_active_host_delegation(space, peer_did)
            .await
            .unwrap_or(false)
        {
            return true;
        }
        let space_str = space.to_string();
        if self.inner.config.peers.iter().any(|peer| {
            did_principal_matches(&peer.did, peer_did)
                && (peer.spaces.is_empty() || peer.spaces.iter().any(|s| s == &space_str))
        }) {
            return true;
        }
        if let Some(reg) = &self.inner.registry {
            if let Ok(peers) = reg.space_peers(space).await {
                if peers
                    .iter()
                    .any(|(did, _)| did_principal_matches(did, peer_did))
                {
                    return true;
                }
            }
        }
        false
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

        if let Some(reg) = &self.inner.registry {
            if let Ok(discovered) = reg.space_peers(space).await {
                for (did, url) in discovered {
                    if !did_principal_matches(&did, self_did) && !url.is_empty() {
                        peers.insert(did, url.trim_end_matches('/').to_string());
                    }
                }
            }
        }

        for peer in &self.inner.config.peers {
            if peer.did.is_empty()
                || peer.url.is_empty()
                || did_principal_matches(&peer.did, self_did)
            {
                continue;
            }
            if peer.spaces.is_empty() || peer.spaces.iter().any(|s| s == &space_str) {
                peers.insert(peer.did.clone(), peer.url.trim_end_matches('/').to_string());
            }
        }

        peers.into_iter().collect()
    }

    pub async fn sync_space_once(&self, space: &SpaceId) -> Result<SyncSpaceReport> {
        let lock = self.space_lock(space).await;
        let _guard = lock.lock().await;
        let peers = self.discover_peers(space).await;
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
                    last_host_seq: 0,
                    error: Some(err.to_string()),
                },
            };
            outcomes.push(outcome);
        }
        Ok(SyncSpaceReport {
            space: space.to_string(),
            peers: outcomes,
        })
    }

    pub async fn sync_all_once(&self) -> Result<Vec<SyncSpaceReport>> {
        let conn = self.inner.tinycloud.connection();
        let mut spaces: BTreeSet<SpaceId> = BTreeSet::new();
        for row in space_model::Entity::find().all(conn).await? {
            spaces.insert(row.id.0);
        }
        for cursor in peer_cursor::Entity::find().all(conn).await? {
            if let Ok(parsed) = cursor.space.parse::<SpaceId>() {
                spaces.insert(parsed);
            }
        }
        for peer in &self.inner.config.peers {
            for space_str in &peer.spaces {
                if let Ok(parsed) = space_str.parse::<SpaceId>() {
                    spaces.insert(parsed);
                }
            }
        }
        let mut reports = Vec::with_capacity(spaces.len());
        for space in spaces {
            reports.push(self.sync_space_once(&space).await?);
        }
        Ok(reports)
    }

    pub async fn run_loop(&self, mut shutdown: rocket::Shutdown) {
        let period = Duration::from_millis(self.inner.config.poll_interval_ms.max(50));
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(err) = self.sync_all_once().await {
                        tracing::info!(%err, "host-replicator sync pass failed");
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
        let mut cursor = peer_cursor::Entity::find_by_id((space_str.clone(), peer_did.to_string()))
            .one(conn)
            .await?
            .map(|row| row.last_host_seq)
            .unwrap_or(0);

        let mut total_fetched = 0usize;
        let mut total_applied = 0usize;
        let mut total_deferred = 0usize;

        const PAGE_LIMIT: u64 = 100;
        loop {
            let expected_prev_hash = if cursor == 0 {
                None
            } else {
                self.inner
                    .last_hashes
                    .lock()
                    .await
                    .get(&(space_str.clone(), peer_did.to_string()))
                    .and_then(|(seq, hash)| (*seq == cursor).then_some(*hash))
            };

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
            if !resp.status().is_success() {
                bail!("peer log HTTP {}", resp.status());
            }
            let log_page: LogResponse = resp
                .json()
                .await
                .context("invalid peer log JSON response")?;

            verify_log_chain(
                &space_str,
                peer_did,
                cursor,
                expected_prev_hash,
                &log_page.entries,
                log_page.head.as_ref(),
            )
            .context("peer log verification failed")?;

            if log_page.entries.is_empty() {
                break;
            }
            total_fetched += log_page.entries.len();

            self.ingest_auth_objects(&log_page.entries, &log_page.auth_objects)
                .await?;

            let mut advance_to = cursor;
            let mut advance_hash: Option<[u8; 32]> = expected_prev_hash;
            let mut hit_deferred = false;

            for entry in &log_page.entries {
                match entry.kind.as_str() {
                    HOST_LOG_KIND_AUTH | HOST_LOG_KIND_HOLD => {
                        advance_to = entry.host_seq;
                        advance_hash = Some(entry.entry_hash);
                        if entry.kind == HOST_LOG_KIND_AUTH {
                            total_applied += 1;
                        }
                    }
                    HOST_LOG_KIND_RECEIPT => {
                        let receipt: KvReceiptPayload = serde_json::from_str(&entry.payload_json)
                            .context("malformed KV receipt payload")?;
                        let outcome = self
                            .apply_receipt(space, entry, receipt, peer_did, peer_url)
                            .await?;
                        match outcome {
                            ApplyOutcome::DeferredClockAhead => {
                                total_deferred += 1;
                                hit_deferred = true;
                                break;
                            }
                            ApplyOutcome::Applied { .. } | ApplyOutcome::AlreadyApplied => {
                                advance_to = entry.host_seq;
                                advance_hash = Some(entry.entry_hash);
                                total_applied += 1;
                            }
                        }
                    }
                    other => {
                        bail!("unknown host log entry kind: {other}");
                    }
                }
            }

            if advance_to > cursor {
                upsert_peer_cursor(conn, &space_str, peer_did, peer_url, advance_to).await?;
                if let Some(h) = advance_hash {
                    self.inner
                        .last_hashes
                        .lock()
                        .await
                        .insert((space_str.clone(), peer_did.to_string()), (advance_to, h));
                }
                cursor = advance_to;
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
            last_host_seq: cursor,
            error: None,
        })
    }

    async fn ingest_auth_objects(
        &self,
        entries: &[HostLogEntry],
        auth_objects: &[LogAuthObject],
    ) -> Result<()> {
        let mut delegations: Vec<Vec<u8>> = Vec::new();
        let mut revocations: Vec<Vec<u8>> = Vec::new();

        for entry in entries.iter().filter(|e| e.kind == HOST_LOG_KIND_AUTH) {
            let auth: AuthLogPayload =
                serde_json::from_str(&entry.payload_json).context("invalid auth payload_json")?;
            let raw_b64 = if !auth.raw_b64.is_empty() {
                auth.raw_b64
            } else {
                auth_objects
                    .iter()
                    .find(|obj| obj.cid == auth.cid)
                    .map(|obj| obj.raw_b64.clone())
                    .context("missing raw auth object bytes for auth entry")?
            };
            let raw_bytes = base64::decode_config(&raw_b64, base64::URL_SAFE_NO_PAD)
                .context("invalid auth object base64")?;
            match auth.auth_kind.as_str() {
                "delegation" => delegations.push(raw_bytes),
                "revocation" => revocations.push(raw_bytes),
                other => bail!("unknown auth_kind: {other}"),
            }
        }

        // Apply delegations in fixed-point passes so out-of-order parent chains still resolve.
        let mut pending = delegations;
        while !pending.is_empty() {
            let mut deferred = Vec::new();
            let mut progressed = false;
            let mut last_err = None;
            for raw in pending {
                match self.inner.tinycloud.apply_replicated_delegation(&raw).await {
                    Ok(_) => progressed = true,
                    Err(err) => {
                        last_err = Some(err);
                        deferred.push(raw);
                    }
                }
            }
            if !progressed {
                return Err(last_err
                    .map(|e| anyhow::anyhow!("failed applying replicated delegation: {e}"))
                    .unwrap_or_else(|| anyhow::anyhow!("failed applying replicated delegation")));
            }
            pending = deferred;
        }

        for raw in revocations {
            self.inner
                .tinycloud
                .apply_replicated_revocation(&raw)
                .await
                .map_err(|e| anyhow::anyhow!("failed applying replicated revocation: {e}"))?;
        }
        Ok(())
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
                    .map_err(|_| {
                        anyhow::anyhow!("failed reading local blob {hex_digest} for {space}")
                    })?;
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
