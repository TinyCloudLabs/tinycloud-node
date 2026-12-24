//! Peer registration: a node shows another node the owner's approval to host
//! a space, and both remember each other as peers for it.
//!
//! 1. The owner asks node B to connect to node A ([`Replicator::connect_peer`]).
//! 2. B registers at A with the owner approval B already holds
//!    ([`Replicator::register_peer`]). A checks it, remembers B and answers
//!    with the approval A holds itself.
//! 3. B checks that one the same way and remembers A.
//!
//! Both messages are signed: the registration names the address it is sent
//! to, and the answer names the registration.
//!
//! With `replication.require_peer_approval`, A keeps B `pending` until the
//! owner accepts it at A ([`Replicator::accept_peer`]).
use super::{
    failure_kind, peer_token::PeerToken, PeerAddress, Replicator, SyncSpaceReport,
    LOG_REQUEST_TIMEOUT,
};
use crate::egress::{peer_request, AddressScope};
use futures::stream::{self, StreamExt as _};
use reqwest::{Method, Url};
use rocket::http::Status;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tinycloud_auth::{
    identity::did_principal_matches, resource::SpaceId, share_email_evidence::did_key_public_key,
};
use tinycloud_core::{
    db::TxError,
    host_grant::{plain_did, HostGrant},
    host_log::{
        peer_registration_digest, sign_peer_answer_ucan, sign_peer_registration_ucan,
        PEER_ANSWER_ABILITY, PEER_ANSWER_FACT,
    },
    models::{delegation::DelegationError, replication_peer, space as space_model},
    replication_peers::{self, HostApproval, PeerStatus, MAX_BLOCKED_PER_SPACE},
    sea_orm::EntityTrait,
    space_purge_fence::SpaceOperation,
    types::SpaceIdWrap,
};

/// Listed in `/info` by a node that takes peer registrations.
pub const PEER_REGISTRATION_FEATURE: &str = "peer-registration-v1";
const NOT_HOSTED: &str = "this node does not host this space";
const NO_SUCH_PEER: &str = "no such peer for this space";
/// Longest peer address accepted.
const MAX_URL_BYTES: usize = 1024;
/// Largest signed approval accepted.
const MAX_APPROVAL_BYTES: usize = 16 * 1024;
/// Largest `/info` or registration answer read from another node.
const MAX_ANSWER_BYTES: usize = 128 * 1024;
/// A blob download has no fixed limit of its own; its reader gives up when
/// no data arrives. This bounds the whole request for a recorded address.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Spaces pulled from remembered peers at once.
const RECORDED_SYNC_CONCURRENCY: usize = 32;
/// How many of them belong to one owner, so that no owner keeps the others
/// waiting.
const RECORDED_SYNC_PER_OWNER: usize = 4;
/// Wait after a remembered peer's first failure; it doubles with each one.
const BACKOFF_FIRST: Duration = Duration::from_secs(2);
const BACKOFF_MAX: Duration = Duration::from_secs(5 * 60);
/// Peers with a wait kept at most.
const MAX_BACKOFFS: usize = 10_000;
/// Registrations taken per window for one DID the owner approved in a space.
const REGISTRATIONS_PER_WINDOW: u32 = 10;
const REGISTRATION_WINDOW: Duration = Duration::from_secs(60);
/// Approved DIDs counted at most per window.
const MAX_REGISTRATION_KEYS: usize = 10_000;
/// How long the answer to a registration is valid.
const ANSWER_TTL_SECS: i64 = 60;

/// A space and the DID of one of its peers.
pub(super) type PeerKey = (String, String);

/// Counts registrations per space and approved DID. There is no total, so
/// that nobody uses up the turn of another space.
#[derive(Default)]
pub(super) struct RegisterBudget {
    window_start: Option<Instant>,
    spent: HashMap<PeerKey, u32>,
}

impl RegisterBudget {
    fn try_spend(&mut self, space: &str, approved_did: &str, now: Instant) -> bool {
        if self.spent.len() >= MAX_REGISTRATION_KEYS
            || self
                .window_start
                .is_none_or(|start| now.duration_since(start) >= REGISTRATION_WINDOW)
        {
            self.window_start = Some(now);
            self.spent.clear();
        }
        let key = (space.to_string(), approved_did.to_string());
        let spent = self.spent.entry(key).or_insert(0);
        *spent += 1;
        *spent <= REGISTRATIONS_PER_WINDOW
    }
}

/// A remembered peer that failed, and when to try it again.
#[derive(Clone, Copy, Debug)]
pub(super) struct Backoff {
    failures: u32,
    until: Instant,
}

impl Backoff {
    fn after(previous: Option<Backoff>, now: Instant) -> Self {
        let failures = previous.map_or(0, |b| b.failures).saturating_add(1);
        let wait = BACKOFF_FIRST
            .saturating_mul(1 << (failures - 1).min(16))
            .min(BACKOFF_MAX);
        Self {
            failures,
            until: now + wait,
        }
    }
}

pub type PeerResult<T> = Result<T, (Status, String)>;

/// The signed token of a node that registers, and what it says.
pub struct Registration<'a> {
    pub token: &'a str,
    pub peer_did: &'a str,
    /// Where the node can be reached.
    pub url: Option<&'a str>,
    /// The address the node sent the registration to.
    pub to: &'a str,
}

/// What a node sends to become a peer. The rest is in the signed token.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterPeerRequest {
    pub approval: SignedApproval,
}

/// A [`HostApproval`] in transit; both parts are base64url without padding.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedApproval {
    /// The owner's signed approval to host the space.
    pub owner: String,
    /// The grant from the node's key for the space to the node's DID, when
    /// the owner approved that key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

impl From<HostApproval> for SignedApproval {
    fn from(approval: HostApproval) -> Self {
        let encode = |raw| base64::encode_config(raw, base64::URL_SAFE_NO_PAD);
        Self {
            owner: encode(approval.owner),
            link: approval.link.map(encode),
        }
    }
}

impl SignedApproval {
    fn decode(&self) -> PeerResult<HostApproval> {
        let decode = |text: &String| {
            if text.len() > MAX_APPROVAL_BYTES {
                return refuse(Status::PayloadTooLarge, "the approval is too large");
            }
            base64::decode_config(text, base64::URL_SAFE_NO_PAD)
                .map_err(|_| (Status::BadRequest, "the approval is not base64url".into()))
        };
        Ok(HostApproval {
            owner: decode(&self.owner)?,
            link: self.link.as_ref().map(decode).transpose()?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterPeerResponse {
    pub node_id: String,
    /// `active` or `pending`.
    pub status: String,
    /// The owner's signed approval for the answering node to host the space;
    /// absent when it holds none signed by the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<SignedApproval>,
    /// This answer, signed by the answering node for this one registration.
    pub answer: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectPeerRequest {
    /// Address of the other node.
    pub url: String,
    /// The DID the other node must have; without it, the node at `url` is
    /// identified by the owner approval it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectPeerResponse {
    pub node_id: String,
    pub url: String,
    /// What the other node answered: `active`, or `pending` until the owner
    /// accepts this node there.
    pub status: String,
    /// Whether the other node was told where to reach this one
    /// (`replication.public_url`). Without it, changes only flow here.
    pub two_way: bool,
}

/// One remembered peer as shown to the owner.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    pub node_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The DID the owner approved, when that is not the node's own: the key
    /// the node hands out for the space.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_as: Option<String>,
    /// `active`, `pending`, `blocked`, or `cancelled` when the owner's
    /// approval no longer holds.
    pub status: String,
    /// Whether the owner's approval for the peer to host the space is still
    /// valid. Without it the peer gets nothing, whatever its status.
    pub approved_to_host: bool,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
}

/// A peer address in the form it is stored and used: `https` (or `http` when
/// private addresses are allowed), a host, no credentials, query or fragment,
/// and no trailing slash. Whether the host resolves to a permitted address is
/// checked at every request.
pub fn normalize_peer_url(raw: &str, allow_private: bool) -> Result<String, &'static str> {
    if raw.len() > MAX_URL_BYTES {
        return Err("the node address is too long");
    }
    let url = Url::parse(raw.trim()).map_err(|_| "the node address is not a URL")?;
    if url.scheme() != "https" && !(allow_private && url.scheme() == "http") {
        return Err("the node address must start with https://");
    }
    let Some(host) = url.host_str() else {
        return Err("the node address has no host");
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the node address must not contain credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("the node address must not contain a query or fragment");
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse() {
        if !scope(allow_private).permits(ip) {
            return Err("the node address is not a public address");
        }
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

fn scope(allow_private: bool) -> AddressScope {
    if allow_private {
        AddressScope::PeerNetwork
    } else {
        AddressScope::PublicOnly
    }
}

fn unavailable<E>(_: E) -> (Status, String) {
    tracing::info!("peer registration storage failed");
    (
        Status::ServiceUnavailable,
        "peer records are unavailable; retry later".into(),
    )
}

/// Why the other node did not take a registration, in this node's own words:
/// what the other one wrote is not repeated to the owner.
fn registration_refusal(status: u16) -> String {
    match status {
        403 => "the other node did not accept the owner's approval for this node, or the owner \
                blocked this node there"
            .into(),
        404 => "the other node does not host this space, or replication is off there".into(),
        409 => "the other node remembers too many peers for this space".into(),
        421 => "the other node goes by a different address, or its replication.public_url is \
                not set"
            .into(),
        429 => "the other node takes no more registrations for now; retry in a minute".into(),
        503 => "the other node cannot take registrations right now; retry later".into(),
        _ => format!("the other node refused the registration ({status})"),
    }
}

fn refuse<T>(status: Status, message: impl Into<String>) -> PeerResult<T> {
    Err((status, message.into()))
}

impl Replicator {
    fn require_approval(&self) -> bool {
        self.inner.config.require_peer_approval
    }

    /// `pending` only means something while this node requires approval.
    pub(super) fn effective_status(&self, record: &replication_peer::Model) -> PeerStatus {
        match record.peer_status() {
            PeerStatus::Pending if !self.require_approval() => PeerStatus::Active,
            status => status,
        }
    }

    /// Whether a node with a host grant for `space` that no block touches may
    /// pull it, given its record. A node seen for the first time is
    /// remembered: waiting for the owner when this node requires approval,
    /// active otherwise. Without a record there is no access.
    pub(super) async fn admit_approved_host(
        &self,
        space: &SpaceId,
        peer_did: &str,
        approved_did: &str,
    ) -> bool {
        let db = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let record = match replication_peers::get(db, &space_str, peer_did).await {
            Ok(None) => {
                if !self.spend_registration(&space_str, approved_did).await {
                    return false;
                }
                let _operation = match self.admit_space(space).await {
                    Ok(operation) => operation,
                    Err(_) => {
                        tracing::info!("peer was not remembered");
                        return false;
                    }
                };
                self.remember_peer(space, peer_did, approved_did, None, self.first_status())
                    .await
            }
            Ok(record) => Ok(record),
            Err(error) => Err(unavailable(error)),
        };
        let Ok(Some(record)) = record else {
            return false;
        };
        if self.effective_status(&record) != PeerStatus::Active {
            return false;
        }
        if replication_peers::touch(db, &record).await.is_err() {
            tracing::info!("peer last-seen time was not updated");
        }
        true
    }

    async fn spend_registration(&self, space: &str, approved_did: &str) -> bool {
        self.inner
            .register_budget
            .lock()
            .await
            .try_spend(space, approved_did, Instant::now())
    }

    /// Remember a peer. When the space's records are full, those of nodes
    /// the owner no longer approves make room.
    async fn remember_peer(
        &self,
        space: &SpaceId,
        peer_did: &str,
        approved_did: &str,
        url: Option<&str>,
        status: PeerStatus,
    ) -> PeerResult<Option<replication_peer::Model>> {
        let db = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let remember =
            || replication_peers::remember(db, &space_str, peer_did, approved_did, url, status);
        if let Some(record) = remember().await.map_err(unavailable)? {
            return Ok(Some(record));
        }
        for record in replication_peers::list(db, &space_str)
            .await
            .map_err(unavailable)?
        {
            if !self.approved(space, &record.peer_did).await? {
                replication_peers::forget(db, &space_str, &record.peer_did)
                    .await
                    .map_err(unavailable)?;
            }
        }
        remember().await.map_err(unavailable)
    }

    /// A grant of the owner with which the peer may host `space`, through
    /// none of the `blocked` DIDs.
    async fn usable_grant(
        &self,
        space: &SpaceId,
        peer_did: &str,
        blocked: &HashSet<String>,
    ) -> PeerResult<Option<HostGrant>> {
        self.inner
            .tinycloud
            .usable_host_grant(space, peer_did, blocked)
            .await
            .map_err(unavailable)
    }

    /// Whether the owner lets the peer host `space`, blocked or not.
    async fn approved(&self, space: &SpaceId, peer_did: &str) -> PeerResult<bool> {
        let grant = self.usable_grant(space, peer_did, &HashSet::new()).await?;
        Ok(grant.is_some())
    }

    async fn blocked(&self, space: &SpaceId) -> PeerResult<HashSet<String>> {
        replication_peers::blocked(self.inner.tinycloud.connection(), &space.to_string())
            .await
            .map_err(unavailable)
    }

    fn first_status(&self) -> PeerStatus {
        if self.require_approval() {
            PeerStatus::Pending
        } else {
            PeerStatus::Active
        }
    }

    /// Peers of `space` this node pulls from because they registered or were
    /// connected: active, with an address, and still approved to host it
    /// through no DID in `blocked`.
    pub(super) async fn recorded_peers(
        &self,
        space: &SpaceId,
        records: &[replication_peer::Model],
        blocked: &HashSet<String>,
    ) -> Vec<(String, PeerAddress)> {
        let mut peers = Vec::new();
        for record in records {
            let Some(url) = &record.url else { continue };
            if self.may_pull_from(space, record, blocked).await {
                peers.push((record.peer_did.clone(), PeerAddress::recorded(url)));
            }
        }
        peers
    }

    async fn may_pull_from(
        &self,
        space: &SpaceId,
        record: &replication_peer::Model,
        blocked: &HashSet<String>,
    ) -> bool {
        self.effective_status(record) == PeerStatus::Active
            && self
                .usable_grant(space, &record.peer_did, blocked)
                .await
                .is_ok_and(|grant| grant.is_some())
    }

    /// Fail when the owner blocked or cancelled this peer since the pass
    /// over it began.
    pub(super) async fn check_still_a_peer(
        &self,
        space: &SpaceId,
        peer_did: &str,
        address: &PeerAddress,
    ) -> anyhow::Result<()> {
        let db = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let blocked = replication_peers::blocked(db, &space_str).await?;
        let allowed = !blocked.contains(plain_did(peer_did))
            && if address.recorded {
                match replication_peers::get(db, &space_str, peer_did).await? {
                    Some(record) => self.may_pull_from(space, &record, &blocked).await,
                    None => false,
                }
            } else {
                self.revoked_approval(space, peer_did).await.is_none()
            };
        anyhow::ensure!(allowed, "the owner no longer allows this peer");
        Ok(())
    }

    /// Pull from remembered peers until shutdown. It runs next to
    /// [`Replicator::run_loop`], so that peers any owner can add, which may
    /// be slow or switched off, never hold up the configured ones. Each
    /// space is pulled in its own task for the same reason: a slow peer
    /// holds up only the space it belongs to.
    pub async fn run_recorded_loop(&self, mut shutdown: rocket::Shutdown) {
        let period = Duration::from_millis(self.inner.config.poll_interval_ms.max(50));
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut tasks = tokio::task::JoinSet::new();
        // Spaces being pulled, with their owners.
        let mut running: HashMap<String, String> = HashMap::new();
        // Spaces take turns when there are more than fit at once: the one
        // whose last turn is longest ago comes first.
        let mut turns: HashMap<String, u64> = HashMap::new();
        let mut turn = 0;
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                Some(done) = tasks.join_next() => {
                    match done {
                        Ok(space) => {
                            running.remove(&space);
                        }
                        // Which space it was is unknown; start over.
                        Err(_) => {
                            tracing::info!("remembered peers sync task failed");
                            tasks.shutdown().await;
                            running.clear();
                        }
                    }
                    continue;
                }
                _ = &mut shutdown => break,
            }
            let db = self.inner.tinycloud.connection();
            let mut spaces = match replication_peers::spaces_with_address(db).await {
                Ok(spaces) => spaces,
                Err(error) => {
                    let kind = failure_kind(&error);
                    tracing::info!(kind, "remembered peers could not be read");
                    continue;
                }
            };
            let known: HashSet<&String> = spaces.iter().collect();
            turns.retain(|space, _| known.contains(space));
            spaces.sort_by_cached_key(|space| (turns.get(space).copied(), space.clone()));
            for space in spaces {
                if running.len() >= RECORDED_SYNC_CONCURRENCY {
                    break;
                }
                let Ok(id) = space.parse::<SpaceId>() else {
                    continue;
                };
                let owner = id.did().to_string();
                if running.contains_key(&space)
                    || running.values().filter(|other| **other == owner).count()
                        >= RECORDED_SYNC_PER_OWNER
                {
                    continue;
                }
                turn += 1;
                turns.insert(space.clone(), turn);
                running.insert(space.clone(), owner);
                let replicator = self.clone();
                tasks.spawn(async move {
                    replicator.sync_recorded_space(&id).await;
                    space
                });
            }
        }
    }

    /// One pass over the remembered peers, a few spaces at a time. A peer
    /// that fails is left alone for a while, longer after each failure.
    pub(super) async fn sync_recorded_once(&self) -> anyhow::Result<Vec<SyncSpaceReport>> {
        let db = self.inner.tinycloud.connection();
        let spaces = replication_peers::spaces_with_address(db).await?;
        Ok(stream::iter(spaces)
            .map(|space| async move { self.sync_recorded_space(&space.parse().ok()?).await })
            .buffer_unordered(RECORDED_SYNC_CONCURRENCY)
            .filter_map(|report| async move { report })
            .collect()
            .await)
    }

    async fn sync_recorded_space(&self, space: &SpaceId) -> Option<SyncSpaceReport> {
        let mut peers = self.discover_peers(space).await;
        let space_str = space.to_string();
        let key = |peer_did: &str| (space_str.clone(), peer_did.to_string());
        {
            let now = Instant::now();
            let backoff = self.inner.peer_backoff.lock().await;
            peers.retain(|(peer_did, address)| {
                address.recorded && backoff.get(&key(peer_did)).is_none_or(|b| b.until <= now)
            });
        }
        if peers.is_empty() {
            return None;
        }
        let report = match self.sync_space_with(space, peers).await {
            Ok(report) => report,
            Err(error) => {
                let kind = failure_kind(error.as_ref());
                tracing::info!(kind, "remembered peers space pass failed");
                return None;
            }
        };
        let mut backoff = self.inner.peer_backoff.lock().await;
        for outcome in &report.peers {
            let key = key(&outcome.peer_did);
            if outcome.error.is_none() {
                backoff.remove(&key);
                continue;
            }
            let now = Instant::now();
            if backoff.len() >= MAX_BACKOFFS {
                backoff.retain(|_, wait| wait.until > now);
            }
            if backoff.len() < MAX_BACKOFFS {
                let next = Backoff::after(backoff.get(&key).copied(), now);
                backoff.insert(key, next);
            }
        }
        Some(report)
    }

    /// Send a request to a peer. An address set by this node's operator or
    /// the node registry is used as is. One that came from a peer is resolved
    /// and checked first, and the connection goes only to the checked
    /// address.
    pub(super) async fn peer_get(
        &self,
        address: &PeerAddress,
        path: &str,
        token: &str,
        timeout: Option<Duration>,
    ) -> anyhow::Result<reqwest::Response> {
        use anyhow::Context as _;
        let url = format!("{address}{path}");
        if address.recorded {
            return self
                .checked_request(
                    Method::GET,
                    &url,
                    Some(token),
                    None,
                    timeout.unwrap_or(DOWNLOAD_TIMEOUT),
                )
                .await
                .with_context(|| format!("GET {url} failed"));
        }
        let mut request = self.inner.client.get(&url).bearer_auth(token);
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        request
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))
    }

    async fn checked_request(
        &self,
        method: Method,
        url: &str,
        token: Option<&str>,
        json: Option<Vec<u8>>,
        timeout: Duration,
    ) -> anyhow::Result<reqwest::Response> {
        let url = Url::parse(url)?;
        let policy = &self.inner.egress;
        let scope = scope(self.inner.config.allow_private_peer_addresses);
        let destination = policy.resolve_url_scoped(&url, scope).await?;
        Ok(peer_request(
            Arc::clone(policy),
            destination,
            method,
            token,
            json,
            timeout,
        )
        .await?)
    }

    async fn hosts_space(&self, space: &SpaceId) -> PeerResult<bool> {
        space_model::Entity::find_by_id(SpaceIdWrap(space.clone()))
            .one(self.inner.tinycloud.connection())
            .await
            .map(|row| row.is_some())
            .map_err(unavailable)
    }

    /// Forget earlier failures of a peer: it was just heard from.
    async fn clear_backoff(&self, space: &str, peer_did: &str) {
        let key = (space.to_string(), peer_did.to_string());
        self.inner.peer_backoff.lock().await.remove(&key);
    }

    /// Hold off a purge of `space` while its peer records change.
    async fn admit_peer_change(&self, space: &SpaceId) -> PeerResult<Option<SpaceOperation>> {
        match self.admit_space(space).await {
            Ok(operation) => Ok(operation),
            Err(_) if matches!(self.space_purged(space).await, Ok(true)) => {
                refuse(Status::NotFound, NOT_HOSTED)
            }
            Err(error) => Err(unavailable(error)),
        }
    }

    /// Check an approval another node presented for itself. Returns it with
    /// the DID the owner approved.
    async fn check_approval(
        &self,
        space: &SpaceId,
        node_did: &str,
        approval: &SignedApproval,
    ) -> PeerResult<(HostApproval, String)> {
        let approval = approval.decode()?;
        let approved_did = approval
            .check(space, node_did, OffsetDateTime::now_utc())
            .await
            .map_err(|error| (Status::Forbidden, error.to_string()))?;
        // Storing a hosting approval can create the space's row. A node only
        // takes peers for a space it hosts already.
        if !self.hosts_space(space).await? {
            return refuse(Status::NotFound, NOT_HOSTED);
        }
        Ok((approval, approved_did))
    }

    /// Store a checked approval, so that a later cancellation by the owner
    /// applies to it.
    async fn store_approval(
        &self,
        space: &SpaceId,
        node_did: &str,
        approval: &HostApproval,
    ) -> PeerResult<()> {
        for raw in std::iter::once(&approval.owner).chain(&approval.link) {
            let stored = self.inner.tinycloud.apply_peer_delegation(space, raw, true);
            match stored.await {
                Ok(_) => {}
                Err(TxError::InvalidDelegation(
                    DelegationError::Revoked(_)
                    | DelegationError::ParentRevoked(_)
                    | DelegationError::AncestorRevoked { .. },
                )) => {
                    return refuse(Status::Forbidden, "the owner cancelled this approval");
                }
                Err(TxError::Db(error)) => return Err(unavailable(error)),
                Err(_) => {
                    tracing::info!("peer approval was not stored");
                    return refuse(Status::Forbidden, "this node cannot accept the approval");
                }
            }
        }
        if !self.approved(space, node_did).await? {
            return refuse(Status::Forbidden, "the owner cancelled this approval");
        }
        Ok(())
    }

    /// Take the registration of a node for `space`. Registering again updates
    /// the address; it never accepts a pending peer or unblocks a blocked
    /// one.
    pub async fn register_peer(
        &self,
        space: &SpaceId,
        registration: Registration<'_>,
        request: &RegisterPeerRequest,
    ) -> PeerResult<RegisterPeerResponse> {
        let peer_did = registration.peer_did;
        let signer = self.inner.tinycloud.host_signer();
        if did_principal_matches(peer_did, signer.host_did()) {
            return refuse(Status::BadRequest, "a node cannot register with itself");
        }
        let url = registration
            .url
            .map(|url| normalize_peer_url(url, self.inner.config.allow_private_peer_addresses))
            .transpose()
            .map_err(|message| (Status::BadRequest, message.to_string()))?;
        match self.inner.public_url.as_deref() {
            Some(own) if own == registration.to => {}
            Some(_) => {
                return refuse(
                    Status::MisdirectedRequest,
                    "this node goes by a different address",
                )
            }
            None => {
                return refuse(
                    Status::MisdirectedRequest,
                    "this node takes no registrations until its replication.public_url is set",
                )
            }
        }
        let (approval, approved_did) = self
            .check_approval(space, peer_did, &request.approval)
            .await?;

        let db = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let blocked_node = || refuse(Status::Forbidden, "the owner blocked this node");
        let blocked = self.blocked(space).await?;
        if blocked.contains(peer_did) && !blocked.contains(&approved_did) {
            // Blocked before this node knew which key the owner approved for
            // it: the block covers both.
            let _operation = self.admit_peer_change(space).await?;
            replication_peers::block(db, &space_str, peer_did, &[approved_did])
                .await
                .map_err(unavailable)?;
            return blocked_node();
        }
        if blocked.contains(peer_did) || blocked.contains(&approved_did) {
            return blocked_node();
        }
        if !self.spend_registration(&space_str, &approved_did).await {
            return refuse(
                Status::TooManyRequests,
                "too many registrations; retry later",
            );
        }
        let _operation = self.admit_peer_change(space).await?;
        self.store_approval(space, peer_did, &approval).await?;
        let blocked = self.blocked(space).await?;
        let usable = self.usable_grant(space, peer_did, &blocked).await?;
        if usable.is_none() {
            return blocked_node();
        }
        let Some(record) = self
            .remember_peer(
                space,
                peer_did,
                &approved_did,
                url.as_deref(),
                self.first_status(),
            )
            .await?
        else {
            return refuse(Status::Conflict, "this space has too many peers");
        };
        let status = self.effective_status(&record);
        if status == PeerStatus::Blocked {
            return blocked_node();
        }
        replication_peers::update_address(db, &space_str, peer_did, &approved_did, url.as_deref())
            .await
            .map_err(unavailable)?;
        self.clear_backoff(&space_str, peer_did).await;
        let approval = self
            .inner
            .tinycloud
            .own_host_approval(space)
            .await
            .map_err(unavailable)?;
        let answer = sign_peer_answer_ucan(
            signer,
            peer_did,
            space,
            registration.token,
            status.as_str(),
            ANSWER_TTL_SECS,
        )
        .map_err(unavailable)?;
        tracing::info!(status = status.as_str(), "peer registered");
        Ok(RegisterPeerResponse {
            node_id: signer.host_did().to_string(),
            status: status.as_str().to_string(),
            approval: approval.map(SignedApproval::from),
            answer,
        })
    }

    /// Register this node at the node at `request.url` for `space`, then
    /// remember that node as a peer. The caller checked that the owner asked
    /// for it.
    pub async fn connect_peer(
        &self,
        space: &SpaceId,
        request: &ConnectPeerRequest,
    ) -> PeerResult<ConnectPeerResponse> {
        let config = &self.inner.config;
        let url = normalize_peer_url(&request.url, config.allow_private_peer_addresses)
            .map_err(|message| (Status::BadRequest, message.to_string()))?;
        let signer = self.inner.tinycloud.host_signer();
        // A purge waits for admitted work, so none is held while the other
        // node is asked.
        let own_approval = {
            let _operation = self.admit_peer_change(space).await?;
            self.inner
                .tinycloud
                .own_host_approval(space)
                .await
                .map_err(unavailable)?
        };
        let Some(own_approval) = own_approval else {
            return refuse(
                Status::Conflict,
                "this node has no approval signed by the owner to host this space",
            );
        };

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Info {
            node_id: String,
            #[serde(default)]
            features: Vec<String>,
        }
        let info: Info = self
            .ask(Method::GET, &format!("{url}/info"), None, None, |status| {
                format!("no TinyCloud node answers at this address ({status})")
            })
            .await?;
        let node_id = plain_did(&info.node_id).to_string();
        if did_key_public_key(&node_id).is_err() {
            return refuse(
                Status::BadGateway,
                "the other node gave no usable identifier",
            );
        }
        if did_principal_matches(&node_id, signer.host_did()) {
            return refuse(Status::BadRequest, "this is the address of this node");
        }
        if request
            .node_id
            .as_deref()
            .is_some_and(|expected| !did_principal_matches(expected, &node_id))
        {
            return refuse(Status::Conflict, "a different node answers at this address");
        }
        if !info.features.iter().any(|f| f == PEER_REGISTRATION_FEATURE) {
            return refuse(
                Status::Conflict,
                "the other node takes no peer registrations: replication is off there, or its \
                 version is too old",
            );
        }

        let public_url = self.inner.public_url.as_deref();
        let token = sign_peer_registration_ucan(signer, &node_id, space, public_url, &url, 60)
            .map_err(unavailable)?;
        let body = serde_json::to_vec(&RegisterPeerRequest {
            approval: own_approval.into(),
        })
        .map_err(unavailable)?;
        let answer: RegisterPeerResponse = self
            .ask(
                Method::POST,
                &format!("{url}/replication/spaces/{space}/peers/register"),
                Some(&token),
                Some(body),
                registration_refusal,
            )
            .await?;
        let Some(status) =
            answered_status(&answer.answer, signer.host_did(), &node_id, space, &token).await
        else {
            return refuse(
                Status::BadGateway,
                "the other node's answer to the registration is not signed by it",
            );
        };
        let Some(approval) = &answer.approval else {
            return refuse(
                Status::Conflict,
                "the other node has no approval signed by the owner to host this space",
            );
        };
        let (approval, approved_did) = self.check_approval(space, &node_id, approval).await?;

        let _operation = self.admit_peer_change(space).await?;
        self.store_approval(space, &node_id, &approval).await?;
        let db = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let known = self
            .remember_peer(
                space,
                &node_id,
                &approved_did,
                Some(&url),
                PeerStatus::Active,
            )
            .await?;
        if known.is_none() {
            return refuse(Status::Conflict, "this space has too many peers");
        }
        // The owner asked for this peer, so it is accepted here even if it
        // was pending or blocked before.
        replication_peers::update_address(db, &space_str, &node_id, &approved_did, Some(&url))
            .await
            .map_err(unavailable)?;
        self.accept_known(space, &node_id).await?;
        self.clear_backoff(&space_str, &node_id).await;
        Ok(ConnectPeerResponse {
            node_id,
            url,
            status: status.as_str().to_string(),
            two_way: public_url.is_some(),
        })
    }

    /// A JSON answer from another node. `refusal` words an answer that is an
    /// error, by its HTTP status.
    async fn ask<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        token: Option<&str>,
        json: Option<Vec<u8>>,
        refusal: fn(u16) -> String,
    ) -> PeerResult<T> {
        let mut response = self
            .checked_request(method, url, token, json, LOG_REQUEST_TIMEOUT)
            .await
            .map_err(|error| {
                let kind = failure_kind(error.as_ref());
                tracing::info!(kind, "peer node was not reached");
                (
                    Status::BadGateway,
                    "the other node could not be reached".to_string(),
                )
            })?;
        let status = response.status();
        if !status.is_success() {
            return refuse(Status::BadGateway, refusal(status.as_u16()));
        }
        let unreadable = || {
            (
                Status::BadGateway,
                "the other node gave an unreadable answer".to_string(),
            )
        };
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unreadable())? {
            if body.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(unreadable());
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| unreadable())
    }

    /// The peers remembered for `space`, pending and blocked ones included.
    pub async fn list_peers(&self, space: &SpaceId) -> PeerResult<Vec<PeerView>> {
        if !self.hosts_space(space).await? {
            return refuse(Status::NotFound, NOT_HOSTED);
        }
        let records =
            replication_peers::list(self.inner.tinycloud.connection(), &space.to_string())
                .await
                .map_err(unavailable)?;
        // Peers by DID, with the DID the owner approved.
        let blocked_rows: Vec<(String, String)> = records
            .iter()
            .filter(|record| record.peer_status() == PeerStatus::Blocked)
            .map(|record| (record.peer_did.clone(), record.host_did.clone()))
            .collect();
        let blocked: HashSet<String> = blocked_rows.iter().map(|(did, _)| did.clone()).collect();
        let mut views = Vec::new();
        for record in records {
            // An approved key blocked together with its node is shown there.
            if blocked.contains(&record.peer_did)
                && blocked_rows
                    .iter()
                    .any(|(did, host)| *did != record.peer_did && *host == record.peer_did)
            {
                continue;
            }
            let usable = self.usable_grant(space, &record.peer_did, &blocked);
            let usable = usable.await?.is_some();
            let approved = usable || self.approved(space, &record.peer_did).await?;
            let status = if blocked.contains(&record.peer_did) || (approved && !usable) {
                PeerStatus::Blocked.as_str()
            } else if !approved {
                "cancelled"
            } else {
                self.effective_status(&record).as_str()
            };
            views.push(PeerView {
                status: status.to_string(),
                approved_to_host: approved,
                approved_as: (record.host_did != record.peer_did).then_some(record.host_did),
                first_seen_unix: record.first_seen.unix_timestamp(),
                last_seen_unix: record.last_seen.unix_timestamp(),
                node_id: record.peer_did,
                url: record.url,
            });
        }
        Ok(views)
    }

    /// Accept a remembered peer for the owner. What was blocked together
    /// with it is unblocked too.
    pub async fn accept_peer(&self, space: &SpaceId, node_id: &str) -> PeerResult<()> {
        let peer_did = plain_did(node_id);
        let _operation = self.admit_peer_change(space).await?;
        if !self.accept_known(space, peer_did).await? {
            return refuse(Status::NotFound, NO_SUCH_PEER);
        }
        self.clear_backoff(&space.to_string(), peer_did).await;
        Ok(())
    }

    /// Accept a peer that has a record; `false` without one. The DIDs its
    /// permission passes through are unblocked only when no other permission
    /// lets it in: a key the owner blocked for itself stays blocked.
    async fn accept_known(&self, space: &SpaceId, peer_did: &str) -> PeerResult<bool> {
        let db = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let Some(record) = replication_peers::get(db, &space_str, peer_did)
            .await
            .map_err(unavailable)?
        else {
            return Ok(false);
        };
        let mut blocked = self.blocked(space).await?;
        blocked.remove(peer_did);
        let usable = self.usable_grant(space, peer_did, &blocked).await?;
        let also = if usable.is_some() {
            Vec::new()
        } else {
            let grants = self
                .inner
                .tinycloud
                .host_grants(space, peer_did)
                .await
                .map_err(unavailable)?;
            grants
                .iter()
                .find(|grant| grant.approved.contains(&record.host_did))
                .or(grants.first())
                .map_or(vec![record.host_did], |grant| grant.chain.clone())
        };
        replication_peers::accept(db, &space_str, peer_did, &also)
            .await
            .map_err(unavailable)
    }

    /// Block a node for the owner, whether it is remembered or not, together
    /// with the key the owner approved for it.
    pub async fn block_peer(&self, space: &SpaceId, node_id: &str) -> PeerResult<()> {
        let peer_did = plain_did(node_id);
        if did_key_public_key(peer_did).is_err() {
            return refuse(Status::NotFound, NO_SUCH_PEER);
        }
        let _operation = self.admit_peer_change(space).await?;
        let db = self.inner.tinycloud.connection();
        let space_str = space.to_string();
        let blocked = self.blocked(space).await?;
        // The node itself first: looking up its keys can take a while in a
        // space with many grants.
        let full = || refuse(Status::Conflict, "this space has too many blocked nodes");
        if !replication_peers::block(db, &space_str, peer_did, &[])
            .await
            .map_err(unavailable)?
        {
            return full();
        }
        let approved = self
            .inner
            .tinycloud
            .approved_host_dids(space, peer_did, &blocked, MAX_BLOCKED_PER_SPACE)
            .await
            .map_err(unavailable)?;
        if replication_peers::block(db, &space_str, peer_did, &approved)
            .await
            .map_err(unavailable)?
        {
            Ok(())
        } else {
            full()
        }
    }
}

/// The status in `answer`, if `node_id` signed it for `own_did` as the answer
/// to `registration`.
async fn answered_status(
    answer: &str,
    own_did: &str,
    node_id: &str,
    space: &SpaceId,
    registration: &str,
) -> Option<PeerStatus> {
    let answer = PeerToken::verify(answer, own_did).await.ok()?;
    let fact = answer.fact(PEER_ANSWER_FACT)?;
    let text = |name| fact.get(name).and_then(|value| value.as_str());
    if answer.peer_did != node_id
        || !answer.grants(space, PEER_ANSWER_ABILITY)
        || text("registration") != Some(&peer_registration_digest(registration))
    {
        return None;
    }
    match text("status")? {
        "active" => Some(PeerStatus::Active),
        "pending" => Some(PeerStatus::Pending),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{normalize_peer_url, Backoff, BACKOFF_FIRST, BACKOFF_MAX};
    use std::time::Instant;

    #[test]
    fn a_failing_peer_is_tried_less_often_up_to_a_limit() {
        let now = Instant::now();
        let first = Backoff::after(None, now);
        assert_eq!(first.until, now + BACKOFF_FIRST);
        let second = Backoff::after(Some(first), now);
        assert_eq!(second.until, now + BACKOFF_FIRST * 2);
        let many = (0..100).fold(second, |b, _| Backoff::after(Some(b), now));
        assert_eq!(many.until, now + BACKOFF_MAX);
    }

    #[test]
    fn peer_addresses_must_be_public_https_unless_private_ones_are_allowed() {
        assert_eq!(
            normalize_peer_url(" https://node.example.com/ ", false).unwrap(),
            "https://node.example.com"
        );
        assert_eq!(
            normalize_peer_url("https://example.com:8443/tc/", false).unwrap(),
            "https://example.com:8443/tc"
        );
        for refused in [
            "node.example.com",
            "ftp://node.example.com",
            "http://node.example.com",
            "https://user:pw@node.example.com",
            "https://node.example.com/?a=1",
            "https://node.example.com/#x",
            "https://127.0.0.1:8081",
            "https://10.0.0.5",
            "https://169.254.169.254",
            "https://[::1]:8081",
            "https://2130706433",
        ] {
            assert!(normalize_peer_url(refused, false).is_err(), "{refused}");
        }
        assert!(normalize_peer_url(&format!("https://e.com/{}", "a".repeat(2000)), false).is_err());
        assert!(normalize_peer_url("http://192.168.1.20:8081", true).is_ok());
        for refused in [
            "https://0.0.0.0",
            "http://169.254.169.254",
            "http://[fe80::1]:8081",
        ] {
            assert!(normalize_peer_url(refused, true).is_err(), "{refused}");
        }
    }
}
