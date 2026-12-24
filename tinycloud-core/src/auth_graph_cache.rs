//! Bounded, sharded in-process LRU cache for **immutable** content-addressed
//! authorization graph nodes.
//!
//! Cached entries store only immutable material keyed by stored delegation ID
//! (`Hash`): the `delegation` row (including its recorded `serialization` bytes
//! and `serialization_format`), resolved `delegation_mode`, sorted `abilities`,
//! `parent_delegation` edges, and any canonical `delegation_cid_alias` lock
//! mapping.
//!
//! Zero mutable state is cached here — no revocations, no tombstones, no
//! session retirements, no renewals, no space lifecycle rows, no replay rows,
//! and no `LISTEN`/`NOTIFY` invalidation bus. Every authorization check that
//! resolves the closure from RAM executes one lightweight Primary SQL validity
//! query (`auth_graph::load_primary_validity`) against all mutable tables for
//! the resolved CID set and DID set, and for a closure with a policy root also
//! reads that root's row in the root registry (`policy_v3_root`), keeping
//! decisions strictly linearizable across arbitrary stateless nodes with zero
//! cross-node invalidation delay.

use std::{
    collections::{HashMap, HashSet},
    mem::size_of,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
};

use lru::LruCache;
use parking_lot::Mutex;
use sea_orm::ConnectionTrait;
use tinycloud_auth::resource::SpaceId;

use crate::{
    auth_graph::{
        effective_ends, load_primary_validity, AuthGraphSnapshot, ChainTraversalError,
        ClosureWithModes, PreflightGraph,
    },
    hash::Hash,
    models::{abilities, delegation, delegation_mode, revocation::MAX_CHAIN_TRAVERSAL_NODES},
};

/// Default byte-estimated LRU budget across all shards (64 MiB).
pub const DEFAULT_AUTH_GRAPH_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Number of independent LRU shards to reduce mutex contention under load.
pub const AUTH_GRAPH_CACHE_SHARDS: usize = 16;

/// One immutable delegation node stored behind an `Arc` in the sharded LRU.
#[derive(Clone, Debug)]
pub(crate) struct CachedDelegationNode {
    pub(crate) model: delegation::Model,
    pub(crate) abilities: Vec<abilities::Model>,
    pub(crate) parents: Vec<Hash>,
    pub(crate) lock_alias: Option<Hash>,
    pub(crate) mode: Option<delegation_mode::StoredDelegationMode>,
    pub(crate) estimated_bytes: usize,
}

impl CachedDelegationNode {
    pub(crate) fn new(
        mut model: delegation::Model,
        abilities: Vec<abilities::Model>,
        parents: Vec<Hash>,
        lock_alias: Option<Hash>,
        mode: Option<delegation_mode::StoredDelegationMode>,
    ) -> Self {
        // `first_seen_at` and `expiry` are read fresh on every Primary
        // validity query; never retain them in the immutable node cache.
        model.first_seen_at = None;
        model.expiry = None;
        let facts_bytes = model
            .facts
            .as_ref()
            .and_then(|facts| serde_json::to_vec(facts).ok())
            .map_or(0, |buf| buf.len());
        let abilities_bytes: usize = abilities
            .iter()
            .map(|ab| {
                let caveat_bytes = serde_json::to_vec(&ab.caveats).map_or(64, |buf| buf.len());
                size_of::<abilities::Model>()
                    .saturating_add(ab.resource.to_string().len())
                    .saturating_add(ab.ability.to_string().len())
                    .saturating_add(caveat_bytes)
            })
            .sum();
        let estimated_bytes = size_of::<Self>()
            .saturating_add(model.delegator.capacity())
            .saturating_add(model.delegatee.capacity())
            .saturating_add(model.serialization.capacity())
            .saturating_add(facts_bytes)
            .saturating_add(abilities_bytes)
            .saturating_add(parents.capacity().saturating_mul(size_of::<Hash>()));
        Self {
            model,
            abilities,
            parents,
            lock_alias,
            mode,
            estimated_bytes,
        }
    }
}

/// Snapshot of `AuthGraphCache` counters for diagnostics and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthGraphCacheStats {
    pub enabled: bool,
    pub entries: usize,
    pub bytes: usize,
    pub max_bytes: usize,
    pub hits: u64,
    pub closure_hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub validity_checks: u64,
}

struct Shard {
    lru: LruCache<Hash, Arc<CachedDelegationNode>>,
    bytes: usize,
    max_bytes: usize,
}

impl Shard {
    fn new(max_bytes: usize) -> Self {
        Self {
            lru: LruCache::unbounded(),
            bytes: 0,
            max_bytes,
        }
    }

    fn clear(&mut self) {
        self.lru.clear();
        self.bytes = 0;
    }

    fn insert(&mut self, id: Hash, node: Arc<CachedDelegationNode>) -> u64 {
        let size = node.estimated_bytes;
        if self.max_bytes == 0 || size > self.max_bytes {
            return 0;
        }
        if let Some(prev) = self.lru.pop(&id) {
            self.bytes = self.bytes.saturating_sub(prev.estimated_bytes);
        }
        let mut evicted = 0u64;
        while self.bytes.saturating_add(size) > self.max_bytes {
            let Some((_, oldest)) = self.lru.pop_lru() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(oldest.estimated_bytes);
            evicted += 1;
        }
        self.bytes = self.bytes.saturating_add(size);
        self.lru.put(id, node);
        evicted
    }
}

/// Sharded, byte-bounded LRU holding immutable content-addressed delegation
/// graph nodes only.
pub struct AuthGraphCache {
    enabled: AtomicBool,
    max_bytes: usize,
    shards: [Mutex<Shard>; AUTH_GRAPH_CACHE_SHARDS],
    hits: AtomicU64,
    closure_hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    validity_checks: AtomicU64,
}

impl std::fmt::Debug for AuthGraphCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthGraphCache")
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .field("max_bytes", &self.max_bytes)
            .field("shards", &AUTH_GRAPH_CACHE_SHARDS)
            .finish()
    }
}

type RamClosure = (Vec<Hash>, HashMap<Hash, Arc<CachedDelegationNode>>);
type CachedSnapshotResult = (AuthGraphSnapshot, HashMap<Hash, Hash>, Option<bool>);

impl AuthGraphCache {
    pub fn new(enabled: bool, max_bytes: usize) -> Self {
        let base = max_bytes / AUTH_GRAPH_CACHE_SHARDS;
        let remainder = max_bytes % AUTH_GRAPH_CACHE_SHARDS;
        let shards = std::array::from_fn(|index| {
            let shard_budget = base + usize::from(index < remainder);
            Mutex::new(Shard::new(shard_budget))
        });
        Self {
            enabled: AtomicBool::new(enabled),
            max_bytes,
            shards,
            hits: AtomicU64::new(0),
            closure_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            validity_checks: AtomicU64::new(0),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire) && self.max_bytes > 0
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.lock().clear();
        }
    }

    pub fn stats(&self) -> AuthGraphCacheStats {
        let mut entries = 0usize;
        let mut bytes = 0usize;
        for shard in &self.shards {
            let guard = shard.lock();
            entries = entries.saturating_add(guard.lru.len());
            bytes = bytes.saturating_add(guard.bytes);
        }
        AuthGraphCacheStats {
            enabled: self.enabled(),
            entries,
            bytes,
            max_bytes: self.max_bytes,
            hits: self.hits.load(Ordering::Relaxed),
            closure_hits: self.closure_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            validity_checks: self.validity_checks.load(Ordering::Relaxed),
        }
    }

    #[inline]
    fn shard_for(&self, id: &Hash) -> &Mutex<Shard> {
        let bytes = id.as_ref();
        let idx = usize::from(bytes[0]) % AUTH_GRAPH_CACHE_SHARDS;
        &self.shards[idx]
    }

    fn get(&self, id: &Hash) -> Option<Arc<CachedDelegationNode>> {
        self.shard_for(id).lock().lru.get(id).cloned()
    }

    /// Insert immutable content-addressed nodes fetched by `AuthGraphSnapshot::load_rows`.
    /// Only nodes that actually carry a stored `delegation` row should be inserted
    /// (missing rows are never negative-cached).
    pub(crate) fn insert_nodes(&self, nodes: Vec<(Hash, CachedDelegationNode)>) {
        if !self.enabled() || nodes.is_empty() {
            return;
        }
        let mut total_evicted = 0u64;
        for (id, node) in nodes {
            total_evicted += self.shard_for(&id).lock().insert(id, Arc::new(node));
        }
        if total_evicted > 0 {
            self.evictions.fetch_add(total_evicted, Ordering::Relaxed);
        }
    }

    /// Walk the immutable closure starting from `roots` purely in RAM.
    /// Returns `Ok(None)` if any reachable node is missing from the cache.
    fn resolve_closure_from_ram(
        &self,
        roots: &[Hash],
    ) -> Result<Option<RamClosure>, ChainTraversalError> {
        let mut nodes = roots.to_vec();
        nodes.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
        nodes.dedup();
        if nodes.len() > MAX_CHAIN_TRAVERSAL_NODES {
            return Err(ChainTraversalError::LimitExceeded);
        }
        if nodes.is_empty() {
            return Ok(Some((nodes, HashMap::new())));
        }

        let mut resolved: HashMap<Hash, Arc<CachedDelegationNode>> =
            HashMap::with_capacity(nodes.len());
        let mut visited: HashSet<Hash> = nodes.iter().copied().collect();
        let mut frontier = nodes.clone();
        let mut edge_count = 0usize;
        let edge_cap = MAX_CHAIN_TRAVERSAL_NODES * MAX_CHAIN_TRAVERSAL_NODES;

        while let Some(current) = frontier.pop() {
            let Some(cached) = self.get(&current) else {
                return Ok(None);
            };
            if !cached.parents.is_empty() {
                edge_count = edge_count.saturating_add(cached.parents.len());
                if edge_count > edge_cap {
                    return Err(ChainTraversalError::LimitExceeded);
                }
                for &parent in &cached.parents {
                    if visited.insert(parent) {
                        if visited.len() > MAX_CHAIN_TRAVERSAL_NODES {
                            return Err(ChainTraversalError::LimitExceeded);
                        }
                        nodes.push(parent);
                        frontier.push(parent);
                    }
                }
            }
            resolved.insert(current, cached);
        }
        Ok(Some((nodes, resolved)))
    }

    /// Resolve a `ClosureWithModes` from immutable RAM nodes without touching SQL
    /// (caller still acquires locks and re-authorizes inside its transaction).
    pub(crate) fn try_load_closure_with_modes(
        &self,
        roots: &[Hash],
    ) -> Option<Result<ClosureWithModes, ChainTraversalError>> {
        if !self.enabled() {
            return None;
        }
        let mut sorted_roots = roots.to_vec();
        sorted_roots.sort_by(|left, right| left.as_ref().cmp(right.as_ref()));
        sorted_roots.dedup();
        if sorted_roots.len() > MAX_CHAIN_TRAVERSAL_NODES {
            return Some(Err(ChainTraversalError::LimitExceeded));
        }
        if sorted_roots.is_empty() {
            return Some(Ok(ClosureWithModes {
                nodes: sorted_roots,
                edges: HashMap::new(),
                modes: HashMap::new(),
            }));
        }
        match self.resolve_closure_from_ram(&sorted_roots) {
            Err(err) => Some(Err(err)),
            Ok(None) => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
            Ok(Some((mut nodes, resolved))) => {
                let mut edges = HashMap::with_capacity(resolved.len());
                let mut modes = HashMap::with_capacity(resolved.len());
                for (&id, cached) in &resolved {
                    if let Some(mode) = cached.mode {
                        modes.insert(id, mode);
                    }
                    if !cached.parents.is_empty() {
                        edges.insert(id, cached.parents.clone());
                    }
                }
                for id in &mut nodes {
                    if let Some(canonical) = resolved.get(id).and_then(|node| node.lock_alias) {
                        *id = canonical;
                    }
                }
                self.closure_hits.fetch_add(1, Ordering::Relaxed);
                Some(Ok(ClosureWithModes {
                    nodes,
                    edges,
                    modes,
                }))
            }
        }
    }

    /// Resolve immutable graph nodes from RAM and validate every mutable table
    /// (`revocation`, `revocation_tombstone`, `session_retire`, `renewal_lease`
    /// plus `renewal_stamp`, `space`, and optional `invocation_replay`) via one
    /// lightweight Primary SQL query. The state of a policy root comes from
    /// `policy_v3_root`, read at every check of a closure that has one.
    ///
    /// Returns `Ok(None)` on cache miss (caller falls back to
    /// `AuthGraphSnapshot::load_rows` and populates immutable entries).
    pub(crate) async fn try_load_snapshot_with_primary_validity<C: ConnectionTrait>(
        &self,
        primary_db: &C,
        roots: &[Hash],
        identity: Option<(&str, &str, u64, i64)>,
        required_spaces: &[SpaceId],
        replay: Option<Hash>,
    ) -> Result<Option<CachedSnapshotResult>, ChainTraversalError> {
        if !self.enabled() {
            return Ok(None);
        }
        if roots.is_empty() {
            return Ok(Some((AuthGraphSnapshot::empty(), HashMap::new(), None)));
        }
        let Some((nodes, resolved)) = self.resolve_closure_from_ram(roots)? else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };

        let mut did_set = HashSet::with_capacity(resolved.len() * 2);
        for cached in resolved.values() {
            did_set.insert(cached.model.delegator.as_str());
            did_set.insert(cached.model.delegatee.as_str());
        }
        let dids: Vec<String> = did_set.into_iter().map(str::to_owned).collect();

        let policy_roots = resolved
            .values()
            .filter(|cached| delegation::has_policy_root_fact(&cached.model))
            .map(|cached| cached.model.id)
            .collect::<Vec<_>>();

        let validity = load_primary_validity(
            primary_db,
            &nodes,
            &policy_roots,
            &dids,
            identity,
            required_spaces,
            replay,
        )
        .await?;
        self.validity_checks.fetch_add(1, Ordering::Relaxed);

        let mut parents = HashMap::with_capacity(resolved.len());
        let mut delegations = HashMap::with_capacity(resolved.len());
        let mut abilities = HashMap::with_capacity(resolved.len());
        let mut modes = HashMap::with_capacity(resolved.len());
        let mut lock_aliases = HashMap::new();
        for (id, cached) in resolved {
            let (Some(&first_seen_at), Some(&expiry)) =
                (validity.first_seen_at.get(&id), validity.expiry.get(&id))
            else {
                let mut shard = self.shard_for(&id).lock();
                if let Some(evicted) = shard.lru.pop(&id) {
                    shard.bytes = shard.bytes.saturating_sub(evicted.estimated_bytes);
                }
                drop(shard);
                self.misses.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            };
            if !cached.parents.is_empty() {
                parents.insert(id, cached.parents.clone());
            }
            if !cached.abilities.is_empty() {
                abilities.insert(id, cached.abilities.clone());
            }
            if let Some(canonical) = cached.lock_alias {
                lock_aliases.insert(id, canonical);
            }
            if let Some(mode) = cached.mode {
                modes.insert(id, mode);
            }
            let mut model = cached.model.clone();
            model.first_seen_at = first_seen_at;
            model.expiry = expiry;
            delegations.insert(id, model);
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        let renewal_effective_ends = effective_ends(
            &parents,
            &delegations,
            &validity.revoked,
            validity.renewal_candidates,
        );
        let checked_spaces: HashSet<SpaceId> = required_spaces.iter().cloned().collect();
        let snapshot = AuthGraphSnapshot::from_cached(
            parents,
            delegations,
            abilities,
            validity.revoked,
            renewal_effective_ends,
            validity.retired,
            modes,
            checked_spaces,
            validity.present_spaces,
        )
        .with_live_policy_roots(validity.live_policy_roots);
        Ok(Some((snapshot, lock_aliases, validity.replayed)))
    }

    pub(crate) async fn try_load_preflight_with_primary_validity<C: ConnectionTrait>(
        &self,
        primary_db: &C,
        roots: &[Hash],
        identity: Option<(&str, &str, u64, i64)>,
        required_spaces: &[SpaceId],
    ) -> Result<Option<PreflightGraph>, ChainTraversalError> {
        let Some((snapshot, lock_aliases, _)) = self
            .try_load_snapshot_with_primary_validity(
                primary_db,
                roots,
                identity,
                required_spaces,
                None,
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(PreflightGraph::from_cached(
            roots,
            snapshot,
            lock_aliases,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::SpaceDatabase,
        hash::hash,
        keys::StaticSecret,
        migrations::Migrator,
        models::{
            actor, delegation, delegation_cid_alias, revocation, revocation_tombstone,
            session_retire, space,
        },
        storage::{either::Either, memory::MemoryStore},
        types::SpaceIdWrap,
    };
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, Database, DbBackend, Statement};
    use sea_orm_migration::MigratorTrait;
    use time::{Duration, OffsetDateTime};

    fn dummy_delegation(id: Hash, delegator: &str, delegatee: &str) -> delegation::Model {
        delegation::Model {
            id,
            delegator: delegator.to_owned(),
            delegatee: delegatee.to_owned(),
            expiry: Some(OffsetDateTime::now_utc() + Duration::hours(1)),
            issued_at: Some(OffsetDateTime::now_utc() - Duration::minutes(1)),
            not_before: None,
            facts: None,
            serialization: vec![0xaa; 64],
            serialization_format: 0,
            first_seen_at: Some(OffsetDateTime::now_utc()),
        }
    }

    #[test]
    fn sharded_lru_enforces_byte_budget_and_evicts() {
        let cache = AuthGraphCache::new(true, 16 * 1024);
        let mut inserted = 0usize;
        for i in 0..200u32 {
            let id = hash(&i.to_le_bytes());
            let node = CachedDelegationNode::new(
                dummy_delegation(id, "did:key:owner", "did:key:holder"),
                Vec::new(),
                Vec::new(),
                None,
                Some(delegation_mode::StoredDelegationMode::Attenuable),
            );
            cache.insert_nodes(vec![(id, node)]);
            inserted += 1;
        }
        let stats = cache.stats();
        assert!(stats.enabled);
        assert!(stats.bytes <= stats.max_bytes);
        assert!(stats.entries < inserted);
        assert!(stats.evictions > 0);
    }

    #[test]
    fn disabled_cache_always_misses() {
        let cache = AuthGraphCache::new(false, DEFAULT_AUTH_GRAPH_MAX_BYTES);
        let id = hash(b"disabled");
        let node = CachedDelegationNode::new(
            dummy_delegation(id, "did:key:a", "did:key:b"),
            Vec::new(),
            Vec::new(),
            None,
            Some(delegation_mode::StoredDelegationMode::Attenuable),
        );
        cache.insert_nodes(vec![(id, node)]);
        assert_eq!(cache.stats().entries, 0);
        assert!(cache.try_load_closure_with_modes(&[id]).is_none());
    }

    #[tokio::test]
    async fn postgres_two_pools_node_b_immediately_sees_revoke_retire_and_purge() {
        let Some(schema) =
            crate::test_support::PostgresTestSchema::new("auth_graph_two_pools").await
        else {
            return;
        };
        let node_a_conn = schema.conn.clone();
        // Open a completely separate connection pool simulating Node B.
        let node_b_conn = schema.connect(2).await;

        let space_id: SpaceId = "tinycloud:key:z6MkTwoPoolSpace:files".parse().unwrap();
        let owner = "did:key:z6MkOwnerTwoPool";
        let holder = "did:key:z6MkHolderTwoPool";
        let del_revoke = hash(b"delegation-revoke");
        let del_alias = hash(b"delegation-alias");
        let del_canonical = hash(b"delegation-canonical");
        let del_retire = hash(b"delegation-retire");
        let del_tomb = hash(b"delegation-tombstone");

        for actor_id in [owner, holder] {
            actor::ActiveModel {
                id: Set(actor_id.to_owned()),
            }
            .insert(&node_a_conn)
            .await
            .unwrap();
        }
        space::ActiveModel {
            id: Set(SpaceIdWrap(space_id.clone())),
        }
        .insert(&node_a_conn)
        .await
        .unwrap();
        for (id, d_owner, d_holder) in [
            (del_revoke, owner, holder),
            (del_alias, owner, holder),
            (del_retire, owner, "did:key:z6MkRetireTarget"),
            (del_tomb, owner, holder),
        ] {
            if d_holder == "did:key:z6MkRetireTarget" {
                actor::ActiveModel {
                    id: Set(d_holder.to_owned()),
                }
                .insert(&node_a_conn)
                .await
                .unwrap();
            }
            let model = dummy_delegation(id, d_owner, d_holder);
            delegation::ActiveModel {
                id: Set(model.id),
                delegator: Set(model.delegator),
                delegatee: Set(model.delegatee),
                expiry: Set(model.expiry),
                issued_at: Set(model.issued_at),
                not_before: Set(model.not_before),
                facts: Set(model.facts),
                serialization: Set(model.serialization),
                serialization_format: Set(model.serialization_format),
                first_seen_at: Set(model.first_seen_at),
            }
            .insert(&node_a_conn)
            .await
            .unwrap();
        }
        delegation_cid_alias::ActiveModel {
            id: Set(del_alias),
            canonical: Set(del_canonical),
            encrypted: Set(false),
        }
        .insert(&node_a_conn)
        .await
        .unwrap();

        // Populate Node B's immutable cache via cold load.
        let cache_b = AuthGraphCache::new(true, DEFAULT_AUTH_GRAPH_MAX_BYTES);
        let (cold, cold_aliases, _) = AuthGraphSnapshot::load_rows(
            &node_b_conn,
            &[del_revoke, del_alias, del_retire, del_tomb],
            None,
            None,
            std::slice::from_ref(&space_id),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            cold.all_spaces_present(std::slice::from_ref(&space_id)),
            Some(true)
        );
        cache_b.insert_nodes(cold.to_cached_nodes(&cold_aliases));
        assert_eq!(cache_b.stats().entries, 4);

        // Node B serves warm hit: nothing revoked, retired, tombstoned, or purged yet.
        let (warm, _, _) = cache_b
            .try_load_snapshot_with_primary_validity(
                &node_b_conn,
                &[del_revoke, del_alias, del_retire, del_tomb],
                None,
                std::slice::from_ref(&space_id),
                None,
            )
            .await
            .unwrap()
            .expect("warm cache hit");
        assert!(warm.is_parentless(&del_revoke));
        assert!(!warm.is_revoked(&del_revoke));
        assert!(!warm.is_revoked(&del_alias));
        assert!(!warm.is_revoked(&del_tomb));
        assert!(warm
            .retired_at("did:key:z6MkRetireTarget", OffsetDateTime::now_utc())
            .is_none());
        assert_eq!(
            warm.all_spaces_present(std::slice::from_ref(&space_id)),
            Some(true)
        );

        // 1. Node A commits direct revocation + aliased twin revocation.
        revocation::ActiveModel {
            id: Set(hash(b"rev-direct")),
            revoked: Set(del_revoke),
            revoker: Set(owner.to_owned()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
            serialization: Set(vec![]),
        }
        .insert(&node_a_conn)
        .await
        .unwrap();
        let twin_id = hash(b"delegation-alias-twin");
        delegation::ActiveModel {
            id: Set(twin_id),
            delegator: Set(owner.to_owned()),
            delegatee: Set(holder.to_owned()),
            expiry: Set(Some(OffsetDateTime::now_utc() + Duration::hours(1))),
            issued_at: Set(Some(OffsetDateTime::now_utc() - Duration::minutes(1))),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(vec![0xbb; 32]),
            serialization_format: Set(0),
            first_seen_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(&node_a_conn)
        .await
        .unwrap();
        delegation_cid_alias::ActiveModel {
            id: Set(twin_id),
            canonical: Set(del_canonical),
            encrypted: Set(false),
        }
        .insert(&node_a_conn)
        .await
        .unwrap();
        revocation::ActiveModel {
            id: Set(hash(b"rev-twin")),
            revoked: Set(twin_id),
            revoker: Set(owner.to_owned()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
            serialization: Set(vec![]),
        }
        .insert(&node_a_conn)
        .await
        .unwrap();

        // 2. Node A commits session retirement.
        let now = OffsetDateTime::now_utc();
        session_retire::ActiveModel {
            did: Set("did:key:z6MkRetireTarget".to_owned()),
            retired_at: Set(now),
            expires_at: Set(now + Duration::hours(1)),
        }
        .insert(&node_a_conn)
        .await
        .unwrap();

        // 3. Node A commits revocation tombstone + space purge.
        revocation_tombstone::ActiveModel {
            delegation_canonical: Set(del_tomb),
            delegation_expiry: Set(Some(now + Duration::hours(1))),
            revoked_at: Set(Some(now)),
            recorded_at: Set(now),
        }
        .insert(&node_a_conn)
        .await
        .unwrap();
        node_a_conn
            .execute(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "DELETE FROM space WHERE id = $1",
                [space_id.to_string().into()],
            ))
            .await
            .unwrap();

        // Node B's VERY FIRST read (0 ms delay, zero notifications) sees ALL four changes!
        let (after, _, _) = cache_b
            .try_load_snapshot_with_primary_validity(
                &node_b_conn,
                &[del_revoke, del_alias, del_retire, del_tomb],
                None,
                std::slice::from_ref(&space_id),
                None,
            )
            .await
            .unwrap()
            .expect("warm cache hit still serves immutable nodes");
        assert!(
            after.is_revoked(&del_revoke),
            "direct revoke must be visible immediately"
        );
        assert!(
            after.is_revoked(&del_alias),
            "aliased twin revoke must be visible immediately"
        );
        assert!(
            after.is_revoked(&del_tomb),
            "tombstone must be visible immediately"
        );
        assert!(
            after.retired_at("did:key:z6MkRetireTarget", now).is_some(),
            "session retire must be visible immediately"
        );
        assert_eq!(
            after.all_spaces_present(std::slice::from_ref(&space_id)),
            Some(false),
            "space purge must be visible immediately"
        );
        assert_eq!(cache_b.stats().validity_checks, 2);

        // Also confirm SpaceDatabase::new compiles and uses the cache cleanly on SQLite.
        let sqlite = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&sqlite, None).await.unwrap();
        let db = SpaceDatabase::new(
            sqlite,
            Either::<MemoryStore, MemoryStore>::A(MemoryStore::default()),
            StaticSecret::new(vec![9u8; 64]).unwrap(),
        )
        .await
        .unwrap();
        assert!(db.auth_graph_cache_stats().enabled);
    }

    #[tokio::test]
    async fn expiry_shortening_is_visible_on_next_cache_hit() {
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();

        let owner = "did:key:z6MkExpiryTest1";
        let holder = "did:key:z6MkExpiryTest2";
        for did in [owner, holder] {
            actor::ActiveModel {
                id: Set(did.to_owned()),
            }
            .insert(&conn)
            .await
            .unwrap();
        }
        let del_id = hash(b"del-expiry-update");
        let original_expiry = OffsetDateTime::now_utc() + Duration::hours(2);
        let mut model = dummy_delegation(del_id, owner, holder);
        model.expiry = Some(original_expiry);
        delegation::ActiveModel {
            id: Set(model.id),
            delegator: Set(model.delegator.clone()),
            delegatee: Set(model.delegatee.clone()),
            expiry: Set(model.expiry),
            issued_at: Set(model.issued_at),
            not_before: Set(model.not_before),
            facts: Set(model.facts.clone()),
            serialization: Set(model.serialization.clone()),
            serialization_format: Set(model.serialization_format),
            first_seen_at: Set(model.first_seen_at),
        }
        .insert(&conn)
        .await
        .unwrap();

        let cache = AuthGraphCache::new(true, DEFAULT_AUTH_GRAPH_MAX_BYTES);
        let (cold, lock_aliases, _) =
            AuthGraphSnapshot::load_rows(&conn, &[del_id], None, None, &[], None)
                .await
                .unwrap();
        cache.insert_nodes(cold.to_cached_nodes(&lock_aliases));
        assert!(cache.get(&del_id).unwrap().model.expiry.is_none());
        assert!(cache.get(&del_id).unwrap().model.first_seen_at.is_none());

        let (warm, _, _) = cache
            .try_load_snapshot_with_primary_validity(&conn, &[del_id], None, &[], None)
            .await
            .unwrap()
            .expect("warm cache hit");
        assert_eq!(
            warm.delegation(&del_id).unwrap().expiry,
            Some(original_expiry)
        );

        let shortened_expiry = OffsetDateTime::now_utc() - Duration::seconds(5);
        delegation::ActiveModel {
            id: Set(del_id),
            expiry: Set(Some(shortened_expiry)),
            ..Default::default()
        }
        .update(&conn)
        .await
        .unwrap();

        let (after, _, _) = cache
            .try_load_snapshot_with_primary_validity(&conn, &[del_id], None, &[], None)
            .await
            .unwrap()
            .expect("warm cache hit still reflects updated expiry");
        assert_eq!(
            after.delegation(&del_id).unwrap().expiry,
            Some(shortened_expiry)
        );
        assert_eq!(cache.stats().hits, 2);
        assert_eq!(cache.stats().validity_checks, 2);
    }

    #[tokio::test]
    async fn unmarked_mode_stays_absent_and_closure_hit_preserves_aliases_and_edges() {
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();

        let owner = "did:key:z6MkUnmarked1";
        let holder = "did:key:z6MkUnmarked2";
        for did in [owner, holder] {
            actor::ActiveModel {
                id: Set(did.to_owned()),
            }
            .insert(&conn)
            .await
            .unwrap();
        }
        let parent_id = hash(b"parent-marked-attenuable");
        let child_id = hash(b"child-unmarked-legacy");
        let canonical_child = hash(b"child-canonical-alias");
        for id in [parent_id, child_id] {
            let model = dummy_delegation(id, owner, holder);
            delegation::ActiveModel {
                id: Set(model.id),
                delegator: Set(model.delegator),
                delegatee: Set(model.delegatee),
                expiry: Set(model.expiry),
                issued_at: Set(model.issued_at),
                not_before: Set(model.not_before),
                facts: Set(model.facts),
                serialization: Set(model.serialization),
                serialization_format: Set(model.serialization_format),
                first_seen_at: Set(model.first_seen_at),
            }
            .insert(&conn)
            .await
            .unwrap();
        }
        crate::relationships::parent_delegations::ActiveModel {
            child: Set(child_id),
            parent: Set(parent_id),
        }
        .insert(&conn)
        .await
        .unwrap();
        delegation_mode::ActiveModel {
            delegation_id: Set(parent_id),
            mode: Set("attenuable".to_owned()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let cache = AuthGraphCache::new(true, DEFAULT_AUTH_GRAPH_MAX_BYTES);
        let mut delegations = HashMap::new();
        delegations.insert(child_id, dummy_delegation(child_id, owner, holder));
        delegations.insert(parent_id, dummy_delegation(parent_id, owner, holder));
        let mut parents = HashMap::new();
        parents.insert(child_id, vec![parent_id]);
        let mut modes = HashMap::new();
        modes.insert(parent_id, delegation_mode::StoredDelegationMode::Attenuable);
        let snapshot_with_unmarked_child = AuthGraphSnapshot::from_cached(
            parents,
            delegations,
            HashMap::new(),
            HashSet::new(),
            HashMap::new(),
            HashMap::new(),
            modes,
            HashSet::new(),
            HashSet::new(),
        );
        let mut lock_aliases = HashMap::new();
        lock_aliases.insert(child_id, canonical_child);
        let cached_nodes = snapshot_with_unmarked_child.to_cached_nodes(&lock_aliases);
        let child_node = cached_nodes
            .iter()
            .find(|(id, _)| *id == child_id)
            .map(|(_, node)| node)
            .expect("child node cached");
        assert_eq!(child_node.mode, None);
        cache.insert_nodes(cached_nodes);

        let closure = cache
            .try_load_closure_with_modes(&[child_id])
            .expect("warm closure hit")
            .unwrap();
        assert!(closure.nodes.contains(&canonical_child));
        assert!(closure.nodes.contains(&parent_id));
        assert!(!closure.nodes.contains(&child_id));
        assert_eq!(closure.edges.get(&child_id), Some(&vec![parent_id]));
        assert!(!closure.modes.contains_key(&child_id));
        assert_eq!(
            closure.modes.get(&parent_id),
            Some(&delegation_mode::StoredDelegationMode::Attenuable)
        );
        assert_eq!(cache.stats().closure_hits, 1);

        let (warm, _, _) = cache
            .try_load_snapshot_with_primary_validity(&conn, &[child_id], None, &[], None)
            .await
            .unwrap()
            .expect("warm snapshot hit");
        assert_eq!(warm.delegation_mode(&child_id), None);
        assert_eq!(
            warm.delegation_mode(&parent_id),
            Some(delegation_mode::StoredDelegationMode::Attenuable)
        );
    }
}
