//! The state of a Policy/v3 root is held by the root registry
//! (`policy_v3_root`). Each reader of a delegation chain takes it from there,
//! under every stored encoding of the root, next to the `revocation` table.

use super::*;
use crate::auth_graph::AuthGraphSnapshot;
use crate::auth_graph_cache::{AuthGraphCache, DEFAULT_AUTH_GRAPH_MAX_BYTES};
use crate::hash::hash;
use crate::keys::StaticSecret;
use crate::models::{delegation_cid_alias, policy_v3_root};
use crate::storage::memory::MemoryStore;
use crate::test_support::PostgresTestSchema;
use revocation::RevocationCode;
use sea_orm::{ConnectOptions, Database, DatabaseConnection};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tinycloud_auth::ssi::{
    claims::jwt::NumericDate,
    jwk::{Algorithm, JWK},
    ucan::Payload,
};
use tinycloud_auth::{
    resolver::DID_METHODS, resource::SpaceId, ucan_capabilities_object::Capabilities,
};

const ACTOR: &str = "did:key:actor";

/// `leaf` -> `grandchild` -> `child` -> `session` -> both roots of a policy.
struct Chain {
    policy_root: Hash,
    /// Another stored encoding of `policy_root`.
    policy_twin: Hash,
    enforcement_root: Hash,
    session: Hash,
    child: Hash,
    grandchild: Hash,
    leaf: Hash,
}

impl Chain {
    async fn store(db: &DatabaseConnection, tag: &str) -> Self {
        let id = |name: &str| hash(format!("{tag}-{name}").as_bytes());
        let chain = Self {
            policy_root: id("policy-root"),
            policy_twin: id("policy-root-twin"),
            enforcement_root: id("enforcement-root"),
            session: id("session"),
            child: id("child"),
            grandchild: id("grandchild"),
            leaf: id("leaf"),
        };
        for root in [chain.policy_root, chain.policy_twin, chain.enforcement_root] {
            delegation_row(db, root, true).await;
        }
        for id in [chain.session, chain.child, chain.grandchild, chain.leaf] {
            delegation_row(db, id, false).await;
        }
        for (child, parent) in [
            (chain.session, chain.policy_root),
            (chain.session, chain.enforcement_root),
            (chain.child, chain.session),
            (chain.grandchild, chain.child),
            (chain.leaf, chain.grandchild),
        ] {
            edge(db, child, parent).await;
        }
        for encoding in [chain.policy_root, chain.policy_twin] {
            delegation_cid_alias::ActiveModel {
                id: Set(encoding),
                canonical: Set(id("policy-root-canonical")),
                encrypted: Set(false),
            }
            .insert(db)
            .await
            .unwrap();
        }
        chain
    }

    /// Every delegation that has the policy as its root.
    fn members(&self) -> [Hash; 4] {
        [self.session, self.child, self.grandchild, self.leaf]
    }
}

async fn delegation_row(db: &DatabaseConnection, id: Hash, policy_root: bool) {
    let facts = policy_root.then(|| {
        crate::types::Facts(BTreeMap::from([(
            "xyz.tinycloud.policy/root-profile".to_string(),
            serde_json::json!({ "role": "policy-authority" }),
        )]))
    });
    delegation::ActiveModel {
        id: Set(id),
        delegator: Set(ACTOR.to_string()),
        delegatee: Set(ACTOR.to_string()),
        expiry: Set(None),
        issued_at: Set(None),
        not_before: Set(None),
        facts: Set(facts),
        serialization: Set(id.as_ref().to_vec()),
        serialization_format: Set(0),
        first_seen_at: Default::default(),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn edge(db: &DatabaseConnection, child: Hash, parent: Hash) {
    parent_delegations::ActiveModel {
        parent: Set(parent),
        child: Set(child),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn register(db: &DatabaseConnection, root: Hash) {
    policy_v3_root::ActiveModel {
        root_cid: Set(root.to_cid(0x55).to_string()),
        policy_cid: Set("policy".to_string()),
        role: Set("policy-authority".to_string()),
        authorization_bytes: Set(vec![1]),
        status_checkpoint_bytes: Set(None),
        previous_checkpoint_digest_hex: Set(None),
        status_sequence: Set(0),
        admission_epoch: Set(0),
        status_checked_at: Set(None),
        status_fresh_until: Set(None),
        revoked_at: Set(None),
        revocation_bytes: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
}

/// Set the registry state of `root`: by time, by signed bytes, or neither.
async fn set_state(
    db: &DatabaseConnection,
    root: Hash,
    revoked_at: Option<&str>,
    revocation_bytes: Option<&[u8]>,
) {
    policy_v3_root::ActiveModel {
        root_cid: Set(root.to_cid(0x55).to_string()),
        revoked_at: Set(revoked_at.map(str::to_string)),
        revocation_bytes: Set(revocation_bytes.map(<[u8]>::to_vec)),
        ..Default::default()
    }
    .update(db)
    .await
    .unwrap();
}

/// What every chain reader says of `id`: whether it or an ancestor is revoked.
/// They must agree.
async fn chain_state(db: &DatabaseConnection, cache: &AuthGraphCache, id: Hash) -> bool {
    let revoked_in = |snapshot: &AuthGraphSnapshot| {
        snapshot
            .chain_ids_from(&id)
            .iter()
            .any(|node| snapshot.is_revoked(node))
    };
    let (loaded, _, _) = AuthGraphSnapshot::load_rows(db, &[id], None, None, &[], None)
        .await
        .unwrap();
    let (cached, _, _) = cache
        .try_load_snapshot_with_primary_validity(db, &[id], None, &[], None)
        .await
        .unwrap()
        .expect("the chain is cached");
    let states = [
        ("chain_revoked", {
            revocation::chain_revoked(db, &id, &id).await.unwrap()
        }),
        ("snapshot", revoked_in(&loaded)),
        ("cached snapshot", revoked_in(&cached)),
        ("renewal", {
            crate::renewal::is_revoked_chain(db, &id).await.unwrap()
        }),
        ("renewal page", {
            crate::renewal::revoked_chains_batch(db, &[id])
                .await
                .unwrap()
                .contains(&id)
        }),
    ];
    assert!(
        states.iter().all(|(_, revoked)| *revoked == states[0].1),
        "{states:?}"
    );
    states[0].1
}

async fn open(
    conn: DatabaseConnection,
) -> SpaceDatabase<DatabaseConnection, MemoryStore, StaticSecret> {
    SpaceDatabase::new(
        conn,
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .map_err(|error| error.to_string())
    .unwrap()
}

async fn chain_readers_agree(conn: DatabaseConnection) {
    actor::ActiveModel {
        id: Set(ACTOR.to_string()),
    }
    .insert(&conn)
    .await
    .unwrap();
    let db = open(conn.clone()).await;
    let chain = Chain::store(&conn, "policy").await;
    let other = Chain::store(&conn, "other").await;
    for chain in [&chain, &other] {
        for root in [chain.policy_root, chain.policy_twin, chain.enforcement_root] {
            register(&conn, root).await;
        }
    }

    let cache = AuthGraphCache::new(true, DEFAULT_AUTH_GRAPH_MAX_BYTES);
    let (snapshot, aliases, _) =
        AuthGraphSnapshot::load_rows(&conn, &[chain.leaf, other.leaf], None, None, &[], None)
            .await
            .unwrap();
    cache.insert_nodes(snapshot.to_cached_nodes(&aliases));

    let time = Some("2026-01-01T00:00:00Z");
    for (root, at, bytes) in [
        (chain.policy_root, time, Some(&[2u8][..])),
        (chain.policy_root, time, None),
        (chain.policy_root, None, Some(&[2u8][..])),
        (chain.policy_twin, time, Some(&[2u8][..])),
        (chain.enforcement_root, time, Some(&[2u8][..])),
    ] {
        for id in chain.members() {
            assert!(!chain_state(&conn, &cache, id).await);
            assert_eq!(
                db.delegation_chains_revocation(&[id.to_cid(0x55)])
                    .await
                    .unwrap(),
                None
            );
        }

        set_state(&conn, root, at, bytes).await;
        for (id, code) in [
            (chain.session, RevocationCode::ParentRevoked),
            (chain.child, RevocationCode::AncestorRevoked),
            (chain.grandchild, RevocationCode::AncestorRevoked),
            (chain.leaf, RevocationCode::AncestorRevoked),
        ] {
            assert!(chain_state(&conn, &cache, id).await);
            assert_eq!(
                db.delegation_chains_revocation(&[id.to_cid(0x55)])
                    .await
                    .unwrap(),
                Some(code)
            );
        }
        let cited = if root == chain.enforcement_root {
            chain.enforcement_root
        } else {
            chain.policy_root
        };
        assert!(chain_state(&conn, &cache, cited).await);
        assert_eq!(
            db.delegation_chains_revocation(&[cited.to_cid(0x55)])
                .await
                .unwrap(),
            Some(RevocationCode::DelegationRevoked)
        );
        // Another policy keeps its own state, also on the same page.
        for id in other.members() {
            assert!(!chain_state(&conn, &cache, id).await);
        }
        assert_eq!(
            crate::renewal::revoked_chains_batch(
                &conn,
                &[chain.leaf, other.leaf, chain.session, other.policy_root]
            )
            .await
            .unwrap(),
            HashSet::from([chain.leaf, chain.session])
        );
        set_state(&conn, root, None, None).await;
    }
}

#[tokio::test]
async fn chain_readers_agree_on_the_registry_state() {
    let conn = Database::connect("sqlite::memory:").await.unwrap();
    crate::migrations::Migrator::up(&conn, None).await.unwrap();
    chain_readers_agree(conn).await;
}

#[tokio::test]
async fn postgres_chain_readers_agree_on_the_registry_state() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_chain_readers_agree_on_the_registry_state").await
    else {
        return;
    };
    chain_readers_agree(fixture.conn.clone()).await;
}

/// The answer for `policy`'s leaf when a purge from `other` deletes the chain
/// right after the check of both stores, before the code is read. The purge
/// runs in the metric callback of `conn`, which returns once it is committed.
async fn answer_during_a_purge<F>(
    mut conn: DatabaseConnection,
    other: impl Fn() -> F + Send + Sync + 'static,
    in_registry: bool,
) where
    F: std::future::Future<Output = DatabaseConnection>,
{
    let purges = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&purges);
    let chain_rows = Arc::new(OnceLock::<HashSet<Hash>>::new());
    let to_delete = Arc::clone(&chain_rows);
    conn.set_metric_callback(move |info| {
        let sql = &info.statement.sql;
        let checks_both_stores = sql.contains("EXISTS")
            && sql.contains("\"revocation\"")
            && sql.contains("\"policy_v3_root\"");
        let Some(deleted) = to_delete.get().filter(|_| checks_both_stores) else {
            return;
        };
        if counter.fetch_add(1, Ordering::SeqCst) != 0 {
            return;
        }
        std::thread::scope(|scope| {
            scope.spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let tx = other().await.begin().await.unwrap();
                        crate::space_purge_records::remove_records_for_test(&tx, deleted)
                            .await
                            .unwrap();
                        tx.commit().await.unwrap();
                    })
            });
        });
    });
    let db = open(conn.clone()).await;
    actor::ActiveModel {
        id: Set(ACTOR.to_string()),
    }
    .insert(&conn)
    .await
    .unwrap();
    let chain = Chain::store(&conn, "policy").await;
    register(&conn, chain.policy_root).await;
    let revocation_id = hash(b"revocation");
    if in_registry {
        let time = Some("2026-01-01T00:00:00Z");
        set_state(&conn, chain.policy_root, time, Some(&[2])).await;
    } else {
        revocation::ActiveModel {
            id: Set(revocation_id),
            revoker: Set(ACTOR.to_string()),
            revoked: Set(chain.policy_root),
            serialization: Set(vec![2]),
            revoked_at: Set(None),
        }
        .insert(&conn)
        .await
        .unwrap();
    }

    chain_rows
        .set(HashSet::from([
            chain.policy_root,
            chain.policy_twin,
            chain.enforcement_root,
            chain.session,
            chain.child,
            chain.grandchild,
            chain.leaf,
            revocation_id,
        ]))
        .unwrap();
    let cited = [chain.leaf.to_cid(0x55)];
    assert_eq!(
        db.delegation_chains_revocation(&cited).await.unwrap(),
        Some(RevocationCode::AncestorRevoked)
    );
    assert_eq!(purges.load(Ordering::SeqCst), 1);
    assert_eq!(
        delegation::Entity::find().count(&conn).await.unwrap(),
        0,
        "the purge ran"
    );
}

#[tokio::test]
async fn a_revoked_chain_has_a_code_during_a_purge() {
    for in_registry in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}?mode=rwc", dir.path().join("node.db").display());
        let conn = Database::connect(&url).await.unwrap();
        conn.execute_unprepared("PRAGMA journal_mode=WAL")
            .await
            .unwrap();
        crate::migrations::Migrator::up(&conn, None).await.unwrap();
        let other = move || {
            let url = url.clone();
            async move { Database::connect(&url).await.unwrap() }
        };
        answer_during_a_purge(conn, other, in_registry).await;
    }
}

#[tokio::test]
async fn postgres_a_revoked_chain_has_a_code_during_a_purge() {
    for in_registry in [true, false] {
        let Some(fixture) =
            PostgresTestSchema::new("postgres_a_revoked_chain_has_a_code_during_a_purge").await
        else {
            return;
        };
        let fixture = Arc::new(fixture);
        let other = {
            let fixture = Arc::clone(&fixture);
            move || {
                let fixture = Arc::clone(&fixture);
                async move { fixture.connect(1).await }
            }
        };
        answer_during_a_purge(fixture.conn.clone(), other, in_registry).await;
    }
}

/// The registry is read only for a chain that has a policy root: every other
/// chain keeps its one statement.
#[tokio::test]
async fn the_registry_is_read_only_for_a_policy_chain() {
    let mut conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
        .await
        .unwrap();
    crate::migrations::Migrator::up(&conn, None).await.unwrap();
    actor::ActiveModel {
        id: Set(ACTOR.to_string()),
    }
    .insert(&conn)
    .await
    .unwrap();
    let chain = Chain::store(&conn, "policy").await;
    let (plain, plain_root) = (hash(b"plain"), hash(b"plain-root"));
    delegation_row(&conn, plain, false).await;
    delegation_row(&conn, plain_root, false).await;
    edge(&conn, plain, plain_root).await;

    let statements = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&statements);
    conn.set_metric_callback(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
    });
    let cache = AuthGraphCache::new(true, DEFAULT_AUTH_GRAPH_MAX_BYTES);
    for (id, expected) in [(plain, 1), (chain.leaf, 3)] {
        let before = statements.load(Ordering::SeqCst);
        let (snapshot, aliases, _) =
            AuthGraphSnapshot::load_rows(&conn, &[id], None, None, &[], None)
                .await
                .unwrap();
        assert_eq!(statements.load(Ordering::SeqCst) - before, expected);

        cache.insert_nodes(snapshot.to_cached_nodes(&aliases));
        let before = statements.load(Ordering::SeqCst);
        cache
            .try_load_snapshot_with_primary_validity(&conn, &[id], None, &[], None)
            .await
            .unwrap()
            .expect("the chain is cached");
        assert_eq!(statements.load(Ordering::SeqCst) - before, expected);
    }
}

/// A signed policy root for `space`, held by its own issuer.
fn signed_root(space: &SpaceId, policy_id: &str) -> Delegation {
    let key = JWK::generate_ed25519().unwrap();
    let did = DID_METHODS.generate(&key, "key").unwrap().to_string();
    let mut attenuation = Capabilities::<serde_json::Value>::new();
    attenuation.with_action(
        format!("{space}/kv/docs").parse().unwrap(),
        "tinycloud.kv/get".parse().unwrap(),
        [BTreeMap::new()],
    );
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let encoded = Payload {
        issuer: did.parse().unwrap(),
        audience: did.parse().unwrap(),
        expiration: NumericDate::try_from_seconds((now + 3600) as f64).unwrap(),
        not_before: None,
        nonce: None,
        facts: Some(vec![serde_json::json!({
            "role": "policy-authority",
            "mode": "policy-source",
            "ownerDid": did,
            "policyId": policy_id,
            "policyDigestHex": "digest",
            "policyCid": "policy-cid",
            "contentSourceDigestHex": "source",
            "capabilityCeilingHashHex": "ceiling",
            "nativeProjectionHashHex": "projection",
            "nodeAudience": did,
        })]),
        proof: vec![],
        attenuation,
    }
    .sign(Algorithm::EdDSA, &key)
    .unwrap()
    .encode()
    .unwrap();
    Delegation::from_header_ser::<TinyCloudDelegation>(&encoded).unwrap()
}

async fn listings_follow_the_registry(conn: DatabaseConnection) {
    let owner = DID_METHODS
        .generate(&JWK::generate_ed25519().unwrap(), "key")
        .unwrap()
        .to_string();
    let space: SpaceId = SpaceId::new(owner.parse().unwrap(), "files".parse().unwrap()).unwrap();
    space::ActiveModel {
        id: Set(crate::types::SpaceIdWrap(space.clone())),
    }
    .insert(&conn)
    .await
    .unwrap();
    let roots = [signed_root(&space, "first"), signed_root(&space, "second")];
    for root in &roots {
        delegation::process(&conn, root, None).await.unwrap();
        register(&conn, root.content_hash()).await;
    }
    let [first, second] = roots.map(|root| root.content_hash());

    let listed = || async {
        let valid = get_valid_delegations::<_, MemoryStore, StaticSecret>(&conn, &space, None)
            .await
            .map_err(|error| error.to_string())
            .unwrap()
            .into_keys()
            .collect::<HashSet<_>>();
        let filtered = get_filtered_delegations::<_, MemoryStore, StaticSecret>(
            &conn, &space, &owner, None, None,
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap()
        .into_keys()
        .collect::<HashSet<_>>();
        assert_eq!(valid, filtered);
        for root in [first, second] {
            let chain = get_delegation_chain::<_, MemoryStore, StaticSecret>(
                &conn,
                &space,
                &root.to_cid(0x55).to_string(),
                None,
            )
            .await
            .map_err(|error| error.to_string())
            .unwrap();
            assert_eq!(chain.len(), usize::from(valid.contains(&root)));
        }
        valid
    };
    assert_eq!(listed().await, HashSet::from([first, second]));
    set_state(&conn, first, Some("2026-01-01T00:00:00Z"), Some(&[2])).await;
    assert_eq!(listed().await, HashSet::from([second]));
}

#[tokio::test]
async fn listings_follow_the_registry_state() {
    let conn = Database::connect("sqlite::memory:").await.unwrap();
    crate::migrations::Migrator::up(&conn, None).await.unwrap();
    listings_follow_the_registry(conn).await;
}

#[tokio::test]
async fn postgres_listings_follow_the_registry_state() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_listings_follow_the_registry_state").await
    else {
        return;
    };
    listings_follow_the_registry(fixture.conn.clone()).await;
}
