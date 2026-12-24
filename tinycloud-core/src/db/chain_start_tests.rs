// test-ruling: TC-4850 tinycloud-core/src/db/chain_start_tests.rs new test only (2026-12-24)
//! A delegation without a signed start is accepted under a parent that has
//! one, and nothing in a chain is in force before the latest start in it.
//!
//! Registration refuses a chain that has not started, so a chain with a start
//! still ahead is stored the way a peer's delegations are, which checks no
//! time, or by moving the stored start of one that was registered.
use super::*;
use crate::{
    auth_graph::AuthGraphSnapshot,
    kv_sync::{authority_window, retention_until, KvSyncRetentionError},
    models::{
        delegation::DelegationError,
        invocation::{authorize_holder, authorize_holder_with_graph},
        revocation::{
            control_proof_decision_at_with_encryption, ControlAction, ControlProofDecision,
        },
    },
    renewal::{RenewalStoreError, StampIssue},
    storage::memory::MemoryStore,
    util::Capability,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use tinycloud_auth::{
    authorization::{
        make_invocation_from_uris, InvocationOptions, TinyCloudDelegation, TinyCloudInvocation,
    },
    ipld_core::cid::Cid,
    resolver::DID_METHODS,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};

type Db = SpaceDatabase<sea_orm::DatabaseConnection, MemoryStore, StaticSecret>;

const MINUTE: i64 = 60;
/// A start that has passed, and one that is ahead.
const PAST: Option<i64> = Some(-10 * MINUTE);
const AHEAD: Option<i64> = Some(10 * MINUTE);
const NONE: Option<i64> = None;

/// Signed starts from the owner's delegation to the last one, relative to
/// now, and the latest of them.
const CHAINS: &[(&[Option<i64>], i64)] = &[
    (&[AHEAD], 10 * MINUTE),
    (&[AHEAD, NONE], 10 * MINUTE),
    (&[AHEAD, AHEAD], 10 * MINUTE),
    (&[AHEAD, NONE, NONE], 10 * MINUTE),
    (&[NONE, AHEAD, NONE], 10 * MINUTE),
    (&[PAST, AHEAD, NONE], 10 * MINUTE),
    (&[PAST, NONE, AHEAD], 10 * MINUTE),
    // The last one signed a start before the one it inherits.
    (&[AHEAD, NONE, PAST], 10 * MINUTE),
    (&[AHEAD, NONE, Some(11 * MINUTE)], 11 * MINUTE),
    (&[AHEAD, NONE, NONE, NONE], 10 * MINUTE),
];

fn did(key: &JWK) -> String {
    DID_METHODS.generate(key, "key").unwrap().to_string()
}

fn method(key: &JWK) -> String {
    let did = did(key);
    format!("{did}#{}", did.rsplit(':').next().unwrap())
}

fn new_key() -> JWK {
    JWK::generate_ed25519().unwrap()
}

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}

fn seconds_now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn space_of(owner: &JWK) -> SpaceId {
    format!(
        "tinycloud:{}:default",
        did(owner).strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap()
}

/// What each service asks for, in `space`.
fn uses(space: &SpaceId) -> Vec<(String, &'static str)> {
    vec![
        (format!("{space}/kv/docs"), "tinycloud.kv/get"),
        (format!("{space}/kv/docs"), "tinycloud.kv/put"),
        (format!("{space}/kv/docs"), "tinycloud.kv/retain"),
        (format!("{space}/sql/main"), "tinycloud.sql/read"),
        (format!("{space}/sql/main"), "tinycloud.sql/write"),
        (format!("{space}/duckdb/main"), "tinycloud.duckdb/read"),
        (
            format!("{space}/compute/bindings/b"),
            "tinycloud.compute/execute",
        ),
        (format!("{space}/hooks/kv"), "tinycloud.hooks/subscribe"),
        (format!("{space}/hooks/kv"), "tinycloud.hooks/register"),
        (
            format!("{space}/capabilities/all"),
            "tinycloud.capabilities/read",
        ),
        (format!("{space}/space"), "tinycloud.space/host"),
        (format!("{space}/delegation"), "tinycloud.delegation/status"),
        (format!("{space}/delegation"), "tinycloud.delegation/revoke"),
    ]
}

fn sign(
    issuer: &JWK,
    audience: &str,
    caps: &[(String, &str)],
    proof: &[Hash],
    start: Option<i64>,
    end: i64,
) -> String {
    sign_with(issuer, audience, caps, proof, start, end, None)
}

fn sign_with(
    issuer: &JWK,
    audience: &str,
    caps: &[(String, &str)],
    proof: &[Hash],
    start: Option<i64>,
    end: i64,
    facts: Option<Vec<serde_json::Value>>,
) -> String {
    let mut attenuation = Capabilities::<serde_json::Value>::new();
    for (resource, action) in caps {
        attenuation.with_action(
            resource.parse().unwrap(),
            action.parse().unwrap(),
            [std::collections::BTreeMap::new()],
        );
    }
    Payload::<serde_json::Value> {
        issuer: method(issuer).parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: start.map(|start| NumericDate::try_from_seconds(start as f64).unwrap()),
        expiration: NumericDate::try_from_seconds(end as f64).unwrap(),
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        facts,
        proof: proof.iter().map(cid).collect(),
        attenuation,
    }
    .sign(Algorithm::EdDSA, issuer)
    .unwrap()
    .encode()
    .unwrap()
}

fn cid(id: &Hash) -> Cid {
    id.to_cid(0x55)
}

async fn sqlite() -> sea_orm::DatabaseConnection {
    sea_orm::Database::connect(sea_orm::ConnectOptions::new("sqlite::memory:".to_string()))
        .await
        .unwrap()
}

async fn database(conn: sea_orm::DatabaseConnection) -> Db {
    SpaceDatabase::new(
        conn,
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .map_err(|error| error.to_string())
    .unwrap()
}

/// Store without the check of the current time, as from a peer.
async fn store(db: &Db, token: &str) -> Hash {
    db.apply_replicated_delegation(token.as_bytes())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    crate::hash::hash(token.as_bytes())
}

/// Register as `/delegate` does.
async fn register(db: &Db, token: &str) -> Result<Hash, String> {
    db.delegate(Delegation::from_header_ser::<TinyCloudDelegation>(token).unwrap())
        .await
        .map(|_| crate::hash::hash(token.as_bytes()))
        .map_err(|error| match error {
            TxError::InvalidDelegation(error) => format!("{error:?}"),
            error => panic!("{error}"),
        })
}

fn named(error: DelegationError) -> String {
    format!("{error:?}")
}

async fn set_start(db: &Db, id: Hash, start: Option<i64>) {
    let changed = delegation::Entity::update_many()
        .col_expr(delegation::Column::NotBefore, Expr::value(start.map(at)))
        .filter(delegation::Column::Id.eq(id))
        .exec(&db.conn)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected, 1);
}

async fn stored_start(db: &Db, id: Hash) -> Option<OffsetDateTime> {
    delegation::Entity::find_by_id(id)
        .one(&db.conn)
        .await
        .unwrap()
        .unwrap()
        .not_before
}

async fn graph(db: &Db, id: Hash) -> AuthGraphSnapshot {
    AuthGraphSnapshot::load(&db.conn, &[id])
        .await
        .unwrap_or_else(|_| panic!("the graph loads"))
}

/// A chain from the owner, each delegation to the key that signs the next.
struct Chain {
    space: SpaceId,
    keys: Vec<JWK>,
    ids: Vec<Hash>,
    base: i64,
    end: i64,
}

impl Chain {
    async fn store(db: &Db, starts: &[Option<i64>]) -> Self {
        let owner = new_key();
        let base = seconds_now();
        let mut chain = Self {
            space: space_of(&owner),
            keys: vec![owner],
            ids: Vec::new(),
            base,
            end: base + 60 * MINUTE,
        };
        for start in starts {
            let holder = new_key();
            let token = chain.next(&did(&holder), start.map(|start| base + start));
            chain.ids.push(store(db, &token).await);
            chain.keys.push(holder);
        }
        chain
    }

    /// The next delegation of the chain, signed by its last holder.
    fn next(&self, audience: &str, start: Option<i64>) -> String {
        let proof = self.ids.last().copied();
        sign(
            self.keys.last().unwrap(),
            audience,
            &uses(&self.space),
            proof.as_slice(),
            start,
            self.end,
        )
    }

    fn leaf(&self) -> Hash {
        *self.ids.last().unwrap()
    }

    fn holder(&self) -> String {
        did(self.keys.last().unwrap())
    }
}

fn capability((resource, action): &(String, &'static str)) -> Capability {
    Capability {
        resource: resource.parse().unwrap(),
        ability: String::from(*action).try_into().unwrap(),
        caveats: Default::default(),
    }
}

/// Every start in the chain that is ahead is moved behind now.
async fn begin(db: &Db, chain: &Chain) {
    for id in &chain.ids {
        if stored_start(db, *id)
            .await
            .is_some_and(|start| start.unix_timestamp() > chain.base)
        {
            set_start(db, *id, Some(chain.base - MINUTE)).await;
        }
    }
}

// Registration.

async fn a_child_may_leave_its_start_out(db: Db) {
    let chain = Chain::store(&db, &[PAST]).await;
    let holder = did(&new_key());
    let parent_start = chain.base - 10 * MINUTE;
    for (start, accepted) in [
        (None, true),
        (Some(parent_start), true),
        (Some(parent_start + 1), true),
        (Some(parent_start - 1), false),
    ] {
        let result = register(&db, &chain.next(&holder, start)).await;
        if !accepted {
            assert_eq!(
                result.unwrap_err(),
                named(DelegationError::NotBeforePrecedesParent),
                "{start:?}"
            );
            continue;
        }
        // What was signed is what is stored: no start is made up.
        assert_eq!(stored_start(&db, result.unwrap()).await, start.map(at));
    }

    // The same without a check of the current time.
    let early = chain.next(&holder, Some(parent_start - 1));
    let refused = db.apply_replicated_delegation(early.as_bytes()).await;
    assert!(matches!(
        refused,
        Err(TxError::InvalidDelegation(
            DelegationError::NotBeforePrecedesParent
        ))
    ));
}

async fn a_chain_that_has_not_started_takes_no_child(db: Db) {
    for (starts, _) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        for start in [None, Some(chain.base - MINUTE / 2)] {
            let child = chain.next(&did(&new_key()), start);
            assert_eq!(
                register(&db, &child).await.unwrap_err(),
                named(DelegationError::InvalidTime),
                "{starts:?} {start:?}"
            );
        }
        begin(&db, &chain).await;
        for start in [None, Some(chain.base - MINUTE / 2)] {
            let child = chain.next(&did(&new_key()), start);
            register(&db, &child).await.unwrap();
        }
    }
}

/// A signed start is compared with the direct parent's. Under a parent that
/// has none it may be before the one it inherits, which still holds.
async fn an_inherited_start_holds_over_an_earlier_signed_one(db: Db) {
    let chain = Chain::store(&db, &[PAST, NONE]).await;
    let holder = new_key();
    let early = chain.base - 20 * MINUTE;
    let child = register(&db, &chain.next(&did(&holder), Some(early)))
        .await
        .unwrap();
    assert_eq!(stored_start(&db, child).await, Some(at(early)));
    let caps = [capability(&uses(&chain.space)[0])];
    let used = |now: i64| {
        let (db, caps, holder) = (&db, &caps, did(&holder));
        async move {
            authorize_holder(&db.conn, &holder, caps, &[cid(&child)], at(now))
                .await
                .is_ok()
        }
    };
    let inherited = chain.base - 10 * MINUTE;
    assert!(!used(early).await);
    assert!(!used(inherited - 1).await);
    assert!(used(inherited).await);
}

/// What a compute binding calls on: its issuer still holds what it granted.
async fn a_binding_issuer_waits_for_its_chain(db: Db) {
    for (starts, _) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        let root =
            Delegation::from_header_ser::<TinyCloudDelegation>(&chain.next(&did(&new_key()), None))
                .unwrap();
        let holds = || delegation::issuer_holds_grant(&db.conn, &root.0, false, false, None, None);
        assert!(holds().await.is_err(), "{starts:?}");
        begin(&db, &chain).await;
        holds().await.unwrap();
    }
}

/// A policy session and what it hands on sign their own start.
async fn a_policy_profile_signs_its_start(db: Db) {
    let chain = Chain::store(&db, &[PAST]).await;
    let caps = &uses(&chain.space)[..1];
    let (session_holder, last) = (new_key(), new_key());
    let facts = |depth: u64| {
        let mut facts = serde_json::json!({
            "profile": "policy-session-ucan/v1",
            "remainingRedelegationDepth": depth,
        });
        for name in [
            "ownerDid",
            "policyId",
            "policyDigestHex",
            "policyCid",
            "policyDelegationCid",
            "enforcementDelegationCid",
            "contentSourceDigestHex",
            "capabilityCeilingHashHex",
            "nativeProjectionHashHex",
            "enforcerDid",
            "nodeAudience",
            "recipientDid",
            "challengeId",
            "claimDigestHex",
            "claimJti",
            "vpDigestHex",
            "credentialEvidenceDigestHex",
            "decisionContextDigestHex",
            "issuanceAuditDigestHex",
        ] {
            facts[name] = name.into();
        }
        Some(vec![facts])
    };
    let refused = |token: String| {
        let db = &db;
        async move {
            let refused = db.apply_replicated_delegation(token.as_bytes()).await;
            assert!(
                matches!(
                    refused,
                    Err(TxError::InvalidDelegation(
                        DelegationError::NotBeforePrecedesParent
                    ))
                ),
                "{:?}",
                refused.err().map(|error| error.to_string())
            );
        }
    };
    let session = |start| {
        sign_with(
            &chain.keys[1],
            &did(&session_holder),
            caps,
            &chain.ids,
            start,
            chain.end - 1,
            facts(1),
        )
    };
    refused(session(None)).await;
    let session = store(&db, &session(Some(chain.base - 5 * MINUTE))).await;
    let descendant = |start| {
        sign_with(
            &session_holder,
            &did(&last),
            caps,
            &[session],
            start,
            chain.end - 2,
            facts(0),
        )
    };
    refused(descendant(None)).await;
    refused(descendant(Some(chain.base - 5 * MINUTE))).await;
    store(&db, &descendant(Some(chain.base - 4 * MINUTE))).await;
}

// Use.

async fn every_use_waits_for_the_latest_start(db: Db) {
    for (starts, latest) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        let start = chain.base + latest;
        for use_ in uses(&chain.space) {
            let caps = [capability(&use_)];
            for (now, accepted) in [
                (chain.base, false),
                (start - 1, false),
                (start, true),
                (start + 1, true),
            ] {
                let used = authorize_holder(
                    &db.conn,
                    &chain.holder(),
                    &caps,
                    &[cid(&chain.leaf())],
                    at(now),
                )
                .await;
                assert_eq!(used.is_ok(), accepted, "{starts:?} {use_:?} {used:?}");
            }
        }
    }
}

async fn every_parent_has_to_have_started(db: Db) {
    let owner = new_key();
    let space = space_of(&owner);
    let (middle, holder) = (new_key(), new_key());
    let base = seconds_now();
    let end = base + 60 * MINUTE;
    let get = (format!("{space}/kv/docs"), "tinycloud.kv/get");
    let put = (format!("{space}/kv/docs"), "tinycloud.kv/put");
    let ahead = base + 10 * MINUTE;
    let from_owner = |cap: &(String, &'static str), start| {
        sign(
            &owner,
            &did(&middle),
            std::slice::from_ref(cap),
            &[],
            start,
            end,
        )
    };
    let started = store(&db, &from_owner(&get, Some(base - 10 * MINUTE))).await;
    let waiting = store(&db, &from_owner(&put, Some(ahead))).await;
    let open = store(&db, &from_owner(&put, None)).await;
    let child = |caps: &[(String, &'static str)], proof: &[Hash], start| {
        sign(&middle, &did(&holder), caps, proof, start, end)
    };
    let both = [get.clone(), put.clone()];

    for parents in [vec![started, waiting], vec![waiting, started, open]] {
        let unsigned = store(&db, &child(&both, &parents, None)).await;
        // Another level without a start, so no direct parent has one.
        let last = new_key();
        let below = store(
            &db,
            &sign(&holder, &did(&last), &both, &[unsigned], None, end),
        )
        .await;
        for (user, id) in [(&holder, unsigned), (&last, below)] {
            for (now, accepted) in [(base, false), (ahead - 1, false), (ahead, true)] {
                for use_ in &both {
                    let cap = capability(use_);
                    let used =
                        authorize_holder(&db.conn, &did(user), &[cap], &[cid(&id)], at(now)).await;
                    assert_eq!(used.is_ok(), accepted, "{use_:?} {used:?}");
                }
            }
        }
        // Two proofs on one request, one of them started.
        let other = store(&db, &child(std::slice::from_ref(&get), &[started], None)).await;
        let cap = capability(&get);
        let proofs = [cid(&other), cid(&unsigned)];
        for (now, accepted) in [(ahead - 1, false), (ahead, true)] {
            let used = authorize_holder(
                &db.conn,
                &did(&holder),
                std::slice::from_ref(&cap),
                &proofs,
                at(now),
            )
            .await;
            assert_eq!(used.is_ok(), accepted, "{used:?}");
        }
    }

    // A parent that starts after the child's signed start backs nothing.
    let early = child(&both, &[started, waiting], Some(base - MINUTE));
    assert!(db
        .apply_replicated_delegation(early.as_bytes())
        .await
        .is_err());
    let backed = child(&[get], &[started, waiting], Some(base - MINUTE));
    store(&db, &backed).await;
    // Nor is a parent that has not started passed over at registration.
    let refused = register(&db, &child(&both, &[started, waiting], None)).await;
    assert_eq!(refused.unwrap_err(), named(DelegationError::InvalidTime));
}

// Everything else that reads a stored delegation.

async fn status_waits_for_the_latest_start(db: Db) {
    for (starts, latest) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        let start = chain.base + latest;
        // The last holder is a party to the last delegation.
        let status = |now| {
            let (db, chain) = (&db, &chain);
            async move {
                db.delegation_status_snapshot(chain.leaf(), &chain.holder(), &[], now)
                    .await
                    .map_err(|error| error.to_string())
                    .unwrap()
                    .unwrap()
                    .0
            }
        };
        for now in [chain.base, start - 1] {
            assert_eq!(
                status(now).await,
                DelegationStatus::Unavailable,
                "{starts:?}"
            );
        }
        for now in [start, start + 1] {
            assert_eq!(status(now).await, DelegationStatus::Active, "{starts:?}");
        }
    }
}

async fn lists_leave_out_what_has_not_started(db: Db) {
    for (starts, _) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        let seen = || {
            let (db, chain) = (&db, &chain);
            async move {
                let all = get_valid_delegations::<_, MemoryStore, StaticSecret>(
                    &db.conn,
                    &chain.space,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
                .unwrap();
                let filtered = get_filtered_delegations::<_, MemoryStore, StaticSecret>(
                    &db.conn,
                    &chain.space,
                    &chain.holder(),
                    None,
                    None,
                )
                .await
                .map_err(|error| error.to_string())
                .unwrap();
                let read = get_delegation_chain::<_, MemoryStore, StaticSecret>(
                    &db.conn,
                    &chain.space,
                    &cid(&chain.leaf()).to_string(),
                    None,
                )
                .await
                .map_err(|error| error.to_string())
                .unwrap();
                (
                    chain.ids.iter().map(|id| all.contains_key(id)).collect(),
                    chain
                        .ids
                        .iter()
                        .map(|id| filtered.contains_key(id))
                        .collect(),
                    read.len(),
                )
            }
        };
        // Listed only above the first start that is ahead.
        let started = starts
            .iter()
            .position(|start| start.is_some_and(|start| start > 0))
            .unwrap();
        let expected: Vec<bool> = (0..starts.len()).map(|n| n < started).collect();
        let (all, filtered, read): (Vec<bool>, Vec<bool>, usize) = seen().await;
        assert_eq!(all, expected, "{starts:?}");
        assert_eq!(filtered, expected, "{starts:?}");
        assert_eq!(read, 0, "{starts:?}");

        begin(&db, &chain).await;
        let (all, filtered, read) = seen().await;
        assert!(all.iter().all(|seen| *seen), "{starts:?}");
        assert!(filtered.iter().all(|seen| *seen), "{starts:?}");
        assert_eq!(read, starts.len(), "{starts:?}");
    }
}

async fn control_proofs_wait_for_the_latest_start(db: Db) {
    for (starts, latest) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        let start = chain.base + latest;
        for action in [
            ControlAction::Status,
            ControlAction::Revoke,
            ControlAction::Renew,
        ] {
            for (now, accepted) in [(chain.base, false), (start - 1, false), (start, true)] {
                let decision = control_proof_decision_at_with_encryption(
                    &db.conn,
                    &chain.holder(),
                    &[cid(&chain.leaf())],
                    action,
                    &chain.ids[0],
                    at(now),
                    None,
                )
                .await
                .unwrap();
                assert_eq!(
                    decision != ControlProofDecision::Denied,
                    accepted,
                    "{starts:?} {decision:?}"
                );
            }
        }
    }
}

async fn account_records_wait_for_the_latest_start(db: Db) {
    for (starts, latest) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        let state = load_account_ancestor_state(&db.conn, &[chain.leaf()])
            .await
            .unwrap();
        let status = |now| state.lifecycle(chain.leaf(), at(now)).unwrap().status;
        let start = chain.base + latest;
        assert_eq!(status(chain.base), "pending", "{starts:?}");
        assert_eq!(status(start - 1), "pending", "{starts:?}");
        assert_eq!(status(start), "active", "{starts:?}");
    }
}

async fn a_host_grant_waits_for_the_latest_start(db: Db) {
    for (starts, latest) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        let (peer, start) = (chain.holder(), chain.base + latest);
        for (now, accepted) in [(chain.base, false), (start - 1, false), (start, true)] {
            let holds = crate::host_grant::authorizes_host(
                &db.conn,
                None,
                None,
                &chain.space,
                &peer,
                chain.leaf(),
                at(now),
            );
            assert_eq!(holds.await.unwrap(), accepted, "{starts:?}");
            let candidates =
                crate::host_grant::candidates(&db.conn, None, None, &chain.space, &peer, at(now));
            assert_eq!(
                candidates.await.unwrap().contains(&chain.leaf()),
                accepted,
                "{starts:?}"
            );
        }
        let is_host = || db.has_active_host_delegation(&chain.space, &peer);
        assert!(!is_host().await.unwrap(), "{starts:?}");
        begin(&db, &chain).await;
        assert!(is_host().await.unwrap(), "{starts:?}");
    }
}

async fn peer_sync_waits_for_the_latest_start(db: Db) {
    for (starts, latest) in CHAINS {
        let chain = Chain::store(&db, starts).await;
        let (graph, start) = (graph(&db, chain.leaf()).await, chain.base + latest);
        assert_eq!(
            authority_window(&graph, &[chain.leaf()]),
            (Some(at(start)), Some(at(chain.end))),
            "{starts:?}"
        );
        let resource: Resource = format!("{}/kv/docs", chain.space).parse().unwrap();
        let retained =
            |now| retention_until(&graph, &chain.leaf(), &chain.holder(), &resource, at(now));
        assert_eq!(retained(start - 1), Err(KvSyncRetentionError::NotYetValid));
        assert_eq!(retained(start), Ok(Some(at(chain.end))), "{starts:?}");
    }
}

// Renewal.

fn renew(original: &Hash) -> [(String, &'static str); 1] {
    [(
        format!("urn:cid:{}", cid(original)),
        "tinycloud.delegation/renew",
    )]
}

async fn register_lease(db: &Db, grantor: &JWK, original: Hash) -> Result<Hash, String> {
    let now = seconds_now();
    let identity = db.renewal_identity().unwrap();
    let lease = sign(
        grantor,
        &identity.renewer_did,
        &renew(&original),
        &[],
        Some(now - 1),
        now + 50 * MINUTE,
    );
    db.delegate(Delegation::from_header_ser::<TinyCloudDelegation>(&lease).unwrap())
        .await
        .map(|_| crate::hash::hash(lease.as_bytes()))
        .map_err(|error| error.to_string())
}

async fn stamp(db: &Db, original: Hash, lease: Hash) -> Result<i64, RenewalStoreError> {
    let seed = StaticSecret::new(vec![0x42; 32])
        .unwrap()
        .derive_key(crate::renewal::RENEWER_KEY_CONTEXT);
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let renewer: JWK = serde_json::from_value(serde_json::json!({
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
        "x": URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes()),
        "d": URL_SAFE_NO_PAD.encode(seed),
    }))
    .unwrap();
    let now = seconds_now();
    let [(resource, action)] = renew(&original);
    let encoded = make_invocation_from_uris(
        [(resource.parse().unwrap(), [action.parse().unwrap()])],
        &cid(&lease),
        &renewer,
        &method(&renewer),
        (now + 300) as f64,
        InvocationOptions {
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            ..Default::default()
        },
    )
    .unwrap()
    .encode()
    .unwrap();
    let invocation = Invocation::from_header_ser::<TinyCloudInvocation>(&encoded).unwrap();
    let replay_hash = invocation.content_hash();
    db.issue_renewal_stamp(StampIssue {
        invocation: invocation.0,
        original_cid: cid(&original).to_string(),
        lease_cid: cid(&lease).to_string(),
        replay_hash,
        replay_expires_at: now + 300,
    })
    .await
    .map(|stamp| stamp.new_end)
}

/// A delegation without a signed start has no period, so no lease.
async fn a_child_without_a_start_is_not_renewed(db: Db) {
    let chain = Chain::store(&db, &[PAST]).await;
    let grantor = &chain.keys[1];
    let audience = did(&new_key());
    let unsigned = register(&db, &chain.next(&audience, None)).await.unwrap();
    let refused = register_lease(&db, grantor, unsigned).await.unwrap_err();
    assert!(refused.contains("no valid signed anchor"), "{refused}");
    // The same child with a start is renewable.
    let signed = chain.next(&audience, Some(chain.base - MINUTE));
    let signed = register(&db, &signed).await.unwrap();
    register_lease(&db, grantor, signed).await.unwrap();
}

/// Stamps move an end, never a start: with a parent and a child both renewed,
/// the chain is refused until the start above them and accepted from it, also
/// after the ends that were signed.
async fn a_renewal_brings_no_start_forward(db: Db) {
    let base = seconds_now();
    let (owner, first, second, third, last) =
        (new_key(), new_key(), new_key(), new_key(), new_key());
    let space = space_of(&owner);
    let caps = uses(&space);
    let accept = |token: String| {
        let db = &db;
        async move { register(db, &token).await.unwrap() }
    };
    let top = accept(sign(
        &owner,
        &did(&first),
        &caps,
        &[],
        None,
        base + 40 * MINUTE,
    ))
    .await;
    let signed_end = base + 5 * MINUTE;
    let parent = accept(sign(
        &first,
        &did(&second),
        &caps,
        &[top],
        Some(base - 25 * MINUTE),
        signed_end,
    ))
    .await;
    let child = accept(sign(
        &second,
        &did(&third),
        &caps,
        &[parent],
        Some(base - 20 * MINUTE),
        signed_end,
    ))
    .await;

    let parent_lease = register_lease(&db, &first, parent).await.unwrap();
    let child_lease = register_lease(&db, &second, child).await.unwrap();
    // No lease and no stamp while a start above is ahead.
    let start = base + 10 * MINUTE;
    set_start(&db, top, Some(start)).await;
    assert!(register_lease(&db, &first, parent).await.is_err());
    for (original, lease) in [(parent, parent_lease), (child, child_lease)] {
        let refused = stamp(&db, original, lease).await;
        assert!(
            matches!(refused, Err(RenewalStoreError::LeaseUnavailable)),
            "{refused:?}"
        );
    }
    set_start(&db, top, None).await;
    assert!(stamp(&db, parent, parent_lease).await.unwrap() > start);
    assert!(stamp(&db, child, child_lease).await.unwrap() > start);
    let below = accept(sign(
        &third,
        &did(&last),
        &caps,
        &[child],
        None,
        base + 15 * MINUTE,
    ))
    .await;

    let identity = db.renewal_identity().unwrap();
    set_start(&db, top, Some(start)).await;
    for (holder, id) in [(&second, parent), (&third, child), (&last, below)] {
        for (now, accepted) in [
            (base, false),
            (signed_end - 1, false),
            (signed_end + 1, false),
            (start - 1, false),
            (start, true),
            (start + 1, true),
        ] {
            let graph = AuthGraphSnapshot::load_with_renewal_identity(
                &db.conn,
                &[id],
                &identity.stable_node_did,
                &identity.renewer_did,
                identity.epoch,
                now,
            )
            .await
            .unwrap_or_else(|_| panic!("the graph loads"));
            let cap = capability(&caps[0]);
            let used = authorize_holder_with_graph(
                &db.conn,
                &did(holder),
                &[cap],
                &[cid(&id)],
                at(now),
                &graph,
            )
            .await;
            assert_eq!(used.is_ok(), accepted, "{} {used:?}", now - base);
        }
    }
}

macro_rules! rules {
    ($($rule:ident as $sqlite:ident,)*) => {
        $(
            #[tokio::test]
            async fn $sqlite() {
                $rule(database(sqlite().await).await).await;
            }
        )*

        /// The same rules on PostgreSQL, which reads the chain with its own
        /// types.
        #[tokio::test]
        async fn postgres_chain_start_rules() {
            $({
                let Some(schema) =
                    crate::test_support::PostgresTestSchema::new("postgres_chain_start_rules").await
                else {
                    return;
                };
                eprintln!("{}", stringify!($rule));
                $rule(database(schema.conn.clone()).await).await;
            })*
        }
    };
}

rules! {
    a_child_may_leave_its_start_out as sqlite_a_child_may_leave_its_start_out,
    a_chain_that_has_not_started_takes_no_child as sqlite_a_chain_that_has_not_started_takes_no_child,
    an_inherited_start_holds_over_an_earlier_signed_one as sqlite_an_inherited_start_holds_over_an_earlier_signed_one,
    a_binding_issuer_waits_for_its_chain as sqlite_a_binding_issuer_waits_for_its_chain,
    a_policy_profile_signs_its_start as sqlite_a_policy_profile_signs_its_start,
    every_use_waits_for_the_latest_start as sqlite_every_use_waits_for_the_latest_start,
    every_parent_has_to_have_started as sqlite_every_parent_has_to_have_started,
    status_waits_for_the_latest_start as sqlite_status_waits_for_the_latest_start,
    lists_leave_out_what_has_not_started as sqlite_lists_leave_out_what_has_not_started,
    control_proofs_wait_for_the_latest_start as sqlite_control_proofs_wait_for_the_latest_start,
    account_records_wait_for_the_latest_start as sqlite_account_records_wait_for_the_latest_start,
    a_host_grant_waits_for_the_latest_start as sqlite_a_host_grant_waits_for_the_latest_start,
    peer_sync_waits_for_the_latest_start as sqlite_peer_sync_waits_for_the_latest_start,
    a_child_without_a_start_is_not_renewed as sqlite_a_child_without_a_start_is_not_renewed,
    a_renewal_brings_no_start_forward as sqlite_a_renewal_brings_no_start_forward,
}
