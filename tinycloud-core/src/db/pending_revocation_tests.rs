//! A revocation pulled from a replication peer before the delegation it
//! revokes is kept and applied when the delegation is stored.
//! One whose revoker has no authority over the delegation is dropped then,
//! and the delegation stays valid. Each case runs on SQLite and, when
//! `TINYCLOUD_TEST_POSTGRES_URL` is set, on PostgreSQL.
use super::*;
use crate::storage::memory::MemoryStore;
use tinycloud_auth::{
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

fn did(key: &JWK) -> String {
    DID_METHODS.generate(key, "key").unwrap().to_string()
}

fn ucan(issuer: &JWK, audience: &str, resource: &str, ability: &str, proof: Vec<Cid>) -> String {
    ucan_for(600, issuer, audience, resource, ability, proof)
}

/// As [`ucan`], ending `seconds` from now.
fn ucan_for(
    seconds: i64,
    issuer: &JWK,
    audience: &str,
    resource: &str,
    ability: &str,
    proof: Vec<Cid>,
) -> String {
    let mut caps = Capabilities::<serde_json::Value>::new();
    caps.with_action(
        resource.parse().unwrap(),
        ability.parse().unwrap(),
        [std::collections::BTreeMap::new()],
    );
    let issuer_did = did(issuer);
    let vm = format!("{issuer_did}#{}", issuer_did.rsplit(':').next().unwrap());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    Payload::<serde_json::Value> {
        issuer: vm.parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now - 60) as f64).unwrap()),
        expiration: NumericDate::try_from_seconds((now + seconds) as f64).unwrap(),
        nonce: Some(format!("pending-{}", rand::random::<u64>())),
        facts: None,
        proof,
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, issuer)
    .unwrap()
    .encode()
    .unwrap()
}

fn hash_of(token: &str) -> Hash {
    crate::hash::hash(token.as_bytes())
}

fn revoke(revoker: &JWK, target: &str, proof: Vec<Cid>) -> String {
    let audience = did(&JWK::generate_ed25519().unwrap());
    ucan(
        revoker,
        &audience,
        &format!("urn:cid:{}", hash_of(target).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        proof,
    )
}

struct Fx {
    db: Db,
    owner: JWK,
    space: SpaceId,
    _dir: Option<tempfile::TempDir>,
    _pg: Option<crate::test_support::PostgresTestSchema>,
}

impl Fx {
    async fn sqlite() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("pending.sqlite").display()
        );
        Self::on(
            sea_orm::Database::connect(url).await.unwrap(),
            Some(dir),
            None,
        )
        .await
    }

    async fn postgres(test: &str) -> Option<Fx> {
        let pg = crate::test_support::PostgresTestSchema::new(test).await?;
        let conn = pg.conn.clone();
        Some(Self::on(conn, None, Some(pg)).await)
    }

    async fn on(
        conn: sea_orm::DatabaseConnection,
        dir: Option<tempfile::TempDir>,
        pg: Option<crate::test_support::PostgresTestSchema>,
    ) -> Fx {
        let db = SpaceDatabase::new(
            conn,
            MemoryStore::default(),
            StaticSecret::new(vec![0x42; 32]).unwrap(),
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap();
        let owner = JWK::generate_ed25519().unwrap();
        let space: SpaceId = format!(
            "tinycloud:{}:pending",
            did(&owner).strip_prefix("did:").unwrap()
        )
        .parse()
        .unwrap();
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&db.conn)
        .await
        .unwrap();
        Fx {
            db,
            owner,
            space,
            _dir: dir,
            _pg: pg,
        }
    }

    /// A root grant from the space owner to a new key.
    fn grant(&self) -> String {
        self.grant_to(&JWK::generate_ed25519().unwrap())
    }

    async fn kept(&self, revocation: &str) -> u64 {
        match self
            .db
            .apply_replicated_revocation(revocation.as_bytes())
            .await
        {
            Ok(ReplicatedRevocation::Kept { pending }) => pending,
            Ok(ReplicatedRevocation::Applied(_)) => panic!("applied, not kept"),
            Err(error) => panic!("not kept: {error}"),
        }
    }

    async fn store(&self, delegation: &str) {
        self.db
            .apply_replicated_delegation(delegation.as_bytes())
            .await
            .map_err(|error| error.to_string())
            .expect("delegation stored");
    }

    async fn revocations_of(&self, delegation: &str) -> u64 {
        revocation::Entity::find()
            .filter(revocation::Column::Revoked.eq(hash_of(delegation)))
            .count(&self.db.conn)
            .await
            .unwrap()
    }

    async fn pending(&self) -> u64 {
        pending_revocation::Entity::find()
            .count(&self.db.conn)
            .await
            .unwrap()
    }

    /// `revocation` is refused as past a cap, and so retried.
    async fn refused_as_full(&self, revocation: &str) {
        let refused = self
            .db
            .apply_replicated_revocation(revocation.as_bytes())
            .await;
        match refused {
            Err(error @ TxError::PendingRevocationsFull) => assert_eq!(
                error.replicated_auth_disposition(),
                ReplicatedAuthDisposition::Retry
            ),
            Ok(_) => panic!("kept or applied past the cap"),
            Err(error) => panic!("refused otherwise: {error}"),
        }
    }

    /// A root grant from the space owner to `holder`.
    fn grant_to(&self, holder: &JWK) -> String {
        ucan(
            &self.owner,
            &did(holder),
            &self.docs(),
            "tinycloud.kv/get",
            vec![],
        )
    }

    fn docs(&self) -> String {
        self.space
            .clone()
            .to_resource(
                "kv".parse().unwrap(),
                Some("docs".parse().unwrap()),
                None,
                None,
            )
            .to_string()
    }

    async fn stored(&self, delegation: &str) -> bool {
        delegation::Entity::find_by_id(hash_of(delegation))
            .one(&self.db.conn)
            .await
            .unwrap()
            .is_some()
    }
}

/// The space owner's revocation arrives first; the delegation arrives later
/// and is revoked as it is stored.
async fn late_target_is_revoked_on_arrival(f: Fx) {
    let target = f.grant();
    let revocation = revoke(&f.owner, &target, vec![]);
    assert_eq!(f.kept(&revocation).await, 1);
    // Kept again (a retry or another peer): still one row.
    assert_eq!(f.kept(&revocation).await, 1);
    assert_eq!(f.revocations_of(&target).await, 0);

    f.store(&target).await;
    assert!(f.stored(&target).await);
    assert_eq!(f.revocations_of(&target).await, 1);
    assert_eq!(f.pending().await, 0);

    // Pulled again once its target is stored, it applies as an existing row.
    assert!(matches!(
        f.db.apply_replicated_revocation(revocation.as_bytes())
            .await
            .map_err(|error| error.to_string()),
        Ok(ReplicatedRevocation::Applied(_))
    ));
    assert_eq!(f.revocations_of(&target).await, 1);
}

/// A validly signed revocation from a key with no authority over the
/// delegation is kept while the delegation is missing, then dropped when it
/// arrives: the delegation is stored and stays valid.
async fn unauthorized_revoker_cannot_block_the_target(f: Fx) {
    let target = f.grant();
    let stranger = JWK::generate_ed25519().unwrap();
    let revocation = revoke(&stranger, &target, vec![]);
    assert_eq!(f.kept(&revocation).await, 1);

    // Stored locally (`/delegate`), as from replication.
    f.db.delegate(
        Delegation::from_header_ser::<tinycloud_auth::authorization::TinyCloudDelegation>(&target)
            .unwrap(),
    )
    .await
    .map_err(|error| error.to_string())
    .expect("the delegation is stored");
    assert!(f.stored(&target).await);
    assert_eq!(f.revocations_of(&target).await, 0);
    assert_eq!(f.pending().await, 0);

    // With its target stored, the same revocation is refused and not kept.
    let refused =
        f.db.apply_replicated_revocation(revocation.as_bytes())
            .await;
    assert!(
        matches!(
            refused,
            Err(TxError::InvalidRevocation(
                revocation::RevocationError::UnauthorizedRevoker(_)
            ))
        ),
        "{:?}",
        refused.map(|_| ()).map_err(|error| error.to_string())
    );
    assert_eq!(f.pending().await, 0);
    assert_eq!(f.revocations_of(&target).await, 0);
}

/// A revocation by a key the owner granted revoke control over the
/// delegation: it waits for the delegation, then for that control grant, and
/// applies when both are stored.
async fn revocation_waits_for_its_control_grant_after_its_target(f: Fx) {
    let target = f.grant();
    let controller = JWK::generate_ed25519().unwrap();
    let control = ucan(
        &f.owner,
        &did(&controller),
        &format!("urn:cid:{}", hash_of(&target).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        vec![],
    );
    let revocation = revoke(&controller, &target, vec![hash_of(&control).to_cid(0x55)]);
    assert_eq!(f.kept(&revocation).await, 1);

    f.store(&target).await;
    assert_eq!(f.revocations_of(&target).await, 0);
    assert_eq!(f.pending().await, 1, "now waits for its control grant");

    f.store(&control).await;
    assert_eq!(f.revocations_of(&target).await, 1);
    assert_eq!(f.pending().await, 0);
}

/// At most [`pending_revocation::MAX_PENDING_PER_DELEGATION`] revocations
/// wait for one delegation; past that one is retried, not kept. Storing the
/// delegation settles all of them.
async fn one_delegation_keeps_a_bounded_number(f: Fx) {
    let target = f.grant();
    for n in 1..=pending_revocation::MAX_PENDING_PER_DELEGATION {
        assert_eq!(f.kept(&revoke(&f.owner, &target, vec![])).await, n);
    }
    f.refused_as_full(&revoke(&f.owner, &target, vec![])).await;
    // Another delegation still has room.
    let other = f.grant();
    f.kept(&revoke(&f.owner, &other, vec![])).await;
    assert_eq!(
        f.pending().await,
        pending_revocation::MAX_PENDING_PER_DELEGATION + 1
    );

    f.store(&target).await;
    assert!(f.revocations_of(&target).await >= 1);
    assert_eq!(f.pending().await, 1, "only the other delegation's is left");
}

/// The age prune deletes revocations kept before its cutoff, and only those.
/// A delegation stored afterwards is not revoked by a pruned one.
async fn the_age_prune_deletes_old_revocations(f: Fx) {
    let target = f.grant();
    f.kept(&revoke(&f.owner, &target, vec![])).await;
    let now = OffsetDateTime::now_utc();

    let kept =
        f.db.prune_pending_revocations(Some(now - time::Duration::days(1)))
            .await
            .unwrap();
    assert_eq!(
        kept,
        PendingRevocationPrune {
            removed: 0,
            remaining: 1
        }
    );

    let pruned =
        f.db.prune_pending_revocations(Some(now + time::Duration::seconds(5)))
            .await
            .unwrap();
    assert_eq!(
        pruned,
        PendingRevocationPrune {
            removed: 1,
            remaining: 0
        }
    );
    f.store(&target).await;
    assert_eq!(f.revocations_of(&target).await, 0);

    // `None` (keeping turned off) deletes every kept revocation.
    f.kept(&revoke(&f.owner, &f.grant(), vec![])).await;
    f.kept(&revoke(&f.owner, &f.grant(), vec![])).await;
    assert_eq!(
        f.db.prune_pending_revocations(None).await.unwrap(),
        PendingRevocationPrune {
            removed: 2,
            remaining: 0
        }
    );
}

/// A revocation kept for a delegation whose parent is then revoked is
/// deleted when that delegation is refused: it can never be stored.
async fn a_refused_target_releases_its_revocations(f: Fx) {
    let holder = JWK::generate_ed25519().unwrap();
    let parent = f.grant_to(&holder);
    let target = ucan(
        &holder,
        &did(&JWK::generate_ed25519().unwrap()),
        &f.docs(),
        "tinycloud.kv/get",
        vec![hash_of(&parent).to_cid(0x55)],
    );
    f.kept(&revoke(&f.owner, &target, vec![])).await;

    f.store(&parent).await;
    let parent_revoked =
        f.db.apply_replicated_revocation(revoke(&f.owner, &parent, vec![]).as_bytes())
            .await;
    assert!(
        matches!(parent_revoked, Ok(ReplicatedRevocation::Applied(_))),
        "{:?}",
        parent_revoked
            .map(|_| ())
            .map_err(|error| error.to_string())
    );
    assert_eq!(f.pending().await, 1);

    let refused = f.db.apply_replicated_delegation(target.as_bytes()).await;
    assert!(
        matches!(
            refused,
            Err(TxError::InvalidDelegation(
                delegation::DelegationError::ParentRevoked(_)
                    | delegation::DelegationError::AncestorRevoked { .. }
            ))
        ),
        "{:?}",
        refused.map(|_| ()).map_err(|error| error.to_string())
    );
    assert_eq!(f.pending().await, 0);
}

/// With keeping off, a revocation whose delegation is missing is refused as
/// before and retried by the puller.
async fn keeping_can_be_turned_off(f: Fx) {
    let f = Fx {
        db: f.db.with_pending_revocations(false),
        ..f
    };
    let refused =
        f.db.apply_replicated_revocation(revoke(&f.owner, &f.grant(), vec![]).as_bytes())
            .await;
    match refused {
        Err(error @ TxError::InvalidRevocation(revocation::RevocationError::MissingParents)) => {
            assert_eq!(
                error.replicated_auth_disposition(),
                ReplicatedAuthDisposition::Retry
            )
        }
        Ok(_) => panic!("kept or applied"),
        Err(error) => panic!("refused otherwise: {error}"),
    }
    assert_eq!(f.pending().await, 0);
}

/// Past [`pending_revocation::MAX_PENDING_REVOCATIONS`] rows in all, a
/// revocation is retried, not kept; one already kept is still reported kept.
#[tokio::test]
async fn the_store_is_full_at_its_cap_on_sqlite() {
    let f = Fx::sqlite().await;
    let kept = revoke(&f.owner, &f.grant(), vec![]);
    assert_eq!(f.kept(&kept).await, 1);
    // Filler rows: random ids, waiting for nothing that will arrive.
    f.db.conn
        .execute_unprepared(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {}) \
             INSERT INTO pending_revocation (id, awaiting, serialization, received_at) \
             SELECT randomblob(32), randomblob(32), x'00', '2026-01-01 00:00:00.0 +00:00:00' \
             FROM n",
            pending_revocation::MAX_PENDING_REVOCATIONS - 1
        ))
        .await
        .unwrap();
    assert_eq!(
        f.pending().await,
        pending_revocation::MAX_PENDING_REVOCATIONS
    );

    f.refused_as_full(&revoke(&f.owner, &f.grant(), vec![]))
        .await;
    assert_eq!(
        f.kept(&kept).await,
        pending_revocation::MAX_PENDING_REVOCATIONS
    );
    assert_eq!(
        f.pending().await,
        pending_revocation::MAX_PENDING_REVOCATIONS
    );
}

#[tokio::test]
async fn one_delegation_keeps_a_bounded_number_on_sqlite() {
    one_delegation_keeps_a_bounded_number(Fx::sqlite().await).await;
}

#[tokio::test]
async fn the_age_prune_deletes_old_revocations_on_sqlite() {
    the_age_prune_deletes_old_revocations(Fx::sqlite().await).await;
}

#[tokio::test]
async fn a_refused_target_releases_its_revocations_on_sqlite() {
    a_refused_target_releases_its_revocations(Fx::sqlite().await).await;
}

#[tokio::test]
async fn keeping_can_be_turned_off_on_sqlite() {
    keeping_can_be_turned_off(Fx::sqlite().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_one_delegation_keeps_a_bounded_number() {
    let Some(f) = Fx::postgres("postgres_one_delegation_keeps_a_bounded_number").await else {
        return;
    };
    one_delegation_keeps_a_bounded_number(f).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_the_age_prune_deletes_old_revocations() {
    let Some(f) = Fx::postgres("postgres_the_age_prune_deletes_old_revocations").await else {
        return;
    };
    the_age_prune_deletes_old_revocations(f).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_refused_target_releases_its_revocations() {
    let Some(f) = Fx::postgres("postgres_a_refused_target_releases_its_revocations").await else {
        return;
    };
    a_refused_target_releases_its_revocations(f).await;
}

#[tokio::test]
async fn late_target_is_revoked_on_arrival_on_sqlite() {
    late_target_is_revoked_on_arrival(Fx::sqlite().await).await;
}

#[tokio::test]
async fn unauthorized_revoker_cannot_block_the_target_on_sqlite() {
    unauthorized_revoker_cannot_block_the_target(Fx::sqlite().await).await;
}

#[tokio::test]
async fn revocation_waits_for_its_control_grant_after_its_target_on_sqlite() {
    revocation_waits_for_its_control_grant_after_its_target(Fx::sqlite().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_late_target_is_revoked_on_arrival() {
    let Some(f) = Fx::postgres("postgres_late_target_is_revoked_on_arrival").await else {
        return;
    };
    late_target_is_revoked_on_arrival(f).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_unauthorized_revoker_cannot_block_the_target() {
    let Some(f) = Fx::postgres("postgres_unauthorized_revoker_cannot_block_the_target").await
    else {
        return;
    };
    unauthorized_revoker_cannot_block_the_target(f).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_revocation_waits_for_its_control_grant_after_its_target() {
    let Some(f) =
        Fx::postgres("postgres_revocation_waits_for_its_control_grant_after_its_target").await
    else {
        return;
    };
    revocation_waits_for_its_control_grant_after_its_target(f).await;
}

/// A delegation stored while a revocation is being kept is either seen by
/// the keeper (which then applies it at once) or sees the kept row (and
/// applies it as it is stored): never neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn postgres_keeping_races_with_storing_the_target() {
    let Some(f) = Fx::postgres("postgres_keeping_races_with_storing_the_target").await else {
        return;
    };
    let f = std::sync::Arc::new(f);
    for _ in 0..8 {
        let target = f.grant();
        let revocation = revoke(&f.owner, &target, vec![]);
        let keeper = {
            let f = f.clone();
            let revocation = revocation.clone();
            tokio::spawn(async move {
                f.db.apply_replicated_revocation(revocation.as_bytes())
                    .await
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            })
        };
        let storer = {
            let f = f.clone();
            let target = target.clone();
            tokio::spawn(async move { f.store(&target).await })
        };
        storer.await.unwrap();
        // The keeper may lose the race outright (its target stored before
        // it looked): then it applied, or was retried; either way the
        // outcome below is the same once it is pulled again.
        if keeper.await.unwrap().is_err() {
            f.db.apply_replicated_revocation(revocation.as_bytes())
                .await
                .map_err(|error| error.to_string())
                .unwrap();
        }
        assert_eq!(f.revocations_of(&target).await, 1);
    }
    assert_eq!(f.pending().await, 0);
}

/// Keeping a revocation locks only the delegation it waits for: other
/// delegations are stored meanwhile, and its own waits for the keeper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_keeper_delays_only_the_delegation_it_waits_for() {
    let Some(f) = Fx::postgres("postgres_a_keeper_delays_only_the_delegation_it_waits_for").await
    else {
        return;
    };
    let f = std::sync::Arc::new(f);
    let target = f.grant();
    let other = f.grant();
    let keeper = f.db.conn.begin().await.unwrap();
    pending_revocation::lock(&keeper, &hash_of(&target))
        .await
        .unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(30), f.store(&other))
        .await
        .expect("another delegation is stored while the keeper holds its lock");

    let storer = {
        let f = f.clone();
        let target = target.clone();
        tokio::spawn(async move { f.store(&target).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!storer.is_finished(), "the awaited delegation waits");
    keeper.rollback().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(30), storer)
        .await
        .expect("stored once the keeper is done")
        .unwrap();
    assert!(f.stored(&target).await);
}

/// A peer node ends a grant it issued with its own key; the revocation
/// applies here when it is pulled.
async fn a_peers_revocation_of_its_own_grant_applies(f: Fx) {
    let peer = JWK::generate_ed25519().unwrap();
    let to_peer = f.grant_to(&peer);
    let from_peer = ucan_for(
        300,
        &peer,
        &did(&JWK::generate_ed25519().unwrap()),
        &f.docs(),
        "tinycloud.kv/get",
        vec![hash_of(&to_peer).to_cid(0x55)],
    );
    f.store(&to_peer).await;
    f.store(&from_peer).await;
    let applied =
        f.db.apply_replicated_revocation(revoke(&peer, &from_peer, vec![]).as_bytes())
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    assert!(matches!(applied, ReplicatedRevocation::Applied(_)));
    assert_eq!(f.revocations_of(&from_peer).await, 1);
    assert_eq!(f.revocations_of(&to_peer).await, 0);
}

#[tokio::test]
async fn a_peers_revocation_of_its_own_grant_applies_on_sqlite() {
    a_peers_revocation_of_its_own_grant_applies(Fx::sqlite().await).await;
}

#[tokio::test]
async fn postgres_a_peers_revocation_of_its_own_grant_applies() {
    if let Some(f) = Fx::postgres("postgres_a_peers_revocation_of_its_own_grant_applies").await {
        a_peers_revocation_of_its_own_grant_applies(f).await;
    }
}
