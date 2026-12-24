//! Which stored `tinycloud.space/host` delegations count as an active host
//! grant for a peer.
use super::*;
use crate::storage::memory::MemoryStore;
use k256::ecdsa::SigningKey;
use serde_json::json;
use sha3::{Digest, Keccak256};
use tinycloud_auth::{
    authorization::{HeaderEncode, TinyCloudDelegation},
    cacaos::{
        siwe::{encode_eip55, Message, Version},
        siwe_cacao::{Eip191, Payload as CacaoPayload, Signature},
    },
    ipld_core::cid::Cid,
    resolver::DID_METHODS,
    siwe_recap::Capability as Recap,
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

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

struct Grant<'a> {
    issuer: &'a JWK,
    audience: &'a str,
    space: &'a SpaceId,
    proof: Vec<Cid>,
    caveats: serde_json::Value,
    expires: i64,
    /// Paths under the host resource, granted instead of it.
    paths: Vec<String>,
    facts: Option<Vec<serde_json::Value>>,
    /// Whether it also grants reading the space's keys, as a session does.
    reads: bool,
}

impl<'a> Grant<'a> {
    fn new(issuer: &'a JWK, audience: &'a str, space: &'a SpaceId) -> Self {
        Self {
            issuer,
            audience,
            space,
            proof: Vec::new(),
            caveats: json!({}),
            expires: now() + 600,
            paths: Vec::new(),
            facts: None,
            reads: false,
        }
    }

    fn sign(self) -> Vec<u8> {
        let mut caps = Capabilities::<serde_json::Value>::new();
        let host = format!("{}/space", self.space);
        let resources = match self.paths.is_empty() {
            true => vec![host],
            false => self.paths.iter().map(|p| format!("{host}/{p}")).collect(),
        };
        for resource in resources {
            caps.with_action(
                resource.parse().unwrap(),
                "tinycloud.space/host".parse().unwrap(),
                [serde_json::from_value(self.caveats.clone()).unwrap()],
            );
        }
        if self.reads {
            caps.with_action(
                format!("{}/kv", self.space).parse().unwrap(),
                "tinycloud.kv/get".parse().unwrap(),
                [serde_json::from_value(json!({})).unwrap()],
            );
        }
        let issuer = did(self.issuer);
        let vm = format!("{issuer}#{}", issuer.rsplit(':').next().unwrap());
        Payload::<serde_json::Value> {
            issuer: vm.parse().unwrap(),
            audience: self.audience.parse().unwrap(),
            not_before: Some(NumericDate::try_from_seconds((now() - 60) as f64).unwrap()),
            expiration: NumericDate::try_from_seconds(self.expires as f64).unwrap(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts: self.facts,
            proof: self.proof,
            attenuation: caps,
        }
        .sign(Algorithm::EdDSA, self.issuer)
        .unwrap()
        .encode()
        .unwrap()
        .into_bytes()
    }
}

fn cid(bytes: &[u8]) -> Cid {
    crate::hash::hash(bytes).to_cid(0x55)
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

fn space_of(owner: &JWK) -> SpaceId {
    format!(
        "tinycloud:{}:default",
        did(owner).strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap()
}

async fn store(db: &Db, bytes: &[u8]) {
    db.apply_replicated_delegation(bytes)
        .await
        .map_err(|error| error.to_string())
        .unwrap();
}

async fn is_host(db: &Db, space: &SpaceId, peer: &str) -> bool {
    db.has_active_host_delegation(space, peer).await.unwrap()
}

struct Keys {
    db: Db,
    owner: JWK,
    session: JWK,
    space: SpaceId,
    peer: String,
}

async fn keys() -> Keys {
    keys_on(sqlite().await).await
}

async fn keys_on(conn: sea_orm::DatabaseConnection) -> Keys {
    let owner = JWK::generate_ed25519().unwrap();
    Keys {
        db: database(conn).await,
        session: JWK::generate_ed25519().unwrap(),
        space: space_of(&owner),
        peer: did(&JWK::generate_ed25519().unwrap()),
        owner,
    }
}

#[tokio::test]
async fn a_grant_from_the_owner_makes_the_named_peer_a_host() {
    let k = keys().await;
    assert!(!is_host(&k.db, &k.space, &k.peer).await);
    let grant = Grant::new(&k.owner, &k.peer, &k.space).sign();
    store(&k.db, &grant).await;
    assert!(is_host(&k.db, &k.space, &k.peer).await);

    let other_peer = did(&JWK::generate_ed25519().unwrap());
    assert!(!is_host(&k.db, &k.space, &other_peer).await);
    let other_space = space_of(&k.session);
    assert!(!is_host(&k.db, &other_space, &k.peer).await);
}

#[tokio::test]
async fn a_grant_through_the_owners_session_makes_the_peer_a_host() {
    let k = keys().await;
    let session_did = did(&k.session);
    let parent = Grant::new(&k.owner, &session_did, &k.space).sign();
    store(&k.db, &parent).await;
    let mut child = Grant::new(&k.session, &k.peer, &k.space);
    child.proof = vec![cid(&parent)];
    child.expires = now() + 300;
    store(&k.db, &child.sign()).await;
    assert!(is_host(&k.db, &k.space, &k.peer).await);
}

/// A stored grant counts only while its chain ends at the space's owner.
#[tokio::test]
async fn a_grant_whose_chain_does_not_end_at_the_owner_is_no_host_grant() {
    let k = keys().await;
    let grant = Grant::new(&k.owner, &k.peer, &k.space).sign();
    store(&k.db, &grant).await;
    let other = did(&k.session);
    // Stores the other key, so a grant can name it.
    store(&k.db, &Grant::new(&k.owner, &other, &k.space).sign()).await;
    delegation::Entity::update_many()
        .col_expr(delegation::Column::Delegator, Expr::value(other))
        .filter(delegation::Column::Id.eq(crate::hash::hash(&grant)))
        .exec(&k.db.conn)
        .await
        .unwrap();
    assert!(!is_host(&k.db, &k.space, &k.peer).await);
}

#[tokio::test]
async fn an_expired_ancestor_ends_the_grant() {
    let k = keys().await;
    let session_did = did(&k.session);
    let parent = Grant::new(&k.owner, &session_did, &k.space).sign();
    store(&k.db, &parent).await;
    let mut child = Grant::new(&k.session, &k.peer, &k.space);
    child.proof = vec![cid(&parent)];
    child.expires = now() + 300;
    store(&k.db, &child.sign()).await;
    assert!(is_host(&k.db, &k.space, &k.peer).await);
    let past = OffsetDateTime::now_utc() - time::Duration::minutes(1);
    set_expiry(&k.db, &parent, past).await;
    assert!(!is_host(&k.db, &k.space, &k.peer).await);
}

#[tokio::test]
async fn an_expired_or_restricted_grant_is_no_host_grant() {
    let k = keys().await;
    let mut expired = Grant::new(&k.owner, &k.peer, &k.space);
    expired.expires = now() - 5;
    store(&k.db, &expired.sign()).await;
    let mut restricted = Grant::new(&k.owner, &k.peer, &k.space);
    restricted.caveats = json!({"only": "sometimes"});
    store(&k.db, &restricted.sign()).await;
    assert!(!is_host(&k.db, &k.space, &k.peer).await);
}

/// `{}` and `[{}]` both mean "no restriction", whichever form was stored.
#[tokio::test]
async fn empty_caveats_restrict_nothing_in_either_stored_form() {
    let k = keys().await;
    store(&k.db, &Grant::new(&k.owner, &k.peer, &k.space).sign()).await;
    for stored in [json!({}), json!({"0": {}})] {
        abilities::Entity::update_many()
            .col_expr(
                abilities::Column::Caveats,
                Expr::value(crate::types::Caveats(
                    serde_json::from_value(stored.clone()).unwrap(),
                )),
            )
            .exec(&k.db.conn)
            .await
            .unwrap();
        assert!(is_host(&k.db, &k.space, &k.peer).await, "{stored}");
    }
}

/// A grant for a space its signer does not own is refused as it arrives.
#[tokio::test]
async fn a_grant_from_another_key_is_not_stored() {
    let k = keys().await;
    let grant = Grant::new(&k.session, &k.peer, &k.space).sign();
    let refused = k.db.apply_replicated_delegation(&grant).await;
    assert!(
        matches!(
            refused,
            Err(TxError::InvalidDelegation(
                delegation::DelegationError::UnauthorizedDelegator(_)
            ))
        ),
        "{:?}",
        refused.err().map(|error| error.to_string())
    );
    assert!(!is_host(&k.db, &k.space, &k.peer).await);
}

async fn set_expiry(db: &Db, grant: &[u8], expiry: OffsetDateTime) {
    delegation::Entity::update_many()
        .col_expr(delegation::Column::Expiry, Expr::value(expiry))
        .filter(delegation::Column::Id.eq(crate::hash::hash(grant)))
        .exec(&db.conn)
        .await
        .unwrap();
}

async fn revoke(db: &Db, revoker: &JWK, grant: &[u8]) {
    revocation::ActiveModel {
        id: sea_orm::ActiveValue::Set(crate::hash::hash(&[grant, b"revoked"].concat())),
        serialization: sea_orm::ActiveValue::Set(Vec::new()),
        revoker: sea_orm::ActiveValue::Set(did(revoker)),
        revoked: sea_orm::ActiveValue::Set(crate::hash::hash(grant)),
        ..Default::default()
    }
    .insert(&db.conn)
    .await
    .unwrap();
}

/// A grant the owner made to their own key ends like any other.
#[tokio::test]
async fn an_owners_grant_to_their_own_key_ends_like_any_other() {
    let k = keys().await;
    let owner = did(&k.owner);
    let grant = Grant::new(&k.owner, &owner, &k.space).sign();
    store(&k.db, &grant).await;
    assert!(is_host(&k.db, &k.space, &owner).await);
    let now = OffsetDateTime::now_utc();
    set_expiry(&k.db, &grant, now - time::Duration::minutes(1)).await;
    assert!(!is_host(&k.db, &k.space, &owner).await);
    let holds = |now| {
        crate::host_grant::authorizes_host(
            &k.db.conn,
            None,
            None,
            &k.space,
            &owner,
            crate::hash::hash(&grant),
            now,
        )
    };
    assert!(!holds(now).await.unwrap());
    set_expiry(&k.db, &grant, now + time::Duration::minutes(5)).await;
    assert!(holds(now).await.unwrap());
    assert!(!holds(now - time::Duration::minutes(5)).await.unwrap());
    let other = crate::host_grant::authorizes_host(
        &k.db.conn,
        None,
        None,
        &k.space,
        &k.peer,
        crate::hash::hash(&grant),
        now,
    );
    assert!(!other.await.unwrap(), "names another peer");
    revoke(&k.db, &k.owner, &grant).await;
    assert!(!holds(now).await.unwrap());
    assert!(!is_host(&k.db, &k.space, &owner).await);
}

/// Grants that no longer count are left out before the chain checks, which
/// are bounded, so any number of them hides no grant that counts.
#[tokio::test]
async fn ended_grants_do_not_hide_a_current_one() {
    let k = keys().await;
    store(&k.db, &Grant::new(&k.owner, &k.peer, &k.space).sign()).await;
    let checks = crate::host_grant::MAX_HOST_GRANT_CHECKS;
    for ended in 0..checks + 4 {
        let mut grant = Grant::new(&k.owner, &k.peer, &k.space);
        if ended % 2 == 0 {
            grant.expires = now() - 5;
        } else {
            grant.caveats = json!({"only": "sometimes"});
        }
        store(&k.db, &grant.sign()).await;
    }
    let identity = crate::renewal::RenewalNodeIdentity {
        stable_node_did: "did:key:zNode".into(),
        renewer_did: "did:key:zRenewer".into(),
        epoch: 1,
    };
    for (renewal, at_most) in [(None, 1), (Some(&identity), 1)] {
        let found = crate::host_grant::candidates(
            &k.db.conn,
            None,
            renewal,
            &k.space,
            &k.peer,
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
        assert!((1..=at_most).contains(&found.len()), "{}", found.len());
        // The one that counts comes first.
        assert!(crate::host_grant::authorizes_host(
            &k.db.conn,
            None,
            None,
            &k.space,
            &k.peer,
            found[0],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap());
    }
    assert!(is_host(&k.db, &k.space, &k.peer).await);

    // More current grants than are checked.
    for _ in 0..checks + 4 {
        store(&k.db, &Grant::new(&k.owner, &k.peer, &k.space).sign()).await;
    }
    let found = crate::host_grant::candidates(
        &k.db.conn,
        None,
        None,
        &k.space,
        &k.peer,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    assert_eq!(found.len(), checks);
}

struct Wallet {
    key: SigningKey,
    address: [u8; 20],
}

impl Wallet {
    fn new() -> Self {
        let key = SigningKey::from_bytes(&[0x51; 32].into()).unwrap();
        let public = key.verifying_key().to_encoded_point(false);
        let address = Keccak256::digest(&public.as_bytes()[1..])[12..]
            .try_into()
            .unwrap();
        Self { key, address }
    }

    fn space(&self) -> SpaceId {
        format!(
            "tinycloud:pkh:eip155:1:0x{}:default",
            encode_eip55(&self.address)
        )
        .parse()
        .unwrap()
    }

    /// A signed message that lets `audience` host the wallet's space, without
    /// an end or a start.
    fn grant(&self, audience: &str) -> Vec<u8> {
        self.grant_between(audience, None, None)
    }

    fn grant_between(
        &self,
        audience: &str,
        start: Option<OffsetDateTime>,
        end: Option<OffsetDateTime>,
    ) -> Vec<u8> {
        let mut recap = Recap::<serde_json::Value>::new();
        recap.with_action(
            format!("{}/space", self.space()).parse().unwrap(),
            "tinycloud.space/host".parse().unwrap(),
            [std::collections::BTreeMap::new()],
        );
        let message = recap
            .build_message(Message {
                scheme: Some("https".parse().unwrap()),
                domain: "app.example".parse().unwrap(),
                address: self.address,
                statement: None,
                uri: audience.parse().unwrap(),
                version: Version::V1,
                chain_id: 1,
                nonce: "hostgrant1".into(),
                issued_at: OffsetDateTime::now_utc().into(),
                expiration_time: end.map(Into::into),
                not_before: start.map(Into::into),
                request_id: None,
                resources: vec![],
            })
            .unwrap();
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(&message.eip191_hash().unwrap())
            .unwrap();
        let mut bytes = [0u8; 65];
        bytes[..64].copy_from_slice(&signature.to_bytes());
        bytes[64] = u8::from(recovery) + 27;
        let signed = CacaoPayload::from(message).sign::<Eip191>(Signature::from(bytes));
        let header = TinyCloudDelegation::Cacao(Box::new(signed))
            .encode()
            .unwrap();
        TinyCloudDelegation::decode(&header).unwrap().1
    }
}

/// A wallet approves a peer itself or through the session it signed in with.
#[tokio::test]
async fn a_wallet_makes_a_peer_a_host_directly_or_through_a_session() {
    let k = keys().await;
    let wallet = Wallet::new();
    let space = wallet.space();
    store(&k.db, &wallet.grant(&k.peer)).await;
    assert!(is_host(&k.db, &space, &k.peer).await);

    let parent = wallet.grant(&did(&k.session));
    store(&k.db, &parent).await;
    let other_peer = did(&JWK::generate_ed25519().unwrap());
    let mut child = Grant::new(&k.session, &other_peer, &space);
    child.proof = vec![cid(&parent)];
    store(&k.db, &child.sign()).await;
    assert!(is_host(&k.db, &space, &other_peer).await);
    revoke(&k.db, &k.session, &parent).await;
    assert!(!is_host(&k.db, &space, &other_peer).await);
    assert!(is_host(&k.db, &space, &k.peer).await);
}

fn hours(hours: i64) -> OffsetDateTime {
    OffsetDateTime::now_utc() + time::Duration::hours(hours)
}

async fn candidates(
    k: &Keys,
    renewal: Option<&crate::renewal::RenewalNodeIdentity>,
) -> Vec<crate::hash::Hash> {
    crate::host_grant::candidates(
        &k.db.conn,
        None,
        renewal,
        &k.space,
        &k.peer,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap()
}

/// Stores a grant the owner made to the peer as if it arrived an hour ago, so
/// every later one is looked at first.
async fn store_earlier(k: &Keys) -> Vec<u8> {
    let grant = Grant::new(&k.owner, &k.peer, &k.space).sign();
    store(&k.db, &grant).await;
    delegation::Entity::update_many()
        .col_expr(delegation::Column::FirstSeenAt, Expr::value(hours(-1)))
        .filter(delegation::Column::Id.eq(crate::hash::hash(&grant)))
        .exec(&k.db.conn)
        .await
        .unwrap();
    grant
}

/// Stores `count` copies of the stored grant `like` under ids of their own.
async fn store_copies(k: &Keys, like: &[u8], count: usize) {
    let id = crate::hash::hash(like);
    let row = delegation::Entity::find_by_id(id)
        .one(&k.db.conn)
        .await
        .unwrap()
        .unwrap();
    let ability = abilities::Entity::find()
        .filter(abilities::Column::Delegation.eq(id))
        .one(&k.db.conn)
        .await
        .unwrap()
        .unwrap();
    let ids: Vec<_> = (0..count)
        .map(|n| crate::hash::hash(&[like, &n.to_be_bytes()].concat()))
        .collect();
    delegation::Entity::insert_many(ids.iter().map(|id| {
        let mut copy = row.clone().into_active_model();
        copy.id = sea_orm::ActiveValue::Set(*id);
        copy.reset_all()
    }))
    .exec(&k.db.conn)
    .await
    .unwrap();
    abilities::Entity::insert_many(ids.iter().map(|id| {
        let mut copy = ability.clone().into_active_model();
        copy.delegation = sea_orm::ActiveValue::Set(*id);
        copy.reset_all()
    }))
    .exec(&k.db.conn)
    .await
    .unwrap();
}

async fn finds_a_current_grant_among_many_others(k: Keys) {
    let many = crate::host_grant::MAX_HOST_GRANT_CHECKS + 4;
    let current = vec![crate::hash::hash(&store_earlier(&k).await)];

    for _ in 0..many {
        let grant = Grant::new(&k.owner, &k.peer, &k.space).sign();
        store(&k.db, &grant).await;
        revoke(&k.db, &k.owner, &grant).await;
    }
    assert_eq!(candidates(&k, None).await, current, "revoked");

    let session_did = did(&k.session);
    let parent = Grant::new(&k.owner, &session_did, &k.space).sign();
    store(&k.db, &parent).await;
    for _ in 0..many {
        let mut child = Grant::new(&k.session, &k.peer, &k.space);
        child.proof = vec![cid(&parent)];
        child.expires = now() + 300;
        store(&k.db, &child.sign()).await;
    }
    // The owner's own grants come first, however many were stored later.
    let found = candidates(&k, None).await;
    assert_eq!(found.len(), crate::host_grant::MAX_HOST_GRANT_CHECKS);
    assert_eq!(found[0], current[0]);
    assert!(is_host(&k.db, &k.space, &k.peer).await);
    revoke(&k.db, &k.owner, &parent).await;
    assert_eq!(candidates(&k, None).await, current, "below a revoked one");

    let mut expired = Grant::new(&k.owner, &k.peer, &k.space);
    expired.expires = now() - 5;
    let expired = expired.sign();
    store(&k.db, &expired).await;
    store_copies(&k, &expired, many).await;
    assert_eq!(candidates(&k, None).await, current, "expired");

    let mut paths = Grant::new(&k.owner, &k.peer, &k.space);
    paths.paths = (0..300).map(|n| format!("{n:03}")).collect();
    store(&k.db, &paths.sign()).await;
    assert_eq!(candidates(&k, None).await, current, "other resources");

    // More than are read at a time.
    let mut restricted = Grant::new(&k.owner, &k.peer, &k.space);
    restricted.caveats = json!({"only": "sometimes"});
    let restricted = restricted.sign();
    store(&k.db, &restricted).await;
    store_copies(&k, &restricted, 300).await;
    assert_eq!(candidates(&k, None).await, current, "restricted");
    assert!(is_host(&k.db, &k.space, &k.peer).await);
}

#[tokio::test]
async fn a_current_grant_is_found_among_many_others() {
    finds_a_current_grant_among_many_others(keys().await).await;
}

#[tokio::test]
async fn postgres_a_current_grant_is_found_among_many_others() {
    let test = "postgres_a_current_grant_is_found_among_many_others";
    let Some(pg) = crate::test_support::PostgresTestSchema::new(test).await else {
        return;
    };
    finds_a_current_grant_among_many_others(keys_on(pg.conn.clone()).await).await;
}

/// Marks `original` as renewed until an hour from now.
async fn renew(k: &Keys, original: &[u8]) {
    use sea_orm::Value;
    let bytes = |hash: crate::hash::Hash| Value::Bytes(Some(Box::new(Vec::<u8>::from(hash))));
    let time = |at: OffsetDateTime| {
        Value::TimeDateTime(Some(Box::new(time::PrimitiveDateTime::new(
            at.date(),
            at.time(),
        ))))
    };
    let id = crate::hash::hash(original);
    let lease = crate::hash::hash(&[original, b"lease"].concat());
    let backend = k.db.conn.get_database_backend();
    k.db.conn
        .execute(Statement::from_sql_and_values(
            backend,
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1,$2,'active',1,'did:key:actor','did:key:zRenewer',1,$3,$4,5000,$5)",
            [bytes(id), bytes(lease), time(hours(1)), time(hours(-1)), bytes(lease)],
        ))
        .await
        .unwrap();
    k.db.conn
        .execute(Statement::from_sql_and_values(
            backend,
            "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) VALUES ($1,$2,$3,1,$3,1,$4,$1,$1,$1)",
            [
                bytes(crate::hash::hash(&[original, b"stamp"].concat())),
                bytes(id),
                bytes(lease),
                time(hours(1)),
            ],
        ))
        .await
        .unwrap();
}

async fn finds_a_renewed_grant_among_expired_ones(k: Keys) {
    let identity = crate::renewal::RenewalNodeIdentity {
        stable_node_did: "did:key:zNode".into(),
        renewer_did: "did:key:zRenewer".into(),
        epoch: 1,
    };
    let renewed = store_earlier(&k).await;
    set_expiry(&k.db, &renewed, hours(-1)).await;
    let mut expired = Grant::new(&k.owner, &k.peer, &k.space);
    expired.expires = now() - 5;
    let expired = expired.sign();
    store(&k.db, &expired).await;
    store_copies(&k, &expired, crate::host_grant::MAX_HOST_GRANT_CHECKS + 4).await;
    assert!(candidates(&k, Some(&identity)).await.is_empty());
    renew(&k, &renewed).await;
    let found = candidates(&k, Some(&identity)).await;
    assert_eq!(found, [crate::hash::hash(&renewed)]);
    assert!(candidates(&k, None).await.is_empty());
}

#[tokio::test]
async fn a_renewed_grant_is_found_among_expired_ones() {
    finds_a_renewed_grant_among_expired_ones(keys().await).await;
}

#[tokio::test]
async fn postgres_a_renewed_grant_is_found_among_expired_ones() {
    let test = "postgres_a_renewed_grant_is_found_among_expired_ones";
    let Some(pg) = crate::test_support::PostgresTestSchema::new(test).await else {
        return;
    };
    finds_a_renewed_grant_among_expired_ones(keys_on(pg.conn.clone()).await).await;
}

/// A wallet may sign its times with any offset.
async fn reads_times_with_any_offset(k: Keys) {
    let wallet = Wallet::new();
    let space = wallet.space();
    let offset =
        |at: OffsetDateTime, hours| at.to_offset(time::UtcOffset::from_hms(hours, 0, 0).unwrap());
    for (start, end, holds) in [
        (hours(-1), hours(1), true),
        (offset(hours(-1), 2), hours(1), true),
        (hours(-1), offset(hours(1), -5), true),
        (offset(hours(1), -5), hours(2), false),
        (hours(-2), offset(hours(-1), 9), false),
    ] {
        let peer = did(&JWK::generate_ed25519().unwrap());
        let grant = wallet.grant_between(&peer, Some(start), Some(end));
        // One that is over or has not begun may be refused as it arrives.
        let stored = k.db.apply_replicated_delegation(&grant).await;
        assert!(stored.is_ok() || !holds, "{start} to {end}");
        assert_eq!(
            is_host(&k.db, &space, &peer).await,
            holds,
            "{start} to {end}"
        );
        // The query that picks the grants to check reads the times alike.
        let now = OffsetDateTime::now_utc();
        let picked =
            crate::host_grant::candidates(&k.db.conn, None, None, &space, &peer, now).await;
        assert_eq!(
            picked.unwrap().len(),
            usize::from(holds),
            "{start} to {end}"
        );
    }
}

#[tokio::test]
async fn a_grants_times_count_in_any_offset() {
    reads_times_with_any_offset(keys().await).await;
}

#[tokio::test]
async fn postgres_a_grants_times_count_in_any_offset() {
    let test = "postgres_a_grants_times_count_in_any_offset";
    let Some(pg) = crate::test_support::PostgresTestSchema::new(test).await else {
        return;
    };
    reads_times_with_any_offset(keys_on(pg.conn.clone()).await).await;
}

/// A policy session's facts, as its profile requires them.
fn policy_session() -> serde_json::Value {
    let mut facts = json!({
        "profile": "policy-session-ucan/v1",
        "remainingRedelegationDepth": 0,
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
        facts[name] = json!("x");
    }
    facts
}

/// Hosting is passed on by ordinary delegations only.
#[tokio::test]
async fn a_policy_session_does_not_pass_on_hosting() {
    let k = keys().await;
    let current = store_earlier(&k).await;
    for paths in [vec![], vec!["a".to_string()]] {
        let mut session = Grant::new(&k.session, &k.peer, &k.space);
        session.proof = vec![cid(&current)];
        session.expires = now() + 300;
        session.facts = Some(vec![policy_session()]);
        session.paths = paths;
        let refused = k.db.apply_replicated_delegation(&session.sign()).await;
        assert!(
            matches!(
                refused,
                Err(TxError::InvalidDelegation(
                    delegation::DelegationError::UnauthorizedDelegator(_)
                ))
            ),
            "{:?}",
            refused.err().map(|error| error.to_string())
        );
    }
    assert!(is_host(&k.db, &k.space, &k.peer).await);
}

async fn is_approval_revoked(k: &Keys) -> bool {
    k.db.revoked_host_approval(&k.space, &k.peer)
        .await
        .unwrap()
        .is_some()
}

/// A peer whose approval the owner revoked stays out until a new approval.
#[tokio::test]
async fn a_revoked_approval_stands_until_a_new_one() {
    let k = keys().await;
    assert!(!is_approval_revoked(&k).await);
    let grant = Grant::new(&k.owner, &k.peer, &k.space).sign();
    store(&k.db, &grant).await;
    assert!(!is_approval_revoked(&k).await);
    revoke(&k.db, &k.owner, &grant).await;
    // The answer carries the owner's revocation, also when the peer is named
    // by its key URL.
    let signed = revocation::Entity::find().one(&k.db.conn).await.unwrap();
    let signed = Some(vec![signed.unwrap().serialization]);
    let key_url = format!("{}#{}", k.peer, k.peer.rsplit(':').next().unwrap());
    for peer in [&k.peer, &key_url] {
        let revocations = k.db.revoked_host_approval(&k.space, peer).await.unwrap();
        assert_eq!(revocations, signed);
    }

    let other_peer = did(&JWK::generate_ed25519().unwrap());
    let other_space = space_of(&k.session);
    for (space, peer) in [(&k.space, &other_peer), (&other_space, &k.peer)] {
        let revocations = k.db.revoked_host_approval(space, peer).await.unwrap();
        assert!(revocations.is_none());
    }

    store(&k.db, &Grant::new(&k.owner, &k.peer, &k.space).sign()).await;
    assert!(!is_approval_revoked(&k).await);
}

/// An approval that only ran out, or whose session was signed out, was not
/// taken back from the peer.
#[tokio::test]
async fn an_ended_approval_is_not_a_revoked_one() {
    let k = keys().await;
    let mut expired = Grant::new(&k.owner, &k.peer, &k.space);
    expired.expires = now() - 5;
    store(&k.db, &expired.sign()).await;
    assert!(!is_approval_revoked(&k).await);

    let session = did(&k.session);
    let mut parent = Grant::new(&k.owner, &session, &k.space);
    parent.reads = true;
    let parent = parent.sign();
    store(&k.db, &parent).await;
    let child = link(&k, &k.session, cid(&parent));
    store(&k.db, &child).await;
    revoke(&k.db, &k.owner, &parent).await;
    assert!(!is_host(&k.db, &k.space, &k.peer).await);
    assert!(!is_approval_revoked(&k).await);

    revoke(&k.db, &k.session, &child).await;
    assert!(is_approval_revoked(&k).await);
}

/// An approval of the key that passed hosting on to the peer counts like one
/// of the peer: taken back, the peer is out until the owner gives another.
async fn revoking_an_approved_key_revokes_its_peer(k: Keys) {
    let (key, key_did, parent) = approved_key(&k).await;
    let approval = delegation::Entity::find_by_id(Hash::from(parent));
    let approval = approval.one(&k.db.conn).await.unwrap().unwrap();
    store(&k.db, &link(&k, &key, parent)).await;
    assert!(is_host(&k.db, &k.space, &k.peer).await);
    assert!(!is_approval_revoked(&k).await);
    revoke(&k.db, &k.owner, &approval.serialization).await;
    assert!(!is_host(&k.db, &k.space, &k.peer).await);
    let signed = revocation::Entity::find().one(&k.db.conn).await.unwrap();
    let signed = Some(vec![signed.unwrap().serialization]);
    for peer in [&k.peer, &key_did] {
        let revocations = k.db.revoked_host_approval(&k.space, peer).await.unwrap();
        assert_eq!(revocations, signed);
    }
    let other = did(&JWK::generate_ed25519().unwrap());
    let revocations = k.db.revoked_host_approval(&k.space, &other).await.unwrap();
    assert!(revocations.is_none());

    // Another approved key keeps the peer in.
    let (second, _, parent) = approved_key(&k).await;
    store(&k.db, &link(&k, &second, parent)).await;
    assert!(is_host(&k.db, &k.space, &k.peer).await);
    assert!(!is_approval_revoked(&k).await);
}

#[tokio::test]
async fn a_revoked_approval_of_a_key_counts_for_its_peer() {
    revoking_an_approved_key_revokes_its_peer(keys().await).await;
}

#[tokio::test]
async fn postgres_a_revoked_approval_of_a_key_counts_for_its_peer() {
    let test = "postgres_a_revoked_approval_of_a_key_counts_for_its_peer";
    let Some(pg) = crate::test_support::PostgresTestSchema::new(test).await else {
        return;
    };
    revoking_an_approved_key_revokes_its_peer(keys_on(pg.conn.clone()).await).await;
}

/// Only an approval that let the peer host the space can be taken back: not
/// a restricted grant, and not one that does not end at the space's owner.
#[tokio::test]
async fn revoking_a_grant_that_was_no_approval_changes_nothing() {
    let k = keys().await;
    let mut restricted = Grant::new(&k.owner, &k.peer, &k.space);
    restricted.caveats = json!({"only": "sometimes"});
    let restricted = restricted.sign();
    store(&k.db, &restricted).await;
    revoke(&k.db, &k.owner, &restricted).await;
    assert!(!is_approval_revoked(&k).await);

    let other = did(&k.session);
    store(&k.db, &Grant::new(&k.owner, &other, &k.space).sign()).await;
    let foreign = Grant::new(&k.owner, &k.peer, &k.space).sign();
    store(&k.db, &foreign).await;
    delegation::Entity::update_many()
        .col_expr(delegation::Column::Delegator, Expr::value(other))
        .filter(delegation::Column::Id.eq(crate::hash::hash(&foreign)))
        .exec(&k.db.conn)
        .await
        .unwrap();
    revoke(&k.db, &k.session, &foreign).await;
    assert!(!is_approval_revoked(&k).await);
}

/// A delegation the owner made to an approved key, which passes hosting on.
async fn approved_key(k: &Keys) -> (JWK, String, Cid) {
    let key = JWK::generate_ed25519().unwrap();
    let key_did = did(&key);
    let approval = Grant::new(&k.owner, &key_did, &k.space).sign();
    store(&k.db, &approval).await;
    (key, key_did, cid(&approval))
}

fn link(k: &Keys, issuer: &JWK, parent: Cid) -> Vec<u8> {
    let mut link = Grant::new(issuer, &k.peer, &k.space);
    link.proof = vec![parent];
    link.expires = now() + 300;
    link.sign()
}

async fn approved_dids(k: &Keys) -> Vec<Vec<String>> {
    let grants = k.db.host_grants(&k.space, &k.peer).await.unwrap();
    grants.into_iter().map(|grant| grant.approved).collect()
}

async fn finds_the_approved_did(k: Keys) {
    let (key, key_did, parent) = approved_key(&k).await;
    store(&k.db, &link(&k, &key, parent)).await;
    assert_eq!(approved_dids(&k).await, [vec![key_did.clone()]]);
    let blocked = HashSet::from([key_did.clone()]);
    let usable = |blocked: HashSet<String>| {
        let k = &k;
        async move {
            let grant = k.db.usable_host_grant(&k.space, &k.peer, &blocked).await;
            grant.unwrap().map(|grant| grant.approved)
        }
    };
    assert_eq!(usable(blocked.clone()).await, None);
    assert_eq!(usable(HashSet::new()).await, Some(vec![key_did.clone()]));

    // The owner's own grant comes first and does not pass the blocked key.
    for _ in 0..crate::host_grant::MAX_HOST_GRANT_CHECKS + 4 {
        store(&k.db, &link(&k, &key, parent)).await;
    }
    store_earlier(&k).await;
    assert_eq!(usable(HashSet::new()).await, Some(vec![k.peer.clone()]));
    assert_eq!(usable(blocked).await, Some(vec![k.peer.clone()]));

    // Every approved key is found, however many grants another one made.
    let (second, second_did, parent) = approved_key(&k).await;
    store(&k.db, &link(&k, &second, parent)).await;
    let mut found =
        k.db.approved_host_dids(&k.space, &k.peer, &HashSet::new(), 256)
            .await
            .unwrap();
    found.sort();
    let mut expected = vec![key_did, second_did];
    expected.sort();
    assert_eq!(found, expected);
}

#[tokio::test]
async fn the_approved_did_is_found_through_any_number_of_grants() {
    finds_the_approved_did(keys().await).await;
}

#[tokio::test]
async fn postgres_the_approved_did_is_found_through_any_number_of_grants() {
    let test = "postgres_the_approved_did_is_found_through_any_number_of_grants";
    let Some(pg) = crate::test_support::PostgresTestSchema::new(test).await else {
        return;
    };
    finds_the_approved_did(keys_on(pg.conn.clone()).await).await;
}

/// A grant counts only through a parent made to the one who signed it.
#[tokio::test]
async fn a_grant_counts_only_below_one_made_to_its_signer() {
    let k = keys().await;
    let (key, _, parent) = approved_key(&k).await;
    let grant = link(&k, &key, parent);
    store(&k.db, &grant).await;
    assert!(is_host(&k.db, &k.space, &k.peer).await);
    // Another approved key, which the grant does not name as its parent.
    let (_, other_did, _) = approved_key(&k).await;
    delegation::Entity::update_many()
        .col_expr(delegation::Column::Delegator, Expr::value(other_did))
        .filter(delegation::Column::Id.eq(crate::hash::hash(&grant)))
        .exec(&k.db.conn)
        .await
        .unwrap();
    assert!(approved_dids(&k).await.is_empty());
    assert!(!is_host(&k.db, &k.space, &k.peer).await);
}

/// The log of a space is no source for a delegation that does not name it.
#[tokio::test]
async fn a_peers_delegation_must_name_the_space() {
    let k = keys().await;
    let other = space_of(&k.session);
    let elsewhere = Grant::new(&k.session, &k.peer, &other).sign();
    let refused = k.db.apply_peer_delegation(&k.space, &elsewhere, true).await;
    assert!(refused.is_err());
    let grant = Grant::new(&k.owner, &k.peer, &k.space).sign();
    let stored = k.db.apply_peer_delegation(&k.space, &grant, true).await;
    assert!(stored.is_ok());
    assert!(is_host(&k.db, &k.space, &k.peer).await);
}

/// A record that moves to another approval counts against its share.
#[tokio::test]
async fn a_record_that_moves_takes_a_place_in_the_new_share() {
    use crate::replication_peers::{
        list, remember, update_address, PeerStatus, MAX_PEERS_PER_APPROVAL,
    };
    let db = keys().await.db.conn;
    let add = |peer: String, host: &'static str| {
        let db = &db;
        async move {
            let status = PeerStatus::Active;
            let known = remember(db, "space", &peer, host, None, status).await;
            assert!(known.unwrap().is_some());
            update_address(db, "space", &peer, host, None)
                .await
                .unwrap();
        }
    };
    add("did:key:moves".into(), "did:key:first").await;
    for n in 0..MAX_PEERS_PER_APPROVAL {
        add(format!("did:key:{n}"), "did:key:second").await;
    }
    add("did:key:moves".into(), "did:key:second").await;
    let known = list(&db, "space").await.unwrap();
    assert_eq!(known.len(), MAX_PEERS_PER_APPROVAL, "{known:?}");
    assert!(known.iter().any(|peer| peer.peer_did == "did:key:moves"));
}
