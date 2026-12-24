//! A revocation made on one host ends the delegation on a host that reads its
//! log: also when the other host stored another encoding of the delegation,
//! when the revoker's right comes from a grant on that one delegation, when
//! the delegation is older than the space, and after the retention sweep.
use super::*;
use crate::host_log::{load_host_log_since, AuthLogPayload, HostSigner};
use crate::storage::memory::MemoryStore;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::collections::BTreeMap;
use time::Duration;
use tinycloud_auth::{
    authorization::{TinyCloudDelegation, TinyCloudRevocation},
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

fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("{error}"))
}

async fn connect() -> sea_orm::DatabaseConnection {
    ok(sea_orm::Database::connect("sqlite::memory:").await)
}

async fn host_on(conn: &sea_orm::DatabaseConnection, seed: u8, log: bool) -> Db {
    ok(SpaceDatabase::new(
        conn.clone(),
        MemoryStore::default(),
        StaticSecret::new(vec![seed; 32]).unwrap(),
    )
    .await)
    .with_host_signer(HostSigner::from_seed([seed; 32]))
    .with_host_log(log)
}

async fn host(seed: u8) -> Db {
    host_on(&connect().await, seed, true).await
}

fn did(key: &JWK) -> String {
    DID_METHODS.generate(key, "key").unwrap().to_string()
}

fn space_of(owner: &JWK) -> SpaceId {
    format!(
        "tinycloud:{}:default",
        did(owner).strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap()
}

fn sign(
    issuer: &JWK,
    audience: &str,
    resource: &str,
    ability: &str,
    proof: &[&str],
    lifetime: i64,
) -> String {
    let mut caps = Capabilities::<serde_json::Value>::new();
    caps.with_action(
        resource.parse().unwrap(),
        ability.parse().unwrap(),
        [BTreeMap::new()],
    );
    let algorithm = match issuer.params {
        tinycloud_auth::ssi::jwk::Params::OKP(_) => Algorithm::EdDSA,
        _ => Algorithm::ES256,
    };
    let issuer_did = did(issuer);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let date = |at: i64| NumericDate::try_from_seconds(at as f64).unwrap();
    Payload::<serde_json::Value> {
        issuer: format!("{issuer_did}#{}", issuer_did.rsplit(':').next().unwrap())
            .parse()
            .unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(date(now - 30)),
        expiration: date(now + lifetime),
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        facts: None,
        proof: proof.iter().map(|token| cid(token)).collect(),
        attenuation: caps,
    }
    .sign(algorithm, issuer)
    .unwrap()
    .encode()
    .unwrap()
}

fn hash(token: &str) -> Hash {
    crate::hash::hash(token.as_bytes())
}

fn cid(token: &str) -> Cid {
    hash(token).to_cid(0x55)
}

/// The owner's approval of `peer` as a host of their space.
fn approval(owner: &JWK, peer: &JWK, lifetime: i64) -> String {
    sign(
        owner,
        &did(peer),
        &format!("{}/space", space_of(owner)),
        "tinycloud.space/host",
        &[],
        lifetime,
    )
}

fn revocation_of(revoker: &JWK, target: &str, proof: &[&str]) -> String {
    let resource = format!("urn:cid:{}", cid(target));
    sign(
        revoker,
        &did(revoker),
        &resource,
        "tinycloud.delegation/revoke",
        proof,
        300,
    )
}

async fn delegate(db: &Db, token: &str) {
    ok(db
        .delegate(Delegation::from_header_ser::<TinyCloudDelegation>(token).unwrap())
        .await);
}

async fn revoke(db: &Db, token: &str) {
    ok(db
        .revoke(Revocation::from_header_ser::<TinyCloudRevocation>(token).unwrap())
        .await);
}

/// The signed records `db`'s own log names for `space`, in order.
async fn log(db: &Db, space: &SpaceId) -> Vec<(String, Hash)> {
    let own = db.host_signer().host_did();
    ok(load_host_log_since(&db.conn, &space.to_string(), own, 0, 100).await)
        .iter()
        .map(|entry| {
            let payload: AuthLogPayload = serde_json::from_str(&entry.payload_json).unwrap();
            let object = Hash::try_from(hex::decode(&payload.object_id_hex).unwrap()).unwrap();
            (payload.auth_kind, object)
        })
        .collect()
}

/// Applies `from`'s log for `space` to `to`, in order, as the puller does.
async fn pull(from: &Db, to: &Db, space: &SpaceId) {
    for (kind, object) in log(from, space).await {
        let bytes = ok(from.load_auth_object_bytes(&kind, object).await)
            .unwrap_or_else(|| panic!("the log names a {kind} the host no longer has"));
        if kind == "revocation" {
            ok(to.apply_replicated_revocation(&bytes).await);
        } else {
            ok(to.apply_replicated_delegation(&bytes).await);
        }
    }
}

async fn hosts(db: &Db, space: &SpaceId, peer: &JWK) -> bool {
    ok(db.has_active_host_delegation(space, &did(peer)).await)
}

fn named(kind: &str, token: &str) -> (String, Hash) {
    (kind.to_string(), hash(token))
}

/// The same signed text with the two valid forms of its ECDSA signature: the
/// one with the low `s`, then the one with the high `s`.
fn both_encodings(token: &str) -> (String, String) {
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let signature =
        p256::ecdsa::Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).unwrap()).unwrap();
    let (r, s) = signature.split_scalars();
    let other = p256::ecdsa::Signature::from_scalars(r, -s).unwrap();
    let (low, high) = match signature.normalize_s() {
        None => (signature, other),
        Some(_) => (other, signature),
    };
    let token = |signature: p256::ecdsa::Signature| {
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_vec()))
    };
    (token(low), token(high))
}

#[tokio::test]
async fn a_revocation_reaches_a_host_with_the_other_encoding() {
    let (owner, peer) = (JWK::generate_p256(), JWK::generate_ed25519().unwrap());
    let space = space_of(&owner);
    let (low, high) = both_encodings(&approval(&owner, &peer, 600));
    // The approval is older than the log, so the log does not name it yet.
    let conn = connect().await;
    delegate(&host_on(&conn, 0x21, false).await, &high).await;
    let a = host_on(&conn, 0x21, true).await;
    let (before, after) = (host(0x22).await, host(0x23).await);
    ok(before.apply_replicated_delegation(low.as_bytes()).await);
    assert!(hosts(&a, &space, &peer).await && hosts(&before, &space, &peer).await);

    let admin = JWK::generate_ed25519().unwrap();
    let one = format!("urn:cid:{}", cid(&high));
    let ability = "tinycloud.delegation/revoke";
    let to_admin = sign(&owner, &did(&admin), &one, ability, &[], 600);
    delegate(&a, &to_admin).await;
    let revocation = revocation_of(&admin, &high, &[&to_admin]);
    revoke(&a, &revocation).await;
    assert_eq!(
        log(&a, &space).await,
        [
            named("delegation", &high),
            named("delegation", &to_admin),
            named("revocation", &revocation)
        ]
    );
    pull(&a, &before, &space).await;
    assert!(!hosts(&before, &space, &peer).await);

    // Also when the other host gets its encoding only afterwards.
    pull(&a, &after, &space).await;
    let _ = after.apply_replicated_delegation(low.as_bytes()).await;
    assert!(!hosts(&after, &space, &peer).await);
}

#[tokio::test]
async fn a_revocation_brings_the_grants_it_is_based_on() {
    let owner = JWK::generate_ed25519().unwrap();
    let [team, admin, peer] = [(); 3].map(|_| JWK::generate_ed25519().unwrap());
    let space = space_of(&owner);
    let (a, b) = (host(0x31).await, host(0x32).await);
    // The owner lets a team approve hosts, and the team approves the peer.
    let host = format!("{space}/space");
    let to_approve = sign(&owner, &did(&team), &host, "tinycloud.space/host", &[], 900);
    let approval = sign(
        &team,
        &did(&peer),
        &host,
        "tinycloud.space/host",
        &[&to_approve],
        600,
    );
    delegate(&a, &to_approve).await;
    delegate(&a, &approval).await;
    pull(&a, &b, &space).await;
    assert!(hosts(&b, &space, &peer).await);

    // The right to revoke this one approval: from the owner to the team, from
    // the team to an admin.
    let one = format!("urn:cid:{}", cid(&approval));
    let ability = "tinycloud.delegation/revoke";
    let to_team = sign(&owner, &did(&team), &one, ability, &[], 600);
    let to_admin = sign(&team, &did(&admin), &one, ability, &[&to_team], 500);
    delegate(&a, &to_team).await;
    delegate(&a, &to_admin).await;
    assert_eq!(log(&a, &space).await.len(), 2);

    let revocation = revocation_of(&admin, &approval, &[&to_admin]);
    revoke(&a, &revocation).await;
    assert_eq!(
        log(&a, &space).await[2..],
        [
            named("delegation", &to_team),
            named("delegation", &to_admin),
            named("revocation", &revocation),
        ]
    );
    pull(&a, &b, &space).await;
    assert!(!hosts(&b, &space, &peer).await);

    // Sent again, it is not logged again.
    revoke(&a, &revocation).await;
    assert_eq!(log(&a, &space).await.len(), 5);
}

#[tokio::test]
async fn a_revocation_of_a_delegation_older_than_its_space_is_logged() {
    let owner = JWK::generate_ed25519().unwrap();
    let session = JWK::generate_ed25519().unwrap();
    let space = space_of(&owner);
    let (a, b) = (host(0x41).await, host(0x42).await);
    let grant = sign(
        &owner,
        &did(&session),
        &format!("{space}/kv"),
        "tinycloud.kv/get",
        &[],
        600,
    );
    delegate(&a, &grant).await;
    ok(b.apply_replicated_delegation(grant.as_bytes()).await);
    let own_host = sign(
        &owner,
        a.host_signer().host_did(),
        &format!("{space}/space"),
        "tinycloud.space/host",
        &[],
        600,
    );
    delegate(&a, &own_host).await;
    assert_eq!(log(&a, &space).await, [named("delegation", &own_host)]);

    let revocation = revocation_of(&owner, &grant, &[]);
    revoke(&a, &revocation).await;
    assert_eq!(
        log(&a, &space).await,
        [
            named("delegation", &own_host),
            named("revocation", &revocation)
        ]
    );
    pull(&a, &b, &space).await;
    assert!(ok(revocation::is_revoked(&b.conn, &hash(&grant)).await));
}

#[tokio::test]
async fn a_host_with_a_log_keeps_a_revocation_until_its_delegation_expires() {
    let owner = JWK::generate_ed25519().unwrap();
    let peer = JWK::generate_ed25519().unwrap();
    let space = space_of(&owner);
    let (a, b) = (host(0x51).await, host(0x52).await);
    let approval = approval(&owner, &peer, 3600);
    delegate(&a, &approval).await;
    pull(&a, &b, &space).await;
    let revocation = revocation_of(&owner, &approval, &[]);
    revoke(&a, &revocation).await;
    // The sweep never takes a space's newest event, so it needs a later one.
    delegate(
        &a,
        &self::approval(&owner, &JWK::generate_ed25519().unwrap(), 86_400),
    )
    .await;

    let now = OffsetDateTime::now_utc();
    let sweep = |keep: bool, at: OffsetDateTime| {
        let conn = a.conn.clone();
        async move {
            let mut cursor = DelegationPruneCursor::default().keep_revoked_until_expiry(keep);
            let (skew, rows) = (Duration::seconds(60), 100);
            ok(
                prune_expired_delegations_with_cursor(&conn, at, at, skew, rows, 5, &mut cursor)
                    .await,
            )
        }
    };
    // Revoked past grace, not expired: kept, and a host that reads the log
    // only now still gets it.
    assert_eq!(sweep(true, now + Duration::minutes(10)).await, 0);
    pull(&a, &b, &space).await;
    assert!(!hosts(&b, &space, &peer).await);

    // Expired past grace: pruned with its revocation.
    assert_eq!(sweep(true, now + Duration::hours(2)).await, 1);
    assert!(ok(a
        .load_auth_object_bytes("revocation", hash(&revocation))
        .await)
    .is_none());
}
