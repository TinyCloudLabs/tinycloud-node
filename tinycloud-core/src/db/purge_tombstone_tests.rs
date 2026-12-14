//! TC-4092: a revocation that records GC deletes is remembered by a
//! `revocation_tombstone`, so the same signed delegation, in any encoding, is
//! not registered again. Un-revoked purged delegations register again.
use super::purge_readmission_tests::{cid_of, deleg, key, token};
use super::*;
use crate::models::delegation::{DelegationError, DelegationRegistration, Error as SaveError};
use crate::models::revocation::RevocationCode;
use crate::storage::memory::MemoryStore;
use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use k256::ecdsa::SigningKey;
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, HashSet};
use tinycloud_auth::{
    authorization::{HeaderEncode, TinyCloudDelegation, TinyCloudRevocation},
    cacaos::{
        siwe::{encode_eip55, Message, Version},
        siwe_cacao::{Eip191, Payload as CacaoPayload, Signature, SiweCacao},
    },
    ipld_core::ipld::Ipld,
    siwe_recap::Capability as RecapCapability,
};

type TestDb = SpaceDatabase<sea_orm::DatabaseConnection, MemoryStore, StaticSecret>;

async fn sweep_next_with_retry(
    conn: &sea_orm::DatabaseConnection,
    keys: &crate::space_purge_ledger::LedgerKeys,
) -> bool {
    for attempt in 0..50 {
        if crate::space_purge_records::sweep_next(conn, keys, None)
            .await
            .unwrap()
        {
            return true;
        }
        if attempt < 49 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    false
}

async fn count(conn: &sea_orm::DatabaseConnection, table: &str) -> i64 {
    conn.query_one(Statement::from_string(
        conn.get_database_backend(),
        format!("SELECT COUNT(*) AS n FROM {table}"),
    ))
    .await
    .unwrap()
    .unwrap()
    .try_get::<i64>("", "n")
    .unwrap()
}

async fn open(conn: sea_orm::DatabaseConnection) -> TestDb {
    SpaceDatabase::new(
        conn,
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .map_err(|error| error.to_string())
    .unwrap()
}

/// What `complete_space` and the GC sweep do to these records: every listed
/// delegation and every revocation is deleted through `remove_records`.
async fn purge(conn: &sea_orm::DatabaseConnection, deleted: impl IntoIterator<Item = Hash>) {
    let mut deleted: HashSet<Hash> = deleted.into_iter().collect();
    deleted.extend(
        crate::models::revocation::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id),
    );
    let tx = conn.begin().await.unwrap();
    crate::space_purge_records::remove_records_for_test(&tx, &deleted)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

fn refused_as_revoked(result: Result<(), TxError<MemoryStore, StaticSecret>>, what: &str) {
    match result {
        Ok(_) => panic!("{what}: a revoked delegation was admitted"),
        Err(error) => assert_eq!(
            error.revocation_code(),
            Some(RevocationCode::DelegationRevoked),
            "{what}: {error}"
        ),
    }
}

/// Plain (non-lease) chain: root -> child. The child is revoked, then both
/// are purged. Runs on SQLite and on PostgreSQL (the insert differs).
async fn plain_revoke_purge_repost(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let (_, owner_did, _) = key(0x11);
    let (_, holder1, _) = key(0x21);
    let (_, holder2, _) = key(0x22);
    let space: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv = space
        .clone()
        .to_resource(
            "kv".parse().unwrap(),
            Some("docs".parse().unwrap()),
            None,
            None,
        )
        .to_string();
    let host = space
        .clone()
        .to_resource("space".parse().unwrap(), None, None, None)
        .to_string();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let host_token = token(
        0x11,
        &owner_did,
        &host,
        "tinycloud.space/host",
        &[],
        "host",
        now + 3600,
    );
    let root = token(
        0x11,
        &holder1,
        &kv,
        "tinycloud.kv/get",
        &[],
        "root",
        now + 3600,
    );
    let child = token(
        0x21,
        &holder2,
        &kv,
        "tinycloud.kv/get",
        &[cid_of(&root)],
        "child",
        now + 3000,
    );
    for t in [&host_token, &root, &child] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&child).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-child",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    assert_eq!(count(&conn, "revocation").await, 1);

    purge(&conn, [&host_token, &root, &child].map(|t| cid_of(t))).await;
    assert_eq!(count(&conn, "revocation").await, 0);
    assert_eq!(count(&conn, "delegation").await, 0);
    let tombstones = crate::models::revocation_tombstone::Entity::find()
        .all(&conn)
        .await
        .unwrap();
    assert_eq!(tombstones.len(), 1, "one tombstone for the one revocation");
    assert_eq!(tombstones[0].delegation_canonical, cid_of(&child));
    assert!(
        tombstones[0].delegation_expiry.is_some() && tombstones[0].revoked_at.is_some(),
        "the times are copied for a later prune"
    );

    // Un-revoked purged delegations register again: New, then Existing.
    let process = |t: &str| {
        let conn = conn.clone();
        let delegation = deleg(t);
        async move {
            crate::models::delegation::process_with(
                &conn,
                &delegation,
                None,
                false,
                true,
                None,
                false,
            )
            .await
        }
    };
    assert_eq!(
        process(&root).await.unwrap(),
        DelegationRegistration::New(cid_of(&root))
    );
    assert_eq!(
        process(&root).await.unwrap(),
        DelegationRegistration::Existing(cid_of(&root))
    );
    // The revoked child, parent now stored again, is refused, twice.
    for attempt in 0..2 {
        match process(&child).await {
            Err(SaveError::InvalidDelegation(DelegationError::Revoked(cid))) => {
                assert_eq!(cid, cid_of(&child).to_cid(0x55).to_string())
            }
            other => panic!("attempt {attempt}: expected Revoked, got {other:?}"),
        }
    }
    assert_eq!(
        count(&conn, "delegation").await,
        1,
        "the child is not stored"
    );
    // Through the real entry point, with the status `/delegate` gives it.
    refused_as_revoked(db.delegate(deleg(&child)).await.map(|_| ()), "delegate");
}

#[tokio::test]
async fn tc4092_non_lease_revoke_purge_repost_is_refused_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("tombstone.sqlite").display()
    );
    plain_revoke_purge_repost(sea_orm::Database::connect(url).await.unwrap()).await;
}

/// CI-only: needs `TINYCLOUD_TEST_POSTGRES_URL` (skips locally unless
/// `TINYCLOUD_ALLOW_LOCAL_PG=1`). Exercises the conditional INSERT .. SELECT
/// of `delegation::save` and the purge's tombstone write on PostgreSQL.
#[tokio::test]
async fn postgres_tc4092_non_lease_revoke_purge_repost_is_refused() {
    let Some(url) = crate::test_support::postgres_test_url(
        "postgres_tc4092_non_lease_revoke_purge_repost_is_refused",
    ) else {
        return;
    };
    let admin = sea_orm::Database::connect(sea_orm::ConnectOptions::new(url.clone()))
        .await
        .unwrap();
    let schema = format!(
        "tc4092_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = sea_orm::ConnectOptions::new(url);
    options
        .max_connections(4)
        .sqlx_logging(false)
        .set_schema_search_path(schema.clone());
    let conn = sea_orm::Database::connect(options).await.unwrap();
    let ran = tokio::spawn(plain_revoke_purge_repost(conn)).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    ran.unwrap();
}

/// C2: pruning a tombstone by `delegation_expiry` is safe only because an
/// expired delegation is refused at admission, before and independent of any
/// tombstone.
#[tokio::test]
async fn tc4092_expired_delegation_is_refused_at_admission() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("expired.sqlite").display()
    );
    let conn = sea_orm::Database::connect(url).await.unwrap();
    let _db = open(conn.clone()).await;
    let (_, owner_did, _) = key(0x11);
    let (_, holder, _) = key(0x21);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let kv = format!(
        "tinycloud:{}:default/kv/docs",
        owner_did.strip_prefix("did:").unwrap()
    );
    let expired = token(
        0x11,
        &holder,
        &kv,
        "tinycloud.kv/get",
        &[],
        "expired",
        now - 100,
    );
    let result = crate::models::delegation::process_with(
        &conn,
        &deleg(&expired),
        None,
        false,
        true,
        None,
        false,
    )
    .await;
    assert!(
        matches!(
            result,
            Err(SaveError::InvalidDelegation(DelegationError::InvalidTime))
        ),
        "{result:?}"
    );
    assert_eq!(count(&conn, "delegation").await, 0);
    // The same call with a live expiry registers.
    let live = token(
        0x11,
        &holder,
        &kv,
        "tinycloud.kv/get",
        &[],
        "live",
        now + 600,
    );
    assert!(crate::models::delegation::process_with(
        &conn,
        &deleg(&live),
        None,
        false,
        true,
        None,
        false,
    )
    .await
    .unwrap()
    .is_new());
}

struct Wallet {
    key: SigningKey,
    address: [u8; 20],
    did: String,
}

impl Wallet {
    fn new(seed: u8) -> Self {
        let key = SigningKey::from_bytes(&[seed; 32].into()).unwrap();
        let public = key.verifying_key().to_encoded_point(false);
        let address: [u8; 20] = Keccak256::digest(&public.as_bytes()[1..])[12..]
            .try_into()
            .unwrap();
        let did = format!("did:pkh:eip155:1:0x{}", encode_eip55(&address));
        Self { key, address, did }
    }

    fn message(&self, audience: &str, nonce: &str) -> Message {
        let now = OffsetDateTime::now_utc();
        Message {
            scheme: Some("https".parse().unwrap()),
            domain: "tc4092.invalid".parse().unwrap(),
            address: self.address,
            statement: None,
            uri: audience.parse().unwrap(),
            version: Version::V1,
            chain_id: 1,
            nonce: nonce.to_string(),
            issued_at: now.into(),
            expiration_time: Some((now + time::Duration::hours(2)).into()),
            not_before: Some((now - time::Duration::minutes(2)).into()),
            request_id: None,
            resources: vec![],
        }
    }

    fn sign(&self, message: &Message) -> SiweCacao {
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(&message.eip191_hash().unwrap())
            .unwrap();
        let mut bytes = [0u8; 65];
        bytes[..64].copy_from_slice(&signature.to_bytes());
        bytes[64] = u8::from(recovery) + 27;
        CacaoPayload::from(message.clone()).sign::<Eip191>(Signature::from(bytes))
    }
}

/// A wallet-signed CACAO has many wire encodings with one canonical form;
/// each encoding has its own raw hash and its own stored row.
#[tokio::test]
async fn tc4092_alternate_encoding_of_a_revoked_purged_cacao_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("cacao.sqlite").display()
    );
    let conn = sea_orm::Database::connect(url).await.unwrap();
    let db = open(conn.clone()).await;
    let wallet = Wallet::new(0x31);
    let (_, holder, _) = key(0x21);
    let space = format!(
        "tinycloud:{}:default",
        wallet.did.strip_prefix("did:").unwrap()
    );
    let mut recap = RecapCapability::<serde_json::Value>::new();
    for (resource, ability) in [
        (format!("{space}/space"), "tinycloud.space/host"),
        (format!("{space}/kv/docs"), "tinycloud.kv/get"),
    ] {
        recap.with_action(
            resource.parse().unwrap(),
            ability.parse().unwrap(),
            [BTreeMap::new()],
        );
    }
    let message = recap
        .build_message(wallet.message(&holder, "tc4092-cacao"))
        .unwrap();
    let canonical_header = TinyCloudDelegation::Cacao(Box::new(wallet.sign(&message)))
        .encode()
        .unwrap();
    let canonical = URL_SAFE.decode(&canonical_header).unwrap();
    // Same delegation, signature recovery byte 0/1 instead of 27/28.
    let value: Ipld = serde_ipld_dagcbor::from_slice(&canonical).unwrap();
    let mut v0 = value.clone();
    if let Ipld::Map(root) = &mut v0 {
        if let Ipld::Map(signature) = root.get_mut("s").unwrap() {
            if let Ipld::Bytes(bytes) = signature.get_mut("s").unwrap() {
                bytes[64] -= 27;
            }
        }
    }
    let v0_header = URL_SAFE.encode(serde_ipld_dagcbor::to_vec(&v0).unwrap());
    // Same map, entries in another order.
    let Ipld::Map(root) = &value else { panic!() };
    let mut reordered = vec![0xa3];
    for name in ["s", "p", "h"] {
        reordered.extend(serde_ipld_dagcbor::to_vec(&name).unwrap());
        reordered.extend(serde_ipld_dagcbor::to_vec(root.get(name).unwrap()).unwrap());
    }
    let order_header = URL_SAFE.encode(reordered);
    let canonical_hash = crate::hash::hash(&canonical);
    for header in [&v0_header, &order_header] {
        let (_, bytes) = TinyCloudDelegation::decode(header).unwrap();
        assert_eq!(
            crate::hash::hash(&bytes),
            canonical_hash,
            "same canonical form"
        );
        assert_ne!(
            crate::hash::hash(&URL_SAFE.decode(header).unwrap()),
            canonical_hash,
            "different raw bytes"
        );
    }

    db.delegate(Delegation::from_header_ser::<TinyCloudDelegation>(&v0_header).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    // The owner revokes it by its canonical id.
    let mut revoke = wallet.message(
        &format!("ucan:{}", canonical_hash.to_cid(0x55)),
        "tc4092-revoke",
    );
    revoke.statement = Some("Revoke delegation".to_string());
    let revocation = TinyCloudRevocation::Cacao(Box::new(wallet.sign(&revoke)))
        .encode()
        .unwrap();
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    assert_eq!(count(&conn, "revocation").await, 1);

    let stored: Vec<Hash> = crate::models::delegation::Entity::find()
        .all(&conn)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect();
    purge(&conn, stored).await;
    assert_eq!(count(&conn, "revocation").await, 0);
    assert_eq!(count(&conn, "delegation").await, 0);
    let tombstones = crate::models::revocation_tombstone::Entity::find()
        .all(&conn)
        .await
        .unwrap();
    assert_eq!(tombstones.len(), 1);
    assert_eq!(tombstones[0].delegation_canonical, canonical_hash);

    // The encoding that was stored, another encoding, and the canonical one.
    for (label, header) in [
        ("stored encoding", &v0_header),
        ("map order encoding", &order_header),
        ("canonical encoding", &canonical_header),
    ] {
        refused_as_revoked(
            db.delegate(Delegation::from_header_ser::<TinyCloudDelegation>(header).unwrap())
                .await
                .map(|_| ()),
            label,
        );
    }
    assert_eq!(count(&conn, "delegation").await, 0);
}

/// The runbook's audit queries run, and return counts only.
#[tokio::test]
async fn tc4092_runbook_audit_queries_execute_and_return_counts_only() {
    let runbook = include_str!("../../../docs/runbooks/revocation-tombstone-audit.md");
    let queries: Vec<&str> = runbook
        .split("```sql\n")
        .skip(1)
        .map(|block| block.split("```").next().unwrap())
        .filter(|sql| sql.trim_start().starts_with("SELECT\n"))
        .collect();
    assert_eq!(queries.len(), 2, "the two audit queries");
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("audit.sqlite").display()
    );
    let conn = sea_orm::Database::connect(url).await.unwrap();
    let _db = open(conn.clone()).await;
    for sql in queries {
        let row = conn
            .query_one(Statement::from_string(DbBackend::Sqlite, sql.to_owned()))
            .await
            .unwrap()
            .unwrap();
        for column in row.column_names() {
            assert_eq!(
                row.try_get::<i64>("", &column).unwrap(),
                0,
                "{column}: an empty node counts zero"
            );
        }
    }
}

/// Like `token`, with several resources under one ability.
fn token_for(
    issuer_seed: u8,
    audience: &str,
    resources: &[&str],
    ability: &str,
    parents: &[Hash],
    nonce: &str,
    exp: i64,
) -> String {
    let (jwk, _, method) = key(issuer_seed);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut caps =
        tinycloud_auth::ucan_capabilities_object::Capabilities::<serde_json::Value>::new();
    for resource in resources {
        caps.with_action(
            resource.parse().unwrap(),
            ability.parse().unwrap(),
            [BTreeMap::new()],
        );
    }
    tinycloud_auth::ssi::ucan::Payload::<serde_json::Value> {
        issuer: method.parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(
            tinycloud_auth::ssi::claims::jwt::NumericDate::try_from_seconds((now - 5) as f64)
                .unwrap(),
        ),
        expiration: tinycloud_auth::ssi::claims::jwt::NumericDate::try_from_seconds(exp as f64)
            .unwrap(),
        nonce: Some(nonce.to_owned()),
        facts: None,
        proof: parents.iter().map(|id| id.to_cid(0x55)).collect(),
        attenuation: caps,
    }
    .sign(tinycloud_auth::ssi::jwk::Algorithm::EdDSA, &jwk)
    .unwrap()
    .encode()
    .unwrap()
}

/// T1 and T2 (PostgreSQL only: the sweep is). An UNEXPIRED parent P and an
/// UNEXPIRED original O both name spaces S1 and S2. S1 is purged by the real
/// `complete_space`; S2 stays hosted and unfenced, so P and O stay as residue.
/// The owner then revokes a child C that names only S2 and a lease L on O.
/// The automatic sweep (`sweep_next`) deletes both with their revocations, as
/// the repository's own r4/r5 test asserts. Re-posting C or L through
/// `SpaceDatabase::delegate` (what `POST /delegate` calls) must be refused and
/// the old lease must not stamp. A child naming only S1, revoked before the
/// purge, is deleted by `complete_space`: tombstones come from BOTH paths.
#[tokio::test]
async fn postgres_tc4092_multi_space_ancestor_sweep_and_complete_both_tombstone() {
    let Some(url) = crate::test_support::postgres_test_url(
        "postgres_tc4092_multi_space_ancestor_sweep_and_complete_both_tombstone",
    ) else {
        return;
    };
    let admin = sea_orm::Database::connect(sea_orm::ConnectOptions::new(url.clone()))
        .await
        .unwrap();
    let schema = format!(
        "tc4092m_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = sea_orm::ConnectOptions::new(url);
    options
        .max_connections(4)
        .sqlx_logging(false)
        .set_schema_search_path(schema.clone());
    let conn = sea_orm::Database::connect(options).await.unwrap();
    let ran = tokio::spawn(multi_space_ancestor(conn)).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    ran.unwrap();
}

async fn multi_space_ancestor(conn: sea_orm::DatabaseConnection) {
    use crate::space_purge_ledger::LedgerKeys;
    let db = open(conn.clone()).await;
    let identity = db.renewal_identity().unwrap().clone();
    let (_, owner_did, _) = key(0x11);
    let (_, holder1, _) = key(0x21);
    let (_, holder2, _) = key(0x22);
    let (_, holder3, _) = key(0x23);
    let bare = owner_did.strip_prefix("did:").unwrap();
    let s1: SpaceId = format!("tinycloud:{bare}:first").parse().unwrap();
    let s2: SpaceId = format!("tinycloud:{bare}:second").parse().unwrap();
    let kv = |space: &SpaceId| {
        space
            .clone()
            .to_resource(
                "kv".parse().unwrap(),
                Some("docs".parse().unwrap()),
                None,
                None,
            )
            .to_string()
    };
    let host = |space: &SpaceId| {
        space
            .clone()
            .to_resource("space".parse().unwrap(), None, None, None)
            .to_string()
    };
    let (kv1, kv2) = (kv(&s1), kv(&s2));
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let ability = "tinycloud.kv/get";
    let host1 = token(
        0x11,
        &owner_did,
        &host(&s1),
        "tinycloud.space/host",
        &[],
        "h1",
        now + 3600,
    );
    let host2 = token(
        0x11,
        &owner_did,
        &host(&s2),
        "tinycloud.space/host",
        &[],
        "h2",
        now + 3600,
    );
    // Unexpired parent and original, both on S1 and S2.
    let parent = token_for(
        0x11,
        &holder1,
        &[&kv1, &kv2],
        ability,
        &[],
        "parent",
        now + 3600,
    );
    let original = token_for(
        0x11,
        &holder3,
        &[&kv1, &kv2],
        ability,
        &[],
        "original",
        now + 3600,
    );
    let original_cid = cid_of(&original).to_cid(0x55).to_string();
    let lease = token(
        0x11,
        &identity.renewer_did,
        &format!("urn:cid:{original_cid}"),
        "tinycloud.delegation/renew",
        &[],
        "lease",
        now + 7200,
    );
    // C names only S2 (live); C1 names only S1 (purged).
    let child = token(
        0x21,
        &holder2,
        &kv2,
        ability,
        &[cid_of(&parent)],
        "child",
        now + 3000,
    );
    let child1 = token(
        0x21,
        &holder2,
        &kv1,
        ability,
        &[cid_of(&parent)],
        "child-1",
        now + 3000,
    );
    // A second original that names only S1, with its own lease.
    let original3 = token_for(
        0x11,
        &holder3,
        &[&kv1],
        ability,
        &[],
        "original-3",
        now + 3600,
    );
    let lease3 = token(
        0x11,
        &identity.renewer_did,
        &format!("urn:cid:{}", cid_of(&original3).to_cid(0x55)),
        "tinycloud.delegation/renew",
        &[],
        "lease-3",
        now + 7200,
    );
    for t in [
        &host1, &host2, &parent, &original, &lease, &original3, &lease3, &child, &child1,
    ] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let revoke = |target: &str, nonce: &str| {
        let revocation = token(
            0x11,
            &owner_did,
            &format!("urn:cid:{}", cid_of(target).to_cid(0x55)),
            "tinycloud.delegation/revoke",
            &[],
            nonce,
            now + 600,
        );
        Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap()
    };
    let stamp_request_for = |original: &str, lease: &str, label: &str| {
        let original_cid = cid_of(original).to_cid(0x55).to_string();
        let invocation =
            tinycloud_auth::authorization::TinyCloudInvocation::decode(original).unwrap();
        let mut request = crate::renewal::StampIssue {
            invocation: crate::util::InvocationInfo::try_from(invocation).unwrap(),
            original_cid: original_cid.clone(),
            lease_cid: cid_of(lease).to_cid(0x55).to_string(),
            replay_hash: crate::hash::hash(label.as_bytes()),
            replay_expires_at: now + 600,
        };
        request.invocation.invoker = identity.renewer_did.clone();
        request.invocation.parents = vec![request.lease_cid.parse().unwrap()];
        request.invocation.capabilities = vec![crate::util::Capability {
            resource: format!("urn:cid:{original_cid}").parse().unwrap(),
            ability: "tinycloud.delegation/renew".to_owned().try_into().unwrap(),
            caveats: Default::default(),
        }];
        request
    };
    let stamp_request = |label: &str| stamp_request_for(&original, &lease, label);
    db.issue_renewal_stamp(stamp_request("control"))
        .await
        .expect("control: the live lease stamps");
    db.issue_renewal_stamp(stamp_request_for(&original3, &lease3, "control-3"))
        .await
        .expect("control: the S1-only lease stamps");

    // Fence time (the purge accept transaction writes the space fence and
    // calls this in the same transaction): the lease of the original that
    // names only S1 goes terminal; the lease of the two-space original stays.
    let tx = conn.begin().await.unwrap();
    let stopped = crate::space_purge_records::terminate_space_leases(&tx, &s1.to_string())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(stopped, 1, "only the S1-only lease is stopped");
    let state_of = |lease: String| {
        let conn = conn.clone();
        async move {
            conn.query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT state FROM renewal_lease WHERE lease_cid = $1",
                [Vec::<u8>::from(cid_of(&lease)).into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<String>("", "state")
            .unwrap()
        }
    };
    assert_eq!(state_of(lease3.clone()).await, "revoked");
    assert_eq!(state_of(lease.clone()).await, "active");
    let stamp = db
        .issue_renewal_stamp(stamp_request_for(&original3, &lease3, "drain-3"))
        .await;
    assert!(
        matches!(
            stamp,
            Err(crate::renewal::RenewalStoreError::LeaseUnavailable)
        ),
        "no stamp for a lease stopped at fence time: {stamp:?}"
    );

    // The owner revokes C1 (S1 only) before the purge.
    db.revoke(revoke(&child1, "revoke-child-1"))
        .await
        .map_err(|error| error.to_string())
        .unwrap();

    // Purge S1 through the real terminal transaction.
    let keys = LedgerKeys::new(
        "test".into(),
        BTreeMap::from([("test".into(), vec![7; 32])]),
    )
    .unwrap();
    let purge_id = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let target = keys.target_hmac("test", "space", &s1.to_string()).unwrap();
    let accepted_at = OffsetDateTime::now_utc();
    crate::models::space_purge_job::ActiveModel {
        purge_id: Set(purge_id.clone()),
        space: Set(Some(s1.to_string())),
        tombstone_hmac: Set(target.clone()),
        hmac_key_id: Set("test".into()),
        owner_hmac: Set(keys.target_hmac("test", "owner", &owner_did).unwrap()),
        accepted_at: Set(accepted_at),
        phase: Set("objects".into()),
        fence_generation: Set(1),
        updated_at: Set(accepted_at),
        next_attempt_at: Set(accepted_at),
        attempt_count: Set(0),
        last_error_code: Set(None),
        lease_token: Set(None),
        lease_until: Set(None),
    }
    .insert(&conn)
    .await
    .unwrap();
    let lease_token = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let job = crate::space_purge_worker::claim_specific(&conn, &lease_token, &purge_id)
        .await
        .unwrap()
        .unwrap();
    let record = keys
        .sign(
            "test",
            "space",
            &target,
            &purge_id,
            "complete",
            accepted_at.unix_timestamp(),
        )
        .unwrap();
    assert!(
        crate::space_purge_worker::complete_with_encryption(&conn, &job, &keys, &record, None)
            .await
            .unwrap()
    );
    let stored = |t: &str| {
        let conn = conn.clone();
        let id = cid_of(t);
        async move {
            crate::models::delegation::Entity::find_by_id(id)
                .one(&conn)
                .await
                .unwrap()
                .is_some()
        }
    };
    let tombstoned = || {
        let conn = conn.clone();
        async move {
            crate::models::revocation_tombstone::Entity::find()
                .all(&conn)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.delegation_canonical)
                .collect::<HashSet<_>>()
        }
    };
    // complete_space: P and O are live through S2 and stay; C1 is gone with
    // its revocation and has a tombstone; C is untouched.
    assert!(stored(&parent).await && stored(&original).await && stored(&child).await);
    assert!(!stored(&child1).await, "C1 deleted by complete_space");
    assert_eq!(
        tombstoned().await,
        HashSet::from([cid_of(&child1)]),
        "complete_space wrote C1's tombstone"
    );
    assert_eq!(count(&conn, "revocation").await, 0);

    // Real revokes of C and of the lease on S2's side.
    for (target, nonce) in [(&child, "revoke-child"), (&lease, "revoke-lease")] {
        db.revoke(revoke(target, nonce))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    assert_eq!(count(&conn, "revocation").await, 2);
    // test-ruling: TC-4519 retries only a deferred purge-guard try-lock;
    // the sweep must run, and the record assertions below stay unchanged.
    assert!(
        sweep_next_with_retry(&conn, &keys).await,
        "the revokes woke the residue sweep"
    );
    // The sweep deleted C, L and both revocations, and kept P and O.
    assert!(
        stored(&parent).await && stored(&original).await,
        "P and O stay"
    );
    assert!(
        !stored(&child).await && !stored(&lease).await,
        "C and L deleted"
    );
    assert_eq!(count(&conn, "revocation").await, 0);
    assert_eq!(count(&conn, "renewal_lease").await, 0);
    assert_eq!(count(&conn, "renewal_stamp").await, 0);
    assert_eq!(
        tombstoned().await,
        HashSet::from([cid_of(&child1), cid_of(&child), cid_of(&lease)]),
        "sweep_transaction wrote C's and L's tombstones"
    );

    // Real /delegate: refused, not admitted.
    refused_as_revoked(db.delegate(deleg(&child)).await.map(|_| ()), "C re-post");
    // C1 names the purged space: refused (the space is gone), not stored.
    assert!(db.delegate(deleg(&child1)).await.is_err(), "C1 re-post");
    assert!(!stored(&child1).await);
    refused_as_revoked(db.delegate(deleg(&lease)).await.map(|_| ()), "L re-post");
    assert!(!stored(&child).await && !stored(&lease).await);
    assert_eq!(count(&conn, "renewal_lease").await, 0);
    // No stamp on the old lease.
    let stamp = db.issue_renewal_stamp(stamp_request("after")).await;
    assert!(stamp.is_err(), "no stamp after the purge: {stamp:?}");
    assert_eq!(count(&conn, "renewal_stamp").await, 0);
}

/// A Policy/v3 root revoked through its own store (`policy_v3_root.revoked_at`,
/// what `RootRevocation/v1` writes; no `revocation` row) must stay refused
/// after purge deletes that row. A root that was never revoked gets no
/// tombstone and registers again.
async fn policy_root_revoked_purge_repost(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let (_, owner_did, _) = key(0x11);
    let (_, holder1, _) = key(0x21);
    let (_, holder2, _) = key(0x22);
    let space: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv = space
        .clone()
        .to_resource(
            "kv".parse().unwrap(),
            Some("docs".parse().unwrap()),
            None,
            None,
        )
        .to_string();
    let host = space
        .clone()
        .to_resource("space".parse().unwrap(), None, None, None)
        .to_string();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let host_token = token(
        0x11,
        &owner_did,
        &host,
        "tinycloud.space/host",
        &[],
        "host",
        now + 3600,
    );
    let root = token(
        0x11,
        &holder1,
        &kv,
        "tinycloud.kv/get",
        &[],
        "root",
        now + 3600,
    );
    let child = token(
        0x21,
        &holder2,
        &kv,
        "tinycloud.kv/get",
        &[cid_of(&root)],
        "child",
        now + 3000,
    );
    for t in [&host_token, &root, &child] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let policy_root =
        |token: &str, revoked_at: Option<&str>| crate::models::policy_v3_root::ActiveModel {
            root_cid: Set(cid_of(token).to_cid(0x55).to_string()),
            policy_cid: Set("policy".to_string()),
            role: Set("policy".to_string()),
            authorization_bytes: Set(vec![1]),
            status_checkpoint_bytes: Set(None),
            previous_checkpoint_digest_hex: Set(None),
            status_sequence: Set(0),
            admission_epoch: Set(0),
            status_checked_at: Set(None),
            status_fresh_until: Set(None),
            revoked_at: Set(revoked_at.map(str::to_string)),
            revocation_bytes: Set(revoked_at.map(|_| vec![2])),
        };
    crate::models::policy_v3_root::Entity::insert_many([
        policy_root(&child, Some("2026-01-01T00:00:00Z")),
        policy_root(&root, None),
    ])
    .exec(&conn)
    .await
    .unwrap();
    assert_eq!(count(&conn, "revocation").await, 0, "no revocation row");

    purge(&conn, [&host_token, &root, &child].map(|t| cid_of(t))).await;
    assert_eq!(count(&conn, "policy_v3_root").await, 0);
    assert_eq!(count(&conn, "delegation").await, 0);
    let tombstones = crate::models::revocation_tombstone::Entity::find()
        .all(&conn)
        .await
        .unwrap();
    assert_eq!(tombstones.len(), 1, "only the revoked root is tombstoned");
    assert_eq!(tombstones[0].delegation_canonical, cid_of(&child));
    assert!(tombstones[0].delegation_expiry.is_some());
    assert_eq!(
        tombstones[0].revoked_at,
        Some(
            OffsetDateTime::parse(
                "2026-01-01T00:00:00Z",
                &time::format_description::well_known::Rfc3339
            )
            .unwrap()
        ),
        "the revocation time of the row, nothing else"
    );

    let process = |t: &str| {
        let conn = conn.clone();
        let delegation = deleg(t);
        async move {
            crate::models::delegation::process_with(
                &conn,
                &delegation,
                None,
                false,
                true,
                None,
                false,
            )
            .await
        }
    };
    assert_eq!(
        process(&root).await.unwrap(),
        DelegationRegistration::New(cid_of(&root))
    );
    match process(&child).await {
        Err(SaveError::InvalidDelegation(DelegationError::Revoked(cid))) => {
            assert_eq!(cid, cid_of(&child).to_cid(0x55).to_string())
        }
        other => panic!("expected Revoked, got {other:?}"),
    }
    refused_as_revoked(db.delegate(deleg(&child)).await.map(|_| ()), "delegate");
}

#[tokio::test]
async fn tc4092_policy_v3_root_revoked_in_its_own_store_stays_refused_after_purge_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("policy-root.sqlite").display()
    );
    policy_root_revoked_purge_repost(sea_orm::Database::connect(url).await.unwrap()).await;
}

#[tokio::test]
async fn postgres_tc4092_policy_v3_root_revoked_in_its_own_store_stays_refused_after_purge() {
    let Some(url) = crate::test_support::postgres_test_url(
        "postgres_tc4092_policy_v3_root_revoked_in_its_own_store_stays_refused_after_purge",
    ) else {
        return;
    };
    let admin = sea_orm::Database::connect(sea_orm::ConnectOptions::new(url.clone()))
        .await
        .unwrap();
    let schema = format!(
        "tc4092p_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = sea_orm::ConnectOptions::new(url);
    options
        .max_connections(4)
        .sqlx_logging(false)
        .set_schema_search_path(schema.clone());
    let conn = sea_orm::Database::connect(options).await.unwrap();
    let ran = tokio::spawn(policy_root_revoked_purge_repost(conn)).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    ran.unwrap();
}

/// TC-4092: the tombstones, the `revocation` delete and `policy::remove` are
/// one transaction. A database error after the tombstones were written (here a
/// trigger that aborts the delete of `fail_table`, which comes after the
/// tombstone pre-pass, after the `revocation` delete and, for `delegation`,
/// after `policy::remove`) leaves NEITHER done once the caller's transaction
/// rolls back: no tombstone, every revocation, policy and delegation row intact.
/// Without the fault, the same input tombstones both revocations.
async fn purge_is_all_or_nothing(conn: sea_orm::DatabaseConnection, fail_table: &str) {
    let db = open(conn.clone()).await;
    let (_, owner_did, _) = key(0x11);
    let (_, holder1, _) = key(0x21);
    let (_, holder2, _) = key(0x22);
    let space: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv = space
        .clone()
        .to_resource(
            "kv".parse().unwrap(),
            Some("docs".parse().unwrap()),
            None,
            None,
        )
        .to_string();
    let host = space
        .clone()
        .to_resource("space".parse().unwrap(), None, None, None)
        .to_string();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let host_token = token(
        0x11,
        &owner_did,
        &host,
        "tinycloud.space/host",
        &[],
        "host",
        now + 3600,
    );
    let root = token(
        0x11,
        &holder1,
        &kv,
        "tinycloud.kv/get",
        &[],
        "root",
        now + 3600,
    );
    let child = token(
        0x21,
        &holder2,
        &kv,
        "tinycloud.kv/get",
        &[cid_of(&root)],
        "child",
        now + 3000,
    );
    for t in [&host_token, &root, &child] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    // One revocation in each store: `child` in `revocation`, `root` in
    // `policy_v3_root.revoked_at`.
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&child).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-child",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    crate::models::policy_v3_root::Entity::insert(crate::models::policy_v3_root::ActiveModel {
        root_cid: Set(cid_of(&root).to_cid(0x55).to_string()),
        policy_cid: Set("policy".to_string()),
        role: Set("policy".to_string()),
        authorization_bytes: Set(vec![1]),
        status_checkpoint_bytes: Set(None),
        previous_checkpoint_digest_hex: Set(None),
        status_sequence: Set(0),
        admission_epoch: Set(0),
        status_checked_at: Set(None),
        status_fresh_until: Set(None),
        revoked_at: Set(Some("2026-01-01T00:00:00Z".to_string())),
        revocation_bytes: Set(Some(vec![2])),
    })
    .exec(&conn)
    .await
    .unwrap();
    let rows = |conn: &sea_orm::DatabaseConnection| {
        let conn = conn.clone();
        async move {
            (
                count(&conn, "revocation").await,
                count(&conn, "delegation").await,
                count(&conn, "policy_v3_root").await,
                count(&conn, "revocation_tombstone").await,
            )
        }
    };
    assert_eq!(rows(&conn).await, (1, 3, 1, 0));

    let mut deleted: HashSet<Hash> = [&host_token, &root, &child]
        .map(|t| cid_of(t))
        .into_iter()
        .collect();
    deleted.extend(
        crate::models::revocation::Entity::find()
            .all(&conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.id),
    );

    // The fault: the delete of `fail_table` rows aborts.
    let backend = conn.get_database_backend();
    let (install, remove): (Vec<String>, Vec<String>) = match backend {
        sea_orm::DatabaseBackend::Postgres => (
            vec![
                "CREATE FUNCTION tc4092_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'tc4092 injected'; END $$".to_string(),
                format!("CREATE TRIGGER tc4092_fail BEFORE DELETE ON {fail_table} FOR EACH ROW EXECUTE FUNCTION tc4092_fail()"),
            ],
            vec![
                format!("DROP TRIGGER tc4092_fail ON {fail_table}"),
                "DROP FUNCTION tc4092_fail()".to_string(),
            ],
        ),
        _ => (
            vec![format!(
                "CREATE TRIGGER tc4092_fail BEFORE DELETE ON {fail_table} BEGIN SELECT RAISE(ABORT, 'tc4092 injected'); END"
            )],
            vec!["DROP TRIGGER tc4092_fail".to_string()],
        ),
    };
    for sql in &install {
        conn.execute_unprepared(sql).await.unwrap();
    }
    let tx = conn.begin().await.unwrap();
    let error = crate::space_purge_records::remove_records_for_test(&tx, &deleted)
        .await
        .expect_err("the injected fault must fail the purge");
    assert!(error.to_string().contains("tc4092 injected"), "{error}");
    tx.rollback().await.unwrap();
    assert_eq!(
        rows(&conn).await,
        (1, 3, 1, 0),
        "a failed purge leaves no tombstone and every row in place ({fail_table})"
    );

    // Control: the same purge without the fault does both.
    for sql in &remove {
        conn.execute_unprepared(sql).await.unwrap();
    }
    let tx = conn.begin().await.unwrap();
    crate::space_purge_records::remove_records_for_test(&tx, &deleted)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        rows(&conn).await,
        (0, 0, 0, 2),
        "both revocations remembered"
    );
    // The ticket check (signed URLs, hook tickets) must not forget either
    // revocation: the delegations are gone, the tombstones remain. The purged
    // host delegation was never revoked and has no tombstone.
    let cited = |t: &String| [cid_of(t).to_cid(0x55)];
    for revoked in [&child, &root] {
        assert_eq!(
            db.delegation_chains_revocation(&cited(revoked))
                .await
                .unwrap(),
            Some(RevocationCode::DelegationRevoked),
            "ticket authority stays revoked after the purge"
        );
    }
    assert_eq!(
        db.delegation_chains_revocation(&cited(&host_token))
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn tc4092_failed_delegation_delete_rolls_back_tombstones_and_leaves_rows_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("atomic-delegation.sqlite").display()
    );
    purge_is_all_or_nothing(sea_orm::Database::connect(url).await.unwrap(), "delegation").await;
}

#[tokio::test]
async fn tc4092_failed_policy_root_delete_rolls_back_tombstones_and_leaves_rows_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("atomic-policy.sqlite").display()
    );
    purge_is_all_or_nothing(
        sea_orm::Database::connect(url).await.unwrap(),
        "policy_v3_root",
    )
    .await;
}

async fn postgres_all_or_nothing(fail_table: &'static str, name: &'static str) {
    let Some(url) = crate::test_support::postgres_test_url(name) else {
        return;
    };
    let admin = sea_orm::Database::connect(sea_orm::ConnectOptions::new(url.clone()))
        .await
        .unwrap();
    let schema = format!(
        "tc4092a_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = sea_orm::ConnectOptions::new(url);
    options
        .max_connections(4)
        .sqlx_logging(false)
        .set_schema_search_path(schema.clone());
    let conn = sea_orm::Database::connect(options).await.unwrap();
    let ran = tokio::spawn(purge_is_all_or_nothing(conn, fail_table)).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    ran.unwrap();
}

#[tokio::test]
async fn postgres_tc4092_failed_delegation_delete_rolls_back_tombstones_and_leaves_rows() {
    postgres_all_or_nothing(
        "delegation",
        "postgres_tc4092_failed_delegation_delete_rolls_back_tombstones_and_leaves_rows",
    )
    .await;
}

#[tokio::test]
async fn postgres_tc4092_failed_policy_root_delete_rolls_back_tombstones_and_leaves_rows() {
    postgres_all_or_nothing(
        "policy_v3_root",
        "postgres_tc4092_failed_policy_root_delete_rolls_back_tombstones_and_leaves_rows",
    )
    .await;
}

/// A revoked high-S delegation, then purged: a signed-URL or hook ticket that
/// cites it, in either encoding, stays refused.
async fn high_s_revoke_purge_ticket(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let (_, owner_did, _) = key(0x11);
    let (_, holder2, _) = key(0x22);
    let holder1_key = tinycloud_auth::ssi::jwk::JWK::generate_p256();
    let holder1 = tinycloud_auth::resolver::DID_METHODS
        .generate(&holder1_key, "key")
        .unwrap()
        .to_string();
    let space: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv = space
        .clone()
        .to_resource(
            "kv".parse().unwrap(),
            Some("docs".parse().unwrap()),
            None,
            None,
        )
        .to_string();
    let host = space
        .clone()
        .to_resource("space".parse().unwrap(), None, None, None)
        .to_string();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let host_token = token(
        0x11,
        &owner_did,
        &host,
        "tinycloud.space/host",
        &[],
        "host",
        now + 3600,
    );
    let root = token(
        0x11,
        &holder1,
        &kv,
        "tinycloud.kv/get",
        &[],
        "root",
        now + 3600,
    );
    let (low, high) = super::ucan_identity_tests::ecdsa_encodings(
        &holder1_key,
        tinycloud_auth::ssi::jwk::Algorithm::ES256,
        &holder2,
        &kv,
        &[cid_of(&root)],
        now + 3000,
    );
    for t in [&host_token, &root, &high] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&high).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-high-s",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    purge(&conn, [&host_token, &root, &high].map(|t| cid_of(t))).await;
    assert_eq!(count(&conn, "delegation").await, 0);
    for (encoding, cited) in [("high-S", &high), ("low-S", &low)] {
        assert_eq!(
            db.delegation_chains_revocation(&[cid_of(cited).to_cid(0x55)])
                .await
                .unwrap(),
            Some(RevocationCode::DelegationRevoked),
            "a ticket citing the {encoding} encoding stays revoked after the purge"
        );
    }
    assert_eq!(
        db.delegation_chains_revocation(&[cid_of(&host_token).to_cid(0x55)])
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn high_s_revoked_purged_delegation_stays_revoked_for_tickets_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("high-s.sqlite").display()
    );
    high_s_revoke_purge_ticket(sea_orm::Database::connect(url).await.unwrap()).await;
}

/// CI-only: needs `TINYCLOUD_TEST_POSTGRES_URL`.
#[tokio::test]
async fn postgres_high_s_revoked_purged_delegation_stays_revoked_for_tickets() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_high_s_revoked_purged_delegation_stays_revoked_for_tickets",
    )
    .await
    else {
        return;
    };
    high_s_revoke_purge_ticket(fixture.conn.clone()).await;
}

/// Both encodings of a delegation are stored, the low-S one is revoked, and
/// a purge deletes only it (with every revocation). A signed-URL or hook
/// ticket citing the surviving high-S encoding is still refused: the check
/// looks the cited id's canonical hash up against the tombstones.
async fn ticket_citing_the_twin_of_a_purged_revocation(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let (_, owner_did, _) = key(0x11);
    let (_, holder2, _) = key(0x22);
    let holder1_key = tinycloud_auth::ssi::jwk::JWK::generate_p256();
    let holder1 = tinycloud_auth::resolver::DID_METHODS
        .generate(&holder1_key, "key")
        .unwrap()
        .to_string();
    let space: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv = space
        .clone()
        .to_resource(
            "kv".parse().unwrap(),
            Some("docs".parse().unwrap()),
            None,
            None,
        )
        .to_string();
    let host = space
        .clone()
        .to_resource("space".parse().unwrap(), None, None, None)
        .to_string();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let host_token = token(
        0x11,
        &owner_did,
        &host,
        "tinycloud.space/host",
        &[],
        "host",
        now + 3600,
    );
    let root = token(
        0x11,
        &holder1,
        &kv,
        "tinycloud.kv/get",
        &[],
        "root",
        now + 3600,
    );
    let (low, high) = super::ucan_identity_tests::ecdsa_encodings(
        &holder1_key,
        tinycloud_auth::ssi::jwk::Algorithm::ES256,
        &holder2,
        &kv,
        &[cid_of(&root)],
        now + 3000,
    );
    for t in [&host_token, &root, &low, &high] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&low).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-low-s",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    purge(&conn, [cid_of(&low)]).await;
    assert_eq!(count(&conn, "revocation").await, 0);
    assert!(
        crate::models::delegation::Entity::find_by_id(cid_of(&high))
            .one(&conn)
            .await
            .unwrap()
            .is_some(),
        "the high-S encoding is still stored"
    );
    assert_eq!(
        db.delegation_chains_revocation(&[cid_of(&high).to_cid(0x55)])
            .await
            .unwrap(),
        Some(RevocationCode::DelegationRevoked),
        "a ticket citing the stored twin of a purged revoked encoding stays revoked"
    );
    assert_eq!(
        db.delegation_chains_revocation(&[cid_of(&root).to_cid(0x55)])
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn ticket_citing_the_twin_of_a_purged_revocation_is_refused_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("twin-ticket.sqlite").display()
    );
    ticket_citing_the_twin_of_a_purged_revocation(sea_orm::Database::connect(url).await.unwrap())
        .await;
}

/// CI-only: needs `TINYCLOUD_TEST_POSTGRES_URL`.
#[tokio::test]
async fn postgres_ticket_citing_the_twin_of_a_purged_revocation_is_refused() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_ticket_citing_the_twin_of_a_purged_revocation_is_refused",
    )
    .await
    else {
        return;
    };
    ticket_citing_the_twin_of_a_purged_revocation(fixture.conn.clone()).await;
}

/// A lease is keyed by the stored id of its original. Fencing a space stops
/// the lease of an original that names only that space, also when the
/// original's canonical hash differs from its id (a high-S ECDSA delegation).
#[tokio::test]
async fn fencing_a_space_stops_the_lease_of_an_original_whose_canonical_differs() {
    use sea_orm_migration::MigratorTrait;
    let conn = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
    crate::migrations::Migrator::up(&conn, None).await.unwrap();
    let space = "tinycloud:key:z6MkfencedOwner:default";
    let original = crate::hash::hash(b"fenced high-S original");
    let lease = crate::hash::hash(b"fenced high-S lease");
    let bytes = |hash: Hash| -> sea_orm::Value { Vec::<u8>::from(hash).into() };
    for (sql, values) in [
        (
            "INSERT INTO actor (id) VALUES ($1)",
            vec!["did:key:z6MkfencedOwner".into()],
        ),
        (
            "INSERT INTO delegation (id, delegator, delegatee, expiry, serialization, serialization_format) VALUES ($1, $2, $2, NULL, $3, 0)",
            vec![bytes(original), "did:key:z6MkfencedOwner".into(), vec![1u8].into()],
        ),
        (
            "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1, $2, FALSE)",
            vec![bytes(original), bytes(crate::hash::hash(b"its low-S twin"))],
        ),
        (
            "INSERT INTO ability (resource, ability, delegation, caveats) VALUES ($1, 'tinycloud.kv/get', $2, '{}')",
            vec![format!("{space}/kv/docs").into(), bytes(original)],
        ),
        (
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1, $2, 'active', 1, $3, $4, 1, $5, $5, 86400, $6)",
            vec![
                bytes(original),
                bytes(lease),
                "did:key:z6MkfencedOwner".into(),
                "did:key:z6MkfencedRenewer".into(),
                (OffsetDateTime::now_utc() + time::Duration::days(1)).into(),
                vec![0u8; 32].into(),
            ],
        ),
    ] {
        conn.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            sql,
            values,
        ))
        .await
        .unwrap();
    }
    let tx = conn.begin().await.unwrap();
    let stopped = crate::space_purge_records::terminate_space_leases(&tx, space)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        stopped, 1,
        "the lease of the space-only original is stopped"
    );
}

/// The space owner (seed 0x11) hosts its space and grants a P-256 holder
/// `kv/get`; both stored. Returns the owner DID, the host and root tokens, and
/// both encodings (low-S, high-S) of the holder's grant to seed 0x22 with
/// expiry `exp`, unregistered.
async fn twin_fixture(db: &TestDb, exp: i64) -> (String, [String; 2], String, String) {
    let (_, owner_did, _) = key(0x11);
    let (_, holder2, _) = key(0x22);
    let holder1_key = tinycloud_auth::ssi::jwk::JWK::generate_p256();
    let holder1 = tinycloud_auth::resolver::DID_METHODS
        .generate(&holder1_key, "key")
        .unwrap()
        .to_string();
    let space: SpaceId = format!(
        "tinycloud:{}:default",
        owner_did.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    let kv = space
        .clone()
        .to_resource(
            "kv".parse().unwrap(),
            Some("docs".parse().unwrap()),
            None,
            None,
        )
        .to_string();
    let host = space
        .clone()
        .to_resource("space".parse().unwrap(), None, None, None)
        .to_string();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let host_token = token(
        0x11,
        &owner_did,
        &host,
        "tinycloud.space/host",
        &[],
        "host",
        now + 3600,
    );
    let root = token(
        0x11,
        &holder1,
        &kv,
        "tinycloud.kv/get",
        &[],
        "root",
        now + 3600,
    );
    for t in [&host_token, &root] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let (low, high) = super::ucan_identity_tests::ecdsa_encodings(
        &holder1_key,
        tinycloud_auth::ssi::jwk::Algorithm::ES256,
        &holder2,
        &kv,
        &[cid_of(&root)],
        exp,
    );
    (owner_did, [host_token, root], low, high)
}

/// Both encodings of a delegation are stored before the low-S one is revoked;
/// then a purge deletes both. A ticket citing either encoding stays refused:
/// the purge remembers every stored encoding of the revoked delegation, not
/// only the revoked id and its canonical hash.
async fn purge_of_both_encodings_after_one_was_revoked(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (owner_did, [host_token, root], low, high) = twin_fixture(&db, now + 3000).await;
    for t in [&low, &high] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&low).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-low-s",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    purge(&conn, [&host_token, &root, &low, &high].map(|t| cid_of(t))).await;
    assert_eq!(count(&conn, "delegation").await, 0);
    let mut failures = Vec::new();
    for (encoding, cited) in [("low-S", &low), ("high-S", &high)] {
        if db
            .delegation_chains_revocation(&[cid_of(cited).to_cid(0x55)])
            .await
            .unwrap()
            != Some(RevocationCode::DelegationRevoked)
        {
            failures.push(format!(
                "a ticket citing the {encoding} encoding works again"
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[tokio::test]
async fn purge_of_both_encodings_after_one_was_revoked_keeps_both_refused_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("both-purged.sqlite").display()
    );
    purge_of_both_encodings_after_one_was_revoked(sea_orm::Database::connect(url).await.unwrap())
        .await;
}

/// CI-only: needs `TINYCLOUD_TEST_POSTGRES_URL`.
#[tokio::test]
async fn postgres_purge_of_both_encodings_after_one_was_revoked_keeps_both_refused() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_purge_of_both_encodings_after_one_was_revoked_keeps_both_refused",
    )
    .await
    else {
        return;
    };
    purge_of_both_encodings_after_one_was_revoked(fixture.conn.clone()).await;
}

/// The CACAO form of the case above. Today's ingestion stores a CACAO under
/// its canonical bytes, so a second stored encoding is a historical row an
/// older image wrote under its raw bytes, aliased to the same canonical hash.
/// The delegation is revoked by its canonical id and a purge deletes both
/// rows; a ticket citing the historical row's id stays refused.
#[tokio::test]
async fn purge_of_two_stored_cacao_encodings_keeps_both_refused_for_tickets() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("cacao-both.sqlite").display()
    );
    let conn = sea_orm::Database::connect(url).await.unwrap();
    let db = open(conn.clone()).await;
    let wallet = Wallet::new(0x32);
    let (_, holder, _) = key(0x21);
    let space = format!(
        "tinycloud:{}:default",
        wallet.did.strip_prefix("did:").unwrap()
    );
    let mut recap = RecapCapability::<serde_json::Value>::new();
    for (resource, ability) in [
        (format!("{space}/space"), "tinycloud.space/host"),
        (format!("{space}/kv/docs"), "tinycloud.kv/get"),
    ] {
        recap.with_action(
            resource.parse().unwrap(),
            ability.parse().unwrap(),
            [BTreeMap::new()],
        );
    }
    let message = recap
        .build_message(wallet.message(&holder, "tc4366-cacao"))
        .unwrap();
    let canonical = URL_SAFE
        .decode(
            TinyCloudDelegation::Cacao(Box::new(wallet.sign(&message)))
                .encode()
                .unwrap(),
        )
        .unwrap();
    let canonical_hash = crate::hash::hash(&canonical);
    // Recovery byte 0/1 instead of 27/28: how an older image stored it.
    let mut v0: Ipld = serde_ipld_dagcbor::from_slice(&canonical).unwrap();
    if let Ipld::Map(root) = &mut v0 {
        if let Ipld::Map(signature) = root.get_mut("s").unwrap() {
            if let Ipld::Bytes(bytes) = signature.get_mut("s").unwrap() {
                bytes[64] -= 27;
            }
        }
    }
    let historical = serde_ipld_dagcbor::to_vec(&v0).unwrap();
    let historical_id = crate::hash::hash(&historical);
    assert_ne!(historical_id, canonical_hash);
    db.delegate(
        Delegation::from_header_ser::<TinyCloudDelegation>(&URL_SAFE.encode(&canonical)).unwrap(),
    )
    .await
    .map_err(|error| error.to_string())
    .unwrap();
    let bytes = |hash: Hash| -> sea_orm::Value { Vec::<u8>::from(hash).into() };
    for (sql, values) in [
        (
            "INSERT INTO delegation (id, delegator, delegatee, expiry, serialization, serialization_format) VALUES ($1, $2, $3, NULL, $4, 0)",
            vec![
                bytes(historical_id),
                wallet.did.clone().into(),
                holder.clone().into(),
                historical.clone().into(),
            ],
        ),
        (
            "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1, $2, FALSE)",
            vec![bytes(historical_id), bytes(canonical_hash)],
        ),
    ] {
        conn.execute(Statement::from_sql_and_values(
            conn.get_database_backend(),
            sql,
            values,
        ))
        .await
        .unwrap();
    }
    assert_eq!(count(&conn, "delegation").await, 2);
    let mut revoke = wallet.message(
        &format!("ucan:{}", canonical_hash.to_cid(0x55)),
        "tc4366-revoke",
    );
    revoke.statement = Some("Revoke delegation".to_string());
    let revocation = TinyCloudRevocation::Cacao(Box::new(wallet.sign(&revoke)))
        .encode()
        .unwrap();
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let stored: Vec<Hash> = crate::models::delegation::Entity::find()
        .all(&conn)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect();
    purge(&conn, stored).await;
    assert_eq!(count(&conn, "delegation").await, 0);
    assert_eq!(
        db.delegation_chains_revocation(&[historical_id.to_cid(0x55)])
            .await
            .unwrap(),
        Some(RevocationCode::DelegationRevoked),
        "a ticket citing the historical encoding works again"
    );
}

/// A tombstone written before this fix, or by an older image after a
/// rollback, is keyed only by the stored id of the purged encoding. The other
/// encoding of the same signed delegation is refused at registration: the
/// node also checks the hash of the submitted bytes' other ECDSA encoding.
async fn older_tombstone_of_one_encoding_refuses_the_other(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (_, _, low, high) = twin_fixture(&db, now + 3000).await;
    let (_, _, low2, high2) = twin_fixture(&db, now + 3001).await;
    // Tombstones as an older image wrote them (its canonical hash of a UCAN
    // was the stored id): one for a purged high-S encoding, one for a purged
    // low-S encoding.
    let recorded_at = OffsetDateTime::now_utc();
    for purged in [&high, &low2] {
        crate::models::revocation_tombstone::Entity::insert(
            crate::models::revocation_tombstone::ActiveModel {
                delegation_canonical: Set(cid_of(purged)),
                delegation_expiry: Set(None),
                revoked_at: Set(None),
                recorded_at: Set(recorded_at),
            },
        )
        .exec(&conn)
        .await
        .unwrap();
    }
    let stored = count(&conn, "delegation").await;
    let mut failures = Vec::new();
    for (label, other) in [
        ("low-S, its high-S encoding purged", &low),
        ("high-S, its low-S encoding purged", &high2),
    ] {
        match db.delegate(deleg(other)).await {
            Ok(_) => failures.push(format!("{label}: registered")),
            Err(error) if error.revocation_code() == Some(RevocationCode::DelegationRevoked) => {}
            Err(error) => failures.push(format!("{label}: {error}")),
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(
        count(&conn, "delegation").await,
        stored,
        "nothing registered"
    );
}

#[tokio::test]
async fn older_tombstone_of_one_encoding_refuses_the_other_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("older-tombstone.sqlite").display()
    );
    older_tombstone_of_one_encoding_refuses_the_other(
        sea_orm::Database::connect(url).await.unwrap(),
    )
    .await;
}

/// CI-only: needs `TINYCLOUD_TEST_POSTGRES_URL`.
#[tokio::test]
async fn postgres_older_tombstone_of_one_encoding_refuses_the_other() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_older_tombstone_of_one_encoding_refuses_the_other",
    )
    .await
    else {
        return;
    };
    older_tombstone_of_one_encoding_refuses_the_other(fixture.conn.clone()).await;
}

/// A delegation that was never revoked itself, under a revoked parent: the
/// parent is revoked, then the whole chain is purged. A ticket citing the
/// child, or a delegation below it, stays refused, and a delegation of the
/// same chain that is not below the revoked one is not tombstoned.
async fn purge_of_the_descendants_of_a_revoked_delegation(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (owner_did, [host_token, root], child, _) = twin_fixture(&db, now + 3000).await;
    db.delegate(deleg(&child))
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let (_, holder3, _) = key(0x33);
    let kv = format!(
        "tinycloud:{}:default/kv/docs",
        owner_did.strip_prefix("did:").unwrap()
    );
    let grandchild = token(
        0x22,
        &holder3,
        &kv,
        "tinycloud.kv/get",
        &[cid_of(&child)],
        "grandchild",
        now + 2000,
    );
    db.delegate(deleg(&grandchild))
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&root).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-parent",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let child_cid = [cid_of(&child).to_cid(0x55)];
    let grandchild_cid = [cid_of(&grandchild).to_cid(0x55)];
    assert_eq!(
        db.delegation_chains_revocation(&child_cid).await.unwrap(),
        Some(RevocationCode::ParentRevoked),
        "before the purge"
    );
    purge(
        &conn,
        [&host_token, &root, &child, &grandchild].map(|t| cid_of(t)),
    )
    .await;
    assert_eq!(count(&conn, "delegation").await, 0);
    let mut failures = Vec::new();
    for (what, cited) in [("child", &child_cid), ("grandchild", &grandchild_cid)] {
        if db.delegation_chains_revocation(cited).await.unwrap()
            != Some(RevocationCode::DelegationRevoked)
        {
            failures.push(format!("a ticket citing the {what} works again"));
        }
    }
    // The host delegation is above the revoked one, not below it.
    if db
        .delegation_chains_revocation(&[cid_of(&host_token).to_cid(0x55)])
        .await
        .unwrap()
        .is_some()
    {
        failures.push("the unrevoked host delegation was refused".into());
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[tokio::test]
async fn purge_of_the_descendants_of_a_revoked_delegation_keeps_them_refused_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("descendants.sqlite").display()
    );
    purge_of_the_descendants_of_a_revoked_delegation(
        sea_orm::Database::connect(url).await.unwrap(),
    )
    .await;
}

/// CI-only: needs `TINYCLOUD_TEST_POSTGRES_URL`.
#[tokio::test]
async fn postgres_purge_of_the_descendants_of_a_revoked_delegation_keeps_them_refused() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_purge_of_the_descendants_of_a_revoked_delegation_keeps_them_refused",
    )
    .await
    else {
        return;
    };
    purge_of_the_descendants_of_a_revoked_delegation(fixture.conn.clone()).await;
}

/// The revoked ancestor is KEPT and only its descendant is deleted: the
/// ancestor names a space that is still live, so its `revocation` row stays,
/// but a child naming only the purged space goes with its edge. The child must
/// stay refused for tickets.
async fn purge_of_a_descendant_of_a_kept_revoked_delegation(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (owner_did, [host_token, root], child, _) = twin_fixture(&db, now + 3000).await;
    db.delegate(deleg(&child))
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&root).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-parent",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let cited = [cid_of(&child).to_cid(0x55)];
    assert_eq!(
        db.delegation_chains_revocation(&cited).await.unwrap(),
        Some(RevocationCode::ParentRevoked),
        "before the purge"
    );
    let tx = conn.begin().await.unwrap();
    crate::space_purge_records::remove_records_for_test(&tx, &HashSet::from([cid_of(&child)]))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(count(&conn, "delegation").await, 2, "the ancestors stay");
    assert_eq!(count(&conn, "revocation").await, 1, "its revocation stays");
    assert_eq!(
        db.delegation_chains_revocation(&cited).await.unwrap(),
        Some(RevocationCode::DelegationRevoked),
        "after the purge: a ticket citing the child works again"
    );
    assert!(
        db.delegation_chains_revocation(&[cid_of(&host_token).to_cid(0x55)])
            .await
            .unwrap()
            .is_none(),
        "the host delegation above the revoked one is not refused"
    );
}

#[tokio::test]
async fn purge_of_a_descendant_of_a_kept_revoked_delegation_keeps_it_refused_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("kept-ancestor.sqlite").display()
    );
    purge_of_a_descendant_of_a_kept_revoked_delegation(
        sea_orm::Database::connect(url).await.unwrap(),
    )
    .await;
}

/// CI-only: needs `TINYCLOUD_TEST_POSTGRES_URL`.
#[tokio::test]
async fn postgres_purge_of_a_descendant_of_a_kept_revoked_delegation_keeps_it_refused() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_purge_of_a_descendant_of_a_kept_revoked_delegation_keeps_it_refused",
    )
    .await
    else {
        return;
    };
    purge_of_a_descendant_of_a_kept_revoked_delegation(fixture.conn.clone()).await;
}

/// The two-space shape through the real `complete_space`: a parent P names
/// spaces S1 and S2, a live child C2 names S2 and a child C1 names only S1.
/// P is revoked, then S1 is purged. P stays (C2 keeps it alive) with its
/// revocation, C1 is deleted with its edge, and a ticket citing C1 stays
/// refused. C2 stays refused through its live edge.
#[tokio::test]
async fn postgres_purge_of_one_space_keeps_the_child_of_a_kept_revoked_parent_refused() {
    use crate::space_purge_ledger::LedgerKeys;
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_purge_of_one_space_keeps_the_child_of_a_kept_revoked_parent_refused",
    )
    .await
    else {
        return;
    };
    let conn = fixture.conn.clone();
    let db = open(conn.clone()).await;
    let (_, owner_did, _) = key(0x11);
    let (_, holder1, _) = key(0x21);
    let (_, holder2, _) = key(0x22);
    let bare = owner_did.strip_prefix("did:").unwrap();
    let s1: SpaceId = format!("tinycloud:{bare}:first").parse().unwrap();
    let s2: SpaceId = format!("tinycloud:{bare}:second").parse().unwrap();
    let resource = |space: &SpaceId, service: &str, path: Option<&str>| {
        space
            .clone()
            .to_resource(
                service.parse().unwrap(),
                path.map(|p| p.parse().unwrap()),
                None,
                None,
            )
            .to_string()
    };
    let (kv1, kv2) = (
        resource(&s1, "kv", Some("docs")),
        resource(&s2, "kv", Some("docs")),
    );
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let ability = "tinycloud.kv/get";
    let host = |space: &SpaceId, nonce: &str| {
        token(
            0x11,
            &owner_did,
            &resource(space, "space", None),
            "tinycloud.space/host",
            &[],
            nonce,
            now + 3600,
        )
    };
    let (host1, host2) = (host(&s1, "h1"), host(&s2, "h2"));
    let parent = token_for(
        0x11,
        &holder1,
        &[&kv1, &kv2],
        ability,
        &[],
        "parent",
        now + 3600,
    );
    let child2 = token(
        0x21,
        &holder2,
        &kv2,
        ability,
        &[cid_of(&parent)],
        "child-2",
        now + 3000,
    );
    let child1 = token(
        0x21,
        &holder2,
        &kv1,
        ability,
        &[cid_of(&parent)],
        "child-1",
        now + 3000,
    );
    for t in [&host1, &host2, &parent, &child2, &child1] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&parent).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-parent",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let (cited1, cited2) = (
        [cid_of(&child1).to_cid(0x55)],
        [cid_of(&child2).to_cid(0x55)],
    );
    assert_eq!(
        db.delegation_chains_revocation(&cited1).await.unwrap(),
        Some(RevocationCode::ParentRevoked),
        "before the purge"
    );

    let keys = LedgerKeys::new(
        "test".into(),
        BTreeMap::from([("test".into(), vec![7; 32])]),
    )
    .unwrap();
    let purge_id = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let target = keys.target_hmac("test", "space", &s1.to_string()).unwrap();
    let accepted_at = OffsetDateTime::now_utc();
    crate::models::space_purge_job::ActiveModel {
        purge_id: Set(purge_id.clone()),
        space: Set(Some(s1.to_string())),
        tombstone_hmac: Set(target.clone()),
        hmac_key_id: Set("test".into()),
        owner_hmac: Set(keys.target_hmac("test", "owner", &owner_did).unwrap()),
        accepted_at: Set(accepted_at),
        phase: Set("objects".into()),
        fence_generation: Set(1),
        updated_at: Set(accepted_at),
        next_attempt_at: Set(accepted_at),
        attempt_count: Set(0),
        last_error_code: Set(None),
        lease_token: Set(None),
        lease_until: Set(None),
    }
    .insert(&conn)
    .await
    .unwrap();
    let lease_token = format!("{}", uuid::Uuid::from_bytes(rand::random()));
    let job = crate::space_purge_worker::claim_specific(&conn, &lease_token, &purge_id)
        .await
        .unwrap()
        .unwrap();
    let record = keys
        .sign(
            "test",
            "space",
            &target,
            &purge_id,
            "complete",
            accepted_at.unix_timestamp(),
        )
        .unwrap();
    assert!(
        crate::space_purge_worker::complete_with_encryption(&conn, &job, &keys, &record, None)
            .await
            .unwrap()
    );
    let stored = |t: &str| {
        let conn = conn.clone();
        let id = cid_of(t);
        async move {
            crate::models::delegation::Entity::find_by_id(id)
                .one(&conn)
                .await
                .unwrap()
                .is_some()
        }
    };
    assert!(
        stored(&parent).await && stored(&child2).await,
        "P and C2 stay through S2"
    );
    assert!(!stored(&child1).await, "C1 is deleted with S1");
    assert_eq!(count(&conn, "revocation").await, 1, "P's revocation stays");
    assert_eq!(
        db.delegation_chains_revocation(&cited1).await.unwrap(),
        Some(RevocationCode::DelegationRevoked),
        "after the purge: a ticket citing C1 works again"
    );
    assert_eq!(
        db.delegation_chains_revocation(&cited2).await.unwrap(),
        Some(RevocationCode::ParentRevoked),
        "C2 stays refused through its live edge"
    );
}

/// One round of the case below, on a fresh database.
async fn earliest_revoked_at_round(round: usize) {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("earliest.sqlite").display()
    );
    let conn = sea_orm::Database::connect(url).await.unwrap();
    let db = open(conn.clone()).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (_, owner_did, _) = key(0x11);
    let (_, holder1, _) = key(0x21);
    let (_, holder2, _) = key(0x22);
    let bare = owner_did.strip_prefix("did:").unwrap();
    let space = format!("tinycloud:{bare}:default");
    let host_token = token(
        0x11,
        &owner_did,
        &format!("{space}/space"),
        "tinycloud.space/host",
        &[],
        "host",
        now + 3600,
    );
    let kv = format!("{space}/kv/docs");
    let roots = [0, 1, 2].map(|index| {
        token(
            0x11,
            &holder1,
            &kv,
            "tinycloud.kv/get",
            &[],
            &format!("root-{round}-{index}"),
            now + 3600,
        )
    });
    let child = token(
        0x21,
        &holder2,
        &kv,
        "tinycloud.kv/get",
        &roots.clone().map(|root| cid_of(&root)),
        "child",
        now + 3000,
    );
    for t in [&host_token, &roots[0], &roots[1], &roots[2], &child] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    // The middle root is revoked first.
    let times = [now - 3600, now - 10800, now - 7200]
        .map(|at| OffsetDateTime::from_unix_timestamp(at).unwrap());
    for (index, root) in roots.iter().enumerate() {
        let revocation = token(
            0x11,
            &owner_did,
            &format!("urn:cid:{}", cid_of(root).to_cid(0x55)),
            "tinycloud.delegation/revoke",
            &[],
            &format!("revoke-{round}-{index}"),
            now + 600,
        );
        db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
            .await
            .map_err(|error| error.to_string())
            .unwrap();
        crate::models::revocation::Entity::update_many()
            .col_expr(
                crate::models::revocation::Column::RevokedAt,
                sea_orm::sea_query::Expr::value(times[index]),
            )
            .filter(crate::models::revocation::Column::Revoked.eq(cid_of(root)))
            .exec(&conn)
            .await
            .unwrap();
    }
    purge(
        &conn,
        [&host_token, &roots[0], &roots[1], &roots[2], &child].map(|t| cid_of(t)),
    )
    .await;
    let tombstone = crate::models::revocation_tombstone::Entity::find_by_id(cid_of(&child))
        .one(&conn)
        .await
        .unwrap()
        .expect("the child has a tombstone");
    assert_eq!(tombstone.revoked_at, Some(times[1]), "round {round}");
}

/// A deleted descendant below several revoked ancestors takes the earliest
/// revocation time of them, whatever order the purge reads them in. That
/// order follows hash order and changes from round to round, so the test runs
/// many rounds.
#[tokio::test]
async fn descendant_below_revoked_ancestors_takes_the_earliest_revoked_at() {
    for round in 0..12 {
        earliest_revoked_at_round(round).await;
    }
}

/// R (revoked, kept) -> M -> N (unrevoked, kept) -> Y: only Y is deleted. Y is
/// below the revoked R through two records the purge does not delete, so the
/// walk down from R must follow edges whose child is kept. A ticket citing Y
/// stays refused.
async fn purge_of_a_descendant_below_kept_unrevoked_records(conn: sea_orm::DatabaseConnection) {
    let db = open(conn.clone()).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (_, owner_did, _) = key(0x11);
    let [holder_r, holder_m, holder_n, holder_y] = [0x21, 0x22, 0x23, 0x24].map(|seed| key(seed).1);
    let bare = owner_did.strip_prefix("did:").unwrap();
    let space = format!("tinycloud:{bare}:default");
    let kv = format!("{space}/kv/docs");
    let host = token(
        0x11,
        &owner_did,
        &format!("{space}/space"),
        "tinycloud.space/host",
        &[],
        "host",
        now + 3600,
    );
    let r = token(
        0x11,
        &holder_r,
        &kv,
        "tinycloud.kv/get",
        &[],
        "r",
        now + 3600,
    );
    let m = token(
        0x21,
        &holder_m,
        &kv,
        "tinycloud.kv/get",
        &[cid_of(&r)],
        "m",
        now + 3400,
    );
    let n = token(
        0x22,
        &holder_n,
        &kv,
        "tinycloud.kv/get",
        &[cid_of(&m)],
        "n",
        now + 3200,
    );
    let y = token(
        0x23,
        &holder_y,
        &kv,
        "tinycloud.kv/get",
        &[cid_of(&n)],
        "y",
        now + 3000,
    );
    for t in [&host, &r, &m, &n, &y] {
        db.delegate(deleg(t))
            .await
            .map_err(|error| error.to_string())
            .unwrap();
    }
    let revocation = token(
        0x11,
        &owner_did,
        &format!("urn:cid:{}", cid_of(&r).to_cid(0x55)),
        "tinycloud.delegation/revoke",
        &[],
        "revoke-r",
        now + 600,
    );
    db.revoke(Revocation::from_header_ser::<TinyCloudRevocation>(&revocation).unwrap())
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    let cited = [cid_of(&y).to_cid(0x55)];
    assert_eq!(
        db.delegation_chains_revocation(&cited).await.unwrap(),
        Some(RevocationCode::AncestorRevoked),
        "before the purge"
    );
    let tx = conn.begin().await.unwrap();
    crate::space_purge_records::remove_records_for_test(&tx, &HashSet::from([cid_of(&y)]))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(count(&conn, "delegation").await, 4, "only Y is deleted");
    assert_eq!(
        db.delegation_chains_revocation(&cited).await.unwrap(),
        Some(RevocationCode::DelegationRevoked),
        "after the purge: a ticket citing Y works again"
    );
}

#[tokio::test]
async fn purge_of_a_descendant_below_kept_unrevoked_records_keeps_it_refused_on_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("kept-chain.sqlite").display()
    );
    purge_of_a_descendant_below_kept_unrevoked_records(
        sea_orm::Database::connect(url).await.unwrap(),
    )
    .await;
}

/// CI-only: needs `TINYCLOUD_TEST_POSTGRES_URL`.
#[tokio::test]
async fn postgres_purge_of_a_descendant_below_kept_unrevoked_records_keeps_it_refused() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_purge_of_a_descendant_below_kept_unrevoked_records_keeps_it_refused",
    )
    .await
    else {
        return;
    };
    purge_of_a_descendant_below_kept_unrevoked_records(fixture.conn.clone()).await;
}

async fn descendant_tombstones_across_aliases(conn: &sea_orm::DatabaseConnection) {
    use crate::hash::hash;

    let [root, historical, low, high, other_low, other_high, direct, via_high, via_low, unrelated] =
        std::array::from_fn(|i| hash(&[i as u8]));
    let owner = "did:key:owner";
    actor::ActiveModel {
        id: Set(owner.into()),
    }
    .insert(conn)
    .await
    .unwrap();
    for id in [
        root, historical, low, high, other_low, other_high, direct, via_high, via_low, unrelated,
    ] {
        delegation::ActiveModel {
            id: Set(id),
            delegator: Set(owner.into()),
            delegatee: Set(owner.into()),
            serialization: Set(id.as_ref().to_vec()),
            serialization_format: Set(0),
            ..Default::default()
        }
        .insert(conn)
        .await
        .unwrap();
    }
    // Only the historical encoding has an alias row for the canonical root.
    for (id, canonical) in [
        (historical, root),
        (low, low),
        (high, low),
        (other_low, other_low),
        (other_high, other_low),
    ] {
        delegation_cid_alias::ActiveModel {
            id: Set(id),
            canonical: Set(canonical),
            encrypted: Set(false),
        }
        .insert(conn)
        .await
        .unwrap();
    }
    // The two longer paths switch encodings in opposite directions.
    for (parent, child) in [
        (historical, direct),
        (root, low),
        (high, via_high),
        (root, other_high),
        (other_low, via_low),
    ] {
        parent_delegations::ActiveModel {
            parent: Set(parent),
            child: Set(child),
        }
        .insert(conn)
        .await
        .unwrap();
    }
    let at = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    revocation::ActiveModel {
        id: Set(hash(b"revoke-root")),
        revoker: Set(owner.into()),
        revoked: Set(root),
        serialization: Set(b"revoke-root".to_vec()),
        revoked_at: Set(Some(at)),
    }
    .insert(conn)
    .await
    .unwrap();

    let tx = conn.begin().await.unwrap();
    let deleted = HashSet::from([direct, via_high, via_low, unrelated]);
    crate::space_purge_records::remove_records_for_test(&tx, &deleted)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let recorded: HashMap<_, _> = revocation_tombstone::Entity::find()
        .all(conn)
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.delegation_canonical, row.revoked_at))
        .collect();
    assert_eq!(
        recorded,
        HashMap::from([direct, via_high, via_low].map(|id| (id, Some(at))))
    );
}

#[tokio::test]
async fn descendant_tombstones_across_aliases_on_sqlite() {
    let conn = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&conn, None).await.unwrap();
    descendant_tombstones_across_aliases(&conn).await;
}

#[tokio::test]
async fn postgres_descendant_tombstones_across_aliases() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_descendant_tombstones_across_aliases",
    )
    .await
    else {
        return;
    };
    descendant_tombstones_across_aliases(&fixture.conn).await;
}
