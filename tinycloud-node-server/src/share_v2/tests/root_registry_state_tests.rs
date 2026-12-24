//! The share ancestry check reads the state of a policy root from the root
//! registry (`policy_v3_root`), under every stored encoding of the root, next
//! to the `revocation` table. A share's owner delegation is an ordinary
//! delegation to the share key.

use super::*;
use serde_json::json;
use std::collections::BTreeMap;
use tinycloud_auth::{
    authorization::HeaderEncode,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};
use tinycloud_core::{
    models::{delegation_cid_alias, policy_v3_root, revocation::MAX_CHAIN_TRAVERSAL_NODES},
    sea_orm::DatabaseConnection,
};

const ACTOR: &str = "did:key:actor";
const TIME: Option<&str> = Some("2026-01-01T00:00:00Z");
const BYTES: Option<&[u8]> = Some(&[2]);

async fn actor_row(db: &DatabaseConnection, id: &str) {
    actor::ActiveModel {
        id: Set(id.to_owned()),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn delegation_row(db: &DatabaseConnection, id: Hash) {
    delegation::ActiveModel {
        id: Set(id),
        delegator: Set(ACTOR.to_owned()),
        delegatee: Set(ACTOR.to_owned()),
        expiry: Set(None),
        issued_at: Set(None),
        not_before: Set(None),
        facts: Set(None),
        serialization: Set(id.as_ref().to_vec()),
        serialization_format: Set(0),
        first_seen_at: Default::default(),
    }
    .insert(db)
    .await
    .unwrap();
}

/// Store delegations named by `names`, each a child of the next.
async fn chain<const N: usize>(db: &DatabaseConnection, names: [&str; N]) -> [Hash; N] {
    let ids = names.map(|name| hash(name.as_bytes()));
    for id in ids {
        delegation_row(db, id).await;
    }
    for link in ids.windows(2) {
        edge(db, link[0], link[1]).await;
    }
    ids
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

/// Store `twin` as another encoding of `root`, and register both as live.
async fn register(db: &DatabaseConnection, root: Hash, twin: Hash) {
    delegation_row(db, twin).await;
    for encoding in [root, twin] {
        delegation_cid_alias::ActiveModel {
            id: Set(encoding),
            canonical: Set(root),
            encrypted: Set(false),
        }
        .insert(db)
        .await
        .unwrap();
        policy_v3_root::ActiveModel {
            root_cid: Set(encoding.to_cid(0x55).to_string()),
            policy_cid: Set("policy".to_owned()),
            role: Set("enforcement-authority".to_owned()),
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
        revoked_at: Set(revoked_at.map(str::to_owned)),
        revocation_bytes: Set(revocation_bytes.map(<[u8]>::to_vec)),
        ..Default::default()
    }
    .update(db)
    .await
    .unwrap();
}

async fn ancestry_follows_the_registry(db: DatabaseConnection) {
    actor_row(&db, ACTOR).await;
    let members = chain(&db, ["leaf", "child", "session", "root"]).await;
    let others = chain(&db, ["other-leaf", "other-session", "other-root"]).await;
    let (root, twin) = (members[3], hash(b"root-twin"));
    register(&db, root, twin).await;
    register(&db, others[2], hash(b"other-root-twin")).await;

    for (encoding, at, bytes) in [
        (root, TIME, BYTES),
        (root, TIME, None),
        (root, None, BYTES),
        (twin, TIME, BYTES),
    ] {
        for id in members {
            assert_eq!(revocation_in_ancestry(&db, id).await, Ok(false));
        }
        set_state(&db, encoding, at, bytes).await;
        for id in members {
            assert_eq!(revocation_in_ancestry(&db, id).await, Ok(true));
        }
        for id in others {
            assert_eq!(revocation_in_ancestry(&db, id).await, Ok(false));
        }
        set_state(&db, encoding, None, None).await;
    }
    assert_eq!(revocation::Entity::find().count(&db).await.unwrap(), 0);

    // Without the registry there is no answer.
    db.execute_unprepared("DROP TABLE policy_v3_root")
        .await
        .unwrap();
    assert_eq!(revocation_in_ancestry(&db, members[0]).await, Err(()));
}

/// A share and its stored owner delegation, signed with one fact or none.
struct Share {
    runtime: ShareV2Runtime,
    policy: PolicyDocument,
    input: OwnerDelegationInput,
    delegation: Hash,
}

impl Share {
    async fn verify(&self) -> Result<(), ()> {
        verify_owner_delegation(&self.runtime, &self.policy, &self.input).await
    }
}

async fn share(db: &DatabaseConnection, fact: impl FnOnce(&str) -> Option<Value>) -> Share {
    let key = JWK::generate_ed25519().unwrap();
    let owner = tinycloud_auth::resolver::DID_METHODS
        .generate(&key, "key")
        .unwrap()
        .to_string();
    let (_, share_did) = tamper_keypair_and_did();
    let space = format!("tinycloud:{}:default", owner.strip_prefix("did:").unwrap());
    let expiry = OffsetDateTime::now_utc() + Duration::hours(1);
    let mut attenuation = Capabilities::<Value>::new();
    attenuation.with_action(
        format!("{space}/kv/shares/registry/document.md")
            .parse()
            .unwrap(),
        "tinycloud.kv/get".parse().unwrap(),
        [BTreeMap::new()],
    );
    let encoded = Payload {
        issuer: owner.parse().unwrap(),
        audience: share_did.parse().unwrap(),
        expiration: NumericDate::try_from_seconds(expiry.unix_timestamp() as f64).unwrap(),
        not_before: None,
        nonce: None,
        facts: fact(&owner).map(|fact| vec![fact]),
        proof: vec![],
        attenuation,
    }
    .sign(Algorithm::EdDSA, &key)
    .unwrap()
    .encode()
    .unwrap();
    let (signed, bytes) = TinyCloudDelegation::decode(&encoded).unwrap();
    let info = DelegationInfo::try_from(signed).unwrap();
    let id = hash(&bytes);
    actor_row(db, &info.delegator).await;
    actor_row(db, &info.delegate).await;
    delegation::ActiveModel {
        id: Set(id),
        delegator: Set(info.delegator),
        delegatee: Set(info.delegate),
        expiry: Set(info.expiry),
        issued_at: Set(None),
        not_before: Set(None),
        facts: Set(None),
        serialization: Set(bytes.clone()),
        serialization_format: Set(0),
        first_seen_at: Default::default(),
    }
    .insert(db)
    .await
    .unwrap();
    for capability in info.capabilities {
        abilities::ActiveModel {
            resource: Set(capability.resource),
            ability: Set(capability.ability),
            delegation: Set(id),
            caveats: Set(capability.caveats),
        }
        .insert(db)
        .await
        .unwrap();
    }
    let secret = StaticSecret::new(vec![0x42; 32]).unwrap();
    let runtime = ShareV2Runtime {
        conn: db.clone().into(),
        ..compose_test_runtime(&secret, Some(TeeContext::derive_local(&secret)), true).await
    };
    let (mut envelope, _, _) = sample_policy();
    envelope.policy.owner_did = owner;
    envelope.policy.share_key_did = share_did;
    envelope.policy.target.space_id = space;
    envelope.policy.resource.path = "shares/registry/document.md".into();
    envelope.policy.actions = vec!["tinycloud.kv/get".into()];
    envelope.policy.expires_at = timestamp(expiry - Duration::minutes(1));
    let input = OwnerDelegationInput {
        cid: raw_blake3_cid(&bytes),
        dag_cbor: encode_config(&bytes, URL_SAFE_NO_PAD),
    };
    Share {
        runtime,
        policy: envelope.policy,
        input,
        delegation: id,
    }
}

/// An owner delegation that the registry holds under its CID.
async fn owner_delegation_follows_the_registry(db: DatabaseConnection) {
    let share = share(&db, |_| None).await;
    let twin = hash(b"owner-delegation-twin");
    actor_row(&db, ACTOR).await;
    register(&db, share.delegation, twin).await;
    for encoding in [share.delegation, twin] {
        assert_eq!(share.verify().await, Ok(()));
        set_state(&db, encoding, TIME, BYTES).await;
        assert_eq!(share.verify().await, Err(()));
        set_state(&db, encoding, None, None).await;
    }
    assert_eq!(share.verify().await, Ok(()));
}

/// A live policy root is not an owner delegation; one whose fact is no policy
/// root profile is.
async fn owner_delegation_is_an_ordinary_delegation(db: DatabaseConnection) {
    let ordinary = share(&db, |_| Some(json!({ "note": "shared" }))).await;
    assert_eq!(ordinary.verify().await, Ok(()));

    let root = share(&db, |owner| {
        Some(json!({
            "role": "policy-authority", "mode": "policy-source", "ownerDid": owner,
            "policyId": "policy", "policyDigestHex": "digest", "policyCid": "policy-cid",
            "contentSourceDigestHex": "source", "capabilityCeilingHashHex": "ceiling",
            "nativeProjectionHashHex": "projection", "nodeAudience": "did:web:node.example",
        }))
    })
    .await;
    actor_row(&db, ACTOR).await;
    register(&db, root.delegation, hash(b"policy-root-twin")).await;
    assert_eq!(root.verify().await, Err(()));
}

/// A chain of the traversal budget has an answer; a longer one has none.
#[tokio::test]
async fn ancestry_is_read_up_to_the_traversal_budget() {
    let db = migrated_memory_db().await;
    actor_row(&db, ACTOR).await;
    let ids = (0..=MAX_CHAIN_TRAVERSAL_NODES)
        .map(|index| hash(format!("node-{index}").as_bytes()))
        .collect::<Vec<_>>();
    for id in &ids {
        delegation_row(&db, *id).await;
    }
    for link in ids.windows(2) {
        edge(&db, link[0], link[1]).await;
    }
    assert_eq!(MAX_CHAIN_TRAVERSAL_NODES, 64);
    assert_eq!(revocation_in_ancestry(&db, ids[1]).await, Ok(false));
    assert_eq!(revocation_in_ancestry(&db, ids[0]).await, Err(()));
}

#[tokio::test]
async fn ancestry_follows_the_registry_state() {
    ancestry_follows_the_registry(migrated_memory_db().await).await;
}

#[tokio::test]
async fn owner_delegation_follows_the_registry_state() {
    owner_delegation_follows_the_registry(migrated_memory_db().await).await;
}

#[tokio::test]
async fn owner_delegation_is_not_a_policy_root() {
    owner_delegation_is_an_ordinary_delegation(migrated_memory_db().await).await;
}

/// Run `body` on a migrated schema of its own.
async fn on_postgres<F: std::future::Future<Output = ()>>(
    test: &str,
    body: impl FnOnce(DatabaseConnection) -> F,
) {
    let Some(url) = crate::test_support::postgres_test_url(test) else {
        return;
    };
    let schema = format!(
        "tc_share_{}_{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    let admin = Database::connect(url.as_str()).await.unwrap();
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = ConnectOptions::new(url);
    options
        .max_connections(4)
        .set_schema_search_path(schema.clone());
    let db = Database::connect(options).await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    body(db.clone()).await;
    db.close().await.unwrap();
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

#[tokio::test]
async fn postgres_ancestry_follows_the_registry_state() {
    on_postgres(
        "postgres_ancestry_follows_the_registry_state",
        ancestry_follows_the_registry,
    )
    .await;
}

#[tokio::test]
async fn postgres_owner_delegation_follows_the_registry_state() {
    on_postgres(
        "postgres_owner_delegation_follows_the_registry_state",
        owner_delegation_follows_the_registry,
    )
    .await;
}

#[tokio::test]
async fn postgres_owner_delegation_is_not_a_policy_root() {
    on_postgres(
        "postgres_owner_delegation_is_not_a_policy_root",
        owner_delegation_is_an_ordinary_delegation,
    )
    .await;
}
