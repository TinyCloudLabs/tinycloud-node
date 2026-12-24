//! A registered Policy/v3 root ends a chain while the root registry
//! (`policy_v3_root`) holds it live, also when its delegator owns the
//! resource. Every other delegation of the owner ends one by its delegator.

use super::*;
use crate::events::Delegation;
use crate::migrations::Migrator;
use crate::models::{delegation_cid_alias, policy_v3_root};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, Database, DatabaseConnection, ModelTrait};
use sea_orm_migration::MigratorTrait;
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tinycloud_auth::{
    authorization::TinyCloudDelegation,
    ipld_core::cid::Cid,
    resolver::DID_METHODS,
    ssi::{
        claims::jwt::NumericDate,
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
    ucan_capabilities_object::Capabilities,
};

struct Identity {
    key: JWK,
    did: String,
}

impl Identity {
    fn new() -> Self {
        let key = JWK::generate_ed25519().unwrap();
        let did = DID_METHODS.generate(&key, "key").unwrap().to_string();
        Self { key, did }
    }

    fn sign(
        &self,
        audience: &str,
        resource: &str,
        ability: &str,
        proof: Vec<Cid>,
        facts: Option<serde_json::Value>,
    ) -> String {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut attenuation = Capabilities::<serde_json::Value>::new();
        attenuation.with_action(
            resource.parse().unwrap(),
            ability.parse().unwrap(),
            [BTreeMap::new()],
        );
        Payload {
            issuer: self.did.parse().unwrap(),
            audience: audience.parse().unwrap(),
            expiration: NumericDate::try_from_seconds((now + 300) as f64).unwrap(),
            not_before: Some(NumericDate::try_from_seconds((now - 1) as f64).unwrap()),
            nonce: None,
            facts: facts.map(|fact| vec![fact]),
            proof,
            attenuation,
        }
        .sign(Algorithm::EdDSA, &self.key)
        .unwrap()
        .encode()
        .unwrap()
    }
}

/// The facts of a policy root signed by `owner`.
fn policy_root(owner: &str) -> serde_json::Value {
    serde_json::json!({
        "role": "policy-authority", "mode": "policy-source", "ownerDid": owner,
        "policyId": "policy", "policyDigestHex": "digest", "policyCid": "policy-cid",
        "contentSourceDigestHex": "source", "capabilityCeilingHashHex": "ceiling",
        "nativeProjectionHashHex": "projection", "nodeAudience": "did:web:node.example",
    })
}

struct Fixture {
    db: DatabaseConnection,
    /// Statements that read the root registry.
    registry_reads: Arc<AtomicUsize>,
    owner: Identity,
    holder: Identity,
    resource: String,
}

impl Fixture {
    fn new(mut db: DatabaseConnection) -> Self {
        let registry_reads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&registry_reads);
        db.set_metric_callback(move |info| {
            let sql = &info.statement.sql;
            if sql.starts_with("SELECT") && sql.contains("\"policy_v3_root\"") {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        let owner = Identity::new();
        let resource = format!(
            "tinycloud:{}:files/kv/documents",
            owner.did.strip_prefix("did:").unwrap()
        );
        Self {
            db,
            registry_reads,
            owner,
            holder: Identity::new(),
            resource,
        }
    }

    async fn delegate(
        &self,
        issuer: &Identity,
        audience: &Identity,
        ability: &str,
        proof: Vec<Hash>,
        facts: Option<serde_json::Value>,
    ) -> Hash {
        let proof = proof.iter().map(|id| id.to_cid(0x55)).collect();
        let signed = issuer.sign(&audience.did, &self.resource, ability, proof, facts);
        let event = Delegation::from_header_ser::<TinyCloudDelegation>(&signed).unwrap();
        delegation::process(&self.db, &event, None).await.unwrap();
        event.content_hash()
    }

    /// Store a copy of `source` as `id`, issued by `delegator` to `delegatee`.
    async fn copy(&self, source: Hash, id: Hash, delegator: &str, delegatee: &str) {
        let row = delegation::Entity::find_by_id(source)
            .one(&self.db)
            .await
            .unwrap()
            .unwrap();
        let caps = row.find_related(abilities::Entity).all(&self.db).await;
        let mut copy = delegation::ActiveModel::from(row).reset_all();
        copy.id = Set(id);
        copy.delegator = Set(delegator.to_owned());
        copy.delegatee = Set(delegatee.to_owned());
        copy.insert(&self.db).await.unwrap();
        for cap in caps.unwrap() {
            let mut cap = abilities::ActiveModel::from(cap).reset_all();
            cap.delegation = Set(id);
            cap.insert(&self.db).await.unwrap();
        }
    }

    /// The answer for `tinycloud.kv/get` by the holder of `cited`, and the
    /// number of registry reads it took.
    async fn invoke(&self, holder: &Identity, cited: Hash) -> (Result<(), Error>, usize) {
        let signed = holder.sign(
            "did:web:node.example",
            &self.resource,
            "tinycloud.kv/get",
            vec![cited.to_cid(0x55)],
            None,
        );
        let info =
            util::InvocationInfo::try_from(TinyCloudInvocation::decode(&signed).unwrap()).unwrap();
        let before = self.registry_reads.load(Ordering::SeqCst);
        let result = verify_and_authorize(&self.db, &info, OffsetDateTime::now_utc()).await;
        (result, self.registry_reads.load(Ordering::SeqCst) - before)
    }

    async fn assert_accepted(&self, holder: &Identity, cited: Hash, registry_reads: usize) {
        let (result, reads) = self.invoke(holder, cited).await;
        result.unwrap();
        assert_eq!(reads, registry_reads);
    }

    async fn assert_not_covered(&self, holder: &Identity, cited: Hash) {
        let (result, _) = self.invoke(holder, cited).await;
        assert!(
            matches!(
                result,
                Err(Error::InvalidInvocation(
                    InvocationError::UnauthorizedAction(..)
                ))
            ),
            "{result:?}"
        );
    }

    async fn register(&self, root: Hash, revoked_at: Option<&str>) {
        policy_v3_root::ActiveModel {
            root_cid: Set(root.to_cid(0x55).to_string()),
            policy_cid: Set("policy-cid".into()),
            role: Set("policy-authority".into()),
            authorization_bytes: Set(vec![1]),
            status_checkpoint_bytes: Set(None),
            previous_checkpoint_digest_hex: Set(None),
            status_sequence: Set(1),
            admission_epoch: Set(0),
            status_checked_at: Set(None),
            status_fresh_until: Set(None),
            revoked_at: Set(revoked_at.map(str::to_owned)),
            revocation_bytes: Set(None),
        }
        .insert(&self.db)
        .await
        .unwrap();
    }

    async fn unregister(&self, root: Hash) {
        let deleted = policy_v3_root::Entity::delete_by_id(root.to_cid(0x55).to_string())
            .exec(&self.db)
            .await
            .unwrap();
        assert_eq!(deleted.rows_affected, 1);
    }
}

/// A policy root signed by the resource owner, cited itself and as the root of
/// a chain, by the state of its registry row.
async fn owner_root_follows_the_registry(db: DatabaseConnection) {
    let test = Fixture::new(db);
    let (owner, holder) = (&test.owner, &test.holder);
    let get = "tinycloud.kv/get";
    let root = test
        .delegate(owner, holder, get, vec![], Some(policy_root(&owner.did)))
        .await;
    let child = Identity::new();
    let session = test.delegate(owner, &child, get, vec![], None).await;
    // The session's own delegator is not the owner, so its authority is the
    // root's.
    let below = crate::hash::hash(b"below-the-root");
    test.copy(session, below, &holder.did, &child.did).await;
    parent_delegations::ActiveModel {
        parent: Set(root),
        child: Set(below),
    }
    .insert(&test.db)
    .await
    .unwrap();

    for _ in 0..2 {
        test.assert_not_covered(holder, root).await;
        test.assert_not_covered(&child, below).await;

        test.register(root, None).await;
        test.assert_accepted(holder, root, 1).await;
        test.assert_accepted(&child, below, 1).await;
        test.unregister(root).await;

        test.register(root, Some("2026-01-01T00:00:00Z")).await;
        for (identity, cited) in [(holder, root), (&child, below)] {
            let (result, _) = test.invoke(identity, cited).await;
            assert!(
                matches!(
                    &result,
                    Err(Error::InvalidInvocation(
                        InvocationError::DelegationRevoked(_)
                            | InvocationError::DelegationAncestorRevoked { .. }
                    ))
                ),
                "{result:?}"
            );
        }
        test.unregister(root).await;
    }
    // The owner's ordinary grant reads nothing from the registry.
    test.assert_accepted(&child, session, 0).await;

    // Another stored encoding of a registered root has no registry row of its
    // own: the root is cited by the CID it is registered under.
    let twin = crate::hash::hash(b"root-twin");
    test.copy(root, twin, &owner.did, &holder.did).await;
    for encoding in [root, twin] {
        delegation_cid_alias::Entity::insert(delegation_cid_alias::ActiveModel {
            id: Set(encoding),
            canonical: Set(root),
            encrypted: Set(false),
        })
        .on_conflict(
            sea_orm::sea_query::OnConflict::column(delegation_cid_alias::Column::Id)
                .update_column(delegation_cid_alias::Column::Canonical)
                .to_owned(),
        )
        .exec_without_returning(&test.db)
        .await
        .unwrap();
    }
    test.register(root, None).await;
    test.assert_accepted(holder, root, 1).await;
    test.assert_not_covered(holder, twin).await;
}

/// Delegations of the owner that are not policy roots: the registry never
/// holds them, and they stay the owner's authority.
async fn other_owner_delegations_need_no_registry(db: DatabaseConnection) {
    let test = Fixture::new(db);
    let (owner, holder) = (&test.owner, &test.holder);
    let get = "tinycloud.kv/get";

    // The fact names a policy role and is not a policy root profile.
    let mut extra = policy_root(&owner.did);
    extra["note"] = serde_json::json!("extra");
    let mut no_digest = policy_root(&owner.did);
    no_digest["policyDigestHex"] = serde_json::json!("");
    for fact in [
        serde_json::json!({ "role": "policy-authority" }),
        serde_json::json!({ "role": "policy-enforcement", "team": "documents" }),
        extra,
        no_digest,
    ] {
        let id = test.delegate(owner, holder, get, vec![], Some(fact)).await;
        let row = delegation::Entity::find_by_id(id)
            .one(&test.db)
            .await
            .unwrap()
            .unwrap();
        assert!(delegation::has_policy_root_fact(&row));
        assert!(!delegation::has_policy_root_profile(&row));
        test.invoke(holder, id).await.0.unwrap();
    }

    // The profile on a delegation that cites a parent, which covers another
    // ability.
    let parent = test
        .delegate(owner, owner, "tinycloud.kv/put", vec![], None)
        .await;
    let id = test
        .delegate(
            owner,
            holder,
            get,
            vec![parent],
            Some(policy_root(&owner.did)),
        )
        .await;
    test.invoke(holder, id).await.0.unwrap();
}

async fn sqlite() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    db
}

#[tokio::test]
async fn an_owner_signed_policy_root_follows_the_registry() {
    owner_root_follows_the_registry(sqlite().await).await;
}

#[tokio::test]
async fn postgres_an_owner_signed_policy_root_follows_the_registry() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_an_owner_signed_policy_root_follows_the_registry",
    )
    .await
    else {
        return;
    };
    owner_root_follows_the_registry(fixture.conn.clone()).await;
}

#[tokio::test]
async fn other_owner_delegations_are_authority_without_a_registry_row() {
    other_owner_delegations_need_no_registry(sqlite().await).await;
}

#[tokio::test]
async fn postgres_other_owner_delegations_are_authority_without_a_registry_row() {
    let Some(fixture) = crate::test_support::PostgresTestSchema::new(
        "postgres_other_owner_delegations_are_authority_without_a_registry_row",
    )
    .await
    else {
        return;
    };
    other_owner_delegations_need_no_registry(fixture.conn.clone()).await;
}
