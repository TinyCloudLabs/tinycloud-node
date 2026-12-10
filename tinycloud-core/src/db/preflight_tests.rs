//! TC-4642: a write reads the ancestor closure of its proofs once for its
//! pre-checks. Only the pre-checks reuse it; the commit transaction loads its
//! own graph under the chain guards and stays authoritative.
use super::*;
use crate::storage::memory::{MemoryStaging, MemoryStore};
use std::sync::{Arc, Mutex};
use tinycloud_auth::{
    authorization::{TinyCloudDelegation, TinyCloudInvocation},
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

fn did_and_vm(key: &JWK) -> (String, String) {
    let did = DID_METHODS.generate(key, "key").unwrap().to_string();
    let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
    (did, vm)
}

fn token(issuer: &JWK, audience: &str, resource: &str, ability: &str, proof: Vec<Cid>) -> String {
    let mut caps = Capabilities::<serde_json::Value>::new();
    caps.with_action(
        resource.parse().unwrap(),
        ability.parse().unwrap(),
        [std::collections::BTreeMap::new()],
    );
    let now = OffsetDateTime::now_utc().unix_timestamp();
    Payload::<serde_json::Value> {
        issuer: did_and_vm(issuer).1.parse().unwrap(),
        audience: audience.parse().unwrap(),
        not_before: Some(NumericDate::try_from_seconds((now - 60) as f64).unwrap()),
        expiration: NumericDate::try_from_seconds((now + 600) as f64).unwrap(),
        nonce: Some(format!("tc4642-{}", rand::random::<u64>())),
        facts: None,
        proof,
        attenuation: caps,
    }
    .sign(Algorithm::EdDSA, issuer)
    .unwrap()
    .encode()
    .unwrap()
}

fn kv_resource(space: &SpaceId, path: &str) -> String {
    space
        .clone()
        .to_resource(
            "kv".parse().unwrap(),
            Some(path.parse().unwrap()),
            None,
            None,
        )
        .to_string()
}

struct Fixture {
    db: Db,
    space: SpaceId,
    holder: JWK,
    delegation: Hash,
    /// Every statement the database ran, in order.
    statements: Arc<Mutex<Vec<String>>>,
    _directory: tempfile::TempDir,
}

/// A hosted space whose owner delegated `kv/put` on `docs` to a holder.
async fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("preflight.sqlite").display()
    );
    let mut conn = sea_orm::Database::connect(url).await.unwrap();
    let statements = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&statements);
    conn.set_metric_callback(move |info| {
        captured.lock().unwrap().push(info.statement.sql.clone());
    });
    let db = SpaceDatabase::new(
        conn,
        MemoryStore::default(),
        StaticSecret::new(vec![0x42; 32]).unwrap(),
    )
    .await
    .map_err(|error| error.to_string())
    .unwrap();
    let owner = JWK::generate_ed25519().unwrap();
    let holder = JWK::generate_ed25519().unwrap();
    let space: SpaceId = format!(
        "tinycloud:{}:preflight",
        did_and_vm(&owner).0.strip_prefix("did:").unwrap()
    )
    .parse()
    .unwrap();
    space::ActiveModel {
        id: Set(SpaceIdWrap(space.clone())),
    }
    .insert(&db.conn)
    .await
    .unwrap();
    let grant = token(
        &owner,
        &did_and_vm(&holder).0,
        &kv_resource(&space, "docs"),
        "tinycloud.kv/put",
        vec![],
    );
    let delegation = Delegation::from_header_ser::<TinyCloudDelegation>(&grant).unwrap();
    let delegation_cid = delegation.content_hash().to_cid(0x55);
    db.delegate(delegation)
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    Fixture {
        db,
        space,
        holder,
        delegation: Hash::from(delegation_cid),
        statements,
        _directory: directory,
    }
}

impl Fixture {
    fn put_invocation(&self, key: &str) -> Invocation {
        let proof = self.delegation.to_cid(0x55);
        let signed = token(
            &self.holder,
            &did_and_vm(&self.holder).0,
            &kv_resource(&self.space, key),
            "tinycloud.kv/put",
            vec![proof],
        );
        Invocation::from_header_ser::<TinyCloudInvocation>(&signed).unwrap()
    }

    async fn inputs(
        &self,
        key: &str,
    ) -> InvocationInputs<<MemoryStaging as ImmutableStaging>::Writable> {
        use futures::io::AsyncWriteExt;
        let mut stage = HashBuffer::new(Vec::new());
        stage.write_all(b"preflight").await.unwrap();
        HashMap::from([(
            (self.space.clone(), key.parse().unwrap()),
            (Metadata(Default::default()), stage),
        )])
    }

    async fn preflight(&self, invocation: &Invocation) -> Preflight {
        let roots = invocation
            .0
            .parents
            .iter()
            .copied()
            .map(Hash::from)
            .collect::<Vec<_>>();
        Preflight::default().with_graph(
            invocation_preflight_graph(
                &self.db.conn,
                &roots,
                None,
                OffsetDateTime::now_utc(),
                None,
                &[],
            )
            .await
            .map_err(|error| error.to_string())
            .unwrap(),
        )
    }

    async fn put(&self, key: &str, preflight: Preflight) -> Result<(), String> {
        let invocation = self.put_invocation(key);
        let inputs = self.inputs(key).await;
        self.db
            .invoke_with_options_mode::<MemoryStaging>(
                invocation,
                inputs,
                KvInvokeOptions {
                    preflight,
                    ..Default::default()
                },
                InvokeMode::Public,
            )
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn live(&self, key: &str) -> bool {
        get_kv_entity(&self.db.conn, &self.space, &key.parse().unwrap())
            .await
            .unwrap()
            .is_some()
    }

    /// (closure statements that are the lock-key load, authorization
    /// snapshots) run since the statements were last drained.
    fn closure_statements(&self) -> (usize, usize) {
        let statements = std::mem::take(&mut *self.statements.lock().unwrap());
        let closures = |wanted_snapshot: bool| {
            statements
                .iter()
                .filter(|sql| sql.contains("authorization_edges"))
                .filter(|sql| sql.contains("proof_roots") == wanted_snapshot)
                .count()
        };
        (closures(false), closures(true))
    }
}

/// The lock keys, the prep check and the mode check come from the route's load
/// of the closure, so the write loads the closure once itself (in its
/// transaction) instead of three times.
#[tokio::test]
async fn a_write_with_a_preflight_graph_loads_the_closure_once() {
    let fx = fixture().await;
    let invocation = fx.put_invocation("docs/with");
    let preflight = fx.preflight(&invocation).await;
    fx.closure_statements();
    fx.put("docs/with", preflight).await.unwrap();
    assert!(fx.live("docs/with").await);
    let (lock_loads, snapshots) = fx.closure_statements();
    assert_eq!(
        (lock_loads, snapshots),
        (0, 1),
        "only the commit transaction loads the closure"
    );

    fx.put("docs/without", Preflight::default()).await.unwrap();
    assert!(fx.live("docs/without").await);
    let (lock_loads, snapshots) = fx.closure_statements();
    assert_eq!(
        (lock_loads, snapshots),
        (1, 2),
        "a write with no preflight graph loads the lock keys, the prep check's graph and the transaction's graph"
    );
}

/// The preflight graph is an early reject, not the decision: a revocation
/// committed after it was loaded is still found by the commit transaction.
#[tokio::test]
async fn a_revocation_after_the_preflight_graph_still_refuses_the_write() {
    let fx = fixture().await;
    let invocation = fx.put_invocation("docs/revoked");
    let preflight = fx.preflight(&invocation).await;
    revocation::ActiveModel {
        id: Set(crate::hash::hash(b"tc4642-revocation")),
        revoker: Set(did_and_vm(&fx.holder).0),
        revoked: Set(fx.delegation),
        serialization: Set(b"tc4642-revocation".to_vec()),
        revoked_at: Set(Some(OffsetDateTime::now_utc())),
    }
    .insert(&fx.db.conn)
    .await
    .unwrap();

    let refused = fx.put("docs/revoked", preflight).await;
    assert!(refused.is_err(), "the revoked chain must refuse the write");
    assert!(!fx.live("docs/revoked").await, "nothing was written");
}

/// A graph loaded for other proofs is never used for this write.
#[tokio::test]
async fn a_preflight_graph_for_other_roots_is_not_used() {
    let fx = fixture().await;
    let preflight = Preflight::default();
    // A graph loaded for a root the invocation does not cite.
    let mut mismatched = preflight.clone();
    mismatched.graph = Some(
        invocation_preflight_graph(
            &fx.db.conn,
            &[crate::hash::hash(b"tc4642-unrelated-root")],
            None,
            OffsetDateTime::now_utc(),
            None,
            &[],
        )
        .await
        .map_err(|error| error.to_string())
        .unwrap(),
    );
    fx.closure_statements();
    fx.put("docs/mismatched", mismatched).await.unwrap();
    let (lock_loads, snapshots) = fx.closure_statements();
    assert_eq!(
        (lock_loads, snapshots),
        (1, 2),
        "the write loads its own closures"
    );
}
