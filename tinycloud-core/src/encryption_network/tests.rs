//! Integration tests covering decrypt authorization, hash bindings, replay
//! protection, ceremony state, and network lookup. These exercise the public
//! API of [`EncryptionService`] against a sqlite in-memory database.

use std::collections::BTreeMap;
use std::convert::TryInto;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ConnectOptions, ConnectionTrait, Database, DatabaseBackend,
    DatabaseConnection, EntityTrait, Statement,
};
use sea_orm_migration::MigratorTrait;
use serde_json::Value;
use time::OffsetDateTime;
use x25519_dalek::{PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use tinycloud_auth::{
    authorization::Cid,
    multihash_codetable::{Code, MultihashDigest},
    resolver::DID_METHODS,
    ssi::{
        claims::jwt::NumericDate,
        dids::{DIDBuf, DIDURLBuf},
        jwk::{Algorithm, JWK},
        ucan::Payload,
    },
};

use crate::encryption::ColumnEncryption;
use crate::encryption_network::backend::{
    wrap_to_public_key, GeneratedKey, KeyBackendError, KeySeed, KeyWrapContext, KeyWrapVersion,
    LocalOneOfOneBackend,
};
use crate::encryption_network::canonical::{canonical_hash, canonical_json_bytes, hash_hex};
use crate::encryption_network::key_id::{parse as parse_resource, EncryptionResource, KeyLocation};
use crate::encryption_network::keys::KeyState;
use crate::encryption_network::network_id::NetworkId;
use crate::encryption_network::protocol::{
    DecryptFacts, DecryptInvocation, DecryptRequestBody, InvocationCapability, NetworkAdminFacts,
    DECRYPT_ACTION, DECRYPT_REQUEST_TYPE, NETWORK_ADMIN_TYPE, NETWORK_CREATE_ACTION,
};
use crate::encryption_network::service::{
    CreateNetworkRequest, EncryptionService, EncryptionServiceError, KemBackfillBatch,
    WellKnownRecord,
};
use crate::encryption_network::types::{
    KeyBackendKind, NetworkMemberDescriptor, NetworkState, Threshold, ALG_X25519_AES256GCM,
};
use crate::keys::{public_key_to_did_key, Keypair, StaticSecret as NodeStaticSecret};
use crate::migrations::Migrator;
use crate::models::{encryption_ceremony, encryption_network_key};
use crate::test_support::PostgresTestSchema;

const NODE_DID: &str = "did:key:z6MkNodeTest";
const NETWORK_NAME: &str = "default";

async fn fresh_db() -> DatabaseConnection {
    let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
        .await
        .expect("connect sqlite");
    Migrator::up(&db, None).await.expect("migrate");
    db
}

fn make_service(db: DatabaseConnection) -> EncryptionService {
    let seal = ColumnEncryption::new([0xABu8; 32]);
    let backend = Arc::new(LocalOneOfOneBackend::new(seal));
    EncryptionService::new(db, NODE_DID.to_string(), backend)
}
async fn race_network_creates(
    db: DatabaseConnection,
) -> [Result<crate::encryption_network::NetworkDescriptor, EncryptionServiceError>; 2] {
    let backend = Arc::new(BarrierKeyBackend {
        inner: LocalOneOfOneBackend::new(ColumnEncryption::new([0xABu8; 32])),
        generate_barrier: Arc::new(GenerateBarrier::new(2)),
    });
    let service = Arc::new(EncryptionService::new(db, NODE_DID.to_string(), backend));
    let owner = owner_did();
    let request = || CreateNetworkRequest {
        name: NETWORK_NAME.to_string(),
        owner_did: owner.clone(),
        threshold: Threshold::one_of_one(),
    };

    let mut tasks = tokio::task::JoinSet::new();
    let first_service = service.clone();
    let first_request = request();
    tasks.spawn(async move { first_service.create_one_of_one_network(first_request).await });
    let second_service = service;
    let second_request = request();
    tasks.spawn(async move {
        second_service
            .create_one_of_one_network(second_request)
            .await
    });

    match tokio::time::timeout(Duration::from_secs(30), async {
        let first = tasks.join_next().await.expect("first create task").unwrap();
        let second = tasks
            .join_next()
            .await
            .expect("second create task")
            .unwrap();
        [first, second]
    })
    .await
    {
        Ok(results) => results,
        Err(_) => {
            tasks.abort_all();
            panic!("concurrent network creation must finish within 30 seconds");
        }
    }
}
async fn assert_losing_create_ceremony_is_failed(db: &DatabaseConnection) {
    let ceremonies = encryption_ceremony::Entity::find()
        .all(db)
        .await
        .expect("load create ceremonies");
    assert_eq!(ceremonies.len(), 2);
    assert_eq!(
        ceremonies
            .iter()
            .filter(|row| row.state == "completed")
            .count(),
        1
    );
    assert!(
        ceremonies.iter().all(|row| row.state != "started"),
        "the losing create must not leave a started ceremony"
    );
    let failed = ceremonies
        .iter()
        .find(|row| row.state == "failed")
        .expect("losing create ceremony is failed");
    assert_eq!(failed.failure.as_deref(), Some("network_already_exists"));
    assert!(failed.completed_at.is_some());
}

struct GenerateBarrier {
    parties: usize,
    state: Mutex<GenerateBarrierState>,
    changed: Condvar,
}

#[derive(Default)]
struct GenerateBarrierState {
    waiting: usize,
    released: bool,
    broken: bool,
}

impl GenerateBarrier {
    fn new(parties: usize) -> Self {
        Self {
            parties,
            state: Mutex::new(GenerateBarrierState::default()),
            changed: Condvar::new(),
        }
    }

    fn wait(&self) -> Result<(), KeyBackendError> {
        let mut state = self.state.lock().expect("generate barrier mutex poisoned");
        if state.broken {
            return Err(KeyBackendError::Aead(
                "network create test barrier timed out".to_string(),
            ));
        }
        state.waiting += 1;
        if state.waiting == self.parties {
            state.released = true;
            self.changed.notify_all();
            return Ok(());
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        while !state.released && !state.broken {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                state.broken = true;
                self.changed.notify_all();
                return Err(KeyBackendError::Aead(
                    "network create test barrier timed out".to_string(),
                ));
            };
            let (next_state, timeout) = self
                .changed
                .wait_timeout(state, remaining)
                .expect("generate barrier mutex poisoned");
            state = next_state;
            if timeout.timed_out() && !state.released {
                state.broken = true;
                self.changed.notify_all();
                return Err(KeyBackendError::Aead(
                    "network create test barrier timed out".to_string(),
                ));
            }
        }

        if state.broken {
            Err(KeyBackendError::Aead(
                "network create test barrier timed out".to_string(),
            ))
        } else {
            Ok(())
        }
    }
}

struct BarrierKeyBackend {
    inner: LocalOneOfOneBackend,
    generate_barrier: Arc<GenerateBarrier>,
}

impl KeyBackend for BarrierKeyBackend {
    fn kind(&self) -> KeyBackendKind {
        self.inner.kind()
    }

    fn generate(&self) -> Result<GeneratedKey, KeyBackendError> {
        tokio::task::block_in_place(|| self.generate_barrier.wait())?;
        self.inner.generate()
    }

    fn unwrap(
        &self,
        sealed_private_key: &[u8],
        wrapped_key: &[u8],
        context: &KeyWrapContext<'_>,
    ) -> Result<Vec<u8>, KeyBackendError> {
        self.inner.unwrap(sealed_private_key, wrapped_key, context)
    }

    fn rewrap(
        &self,
        symmetric_key: &[u8],
        receiver_public_key: &[u8],
        context: &KeyWrapContext<'_>,
        version: KeyWrapVersion,
    ) -> Result<Vec<u8>, KeyBackendError> {
        self.inner
            .rewrap(symmetric_key, receiver_public_key, context, version)
    }

    fn open_network_secret(
        &self,
        sealed_private_key: &[u8],
    ) -> Result<X25519StaticSecret, KeyBackendError> {
        self.inner.open_network_secret(sealed_private_key)
    }

    fn derive_named_public_key(
        &self,
        network_secret: &X25519StaticSecret,
        canonical_urn: &str,
        seed: Option<&KeySeed>,
    ) -> Result<Vec<u8>, KeyBackendError> {
        self.inner
            .derive_named_public_key(network_secret, canonical_urn, seed)
    }

    fn unwrap_named(
        &self,
        network_secret: &X25519StaticSecret,
        canonical_urn: &str,
        seed: Option<&KeySeed>,
        wrapped_key: &[u8],
        context: &KeyWrapContext<'_>,
    ) -> Result<Vec<u8>, KeyBackendError> {
        self.inner
            .unwrap_named(network_secret, canonical_urn, seed, wrapped_key, context)
    }

    fn generate_seed(&self) -> Result<(KeySeed, Vec<u8>), KeyBackendError> {
        self.inner.generate_seed()
    }

    fn open_seed(&self, sealed_seed: &[u8]) -> Result<KeySeed, KeyBackendError> {
        self.inner.open_seed(sealed_seed)
    }

    fn generate_kem(&self) -> Result<super::backend::GeneratedKem, KeyBackendError> {
        self.inner.generate_kem()
    }

    fn unwrap_hybrid(
        &self,
        sealed_private_key: &[u8],
        sealed_kem_seed: &[u8],
        wrapped_key: &[u8],
        context: &KeyWrapContext<'_>,
    ) -> Result<Vec<u8>, KeyBackendError> {
        self.inner
            .unwrap_hybrid(sealed_private_key, sealed_kem_seed, wrapped_key, context)
    }

    fn derive_named_kem_public_key(
        &self,
        sealed_kem_seed: &[u8],
        canonical_urn: &str,
        seed: Option<&KeySeed>,
    ) -> Result<Vec<u8>, KeyBackendError> {
        self.inner
            .derive_named_kem_public_key(sealed_kem_seed, canonical_urn, seed)
    }

    fn unwrap_named_hybrid(
        &self,
        network_secret: &X25519StaticSecret,
        sealed_kem_seed: &[u8],
        canonical_urn: &str,
        seed: Option<&KeySeed>,
        wrapped_key: &[u8],
        context: &KeyWrapContext<'_>,
    ) -> Result<Vec<u8>, KeyBackendError> {
        self.inner.unwrap_named_hybrid(
            network_secret,
            sealed_kem_seed,
            canonical_urn,
            seed,
            wrapped_key,
            context,
        )
    }

    fn kem_public_key(&self, sealed_kem_seed: &[u8]) -> Result<Vec<u8>, KeyBackendError> {
        self.inner.kem_public_key(sealed_kem_seed)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_fresh_network_creates_map_unique_conflict_to_already_exists() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("race.sqlite").display()
    );
    let mut options = ConnectOptions::new(url);
    options.max_connections(4);
    let db = Database::connect(options).await.expect("connect sqlite");
    Migrator::up(&db, None).await.expect("migrate");

    let results = race_network_creates(db.clone()).await;
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(EncryptionServiceError::NetworkAlreadyExists)))
            .count(),
        1,
        "duplicate create should map to 409, never a DB error/500"
    );
    assert_losing_create_ceremony_is_failed(&db).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_network_conflict_survives_ceremony_cleanup_failure() {
    let directory = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("cleanup-failure.sqlite").display()
    );
    let mut options = ConnectOptions::new(url);
    options.max_connections(4);
    let db = Database::connect(options).await.expect("connect sqlite");
    Migrator::up(&db, None).await.expect("migrate");
    db.execute(Statement::from_string(
        DatabaseBackend::Sqlite,
        "CREATE TRIGGER fail_losing_ceremony_update \
         BEFORE UPDATE ON encryption_ceremony \
         WHEN NEW.state = 'failed' \
         BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END",
    ))
    .await
    .expect("install cleanup failure trigger");

    let results = race_network_creates(db).await;
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(EncryptionServiceError::NetworkAlreadyExists)))
            .count(),
        1,
        "cleanup failure must not replace the conflict response with a 500"
    );
}

fn owner_keypair() -> Keypair {
    NodeStaticSecret::new(vec![0x11; 32])
        .expect("static owner secret")
        .node_keypair()
}

fn attacker_keypair() -> Keypair {
    NodeStaticSecret::new(vec![0x22; 32])
        .expect("static attacker secret")
        .node_keypair()
}

fn did_for(keypair: &Keypair) -> String {
    public_key_to_did_key(keypair.public())
}

fn owner_did() -> String {
    did_for(&owner_keypair())
}

fn network_id() -> NetworkId {
    NetworkId::new(owner_did(), NETWORK_NAME.to_string()).unwrap()
}

struct ClientCtx {
    receiver_secret: X25519StaticSecret,
    receiver_pub: Vec<u8>,
    wrapped_key: Vec<u8>,
    symmetric: Vec<u8>,
}

fn make_client_request(network_pub: &[u8]) -> ClientCtx {
    let symmetric = vec![0xCDu8; 32];
    let wrapped_key = wrap_to_public_key(network_pub, &symmetric).unwrap();
    let receiver_secret = X25519StaticSecret::random_from_rng(rand::rngs::OsRng);
    let receiver_pub_arr = PublicKey::from(&receiver_secret);
    ClientCtx {
        receiver_secret,
        receiver_pub: receiver_pub_arr.as_bytes().to_vec(),
        wrapped_key,
        symmetric,
    }
}

fn build_body(ctx: &ClientCtx, net: &NetworkId) -> (DecryptRequestBody, Value) {
    let encrypted_symmetric_key = STANDARD.encode(&ctx.wrapped_key);
    let receiver_public_key = STANDARD.encode(&ctx.receiver_pub);
    let body = DecryptRequestBody {
        ty: DECRYPT_REQUEST_TYPE.to_string(),
        target_node: NODE_DID.to_string(),
        network_id: net.clone(),
        alg: ALG_X25519_AES256GCM.to_string(),
        key_version: 1,
        encrypted_symmetric_key: encrypted_symmetric_key.clone(),
        encrypted_symmetric_key_hash: canonical_hash(&Value::String(encrypted_symmetric_key)),
        receiver_public_key: receiver_public_key.clone(),
        receiver_public_key_hash: canonical_hash(&Value::String(receiver_public_key)),
        receiver_kem_public_key: None,
        key_path: None,
    };
    let value = serde_json::to_value(&body).unwrap();
    (body, value)
}

fn build_invocation(
    net: &NetworkId,
    body_value: &Value,
    ctx: &ClientCtx,
    overrides: impl FnOnce(&mut DecryptInvocation),
) -> DecryptInvocation {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut inv = DecryptInvocation {
        issuer: owner_did(),
        audience: NODE_DID.to_string(),
        att: vec![InvocationCapability {
            with: net.to_string(),
            can: DECRYPT_ACTION.to_string(),
            nb: BTreeMap::new(),
        }],
        facts: DecryptFacts {
            ty: DECRYPT_REQUEST_TYPE.to_string(),
            target_node: NODE_DID.to_string(),
            network_id: net.clone(),
            body_hash: canonical_hash(body_value),
            encrypted_symmetric_key_hash: canonical_hash(&Value::String(
                STANDARD.encode(&ctx.wrapped_key),
            )),
            receiver_public_key_hash: canonical_hash(&Value::String(
                STANDARD.encode(&ctx.receiver_pub),
            )),
            key_path: None,
            alg: ALG_X25519_AES256GCM.to_string(),
            key_version: 1,
        },
        nonce: format!("nonce-{now}"),
        not_before: None,
        exp: now + 60,
        proof_cid: Vec::new(),
        sig: String::new(),
    };
    overrides(&mut inv);
    sign_invocation(&mut inv, &owner_keypair());
    inv
}

fn build_session_invocation_info(
    resource: &NetworkId,
    action: &str,
    facts: Vec<Value>,
    audience: &str,
) -> crate::util::InvocationInfo {
    build_session_invocation_for(&resource.to_string(), action, facts, audience)
}

fn build_session_invocation_for(
    resource: &str,
    action: &str,
    facts: Vec<Value>,
    audience: &str,
) -> crate::util::InvocationInfo {
    let mut jwk = JWK::generate_ed25519().expect("session jwk");
    jwk.algorithm = Some(Algorithm::EdDSA);

    let mut verification_method = DID_METHODS
        .generate(&jwk, "key")
        .expect("session did")
        .to_string();
    let fragment = verification_method
        .rsplit_once(':')
        .expect("fragment")
        .1
        .to_string();
    verification_method.push('#');
    verification_method.push_str(&fragment);

    let resource_uri: iri_string::types::UriString =
        resource.to_string().parse().expect("network uri");
    let capability: tinycloud_auth::ucan_capabilities_object::Ability =
        action.to_string().try_into().expect("capability");
    let delegation_cid = Cid::new_v1(0x55, Code::Blake3_256.digest(b"network-session-delegation"));

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut attenuation = tinycloud_auth::ucan_capabilities_object::Capabilities::new();
    attenuation.with_actions(resource_uri, std::iter::once((capability, [])));
    let payload = Payload {
        issuer: verification_method
            .parse::<DIDURLBuf>()
            .expect("session issuer"),
        audience: audience.parse::<DIDBuf>().expect("session audience"),
        not_before: None,
        expiration: NumericDate::try_from_seconds((now + 60) as f64).expect("expiration"),
        nonce: Some(format!("session-nonce-{now}")),
        facts: Some(facts),
        proof: vec![delegation_cid],
        attenuation,
    };
    let invocation = payload
        .sign(Algorithm::EdDSA, &jwk)
        .expect("session invocation");

    crate::util::InvocationInfo::try_from(invocation).expect("invocation info")
}

fn sign_invocation(inv: &mut DecryptInvocation, keypair: &Keypair) {
    let message = canonical_json_bytes(&inv.unsigned_payload());
    inv.sig = STANDARD.encode(keypair.sign(&message).expect("sign decrypt invocation"));
}

fn unwrap_with_secret(secret: &X25519StaticSecret, wrapped: &[u8]) -> Vec<u8> {
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&wrapped[..32]);
    let pub_peer = PublicKey::from(peer);
    let shared = secret.diffie_hellman(&pub_peer);
    ColumnEncryption::new(*shared.as_bytes())
        .decrypt_legacy(&wrapped[32..])
        .expect("decrypt rewrapped key")
}

#[tokio::test]
async fn create_one_of_one_network_initializes_active_state() {
    let db = fresh_db().await;
    let svc = make_service(db.clone());
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();

    assert_eq!(descriptor.state, NetworkState::Active);
    assert_eq!(descriptor.alg, ALG_X25519_AES256GCM);
    assert_eq!(descriptor.threshold.n, 1);
    assert_eq!(descriptor.threshold.t, 1);
    assert_eq!(descriptor.key_backend, KeyBackendKind::LocalOneOfOne);
    assert_eq!(descriptor.public_encryption_key.len(), 32);
    assert_eq!(
        descriptor.members,
        vec![NetworkMemberDescriptor {
            node_id: NODE_DID.to_string(),
            role: "primary".to_string()
        }]
    );

    let ceremonies = encryption_ceremony::Entity::find()
        .all(&db)
        .await
        .expect("ceremonies");
    assert_eq!(ceremonies.len(), 1);
    assert_eq!(ceremonies[0].network_id, descriptor.network_id.to_string());
    assert_eq!(ceremonies[0].state, "completed");
    assert!(ceremonies[0].transcript_hash.is_some());
}

#[tokio::test]
async fn create_network_rejects_duplicate() {
    let svc = make_service(fresh_db().await);
    svc.create_one_of_one_network(CreateNetworkRequest {
        name: NETWORK_NAME.to_string(),
        owner_did: owner_did(),
        threshold: Threshold::one_of_one(),
    })
    .await
    .unwrap();
    let err = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::NetworkAlreadyExists));
}

#[tokio::test]
async fn get_network_returns_descriptor() {
    let db = fresh_db().await;
    let svc = make_service(db.clone());
    let net = network_id();
    svc.create_one_of_one_network(CreateNetworkRequest {
        name: NETWORK_NAME.to_string(),
        owner_did: owner_did(),
        threshold: Threshold::one_of_one(),
    })
    .await
    .unwrap();

    let fetched = svc.get_network(&net).await.unwrap();
    assert_eq!(fetched.network_id, net);
    assert_eq!(fetched.owner_did, owner_did());
    assert_eq!(fetched.state, NetworkState::Active);
}

#[tokio::test]
async fn get_network_by_name_returns_discovery_view() {
    let db = fresh_db().await;
    let svc = make_service(db);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();

    let by_owner = svc
        .get_network_by_name(NETWORK_NAME, Some(&owner_did()))
        .await
        .unwrap();
    let by_name = svc.get_network_by_name(NETWORK_NAME, None).await.unwrap();

    assert_eq!(by_owner.network_id, net);
    assert_eq!(by_name.network_id, net);

    let well_known = WellKnownRecord::from(&descriptor);
    let serialized = serde_json::to_value(&well_known).unwrap();
    assert_eq!(serialized["networkId"], net.to_string());
    assert_eq!(serialized["keyVersion"], 1);
    assert_eq!(serialized["keyBackend"], "local-one-of-one");
    assert_eq!(
        serialized["publicEncryptionKey"],
        STANDARD.encode(&descriptor.public_encryption_key)
    );
}

#[tokio::test]
async fn network_admin_authorized_accepts_session_invoker() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let body_value = serde_json::json!({
        "name": NETWORK_NAME,
        "ownerDid": owner_did(),
        "threshold": { "n": 1, "t": 1 }
    });
    let facts = serde_json::to_value(NetworkAdminFacts {
        ty: NETWORK_ADMIN_TYPE.to_string(),
        target_node: NODE_DID.to_string(),
        network_id: net.clone(),
        body_hash: canonical_hash(&body_value),
        action: NETWORK_CREATE_ACTION.to_string(),
    })
    .unwrap();
    let invocation =
        build_session_invocation_info(&net, NETWORK_CREATE_ACTION, vec![facts], NODE_DID);

    svc.verify_network_admin_authorized(&net, NETWORK_CREATE_ACTION, &invocation, &body_value)
        .await
        .unwrap();
    assert_ne!(invocation.invoker, owner_did());
}

#[tokio::test]
async fn decrypt_round_trip_returns_rewrapped_key() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let inv = build_invocation(&net, &body_value, &ctx, |_| {});

    let verified = svc.decrypt(&net, &inv, &body_value).await.unwrap();
    assert_eq!(verified.response.target_node, NODE_DID);
    assert_eq!(verified.response.network_id, net);

    // Client unwraps the rewrapped key with the receiver private key.
    let rewrapped = STANDARD
        .decode(&verified.response.wrapped_key)
        .expect("base64 wrapped key");
    let recovered = unwrap_with_secret(&ctx.receiver_secret, &rewrapped);
    assert_eq!(recovered, ctx.symmetric);
}

#[tokio::test]
async fn decrypt_authorized_accepts_session_invoker() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let facts = serde_json::to_value(DecryptFacts {
        ty: DECRYPT_REQUEST_TYPE.to_string(),
        target_node: NODE_DID.to_string(),
        network_id: net.clone(),
        body_hash: canonical_hash(&body_value),
        encrypted_symmetric_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.wrapped_key),
        )),
        receiver_public_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.receiver_pub),
        )),
        key_path: None,
        alg: ALG_X25519_AES256GCM.to_string(),
        key_version: 1,
    })
    .unwrap();
    let invocation = build_session_invocation_info(&net, DECRYPT_ACTION, vec![facts], NODE_DID);

    let verified = svc
        .decrypt_authorized(
            &crate::encryption_network::DecryptTarget::Root(net.clone()),
            &invocation,
            &body_value,
        )
        .await
        .unwrap();
    let rewrapped = STANDARD
        .decode(&verified.response.wrapped_key)
        .expect("base64 wrapped key");
    let recovered = unwrap_with_secret(&ctx.receiver_secret, &rewrapped);
    assert_eq!(recovered, ctx.symmetric);
    assert_ne!(invocation.invoker, owner_did());
}

#[tokio::test]
async fn decrypt_authorized_reads_the_network_row_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut db = fresh_db().await;
    let network_reads = Arc::new(AtomicUsize::new(0));
    let counter = network_reads.clone();
    db.set_metric_callback(move |info| {
        if info.statement.sql.contains(r#"FROM "encryption_network" "#) {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let svc = make_service(db);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let facts = serde_json::to_value(DecryptFacts {
        ty: DECRYPT_REQUEST_TYPE.to_string(),
        target_node: NODE_DID.to_string(),
        network_id: net.clone(),
        body_hash: canonical_hash(&body_value),
        encrypted_symmetric_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.wrapped_key),
        )),
        receiver_public_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.receiver_pub),
        )),
        key_path: None,
        alg: ALG_X25519_AES256GCM.to_string(),
        key_version: 1,
    })
    .unwrap();
    let invocation = build_session_invocation_info(&net, DECRYPT_ACTION, vec![facts], NODE_DID);

    network_reads.store(0, Ordering::SeqCst);
    svc.decrypt_authorized(
        &crate::encryption_network::DecryptTarget::Root(net.clone()),
        &invocation,
        &body_value,
    )
    .await
    .unwrap();

    assert_eq!(network_reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn decrypt_authorized_rejects_audience_mismatch() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let facts = serde_json::to_value(DecryptFacts {
        ty: DECRYPT_REQUEST_TYPE.to_string(),
        target_node: NODE_DID.to_string(),
        network_id: net.clone(),
        body_hash: canonical_hash(&body_value),
        encrypted_symmetric_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.wrapped_key),
        )),
        receiver_public_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.receiver_pub),
        )),
        key_path: None,
        alg: ALG_X25519_AES256GCM.to_string(),
        key_version: 1,
    })
    .unwrap();
    let invocation = build_session_invocation_info(
        &net,
        DECRYPT_ACTION,
        vec![facts],
        "did:key:z6MkSomeOtherNode",
    );

    let err = svc
        .decrypt_authorized(
            &crate::encryption_network::DecryptTarget::Root(net.clone()),
            &invocation,
            &body_value,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::AudienceMismatch));
}

#[tokio::test]
async fn decrypt_rejects_audience_mismatch() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let inv = build_invocation(&net, &body_value, &ctx, |inv| {
        inv.audience = "did:key:z6MkSomeOtherNode".to_string();
    });
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::AudienceMismatch));
}

#[tokio::test]
async fn decrypt_rejects_target_node_mismatch_in_body() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (mut body, _) = build_body(&ctx, &net);
    body.target_node = "did:key:z6MkOther".to_string();
    let body_value = serde_json::to_value(&body).unwrap();
    let inv = build_invocation(&net, &body_value, &ctx, |_| {});
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::TargetNodeMismatch));
}

#[tokio::test]
async fn decrypt_rejects_target_node_mismatch_in_invocation() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let mut inv = build_invocation(&net, &body_value, &ctx, |_| {});
    inv.facts.target_node = "did:key:z6MkOther".to_string();
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::TargetNodeMismatch));
}

#[tokio::test]
async fn decrypt_rejects_body_hash_mismatch() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let inv = build_invocation(&net, &body_value, &ctx, |inv| {
        inv.facts.body_hash = "ff".repeat(32);
    });
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(
        err,
        EncryptionServiceError::HashMismatch("bodyHash")
    ));
}

#[tokio::test]
async fn decrypt_rejects_receiver_public_key_substitution() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (mut body, _) = build_body(&ctx, &net);
    // Substitute a different receiver pubkey but leave the declared hash intact
    let attacker = X25519StaticSecret::random_from_rng(rand::rngs::OsRng);
    let attacker_pub = PublicKey::from(&attacker);
    body.receiver_public_key = STANDARD.encode(attacker_pub.as_bytes());
    let body_value = serde_json::to_value(&body).unwrap();
    let inv = build_invocation(&net, &body_value, &ctx, |_| {});
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(
        err,
        EncryptionServiceError::HashMismatch("receiverPublicKeyHash")
    ));
}

#[tokio::test]
async fn decrypt_rejects_encrypted_key_substitution() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (mut body, _) = build_body(&ctx, &net);
    // Replace the wrapped key bytes; leave the declared hash intact.
    let other_wrapped = wrap_to_public_key(&descriptor.public_encryption_key, &[0u8; 32]).unwrap();
    body.encrypted_symmetric_key = STANDARD.encode(&other_wrapped);
    let body_value = serde_json::to_value(&body).unwrap();
    let inv = build_invocation(&net, &body_value, &ctx, |_| {});
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(
        err,
        EncryptionServiceError::HashMismatch("encryptedSymmetricKeyHash")
    ));
}

#[tokio::test]
async fn decrypt_rejects_wrong_network() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let other_net = NetworkId::new(owner_did(), "wrong".to_string()).unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let inv = build_invocation(&net, &body_value, &ctx, |_| {});
    let err = svc
        .decrypt(&other_net, &inv, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::NetworkMismatch));
}

#[tokio::test]
async fn decrypt_rejects_invocation_network_mismatch() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let other_net = NetworkId::new(owner_did(), "wrong".to_string()).unwrap();
    let mut inv = build_invocation(&net, &body_value, &ctx, |_| {});
    inv.facts.network_id = other_net;
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::NetworkMismatch));
}

#[tokio::test]
async fn decrypt_rejects_wrong_owner() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let attacker = attacker_keypair();
    let mut inv = build_invocation(&net, &body_value, &ctx, |inv| {
        inv.issuer = did_for(&attacker);
        // no delegation proof attached
    });
    sign_invocation(&mut inv, &attacker);
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::OwnerMismatch));
}

#[tokio::test]
async fn decrypt_rejects_signature_mismatch() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let mut inv = build_invocation(&net, &body_value, &ctx, |_| {});
    inv.issuer = did_for(&attacker_keypair());
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::SignatureInvalid(_)));
}

#[tokio::test]
async fn decrypt_rejects_replay() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let inv = build_invocation(&net, &body_value, &ctx, |_| {});
    svc.decrypt(&net, &inv, &body_value).await.unwrap();
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::NonceReplay));
}

#[tokio::test]
async fn decrypt_rejects_expired_invocation() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let inv = build_invocation(&net, &body_value, &ctx, |inv| {
        inv.exp = OffsetDateTime::now_utc().unix_timestamp() - 1;
    });
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::Expired));
}

#[tokio::test]
async fn decrypt_rejects_wrong_capability_action() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let inv = build_invocation(&net, &body_value, &ctx, |inv| {
        inv.att[0].can = "tinycloud.kv/get".to_string();
    });
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::Unauthorized));
}

#[tokio::test]
async fn revoked_network_refuses_decrypt() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    svc.revoke_network(&net).await.unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let inv = build_invocation(&net, &body_value, &ctx, |_| {});
    let err = svc.decrypt(&net, &inv, &body_value).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::NetworkRevoked));
}

#[tokio::test]
async fn unknown_network_returns_not_found() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let err = svc.get_network(&net).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::NetworkNotFound));
}

#[tokio::test]
async fn unique_request_hashes_per_decrypt() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx1 = make_client_request(&descriptor.public_encryption_key);
    let (_, body1) = build_body(&ctx1, &net);
    let inv1 = build_invocation(&net, &body1, &ctx1, |inv| {
        inv.nonce = "n1".to_string();
    });
    let r1 = svc.decrypt(&net, &inv1, &body1).await.unwrap();

    let ctx2 = make_client_request(&descriptor.public_encryption_key);
    let (_, body2) = build_body(&ctx2, &net);
    let inv2 = build_invocation(&net, &body2, &ctx2, |inv| {
        inv.nonce = "n2".to_string();
    });
    let r2 = svc.decrypt(&net, &inv2, &body2).await.unwrap();

    assert_ne!(r1.request_hash, r2.request_hash);
}

fn key_loc(path: &str) -> KeyLocation {
    let urn = format!(
        "urn:tinycloud:encryption:{}:{}/{}",
        owner_did(),
        NETWORK_NAME,
        path
    );
    match parse_resource(&urn).expect("parse key urn") {
        EncryptionResource::Key(loc) => loc,
        other => panic!("expected key resource, got {other:?}"),
    }
}

async fn create_network(svc: &EncryptionService) {
    svc.create_one_of_one_network(CreateNetworkRequest {
        name: NETWORK_NAME.to_string(),
        owner_did: owner_did(),
        threshold: Threshold::one_of_one(),
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn create_key_returns_active_deterministic_descriptor() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let key = svc.create_key(&key_loc("docs/alpha"), false).await.unwrap();
    assert_eq!(key.state, KeyState::Active);
    assert_eq!(key.kind, "deterministic");
    assert_eq!(key.key_version, 1);
    assert_eq!(key.alg, ALG_X25519_AES256GCM);
    assert_eq!(key.key_path, "docs/alpha");
    assert_eq!(key.public_encryption_key.len(), 32);
}

#[tokio::test]
async fn create_key_is_idempotent_for_active_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let first = svc.create_key(&key_loc("docs/alpha"), false).await.unwrap();
    let second = svc.create_key(&key_loc("docs/alpha"), false).await.unwrap();
    assert_eq!(first, second);
}

#[tokio::test]
async fn create_key_rejects_existing_blocked_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    svc.create_key(&key_loc("docs/alpha"), false).await.unwrap();
    svc.block_key(&key_loc("docs/alpha")).await.unwrap();
    let err = svc
        .create_key(&key_loc("docs/alpha"), false)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyExists));
}

#[tokio::test]
async fn create_key_requires_existing_network() {
    let svc = make_service(fresh_db().await);
    let err = svc
        .create_key(&key_loc("docs/alpha"), false)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::NetworkNotFound));
}

#[tokio::test]
async fn create_key_refuses_revoked_network() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    svc.revoke_network(&network_id()).await.unwrap();
    let err = svc
        .create_key(&key_loc("docs/alpha"), false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, EncryptionServiceError::NetworkNotActive(s) if s == "revoked"),
        "revoked network must map to network_not_active(revoked), got {err:?}"
    );
}

#[tokio::test]
async fn create_key_cap_counts_blocked_rows() {
    let svc = make_service(fresh_db().await).with_key_cap_per_network(2);
    create_network(&svc).await;
    svc.create_key(&key_loc("a"), false).await.unwrap();
    svc.create_key(&key_loc("b"), false).await.unwrap();
    svc.block_key(&key_loc("a")).await.unwrap();
    let err = svc.create_key(&key_loc("c"), false).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyLimitExceeded));
}

#[tokio::test]
async fn block_and_unblock_are_idempotent_round_trip() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    svc.create_key(&key_loc("docs/alpha"), false).await.unwrap();
    let blocked = svc.block_key(&key_loc("docs/alpha")).await.unwrap();
    assert_eq!(blocked.state, KeyState::Blocked);
    assert_eq!(
        svc.block_key(&key_loc("docs/alpha")).await.unwrap(),
        blocked
    );
    let active = svc.unblock_key(&key_loc("docs/alpha")).await.unwrap();
    assert_eq!(active.state, KeyState::Active);
}

#[tokio::test]
async fn block_missing_key_is_not_found() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let err = svc.block_key(&key_loc("docs/missing")).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyNotFound));
}

#[tokio::test]
async fn public_get_derives_without_writing_and_matches_created_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let loc = key_loc("docs/beta");
    let derived = svc.public_key(&loc).await.unwrap();
    let err = svc.describe_key(&loc).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyNotFound));
    let created = svc.create_key(&loc, false).await.unwrap();
    assert_eq!(derived.public_encryption_key, created.public_encryption_key);
}

#[tokio::test]
async fn public_get_is_identical_for_missing_active_and_blocked_keys() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let loc = key_loc("docs/gamma");
    let missing = svc.public_key(&loc).await.unwrap();
    svc.create_key(&loc, false).await.unwrap();
    let active = svc.public_key(&loc).await.unwrap();
    svc.block_key(&loc).await.unwrap();
    let blocked = svc.public_key(&loc).await.unwrap();
    assert_eq!(missing, active);
    assert_eq!(active, blocked);
}

#[tokio::test]
async fn unwrap_named_key_round_trip_for_active_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let loc = key_loc("docs/alpha");
    let key = svc.create_key(&loc, false).await.unwrap();
    let symmetric = vec![0x5Au8; 32];
    let wrapped = wrap_to_public_key(&key.public_encryption_key, &symmetric).unwrap();
    let (_, unwrapped) = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap();
    assert_eq!(unwrapped, symmetric);
}

#[tokio::test]
async fn unwrap_named_key_refuses_blocked_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let loc = key_loc("docs/alpha");
    let key = svc.create_key(&loc, false).await.unwrap();
    let wrapped = wrap_to_public_key(&key.public_encryption_key, &[0x5Au8; 32]).unwrap();
    svc.block_key(&loc).await.unwrap();
    let err = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyBlocked));
}

#[tokio::test]
async fn unwrap_named_key_refuses_missing_row() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let err = svc
        .unwrap_named_key(&key_loc("docs/alpha"), &[0u8; 96], 1)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyNotFound));
}

#[tokio::test]
async fn unwrap_named_key_rejects_wrapping_to_other_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let alpha = svc.create_key(&key_loc("docs/alpha"), false).await.unwrap();
    svc.create_key(&key_loc("docs/beta"), false).await.unwrap();
    let wrapped = wrap_to_public_key(&alpha.public_encryption_key, &[0x5Au8; 32]).unwrap();
    let err = svc
        .unwrap_named_key(&key_loc("docs/beta"), &wrapped, 1)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyUnwrapFailed(_)));
}

#[tokio::test]
async fn unwrap_named_key_refuses_revoked_network() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let loc = key_loc("docs/alpha");
    let key = svc.create_key(&loc, false).await.unwrap();
    let wrapped = wrap_to_public_key(&key.public_encryption_key, &[0x5Au8; 32]).unwrap();
    svc.revoke_network(&network_id()).await.unwrap();
    let err = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap_err();
    assert!(
        matches!(&err, EncryptionServiceError::NetworkNotActive(s) if s == "revoked"),
        "unwrap after network revoke must be refused, got {err:?}"
    );
}

#[tokio::test]
async fn public_key_refuses_revoked_network() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let loc = key_loc("docs/alpha");
    svc.create_key(&loc, false).await.unwrap();
    svc.revoke_network(&network_id()).await.unwrap();
    let err = svc.public_key(&loc).await.unwrap_err();
    assert!(
        matches!(&err, EncryptionServiceError::NetworkNotActive(s) if s == "revoked"),
        "public GET after network revoke must be refused, got {err:?}"
    );
}

#[tokio::test]
async fn stored_unknown_state_is_refused_as_corrupt() {
    let db = fresh_db().await;
    let svc = make_service(db.clone());
    create_network(&svc).await;
    let loc = key_loc("docs/alpha");
    let key = svc.create_key(&loc, false).await.unwrap();
    let wrapped = wrap_to_public_key(&key.public_encryption_key, &[0x5Au8; 32]).unwrap();
    // A raw row in a state this build does not know, as a future build might write.
    let mut row: encryption_network_key::ActiveModel = encryption_network_key::Entity::find_by_id(
        (network_id().to_string(), "docs/alpha".to_string()),
    )
    .one(&db)
    .await
    .unwrap()
    .unwrap()
    .into();
    row.state = Set("retired".to_string());
    row.update(&db).await.unwrap();

    let err = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::CorruptKeyRow),
        "unwrap: {err:?}"
    );
    let err = svc.describe_key(&loc).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::CorruptKeyRow),
        "describe: {err:?}"
    );
    let err = svc.block_key(&loc).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::CorruptKeyRow),
        "block: {err:?}"
    );
    let err = svc.unblock_key(&loc).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::CorruptKeyRow),
        "unblock: {err:?}"
    );
    let err = svc.create_key(&loc, false).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::CorruptKeyRow),
        "create: {err:?}"
    );
}

// PostgreSQL-backed. Locally these return early unless
// TINYCLOUD_TEST_POSTGRES_URL is set; CI runs them with a PostgreSQL service.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_concurrent_fresh_network_creates_map_unique_conflict_to_already_exists() {
    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_concurrent_fresh_network_creates_map_unique_conflict_to_already_exists",
        None,
    )
    .await
    else {
        return;
    };
    let db = fixture.connect(4).await;

    let results = race_network_creates(db.clone()).await;
    assert_eq!(
        results.iter().filter(|result| result.is_ok()).count(),
        1,
        "results: {results:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(EncryptionServiceError::NetworkAlreadyExists)))
            .count(),
        1,
        "duplicate create should map to 409, never a DB error/500"
    );
    assert_losing_create_ceremony_is_failed(&db).await;
}

#[tokio::test]
async fn postgres_concurrent_identical_creates_return_one_row() {
    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_concurrent_identical_creates_return_one_row",
        None,
    )
    .await
    else {
        return;
    };
    let db = fixture.connect(8).await;
    let svc = Arc::new(make_service(db.clone()));
    create_network(&svc).await;

    let results = futures::future::join_all((0..8).map(|_| {
        let svc = svc.clone();
        async move { svc.create_key(&key_loc("docs/alpha"), false).await }
    }))
    .await;
    let descriptors: Vec<_> = results
        .into_iter()
        .map(|r| r.expect("identical concurrent create must be Ok"))
        .collect();
    assert!(descriptors.windows(2).all(|w| w[0] == w[1]));
    let rows = encryption_network_key::Entity::find()
        .all(&db)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "one row per (network, key_path)");
}

// PostgreSQL-backed; CI-only, see the note on the identical-create test.
#[tokio::test]
async fn postgres_concurrent_creates_respect_the_key_cap() {
    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_concurrent_creates_respect_the_key_cap",
        None,
    )
    .await
    else {
        return;
    };
    const CAP: u64 = 3;
    let db = fixture.connect(8).await;
    let svc = Arc::new(make_service(db.clone()).with_key_cap_per_network(CAP));
    create_network(&svc).await;
    for seed in 0..(CAP - 1) {
        svc.create_key(&key_loc(&format!("seed-{seed}")), false)
            .await
            .unwrap();
    }

    let results = futures::future::join_all((0..8).map(|i| {
        let svc = svc.clone();
        async move { svc.create_key(&key_loc(&format!("race-{i}")), false).await }
    }))
    .await;
    let won = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(won, 1, "exactly one create fits under the cap");
    assert!(results
        .iter()
        .filter_map(|r| r.as_ref().err())
        .all(|e| matches!(e, EncryptionServiceError::KeyLimitExceeded)));
    let rows = encryption_network_key::Entity::find()
        .all(&db)
        .await
        .unwrap();
    assert_eq!(rows.len() as u64, CAP, "cap is never exceeded");
}

// PostgreSQL-backed; CI-only. The cap counts are SQL (`state <> 'deleted'`,
// `substr`): the same budgets on PostgreSQL as on SQLite.
#[tokio::test]
async fn postgres_key_caps_count_live_rows_per_budget() {
    let Some(fixture) =
        PostgresTestSchema::migrated_through("postgres_key_caps_count_live_rows_per_budget", None)
            .await
    else {
        return;
    };
    let db = fixture.connect(2).await;
    let svc = make_service(db.clone())
        .with_key_cap_per_network(2)
        .with_key_cap_per_app_prefix(1)
        .with_key_cap_secrets(1);
    create_network(&svc).await;
    svc.create_key(&key_loc("secrets/a"), true).await.unwrap();
    svc.create_key(&key_loc("apps/a/secrets/x"), true)
        .await
        .unwrap();
    svc.create_key(&key_loc("secretsx/a"), false).await.unwrap();
    for (path, deletable) in [("secrets/b", true), ("apps/a/y", true), ("docs/a", false)] {
        let err = svc.create_key(&key_loc(path), deletable).await.unwrap_err();
        assert!(
            matches!(err, EncryptionServiceError::KeyLimitExceeded),
            "{path}: {err:?}"
        );
    }
    force_row(&db, "secrets/a", "deleted", None).await;
    force_row(&db, "apps/a/secrets/x", "deleted", None).await;
    svc.create_key(&key_loc("secrets/b"), true).await.unwrap();
    svc.create_key(&key_loc("apps/a/y"), true).await.unwrap();
    for path in ["secrets/a", "apps/a/secrets/x"] {
        let err = svc.create_key(&key_loc(path), true).await.unwrap_err();
        assert!(
            matches!(err, EncryptionServiceError::KeyLimitExceeded),
            "reinstall {path}: {err:?}"
        );
    }
}

// PostgreSQL-backed; CI-only. `create_key` must end its transaction before it
// returns. A dropped transaction is rolled back by a task sqlx spawns, which
// cannot run while `execute_blocking` holds this runtime's only thread, so a
// create that returns without ending its transaction still holds the network
// row lock here.
#[tokio::test]
async fn postgres_create_key_ends_its_transaction_before_returning() {
    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_create_key_ends_its_transaction_before_returning",
        None,
    )
    .await
    else {
        return;
    };
    const LOCK: &str = "SELECT 1 FROM encryption_network FOR UPDATE NOWAIT";
    let db = fixture.connect(2).await;
    let svc = make_service(db.clone()).with_key_cap_per_network(1);
    create_network(&svc).await;

    svc.create_key(&key_loc("docs/alpha"), false).await.unwrap();
    fixture
        .execute_blocking(LOCK)
        .expect("a create that inserts releases the network row lock");

    svc.create_key(&key_loc("docs/alpha"), false).await.unwrap();
    fixture
        .execute_blocking(LOCK)
        .expect("an identical create answered from the existing row releases the network row lock");

    let err = svc
        .create_key(&key_loc("docs/beta"), false)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "{err:?}"
    );
    fixture
        .execute_blocking(LOCK)
        .expect("a create refused by the cap releases the network row lock");
}

use crate::encryption_network::{keys::canonical_key_urn, DecryptTarget};

fn key_body(
    ctx: &ClientCtx,
    net: &NetworkId,
    path: &str,
    key_version: i64,
) -> (DecryptRequestBody, Value) {
    let (mut body, _) = build_body(ctx, net);
    body.key_path = Some(path.to_string());
    body.key_version = key_version;
    let value = serde_json::to_value(&body).unwrap();
    (body, value)
}

fn key_facts(
    ctx: &ClientCtx,
    net: &NetworkId,
    body_value: &Value,
    path: &str,
    key_version: i64,
) -> Value {
    serde_json::to_value(DecryptFacts {
        ty: DECRYPT_REQUEST_TYPE.to_string(),
        target_node: NODE_DID.to_string(),
        network_id: net.clone(),
        body_hash: canonical_hash(body_value),
        encrypted_symmetric_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.wrapped_key),
        )),
        receiver_public_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.receiver_pub),
        )),
        key_path: Some(path.to_string()),
        alg: ALG_X25519_AES256GCM.to_string(),
        key_version,
    })
    .unwrap()
}

fn key_invocation(loc: &KeyLocation, facts: Value) -> crate::util::InvocationInfo {
    build_session_invocation_for(
        &canonical_key_urn(loc),
        DECRYPT_ACTION,
        vec![facts],
        NODE_DID,
    )
}

#[tokio::test]
async fn key_decrypt_round_trip_returns_rewrapped_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let net = network_id();
    let loc = key_loc("docs/alpha");
    let key = svc.create_key(&loc, false).await.unwrap();
    let ctx = make_client_request(&key.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "docs/alpha", 1);
    let invocation = key_invocation(&loc, key_facts(&ctx, &net, &body_value, "docs/alpha", 1));
    let target = DecryptTarget::from_resource(&canonical_key_urn(&loc)).unwrap();

    let verified = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap();
    let rewrapped = STANDARD
        .decode(&verified.response.wrapped_key)
        .expect("base64 wrapped key");
    assert_eq!(
        unwrap_with_secret(&ctx.receiver_secret, &rewrapped),
        ctx.symmetric
    );
}

#[tokio::test]
async fn key_decrypt_refuses_body_key_path_mismatch() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let net = network_id();
    let alpha = key_loc("docs/alpha");
    let key = svc.create_key(&alpha, false).await.unwrap();
    let ctx = make_client_request(&key.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "docs/beta", 1);
    let invocation = key_invocation(&alpha, key_facts(&ctx, &net, &body_value, "docs/beta", 1));
    let target = DecryptTarget::from_resource(&canonical_key_urn(&alpha)).unwrap();

    let err = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyPathInvalid(_)));
}

#[tokio::test]
async fn key_decrypt_refuses_capability_for_sibling_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let net = network_id();
    let alpha = key_loc("docs/alpha");
    let beta = key_loc("docs/beta");
    let key = svc.create_key(&alpha, false).await.unwrap();
    svc.create_key(&beta, false).await.unwrap();
    let ctx = make_client_request(&key.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "docs/alpha", 1);
    let invocation = key_invocation(&beta, key_facts(&ctx, &net, &body_value, "docs/alpha", 1));
    let target = DecryptTarget::from_resource(&canonical_key_urn(&alpha)).unwrap();

    let err = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::Unauthorized));
}

#[tokio::test]
async fn root_decrypt_refuses_body_key_path() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "docs/alpha", 1);
    let invocation = build_session_invocation_info(
        &net,
        DECRYPT_ACTION,
        vec![key_facts(&ctx, &net, &body_value, "docs/alpha", 1)],
        NODE_DID,
    );

    let err = svc
        .decrypt_authorized(&DecryptTarget::Root(net.clone()), &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyPathInvalid(_)));
}

#[tokio::test]
async fn key_decrypt_refuses_blocked_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let net = network_id();
    let loc = key_loc("docs/alpha");
    let key = svc.create_key(&loc, false).await.unwrap();
    svc.block_key(&loc).await.unwrap();
    let ctx = make_client_request(&key.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "docs/alpha", 1);
    let invocation = key_invocation(&loc, key_facts(&ctx, &net, &body_value, "docs/alpha", 1));
    let target = DecryptTarget::from_resource(&canonical_key_urn(&loc)).unwrap();

    let err = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyBlocked));
}

#[tokio::test]
async fn key_decrypt_refuses_missing_key() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let net = network_id();
    let loc = key_loc("docs/missing");
    let derived = svc.public_key(&loc).await.unwrap();
    let ctx = make_client_request(&derived.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "docs/missing", 1);
    let invocation = key_invocation(&loc, key_facts(&ctx, &net, &body_value, "docs/missing", 1));
    let target = DecryptTarget::from_resource(&canonical_key_urn(&loc)).unwrap();

    let err = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyNotFound));
}

#[tokio::test]
async fn key_decrypt_wrong_key_material_is_key_unwrap_failed() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let net = network_id();
    let alpha = key_loc("docs/alpha");
    let beta = key_loc("docs/beta");
    svc.create_key(&alpha, false).await.unwrap();
    let other = svc.create_key(&beta, false).await.unwrap();
    let ctx = make_client_request(&other.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "docs/alpha", 1);
    let invocation = key_invocation(&alpha, key_facts(&ctx, &net, &body_value, "docs/alpha", 1));
    let target = DecryptTarget::from_resource(&canonical_key_urn(&alpha)).unwrap();

    let err = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyUnwrapFailed(_)));
}

#[tokio::test]
async fn key_decrypt_refuses_key_version_mismatch() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let net = network_id();
    let loc = key_loc("docs/alpha");
    let key = svc.create_key(&loc, false).await.unwrap();
    let ctx = make_client_request(&key.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "docs/alpha", 2);
    let invocation = key_invocation(&loc, key_facts(&ctx, &net, &body_value, "docs/alpha", 2));
    let target = DecryptTarget::from_resource(&canonical_key_urn(&loc)).unwrap();

    let err = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::AlgKeyVersionMismatch));
}

#[test]
fn decrypt_target_classifies_resources() {
    let net = network_id();
    assert!(matches!(
        &DecryptTarget::from_resource(&net.to_string()),
        Ok(DecryptTarget::Root(n)) if n == &net
    ));
    let loc = key_loc("docs/alpha");
    assert!(matches!(
        DecryptTarget::from_resource(&canonical_key_urn(&loc)),
        Ok(DecryptTarget::Key { .. })
    ));
    let prefix = format!(
        "urn:tinycloud:encryption:{}:{}/docs/",
        owner_did(),
        NETWORK_NAME
    );
    assert!(matches!(
        DecryptTarget::from_resource(&prefix),
        Err(EncryptionServiceError::Unauthorized)
    ));
    assert!(matches!(
        DecryptTarget::from_resource("not-a-resource"),
        Err(EncryptionServiceError::Unauthorized)
    ));
}

#[tokio::test]
async fn root_decrypt_refuses_a_key_capability() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    let mut facts = key_facts(&ctx, &net, &body_value, "docs/alpha", 1);
    facts.as_object_mut().unwrap().remove("keyPath");
    let loc = key_loc("docs/alpha");
    let invocation = key_invocation(&loc, facts);

    let err = svc
        .decrypt_authorized(&DecryptTarget::Root(net.clone()), &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::NetworkMismatch));
}

#[tokio::test]
async fn denied_audit_row_for_root_target_never_takes_the_request_key_path() {
    let db = fresh_db().await;
    let svc = make_service(db.clone());
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let (_, body_value) = build_body(&ctx, &net);
    // Denied before `check_decrypt_scope`: the request names a key path the root target never had.
    let facts = serde_json::to_value(DecryptFacts {
        ty: DECRYPT_REQUEST_TYPE.to_string(),
        target_node: "did:key:z6MkOther".to_string(),
        network_id: net.clone(),
        body_hash: canonical_hash(&body_value),
        encrypted_symmetric_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.wrapped_key),
        )),
        receiver_public_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.receiver_pub),
        )),
        key_path: Some("docs/alpha".to_string()),
        alg: ALG_X25519_AES256GCM.to_string(),
        key_version: 1,
    })
    .unwrap();
    let invocation = build_session_invocation_info(&net, DECRYPT_ACTION, vec![facts], NODE_DID);

    let err = svc
        .decrypt_authorized(
            &crate::encryption_network::DecryptTarget::Root(net.clone()),
            &invocation,
            &body_value,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::TargetNodeMismatch));

    let rows = crate::models::encryption_audit::Entity::find()
        .all(&db)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, "denied:target-node");
    assert_eq!(rows[0].key_path, None);
}

#[tokio::test]
async fn decrypt_authorized_refuses_a_low_order_receiver_key() {
    let svc = make_service(fresh_db().await);
    let net = network_id();
    let descriptor = svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: NETWORK_NAME.to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let ctx = make_client_request(&descriptor.public_encryption_key);
    let low_order = [0u8; 32];
    let (_, mut body_value) = build_body(&ctx, &net);
    body_value["receiverPublicKey"] = serde_json::json!(STANDARD.encode(low_order));
    let facts = serde_json::to_value(DecryptFacts {
        ty: DECRYPT_REQUEST_TYPE.to_string(),
        target_node: NODE_DID.to_string(),
        network_id: net.clone(),
        body_hash: canonical_hash(&body_value),
        encrypted_symmetric_key_hash: canonical_hash(&Value::String(
            STANDARD.encode(&ctx.wrapped_key),
        )),
        receiver_public_key_hash: canonical_hash(&Value::String(STANDARD.encode(low_order))),
        key_path: None,
        alg: ALG_X25519_AES256GCM.to_string(),
        key_version: 1,
    })
    .unwrap();
    let invocation = build_session_invocation_info(&net, DECRYPT_ACTION, vec![facts], NODE_DID);

    let err = svc
        .decrypt_authorized(
            &crate::encryption_network::DecryptTarget::Root(net.clone()),
            &invocation,
            &body_value,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        EncryptionServiceError::InvalidReceiverPublicKey
    ));
    assert!(
        err.to_string().starts_with("receiver_key_invalid: "),
        "{err}"
    );
}

// Deletable keys (paths under `apps/`), state guards, reinstall and caps.

use crate::encryption_network::backend::KeyBackend;
use crate::encryption_network::keys::{ensure_no_deterministic_app_keys, KeyDescriptor};

fn key_vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/encryption/app-key-vectors.json"
    ))
    .expect("vector file parses")
}

async fn key_row(db: &DatabaseConnection, path: &str) -> encryption_network_key::Model {
    encryption_network_key::Entity::find_by_id((network_id().to_string(), path.to_string()))
        .one(db)
        .await
        .unwrap()
        .expect("key row exists")
}

/// Writes `state` and `sealed_seed` straight into a key row.
async fn force_row(db: &DatabaseConnection, path: &str, state: &str, sealed_seed: Option<Vec<u8>>) {
    let mut row: encryption_network_key::ActiveModel = key_row(db, path).await.into();
    row.state = Set(state.to_string());
    row.sealed_seed = Set(sealed_seed);
    row.update(db).await.unwrap();
}

async fn insert_raw_row(db: &DatabaseConnection, path: &str, kind: &str, seed: Option<Vec<u8>>) {
    encryption_network_key::ActiveModel {
        network_id: Set(network_id().to_string()),
        key_path: Set(path.to_string()),
        kind: Set(kind.to_string()),
        state: Set("active".to_string()),
        public_key: Set(vec![7u8; 32]),
        sealed_seed: Set(seed),
        key_version: Set(1),
        created_at: Set("2026-01-01T00:00:00Z".to_string()),
        updated_at: Set("2026-01-01T00:00:00Z".to_string()),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn service_with_network() -> (DatabaseConnection, EncryptionService) {
    let db = fresh_db().await;
    let svc = make_service(db.clone());
    create_network(&svc).await;
    (db, svc)
}

async fn deleted_app_key(
    db: &DatabaseConnection,
    svc: &EncryptionService,
    path: &str,
) -> KeyDescriptor {
    let created = svc.create_key(&key_loc(path), true).await.unwrap();
    force_row(db, path, "deleted", None).await;
    created
}

#[tokio::test]
async fn app_key_is_deletable_seeded_and_differs_from_the_deterministic_derivation() {
    let (db, svc) = service_with_network().await;
    let loc = key_loc("apps/foo/x");
    let created = svc.create_key(&loc, true).await.unwrap();
    assert_eq!(created.kind, "deletable");
    assert_eq!(created.state, KeyState::Active);
    assert_eq!(created.key_version, 1);

    let row = key_row(&db, "apps/foo/x").await;
    let sealed = row.sealed_seed.expect("a deletable key stores a seed");
    assert_eq!(sealed[0], 0x01, "sealed with the column key");
    let backend = LocalOneOfOneBackend::new(ColumnEncryption::new([0xABu8; 32]));
    assert!(backend.open_seed(&sealed).is_ok());

    // The same URN derived without the seed is a different key.
    let network_row =
        crate::models::encryption_network::Entity::find_by_id(network_id().to_string())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
    let network_secret = backend
        .open_network_secret(network_row.sealed_private_key.as_deref().unwrap())
        .unwrap();
    let unseeded = backend
        .derive_named_public_key(&network_secret, &canonical_key_urn(&loc), None)
        .unwrap();
    assert_ne!(created.public_encryption_key, unseeded);

    // Two deletable keys never share a seed.
    svc.create_key(&key_loc("apps/foo/y"), true).await.unwrap();
    assert_ne!(
        key_row(&db, "apps/foo/y").await.sealed_seed,
        key_row(&db, "apps/foo/x").await.sealed_seed
    );
}

#[tokio::test]
async fn deterministic_key_stores_no_seed_and_deletable_flag_must_match_the_path() {
    let (db, svc) = service_with_network().await;
    let created = svc.create_key(&key_loc("docs/a"), false).await.unwrap();
    assert_eq!(created.kind, "deterministic");
    assert!(key_row(&db, "docs/a").await.sealed_seed.is_none());

    let vectors = key_vectors();
    let cases = vectors["createFlagMatchesPath"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for case in cases {
        let path = case["keyPath"].as_str().unwrap();
        let deletable = case["deletable"].as_bool().unwrap();
        let accepted = case["accepted"].as_bool().unwrap();
        let result = svc.create_key(&key_loc(path), deletable).await;
        if accepted {
            result.unwrap_or_else(|e| panic!("{path} {deletable}: {e}"));
        } else {
            assert!(
                matches!(result, Err(EncryptionServiceError::KeyPathInvalid(_))),
                "{path} {deletable}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn app_key_unwraps_only_at_its_own_version_and_path() {
    let (_, svc) = service_with_network().await;
    let loc = key_loc("apps/foo/x");
    let key = svc.create_key(&loc, true).await.unwrap();
    let symmetric = vec![0x5Au8; 32];
    let wrapped = wrap_to_public_key(&key.public_encryption_key, &symmetric).unwrap();
    let (version, opened) = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap();
    assert_eq!((version, opened), (1, symmetric));

    // A request for another version is refused before any unwrap.
    for requested in [0, 2] {
        let err = svc
            .unwrap_named_key(&loc, &wrapped, requested)
            .await
            .unwrap_err();
        assert!(matches!(err, EncryptionServiceError::KeyDeleted), "{err:?}");
    }
    // A sibling app key cannot open it.
    svc.create_key(&key_loc("apps/foo/y"), true).await.unwrap();
    let err = svc
        .unwrap_named_key(&key_loc("apps/foo/y"), &wrapped, 1)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyUnwrapFailed(_)));
}

#[tokio::test]
async fn deleted_row_refuses_block_unblock_unwrap_and_keeps_its_state() {
    let (db, svc) = service_with_network().await;
    let loc = key_loc("apps/foo/x");
    let created = deleted_app_key(&db, &svc, "apps/foo/x").await;
    let wrapped = wrap_to_public_key(&created.public_encryption_key, &[1u8; 32]).unwrap();

    for (name, err) in [
        ("block", svc.block_key(&loc).await.unwrap_err()),
        ("unblock", svc.unblock_key(&loc).await.unwrap_err()),
        (
            "unwrap",
            svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap_err(),
        ),
    ] {
        assert!(
            matches!(err, EncryptionServiceError::KeyDeleted),
            "{name}: {err:?}"
        );
    }
    let row = key_row(&db, "apps/foo/x").await;
    assert_eq!(row.state, "deleted");
    assert!(row.sealed_seed.is_none());
    assert_eq!(row.key_version, 1);
    let described = svc.describe_key(&loc).await.unwrap();
    assert_eq!(described.state, KeyState::Deleted);
}

#[tokio::test]
async fn deleted_deterministic_row_stays_burned() {
    let (db, svc) = service_with_network().await;
    let loc = key_loc("docs/a");
    svc.create_key(&loc, false).await.unwrap();
    force_row(&db, "docs/a", "deleted", None).await;
    let err = svc.create_key(&loc, false).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyDeleted), "{err:?}");
    let err = svc.unblock_key(&loc).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyDeleted), "{err:?}");
    let row = key_row(&db, "docs/a").await;
    assert_eq!((row.state.as_str(), row.key_version), ("deleted", 1));
}

#[tokio::test]
async fn create_on_a_deleted_app_key_reinstalls_it_with_a_fresh_seed_and_next_version() {
    let (db, svc) = service_with_network().await;
    let loc = key_loc("apps/foo/x");
    let old = deleted_app_key(&db, &svc, "apps/foo/x").await;
    let old_wrapped = wrap_to_public_key(&old.public_encryption_key, &[9u8; 32]).unwrap();

    let fresh = svc.create_key(&loc, true).await.unwrap();
    assert_eq!(fresh.state, KeyState::Active);
    assert_eq!(fresh.key_version, 2);
    assert_eq!(fresh.created_at, old.created_at);
    assert_ne!(fresh.public_encryption_key, old.public_encryption_key);
    let row = key_row(&db, "apps/foo/x").await;
    assert!(row.sealed_seed.is_some());

    // Data wrapped to the old key and the old version are not released.
    let err = svc
        .unwrap_named_key(&loc, &old_wrapped, 1)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyDeleted), "{err:?}");
    let err = svc
        .unwrap_named_key(&loc, &old_wrapped, 2)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyUnwrapFailed(_)),
        "{err:?}"
    );
    // The new key works at its version.
    let wrapped = wrap_to_public_key(&fresh.public_encryption_key, &[3u8; 32]).unwrap();
    let (version, opened) = svc.unwrap_named_key(&loc, &wrapped, 2).await.unwrap();
    assert_eq!((version, opened), (2, vec![3u8; 32]));

    // Another create on the now-active key does not replace the seed.
    let seed_before = key_row(&db, "apps/foo/x").await.sealed_seed;
    let err = svc.create_key(&loc, true).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyExists), "{err:?}");
    assert_eq!(key_row(&db, "apps/foo/x").await.sealed_seed, seed_before);
}

#[tokio::test]
async fn blocked_app_key_is_not_reinstalled_by_create() {
    let (db, svc) = service_with_network().await;
    let loc = key_loc("apps/foo/x");
    svc.create_key(&loc, true).await.unwrap();
    svc.block_key(&loc).await.unwrap();
    let seed = key_row(&db, "apps/foo/x").await.sealed_seed;
    let err = svc.create_key(&loc, true).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyExists), "{err:?}");
    let row = key_row(&db, "apps/foo/x").await;
    assert_eq!((row.state.as_str(), row.key_version), ("blocked", 1));
    assert_eq!(row.sealed_seed, seed);
}

#[tokio::test]
async fn rows_that_cannot_be_read_as_keys_are_corrupt() {
    let (db, svc) = service_with_network().await;
    // A deletable row that is not deleted and has no seed.
    svc.create_key(&key_loc("apps/foo/x"), true).await.unwrap();
    force_row(&db, "apps/foo/x", "active", None).await;
    // A deletable row whose seed is 32 zero bytes, which is not a sealed
    // value: a seed opens only through the versioned, authenticated unseal.
    svc.create_key(&key_loc("apps/foo/y"), true).await.unwrap();
    force_row(&db, "apps/foo/y", "active", Some(vec![0u8; 32])).await;
    // A deterministic row under apps/, and a deletable row outside it.
    insert_raw_row(&db, "apps/foo/z", "deterministic", None).await;
    insert_raw_row(&db, "docs/seeded", "deletable", Some(vec![1u8; 61])).await;

    for path in ["apps/foo/x", "apps/foo/z", "docs/seeded"] {
        let loc = key_loc(path);
        let deletable = loc.kind() == crate::encryption_network::key_id::KeyKind::Deletable;
        for result in [
            svc.unwrap_named_key(&loc, &[0u8; 96], 1).await.map(|_| ()),
            svc.describe_key(&loc).await.map(|_| ()),
            svc.block_key(&loc).await.map(|_| ()),
            svc.unblock_key(&loc).await.map(|_| ()),
            svc.create_key(&loc, deletable).await.map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(EncryptionServiceError::CorruptKeyRow)),
                "{path}: {result:?}"
            );
        }
    }
    // A zeroed seed does not open when the key is read.
    let err = svc
        .unwrap_named_key(&key_loc("apps/foo/y"), &[0u8; 96], 1)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::CorruptKeyRow),
        "{err:?}"
    );
}

#[tokio::test]
async fn public_get_under_apps_never_answers_with_a_key() {
    let (db, svc) = service_with_network().await;
    svc.create_key(&key_loc("apps/foo/x"), true).await.unwrap();
    svc.create_key(&key_loc("apps/foo/blocked"), true)
        .await
        .unwrap();
    svc.block_key(&key_loc("apps/foo/blocked")).await.unwrap();
    deleted_app_key(&db, &svc, "apps/foo/gone").await;
    for path in [
        "apps/foo/x",
        "apps/foo/blocked",
        "apps/foo/gone",
        "apps/foo/missing",
        "apps/other/missing",
    ] {
        let err = svc.public_key(&key_loc(path)).await.unwrap_err();
        assert!(
            matches!(err, EncryptionServiceError::KeyNotFound),
            "{path}: {err:?}"
        );
    }
    // The answer does not read the network: it is the same for a revoked one.
    svc.revoke_network(&network_id()).await.unwrap();
    let err = svc.public_key(&key_loc("apps/foo/x")).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyNotFound),
        "{err:?}"
    );
    // Outside apps/ the network state is checked: a revoked network is refused.
    let err = svc.public_key(&key_loc("docs/a")).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::NetworkNotActive(_)),
        "{err:?}"
    );
}

#[tokio::test]
async fn per_app_prefix_cap_stops_counting_deleted_rows_and_a_reinstall_rechecks() {
    let db = fresh_db().await;
    let svc = make_service(db.clone()).with_key_cap_per_app_prefix(2);
    create_network(&svc).await;
    svc.create_key(&key_loc("apps/a/x"), true).await.unwrap();
    svc.create_key(&key_loc("apps/a/y/deep"), true)
        .await
        .unwrap();
    let err = svc
        .create_key(&key_loc("apps/a/z"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "{err:?}"
    );
    // Other prefixes, including one that only shares leading bytes, are separate.
    svc.create_key(&key_loc("apps/ab/x"), true).await.unwrap();
    svc.create_key(&key_loc("apps/b/x"), true).await.unwrap();
    svc.create_key(&key_loc("docs/a"), false).await.unwrap();

    // A deleted row stops counting.
    force_row(&db, "apps/a/x", "deleted", None).await;
    svc.create_key(&key_loc("apps/a/z"), true).await.unwrap();
    // Reinstalling it is checked like a new row: refused while the prefix is full.
    let err = svc
        .create_key(&key_loc("apps/a/x"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "{err:?}"
    );
    force_row(&db, "apps/a/z", "deleted", None).await;
    let reused = svc.create_key(&key_loc("apps/a/x"), true).await.unwrap();
    assert_eq!(reused.key_version, 2);
}

#[tokio::test]
async fn per_network_cap_stops_counting_deleted_rows_and_a_reinstall_rechecks() {
    let db = fresh_db().await;
    let svc = make_service(db.clone()).with_key_cap_per_network(1);
    create_network(&svc).await;
    svc.create_key(&key_loc("apps/a/x"), true).await.unwrap();
    force_row(&db, "apps/a/x", "deleted", None).await;
    svc.create_key(&key_loc("docs/a"), false).await.unwrap();
    let err = svc
        .create_key(&key_loc("apps/a/x"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "{err:?}"
    );
}

#[tokio::test]
async fn secrets_keys_have_their_own_cap_and_do_not_count_per_network() {
    let db = fresh_db().await;
    let svc = make_service(db.clone())
        .with_key_cap_per_network(1)
        .with_key_cap_secrets(2);
    create_network(&svc).await;
    svc.create_key(&key_loc("docs/a"), false).await.unwrap();
    // The per-network cap is full; keys at or under `secrets` still fit.
    svc.create_key(&key_loc("secrets/a"), true).await.unwrap();
    svc.create_key(&key_loc("secrets/b/deep"), true)
        .await
        .unwrap();
    for (path, deletable) in [("secrets", true), ("secrets/c", true), ("docs/b", false)] {
        let err = svc.create_key(&key_loc(path), deletable).await.unwrap_err();
        assert!(
            matches!(err, EncryptionServiceError::KeyLimitExceeded),
            "{path}: {err:?}"
        );
    }
    // A deleted secrets key stops counting; its reinstall is checked again.
    force_row(&db, "secrets/a", "deleted", None).await;
    svc.create_key(&key_loc("secrets/c"), true).await.unwrap();
    let err = svc
        .create_key(&key_loc("secrets/a"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "{err:?}"
    );
}

#[tokio::test]
async fn the_secrets_cap_matches_the_segment_byte_for_byte() {
    let svc = make_service(fresh_db().await)
        .with_key_cap_per_network(2)
        .with_key_cap_secrets(1);
    create_network(&svc).await;
    svc.create_key(&key_loc("secrets"), true).await.unwrap();
    // Paths that only share leading bytes with `secrets` count per network.
    svc.create_key(&key_loc("secretsx/a"), false).await.unwrap();
    svc.create_key(&key_loc("secrets_/a"), false).await.unwrap();
    let err = svc.create_key(&key_loc("docs/a"), false).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "{err:?}"
    );
    let err = svc
        .create_key(&key_loc("secrets/a"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "{err:?}"
    );
}

#[tokio::test]
async fn app_secrets_count_against_the_app_prefix_and_the_network_not_the_secrets_cap() {
    let svc = make_service(fresh_db().await)
        .with_key_cap_per_network(2)
        .with_key_cap_per_app_prefix(1)
        .with_key_cap_secrets(1);
    create_network(&svc).await;
    svc.create_key(&key_loc("secrets/x"), true).await.unwrap();
    // The secrets cap is full; an app's own `secrets/` keys do not use it.
    svc.create_key(&key_loc("apps/a/secrets/x"), true)
        .await
        .unwrap();
    let err = svc
        .create_key(&key_loc("apps/a/secrets/y"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "app prefix: {err:?}"
    );
    svc.create_key(&key_loc("docs/a"), false).await.unwrap();
    let err = svc
        .create_key(&key_loc("apps/b/secrets/x"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "per network: {err:?}"
    );
}

#[tokio::test]
async fn startup_check_finds_rows_under_apps_that_are_not_deletable() {
    let (db, svc) = service_with_network().await;
    svc.create_key(&key_loc("docs/a"), false).await.unwrap();
    svc.create_key(&key_loc("appsx/y"), false).await.unwrap();
    svc.create_key(&key_loc("apps/foo/x"), true).await.unwrap();
    ensure_no_deterministic_app_keys(&db).await.unwrap();

    insert_raw_row(&db, "apps/foo/old", "deterministic", None).await;
    insert_raw_row(&db, "apps", "deterministic", None).await;
    let err = ensure_no_deterministic_app_keys(&db).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::StrayAppKeyRows(2)),
        "{err:?}"
    );
    assert!(err.to_string().contains("SELECT network_id, key_path"));
}

// PostgreSQL-backed; CI-only. Concurrent creates on one deleted app key
// reinstall it exactly once.
#[tokio::test]
async fn postgres_concurrent_reinstall_creates_bump_the_version_once() {
    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_concurrent_reinstall_creates_bump_the_version_once",
        None,
    )
    .await
    else {
        return;
    };
    let db = fixture.connect(8).await;
    let svc = Arc::new(make_service(db.clone()));
    create_network(&svc).await;
    deleted_app_key(&db, &svc, "apps/foo/x").await;

    let results = futures::future::join_all((0..8).map(|_| {
        let svc = svc.clone();
        async move { svc.create_key(&key_loc("apps/foo/x"), true).await }
    }))
    .await;
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results
        .iter()
        .filter_map(|r| r.as_ref().err())
        .all(|e| matches!(e, EncryptionServiceError::KeyExists)));
    assert_eq!(key_row(&db, "apps/foo/x").await.key_version, 2);
}

// PostgreSQL-backed; CI-only. Block, unblock and create hold the network row
// lock, so a lock held elsewhere stalls them and they release it when done.
#[tokio::test]
async fn postgres_block_and_unblock_take_and_release_the_network_row_lock() {
    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_block_and_unblock_take_and_release_the_network_row_lock",
        None,
    )
    .await
    else {
        return;
    };
    const LOCK: &str = "SELECT 1 FROM encryption_network FOR UPDATE NOWAIT";
    let db = fixture.connect(4).await;
    let svc = Arc::new(make_service(db.clone()));
    create_network(&svc).await;
    svc.create_key(&key_loc("apps/foo/x"), true).await.unwrap();

    svc.block_key(&key_loc("apps/foo/x")).await.unwrap();
    fixture
        .execute_blocking(LOCK)
        .expect("block releases the network row lock");
    svc.unblock_key(&key_loc("apps/foo/x")).await.unwrap();
    fixture
        .execute_blocking(LOCK)
        .expect("unblock releases the network row lock");
    let err = svc
        .block_key(&key_loc("apps/foo/missing"))
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyNotFound));
    fixture
        .execute_blocking(LOCK)
        .expect("a refused block releases the network row lock");

    let results = futures::future::join_all((0..8).map(|i| {
        let svc = svc.clone();
        async move {
            if i % 2 == 0 {
                svc.block_key(&key_loc("apps/foo/x")).await
            } else {
                svc.unblock_key(&key_loc("apps/foo/x")).await
            }
        }
    }))
    .await;
    assert!(results.iter().all(|r| r.is_ok()));
}

#[tokio::test]
async fn per_app_prefix_cap_ignores_keys_of_an_app_id_that_extends_it() {
    let svc = make_service(fresh_db().await).with_key_cap_per_app_prefix(2);
    create_network(&svc).await;
    svc.create_key(&key_loc("apps/ab/x"), true).await.unwrap();
    svc.create_key(&key_loc("apps/ab/y"), true).await.unwrap();
    svc.create_key(&key_loc("apps/ab.c/x"), true).await.unwrap();
    svc.create_key(&key_loc("apps/a/x"), true).await.unwrap();
    svc.create_key(&key_loc("apps/a/y"), true).await.unwrap();
    let err = svc
        .create_key(&key_loc("apps/a/z"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyLimitExceeded),
        "{err:?}"
    );
}

// `apps/` keys through the release guard and the key lifecycle.

/// A decrypt request for `body_path` at `version` carrying `key_public` as the
/// wrapping key, authorized by a capability on `capability_loc`.
async fn app_decrypt(
    svc: &EncryptionService,
    key_public: &[u8],
    capability_loc: &KeyLocation,
    body_path: &str,
    version: i64,
) -> Result<(), EncryptionServiceError> {
    let net = network_id();
    let ctx = make_client_request(key_public);
    let (_, body_value) = key_body(&ctx, &net, body_path, version);
    let invocation = key_invocation(
        capability_loc,
        key_facts(&ctx, &net, &body_value, body_path, version),
    );
    let target = DecryptTarget::from_resource(&canonical_key_urn(capability_loc)).unwrap();
    svc.decrypt_authorized(&target, &invocation, &body_value)
        .await
        .map(|_| ())
}

#[tokio::test]
async fn app_key_decrypt_round_trip_returns_rewrapped_key_at_its_version() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let net = network_id();
    let loc = key_loc("apps/foo/alpha");
    let key = svc.create_key(&loc, true).await.unwrap();
    let ctx = make_client_request(&key.public_encryption_key);
    let (_, body_value) = key_body(&ctx, &net, "apps/foo/alpha", 1);
    let invocation = key_invocation(
        &loc,
        key_facts(&ctx, &net, &body_value, "apps/foo/alpha", 1),
    );
    let target = DecryptTarget::from_resource(&canonical_key_urn(&loc)).unwrap();
    let verified = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap();
    assert_eq!(verified.response.key_version, 1);
    let rewrapped = STANDARD
        .decode(&verified.response.wrapped_key)
        .expect("base64 wrapped key");
    assert_eq!(
        unwrap_with_secret(&ctx.receiver_secret, &rewrapped),
        ctx.symmetric
    );
}

#[tokio::test]
async fn app_key_decrypt_refuses_body_key_path_mismatch_and_sibling_capability() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let alpha = key_loc("apps/foo/alpha");
    let beta = key_loc("apps/foo/beta");
    let key = svc.create_key(&alpha, true).await.unwrap();
    svc.create_key(&beta, true).await.unwrap();
    let public = key.public_encryption_key;
    let err = app_decrypt(&svc, &public, &alpha, "apps/foo/beta", 1)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyPathInvalid(_)),
        "{err:?}"
    );
    // The request names alpha while the invocation's capability is on beta.
    let net = network_id();
    let ctx = make_client_request(&public);
    let (_, body_value) = key_body(&ctx, &net, "apps/foo/alpha", 1);
    let invocation = key_invocation(
        &beta,
        key_facts(&ctx, &net, &body_value, "apps/foo/alpha", 1),
    );
    let target = DecryptTarget::from_resource(&canonical_key_urn(&alpha)).unwrap();
    let err = svc
        .decrypt_authorized(&target, &invocation, &body_value)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::Unauthorized),
        "{err:?}"
    );
}

#[tokio::test]
async fn app_key_decrypt_refuses_blocked_missing_and_other_version() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let loc = key_loc("apps/foo/alpha");
    let key = svc.create_key(&loc, true).await.unwrap();
    let public = key.public_encryption_key;
    let err = app_decrypt(&svc, &public, &loc, "apps/foo/alpha", 2)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyDeleted), "{err:?}");

    svc.block_key(&loc).await.unwrap();
    let err = app_decrypt(&svc, &public, &loc, "apps/foo/alpha", 1)
        .await
        .unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyBlocked), "{err:?}");
    svc.unblock_key(&loc).await.unwrap();
    app_decrypt(&svc, &public, &loc, "apps/foo/alpha", 1)
        .await
        .expect("an unblocked key decrypts");

    let missing = key_loc("apps/foo/missing");
    let err = app_decrypt(&svc, &public, &missing, "apps/foo/missing", 1)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyNotFound),
        "{err:?}"
    );
}

#[tokio::test]
async fn unwrap_named_key_refuses_blocked_and_missing_app_keys() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let loc = key_loc("apps/foo/alpha");
    let key = svc.create_key(&loc, true).await.unwrap();
    let wrapped = wrap_to_public_key(&key.public_encryption_key, &[0x5Au8; 32]).unwrap();
    svc.block_key(&loc).await.unwrap();
    let err = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyBlocked), "{err:?}");
    let err = svc
        .unwrap_named_key(&key_loc("apps/foo/missing"), &wrapped, 1)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyNotFound),
        "{err:?}"
    );
}

#[tokio::test]
async fn app_keys_need_an_existing_active_network() {
    let svc = make_service(fresh_db().await);
    let loc = key_loc("apps/foo/alpha");
    let err = svc.create_key(&loc, true).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::NetworkNotFound),
        "{err:?}"
    );

    create_network(&svc).await;
    let key = svc.create_key(&loc, true).await.unwrap();
    let wrapped = wrap_to_public_key(&key.public_encryption_key, &[0x5Au8; 32]).unwrap();
    svc.revoke_network(&network_id()).await.unwrap();
    let err = svc
        .create_key(&key_loc("apps/foo/beta"), true)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, EncryptionServiceError::NetworkNotActive(s) if s == "revoked"),
        "{err:?}"
    );
    let err = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap_err();
    assert!(
        matches!(&err, EncryptionServiceError::NetworkNotActive(s) if s == "revoked"),
        "{err:?}"
    );
}

#[tokio::test]
async fn unknown_stored_state_on_an_app_key_is_a_corrupt_row() {
    let (db, svc) = service_with_network().await;
    let loc = key_loc("apps/foo/alpha");
    let key = svc.create_key(&loc, true).await.unwrap();
    let wrapped = wrap_to_public_key(&key.public_encryption_key, &[0x5Au8; 32]).unwrap();
    let seed = key_row(&db, "apps/foo/alpha").await.sealed_seed;
    force_row(&db, "apps/foo/alpha", "retired", seed).await;
    for result in [
        svc.unwrap_named_key(&loc, &wrapped, 1).await.map(|_| ()),
        svc.describe_key(&loc).await.map(|_| ()),
        svc.block_key(&loc).await.map(|_| ()),
        svc.unblock_key(&loc).await.map(|_| ()),
        svc.create_key(&loc, true).await.map(|_| ()),
    ] {
        assert!(
            matches!(result, Err(EncryptionServiceError::CorruptKeyRow)),
            "{result:?}"
        );
    }
}

// PostgreSQL-backed; CI-only. Block, unblock and create wait for the network
// row lock: with a transaction on a second pool holding it, each operation is
// still pending after 800 ms and completes once the lock is released.
#[tokio::test]
async fn postgres_key_writes_wait_for_the_network_row_lock() {
    use sea_orm::{ConnectionTrait, TransactionTrait};
    use std::time::Duration;

    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_key_writes_wait_for_the_network_row_lock",
        None,
    )
    .await
    else {
        return;
    };
    let db = fixture.connect(4).await;
    let holder_pool = fixture.connect(1).await;
    let svc = Arc::new(make_service(db.clone()));
    create_network(&svc).await;
    svc.create_key(&key_loc("apps/foo/x"), true).await.unwrap();
    svc.create_key(&key_loc("apps/foo/gone"), true)
        .await
        .unwrap();
    force_row(&db, "apps/foo/gone", "deleted", None).await;

    for operation in ["block", "unblock", "create", "reinstall"] {
        let lock = holder_pool.begin().await.unwrap();
        lock.execute_unprepared("SELECT 1 FROM encryption_network FOR UPDATE")
            .await
            .unwrap();
        let pending = {
            let svc = svc.clone();
            tokio::spawn(async move {
                match operation {
                    "block" => svc.block_key(&key_loc("apps/foo/x")).await,
                    "unblock" => svc.unblock_key(&key_loc("apps/foo/x")).await,
                    "create" => svc.create_key(&key_loc("apps/foo/new"), true).await,
                    _ => svc.create_key(&key_loc("apps/foo/gone"), true).await,
                }
            })
        };
        let mut pending = pending;
        assert!(
            tokio::time::timeout(Duration::from_millis(800), &mut pending)
                .await
                .is_err(),
            "{operation} finished while the network row lock was held"
        );
        lock.commit().await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(20), pending)
            .await
            .unwrap_or_else(|_| panic!("{operation} did not finish after the lock was released"))
            .unwrap();
        result.unwrap_or_else(|e| panic!("{operation}: {e}"));
    }
}

#[tokio::test]
async fn plaintext_stored_network_secret_is_refused() {
    use crate::models::encryption_network;
    let db = fresh_db().await;
    let svc = make_service(db.clone());
    create_network(&svc).await;
    let net = network_id();
    let secret = X25519StaticSecret::from([7u8; 32]);
    let mut row: encryption_network::ActiveModel =
        encryption_network::Entity::find_by_id(net.to_string())
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .into();
    row.public_key = Set(PublicKey::from(&secret).as_bytes().to_vec());
    row.sealed_private_key = Set(Some(secret.as_bytes().to_vec()));
    row.update(&db).await.unwrap();
    let ctx = make_client_request(PublicKey::from(&secret).as_bytes());
    let (_, body) = build_body(&ctx, &net);
    let invocation = build_invocation(&net, &body, &ctx, |_| {});
    assert!(matches!(
        svc.decrypt(&net, &invocation, &body).await,
        Err(EncryptionServiceError::Backend(
            super::backend::KeyBackendError::SealedKeyUnreadable
        ))
    ));
}

#[tokio::test]
async fn wrap_versions_are_independent_on_native_root_and_named_decrypt() {
    use super::backend::{
        open_wrapped_key, wrap_to_public_key_with_context, KeyWrapContext, KeyWrapPurpose,
        KeyWrapVersion,
    };
    for (writer_v2, require_v2) in [(false, false), (true, false), (false, true), (true, true)] {
        for incoming in [KeyWrapVersion::V1, KeyWrapVersion::V2] {
            for path in ["", "docs/alpha", "apps/notes/alpha"] {
                let svc = make_service(fresh_db().await)
                    .with_key_wrap_v2(writer_v2)
                    .with_key_wrap_require_v2(require_v2);
                create_network(&svc).await;
                let net = network_id();
                let public = if path.is_empty() {
                    svc.get_network(&net).await.unwrap().public_encryption_key
                } else {
                    svc.create_key(&key_loc(path), path.starts_with("apps/"))
                        .await
                        .unwrap()
                        .public_encryption_key
                };
                assert_eq!(
                    svc.get_network(&net).await.unwrap().alg,
                    ALG_X25519_AES256GCM
                );
                let network = net.to_string();
                let metadata = BTreeMap::from([("contentType".into(), "text/plain".into())]);
                let context = KeyWrapContext {
                    purpose: KeyWrapPurpose::NetworkKey,
                    network_id: &network,
                    key_path: path,
                    key_version: 1,
                    metadata: Some(&metadata),
                };
                let mut ctx = make_client_request(&public);
                ctx.wrapped_key =
                    wrap_to_public_key_with_context(&public, &ctx.symmetric, &context, incoming)
                        .unwrap();
                let (mut body, _) = build_body(&ctx, &net);
                body.alg = incoming.alg().to_string();
                body.key_path = (!path.is_empty()).then(|| path.to_string());
                let body_value = serde_json::to_value(&body).unwrap();
                let facts = serde_json::to_value(DecryptFacts {
                    ty: DECRYPT_REQUEST_TYPE.into(),
                    target_node: NODE_DID.into(),
                    network_id: net.clone(),
                    body_hash: canonical_hash(&body_value),
                    encrypted_symmetric_key_hash: body.encrypted_symmetric_key_hash.clone(),
                    receiver_public_key_hash: body.receiver_public_key_hash.clone(),
                    alg: body.alg.clone(),
                    key_version: 1,
                    key_path: body.key_path.clone(),
                })
                .unwrap();
                let target = if path.is_empty() {
                    DecryptTarget::Root(net.clone())
                } else {
                    DecryptTarget::from_resource(&canonical_key_urn(&key_loc(path))).unwrap()
                };
                let resource = if path.is_empty() {
                    network.clone()
                } else {
                    canonical_key_urn(&key_loc(path))
                };
                let invocation =
                    build_session_invocation_for(&resource, DECRYPT_ACTION, vec![facts], NODE_DID);
                let preflight = svc
                    .validate_authorized_decrypt_request(&target, &invocation, &body_value)
                    .await;
                if require_v2 && incoming == KeyWrapVersion::V1 {
                    assert!(matches!(
                        preflight,
                        Err(EncryptionServiceError::KeyUnwrapFailed(_))
                    ));
                } else {
                    preflight.unwrap();
                }
                let result = svc
                    .decrypt_authorized(&target, &invocation, &body_value)
                    .await;
                if require_v2 && incoming == KeyWrapVersion::V1 {
                    assert!(matches!(
                        result,
                        Err(EncryptionServiceError::KeyUnwrapFailed(_))
                    ));
                    continue;
                }
                let response = result.unwrap().response;
                let output_version = if writer_v2 {
                    KeyWrapVersion::V2
                } else {
                    KeyWrapVersion::V1
                };
                assert_eq!(response.alg, output_version.alg());
                let empty = BTreeMap::new();
                let expected = KeyWrapContext {
                    purpose: KeyWrapPurpose::ReceiverKey,
                    metadata: Some(&empty),
                    ..context
                };
                assert_eq!(
                    open_wrapped_key(
                        &ctx.receiver_secret,
                        &STANDARD.decode(response.wrapped_key).unwrap(),
                        &expected
                    )
                    .unwrap(),
                    ctx.symmetric,
                );
            }
        }
    }
}

#[tokio::test]
async fn standalone_decrypt_reads_both_versions_and_uses_writer_flag() {
    use super::backend::{
        open_wrapped_key, wrap_to_public_key_with_context, KeyWrapContext, KeyWrapPurpose,
        KeyWrapVersion,
    };
    for (writer_v2, require_v2) in [(false, false), (true, false), (false, true), (true, true)] {
        for incoming in [KeyWrapVersion::V1, KeyWrapVersion::V2] {
            let svc = make_service(fresh_db().await)
                .with_key_wrap_v2(writer_v2)
                .with_key_wrap_require_v2(require_v2);
            create_network(&svc).await;
            let net = network_id();
            let public = svc.get_network(&net).await.unwrap().public_encryption_key;
            let network = net.to_string();
            let empty = BTreeMap::new();
            let context = KeyWrapContext {
                purpose: KeyWrapPurpose::NetworkKey,
                network_id: &network,
                key_path: "",
                key_version: 1,
                metadata: Some(&empty),
            };
            let mut ctx = make_client_request(&public);
            ctx.wrapped_key =
                wrap_to_public_key_with_context(&public, &ctx.symmetric, &context, incoming)
                    .unwrap();
            let (mut body, _) = build_body(&ctx, &net);
            body.alg = incoming.alg().into();
            let body_value = serde_json::to_value(body).unwrap();
            let inv = build_invocation(&net, &body_value, &ctx, |inv| {
                inv.facts.alg = incoming.alg().into()
            });
            let result = svc.decrypt(&net, &inv, &body_value).await;
            if require_v2 && incoming == KeyWrapVersion::V1 {
                assert!(matches!(
                    result,
                    Err(EncryptionServiceError::KeyUnwrapFailed(_))
                ));
                continue;
            }
            let response = result.unwrap().response;
            assert_eq!(
                response.alg,
                if writer_v2 {
                    KeyWrapVersion::V2.alg()
                } else {
                    KeyWrapVersion::V1.alg()
                }
            );
            let expected = KeyWrapContext {
                purpose: KeyWrapPurpose::ReceiverKey,
                ..context
            };
            assert_eq!(
                open_wrapped_key(
                    &ctx.receiver_secret,
                    &STANDARD.decode(response.wrapped_key).unwrap(),
                    &expected
                )
                .unwrap(),
                ctx.symmetric
            );
        }
    }
}

#[tokio::test]
async fn native_decrypt_checks_wrap_context_and_outer_algorithm() {
    use super::backend::{
        wrap_to_public_key_with_context, KeyWrapContext, KeyWrapPurpose, KeyWrapVersion,
    };
    for path in ["", "docs/alpha", "apps/notes/alpha"] {
        for mismatch in [
            "network",
            "path",
            "version",
            "purpose",
            "algorithm",
            "algorithm-v1",
        ] {
            let svc = make_service(fresh_db().await);
            create_network(&svc).await;
            let net = network_id();
            let network = net.to_string();
            let public = if path.is_empty() {
                svc.get_network(&net).await.unwrap().public_encryption_key
            } else {
                svc.create_key(&key_loc(path), path.starts_with("apps/"))
                    .await
                    .unwrap()
                    .public_encryption_key
            };
            let context = KeyWrapContext {
                purpose: if mismatch == "purpose" {
                    KeyWrapPurpose::ReceiverKey
                } else {
                    KeyWrapPurpose::NetworkKey
                },
                network_id: if mismatch == "network" {
                    "urn:tinycloud:encryption:did:key:z6Mk:other"
                } else {
                    &network
                },
                key_path: if mismatch == "path" {
                    "docs/beta"
                } else {
                    path
                },
                key_version: if mismatch == "version" { 2 } else { 1 },
                metadata: None,
            };
            let mut ctx = make_client_request(&public);
            let incoming = if mismatch == "algorithm-v1" {
                KeyWrapVersion::V1
            } else {
                KeyWrapVersion::V2
            };
            ctx.wrapped_key =
                wrap_to_public_key_with_context(&public, &ctx.symmetric, &context, incoming)
                    .unwrap();
            let (mut body, _) = build_body(&ctx, &net);
            body.key_path = (!path.is_empty()).then(|| path.to_string());
            body.alg = if mismatch == "algorithm" {
                KeyWrapVersion::V1
            } else {
                KeyWrapVersion::V2
            }
            .alg()
            .into();
            let body_value = serde_json::to_value(&body).unwrap();
            let facts = serde_json::to_value(DecryptFacts {
                ty: DECRYPT_REQUEST_TYPE.into(),
                target_node: NODE_DID.into(),
                network_id: net.clone(),
                body_hash: canonical_hash(&body_value),
                encrypted_symmetric_key_hash: body.encrypted_symmetric_key_hash.clone(),
                receiver_public_key_hash: body.receiver_public_key_hash.clone(),
                alg: body.alg.clone(),
                key_version: 1,
                key_path: body.key_path.clone(),
            })
            .unwrap();
            let resource = if path.is_empty() {
                network.clone()
            } else {
                canonical_key_urn(&key_loc(path))
            };
            let target = DecryptTarget::from_resource(&resource).unwrap();
            let invocation =
                build_session_invocation_for(&resource, DECRYPT_ACTION, vec![facts], NODE_DID);
            assert!(
                svc.decrypt_authorized(&target, &invocation, &body_value)
                    .await
                    .is_err(),
                "{path}: {mismatch}"
            );
        }
    }
}

// Secret keys (paths under `secrets/`) are seeded deletable keys (TC-3798).

/// Create, read and open a secret key on `db`, and check that the public GET
/// never derives one.
async fn assert_secret_keys_are_seeded(db: &DatabaseConnection, svc: &EncryptionService) {
    let loc = key_loc("secrets/x");
    let err = svc.create_key(&loc, false).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyPathInvalid(_)),
        "{err:?}"
    );
    let created = svc.create_key(&loc, true).await.unwrap();
    assert_eq!(created.kind, "deletable");
    assert_eq!(created.state, KeyState::Active);
    assert_eq!(created.key_version, 1);
    assert!(key_row(db, "secrets/x").await.sealed_seed.is_some());
    assert_eq!(svc.describe_key(&loc).await.unwrap(), created);

    let wrapped = wrap_to_public_key(&created.public_encryption_key, &[9u8; 32]).unwrap();
    let (version, opened) = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap();
    assert_eq!((version, opened), (1, vec![9u8; 32]));

    // Two secrets never share a seed.
    svc.create_key(&key_loc("secrets/y"), true).await.unwrap();
    assert_ne!(
        key_row(db, "secrets/y").await.sealed_seed,
        key_row(db, "secrets/x").await.sealed_seed
    );

    for path in [
        "secrets/x",
        "secrets/missing",
        "secrets/scoped/acme/token",
        "secrets",
    ] {
        let err = svc.public_key(&key_loc(path)).await.unwrap_err();
        assert!(
            matches!(err, EncryptionServiceError::KeyNotFound),
            "{path}: {err:?}"
        );
    }
    // A first segment that only starts with `secrets` is deterministic.
    let other = svc.create_key(&key_loc("secretsx/y"), false).await.unwrap();
    assert_eq!(other.kind, "deterministic");
    assert!(svc.public_key(&key_loc("secretsx/y")).await.is_ok());
}

/// The startup check on `db`: rows under `secrets/` (or at `secrets`) that
/// are not deletable are counted; other rows are not.
async fn assert_startup_check_finds_stray_secret_rows(db: &DatabaseConnection) {
    ensure_no_deterministic_app_keys(db).await.unwrap();
    insert_raw_row(db, "secretsx/z", "deterministic", None).await;
    ensure_no_deterministic_app_keys(db).await.unwrap();

    insert_raw_row(db, "secrets/old", "deterministic", None).await;
    insert_raw_row(db, "secrets", "deterministic", None).await;
    let err = ensure_no_deterministic_app_keys(db).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::StraySecretKeyRows(2)),
        "{err:?}"
    );
    assert!(err
        .to_string()
        .starts_with("2 key rows under secrets/ are not deletable keys"));
    assert!(err.to_string().contains("SELECT network_id, key_path"));
}

#[tokio::test]
async fn secret_key_is_deletable_seeded_and_never_derived_by_the_public_get() {
    let (db, svc) = service_with_network().await;
    assert_secret_keys_are_seeded(&db, &svc).await;
}

#[tokio::test]
async fn startup_check_finds_rows_under_secrets_that_are_not_deletable() {
    let (db, svc) = service_with_network().await;
    svc.create_key(&key_loc("secrets/x"), true).await.unwrap();
    assert_startup_check_finds_stray_secret_rows(&db).await;
}

#[tokio::test]
async fn startup_check_reports_rows_under_apps_before_rows_under_secrets() {
    let (db, _) = service_with_network().await;
    insert_raw_row(&db, "secrets/old", "deterministic", None).await;
    insert_raw_row(&db, "apps/foo/old", "deterministic", None).await;
    let err = ensure_no_deterministic_app_keys(&db).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::StrayAppKeyRows(1)),
        "{err:?}"
    );
}

#[tokio::test]
async fn deleted_secret_key_refuses_old_ciphertext_and_is_reinstalled_by_create() {
    let (db, svc) = service_with_network().await;
    let loc = key_loc("secrets/x");
    let first = svc.create_key(&loc, true).await.unwrap();
    force_row(&db, "secrets/x", "deleted", None).await;
    let wrapped = wrap_to_public_key(&first.public_encryption_key, &[1u8; 32]).unwrap();
    let err = svc.unwrap_named_key(&loc, &wrapped, 1).await.unwrap_err();
    assert!(matches!(err, EncryptionServiceError::KeyDeleted), "{err:?}");
    let again = svc.create_key(&loc, true).await.unwrap();
    assert_eq!((again.key_version, again.state), (2, KeyState::Active));
    assert_ne!(again.public_encryption_key, first.public_encryption_key);
}

#[tokio::test]
async fn biometrics_key_is_deletable_seeded_isolated_and_reinstalls_on_create() {
    let (db, svc) = service_with_network().await;
    let loc = key_loc("biometrics/voiceprint/v1");
    let err = svc.create_key(&loc, false).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::KeyPathInvalid(_)),
        "{err:?}"
    );
    let created = svc.create_key(&loc, true).await.unwrap();
    assert_eq!(created.kind, "deletable");
    assert_eq!(created.state, KeyState::Active);
    assert_eq!(created.key_version, 1);
    assert!(key_row(&db, "biometrics/voiceprint/v1")
        .await
        .sealed_seed
        .is_some());
    assert_eq!(svc.describe_key(&loc).await.unwrap(), created);

    // Public unauthenticated GET always returns key_not_found for biometrics/ paths.
    for path in [
        "biometrics/voiceprint/v1",
        "biometrics/missing",
        "biometrics",
    ] {
        let err = svc.public_key(&key_loc(path)).await.unwrap_err();
        assert!(
            matches!(err, EncryptionServiceError::KeyNotFound),
            "{path}: {err:?}"
        );
    }

    // Sibling path starting with `biometricsx` stays deterministic.
    let other = svc
        .create_key(&key_loc("biometricsx/v1"), false)
        .await
        .unwrap();
    assert_eq!(other.kind, "deterministic");
    assert!(svc.public_key(&key_loc("biometricsx/v1")).await.is_ok());

    // Deleted biometrics key refuses v1 ciphertext and reinstalls at version 2 with fresh seed.
    let wrapped_v1 = wrap_to_public_key(&created.public_encryption_key, &[7u8; 32]).unwrap();
    assert_eq!(
        svc.unwrap_named_key(&loc, &wrapped_v1, 1).await.unwrap(),
        (1, vec![7u8; 32])
    );
    force_row(&db, "biometrics/voiceprint/v1", "deleted", None).await;
    assert!(matches!(
        svc.unwrap_named_key(&loc, &wrapped_v1, 1)
            .await
            .unwrap_err(),
        EncryptionServiceError::KeyDeleted
    ));
    let reinstalled = svc.create_key(&loc, true).await.unwrap();
    assert_eq!(
        (reinstalled.key_version, reinstalled.state),
        (2, KeyState::Active)
    );
    assert_ne!(
        reinstalled.public_encryption_key,
        created.public_encryption_key
    );
    assert!(matches!(
        svc.unwrap_named_key(&loc, &wrapped_v1, 1)
            .await
            .unwrap_err(),
        EncryptionServiceError::KeyDeleted
    ));
    let wrapped_v2 = wrap_to_public_key(&reinstalled.public_encryption_key, &[8u8; 32]).unwrap();
    assert_eq!(
        svc.unwrap_named_key(&loc, &wrapped_v2, 2).await.unwrap(),
        (2, vec![8u8; 32])
    );

    // Startup check detects stray non-deletable biometrics rows.
    ensure_no_deterministic_app_keys(&db).await.unwrap();
    insert_raw_row(&db, "biometrics/old", "deterministic", None).await;
    let err = ensure_no_deterministic_app_keys(&db).await.unwrap_err();
    assert!(
        matches!(err, EncryptionServiceError::StrayBiometricsKeyRows(1)),
        "{err:?}"
    );
    assert!(err
        .to_string()
        .starts_with("1 key rows under biometrics/ are not deletable keys"));
}

// PostgreSQL-backed; CI-only. Secret keys are seeded and the startup check
// finds stray rows under `secrets/`, as on SQLite.
#[tokio::test]
async fn postgres_secret_keys_are_seeded_and_stray_rows_stop_the_start() {
    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_secret_keys_are_seeded_and_stray_rows_stop_the_start",
        None,
    )
    .await
    else {
        return;
    };
    let db = fixture.connect(4).await;
    let svc = make_service(db.clone());
    create_network(&svc).await;
    assert_secret_keys_are_seeded(&db, &svc).await;
    assert_startup_check_finds_stray_secret_rows(&db).await;
}

// `path_starts_with` treats its prefix as a directory, so a sibling that only
// shares leading characters is never selected, whether or not the caller
// wrote the trailing `/`. Runs in release builds too.
async fn assert_path_starts_with_matches_directories(db: &DatabaseConnection) {
    use crate::encryption_network::keys::path_starts_with;
    use sea_orm::QueryFilter;

    let svc = make_service(db.clone());
    create_network(&svc).await;
    for path in ["apps/ab/x", "apps/abc/x", "secrets/s", "secretsx/y"] {
        svc.create_key(
            &key_loc(path),
            path.starts_with("apps/") || path.starts_with("secrets/"),
        )
        .await
        .unwrap();
    }
    let select = |prefix: &'static str| {
        let db = db.clone();
        async move {
            let mut paths: Vec<String> = encryption_network_key::Entity::find()
                .filter(path_starts_with(prefix))
                .all(&db)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.key_path)
                .collect();
            paths.sort();
            paths
        }
    };
    for prefix in ["apps/ab", "apps/ab/"] {
        assert_eq!(select(prefix).await, ["apps/ab/x"], "{prefix}");
    }
    for prefix in ["apps/abc", "apps/abc/"] {
        assert_eq!(select(prefix).await, ["apps/abc/x"], "{prefix}");
    }
    for prefix in ["secrets", "secrets/"] {
        assert_eq!(select(prefix).await, ["secrets/s"], "{prefix}");
    }
    assert!(select("apps/a").await.is_empty());
}

#[tokio::test]
async fn path_starts_with_matches_directories_not_siblings() {
    assert_path_starts_with_matches_directories(&fresh_db().await).await;
}

// PostgreSQL-backed; CI-only.
#[tokio::test]
async fn postgres_path_starts_with_matches_directories_not_siblings() {
    let Some(fixture) = PostgresTestSchema::migrated_through(
        "postgres_path_starts_with_matches_directories_not_siblings",
        None,
    )
    .await
    else {
        return;
    };
    assert_path_starts_with_matches_directories(&fixture.connect(4).await).await;
}

// Key wrap v3 (hybrid X25519 + ML-KEM-768): the network ML-KEM half, its
// descriptor field and v3 decrypt on both decrypt routes.

/// A v3 seal to the network's two public keys, as a client makes it.
fn seal_v3_to(
    descriptor: &crate::encryption_network::types::NetworkDescriptor,
    kem_public: &[u8],
    symmetric: &[u8],
    context: &KeyWrapContext<'_>,
) -> Vec<u8> {
    use super::backend::{wrap_v3_with_material, V3SealMaterial};
    use rand::RngCore;
    let (mut salt, mut nonce, mut message) = ([0u8; 32], [0u8; 12], [0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    rand::rngs::OsRng.fill_bytes(&mut message);
    let ephemeral = X25519StaticSecret::random_from_rng(rand::rngs::OsRng);
    wrap_v3_with_material(
        &descriptor.public_encryption_key,
        kem_public,
        symmetric,
        context,
        &V3SealMaterial {
            ephemeral: &ephemeral,
            salt: &salt,
            nonce: &nonce,
            kem_message: &message,
        },
    )
    .unwrap()
}

#[tokio::test]
async fn network_kem_is_on_by_default_and_the_backfill_gives_older_networks_one() {
    use crate::models::{encryption_ceremony, encryption_network};
    use sea_orm::{ColumnTrait, QueryFilter};
    let db = fresh_db().await;
    // A network created with the half switched off has none.
    let plain_svc = make_service(db.clone()).with_network_kem(false);
    create_network(&plain_svc).await;
    let net = network_id();
    let plain = plain_svc.get_network(&net).await.unwrap();
    assert_eq!(plain.public_kem_key, None);
    let json = serde_json::to_value(&plain).unwrap();
    for field in ["publicKemKey", "publicKemKeyHash", "keyAttestation"] {
        assert!(json.get(field).is_none(), "{field}");
        assert!(serde_json::to_value(WellKnownRecord::from(&plain))
            .unwrap()
            .get(field)
            .is_none());
    }
    let row = encryption_network::Entity::find_by_id(net.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.public_kem_key, row.sealed_kem_seed), (None, None));

    // The default service gives a new network a half; an existing one keeps
    // none until the backfill runs.
    let kem_svc = make_service(db.clone());
    assert_eq!(
        kem_svc.get_network(&net).await.unwrap().public_kem_key,
        None
    );
    let created = kem_svc
        .create_one_of_one_network(CreateNetworkRequest {
            name: "hybrid".to_string(),
            owner_did: owner_did(),
            threshold: Threshold::one_of_one(),
        })
        .await
        .unwrap();
    let kem_public = created
        .public_kem_key
        .clone()
        .expect("new network has a half");
    assert_eq!(kem_public.len(), 1184);
    let hybrid = NetworkId::new(owner_did(), "hybrid".to_string()).unwrap();
    let read = kem_svc.get_network(&hybrid).await.unwrap();
    assert_eq!(read.public_kem_key.as_deref(), Some(kem_public.as_slice()));
    assert_eq!(read.public_kem_key_hash, Some(hash_hex(&kem_public)));
    let attestation = read.key_attestation.clone().expect("attested");
    assert_eq!(attestation.network_id, hybrid.to_string());
    assert_eq!(attestation.key_path, None);
    assert_eq!(attestation.public_kem_key_hash, hash_hex(&kem_public));
    assert_eq!(
        attestation.public_encryption_key_hash,
        hash_hex(&read.public_encryption_key)
    );
    assert_eq!(read.alg, ALG_X25519_AES256GCM);
    let json = serde_json::to_value(&read).unwrap();
    assert_eq!(json["publicKemKey"], STANDARD.encode(&kem_public));
    assert_eq!(json["publicKemKeyHash"], hash_hex(&kem_public));
    let well_known = serde_json::to_value(WellKnownRecord::from(&read)).unwrap();
    assert_eq!(well_known["publicKemKey"], STANDARD.encode(&kem_public));
    assert_eq!(well_known["keyAttestation"], json["keyAttestation"]);
    let back: crate::encryption_network::types::NetworkDescriptor =
        serde_json::from_value(json).unwrap();
    assert_eq!(back.public_kem_key, Some(kem_public.clone()));
    assert_eq!(back.key_attestation, Some(attestation));
    let row = encryption_network::Entity::find_by_id(hybrid.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.public_kem_key, Some(kem_public.clone()));
    let sealed = row.sealed_kem_seed.expect("sealed seed stored");
    assert_eq!(sealed[0], 0x01);
    // The creation transcript covers both public keys.
    let ceremony = encryption_ceremony::Entity::find()
        .filter(encryption_ceremony::Column::NetworkId.eq(hybrid.to_string()))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ceremony.transcript_hash,
        Some(canonical_hash(&serde_json::json!({
            "type": "tinycloud.encryption.network-key-transcript/v1",
            "publicEncryptionKeyHash": hash_hex(&read.public_encryption_key),
            "publicKemKeyHash": hash_hex(&kem_public),
        })))
    );
    // A re-create of the same network is a duplicate and changes nothing.
    assert!(matches!(
        kem_svc
            .create_one_of_one_network(CreateNetworkRequest {
                name: "hybrid".to_string(),
                owner_did: owner_did(),
                threshold: Threshold::one_of_one(),
            })
            .await,
        Err(EncryptionServiceError::NetworkAlreadyExists)
    ));

    // The backfill gives the older network a half, once.
    let batch = kem_svc.backfill_network_kem_batch(None, 10).await.unwrap();
    assert_eq!((batch.upgraded, batch.already_done), (1, 0));
    assert_eq!(batch.next_after, None);
    let upgraded = kem_svc.get_network(&net).await.unwrap();
    let upgraded_kem = upgraded.public_kem_key.clone().expect("backfilled");
    assert_eq!(
        upgraded.key_attestation.unwrap().public_kem_key_hash,
        hash_hex(&upgraded_kem)
    );
    assert_eq!(upgraded.public_encryption_key, plain.public_encryption_key);
    let again = kem_svc.backfill_network_kem_batch(None, 10).await.unwrap();
    assert_eq!(again, KemBackfillBatch::default());
    assert_eq!(
        kem_svc.get_network(&net).await.unwrap().public_kem_key,
        Some(upgraded_kem)
    );
    let backfills = encryption_ceremony::Entity::find()
        .filter(encryption_ceremony::Column::Kind.eq("kem-backfill"))
        .all(&db)
        .await
        .unwrap();
    assert_eq!(backfills.len(), 1);
    assert_eq!(backfills[0].network_id, net.to_string());
}

#[tokio::test]
async fn kem_backfill_resumes_in_batches_and_skips_networks_already_done() {
    use crate::models::encryption_network;
    let db = fresh_db().await;
    let plain_svc = make_service(db.clone()).with_network_kem(false);
    let names = ["a", "b", "c", "d", "e"];
    for name in names {
        plain_svc
            .create_one_of_one_network(CreateNetworkRequest {
                name: name.to_string(),
                owner_did: owner_did(),
                threshold: Threshold::one_of_one(),
            })
            .await
            .unwrap();
    }
    let svc = make_service(db.clone());
    // One batch of two, then a "restart" from the beginning: the two done
    // are not matched again, and the run continues with the rest.
    let first = svc.backfill_network_kem_batch(None, 2).await.unwrap();
    assert_eq!((first.upgraded, first.already_done), (2, 0));
    assert!(first.next_after.is_some());
    let done_after_first: Vec<_> = encryption_network::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|row| row.public_kem_key.map(|key| (row.network_id, key)))
        .collect();
    assert_eq!(done_after_first.len(), 2);
    let mut after: Option<String> = None;
    let mut total = 0;
    loop {
        let batch = svc
            .backfill_network_kem_batch(after.as_deref(), 2)
            .await
            .unwrap();
        total += batch.upgraded;
        match batch.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(total, 3);
    let rows = encryption_network::Entity::find().all(&db).await.unwrap();
    assert_eq!(rows.len(), names.len());
    for row in &rows {
        let key = row
            .public_kem_key
            .clone()
            .expect("every network has a half");
        if let Some((_, first_key)) = done_after_first
            .iter()
            .find(|(id, _)| id == &row.network_id)
        {
            assert_eq!(&key, first_key, "a backfilled half is never replaced");
        }
        let id: NetworkId = row.network_id.parse().unwrap();
        svc.get_network(&id).await.unwrap();
    }
    // The whole run is a no-op once everything is done.
    svc.run_network_kem_backfill(2, Duration::from_millis(0))
        .await;
    let after_rows = encryption_network::Entity::find().all(&db).await.unwrap();
    for (before, after) in rows.iter().zip(after_rows.iter()) {
        assert_eq!(before.public_kem_key, after.public_kem_key);
    }
}

#[tokio::test]
async fn a_network_whose_stored_kem_key_does_not_match_its_seed_is_refused_on_load() {
    use crate::models::encryption_network;
    let db = fresh_db().await;
    create_network(&make_service(db.clone())).await;
    let net = network_id();
    let row = encryption_network::Entity::find_by_id(net.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let other = super::backend::KemSeed::from_zeroizing(Zeroizing::new([9u8; 64])).public_key();
    assert_ne!(Some(other.clone()), row.public_kem_key);
    let mut active: encryption_network::ActiveModel = row.into();
    active.public_kem_key = Set(Some(other));
    active.update(&db).await.unwrap();
    // A fresh service (nothing cached) refuses the tampered row.
    let svc = make_service(db.clone());
    assert!(matches!(
        svc.get_network(&net).await,
        Err(EncryptionServiceError::Backend(
            KeyBackendError::KemKeyMismatch
        ))
    ));
    // A half with only one of its two columns is refused the same way.
    let row = encryption_network::Entity::find_by_id(net.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let mut active: encryption_network::ActiveModel = row.into();
    active.public_kem_key = Set(None);
    active.update(&db).await.unwrap();
    assert!(matches!(
        make_service(db.clone()).get_network(&net).await,
        Err(EncryptionServiceError::Backend(
            KeyBackendError::KemKeyMismatch
        ))
    ));
}

#[tokio::test]
async fn key_attestation_is_signed_by_the_node_keypair() {
    let db = fresh_db().await;
    let node = NodeStaticSecret::new(vec![0x33; 32])
        .expect("node secret")
        .node_keypair();
    let node_public = node.public();
    let svc = EncryptionService::new_with_node_keypair(
        db,
        node,
        Arc::new(LocalOneOfOneBackend::new(ColumnEncryption::new(
            [0xABu8; 32],
        ))),
    );
    create_network(&svc).await;
    let descriptor = svc.get_network(&network_id()).await.unwrap();
    let attestation = descriptor.key_attestation.clone().expect("attested");
    assert_eq!(
        attestation.node_id,
        public_key_to_did_key(node_public.clone())
    );
    let mut unsigned = serde_json::to_value(&attestation).unwrap();
    unsigned.as_object_mut().unwrap().remove("nodeSignature");
    let signature = STANDARD.decode(&attestation.node_signature).unwrap();
    assert!(node_public.verify(&canonical_json_bytes(&unsigned), &signature));
    // Any changed field fails the signature.
    unsigned["publicKemKeyHash"] = Value::String(hash_hex(b"other"));
    assert!(!node_public.verify(&canonical_json_bytes(&unsigned), &signature));
    // The attestation is strict JSON: an unknown field is refused.
    let mut extra = serde_json::to_value(&attestation).unwrap();
    extra["extra"] = Value::Bool(true);
    assert!(
        serde_json::from_value::<crate::encryption_network::NetworkKeyAttestation>(extra).is_err()
    );
}

#[tokio::test]
async fn kem_network_opens_v1_v2_and_v3_on_native_and_standalone_decrypt() {
    use super::backend::{open_wrapped_key, wrap_to_public_key_with_context, KeyWrapPurpose};
    use crate::encryption_network::types::ALG_X25519_MLKEM768_HKDF_AES256GCM;
    for require_v2 in [false, true] {
        for incoming in [KeyWrapVersion::V1, KeyWrapVersion::V2, KeyWrapVersion::V3] {
            for native in [true, false] {
                let svc = make_service(fresh_db().await)
                    .with_network_kem(true)
                    .with_key_wrap_require_v2(require_v2);
                create_network(&svc).await;
                let net = network_id();
                let network = net.to_string();
                let descriptor = svc.get_network(&net).await.unwrap();
                let kem_public = descriptor.public_kem_key.clone().unwrap();
                let empty = BTreeMap::new();
                let context = KeyWrapContext {
                    purpose: KeyWrapPurpose::NetworkKey,
                    network_id: &network,
                    key_path: "",
                    key_version: 1,
                    metadata: Some(&empty),
                };
                let mut ctx = make_client_request(&descriptor.public_encryption_key);
                ctx.wrapped_key = if incoming == KeyWrapVersion::V3 {
                    seal_v3_to(&descriptor, &kem_public, &ctx.symmetric, &context)
                } else {
                    wrap_to_public_key_with_context(
                        &descriptor.public_encryption_key,
                        &ctx.symmetric,
                        &context,
                        incoming,
                    )
                    .unwrap()
                };
                let (mut body, _) = build_body(&ctx, &net);
                body.alg = incoming.alg().to_string();
                if incoming == KeyWrapVersion::V3 {
                    assert_eq!(body.alg, ALG_X25519_MLKEM768_HKDF_AES256GCM);
                }
                let body_value = serde_json::to_value(&body).unwrap();
                let result = if native {
                    let facts = serde_json::to_value(DecryptFacts {
                        ty: DECRYPT_REQUEST_TYPE.into(),
                        target_node: NODE_DID.into(),
                        network_id: net.clone(),
                        body_hash: canonical_hash(&body_value),
                        encrypted_symmetric_key_hash: body.encrypted_symmetric_key_hash.clone(),
                        receiver_public_key_hash: body.receiver_public_key_hash.clone(),
                        alg: body.alg.clone(),
                        key_version: 1,
                        key_path: None,
                    })
                    .unwrap();
                    let invocation = build_session_invocation_for(
                        &network,
                        DECRYPT_ACTION,
                        vec![facts],
                        NODE_DID,
                    );
                    let target = DecryptTarget::Root(net.clone());
                    let preflight = svc
                        .validate_authorized_decrypt_request(&target, &invocation, &body_value)
                        .await;
                    if require_v2 && incoming == KeyWrapVersion::V1 {
                        assert!(preflight.is_err());
                    } else {
                        preflight.unwrap();
                    }
                    svc.decrypt_authorized(&target, &invocation, &body_value)
                        .await
                } else {
                    let inv = build_invocation(&net, &body_value, &ctx, |inv| {
                        inv.facts.alg = incoming.alg().into()
                    });
                    svc.decrypt(&net, &inv, &body_value).await
                };
                if require_v2 && incoming == KeyWrapVersion::V1 {
                    assert!(
                        matches!(result, Err(EncryptionServiceError::KeyUnwrapFailed(_))),
                        "v1 under require_v2 (native {native})"
                    );
                    continue;
                }
                let response = result
                    .unwrap_or_else(|err| panic!("{incoming:?} native {native}: {err}"))
                    .response;
                // Receiver responses stay v1 (the writer flag is off).
                assert_eq!(response.alg, KeyWrapVersion::V1.alg());
                let expected = KeyWrapContext {
                    purpose: KeyWrapPurpose::ReceiverKey,
                    ..context
                };
                assert_eq!(
                    open_wrapped_key(
                        &ctx.receiver_secret,
                        &STANDARD.decode(response.wrapped_key).unwrap(),
                        &expected
                    )
                    .unwrap(),
                    ctx.symmetric
                );
            }
        }
    }
}

/// Decrypts `body` on the native route (with the preflight) or the
/// standalone route.
async fn decrypt_via(
    svc: &EncryptionService,
    native: bool,
    net: &NetworkId,
    path: &str,
    ctx: &ClientCtx,
    body: &DecryptRequestBody,
) -> Result<super::service::VerifiedDecrypt, EncryptionServiceError> {
    let body_value = serde_json::to_value(body).unwrap();
    if !native {
        let alg = body.alg.clone();
        let nonce = format!("nonce-{}", hash_hex(&rand::random::<[u8; 16]>()));
        let inv = build_invocation(net, &body_value, ctx, |inv| {
            inv.facts.alg = alg;
            inv.nonce = nonce;
        });
        return svc.decrypt(net, &inv, &body_value).await;
    }
    let facts = serde_json::to_value(DecryptFacts {
        ty: DECRYPT_REQUEST_TYPE.into(),
        target_node: NODE_DID.into(),
        network_id: net.clone(),
        body_hash: canonical_hash(&body_value),
        encrypted_symmetric_key_hash: body.encrypted_symmetric_key_hash.clone(),
        receiver_public_key_hash: body.receiver_public_key_hash.clone(),
        alg: body.alg.clone(),
        key_version: 1,
        key_path: body.key_path.clone(),
    })
    .unwrap();
    let (target, resource) = if path.is_empty() {
        (DecryptTarget::Root(net.clone()), net.to_string())
    } else {
        let urn = canonical_key_urn(&key_loc(path));
        (DecryptTarget::from_resource(&urn).unwrap(), urn)
    };
    let invocation = build_session_invocation_for(&resource, DECRYPT_ACTION, vec![facts], NODE_DID);
    svc.validate_authorized_decrypt_request(&target, &invocation, &body_value)
        .await?;
    svc.decrypt_authorized(&target, &invocation, &body_value)
        .await
}

#[tokio::test]
async fn named_keys_get_a_kem_half_and_v3_opens_to_a_hybrid_receiver() {
    use super::backend::{open_wrapped_key_v3, KemSeed, KeyWrapPurpose};
    use crate::encryption_network::types::{NetworkDescriptor, ALG_X25519_MLKEM768_HKDF_AES256GCM};
    use rand::RngCore;
    // Root, a deterministic named key and a deletable named key.
    for path in ["", "docs/alpha", "secrets/alpha"] {
        for native in [true, false] {
            if !native && !path.is_empty() {
                continue;
            }
            let svc = make_service(fresh_db().await);
            create_network(&svc).await;
            let net = network_id();
            let network = net.to_string();
            let descriptor = svc.get_network(&net).await.unwrap();
            let (public, kem_public, attestation) = if path.is_empty() {
                (
                    descriptor.public_encryption_key.clone(),
                    descriptor.public_kem_key.clone().unwrap(),
                    descriptor.key_attestation.clone().unwrap(),
                )
            } else {
                let deletable = path.starts_with("secrets/");
                let key = svc.create_key(&key_loc(path), deletable).await.unwrap();
                let kem = key.public_kem_key.clone().expect("named key has a half");
                assert_eq!(kem.len(), 1184);
                assert_ne!(Some(&kem), descriptor.public_kem_key.as_ref());
                assert_eq!(key.public_kem_key_hash, Some(hash_hex(&kem)));
                // The half is stable across reads.
                let described = svc.describe_key(&key_loc(path)).await.unwrap();
                assert_eq!(described.public_kem_key, Some(kem.clone()));
                if !deletable {
                    let read = svc.public_key(&key_loc(path)).await.unwrap();
                    assert_eq!(read.public_kem_key, Some(kem.clone()));
                    assert_eq!(read.key_attestation, key.key_attestation);
                }
                (
                    key.public_encryption_key.clone(),
                    kem,
                    key.key_attestation.clone().expect("named key attested"),
                )
            };
            assert_eq!(attestation.network_id, network);
            assert_eq!(
                attestation.key_path.as_deref(),
                (!path.is_empty()).then_some(path)
            );
            assert_eq!(attestation.alg, ALG_X25519_MLKEM768_HKDF_AES256GCM);
            assert_eq!(attestation.public_encryption_key_hash, hash_hex(&public));
            assert_eq!(attestation.public_kem_key_hash, hash_hex(&kem_public));

            let empty = BTreeMap::new();
            let context = KeyWrapContext {
                purpose: KeyWrapPurpose::NetworkKey,
                network_id: &network,
                key_path: path,
                key_version: 1,
                metadata: Some(&empty),
            };
            let mut recipient: NetworkDescriptor = descriptor.clone();
            recipient.public_encryption_key = public.clone();
            let mut ctx = make_client_request(&public);
            ctx.wrapped_key = seal_v3_to(&recipient, &kem_public, &ctx.symmetric, &context);
            let (mut body, _) = build_body(&ctx, &net);
            body.alg = ALG_X25519_MLKEM768_HKDF_AES256GCM.to_string();
            body.key_path = (!path.is_empty()).then(|| path.to_string());
            let expected = KeyWrapContext {
                purpose: KeyWrapPurpose::ReceiverKey,
                ..context
            };

            // A classical receiver gets the configured classical response.
            let response = decrypt_via(&svc, native, &net, path, &ctx, &body)
                .await
                .unwrap_or_else(|err| panic!("{path} native {native}: {err}"))
                .response;
            assert_eq!(response.alg, KeyWrapVersion::V1.alg());
            assert_eq!(response.receiver_kem_public_key_hash, None);

            // A hybrid receiver gets a v3 response it opens with both halves.
            let mut seed = [0u8; 64];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let receiver_kem = KemSeed::from_zeroizing(Zeroizing::new(seed));
            let receiver_kem_b64 = STANDARD.encode(receiver_kem.public_key());
            body.receiver_kem_public_key = Some(receiver_kem_b64.clone());
            let response = decrypt_via(&svc, native, &net, path, &ctx, &body)
                .await
                .unwrap_or_else(|err| panic!("hybrid {path} native {native}: {err}"))
                .response;
            assert_eq!(response.alg, ALG_X25519_MLKEM768_HKDF_AES256GCM);
            assert_eq!(
                response.receiver_kem_public_key_hash,
                Some(canonical_hash(&Value::String(receiver_kem_b64)))
            );
            let wrapped = STANDARD.decode(&response.wrapped_key).unwrap();
            assert_eq!(
                open_wrapped_key_v3(&ctx.receiver_secret, &receiver_kem, &wrapped, &expected)
                    .unwrap(),
                ctx.symmetric
            );
            // The X25519 half alone does not open it.
            assert!(
                super::backend::open_wrapped_key(&ctx.receiver_secret, &wrapped, &expected)
                    .is_err()
            );

            // A malformed receiver ML-KEM key is refused.
            for bad in [vec![0u8; 100], vec![0xFFu8; 1184]] {
                body.receiver_kem_public_key = Some(STANDARD.encode(bad));
                assert!(matches!(
                    decrypt_via(&svc, native, &net, path, &ctx, &body).await,
                    Err(EncryptionServiceError::InvalidReceiverPublicKey)
                ));
            }
        }
    }
}

#[tokio::test]
async fn deletable_named_keys_each_get_their_own_kem_half() {
    let svc = make_service(fresh_db().await);
    create_network(&svc).await;
    let first = svc
        .create_key(&key_loc("secrets/rotating"), true)
        .await
        .unwrap();
    let other = svc
        .create_key(&key_loc("secrets/other"), true)
        .await
        .unwrap();
    assert_ne!(first.public_kem_key, other.public_kem_key);
    assert_ne!(first.public_encryption_key, other.public_encryption_key);
}

#[test]
fn wrap_v3_to_public_keys_round_trips_with_fresh_randomness() {
    use super::backend::{open_wrapped_key_v3, wrap_v3_to_public_keys, KemSeed, KeyWrapPurpose};
    let secret = X25519StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret).as_bytes().to_vec();
    let kem = KemSeed::from_zeroizing(Zeroizing::new([5u8; 64]));
    let empty = BTreeMap::new();
    let network = network_id().to_string();
    let context = KeyWrapContext {
        purpose: KeyWrapPurpose::ReceiverKey,
        network_id: &network,
        key_path: "",
        key_version: 1,
        metadata: Some(&empty),
    };
    let symmetric = [7u8; 32];
    let a = wrap_v3_to_public_keys(&public, &kem.public_key(), &symmetric, &context).unwrap();
    let b = wrap_v3_to_public_keys(&public, &kem.public_key(), &symmetric, &context).unwrap();
    assert_ne!(a, b);
    for wrapped in [&a, &b] {
        assert_eq!(
            open_wrapped_key_v3(&secret, &kem, wrapped, &context).unwrap(),
            symmetric
        );
    }
    let wrong = KemSeed::from_zeroizing(Zeroizing::new([6u8; 64]));
    assert!(open_wrapped_key_v3(&secret, &wrong, &a, &context).is_err());
    assert!(wrap_v3_to_public_keys(&public, &[0u8; 10], &symmetric, &context).is_err());
}

#[tokio::test]
async fn v3_is_refused_without_a_kem_half_and_under_a_wrong_alg() {
    use super::backend::{KemSeed, KeyWrapPurpose};
    use crate::encryption_network::types::{
        ALG_X25519_HKDF_AES256GCM, ALG_X25519_MLKEM768_HKDF_AES256GCM,
    };
    for case in ["no-kem-native", "no-kem-standalone", "alg-v2", "alg-v1"] {
        let svc = make_service(fresh_db().await)
            .with_network_kem(case != "no-kem-native" && case != "no-kem-standalone");
        create_network(&svc).await;
        let net = network_id();
        let network = net.to_string();
        let descriptor = svc.get_network(&net).await.unwrap();
        // A network without a half: the client has no ML-KEM key of its
        // own to use, so it seals to an unrelated one.
        let kem_public = descriptor
            .public_kem_key
            .clone()
            .unwrap_or_else(|| KemSeed::from_zeroizing(Zeroizing::new([3u8; 64])).public_key());
        let path = if case == "named" { "docs/alpha" } else { "" };
        let public = if case == "named" {
            svc.create_key(&key_loc(path), false)
                .await
                .unwrap()
                .public_encryption_key
        } else {
            descriptor.public_encryption_key.clone()
        };
        let mut recipient = descriptor.clone();
        recipient.public_encryption_key = public.clone();
        let empty = BTreeMap::new();
        let context = KeyWrapContext {
            purpose: KeyWrapPurpose::NetworkKey,
            network_id: &network,
            key_path: path,
            key_version: 1,
            metadata: Some(&empty),
        };
        let mut ctx = make_client_request(&public);
        ctx.wrapped_key = seal_v3_to(&recipient, &kem_public, &ctx.symmetric, &context);
        let alg = match case {
            "alg-v2" => ALG_X25519_HKDF_AES256GCM,
            "alg-v1" => ALG_X25519_AES256GCM,
            _ => ALG_X25519_MLKEM768_HKDF_AES256GCM,
        };
        let (mut body, _) = build_body(&ctx, &net);
        body.alg = alg.to_string();
        body.key_path = (!path.is_empty()).then(|| path.to_string());
        let body_value = serde_json::to_value(&body).unwrap();
        let result = if case == "no-kem-standalone" {
            let inv = build_invocation(&net, &body_value, &ctx, |inv| inv.facts.alg = alg.into());
            svc.decrypt(&net, &inv, &body_value).await
        } else {
            let facts = serde_json::to_value(DecryptFacts {
                ty: DECRYPT_REQUEST_TYPE.into(),
                target_node: NODE_DID.into(),
                network_id: net.clone(),
                body_hash: canonical_hash(&body_value),
                encrypted_symmetric_key_hash: body.encrypted_symmetric_key_hash.clone(),
                receiver_public_key_hash: body.receiver_public_key_hash.clone(),
                alg: body.alg.clone(),
                key_version: 1,
                key_path: body.key_path.clone(),
            })
            .unwrap();
            let (target, resource) = if case == "named" {
                let urn = canonical_key_urn(&key_loc(path));
                (DecryptTarget::from_resource(&urn).unwrap(), urn)
            } else {
                (DecryptTarget::Root(net.clone()), network.clone())
            };
            let invocation =
                build_session_invocation_for(&resource, DECRYPT_ACTION, vec![facts], NODE_DID);
            assert!(svc
                .validate_authorized_decrypt_request(&target, &invocation, &body_value)
                .await
                .is_err());
            svc.decrypt_authorized(&target, &invocation, &body_value)
                .await
        };
        assert!(
            matches!(result, Err(EncryptionServiceError::AlgKeyVersionMismatch)),
            "{case}: {:?}",
            result.map(|_| ())
        );
    }
}

#[tokio::test]
async fn altering_sealed_kem_seed_after_cache_warm_fails_with_kem_key_mismatch() {
    use crate::models::encryption_network;
    let db = fresh_db().await;
    let svc = make_service(db.clone());
    create_network(&svc).await;
    let net = network_id();

    // Warm `verified_kem_keys` on this service instance via `get_network`.
    let before = svc.get_network(&net).await.unwrap();
    assert!(before.public_kem_key.is_some());
    assert_eq!(svc.verified_kem_keys_len(), 1);

    // Replace `sealed_kem_seed` in the DB with another valid sealed seed while
    // keeping `public_kem_key` unchanged.
    let other_kem = svc.backend.generate_kem().unwrap();
    assert_ne!(
        Some(other_kem.public_kem_key),
        before.public_kem_key,
        "freshly generated KEM pair must differ"
    );
    let row = encryption_network::Entity::find_by_id(net.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let mut active: encryption_network::ActiveModel = row.into();
    active.sealed_kem_seed = Set(Some(other_kem.sealed_kem_seed));
    active.update(&db).await.unwrap();

    // The same cached service instance detects the changed sealed seed.
    assert!(matches!(
        svc.get_network(&net).await,
        Err(EncryptionServiceError::Backend(
            KeyBackendError::KemKeyMismatch
        ))
    ));
}

#[tokio::test]
async fn verified_kem_keys_cache_clears_when_reaching_cap() {
    let db = fresh_db().await;
    let svc = make_service(db);
    let kem = svc.backend.generate_kem().unwrap();
    for i in 0..4096 {
        svc.verify_network_kem_key(
            &format!("urn:tinycloud:encryption:did:key:z6Mk:net-{i}"),
            Some(&kem.public_kem_key),
            Some(&kem.sealed_kem_seed),
        )
        .unwrap();
    }
    assert_eq!(svc.verified_kem_keys_len(), 4096);
    svc.verify_network_kem_key(
        "urn:tinycloud:encryption:did:key:z6Mk:net-4096",
        Some(&kem.public_kem_key),
        Some(&kem.sealed_kem_seed),
    )
    .unwrap();
    assert_eq!(svc.verified_kem_keys_len(), 1);
}

#[tokio::test]
async fn half_column_kem_corruption_fails_named_keys_and_network_repair() {
    use crate::models::{encryption_network, encryption_network_member};
    use sea_orm::PaginatorTrait;

    let db = fresh_db().await;
    let svc = make_service(db.clone());
    create_network(&svc).await;
    let net = network_id();
    let loc = key_loc("docs/alpha");
    let created = svc.create_key(&loc, false).await.unwrap();
    let wrapped = wrap_to_public_key(&created.public_encryption_key, &[0x42; 32]).unwrap();

    let original = encryption_network::Entity::find_by_id(net.to_string())
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let orig_pub = original.public_kem_key.clone().unwrap();
    let orig_seed = original.sealed_kem_seed.clone().unwrap();

    for (pub_col, seed_col) in [
        (Some(orig_pub.clone()), None),
        (None, Some(orig_seed.clone())),
    ] {
        let row = encryption_network::Entity::find_by_id(net.to_string())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut active: encryption_network::ActiveModel = row.into();
        active.public_kem_key = Set(pub_col);
        active.sealed_kem_seed = Set(seed_col);
        active.update(&db).await.unwrap();

        assert!(matches!(
            svc.describe_key(&loc).await,
            Err(EncryptionServiceError::Backend(
                KeyBackendError::KemKeyMismatch
            ))
        ));
        assert!(matches!(
            svc.public_key(&loc).await,
            Err(EncryptionServiceError::Backend(
                KeyBackendError::KemKeyMismatch
            ))
        ));
        assert!(matches!(
            svc.unwrap_named_key(&loc, &wrapped, 1).await,
            Err(EncryptionServiceError::Backend(
                KeyBackendError::KemKeyMismatch
            ))
        ));
    }

    // Half-created network row (no member) with half-column KEM corruption
    // must fail `repair_network_in` without inserting a member or completing
    // the ceremony.
    for (pub_col, seed_col) in [(Some(orig_pub), None), (None, Some(orig_seed))] {
        let db = fresh_db().await;
        let svc = make_service(db.clone());
        let generated = svc.backend.generate().unwrap();
        let net = network_id();
        encryption_network::ActiveModel {
            network_id: Set(net.to_string()),
            owner_did: Set(owner_did()),
            name: Set(NETWORK_NAME.to_string()),
            alg: Set(generated.alg),
            key_version: Set(1),
            public_key: Set(generated.public_key),
            state: Set("active".to_string()),
            threshold_n: Set(1),
            threshold_t: Set(1),
            key_backend: Set(svc.backend.kind().as_str().to_string()),
            sealed_private_key: Set(Some(generated.sealed_private_key)),
            public_kem_key: Set(pub_col),
            sealed_kem_seed: Set(seed_col),
            created_at: Set("2026-01-01T00:00:00Z".to_string()),
            updated_at: Set("2026-01-01T00:00:00Z".to_string()),
        }
        .insert(&db)
        .await
        .unwrap();
        encryption_ceremony::ActiveModel {
            ceremony_id: Set("ceremony:half".to_string()),
            network_id: Set(net.to_string()),
            kind: Set("initial".to_string()),
            state: Set("started".to_string()),
            transcript_hash: Set(None),
            started_at: Set("2026-01-01T00:00:00Z".to_string()),
            completed_at: Set(None),
            failure: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        let err = svc
            .create_one_of_one_network(CreateNetworkRequest {
                name: NETWORK_NAME.to_string(),
                owner_did: owner_did(),
                threshold: Threshold::one_of_one(),
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            EncryptionServiceError::Backend(KeyBackendError::KemKeyMismatch)
        ));
        assert_eq!(
            encryption_network_member::Entity::find()
                .count(&db)
                .await
                .unwrap(),
            0
        );
        let ceremony = encryption_ceremony::Entity::find_by_id("ceremony:half")
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ceremony.state, "started");
        assert!(ceremony.completed_at.is_none());
    }
}
