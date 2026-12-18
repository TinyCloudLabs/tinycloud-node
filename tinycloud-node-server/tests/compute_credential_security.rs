//! Security regression tests for `tinycloud.signing/*` and `/compute/aliases` / `/compute/spaces/*`
//! routes: UCAN replay protection, lifetime bounds, required signing facts, restricted spaces,
//! and `SpacePurgeFence` enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use base64::{encode_config, STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use futures::AsyncWriteExt as _;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tinycloud::compute::{ComputeService, NodeComputeSigner};
use tinycloud::compute_signing_routes;
use tinycloud::config::Config;
use tinycloud::invocation_replay::InvocationReplayCache;
use tinycloud::issuer_set::{CredentialIssuerConfig, IssuerSet};
use tinycloud::policy_v3::PolicyV3Runtime;
use tinycloud::quota::QuotaCache;
use tinycloud::storage::file_system::FileSystemConfig;
use tinycloud::tee::TeeContext;
use tinycloud::{BlockStage, TinyCloud};
use tinycloud_auth::authorization::Cid as AuthCid;
use tinycloud_auth::resolver::DID_METHODS;
use tinycloud_auth::resource::SpaceId;
use tinycloud_auth::ssi::dids::{DIDBuf, DIDURLBuf};
use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
use tinycloud_auth::ssi::ucan::Payload;
use tinycloud_auth::ucan_capabilities_object::{Ability as UcanAbility, Capabilities};
use tinycloud_compute::binding::CustomCodeConfirmation;
use tinycloud_compute::schema::Schema;
use tinycloud_compute::worker::NetworkIsolation;
use tinycloud_compute::{CredentialBindingPolicy, FunctionCid, NodeProfile};
use tinycloud_core::compute_aliases::ComputeAliasStore;
use tinycloud_core::compute_bindings::ComputeBindingStore;
use tinycloud_core::encryption::ColumnEncryption;
use tinycloud_core::encryption_network::canonical::canonical_hash;
use tinycloud_core::encryption_network::{EncryptionService, LocalOneOfOneBackend};
use tinycloud_core::keys::StaticSecret;
use tinycloud_core::migrations::Migrator;
use tinycloud_core::models::space;
use tinycloud_core::sea_orm::{
    ActiveModelTrait as _, ActiveValue::Set, ConnectOptions, Database, TransactionTrait as _,
};
use tinycloud_core::sea_orm_migration::MigratorTrait as _;
use tinycloud_core::signing_keys::{
    scope_to_caveats, SigningDeletionLedger, SigningQuotaStore, SigningScopeCaveat, SigningService,
    EMAIL_KEY_HELD_PROFILE, SIGNING_KB_JWT_ACTION, SIGNING_KEY_BLOCK_ACTION,
    SIGNING_KEY_CREATE_ACTION,
};
use tinycloud_core::space_purge_fence::SpacePurgeFence;
use tinycloud_core::space_purge_ledger::LedgerKeys;
use tinycloud_core::storage::{
    either::Either, ImmutableStaging as _, StorageConfig as _, StorageSetup as _,
};
use tinycloud_core::types::{Metadata, SpaceIdWrap};
use tinycloud_core::RecoveringConnection;

/// Minimal WASI module emitting `{ "present" : true }` to stdout via `fd_write`.
const WASI_PRESENT_TRUE_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0c, 0x02, 0x60, 0x04, 0x7f, 0x7f, 0x7f,
    0x7f, 0x01, 0x7f, 0x60, 0x00, 0x00, 0x02, 0x23, 0x01, 0x16, b'w', b'a', b's', b'i', b'_', b's',
    b'n', b'a', b'p', b's', b'h', b'o', b't', b'_', b'p', b'r', b'e', b'v', b'i', b'e', b'w', b'1',
    0x08, b'f', b'd', b'_', b'w', b'r', b'i', b't', b'e', 0x00, 0x00, 0x03, 0x02, 0x01, 0x01, 0x05,
    0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x01,
    0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x0a, 0x1e, 0x01, 0x1c, 0x00, 0x41, 0x00,
    0x41, 0x80, 0x02, 0x36, 0x02, 0x00, 0x41, 0x04, 0x41, 0x14, 0x36, 0x02, 0x00, 0x41, 0x01, 0x41,
    0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0x00, 0x1a, 0x0b, 0x0b, 0x1b, 0x01, 0x00, 0x41, 0x80, 0x02,
    0x0b, 0x14, b'{', b' ', b'"', b'p', b'r', b'e', b's', b'e', b'n', b't', b'"', b' ', b':', b' ',
    b't', b'r', b'u', b'e', b' ', b'}',
];

struct Identity {
    jwk: JWK,
    vm: String,
    did: String,
}

impl Identity {
    fn new_ed25519() -> Self {
        let mut jwk = JWK::generate_ed25519().unwrap();
        jwk.algorithm = Some(Algorithm::EdDSA);
        let did = DID_METHODS.generate(&jwk, "key").unwrap().to_string();
        let frag = did.rsplit_once(':').unwrap().1.to_string();
        Self {
            vm: format!("{did}#{frag}"),
            did,
            jwk,
        }
    }

    fn new_pkh_eip155() -> Self {
        let mut jwk = JWK::generate_secp256k1();
        jwk.algorithm = Some(Algorithm::ES256KR);
        let did = DID_METHODS
            .generate(&jwk, "pkh:eip155")
            .unwrap()
            .to_string();
        Self {
            vm: format!("{did}#blockchainAccountId"),
            did,
            jwk,
        }
    }

    fn sign_ucan_with_ttl(
        &self,
        aud: &str,
        caps: Vec<(String, String, BTreeMap<String, Value>)>,
        proof: Vec<AuthCid>,
        facts: Option<Vec<Value>>,
        nonce: &str,
        ttl_secs: f64,
    ) -> String {
        use tinycloud_auth::ssi::claims::jwt::NumericDate;

        let mut attenuation = Capabilities::new();
        for (res, ab, cav) in caps {
            attenuation.with_action(
                res.parse().unwrap(),
                ab.parse::<UcanAbility>().unwrap(),
                [cav],
            );
        }
        let exp = NumericDate::try_from_seconds(
            OffsetDateTime::now_utc().unix_timestamp() as f64 + ttl_secs,
        )
        .unwrap();
        Payload {
            issuer: self.vm.parse::<DIDURLBuf>().unwrap(),
            audience: aud.parse::<DIDBuf>().unwrap(),
            not_before: None,
            expiration: exp,
            nonce: Some(nonce.to_string()),
            facts,
            proof,
            attenuation,
        }
        .sign(self.jwk.get_algorithm().unwrap_or_default(), &self.jwk)
        .unwrap()
        .encode()
        .unwrap()
    }
}

fn present_output_schema() -> Schema {
    serde_json::from_value(json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false,
    }))
    .unwrap()
}

fn issue_sd_jwt(
    issuer_key: &SigningKey,
    holder_did: &str,
    disclosures: &[(&str, Value)],
) -> String {
    let holder_pk = tinycloud_auth::share_email_evidence::did_key_public_key(holder_did).unwrap();
    let now_secs = OffsetDateTime::now_utc().unix_timestamp();
    let mut raw_discs = Vec::new();
    let mut digests = Vec::new();
    for (idx, (claim, val)) in disclosures.iter().enumerate() {
        let salt = format!("sec-salt-{idx}");
        let encoded = encode_config(
            serde_json::to_vec(&json!([salt, claim, val])).unwrap(),
            URL_SAFE_NO_PAD,
        );
        let digest = encode_config(Sha256::digest(encoded.as_bytes()), URL_SAFE_NO_PAD);
        digests.push(digest);
        raw_discs.push(encoded);
    }
    let hdr_b64 = encode_config(
        serde_json::to_vec(&json!({
            "alg": "EdDSA",
            "typ": "vc+sd-jwt",
            "kid": "did:web:issuer.credentials.org#k1",
        }))
        .unwrap(),
        URL_SAFE_NO_PAD,
    );
    let payload_b64 = encode_config(
        serde_json::to_vec(&json!({
            "iss": "did:web:issuer.credentials.org",
            "vct": "opencredentials.email/v1",
            "profile": EMAIL_KEY_HELD_PROFILE,
            "profileVersion": 1,
            "sub": holder_did,
            "holderBinding": {
                "did": holder_did,
                "signingDomain": "tinycloud.credentials/key-binding/v1",
            },
            "status": { "method": "none" },
            "iat": now_secs,
            "nbf": now_secs,
            "exp": now_secs + 3600,
            "cnf": {
                "jwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": encode_config(holder_pk, URL_SAFE_NO_PAD),
                }
            },
            "_sd_alg": "sha-256",
            "_sd": digests,
        }))
        .unwrap(),
        URL_SAFE_NO_PAD,
    );
    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let sig = issuer_key.sign(signing_input.as_bytes());
    let mut full = format!(
        "{signing_input}.{}~",
        encode_config(sig.to_bytes(), URL_SAFE_NO_PAD)
    );
    for disc in raw_discs {
        full.push_str(&disc);
        full.push('~');
    }
    full
}

struct SecurityHarness {
    dir: tempfile::TempDir,
    conn: RecoveringConnection,
    tinycloud: TinyCloud,
    fence: Arc<SpacePurgeFence>,
    ledger_keys: Arc<LedgerKeys>,
    client: Client,
    cfg: Config,
    node_did: String,
    issuer_key: SigningKey,
}

impl SecurityHarness {
    async fn setup() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("db.sqlite");
        let db = Database::connect(ConnectOptions::new(format!(
            "sqlite://{}?mode=rwc",
            db_path.display()
        )))
        .await
        .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let conn = RecoveringConnection::new(db);
        let storage = FileSystemConfig::new(dir.path().join("blocks"))
            .open()
            .await
            .unwrap();
        let key_setup = StaticSecret::new(vec![7u8; 32]).unwrap();
        let node_did = key_setup.node_did();
        let ledger_keys = Arc::new(
            LedgerKeys::new(
                "test".into(),
                BTreeMap::from([("test".into(), vec![9u8; 32])]),
            )
            .unwrap(),
        );
        let fence = Arc::new(SpacePurgeFence::new(ledger_keys.clone()));
        fence.set_serving_ready(true);

        let mut cfg = Config::default();
        cfg.compute.enabled = true;
        cfg.compute.profile = NodeProfile::Local;
        cfg.compute.network_isolation = Some(NetworkIsolation::BestEffort);
        cfg.compute.signing_deletion_ledger_path = Some(dir.path().join("signing-deletions.jsonl"));

        let tinycloud = TinyCloud::new(conn.clone(), Either::B(storage), key_setup.clone())
            .await
            .unwrap()
            .with_space_purge_fence(fence.clone());
        tinycloud.seed_store_sizes().await.unwrap();

        let policy_v3 = PolicyV3Runtime::new(conn.clone(), node_did.clone(), key_setup.clone());
        let enc_backend = Arc::new(LocalOneOfOneBackend::new(ColumnEncryption::new([3u8; 32])));
        let encryption_service =
            EncryptionService::new(conn.clone(), node_did.clone(), enc_backend);
        let signing_ledger = Arc::new(
            SigningDeletionLedger::open(&dir.path().join("signing-deletions.jsonl")).unwrap(),
        );
        let signing_service = SigningService::new(
            conn.clone(),
            ColumnEncryption::for_signing_keys([4u8; 32]),
            node_did.clone(),
            vec![],
            Some(signing_ledger),
        );
        let signing_quota_store = SigningQuotaStore::new(conn.clone());
        let compute_alias_store = ComputeAliasStore::new(conn.clone());
        let compute_binding_store = ComputeBindingStore::new(conn.clone());
        let node_signer =
            NodeComputeSigner::derive_from_root(key_setup.as_bytes(), node_did.clone());
        let compute_service = ComputeService::new(cfg.compute.clone(), key_setup)
            .unwrap()
            .with_worker_program(PathBuf::from(env!("CARGO_BIN_EXE_tinycloud-node")));

        let mut issuer_seed = [0u8; 32];
        for (idx, b) in issuer_seed.iter_mut().enumerate() {
            *b = (idx as u8).wrapping_mul(5).wrapping_add(11);
        }
        let issuer_key = SigningKey::from_bytes(&issuer_seed);
        let issuers = Arc::new(
            IssuerSet::load(&[CredentialIssuerConfig {
                issuer_did: "did:web:issuer.credentials.org".into(),
                kid: "did:web:issuer.credentials.org#k1".into(),
                alg: "EdDSA".into(),
                public_key: encode_config(issuer_key.verifying_key().to_bytes(), URL_SAFE_NO_PAD),
                vcts: vec!["opencredentials.email/v1".into()],
                profiles: vec![EMAIL_KEY_HELD_PROFILE.into()],
                not_before: "2020-01-01T00:00:00Z".into(),
                retired_at: None,
                not_after: None,
            }])
            .unwrap(),
        );
        let rocket = rocket::build()
            .manage(cfg.clone())
            .manage(None::<TeeContext>)
            .manage(QuotaCache::new(None, None))
            .manage(encryption_service)
            .manage(InvocationReplayCache::new(conn.clone()))
            .manage(tinycloud.clone())
            .manage(policy_v3)
            .manage(signing_service)
            .manage(signing_quota_store)
            .manage(compute_alias_store)
            .manage(compute_binding_store)
            .manage(node_signer)
            .manage(compute_service)
            .manage(issuers)
            .mount("/", compute_signing_routes());
        let client = Client::tracked(rocket).await.unwrap();

        Self {
            dir,
            conn,
            tinycloud,
            fence,
            ledger_keys,
            client,
            cfg,
            node_did,
            issuer_key,
        }
    }

    async fn create_space(&self, space: &SpaceId) {
        let storage = FileSystemConfig::new(self.dir.path().join("blocks"))
            .open()
            .await
            .unwrap();
        storage.create(space).await.unwrap();
        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&self.conn)
        .await
        .unwrap();
    }

    async fn record_delegation(&self, jwt: &str) -> AuthCid {
        let del = tinycloud_core::events::SerializedEvent::<
            tinycloud_core::util::DelegationInfo,
        >::from_header_ser::<tinycloud_auth::authorization::TinyCloudDelegation>(jwt)
        .unwrap();
        let res = self
            .tinycloud
            .delegate(del)
            .await
            .unwrap_or_else(|e| panic!("delegate failed: {e}"));
        res.delegation_cids[0]
            .to_cid(0x55)
            .to_string()
            .parse()
            .unwrap()
    }
}

#[tokio::test]
async fn replay_over_lifetime_and_missing_facts_rejected_on_all_routes() {
    let h = SecurityHarness::setup().await;
    let owner = Identity::new_ed25519();
    let app = Identity::new_ed25519();
    let space = SpaceId::new(owner.did.parse().unwrap(), "app".parse().unwrap()).unwrap();
    h.create_space(&space).await;

    let key_path = "email";
    let key_urn = format!("urn:tinycloud:signing:{}:credentials/{key_path}", owner.did);
    let create_body = json!({
        "keyPath": key_path,
        "purpose": "sd-jwt-kb/v1",
        "deletable": true,
    });

    // 1. Over-lifetime UCAN rejected on POST /signing/keys and POST /compute/aliases (401).
    let over_ttl = h.cfg.invocation.max_lifetime_secs as f64 + 600.0;
    let over_life_create = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_CREATE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        Some(vec![json!({
            "type": "tinycloud.signing.key-admin/v1",
            "targetNode": h.node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "action": SIGNING_KEY_CREATE_ACTION,
            "bodyHash": canonical_hash(&create_body),
        })]),
        "over-life-create",
        over_ttl,
    );
    assert_eq!(
        h.client
            .post("/signing/keys")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", over_life_create))
            .body(serde_json::to_string(&create_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Unauthorized
    );

    let over_life_alias = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "over-life-alias",
        over_ttl,
    );
    assert_eq!(
        h.client
            .post("/compute/aliases")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", over_life_alias))
            .json(&json!({ "space": space.to_string() }))
            .dispatch()
            .await
            .status(),
        Status::Unauthorized
    );

    // 2. Missing facts rejected (403) on POST /signing/keys.
    let no_facts_create = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_CREATE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "no-facts-create",
        180.0,
    );
    assert_eq!(
        h.client
            .post("/signing/keys")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", no_facts_create))
            .body(serde_json::to_string(&create_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Forbidden
    );

    // 3. Valid POST /signing/keys succeeds, then replay returns 409 Conflict.
    let create_ucan = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_CREATE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        Some(vec![json!({
            "type": "tinycloud.signing.key-admin/v1",
            "targetNode": h.node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "action": SIGNING_KEY_CREATE_ACTION,
            "bodyHash": canonical_hash(&create_body),
        })]),
        "ok-create",
        180.0,
    );
    let create_resp = h
        .client
        .post("/signing/keys")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", create_ucan.clone()))
        .body(serde_json::to_string(&create_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(create_resp.status(), Status::Ok);
    let holder_did = create_resp.into_json::<Value>().await.unwrap()["descriptor"]["holderDid"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        h.client
            .post("/signing/keys")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", create_ucan))
            .body(serde_json::to_string(&create_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Conflict
    );

    // 4. GET describe replay returns 409 Conflict.
    let key_res = format!("urn:tinycloud:signing:{}:credentials/{key_path}", owner.did);
    let desc_ucan = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_CREATE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        Some(vec![json!({
            "type": "tinycloud.signing.key-describe/v1",
            "targetNode": h.node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "keyResource": key_res,
        })]),
        "ok-describe",
        180.0,
    );
    let desc_url = format!("/signing/keys/{}/credentials/{key_path}", owner.did);
    assert_eq!(
        h.client
            .get(&desc_url)
            .header(Header::new("Authorization", desc_ucan.clone()))
            .dispatch()
            .await
            .status(),
        Status::Ok
    );
    assert_eq!(
        h.client
            .get(&desc_url)
            .header(Header::new("Authorization", desc_ucan))
            .dispatch()
            .await
            .status(),
        Status::Conflict
    );

    // Seed SD-JWT in KV and delegate kb-jwt scope to app.
    let sd_jwt = issue_sd_jwt(
        &h.issuer_key,
        &holder_did,
        &[("emailDomain", json!("tinycloud.xyz"))],
    );
    let sd_hash = tinycloud_compute::compute_sd_hash(&sd_jwt);
    let mut stage = BlockStage::from(tinycloud::config::StagingStorage::Memory)
        .stage(&space)
        .await
        .unwrap();
    stage.write_all(sd_jwt.as_bytes()).await.unwrap();
    stage.flush().await.unwrap();
    h.tinycloud
        .invoke_internal_kv_put::<BlockStage>(
            space.clone(),
            format!("credentials/{key_path}").parse().unwrap(),
            Metadata(Default::default()),
            stage,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("kv put failed: {e}"));

    let scope = SigningScopeCaveat {
        allowed_disclosures: BTreeSet::from(["/emailDomain".to_string()]),
        allowed_audiences: BTreeSet::from(["https://app.example".to_string()]),
        credential_profile: EMAIL_KEY_HELD_PROFILE.into(),
        credential_type: "opencredentials.email/v1".into(),
        max_ttl_seconds: 120,
        max_invocations: 5,
    };
    let cav: BTreeMap<String, Value> = scope_to_caveats(&scope).unwrap().0.into_iter().collect();
    let app_del_jwt = owner.sign_ucan_with_ttl(
        &app.did,
        vec![(key_urn.clone(), SIGNING_KB_JWT_ACTION.into(), cav)],
        vec![],
        None,
        "del-app",
        240.0,
    );
    let app_del_cid = h.record_delegation(&app_del_jwt).await;

    // 5. Missing facts on POST /signing/sign/kb-jwt returns 403; valid succeeds, replay returns 409.
    let sign_body = json!({
        "ownerDid": owner.did,
        "keyPath": key_path,
        "aud": "https://app.example",
        "nonce": "sign-nonce-0123456789ab",
        "sdJwtWithoutKb": sd_jwt,
        "sdHash": sd_hash,
    });
    let sign_no_facts = app.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![app_del_cid],
        Some(vec![]),
        "sign-no-facts",
        120.0,
    );
    assert_eq!(
        h.client
            .post("/signing/sign/kb-jwt")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", sign_no_facts))
            .body(serde_json::to_string(&sign_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Forbidden
    );

    let sign_ucan = app.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![app_del_cid],
        Some(vec![json!({
            "type": "tinycloud.signing.sign-kb-jwt/v1",
            "targetNode": h.node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "purpose": "sd-jwt-kb/v1",
            "aud": "https://app.example",
            "sdHash": sd_hash,
            "bodyHash": canonical_hash(&sign_body),
        })]),
        "sign-ok",
        120.0,
    );
    assert_eq!(
        h.client
            .post("/signing/sign/kb-jwt")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", sign_ucan.clone()))
            .body(serde_json::to_string(&sign_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Ok
    );
    assert_eq!(
        h.client
            .post("/signing/sign/kb-jwt")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", sign_ucan))
            .body(serde_json::to_string(&sign_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Conflict
    );

    // 6. POST /compute/aliases succeeds then replay returns 409 Conflict.
    let alias_ucan = app.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![app_del_cid],
        None,
        "alias-ok",
        120.0,
    );
    let alias_resp = h
        .client
        .post("/compute/aliases")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", alias_ucan.clone()))
        .json(&json!({ "space": space.to_string() }))
        .dispatch()
        .await;
    assert_eq!(alias_resp.status(), Status::Ok);
    let alias = alias_resp.into_json::<Value>().await.unwrap()["alias"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        h.client
            .post("/compute/aliases")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", alias_ucan))
            .json(&json!({ "space": space.to_string() }))
            .dispatch()
            .await
            .status(),
        Status::Conflict
    );

    // 7. PUT /compute/spaces/<space>/bindings/<id> succeeds then replay returns 409 Conflict.
    let schema = present_output_schema();
    let fn_cid = FunctionCid::of(WASI_PRESENT_TRUE_WASM);
    let put_body = json!({
        "keyPath": key_path,
        "functionCid": fn_cid.to_string(),
        "wasmBase64": encode_config(WASI_PRESENT_TRUE_WASM, STANDARD),
        "outputSchema": schema,
        "credentialPolicy": CredentialBindingPolicy {
            allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
            credential_profile: EMAIL_KEY_HELD_PROFILE.to_string(),
            credential_type: "opencredentials.email/v1".to_string(),
            max_ttl_seconds: 120,
            max_invocations: 5,
        },
        "confirmation": CustomCodeConfirmation {
            function_cid: fn_cid,
            output_schema_hash_hex: schema.hash_hex(),
            confirmed_by: owner.did.clone(),
        },
    });
    let put_ucan = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "put-binding-ok",
        180.0,
    );
    let put_url = format!("/compute/spaces/{space}/bindings/check");
    assert_eq!(
        h.client
            .put(&put_url)
            .header(ContentType::JSON)
            .header(Header::new("Authorization", put_ucan.clone()))
            .json(&put_body)
            .dispatch()
            .await
            .status(),
        Status::Ok
    );
    assert_eq!(
        h.client
            .put(&put_url)
            .header(ContentType::JSON)
            .header(Header::new("Authorization", put_ucan))
            .json(&put_body)
            .dispatch()
            .await
            .status(),
        Status::Conflict
    );

    // 8. POST /compute/spaces/<alias>/bindings/<id>/present succeeds then replay returns 409 Conflict.
    let present_ucan = app.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![app_del_cid],
        None,
        "present-ok",
        120.0,
    );
    let present_url = format!("/compute/spaces/{alias}/bindings/check/present");
    let present_body = json!({
        "audience": "https://app.example",
        "nonce": "present-nonce-0123456789",
    });
    assert_eq!(
        h.client
            .post(&present_url)
            .header(ContentType::JSON)
            .header(Header::new("Authorization", present_ucan.clone()))
            .json(&present_body)
            .dispatch()
            .await
            .status(),
        Status::Ok
    );
    assert_eq!(
        h.client
            .post(&present_url)
            .header(ContentType::JSON)
            .header(Header::new("Authorization", present_ucan))
            .json(&present_body)
            .dispatch()
            .await
            .status(),
        Status::Conflict
    );

    // 9. Missing facts on POST /signing/key-actions/block returns 403; valid succeeds, replay returns 409.
    let block_body = json!({ "keyPath": key_path });
    let block_no_facts = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_BLOCK_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "block-no-facts",
        180.0,
    );
    assert_eq!(
        h.client
            .post("/signing/key-actions/block")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", block_no_facts))
            .body(serde_json::to_string(&block_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Forbidden
    );
    let block_ucan = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(key_urn, SIGNING_KEY_BLOCK_ACTION.into(), BTreeMap::new())],
        vec![],
        Some(vec![json!({
            "type": "tinycloud.signing.key-admin/v1",
            "targetNode": h.node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "action": SIGNING_KEY_BLOCK_ACTION,
            "bodyHash": canonical_hash(&block_body),
        })]),
        "block-ok",
        180.0,
    );
    assert_eq!(
        h.client
            .post("/signing/key-actions/block")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", block_ucan.clone()))
            .body(serde_json::to_string(&block_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Ok
    );
    assert_eq!(
        h.client
            .post("/signing/key-actions/block")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", block_ucan))
            .body(serde_json::to_string(&block_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Conflict
    );
}

#[tokio::test]
async fn restricted_spaces_secrets_and_biometrics_rejected() {
    let h = SecurityHarness::setup().await;
    let owner = Identity::new_ed25519();

    for name in ["secrets", "biometrics"] {
        let space = SpaceId::new(owner.did.parse().unwrap(), name.parse().unwrap()).unwrap();
        h.create_space(&space).await;

        let alias_ucan = owner.sign_ucan_with_ttl(
            &h.node_did,
            vec![(
                format!("{space}/space"),
                "tinycloud.space/host".into(),
                BTreeMap::new(),
            )],
            vec![],
            None,
            &format!("alias-{name}"),
            120.0,
        );
        let alias_resp = h
            .client
            .post("/compute/aliases")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", alias_ucan))
            .json(&json!({ "space": space.to_string() }))
            .dispatch()
            .await;
        assert_eq!(alias_resp.status(), Status::BadRequest);
        let alias_err: Value = alias_resp.into_json().await.unwrap();
        assert_eq!(alias_err["error"], "compute_space_restricted");

        let schema = present_output_schema();
        let fn_cid = FunctionCid::of(WASI_PRESENT_TRUE_WASM);
        let put_ucan = owner.sign_ucan_with_ttl(
            &h.node_did,
            vec![(
                format!("{space}/space"),
                "tinycloud.space/host".into(),
                BTreeMap::new(),
            )],
            vec![],
            None,
            &format!("put-{name}"),
            120.0,
        );
        let put_resp = h
            .client
            .put(format!("/compute/spaces/{space}/bindings/check"))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", put_ucan))
            .json(&json!({
                "keyPath": "email",
                "functionCid": fn_cid.to_string(),
                "wasmBase64": encode_config(WASI_PRESENT_TRUE_WASM, STANDARD),
                "outputSchema": schema,
                "credentialPolicy": CredentialBindingPolicy {
                    allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
                    allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
                    credential_profile: EMAIL_KEY_HELD_PROFILE.to_string(),
                    credential_type: "opencredentials.email/v1".to_string(),
                    max_ttl_seconds: 120,
                    max_invocations: 5,
                },
                "confirmation": CustomCodeConfirmation {
                    function_cid: fn_cid,
                    output_schema_hash_hex: schema.hash_hex(),
                    confirmed_by: owner.did.clone(),
                },
            }))
            .dispatch()
            .await;
        assert_eq!(put_resp.status(), Status::BadRequest);
        let put_err: Value = put_resp.into_json().await.unwrap();
        assert_eq!(put_err["error"], "compute_space_restricted");
    }
}

#[tokio::test]
async fn purging_fenced_space_rejected_across_credential_compute_routes() {
    let h = SecurityHarness::setup().await;
    let owner = Identity::new_pkh_eip155();
    let app = Identity::new_ed25519();
    let space = SpaceId::new(owner.did.parse().unwrap(), "app".parse().unwrap()).unwrap();
    h.create_space(&space).await;

    let key_path = "email";
    let key_urn = format!("urn:tinycloud:signing:{}:credentials/{key_path}", owner.did);
    let create_body = json!({
        "keyPath": key_path,
        "purpose": "sd-jwt-kb/v1",
        "deletable": true,
    });
    let create_ucan = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_CREATE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        Some(vec![json!({
            "type": "tinycloud.signing.key-admin/v1",
            "targetNode": h.node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "action": SIGNING_KEY_CREATE_ACTION,
            "bodyHash": canonical_hash(&create_body),
        })]),
        "pkh-create-key",
        180.0,
    );
    let create_resp = h
        .client
        .post("/signing/keys")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", create_ucan))
        .body(serde_json::to_string(&create_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(create_resp.status(), Status::Ok);
    let holder_did = create_resp.into_json::<Value>().await.unwrap()["descriptor"]["holderDid"]
        .as_str()
        .unwrap()
        .to_string();

    let sd_jwt = issue_sd_jwt(
        &h.issuer_key,
        &holder_did,
        &[("emailDomain", json!("tinycloud.xyz"))],
    );
    let mut stage = BlockStage::from(tinycloud::config::StagingStorage::Memory)
        .stage(&space)
        .await
        .unwrap();
    stage.write_all(sd_jwt.as_bytes()).await.unwrap();
    stage.flush().await.unwrap();
    h.tinycloud
        .invoke_internal_kv_put::<BlockStage>(
            space.clone(),
            format!("credentials/{key_path}").parse().unwrap(),
            Metadata(Default::default()),
            stage,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("kv put failed: {e}"));

    // Register binding + both owner & app aliases before fencing.
    let schema = present_output_schema();
    let fn_cid = FunctionCid::of(WASI_PRESENT_TRUE_WASM);
    let put_body = json!({
        "keyPath": key_path,
        "functionCid": fn_cid.to_string(),
        "wasmBase64": encode_config(WASI_PRESENT_TRUE_WASM, STANDARD),
        "outputSchema": schema,
        "credentialPolicy": CredentialBindingPolicy {
            allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
            credential_profile: EMAIL_KEY_HELD_PROFILE.to_string(),
            credential_type: "opencredentials.email/v1".to_string(),
            max_ttl_seconds: 120,
            max_invocations: 5,
        },
        "confirmation": CustomCodeConfirmation {
            function_cid: fn_cid,
            output_schema_hash_hex: schema.hash_hex(),
            confirmed_by: owner.did.clone(),
        },
    });
    let put_ucan = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "pkh-put-binding",
        180.0,
    );
    assert_eq!(
        h.client
            .put(format!("/compute/spaces/{space}/bindings/check"))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", put_ucan))
            .json(&put_body)
            .dispatch()
            .await
            .status(),
        Status::Ok
    );

    let scope = SigningScopeCaveat {
        allowed_disclosures: BTreeSet::from(["/emailDomain".to_string()]),
        allowed_audiences: BTreeSet::from(["https://app.example".to_string()]),
        credential_profile: EMAIL_KEY_HELD_PROFILE.into(),
        credential_type: "opencredentials.email/v1".into(),
        max_ttl_seconds: 120,
        max_invocations: 5,
    };
    let cav: BTreeMap<String, Value> = scope_to_caveats(&scope).unwrap().0.into_iter().collect();
    let app_del_jwt = owner.sign_ucan_with_ttl(
        &app.did,
        vec![(key_urn.clone(), SIGNING_KB_JWT_ACTION.into(), cav)],
        vec![],
        None,
        "pkh-del-app",
        240.0,
    );
    let app_del_cid = h.record_delegation(&app_del_jwt).await;
    let app_alias_ucan = app.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![app_del_cid],
        None,
        "pkh-app-alias",
        120.0,
    );
    let app_alias_resp = h
        .client
        .post("/compute/aliases")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", app_alias_ucan))
        .json(&json!({ "space": space.to_string() }))
        .dispatch()
        .await;
    assert_eq!(app_alias_resp.status(), Status::Ok);
    let app_alias = app_alias_resp.into_json::<Value>().await.unwrap()["alias"]
        .as_str()
        .unwrap()
        .to_string();

    let owner_alias_ucan = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "pkh-owner-alias",
        120.0,
    );
    let owner_alias_resp = h
        .client
        .post("/compute/aliases")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", owner_alias_ucan))
        .json(&json!({ "space": space.to_string() }))
        .dispatch()
        .await;
    assert_eq!(owner_alias_resp.status(), Status::Ok);
    let owner_alias = owner_alias_resp.into_json::<Value>().await.unwrap()["alias"]
        .as_str()
        .unwrap()
        .to_string();

    // Fence the space as purging.
    let tx = h.conn.begin().await.unwrap();
    h.fence
        .fence_hmac(
            &tx,
            "space",
            "test",
            &h.ledger_keys
                .target_hmac("test", "space", &space.to_string())
                .unwrap(),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Direct did:pkh owner receives 410 Gone across alias, binding, and present routes.
    let owner_alias_after = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "pkh-owner-alias-fenced",
        120.0,
    );
    assert_eq!(
        h.client
            .post("/compute/aliases")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", owner_alias_after))
            .json(&json!({ "space": space.to_string() }))
            .dispatch()
            .await
            .status(),
        Status::Gone
    );

    let owner_put_after = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "pkh-owner-put-fenced",
        120.0,
    );
    assert_eq!(
        h.client
            .put(format!("/compute/spaces/{space}/bindings/check"))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", owner_put_after))
            .json(&put_body)
            .dispatch()
            .await
            .status(),
        Status::Gone
    );

    let owner_present_after = owner.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        None,
        "pkh-owner-present-fenced",
        120.0,
    );
    assert_eq!(
        h.client
            .post(format!(
                "/compute/spaces/{owner_alias}/bindings/check/present"
            ))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", owner_present_after))
            .json(&json!({ "audience": "https://app.example", "nonce": "n-owner-fenced" }))
            .dispatch()
            .await
            .status(),
        Status::Gone
    );

    // Non-owner app session gets 404 Not Found without leaking space_deleted.
    let app_present_after = app.sign_ucan_with_ttl(
        &h.node_did,
        vec![(key_urn, SIGNING_KB_JWT_ACTION.into(), BTreeMap::new())],
        vec![app_del_cid],
        None,
        "pkh-app-present-fenced",
        120.0,
    );
    assert_eq!(
        h.client
            .post(format!(
                "/compute/spaces/{app_alias}/bindings/check/present"
            ))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", app_present_after))
            .json(&json!({ "audience": "https://app.example", "nonce": "n-app-fenced" }))
            .dispatch()
            .await
            .status(),
        Status::NotFound
    );
}
