//! Security regression tests for `tinycloud.signing/*` and `/compute/aliases` / `/compute/spaces/*`
//! routes: UCAN replay protection, lifetime bounds, required signing facts, restricted spaces,
//! and `SpacePurgeFence` enforcement.

mod common;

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
use tinycloud_core::models::{signing_quota, space};
use tinycloud_core::sea_orm::{
    ActiveModelTrait as _, ActiveValue::Set, ColumnTrait as _, ConnectOptions,
    ConnectionTrait as _, Database, EntityTrait as _, QueryFilter as _, TransactionTrait as _,
};
use tinycloud_core::sea_orm_migration::MigratorTrait as _;
use tinycloud_core::signing_keys::{
    scope_to_caveats, SigningDeletionLedger, SigningQuotaStore, SigningScopeCaveat, SigningService,
    EMAIL_KEY_HELD_PROFILE, MAX_QUOTA_ROWS_PER_OWNER, SIGNING_KB_JWT_ACTION,
    SIGNING_KEY_BLOCK_ACTION, SIGNING_KEY_CREATE_ACTION,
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

#[derive(Clone)]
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

struct PgSchemaCleanup {
    url: String,
    schema: String,
}

impl Drop for PgSchemaCleanup {
    fn drop(&mut self) {
        let url = self.url.clone();
        let schema = self.schema.clone();
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                if let Ok(db) = Database::connect(ConnectOptions::new(url)).await {
                    let _ = db
                        .execute(tinycloud_core::sea_orm::Statement::from_sql_and_values(
                            tinycloud_core::sea_orm::DbBackend::Postgres,
                            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                             WHERE application_name = $1 AND pid <> pg_backend_pid()",
                            [schema.clone().into()],
                        ))
                        .await;
                    let _ = db
                        .execute_unprepared(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE"))
                        .await;
                }
            });
        })
        .join();
    }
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
    _pg_cleanup: Option<PgSchemaCleanup>,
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
        Self::setup_with_db(dir, db, None).await
    }

    async fn setup_postgres(test: &str) -> Option<Self> {
        let url = common::postgres_test_url(test)?;
        let admin = Database::connect(ConnectOptions::new(url.clone()))
            .await
            .unwrap();
        let schema = format!(
            "signing_quota_sec_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        admin
            .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        let cleanup = PgSchemaCleanup {
            url: url.clone(),
            schema: schema.clone(),
        };
        let sep = if url.contains('?') { '&' } else { '?' };
        let tagged_url = format!("{url}{sep}application_name={schema}");
        let mut options = ConnectOptions::new(tagged_url);
        options
            .max_connections(16)
            .sqlx_logging(false)
            .set_schema_search_path(schema);
        let db = Database::connect(options).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        Some(Self::setup_with_db(dir, db, Some(cleanup)).await)
    }

    async fn setup_with_db(
        dir: tempfile::TempDir,
        db: tinycloud_core::sea_orm::DatabaseConnection,
        pg_cleanup: Option<PgSchemaCleanup>,
    ) -> Self {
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
        let signing_quota_store = SigningQuotaStore::new(conn.clone())
            .with_sqlite_writer_lock(tinycloud.sqlite_writer_lock())
            .with_renewal_identity(tinycloud.renewal_identity());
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
            _pg_cleanup: pg_cleanup,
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

/// Signing requests over HTTP for one key of one owner.
struct KbJwtCaller<'a> {
    h: &'a SecurityHarness,
    owner_did: String,
    key_urn: String,
    sd_jwt: String,
}

impl KbJwtCaller<'_> {
    /// Grants `to` the right to sign, up to `max_invocations` times.
    async fn grant(
        &self,
        from: &Identity,
        to: &Identity,
        max_invocations: u64,
        proof: Vec<AuthCid>,
        nonce: &str,
        ttl_secs: f64,
    ) -> AuthCid {
        let jwt = from.sign_ucan_with_ttl(
            &to.did,
            vec![(
                self.key_urn.clone(),
                SIGNING_KB_JWT_ACTION.into(),
                signing_scope(max_invocations),
            )],
            proof,
            None,
            nonce,
            ttl_secs,
        );
        self.h.record_delegation(&jwt).await
    }

    async fn sign(&self, app: &Identity, grant: AuthCid, nonce: &str) -> Status {
        self.sign_with(app, vec![grant], nonce).await
    }

    async fn sign_with(&self, app: &Identity, grants: Vec<AuthCid>, nonce: &str) -> Status {
        sign_kb_jwt_request(
            self.h,
            &self.owner_did,
            &self.key_urn,
            &self.sd_jwt,
            app,
            grants,
            nonce,
        )
        .await
    }

    /// Uses taken from `grant`, or `None` when it has no counter.
    async fn used(&self, grant: AuthCid) -> Option<i64> {
        let id = hex::encode(tinycloud_core::hash::Hash::from(grant).as_ref());
        signing_quota::Entity::find_by_id(format!("grant:{id}:{}", self.key_urn))
            .one(&self.h.conn)
            .await
            .unwrap()
            .map(|row| row.used_count)
    }

    /// Rows counted for each app, smallest first.
    async fn app_rows(&self) -> Vec<i64> {
        let mut apps: BTreeMap<String, i64> = BTreeMap::new();
        for row in signing_quota::Entity::find()
            .filter(signing_quota::Column::QuotaKey.starts_with("rows:"))
            .all(&self.h.conn)
            .await
            .unwrap()
        {
            let app = row.quota_key.rsplit_once(':').unwrap().0.to_string();
            *apps.entry(app).or_default() += row.used_count;
        }
        let mut rows: Vec<_> = apps.into_values().collect();
        rows.sort_unstable();
        rows
    }
}

async fn sign_kb_jwt_request(
    h: &SecurityHarness,
    owner_did: &str,
    key_urn: &str,
    sd_jwt: &str,
    app: &Identity,
    grants: Vec<AuthCid>,
    nonce: &str,
) -> Status {
    let sd_hash = tinycloud_compute::compute_sd_hash(sd_jwt);
    let body = json!({
        "ownerDid": owner_did,
        "keyPath": "email",
        "aud": "https://app.example",
        "nonce": nonce,
        "sdJwtWithoutKb": sd_jwt,
        "sdHash": sd_hash,
    });
    let ucan = app.sign_ucan_with_ttl(
        &h.node_did,
        vec![(
            key_urn.to_string(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        grants,
        Some(vec![json!({
            "type": "tinycloud.signing.sign-kb-jwt/v1",
            "targetNode": h.node_did,
            "ownerDid": owner_did,
            "keyPath": "email",
            "purpose": "sd-jwt-kb/v1",
            "aud": "https://app.example",
            "sdHash": sd_hash,
            "bodyHash": canonical_hash(&body),
        })]),
        nonce,
        120.0,
    );
    h.client
        .post("/signing/sign/kb-jwt")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", ucan))
        .body(serde_json::to_string(&body).unwrap())
        .dispatch()
        .await
        .status()
}

fn signing_scope(max_invocations: u64) -> BTreeMap<String, Value> {
    scope_to_caveats(&SigningScopeCaveat {
        allowed_disclosures: BTreeSet::from(["/emailDomain".to_string()]),
        allowed_audiences: BTreeSet::from(["https://app.example".to_string()]),
        credential_profile: EMAIL_KEY_HELD_PROFILE.into(),
        credential_type: "opencredentials.email/v1".into(),
        max_ttl_seconds: 120,
        max_invocations,
    })
    .unwrap()
    .0
    .into_iter()
    .collect()
}

/// Creates `owner`'s email signing key and a credential held by it.
async fn kb_jwt_caller<'a>(h: &'a SecurityHarness, owner: &Identity) -> KbJwtCaller<'a> {
    let key_urn = format!("urn:tinycloud:signing:{}:credentials/email", owner.did);
    let create_body = json!({ "keyPath": "email", "purpose": "sd-jwt-kb/v1" });
    let create = owner.sign_ucan_with_ttl(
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
            "keyPath": "email",
            "action": SIGNING_KEY_CREATE_ACTION,
            "bodyHash": canonical_hash(&create_body),
        })]),
        "create",
        180.0,
    );
    let created = h
        .client
        .post("/signing/keys")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", create))
        .body(serde_json::to_string(&create_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(created.status(), Status::Ok);
    let holder_did = created.into_json::<Value>().await.unwrap()["descriptor"]["holderDid"]
        .as_str()
        .unwrap()
        .to_string();
    KbJwtCaller {
        h,
        owner_did: owner.did.clone(),
        key_urn,
        sd_jwt: issue_sd_jwt(
            &h.issuer_key,
            &holder_did,
            &[("emailDomain", json!("tinycloud.xyz"))],
        ),
    }
}

/// A call is counted against the grants that pass signing on to the caller.
/// A grant that is only cited by a delegation about something else keeps its
/// counter, and its app keeps its share.
#[tokio::test]
async fn a_call_counts_only_the_grants_that_authorize_it() {
    let h = SecurityHarness::setup().await;
    let owner = Identity::new_ed25519();
    let app = Identity::new_ed25519();
    let sibling = Identity::new_ed25519();
    let other = Identity::new_ed25519();
    let calls = kb_jwt_caller(&h, &owner).await;
    let app_root = calls
        .grant(&owner, &app, 10, vec![], "app-root", 36_000.0)
        .await;
    let sibling_root = calls
        .grant(&owner, &sibling, 2, vec![], "sibling-root", 36_000.0)
        .await;

    // `other` gives the app something of its own and cites the sibling's grant.
    let without_signing = (
        format!("tinycloud:{}:default/kv/notes", &other.did["did:".len()..]),
        "tinycloud.kv/get".to_string(),
        BTreeMap::new(),
    );
    let another_key = (
        format!("urn:tinycloud:signing:{}:credentials/email", other.did),
        SIGNING_KB_JWT_ACTION.to_string(),
        signing_scope(10),
    );
    for (n, capability) in [without_signing, another_key].into_iter().enumerate() {
        let cites = other.sign_ucan_with_ttl(
            &app.did,
            vec![capability],
            vec![sibling_root],
            None,
            &format!("cites-{n}"),
            30_000.0,
        );
        let cites = h.record_delegation(&cites).await;
        for call in 0..3 {
            assert_eq!(
                calls
                    .sign_with(&app, vec![app_root, cites], &format!("app-{n}-{call}"))
                    .await,
                Status::Ok,
                "delegation {n}, call {call}"
            );
        }
    }
    assert_eq!(calls.used(app_root).await, Some(6));
    assert_eq!(calls.used(sibling_root).await, None);
    assert_eq!(calls.app_rows().await, [1]);

    for (nonce, status) in [
        ("sibling-1", Status::Ok),
        ("sibling-2", Status::Ok),
        ("sibling-3", Status::TooManyRequests),
    ] {
        assert_eq!(calls.sign(&sibling, sibling_root, nonce).await, status);
    }
    assert_eq!(calls.app_rows().await, [1, 1]);
}

/// Every parent that passes signing on keeps its own limit, and each app
/// whose root authorizes the call has the call's rows in its share.
#[tokio::test]
async fn every_grant_that_authorizes_a_call_keeps_its_limit() {
    let h = SecurityHarness::setup().await;
    let owner = Identity::new_ed25519();
    let (first, second) = (Identity::new_ed25519(), Identity::new_ed25519());
    let shared = Identity::new_ed25519();
    let calls = kb_jwt_caller(&h, &owner).await;
    let first_root = calls
        .grant(&owner, &first, 5, vec![], "first-root", 36_000.0)
        .await;
    let second_root = calls
        .grant(&owner, &second, 3, vec![], "second-root", 36_000.0)
        .await;
    let from_first = calls
        .grant(&first, &shared, 5, vec![first_root], "from-first", 30_000.0)
        .await;
    let from_second = calls
        .grant(
            &second,
            &shared,
            3,
            vec![second_root],
            "from-second",
            30_000.0,
        )
        .await;
    let leaf = calls
        .grant(
            &shared,
            &shared,
            3,
            vec![from_first, from_second],
            "leaf",
            24_000.0,
        )
        .await;

    assert_eq!(calls.sign(&shared, leaf, "leaf-1").await, Status::Ok);
    for grant in [first_root, second_root, from_first, from_second, leaf] {
        assert_eq!(calls.used(grant).await, Some(1));
    }
    assert_eq!(calls.app_rows().await, [5, 5]);

    // Cited side by side, both parents and both roots are counted as well.
    let both = vec![from_first, from_second];
    for nonce in ["both-1", "both-2"] {
        assert_eq!(
            calls.sign_with(&shared, both.clone(), nonce).await,
            Status::Ok
        );
    }
    // The second root is spent for every call it authorizes, and only those.
    assert_eq!(
        calls.sign_with(&shared, both, "both-3").await,
        Status::TooManyRequests
    );
    assert_eq!(
        calls.sign(&shared, leaf, "leaf-2").await,
        Status::TooManyRequests
    );
    assert_eq!(calls.used(first_root).await, Some(3));
    for nonce in ["first-1", "first-2"] {
        assert_eq!(calls.sign(&shared, from_first, nonce).await, Status::Ok);
    }
    assert_eq!(
        calls.sign(&shared, from_first, "first-3").await,
        Status::TooManyRequests
    );
}

/// A UCAN valid from `not_before` until `end`, in unix seconds.
fn sign_ucan_between(
    from: &Identity,
    aud: &str,
    (resource, ability, caveats): (String, String, BTreeMap<String, Value>),
    nonce: &str,
    not_before: i64,
    end: i64,
) -> String {
    use tinycloud_auth::ssi::claims::jwt::NumericDate;
    let mut attenuation = Capabilities::new();
    attenuation.with_action(
        resource.parse().unwrap(),
        ability.parse::<UcanAbility>().unwrap(),
        [caveats],
    );
    Payload {
        issuer: from.vm.parse::<DIDURLBuf>().unwrap(),
        audience: aud.parse::<DIDBuf>().unwrap(),
        not_before: Some(NumericDate::try_from_seconds(not_before as f64).unwrap()),
        expiration: NumericDate::try_from_seconds(end as f64).unwrap(),
        nonce: Some(nonce.to_string()),
        facts: None::<Vec<Value>>,
        proof: vec![],
        attenuation,
    }
    .sign(from.jwk.get_algorithm().unwrap_or_default(), &from.jwk)
    .unwrap()
    .encode()
    .unwrap()
}

impl SecurityHarness {
    /// Registers `owner`'s renewal lease for `original` and returns its CID.
    async fn register_renewal_lease(&self, owner: &Identity, original: AuthCid) -> AuthCid {
        const RENEW: &str = "tinycloud.delegation/renew";
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let resource = format!("urn:cid:{original}");
        let renewer_did = self
            .tinycloud
            .renewal_identity()
            .unwrap()
            .renewer_did
            .clone();
        let lease = sign_ucan_between(
            owner,
            &renewer_did,
            (resource, RENEW.to_string(), BTreeMap::new()),
            "lease",
            now - 1,
            now + 3_600,
        );
        self.record_delegation(&lease).await
    }

    /// Issues one renewal stamp for `original` under `lease`.
    async fn issue_renewal_stamp(
        &self,
        original: AuthCid,
        lease: AuthCid,
        nonce: &str,
    ) -> Result<i64, tinycloud_core::renewal::RenewalStoreError> {
        use tinycloud_auth::authorization::{
            make_invocation_from_uris, InvocationOptions, TinyCloudInvocation,
        };
        use tinycloud_core::renewal::{StampIssue, RENEWER_KEY_CONTEXT};

        const RENEW: &str = "tinycloud.delegation/renew";
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let resource = format!("urn:cid:{original}");
        let renewer_did = self
            .tinycloud
            .renewal_identity()
            .unwrap()
            .renewer_did
            .clone();

        let seed = StaticSecret::new(vec![7u8; 32])
            .unwrap()
            .derive_key(RENEWER_KEY_CONTEXT);
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let renewer: JWK = serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "x": encode_config(public, URL_SAFE_NO_PAD),
            "d": encode_config(seed, URL_SAFE_NO_PAD),
        }))
        .unwrap();
        let method = format!("{renewer_did}#{}", renewer_did.rsplit(':').next().unwrap());
        let invocation = make_invocation_from_uris(
            [(resource.parse().unwrap(), [RENEW.parse().unwrap()])],
            &lease,
            &renewer,
            &method,
            (now + 60) as f64,
            InvocationOptions {
                nonce: Some(nonce.into()),
                proof: Some(vec![lease]),
                ..Default::default()
            },
        )
        .unwrap();
        let event = tinycloud_core::events::Invocation::from_header_ser::<TinyCloudInvocation>(
            &invocation.encode().unwrap(),
        )
        .unwrap();
        let replay_hash = event.content_hash();
        self.tinycloud
            .issue_renewal_stamp(StampIssue {
                invocation: event.0,
                original_cid: original.to_string(),
                lease_cid: lease.to_string(),
                replay_hash,
                replay_expires_at: now + 60,
            })
            .await
            .map(|record| record.new_end)
    }

    /// Registers `owner`'s renewal lease for `original` and renews it once.
    /// Returns the grant's new end.
    async fn renew(&self, owner: &Identity, original: AuthCid) -> i64 {
        let lease = self.register_renewal_lease(owner, original).await;
        self.issue_renewal_stamp(original, lease, "renew")
            .await
            .unwrap()
    }
}

async fn assert_renewed_grant_keeps_its_uses_after_its_signed_end(h: &SecurityHarness) {
    let owner = Identity::new_ed25519();
    let app = Identity::new_ed25519();
    let sibling = Identity::new_ed25519();
    let calls = kb_jwt_caller(h, &owner).await;
    let sibling_root = calls
        .grant(&owner, &sibling, 10, vec![], "sibling-root", 36_000.0)
        .await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let signed_end = now + 15;
    let root = sign_ucan_between(
        &owner,
        &app.did,
        (
            calls.key_urn.clone(),
            SIGNING_KB_JWT_ACTION.to_string(),
            signing_scope(2),
        ),
        "root",
        now - 1_000,
        signed_end,
    );
    let root = h.record_delegation(&root).await;
    let partial = sign_ucan_between(
        &owner,
        &app.did,
        (
            calls.key_urn.clone(),
            SIGNING_KB_JWT_ACTION.to_string(),
            signing_scope(2),
        ),
        "partial",
        now - 1_000,
        signed_end,
    );
    let partial = h.record_delegation(&partial).await;
    for nonce in ["first", "second"] {
        assert_eq!(calls.sign(&app, root, nonce).await, Status::Ok);
    }
    assert_eq!(calls.sign(&app, partial, "partial-1").await, Status::Ok);

    let renewed_end = h.renew(&owner, root).await;
    assert!(renewed_end > signed_end + 600);
    let partial_end = h.renew(&owner, partial).await;
    assert!(partial_end > signed_end + 600);

    while OffsetDateTime::now_utc().unix_timestamp() <= signed_end {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(
        calls.sign(&sibling, sibling_root, "sibling").await,
        Status::Ok
    );
    assert_eq!(calls.used(root).await, Some(2));
    assert_eq!(calls.used(partial).await, Some(1));
    assert_eq!(calls.app_rows().await, [1, 2]);
    assert_eq!(
        calls.sign(&app, root, "third").await,
        Status::TooManyRequests
    );
    assert_eq!(calls.sign(&app, partial, "partial-2").await, Status::Ok);
    assert_eq!(calls.used(partial).await, Some(2));
    assert_eq!(calls.app_rows().await, [1, 2]);
    assert_eq!(
        calls.sign(&app, partial, "partial-3").await,
        Status::TooManyRequests
    );
    for n in 0..60 {
        let sub = calls
            .grant(&app, &app, 1, vec![root], &format!("sub-{n}"), 300.0)
            .await;
        assert_eq!(
            calls.sign(&app, sub, &format!("sub-{n}-sign")).await,
            Status::TooManyRequests,
            "sub-grant {n}"
        );
    }
}

/// A renewed grant keeps its limit for as long as it can be used: uses taken
/// before the renewal was registered count after the signed end, through
/// another app's calls and under fresh sub-grants.
#[tokio::test]
async fn a_renewed_grant_keeps_its_uses_after_its_signed_end() {
    let h = SecurityHarness::setup().await;
    assert_renewed_grant_keeps_its_uses_after_its_signed_end(&h).await;
}

#[tokio::test]
async fn postgres_a_renewed_grant_keeps_its_uses_after_its_signed_end() {
    let Some(h) = SecurityHarness::setup_postgres(
        "postgres_a_renewed_grant_keeps_its_uses_after_its_signed_end",
    )
    .await
    else {
        return;
    };
    assert_renewed_grant_keeps_its_uses_after_its_signed_end(&h).await;
}

/// Concurrent renewal and signing of the same grant on PostgreSQL do not
/// deadlock, and the grant's invocation limit holds across its signed end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_concurrent_renewal_and_signing_keep_the_limit() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tinycloud_core::renewal::RenewalStoreError;

    let Some(h) =
        SecurityHarness::setup_postgres("postgres_concurrent_renewal_and_signing_keep_the_limit")
            .await
    else {
        return;
    };
    let h = Arc::new(h);
    let owner = Identity::new_ed25519();
    let app = Identity::new_ed25519();
    let sibling = Identity::new_ed25519();
    let calls = kb_jwt_caller(&h, &owner).await;
    let owner_did = calls.owner_did.clone();
    let key_urn = calls.key_urn.clone();
    let sd_jwt = calls.sd_jwt.clone();
    let sibling_root = calls
        .grant(&owner, &sibling, 100, vec![], "sibling-root", 36_000.0)
        .await;
    // Prepare sibling sub-grants before setting `signed_end` so setup time
    // never consumes the pre-expiry window under load.
    let mut sibling_subs = Vec::new();
    for i in 0..16 {
        sibling_subs.push(
            calls
                .grant(
                    &sibling,
                    &sibling,
                    2,
                    vec![sibling_root],
                    &format!("sib-sub-{i}"),
                    300.0,
                )
                .await,
        );
    }

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let signed_end = now + 15;
    let root = sign_ucan_between(
        &owner,
        &app.did,
        (
            calls.key_urn.clone(),
            SIGNING_KB_JWT_ACTION.to_string(),
            signing_scope(4),
        ),
        "concurrent-root",
        now - 600,
        signed_end,
    );
    let root = h.record_delegation(&root).await;
    let lease = h.register_renewal_lease(&owner, root).await;

    // Take 2 of 4 uses before the signed end so the counter exists and expires at signed_end.
    let admitted = Arc::new(AtomicUsize::new(0));
    for nonce in ["pre-1", "pre-2"] {
        assert_eq!(calls.sign(&app, root, nonce).await, Status::Ok);
        admitted.fetch_add(1, Ordering::SeqCst);
    }

    let renewed = Arc::new(AtomicUsize::new(0));
    let work = async {
        // Wait until shortly before signed_end so renewal, app signing, and
        // sibling cleanup race right across the signed_end boundary.
        while OffsetDateTime::now_utc().unix_timestamp() < signed_end - 3 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let mut tasks = Vec::new();

        // Renewer: issues stamps across signed_end under lock_original.
        {
            let h = Arc::clone(&h);
            let renewed = Arc::clone(&renewed);
            tasks.push(tokio::spawn(async move {
                for n in 0..8 {
                    match h
                        .issue_renewal_stamp(root, lease, &format!("race-renew-{n}"))
                        .await
                    {
                        Ok(new_end) => {
                            assert!(new_end > signed_end);
                            renewed.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(RenewalStoreError::LeaseUnavailable) => {}
                        Err(other) => panic!("unexpected renewal error: {other:?}"),
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            }));
        }

        // Sibling app: creates fresh counter rows across signed_end, triggering
        // refresh_expired_grants (lock_owner -> lock_original) and cleanup.
        for chunk in sibling_subs.chunks(8).enumerate() {
            let (worker, subs) = (chunk.0, chunk.1.to_vec());
            let h = Arc::clone(&h);
            let owner_did = owner_did.clone();
            let key_urn = key_urn.clone();
            let sd_jwt = sd_jwt.clone();
            let sibling = sibling.clone();
            tasks.push(tokio::spawn(async move {
                for (i, sub) in subs.into_iter().enumerate() {
                    let status = sign_kb_jwt_request(
                        &h,
                        &owner_did,
                        &key_urn,
                        &sd_jwt,
                        &sibling,
                        vec![sub],
                        &format!("sib-{worker}-{i}"),
                    )
                    .await;
                    assert_eq!(status, Status::Ok, "sibling worker {worker} call {i}");
                    tokio::time::sleep(Duration::from_millis(350)).await;
                }
            }));
        }

        // Renewed-grant app: signs with root and fresh sub-grants across signed_end.
        for worker in 0..2 {
            let h = Arc::clone(&h);
            let owner_did = owner_did.clone();
            let key_urn = key_urn.clone();
            let sd_jwt = sd_jwt.clone();
            let app = app.clone();
            let admitted = Arc::clone(&admitted);
            let renewed = Arc::clone(&renewed);
            tasks.push(tokio::spawn(async move {
                for i in 0..6 {
                    let target = if i % 2 == 1 && renewed.load(Ordering::SeqCst) > 0 {
                        let jwt = app.sign_ucan_with_ttl(
                            &app.did,
                            vec![(
                                key_urn.clone(),
                                SIGNING_KB_JWT_ACTION.into(),
                                signing_scope(2),
                            )],
                            vec![root],
                            None,
                            &format!("race-sub-{worker}-{i}"),
                            300.0,
                        );
                        h.record_delegation(&jwt).await
                    } else {
                        root
                    };
                    let status = sign_kb_jwt_request(
                        &h,
                        &owner_did,
                        &key_urn,
                        &sd_jwt,
                        &app,
                        vec![target],
                        &format!("app-{worker}-{i}"),
                    )
                    .await;
                    if status == Status::Ok {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    } else if status != Status::TooManyRequests
                        && status != Status::Unauthorized
                        && status != Status::Forbidden
                    {
                        panic!("unexpected signing status: {status}");
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }));
        }

        for task in tasks {
            task.await.unwrap();
        }
    };

    tokio::time::timeout(Duration::from_secs(60), work)
        .await
        .expect("concurrent renewal and signing timed out");

    assert!(
        renewed.load(Ordering::SeqCst) >= 1,
        "expected at least one renewal stamp"
    );
    while OffsetDateTime::now_utc().unix_timestamp() <= signed_end {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Drain any remaining invocations up to the cap of 4, then confirm refusal.
    for n in 0..4 {
        let status = calls.sign(&app, root, &format!("post-{n}")).await;
        if status == Status::Ok {
            admitted.fetch_add(1, Ordering::SeqCst);
        } else if status == Status::TooManyRequests {
            break;
        } else {
            panic!("unexpected post-race signing status: {status}");
        }
    }
    assert_eq!(admitted.load(Ordering::SeqCst), 4);
    assert_eq!(calls.used(root).await, Some(4));
    assert_eq!(
        calls.sign(&app, root, "after-limit").await,
        Status::TooManyRequests
    );
    let post_sub = calls
        .grant(&app, &app, 1, vec![root], "post-sub", 300.0)
        .await;
    assert_eq!(
        calls.sign(&app, post_sub, "post-sub-sign").await,
        Status::TooManyRequests
    );
}

/// Every row a call creates is counted against the app its root grant was
/// issued to, however deep the chain; another app's grants are not affected
/// by that count, and each grant's own invocation limit holds.
#[tokio::test]
async fn sibling_apps_sign_independently_under_one_owner() {
    let h = SecurityHarness::setup().await;
    let owner = Identity::new_ed25519();
    let app = Identity::new_ed25519();
    let sibling = Identity::new_ed25519();
    let calls = kb_jwt_caller(&h, &owner).await;

    // The owner already has 10,000 counters from earlier grants.
    h.conn
        .execute_unprepared(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000)
             INSERT INTO signing_quota (quota_key, owner_did, used_count, expires_at, updated_at)
             SELECT 'grant:earlier' || i, '{}', 1, '9999-12-31T23:59:59Z', '2026-01-01T00:00:00Z'
             FROM n",
            owner.did
        ))
        .await
        .unwrap();

    let app_root = calls
        .grant(&owner, &app, 10_000, vec![], "app-root", 36_000.0)
        .await;
    let sibling_root = calls
        .grant(&owner, &sibling, 10_000, vec![], "sibling-root", 36_000.0)
        .await;
    assert_eq!(calls.sign(&app, app_root, "app-direct").await, Status::Ok);
    let mut deepest = app_root;
    for (nonce, ttl) in [
        ("app-1", 30_000.0),
        ("app-2", 24_000.0),
        ("app-3", 18_000.0),
    ] {
        deepest = calls
            .grant(&app, &app, 10_000, vec![deepest], nonce, ttl)
            .await;
        let sign_nonce = format!("{nonce}-sign");
        assert_eq!(calls.sign(&app, deepest, &sign_nonce).await, Status::Ok);
    }

    // One root row and three sub-grant rows, all counted for the app, each in
    // the period it expires in.
    let count = signing_quota::Entity::find()
        .filter(signing_quota::Column::QuotaKey.starts_with("rows:"))
        .all(&h.conn)
        .await
        .unwrap();
    assert_eq!(count.iter().map(|row| row.used_count).sum::<i64>(), 4);
    assert_eq!(count.len(), 4);

    // With its share taken the app keeps its existing grants but gets no
    // further rows; the sibling's direct and nested grants still sign.
    let mut taken: signing_quota::ActiveModel = count[0].clone().into();
    taken.used_count = Set(MAX_QUOTA_ROWS_PER_OWNER as i64);
    taken.update(&h.conn).await.unwrap();
    let fresh = calls
        .grant(&app, &app, 10_000, vec![deepest], "app-fresh", 12_000.0)
        .await;
    assert_eq!(
        calls.sign(&app, fresh, "app-refused").await,
        Status::TooManyRequests
    );
    assert_eq!(calls.sign(&app, deepest, "app-again").await, Status::Ok);
    let another_root = calls
        .grant(&owner, &app, 10_000, vec![], "app-another-root", 36_000.0)
        .await;
    assert_eq!(
        calls
            .sign(&app, another_root, "app-another-root-sign")
            .await,
        Status::TooManyRequests
    );
    assert_eq!(
        calls.sign(&sibling, sibling_root, "sibling-direct").await,
        Status::Ok
    );
    let once = calls
        .grant(
            &sibling,
            &sibling,
            1,
            vec![sibling_root],
            "sibling-once",
            30_000.0,
        )
        .await;
    assert_eq!(
        calls.sign(&sibling, once, "sibling-nested").await,
        Status::Ok
    );
    assert_eq!(
        calls.sign(&sibling, once, "sibling-spent").await,
        Status::TooManyRequests
    );
}
