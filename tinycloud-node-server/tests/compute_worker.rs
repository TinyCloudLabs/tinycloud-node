//! `tinycloud-node compute-worker` runs a call end to end through the
//! supervisor, with the same arguments the node passes.

use tinycloud_compute::worker::{WorkerOutcome, WorkerRequest, WorkerSupervisor};
use tinycloud_compute::{ComputeConfig, ComputeLimits, ComputeRuntime, ExecutionTier, NodeProfile};

/// `(module (memory (export "memory") 1) (func (export "_start")))`.
const EMPTY_START: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: () -> ()
    0x03, 0x02, 0x01, 0x00, // func 0: type 0
    0x05, 0x03, 0x01, 0x00, 0x01, // memory: min 1 page
    0x07, 0x13, 0x02, // exports: 2
    0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // "_start" func 0
    0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // "memory" memory 0
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: empty body
];

/// Minimal WASI module emitting `{ "present" : true }` to stdout via `fd_write`.
const WASI_PRESENT_TRUE_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // Type section (id 1): 2 types
    0x01, 0x0c, 0x02, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x00,
    // Import section (id 2): wasi_snapshot_preview1.fd_write
    0x02, 0x23, 0x01, 0x16, b'w', b'a', b's', b'i', b'_', b's', b'n', b'a', b'p', b's', b'h', b'o',
    b't', b'_', b'p', b'r', b'e', b'v', b'i', b'e', b'w', b'1', 0x08, b'f', b'd', b'_', b'w', b'r',
    b'i', b't', b'e', 0x00, 0x00, // Function section (id 3)
    0x03, 0x02, 0x01, 0x01, // Memory section (id 5)
    0x05, 0x03, 0x01, 0x00, 0x01, // Export section (id 7)
    0x07, 0x13, 0x02, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x01, 0x06, b'm', b'e', b'm',
    b'o', b'r', b'y', 0x02, 0x00,
    // Code section (id 10): body 28 bytes (0x1c), section 30 bytes (0x1e)
    0x0a, 0x1e, 0x01, 0x1c, 0x00, 0x41, 0x00, 0x41, 0x80, 0x02, 0x36, 0x02, 0x00, 0x41, 0x04, 0x41,
    0x14, 0x36, 0x02, 0x00, 0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0x00, 0x1a, 0x0b,
    // Data section (id 11): 20 bytes at offset 256
    0x0b, 0x1b, 0x01, 0x00, 0x41, 0x80, 0x02, 0x0b, 0x14, b'{', b' ', b'"', b'p', b'r', b'e', b's',
    b'e', b'n', b't', b'"', b' ', b':', b' ', b't', b'r', b'u', b'e', b' ', b'}',
];

struct Agent {
    jwk: tinycloud_auth::ssi::jwk::JWK,
    vm: String,
    did: String,
}

impl Agent {
    fn new() -> Self {
        use tinycloud_auth::resolver::DID_METHODS;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};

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

    fn sign_ucan(
        &self,
        aud: &str,
        caps: Vec<(
            String,
            String,
            std::collections::BTreeMap<String, serde_json::Value>,
        )>,
        proof: Vec<tinycloud_auth::authorization::Cid>,
        facts: Vec<serde_json::Value>,
        nonce: &str,
    ) -> String {
        use tinycloud_auth::ssi::{
            claims::jwt::NumericDate,
            dids::{DIDBuf, DIDURLBuf},
            ucan::Payload,
        };
        use tinycloud_auth::ucan_capabilities_object::{Ability as UcanAbility, Capabilities};

        let mut attenuation = Capabilities::new();
        for (res, ab, cav) in caps {
            attenuation.with_action(
                res.parse().unwrap(),
                ab.parse::<UcanAbility>().unwrap(),
                [cav],
            );
        }
        let ttl_secs = if proof.is_empty() { 240.0 } else { 180.0 };
        let exp = NumericDate::try_from_seconds(
            time::OffsetDateTime::now_utc().unix_timestamp() as f64 + ttl_secs,
        )
        .unwrap();
        Payload {
            issuer: self.vm.parse::<DIDURLBuf>().unwrap(),
            audience: aud.parse::<DIDBuf>().unwrap(),
            not_before: None,
            expiration: exp,
            nonce: Some(nonce.to_string()),
            facts: Some(facts),
            proof,
            attenuation,
        }
        .sign(self.jwk.get_algorithm().unwrap_or_default(), &self.jwk)
        .unwrap()
        .encode()
        .unwrap()
    }

    fn sign_owner_ucan(
        &self,
        aud: &str,
        caps: Vec<(
            String,
            String,
            std::collections::BTreeMap<String, serde_json::Value>,
        )>,
        facts: Vec<serde_json::Value>,
        nonce: &str,
        ttl_secs: f64,
    ) -> String {
        use tinycloud_auth::ssi::{
            claims::jwt::NumericDate,
            dids::{DIDBuf, DIDURLBuf},
            ucan::Payload,
        };
        use tinycloud_auth::ucan_capabilities_object::{Ability as UcanAbility, Capabilities};

        let mut attenuation = Capabilities::new();
        for (res, ab, cav) in caps {
            attenuation.with_action(
                res.parse().unwrap(),
                ab.parse::<UcanAbility>().unwrap(),
                [cav],
            );
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp() as f64;
        let nbf = NumericDate::try_from_seconds(now).unwrap();
        let exp = NumericDate::try_from_seconds(now + ttl_secs).unwrap();
        Payload {
            issuer: self.vm.parse::<DIDURLBuf>().unwrap(),
            audience: aud.parse::<DIDBuf>().unwrap(),
            not_before: Some(nbf),
            expiration: exp,
            nonce: Some(nonce.to_string()),
            facts: Some(facts),
            proof: vec![],
            attenuation,
        }
        .sign(self.jwk.get_algorithm().unwrap_or_default(), &self.jwk)
        .unwrap()
        .encode()
        .unwrap()
    }
}

fn node_worker(config: &ComputeConfig) -> WorkerSupervisor {
    WorkerSupervisor::new(
        env!("CARGO_BIN_EXE_tinycloud-node"),
        tinycloud::compute::worker_command_args(config),
    )
}

#[test]
fn node_binary_serves_a_call_as_compute_worker() {
    let config = ComputeConfig {
        enabled: true,
        profile: NodeProfile::Local,
        ..ComputeConfig::default()
    };
    let runtime = ComputeRuntime::new().unwrap();
    let tier = config.effective_execution_tier();
    let artifact = runtime.precompile(tier, EMPTY_START).unwrap();
    let request = WorkerRequest::new(&artifact, ComputeLimits::FREE, 1_765_000_000);
    let call = node_worker(&config).run(&request, &artifact, b"").unwrap();
    assert!(
        matches!(call.response.outcome, WorkerOutcome::Completed { .. }),
        "{:?}",
        call.response.outcome
    );
    assert!(call.response.isolation.no_new_privs);
    assert!(call.output.is_empty());
}

#[test]
fn node_binary_refuses_unknown_worker_arguments() {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_tinycloud-node"))
        .args(["compute-worker", "--network-isolation", "off"])
        .stdin(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
}

#[test]
fn execution_tier_defaults_to_cranelift() {
    assert_eq!(
        ComputeConfig::default().effective_execution_tier(),
        ExecutionTier::Cranelift
    );
}

#[tokio::test]
async fn http_signing_and_compute_bindings_enforce_auth_sd_jwt_quotas_and_worker_execution() {
    use base64::{encode_config, URL_SAFE_NO_PAD};
    use ed25519_dalek::{Signer as _, SigningKey};
    use futures::AsyncWriteExt as _;
    use rocket::{
        http::{ContentType, Header, Status},
        local::asynchronous::Client,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
    use time::OffsetDateTime;
    use tinycloud::{
        compute::{ComputeService, NodeComputeSigner},
        compute_signing_routes,
        config::Config,
        issuer_set::{CredentialIssuerConfig, IssuerSet, EMAIL_KEY_HELD_PROFILE},
        policy_v3::PolicyV3Runtime,
        quota::QuotaCache,
        routes::info,
        storage::file_system::FileSystemConfig,
        tee::TeeContext,
        TinyCloud,
    };
    use tinycloud_auth::{authorization::Cid as AuthCid, resource::SpaceId, ssi::dids::DIDBuf};
    use tinycloud_compute::binding::{CustomCodeConfirmation, Provenance};
    use tinycloud_compute::schema::Schema;
    use tinycloud_compute::{
        compute_sd_hash, CredentialBindingPolicy, FunctionCid, OpaqueSpaceAlias,
        SignedComputeReceipt, COMPUTE_RECEIPT_SIGNING_DOMAIN,
    };
    use tinycloud_core::{
        compute_aliases::ComputeAliasStore,
        compute_bindings::ComputeBindingStore,
        encryption::ColumnEncryption,
        encryption_network::{EncryptionService, LocalOneOfOneBackend},
        keys::StaticSecret,
        migrations::Migrator,
        sea_orm::{ActiveModelTrait as _, ActiveValue::Set, ConnectOptions, Database},
        sea_orm_migration::MigratorTrait,
        signing_keys::{
            parse_signing_scope_caveat, scope_to_caveats, verify_rebind_signature,
            SigningDeletionLedger, SigningQuotaStore, SigningScopeCaveat, SigningService,
            REBIND_SOURCE_PROOF_TYPE, REBIND_TARGET_POP_TYPE, SIGNING_KB_JWT_ACTION,
            SIGNING_KEY_BLOCK_ACTION, SIGNING_KEY_CREATE_ACTION, SIGNING_KEY_DELETE_ACTION,
            SIGNING_KEY_UNBLOCK_ACTION,
        },
        storage::{either::Either, ImmutableStaging as _, StorageConfig as _, StorageSetup as _},
        types::{Metadata, SpaceIdWrap},
        RecoveringConnection,
    };

    fn issue_sd_jwt(
        issuer_key: &SigningKey,
        typ: &str,
        holder_did: &str,
        disclosures: &[(&str, Value)],
    ) -> String {
        let holder_pk =
            tinycloud_auth::share_email_evidence::did_key_public_key(holder_did).unwrap();
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();
        let exp_secs = now_secs + 3600;
        let mut raw_discs = Vec::new();
        let mut digests = Vec::new();
        for (i, (k, v)) in disclosures.iter().enumerate() {
            let disc_json = serde_json::to_vec(&json!([format!("salt-{i}"), k, v])).unwrap();
            let disc_b64 = encode_config(disc_json, URL_SAFE_NO_PAD);
            let digest = encode_config(Sha256::digest(disc_b64.as_bytes()), URL_SAFE_NO_PAD);
            digests.push(digest);
            raw_discs.push(disc_b64);
        }
        let hdr = encode_config(
            serde_json::to_vec(&json!({
                "alg": "EdDSA",
                "typ": typ,
                "kid": "did:web:issuer.credentials.org#k1",
            }))
            .unwrap(),
            URL_SAFE_NO_PAD,
        );
        let pay = encode_config(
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
                "exp": exp_secs,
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
        let signing_input = format!("{hdr}.{pay}");
        let sig = issuer_key.sign(signing_input.as_bytes());
        let mut out = format!(
            "{signing_input}.{}~",
            encode_config(sig.to_bytes(), URL_SAFE_NO_PAD)
        );
        for d in raw_discs {
            out.push_str(&d);
            out.push('~');
        }
        out
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("node.sqlite");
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
    let owner = Agent::new();
    let space = SpaceId::new(owner.did.parse::<DIDBuf>().unwrap(), "app".parse().unwrap()).unwrap();
    storage.create(&space).await.unwrap();
    let key_setup = StaticSecret::new(vec![7u8; 32]).unwrap();
    let node_did = key_setup.node_did();
    let witnesses = vec!["https://custom-witness.example".to_string()];

    let mut cfg = Config::default();
    cfg.compute.enabled = true;
    cfg.compute.profile = NodeProfile::Local;
    cfg.compute.network_isolation = Some(tinycloud_compute::worker::NetworkIsolation::BestEffort);
    cfg.compute.signing_deletion_ledger_path = Some(dir.path().join("signing-deletions.jsonl"));
    cfg.compute.witness_audiences = witnesses.clone();

    let tinycloud = TinyCloud::new(conn.clone(), Either::B(storage), key_setup.clone())
        .await
        .unwrap()
        .with_witness_audiences(witnesses.clone());
    let policy_v3 = PolicyV3Runtime::new(conn.clone(), node_did.clone(), key_setup.clone());
    let enc_backend = Arc::new(LocalOneOfOneBackend::new(ColumnEncryption::new([3u8; 32])));
    let encryption_service = EncryptionService::new(conn.clone(), node_did.clone(), enc_backend);
    let signing_ledger =
        Arc::new(SigningDeletionLedger::open(&dir.path().join("signing-deletions.jsonl")).unwrap());
    let signing_service = SigningService::new(
        conn.clone(),
        ColumnEncryption::for_signing_keys([4u8; 32]),
        node_did.clone(),
        witnesses.clone(),
        Some(signing_ledger),
    );
    let signing_quota_store = SigningQuotaStore::new(conn.clone());
    let compute_alias_store = ComputeAliasStore::new(conn.clone());
    let compute_binding_store = ComputeBindingStore::new(conn.clone());
    let node_signer = NodeComputeSigner::derive_from_root(key_setup.as_bytes(), node_did.clone());
    let receipt_verifying_key = node_signer.verifying_key();
    let receipt_signer_did = node_signer.receipt_signer_did();
    let receipt_public_key_b64u = node_signer.receipt_public_key_b64u();
    assert_ne!(receipt_signer_did, node_did);
    let node_identity_pk =
        tinycloud_auth::share_email_evidence::did_key_public_key(&node_did).unwrap();
    let node_identity_vk = ed25519_dalek::VerifyingKey::from_bytes(&node_identity_pk).unwrap();
    let compute_service = ComputeService::new(cfg.compute.clone(), key_setup.clone())
        .unwrap()
        .with_worker_program(PathBuf::from(env!("CARGO_BIN_EXE_tinycloud-node")));

    let mut issuer_seed = [0u8; 32];
    for (idx, byte) in issuer_seed.iter_mut().enumerate() {
        *byte = (idx as u8).wrapping_mul(7).wrapping_add(13);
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
    let quota_cache = QuotaCache::new(None, None);
    let tee_ctx: Option<TeeContext> = None;

    let rocket = rocket::build()
        .manage(cfg)
        .manage(tee_ctx)
        .manage(quota_cache)
        .manage(encryption_service)
        .manage(tinycloud::invocation_replay::InvocationReplayCache::new(
            tinycloud.connection().clone(),
        ))
        .manage(tinycloud)
        .manage(policy_v3)
        .manage(signing_service)
        .manage(signing_quota_store)
        .manage(compute_alias_store)
        .manage(compute_binding_store)
        .manage(node_signer)
        .manage(compute_service)
        .manage(issuers)
        .mount("/", compute_signing_routes())
        .mount("/", rocket::routes![info]);
    let client = Client::tracked(rocket).await.unwrap();

    // MF-2d & Bobbie M3: /info advertises compute-v1, signing-keys-v1, and dedicated receipt signer.
    let info_resp = client.get("/info").dispatch().await;
    assert_eq!(info_resp.status(), Status::Ok);
    let info_json: Value = info_resp.into_json().await.unwrap();
    let features = info_json["features"].as_array().unwrap();
    assert!(features.iter().any(|f| f == "compute-v1"), "{features:?}");
    assert!(
        features.iter().any(|f| f == "signing-keys-v1"),
        "{features:?}"
    );
    assert_eq!(info_json["compute"]["receiptSignerDid"], receipt_signer_did);
    assert_eq!(
        info_json["compute"]["receiptPublicKey"],
        receipt_public_key_b64u
    );
    assert_ne!(
        info_json["compute"]["receiptSignerDid"],
        info_json["nodeId"]
    );

    let delegate_mid = Agent::new();
    let session_a = Agent::new();
    let session_b = Agent::new();
    let key_path = "email";
    let key_urn = format!("urn:tinycloud:signing:{}:credentials/{key_path}", owner.did);

    // Owner creates signing key.
    let create_body = json!({
        "keyPath": key_path,
        "purpose": "sd-jwt-kb/v1",
        "deletable": true,
    });
    let create_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_CREATE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![json!({
            "type": "tinycloud.signing.key-admin/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "action": SIGNING_KEY_CREATE_ACTION,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&create_body),
        })],
        "n-create-1",
    );
    let create_resp = client
        .post("/signing/keys")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", create_ucan))
        .body(serde_json::to_string(&create_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(create_resp.status(), Status::Ok);
    let create_val: Value = create_resp.into_json().await.unwrap();
    let holder_did = create_val["descriptor"]["holderDid"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(create_val["descriptor"]["alg"], "EdDSA");
    assert_eq!(create_val["descriptor"]["deletable"], true);

    // MF-1a: Unauthenticated GET fails; authenticated GET with non-signing cap fails; matching signing cap succeeds.
    let unauth_get = client
        .get(format!(
            "/signing/keys/{}/credentials/{key_path}",
            owner.did
        ))
        .dispatch()
        .await;
    assert!(!unauth_get.status().class().is_success());

    tinycloud_core::models::space::ActiveModel {
        id: Set(SpaceIdWrap(space.clone())),
    }
    .insert(&conn)
    .await
    .unwrap();
    let wrong_get_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/info".into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "n-get-wrong",
    );
    let wrong_get = client
        .get(format!(
            "/signing/keys/{}/credentials/{key_path}",
            owner.did
        ))
        .header(Header::new("Authorization", wrong_get_ucan))
        .dispatch()
        .await;
    assert_eq!(wrong_get.status(), Status::Forbidden);

    let auth_get_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![json!({
            "type": "tinycloud.signing.key-describe/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
        })],
        "n-get-ok",
    );
    let ok_get = client
        .get(format!(
            "/signing/keys/{}/credentials/{key_path}",
            owner.did
        ))
        .header(Header::new("Authorization", auth_get_ucan))
        .dispatch()
        .await;
    assert_eq!(ok_get.status(), Status::Ok);
    let get_val: Value = ok_get.into_json().await.unwrap();
    assert_eq!(get_val["descriptor"]["holderDid"], holder_did);

    // MF-1b & MF-1d: Delegated root -> sub_a / sub_b persistence across sub-delegations.
    let scope = SigningScopeCaveat {
        allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
        allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
        credential_profile: EMAIL_KEY_HELD_PROFILE.to_string(),
        credential_type: "opencredentials.email/v1".to_string(),
        max_ttl_seconds: 120,
        max_invocations: 2,
    };
    let caveats_map: BTreeMap<String, Value> =
        scope_to_caveats(&scope).unwrap().0.into_iter().collect();
    assert!(parse_signing_scope_caveat(&scope_to_caveats(&scope).unwrap(), &witnesses).is_ok());

    async fn record_delegation(tc: &TinyCloud, jwt: &str) -> AuthCid {
        let del = tinycloud_core::events::SerializedEvent::<tinycloud_core::util::DelegationInfo>::from_header_ser::<tinycloud_auth::authorization::TinyCloudDelegation>(jwt).unwrap();
        let res = tc
            .delegate(del)
            .await
            .unwrap_or_else(|e| panic!("delegate failed: {e}"));
        res.delegation_cids[0]
            .to_cid(0x55)
            .to_string()
            .parse()
            .unwrap()
    }

    let tc = client.rocket().state::<TinyCloud>().unwrap();
    tc.seed_store_sizes().await.unwrap();
    let root_del_jwt = owner.sign_ucan(
        &delegate_mid.did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            caveats_map.clone(),
        )],
        vec![],
        vec![],
        "del-root",
    );
    let root_cid = record_delegation(tc, &root_del_jwt).await;

    let sub_a_jwt = delegate_mid.sign_ucan(
        &session_a.did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            caveats_map.clone(),
        )],
        vec![root_cid],
        vec![],
        "del-sub-a",
    );
    let sub_a_cid = record_delegation(tc, &sub_a_jwt).await;

    let sub_b_jwt = delegate_mid.sign_ucan(
        &session_b.did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            caveats_map.clone(),
        )],
        vec![root_cid],
        vec![],
        "del-sub-b",
    );
    let sub_b_cid = record_delegation(tc, &sub_b_jwt).await;

    let sd_jwt_domain_only = issue_sd_jwt(
        &issuer_key,
        "vc+sd-jwt",
        &holder_did,
        &[("emailDomain", json!("tinycloud.xyz"))],
    );
    let sd_jwt_bare_typ = issue_sd_jwt(
        &issuer_key,
        "sd-jwt",
        &holder_did,
        &[("emailDomain", json!("tinycloud.xyz"))],
    );
    let sd_jwt_both = issue_sd_jwt(
        &issuer_key,
        "vc+sd-jwt",
        &holder_did,
        &[
            ("email", json!("alice@tinycloud.xyz")),
            ("emailDomain", json!("tinycloud.xyz")),
        ],
    );

    // Reject caller-supplied iat (Bobbie M1/M2) and over-ceiling ttlSecs on POST /signing/sign/kb-jwt.
    let caller_iat_body = json!({
        "keyPath": key_path,
        "aud": "https://app.example",
        "nonce": "nonce-caller-iat-0123456789",
        "sdJwtWithoutKb": sd_jwt_domain_only,
        "iat": 1000,
    });
    let caller_iat_sd_hash = compute_sd_hash(&sd_jwt_domain_only);
    let caller_iat_ucan = session_a.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![sub_a_cid],
        vec![json!({
            "type": "tinycloud.signing.sign-kb-jwt/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "purpose": "sd-jwt-kb/v1",
            "aud": "https://app.example",
            "sdHash": caller_iat_sd_hash,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&caller_iat_body),
        })],
        "inv-caller-iat",
    );
    assert_eq!(
        client
            .post("/signing/sign/kb-jwt")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", caller_iat_ucan))
            .body(serde_json::to_string(&caller_iat_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::BadRequest
    );

    let over_ttl_body = json!({
        "keyPath": key_path,
        "aud": "https://app.example",
        "nonce": "nonce-over-ttl-0123456789",
        "sdJwtWithoutKb": sd_jwt_domain_only,
        "ttlSecs": 999,
    });
    let over_ttl_ucan = session_a.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![sub_a_cid],
        vec![json!({
            "type": "tinycloud.signing.sign-kb-jwt/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "purpose": "sd-jwt-kb/v1",
            "aud": "https://app.example",
            "sdHash": caller_iat_sd_hash,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&over_ttl_body),
        })],
        "inv-over-ttl",
    );
    assert_eq!(
        client
            .post("/signing/sign/kb-jwt")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", over_ttl_ucan))
            .body(serde_json::to_string(&over_ttl_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Forbidden
    );

    // Reject bare typ="sd-jwt" on POST /signing/sign/kb-jwt.
    let bad_typ_hash = compute_sd_hash(&sd_jwt_bare_typ);
    let bad_typ_body = json!({
        "keyPath": key_path,
        "aud": "https://app.example",
        "nonce": "nonce-bad-typ-0123456789ab",
        "sdJwtWithoutKb": sd_jwt_bare_typ,
        "sdHash": bad_typ_hash,
    });
    let bad_typ_ucan = session_a.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![sub_a_cid],
        vec![json!({
            "type": "tinycloud.signing.sign-kb-jwt/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "purpose": "sd-jwt-kb/v1",
            "aud": "https://app.example",
            "sdHash": bad_typ_hash,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&bad_typ_body),
        })],
        "inv-bad-typ",
    );
    let bad_typ_resp = client
        .post("/signing/sign/kb-jwt")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", bad_typ_ucan))
        .body(serde_json::to_string(&bad_typ_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(bad_typ_resp.status(), Status::Forbidden);

    // Reject disallowed disclosure /email on POST /signing/sign/kb-jwt.
    let bad_disc_hash = compute_sd_hash(&sd_jwt_both);
    let bad_disc_body = json!({
        "keyPath": key_path,
        "aud": "https://app.example",
        "nonce": "nonce-bad-disc-0123456789a",
        "sdJwtWithoutKb": sd_jwt_both,
        "sdHash": bad_disc_hash,
    });
    let bad_disc_ucan = session_a.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![sub_a_cid],
        vec![json!({
            "type": "tinycloud.signing.sign-kb-jwt/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "purpose": "sd-jwt-kb/v1",
            "aud": "https://app.example",
            "sdHash": bad_disc_hash,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&bad_disc_body),
        })],
        "inv-bad-disc",
    );
    let bad_disc_resp = client
        .post("/signing/sign/kb-jwt")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", bad_disc_ucan))
        .body(serde_json::to_string(&bad_disc_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(bad_disc_resp.status(), Status::Forbidden);

    // Consume 2/2 quota via session_a -> sub_a -> root, verifying node clock iat and clamped expiresAt.
    let now_before = OffsetDateTime::now_utc().unix_timestamp();
    let ok_sd_hash = compute_sd_hash(&sd_jwt_domain_only);
    for idx in 0..2 {
        let sign_body = json!({
            "keyPath": key_path,
            "aud": "https://app.example",
            "nonce": format!("nonce-valid-0123456789ab{idx}"),
            "sdJwtWithoutKb": sd_jwt_domain_only,
            "sdHash": ok_sd_hash,
            "ttlSecs": 60,
        });
        let sign_ucan = session_a.sign_ucan(
            &node_did,
            vec![(key_urn.clone(), SIGNING_KB_JWT_ACTION.into(), BTreeMap::new())],
            vec![sub_a_cid],
            vec![json!({
                "type": "tinycloud.signing.sign-kb-jwt/v1",
                "targetNode": node_did,
                "ownerDid": owner.did,
                "keyPath": key_path,
                "purpose": "sd-jwt-kb/v1",
                "aud": "https://app.example",
                "sdHash": ok_sd_hash,
                "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&sign_body),
            })],
            &format!("inv-sign-{idx}"),
        );
        let resp = client
            .post("/signing/sign/kb-jwt")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", sign_ucan))
            .body(serde_json::to_string(&sign_body).unwrap())
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let view: Value = resp.into_json().await.unwrap();
        assert_eq!(view["sdHash"], ok_sd_hash);
        assert_eq!(view["holderDid"], holder_did);
        let issued_at = view["issuedAt"].as_i64().unwrap();
        let expires_at = view["expiresAt"].as_i64().unwrap();
        assert!(
            issued_at >= now_before,
            "expected node clock >= {now_before}, got {issued_at}"
        );
        assert!(
            expires_at > issued_at && expires_at <= issued_at + 60,
            "unexpected expiresAt={expires_at} vs issuedAt={issued_at}"
        );
    }

    // Fresh sub-delegation session_b -> sub_b -> root hits root ceiling (429 key_limit_exceeded).
    let over_body = json!({
        "keyPath": key_path,
        "aud": "https://app.example",
        "nonce": "nonce-over-0123456789abcd",
        "sdJwtWithoutKb": sd_jwt_domain_only,
        "sdHash": ok_sd_hash,
    });
    let over_ucan = session_b.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![sub_b_cid],
        vec![json!({
            "type": "tinycloud.signing.sign-kb-jwt/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "purpose": "sd-jwt-kb/v1",
            "aud": "https://app.example",
            "sdHash": ok_sd_hash,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&over_body),
        })],
        "inv-over",
    );
    let over_resp = client
        .post("/signing/sign/kb-jwt")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", over_ucan))
        .body(serde_json::to_string(&over_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(over_resp.status(), Status::TooManyRequests);
    let over_msg = over_resp.into_string().await.unwrap();
    assert!(over_msg.starts_with("key_limit_exceeded:"), "{over_msg}");

    // MF-1c & Bobbie M6: /compute/aliases rejects non-admin and caller appDid, derives appDid from auth.
    let caller_app_alias_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "inv-alias-caller-appdid",
    );
    assert_eq!(
        client
            .post("/compute/aliases")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", caller_app_alias_ucan))
            .json(&json!({ "space": space.to_string(), "appDid": "did:web:caller.example" }))
            .dispatch()
            .await
            .status(),
        Status::UnprocessableEntity
    );

    let bad_alias_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            format!("{space}/kv/apps/demo/state"),
            "tinycloud.kv/get".into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "inv-alias-bad",
    );
    let bad_alias_resp = client
        .post("/compute/aliases")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", bad_alias_ucan))
        .json(&json!({ "space": space.to_string() }))
        .dispatch()
        .await;
    assert_eq!(bad_alias_resp.status(), Status::Forbidden);

    // Delegated caller derives appDid from root delegation delegatee (delegate_mid.did).
    let delegated_alias_ucan = session_a.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![sub_a_cid],
        vec![],
        "inv-alias-delegated",
    );
    let delegated_alias_resp = client
        .post("/compute/aliases")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", delegated_alias_ucan))
        .json(&json!({ "space": space.to_string() }))
        .dispatch()
        .await;
    assert_eq!(delegated_alias_resp.status(), Status::Ok);
    let delegated_alias_view: Value = delegated_alias_resp.into_json().await.unwrap();
    assert_eq!(delegated_alias_view["appDid"], delegate_mid.did);

    let ok_alias_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "inv-alias-ok",
    );
    let ok_alias_resp = client
        .post("/compute/aliases")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", ok_alias_ucan))
        .json(&json!({ "space": space.to_string() }))
        .dispatch()
        .await;
    assert_eq!(ok_alias_resp.status(), Status::Ok);
    let alias_view: Value = ok_alias_resp.into_json().await.unwrap();
    assert_eq!(alias_view["appDid"], owner.did);
    let alias = OpaqueSpaceAlias::parse(alias_view["alias"].as_str().unwrap()).unwrap();
    assert_ne!(
        delegated_alias_view["alias"].as_str().unwrap(),
        alias.as_str()
    );

    // MF-1c: Owner registers and admits WASM binding host-side via PUT /compute/spaces/<space>/bindings/<id>.
    let schema: Schema = serde_json::from_value(json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false,
    }))
    .unwrap();
    let fn_cid = FunctionCid::of(WASI_PRESENT_TRUE_WASM);
    let binding_policy = CredentialBindingPolicy {
        allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
        allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
        credential_profile: EMAIL_KEY_HELD_PROFILE.to_string(),
        credential_type: "opencredentials.email/v1".to_string(),
        max_ttl_seconds: 120,
        max_invocations: 2,
    };
    let confirmation = CustomCodeConfirmation {
        function_cid: fn_cid,
        output_schema_hash_hex: schema.hash_hex(),
        confirmed_by: owner.did.clone(),
    };
    let put_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            format!("{space}/space"),
            "tinycloud.space/host".into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "inv-put-binding",
    );
    let put_resp = client
        .put(format!("/compute/spaces/{space}/bindings/check-email"))
        .header(ContentType::JSON)
        .header(Header::new("Authorization", put_ucan))
        .json(&json!({
            "keyPath": key_path,
            "functionCid": fn_cid,
            "wasmBase64": base64::encode_config(WASI_PRESENT_TRUE_WASM, base64::STANDARD),
            "outputSchema": schema,
            "credentialPolicy": binding_policy,
            "provenance": Provenance::Custom,
            "confirmation": confirmation,
        }))
        .dispatch()
        .await;
    assert_eq!(put_resp.status(), Status::Ok);
    let put_view: Value = put_resp.into_json().await.unwrap();
    assert_eq!(
        put_view["credentialKvPath"],
        format!("credentials/{key_path}")
    );

    // Seed SD-JWT in owner KV under `credentials/<key_path>` before calling /present.
    let staging = tinycloud::BlockStage::from(tinycloud::config::StagingStorage::Memory);
    let mut stage = staging.stage(&space).await.unwrap();
    stage.write_all(sd_jwt_both.as_bytes()).await.unwrap();
    stage.flush().await.unwrap();
    tc.invoke_internal_kv_put::<tinycloud::BlockStage>(
        space.clone(),
        format!("credentials/{key_path}").parse().unwrap(),
        Metadata(Default::default()),
        stage,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("seed owner credential failed: {e}"));

    // Caller-supplied appDid or sdJwt on /present is rejected cleanly (422 UnprocessableEntity).
    let reject_caller_sdjwt_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "inv-present-reject-sdjwt",
    );
    assert_eq!(
        client
            .post(format!(
                "/compute/spaces/{}/bindings/check-email/present",
                alias.as_str()
            ))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", reject_caller_sdjwt_ucan))
            .json(&json!({
                "sdJwt": sd_jwt_both,
                "audience": "https://app.example",
                "nonce": "present-nonce-reject-sdjwt",
            }))
            .dispatch()
            .await
            .status(),
        Status::UnprocessableEntity
    );

    // MF-1c & MF-1d: Present loads SD-JWT from owner KV, runs WASM, clamps output, signs receipt with dedicated key.
    for call_idx in 0..2 {
        let present_ucan = owner.sign_ucan(
            &node_did,
            vec![(
                key_urn.clone(),
                SIGNING_KB_JWT_ACTION.into(),
                BTreeMap::new(),
            )],
            vec![],
            vec![],
            &format!("inv-present-{call_idx}"),
        );
        let present_resp = client
            .post(format!(
                "/compute/spaces/{}/bindings/check-email/present",
                alias.as_str()
            ))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", present_ucan))
            .json(&json!({
                "audience": "https://app.example",
                "nonce": format!("present-nonce-{call_idx}"),
                "requestedDisclosures": ["/emailDomain"],
                "ttlSecs": 60,
            }))
            .dispatch()
            .await;
        assert_eq!(present_resp.status(), Status::Ok);
        let pview: Value = present_resp.into_json().await.unwrap();
        assert_eq!(pview["claims"]["emailDomain"], "tinycloud.xyz");
        assert!(pview["claims"].get("email").is_none());
        assert_eq!(pview["output"], json!({ "present": true }));
        let expected_output_hash = hex::encode(Sha256::digest(br#"{"present":true}"#));
        assert_eq!(pview["outputHash"], expected_output_hash);
        let p_issued = pview["issuedAt"].as_i64().unwrap();
        let p_expires = pview["expiresAt"].as_i64().unwrap();
        assert!(p_issued >= now_before);
        assert!(p_expires > p_issued && p_expires <= p_issued + 60);
        let receipt: SignedComputeReceipt =
            serde_json::from_value(pview["receipt"].clone()).unwrap();
        assert_eq!(receipt.domain, COMPUTE_RECEIPT_SIGNING_DOMAIN);
        assert_eq!(receipt.payload.signer_did, receipt_signer_did);
        receipt.verify(&receipt_verifying_key).unwrap();
        assert!(receipt.verify(&node_identity_vk).is_err());
        assert_eq!(receipt.payload.function_cid, fn_cid.to_string());
        assert_eq!(receipt.payload.output_hash, expected_output_hash);
        assert_eq!(receipt.payload.issued_at, p_issued);
    }

    // 3rd call hits persistent binding quota (max_invocations = 2).
    let over_present_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KB_JWT_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "inv-present-over",
    );
    let over_present = client
        .post(format!(
            "/compute/spaces/{}/bindings/check-email/present",
            alias.as_str()
        ))
        .header(ContentType::JSON)
        .header(Header::new("Authorization", over_present_ucan))
        .json(&json!({
            "audience": "https://app.example",
            "nonce": "present-nonce-over",
            "requestedDisclosures": ["/emailDomain"],
            "ttlSecs": 60,
        }))
        .dispatch()
        .await;
    assert_eq!(over_present.status(), Status::TooManyRequests);

    // Block -> refuse rebind-proof / signing; Unblock -> restore active state; Rebind-proof; Delete.
    let block_body = json!({ "keyPath": key_path });
    let block_ucan = owner.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_BLOCK_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![json!({
            "type": "tinycloud.signing.key-admin/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "action": SIGNING_KEY_BLOCK_ACTION,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&block_body),
        })],
        "n-block-1",
    );
    let block_resp = client
        .post("/signing/key-actions/block")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", block_ucan))
        .body(serde_json::to_string(&block_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(block_resp.status(), Status::Ok);
    assert_eq!(
        block_resp.into_json::<Value>().await.unwrap()["descriptor"]["state"],
        "blocked"
    );

    let unblock_body = json!({ "keyPath": key_path });
    // key.unblock is direct-owner only: delegations carrying key.unblock and delegated unblock calls are refused.
    let bad_unblock_del_jwt = owner.sign_ucan(
        &delegate_mid.did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_UNBLOCK_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "del-unblock-forbidden",
    );
    let bad_unblock_del = tinycloud_core::events::SerializedEvent::<
        tinycloud_core::util::DelegationInfo,
    >::from_header_ser::<tinycloud_auth::authorization::TinyCloudDelegation>(
        &bad_unblock_del_jwt
    )
    .unwrap();
    assert!(tc.delegate(bad_unblock_del).await.is_err());

    let delegated_unblock_ucan = session_a.sign_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_UNBLOCK_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![sub_a_cid],
        vec![],
        "inv-unblock-delegated",
    );
    assert_eq!(
        client
            .post("/signing/key-actions/unblock")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", delegated_unblock_ucan))
            .body(serde_json::to_string(&unblock_body).unwrap())
            .dispatch()
            .await
            .status(),
        Status::Unauthorized
    );

    let unblock_ucan = owner.sign_ucan(
        &node_did,
        vec![(key_urn.clone(), SIGNING_KEY_UNBLOCK_ACTION.into(), BTreeMap::new())],
        vec![],
        vec![json!({
            "type": "tinycloud.signing.key-admin/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "action": SIGNING_KEY_UNBLOCK_ACTION,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&unblock_body),
        })],
        "n-unblock-1",
    );
    let unblock_resp = client
        .post("/signing/key-actions/unblock")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", unblock_ucan))
        .body(serde_json::to_string(&unblock_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(unblock_resp.status(), Status::Ok);
    assert_eq!(
        unblock_resp.into_json::<Value>().await.unwrap()["descriptor"]["state"],
        "active"
    );

    let rebind_now = OffsetDateTime::now_utc().unix_timestamp();
    let rebind_nonce = "rebindnonce0123456789abcd";
    let source_cred_hash = "teIIJmg3tFRgKToia_fJLzwqFSoci2nEan512DQuXBs";
    let rebind_body = json!({
        "keyPath": key_path,
        "targetDid": holder_did,
        "witnessAudience": "https://custom-witness.example",
        "nonce": rebind_nonce,
        "sourceCredentialHash": source_cred_hash,
        "ttlSecs": 120,
        "rebindWindow": {
            "sourceIat": rebind_now - 7_200,
            "sourceExp": rebind_now + 30 * 86_400,
            "originalVerifiedAt": rebind_now - 3_600,
            "issuerNotBeforeMs": (rebind_now - 86_400) * 1_000,
        },
    });
    let rebind_ucan = owner.sign_owner_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_CREATE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![json!({
            "type": "signing-rebind/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "proofType": "tinycloud.credentials/rebind-target-pop/v1",
            "targetDid": holder_did,
            "witnessAudience": "https://custom-witness.example",
            "nonce": rebind_nonce,
            "sourceCredentialHash": source_cred_hash,
            "ttlSecs": 120,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&rebind_body),
        })],
        "owner-rebind-nonce-0123456789",
        120.0,
    );
    let rebind_resp = client
        .post("/signing/key-actions/rebind-proof")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", rebind_ucan))
        .body(serde_json::to_string(&rebind_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(rebind_resp.status(), Status::Ok);
    let rebind_json: Value = rebind_resp.into_json().await.unwrap();
    assert_eq!(rebind_json["proofType"], REBIND_TARGET_POP_TYPE);
    assert_eq!(rebind_json["alg"], "EdDSA");
    assert!(!rebind_json["signature"].as_str().unwrap().contains('.'));
    assert!(rebind_json["expectedChildIat"].as_i64().is_some());
    assert!(rebind_json["expectedChildExp"].as_i64().is_some());
    let pop_exp = rebind_json["expiresAt"].as_i64().unwrap();
    assert!(pop_exp > rebind_now && pop_exp <= rebind_now + 125);
    let holder_pk_bytes =
        tinycloud_auth::share_email_evidence::did_key_public_key(&holder_did).unwrap();
    let holder_vk = ed25519_dalek::VerifyingKey::from_bytes(&holder_pk_bytes).unwrap();
    verify_rebind_signature(
        REBIND_TARGET_POP_TYPE,
        &json!({
            "type": REBIND_TARGET_POP_TYPE,
            "audience": "https://custom-witness.example",
            "nonce": rebind_nonce,
            "sourceCredentialHash": source_cred_hash,
            "targetDid": holder_did,
            "ownerRootDid": owner.did,
            "targetProfile": EMAIL_KEY_HELD_PROFILE,
        }),
        rebind_json["signature"].as_str().unwrap(),
        &holder_vk,
    )
    .unwrap();

    // Create a second key for owner and issue a SourceProof with expiresAt clamped to shorter owner auth exp (45s).
    let key_path_2 = "email-next";
    let key_urn_2 = format!(
        "urn:tinycloud:signing:{}:credentials/{key_path_2}",
        owner.did
    );
    let create_body_2 = json!({
        "keyPath": key_path_2,
        "purpose": "sd-jwt-kb/v1",
        "deletable": true,
    });
    let create_ucan_2 = owner.sign_ucan(
        &node_did,
        vec![(key_urn_2, SIGNING_KEY_CREATE_ACTION.into(), BTreeMap::new())],
        vec![],
        vec![json!({
            "type": "tinycloud.signing.key-admin/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path_2,
            "action": SIGNING_KEY_CREATE_ACTION,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&create_body_2),
        })],
        "n-create-next",
    );
    let create_resp_2 = client
        .post("/signing/keys")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", create_ucan_2))
        .body(serde_json::to_string(&create_body_2).unwrap())
        .dispatch()
        .await;
    assert_eq!(create_resp_2.status(), Status::Ok);
    let create_val_2: Value = create_resp_2.into_json().await.unwrap();
    let target_did_2 = create_val_2["descriptor"]["holderDid"]
        .as_str()
        .unwrap()
        .to_string();

    let src_rebind_body = json!({
        "keyPath": key_path,
        "proofType": REBIND_SOURCE_PROOF_TYPE,
        "targetDid": target_did_2,
        "witnessAudience": "https://custom-witness.example",
        "nonce": rebind_nonce,
        "sourceCredentialHash": source_cred_hash,
        "ttlSecs": 300,
    });
    let src_rebind_ucan = owner.sign_owner_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_CREATE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![json!({
            "type": "signing-rebind/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "proofType": REBIND_SOURCE_PROOF_TYPE,
            "targetDid": target_did_2,
            "witnessAudience": "https://custom-witness.example",
            "nonce": rebind_nonce,
            "sourceCredentialHash": source_cred_hash,
            "ttlSecs": 300,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&src_rebind_body),
        })],
        "owner-rebind-src-0123456789",
        45.0,
    );
    let src_rebind_resp = client
        .post("/signing/key-actions/rebind-proof")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", src_rebind_ucan))
        .body(serde_json::to_string(&src_rebind_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(src_rebind_resp.status(), Status::Ok);
    let src_rebind_json: Value = src_rebind_resp.into_json().await.unwrap();
    assert_eq!(src_rebind_json["proofType"], REBIND_SOURCE_PROOF_TYPE);
    let clamped_src_exp = src_rebind_json["expiresAt"].as_i64().unwrap();
    assert!(
        clamped_src_exp <= rebind_now + 50,
        "expected <= {}, got {clamped_src_exp}",
        rebind_now + 50
    );
    verify_rebind_signature(
        REBIND_SOURCE_PROOF_TYPE,
        &json!({
            "type": REBIND_SOURCE_PROOF_TYPE,
            "audience": "https://custom-witness.example",
            "nonce": rebind_nonce,
            "sourceCredentialHash": source_cred_hash,
            "sourceDid": holder_did,
            "targetDid": target_did_2,
            "ownerRootDid": owner.did,
            "sourceProfile": EMAIL_KEY_HELD_PROFILE,
            "targetProfile": EMAIL_KEY_HELD_PROFILE,
        }),
        src_rebind_json["signature"].as_str().unwrap(),
        &holder_vk,
    )
    .unwrap();

    let del_nonce = "deletenonce0123456789abcd";
    let del_body = json!({
        "keyPath": key_path,
        "nonce": del_nonce,
    });
    let del_ucan = owner.sign_owner_ucan(
        &node_did,
        vec![(
            key_urn.clone(),
            SIGNING_KEY_DELETE_ACTION.into(),
            BTreeMap::new(),
        )],
        vec![json!({
            "type": "tinycloud.signing.key-delete/v1",
            "targetNode": node_did,
            "ownerDid": owner.did,
            "keyPath": key_path,
            "nonce": del_nonce,
            "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&del_body),
        })],
        del_nonce,
        120.0,
    );
    let del_resp = client
        .post("/signing/key-actions/delete")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", del_ucan))
        .body(serde_json::to_string(&del_body).unwrap())
        .dispatch()
        .await;
    assert_eq!(del_resp.status(), Status::Ok);
    let del_json: Value = del_resp.into_json().await.unwrap();
    assert_eq!(del_json["deleted"], true);
    assert!(del_json["ledgerSeq"].as_u64().is_some());
}

fn present_output_schema() -> tinycloud_compute::schema::Schema {
    serde_json::from_value(serde_json::json!({
        "type": "object",
        "required": ["present"],
        "properties": { "present": { "type": "boolean" } },
        "additionalProperties": false,
    }))
    .unwrap()
}

struct BindingTestHarness {
    _dir: tempfile::TempDir,
    conn: tinycloud_core::RecoveringConnection,
    tinycloud: tinycloud::TinyCloud,
    binding_store: tinycloud_core::compute_bindings::ComputeBindingStore,
    client: rocket::local::asynchronous::Client,
    owner: Agent,
    node_did: String,
    key_path: String,
    space: tinycloud_auth::resource::SpaceId,
}

impl BindingTestHarness {
    async fn setup() -> Self {
        use rocket::{
            http::{ContentType, Header, Status},
            local::asynchronous::Client,
        };
        use serde_json::json;
        use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
        use tinycloud::{
            compute::{ComputeService, NodeComputeSigner},
            compute_signing_routes,
            config::Config,
            issuer_set::IssuerSet,
            policy_v3::PolicyV3Runtime,
            quota::QuotaCache,
            storage::file_system::FileSystemConfig,
            tee::TeeContext,
            TinyCloud,
        };
        use tinycloud_auth::{resource::SpaceId, ssi::dids::DIDBuf};
        use tinycloud_core::{
            compute_aliases::ComputeAliasStore,
            compute_bindings::ComputeBindingStore,
            encryption::ColumnEncryption,
            encryption_network::{EncryptionService, LocalOneOfOneBackend},
            keys::StaticSecret,
            migrations::Migrator,
            models::space,
            sea_orm::{ActiveModelTrait as _, ActiveValue::Set, ConnectOptions, Database},
            sea_orm_migration::MigratorTrait,
            signing_keys::{
                SigningDeletionLedger, SigningQuotaStore, SigningService, SIGNING_KEY_CREATE_ACTION,
            },
            storage::{either::Either, StorageConfig as _, StorageSetup as _},
            types::SpaceIdWrap,
            RecoveringConnection,
        };

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("node.sqlite");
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
        let owner = Agent::new();
        let space =
            SpaceId::new(owner.did.parse::<DIDBuf>().unwrap(), "app".parse().unwrap()).unwrap();
        storage.create(&space).await.unwrap();
        let key_setup = StaticSecret::new(vec![9u8; 32]).unwrap();
        let node_did = key_setup.node_did();

        let mut cfg = Config::default();
        cfg.compute.enabled = true;
        cfg.compute.profile = NodeProfile::Local;
        cfg.compute.network_isolation =
            Some(tinycloud_compute::worker::NetworkIsolation::BestEffort);
        cfg.compute.signing_deletion_ledger_path = Some(dir.path().join("signing-deletions.jsonl"));

        let tinycloud = TinyCloud::new(conn.clone(), Either::B(storage), key_setup.clone())
            .await
            .unwrap();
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
        let compute_service = ComputeService::new(cfg.compute.clone(), key_setup.clone())
            .unwrap()
            .with_worker_program(PathBuf::from(env!("CARGO_BIN_EXE_tinycloud-node")));
        let issuers = Arc::new(IssuerSet::default());
        let quota_cache = QuotaCache::new(None, None);
        let tee_ctx: Option<TeeContext> = None;

        space::ActiveModel {
            id: Set(SpaceIdWrap(space.clone())),
        }
        .insert(&conn)
        .await
        .unwrap();
        tinycloud.seed_store_sizes().await.unwrap();

        let rocket = rocket::build()
            .manage(cfg)
            .manage(tee_ctx)
            .manage(quota_cache)
            .manage(encryption_service)
            .manage(tinycloud::invocation_replay::InvocationReplayCache::new(
                tinycloud.connection().clone(),
            ))
            .manage(tinycloud.clone())
            .manage(policy_v3)
            .manage(signing_service)
            .manage(signing_quota_store)
            .manage(compute_alias_store)
            .manage(compute_binding_store.clone())
            .manage(node_signer)
            .manage(compute_service)
            .manage(issuers)
            .mount("/", compute_signing_routes());
        let client = Client::tracked(rocket).await.unwrap();

        let key_path = "email".to_string();
        let key_urn = format!("urn:tinycloud:signing:{}:credentials/{key_path}", owner.did);
        let create_body = json!({
            "keyPath": key_path,
            "purpose": "sd-jwt-kb/v1",
            "deletable": true,
        });
        let create_ucan = owner.sign_ucan(
            &node_did,
            vec![(key_urn, SIGNING_KEY_CREATE_ACTION.into(), BTreeMap::new())],
            vec![],
            vec![json!({
                "type": "tinycloud.signing.key-admin/v1",
                "targetNode": node_did,
                "ownerDid": owner.did,
                "keyPath": key_path,
                "action": SIGNING_KEY_CREATE_ACTION,
                "bodyHash": tinycloud_core::encryption_network::canonical::canonical_hash(&create_body),
            })],
            "n-harness-create-1",
        );
        {
            let create_resp = client
                .post("/signing/keys")
                .header(ContentType::JSON)
                .header(Header::new("Authorization", create_ucan))
                .body(serde_json::to_string(&create_body).unwrap())
                .dispatch()
                .await;
            assert_eq!(create_resp.status(), Status::Ok);
        }

        Self {
            _dir: dir,
            conn,
            tinycloud,
            binding_store: compute_binding_store,
            client,
            owner,
            node_did,
            key_path,
            space,
        }
    }

    async fn record_delegation(&self, jwt: &str) -> tinycloud_auth::authorization::Cid {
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

    async fn put_custom_binding(
        &self,
        caller: &Agent,
        target_space: &tinycloud_auth::resource::SpaceId,
        binding_id: &str,
        ability: &str,
        proof: Vec<tinycloud_auth::authorization::Cid>,
        confirmation: Option<tinycloud_compute::binding::CustomCodeConfirmation>,
    ) -> (rocket::http::Status, String) {
        use base64::{encode_config, STANDARD};
        use rocket::http::{ContentType, Header};
        use serde_json::json;
        use std::collections::BTreeMap;
        use tinycloud_compute::binding::Provenance;
        use tinycloud_compute::{CredentialBindingPolicy, FunctionCid};

        let schema = present_output_schema();
        let fn_cid = FunctionCid::of(WASI_PRESENT_TRUE_WASM);
        let binding_policy = CredentialBindingPolicy {
            allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
            credential_profile: tinycloud::issuer_set::EMAIL_KEY_HELD_PROFILE.to_string(),
            credential_type: "opencredentials.email/v1".to_string(),
            max_ttl_seconds: 120,
            max_invocations: 2,
        };
        let mut payload = json!({
            "keyPath": self.key_path,
            "functionCid": fn_cid,
            "wasmBase64": encode_config(WASI_PRESENT_TRUE_WASM, STANDARD),
            "outputSchema": schema,
            "credentialPolicy": binding_policy,
            "provenance": Provenance::Custom,
        });
        if let Some(conf) = confirmation {
            payload["confirmation"] = serde_json::to_value(conf).unwrap();
        }
        let nonce = format!("inv-{binding_id}");
        let ucan = caller.sign_ucan(
            &self.node_did,
            vec![(
                format!("{target_space}/space"),
                ability.into(),
                BTreeMap::new(),
            )],
            proof,
            vec![],
            &nonce,
        );
        let resp = self
            .client
            .put(format!(
                "/compute/spaces/{target_space}/bindings/{binding_id}"
            ))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", ucan))
            .body(serde_json::to_string(&payload).unwrap())
            .dispatch()
            .await;
        let status = resp.status();
        let body = resp.into_string().await.unwrap_or_default();
        (status, body)
    }
}

#[tokio::test]
async fn put_compute_binding_requires_direct_owner_for_custom_code_confirmation() {
    use rocket::http::Status;
    use std::collections::BTreeMap;
    use tinycloud_compute::binding::CustomCodeConfirmation;
    use tinycloud_compute::FunctionCid;
    use tinycloud_core::compute_bindings::ComputeBindingError;

    let h = BindingTestHarness::setup().await;
    let delegate = Agent::new();
    let del_jwt = h.owner.sign_ucan(
        &delegate.did,
        vec![(
            format!("{}/space", h.space),
            "tinycloud.space/*".into(),
            BTreeMap::new(),
        )],
        vec![],
        vec![],
        "del-space-admin",
    );
    let del_cid = h.record_delegation(&del_jwt).await;

    let schema = present_output_schema();
    let confirmation = CustomCodeConfirmation {
        function_cid: FunctionCid::of(WASI_PRESENT_TRUE_WASM),
        output_schema_hash_hex: schema.hash_hex(),
        confirmed_by: h.owner.did.clone(),
    };

    // Delegated space-admin supplying owner confirmation is refused and writes no binding.
    let (status_with_conf, body_with_conf) = h
        .put_custom_binding(
            &delegate,
            &h.space,
            "delegated-custom",
            "tinycloud.space/*",
            vec![del_cid],
            Some(confirmation.clone()),
        )
        .await;
    assert_eq!(status_with_conf, Status::Forbidden, "{body_with_conf}");
    assert!(
        body_with_conf.starts_with(
            "owner_required: custom code confirmation requires a direct owner invocation"
        ),
        "{body_with_conf}"
    );
    assert!(matches!(
        h.binding_store
            .get_binding(&h.space.to_string(), "delegated-custom")
            .await,
        Err(ComputeBindingError::NotFound)
    ));

    // Delegated space-admin omitting confirmation for custom code is also refused.
    let (status_no_conf, body_no_conf) = h
        .put_custom_binding(
            &delegate,
            &h.space,
            "delegated-no-confirm",
            "tinycloud.space/*",
            vec![del_cid],
            None,
        )
        .await;
    assert_eq!(status_no_conf, Status::Forbidden, "{body_no_conf}");
    assert!(
        body_no_conf.starts_with(
            "owner_required: custom code confirmation requires a direct owner invocation"
        ),
        "{body_no_conf}"
    );
    assert!(matches!(
        h.binding_store
            .get_binding(&h.space.to_string(), "delegated-no-confirm")
            .await,
        Err(ComputeBindingError::NotFound)
    ));

    // Direct owner invocation with matching confirmation succeeds.
    let (status_ok, body_ok) = h
        .put_custom_binding(
            &h.owner,
            &h.space,
            "owner-custom",
            "tinycloud.space/host",
            vec![],
            Some(confirmation),
        )
        .await;
    assert_eq!(status_ok, Status::Ok, "{body_ok}");
    assert!(h
        .binding_store
        .get_binding(&h.space.to_string(), "owner-custom")
        .await
        .is_ok());
}

#[tokio::test]
async fn put_compute_binding_rejects_missing_or_purged_space() {
    use rocket::http::Status;
    use tinycloud_auth::{resource::SpaceId, ssi::dids::DIDBuf};
    use tinycloud_compute::binding::CustomCodeConfirmation;
    use tinycloud_compute::FunctionCid;
    use tinycloud_core::compute_bindings::ComputeBindingError;
    use tinycloud_core::models::space;
    use tinycloud_core::sea_orm::{ActiveModelTrait as _, ActiveValue::Set, EntityTrait as _};
    use tinycloud_core::types::SpaceIdWrap;

    let h = BindingTestHarness::setup().await;
    let schema = present_output_schema();
    let confirmation = CustomCodeConfirmation {
        function_cid: FunctionCid::of(WASI_PRESENT_TRUE_WASM),
        output_schema_hash_hex: schema.hash_hex(),
        confirmed_by: h.owner.did.clone(),
    };

    // Non-existent space returns 404 space_not_found and stores no binding.
    let missing_space = SpaceId::new(
        h.owner.did.parse::<DIDBuf>().unwrap(),
        "missing".parse().unwrap(),
    )
    .unwrap();
    let (missing_status, missing_body) = h
        .put_custom_binding(
            &h.owner,
            &missing_space,
            "missing-binding",
            "tinycloud.space/host",
            vec![],
            Some(confirmation.clone()),
        )
        .await;
    assert_eq!(missing_status, Status::NotFound, "{missing_body}");
    assert!(
        missing_body.starts_with("space_not_found:"),
        "{missing_body}"
    );
    assert!(matches!(
        h.binding_store
            .get_binding(&missing_space.to_string(), "missing-binding")
            .await,
        Err(ComputeBindingError::NotFound)
    ));

    // Purged (deleted) space returns 404 space_not_found and stores no binding.
    let purged_space = SpaceId::new(
        h.owner.did.parse::<DIDBuf>().unwrap(),
        "purged".parse().unwrap(),
    )
    .unwrap();
    space::ActiveModel {
        id: Set(SpaceIdWrap(purged_space.clone())),
    }
    .insert(&h.conn)
    .await
    .unwrap();
    space::Entity::delete_by_id(SpaceIdWrap(purged_space.clone()))
        .exec(&h.conn)
        .await
        .unwrap();

    let (purged_status, purged_body) = h
        .put_custom_binding(
            &h.owner,
            &purged_space,
            "purged-binding",
            "tinycloud.space/host",
            vec![],
            Some(confirmation),
        )
        .await;
    assert_eq!(purged_status, Status::NotFound, "{purged_body}");
    assert!(purged_body.starts_with("space_not_found:"), "{purged_body}");
    assert!(matches!(
        h.binding_store
            .get_binding(&purged_space.to_string(), "purged-binding")
            .await,
        Err(ComputeBindingError::NotFound)
    ));
}
