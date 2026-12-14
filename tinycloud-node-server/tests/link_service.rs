// Integration tests for the `link` module with OpenKey + compact UCAN auth:
//   1. Pending -> approved delegation polling and `link enable` happy path
//      (claim + cert issuance + `auth.json` 0600 + `link status`).
//   2. `link enable --no-wait` surfaces `DelegationRequired` with start URL.
//   3. Full `start-url` / `wait-auth` / `auth --renew` / `disable` / `revoke`
//      lifecycle, verifying the exact JSON keys of each report, that
//      `auth.json` survives `link disable`, and that `link revoke` releases the
//      name and removes `auth.json` plus all local link/tunnel state.
//   4. 409 name-conflict, 429 rate-limit, and OpenKey 401/403 error variants.
//   5. Automatic single refresh-and-retry when a newer delegation exists on the
//      server after a 401/403 delegation error, and locally signed `/start`
//      approval URLs on `delegation_required` responses.
//   6. LAN TLS proxy roundtrip and generated `tc-<12 base32>` labels.
use std::{
    collections::{HashMap, HashSet},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
    Json, Router,
};
use ed25519_dalek::{Signature, VerifyingKey};
use rcgen::{CertificateParams, DnType, KeyPair, SanType, PKCS_ECDSA_P256_SHA256};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tinycloud::{
    config::{Keys, KeysConfig},
    link::{
        auth::{
            DelegationStatus, INVOCATION_AUDIENCE, INVOCATION_FACT_TYPE, NODE_PROOF_AUDIENCE,
            NODE_PROOF_DOMAIN, NONCE_REQUEST_TYPE, START_REQUEST_TYPE,
        },
        client::LinkClient,
        commands::{
            auth, disable, enable, renew, revoke, start_url, status as link_status, wait_auth,
            AuthArgs, EnableArgs, RevokeArgs, StartUrlArgs, WaitAuthArgs,
        },
        payload::{CertRequestBody, NameClaimBody, NonceRequestBody},
        proxy,
        state::{self, LinkAuthState},
        LinkError,
    },
};
use tinycloud_core::keys::StaticSecret;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

async fn env_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

fn install_env_secret() -> String {
    let secret = [7u8; 32];
    let encoded = base64::encode_config(secret, base64::URL_SAFE_NO_PAD);
    std::env::set_var("TINYCLOUD_KEYS_SECRET", &encoded);
    StaticSecret::new(secret.to_vec()).unwrap().node_did()
}

fn verifying_key_from_did_key(did: &str) -> VerifyingKey {
    let multibase = did.strip_prefix("did:key:z").expect("did:key:z");
    let bytes = bs58::decode(multibase)
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_vec()
        .expect("base58 decode");
    assert_eq!(bytes.len(), 34);
    assert_eq!(&bytes[..2], &[0xed, 0x01]);
    let pk: [u8; 32] = bytes[2..].try_into().unwrap();
    VerifyingKey::from_bytes(&pk).expect("valid Ed25519 key")
}

fn json_keys(value: &impl serde::Serialize) -> Vec<String> {
    let mut keys: Vec<String> = serde_json::to_value(value)
        .unwrap()
        .as_object()
        .expect("report serializes to a JSON object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    keys
}

fn sorted(keys: &[&str]) -> Vec<String> {
    let mut keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
    keys.sort();
    keys
}

#[derive(Debug, Clone)]
struct StoredDelegation {
    cid: String,
    root_did: String,
    node_did: String,
    issued_at: String,
    expires_at: String,
    tos_version: String,
}

#[derive(Debug, Clone)]
struct StoredName {
    owner_did: String,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Behavior {
    #[default]
    Ok,
    ClaimConflict,
    RateLimited,
    DelegationExpired,
    DelegationRevoked,
    DelegationRequired,
    TosUpdateRequired,
    NotPermitted,
    NameLimitReached,
}

#[derive(Default)]
struct MockService {
    behavior: Behavior,
    delegations: HashMap<String, StoredDelegation>,
    /// Optional sequence of GET /delegation polls returning 404 before approval.
    pending_polls_remaining: usize,
    pending_delegation: Option<StoredDelegation>,
    /// Optional one-shot 401/403 override on the next UCAN call to exercise refresh-once.
    next_ucan_status_override: Option<(StatusCode, Value)>,
    issued_nonces: HashSet<String>,
    nonce_counter: u64,
    names: HashMap<String, StoredName>,
    cert_should_fail: bool,
    seen_claims: Vec<(String, Vec<String>, String)>,
    seen_certs: Vec<(String, String)>,
    seen_deletes: Vec<String>,
    seen_revocations: Vec<String>,
}

fn default_delegation(node_did: &str, cid: &str, root_did: &str) -> StoredDelegation {
    StoredDelegation {
        cid: cid.to_string(),
        root_did: root_did.to_string(),
        node_did: node_did.to_string(),
        issued_at: "2026-12-01T00:00:00Z".to_string(),
        expires_at: "2099-03-01T00:00:00Z".to_string(),
        tos_version: "2026-11-01".to_string(),
    }
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    raw.strip_prefix("Bearer ").map(str::to_string)
}

fn verify_node_proof(token: &str, expected_typ: &str) -> Result<Value, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 2 {
        return Err("node proof must have 2 segments".to_string());
    }
    let payload_bytes = base64::decode_config(parts[0], base64::URL_SAFE_NO_PAD)
        .map_err(|e| format!("bad payload b64: {e}"))?;
    let payload: Value =
        serde_json::from_slice(&payload_bytes).map_err(|e| format!("bad payload json: {e}"))?;
    if payload["aud"] != NODE_PROOF_AUDIENCE {
        return Err("unexpected aud".to_string());
    }
    if payload["typ"] != expected_typ {
        return Err("unexpected typ".to_string());
    }
    let iss = payload["iss"].as_str().ok_or("missing iss")?;
    let vk = verifying_key_from_did_key(iss);
    let sig_bytes = base64::decode_config(parts[1], base64::URL_SAFE_NO_PAD)
        .map_err(|e| format!("bad sig b64: {e}"))?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|e| format!("bad sig: {e}"))?;
    let signing_input = format!("{NODE_PROOF_DOMAIN}{}", parts[0]);
    vk.verify_strict(signing_input.as_bytes(), &sig)
        .map_err(|e| format!("node proof signature invalid: {e}"))?;
    Ok(payload)
}

fn verify_and_consume_ucan(
    svc: &mut MockService,
    headers: &HeaderMap,
    expected_method: &str,
    expected_path: &str,
    expected_resource_suffix: &str,
    expected_ability: &str,
    wire_body: &[u8],
) -> Result<(String, String), (StatusCode, Json<Value>)> {
    if let Some((status, body)) = svc.next_ucan_status_override.take() {
        return Err((status, Json(body)));
    }
    match svc.behavior {
        Behavior::DelegationExpired => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "delegation_expired"})),
            ));
        }
        Behavior::DelegationRevoked => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": "delegation_revoked"})),
            ));
        }
        Behavior::DelegationRequired => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "delegation_required", "message": "delegation missing"})),
            ));
        }
        Behavior::TosUpdateRequired => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": "tos_update_required"})),
            ));
        }
        Behavior::NotPermitted => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": "not_permitted"})),
            ));
        }
        Behavior::NameLimitReached => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": "name_limit_reached"})),
            ));
        }
        _ => {}
    }

    let token = extract_bearer(headers).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "delegation_required", "message": "missing bearer token"})),
        )
    })?;
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_ucan"})),
        ));
    }

    let header_bytes = base64::decode_config(parts[0], base64::URL_SAFE_NO_PAD).unwrap();
    let header_val: Value = serde_json::from_slice(&header_bytes).unwrap();
    assert_eq!(header_val["alg"], "EdDSA");
    assert_eq!(header_val["ucv"], "0.10.0");

    let payload_bytes = base64::decode_config(parts[1], base64::URL_SAFE_NO_PAD).unwrap();
    let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert_eq!(payload["aud"], INVOCATION_AUDIENCE);

    let iss = payload["iss"].as_str().unwrap();
    let node_did = iss.split('#').next().unwrap().to_string();
    let vk = verifying_key_from_did_key(&node_did);
    let sig_bytes = base64::decode_config(parts[2], base64::URL_SAFE_NO_PAD).unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    vk.verify_strict(signing_input.as_bytes(), &sig)
        .expect("UCAN signature must verify");

    let nonce = payload["nnc"].as_str().unwrap().to_string();
    assert!(
        svc.issued_nonces.remove(&nonce),
        "nonce `{nonce}` must be freshly issued and single-use"
    );

    let prf_cid = payload["prf"][0].as_str().unwrap();
    let stored_del = svc.delegations.get(&node_did).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "delegation_required", "message": "unknown node delegation"})),
        )
    })?;
    if stored_del.cid != prf_cid {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "delegation_expired"})),
        ));
    }

    let fct = &payload["fct"][0];
    assert_eq!(fct["type"], INVOCATION_FACT_TYPE);
    assert_eq!(fct["method"], expected_method);
    assert_eq!(fct["path"], expected_path);
    let expected_sha = hex::encode(Sha256::digest(wire_body));
    assert_eq!(
        fct["bodySha256"], expected_sha,
        "bodySha256 must match exact wire bytes"
    );

    let resource = format!(
        "tinycloud:link:{}/{}",
        stored_del.root_did, expected_resource_suffix
    );
    assert!(
        payload["att"][&resource][expected_ability].is_array(),
        "missing expected capability {expected_ability} on {resource}"
    );

    Ok((node_did, stored_del.root_did.clone()))
}

async fn get_delegation(
    Path(did): Path<String>,
    State(state): State<Arc<Mutex<MockService>>>,
) -> impl IntoResponse {
    let mut svc = state.lock().unwrap();
    if svc.pending_polls_remaining > 0 {
        svc.pending_polls_remaining -= 1;
        if svc.pending_polls_remaining == 0 {
            if let Some(pending) = svc.pending_delegation.take() {
                svc.delegations.insert(did.clone(), pending);
            }
        } else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "delegation_pending"})),
            )
                .into_response();
        }
    }
    let Some(del) = svc.delegations.get(&did) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "delegation_pending"})),
        )
            .into_response();
    };
    (
        StatusCode::OK,
        Json(json!({
            "cid": del.cid,
            "rootDid": del.root_did,
            "nodeDid": del.node_did,
            "cacao": {"h": {"t": "caip122"}},
            "message": "approve",
            "signature": "0xsig",
            "attenuation": [{"can": "tinycloud.link/*"}],
            "tosVersion": del.tos_version,
            "issuedAt": del.issued_at,
            "expiresAt": del.expires_at,
        })),
    )
        .into_response()
}

async fn delete_delegation(
    Path(did): Path<String>,
    State(state): State<Arc<Mutex<MockService>>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let mut svc = state.lock().unwrap();
    let expected_path = format!("/api/v1/nodes/{did}/delegation");
    let expected_res = format!("nodes/{did}/delegation");
    if let Err(resp) = verify_and_consume_ucan(
        &mut svc,
        &headers,
        "DELETE",
        &expected_path,
        &expected_res,
        "tinycloud.link/delete",
        &body,
    ) {
        return resp.into_response();
    }
    svc.delegations.remove(&did);
    svc.seen_revocations.push(did);
    (StatusCode::OK, Json(json!({"revoked": true}))).into_response()
}

async fn post_nonce(
    State(state): State<Arc<Mutex<MockService>>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let token = extract_bearer(&headers).expect("nonce bearer token");
    let payload = verify_node_proof(&token, NONCE_REQUEST_TYPE).expect("valid nonce-request");
    if !body.is_empty() {
        let req_body: NonceRequestBody = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["iss"], req_body.node);
    }
    let mut svc = state.lock().unwrap();
    svc.nonce_counter += 1;
    let nonce = format!("nonce-{}", svc.nonce_counter);
    svc.issued_nonces.insert(nonce.clone());
    (
        StatusCode::OK,
        Json(json!({
            "nonce": nonce,
            "expiresAt": "2099-01-01T00:00:00Z",
            "audience": NODE_PROOF_AUDIENCE,
        })),
    )
        .into_response()
}

async fn put_name(
    Path(name): Path<String>,
    State(state): State<Arc<Mutex<MockService>>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let claim: NameClaimBody = serde_json::from_slice(&body).unwrap();
    let mut svc = state.lock().unwrap();
    if svc.behavior == Behavior::ClaimConflict {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "name already claimed by a different owner"})),
        )
            .into_response();
    }
    if svc.behavior == Behavior::RateLimited {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "120")],
            Json(json!({"error": "rate limited"})),
        )
            .into_response();
    }

    let expected_path = format!("/v1/names/{name}");
    let expected_res = format!("names/{name}");
    let (_, root_did) = match verify_and_consume_ucan(
        &mut svc,
        &headers,
        "PUT",
        &expected_path,
        &expected_res,
        "tinycloud.link/claim",
        &body,
    ) {
        Ok(ids) => ids,
        Err(resp) => return resp.into_response(),
    };

    if let Some(existing) = svc.names.get(&name) {
        if existing.owner_did != root_did {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error": "name already claimed by a different owner"})),
            )
                .into_response();
        }
    }

    svc.names.insert(
        name.clone(),
        StoredName {
            owner_did: root_did.clone(),
        },
    );
    svc.seen_claims
        .push((name.clone(), claim.lan_ips, root_did));
    (
        StatusCode::CREATED,
        Json(json!({"name": name, "status": "created"})),
    )
        .into_response()
}

async fn delete_name(
    Path(name): Path<String>,
    State(state): State<Arc<Mutex<MockService>>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    assert!(body.is_empty(), "DELETE /v1/names must have empty body");
    let mut svc = state.lock().unwrap();
    let expected_path = format!("/v1/names/{name}");
    let expected_res = format!("names/{name}");
    let (_, root_did) = match verify_and_consume_ucan(
        &mut svc,
        &headers,
        "DELETE",
        &expected_path,
        &expected_res,
        "tinycloud.link/delete",
        &body,
    ) {
        Ok(ids) => ids,
        Err(resp) => return resp.into_response(),
    };

    let Some(existing) = svc.names.get(&name).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "name not found"})),
        )
            .into_response();
    };
    if existing.owner_did != root_did {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "not_permitted"})),
        )
            .into_response();
    }
    svc.names.remove(&name);
    svc.seen_deletes.push(name);
    (StatusCode::OK, Json(json!({"status": "deleted"}))).into_response()
}

async fn post_cert(
    Path(name): Path<String>,
    State(state): State<Arc<Mutex<MockService>>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let cert_req: CertRequestBody = serde_json::from_slice(&body).unwrap();
    let mut svc = state.lock().unwrap();
    let expected_path = format!("/v1/certs/{name}");
    let expected_res = format!("names/{name}");
    let (_, root_did) = match verify_and_consume_ucan(
        &mut svc,
        &headers,
        "POST",
        &expected_path,
        &expected_res,
        "tinycloud.link/cert",
        &body,
    ) {
        Ok(ids) => ids,
        Err(resp) => return resp.into_response(),
    };

    let Some(existing) = svc.names.get(&name) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "name not found"})),
        )
            .into_response();
    };
    if existing.owner_did != root_did {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "not_permitted"})),
        )
            .into_response();
    }
    if svc.cert_should_fail {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "acme issuance failed"})),
        )
            .into_response();
    }
    let issuance_pem = mock_issue(&cert_req.csr);
    let not_after = "2027-06-01T00:00:00Z";
    svc.seen_certs.push((name, cert_req.csr));
    (
        StatusCode::OK,
        Json(json!({
            "certChainPem": issuance_pem,
            "notAfter": not_after,
        })),
    )
        .into_response()
}

fn mock_issue(_csr_pem: &str) -> String {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut cert = CertificateParams::new(vec!["mynode.local.tinycloud.link".to_string()]).unwrap();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(DnType::CommonName, "mynode.local.tinycloud.link");
    cert.distinguished_name = dn;
    cert.subject_alt_names = vec![SanType::DnsName(
        "mynode.local.tinycloud.link"
            .to_string()
            .try_into()
            .unwrap(),
    )];
    let issued = cert.self_signed(&key).unwrap();
    issued.pem()
}

async fn start_mock_service(behavior: Behavior) -> (String, Arc<Mutex<MockService>>) {
    let state = Arc::new(Mutex::new(MockService {
        behavior,
        ..Default::default()
    }));
    let app = Router::new()
        .route(
            "/api/v1/nodes/:did/delegation",
            get(get_delegation).delete(delete_delegation),
        )
        .route("/api/v1/nonce", post(post_nonce))
        .route("/v1/names/:name", put(put_name).delete(delete_name))
        .route("/v1/certs/:name", post(post_cert))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

async fn run_enable(
    data_root: PathBuf,
    keys: Keys,
    args: EnableArgs,
) -> anyhow::Result<tinycloud::link::commands::LinkStatusReport> {
    tokio::task::spawn_blocking(move || enable(&data_root, Some(&KeysConfig::from(keys)), args))
        .await
        .unwrap()
}

#[tokio::test]
async fn enable_happy_path_polls_pending_delegation_claims_and_issues_cert() {
    let _env_lock = env_lock().await;
    let node_did = install_env_secret();
    let root_did = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111";

    let data_root = tempdir().unwrap();
    let data_root_path = data_root.path().to_path_buf();
    let (base_url, service) = start_mock_service(Behavior::Ok).await;
    {
        let mut svc = service.lock().unwrap();
        // First poll returns 404 delegation_pending; second poll returns approved delegation.
        svc.pending_polls_remaining = 2;
        svc.pending_delegation = Some(default_delegation(&node_did, "cid-approved-1", root_did));
    }

    let args = EnableArgs {
        name: Some("mynode".to_string()),
        service_url: Some(base_url),
        bind: Some("127.0.0.1:0".to_string()),
        days: Some(365),
        no_wait: false,
    };

    let report = match run_enable(data_root_path.clone(), Keys::Auto, args).await {
        Ok(report) => report,
        Err(err)
            if format!("{err:#}").contains("no private-range LAN IPs were found on this host") =>
        {
            eprintln!("skipping: host has no private LAN interface");
            return;
        }
        Err(err) => panic!("enable failed: {err:#}"),
    };

    assert!(report.enabled);
    assert_eq!(report.link_name.as_deref(), Some("mynode"));
    assert_eq!(report.delegation_cid.as_deref(), Some("cid-approved-1"));
    assert_eq!(report.owner_did.as_deref(), Some(root_did));
    assert_eq!(report.delegation_status, DelegationStatus::Active);
    assert!(report.node_code.is_some());
    assert!(report
        .local_url
        .unwrap()
        .contains("mynode.local.tinycloud.link"));

    let paths = state::LinkPaths::from_data_root(&data_root_path);
    let auth_state = state::read_auth_state(&paths).unwrap().unwrap();
    assert_eq!(auth_state.delegation_cid, "cid-approved-1");
    assert_eq!(auth_state.root_did, root_did);
    assert_eq!(
        std::fs::metadata(&paths.auth_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let state_json = std::fs::read_to_string(&paths.state_path).unwrap();
    assert!(
        !state_json.contains("sequence"),
        "state.json must not contain legacy sequence field: {state_json}"
    );
    assert!(paths.key_path.exists());
    assert!(paths.cert_path.exists());
}

#[tokio::test]
async fn enable_no_wait_returns_delegation_required_with_start_url() {
    let _env_lock = env_lock().await;
    let _node_did = install_env_secret();

    let data_root = tempdir().unwrap();
    let (base_url, _service) = start_mock_service(Behavior::Ok).await;
    let args = EnableArgs {
        name: Some("pendingnode".to_string()),
        service_url: Some(base_url),
        bind: Some("127.0.0.1:0".to_string()),
        days: Some(30),
        no_wait: true,
    };

    let err = match run_enable(data_root.path().to_path_buf(), Keys::Auto, args).await {
        Ok(_) => panic!("enable --no-wait should return DelegationRequired when pending"),
        Err(err) => err,
    };
    if format!("{err:#}").contains("no private-range LAN IPs were found on this host") {
        eprintln!("skipping: host has no private LAN interface");
        return;
    }

    let link_err = err
        .downcast_ref::<LinkError>()
        .expect("expected LinkError::DelegationRequired");
    match link_err {
        LinkError::DelegationRequired {
            start_url: Some(url),
            ..
        } => {
            assert!(url.contains("name=pendingnode"), "url: {url}");
            assert!(url.contains("days=30"), "url: {url}");
            assert!(url.contains("req="), "url: {url}");
        }
        other => panic!("expected DelegationRequired with start_url, got {other:?}"),
    }
}

#[tokio::test]
async fn start_url_wait_auth_disable_keeps_auth_and_revoke_deletes_it() {
    let _env_lock = env_lock().await;
    let node_did = install_env_secret();
    let root_did = "did:pkh:eip155:1:0x2222222222222222222222222222222222222222";

    let data_root = tempdir().unwrap();
    let data_root_path = data_root.path().to_path_buf();
    let (base_url, service) = start_mock_service(Behavior::Ok).await;

    let start_report = tokio::task::spawn_blocking({
        let dr = data_root_path.clone();
        let url = base_url.clone();
        move || {
            start_url(
                &dr,
                Some(&Keys::Auto.into()),
                StartUrlArgs {
                    name: Some("authflow".to_string()),
                    days: Some(180),
                    renew: false,
                    service_url: Some(url),
                },
            )
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(start_report.node_did, node_did);
    assert!(start_report.start_url.contains("name=authflow"));
    assert!(start_report.start_url.contains("days=180"));
    assert!(!start_report.already_approved);
    assert_eq!(start_report.delegation_status, DelegationStatus::Missing);
    assert_eq!(
        json_keys(&start_report),
        sorted(&[
            "alreadyApproved",
            "startUrl",
            "nodeDid",
            "nodeCode",
            "serviceUrl",
            "name",
            "linkName",
            "days",
            "renew",
            "expiresInSecs",
            "delegationStatus",
        ])
    );

    let start_report_max = tokio::task::spawn_blocking({
        let dr = data_root_path.clone();
        let url = base_url.clone();
        move || {
            start_url(
                &dr,
                Some(&Keys::Auto.into()),
                StartUrlArgs {
                    name: Some("authflow".to_string()),
                    days: Some(3650),
                    renew: false,
                    service_url: Some(url),
                },
            )
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(start_report_max.days, Some(3650));
    assert!(start_report_max.start_url.contains("days=3650"));

    // Approve on the mock after 1 pending poll.
    {
        let mut svc = service.lock().unwrap();
        svc.pending_polls_remaining = 2;
        svc.pending_delegation = Some(default_delegation(&node_did, "cid-wait-1", root_did));
    }

    let auth_report = tokio::task::spawn_blocking({
        let dr = data_root_path.clone();
        let url = base_url.clone();
        move || {
            wait_auth(
                &dr,
                Some(&Keys::Auto.into()),
                WaitAuthArgs {
                    service_url: Some(url),
                    previous_cid: None,
                    timeout_secs: Some(10),
                },
            )
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert!(auth_report.authorized);
    assert_eq!(auth_report.delegation_cid, "cid-wait-1");
    assert_eq!(auth_report.owner_did, root_did);
    assert_eq!(auth_report.delegation_expires_at, "2099-03-01T00:00:00Z");
    assert_eq!(
        json_keys(&auth_report),
        sorted(&[
            "authorized",
            "serviceUrl",
            "nodeDid",
            "nodeCode",
            "delegationCid",
            "ownerDid",
            "issuedAt",
            "delegationExpiresAt",
            "tosVersion",
            "delegationStatus",
        ])
    );

    // With a usable local delegation, `start-url` reports it as already
    // approved and exposes its metadata; `--renew` keeps the CID available for
    // `wait-auth --previous-cid` without reporting approval.
    for renew in [false, true] {
        let report = tokio::task::spawn_blocking({
            let dr = data_root_path.clone();
            let url = base_url.clone();
            move || {
                start_url(
                    &dr,
                    Some(&Keys::Auto.into()),
                    StartUrlArgs {
                        name: Some("authflow".to_string()),
                        days: None,
                        renew,
                        service_url: Some(url),
                    },
                )
            }
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(report.already_approved, !renew);
        assert_eq!(report.renew, renew);
        assert_eq!(report.delegation_cid.as_deref(), Some("cid-wait-1"));
        assert_eq!(report.owner_did.as_deref(), Some(root_did));
        assert_eq!(
            report.delegation_expires_at.as_deref(),
            Some("2099-03-01T00:00:00Z")
        );
        assert_eq!(report.delegation_status, DelegationStatus::Active);
        assert_eq!(report.link_name.as_deref(), Some("authflow"));
        assert_eq!(
            json_keys(&report),
            sorted(&[
                "alreadyApproved",
                "startUrl",
                "nodeDid",
                "nodeCode",
                "serviceUrl",
                "name",
                "linkName",
                "renew",
                "expiresInSecs",
                "delegationCid",
                "ownerDid",
                "delegationExpiresAt",
                "delegationStatus",
            ])
        );
        let start_json = serde_json::to_value(&report).unwrap();
        assert_eq!(start_json["alreadyApproved"], json!(!renew));
        assert_eq!(start_json["delegationStatus"], json!("active"));
    }

    // Enable using cached auth.json, then disable and verify auth.json stays intact.
    let enable_res = run_enable(
        data_root_path.clone(),
        Keys::Auto,
        EnableArgs {
            name: Some("authflow".to_string()),
            service_url: Some(base_url.clone()),
            bind: Some("127.0.0.1:0".to_string()),
            days: None,
            no_wait: false,
        },
    )
    .await;
    let has_lan = match enable_res {
        Ok(report) => {
            assert!(report.enabled);
            true
        }
        Err(err)
            if format!("{err:#}").contains("no private-range LAN IPs were found on this host") =>
        {
            false
        }
        Err(err) => panic!("enable failed: {err:#}"),
    };

    let paths = state::LinkPaths::from_data_root(&data_root_path);
    if has_lan {
        let disabled = tokio::task::spawn_blocking({
            let dr = data_root_path.clone();
            move || disable(&dr, Some(&Keys::Auto.into()))
        })
        .await
        .unwrap()
        .unwrap();
        assert!(!disabled.enabled);
        assert!(!paths.state_path.exists());
        assert_eq!(disabled.delegation_cid.as_deref(), Some("cid-wait-1"));
        assert!(
            paths.auth_path.exists(),
            "auth.json must survive link disable"
        );
    }

    let st = link_status(&data_root_path).unwrap();
    assert!(!st.enabled);
    assert_eq!(st.delegation_cid.as_deref(), Some("cid-wait-1"));
    assert_eq!(st.delegation_status, DelegationStatus::Active);

    // Renew delegation (`--renew`) waits until cid changes from cid-wait-1.
    {
        let mut svc = service.lock().unwrap();
        svc.pending_polls_remaining = 2;
        svc.pending_delegation = Some(default_delegation(&node_did, "cid-renewed-2", root_did));
    }
    let renewed_auth = tokio::task::spawn_blocking({
        let dr = data_root_path.clone();
        let url = base_url.clone();
        move || {
            auth(
                &dr,
                Some(&Keys::Auto.into()),
                AuthArgs {
                    name: None,
                    days: Some(365),
                    renew: true,
                    no_wait: false,
                    timeout_secs: Some(10),
                    service_url: Some(url),
                },
            )
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(renewed_auth.delegation_cid, "cid-renewed-2");

    // Seed enabled link + tunnel state and a claimed name so revoke has
    // everything to clean up.
    let mut seeded = state::LinkState::new(
        "authflow".to_string(),
        base_url.clone(),
        Some("127.0.0.1:0".to_string()),
    );
    seeded.tunnel_enabled = true;
    state::write_state(&paths, &seeded).unwrap();
    state::write_tls_material(&paths, "key-pem", "cert-pem").unwrap();
    service.lock().unwrap().names.insert(
        "authflow".to_string(),
        StoredName {
            owner_did: root_did.to_string(),
        },
    );
    assert!(link_status(&data_root_path).unwrap().enabled);
    let deletes_before_revoke = service.lock().unwrap().seen_deletes.len();

    // Revoke releases the name, revokes on the server, and removes auth.json
    // plus all local link/tunnel state.
    let revoked = tokio::task::spawn_blocking({
        let dr = data_root_path.clone();
        let url = base_url.clone();
        move || {
            revoke(
                &dr,
                Some(&Keys::Auto.into()),
                RevokeArgs {
                    service_url: Some(url),
                },
            )
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert!(revoked.revoked);
    assert!(!revoked.enabled);
    assert_eq!(revoked.delegation_status, DelegationStatus::Missing);
    assert_eq!(revoked.delegation_cid.as_deref(), Some("cid-renewed-2"));
    assert_eq!(
        json_keys(&revoked),
        sorted(&[
            "revoked",
            "enabled",
            "serviceUrl",
            "nodeDid",
            "nodeCode",
            "delegationCid",
            "delegationStatus",
        ])
    );
    let revoked_json = serde_json::to_value(&revoked).unwrap();
    assert_eq!(revoked_json["enabled"], json!(false));
    assert_eq!(revoked_json["delegationStatus"], json!("missing"));
    assert!(!paths.auth_path.exists());
    assert!(!paths.state_path.exists());
    assert!(!paths.tls_dir.exists());
    assert!(!paths.tunnel_state_path.exists());
    assert!(!paths.listener_state_path.exists());
    {
        let svc = service.lock().unwrap();
        assert_eq!(svc.seen_revocations, vec![node_did]);
        assert_eq!(
            svc.seen_deletes[deletes_before_revoke..],
            ["authflow".to_string()]
        );
        assert!(!svc.names.contains_key("authflow"));
    }

    let after_revoke = link_status(&data_root_path).unwrap();
    assert!(!after_revoke.enabled);
    assert_eq!(after_revoke.delegation_status, DelegationStatus::Missing);
}

#[tokio::test]
async fn enable_surfaces_409_name_conflict_with_named_error() {
    let _env_lock = env_lock().await;
    let node_did = install_env_secret();
    let root_did = "did:key:z6MkOwnerA";
    let data_root = tempdir().unwrap();
    let (base_url, service) = start_mock_service(Behavior::ClaimConflict).await;
    service.lock().unwrap().delegations.insert(
        node_did.clone(),
        default_delegation(&node_did, "cid-1", root_did),
    );

    let args = EnableArgs {
        name: Some("takenname".to_string()),
        service_url: Some(base_url),
        bind: Some("127.0.0.1:0".to_string()),
        days: None,
        no_wait: false,
    };

    let err = match run_enable(data_root.path().to_path_buf(), Keys::Auto, args).await {
        Ok(_) => panic!("enable should have failed with 409"),
        Err(err) => err,
    };
    let rendered = format!("{err:#}");
    if rendered.contains("no private-range LAN IPs were found on this host") {
        eprintln!("skipping: host has no private LAN interface");
        return;
    }
    assert!(
        rendered.contains("already claimed") || rendered.contains("takenname"),
        "expected 409 name-conflict error, got: {rendered}"
    );
}

#[tokio::test]
async fn enable_surfaces_429_rate_limited_with_retry_after() {
    let _env_lock = env_lock().await;
    let node_did = install_env_secret();
    let root_did = "did:key:z6MkOwnerA";
    let data_root = tempdir().unwrap();
    let (base_url, service) = start_mock_service(Behavior::RateLimited).await;
    service.lock().unwrap().delegations.insert(
        node_did.clone(),
        default_delegation(&node_did, "cid-1", root_did),
    );

    let args = EnableArgs {
        name: Some("throttlednode".to_string()),
        service_url: Some(base_url),
        bind: Some("127.0.0.1:0".to_string()),
        days: None,
        no_wait: false,
    };

    let err = match run_enable(data_root.path().to_path_buf(), Keys::Auto, args).await {
        Ok(_) => panic!("enable should have failed with 429"),
        Err(err) => err,
    };
    let rendered = format!("{err:#}");
    if rendered.contains("no private-range LAN IPs were found on this host") {
        eprintln!("skipping: host has no private LAN interface");
        return;
    }
    assert!(
        rendered.contains("rate-limited"),
        "expected 429 rate-limited error, got: {rendered}"
    );
    assert!(
        rendered.contains("retry after 120s"),
        "expected the Retry-After value to be surfaced cleanly, got: {rendered}"
    );
    assert!(
        !rendered.contains("Some(") && !rendered.contains("None"),
        "rate-limit error must not leak Option Debug formatting, got: {rendered}"
    );
}

#[tokio::test]
async fn client_surfaces_openkey_error_variants() {
    let _env_lock = env_lock().await;
    let secret = [7u8; 32];
    let static_secret = StaticSecret::new(secret.to_vec()).unwrap();
    let kp = static_secret.node_keypair();
    let node_did = static_secret.node_did();
    let root_did = "did:key:z6MkOwner";

    for (behavior, check) in [
        (
            Behavior::DelegationExpired,
            Box::new(|e: &LinkError| matches!(e, LinkError::DelegationExpired))
                as Box<dyn Fn(&LinkError) -> bool + Send>,
        ),
        (
            Behavior::DelegationRevoked,
            Box::new(|e: &LinkError| matches!(e, LinkError::DelegationRevoked)),
        ),
        (
            Behavior::DelegationRequired,
            Box::new(|e: &LinkError| {
                matches!(
                    e,
                    LinkError::DelegationRequired {
                        start_url: Some(_),
                        ..
                    }
                )
            }),
        ),
        (
            Behavior::TosUpdateRequired,
            Box::new(|e: &LinkError| matches!(e, LinkError::TosUpdateRequired)),
        ),
        (
            Behavior::NotPermitted,
            Box::new(|e: &LinkError| matches!(e, LinkError::NotPermitted)),
        ),
        (
            Behavior::NameLimitReached,
            Box::new(|e: &LinkError| matches!(e, LinkError::NameLimitReached)),
        ),
    ] {
        let (base_url, service) = start_mock_service(behavior).await;
        service.lock().unwrap().delegations.insert(
            node_did.clone(),
            default_delegation(&node_did, "cid-same", root_did),
        );
        let mut auth_state = LinkAuthState {
            version: 1,
            service_url: base_url.clone(),
            delegation_cid: "cid-same".to_string(),
            root_did: root_did.to_string(),
            node_did: node_did.clone(),
            issued_at: "2026-12-01T00:00:00Z".to_string(),
            expires_at: "2099-03-01T00:00:00Z".to_string(),
            tos_version: "1".to_string(),
        };
        let kp_clone = kp.clone();
        let err = tokio::task::spawn_blocking(move || {
            let client = LinkClient::new(base_url).unwrap();
            client
                .put_name_claim(
                    &kp_clone,
                    &mut auth_state,
                    "errnode",
                    &["192.168.1.10".to_string()],
                )
                .unwrap_err()
        })
        .await
        .unwrap();
        assert!(check(&err), "unexpected error variant: {err:?}");
    }
}

#[tokio::test]
async fn delegation_required_response_yields_locally_signed_start_url() {
    let _env_lock = env_lock().await;
    let secret = [7u8; 32];
    let static_secret = StaticSecret::new(secret.to_vec()).unwrap();
    let kp = static_secret.node_keypair();
    let node_did = static_secret.node_did();
    let root_did = "did:key:z6MkOwner";

    let (base_url, service) = start_mock_service(Behavior::Ok).await;
    let response_start_url = format!("{base_url}/start?node={}", node_did.replace(':', "%3A"));
    {
        let mut svc = service.lock().unwrap();
        svc.delegations.insert(
            node_did.clone(),
            default_delegation(&node_did, "cid-same", root_did),
        );
        svc.next_ucan_status_override = Some((
            StatusCode::FORBIDDEN,
            json!({
                "error": "delegation_required",
                "message": "delegation required",
                "startUrl": response_start_url,
            }),
        ));
    }

    let mut auth_state = LinkAuthState {
        version: 1,
        service_url: base_url.clone(),
        delegation_cid: "cid-same".to_string(),
        root_did: root_did.to_string(),
        node_did: node_did.clone(),
        issued_at: "2026-12-01T00:00:00Z".to_string(),
        expires_at: "2099-03-01T00:00:00Z".to_string(),
        tos_version: "1".to_string(),
    };
    let err = tokio::task::spawn_blocking({
        let base_url = base_url.clone();
        move || {
            let client = LinkClient::new(base_url).unwrap();
            client
                .put_name_claim(
                    &kp,
                    &mut auth_state,
                    "startnode",
                    &["192.168.1.44".to_string()],
                )
                .unwrap_err()
        }
    })
    .await
    .unwrap();

    let LinkError::DelegationRequired {
        start_url: Some(url),
        ..
    } = err
    else {
        panic!("expected DelegationRequired with start_url, got {err:?}");
    };
    assert_ne!(url, response_start_url);
    let parsed = reqwest::Url::parse(&url).unwrap();
    assert_eq!(parsed.path(), "/start");
    let query: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    assert_eq!(query.get("node"), Some(&node_did));
    assert_eq!(query.get("name").map(String::as_str), Some("startnode"));
    let req = query.get("req").expect("start URL carries req=");
    let payload = verify_node_proof(req, START_REQUEST_TYPE).expect("node-signed start-request");
    assert_eq!(payload["iss"], node_did);
}

#[tokio::test]
async fn client_refreshes_delegation_once_and_retries_when_newer_delegation_exists() {
    let _env_lock = env_lock().await;
    let secret = [7u8; 32];
    let static_secret = StaticSecret::new(secret.to_vec()).unwrap();
    let kp = static_secret.node_keypair();
    let node_did = static_secret.node_did();
    let root_did = "did:key:z6MkOwner";

    let (base_url, service) = start_mock_service(Behavior::Ok).await;
    {
        let mut svc = service.lock().unwrap();
        svc.delegations.insert(
            node_did.clone(),
            default_delegation(&node_did, "cid-new-2", root_did),
        );
        svc.next_ucan_status_override = Some((
            StatusCode::UNAUTHORIZED,
            json!({"error": "delegation_expired"}),
        ));
    }

    let mut auth_state = LinkAuthState {
        version: 1,
        service_url: base_url.clone(),
        delegation_cid: "cid-old-1".to_string(),
        root_did: root_did.to_string(),
        node_did: node_did.clone(),
        issued_at: "2026-12-01T00:00:00Z".to_string(),
        expires_at: "2099-03-01T00:00:00Z".to_string(),
        tos_version: "1".to_string(),
    };

    let updated = tokio::task::spawn_blocking(move || {
        let client = LinkClient::new(base_url).unwrap();
        client
            .put_name_claim(
                &kp,
                &mut auth_state,
                "refreshed",
                &["192.168.1.33".to_string()],
            )
            .unwrap();
        auth_state
    })
    .await
    .unwrap();

    assert_eq!(updated.delegation_cid, "cid-new-2");
    let svc = service.lock().unwrap();
    assert_eq!(svc.seen_claims.len(), 1);
    assert_eq!(svc.nonce_counter, 2, "must mint a fresh nonce for retry");
}

#[tokio::test]
async fn tls_proxy_round_trips_bytes_to_the_upstream_echo() {
    let _env_lock = env_lock().await;
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                sock.write_all(&buf[..n]).await.unwrap();
                sock.shutdown().await.unwrap();
            });
        }
    });

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec!["example.local".to_string()]).unwrap();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(DnType::CommonName, "example.local");
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(
        "example.local".to_string().try_into().unwrap(),
    )];
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let (server_config, _cert_resolver) = proxy::build_rustls_config(&key_pem, &cert_pem).unwrap();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    drop(proxy_listener);

    let bound = proxy::bind(proxy_addr).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_task = tokio::spawn({
        let server_config = server_config.clone();
        async move { proxy::run(bound, echo_addr, server_config, shutdown_rx).await }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let client_config = insecure_client_config();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("example.local").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();

    tls.write_all(b"hello proxy\n").await.unwrap();
    let mut resp = [0u8; 32];
    let n = tls.read(&mut resp).await.unwrap();
    assert_eq!(&resp[..n], b"hello proxy\n");

    shutdown_tx.send(true).unwrap();
    let _ = proxy_task.await;

    std::env::remove_var("TINYCLOUD_KEYS_SECRET");
}

#[tokio::test]
async fn enable_generates_tc_label_and_reuses_it_on_repeat_run() {
    let _env_lock = env_lock().await;
    let node_did = install_env_secret();
    let root_did = "did:key:z6MkOwner";

    let data_root = tempdir().unwrap();
    let data_root_path = data_root.path().to_path_buf();
    let (base_url, service) = start_mock_service(Behavior::Ok).await;
    service.lock().unwrap().delegations.insert(
        node_did.clone(),
        default_delegation(&node_did, "cid-gen", root_did),
    );

    let args = EnableArgs {
        name: None,
        service_url: Some(base_url),
        bind: Some("127.0.0.1:0".to_string()),
        days: None,
        no_wait: false,
    };

    let report = match run_enable(data_root_path.clone(), Keys::Auto, args.clone()).await {
        Ok(report) => report,
        Err(err)
            if format!("{err:#}").contains("no private-range LAN IPs were found on this host") =>
        {
            eprintln!("skipping: host has no private LAN interface");
            return;
        }
        Err(err) => panic!("enable failed: {err:#}"),
    };

    let generated = report.link_name.expect("link_name should be present");
    assert!(generated.starts_with("tc-"));
    assert_eq!(generated.len(), 15);
    assert!(generated[3..]
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')));

    // Re-running with name: None reuses the existing name and invokes renew cleanly.
    let second = run_enable(data_root_path.clone(), Keys::Auto, args)
        .await
        .unwrap();
    assert_eq!(second.link_name.as_deref(), Some(generated.as_str()));
    assert_eq!(service.lock().unwrap().seen_claims.len(), 2);

    // Renew works cleanly with cached auth.json.
    let renewed = tokio::task::spawn_blocking(move || {
        renew(&data_root_path, Some(&KeysConfig::from(Keys::Auto)))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(renewed.link_name.as_deref(), Some(generated.as_str()));
}

fn insecure_client_config() -> rustls::ClientConfig {
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth()
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}
