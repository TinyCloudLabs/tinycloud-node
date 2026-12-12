//! HTTP client for the `tinycloud.link` OpenKey + compact UCAN service.
//!
//! Endpoints:
//!   - `GET    /api/v1/nodes/{did}/delegation`  fetch node delegation
//!   - `POST   /api/v1/nonce`                   mint single-use invocation nonce
//!   - `DELETE /api/v1/nodes/{did}/delegation`  revoke node delegation (UCAN)
//!   - `PUT    /v1/names/{name}`                claim/update LAN name (UCAN)
//!   - `DELETE /v1/names/{name}`                delete LAN name (UCAN)
//!   - `POST   /v1/certs/{name}`                issue TLS certificate (UCAN)

use reqwest::blocking::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_core::keys::Keypair;

use super::auth::{
    build_start_url, is_auth_expired, normalize_service_url, sign_compact_ucan, sign_node_proof,
    UcanInvocation, NONCE_REQUEST_LIFETIME_SECS, NONCE_REQUEST_TYPE, START_REQUEST_LIFETIME_SECS,
    START_REQUEST_TYPE,
};
use super::payload::{to_json_bytes, CertRequestBody, NameClaimBody, NonceRequestBody};
use super::state::{LinkAuthState, AUTH_STATE_VERSION};
use super::LinkError;

/// Default per-request timeout for delegation/nonce/claim/delete calls.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Per-request timeout override for cert issuance (`POST /v1/certs/{name}`),
/// which drives a live ACME order end-to-end.
const CERT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

const PATH_SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b':');

/// Percent-encode a URL path segment while preserving unreserved characters and
/// `:` (so `did:key:...` and hyphenated names stay identical to UCAN `fct.path`).
pub fn encode_path_segment(segment: &str) -> String {
    percent_encoding::utf8_percent_encode(segment, PATH_SEGMENT).to_string()
}

/// Response body for `GET /api/v1/nodes/{did}/delegation`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationResponse {
    pub cid: String,
    pub root_did: String,
    pub node_did: String,
    #[serde(default)]
    pub cacao: Option<Value>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub attenuation: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_string_or_number_default")]
    pub tos_version: String,
    #[serde(deserialize_with = "deserialize_timestamp_string")]
    pub issued_at: String,
    #[serde(deserialize_with = "deserialize_timestamp_string")]
    pub expires_at: String,
}

impl DelegationResponse {
    pub fn into_auth_state(&self, service_url: &str) -> LinkAuthState {
        LinkAuthState {
            version: AUTH_STATE_VERSION,
            service_url: normalize_service_url(service_url),
            delegation_cid: self.cid.clone(),
            root_did: self.root_did.clone(),
            node_did: self.node_did.clone(),
            issued_at: self.issued_at.clone(),
            expires_at: self.expires_at.clone(),
            tos_version: self.tos_version.clone(),
        }
    }
}

/// Response body for `POST /api/v1/nonce`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NonceResponse {
    pub nonce: String,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp_string")]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
}

/// Response body for a successful cert issuance (`POST /v1/certs/{name}`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertIssuanceResponse {
    pub cert_chain_pem: String,
    pub not_after: String,
}

fn deserialize_string_or_number_default<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s,
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    })
}

fn value_to_rfc3339<E: serde::de::Error>(val: Value) -> Result<String, E> {
    match val {
        Value::String(s) => Ok(s),
        Value::Number(n) => {
            let raw = n
                .as_i64()
                .ok_or_else(|| E::custom("timestamp number out of i64 range"))?;
            let ts = if raw.abs() >= 10_000_000_000 {
                let secs = raw.div_euclid(1000);
                let nanos = raw.rem_euclid(1000) * 1_000_000;
                OffsetDateTime::from_unix_timestamp(secs)
                    .map_err(E::custom)?
                    .checked_add(time::Duration::nanoseconds(nanos))
                    .ok_or_else(|| E::custom("timestamp overflow"))?
            } else {
                OffsetDateTime::from_unix_timestamp(raw).map_err(E::custom)?
            };
            ts.format(&Rfc3339).map_err(E::custom)
        }
        other => Err(E::custom(format!(
            "expected ISO-8601 string or unix timestamp, got {other}"
        ))),
    }
}

fn deserialize_timestamp_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    value_to_rfc3339(val)
}

fn deserialize_optional_timestamp_string<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(v) => value_to_rfc3339(v).map(Some),
    }
}

pub struct LinkClient {
    http: Client,
    base_url: String,
}

impl LinkClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self, LinkError> {
        let http = Client::builder()
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .map_err(|err| LinkError::Http(err.to_string()))?;
        Ok(Self {
            http,
            base_url: base_url.into(),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, path: &str) -> String {
        let base = self.base_url.trim_end_matches('/');
        format!("{base}{path}")
    }

    pub fn health(&self) -> Result<(), LinkError> {
        let response = self
            .http
            .get(self.url("/health"))
            .send()
            .map_err(|err| LinkError::Http(err.to_string()))?;
        if !response.status().is_success() {
            return Err(LinkError::UnexpectedStatus {
                status: response.status().as_u16(),
                body: response.text().unwrap_or_default(),
            });
        }
        Ok(())
    }

    pub fn get_delegation(&self, node_did: &str) -> Result<Option<DelegationResponse>, LinkError> {
        let path = format!("/api/v1/nodes/{}/delegation", encode_path_segment(node_did));
        let response = self
            .http
            .get(self.url(&path))
            .send()
            .map_err(|err| LinkError::Http(err.to_string()))?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(map_error_status(status, response, ""));
        }
        let parsed: DelegationResponse = response
            .json()
            .map_err(|err| LinkError::Http(err.to_string()))?;
        if parsed.node_did != node_did || parsed.cid.is_empty() || parsed.root_did.is_empty() {
            return Err(LinkError::UnexpectedStatus {
                status: 200,
                body: format!(
                    "delegation payload mismatch: expected nodeDid `{node_did}`, got `{}`",
                    parsed.node_did
                ),
            });
        }
        Ok(Some(parsed))
    }

    pub fn request_nonce(
        &self,
        keypair: &Keypair,
        node_did: &str,
    ) -> Result<NonceResponse, LinkError> {
        let proof = sign_node_proof(
            keypair,
            node_did,
            NONCE_REQUEST_TYPE,
            NONCE_REQUEST_LIFETIME_SECS,
        )?;
        let body_bytes = to_json_bytes(&NonceRequestBody {
            node: node_did.to_string(),
        })?;
        let response = self
            .http
            .post(self.url("/api/v1/nonce"))
            .header(AUTHORIZATION, format!("Bearer {proof}"))
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .map_err(|err| LinkError::Http(err.to_string()))?;
        let status = response.status();
        if status.is_success() {
            return response
                .json::<NonceResponse>()
                .map_err(|err| LinkError::Http(err.to_string()));
        }
        Err(map_error_status(status, response, ""))
    }

    pub fn revoke_node_delegation(
        &self,
        keypair: &Keypair,
        auth: &LinkAuthState,
    ) -> Result<(), LinkError> {
        let path = format!(
            "/api/v1/nodes/{}/delegation",
            encode_path_segment(&auth.node_did)
        );
        let resource_path = format!("nodes/{}/delegation", auth.node_did);
        let response = self.send_ucan_once(
            keypair,
            auth,
            Method::DELETE,
            "DELETE",
            &path,
            &resource_path,
            "tinycloud.link/delete",
            &[],
            None,
        )?;
        interpret_response(response, "")
    }

    pub fn put_name_claim(
        &self,
        keypair: &Keypair,
        auth: &mut LinkAuthState,
        name: &str,
        lan_ips: &[String],
    ) -> Result<(), LinkError> {
        let path = format!("/v1/names/{}", encode_path_segment(name));
        let resource_path = format!("names/{name}");
        let body_bytes = to_json_bytes(&NameClaimBody {
            lan_ips: lan_ips.to_vec(),
        })?;
        self.execute_ucan_with_refresh(
            keypair,
            auth,
            Method::PUT,
            "PUT",
            &path,
            &resource_path,
            "tinycloud.link/claim",
            &body_bytes,
            None,
            name,
            |response| interpret_response(response, name),
        )
    }

    pub fn delete_name(
        &self,
        keypair: &Keypair,
        auth: &mut LinkAuthState,
        name: &str,
    ) -> Result<(), LinkError> {
        let path = format!("/v1/names/{}", encode_path_segment(name));
        let resource_path = format!("names/{name}");
        self.execute_ucan_with_refresh(
            keypair,
            auth,
            Method::DELETE,
            "DELETE",
            &path,
            &resource_path,
            "tinycloud.link/delete",
            &[],
            None,
            name,
            |response| interpret_response(response, name),
        )
    }

    pub fn post_cert_request(
        &self,
        keypair: &Keypair,
        auth: &mut LinkAuthState,
        name: &str,
        csr_pem: &str,
    ) -> Result<CertIssuanceResponse, LinkError> {
        let path = format!("/v1/certs/{}", encode_path_segment(name));
        let resource_path = format!("names/{name}");
        let body_bytes = to_json_bytes(&CertRequestBody {
            csr: csr_pem.to_string(),
        })?;
        self.execute_ucan_with_refresh(
            keypair,
            auth,
            Method::POST,
            "POST",
            &path,
            &resource_path,
            "tinycloud.link/cert",
            &body_bytes,
            Some(CERT_REQUEST_TIMEOUT),
            name,
            |response| {
                let status = response.status();
                if status.is_success() {
                    return response
                        .json::<CertIssuanceResponse>()
                        .map_err(|err| LinkError::Http(err.to_string()));
                }
                Err(map_error_status(status, response, name))
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_ucan_once(
        &self,
        keypair: &Keypair,
        auth: &LinkAuthState,
        http_method: Method,
        ucan_method: &str,
        path: &str,
        resource_path: &str,
        ability: &str,
        body: &[u8],
        timeout: Option<Duration>,
    ) -> Result<reqwest::blocking::Response, LinkError> {
        let nonce = self.request_nonce(keypair, &auth.node_did)?.nonce;
        let ucan = sign_compact_ucan(
            keypair,
            &UcanInvocation {
                root_did: &auth.root_did,
                node_did: &auth.node_did,
                delegation_cid: &auth.delegation_cid,
                resource_path,
                ability,
                method: ucan_method,
                path,
                body,
                nonce: &nonce,
            },
        )?;
        let mut req = self
            .http
            .request(http_method, self.url(path))
            .header(AUTHORIZATION, format!("Bearer {ucan}"));
        if let Some(timeout) = timeout {
            req = req.timeout(timeout);
        }
        if !body.is_empty() {
            req = req
                .header(CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        req.send().map_err(|err| LinkError::Http(err.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_ucan_with_refresh<T>(
        &self,
        keypair: &Keypair,
        auth: &mut LinkAuthState,
        http_method: Method,
        ucan_method: &str,
        path: &str,
        resource_path: &str,
        ability: &str,
        body: &[u8],
        timeout: Option<Duration>,
        name_for_error: &str,
        parse_response: impl Fn(reqwest::blocking::Response) -> Result<T, LinkError>,
    ) -> Result<T, LinkError> {
        let response = self.send_ucan_once(
            keypair,
            auth,
            http_method.clone(),
            ucan_method,
            path,
            resource_path,
            ability,
            body,
            timeout,
        )?;
        match parse_response(response) {
            Ok(val) => Ok(val),
            Err(err) if is_refreshable_delegation_error(&err) => {
                if let Ok(Some(fresh)) = self.get_delegation(&auth.node_did) {
                    if fresh.cid != auth.delegation_cid {
                        let refreshed = fresh.into_auth_state(&self.base_url);
                        if !is_auth_expired(&refreshed) {
                            *auth = refreshed;
                            let retry_response = self.send_ucan_once(
                                keypair,
                                auth,
                                http_method,
                                ucan_method,
                                path,
                                resource_path,
                                ability,
                                body,
                                timeout,
                            )?;
                            return parse_response(retry_response);
                        }
                    }
                }
                Err(enrich_delegation_required(
                    err,
                    &self.base_url,
                    keypair,
                    &auth.node_did,
                    (!name_for_error.is_empty()).then_some(name_for_error),
                ))
            }
            Err(err) => Err(err),
        }
    }
}

fn is_refreshable_delegation_error(err: &LinkError) -> bool {
    matches!(
        err,
        LinkError::DelegationExpired
            | LinkError::DelegationRevoked
            | LinkError::DelegationRequired { .. }
    )
}

fn enrich_delegation_required(
    err: LinkError,
    service_url: &str,
    keypair: &Keypair,
    node_did: &str,
    name: Option<&str>,
) -> LinkError {
    let LinkError::DelegationRequired { message, .. } = err else {
        return err;
    };
    // Approval URLs are always constructed locally with a fresh node-signed
    // `start-request/v1` proof (`req=`); any `startUrl` in the response body
    // is replaced (TC-4675).
    let built_url = sign_node_proof(
        keypair,
        node_did,
        START_REQUEST_TYPE,
        START_REQUEST_LIFETIME_SECS,
    )
    .and_then(|req| build_start_url(service_url, node_did, &req, name, None, false))
    .ok();
    LinkError::DelegationRequired {
        start_url: built_url,
        message,
    }
}

fn interpret_response(response: reqwest::blocking::Response, name: &str) -> Result<(), LinkError> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    Err(map_error_status(status, response, name))
}

fn map_error_status(
    status: StatusCode,
    response: reqwest::blocking::Response,
    name: &str,
) -> LinkError {
    let retry_after = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let body = response.text().unwrap_or_default();
    let parsed = serde_json::from_str::<ErrorBody>(&body).unwrap_or_default();

    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            classify_auth_error(status, name, &parsed, body)
        }
        StatusCode::CONFLICT => classify_conflict(name, &parsed, body),
        StatusCode::PRECONDITION_REQUIRED | StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS => {
            if matches_error_token(&parsed, &["tos_update_required", "tos_required"]) {
                LinkError::TosUpdateRequired
            } else {
                LinkError::UnexpectedStatus {
                    status: status.as_u16(),
                    body,
                }
            }
        }
        StatusCode::TOO_MANY_REQUESTS => LinkError::RateLimited { retry_after, body },
        _ => LinkError::UnexpectedStatus {
            status: status.as_u16(),
            body,
        },
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody {
    #[serde(default)]
    error: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

fn normalize_error_text(value: &str) -> String {
    value
        .to_ascii_lowercase()
        .replace(['-', ' '], "_")
        .trim()
        .to_string()
}

fn matches_error_token(parsed: &ErrorBody, needles: &[&str]) -> bool {
    let candidates = [
        normalize_error_text(&parsed.code),
        normalize_error_text(&parsed.error),
        normalize_error_text(&parsed.message),
    ];
    candidates
        .iter()
        .any(|candidate| needles.iter().any(|needle| candidate.contains(needle)))
}

fn classify_auth_error(
    status: StatusCode,
    name: &str,
    parsed: &ErrorBody,
    body: String,
) -> LinkError {
    if matches_error_token(parsed, &["delegation_expired"]) {
        return LinkError::DelegationExpired;
    }
    if matches_error_token(parsed, &["delegation_revoked"]) {
        return LinkError::DelegationRevoked;
    }
    if matches_error_token(
        parsed,
        &[
            "delegation_required",
            "delegation_pending",
            "missing_delegation",
            "no_delegation",
        ],
    ) {
        let message = if !parsed.message.is_empty() {
            parsed.message.clone()
        } else if !parsed.error.is_empty() {
            parsed.error.clone()
        } else {
            "delegation required".to_string()
        };
        return LinkError::DelegationRequired {
            start_url: None,
            message,
        };
    }
    if matches_error_token(parsed, &["tos_update_required", "tos_required"]) {
        return LinkError::TosUpdateRequired;
    }
    if matches_error_token(parsed, &["name_limit_reached", "too_many_names"]) {
        return LinkError::NameLimitReached;
    }
    if matches_error_token(
        parsed,
        &[
            "not_permitted",
            "not_delegated",
            "insufficient_capability",
            "unauthorized_capability",
            "capability_denied",
        ],
    ) {
        return LinkError::NotPermitted;
    }
    if matches_error_token(parsed, &["already_claimed", "different_owner"]) {
        return LinkError::NameConflict {
            name: name.to_string(),
            body,
        };
    }
    if status == StatusCode::FORBIDDEN && matches_error_token(parsed, &["forbidden"]) {
        return LinkError::NotPermitted;
    }
    LinkError::UnexpectedStatus {
        status: status.as_u16(),
        body,
    }
}

fn classify_conflict(name: &str, parsed: &ErrorBody, body: String) -> LinkError {
    if matches_error_token(parsed, &["name_limit_reached", "too_many_names"]) {
        return LinkError::NameLimitReached;
    }
    if matches_error_token(parsed, &["tos_update_required", "tos_required"]) {
        return LinkError::TosUpdateRequired;
    }
    LinkError::NameConflict {
        name: name.to_string(),
        body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[::core::prelude::v1::test]
    fn cert_request_timeout_has_headroom_over_measured_acme_latency() {
        let measured_worst_case_acme_latency = Duration::from_secs(23);
        assert!(CERT_REQUEST_TIMEOUT > measured_worst_case_acme_latency);
        assert!(CERT_REQUEST_TIMEOUT > DEFAULT_REQUEST_TIMEOUT);
    }

    #[::core::prelude::v1::test]
    fn encode_path_segment_preserves_did_key_and_hyphens() {
        assert_eq!(
            encode_path_segment("did:key:z6MkpTestNode"),
            "did:key:z6MkpTestNode"
        );
        assert_eq!(encode_path_segment("living-room"), "living-room");
        assert_eq!(encode_path_segment("weird name"), "weird%20name");
    }

    #[::core::prelude::v1::test]
    fn delegation_response_deserializes_string_and_numeric_fields() {
        let from_strings: DelegationResponse = serde_json::from_value(serde_json::json!({
            "cid": "bagaaiera1",
            "rootDid": "did:pkh:eip155:1:0x1111111111111111111111111111111111111111",
            "nodeDid": "did:key:z6MkpTestNode",
            "cacao": {"h": {"t": "caip122"}},
            "message": "siwe msg",
            "signature": "0xsig",
            "attenuation": [{"can": "tinycloud.link/claim"}],
            "tosVersion": "2026-11-01",
            "issuedAt": "2026-12-01T00:00:00Z",
            "expiresAt": "2027-03-01T00:00:00Z"
        }))
        .unwrap();
        assert_eq!(from_strings.tos_version, "2026-11-01");
        assert_eq!(from_strings.issued_at, "2026-12-01T00:00:00Z");

        let from_numbers: DelegationResponse = serde_json::from_value(serde_json::json!({
            "cid": "bagaaiera2",
            "rootDid": "did:key:z6MkRoot",
            "nodeDid": "did:key:z6MkpTestNode",
            "tosVersion": 2,
            "issuedAt": 1765000000,
            "expiresAt": 1772776000000i64
        }))
        .unwrap();
        assert_eq!(from_numbers.tos_version, "2");
        assert_eq!(from_numbers.issued_at, "2025-12-06T05:46:40Z");
        assert_eq!(from_numbers.expires_at, "2026-03-06T05:46:40Z");
    }

    fn seeded_node(seed: u8) -> (Keypair, String) {
        let sk = libp2p_identity::ed25519::SecretKey::try_from_bytes([seed; 32]).expect("32 bytes");
        let kp: Keypair = libp2p_identity::ed25519::Keypair::from(sk).into();
        let did = tinycloud_core::keys::public_key_to_did_key(kp.public());
        (kp, did)
    }

    fn query_param(url: &str, key: &str) -> Option<String> {
        reqwest::Url::parse(url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    #[::core::prelude::v1::test]
    fn delegation_required_start_url_is_built_locally_with_node_signed_req() {
        let (kp, node_did) = seeded_node(0x21);
        let response_url = format!(
            "https://tinycloud.link/start?node={}",
            node_did.replace(':', "%3A")
        );
        let enriched = enrich_delegation_required(
            LinkError::DelegationRequired {
                start_url: Some(response_url.clone()),
                message: "delegation required".to_string(),
            },
            "https://api.tinycloud.link",
            &kp,
            &node_did,
            Some("office"),
        );
        let LinkError::DelegationRequired { start_url, message } = enriched else {
            panic!("expected DelegationRequired");
        };
        assert_eq!(message, "delegation required");
        let url = start_url.expect("locally built start URL");
        assert_ne!(url, response_url);
        assert!(url.starts_with("https://tinycloud.link/start?"));
        assert_eq!(
            query_param(&url, "node").as_deref(),
            Some(node_did.as_str())
        );
        assert_eq!(query_param(&url, "name").as_deref(), Some("office"));

        let req = query_param(&url, "req").expect("req= query parameter");
        let (payload_seg, sig_seg) = req.split_once('.').expect("payload.signature");
        let payload: Value = serde_json::from_slice(
            &base64::decode_config(payload_seg, base64::URL_SAFE_NO_PAD).unwrap(),
        )
        .unwrap();
        assert_eq!(payload["iss"], node_did);
        assert_eq!(payload["typ"], START_REQUEST_TYPE);
        assert_eq!(payload["aud"], super::super::auth::NODE_PROOF_AUDIENCE);
        assert_eq!(
            payload["exp"].as_u64().unwrap() - payload["iat"].as_u64().unwrap(),
            START_REQUEST_LIFETIME_SECS
        );
        let sig = base64::decode_config(sig_seg, base64::URL_SAFE_NO_PAD).unwrap();
        let signing_input = format!("{}{payload_seg}", super::super::auth::NODE_PROOF_DOMAIN);
        assert!(kp.public().verify(signing_input.as_bytes(), &sig));
    }

    #[::core::prelude::v1::test]
    fn delegation_required_without_start_url_gets_local_start_url() {
        let (kp, node_did) = seeded_node(0x22);
        let enriched = enrich_delegation_required(
            LinkError::DelegationRequired {
                start_url: None,
                message: "delegation required".to_string(),
            },
            "https://api.tinycloud.link",
            &kp,
            &node_did,
            None,
        );
        let LinkError::DelegationRequired {
            start_url: Some(url),
            ..
        } = enriched
        else {
            panic!("expected DelegationRequired with start_url");
        };
        assert!(query_param(&url, "req").is_some());
        assert!(query_param(&url, "name").is_none());
    }

    #[::core::prelude::v1::test]
    fn classify_auth_error_maps_not_delegated_to_not_permitted() {
        let parsed = ErrorBody {
            error: "not_delegated".to_string(),
            code: String::new(),
            message: "capability not delegated".to_string(),
        };
        assert!(matches!(
            classify_auth_error(StatusCode::FORBIDDEN, "office", &parsed, String::new()),
            LinkError::NotPermitted
        ));
    }

    #[::core::prelude::v1::test]
    fn classify_auth_error_ignores_start_url_in_delegation_required_body() {
        let parsed: ErrorBody = serde_json::from_value(serde_json::json!({
            "error": "delegation_required",
            "message": "delegation missing",
            "startUrl": "https://tinycloud.link/start?node=did%3Akey%3Az6MkpTestNode"
        }))
        .unwrap();
        match classify_auth_error(StatusCode::FORBIDDEN, "office", &parsed, String::new()) {
            LinkError::DelegationRequired { start_url, message } => {
                assert!(start_url.is_none());
                assert_eq!(message, "delegation missing");
            }
            other => panic!("expected DelegationRequired, got {other:?}"),
        }
    }
}
