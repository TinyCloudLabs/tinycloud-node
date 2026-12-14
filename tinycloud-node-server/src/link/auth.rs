//! OpenKey node-proof and compact UCAN signing for `tinycloud.link`.
//!
//! Wire formats in this module match the `tinycloud-link` service byte-for-byte:
//! - Node proofs (`tinycloud.link/node-proof/v1\n` + JCS payload) for browser
//!   authorization start requests and nonce acquisition.
//! - Compact UCAN (`header.payload.signature`, JCS-canonicalized, EdDSA JWK
//!   header) for authenticated `/v1/names`, `/v1/certs`, `/v1/tunnel`, and
//!   `/api/v1/nodes/{did}/delegation` invocations.

use std::time::{SystemTime, UNIX_EPOCH};

use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use tinycloud_core::{keys::Keypair, policy_capability::jcs};

use super::{state::LinkAuthState, LinkError};

pub const NODE_PROOF_AUDIENCE: &str = "did:web:tinycloud.link";
pub const NODE_PROOF_DOMAIN: &str = "tinycloud.link/node-proof/v1\n";
pub const START_REQUEST_TYPE: &str = "tinycloud.link.start-request/v1";
pub const START_REQUEST_LIFETIME_SECS: u64 = 900;
pub const NONCE_REQUEST_TYPE: &str = "tinycloud.link.nonce-request/v1";
pub const NONCE_REQUEST_LIFETIME_SECS: u64 = 60;
pub const INVOCATION_AUDIENCE: &str = "did:web:tinycloud.link";
pub const INVOCATION_FACT_TYPE: &str = "tinycloud.link.invocation/v1";
pub const INVOCATION_LIFETIME_SECS: u64 = 60;
pub const MIN_DELEGATION_DAYS: u16 = 1;
pub const DEFAULT_DELEGATION_DAYS: u16 = 365;
pub const MAX_DELEGATION_DAYS: u16 = 3650;
pub const EXPIRING_SOON_WINDOW_DAYS: i64 = 14;

/// Clamp a requested delegation lifetime cleanly into `MIN_DELEGATION_DAYS..=MAX_DELEGATION_DAYS`.
pub fn clamp_delegation_days(days: u16) -> u16 {
    days.clamp(MIN_DELEGATION_DAYS, MAX_DELEGATION_DAYS)
}

const EMPTY_BODY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Delegation lifecycle state surfaced by `link status` and `service status`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DelegationStatus {
    Active,
    ExpiringSoon,
    Expired,
    Missing,
}

/// Inputs for signing a compact UCAN invocation.
#[derive(Debug, Clone, Copy)]
pub struct UcanInvocation<'a> {
    pub root_did: &'a str,
    pub node_did: &'a str,
    pub delegation_cid: &'a str,
    pub resource_path: &'a str,
    pub ability: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub body: &'a [u8],
    pub nonce: &'a str,
}

/// Short human verification code derived from the last 12 characters of
/// `node_did`, formatted as `XXXX-XXXX-XXXX`.
pub fn node_code(node_did: &str) -> String {
    let chars: Vec<char> = node_did.chars().collect();
    let tail = if chars.len() > 12 {
        &chars[chars.len() - 12..]
    } else {
        &chars[..]
    };
    tail.chunks(4)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// Generate a random 18-byte `jti` encoded as unpadded base64url.
pub fn random_jti() -> String {
    let mut bytes = [0u8; 18];
    OsRng.fill_bytes(&mut bytes);
    base64::encode_config(bytes, base64::URL_SAFE_NO_PAD)
}

pub fn current_unix_secs() -> Result<u64, LinkError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|err| LinkError::Signing(format!("system clock before unix epoch: {err}")))
}

/// Sign a domain-separated `tinycloud.link/node-proof/v1` token using the
/// current timestamp and a fresh random `jti`.
pub fn sign_node_proof(
    keypair: &Keypair,
    node_did: &str,
    typ: &str,
    lifetime_secs: u64,
) -> Result<String, LinkError> {
    let iat = current_unix_secs()?;
    let jti = random_jti();
    sign_node_proof_with(keypair, node_did, typ, iat, lifetime_secs, &jti)
}

/// Deterministic node-proof signing helper parameterized by `iat` and `jti`.
pub fn sign_node_proof_with(
    keypair: &Keypair,
    node_did: &str,
    typ: &str,
    iat: u64,
    lifetime_secs: u64,
    jti: &str,
) -> Result<String, LinkError> {
    let payload = serde_json::json!({
        "aud": NODE_PROOF_AUDIENCE,
        "exp": iat.saturating_add(lifetime_secs),
        "iat": iat,
        "iss": node_did,
        "jti": jti,
        "typ": typ,
    });
    let canonical = jcs::canonicalize(&payload);
    let payload_seg = base64::encode_config(canonical, base64::URL_SAFE_NO_PAD);
    let signing_input = format!("{NODE_PROOF_DOMAIN}{payload_seg}");
    let signature = keypair
        .sign(signing_input.as_bytes())
        .map_err(|err| LinkError::Signing(err.to_string()))?;
    let sig_seg = base64::encode_config(signature, base64::URL_SAFE_NO_PAD);
    Ok(format!("{payload_seg}.{sig_seg}"))
}

/// Build the browser authorization URL for OpenKey delegation approval.
pub fn build_start_url(
    service_url: &str,
    node_did: &str,
    start_req: &str,
    name: Option<&str>,
    days: Option<u16>,
    renew: bool,
) -> Result<String, LinkError> {
    let parsed = reqwest::Url::parse(service_url)
        .map_err(|err| LinkError::Http(format!("invalid service URL `{service_url}`: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(LinkError::Http(format!(
            "service URL `{service_url}` must use http or https with a host"
        )));
    }

    let base = if parsed.host_str() == Some("api.tinycloud.link") {
        "https://tinycloud.link".to_string()
    } else {
        parsed
            .origin()
            .ascii_serialization()
            .trim_end_matches('/')
            .to_string()
    };

    let mut query_builder =
        reqwest::Url::parse("https://placeholder.invalid").expect("static URL is valid");
    {
        let mut pairs = query_builder.query_pairs_mut();
        pairs.append_pair("node", node_did);
        pairs.append_pair("req", start_req);
        if let Some(name) = name {
            pairs.append_pair("name", name);
        }
        if let Some(days) = days {
            let clamped = clamp_delegation_days(days);
            pairs.append_pair("days", &clamped.to_string());
        }
        if renew {
            pairs.append_pair("renew", "1");
        }
    }
    let query = query_builder.query().unwrap_or_default();
    Ok(format!("{base}/start?{query}"))
}

/// Sign a compact UCAN invocation token using the current timestamp.
pub fn sign_compact_ucan(
    keypair: &Keypair,
    invocation: &UcanInvocation<'_>,
) -> Result<String, LinkError> {
    let now_secs = current_unix_secs()?;
    sign_compact_ucan_at(keypair, invocation, now_secs)
}

/// Deterministic compact UCAN signing helper parameterized by `now_secs`.
pub fn sign_compact_ucan_at(
    keypair: &Keypair,
    invocation: &UcanInvocation<'_>,
    now_secs: u64,
) -> Result<String, LinkError> {
    let ed_pk = keypair
        .public()
        .try_into_ed25519()
        .map_err(|err| LinkError::Signing(err.to_string()))?;
    let x = base64::encode_config(ed_pk.to_bytes(), base64::URL_SAFE_NO_PAD);

    let header = serde_json::json!({
        "alg": "EdDSA",
        "jwk": {
            "alg": "EdDSA",
            "crv": "Ed25519",
            "kty": "OKP",
            "x": x,
        },
        "typ": "JWT",
        "ucv": "0.10.0",
    });
    let header_canon = jcs::canonicalize(&header);
    let header_b64 = base64::encode_config(header_canon, base64::URL_SAFE_NO_PAD);

    let key_fragment = invocation
        .node_did
        .strip_prefix("did:key:")
        .unwrap_or(invocation.node_did);
    let iss = format!("{}#{key_fragment}", invocation.node_did);
    let resource = format!(
        "tinycloud:link:{}/{}",
        invocation.root_did, invocation.resource_path
    );
    let body_sha256 = if invocation.body.is_empty() {
        EMPTY_BODY_SHA256.to_string()
    } else {
        hex::encode(Sha256::digest(invocation.body))
    };

    let mut ability_map = Map::new();
    ability_map.insert(
        invocation.ability.to_string(),
        Value::Array(vec![serde_json::json!({})]),
    );
    let mut att_map = Map::new();
    att_map.insert(resource, Value::Object(ability_map));

    let payload = serde_json::json!({
        "att": Value::Object(att_map),
        "aud": INVOCATION_AUDIENCE,
        "exp": now_secs.saturating_add(INVOCATION_LIFETIME_SECS),
        "fct": [{
            "bodySha256": body_sha256,
            "method": invocation.method,
            "path": invocation.path,
            "type": INVOCATION_FACT_TYPE,
        }],
        "iss": iss,
        "nbf": now_secs,
        "nnc": invocation.nonce,
        "prf": [invocation.delegation_cid],
    });
    let payload_canon = jcs::canonicalize(&payload);
    let payload_b64 = base64::encode_config(payload_canon, base64::URL_SAFE_NO_PAD);

    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = keypair
        .sign(signing_input.as_bytes())
        .map_err(|err| LinkError::Signing(err.to_string()))?;
    let sig_b64 = base64::encode_config(sig, base64::URL_SAFE_NO_PAD);
    Ok(format!("{header_b64}.{payload_b64}.{sig_b64}"))
}

pub fn normalize_service_url(url: &str) -> String {
    url.trim_end_matches('/').to_string()
}

pub fn parse_timestamp_utc(raw: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339).ok()
}

pub fn delegation_status(auth: Option<&LinkAuthState>) -> DelegationStatus {
    delegation_status_at(auth, OffsetDateTime::now_utc())
}

pub fn delegation_status_at(auth: Option<&LinkAuthState>, now: OffsetDateTime) -> DelegationStatus {
    let Some(auth) = auth else {
        return DelegationStatus::Missing;
    };
    let Some(expiry) = parse_timestamp_utc(&auth.expires_at) else {
        return DelegationStatus::Expired;
    };
    if expiry <= now {
        return DelegationStatus::Expired;
    }
    if (expiry - now) <= Duration::days(EXPIRING_SOON_WINDOW_DAYS) {
        return DelegationStatus::ExpiringSoon;
    }
    DelegationStatus::Active
}

pub fn is_auth_expired(auth: &LinkAuthState) -> bool {
    is_auth_expired_at(auth, OffsetDateTime::now_utc())
}

pub fn is_auth_expired_at(auth: &LinkAuthState, now: OffsetDateTime) -> bool {
    matches!(
        delegation_status_at(Some(auth), now),
        DelegationStatus::Expired | DelegationStatus::Missing
    )
}

pub fn is_auth_usable(auth: &LinkAuthState, service_url: &str, node_did: &str) -> bool {
    is_auth_usable_at(auth, service_url, node_did, OffsetDateTime::now_utc())
}

pub fn is_auth_usable_at(
    auth: &LinkAuthState,
    service_url: &str,
    node_did: &str,
    now: OffsetDateTime,
) -> bool {
    normalize_service_url(&auth.service_url) == normalize_service_url(service_url)
        && auth.node_did == node_did
        && !is_auth_expired_at(auth, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};
    use libp2p_identity::ed25519 as ed25519_libp2p;
    use tinycloud_core::keys::public_key_to_did_key;

    fn seed_keypair(seed: u8) -> (Keypair, String) {
        let sk = ed25519_libp2p::SecretKey::try_from_bytes([seed; 32]).expect("32 bytes");
        let ed_kp = ed25519_libp2p::Keypair::from(sk);
        let kp: Keypair = ed_kp.into();
        let did = public_key_to_did_key(kp.public());
        (kp, did)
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

    /// Hex SHA-256 of a generated wire string. Pinning the digest keeps the
    /// cross-repo vectors byte-exact without embedding the serialized strings.
    fn wire_sha256(wire: &str) -> String {
        hex::encode(Sha256::digest(wire.as_bytes()))
    }

    #[::core::prelude::v1::test]
    fn node_code_formats_last_twelve_characters() {
        let (_, did) = seed_keypair(7);
        let code = node_code(&did);
        let expected_tail: String = did.chars().skip(did.len() - 12).collect();
        assert_eq!(
            code,
            format!(
                "{}-{}-{}",
                &expected_tail[0..4],
                &expected_tail[4..8],
                &expected_tail[8..12]
            )
        );
        assert_eq!(node_code("did:key:z6Mk123456789abc"), "1234-5678-9abc");
    }

    #[::core::prelude::v1::test]
    fn delegation_lifetime_constants_and_clamping() {
        assert_eq!(MIN_DELEGATION_DAYS, 1);
        assert_eq!(DEFAULT_DELEGATION_DAYS, 365);
        assert_eq!(MAX_DELEGATION_DAYS, 3650);
        assert_eq!(clamp_delegation_days(0), 1);
        assert_eq!(clamp_delegation_days(1), 1);
        assert_eq!(clamp_delegation_days(365), 365);
        assert_eq!(clamp_delegation_days(3650), 3650);
        assert_eq!(clamp_delegation_days(3651), 3650);
        assert_eq!(clamp_delegation_days(u16::MAX), 3650);
    }

    #[::core::prelude::v1::test]
    fn build_start_url_maps_api_host_and_encodes_query() {
        let url = build_start_url(
            "https://api.tinycloud.link/",
            "did:key:z6MkTest",
            "hdr.sig",
            Some("my-node"),
            Some(DEFAULT_DELEGATION_DAYS),
            true,
        )
        .unwrap();
        assert_eq!(
            url,
            "https://tinycloud.link/start?node=did%3Akey%3Az6MkTest&req=hdr.sig&name=my-node&days=365&renew=1"
        );
    }

    #[::core::prelude::v1::test]
    fn build_start_url_preserves_custom_origin_clamps_days_and_omits_optional_params() {
        let url_low = build_start_url(
            "http://127.0.0.1:4000/some/path/",
            "did:key:z6MkTest",
            "payload.sig",
            None,
            Some(0),
            false,
        )
        .unwrap();
        assert_eq!(
            url_low,
            "http://127.0.0.1:4000/start?node=did%3Akey%3Az6MkTest&req=payload.sig&days=1"
        );

        let url_multi_year = build_start_url(
            "https://staging.tinycloud.link",
            "did:key:z6MkTest",
            "payload.sig",
            None,
            Some(999),
            false,
        )
        .unwrap();
        assert_eq!(
            url_multi_year,
            "https://staging.tinycloud.link/start?node=did%3Akey%3Az6MkTest&req=payload.sig&days=999"
        );

        let url_high = build_start_url(
            "https://staging.tinycloud.link",
            "did:key:z6MkTest",
            "payload.sig",
            None,
            Some(5000),
            false,
        )
        .unwrap();
        assert_eq!(
            url_high,
            "https://staging.tinycloud.link/start?node=did%3Akey%3Az6MkTest&req=payload.sig&days=3650"
        );

        let url_minimal = build_start_url(
            "https://staging.tinycloud.link",
            "did:key:z6MkTest",
            "payload.sig",
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            url_minimal,
            "https://staging.tinycloud.link/start?node=did%3Akey%3Az6MkTest&req=payload.sig"
        );
    }

    #[::core::prelude::v1::test]
    fn deterministic_node_proof_and_compact_ucan_vectors() {
        let (kp, node_did) = seed_keypair(7);
        let vk = verifying_key_from_did_key(&node_did);
        let iat: u64 = 1_765_000_000;
        let jti = "AAAAAAAAAAAAAAAAAAAAAAAA";
        let nonce = "test-nonce-0001";
        let root_did = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111";
        let delegation_cid = "bagaaieratestdelegationcid0001";

        let start_proof = sign_node_proof_with(
            &kp,
            &node_did,
            START_REQUEST_TYPE,
            iat,
            START_REQUEST_LIFETIME_SECS,
            jti,
        )
        .unwrap();
        let nonce_proof = sign_node_proof_with(
            &kp,
            &node_did,
            NONCE_REQUEST_TYPE,
            iat,
            NONCE_REQUEST_LIFETIME_SECS,
            jti,
        )
        .unwrap();

        for (label, token, expected_typ, expected_lifetime) in [
            (
                "start-request",
                &start_proof,
                START_REQUEST_TYPE,
                START_REQUEST_LIFETIME_SECS,
            ),
            (
                "nonce-request",
                &nonce_proof,
                NONCE_REQUEST_TYPE,
                NONCE_REQUEST_LIFETIME_SECS,
            ),
        ] {
            let parts: Vec<&str> = token.split('.').collect();
            assert_eq!(parts.len(), 2, "{label} must have 2 segments");
            let payload_bytes = base64::decode_config(parts[0], base64::URL_SAFE_NO_PAD).unwrap();
            let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
            assert_eq!(payload["aud"], NODE_PROOF_AUDIENCE);
            assert_eq!(payload["iat"], iat);
            assert_eq!(payload["exp"], iat + expected_lifetime);
            assert_eq!(payload["iss"], node_did);
            assert_eq!(payload["jti"], jti);
            assert_eq!(payload["typ"], expected_typ);
            assert_eq!(payload_bytes, jcs::canonicalize(&payload));

            let sig_bytes = base64::decode_config(parts[1], base64::URL_SAFE_NO_PAD).unwrap();
            let sig = Signature::from_slice(&sig_bytes).unwrap();
            let signing_input = format!("{NODE_PROOF_DOMAIN}{}", parts[0]);
            vk.verify_strict(signing_input.as_bytes(), &sig)
                .expect("node-proof signature must verify");
        }

        let claim_body = br#"{"lanIps":["192.168.1.20"]}"#;
        let claim_ucan = sign_compact_ucan_at(
            &kp,
            &UcanInvocation {
                root_did,
                node_did: &node_did,
                delegation_cid,
                resource_path: "names/mynode",
                ability: "tinycloud.link/claim",
                method: "PUT",
                path: "/v1/names/mynode",
                body: claim_body,
                nonce,
            },
            iat,
        )
        .unwrap();

        let tunnel_ucan = sign_compact_ucan_at(
            &kp,
            &UcanInvocation {
                root_did,
                node_did: &node_did,
                delegation_cid,
                resource_path: "names/mynode",
                ability: "tinycloud.link/tunnel",
                method: "CONNECT",
                path: "/v1/tunnel/mynode",
                body: &[],
                nonce,
            },
            iat,
        )
        .unwrap();

        for (label, token, expected_method, expected_path, expected_ability, expected_sha) in [
            (
                "claim-ucan",
                &claim_ucan,
                "PUT",
                "/v1/names/mynode",
                "tinycloud.link/claim",
                hex::encode(Sha256::digest(claim_body)),
            ),
            (
                "tunnel-ucan",
                &tunnel_ucan,
                "CONNECT",
                "/v1/tunnel/mynode",
                "tinycloud.link/tunnel",
                EMPTY_BODY_SHA256.to_string(),
            ),
        ] {
            let parts: Vec<&str> = token.split('.').collect();
            assert_eq!(parts.len(), 3, "{label} must have 3 segments");

            let header_bytes = base64::decode_config(parts[0], base64::URL_SAFE_NO_PAD).unwrap();
            let header: Value = serde_json::from_slice(&header_bytes).unwrap();
            assert_eq!(header["alg"], "EdDSA");
            assert_eq!(header["typ"], "JWT");
            assert_eq!(header["ucv"], "0.10.0");
            assert_eq!(header["jwk"]["kty"], "OKP");
            assert_eq!(header["jwk"]["crv"], "Ed25519");
            assert_eq!(header["jwk"]["alg"], "EdDSA");
            assert_eq!(header_bytes, jcs::canonicalize(&header));

            let payload_bytes = base64::decode_config(parts[1], base64::URL_SAFE_NO_PAD).unwrap();
            let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
            assert_eq!(payload["aud"], INVOCATION_AUDIENCE);
            assert_eq!(payload["nbf"], iat);
            assert_eq!(payload["exp"], iat + INVOCATION_LIFETIME_SECS);
            assert_eq!(payload["nnc"], nonce);
            assert_eq!(payload["prf"][0], delegation_cid);
            assert_eq!(payload["fct"][0]["type"], INVOCATION_FACT_TYPE);
            assert_eq!(payload["fct"][0]["method"], expected_method);
            assert_eq!(payload["fct"][0]["path"], expected_path);
            assert_eq!(payload["fct"][0]["bodySha256"], expected_sha);
            let resource = format!("tinycloud:link:{root_did}/names/mynode");
            assert_eq!(
                payload["att"][&resource][expected_ability],
                serde_json::json!([{}])
            );
            assert_eq!(payload_bytes, jcs::canonicalize(&payload));

            let sig_bytes = base64::decode_config(parts[2], base64::URL_SAFE_NO_PAD).unwrap();
            let sig = Signature::from_slice(&sig_bytes).unwrap();
            let signing_input = format!("{}.{}", parts[0], parts[1]);
            vk.verify_strict(signing_input.as_bytes(), &sig)
                .expect("compact UCAN signature must verify against did:key");
        }

        assert_eq!(
            node_did,
            "did:key:z6MkvDqGT54cXesYGvABpF1UapVNwjCqRcafi4Px6Thv5T3Z"
        );
        assert_eq!(
            wire_sha256(&start_proof),
            "4e565c9274e9b281e5b70bc2cf1d032f4059fb12ea0caf7832f05e43233f24ff"
        );
        assert_eq!(
            wire_sha256(&nonce_proof),
            "798a94b4afec50a1e3b734be05e98e9b99ff3a3636cdc72b453c222f8a40d678"
        );
        assert_eq!(
            wire_sha256(&claim_ucan),
            "bbee8d6c80592728d28c8b4eacaae83eb4c079a180d7302517da25426bb41f58"
        );
        assert_eq!(
            wire_sha256(&tunnel_ucan),
            "94d89725b3f02eb7edd1de3809811d343e09d7c412034ac9930f4b822b606056"
        );

        println!("VECTOR_NODE_DID={node_did}");
        println!("VECTOR_START_PROOF={start_proof}");
        println!("VECTOR_NONCE_PROOF={nonce_proof}");
        println!("VECTOR_CLAIM_UCAN={claim_ucan}");
        println!("VECTOR_TUNNEL_UCAN={tunnel_ucan}");
    }

    #[::core::prelude::v1::test]
    fn fixed_seed_0x11_matches_ts_tinycloud_link_vectors() {
        // Cross-repo parity vector matching `tinycloud-link/src/auth-api.test.ts`
        // ("fixed-seed wire vectors match TinyCloud cross-repo contract").
        let (kp, node_did) = seed_keypair(0x11);
        assert_eq!(
            node_did,
            "did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S"
        );
        assert_eq!(node_code(&node_did), "4GQF-8z1x-B22S");

        let fixed_now_secs: u64 = 1_797_019_200;
        let root_did = "did:pkh:eip155:1:0x1563915e194D8CfBA1943570603F7606A3115508";

        let start_req = sign_node_proof_with(
            &kp,
            &node_did,
            START_REQUEST_TYPE,
            fixed_now_secs,
            START_REQUEST_LIFETIME_SECS,
            "fixedStartJti_0123456789",
        )
        .unwrap();
        assert_eq!(
            wire_sha256(&start_req),
            "c5fa19eaf2e4ecee120edf6b68794d23353b1e83a930610176a7b44d4d1fc8c2"
        );

        let nonce_req = sign_node_proof_with(
            &kp,
            &node_did,
            NONCE_REQUEST_TYPE,
            fixed_now_secs,
            NONCE_REQUEST_LIFETIME_SECS,
            "fixedNonceJti_0123456789",
        )
        .unwrap();
        assert_eq!(
            wire_sha256(&nonce_req),
            "22bd635534069192669d3b93a830f10233fa92c3439fb989cc552f0f865e5b5c"
        );

        let compact_ucan = sign_compact_ucan_at(
            &kp,
            &UcanInvocation {
                root_did,
                node_did: &node_did,
                delegation_cid: "bafkreifixedproofplaceholder",
                resource_path: "names/mynode",
                ability: "tinycloud.link/claim",
                method: "PUT",
                path: "/v1/names/mynode",
                body: &[],
                nonce: "fixed-nonce-0001",
            },
            fixed_now_secs,
        )
        .unwrap();
        assert_eq!(
            wire_sha256(&compact_ucan),
            "dc009f80630a71e34d615f0083a2e88e1045c23b74fe158137e411350e5581ba"
        );

        let vk = verifying_key_from_did_key(&node_did);
        for (label, proof, expected_typ, expected_jti, expected_lifetime) in [
            (
                "start-request",
                &start_req,
                START_REQUEST_TYPE,
                "fixedStartJti_0123456789",
                START_REQUEST_LIFETIME_SECS,
            ),
            (
                "nonce-request",
                &nonce_req,
                NONCE_REQUEST_TYPE,
                "fixedNonceJti_0123456789",
                NONCE_REQUEST_LIFETIME_SECS,
            ),
        ] {
            let parts: Vec<&str> = proof.split('.').collect();
            assert_eq!(parts.len(), 2, "{label} must have 2 segments");
            let payload_bytes = base64::decode_config(parts[0], base64::URL_SAFE_NO_PAD).unwrap();
            let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
            assert_eq!(
                payload,
                serde_json::json!({
                    "aud": NODE_PROOF_AUDIENCE,
                    "exp": fixed_now_secs + expected_lifetime,
                    "iat": fixed_now_secs,
                    "iss": node_did,
                    "jti": expected_jti,
                    "typ": expected_typ,
                })
            );
            assert_eq!(payload_bytes, jcs::canonicalize(&payload));
            let sig_bytes = base64::decode_config(parts[1], base64::URL_SAFE_NO_PAD).unwrap();
            let sig = Signature::from_slice(&sig_bytes).unwrap();
            let signing_input = format!("{NODE_PROOF_DOMAIN}{}", parts[0]);
            vk.verify_strict(signing_input.as_bytes(), &sig)
                .expect("node-proof signature must verify against did:key");
        }

        let parts: Vec<&str> = compact_ucan.split('.').collect();
        assert_eq!(parts.len(), 3, "compact UCAN must have 3 segments");
        let header_bytes = base64::decode_config(parts[0], base64::URL_SAFE_NO_PAD).unwrap();
        let header: Value = serde_json::from_slice(&header_bytes).unwrap();
        assert_eq!(
            header,
            serde_json::json!({
                "alg": "EdDSA",
                "jwk": {
                    "alg": "EdDSA",
                    "crv": "Ed25519",
                    "kty": "OKP",
                    "x": base64::encode_config(vk.to_bytes(), base64::URL_SAFE_NO_PAD),
                },
                "typ": "JWT",
                "ucv": "0.10.0",
            })
        );
        assert_eq!(header_bytes, jcs::canonicalize(&header));
        let payload_bytes = base64::decode_config(parts[1], base64::URL_SAFE_NO_PAD).unwrap();
        let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
        let key_fragment = node_did.strip_prefix("did:key:").unwrap();
        assert_eq!(
            payload,
            serde_json::json!({
                "att": {
                    format!("tinycloud:link:{root_did}/names/mynode"): {
                        "tinycloud.link/claim": [{}],
                    },
                },
                "aud": INVOCATION_AUDIENCE,
                "exp": fixed_now_secs + INVOCATION_LIFETIME_SECS,
                "fct": [{
                    "bodySha256": EMPTY_BODY_SHA256,
                    "method": "PUT",
                    "path": "/v1/names/mynode",
                    "type": INVOCATION_FACT_TYPE,
                }],
                "iss": format!("{node_did}#{key_fragment}"),
                "nbf": fixed_now_secs,
                "nnc": "fixed-nonce-0001",
                "prf": ["bafkreifixedproofplaceholder"],
            })
        );
        assert_eq!(payload_bytes, jcs::canonicalize(&payload));
        let sig_bytes = base64::decode_config(parts[2], base64::URL_SAFE_NO_PAD).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify_strict(signing_input.as_bytes(), &sig)
            .expect("compact UCAN signature must verify against did:key");

        let start_url = build_start_url(
            "https://api.tinycloud.link",
            &node_did,
            &start_req,
            Some("mynode"),
            Some(DEFAULT_DELEGATION_DAYS),
            false,
        )
        .unwrap();
        assert!(start_url.starts_with("https://tinycloud.link/start?node=did%3Akey%3Az6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S&req="));
        assert!(start_url.ends_with("&name=mynode&days=365"));
    }

    #[::core::prelude::v1::test]
    fn delegation_status_windows_and_usability_checks() {
        let now = OffsetDateTime::from_unix_timestamp(1_765_000_000).unwrap();
        assert_eq!(delegation_status_at(None, now), DelegationStatus::Missing);

        let make_auth = |days_offset: i64| LinkAuthState {
            version: 1,
            service_url: "https://api.tinycloud.link/".to_string(),
            delegation_cid: "cid-1".to_string(),
            root_did: "did:key:z6MkRoot".to_string(),
            node_did: "did:key:z6MkNode".to_string(),
            issued_at: "2025-12-01T00:00:00Z".to_string(),
            expires_at: (now + Duration::days(days_offset))
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
            tos_version: "1".to_string(),
        };

        let active = make_auth(30);
        assert_eq!(
            delegation_status_at(Some(&active), now),
            DelegationStatus::Active
        );
        assert!(is_auth_usable_at(
            &active,
            "https://api.tinycloud.link",
            "did:key:z6MkNode",
            now
        ));
        assert!(!is_auth_usable_at(
            &active,
            "https://staging.tinycloud.link",
            "did:key:z6MkNode",
            now
        ));

        let expiring_soon = make_auth(EXPIRING_SOON_WINDOW_DAYS);
        assert_eq!(
            delegation_status_at(Some(&expiring_soon), now),
            DelegationStatus::ExpiringSoon
        );
        assert!(is_auth_usable_at(
            &expiring_soon,
            "https://api.tinycloud.link",
            "did:key:z6MkNode",
            now
        ));

        let expired = make_auth(0);
        assert_eq!(
            delegation_status_at(Some(&expired), now),
            DelegationStatus::Expired
        );
        assert!(!is_auth_usable_at(
            &expired,
            "https://api.tinycloud.link",
            "did:key:z6MkNode",
            now
        ));
    }
}
