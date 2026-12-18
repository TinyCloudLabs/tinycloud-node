//! RFC 9901 Key Binding JWT (`kb+jwt`) and domain-separated Ed25519 re-bind proofs.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::key_id::{
    is_valid_witness_audience, is_witness_audience, validate_canonical_https_origin,
    EMAIL_HELD_PROFILE, EMAIL_KEY_HELD_PROFILE,
};

pub const KB_JWT_TYP: &str = "kb+jwt";
pub const KB_JWT_CLOCK_SKEW_SECS: i64 = 60;
pub const HELD_EMAIL_TTL_SECONDS: i64 = 365 * 86_400;
pub const REBIND_TIME_BUCKET_SECONDS: i64 = 3_600;
pub const REBIND_DAY_SECONDS: i64 = 86_400;
pub const REBIND_SOURCE_PROOF_TYPE: &str = "tinycloud.credentials/rebind-source-proof/v1";
pub const REBIND_TARGET_POP_TYPE: &str = "tinycloud.credentials/rebind-target-pop/v1";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RebindProofKind {
    #[default]
    #[serde(rename = "tinycloud.credentials/rebind-target-pop/v1")]
    TargetPop,
    #[serde(rename = "tinycloud.credentials/rebind-source-proof/v1")]
    SourceProof,
}

impl RebindProofKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetPop => REBIND_TARGET_POP_TYPE,
            Self::SourceProof => REBIND_SOURCE_PROOF_TYPE,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KbJwtError {
    #[error("witness_audience_forbidden: witness audiences are refused for kb+jwt signing")]
    WitnessAudienceRefused,
    #[error("witness audience is not a configured or built-in witness origin")]
    InvalidWitnessAudience,
    #[error("audience must not be empty or wildcard")]
    InvalidAudience,
    #[error("nonce must be non-empty and valid")]
    InvalidNonce,
    #[error("sd_hash must be a valid canonical unpadded base64url SHA-256 digest")]
    InvalidSdHash,
    #[error("sourceCredentialHash must be a canonical 43-character base64url SHA-256 digest")]
    InvalidSourceCredentialHash,
    #[error("invalid rebind TTL")]
    InvalidTtl,
    #[error("signer did:key does not match targetDid for target PoP")]
    SignerMismatch,
    #[error("kb+jwt iat is invalid or outside the allowed clock window")]
    InvalidIssuedAt,
    #[error("encoding failed")]
    EncodeFailed,
    #[error("verification failed")]
    VerifyFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwsHeader<'a> {
    alg: &'a str,
    typ: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KbJwtClaims {
    pub iat: i64,
    pub aud: String,
    pub nonce: String,
    pub sd_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RebindTimestampInput {
    pub source_iat: i64,
    pub source_exp: i64,
    pub original_verified_at: i64,
    pub issuer_not_before_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_retired_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RebindTimestamps {
    pub iat: i64,
    pub exp: i64,
}

/// Computes 1-hour bucketed `iat` and day-bucketed/clamped `exp` matching
/// `OpenCredentials#312` `rebind_timestamps`.
pub fn compute_rebind_timestamps(
    now_sec: i64,
    input: &RebindTimestampInput,
) -> Result<RebindTimestamps, KbJwtError> {
    let bucketed_iat = now_sec.div_euclid(REBIND_TIME_BUCKET_SECONDS) * REBIND_TIME_BUCKET_SECONDS;
    let issuer_not_before = input
        .issuer_not_before_ms
        .checked_add(999)
        .ok_or(KbJwtError::InvalidTtl)?
        .div_euclid(1_000);
    if issuer_not_before > now_sec || input.source_iat > now_sec || input.source_iat <= 0 {
        return Err(KbJwtError::InvalidTtl);
    }
    let iat = bucketed_iat.max(issuer_not_before).max(input.source_iat);
    let iat_ms = iat.checked_mul(1_000).ok_or(KbJwtError::InvalidTtl)?;
    if input
        .issuer_retired_at_ms
        .is_some_and(|retired| iat_ms >= retired)
    {
        return Err(KbJwtError::InvalidTtl);
    }
    if input.original_verified_at <= 0 || input.original_verified_at > iat {
        return Err(KbJwtError::InvalidTtl);
    }
    let cap = input
        .source_exp
        .min(
            iat.checked_add(HELD_EMAIL_TTL_SECONDS)
                .ok_or(KbJwtError::InvalidTtl)?,
        )
        .min(
            input
                .original_verified_at
                .checked_add(HELD_EMAIL_TTL_SECONDS)
                .ok_or(KbJwtError::InvalidTtl)?,
        );
    let day_floor = cap.div_euclid(REBIND_DAY_SECONDS) * REBIND_DAY_SECONDS;
    let exp = if day_floor > iat {
        day_floor
    } else {
        cap.div_euclid(REBIND_TIME_BUCKET_SECONDS) * REBIND_TIME_BUCKET_SECONDS
    };
    if exp <= iat || exp <= now_sec || exp > input.source_exp {
        return Err(KbJwtError::InvalidTtl);
    }
    Ok(RebindTimestamps { iat, exp })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRebindProofPayload {
    pub alg: String,
    pub proof_type: String,
    pub signature: String,
    pub signer_did: String,
    pub target_did: String,
}

/// Computes RFC 9901 `sd_hash` over `<Issuer-signed JWT>~<Disclosure 1>~...~`
/// (US-ASCII bytes) as base64url unpadded SHA-256.
pub fn compute_sd_hash(disclosure_prefix: &str) -> String {
    let digest = Sha256::digest(disclosure_prefix.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub fn validate_sha256_b64u(digest: &str) -> bool {
    if digest.len() != 43 {
        return false;
    }
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(digest.as_bytes()) else {
        return false;
    };
    bytes.len() == 32 && URL_SAFE_NO_PAD.encode(&bytes) == digest
}

pub fn validate_sd_hash(sd_hash: &str) -> Result<(), KbJwtError> {
    if !validate_sha256_b64u(sd_hash) {
        return Err(KbJwtError::InvalidSdHash);
    }
    Ok(())
}

pub fn validate_source_credential_hash(digest: &str) -> Result<(), KbJwtError> {
    if !validate_sha256_b64u(digest) {
        return Err(KbJwtError::InvalidSourceCredentialHash);
    }
    Ok(())
}

fn validate_nonempty_audience(aud: &str) -> Result<(), KbJwtError> {
    if aud.is_empty()
        || aud.len() > 512
        || aud.contains('*')
        || aud.chars().any(char::is_whitespace)
    {
        return Err(KbJwtError::InvalidAudience);
    }
    Ok(())
}

fn validate_nonce(nonce: &str) -> Result<(), KbJwtError> {
    if nonce.is_empty() || nonce.len() > 256 || nonce.chars().any(char::is_control) {
        return Err(KbJwtError::InvalidNonce);
    }
    Ok(())
}

pub fn validate_rebind_nonce(nonce: &str) -> Result<(), KbJwtError> {
    if nonce.len() < 22 || nonce.len() > 256 || !nonce.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(KbJwtError::InvalidNonce);
    }
    Ok(())
}

fn sign_compact_jws<P: Serialize>(
    signing_key: &SigningKey,
    typ: &str,
    payload: &P,
) -> Result<String, KbJwtError> {
    let header_json = serde_json::to_vec(&JwsHeader { alg: "EdDSA", typ })
        .map_err(|_| KbJwtError::EncodeFailed)?;
    let payload_json = serde_json::to_vec(payload).map_err(|_| KbJwtError::EncodeFailed)?;
    let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Signs an RFC 9901 `kb+jwt` after refusing any witness audience and checking `iat`.
pub fn sign_kb_jwt(
    signing_key: &SigningKey,
    audience: &str,
    nonce: &str,
    sd_hash: &str,
    iat: i64,
    witness_audiences: &[String],
) -> Result<String, KbJwtError> {
    validate_nonempty_audience(audience)?;
    if is_witness_audience(audience, witness_audiences) {
        return Err(KbJwtError::WitnessAudienceRefused);
    }
    validate_canonical_https_origin(audience).map_err(|_| KbJwtError::InvalidAudience)?;
    validate_nonce(nonce)?;
    validate_sd_hash(sd_hash)?;
    if iat <= 0 {
        return Err(KbJwtError::InvalidIssuedAt);
    }
    let claims = KbJwtClaims {
        iat,
        aud: audience.to_string(),
        nonce: nonce.to_string(),
        sd_hash: sd_hash.to_string(),
    };
    sign_compact_jws(signing_key, KB_JWT_TYP, &claims)
}

/// Constructs domain-separated JCS signing bytes (`domain || 0x00 || jcs(payload)`)
/// matching `OpenCredentials#312`.
pub fn rebind_domain_signing_bytes(
    domain: &str,
    payload: &serde_json::Value,
) -> Result<Vec<u8>, KbJwtError> {
    let canonical = serde_jcs::to_vec(payload).map_err(|_| KbJwtError::EncodeFailed)?;
    let mut out = Vec::with_capacity(domain.len() + 1 + canonical.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(0x00);
    out.extend_from_slice(&canonical);
    Ok(out)
}

/// Signs a domain-separated raw Ed25519 re-bind proof matching `OpenCredentials#312`.
#[allow(clippy::too_many_arguments)]
pub fn sign_rebind_proof(
    signing_key: &SigningKey,
    kind: RebindProofKind,
    signer_did_key: &str,
    target_did: &str,
    target_profile: &str,
    owner_root_did: &str,
    witness_audience: &str,
    nonce: &str,
    source_credential_hash: &str,
    configured_witnesses: &[String],
) -> Result<SignedRebindProofPayload, KbJwtError> {
    if !is_valid_witness_audience(witness_audience, configured_witnesses) {
        return Err(KbJwtError::InvalidWitnessAudience);
    }
    validate_rebind_nonce(nonce)?;
    validate_source_credential_hash(source_credential_hash)?;
    let payload = match kind {
        RebindProofKind::TargetPop => {
            if signer_did_key != target_did || target_profile != EMAIL_KEY_HELD_PROFILE {
                return Err(KbJwtError::SignerMismatch);
            }
            serde_json::json!({
                "type": REBIND_TARGET_POP_TYPE,
                "audience": witness_audience,
                "nonce": nonce,
                "sourceCredentialHash": source_credential_hash,
                "targetDid": target_did,
                "ownerRootDid": owner_root_did,
                "targetProfile": EMAIL_KEY_HELD_PROFILE,
            })
        }
        RebindProofKind::SourceProof => {
            if target_profile != EMAIL_HELD_PROFILE && target_profile != EMAIL_KEY_HELD_PROFILE {
                return Err(KbJwtError::EncodeFailed);
            }
            serde_json::json!({
                "type": REBIND_SOURCE_PROOF_TYPE,
                "audience": witness_audience,
                "nonce": nonce,
                "sourceCredentialHash": source_credential_hash,
                "sourceDid": signer_did_key,
                "targetDid": target_did,
                "ownerRootDid": owner_root_did,
                "sourceProfile": EMAIL_KEY_HELD_PROFILE,
                "targetProfile": target_profile,
            })
        }
    };
    let domain = kind.as_str();
    let signing_bytes = rebind_domain_signing_bytes(domain, &payload)?;
    let sig = signing_key.sign(&signing_bytes);
    Ok(SignedRebindProofPayload {
        alg: "EdDSA".to_string(),
        proof_type: domain.to_string(),
        signature: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        signer_did: signer_did_key.to_string(),
        target_did: target_did.to_string(),
    })
}

/// Verifies a domain-separated raw Ed25519 re-bind signature.
pub fn verify_rebind_signature(
    domain: &str,
    payload: &serde_json::Value,
    signature_b64u: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), KbJwtError> {
    if signature_b64u.contains('.') {
        return Err(KbJwtError::VerifyFailed);
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64u.as_bytes())
        .map_err(|_| KbJwtError::VerifyFailed)?;
    if URL_SAFE_NO_PAD.encode(&sig_bytes) != signature_b64u {
        return Err(KbJwtError::VerifyFailed);
    }
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| KbJwtError::VerifyFailed)?;
    let signature = Signature::from_bytes(&sig_arr);
    let signing_bytes = rebind_domain_signing_bytes(domain, payload)?;
    verifying_key
        .verify_strict(&signing_bytes, &signature)
        .map_err(|_| KbJwtError::VerifyFailed)
}

/// Verifies an EdDSA compact JWS header type and signature, returning decoded payload JSON.
pub fn verify_ed25519_jws(
    jws: &str,
    expected_typ: &str,
    verifying_key: &VerifyingKey,
) -> Result<serde_json::Value, KbJwtError> {
    let mut parts = jws.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(KbJwtError::VerifyFailed);
    };
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64.as_bytes())
        .map_err(|_| KbJwtError::VerifyFailed)?;
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|_| KbJwtError::VerifyFailed)?;
    if header.get("alg").and_then(serde_json::Value::as_str) != Some("EdDSA")
        || header.get("typ").and_then(serde_json::Value::as_str) != Some(expected_typ)
    {
        return Err(KbJwtError::VerifyFailed);
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| KbJwtError::VerifyFailed)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| KbJwtError::VerifyFailed)?;
    let signature = Signature::from_bytes(&sig_arr);
    let signing_input = format!("{header_b64}.{payload_b64}");
    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| KbJwtError::VerifyFailed)?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| KbJwtError::VerifyFailed)?;
    serde_json::from_slice(&payload_bytes).map_err(|_| KbJwtError::VerifyFailed)
}

/// Strictly verifies an RFC 9901 `kb+jwt` signature, 4-key payload, audience,
/// nonce, `sd_hash`, and `iat` clock/TTL bounds.
#[allow(clippy::too_many_arguments)]
pub fn verify_kb_jwt(
    verifying_key: &VerifyingKey,
    kb_jwt: &str,
    expected_aud: &str,
    expected_nonce: &str,
    expected_sd_hash: &str,
    now_secs: i64,
    max_ttl_secs: u64,
    witness_audiences: &[String],
) -> Result<KbJwtClaims, KbJwtError> {
    if max_ttl_secs == 0 {
        return Err(KbJwtError::InvalidTtl);
    }
    if is_witness_audience(expected_aud, witness_audiences) {
        return Err(KbJwtError::WitnessAudienceRefused);
    }
    validate_canonical_https_origin(expected_aud).map_err(|_| KbJwtError::InvalidAudience)?;
    validate_nonce(expected_nonce)?;
    validate_sd_hash(expected_sd_hash)?;

    let payload_val = verify_ed25519_jws(kb_jwt, KB_JWT_TYP, verifying_key)?;
    let claims: KbJwtClaims =
        serde_json::from_value(payload_val).map_err(|_| KbJwtError::VerifyFailed)?;
    if claims.aud != expected_aud {
        return Err(KbJwtError::InvalidAudience);
    }
    if claims.nonce != expected_nonce {
        return Err(KbJwtError::InvalidNonce);
    }
    if claims.sd_hash != expected_sd_hash {
        return Err(KbJwtError::InvalidSdHash);
    }
    let max_ttl_i64 = i64::try_from(max_ttl_secs).unwrap_or(i64::MAX);
    if claims.iat <= 0
        || claims.iat > now_secs.saturating_add(KB_JWT_CLOCK_SKEW_SECS)
        || now_secs.saturating_sub(claims.iat) > max_ttl_i64.saturating_add(KB_JWT_CLOCK_SKEW_SECS)
    {
        return Err(KbJwtError::InvalidIssuedAt);
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tinycloud_auth::share_email_evidence::ed25519_did_key_from_public_key;

    #[test]
    fn matches_opencredentials_312_rebind_target_pop_golden_vector() {
        let seed = [0x15u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pk_bytes = sk.verifying_key().to_bytes();
        let target_did = ed25519_did_key_from_public_key(&pk_bytes).unwrap();
        assert_eq!(
            target_did,
            "did:key:z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs"
        );

        let owner_root_did = "did:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
        let witness_audience = "https://witness.credentials.org";
        let nonce = "5b1f0c2d3e4a59687f8091a2b3c4d5e6f708192a3b4c5d6e";
        let source_hash = "teIIJmg3tFRgKToia_fJLzwqFSoci2nEan512DQuXBs";

        let signed = sign_rebind_proof(
            &sk,
            RebindProofKind::TargetPop,
            &target_did,
            &target_did,
            EMAIL_KEY_HELD_PROFILE,
            owner_root_did,
            witness_audience,
            nonce,
            source_hash,
            &[],
        )
        .unwrap();

        assert_eq!(signed.proof_type, REBIND_TARGET_POP_TYPE);
        assert_eq!(signed.alg, "EdDSA");
        assert!(!signed.signature.contains('.'));
        assert_eq!(
            signed.signature,
            "8cw7yZ2kYiwVTDFHWbhrct8g0MowuT-RUlgIlrbKSR7chf5J6kFcnkx4CEJzicnC8p5sjRrgfa3InE5lnoG5Cw"
        );
    }

    #[test]
    fn matches_source_proof_and_checks_kb_jwt_iat_and_rebind_timestamps() {
        let source_sk = SigningKey::from_bytes(&[0x15u8; 32]);
        let target_sk = SigningKey::from_bytes(&[0x26u8; 32]);
        let source_did =
            ed25519_did_key_from_public_key(&source_sk.verifying_key().to_bytes()).unwrap();
        let target_did =
            ed25519_did_key_from_public_key(&target_sk.verifying_key().to_bytes()).unwrap();
        let owner_root_did = "did:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
        let witness_audience = "https://witness.credentials.org";
        let nonce = "5b1f0c2d3e4a59687f8091a2b3c4d5e6f708192a3b4c5d6e";
        let source_hash = "teIIJmg3tFRgKToia_fJLzwqFSoci2nEan512DQuXBs";

        let signed = sign_rebind_proof(
            &source_sk,
            RebindProofKind::SourceProof,
            &source_did,
            &target_did,
            EMAIL_KEY_HELD_PROFILE,
            owner_root_did,
            witness_audience,
            nonce,
            source_hash,
            &[],
        )
        .unwrap();
        let payload = serde_json::json!({
            "type": REBIND_SOURCE_PROOF_TYPE,
            "audience": witness_audience,
            "nonce": nonce,
            "sourceCredentialHash": source_hash,
            "sourceDid": source_did,
            "targetDid": target_did,
            "ownerRootDid": owner_root_did,
            "sourceProfile": EMAIL_KEY_HELD_PROFILE,
            "targetProfile": EMAIL_KEY_HELD_PROFILE,
        });
        verify_rebind_signature(
            REBIND_SOURCE_PROOF_TYPE,
            &payload,
            &signed.signature,
            &source_sk.verifying_key(),
        )
        .unwrap();

        let sd_hash = compute_sd_hash("header.payload.sig~");
        let now = 1_765_000_000;
        let kb_jwt = sign_kb_jwt(
            &target_sk,
            "https://app.example",
            "nonce-123",
            &sd_hash,
            now,
            &[],
        )
        .unwrap();
        let claims = verify_kb_jwt(
            &target_sk.verifying_key(),
            &kb_jwt,
            "https://app.example",
            "nonce-123",
            &sd_hash,
            now + 30,
            60,
            &[],
        )
        .unwrap();
        assert_eq!(claims.iat, now);

        assert_eq!(
            verify_kb_jwt(
                &target_sk.verifying_key(),
                &kb_jwt,
                "https://app.example",
                "nonce-123",
                &sd_hash,
                now + 200,
                60,
                &[],
            ),
            Err(KbJwtError::InvalidIssuedAt)
        );
        assert_eq!(
            sign_kb_jwt(
                &target_sk,
                "https://witness.credentials.org",
                "nonce-123",
                &sd_hash,
                now,
                &[],
            ),
            Err(KbJwtError::WitnessAudienceRefused)
        );
        assert_eq!(
            sign_kb_jwt(
                &target_sk,
                "https://app.example",
                "nonce-123",
                &sd_hash,
                0,
                &[],
            ),
            Err(KbJwtError::InvalidIssuedAt)
        );

        let ts = compute_rebind_timestamps(
            1_765_001_234,
            &RebindTimestampInput {
                source_iat: 1_764_900_000,
                source_exp: 1_765_001_234 + 30 * 86_400,
                original_verified_at: 1_764_950_000,
                issuer_not_before_ms: 1_764_800_000_000,
                issuer_retired_at_ms: None,
            },
        )
        .unwrap();
        assert_eq!(ts.iat % REBIND_TIME_BUCKET_SECONDS, 0);
        assert_eq!(ts.exp % REBIND_DAY_SECONDS, 0);
    }
}
