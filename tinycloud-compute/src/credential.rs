//! Credential presentation key binding and selective disclosure verification.
//!
//! Apps receive only the fact you approve. Signing keys stay in your TinyCloud node.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAX_CREDENTIAL_TTL_SECS: u64 = 300;
pub const MAX_CREDENTIAL_INVOCATIONS: u64 = 10_000;
pub const HELD_EMAIL_TTL_SECONDS: i64 = 365 * 86_400;
pub const REBIND_TIME_BUCKET_SECONDS: i64 = 3_600;
pub const REBIND_DAY_SECONDS: i64 = 86_400;
const CLOCK_SKEW_SECS: i64 = 60;
const KB_JWT_TYP: &str = "kb+jwt";
const SD_JWT_VC_TYP: &str = "vc+sd-jwt";
const KEY_BINDING_SIGNING_DOMAIN: &str = "tinycloud.credentials/key-binding/v1";

const DEFAULT_WITNESS_AUDIENCES: &[&str] = &[
    "https://witness.credentials.org",
    "https://staging-witness.credentials.org",
    "https://dev-witness.credentials.org",
    "https://issuer.credentials.org",
    "https://credentials.org",
];
const URN_WITNESS_PREFIX: &str = "urn:tinycloud:witness:";

/// What the runtime asks a credential binding to check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HolderBindingRequest {
    /// The DID that signed the invocation.
    pub invoker_did: String,
    /// The space the binding belongs to.
    pub space: String,
    /// The binding being invoked.
    pub binding_id: String,
    /// The presented credential request payload, as received.
    pub presentation: Vec<u8>,
}

/// A presentation accepted for this call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HolderBinding {
    /// The canonical approved claims the function may read.
    pub claims_json: Vec<u8>,
    /// Compact RFC 9901 `<issuer-jwt>~<approved-disclosures>~<kb-jwt>` presentation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presentation_jwt: Option<String>,
    /// Holder `did:key` that bound the presentation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_did: Option<String>,
}

/// Why a presentation or policy was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialBindingError {
    #[error("this node has no credential binding configured")]
    NotConfigured,
    #[error("presentation refused: {0}")]
    Refused(String),
}

/// Ties a presented credential to the invoking key.
pub trait CredentialBinding: Send + Sync {
    /// Whether this node can serve bindings that read a presentation.
    /// Binding admission refuses such bindings when this is `false`.
    fn is_configured(&self) -> bool;

    /// Checks `request` and returns the claims the function may read.
    fn holder_binding(
        &self,
        request: &HolderBindingRequest,
    ) -> Result<HolderBinding, CredentialBindingError>;
}

/// The default: no credential binding, every request refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCredentialBinding;

impl CredentialBinding for NoCredentialBinding {
    fn is_configured(&self) -> bool {
        false
    }

    fn holder_binding(
        &self,
        _request: &HolderBindingRequest,
    ) -> Result<HolderBinding, CredentialBindingError> {
        Err(CredentialBindingError::NotConfigured)
    }
}

fn normalize_host(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    let decoded = percent_decode_strict(raw)?;
    if decoded.is_empty()
        || decoded
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || decoded.contains(['/', '\\', '?', '#', '@'])
    {
        return None;
    }
    let trimmed = decoded.to_ascii_lowercase();
    let stripped = trimmed.trim_end_matches('.');
    if stripped.is_empty() {
        return None;
    }
    Some(stripped.to_string())
}

fn parse_host_and_port(
    host_port: &str,
    default_port: Option<u16>,
) -> Option<(String, Option<u16>)> {
    if host_port.is_empty() {
        return None;
    }
    let decoded = percent_decode_strict(host_port)?;
    if let Some(after_open) = decoded.strip_prefix('[') {
        let (inner, rest) = after_open.split_once(']')?;
        let norm = normalize_host(inner)?;
        if norm.is_empty() {
            return None;
        }
        let port = if rest.is_empty() {
            None
        } else {
            let p_str = rest.strip_prefix(':')?;
            let p: u16 = p_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            if Some(p) == default_port {
                None
            } else {
                Some(p)
            }
        };
        return Some((format!("[{norm}]"), port));
    }
    if let Some((h, p_str)) = decoded.rsplit_once(':') {
        if h.contains(':') || p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let p: u16 = p_str.parse().ok()?;
        if p == 0 {
            return None;
        }
        let norm = normalize_host(h)?;
        let port = if Some(p) == default_port {
            None
        } else {
            Some(p)
        };
        return Some((norm, port));
    }
    Some((normalize_host(&decoded)?, None))
}

fn extract_url_parts(raw: &str) -> Option<(String, String, Option<u16>, &str)> {
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let lower_scheme = scheme.to_ascii_lowercase();
    let default_port = match lower_scheme.as_str() {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    let auth_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    if authority.is_empty() {
        return None;
    }
    let decoded_authority = percent_decode_strict(authority)?;
    let host_port = decoded_authority
        .rsplit_once('@')
        .map_or(decoded_authority.as_str(), |(_, hp)| hp);
    let (host, port) = parse_host_and_port(host_port, default_port)?;
    Some((lower_scheme, host, port, tail))
}

fn extract_did_web_host(raw: &str) -> Option<String> {
    if !raw
        .get(..8)
        .is_some_and(|head| head.eq_ignore_ascii_case("did:web:"))
    {
        return None;
    }
    let rest = &raw[8..];
    let before_fq = rest.split(['?', '#', '/', '\\']).next().unwrap_or(rest);
    let first_seg = before_fq.split(':').next().unwrap_or(before_fq);
    let decoded_seg = percent_decode_strict(first_seg)?;
    let host_only = match decoded_seg.rsplit_once(':') {
        Some((h, port_part))
            if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => decoded_seg.as_str(),
    };
    normalize_host(host_only)
}

fn is_builtin_witness_host(host: &str) -> bool {
    host == "credentials.org" || host.ends_with(".credentials.org")
}

fn extract_normalized_host(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((_, host, _, _)) = extract_url_parts(trimmed) {
        return Some(host);
    }
    if let Some(host) = extract_did_web_host(trimmed) {
        return Some(host);
    }
    if !trimmed.contains(['/', '\\', '?', '#', ':', '@']) {
        return normalize_host(trimmed);
    }
    None
}

/// Audience normalization and built-in witness exclusion for `kb+jwt` signing.
#[derive(Debug, Clone, Default)]
pub struct WitnessAudiencePolicy;

impl WitnessAudiencePolicy {
    pub fn normalize(aud: &str) -> String {
        let trimmed = aud.trim();
        if let Some((scheme, host, port, tail)) = extract_url_parts(trimmed) {
            let port_suffix = port.map(|p| format!(":{p}")).unwrap_or_default();
            let clean_tail = tail.trim_end_matches('/');
            if clean_tail.is_empty() {
                format!("{scheme}://{host}{port_suffix}")
            } else {
                format!("{scheme}://{host}{port_suffix}{clean_tail}")
            }
        } else if let Some(host) = extract_did_web_host(trimmed) {
            format!("did:web:{host}")
        } else {
            trimmed.trim_end_matches('/').to_string()
        }
    }

    pub fn is_witness(aud: &str, configured_witnesses: &[String]) -> bool {
        let trimmed = aud.trim();
        if trimmed.is_empty() {
            return true;
        }
        if trimmed
            .get(..URN_WITNESS_PREFIX.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(URN_WITNESS_PREFIX))
        {
            return true;
        }
        let normalized = Self::normalize(trimmed);
        let candidate_host = extract_normalized_host(trimmed);
        if candidate_host
            .as_deref()
            .is_some_and(is_builtin_witness_host)
        {
            return true;
        }
        for witness in DEFAULT_WITNESS_AUDIENCES
            .iter()
            .copied()
            .chain(configured_witnesses.iter().map(String::as_str))
        {
            let witness_trimmed = witness.trim();
            if witness_trimmed.is_empty() {
                continue;
            }
            if let (Some(cand_h), Some(wit_h)) =
                (&candidate_host, extract_normalized_host(witness_trimmed))
            {
                if cand_h == &wit_h {
                    return true;
                }
            }
            let witness_norm = Self::normalize(witness_trimmed);
            if !witness_norm.is_empty()
                && (normalized.eq_ignore_ascii_case(&witness_norm)
                    || normalized
                        .get(..witness_norm.len())
                        .is_some_and(|p| p.eq_ignore_ascii_case(&witness_norm))
                        && normalized[witness_norm.len()..].starts_with(['/', '\\', '?', '#']))
            {
                return true;
            }
        }
        false
    }
}

pub fn validate_canonical_https_origin(raw: &str) -> Result<String, CredentialBindingError> {
    if !raw.starts_with("https://")
        || raw.len() > 512
        || raw.contains('*')
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(CredentialBindingError::Refused(
            "audience must be a canonical https:// origin".into(),
        ));
    }
    let rest = &raw["https://".len()..];
    if rest.contains(['/', '\\', '?', '#', '@', '%']) {
        return Err(CredentialBindingError::Refused(
            "audience must be a canonical https:// origin without path, userinfo, or encoding"
                .into(),
        ));
    }
    let (_, host, port, tail) = extract_url_parts(raw).ok_or_else(|| {
        CredentialBindingError::Refused("audience must be a canonical https:// origin".into())
    })?;
    if !tail.is_empty() || host.is_empty() || port == Some(443) {
        return Err(CredentialBindingError::Refused(
            "audience must be a canonical https:// origin".into(),
        ));
    }
    let host_bytes = host.as_bytes();
    let valid_host = (host_bytes.len() == 1 && host_bytes[0].is_ascii_alphanumeric())
        || (host_bytes.len() >= 2
            && host_bytes
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && host_bytes
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && host_bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')));
    if !valid_host {
        return Err(CredentialBindingError::Refused(
            "audience authority must use lowercase host characters".into(),
        ));
    }
    let rebuilt = match port {
        Some(p) => format!("https://{host}:{p}"),
        None => format!("https://{host}"),
    };
    if rebuilt != raw {
        return Err(CredentialBindingError::Refused(
            "audience must be a canonical https:// origin".into(),
        ));
    }
    Ok(rebuilt)
}

pub fn validate_disclosure_pointer(pointer: &str) -> bool {
    let Some(name) = pointer.strip_prefix('/') else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn validate_profile_or_vct_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'/' | b'-'))
}

/// Narrow, mandatory policy for presentation-reading compute bindings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialBindingPolicy {
    pub allowed_disclosures: BTreeSet<String>,
    pub allowed_audiences: BTreeSet<String>,
    pub credential_profile: String,
    pub credential_type: String,
    pub max_ttl_seconds: u64,
    pub max_invocations: u64,
}

impl CredentialBindingPolicy {
    pub fn validate(&self, witness_audiences: &[String]) -> Result<(), CredentialBindingError> {
        if self.allowed_disclosures.is_empty() {
            return Err(CredentialBindingError::Refused(
                "allowedDisclosures must be non-empty".into(),
            ));
        }
        if !self
            .allowed_disclosures
            .iter()
            .all(|pointer| validate_disclosure_pointer(pointer))
        {
            return Err(CredentialBindingError::Refused(
                "allowedDisclosures entries must be JSON pointers like /emailDomain".into(),
            ));
        }
        if self.allowed_audiences.is_empty() {
            return Err(CredentialBindingError::Refused(
                "allowedAudiences must be non-empty".into(),
            ));
        }
        for aud in &self.allowed_audiences {
            validate_canonical_https_origin(aud)?;
            if WitnessAudiencePolicy::is_witness(aud, witness_audiences) {
                return Err(CredentialBindingError::Refused(
                    "allowedAudiences contains an excluded witness origin".into(),
                ));
            }
        }
        if !validate_profile_or_vct_id(&self.credential_profile) {
            return Err(CredentialBindingError::Refused(
                "credentialProfile must be a valid credential profile identifier".into(),
            ));
        }
        if !validate_profile_or_vct_id(&self.credential_type) {
            return Err(CredentialBindingError::Refused(
                "credentialType must be a valid credential vct identifier".into(),
            ));
        }
        if self.max_ttl_seconds == 0 || self.max_ttl_seconds > MAX_CREDENTIAL_TTL_SECS {
            return Err(CredentialBindingError::Refused(
                "maxTtlSeconds must be between 1 and 300".into(),
            ));
        }
        if self.max_invocations == 0 || self.max_invocations > MAX_CREDENTIAL_INVOCATIONS {
            return Err(CredentialBindingError::Refused(
                "maxInvocations must be between 1 and 10000".into(),
            ));
        }
        Ok(())
    }
}

fn normalize_ability_for_isolation(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let expanded = if let Some(rest) = trimmed.strip_prefix("kv/") {
        format!("tinycloud.kv/{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("vfs/") {
        format!("tinycloud.vfs/{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("encryption/") {
        format!("tinycloud.encryption/{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("signing/") {
        format!("tinycloud.signing/{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("space/") {
        format!("tinycloud.space/{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("sql/") {
        format!("tinycloud.sql/{rest}")
    } else {
        trimmed
    };
    match expanded.as_str() {
        "tinycloud.kv/delete" => "tinycloud.kv/del".to_string(),
        "tinycloud.sql/select" => "tinycloud.sql/read".to_string(),
        "tinycloud.duckdb/select" => "tinycloud.duckdb/read".to_string(),
        _ => expanded,
    }
}

fn is_sensitive_credential_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".json")
        .or_else(|| lower.strip_suffix(".jwt"))
        .or_else(|| lower.strip_suffix(".sdjwt"))
        .or_else(|| lower.strip_suffix(".txt"))
        .unwrap_or(&lower);
    if matches!(
        stem,
        "credentials"
            | "credential"
            | "vc"
            | "vcs"
            | "sd-jwt"
            | "sdjwt"
            | "held-credential"
            | "held-credentials"
            | "email-held"
            | "email-key-held"
            | "verifiable-credential"
            | "verifiable-credentials"
            | "secrets"
            | "secret"
    ) {
        return true;
    }
    stem.contains("email-held")
        || stem.contains("email-key-held")
        || stem.contains("held-credential")
        || stem.contains("verifiable-credential")
        || stem.contains("sd-jwt")
        || stem.split(['-', '_', '.']).any(|part| {
            matches!(
                part,
                "credentials" | "credential" | "vc" | "vcs" | "secrets"
            )
        })
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[idx + 1])?;
            let lo = hex_nibble(bytes[idx + 2])?;
            let ch = (hi << 4) | lo;
            if ch == 0 {
                return None;
            }
            out.push(ch);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn lexically_normalize_segments(raw_path: &str) -> Option<Vec<String>> {
    let decoded = percent_decode_strict(raw_path)?;
    if decoded.contains('*') || decoded.contains('\\') {
        return None;
    }
    let mut segments: Vec<String> = Vec::new();
    for part in decoded.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            segments.pop()?;
            continue;
        }
        segments.push(part.to_string());
    }
    Some(segments)
}

/// Ensures app signing sessions never combine `sign.kb-jwt` with key-management,
/// decryption, wildcards, or raw-credential KV/VFS read capabilities.
pub fn enforce_app_session_isolation(
    capabilities: &[(String, String)],
) -> Result<(), CredentialBindingError> {
    let normalized: Vec<(String, &str)> = capabilities
        .iter()
        .map(|(ab, res)| (normalize_ability_for_isolation(ab), res.as_str()))
        .collect();

    let has_sign_kb_jwt = normalized.iter().any(|(ab, _)| {
        matches!(
            ab.as_str(),
            "tinycloud.signing/sign.kb-jwt" | "tinycloud.signing/*" | "*/*" | "*"
        )
    });
    if !has_sign_kb_jwt {
        return Ok(());
    }
    for (ability, resource) in normalized {
        if ability == "*" || ability == "*/*" || ability.contains('*') {
            return Err(CredentialBindingError::Refused(
                "app sessions holding sign.kb-jwt cannot combine wildcard abilities".into(),
            ));
        }
        if ability.starts_with("tinycloud.signing/") && ability != "tinycloud.signing/sign.kb-jwt" {
            return Err(CredentialBindingError::Refused(
                "app sessions holding sign.kb-jwt cannot combine signing key management abilities"
                    .into(),
            ));
        }
        if ability.starts_with("tinycloud.encryption/") {
            return Err(CredentialBindingError::Refused(
                "app sessions holding sign.kb-jwt cannot combine encryption abilities".into(),
            ));
        }
        if is_raw_credential_kv_grant(&ability, resource) {
            return Err(CredentialBindingError::Refused(
                "app sessions holding sign.kb-jwt cannot combine raw credential KV read abilities"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn is_raw_credential_kv_grant(ability: &str, resource: &str) -> bool {
    if !matches!(
        ability,
        "tinycloud.kv/get"
            | "tinycloud.kv/list"
            | "tinycloud.kv/sync"
            | "tinycloud.kv/metadata"
            | "tinycloud.kv/head"
            | "tinycloud.kv/read"
            | "tinycloud.kv/*"
            | "tinycloud.vfs/get"
            | "tinycloud.vfs/list"
            | "tinycloud.vfs/read"
            | "tinycloud.vfs/metadata"
            | "tinycloud.vfs/*"
    ) {
        return false;
    }
    let Some((_, after_scheme)) = resource.split_once("tinycloud:") else {
        return true;
    };
    let Some((_, path_part)) = after_scheme.rsplit_once(':') else {
        return true;
    };
    let without_query = path_part.split(['?', '#']).next().unwrap_or("");
    let Some(segments) = lexically_normalize_segments(without_query) else {
        return true;
    };
    let Some(kv_idx) = segments
        .iter()
        .position(|seg| seg.eq_ignore_ascii_case("kv") || seg.eq_ignore_ascii_case("vfs"))
    else {
        return true;
    };
    if kv_idx > 1 {
        return true;
    }
    let sub = &segments[kv_idx + 1..];
    if sub.is_empty() {
        return true;
    }
    sub.iter().any(|seg| is_sensitive_credential_segment(seg))
}

/// Pinned issuer verifier abstraction checking issuer identity, validity window,
/// credential type, and profile.
pub trait PinnedIssuerVerifier: Send + Sync {
    fn verify_issuer_key(
        &self,
        issuer_did: &str,
        kid: &str,
        vct: &str,
        profile: &str,
        now_secs: i64,
        iat_secs: i64,
    ) -> Result<[u8; 32], CredentialBindingError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticPinnedIssuer {
    pub public_key: [u8; 32],
    pub vcts: BTreeSet<String>,
    pub profiles: BTreeSet<String>,
    pub not_before: i64,
    pub retired_at: Option<i64>,
    pub not_after: Option<i64>,
}

/// Deterministic in-memory pinned issuer registry.
#[derive(Clone, Debug, Default)]
pub struct StaticIssuerVerifier {
    entries: BTreeMap<(String, String), StaticPinnedIssuer>,
}

impl StaticIssuerVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, issuer_did: String, kid: String, entry: StaticPinnedIssuer) {
        self.entries.insert((issuer_did, kid), entry);
    }
}

impl PinnedIssuerVerifier for StaticIssuerVerifier {
    fn verify_issuer_key(
        &self,
        issuer_did: &str,
        kid: &str,
        vct: &str,
        profile: &str,
        now_secs: i64,
        iat_secs: i64,
    ) -> Result<[u8; 32], CredentialBindingError> {
        let entry = self
            .entries
            .get(&(issuer_did.to_string(), kid.to_string()))
            .ok_or_else(|| {
                CredentialBindingError::Refused("unknown pinned issuer or kid".into())
            })?;
        if !entry.vcts.contains(vct) || !entry.profiles.contains(profile) {
            return Err(CredentialBindingError::Refused(
                "issuer key does not authorize this credential type and profile".into(),
            ));
        }
        if now_secs < entry.not_before || iat_secs < entry.not_before {
            return Err(CredentialBindingError::Refused(
                "issuer key is not yet valid".into(),
            ));
        }
        if entry.not_after.is_some_and(|stop| now_secs >= stop) {
            return Err(CredentialBindingError::Refused(
                "issuer key validity window has ended".into(),
            ));
        }
        if entry.retired_at.is_some_and(|retired| iat_secs >= retired) {
            return Err(CredentialBindingError::Refused(
                "issuer key retired before credential issuance".into(),
            ));
        }
        Ok(entry.public_key)
    }
}

/// Host signing seam that derives/checks key identity and signs RFC 9901 `kb+jwt`.
pub trait HostKbJwtSigner: Send + Sync {
    fn holder_did_key(
        &self,
        space: &str,
        invoker_did: &str,
    ) -> Result<String, CredentialBindingError>;

    #[allow(clippy::too_many_arguments)]
    fn sign_kb_jwt(
        &self,
        space: &str,
        invoker_did: &str,
        expected_did_key: &str,
        audience: &str,
        nonce: &str,
        sd_hash: &str,
        iat_secs: i64,
    ) -> Result<String, CredentialBindingError>;
}

/// In-memory host signer backed by a zeroized Ed25519 seed, verifying derived
/// public key consistency before every signature.
pub struct InMemorySealedSigner {
    seed: Zeroizing<[u8; 32]>,
    expected_did_key: String,
    witness_audiences: Vec<String>,
}

impl InMemorySealedSigner {
    pub fn new(
        seed: [u8; 32],
        witness_audiences: Vec<String>,
    ) -> Result<Self, CredentialBindingError> {
        let seed = Zeroizing::new(seed);
        let key = SigningKey::from_bytes(&seed);
        let pk = key.verifying_key().to_bytes();
        let expected_did_key = ed25519_did_key_from_bytes(&pk)?;
        Ok(Self {
            seed,
            expected_did_key,
            witness_audiences,
        })
    }

    pub fn with_expected_did_key(
        seed: [u8; 32],
        expected_did_key: String,
        witness_audiences: Vec<String>,
    ) -> Self {
        Self {
            seed: Zeroizing::new(seed),
            expected_did_key,
            witness_audiences,
        }
    }
}

impl HostKbJwtSigner for InMemorySealedSigner {
    fn holder_did_key(
        &self,
        _space: &str,
        _invoker_did: &str,
    ) -> Result<String, CredentialBindingError> {
        Ok(self.expected_did_key.clone())
    }

    fn sign_kb_jwt(
        &self,
        _space: &str,
        _invoker_did: &str,
        expected_did_key: &str,
        audience: &str,
        nonce: &str,
        sd_hash: &str,
        iat_secs: i64,
    ) -> Result<String, CredentialBindingError> {
        if WitnessAudiencePolicy::is_witness(audience, &self.witness_audiences) {
            return Err(CredentialBindingError::Refused(
                "witness audience is not allowed for kb+jwt signing".into(),
            ));
        }
        let signing_key = SigningKey::from_bytes(&self.seed);
        let pk = signing_key.verifying_key().to_bytes();
        let derived_did = ed25519_did_key_from_bytes(&pk)?;
        if derived_did != self.expected_did_key || derived_did != expected_did_key {
            return Err(CredentialBindingError::Refused(
                "derived signing key does not match holder did:key".into(),
            ));
        }
        sign_compact_kb_jwt(&signing_key, audience, nonce, sd_hash, iat_secs)
    }
}

pub fn ed25519_did_key_from_bytes(pk: &[u8; 32]) -> Result<String, CredentialBindingError> {
    let vk = VerifyingKey::from_bytes(pk)
        .map_err(|_| CredentialBindingError::Refused("invalid Ed25519 public key".into()))?;
    if vk.to_bytes() != *pk || vk.is_weak() {
        return Err(CredentialBindingError::Refused(
            "non-canonical or weak Ed25519 public key".into(),
        ));
    }
    let mut prefixed = [0u8; 34];
    prefixed[0] = 0xed;
    prefixed[1] = 0x01;
    prefixed[2..].copy_from_slice(pk);
    Ok(format!("did:key:z{}", bs58::encode(prefixed).into_string()))
}

pub fn parse_ed25519_did_key(did: &str) -> Result<[u8; 32], CredentialBindingError> {
    let encoded = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| CredentialBindingError::Refused("invalid did:key prefix".into()))?;
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| CredentialBindingError::Refused("invalid base58btc in did:key".into()))?;
    if bytes.len() != 34 || bytes[0] != 0xed || bytes[1] != 0x01 {
        return Err(CredentialBindingError::Refused(
            "did:key must be an Ed25519 multicodec key".into(),
        ));
    }
    let pk: [u8; 32] = bytes[2..]
        .try_into()
        .map_err(|_| CredentialBindingError::Refused("invalid Ed25519 public key length".into()))?;
    if ed25519_did_key_from_bytes(&pk)? != did {
        return Err(CredentialBindingError::Refused(
            "non-canonical Ed25519 did:key".into(),
        ));
    }
    Ok(pk)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RebindTimestampInput {
    pub source_iat: i64,
    pub source_exp: i64,
    pub original_verified_at: i64,
    pub issuer_not_before_ms: i64,
    #[serde(default)]
    pub issuer_retired_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RebindTimestamps {
    pub iat: i64,
    pub exp: i64,
}

/// Computes bucketed `iat` and clamped `exp` for a re-bound credential matching
/// `OpenCredentials#312` `rebind_timestamps`.
pub fn compute_rebind_timestamps(
    now_sec: i64,
    input: &RebindTimestampInput,
) -> Result<RebindTimestamps, CredentialBindingError> {
    let bucketed_iat = now_sec.div_euclid(REBIND_TIME_BUCKET_SECONDS) * REBIND_TIME_BUCKET_SECONDS;
    let issuer_not_before = input
        .issuer_not_before_ms
        .checked_add(999)
        .ok_or_else(|| CredentialBindingError::Refused("issuer notBefore overflow".into()))?
        .div_euclid(1_000);
    if issuer_not_before > now_sec {
        return Err(CredentialBindingError::Refused(
            "issuer key is not yet valid".into(),
        ));
    }
    if input.source_iat > now_sec {
        return Err(CredentialBindingError::Refused(
            "source credential iat is in the future".into(),
        ));
    }
    let iat = bucketed_iat.max(issuer_not_before).max(input.source_iat);
    let iat_ms = iat
        .checked_mul(1_000)
        .ok_or_else(|| CredentialBindingError::Refused("rebind iat overflow".into()))?;
    if input
        .issuer_retired_at_ms
        .is_some_and(|retired| iat_ms >= retired)
    {
        return Err(CredentialBindingError::Refused(
            "issuer key is retired at bucketed iat".into(),
        ));
    }
    if input.original_verified_at <= 0 || input.original_verified_at > iat {
        return Err(CredentialBindingError::Refused(
            "original_verified_at must precede bucketed iat".into(),
        ));
    }
    let cap = input
        .source_exp
        .min(
            iat.checked_add(HELD_EMAIL_TTL_SECONDS)
                .ok_or_else(|| CredentialBindingError::Refused("rebind exp overflow".into()))?,
        )
        .min(
            input
                .original_verified_at
                .checked_add(HELD_EMAIL_TTL_SECONDS)
                .ok_or_else(|| CredentialBindingError::Refused("rebind exp overflow".into()))?,
        );
    let day_floor = cap.div_euclid(REBIND_DAY_SECONDS) * REBIND_DAY_SECONDS;
    let exp = if day_floor > iat {
        day_floor
    } else {
        cap.div_euclid(REBIND_TIME_BUCKET_SECONDS) * REBIND_TIME_BUCKET_SECONDS
    };
    if exp <= iat || exp <= now_sec || exp > input.source_exp {
        return Err(CredentialBindingError::Refused(
            "source credential expires too soon to rebind".into(),
        ));
    }
    Ok(RebindTimestamps { iat, exp })
}

pub fn compute_sd_hash(sd_jwt_without_kb: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(sd_jwt_without_kb.as_bytes()))
}

pub fn sign_compact_kb_jwt(
    signing_key: &SigningKey,
    audience: &str,
    nonce: &str,
    sd_hash: &str,
    iat_secs: i64,
) -> Result<String, CredentialBindingError> {
    let header_bytes = serde_json::to_vec(&serde_json::json!({
        "alg": "EdDSA",
        "typ": KB_JWT_TYP,
    }))
    .map_err(|e| CredentialBindingError::Refused(format!("kb+jwt header encode: {e}")))?;
    let payload_bytes = serde_json::to_vec(&serde_json::json!({
        "iat": iat_secs,
        "aud": audience,
        "nonce": nonce,
        "sd_hash": sd_hash,
    }))
    .map_err(|e| CredentialBindingError::Refused(format!("kb+jwt payload encode: {e}")))?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_bytes),
        URL_SAFE_NO_PAD.encode(payload_bytes),
    );
    let sig = signing_key.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    ))
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedSdJwtWithoutKb {
    pub issuer_jwt: String,
    pub vct: String,
    pub profile: String,
    pub holder_did: String,
    pub iat: i64,
    pub exp: i64,
    pub effective_expires_at: i64,
    pub approved_raw_disclosures: Vec<String>,
    pub approved_claims: BTreeMap<String, serde_json::Value>,
    pub sd_hash: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DisclosureSelectionMode {
    /// Filter out disclosures outside `target_disclosures` and require every
    /// pointer in `target_disclosures` to be present.
    FilterToRequiredPointers,
    /// Require every disclosure carried in `sd_jwt_without_kb` to match an
    /// allowed pointer in `policy.allowed_disclosures` so `sdHash` is unchanged.
    RequireAllDisclosedAllowed,
}

/// Verifies an SD-JWT (`<issuer-jwt>~[disclosures...]~`) against `policy`,
/// pinned issuer signatures, `holderBinding`, `cnf.jwk`, and `expected_holder_did`.
#[allow(clippy::too_many_arguments)]
pub fn verify_sd_jwt_without_kb<V: PinnedIssuerVerifier + ?Sized>(
    sd_jwt: &str,
    policy: &CredentialBindingPolicy,
    verifier: &V,
    expected_holder_did: &str,
    target_disclosures: &BTreeSet<String>,
    selection_mode: DisclosureSelectionMode,
    now_secs: i64,
    ttl_secs: Option<u64>,
) -> Result<VerifiedSdJwtWithoutKb, CredentialBindingError> {
    if !sd_jwt.is_ascii() {
        return Err(CredentialBindingError::Refused(
            "SD-JWT must be ASCII".into(),
        ));
    }
    let parts: Vec<&str> = sd_jwt.split('~').collect();
    if parts.len() < 2 {
        return Err(CredentialBindingError::Refused(
            "SD-JWT must contain issuer JWT and trailing separator".into(),
        ));
    }
    let trailing = parts
        .last()
        .ok_or_else(|| CredentialBindingError::Refused("malformed SD-JWT".into()))?;
    if !trailing.is_empty() {
        return Err(CredentialBindingError::Refused(
            "incoming SD-JWT must not carry a kb+jwt suffix".into(),
        ));
    }
    let issuer_jwt = parts[0];
    let disclosures_raw = &parts[1..parts.len() - 1];

    let mut jwt_parts = issuer_jwt.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) = (
        jwt_parts.next(),
        jwt_parts.next(),
        jwt_parts.next(),
        jwt_parts.next(),
    ) else {
        return Err(CredentialBindingError::Refused(
            "issuer JWT is not a 3-part compact JWS".into(),
        ));
    };

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64.as_bytes())
        .map_err(|_| CredentialBindingError::Refused("invalid issuer JWT header".into()))?;
    let hdr_json: serde_json::Value = serde_json::from_slice(&hdr_bytes)
        .map_err(|_| CredentialBindingError::Refused("invalid issuer JWT header JSON".into()))?;
    if hdr_json.get("alg").and_then(serde_json::Value::as_str) != Some("EdDSA") {
        return Err(CredentialBindingError::Refused(
            "issuer JWT alg must be EdDSA".into(),
        ));
    }
    if hdr_json.get("typ").and_then(serde_json::Value::as_str) != Some(SD_JWT_VC_TYP) {
        return Err(CredentialBindingError::Refused(
            "issuer JWT typ must be vc+sd-jwt".into(),
        ));
    }
    let kid = hdr_json
        .get("kid")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CredentialBindingError::Refused("issuer JWT missing kid".into()))?;

    let pay_bytes = URL_SAFE_NO_PAD
        .decode(pay_b64.as_bytes())
        .map_err(|_| CredentialBindingError::Refused("invalid issuer JWT payload".into()))?;
    let pay_json: serde_json::Value = serde_json::from_slice(&pay_bytes)
        .map_err(|_| CredentialBindingError::Refused("invalid issuer JWT payload JSON".into()))?;

    let iss = pay_json
        .get("iss")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CredentialBindingError::Refused("issuer JWT missing iss".into()))?;
    let valid_kid = kid
        .strip_prefix(iss)
        .and_then(|rest| rest.strip_prefix('#'))
        .is_some_and(|frag| !frag.is_empty());
    if !valid_kid {
        return Err(CredentialBindingError::Refused(
            "issuer JWT kid must be <iss>#<fragment>".into(),
        ));
    }

    let vct = pay_json
        .get("vct")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CredentialBindingError::Refused("issuer JWT missing vct".into()))?;
    if vct != policy.credential_type {
        return Err(CredentialBindingError::Refused(
            "credential vct does not match policy credentialType".into(),
        ));
    }
    let profile = pay_json
        .get("profile")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CredentialBindingError::Refused("issuer JWT missing profile".into()))?;
    if profile != policy.credential_profile {
        return Err(CredentialBindingError::Refused(
            "credential profile does not match policy credentialProfile".into(),
        ));
    }
    if pay_json
        .get("profileVersion")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        return Err(CredentialBindingError::Refused(
            "credential profileVersion must be 1".into(),
        ));
    }
    if pay_json
        .get("status")
        .and_then(|s| s.get("method"))
        .and_then(serde_json::Value::as_str)
        != Some("none")
    {
        return Err(CredentialBindingError::Refused(
            "credential status.method must be none".into(),
        ));
    }

    let sub = pay_json
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CredentialBindingError::Refused("issuer JWT missing sub".into()))?;
    let holder_binding = pay_json.get("holderBinding").ok_or_else(|| {
        CredentialBindingError::Refused("credential missing holderBinding".into())
    })?;
    if holder_binding
        .get("did")
        .and_then(serde_json::Value::as_str)
        != Some(sub)
        || holder_binding
            .get("signingDomain")
            .and_then(serde_json::Value::as_str)
            != Some(KEY_BINDING_SIGNING_DOMAIN)
    {
        return Err(CredentialBindingError::Refused(
            "credential holderBinding must bind sub with key-binding domain".into(),
        ));
    }

    let exp = pay_json
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| CredentialBindingError::Refused("issuer JWT missing exp".into()))?;
    let iat = pay_json
        .get("iat")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| CredentialBindingError::Refused("issuer JWT missing iat".into()))?;
    let nbf = pay_json
        .get("nbf")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| CredentialBindingError::Refused("issuer JWT missing nbf".into()))?;
    if nbf != iat {
        return Err(CredentialBindingError::Refused(
            "credential nbf must equal iat".into(),
        ));
    }
    let span = exp
        .checked_sub(iat)
        .ok_or_else(|| CredentialBindingError::Refused("credential exp overflow".into()))?;
    if span <= 0 || span > HELD_EMAIL_TTL_SECONDS {
        return Err(CredentialBindingError::Refused(
            "credential validity window exceeds 365 days".into(),
        ));
    }
    if now_secs >= exp {
        return Err(CredentialBindingError::Refused(
            "presented credential has expired".into(),
        ));
    }
    if iat > now_secs.saturating_add(CLOCK_SKEW_SECS) {
        return Err(CredentialBindingError::Refused(
            "presented credential iat is in the future".into(),
        ));
    }
    let effective_ttl = match ttl_secs {
        Some(ttl) => {
            if ttl == 0 || ttl > policy.max_ttl_seconds {
                return Err(CredentialBindingError::Refused(
                    "ttlSecs exceeds policy maxTtlSeconds".into(),
                ));
            }
            let ttl_i64 = i64::try_from(ttl)
                .map_err(|_| CredentialBindingError::Refused("ttl overflow".into()))?;
            if now_secs.saturating_add(ttl_i64) > exp {
                return Err(CredentialBindingError::Refused(
                    "requested presentation lifetime exceeds credential exp".into(),
                ));
            }
            ttl_i64
        }
        None => i64::try_from(policy.max_ttl_seconds)
            .map_err(|_| CredentialBindingError::Refused("ttl overflow".into()))?,
    };
    let effective_expires_at = now_secs.saturating_add(effective_ttl).min(exp);

    let issuer_pk = verifier.verify_issuer_key(iss, kid, vct, profile, now_secs, iat)?;
    let issuer_vk = VerifyingKey::from_bytes(&issuer_pk)
        .map_err(|_| CredentialBindingError::Refused("invalid pinned issuer key".into()))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| CredentialBindingError::Refused("invalid issuer signature encoding".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CredentialBindingError::Refused("invalid issuer signature length".into()))?;
    let signature = Signature::from_bytes(&sig_arr);
    let signing_input = format!("{hdr_b64}.{pay_b64}");
    issuer_vk
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| CredentialBindingError::Refused("issuer signature invalid".into()))?;

    let cnf_jwk = pay_json
        .get("cnf")
        .and_then(|c| c.get("jwk"))
        .ok_or_else(|| CredentialBindingError::Refused("credential missing cnf.jwk".into()))?;
    if cnf_jwk.get("kty").and_then(serde_json::Value::as_str) != Some("OKP")
        || cnf_jwk.get("crv").and_then(serde_json::Value::as_str) != Some("Ed25519")
    {
        return Err(CredentialBindingError::Refused(
            "cnf.jwk must be OKP Ed25519".into(),
        ));
    }
    let x_b64 = cnf_jwk
        .get("x")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CredentialBindingError::Refused("cnf.jwk missing x coordinate".into()))?;
    let x_bytes = URL_SAFE_NO_PAD
        .decode(x_b64.as_bytes())
        .map_err(|_| CredentialBindingError::Refused("cnf.jwk.x invalid base64url".into()))?;
    let x_arr: [u8; 32] = x_bytes
        .try_into()
        .map_err(|_| CredentialBindingError::Refused("cnf.jwk.x must be 32 bytes".into()))?;
    let cnf_did_key = ed25519_did_key_from_bytes(&x_arr)?;
    if sub != cnf_did_key {
        return Err(CredentialBindingError::Refused(
            "credential sub does not match cnf.jwk did:key".into(),
        ));
    }
    if expected_holder_did != cnf_did_key {
        return Err(CredentialBindingError::Refused(
            "credential cnf.jwk does not match node holder signing key".into(),
        ));
    }

    if pay_json.get("_sd_alg").and_then(serde_json::Value::as_str) != Some("sha-256") {
        return Err(CredentialBindingError::Refused(
            "_sd_alg must be sha-256".into(),
        ));
    }
    let sd_arr = pay_json
        .get("_sd")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| CredentialBindingError::Refused("credential missing _sd array".into()))?;
    let mut sd_digests = BTreeSet::new();
    for item in sd_arr {
        let s = item.as_str().ok_or_else(|| {
            CredentialBindingError::Refused("_sd entries must be base64url strings".into())
        })?;
        if !sd_digests.insert(s.to_string()) {
            return Err(CredentialBindingError::Refused(
                "duplicate entry in _sd array".into(),
            ));
        }
    }

    let mut seen_digests = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut approved_raw_disclosures: Vec<String> = Vec::new();
    let mut approved_claims: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    for raw_disc in disclosures_raw {
        if raw_disc.is_empty() {
            return Err(CredentialBindingError::Refused(
                "empty disclosure segment in SD-JWT".into(),
            ));
        }
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(raw_disc.as_bytes()));
        if !sd_digests.contains(&digest) {
            return Err(CredentialBindingError::Refused(
                "disclosure digest does not match _sd".into(),
            ));
        }
        if !seen_digests.insert(digest) {
            return Err(CredentialBindingError::Refused(
                "duplicate disclosure digest".into(),
            ));
        }
        let disc_bytes = URL_SAFE_NO_PAD
            .decode(raw_disc.as_bytes())
            .map_err(|_| CredentialBindingError::Refused("invalid disclosure encoding".into()))?;
        let disc_val: Vec<serde_json::Value> =
            serde_json::from_slice(&disc_bytes).map_err(|_| {
                CredentialBindingError::Refused("disclosure is not a JSON array".into())
            })?;
        if disc_val.len() != 3 {
            return Err(CredentialBindingError::Refused(
                "disclosure must have [salt, name, value]".into(),
            ));
        }
        let _salt = disc_val[0].as_str().ok_or_else(|| {
            CredentialBindingError::Refused("disclosure salt must be string".into())
        })?;
        let claim_name = disc_val[1].as_str().ok_or_else(|| {
            CredentialBindingError::Refused("disclosure name must be string".into())
        })?;
        if !seen_names.insert(claim_name.to_string()) {
            return Err(CredentialBindingError::Refused(
                "duplicate disclosed claim name".into(),
            ));
        }
        let pointer = format!("/{claim_name}");
        match selection_mode {
            DisclosureSelectionMode::FilterToRequiredPointers => {
                if target_disclosures.contains(&pointer) {
                    approved_raw_disclosures.push((*raw_disc).to_string());
                    approved_claims.insert(claim_name.to_string(), disc_val[2].clone());
                }
            }
            DisclosureSelectionMode::RequireAllDisclosedAllowed => {
                if !target_disclosures.contains(&pointer) {
                    return Err(CredentialBindingError::Refused(format!(
                        "disclosure `{pointer}` is not in allowedDisclosures"
                    )));
                }
                approved_raw_disclosures.push((*raw_disc).to_string());
                approved_claims.insert(claim_name.to_string(), disc_val[2].clone());
            }
        }
    }

    if matches!(
        selection_mode,
        DisclosureSelectionMode::FilterToRequiredPointers
    ) {
        for required_ptr in target_disclosures {
            let Some(claim_name) = required_ptr.strip_prefix('/') else {
                return Err(CredentialBindingError::Refused(format!(
                    "invalid disclosure pointer `{required_ptr}`"
                )));
            };
            if !approved_claims.contains_key(claim_name) {
                return Err(CredentialBindingError::Refused(format!(
                    "required disclosure `{required_ptr}` missing from presented SD-JWT"
                )));
            }
        }
    }

    let mut prefix = String::from(issuer_jwt);
    prefix.push('~');
    for d in &approved_raw_disclosures {
        prefix.push_str(d);
        prefix.push('~');
    }
    let sd_hash = compute_sd_hash(&prefix);
    Ok(VerifiedSdJwtWithoutKb {
        issuer_jwt: issuer_jwt.to_string(),
        vct: vct.to_string(),
        profile: profile.to_string(),
        holder_did: cnf_did_key,
        iat,
        exp,
        effective_expires_at,
        approved_raw_disclosures,
        approved_claims,
        sd_hash,
    })
}

/// Request serialized in `HolderBindingRequest.presentation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdJwtPresentationRequest {
    pub sd_jwt: String,
    pub audience: String,
    pub nonce: String,
    #[serde(default)]
    pub requested_disclosures: BTreeSet<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub session_capabilities: Vec<(String, String)>,
}

/// Invocation quota backend for `D2CredentialBinding`.
pub trait CredentialInvocationQuota: Send + Sync {
    fn consume(
        &self,
        space: &str,
        binding_id: &str,
        invoker_did: &str,
        max_invocations: u64,
    ) -> Result<(), CredentialBindingError>;
}

/// In-memory quota tracker for standalone unit tests.
#[derive(Debug, Default)]
pub struct InMemoryCredentialQuota {
    invocations: Mutex<BTreeMap<(String, String, String), u64>>,
}

impl CredentialInvocationQuota for InMemoryCredentialQuota {
    fn consume(
        &self,
        space: &str,
        binding_id: &str,
        invoker_did: &str,
        max_invocations: u64,
    ) -> Result<(), CredentialBindingError> {
        let mut guard = self.invocations.lock().map_err(|_| {
            CredentialBindingError::Refused("invocation counter lock poisoned".into())
        })?;
        let key = (
            space.to_string(),
            binding_id.to_string(),
            invoker_did.to_string(),
        );
        let count = guard.entry(key).or_insert(0);
        if *count >= max_invocations {
            return Err(CredentialBindingError::Refused(
                "credential binding invocation quota exceeded".into(),
            ));
        }
        *count = count
            .checked_add(1)
            .ok_or_else(|| CredentialBindingError::Refused("invocation counter overflow".into()))?;
        Ok(())
    }
}

type HostClockFn = dyn Fn() -> Result<i64, CredentialBindingError> + Send + Sync;

/// Host credential binding verifying SD-JWT issuer signatures, `cnf.jwk` binding,
/// exact selective disclosures, session isolation, quotas, and `kb+jwt` audience checks.
pub struct D2CredentialBinding<V, S> {
    policy: CredentialBindingPolicy,
    verifier: V,
    signer: S,
    witness_audiences: Vec<String>,
    quota: Arc<dyn CredentialInvocationQuota>,
    clock: Arc<HostClockFn>,
}

fn host_unix_secs() -> Result<i64, CredentialBindingError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CredentialBindingError::Refused("system clock before unix epoch".into()))?;
    i64::try_from(duration.as_secs())
        .map_err(|_| CredentialBindingError::Refused("system clock overflow".into()))
}

impl<V, S> D2CredentialBinding<V, S>
where
    V: PinnedIssuerVerifier,
    S: HostKbJwtSigner,
{
    pub fn new(
        policy: CredentialBindingPolicy,
        verifier: V,
        signer: S,
        witness_audiences: Vec<String>,
    ) -> Result<Self, CredentialBindingError> {
        Self::with_quota(
            policy,
            verifier,
            signer,
            witness_audiences,
            Arc::new(InMemoryCredentialQuota::default()),
        )
    }

    pub fn with_quota(
        policy: CredentialBindingPolicy,
        verifier: V,
        signer: S,
        witness_audiences: Vec<String>,
        quota: Arc<dyn CredentialInvocationQuota>,
    ) -> Result<Self, CredentialBindingError> {
        policy.validate(&witness_audiences)?;
        Ok(Self {
            policy,
            verifier,
            signer,
            witness_audiences,
            quota,
            clock: Arc::new(host_unix_secs),
        })
    }

    #[cfg(test)]
    pub fn with_quota_and_clock(
        policy: CredentialBindingPolicy,
        verifier: V,
        signer: S,
        witness_audiences: Vec<String>,
        quota: Arc<dyn CredentialInvocationQuota>,
        clock: Arc<HostClockFn>,
    ) -> Result<Self, CredentialBindingError> {
        policy.validate(&witness_audiences)?;
        Ok(Self {
            policy,
            verifier,
            signer,
            witness_audiences,
            quota,
            clock,
        })
    }

    pub fn policy(&self) -> &CredentialBindingPolicy {
        &self.policy
    }
}

impl<V, S> CredentialBinding for D2CredentialBinding<V, S>
where
    V: PinnedIssuerVerifier,
    S: HostKbJwtSigner,
{
    fn is_configured(&self) -> bool {
        true
    }

    fn holder_binding(
        &self,
        request: &HolderBindingRequest,
    ) -> Result<HolderBinding, CredentialBindingError> {
        self.policy.validate(&self.witness_audiences)?;

        let req: SdJwtPresentationRequest =
            serde_json::from_slice(&request.presentation).map_err(|e| {
                CredentialBindingError::Refused(format!("invalid presentation request: {e}"))
            })?;

        enforce_app_session_isolation(&req.session_capabilities)?;

        if req.audience.is_empty()
            || WitnessAudiencePolicy::is_witness(&req.audience, &self.witness_audiences)
        {
            return Err(CredentialBindingError::Refused(
                "audience is missing or disallowed".into(),
            ));
        }
        validate_canonical_https_origin(&req.audience)?;
        if !self.policy.allowed_audiences.contains(&req.audience) {
            return Err(CredentialBindingError::Refused(
                "audience is not in allowedAudiences".into(),
            ));
        }
        if req.nonce.is_empty() || req.nonce.len() > 256 || req.nonce.chars().any(char::is_control)
        {
            return Err(CredentialBindingError::Refused("nonce is invalid".into()));
        }
        if let Some(ttl) = req.ttl_secs {
            if ttl == 0 || ttl > self.policy.max_ttl_seconds {
                return Err(CredentialBindingError::Refused(
                    "ttlSecs exceeds policy maxTtlSeconds".into(),
                ));
            }
        }
        if let Some(bad_claim) = req
            .requested_disclosures
            .iter()
            .find(|claim| !self.policy.allowed_disclosures.contains(*claim))
        {
            return Err(CredentialBindingError::Refused(format!(
                "requested disclosure `{bad_claim}` is not in allowedDisclosures"
            )));
        }

        let now_secs = (self.clock)()?;

        let node_holder_did = self
            .signer
            .holder_did_key(&request.space, &request.invoker_did)?;
        let target_disclosures = if req.requested_disclosures.is_empty() {
            &self.policy.allowed_disclosures
        } else {
            &req.requested_disclosures
        };
        let verified = verify_sd_jwt_without_kb(
            &req.sd_jwt,
            &self.policy,
            &self.verifier,
            &node_holder_did,
            target_disclosures,
            DisclosureSelectionMode::FilterToRequiredPointers,
            now_secs,
            req.ttl_secs,
        )?;

        self.quota.consume(
            &request.space,
            &request.binding_id,
            &request.invoker_did,
            self.policy.max_invocations,
        )?;

        let kb_jwt = self.signer.sign_kb_jwt(
            &request.space,
            &request.invoker_did,
            &verified.holder_did,
            &req.audience,
            &req.nonce,
            &verified.sd_hash,
            now_secs,
        )?;
        let mut presentation_jwt = String::from(&verified.issuer_jwt);
        presentation_jwt.push('~');
        for d in &verified.approved_raw_disclosures {
            presentation_jwt.push_str(d);
            presentation_jwt.push('~');
        }
        presentation_jwt.push_str(&kb_jwt);

        let mut claims_obj = serde_json::Map::new();
        claims_obj.insert("vct".into(), serde_json::Value::String(verified.vct));
        for (k, v) in verified.approved_claims {
            claims_obj.insert(k, v);
        }
        let claims_json = serde_json::to_vec(&serde_json::Value::Object(claims_obj))
            .map_err(|e| CredentialBindingError::Refused(format!("claims encode failed: {e}")))?;

        Ok(HolderBinding {
            claims_json,
            presentation_jwt: Some(presentation_jwt),
            holder_did: Some(verified.holder_did),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn issue_test_sd_jwt_with_fields(
        issuer_seed: u8,
        issuer_did: &str,
        kid: &str,
        typ: &str,
        vct: &str,
        profile: &str,
        holder_pk: [u8; 32],
        disclosures: &[(&str, serde_json::Value)],
        iat: i64,
        exp: i64,
    ) -> String {
        let issuer_key = SigningKey::from_bytes(&[issuer_seed; 32]);
        let holder_did = ed25519_did_key_from_bytes(&holder_pk).unwrap();
        let mut raw_discs = Vec::new();
        let mut digests = Vec::new();
        for (i, (k, v)) in disclosures.iter().enumerate() {
            let salt = format!("salt-{i}");
            let disc_json = serde_json::to_vec(&serde_json::json!([salt, k, v])).unwrap();
            let disc_b64 = URL_SAFE_NO_PAD.encode(disc_json);
            let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(disc_b64.as_bytes()));
            digests.push(digest);
            raw_discs.push(disc_b64);
        }
        let header_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "alg": "EdDSA",
                "typ": typ,
                "kid": kid,
            }))
            .unwrap(),
        );
        let payload_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": issuer_did,
                "vct": vct,
                "profile": profile,
                "profileVersion": 1,
                "sub": holder_did,
                "holderBinding": {
                    "did": holder_did,
                    "signingDomain": KEY_BINDING_SIGNING_DOMAIN,
                },
                "status": { "method": "none" },
                "iat": iat,
                "nbf": iat,
                "exp": exp,
                "cnf": {
                    "jwk": {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": URL_SAFE_NO_PAD.encode(holder_pk),
                    }
                },
                "_sd_alg": "sha-256",
                "_sd": digests,
            }))
            .unwrap(),
        );
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = issuer_key.sign(signing_input.as_bytes());
        let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
        let mut full = jwt;
        full.push('~');
        for d in raw_discs {
            full.push_str(&d);
            full.push('~');
        }
        full
    }

    fn issue_test_sd_jwt(
        issuer_seed: u8,
        issuer_did: &str,
        kid: &str,
        holder_pk: [u8; 32],
        disclosures: &[(&str, serde_json::Value)],
        iat: i64,
        exp: i64,
    ) -> String {
        issue_test_sd_jwt_with_fields(
            issuer_seed,
            issuer_did,
            kid,
            "vc+sd-jwt",
            "opencredentials.email/v1",
            "tinycloud.email-key-held/v1",
            holder_pk,
            disclosures,
            iat,
            exp,
        )
    }

    fn setup_binding_with_quota(
        issuer_seed: u8,
        holder_seed: u8,
        max_invocations: u64,
        quota: Arc<dyn CredentialInvocationQuota>,
    ) -> (
        D2CredentialBinding<StaticIssuerVerifier, InMemorySealedSigner>,
        [u8; 32],
        String,
    ) {
        let issuer_did = "did:web:issuer.credentials.org";
        let kid = "did:web:issuer.credentials.org#k1";
        let issuer_pk = SigningKey::from_bytes(&[issuer_seed; 32])
            .verifying_key()
            .to_bytes();
        let holder_pk = SigningKey::from_bytes(&[holder_seed; 32])
            .verifying_key()
            .to_bytes();
        let holder_did = ed25519_did_key_from_bytes(&holder_pk).unwrap();

        let mut verifier = StaticIssuerVerifier::new();
        verifier.insert(
            issuer_did.into(),
            kid.into(),
            StaticPinnedIssuer {
                public_key: issuer_pk,
                vcts: ["opencredentials.email/v1".to_string()]
                    .into_iter()
                    .collect(),
                profiles: ["tinycloud.email-key-held/v1".to_string()]
                    .into_iter()
                    .collect(),
                not_before: 1_700_000_000,
                retired_at: None,
                not_after: None,
            },
        );
        let signer = InMemorySealedSigner::new([holder_seed; 32], vec![]).unwrap();
        let policy = CredentialBindingPolicy {
            allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
            credential_profile: "tinycloud.email-key-held/v1".to_string(),
            credential_type: "opencredentials.email/v1".to_string(),
            max_ttl_seconds: 120,
            max_invocations,
        };
        let binding = D2CredentialBinding::with_quota_and_clock(
            policy,
            verifier,
            signer,
            vec![],
            quota,
            Arc::new(|| Ok(1_765_000_100)),
        )
        .unwrap();
        (binding, holder_pk, holder_did)
    }

    fn setup_binding(
        issuer_seed: u8,
        holder_seed: u8,
        max_invocations: u64,
    ) -> (
        D2CredentialBinding<StaticIssuerVerifier, InMemorySealedSigner>,
        [u8; 32],
        String,
    ) {
        setup_binding_with_quota(
            issuer_seed,
            holder_seed,
            max_invocations,
            Arc::new(InMemoryCredentialQuota::default()),
        )
    }

    #[test]
    fn default_refuses() {
        let req = HolderBindingRequest {
            invoker_did: "did:key:z6Mk".into(),
            space: "s".into(),
            binding_id: "b".into(),
            presentation: b"{}".to_vec(),
        };
        assert!(!NoCredentialBinding.is_configured());
        assert_eq!(
            NoCredentialBinding.holder_binding(&req),
            Err(CredentialBindingError::NotConfigured)
        );
    }

    #[test]
    fn verifies_sd_jwt_strips_disallowed_disclosures_and_signs_kb_jwt() {
        let (binding, holder_pk, holder_did) = setup_binding(0x11, 0x22, 2);
        let sd_jwt = issue_test_sd_jwt(
            0x11,
            "did:web:issuer.credentials.org",
            "did:web:issuer.credentials.org#k1",
            holder_pk,
            &[
                ("email", serde_json::json!("alice@tinycloud.xyz")),
                ("emailDomain", serde_json::json!("tinycloud.xyz")),
            ],
            1_765_000_000,
            1_766_000_000,
        );
        let pres = SdJwtPresentationRequest {
            sd_jwt: sd_jwt.clone(),
            audience: "https://app.example".into(),
            nonce: "nonce-123".into(),
            requested_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            ttl_secs: Some(60),
            session_capabilities: vec![(
                "tinycloud.signing/sign.kb-jwt".into(),
                format!("urn:tinycloud:signing:{holder_did}:credentials/email"),
            )],
        };
        let out = binding
            .holder_binding(&HolderBindingRequest {
                invoker_did: "did:key:z6MkSession".into(),
                space: "tcsa_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                binding_id: "verify-email-domain".into(),
                presentation: serde_json::to_vec(&pres).unwrap(),
            })
            .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&out.claims_json).unwrap();
        assert_eq!(claims["vct"], "opencredentials.email/v1");
        assert_eq!(claims["emailDomain"], "tinycloud.xyz");
        assert!(claims.get("email").is_none());
        let jwt = out.presentation_jwt.unwrap();
        let parts: Vec<&str> = jwt.split('~').collect();
        // issuer-jwt + 1 approved disclosure + kb-jwt = 3 parts (email disclosure stripped!)
        assert_eq!(parts.len(), 3);
        assert!(!parts[2].is_empty());
        assert_eq!(out.holder_did, Some(holder_did));

        // Caller-supplied nowSecs is rejected by deny_unknown_fields.
        let with_now = serde_json::json!({
            "sdJwt": sd_jwt,
            "audience": "https://app.example",
            "nonce": "nonce-123",
            "requestedDisclosures": ["/emailDomain"],
            "ttlSecs": 60,
            "nowSecs": 1_765_000_100,
        });
        assert!(binding
            .holder_binding(&HolderBindingRequest {
                invoker_did: "did:key:z6MkSession".into(),
                space: "tcsa_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                binding_id: "verify-email-domain".into(),
                presentation: serde_json::to_vec(&with_now).unwrap(),
            })
            .is_err());
    }

    #[test]
    fn enforces_witness_exclusion_disallowed_claims_quota_and_session_isolation() {
        let shared_quota = Arc::new(InMemoryCredentialQuota::default());
        let (binding, holder_pk, holder_did) =
            setup_binding_with_quota(0x11, 0x22, 1, shared_quota.clone());
        let sd_jwt = issue_test_sd_jwt(
            0x11,
            "did:web:issuer.credentials.org",
            "did:web:issuer.credentials.org#k1",
            holder_pk,
            &[
                ("email", serde_json::json!("alice@tinycloud.xyz")),
                ("emailDomain", serde_json::json!("tinycloud.xyz")),
            ],
            1_765_000_000,
            1_766_000_000,
        );

        // Requesting unapproved disclosure fails before quota increment.
        let bad_disc = SdJwtPresentationRequest {
            sd_jwt: sd_jwt.clone(),
            audience: "https://app.example".into(),
            nonce: "n1".into(),
            requested_disclosures: ["/email".to_string()].into_iter().collect(),
            ttl_secs: Some(60),
            session_capabilities: vec![],
        };
        assert!(binding
            .holder_binding(&HolderBindingRequest {
                invoker_did: "did:key:z6MkSession".into(),
                space: "s".into(),
                binding_id: "b".into(),
                presentation: serde_json::to_vec(&bad_disc).unwrap(),
            })
            .is_err());

        // Session mixing decrypt, aliases, wildcards, or path traversal fails.
        for bad_cap in [
            (
                "tinycloud.encryption/decrypt",
                "urn:tinycloud:encryption:did:key:z:default/k",
            ),
            (
                "encryption/decrypt",
                "urn:tinycloud:encryption:did:key:z:default/k",
            ),
            ("signing/key.block", "urn:tinycloud:signing:did:key:z:credentials/k"),
            ("*/*", "tinycloud:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK:default"),
            (
                "tinycloud.signing/*",
                "urn:tinycloud:signing:did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK:credentials/k",
            ),
        ] {
            let bad_session = SdJwtPresentationRequest {
                sd_jwt: sd_jwt.clone(),
                audience: "https://app.example".into(),
                nonce: "n1".into(),
                requested_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
                ttl_secs: Some(60),
                session_capabilities: vec![
                    (
                        "tinycloud.signing/sign.kb-jwt".into(),
                        format!("urn:tinycloud:signing:{holder_did}:credentials/k"),
                    ),
                    (bad_cap.0.into(), bad_cap.1.into()),
                ],
            };
            assert!(
                binding
                    .holder_binding(&HolderBindingRequest {
                        invoker_did: "did:key:z6MkSession".into(),
                        space: "s".into(),
                        binding_id: "b".into(),
                        presentation: serde_json::to_vec(&bad_session).unwrap(),
                    })
                    .is_err(),
                "expected refusal for {bad_cap:?}"
            );
        }

        // Session mixing raw credential KV (including nested segments, aliases & path normalization) fails.
        let space_kri =
            "tinycloud:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK:default/kv".to_string();
        for raw_kv in [
            ("tinycloud.kv/get", format!("{space_kri}/credentials/email")),
            ("kv/get", format!("{space_kri}/credentials/email")),
            (
                "kv/metadata",
                format!("{space_kri}/apps/forum/credentials/email"),
            ),
            ("kv/head", format!("{space_kri}/private/vc/email")),
            ("kv/get", format!("{space_kri}/user/sd-jwt/item")),
            (
                "tinycloud.kv/get",
                format!("{space_kri}/secrets/email-key-held"),
            ),
            ("kv/list", space_kri.clone()),
            ("kv/sync", format!("{space_kri}/%63redentials/email")),
            (
                "tinycloud.kv/get",
                format!("{space_kri}/apps/demo/../../credentials/email"),
            ),
            ("tinycloud.kv/*", format!("{space_kri}/apps/demo/state")),
        ] {
            assert!(
                enforce_app_session_isolation(&[
                    (
                        "tinycloud.signing/sign.kb-jwt".into(),
                        format!("urn:tinycloud:signing:{holder_did}:credentials/k")
                    ),
                    (raw_kv.0.to_string(), raw_kv.1.clone()),
                ])
                .is_err(),
                "expected isolation refusal for {raw_kv:?}"
            );
        }
        assert!(enforce_app_session_isolation(&[
            (
                "tinycloud.signing/sign.kb-jwt".into(),
                format!("urn:tinycloud:signing:{holder_did}:credentials/k")
            ),
            ("kv/get".into(), format!("{space_kri}/apps/demo/state")),
        ])
        .is_ok());

        // 1st valid invocation succeeds; 2nd (even across a fresh binding instance sharing quota) fails.
        let valid = SdJwtPresentationRequest {
            sd_jwt,
            audience: "https://app.example".into(),
            nonce: "n1".into(),
            requested_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            ttl_secs: Some(60),
            session_capabilities: vec![],
        };
        let req = HolderBindingRequest {
            invoker_did: "did:key:z6MkSession".into(),
            space: "s".into(),
            binding_id: "b".into(),
            presentation: serde_json::to_vec(&valid).unwrap(),
        };
        assert!(binding.holder_binding(&req).is_ok());
        let (rebuilt_binding, _, _) = setup_binding_with_quota(0x11, 0x22, 1, shared_quota);
        assert!(rebuilt_binding.holder_binding(&req).is_err());

        // Policy refuses normalized/witness URLs and did:web witness hosts upfront.
        for bad_wit in [
            "https://witness.credentials.org",
            "https://staging-witness.credentials.org",
            "https://issuer.credentials.org",
            "https://witness.credentials.org:443",
        ] {
            let bad_policy = CredentialBindingPolicy {
                allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
                allowed_audiences: [bad_wit.to_string()].into_iter().collect(),
                credential_profile: "tinycloud.email-key-held/v1".to_string(),
                credential_type: "opencredentials.email/v1".to_string(),
                max_ttl_seconds: 60,
                max_invocations: 5,
            };
            assert!(bad_policy.validate(&[]).is_err(), "{bad_wit}");
        }
        for raw_wit in [
            "https://user@witness.credentials.org./cb?q=1#f",
            "https://witness%2ecredentials.org",
            "https://%77itness.credentials.org:443",
            "https://witness.credentials.org?a=1",
            "https://witness.credentials.org#frag",
            "https://witness.credentials.org\\foo",
            "did:web:witness.credentials.org#k1",
            "did:web:staging-witness.credentials.org:v1:rebind#k1",
            "did:web:issuer.credentials.org%3A443:keys",
            "did:web:witness%2ecredentials.org",
            "https://custom-witness.example:8443/cb",
            "https://custom-witness.example:8443?q=1",
            "https://custom-witness.example:8443#frag",
        ] {
            assert!(
                WitnessAudiencePolicy::is_witness(
                    raw_wit,
                    &["https://custom-witness.example:8443".to_string()]
                ),
                "expected witness match for {raw_wit}"
            );
        }
    }

    #[test]
    fn rebind_timestamps_match_witness_rules() {
        // Golden values from OpenCredentials#312 vectors.json:
        // now = 1767231000 (2026-01-01T01:30:00Z), bucketed iat = 1767229200 (01:00:00Z),
        // source_exp = 1798761600 (2027-01-01T00:00:00Z)
        let ts = compute_rebind_timestamps(
            1_767_231_000,
            &RebindTimestampInput {
                source_iat: 1_767_225_600,
                source_exp: 1_798_761_600,
                original_verified_at: 1_767_225_600,
                issuer_not_before_ms: 1_735_689_600_000, // 2025-01-01T00:00:00Z
                issuer_retired_at_ms: None,
            },
        )
        .unwrap();
        assert_eq!(ts.iat, 1_767_229_200);
        assert_eq!(ts.exp, 1_798_761_600);

        // Near-expiry falls back to hour floor without crossing source_exp.
        let near = compute_rebind_timestamps(
            1_767_231_000,
            &RebindTimestampInput {
                source_iat: 1_767_225_600,
                source_exp: 1_767_236_400,
                original_verified_at: 1_767_225_600,
                issuer_not_before_ms: 1_735_689_600_000,
                issuer_retired_at_ms: None,
            },
        )
        .unwrap();
        assert_eq!(near.iat, 1_767_229_200);
        assert_eq!(near.exp, 1_767_236_400);

        // Expiring too soon is refused.
        assert!(compute_rebind_timestamps(
            1_767_231_000,
            &RebindTimestampInput {
                source_iat: 1_767_225_600,
                source_exp: 1_767_231_500,
                original_verified_at: 1_767_225_600,
                issuer_not_before_ms: 1_735_689_600_000,
                issuer_retired_at_ms: None,
            },
        )
        .is_err());
    }

    #[test]
    fn refuses_bare_sd_jwt_typ_or_mismatched_profile() {
        let (binding, holder_pk, _) = setup_binding(0x11, 0x22, 5);
        for (typ, vct, profile) in [
            (
                "sd-jwt",
                "opencredentials.email/v1",
                "tinycloud.email-key-held/v1",
            ),
            (
                "vc+sd-jwt",
                "opencredentials.email/v1",
                "tinycloud.email-held/v1",
            ),
            (
                "vc+sd-jwt",
                "tinycloud.email-key-held/v1",
                "tinycloud.email-key-held/v1",
            ),
        ] {
            let sd_jwt = issue_test_sd_jwt_with_fields(
                0x11,
                "did:web:issuer.credentials.org",
                "did:web:issuer.credentials.org#k1",
                typ,
                vct,
                profile,
                holder_pk,
                &[("emailDomain", serde_json::json!("tinycloud.xyz"))],
                1_765_000_000,
                1_766_000_000,
            );
            let req = HolderBindingRequest {
                invoker_did: "did:key:z6MkSession".into(),
                space: "s".into(),
                binding_id: "b".into(),
                presentation: serde_json::to_vec(&SdJwtPresentationRequest {
                    sd_jwt,
                    audience: "https://app.example".into(),
                    nonce: "n1".into(),
                    requested_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
                    ttl_secs: Some(60),
                    session_capabilities: vec![],
                })
                .unwrap(),
            };
            assert!(
                binding.holder_binding(&req).is_err(),
                "{typ} {vct} {profile}"
            );
        }
    }

    #[test]
    fn extract_url_and_did_web_fail_closed_on_invalid_percent_encoding() {
        assert!(extract_url_parts("https://%zz@app.example").is_none());
        assert!(extract_url_parts("https://app%2.example").is_none());
        assert!(extract_did_web_host("did:web:app%zz.example").is_none());
        assert!(extract_did_web_host("did:web:witness.credentials.org%3").is_none());
        assert!(validate_canonical_https_origin("https://app%2.example").is_err());
    }
}
