//! Parsing, normalization, and containment for `urn:tinycloud:signing:` identifiers
//! and validation/containment for `sign.kb-jwt` capability scopes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tinycloud_auth::identity::canonicalize_did;
use tinycloud_auth::share_email_evidence::did_key_public_key;

use crate::types::Caveats;

pub const SIGNING_URN_PREFIX: &str = "urn:tinycloud:signing:";
pub const SIGNING_NAMESPACE: &str = "credentials";
pub const SIGNING_KEY_CREATE_ACTION: &str = "tinycloud.signing/key.create";
pub const SIGNING_KB_JWT_ACTION: &str = "tinycloud.signing/sign.kb-jwt";
pub const SIGNING_KEY_BLOCK_ACTION: &str = "tinycloud.signing/key.block";
pub const SIGNING_KEY_UNBLOCK_ACTION: &str = "tinycloud.signing/key.unblock";
pub const SIGNING_KEY_DELETE_ACTION: &str = "tinycloud.signing/key.delete";

pub const EMAIL_CREDENTIAL_VCT: &str = "opencredentials.email/v1";
pub const EMAIL_HELD_PROFILE: &str = "tinycloud.email-held/v1";
pub const EMAIL_KEY_HELD_PROFILE: &str = "tinycloud.email-key-held/v1";

pub const MAX_SIGNING_PATH_BYTES: usize = 255;
pub const MAX_SIGNING_SEGMENTS: usize = 8;
pub const MAX_SIGNING_SEGMENT_BYTES: usize = 64;
pub const MAX_SIGNING_TTL_SECS: u64 = 300;
pub const MAX_SIGNING_INVOCATIONS: u64 = 10_000;

pub const DEFAULT_WITNESS_AUDIENCES: &[&str] = &[
    "https://witness.credentials.org",
    "https://staging-witness.credentials.org",
    "https://dev-witness.credentials.org",
    "https://issuer.credentials.org",
    "https://credentials.org",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SigningKeyIdError {
    #[error("missing urn:tinycloud:signing: prefix")]
    MissingPrefix,
    #[error("missing :credentials/ namespace")]
    MissingCredentialsNamespace,
    #[error("invalid or non-canonical owner DID")]
    InvalidOwner,
    #[error("empty signing key path")]
    EmptyPath,
    #[error("signing key path exceeds 255 bytes")]
    PathTooLong,
    #[error("signing key path has more than 8 segments")]
    TooManySegments,
    #[error("invalid signing key path segment")]
    InvalidSegment,
}

/// Validates that `owner` is a canonical EIP-55 `did:pkh:eip155:<chainId>:<EIP-55>`
/// or a strict Ed25519 `did:key:z6Mk...` identifier.
pub fn validate_canonical_signing_owner(owner: &str) -> Result<String, SigningKeyIdError> {
    if let Some(rest) = owner.strip_prefix("did:pkh:eip155:") {
        let Some((chain, addr)) = rest.split_once(':') else {
            return Err(SigningKeyIdError::InvalidOwner);
        };
        if chain.is_empty()
            || chain.starts_with('0')
            || !chain.bytes().all(|b| b.is_ascii_digit())
            || chain.parse::<u64>().ok().is_none_or(|id| id == 0)
        {
            return Err(SigningKeyIdError::InvalidOwner);
        }
        if !addr.starts_with("0x")
            || addr.len() != 42
            || !addr[2..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(SigningKeyIdError::InvalidOwner);
        }
        let canonical = canonicalize_did(owner).map_err(|_| SigningKeyIdError::InvalidOwner)?;
        if canonical != owner {
            return Err(SigningKeyIdError::InvalidOwner);
        }
        return Ok(canonical);
    }
    if owner.starts_with("did:key:z") {
        did_key_public_key(owner).map_err(|_| SigningKeyIdError::InvalidOwner)?;
        return Ok(owner.to_string());
    }
    Err(SigningKeyIdError::InvalidOwner)
}

pub fn validate_opaque_app_alias(alias: &str) -> Result<&str, &'static str> {
    let bytes = alias.as_bytes();
    if bytes.len() < 8 || bytes.len() > 64 {
        return Err("appAlias must be between 8 and 64 characters");
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err("appAlias must start with a lowercase letter");
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err("appAlias may contain only [a-z0-9_-]");
    }
    let lower = alias.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("0x") {
        let abs = pos + rel;
        if lower[abs + 2..]
            .bytes()
            .take(4)
            .filter(|b| b.is_ascii_hexdigit())
            .count()
            == 4
        {
            return Err("appAlias must not embed EVM hex prefixes");
        }
        pos = abs + 2;
    }
    if lower.contains("did:")
        || lower.contains("tinycloud:")
        || alias.contains(':')
        || alias.contains('/')
        || alias.contains('%')
    {
        return Err("appAlias must be an opaque identifier");
    }
    Ok(alias)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SigningKeyLocation {
    owner: String,
    path: String,
}

impl SigningKeyLocation {
    pub fn new(owner: &str, path: &str) -> Result<Self, SigningKeyIdError> {
        let canonical_owner = validate_canonical_signing_owner(owner)?;
        validate_key_path(path)?;
        Ok(Self {
            owner: canonical_owner,
            path: path.to_string(),
        })
    }

    pub fn owner_did(&self) -> &str {
        &self.owner
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn scope_id(&self) -> String {
        format!("{SIGNING_URN_PREFIX}{}:{SIGNING_NAMESPACE}", self.owner)
    }

    pub fn key_urn(&self) -> String {
        format!(
            "{SIGNING_URN_PREFIX}{}:{SIGNING_NAMESPACE}/{}",
            self.owner, self.path
        )
    }

    pub fn prefix_urn(&self) -> String {
        format!(
            "{SIGNING_URN_PREFIX}{}:{SIGNING_NAMESPACE}/{}/",
            self.owner, self.path
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SigningResource {
    Key(SigningKeyLocation),
    Prefix(SigningKeyLocation),
}

impl SigningResource {
    pub fn location(&self) -> &SigningKeyLocation {
        match self {
            Self::Key(loc) | Self::Prefix(loc) => loc,
        }
    }

    pub fn owner_did(&self) -> &str {
        self.location().owner_did()
    }

    /// `parent.extends(child)` returns true when parent grant covers child target.
    pub fn extends(&self, child: &Self) -> bool {
        if self.owner_did() != child.owner_did() {
            return false;
        }
        match (self, child) {
            (Self::Key(parent), Self::Key(child)) => parent.path == child.path,
            (Self::Key(_), Self::Prefix(_)) => false,
            (Self::Prefix(parent), Self::Key(child)) => {
                is_strictly_below(&child.path, &parent.path)
            }
            (Self::Prefix(parent), Self::Prefix(child)) => {
                parent.path == child.path || is_strictly_below(&child.path, &parent.path)
            }
        }
    }
}

impl fmt::Display for SigningResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(loc) => write!(f, "{}", loc.key_urn()),
            Self::Prefix(loc) => write!(f, "{}", loc.prefix_urn()),
        }
    }
}

impl FromStr for SigningResource {
    type Err = SigningKeyIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse(s)
    }
}

pub fn is_signing_urn(uri: &str) -> bool {
    uri.get(..SIGNING_URN_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(SIGNING_URN_PREFIX))
}

pub fn owned_by(uri: &str, principal: &str) -> bool {
    parse(uri).is_ok_and(|res| {
        tinycloud_auth::identity::did_principal_matches(res.owner_did(), principal)
    })
}

pub fn is_strictly_below(candidate: &str, prefix: &str) -> bool {
    candidate
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub fn path_starts_with(candidate: &str, prefix: &str) -> bool {
    candidate == prefix || is_strictly_below(candidate, prefix)
}

pub fn validate_key_path(path: &str) -> Result<(), SigningKeyIdError> {
    if path.is_empty() {
        return Err(SigningKeyIdError::EmptyPath);
    }
    if path.len() > MAX_SIGNING_PATH_BYTES {
        return Err(SigningKeyIdError::PathTooLong);
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(SigningKeyIdError::InvalidSegment);
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_SIGNING_SEGMENTS {
        return Err(SigningKeyIdError::TooManySegments);
    }
    for segment in segments {
        if segment.is_empty() || segment.len() > MAX_SIGNING_SEGMENT_BYTES {
            return Err(SigningKeyIdError::InvalidSegment);
        }
        let mut chars = segment.bytes();
        let Some(first) = chars.next() else {
            return Err(SigningKeyIdError::InvalidSegment);
        };
        if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
            return Err(SigningKeyIdError::InvalidSegment);
        }
        if !chars.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')) {
            return Err(SigningKeyIdError::InvalidSegment);
        }
        if segment == "." || segment == ".." {
            return Err(SigningKeyIdError::InvalidSegment);
        }
    }
    Ok(())
}

pub fn parse(uri: &str) -> Result<SigningResource, SigningKeyIdError> {
    let Some(rest) = uri.strip_prefix(SIGNING_URN_PREFIX) else {
        return Err(SigningKeyIdError::MissingPrefix);
    };
    let marker = format!(":{SIGNING_NAMESPACE}/");
    let Some((owner_raw, path_raw)) = rest.split_once(&marker) else {
        return Err(SigningKeyIdError::MissingCredentialsNamespace);
    };
    let owner = validate_canonical_signing_owner(owner_raw)?;
    if let Some(stripped) = path_raw.strip_suffix('/') {
        validate_key_path(stripped)?;
        Ok(SigningResource::Prefix(SigningKeyLocation {
            owner,
            path: stripped.to_string(),
        }))
    } else {
        validate_key_path(path_raw)?;
        Ok(SigningResource::Key(SigningKeyLocation {
            owner,
            path: path_raw.to_string(),
        }))
    }
}

fn percent_decode_strict(raw: &str) -> Option<String> {
    if !raw.contains('%') {
        return Some(raw.to_string());
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (*bytes.get(i + 1)? as char).to_digit(16)?;
            let lo = (*bytes.get(i + 2)? as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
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

fn extract_url_parts(raw: &str) -> Option<(String, String, Option<u16>, String)> {
    if let Ok(parsed) = Url::parse(raw) {
        if parsed.has_host() && raw.contains("://") {
            let lower_scheme = parsed.scheme().to_ascii_lowercase();
            let raw_host = parsed.host_str()?;
            let host = normalize_host(raw_host)?;
            let default_port = match lower_scheme.as_str() {
                "https" => Some(443),
                "http" => Some(80),
                _ => None,
            };
            let port = match parsed.port() {
                Some(p) if Some(p) == default_port => None,
                other => other,
            };
            let mut tail = String::new();
            let path = parsed.path().trim_end_matches('/');
            if !path.is_empty() {
                tail.push_str(path);
            }
            if let Some(q) = parsed.query() {
                tail.push('?');
                tail.push_str(q);
            }
            if let Some(f) = parsed.fragment() {
                tail.push('#');
                tail.push_str(f);
            }
            return Some((lower_scheme, host, port, tail));
        }
    }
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
    let clean_tail = if tail == "/" {
        ""
    } else {
        tail.trim_end_matches('/')
    };
    Some((lower_scheme, host, port, clean_tail.to_string()))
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
    let decoded_before_path = decoded_seg
        .split(['?', '#', '/', '\\'])
        .next()
        .unwrap_or(decoded_seg.as_str());
    let host_part = decoded_before_path
        .rsplit_once('@')
        .map_or(decoded_before_path, |(_, hp)| hp);
    let host_only = match host_part.rsplit_once(':') {
        Some((h, port_part))
            if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => host_part,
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

/// Normalize an audience identifier for comparison.
pub fn normalize_audience(aud: &str) -> String {
    let trimmed = aud.trim();
    if let Some((scheme, host, port, tail)) = extract_url_parts(trimmed) {
        let port_suffix = port.map(|p| format!(":{p}")).unwrap_or_default();
        if tail.is_empty() {
            format!("{scheme}://{host}{port_suffix}")
        } else {
            format!("{scheme}://{host}{port_suffix}{tail}")
        }
    } else if let Some(host) = extract_did_web_host(trimmed) {
        format!("did:web:{host}")
    } else {
        trimmed.trim_end_matches('/').to_string()
    }
}

const URN_WITNESS_PREFIX: &str = "urn:tinycloud:witness:";

/// Returns true when `aud` matches a configured or built-in witness audience or host.
pub fn is_witness_audience(aud: &str, configured_witnesses: &[String]) -> bool {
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
    let normalized = normalize_audience(trimmed);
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
        let witness_norm = normalize_audience(witness_trimmed);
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

/// Validates that `raw` is a canonical `https://<host>[:<non-443-port>]` origin
/// matching `js-sdk#1380` `parseCanonicalHttpsOrigin`.
pub fn validate_canonical_https_origin(raw: &str) -> Result<String, &'static str> {
    if !raw.starts_with("https://")
        || raw.len() > 512
        || raw.contains('*')
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("audience must be a canonical https:// origin");
    }
    let rest = &raw["https://".len()..];
    if rest.contains(['/', '\\', '?', '#', '@', '%']) {
        return Err(
            "audience must be a canonical https:// origin without path, userinfo, or encoding",
        );
    }
    let parsed = Url::parse(raw).map_err(|_| "audience must be a canonical https:// origin")?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port() == Some(443)
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != "/"
    {
        return Err("audience must be a canonical https:// origin");
    }
    let (_, host, port, tail) =
        extract_url_parts(raw).ok_or("audience must be a canonical https:// origin")?;
    if !tail.is_empty() || host.is_empty() || port == Some(443) {
        return Err("audience must be a canonical https:// origin");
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
        return Err("audience authority must use lowercase host characters");
    }
    let rebuilt = match port {
        Some(p) => format!("https://{host}:{p}"),
        None => format!("https://{host}"),
    };
    if rebuilt != raw {
        return Err("audience must be a canonical https:// origin");
    }
    Ok(rebuilt)
}

/// Validates that `raw` is a canonical `https://` origin belonging to a built-in
/// or configured witness service.
pub fn is_valid_witness_audience(raw: &str, configured_witnesses: &[String]) -> bool {
    validate_canonical_https_origin(raw).is_ok() && is_witness_audience(raw, configured_witnesses)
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

/// Mandatory exact scope carried in flat UCAN caveat keys on `sign.kb-jwt` grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningScopeCaveat {
    pub allowed_disclosures: BTreeSet<String>,
    pub allowed_audiences: BTreeSet<String>,
    pub credential_profile: String,
    pub credential_type: String,
    pub max_ttl_seconds: u64,
    pub max_invocations: u64,
}

impl SigningScopeCaveat {
    pub fn validate(&self, witness_audiences: &[String]) -> Result<(), &'static str> {
        if self.allowed_disclosures.is_empty() {
            return Err("allowedDisclosures must be non-empty");
        }
        if !self
            .allowed_disclosures
            .iter()
            .all(|pointer| validate_disclosure_pointer(pointer))
        {
            return Err("allowedDisclosures entries must be JSON pointers like /emailDomain");
        }
        if self.allowed_audiences.is_empty() {
            return Err("allowedAudiences must be non-empty");
        }
        for aud in &self.allowed_audiences {
            validate_canonical_https_origin(aud)?;
            if is_witness_audience(aud, witness_audiences) {
                return Err(
                    "witness_audience_forbidden: witness origins are refused in allowedAudiences",
                );
            }
        }
        if !validate_profile_or_vct_id(&self.credential_profile) {
            return Err("credentialProfile must be a valid credential profile identifier");
        }
        if !validate_profile_or_vct_id(&self.credential_type) {
            return Err("credentialType must be a valid credential vct identifier");
        }
        if self.max_ttl_seconds == 0 || self.max_ttl_seconds > MAX_SIGNING_TTL_SECS {
            return Err("maxTtlSeconds must be between 1 and 300");
        }
        if self.max_invocations == 0 || self.max_invocations > MAX_SIGNING_INVOCATIONS {
            return Err("maxInvocations must be between 1 and 10000");
        }
        Ok(())
    }

    pub fn contains(&self, child: &Self) -> Result<(), &'static str> {
        if !child
            .allowed_disclosures
            .is_subset(&self.allowed_disclosures)
        {
            return Err("signing-scope-disclosures-not-contained");
        }
        if !child.allowed_audiences.is_subset(&self.allowed_audiences) {
            return Err("signing-scope-audiences-not-contained");
        }
        if child.credential_profile != self.credential_profile {
            return Err("signing-scope-credential-profile-not-contained");
        }
        if child.credential_type != self.credential_type {
            return Err("signing-scope-credential-type-not-contained");
        }
        if child.max_ttl_seconds > self.max_ttl_seconds {
            return Err("signing-scope-ttl-exceeds-parent");
        }
        if child.max_invocations > self.max_invocations {
            return Err("signing-scope-quota-exceeds-parent");
        }
        Ok(())
    }

    pub fn intersect(
        &self,
        other: &Self,
        witness_audiences: &[String],
    ) -> Result<Self, &'static str> {
        if self.credential_profile != other.credential_profile {
            return Err("signing caveat credentialProfile mismatch");
        }
        if self.credential_type != other.credential_type {
            return Err("signing caveat credentialType mismatch");
        }
        let intersected = Self {
            allowed_disclosures: self
                .allowed_disclosures
                .intersection(&other.allowed_disclosures)
                .cloned()
                .collect(),
            allowed_audiences: self
                .allowed_audiences
                .intersection(&other.allowed_audiences)
                .cloned()
                .collect(),
            credential_profile: self.credential_profile.clone(),
            credential_type: self.credential_type.clone(),
            max_ttl_seconds: self.max_ttl_seconds.min(other.max_ttl_seconds),
            max_invocations: self.max_invocations.min(other.max_invocations),
        };
        intersected.validate(witness_audiences)?;
        Ok(intersected)
    }
}

/// Returns true when `caveats` carries no constraints (either empty map or UCAN
/// indexed list entries whose objects are all `{}`).
pub fn caveats_are_empty(caveats: &Caveats) -> bool {
    caveats.0.is_empty()
        || caveats.0.iter().all(|(k, v)| {
            !k.is_empty()
                && k.bytes().all(|b| b.is_ascii_digit())
                && v.as_object().is_some_and(|obj| obj.is_empty())
        })
}

pub fn parse_signing_scope_caveat(
    caveats: &Caveats,
    witness_audiences: &[String],
) -> Result<SigningScopeCaveat, &'static str> {
    if caveats_are_empty(caveats) {
        return Err("tinycloud.signing/sign.kb-jwt requires explicit signing caveats");
    }
    let all_indexed = caveats
        .0
        .keys()
        .all(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()));
    let val = if all_indexed {
        if caveats.0.len() != 1 {
            return Err("malformed signing caveats");
        }
        let inner = caveats
            .0
            .values()
            .next()
            .ok_or("malformed signing caveats")?;
        if !inner.is_object() {
            return Err("malformed signing caveats");
        }
        inner.clone()
    } else {
        serde_json::to_value(&caveats.0).map_err(|_| "malformed signing caveats")?
    };
    let parsed: SigningScopeCaveat =
        serde_json::from_value(val).map_err(|_| "malformed signing caveats")?;
    parsed.validate(witness_audiences)?;
    Ok(parsed)
}

pub fn caveats_contain_signing_scope(
    parent: &Caveats,
    child: &Caveats,
    witness_audiences: &[String],
) -> Result<(), String> {
    let parent_scope =
        parse_signing_scope_caveat(parent, witness_audiences).map_err(str::to_string)?;
    let child_scope =
        parse_signing_scope_caveat(child, witness_audiences).map_err(str::to_string)?;
    parent_scope.contains(&child_scope).map_err(str::to_string)
}

pub fn scope_to_caveats(scope: &SigningScopeCaveat) -> Result<Caveats, serde_json::Error> {
    let value = serde_json::to_value(scope)?;
    let map: BTreeMap<String, Value> = value
        .as_object()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .collect();
    Ok(Caveats(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_scope_json() -> Value {
        json!({
            "allowedDisclosures": ["/emailDomain"],
            "allowedAudiences": ["https://app.example"],
            "credentialProfile": EMAIL_KEY_HELD_PROFILE,
            "credentialType": EMAIL_CREDENTIAL_VCT,
            "maxTtlSeconds": 120,
            "maxInvocations": 5
        })
    }

    #[test]
    fn parse_signing_scope_handles_ucan_indexed_and_empty_caveats() {
        let indexed = Caveats(BTreeMap::from([("0".to_string(), sample_scope_json())]));
        let parsed = parse_signing_scope_caveat(&indexed, &[]).unwrap();
        assert_eq!(parsed.max_invocations, 5);
        assert!(caveats_are_empty(&Caveats::default()));

        let ucan_empty = Caveats(BTreeMap::from([("0".to_string(), json!({}))]));
        assert!(caveats_are_empty(&ucan_empty));
        assert_eq!(
            parse_signing_scope_caveat(&ucan_empty, &[]).unwrap_err(),
            "tinycloud.signing/sign.kb-jwt requires explicit signing caveats"
        );

        let multi_indexed = Caveats(BTreeMap::from([
            ("0".to_string(), sample_scope_json()),
            ("1".to_string(), sample_scope_json()),
        ]));
        assert_eq!(
            parse_signing_scope_caveat(&multi_indexed, &[]).unwrap_err(),
            "malformed signing caveats"
        );

        let mut mixed_map: BTreeMap<String, Value> =
            serde_json::from_value(sample_scope_json()).unwrap();
        mixed_map.insert("0".to_string(), sample_scope_json());
        mixed_map.insert("extra".to_string(), json!(1));
        assert_eq!(
            parse_signing_scope_caveat(&Caveats(mixed_map), &[]).unwrap_err(),
            "malformed signing caveats"
        );
    }

    #[test]
    fn witness_audience_hardening_catches_userinfo_percent_dots_and_did_web_paths() {
        let configured = vec!["https://custom-witness.example:8443/v1".to_string()];
        assert!(is_witness_audience(
            "https://user:pass@witness.credentials.org.:443?foo=bar",
            &configured
        ));
        assert!(is_witness_audience(
            "https://witness%2ecredentials%2eorg#frag",
            &configured
        ));
        assert!(is_witness_audience(
            "https://custom-witness.example:8443?q=1",
            &configured
        ));
        assert!(is_witness_audience(
            "did:web:staging-witness.credentials.org:v1:rebind",
            &configured
        ));
        assert!(is_witness_audience(
            "did:web:issuer.credentials.org%3A8443:v1",
            &configured
        ));
        assert!(is_witness_audience(
            "did:web:custom-witness.example%3a8443:path",
            &configured
        ));
        assert!(!is_witness_audience("https://app.example", &configured));
        assert!(validate_canonical_https_origin("https://app.example/path").is_err());
        assert!(validate_canonical_https_origin("https://user@app.example").is_err());
        assert!(validate_canonical_https_origin("https://app.example.").is_err());
        assert!(validate_canonical_https_origin("https://app%2eexample").is_err());
        assert_eq!(
            validate_canonical_https_origin("https://app.example:8443").unwrap(),
            "https://app.example:8443"
        );
    }
}
