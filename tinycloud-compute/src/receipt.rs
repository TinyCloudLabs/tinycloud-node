//! Signed compute receipts (`ComputeReceipt/v1`) and per-app opaque space
//! aliases (`tcsa_<32 base32>`) for app-facing traffic.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Mutex;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::binding::validate_binding_id;
use crate::credential::{ed25519_did_key_from_bytes, parse_ed25519_did_key};
use crate::schema::canonicalize as canonicalize_json;

pub const SPACE_ALIAS_PREFIX: &str = "tcsa_";
pub const SPACE_ALIAS_SUFFIX_LEN: usize = 32;
pub const SPACE_ALIAS_LEN: usize = SPACE_ALIAS_PREFIX.len() + SPACE_ALIAS_SUFFIX_LEN;
pub const COMPUTE_RECEIPT_TYPE: &str = "xyz.tinycloud.compute/receipt/v1";
pub const COMPUTE_RECEIPT_SIGNING_DOMAIN: &str = "xyz.tinycloud.compute/ExecutionReceipt/v1";
const BASE32_LOWER: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptError {
    #[error("invalid opaque space alias: {0}")]
    InvalidSpaceAlias(String),
    #[error("invalid app invoke path: {0}")]
    InvalidInvokePath(String),
    #[error("alias store error: {0}")]
    AliasStore(String),
    #[error("receipt verification failed: {0}")]
    InvalidReceipt(String),
}

/// Validates and stores an opaque per-app space alias matching `^tcsa_[a-z2-7]{32}$`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpaqueSpaceAlias(String);

impl OpaqueSpaceAlias {
    pub fn parse(raw: &str) -> Result<Self, ReceiptError> {
        let Some(suffix) = raw.strip_prefix(SPACE_ALIAS_PREFIX) else {
            return Err(ReceiptError::InvalidSpaceAlias(
                "space alias must start with tcsa_".into(),
            ));
        };
        if suffix.len() != SPACE_ALIAS_SUFFIX_LEN
            || !suffix
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(ReceiptError::InvalidSpaceAlias(
                "space alias must match ^tcsa_[a-z2-7]{32}$".into(),
            ));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OpaqueSpaceAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for OpaqueSpaceAlias {
    type Err = ReceiptError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for OpaqueSpaceAlias {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OpaqueSpaceAlias {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// App-facing compute invoke path `<space_alias>/compute/bindings/<binding_id>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInvokePath {
    pub space_alias: OpaqueSpaceAlias,
    pub binding_id: String,
}

impl AppInvokePath {
    pub fn parse(path: &str) -> Result<Self, ReceiptError> {
        let trimmed = path.trim_start_matches('/');
        let mut parts = trimmed.split('/');
        let (Some(alias_raw), Some("compute"), Some("bindings"), Some(binding_id), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(ReceiptError::InvalidInvokePath(
                "expected <space_alias>/compute/bindings/<binding_id>".into(),
            ));
        };
        let space_alias = OpaqueSpaceAlias::parse(alias_raw)?;
        if !validate_binding_id(binding_id) {
            return Err(ReceiptError::InvalidInvokePath(
                "invalid binding_id in invoke path".into(),
            ));
        }
        Ok(Self {
            space_alias,
            binding_id: binding_id.to_string(),
        })
    }

    pub fn format(&self) -> String {
        format!("{}/compute/bindings/{}", self.space_alias, self.binding_id)
    }
}

/// Store resolving per-app opaque space aliases.
pub trait SpaceAliasStore: Send + Sync {
    fn get_or_create_alias(
        &self,
        space: &str,
        app_did: &str,
    ) -> Result<OpaqueSpaceAlias, ReceiptError>;

    fn resolve_alias(
        &self,
        alias: &OpaqueSpaceAlias,
        app_did: Option<&str>,
    ) -> Result<(String, String), ReceiptError>;
}

#[derive(Debug, Default)]
pub struct MemorySpaceAliasStore {
    by_pair: Mutex<BTreeMap<(String, String), OpaqueSpaceAlias>>,
    by_alias: Mutex<BTreeMap<OpaqueSpaceAlias, (String, String)>>,
}

impl MemorySpaceAliasStore {
    pub fn new() -> Self {
        Self::default()
    }
}

fn encode_base32_20(bytes: &[u8; 20]) -> String {
    let mut out = String::with_capacity(SPACE_ALIAS_SUFFIX_LEN);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(BASE32_LOWER[idx] as char);
        }
    }
    out
}

impl SpaceAliasStore for MemorySpaceAliasStore {
    fn get_or_create_alias(
        &self,
        space: &str,
        app_did: &str,
    ) -> Result<OpaqueSpaceAlias, ReceiptError> {
        if space.trim().is_empty() || app_did.trim().is_empty() {
            return Err(ReceiptError::AliasStore(
                "space and app_did must be non-empty".into(),
            ));
        }
        let mut pairs = self
            .by_pair
            .lock()
            .map_err(|_| ReceiptError::AliasStore("alias store lock poisoned".into()))?;
        let mut aliases = self
            .by_alias
            .lock()
            .map_err(|_| ReceiptError::AliasStore("alias store lock poisoned".into()))?;
        let key = (space.to_string(), app_did.to_string());
        if let Some(existing) = pairs.get(&key) {
            return Ok(existing.clone());
        }
        let mut raw = [0u8; 20];
        getrandom::fill(&mut raw)
            .map_err(|e| ReceiptError::AliasStore(format!("rng failed: {e}")))?;
        let alias =
            OpaqueSpaceAlias::parse(&format!("{SPACE_ALIAS_PREFIX}{}", encode_base32_20(&raw)))?;
        pairs.insert(key.clone(), alias.clone());
        aliases.insert(alias.clone(), key);
        Ok(alias)
    }

    fn resolve_alias(
        &self,
        alias: &OpaqueSpaceAlias,
        app_did: Option<&str>,
    ) -> Result<(String, String), ReceiptError> {
        let aliases = self
            .by_alias
            .lock()
            .map_err(|_| ReceiptError::AliasStore("alias store lock poisoned".into()))?;
        let (space, owner_app) = aliases
            .get(alias)
            .ok_or_else(|| ReceiptError::AliasStore("unknown space alias".into()))?;
        if let Some(expected) = app_did {
            if owner_app != expected {
                return Err(ReceiptError::AliasStore(
                    "space alias does not belong to app".into(),
                ));
            }
        }
        Ok((space.clone(), owner_app.clone()))
    }
}

/// App-facing compute execution receipt carrying only opaque space aliases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ComputeReceipt {
    #[serde(rename = "type")]
    pub receipt_type: String,
    pub space: OpaqueSpaceAlias,
    pub binding_id: String,
    pub function_cid: String,
    pub output_hash: String,
    pub issued_at: i64,
    pub node_did: String,
    pub signer_did: String,
    pub nonce: String,
}

impl ComputeReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        space: OpaqueSpaceAlias,
        binding_id: String,
        function_cid: String,
        output_hash: String,
        issued_at: i64,
        node_did: String,
        signer_did: String,
        nonce: String,
    ) -> Result<Self, ReceiptError> {
        if !validate_binding_id(&binding_id) {
            return Err(ReceiptError::InvalidReceipt("invalid binding_id".into()));
        }
        if function_cid.trim().is_empty()
            || output_hash.trim().is_empty()
            || node_did.trim().is_empty()
            || signer_did.trim().is_empty()
            || nonce.trim().is_empty()
        {
            return Err(ReceiptError::InvalidReceipt(
                "receipt fields must be non-empty".into(),
            ));
        }
        parse_ed25519_did_key(&signer_did).map_err(|_| {
            ReceiptError::InvalidReceipt("signer_did must be an Ed25519 did:key".into())
        })?;
        Ok(Self {
            receipt_type: COMPUTE_RECEIPT_TYPE.to_string(),
            space,
            binding_id,
            function_cid,
            output_hash,
            issued_at,
            node_did,
            signer_did,
            nonce,
        })
    }
}

/// Constructs domain-separated canonical signing bytes for a `ComputeReceipt`:
/// `COMPUTE_RECEIPT_SIGNING_DOMAIN || 0x00 || canonical_json(payload)`.
pub fn compute_receipt_signing_bytes(payload: &ComputeReceipt) -> Result<Vec<u8>, ReceiptError> {
    let raw = serde_json::to_vec(payload)
        .map_err(|e| ReceiptError::InvalidReceipt(format!("serialize receipt: {e}")))?;
    let canonical = canonicalize_json(&raw, 16 * 1024)
        .map_err(|e| ReceiptError::InvalidReceipt(format!("canonicalize receipt: {e}")))?;
    let mut out = Vec::with_capacity(COMPUTE_RECEIPT_SIGNING_DOMAIN.len() + 1 + canonical.len());
    out.extend_from_slice(COMPUTE_RECEIPT_SIGNING_DOMAIN.as_bytes());
    out.push(0x00);
    out.extend_from_slice(&canonical);
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedComputeReceipt {
    pub domain: String,
    pub payload: ComputeReceipt,
    pub signature: String,
}

impl SignedComputeReceipt {
    pub fn sign(payload: ComputeReceipt, signing_key: &SigningKey) -> Result<Self, ReceiptError> {
        if payload.receipt_type != COMPUTE_RECEIPT_TYPE {
            return Err(ReceiptError::InvalidReceipt(
                "unexpected compute receipt type".into(),
            ));
        }
        OpaqueSpaceAlias::parse(payload.space.as_str())?;
        let expected_signer_did =
            ed25519_did_key_from_bytes(&signing_key.verifying_key().to_bytes())
                .map_err(|e| ReceiptError::InvalidReceipt(e.to_string()))?;
        if payload.signer_did != expected_signer_did {
            return Err(ReceiptError::InvalidReceipt(
                "receipt signer_did does not match signing key".into(),
            ));
        }
        let bytes = compute_receipt_signing_bytes(&payload)?;
        let sig = signing_key.sign(&bytes);
        Ok(Self {
            domain: COMPUTE_RECEIPT_SIGNING_DOMAIN.to_string(),
            payload,
            signature: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        })
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ReceiptError> {
        if self.domain != COMPUTE_RECEIPT_SIGNING_DOMAIN {
            return Err(ReceiptError::InvalidReceipt(
                "unexpected compute receipt domain".into(),
            ));
        }
        if self.payload.receipt_type != COMPUTE_RECEIPT_TYPE {
            return Err(ReceiptError::InvalidReceipt(
                "unexpected compute receipt type".into(),
            ));
        }
        OpaqueSpaceAlias::parse(self.payload.space.as_str())?;
        let expected_signer_did = ed25519_did_key_from_bytes(&verifying_key.to_bytes())
            .map_err(|e| ReceiptError::InvalidReceipt(e.to_string()))?;
        if self.payload.signer_did != expected_signer_did {
            return Err(ReceiptError::InvalidReceipt(
                "receipt signer_did does not match verifying key".into(),
            ));
        }
        let bytes = compute_receipt_signing_bytes(&self.payload)?;
        let sig_raw = URL_SAFE_NO_PAD
            .decode(self.signature.as_bytes())
            .map_err(|_| {
                ReceiptError::InvalidReceipt("invalid receipt signature encoding".into())
            })?;
        let sig_arr: [u8; 64] = sig_raw
            .try_into()
            .map_err(|_| ReceiptError::InvalidReceipt("invalid signature length".into()))?;
        let signature = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify_strict(&bytes, &signature)
            .map_err(|_| ReceiptError::InvalidReceipt("receipt signature invalid".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_and_invoke_path_reject_raw_addresses() {
        let store = MemorySpaceAliasStore::new();
        let space = "0x1111111111111111111111111111111111111111";
        let alias_a = store
            .get_or_create_alias(space, "did:web:app-a.example")
            .unwrap();
        let alias_a2 = store
            .get_or_create_alias(space, "did:web:app-a.example")
            .unwrap();
        let alias_b = store
            .get_or_create_alias(space, "did:web:app-b.example")
            .unwrap();
        assert_eq!(alias_a, alias_a2);
        assert_ne!(alias_a, alias_b);
        assert!(OpaqueSpaceAlias::parse(space).is_err());

        let path = format!("{alias_a}/compute/bindings/verify.email");
        let parsed = AppInvokePath::parse(&path).unwrap();
        assert_eq!(parsed.format(), path);
        assert!(AppInvokePath::parse(&format!("{space}/compute/bindings/verify.email")).is_err());
    }

    #[test]
    fn receipt_signs_and_verifies_domain_separated_canonical_payload() {
        let signing_key = SigningKey::from_bytes(&[0x55; 32]);
        let verifying_key = signing_key.verifying_key();
        let signer_did = ed25519_did_key_from_bytes(&verifying_key.to_bytes()).unwrap();
        let store = MemorySpaceAliasStore::new();
        let alias = store
            .get_or_create_alias(
                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "did:web:app.example",
            )
            .unwrap();
        let payload = ComputeReceipt::new(
            alias.clone(),
            "email.domain".into(),
            "bafkreitestcid".into(),
            "deadbeef".into(),
            1_765_000_000,
            "did:key:z6MkNode".into(),
            signer_did.clone(),
            "nonce-1".into(),
        )
        .unwrap();
        let signed = SignedComputeReceipt::sign(payload.clone(), &signing_key).unwrap();
        assert_eq!(signed.domain, COMPUTE_RECEIPT_SIGNING_DOMAIN);
        signed.verify(&verifying_key).unwrap();

        let encoded = serde_json::to_string(&signed).unwrap();
        assert!(!encoded.contains("0xaaaa"));
        assert!(encoded.contains(alias.as_str()));

        // Raw unprefixed JSON signature must be rejected.
        let raw_json = serde_json::to_vec(&payload).unwrap();
        let raw_sig = signing_key.sign(&raw_json);
        let unprefixed = SignedComputeReceipt {
            domain: COMPUTE_RECEIPT_SIGNING_DOMAIN.to_string(),
            payload: payload.clone(),
            signature: URL_SAFE_NO_PAD.encode(raw_sig.to_bytes()),
        };
        assert!(unprefixed.verify(&verifying_key).is_err());

        // Wrong domain or wrong key must fail verification.
        let mut bad_domain = signed.clone();
        bad_domain.domain = "wrong.domain/v1".into();
        assert!(bad_domain.verify(&verifying_key).is_err());

        let other_key = SigningKey::from_bytes(&[0x66; 32]);
        assert!(signed.verify(&other_key.verifying_key()).is_err());
        assert!(ComputeReceipt::new(
            alias,
            "email.domain".into(),
            "bafkreitestcid".into(),
            "deadbeef".into(),
            1_765_000_000,
            "did:key:z6MkNode".into(),
            "did:key:notvalid".into(),
            "nonce-1".into(),
        )
        .is_err());
    }
}
