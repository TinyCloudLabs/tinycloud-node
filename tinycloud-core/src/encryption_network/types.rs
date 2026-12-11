//! Shared data shapes for the encryption module.

use serde::{Deserialize, Serialize};
use std::fmt;

use super::network_id::NetworkId;

pub const ALG_X25519_AES256GCM: &str = "x25519-aes256gcm/v1";
pub const ALG_X25519_HKDF_AES256GCM: &str = "x25519-hkdf-aes256gcm/v2";
/// Key wrap v3: hybrid X25519 + ML-KEM-768 (FIPS 203), HKDF-SHA256, AES-256-GCM.
pub const ALG_X25519_MLKEM768_HKDF_AES256GCM: &str = "x25519-mlkem768-hkdf-aes256gcm/v3";

/// `type` of a [`NetworkKeyAttestation`].
pub const NETWORK_KEY_ATTESTATION_TYPE: &str = "tinycloud.encryption.network-key-attestation/v1";
/// `type` of the ceremony transcript of a network with an ML-KEM-768 half.
pub const NETWORK_KEY_TRANSCRIPT_TYPE: &str = "tinycloud.encryption.network-key-transcript/v1";

/// A member node's signed statement of the public keys of a network, or of
/// one named key in it (`keyPath`). Clients
/// check it before sealing a v3 wrap: `publicKemKeyHash` must equal the
/// SHA-256 of `publicKemKey`, and `nodeSignature` must verify for `nodeId`
/// (an Ed25519 `did:key` that is a member of the network) over the canonical
/// JSON of this object without `nodeSignature`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkKeyAttestation {
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(rename = "networkId")]
    pub network_id: String,
    /// The named key's path; absent for the network key.
    #[serde(rename = "keyPath", default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(rename = "keyVersion")]
    pub key_version: i64,
    /// The key wrap format sealed to these keys.
    pub alg: String,
    /// Hex SHA-256 of the X25519 public key.
    #[serde(rename = "publicEncryptionKeyHash")]
    pub public_encryption_key_hash: String,
    /// Hex SHA-256 of the ML-KEM-768 encapsulation key.
    #[serde(rename = "publicKemKeyHash")]
    pub public_kem_key_hash: String,
    #[serde(rename = "nodeId")]
    pub node_id: String,
    /// Base64 Ed25519 signature by `nodeId`.
    #[serde(rename = "nodeSignature")]
    pub node_signature: String,
}

/// Lifecycle state of a network. V1 transitions: Pending → Generating → Active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkState {
    Pending,
    Generating,
    Active,
    Rotating,
    Revoked,
    Failed,
}

impl NetworkState {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkState::Pending => "pending",
            NetworkState::Generating => "generating",
            NetworkState::Active => "active",
            NetworkState::Rotating => "rotating",
            NetworkState::Revoked => "revoked",
            NetworkState::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => NetworkState::Pending,
            "generating" => NetworkState::Generating,
            "active" => NetworkState::Active,
            "rotating" => NetworkState::Rotating,
            "revoked" => NetworkState::Revoked,
            "failed" => NetworkState::Failed,
            _ => return None,
        })
    }
}

impl fmt::Display for NetworkState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identifies which KeyBackend produced and holds the network key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyBackendKind {
    /// Local one-of-one: private key sealed with the node DB key.
    LocalOneOfOne,
    /// DStack-derived key management.
    Dstack,
    /// Future threshold backend (not implemented in v1).
    Threshold,
}

impl KeyBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyBackendKind::LocalOneOfOne => "local-one-of-one",
            KeyBackendKind::Dstack => "dstack",
            KeyBackendKind::Threshold => "threshold",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "local-one-of-one" => KeyBackendKind::LocalOneOfOne,
            "dstack" => KeyBackendKind::Dstack,
            "threshold" => KeyBackendKind::Threshold,
            _ => return None,
        })
    }
}

/// Public network descriptor.
///
/// `members` are node DIDs participating in key custody. V1 has exactly one
/// member matching this node. `threshold` is preserved in the data shape so
/// callers can distinguish V1 from future threshold deployments at parse time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkMemberDescriptor {
    #[serde(rename = "nodeId")]
    pub node_id: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDescriptor {
    #[serde(rename = "networkId")]
    pub network_id: NetworkId,
    #[serde(rename = "ownerDid")]
    pub owner_did: String,
    pub name: String,
    pub members: Vec<NetworkMemberDescriptor>,
    pub threshold: Threshold,
    pub state: NetworkState,
    #[serde(rename = "publicEncryptionKey", with = "base64_bytes")]
    pub public_encryption_key: Vec<u8>,
    /// The ML-KEM-768 encapsulation key of the network's hybrid half, when it
    /// has one. Clients seal v3 (hybrid) wraps to it. Absent for a network
    /// without one, and then left out of the JSON.
    #[serde(
        rename = "publicKemKey",
        default,
        skip_serializing_if = "Option::is_none",
        with = "base64_bytes_opt"
    )]
    pub public_kem_key: Option<Vec<u8>>,
    /// Hex SHA-256 of `publicKemKey`, as recorded in the network's ceremony
    /// transcript. Present exactly when `publicKemKey` is.
    #[serde(
        rename = "publicKemKeyHash",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub public_kem_key_hash: Option<String>,
    /// The serving node's signed statement of both network public key hashes.
    /// Present exactly when `publicKemKey` is.
    #[serde(
        rename = "keyAttestation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub key_attestation: Option<NetworkKeyAttestation>,
    pub alg: String,
    #[serde(rename = "keyVersion")]
    pub key_version: i64,
    #[serde(rename = "keyBackend")]
    pub key_backend: KeyBackendKind,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Threshold {
    pub n: i32,
    pub t: i32,
}

impl Threshold {
    pub const fn one_of_one() -> Self {
        Self { n: 1, t: 1 }
    }
}

/// Inline encrypted envelope persisted alongside KV/SQL records.
///
/// Encryption shape (v1):
/// - `encryptedSymmetricKey` is the symmetric key sealed to the network public key.
/// - `ciphertext` is the AES-256-GCM payload (clients encrypt locally).
/// - `aad` is application-bound associated data; the node never reads it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineEnvelope {
    pub v: u32,
    #[serde(rename = "networkId")]
    pub network_id: NetworkId,
    pub alg: String,
    #[serde(rename = "keyVersion")]
    pub key_version: i64,
    #[serde(rename = "encryptedSymmetricKey", with = "base64_bytes")]
    pub encrypted_symmetric_key: Vec<u8>,
    #[serde(rename = "encryptedSymmetricKeyHash")]
    pub encrypted_symmetric_key_hash: String,
    #[serde(with = "base64_bytes")]
    pub ciphertext: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub aad: Vec<u8>,
    #[serde(default)]
    pub metadata: serde_json::Map<String, serde_json::Value>,
}

mod base64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(de)?;
        STANDARD
            .decode(s)
            .map_err(|err| serde::de::Error::custom(err.to_string()))
    }
}

mod base64_bytes_opt {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, ser: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => ser.serialize_str(&STANDARD.encode(bytes)),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(de)?
            .map(|s| {
                STANDARD
                    .decode(s)
                    .map_err(|err| serde::de::Error::custom(err.to_string()))
            })
            .transpose()
    }
}
