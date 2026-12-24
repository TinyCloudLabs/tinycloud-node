use crate::hash::Hash;
use crate::hlc::HlcStamp;
use crate::keys::public_key_to_did_key;
use crate::models::{host_head, host_log, peer_cursor};
use crate::types::Metadata;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libp2p::identity::{ed25519, Keypair, PublicKey};
use rand::{rngs::OsRng, RngCore};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Statement,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use time::OffsetDateTime;
use tinycloud_auth::ipld_core::cid::Cid;
use tinycloud_auth::resource::{Path, SpaceId};
use tinycloud_auth::share_email_evidence::did_key_public_key;

/// Outcome of attempting to apply one replicated KV receipt to local state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied { won_lww: bool },
    AlreadyApplied,
    DeferredClockAhead,
}

/// Decoded replicated KV mutation pulled from a peer's `host_log`.
#[derive(Clone, Debug)]
pub struct ReplicatedKvEntry {
    pub space: SpaceId,
    pub origin_host: String,
    pub origin_host_seq: i64,
    pub origin_entry_hash: [u8; 32],
    pub key: Path,
    pub stamp: HlcStamp,
    pub invocation_hash: Hash,
    pub invoker: String,
    pub issued_at: OffsetDateTime,
    pub op: ReplicatedKvOp,
}

#[derive(Clone, Debug)]
pub enum ReplicatedKvOp {
    Put {
        value: Hash,
        size: i64,
        generation: i64,
        metadata: Metadata,
    },
    Delete,
}

/// Deterministic epoch hash for locally materialized replicated commits.
pub fn replicated_epoch_hash(
    space: &SpaceId,
    origin_entry_hash: &[u8; 32],
    seq: i64,
    parents: &[Hash],
) -> Result<Hash, String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tinycloud-replicated-epoch-v1");
    let space_str = space.to_string();
    hasher.update(&(space_str.len() as u64).to_be_bytes());
    hasher.update(space_str.as_bytes());
    hasher.update(origin_entry_hash);
    hasher.update(&seq.to_be_bytes());
    for parent in parents {
        hasher.update(&Vec::<u8>::from(*parent));
    }
    hash_from_blake3_digest(hasher.finalize().as_bytes())
}

pub const HOST_LOG_KIND_RECEIPT: &str = "receipt";
pub const HOST_LOG_KIND_AUTH: &str = "auth";
pub const HOST_LOG_KIND_HOLD: &str = "hold";
/// A compute binding registered on the logging host
/// ([`ComputeBindingLogPayload`]).
pub const HOST_LOG_KIND_COMPUTE: &str = "compute";

const ENTRY_HASH_DOMAIN: &[u8] = b"tinycloud-host-log-entry-v1";
const HEAD_SIG_DOMAIN: &[u8] = b"tinycloud-host-head-v1";

/// Host identity and Ed25519 signing key used to sign per-space host log heads.
#[derive(Clone)]
pub struct HostSigner {
    host_did: String,
    signing_key: SigningKey,
}

impl fmt::Debug for HostSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostSigner")
            .field("host_did", &self.host_did)
            .finish_non_exhaustive()
    }
}

impl HostSigner {
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let verifying_bytes = signing_key.verifying_key().to_bytes();
        let ed_pk = ed25519::PublicKey::try_from_bytes(&verifying_bytes)
            .expect("ed25519 verifying key bytes are valid");
        let host_did = public_key_to_did_key(PublicKey::from(ed_pk));
        Self {
            host_did,
            signing_key,
        }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::from_signing_key(SigningKey::from_bytes(&seed))
    }

    pub fn from_libp2p_keypair(keypair: &Keypair) -> Option<Self> {
        let ed = keypair.clone().try_into_ed25519().ok()?;
        let raw = ed.to_bytes();
        let seed: [u8; 32] = raw[..32].try_into().ok()?;
        Some(Self::from_seed(seed))
    }

    pub fn ephemeral() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn host_did(&self) -> &str {
        &self.host_did
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign_head(&self, head: &UnsignedHostHead) -> Vec<u8> {
        self.signing_key
            .sign(&head.signing_bytes())
            .to_bytes()
            .to_vec()
    }

    pub fn build_head(
        &self,
        space: impl Into<String>,
        host_seq: i64,
        head_hash: [u8; 32],
        stamp: HlcStamp,
    ) -> HostHead {
        let unsigned = UnsignedHostHead {
            space: space.into(),
            host_did: self.host_did.clone(),
            host_seq,
            head_hash,
            stamp,
        };
        let sig = self.sign_head(&unsigned);
        HostHead {
            space: unsigned.space,
            host_did: unsigned.host_did,
            host_seq: unsigned.host_seq,
            head_hash: unsigned.head_hash,
            stamp: unsigned.stamp,
            sig,
        }
    }
}

/// Unsigned canonical fields covered by a host head signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedHostHead {
    pub space: String,
    pub host_did: String,
    pub host_seq: i64,
    pub head_hash: [u8; 32],
    pub stamp: HlcStamp,
}

impl UnsignedHostHead {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            HEAD_SIG_DOMAIN.len()
                + 16
                + self.space.len()
                + self.host_did.len()
                + 8
                + 32
                + 8
                + 4
                + 32,
        );
        buf.extend_from_slice(HEAD_SIG_DOMAIN);
        push_len_str(&mut buf, &self.space);
        push_len_str(&mut buf, &self.host_did);
        buf.extend_from_slice(&self.host_seq.to_be_bytes());
        buf.extend_from_slice(&self.head_hash);
        buf.extend_from_slice(&self.stamp.l.to_be_bytes());
        buf.extend_from_slice(&self.stamp.c.to_be_bytes());
        buf.extend_from_slice(&self.stamp.h);
        buf
    }
}

/// Signed head summarizing a host's append-only log for one space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHead {
    pub space: String,
    pub host_did: String,
    pub host_seq: i64,
    #[serde(with = "hex_bytes_32")]
    pub head_hash: [u8; 32],
    pub stamp: HlcStamp,
    #[serde(with = "hex_vec")]
    pub sig: Vec<u8>,
}

impl HostHead {
    pub fn unsigned(&self) -> UnsignedHostHead {
        UnsignedHostHead {
            space: self.space.clone(),
            host_did: self.host_did.clone(),
            host_seq: self.host_seq,
            head_hash: self.head_hash,
            stamp: self.stamp,
        }
    }

    pub fn from_model(model: host_head::Model) -> Result<Self, HostLogVerifyError> {
        let head_hash: [u8; 32] = model
            .head_hash
            .try_into()
            .map_err(|_| HostLogVerifyError::MalformedHash)?;
        let stamp_h: [u8; 32] = model
            .stamp_h
            .try_into()
            .map_err(|_| HostLogVerifyError::MalformedHash)?;
        let stamp_c =
            u32::try_from(model.stamp_c).map_err(|_| HostLogVerifyError::MalformedStampCounter)?;
        Ok(Self {
            space: model.space,
            host_did: model.host_did,
            host_seq: model.host_seq,
            head_hash,
            stamp: HlcStamp {
                l: model.stamp_l,
                c: stamp_c,
                h: stamp_h,
            },
            sig: model.sig,
        })
    }
}

/// One hash-chained entry in a host's space log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostLogEntry {
    pub space: String,
    pub host_did: String,
    pub host_seq: i64,
    #[serde(with = "hex_bytes_32")]
    pub prev_hash: [u8; 32],
    pub kind: String,
    pub stamp: HlcStamp,
    pub payload_json: String,
    #[serde(with = "hex_bytes_32")]
    pub entry_hash: [u8; 32],
}

impl HostLogEntry {
    pub fn from_model(model: host_log::Model) -> Result<Self, HostLogVerifyError> {
        let prev_hash: [u8; 32] = model
            .prev_hash
            .try_into()
            .map_err(|_| HostLogVerifyError::MalformedHash)?;
        let stamp_h: [u8; 32] = model
            .stamp_h
            .try_into()
            .map_err(|_| HostLogVerifyError::MalformedHash)?;
        let entry_hash: [u8; 32] = model
            .entry_hash
            .try_into()
            .map_err(|_| HostLogVerifyError::MalformedHash)?;
        let stamp_c =
            u32::try_from(model.stamp_c).map_err(|_| HostLogVerifyError::MalformedStampCounter)?;
        Ok(Self {
            space: model.space,
            host_did: model.host_did,
            host_seq: model.host_seq,
            prev_hash,
            kind: model.kind,
            stamp: HlcStamp {
                l: model.stamp_l,
                c: stamp_c,
                h: stamp_h,
            },
            payload_json: model.payload_json,
            entry_hash,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KvReceiptPayload {
    pub op: String,
    pub key: String,
    pub invocation_hash_hex: String,
    pub invoker: String,
    pub issued_at_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, String>>,
    pub origin_host: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthLogPayload {
    pub auth_kind: String,
    /// Content hash of the signed object's exact bytes. The bytes themselves
    /// stay in the (possibly encrypted) `delegation` / `revocation` tables and
    /// are served next to the log page; a puller checks them against this.
    pub object_id_hex: String,
    pub cid: String,
}

/// A compute binding as the logging host stored it. The binding root is
/// carried as its signed token, so a peer can check it without the auth
/// entry that also names it; the WebAssembly artifact is named by its CID
/// and pulled from the logging host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputeBindingLogPayload {
    pub binding_id: String,
    pub space_alias: String,
    pub function_cid: String,
    pub output_schema_hash_hex: String,
    pub manifest_json: String,
    pub binding_root_cid: String,
    pub binding_root: String,
    pub owner_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub artifact_size_bytes: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HoldLogPayload {
    pub origin_host: String,
    pub origin_host_seq: i64,
    pub origin_entry_hash_hex: String,
    pub subject_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub won_lww: Option<bool>,
}

#[derive(Debug, thiserror::Error)]
pub enum HostLogVerifyError {
    #[error("invalid host did:key: {0}")]
    InvalidHostDid(String),
    #[error("invalid Ed25519 signature on host head")]
    InvalidSignature,
    #[error("malformed 32-byte hash field")]
    MalformedHash,
    #[error("negative HLC counter field")]
    MalformedStampCounter,
    #[error("host log space mismatch: expected {expected}, got {actual}")]
    SpaceMismatch { expected: String, actual: String },
    #[error("host log signer DID mismatch: expected {expected}, got {actual}")]
    HostDidMismatch { expected: String, actual: String },
    #[error("non-contiguous host sequence: expected {expected}, got {actual}")]
    NonContiguousSeq { expected: i64, actual: i64 },
    #[error("broken prev_hash link at host_seq {host_seq}")]
    BrokenPrevHash { host_seq: i64 },
    #[error("entry_hash mismatch at host_seq {host_seq}")]
    EntryHashMismatch { host_seq: i64 },
    #[error("non-monotonic HLC stamp at host_seq {host_seq}")]
    RegressingStamp { host_seq: i64 },
    #[error("host head hash/seq does not cover pulled log entries")]
    HeadMismatch,
    #[error("non-empty host log page has no signed head")]
    MissingHead,
    #[error("no verified prev_hash anchor for host_seq {after_seq}")]
    MissingAnchor { after_seq: i64 },
    #[error("host log page does not start a new log: {0}")]
    NotRestarted(&'static str),
}

fn push_len_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

/// Deterministic tiebreaker hash for a KV mutation (`stamp.h`).
pub fn compute_kv_op_hash(
    space: &str,
    key: &str,
    op: &str,
    invocation_hash: &Hash,
    value_hash: Option<&Hash>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tinycloud-hlc-kv-op-v1");
    hasher.update(&(space.len() as u64).to_be_bytes());
    hasher.update(space.as_bytes());
    hasher.update(&(key.len() as u64).to_be_bytes());
    hasher.update(key.as_bytes());
    hasher.update(&(op.len() as u64).to_be_bytes());
    hasher.update(op.as_bytes());
    hasher.update(invocation_hash.as_ref());
    if let Some(vh) = value_hash {
        hasher.update(&[1]);
        hasher.update(vh.as_ref());
    } else {
        hasher.update(&[0]);
    }
    *hasher.finalize().as_bytes()
}

/// Deterministic tiebreaker hash for an auth event (`stamp.h`).
pub fn compute_auth_op_hash(space: &str, auth_kind: &str, object_hash: &Hash) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tinycloud-hlc-auth-op-v1");
    hasher.update(&(space.len() as u64).to_be_bytes());
    hasher.update(space.as_bytes());
    hasher.update(&(auth_kind.len() as u64).to_be_bytes());
    hasher.update(auth_kind.as_bytes());
    hasher.update(object_hash.as_ref());
    *hasher.finalize().as_bytes()
}

/// Deterministic tiebreaker hash for a compute binding entry (`stamp.h`).
pub fn compute_compute_binding_op_hash(
    space: &str,
    binding_id: &str,
    binding_root_cid: &str,
    updated_at: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tinycloud-hlc-compute-binding-op-v1");
    for part in [space, binding_id, binding_root_cid, updated_at] {
        hasher.update(&(part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Canonical `blake3` hash committing a host log entry to its chain position, stamp, and payload.
pub fn compute_entry_hash(
    space: &str,
    host_did: &str,
    host_seq: i64,
    prev_hash: &[u8; 32],
    kind: &str,
    stamp: &HlcStamp,
    payload_json: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ENTRY_HASH_DOMAIN);
    hasher.update(&(space.len() as u64).to_be_bytes());
    hasher.update(space.as_bytes());
    hasher.update(&(host_did.len() as u64).to_be_bytes());
    hasher.update(host_did.as_bytes());
    hasher.update(&host_seq.to_be_bytes());
    hasher.update(prev_hash);
    hasher.update(&(kind.len() as u64).to_be_bytes());
    hasher.update(kind.as_bytes());
    hasher.update(&stamp.l.to_be_bytes());
    hasher.update(&stamp.c.to_be_bytes());
    hasher.update(&stamp.h);
    hasher.update(&(payload_json.len() as u64).to_be_bytes());
    hasher.update(payload_json.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Offline Ed25519 verification of a signed `HostHead` against `head.host_did` (`did:key` only).
pub fn verify_host_head(head: &HostHead) -> Result<(), HostLogVerifyError> {
    let pk_bytes = did_key_public_key(&head.host_did)
        .map_err(|e| HostLogVerifyError::InvalidHostDid(e.to_string()))?;
    let verifying = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| HostLogVerifyError::InvalidHostDid("invalid Ed25519 key".to_string()))?;
    let signature =
        Signature::from_slice(&head.sig).map_err(|_| HostLogVerifyError::InvalidSignature)?;
    verifying
        .verify_strict(&head.unsigned().signing_bytes(), &signature)
        .map_err(|_| HostLogVerifyError::InvalidSignature)
}

/// Verify a pulled page of a peer's host log before anything in it is applied.
///
/// Every entry must be contiguous after `after_seq`, carry its canonical
/// `entry_hash`, link to the previous entry's hash (the first one to
/// `expected_prev_hash`, the last hash this node verified for that peer, or
/// the zero hash at the start of the log), and have non-decreasing stamps.
/// A non-empty page must come with a head signed by the peer whose
/// `host_seq`, `head_hash` and stamp are exactly those of the page's last
/// entry: as every entry hash commits to its predecessor, that one signature
/// covers the whole page.
pub fn verify_log_chain(
    expected_space: &str,
    expected_host_did: &str,
    after_seq: i64,
    expected_prev_hash: Option<[u8; 32]>,
    entries: &[HostLogEntry],
    head: Option<&HostHead>,
) -> Result<(), HostLogVerifyError> {
    let mut prev_hash = if after_seq == 0 {
        [0u8; 32]
    } else {
        match expected_prev_hash {
            Some(hash) => hash,
            None if entries.is_empty() => [0u8; 32],
            None => return Err(HostLogVerifyError::MissingAnchor { after_seq }),
        }
    };
    let mut prev_stamp: Option<(i64, u32)> = None;

    for (expected_seq, entry) in (after_seq + 1..).zip(entries.iter()) {
        if entry.space != expected_space {
            return Err(HostLogVerifyError::SpaceMismatch {
                expected: expected_space.to_string(),
                actual: entry.space.clone(),
            });
        }
        if !tinycloud_auth::identity::did_principal_matches(&entry.host_did, expected_host_did) {
            return Err(HostLogVerifyError::HostDidMismatch {
                expected: expected_host_did.to_string(),
                actual: entry.host_did.clone(),
            });
        }
        if entry.host_seq != expected_seq {
            return Err(HostLogVerifyError::NonContiguousSeq {
                expected: expected_seq,
                actual: entry.host_seq,
            });
        }
        if entry.prev_hash != prev_hash {
            return Err(HostLogVerifyError::BrokenPrevHash {
                host_seq: entry.host_seq,
            });
        }
        let recomputed = compute_entry_hash(
            &entry.space,
            &entry.host_did,
            entry.host_seq,
            &entry.prev_hash,
            &entry.kind,
            &entry.stamp,
            &entry.payload_json,
        );
        if recomputed != entry.entry_hash {
            return Err(HostLogVerifyError::EntryHashMismatch {
                host_seq: entry.host_seq,
            });
        }
        let cur_stamp = (entry.stamp.l, entry.stamp.c);
        if let Some(prev) = prev_stamp {
            if cur_stamp < prev {
                return Err(HostLogVerifyError::RegressingStamp {
                    host_seq: entry.host_seq,
                });
            }
        }
        prev_stamp = Some(cur_stamp);
        prev_hash = entry.entry_hash;
    }

    let Some(head) = head else {
        return if entries.is_empty() {
            Ok(())
        } else {
            Err(HostLogVerifyError::MissingHead)
        };
    };
    verify_host_head(head)?;
    if head.space != expected_space {
        return Err(HostLogVerifyError::SpaceMismatch {
            expected: expected_space.to_string(),
            actual: head.space.clone(),
        });
    }
    if !tinycloud_auth::identity::did_principal_matches(&head.host_did, expected_host_did) {
        return Err(HostLogVerifyError::HostDidMismatch {
            expected: expected_host_did.to_string(),
            actual: head.host_did.clone(),
        });
    }
    match entries.last() {
        Some(last) => {
            if head.host_seq != last.host_seq
                || head.head_hash != last.entry_hash
                || head.stamp != last.stamp
            {
                return Err(HostLogVerifyError::HeadMismatch);
            }
        }
        None => {
            if head.host_seq < after_seq {
                return Err(HostLogVerifyError::HeadMismatch);
            }
            if head.host_seq == after_seq
                && after_seq > 0
                && expected_prev_hash.is_some_and(|anchor| anchor != head.head_hash)
            {
                return Err(HostLogVerifyError::HeadMismatch);
            }
        }
    }

    Ok(())
}

/// Verify that `entries`, pulled from the start of a peer's log
/// (`after_seq = 0`) with the head the peer signed for them, are a log the
/// peer started again after the entry this node last verified from it
/// (`last_seq`, `last_hash`, stamped `last_stamp`).
///
/// The page must chain from the start of the log to its signed head, must
/// not contain the entry already verified at `last_seq`, and its head must
/// be stamped after that entry: an older head of the log already pulled, or
/// a replay of it, is refused.
pub fn verify_restarted_log(
    expected_space: &str,
    expected_host_did: &str,
    last_seq: i64,
    last_hash: [u8; 32],
    last_stamp: (i64, u32),
    entries: &[HostLogEntry],
    head: Option<&HostHead>,
) -> Result<(), HostLogVerifyError> {
    if last_seq <= 0 {
        return Err(HostLogVerifyError::NotRestarted("nothing was pulled yet"));
    }
    let Some(head) = head else {
        return Err(HostLogVerifyError::MissingHead);
    };
    if entries.is_empty() {
        return Err(HostLogVerifyError::NotRestarted("the log is empty"));
    }
    verify_log_chain(
        expected_space,
        expected_host_did,
        0,
        None,
        entries,
        Some(head),
    )?;
    if entries
        .iter()
        .any(|entry| entry.host_seq == last_seq && entry.entry_hash == last_hash)
    {
        return Err(HostLogVerifyError::NotRestarted(
            "the log still holds the entry already pulled",
        ));
    }
    if (head.stamp.l, head.stamp.c) <= last_stamp {
        return Err(HostLogVerifyError::NotRestarted(
            "the head is not newer than the entry already pulled",
        ));
    }
    Ok(())
}

#[cfg(test)]
fn build_postgres_append_cte(entries: &[HostLogEntry], head: &HostHead) -> Statement {
    let mut values: Vec<sea_orm::Value> = Vec::with_capacity(entries.len() * 10 + 8);
    let mut row_placeholders: Vec<String> = Vec::with_capacity(entries.len());
    let mut param = 1usize;

    for entry in entries {
        let (stamp_l, stamp_c, stamp_h_vec) = entry.stamp.to_db_tuple();
        row_placeholders.push(format!(
            "(${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${})",
            param,
            param + 1,
            param + 2,
            param + 3,
            param + 4,
            param + 5,
            param + 6,
            param + 7,
            param + 8,
            param + 9
        ));
        param += 10;
        values.push(entry.space.clone().into());
        values.push(entry.host_did.clone().into());
        values.push(entry.host_seq.into());
        values.push(entry.prev_hash.to_vec().into());
        values.push(entry.kind.clone().into());
        values.push(stamp_l.into());
        values.push(stamp_c.into());
        values.push(stamp_h_vec.into());
        values.push(entry.payload_json.clone().into());
        values.push(entry.entry_hash.to_vec().into());
    }

    let head_placeholders = format!(
        "(${}, ${}, ${}, ${}, ${}, ${}, ${}, ${})",
        param,
        param + 1,
        param + 2,
        param + 3,
        param + 4,
        param + 5,
        param + 6,
        param + 7
    );
    let (head_stamp_l, head_stamp_c, head_stamp_h_vec) = head.stamp.to_db_tuple();
    values.push(head.space.clone().into());
    values.push(head.host_did.clone().into());
    values.push(head.host_seq.into());
    values.push(head.head_hash.to_vec().into());
    values.push(head_stamp_l.into());
    values.push(head_stamp_c.into());
    values.push(head_stamp_h_vec.into());
    values.push(head.sig.clone().into());

    let sql = format!(
        "WITH inserted_log AS (\
            INSERT INTO \"host_log\" (\
                \"space\", \"host_did\", \"host_seq\", \"prev_hash\", \"kind\", \
                \"stamp_l\", \"stamp_c\", \"stamp_h\", \"payload_json\", \"entry_hash\"\
            ) VALUES {}\
        ) \
        INSERT INTO \"host_head\" (\
            \"space\", \"host_did\", \"host_seq\", \"head_hash\", \
            \"stamp_l\", \"stamp_c\", \"stamp_h\", \"sig\"\
        ) VALUES {} \
        ON CONFLICT (\"space\", \"host_did\") DO UPDATE SET \
            \"host_seq\" = EXCLUDED.\"host_seq\", \
            \"head_hash\" = EXCLUDED.\"head_hash\", \
            \"stamp_l\" = EXCLUDED.\"stamp_l\", \
            \"stamp_c\" = EXCLUDED.\"stamp_c\", \
            \"stamp_h\" = EXCLUDED.\"stamp_h\", \
            \"sig\" = EXCLUDED.\"sig\"",
        row_placeholders.join(", "),
        head_placeholders
    );
    Statement::from_sql_and_values(DbBackend::Postgres, sql, values)
}

fn build_postgres_batch_append_cte(entries: &[HostLogEntry], heads: &[HostHead]) -> Statement {
    let mut spaces = Vec::with_capacity(entries.len());
    let mut host_dids = Vec::with_capacity(entries.len());
    let mut host_seqs = Vec::with_capacity(entries.len());
    let mut prev_hashes = Vec::with_capacity(entries.len());
    let mut kinds = Vec::with_capacity(entries.len());
    let mut stamp_ls = Vec::with_capacity(entries.len());
    let mut stamp_cs = Vec::with_capacity(entries.len());
    let mut stamp_hs = Vec::with_capacity(entries.len());
    let mut payload_jsons = Vec::with_capacity(entries.len());
    let mut entry_hashes = Vec::with_capacity(entries.len());
    for entry in entries {
        let (sl, sc, sh) = entry.stamp.to_db_tuple();
        spaces.push(entry.space.clone().into());
        host_dids.push(entry.host_did.clone().into());
        host_seqs.push(entry.host_seq.into());
        prev_hashes.push(entry.prev_hash.to_vec().into());
        kinds.push(entry.kind.clone().into());
        stamp_ls.push(sl.into());
        stamp_cs.push(sc.into());
        stamp_hs.push(sh.into());
        payload_jsons.push(entry.payload_json.clone().into());
        entry_hashes.push(entry.entry_hash.to_vec().into());
    }

    let mut head_spaces = Vec::with_capacity(heads.len());
    let mut head_host_dids = Vec::with_capacity(heads.len());
    let mut head_seqs = Vec::with_capacity(heads.len());
    let mut head_hashes = Vec::with_capacity(heads.len());
    let mut head_stamp_ls = Vec::with_capacity(heads.len());
    let mut head_stamp_cs = Vec::with_capacity(heads.len());
    let mut head_stamp_hs = Vec::with_capacity(heads.len());
    let mut head_sigs = Vec::with_capacity(heads.len());
    for head in heads {
        let (sl, sc, sh) = head.stamp.to_db_tuple();
        head_spaces.push(head.space.clone().into());
        head_host_dids.push(head.host_did.clone().into());
        head_seqs.push(head.host_seq.into());
        head_hashes.push(head.head_hash.to_vec().into());
        head_stamp_ls.push(sl.into());
        head_stamp_cs.push(sc.into());
        head_stamp_hs.push(sh.into());
        head_sigs.push(head.sig.clone().into());
    }

    use sea_orm::sea_query::ArrayType;
    use sea_orm::Value;
    let arr = |ty: ArrayType, v: Vec<Value>| Value::Array(ty, Some(Box::new(v)));
    let sql = "WITH inserted_log AS (\
            INSERT INTO \"host_log\" (\
                \"space\", \"host_did\", \"host_seq\", \"prev_hash\", \"kind\", \
                \"stamp_l\", \"stamp_c\", \"stamp_h\", \"payload_json\", \"entry_hash\"\
            ) SELECT * FROM UNNEST(\
                $1::text[], $2::text[], $3::bigint[], $4::bytea[], $5::text[], \
                $6::bigint[], $7::int4[], $8::bytea[], $9::text[], $10::bytea[]\
            )\
        ) \
        INSERT INTO \"host_head\" (\
            \"space\", \"host_did\", \"host_seq\", \"head_hash\", \
            \"stamp_l\", \"stamp_c\", \"stamp_h\", \"sig\"\
        ) SELECT * FROM UNNEST(\
            $11::text[], $12::text[], $13::bigint[], $14::bytea[], \
            $15::bigint[], $16::int4[], $17::bytea[], $18::bytea[]\
        ) \
        ORDER BY 1, 2 \
        ON CONFLICT (\"space\", \"host_did\") DO UPDATE SET \
            \"host_seq\" = EXCLUDED.\"host_seq\", \
            \"head_hash\" = EXCLUDED.\"head_hash\", \
            \"stamp_l\" = EXCLUDED.\"stamp_l\", \
            \"stamp_c\" = EXCLUDED.\"stamp_c\", \
            \"stamp_h\" = EXCLUDED.\"stamp_h\", \
            \"sig\" = EXCLUDED.\"sig\"";
    Statement::from_sql_and_values(
        DbBackend::Postgres,
        sql,
        [
            arr(ArrayType::String, spaces),
            arr(ArrayType::String, host_dids),
            arr(ArrayType::BigInt, host_seqs),
            arr(ArrayType::Bytes, prev_hashes),
            arr(ArrayType::String, kinds),
            arr(ArrayType::BigInt, stamp_ls),
            arr(ArrayType::Int, stamp_cs),
            arr(ArrayType::Bytes, stamp_hs),
            arr(ArrayType::String, payload_jsons),
            arr(ArrayType::Bytes, entry_hashes),
            arr(ArrayType::String, head_spaces),
            arr(ArrayType::String, head_host_dids),
            arr(ArrayType::BigInt, head_seqs),
            arr(ArrayType::Bytes, head_hashes),
            arr(ArrayType::BigInt, head_stamp_ls),
            arr(ArrayType::Int, head_stamp_cs),
            arr(ArrayType::Bytes, head_stamp_hs),
            arr(ArrayType::Bytes, head_sigs),
        ],
    )
}

/// Append one entry to `host_log` and atomically advance & re-sign `host_head` for `(space, host_did)`.
pub async fn append_host_log_entry<C: ConnectionTrait>(
    db: &C,
    signer: &HostSigner,
    space: &str,
    kind: &str,
    stamp: HlcStamp,
    payload_json: String,
) -> Result<(HostLogEntry, HostHead), DbErr> {
    let mut results = append_host_log_entries(
        db,
        signer,
        vec![(space.to_string(), kind, stamp, payload_json)],
    )
    .await?;
    results
        .pop()
        .ok_or_else(|| DbErr::Custom("host_log batch returned no result".to_string()))
}

/// Append zero or more entries grouped per space, keeping SQL overhead to 2 round trips total on PostgreSQL.
pub async fn append_host_log_entries<C: ConnectionTrait, K: AsRef<str>>(
    db: &C,
    signer: &HostSigner,
    entries: Vec<(String, K, HlcStamp, String)>,
) -> Result<Vec<(HostLogEntry, HostHead)>, DbErr> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    type IndexedHostLogItem = (usize, String, HlcStamp, String);
    type SpaceHostLogGroup = (String, Vec<IndexedHostLogItem>);

    let total = entries.len();
    let mut grouped: Vec<SpaceHostLogGroup> = Vec::new();
    for (idx, (space, kind, stamp, payload_json)) in entries.into_iter().enumerate() {
        let kind_owned = kind.as_ref().to_string();
        if let Some((_, items)) = grouped.iter_mut().find(|(s, _)| s == &space) {
            items.push((idx, kind_owned, stamp, payload_json));
        } else {
            grouped.push((space, vec![(idx, kind_owned, stamp, payload_json)]));
        }
    }

    let host_did = signer.host_did();
    let backend = db.get_database_backend();
    let mut ordered_results: Vec<Option<(HostLogEntry, HostHead)>> = vec![None; total];

    if backend == DbBackend::Postgres {
        let space_ids: Vec<String> = grouped.iter().map(|(space, _)| space.clone()).collect();
        let current_heads: std::collections::HashMap<String, host_head::Model> =
            host_head::Entity::find()
                .filter(host_head::Column::HostDid.eq(host_did))
                .filter(host_head::Column::Space.is_in(space_ids))
                .all(db)
                .await?
                .into_iter()
                .map(|head| (head.space.clone(), head))
                .collect();

        let mut all_entries: Vec<HostLogEntry> = Vec::with_capacity(total);
        let mut all_heads: Vec<HostHead> = Vec::with_capacity(grouped.len());
        let mut per_group_results: Vec<(Vec<usize>, Vec<HostLogEntry>, HostHead)> =
            Vec::with_capacity(grouped.len());

        for (space, items) in grouped {
            let (mut prev_seq, mut prev_hash) = match current_heads.get(&space) {
                Some(head) => {
                    let hash: [u8; 32] = head.head_hash.as_slice().try_into().map_err(|_| {
                        DbErr::Custom("corrupt host_head head_hash length".to_string())
                    })?;
                    (head.host_seq, hash)
                }
                None => (0, [0u8; 32]),
            };

            let mut space_entries = Vec::with_capacity(items.len());
            let mut indices = Vec::with_capacity(items.len());
            let mut last_stamp: Option<HlcStamp> = None;

            for (idx, kind, stamp, payload_json) in items {
                let host_seq = prev_seq + 1;
                let entry_hash = compute_entry_hash(
                    &space,
                    host_did,
                    host_seq,
                    &prev_hash,
                    &kind,
                    &stamp,
                    &payload_json,
                );
                let entry = HostLogEntry {
                    space: space.clone(),
                    host_did: host_did.to_string(),
                    host_seq,
                    prev_hash,
                    kind,
                    stamp,
                    payload_json,
                    entry_hash,
                };
                all_entries.push(entry.clone());
                space_entries.push(entry);
                indices.push(idx);
                prev_seq = host_seq;
                prev_hash = entry_hash;
                last_stamp = Some(stamp);
            }

            let tip_stamp = last_stamp
                .ok_or_else(|| DbErr::Custom("host_log batch group had no entries".to_string()))?;
            let signed_head = signer.build_head(&space, prev_seq, prev_hash, tip_stamp);
            all_heads.push(signed_head.clone());
            per_group_results.push((indices, space_entries, signed_head));
        }

        all_heads.sort_by(|a, b| {
            a.space
                .cmp(&b.space)
                .then_with(|| a.host_did.cmp(&b.host_did))
        });
        db.execute(build_postgres_batch_append_cte(&all_entries, &all_heads))
            .await?;

        for (indices, space_entries, signed_head) in per_group_results {
            for (idx, entry) in indices.into_iter().zip(space_entries) {
                ordered_results[idx] = Some((entry, signed_head.clone()));
            }
        }
        return Ok(ordered_results.into_iter().flatten().collect());
    }

    for (space, items) in grouped {
        let current = host_head::Entity::find()
            .filter(host_head::Column::Space.eq(&space))
            .filter(host_head::Column::HostDid.eq(host_did))
            .one(db)
            .await?;

        let (mut prev_seq, mut prev_hash) = match current {
            Some(head) => {
                let hash: [u8; 32] = head
                    .head_hash
                    .try_into()
                    .map_err(|_| DbErr::Custom("corrupt host_head head_hash length".to_string()))?;
                (head.host_seq, hash)
            }
            None => (0, [0u8; 32]),
        };

        let mut space_entries = Vec::with_capacity(items.len());
        let mut indices = Vec::with_capacity(items.len());
        let mut last_stamp: Option<HlcStamp> = None;

        for (idx, kind, stamp, payload_json) in items {
            let host_seq = prev_seq + 1;
            let entry_hash = compute_entry_hash(
                &space,
                host_did,
                host_seq,
                &prev_hash,
                &kind,
                &stamp,
                &payload_json,
            );
            space_entries.push(HostLogEntry {
                space: space.clone(),
                host_did: host_did.to_string(),
                host_seq,
                prev_hash,
                kind,
                stamp,
                payload_json,
                entry_hash,
            });
            indices.push(idx);
            prev_seq = host_seq;
            prev_hash = entry_hash;
            last_stamp = Some(stamp);
        }

        let tip_stamp = last_stamp
            .ok_or_else(|| DbErr::Custom("host_log batch group had no entries".to_string()))?;
        let signed_head = signer.build_head(&space, prev_seq, prev_hash, tip_stamp);

        let log_models: Vec<host_log::ActiveModel> = space_entries
            .iter()
            .map(|entry| {
                let (stamp_l, stamp_c, stamp_h_vec) = entry.stamp.to_db_tuple();
                host_log::ActiveModel::from(host_log::Model {
                    space: entry.space.clone(),
                    host_did: entry.host_did.clone(),
                    host_seq: entry.host_seq,
                    prev_hash: entry.prev_hash.to_vec(),
                    kind: entry.kind.clone(),
                    stamp_l,
                    stamp_c,
                    stamp_h: stamp_h_vec,
                    payload_json: entry.payload_json.clone(),
                    entry_hash: entry.entry_hash.to_vec(),
                })
            })
            .collect();
        host_log::Entity::insert_many(log_models).exec(db).await?;

        let (head_stamp_l, head_stamp_c, head_stamp_h_vec) = signed_head.stamp.to_db_tuple();
        let head_model = host_head::Model {
            space: space.clone(),
            host_did: host_did.to_string(),
            host_seq: signed_head.host_seq,
            head_hash: signed_head.head_hash.to_vec(),
            stamp_l: head_stamp_l,
            stamp_c: head_stamp_c,
            stamp_h: head_stamp_h_vec,
            sig: signed_head.sig.clone(),
        };
        host_head::Entity::insert(host_head::ActiveModel::from(head_model))
            .on_conflict(
                OnConflict::columns([host_head::Column::Space, host_head::Column::HostDid])
                    .update_columns([
                        host_head::Column::HostSeq,
                        host_head::Column::HeadHash,
                        host_head::Column::StampL,
                        host_head::Column::StampC,
                        host_head::Column::StampH,
                        host_head::Column::Sig,
                    ])
                    .to_owned(),
            )
            .exec(db)
            .await?;

        for (idx, entry) in indices.into_iter().zip(space_entries) {
            ordered_results[idx] = Some((entry, signed_head.clone()));
        }
    }

    Ok(ordered_results.into_iter().flatten().collect())
}

pub async fn load_host_head<C: ConnectionTrait>(
    db: &C,
    space: &str,
    host_did: &str,
) -> Result<Option<HostHead>, DbErr> {
    let row = host_head::Entity::find()
        .filter(host_head::Column::Space.eq(space))
        .filter(host_head::Column::HostDid.eq(host_did))
        .one(db)
        .await?;
    row.map(HostHead::from_model)
        .transpose()
        .map_err(|e| DbErr::Custom(e.to_string()))
}

pub async fn load_host_log_since<C: ConnectionTrait>(
    db: &C,
    space: &str,
    host_did: &str,
    after_seq: i64,
    limit: u64,
) -> Result<Vec<HostLogEntry>, DbErr> {
    let rows = host_log::Entity::find()
        .filter(host_log::Column::Space.eq(space))
        .filter(host_log::Column::HostDid.eq(host_did))
        .filter(host_log::Column::HostSeq.gt(after_seq))
        .order_by_asc(host_log::Column::HostSeq)
        .limit(limit)
        .all(db)
        .await?;
    rows.into_iter()
        .map(HostLogEntry::from_model)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DbErr::Custom(e.to_string()))
}

pub async fn list_host_heads<C: ConnectionTrait>(
    db: &C,
    space: Option<&str>,
) -> Result<Vec<HostHead>, DbErr> {
    let mut query = host_head::Entity::find();
    if let Some(space) = space {
        query = query.filter(host_head::Column::Space.eq(space));
    }
    let rows = query
        .order_by_asc(host_head::Column::Space)
        .order_by_asc(host_head::Column::HostDid)
        .all(db)
        .await?;
    rows.into_iter()
        .map(HostHead::from_model)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DbErr::Custom(e.to_string()))
}

pub async fn list_peer_cursors<C: ConnectionTrait>(
    db: &C,
    space: Option<&str>,
) -> Result<Vec<peer_cursor::Model>, DbErr> {
    let mut query = peer_cursor::Entity::find();
    if let Some(space) = space {
        query = query.filter(peer_cursor::Column::Space.eq(space));
    }
    query
        .order_by_asc(peer_cursor::Column::Space)
        .order_by_asc(peer_cursor::Column::PeerDid)
        .all(db)
        .await
}

pub async fn upsert_peer_cursor<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    peer_url: &str,
    last_host_seq: i64,
    last_entry_hash: Option<[u8; 32]>,
) -> Result<(), DbErr> {
    upsert_peer_cursor_at(
        db,
        space,
        peer_did,
        peer_url,
        last_host_seq,
        last_entry_hash,
        None,
    )
    .await
}

/// [`upsert_peer_cursor`] that also records the HLC stamp (`l`, `c`) of the
/// entry at `last_host_seq`.
pub async fn upsert_peer_cursor_at<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    peer_url: &str,
    last_host_seq: i64,
    last_entry_hash: Option<[u8; 32]>,
    last_stamp: Option<(i64, u32)>,
) -> Result<(), DbErr> {
    let model = peer_cursor::Model {
        space: space.to_string(),
        peer_did: peer_did.to_string(),
        peer_url: peer_url.to_string(),
        last_host_seq,
        updated_at: OffsetDateTime::now_utc(),
        last_entry_hash: last_entry_hash.map(|hash| hash.to_vec()),
        last_stamp_l: last_stamp.map(|(l, _)| l),
        last_stamp_c: last_stamp.map(|(_, c)| i64::from(c)),
    };
    peer_cursor::Entity::insert(peer_cursor::ActiveModel::from(model))
        .on_conflict(
            OnConflict::columns([peer_cursor::Column::Space, peer_cursor::Column::PeerDid])
                .update_columns([
                    peer_cursor::Column::PeerUrl,
                    peer_cursor::Column::LastHostSeq,
                    peer_cursor::Column::UpdatedAt,
                    peer_cursor::Column::LastEntryHash,
                    peer_cursor::Column::LastStampL,
                    peer_cursor::Column::LastStampC,
                ])
                .to_owned(),
        )
        .exec(db)
        .await?;
    Ok(())
}

/// Lowest `host_seq` still stored for `(space, host_did)`, `None` for an
/// empty log. Entries below it were pruned.
pub async fn oldest_host_log_seq<C: ConnectionTrait>(
    db: &C,
    space: &str,
    host_did: &str,
) -> Result<Option<i64>, DbErr> {
    host_log::Entity::find()
        .select_only()
        .column(host_log::Column::HostSeq)
        .filter(host_log::Column::Space.eq(space))
        .filter(host_log::Column::HostDid.eq(host_did))
        .order_by_asc(host_log::Column::HostSeq)
        .into_tuple::<i64>()
        .one(db)
        .await
}

/// Delete host log entries stamped before `older_than_ms`, always keeping the
/// newest entry of each `(space, host_did)` log (the one its signed head
/// names), so a log is never emptied and its chain can still be extended.
/// Returns the number of entries removed.
pub async fn prune_host_log<C: ConnectionTrait>(db: &C, older_than_ms: i64) -> Result<u64, DbErr> {
    let backend = db.get_database_backend();
    let placeholder = match backend {
        DbBackend::Postgres => "$1",
        _ => "?",
    };
    let sql = format!(
        "DELETE FROM host_log WHERE stamp_l < {placeholder} AND host_seq < (\
            SELECT h.host_seq FROM host_head h \
            WHERE h.space = host_log.space AND h.host_did = host_log.host_did)"
    );
    Ok(db
        .execute(Statement::from_sql_and_values(
            backend,
            sql,
            [older_than_ms.into()],
        ))
        .await?
        .rows_affected())
}

/// Convert a 32-byte blake3 digest into a canonical multihash [`Hash`].
pub fn hash_from_blake3_digest(digest: &[u8; 32]) -> Result<Hash, String> {
    let mut multihash = Vec::with_capacity(34);
    multihash.push(0x1e);
    multihash.push(0x20);
    multihash.extend_from_slice(digest);
    Hash::try_from(multihash).map_err(|e| e.to_string())
}

/// Raw 32-byte BLAKE3 digest of `data`.
pub fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Mint a short-lived Ed25519 `did:key` UCAN bearer token addressed to `audience_did`
/// authorizing peer replication reads for `space`.
///
/// The token is built and signed through the same typed UCAN payload the
/// node's request guard decodes, so the wire format cannot drift from it.
pub fn sign_peer_pull_ucan(
    signer: &HostSigner,
    audience_did: &str,
    space: &SpaceId,
    ttl_seconds: i64,
) -> Result<String, String> {
    sign_peer_ucan(
        signer,
        audience_did,
        space,
        PEER_PULL_ABILITY,
        ttl_seconds,
        None,
    )
}

/// The ability a token needs to read a space's log and blobs from a peer.
pub const PEER_PULL_ABILITY: &str = "tinycloud.space/host";
/// The ability of a registration token. It reads nothing.
pub const PEER_REGISTER_ABILITY: &str = "tinycloud.peer/register";
/// The ability of the token that answers a registration. It reads nothing.
pub const PEER_ANSWER_ABILITY: &str = "tinycloud.peer/answer";
/// `type` of the fact in a registration token.
pub const PEER_REGISTRATION_FACT: &str = "tinycloud.peer.register/v1";
/// `type` of the fact in the token that answers a registration.
pub const PEER_ANSWER_FACT: &str = "tinycloud.peer.answer/v1";

/// The token a node registers with at `audience_did` for `space`. Its fact
/// carries the address the node can be reached at (`url`) and the address it
/// sends the registration to (`to`), which must be the audience's own.
pub fn sign_peer_registration_ucan(
    signer: &HostSigner,
    audience_did: &str,
    space: &SpaceId,
    url: Option<&str>,
    to: &str,
    ttl_seconds: i64,
) -> Result<String, String> {
    let fact = serde_json::json!({ "type": PEER_REGISTRATION_FACT, "url": url, "to": to });
    sign_peer_ucan(
        signer,
        audience_did,
        space,
        PEER_REGISTER_ABILITY,
        ttl_seconds,
        Some(vec![fact]),
    )
}

/// The token a node answers a registration with. Its fact names that
/// registration by the digest of its token, so it answers no other one.
pub fn sign_peer_answer_ucan(
    signer: &HostSigner,
    audience_did: &str,
    space: &SpaceId,
    registration: &str,
    status: &str,
    ttl_seconds: i64,
) -> Result<String, String> {
    let fact = serde_json::json!({
        "type": PEER_ANSWER_FACT,
        "registration": peer_registration_digest(registration),
        "status": status,
    });
    sign_peer_ucan(
        signer,
        audience_did,
        space,
        PEER_ANSWER_ABILITY,
        ttl_seconds,
        Some(vec![fact]),
    )
}

/// How [`sign_peer_answer_ucan`] names a registration token.
pub fn peer_registration_digest(token: &str) -> String {
    hex::encode(blake3_bytes(token.as_bytes()))
}

/// The nonce of every host link, so that signing the same link again gives
/// the same bytes. A link is a stored grant, never a request.
pub const HOST_LINK_NONCE: &str = "tinycloud.host.link/v1";
/// End of a link whose approval has none (2100-01-01); UCANs need one.
const HOST_LINK_NO_EXPIRY: i64 = 4_102_444_800;

/// Pass the owner's approval for a node's per-space key on to the node's own
/// DID. The SDK has an owner approve the key a node hands out for that space
/// (`/peer/generate/<space>`), while peers know the node by its own DID;
/// `space_key` signs that both are the same node. `approval` is the CID of
/// the owner's approval, and revoking that ends the link too.
pub fn sign_host_link_ucan(
    space_key: &HostSigner,
    node_did: &str,
    space: &SpaceId,
    approval: Cid,
    not_before: Option<i64>,
    expiry: Option<i64>,
) -> Result<String, String> {
    sign_host_ucan(
        space_key,
        node_did,
        space,
        PEER_PULL_ABILITY,
        not_before,
        expiry.unwrap_or(HOST_LINK_NO_EXPIRY),
        HOST_LINK_NONCE.to_string(),
        None,
        vec![approval],
    )
}

fn sign_peer_ucan(
    signer: &HostSigner,
    audience_did: &str,
    space: &SpaceId,
    ability: &str,
    ttl_seconds: i64,
    facts: Option<Vec<serde_json::Value>>,
) -> Result<String, String> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    sign_host_ucan(
        signer,
        audience_did,
        space,
        ability,
        Some(now - 5),
        now + ttl_seconds.max(10),
        format!("{now}-{}", uuid::Uuid::new_v4()),
        facts,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_host_ucan(
    signer: &HostSigner,
    audience_did: &str,
    space: &SpaceId,
    ability: &str,
    not_before: Option<i64>,
    expiration: i64,
    nonce: String,
    facts: Option<Vec<serde_json::Value>>,
    proof: Vec<Cid>,
) -> Result<String, String> {
    use tinycloud_auth::{
        siwe_recap::Ability,
        ssi::{
            claims::jwt::NumericDate,
            jwk::{Algorithm, Base64urlUInt, OctetParams, Params, JWK},
            ucan::Payload,
        },
        ucan_capabilities_object::Capabilities,
    };

    let mut capabilities = Capabilities::<serde_json::Value>::new();
    capabilities.with_action(
        format!("{space}/space")
            .parse()
            .map_err(|e| format!("invalid peer pull resource: {e}"))?,
        ability
            .parse::<Ability>()
            .map_err(|e| format!("invalid peer pull ability: {e}"))?,
        [BTreeMap::<String, serde_json::Value>::new()],
    );
    let host_did = signer.host_did();
    let verification_method = format!("{host_did}#{}", host_did.trim_start_matches("did:key:"));
    let payload = Payload::<serde_json::Value> {
        issuer: verification_method
            .parse()
            .map_err(|e| format!("invalid peer pull issuer: {e}"))?,
        audience: audience_did
            .parse()
            .map_err(|e| format!("invalid peer pull audience: {e}"))?,
        not_before: not_before
            .map(|start| NumericDate::try_from_seconds(start as f64))
            .transpose()
            .map_err(|e| e.to_string())?,
        expiration: NumericDate::try_from_seconds(expiration as f64).map_err(|e| e.to_string())?,
        nonce: Some(nonce),
        facts,
        proof,
        attenuation: capabilities,
    };
    let jwk = JWK::from(Params::OKP(OctetParams {
        curve: "Ed25519".into(),
        public_key: Base64urlUInt(signer.verifying_key_bytes().to_vec()),
        private_key: Some(Base64urlUInt(signer.signing_key.to_bytes().to_vec())),
    }));
    payload
        .sign(Algorithm::EdDSA, &jwk)
        .map_err(|e| format!("failed signing peer pull UCAN: {e}"))?
        .encode()
        .map_err(|e| format!("failed encoding peer pull UCAN: {e}"))
}

mod hex_bytes_32 {
    use super::*;

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let decoded = hex::decode(s.as_bytes()).map_err(de::Error::custom)?;
        decoded
            .try_into()
            .map_err(|v: Vec<u8>| de::Error::invalid_length(v.len(), &"32 bytes (64 hex chars)"))
    }
}

mod hex_vec {
    use super::*;

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        hex::decode(s.as_bytes()).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::HlcClock;
    use crate::migrations::Migrator;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    #[test]
    fn sign_and_verify_head_and_chain() {
        let signer = HostSigner::from_seed([0x33; 32]);
        let clock = HlcClock::new();
        let h1 = *blake3::hash(b"op1").as_bytes();
        let s1 = clock.tick(1_000, h1);
        let p1 = r#"{"op":"put","key":"k1"}"#.to_string();
        let e1_hash =
            compute_entry_hash("s1", signer.host_did(), 1, &[0u8; 32], "receipt", &s1, &p1);
        let e1 = HostLogEntry {
            space: "s1".to_string(),
            host_did: signer.host_did().to_string(),
            host_seq: 1,
            prev_hash: [0u8; 32],
            kind: "receipt".to_string(),
            stamp: s1,
            payload_json: p1,
            entry_hash: e1_hash,
        };

        let h2 = *blake3::hash(b"op2").as_bytes();
        let s2 = clock.tick(1_000, h2);
        let p2 = r#"{"op":"put","key":"k2"}"#.to_string();
        let e2_hash = compute_entry_hash("s1", signer.host_did(), 2, &e1_hash, "receipt", &s2, &p2);
        let e2 = HostLogEntry {
            space: "s1".to_string(),
            host_did: signer.host_did().to_string(),
            host_seq: 2,
            prev_hash: e1_hash,
            kind: "receipt".to_string(),
            stamp: s2,
            payload_json: p2,
            entry_hash: e2_hash,
        };

        let head = signer.build_head("s1", 2, e2_hash, s2);
        verify_log_chain(
            "s1",
            signer.host_did(),
            0,
            None,
            &[e1.clone(), e2.clone()],
            Some(&head),
        )
        .expect("valid chain");

        // Tamper head signature -> fails.
        let mut bad_head = head.clone();
        bad_head.sig[0] ^= 0xff;
        assert!(matches!(
            verify_host_head(&bad_head),
            Err(HostLogVerifyError::InvalidSignature)
        ));

        // Tamper entry payload -> entry hash mismatch.
        let mut bad_e2 = e2.clone();
        bad_e2.payload_json = "{}".to_string();
        assert!(matches!(
            verify_log_chain(
                "s1",
                signer.host_did(),
                0,
                None,
                &[e1.clone(), bad_e2],
                Some(&head)
            ),
            Err(HostLogVerifyError::EntryHashMismatch { host_seq: 2 })
        ));

        // Missing entry -> non-contiguous seq.
        assert!(matches!(
            verify_log_chain("s1", signer.host_did(), 0, None, &[e2], Some(&head)),
            Err(HostLogVerifyError::NonContiguousSeq {
                expected: 1,
                actual: 2
            })
        ));
    }

    /// Entries `1..=count` of a log for `s1`, stamped from `start_ms`.
    fn test_log(
        signer: &HostSigner,
        clock: &HlcClock,
        start_ms: i64,
        count: i64,
        tag: &str,
    ) -> Vec<HostLogEntry> {
        let mut prev = [0u8; 32];
        (1..=count)
            .map(|seq| {
                let stamp = clock.tick(start_ms + seq, *blake3::hash(tag.as_bytes()).as_bytes());
                let payload = format!(r#"{{"op":"put","key":"{tag}{seq}"}}"#);
                let entry_hash = compute_entry_hash(
                    "s1",
                    signer.host_did(),
                    seq,
                    &prev,
                    "receipt",
                    &stamp,
                    &payload,
                );
                let entry = HostLogEntry {
                    space: "s1".to_string(),
                    host_did: signer.host_did().to_string(),
                    host_seq: seq,
                    prev_hash: prev,
                    kind: "receipt".to_string(),
                    stamp,
                    payload_json: payload,
                    entry_hash,
                };
                prev = entry_hash;
                entry
            })
            .collect()
    }

    #[test]
    fn restarted_log_must_chain_to_its_head_and_be_newer() {
        let signer = HostSigner::from_seed([0x44; 32]);
        let did = signer.host_did().to_string();
        let clock = HlcClock::new();
        let old = test_log(&signer, &clock, 1_000, 3, "old");
        let last = old.last().unwrap().clone();
        let last_stamp = (last.stamp.l, last.stamp.c);
        let head_for = |entries: &[HostLogEntry]| {
            let end = entries.last().unwrap();
            signer.build_head("s1", end.host_seq, end.entry_hash, end.stamp)
        };

        // The peer started again: a new log, stamped later.
        let new = test_log(&signer, &clock, 5_000, 2, "new");
        let new_head = head_for(&new);
        verify_restarted_log(
            "s1",
            &did,
            3,
            last.entry_hash,
            last_stamp,
            &new,
            Some(&new_head),
        )
        .expect("a newer restarted log is accepted");

        // A replay of the log already pulled (an older head) is refused.
        let replay = old[..2].to_vec();
        let replay_head = head_for(&replay);
        assert!(matches!(
            verify_restarted_log(
                "s1",
                &did,
                3,
                last.entry_hash,
                last_stamp,
                &replay,
                Some(&replay_head)
            ),
            Err(HostLogVerifyError::NotRestarted(_))
        ));
        // So is the same log that still holds the pulled entry.
        let same_head = head_for(&old);
        assert!(matches!(
            verify_restarted_log(
                "s1",
                &did,
                3,
                last.entry_hash,
                last_stamp,
                &old,
                Some(&same_head)
            ),
            Err(HostLogVerifyError::NotRestarted(_))
        ));
        // Entries that do not chain to the signed head are refused.
        let mut forged = new.clone();
        forged[1].payload_json = r#"{"op":"del","key":"x"}"#.to_string();
        assert!(verify_restarted_log(
            "s1",
            &did,
            3,
            last.entry_hash,
            last_stamp,
            &forged,
            Some(&new_head)
        )
        .is_err());
        let other_head = head_for(&new[..1]);
        assert!(matches!(
            verify_restarted_log(
                "s1",
                &did,
                3,
                last.entry_hash,
                last_stamp,
                &new,
                Some(&other_head)
            ),
            Err(HostLogVerifyError::HeadMismatch)
        ));
        // A head signed by another host is refused.
        let other = HostSigner::from_seed([0x45; 32]);
        let end = new.last().unwrap();
        let foreign_head = other.build_head("s1", end.host_seq, end.entry_hash, end.stamp);
        assert!(verify_restarted_log(
            "s1",
            &did,
            3,
            last.entry_hash,
            last_stamp,
            &new,
            Some(&foreign_head)
        )
        .is_err());
    }

    #[tokio::test]
    async fn peer_pull_ucan_decodes_and_verifies_as_a_node_invocation() {
        let puller = HostSigner::from_seed([0x51; 32]);
        let serving = HostSigner::from_seed([0x52; 32]);
        let space: SpaceId = format!(
            "tinycloud:{}:replica",
            puller.host_did().trim_start_matches("did:")
        )
        .parse()
        .unwrap();

        let token = sign_peer_pull_ucan(&puller, serving.host_did(), &space, 60).unwrap();
        let ucan = tinycloud_auth::authorization::TinyCloudInvocation::decode(&token)
            .expect("peer pull token decodes as a UCAN 0.10 invocation");

        let issuer = ucan.payload().issuer.as_str();
        assert_eq!(issuer.split('#').next(), Some(puller.host_did()));
        assert_eq!(ucan.payload().audience.as_str(), serving.host_did());
        assert!(ucan.payload().validate_time(None).is_ok());
        crate::did_resolution::verify_ucan_signature(&ucan)
            .await
            .expect("peer pull token signature verifies");

        let resources: Vec<String> = ucan
            .payload()
            .attenuation
            .abilities()
            .keys()
            .map(|r| r.as_str().to_string())
            .collect();
        assert_eq!(resources, vec![format!("{space}/space")]);
    }

    #[tokio::test]
    async fn append_host_log_and_head_persist_in_sqlite() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let signer = HostSigner::from_seed([0x44; 32]);
        let clock = HlcClock::new();

        let s1 = clock.tick(2_000, [0x01; 32]);
        let (e1, h1) = append_host_log_entry(&db, &signer, "sp", "receipt", s1, "{}".into())
            .await
            .unwrap();
        assert_eq!(e1.host_seq, 1);
        assert_eq!(h1.host_seq, 1);

        let s2 = clock.tick(2_001, [0x02; 32]);
        let (e2, h2) = append_host_log_entry(&db, &signer, "sp", "auth", s2, "{}".into())
            .await
            .unwrap();
        assert_eq!(e2.host_seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let loaded_head = load_host_head(&db, "sp", signer.host_did())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded_head, h2);
        let entries = load_host_log_since(&db, "sp", signer.host_did(), 0, 100)
            .await
            .unwrap();
        verify_log_chain(
            "sp",
            signer.host_did(),
            0,
            None,
            &entries,
            Some(&loaded_head),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn append_host_log_entries_batches_per_space_and_chains_hashes() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let signer = HostSigner::from_seed([0x45; 32]);
        let clock = HlcClock::new();

        let s1 = clock.tick(3_000, [0x01; 32]);
        let s2 = clock.tick(3_001, [0x02; 32]);
        let s3 = clock.tick(3_002, [0x03; 32]);

        let results = append_host_log_entries(
            &db,
            &signer,
            vec![
                ("sp-a".to_string(), "receipt", s1, "{\"k\":1}".into()),
                ("sp-b".to_string(), "receipt", s2, "{\"k\":2}".into()),
                ("sp-a".to_string(), "receipt", s3, "{\"k\":3}".into()),
            ],
        )
        .await
        .unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].0.space, "sp-a");
        assert_eq!(results[0].0.host_seq, 1);
        assert_eq!(results[1].0.space, "sp-b");
        assert_eq!(results[1].0.host_seq, 1);
        assert_eq!(results[2].0.space, "sp-a");
        assert_eq!(results[2].0.host_seq, 2);
        assert_eq!(results[2].0.prev_hash, results[0].0.entry_hash);

        let head_a = load_host_head(&db, "sp-a", signer.host_did())
            .await
            .unwrap()
            .unwrap();
        let entries_a = load_host_log_since(&db, "sp-a", signer.host_did(), 0, 100)
            .await
            .unwrap();
        assert_eq!(head_a.host_seq, 2);
        verify_log_chain(
            "sp-a",
            signer.host_did(),
            0,
            None,
            &entries_a,
            Some(&head_a),
        )
        .unwrap();

        let head_b = load_host_head(&db, "sp-b", signer.host_did())
            .await
            .unwrap()
            .unwrap();
        let entries_b = load_host_log_since(&db, "sp-b", signer.host_did(), 0, 100)
            .await
            .unwrap();
        assert_eq!(head_b.host_seq, 1);
        verify_log_chain(
            "sp-b",
            signer.host_did(),
            0,
            None,
            &entries_b,
            Some(&head_b),
        )
        .unwrap();
    }

    /// `n` chained receipt entries of `space` signed by `signer`.
    fn chain(signer: &HostSigner, space: &str, n: i64) -> Vec<HostLogEntry> {
        let clock = HlcClock::new();
        let mut prev = [0u8; 32];
        (1..=n)
            .map(|seq| {
                let stamp = clock.tick(10_000 + seq, [seq as u8; 32]);
                let payload = format!("{{\"n\":{seq}}}");
                let entry_hash = compute_entry_hash(
                    space,
                    signer.host_did(),
                    seq,
                    &prev,
                    "receipt",
                    &stamp,
                    &payload,
                );
                let entry = HostLogEntry {
                    space: space.to_string(),
                    host_did: signer.host_did().to_string(),
                    host_seq: seq,
                    prev_hash: prev,
                    kind: "receipt".to_string(),
                    stamp,
                    payload_json: payload,
                    entry_hash,
                };
                prev = entry_hash;
                entry
            })
            .collect()
    }

    fn page_head(signer: &HostSigner, page: &[HostLogEntry]) -> HostHead {
        let last = page.last().unwrap();
        signer.build_head(
            last.space.clone(),
            last.host_seq,
            last.entry_hash,
            last.stamp,
        )
    }

    /// Catch-up pages before the log's head verify only against a head signed
    /// for the page's own last entry; a page with no head, or with the log's
    /// current head, is refused before anything is applied.
    #[test]
    fn every_page_needs_a_head_signed_for_its_last_entry() {
        let signer = HostSigner::from_seed([0x61; 32]);
        let entries = chain(&signer, "s", 6);
        let did = signer.host_did();
        let first = &entries[..3];
        let second = &entries[3..];

        assert!(matches!(
            verify_log_chain("s", did, 0, None, first, None),
            Err(HostLogVerifyError::MissingHead)
        ));
        let log_head = page_head(&signer, &entries);
        assert!(matches!(
            verify_log_chain("s", did, 0, None, first, Some(&log_head)),
            Err(HostLogVerifyError::HeadMismatch)
        ));
        verify_log_chain("s", did, 0, None, first, Some(&page_head(&signer, first))).unwrap();

        // A head signed by another host does not cover the page.
        let other = HostSigner::from_seed([0x62; 32]);
        let last = first.last().unwrap();
        let foreign = other.build_head("s", last.host_seq, last.entry_hash, last.stamp);
        assert!(verify_log_chain("s", did, 0, None, first, Some(&foreign)).is_err());

        // A changed entry inside the page breaks the chain to the signed head.
        let mut forged = first.to_vec();
        forged[1].payload_json = "{\"n\":99}".to_string();
        forged[1].entry_hash = compute_entry_hash(
            "s",
            did,
            2,
            &forged[1].prev_hash,
            "receipt",
            &forged[1].stamp,
            &forged[1].payload_json,
        );
        assert!(matches!(
            verify_log_chain("s", did, 0, None, &forged, Some(&page_head(&signer, first))),
            Err(HostLogVerifyError::BrokenPrevHash { host_seq: 3 })
        ));

        // The next page must link to the anchor verified for the previous one.
        let second_head = page_head(&signer, second);
        assert!(matches!(
            verify_log_chain("s", did, 3, None, second, Some(&second_head)),
            Err(HostLogVerifyError::MissingAnchor { after_seq: 3 })
        ));
        assert!(matches!(
            verify_log_chain("s", did, 3, Some([7u8; 32]), second, Some(&second_head)),
            Err(HostLogVerifyError::BrokenPrevHash { host_seq: 4 })
        ));
        verify_log_chain(
            "s",
            did,
            3,
            Some(first.last().unwrap().entry_hash),
            second,
            Some(&second_head),
        )
        .unwrap();

        // An empty page is fine with the head at the cursor, and refused with
        // a head behind it or naming another entry at the cursor.
        let anchor = entries.last().unwrap().entry_hash;
        verify_log_chain("s", did, 6, Some(anchor), &[], Some(&log_head)).unwrap();
        verify_log_chain("s", did, 6, Some(anchor), &[], None).unwrap();
        assert!(matches!(
            verify_log_chain("s", did, 6, Some([9u8; 32]), &[], Some(&log_head)),
            Err(HostLogVerifyError::HeadMismatch)
        ));
        assert!(matches!(
            verify_log_chain("s", did, 7, Some(anchor), &[], Some(&log_head)),
            Err(HostLogVerifyError::HeadMismatch)
        ));
    }

    #[tokio::test]
    async fn peer_cursor_persists_the_verified_anchor() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        upsert_peer_cursor(&db, "s", "did:key:peer", "http://p", 3, Some([5u8; 32]))
            .await
            .unwrap();
        let rows = list_peer_cursors(&db, Some("s")).await.unwrap();
        assert_eq!(rows[0].last_host_seq, 3);
        assert_eq!(rows[0].last_entry_hash.as_deref(), Some(&[5u8; 32][..]));
        upsert_peer_cursor(&db, "s", "did:key:peer", "http://p", 4, Some([6u8; 32]))
            .await
            .unwrap();
        let rows = list_peer_cursors(&db, Some("s")).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].last_host_seq, 4);
        assert_eq!(rows[0].last_entry_hash.as_deref(), Some(&[6u8; 32][..]));
    }

    #[tokio::test]
    async fn prune_keeps_each_logs_newest_entry() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let signer = HostSigner::from_seed([0x63; 32]);
        let clock = HlcClock::new();
        for i in 0..3 {
            append_host_log_entry(
                &db,
                &signer,
                "sp",
                "receipt",
                clock.tick(1_000 + i, [i as u8; 32]),
                "{}".into(),
            )
            .await
            .unwrap();
        }
        append_host_log_entry(
            &db,
            &signer,
            "other",
            "receipt",
            clock.tick(1_000, [9; 32]),
            "{}".into(),
        )
        .await
        .unwrap();
        // Everything is older than the cutoff; only the newest per log stays.
        assert_eq!(prune_host_log(&db, 1_000_000).await.unwrap(), 2);
        let left = load_host_log_since(&db, "sp", signer.host_did(), 0, 100)
            .await
            .unwrap();
        assert_eq!(left.iter().map(|e| e.host_seq).collect::<Vec<_>>(), [3]);
        assert_eq!(
            load_host_log_since(&db, "other", signer.host_did(), 0, 100)
                .await
                .unwrap()
                .len(),
            1
        );
        // A new entry still chains onto the kept one.
        let (e4, _) = append_host_log_entry(
            &db,
            &signer,
            "sp",
            "receipt",
            clock.tick(2_000, [4; 32]),
            "{}".into(),
        )
        .await
        .unwrap();
        assert_eq!(e4.host_seq, 4);
        assert_eq!(e4.prev_hash, left[0].entry_hash);
        assert_eq!(prune_host_log(&db, 0).await.unwrap(), 0);
    }

    #[test]
    fn postgres_append_cte_formats_multi_row_placeholders() {
        let signer = HostSigner::from_seed([0x46; 32]);
        let host_did = signer.host_did().to_string();
        let clock = HlcClock::new();
        let s1 = clock.tick(4_000, [0x0a; 32]);
        let s2 = clock.tick(4_001, [0x0b; 32]);
        let h1 = compute_entry_hash("sp", &host_did, 1, &[0u8; 32], "receipt", &s1, "{}");
        let h2 = compute_entry_hash("sp", &host_did, 2, &h1, "receipt", &s2, "{}");
        let entries = vec![
            HostLogEntry {
                space: "sp".to_string(),
                host_did: host_did.clone(),
                host_seq: 1,
                prev_hash: [0u8; 32],
                kind: "receipt".to_string(),
                stamp: s1,
                payload_json: "{}".to_string(),
                entry_hash: h1,
            },
            HostLogEntry {
                space: "sp".to_string(),
                host_did: host_did.clone(),
                host_seq: 2,
                prev_hash: h1,
                kind: "receipt".to_string(),
                stamp: s2,
                payload_json: "{}".to_string(),
                entry_hash: h2,
            },
        ];
        let head = signer.build_head("sp", 2, h2, s2);
        let stmt = build_postgres_append_cte(&entries, &head);
        assert!(stmt.sql.contains("WITH inserted_log AS"));
        assert!(stmt.sql.contains("$1"));
        assert!(stmt.sql.contains("$28"));
        assert!(!stmt.sql.contains("$29"));
        assert!(stmt
            .sql
            .contains("ON CONFLICT (\"space\", \"host_did\") DO UPDATE SET"));
        assert_eq!(stmt.values.as_ref().map(|v| v.iter().count()), Some(28));
    }

    #[tokio::test]
    async fn postgres_append_host_log_entries_batches_multiple_spaces_in_two_statements() {
        use std::sync::{Arc, Mutex};
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_append_host_log_entries_batches_multiple_spaces_in_two_statements",
        )
        .await
        else {
            return;
        };
        let mut conn = fixture.connect(5).await;
        let statements = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = statements.clone();
        conn.set_metric_callback(move |info| {
            sink.lock().unwrap().push(info.statement.sql.clone());
        });
        let signer = HostSigner::from_seed([0x55; 32]);
        let clock = HlcClock::new();
        let s1 = clock.tick(4_000, [0x01; 32]);
        let s2 = clock.tick(4_001, [0x02; 32]);
        let s3 = clock.tick(4_002, [0x03; 32]);
        let s4 = clock.tick(4_003, [0x04; 32]);
        let results = append_host_log_entries(
            &conn,
            &signer,
            vec![
                ("sp-a".to_string(), "receipt", s1, "{\"k\":1}".into()),
                ("sp-b".to_string(), "receipt", s2, "{\"k\":2}".into()),
                ("sp-c".to_string(), "receipt", s3, "{\"k\":3}".into()),
                ("sp-a".to_string(), "auth", s4, "{\"k\":4}".into()),
            ],
        )
        .await
        .unwrap();
        let seen = std::mem::take(&mut *statements.lock().unwrap());
        assert_eq!(
            seen.len(),
            2,
            "3 spaces should take exactly 2 statements (1 head read + 1 UNNEST CTE): {seen:#?}"
        );
        assert_eq!(results.len(), 4);
        for (space, expected_seq) in [("sp-a", 2), ("sp-b", 1), ("sp-c", 1)] {
            let head = load_host_head(&conn, space, signer.host_did())
                .await
                .unwrap()
                .unwrap();
            let entries = load_host_log_since(&conn, space, signer.host_did(), 0, 100)
                .await
                .unwrap();
            assert_eq!(head.host_seq, expected_seq);
            verify_log_chain(space, signer.host_did(), 0, None, &entries, Some(&head)).unwrap();
        }
    }
}
