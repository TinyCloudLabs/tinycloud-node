//! Encryption network service.
//!
//! Owns: network lifecycle, ceremony state, key backend access, decrypt
//! invocation verification, audit and nonce protection.
//!
//! Non-goals (v1): payload encryption API, envelope CRUD, plaintext payload
//! handling, recipient-list authorization.

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sea_orm::{
    error::{RuntimeErr, SqlxError},
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, DatabaseTransaction, DbErr, EntityTrait, PaginatorTrait, QueryFilter,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::identity::did_principal_matches;
use zeroize::Zeroizing;

use crate::db::begin_write_transaction;
use crate::db_pool::RecoveringConnection;
use crate::hash::hash;
use crate::keys::{public_key_to_did_key, Keypair, PublicKey};
use crate::models::{
    encryption_audit, encryption_ceremony, encryption_network, encryption_network_member,
    encryption_nonce,
};
use crate::util::InvocationInfo;

use super::backend::{
    validate_receiver_public_key, wrapped_key_version, KeyBackend, KeyBackendError, KeyWrapContext,
    KeyWrapPurpose, KeyWrapVersion,
};
use super::canonical::{canonical_hash, canonical_json_bytes, hash_hex};
use super::deletion_ledger::DeletionLedger;
use super::key_id::{self, EncryptionResource, KeyLocation};
use super::keys::{
    canonical_key_urn, network_of, DEFAULT_KEY_CAP_PER_APP_PREFIX, DEFAULT_KEY_CAP_PER_NETWORK,
    DEFAULT_KEY_CAP_SECRETS,
};
use super::network_id::NetworkId;
use super::protocol::{
    DecryptFacts, DecryptInvocation, DecryptRequestBody, DecryptResponseBody, KeyAdminFacts,
    KeyDescribeFacts, NetworkAdminFacts, NetworkAdminInvocation, DECRYPT_ACTION,
    DECRYPT_REQUEST_TYPE, DECRYPT_RESULT_TYPE, KEY_ADMIN_TYPE, KEY_BLOCK_ACTION, KEY_CREATE_ACTION,
    KEY_DESCRIBE_TYPE, KEY_UNBLOCK_ACTION, NETWORK_ADMIN_TYPE,
};
use super::threshold::{ThresholdBackendError, ThresholdKeyBackend};
use super::types::{
    KeyBackendKind, NetworkDescriptor, NetworkMemberDescriptor, NetworkState, Threshold,
    ALG_X25519_AES256GCM, ALG_X25519_HKDF_AES256GCM,
};
use tinycloud_threshold::{DecryptRequest, EncryptedKeyShare, Epoch, PublicKeySet};

const DEFAULT_INVOCATION_TTL_SECONDS: i64 = 300;

/// Abilities a key-describe invocation may carry on the exact key.
const KEY_DESCRIBE_ABILITIES: &[&str] = &[
    DECRYPT_ACTION,
    KEY_CREATE_ACTION,
    KEY_BLOCK_ACTION,
    KEY_UNBLOCK_ACTION,
];

fn network_id_matches(actual: &str, expected: &NetworkId) -> bool {
    actual
        .parse::<NetworkId>()
        .map(|actual| &actual == expected)
        .unwrap_or_else(|_| actual == expected.to_string())
}

/// What a decrypt request is authorized against.
///
/// `Root` is a bare-network capability (the network root key). `Key` is an
/// exact named-key capability (one key at one path). The request body must
/// agree with whichever the capability names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptTarget {
    Root(NetworkId),
    Key {
        network: NetworkId,
        loc: KeyLocation,
    },
}

impl DecryptTarget {
    /// Parses a decrypt capability resource. Prefix grants are not decrypt
    /// targets and are refused.
    pub fn from_resource(resource: &str) -> Result<Self, EncryptionServiceError> {
        match key_id::parse(resource) {
            Ok(EncryptionResource::Network(network)) => Ok(Self::Root(network)),
            Ok(EncryptionResource::Key(loc)) => Ok(Self::Key {
                network: network_of(&loc)?,
                loc,
            }),
            _ => Err(EncryptionServiceError::Unauthorized),
        }
    }

    pub fn network_id(&self) -> &NetworkId {
        match self {
            Self::Root(network) | Self::Key { network, .. } => network,
        }
    }
}

/// Checks the capability resource and the request `keyPath` against `target`.
///
/// Root: bare-network capability only; `keyPath` is refused everywhere.
/// Key: capability is exactly this key's URN (no normalization), and `keyPath`
/// in body and facts equals the capability path.
fn check_decrypt_scope(
    target: &DecryptTarget,
    cap_resource: &str,
    body: &DecryptRequestBody,
    facts: &DecryptFacts,
) -> Result<(), EncryptionServiceError> {
    match target {
        DecryptTarget::Root(network) => {
            if body.key_path.is_some() || facts.key_path.is_some() {
                return Err(EncryptionServiceError::KeyPathInvalid(
                    "keyPath requires a named-key capability on /invoke".to_string(),
                ));
            }
            match key_id::parse(cap_resource) {
                Ok(EncryptionResource::Network(found)) if &found == network => Ok(()),
                _ => Err(EncryptionServiceError::NetworkMismatch),
            }
        }
        DecryptTarget::Key { loc, .. } => {
            if cap_resource != canonical_key_urn(loc) {
                return Err(EncryptionServiceError::Unauthorized);
            }
            if body.key_path.as_deref() != Some(loc.path())
                || facts.key_path.as_deref() != Some(loc.path())
            {
                return Err(EncryptionServiceError::KeyPathInvalid(
                    "keyPath must equal the capability key path".to_string(),
                ));
            }
            Ok(())
        }
    }
}

/// Accept both wrap algorithms independently of the response writer flag.
/// Root versions come from the network; named versions are checked against
/// the key row before opening in `unwrap_named_key`.
fn check_alg_and_version(
    target: &DecryptTarget,
    descriptor: &NetworkDescriptor,
    body: &DecryptRequestBody,
    facts: &DecryptFacts,
) -> Result<(), EncryptionServiceError> {
    if descriptor.alg != ALG_X25519_AES256GCM
        || !matches!(
            body.alg.as_str(),
            ALG_X25519_AES256GCM | ALG_X25519_HKDF_AES256GCM
        )
        || body.alg != facts.alg
        || body.key_version <= 0
        || body.key_version != facts.key_version
    {
        return Err(EncryptionServiceError::AlgKeyVersionMismatch);
    }
    if matches!(target, DecryptTarget::Root(_))
        && (descriptor.key_version != body.key_version
            || descriptor.key_version != facts.key_version)
    {
        return Err(EncryptionServiceError::AlgKeyVersionMismatch);
    }
    Ok(())
}

fn check_wrapped_algorithm(alg: &str, wrapped: &[u8]) -> Result<(), EncryptionServiceError> {
    if wrapped_key_version(wrapped).alg() != alg {
        return Err(EncryptionServiceError::AlgKeyVersionMismatch);
    }
    Ok(())
}

/// Audit outcome for a named-key refusal after reservation.
fn key_denial_outcome(err: &EncryptionServiceError) -> &'static str {
    match err {
        EncryptionServiceError::KeyBlocked => "denied:key-blocked",
        EncryptionServiceError::KeyDeleted => "denied:key-deleted",
        EncryptionServiceError::KeyNotFound => "denied:key-not-found",
        EncryptionServiceError::KeyUnwrapFailed(_) => "denied:key-unwrap",
        EncryptionServiceError::AlgKeyVersionMismatch => "denied:key-version",
        EncryptionServiceError::NetworkNotActive(_) | EncryptionServiceError::NetworkNotFound => {
            "denied:state"
        }
        _ => "denied:error",
    }
}

#[derive(Debug, Error)]
pub enum EncryptionServiceError {
    #[error("db error: {0}")]
    Db(#[from] DbErr),
    #[error("network_not_found: no network exists with this id")]
    NetworkNotFound,
    #[error("network already exists")]
    NetworkAlreadyExists,
    #[error("network_not_active: the network is not active (state: {0})")]
    NetworkNotActive(String),
    #[error("network has been revoked")]
    NetworkRevoked,
    #[error("unauthorized: the invocation does not grant this action on this resource")]
    Unauthorized,
    #[error("invocation audience does not match this node")]
    AudienceMismatch,
    #[error("invocation target node does not match this node")]
    TargetNodeMismatch,
    #[error("invocation root owner DID does not match network owner DID")]
    OwnerMismatch,
    #[error("invocation references a different network")]
    NetworkMismatch,
    #[error("invocation expired")]
    Expired,
    #[error("invocation not yet valid")]
    NotYetValid,
    #[error("invocation hash mismatch: {0}")]
    HashMismatch(&'static str),
    #[error("invocation alg / key version does not match network")]
    AlgKeyVersionMismatch,
    #[error("invocation signature is invalid: {0}")]
    SignatureInvalid(String),
    #[error("invocation type does not match this route")]
    WrongInvocationType,
    #[error("nonce already used")]
    NonceReplay,
    #[error("key backend error: {0}")]
    Backend(#[from] KeyBackendError),
    #[error("decrypt request body is malformed: {0}")]
    InvalidBody(String),
    #[error("receiver_key_invalid: receiverPublicKey must be a 32-byte X25519 public key that is not a low-order point")]
    InvalidReceiverPublicKey,
    #[error("hex decode error: {0}")]
    Base64(&'static str),
    #[error("node response signing failed: {0}")]
    Signing(String),
    #[error("key_deleted: the key has been deleted")]
    KeyDeleted,
    #[error("key_exists: a key already exists at this path")]
    KeyExists,
    #[error("key_not_found: no key exists at this path")]
    KeyNotFound,
    #[error("key_blocked: the key is blocked")]
    KeyBlocked,
    #[error("key_limit_exceeded: the network has reached its key limit")]
    KeyLimitExceeded,
    #[error("key_unwrap_failed: the wrapped key could not be unwrapped")]
    KeyUnwrapFailed(#[source] KeyBackendError),
    #[error("corrupt_key_row: stored key row is not readable")]
    CorruptKeyRow,
    #[error("key_path_invalid: {0}")]
    KeyPathInvalid(String),
    #[error("owner_only: {0}")]
    OwnerOnly(String),
    #[error("deletion_ledger_unavailable: {0}")]
    DeletionLedger(String),
    #[error("key_not_deletable: only keys under apps/ or secrets/ can be deleted")]
    KeyNotDeletable,
    #[error("{0} key rows under apps/ are not deletable keys; list them with: SELECT network_id, key_path, kind FROM encryption_network_key WHERE (key_path = 'apps' OR substr(key_path, 1, 5) = 'apps/') AND kind <> 'deletable'")]
    StrayAppKeyRows(u64),
    #[error("{0} key rows under secrets/ are not deletable keys; list them with: SELECT network_id, key_path, kind FROM encryption_network_key WHERE (key_path = 'secrets' OR substr(key_path, 1, 8) = 'secrets/') AND kind <> 'deletable'")]
    StraySecretKeyRows(u64),
    #[error("threshold_backend_disabled: this network uses the threshold key backend, which is off on this node")]
    ThresholdBackendDisabled,
    #[error(
        "key_backend_mismatch: this operation is not available for this network's key backend"
    )]
    KeyBackendMismatch,
    #[error("threshold_backend: {0}")]
    Threshold(#[from] ThresholdBackendError),
}

pub struct EncryptionService {
    pub(super) db: RecoveringConnection,
    pub(super) node_did: String,
    node_keypair: Option<Keypair>,
    pub(super) backend: Arc<dyn KeyBackend>,
    /// `[global.encryption_network] threshold_v1`. Off: a threshold network
    /// row is refused everywhere.
    threshold_v1: bool,
    threshold_backend: Option<Arc<dyn ThresholdKeyBackend>>,
    invocation_ttl_seconds: i64,
    key_wrap_version: KeyWrapVersion,
    key_wrap_require_v2: bool,
    pub(super) sqlite_writer_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    pub(super) key_cap_per_network: u64,
    pub(super) deletion_ledger: Option<Arc<DeletionLedger>>,
    pub(super) key_cap_per_app_prefix: u64,
    pub(super) key_cap_secrets: u64,
    /// Makes the next key delete fail around its commit.
    #[cfg(test)]
    pub(super) delete_faults: super::key_delete::DeleteFaults,
    #[cfg(test)]
    pub(super) create_faults: CreateFaults,
}

/// Makes the next network create fail after the numbered insert (0 = never),
/// once.
#[cfg(test)]
#[derive(Default)]
pub(super) struct CreateFaults {
    pub(super) fail_after_stage: std::sync::atomic::AtomicU8,
}

#[derive(Debug, Clone)]
pub struct CreateNetworkRequest {
    pub name: String,
    pub owner_did: String,
    pub threshold: Threshold,
}

#[derive(Debug, Clone)]
pub struct VerifiedDecrypt {
    pub response: DecryptResponseBody,
    pub request_hash: String,
}

impl EncryptionService {
    pub fn new(
        db: impl Into<RecoveringConnection>,
        node_did: String,
        backend: Arc<dyn KeyBackend>,
    ) -> Self {
        Self {
            db: db.into(),
            node_did,
            node_keypair: None,
            backend,
            threshold_v1: false,
            threshold_backend: None,
            invocation_ttl_seconds: DEFAULT_INVOCATION_TTL_SECONDS,
            key_wrap_version: KeyWrapVersion::V1,
            key_wrap_require_v2: false,
            sqlite_writer_lock: None,
            key_cap_per_network: DEFAULT_KEY_CAP_PER_NETWORK,
            deletion_ledger: None,
            #[cfg(test)]
            delete_faults: Default::default(),
            #[cfg(test)]
            create_faults: Default::default(),
            key_cap_per_app_prefix: DEFAULT_KEY_CAP_PER_APP_PREFIX,
            key_cap_secrets: DEFAULT_KEY_CAP_SECRETS,
        }
    }

    pub fn new_with_node_keypair(
        db: impl Into<RecoveringConnection>,
        node_keypair: Keypair,
        backend: Arc<dyn KeyBackend>,
    ) -> Self {
        let node_did = public_key_to_did_key(node_keypair.public());
        Self {
            db: db.into(),
            node_did,
            node_keypair: Some(node_keypair),
            backend,
            threshold_v1: false,
            threshold_backend: None,
            invocation_ttl_seconds: DEFAULT_INVOCATION_TTL_SECONDS,
            key_wrap_version: KeyWrapVersion::V1,
            key_wrap_require_v2: false,
            sqlite_writer_lock: None,
            key_cap_per_network: DEFAULT_KEY_CAP_PER_NETWORK,
            deletion_ledger: None,
            #[cfg(test)]
            delete_faults: Default::default(),
            #[cfg(test)]
            create_faults: Default::default(),
            key_cap_per_app_prefix: DEFAULT_KEY_CAP_PER_APP_PREFIX,
            key_cap_secrets: DEFAULT_KEY_CAP_SECRETS,
        }
    }

    /// Select v2 for response wraps only, independently of request policy.
    pub fn with_key_wrap_v2(mut self, enabled: bool) -> Self {
        self.key_wrap_version = if enabled {
            KeyWrapVersion::V2
        } else {
            KeyWrapVersion::V1
        };
        self
    }

    /// Require v2 incoming network-key wraps without restricting receiver responses.
    pub fn with_key_wrap_require_v2(mut self, enabled: bool) -> Self {
        self.key_wrap_require_v2 = enabled;
        self
    }

    fn check_key_wrap_policy(&self, wrapped: &[u8]) -> Result<(), EncryptionServiceError> {
        if self.key_wrap_require_v2 && wrapped_key_version(wrapped) != KeyWrapVersion::V2 {
            return Err(EncryptionServiceError::KeyUnwrapFailed(
                KeyBackendError::InvalidWrappedKey,
            ));
        }
        Ok(())
    }

    pub fn with_sqlite_writer_lock(mut self, lock: Option<Arc<tokio::sync::Mutex<()>>>) -> Self {
        self.sqlite_writer_lock = lock;
        self
    }

    pub fn with_key_cap_per_network(mut self, cap: u64) -> Self {
        self.key_cap_per_network = cap;
        self
    }

    /// The append-only ledger every key deletion is recorded in before it
    /// commits. Without one, deletes are refused.
    pub fn with_deletion_ledger(mut self, ledger: Option<Arc<DeletionLedger>>) -> Self {
        self.deletion_ledger = ledger;
        self
    }

    pub fn with_key_cap_per_app_prefix(mut self, cap: u64) -> Self {
        self.key_cap_per_app_prefix = cap;
        self
    }

    pub fn with_key_cap_secrets(mut self, cap: u64) -> Self {
        self.key_cap_secrets = cap;
        self
    }

    /// Serve threshold network rows (`[global.encryption_network]
    /// threshold_v1`). Off by default: every read of such a row is refused
    /// with `ThresholdBackendDisabled`.
    pub fn with_threshold_v1(mut self, enabled: bool) -> Self {
        self.threshold_v1 = enabled;
        self
    }

    /// The backend that serves threshold network rows while `threshold_v1`
    /// is on.
    pub fn with_threshold_backend(mut self, backend: Arc<dyn ThresholdKeyBackend>) -> Self {
        self.threshold_backend = Some(backend);
        self
    }

    pub fn node_did(&self) -> &str {
        &self.node_did
    }

    pub fn backend_kind(&self) -> KeyBackendKind {
        self.backend.kind()
    }

    /// The backend kind of a stored network row. A threshold row is refused
    /// while `threshold_v1` is off. A string that does not parse is served
    /// by the one-of-one backend, as it always was.
    pub(super) fn row_backend(
        &self,
        key_backend: &str,
    ) -> Result<KeyBackendKind, EncryptionServiceError> {
        match KeyBackendKind::parse(key_backend) {
            Some(KeyBackendKind::Threshold) if !self.threshold_v1 => {
                Err(EncryptionServiceError::ThresholdBackendDisabled)
            }
            Some(kind) => Ok(kind),
            None => Ok(KeyBackendKind::LocalOneOfOne),
        }
    }

    /// Refuses a threshold network row on an operation of `self.backend`.
    pub(super) fn require_one_of_one_row(
        &self,
        key_backend: &str,
    ) -> Result<(), EncryptionServiceError> {
        require_one_of_one(self.row_backend(key_backend)?)
    }

    /// The threshold backend for an active threshold network.
    async fn active_threshold_network(
        &self,
        network_id: &NetworkId,
    ) -> Result<&dyn ThresholdKeyBackend, EncryptionServiceError> {
        let descriptor = self.get_network(network_id).await?;
        if descriptor.key_backend != KeyBackendKind::Threshold {
            return Err(EncryptionServiceError::KeyBackendMismatch);
        }
        match descriptor.state {
            NetworkState::Active => {}
            NetworkState::Revoked => return Err(EncryptionServiceError::NetworkRevoked),
            other => {
                return Err(EncryptionServiceError::NetworkNotActive(
                    other.as_str().to_string(),
                ))
            }
        }
        self.threshold_backend
            .as_deref()
            .ok_or(EncryptionServiceError::Threshold(
                ThresholdBackendError::NoKeyMaterial,
            ))
    }

    /// The public key set of a threshold network at `epoch`.
    pub async fn threshold_public_material(
        &self,
        network_id: &NetworkId,
        epoch: Epoch,
    ) -> Result<PublicKeySet, EncryptionServiceError> {
        let backend = self.active_threshold_network(network_id).await?;
        Ok(backend.public_material(network_id, epoch)?)
    }

    /// This member's encrypted decryption share of a threshold network, for
    /// the key path and version the caller's capability authorized.
    pub async fn threshold_derive_shares(
        &self,
        network_id: &NetworkId,
        key_path: &str,
        key_version: u64,
        request: DecryptRequest,
    ) -> Result<EncryptedKeyShare, EncryptionServiceError> {
        let backend = self.active_threshold_network(network_id).await?;
        Ok(backend.derive_shares(network_id, key_path, key_version, request)?)
    }

    /// Create a new network and complete a one-of-one ceremony in a single
    /// step. The resulting network is `Active`.
    pub async fn create_one_of_one_network(
        &self,
        req: CreateNetworkRequest,
    ) -> Result<NetworkDescriptor, EncryptionServiceError> {
        let _writer = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let network_id = NetworkId::new(req.owner_did.clone(), req.name.clone())
            .map_err(|e| EncryptionServiceError::InvalidBody(format!("invalid network id: {e}")))?;

        // TC-2712: a create that found no network and then lost to a concurrent
        // create records its attempt as a failed ceremony. This read only
        // classifies that outcome; the read inside the transaction decides.
        // An existing threshold row is refused before any key is generated.
        let started_at = now_rfc3339();
        let existing = encryption_network::Entity::find_by_id(network_id.to_string())
            .one(&self.db)
            .await?;
        if let Some(row) = &existing {
            self.require_one_of_one_row(&row.key_backend)?;
        }
        let absent_at_start = existing.is_none();

        // Key generation touches no database row and may call the key
        // backend, so it runs before the transaction opens.
        let generated = self.backend.generate()?;

        let tx = begin_write_transaction(&self.db, None).await?;
        // Every outcome ends the transaction here, so the locks it holds are
        // released before this call returns.
        let result = match self
            .create_network_in(&tx, &network_id, &req, generated)
            .await
        {
            Ok(descriptor) => {
                tx.commit().await?;
                Ok(descriptor)
            }
            Err(err) => {
                let _ = tx.rollback().await;
                match err {
                    EncryptionServiceError::Db(ref db_err)
                        if is_supported_unique_violation(db_err) =>
                    {
                        self.settle_create_conflict(&network_id, err).await
                    }
                    other => Err(other),
                }
            }
        };
        if absent_at_start && matches!(result, Err(EncryptionServiceError::NetworkAlreadyExists)) {
            self.record_losing_ceremony(&network_id, started_at).await;
        }
        result
    }

    /// The losing create's own ceremony row was rolled back with its
    /// transaction, so its attempt is recorded as a failed ceremony after the
    /// fact (TC-2712). A failure here is logged and never replaces the 409.
    async fn record_losing_ceremony(&self, network_id: &NetworkId, started_at: String) {
        let recorded = encryption_ceremony::ActiveModel {
            ceremony_id: Set(format!("ceremony:{network_id}:{started_at}")),
            network_id: Set(network_id.to_string()),
            kind: Set("initial".to_string()),
            state: Set("failed".to_string()),
            transcript_hash: Set(None),
            started_at: Set(started_at),
            completed_at: Set(Some(now_rfc3339())),
            failure: Set(Some("network_already_exists".to_string())),
        }
        .insert(&self.db)
        .await;
        if recorded.is_err() {
            tracing::warn!(
                target: "tinycloud::encryption_network",
                event = "network_create_conflict_ceremony_update_failed",
                failure_kind = "database_error",
                "could not record losing network create ceremony as failed"
            );
        }
    }

    /// A unique violation inside create or repair means another writer inserted
    /// one of these rows first. If the network is now complete, that writer
    /// won and this call is a duplicate, as on a plain re-create. Otherwise the
    /// conflict is real and its error is returned.
    async fn settle_create_conflict(
        &self,
        network_id: &NetworkId,
        err: EncryptionServiceError,
    ) -> Result<NetworkDescriptor, EncryptionServiceError> {
        let network_exists = encryption_network::Entity::find_by_id(network_id.to_string())
            .one(&self.db)
            .await?
            .is_some();
        let has_member = encryption_network_member::Entity::find()
            .filter(encryption_network_member::Column::NetworkId.eq(network_id.to_string()))
            .count(&self.db)
            .await?
            > 0;
        if network_exists && has_member {
            Err(EncryptionServiceError::NetworkAlreadyExists)
        } else {
            Err(err)
        }
    }

    /// Network, member and ceremony rows for a new network, all inside the
    /// caller's transaction. A network row left without its member by an
    /// earlier create is completed in place instead of refused as a duplicate.
    async fn create_network_in(
        &self,
        tx: &DatabaseTransaction,
        network_id: &NetworkId,
        req: &CreateNetworkRequest,
        generated: super::backend::GeneratedKey,
    ) -> Result<NetworkDescriptor, EncryptionServiceError> {
        // Reject duplicates up-front so callers see a clear error instead of a
        // generic unique-constraint failure.
        if let Some(existing) = encryption_network::Entity::find_by_id(network_id.to_string())
            .one(tx)
            .await?
        {
            return self.repair_network_in(tx, network_id, existing).await;
        }

        let now = now_rfc3339();
        let ceremony_id = format!("ceremony:{}:{now}", network_id);

        encryption_ceremony::ActiveModel {
            ceremony_id: Set(ceremony_id.clone()),
            network_id: Set(network_id.to_string()),
            kind: Set("initial".to_string()),
            state: Set("started".to_string()),
            transcript_hash: Set(None),
            started_at: Set(now.clone()),
            completed_at: Set(None),
            failure: Set(None),
        }
        .insert(tx)
        .await?;
        self.create_fault_point(1)?;

        let transcript = hash_hex(&generated.public_key);

        encryption_network::ActiveModel {
            network_id: Set(network_id.to_string()),
            owner_did: Set(network_id.owner_did().to_string()),
            name: Set(req.name.clone()),
            alg: Set(generated.alg.clone()),
            key_version: Set(1),
            public_key: Set(generated.public_key.clone()),
            state: Set(NetworkState::Active.as_str().to_string()),
            threshold_n: Set(req.threshold.n),
            threshold_t: Set(req.threshold.t),
            key_backend: Set(self.backend.kind().as_str().to_string()),
            sealed_private_key: Set(Some(generated.sealed_private_key)),
            created_at: Set(now.clone()),
            updated_at: Set(now.clone()),
        }
        .insert(tx)
        .await?;
        self.create_fault_point(2)?;

        encryption_network_member::ActiveModel {
            network_id: Set(network_id.to_string()),
            node_id: Set(self.node_did.clone()),
            role: Set("primary".to_string()),
            share_index: Set(0),
            joined_at: Set(now.clone()),
        }
        .insert(tx)
        .await?;
        self.create_fault_point(3)?;

        let mut ceremony_active: encryption_ceremony::ActiveModel =
            encryption_ceremony::Entity::find_by_id(ceremony_id)
                .one(tx)
                .await?
                .ok_or(EncryptionServiceError::NetworkNotFound)?
                .into();
        ceremony_active.state = Set("completed".to_string());
        ceremony_active.transcript_hash = Set(Some(transcript));
        ceremony_active.completed_at = Set(Some(now.clone()));
        ceremony_active.update(tx).await?;

        Ok(NetworkDescriptor {
            network_id: network_id.clone(),
            owner_did: network_id.owner_did().to_string(),
            name: req.name.clone(),
            members: vec![NetworkMemberDescriptor {
                node_id: self.node_did.clone(),
                role: "primary".to_string(),
            }],
            threshold: req.threshold,
            state: NetworkState::Active,
            public_encryption_key: generated.public_key,
            alg: generated.alg,
            key_version: 1,
            key_backend: self.backend.kind(),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// Completes an active network row that has no member, keeping its key.
    /// Any other existing network is a duplicate.
    async fn repair_network_in(
        &self,
        tx: &DatabaseTransaction,
        network_id: &NetworkId,
        existing: encryption_network::Model,
    ) -> Result<NetworkDescriptor, EncryptionServiceError> {
        self.require_one_of_one_row(&existing.key_backend)?;
        let has_member = encryption_network_member::Entity::find()
            .filter(encryption_network_member::Column::NetworkId.eq(network_id.to_string()))
            .count(tx)
            .await?
            > 0;
        let ours = existing.key_backend == self.backend.kind().as_str()
            && existing.sealed_private_key.is_some();
        if has_member || existing.state != NetworkState::Active.as_str() || !ours {
            return Err(EncryptionServiceError::NetworkAlreadyExists);
        }

        let now = now_rfc3339();
        encryption_network_member::ActiveModel {
            network_id: Set(network_id.to_string()),
            node_id: Set(self.node_did.clone()),
            role: Set("primary".to_string()),
            share_index: Set(0),
            joined_at: Set(now.clone()),
        }
        .insert(tx)
        .await?;

        let transcript = hash_hex(&existing.public_key);
        let unfinished = encryption_ceremony::Entity::find()
            .filter(encryption_ceremony::Column::NetworkId.eq(network_id.to_string()))
            .filter(encryption_ceremony::Column::State.eq("started"))
            .all(tx)
            .await?;
        for ceremony in unfinished {
            let mut active: encryption_ceremony::ActiveModel = ceremony.into();
            active.state = Set("completed".to_string());
            active.transcript_hash = Set(Some(transcript.clone()));
            active.completed_at = Set(Some(now.clone()));
            active.update(tx).await?;
        }

        Ok(NetworkDescriptor {
            network_id: network_id.clone(),
            owner_did: existing.owner_did,
            name: existing.name,
            members: vec![NetworkMemberDescriptor {
                node_id: self.node_did.clone(),
                role: "primary".to_string(),
            }],
            threshold: Threshold {
                n: existing.threshold_n,
                t: existing.threshold_t,
            },
            state: NetworkState::Active,
            public_encryption_key: existing.public_key,
            alg: existing.alg,
            key_version: existing.key_version,
            key_backend: self.backend.kind(),
            created_at: existing.created_at,
            updated_at: existing.updated_at,
        })
    }

    /// Test hook: fails the create after the numbered insert.
    fn create_fault_point(&self, stage: u8) -> Result<(), EncryptionServiceError> {
        #[cfg(test)]
        if self
            .create_faults
            .fail_after_stage
            .compare_exchange(
                stage,
                0,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            return Err(DbErr::Custom(format!("injected failure after insert {stage}")).into());
        }
        let _ = stage;
        Ok(())
    }

    pub async fn get_network(
        &self,
        network_id: &NetworkId,
    ) -> Result<NetworkDescriptor, EncryptionServiceError> {
        Ok(self.load_network(network_id).await?.0)
    }

    /// One `encryption_network` lookup, returning the descriptor together with
    /// the row's sealed private key so a caller that needs both reads the row
    /// once.
    async fn load_network(
        &self,
        network_id: &NetworkId,
    ) -> Result<(NetworkDescriptor, Option<Vec<u8>>), EncryptionServiceError> {
        let mut model = encryption_network::Entity::find_by_id(network_id.to_string())
            .one(&self.db)
            .await?
            .ok_or(EncryptionServiceError::NetworkNotFound)?;
        let sealed_private_key = model.sealed_private_key.take();

        let members: Vec<NetworkMemberDescriptor> = encryption_network_member::Entity::find()
            .filter(encryption_network_member::Column::NetworkId.eq(network_id.to_string()))
            .all(&self.db)
            .await?
            .into_iter()
            .map(|m| NetworkMemberDescriptor {
                node_id: m.node_id,
                role: m.role,
            })
            .collect();

        let state = NetworkState::parse(&model.state).ok_or_else(|| {
            EncryptionServiceError::InvalidBody(format!("unknown network state: {}", model.state))
        })?;
        // A network row without its member was left half-created by an older
        // create. It answers as a missing network, so a caller creates it
        // again and the create completes it. It is never used as active.
        if state == NetworkState::Active && members.is_empty() {
            return Err(EncryptionServiceError::NetworkNotFound);
        }
        let backend = self.row_backend(&model.key_backend)?;

        let descriptor = NetworkDescriptor {
            network_id: network_id.clone(),
            owner_did: model.owner_did,
            name: model.name,
            members,
            threshold: Threshold {
                n: model.threshold_n,
                t: model.threshold_t,
            },
            state,
            public_encryption_key: model.public_key,
            alg: model.alg,
            key_version: model.key_version,
            key_backend: backend,
            created_at: model.created_at,
            updated_at: model.updated_at,
        };
        Ok((descriptor, sealed_private_key))
    }

    pub async fn get_network_by_name(
        &self,
        name: &str,
        owner_did: Option<&str>,
    ) -> Result<NetworkDescriptor, EncryptionServiceError> {
        if let Some(owner_did) = owner_did {
            let network_id =
                NetworkId::new(owner_did.to_string(), name.to_string()).map_err(|e| {
                    EncryptionServiceError::InvalidBody(format!("invalid network id: {e}"))
                })?;
            return self.get_network(&network_id).await;
        }

        let model = encryption_network::Entity::find()
            .filter(encryption_network::Column::Name.eq(name))
            .filter(encryption_network::Column::State.eq(NetworkState::Active.as_str()))
            .one(&self.db)
            .await?
            .ok_or(EncryptionServiceError::NetworkNotFound)?;
        let network_id: NetworkId = model.network_id.parse().map_err(|e| {
            EncryptionServiceError::InvalidBody(format!("invalid stored network id: {e}"))
        })?;
        self.get_network(&network_id).await
    }

    pub async fn revoke_network(
        &self,
        network_id: &NetworkId,
    ) -> Result<(), EncryptionServiceError> {
        let _writer = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let existing = encryption_network::Entity::find_by_id(network_id.to_string())
            .one(&self.db)
            .await?
            .ok_or(EncryptionServiceError::NetworkNotFound)?;
        self.require_one_of_one_row(&existing.key_backend)?;
        if is_half_created(&self.db, &existing).await? {
            return Err(EncryptionServiceError::NetworkNotFound);
        }

        let mut active: encryption_network::ActiveModel = existing.into();
        active.state = Set(NetworkState::Revoked.as_str().to_string());
        active.updated_at = Set(now_rfc3339());
        active.update(&self.db).await?;
        Ok(())
    }

    pub async fn verify_network_admin_invocation(
        &self,
        network_id: &NetworkId,
        action: &str,
        invocation: &NetworkAdminInvocation,
        body_value: &Value,
    ) -> Result<(), EncryptionServiceError> {
        if invocation.facts.ty != NETWORK_ADMIN_TYPE {
            return Err(EncryptionServiceError::WrongInvocationType);
        }
        if invocation.audience != self.node_did {
            return Err(EncryptionServiceError::AudienceMismatch);
        }
        if invocation.facts.target_node != self.node_did {
            return Err(EncryptionServiceError::TargetNodeMismatch);
        }
        if &invocation.facts.network_id != network_id {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        if invocation.facts.action != action {
            return Err(EncryptionServiceError::Unauthorized);
        }
        let cap = invocation
            .att
            .iter()
            .find(|c| c.can == action)
            .ok_or(EncryptionServiceError::Unauthorized)?;
        if !network_id_matches(&cap.with, network_id) {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        if !did_principal_matches(&invocation.issuer, network_id.owner_did()) {
            return Err(EncryptionServiceError::OwnerMismatch);
        }
        let expected_body_hash = canonical_hash(body_value);
        if expected_body_hash != invocation.facts.body_hash {
            return Err(EncryptionServiceError::HashMismatch("bodyHash"));
        }

        self.validate_invocation_time(invocation.not_before, invocation.exp)?;
        self.verify_decryption_signature(
            &invocation.issuer,
            &invocation.sig,
            &invocation.unsigned_payload(),
        )?;
        self.consume_nonce(&invocation.issuer, &invocation.nonce, invocation.exp)
            .await?;
        Ok(())
    }

    pub async fn verify_network_admin_authorized(
        &self,
        network_id: &NetworkId,
        action: &str,
        invocation: &InvocationInfo,
        body_value: &Value,
    ) -> Result<(), EncryptionServiceError> {
        let facts = native_network_admin_facts(invocation)?;
        if facts.ty != NETWORK_ADMIN_TYPE {
            return Err(EncryptionServiceError::WrongInvocationType);
        }
        if invocation.invocation.payload().audience != self.node_did.as_str() {
            return Err(EncryptionServiceError::AudienceMismatch);
        }
        if facts.target_node != self.node_did {
            return Err(EncryptionServiceError::TargetNodeMismatch);
        }
        if &facts.network_id != network_id {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        if facts.action != action {
            return Err(EncryptionServiceError::Unauthorized);
        }
        let cap = invocation
            .capabilities
            .iter()
            .find(|c| c.ability.to_string() == action)
            .ok_or(EncryptionServiceError::Unauthorized)?;
        if !network_id_matches(&cap.resource.to_string(), network_id) {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        let expected_body_hash = canonical_hash(body_value);
        if expected_body_hash != facts.body_hash {
            return Err(EncryptionServiceError::HashMismatch("bodyHash"));
        }

        let exp = native_invocation_exp(invocation)?;
        self.consume_nonce(
            &invocation.invoker,
            native_invocation_nonce(invocation)?,
            exp,
        )
        .await?;
        Ok(())
    }

    /// Verifies a key-admin invocation (`key.create`, `key.block`,
    /// `key.unblock`) for one key. The invocation carries exactly one
    /// capability, and it must name exactly this key.
    pub async fn verify_key_admin_authorized(
        &self,
        network_id: &NetworkId,
        key: &KeyLocation,
        action: &str,
        invocation: &InvocationInfo,
        body_value: &Value,
    ) -> Result<(), EncryptionServiceError> {
        let facts: KeyAdminFacts = native_typed_fact(invocation, KEY_ADMIN_TYPE)?;
        if invocation.invocation.payload().audience != self.node_did.as_str() {
            return Err(EncryptionServiceError::AudienceMismatch);
        }
        if facts.target_node != self.node_did {
            return Err(EncryptionServiceError::TargetNodeMismatch);
        }
        if &facts.network_id != network_id {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        if facts.key_path != key.path() || facts.action != action {
            return Err(EncryptionServiceError::Unauthorized);
        }
        let [cap] = invocation.capabilities.as_slice() else {
            return Err(EncryptionServiceError::Unauthorized);
        };
        if cap.ability.to_string() != action
            || !key_resource_matches(&cap.resource.to_string(), key)
        {
            return Err(EncryptionServiceError::Unauthorized);
        }
        if canonical_hash(body_value) != facts.body_hash {
            return Err(EncryptionServiceError::HashMismatch("bodyHash"));
        }

        let exp = native_invocation_exp(invocation)?;
        self.consume_nonce(
            &invocation.invoker,
            native_invocation_nonce(invocation)?,
            exp,
        )
        .await?;
        Ok(())
    }

    /// Verifies a key-describe invocation for one key. The invocation carries
    /// exactly one capability on this key, with one of the key-scoped
    /// abilities.
    pub async fn verify_key_describe_authorized(
        &self,
        network_id: &NetworkId,
        key: &KeyLocation,
        invocation: &InvocationInfo,
    ) -> Result<(), EncryptionServiceError> {
        let facts: KeyDescribeFacts = native_typed_fact(invocation, KEY_DESCRIBE_TYPE)?;
        if invocation.invocation.payload().audience != self.node_did.as_str() {
            return Err(EncryptionServiceError::AudienceMismatch);
        }
        if facts.target_node != self.node_did {
            return Err(EncryptionServiceError::TargetNodeMismatch);
        }
        if &facts.network_id != network_id {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        if facts.key_path != key.path() {
            return Err(EncryptionServiceError::Unauthorized);
        }
        let [cap] = invocation.capabilities.as_slice() else {
            return Err(EncryptionServiceError::Unauthorized);
        };
        let ability = cap.ability.to_string();
        if !KEY_DESCRIBE_ABILITIES.contains(&ability.as_str())
            || !key_resource_matches(&cap.resource.to_string(), key)
        {
            return Err(EncryptionServiceError::Unauthorized);
        }

        let exp = native_invocation_exp(invocation)?;
        self.consume_nonce(
            &invocation.invoker,
            native_invocation_nonce(invocation)?,
            exp,
        )
        .await?;
        Ok(())
    }

    /// Verify a decrypt invocation + body and produce a signed response with
    /// the symmetric key rewrapped to the receiver public key.
    ///
    /// `body_value` is the raw JSON the client posted. We canonicalize it
    /// ourselves so the body-hash binding does not depend on client-side
    /// formatting.
    pub async fn decrypt(
        &self,
        network_id: &NetworkId,
        invocation: &DecryptInvocation,
        body_value: &Value,
    ) -> Result<VerifiedDecrypt, EncryptionServiceError> {
        let body: DecryptRequestBody = serde_json::from_value(body_value.clone())
            .map_err(|e| EncryptionServiceError::InvalidBody(e.to_string()))?;

        // ---- Static invariants ----
        if body.ty != DECRYPT_REQUEST_TYPE || invocation.facts.ty != DECRYPT_REQUEST_TYPE {
            return Err(EncryptionServiceError::WrongInvocationType);
        }
        if invocation.audience != self.node_did {
            self.record_audit(invocation, network_id, "denied:audience")
                .await?;
            return Err(EncryptionServiceError::AudienceMismatch);
        }
        if invocation.facts.target_node != self.node_did || body.target_node != self.node_did {
            self.record_audit(invocation, network_id, "denied:target-node")
                .await?;
            return Err(EncryptionServiceError::TargetNodeMismatch);
        }
        if &invocation.facts.network_id != network_id || &body.network_id != network_id {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        self.verify_invocation_signature(invocation)?;

        // Capability binding.
        let cap = invocation
            .att
            .iter()
            .find(|c| c.can == DECRYPT_ACTION)
            .ok_or(EncryptionServiceError::Unauthorized)?;
        if !network_id_matches(&cap.with, network_id) {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        check_decrypt_scope(
            &DecryptTarget::Root(network_id.clone()),
            &cap.with,
            &body,
            &invocation.facts,
        )?;
        if !did_principal_matches(&invocation.issuer, network_id.owner_did()) {
            return Err(EncryptionServiceError::OwnerMismatch);
        }

        // ---- Network state ----
        let descriptor = self.get_network(network_id).await?;
        require_one_of_one(descriptor.key_backend)?;
        match descriptor.state {
            NetworkState::Active => {}
            NetworkState::Revoked => {
                self.record_audit(invocation, network_id, "denied:revoked")
                    .await?;
                return Err(EncryptionServiceError::NetworkRevoked);
            }
            other => {
                self.record_audit(invocation, network_id, "denied:state")
                    .await?;
                return Err(EncryptionServiceError::NetworkNotActive(
                    other.as_str().to_string(),
                ));
            }
        }
        check_alg_and_version(
            &DecryptTarget::Root(network_id.clone()),
            &descriptor,
            &body,
            &invocation.facts,
        )?;

        // ---- Time bounds ----
        self.validate_invocation_time(invocation.not_before, invocation.exp)?;

        // ---- Hash bindings ----
        let receiver_key_bytes =
            decode_base64(&body.receiver_public_key).map_err(EncryptionServiceError::Base64)?;
        let wrapped_key_bytes =
            decode_base64(&body.encrypted_symmetric_key).map_err(EncryptionServiceError::Base64)?;
        check_receiver_public_key(&receiver_key_bytes)?;
        check_wrapped_algorithm(&body.alg, &wrapped_key_bytes)?;
        self.check_key_wrap_policy(&wrapped_key_bytes)?;

        let expected_receiver_hash =
            canonical_hash(&Value::String(body.receiver_public_key.clone()));
        if expected_receiver_hash != body.receiver_public_key_hash
            || expected_receiver_hash != invocation.facts.receiver_public_key_hash
        {
            self.record_audit(invocation, network_id, "denied:receiver-hash")
                .await?;
            return Err(EncryptionServiceError::HashMismatch(
                "receiverPublicKeyHash",
            ));
        }

        let expected_key_hash =
            canonical_hash(&Value::String(body.encrypted_symmetric_key.clone()));
        if expected_key_hash != body.encrypted_symmetric_key_hash
            || expected_key_hash != invocation.facts.encrypted_symmetric_key_hash
        {
            self.record_audit(invocation, network_id, "denied:key-hash")
                .await?;
            return Err(EncryptionServiceError::HashMismatch(
                "encryptedSymmetricKeyHash",
            ));
        }

        let expected_body_hash = canonical_hash(body_value);
        if expected_body_hash != invocation.facts.body_hash {
            self.record_audit(invocation, network_id, "denied:body-hash")
                .await?;
            return Err(EncryptionServiceError::HashMismatch("bodyHash"));
        }

        // ---- Replay protection ----
        let invocation_cid = invocation.cid();
        let request_hash =
            hash_hex(&[invocation_cid.as_bytes(), expected_body_hash.as_bytes()].concat());
        if let Err(err) = self
            .consume_nonce(&invocation.issuer, &invocation.nonce, invocation.exp)
            .await
        {
            if matches!(err, EncryptionServiceError::NonceReplay) {
                self.record_audit(invocation, network_id, "denied:replay")
                    .await?;
            }
            return Err(err);
        }

        // ---- Unwrap + rewrap ----
        let network_row = encryption_network::Entity::find_by_id(network_id.to_string())
            .one(&self.db)
            .await?
            .ok_or(EncryptionServiceError::NetworkNotFound)?;
        let sealed_private_key =
            network_row
                .sealed_private_key
                .as_deref()
                .ok_or(EncryptionServiceError::Backend(
                    KeyBackendError::SealedKeyMissing,
                ))?;
        let network_urn = network_id.to_string();
        let context = KeyWrapContext {
            purpose: KeyWrapPurpose::NetworkKey,
            network_id: &network_urn,
            key_path: "",
            key_version: descriptor.key_version,
            metadata: None,
        };
        let symmetric = Zeroizing::new(self.backend.unwrap(
            sealed_private_key,
            &wrapped_key_bytes,
            &context,
        )?);
        let response_context = KeyWrapContext {
            purpose: KeyWrapPurpose::ReceiverKey,
            ..context
        };
        let rewrapped = self.backend.rewrap(
            &symmetric,
            &receiver_key_bytes,
            &response_context,
            self.key_wrap_version,
        )?;

        let mut response = DecryptResponseBody {
            ty: DECRYPT_RESULT_TYPE.to_string(),
            target_node: self.node_did.clone(),
            network_id: network_id.clone(),
            invocation_cid: invocation_cid.clone(),
            encrypted_symmetric_key_hash: expected_key_hash,
            receiver_public_key_hash: expected_receiver_hash,
            wrapped_key: encode_base64(&rewrapped),
            alg: self.key_wrap_version.alg().to_string(),
            key_version: descriptor.key_version,
            request_hash: request_hash.clone(),
            node_id: self.node_did.clone(),
            node_signature: String::new(),
        };
        response.node_signature = self.sign_response(&response)?;

        self.record_audit(invocation, network_id, "allowed").await?;

        Ok(VerifiedDecrypt {
            response,
            request_hash,
        })
    }

    /// Decrypt path for native TinyCloud UCAN invocations produced by
    /// node-sdk's `invokeAny`. Signature/proof-chain validation is performed
    /// by the node auth DAG before this method is called.
    pub async fn validate_authorized_decrypt_request(
        &self,
        target: &DecryptTarget,
        invocation: &InvocationInfo,
        body_value: &Value,
    ) -> Result<(), EncryptionServiceError> {
        let network_id = target.network_id();
        let body: DecryptRequestBody = serde_json::from_value(body_value.clone())
            .map_err(|e| EncryptionServiceError::InvalidBody(e.to_string()))?;
        let facts = native_decrypt_facts(invocation)?;
        if body.ty != DECRYPT_REQUEST_TYPE || facts.ty != DECRYPT_REQUEST_TYPE {
            return Err(EncryptionServiceError::WrongInvocationType);
        }
        if invocation.invocation.payload().audience != self.node_did.as_str() {
            return Err(EncryptionServiceError::AudienceMismatch);
        }
        if facts.target_node != self.node_did || body.target_node != self.node_did {
            return Err(EncryptionServiceError::TargetNodeMismatch);
        }
        if &facts.network_id != network_id || &body.network_id != network_id {
            return Err(EncryptionServiceError::NetworkMismatch);
        }
        let capability = invocation
            .capabilities
            .iter()
            .find(|capability| capability.ability.to_string() == DECRYPT_ACTION)
            .ok_or(EncryptionServiceError::Unauthorized)?;
        check_decrypt_scope(target, &capability.resource.to_string(), &body, &facts)?;
        let descriptor = self.get_network(network_id).await?;
        require_one_of_one(descriptor.key_backend)?;
        if descriptor.state != NetworkState::Active {
            return Err(EncryptionServiceError::NetworkNotActive(
                descriptor.state.as_str().to_string(),
            ));
        }
        check_alg_and_version(target, &descriptor, &body, &facts)?;
        self.validate_invocation_time(
            native_invocation_not_before(invocation),
            native_invocation_exp(invocation)?,
        )?;
        let receiver_key =
            decode_base64(&body.receiver_public_key).map_err(EncryptionServiceError::Base64)?;
        check_receiver_public_key(&receiver_key)?;
        let wrapped =
            decode_base64(&body.encrypted_symmetric_key).map_err(EncryptionServiceError::Base64)?;
        check_wrapped_algorithm(&body.alg, &wrapped)?;
        self.check_key_wrap_policy(&wrapped)?;
        let receiver_hash = canonical_hash(&Value::String(body.receiver_public_key.clone()));
        let key_hash = canonical_hash(&Value::String(body.encrypted_symmetric_key.clone()));
        if receiver_hash != body.receiver_public_key_hash
            || receiver_hash != facts.receiver_public_key_hash
            || key_hash != body.encrypted_symmetric_key_hash
            || key_hash != facts.encrypted_symmetric_key_hash
            || canonical_hash(body_value) != facts.body_hash
        {
            return Err(EncryptionServiceError::HashMismatch("bodyHash"));
        }
        Ok(())
    }

    pub async fn decrypt_authorized(
        &self,
        target: &DecryptTarget,
        invocation: &InvocationInfo,
        body_value: &Value,
    ) -> Result<VerifiedDecrypt, EncryptionServiceError> {
        let network_id = target.network_id();
        let body: DecryptRequestBody = serde_json::from_value(body_value.clone())
            .map_err(|e| EncryptionServiceError::InvalidBody(e.to_string()))?;
        let facts = native_decrypt_facts(invocation)?;

        if body.ty != DECRYPT_REQUEST_TYPE || facts.ty != DECRYPT_REQUEST_TYPE {
            return Err(EncryptionServiceError::WrongInvocationType);
        }
        if invocation.invocation.payload().audience != self.node_did.as_str() {
            self.record_native_audit(invocation, target, &facts, "denied:audience")
                .await?;
            return Err(EncryptionServiceError::AudienceMismatch);
        }
        if facts.target_node != self.node_did || body.target_node != self.node_did {
            self.record_native_audit(invocation, target, &facts, "denied:target-node")
                .await?;
            return Err(EncryptionServiceError::TargetNodeMismatch);
        }
        if &facts.network_id != network_id || &body.network_id != network_id {
            return Err(EncryptionServiceError::NetworkMismatch);
        }

        let cap = invocation
            .capabilities
            .iter()
            .find(|c| c.ability.to_string() == DECRYPT_ACTION)
            .ok_or(EncryptionServiceError::Unauthorized)?;
        check_decrypt_scope(target, &cap.resource.to_string(), &body, &facts)?;

        let (descriptor, sealed_private_key) = self.load_network(network_id).await?;
        require_one_of_one(descriptor.key_backend)?;
        match descriptor.state {
            NetworkState::Active => {}
            NetworkState::Revoked => {
                self.record_native_audit(invocation, target, &facts, "denied:revoked")
                    .await?;
                return Err(EncryptionServiceError::NetworkRevoked);
            }
            other => {
                self.record_native_audit(invocation, target, &facts, "denied:state")
                    .await?;
                return Err(EncryptionServiceError::NetworkNotActive(
                    other.as_str().to_string(),
                ));
            }
        }
        check_alg_and_version(target, &descriptor, &body, &facts)?;

        let exp = native_invocation_exp(invocation)?;
        self.validate_invocation_time(native_invocation_not_before(invocation), exp)?;

        let receiver_key_bytes =
            decode_base64(&body.receiver_public_key).map_err(EncryptionServiceError::Base64)?;
        check_receiver_public_key(&receiver_key_bytes)?;
        let wrapped_key_bytes =
            decode_base64(&body.encrypted_symmetric_key).map_err(EncryptionServiceError::Base64)?;
        check_wrapped_algorithm(&body.alg, &wrapped_key_bytes)?;
        self.check_key_wrap_policy(&wrapped_key_bytes)?;

        let expected_receiver_hash =
            canonical_hash(&Value::String(body.receiver_public_key.clone()));
        if expected_receiver_hash != body.receiver_public_key_hash
            || expected_receiver_hash != facts.receiver_public_key_hash
        {
            self.record_native_audit(invocation, target, &facts, "denied:receiver-hash")
                .await?;
            return Err(EncryptionServiceError::HashMismatch(
                "receiverPublicKeyHash",
            ));
        }

        let expected_key_hash =
            canonical_hash(&Value::String(body.encrypted_symmetric_key.clone()));
        if expected_key_hash != body.encrypted_symmetric_key_hash
            || expected_key_hash != facts.encrypted_symmetric_key_hash
        {
            self.record_native_audit(invocation, target, &facts, "denied:key-hash")
                .await?;
            return Err(EncryptionServiceError::HashMismatch(
                "encryptedSymmetricKeyHash",
            ));
        }

        let expected_body_hash = canonical_hash(body_value);
        if expected_body_hash != facts.body_hash {
            self.record_native_audit(invocation, target, &facts, "denied:body-hash")
                .await?;
            return Err(EncryptionServiceError::HashMismatch("bodyHash"));
        }

        let invocation_cid = native_invocation_cid(invocation)?;
        let request_hash =
            hash_hex(&[invocation_cid.as_bytes(), expected_body_hash.as_bytes()].concat());
        // `/invoke` owns the single common invoker+nonce reservation for both KV and decrypt.
        // This helper runs only after that reservation and must not consume the legacy
        // encryption_nonce table a second time. The direct encryption route also reaches this
        // helper without a reservation of its own; that gap is unchanged here.

        let network_urn = network_id.to_string();
        let context = KeyWrapContext {
            purpose: KeyWrapPurpose::NetworkKey,
            network_id: &network_urn,
            key_path: body.key_path.as_deref().unwrap_or(""),
            key_version: body.key_version,
            metadata: None,
        };
        let (key_version, symmetric) = match target {
            DecryptTarget::Root(_) => {
                let sealed_private_key =
                    sealed_private_key
                        .as_deref()
                        .ok_or(EncryptionServiceError::Backend(
                            KeyBackendError::SealedKeyMissing,
                        ))?;
                let symmetric = self
                    .backend
                    .unwrap(sealed_private_key, &wrapped_key_bytes, &context)
                    .map_err(|err| {
                        if matches!(
                            err,
                            KeyBackendError::SealedKeyMissing
                                | KeyBackendError::SealedKeyUnreadable
                        ) {
                            EncryptionServiceError::Backend(err)
                        } else {
                            EncryptionServiceError::KeyUnwrapFailed(err)
                        }
                    })?;
                (descriptor.key_version, symmetric)
            }
            DecryptTarget::Key { loc, .. } => {
                // Network and key state are read inside `unwrap_named_key`,
                // after reservation and immediately before unwrap.
                let (key_version, symmetric) = match self
                    .unwrap_named_key(loc, &wrapped_key_bytes, body.key_version)
                    .await
                {
                    Ok(unwrapped) => unwrapped,
                    Err(err) => {
                        self.record_native_audit(
                            invocation,
                            target,
                            &facts,
                            key_denial_outcome(&err),
                        )
                        .await?;
                        return Err(err);
                    }
                };
                (key_version, symmetric)
            }
        };
        let symmetric = Zeroizing::new(symmetric);
        let response_context = KeyWrapContext {
            purpose: KeyWrapPurpose::ReceiverKey,
            key_version,
            ..context
        };
        let rewrapped = self.backend.rewrap(
            &symmetric,
            &receiver_key_bytes,
            &response_context,
            self.key_wrap_version,
        )?;

        let mut response = DecryptResponseBody {
            ty: DECRYPT_RESULT_TYPE.to_string(),
            target_node: self.node_did.clone(),
            network_id: network_id.clone(),
            invocation_cid: invocation_cid.clone(),
            encrypted_symmetric_key_hash: expected_key_hash,
            receiver_public_key_hash: expected_receiver_hash,
            wrapped_key: encode_base64(&rewrapped),
            alg: self.key_wrap_version.alg().to_string(),
            key_version,
            request_hash: request_hash.clone(),
            node_id: self.node_did.clone(),
            node_signature: String::new(),
        };
        response.node_signature = self.sign_response(&response)?;

        self.record_native_audit(invocation, target, &facts, "allowed")
            .await?;

        Ok(VerifiedDecrypt {
            response,
            request_hash,
        })
    }

    fn sign_response(
        &self,
        response: &DecryptResponseBody,
    ) -> Result<String, EncryptionServiceError> {
        let mut value = serde_json::to_value(response)
            .map_err(|err| EncryptionServiceError::Signing(err.to_string()))?;
        if let Value::Object(map) = &mut value {
            map.remove("nodeSignature");
        }
        let message = canonical_json_bytes(&value);
        if let Some(keypair) = &self.node_keypair {
            let signature = keypair
                .sign(&message)
                .map_err(|err| EncryptionServiceError::Signing(err.to_string()))?;
            return Ok(encode_base64(&signature));
        }

        // Unit tests can construct the service with only a node DID. Keep the
        // wire format as base64 bytes even for that unsigned test mode.
        Ok(encode_base64(&hash_hex(&message).into_bytes()))
    }

    fn verify_invocation_signature(
        &self,
        invocation: &DecryptInvocation,
    ) -> Result<(), EncryptionServiceError> {
        self.verify_decryption_signature(
            &invocation.issuer,
            &invocation.sig,
            &invocation.unsigned_payload(),
        )
    }

    fn verify_decryption_signature(
        &self,
        issuer: &str,
        sig: &str,
        payload: &Value,
    ) -> Result<(), EncryptionServiceError> {
        let public_key =
            did_key_public_key(issuer).map_err(EncryptionServiceError::SignatureInvalid)?;
        let sig = decode_base64(sig)
            .map_err(|err| EncryptionServiceError::SignatureInvalid(err.to_string()))?;
        let message = canonical_json_bytes(payload);
        if public_key.verify(&message, &sig) {
            return Ok(());
        }
        Err(EncryptionServiceError::SignatureInvalid(
            "signature does not verify for issuer did:key".to_string(),
        ))
    }

    fn validate_invocation_time(
        &self,
        not_before: Option<i64>,
        exp: i64,
    ) -> Result<(), EncryptionServiceError> {
        let now_ts = OffsetDateTime::now_utc().unix_timestamp();
        if let Some(nbf) = not_before {
            if now_ts < nbf {
                return Err(EncryptionServiceError::NotYetValid);
            }
        }
        if exp <= now_ts {
            return Err(EncryptionServiceError::Expired);
        }
        if exp - now_ts > self.invocation_ttl_seconds {
            return Err(EncryptionServiceError::Expired);
        }
        Ok(())
    }

    async fn consume_nonce(
        &self,
        requester_did: &str,
        nonce: &str,
        exp: i64,
    ) -> Result<(), EncryptionServiceError> {
        self.consume_nonce_until(requester_did, nonce, exp).await
    }

    /// Consumes the nonce of a node-bound invocation for a caller outside
    /// this crate (the threshold-member admission). Refuses an invocation
    /// whose expiry is not after `now` before anything is written, then
    /// records `(invoker, nonce)` until `expires_at` (unix seconds). A second
    /// use of the same pair is `NonceReplay`.
    pub async fn consume_unexpired_invocation_nonce(
        &self,
        invoker: &str,
        nonce: &str,
        expires_at: i64,
        now: OffsetDateTime,
    ) -> Result<(), EncryptionServiceError> {
        if expires_at <= now.unix_timestamp() {
            return Err(EncryptionServiceError::Expired);
        }
        self.consume_nonce_until(invoker, nonce, expires_at).await
    }

    /// Records `(requester_did, nonce)` as used until `expires_at` (unix
    /// seconds). A second insert of the same pair is `NonceReplay`.
    pub(super) async fn consume_nonce_until(
        &self,
        requester_did: &str,
        nonce: &str,
        expires_at: i64,
    ) -> Result<(), EncryptionServiceError> {
        let nonce_expires_at = OffsetDateTime::from_unix_timestamp(expires_at)
            .unwrap_or_else(|_| OffsetDateTime::now_utc())
            .format(&Rfc3339)
            .unwrap_or_else(|_| now_rfc3339());
        let insert = encryption_nonce::ActiveModel {
            requester_did: Set(requester_did.to_string()),
            nonce: Set(nonce.to_string()),
            expires_at: Set(nonce_expires_at),
        };
        if let Err(err) = insert.insert(&self.db).await {
            if is_unique_violation(&err) {
                return Err(EncryptionServiceError::NonceReplay);
            }
            return Err(err.into());
        }
        Ok(())
    }

    async fn record_audit(
        &self,
        invocation: &DecryptInvocation,
        network_id: &NetworkId,
        outcome: &str,
    ) -> Result<(), EncryptionServiceError> {
        let cid = invocation.cid();
        let request_hash =
            hash_hex(&[cid.as_bytes(), invocation.facts.body_hash.as_bytes()].concat());
        // Upsert-style: if the same request hash + outcome arrives twice (e.g.
        // replay attempt) we keep the first decision. Ignore unique conflicts.
        let row = encryption_audit::ActiveModel {
            request_hash: Set(request_hash),
            requester: Set(invocation.issuer.clone()),
            network_id: Set(network_id.to_string()),
            node_id: Set(self.node_did.clone()),
            outcome: Set(outcome.to_string()),
            decided_at: Set(now_rfc3339()),
            key_path: Set(None),
        };
        if let Err(err) = row.insert(&self.db).await {
            if !is_unique_violation(&err) {
                return Err(err.into());
            }
        }
        Ok(())
    }

    async fn record_native_audit(
        &self,
        invocation: &InvocationInfo,
        target: &DecryptTarget,
        facts: &DecryptFacts,
        outcome: &str,
    ) -> Result<(), EncryptionServiceError> {
        let cid = native_invocation_cid(invocation)?;
        let request_hash = hash_hex(&[cid.as_bytes(), facts.body_hash.as_bytes()].concat());
        // The audit row names the decrypt target, never the request or facts: this runs before
        // `check_decrypt_scope`, so `facts.key_path` is unchecked and may name another key.
        let key_path = match target {
            DecryptTarget::Root(_) => None,
            DecryptTarget::Key { loc, .. } => Some(loc.path().to_string()),
        };
        let row = encryption_audit::ActiveModel {
            request_hash: Set(request_hash),
            requester: Set(invocation.invoker.clone()),
            network_id: Set(target.network_id().to_string()),
            node_id: Set(self.node_did.clone()),
            outcome: Set(outcome.to_string()),
            decided_at: Set(now_rfc3339()),
            key_path: Set(key_path),
        };
        if let Err(err) = row.insert(&self.db).await {
            if !is_unique_violation(&err) {
                return Err(err.into());
            }
        }
        Ok(())
    }
}

/// Refuses a threshold network on an operation of the one-of-one backend.
fn require_one_of_one(kind: KeyBackendKind) -> Result<(), EncryptionServiceError> {
    match kind {
        KeyBackendKind::Threshold => Err(EncryptionServiceError::KeyBackendMismatch),
        KeyBackendKind::LocalOneOfOne | KeyBackendKind::Dstack => Ok(()),
    }
}

fn native_decrypt_facts(
    invocation: &InvocationInfo,
) -> Result<DecryptFacts, EncryptionServiceError> {
    native_fact(invocation)
}

/// Refuses a receiver key that cannot receive a wrap (wrong length or a low-order point).
/// Runs before the `/invoke` replay reservation, so a refused request is not consumed.
fn check_receiver_public_key(receiver_key: &[u8]) -> Result<(), EncryptionServiceError> {
    validate_receiver_public_key(receiver_key)
        .map_err(|_| EncryptionServiceError::InvalidReceiverPublicKey)
}

fn native_network_admin_facts(
    invocation: &InvocationInfo,
) -> Result<NetworkAdminFacts, EncryptionServiceError> {
    native_fact(invocation)
}

fn native_fact<T>(invocation: &InvocationInfo) -> Result<T, EncryptionServiceError>
where
    T: for<'de> Deserialize<'de>,
{
    invocation
        .invocation
        .payload()
        .facts
        .as_ref()
        .and_then(|facts| {
            facts
                .iter()
                .find_map(|fact| serde_json::from_value::<T>(fact.clone()).ok())
        })
        .ok_or_else(|| {
            EncryptionServiceError::InvalidBody("missing encryption invocation facts".to_string())
        })
}

/// Finds the fact whose `type` matches `ty` and decodes it. A missing match is
/// `WrongInvocationType`, so a fact of another kind is refused before its
/// fields are read.
fn native_typed_fact<T>(invocation: &InvocationInfo, ty: &str) -> Result<T, EncryptionServiceError>
where
    T: for<'de> Deserialize<'de>,
{
    let facts = invocation
        .invocation
        .payload()
        .facts
        .as_deref()
        .unwrap_or_default();
    let fact = facts
        .iter()
        .find(|fact| fact.get("type").and_then(Value::as_str) == Some(ty))
        .ok_or(EncryptionServiceError::WrongInvocationType)?;
    serde_json::from_value::<T>(fact.clone()).map_err(|error| {
        EncryptionServiceError::InvalidBody(format!("malformed invocation fact: {error}"))
    })
}

/// True only when `resource` is the URN of exactly `key`. Prefixes, the bare
/// network and other keys are not a match.
fn key_resource_matches(resource: &str, key: &KeyLocation) -> bool {
    matches!(key_id::parse(resource), Ok(EncryptionResource::Key(loc)) if &loc == key)
}

fn native_invocation_exp(invocation: &InvocationInfo) -> Result<i64, EncryptionServiceError> {
    Ok(invocation.invocation.payload().expiration.as_seconds() as i64)
}

fn native_invocation_not_before(invocation: &InvocationInfo) -> Option<i64> {
    invocation
        .invocation
        .payload()
        .not_before
        .map(|time| time.as_seconds() as i64)
}

fn native_invocation_nonce(invocation: &InvocationInfo) -> Result<&str, EncryptionServiceError> {
    invocation
        .invocation
        .payload()
        .nonce
        .as_deref()
        .ok_or_else(|| EncryptionServiceError::InvalidBody("missing nonce".to_string()))
}

fn native_invocation_cid(invocation: &InvocationInfo) -> Result<String, EncryptionServiceError> {
    let encoded = invocation
        .invocation
        .encode()
        .map_err(|err| EncryptionServiceError::InvalidBody(err.to_string()))?;
    Ok(hash(encoded.as_bytes()).to_cid(0x55).to_string())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WellKnownRecord {
    pub network_id: String,
    pub owner_did: String,
    pub name: String,
    pub alg: String,
    pub key_version: i64,
    #[serde(rename = "publicEncryptionKey")]
    pub public_encryption_key: String,
    pub state: String,
    pub key_backend: String,
}

impl From<&NetworkDescriptor> for WellKnownRecord {
    fn from(d: &NetworkDescriptor) -> Self {
        Self {
            network_id: d.network_id.to_string(),
            owner_did: d.owner_did.clone(),
            name: d.name.clone(),
            alg: d.alg.clone(),
            key_version: d.key_version,
            public_encryption_key: encode_base64(&d.public_encryption_key),
            state: d.state.as_str().to_string(),
            key_backend: d.key_backend.as_str().to_string(),
        }
    }
}

pub(super) fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// An active network row with no member, left by an earlier create. Every
/// lookup answers it as a missing network until a create completes it.
pub(super) async fn is_half_created<C: sea_orm::ConnectionTrait>(
    db: &C,
    row: &encryption_network::Model,
) -> Result<bool, DbErr> {
    if row.state != NetworkState::Active.as_str() {
        return Ok(false);
    }
    let members = encryption_network_member::Entity::find()
        .filter(encryption_network_member::Column::NetworkId.eq(row.network_id.clone()))
        .count(db)
        .await?;
    Ok(members == 0)
}

pub(super) fn is_unique_violation(err: &DbErr) -> bool {
    let s = err.to_string().to_lowercase();
    s.contains("unique") || s.contains("primary") || s.contains("duplicate")
}

fn is_supported_unique_violation(err: &DbErr) -> bool {
    let (DbErr::Conn(RuntimeErr::SqlxError(SqlxError::Database(database)))
    | DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(database)))
    | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(database)))) = err
    else {
        return false;
    };

    matches!(database.code().as_deref(), Some("23505" | "1555" | "2067"))
}

fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn decode_base64(s: &str) -> Result<Vec<u8>, &'static str> {
    STANDARD.decode(s).map_err(|_| "invalid base64")
}

/// TC-1500: an Ed25519 `did:key` with the `0xed 0x01` multicodec, length-checked before
/// decoding. The one-byte `0xed` form is refused.
fn did_key_public_key(did: &str) -> Result<PublicKey, String> {
    let bytes = tinycloud_auth::share_email_evidence::did_key_public_key(did)
        .map_err(|_| "issuer must be an ed25519 did:key".to_string())?;
    let ed = libp2p::identity::ed25519::PublicKey::try_from_bytes(&bytes)
        .map_err(|err| err.to_string())?;
    Ok(ed.into())
}
