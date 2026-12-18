//! Signing key lifecycle, row-bound authenticated storage, audience policy,
//! and deletion-ledger-backed erasure.

use std::sync::Arc;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use rand::RngCore;
use sea_orm::{
    sea_query::Expr, ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait,
    DatabaseTransaction, DbBackend, DbErr, EntityTrait, QueryFilter, QueryOrder, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::{
    identity::did_principal_matches,
    share_email_evidence::{did_key_public_key, ed25519_did_key_from_public_key},
};
use zeroize::Zeroizing;

use crate::{
    db::begin_write_transaction,
    db_pool::RecoveringConnection,
    encryption::{ColumnEncryption, FORMAT_V2},
    encryption_network::service::is_unique_violation,
    models::signing_key,
};

use super::{
    delete_auth::{authorize_owner_delete, owner_from_delete_header, SigningDeleteTarget},
    deletion_ledger::{
        intent_committed, SigningDeletionLedger, SigningDeletionLedgerError, SigningIntent,
        SigningLedgerKey, SigningRecord, KEY_STATE_ACTIVE, KEY_STATE_BLOCKED, KEY_STATE_DELETED,
    },
    kb_jwt::{sign_kb_jwt, sign_rebind_proof, KbJwtError, RebindProofKind},
    key_id::{
        path_starts_with, validate_canonical_signing_owner, validate_key_path,
        validate_opaque_app_alias, SigningKeyLocation, EMAIL_HELD_PROFILE, EMAIL_KEY_HELD_PROFILE,
    },
    rebind_auth::{authorize_owner_rebind, owner_from_rebind_header, SigningRebindRequest},
    seal::{
        derive_verified_ed25519_key, seal_seed, unseal_seed, SealError,
        SIGNING_PURPOSE_SD_JWT_KB_V1,
    },
};

pub const SIGNING_KEY_KIND_ED25519: &str = "ed25519";

#[derive(Debug, Error)]
pub enum SigningServiceError {
    #[error("key_path_invalid: {0}")]
    InvalidKeyPath(String),
    #[error("invalid_input: {0}")]
    InvalidInput(String),
    #[error("owner_required: {0}")]
    OwnerOnly(String),
    #[error("key_not_found: signing key not found")]
    KeyNotFound,
    #[error("key_blocked: signing key is blocked")]
    KeyBlocked,
    #[error("key_deleted: signing key has been deleted")]
    KeyDeleted,
    #[error("key_exists: {0}")]
    Conflict(String),
    #[error("signing_failed: storage check failed: {0}")]
    Seal(#[from] SealError),
    #[error("signing_failed: {0}")]
    Jwt(#[from] KbJwtError),
    #[error("witness_audience_forbidden: witness audience is refused for kb+jwt")]
    WitnessAudienceRefused,
    #[error("signing_failed: corrupt signing key row")]
    CorruptKeyRow,
    #[error("signing_failed: deletion ledger error: {0}")]
    DeletionLedger(String),
    #[error("signing_failed: database error: {0}")]
    Db(#[from] DbErr),
}

impl From<SigningDeletionLedgerError> for SigningServiceError {
    fn from(value: SigningDeletionLedgerError) -> Self {
        Self::DeletionLedger(value.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningEd25519PublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningKeyDescriptor {
    pub owner_did: String,
    pub key_path: String,
    pub key_urn: String,
    pub purpose: String,
    pub alg: String,
    pub kind: String,
    pub state: String,
    pub holder_did: String,
    pub did_key: String,
    pub jwk: SigningEd25519PublicJwk,
    pub public_key_b64: String,
    pub key_version: i64,
    pub deletable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_alias: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedKbJwt {
    pub kb_jwt: String,
    pub holder_did: String,
    pub did_key: String,
    pub key_version: i64,
    pub issued_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRebindProof {
    pub proof_type: String,
    pub alg: String,
    pub signature: String,
    pub signer_did: String,
    pub target_did: String,
    pub key_version: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_child_iat: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_child_exp: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningDeleteOutcome {
    pub deleted: bool,
    pub owner_did: String,
    pub key_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_did: Option<String>,
    pub deleted_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_seq: Option<u64>,
    pub deleted_paths: Vec<String>,
    pub already_deleted: Vec<String>,
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn descriptor_from_row(
    row: &signing_key::Model,
) -> Result<SigningKeyDescriptor, SigningServiceError> {
    let loc = SigningKeyLocation::new(&row.owner_did, &row.key_path)
        .map_err(|_| SigningServiceError::CorruptKeyRow)?;
    if row.public_key.len() != 32 {
        return Err(SigningServiceError::CorruptKeyRow);
    }
    Ok(SigningKeyDescriptor {
        owner_did: row.owner_did.clone(),
        key_path: row.key_path.clone(),
        key_urn: loc.key_urn(),
        purpose: row.purpose.clone(),
        alg: "EdDSA".to_string(),
        kind: row.kind.clone(),
        state: row.state.clone(),
        holder_did: row.did_key.clone(),
        did_key: row.did_key.clone(),
        jwk: SigningEd25519PublicJwk {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x: URL_SAFE_NO_PAD.encode(&row.public_key),
        },
        public_key_b64: STANDARD.encode(&row.public_key),
        key_version: row.key_version,
        deletable: true,
        app_alias: row.app_alias.clone(),
        created_at: row.created_at.clone(),
        updated_at: row.updated_at.clone(),
    })
}

#[derive(Clone)]
pub struct SigningService {
    db: RecoveringConnection,
    keyring: ColumnEncryption,
    node_did: String,
    witness_audiences: Vec<String>,
    deletion_ledger: Option<Arc<SigningDeletionLedger>>,
    sqlite_writer_lock: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl SigningService {
    pub fn new(
        db: RecoveringConnection,
        keyring: ColumnEncryption,
        node_did: String,
        witness_audiences: Vec<String>,
        deletion_ledger: Option<Arc<SigningDeletionLedger>>,
    ) -> Self {
        let sqlite_writer_lock = if db.get_database_backend() == DbBackend::Sqlite {
            Some(Arc::new(tokio::sync::Mutex::new(())))
        } else {
            None
        };
        Self {
            db,
            keyring,
            node_did,
            witness_audiences,
            deletion_ledger,
            sqlite_writer_lock,
        }
    }

    pub fn db(&self) -> &RecoveringConnection {
        &self.db
    }

    pub fn node_did(&self) -> &str {
        &self.node_did
    }

    pub fn witness_audiences(&self) -> &[String] {
        &self.witness_audiences
    }

    pub async fn create_key(
        &self,
        owner_did: &str,
        key_path: &str,
        purpose: Option<&str>,
        app_alias: Option<&str>,
    ) -> Result<SigningKeyDescriptor, SigningServiceError> {
        let purpose = purpose.unwrap_or(SIGNING_PURPOSE_SD_JWT_KB_V1);
        if purpose != SIGNING_PURPOSE_SD_JWT_KB_V1 {
            return Err(SigningServiceError::Seal(SealError::UnsupportedPurpose));
        }
        let clean_alias = app_alias
            .map(|alias| validate_opaque_app_alias(alias).map(str::to_string))
            .transpose()
            .map_err(|e| SigningServiceError::InvalidInput(e.to_string()))?;
        let loc = SigningKeyLocation::new(owner_did, key_path)
            .map_err(|e| SigningServiceError::InvalidKeyPath(e.to_string()))?;

        let _guard = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = begin_write_transaction(&self.db, None).await?;
        let existing =
            signing_key::Entity::find_by_id((loc.owner_did().to_string(), loc.path().to_string()))
                .one(&tx)
                .await?;

        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(seed.as_mut());
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let did_key = ed25519_did_key_from_public_key(&public_key)
            .map_err(|_| SigningServiceError::CorruptKeyRow)?;
        let now = now_rfc3339();

        let model = match existing {
            Some(row) if row.state != KEY_STATE_DELETED => {
                if row.purpose != purpose || (clean_alias.is_some() && row.app_alias != clean_alias)
                {
                    return Err(SigningServiceError::Conflict(
                        "key exists with a different configuration".to_string(),
                    ));
                }
                tx.commit().await?;
                return descriptor_from_row(&row);
            }
            Some(row) => {
                let next_version = row
                    .key_version
                    .checked_add(1)
                    .ok_or(SigningServiceError::CorruptKeyRow)?;
                let sealed = seal_seed(
                    &self.keyring,
                    loc.owner_did(),
                    loc.path(),
                    next_version,
                    purpose,
                    &seed,
                )?;
                let created_at = row.created_at.clone();
                let updated = signing_key::Entity::update_many()
                    .col_expr(signing_key::Column::Purpose, Expr::value(purpose))
                    .col_expr(
                        signing_key::Column::Kind,
                        Expr::value(SIGNING_KEY_KIND_ED25519),
                    )
                    .col_expr(signing_key::Column::State, Expr::value(KEY_STATE_ACTIVE))
                    .col_expr(signing_key::Column::DidKey, Expr::value(did_key.clone()))
                    .col_expr(
                        signing_key::Column::PublicKey,
                        Expr::value(public_key.to_vec()),
                    )
                    .col_expr(signing_key::Column::SealedSeed, Expr::value(Some(sealed)))
                    .col_expr(signing_key::Column::KeyVersion, Expr::value(next_version))
                    .col_expr(signing_key::Column::SealFormat, Expr::value(FORMAT_V2))
                    .col_expr(
                        signing_key::Column::AppAlias,
                        Expr::value(clean_alias.clone()),
                    )
                    .col_expr(signing_key::Column::UpdatedAt, Expr::value(now.clone()))
                    .filter(signing_key::Column::OwnerDid.eq(loc.owner_did()))
                    .filter(signing_key::Column::KeyPath.eq(loc.path()))
                    .filter(signing_key::Column::KeyVersion.eq(row.key_version))
                    .exec(&tx)
                    .await?;
                if updated.rows_affected != 1 {
                    return Err(SigningServiceError::Conflict(
                        "concurrent key modification".to_string(),
                    ));
                }
                signing_key::Model {
                    owner_did: loc.owner_did().to_string(),
                    key_path: loc.path().to_string(),
                    purpose: purpose.to_string(),
                    kind: SIGNING_KEY_KIND_ED25519.to_string(),
                    state: KEY_STATE_ACTIVE.to_string(),
                    did_key,
                    public_key: public_key.to_vec(),
                    sealed_seed: None,
                    key_version: next_version,
                    seal_format: FORMAT_V2,
                    app_alias: clean_alias,
                    created_at,
                    updated_at: now,
                }
            }
            None => {
                let sealed = seal_seed(
                    &self.keyring,
                    loc.owner_did(),
                    loc.path(),
                    1,
                    purpose,
                    &seed,
                )?;
                let active = signing_key::ActiveModel {
                    owner_did: Set(loc.owner_did().to_string()),
                    key_path: Set(loc.path().to_string()),
                    purpose: Set(purpose.to_string()),
                    kind: Set(SIGNING_KEY_KIND_ED25519.to_string()),
                    state: Set(KEY_STATE_ACTIVE.to_string()),
                    did_key: Set(did_key),
                    public_key: Set(public_key.to_vec()),
                    sealed_seed: Set(Some(sealed)),
                    key_version: Set(1),
                    seal_format: Set(FORMAT_V2),
                    app_alias: Set(clean_alias.clone()),
                    created_at: Set(now.clone()),
                    updated_at: Set(now),
                };
                match active.insert(&tx).await {
                    Ok(inserted) => inserted,
                    Err(err) if is_unique_violation(&err) => {
                        let _ = tx.rollback().await;
                        let winning = signing_key::Entity::find_by_id((
                            loc.owner_did().to_string(),
                            loc.path().to_string(),
                        ))
                        .one(&self.db)
                        .await?;
                        match winning {
                            Some(row)
                                if row.state != KEY_STATE_DELETED
                                    && row.purpose == purpose
                                    && (clean_alias.is_none() || row.app_alias == clean_alias) =>
                            {
                                return descriptor_from_row(&row);
                            }
                            _ => {
                                return Err(SigningServiceError::Conflict(
                                    "signing key already exists".to_string(),
                                ));
                            }
                        }
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        };
        tx.commit().await?;
        descriptor_from_row(&model)
    }

    pub async fn block_key(
        &self,
        owner_did: &str,
        key_path: &str,
    ) -> Result<SigningKeyDescriptor, SigningServiceError> {
        self.set_key_state(owner_did, key_path, KEY_STATE_BLOCKED)
            .await
    }

    pub async fn unblock_key(
        &self,
        owner_did: &str,
        key_path: &str,
    ) -> Result<SigningKeyDescriptor, SigningServiceError> {
        self.set_key_state(owner_did, key_path, KEY_STATE_ACTIVE)
            .await
    }

    async fn set_key_state(
        &self,
        owner_did: &str,
        key_path: &str,
        target_state: &str,
    ) -> Result<SigningKeyDescriptor, SigningServiceError> {
        let loc = SigningKeyLocation::new(owner_did, key_path)
            .map_err(|e| SigningServiceError::InvalidKeyPath(e.to_string()))?;
        let _guard = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = begin_write_transaction(&self.db, None).await?;
        let row =
            signing_key::Entity::find_by_id((loc.owner_did().to_string(), loc.path().to_string()))
                .one(&tx)
                .await?
                .ok_or(SigningServiceError::KeyNotFound)?;
        if row.state == KEY_STATE_DELETED || row.sealed_seed.is_none() {
            return Err(SigningServiceError::KeyDeleted);
        }
        if row.state == target_state {
            tx.commit().await?;
            return descriptor_from_row(&row);
        }
        let now = now_rfc3339();
        let mut active: signing_key::ActiveModel = row.into();
        active.state = Set(target_state.to_string());
        active.updated_at = Set(now);
        let updated = active.update(&tx).await?;
        tx.commit().await?;
        descriptor_from_row(&updated)
    }

    pub async fn describe_key(
        &self,
        owner_did: &str,
        key_path: &str,
    ) -> Result<Option<SigningKeyDescriptor>, SigningServiceError> {
        let loc = SigningKeyLocation::new(owner_did, key_path)
            .map_err(|e| SigningServiceError::InvalidKeyPath(e.to_string()))?;
        let row =
            signing_key::Entity::find_by_id((loc.owner_did().to_string(), loc.path().to_string()))
                .one(&self.db)
                .await?;
        row.as_ref().map(descriptor_from_row).transpose()
    }

    /// Verifies and signs an RFC 9901 `kb+jwt` after checking witness exclusion,
    /// active state, v2 row-bound unsealing, and derived public key equality.
    pub async fn sign_kb_jwt(
        &self,
        owner_did: &str,
        key_path: &str,
        audience: &str,
        nonce: &str,
        sd_hash: &str,
    ) -> Result<SignedKbJwt, SigningServiceError> {
        if super::key_id::is_witness_audience(audience, &self.witness_audiences) {
            return Err(SigningServiceError::WitnessAudienceRefused);
        }
        let loc = SigningKeyLocation::new(owner_did, key_path)
            .map_err(|e| SigningServiceError::InvalidKeyPath(e.to_string()))?;
        let row =
            signing_key::Entity::find_by_id((loc.owner_did().to_string(), loc.path().to_string()))
                .one(&self.db)
                .await?
                .ok_or(SigningServiceError::KeyNotFound)?;
        let signing_key = self.unseal_verified_active_key(&row)?;
        let issued_at = OffsetDateTime::now_utc().unix_timestamp();
        let kb_jwt = match sign_kb_jwt(
            &signing_key,
            audience,
            nonce,
            sd_hash,
            issued_at,
            &self.witness_audiences,
        ) {
            Ok(jwt) => jwt,
            Err(KbJwtError::WitnessAudienceRefused) => {
                return Err(SigningServiceError::WitnessAudienceRefused);
            }
            Err(err) => return Err(SigningServiceError::Jwt(err)),
        };
        Ok(SignedKbJwt {
            kb_jwt,
            holder_did: row.did_key.clone(),
            did_key: row.did_key,
            key_version: row.key_version,
            issued_at,
        })
    }

    pub async fn authorize_and_sign_rebind_proof(
        &self,
        auth_header: &str,
        explicit_owner_did: Option<&str>,
        req: &SigningRebindRequest,
        body_value: &Value,
    ) -> Result<SignedRebindProof, SigningServiceError> {
        let header_owner = owner_from_rebind_header(auth_header)?;
        let owner_did = match explicit_owner_did {
            Some(raw) => {
                let canon = validate_canonical_signing_owner(raw).map_err(|_| {
                    SigningServiceError::InvalidInput("invalid or non-canonical ownerDid".into())
                })?;
                if canon != header_owner {
                    return Err(SigningServiceError::OwnerOnly(
                        "body ownerDid mismatches signer".into(),
                    ));
                }
                canon
            }
            None => header_owner,
        };
        let verified = authorize_owner_rebind(
            &self.db,
            auth_header,
            &self.node_did,
            &owner_did,
            req,
            body_value,
            &self.witness_audiences,
        )
        .await?;
        let row =
            signing_key::Entity::find_by_id((verified.owner.clone(), verified.key_path.clone()))
                .one(&self.db)
                .await?
                .ok_or(SigningServiceError::KeyNotFound)?;
        let signing_key = self.unseal_verified_active_key(&row)?;

        let target_profile = match verified.proof_type {
            RebindProofKind::TargetPop => {
                if verified.target_did != row.did_key {
                    return Err(SigningServiceError::OwnerOnly(
                        "targetDid does not match the signing key did:key".into(),
                    ));
                }
                EMAIL_KEY_HELD_PROFILE
            }
            RebindProofKind::SourceProof => {
                if verified.target_did.starts_with("did:pkh:eip155:") {
                    if !did_principal_matches(&verified.target_did, &verified.owner) {
                        return Err(SigningServiceError::OwnerOnly(
                            "did:pkh targetDid must match the owner identity".into(),
                        ));
                    }
                    EMAIL_HELD_PROFILE
                } else if verified.target_did.starts_with("did:key:z") {
                    did_key_public_key(&verified.target_did).map_err(|_| {
                        SigningServiceError::OwnerOnly("target did:key is invalid".into())
                    })?;
                    if verified.target_did == row.did_key {
                        return Err(SigningServiceError::OwnerOnly(
                            "source and target did:key must differ".into(),
                        ));
                    }
                    let same_root_owner =
                        did_principal_matches(&verified.target_did, &verified.owner);
                    let owned_node_key = if same_root_owner {
                        true
                    } else {
                        signing_key::Entity::find()
                            .filter(signing_key::Column::OwnerDid.eq(verified.owner.clone()))
                            .filter(signing_key::Column::DidKey.eq(verified.target_did.clone()))
                            .filter(signing_key::Column::State.eq(KEY_STATE_ACTIVE))
                            .one(&self.db)
                            .await?
                            .is_some_and(|target_row| target_row.sealed_seed.is_some())
                    };
                    if !owned_node_key {
                        return Err(SigningServiceError::OwnerOnly(
                            "target did:key does not belong to the authenticated owner".into(),
                        ));
                    }
                    EMAIL_KEY_HELD_PROFILE
                } else {
                    return Err(SigningServiceError::OwnerOnly(
                        "targetDid must belong to the same owner".into(),
                    ));
                }
            }
        };

        let signed = sign_rebind_proof(
            &signing_key,
            verified.proof_type,
            &row.did_key,
            &verified.target_did,
            target_profile,
            &verified.owner,
            &verified.witness_audience,
            &req.nonce,
            &verified.source_credential_hash,
            &self.witness_audiences,
        )?;
        Ok(SignedRebindProof {
            proof_type: signed.proof_type,
            alg: signed.alg,
            signature: signed.signature,
            signer_did: signed.signer_did,
            target_did: signed.target_did,
            key_version: row.key_version,
            expires_at: verified.clamped_exp,
            expected_child_iat: verified.rebind_timestamps.map(|t| t.iat),
            expected_child_exp: verified.rebind_timestamps.map(|t| t.exp),
        })
    }

    pub async fn authorize_and_delete_keys(
        &self,
        auth_header: &str,
        explicit_owner_did: Option<&str>,
        key_path: &str,
        body_value: &Value,
    ) -> Result<SigningDeleteOutcome, SigningServiceError> {
        let header_owner = owner_from_delete_header(auth_header)?;
        let owner_did = match explicit_owner_did {
            Some(raw) => {
                let canon = validate_canonical_signing_owner(raw).map_err(|_| {
                    SigningServiceError::InvalidInput("invalid or non-canonical owner DID".into())
                })?;
                if canon != header_owner {
                    return Err(SigningServiceError::OwnerOnly(
                        "body ownerDid mismatches signer".into(),
                    ));
                }
                canon
            }
            None => header_owner,
        };
        let target = SigningDeleteTarget::parse(&owner_did, key_path)?;
        let verified =
            authorize_owner_delete(&self.db, auth_header, &self.node_did, &target, body_value)
                .await?;
        self.delete_keys_verified(&target, &verified.auth_cid).await
    }

    pub async fn delete_keys_verified(
        &self,
        target: &SigningDeleteTarget,
        auth_cid: &str,
    ) -> Result<SigningDeleteOutcome, SigningServiceError> {
        let ledger = self.deletion_ledger.clone().ok_or_else(|| {
            SigningServiceError::DeletionLedger("no signing deletion ledger is configured".into())
        })?;
        let _guard = match &self.sqlite_writer_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = begin_write_transaction(&self.db, None).await?;
        let (mut outcome, intent) = match self.delete_keys_in(&tx, target, auth_cid, &ledger).await
        {
            Ok(done) => done,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        if let Err(err) = tx.commit().await {
            self.settle_after_commit_error(&ledger, intent.as_ref())
                .await;
            return Err(err.into());
        }
        if let Some(intent) = intent {
            match ledger
                .append_async_seq(SigningRecord::committed(&intent.op))
                .await
            {
                Ok(seq) => outcome.ledger_seq = Some(seq),
                Err(err) => {
                    ::tracing::warn!(%err, "deletion ledger: committed line was not written");
                }
            }
        }
        Ok(outcome)
    }

    fn unseal_verified_active_key(
        &self,
        row: &signing_key::Model,
    ) -> Result<ed25519_dalek::SigningKey, SigningServiceError> {
        match row.state.as_str() {
            KEY_STATE_ACTIVE => {}
            KEY_STATE_BLOCKED => return Err(SigningServiceError::KeyBlocked),
            KEY_STATE_DELETED => return Err(SigningServiceError::KeyDeleted),
            _ => return Err(SigningServiceError::CorruptKeyRow),
        }
        let sealed = row
            .sealed_seed
            .as_deref()
            .ok_or(SigningServiceError::KeyDeleted)?;
        let seed = unseal_seed(
            &self.keyring,
            &row.owner_did,
            &row.key_path,
            row.key_version,
            &row.purpose,
            sealed,
            row.seal_format,
        )?;
        Ok(derive_verified_ed25519_key(
            &seed,
            &row.public_key,
            &row.did_key,
        )?)
    }

    async fn delete_keys_in(
        &self,
        tx: &DatabaseTransaction,
        target: &SigningDeleteTarget,
        auth_cid: &str,
        ledger: &Arc<SigningDeletionLedger>,
    ) -> Result<(SigningDeleteOutcome, Option<SigningIntent>), SigningServiceError> {
        let owner = target.location().owner_did().to_string();
        let rows = if target.is_prefix() {
            let mut candidates = signing_key::Entity::find()
                .filter(signing_key::Column::OwnerDid.eq(owner.clone()))
                .order_by_asc(signing_key::Column::KeyPath)
                .all(tx)
                .await?;
            candidates.retain(|r| path_starts_with(&r.key_path, target.location().path()));
            candidates
        } else {
            let row = signing_key::Entity::find_by_id((
                owner.clone(),
                target.location().path().to_string(),
            ))
            .one(tx)
            .await?
            .ok_or(SigningServiceError::KeyNotFound)?;
            vec![row]
        };

        let first_holder_did = rows.first().map(|r| r.did_key.clone());
        let mut to_delete = Vec::new();
        let mut already_deleted = Vec::new();
        for row in rows {
            if validate_key_path(&row.key_path).is_err() {
                return Err(SigningServiceError::CorruptKeyRow);
            }
            if row.state == KEY_STATE_DELETED && row.sealed_seed.is_none() {
                already_deleted.push(row.key_path);
            } else {
                to_delete.push(row);
            }
        }

        let now = now_rfc3339();
        let mut deleted_paths = Vec::with_capacity(to_delete.len());
        let mut ledger_keys = Vec::with_capacity(to_delete.len());
        for row in to_delete {
            let updated = signing_key::Entity::update_many()
                .col_expr(signing_key::Column::State, Expr::value(KEY_STATE_DELETED))
                .col_expr(
                    signing_key::Column::SealedSeed,
                    Expr::value(Option::<Vec<u8>>::None),
                )
                .col_expr(signing_key::Column::UpdatedAt, Expr::value(now.clone()))
                .filter(signing_key::Column::OwnerDid.eq(owner.clone()))
                .filter(signing_key::Column::KeyPath.eq(row.key_path.clone()))
                .filter(signing_key::Column::KeyVersion.eq(row.key_version))
                .exec(tx)
                .await?;
            if updated.rows_affected != 1 {
                return Err(SigningServiceError::CorruptKeyRow);
            }
            ledger_keys.push(SigningLedgerKey {
                key_path: row.key_path.clone(),
                key_version: row.key_version,
                holder_did: Some(row.did_key),
            });
            deleted_paths.push(row.key_path);
        }

        let mut ledger_seq = None;
        let intent = if ledger_keys.is_empty() {
            None
        } else {
            let intent = SigningIntent {
                op: auth_cid.to_string(),
                owner_did: owner.clone(),
                keys: ledger_keys,
                deleted_at: now.clone(),
            };
            ledger_seq = Some(
                ledger
                    .append_async_seq(SigningRecord::Intent(intent.clone()))
                    .await?,
            );
            Some(intent)
        };

        Ok((
            SigningDeleteOutcome {
                deleted: true,
                owner_did: owner,
                key_path: target.key_path(),
                holder_did: first_holder_did,
                deleted_at: now,
                ledger_seq,
                deleted_paths,
                already_deleted,
            },
            intent,
        ))
    }

    async fn settle_after_commit_error(
        &self,
        ledger: &Arc<SigningDeletionLedger>,
        intent: Option<&SigningIntent>,
    ) {
        let Some(intent) = intent else { return };
        let record = match self.reread_committed(intent).await {
            Ok(true) => SigningRecord::committed(&intent.op),
            Ok(false) => SigningRecord::aborted(&intent.op),
            Err(err) => {
                ::tracing::warn!(
                    %err,
                    "deletion ledger: could not tell whether a delete committed; the operation stays open"
                );
                return;
            }
        };
        if let Err(err) = ledger.append_async(record).await {
            ::tracing::warn!(%err, "deletion ledger: the settling line was not written");
        }
    }

    async fn reread_committed(&self, intent: &SigningIntent) -> Result<bool, DbErr> {
        let tx = self.db.begin().await?;
        let committed = intent_committed(&tx, intent).await?;
        let _ = tx.rollback().await;
        Ok(committed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use crate::signing_keys::kb_jwt::verify_rebind_signature;
    use crate::signing_keys::kb_jwt::{REBIND_SOURCE_PROOF_TYPE, REBIND_TARGET_POP_TYPE};
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    async fn setup_service(
        ledger_path: &std::path::Path,
    ) -> (RecoveringConnection, SigningService, String) {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let conn = RecoveringConnection::new(db);
        let keyring = ColumnEncryption::for_signing_keys([0x77u8; 32]);
        let ledger = Arc::new(SigningDeletionLedger::open(ledger_path).unwrap());
        let owner = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111".to_string();
        let service = SigningService::new(
            conn.clone(),
            keyring,
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
            vec!["https://custom-witness.example".to_string()],
            Some(ledger),
        );
        (conn, service, owner)
    }

    #[tokio::test]
    async fn signing_key_lifecycle_storage_audience_and_ledger_replay() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("signing-deletions.jsonl");
        let (conn, service, owner) = setup_service(&ledger_path).await;

        let desc = service
            .create_key(
                &owner,
                "apps/demo/email",
                None,
                Some("app_0102030405060708"),
            )
            .await
            .unwrap();
        assert_eq!(desc.state, KEY_STATE_ACTIVE);
        assert_eq!(desc.key_version, 1);
        assert_eq!(desc.holder_did, desc.did_key);
        assert_eq!(desc.jwk.kty, "OKP");
        assert_eq!(desc.jwk.crv, "Ed25519");
        assert_eq!(desc.app_alias.as_deref(), Some("app_0102030405060708"));

        let sd_hash = super::super::kb_jwt::compute_sd_hash("header.payload.sig~disc1~");
        let signed = service
            .sign_kb_jwt(
                &owner,
                "apps/demo/email",
                "https://app.example",
                "nonce-1",
                &sd_hash,
            )
            .await
            .unwrap();
        assert_eq!(signed.did_key, desc.did_key);
        assert!(signed.issued_at > 1_700_000_000);

        let pk_bytes = did_key_public_key(&desc.did_key).unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let claims =
            super::super::kb_jwt::verify_ed25519_jws(&signed.kb_jwt, "kb+jwt", &verifying).unwrap();
        assert_eq!(claims["aud"], "https://app.example");
        assert_eq!(claims["nonce"], "nonce-1");
        assert_eq!(claims["sd_hash"], sd_hash);
        assert_eq!(claims["iat"], signed.issued_at);

        // Normalized witness & issuer audience policy exclusion (MF-3)
        for blocked_aud in [
            "https://witness.credentials.org",
            "HTTPS://WITNESS.CREDENTIALS.ORG:443/",
            "https://user@witness.credentials.org./path?q=1#f",
            "https://staging-witness.credentials.org",
            "https://issuer.credentials.org",
            "did:web:witness.credentials.org#k1",
            "https://custom-witness.example/v1/rebind",
        ] {
            let err = service
                .sign_kb_jwt(&owner, "apps/demo/email", blocked_aud, "nonce-2", &sd_hash)
                .await
                .unwrap_err();
            assert!(
                matches!(err, SigningServiceError::WitnessAudienceRefused),
                "expected refusal for {blocked_aud}, got {err:?}"
            );
        }

        // Derived public key verification detects metadata mismatch
        signing_key::Entity::update_many()
            .col_expr(
                signing_key::Column::DidKey,
                Expr::value("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"),
            )
            .filter(signing_key::Column::OwnerDid.eq(owner.clone()))
            .filter(signing_key::Column::KeyPath.eq("apps/demo/email"))
            .exec(&conn)
            .await
            .unwrap();
        let mismatch = service
            .sign_kb_jwt(
                &owner,
                "apps/demo/email",
                "https://app.example",
                "nonce-3",
                &sd_hash,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            mismatch,
            SigningServiceError::Seal(SealError::PublicKeyMismatch)
        ));

        // Restore valid did_key, test block/unblock and delete with ledger
        signing_key::Entity::update_many()
            .col_expr(
                signing_key::Column::DidKey,
                Expr::value(desc.did_key.clone()),
            )
            .filter(signing_key::Column::OwnerDid.eq(owner.clone()))
            .filter(signing_key::Column::KeyPath.eq("apps/demo/email"))
            .exec(&conn)
            .await
            .unwrap();

        let blocked = service.block_key(&owner, "apps/demo/email").await.unwrap();
        assert_eq!(blocked.state, KEY_STATE_BLOCKED);
        assert!(matches!(
            service
                .sign_kb_jwt(
                    &owner,
                    "apps/demo/email",
                    "https://app.example",
                    "nonce-4",
                    &sd_hash,
                )
                .await,
            Err(SigningServiceError::KeyBlocked)
        ));

        let unblocked = service
            .unblock_key(&owner, "apps/demo/email")
            .await
            .unwrap();
        assert_eq!(unblocked.state, KEY_STATE_ACTIVE);

        let target = SigningDeleteTarget::parse(&owner, "apps/demo/email").unwrap();
        let del = service
            .delete_keys_verified(&target, "bafkreideleteop1")
            .await
            .unwrap();
        assert!(del.deleted);
        assert_eq!(del.deleted_paths, vec!["apps/demo/email"]);
        assert_eq!(del.holder_did.as_deref(), Some(desc.did_key.as_str()));
        let row = signing_key::Entity::find_by_id((owner.clone(), "apps/demo/email".into()))
            .one(&conn)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.state, KEY_STATE_DELETED);
        assert!(row.sealed_seed.is_none());

        // Recreating bumps key_version so replay_at_start never deletes v2
        let recreated = service
            .create_key(&owner, "apps/demo/email", None, None)
            .await
            .unwrap();
        assert_eq!(recreated.key_version, 2);
        assert_ne!(recreated.did_key, desc.did_key);

        let replay_report = service
            .deletion_ledger
            .as_ref()
            .unwrap()
            .replay_at_start(&conn)
            .await
            .unwrap();
        assert_eq!(replay_report.skipped_newer, 1);
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_owner_ucan(
        jwk: &tinycloud_auth::ssi::jwk::JWK,
        issuer_vm: &str,
        audience: &str,
        resource_urn: &str,
        ability: &str,
        fact: Value,
        proofs: Vec<tinycloud_auth::authorization::Cid>,
        nonce: &str,
        now_secs: i64,
    ) -> String {
        use std::collections::BTreeMap;
        use tinycloud_auth::{
            authorization::{HeaderEncode, TinyCloudDelegation},
            ssi::{
                claims::jwt::NumericDate,
                dids::{DIDBuf, DIDURLBuf},
                jwk::Algorithm,
                ucan::Payload as UcanPayload,
            },
            ucan_capabilities_object::Capabilities,
        };
        let mut caps = Capabilities::new();
        caps.with_action(
            resource_urn.parse().unwrap(),
            ability
                .parse::<tinycloud_auth::ucan_capabilities_object::Ability>()
                .unwrap(),
            [BTreeMap::new()],
        );
        let ucan = UcanPayload {
            issuer: issuer_vm.parse::<DIDURLBuf>().unwrap(),
            audience: audience.parse::<DIDBuf>().unwrap(),
            not_before: Some(NumericDate::try_from_seconds(now_secs as f64).unwrap()),
            expiration: NumericDate::try_from_seconds((now_secs + 300) as f64).unwrap(),
            nonce: Some(nonce.to_string()),
            facts: Some(vec![fact]),
            proof: proofs,
            attenuation: caps,
        }
        .sign(Algorithm::EdDSA, jwk)
        .unwrap();
        TinyCloudDelegation::Ucan(Box::new(ucan)).encode().unwrap()
    }

    fn gen_did_key() -> (tinycloud_auth::ssi::jwk::JWK, String, String) {
        use tinycloud_auth::resolver::DID_METHODS;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
        let mut jwk = JWK::generate_ed25519().unwrap();
        jwk.algorithm = Some(Algorithm::EdDSA);
        let did = DID_METHODS.generate(&jwk, "key").unwrap().to_string();
        let frag = did.rsplit_once(':').unwrap().1.to_string();
        let vm = format!("{did}#{frag}");
        (jwk, did, vm)
    }

    #[tokio::test]
    async fn owner_rebind_and_delete_authorizations_enforce_symmetry_zero_proofs_and_nonce() {
        use crate::encryption_network::canonical::canonical_hash;
        use serde_json::json;
        use tinycloud_auth::authorization::Cid;
        use tinycloud_auth::multihash_codetable::{Code, MultihashDigest};

        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("signing-deletions.jsonl");
        let (_conn, service, _pkh_owner) = setup_service(&ledger_path).await;

        let (owner_jwk, owner_did, owner_vm) = gen_did_key();
        let (other_owner_jwk, other_owner_did, _other_vm) = gen_did_key();
        let (_unrelated_jwk, unrelated_did_key, _) = gen_did_key();
        drop(other_owner_jwk);

        let desc1 = service
            .create_key(&owner_did, "apps/demo/email", None, None)
            .await
            .unwrap();
        let desc2 = service
            .create_key(&owner_did, "apps/demo/email2", None, None)
            .await
            .unwrap();
        let other_desc = service
            .create_key(&other_owner_did, "apps/demo/other", None, None)
            .await
            .unwrap();

        let now_secs = OffsetDateTime::now_utc().unix_timestamp();
        let src_hash = "teIIJmg3tFRgKToia_fJLzwqFSoci2nEan512DQuXBs".to_string();
        let rebind_nonce = "5b1f0c2d3e4a59687f8091a2b3c4d5e6f708192a3b4c5d6e".to_string();

        // 1. TargetPoP succeeds for key's own did:key and outputs domain-separated raw Ed25519 signature.
        let target_req = SigningRebindRequest {
            proof_type: RebindProofKind::TargetPop,
            owner_did: Some(owner_did.clone()),
            key_path: "apps/demo/email".to_string(),
            target_did: desc1.did_key.clone(),
            witness_audience: "https://witness.credentials.org".to_string(),
            nonce: rebind_nonce.clone(),
            source_credential_hash: src_hash.clone(),
            ttl_secs: 120,
            rebind_window: Some(super::super::RebindTimestampInput {
                source_iat: now_secs - 7_200,
                source_exp: now_secs + 30 * 86_400,
                original_verified_at: now_secs - 3_600,
                issuer_not_before_ms: (now_secs - 86_400) * 1_000,
                issuer_retired_at_ms: None,
            }),
        };
        let target_body = serde_json::to_value(&target_req).unwrap();
        let target_fact = json!({
            "type": super::super::SIGNING_REBIND_FACT_TYPE,
            "targetNode": service.node_did(),
            "ownerDid": owner_did.clone(),
            "keyPath": "apps/demo/email",
            "proofType": REBIND_TARGET_POP_TYPE,
            "targetDid": desc1.did_key.clone(),
            "witnessAudience": "https://witness.credentials.org",
            "nonce": rebind_nonce.clone(),
            "sourceCredentialHash": src_hash.clone(),
            "ttlSecs": 120,
            "bodyHash": canonical_hash(&target_body),
        });
        let target_header = sign_owner_ucan(
            &owner_jwk,
            &owner_vm,
            service.node_did(),
            &desc1.key_urn,
            super::super::SIGNING_KEY_CREATE_ACTION,
            target_fact.clone(),
            vec![],
            "auth-nonce-rebind-target-1",
            now_secs,
        );
        let pop = service
            .authorize_and_sign_rebind_proof(&target_header, None, &target_req, &target_body)
            .await
            .unwrap();
        assert_eq!(pop.proof_type, REBIND_TARGET_POP_TYPE);
        assert_eq!(pop.alg, "EdDSA");
        assert_eq!(pop.signer_did, desc1.did_key);
        assert!(pop.expires_at <= now_secs + 125 && pop.expires_at > now_secs);
        assert!(pop.expected_child_iat.is_some());
        assert!(pop.expected_child_exp.is_some());
        let pk_bytes = did_key_public_key(&desc1.did_key).unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).unwrap();
        verify_rebind_signature(
            REBIND_TARGET_POP_TYPE,
            &json!({
                "type": REBIND_TARGET_POP_TYPE,
                "audience": "https://witness.credentials.org",
                "nonce": rebind_nonce,
                "sourceCredentialHash": src_hash,
                "targetDid": desc1.did_key,
                "ownerRootDid": owner_did,
                "targetProfile": EMAIL_KEY_HELD_PROFILE,
            }),
            &pop.signature,
            &verifying,
        )
        .unwrap();

        // 2. SourceProof succeeds across two keys belonging to the same owner.
        let src_req = SigningRebindRequest {
            proof_type: RebindProofKind::SourceProof,
            owner_did: None,
            key_path: "apps/demo/email".to_string(),
            target_did: desc2.did_key.clone(),
            witness_audience: "https://witness.credentials.org".to_string(),
            nonce: rebind_nonce.clone(),
            source_credential_hash: src_hash.clone(),
            ttl_secs: 300,
            rebind_window: None,
        };
        let src_body = serde_json::to_value(&src_req).unwrap();
        let src_fact = json!({
            "type": super::super::SIGNING_REBIND_FACT_TYPE,
            "targetNode": service.node_did(),
            "ownerDid": owner_did.clone(),
            "keyPath": "apps/demo/email",
            "proofType": REBIND_SOURCE_PROOF_TYPE,
            "targetDid": desc2.did_key.clone(),
            "witnessAudience": "https://witness.credentials.org",
            "nonce": rebind_nonce.clone(),
            "sourceCredentialHash": src_hash.clone(),
            "ttlSecs": 300,
            "bodyHash": canonical_hash(&src_body),
        });
        let src_header = sign_owner_ucan(
            &owner_jwk,
            &owner_vm,
            service.node_did(),
            &desc1.key_urn,
            super::super::SIGNING_KEY_CREATE_ACTION,
            src_fact,
            vec![],
            "auth-nonce-rebind-src-1",
            now_secs,
        );
        let src_proof = service
            .authorize_and_sign_rebind_proof(&src_header, None, &src_req, &src_body)
            .await
            .unwrap();
        assert_eq!(src_proof.proof_type, REBIND_SOURCE_PROOF_TYPE);
        assert_eq!(src_proof.target_did, desc2.did_key);

        // 3. Replaying the same authorization nonce is refused.
        assert!(matches!(
            service
                .authorize_and_sign_rebind_proof(&target_header, None, &target_req, &target_body)
                .await,
            Err(SigningServiceError::OwnerOnly(_))
        ));

        // 4. Cross-owner or unrelated did:key targetDid is refused (MF-4 symmetry).
        for foreign_target in [&other_desc.did_key, &unrelated_did_key] {
            let bad_req = SigningRebindRequest {
                proof_type: RebindProofKind::SourceProof,
                owner_did: None,
                key_path: "apps/demo/email".to_string(),
                target_did: foreign_target.clone(),
                witness_audience: "https://witness.credentials.org".to_string(),
                nonce: rebind_nonce.clone(),
                source_credential_hash: src_hash.clone(),
                ttl_secs: 300,
                rebind_window: None,
            };
            let bad_body = serde_json::to_value(&bad_req).unwrap();
            let bad_fact = json!({
                "type": super::super::SIGNING_REBIND_FACT_TYPE,
                "targetNode": service.node_did(),
                "ownerDid": owner_did.clone(),
                "keyPath": "apps/demo/email",
                "proofType": REBIND_SOURCE_PROOF_TYPE,
                "targetDid": foreign_target,
                "witnessAudience": "https://witness.credentials.org",
                "nonce": rebind_nonce.clone(),
                "sourceCredentialHash": src_hash.clone(),
                "ttlSecs": 300,
                "bodyHash": canonical_hash(&bad_body),
            });
            let bad_header = sign_owner_ucan(
                &owner_jwk,
                &owner_vm,
                service.node_did(),
                &desc1.key_urn,
                super::super::SIGNING_KEY_CREATE_ACTION,
                bad_fact,
                vec![],
                &format!(
                    "auth-nonce-foreign-{}",
                    foreign_target.chars().rev().take(6).collect::<String>()
                ),
                now_secs,
            );
            let bad_err = service
                .authorize_and_sign_rebind_proof(&bad_header, None, &bad_req, &bad_body)
                .await
                .unwrap_err();
            assert!(
                matches!(&bad_err, SigningServiceError::OwnerOnly(_))
                    && bad_err
                        .to_string()
                        .contains("does not belong to the authenticated owner"),
                "unexpected error: {bad_err}"
            );
        }

        // 5. Delegated proof (non-empty proofs) is refused.
        let fake_proof = Cid::new_v1(0x55, Code::Sha2_256.digest(b"delegation"));
        let delegated_header = sign_owner_ucan(
            &owner_jwk,
            &owner_vm,
            service.node_did(),
            &desc1.key_urn,
            super::super::SIGNING_KEY_CREATE_ACTION,
            target_fact,
            vec![fake_proof],
            "auth-nonce-rebind-delegated",
            now_secs,
        );
        assert!(matches!(
            service
                .authorize_and_sign_rebind_proof(
                    &delegated_header,
                    None,
                    &target_req,
                    &target_body,
                )
                .await,
            Err(SigningServiceError::OwnerOnly(_))
        ));

        // 6. Direct owner-root delete UCAN using tinycloud.signing.key-delete/v1 works once.
        let del_nonce = "AbCdEfGhIjKlMnOpQrSt12";
        let del_body = json!({ "keyPath": "apps/demo/email", "nonce": del_nonce });
        let del_fact = json!({
            "type": super::super::delete_auth::SIGNING_KEY_DELETE_FACT_TYPE,
            "targetNode": service.node_did(),
            "ownerDid": owner_did.clone(),
            "keyPath": "apps/demo/email",
            "nonce": del_nonce,
            "bodyHash": canonical_hash(&del_body),
        });
        let del_delegated = sign_owner_ucan(
            &owner_jwk,
            &owner_vm,
            service.node_did(),
            &desc1.key_urn,
            super::super::SIGNING_KEY_DELETE_ACTION,
            del_fact.clone(),
            vec![fake_proof],
            "auth-nonce-del-delegated",
            now_secs,
        );
        assert!(matches!(
            service
                .authorize_and_delete_keys(&del_delegated, None, "apps/demo/email", &del_body)
                .await,
            Err(SigningServiceError::OwnerOnly(_))
        ));
        let del_header = sign_owner_ucan(
            &owner_jwk,
            &owner_vm,
            service.node_did(),
            &desc1.key_urn,
            super::super::SIGNING_KEY_DELETE_ACTION,
            del_fact,
            vec![],
            "auth-nonce-del-1",
            now_secs,
        );
        let outcome = service
            .authorize_and_delete_keys(&del_header, None, "apps/demo/email", &del_body)
            .await
            .unwrap();
        assert_eq!(outcome.deleted_paths, vec!["apps/demo/email"]);
        assert_eq!(outcome.holder_did.as_deref(), Some(desc1.did_key.as_str()));
        assert!(matches!(
            service
                .authorize_and_delete_keys(&del_header, None, "apps/demo/email", &del_body)
                .await,
            Err(SigningServiceError::OwnerOnly(_))
        ));
    }
}
