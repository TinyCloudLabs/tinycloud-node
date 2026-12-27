//! HTTP routes for node-managed signing keys (`tinycloud.signing/*`),
//! mounted only when `[compute] enabled = true`.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use rocket::http::uri::{error::PathError, Origin};
use rocket::http::Status;
use rocket::serde::json::Json;
use rocket::State;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use tinycloud_auth::identity::{canonicalize_principal, did_principal_matches};
use tinycloud_compute::compute_sd_hash;
use tinycloud_compute::credential::{
    enforce_app_session_isolation, CredentialBindingError, CredentialBindingPolicy,
};
use tinycloud_core::encryption_network::canonical::canonical_hash;
use tinycloud_core::encryption_network::service::EncryptionServiceError;
use tinycloud_core::events::Invocation;
use tinycloud_core::hash::Hash;
use tinycloud_core::models::{abilities, delegation};
use tinycloud_core::policy_capability::{ability_matches, resolve_alias};
use tinycloud_core::relationships::parent_delegations;
use tinycloud_core::sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use tinycloud_core::signing_keys::{
    authorizing_grants, caveats_are_empty,
    kb_jwt::{KbJwtError, RebindProofKind, RebindTimestampInput},
    parse as parse_signing_resource, parse_signing_scope_caveat, validate_canonical_https_origin,
    ChainGrant, QuotaCharge, SealError, SigningKeyDescriptor, SigningKeyLocation,
    SigningQuotaError, SigningQuotaStore, SigningRebindRequest, SigningResource,
    SigningScopeCaveat, SigningService, SigningServiceError, SIGNING_KB_JWT_ACTION,
    SIGNING_KEY_BLOCK_ACTION, SIGNING_KEY_CREATE_ACTION, SIGNING_KEY_PURPOSE,
    SIGNING_KEY_UNBLOCK_ACTION,
};
use tinycloud_core::types::Resource;
use tinycloud_core::util::InvocationInfo;
use tinycloud_core::{AdmittedInvocation, RecoveringConnection};

use super::encryption::RawAuthorization;
use super::InvokeError;
use crate::authorization::AuthHeaderGetter;
use crate::compute::verify_sd_jwt_with_signing_service;
use crate::config::Config;
use crate::invocation_replay::InvocationReplayCache;
use crate::issuer_set::IssuerSet;
use crate::policy_v3::PolicyV3Runtime;
use crate::TinyCloud;

const MAX_CHAIN_NODES: usize = 256;
pub const SIGNING_KEY_ADMIN_FACT_TYPE: &str = "tinycloud.signing.key-admin/v1";
pub const SIGNING_KEY_DESCRIBE_FACT_TYPE: &str = "tinycloud.signing.key-describe/v1";
pub const SIGNING_KB_JWT_FACT_TYPE: &str = "tinycloud.signing.sign-kb-jwt/v1";

pub(crate) fn normalize_ability(raw: &str) -> String {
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
    resolve_alias(&expanded).to_string()
}

pub(crate) struct SigningChainInspection {
    pub session_caps: Vec<(String, String)>,
    pub effective_scope: Option<SigningScopeCaveat>,
    pub ancestor_charges: Vec<QuotaCharge>,
    /// Canonical root audiences, matching the compute app identity. Roots
    /// issued to the same app share one allocation across keys and bindings.
    pub app_principals: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSigningKeyBody {
    #[serde(default)]
    pub owner_did: Option<String>,
    pub key_path: String,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub deletable: Option<bool>,
    #[serde(default)]
    pub app_alias: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningKeyActionBody {
    #[serde(default)]
    pub owner_did: Option<String>,
    pub key_path: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignKbJwtBody {
    #[serde(default)]
    pub owner_did: Option<String>,
    pub key_path: String,
    pub aud: String,
    pub nonce: String,
    pub sd_jwt_without_kb: String,
    #[serde(default)]
    pub sd_hash: Option<String>,
    #[serde(default)]
    pub caveats: Option<SigningScopeCaveat>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteSigningKeyBody {
    #[serde(default)]
    pub owner_did: Option<String>,
    pub key_path: String,
    #[serde(default)]
    pub nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RebindSigningKeyBody {
    #[serde(default)]
    pub owner_did: Option<String>,
    pub key_path: String,
    pub target_did: String,
    pub witness_audience: String,
    pub nonce: String,
    pub source_credential_hash: String,
    pub ttl_secs: u64,
    #[serde(default)]
    pub proof_type: Option<RebindProofKind>,
    #[serde(default)]
    pub rebind_window: Option<RebindTimestampInput>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningDescriptorView {
    pub descriptor: SigningKeyDescriptor,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningDeleteView {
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
    pub count: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignKbJwtView {
    pub presentation: String,
    pub kb_jwt: String,
    pub holder_did: String,
    pub sd_hash: String,
    pub key_version: i64,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RebindProofView {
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

fn map_signing_err(err: SigningServiceError) -> (Status, String) {
    let status = match &err {
        SigningServiceError::InvalidKeyPath(_)
        | SigningServiceError::InvalidInput(_)
        | SigningServiceError::Seal(SealError::UnsupportedPurpose) => Status::BadRequest,
        SigningServiceError::OwnerOnly(_) => Status::Forbidden,
        SigningServiceError::KeyNotFound => Status::NotFound,
        SigningServiceError::KeyBlocked
        | SigningServiceError::KeyDeleted
        | SigningServiceError::WitnessAudienceRefused
        | SigningServiceError::Jwt(KbJwtError::WitnessAudienceRefused) => Status::Forbidden,
        SigningServiceError::Jwt(_) => Status::BadRequest,
        SigningServiceError::Conflict(_) => Status::Conflict,
        SigningServiceError::Seal(_)
        | SigningServiceError::CorruptKeyRow
        | SigningServiceError::DeletionLedger(_)
        | SigningServiceError::Db(_) => Status::InternalServerError,
    };
    (status, err.to_string())
}

pub(crate) fn map_quota_err(err: SigningQuotaError) -> InvokeError {
    match err {
        SigningQuotaError::Exceeded => (
            Status::TooManyRequests,
            "key_limit_exceeded: signing scope invocation quota exceeded".to_string(),
        )
            .into(),
        SigningQuotaError::RegistryFull => (
            Status::TooManyRequests,
            "key_limit_exceeded: owner quota registry limit reached".to_string(),
        )
            .into(),
        SigningQuotaError::InvalidInput(msg) => {
            (Status::BadRequest, format!("caveat_violation: {msg}")).into()
        }
        SigningQuotaError::Db(err) => (
            Status::InternalServerError,
            format!("signing_failed: quota database error: {err}"),
        )
            .into(),
    }
}

pub(crate) fn verify_exact_key_capability(
    invocation: &InvocationInfo,
    loc: &SigningKeyLocation,
    expected_action: &str,
) -> Result<(), InvokeError> {
    verify_exact_key_capability_any(invocation, loc, &[expected_action])
}

fn verify_exact_key_capability_any(
    invocation: &InvocationInfo,
    loc: &SigningKeyLocation,
    expected_actions: &[&str],
) -> Result<(), InvokeError> {
    let target_resource = Resource::Other(loc.key_urn().parse().map_err(|_| {
        (
            Status::BadRequest,
            "key_path_invalid: invalid signing key URN".to_string(),
        )
    })?);
    let matched = invocation.capabilities.iter().any(|cap| {
        let ab = normalize_ability(&cap.ability.to_string());
        cap.resource == target_resource
            && expected_actions
                .iter()
                .any(|expected| ability_matches(&ab, expected))
    });
    if !matched {
        return Err((
            Status::Forbidden,
            format!("caveat_violation: missing capability for {}", loc.key_urn()),
        )
            .into());
    }
    Ok(())
}

fn resolve_location_from_request(
    invocation: &InvocationInfo,
    explicit_owner: Option<&str>,
    key_path: &str,
    expected_actions: &[&str],
) -> Result<SigningKeyLocation, InvokeError> {
    if let Some(owner) = explicit_owner {
        let loc = SigningKeyLocation::new(owner, key_path)
            .map_err(|e| (Status::BadRequest, format!("key_path_invalid: {e}")))?;
        verify_exact_key_capability_any(invocation, &loc, expected_actions)?;
        return Ok(loc);
    }

    let mut matched: Option<SigningKeyLocation> = None;
    for cap in &invocation.capabilities {
        let ab = normalize_ability(&cap.ability.to_string());
        if !expected_actions
            .iter()
            .any(|expected| ability_matches(&ab, expected))
        {
            continue;
        }
        if let Ok(SigningResource::Key(loc)) = parse_signing_resource(&cap.resource.to_string()) {
            if loc.path() == key_path {
                if let Some(prev) = &matched {
                    if prev.owner_did() != loc.owner_did() {
                        return Err((
                            Status::Forbidden,
                            "owner_required: ambiguous signing key owner in invocation".to_string(),
                        )
                            .into());
                    }
                } else {
                    matched = Some(loc);
                }
            }
        }
    }

    match matched {
        Some(loc) => Ok(loc),
        None => Err((
            Status::Forbidden,
            "caveat_violation: invocation missing exact signing key capability".to_string(),
        )
            .into()),
    }
}

pub(crate) struct VerifiedSigningInvocation {
    admitted: AdmittedInvocation,
    policy_session: bool,
}

impl VerifiedSigningInvocation {
    pub(crate) fn info(&self) -> &InvocationInfo {
        &self.admitted.invocation().0
    }

    pub(crate) async fn consume(
        &self,
        replay: &InvocationReplayCache,
        config: &Config,
    ) -> Result<(), InvokeError> {
        if self.policy_session {
            replay
                .check_and_insert_invoker_nonce(self.admitted.invocation(), 60)
                .await?;
        } else {
            replay
                .check_and_insert(&self.admitted, config.invocation.max_lifetime_secs)
                .await?;
        }
        Ok(())
    }
}

pub(crate) async fn verify_signing_invocation(
    span: &'static str,
    invocation: Invocation,
    tinycloud: &TinyCloud,
    policy_v3: &PolicyV3Runtime,
    config: &Config,
    node_did: &str,
) -> Result<VerifiedSigningInvocation, InvokeError> {
    if invocation.0.invocation.payload().audience != node_did {
        return Err((
            Status::Unauthorized,
            EncryptionServiceError::AudienceMismatch.to_string(),
        )
            .into());
    }
    let now = OffsetDateTime::now_utc();
    let admitted = AdmittedInvocation::admit(invocation, config.invocation.max_lifetime_secs)
        .await
        .map_err(|error| (Status::Unauthorized, error.to_string()))?;
    policy_v3
        .refuse_policy_root_proofs(&admitted.invocation().0.parents, tinycloud.encryption())
        .await
        .map_err(crate::policy_v3::authorization_failure)?;
    crate::compute::refuse_binding_root_proofs(
        tinycloud.connection(),
        &admitted.invocation().0.parents,
        tinycloud.encryption(),
    )
    .await?;
    for space in admitted.invocation().0.spaces() {
        tinycloud_core::request_telemetry::observe_space(space);
    }
    tinycloud
        .check_registry_capabilities(&admitted.invocation().0.capabilities)
        .await
        .map_err(super::registry_failure)?;
    let start = Instant::now();
    let auth_res = tinycloud.authorize_admitted(&admitted, now).await;
    crate::prometheus::observe_span(
        span,
        if auth_res.is_ok() { "ok" } else { "error" },
        start.elapsed(),
    );
    auth_res.map_err(|error| {
        super::authorization_refusal(
            span,
            &tinycloud_core::db::TxStoreError::Tx(error.into()),
            false,
        )
    })?;
    let policy_session = policy_v3
        .authorize_invocation(tinycloud, &admitted.invocation().0, None, now)
        .await
        .map_err(crate::policy_v3::authorization_failure)?;
    Ok(VerifiedSigningInvocation {
        admitted,
        policy_session,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_signing_facts(
    invocation: &InvocationInfo,
    expected_type: &str,
    node_did: &str,
    loc: &SigningKeyLocation,
    expected_action: Option<&str>,
    expected_aud: Option<&str>,
    expected_sd_hash: Option<&str>,
    body_value: Option<&Value>,
    require_facts: bool,
) -> Result<(), InvokeError> {
    let Some(facts) = invocation.invocation.payload().facts.as_ref() else {
        if require_facts {
            return Err((
                Status::Forbidden,
                "caveat_violation: missing required signing invocation facts".to_string(),
            )
                .into());
        }
        return Ok(());
    };
    let signing_facts: Vec<&serde_json::Map<String, Value>> = facts
        .iter()
        .filter_map(|v| v.as_object())
        .filter(|obj| {
            obj.get("type")
                .and_then(Value::as_str)
                .is_some_and(|ty| ty.starts_with("tinycloud.signing."))
        })
        .collect();
    if signing_facts.is_empty() {
        if require_facts {
            return Err((
                Status::Forbidden,
                "caveat_violation: missing required signing invocation facts".to_string(),
            )
                .into());
        }
        return Ok(());
    }
    let expected_body_hash = body_value.map(canonical_hash);
    for obj in signing_facts {
        if obj.get("type").and_then(Value::as_str) != Some(expected_type)
            || obj.get("targetNode").and_then(Value::as_str) != Some(node_did)
            || obj.get("ownerDid").and_then(Value::as_str) != Some(loc.owner_did())
            || obj.get("keyPath").and_then(Value::as_str) != Some(loc.path())
        {
            return Err((
                Status::Forbidden,
                "caveat_violation: signing invocation facts mismatch request target".to_string(),
            )
                .into());
        }
        if let Some(action) = expected_action {
            if obj.get("action").and_then(Value::as_str) != Some(action) {
                return Err((
                    Status::Forbidden,
                    "caveat_violation: signing admin fact action mismatch".to_string(),
                )
                    .into());
            }
        }
        if let Some(aud) = expected_aud {
            if obj.get("purpose").and_then(Value::as_str) != Some(SIGNING_KEY_PURPOSE)
                || obj.get("aud").and_then(Value::as_str) != Some(aud)
            {
                return Err((
                    Status::Forbidden,
                    "caveat_violation: signing kb-jwt fact purpose or aud mismatch".to_string(),
                )
                    .into());
            }
        }
        if let Some(sd_hash) = expected_sd_hash {
            if obj.get("sdHash").and_then(Value::as_str) != Some(sd_hash) {
                return Err((
                    Status::Forbidden,
                    "caveat_violation: signing kb-jwt fact sdHash mismatch".to_string(),
                )
                    .into());
            }
        }
        if let Some(expected_hash) = &expected_body_hash {
            if obj.get("bodyHash").and_then(Value::as_str) != Some(expected_hash.as_str()) {
                return Err((
                    Status::Forbidden,
                    "caveat_violation: signing fact bodyHash mismatch".to_string(),
                )
                    .into());
            }
        }
    }
    Ok(())
}

/// Collects all `(ability, resource)` pairs across the invocation and its stored
/// parent delegation graph closure, derives the intersected `SigningScopeCaveat`,
/// and records the persistent quota charge of every grant in it that passes the
/// right to sign on to the invoker.
pub(crate) async fn inspect_signing_chain(
    db: &RecoveringConnection,
    invocation: &InvocationInfo,
    loc: &SigningKeyLocation,
    witness_audiences: &[String],
) -> Result<SigningChainInspection, InvokeError> {
    let target_res: Resource = loc.key_urn().parse().map_err(|_| {
        (
            Status::BadRequest,
            "key_path_invalid: invalid signing key URN".to_string(),
        )
    })?;

    let mut session_caps: Vec<(String, String)> = invocation
        .capabilities
        .iter()
        .map(|cap| (cap.ability.to_string(), cap.resource.to_string()))
        .collect();

    if invocation.parents.is_empty() {
        let mut scope: Option<SigningScopeCaveat> = None;
        for cap in &invocation.capabilities {
            let ab = normalize_ability(&cap.ability.to_string());
            if ability_matches(&ab, SIGNING_KB_JWT_ACTION)
                && target_res.extends(&cap.resource)
                && !caveats_are_empty(&cap.caveats)
            {
                let parsed = parse_signing_scope_caveat(&cap.caveats, witness_audiences)
                    .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?;
                scope = Some(match scope {
                    None => parsed,
                    Some(prev) => prev
                        .intersect(&parsed, witness_audiences)
                        .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?,
                });
            }
        }
        return Ok(SigningChainInspection {
            session_caps,
            effective_scope: scope,
            ancestor_charges: Vec::new(),
            app_principals: BTreeSet::new(),
        });
    }

    let mut charges: Vec<(Hash, QuotaCharge)> = Vec::new();
    let mut chain: HashMap<Hash, ChainGrant> = HashMap::new();
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<Hash> = invocation.parents.iter().copied().map(Hash::from).collect();
    let mut effective_scope: Option<SigningScopeCaveat> = None;

    while let Some(id) = queue.pop_front() {
        if !visited.insert(id) {
            continue;
        }
        if visited.len() > MAX_CHAIN_NODES {
            return Err((
                Status::Forbidden,
                "caveat_violation: delegation chain traversal limit exceeded".to_string(),
            )
                .into());
        }
        let del_row = delegation::Entity::find_by_id(id)
            .one(db)
            .await
            .map_err(|e| (Status::InternalServerError, e.to_string()))?;
        let expires_at_unix = del_row
            .as_ref()
            .and_then(|d| d.expiry.map(|exp| exp.unix_timestamp()));
        let cid_str = hex::encode(id.as_ref());
        let mut signs = false;

        let ab_rows = abilities::Entity::find()
            .filter(abilities::Column::Delegation.eq(id))
            .all(db)
            .await
            .map_err(|e| (Status::InternalServerError, e.to_string()))?;
        for row in ab_rows {
            let ab_str = row.ability.to_string();
            let ab_norm = normalize_ability(&ab_str);
            session_caps.push((ab_str.clone(), row.resource.to_string()));
            if ability_matches(&ab_norm, SIGNING_KB_JWT_ACTION) && target_res.extends(&row.resource)
            {
                let parsed = parse_signing_scope_caveat(&row.caveats, witness_audiences)
                    .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?;
                charges.push((
                    id,
                    QuotaCharge {
                        quota_key: format!("grant:{cid_str}:{}", loc.key_urn()),
                        max_invocations: parsed.max_invocations,
                        expires_at_unix,
                    },
                ));
                signs = true;
                effective_scope = Some(match effective_scope {
                    None => parsed,
                    Some(prev) => prev
                        .intersect(&parsed, witness_audiences)
                        .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?,
                });
            }
        }
        let parents: Vec<Hash> = parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Child.eq(id))
            .all(db)
            .await
            .map_err(|e| (Status::InternalServerError, e.to_string()))?
            .into_iter()
            .map(|edge| edge.parent)
            .collect();
        queue.extend(&parents);
        if let Some(row) = del_row {
            chain.insert(
                id,
                ChainGrant {
                    delegator: row.delegator,
                    delegatee: row.delegatee,
                    signs,
                    parents,
                },
            );
        }
    }
    let authorizing = authorizing_grants(
        loc.owner_did(),
        &invocation.invoker,
        invocation.parents.iter().copied().map(Hash::from),
        &chain,
    )
    .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?;
    let ancestor_charges = charges
        .into_iter()
        .filter(|(id, _)| authorizing.grants.contains(id))
        .map(|(_, charge)| charge)
        .collect();

    // Include active delegations held by this invoker across sibling chains so
    // session isolation applies uniformly across held abilities.
    let now = OffsetDateTime::now_utc();
    let sibling_delegations = delegation::Entity::find()
        .filter(delegation::Column::Delegatee.eq(invocation.invoker.clone()))
        .all(db)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    for del in sibling_delegations {
        if del.expiry.is_some_and(|exp| exp <= now) {
            continue;
        }
        let ab_rows = abilities::Entity::find()
            .filter(abilities::Column::Delegation.eq(del.id))
            .all(db)
            .await
            .map_err(|e| (Status::InternalServerError, e.to_string()))?;
        for row in ab_rows {
            session_caps.push((row.ability.to_string(), row.resource.to_string()));
        }
    }

    for cap in &invocation.capabilities {
        let ab = normalize_ability(&cap.ability.to_string());
        if ability_matches(&ab, SIGNING_KB_JWT_ACTION)
            && target_res.extends(&cap.resource)
            && !caveats_are_empty(&cap.caveats)
        {
            let parsed = parse_signing_scope_caveat(&cap.caveats, witness_audiences)
                .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?;
            effective_scope = Some(match effective_scope {
                None => parsed,
                Some(prev) => prev
                    .intersect(&parsed, witness_audiences)
                    .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?,
            });
        }
    }

    if effective_scope.is_none() {
        return Err((
            Status::Forbidden,
            "caveat_violation: delegated sign.kb-jwt requires a valid signing caveat".to_string(),
        )
            .into());
    }
    Ok(SigningChainInspection {
        session_caps,
        effective_scope,
        ancestor_charges,
        app_principals: authorizing.app_principals,
    })
}

pub(crate) fn policy_from_scope(scope: SigningScopeCaveat) -> CredentialBindingPolicy {
    CredentialBindingPolicy {
        allowed_disclosures: scope.allowed_disclosures,
        allowed_audiences: scope.allowed_audiences,
        credential_profile: scope.credential_profile,
        credential_type: scope.credential_type,
        max_ttl_seconds: scope.max_ttl_seconds,
        max_invocations: scope.max_invocations,
    }
}

#[post("/signing/keys", format = "json", data = "<body>")]
pub async fn create_signing_key(
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<Value>,
    signing: &State<SigningService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
) -> Result<Json<SigningDescriptorView>, InvokeError> {
    let body_value = body.into_inner();
    let parsed: CreateSigningKeyBody = serde_json::from_value(body_value.clone())
        .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;
    if parsed.deletable == Some(false) {
        return Err((
            Status::BadRequest,
            "caveat_violation: signing keys are always deletable".to_string(),
        )
            .into());
    }

    let verified_inv = verify_signing_invocation(
        "server.signing.key_create.auth",
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        signing.node_did(),
    )
    .await?;
    let info = verified_inv.info();

    let loc = resolve_location_from_request(
        info,
        parsed.owner_did.as_deref(),
        &parsed.key_path,
        &[SIGNING_KEY_CREATE_ACTION],
    )?;
    validate_signing_facts(
        info,
        SIGNING_KEY_ADMIN_FACT_TYPE,
        signing.node_did(),
        &loc,
        Some(SIGNING_KEY_CREATE_ACTION),
        None,
        None,
        Some(&body_value),
        true,
    )?;
    verified_inv.consume(replay, config).await?;
    let descriptor = signing
        .create_key(
            loc.owner_did(),
            loc.path(),
            parsed.purpose.as_deref(),
            parsed.app_alias.as_deref(),
        )
        .await
        .map_err(map_signing_err)?;
    Ok(Json(SigningDescriptorView { descriptor }))
}

#[get("/signing/keys/<owner_did>/credentials/<key_path..>")]
#[allow(clippy::too_many_arguments)]
pub async fn describe_signing_key(
    owner_did: &str,
    key_path: Result<PathBuf, PathError>,
    origin: &Origin<'_>,
    authorization: AuthHeaderGetter<InvocationInfo>,
    signing: &State<SigningService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
) -> Result<Json<SigningDescriptorView>, InvokeError> {
    let _ = (owner_did, key_path);
    let tail = origin
        .path()
        .as_str()
        .strip_prefix("/signing/keys/")
        .ok_or_else(|| {
            (
                Status::BadRequest,
                "key_path_invalid: malformed signing key path".to_string(),
            )
        })?;
    let (raw_owner, raw_path) = tail.split_once("/credentials/").ok_or_else(|| {
        (
            Status::BadRequest,
            "key_path_invalid: malformed signing key path".to_string(),
        )
    })?;
    let decoded_owner = percent_encoding::percent_decode_str(raw_owner)
        .decode_utf8()
        .map_err(|_| {
            (
                Status::BadRequest,
                "invalid_input: invalid owner encoding".to_string(),
            )
        })?
        .to_string();
    let canonical_owner = canonicalize_principal(&decoded_owner).map_err(|_| {
        (
            Status::BadRequest,
            "invalid_input: invalid owner DID".to_string(),
        )
    })?;
    let key_path_str = percent_encoding::percent_decode_str(raw_path)
        .decode_utf8()
        .map_err(|_| {
            (
                Status::BadRequest,
                "key_path_invalid: invalid key path encoding".to_string(),
            )
        })?;
    let loc = SigningKeyLocation::new(&canonical_owner, &key_path_str)
        .map_err(|e| (Status::BadRequest, format!("key_path_invalid: {e}")))?;

    let verified_inv = verify_signing_invocation(
        "server.signing.key_describe.auth",
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        signing.node_did(),
    )
    .await?;
    let info = verified_inv.info();
    verify_exact_key_capability_any(
        info,
        &loc,
        &[
            SIGNING_KEY_CREATE_ACTION,
            SIGNING_KB_JWT_ACTION,
            SIGNING_KEY_BLOCK_ACTION,
            SIGNING_KEY_UNBLOCK_ACTION,
        ],
    )?;
    validate_signing_facts(
        info,
        SIGNING_KEY_DESCRIBE_FACT_TYPE,
        signing.node_did(),
        &loc,
        None,
        None,
        None,
        None,
        true,
    )?;
    verified_inv.consume(replay, config).await?;

    let descriptor = signing
        .describe_key(loc.owner_did(), loc.path())
        .await
        .map_err(map_signing_err)?
        .ok_or_else(|| {
            (
                Status::NotFound,
                "key_not_found: signing key not found".to_string(),
            )
        })?;
    Ok(Json(SigningDescriptorView { descriptor }))
}

#[post("/signing/key-actions/block", format = "json", data = "<body>")]
pub async fn block_signing_key(
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<Value>,
    signing: &State<SigningService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
) -> Result<Json<SigningDescriptorView>, InvokeError> {
    let body_value = body.into_inner();
    let parsed: SigningKeyActionBody = serde_json::from_value(body_value.clone())
        .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;
    let verified_inv = verify_signing_invocation(
        "server.signing.key_block.auth",
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        signing.node_did(),
    )
    .await?;
    let info = verified_inv.info();
    let loc = resolve_location_from_request(
        info,
        parsed.owner_did.as_deref(),
        &parsed.key_path,
        &[SIGNING_KEY_BLOCK_ACTION],
    )?;
    validate_signing_facts(
        info,
        SIGNING_KEY_ADMIN_FACT_TYPE,
        signing.node_did(),
        &loc,
        Some(SIGNING_KEY_BLOCK_ACTION),
        None,
        None,
        Some(&body_value),
        true,
    )?;
    verified_inv.consume(replay, config).await?;
    let descriptor = signing
        .block_key(loc.owner_did(), loc.path())
        .await
        .map_err(map_signing_err)?;
    Ok(Json(SigningDescriptorView { descriptor }))
}

#[post("/signing/key-actions/unblock", format = "json", data = "<body>")]
pub async fn unblock_signing_key(
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<Value>,
    signing: &State<SigningService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
) -> Result<Json<SigningDescriptorView>, InvokeError> {
    let body_value = body.into_inner();
    let parsed: SigningKeyActionBody = serde_json::from_value(body_value.clone())
        .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;
    let verified_inv = verify_signing_invocation(
        "server.signing.key_unblock.auth",
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        signing.node_did(),
    )
    .await?;
    let info = verified_inv.info();
    let loc = resolve_location_from_request(
        info,
        parsed.owner_did.as_deref(),
        &parsed.key_path,
        &[SIGNING_KEY_UNBLOCK_ACTION],
    )?;
    if !info.parents.is_empty() || !did_principal_matches(&info.invoker, loc.owner_did()) {
        return Err((
            Status::Forbidden,
            "owner_required: key.unblock is direct-owner only".to_string(),
        )
            .into());
    }
    validate_signing_facts(
        info,
        SIGNING_KEY_ADMIN_FACT_TYPE,
        signing.node_did(),
        &loc,
        Some(SIGNING_KEY_UNBLOCK_ACTION),
        None,
        None,
        Some(&body_value),
        true,
    )?;
    verified_inv.consume(replay, config).await?;
    let descriptor = signing
        .unblock_key(loc.owner_did(), loc.path())
        .await
        .map_err(map_signing_err)?;
    Ok(Json(SigningDescriptorView { descriptor }))
}

#[post("/signing/sign/kb-jwt", format = "json", data = "<body>")]
#[allow(clippy::too_many_arguments)]
pub async fn sign_kb_jwt_route(
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<Value>,
    signing: &State<SigningService>,
    issuers: &State<Arc<IssuerSet>>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
    quota_store: &State<SigningQuotaStore>,
) -> Result<Json<SignKbJwtView>, InvokeError> {
    use std::sync::Arc;

    let body_value = body.into_inner();
    let parsed: SignKbJwtBody = serde_json::from_value(body_value.clone())
        .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;

    if tinycloud_core::signing_keys::is_witness_audience(
        &parsed.aud,
        &config.compute.witness_audiences,
    ) {
        return Err((
            Status::Forbidden,
            SigningServiceError::WitnessAudienceRefused.to_string(),
        )
            .into());
    }
    let clean_aud = validate_canonical_https_origin(&parsed.aud)
        .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;

    let verified_inv = verify_signing_invocation(
        "server.signing.kb_jwt.auth",
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        signing.node_did(),
    )
    .await?;
    let info = verified_inv.info();

    let loc = resolve_location_from_request(
        info,
        parsed.owner_did.as_deref(),
        &parsed.key_path,
        &[SIGNING_KB_JWT_ACTION],
    )?;

    let host_sd_hash = compute_sd_hash(&parsed.sd_jwt_without_kb);
    if let Some(caller_hash) = &parsed.sd_hash {
        if caller_hash != &host_sd_hash {
            return Err((
                Status::BadRequest,
                "caveat_violation: sdHash does not match sdJwtWithoutKb".to_string(),
            )
                .into());
        }
    }
    validate_signing_facts(
        info,
        SIGNING_KB_JWT_FACT_TYPE,
        signing.node_did(),
        &loc,
        None,
        Some(&clean_aud),
        Some(&host_sd_hash),
        Some(&body_value),
        true,
    )?;

    let inspection =
        inspect_signing_chain(signing.db(), info, &loc, &config.compute.witness_audiences).await?;
    enforce_app_session_isolation(&inspection.session_caps)
        .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?;

    if !did_principal_matches(&info.invoker, loc.owner_did())
        && inspection.effective_scope.is_none()
    {
        return Err((
            Status::Forbidden,
            "caveat_violation: delegated sign.kb-jwt requires explicit signing caveats".to_string(),
        )
            .into());
    }

    let mut effective_scope = inspection.effective_scope;
    if let Some(body_scope) = &parsed.caveats {
        body_scope
            .validate(&config.compute.witness_audiences)
            .map_err(|e| (Status::BadRequest, format!("caveat_violation: {e}")))?;
        effective_scope = Some(match effective_scope {
            None => body_scope.clone(),
            Some(prev) => prev
                .intersect(body_scope, &config.compute.witness_audiences)
                .map_err(|e| (Status::Forbidden, format!("caveat_violation: {e}")))?,
        });
    }
    let scope = effective_scope.ok_or_else(|| {
        (
            Status::Forbidden,
            "caveat_violation: sign.kb-jwt requires explicit signing caveats".to_string(),
        )
    })?;
    if !scope.allowed_audiences.contains(&clean_aud) {
        return Err((
            Status::Forbidden,
            "caveat_violation: requested audience is not in allowedAudiences".to_string(),
        )
            .into());
    }
    if let Some(ttl) = parsed.ttl_secs {
        if ttl == 0 || ttl > scope.max_ttl_seconds {
            return Err((
                Status::Forbidden,
                "caveat_violation: ttlSecs exceeds maxTtlSeconds".to_string(),
            )
                .into());
        }
    }
    let effective_ttl = parsed.ttl_secs.unwrap_or(scope.max_ttl_seconds);

    let desc = signing
        .describe_key(loc.owner_did(), loc.path())
        .await
        .map_err(map_signing_err)?
        .ok_or_else(|| {
            (
                Status::NotFound,
                "key_not_found: signing key not found".to_string(),
            )
        })?;
    match desc.state.as_str() {
        "active" => {}
        "blocked" => {
            return Err((
                Status::Forbidden,
                SigningServiceError::KeyBlocked.to_string(),
            )
                .into())
        }
        "deleted" => {
            return Err((
                Status::Forbidden,
                SigningServiceError::KeyDeleted.to_string(),
            )
                .into())
        }
        _ => {
            return Err((
                Status::InternalServerError,
                SigningServiceError::CorruptKeyRow.to_string(),
            )
                .into())
        }
    }

    let now_secs = OffsetDateTime::now_utc().unix_timestamp();
    let target_disclosures = scope.allowed_disclosures.clone();
    let policy = policy_from_scope(scope);
    let verified = verify_sd_jwt_with_signing_service(
        Arc::clone(issuers.inner()),
        policy,
        desc.holder_did.clone(),
        parsed.sd_jwt_without_kb.clone(),
        target_disclosures,
        tinycloud_compute::credential::DisclosureSelectionMode::RequireAllDisclosedAllowed,
        now_secs,
        parsed.ttl_secs,
    )
    .await
    .map_err(|err| match err {
        CredentialBindingError::NotConfigured => (Status::ServiceUnavailable, err.to_string()),
        CredentialBindingError::Refused(msg) => {
            (Status::Forbidden, format!("caveat_violation: {msg}"))
        }
    })?;
    if verified.sd_hash != host_sd_hash {
        return Err((
            Status::Forbidden,
            "caveat_violation: computed sd_hash mismatch".to_string(),
        )
            .into());
    }

    verified_inv.consume(replay, config).await?;

    if !inspection.ancestor_charges.is_empty() {
        quota_store
            .consume_all(
                loc.owner_did(),
                &inspection.app_principals,
                &inspection.ancestor_charges,
                now_secs,
            )
            .await
            .map_err(map_quota_err)?;
    }

    let signed = signing
        .sign_kb_jwt(
            loc.owner_did(),
            loc.path(),
            &clean_aud,
            &parsed.nonce,
            &host_sd_hash,
        )
        .await
        .map_err(map_signing_err)?;
    let expires_at = signed
        .issued_at
        .saturating_add(i64::try_from(effective_ttl).unwrap_or(i64::MAX))
        .min(verified.exp);
    if expires_at <= signed.issued_at {
        return Err((
            Status::Forbidden,
            "caveat_violation: credential expires before requested ttl".to_string(),
        )
            .into());
    }
    let presentation = format!("{}{}", parsed.sd_jwt_without_kb, signed.kb_jwt);

    Ok(Json(SignKbJwtView {
        presentation,
        kb_jwt: signed.kb_jwt,
        holder_did: signed.holder_did,
        sd_hash: host_sd_hash,
        key_version: signed.key_version,
        issued_at: signed.issued_at,
        expires_at,
    }))
}

#[post("/signing/key-actions/delete", format = "json", data = "<body>")]
pub async fn delete_signing_key(
    authorization: RawAuthorization,
    body: Json<Value>,
    signing: &State<SigningService>,
) -> Result<Json<SigningDeleteView>, InvokeError> {
    let body_value = body.into_inner();
    let parsed: DeleteSigningKeyBody = serde_json::from_value(body_value.clone())
        .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;
    let outcome = signing
        .authorize_and_delete_keys(
            authorization.as_str(),
            parsed.owner_did.as_deref(),
            &parsed.key_path,
            &body_value,
        )
        .await
        .map_err(map_signing_err)?;
    Ok(Json(SigningDeleteView {
        deleted: outcome.deleted,
        owner_did: outcome.owner_did,
        key_path: outcome.key_path,
        holder_did: outcome.holder_did,
        deleted_at: outcome.deleted_at,
        ledger_seq: outcome.ledger_seq,
        count: outcome.deleted_paths.len(),
        deleted_paths: outcome.deleted_paths,
        already_deleted: outcome.already_deleted,
    }))
}

#[post("/signing/key-actions/rebind-proof", format = "json", data = "<body>")]
pub async fn rebind_signing_key_proof(
    authorization: RawAuthorization,
    body: Json<Value>,
    signing: &State<SigningService>,
) -> Result<Json<RebindProofView>, InvokeError> {
    let body_value = body.into_inner();
    let parsed: RebindSigningKeyBody = serde_json::from_value(body_value.clone())
        .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;
    let req = SigningRebindRequest {
        proof_type: parsed.proof_type.unwrap_or(RebindProofKind::TargetPop),
        owner_did: parsed.owner_did.clone(),
        key_path: parsed.key_path,
        target_did: parsed.target_did,
        witness_audience: parsed.witness_audience,
        nonce: parsed.nonce,
        source_credential_hash: parsed.source_credential_hash,
        ttl_secs: parsed.ttl_secs,
        rebind_window: parsed.rebind_window,
    };
    let signed = signing
        .authorize_and_sign_rebind_proof(
            authorization.as_str(),
            parsed.owner_did.as_deref(),
            &req,
            &body_value,
        )
        .await
        .map_err(map_signing_err)?;
    Ok(Json(RebindProofView {
        proof_type: signed.proof_type,
        alg: signed.alg,
        signature: signed.signature,
        signer_did: signed.signer_did,
        target_did: signed.target_did,
        key_version: signed.key_version,
        expires_at: signed.expires_at,
        expected_child_iat: signed.expected_child_iat,
        expected_child_exp: signed.expected_child_exp,
    }))
}
