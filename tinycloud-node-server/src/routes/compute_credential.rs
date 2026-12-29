//! App-facing compute routes using per-app opaque space aliases (`tcsa_...`),
//! host-stored WASM bindings, and signed `ComputeReceipt/v1` receipts, mounted
//! only when `[compute] enabled = true`.

use std::collections::{BTreeSet, VecDeque};
use std::str::FromStr;
use std::sync::Arc;

use base64::{decode_config, STANDARD};
use futures::AsyncReadExt as _;
use rocket::http::Status;
use rocket::serde::json::Json;
use rocket::State;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tinycloud_auth::identity::{canonicalize_principal, did_principal_matches};
use tinycloud_auth::resource::{Path as ResourcePath, SpaceId};
use tinycloud_compute::binding::{
    validate_binding_id, AdmissionContext, BindingError, BindingSpec, CustomCodeConfirmation,
    NoTemplates, Provenance,
};
use tinycloud_compute::credential::{
    validate_canonical_https_origin, DisclosureSelectionMode, WitnessAudiencePolicy,
};
use tinycloud_compute::limits::ResourceRequest;
use tinycloud_compute::routing::{ComputeRouting, NodeDid, RouteDecision};
use tinycloud_compute::schema::{canonicalize as canonicalize_schema_input, Schema};
use tinycloud_compute::worker::{WorkerError, WorkerOutcome, WorkerRequest};
use tinycloud_compute::{
    enforce_app_session_isolation, ComputeLimits, ComputeReceipt, CredentialBinding,
    CredentialBindingError, CredentialBindingPolicy, FunctionCid, HolderBindingRequest,
    OpaqueSpaceAlias, PrecompiledArtifact, SignedComputeReceipt,
};
use tinycloud_core::compute_aliases::{
    get_or_create_alias as create_alias_in_tx, ComputeAliasError, ComputeAliasStore,
};
use tinycloud_core::compute_bindings::{
    put_binding_in_tx, validate_credential_kv_path, ComputeBindingError, ComputeBindingRecord,
    ComputeBindingStore, MAX_WASM_BINDING_BYTES,
};
use tinycloud_core::db::begin_write_transaction;
use tinycloud_core::hash::Hash;
use tinycloud_core::models::{delegation, space};
use tinycloud_core::policy_capability::ability_matches;
use tinycloud_core::relationships::parent_delegations;
use tinycloud_core::sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use tinycloud_core::signing_keys::{
    parse as parse_signing_resource, QuotaCharge, SigningKeyLocation, SigningQuotaStore,
    SigningResource, SigningService, KEY_STATE_ACTIVE, KEY_STATE_BLOCKED, KEY_STATE_DELETED,
    SIGNING_KB_JWT_ACTION,
};
use tinycloud_core::types::SpaceIdWrap;
use tinycloud_core::util::InvocationInfo;
use tinycloud_core::RecoveringConnection;

use super::compute::{
    check_compute_space_unfenced, compute_route_err_to_invoke, ensure_compute_space_allowed,
    hold_compute_space, lock_compute_space_live,
};
use super::signing::{
    inspect_signing_chain, map_quota_err, normalize_ability, validate_signing_facts,
    verify_exact_key_capability, verify_signing_invocation, SIGNING_KB_JWT_FACT_TYPE,
};
use super::InvokeError;
use crate::authorization::AuthHeaderGetter;
use crate::compute::{verify_sd_jwt_with_signing_service, ComputeService, NodeComputeSigner};
use crate::config::Config;
use crate::invocation_replay::InvocationReplayCache;
use crate::issuer_set::IssuerSet;
use crate::policy_v3::PolicyV3Runtime;
use crate::TinyCloud;

#[derive(Clone, Copy)]
struct HostCredentialBindingConfigured;

impl CredentialBinding for HostCredentialBindingConfigured {
    fn is_configured(&self) -> bool {
        true
    }

    fn holder_binding(
        &self,
        _request: &HolderBindingRequest,
    ) -> Result<tinycloud_compute::HolderBinding, CredentialBindingError> {
        Err(CredentialBindingError::NotConfigured)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredBindingSchemas {
    output: Schema,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input: Option<Schema>,
}

const MAX_CREDENTIAL_KV_BYTES: usize = 16 * 1024;
const MAX_ALIAS_CHAIN_NODES: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateComputeAliasBody {
    pub space: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputeAliasView {
    pub alias: OpaqueSpaceAlias,
    pub app_did: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PutComputeBindingBody {
    pub key_path: String,
    #[serde(default)]
    pub credential_kv_path: Option<String>,
    pub function_cid: FunctionCid,
    pub wasm_base64: String,
    pub output_schema: Schema,
    pub credential_policy: CredentialBindingPolicy,
    #[serde(default)]
    pub input_schema: Option<Schema>,
    #[serde(default)]
    pub routing: Option<ComputeRouting>,
    #[serde(default)]
    pub provenance: Option<Provenance>,
    #[serde(default)]
    pub resource_limits: Option<ResourceRequest>,
    #[serde(default)]
    pub confirmation: Option<CustomCodeConfirmation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PutComputeBindingView {
    pub space: String,
    pub binding_id: String,
    pub owner_did: String,
    pub key_path: String,
    pub credential_kv_path: String,
    pub function_cid: String,
    pub output_schema_hash_hex: String,
    pub limits: ComputeLimits,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentComputeCredentialBody {
    pub audience: String,
    pub nonce: String,
    #[serde(default)]
    pub requested_disclosures: BTreeSet<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub input: Option<serde_json::Value>,
    #[serde(default)]
    pub receipt_nonce: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresentComputeCredentialView {
    pub claims: serde_json::Value,
    pub output: serde_json::Value,
    pub output_hash: String,
    pub presentation_jwt: String,
    pub holder_did: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub receipt: SignedComputeReceipt,
}

fn map_alias_err(err: ComputeAliasError) -> (Status, String) {
    match err {
        ComputeAliasError::InvalidFormat | ComputeAliasError::InvalidInput => {
            (Status::BadRequest, err.to_string())
        }
        ComputeAliasError::NotFound => (Status::NotFound, err.to_string()),
        ComputeAliasError::Db(_) => (Status::InternalServerError, err.to_string()),
    }
}

fn map_binding_err(err: ComputeBindingError) -> (Status, String) {
    match err {
        ComputeBindingError::InvalidInput(_) => (Status::BadRequest, err.to_string()),
        ComputeBindingError::NotFound => (Status::NotFound, err.to_string()),
        ComputeBindingError::Db(_) => (Status::InternalServerError, err.to_string()),
    }
}

fn map_admission_err(err: BindingError) -> (Status, String) {
    match &err {
        BindingError::PresentationUnavailable => (Status::ServiceUnavailable, err.to_string()),
        BindingError::CustomCodeNeedsConfirmation { .. } => (Status::Forbidden, err.to_string()),
        BindingError::InvalidBindingId
        | BindingError::ArtifactTooLarge { .. }
        | BindingError::ArtifactMismatch { .. }
        | BindingError::Limits(_)
        | BindingError::OutputBoundAboveLimit { .. }
        | BindingError::InvalidCredentialPolicy(_) => (Status::BadRequest, err.to_string()),
    }
}

fn authorize_space_admin(
    info: &InvocationInfo,
    canonical_space: &SpaceId,
) -> Result<(), InvokeError> {
    let authorized = info.capabilities.iter().any(|cap| {
        let Some(rid) = cap.resource.tinycloud_resource() else {
            return false;
        };
        if rid.space() != canonical_space {
            return false;
        }
        let ab = normalize_ability(&cap.ability.to_string());
        match rid.service().as_str() {
            "space" if rid.path().is_none() => {
                ability_matches(&ab, "tinycloud.space/host")
                    || ability_matches(&ab, "tinycloud.space/create")
                    || ability_matches(&ab, "tinycloud.space/*")
                    || ability_matches(&ab, "*/*")
            }
            "kv" if rid.canonical_kv_path().is_none() => ability_matches(&ab, "*/*"),
            _ => false,
        }
    });
    if !authorized {
        return Err((
            Status::Forbidden,
            "owner_required: invocation lacks space-admin authorization for this space".to_string(),
        )
            .into());
    }
    Ok(())
}

/// Administration is for the owner and their apps.
async fn refuse_own_keys(
    tinycloud: &TinyCloud,
    info: &InvocationInfo,
    canonical_space: &SpaceId,
) -> Result<(), InvokeError> {
    if tinycloud
        .acts_with_own_key(info, canonical_space)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?
    {
        return Err((
            Status::Forbidden,
            "owner_required: the invocation is not the owner's or an app's".to_string(),
        )
            .into());
    }
    Ok(())
}

async fn derive_authenticated_app_did(
    db: &RecoveringConnection,
    info: &InvocationInfo,
) -> Result<String, InvokeError> {
    if info.parents.is_empty() {
        return canonicalize_principal(&info.invoker).map_err(|_| {
            (
                Status::Forbidden,
                "owner_required: invoker is not a valid canonical principal DID".to_string(),
            )
                .into()
        });
    }
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<Hash> = info.parents.iter().copied().map(Hash::from).collect();
    let mut root_delegatees = BTreeSet::new();

    while let Some(id) = queue.pop_front() {
        if !visited.insert(id) {
            continue;
        }
        if visited.len() > MAX_ALIAS_CHAIN_NODES {
            return Err((
                Status::Forbidden,
                "caveat_violation: delegation chain traversal limit exceeded".to_string(),
            )
                .into());
        }
        let parent_edges = parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Child.eq(id))
            .all(db)
            .await
            .map_err(|e| (Status::InternalServerError, e.to_string()))?;
        if parent_edges.is_empty() {
            let del_row = delegation::Entity::find_by_id(id)
                .one(db)
                .await
                .map_err(|e| (Status::InternalServerError, e.to_string()))?
                .ok_or_else(|| {
                    (
                        Status::Forbidden,
                        "owner_required: root delegation record is missing".to_string(),
                    )
                })?;
            let canon = canonicalize_principal(&del_row.delegatee).map_err(|_| {
                (
                    Status::Forbidden,
                    "owner_required: delegation delegatee is not a valid DID".to_string(),
                )
            })?;
            root_delegatees.insert(canon);
        } else {
            for edge in parent_edges {
                queue.push_back(edge.parent);
            }
        }
    }

    if root_delegatees.len() != 1 {
        return Err((
            Status::Forbidden,
            "owner_required: authenticated app identity requires a single root delegation audience"
                .to_string(),
        )
            .into());
    }
    Ok(root_delegatees.into_iter().next().unwrap_or_default())
}

async fn authorize_alias_creator(
    db: &RecoveringConnection,
    info: &InvocationInfo,
    canonical_space: &SpaceId,
    witness_audiences: &[String],
) -> Result<(), InvokeError> {
    if authorize_space_admin(info, canonical_space).is_ok() {
        return Ok(());
    }
    let space_owner = canonical_space.did().as_str();
    for cap in &info.capabilities {
        let ab = normalize_ability(&cap.ability.to_string());
        if !ability_matches(&ab, SIGNING_KB_JWT_ACTION) {
            continue;
        }
        let Ok(SigningResource::Key(loc)) = parse_signing_resource(&cap.resource.to_string())
        else {
            continue;
        };
        if !did_principal_matches(space_owner, loc.owner_did()) {
            continue;
        }
        let inspection = inspect_signing_chain(db, info, &loc, witness_audiences).await?;
        enforce_app_session_isolation(&inspection.session_caps)
            .map_err(|e| (Status::Forbidden, e.to_string()))?;
        if did_principal_matches(&info.invoker, loc.owner_did())
            || inspection.effective_scope.is_some()
        {
            return Ok(());
        }
    }
    Err((
        Status::Forbidden,
        "owner_required: invocation lacks space-admin or credential-binding authorization for this space"
            .to_string(),
    )
        .into())
}

fn extract_sd_jwt_from_kv_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
        for key in ["sdJwt", "sd_jwt", "credential", "vc"] {
            if let Some(s) = val.get(key).and_then(serde_json::Value::as_str) {
                let inner = s.trim();
                if !inner.is_empty() {
                    return Some(inner.to_string());
                }
            }
        }
        return None;
    }
    if trimmed.starts_with('"') {
        let inner: String = serde_json::from_str(trimmed).ok()?;
        let s = inner.trim();
        return (!s.is_empty()).then(|| s.to_string());
    }
    Some(trimmed.to_string())
}

#[post("/compute/aliases", format = "json", data = "<body>")]
#[allow(clippy::too_many_arguments)]
pub async fn create_compute_alias(
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<CreateComputeAliasBody>,
    alias_store: &State<ComputeAliasStore>,
    signing: &State<SigningService>,
    node_signer: &State<NodeComputeSigner>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
) -> Result<Json<ComputeAliasView>, InvokeError> {
    let canonical_space = SpaceId::from_str(&body.space).map_err(|_| {
        (
            Status::BadRequest,
            "invalid_input: invalid space identifier".to_string(),
        )
    })?;
    ensure_compute_space_allowed(&canonical_space).map_err(compute_route_err_to_invoke)?;

    let verified_inv = verify_signing_invocation(
        "server.compute.alias_create.auth",
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        node_signer.node_did(),
    )
    .await?;
    let info = verified_inv.info();
    refuse_own_keys(tinycloud, info, &canonical_space).await?;
    authorize_alias_creator(
        signing.db(),
        info,
        &canonical_space,
        &config.compute.witness_audiences,
    )
    .await?;

    let _space_ops = hold_compute_space(tinycloud, &canonical_space, &info.invoker)
        .await
        .map_err(compute_route_err_to_invoke)?;

    if space::Entity::find_by_id(SpaceIdWrap(canonical_space.clone()))
        .one(signing.db())
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?
        .is_none()
    {
        return Err((
            Status::NotFound,
            "space_not_found: space does not exist on this node".to_string(),
        )
            .into());
    }

    let derived_app_did = derive_authenticated_app_did(signing.db(), info).await?;
    verified_inv.consume(replay, config).await?;
    let tx = begin_write_transaction(alias_store.db(), None)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    lock_compute_space_live(tinycloud, &tx, &canonical_space, &info.invoker)
        .await
        .map_err(compute_route_err_to_invoke)?;
    let raw_alias = create_alias_in_tx(&tx, &canonical_space.to_string(), &derived_app_did)
        .await
        .map_err(map_alias_err)?;
    tx.commit()
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let alias = OpaqueSpaceAlias::parse(&raw_alias)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    Ok(Json(ComputeAliasView {
        alias,
        app_did: derived_app_did,
    }))
}

#[put(
    "/compute/spaces/<space>/bindings/<binding_id>",
    format = "json",
    data = "<body>"
)]
#[allow(clippy::too_many_arguments)]
pub async fn put_compute_binding(
    space: &str,
    binding_id: &str,
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<PutComputeBindingBody>,
    binding_store: &State<ComputeBindingStore>,
    signing: &State<SigningService>,
    node_signer: &State<NodeComputeSigner>,
    compute: &State<ComputeService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
) -> Result<Json<PutComputeBindingView>, InvokeError> {
    let decoded_space = percent_encoding::percent_decode_str(space)
        .decode_utf8()
        .map_err(|_| {
            (
                Status::BadRequest,
                "invalid_input: invalid space encoding".to_string(),
            )
        })?;
    let canonical_space = SpaceId::from_str(&decoded_space).map_err(|_| {
        (
            Status::BadRequest,
            "invalid_input: invalid space identifier".to_string(),
        )
    })?;
    ensure_compute_space_allowed(&canonical_space).map_err(compute_route_err_to_invoke)?;
    if !validate_binding_id(binding_id) {
        return Err((
            Status::BadRequest,
            "invalid_input: invalid binding_id".to_string(),
        )
            .into());
    }

    let verified_inv = verify_signing_invocation(
        "server.compute.binding_put.auth",
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        node_signer.node_did(),
    )
    .await?;
    let info = verified_inv.info();
    refuse_own_keys(tinycloud, info, &canonical_space).await?;
    authorize_space_admin(info, &canonical_space)?;

    let _space_ops = hold_compute_space(tinycloud, &canonical_space, &info.invoker)
        .await
        .map_err(compute_route_err_to_invoke)?;

    if space::Entity::find_by_id(SpaceIdWrap(canonical_space.clone()))
        .one(signing.db())
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?
        .is_none()
    {
        return Err((
            Status::NotFound,
            "space_not_found: space does not exist on this node".to_string(),
        )
            .into());
    }

    let owner_did = canonicalize_principal(canonical_space.did().as_str()).map_err(|_| {
        (
            Status::BadRequest,
            "invalid_input: invalid space owner DID".to_string(),
        )
    })?;
    let loc = SigningKeyLocation::new(&owner_did, &body.key_path)
        .map_err(|e| (Status::BadRequest, format!("key_path_invalid: {e}")))?;
    let is_direct_owner =
        info.parents.is_empty() && did_principal_matches(&info.invoker, loc.owner_did());
    if body.confirmation.is_some() && !is_direct_owner {
        return Err((
            Status::Forbidden,
            "owner_required: custom code confirmation requires a direct owner invocation"
                .to_string(),
        )
            .into());
    }
    let raw_cred_kv_path = body
        .credential_kv_path
        .clone()
        .unwrap_or_else(|| format!("credentials/{}", loc.path()));
    let credential_kv_path =
        validate_credential_kv_path(&raw_cred_kv_path).map_err(map_binding_err)?;
    let desc = signing
        .describe_key(loc.owner_did(), loc.path())
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?
        .ok_or_else(|| {
            (
                Status::NotFound,
                "key_not_found: signing key not found".to_string(),
            )
        })?;
    if desc.state != KEY_STATE_ACTIVE {
        return Err((
            Status::Forbidden,
            "key_blocked: signing key must be active to bind".to_string(),
        )
            .into());
    }

    let wasm_bytes = decode_config(body.wasm_base64.as_bytes(), STANDARD).map_err(|_| {
        (
            Status::BadRequest,
            "invalid_input: wasmBase64 is not valid base64".to_string(),
        )
    })?;
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_WASM_BINDING_BYTES {
        return Err((
            Status::BadRequest,
            "invalid_input: wasm artifact must be non-empty and within 4 MiB".to_string(),
        )
            .into());
    }

    let local_node_did = NodeDid::from_str(node_signer.node_did())
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let routing = body
        .routing
        .clone()
        .unwrap_or_else(|| ComputeRouting::PinnedPrimary {
            primary: local_node_did.clone(),
        });
    if routing.route(&local_node_did) != RouteDecision::ExecuteLocally {
        return Err((
            Status::Forbidden,
            "caveat_violation: binding routing primary does not match this host".to_string(),
        )
            .into());
    }

    let tier_limits = config
        .compute
        .limits_for(None)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;

    let spec = BindingSpec {
        space: canonical_space.to_string(),
        binding_id: binding_id.to_string(),
        function_cid: body.function_cid,
        output_schema: body.output_schema.clone(),
        input_schema: body.input_schema.clone(),
        provenance: body.provenance.clone().unwrap_or(Provenance::Custom),
        routing,
        resource_limits: body.resource_limits.unwrap_or_default(),
        reads_presentation: true,
        credential_policy: Some(body.credential_policy.clone()),
    };
    let admitted = spec
        .admit(
            &wasm_bytes,
            &AdmissionContext {
                owner_did: loc.owner_did(),
                limits: &tier_limits,
                templates: &NoTemplates,
                credentials: &HostCredentialBindingConfigured,
                witness_audiences: &config.compute.witness_audiences,
                confirmation: is_direct_owner
                    .then_some(body.confirmation.as_ref())
                    .flatten(),
            },
        )
        .map_err(|err| {
            if !is_direct_owner && matches!(err, BindingError::CustomCodeNeedsConfirmation { .. }) {
                (
                    Status::Forbidden,
                    "owner_required: custom code confirmation requires a direct owner invocation"
                        .to_string(),
                )
            } else {
                map_admission_err(err)
            }
        })?;

    let tier = config.compute.effective_execution_tier();
    let supervisor = compute.supervisor().map_err(|e| {
        (
            Status::ServiceUnavailable,
            format!("worker_unavailable: {e}"),
        )
    })?;
    let compile_permit = compute.try_acquire_compile().ok_or_else(|| {
        (
            Status::ServiceUnavailable,
            "compute_busy: compute compile workers are busy; retry later".to_string(),
        )
    })?;
    let (precompiled, wasmtime_version, target_triple, artifact_mac) = compute
        .compile_and_mac_wasm(
            supervisor,
            compile_permit,
            &canonical_space.to_string(),
            &admitted.function_cid().to_string(),
            tier,
            tier_limits.max_artifact_bytes,
            wasm_bytes.clone(),
        )
        .await
        .map_err(|(status, code, msg)| (status, format!("{code}: {msg}")))?;

    let policy_json = serde_json::to_string(&body.credential_policy)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let schemas_json = serde_json::to_string(&StoredBindingSchemas {
        output: body.output_schema.clone(),
        input: body.input_schema.clone(),
    })
    .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let limits_json = serde_json::to_string(admitted.limits())
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;

    verified_inv.consume(replay, config).await?;
    let tx = begin_write_transaction(binding_store.db(), None)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    lock_compute_space_live(tinycloud, &tx, &canonical_space, &info.invoker)
        .await
        .map_err(compute_route_err_to_invoke)?;
    let saved = put_binding_in_tx(
        &tx,
        ComputeBindingRecord {
            space: canonical_space.to_string(),
            binding_id: binding_id.to_string(),
            owner_did: loc.owner_did().to_string(),
            key_path: loc.path().to_string(),
            credential_kv_path,
            function_cid: admitted.function_cid().to_string(),
            wasm_bytes,
            precompiled_bytes: precompiled.as_bytes().to_vec(),
            wasmtime_version: wasmtime_version.to_string(),
            target_triple: target_triple.to_string(),
            execution_tier: ComputeService::execution_tier_name(tier).to_string(),
            artifact_mac,
            policy_json,
            output_schema_json: schemas_json,
            limits_json,
            created_at: String::new(),
            updated_at: String::new(),
        },
    )
    .await
    .map_err(map_binding_err)?;
    tx.commit()
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;

    Ok(Json(PutComputeBindingView {
        space: saved.space,
        binding_id: saved.binding_id,
        owner_did: saved.owner_did,
        key_path: saved.key_path,
        credential_kv_path: saved.credential_kv_path,
        function_cid: saved.function_cid,
        output_schema_hash_hex: admitted.output_schema_hash_hex().to_string(),
        limits: *admitted.limits(),
        created_at: saved.created_at,
        updated_at: saved.updated_at,
    }))
}

#[post(
    "/compute/spaces/<space_alias>/bindings/<binding_id>/present",
    format = "json",
    data = "<body>"
)]
#[allow(clippy::too_many_arguments)]
pub async fn present_compute_credential(
    space_alias: &str,
    binding_id: &str,
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<PresentComputeCredentialBody>,
    alias_store: &State<ComputeAliasStore>,
    binding_store: &State<ComputeBindingStore>,
    signing: &State<SigningService>,
    issuers: &State<Arc<IssuerSet>>,
    node_signer: &State<NodeComputeSigner>,
    compute: &State<ComputeService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
    quota_store: &State<SigningQuotaStore>,
) -> Result<Json<PresentComputeCredentialView>, InvokeError> {
    let alias =
        OpaqueSpaceAlias::parse(space_alias).map_err(|e| (Status::BadRequest, e.to_string()))?;
    if !validate_binding_id(binding_id) {
        return Err((Status::BadRequest, "invalid binding_id".to_string()).into());
    }

    let verified_inv = verify_signing_invocation(
        "server.compute.present.auth",
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        node_signer.node_did(),
    )
    .await?;
    let info = verified_inv.info();

    let authenticated_app_did = derive_authenticated_app_did(signing.db(), info).await?;
    let (resolved_space, _app) = alias_store
        .resolve_alias(alias.as_str(), Some(&authenticated_app_did))
        .await
        .map_err(map_alias_err)?;
    let resolved_space_id = SpaceId::from_str(&resolved_space).map_err(|_| {
        (
            Status::InternalServerError,
            "corrupt alias space".to_string(),
        )
    })?;
    ensure_compute_space_allowed(&resolved_space_id).map_err(compute_route_err_to_invoke)?;
    let _space_ops = hold_compute_space(tinycloud, &resolved_space_id, &info.invoker)
        .await
        .map_err(compute_route_err_to_invoke)?;
    let binding_rec = binding_store
        .get_binding(&resolved_space, binding_id)
        .await
        .map_err(map_binding_err)?;
    if FunctionCid::of(&binding_rec.wasm_bytes).to_string() != binding_rec.function_cid {
        return Err((
            Status::InternalServerError,
            "corrupt binding artifact functionCid mismatch".to_string(),
        )
            .into());
    }

    let policy: CredentialBindingPolicy =
        serde_json::from_str(&binding_rec.policy_json).map_err(|e| {
            (
                Status::InternalServerError,
                format!("corrupt binding policy: {e}"),
            )
        })?;
    let schemas: StoredBindingSchemas = serde_json::from_str(&binding_rec.output_schema_json)
        .map_err(|e| {
            (
                Status::InternalServerError,
                format!("corrupt binding schema: {e}"),
            )
        })?;
    let limits: ComputeLimits = serde_json::from_str(&binding_rec.limits_json).map_err(|e| {
        (
            Status::InternalServerError,
            format!("corrupt binding limits: {e}"),
        )
    })?;

    policy
        .validate(&config.compute.witness_audiences)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;

    let loc = SigningKeyLocation::new(&binding_rec.owner_did, &binding_rec.key_path)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let space_owner_matches = match SpaceId::from_str(&resolved_space) {
        Ok(space_id) => did_principal_matches(space_id.did().as_str(), loc.owner_did()),
        Err(_) => did_principal_matches(&resolved_space, loc.owner_did()),
    };
    if !space_owner_matches {
        return Err((
            Status::Forbidden,
            "owner_required: space alias does not belong to signing key owner".to_string(),
        )
            .into());
    }
    verify_exact_key_capability(info, &loc, SIGNING_KB_JWT_ACTION)?;

    let inspection =
        inspect_signing_chain(signing.db(), info, &loc, &config.compute.witness_audiences).await?;
    enforce_app_session_isolation(&inspection.session_caps)
        .map_err(|e| (Status::Forbidden, e.to_string()))?;

    if !did_principal_matches(&info.invoker, loc.owner_did())
        && inspection.effective_scope.is_none()
    {
        return Err((
            Status::Forbidden,
            "caveat_violation: delegated presentation requires a signing caveat".to_string(),
        )
            .into());
    }
    if let Some(scope) = &inspection.effective_scope {
        if !policy
            .allowed_disclosures
            .is_subset(&scope.allowed_disclosures)
        {
            return Err((
                Status::Forbidden,
                "caveat_violation: binding allowedDisclosures exceed signing caveat".to_string(),
            )
                .into());
        }
        if !policy.allowed_audiences.is_subset(&scope.allowed_audiences) {
            return Err((
                Status::Forbidden,
                "caveat_violation: binding allowedAudiences exceed signing caveat".to_string(),
            )
                .into());
        }
        if policy.credential_profile != scope.credential_profile
            || policy.credential_type != scope.credential_type
        {
            return Err((
                Status::Forbidden,
                "caveat_violation: binding credential profile or type exceeds signing caveat"
                    .to_string(),
            )
                .into());
        }
        if policy.max_ttl_seconds > scope.max_ttl_seconds {
            return Err((
                Status::Forbidden,
                "caveat_violation: binding maxTtlSeconds exceeds signing caveat".to_string(),
            )
                .into());
        }
        if policy.max_invocations > scope.max_invocations {
            return Err((
                Status::Forbidden,
                "caveat_violation: binding maxInvocations exceeds signing caveat".to_string(),
            )
                .into());
        }
    }

    let validated_input_val: Option<serde_json::Value> = match &body.input {
        Some(raw_val) => {
            let raw_bytes = serde_json::to_vec(raw_val)
                .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;
            let clamped = match &schemas.input {
                Some(schema) => schema.clamp(&raw_bytes, limits.max_input_bytes),
                None => canonicalize_schema_input(&raw_bytes, limits.max_input_bytes),
            }
            .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?;
            Some(
                serde_json::from_slice(&clamped)
                    .map_err(|e| (Status::BadRequest, format!("invalid_input: {e}")))?,
            )
        }
        None => None,
    };

    if body.audience.is_empty()
        || WitnessAudiencePolicy::is_witness(&body.audience, &config.compute.witness_audiences)
    {
        return Err((
            Status::Forbidden,
            "witness_audience_forbidden: audience is missing or disallowed".to_string(),
        )
            .into());
    }
    validate_canonical_https_origin(&body.audience)
        .map_err(|e| (Status::Forbidden, e.to_string()))?;
    validate_signing_facts(
        info,
        SIGNING_KB_JWT_FACT_TYPE,
        node_signer.node_did(),
        &loc,
        None,
        Some(&body.audience),
        None,
        None,
        false,
    )?;
    if !policy.allowed_audiences.contains(&body.audience) {
        return Err((
            Status::Forbidden,
            "caveat_violation: audience is not in allowedAudiences".to_string(),
        )
            .into());
    }
    if body.nonce.is_empty() || body.nonce.len() > 256 || body.nonce.chars().any(char::is_control) {
        return Err((
            Status::BadRequest,
            "invalid_input: nonce is invalid".to_string(),
        )
            .into());
    }
    if let Some(ttl) = body.ttl_secs {
        if ttl == 0 || ttl > policy.max_ttl_seconds {
            return Err((
                Status::Forbidden,
                "caveat_violation: ttlSecs exceeds policy maxTtlSeconds".to_string(),
            )
                .into());
        }
    }
    if let Some(bad_claim) = body
        .requested_disclosures
        .iter()
        .find(|claim| !policy.allowed_disclosures.contains(*claim))
    {
        return Err((
            Status::Forbidden,
            format!("caveat_violation: requested disclosure `{bad_claim}` is not allowed"),
        )
            .into());
    }

    let desc = signing
        .describe_key(loc.owner_did(), loc.path())
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?
        .ok_or_else(|| {
            (
                Status::NotFound,
                "key_not_found: signing key not found".to_string(),
            )
        })?;
    match desc.state.as_str() {
        KEY_STATE_ACTIVE => {}
        KEY_STATE_BLOCKED => {
            return Err((
                Status::Forbidden,
                "key_blocked: signing key is blocked".to_string(),
            )
                .into())
        }
        KEY_STATE_DELETED => {
            return Err((
                Status::Forbidden,
                "key_deleted: signing key is deleted".to_string(),
            )
                .into())
        }
        _ => {
            return Err((
                Status::InternalServerError,
                "signing_failed: corrupt signing key state".to_string(),
            )
                .into())
        }
    }

    let node_now_secs = OffsetDateTime::now_utc().unix_timestamp();
    let effective_ttl = body.ttl_secs.unwrap_or(policy.max_ttl_seconds);
    let target_disclosures = if body.requested_disclosures.is_empty() {
        policy.allowed_disclosures.clone()
    } else {
        body.requested_disclosures.clone()
    };

    check_compute_space_unfenced(tinycloud, &resolved_space_id, &info.invoker)
        .await
        .map_err(compute_route_err_to_invoke)?;
    let cred_kv_path = ResourcePath::from_str(&binding_rec.credential_kv_path).map_err(|_| {
        (
            Status::InternalServerError,
            "corrupt binding credentialKvPath".to_string(),
        )
    })?;
    let Some((_md, _hash, cred_content)) = tinycloud
        .kv_get(&resolved_space_id, &cred_kv_path)
        .await
        .map_err(|e| {
            (
                Status::InternalServerError,
                format!("credential kv read failed: {e}"),
            )
        })?
    else {
        return Err((
            Status::NotFound,
            "credential_not_found: bound credential is absent from owner KV".to_string(),
        )
            .into());
    };
    if cred_content.len() > MAX_CREDENTIAL_KV_BYTES as u64 {
        return Err((
            Status::BadRequest,
            "invalid_input: stored credential exceeds 16 KiB limit".to_string(),
        )
            .into());
    }
    let mut raw_cred_bytes = Vec::with_capacity(cred_content.len() as usize);
    cred_content
        .take((MAX_CREDENTIAL_KV_BYTES + 1) as u64)
        .read_to_end(&mut raw_cred_bytes)
        .await
        .map_err(|e| {
            (
                Status::InternalServerError,
                format!("credential kv stream failed: {e}"),
            )
        })?;
    if raw_cred_bytes.len() > MAX_CREDENTIAL_KV_BYTES {
        return Err((
            Status::BadRequest,
            "invalid_input: stored credential exceeds 16 KiB limit".to_string(),
        )
            .into());
    }
    let raw_cred_text = String::from_utf8(raw_cred_bytes).map_err(|_| {
        (
            Status::BadRequest,
            "invalid_input: stored credential must be valid UTF-8".to_string(),
        )
    })?;
    let stored_sd_jwt = extract_sd_jwt_from_kv_text(&raw_cred_text).ok_or_else(|| {
        (
            Status::BadRequest,
            "invalid_input: stored credential payload is empty or malformed".to_string(),
        )
    })?;

    let verified = verify_sd_jwt_with_signing_service(
        Arc::clone(issuers.inner()),
        policy.clone(),
        desc.holder_did.clone(),
        stored_sd_jwt,
        target_disclosures,
        DisclosureSelectionMode::FilterToRequiredPointers,
        node_now_secs,
        body.ttl_secs,
    )
    .await
    .map_err(|err| match err {
        CredentialBindingError::NotConfigured => (Status::ServiceUnavailable, err.to_string()),
        CredentialBindingError::Refused(_) => (Status::Forbidden, err.to_string()),
    })?;

    let tier = config.compute.effective_execution_tier();
    let tier_str = ComputeService::execution_tier_name(tier);
    let cache_valid = compute.verify_precompiled_bytes(
        &binding_rec.space,
        &binding_rec.function_cid,
        tier_str,
        &binding_rec.execution_tier,
        &binding_rec.wasmtime_version,
        &binding_rec.target_triple,
        &binding_rec.precompiled_bytes,
        &binding_rec.artifact_mac,
    );
    let supervisor = compute.supervisor().map_err(|e| {
        (
            Status::ServiceUnavailable,
            format!("worker_unavailable: {e}"),
        )
    })?;
    // Acquire bounded worker slots before charging invocation quota so a busy
    // response leaves the caller's quota untouched.
    let _execute_permit = compute.try_acquire_execute().ok_or_else(|| {
        (
            Status::ServiceUnavailable,
            "compute_busy: compute execution workers are busy; retry later".to_string(),
        )
    })?;
    let compile_permit = if cache_valid {
        None
    } else {
        Some(compute.try_acquire_compile().ok_or_else(|| {
            (
                Status::ServiceUnavailable,
                "compute_busy: compute compile workers are busy; retry later".to_string(),
            )
        })?)
    };

    verified_inv.consume(replay, config).await?;

    let mut charges = inspection.ancestor_charges;
    charges.push(QuotaCharge {
        quota_key: format!("binding:{}:{}", binding_rec.space, binding_rec.binding_id),
        max_invocations: policy.max_invocations,
        expires_at_unix: None,
    });
    quota_store
        .consume_all(
            loc.owner_did(),
            &inspection.app_principals,
            &charges,
            node_now_secs,
        )
        .await
        .map_err(map_quota_err)?;

    let signed = signing
        .sign_kb_jwt(
            loc.owner_did(),
            loc.path(),
            &body.audience,
            &body.nonce,
            &verified.sd_hash,
        )
        .await
        .map_err(|e| (Status::Forbidden, e.to_string()))?;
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

    let mut presentation_jwt = String::from(&verified.issuer_jwt);
    presentation_jwt.push('~');
    for disc in &verified.approved_raw_disclosures {
        presentation_jwt.push_str(disc);
        presentation_jwt.push('~');
    }
    presentation_jwt.push_str(&signed.kb_jwt);
    let holder_did = signed.holder_did;

    let mut claims_obj = serde_json::Map::new();
    claims_obj.insert("vct".into(), serde_json::Value::String(verified.vct));
    for (k, v) in verified.approved_claims {
        claims_obj.insert(k, v);
    }
    let claims = serde_json::Value::Object(claims_obj);

    let worker_input = match validated_input_val {
        Some(input_val) => serde_json::json!({ "claims": claims, "input": input_val }),
        None => serde_json::json!({ "claims": claims }),
    };
    let worker_input_bytes = serde_json::to_vec(&worker_input)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    if worker_input_bytes.len() as u64 > limits.max_input_bytes {
        return Err((
            Status::BadRequest,
            "invalid_input: combined claims and input exceed maxInputBytes".to_string(),
        )
            .into());
    }

    let precompiled = match compile_permit {
        None => {
            let digest = tinycloud_compute::runtime::blake3_digest(&binding_rec.precompiled_bytes);
            // SAFETY: `precompiled_bytes` passed tier, version, target, and
            // constant-time node-keyed HMAC verification above.
            #[allow(unsafe_code)]
            unsafe {
                PrecompiledArtifact::from_trusted_bytes(
                    tier,
                    binding_rec.precompiled_bytes,
                    &digest,
                )
            }
            .map_err(|e| {
                (
                    Status::InternalServerError,
                    format!("artifact_load_failed: {e}"),
                )
            })?
        }
        Some(compile_permit) => {
            let (fresh_precompiled, _, _, _) = compute
                .compile_and_mac_wasm(
                    supervisor.clone(),
                    compile_permit,
                    &binding_rec.space,
                    &binding_rec.function_cid,
                    tier,
                    limits.max_artifact_bytes,
                    binding_rec.wasm_bytes,
                )
                .await
                .map_err(|(status, code, msg)| (status, format!("{code}: {msg}")))?;
            fresh_precompiled
        }
    };
    let exec_ts = u64::try_from(signed.issued_at).map_err(|_| {
        (
            Status::BadRequest,
            "invalid_input: negative execution timestamp".to_string(),
        )
    })?;
    let worker_request = WorkerRequest::new(&precompiled, limits, exec_ts);
    let call = tokio::task::spawn_blocking(move || {
        supervisor.run(&worker_request, &precompiled, &worker_input_bytes)
    })
    .await
    .map_err(|e| (Status::InternalServerError, e.to_string()))?
    .map_err(|err| match err {
        WorkerError::Timeout(_) => (Status::GatewayTimeout, format!("compute_timeout: {err}")),
        other => (
            Status::ServiceUnavailable,
            format!("compute_worker_failed: {other}"),
        ),
    })?;
    let raw_output = match call.response.outcome {
        WorkerOutcome::Completed { .. } => call.output,
        WorkerOutcome::Failed { error } => {
            return Err((Status::BadGateway, format!("compute_failed: {error}")).into());
        }
        WorkerOutcome::Setup { message } => {
            return Err((
                Status::ServiceUnavailable,
                format!("compute_worker_setup_failed: {message}"),
            )
                .into());
        }
    };

    let clamped_bytes = schemas
        .output
        .clamp(&raw_output, limits.max_output_bytes)
        .map_err(|e| (Status::BadGateway, format!("output_clamp_failed: {e}")))?;
    let output: serde_json::Value = serde_json::from_slice(&clamped_bytes)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let output_hash = hex::encode(Sha256::digest(&clamped_bytes));

    let receipt_nonce = body
        .receipt_nonce
        .clone()
        .unwrap_or_else(|| body.nonce.clone());
    let receipt_payload = ComputeReceipt::new(
        alias,
        binding_rec.binding_id,
        binding_rec.function_cid,
        output_hash.clone(),
        signed.issued_at,
        node_signer.node_did().to_string(),
        node_signer.receipt_signer_did(),
        receipt_nonce,
    )
    .map_err(|e| (Status::BadRequest, e.to_string()))?;
    let receipt = node_signer
        .sign_receipt(receipt_payload)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;

    Ok(Json(PresentComputeCredentialView {
        claims,
        output,
        output_hash,
        presentation_jwt,
        holder_did,
        issued_at: signed.issued_at,
        expires_at,
        receipt,
    }))
}
