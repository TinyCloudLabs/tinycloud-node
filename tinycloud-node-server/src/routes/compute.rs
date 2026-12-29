use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rocket::data::{Data, ToByteUnit};
use rocket::http::Status;
use rocket::response::{self, Responder};
use rocket::serde::json::Json;
use rocket::tokio::io::AsyncReadExt as _;
use rocket::{get, post, put, Request, Route, State};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tinycloud_auth::identity::did_principal_matches;
use tinycloud_auth::resource::{Path, ResourceId, SpaceId};
use tinycloud_compute::binding::{
    AdmissionContext, BindingError, ConfirmationReason, Provenance, TemplateRegistry,
};
use tinycloud_compute::limits::{DailyCallLimit, FuelLimit, ResourceRequest};
use tinycloud_compute::quota::UtcDay;
use tinycloud_compute::routing::{GateDecision, NodeDid, RouteDecision};
use tinycloud_compute::runtime::ExecutionTier;
use tinycloud_compute::worker::{WorkerError, WorkerOutcome, WorkerRequest, WorkerSupervisor};
use tinycloud_compute::{
    BindingSpec, ComputeConfig, ComputeLimits, CustomCodeConfirmation, FunctionCid, HostCallError,
    HostCallHandler, PrecompiledArtifact,
};
use tinycloud_core::events::{Delegation, Invocation, TinyCloudDelegation};
use tinycloud_core::failure_diagnostic::{ErrorCode, Service};
use tinycloud_core::hash::Hash;
use tinycloud_core::hlc::HlcStamp;
use tinycloud_core::host_log::{
    append_host_log_entry, compute_compute_binding_op_hash, ComputeBindingLogPayload,
    HOST_LOG_KIND_COMPUTE,
};
use tinycloud_core::models::{
    compute_artifact, compute_binding, compute_binding_root, delegation, revocation,
};
use tinycloud_core::sea_orm::sea_query::OnConflict;
use tinycloud_core::sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbErr,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use tinycloud_core::space_purge_fence::{FenceError, SpaceOperation};
use tinycloud_core::sql::delegated_caveats::{
    classify as classify_sql_caveat, AbilityCaveats, Reading,
};
use tinycloud_core::sql::{
    SqlAuthority, SqlCaveats, SqlError, SqlRequest, SqlResponse, SqlService, SqlValue,
    MAX_BOUNDED_QUERY_BYTES, MAX_BOUNDED_QUERY_ROWS,
};
use tinycloud_core::types::Resource;
use tinycloud_core::util::{Capability, InvocationInfo};
use tinycloud_core::AdmittedInvocation;

use super::{database_failure, db_internal_error, registry_failure, InvokeError};
use crate::authorization::AuthHeaderGetter;
use crate::compute::{
    refuse_binding_root_proofs, stored_cid, AdmitCallError, ComputeService,
    COMPUTE_BINDING_ROOT_PROFILE, COMPUTE_RECEIPT_SCHEMA, COMPUTE_ROOT_PROFILE_FACT_KEY,
};
use crate::config::Config;
use crate::invocation_replay::{InvocationReplayCache, InvocationReplayError};
use crate::policy_v3::PolicyV3Runtime;
use crate::quota::QuotaCache;
use crate::replicator::Replicator;
use crate::TinyCloud;
use tokio::sync::OwnedSemaphorePermit;

/// Mount all Phase 2a Compute over Data endpoints.
pub fn compute_routes() -> Vec<Route> {
    rocket::routes![
        put_artifact,
        put_binding,
        invoke_binding,
        list_bindings,
        get_binding,
    ]
}

#[derive(Debug)]
pub enum ComputeRouteError {
    Invoke(InvokeError),
    Json { status: Status, body: Value },
}

impl ComputeRouteError {
    fn json(status: Status, error: &'static str, message: impl Into<String>) -> Self {
        Self::Json {
            status,
            body: json!({
                "error": error,
                "message": message.into(),
            }),
        }
    }

    fn custom_confirmation(
        function_cid: &FunctionCid,
        output_schema_hash_hex: &str,
        reason: ConfirmationReason,
    ) -> Self {
        Self::Json {
            status: Status::Conflict,
            body: json!({
                "error": "custom_code_confirmation_required",
                "message": "custom code requires explicit owner confirmation",
                "functionCid": function_cid.to_string(),
                "outputSchemaHashHex": output_schema_hash_hex,
                "reason": reason,
            }),
        }
    }
}

impl From<InvokeError> for ComputeRouteError {
    fn from(value: InvokeError) -> Self {
        Self::Invoke(value)
    }
}

impl From<(Status, String)> for ComputeRouteError {
    fn from(value: (Status, String)) -> Self {
        Self::Invoke(InvokeError::from(value))
    }
}

impl From<InvocationReplayError> for ComputeRouteError {
    fn from(value: InvocationReplayError) -> Self {
        Self::Invoke(InvokeError::from(value))
    }
}

impl<'r> Responder<'r, 'static> for ComputeRouteError {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        match self {
            Self::Invoke(inner) => inner.respond_to(request),
            Self::Json { status, body } => (status, Json(body)).respond_to(request),
        }
    }
}

pub(crate) fn compute_route_err_to_invoke(err: ComputeRouteError) -> InvokeError {
    match err {
        ComputeRouteError::Invoke(inner) => inner,
        ComputeRouteError::Json { status, body } => InvokeError::Text(status, body.to_string()),
    }
}

struct VerifiedComputeInvocation {
    admitted: AdmittedInvocation,
    policy_session: bool,
    matched_capabilities: Vec<Capability>,
}

impl VerifiedComputeInvocation {
    fn info(&self) -> &InvocationInfo {
        &self.admitted.invocation().0
    }

    async fn consume(
        &self,
        replay: &InvocationReplayCache,
        config: &Config,
    ) -> Result<(), ComputeRouteError> {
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

fn is_compute_capability(capability: &Capability) -> bool {
    matches!(&capability.resource, Resource::TinyCloud(r) if r.service().as_str() == "compute")
        && tinycloud_core::policy_capability::accepted_actions("tinycloud.compute")
            .is_some_and(|actions| actions.contains(&capability.ability.as_ref().as_ref()))
}

fn is_restricted_compute_space(space: &SpaceId) -> bool {
    let name = space.name().as_str();
    name.eq_ignore_ascii_case("secrets") || name.eq_ignore_ascii_case("biometrics")
}

pub(crate) fn ensure_compute_space_allowed(space: &SpaceId) -> Result<(), ComputeRouteError> {
    if is_restricted_compute_space(space) {
        return Err(ComputeRouteError::json(
            Status::BadRequest,
            "compute_space_restricted",
            "compute operations are not permitted on restricted spaces",
        ));
    }
    Ok(())
}

fn validate_binding_id_or_bad_request(binding_id: &str) -> Result<(), ComputeRouteError> {
    if !tinycloud_compute::binding::validate_binding_id(binding_id) {
        return Err(ComputeRouteError::json(
            Status::BadRequest,
            "invalid_binding_id",
            "binding id must match ^[a-z0-9][a-z0-9._-]{0,63}$",
        ));
    }
    Ok(())
}

fn alias_access_denied() -> ComputeRouteError {
    ComputeRouteError::json(
        Status::Forbidden,
        "compute_access_denied",
        "invocation is not authorized for this compute binding",
    )
}

async fn verify_compute_invocation(
    span: &'static str,
    invocation: Invocation,
    tinycloud: &TinyCloud,
    policy_v3: &PolicyV3Runtime,
    config: &Config,
) -> Result<(AdmittedInvocation, bool), ComputeRouteError> {
    let capabilities = &invocation.0.capabilities;
    if capabilities.is_empty() || !capabilities.iter().all(is_compute_capability) {
        return Err((
            Status::Forbidden,
            "compute requests may only invoke tinycloud.compute capabilities".to_string(),
        )
            .into());
    }
    let now = OffsetDateTime::now_utc();
    let admitted = AdmittedInvocation::admit(invocation, config.invocation.max_lifetime_secs)
        .await
        .map_err(|error| (Status::Unauthorized, error.to_string()))?;
    // After signature admission, so the proof lookup only runs for a
    // verified invocation.
    refuse_binding_root_proofs(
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
        .map_err(registry_failure)?;
    tinycloud
        .authorize_admitted(&admitted, now)
        .await
        .map_err(|error| {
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
    Ok((admitted, policy_session))
}

fn match_target_capabilities(
    admitted: AdmittedInvocation,
    policy_session: bool,
    target_resource: &ResourceId,
    required_ability: &str,
    alias_path: bool,
) -> Result<VerifiedComputeInvocation, ComputeRouteError> {
    let matched_capabilities = admitted
        .invocation()
        .0
        .capabilities
        .iter()
        .filter(|cap| {
            let Resource::TinyCloud(res) = &cap.resource else {
                return false;
            };
            target_resource.extends(res).is_ok()
                && tinycloud_core::policy_capability::ability_matches(
                    cap.ability.as_ref().as_ref(),
                    required_ability,
                )
        })
        .cloned()
        .collect::<Vec<_>>();
    if matched_capabilities.is_empty() {
        if alias_path {
            return Err(alias_access_denied());
        }
        return Err((
            Status::Forbidden,
            format!("missing required capability {required_ability} on {target_resource}"),
        )
            .into());
    }
    Ok(VerifiedComputeInvocation {
        admitted,
        policy_session,
        matched_capabilities,
    })
}

async fn authorize_compute_request(
    span: &'static str,
    invocation: Invocation,
    target_resource: &ResourceId,
    required_ability: &str,
    tinycloud: &TinyCloud,
    policy_v3: &PolicyV3Runtime,
    config: &Config,
) -> Result<VerifiedComputeInvocation, ComputeRouteError> {
    let (admitted, policy_session) =
        verify_compute_invocation(span, invocation, tinycloud, policy_v3, config).await?;
    match_target_capabilities(
        admitted,
        policy_session,
        target_resource,
        required_ability,
        false,
    )
}

fn lifecycle_unavailable() -> ComputeRouteError {
    super::note_error_code(ErrorCode::Lifecycle);
    (
        Status::ServiceUnavailable,
        "Space lifecycle unavailable".to_string(),
    )
        .into()
}

/// The answer for a space that is being purged or was purged: `space_deleted`
/// to its `did:pkh` owner, not found to anyone else.
pub(crate) fn space_gone(space: &SpaceId, actor: &str) -> ComputeRouteError {
    if actor.starts_with("did:pkh:") && did_principal_matches(space.did().as_str(), actor) {
        InvokeError::Deleted("space_deleted").into()
    } else {
        (Status::NotFound, "Space not found".to_string()).into()
    }
}

pub(crate) async fn check_compute_space_unfenced(
    tinycloud: &TinyCloud,
    space: &SpaceId,
    actor: &str,
) -> Result<(), ComputeRouteError> {
    let Some(fence) = tinycloud.space_purge_fence() else {
        return Ok(());
    };
    match fence.check(tinycloud.connection(), space).await {
        Ok(()) => Ok(()),
        Err(FenceError::Deleted) => Err(space_gone(space, actor)),
        Err(_) => Err(lifecycle_unavailable()),
    }
}

/// Admits `space` against the space purge fence and returns the operations
/// that keep a purge from starting while the request holds them. A fenced
/// space is refused. Without space lifecycle this holds nothing.
pub(crate) async fn hold_compute_space(
    tinycloud: &TinyCloud,
    space: &SpaceId,
    actor: &str,
) -> Result<Vec<SpaceOperation>, ComputeRouteError> {
    let Some(fence) = tinycloud.space_purge_fence() else {
        return Ok(Vec::new());
    };
    let probe = fence
        .probe(tinycloud.connection(), space)
        .await
        .map_err(|_| lifecycle_unavailable())?;
    if probe.fenced {
        return Err(space_gone(space, actor));
    }
    if !probe.exists {
        return Ok(Vec::new());
    }
    match fence
        .admit_unfenced(tinycloud.connection(), std::slice::from_ref(space))
        .await
    {
        Ok(operations) => Ok(operations),
        Err(FenceError::Deleted) => Err(space_gone(space, actor)),
        Err(_) => Err(lifecycle_unavailable()),
    }
}

/// Locks `space`'s fence rows in the write transaction `tx` until it ends,
/// refusing a fenced space.
pub(crate) async fn lock_compute_space_live(
    tinycloud: &TinyCloud,
    tx: &tinycloud_core::sea_orm::DatabaseTransaction,
    space: &SpaceId,
    actor: &str,
) -> Result<(), ComputeRouteError> {
    let Some(fence) = tinycloud.space_purge_fence() else {
        return Ok(());
    };
    match fence.lock_live(tx, space).await {
        Ok(()) => Ok(()),
        Err(FenceError::Deleted) => Err(space_gone(space, actor)),
        Err(FenceError::Unavailable) => Err(lifecycle_unavailable()),
        Err(FenceError::Database(error)) => {
            Err(database_failure(Service::Other, &error, false, error.to_string()).into())
        }
    }
}

/// The 421 that sends a caller to the binding's primary.
fn forward_required(primary: &NodeDid) -> ComputeRouteError {
    ComputeRouteError::Json {
        status: Status::MisdirectedRequest,
        body: json!({
            "error": "compute_forward_required",
            "primary": primary.as_str(),
        }),
    }
}

/// Whether `did` names the owner of the space owned by `owner_did`, with
/// `did:pkh` addresses compared in canonical form.
fn is_space_owner(owner_did: &str, did: &str) -> bool {
    did_principal_matches(owner_did, did)
}

/// Refuses a binding root whose issuer does not hold what it grants under
/// this node's delegation rules, the rules the root is stored under.
async fn binding_root_issuer_holds_grant(
    tinycloud: &TinyCloud,
    binding_root: &Delegation,
    denied_error: &'static str,
    denied_message: &'static str,
) -> Result<(), ComputeRouteError> {
    match tinycloud
        .compute_root_issuer_holds_grant(tinycloud.connection(), &binding_root.0)
        .await
    {
        Ok(()) => Ok(()),
        Err(delegation::Error::Db(error)) => {
            Err(database_failure(Service::Other, &error, false, error.to_string()).into())
        }
        Err(delegation::Error::InvalidDelegation(_)) => Err(ComputeRouteError::json(
            Status::Forbidden,
            denied_error,
            denied_message,
        )),
    }
}

/// Refuses a binding root that is revoked, or that cites (directly or through
/// its ancestors) a revoked delegation.
async fn refuse_revoked_binding_root(
    tinycloud: &TinyCloud,
    root_hash: &Hash,
    parents: &[Hash],
) -> Result<(), ComputeRouteError> {
    let revoked = || {
        ComputeRouteError::json(
            Status::Unauthorized,
            "compute_binding_root_revoked",
            "bindingRoot delegation or a delegation it derives from has been revoked",
        )
    };
    match revocation::chain_revoked_from(tinycloud.connection(), root_hash, parents).await {
        Ok(false) => Ok(()),
        Ok(true) | Err(revocation::ChainTraversalError::LimitExceeded) => Err(revoked()),
        Err(revocation::ChainTraversalError::Db(error)) => {
            Err(database_failure(Service::Other, &error, false, error.to_string()).into())
        }
    }
}

fn parse_space_id(raw: &str) -> Result<SpaceId, ComputeRouteError> {
    let space_id = raw
        .parse::<SpaceId>()
        .map_err(|e| ComputeRouteError::json(Status::BadRequest, "invalid_space", e.to_string()))?;
    ensure_compute_space_allowed(&space_id)?;
    Ok(space_id)
}

fn compute_resource(space: &SpaceId, path: Option<&str>) -> Result<ResourceId, ComputeRouteError> {
    let service = "compute".parse().map_err(|_| {
        ComputeRouteError::json(Status::BadRequest, "invalid_resource", "bad service")
    })?;
    let path = match path {
        Some(p) => Some(p.parse().map_err(|_| {
            ComputeRouteError::json(
                Status::BadRequest,
                "invalid_resource",
                "invalid compute path",
            )
        })?),
        None => None,
    };
    Ok(space.clone().to_resource(service, path, None, None))
}

fn compute_artifact_resource(
    space: &SpaceId,
    function_cid: &FunctionCid,
) -> Result<ResourceId, ComputeRouteError> {
    compute_resource(space, Some(&format!("artifacts/{function_cid}")))
}

fn compute_binding_resource(
    space: &SpaceId,
    binding_id: &str,
) -> Result<ResourceId, ComputeRouteError> {
    compute_resource(space, Some(&format!("bindings/{binding_id}")))
}

fn compute_bindings_collection_resource(space: &SpaceId) -> Result<ResourceId, ComputeRouteError> {
    compute_resource(space, Some("bindings/"))
}

fn tier_name(tier: ExecutionTier) -> &'static str {
    ComputeService::execution_tier_name(tier)
}

fn now_rfc3339() -> Result<String, ComputeRouteError> {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(|e| {
            ComputeRouteError::json(Status::InternalServerError, "clock_error", e.to_string())
        })?
        .format(&Rfc3339)
        .map_err(|e| {
            ComputeRouteError::json(Status::InternalServerError, "clock_error", e.to_string())
        })
}

async fn read_bounded_body(data: Data<'_>, limit: u64) -> Result<Vec<u8>, ComputeRouteError> {
    let mut reader = data.open((limit.saturating_add(1)).bytes());
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.map_err(|e| {
        ComputeRouteError::json(Status::BadRequest, "body_read_failed", e.to_string())
    })?;
    if buf.len() as u64 > limit {
        return Err(ComputeRouteError::json(
            Status::PayloadTooLarge,
            "payload_too_large",
            format!("request body exceeds {limit}-byte limit"),
        ));
    }
    Ok(buf)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PutArtifactResponse {
    cid: String,
    size_bytes: usize,
    tier: &'static str,
    precompiled_blake3_hex: String,
}

fn worker_supervisor(compute: &ComputeService) -> Result<WorkerSupervisor, ComputeRouteError> {
    compute.supervisor().map_err(|e| {
        ComputeRouteError::json(
            Status::ServiceUnavailable,
            "worker_unavailable",
            e.to_string(),
        )
    })
}

fn acquire_compile_permit(
    compute: &ComputeService,
) -> Result<OwnedSemaphorePermit, ComputeRouteError> {
    compute.try_acquire_compile().ok_or_else(|| {
        ComputeRouteError::json(
            Status::ServiceUnavailable,
            "compute_busy",
            "compute compile workers are busy; retry later",
        )
    })
}

fn acquire_execute_permit(
    compute: &ComputeService,
) -> Result<OwnedSemaphorePermit, ComputeRouteError> {
    compute.try_acquire_execute().ok_or_else(|| {
        ComputeRouteError::json(
            Status::ServiceUnavailable,
            "compute_busy",
            "compute execution workers are busy; retry later",
        )
    })
}

/// Stores a recompiled precompiled module for an existing artifact. The
/// per-space artifact caps are checked first, inside the same transaction as
/// the write; when the refreshed entry would exceed them the stored row is left
/// unchanged and the fresh module is used for this call only.
#[allow(clippy::too_many_arguments)]
async fn refresh_precompiled_cache(
    tinycloud: &TinyCloud,
    compute: &ComputeService,
    actor: &str,
    space_id: &SpaceId,
    space_key: &str,
    function_cid: &str,
    tier_str: &str,
    wasm_len: u64,
    fresh_precompiled: &PrecompiledArtifact,
    wasmtime_version: &str,
    target_triple: &str,
    mac: Vec<u8>,
) -> Result<(), ComputeRouteError> {
    let precompiled_bytes = fresh_precompiled.as_bytes().to_vec();
    let precompiled_len = precompiled_bytes.len() as u64;
    let refreshed_at = now_rfc3339()?;

    let _sequence_guards = tinycloud
        .acquire_space_sequence_guards(std::slice::from_ref(space_id))
        .await;
    let writer_lock = tinycloud.sqlite_writer_lock();
    let _writer_guard = match writer_lock.as_ref() {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let tx = tinycloud
        .begin_graph_transaction()
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    tinycloud_core::kv_sync::lock_space_sequences(&tx, std::slice::from_ref(space_id))
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    lock_compute_space_live(tinycloud, &tx, space_id, actor).await?;
    let current_rows = load_space_artifact_usage(&tx, space_key)
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    if check_space_artifact_caps(
        &current_rows,
        function_cid,
        wasm_len.saturating_add(precompiled_len),
        compute.config().effective_max_artifacts_per_space(),
        compute.config().effective_max_space_artifact_bytes(),
    )
    .is_err()
    {
        return Ok(());
    }

    let model = compute_artifact::ActiveModel {
        space_id: Set(space_key.to_string()),
        function_cid: Set(function_cid.to_string()),
        precompiled_tier: Set(tier_str.to_string()),
        precompiled_wasmtime_version: Set(wasmtime_version.to_string()),
        precompiled_target_triple: Set(target_triple.to_string()),
        precompiled_bytes: Set(precompiled_bytes),
        precompiled_mac: Set(mac),
        precompiled_size_bytes: Set(i64::try_from(precompiled_len).unwrap_or(i64::MAX)),
        created_at: Set(refreshed_at),
        ..Default::default()
    };
    compute_artifact::Entity::update(model)
        .exec(&tx)
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    Ok(())
}

/// Compiles `wasm_bytes` in an isolated compile worker. The caller holds
/// `compile_permit`, a compile slot taken before any work it must not waste.
#[allow(clippy::too_many_arguments)]
async fn compile_and_mac_artifact(
    compute: &ComputeService,
    supervisor: WorkerSupervisor,
    compile_permit: OwnedSemaphorePermit,
    space_id: &str,
    function_cid: &str,
    tier: ExecutionTier,
    max_wasm_bytes: u64,
    wasm_bytes: Vec<u8>,
) -> Result<(PrecompiledArtifact, &'static str, &'static str, Vec<u8>), ComputeRouteError> {
    compute
        .compile_and_mac_wasm(
            supervisor,
            compile_permit,
            space_id,
            function_cid,
            tier,
            max_wasm_bytes,
            wasm_bytes,
        )
        .await
        .map_err(|(status, code, message)| ComputeRouteError::json(status, code, message))
}

/// The size columns of one stored artifact, for per-space cap checks.
struct ArtifactUsage {
    function_cid: String,
    size_bytes: i64,
    precompiled_size_bytes: i64,
}

/// Loads only the size columns of a space's artifacts, never the module bytes.
async fn load_space_artifact_usage<C: ConnectionTrait>(
    conn: &C,
    space_key: &str,
) -> Result<Vec<ArtifactUsage>, DbErr> {
    Ok(compute_artifact::Entity::find()
        .select_only()
        .column(compute_artifact::Column::FunctionCid)
        .column(compute_artifact::Column::SizeBytes)
        .column(compute_artifact::Column::PrecompiledSizeBytes)
        .filter(compute_artifact::Column::SpaceId.eq(space_key))
        .into_tuple::<(String, i64, i64)>()
        .all(conn)
        .await?
        .into_iter()
        .map(
            |(function_cid, size_bytes, precompiled_size_bytes)| ArtifactUsage {
                function_cid,
                size_bytes,
                precompiled_size_bytes,
            },
        )
        .collect())
}

fn check_space_artifact_caps(
    rows: &[ArtifactUsage],
    replacing_cid: &str,
    new_entry_bytes: u64,
    max_count: usize,
    max_total_bytes: u64,
) -> Result<(), ComputeRouteError> {
    let mut other_count = 0usize;
    let mut other_bytes = 0u64;
    let mut exists = false;
    for row in rows {
        if row.function_cid == replacing_cid {
            exists = true;
            continue;
        }
        other_count = other_count.saturating_add(1);
        let wasm_sz = u64::try_from(row.size_bytes).unwrap_or(0);
        let pre_sz = u64::try_from(row.precompiled_size_bytes).unwrap_or(0);
        other_bytes = other_bytes.saturating_add(wasm_sz.saturating_add(pre_sz));
    }
    if !exists && other_count >= max_count {
        return Err(ComputeRouteError::json(
            Status::PayloadTooLarge,
            "artifact_count_limit_exceeded",
            format!("space has reached the {max_count}-artifact limit"),
        ));
    }
    if other_bytes.saturating_add(new_entry_bytes) > max_total_bytes {
        return Err(ComputeRouteError::json(
            Status::PayloadTooLarge,
            "artifact_space_quota_exceeded",
            format!("space artifact storage exceeds {max_total_bytes}-byte limit"),
        ));
    }
    Ok(())
}

#[put("/<space>/compute/artifacts/<cid>", data = "<data>")]
#[allow(clippy::too_many_arguments)]
pub async fn put_artifact(
    space: &str,
    cid: &str,
    invocation: AuthHeaderGetter<InvocationInfo>,
    data: Data<'_>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
    quota_cache: &State<QuotaCache>,
    compute: &State<ComputeService>,
) -> Result<Json<PutArtifactResponse>, ComputeRouteError> {
    let space_id = parse_space_id(space)?;
    let function_cid: FunctionCid =
        cid.parse().map_err(|e: tinycloud_compute::cid::CidError| {
            ComputeRouteError::json(Status::BadRequest, "invalid_cid", e.to_string())
        })?;
    let target_resource = compute_artifact_resource(&space_id, &function_cid)?;
    let verified = authorize_compute_request(
        "server.compute.deploy.auth",
        invocation.0,
        &target_resource,
        "tinycloud.compute/deploy",
        tinycloud,
        policy_v3,
        config,
    )
    .await?;
    let _space_operations =
        hold_compute_space(tinycloud, &space_id, &verified.info().invoker).await?;
    verified.consume(replay, config).await?;

    let limits = compute
        .limits_for_space(&space_id, quota_cache)
        .await
        .map_err(|e| {
            ComputeRouteError::json(Status::BadRequest, "compute_limits_invalid", e.to_string())
        })?;
    let wasm_bytes = read_bounded_body(data, limits.max_artifact_bytes).await?;
    if !function_cid.matches(&wasm_bytes) {
        return Err(ComputeRouteError::json(
            Status::BadRequest,
            "artifact_cid_mismatch",
            "artifact digest does not match CID",
        ));
    }

    let tier = compute.config().effective_execution_tier();
    let tier_str = tier_name(tier);
    let space_key = space_id.to_string();
    let cid_str = function_cid.to_string();
    let max_count = compute.config().effective_max_artifacts_per_space();
    let max_space_bytes = compute.config().effective_max_space_artifact_bytes();

    let existing = compute_artifact::Entity::find_by_id((space_key.clone(), cid_str.clone()))
        .one(tinycloud.connection())
        .await
        .map_err(db_internal_error)?;
    if let Some(existing) = existing {
        if compute.verify_precompiled_artifact(&existing, tier_str) {
            let blake3_hex = hex::encode(tinycloud_compute::runtime::blake3_digest(
                &existing.precompiled_bytes,
            ));
            return Ok(Json(PutArtifactResponse {
                cid: cid_str,
                size_bytes: wasm_bytes.len(),
                tier: tier_str,
                precompiled_blake3_hex: blake3_hex,
            }));
        }
    }

    let space_rows = load_space_artifact_usage(tinycloud.connection(), &space_key)
        .await
        .map_err(db_internal_error)?;
    check_space_artifact_caps(
        &space_rows,
        &cid_str,
        wasm_bytes.len() as u64,
        max_count,
        max_space_bytes,
    )?;

    let supervisor = worker_supervisor(compute)?;
    let compile_permit = acquire_compile_permit(compute)?;
    let (precompiled, wasmtime_version, target_triple, precompiled_mac) = compile_and_mac_artifact(
        compute,
        supervisor,
        compile_permit,
        &space_key,
        &cid_str,
        tier,
        limits.max_artifact_bytes,
        wasm_bytes.clone(),
    )
    .await?;

    let precompiled_bytes = precompiled.as_bytes().to_vec();
    let precompiled_len = precompiled_bytes.len();
    let blake3_hex = hex::encode(precompiled.blake3());
    let created_at = now_rfc3339()?;

    let _sequence_guards = tinycloud
        .acquire_space_sequence_guards(std::slice::from_ref(&space_id))
        .await;
    let writer_lock = tinycloud.sqlite_writer_lock();
    let _writer_guard = match writer_lock.as_ref() {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let tx = tinycloud
        .begin_graph_transaction()
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    tinycloud_core::kv_sync::lock_space_sequences(&tx, std::slice::from_ref(&space_id))
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    lock_compute_space_live(tinycloud, &tx, &space_id, &verified.info().invoker).await?;

    let current_rows = load_space_artifact_usage(&tx, &space_key)
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    check_space_artifact_caps(
        &current_rows,
        &cid_str,
        (wasm_bytes.len() as u64).saturating_add(precompiled_len as u64),
        max_count,
        max_space_bytes,
    )?;

    let model = compute_artifact::ActiveModel {
        space_id: Set(space_key),
        function_cid: Set(cid_str.clone()),
        wasm_bytes: Set(wasm_bytes.clone()),
        precompiled_tier: Set(tier_str.to_string()),
        precompiled_wasmtime_version: Set(wasmtime_version.to_string()),
        precompiled_target_triple: Set(target_triple.to_string()),
        precompiled_bytes: Set(precompiled_bytes),
        precompiled_mac: Set(precompiled_mac),
        size_bytes: Set(i64::try_from(wasm_bytes.len()).unwrap_or(i64::MAX)),
        precompiled_size_bytes: Set(i64::try_from(precompiled_len).unwrap_or(i64::MAX)),
        created_at: Set(created_at),
    };
    compute_artifact::Entity::insert(model)
        .on_conflict(
            OnConflict::columns([
                compute_artifact::Column::SpaceId,
                compute_artifact::Column::FunctionCid,
            ])
            .update_columns([
                compute_artifact::Column::WasmBytes,
                compute_artifact::Column::PrecompiledTier,
                compute_artifact::Column::PrecompiledWasmtimeVersion,
                compute_artifact::Column::PrecompiledTargetTriple,
                compute_artifact::Column::PrecompiledBytes,
                compute_artifact::Column::PrecompiledMac,
                compute_artifact::Column::SizeBytes,
                compute_artifact::Column::PrecompiledSizeBytes,
                compute_artifact::Column::CreatedAt,
            ])
            .to_owned(),
        )
        .exec(&tx)
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;

    Ok(Json(PutArtifactResponse {
        cid: cid_str,
        size_bytes: wasm_bytes.len(),
        tier: tier_str,
        precompiled_blake3_hex: blake3_hex,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PutBindingRequest {
    pub manifest: BindingSpec,
    pub binding_root: String,
    #[serde(default)]
    pub confirmation: Option<CustomCodeConfirmation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PutBindingResponse {
    binding_id: String,
    space_alias: String,
    invoke_path: String,
    function_cid: String,
    output_schema_hash_hex: String,
    binding_root_cid: String,
    limits: ComputeLimits,
}

fn validate_binding_root_profile(
    delegation: &Delegation,
    node_did: &str,
    space: &SpaceId,
    binding_id: &str,
    function_cid: &FunctionCid,
    output_schema_hash_hex: &str,
    delegated_sql_caveats: bool,
) -> Result<(), ComputeRouteError> {
    let invalid =
        |msg: &str| ComputeRouteError::json(Status::BadRequest, "invalid_binding_root", msg);
    if is_restricted_compute_space(space) {
        return Err(invalid(
            "bindingRoot cannot authorize compute access to restricted spaces",
        ));
    }
    let TinyCloudDelegation::Ucan(ucan) = &delegation.0.delegation else {
        return Err(invalid("bindingRoot must be a compact UCAN delegation"));
    };
    if delegation.0.delegate != node_did {
        return Err(invalid("bindingRoot delegate must equal this node DID"));
    }
    if delegation.0.capabilities.is_empty() {
        return Err(invalid(
            "bindingRoot must carry read-only data capabilities",
        ));
    }
    for cap in &delegation.0.capabilities {
        let Resource::TinyCloud(res) = &cap.resource else {
            return Err(invalid(
                "bindingRoot capabilities must use tinycloud resources",
            ));
        };
        if is_restricted_compute_space(res.space()) {
            return Err(invalid(
                "bindingRoot capabilities cannot target restricted spaces",
            ));
        }
        if res.space() != space {
            return Err(invalid("bindingRoot capability targets a different space"));
        }
        let service = res.service().as_str();
        let ability = cap.ability.as_ref().as_ref();
        if service == "kv" && ability == "tinycloud.kv/get" {
            let unrestricted = cap
                .caveats
                .0
                .values()
                .all(|raw| raw.as_object().is_some_and(|obj| obj.is_empty()));
            if !unrestricted {
                return Err(invalid(
                    "tinycloud.kv/get capabilities in bindingRoot do not accept caveats",
                ));
            }
        } else if service == "sql" && ability == "tinycloud.sql/read" {
            // The delegated form is accepted only where this node's delegation
            // rules read it, so the root is stored under the same rules that
            // admit it here.
            let supported = match classify_sql_caveat(&cap.caveats, Reading::Ingress) {
                Ok(AbilityCaveats::Unrestricted) => true,
                Ok(AbilityCaveats::Form(_)) => delegated_sql_caveats,
                _ => false,
            };
            if !supported {
                return Err(invalid(
                    "tinycloud.sql/read capability in bindingRoot carries unsupported caveats",
                ));
            }
        } else {
            return Err(invalid(
                "bindingRoot capabilities must be tinycloud.kv/get or tinycloud.sql/read",
            ));
        }
    }
    let facts = ucan
        .payload()
        .facts
        .as_ref()
        .ok_or_else(|| invalid("bindingRoot missing profile fact"))?;
    let profile_obj = facts
        .iter()
        .filter_map(|v| v.as_object())
        .find_map(|obj| obj.get(COMPUTE_ROOT_PROFILE_FACT_KEY))
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("bindingRoot missing xyz.tinycloud.compute/root-profile fact"))?;
    // The profile is the root's only fact.
    if facts.len() != 1 || facts[0].as_object().is_none_or(|obj| obj.len() != 1) {
        return Err(invalid(
            "bindingRoot must carry only the xyz.tinycloud.compute/root-profile fact",
        ));
    }

    let matches_str =
        |key: &str, expected: &str| profile_obj.get(key).and_then(Value::as_str) == Some(expected);
    if profile_obj.len() != 6
        || !matches_str("profile", COMPUTE_BINDING_ROOT_PROFILE)
        || !matches_str("space", &space.to_string())
        || !matches_str("bindingId", binding_id)
        || !matches_str("functionCid", &function_cid.to_string())
        || !matches_str("outputSchemaHashHex", output_schema_hash_hex)
        || profile_obj.get("nonTransferable").and_then(Value::as_bool) != Some(true)
    {
        return Err(invalid(
            "bindingRoot profile fact does not match space, bindingId, functionCid, outputSchemaHashHex, or nonTransferable",
        ));
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ComputeBindCaveats {
    #[serde(default)]
    binding_id: Option<String>,
    #[serde(default, alias = "artifactCid")]
    function_cid: Option<FunctionCid>,
    #[serde(default)]
    output_schema_hash_hex: Option<String>,
    #[serde(default)]
    provenance: Option<Provenance>,
    #[serde(default)]
    template_id: Option<String>,
    #[serde(default)]
    allow_custom_code: Option<bool>,
    #[serde(default)]
    reads_presentation: Option<bool>,
    #[serde(default)]
    max_daily_calls: Option<u64>,
    #[serde(default)]
    max_fuel: Option<u64>,
    #[serde(default)]
    max_duration_ms: Option<u64>,
    #[serde(default)]
    max_memory_bytes: Option<u64>,
    #[serde(default)]
    max_input_bytes: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<u64>,
    #[serde(default)]
    max_sql_queries: Option<u32>,
    #[serde(default)]
    max_kv_gets: Option<u32>,
}

fn bind_caveat_err(msg: impl Into<String>) -> ComputeRouteError {
    ComputeRouteError::json(Status::Forbidden, "bind_caveat_violation", msg)
}

fn extract_bind_caveats(caps: &[Capability]) -> Result<Vec<ComputeBindCaveats>, ComputeRouteError> {
    let mut parsed_list = Vec::new();
    for cap in caps {
        for raw in cap.caveats.0.values() {
            if raw.as_object().is_some_and(|obj| obj.is_empty()) {
                continue;
            }
            let parsed: ComputeBindCaveats =
                serde_json::from_value(raw.clone()).map_err(|e| bind_caveat_err(e.to_string()))?;
            parsed_list.push(parsed);
        }
    }
    Ok(parsed_list)
}

fn enforce_manifest_bind_caveats(
    caveats: &[ComputeBindCaveats],
    manifest: &BindingSpec,
    templates: &dyn TemplateRegistry,
) -> Result<(), ComputeRouteError> {
    let schema_hash_hex = manifest.output_schema.hash_hex();
    for cav in caveats {
        if let Some(expected_id) = &cav.binding_id {
            if &manifest.binding_id != expected_id {
                return Err(bind_caveat_err(
                    "bindingId is outside tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(expected_cid) = cav.function_cid {
            if manifest.function_cid != expected_cid {
                return Err(bind_caveat_err(
                    "functionCid is outside tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(expected_hash) = &cav.output_schema_hash_hex {
            if &schema_hash_hex != expected_hash {
                return Err(bind_caveat_err(
                    "outputSchemaHashHex is outside tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(expected_prov) = &cav.provenance {
            if &manifest.provenance != expected_prov {
                return Err(bind_caveat_err(
                    "provenance is outside tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(expected_tpl) = &cav.template_id {
            match &manifest.provenance {
                Provenance::Template { template_id } if template_id == expected_tpl => {}
                _ => {
                    return Err(bind_caveat_err(
                        "templateId is outside tinycloud.compute/bind caveat",
                    ));
                }
            }
        }
        // Custom code is what needs the owner's confirmation at admission.
        if cav.allow_custom_code == Some(false)
            && manifest
                .provenance
                .custom_code_reason(&manifest.function_cid, &schema_hash_hex, templates)
                .is_some()
        {
            return Err(bind_caveat_err(
                "custom code is disallowed by tinycloud.compute/bind caveat",
            ));
        }
        if cav.reads_presentation == Some(false) && manifest.reads_presentation {
            return Err(bind_caveat_err(
                "readsPresentation is disallowed by tinycloud.compute/bind caveat",
            ));
        }
    }
    Ok(())
}

fn enforce_limit_bind_caveats(
    caveats: &[ComputeBindCaveats],
    limits: &ComputeLimits,
) -> Result<(), ComputeRouteError> {
    for cav in caveats {
        if let Some(cap) = cav.max_daily_calls {
            match limits.daily_calls {
                DailyCallLimit::Limited(actual) if actual <= cap => {}
                _ => {
                    return Err(bind_caveat_err(
                        "maxDailyCalls exceeds tinycloud.compute/bind caveat",
                    ));
                }
            }
        }
        if let Some(cap) = cav.max_fuel {
            match limits.max_fuel {
                FuelLimit::Metered(actual) if actual <= cap => {}
                _ => {
                    return Err(bind_caveat_err(
                        "maxFuel exceeds tinycloud.compute/bind caveat",
                    ));
                }
            }
        }
        if let Some(cap) = cav.max_duration_ms {
            if limits.max_duration_ms > cap {
                return Err(bind_caveat_err(
                    "maxDurationMs exceeds tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(cap) = cav.max_memory_bytes {
            if limits.max_memory_bytes > cap {
                return Err(bind_caveat_err(
                    "maxMemoryBytes exceeds tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(cap) = cav.max_input_bytes {
            if limits.max_input_bytes > cap {
                return Err(bind_caveat_err(
                    "maxInputBytes exceeds tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(cap) = cav.max_output_bytes {
            if limits.max_output_bytes > cap {
                return Err(bind_caveat_err(
                    "maxOutputBytes exceeds tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(cap) = cav.max_sql_queries {
            if limits.max_sql_queries > cap {
                return Err(bind_caveat_err(
                    "maxSqlQueries exceeds tinycloud.compute/bind caveat",
                ));
            }
        }
        if let Some(cap) = cav.max_kv_gets {
            if limits.max_kv_gets > cap {
                return Err(bind_caveat_err(
                    "maxKvGets exceeds tinycloud.compute/bind caveat",
                ));
            }
        }
    }
    Ok(())
}

/// The stamp a binding was last written with; `None` for a row written
/// before bindings carried one, which orders below every stamped write.
pub(crate) fn binding_stamp(row: &compute_binding::Model) -> Option<HlcStamp> {
    HlcStamp::from_db_cols(row.stamp_l, row.stamp_c, row.stamp_h.as_deref())
}

/// The stamp of a binding write made on this host: later than this host's
/// clock and than the stamp of the version it replaces, so every host that
/// replicates the space orders the two versions the same way.
fn next_binding_stamp(
    tinycloud: &TinyCloud,
    existing: Option<&compute_binding::Model>,
    op_hash: [u8; 32],
) -> HlcStamp {
    let hlc = tinycloud.hlc();
    if let Some(stored) = existing.and_then(binding_stamp) {
        hlc.seed_at_least(stored.l, stored.c);
    }
    hlc.tick(tinycloud_core::hlc::now_ms(), op_hash)
}

/// Append the host-log `compute` entry for a binding stored in `tx`, so
/// replication peers receive it with the root and artifact it names. The
/// entry carries the stamp the binding row was written with.
async fn log_compute_binding(
    tinycloud: &TinyCloud,
    tx: &DatabaseTransaction,
    space_id: &SpaceId,
    binding: &compute_binding::Model,
    artifact: &compute_artifact::Model,
    stamp: HlcStamp,
) -> Result<(), ComputeRouteError> {
    let root_row = compute_binding_root::Entity::find_by_id(binding.binding_root_cid.clone())
        .one(tx)
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?
        .ok_or_else(|| {
            ComputeRouteError::json(
                Status::InternalServerError,
                "internal_error",
                "stored binding root was not found after registration",
            )
        })?;
    let binding_root = String::from_utf8(root_row.authorization_bytes).map_err(|_| {
        ComputeRouteError::json(
            Status::InternalServerError,
            "binding_root_corrupt",
            "stored bindingRoot is invalid UTF-8",
        )
    })?;
    let space = space_id.to_string();
    let payload = ComputeBindingLogPayload {
        binding_id: binding.binding_id.clone(),
        space_alias: binding.space_alias.clone(),
        function_cid: binding.function_cid.clone(),
        output_schema_hash_hex: binding.output_schema_hash_hex.clone(),
        manifest_json: binding.manifest_json.clone(),
        binding_root_cid: binding.binding_root_cid.clone(),
        binding_root,
        owner_did: binding.owner_did.clone(),
        confirmed_by: binding.confirmed_by.clone(),
        created_at: binding.created_at.clone(),
        updated_at: binding.updated_at.clone(),
        artifact_size_bytes: artifact.size_bytes,
    };
    let payload_json = serde_json::to_string(&payload).map_err(|e| {
        ComputeRouteError::json(Status::InternalServerError, "internal_error", e.to_string())
    })?;
    append_host_log_entry(
        tx,
        tinycloud.host_signer(),
        &space,
        HOST_LOG_KIND_COMPUTE,
        stamp,
        payload_json,
    )
    .await
    .map_err(|e| database_failure(Service::Other, &e, true, e.to_string()))?;
    Ok(())
}

#[put(
    "/<space>/compute/bindings/<binding_id>",
    format = "json",
    data = "<request>"
)]
#[allow(clippy::too_many_arguments)]
pub async fn put_binding(
    space: &str,
    binding_id: &str,
    invocation: AuthHeaderGetter<InvocationInfo>,
    request: Json<PutBindingRequest>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
    quota_cache: &State<QuotaCache>,
    compute: &State<ComputeService>,
) -> Result<Json<PutBindingResponse>, ComputeRouteError> {
    let space_id = parse_space_id(space)?;
    validate_binding_id_or_bad_request(binding_id)?;
    let body = request.into_inner();
    if body.manifest.binding_id != binding_id || body.manifest.space != space_id.to_string() {
        return Err(ComputeRouteError::json(
            Status::BadRequest,
            "invalid_binding_manifest",
            "manifest space and bindingId must match the request path",
        ));
    }
    // The primary runs every call and holds the binding's counters, and the
    // binding root is delegated to the host that stores it: a binding is made
    // on its primary.
    if let RouteDecision::Forward { primary } = compute.route_decision(&body.manifest.routing) {
        return Err(ComputeRouteError::Json {
            status: Status::BadRequest,
            body: json!({
                "error": "binding_primary_not_this_node",
                "message": "manifest routing.primary must be this node; make the binding on its primary",
                "primary": primary.as_str(),
                "node": compute.node_did(),
            }),
        });
    }

    let target_resource = compute_binding_resource(&space_id, binding_id)?;
    let verified = authorize_compute_request(
        "server.compute.bind.auth",
        invocation.0,
        &target_resource,
        "tinycloud.compute/bind",
        tinycloud,
        policy_v3,
        config,
    )
    .await?;
    let bind_caveats = extract_bind_caveats(&verified.matched_capabilities)?;
    enforce_manifest_bind_caveats(&bind_caveats, &body.manifest, compute.templates())?;
    let _space_operations =
        hold_compute_space(tinycloud, &space_id, &verified.info().invoker).await?;

    let space_key = space_id.to_string();
    let artifact_row = compute_artifact::Entity::find_by_id((
        space_key.clone(),
        body.manifest.function_cid.to_string(),
    ))
    .one(tinycloud.connection())
    .await
    .map_err(db_internal_error)?
    .ok_or_else(|| {
        ComputeRouteError::json(
            Status::NotFound,
            "artifact_not_found",
            "referenced function artifact has not been deployed to this space",
        )
    })?;

    let binding_root = Delegation::from_header_ser::<TinyCloudDelegation>(&body.binding_root)
        .map_err(|e| {
            ComputeRouteError::json(Status::BadRequest, "invalid_binding_root", e.to_string())
        })?;
    let schema_hash_hex = body.manifest.output_schema.hash_hex();
    validate_binding_root_profile(
        &binding_root,
        compute.node_did(),
        &space_id,
        binding_id,
        &body.manifest.function_cid,
        &schema_hash_hex,
        tinycloud.delegated_sql_caveats(),
    )?;
    refuse_binding_root_proofs(
        tinycloud.connection(),
        &binding_root.0.parents,
        tinycloud.encryption(),
    )
    .await?;

    let preverified = tinycloud
        .preverify_delegation(&binding_root)
        .await
        .map_err(|e| {
            ComputeRouteError::json(Status::BadRequest, "invalid_binding_root", e.to_string())
        })?;
    let preverified = tinycloud
        .precheck_delegation_batch_verified(std::slice::from_ref(&binding_root), &preverified)
        .await
        .map_err(|e| {
            ComputeRouteError::json(Status::BadRequest, "invalid_binding_root", e.to_string())
        })?;

    let root_issuer_did = binding_root.0.delegator.clone();
    let now = OffsetDateTime::now_utc();
    if binding_root.0.not_before.is_some_and(|nbf| now < nbf)
        || binding_root.0.expiry.is_some_and(|exp| now >= exp)
    {
        return Err(ComputeRouteError::json(
            Status::Unauthorized,
            "compute_binding_root_expired",
            "bindingRoot delegation is outside its validity window",
        ));
    }
    let space_owner_did = space_id.did().as_str().to_string();
    if body.confirmation.is_some()
        && (verified.policy_session
            || !is_space_owner(&space_owner_did, &verified.info().invoker)
            || !is_space_owner(&space_owner_did, &root_issuer_did))
    {
        return Err(ComputeRouteError::json(
            Status::Forbidden,
            "custom_code_confirmation_unauthorized",
            "custom code confirmation requires direct owner invocation and owner-signed bindingRoot",
        ));
    }
    binding_root_issuer_holds_grant(
        tinycloud,
        &binding_root,
        "binding_root_authority_denied",
        "bindingRoot issuer does not hold the delegated read-only capabilities",
    )
    .await?;

    let root_cid = stored_cid(&binding_root);
    let root_hash = binding_root.content_hash();
    let root_parents = binding_root
        .0
        .parents
        .iter()
        .copied()
        .map(Hash::from)
        .collect::<Vec<_>>();
    refuse_revoked_binding_root(tinycloud, &root_hash, &root_parents).await?;

    let limits = compute
        .limits_for_space(&space_id, quota_cache)
        .await
        .map_err(|e| {
            ComputeRouteError::json(Status::BadRequest, "compute_limits_invalid", e.to_string())
        })?;
    let manifest_json = serde_json::to_string(&body.manifest).map_err(|e| {
        ComputeRouteError::json(
            Status::BadRequest,
            "invalid_binding_manifest",
            e.to_string(),
        )
    })?;

    let admitted = body
        .manifest
        .admit_with_principal_matcher(
            &artifact_row.wasm_bytes,
            &AdmissionContext {
                owner_did: &space_owner_did,
                limits: &limits,
                templates: compute.templates(),
                credentials: compute.credentials(),
                witness_audiences: &compute.config().witness_audiences,
                confirmation: body.confirmation.as_ref(),
            },
            did_principal_matches,
        )
        .map_err(|err| match err {
            BindingError::PresentationUnavailable => ComputeRouteError::json(
                Status::Forbidden,
                "presentation_unavailable",
                err.to_string(),
            ),
            BindingError::CustomCodeNeedsConfirmation {
                function_cid,
                output_schema_hash_hex,
                reason,
            } => ComputeRouteError::custom_confirmation(
                &function_cid,
                &output_schema_hash_hex,
                reason,
            ),
            other => ComputeRouteError::json(
                Status::BadRequest,
                "invalid_binding_manifest",
                other.to_string(),
            ),
        })?;
    enforce_limit_bind_caveats(&bind_caveats, admitted.limits())?;

    let updated_at = now_rfc3339()?;

    verified.consume(replay, config).await?;

    let _sequence_guards = tinycloud
        .acquire_space_sequence_guards(std::slice::from_ref(&space_id))
        .await;
    let writer_lock = tinycloud.sqlite_writer_lock();
    let _writer_guard = match writer_lock.as_ref() {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let tx = tinycloud
        .begin_graph_transaction()
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    tinycloud_core::kv_sync::lock_space_sequences(&tx, std::slice::from_ref(&space_id))
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    lock_compute_space_live(tinycloud, &tx, &space_id, &verified.info().invoker).await?;

    if delegation::Entity::find_by_id(root_hash)
        .one(&tx)
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?
        .is_none()
    {
        // With replication on, the root gets a host-log `auth` entry like
        // any delegation. Its profile fact keeps it refused as a parent or
        // proof on every host that stores it.
        tinycloud
            .delegate_batch_in_transaction_verified(&tx, vec![binding_root.clone()], &preverified)
            .await
            .map_err(|e| {
                ComputeRouteError::json(Status::Forbidden, "delegation_rejected", e.to_string())
            })?;
    }

    if let Some(existing_root) = compute_binding_root::Entity::find_by_id(root_cid.clone())
        .one(&tx)
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?
    {
        if existing_root.space_id != space_key || existing_root.binding_id != binding_id {
            return Err(ComputeRouteError::json(
                Status::Conflict,
                "binding_root_conflict",
                "bindingRoot CID is already associated with another binding",
            ));
        }
    } else {
        compute_binding_root::ActiveModel {
            root_cid: Set(root_cid.clone()),
            space_id: Set(space_key.clone()),
            binding_id: Set(binding_id.to_string()),
            owner_did: Set(root_issuer_did.clone()),
            authorization_bytes: Set(body.binding_root.into_bytes()),
            created_at: Set(updated_at.clone()),
        }
        .insert(&tx)
        .await
        .map_err(|e| database_failure(Service::Other, &e, true, e.to_string()))?;
    }

    let existing_binding =
        compute_binding::Entity::find_by_id((space_key.clone(), binding_id.to_string()))
            .one(&tx)
            .await
            .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    let created_at = existing_binding
        .as_ref()
        .map(|row| row.created_at.clone())
        .unwrap_or_else(|| updated_at.clone());
    let stamp = next_binding_stamp(
        tinycloud,
        existing_binding.as_ref(),
        compute_compute_binding_op_hash(&space_key, binding_id, &root_cid, &updated_at),
    );
    let (stamp_l, stamp_c, stamp_h) = stamp
        .to_db_tuple()
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?;
    let binding_model = compute_binding::ActiveModel {
        space_id: Set(space_key.clone()),
        binding_id: Set(binding_id.to_string()),
        space_alias: Set(existing_binding
            .map(|row| row.space_alias)
            .unwrap_or_else(ComputeService::generate_space_alias)),
        function_cid: Set(admitted.function_cid().to_string()),
        output_schema_hash_hex: Set(schema_hash_hex.clone()),
        manifest_json: Set(manifest_json),
        binding_root_cid: Set(root_cid.clone()),
        owner_did: Set(root_issuer_did),
        confirmed_by: Set(body.confirmation.map(|c| c.confirmed_by)),
        created_at: Set(created_at),
        updated_at: Set(updated_at),
        stamp_l: Set(Some(stamp_l)),
        stamp_c: Set(Some(stamp_c)),
        stamp_h: Set(Some(stamp_h)),
    };
    compute_binding::Entity::insert(binding_model)
        .on_conflict(
            OnConflict::columns([
                compute_binding::Column::SpaceId,
                compute_binding::Column::BindingId,
            ])
            .update_columns([
                compute_binding::Column::FunctionCid,
                compute_binding::Column::OutputSchemaHashHex,
                compute_binding::Column::ManifestJson,
                compute_binding::Column::BindingRootCid,
                compute_binding::Column::OwnerDid,
                compute_binding::Column::ConfirmedBy,
                compute_binding::Column::UpdatedAt,
                compute_binding::Column::StampL,
                compute_binding::Column::StampC,
                compute_binding::Column::StampH,
            ])
            .to_owned(),
        )
        .exec(&tx)
        .await
        .map_err(|e| database_failure(Service::Other, &e, true, e.to_string()))?;
    // The alias the stored row carries: an upsert keeps the alias of a row
    // written first by a concurrent registration.
    let stored = compute_binding::Entity::find_by_id((space_key, binding_id.to_string()))
        .one(&tx)
        .await
        .map_err(|e| database_failure(Service::Other, &e, false, e.to_string()))?
        .ok_or_else(|| {
            ComputeRouteError::json(
                Status::InternalServerError,
                "internal_error",
                "stored binding was not found after registration",
            )
        })?;
    if tinycloud.host_log_enabled() {
        log_compute_binding(tinycloud, &tx, &space_id, &stored, &artifact_row, stamp).await?;
    }
    let space_alias = stored.space_alias;

    tx.commit()
        .await
        .map_err(|e| database_failure(Service::Other, &e, true, e.to_string()))?;

    Ok(Json(PutBindingResponse {
        binding_id: binding_id.to_string(),
        space_alias: space_alias.clone(),
        invoke_path: format!("/{space_alias}/compute/bindings/{binding_id}/invoke"),
        function_cid: admitted.function_cid().to_string(),
        output_schema_hash_hex: schema_hash_hex,
        binding_root_cid: root_cid,
        limits: *admitted.limits(),
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ComputeExecuteCaveats {
    #[serde(default)]
    max_daily_calls: Option<u64>,
    #[serde(default)]
    max_fuel: Option<u64>,
    #[serde(default)]
    max_duration_ms: Option<u64>,
    #[serde(default)]
    max_memory_bytes: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<u64>,
    #[serde(default)]
    max_sql_queries: Option<u32>,
    #[serde(default)]
    max_kv_gets: Option<u32>,
}

fn narrow_opt_u64(slot: &mut Option<u64>, val: Option<u64>) {
    if let Some(v) = val {
        *slot = Some(slot.map_or(v, |prev| prev.min(v)));
    }
}

fn narrow_opt_u32(slot: &mut Option<u32>, val: Option<u32>) {
    if let Some(v) = val {
        *slot = Some(slot.map_or(v, |prev| prev.min(v)));
    }
}

fn extract_execute_caveats(
    caps: &[Capability],
) -> Result<ComputeExecuteCaveats, ComputeRouteError> {
    let mut combined = ComputeExecuteCaveats::default();
    for cap in caps {
        for raw in cap.caveats.0.values() {
            if raw.as_object().is_some_and(|obj| obj.is_empty()) {
                continue;
            }
            let parsed: ComputeExecuteCaveats =
                serde_json::from_value(raw.clone()).map_err(|e| {
                    ComputeRouteError::json(Status::BadRequest, "invalid_caveats", e.to_string())
                })?;
            narrow_opt_u64(&mut combined.max_daily_calls, parsed.max_daily_calls);
            narrow_opt_u64(&mut combined.max_fuel, parsed.max_fuel);
            narrow_opt_u64(&mut combined.max_duration_ms, parsed.max_duration_ms);
            narrow_opt_u64(&mut combined.max_memory_bytes, parsed.max_memory_bytes);
            narrow_opt_u64(&mut combined.max_output_bytes, parsed.max_output_bytes);
            narrow_opt_u32(&mut combined.max_sql_queries, parsed.max_sql_queries);
            narrow_opt_u32(&mut combined.max_kv_gets, parsed.max_kv_gets);
        }
    }
    Ok(combined)
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
enum ComputeHostRequest {
    KvGet {
        key: String,
    },
    SqlQuery {
        database: String,
        sql: String,
        #[serde(default)]
        params: Vec<SqlValue>,
        #[serde(default, rename = "maxRows")]
        max_rows: Option<usize>,
    },
}

struct ComputeCapabilityProxy {
    handle: tokio::runtime::Handle,
    tinycloud: TinyCloud,
    sql_service: SqlService,
    write_fence: bool,
    space: SpaceId,
    root_capabilities: Vec<Capability>,
    limits: ComputeLimits,
    deadline: tokio::time::Instant,
    kv_gets_used: u32,
    sql_queries_used: u32,
}

impl ComputeCapabilityProxy {
    fn remaining_budget(&self) -> Result<Duration, HostCallError> {
        self.deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(HostCallError::BudgetExceeded)
    }

    fn matching_kv_cap(&self, key_path: &Path) -> Result<bool, HostCallError> {
        let requested = self.space.clone().to_resource(
            "kv".parse().map_err(|_| HostCallError::InternalError)?,
            Some(key_path.clone()),
            None,
            None,
        );
        let mut matched = false;
        for cap in &self.root_capabilities {
            let Resource::TinyCloud(res) = &cap.resource else {
                continue;
            };
            if cap.ability.as_ref().as_ref() == "tinycloud.kv/get"
                && res.service().as_str() == "kv"
                && requested.extends(res).is_ok()
            {
                let unrestricted = cap
                    .caveats
                    .0
                    .values()
                    .all(|raw| raw.as_object().is_some_and(|obj| obj.is_empty()));
                if !unrestricted {
                    return Err(HostCallError::CaveatViolation);
                }
                matched = true;
            }
        }
        Ok(matched)
    }

    fn matching_sql_caveats(&self, database: &str) -> Result<Option<SqlCaveats>, HostCallError> {
        let db_path: Path = database
            .parse()
            .map_err(|_| HostCallError::InvalidArgument)?;
        let requested = self.space.clone().to_resource(
            "sql".parse().map_err(|_| HostCallError::InternalError)?,
            Some(db_path),
            None,
            None,
        );
        let matching = self
            .root_capabilities
            .iter()
            .filter(|cap| {
                let Resource::TinyCloud(res) = &cap.resource else {
                    return false;
                };
                cap.ability.as_ref().as_ref() == "tinycloud.sql/read"
                    && res.service().as_str() == "sql"
                    && requested.extends(res).is_ok()
            })
            .collect::<Vec<_>>();
        if matching.is_empty() {
            return Err(HostCallError::CapabilityDenied);
        }

        let mut merged_tables: Option<BTreeSet<String>> = None;
        let mut merged_columns: Option<BTreeSet<String>> = None;
        for cap in matching {
            match classify_sql_caveat(&cap.caveats, Reading::Stored) {
                Ok(AbilityCaveats::Unrestricted) => {}
                Ok(AbilityCaveats::Form(form)) => {
                    if let Some(caveats) = form.to_sql_caveats() {
                        if let Some(tables) = caveats.tables {
                            let set: BTreeSet<String> =
                                tables.into_iter().map(|s| s.to_ascii_lowercase()).collect();
                            merged_tables = Some(match merged_tables {
                                None => set,
                                Some(mut cur) => {
                                    cur.retain(|t| set.contains(t));
                                    cur
                                }
                            });
                        }
                        if let Some(cols) = caveats.columns {
                            let set: BTreeSet<String> =
                                cols.into_iter().map(|s| s.to_ascii_lowercase()).collect();
                            merged_columns = Some(match merged_columns {
                                None => set,
                                Some(mut cur) => {
                                    cur.retain(|c| set.contains(c));
                                    cur
                                }
                            });
                        }
                    }
                }
                Ok(AbilityCaveats::Profile) | Err(_) => return Err(HostCallError::CaveatViolation),
            }
        }
        Ok(Some(SqlCaveats {
            tables: merged_tables.map(|s| s.into_iter().collect()),
            columns: merged_columns.map(|s| s.into_iter().collect()),
            statements: None,
            read_only: Some(true),
        }))
    }
}

fn map_sql_error(err: SqlError) -> HostCallError {
    match err {
        SqlError::ReadOnlyViolation
        | SqlError::CaveatViolation(_)
        | SqlError::PermissionDenied(_) => HostCallError::CaveatViolation,
        SqlError::DatabaseNotFound | SqlError::SpaceDeleted => HostCallError::ResourceNotFound,
        SqlError::RowLimitExceeded(_) | SqlError::ResponseTooLarge(_, _) => {
            HostCallError::BudgetExceeded
        }
        SqlError::ParseError(_) | SqlError::InvalidStatement(_) => HostCallError::InvalidArgument,
        _ => HostCallError::InternalError,
    }
}

impl HostCallHandler for ComputeCapabilityProxy {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, HostCallError> {
        let req: ComputeHostRequest =
            serde_json::from_slice(request).map_err(|_| HostCallError::InvalidArgument)?;
        match req {
            ComputeHostRequest::KvGet { key } => {
                if self.kv_gets_used >= self.limits.max_kv_gets {
                    return Err(HostCallError::BudgetExceeded);
                }
                let path: Path = key.parse().map_err(|_| HostCallError::InvalidArgument)?;
                if !self.matching_kv_cap(&path)? {
                    return Err(HostCallError::CapabilityDenied);
                }
                self.kv_gets_used += 1;
                let space = self.space.clone();
                let tinycloud = self.tinycloud.clone();
                let max_resp = self.limits.max_host_response_bytes;
                let remaining = self.remaining_budget()?;
                let bytes = self.handle.block_on(async move {
                    tokio::time::timeout(remaining, async move {
                        // The invocation holds the space against a purge; a
                        // fenced space is never read.
                        if let Some(fence) = tinycloud.space_purge_fence() {
                            match fence.check(tinycloud.connection(), &space).await {
                                Ok(()) => {}
                                Err(FenceError::Deleted) => {
                                    return Err(HostCallError::ResourceNotFound)
                                }
                                Err(_) => return Err(HostCallError::InternalError),
                            }
                        }
                        let entry = tinycloud
                            .kv_get(&space, &path)
                            .await
                            .map_err(|_| HostCallError::InternalError)?;
                        let Some((_md, _hash, mut content)) = entry else {
                            return Err(HostCallError::ResourceNotFound);
                        };
                        if content.len() > max_resp {
                            return Err(HostCallError::BudgetExceeded);
                        }
                        let mut buf = Vec::with_capacity(content.len() as usize);
                        futures::io::AsyncReadExt::read_to_end(&mut content, &mut buf)
                            .await
                            .map_err(|_| HostCallError::InternalError)?;
                        Ok(buf)
                    })
                    .await
                    .map_err(|_| HostCallError::BudgetExceeded)?
                })?;
                let resp = json!({
                    "valueBase64": base64::encode(&bytes),
                    "sizeBytes": bytes.len(),
                });
                let encoded =
                    serde_json::to_vec(&resp).map_err(|_| HostCallError::InternalError)?;
                if encoded.len() as u64 > self.limits.max_host_response_bytes {
                    return Err(HostCallError::BudgetExceeded);
                }
                Ok(encoded)
            }
            ComputeHostRequest::SqlQuery {
                database,
                sql,
                params,
                max_rows,
            } => {
                if self.sql_queries_used >= self.limits.max_sql_queries {
                    return Err(HostCallError::BudgetExceeded);
                }
                if max_rows == Some(0) {
                    return Err(HostCallError::InvalidArgument);
                }
                let caveats = self.matching_sql_caveats(&database)?;
                let capped_rows = max_rows
                    .unwrap_or(self.limits.max_sql_rows as usize)
                    .min(self.limits.max_sql_rows as usize)
                    .clamp(1, MAX_BOUNDED_QUERY_ROWS);
                let capped_bytes = usize::try_from(self.limits.max_host_response_bytes)
                    .unwrap_or(usize::MAX)
                    .clamp(1, MAX_BOUNDED_QUERY_BYTES);
                let sql_req = SqlRequest::Query {
                    sql,
                    params,
                    max_rows: Some(capped_rows),
                    max_bytes: Some(capped_bytes),
                };
                if sql_req.may_mutate(caveats.as_ref()) {
                    return Err(HostCallError::CaveatViolation);
                }
                self.sql_queries_used += 1;
                let space = self.space.clone();
                let tinycloud = self.tinycloud.clone();
                let sql_service = self.sql_service.clone();
                let write_fence = self.write_fence;
                let remaining = self.remaining_budget()?;
                let exec = self.handle.block_on(async move {
                    tokio::time::timeout(remaining, async move {
                        // The same fence check `/invoke` makes before it
                        // resolves a database.
                        if tinycloud
                            .effective_database_fence(write_fence)
                            .await
                            .map_err(|_| HostCallError::InternalError)?
                        {
                            return Err(HostCallError::InternalError);
                        }
                        let db_name = tinycloud_core::database_migration::resolve(
                            tinycloud.connection(),
                            "sql",
                            &space.to_string(),
                            Some(&database),
                        )
                        .await
                        .map_err(|_| HostCallError::InternalError)?;
                        sql_service
                            .execute_authorized(
                                &space,
                                &db_name,
                                sql_req,
                                caveats,
                                SqlAuthority::new(["tinycloud.sql/read"])
                                    .with_delegated_caveats(true),
                            )
                            .await
                            .map_err(map_sql_error)
                    })
                    .await
                    .map_err(|_| HostCallError::BudgetExceeded)?
                })?;
                match exec.response {
                    SqlResponse::Query(query) => {
                        let encoded =
                            serde_json::to_vec(&query).map_err(|_| HostCallError::InternalError)?;
                        if encoded.len() as u64 > self.limits.max_host_response_bytes {
                            return Err(HostCallError::BudgetExceeded);
                        }
                        Ok(encoded)
                    }
                    _ => Err(HostCallError::CaveatViolation),
                }
            }
        }
    }
}

fn quota_scope_name(key: &str) -> &'static str {
    if key.starts_with("space:") {
        "space"
    } else if key.starts_with("binding:") {
        "binding"
    } else {
        "principal"
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvokeBindingResponse {
    output: Value,
    receipt: Value,
}

#[post(
    "/<space_or_alias>/compute/bindings/<binding_id>/invoke",
    data = "<data>"
)]
#[allow(clippy::too_many_arguments)]
pub async fn invoke_binding(
    space_or_alias: &str,
    binding_id: &str,
    invocation: AuthHeaderGetter<InvocationInfo>,
    data: Data<'_>,
    tinycloud: &State<TinyCloud>,
    sql_service: &State<SqlService>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
    quota_cache: &State<QuotaCache>,
    compute: &State<ComputeService>,
    replicator: &State<Replicator>,
) -> Result<Json<InvokeBindingResponse>, ComputeRouteError> {
    let (binding_row, space_id, verified) = if space_or_alias.starts_with("ca_") {
        let (admitted, policy_session) = verify_compute_invocation(
            "server.compute.invoke.auth",
            invocation.0,
            tinycloud,
            policy_v3,
            config,
        )
        .await?;
        let binding_row = compute_binding::Entity::find()
            .filter(compute_binding::Column::SpaceAlias.eq(space_or_alias))
            .filter(compute_binding::Column::BindingId.eq(binding_id))
            .one(tinycloud.connection())
            .await
            .map_err(db_internal_error)?
            .ok_or_else(alias_access_denied)?;
        if !tinycloud_compute::binding::validate_binding_id(binding_id) {
            return Err(alias_access_denied());
        }
        let space_id = parse_space_id(&binding_row.space_id).map_err(|_| alias_access_denied())?;
        let target_resource =
            compute_binding_resource(&space_id, binding_id).map_err(|_| alias_access_denied())?;
        let verified = match_target_capabilities(
            admitted,
            policy_session,
            &target_resource,
            "tinycloud.compute/execute",
            true,
        )?;
        (binding_row, space_id, verified)
    } else {
        let space_id = parse_space_id(space_or_alias)?;
        validate_binding_id_or_bad_request(binding_id)?;
        let target_resource = compute_binding_resource(&space_id, binding_id)?;
        let verified = authorize_compute_request(
            "server.compute.invoke.auth",
            invocation.0,
            &target_resource,
            "tinycloud.compute/execute",
            tinycloud,
            policy_v3,
            config,
        )
        .await?;
        let binding_row =
            compute_binding::Entity::find_by_id((space_id.to_string(), binding_id.to_string()))
                .one(tinycloud.connection())
                .await
                .map_err(db_internal_error)?
                .ok_or_else(|| {
                    ComputeRouteError::json(
                        Status::NotFound,
                        "binding_not_found",
                        "compute binding not found",
                    )
                })?;
        (binding_row, space_id, verified)
    };

    let manifest: BindingSpec = serde_json::from_str(&binding_row.manifest_json).map_err(|e| {
        ComputeRouteError::json(
            Status::InternalServerError,
            "binding_manifest_corrupt",
            e.to_string(),
        )
    })?;
    // Where the call runs is decided first: the primary and any other host
    // that holds the binding's space run it; any other host sends the caller
    // on to the primary before it checks the binding's authority or admits
    // its manifest. A host holds the space while it has an active
    // `tinycloud.space/host` delegation for it and, with a node registry
    // configured, while the owner's registry record lists it.
    let holds_space = match compute.route_decision(&manifest.routing) {
        RouteDecision::ExecuteLocally => false,
        RouteDecision::ExecuteAsHolder { .. } | RouteDecision::Forward { .. } => {
            tinycloud
                .has_active_host_delegation(&space_id, compute.node_did())
                .await
                .map_err(db_internal_error)?
                && replicator
                    .registry_lists_this_node(&space_id)
                    .await
                    .unwrap_or(true)
        }
    };
    let holder_of = match compute.route_call(&manifest.routing, holds_space) {
        RouteDecision::ExecuteLocally => None,
        RouteDecision::ExecuteAsHolder { primary } => Some(primary),
        RouteDecision::Forward { primary } => return Err(forward_required(&primary)),
    };

    let execute_caveats = extract_execute_caveats(&verified.matched_capabilities)?;
    // Held through execution, so the space is not purged while the function
    // reads from it.
    let _space_operations =
        hold_compute_space(tinycloud, &space_id, &verified.info().invoker).await?;

    let root_row = compute_binding_root::Entity::find_by_id(binding_row.binding_root_cid.clone())
        .one(tinycloud.connection())
        .await
        .map_err(db_internal_error)?
        .ok_or_else(|| {
            ComputeRouteError::json(
                Status::Forbidden,
                "compute_binding_authority_missing",
                "binding authority root is unavailable",
            )
        })?;
    let root_jwt = std::str::from_utf8(&root_row.authorization_bytes).map_err(|_| {
        ComputeRouteError::json(
            Status::InternalServerError,
            "binding_root_corrupt",
            "stored bindingRoot is invalid UTF-8",
        )
    })?;
    let root_delegation =
        Delegation::from_header_ser::<TinyCloudDelegation>(root_jwt).map_err(|_| {
            ComputeRouteError::json(
                Status::InternalServerError,
                "binding_root_corrupt",
                "stored bindingRoot failed to decode",
            )
        })?;
    // The root is delegated to the binding's primary, the host that admitted
    // it: this host when it is the primary. A holder of the space runs the
    // binding under the primary's root.
    if root_delegation.0.delegate != manifest.routing.primary().as_str() {
        return Err(ComputeRouteError::json(
            Status::Forbidden,
            "compute_binding_root_other_host",
            "binding authority root was delegated to another host; bind on this host to run here",
        ));
    }
    let now = OffsetDateTime::now_utc();
    if root_delegation.0.not_before.is_some_and(|nbf| now < nbf)
        || root_delegation.0.expiry.is_some_and(|exp| now >= exp)
    {
        return Err(ComputeRouteError::json(
            Status::Unauthorized,
            "compute_binding_root_expired",
            "binding authority root is outside its validity window",
        ));
    }
    let root_hash = root_delegation.content_hash();
    refuse_revoked_binding_root(tinycloud, &root_hash, std::slice::from_ref(&root_hash)).await?;
    binding_root_issuer_holds_grant(
        tinycloud,
        &root_delegation,
        "compute_binding_authority_revoked",
        "binding authority holder no longer holds the required capabilities",
    )
    .await?;

    let artifact_row = compute_artifact::Entity::find_by_id((
        binding_row.space_id.clone(),
        binding_row.function_cid.clone(),
    ))
    .one(tinycloud.connection())
    .await
    .map_err(db_internal_error)?
    .ok_or_else(|| {
        ComputeRouteError::json(
            Status::NotFound,
            "artifact_not_found",
            "compute artifact not found",
        )
    })?;

    let confirmation = binding_row
        .confirmed_by
        .as_ref()
        .map(|did| CustomCodeConfirmation {
            function_cid: manifest.function_cid,
            output_schema_hash_hex: binding_row.output_schema_hash_hex.clone(),
            confirmed_by: did.clone(),
        });

    let space_owner_did = space_id.did().as_str().to_string();
    if binding_row.confirmed_by.is_some()
        && !is_space_owner(&space_owner_did, &root_delegation.0.delegator)
    {
        return Err(ComputeRouteError::json(
            Status::Forbidden,
            "custom_code_confirmation_unauthorized",
            "binding confirmation requires an owner-signed bindingRoot",
        ));
    }
    let tier_limits = compute
        .limits_for_space(&space_id, quota_cache)
        .await
        .map_err(|e| {
            ComputeRouteError::json(Status::BadRequest, "compute_limits_invalid", e.to_string())
        })?;
    let admitted = manifest
        .admit_with_principal_matcher(
            &artifact_row.wasm_bytes,
            &AdmissionContext {
                owner_did: &space_owner_did,
                limits: &tier_limits,
                templates: compute.templates(),
                credentials: compute.credentials(),
                witness_audiences: &compute.config().witness_audiences,
                confirmation: confirmation.as_ref(),
            },
            did_principal_matches,
        )
        .map_err(|err| match (err, &holder_of) {
            // Credential presentations are configured per host: a holder
            // without them sends the caller on to the primary.
            (BindingError::PresentationUnavailable, Some(primary)) => forward_required(primary),
            (err @ BindingError::PresentationUnavailable, None) => ComputeRouteError::json(
                Status::Forbidden,
                "presentation_unavailable",
                err.to_string(),
            ),
            (
                BindingError::CustomCodeNeedsConfirmation {
                    function_cid,
                    output_schema_hash_hex,
                    reason,
                },
                _,
            ) => ComputeRouteError::custom_confirmation(
                &function_cid,
                &output_schema_hash_hex,
                reason,
            ),
            (other, _) => ComputeRouteError::json(
                Status::BadRequest,
                "binding_admission_failed",
                other.to_string(),
            ),
        })?;

    let caveat_req = ResourceRequest {
        max_fuel: execute_caveats.max_fuel,
        max_duration_ms: execute_caveats.max_duration_ms,
        max_memory_bytes: execute_caveats.max_memory_bytes,
        max_output_bytes: execute_caveats.max_output_bytes,
        max_daily_calls: None,
        max_sql_queries: execute_caveats.max_sql_queries,
        max_kv_gets: execute_caveats.max_kv_gets,
    };
    let effective_limits = admitted.limits().admit(&caveat_req).map_err(|e| {
        ComputeRouteError::json(Status::BadRequest, "invalid_caveats", e.to_string())
    })?;

    let raw_input = read_bounded_body(data, effective_limits.max_input_bytes).await?;
    let raw_input = if raw_input.is_empty() {
        b"{}".to_vec()
    } else {
        raw_input
    };
    let canonical_input = admitted
        .prepare_input(&raw_input)
        .map_err(|e| ComputeRouteError::json(Status::BadRequest, "invalid_input", e.to_string()))?;

    let principal = if verified.policy_session {
        policy_v3
            .session_principal(tinycloud, &verified.info().parents)
            .await
            .map_err(crate::policy_v3::authorization_failure)?
            .unwrap_or_else(|| verified.info().invoker.clone())
    } else {
        verified.info().invoker.clone()
    };
    let principal_daily = execute_caveats
        .max_daily_calls
        .map(DailyCallLimit::Limited)
        .unwrap_or(DailyCallLimit::Unlimited);
    verified.consume(replay, config).await?;

    let node_tier = compute.config().effective_execution_tier();
    let node_tier_str = tier_name(node_tier);
    let cache_valid = compute.verify_precompiled_artifact(&artifact_row, node_tier_str);
    // Worker slots are taken before the daily call is charged, so a busy
    // response leaves the caller's quota unchanged. The execute slot is held
    // through execution; the compile slot only through the recompile.
    let supervisor = worker_supervisor(compute)?;
    let _execute_permit = acquire_execute_permit(compute)?;
    let compile_permit = if cache_valid {
        None
    } else {
        Some(acquire_compile_permit(compute)?)
    };

    let sys_now = SystemTime::now();
    match compute
        .admit_call(
            tinycloud,
            &space_id,
            &admitted,
            &principal,
            tier_limits.daily_calls,
            principal_daily,
            holder_of.is_some(),
            sys_now,
        )
        .await
        .map_err(|e| match e {
            AdmitCallError::SpaceDeleted => space_gone(&space_id, &verified.info().invoker),
            AdmitCallError::LifecycleUnavailable => lifecycle_unavailable(),
            AdmitCallError::Database(message) => {
                ComputeRouteError::json(Status::InternalServerError, "quota_error", message)
            }
        })? {
        GateDecision::Execute { .. } => {}
        GateDecision::Forward { primary } => {
            return Err(forward_required(&primary));
        }
        GateDecision::QuotaExhausted { key, limit } => {
            return Err(ComputeRouteError::Json {
                status: Status::TooManyRequests,
                body: json!({
                    "error": "compute_quota_exhausted",
                    "scope": quota_scope_name(key.as_str()),
                    "spaceAlias": binding_row.space_alias,
                    "bindingId": binding_row.binding_id,
                    "limit": limit,
                    "retryAfterSecs": UtcDay::from_system_time(sys_now).seconds_until_reset(sys_now),
                }),
            });
        }
    }

    let precompiled = match compile_permit {
        None => {
            let digest = tinycloud_compute::runtime::blake3_digest(&artifact_row.precompiled_bytes);
            // SAFETY: `precompiled_bytes` passed version, target, tier, and
            // constant-time node-keyed HMAC verification via `verify_precompiled_artifact`.
            #[allow(unsafe_code)]
            unsafe {
                PrecompiledArtifact::from_trusted_bytes(
                    node_tier,
                    artifact_row.precompiled_bytes,
                    &digest,
                )
            }
            .map_err(|e| {
                ComputeRouteError::json(
                    Status::InternalServerError,
                    "artifact_load_failed",
                    e.to_string(),
                )
            })?
        }
        Some(compile_permit) => {
            let wasm_len = artifact_row.wasm_bytes.len() as u64;
            let (fresh_precompiled, wasmtime_version, target_triple, mac) =
                compile_and_mac_artifact(
                    compute,
                    supervisor.clone(),
                    compile_permit,
                    &binding_row.space_id,
                    &binding_row.function_cid,
                    node_tier,
                    tier_limits.max_artifact_bytes,
                    artifact_row.wasm_bytes,
                )
                .await?;
            refresh_precompiled_cache(
                tinycloud,
                compute,
                &verified.info().invoker,
                &space_id,
                &binding_row.space_id,
                &binding_row.function_cid,
                node_tier_str,
                wasm_len,
                &fresh_precompiled,
                wasmtime_version,
                target_triple,
                mac,
            )
            .await?;
            fresh_precompiled
        }
    };

    let invocation_time = now.replace_nanosecond(0).map_err(|e| {
        ComputeRouteError::json(Status::InternalServerError, "clock_error", e.to_string())
    })?;
    let invocation_unix_secs = sys_now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let worker_request = WorkerRequest::new(&precompiled, effective_limits, invocation_unix_secs);

    let handle = tokio::runtime::Handle::current();
    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(effective_limits.max_duration_ms.saturating_add(500));
    let mut proxy = ComputeCapabilityProxy {
        handle,
        tinycloud: tinycloud.inner().clone(),
        sql_service: sql_service.inner().clone(),
        write_fence: config.database.write_fence,
        space: space_id.clone(),
        root_capabilities: root_delegation.0.capabilities,
        limits: effective_limits,
        deadline,
        kv_gets_used: 0,
        sql_queries_used: 0,
    };
    let input_for_worker = canonical_input.clone();
    let worker_call = tokio::task::spawn_blocking(move || {
        supervisor.run_with_host(&worker_request, &precompiled, &input_for_worker, &mut proxy)
    })
    .await
    .map_err(|e| {
        ComputeRouteError::json(
            Status::InternalServerError,
            "worker_join_error",
            e.to_string(),
        )
    })?
    .map_err(|err| match err {
        WorkerError::Timeout(_) => {
            ComputeRouteError::json(Status::GatewayTimeout, "compute_timeout", err.to_string())
        }
        other => ComputeRouteError::json(
            Status::ServiceUnavailable,
            "compute_worker_failed",
            other.to_string(),
        ),
    })?;

    let raw_output = match worker_call.response.outcome {
        WorkerOutcome::Completed { .. } => worker_call.output,
        WorkerOutcome::Failed { error } => {
            return Err(ComputeRouteError::json(
                Status::UnprocessableEntity,
                "compute_execution_failed",
                error.to_string(),
            ));
        }
        WorkerOutcome::Setup { message } => {
            return Err(ComputeRouteError::json(
                Status::ServiceUnavailable,
                "compute_worker_setup_failed",
                message,
            ));
        }
    };

    let canonical_output = admitted.clamp_output(&raw_output).map_err(|err| {
        ComputeRouteError::json(
            Status::BadGateway,
            "compute_output_schema_violation",
            err.to_string(),
        )
    })?;
    let output_value: Value = serde_json::from_slice(&canonical_output).map_err(|e| {
        ComputeRouteError::json(
            Status::BadGateway,
            "compute_output_schema_violation",
            e.to_string(),
        )
    })?;

    let invoked_at = invocation_time.format(&Rfc3339).map_err(|e| {
        ComputeRouteError::json(Status::InternalServerError, "clock_error", e.to_string())
    })?;
    let unsigned_receipt = json!({
        "schema": COMPUTE_RECEIPT_SCHEMA,
        "space": binding_row.space_alias,
        "bindingId": binding_row.binding_id,
        "functionCid": binding_row.function_cid,
        "outputSchemaHashHex": binding_row.output_schema_hash_hex,
        "inputDigestHex": hex::encode(Sha256::digest(&canonical_input)),
        "outputDigestHex": hex::encode(Sha256::digest(&canonical_output)),
        "invokedAt": invoked_at,
        "nodeDid": compute.node_did(),
    });
    let receipt = compute.sign_receipt(unsigned_receipt)?;

    Ok(Json(InvokeBindingResponse {
        output: output_value,
        receipt,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingSummary {
    binding_id: String,
    space_alias: String,
    invoke_path: String,
    function_cid: String,
    output_schema_hash_hex: String,
    binding_root_cid: String,
    manifest: Value,
    created_at: String,
    updated_at: String,
}

fn model_to_summary(row: compute_binding::Model) -> Result<BindingSummary, ComputeRouteError> {
    let manifest: Value = serde_json::from_str(&row.manifest_json).map_err(|e| {
        ComputeRouteError::json(
            Status::InternalServerError,
            "binding_manifest_corrupt",
            e.to_string(),
        )
    })?;
    let invoke_path = format!(
        "/{}/compute/bindings/{}/invoke",
        row.space_alias, row.binding_id
    );
    Ok(BindingSummary {
        binding_id: row.binding_id,
        space_alias: row.space_alias,
        invoke_path,
        function_cid: row.function_cid,
        output_schema_hash_hex: row.output_schema_hash_hex,
        binding_root_cid: row.binding_root_cid,
        manifest,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

#[get("/<space>/compute/bindings")]
#[allow(clippy::too_many_arguments)]
pub async fn list_bindings(
    space: &str,
    invocation: AuthHeaderGetter<InvocationInfo>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
) -> Result<Json<Vec<BindingSummary>>, ComputeRouteError> {
    let space_id = parse_space_id(space)?;
    let target_resource = compute_bindings_collection_resource(&space_id)?;
    let verified = authorize_compute_request(
        "server.compute.list.auth",
        invocation.0,
        &target_resource,
        "tinycloud.compute/list",
        tinycloud,
        policy_v3,
        config,
    )
    .await?;
    let _space_operations =
        hold_compute_space(tinycloud, &space_id, &verified.info().invoker).await?;

    let rows = compute_binding::Entity::find()
        .filter(compute_binding::Column::SpaceId.eq(space_id.to_string()))
        .order_by_asc(compute_binding::Column::BindingId)
        .all(tinycloud.connection())
        .await
        .map_err(db_internal_error)?;
    verified.consume(replay, config).await?;
    rows.into_iter()
        .map(model_to_summary)
        .collect::<Result<Vec<_>, _>>()
        .map(Json)
}

#[get("/<space>/compute/bindings/<binding_id>")]
#[allow(clippy::too_many_arguments)]
pub async fn get_binding(
    space: &str,
    binding_id: &str,
    invocation: AuthHeaderGetter<InvocationInfo>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
) -> Result<Json<BindingSummary>, ComputeRouteError> {
    let space_id = parse_space_id(space)?;
    validate_binding_id_or_bad_request(binding_id)?;
    let target_resource = compute_binding_resource(&space_id, binding_id)?;
    let verified = authorize_compute_request(
        "server.compute.get.auth",
        invocation.0,
        &target_resource,
        "tinycloud.compute/list",
        tinycloud,
        policy_v3,
        config,
    )
    .await?;
    let _space_operations =
        hold_compute_space(tinycloud, &space_id, &verified.info().invoker).await?;

    let row = compute_binding::Entity::find_by_id((space_id.to_string(), binding_id.to_string()))
        .one(tinycloud.connection())
        .await
        .map_err(db_internal_error)?
        .ok_or_else(|| {
            ComputeRouteError::json(
                Status::NotFound,
                "binding_not_found",
                "compute binding not found",
            )
        })?;
    verified.consume(replay, config).await?;
    model_to_summary(row).map(Json)
}

/// A compute binding a replication peer logged, checked for this host.
pub(crate) struct ReplicatedBinding {
    pub function_cid: FunctionCid,
    pub root: Delegation,
}

fn is_binding_timestamp(value: &str) -> bool {
    value.len() == 20 && value.ends_with('Z') && OffsetDateTime::parse(value, &Rfc3339).is_ok()
}

fn is_space_alias(value: &str) -> bool {
    value.len() == 35
        && value.starts_with("ca_")
        && value[3..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Check the `compute` entry `origin_did` logged for `space` with the rules
/// the origin applied when the binding was made:
///
/// * the manifest matches the entry and names `origin_did` as its primary;
/// * the binding root is the one the entry names, is validly signed, carries
///   this binding's profile, was delegated to `origin_did`, cites no compute
///   binding root, and is inside its validity window;
/// * the root's issuer is the space owner or holds, on this host, what the
///   root grants; a confirmed binding has an owner-signed root;
/// * neither the root nor a delegation it derives from is revoked here.
///
/// The peer's `ownerDid` is not used to decide any of this: the issuer is
/// read from the signed root.
///
/// `Ok(Err(reason))` is an entry that can never apply here; `Err` is a
/// storage failure worth retrying.
pub(crate) async fn check_replicated_binding(
    tinycloud: &TinyCloud,
    space: &SpaceId,
    origin_did: &str,
    payload: &ComputeBindingLogPayload,
) -> anyhow::Result<Result<ReplicatedBinding, String>> {
    let reject = |reason: &str| Ok(Err(reason.to_string()));
    if !tinycloud_compute::binding::validate_binding_id(&payload.binding_id) {
        return reject("invalid binding id");
    }
    if !is_space_alias(&payload.space_alias) {
        return reject("invalid space alias");
    }
    if !is_binding_timestamp(&payload.created_at) || !is_binding_timestamp(&payload.updated_at) {
        return reject("invalid binding timestamps");
    }
    let Ok(manifest) = serde_json::from_str::<BindingSpec>(&payload.manifest_json) else {
        return reject("invalid binding manifest");
    };
    let schema_hash_hex = manifest.output_schema.hash_hex();
    if manifest.space != space.to_string()
        || manifest.binding_id != payload.binding_id
        || manifest.function_cid.to_string() != payload.function_cid
        || schema_hash_hex != payload.output_schema_hash_hex
    {
        return reject("binding manifest does not match its log entry");
    }
    if manifest.routing.primary().as_str() != origin_did {
        return reject("binding primary is not the host that logged it");
    }
    let Ok(root) = Delegation::from_header_ser::<TinyCloudDelegation>(&payload.binding_root) else {
        return reject("invalid binding root");
    };
    if stored_cid(&root) != payload.binding_root_cid || root.0.delegator != payload.owner_did {
        return reject("binding root does not match its log entry");
    }
    if validate_binding_root_profile(
        &root,
        origin_did,
        space,
        &payload.binding_id,
        &manifest.function_cid,
        &schema_hash_hex,
        tinycloud.delegated_sql_caveats(),
    )
    .is_err()
    {
        return reject("binding root profile does not match the binding");
    }
    if let Err(err) = tinycloud.preverify_delegation(&root).await {
        return match err.replicated_auth_disposition() {
            tinycloud_core::ReplicatedAuthDisposition::Unavailable => {
                Err(anyhow::anyhow!("binding root check failed: {err}"))
            }
            _ => reject("binding root signature is invalid"),
        };
    }
    match refuse_binding_root_proofs(
        tinycloud.connection(),
        &root.0.parents,
        tinycloud.encryption(),
    )
    .await
    {
        Ok(()) => {}
        Err((status, message)) if status == Status::InternalServerError => {
            return Err(anyhow::anyhow!("binding root check failed: {message}"));
        }
        Err(_) => return reject("binding root cites a compute binding root"),
    }
    let now = OffsetDateTime::now_utc();
    if root.0.not_before.is_some_and(|nbf| now < nbf) || root.0.expiry.is_some_and(|exp| now >= exp)
    {
        return reject("binding root is outside its validity window");
    }
    let owner_signed = is_space_owner(space.did().as_str(), &root.0.delegator);
    if payload.confirmed_by.is_some() && !owner_signed {
        return reject("confirmed binding without an owner-signed root");
    }
    if !owner_signed {
        match tinycloud
            .compute_root_issuer_holds_grant(tinycloud.connection(), &root.0)
            .await
        {
            Ok(()) => {}
            Err(delegation::Error::Db(error)) => {
                return Err(anyhow::anyhow!("binding root check failed: {error}"));
            }
            Err(delegation::Error::InvalidDelegation(_)) => {
                return reject("binding root issuer does not hold what the root grants");
            }
        }
    }
    let root_hash = root.content_hash();
    let parents = root
        .0
        .parents
        .iter()
        .copied()
        .map(Hash::from)
        .collect::<Vec<_>>();
    match revocation::chain_revoked_from(tinycloud.connection(), &root_hash, &parents).await {
        Ok(false) => {}
        Ok(true) | Err(revocation::ChainTraversalError::LimitExceeded) => {
            return reject("binding root or a delegation it derives from is revoked");
        }
        Err(revocation::ChainTraversalError::Db(error)) => {
            return Err(anyhow::anyhow!("binding root check failed: {error}"));
        }
    }
    Ok(Ok(ReplicatedBinding {
        function_cid: manifest.function_cid,
        root,
    }))
}

/// What storing a replicated compute binding did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplicatedBindingOutcome {
    /// The binding and its root are stored.
    Applied,
    /// This host holds the same or a later version of the binding.
    Kept,
    /// The root is stored here for another binding; nothing was written.
    RootConflict,
    /// The function does not fit this host's limits on the number and total
    /// size of the space's functions; neither it nor the binding is stored.
    /// The root may be in the delegation graph, where the caller put it.
    OverLimit,
}

/// Store a checked replicated binding, written on its origin with `stamp`,
/// with its artifact when this host has none yet. Of two versions of one
/// binding the one with the greater stamp wins (stamps are totally ordered,
/// and a row without one orders below every stamp), so every host keeps the
/// same one. A binding already stored here keeps its alias and creation time.
/// A new artifact is stored only within the space's artifact caps in `limits`,
/// counted under the locks an upload holds. A deleted space and an unavailable
/// purge fence are errors.
pub(crate) async fn store_replicated_binding(
    tinycloud: &TinyCloud,
    limits: &ComputeConfig,
    space: &SpaceId,
    payload: &ComputeBindingLogPayload,
    binding: &ReplicatedBinding,
    stamp: HlcStamp,
    wasm_bytes: Option<Vec<u8>>,
) -> Result<ReplicatedBindingOutcome, FenceError> {
    let owner_did = binding.root.0.delegator.clone();
    let (stamp_l, stamp_c, stamp_h) = stamp.to_db_tuple()?;
    let space_key = space.to_string();
    // The locks of `put_artifact`, in its order: an upload commits before the
    // caps are counted here, or counts this artifact.
    let _sequence_guards = tinycloud
        .acquire_space_sequence_guards(std::slice::from_ref(space))
        .await;
    let writer_lock = tinycloud.sqlite_writer_lock();
    let _writer_guard = match writer_lock.as_ref() {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let tx = tinycloud.begin_graph_transaction().await?;
    tinycloud_core::kv_sync::lock_space_sequences(&tx, std::slice::from_ref(space)).await?;
    // As for replicated KV: another process on this database may have purged
    // the space since the caller admitted it.
    if let Some(fence) = tinycloud.space_purge_fence() {
        fence.lock_live(&tx, space).await?;
    }

    let existing =
        compute_binding::Entity::find_by_id((space_key.clone(), payload.binding_id.clone()))
            .one(&tx)
            .await?;
    if existing
        .as_ref()
        .and_then(binding_stamp)
        .is_some_and(|stored| stamp <= stored)
    {
        return Ok(ReplicatedBindingOutcome::Kept);
    }

    if let Some(wasm_bytes) = &wasm_bytes {
        let rows = load_space_artifact_usage(&tx, &space_key).await?;
        // An artifact stored here since the download began is left as it is.
        let held = rows
            .iter()
            .any(|row| row.function_cid == payload.function_cid);
        if !held
            && check_space_artifact_caps(
                &rows,
                &payload.function_cid,
                wasm_bytes.len() as u64,
                limits.effective_max_artifacts_per_space(),
                limits.effective_max_space_artifact_bytes(),
            )
            .is_err()
        {
            return Ok(ReplicatedBindingOutcome::OverLimit);
        }
    }

    match compute_binding_root::Entity::find_by_id(payload.binding_root_cid.clone())
        .one(&tx)
        .await?
    {
        Some(root) if root.space_id != space_key || root.binding_id != payload.binding_id => {
            return Ok(ReplicatedBindingOutcome::RootConflict);
        }
        Some(_) => {}
        None => {
            compute_binding_root::ActiveModel {
                root_cid: Set(payload.binding_root_cid.clone()),
                space_id: Set(space_key.clone()),
                binding_id: Set(payload.binding_id.clone()),
                owner_did: Set(owner_did.clone()),
                authorization_bytes: Set(payload.binding_root.clone().into_bytes()),
                created_at: Set(payload.updated_at.clone()),
            }
            .insert(&tx)
            .await?;
        }
    }

    if let Some(wasm_bytes) = wasm_bytes {
        // The precompiled cache and its MAC are this host's own: they are
        // left empty and built on first use here.
        let size_bytes = i64::try_from(wasm_bytes.len()).unwrap_or(i64::MAX);
        compute_artifact::Entity::insert(compute_artifact::ActiveModel {
            space_id: Set(space_key.clone()),
            function_cid: Set(payload.function_cid.clone()),
            wasm_bytes: Set(wasm_bytes),
            precompiled_tier: Set(String::new()),
            precompiled_wasmtime_version: Set(String::new()),
            precompiled_target_triple: Set(String::new()),
            precompiled_bytes: Set(Vec::new()),
            precompiled_mac: Set(Vec::new()),
            size_bytes: Set(size_bytes),
            precompiled_size_bytes: Set(0),
            created_at: Set(payload.updated_at.clone()),
        })
        .on_conflict(
            OnConflict::columns([
                compute_artifact::Column::SpaceId,
                compute_artifact::Column::FunctionCid,
            ])
            .do_nothing()
            .to_owned(),
        )
        .exec_without_returning(&tx)
        .await?;
    }

    let (space_alias, created_at) = match existing {
        Some(row) => (row.space_alias, row.created_at),
        None => {
            let taken = compute_binding::Entity::find()
                .filter(compute_binding::Column::SpaceAlias.eq(payload.space_alias.as_str()))
                .one(&tx)
                .await?
                .is_some();
            let alias = if taken {
                ComputeService::generate_space_alias()
            } else {
                payload.space_alias.clone()
            };
            (alias, payload.created_at.clone())
        }
    };
    compute_binding::Entity::insert(compute_binding::ActiveModel {
        space_id: Set(space_key),
        binding_id: Set(payload.binding_id.clone()),
        space_alias: Set(space_alias),
        function_cid: Set(payload.function_cid.clone()),
        output_schema_hash_hex: Set(payload.output_schema_hash_hex.clone()),
        manifest_json: Set(payload.manifest_json.clone()),
        binding_root_cid: Set(payload.binding_root_cid.clone()),
        owner_did: Set(owner_did),
        confirmed_by: Set(payload.confirmed_by.clone()),
        created_at: Set(created_at),
        updated_at: Set(payload.updated_at.clone()),
        stamp_l: Set(Some(stamp_l)),
        stamp_c: Set(Some(stamp_c)),
        stamp_h: Set(Some(stamp_h)),
    })
    .on_conflict(
        OnConflict::columns([
            compute_binding::Column::SpaceId,
            compute_binding::Column::BindingId,
        ])
        .update_columns([
            compute_binding::Column::FunctionCid,
            compute_binding::Column::OutputSchemaHashHex,
            compute_binding::Column::ManifestJson,
            compute_binding::Column::BindingRootCid,
            compute_binding::Column::OwnerDid,
            compute_binding::Column::ConfirmedBy,
            compute_binding::Column::UpdatedAt,
            compute_binding::Column::StampL,
            compute_binding::Column::StampC,
            compute_binding::Column::StampH,
        ])
        .to_owned(),
    )
    .exec(&tx)
    .await?;
    tx.commit().await?;
    Ok(ReplicatedBindingOutcome::Applied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tinycloud_core::keys::StaticSecret;
    use tinycloud_core::models::space as space_model;
    use tinycloud_core::sea_orm::{ConnectOptions, Database, TransactionTrait};
    use tinycloud_core::space_purge_fence::SpacePurgeFence;
    use tinycloud_core::space_purge_ledger::LedgerKeys;
    use tinycloud_core::storage::either::Either;
    use tinycloud_core::storage::StorageConfig as _;
    use tinycloud_core::types::SpaceIdWrap;

    use tinycloud_auth::resolver::DID_METHODS;
    use tinycloud_auth::ssi::claims::jwt::NumericDate;
    use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
    use tinycloud_auth::ssi::ucan::Payload;
    use tinycloud_auth::ucan_capabilities_object::Capabilities;
    use tinycloud_core::encryption::ColumnEncryption;

    use crate::policy_v3::owner_holds_capabilities_with_encryption;
    use crate::storage::file_system::FileSystemConfig;

    mod replicated_limits;

    /// An EIP-55 mixed-case owner address and its all-lowercase spelling.
    const OWNER: &str = "did:pkh:eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    const OWNER_LOWERCASE: &str = "did:pkh:eip155:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    const OTHER: &str = "did:pkh:eip155:1:0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

    struct FencedNode {
        _dir: tempfile::TempDir,
        tinycloud: TinyCloud,
        fence: Arc<SpacePurgeFence>,
        keys: Arc<LedgerKeys>,
    }

    impl FencedNode {
        async fn new() -> Self {
            Self::on(ConnectOptions::new("sqlite::memory:".to_string())).await
        }

        async fn on(database: ConnectOptions) -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let db = Database::connect(database).await.unwrap();
            let storage = FileSystemConfig::new(dir.path()).open().await.unwrap();
            let keys = Arc::new(
                LedgerKeys::new(
                    "test".into(),
                    BTreeMap::from([("test".into(), vec![7; 32])]),
                )
                .unwrap(),
            );
            let fence = Arc::new(SpacePurgeFence::new(keys.clone()));
            let tinycloud = TinyCloud::new(
                db.into(),
                Either::B(storage),
                StaticSecret::new(vec![0u8; 32]).unwrap(),
            )
            .await
            .unwrap()
            .with_space_purge_fence(fence.clone());
            fence.set_serving_ready(true);
            Self {
                _dir: dir,
                tinycloud,
                fence,
                keys,
            }
        }

        async fn host(&self, space: &SpaceId) {
            space_model::ActiveModel {
                id: Set(SpaceIdWrap(space.clone())),
            }
            .insert(self.tinycloud.connection())
            .await
            .unwrap();
        }

        async fn unhost(&self, space: &SpaceId) {
            space_model::Entity::delete_many()
                .filter(space_model::Column::Id.eq(space.to_string()))
                .exec(self.tinycloud.connection())
                .await
                .unwrap();
        }

        async fn fence(&self, space: &SpaceId) {
            let tx = self.tinycloud.connection().begin().await.unwrap();
            let digest = self
                .keys
                .target_hmac("test", "space", &space.to_string())
                .unwrap();
            self.fence
                .fence_hmac(&tx, "space", "test", &digest)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        async fn lock_live(&self, space: &SpaceId, actor: &str) -> Result<(), ComputeRouteError> {
            let tx = self.tinycloud.begin_graph_transaction().await.unwrap();
            let locked = lock_compute_space_live(&self.tinycloud, &tx, space, actor).await;
            tx.rollback().await.unwrap();
            locked
        }
    }

    fn owner_space() -> SpaceId {
        format!("tinycloud:{}:default", OWNER.strip_prefix("did:").unwrap())
            .parse()
            .unwrap()
    }

    fn is_space_deleted(result: Result<impl Sized, ComputeRouteError>) -> bool {
        matches!(
            result,
            Err(ComputeRouteError::Invoke(InvokeError::Deleted(
                "space_deleted"
            )))
        )
    }

    fn is_space_not_found(result: Result<impl Sized, ComputeRouteError>) -> bool {
        matches!(
            result,
            Err(ComputeRouteError::Invoke(InvokeError::Text(status, ref message)))
                if status == Status::NotFound && message == "Space not found"
        )
    }

    #[test]
    fn space_owner_comparison_reads_did_pkh_addresses_canonically() {
        assert!(is_space_owner(OWNER, OWNER));
        assert!(is_space_owner(OWNER, OWNER_LOWERCASE));
        assert!(is_space_owner(OWNER_LOWERCASE, OWNER));
        assert!(!is_space_owner(OWNER, OTHER));
        assert!(!is_space_owner(
            OWNER,
            "did:pkh:eip155:10:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        ));
        let key = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        assert!(is_space_owner(key, key));
        assert!(!is_space_owner(key, &key.to_lowercase()));
    }

    #[tokio::test]
    async fn compute_space_hold_admits_a_live_space_and_refuses_a_fenced_one() {
        let node = FencedNode::new().await;
        let space = owner_space();

        // A space this node does not host holds nothing and is not refused.
        assert!(hold_compute_space(&node.tinycloud, &space, OWNER)
            .await
            .unwrap()
            .is_empty());
        node.host(&space).await;
        assert_eq!(
            hold_compute_space(&node.tinycloud, &space, OWNER)
                .await
                .unwrap()
                .len(),
            1
        );
        node.lock_live(&space, OWNER).await.unwrap();

        // Purging: the fence is set while the space row remains.
        node.fence(&space).await;
        for actor in [OWNER, OWNER_LOWERCASE] {
            assert!(is_space_deleted(
                hold_compute_space(&node.tinycloud, &space, actor).await
            ));
            assert!(is_space_deleted(node.lock_live(&space, actor).await));
        }
        assert!(is_space_not_found(
            hold_compute_space(&node.tinycloud, &space, OTHER).await
        ));
        assert!(is_space_not_found(node.lock_live(&space, OTHER).await));

        // Purged: the space row is gone and the fence stays.
        node.unhost(&space).await;
        assert!(is_space_deleted(
            hold_compute_space(&node.tinycloud, &space, OWNER).await
        ));
        assert!(is_space_not_found(
            hold_compute_space(&node.tinycloud, &space, OTHER).await
        ));
        assert!(is_space_deleted(node.lock_live(&space, OWNER).await));
    }

    #[tokio::test]
    async fn compute_space_hold_refuses_while_lifecycle_is_unavailable() {
        let node = FencedNode::new().await;
        let space = owner_space();
        node.host(&space).await;
        node.fence.set_serving_ready(false);
        let refused = hold_compute_space(&node.tinycloud, &space, OWNER).await;
        assert!(matches!(
            refused,
            Err(ComputeRouteError::Invoke(InvokeError::Text(status, _)))
                if status == Status::ServiceUnavailable
        ));
    }

    #[tokio::test]
    async fn a_purge_waits_for_a_held_compute_space() {
        let node = FencedNode::new().await;
        let space = owner_space();
        node.host(&space).await;
        let held = hold_compute_space(&node.tinycloud, &space, OWNER)
            .await
            .unwrap();
        node.fence(&space).await;
        let fence = node.fence.clone();
        let conn = node.tinycloud.connection().clone();
        let drained_space = space.clone();
        let mut draining = tokio::spawn(async move { fence.drain(&conn, &drained_space).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut draining)
                .await
                .is_err(),
            "the purge drains only after the held operation ends"
        );
        drop(held);
        let _drained = tokio::time::timeout(Duration::from_secs(5), draining)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    /// A UCAN delegation from `issuer` granting `tinycloud.kv/get` on
    /// `resource` to `audience`, valid for the next ten minutes.
    fn signed_kv_delegation(
        issuer: &JWK,
        audience: &str,
        resource: &str,
        facts: Option<Vec<Value>>,
    ) -> Delegation {
        let mut caps = Capabilities::<Value>::new();
        caps.with_action(
            resource.parse().unwrap(),
            "tinycloud.kv/get".parse().unwrap(),
            [BTreeMap::<String, Value>::new()],
        );
        let did = key_did(issuer);
        let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let jwt = Payload::<Value> {
            issuer: vm.parse().unwrap(),
            audience: audience.parse().unwrap(),
            not_before: Some(NumericDate::try_from_seconds((now - 60) as f64).unwrap()),
            expiration: NumericDate::try_from_seconds((now + 600) as f64).unwrap(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts,
            proof: vec![],
            attenuation: caps,
        }
        .sign(Algorithm::EdDSA, issuer)
        .unwrap()
        .encode()
        .unwrap();
        Delegation::from_header_ser::<TinyCloudDelegation>(&jwt).unwrap()
    }

    fn key_did(key: &JWK) -> String {
        DID_METHODS.generate(key, "key").unwrap().to_string()
    }

    /// A binding root stored encrypted at rest, with no fact index and no
    /// `compute_binding_root` row, is still refused as a proof and is not
    /// owner authority; an ordinary grant stored the same way is both.
    #[tokio::test]
    async fn encrypted_binding_roots_are_refused_without_a_binding_row() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        let storage = FileSystemConfig::new(dir.path()).open().await.unwrap();
        let encryption = ColumnEncryption::new([3u8; 32]);
        let tinycloud = TinyCloud::new_with_encryption(
            db.into(),
            Either::B(storage),
            StaticSecret::new(vec![0u8; 32]).unwrap(),
            Some(encryption),
        )
        .await
        .unwrap();
        let conn = tinycloud.connection();

        let owner = JWK::generate_ed25519().unwrap();
        let owner_did = key_did(&owner);
        let root_holder = key_did(&JWK::generate_ed25519().unwrap());
        let grant_holder = key_did(&JWK::generate_ed25519().unwrap());
        let resource = format!(
            "tinycloud:{}:default/kv/public",
            owner_did.strip_prefix("did:").unwrap()
        );
        let root = signed_kv_delegation(
            &owner,
            &root_holder,
            &resource,
            Some(vec![json!({
                COMPUTE_ROOT_PROFILE_FACT_KEY: { "profile": COMPUTE_BINDING_ROOT_PROFILE }
            })]),
        );
        let grant = signed_kv_delegation(&owner, &grant_holder, &resource, None);
        assert!(tinycloud.delegate(root.clone()).await.is_ok());
        assert!(tinycloud.delegate(grant.clone()).await.is_ok());

        let root_hash = root.content_hash();
        delegation::Entity::update_many()
            .col_expr(
                delegation::Column::Facts,
                tinycloud_core::sea_orm::sea_query::Expr::value(Option::<String>::None),
            )
            .filter(delegation::Column::Id.eq(root_hash))
            .exec(conn)
            .await
            .unwrap();
        let root_row = delegation::Entity::find_by_id(root_hash)
            .one(conn)
            .await
            .unwrap()
            .unwrap();
        assert!(root_row.facts.is_none());
        assert!(
            !delegation::stored_bytes_have_compute_root_fact(&root_row.serialization),
            "the serialization is stored encrypted"
        );
        assert_eq!(root_row.serialization_format, 2);
        assert!(delegation::stored_row_is_compute_root(
            &root_hash,
            root_row.facts.as_ref(),
            &root_row.serialization,
            root_row.serialization_format,
            tinycloud.encryption(),
        ));
        let grant_row = delegation::Entity::find_by_id(grant.content_hash())
            .one(conn)
            .await
            .unwrap()
            .unwrap();
        assert!(!delegation::stored_row_is_compute_root(
            &grant_row.id,
            grant_row.facts.as_ref(),
            &grant_row.serialization,
            grant_row.serialization_format,
            tinycloud.encryption(),
        ));
        assert!(compute_binding_root::Entity::find()
            .all(conn)
            .await
            .unwrap()
            .is_empty());

        let root_cid = root_hash.to_cid(0x55);
        let grant_cid = grant.content_hash().to_cid(0x55);
        let refused = refuse_binding_root_proofs(conn, &[root_cid], tinycloud.encryption())
            .await
            .unwrap_err();
        assert_eq!(refused.0, Status::Unauthorized);
        assert_eq!(refused.1, "compute-authority-root-non-transferable");
        refuse_binding_root_proofs(conn, &[grant_cid], tinycloud.encryption())
            .await
            .unwrap();

        let now = OffsetDateTime::now_utc();
        assert!(owner_holds_capabilities_with_encryption(
            conn,
            &root_holder,
            &root.0.capabilities,
            now,
            tinycloud.encryption(),
        )
        .await
        .is_err());
        owner_holds_capabilities_with_encryption(
            conn,
            &grant_holder,
            &grant.0.capabilities,
            now,
            tinycloud.encryption(),
        )
        .await
        .unwrap();

        // A row that cannot be decrypted is not owner authority.
        let other_key = ColumnEncryption::new([4u8; 32]);
        assert!(owner_holds_capabilities_with_encryption(
            conn,
            &grant_holder,
            &grant.0.capabilities,
            now,
            Some(&other_key),
        )
        .await
        .is_err());
    }

    /// `allowCustomCode: false` admits the template a manifest names only when
    /// function and output schema are the ones pinned for it.
    #[test]
    fn bind_caveat_against_custom_code_admits_only_a_matching_template() {
        use tinycloud_compute::binding::TemplatePin;
        use tinycloud_compute::OutputSchema;

        let schema = |answer: &str| {
            json!({
                "type": "object", "required": [answer],
                "properties": { answer: { "type": "boolean" } }, "additionalProperties": false,
            })
        };
        let listed = FunctionCid::of(b"listed");
        let templates = std::collections::HashMap::from([(
            "listed.v1".to_owned(),
            TemplatePin {
                function_cid: listed,
                output_schema_hash_hex: OutputSchema::compile(&schema("present"))
                    .unwrap()
                    .hash_hex(),
            },
        )]);
        let caveats: Vec<ComputeBindCaveats> =
            serde_json::from_value(json!([{ "allowCustomCode": false }])).unwrap();
        let template = |id: &str| json!({ "kind": "template", "templateId": id });
        for (provenance, function_cid, answer, allowed) in [
            (template("listed.v1"), listed, "present", true),
            (
                template("listed.v1"),
                FunctionCid::of(b"other"),
                "present",
                false,
            ),
            (template("listed.v1"), listed, "other", false),
            (template("unlisted.v1"), listed, "present", false),
            (json!({ "kind": "custom" }), listed, "present", false),
        ] {
            let manifest: BindingSpec = serde_json::from_value(json!({
                "space": "space", "bindingId": "b", "functionCid": function_cid,
                "outputSchema": schema(answer), "provenance": provenance,
                "routing": { "mode": "pinned-primary", "primary": OWNER },
            }))
            .unwrap();
            let result = enforce_manifest_bind_caveats(&caveats, &manifest, &templates);
            assert_eq!(result.is_ok(), allowed, "{manifest:?}");
        }
    }

    /// Call accounting runs in a transaction that locks the space live: a
    /// fenced space is refused and no quota is counted.
    #[tokio::test]
    async fn call_accounting_refuses_a_fenced_space_and_counts_nothing() {
        use tinycloud_compute::binding::NoTemplates;
        use tinycloud_compute::credential::NoCredentialBinding;
        use tinycloud_compute::{ComputeRouting, NodeDid, NodeProfile, OutputSchema};
        use tinycloud_core::models::compute_quota_daily;

        let node = FencedNode::new().await;
        let space = owner_space();
        node.host(&space).await;
        let compute = ComputeService::new(
            ComputeConfig {
                enabled: true,
                profile: NodeProfile::Local,
                ..ComputeConfig::default()
            },
            StaticSecret::new(vec![5; 32]).unwrap(),
        )
        .unwrap();
        let limits = compute
            .limits_for_space(&space, &QuotaCache::new(None, None))
            .await
            .unwrap();
        // An empty module: admission reads its size and CID only.
        let wasm = b"\0asm\x01\0\0\0".to_vec();
        let schema: OutputSchema = serde_json::from_value(json!({
            "type": "object",
            "required": ["present"],
            "properties": { "present": { "type": "boolean" } },
            "additionalProperties": false
        }))
        .unwrap();
        let spec = BindingSpec {
            space: space.to_string(),
            binding_id: "fenced.v1".into(),
            function_cid: FunctionCid::of(&wasm),
            output_schema: schema.clone(),
            input_schema: None,
            provenance: Provenance::Custom,
            routing: ComputeRouting::PinnedPrimary {
                primary: compute.node_did().parse::<NodeDid>().unwrap(),
            },
            resource_limits: ResourceRequest::default(),
            reads_presentation: false,
            credential_policy: None,
        };
        let confirmation = CustomCodeConfirmation {
            function_cid: spec.function_cid,
            output_schema_hash_hex: schema.hash_hex(),
            confirmed_by: OWNER.into(),
        };
        let binding = spec
            .admit(
                &wasm,
                &AdmissionContext {
                    owner_did: OWNER,
                    limits: &limits,
                    templates: &NoTemplates,
                    credentials: &NoCredentialBinding,
                    witness_audiences: &[],
                    confirmation: Some(&confirmation),
                },
            )
            .unwrap();
        let admit = || {
            compute.admit_call(
                &node.tinycloud,
                &space,
                &binding,
                OWNER,
                DailyCallLimit::Unlimited,
                DailyCallLimit::Unlimited,
                false,
                SystemTime::now(),
            )
        };
        let counted = || async {
            compute_quota_daily::Entity::find()
                .all(node.tinycloud.connection())
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.used)
                .sum::<i64>()
        };

        assert!(matches!(admit().await, Ok(GateDecision::Execute { .. })));
        let before = counted().await;
        assert!(before > 0);

        node.fence(&space).await;
        assert!(matches!(admit().await, Err(AdmitCallError::SpaceDeleted)));
        assert_eq!(counted().await, before);

        node.fence.set_serving_ready(false);
        assert!(matches!(
            admit().await,
            Err(AdmitCallError::LifecycleUnavailable)
        ));
        assert_eq!(counted().await, before);
    }

    /// A UCAN from `issuer` to `audience` granting `tinycloud.kv/get` on
    /// `resource`, citing `parents`, valid from `nbf_secs` to `exp_secs`
    /// relative to now.
    fn signed_kv_ucan(
        issuer: &JWK,
        audience: &str,
        resource: &str,
        facts: Option<Vec<Value>>,
        parents: Vec<tinycloud_auth::ipld_core::cid::Cid>,
        (nbf_secs, exp_secs): (i64, i64),
    ) -> String {
        let mut caps = Capabilities::<Value>::new();
        caps.with_action(
            resource.parse().unwrap(),
            "tinycloud.kv/get".parse().unwrap(),
            [BTreeMap::<String, Value>::new()],
        );
        let did = key_did(issuer);
        let vm = format!("{did}#{}", did.rsplit(':').next().unwrap());
        let now = OffsetDateTime::now_utc().unix_timestamp();
        Payload::<Value> {
            issuer: vm.parse().unwrap(),
            audience: audience.parse().unwrap(),
            not_before: Some(NumericDate::try_from_seconds((now + nbf_secs) as f64).unwrap()),
            expiration: NumericDate::try_from_seconds((now + exp_secs) as f64).unwrap(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            facts,
            proof: parents,
            attenuation: caps,
        }
        .sign(Algorithm::EdDSA, issuer)
        .unwrap()
        .encode()
        .unwrap()
    }

    const VALID: (i64, i64) = (-60, 600);

    /// A replica node and the parts of one `compute` entry an origin host
    /// logged for a space of `owner`.
    struct ReplicaCase {
        node: FencedNode,
        owner: JWK,
        origin: String,
        space: SpaceId,
        function_cid: FunctionCid,
        wasm: Vec<u8>,
    }

    impl ReplicaCase {
        async fn new() -> Self {
            Self::on(FencedNode::new().await).await
        }

        async fn on(node: FencedNode) -> Self {
            let owner = JWK::generate_ed25519().unwrap();
            let space: SpaceId = format!(
                "tinycloud:{}:default",
                key_did(&owner).strip_prefix("did:").unwrap()
            )
            .parse()
            .unwrap();
            node.host(&space).await;
            let wasm = b"\0asm\x01\0\0\0".to_vec();
            Self {
                node,
                owner,
                origin: key_did(&JWK::generate_ed25519().unwrap()),
                function_cid: FunctionCid::of(&wasm),
                wasm,
                space,
            }
        }

        fn schema() -> (Value, String) {
            let schema = json!({
                "type": "object",
                "required": ["present"],
                "properties": { "present": { "type": "boolean" } },
                "additionalProperties": false
            });
            let hash = serde_json::from_value::<tinycloud_compute::OutputSchema>(schema.clone())
                .unwrap()
                .hash_hex();
            (schema, hash)
        }

        fn profile_fact(&self, binding_id: &str) -> Vec<Value> {
            vec![json!({
                COMPUTE_ROOT_PROFILE_FACT_KEY: {
                    "profile": COMPUTE_BINDING_ROOT_PROFILE,
                    "space": self.space.to_string(),
                    "bindingId": binding_id,
                    "functionCid": self.function_cid.to_string(),
                    "outputSchemaHashHex": Self::schema().1,
                    "nonTransferable": true,
                }
            })]
        }

        fn public(&self) -> String {
            format!("{}/kv/public", self.space)
        }

        /// A root signed by the owner to the origin host.
        fn owner_root(&self, binding_id: &str) -> String {
            signed_kv_ucan(
                &self.owner,
                &self.origin,
                &self.public(),
                Some(self.profile_fact(binding_id)),
                vec![],
                VALID,
            )
        }

        /// The entry for `binding_id` with `root`, as the origin logs it.
        fn payload(&self, binding_id: &str, root: &str) -> ComputeBindingLogPayload {
            let (schema, schema_hash) = Self::schema();
            let manifest = json!({
                "space": self.space.to_string(),
                "bindingId": binding_id,
                "functionCid": self.function_cid.to_string(),
                "outputSchema": schema,
                "provenance": { "kind": "custom" },
                "routing": { "mode": "pinned-primary", "primary": self.origin },
                "resourceLimits": {},
                "readsPresentation": false,
            });
            let decoded = Delegation::from_header_ser::<TinyCloudDelegation>(root).unwrap();
            ComputeBindingLogPayload {
                binding_id: binding_id.to_string(),
                space_alias: ComputeService::generate_space_alias(),
                function_cid: self.function_cid.to_string(),
                output_schema_hash_hex: schema_hash,
                manifest_json: manifest.to_string(),
                binding_root_cid: stored_cid(&decoded),
                binding_root: root.to_string(),
                owner_did: decoded.0.delegator.clone(),
                confirmed_by: None,
                created_at: "2026-12-20T00:00:00Z".into(),
                updated_at: "2026-12-20T00:00:00Z".into(),
                artifact_size_bytes: self.wasm.len() as i64,
            }
        }

        /// The same space, owner and origin, on a fresh replica.
        async fn on_another_host(&self) -> Self {
            let node = FencedNode::new().await;
            node.host(&self.space).await;
            Self {
                node,
                owner: self.owner.clone(),
                origin: self.origin.clone(),
                space: self.space.clone(),
                function_cid: self.function_cid,
                wasm: self.wasm.clone(),
            }
        }

        async fn check(&self, payload: &ComputeBindingLogPayload) -> Result<(), String> {
            check_replicated_binding(&self.node.tinycloud, &self.space, &self.origin, payload)
                .await
                .expect("no storage failure")
                .map(|_| ())
        }

        async fn store(
            &self,
            payload: &ComputeBindingLogPayload,
            stamp: HlcStamp,
        ) -> ReplicatedBindingOutcome {
            self.store_within(&ComputeConfig::default(), payload, stamp)
                .await
        }

        async fn store_within(
            &self,
            limits: &ComputeConfig,
            payload: &ComputeBindingLogPayload,
            stamp: HlcStamp,
        ) -> ReplicatedBindingOutcome {
            self.try_store_within(limits, payload, stamp).await.unwrap()
        }

        async fn try_store_within(
            &self,
            limits: &ComputeConfig,
            payload: &ComputeBindingLogPayload,
            stamp: HlcStamp,
        ) -> Result<ReplicatedBindingOutcome, FenceError> {
            let root =
                Delegation::from_header_ser::<TinyCloudDelegation>(&payload.binding_root).unwrap();
            let binding = ReplicatedBinding {
                function_cid: self.function_cid,
                root,
            };
            store_replicated_binding(
                &self.node.tinycloud,
                limits,
                &self.space,
                payload,
                &binding,
                stamp,
                Some(self.wasm.clone()),
            )
            .await
        }

        async fn stored(&self, binding_id: &str) -> Option<compute_binding::Model> {
            compute_binding::Entity::find_by_id((self.space.to_string(), binding_id.to_string()))
                .one(self.node.tinycloud.connection())
                .await
                .unwrap()
        }
    }

    fn stamp(l: i64, c: u32, h: u8) -> HlcStamp {
        HlcStamp { l, c, h: [h; 32] }
    }

    /// An owner-signed root, and a root from a delegate that holds the grant
    /// on this host, are accepted; the issuer stored is the root's signer,
    /// not the `ownerDid` the entry gives.
    #[tokio::test]
    async fn replicated_binding_accepts_an_owner_or_a_grant_holder() {
        let case = ReplicaCase::new().await;
        let payload = case.payload("present.v1", &case.owner_root("present.v1"));
        case.check(&payload).await.unwrap();

        let delegate = JWK::generate_ed25519().unwrap();
        let grant = signed_kv_delegation(&case.owner, &key_did(&delegate), &case.public(), None);
        let grant_cid = grant.content_hash().to_cid(0x55);
        assert!(case.node.tinycloud.delegate(grant).await.is_ok());
        let root = signed_kv_ucan(
            &delegate,
            &case.origin,
            &case.public(),
            Some(case.profile_fact("present.d")),
            vec![grant_cid],
            (-30, 300),
        );
        let payload = case.payload("present.d", &root);
        case.check(&payload).await.unwrap();
        assert_eq!(
            case.store(&payload, stamp(1, 0, 1)).await,
            ReplicatedBindingOutcome::Applied
        );
        let row = case.stored("present.d").await.unwrap();
        assert_eq!(row.owner_did, key_did(&delegate));
        assert_eq!(binding_stamp(&row), Some(stamp(1, 0, 1)));
    }

    #[tokio::test]
    async fn replicated_binding_refuses_a_root_without_authority() {
        let case = ReplicaCase::new().await;

        // Signed by a key that holds nothing in the space.
        let stranger = JWK::generate_ed25519().unwrap();
        let root = signed_kv_ucan(
            &stranger,
            &case.origin,
            &case.public(),
            Some(case.profile_fact("present.v1")),
            vec![],
            VALID,
        );
        let payload = case.payload("present.v1", &root);
        assert_eq!(
            case.check(&payload).await.unwrap_err(),
            "binding root issuer does not hold what the root grants"
        );
        // Naming the owner in the entry changes nothing: the issuer is read
        // from the signed root.
        let mut claimed = payload.clone();
        claimed.owner_did = key_did(&case.owner);
        assert_eq!(
            case.check(&claimed).await.unwrap_err(),
            "binding root does not match its log entry"
        );
        // A confirmed binding needs an owner-signed root.
        let mut confirmed = payload;
        confirmed.confirmed_by = Some(key_did(&case.owner));
        assert_eq!(
            case.check(&confirmed).await.unwrap_err(),
            "confirmed binding without an owner-signed root"
        );
    }

    #[tokio::test]
    async fn replicated_binding_refuses_a_forged_or_misdirected_root() {
        let case = ReplicaCase::new().await;

        // Delegated to another host than the one that logged the entry.
        let elsewhere = signed_kv_ucan(
            &case.owner,
            &key_did(&JWK::generate_ed25519().unwrap()),
            &case.public(),
            Some(case.profile_fact("present.v1")),
            vec![],
            VALID,
        );
        assert_eq!(
            case.check(&case.payload("present.v1", &elsewhere))
                .await
                .unwrap_err(),
            "binding root profile does not match the binding"
        );

        // A signature that does not verify.
        let root = case.owner_root("present.v1");
        let (head, sig) = root.rsplit_once('.').unwrap();
        let mut sig = sig.as_bytes().to_vec();
        sig[4] = if sig[4] == b'A' { b'B' } else { b'A' };
        let forged = format!("{head}.{}", String::from_utf8(sig).unwrap());
        let mut payload = case.payload("present.v1", &root);
        payload.binding_root = forged.clone();
        payload.binding_root_cid =
            stored_cid(&Delegation::from_header_ser::<TinyCloudDelegation>(&forged).unwrap());
        assert_eq!(
            case.check(&payload).await.unwrap_err(),
            "binding root signature is invalid"
        );

        // The entry names another root than the one it carries.
        let mut payload = case.payload("present.v1", &root);
        payload.binding_root_cid = stored_cid(&signed_kv_delegation(
            &case.owner,
            &case.origin,
            &case.public(),
            None,
        ));
        assert_eq!(
            case.check(&payload).await.unwrap_err(),
            "binding root does not match its log entry"
        );

        // Outside its validity window.
        let expired = signed_kv_ucan(
            &case.owner,
            &case.origin,
            &case.public(),
            Some(case.profile_fact("present.v1")),
            vec![],
            (-600, -60),
        );
        assert_eq!(
            case.check(&case.payload("present.v1", &expired))
                .await
                .unwrap_err(),
            "binding root is outside its validity window"
        );

        // Revoked on this host.
        let payload = case.payload("present.v1", &root);
        assert!(case
            .node
            .tinycloud
            .apply_replicated_delegation(root.as_bytes())
            .await
            .is_ok());
        let revoked = Delegation::from_header_ser::<TinyCloudDelegation>(&root)
            .unwrap()
            .content_hash();
        revocation::ActiveModel {
            id: Set(tinycloud_core::hash::hash(b"replicated-root-revocation")),
            revoker: Set(key_did(&case.owner)),
            revoked: Set(revoked),
            serialization: Set(b"replicated-root-revocation".to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(case.node.tinycloud.connection())
        .await
        .unwrap();
        assert_eq!(
            case.check(&payload).await.unwrap_err(),
            "binding root or a delegation it derives from is revoked"
        );
    }

    #[tokio::test]
    async fn replicated_binding_refuses_a_manifest_that_does_not_match() {
        let case = ReplicaCase::new().await;
        let root = case.owner_root("present.v1");

        let mut payload = case.payload("present.v1", &root);
        let mut manifest: Value = serde_json::from_str(&payload.manifest_json).unwrap();
        manifest["functionCid"] = json!(FunctionCid::of(b"other").to_string());
        payload.manifest_json = manifest.to_string();
        assert_eq!(
            case.check(&payload).await.unwrap_err(),
            "binding manifest does not match its log entry"
        );

        let mut payload = case.payload("present.v1", &root);
        let mut manifest: Value = serde_json::from_str(&payload.manifest_json).unwrap();
        manifest["routing"]["primary"] = json!(key_did(&JWK::generate_ed25519().unwrap()));
        payload.manifest_json = manifest.to_string();
        assert_eq!(
            case.check(&payload).await.unwrap_err(),
            "binding primary is not the host that logged it"
        );

        // A root for another binding id.
        let payload = case.payload("present.v2", &root);
        assert_eq!(
            case.check(&payload).await.unwrap_err(),
            "binding root profile does not match the binding"
        );
    }

    /// Of two versions of a binding the greater stamp wins whatever order
    /// they arrive in, ties on `(l, c)` going to the greater hash; a row
    /// without a stamp loses to any stamped version.
    #[tokio::test]
    async fn replicated_binding_versions_order_by_stamp() {
        let first = ReplicaCase::new().await;
        let older = first.payload("present.v1", &first.owner_root("present.v1"));
        let mut newer = first.payload("present.v1", &first.owner_root("present.v1"));
        // A wall-clock time far ahead does not make a version win.
        newer.updated_at = "2099-01-01T00:00:00Z".into();
        let (older_stamp, newer_stamp) = (stamp(1_000, 5, 9), stamp(2_000, 0, 1));

        assert_eq!(
            first.store(&older, older_stamp).await,
            ReplicatedBindingOutcome::Applied
        );
        let alias = first.stored("present.v1").await.unwrap().space_alias;
        assert_eq!(
            first.store(&newer, newer_stamp).await,
            ReplicatedBindingOutcome::Applied
        );
        assert_eq!(
            first.store(&older, older_stamp).await,
            ReplicatedBindingOutcome::Kept
        );
        assert_eq!(
            first.store(&newer, newer_stamp).await,
            ReplicatedBindingOutcome::Kept
        );
        let row = first.stored("present.v1").await.unwrap();
        assert_eq!(row.binding_root_cid, newer.binding_root_cid);
        assert_eq!(row.space_alias, alias, "a stored binding keeps its alias");

        // The same versions in the other order, on another host.
        let second = first.on_another_host().await;
        assert_eq!(
            second.store(&newer, newer_stamp).await,
            ReplicatedBindingOutcome::Applied
        );
        assert_eq!(
            second.store(&older, older_stamp).await,
            ReplicatedBindingOutcome::Kept
        );
        assert_eq!(
            second.stored("present.v1").await.unwrap().binding_root_cid,
            newer.binding_root_cid
        );

        // Equal (l, c): the greater hash wins.
        let tie = first.payload("present.v1", &first.owner_root("present.v1"));
        assert_eq!(
            first.store(&tie, stamp(2_000, 0, 0)).await,
            ReplicatedBindingOutcome::Kept
        );
        assert_eq!(
            first.store(&tie, stamp(2_000, 0, 2)).await,
            ReplicatedBindingOutcome::Applied
        );

        // A row written before bindings carried a stamp.
        compute_binding::Entity::update_many()
            .col_expr(
                compute_binding::Column::StampL,
                tinycloud_core::sea_orm::sea_query::Expr::value(Option::<i64>::None),
            )
            .exec(first.node.tinycloud.connection())
            .await
            .unwrap();
        assert_eq!(
            first.store(&older, stamp(0, 0, 0)).await,
            ReplicatedBindingOutcome::Applied
        );
    }

    /// A local write is stamped after the version it replaces, even one
    /// stamped ahead of this host's clock, so peers order it the same way.
    #[tokio::test]
    async fn local_binding_write_is_stamped_after_the_stored_version() {
        let case = ReplicaCase::new().await;
        let payload = case.payload("present.v1", &case.owner_root("present.v1"));
        let ahead = stamp(tinycloud_core::hlc::now_ms() + 5_000, 7, 0xff);
        case.store(&payload, ahead).await;
        let row = case.stored("present.v1").await.unwrap();
        let next = next_binding_stamp(&case.node.tinycloud, Some(&row), [0u8; 32]);
        assert!(next > ahead, "{next:?} after {ahead:?}");
        let fresh = next_binding_stamp(&case.node.tinycloud, None, [0u8; 32]);
        assert!(fresh > next);
    }

    #[tokio::test]
    async fn replicated_binding_root_conflict_and_alias_collision() {
        let case = ReplicaCase::new().await;
        let root = case.owner_root("present.v1");
        let first = case.payload("present.v1", &root);
        assert_eq!(
            case.store(&first, stamp(1, 0, 0)).await,
            ReplicatedBindingOutcome::Applied
        );

        // Another binding naming a root stored here for present.v1.
        let mut other = case.payload("present.v2", &root);
        other.space_alias = ComputeService::generate_space_alias();
        assert_eq!(
            case.store(&other, stamp(2, 0, 0)).await,
            ReplicatedBindingOutcome::RootConflict
        );
        assert!(case.stored("present.v2").await.is_none());

        // A new binding whose alias is taken here gets a fresh one; the
        // binding holding the alias keeps it.
        let mut colliding = case.payload("present.v3", &case.owner_root("present.v3"));
        colliding.space_alias = first.space_alias.clone();
        assert_eq!(
            case.store(&colliding, stamp(3, 0, 0)).await,
            ReplicatedBindingOutcome::Applied
        );
        let stored = case.stored("present.v3").await.unwrap();
        assert_ne!(stored.space_alias, first.space_alias);
        assert!(is_space_alias(&stored.space_alias));
        assert_eq!(
            case.stored("present.v1").await.unwrap().space_alias,
            first.space_alias
        );
    }
}
