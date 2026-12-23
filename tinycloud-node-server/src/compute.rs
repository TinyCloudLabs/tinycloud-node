//! Compute bindings on this node: the `[compute]` section, the
//! `compute-worker` subcommand, and the `/info` summary.
//!
//! Execution, admission, daily quotas and tier ceilings live in
//! `tinycloud-compute`. Each call runs in a fresh `tinycloud-node
//! compute-worker` process started by a [`WorkerSupervisor`].

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use base64::{encode_config, URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use rand::RngCore as _;
use rocket::http::Status;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use tinycloud_auth::ipld_core::cid::Cid;
use tinycloud_auth::resource::SpaceId;
use tinycloud_compute::binding::{AdmittedBinding, NoTemplates, TemplateRegistry};
use tinycloud_compute::credential::{
    ed25519_did_key_from_bytes, DisclosureSelectionMode, VerifiedSdJwtWithoutKb,
};
use tinycloud_compute::limits::ComputeTier;
use tinycloud_compute::limits::DailyCallLimit;
use tinycloud_compute::quota::{QuotaKey, UtcDay};
use tinycloud_compute::routing::{ComputeRouting, GateDecision, NodeDid, RouteDecision};
use tinycloud_compute::worker::{
    CompileLimits, CompileOutcome, NetworkIsolation, WorkerError, WorkerSupervisor,
};
use tinycloud_compute::{
    ComputeConfig, ComputeLimits, ComputeReceipt, CredentialBinding, CredentialBindingError,
    CredentialBindingPolicy, CredentialInvocationQuota, D2CredentialBinding, ExecutionTier,
    HolderBinding, HolderBindingRequest, HostKbJwtSigner, NoCredentialBinding, NodeProfile,
    PinnedIssuerVerifier, PrecompiledArtifact, ReceiptError, SignedComputeReceipt,
};
use tinycloud_core::encryption::ColumnEncryption;
use tinycloud_core::events::Delegation;
use tinycloud_core::models::{
    compute_artifact, compute_binding_root, compute_quota_daily, delegation,
};
use tinycloud_core::sea_orm::sea_query::{
    Alias, Expr, InsertStatement, OnConflict, Query, SelectStatement,
};
use tinycloud_core::sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, Order, QueryFilter, QuerySelect,
    TransactionTrait,
};
use tinycloud_core::signing_keys::{
    QuotaCharge, SigningQuotaStore, SigningService, KEY_STATE_ACTIVE,
};
use tinycloud_core::space_purge_fence::FenceError;
use tinycloud_core::types::Facts;
use tinycloud_core::util::DelegationInfo;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::issuer_set::IssuerSet;
use crate::quota::QuotaCache;
use crate::TinyCloud;

/// The first argument that turns `tinycloud-node` into a compute worker.
pub const WORKER_COMMAND: &str = "compute-worker";

/// `/info` feature flag set when compute is enabled.
pub const FEATURE: &str = "compute-v1";
/// `/info` feature flag set when node-managed signing keys are enabled.
pub const SIGNING_KEYS_FEATURE: &str = "signing-keys-v1";

/// The worker arguments when `args` (without the program name) start with
/// [`WORKER_COMMAND`]. `main` checks this before anything starts a thread:
/// the worker enters a new user namespace, which needs a single-threaded
/// process.
pub fn worker_args(args: &[OsString]) -> Option<&[OsString]> {
    match args.split_first() {
        Some((first, rest)) if first == WORKER_COMMAND => Some(rest),
        _ => None,
    }
}

/// The worker command line for `config`, after the program path.
pub fn worker_command_args(config: &ComputeConfig) -> [&'static str; 3] {
    [
        WORKER_COMMAND,
        "--network-isolation",
        config.effective_network_isolation().as_str(),
    ]
}

/// A supervisor that starts this executable as the compute worker.
pub fn worker_supervisor(config: &ComputeConfig) -> std::io::Result<WorkerSupervisor> {
    let exe = std::env::current_exe()?;
    Ok(WorkerSupervisor::new(exe, worker_command_args(config)))
}

/// The compute summary in `/info`.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ComputeInfo {
    pub profile: NodeProfile,
    pub execution_tier: ExecutionTier,
    pub network_isolation: NetworkIsolation,
    pub credential_binding: &'static str,
    /// The ceilings each tier on this node applies: Free and Paid on a
    /// hosted node, the owner's ceilings on a local node.
    pub tiers: Vec<ComputeLimits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_signer_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_public_key: Option<String>,
}

/// The `/info` summary, present only when compute is enabled.
pub fn info(config: &ComputeConfig) -> Option<ComputeInfo> {
    if !config.enabled {
        return None;
    }
    let tiers = match config.profile {
        NodeProfile::Hosted => vec![ComputeLimits::FREE, ComputeLimits::PAID],
        // Startup validation already checked these ceilings.
        NodeProfile::Local => config.local.limits().into_iter().collect(),
    };
    Some(ComputeInfo {
        profile: config.profile,
        execution_tier: config.effective_execution_tier(),
        network_isolation: config.effective_network_isolation(),
        credential_binding: "sd-jwt-kb-v1",
        tiers,
        receipt_signer_did: None,
        receipt_public_key: None,
    })
}

/// Profile marker required in Half A `compute-binding-root/v1` facts.
pub const COMPUTE_BINDING_ROOT_PROFILE: &str = "compute-binding-root/v1";

/// UCAN fact key holding the Half A binding root profile object.
pub const COMPUTE_ROOT_PROFILE_FACT_KEY: &str = delegation::COMPUTE_ROOT_FACT_KEY;

/// Schema identifier emitted on node-signed Compute over Data receipts.
pub const COMPUTE_RECEIPT_SCHEMA: &str = "tinycloud.compute/receipt/v1";

/// Domain separation prefix hashed with canonical receipt JSON before signing.
pub const COMPUTE_RECEIPT_DOMAIN: &[u8] = b"tinycloud.compute/receipt/v1\0";

/// Domain separation prefix for node-authenticated precompiled artifact MACs.
pub const COMPUTE_ARTIFACT_MAC_DOMAIN: &[u8] = b"tinycloud.compute/precompiled-artifact/v1\0";

/// Normalizes any CID to its canonical stored raw-codec (`0x55`) form.
pub fn canonical_stored_cid(cid: Cid) -> String {
    tinycloud_core::hash::Hash::from(cid)
        .to_cid(0x55)
        .to_string()
}

/// Returns the canonical stored CID string for `delegation`.
pub fn stored_cid(delegation: &Delegation) -> String {
    delegation.content_hash().to_cid(0x55).to_string()
}

/// Returns `true` when `delegation` carries a Half A `xyz.tinycloud.compute/root-profile` fact.
pub fn is_compute_binding_root(delegation: &DelegationInfo) -> bool {
    delegation::is_compute_root(&delegation.delegation)
}

/// Policy/auth error-compatible check refusing any proof citing a stored Half A
/// compute binding root or a delegation bearing `xyz.tinycloud.compute/root-profile`.
/// Stored serializations are decrypted with `encryption`; a cited row that
/// cannot be decrypted is refused.
pub async fn refuse_binding_root_proofs_auth<C: ConnectionTrait>(
    conn: &C,
    parents: &[Cid],
    encryption: Option<&ColumnEncryption>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if parents.is_empty() {
        return Ok(());
    }
    // Match both the canonical raw-codec form and each CID as cited.
    let parent_cids: Vec<String> = parents
        .iter()
        .copied()
        .flat_map(|cid| [canonical_stored_cid(cid), cid.to_string()])
        .collect();
    let hit = compute_binding_root::Entity::find()
        .filter(compute_binding_root::Column::RootCid.is_in(parent_cids))
        .one(conn)
        .await?;
    if hit.is_some() {
        return Err("compute-authority-root-non-transferable".into());
    }
    let parent_hashes: Vec<tinycloud_core::hash::Hash> =
        parents.iter().copied().map(Into::into).collect();
    let rows: Vec<(tinycloud_core::hash::Hash, Option<Facts>, Vec<u8>, i16)> =
        delegation::Entity::find()
            .select_only()
            .column(delegation::Column::Id)
            .column(delegation::Column::Facts)
            .column(delegation::Column::Serialization)
            .column(delegation::Column::SerializationFormat)
            .filter(delegation::Column::Id.is_in(parent_hashes))
            .into_tuple()
            .all(conn)
            .await?;
    for (id, facts, serialization, serialization_format) in rows {
        if delegation::stored_row_is_compute_root(
            &id,
            facts.as_ref(),
            &serialization,
            serialization_format,
            encryption,
        ) {
            return Err("compute-authority-root-non-transferable".into());
        }
    }
    Ok(())
}

/// Refuses any invocation or delegation whose proof chain cites a stored Half A
/// compute binding root CID or root-profile delegation.
pub async fn refuse_binding_root_proofs<C: ConnectionTrait>(
    conn: &C,
    parents: &[Cid],
    encryption: Option<&ColumnEncryption>,
) -> Result<(), (Status, String)> {
    refuse_binding_root_proofs_auth(conn, parents, encryption)
        .await
        .map_err(|err| match err.downcast_ref::<DbErr>() {
            Some(db) => crate::routes::database_failure(
                tinycloud_core::failure_diagnostic::Service::Other,
                db,
                false,
                err.to_string(),
            ),
            None => (Status::Unauthorized, err.to_string()),
        })
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k).expect("string JSON serialization");
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        primitive => serde_json::to_writer(&mut *out, primitive).expect("JSON primitive write"),
    }
}

fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out);
    out
}

/// Why [`ComputeService::admit_call`] did not reach a decision.
#[derive(Debug)]
pub enum AdmitCallError {
    /// The space is being purged or has been purged.
    SpaceDeleted,
    /// The space lifecycle state could not be read.
    LifecycleUnavailable,
    /// The quota accounting transaction failed.
    Database(String),
}

impl std::fmt::Display for AdmitCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SpaceDeleted => f.write_str("space deleted"),
            Self::LifecycleUnavailable => f.write_str("space lifecycle unavailable"),
            Self::Database(message) => f.write_str(message),
        }
    }
}

impl From<String> for AdmitCallError {
    fn from(message: String) -> Self {
        Self::Database(message)
    }
}

/// Stateful compute coordinator managed by Rocket for HTTP routes.
pub struct ComputeService {
    config: ComputeConfig,
    node_did: String,
    local_did: NodeDid,
    signer: tinycloud_core::keys::StaticSecret,
    artifact_mac_key: [u8; 32],
    worker_program: Option<PathBuf>,
    compile_semaphore: Arc<Semaphore>,
    execute_semaphore: Arc<Semaphore>,
    templates: NoTemplates,
    credentials: Box<dyn CredentialBinding>,
}

/// The compute limits `config` gives the users of `space`.
pub async fn limits_for_space(
    config: &ComputeConfig,
    space: &SpaceId,
    quota_cache: &QuotaCache,
) -> Result<ComputeLimits, String> {
    match config.profile {
        NodeProfile::Local => config.local.limits().map_err(|e| e.to_string()),
        NodeProfile::Hosted => {
            // `account_usage` reads only what the quota cache holds;
            // `get_limit` fetches the space's quota on first sight.
            quota_cache.get_limit(space).await;
            let plan = quota_cache
                .account_usage(space)
                .await
                .and_then(|usage| usage.plan);
            Ok(ComputeLimits::for_tier(ComputeTier::for_hosted_plan(
                plan.as_deref(),
            )))
        }
    }
}

impl ComputeService {
    /// Constructs a `ComputeService` backed by `signer` and the configured database.
    pub fn new(
        config: ComputeConfig,
        signer: tinycloud_core::keys::StaticSecret,
    ) -> Result<Self, String> {
        let node_did = signer.node_did();
        let local_did: NodeDid = node_did.parse().map_err(|e| format!("{e}"))?;
        let artifact_mac_key = signer.derive_key(b"tinycloud/compute/precompiled-artifact-mac/v1");
        let compile_semaphore =
            Arc::new(Semaphore::new(config.effective_max_concurrent_compiles()));
        let execute_semaphore =
            Arc::new(Semaphore::new(config.effective_max_concurrent_executions()));
        Ok(Self {
            config,
            node_did,
            local_did,
            signer,
            artifact_mac_key,
            worker_program: None,
            compile_semaphore,
            execute_semaphore,
            templates: NoTemplates,
            credentials: Box::new(NoCredentialBinding),
        })
    }

    /// Overrides the executable spawned by [`Self::supervisor`].
    pub fn with_worker_program(mut self, program: PathBuf) -> Self {
        self.worker_program = Some(program);
        self
    }

    /// Node compute configuration.
    pub fn config(&self) -> &ComputeConfig {
        &self.config
    }

    /// Node DID used as audience/signer for receipts and roots.
    pub fn node_did(&self) -> &str {
        &self.node_did
    }

    /// Typed node DID used for pinned-primary routing checks.
    pub fn local_node_did(&self) -> &NodeDid {
        &self.local_did
    }

    /// Attempts to acquire a bounded compile worker slot without blocking.
    pub fn try_acquire_compile(&self) -> Option<OwnedSemaphorePermit> {
        self.compile_semaphore.clone().try_acquire_owned().ok()
    }

    /// Attempts to acquire a bounded execution worker slot without blocking.
    pub fn try_acquire_execute(&self) -> Option<OwnedSemaphorePermit> {
        self.execute_semaphore.clone().try_acquire_owned().ok()
    }

    /// Pinned Wasmtime version used to tag cached precompiled artifacts.
    pub fn precompiled_wasmtime_version() -> &'static str {
        tinycloud_compute::runtime::WASMTIME_VERSION
    }

    /// Build target triple used to tag cached precompiled artifacts.
    pub fn precompiled_target_triple() -> &'static str {
        env!("TINYCLOUD_TARGET_TRIPLE")
    }

    /// Computes a node-keyed HMAC-SHA256 tag binding a precompiled artifact to
    /// its space, content CID, Wasmtime version, target triple, and tier.
    pub fn mac_precompiled_artifact(
        &self,
        space_id: &str,
        function_cid: &str,
        wasmtime_version: &str,
        target_triple: &str,
        tier: &str,
        precompiled_bytes: &[u8],
    ) -> [u8; 32] {
        let mut mac = <Hmac<Sha256>>::new_from_slice(&self.artifact_mac_key)
            .expect("32-byte HMAC key is valid");
        mac.update(COMPUTE_ARTIFACT_MAC_DOMAIN);
        for part in [
            space_id.as_bytes(),
            function_cid.as_bytes(),
            wasmtime_version.as_bytes(),
            target_triple.as_bytes(),
            tier.as_bytes(),
            precompiled_bytes,
        ] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// Returns the wire name for an execution tier.
    pub fn execution_tier_name(tier: ExecutionTier) -> &'static str {
        match tier {
            ExecutionTier::Cranelift => "cranelift",
            ExecutionTier::Pulley => "pulley",
        }
    }

    /// Verifies precompiled bytes, runtime metadata, and the constant-time
    /// node-keyed artifact MAC against expected values.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_precompiled_bytes(
        &self,
        space_id: &str,
        function_cid: &str,
        expected_tier: &str,
        tier: &str,
        wasmtime_version: &str,
        target_triple: &str,
        precompiled_bytes: &[u8],
        mac: &[u8],
    ) -> bool {
        if tier != expected_tier
            || wasmtime_version != Self::precompiled_wasmtime_version()
            || target_triple != Self::precompiled_target_triple()
            || mac.len() != 32
        {
            return false;
        }
        let expected = self.mac_precompiled_artifact(
            space_id,
            function_cid,
            wasmtime_version,
            target_triple,
            tier,
            precompiled_bytes,
        );
        bool::from(expected.ct_eq(mac))
    }

    /// Verifies that a cached `compute_artifact` row matches the active tier,
    /// Wasmtime version, target triple, and node-held artifact MAC.
    pub fn verify_precompiled_artifact(
        &self,
        row: &compute_artifact::Model,
        expected_tier: &str,
    ) -> bool {
        self.verify_precompiled_bytes(
            &row.space_id,
            &row.function_cid,
            expected_tier,
            &row.precompiled_tier,
            &row.precompiled_wasmtime_version,
            &row.precompiled_target_triple,
            &row.precompiled_bytes,
            &row.precompiled_mac,
        )
    }

    /// Precompiles `wasm_bytes` inside an isolated compile worker (never in
    /// the web server process) and computes its node-keyed HMAC tag.
    #[allow(clippy::too_many_arguments)]
    pub async fn compile_and_mac_wasm(
        &self,
        supervisor: WorkerSupervisor,
        _compile_permit: OwnedSemaphorePermit,
        space_id: &str,
        function_cid: &str,
        tier: ExecutionTier,
        max_wasm_bytes: u64,
        wasm_bytes: Vec<u8>,
    ) -> Result<
        (PrecompiledArtifact, &'static str, &'static str, Vec<u8>),
        (Status, &'static str, String),
    > {
        let compile_limits = CompileLimits {
            max_wasm_bytes,
            ..CompileLimits::default()
        };
        let compile_call = tokio::task::spawn_blocking(move || {
            supervisor.precompile(tier, &wasm_bytes, compile_limits)
        })
        .await
        .map_err(|e| {
            (
                Status::InternalServerError,
                "compile_join_error",
                e.to_string(),
            )
        })?
        .map_err(|err| match err {
            WorkerError::Timeout(_) => (Status::GatewayTimeout, "compile_timeout", err.to_string()),
            other => (
                Status::ServiceUnavailable,
                "compile_worker_failed",
                other.to_string(),
            ),
        })?;

        let precompiled = match compile_call.response.outcome {
            CompileOutcome::Compiled { .. } => compile_call.artifact.ok_or_else(|| {
                (
                    Status::InternalServerError,
                    "compile_missing_artifact",
                    "compile worker did not return an artifact".to_string(),
                )
            })?,
            CompileOutcome::Failed { error } => {
                return Err((Status::BadRequest, "module_invalid", error.to_string()));
            }
            CompileOutcome::Setup { message } => {
                return Err((
                    Status::ServiceUnavailable,
                    "compile_worker_setup_failed",
                    message,
                ));
            }
        };

        let wasmtime_version = Self::precompiled_wasmtime_version();
        let target_triple = Self::precompiled_target_triple();
        let mac = self
            .mac_precompiled_artifact(
                space_id,
                function_cid,
                wasmtime_version,
                target_triple,
                Self::execution_tier_name(tier),
                precompiled.as_bytes(),
            )
            .to_vec();
        Ok((precompiled, wasmtime_version, target_triple, mac))
    }

    /// Approved template catalog.
    pub fn templates(&self) -> &dyn TemplateRegistry {
        &self.templates
    }

    /// Active credential binding provider.
    pub fn credentials(&self) -> &dyn CredentialBinding {
        self.credentials.as_ref()
    }

    /// Returns a [`WorkerSupervisor`] configured for this node.
    pub fn supervisor(&self) -> std::io::Result<WorkerSupervisor> {
        let exe = match &self.worker_program {
            Some(path) => path.clone(),
            None => std::env::current_exe()?,
        };
        Ok(WorkerSupervisor::new(
            exe,
            worker_command_args(&self.config),
        ))
    }

    /// Resolves effective compute resource limits for `space`.
    pub async fn limits_for_space(
        &self,
        space: &SpaceId,
        quota_cache: &QuotaCache,
    ) -> Result<ComputeLimits, String> {
        limits_for_space(&self.config, space, quota_cache).await
    }

    /// Evaluates pinned-primary routing without touching database quota state:
    /// whether this node is the binding's primary.
    pub fn route_decision(&self, routing: &ComputeRouting) -> RouteDecision {
        routing.route(&self.local_did)
    }

    /// Where a call to a binding runs, given whether this node holds the
    /// binding's space (see [`ComputeRouting::route_call`]).
    pub fn route_call(&self, routing: &ComputeRouting, holds_space: bool) -> RouteDecision {
        routing.route_call(&self.local_did, holds_space)
    }

    /// Applies pinned-primary routing and atomic daily quota accounting in the
    /// configured database (`compute_quota_daily`). `holds_space` says
    /// whether this node holds the binding's space; the primary and a holder
    /// count the call in this node's own counters. The accounting
    /// transaction locks `space_id` live against a purge first; the counter
    /// step is [`consume_daily_calls`].
    #[allow(clippy::too_many_arguments)]
    pub async fn admit_call(
        &self,
        tinycloud: &TinyCloud,
        space_id: &SpaceId,
        binding: &AdmittedBinding,
        principal: &str,
        space_daily_calls: DailyCallLimit,
        principal_daily_calls: DailyCallLimit,
        holds_space: bool,
        now: SystemTime,
    ) -> Result<GateDecision, AdmitCallError> {
        if let RouteDecision::Forward { primary } =
            binding.routing().route_call(&self.local_did, holds_space)
        {
            return Ok(GateDecision::Forward { primary });
        }
        let day = UtcDay::from_system_time(now);
        let sql_day = i64::try_from(day.0).unwrap_or(i64::MAX);
        let space = binding.space();
        let binding_id = binding.binding_id();
        let mut keys = vec![
            (QuotaKey::space(space), space_daily_calls),
            (
                QuotaKey::binding(space, binding_id),
                binding.limits().daily_calls,
            ),
            (
                QuotaKey::principal(space, binding_id, principal),
                principal_daily_calls,
            ),
        ];
        keys.sort_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));

        let writer_lock = tinycloud.sqlite_writer_lock();
        let _writer_guard = match writer_lock.as_ref() {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let tx = tinycloud
            .connection()
            .begin()
            .await
            .map_err(|e| e.to_string())?;
        if let Some(fence) = tinycloud.space_purge_fence() {
            fence
                .lock_live(&tx, space_id)
                .await
                .map_err(|error| match error {
                    FenceError::Deleted => AdmitCallError::SpaceDeleted,
                    FenceError::Unavailable => AdmitCallError::LifecycleUnavailable,
                    FenceError::Database(error) => AdmitCallError::Database(error.to_string()),
                })?;
        }
        if let Some((key, limit)) = consume_daily_calls(&tx, space, sql_day, &keys)
            .await
            .map_err(|e| e.to_string())?
        {
            return Ok(GateDecision::QuotaExhausted { key, limit });
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(GateDecision::Execute { day })
    }

    /// Generates an opaque `ca_...` space alias with 128 bits of randomness.
    pub fn generate_space_alias() -> String {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        format!("ca_{}", hex::encode(bytes))
    }

    /// Signs a `ComputeReceipt/v1` JSON object using the node's Ed25519 key.
    pub fn sign_receipt(&self, mut unsigned: Value) -> Result<Value, (Status, String)> {
        if !unsigned.is_object() {
            return Err((
                Status::InternalServerError,
                "receipt payload must be a JSON object".to_string(),
            ));
        }
        let mut preimage = COMPUTE_RECEIPT_DOMAIN.to_vec();
        preimage.extend_from_slice(&canonical_json_bytes(&unsigned));
        let digest = Sha256::digest(&preimage);
        let signature = self
            .signer
            .node_keypair()
            .sign(&digest)
            .map_err(|e| (Status::InternalServerError, e.to_string()))?;
        unsigned["signature"] = json!({
            "suite": "Ed25519",
            "signerDid": self.node_did,
            "value": base64::encode_config(signature, base64::URL_SAFE_NO_PAD),
        });
        Ok(unsigned)
    }

    /// Verifies a node-signed `ComputeReceipt/v1` payload against `expected_node_did`.
    pub fn verify_receipt(receipt: &Value, expected_node_did: &str) -> Result<(), String> {
        let mut unsigned = receipt
            .as_object()
            .cloned()
            .ok_or_else(|| "receipt must be a JSON object".to_string())?;
        let signature = unsigned
            .remove("signature")
            .and_then(|v| v.as_object().cloned())
            .ok_or_else(|| "receipt missing signature object".to_string())?;
        if unsigned.get("schema").and_then(Value::as_str) != Some(COMPUTE_RECEIPT_SCHEMA) {
            return Err("unexpected receipt schema".to_string());
        }
        if unsigned.get("nodeDid").and_then(Value::as_str) != Some(expected_node_did) {
            return Err("receipt nodeDid mismatch".to_string());
        }
        if signature.get("suite").and_then(Value::as_str) != Some("Ed25519") {
            return Err("unexpected receipt signature suite".to_string());
        }
        if signature.get("signerDid").and_then(Value::as_str) != Some(expected_node_did) {
            return Err("receipt signerDid mismatch".to_string());
        }
        let sig_b64 = signature
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| "receipt signature missing value".to_string())?;
        let sig_bytes = base64::decode_config(sig_b64, base64::URL_SAFE_NO_PAD)
            .map_err(|e| format!("invalid receipt signature base64: {e}"))?;
        let unsigned_val = Value::Object(unsigned);
        let mut preimage = COMPUTE_RECEIPT_DOMAIN.to_vec();
        preimage.extend_from_slice(&canonical_json_bytes(&unsigned_val));
        let digest = Sha256::digest(&preimage);
        tinycloud_auth::share_email_evidence::verify_detached_ed25519(
            expected_node_did,
            &digest,
            &sig_bytes,
        )
        .map_err(|e| format!("receipt signature verification failed: {e}"))
    }
}

/// Counts one call against every `(key, limit)` for `sql_day`, inside the
/// caller's transaction, or returns the first key at its limit and counts
/// nothing. `keys` must be sorted so concurrent admissions lock rows in one
/// order.
///
/// Every counter row is created first (if missing), then read with a
/// locking read. On PostgreSQL and MySQL that is `SELECT ... FOR UPDATE`:
/// concurrent admissions wait on the same rows, and an InnoDB locking read
/// sees the latest committed count rather than the transaction's snapshot.
/// SQLite has no row locks; its callers hold the writer lock for the
/// transaction instead.
pub(crate) async fn consume_daily_calls<C: ConnectionTrait>(
    tx: &C,
    space: &str,
    sql_day: i64,
    keys: &[(QuotaKey, DailyCallLimit)],
) -> Result<Option<(QuotaKey, u64)>, DbErr> {
    let backend = tx.get_database_backend();
    for (key, _) in keys {
        tx.execute(backend.build(&ensure_quota_row(key, sql_day, space)))
            .await?;
    }
    let key_strs: Vec<String> = keys.iter().map(|(k, _)| k.as_str().to_owned()).collect();
    let rows = tx
        .query_all(backend.build(&lock_quota_rows(backend, sql_day, key_strs)))
        .await?;
    let mut counts = BTreeMap::new();
    for row in rows {
        let k: String = row.try_get("", "quota_key")?;
        let used: i64 = row.try_get("", "used")?;
        counts.insert(k, u64::try_from(used).unwrap_or(u64::MAX));
    }

    for (key, limit) in keys {
        if let DailyCallLimit::Limited(limit) = *limit {
            let used = counts.get(key.as_str()).copied().unwrap_or(0);
            if used >= limit {
                return Ok(Some((key.clone(), limit)));
            }
        }
    }

    for (key, _) in keys {
        let update = Query::update()
            .table(compute_quota_daily::Entity)
            .value(
                compute_quota_daily::Column::Used,
                Expr::col(compute_quota_daily::Column::Used).add(1),
            )
            .and_where(compute_quota_daily::Column::QuotaKey.eq(key.as_str()))
            .and_where(compute_quota_daily::Column::UtcDay.eq(sql_day))
            .to_owned();
        tx.execute(backend.build(&update)).await?;
    }
    Ok(None)
}

/// Inserts a zero counter for `key` on `sql_day` unless one exists. MySQL has
/// no `DO NOTHING`; `do_nothing_on` renders it as a no-op
/// `ON DUPLICATE KEY UPDATE` on the primary key.
fn ensure_quota_row(key: &QuotaKey, sql_day: i64, space: &str) -> InsertStatement {
    Query::insert()
        .into_table(compute_quota_daily::Entity)
        .columns([
            compute_quota_daily::Column::QuotaKey,
            compute_quota_daily::Column::UtcDay,
            compute_quota_daily::Column::SpaceId,
            compute_quota_daily::Column::Used,
        ])
        .values_panic([
            key.as_str().into(),
            sql_day.into(),
            space.into(),
            0i64.into(),
        ])
        .on_conflict(
            OnConflict::columns([
                compute_quota_daily::Column::QuotaKey,
                compute_quota_daily::Column::UtcDay,
            ])
            .do_nothing_on([
                compute_quota_daily::Column::QuotaKey,
                compute_quota_daily::Column::UtcDay,
            ])
            .to_owned(),
        )
        .to_owned()
}

/// Reads the counters of `keys` on `sql_day`, locking them `FOR UPDATE`
/// where the backend has row locks.
///
/// On MySQL the read is pinned to the primary key: point lookups on it lock
/// only the counter rows, where a scan of the `utc_day` index would also
/// lock that day's other counters and the gaps between them.
fn lock_quota_rows(backend: DbBackend, sql_day: i64, keys: Vec<String>) -> SelectStatement {
    use tinycloud_core::sea_orm::sea_query::extension::mysql::{
        IndexHintScope, MySqlSelectStatementExt as _,
    };
    let mut select = Query::select();
    select
        .column(compute_quota_daily::Column::QuotaKey)
        .column(compute_quota_daily::Column::Used)
        .from(compute_quota_daily::Entity)
        .and_where(compute_quota_daily::Column::UtcDay.eq(sql_day))
        .and_where(compute_quota_daily::Column::QuotaKey.is_in(keys))
        .order_by(compute_quota_daily::Column::QuotaKey, Order::Asc);
    if backend == DbBackend::MySql {
        select.force_index(Alias::new("PRIMARY"), IndexHintScope::All);
    }
    if matches!(backend, DbBackend::Postgres | DbBackend::MySql) {
        select.lock_exclusive();
    }
    select
}

/// Pinned issuer verifier backed by the node's validated [`IssuerSet`].
#[derive(Clone, Debug)]
pub struct NodeIssuerVerifier(pub Arc<IssuerSet>);

impl PinnedIssuerVerifier for NodeIssuerVerifier {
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
            .0
            .resolve_pinned_issuer(issuer_did, kid)
            .ok_or_else(|| {
                CredentialBindingError::Refused("unknown pinned issuer or kid".into())
            })?;
        if !entry.admits(vct, profile) {
            return Err(CredentialBindingError::Refused(
                "issuer key does not authorize this credential type and profile".into(),
            ));
        }
        let now = OffsetDateTime::from_unix_timestamp(now_secs)
            .map_err(|_| CredentialBindingError::Refused("timestamp out of range".into()))?;
        let iat = OffsetDateTime::from_unix_timestamp(iat_secs)
            .map_err(|_| CredentialBindingError::Refused("credential iat out of range".into()))?;
        entry.check_now(now).map_err(|_| {
            CredentialBindingError::Refused("issuer key outside validity window".into())
        })?;
        entry.check_issued_at(iat).map_err(|_| {
            CredentialBindingError::Refused("issuer key retired or not valid at iat".into())
        })?;
        Ok(entry.public_key)
    }
}

pub const COMPUTE_RECEIPT_HKDF_SALT: &[u8] = b"tinycloud/compute/receipt/v1/salt";
pub const COMPUTE_RECEIPT_HKDF_INFO: &[u8] = b"tinycloud/compute/receipt/v1/ed25519";

/// Ed25519 node signer for `ComputeReceipt/v1`, derived with its own HKDF label
/// distinct from HTTP response signing (`tinycloud/node/identity`).
#[derive(Clone)]
pub struct NodeComputeSigner {
    seed: Zeroizing<[u8; 32]>,
    node_did: String,
}

impl NodeComputeSigner {
    pub fn new(seed: [u8; 32], node_did: String) -> Self {
        Self {
            seed: Zeroizing::new(seed),
            node_did,
        }
    }

    pub fn derive_from_root(root_secret: &[u8], node_did: String) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(COMPUTE_RECEIPT_HKDF_SALT), root_secret);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(COMPUTE_RECEIPT_HKDF_INFO, &mut *okm)
            .expect("32-byte HKDF output");
        Self {
            seed: okm,
            node_did,
        }
    }

    pub fn node_did(&self) -> &str {
        &self.node_did
    }

    pub fn receipt_signer_did(&self) -> String {
        ed25519_did_key_from_bytes(&self.verifying_key().to_bytes()).expect("32-byte Ed25519 key")
    }

    pub fn receipt_public_key_b64u(&self) -> String {
        encode_config(self.verifying_key().to_bytes(), URL_SAFE_NO_PAD)
    }

    pub fn sign_receipt(
        &self,
        receipt: ComputeReceipt,
    ) -> Result<SignedComputeReceipt, ReceiptError> {
        let signing_key = SigningKey::from_bytes(&self.seed);
        SignedComputeReceipt::sign(receipt, &signing_key)
    }

    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        SigningKey::from_bytes(&self.seed).verifying_key()
    }
}

enum SignerRpc {
    HolderDidKey {
        reply: tokio::sync::oneshot::Sender<Result<String, CredentialBindingError>>,
    },
    QuotaConsume {
        space: String,
        binding_id: String,
        max_invocations: u64,
        reply: tokio::sync::oneshot::Sender<Result<(), CredentialBindingError>>,
    },
    SignKbJwt {
        expected_did_key: String,
        audience: String,
        nonce: String,
        sd_hash: String,
        reply: tokio::sync::oneshot::Sender<Result<String, CredentialBindingError>>,
    },
}

struct NodeQuotaBridge {
    tx: tokio::sync::mpsc::UnboundedSender<SignerRpc>,
}

impl CredentialInvocationQuota for NodeQuotaBridge {
    fn consume(
        &self,
        space: &str,
        binding_id: &str,
        _invoker_did: &str,
        max_invocations: u64,
    ) -> Result<(), CredentialBindingError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(SignerRpc::QuotaConsume {
                space: space.to_string(),
                binding_id: binding_id.to_string(),
                max_invocations,
                reply: reply_tx,
            })
            .map_err(|_| CredentialBindingError::Refused("quota bridge closed".into()))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| CredentialBindingError::Refused("quota response dropped".into()))?
    }
}

struct NodeHostKbJwtSigner {
    tx: tokio::sync::mpsc::UnboundedSender<SignerRpc>,
}

impl HostKbJwtSigner for NodeHostKbJwtSigner {
    fn holder_did_key(
        &self,
        _space: &str,
        _invoker_did: &str,
    ) -> Result<String, CredentialBindingError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(SignerRpc::HolderDidKey { reply: reply_tx })
            .map_err(|_| CredentialBindingError::Refused("signing bridge closed".into()))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| CredentialBindingError::Refused("signing response dropped".into()))?
    }

    fn sign_kb_jwt(
        &self,
        _space: &str,
        _invoker_did: &str,
        expected_did_key: &str,
        audience: &str,
        nonce: &str,
        sd_hash: &str,
        _iat_secs: i64,
    ) -> Result<String, CredentialBindingError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(SignerRpc::SignKbJwt {
                expected_did_key: expected_did_key.to_string(),
                audience: audience.to_string(),
                nonce: nonce.to_string(),
                sd_hash: sd_hash.to_string(),
                reply: reply_tx,
            })
            .map_err(|_| CredentialBindingError::Refused("signing bridge closed".into()))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| CredentialBindingError::Refused("signing response dropped".into()))?
    }
}

/// Evaluates `D2CredentialBinding` against the node's pinned [`IssuerSet`],
/// durable [`SigningQuotaStore`], and [`SigningService`] without requiring a
/// multi-threaded Tokio runtime.
#[allow(clippy::too_many_arguments)]
pub async fn present_credential_with_signing_service(
    signing_service: &SigningService,
    quota_store: &SigningQuotaStore,
    issuers: Arc<IssuerSet>,
    policy: CredentialBindingPolicy,
    witness_audiences: Vec<String>,
    owner_did: String,
    key_path: String,
    request: HolderBindingRequest,
) -> Result<HolderBinding, CredentialBindingError> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let signer = NodeHostKbJwtSigner { tx: tx.clone() };
    let quota = Arc::new(NodeQuotaBridge { tx });
    let binding = D2CredentialBinding::with_quota(
        policy,
        NodeIssuerVerifier(issuers),
        signer,
        witness_audiences,
        quota,
    )?;

    let mut handle = tokio::task::spawn_blocking(move || binding.holder_binding(&request));
    loop {
        tokio::select! {
            res = &mut handle => {
                return res.map_err(|e| CredentialBindingError::Refused(format!("credential binding task failed: {e}")))?;
            }
            msg = rx.recv() => {
                let Some(rpc) = msg else { continue };
                match rpc {
                    SignerRpc::HolderDidKey { reply } => {
                        let out = match signing_service.describe_key(&owner_did, &key_path).await {
                            Ok(Some(desc)) if desc.state == KEY_STATE_ACTIVE => Ok(desc.holder_did),
                            Ok(Some(_)) => Err(CredentialBindingError::Refused("signing key is blocked or deleted".into())),
                            Ok(None) => Err(CredentialBindingError::Refused("signing key not found".into())),
                            Err(e) => Err(CredentialBindingError::Refused(e.to_string())),
                        };
                        let _ = reply.send(out);
                    }
                    SignerRpc::QuotaConsume {
                        space,
                        binding_id,
                        max_invocations,
                        reply,
                    } => {
                        let now_secs = OffsetDateTime::now_utc().unix_timestamp();
                        let charges = vec![QuotaCharge {
                            quota_key: format!("binding:{space}:{binding_id}"),
                            max_invocations,
                            expires_at_unix: None,
                        }];
                        let out = quota_store
                            .consume_all(&owner_did, &charges, now_secs)
                            .await
                            .map_err(|e| CredentialBindingError::Refused(e.to_string()));
                        let _ = reply.send(out);
                    }
                    SignerRpc::SignKbJwt {
                        expected_did_key,
                        audience,
                        nonce,
                        sd_hash,
                        reply,
                    } => {
                        let out = match signing_service
                            .sign_kb_jwt(&owner_did, &key_path, &audience, &nonce, &sd_hash)
                            .await
                        {
                            Ok(signed) if signed.holder_did == expected_did_key => Ok(signed.kb_jwt),
                            Ok(_) => Err(CredentialBindingError::Refused("signing key did:key mismatch".into())),
                            Err(e) => Err(CredentialBindingError::Refused(e.to_string())),
                        };
                        let _ = reply.send(out);
                    }
                }
            }
        }
    }
}

/// Verifies an incoming SD-JWT without `kb+jwt` against the pinned [`IssuerSet`] and active holder key.
#[allow(clippy::too_many_arguments)]
pub async fn verify_sd_jwt_with_signing_service(
    issuers: Arc<IssuerSet>,
    policy: CredentialBindingPolicy,
    expected_holder_did: String,
    sd_jwt_without_kb: String,
    target_disclosures: BTreeSet<String>,
    selection_mode: DisclosureSelectionMode,
    now_secs: i64,
    ttl_secs: Option<u64>,
) -> Result<VerifiedSdJwtWithoutKb, CredentialBindingError> {
    tokio::task::spawn_blocking(move || {
        tinycloud_compute::credential::verify_sd_jwt_without_kb(
            &sd_jwt_without_kb,
            &policy,
            &NodeIssuerVerifier(issuers),
            &expected_holder_did,
            &target_disclosures,
            selection_mode,
            now_secs,
            ttl_secs,
        )
    })
    .await
    .map_err(|e| {
        CredentialBindingError::Refused(format!("credential verification task failed: {e}"))
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tinycloud_core::events::TinyCloudDelegation;

    #[test]
    fn worker_dispatch_needs_the_exact_first_argument() {
        let args: Vec<OsString> = ["compute-worker", "--network-isolation", "required"]
            .into_iter()
            .map(OsString::from)
            .collect();
        assert_eq!(worker_args(&args).map(<[_]>::len), Some(2));
        assert!(worker_args(&[]).is_none());
        assert!(worker_args(&[OsString::from("serve")]).is_none());
        assert!(worker_args(&[OsString::from("--compute-worker")]).is_none());
        assert!(
            worker_args(&[OsString::from("serve"), OsString::from("compute-worker")]).is_none()
        );
    }

    #[test]
    fn worker_policy_follows_profile_defaults() {
        let hosted = ComputeConfig::default();
        assert_eq!(
            worker_command_args(&hosted),
            ["compute-worker", "--network-isolation", "required"]
        );
        let local = ComputeConfig {
            profile: NodeProfile::Local,
            ..ComputeConfig::default()
        };
        assert_eq!(
            worker_command_args(&local),
            ["compute-worker", "--network-isolation", "best-effort"]
        );
        let pinned = ComputeConfig {
            profile: NodeProfile::Local,
            network_isolation: Some(NetworkIsolation::Required),
            ..ComputeConfig::default()
        };
        assert_eq!(worker_command_args(&pinned)[2], "required");
    }

    #[test]
    fn startup_refuses_inconsistent_local_ceilings() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::default();
        config.compute.enabled = true;
        config.compute.signing_deletion_ledger_path =
            Some(dir.path().join("signing-deletions.jsonl"));
        config.compute.profile = NodeProfile::Local;
        assert!(crate::resolve_runtime_config(&config).is_ok());
        config.compute.local.max_duration_ms = Some(0);
        let error = crate::resolve_runtime_config(&config).unwrap_err();
        assert!(error.to_string().starts_with("compute: "), "{error}");
        // Hosted ceilings are fixed, so `[compute.local]` is not read there.
        config.compute.profile = NodeProfile::Hosted;
        assert!(crate::resolve_runtime_config(&config).is_ok());
    }

    #[test]
    fn startup_requires_signing_deletion_ledger_when_compute_enabled() {
        let mut config = crate::config::Config::default();
        config.compute.enabled = true;
        config.compute.signing_deletion_ledger_path = None;
        let error = crate::resolve_runtime_config(&config).unwrap_err();
        assert!(
            error.to_string().contains("signing_deletion_ledger_path"),
            "{error}"
        );
    }

    /// Compute on MySQL starts: admission locks its counters `FOR UPDATE`
    /// (see `mysql_concurrent_admissions_admit_exactly_the_limit`).
    #[test]
    fn startup_accepts_compute_on_mysql() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::default();
        config.compute.signing_deletion_ledger_path =
            Some(dir.path().join("signing-deletions.jsonl"));
        config.storage.database = Some("mysql://localhost/unused".into());
        config.compute.enabled = true;
        for profile in [NodeProfile::Local, NodeProfile::Hosted] {
            config.compute.profile = profile;
            crate::resolve_runtime_config(&config).unwrap();
        }
    }

    /// Compute and replication run together: a node with both on passes the
    /// startup checks, as it does with either alone.
    #[test]
    fn startup_accepts_compute_with_replication() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::default();
        config.compute.signing_deletion_ledger_path =
            Some(dir.path().join("signing-deletions.jsonl"));
        config.compute.profile = NodeProfile::Local;
        config.replication.enabled = true;
        assert!(crate::resolve_runtime_config(&config).is_ok());
        config.compute.enabled = true;
        let resolved = crate::resolve_runtime_config(&config).unwrap();
        assert!(resolved.compute.enabled);
        assert!(resolved.replication.enabled);
        config.replication.enabled = false;
        assert!(crate::resolve_runtime_config(&config).is_ok());
    }

    /// A quota service answering one request with `body`.
    async fn quota_service(body: &'static str) -> String {
        use tokio::io::AsyncWriteExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        url
    }

    fn hosted_service() -> ComputeService {
        let config = ComputeConfig {
            enabled: true,
            profile: NodeProfile::Hosted,
            ..ComputeConfig::default()
        };
        ComputeService::new(
            config,
            tinycloud_core::keys::StaticSecret::new(vec![5; 32]).unwrap(),
        )
        .unwrap()
    }

    fn quota_space() -> SpaceId {
        "tinycloud:pkh:eip155:1:0x7BD63AA37326a64d458559F44432103e3d6eEDE9:compute"
            .parse()
            .unwrap()
    }

    #[tokio::test]
    async fn hosted_limits_fetch_the_plan_on_a_cold_cache() {
        let url = quota_service(
            r#"{"storage_limit_bytes":500,"total_used":1,"account_limit_bytes":10,"plan":"paid"}"#,
        )
        .await;
        let cache = QuotaCache::new(None, Some(url));
        let limits = hosted_service()
            .limits_for_space(&quota_space(), &cache)
            .await
            .unwrap();
        assert_eq!(limits, ComputeLimits::PAID);
    }

    #[tokio::test]
    async fn hosted_limits_are_free_for_an_empty_or_unknown_plan() {
        for body in [
            r#"{"storage_limit_bytes":500,"total_used":1,"account_limit_bytes":10,"plan":""}"#,
            r#"{"storage_limit_bytes":500,"total_used":1,"account_limit_bytes":10,"plan":"enterprise"}"#,
            r#"{"storage_limit_bytes":500,"total_used":1,"account_limit_bytes":10,"plan":"PAID"}"#,
            r#"{"storage_limit_bytes":500,"total_used":1,"account_limit_bytes":10}"#,
        ] {
            let cache = QuotaCache::new(None, Some(quota_service(body).await));
            let limits = hosted_service()
                .limits_for_space(&quota_space(), &cache)
                .await
                .unwrap();
            assert_eq!(limits, ComputeLimits::FREE, "plan in {body}");
        }
        let unconfigured = QuotaCache::new(None, None);
        assert_eq!(
            hosted_service()
                .limits_for_space(&quota_space(), &unconfigured)
                .await
                .unwrap(),
            ComputeLimits::FREE
        );
    }

    #[test]
    fn compute_section_parses_from_toml() {
        use rocket::figment::providers::Format as _;
        let config: crate::config::Config = rocket::figment::Figment::new()
            .merge(rocket::figment::providers::Serialized::defaults(
                crate::config::Config::default(),
            ))
            .merge(rocket::figment::providers::Toml::string(
                "[compute]\nenabled = true\nprofile = \"local\"\nexecution_tier = \"pulley\"\n\
                 [compute.local]\ndaily_calls = 50\n",
            ))
            .extract()
            .unwrap();
        assert!(config.compute.enabled);
        assert_eq!(
            config.compute.effective_execution_tier(),
            ExecutionTier::Pulley
        );
        assert_eq!(config.compute.local.daily_calls, Some(50));
        assert_eq!(
            config.compute.effective_network_isolation(),
            NetworkIsolation::BestEffort
        );
    }

    #[test]
    fn info_is_omitted_until_enabled() {
        assert_eq!(info(&ComputeConfig::default()), None);
        let hosted = info(&ComputeConfig {
            enabled: true,
            ..ComputeConfig::default()
        })
        .unwrap();
        assert_eq!(hosted.execution_tier, ExecutionTier::Cranelift);
        assert_eq!(hosted.credential_binding, "sd-jwt-kb-v1");
        assert_eq!(hosted.tiers, vec![ComputeLimits::FREE, ComputeLimits::PAID]);
        let json = serde_json::to_value(&hosted).unwrap();
        assert_eq!(json["profile"], "hosted");
        assert_eq!(json["executionTier"], "cranelift");
        assert_eq!(json["credentialBinding"], "sd-jwt-kb-v1");
        assert_eq!(json["networkIsolation"], "required");
        assert_eq!(json["tiers"][0]["maxDurationMs"], 100);

        let local = info(&ComputeConfig {
            enabled: true,
            profile: NodeProfile::Local,
            ..ComputeConfig::default()
        })
        .unwrap();
        assert_eq!(local.tiers.len(), 1);
        assert_eq!(local.network_isolation, NetworkIsolation::BestEffort);
    }

    #[test]
    fn space_alias_has_expected_opaque_format() {
        let a = ComputeService::generate_space_alias();
        let b = ComputeService::generate_space_alias();
        assert!(a.starts_with("ca_") && a.len() == 35, "{a}");
        assert!(b.starts_with("ca_") && b.len() == 35, "{b}");
        assert_ne!(a, b);
    }

    #[test]
    fn compute_receipt_sign_and_verify_detects_tampering() {
        let secret = tinycloud_core::keys::StaticSecret::new(vec![42; 32]).unwrap();
        let node_did = secret.node_did();
        let service = ComputeService::new(ComputeConfig::default(), secret).unwrap();
        let unsigned = json!({
            "schema": COMPUTE_RECEIPT_SCHEMA,
            "space": "ca_0123456789abcdef0123456789abcdef",
            "bindingId": "geofence.v1",
            "functionCid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            "outputSchemaHashHex": "00",
            "inputDigestHex": "11",
            "outputDigestHex": "22",
            "invokedAt": "2026-12-17T00:00:00Z",
            "nodeDid": node_did,
        });
        let signed = service.sign_receipt(unsigned).unwrap();
        ComputeService::verify_receipt(&signed, &node_did).unwrap();

        let mut tampered = signed.clone();
        tampered["outputDigestHex"] = json!("33");
        assert!(ComputeService::verify_receipt(&tampered, &node_did).is_err());
    }

    #[test]
    fn is_compute_binding_root_detects_profile_fact() {
        fn make_test_ucan(facts: Option<Vec<Value>>) -> Delegation {
            let secret = tinycloud_core::keys::StaticSecret::new(vec![7; 32]).unwrap();
            let did = secret.node_did();
            let pk = tinycloud_auth::share_email_evidence::did_key_public_key(&did).unwrap();
            let x = base64::encode_config(pk, base64::URL_SAFE_NO_PAD);
            let header = json!({
                "alg": "EdDSA",
                "jwk": { "alg": "EdDSA", "crv": "Ed25519", "kty": "OKP", "x": x },
                "typ": "JWT",
                "ucv": "0.10.0",
            });
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let resource = format!(
                "tinycloud:key:{}:default/kv/public",
                did.strip_prefix("did:key:").unwrap()
            );
            let mut att = serde_json::Map::new();
            att.insert(resource, json!({ "tinycloud.kv/get": [{}] }));
            let mut payload = json!({
                "att": att,
                "aud": did,
                "exp": now + 60,
                "iss": did,
                "nbf": now - 10,
                "prf": [],
            });
            if let Some(f) = facts {
                payload["fct"] = Value::Array(f);
            }
            let h = base64::encode_config(
                serde_json::to_vec(&header).unwrap(),
                base64::URL_SAFE_NO_PAD,
            );
            let p = base64::encode_config(
                serde_json::to_vec(&payload).unwrap(),
                base64::URL_SAFE_NO_PAD,
            );
            let signing_input = format!("{h}.{p}");
            let sig = secret
                .node_keypair()
                .sign(signing_input.as_bytes())
                .unwrap();
            let s = base64::encode_config(sig, base64::URL_SAFE_NO_PAD);
            let jwt = format!("{signing_input}.{s}");
            Delegation::from_header_ser::<TinyCloudDelegation>(&jwt).unwrap()
        }

        let root_del = make_test_ucan(Some(vec![json!({
            COMPUTE_ROOT_PROFILE_FACT_KEY: { "profile": COMPUTE_BINDING_ROOT_PROFILE }
        })]));
        assert!(is_compute_binding_root(&root_del.0));

        let normal_del = make_test_ucan(None);
        assert!(!is_compute_binding_root(&normal_del.0));
    }

    #[test]
    fn precompiled_artifact_mac_verifies_metadata_and_bytes() {
        let secret = tinycloud_core::keys::StaticSecret::new(vec![99; 32]).unwrap();
        let service = ComputeService::new(ComputeConfig::default(), secret).unwrap();
        let space = "tinycloud:key:z6Mktest:default";
        let cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let bytes = b"compiled-wasm-module".to_vec();
        let ver = ComputeService::precompiled_wasmtime_version().to_owned();
        let triple = ComputeService::precompiled_target_triple().to_owned();
        let mac = service
            .mac_precompiled_artifact(space, cid, &ver, &triple, "cranelift", &bytes)
            .to_vec();
        let row = compute_artifact::Model {
            space_id: space.to_owned(),
            function_cid: cid.to_owned(),
            wasm_bytes: b"wasm".to_vec(),
            precompiled_tier: "cranelift".to_owned(),
            precompiled_wasmtime_version: ver,
            precompiled_target_triple: triple,
            precompiled_bytes: bytes,
            precompiled_mac: mac,
            size_bytes: 4,
            precompiled_size_bytes: 20,
            created_at: "2026-12-17T00:00:00Z".to_owned(),
        };
        assert!(service.verify_precompiled_artifact(&row, "cranelift"));
        assert!(!service.verify_precompiled_artifact(&row, "pulley"));

        let mut tampered_bytes = row.clone();
        tampered_bytes.precompiled_bytes[0] ^= 0xff;
        assert!(!service.verify_precompiled_artifact(&tampered_bytes, "cranelift"));

        let mut wrong_ver = row.clone();
        wrong_ver.precompiled_wasmtime_version = "50.0.0".to_owned();
        assert!(!service.verify_precompiled_artifact(&wrong_ver, "cranelift"));

        let mut wrong_triple = row.clone();
        wrong_triple.precompiled_target_triple = "aarch64-unknown-linux-gnu".to_owned();
        assert!(!service.verify_precompiled_artifact(&wrong_triple, "cranelift"));

        let mut wrong_mac = row;
        wrong_mac.precompiled_mac[0] ^= 0x01;
        assert!(!service.verify_precompiled_artifact(&wrong_mac, "cranelift"));
    }

    #[tokio::test]
    async fn refuse_binding_root_proofs_checks_non_raw_codec_and_delegation_facts() {
        use tinycloud_core::migrations::Migrator;
        use tinycloud_core::models::{actor, delegation};
        use tinycloud_core::sea_orm::{ActiveModelTrait, ActiveValue::Set, Database};
        use tinycloud_core::sea_orm_migration::MigratorTrait;

        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();

        let secret = tinycloud_core::keys::StaticSecret::new(vec![17; 32]).unwrap();
        let did = secret.node_did();
        let pk = tinycloud_auth::share_email_evidence::did_key_public_key(&did).unwrap();
        let x = base64::encode_config(pk, base64::URL_SAFE_NO_PAD);
        let header = json!({
            "alg": "EdDSA",
            "jwk": { "alg": "EdDSA", "crv": "Ed25519", "kty": "OKP", "x": x },
            "typ": "JWT",
            "ucv": "0.10.0",
        });
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let resource = format!(
            "tinycloud:key:{}:default/kv/public",
            did.strip_prefix("did:key:").unwrap()
        );
        let mut att = serde_json::Map::new();
        att.insert(resource, json!({ "tinycloud.kv/get": [{}] }));
        let payload = json!({
            "att": att,
            "aud": did,
            "exp": now + 60,
            "iss": did,
            "nbf": now - 10,
            "prf": [],
            "fct": [{ COMPUTE_ROOT_PROFILE_FACT_KEY: { "profile": COMPUTE_BINDING_ROOT_PROFILE } }],
        });
        let h = base64::encode_config(
            serde_json::to_vec(&header).unwrap(),
            base64::URL_SAFE_NO_PAD,
        );
        let p = base64::encode_config(
            serde_json::to_vec(&payload).unwrap(),
            base64::URL_SAFE_NO_PAD,
        );
        let signing_input = format!("{h}.{p}");
        let sig = secret
            .node_keypair()
            .sign(signing_input.as_bytes())
            .unwrap();
        let jwt = format!(
            "{signing_input}.{}",
            base64::encode_config(sig, base64::URL_SAFE_NO_PAD)
        );
        let root_del = Delegation::from_header_ser::<TinyCloudDelegation>(&jwt).unwrap();
        let hash = root_del.content_hash();

        actor::ActiveModel {
            id: Set(did.clone()),
        }
        .insert(&db)
        .await
        .unwrap();
        delegation::ActiveModel {
            id: Set(hash),
            delegator: Set(did.clone()),
            delegatee: Set(did),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(jwt.into_bytes()),
            serialization_format: Set(0),
            first_seen_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        // Even with NO compute_binding_root row and a non-0x55 (dag-cbor 0x71) CID,
        // delegation fact/serialization fallback refuses the proof.
        let non_raw_cid = hash.to_cid(0x71);
        let err = refuse_binding_root_proofs(&db, &[non_raw_cid], None)
            .await
            .unwrap_err();
        assert_eq!(err.0, Status::Unauthorized);
        assert_eq!(err.1, "compute-authority-root-non-transferable");
    }

    #[tokio::test]
    async fn end_to_end_present_and_receipt_with_signing_service_and_issuer_set() {
        use base64::{encode_config, URL_SAFE_NO_PAD};
        use ed25519_dalek::{Signature, Signer as _, Verifier as _};
        use sha2::{Digest, Sha256};
        use tinycloud_compute::receipt::MemorySpaceAliasStore;
        use tinycloud_compute::{ComputeReceipt, SdJwtPresentationRequest, SpaceAliasStore as _};
        use tinycloud_core::encryption::ColumnEncryption;
        use tinycloud_core::migrations::Migrator;
        use tinycloud_core::sea_orm::{ConnectOptions, Database};
        use tinycloud_core::sea_orm_migration::MigratorTrait;
        use tinycloud_core::RecoveringConnection;

        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let conn = RecoveringConnection::new(db);
        let signing_service = SigningService::new(
            conn.clone(),
            ColumnEncryption::for_signing_keys([0x44u8; 32]),
            "did:key:z6MkNodeTest".to_string(),
            vec![],
            None,
        );
        let quota_store = SigningQuotaStore::new(conn);
        let owner = "did:pkh:eip155:1:0x1111111111111111111111111111111111111111";
        let key_path = "apps/demo/email";
        let desc = signing_service
            .create_key(owner, key_path, None, None)
            .await
            .unwrap();

        let issuer_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let issuer_pk_b64 = encode_config(issuer_key.verifying_key().to_bytes(), URL_SAFE_NO_PAD);
        let mut issuers_cfg = vec![crate::issuer_set::CredentialIssuerConfig {
            issuer_did: "did:web:issuer.credentials.org".into(),
            kid: "did:web:issuer.credentials.org#k1".into(),
            alg: "EdDSA".into(),
            public_key: issuer_pk_b64,
            vcts: vec!["opencredentials.email/v1".into()],
            profiles: vec![crate::issuer_set::EMAIL_KEY_HELD_PROFILE.into()],
            not_before: "2020-01-01T00:00:00Z".into(),
            retired_at: None,
            not_after: None,
        }];
        let issuers = Arc::new(IssuerSet::load(&issuers_cfg.split_off(0)).unwrap());

        let holder_pk =
            tinycloud_auth::share_email_evidence::did_key_public_key(&desc.holder_did).unwrap();
        let now_secs = time::OffsetDateTime::now_utc().unix_timestamp();
        let exp_secs = now_secs + 3600;
        let disc_email = encode_config(
            serde_json::to_vec(&serde_json::json!(["s1", "email", "alice@tinycloud.xyz"])).unwrap(),
            URL_SAFE_NO_PAD,
        );
        let disc_dom = encode_config(
            serde_json::to_vec(&serde_json::json!(["s2", "emailDomain", "tinycloud.xyz"])).unwrap(),
            URL_SAFE_NO_PAD,
        );
        let d1 = encode_config(Sha256::digest(disc_email.as_bytes()), URL_SAFE_NO_PAD);
        let d2 = encode_config(Sha256::digest(disc_dom.as_bytes()), URL_SAFE_NO_PAD);
        let hdr = encode_config(
            serde_json::to_vec(&serde_json::json!({
                "alg": "EdDSA",
                "typ": "vc+sd-jwt",
                "kid": "did:web:issuer.credentials.org#k1",
            }))
            .unwrap(),
            URL_SAFE_NO_PAD,
        );
        let pay = encode_config(
            serde_json::to_vec(&serde_json::json!({
                "iss": "did:web:issuer.credentials.org",
                "vct": "opencredentials.email/v1",
                "profile": crate::issuer_set::EMAIL_KEY_HELD_PROFILE,
                "profileVersion": 1,
                "sub": desc.holder_did,
                "holderBinding": {
                    "did": desc.holder_did,
                    "signingDomain": "tinycloud.credentials/key-binding/v1",
                },
                "status": { "method": "none" },
                "iat": now_secs,
                "nbf": now_secs,
                "exp": exp_secs,
                "cnf": {
                    "jwk": {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": encode_config(holder_pk, URL_SAFE_NO_PAD),
                    }
                },
                "_sd_alg": "sha-256",
                "_sd": [d1, d2],
            }))
            .unwrap(),
            URL_SAFE_NO_PAD,
        );
        let signing_input = format!("{hdr}.{pay}");
        let sig = issuer_key.sign(signing_input.as_bytes());
        let sd_jwt = format!(
            "{signing_input}.{}~{disc_email}~{disc_dom}~",
            encode_config(sig.to_bytes(), URL_SAFE_NO_PAD)
        );

        let policy = CredentialBindingPolicy {
            allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            allowed_audiences: ["https://app.example".to_string()].into_iter().collect(),
            credential_profile: crate::issuer_set::EMAIL_KEY_HELD_PROFILE.to_string(),
            credential_type: "opencredentials.email/v1".to_string(),
            max_ttl_seconds: 120,
            max_invocations: 1,
        };

        let aliases = MemorySpaceAliasStore::new();
        let space_alias = aliases
            .get_or_create_alias(
                "0x1111111111111111111111111111111111111111",
                "did:web:app.example",
            )
            .unwrap();
        let pres = SdJwtPresentationRequest {
            sd_jwt: sd_jwt.clone(),
            audience: "https://app.example".into(),
            nonce: "nonce-e2e-1".into(),
            requested_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            ttl_secs: Some(60),
            session_capabilities: vec![],
        };

        let bound = present_credential_with_signing_service(
            &signing_service,
            &quota_store,
            Arc::clone(&issuers),
            policy.clone(),
            vec![],
            owner.to_string(),
            key_path.to_string(),
            HolderBindingRequest {
                invoker_did: "did:key:z6MkSession".into(),
                space: space_alias.as_str().to_string(),
                binding_id: "verify.email".into(),
                presentation: serde_json::to_vec(&pres).unwrap(),
            },
        )
        .await
        .unwrap();

        let claims: serde_json::Value = serde_json::from_slice(&bound.claims_json).unwrap();
        assert_eq!(claims["emailDomain"], "tinycloud.xyz");
        assert!(claims.get("email").is_none());
        let jwt = bound.presentation_jwt.unwrap();
        let jwt_parts: Vec<&str> = jwt.split('~').collect();
        assert_eq!(jwt_parts.len(), 3);
        let holder_vk = ed25519_dalek::VerifyingKey::from_bytes(&holder_pk).unwrap();
        let kb_parts: Vec<&str> = jwt_parts[2].split('.').collect();
        let kb_input = format!("{}.{}", kb_parts[0], kb_parts[1]);
        let kb_sig = base64::decode_config(kb_parts[2], URL_SAFE_NO_PAD).unwrap();
        let kb_arr: [u8; 64] = kb_sig.try_into().unwrap();
        holder_vk
            .verify(kb_input.as_bytes(), &Signature::from_bytes(&kb_arr))
            .unwrap();

        assert!(present_credential_with_signing_service(
            &signing_service,
            &quota_store,
            Arc::clone(&issuers),
            policy.clone(),
            vec![],
            owner.to_string(),
            key_path.to_string(),
            HolderBindingRequest {
                invoker_did: "did:key:z6MkSession2".into(),
                space: space_alias.as_str().to_string(),
                binding_id: "verify.email".into(),
                presentation: serde_json::to_vec(&pres).unwrap(),
            },
        )
        .await
        .is_err());

        let node_signer = NodeComputeSigner::derive_from_root(
            b"test-node-root-secret-material-32!",
            "did:key:z6MkNodeTest".into(),
        );
        assert_ne!(node_signer.receipt_signer_did(), node_signer.node_did());
        let receipt = node_signer
            .sign_receipt(
                ComputeReceipt::new(
                    space_alias.clone(),
                    "verify.email".into(),
                    "bafkreicidf1".into(),
                    "abc123".into(),
                    now_secs,
                    node_signer.node_did().to_string(),
                    node_signer.receipt_signer_did(),
                    "nonce-e2e-1".into(),
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            receipt.domain,
            tinycloud_compute::COMPUTE_RECEIPT_SIGNING_DOMAIN
        );
        receipt.verify(&node_signer.verifying_key()).unwrap();
        let receipt_json = serde_json::to_string(&receipt).unwrap();
        assert!(!receipt_json.contains("0x1111"));

        let mut witness_pres = pres;
        witness_pres.audience = "https://witness.credentials.org".into();
        assert!(present_credential_with_signing_service(
            &signing_service,
            &quota_store,
            issuers,
            policy,
            vec![],
            owner.to_string(),
            key_path.to_string(),
            HolderBindingRequest {
                invoker_did: "did:key:z6MkSession".into(),
                space: space_alias.as_str().to_string(),
                binding_id: "verify.email".into(),
                presentation: serde_json::to_vec(&witness_pres).unwrap(),
            },
        )
        .await
        .is_err());
    }

    #[test]
    fn quota_statements_render_for_every_backend() {
        let key = QuotaKey::space("tinycloud:key:z:compute");
        let keys = vec!["a".to_owned(), "b".to_owned()];
        let insert = |backend: DbBackend| {
            backend
                .build(&ensure_quota_row(&key, 7, "tinycloud:key:z:compute"))
                .sql
        };
        let select = |backend: DbBackend| {
            backend
                .build(&lock_quota_rows(backend, 7, keys.clone()))
                .sql
        };

        // MySQL has no `ON CONFLICT ... DO NOTHING`, and sea-query's bare
        // `do_nothing()` renders the invalid `ON DUPLICATE KEY IGNORE`.
        let mysql = insert(DbBackend::MySql);
        assert_eq!(
            mysql,
            "INSERT INTO `compute_quota_daily` (`quota_key`, `utc_day`, `space_id`, `used`) \
             VALUES (?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE `quota_key` = `quota_key`, `utc_day` = `utc_day`"
        );
        assert!(!mysql.contains("IGNORE"), "{mysql}");
        for backend in [DbBackend::Postgres, DbBackend::Sqlite] {
            let sql = insert(backend);
            assert!(
                sql.ends_with(r#"ON CONFLICT ("quota_key", "utc_day") DO NOTHING"#),
                "{backend:?}: {sql}"
            );
        }

        assert_eq!(
            select(DbBackend::MySql),
            "SELECT `quota_key`, `used` FROM `compute_quota_daily` FORCE INDEX (`PRIMARY`) \
             WHERE `compute_quota_daily`.`utc_day` = ? AND `compute_quota_daily`.`quota_key` IN (?, ?) \
             ORDER BY `quota_key` ASC FOR UPDATE"
        );
        assert_eq!(
            select(DbBackend::Postgres),
            r#"SELECT "quota_key", "used" FROM "compute_quota_daily" WHERE "compute_quota_daily"."utc_day" = $1 AND "compute_quota_daily"."quota_key" IN ($2, $3) ORDER BY "quota_key" ASC FOR UPDATE"#
        );
        // SQLite has no row locks: admission holds the writer lock instead.
        let sqlite = select(DbBackend::Sqlite);
        assert!(!sqlite.contains("FOR UPDATE"), "{sqlite}");
        assert!(!sqlite.contains("INDEX"), "{sqlite}");
    }

    const QUOTA_SPACE: &str = "tinycloud:key:z6MkquotaTest:compute";
    const QUOTA_LIMIT: u64 = 5;

    fn quota_keys(caller: usize) -> Vec<(QuotaKey, DailyCallLimit)> {
        let mut keys = vec![
            (
                QuotaKey::space(QUOTA_SPACE),
                DailyCallLimit::Limited(QUOTA_LIMIT),
            ),
            (
                QuotaKey::binding(QUOTA_SPACE, "count.v1"),
                DailyCallLimit::Unlimited,
            ),
            (
                QuotaKey::principal(QUOTA_SPACE, "count.v1", &format!("did:key:caller{caller}")),
                DailyCallLimit::Unlimited,
            ),
        ];
        keys.sort_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));
        keys
    }

    /// Many admissions race for a space limit of [`QUOTA_LIMIT`]: exactly
    /// that many are counted, each counter moved once per admitted call, and
    /// a refused call counted nothing. `writer_lock` stands in for SQLite's
    /// writer lock, as `admit_call` takes it.
    async fn assert_concurrent_admissions_are_exact(
        db: tinycloud_core::sea_orm::DatabaseConnection,
        writer_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    ) {
        const CALLS: usize = 32;
        const DAY: i64 = 20_000;
        let mut tasks = Vec::new();
        for caller in 0..CALLS {
            let db = db.clone();
            let writer_lock = writer_lock.clone();
            tasks.push(tokio::spawn(async move {
                let keys = quota_keys(caller);
                let _guard = match &writer_lock {
                    Some(lock) => Some(lock.lock().await),
                    None => None,
                };
                let tx = db.begin().await.unwrap();
                let outcome = consume_daily_calls(&tx, QUOTA_SPACE, DAY, &keys)
                    .await
                    .unwrap();
                if outcome.is_none() {
                    tx.commit().await.unwrap();
                } else {
                    tx.rollback().await.unwrap();
                }
                outcome
            }));
        }
        let mut admitted = 0;
        for task in tasks {
            match task.await.unwrap() {
                None => admitted += 1,
                Some((key, limit)) => {
                    assert_eq!(key, QuotaKey::space(QUOTA_SPACE));
                    assert_eq!(limit, QUOTA_LIMIT);
                }
            }
        }
        assert_eq!(admitted, QUOTA_LIMIT as usize);

        let used = |rows: &[compute_quota_daily::Model], prefix: &str| -> i64 {
            rows.iter()
                .filter(|row| row.quota_key.starts_with(prefix))
                .map(|row| {
                    assert_eq!(row.utc_day, DAY);
                    assert_eq!(row.space_id, QUOTA_SPACE);
                    row.used
                })
                .sum()
        };
        let rows = compute_quota_daily::Entity::find().all(&db).await.unwrap();
        let limit = QUOTA_LIMIT as i64;
        assert_eq!(used(&rows, "space:"), limit);
        assert_eq!(used(&rows, "binding:"), limit);
        assert_eq!(used(&rows, "principal:"), limit);
        // A refused call rolled back: its new principal row is gone.
        assert_eq!(rows.len(), 2 + QUOTA_LIMIT as usize);

        // The next day starts from zero.
        let tx = db.begin().await.unwrap();
        assert_eq!(
            consume_daily_calls(&tx, QUOTA_SPACE, DAY + 1, &quota_keys(0))
                .await
                .unwrap(),
            None
        );
        tx.commit().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqlite_concurrent_admissions_admit_exactly_the_limit() {
        use tinycloud_core::sea_orm::{ConnectOptions, Database};
        use tinycloud_core::sea_orm_migration::MigratorTrait as _;
        let dir = tempfile::tempdir().unwrap();
        let mut options = ConnectOptions::new(format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("q.db").display()
        ));
        options.max_connections(4).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        tinycloud_core::migrations::Migrator::up(&db, None)
            .await
            .unwrap();
        assert_concurrent_admissions_are_exact(db, Some(Arc::new(tokio::sync::Mutex::new(()))))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_concurrent_admissions_admit_exactly_the_limit() {
        use tinycloud_core::sea_orm::{ConnectOptions, Database, Statement};
        use tinycloud_core::sea_orm_migration::MigratorTrait as _;
        let Some(url) = crate::test_support::postgres_test_url(
            "postgres_concurrent_admissions_admit_exactly_the_limit",
        ) else {
            return;
        };
        let schema = format!(
            "tc_compute_quota_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let admin = Database::connect(url.as_str()).await.unwrap();
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .unwrap();
        let mut options = ConnectOptions::new(url.clone());
        options
            .max_connections(8)
            .sqlx_logging(false)
            .set_schema_search_path(schema.clone());
        let db = Database::connect(options).await.unwrap();
        tinycloud_core::migrations::Migrator::up(&db, None)
            .await
            .unwrap();
        assert_concurrent_admissions_are_exact(db.clone(), None).await;
        db.close().await.unwrap();
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("DROP SCHEMA {schema} CASCADE"),
            ))
            .await
            .unwrap();
        admin.close().await.unwrap();
    }

    /// Not run in CI (no MySQL service): set `TINYCLOUD_TEST_MYSQL_URL` to a
    /// MySQL 8 database the test may create a throwaway database next to.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql_concurrent_admissions_admit_exactly_the_limit() {
        use tinycloud_core::sea_orm::{ConnectOptions, Database, Statement};
        let Ok(url) = std::env::var("TINYCLOUD_TEST_MYSQL_URL") else {
            eprintln!("skipping MySQL compute quota (TINYCLOUD_TEST_MYSQL_URL unset)");
            return;
        };
        let (prefix, _) = url.rsplit_once('/').expect("MySQL URL needs a database");
        let name = format!(
            "tc_compute_quota_{}_{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let admin = Database::connect(url.as_str()).await.unwrap();
        admin
            .execute(Statement::from_string(
                DbBackend::MySql,
                format!("CREATE DATABASE {name}"),
            ))
            .await
            .unwrap();
        let mut options = ConnectOptions::new(format!("{prefix}/{name}"));
        options.max_connections(8).sqlx_logging(false);
        let db = Database::connect(options).await.unwrap();
        // The full migrator does not run on MySQL; this is the table and
        // indexes `m20261217_000001_compute_phase2a` creates there.
        for ddl in [
            "CREATE TABLE compute_quota_daily (
                quota_key VARCHAR(255) NOT NULL, utc_day BIGINT NOT NULL,
                space_id VARCHAR(255) NOT NULL, used BIGINT NOT NULL,
                PRIMARY KEY (quota_key, utc_day))",
            "CREATE INDEX idx_compute_quota_daily_space ON compute_quota_daily (space_id)",
            "CREATE INDEX idx_compute_quota_daily_day ON compute_quota_daily (utc_day)",
        ] {
            db.execute(Statement::from_string(DbBackend::MySql, ddl))
                .await
                .unwrap();
        }
        assert_concurrent_admissions_are_exact(db.clone(), None).await;
        db.close().await.unwrap();
        admin
            .execute(Statement::from_string(
                DbBackend::MySql,
                format!("DROP DATABASE {name}"),
            ))
            .await
            .unwrap();
        admin.close().await.unwrap();
    }
}
