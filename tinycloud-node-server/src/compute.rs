//! Compute bindings on this node: the `[compute]` section, the
//! `compute-worker` subcommand, and the `/info` summary.
//!
//! Execution, admission, daily quotas and tier ceilings live in
//! `tinycloud-compute`. Each call runs in a fresh `tinycloud-node
//! compute-worker` process started by a [`WorkerSupervisor`].

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use hmac::{Hmac, Mac as _};
use rand::RngCore as _;
use rocket::http::Status;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tinycloud_auth::ipld_core::cid::Cid;
use tinycloud_auth::resource::SpaceId;
use tinycloud_compute::binding::{AdmittedBinding, NoTemplates, TemplateRegistry};
use tinycloud_compute::credential::{CredentialBinding, NoCredentialBinding};
use tinycloud_compute::limits::ComputeTier;
use tinycloud_compute::limits::DailyCallLimit;
use tinycloud_compute::quota::{QuotaKey, UtcDay};
use tinycloud_compute::routing::{ComputeRouting, GateDecision, NodeDid, RouteDecision};
use tinycloud_compute::worker::{NetworkIsolation, WorkerSupervisor};
use tinycloud_compute::{ComputeConfig, ComputeLimits, ExecutionTier, NodeProfile};
use tinycloud_core::encryption::ColumnEncryption;
use tinycloud_core::events::Delegation;
use tinycloud_core::models::{
    compute_artifact, compute_binding_root, compute_quota_daily, delegation,
};
use tinycloud_core::sea_orm::sea_query::{Expr, OnConflict, Query};
use tinycloud_core::sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, Order, QueryFilter, QuerySelect,
    TransactionTrait,
};
use tinycloud_core::space_purge_fence::FenceError;
use tinycloud_core::types::Facts;
use tinycloud_core::util::DelegationInfo;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::quota::QuotaCache;
use crate::TinyCloud;

/// The first argument that turns `tinycloud-node` into a compute worker.
pub const WORKER_COMMAND: &str = "compute-worker";

/// `/info` feature flag set when compute is enabled.
pub const FEATURE: &str = "compute-v1";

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
    /// The ceilings each tier on this node applies: Free and Paid on a
    /// hosted node, the owner's ceilings on a local node.
    pub tiers: Vec<ComputeLimits>,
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
        tiers,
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

    /// Verifies that a cached `compute_artifact` row matches the active tier,
    /// Wasmtime version, target triple, and node-held artifact MAC.
    pub fn verify_precompiled_artifact(
        &self,
        row: &compute_artifact::Model,
        expected_tier: &str,
    ) -> bool {
        if row.precompiled_tier != expected_tier
            || row.precompiled_wasmtime_version != Self::precompiled_wasmtime_version()
            || row.precompiled_target_triple != Self::precompiled_target_triple()
            || row.precompiled_mac.len() != 32
        {
            return false;
        }
        let expected = self.mac_precompiled_artifact(
            &row.space_id,
            &row.function_cid,
            &row.precompiled_wasmtime_version,
            &row.precompiled_target_triple,
            &row.precompiled_tier,
            &row.precompiled_bytes,
        );
        bool::from(expected.ct_eq(&row.precompiled_mac))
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
        match self.config.profile {
            NodeProfile::Local => self.config.local.limits().map_err(|e| e.to_string()),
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

    /// Evaluates pinned-primary routing without touching database quota state.
    pub fn route_decision(&self, routing: &ComputeRouting) -> RouteDecision {
        routing.route(&self.local_did)
    }

    /// Applies pinned-primary routing and atomic daily quota accounting in the
    /// configured database (`compute_quota_daily`). The accounting
    /// transaction locks `space_id` live against a purge first.
    #[allow(clippy::too_many_arguments)]
    pub async fn admit_call(
        &self,
        tinycloud: &TinyCloud,
        space_id: &SpaceId,
        binding: &AdmittedBinding,
        principal: &str,
        space_daily_calls: DailyCallLimit,
        principal_daily_calls: DailyCallLimit,
        now: SystemTime,
    ) -> Result<GateDecision, AdmitCallError> {
        if let RouteDecision::Forward { primary } = binding.routing().route(&self.local_did) {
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
        let backend = tx.get_database_backend();

        for (key, _) in &keys {
            let insert = Query::insert()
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
                    .do_nothing()
                    .to_owned(),
                )
                .to_owned();
            tx.execute(backend.build(&insert))
                .await
                .map_err(|e| e.to_string())?;
        }

        let key_strs: Vec<String> = keys.iter().map(|(k, _)| k.as_str().to_owned()).collect();
        let mut select = Query::select();
        select
            .column(compute_quota_daily::Column::QuotaKey)
            .column(compute_quota_daily::Column::Used)
            .from(compute_quota_daily::Entity)
            .and_where(compute_quota_daily::Column::UtcDay.eq(sql_day))
            .and_where(compute_quota_daily::Column::QuotaKey.is_in(key_strs))
            .order_by(compute_quota_daily::Column::QuotaKey, Order::Asc);
        if backend == DbBackend::Postgres {
            select.lock_exclusive();
        }
        let rows = tx
            .query_all(backend.build(&select))
            .await
            .map_err(|e| e.to_string())?;
        let mut counts = BTreeMap::new();
        for row in rows {
            let k: String = row.try_get("", "quota_key").map_err(|e| e.to_string())?;
            let used: i64 = row.try_get("", "used").map_err(|e| e.to_string())?;
            counts.insert(k, u64::try_from(used).unwrap_or(u64::MAX));
        }

        for (key, limit) in &keys {
            if let DailyCallLimit::Limited(limit) = *limit {
                let used = counts.get(key.as_str()).copied().unwrap_or(0);
                if used >= limit {
                    return Ok(GateDecision::QuotaExhausted {
                        key: key.clone(),
                        limit,
                    });
                }
            }
        }

        for (key, _) in &keys {
            let update = Query::update()
                .table(compute_quota_daily::Entity)
                .value(
                    compute_quota_daily::Column::Used,
                    Expr::col(compute_quota_daily::Column::Used).add(1),
                )
                .and_where(compute_quota_daily::Column::QuotaKey.eq(key.as_str()))
                .and_where(compute_quota_daily::Column::UtcDay.eq(sql_day))
                .to_owned();
            tx.execute(backend.build(&update))
                .await
                .map_err(|e| e.to_string())?;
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
        let mut config = crate::config::Config::default();
        config.compute.enabled = true;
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
    fn startup_refuses_compute_on_mysql() {
        let mut config = crate::config::Config::default();
        config.storage.database = Some("mysql://localhost/unused".into());
        assert!(crate::resolve_runtime_config(&config).is_ok());
        config.compute.enabled = true;
        config.compute.profile = NodeProfile::Local;
        let error = crate::resolve_runtime_config(&config).unwrap_err();
        assert_eq!(error.to_string(), "compute requires PostgreSQL or SQLite");
    }

    #[test]
    fn startup_refuses_compute_with_replication() {
        let mut config = crate::config::Config::default();
        config.replication.enabled = true;
        assert!(crate::resolve_runtime_config(&config).is_ok());
        config.compute.enabled = true;
        config.compute.profile = NodeProfile::Local;
        let error = crate::resolve_runtime_config(&config).unwrap_err();
        assert_eq!(error.to_string(), "compute requires single-host mode");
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
        assert_eq!(hosted.tiers, vec![ComputeLimits::FREE, ComputeLimits::PAID]);
        let json = serde_json::to_value(&hosted).unwrap();
        assert_eq!(json["profile"], "hosted");
        assert_eq!(json["executionTier"], "cranelift");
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
}
