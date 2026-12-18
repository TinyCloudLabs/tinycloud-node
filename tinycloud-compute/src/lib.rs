//! Compute over Data runtime for TinyCloud nodes.
//!
//! A space owner binds an immutable, content-addressed WebAssembly function to
//! a narrow output schema; callers invoke the binding and receive only the
//! schema-clamped answer. This crate holds the node-side pieces of that flow:
//!
//! - [`limits`]: per-call resource ceilings for the hosted Free and Paid tiers
//!   and for owner-configured local sovereign nodes, plus the `[compute]`
//!   node configuration section.
//! - [`runtime`]: the Wasmtime execution engine with two tiers
//!   (ahead-of-time Cranelift by default, and the Pulley interpreter), fuel
//!   metering, epoch deadlines, a memory/table [`wasmtime::ResourceLimiter`]
//!   and a deny-by-default WASI preview 1 import surface (stdin carries the
//!   input, stdout the output).
//! - [`worker`]: the `compute-worker` subprocess protocol. The node runs each
//!   invocation in a child process with a cleared environment, resource
//!   rlimits and, on Linux, empty user and network namespaces, under a parent
//!   wall-clock watchdog.
//! - [`schema`]: the output (and input) schema subset, canonical JSON
//!   re-serialization and output clamping.
//! - [`binding`]: binding admission, including the explicit owner confirmation
//!   that custom (non-template) code needs before it can run.
//! - [`routing`] and [`quota`]: `pinned-primary` routing of a binding to one
//!   host and exact, atomic daily invocation counters on that host.
//! - [`credential`]: the seam for credential presentation key binding. The
//!   default implementation refuses every request.
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod binding;
pub mod cid;
pub mod credential;
#[cfg(unix)]
mod isolation;
pub mod limits;
pub mod quota;
pub mod receipt;
pub mod routing;
pub mod runtime;
pub mod schema;
mod wasi;
pub mod worker;

pub use binding::{AdmittedBinding, BindingError, BindingSpec, CustomCodeConfirmation, Provenance};
pub use cid::FunctionCid;
pub use credential::{
    compute_rebind_timestamps, compute_sd_hash, enforce_app_session_isolation, CredentialBinding,
    CredentialBindingError, CredentialBindingPolicy, CredentialInvocationQuota,
    D2CredentialBinding, HolderBinding, HolderBindingRequest, HostKbJwtSigner,
    InMemoryCredentialQuota, InMemorySealedSigner, NoCredentialBinding, PinnedIssuerVerifier,
    RebindTimestampInput, RebindTimestamps, SdJwtPresentationRequest, StaticIssuerVerifier,
    StaticPinnedIssuer, WitnessAudiencePolicy,
};
pub use limits::{ComputeConfig, ComputeLimits, ComputeTier, NodeProfile};
pub use quota::{QuotaDecision, QuotaKey, QuotaLedger, UtcDay};
pub use receipt::{
    compute_receipt_signing_bytes, AppInvokePath, ComputeReceipt, MemorySpaceAliasStore,
    OpaqueSpaceAlias, ReceiptError, SignedComputeReceipt, SpaceAliasStore,
    COMPUTE_RECEIPT_SIGNING_DOMAIN, COMPUTE_RECEIPT_TYPE,
};
pub use routing::{ComputeRouting, NodeDid, RouteDecision};
pub use runtime::{
    ComputeRuntime, ExecutionError, ExecutionTier, HostCallError, HostCallHandler,
    PrecompiledArtifact,
};
pub use schema::OutputSchema;
