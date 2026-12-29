use super::super::{
    encryption_network::key_id,
    events::{Invocation, VersionedOperation},
    models::*,
    relationships::*,
    util,
};
use crate::encryption::ColumnEncryption;
use crate::models::did_resolution::{verify_ucan_signature, UcanVerifyError};
use crate::policy_capability::sql_caveat;
use crate::types::{Caveats, Facts, Resource, SpaceIdWrap};
use crate::write_hooks::{hook_delivery_id, subscription_matches_event};
use crate::{hash::Hash, types::Ability};
use sea_orm::{
    entity::prelude::*,
    sea_query::{Alias, Expr, OnConflict},
    Condition, ConnectionTrait, DatabaseBackend, QueryFilter, QueryOrder, Statement,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::{
    authorization::TinyCloudInvocation, identity::did_principal_matches, resource::Path,
};

/// `serialization_format` of an invocation row written by replication. The
/// signed invocation stays with its origin host; the row keeps only the
/// origin `host_log` entry hash, so it is not a decodable invocation.
pub const SERIALIZATION_FORMAT_REPLICATED: i16 = 100;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "invocation")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false, unique)]
    pub id: Hash,

    pub invoker: String,
    pub issued_at: OffsetDateTime,
    pub facts: Option<Facts>,
    pub serialization: Vec<u8>,
    pub serialization_format: i16,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    // inverse relation, invocations belong to invokers
    #[sea_orm(
        belongs_to = "actor::Entity",
        from = "Column::Invoker",
        to = "actor::Column::Id"
    )]
    Invoker,
    #[sea_orm(has_many = "invoked_abilities::Entity")]
    InvokedAbilities,
}

impl Related<actor::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Invoker.def()
    }
}

impl Related<invoked_abilities::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::InvokedAbilities.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Db(#[from] DbErr),
    #[error(transparent)]
    InvalidInvocation(#[from] InvocationError),
}

impl Error {
    /// The stable code of a revocation refusal, `None` for any other error.
    pub fn revocation_code(&self) -> Option<super::revocation::RevocationCode> {
        match self {
            Self::InvalidInvocation(error) => error.revocation_code(),
            Self::Db(_) => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InvocationError {
    #[error("Invocation expired or not yet valid")]
    InvalidTime,
    #[error("Failed to verify signature")]
    InvalidSignature,
    #[error("did_method_disabled: DID method `{0}` is not resolvable on this node")]
    UnsupportedDidMethod(String),
    #[error("did_unverifiable: this `did:{0}` identifier is malformed or names a key type this node cannot verify")]
    UnverifiableDid(String),
    #[error("did_url_query_rejected: issuer DID URL must not carry a query")]
    DidUrlQueryRejected,
    #[error("Unauthorized Invoker")]
    UnauthorizedInvoker(String),
    #[error("Unauthorized Action: {0} / {1}")]
    UnauthorizedAction(Box<Resource>, Ability),
    #[error("Cannot find parent delegation")]
    MissingParents,
    #[error("No Such Key: {0}")]
    MissingKvWrite(Path),
    /// W1 (C): the directly-cited delegation has been revoked.
    /// Code: `delegation-revoked`.
    #[error("delegation-revoked: {0}")]
    DelegationRevoked(String),
    /// W1 (C): an attenuable ancestor of the cited delegation has been
    /// revoked. Code: `delegation-ancestor-revoked`.
    #[error("delegation-ancestor-revoked: ancestor={ancestor_cid} invoked={invoked_cid}")]
    DelegationAncestorRevoked {
        ancestor_cid: String,
        invoked_cid: String,
        /// A direct parent of the invoked delegation is among the revoked
        /// ancestors (TC-2381); it only selects the stable revocation code.
        direct_parent: bool,
    },
    #[error("delegation-chain-traversal-limit-exceeded")]
    ChainTraversalLimitExceeded,
    /// W1: invocation caveats are not a subset of the chain's caveats — the
    /// invoker tried to widen or replace a constrained-statements caveat
    /// the delegation chain carried (audit P0 finding 1, applied at the
    /// invocation boundary).
    #[error("invocation-caveats-not-subset-of-chain: {0}")]
    CaveatsNotContained(String),
    /// TC-1791: a SQL or DuckDB invocation capability carries a caveat that is
    /// not accepted for its ability.
    #[error("unsupported-caveat: {0}")]
    UnsupportedCaveat(String),
    /// Encryption key prefixes are namespaces and cannot be invoked.
    /// Code: `encryption-prefix-not-invocable`.
    #[error("encryption-prefix-not-invocable")]
    EncryptionPrefixNotInvocable,
    /// TC-3443: the invoker is a session key its holder signed out, or a
    /// delegation in the chain was issued by one and first seen after the
    /// retire.
    #[error("session_retired: {0}")]
    SessionRetired(String),
    /// TC-3810: a strict ancestor of a cited delegation is terminal (or carries
    /// a malformed stored delegation mode) and cannot authorize descendant
    /// delegations.
    #[error("terminal-parent-cannot-redelegate")]
    TerminalParentCannotRedelegate,
    /// TC-3810: a cited delegation row was marked unusable during boot
    /// reindexing because its signed bytes carried a malformed or duplicate
    /// delegation mode.
    #[error("invalid-delegation-mode")]
    InvalidDelegationMode,
    #[error(transparent)]
    Registry(#[from] crate::registry_admission::RegistryError),
}

impl InvocationError {
    /// The stable code of a revocation refusal, `None` for any other error.
    pub fn revocation_code(&self) -> Option<super::revocation::RevocationCode> {
        use super::revocation::RevocationCode;
        match self {
            Self::DelegationRevoked(_) => Some(RevocationCode::DelegationRevoked),
            Self::DelegationAncestorRevoked {
                direct_parent: true,
                ..
            } => Some(RevocationCode::ParentRevoked),
            Self::DelegationAncestorRevoked { .. } => Some(RevocationCode::AncestorRevoked),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct KvOpStamp {
    pub(crate) stamp: crate::hlc::HlcStamp,
    pub(crate) origin_host: String,
}

#[allow(dead_code)]
pub(crate) async fn process<C: ConnectionTrait>(
    db: &C,
    invocation: Invocation,
    ops: Vec<VersionedOperation>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
) -> Result<Hash, Error> {
    process_stamped_with_witnesses(
        db,
        invocation,
        ops,
        &[],
        encryption,
        auth_graph,
        delegated_sql_caveats,
        &[],
    )
    .await
    .map(|(hash, _, _)| hash)
}

#[allow(dead_code)]
pub(crate) async fn process_stamped<C: ConnectionTrait>(
    db: &C,
    invocation: Invocation,
    ops: Vec<VersionedOperation>,
    stamps: &[Option<KvOpStamp>],
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
) -> Result<(Hash, bool), Error> {
    process_stamped_with_witnesses(
        db,
        invocation,
        ops,
        stamps,
        encryption,
        auth_graph,
        delegated_sql_caveats,
        &[],
    )
    .await
    .map(|(hash, inserted, _)| (hash, inserted))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_stamped_with_witnesses<C: ConnectionTrait>(
    db: &C,
    invocation: Invocation,
    ops: Vec<VersionedOperation>,
    stamps: &[Option<KvOpStamp>],
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
    witness_audiences: &[String],
) -> Result<(Hash, bool, bool), Error> {
    let (i, serialized) = (invocation.0, invocation.1);
    verify_invocation(&i.invocation).await?;
    for space in i.spaces() {
        crate::request_telemetry::observe_space(space);
    }

    let now = OffsetDateTime::now_utc();
    validate_with_witnesses(
        db,
        &i,
        Some(now),
        auth_graph,
        delegated_sql_caveats,
        witness_audiences,
    )
    .await?;

    // Public mode currently dispatches through process_admitted; keep this
    // save boxed if a future entry point dispatches directly to process.
    Box::pin(save_with_stamps(
        db,
        i,
        Some(now),
        serialized,
        ops,
        stamps,
        encryption,
    ))
    .await
}

/// Persist a mutation whose authorization was completed by a trusted
/// application protocol before it entered the database transaction. The
/// caller must use the private `Event::InternalInvocation` path; public
/// invocations must continue to use `process`.
pub(crate) async fn process_internal<C: ConnectionTrait>(
    db: &C,
    invocation: Invocation,
    ops: Vec<VersionedOperation>,
    encryption: Option<&ColumnEncryption>,
) -> Result<Hash, Error> {
    process_internal_stamped(db, invocation, ops, &[], encryption)
        .await
        .map(|(hash, _, _)| hash)
}

pub(crate) async fn process_internal_stamped<C: ConnectionTrait>(
    db: &C,
    invocation: Invocation,
    ops: Vec<VersionedOperation>,
    stamps: &[Option<KvOpStamp>],
    encryption: Option<&ColumnEncryption>,
) -> Result<(Hash, bool, bool), Error> {
    let (i, serialized) = (invocation.0, invocation.1);
    for space in i.spaces() {
        crate::request_telemetry::observe_space(space);
    }
    Box::pin(save_with_stamps(
        db,
        i,
        Some(OffsetDateTime::now_utc()),
        serialized,
        ops,
        stamps,
        encryption,
    ))
    .await
}

/// TC-409: process an invocation that was already admitted (envelope
/// verified once by `AdmittedInvocation::admit`). Skips only the
/// cryptographic signature check — everything else `process` does is
/// re-run against the current database state: signed time validity is
/// re-checked here to close the admission-to-execution TOCTOU window,
/// then the full authorization graph, caveat containment, revocation
/// ordering, chain limits, and persistence proceed unchanged. Reachable
/// only via `Event::AdmittedInvocation`, which is itself only constructed
/// from an `AdmittedInvocation` (consumed, or copied from a reference by the
/// read-only authorization step) — this function does not, and
/// must not, accept a bare invocation from any other caller.
#[allow(dead_code)]
pub(crate) async fn process_admitted<C: ConnectionTrait>(
    db: &C,
    invocation: Invocation,
    ops: Vec<VersionedOperation>,
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
) -> Result<Hash, Error> {
    process_admitted_stamped_with_witnesses(
        db,
        invocation,
        ops,
        &[],
        encryption,
        auth_graph,
        delegated_sql_caveats,
        &[],
    )
    .await
    .map(|(hash, _, _)| hash)
}

#[allow(dead_code)]
pub(crate) async fn process_admitted_stamped<C: ConnectionTrait>(
    db: &C,
    invocation: Invocation,
    ops: Vec<VersionedOperation>,
    stamps: &[Option<KvOpStamp>],
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
) -> Result<(Hash, bool), Error> {
    process_admitted_stamped_with_witnesses(
        db,
        invocation,
        ops,
        stamps,
        encryption,
        auth_graph,
        delegated_sql_caveats,
        &[],
    )
    .await
    .map(|(hash, inserted, _)| (hash, inserted))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_admitted_stamped_with_witnesses<C: ConnectionTrait>(
    db: &C,
    invocation: Invocation,
    ops: Vec<VersionedOperation>,
    stamps: &[Option<KvOpStamp>],
    encryption: Option<&ColumnEncryption>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
    witness_audiences: &[String],
) -> Result<(Hash, bool, bool), Error> {
    let (i, serialized) = (invocation.0, invocation.1);
    i.invocation
        .payload()
        .validate_time(None)
        .map_err(|_| InvocationError::InvalidTime)?;
    for space in i.spaces() {
        crate::request_telemetry::observe_space(space);
    }

    let now = OffsetDateTime::now_utc();
    validate_with_witnesses(
        db,
        &i,
        Some(now),
        auth_graph,
        delegated_sql_caveats,
        witness_audiences,
    )
    .await?;

    Box::pin(save_with_stamps(
        db,
        i,
        Some(now),
        serialized,
        ops,
        stamps,
        encryption,
    ))
    .await
}

/// TC-409: authorize an already-admitted, non-mutating invocation without
/// recording an invocation event. Mirrors `verify_and_authorize` except it
/// skips the signature check (already done at admission) and re-checks
/// signed time validity instead, to close the same TOCTOU window
/// `process_admitted` closes on the write path.
#[allow(dead_code)]
pub(crate) async fn authorize_admitted<C: ConnectionTrait>(
    db: &C,
    invocation: &util::InvocationInfo,
    now: OffsetDateTime,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
) -> Result<(), Error> {
    authorize_admitted_with_witnesses(db, invocation, now, auth_graph, delegated_sql_caveats, &[])
        .await
}

pub(crate) async fn authorize_admitted_with_witnesses<C: ConnectionTrait>(
    db: &C,
    invocation: &util::InvocationInfo,
    now: OffsetDateTime,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
    witness_audiences: &[String],
) -> Result<(), Error> {
    invocation
        .invocation
        .payload()
        .validate_time(None)
        .map_err(|_| InvocationError::InvalidTime)?;
    for space in invocation.spaces() {
        crate::request_telemetry::observe_space(space);
    }
    validate_with_witnesses(
        db,
        invocation,
        Some(now),
        auth_graph,
        delegated_sql_caveats,
        witness_audiences,
    )
    .await
}

pub async fn verify_invocation(invocation: &TinyCloudInvocation) -> Result<(), Error> {
    verify_ucan_signature(invocation)
        .await
        .map_err(|error| match error {
            UcanVerifyError::MethodDisabled { method } => {
                InvocationError::UnsupportedDidMethod(method)
            }
            UcanVerifyError::Unverifiable { method } => InvocationError::UnverifiableDid(method),
            UcanVerifyError::QueryRejected => InvocationError::DidUrlQueryRejected,
            UcanVerifyError::Timeout | UcanVerifyError::Invalid => {
                InvocationError::InvalidSignature
            }
        })?;
    invocation
        .payload()
        .validate_time(None)
        .map_err(|_| InvocationError::InvalidTime)?;

    // TC-409: this is the single cryptographic-verification primitive
    // shared by every envelope-check path (`process`, `verify_and_authorize`,
    // and `AdmittedInvocation::admit`). Recording here, rather than at any
    // one caller, means an accidental extra call from a different path is
    // counted too — see `crate::admission::test_hook` for why that matters.
    // No-op outside tests/the opt-in feature, and a no-op for any identity
    // that a test has not explicitly armed.
    #[cfg(any(test, feature = "verification-count-test-hook"))]
    if let Some(nonce) = invocation.payload().nonce.as_deref() {
        crate::admission::test_hook::record(crate::hash::hash(nonce.as_bytes()));
    }

    Ok(())
}

/// Verify an invocation and authorize its capabilities against the persisted
/// delegation chain without recording an invocation event.
pub async fn verify_and_authorize<C: ConnectionTrait>(
    db: &C,
    invocation: &util::InvocationInfo,
    now: OffsetDateTime,
) -> Result<(), Error> {
    verify_and_authorize_with_setting(db, invocation, now, false).await
}

/// [`verify_and_authorize`] with the delegated-SQL-caveat setting stated.
pub async fn verify_and_authorize_with_setting<C: ConnectionTrait>(
    db: &C,
    invocation: &util::InvocationInfo,
    now: OffsetDateTime,
    delegated_sql_caveats: bool,
) -> Result<(), Error> {
    verify_and_authorize_with_graph(db, invocation, now, None, delegated_sql_caveats).await
}

/// [`verify_and_authorize`] against a caller-loaded authorization snapshot,
/// so the caller can derive more facts (TC-732's authority window) from the
/// exact graph the decision was made on.
pub(crate) async fn verify_and_authorize_with_graph<C: ConnectionTrait>(
    db: &C,
    invocation: &util::InvocationInfo,
    now: OffsetDateTime,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
) -> Result<(), Error> {
    verify_invocation(&invocation.invocation).await?;
    for space in invocation.spaces() {
        crate::request_telemetry::observe_space(space);
    }
    validate(db, invocation, Some(now), auth_graph, delegated_sql_caveats).await
}

async fn validate<C: ConnectionTrait>(
    db: &C,
    invocation: &util::InvocationInfo,
    time: Option<OffsetDateTime>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
) -> Result<(), Error> {
    validate_with_witnesses(db, invocation, time, auth_graph, delegated_sql_caveats, &[]).await
}

pub(crate) async fn validate_with_witnesses<C: ConnectionTrait>(
    db: &C,
    invocation: &util::InvocationInfo,
    time: Option<OffsetDateTime>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
    witness_audiences: &[String],
) -> Result<(), Error> {
    validate_capabilities(
        db,
        &invocation.capabilities,
        &invocation.invoker,
        &invocation.parents,
        time,
        auth_graph,
        delegated_sql_caveats,
        witness_audiences,
    )
    .await
}

/// Whether `holder` holds every capability in `capabilities` at `now` through
/// `parents`, by exactly the rules an invocation by `holder` citing `parents`
/// is authorized with: root authority, cited delegatees, revocation of the
/// whole chain, every chain window, and caveat-aware containment. No signature
/// is involved; callers use it to check that an object `holder` signed claims
/// no more authority than `holder` has.
pub async fn authorize_holder<C: ConnectionTrait>(
    db: &C,
    holder: &str,
    capabilities: &[util::Capability],
    parents: &[tinycloud_auth::ipld_core::cid::Cid],
    now: OffsetDateTime,
) -> Result<(), Error> {
    validate_capabilities(
        db,
        capabilities,
        holder,
        parents,
        Some(now),
        None,
        false,
        &[],
    )
    .await
}

/// [`authorize_holder`] with the delegated-SQL-caveat setting stated.
#[cfg(test)]
pub(crate) async fn authorize_holder_with_setting<C: ConnectionTrait>(
    db: &C,
    holder: &str,
    capabilities: &[util::Capability],
    parents: &[tinycloud_auth::ipld_core::cid::Cid],
    now: OffsetDateTime,
    delegated_sql_caveats: bool,
) -> Result<(), Error> {
    validate_capabilities(
        db,
        capabilities,
        holder,
        parents,
        Some(now),
        None,
        delegated_sql_caveats,
        &[],
    )
    .await
}

/// `authorize_holder`'s checks against a caller-loaded snapshot from the
/// caller's same transaction: the per-key read check for KV value details
/// (TC-2492), and a test oracle.
pub(crate) async fn authorize_holder_with_graph<C: ConnectionTrait>(
    db: &C,
    holder: &str,
    capabilities: &[util::Capability],
    parents: &[tinycloud_auth::ipld_core::cid::Cid],
    now: OffsetDateTime,
    graph: &crate::auth_graph::AuthGraphSnapshot,
) -> Result<(), Error> {
    validate_capabilities(
        db,
        capabilities,
        holder,
        parents,
        Some(now),
        Some(graph),
        false,
        &[],
    )
    .await
}

/// TC-3810: refuse an invocation if any cited delegation leaf is marked
/// `invalid` (or fails closed when unmarked), or if any strict ancestor of a
/// cited leaf is `terminal` or `invalid`. Reads `graph.delegation_mode(...)`
/// (from the joined `delegation_mode` side table, never `delegation.facts`).
/// Direct use of a valid terminal leaf is allowed: invocation is not
/// redelegation.
pub(crate) fn check_no_terminal_strict_ancestor(
    graph: &crate::auth_graph::AuthGraphSnapshot,
    leaf_ids: &[Hash],
) -> Result<(), InvocationError> {
    for leaf_id in leaf_ids {
        if graph
            .delegation_mode(leaf_id)
            .is_some_and(delegation_mode::StoredDelegationMode::is_invalid)
        {
            return Err(InvocationError::InvalidDelegationMode);
        }
        for ancestor_id in graph.chain_ids_from(leaf_id).into_iter().skip(1) {
            if graph
                .delegation_mode(&ancestor_id)
                .is_some_and(delegation_mode::StoredDelegationMode::is_terminal_or_invalid)
            {
                return Err(InvocationError::TerminalParentCannotRedelegate);
            }
        }
    }
    Ok(())
}

/// Evaluate leaf (`invalid`) and strict-ancestor (`terminal`/`invalid`) modes
/// against an already-loaded [`crate::auth_graph::ClosureWithModes`] with zero
/// extra queries when every node has a `delegation_mode` row. Any unmarked
/// node falls back to fail-closed derivation from its stored signed bytes.
pub(crate) async fn check_closure_modes<C: ConnectionTrait>(
    db: &C,
    root_ids: &[Hash],
    closure: &crate::auth_graph::ClosureWithModes,
    encryption: Option<&ColumnEncryption>,
) -> Result<(), Error> {
    if root_ids.is_empty() {
        return Ok(());
    }
    let mut strict_ancestors: Vec<Hash> = Vec::new();
    let mut unmarked: Vec<Hash> = Vec::new();
    for leaf_id in root_ids {
        match closure.modes.get(leaf_id) {
            Some(mode) if mode.is_invalid() => {
                return Err(InvocationError::InvalidDelegationMode.into());
            }
            Some(_) => {}
            None => unmarked.push(*leaf_id),
        }
        let mut visited = std::collections::HashSet::from([*leaf_id]);
        let mut frontier: Vec<Hash> = closure.edges.get(leaf_id).cloned().unwrap_or_default();
        while let Some(ancestor_id) = frontier.pop() {
            if !visited.insert(ancestor_id) {
                continue;
            }
            match closure.modes.get(&ancestor_id) {
                Some(mode) if mode.is_terminal_or_invalid() => {
                    return Err(InvocationError::TerminalParentCannotRedelegate.into());
                }
                Some(_) => {}
                None => {
                    strict_ancestors.push(ancestor_id);
                    unmarked.push(ancestor_id);
                }
            }
            if let Some(next_parents) = closure.edges.get(&ancestor_id) {
                for parent in next_parents {
                    if !visited.contains(parent) {
                        frontier.push(*parent);
                    }
                }
            }
        }
    }
    if unmarked.is_empty() {
        return Ok(());
    }
    unmarked.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
    unmarked.dedup();
    let derived = delegation_mode::resolve_unmarked_modes(db, &unmarked, encryption).await?;
    for leaf_id in root_ids {
        if derived.get(leaf_id).is_some_and(|mode| mode.is_invalid()) {
            return Err(InvocationError::InvalidDelegationMode.into());
        }
    }
    for ancestor_id in &strict_ancestors {
        if derived
            .get(ancestor_id)
            .is_some_and(|mode| mode.is_terminal_or_invalid())
        {
            return Err(InvocationError::TerminalParentCannotRedelegate.into());
        }
    }
    Ok(())
}

/// Lock-free, single-query preflight check for terminal strict ancestors and
/// quarantined `invalid` leaves (used by `/delegation/status` and
/// proof-bearing Renew). Pure read-only SQL, never reads
/// `delegation.facts`.
pub(crate) async fn preflight_terminal_ancestors<C: ConnectionTrait>(
    db: &C,
    parents: &[tinycloud_auth::ipld_core::cid::Cid],
    encryption: Option<&ColumnEncryption>,
) -> Result<(), Error> {
    if parents.is_empty() {
        return Ok(());
    }
    let root_ids: Vec<Hash> = parents.iter().map(|c| Hash::from(*c)).collect();
    let closure = crate::auth_graph::load_closure_with_modes(db, &root_ids)
        .await
        .map_err(|error| match error {
            crate::auth_graph::ChainTraversalError::Db(error) => Error::Db(error),
            crate::auth_graph::ChainTraversalError::LimitExceeded => {
                Error::InvalidInvocation(InvocationError::ChainTraversalLimitExceeded)
            }
        })?;
    check_closure_modes(db, &root_ids, &closure, encryption).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn validate_capabilities<C: ConnectionTrait>(
    db: &C,
    capabilities: &[util::Capability],
    invoker: &str,
    parents: &[tinycloud_auth::ipld_core::cid::Cid],
    time: Option<OffsetDateTime>,
    auth_graph: Option<&crate::auth_graph::AuthGraphSnapshot>,
    delegated_sql_caveats: bool,
    witness_audiences: &[String],
) -> Result<(), Error> {
    // A key prefix names a namespace; it cannot be invoked as a target.
    if capabilities.iter().any(|cap| {
        matches!(&cap.resource, Resource::Other(uri) if matches!(
            key_id::parse(uri.as_str()),
            Ok(key_id::EncryptionResource::KeyPrefix(_))
        ) || matches!(
            crate::signing_keys::key_id::parse(uri.as_str()),
            Ok(crate::signing_keys::key_id::SigningResource::Prefix(_))
        ))
    }) {
        return Err(InvocationError::EncryptionPrefixNotInvocable.into());
    }

    // get caps which rely on delegated caps
    let dependant_caps: Vec<_> = capabilities
        .iter()
        .filter(|c| {
            // remove caps for which the invoker is the root authority
            !is_root_authority(c, invoker)
        })
        .collect();

    match (dependant_caps.is_empty(), parents.is_empty()) {
        // no dependant caps, no parents cited: root authority alone
        (true, true) => Ok(()),
        // no dependant caps, but parents are cited: refuse any cited invalid
        // graph (terminal strict ancestor or malformed leaf) before the
        // root-authority shortcut (TC-3810).
        (true, false) => {
            let root_ids: Vec<Hash> = parents.iter().map(|c| Hash::from(*c)).collect();
            let loaded_graph;
            let graph = match auth_graph {
                Some(graph) => graph,
                None => {
                    loaded_graph = crate::auth_graph::AuthGraphSnapshot::load(db, &root_ids)
                        .await
                        .map_err(|error| match error {
                            crate::auth_graph::ChainTraversalError::Db(error) => Error::Db(error),
                            crate::auth_graph::ChainTraversalError::LimitExceeded => {
                                Error::InvalidInvocation(
                                    InvocationError::ChainTraversalLimitExceeded,
                                )
                            }
                        })?;
                    &loaded_graph
                }
            };
            check_no_terminal_strict_ancestor(graph, &root_ids)?;
            Ok(())
        }
        // dependant caps, no parents, invalid
        (false, true) => Err(InvocationError::MissingParents.into()),
        // dependant caps, parents, check parents
        (false, false) => {
            // TC-269: batch-load the whole authorization graph once inside
            // the invocation transaction (parent edges, delegation rows,
            // cited abilities/caveats, revocations) and run every chain
            // check against that single consistent snapshot instead of
            // re-walking the database per parent and per ancestor.
            let root_ids: Vec<Hash> = parents.iter().map(|c| Hash::from(*c)).collect();
            let loaded_graph;
            let graph = match auth_graph {
                Some(graph) => graph,
                None => {
                    loaded_graph = crate::auth_graph::AuthGraphSnapshot::load(db, &root_ids)
                        .await
                        .map_err(|error| match error {
                            crate::auth_graph::ChainTraversalError::Db(error) => Error::Db(error),
                            crate::auth_graph::ChainTraversalError::LimitExceeded => {
                                Error::InvalidInvocation(
                                    InvocationError::ChainTraversalLimitExceeded,
                                )
                            }
                        })?;
                    &loaded_graph
                }
            };

            // TC-3810: refuse any cited chain descending from a terminal
            // ancestor or citing a boot-marked malformed-mode leaf. Direct use
            // of a valid terminal leaf is allowed.
            check_no_terminal_strict_ancestor(graph, &root_ids)?;

            // every cited CID must name a delegation row that is already persisted.
            // Rows are written only by the delegation registration path
            // (`Database::delegate` -> `delegation::process`), so a delegation that
            // was refused at registration has no row and cannot be cited here, alone
            // or alongside a persisted parent.
            let mut cited = std::collections::HashSet::new();
            let mut parents = Vec::with_capacity(root_ids.len());
            for id in &root_ids {
                match graph.delegation(id) {
                    Some(row) if cited.insert(*id) => parents.push((row, graph.abilities(id))),
                    _ => return Err(InvocationError::MissingParents.into()),
                }
            }

            // check parent identifies correct invoker
            for (p, _) in &parents {
                if !did_principal_matches(&p.delegatee, invoker) {
                    return Err(InvocationError::UnauthorizedInvoker(invoker.to_owned()).into());
                }
            }

            // TC-3443: a signed-out session key uses no delegated authority
            // (root authority, checked above, is not delegated). Each cited
            // parent's delegatee is the invoker, and the snapshot carries the
            // live retire rows of every chain delegator and delegatee.
            let chain_now = time.unwrap_or_else(OffsetDateTime::now_utc);
            for (p, _) in &parents {
                if graph.retired_at(&p.delegatee, chain_now).is_some() {
                    return Err(InvocationError::SessionRetired(format!(
                        "invoker {invoker} signed out"
                    ))
                    .into());
                }
            }

            // W1 (C): fail-closed on revocation. A revoked leaf rejects the
            // invocation outright; a revoked ANCESTOR in the cited chain
            // rejects descendants. Loaded on every invocation — we must
            // NOT cache "chain ok" across the revocation event
            // (revocation.md §2.3).
            for (p, _) in &parents {
                if graph.is_revoked(&p.id) {
                    return Err(
                        InvocationError::DelegationRevoked(p.id.to_cid(0x55).to_string()).into(),
                    );
                }
                if let Some(ancestor_cid) = graph.first_revoked_ancestor(&p.id) {
                    return Err(InvocationError::DelegationAncestorRevoked {
                        ancestor_cid,
                        invoked_cid: p.id.to_cid(0x55).to_string(),
                        direct_parent: graph.has_revoked_parent(&p.id),
                    }
                    .into());
                }

                // A child capability cannot outlive or predate any delegation
                // in the chain that authorizes it. Validate the effective
                // chain window, not only the directly cited leaf. A chain
                // node without a persisted delegation row (malformed graph)
                // fails closed as a missing parent.
                for chain_id in graph.chain_ids_from(&p.id) {
                    let Some(ancestor) = graph.delegation(&chain_id) else {
                        return Err(InvocationError::MissingParents.into());
                    };
                    // TC-3443: a delegation its signed-out issuer made after the
                    // retire (one that raced it) authorizes nothing. NULL
                    // `first_seen_at` predates the column, so predates the retire.
                    if let Some(retired_at) = graph.retired_at(&ancestor.delegator, chain_now) {
                        if ancestor
                            .first_seen_at
                            .is_some_and(|first_seen| first_seen > retired_at)
                        {
                            return Err(InvocationError::SessionRetired(format!(
                                "delegation {} from {} was first seen after its issuer signed out",
                                chain_id.to_cid(0x55),
                                ancestor.delegator
                            ))
                            .into());
                        }
                    }
                    let effective_expiry = graph
                        .effective_expiry(&chain_id)
                        .and_then(|expiry| OffsetDateTime::from_unix_timestamp(expiry).ok())
                        .or(ancestor.expiry);
                    if effective_expiry
                        .map(|expiry| chain_now >= expiry)
                        .unwrap_or(false)
                        || ancestor
                            .not_before
                            .map(|not_before| chain_now < not_before)
                            .unwrap_or(false)
                    {
                        return match dependant_caps.first() {
                            Some(capability) => Err(InvocationError::UnauthorizedAction(
                                Box::new(capability.resource.clone()),
                                capability.ability.clone(),
                            )
                            .into()),
                            None => Err(InvocationError::MissingParents.into()),
                        };
                    }
                }
            }

            let now = time.unwrap_or_else(OffsetDateTime::now_utc);

            // only use parents which are valid at the time of invocation
            let parents: Vec<_> = parents
                .into_iter()
                .filter(|(p, _)| {
                    let effective_expiry = graph
                        .effective_expiry(&p.id)
                        .and_then(|expiry| OffsetDateTime::from_unix_timestamp(expiry).ok())
                        .or(p.expiry);
                    effective_expiry.map(|pexp| now < pexp).unwrap_or(true)
                        && p.not_before.map(|pnbf| now >= pnbf).unwrap_or(true)
                })
                .collect();

            // A policy root is authority only while the root registry holds it
            // live, whoever signed it. A delegation that cites parents is not
            // a policy root.
            let is_policy_root = |row: &delegation::Model| {
                graph.is_parentless(&row.id) && delegation::has_policy_root_profile(row)
            };

            // W1 caveat-aware containment at the invocation boundary
            // (audit P0 finding 1): each invocation capability must be
            // supported by a parent ability AND any chain-level caveat must
            // contain the invocation's caveat. Invocation-supplied caveats
            // are NOT trusted on their own — they are only authorized when
            // the persisted chain ability row already has a matching or
            // stricter caveat.
            let mut terminal_ids = std::collections::HashSet::new();
            for id in root_ids.iter().flat_map(|id| graph.chain_ids_from(id)) {
                if graph.is_parentless(&id)
                    && graph.delegation(&id).is_some_and(|row| {
                        is_policy_root(row)
                            || dependant_caps
                                .iter()
                                .any(|cap| !is_root_authority(cap, &row.delegator))
                    })
                {
                    terminal_ids.insert(id);
                }
            }
            // The graph holds the live policy roots it read with the
            // revocations; only another terminal is looked up here.
            let (known, unknown) = terminal_ids
                .into_iter()
                .partition::<std::collections::HashSet<_>, _>(|id| graph.is_live_policy_root(id));
            let mut registered_policy_roots = known;
            if !unknown.is_empty() {
                registered_policy_roots.extend(Box::pin(live_policy_roots(db, unknown)).await?);
            }
            for c in &dependant_caps {
                // TC-119: ability containment is registry-aware. A parent
                // ability supports the invoked ability when it is equal OR a
                // registry-declared alias (`kv/delete`↔`kv/del`) OR implies it
                // (`sql/admin` ⊃ `sql/schema`; `sql/*` ⊃ every sql action).
                // This is a strict widening of the previous `c.ability ==
                // pc.ability`: exact matches still match, only registry
                // alias/implication pairs are added.
                let mut candidates = parents
                    .iter()
                    .flat_map(|(parent, a)| a.iter().map(move |pc| (*parent, pc)))
                    .filter(|(parent, pc)| {
                        c.resource.extends(&pc.resource)
                            && crate::policy_capability::ability_matches(
                                pc.ability.as_ref().as_ref(),
                                c.ability.as_ref().as_ref(),
                            )
                            && crate::models::delegation::biometrics_grant_capability_allowed(
                                &pc.resource,
                                pc.ability.as_ref().as_ref(),
                                &parent.delegator,
                            )
                    })
                    .peekable();

                if candidates.peek().is_none() {
                    return Err(InvocationError::UnauthorizedAction(
                        Box::new(c.resource.clone()),
                        c.ability.clone(),
                    )
                    .into());
                }

                let mut last_reason: Option<String> = None;
                let mut authorized = false;
                for (_, pc) in candidates {
                    match ability_caveats_contain_child(
                        c.ability.as_ref().as_ref(),
                        &pc.caveats,
                        &c.caveats,
                        delegated_sql_caveats,
                        witness_audiences,
                    ) {
                        Ok(()) => {
                            authorized = true;
                            break;
                        }
                        Err(reason) => last_reason = Some(reason),
                    }
                }
                if !authorized {
                    let reason = last_reason
                        .unwrap_or_else(|| "invocation-caveats-not-subset-of-chain".to_string());
                    return Err(InvocationError::CaveatsNotContained(reason).into());
                }

                // Every delegated invocation needs one covering chain ending
                // at the resource owner or a live registered policy root.
                // TC-1791: the invocation's own SQL/DuckDB caveats must be
                // accepted, and a stored row whose caveats are not accepted
                // does not cover the invocation.
                if let Some(reason) = crate::models::delegation::unsupported_sql_caveat(
                    c.ability.as_ref().as_ref(),
                    &c.caveats,
                ) {
                    return Err(InvocationError::UnsupportedCaveat(reason).into());
                }
                let covers = |row: &delegation::Model, ability: &abilities::Model| {
                    c.resource.extends(&ability.resource)
                        && crate::policy_capability::ability_matches(
                            ability.ability.as_ref().as_ref(),
                            c.ability.as_ref().as_ref(),
                        )
                        && crate::models::delegation::biometrics_grant_capability_allowed(
                            &ability.resource,
                            ability.ability.as_ref().as_ref(),
                            &row.delegator,
                        )
                        && ability_caveats_contain_child(
                            c.ability.as_ref().as_ref(),
                            &ability.caveats,
                            &c.caveats,
                            delegated_sql_caveats,
                            witness_audiences,
                        )
                        .is_ok()
                        && crate::models::delegation::unsupported_stored_sql_caveat(
                            ability.ability.as_ref().as_ref(),
                            &ability.caveats,
                            delegated_sql_caveats,
                        )
                        .is_none()
                };
                let valid_chain = graph.has_covering_chain(
                    parents.iter().map(|(parent, _)| parent.id),
                    covers,
                    |row| {
                        (!is_policy_root(row) && is_root_authority(c, &row.delegator))
                            || registered_policy_roots.contains(&row.id)
                    },
                );
                if !valid_chain {
                    return Err(InvocationError::UnauthorizedAction(
                        Box::new(c.resource.clone()),
                        c.ability.clone(),
                    )
                    .into());
                }
            }
            Ok(())
        }
    }
}

/// The live registered policy roots among `roots`: each has its own registry
/// row, and no stored encoding of it has a revoked row (TC-4366). Its own
/// function and boxed at the call site: the sea-orm select held across this
/// await is 1.7 KB that every `validate_capabilities` caller's future (and,
/// unoptimized, every poll frame up to the request handler) would otherwise
/// carry.
async fn live_policy_roots<C: ConnectionTrait>(
    db: &C,
    roots: std::collections::HashSet<Hash>,
) -> Result<std::collections::HashSet<Hash>, DbErr> {
    let roots = roots.into_iter().collect::<Vec<_>>();
    Ok(crate::models::revocation::policy_root_states(db, &roots)
        .await?
        .live)
}

/// W1 (audit P0 finding 1): same containment helper as the delegation path,
/// applied at invocation. Duplicated rather than shared because the error
/// surface differs and the helper is small.
fn caveats_contain_child(parent: &Caveats, child: &Caveats) -> Result<(), String> {
    let parent_sql = extract_sql_caveat(parent);
    let child_sql = extract_sql_caveat(child);

    match (parent_sql, child_sql) {
        (Some(p), Some(c)) => sql_caveat::contains(&p, &c).map_err(|e| e.as_str().to_string()),
        (Some(_), None) => Err("containment-caveat-required".to_string()),
        (None, _) => {
            // A native selector on a chain row contains a narrower selector
            // below it, as on the delegation path: a team-space session
            // narrowed to `<prefix>/<writer>` is covered by its roots'
            // `<prefix>` grant.
            if parent.0 == child.0
                || parent.0.is_empty()
                || crate::policy_capability::selector_caveats_contain(&parent.0, &child.0)
                    == Some(true)
            {
                Ok(())
            } else {
                Err("invocation-caveats-not-subset-of-chain".to_string())
            }
        }
    }
}

/// TC-1791: [`caveats_contain_child`] for one invoked ability. A stored
/// delegated `tables` / `columns` / `readOnly` form on a SQL ability does not
/// refuse an invocation whose own capability carries no caveat: the restriction
/// is applied to the request from the whole chain when it executes. An
/// invocation capability that carries a delegated form of its own is refused by
/// the `unsupported_sql_caveat` check below.
fn ability_caveats_contain_child(
    ability: &str,
    parent: &Caveats,
    child: &Caveats,
    delegated_sql_caveats: bool,
    witness_audiences: &[String],
) -> Result<(), String> {
    if crate::models::delegation::normalize_signing_ability(ability)
        == crate::signing_keys::key_id::SIGNING_KB_JWT_ACTION
    {
        let _parent_scope =
            crate::signing_keys::key_id::parse_signing_scope_caveat(parent, witness_audiences)
                .map_err(str::to_string)?;
        if crate::signing_keys::key_id::caveats_are_empty(child) {
            return Ok(());
        }
        return crate::signing_keys::key_id::caveats_contain_signing_scope(
            parent,
            child,
            witness_audiences,
        );
    }
    if delegated_sql_caveats && ability.starts_with("tinycloud.sql/") {
        use crate::sql::delegated_caveats::{classify, AbilityCaveats, Reading};
        match (
            classify(parent, Reading::Stored),
            classify(child, Reading::Stored),
        ) {
            (Ok(AbilityCaveats::Form(_)), Ok(AbilityCaveats::Unrestricted)) => return Ok(()),
            (Ok(AbilityCaveats::Form(_)), _) => {
                return Err("invocation-caveats-not-subset-of-chain".to_string());
            }
            // A parent of only empty entries imposes nothing, whatever shape
            // the empty entries take.
            (Ok(AbilityCaveats::Unrestricted), Ok(_)) if !parent.0.is_empty() => {
                return caveats_contain_child(&Caveats::default(), child);
            }
            _ => {}
        }
    }
    caveats_contain_child(parent, child)
}

/// Parses the constrained-statements profile carried by one capability's caveats.
pub fn extract_sql_caveat(
    caveats: &Caveats,
) -> Option<crate::policy_capability::SqlConstrainedStatementCaveat> {
    for v in caveats.0.values() {
        if let Ok(c) = sql_caveat::parse(v) {
            return Some(c);
        }
        if let Some(inner) = v.as_object().and_then(|o| o.get("constrained-statements")) {
            if let Ok(c) = sql_caveat::parse(inner) {
                return Some(c);
            }
        }
    }
    None
}

fn is_root_authority(cap: &util::Capability, invoker: &str) -> bool {
    if cap
        .resource
        .space()
        .map(|o| did_principal_matches(o.did().as_str(), invoker))
        .unwrap_or(false)
    {
        return true;
    }

    match &cap.resource {
        Resource::Other(uri) => {
            key_id::owned_by(uri.as_str(), invoker)
                || crate::signing_keys::key_id::owned_by(uri.as_str(), invoker)
        }
        Resource::TinyCloud(_) => false,
    }
}

#[cfg(test)]
async fn save<C: ConnectionTrait>(
    db: &C,
    invocation: util::InvocationInfo,
    time: Option<OffsetDateTime>,
    serialization: Vec<u8>,
    parameters: Vec<VersionedOperation>,
    encryption: Option<&ColumnEncryption>,
) -> Result<Hash, Error> {
    save_with_stamps(
        db,
        invocation,
        time,
        serialization,
        parameters,
        &[],
        encryption,
    )
    .await
    .map(|(hash, _, _)| hash)
}

async fn save_with_stamps<C: ConnectionTrait>(
    db: &C,
    invocation: util::InvocationInfo,
    time: Option<OffsetDateTime>,
    serialization: Vec<u8>,
    parameters: Vec<VersionedOperation>,
    stamps: &[Option<KvOpStamp>],
    encryption: Option<&ColumnEncryption>,
) -> Result<(Hash, bool, bool), Error> {
    // Hash is always computed on plaintext (before encryption)
    let hash = crate::hash::hash(&serialization);
    let issued_at = time.unwrap_or_else(OffsetDateTime::now_utc);
    let invoker = invocation.invoker.clone();

    // Encrypt for storage if encryption is configured
    let stored_serialization = crate::encryption::maybe_encrypt(
        encryption,
        &serialization,
        crate::encryption::RowBinding::new(
            "invocation",
            "serialization",
            &[&Vec::<u8>::from(hash)],
        ),
    );

    // Ensure the invoker actor exists before inserting the invocation. On
    // PostgreSQL the actor, the invocation, its abilities and parents and
    // the leading `kv/put` writes are one statement.
    let mut fused_writes = 0;
    if db.get_database_backend() == DatabaseBackend::Postgres {
        let writes = leading_kv_writes(&parameters, stamps, hash)?;
        let fuse_current_kv = can_fuse_current_kv(&parameters, &writes);
        let abilities: Vec<invoked_abilities::Model> = invocation
            .capabilities
            .into_iter()
            .map(|c| invoked_abilities::Model {
                invocation: hash,
                resource: c.resource,
                ability: c.ability,
            })
            .collect();
        let parents: Vec<parent_delegations::Model> = invocation
            .parents
            .into_iter()
            .map(|p| parent_delegations::Model {
                child: hash,
                parent: p.into(),
            })
            .collect();
        let inserted = insert_signed_records_postgres(
            db,
            Model {
                id: hash,
                issued_at,
                serialization: stored_serialization,
                serialization_format: if encryption.is_some() { 2 } else { 0 },
                facts: None,
                invoker: invoker.clone(),
            },
            abilities,
            parents,
            &writes,
            fuse_current_kv,
        )
        .await?;
        if !inserted {
            return Ok((hash, false, false));
        }
        if !fuse_current_kv {
            for write in &writes {
                upsert_current_kv(db, write.clone()).await?;
            }
        }
        fused_writes = writes.len();
    } else {
        crate::space_purge_records::operation_actors(db, &[&invocation.invoker]).await?;

        match Entity::insert(ActiveModel::from(Model {
            id: hash,
            issued_at,
            serialization: stored_serialization,
            serialization_format: if encryption.is_some() { 2 } else { 0 },
            facts: None,
            invoker,
        }))
        .on_conflict(OnConflict::column(Column::Id).do_nothing().to_owned())
        .exec(db)
        .await
        {
            Err(DbErr::RecordNotInserted) => return Ok((hash, false, false)),
            r => {
                r?;
            }
        };

        // save invoked abilities
        if !invocation.capabilities.is_empty() {
            invoked_abilities::Entity::insert_many(invocation.capabilities.into_iter().map(|c| {
                invoked_abilities::ActiveModel::from(invoked_abilities::Model {
                    invocation: hash,
                    resource: c.resource,
                    ability: c.ability,
                })
            }))
            .exec(db)
            .await?;
        }
        // save parent relationships
        if !invocation.parents.is_empty() {
            parent_delegations::Entity::insert_many(invocation.parents.into_iter().map(|p| {
                parent_delegations::ActiveModel::from(parent_delegations::Model {
                    child: hash,
                    parent: p.into(),
                })
            }))
            .exec(db)
            .await?;
        }
    }

    let mut remaining_idx = fused_writes;
    if db.get_database_backend() == DatabaseBackend::Postgres && remaining_idx < parameters.len() {
        let rest = &parameters[remaining_idx..];
        let rest_stamps = if stamps.len() > remaining_idx {
            &stamps[remaining_idx..]
        } else {
            &[]
        };
        if rest.len() <= MAX_FUSED_KV_DELETES && can_batch_kv_deletes(rest) {
            batch_kv_deletes_postgres(db, hash, rest, rest_stamps).await?;
            remaining_idx = parameters.len();
        }
    }

    for (idx, param) in parameters.iter().enumerate().skip(remaining_idx) {
        let op_stamp = stamps.get(idx).and_then(|s| s.as_ref());
        match param {
            VersionedOperation::KvWrite {
                key,
                value,
                generation,
                metadata,
                size,
                space,
                seq,
                epoch,
                epoch_seq,
            } => {
                let (stamp_l, stamp_c, stamp_h) = stamp_columns(op_stamp)?;
                let write = kv_write::Model {
                    invocation: hash,
                    key: key.clone().into(),
                    value: *value,
                    generation: *generation,
                    space: space.clone().into(),
                    metadata: metadata.clone(),
                    size: Some(*size),
                    seq: *seq,
                    epoch: *epoch,
                    epoch_seq: *epoch_seq,
                    stamp_l,
                    stamp_c,
                    stamp_h,
                    origin_host: op_stamp.map(|s| s.origin_host.clone()),
                };
                kv_write::Entity::insert(kv_write::ActiveModel::from(write.clone()))
                    .exec(db)
                    .await?;
                upsert_current_kv(db, write).await?;
            }
            VersionedOperation::KvDelete {
                key,
                version,
                space,
                seq,
                epoch,
                epoch_seq,
            } => {
                let deleted_invocation_id = if let Some((s, e, es)) = version {
                    kv_write::Entity::find()
                        .filter(
                            Condition::all()
                                .add(kv_write::Column::Key.eq(key.as_str()))
                                .add(kv_write::Column::Space.eq(SpaceIdWrap(space.clone())))
                                .add(kv_write::Column::Seq.eq(*s))
                                .add(kv_write::Column::Epoch.eq(*e))
                                .add(kv_write::Column::EpochSeq.eq(*es)),
                        )
                        .one(db)
                        .await?
                        .ok_or_else(|| InvocationError::MissingKvWrite(key.clone()))?
                        .invocation
                } else if let Some(current) = current_kv::Entity::find()
                    .filter(current_kv::Column::Space.eq(SpaceIdWrap(space.clone())))
                    .filter(current_kv::Column::Key.eq(key.as_str()))
                    .filter(current_kv::Column::Deleted.eq(false))
                    .one(db)
                    .await?
                {
                    current.invocation
                } else {
                    kv_write::Entity::find()
                        .filter(kv_write::Column::Key.eq(key.as_str()))
                        .filter(kv_write::Column::Space.eq(SpaceIdWrap(space.clone())))
                        .order_by_desc(kv_write::Column::Seq)
                        .order_by_desc(kv_write::Column::Epoch)
                        .order_by_desc(kv_write::Column::EpochSeq)
                        .one(db)
                        .await?
                        .ok_or_else(|| InvocationError::MissingKvWrite(key.clone()))?
                        .invocation
                };
                kv_delete::Entity::insert(kv_delete::ActiveModel::from(kv_delete::Model {
                    key: key.clone().into(),
                    invocation_id: hash,
                    space: space.clone().into(),
                    deleted_invocation_id,
                }))
                .exec(db)
                .await?;
                // The DB clock, not the signed invocation time, starts the
                // seven-day unknown-tier window. No billing read occurs here.
                let backend = db.get_database_backend();
                let (p, deadline, due) = match backend {
                    DatabaseBackend::Postgres => (
                        "$1,$2,$3,$4,$5,$6,$7",
                        "CURRENT_TIMESTAMP + INTERVAL '7 days'",
                        "CURRENT_TIMESTAMP + INTERVAL '6 days'",
                    ),
                    DatabaseBackend::Sqlite => (
                        "?,?,?,?,?,?,?",
                        "datetime('now','+7 days')",
                        "datetime('now','+6 days')",
                    ),
                    DatabaseBackend::MySql => (
                        "?,?,?,?,?,?,?",
                        "DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 7 DAY)",
                        "DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 6 DAY)",
                    ),
                };
                // KEY is reserved on MySQL; quote the column on every backend.
                let key_column = if backend == DatabaseBackend::MySql {
                    "`key`"
                } else {
                    "\"key\""
                };
                db.execute(Statement::from_sql_and_values(
                    backend,
                    format!(
                        "INSERT INTO kv_erasure
                         (space, delete_invocation, {key_column}, key_hash, delete_seq, delete_epoch, delete_epoch_seq,
                          accepted_at, tier, tier_source, tier_reason, deadline_at, due_at)
                         VALUES ({p}, CURRENT_TIMESTAMP, 'unknown', 'none', 'no_entry', {deadline}, {due})"
                    ),
                    [
                        space.to_string().into(),
                        Vec::<u8>::from(hash).into(),
                        key.as_str().to_owned().into(),
                        Sha256::digest(key.as_str().as_bytes()).to_vec().into(),
                        (*seq).into(),
                        Vec::<u8>::from(*epoch).into(),
                        (*epoch_seq).into(),
                    ],
                ))
                .await?;
                // TC-732: the tombstone records the delete's own position, so
                // `current_kv.(seq, epoch, epoch_seq)` stays the position of
                // the key's last visible change and the change feed delivers
                // the delete in order.
                delete_current_kv_if_invocation_with_stamp(
                    db,
                    &SpaceIdWrap(space.clone()),
                    key.as_str(),
                    deleted_invocation_id,
                    (*seq, *epoch, *epoch_seq),
                    op_stamp,
                )
                .await?;
            }
        }
    }

    let webhook_enqueued =
        enqueue_kv_webhook_deliveries(db, hash, &invocation.invoker, issued_at, &parameters)
            .await?;

    Ok((hash, true, webhook_enqueued))
}

/// Most `kv/put` rows one fused insert statement carries.
const MAX_FUSED_KV_WRITES: usize = 2_000;
/// Most `kv/del` rows one batched delete CTE carries.
const MAX_FUSED_KV_DELETES: usize = 2_000;

/// The nullable stamp columns of a KV row.
type StampColumns = (Option<i64>, Option<i32>, Option<Vec<u8>>);

fn stamp_columns(stamp: Option<&KvOpStamp>) -> Result<StampColumns, DbErr> {
    let Some(stamp) = stamp else {
        return Ok((None, None, None));
    };
    let (l, c, h) = stamp.stamp.to_db_tuple()?;
    Ok((Some(l), Some(c), Some(h)))
}

fn leading_kv_writes(
    parameters: &[VersionedOperation],
    stamps: &[Option<KvOpStamp>],
    hash: Hash,
) -> Result<Vec<kv_write::Model>, DbErr> {
    parameters
        .iter()
        .enumerate()
        .map_while(|(idx, param)| match param {
            VersionedOperation::KvWrite {
                key,
                value,
                generation,
                metadata,
                size,
                space,
                seq,
                epoch,
                epoch_seq,
            } => {
                let op_stamp = stamps.get(idx).and_then(|s| s.as_ref());
                Some(
                    stamp_columns(op_stamp).map(|(stamp_l, stamp_c, stamp_h)| kv_write::Model {
                        invocation: hash,
                        key: key.clone().into(),
                        value: *value,
                        generation: *generation,
                        space: space.clone().into(),
                        metadata: metadata.clone(),
                        size: Some(*size),
                        seq: *seq,
                        epoch: *epoch,
                        epoch_seq: *epoch_seq,
                        stamp_l,
                        stamp_c,
                        stamp_h,
                        origin_host: op_stamp.map(|s| s.origin_host.clone()),
                    }),
                )
            }
            VersionedOperation::KvDelete { .. } => None,
        })
        .take(MAX_FUSED_KV_WRITES)
        .collect()
}

fn can_fuse_current_kv(parameters: &[VersionedOperation], writes: &[kv_write::Model]) -> bool {
    if writes.is_empty() || parameters.len() > MAX_FUSED_KV_WRITES {
        return false;
    }
    if parameters
        .iter()
        .any(|p| matches!(p, VersionedOperation::KvDelete { .. }))
    {
        return false;
    }
    let mut seen = std::collections::HashSet::with_capacity(writes.len());
    writes
        .iter()
        .all(|w| seen.insert((&w.space, w.key.0.as_str())))
}

fn can_batch_kv_deletes(parameters: &[VersionedOperation]) -> bool {
    if parameters.is_empty() {
        return false;
    }
    let mut seen = std::collections::HashSet::with_capacity(parameters.len());
    parameters.iter().all(|param| match param {
        VersionedOperation::KvDelete { space, key, .. } => seen.insert((space, key.as_str())),
        VersionedOperation::KvWrite { .. } => false,
    })
}

/// Prepared signed-record payload for full single-statement commit fusion on
/// PostgreSQL (`epoch_head` + `invocation` + `current_kv` + optional
/// `finish_candidates`).
pub(crate) struct FusedInvocationPayload {
    pub(crate) hash: Hash,
    pub(crate) invoker: String,
    pub(crate) issued_at: OffsetDateTime,
    pub(crate) model: Model,
    pub(crate) abilities: Vec<invoked_abilities::Model>,
    pub(crate) parents: Vec<parent_delegations::Model>,
    pub(crate) writes: Vec<kv_write::Model>,
}

/// Build [`FusedInvocationPayload`] when every operation in `parameters` can
/// fuse into one PostgreSQL statement (pure unique-key `KvWrite`s within
/// `MAX_FUSED_KV_WRITES`, or zero ops).
pub(crate) fn prepare_fused_invocation(
    invocation: &util::InvocationInfo,
    serialization: &[u8],
    parameters: &[VersionedOperation],
    stamps: &[Option<KvOpStamp>],
    encryption: Option<&ColumnEncryption>,
    time: OffsetDateTime,
) -> Result<Option<FusedInvocationPayload>, DbErr> {
    if parameters.len() > MAX_FUSED_KV_WRITES {
        return Ok(None);
    }
    if parameters
        .iter()
        .any(|p| matches!(p, VersionedOperation::KvDelete { .. }))
    {
        return Ok(None);
    }
    let hash = crate::hash::hash(serialization);
    let writes = leading_kv_writes(parameters, stamps, hash)?;
    if writes.len() != parameters.len() {
        return Ok(None);
    }
    if !writes.is_empty() && !can_fuse_current_kv(parameters, &writes) {
        return Ok(None);
    }
    let stored_serialization = crate::encryption::maybe_encrypt(
        encryption,
        serialization,
        crate::encryption::RowBinding::new(
            "invocation",
            "serialization",
            &[&Vec::<u8>::from(hash)],
        ),
    );
    let invoker = invocation.invoker.clone();
    let abilities = invocation
        .capabilities
        .iter()
        .map(|c| invoked_abilities::Model {
            invocation: hash,
            resource: c.resource.clone(),
            ability: c.ability.clone(),
        })
        .collect();
    let parents = invocation
        .parents
        .iter()
        .map(|p| parent_delegations::Model {
            child: hash,
            parent: (*p).into(),
        })
        .collect();
    Ok(Some(FusedInvocationPayload {
        hash,
        invoker: invoker.clone(),
        issued_at: time,
        model: Model {
            id: hash,
            issued_at: time,
            serialization: stored_serialization,
            serialization_format: if encryption.is_some() { 2 } else { 0 },
            facts: None,
            invoker,
        },
        abilities,
        parents,
        writes,
    }))
}

pub(crate) async fn enqueue_kv_webhooks_after_fused<C: ConnectionTrait>(
    db: &C,
    hash: Hash,
    invoker: &str,
    issued_at: OffsetDateTime,
    parameters: &[VersionedOperation],
) -> Result<bool, DbErr> {
    enqueue_kv_webhook_deliveries(db, hash, invoker, issued_at, parameters).await
}

fn push_arr(binds: &mut Vec<Value>, ty: sea_orm::sea_query::ArrayType, items: Vec<Value>) -> usize {
    binds.push(Value::Array(ty, Some(Box::new(items))));
    binds.len()
}

/// Append PostgreSQL CTEs for actor, invocation, invoked_abilities,
/// parent_delegation, leading `kv_write` (via `UNNEST`), and (when
/// `fuse_current_kv` is true) an ordered set-based `current_kv` upsert fed
/// directly from `writes_ins RETURNING`.
///
/// When `epoch_gate` is `Some(expected_epochs)`, `actor_ins` and `inv` also
/// require `epoch_done.n = expected_epochs`, making every write depend on the
/// preceding epoch CTEs in the same statement.
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_signed_records_ctes_postgres(
    invocation: Model,
    abilities: Vec<invoked_abilities::Model>,
    parents: Vec<parent_delegations::Model>,
    writes: &[kv_write::Model],
    fuse_current_kv: bool,
    epoch_gate: Option<usize>,
    binds: &mut Vec<Value>,
) -> (Vec<String>, bool) {
    use sea_orm::sea_query::{ArrayType, Iden};
    use sea_orm::Iterable;
    let actor_idx = {
        binds.push(invocation.invoker.clone().into());
        binds.len()
    };
    let (epoch_join, epoch_where) = match epoch_gate {
        Some(expected) => (
            " CROSS JOIN epoch_done",
            format!(" WHERE epoch_done.n = {expected}"),
        ),
        None => ("", String::new()),
    };
    let inv_columns: Vec<String> = Column::iter()
        .map(|column| format!("\"{}\"", Iden::to_string(&column)))
        .collect();
    let inv_active = ActiveModel::from(invocation);
    let inv_placeholders: Vec<String> = Column::iter()
        .map(|column| {
            binds.push(inv_active.get(column).unwrap());
            format!("${}", binds.len())
        })
        .collect();
    let mut ctes = vec![
        crate::space_purge_records::OPERATION_GUARD_CTE.to_owned(),
        format!(
            "actor_ins AS (INSERT INTO actor(id) SELECT actors.id FROM purge_guard{epoch_join} CROSS JOIN (VALUES (${actor_idx})) AS actors(id){epoch_where} ON CONFLICT(id) DO NOTHING)"
        ),
        format!(
            "inv AS (INSERT INTO \"invocation\" ({cols}) SELECT {vals} FROM purge_guard{epoch_join}{epoch_where} ON CONFLICT (\"id\") DO NOTHING RETURNING \"id\")",
            cols = inv_columns.join(","),
            vals = inv_placeholders.join(","),
        ),
    ];
    if !abilities.is_empty() {
        let inv_arr = push_arr(
            binds,
            ArrayType::Bytes,
            abilities.iter().map(|a| a.invocation.into()).collect(),
        );
        let res_arr = push_arr(
            binds,
            ArrayType::String,
            abilities
                .iter()
                .map(|a| a.resource.clone().into())
                .collect(),
        );
        let ab_arr = push_arr(
            binds,
            ArrayType::String,
            abilities.iter().map(|a| a.ability.clone().into()).collect(),
        );
        ctes.push(format!(
            "abilities_ins AS (INSERT INTO \"invoked_abilities\" (\"invocation\",\"resource\",\"ability\") \
             SELECT u.\"invocation\", u.\"resource\", u.\"ability\" \
             FROM inv CROSS JOIN UNNEST(${inv_arr}::bytea[],${res_arr}::text[],${ab_arr}::text[]) \
             AS u(\"invocation\",\"resource\",\"ability\"))"
        ));
    }
    if !parents.is_empty() {
        let child_arr = push_arr(
            binds,
            ArrayType::Bytes,
            parents.iter().map(|p| p.child.into()).collect(),
        );
        let parent_arr = push_arr(
            binds,
            ArrayType::Bytes,
            parents.iter().map(|p| p.parent.into()).collect(),
        );
        ctes.push(format!(
            "parents_ins AS (INSERT INTO \"parent_delegation\" (\"child\",\"parent\") \
             SELECT u.\"child\", u.\"parent\" \
             FROM inv CROSS JOIN UNNEST(${child_arr}::bytea[],${parent_arr}::bytea[]) \
             AS u(\"child\",\"parent\"))"
        ));
    }
    let fused_ck = fuse_current_kv && !writes.is_empty();
    if !writes.is_empty() {
        let sp = push_arr(
            binds,
            ArrayType::String,
            writes.iter().map(|w| w.space.clone().into()).collect(),
        );
        let ky = push_arr(
            binds,
            ArrayType::String,
            writes.iter().map(|w| w.key.clone().into()).collect(),
        );
        let iv = push_arr(
            binds,
            ArrayType::Bytes,
            writes.iter().map(|w| w.invocation.into()).collect(),
        );
        let sq = push_arr(
            binds,
            ArrayType::BigInt,
            writes.iter().map(|w| w.seq.into()).collect(),
        );
        let ep = push_arr(
            binds,
            ArrayType::Bytes,
            writes.iter().map(|w| w.epoch.into()).collect(),
        );
        let eq = push_arr(
            binds,
            ArrayType::BigInt,
            writes.iter().map(|w| w.epoch_seq.into()).collect(),
        );
        let vl = push_arr(
            binds,
            ArrayType::Bytes,
            writes.iter().map(|w| w.value.into()).collect(),
        );
        let gn = push_arr(
            binds,
            ArrayType::BigInt,
            writes.iter().map(|w| w.generation.into()).collect(),
        );
        let md = push_arr(
            binds,
            ArrayType::Json,
            writes.iter().map(|w| w.metadata.clone().into()).collect(),
        );
        let sz_ok = push_arr(
            binds,
            ArrayType::Bool,
            writes.iter().map(|w| w.size.is_some().into()).collect(),
        );
        let sz = push_arr(
            binds,
            ArrayType::BigInt,
            writes.iter().map(|w| w.size.unwrap_or(0).into()).collect(),
        );
        let sl_ok = push_arr(
            binds,
            ArrayType::Bool,
            writes.iter().map(|w| w.stamp_l.is_some().into()).collect(),
        );
        let sl = push_arr(
            binds,
            ArrayType::BigInt,
            writes
                .iter()
                .map(|w| w.stamp_l.unwrap_or(0).into())
                .collect(),
        );
        let sc_ok = push_arr(
            binds,
            ArrayType::Bool,
            writes.iter().map(|w| w.stamp_c.is_some().into()).collect(),
        );
        let sc = push_arr(
            binds,
            ArrayType::Int,
            writes
                .iter()
                .map(|w| w.stamp_c.unwrap_or(0).into())
                .collect(),
        );
        let sh_ok = push_arr(
            binds,
            ArrayType::Bool,
            writes.iter().map(|w| w.stamp_h.is_some().into()).collect(),
        );
        let sh = push_arr(
            binds,
            ArrayType::Bytes,
            writes
                .iter()
                .map(|w| w.stamp_h.clone().unwrap_or_default().into())
                .collect(),
        );
        let oh_ok = push_arr(
            binds,
            ArrayType::Bool,
            writes
                .iter()
                .map(|w| w.origin_host.is_some().into())
                .collect(),
        );
        let oh = push_arr(
            binds,
            ArrayType::String,
            writes
                .iter()
                .map(|w| w.origin_host.clone().unwrap_or_default().into())
                .collect(),
        );
        let returning = if fused_ck {
            " RETURNING \"space\",\"key\",\"invocation\",\"seq\",\"epoch\",\"epoch_seq\",\"value\",\"generation\",\"metadata\",\"size\",\"stamp_l\",\"stamp_c\",\"stamp_h\",\"origin_host\""
        } else {
            ""
        };
        ctes.push(format!(
            "writes_ins AS (INSERT INTO \"kv_write\" (\
                \"space\",\"key\",\"invocation\",\"seq\",\"epoch\",\"epoch_seq\",\
                \"value\",\"generation\",\"metadata\",\"size\",\
                \"stamp_l\",\"stamp_c\",\"stamp_h\",\"origin_host\"\
             ) SELECT \
                u.\"space\",u.\"key\",u.\"invocation\",u.\"seq\",u.\"epoch\",u.\"epoch_seq\",\
                u.\"value\",u.\"generation\",u.\"metadata\",\
                CASE WHEN u.\"has_size\" THEN u.\"size\" ELSE NULL END,\
                CASE WHEN u.\"has_stamp_l\" THEN u.\"stamp_l\" ELSE NULL END,\
                CASE WHEN u.\"has_stamp_c\" THEN u.\"stamp_c\" ELSE NULL END,\
                CASE WHEN u.\"has_stamp_h\" THEN u.\"stamp_h\" ELSE NULL END,\
                CASE WHEN u.\"has_origin_host\" THEN u.\"origin_host\" ELSE NULL END \
             FROM inv CROSS JOIN UNNEST(\
                ${sp}::text[],${ky}::text[],${iv}::bytea[],${sq}::bigint[],${ep}::bytea[],${eq}::bigint[],\
                ${vl}::bytea[],${gn}::bigint[],${md}::json[],\
                ${sz_ok}::bool[],${sz}::bigint[],\
                ${sl_ok}::bool[],${sl}::bigint[],\
                ${sc_ok}::bool[],${sc}::int4[],\
                ${sh_ok}::bool[],${sh}::bytea[],\
                ${oh_ok}::bool[],${oh}::text[]\
             ) AS u(\
                \"space\",\"key\",\"invocation\",\"seq\",\"epoch\",\"epoch_seq\",\
                \"value\",\"generation\",\"metadata\",\
                \"has_size\",\"size\",\
                \"has_stamp_l\",\"stamp_l\",\
                \"has_stamp_c\",\"stamp_c\",\
                \"has_stamp_h\",\"stamp_h\",\
                \"has_origin_host\",\"origin_host\"\
             ){returning})"
        ));
        if fused_ck {
            ctes.push(
                "current_kv_ins AS (INSERT INTO \"current_kv\" (\
                    \"space\",\"key\",\"invocation\",\"seq\",\"epoch\",\"epoch_seq\",\
                    \"value\",\"generation\",\"metadata\",\"size\",\"deleted\",\
                    \"stamp_l\",\"stamp_c\",\"stamp_h\",\"origin_host\"\
                 ) SELECT \
                    \"space\",\"key\",\"invocation\",\"seq\",\"epoch\",\"epoch_seq\",\
                    \"value\",\"generation\",\"metadata\",\"size\",false,\
                    \"stamp_l\",\"stamp_c\",\"stamp_h\",\"origin_host\" \
                 FROM writes_ins \
                 ORDER BY \"space\", \"key\" \
                 ON CONFLICT (\"space\", \"key\") DO UPDATE SET \
                    \"invocation\" = EXCLUDED.\"invocation\",\
                    \"seq\" = EXCLUDED.\"seq\",\
                    \"epoch\" = EXCLUDED.\"epoch\",\
                    \"epoch_seq\" = EXCLUDED.\"epoch_seq\",\
                    \"value\" = EXCLUDED.\"value\",\
                    \"generation\" = EXCLUDED.\"generation\",\
                    \"metadata\" = EXCLUDED.\"metadata\",\
                    \"size\" = EXCLUDED.\"size\",\
                    \"deleted\" = EXCLUDED.\"deleted\",\
                    \"stamp_l\" = EXCLUDED.\"stamp_l\",\
                    \"stamp_c\" = EXCLUDED.\"stamp_c\",\
                    \"stamp_h\" = EXCLUDED.\"stamp_h\",\
                    \"origin_host\" = EXCLUDED.\"origin_host\" \
                 WHERE EXCLUDED.\"seq\" > \"current_kv\".\"seq\" \
                    OR (EXCLUDED.\"seq\" = \"current_kv\".\"seq\" AND EXCLUDED.\"epoch\" > \"current_kv\".\"epoch\") \
                    OR (EXCLUDED.\"seq\" = \"current_kv\".\"seq\" AND EXCLUDED.\"epoch\" = \"current_kv\".\"epoch\" AND EXCLUDED.\"epoch_seq\" > \"current_kv\".\"epoch_seq\") \
                    OR (EXCLUDED.\"seq\" = \"current_kv\".\"seq\" AND EXCLUDED.\"epoch\" = \"current_kv\".\"epoch\" AND EXCLUDED.\"epoch_seq\" = \"current_kv\".\"epoch_seq\" AND \"current_kv\".\"deleted\"))"
                    .to_owned(),
            );
        }
    }
    (ctes, fused_ck)
}

/// PostgreSQL: the invoker's `actor`, the `invocation`, its
/// `invoked_abilities`, its `parent_delegation` links, the leading
/// `kv_write` rows, and (when safe) the ordered `current_kv` upsert fed from
/// `writes_ins RETURNING`, all in ONE statement (TC-4642).
async fn insert_signed_records_postgres<C: ConnectionTrait>(
    db: &C,
    invocation: Model,
    abilities: Vec<invoked_abilities::Model>,
    parents: Vec<parent_delegations::Model>,
    writes: &[kv_write::Model],
    fuse_current_kv: bool,
) -> Result<bool, DbErr> {
    let mut binds = Vec::new();
    let (ctes, _) = insert_signed_records_ctes_postgres(
        invocation,
        abilities,
        parents,
        writes,
        fuse_current_kv,
        None,
        &mut binds,
    );
    let row = db
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            format!(
                "WITH {} SELECT (SELECT count(*) FROM inv)::bigint",
                ctes.join(", ")
            ),
            binds,
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("a write statement returned no row".to_string()))?;
    Ok(row.try_get_by_index::<i64>(0)? > 0)
}

/// PostgreSQL: batch target lookup, `kv_delete`, `kv_erasure`, and a single
/// conditional `current_kv` tombstone update per unique `(space, key)` in one
/// `UNNEST` CTE statement. Never updates a target row twice in sibling CTEs.
async fn batch_kv_deletes_postgres<C: ConnectionTrait>(
    db: &C,
    hash: Hash,
    deletes: &[VersionedOperation],
    stamps: &[Option<KvOpStamp>],
) -> Result<(), Error> {
    use sea_orm::sea_query::ArrayType;
    let mut spaces = Vec::with_capacity(deletes.len());
    let mut keys = Vec::with_capacity(deletes.len());
    let mut key_hashes = Vec::with_capacity(deletes.len());
    let mut del_seqs = Vec::with_capacity(deletes.len());
    let mut del_epochs = Vec::with_capacity(deletes.len());
    let mut del_epoch_seqs = Vec::with_capacity(deletes.len());
    let mut has_versions = Vec::with_capacity(deletes.len());
    let mut ver_seqs = Vec::with_capacity(deletes.len());
    let mut ver_epochs = Vec::with_capacity(deletes.len());
    let mut ver_epoch_seqs = Vec::with_capacity(deletes.len());
    let mut has_stamps = Vec::with_capacity(deletes.len());
    let mut stamp_ls = Vec::with_capacity(deletes.len());
    let mut stamp_cs = Vec::with_capacity(deletes.len());
    let mut stamp_hs = Vec::with_capacity(deletes.len());
    let mut origin_hosts = Vec::with_capacity(deletes.len());

    for (idx, param) in deletes.iter().enumerate() {
        let VersionedOperation::KvDelete {
            key,
            version,
            space,
            seq,
            epoch,
            epoch_seq,
        } = param
        else {
            return Err(Error::Db(DbErr::Custom(
                "batch_kv_deletes_postgres received non-delete op".into(),
            )));
        };
        spaces.push(space.to_string().into());
        keys.push(key.as_str().to_owned().into());
        key_hashes.push(Sha256::digest(key.as_str().as_bytes()).to_vec().into());
        del_seqs.push((*seq).into());
        del_epochs.push(Vec::<u8>::from(*epoch).into());
        del_epoch_seqs.push((*epoch_seq).into());
        match version {
            Some((vs, ve, ves)) => {
                has_versions.push(true.into());
                ver_seqs.push((*vs).into());
                ver_epochs.push(Vec::<u8>::from(*ve).into());
                ver_epoch_seqs.push((*ves).into());
            }
            None => {
                has_versions.push(false.into());
                ver_seqs.push(0i64.into());
                ver_epochs.push(Vec::<u8>::new().into());
                ver_epoch_seqs.push(0i64.into());
            }
        }
        match stamps.get(idx).and_then(|s| s.as_ref()) {
            Some(op_stamp) => {
                let (sl, sc, sh) = op_stamp.stamp.to_db_tuple()?;
                has_stamps.push(true.into());
                stamp_ls.push(sl.into());
                stamp_cs.push(sc.into());
                stamp_hs.push(sh.into());
                origin_hosts.push(op_stamp.origin_host.clone().into());
            }
            None => {
                has_stamps.push(false.into());
                stamp_ls.push(0i64.into());
                stamp_cs.push(0i32.into());
                stamp_hs.push(Vec::<u8>::new().into());
                origin_hosts.push(String::new().into());
            }
        }
    }

    let mut binds = vec![Value::from(hash)];
    let sp = push_arr(&mut binds, ArrayType::String, spaces);
    let ky = push_arr(&mut binds, ArrayType::String, keys);
    let kh = push_arr(&mut binds, ArrayType::Bytes, key_hashes);
    let dsq = push_arr(&mut binds, ArrayType::BigInt, del_seqs);
    let dep = push_arr(&mut binds, ArrayType::Bytes, del_epochs);
    let deq = push_arr(&mut binds, ArrayType::BigInt, del_epoch_seqs);
    let hv = push_arr(&mut binds, ArrayType::Bool, has_versions);
    let vsq = push_arr(&mut binds, ArrayType::BigInt, ver_seqs);
    let vep = push_arr(&mut binds, ArrayType::Bytes, ver_epochs);
    let veq = push_arr(&mut binds, ArrayType::BigInt, ver_epoch_seqs);
    let hs = push_arr(&mut binds, ArrayType::Bool, has_stamps);
    let sl = push_arr(&mut binds, ArrayType::BigInt, stamp_ls);
    let sc = push_arr(&mut binds, ArrayType::Int, stamp_cs);
    let sh = push_arr(&mut binds, ArrayType::Bytes, stamp_hs);
    let oh = push_arr(&mut binds, ArrayType::String, origin_hosts);

    let sql = format!(
        "WITH req AS MATERIALIZED (
            SELECT u.\"space\", u.\"key\", u.\"key_hash\", u.\"del_seq\", u.\"del_epoch\", u.\"del_epoch_seq\",
                   u.\"has_version\", u.\"ver_seq\", u.\"ver_epoch\", u.\"ver_epoch_seq\",
                   u.\"has_stamp\", u.\"stamp_l\", u.\"stamp_c\", u.\"stamp_h\", u.\"origin_host\"
            FROM UNNEST(
                ${sp}::text[], ${ky}::text[], ${kh}::bytea[],
                ${dsq}::bigint[], ${dep}::bytea[], ${deq}::bigint[],
                ${hv}::bool[], ${vsq}::bigint[], ${vep}::bytea[], ${veq}::bigint[],
                ${hs}::bool[], ${sl}::bigint[], ${sc}::int4[], ${sh}::bytea[], ${oh}::text[]
            ) AS u(
                \"space\", \"key\", \"key_hash\", \"del_seq\", \"del_epoch\", \"del_epoch_seq\",
                \"has_version\", \"ver_seq\", \"ver_epoch\", \"ver_epoch_seq\",
                \"has_stamp\", \"stamp_l\", \"stamp_c\", \"stamp_h\", \"origin_host\"
            )
            ORDER BY u.\"space\", u.\"key\"
        ), targets AS MATERIALIZED (
            SELECT r.*,
                CASE
                    WHEN r.\"has_version\" THEN (
                        SELECT w.\"invocation\" FROM \"kv_write\" AS w
                        WHERE w.\"space\" = r.\"space\" AND w.\"key\" = r.\"key\"
                          AND w.\"seq\" = r.\"ver_seq\" AND w.\"epoch\" = r.\"ver_epoch\" AND w.\"epoch_seq\" = r.\"ver_epoch_seq\"
                        LIMIT 1
                    )
                    ELSE COALESCE(
                        (
                            SELECT ck.\"invocation\" FROM \"current_kv\" AS ck
                            WHERE ck.\"space\" = r.\"space\" AND ck.\"key\" = r.\"key\" AND ck.\"deleted\" = false
                            LIMIT 1
                        ),
                        (
                            SELECT w.\"invocation\" FROM \"kv_write\" AS w
                            WHERE w.\"space\" = r.\"space\" AND w.\"key\" = r.\"key\"
                            ORDER BY w.\"seq\" DESC, w.\"epoch\" DESC, w.\"epoch_seq\" DESC
                            LIMIT 1
                        )
                    )
                END AS \"deleted_invocation_id\"
            FROM req r
        ), missing AS (
            SELECT \"key\" FROM targets WHERE \"deleted_invocation_id\" IS NULL ORDER BY \"space\", \"key\" LIMIT 1
        ), del_ok AS MATERIALIZED (
            SELECT NOT EXISTS(SELECT 1 FROM missing) AS ok
        ), kv_del_ins AS (
            INSERT INTO \"kv_delete\" (\"key\", \"invocation_id\", \"space\", \"deleted_invocation_id\")
            SELECT t.\"key\", $1, t.\"space\", t.\"deleted_invocation_id\"
            FROM targets t CROSS JOIN del_ok WHERE del_ok.ok
            RETURNING 1
        ), kv_erasure_ins AS (
            INSERT INTO \"kv_erasure\" (
                \"space\", \"delete_invocation\", \"key\", \"key_hash\",
                \"delete_seq\", \"delete_epoch\", \"delete_epoch_seq\",
                \"accepted_at\", \"tier\", \"tier_source\", \"tier_reason\", \"deadline_at\", \"due_at\"
            )
            SELECT t.\"space\", $1, t.\"key\", t.\"key_hash\",
                   t.\"del_seq\", t.\"del_epoch\", t.\"del_epoch_seq\",
                   CURRENT_TIMESTAMP, 'unknown', 'none', 'no_entry',
                   CURRENT_TIMESTAMP + INTERVAL '7 days',
                   CURRENT_TIMESTAMP + INTERVAL '6 days'
            FROM targets t CROSS JOIN del_ok WHERE del_ok.ok
            RETURNING 1
        ), ck_upd AS (
            UPDATE \"current_kv\" AS ck
            SET \"deleted\" = true,
                \"seq\" = CASE WHEN (ck.\"seq\" < t.\"del_seq\")
                             OR (ck.\"seq\" = t.\"del_seq\" AND ck.\"epoch\" < t.\"del_epoch\")
                             OR (ck.\"seq\" = t.\"del_seq\" AND ck.\"epoch\" = t.\"del_epoch\" AND ck.\"epoch_seq\" < t.\"del_epoch_seq\")
                           THEN t.\"del_seq\" ELSE ck.\"seq\" END,
                \"epoch\" = CASE WHEN (ck.\"seq\" < t.\"del_seq\")
                               OR (ck.\"seq\" = t.\"del_seq\" AND ck.\"epoch\" < t.\"del_epoch\")
                               OR (ck.\"seq\" = t.\"del_seq\" AND ck.\"epoch\" = t.\"del_epoch\" AND ck.\"epoch_seq\" < t.\"del_epoch_seq\")
                             THEN t.\"del_epoch\" ELSE ck.\"epoch\" END,
                \"epoch_seq\" = CASE WHEN (ck.\"seq\" < t.\"del_seq\")
                                   OR (ck.\"seq\" = t.\"del_seq\" AND ck.\"epoch\" < t.\"del_epoch\")
                                   OR (ck.\"seq\" = t.\"del_seq\" AND ck.\"epoch\" = t.\"del_epoch\" AND ck.\"epoch_seq\" < t.\"del_epoch_seq\")
                                 THEN t.\"del_epoch_seq\" ELSE ck.\"epoch_seq\" END,
                \"stamp_l\" = CASE WHEN t.\"has_stamp\" THEN t.\"stamp_l\" ELSE ck.\"stamp_l\" END,
                \"stamp_c\" = CASE WHEN t.\"has_stamp\" THEN t.\"stamp_c\" ELSE ck.\"stamp_c\" END,
                \"stamp_h\" = CASE WHEN t.\"has_stamp\" THEN t.\"stamp_h\" ELSE ck.\"stamp_h\" END,
                \"origin_host\" = CASE WHEN t.\"has_stamp\" THEN t.\"origin_host\" ELSE ck.\"origin_host\" END
            FROM targets t CROSS JOIN del_ok
            WHERE del_ok.ok
              AND ck.\"space\" = t.\"space\"
              AND ck.\"key\" = t.\"key\"
              AND ck.\"invocation\" = t.\"deleted_invocation_id\"
            RETURNING 1
        )
        SELECT (SELECT \"key\" FROM missing) AS \"missing_key\",
               (SELECT COUNT(*)::bigint FROM kv_del_ins) AS \"deleted_count\",
               (SELECT COUNT(*)::bigint FROM kv_erasure_ins) AS \"erasure_count\""
    );
    let row = db
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            sql,
            binds,
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("KV delete batch returned no row".into()))?;
    if let Some(missing) = row.try_get::<Option<String>>("", "missing_key")? {
        let path: Path = missing
            .parse()
            .map_err(|_| DbErr::Custom("KV delete missing key invalid path".into()))?;
        return Err(InvocationError::MissingKvWrite(path).into());
    }
    let deleted_count = row.try_get::<i64>("", "deleted_count")?;
    let erasure_count = row.try_get::<i64>("", "erasure_count")?;
    if usize::try_from(deleted_count) != Ok(deletes.len())
        || usize::try_from(erasure_count) != Ok(deletes.len())
    {
        return Err(Error::Db(DbErr::Custom(format!(
            "KV delete batch wrote {deleted_count} deletes and {erasure_count} erasures for {} ops",
            deletes.len()
        ))));
    }
    Ok(())
}

/// Whether the `incoming` row should replace the `existing` `current_kv` row:
/// its position is strictly newer, or (TC-732) equal while the existing row is
/// a tombstone. A tombstone now carries its delete's own position, and a
/// `kv/del` and `kv/put` on one key in one invocation share that position;
/// the put must still win, as it did before deletes recorded positions.
fn incoming_supersedes(existing: current_kv::Entity, incoming: Alias) -> Condition {
    Condition::any()
        .add(incoming_is_newer(existing, incoming.clone()))
        .add(
            Condition::all()
                .add(
                    Expr::col((incoming.clone(), current_kv::Column::Seq))
                        .equals((existing, current_kv::Column::Seq)),
                )
                .add(
                    Expr::col((incoming.clone(), current_kv::Column::Epoch))
                        .equals((existing, current_kv::Column::Epoch)),
                )
                .add(
                    Expr::col((incoming, current_kv::Column::EpochSeq))
                        .equals((existing, current_kv::Column::EpochSeq)),
                )
                .add(Expr::col((existing, current_kv::Column::Deleted)).eq(true)),
        )
}

fn incoming_is_newer(existing: current_kv::Entity, incoming: Alias) -> Condition {
    Condition::any()
        .add(
            Expr::col((incoming.clone(), current_kv::Column::Seq))
                .gt(Expr::col((existing, current_kv::Column::Seq))),
        )
        .add(
            Condition::all()
                .add(
                    Expr::col((incoming.clone(), current_kv::Column::Seq))
                        .equals((existing, current_kv::Column::Seq)),
                )
                .add(
                    Expr::col((incoming.clone(), current_kv::Column::Epoch))
                        .gt(Expr::col((existing, current_kv::Column::Epoch))),
                ),
        )
        .add(
            Condition::all()
                .add(
                    Expr::col((incoming.clone(), current_kv::Column::Seq))
                        .equals((existing, current_kv::Column::Seq)),
                )
                .add(
                    Expr::col((incoming.clone(), current_kv::Column::Epoch))
                        .equals((existing, current_kv::Column::Epoch)),
                )
                .add(
                    Expr::col((incoming, current_kv::Column::EpochSeq))
                        .gt(Expr::col((existing, current_kv::Column::EpochSeq))),
                ),
        )
}

pub(crate) async fn upsert_current_kv<C: ConnectionTrait>(
    db: &C,
    write: kv_write::Model,
) -> Result<(), DbErr> {
    let current = current_kv::Model {
        space: write.space,
        key: write.key,
        invocation: write.invocation,
        seq: write.seq,
        epoch: write.epoch,
        epoch_seq: write.epoch_seq,
        value: write.value,
        generation: write.generation,
        metadata: write.metadata,
        size: write.size,
        deleted: false,
        stamp_l: write.stamp_l,
        stamp_c: write.stamp_c,
        stamp_h: write.stamp_h.clone(),
        origin_host: write.origin_host.clone(),
    };
    let mut conflict = OnConflict::columns([current_kv::Column::Space, current_kv::Column::Key]);
    if db.get_database_backend() == DatabaseBackend::MySql {
        // MySQL ignores ON CONFLICT's action WHERE. Keep the ordering fields
        // until last because ON DUPLICATE KEY assignments are evaluated left
        // to right. This mirrors `incoming_supersedes`: the equal-position
        // tombstone arm reads `deleted` before its own assignment flips it,
        // and the ordering fields it then no longer matches are equal anyway.
        const NEWER: &str = "VALUES(`seq`) > `seq` OR (VALUES(`seq`) = `seq` AND VALUES(`epoch`) > `epoch`) OR (VALUES(`seq`) = `seq` AND VALUES(`epoch`) = `epoch` AND VALUES(`epoch_seq`) > `epoch_seq`) OR (VALUES(`seq`) = `seq` AND VALUES(`epoch`) = `epoch` AND VALUES(`epoch_seq`) = `epoch_seq` AND `deleted`)";
        for (column, incoming) in [
            (current_kv::Column::Invocation, "invocation"),
            (current_kv::Column::Generation, "generation"),
            (current_kv::Column::Value, "value"),
            (current_kv::Column::Metadata, "metadata"),
            (current_kv::Column::Size, "size"),
            (current_kv::Column::Deleted, "deleted"),
            (current_kv::Column::StampL, "stamp_l"),
            (current_kv::Column::StampC, "stamp_c"),
            (current_kv::Column::StampH, "stamp_h"),
            (current_kv::Column::OriginHost, "origin_host"),
            (current_kv::Column::EpochSeq, "epoch_seq"),
            (current_kv::Column::Epoch, "epoch"),
            (current_kv::Column::Seq, "seq"),
        ] {
            conflict.value(
                column,
                Expr::cust(format!(
                    "CASE WHEN {NEWER} THEN VALUES(`{incoming}`) ELSE `{incoming}` END"
                )),
            );
        }
    } else {
        conflict
            .update_columns([
                current_kv::Column::Invocation,
                current_kv::Column::Seq,
                current_kv::Column::Epoch,
                current_kv::Column::EpochSeq,
                current_kv::Column::Value,
                current_kv::Column::Generation,
                current_kv::Column::Metadata,
                current_kv::Column::Size,
                current_kv::Column::Deleted,
                current_kv::Column::StampL,
                current_kv::Column::StampC,
                current_kv::Column::StampH,
                current_kv::Column::OriginHost,
            ])
            .action_cond_where(incoming_supersedes(
                current_kv::Entity,
                Alias::new("excluded"),
            ));
    }
    match current_kv::Entity::insert(current_kv::ActiveModel::from(current))
        .on_conflict(conflict.to_owned())
        .exec(db)
        .await
    {
        Ok(_) | Err(DbErr::RecordNotInserted) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Tombstone `key` if its live row is still the write `invocation` produced,
/// recording the delete's own `position` (TC-732) when it is newer than the
/// row's. The matching-invocation predicate keeps a delete from hiding a
/// later write to the same key.
#[cfg(test)]
pub(crate) async fn delete_current_kv_if_invocation<C: ConnectionTrait>(
    db: &C,
    space: &SpaceIdWrap,
    key: &str,
    invocation: Hash,
    position: (i64, Hash, i64),
) -> Result<(), DbErr> {
    delete_current_kv_if_invocation_with_stamp(db, space, key, invocation, position, None).await
}

async fn delete_current_kv_if_invocation_with_stamp<C: ConnectionTrait>(
    db: &C,
    space: &SpaceIdWrap,
    key: &str,
    invocation: Hash,
    position: (i64, Hash, i64),
    stamp: Option<&KvOpStamp>,
) -> Result<(), DbErr> {
    let (seq, epoch, epoch_seq) = position;
    let position_is_newer = Condition::any()
        .add(current_kv::Column::Seq.lt(seq))
        .add(
            Condition::all()
                .add(current_kv::Column::Seq.eq(seq))
                .add(current_kv::Column::Epoch.lt(epoch)),
        )
        .add(
            Condition::all()
                .add(current_kv::Column::Seq.eq(seq))
                .add(current_kv::Column::Epoch.eq(epoch))
                .add(current_kv::Column::EpochSeq.lt(epoch_seq)),
        );
    let mut update_adv = current_kv::Entity::update_many()
        .col_expr(current_kv::Column::Deleted, Expr::value(true))
        .col_expr(current_kv::Column::Seq, Expr::value(seq))
        .col_expr(current_kv::Column::Epoch, Expr::value(epoch))
        .col_expr(current_kv::Column::EpochSeq, Expr::value(epoch_seq));
    if let Some(op_stamp) = stamp {
        let (sl, sc, sh) = op_stamp.stamp.to_db_tuple()?;
        update_adv = update_adv
            .col_expr(current_kv::Column::StampL, Expr::value(sl))
            .col_expr(current_kv::Column::StampC, Expr::value(sc))
            .col_expr(current_kv::Column::StampH, Expr::value(sh))
            .col_expr(
                current_kv::Column::OriginHost,
                Expr::value(op_stamp.origin_host.clone()),
            );
    }
    let advanced = update_adv
        .filter(current_kv::Column::Space.eq(space.clone()))
        .filter(current_kv::Column::Key.eq(key))
        .filter(current_kv::Column::Invocation.eq(invocation))
        .filter(position_is_newer)
        .exec(db)
        .await?;
    if advanced.rows_affected == 0 {
        let mut update_same = current_kv::Entity::update_many()
            .col_expr(current_kv::Column::Deleted, Expr::value(true));
        if let Some(op_stamp) = stamp {
            let (sl, sc, sh) = op_stamp.stamp.to_db_tuple()?;
            update_same = update_same
                .col_expr(current_kv::Column::StampL, Expr::value(sl))
                .col_expr(current_kv::Column::StampC, Expr::value(sc))
                .col_expr(current_kv::Column::StampH, Expr::value(sh))
                .col_expr(
                    current_kv::Column::OriginHost,
                    Expr::value(op_stamp.origin_host.clone()),
                );
        }
        update_same
            .filter(current_kv::Column::Space.eq(space.clone()))
            .filter(current_kv::Column::Key.eq(key))
            .filter(current_kv::Column::Invocation.eq(invocation))
            .exec(db)
            .await?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct KvWebhookPayload {
    #[serde(rename = "type")]
    event_type: String,
    id: String,
    space: String,
    service: String,
    ability: String,
    path: Option<String>,
    actor: String,
    epoch: String,
    event_index: u32,
    timestamp: String,
}

async fn enqueue_kv_webhook_deliveries<C: ConnectionTrait>(
    db: &C,
    invocation_hash: Hash,
    actor: &str,
    issued_at: OffsetDateTime,
    parameters: &[VersionedOperation],
) -> Result<bool, DbErr> {
    let timestamp = issued_at
        .format(&Rfc3339)
        .expect("valid invocation timestamps should format as RFC3339");
    let mut cached_subscriptions = HashMap::<String, Vec<hook_subscription::Model>>::new();
    let mut event_indexes = HashMap::<String, u32>::new();
    let mut enqueued = false;

    for parameter in parameters {
        let (space, key, ability, epoch) = match parameter {
            VersionedOperation::KvWrite {
                space, key, epoch, ..
            } => (space, key, "tinycloud.kv/put", epoch),
            VersionedOperation::KvDelete {
                space, key, epoch, ..
            } => (space, key, "tinycloud.kv/del", epoch),
        };

        let space_id = space.to_string();
        let subscriptions = match cached_subscriptions.get(&space_id) {
            Some(subscriptions) => subscriptions,
            None => {
                let rows = hook_subscription::Entity::find()
                    .filter(
                        Condition::all()
                            .add(hook_subscription::Column::Active.eq(true))
                            .add(hook_subscription::Column::SpaceId.eq(space_id.clone()))
                            .add(hook_subscription::Column::TargetService.eq("kv")),
                    )
                    .all(db)
                    .await?;
                cached_subscriptions.insert(space_id.clone(), rows);
                cached_subscriptions
                    .get(&space_id)
                    .expect("inserted subscription cache entry should exist")
            }
        };

        if subscriptions.is_empty() {
            *event_indexes.entry(space_id).or_insert(0) += 1;
            continue;
        }

        let event_index = event_indexes.entry(space.to_string()).or_insert(0);
        let current_index = *event_index;
        let epoch_cid = epoch.to_cid(0x55).to_string();
        let event_id = format!("{epoch_cid}:{current_index}");
        let payload_json = serde_json::to_string(&KvWebhookPayload {
            event_type: "write".to_string(),
            id: event_id.clone(),
            space: space.to_string(),
            service: "kv".to_string(),
            ability: ability.to_string(),
            path: Some(key.to_string()),
            actor: actor.to_string(),
            epoch: epoch_cid,
            event_index: current_index,
            timestamp: timestamp.clone(),
        })
        .expect("KV webhook payload serialization should succeed");

        let pending = subscriptions
            .iter()
            .filter(|subscription| subscription_matches_event(subscription, key.as_str(), ability))
            .map(|subscription| {
                hook_delivery::ActiveModel::from(hook_delivery::Model {
                    id: hook_delivery_id(&subscription.id, &event_id),
                    subscription_id: subscription.id.clone(),
                    event_id: event_id.clone(),
                    payload_json: payload_json.clone(),
                    status: crate::db::HOOK_DELIVERY_STATUS_PENDING.to_string(),
                    attempts: 0,
                    next_attempt_at: None,
                    last_error: None,
                    created_at: timestamp.clone(),
                    delivered_at: None,
                })
            })
            .collect::<Vec<_>>();

        if !pending.is_empty() {
            hook_delivery::Entity::insert_many(pending)
                .on_conflict(
                    OnConflict::column(hook_delivery::Column::Id)
                        .do_nothing()
                        .to_owned(),
                )
                .exec(db)
                .await?;
            enqueued = true;
        }

        *event_index += 1;
    }

    let _ = invocation_hash;
    Ok(enqueued)
}

#[cfg(test)]
mod fused_save_tests;

#[cfg(test)]
mod policy_root_terminal_tests;

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn did_web_refusal_precedes_resolution() {
        use crate::test_support::did_resolution::*;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
        let listener = bound_listener();
        let issuer = format!(
            "did:web:127.0.0.1%3A{}",
            listener.local_addr().unwrap().port()
        );
        let ucan = signed_ucan(&issuer, &JWK::generate_ed25519().unwrap(), Algorithm::EdDSA);
        let result = super::verify_invocation(&ucan).await;
        assert!(
            matches!(result, Err(super::Error::InvalidInvocation(super::InvocationError::UnsupportedDidMethod(method))) if method == "web")
        );
        assert_no_connections(&[&listener]).await;
    }
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database, Statement, TransactionTrait,
    };
    use sea_orm_migration::MigratorTrait;
    use std::collections::BTreeMap;
    use tinycloud_auth::{
        resolver::DID_METHODS,
        resource::SpaceId,
        ssi::{dids::DIDBuf, jwk::JWK},
    };

    fn test_space(name: &str) -> SpaceId {
        let did: DIDBuf = DID_METHODS
            .generate(&JWK::generate_ed25519().unwrap(), "key")
            .unwrap();
        SpaceId::new(did, name.parse().unwrap()).unwrap()
    }

    #[test]
    fn authorization_errors_fit_the_inline_result_budget() {
        // Clippy's default large-error threshold is 128 bytes. Keep the shared
        // errors below it at their source, including the concrete model wrappers.
        for (name, size) in [
            ("InvocationError", std::mem::size_of::<InvocationError>()),
            ("invocation::Error", std::mem::size_of::<Error>()),
            (
                "DelegationError",
                std::mem::size_of::<crate::models::delegation::DelegationError>(),
            ),
            (
                "delegation::Error",
                std::mem::size_of::<crate::models::delegation::Error>(),
            ),
        ] {
            assert!(
                size <= 128,
                "{name} is {size} bytes, exceeding the 128-byte result budget"
            );
        }
    }

    fn test_write(space: &SpaceId, key: &str, label: &str, seq: i64) -> kv_write::Model {
        kv_write::Model {
            space: SpaceIdWrap(space.clone()),
            key: key.parse::<Path>().unwrap().into(),
            invocation: crate::hash::hash(format!("invocation-{label}").as_bytes()),
            seq,
            epoch: crate::hash::hash(format!("epoch-{label}").as_bytes()),
            epoch_seq: 0,
            value: crate::hash::hash(format!("value-{label}").as_bytes()),
            generation: 0,
            metadata: crate::types::Metadata(BTreeMap::from([(
                "label".to_string(),
                label.to_string(),
            )])),
            size: None,
            stamp_l: None,
            stamp_c: None,
            stamp_h: None,
            origin_host: None,
        }
    }

    #[tokio::test]
    async fn projection_updates_are_atomic_ordered_and_version_safe() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA foreign_keys = OFF".to_string(),
        ))
        .await
        .unwrap();
        let space = test_space("projection-atomic");
        let newer = test_write(&space, "ordered", "newer", 2);
        let older = test_write(&space, "ordered", "older", 1);

        for write in [newer.clone(), older.clone()] {
            let tx = db.begin().await.unwrap();
            kv_write::ActiveModel::from(write.clone())
                .insert(&tx)
                .await
                .unwrap();
            upsert_current_kv(&tx, write).await.unwrap();
            tx.commit().await.unwrap();
        }

        let current = current_kv::Entity::find_by_id((
            SpaceIdWrap(space.clone()),
            "ordered".parse::<Path>().unwrap().into(),
        ))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
        assert_eq!(current.invocation, newer.invocation);
        assert_eq!(kv_write::Entity::find().count(&db).await.unwrap(), 2);

        for (label, deleted) in [("delete-older", &older), ("delete-newer", &newer)] {
            let delete_invocation = crate::hash::hash(label.as_bytes());
            let tx = db.begin().await.unwrap();
            kv_delete::ActiveModel {
                invocation_id: Set(delete_invocation),
                space: Set(SpaceIdWrap(space.clone())),
                key: Set("ordered".parse::<Path>().unwrap().into()),
                deleted_invocation_id: Set(deleted.invocation),
            }
            .insert(&tx)
            .await
            .unwrap();
            delete_current_kv_if_invocation(
                &tx,
                &SpaceIdWrap(space.clone()),
                "ordered",
                deleted.invocation,
                (4, crate::hash::hash(format!("epoch-{label}").as_bytes()), 0),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let current = current_kv::Entity::find_by_id((
                SpaceIdWrap(space.clone()),
                "ordered".parse::<Path>().unwrap().into(),
            ))
            .one(&db)
            .await
            .unwrap();
            if label == "delete-older" {
                assert_eq!(current.unwrap().invocation, newer.invocation);
            } else {
                let watermark = current.unwrap();
                assert!(watermark.deleted);
                assert_eq!(watermark.invocation, newer.invocation);
            }
        }
        assert_eq!(kv_write::Entity::find().count(&db).await.unwrap(), 2);
        assert_eq!(kv_delete::Entity::find().count(&db).await.unwrap(), 2);

        let rolled_back = test_write(&space, "ordered", "rolled-back", 3);
        let tx = db.begin().await.unwrap();
        kv_write::ActiveModel::from(rolled_back.clone())
            .insert(&tx)
            .await
            .unwrap();
        upsert_current_kv(&tx, rolled_back).await.unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(kv_write::Entity::find().count(&db).await.unwrap(), 2);
        let watermark = current_kv::Entity::find_by_id((
            SpaceIdWrap(space),
            "ordered".parse::<Path>().unwrap().into(),
        ))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
        assert!(watermark.deleted);
        assert_eq!(watermark.invocation, newer.invocation);
    }

    #[tokio::test]
    async fn older_write_cannot_resurrect_a_deleted_newer_version() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA foreign_keys = OFF".to_string(),
        ))
        .await
        .unwrap();
        let space = test_space("projection-deleted-watermark");
        let newer = test_write(&space, "ordered", "newer-deleted", 2);
        let older = test_write(&space, "ordered", "older-late", 1);

        kv_write::ActiveModel::from(newer.clone())
            .insert(&db)
            .await
            .unwrap();
        upsert_current_kv(&db, newer.clone()).await.unwrap();
        kv_delete::ActiveModel {
            invocation_id: Set(crate::hash::hash(b"delete-newer")),
            space: Set(SpaceIdWrap(space.clone())),
            key: Set("ordered".parse::<Path>().unwrap().into()),
            deleted_invocation_id: Set(newer.invocation),
        }
        .insert(&db)
        .await
        .unwrap();
        delete_current_kv_if_invocation(
            &db,
            &SpaceIdWrap(space.clone()),
            "ordered",
            newer.invocation,
            (3, crate::hash::hash(b"epoch-delete-newer"), 0),
        )
        .await
        .unwrap();

        kv_write::ActiveModel::from(older.clone())
            .insert(&db)
            .await
            .unwrap();
        upsert_current_kv(&db, older).await.unwrap();

        let watermark = current_kv::Entity::find_by_id((
            SpaceIdWrap(space),
            "ordered".parse::<Path>().unwrap().into(),
        ))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
        assert!(watermark.deleted);
        assert_eq!(watermark.invocation, newer.invocation);
    }

    #[tokio::test]
    async fn conditional_upsert_uses_full_lexicographic_order() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let space = test_space("projection-order");

        let seq_newer = test_write(&space, "by-seq", "seq-newer", 2);
        let seq_older = test_write(&space, "by-seq", "seq-older", 1);
        for write in [seq_newer.clone(), seq_older] {
            upsert_current_kv(&db, write).await.unwrap();
        }

        let mut epoch_a = test_write(&space, "by-epoch", "epoch-a", 3);
        let mut epoch_b = test_write(&space, "by-epoch", "epoch-b", 3);
        let (epoch_newer, epoch_older) = if epoch_a.epoch > epoch_b.epoch {
            (epoch_a.clone(), epoch_b.clone())
        } else {
            (epoch_b.clone(), epoch_a.clone())
        };
        upsert_current_kv(&db, epoch_newer.clone()).await.unwrap();
        upsert_current_kv(&db, epoch_older).await.unwrap();

        epoch_a.key = "by-epoch-seq".parse::<Path>().unwrap().into();
        epoch_b.key = epoch_a.key.clone();
        epoch_a.epoch = crate::hash::hash(b"same-epoch");
        epoch_b.epoch = epoch_a.epoch;
        epoch_a.epoch_seq = 2;
        epoch_b.epoch_seq = 1;
        upsert_current_kv(&db, epoch_a.clone()).await.unwrap();
        upsert_current_kv(&db, epoch_b).await.unwrap();

        for (key, invocation) in [
            ("by-seq", seq_newer.invocation),
            ("by-epoch", epoch_newer.invocation),
            ("by-epoch-seq", epoch_a.invocation),
        ] {
            let current = current_kv::Entity::find_by_id((
                SpaceIdWrap(space.clone()),
                key.parse::<Path>().unwrap().into(),
            ))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
            assert_eq!(current.invocation, invocation);
        }
    }

    #[tokio::test]
    async fn existing_child_chain_is_rejected_after_parent_revocation() {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();

        for actor_id in ["did:key:owner", "did:key:parent", "did:key:child"] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        let parent_id = crate::hash::hash(b"parent");
        let child_id = crate::hash::hash(b"existing-child");
        for (id, delegator, delegatee) in [
            (parent_id, "did:key:owner", "did:key:parent"),
            (child_id, "did:key:parent", "did:key:child"),
        ] {
            delegation::ActiveModel {
                id: Set(id),
                delegator: Set(delegator.to_string()),
                delegatee: Set(delegatee.to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        parent_delegations::ActiveModel {
            parent: Set(parent_id),
            child: Set(child_id),
        }
        .insert(&db)
        .await
        .unwrap();
        revocation::ActiveModel {
            id: Set(crate::hash::hash(b"revocation")),
            revoker: Set("did:key:owner".to_string()),
            revoked: Set(parent_id),
            serialization: Set(b"revocation".to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(&db)
        .await
        .unwrap();

        assert_eq!(
            revocation::first_revoked_ancestor(&db, &child_id)
                .await
                .unwrap(),
            Some(parent_id.to_cid(0x55).to_string())
        );
    }

    #[test]
    fn kv_webhook_payload_serializes_with_type_field() {
        let payload = KvWebhookPayload {
            event_type: "write".to_string(),
            id: "epoch:0".to_string(),
            space: "tinycloud:space".to_string(),
            service: "kv".to_string(),
            ability: "tinycloud.kv/put".to_string(),
            path: Some("docs/1".to_string()),
            actor: "did:key:test".to_string(),
            epoch: "epoch".to_string(),
            event_index: 0,
            timestamp: "2026-01-01T00:00:00Z".to_string(),
        };

        let json = serde_json::to_value(payload).unwrap();
        assert_eq!(json.get("type").and_then(|v| v.as_str()), Some("write"));
    }

    // W1 (audit P0 finding 1) — caveats helper unit tests. We test the
    // pure-function `caveats_contain_child` and `extract_sql_caveat`
    // helpers here since they encode the spec rule that an invocation
    // cannot widen, drop, or replace the chain caveat. DB-backed tests
    // live next to the delegation::process integration tests so the
    // chain's persisted caveats actually round-trip through the abilities
    // row.
    fn make_sql_constrained_caveat(name: &str, sql: &str) -> Caveats {
        use serde_json::json;
        let mut map = BTreeMap::new();
        map.insert(
            "0".to_string(),
            json!({
                "mode": "constrained-statements",
                "readOnly": true,
                "statements": [{
                    "name": name,
                    "sql": sql,
                    "fixedParams": []
                }]
            }),
        );
        Caveats(map)
    }

    fn make_pinned_caveat(name: &str, sql: &str, index: i64, value: serde_json::Value) -> Caveats {
        use serde_json::json;
        let mut map = BTreeMap::new();
        map.insert(
            "0".to_string(),
            json!({
                "mode": "constrained-statements",
                "readOnly": true,
                "statements": [{
                    "name": name,
                    "sql": sql,
                    "fixedParams": [{"index": index, "value": value}]
                }]
            }),
        );
        Caveats(map)
    }

    #[test]
    fn invocation_caveats_must_match_parent_caveats_subset() {
        let parent = make_sql_constrained_caveat("get", "SELECT 1");
        let child_same = make_sql_constrained_caveat("get", "SELECT 1");
        let child_different_sql = make_sql_constrained_caveat("get", "SELECT 2");
        let child_added_stmt = {
            use serde_json::json;
            let mut map = BTreeMap::new();
            map.insert(
                "0".to_string(),
                json!({
                    "mode": "constrained-statements",
                    "readOnly": true,
                    "statements": [
                        {"name":"get","sql":"SELECT 1","fixedParams":[]},
                        {"name":"extra","sql":"SELECT 99","fixedParams":[]}
                    ]
                }),
            );
            Caveats(map)
        };

        caveats_contain_child(&parent, &child_same).expect("identical caveat must be contained");
        let err = caveats_contain_child(&parent, &child_different_sql)
            .expect_err("changing bound SQL must be rejected");
        assert!(
            err == "containment-sql-statement-added" || err == "child-caveats-not-subset-of-parent",
            "unexpected reason: {err}",
        );
        caveats_contain_child(&parent, &child_added_stmt)
            .expect_err("child must not add statements the parent never granted");
    }

    #[test]
    fn invocation_dropping_chain_caveat_is_rejected() {
        let parent = make_sql_constrained_caveat("get", "SELECT 1");
        let child_empty = Caveats::default();
        let err = caveats_contain_child(&parent, &child_empty)
            .expect_err("child cannot drop the parent's caveat");
        assert_eq!(err, "containment-caveat-required");
    }

    #[test]
    fn invocation_widening_pinned_fixed_param_is_rejected() {
        let parent =
            make_pinned_caveat("get", "SELECT * FROM t WHERE id=?", 0, serde_json::json!(7));
        let child = make_sql_constrained_caveat("get", "SELECT * FROM t WHERE id=?");
        let err = caveats_contain_child(&parent, &child)
            .expect_err("child dropping pinned fixedParam must be rejected");
        assert_eq!(err, "containment-sql-fixed-param-dropped");
    }

    #[test]
    fn invocation_with_no_chain_caveat_can_be_any() {
        let parent = Caveats::default();
        let child_with_constraints = make_sql_constrained_caveat("get", "SELECT 1");
        caveats_contain_child(&parent, &child_with_constraints)
            .expect("narrowing on an unconstrained parent must be allowed");
    }

    #[test]
    fn invocation_selector_below_a_chain_prefix_is_contained() {
        fn selector(kind: &str, value: &str) -> Caveats {
            Caveats(BTreeMap::from([(
                "0".to_string(),
                serde_json::json!({
                    "type": "xyz.tinycloud.resource/selector",
                    "kind": kind,
                    "value": value,
                }),
            )]))
        }
        let root = "tinycloud:pkh:eip155:1:0xabc:team/kv/shared";
        let writer = format!("{root}/0x5b6a1F190D07AF8A27CF768F357CD5E4dF76C097");
        caveats_contain_child(&selector("prefix", root), &selector("prefix", &writer))
            .expect("a writer folder is below the root prefix");
        caveats_contain_child(&selector("prefix", root), &selector("exact", &writer))
            .expect("an exact key is below the root prefix");
        caveats_contain_child(
            &selector("prefix", &writer),
            &selector(
                "prefix",
                &format!("{root}/0x0000000000000000000000000000000000000001"),
            ),
        )
        .expect_err("another writer's folder is not below this writer's prefix");
        caveats_contain_child(
            &selector("prefix", root),
            &selector("prefix", &format!("{root}-sibling")),
        )
        .expect_err("a sibling sharing the text prefix is not contained");
        caveats_contain_child(&selector("exact", root), &selector("prefix", root))
            .expect_err("an exact grant does not contain a prefix");
        caveats_contain_child(&selector("prefix", root), &Caveats::default())
            .expect_err("dropping the chain selector is refused");
    }

    async fn caveat_chain_db(
        resource: &str,
        ability: &str,
        parent_caveats: Caveats,
    ) -> (DatabaseConnection, tinycloud_auth::ipld_core::cid::Cid) {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        for actor_id in ["did:key:owner", "did:key:alias"] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        let id = crate::hash::hash(format!("parent-{ability}").as_bytes());
        delegation::ActiveModel {
            id: Set(id),
            delegator: Set("did:key:owner".to_string()),
            delegatee: Set("did:key:alias".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(id.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&db)
        .await
        .unwrap();
        abilities::ActiveModel {
            delegation: Set(id),
            resource: Set(resource.parse().unwrap()),
            ability: Set(ability.to_string().try_into().unwrap()),
            caveats: Set(parent_caveats),
        }
        .insert(&db)
        .await
        .unwrap();
        (db, id.to_cid(0x55))
    }

    fn caveat_capability(
        resource: &str,
        ability: &str,
        caveats: Caveats,
    ) -> crate::util::Capability {
        crate::util::Capability {
            resource: resource.parse().unwrap(),
            ability: ability.to_string().try_into().unwrap(),
            caveats,
        }
    }

    #[tokio::test]
    async fn signed_invocations_require_registered_policy_terminals() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        assert_signed_policy_terminals(&db).await;
    }

    #[tokio::test]
    async fn postgres_signed_invocations_require_registered_policy_terminals() {
        let Some(fixture) = crate::test_support::PostgresTestSchema::new(
            "postgres_signed_invocations_require_registered_policy_terminals",
        )
        .await
        else {
            return;
        };
        assert_signed_policy_terminals(&fixture.conn).await;
    }

    async fn assert_signed_policy_terminals(db: &DatabaseConnection) {
        use crate::events::{Delegation, SerializedEvent, TinyCloudDelegation};
        use tinycloud_auth::{
            ssi::{claims::jwt::NumericDate, jwk::Algorithm, ucan::Payload},
            ucan_capabilities_object::Capabilities,
        };
        fn identity() -> (JWK, String) {
            let key = JWK::generate_ed25519().unwrap();
            let did = DID_METHODS.generate(&key, "key").unwrap().to_string();
            (key, did)
        }
        fn token(
            (key, issuer): (&JWK, &str),
            audience: &str,
            resource: &str,
            ability: &str,
            proof: Vec<tinycloud_auth::ipld_core::cid::Cid>,
            facts: Option<Vec<serde_json::Value>>,
            now: i64,
        ) -> String {
            let mut caps = Capabilities::<serde_json::Value>::new();
            caps.with_action(
                resource.parse().unwrap(),
                ability.parse().unwrap(),
                [BTreeMap::new()],
            );
            Payload {
                issuer: issuer.parse().unwrap(),
                audience: audience.parse().unwrap(),
                expiration: NumericDate::try_from_seconds((now + 300) as f64).unwrap(),
                not_before: Some(NumericDate::try_from_seconds((now - 1) as f64).unwrap()),
                nonce: None,
                facts,
                proof,
                attenuation: caps,
            }
            .sign(Algorithm::EdDSA, key)
            .unwrap()
            .encode()
            .unwrap()
        }
        use std::sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Arc,
        };
        let registry_queries = Arc::new(AtomicUsize::new(0));
        let registry_nanos = Arc::new(AtomicU64::new(0));
        let (queries, nanos) = (registry_queries.clone(), registry_nanos.clone());
        let mut measured_db = db.clone();
        measured_db.set_metric_callback(move |info| {
            if info.statement.sql.starts_with("SELECT")
                && info.statement.sql.contains("\"policy_v3_root\"")
            {
                queries.fetch_add(1, Ordering::Relaxed);
                nanos.fetch_add(info.elapsed.as_nanos() as u64, Ordering::Relaxed);
            }
        });
        let db = &measured_db;
        for (service, action) in [
            ("sql", "read"),
            ("duckdb", "read"),
            ("kv", "get"),
            ("kv", "put"),
            ("kv", "del"),
            ("kv", "delete"),
            ("kv", "list"),
            ("kv", "metadata"),
            ("capabilities", "read"),
            ("encryption", "decrypt"),
            ("encryption", "key.create"),
        ] {
            let (owner_key, owner) = identity();
            let (holder_key, holder) = identity();
            let (child_key, child) = identity();
            let space = SpaceId::new(owner.parse().unwrap(), "files".parse().unwrap()).unwrap();
            let resource = if service == "encryption" {
                format!("urn:tinycloud:encryption:{owner}:default/docs/key")
            } else {
                format!(
                    "{space}/{service}/{}",
                    if service == "capabilities" {
                        "all"
                    } else {
                        "db"
                    }
                )
            };
            let ability = format!("tinycloud.{service}/{action}");
            let now = OffsetDateTime::now_utc();
            let invoke = |key: &JWK, issuer: &str, parents: Vec<_>| {
                let encoded = token(
                    (key, issuer),
                    &owner,
                    &resource,
                    &ability,
                    parents,
                    None,
                    now.unix_timestamp(),
                );
                util::InvocationInfo::try_from(TinyCloudInvocation::decode(&encoded).unwrap())
                    .unwrap()
            };
            assert!(
                verify_and_authorize(db, &invoke(&holder_key, &holder, vec![]), now)
                    .await
                    .is_err()
            );
            let ordinary = token(
                (&holder_key, &holder),
                &holder,
                &resource,
                &ability,
                vec![],
                None,
                now.unix_timestamp(),
            );
            let ordinary = Delegation::from_header_ser::<TinyCloudDelegation>(&ordinary).unwrap();
            assert!(delegation::process(db, &ordinary, None).await.is_err());
            let grant = token(
                (&owner_key, &owner),
                &holder,
                &resource,
                &ability,
                vec![],
                None,
                now.unix_timestamp(),
            );
            let grant = Delegation::from_header_ser::<TinyCloudDelegation>(&grant).unwrap();
            let grant_cid = grant.content_hash().to_cid(0x55);
            assert!(
                verify_and_authorize(db, &invoke(&holder_key, &holder, vec![grant_cid]), now)
                    .await
                    .is_err()
            );
            delegation::process(db, &grant, None).await.unwrap();
            verify_and_authorize(db, &invoke(&holder_key, &holder, vec![grant_cid]), now)
                .await
                .unwrap();
            let child_grant = token(
                (&holder_key, &holder),
                &child,
                &resource,
                &ability,
                vec![grant_cid],
                None,
                now.unix_timestamp(),
            );
            let child_grant =
                Delegation::from_header_ser::<TinyCloudDelegation>(&child_grant).unwrap();
            delegation::process(db, &child_grant, None).await.unwrap();
            verify_and_authorize(
                db,
                &invoke(
                    &child_key,
                    &child,
                    vec![child_grant.content_hash().to_cid(0x55)],
                ),
                now,
            )
            .await
            .unwrap();
            let facts = serde_json::json!({
                "role": "policy-authority", "mode": "policy-source", "ownerDid": holder,
                "policyId": "test-policy", "policyDigestHex": "test-digest", "policyCid": "test-policy-cid",
                "contentSourceDigestHex": "test-source", "capabilityCeilingHashHex": "test-ceiling",
                "nativeProjectionHashHex": "test-projection", "nodeAudience": owner,
            });
            let root = token(
                (&holder_key, &holder),
                &holder,
                &resource,
                &ability,
                vec![],
                Some(vec![facts]),
                now.unix_timestamp() - 180,
            );
            let root = SerializedEvent::<util::DelegationInfo>::from_header_ser::<
                TinyCloudDelegation,
            >(&root)
            .unwrap();
            assert!(root.0.parents.is_empty());
            assert!(!is_root_authority(
                &root.0.capabilities[0],
                &root.0.delegator
            ));
            delegation::process(db, &root, None).await.unwrap();
            let root_cid = root.content_hash().to_cid(0x55);
            let invocation = invoke(&holder_key, &holder, vec![root_cid]);
            assert!(matches!(
                verify_and_authorize(db, &invocation, now).await,
                Err(Error::InvalidInvocation(
                    InvocationError::UnauthorizedAction(_, _)
                ))
            ));
            // The holder has a valid owner grant before this registry fixture is inserted.
            authorize_holder(db, &holder, &root.0.capabilities, &[grant_cid], now)
                .await
                .unwrap();
            policy_v3_root::ActiveModel {
                root_cid: Set(root_cid.to_string()),
                policy_cid: Set("test-policy-cid".into()),
                role: Set("policy-authority".into()),
                authorization_bytes: Set(vec![]),
                status_checkpoint_bytes: Set(None),
                previous_checkpoint_digest_hex: Set(None),
                status_sequence: Set(1),
                admission_epoch: Set(0),
                status_checked_at: Set(None),
                status_fresh_until: Set(None),
                revoked_at: Set(None),
                revocation_bytes: Set(None),
            }
            .insert(db)
            .await
            .unwrap();
            verify_and_authorize(db, &invocation, now).await.unwrap();
            let batch = (0..100)
                .map(|index| {
                    let mut capability = root.0.capabilities[0].clone();
                    if service == "kv" {
                        capability.resource = format!("{resource}/key{index}").parse().unwrap();
                    }
                    capability
                })
                .collect::<Vec<_>>();
            let before = registry_queries.load(Ordering::Relaxed);
            authorize_holder(db, &holder, &batch, &[grant_cid], now)
                .await
                .unwrap();
            assert_eq!(
                registry_queries.load(Ordering::Relaxed),
                before,
                "owner-only chain must not look up registry"
            );
            let before = registry_queries.load(Ordering::Relaxed);
            let nanos_before = registry_nanos.load(Ordering::Relaxed);
            authorize_holder(db, &holder, &batch, &[root_cid], now)
                .await
                .unwrap();
            assert_eq!(
                registry_queries.load(Ordering::Relaxed) - before,
                1,
                "batch must look up registry once"
            );
            eprintln!(
                "{:?} {ability}: registry lookups owner=0, registered batch100=1, elapsed={}ns",
                db.get_database_backend(),
                registry_nanos.load(Ordering::Relaxed) - nanos_before
            );

            for (revoked_at, revocation_bytes) in [
                (Some("2026-01-01T00:00:00Z".to_owned()), None),
                (None, Some(vec![1_u8])),
                (Some("2026-01-01T00:00:00Z".to_owned()), Some(vec![1_u8])),
            ] {
                policy_v3_root::Entity::update_many()
                    .col_expr(policy_v3_root::Column::RevokedAt, Expr::value(revoked_at))
                    .col_expr(
                        policy_v3_root::Column::RevocationBytes,
                        Expr::value(revocation_bytes),
                    )
                    .filter(policy_v3_root::Column::RootCid.eq(root_cid.to_string()))
                    .exec(db)
                    .await
                    .unwrap();
                assert!(matches!(
                    verify_and_authorize(db, &invocation, now).await,
                    Err(Error::InvalidInvocation(
                        InvocationError::DelegationRevoked(cid)
                    )) if cid == root_cid.to_string()
                ));
            }
            policy_v3_root::Entity::update_many()
                .col_expr(
                    policy_v3_root::Column::RevokedAt,
                    Expr::value(Option::<String>::None),
                )
                .col_expr(
                    policy_v3_root::Column::RevocationBytes,
                    Expr::value(Option::<Vec<u8>>::None),
                )
                .filter(policy_v3_root::Column::RootCid.eq(root_cid.to_string()))
                .exec(db)
                .await
                .unwrap();
            // The signed root expires at now + 120; the invocation and owner grant at now + 300.
            assert!(matches!(
                verify_and_authorize(db, &invocation, now + time::Duration::seconds(121)).await,
                Err(Error::InvalidInvocation(
                    InvocationError::UnauthorizedAction(_, _)
                ))
            ));
            db.execute_unprepared(
                "ALTER TABLE policy_v3_root RENAME TO policy_v3_root_unavailable",
            )
            .await
            .unwrap();
            let result = verify_and_authorize(db, &invocation, now).await;
            db.execute_unprepared(
                "ALTER TABLE policy_v3_root_unavailable RENAME TO policy_v3_root",
            )
            .await
            .unwrap();
            assert!(
                matches!(result, Err(Error::Db(_))),
                "registry query failure must refuse: {result:?}"
            );
        }
    }

    fn tables_caveat() -> Caveats {
        Caveats(BTreeMap::from([(
            "tables".to_string(),
            serde_json::json!(["a"]),
        )]))
    }

    fn mixed_sql_caveat() -> Caveats {
        let mut caveats = make_sql_constrained_caveat("get", "SELECT 1");
        caveats
            .0
            .insert("tables".to_string(), serde_json::json!(["a"]));
        caveats
    }

    #[tokio::test]
    async fn sql_invocation_with_unsupported_caveat_is_refused() {
        let resource = "tinycloud:key:owner:files/sql/db";
        let (db, parent) =
            caveat_chain_db(resource, "tinycloud.sql/read", Caveats::default()).await;
        let capability = caveat_capability(resource, "tinycloud.sql/read", tables_caveat());
        let err = crate::models::invocation::authorize_holder(
            &db,
            "did:key:alias",
            &[capability],
            &[parent],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::UnsupportedCaveat(_))
            ),
            "unexpected rejection: {err:?}"
        );
    }

    #[tokio::test]
    async fn stored_unsupported_sql_row_does_not_cover_invocation() {
        let resource = "tinycloud:key:owner:files/sql/db";
        let (db, parent) =
            caveat_chain_db(resource, "tinycloud.sql/read", mixed_sql_caveat()).await;
        let capability = caveat_capability(
            resource,
            "tinycloud.sql/read",
            make_sql_constrained_caveat("get", "SELECT 1"),
        );
        let err = crate::models::invocation::authorize_holder(
            &db,
            "did:key:alias",
            &[capability],
            &[parent],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::UnauthorizedAction(_, _))
            ),
            "unexpected rejection: {err:?}"
        );
    }

    #[tokio::test]
    async fn sql_constrained_profile_grant_authorizes_invocation() {
        let resource = "tinycloud:key:owner:files/sql/db";
        let caveats = make_sql_constrained_caveat("get", "SELECT 1");
        let (db, parent) = caveat_chain_db(resource, "tinycloud.sql/read", caveats.clone()).await;
        crate::models::invocation::authorize_holder(
            &db,
            "did:key:alias",
            &[caveat_capability(resource, "tinycloud.sql/read", caveats)],
            &[parent],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("a matching constrained-statements grant authorizes");
    }

    fn delegated_form_caveat(list: serde_json::Value) -> Caveats {
        Caveats(BTreeMap::from([("0".to_string(), list)]))
    }

    async fn holder_under(
        db: &DatabaseConnection,
        parent: tinycloud_auth::ipld_core::cid::Cid,
        own: Caveats,
        setting: bool,
    ) -> Result<(), Error> {
        let resource = "tinycloud:key:owner:files/sql/db";
        crate::models::invocation::authorize_holder_with_setting(
            db,
            "did:key:alias",
            &[caveat_capability(resource, "tinycloud.sql/read", own)],
            &[parent],
            OffsetDateTime::now_utc(),
            setting,
        )
        .await
    }

    fn not_subset_of_chain(error: &Error) -> bool {
        matches!(
            error,
            Error::InvalidInvocation(InvocationError::CaveatsNotContained(reason))
                if reason == "invocation-caveats-not-subset-of-chain"
        )
    }

    /// TC-1791: with the setting on, a stored delegated `tables` form does not
    /// refuse an invocation whose own capability carries no caveat (the chain's
    /// restriction is applied when the request runs), and an invocation cannot
    /// carry the form itself. With the setting off the stored form is refused
    /// as any non-profile caveat is.
    #[tokio::test]
    async fn stored_delegated_form_covers_an_invocation_only_with_the_setting_on() {
        let resource = "tinycloud:key:owner:files/sql/db";
        let stored = delegated_form_caveat(serde_json::json!({"tables": ["a"]}));
        let (db, parent) = caveat_chain_db(resource, "tinycloud.sql/read", stored).await;
        holder_under(&db, parent, Caveats::default(), true)
            .await
            .expect("a stored delegated form covers an invocation without a caveat");

        for own in [
            delegated_form_caveat(serde_json::json!({"tables": ["a"]})),
            delegated_form_caveat(serde_json::json!({"tables": ["b"]})),
            make_sql_constrained_caveat("get", "SELECT 1"),
        ] {
            let err = holder_under(&db, parent, own, true).await.unwrap_err();
            assert!(
                matches!(&err, Error::InvalidInvocation(_)),
                "unexpected rejection: {err:?}"
            );
        }

        // Setting off: refused as any non-profile stored caveat is, and an
        // invocation capability carrying the form is an unsupported caveat.
        let err = holder_under(&db, parent, Caveats::default(), false)
            .await
            .unwrap_err();
        assert!(not_subset_of_chain(&err), "unexpected rejection: {err:?}");
        let err = holder_under(
            &db,
            parent,
            delegated_form_caveat(serde_json::json!({"tables": ["a"]})),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::UnsupportedCaveat(_))
            ),
            "unexpected rejection: {err:?}"
        );
    }

    /// TC-1791: with the setting on, a stored grant of only empty entries
    /// imposes nothing; with it off it is refused.
    #[tokio::test]
    async fn stored_grant_of_only_empty_entries_covers_any_invocation_only_with_the_setting_on() {
        let resource = "tinycloud:key:owner:files/sql/db";
        let stored = Caveats(BTreeMap::from([
            ("0".to_string(), serde_json::json!({})),
            ("1".to_string(), serde_json::json!({})),
        ]));
        let (db, parent) = caveat_chain_db(resource, "tinycloud.sql/read", stored).await;
        for own in [
            Caveats::default(),
            make_sql_constrained_caveat("get", "SELECT 1"),
        ] {
            holder_under(&db, parent, own.clone(), true)
                .await
                .expect("empty entries restrict nothing");
            let err = holder_under(&db, parent, own, false).await.unwrap_err();
            assert!(not_subset_of_chain(&err), "unexpected rejection: {err:?}");
        }
    }

    #[tokio::test]
    async fn duckdb_invocation_with_caveat_is_refused() {
        let resource = "tinycloud:key:owner:files/duckdb/db";
        let (db, parent) =
            caveat_chain_db(resource, "tinycloud.duckdb/read", Caveats::default()).await;
        let capability = caveat_capability(resource, "tinycloud.duckdb/read", tables_caveat());
        let err = crate::models::invocation::authorize_holder(
            &db,
            "did:key:alias",
            &[capability],
            &[parent],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::UnsupportedCaveat(_))
            ),
            "unexpected rejection: {err:?}"
        );
    }

    #[tokio::test]
    async fn duckdb_empty_caveat_grant_authorizes_invocation() {
        let resource = "tinycloud:key:owner:files/duckdb/db";
        let (db, parent) =
            caveat_chain_db(resource, "tinycloud.duckdb/read", Caveats::default()).await;
        crate::models::invocation::authorize_holder(
            &db,
            "did:key:alias",
            &[caveat_capability(
                resource,
                "tinycloud.duckdb/read",
                Caveats::default(),
            )],
            &[parent],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("an empty-caveat DuckDB grant authorizes");
    }

    const KEY_OWNER: &str = "did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    const KEY_OTHER: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    async fn empty_db() -> DatabaseConnection {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        db
    }

    /// The owner invoking a key under its own namespace needs no parents.
    #[tokio::test]
    async fn owner_invokes_own_key_without_parents() {
        let db = empty_db().await;
        let resource = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/tinychat");
        let capability = caveat_capability(
            &resource,
            "tinycloud.encryption/key.create",
            Caveats::default(),
        );
        crate::models::invocation::authorize_holder(
            &db,
            KEY_OWNER,
            &[capability],
            &[],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("owner is root authority for own keys");
    }

    /// A key prefix names a namespace and is refused as an invocation target,
    /// including for its owner.
    #[tokio::test]
    async fn key_prefix_is_not_invocable_even_by_owner() {
        let db = empty_db().await;
        let resource = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/tinychat/");
        let capability = caveat_capability(
            &resource,
            "tinycloud.encryption/key.create",
            Caveats::default(),
        );
        let err = crate::models::invocation::authorize_holder(
            &db,
            KEY_OWNER,
            &[capability],
            &[],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::EncryptionPrefixNotInvocable)
            ),
            "unexpected rejection: {err:?}"
        );
    }

    /// A key invoked by a principal that does not own it must cite parents.
    #[tokio::test]
    async fn non_owner_key_invocation_without_parents_is_refused() {
        let db = empty_db().await;
        let resource = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/tinychat");
        let capability = caveat_capability(
            &resource,
            "tinycloud.encryption/key.create",
            Caveats::default(),
        );
        let err = crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[capability],
            &[],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::MissingParents)
            ),
            "unexpected rejection: {err:?}"
        );
    }

    /// Malformed key identifiers are refused as invocation targets, including for the owner.
    #[tokio::test]
    async fn malformed_key_identifiers_are_refused_in_invocations() {
        let db = empty_db().await;
        let mut skipped = 0;
        for resource in crate::encryption_network::key_id::MALFORMED_KEY_IDS {
            // Ids that fail URI parsing cannot be built into a capability, so there is nothing to admit or refuse.
            if resource.parse::<crate::types::Resource>().is_err() {
                skipped += 1;
                continue;
            }
            let capability = caveat_capability(
                resource,
                "tinycloud.encryption/key.create",
                Caveats::default(),
            );
            let result = crate::models::invocation::authorize_holder(
                &db,
                KEY_OWNER,
                &[capability],
                &[],
                OffsetDateTime::now_utc(),
            )
            .await;
            let err = match result {
                Err(err) => err,
                Ok(_) => panic!("accepted malformed key identifier: {resource}"),
            };
            assert!(
                matches!(
                    &err,
                    Error::InvalidInvocation(InvocationError::MissingParents)
                ),
                "unexpected rejection for {resource}: {err:?}"
            );
        }
        assert_eq!(
            skipped, 4,
            "URI-invalid key identifiers in MALFORMED_KEY_IDS"
        );
    }

    /// An owner-issued prefix grant, re-delegated for one exact key, admits an
    /// invocation of that key and refuses a sibling prefix that only shares its text.
    #[tokio::test]
    async fn chained_key_grant_admits_exact_key_and_refuses_sibling_prefix() {
        const KEY_MIDDLE: &str = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let db = empty_db().await;
        for actor_id in [KEY_OWNER, KEY_MIDDLE, KEY_OTHER] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        let prefix_grant = crate::hash::hash(b"owner-prefix-grant");
        let key_grant = crate::hash::hash(b"middle-exact-key-grant");
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/");
        let key = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/x");
        for (id, delegator, delegatee, resource) in [
            (prefix_grant, KEY_OWNER, KEY_MIDDLE, prefix.as_str()),
            (key_grant, KEY_MIDDLE, KEY_OTHER, key.as_str()),
        ] {
            delegation::ActiveModel {
                id: Set(id),
                delegator: Set(delegator.to_string()),
                delegatee: Set(delegatee.to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&db)
            .await
            .unwrap();
            delegation_mode::ActiveModel {
                delegation_id: Set(id),
                mode: Set("attenuable".to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
            abilities::ActiveModel {
                delegation: Set(id),
                resource: Set(resource.parse().unwrap()),
                ability: Set("tinycloud.encryption/decrypt"
                    .to_string()
                    .try_into()
                    .unwrap()),
                caveats: Set(Caveats::default()),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        parent_delegations::ActiveModel {
            parent: Set(prefix_grant),
            child: Set(key_grant),
        }
        .insert(&db)
        .await
        .unwrap();

        let capability =
            caveat_capability(&key, "tinycloud.encryption/decrypt", Caveats::default());
        crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[capability],
            &[key_grant.to_cid(0x55)],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("chained exact-key grant admits its key");

        let sibling = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foobar/x");
        let capability =
            caveat_capability(&sibling, "tinycloud.encryption/decrypt", Caveats::default());
        let err = crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[capability],
            &[key_grant.to_cid(0x55)],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::UnauthorizedAction(_, _))
            ),
            "unexpected rejection: {err:?}"
        );
    }

    /// TC-4322: an owner grant of decrypt + key.create on exactly the
    /// TinyChat bot-history secret key admits that key and refuses the network
    /// root, a string-prefix sibling, a sibling, a child, and the same path on
    /// another owner's network.
    #[tokio::test]
    async fn tc4322_bot_history_key_grant_is_exact() {
        const OTHER_OWNER: &str = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let db = empty_db().await;
        for actor_id in [KEY_OWNER, KEY_OTHER] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        let base = format!("urn:tinycloud:encryption:{KEY_OWNER}:default");
        let key = format!("{base}/secrets/scoped/tinychat-bot-history/bot-history");
        let abilities_granted = [
            "tinycloud.encryption/decrypt",
            "tinycloud.encryption/key.create",
        ];

        let grant = crate::hash::hash(b"tc4322-owner-bot-history-grant");
        delegation::ActiveModel {
            id: Set(grant),
            delegator: Set(KEY_OWNER.to_string()),
            delegatee: Set(KEY_OTHER.to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(grant.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&db)
        .await
        .unwrap();
        delegation_mode::ActiveModel {
            delegation_id: Set(grant),
            mode: Set("attenuable".to_string()),
        }
        .insert(&db)
        .await
        .unwrap();
        for ability in abilities_granted {
            abilities::ActiveModel {
                delegation: Set(grant),
                resource: Set(key.parse().unwrap()),
                ability: Set(ability.to_string().try_into().unwrap()),
                caveats: Set(Caveats::default()),
            }
            .insert(&db)
            .await
            .unwrap();
        }

        let refused = [
            ("root", base.clone()),
            (
                "string-prefix sibling",
                format!("{base}/secrets/scoped/tinychat-bot-history/bot-history2"),
            ),
            (
                "sibling",
                format!("{base}/secrets/scoped/tinychat-bot-history/other"),
            ),
            (
                "child",
                format!("{base}/secrets/scoped/tinychat-bot-history/bot-history/x"),
            ),
            (
                "other owner network",
                format!(
                    "urn:tinycloud:encryption:{OTHER_OWNER}:default/secrets/scoped/tinychat-bot-history/bot-history"
                ),
            ),
        ];

        for ability in abilities_granted {
            crate::models::invocation::authorize_holder(
                &db,
                KEY_OTHER,
                &[caveat_capability(&key, ability, Caveats::default())],
                &[grant.to_cid(0x55)],
                OffsetDateTime::now_utc(),
            )
            .await
            .expect("exact bot-history key is admitted");

            for (case, resource) in &refused {
                let result = crate::models::invocation::authorize_holder(
                    &db,
                    KEY_OTHER,
                    &[caveat_capability(resource, ability, Caveats::default())],
                    &[grant.to_cid(0x55)],
                    OffsetDateTime::now_utc(),
                )
                .await;
                let err = match result {
                    Ok(()) => panic!("{ability} {case} {resource} was ALLOWED"),
                    Err(err) => err,
                };
                assert!(
                    matches!(
                        &err,
                        Error::InvalidInvocation(InvocationError::UnauthorizedAction(_, _))
                    ),
                    "unexpected rejection for {ability} {case}: {err:?}"
                );
            }
        }
    }

    /// The owner invoking an `apps/` key under its own namespace needs no parents.
    #[tokio::test]
    async fn owner_invokes_own_app_key_without_parents() {
        let db = empty_db().await;
        let resource = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/tinychat/x");
        let capability = caveat_capability(
            &resource,
            "tinycloud.encryption/key.create",
            Caveats::default(),
        );
        crate::models::invocation::authorize_holder(
            &db,
            KEY_OWNER,
            &[capability],
            &[],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("owner is root authority for own app keys");
    }

    /// An `apps/` prefix is refused as an invocation target, including for its owner.
    #[tokio::test]
    async fn app_key_prefix_is_not_invocable_even_by_owner() {
        let db = empty_db().await;
        let resource = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/tinychat/");
        let capability = caveat_capability(
            &resource,
            "tinycloud.encryption/key.create",
            Caveats::default(),
        );
        let err = crate::models::invocation::authorize_holder(
            &db,
            KEY_OWNER,
            &[capability],
            &[],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::EncryptionPrefixNotInvocable)
            ),
            "unexpected rejection: {err:?}"
        );
    }

    /// An `apps/` key invoked by a principal that does not own it must cite parents.
    #[tokio::test]
    async fn non_owner_app_key_invocation_without_parents_is_refused() {
        let db = empty_db().await;
        let resource = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/tinychat/x");
        let capability = caveat_capability(
            &resource,
            "tinycloud.encryption/key.create",
            Caveats::default(),
        );
        let err = crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[capability],
            &[],
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::InvalidInvocation(InvocationError::MissingParents)
            ),
            "unexpected rejection: {err:?}"
        );
    }

    /// An owner-issued `apps/foo/` prefix grant, re-delegated for one exact key,
    /// admits an invocation of that key and refuses the key of an app id that
    /// only shares its text.
    #[tokio::test]
    async fn chained_app_key_grant_admits_exact_key_and_refuses_sibling_app() {
        const KEY_MIDDLE: &str = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let db = empty_db().await;
        for actor_id in [KEY_OWNER, KEY_MIDDLE, KEY_OTHER] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        let prefix_grant = crate::hash::hash(b"owner-app-prefix-grant");
        let key_grant = crate::hash::hash(b"middle-exact-app-key-grant");
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foo/");
        let key = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foo/x");
        for (id, delegator, delegatee, resource) in [
            (prefix_grant, KEY_OWNER, KEY_MIDDLE, prefix.as_str()),
            (key_grant, KEY_MIDDLE, KEY_OTHER, key.as_str()),
        ] {
            delegation::ActiveModel {
                id: Set(id),
                delegator: Set(delegator.to_string()),
                delegatee: Set(delegatee.to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(&db)
            .await
            .unwrap();
            delegation_mode::ActiveModel {
                delegation_id: Set(id),
                mode: Set("attenuable".to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
            abilities::ActiveModel {
                delegation: Set(id),
                resource: Set(resource.parse().unwrap()),
                ability: Set("tinycloud.encryption/decrypt"
                    .to_string()
                    .try_into()
                    .unwrap()),
                caveats: Set(Caveats::default()),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        parent_delegations::ActiveModel {
            parent: Set(prefix_grant),
            child: Set(key_grant),
        }
        .insert(&db)
        .await
        .unwrap();

        let capability =
            caveat_capability(&key, "tinycloud.encryption/decrypt", Caveats::default());
        crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[capability],
            &[key_grant.to_cid(0x55)],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("chained exact-key grant admits its app key");

        for sibling in ["apps/foobar/x", "apps/foo.bar/x", "apps/foo/y"] {
            let sibling = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/{sibling}");
            let capability =
                caveat_capability(&sibling, "tinycloud.encryption/decrypt", Caveats::default());
            let err = crate::models::invocation::authorize_holder(
                &db,
                KEY_OTHER,
                &[capability],
                &[key_grant.to_cid(0x55)],
                OffsetDateTime::now_utc(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    &err,
                    Error::InvalidInvocation(InvocationError::UnauthorizedAction(_, _))
                ),
                "{sibling}: unexpected rejection: {err:?}"
            );
        }
    }

    /// Persists one terminal grant (`disableSubDelegation: true`) from KEY_OWNER to KEY_OTHER.
    async fn terminal_grant_db() -> (sea_orm::DatabaseConnection, Hash, String) {
        let db = empty_db().await;
        for actor_id in [KEY_OWNER, KEY_OTHER] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        let parent = crate::hash::hash(b"terminal-grant-invocation");
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/");
        delegation::ActiveModel {
            id: Set(parent),
            delegator: Set(KEY_OWNER.to_string()),
            delegatee: Set(KEY_OTHER.to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(Some(crate::types::Facts(std::collections::BTreeMap::from(
                [(
                    crate::util::DelegationMode::FACT_KEY.to_string(),
                    serde_json::json!("terminal"),
                )],
            )))),
            serialization: Set(parent.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&db)
        .await
        .unwrap();
        abilities::ActiveModel {
            delegation: Set(parent),
            resource: Set(prefix.parse().unwrap()),
            ability: Set("tinycloud.encryption/decrypt"
                .to_string()
                .try_into()
                .unwrap()),
            caveats: Set(Caveats::default()),
        }
        .insert(&db)
        .await
        .unwrap();
        let key = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/x");
        (db, parent, key)
    }

    /// A terminal grant still authorizes its delegatee: terminal forbids redelegation, not use.
    #[tokio::test]
    async fn terminal_grant_authorizes_its_delegatee() {
        let (db, parent, key) = terminal_grant_db().await;
        let capability =
            caveat_capability(&key, "tinycloud.encryption/decrypt", Caveats::default());
        crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[capability],
            &[parent.to_cid(0x55)],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("terminal grant authorizes its delegatee");
    }

    /// Invocations citing a delegation CID with no persisted row are refused, alone or alongside a persisted parent.
    #[tokio::test]
    async fn invocation_citing_unpersisted_delegation_cid_is_refused() {
        let (db, parent, key) = terminal_grant_db().await;
        let parent_cid = parent.to_cid(0x55);
        let unpersisted = crate::hash::hash(b"delegation-never-persisted").to_cid(0x55);
        let unknown = crate::hash::hash(b"delegation-unknown").to_cid(0x55);
        for (label, cited) in [
            ("unpersisted cid alone", vec![unpersisted]),
            (
                "persisted parent plus unpersisted cid",
                vec![parent_cid, unpersisted],
            ),
            ("unknown cid", vec![unknown]),
        ] {
            let capability =
                caveat_capability(&key, "tinycloud.encryption/decrypt", Caveats::default());
            let err = crate::models::invocation::authorize_holder(
                &db,
                KEY_OTHER,
                &[capability],
                &cited,
                OffsetDateTime::now_utc(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    &err,
                    Error::InvalidInvocation(InvocationError::MissingParents)
                ),
                "{label}: unexpected rejection: {err:?}"
            );
        }
    }

    /// Delegated biometrics invocations allow exact `default/biometrics/voiceprint/v1`
    /// from valid owner/child chains and refuse pre-existing stored proofs that violate
    /// the biometrics grant contract.
    #[tokio::test]
    async fn biometrics_invocation_enforces_grant_rules_across_stored_proofs() {
        const KEY_MIDDLE: &str = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let db = empty_db().await;
        for actor_id in [KEY_OWNER, KEY_MIDDLE, KEY_OTHER] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(&db)
            .await
            .unwrap();
        }

        async fn insert_grant(
            db: &sea_orm::DatabaseConnection,
            id: Hash,
            delegator: &str,
            delegatee: &str,
            resource: &str,
            ability: &str,
            parents: &[Hash],
        ) {
            delegation::ActiveModel {
                id: Set(id),
                delegator: Set(delegator.to_string()),
                delegatee: Set(delegatee.to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(id.as_ref().to_vec()),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            }
            .insert(db)
            .await
            .unwrap();
            delegation_mode::ActiveModel {
                delegation_id: Set(id),
                mode: Set("attenuable".to_string()),
            }
            .insert(db)
            .await
            .unwrap();
            abilities::ActiveModel {
                delegation: Set(id),
                resource: Set(resource.parse().unwrap()),
                ability: Set(ability.to_string().try_into().unwrap()),
                caveats: Set(Caveats::default()),
            }
            .insert(db)
            .await
            .unwrap();
            for p in parents {
                parent_delegations::ActiveModel {
                    parent: Set(*p),
                    child: Set(id),
                }
                .insert(db)
                .await
                .unwrap();
            }
        }

        let exact_default =
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/biometrics/voiceprint/v1");
        let decrypt = "tinycloud.encryption/decrypt";
        let create = "tinycloud.encryption/key.create";

        // 1. Valid owner grant (decrypt) and owner grant (key.create) admit invocation.
        let owner_decrypt = crate::hash::hash(b"bio-inv-owner-decrypt");
        insert_grant(
            &db,
            owner_decrypt,
            KEY_OWNER,
            KEY_OTHER,
            &exact_default,
            decrypt,
            &[],
        )
        .await;
        crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[caveat_capability(
                &exact_default,
                decrypt,
                Caveats::default(),
            )],
            &[owner_decrypt.to_cid(0x55)],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("owner decrypt grant admits exact voiceprint decrypt");

        let owner_create = crate::hash::hash(b"bio-inv-owner-create");
        insert_grant(
            &db,
            owner_create,
            KEY_OWNER,
            KEY_OTHER,
            &exact_default,
            create,
            &[],
        )
        .await;
        crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[caveat_capability(
                &exact_default,
                create,
                Caveats::default(),
            )],
            &[owner_create.to_cid(0x55)],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("owner key.create grant admits exact voiceprint key.create");

        // 2. Valid owner -> child (decrypt) chain admits invocation.
        let owner_to_mid = crate::hash::hash(b"bio-inv-owner-mid-decrypt");
        let mid_to_other = crate::hash::hash(b"bio-inv-mid-other-decrypt");
        insert_grant(
            &db,
            owner_to_mid,
            KEY_OWNER,
            KEY_MIDDLE,
            &exact_default,
            decrypt,
            &[],
        )
        .await;
        insert_grant(
            &db,
            mid_to_other,
            KEY_MIDDLE,
            KEY_OTHER,
            &exact_default,
            decrypt,
            &[owner_to_mid],
        )
        .await;
        crate::models::invocation::authorize_holder(
            &db,
            KEY_OTHER,
            &[caveat_capability(
                &exact_default,
                decrypt,
                Caveats::default(),
            )],
            &[mid_to_other.to_cid(0x55)],
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("child decrypt chain admits exact voiceprint decrypt");

        // 3. Stored non-conforming grants (prefixes, non-default, other path, disallowed action, child key.create)
        //    are all rejected during proof evaluation.
        let bio_prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/biometrics/");
        let bad_prefix_decrypt = crate::hash::hash(b"bio-inv-bad-prefix-decrypt");
        insert_grant(
            &db,
            bad_prefix_decrypt,
            KEY_OWNER,
            KEY_OTHER,
            &bio_prefix,
            decrypt,
            &[],
        )
        .await;

        let bad_prefix_create = crate::hash::hash(b"bio-inv-bad-prefix-create");
        insert_grant(
            &db,
            bad_prefix_create,
            KEY_OWNER,
            KEY_OTHER,
            &bio_prefix,
            create,
            &[],
        )
        .await;

        let bad_work =
            format!("urn:tinycloud:encryption:{KEY_OWNER}:work/biometrics/voiceprint/v1");
        let bad_work_grant = crate::hash::hash(b"bio-inv-bad-work");
        insert_grant(
            &db,
            bad_work_grant,
            KEY_OWNER,
            KEY_OTHER,
            &bad_work,
            decrypt,
            &[],
        )
        .await;

        let bad_other = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/biometrics/other");
        let bad_other_grant = crate::hash::hash(b"bio-inv-bad-other");
        insert_grant(
            &db,
            bad_other_grant,
            KEY_OWNER,
            KEY_OTHER,
            &bad_other,
            decrypt,
            &[],
        )
        .await;

        let bad_block_grant = crate::hash::hash(b"bio-inv-bad-block");
        insert_grant(
            &db,
            bad_block_grant,
            KEY_OWNER,
            KEY_OTHER,
            &exact_default,
            "tinycloud.encryption/key.block",
            &[],
        )
        .await;

        let owner_create_mid = crate::hash::hash(b"bio-inv-owner-mid-create");
        let bad_child_create = crate::hash::hash(b"bio-inv-bad-child-create");
        insert_grant(
            &db,
            owner_create_mid,
            KEY_OWNER,
            KEY_MIDDLE,
            &exact_default,
            create,
            &[],
        )
        .await;
        insert_grant(
            &db,
            bad_child_create,
            KEY_MIDDLE,
            KEY_OTHER,
            &exact_default,
            create,
            &[owner_create_mid],
        )
        .await;

        let bad_ancestor_root = crate::hash::hash(b"bio-inv-bad-ancestor-root");
        let child_of_bad_root = crate::hash::hash(b"bio-inv-child-of-bad-root");
        insert_grant(
            &db,
            bad_ancestor_root,
            KEY_OWNER,
            KEY_MIDDLE,
            &bio_prefix,
            decrypt,
            &[],
        )
        .await;
        insert_grant(
            &db,
            child_of_bad_root,
            KEY_MIDDLE,
            KEY_OTHER,
            &exact_default,
            decrypt,
            &[bad_ancestor_root],
        )
        .await;

        for (label, proof, resource, ability) in [
            (
                "prefix decrypt",
                bad_prefix_decrypt,
                exact_default.as_str(),
                decrypt,
            ),
            (
                "prefix key.create",
                bad_prefix_create,
                exact_default.as_str(),
                create,
            ),
            ("work network", bad_work_grant, bad_work.as_str(), decrypt),
            (
                "other biometrics path",
                bad_other_grant,
                bad_other.as_str(),
                decrypt,
            ),
            (
                "key.block on voiceprint",
                bad_block_grant,
                exact_default.as_str(),
                "tinycloud.encryption/key.block",
            ),
            (
                "child holding key.create",
                bad_child_create,
                exact_default.as_str(),
                create,
            ),
            (
                "valid child with prefix ancestor",
                child_of_bad_root,
                exact_default.as_str(),
                decrypt,
            ),
        ] {
            let err = crate::models::invocation::authorize_holder(
                &db,
                KEY_OTHER,
                &[caveat_capability(resource, ability, Caveats::default())],
                &[proof.to_cid(0x55)],
                OffsetDateTime::now_utc(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    &err,
                    Error::InvalidInvocation(InvocationError::UnauthorizedAction(_, _))
                ),
                "{label}: unexpected rejection: {err:?}"
            );
        }
    }
}
