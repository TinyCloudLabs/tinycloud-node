use crate::db::LocalPrincipals;
use crate::did_resolution::same_ed25519_key;
use crate::encryption::ColumnEncryption;
use crate::encryption_network::key_id;
use crate::hash::Hash;
use crate::keys::Secrets;
use crate::models::did_resolution::{verify_ucan_signature, UcanVerifyError};
use crate::policy_capability::sql_caveat;
use crate::types::{Ability, Caveats, Facts, Resource};
use crate::util::DelegationMode;
use crate::{events::Delegation, models::*, relationships::*, util};
use sea_orm::ActiveValue::Set;
use sea_orm::{
    entity::prelude::*,
    sea_query::{Alias, Condition, Expr, OnConflict, Query},
    ConnectionTrait, DbBackend, Iterable, QuerySelect, Statement,
};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use tinycloud_auth::{authorization::TinyCloudDelegation, identity::did_principal_matches};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "delegation")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false, unique)]
    pub id: Hash,

    pub delegator: String,
    pub delegatee: String,
    pub expiry: Option<OffsetDateTime>,
    pub issued_at: Option<OffsetDateTime>,
    pub not_before: Option<OffsetDateTime>,
    pub facts: Option<Facts>,
    pub serialization: Vec<u8>,
    pub serialization_format: i16,
    /// TC-3443: when this node first stored the row. NULL for rows stored
    /// before the column existed; those count as seen before any retire.
    pub first_seen_at: Option<OffsetDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    // inverse relation, delegations belong to delegators
    #[sea_orm(
        belongs_to = "actor::Entity",
        from = "Column::Delegator",
        to = "actor::Column::Id"
    )]
    Delegator,
    #[sea_orm(
        belongs_to = "actor::Entity",
        from = "Column::Delegatee",
        to = "actor::Column::Id"
    )]
    Delegatee,
    #[sea_orm(has_many = "revocation::Entity")]
    Revocation,
    #[sea_orm(has_many = "abilities::Entity")]
    Abilities,
    #[sea_orm(has_many = "parent_delegations::Entity")]
    Parents,
}

impl Related<actor::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Delegator.def()
    }
}

impl Related<revocation::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Revocation.def()
    }
}

impl Related<abilities::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Abilities.def()
    }
}

impl Related<parent_delegations::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Parents.def()
    }
}

#[derive(Copy, Clone, Debug)]
pub struct Delegator;

impl Linked for Delegator {
    type FromEntity = Entity;

    type ToEntity = actor::Entity;

    fn link(&self) -> Vec<RelationDef> {
        vec![Relation::Delegator.def()]
    }
}

#[derive(Copy, Clone, Debug)]
pub struct Delegatee;

impl Linked for Delegatee {
    type FromEntity = Entity;

    type ToEntity = actor::Entity;

    fn link(&self) -> Vec<RelationDef> {
        vec![Relation::Delegatee.def()]
    }
}

impl ActiveModelBehavior for ActiveModel {}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Db(#[from] DbErr),
    #[error(transparent)]
    InvalidDelegation(#[from] DelegationError),
}

/// Outcome of a single delegation persistence attempt inside a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationRegistration {
    /// The exact serialization was inserted now; dependent rows (actors,
    /// abilities, parents) were also written.
    New(Hash),
    /// The exact serialization hash already existed; no rows were duplicated.
    Existing(Hash),
}

impl DelegationRegistration {
    pub fn hash(self) -> Hash {
        match self {
            DelegationRegistration::New(h) | DelegationRegistration::Existing(h) => h,
        }
    }

    pub fn is_new(self) -> bool {
        matches!(self, DelegationRegistration::New(_))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DelegationError {
    #[error("Delegation expired or not yet valid")]
    InvalidTime,
    #[error("Failed to verify signature")]
    InvalidSignature,
    #[error("did_method_disabled: DID method `{0}` is not resolvable on this node")]
    UnsupportedDidMethod(String),
    #[error("did_unverifiable: this `did:{0}` identifier is malformed or names a key type this node cannot verify")]
    UnverifiableDid(String),
    /// TC-1500: the grant's holder is neither a DID this node can verify
    /// offline nor a Policy/v3 delegate.
    #[error("did_holder_unverifiable: the delegate is not a DID this node can verify")]
    UnverifiableHolder,
    #[error("did_url_query_rejected: issuer DID URL must not carry a query")]
    DidUrlQueryRejected,
    #[error("Unauthorized Delegator: {0}")]
    UnauthorizedDelegator(String),
    #[error("Unauthorized Capability: {0}, {1}")]
    UnauthorizedCapability(Box<Resource>, Ability),
    #[error("Cannot find parent delegation")]
    MissingParents,
    #[error("Child delegation expiry exceeds parent expiry")]
    ExpiryExceedsParent,
    #[error("Child delegation not_before precedes parent not_before")]
    NotBeforePrecedesParent,
    /// W1: parent delegation is terminal — children cannot redelegate.
    /// Maps to `terminal-parent-cannot-redelegate` in the W0 vectors.
    #[error("terminal-parent-cannot-redelegate")]
    TerminalParentCannotRedelegate,
    /// TC-4092: these exact signed bytes (or another encoding of the same
    /// delegation) were revoked, and a space purge has since deleted the
    /// `revocation` row; `revocation_tombstone` remembers it. A revoked
    /// delegation never comes back by being posted again.
    #[error("delegation-revoked: {0}")]
    Revoked(String),
    #[error("delegation-parent-revoked: {0}")]
    ParentRevoked(String),
    #[error("delegation-ancestor-revoked: ancestor={ancestor_cid} parent={parent_cid}")]
    AncestorRevoked {
        ancestor_cid: String,
        parent_cid: String,
    },
    #[error("delegation-chain-traversal-limit-exceeded")]
    ChainTraversalLimitExceeded,
    #[error("policy-root-requires-conjunctive-session")]
    PolicyRootRequiresConjunctiveSession,
    #[error("policy-descendant-fact-invalid")]
    PolicyDescendantFactInvalid,
    /// A compute binding root is held by the node it was bound on: it is
    /// never a parent, and a replicated copy is not registered.
    #[error("compute-authority-root-non-transferable")]
    ComputeRootNonTransferable,
    /// W1: child caveats are not a subset of the parent's caveats — the
    /// child dropped, widened, or replaced a constrained-statements caveat
    /// the parent carried (audit P0 finding 1). Maps to the spec rejection
    /// code from `sql-constrained-statement-caveat.md` containment.
    #[error("child-caveats-not-subset-of-parent: {0}")]
    CaveatsNotContained(String),
    /// TC-1791: a SQL or DuckDB capability carries a caveat that is neither
    /// empty nor a constrained-statements profile. Only those two forms are
    /// accepted.
    #[error("unsupported-caveat: {0}")]
    UnsupportedCaveat(String),
    /// Key deletion is never delegated. Code: `key-delete-not-delegable`.
    #[error("key-delete-not-delegable")]
    KeyDeleteNotDelegable,
    /// Signing key unblock is direct-owner only and never delegated.
    #[error("signing-key-unblock-not-delegable")]
    SigningKeyUnblockNotDelegable,
    /// Grants under `biometrics/` must target `default/biometrics/voiceprint/v1`,
    /// allow only `decrypt` or `key.create` on owner grants, and allow only
    /// `decrypt` on child delegations.
    #[error(
        "biometrics_grant_not_allowed: biometrics grants must name default/biometrics/voiceprint/v1 with decrypt or key.create (decrypt only on child delegations)"
    )]
    BiometricsGrantNotAllowed,
    /// Named-key resources (keys and key prefixes) are served only while the
    /// node's named-keys setting is on.
    #[error("named_keys_unavailable: named keys are not enabled on this node")]
    NamedKeysUnavailable,
    /// A SIWE root grants an ability other than `key.block` on a key or
    /// prefix under `apps/<app id>`, and the app id is not bound to the
    /// SIWE domain.
    #[error("app_id_not_bound: the app id in a key grant under apps/ is not bound to the signing domain")]
    AppIdNotBound,
    /// TC-3443: the delegator is a session key its holder signed out, and
    /// this delegation was not stored before the retire.
    #[error("session_retired: {0}")]
    SessionRetired(String),
    #[error("invalid_signing_resource: {0}")]
    InvalidSigningResource(String),
    #[error("invalid_signing_scope: {0}")]
    InvalidSigningScope(String),
    #[error("signing_session_isolation: {0}")]
    SigningSessionIsolation(String),
}

impl DelegationError {
    /// The stable code of a revocation refusal, `None` for any other error.
    pub fn revocation_code(&self) -> Option<super::revocation::RevocationCode> {
        use super::revocation::RevocationCode;
        match self {
            Self::Revoked(_) => Some(RevocationCode::DelegationRevoked),
            Self::ParentRevoked(_) => Some(RevocationCode::ParentRevoked),
            Self::AncestorRevoked { .. } => Some(RevocationCode::AncestorRevoked),
            _ => None,
        }
    }
}

/// Verify, validate, and register a delegation inside the caller's transaction.
///
/// Returns `New` when the exact serialization was inserted (and actors,
/// abilities, and parents written). Returns `Existing` when the hash was
/// already present; no dependent rows are duplicated in that case.
#[cfg(test)]
pub(crate) async fn process<C: ConnectionTrait>(
    db: &C,
    delegation: &Delegation,
    encryption: Option<&ColumnEncryption>,
) -> Result<DelegationRegistration, Error> {
    process_with(db, delegation, encryption, false, true, None, false).await
}

/// As `process`; with `delegated_sql_caveats` a SQL capability may carry the
/// delegated `tables` / `columns` / `readOnly` caveat form (TC-1791). Without
/// `named_keys` a capability on a key or key prefix is refused. With
/// `signature_verified` the caller checked these exact signed bytes with
/// [`check_signature`] before its transaction (TC-2986); only the time
/// window is checked here.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_with<C: ConnectionTrait>(
    db: &C,
    delegation: &Delegation,
    encryption: Option<&ColumnEncryption>,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    signature_verified: bool,
) -> Result<DelegationRegistration, Error> {
    process_checked_with_witnesses(
        db,
        delegation,
        encryption,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        signature_verified,
        true,
        &[],
        None::<&LocalPrincipals<'_, crate::keys::StaticSecret>>,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_with_witnesses<C: ConnectionTrait, K: Secrets>(
    db: &C,
    delegation: &Delegation,
    encryption: Option<&ColumnEncryption>,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    signature_verified: bool,
    witness_audiences: &[String],
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<DelegationRegistration, Error> {
    process_checked_with_witnesses(
        db,
        delegation,
        encryption,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        signature_verified,
        true,
        witness_audiences,
        local_principals,
    )
    .await
}

/// Register a delegation pulled from a replication peer's log. The caller
/// checked its signature with [`check_signature`]. Its chain is validated as
/// for a local write, but not its time window or its parents': it was
/// valid when the origin host accepted it, and it is stored as-is even when
/// it has since expired (an expired delegation authorizes nothing). An
/// already stored delegation answers `Existing`.
pub(crate) async fn process_replicated<C: ConnectionTrait, K: Secrets>(
    db: &C,
    delegation: &Delegation,
    encryption: Option<&ColumnEncryption>,
    delegated_sql_caveats: bool,
    named_keys: bool,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<DelegationRegistration, Error> {
    if is_stored(db, delegation).await? {
        return Ok(DelegationRegistration::Existing(crate::hash::hash(
            &delegation.1,
        )));
    }
    process_checked_with_witnesses(
        db,
        delegation,
        encryption,
        delegated_sql_caveats,
        named_keys,
        None,
        true,
        false,
        &[],
        local_principals,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn process_checked_with_witnesses<C: ConnectionTrait, K: Secrets>(
    db: &C,
    delegation: &Delegation,
    encryption: Option<&ColumnEncryption>,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    signature_verified: bool,
    check_time: bool,
    witness_audiences: &[String],
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<DelegationRegistration, Error> {
    if !signature_verified {
        check_signature(&delegation.0.delegation).await?;
    }
    if check_time {
        verify_time(&delegation.0.delegation)?;
    }
    for space in delegation.0.spaces() {
        crate::request_telemetry::observe_space(space);
    }
    if let Some(local) = local_principals {
        revocation::refuse_local_control_grant(db, &delegation.0, local).await?;
    }
    let validated = validate_with_checked_witnesses(
        db,
        &delegation.0,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        encryption,
        check_time,
        witness_audiences,
    )
    .await;
    if let Err(error) = validated {
        // TC-3443: a delegation stored before its issuer signed out, and
        // TC-1500: a grant stored before the holder rule existed, answer as
        // already registered when resubmitted, as the single-delegation path
        // does, so batch retries stay idempotent.
        if matches!(
            error,
            Error::InvalidDelegation(
                DelegationError::SessionRetired(_) | DelegationError::UnverifiableHolder
            )
        ) && is_stored(db, delegation).await?
        {
            return Ok(DelegationRegistration::Existing(crate::hash::hash(
                &delegation.1,
            )));
        }
        return Err(error);
    }
    save(
        db,
        delegation.0.clone(),
        delegation.1.clone(),
        encryption,
        local_principals,
    )
    .await
}

async fn is_stored<C: ConnectionTrait>(db: &C, delegation: &Delegation) -> Result<bool, DbErr> {
    Ok(Entity::find_by_id(crate::hash::hash(&delegation.1))
        .select_only()
        .column(Column::Id)
        .into_tuple::<Hash>()
        .one(db)
        .await?
        .is_some())
}

/// TC-3443: refuse a delegation issued by a signed-out session key. Callers
/// let one stored before the retire answer as already registered.
async fn refuse_retired_delegator<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
) -> Result<(), Error> {
    if session_retire::live_retired_at(db, &delegation.delegator, OffsetDateTime::now_utc())
        .await?
        .is_some()
    {
        return Err(DelegationError::SessionRetired(format!(
            "delegator {} signed out",
            delegation.delegator
        ))
        .into());
    }
    Ok(())
}

/// Save only the graph portion of a proofless renewal lease. The transaction
/// dispatcher must run locked renewal::register_lease before committing: that
/// validates the signed original's owner, lease bounds, identity and cardinality.
/// This path grants no generic delegation or control authority.
pub(crate) async fn save_owner_renewal_lease<C: ConnectionTrait, K: Secrets>(
    db: &C,
    delegation: &Delegation,
    encryption: Option<&ColumnEncryption>,
    signature_verified: bool,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<DelegationRegistration, Error> {
    if !signature_verified {
        check_signature(&delegation.0.delegation).await?;
    }
    check_owner_renewal_lease(delegation)?;
    check_holder(&delegation.0)?;
    if let Err(error) = refuse_retired_delegator(db, &delegation.0).await {
        // Stored before the retire: `save` answers it as already registered.
        if !is_stored(db, delegation).await? {
            return Err(error);
        }
    }
    save(
        db,
        delegation.0.clone(),
        delegation.1.clone(),
        encryption,
        local_principals,
    )
    .await
}

/// Check a delegation's signature: CPU only, no DID is fetched. Runs before
/// any lock (TC-2986).
pub(crate) async fn check_signature(delegation: &TinyCloudDelegation) -> Result<(), Error> {
    match delegation {
        TinyCloudDelegation::Ucan(ucan) => {
            verify_ucan_signature(ucan)
                .await
                .map_err(|error| match error {
                    UcanVerifyError::MethodDisabled { method } => {
                        DelegationError::UnsupportedDidMethod(method)
                    }
                    UcanVerifyError::Unverifiable { method } => {
                        DelegationError::UnverifiableDid(method)
                    }
                    UcanVerifyError::QueryRejected => DelegationError::DidUrlQueryRejected,
                    UcanVerifyError::Timeout | UcanVerifyError::Invalid => {
                        DelegationError::InvalidSignature
                    }
                })?;
        }
        TinyCloudDelegation::Cacao(cacao) => {
            cacao
                .verify()
                .await
                .map_err(|_| DelegationError::InvalidSignature)?;
        }
    };
    Ok(())
}

/// TC-1500: a new grant's holder (`aud`) must be a DID the node can verify
/// offline, or a Policy/v3 delegate, so no grant is issued to a key that could
/// never sign an invocation the node accepts. CPU only. Stored grants are not
/// re-checked.
fn check_holder(delegation: &util::DelegationInfo) -> Result<(), Error> {
    if crate::did_resolution::check_holder(&delegation.delegate) {
        Ok(())
    } else {
        Err(DelegationError::UnverifiableHolder.into())
    }
}

/// Check that a delegation is within its signed time window now.
pub(crate) fn verify_time(delegation: &TinyCloudDelegation) -> Result<(), Error> {
    let valid = match delegation {
        TinyCloudDelegation::Ucan(ucan) => ucan.payload().validate_time(None).is_ok(),
        TinyCloudDelegation::Cacao(cacao) => cacao.payload().valid_now(),
    };
    if valid {
        Ok(())
    } else {
        Err(DelegationError::InvalidTime.into())
    }
}

// TC-1791: refusal reason for a SQL or DuckDB capability whose caveats are
// not accepted. SQL accepts empty caveats or, per entry, a
// constrained-statements profile. DuckDB accepts empty caveats only.
pub(crate) fn unsupported_sql_caveat(
    ability: &str,
    caveats: &crate::types::Caveats,
) -> Option<String> {
    if ability.starts_with("tinycloud.duckdb/") {
        return caveats.0.keys().next().map(|key| {
            format!("{ability} caveat {key} is not accepted; {ability} accepts empty caveats only")
        });
    }
    if !ability.starts_with("tinycloud.sql/") {
        return None;
    }
    caveats.0.iter().find_map(|(key, value)| {
        let profile = match value.as_object() {
            Some(map) if map.contains_key("constrained-statements") => {
                if map.len() != 1 {
                    return Some(format!(
                        "{ability} caveat {key} has keys beside constrained-statements"
                    ));
                }
                &map["constrained-statements"]
            }
            _ => value,
        };
        sql_caveat::parse(profile)
            .err()
            .map(|_| format!("{ability} caveat {key} is not a constrained-statements profile"))
    })
}

/// Reason a SQL or DuckDB capability's caveats are refused at admission. With
/// `delegated_sql_caveats` a SQL capability may also carry the delegated
/// `tables` / `columns` / `readOnly` form; DuckDB takes empty caveats only.
pub(crate) fn unsupported_sql_caveat_at_ingress(
    ability: &str,
    caveats: &crate::types::Caveats,
    delegated_sql_caveats: bool,
) -> Option<String> {
    use crate::sql::delegated_caveats::{classify, Reading};
    if delegated_sql_caveats && ability.starts_with("tinycloud.sql/") {
        return classify(caveats, Reading::Ingress)
            .err()
            .map(|refusal| refusal.reason(ability));
    }
    unsupported_sql_caveat(ability, caveats)
}

/// As [`unsupported_sql_caveat`], for a row already stored. With
/// `delegated_sql_caveats` the delegated form is read as well.
pub(crate) fn unsupported_stored_sql_caveat(
    ability: &str,
    caveats: &crate::types::Caveats,
    delegated_sql_caveats: bool,
) -> Option<String> {
    use crate::sql::delegated_caveats::{classify, Reading};
    if delegated_sql_caveats && ability.starts_with("tinycloud.sql/") {
        return classify(caveats, Reading::Stored)
            .err()
            .map(|refusal| refusal.reason(ability));
    }
    unsupported_sql_caveat(ability, caveats)
}

fn check_sql_caveats_supported(
    cap: &util::Capability,
    delegated_sql_caveats: bool,
) -> Result<(), Error> {
    match unsupported_sql_caveat_at_ingress(
        cap.ability.as_ref().as_ref(),
        &cap.caveats,
        delegated_sql_caveats,
    ) {
        Some(reason) => Err(DelegationError::UnsupportedCaveat(reason).into()),
        None => Ok(()),
    }
}

/// A SIWE (CACAO) delegation issued by the owner of a key or key prefix under
/// `apps/<app id>` carries only `key.block` on it, unless the app id is bound
/// to the SIWE domain: the SIWE scheme is absent or `https`, and the domain is
/// a host name with no port. UCAN delegations are not checked.
fn check_app_id_domain_binding(delegation: &util::DelegationInfo) -> Result<(), DelegationError> {
    let TinyCloudDelegation::Cacao(cacao) = &delegation.delegation else {
        return Ok(());
    };
    let payload = cacao.payload();
    let domain = &payload.domain;
    let https = payload
        .scheme
        .as_ref()
        .is_none_or(|scheme| scheme.as_str().eq_ignore_ascii_case("https"));
    for cap in &delegation.capabilities {
        if cap.ability.to_string() == crate::encryption_network::KEY_BLOCK_ACTION
            || !is_root_authority(cap, &delegation.delegator)
        {
            continue;
        }
        let Resource::Other(uri) = &cap.resource else {
            continue;
        };
        let Ok(
            key_id::EncryptionResource::Key(location)
            | key_id::EncryptionResource::KeyPrefix(location),
        ) = key_id::parse(uri.as_str())
        else {
            continue;
        };
        let Some(app_id) = key_id::app_id_of(location.path()) else {
            continue;
        };
        let bound = https
            && domain.port().is_none()
            && !domain.as_str().contains('@')
            && !domain.as_str().ends_with(':')
            && crate::encryption_network::app_id::app_id_bound_to_host(domain.host(), app_id);
        if !bound {
            return Err(DelegationError::AppIdNotBound);
        }
    }
    Ok(())
}

/// The end a child delegation's expiry is held to: the parent's effective end
/// from the authorization graph (renewals and ancestors applied), which the
/// graph keeps in whole seconds (TC-3076). When that end is the parent's own
/// signed expiry, use the signed expiry at full precision instead. Otherwise
/// a child expiring at the parent's exact instant, or anywhere in its last
/// partial second, would be refused. A renewed end (later than that second)
/// or an ancestor's cap (earlier) is used as it is. `/delegation/query` lists
/// a delegation's end by the same rule.
pub(crate) fn parent_end_for_child(
    effective_end: Option<i64>,
    signed_expiry: Option<OffsetDateTime>,
) -> Option<OffsetDateTime> {
    match (effective_end, signed_expiry) {
        (Some(end), Some(signed)) if end == signed.unix_timestamp() => Some(signed),
        (Some(end), signed) => OffsetDateTime::from_unix_timestamp(end).ok().or(signed),
        (None, signed) => signed,
    }
}

// verify parenthood and authorization
#[cfg(test)]
async fn validate<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
) -> Result<(), Error> {
    validate_with(db, delegation, false, true, None).await
}

#[cfg(test)]
async fn validate_with<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
) -> Result<(), Error> {
    validate_with_encryption(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        None,
        true,
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
async fn validate_with_encryption<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    encryption: Option<&ColumnEncryption>,
    check_time: bool,
) -> Result<(), Error> {
    validate_with_checked_witnesses(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        encryption,
        check_time,
        &[],
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
async fn validate_with_witnesses<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    encryption: Option<&ColumnEncryption>,
    witness_audiences: &[String],
) -> Result<(), Error> {
    validate_with_checked_witnesses(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        encryption,
        true,
        witness_audiences,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn validate_with_checked_witnesses<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    encryption: Option<&ColumnEncryption>,
    check_time: bool,
    witness_audiences: &[String],
) -> Result<(), Error> {
    if renewal_identity
        .is_some_and(|(_, renewer_did, _)| same_ed25519_key(&delegation.delegator, renewer_did))
    {
        return Err(DelegationError::UnauthorizedDelegator(delegation.delegator.clone()).into());
    }
    refuse_retired_delegator(db, delegation).await?;
    validate_grant(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        encryption,
        GrantCheck::Registration { check_time },
        witness_audiences,
    )
    .await
}

/// Whether the issuer of `delegation`, a stored compute binding root, still
/// holds what it grants: the delegation rules a new registration is checked
/// against (capability rules, cited parents present, unrevoked, within their
/// windows and containing every capability with its caveats), at the current
/// time. It holds from the latest start over the chains of the cited parents
/// until the earliest current end over them, renewals applied, also when the
/// issuer holds root authority. A policy root or session is never a compute
/// binding root.
pub async fn issuer_holds_grant<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    encryption: Option<&ColumnEncryption>,
) -> Result<(), Error> {
    issuer_holds_grant_at(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        encryption,
        OffsetDateTime::now_utc(),
    )
    .await
}

/// [`issuer_holds_grant`] at `now`.
pub(crate) async fn issuer_holds_grant_at<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    encryption: Option<&ColumnEncryption>,
    now: OffsetDateTime,
) -> Result<(), Error> {
    if is_policy_root(&delegation.delegation) || is_policy_session(&delegation.delegation) {
        return Err(DelegationError::UnauthorizedDelegator(delegation.delegator.clone()).into());
    }
    if renewal_identity
        .is_some_and(|(_, renewer_did, _)| same_ed25519_key(&delegation.delegator, renewer_did))
    {
        return Err(DelegationError::UnauthorizedDelegator(delegation.delegator.clone()).into());
    }
    validate_grant(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewal_identity,
        encryption,
        GrantCheck::Use { now },
        &[],
    )
    .await
}

/// What [`validate_grant`] is asked about.
#[derive(Clone, Copy)]
enum GrantCheck {
    /// Taking a delegation in. `check_time` is off for one from a peer.
    Registration { check_time: bool },
    /// Relying on a stored delegation at `now`.
    Use { now: OffsetDateTime },
}

impl GrantCheck {
    fn checks_time(self) -> bool {
        match self {
            Self::Registration { check_time } => check_time,
            Self::Use { .. } => true,
        }
    }

    fn now(self) -> OffsetDateTime {
        match self {
            Self::Registration { .. } => OffsetDateTime::now_utc(),
            Self::Use { now } => now,
        }
    }
}

/// Whether `id` and every grant above it are in force at `now`, as an
/// invocation under `id` needs: each has started and has not reached its
/// current end, renewals applied.
fn chain_in_force(
    graph: &crate::auth_graph::AuthGraphSnapshot,
    id: &Hash,
    now: OffsetDateTime,
) -> bool {
    graph
        .chain_ids_from(id)
        .iter()
        .filter_map(|id| graph.delegation(id))
        .all(|grant| {
            let end = graph
                .effective_expiry(&grant.id)
                .and_then(|end| OffsetDateTime::from_unix_timestamp(end).ok())
                .or(grant.expiry);
            grant.not_before.is_none_or(|start| now >= start) && end.is_none_or(|end| now < end)
        })
}

/// The rules on what `delegation` grants and on the parents it cites.
#[allow(clippy::too_many_arguments)]
async fn validate_grant<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewal_identity: Option<(&str, &str, u64)>,
    encryption: Option<&ColumnEncryption>,
    check: GrantCheck,
    witness_audiences: &[String],
) -> Result<(), Error> {
    refuse_renewal_lease_parents(db, delegation).await?;
    check_capability_rules(
        delegation,
        delegated_sql_caveats,
        named_keys,
        witness_audiences,
    )?;

    // get caps which rely on delegated caps
    let dependant_caps = dependant_capabilities(delegation);

    match (dependant_caps.is_empty(), delegation.parents.is_empty()) {
        // no dependant caps, no parents cited: root authority alone
        (true, true) => Ok(()),
        // no dependant caps, but parents are cited: every cited parent must be
        // stored (TC-3663), and no cited parent or ancestor may be terminal
        // (TC-3810), even when the signer holds root authority.
        (true, false) => {
            let parent_ids: Vec<Hash> =
                delegation.parents.iter().copied().map(Hash::from).collect();
            // Only a use reads the ends, so only a use loads the renewals, in
            // the same statement.
            let identity = match check {
                GrantCheck::Use { now } => {
                    renewal_identity.map(|(stable_node_did, renewer_did, epoch)| {
                        (stable_node_did, renewer_did, epoch, now.unix_timestamp())
                    })
                }
                GrantCheck::Registration { .. } => None,
            };
            let (graph, _, _) = crate::auth_graph::AuthGraphSnapshot::load_rows(
                db,
                &parent_ids,
                identity,
                encryption,
                &[],
                None,
            )
            .await
            .map_err(|error| match error {
                crate::auth_graph::ChainTraversalError::Db(error) => Error::Db(error),
                crate::auth_graph::ChainTraversalError::LimitExceeded => {
                    Error::InvalidDelegation(DelegationError::ChainTraversalLimitExceeded)
                }
            })?;
            check_no_terminal_in_parent_closure(&graph, &parent_ids)?;
            let mut parents = Vec::with_capacity(parent_ids.len());
            for id in &parent_ids {
                let Some(parent) = graph.delegation(id) else {
                    return Err(DelegationError::MissingParents.into());
                };
                parents.push(parent);
            }
            if parents
                .iter()
                .any(|parent| model_is_compute_root(parent, encryption))
            {
                return Err(DelegationError::ComputeRootNonTransferable.into());
            }
            // Each grant in the chains is checked for a use, as an invocation
            // does.
            if let GrantCheck::Use { now } = check {
                if !parent_ids.iter().all(|id| chain_in_force(&graph, id, now)) {
                    return Err(DelegationError::InvalidTime.into());
                }
            }
            Ok(())
        }
        // Policy roots are owner-signed control-plane roots.  They are
        // admitted into the ordinary graph during policy registration, but
        // they are never a usable grant on their own: the route gate rejects
        // public root imports and policy-session validation requires the
        // ordered sibling pair.  Keeping the graph row here is what lets the
        // ordinary transaction validate an S0's proof CIDs.
        (false, true) if is_policy_root(&delegation.delegation) => Ok(()),
        // An owner may grant revocation of one exact stored delegation that
        // targets their space, without holding the target's signed bytes:
        // every non-root capability must be such an exact-CID revoke grant.
        // TC-3150: the target's delegator may grant its own delegatee
        // revocation of exactly that target, and no one else. The target's
        // delegatee alone cannot issue one.
        (false, true) => {
            if revocation::delegator_hands_back_revoke(db, delegation).await? {
                return Ok(());
            }
            for cap in &dependant_caps {
                if !revocation::owner_controls_target(db, &delegation.delegator, cap).await? {
                    return Err(DelegationError::MissingParents.into());
                }
            }
            Ok(())
        }
        // dependant caps, parents, check parents
        (false, false) => {
            // Policy-session UCANs intentionally carry two sibling roots.  The
            // signed profile selects conjunctive semantics; using the normal
            // delegatee filter here would either drop the policy root or make
            // a later resolver fall back to any-parent authorization.
            let policy_session = is_policy_session(&delegation.delegation);
            // Resolve in the signed proof order.  A set-based query is not
            // sufficient here: database row order must never become the
            // authority for the ordered policy/enforcer conjunction.
            // Load one graph snapshot for all signed proofs, retaining proof order below.
            let parent_ids: Vec<Hash> =
                delegation.parents.iter().copied().map(Hash::from).collect();
            let verifier_now = check.now().unix_timestamp();
            let loaded_graph;
            let graph = if let Some((stable_node_did, renewer_did, epoch)) = renewal_identity {
                loaded_graph = crate::auth_graph::AuthGraphSnapshot::load_with_renewal_identity_and_encryption(
                    db,
                    &parent_ids,
                    stable_node_did,
                    renewer_did,
                    epoch,
                    verifier_now,
                    encryption,
                )
                .await
                .map_err(|error| match error {
                    crate::auth_graph::ChainTraversalError::Db(error) => Error::Db(error),
                    crate::auth_graph::ChainTraversalError::LimitExceeded => {
                        Error::InvalidDelegation(DelegationError::ChainTraversalLimitExceeded)
                    }
                })?;
                &loaded_graph
            } else {
                loaded_graph = crate::auth_graph::AuthGraphSnapshot::load_with_encryption(
                    db,
                    &parent_ids,
                    encryption,
                )
                .await
                .map_err(|error| match error {
                    crate::auth_graph::ChainTraversalError::Db(error) => Error::Db(error),
                    crate::auth_graph::ChainTraversalError::LimitExceeded => {
                        Error::InvalidDelegation(DelegationError::ChainTraversalLimitExceeded)
                    }
                })?;
                &loaded_graph
            };
            let mut all_parents = Vec::with_capacity(delegation.parents.len());
            for parent_cid in &delegation.parents {
                let id = Hash::from(*parent_cid);
                let Some(parent) = graph.delegation(&id).cloned() else {
                    return Err(DelegationError::MissingParents.into());
                };
                // The mint checks its session's roots itself. For one from a
                // peer, each proof has to name the signer.
                let named = parent.delegatee == delegation.delegator
                    || policy_session
                        && (check.checks_time()
                            || policy_root_names_node(&parent, &delegation.delegator));
                if !named {
                    return Err(DelegationError::UnauthorizedDelegator(
                        delegation.delegator.clone(),
                    )
                    .into());
                }
                all_parents.push(parent);
            }

            // Every signed proof must resolve.  This is the security boundary
            // that prevents an injected, reordered, or missing sibling from
            // collapsing AND into ordinary any-parent behavior.
            if all_parents.is_empty() {
                return Err(DelegationError::MissingParents.into());
            }
            if all_parents
                .iter()
                .any(|parent| model_is_compute_root(parent, encryption))
            {
                return Err(DelegationError::ComputeRootNonTransferable.into());
            }

            // A revoked grant cannot authorize new descendants. Check both
            // the directly cited parents and their transitive ancestors on
            // every registration so revocation takes effect immediately.
            let verifier_now = check.now();
            for parent in &all_parents {
                if graph.is_revoked(&parent.id) {
                    return Err(
                        DelegationError::ParentRevoked(parent.id.to_cid(0x55).to_string()).into(),
                    );
                }
                if let Some(ancestor_cid) = graph.first_revoked_ancestor(&parent.id) {
                    return Err(DelegationError::AncestorRevoked {
                        ancestor_cid,
                        parent_cid: parent.id.to_cid(0x55).to_string(),
                    }
                    .into());
                }
                for chain_id in graph.chain_ids_from(&parent.id) {
                    if graph.delegation(&chain_id).is_none() {
                        return Err(DelegationError::MissingParents.into());
                    }
                }
                let effective_expiry = graph
                    .effective_expiry(&parent.id)
                    .and_then(|expiry| OffsetDateTime::from_unix_timestamp(expiry).ok())
                    .or(parent.expiry);
                if check.checks_time()
                    && (effective_expiry.is_some_and(|expiry| verifier_now >= expiry)
                        || graph
                            .latest_start(&parent.id)
                            .is_some_and(|start| verifier_now < start))
                {
                    return Err(DelegationError::InvalidTime.into());
                }
                // Each grant in the chain is checked for a use, as an
                // invocation does.
                if let GrantCheck::Use { now } = check {
                    if !chain_in_force(graph, &parent.id, now) {
                        return Err(DelegationError::InvalidTime.into());
                    }
                }
            }

            let policy_root_parent = all_parents.iter().any(|parent| {
                parent
                    .facts
                    .as_ref()
                    .is_some_and(|facts| facts.0.contains_key(POLICY_ROOT_FACT_KEY))
            });
            if policy_root_parent && !policy_session {
                return Err(DelegationError::PolicyRootRequiresConjunctiveSession.into());
            }
            if let Some(parent) = all_parents.iter().find(|parent| {
                parent
                    .facts
                    .as_ref()
                    .is_some_and(|facts| facts.0.contains_key(POLICY_SESSION_FACT_KEY))
            }) {
                if let Err(error) = validate_policy_descendant(delegation, parent) {
                    let error = match error {
                        PolicyDescendantError::InvalidFact => {
                            DelegationError::PolicyDescendantFactInvalid
                        }
                        PolicyDescendantError::UnauthorizedDelegator => {
                            DelegationError::UnauthorizedDelegator(delegation.delegator.clone())
                        }
                        PolicyDescendantError::ExpiryExceedsParent => {
                            DelegationError::ExpiryExceedsParent
                        }
                        PolicyDescendantError::NotBeforePrecedesParent => {
                            DelegationError::NotBeforePrecedesParent
                        }
                    };
                    return Err(error.into());
                }
            }

            // W1 (B) + TC-3810: reject any chain that cites a terminal parent
            // or descends from a terminal ancestor (or a pre-upgrade stored
            // malformed-mode CACAO). The marker is persisted on the row's
            // `facts` column at save/reindex time and is signed into the
            // parent's UCAN/ReCap payload, so a holder cannot strip it.
            check_no_terminal_in_parent_closure(graph, &parent_ids)?;

            // Check time constraints and track failures
            let mut expiry_failed = false;
            let mut not_before_failed = false;

            let parents: Vec<_> = all_parents
                .into_iter()
                .filter(|p| {
                    // valid time bounds: child's validity must be within parent's validity
                    // expiry: child must expire at or before parent (None = no expiry)
                    let parent_effective_expiry =
                        parent_end_for_child(graph.effective_expiry(&p.id), p.expiry);
                    let expiry_valid = match (parent_effective_expiry, delegation.expiry) {
                        (None, _) => true,
                        (Some(_), None) => false,
                        (Some(parent_end), Some(child_end)) => child_end <= parent_end,
                    };
                    // not_before: a signed child start must be at or after the parent's
                    let not_before_valid = match (&p.not_before, &delegation.not_before) {
                        (None, _) => true, // parent valid immediately, any child not_before is valid
                        // The child follows the latest start in its chain, which
                        // every use checks. A policy session, or a descendant
                        // of one, signs its own start.
                        (Some(_), None) => !policy_session,
                        (Some(pnbf), Some(dnbf)) => *dnbf >= *pnbf, // child must become valid at or after parent
                    };

                    if !expiry_valid {
                        expiry_failed = true;
                    }
                    if !not_before_valid {
                        not_before_failed = true;
                    }

                    expiry_valid && not_before_valid
                })
                .collect();

            // A policy-session's two sibling proofs are a conjunction.  Do
            // not let one live sibling authorize the child when the other is
            // expired/not-yet-valid, and require every child capability to be
            // contained by every cited root.
            if policy_session && parents.len() != delegation.parents.len() {
                if expiry_failed {
                    return Err(DelegationError::ExpiryExceedsParent.into());
                }
                return Err(DelegationError::NotBeforePrecedesParent.into());
            }

            // If all parents were filtered out due to time constraints, return specific error
            if parents.is_empty() {
                if expiry_failed {
                    return Err(DelegationError::ExpiryExceedsParent.into());
                }
                if not_before_failed {
                    return Err(DelegationError::NotBeforePrecedesParent.into());
                }
            }

            // Reuse abilities already fetched in the `AuthGraphSnapshot` above.
            let parent_abilities: Vec<&[abilities::Model]> = parents
                .iter()
                .map(|parent| graph.abilities(&parent.id))
                .collect();

            if policy_session {
                for c in &dependant_caps {
                    for (parent, abilities) in parents.iter().zip(&parent_abilities) {
                        if !abilities.iter().any(|pc| {
                            c.resource.extends(&pc.resource)
                                && crate::policy_capability::ability_matches(
                                    pc.ability.as_ref().as_ref(),
                                    c.ability.as_ref().as_ref(),
                                )
                                && biometrics_grant_capability_allowed(
                                    &pc.resource,
                                    pc.ability.as_ref().as_ref(),
                                    &parent.delegator,
                                )
                        }) {
                            return Err(DelegationError::UnauthorizedCapability(
                                Box::new(c.resource.clone()),
                                c.ability.clone(),
                            )
                            .into());
                        }
                    }
                }
            }

            // W1 caveat-aware containment (audit P0 finding 1): a child cap is
            // supported by a parent cap only when resource+ability extend AND
            // the child's caveats are a subset of the parent's caveats. For
            // SQL constrained-statements caveats we delegate to JCS caveat
            // containment in `sql_caveat::contains`; for other caveat shapes
            // we require structural equality so a child cannot silently
            // replace a parent's caveat.
            for c in &dependant_caps {
                // TC-119: registry-aware ability containment (same primitive as
                // the invocation boundary). A parent ability supports the child
                // when equal OR a registry alias OR an implication of it. Strict
                // widening of the previous `c.ability == pc.ability` — exact
                // matches still match; only registry-declared alias/implication
                // pairs are added.
                let mut candidates = parents
                    .iter()
                    .zip(&parent_abilities)
                    .flat_map(|(parent, abilities)| abilities.iter().map(move |pc| (parent, pc)))
                    .filter(|(parent, pc)| {
                        c.resource.extends(&pc.resource)
                            && crate::policy_capability::ability_matches(
                                pc.ability.as_ref().as_ref(),
                                c.ability.as_ref().as_ref(),
                            )
                            && biometrics_grant_capability_allowed(
                                &pc.resource,
                                pc.ability.as_ref().as_ref(),
                                &parent.delegator,
                            )
                    })
                    .peekable();

                if candidates.peek().is_none() {
                    return Err(DelegationError::UnauthorizedCapability(
                        Box::new(c.resource.clone()),
                        c.ability.clone(),
                    )
                    .into());
                }

                let mut last_reason: Option<String> = None;
                let mut authorized = false;
                for (_, pc) in candidates {
                    match caveats_contain_child_with_witnesses(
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
                        .unwrap_or_else(|| "child-caveats-not-subset-of-parent".to_string());
                    return Err(DelegationError::CaveatsNotContained(reason).into());
                }

                if matches!(&c.resource, Resource::Other(uri) if key_id::is_biometrics_resource(uri.as_str()))
                {
                    let covers = |row: &Model, ability: &abilities::Model| {
                        c.resource.extends(&ability.resource)
                            && crate::policy_capability::ability_matches(
                                ability.ability.as_ref().as_ref(),
                                c.ability.as_ref().as_ref(),
                            )
                            && biometrics_grant_capability_allowed(
                                &ability.resource,
                                ability.ability.as_ref().as_ref(),
                                &row.delegator,
                            )
                            && caveats_contain_child_with_witnesses(
                                c.ability.as_ref().as_ref(),
                                &ability.caveats,
                                &c.caveats,
                                delegated_sql_caveats,
                                witness_audiences,
                            )
                            .is_ok()
                    };
                    let is_root = |row: &Model| {
                        is_root_authority(c, &row.delegator)
                            || (policy_session
                                && row
                                    .facts
                                    .as_ref()
                                    .is_some_and(|f| f.0.contains_key(POLICY_ROOT_FACT_KEY)))
                    };
                    let valid_chain = if policy_session {
                        parents
                            .iter()
                            .all(|parent| graph.has_covering_chain([parent.id], covers, is_root))
                    } else {
                        graph.has_covering_chain(
                            parents.iter().map(|parent| parent.id),
                            covers,
                            is_root,
                        )
                    };
                    if !valid_chain {
                        return Err(DelegationError::UnauthorizedCapability(
                            Box::new(c.resource.clone()),
                            c.ability.clone(),
                        )
                        .into());
                    }
                }
            }
            Ok(())
        }
    }
}

/// A renewal lease is never a parent: a child citing one is refused as if the
/// parent were missing.
async fn refuse_renewal_lease_parents<C: ConnectionTrait>(
    db: &C,
    delegation: &util::DelegationInfo,
) -> Result<(), Error> {
    for parent in &delegation.parents {
        let parent_id = Hash::from(*parent);
        let is_renewal_lease = db
            .query_one(Statement::from_sql_and_values(
                db.get_database_backend(),
                "SELECT 1 AS lease FROM renewal_lease WHERE lease_cid = $1 LIMIT 1",
                [sea_orm::sea_query::Value::Bytes(Some(Box::new(
                    parent_id.as_ref().to_vec(),
                )))],
            ))
            .await?;
        if is_renewal_lease.is_some() {
            return Err(DelegationError::MissingParents.into());
        }
    }
    Ok(())
}

/// The rules on a delegation's own capabilities that hold whoever issues it.
fn check_capability_rules(
    delegation: &util::DelegationInfo,
    delegated_sql_caveats: bool,
    named_keys: bool,
    witness_audiences: &[String],
) -> Result<(), Error> {
    // Without named keys, a capability on a key or key prefix is refused for
    // every delegation, before the root-authority filter, so a delegation
    // issued by the key's owner is covered too.
    if !named_keys
        && delegation
            .capabilities
            .iter()
            .any(|cap| cap.resource.is_named_key())
    {
        return Err(DelegationError::NamedKeysUnavailable.into());
    }
    check_app_id_domain_binding(delegation)?;
    // TC-1791: SQL and DuckDB caveats are checked for every delegation,
    // before the root-authority filter.
    for cap in &delegation.capabilities {
        check_sql_caveats_supported(cap, delegated_sql_caveats)?;
    }
    // Key deletion and signing key unblock are never delegated, including by the key's owner.
    if delegation.capabilities.iter().any(|cap| {
        let ab = normalize_signing_ability(&cap.ability.to_string());
        crate::policy_capability::ability_matches(&ab, "tinycloud.encryption/key.delete")
            || crate::policy_capability::ability_matches(
                &ab,
                crate::signing_keys::key_id::SIGNING_KEY_DELETE_ACTION,
            )
    }) {
        return Err(DelegationError::KeyDeleteNotDelegable.into());
    }
    if delegation.capabilities.iter().any(|cap| {
        let ab = normalize_signing_ability(&cap.ability.to_string());
        crate::policy_capability::ability_matches(
            &ab,
            crate::signing_keys::key_id::SIGNING_KEY_UNBLOCK_ACTION,
        )
    }) {
        return Err(DelegationError::SigningKeyUnblockNotDelegable.into());
    }
    // Biometrics grants allow only exact `default/biometrics/voiceprint/v1`,
    // with `decrypt`/`key.create` for owner grants and `decrypt` only for
    // child delegations.
    if delegation.capabilities.iter().any(|cap| {
        !biometrics_grant_capability_allowed(
            &cap.resource,
            cap.ability.as_ref().as_ref(),
            &delegation.delegator,
        )
    }) {
        return Err(DelegationError::BiometricsGrantNotAllowed.into());
    }
    check_signing_capability_rules(delegation, witness_audiences)?;
    // After the capability rules, so a refusal specific to the capabilities wins.
    check_holder(delegation)
}

pub(crate) fn normalize_signing_ability(ability: &str) -> String {
    let trimmed = ability.trim().to_ascii_lowercase();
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
    crate::policy_capability::resolve_alias(&expanded).to_string()
}

fn check_signing_capability_rules(
    delegation: &util::DelegationInfo,
    witness_audiences: &[String],
) -> Result<(), Error> {
    let mut has_kb_jwt = false;
    let mut has_disallowed_co_grant = false;
    for cap in &delegation.capabilities {
        let ability_raw = cap.ability.to_string();
        let ability_str = normalize_signing_ability(&ability_raw);
        if let Resource::Other(uri) = &cap.resource {
            if crate::signing_keys::key_id::is_signing_urn(uri.as_str()) {
                crate::signing_keys::key_id::parse(uri.as_str())
                    .map_err(|err| DelegationError::InvalidSigningResource(err.to_string()))?;
            }
        }
        if ability_str.starts_with("tinycloud.signing/") {
            match &cap.resource {
                Resource::Other(uri)
                    if crate::signing_keys::key_id::parse(uri.as_str()).is_ok() => {}
                _ => {
                    return Err(DelegationError::InvalidSigningResource(
                        "tinycloud.signing abilities require a valid urn:tinycloud:signing:<owner>:credentials/<path> resource"
                            .to_string(),
                    )
                    .into());
                }
            }
        }
        if crate::policy_capability::ability_matches(
            &ability_str,
            crate::signing_keys::key_id::SIGNING_KB_JWT_ACTION,
        ) {
            has_kb_jwt = true;
            crate::signing_keys::key_id::parse_signing_scope_caveat(
                &cap.caveats,
                witness_audiences,
            )
            .map_err(|err| DelegationError::InvalidSigningScope(err.to_string()))?;
        } else if ability_str.contains('*')
            || ability_str.starts_with("tinycloud.signing/")
            || ability_str.starts_with("tinycloud.encryption/")
            || is_raw_credential_kv_capability(&ability_str, &cap.resource)
        {
            has_disallowed_co_grant = true;
        }
    }
    if has_kb_jwt && has_disallowed_co_grant {
        return Err(DelegationError::SigningSessionIsolation(
            "sign.kb-jwt sessions cannot combine key management, wildcards, decrypt, or raw credential kv abilities"
                .to_string(),
        )
        .into());
    }
    Ok(())
}

fn percent_decode_kv_segment(seg: &str) -> Option<String> {
    if !seg.contains('%') {
        return Some(seg.to_string());
    }
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (*bytes.get(i + 1)? as char).to_digit(16)?;
            let lo = (*bytes.get(i + 2)? as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_raw_credential_kv_capability(ability: &str, resource: &Resource) -> bool {
    let matches_kv_read =
        matches!(
            ability,
            "tinycloud.kv/get"
                | "tinycloud.kv/list"
                | "tinycloud.kv/sync"
                | "tinycloud.kv/metadata"
                | "tinycloud.kv/head"
                | "tinycloud.kv/read"
                | "tinycloud.kv/*"
                | "tinycloud.vfs/get"
                | "tinycloud.vfs/list"
                | "tinycloud.vfs/read"
                | "tinycloud.vfs/metadata"
                | "tinycloud.vfs/*"
                | "*/*"
        ) || crate::policy_capability::ability_matches(ability, "tinycloud.kv/get")
            || crate::policy_capability::ability_matches(ability, "tinycloud.kv/list")
            || crate::policy_capability::ability_matches(ability, "tinycloud.kv/sync")
            || crate::policy_capability::ability_matches(ability, "tinycloud.kv/metadata")
            || crate::policy_capability::ability_matches(ability, "tinycloud.kv/head")
            || crate::policy_capability::ability_matches(ability, "tinycloud.kv/read")
            || crate::policy_capability::ability_matches(ability, "tinycloud.vfs/get")
            || crate::policy_capability::ability_matches(ability, "tinycloud.vfs/list")
            || crate::policy_capability::ability_matches(ability, "tinycloud.vfs/read")
            || crate::policy_capability::ability_matches(ability, "tinycloud.vfs/metadata");
    if !matches_kv_read {
        return false;
    }
    let Resource::TinyCloud(id) = resource else {
        return true;
    };
    let service = id.service().as_str();
    if service != "kv" && service != "vfs" {
        return false;
    }
    match id.canonical_kv_path() {
        None => true,
        Some(path) => {
            let trimmed = path.as_str().trim_start_matches('/');
            if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
                return true;
            }
            trimmed.split('/').any(|raw_seg| {
                let Some(decoded) = percent_decode_kv_segment(raw_seg) else {
                    return true;
                };
                decoded.split(['/', '\\']).any(|seg| {
                    matches!(
                        seg.to_ascii_lowercase().as_str(),
                        ".." | "credentials"
                            | "credential"
                            | "vc"
                            | "vcs"
                            | "sd-jwt"
                            | "sd_jwt"
                            | "secrets"
                    )
                })
            })
        }
    }
}

/// Whether a delegation or stored proof capability is permitted under the
/// `biometrics/` grant rules: non-biometrics resources are unconstrained here;
/// biometrics resources must name exact `default/biometrics/voiceprint/v1`,
/// with `decrypt` or `key.create` when `delegator` is the key owner and
/// `decrypt` only otherwise.
pub(crate) fn biometrics_grant_capability_allowed(
    resource: &Resource,
    ability: &str,
    delegator: &str,
) -> bool {
    let Resource::Other(uri) = resource else {
        return true;
    };
    let Ok(parsed) = key_id::parse(uri.as_str()) else {
        return true;
    };
    let loc = match &parsed {
        key_id::EncryptionResource::Key(loc) | key_id::EncryptionResource::KeyPrefix(loc)
            if key_id::is_biometrics_path(loc.path()) =>
        {
            loc
        }
        _ => return true,
    };
    let is_exact_default_voiceprint = matches!(parsed, key_id::EncryptionResource::Key(_))
        && loc.network() == "default"
        && loc.path() == key_id::BIOMETRICS_VOICEPRINT_KEY_PATH;
    if !is_exact_default_voiceprint {
        return false;
    }
    if did_principal_matches(loc.owner_did(), delegator) {
        ability == crate::encryption_network::DECRYPT_ACTION
            || ability == crate::encryption_network::KEY_CREATE_ACTION
    } else {
        ability == crate::encryption_network::DECRYPT_ACTION
    }
}

/// The capabilities the issuer does not hold as a root authority, which a
/// parent or an owner revoke grant has to support.
fn dependant_capabilities(delegation: &util::DelegationInfo) -> Vec<&util::Capability> {
    delegation
        .capabilities
        .iter()
        .filter(|c| !is_root_authority(c, &delegation.delegator))
        .collect()
}

/// The checks of [`process_with`] that need no lock, run on the pool before
/// a delegation takes any chain guard, space write order or transaction
/// (TC-3000): its signed time window, and the issuer's standing. A stranger
/// naming another tenant's space or parent, or an expired delegation, is
/// refused here instead of queueing behind that tenant's locks.
///
/// The issuer has standing when it is the root authority for every
/// capability, or holds an owner revoke grant on each other capability, or
/// each cited parent is stored and was granted to it, and no cited parent or
/// ancestor is terminal (TC-3810). Every check runs again inside the
/// transaction, which stays the authority. In error order this follows
/// [`process_with`].
#[allow(dead_code)]
pub(crate) async fn precheck<C: ConnectionTrait>(
    db: &C,
    delegation: &Delegation,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewer_did: Option<&str>,
    encryption: Option<&ColumnEncryption>,
) -> Result<(), Error> {
    precheck_with_witnesses(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewer_did,
        encryption,
        &[],
    )
    .await
}

pub(crate) async fn precheck_with_witnesses<C: ConnectionTrait>(
    db: &C,
    delegation: &Delegation,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewer_did: Option<&str>,
    encryption: Option<&ColumnEncryption>,
    witness_audiences: &[String],
) -> Result<(), Error> {
    verify_time(&delegation.0.delegation)?;
    precheck_standing_with_witnesses(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewer_did,
        encryption,
        witness_audiences,
    )
    .await
}

/// [`precheck`] without its time window: the issuer's standing and the
/// capability rules. Only for TC-3443's sign-out, which covers a carried
/// root that is not valid yet without storing it.
#[cfg(test)]
pub(crate) async fn precheck_standing<C: ConnectionTrait>(
    db: &C,
    delegation: &Delegation,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewer_did: Option<&str>,
) -> Result<(), Error> {
    precheck_standing_with_encryption(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewer_did,
        None,
    )
    .await
}

#[allow(dead_code)]
pub(crate) async fn precheck_standing_with_encryption<C: ConnectionTrait>(
    db: &C,
    delegation: &Delegation,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewer_did: Option<&str>,
    encryption: Option<&ColumnEncryption>,
) -> Result<(), Error> {
    precheck_standing_with_witnesses(
        db,
        delegation,
        delegated_sql_caveats,
        named_keys,
        renewer_did,
        encryption,
        &[],
    )
    .await
}

pub(crate) async fn precheck_standing_with_witnesses<C: ConnectionTrait>(
    db: &C,
    delegation: &Delegation,
    delegated_sql_caveats: bool,
    named_keys: bool,
    renewer_did: Option<&str>,
    encryption: Option<&ColumnEncryption>,
    witness_audiences: &[String],
) -> Result<(), Error> {
    let delegation = &delegation.0;
    if renewer_did.is_some_and(|renewer_did| same_ed25519_key(&delegation.delegator, renewer_did)) {
        return Err(DelegationError::UnauthorizedDelegator(delegation.delegator.clone()).into());
    }
    refuse_retired_delegator(db, delegation).await?;
    refuse_renewal_lease_parents(db, delegation).await?;
    check_capability_rules(
        delegation,
        delegated_sql_caveats,
        named_keys,
        witness_audiences,
    )?;
    let dependant_caps = dependant_capabilities(delegation);
    if delegation.parents.is_empty() {
        if dependant_caps.is_empty() {
            return Ok(());
        }
        if is_policy_root(&delegation.delegation)
            || revocation::delegator_hands_back_revoke(db, delegation).await?
        {
            return Ok(());
        }
        for cap in &dependant_caps {
            if !revocation::owner_controls_target(db, &delegation.delegator, cap).await? {
                return Err(DelegationError::MissingParents.into());
            }
        }
        return Ok(());
    }
    let parent_ids: Vec<Hash> = delegation.parents.iter().copied().map(Hash::from).collect();
    // TC-3810: refuse any cited terminal parent or ancestor before the
    // root-authority early return and before taking any chain/space/writer lock,
    // using pure read-only SQL so `track_writes` never treats precheck as a write.
    let rows = check_parent_closure_not_terminal_readonly(db, &parent_ids, encryption).await?;
    if dependant_caps.is_empty() {
        return if parent_ids.iter().all(|id| rows.contains_key(id)) {
            Ok(())
        } else {
            Err(DelegationError::MissingParents.into())
        };
    }
    let policy_session = is_policy_session(&delegation.delegation);
    for id in &parent_ids {
        let Some(delegatee) = rows.get(id) else {
            return Err(DelegationError::MissingParents.into());
        };
        if !policy_session && *delegatee != delegation.delegator {
            return Err(
                DelegationError::UnauthorizedDelegator(delegation.delegator.clone()).into(),
            );
        }
    }
    Ok(())
}

/// The checks of [`save_owner_renewal_lease`] that need neither the database
/// nor a lock: the lease's time window, no cited parents, and a signed
/// original to renew.
pub(crate) fn check_owner_renewal_lease(delegation: &Delegation) -> Result<(), Error> {
    verify_time(&delegation.0.delegation)?;
    if !delegation.0.parents.is_empty()
        || !crate::renewal::lease_original_from_signed(delegation)
            .is_ok_and(|original| original.is_some())
    {
        return Err(DelegationError::MissingParents.into());
    }
    Ok(())
}

pub(crate) fn is_policy_session(delegation: &TinyCloudDelegation) -> bool {
    let TinyCloudDelegation::Ucan(ucan) = delegation else {
        return false;
    };
    // The profile is a signed selector for conjunctive sibling-root
    // semantics.  A stray fact must never opt a normal UCAN into that path.
    let Some(facts) = ucan.payload().facts.as_ref() else {
        return false;
    };
    if facts.len() != 1 {
        return false;
    }
    let Some(object) = facts[0].as_object() else {
        return false;
    };
    const REQUIRED_FACTS: &[&str] = &[
        "profile",
        "ownerDid",
        "policyId",
        "policyDigestHex",
        "policyCid",
        "policyDelegationCid",
        "enforcementDelegationCid",
        "contentSourceDigestHex",
        "capabilityCeilingHashHex",
        "nativeProjectionHashHex",
        "enforcerDid",
        "nodeAudience",
        "recipientDid",
        "challengeId",
        "claimDigestHex",
        "claimJti",
        "vpDigestHex",
        "credentialEvidenceDigestHex",
        "decisionContextDigestHex",
        "issuanceAuditDigestHex",
        "remainingRedelegationDepth",
    ];
    const V4_AUDIT_FACTS: &[&str] = &[
        "credentialIdAuditDigestHex",
        "presentationJtiAuditDigestHex",
    ];
    let has_v4_audit = V4_AUDIT_FACTS.iter().all(|key| object.contains_key(*key));
    object.len() == REQUIRED_FACTS.len() + usize::from(has_v4_audit) * V4_AUDIT_FACTS.len()
        && object.get("profile").and_then(serde_json::Value::as_str)
            == Some("policy-session-ucan/v1")
        && object.keys().all(|key| {
            REQUIRED_FACTS.contains(&key.as_str()) || V4_AUDIT_FACTS.contains(&key.as_str())
        })
        && REQUIRED_FACTS
            .iter()
            .filter(|key| **key != "remainingRedelegationDepth")
            .all(|key| {
                object
                    .get(*key)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| !value.is_empty())
            })
        && (!has_v4_audit
            || V4_AUDIT_FACTS.iter().all(|key| {
                object
                    .get(*key)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| {
                        value.len() == 64
                            && value
                                .bytes()
                                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    })
            }))
        && object
            .get("remainingRedelegationDepth")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|depth| depth <= 8)
}

pub(crate) fn is_policy_root(delegation: &TinyCloudDelegation) -> bool {
    let TinyCloudDelegation::Ucan(ucan) = delegation else {
        return false;
    };
    let Some(facts) = ucan.payload().facts.as_ref() else {
        return false;
    };
    if facts.len() != 1 {
        return false;
    }
    is_policy_root_profile(&facts[0])
}

/// Whether `fact` is a complete policy root profile.
fn is_policy_root_profile(fact: &serde_json::Value) -> bool {
    let Some(object) = fact.as_object() else {
        return false;
    };
    let Some(role) = object.get("role").and_then(serde_json::Value::as_str) else {
        return false;
    };
    if !matches!(role, "policy-authority" | "policy-enforcement") {
        return false;
    }
    let expected = [
        "role",
        "mode",
        "ownerDid",
        "policyId",
        "policyDigestHex",
        "policyCid",
        "contentSourceDigestHex",
        "capabilityCeilingHashHex",
        "nativeProjectionHashHex",
        "nodeAudience",
    ];
    object.len() == expected.len() + usize::from(role == "policy-enforcement")
        && expected.iter().all(|key| {
            object
                .get(*key)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty())
        })
        && (role != "policy-enforcement"
            || object
                .get("enforcerDid")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty()))
        && object.get("mode").and_then(serde_json::Value::as_str)
            == Some(if role == "policy-authority" {
                "policy-source"
            } else {
                "conditional-mint"
            })
}

const POLICY_ROOT_FACT_KEY: &str = "xyz.tinycloud.policy/root-profile";
const POLICY_SESSION_FACT_KEY: &str = "xyz.tinycloud.policy/session-fact";

/// Whether a stored row's fact index names it a policy root. Its revocation
/// state is held by the root registry (`policy_v3_root`).
pub(crate) fn has_policy_root_fact(row: &Model) -> bool {
    row.facts
        .as_ref()
        .is_some_and(|facts| facts.0.contains_key(POLICY_ROOT_FACT_KEY))
}

/// Whether a stored row's fact index holds a complete policy root profile, as
/// [`is_policy_root`] reads it from the signed delegation. The index also
/// holds a fact that names only a policy role; such a row is an ordinary
/// delegation.
pub(crate) fn has_policy_root_profile(row: &Model) -> bool {
    row.facts
        .as_ref()
        .and_then(|facts| facts.0.get(POLICY_ROOT_FACT_KEY))
        .is_some_and(is_policy_root_profile)
}

/// Whether a stored row is a policy root its owner signed for the node
/// `node_did`, which mints the sessions under it.
fn policy_root_names_node(row: &Model, node_did: &str) -> bool {
    has_policy_root_profile(row)
        && row
            .facts
            .as_ref()
            .and_then(|facts| facts.0.get(POLICY_ROOT_FACT_KEY)?.get("nodeAudience"))
            .and_then(serde_json::Value::as_str)
            == Some(node_did)
}

/// UCAN fact key naming a compute binding root profile. A delegation carrying
/// it authorizes one compute binding on the node it was bound on; it is never
/// a parent of another delegation and is not replicated.
pub const COMPUTE_ROOT_FACT_KEY: &str = "xyz.tinycloud.compute/root-profile";

/// The value under [`COMPUTE_ROOT_FACT_KEY`] in the first signed fact object
/// carrying it.
fn signed_compute_root_fact(delegation: &TinyCloudDelegation) -> Option<serde_json::Value> {
    let TinyCloudDelegation::Ucan(ucan) = delegation else {
        return None;
    };
    ucan.payload()
        .facts
        .as_ref()?
        .iter()
        .filter_map(serde_json::Value::as_object)
        .find_map(|object| object.get(COMPUTE_ROOT_FACT_KEY).cloned())
}

/// Whether `delegation` is a UCAN carrying a compute binding root profile fact.
pub fn is_compute_root(delegation: &TinyCloudDelegation) -> bool {
    signed_compute_root_fact(delegation).is_some()
}

#[derive(serde::Deserialize)]
struct UcanFactsPeek {
    fct: Option<Vec<UcanFactPeek>>,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum UcanFactPeek {
    Object(BTreeMap<String, serde::de::IgnoredAny>),
    Other(serde::de::IgnoredAny),
}

/// Whether plaintext delegation bytes are a UCAN carrying the compute binding
/// root profile fact. Reads only the JWT payload's `fct` keys.
pub fn stored_bytes_have_compute_root_fact(bytes: &[u8]) -> bool {
    use base64::Engine as _;
    let Ok(token) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut parts = token.trim().split('.');
    let (Some(_header), Some(payload), Some(_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload) else {
        return false;
    };
    serde_json::from_slice::<UcanFactsPeek>(&decoded).is_ok_and(|peek| {
        peek.fct.is_some_and(|facts| {
            facts.iter().any(|fact| {
                matches!(fact, UcanFactPeek::Object(object)
                    if object.contains_key(COMPUTE_ROOT_FACT_KEY))
            })
        })
    })
}

/// Whether a stored delegation row is a compute binding root: its fact index
/// names the profile, or its signed bytes carry it. Rows stored before the
/// fact was indexed are read from their (decrypted) serialization; a row whose
/// serialization cannot be decrypted counts as a compute binding root.
pub fn stored_row_is_compute_root(
    id: &Hash,
    facts: Option<&Facts>,
    serialization: &[u8],
    serialization_format: i16,
    encryption: Option<&ColumnEncryption>,
) -> bool {
    if facts.is_some_and(|facts| facts.0.contains_key(COMPUTE_ROOT_FACT_KEY)) {
        return true;
    }
    match crate::encryption::maybe_decrypt_cow(
        encryption,
        serialization,
        crate::encryption::RowBinding::new("delegation", "serialization", &[&Vec::<u8>::from(*id)]),
        serialization_format,
    ) {
        Ok(plaintext) => stored_bytes_have_compute_root_fact(&plaintext),
        Err(_) => true,
    }
}

fn model_is_compute_root(model: &Model, encryption: Option<&ColumnEncryption>) -> bool {
    stored_row_is_compute_root(
        &model.id,
        model.facts.as_ref(),
        &model.serialization,
        model.serialization_format,
        encryption,
    )
}

/// Whether the stored row carries a profile (policy root, policy session or
/// compute binding root) that gives it a meaning of its own.
pub(crate) fn model_has_profile(model: &Model, encryption: Option<&ColumnEncryption>) -> bool {
    model.facts.as_ref().is_some_and(|facts| {
        facts.0.contains_key(POLICY_ROOT_FACT_KEY) || facts.0.contains_key(POLICY_SESSION_FACT_KEY)
    }) || model_is_compute_root(model, encryption)
}

fn signed_policy_fact(
    delegation: &TinyCloudDelegation,
) -> Option<(&'static str, serde_json::Value)> {
    let TinyCloudDelegation::Ucan(ucan) = delegation else {
        return None;
    };
    let facts = ucan.payload().facts.as_ref()?;
    if facts.len() != 1 {
        return None;
    }
    let object = facts[0].as_object()?;
    if object
        .get("role")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|role| role == "policy-authority" || role == "policy-enforcement")
    {
        return Some((POLICY_ROOT_FACT_KEY, facts[0].clone()));
    }
    if is_policy_session(delegation) {
        return Some((POLICY_SESSION_FACT_KEY, facts[0].clone()));
    }
    None
}

enum PolicyDescendantError {
    InvalidFact,
    UnauthorizedDelegator,
    ExpiryExceedsParent,
    NotBeforePrecedesParent,
}

fn validate_policy_descendant(
    child: &util::DelegationInfo,
    parent: &Model,
) -> Result<(), PolicyDescendantError> {
    if child.parents.len() != 1 {
        return Err(PolicyDescendantError::InvalidFact);
    }
    let Some(parent_fact) = parent
        .facts
        .as_ref()
        .and_then(|facts| facts.0.get(POLICY_SESSION_FACT_KEY))
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(());
    };
    if child.delegator != parent.delegatee {
        return Err(PolicyDescendantError::UnauthorizedDelegator);
    }
    if let (Some(parent_expiry), Some(child_expiry)) = (parent.expiry, child.expiry) {
        if child_expiry >= parent_expiry {
            return Err(PolicyDescendantError::ExpiryExceedsParent);
        }
    }
    if let (Some(parent_not_before), Some(child_not_before)) = (parent.not_before, child.not_before)
    {
        if child_not_before <= parent_not_before {
            return Err(PolicyDescendantError::NotBeforePrecedesParent);
        }
    }
    let TinyCloudDelegation::Ucan(ucan) = &child.delegation else {
        return Err(PolicyDescendantError::InvalidFact);
    };
    let Some(facts) = ucan.payload().facts.as_ref() else {
        return Err(PolicyDescendantError::InvalidFact);
    };
    if facts.len() != 1 {
        return Err(PolicyDescendantError::InvalidFact);
    }
    let Some(child_fact) = facts[0].as_object() else {
        return Err(PolicyDescendantError::InvalidFact);
    };
    let parent_depth = parent_fact
        .get("remainingRedelegationDepth")
        .and_then(serde_json::Value::as_u64)
        .ok_or(PolicyDescendantError::InvalidFact)?;
    let child_depth = child_fact
        .get("remainingRedelegationDepth")
        .and_then(serde_json::Value::as_u64)
        .ok_or(PolicyDescendantError::InvalidFact)?;
    if parent_depth == 0 || child_depth + 1 != parent_depth {
        return Err(PolicyDescendantError::InvalidFact);
    }
    let mut expected = parent_fact.clone();
    expected.insert(
        "remainingRedelegationDepth".into(),
        serde_json::Value::from(child_depth),
    );
    if &expected != child_fact {
        return Err(PolicyDescendantError::InvalidFact);
    }
    Ok(())
}

/// W1 (audit P0 finding 1): is `child` a subset of `parent` per JCS caveat
/// containment? Today this distinguishes the SQL constrained-statements
/// caveat (delegating to `sql_caveat::contains` for narrow/identical chain
/// shapes) and otherwise requires structural equality so a child cannot
/// silently drop or replace caveats the parent carried.
fn caveats_contain_child(
    ability: &str,
    parent: &Caveats,
    child: &Caveats,
    delegated_sql_caveats: bool,
) -> Result<(), String> {
    caveats_contain_child_with_witnesses(ability, parent, child, delegated_sql_caveats, &[])
}

fn caveats_contain_child_with_witnesses(
    ability: &str,
    parent: &Caveats,
    child: &Caveats,
    delegated_sql_caveats: bool,
    witness_audiences: &[String],
) -> Result<(), String> {
    if let Some(contained) = crate::policy_capability::selector_caveats_contain(&parent.0, &child.0)
    {
        return contained
            .then_some(())
            .ok_or_else(|| "selector-caveat-not-contained".to_string());
    }
    // TC-1791: delegated tables / columns / readOnly caveats on SQL
    // abilities. The parent decides which axes the child may not widen.
    if delegated_sql_caveats && ability.starts_with("tinycloud.sql/") {
        use crate::sql::delegated_caveats::{classify, AbilityCaveats, DelegatedCaveat, Reading};
        match (
            classify(parent, Reading::Stored),
            classify(child, Reading::Stored),
        ) {
            (Ok(AbilityCaveats::Form(p)), Ok(AbilityCaveats::Form(c))) => {
                return p.contains(&c).map_err(str::to_string);
            }
            (Ok(AbilityCaveats::Form(p)), Ok(AbilityCaveats::Unrestricted)) => {
                return p
                    .contains(&DelegatedCaveat::default())
                    .map_err(str::to_string);
            }
            (Ok(AbilityCaveats::Form(_)), Ok(AbilityCaveats::Profile)) => {
                return Err("sql-caveats-mixed".to_string());
            }
            // A parent of only empty entries imposes nothing, whatever shape
            // the empty entries take.
            (Ok(AbilityCaveats::Unrestricted), Ok(_)) if !parent.0.is_empty() => {
                return caveats_contain_child(
                    "",
                    &Caveats::default(),
                    child,
                    delegated_sql_caveats,
                );
            }
            _ => {}
        }
    }
    if normalize_signing_ability(ability) == crate::signing_keys::key_id::SIGNING_KB_JWT_ACTION {
        return crate::signing_keys::key_id::caveats_contain_signing_scope(
            parent,
            child,
            witness_audiences,
        );
    }
    let parent_sql = extract_sql_caveat(parent);
    let child_sql = extract_sql_caveat(child);

    match (parent_sql, child_sql) {
        (Some(p), Some(c)) => sql_caveat::contains(&p, &c).map_err(|e| e.as_str().to_string()),
        (Some(_), None) => Err("containment-caveat-required".to_string()),
        (None, _) => {
            // No SQL caveat on the parent — fall back to structural equality
            // on the raw JSON map so a child cannot inject a brand-new
            // non-SQL caveat that the parent never authorized. If parent
            // has no caveats at all, a child with no caveats is fine; a
            // child that adds caveats is narrowing only when those caveats
            // match an existing parent constraint, so we require equality.
            if parent.0 == child.0 {
                Ok(())
            } else if parent.0.is_empty() {
                // Parent imposed no restrictions; children may introduce
                // narrowing caveats only when those caveats are themselves
                // well-formed for the service. We allow it for now; the
                // service-level enforcement (e.g. SQL constrained-profile)
                // will fail-closed if the new caveat is incoherent.
                Ok(())
            } else {
                Err("child-caveats-not-subset-of-parent".to_string())
            }
        }
    }
}

fn extract_sql_caveat(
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

/// Pure read-only closure check for pre-lock registration preflight (TC-3810):
/// loads parent edges and side-table `delegation_mode` in one query (no string
/// literals in SQL, so `db_pool::is_read_only_statement` stays true), refuses
/// if any cited parent or ancestor is `terminal` or `invalid` (deriving
/// fail-closed from stored bytes when unmarked), and returns the `delegatee`
/// map of the direct `parent_ids`. Never reads `delegation.facts` for mode.
pub(crate) async fn check_parent_closure_not_terminal_readonly<C: ConnectionTrait>(
    db: &C,
    parent_ids: &[Hash],
    encryption: Option<&ColumnEncryption>,
) -> Result<std::collections::HashMap<Hash, String>, Error> {
    if parent_ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let closure = crate::auth_graph::load_closure_with_modes(db, parent_ids)
        .await
        .map_err(|error| match error {
            crate::auth_graph::ChainTraversalError::Db(error) => Error::Db(error),
            crate::auth_graph::ChainTraversalError::LimitExceeded => {
                Error::InvalidDelegation(DelegationError::ChainTraversalLimitExceeded)
            }
        })?;
    let mut unmarked = Vec::new();
    for node in &closure.nodes {
        match closure.modes.get(node) {
            Some(mode) if mode.is_terminal_or_invalid() => {
                return Err(DelegationError::TerminalParentCannotRedelegate.into());
            }
            Some(_) => {}
            None => unmarked.push(*node),
        }
    }
    if !unmarked.is_empty() {
        let derived = delegation_mode::resolve_unmarked_modes(db, &unmarked, encryption).await?;
        if derived.values().any(|mode| mode.is_terminal_or_invalid()) {
            return Err(DelegationError::TerminalParentCannotRedelegate.into());
        }
    }
    let rows: Vec<(Hash, String)> = Entity::find()
        .select_only()
        .column(Column::Id)
        .column(Column::Delegatee)
        .filter(Column::Id.is_in(parent_ids.iter().copied()))
        .into_tuple::<(Hash, String)>()
        .all(db)
        .await?;
    Ok(rows.into_iter().collect())
}

/// Refuse if any directly cited parent or any transitive ancestor in `graph`
/// is `terminal` or `invalid`. Reads `graph.delegation_mode(...)` (from the
/// joined `delegation_mode` side table, never `delegation.facts`).
pub(crate) fn check_no_terminal_in_parent_closure(
    graph: &crate::auth_graph::AuthGraphSnapshot,
    parent_ids: &[Hash],
) -> Result<(), DelegationError> {
    for parent_id in parent_ids {
        for chain_id in graph.chain_ids_from(parent_id) {
            if graph
                .delegation_mode(&chain_id)
                .is_some_and(delegation_mode::StoredDelegationMode::is_terminal_or_invalid)
            {
                return Err(DelegationError::TerminalParentCannotRedelegate);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
async fn ensure_parent_active<C: ConnectionTrait>(db: &C, parent_id: &Hash) -> Result<(), Error> {
    if revocation::is_revoked(db, parent_id).await? {
        return Err(DelegationError::ParentRevoked(parent_id.to_cid(0x55).to_string()).into());
    }
    let revoked_ancestor = revocation::first_revoked_ancestor(db, parent_id)
        .await
        .map_err(|error| match error {
            revocation::ChainTraversalError::Db(error) => Error::Db(error),
            revocation::ChainTraversalError::LimitExceeded => {
                Error::InvalidDelegation(DelegationError::ChainTraversalLimitExceeded)
            }
        })?;
    if let Some(ancestor_cid) = revoked_ancestor {
        return Err(DelegationError::AncestorRevoked {
            ancestor_cid,
            parent_cid: parent_id.to_cid(0x55).to_string(),
        }
        .into());
    }
    Ok(())
}

fn is_root_authority(cap: &util::Capability, delegator: &str) -> bool {
    if cap
        .resource
        .space()
        .map(|o| did_principal_matches(o.did().as_str(), delegator))
        .unwrap_or(false)
    {
        return true;
    }

    match &cap.resource {
        Resource::Other(uri) => {
            key_id::owned_by(uri.as_str(), delegator)
                || crate::signing_keys::key_id::owned_by(uri.as_str(), delegator)
        }
        Resource::TinyCloud(_) => false,
    }
}

async fn save<C: ConnectionTrait, K: Secrets>(
    db: &C,
    delegation: util::DelegationInfo,
    serialization: Vec<u8>,
    encryption: Option<&ColumnEncryption>,
    local_principals: Option<&LocalPrincipals<'_, K>>,
) -> Result<DelegationRegistration, Error> {
    // Hash is always computed on plaintext (before encryption)
    let hash: Hash = crate::hash::hash(&serialization);

    // Encrypt for storage if encryption is configured
    let stored_serialization = crate::encryption::maybe_encrypt(
        encryption,
        &serialization,
        crate::encryption::RowBinding::new(
            "delegation",
            "serialization",
            &[&Vec::<u8>::from(hash)],
        ),
    );

    // Keep `delegation.facts` identical to pre-1.26.22 behavior (only record
    // `"terminal"`, signed policy facts and the compute binding root profile);
    // the authoritative mode index lives
    // in the `delegation_mode` side table written atomically below.
    let mut fact_index = BTreeMap::new();
    if delegation.delegation_mode == DelegationMode::Terminal {
        fact_index.insert(
            DelegationMode::FACT_KEY.to_string(),
            serde_json::Value::String(DelegationMode::Terminal.as_str().to_string()),
        );
    }
    if let Some((key, value)) = signed_policy_fact(&delegation.delegation) {
        fact_index.insert(key.to_string(), value);
    }
    if let Some(value) = signed_compute_root_fact(&delegation.delegation) {
        fact_index.insert(COMPUTE_ROOT_FACT_KEY.to_string(), value);
    }
    let facts = (!fact_index.is_empty()).then_some(Facts(fact_index));
    let stored_mode = delegation_mode::StoredDelegationMode::from_live(delegation.delegation_mode);

    // Actors are FK prerequisites for the delegation row and must be inserted
    // first. They use ON CONFLICT DO NOTHING so concurrent transactions writing
    // the same actors are safe. This is the only write that precedes the
    // idempotency gate below. For a delegation to a `did:key` on PostgreSQL
    // the same statement takes the key's session-retire lock (TC-3443 N1),
    // so a concurrent retire either sees this delegation or is seen by the
    // raise below; it costs no extra round trip.
    let retire_lock = (db.get_database_backend() == sea_orm::DatabaseBackend::Postgres
        && session_retire::is_retirable(&delegation.delegate))
    .then(|| session_retire::lock_key(&delegation.delegate));
    // The signed row remains the idempotency gate. Persist its alias in the
    // same transaction; PostgreSQL uses a dependent INSERT CTE to keep the
    // existing registration round-trip budget.
    let (canonical, twin) = delegation_cid_alias::canonical_and_twin_hash(&serialization)?;
    // Kept revocations that name these bytes by their own or canonical hash
    // (see `revocation::target_for_cid`) are applied once the row is stored.
    // The same statement takes these keys' shared pending-revocation locks.
    let settle_keys = [hash, canonical];
    save_actors(
        &[&delegation.delegator, &delegation.delegate],
        retire_lock,
        &settle_keys,
        db,
    )
    .await?;
    // TC-4092/TC-4366: tombstones that refuse these bytes. A tombstone written
    // before TC-4366 (or by an older image after a rollback) names only the
    // stored id of the encoding it purged, so the other ECDSA encoding of these
    // bytes is checked as well as their own hash and canonical hash.
    let tombstone_keys: Vec<Hash> = [hash, canonical].into_iter().chain(twin).collect();
    let now = session_retire::stored_now();
    // TC-3443: a new delegation to a retired key extends its live retire row
    // to outlast it, so the key does not come back when the row expires.
    // Only a did:key can be retired; others cost nothing.
    let raise_retire = session_retire::is_retirable(&delegation.delegate).then(|| {
        session_retire::raise_expiry_statement(
            &delegation.delegate,
            session_retire::covering(delegation.expiry),
            now,
        )
    });
    let model = ActiveModel::from(Model {
        id: hash,
        delegator: delegation.delegator,
        delegatee: delegation.delegate,
        expiry: delegation.expiry,
        issued_at: delegation.issued_at,
        not_before: delegation.not_before,
        facts,
        serialization: stored_serialization,
        serialization_format: if encryption.is_some() { 2 } else { 0 },
        // The conflict below does nothing, so a resubmission keeps the first
        // insert's time.
        first_seen_at: Some(now),
    });
    // SQLite always looks; PostgreSQL reads it from the insert below. MySQL
    // keeps none (see `pending_revocation::keep`).
    let mut awaited = db.get_database_backend() != DbBackend::MySql;
    let mut wrote_children = false;
    if db.get_database_backend() == DbBackend::Postgres {
        // Statement 1 (`save_actors` above) already took the shared purge
        // guard, optional session-retire lock, and shared pending-revocation
        // locks. Under READ COMMITTED this second statement takes a fresh
        // snapshot strictly after waiting on those locks, so it sees any
        // concurrent tombstone, revocation, retire row, or pending revocation,
        // while fusing delegation, alias, mode, optional retire update,
        // abilities, and parent edges into ONE statement with fixed UNNEST shapes.
        let mut binds: Vec<sea_orm::Value> = Vec::new();
        let push = |binds: &mut Vec<sea_orm::Value>, value: sea_orm::Value| -> usize {
            binds.push(value);
            binds.len()
        };
        let mut deleg_vals = Vec::new();
        for column in Column::iter() {
            let value = model
                .get(column)
                .into_value()
                .ok_or_else(|| DbErr::Custom("delegation insert: column not set".into()))?;
            deleg_vals.push(format!("${}", push(&mut binds, value)));
        }
        let tombstone_arr = sea_orm::Value::Array(
            sea_orm::sea_query::ArrayType::Bytes,
            Some(Box::new(
                tombstone_keys
                    .iter()
                    .map(|k| Vec::<u8>::from(*k).into())
                    .collect(),
            )),
        );
        let tombstone_idx = push(&mut binds, tombstone_arr);
        let hash_idx = push(&mut binds, hash.into());
        let canon_idx = push(&mut binds, canonical.into());
        let canonical_eq_arm = if canonical != hash {
            format!(" OR r.\"revoked\" = ${canon_idx}")
        } else {
            String::new()
        };
        let mut ctes = vec![format!(
            "registered_delegation AS (\
                INSERT INTO \"delegation\" ({columns}) \
                SELECT {deleg_vals} \
                WHERE NOT EXISTS (\
                    SELECT 1 FROM \"revocation_tombstone\" rt \
                    WHERE rt.\"delegation_canonical\" = ANY(${tombstone_idx}::bytea[])\
                ) AND NOT EXISTS (\
                    SELECT 1 FROM \"revocation\" r \
                    WHERE r.\"revoked\" IN (\
                        SELECT a.\"id\" FROM \"delegation_cid_alias\" a \
                        WHERE a.\"canonical\" = ${canon_idx} AND a.\"id\" <> ${hash_idx}\
                    ){canonical_eq_arm}\
                ) \
                ON CONFLICT (\"id\") DO NOTHING \
                RETURNING \"id\"\
            )",
            columns = Column::iter()
                .map(|c| format!("\"{}\"", sea_orm::sea_query::Iden::to_string(&c)))
                .collect::<Vec<_>>()
                .join(","),
            deleg_vals = deleg_vals.join(","),
        )];
        let mode_idx = push(&mut binds, stored_mode.as_str().into());
        ctes.push(format!(
            "registered_delegation_mode AS (\
                INSERT INTO \"delegation_mode\" (\"delegation_id\", \"mode\") \
                SELECT \"id\", ${mode_idx} FROM registered_delegation \
                ON CONFLICT (\"delegation_id\") DO NOTHING\
            )"
        ));
        if let Some(raise) = raise_retire {
            let stmt = db.get_database_backend().build(&raise);
            let offset = binds.len();
            let renumbered = renumber_pg_placeholders(&stmt.sql, offset);
            if let Some(values) = stmt.values {
                for value in values.0 {
                    binds.push(value);
                }
            }
            ctes.push(format!(
                "raised_session_retire AS ({renumbered} AND EXISTS (SELECT 1 FROM registered_delegation))"
            ));
        }
        let mut ab_resources = Vec::with_capacity(delegation.capabilities.len());
        let mut ab_abilities = Vec::with_capacity(delegation.capabilities.len());
        let mut ab_caveats = Vec::with_capacity(delegation.capabilities.len());
        for ab in &delegation.capabilities {
            ab_resources.push(ab.resource.clone().into());
            ab_abilities.push(ab.ability.clone().into());
            ab_caveats.push(ab.caveats.clone().into());
        }
        let ab_res_idx = push(
            &mut binds,
            sea_orm::Value::Array(
                sea_orm::sea_query::ArrayType::String,
                Some(Box::new(ab_resources)),
            ),
        );
        let ab_ab_idx = push(
            &mut binds,
            sea_orm::Value::Array(
                sea_orm::sea_query::ArrayType::String,
                Some(Box::new(ab_abilities)),
            ),
        );
        let ab_cav_idx = push(
            &mut binds,
            sea_orm::Value::Array(
                sea_orm::sea_query::ArrayType::Json,
                Some(Box::new(ab_caveats)),
            ),
        );
        ctes.push(format!(
            "registered_abilities AS (\
                INSERT INTO \"ability\" (\"resource\", \"ability\", \"delegation\", \"caveats\") \
                SELECT u.\"resource\", u.\"ability\", rd.\"id\", u.\"caveats\" \
                FROM registered_delegation rd \
                CROSS JOIN UNNEST(${ab_res_idx}::text[], ${ab_ab_idx}::text[], ${ab_cav_idx}::json[]) \
                    AS u(\"resource\", \"ability\", \"caveats\")\
            )"
        ));
        let parent_bytes = sea_orm::Value::Array(
            sea_orm::sea_query::ArrayType::Bytes,
            Some(Box::new(
                delegation
                    .parents
                    .iter()
                    .map(|p| Vec::<u8>::from(Hash::from(*p)).into())
                    .collect(),
            )),
        );
        let parent_idx = push(&mut binds, parent_bytes);
        ctes.push(format!(
            "registered_parents AS (\
                INSERT INTO \"parent_delegation\" (\"parent\", \"child\") \
                SELECT u.\"parent\", rd.\"id\" \
                FROM registered_delegation rd \
                CROSS JOIN UNNEST(${parent_idx}::bytea[]) AS u(\"parent\")\
            )"
        ));
        let encrypted_idx = push(&mut binds, encryption.is_some().into());
        let settle_arr = sea_orm::Value::Array(
            sea_orm::sea_query::ArrayType::Bytes,
            Some(Box::new(
                settle_keys
                    .iter()
                    .map(|k| Vec::<u8>::from(*k).into())
                    .collect(),
            )),
        );
        let settle_idx = push(&mut binds, settle_arr);
        let sql = format!(
            "WITH {} \
             INSERT INTO \"delegation_cid_alias\" (\"id\", \"canonical\", \"encrypted\") \
             SELECT \"id\", ${canon_idx}, ${encrypted_idx} FROM registered_delegation \
             RETURNING \"id\", EXISTS(\
                 SELECT 1 FROM \"pending_revocation\" WHERE \"awaiting\" = ANY(${settle_idx}::bytea[])\
             )",
            ctes.join(", ")
        );
        let Some(row) = db
            .query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                sql,
                binds,
            ))
            .await?
        else {
            // Not inserted: already stored, or refused by the tombstone or
            // revocation guard in the insert. One lookup tells them apart; a
            // fresh registration never reaches it.
            return Box::pin(refuse_unstored(db, hash, &tombstone_keys)).await;
        };
        awaited = row.try_get_by_index::<bool>(1)?;
        wrote_children = true;
    } else {
        refuse_tombstoned(db, hash, &tombstone_keys).await?;
        match Entity::insert(model)
            .on_conflict(OnConflict::column(Column::Id).do_nothing().to_owned())
            .exec(db)
            .await
        {
            Err(DbErr::RecordNotInserted) => return Ok(DelegationRegistration::Existing(hash)),
            result => {
                result?;
            }
        };
        // After the insert, so a resubmission stays `Existing` as above.
        if Box::pin(equivalently_revoked(db, hash, canonical)).await? {
            return Err(DelegationError::Revoked(hash.to_cid(0x55).to_string()).into());
        }
        delegation_cid_alias::Entity::insert(delegation_cid_alias::ActiveModel {
            id: Set(hash),
            canonical: Set(canonical),
            encrypted: Set(encryption.is_some()),
        })
        .exec(db)
        .await?;
        match delegation_mode::Entity::insert(delegation_mode::ActiveModel {
            delegation_id: Set(hash),
            mode: Set(stored_mode.as_str().to_string()),
        })
        .on_conflict(
            OnConflict::column(delegation_mode::Column::DelegationId)
                .do_nothing()
                .to_owned(),
        )
        .exec(db)
        .await
        {
            Ok(_) | Err(DbErr::RecordNotInserted) => {}
            Err(error) => return Err(Error::Db(error)),
        }
        if let Some(raise) = raise_retire {
            db.execute(db.get_database_backend().build(&raise)).await?;
        }
    }

    if !wrote_children {
        // save abilities — persist UCAN caveats with the delegation row. W1
        // contract: caveats MUST NOT be reconstructed from invocation facts;
        // SQL constrained-statement guarantees fail in adversarial cases
        // otherwise (see policy-engine/spec/revocation.md §2.5).
        if !delegation.capabilities.is_empty() {
            abilities::Entity::insert_many(delegation.capabilities.into_iter().map(|ab| {
                abilities::ActiveModel::from(abilities::Model {
                    delegation: hash,
                    resource: ab.resource,
                    ability: ab.ability,
                    caveats: ab.caveats,
                })
            }))
            .exec(db)
            .await?;
        }

        // save parent relationships
        if !delegation.parents.is_empty() {
            parent_delegations::Entity::insert_many(delegation.parents.into_iter().map(|p| {
                parent_delegations::ActiveModel::from(parent_delegations::Model {
                    child: hash,
                    parent: p.into(),
                })
            }))
            .exec(db)
            .await?;
        }
    }

    // A revocation kept before these bytes arrived is applied now, in this
    // transaction, once it is checked against the stored chain; one whose
    // revoker has no authority over them is dropped. The shared locks taken
    // in `save_actors` order this against a revocation being kept.
    if awaited {
        Box::pin(pending_revocation::settle(
            db,
            &settle_keys,
            local_principals,
        ))
        .await?;
    }

    Ok(DelegationRegistration::New(hash))
}

/// TC-4092: refuse bytes whose delegation was revoked and whose `revocation`
/// row a space purge deleted. `tombstone_keys` are the bytes' own hash, their
/// canonical hash and the hash of their other ECDSA encoding: a purge since
/// TC-4366 tombstones the canonical hash and every stored encoding, an older
/// one only the stored id of the encoding it purged.
async fn refuse_tombstoned<C: ConnectionTrait>(
    db: &C,
    hash: Hash,
    tombstone_keys: &[Hash],
) -> Result<(), Error> {
    if revocation_tombstone::is_tombstoned(db, tombstone_keys).await? {
        return Err(DelegationError::Revoked(hash.to_cid(0x55).to_string()).into());
    }
    Ok(())
}

/// A revocation of another encoding of the same delegation: of a stored row
/// with the same canonical hash, or of the canonical CID itself. A revocation
/// of these exact bytes is not included, so a resubmission keeps its answer.
fn equivalent_revocation(hash: Hash, canonical: Hash) -> Condition {
    let mut condition = Condition::any().add(
        Expr::col((revocation::Entity, revocation::Column::Revoked)).in_subquery(
            Query::select()
                .column(delegation_cid_alias::Column::Id)
                .from(delegation_cid_alias::Entity)
                .and_where(Expr::col(delegation_cid_alias::Column::Canonical).eq(canonical))
                .and_where(Expr::col(delegation_cid_alias::Column::Id).ne(hash))
                .to_owned(),
        ),
    );
    // Kept: a CACAO is revoked by its canonical CID, which need not be a
    // stored row (a historical CACAO row is stored under other bytes, with an
    // alias whose canonical hash differs from its id). Not provably
    // unreachable, so removing it could drop a revocation.
    if canonical != hash {
        condition = condition
            .add(Expr::col((revocation::Entity, revocation::Column::Revoked)).eq(canonical));
    }
    condition
}

/// Whether an [`equivalent_revocation`] exists. Its own function and boxed at
/// the call site: the select it awaits on would otherwise enlarge `save`'s
/// future and, unoptimized, every poll frame up to the request handler.
async fn equivalently_revoked<C: ConnectionTrait>(
    db: &C,
    hash: Hash,
    canonical: Hash,
) -> Result<bool, DbErr> {
    let equivalent = Query::select()
        .expr(Expr::val(1))
        .from(revocation::Entity)
        .cond_where(equivalent_revocation(hash, canonical))
        .limit(1)
        .to_owned();
    Ok(db
        .query_one(db.get_database_backend().build(&equivalent))
        .await?
        .is_some())
}

/// PostgreSQL's insert guards refused these bytes or they were already
/// stored. In one lookup: a tombstone naming any of `tombstone_keys` (see
/// [`refuse_tombstoned`]) or an equivalent revocation refuses them, and stored
/// bytes are `Existing`. Boxed at the call site, as [`equivalently_revoked`].
async fn refuse_unstored<C: ConnectionTrait>(
    db: &C,
    hash: Hash,
    tombstone_keys: &[Hash],
) -> Result<DelegationRegistration, Error> {
    let lookup = Query::select()
        .expr_as(
            Expr::exists(
                Query::select()
                    .expr(Expr::val(1))
                    .from(revocation_tombstone::Entity)
                    .and_where(
                        Expr::col(revocation_tombstone::Column::DelegationCanonical)
                            .is_in(tombstone_keys.iter().copied()),
                    )
                    .to_owned(),
            ),
            Alias::new("tombstoned"),
        )
        .expr_as(
            Expr::exists(
                Query::select()
                    .expr(Expr::val(1))
                    .from(Entity)
                    .and_where(Expr::col(Column::Id).eq(hash))
                    .to_owned(),
            ),
            Alias::new("stored"),
        )
        .to_owned();
    let row = db
        .query_one(db.get_database_backend().build(&lookup))
        .await?
        .ok_or_else(|| DbErr::Custom("delegation insert: lookup returned no row".into()))?;
    let tombstoned: bool = row.try_get("", "tombstoned")?;
    let stored: bool = row.try_get("", "stored")?;
    if tombstoned || !stored {
        return Err(DelegationError::Revoked(hash.to_cid(0x55).to_string()).into());
    }
    Ok(DelegationRegistration::Existing(hash))
}

fn renumber_pg_placeholders(sql: &str, offset: usize) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 8);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 {
                if let Ok(index) = sql[i + 1..j].parse::<usize>() {
                    out.push('$');
                    out.push_str(&(index + offset).to_string());
                    i = j;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

async fn save_actors<C: ConnectionTrait>(
    actors: &[&str],
    retire_lock: Option<i64>,
    pending_keys: &[Hash],
    db: &C,
) -> Result<(), DbErr> {
    crate::space_purge_records::operation_actors_locking(db, actors, retire_lock, pending_keys)
        .await
}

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
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        let token = ucan.encode().unwrap();
        let event = crate::events::Delegation::from_header_ser::<
            tinycloud_auth::authorization::TinyCloudDelegation,
        >(&token)
        .unwrap();
        let result = super::process(&db, &event, None).await;
        assert!(
            matches!(result, Err(super::Error::InvalidDelegation(super::DelegationError::UnsupportedDidMethod(method))) if method == "web")
        );
        assert_no_connections(&[&listener]).await;
    }

    /// TC-1500: a new grant's holder must be a DID the node can verify offline, or a
    /// Policy/v3 delegate. A malformed issuer keeps its issuer code.
    #[tokio::test]
    async fn new_grant_holder_must_be_verifiable() {
        use crate::test_support::did_resolution::*;
        use tinycloud_auth::{
            authorization::TinyCloudDelegation,
            ipld_core::cid::multibase,
            resolver::DID_METHODS,
            ssi::jwk::{Algorithm, JWK},
        };
        let key = JWK::generate_ed25519().unwrap();
        let issuer = DID_METHODS.generate(&key, "key").unwrap().to_string();
        let event = |issuer: &str, holder: &str| {
            let token = signed_ucan_to(issuer, holder, &key, Algorithm::EdDSA, true)
                .encode()
                .unwrap();
            crate::events::Delegation::from_header_ser::<TinyCloudDelegation>(&token).unwrap()
        };
        let z2d = format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, [&[0xed][..], &[9; 32]].concat())
        );
        let p384 = format!(
            "did:key:{}",
            multibase::encode(
                multibase::Base::Base58Btc,
                [&[0x81, 0x24, 0x02][..], &[9; 48]].concat()
            )
        );
        let accepted = [
            HOLDER.to_owned(),
            DID_METHODS
                .generate(&JWK::generate_secp256k1(), "key")
                .unwrap()
                .to_string(),
            DID_METHODS
                .generate(&JWK::generate_p256(), "key")
                .unwrap()
                .to_string(),
            DID_METHODS
                .generate(&JWK::generate_p256(), "jwk")
                .unwrap()
                .to_string(),
            DID_METHODS
                .generate(&JWK::generate_secp256k1(), "pkh:eip155:1")
                .unwrap()
                .to_string(),
            format!("did:tinycloud:policy:{}", "ab".repeat(32)),
        ];
        for holder in &accepted {
            assert!(
                super::check_capability_rules(&event(&issuer, holder).0, false, true, &[]).is_ok(),
                "{holder}"
            );
        }
        for holder in [
            z2d.as_str(),
            p384.as_str(),
            "did:web:example.com",
            "did:pkh:tezos:NetXdQprcVkpaWU:tz1YwA1FwpgLtc1G8DKbbZ6e6PTb1dQMRn5x",
            "did:tinycloud:policy:not-a-digest",
        ] {
            assert!(
                matches!(
                    super::check_capability_rules(&event(&issuer, holder).0, false, true, &[]),
                    Err(super::Error::InvalidDelegation(
                        super::DelegationError::UnverifiableHolder
                    ))
                ),
                "{holder}"
            );
        }
        // Through `process`, the path a transaction takes without preverification.
        let result = super::process(&database().await, &event(&issuer, &z2d), None).await;
        assert!(
            matches!(
                result,
                Err(super::Error::InvalidDelegation(
                    super::DelegationError::UnverifiableHolder
                ))
            ),
            "{result:?}"
        );
        // A grant stored before the holder rule answers as already registered when it is
        // resubmitted through a batch, as on the single-delegation path.
        let db = database().await;
        let token = signed_ucan_to(&issuer, &z2d, &key, Algorithm::EdDSA, false)
            .encode()
            .unwrap();
        let stored =
            crate::events::Delegation::from_header_ser::<TinyCloudDelegation>(&token).unwrap();
        super::save(
            &db,
            stored.0.clone(),
            stored.1.clone(),
            None,
            None::<&crate::db::LocalPrincipals<'_, crate::keys::StaticSecret>>,
        )
        .await
        .unwrap();
        assert_eq!(
            super::process(&db, &stored, None).await.unwrap(),
            super::DelegationRegistration::Existing(stored.content_hash())
        );
        // A malformed issuer is refused as the issuer.
        let result = super::check_signature(&event(&z2d, HOLDER).0.delegation).await;
        assert!(
            matches!(result, Err(super::Error::InvalidDelegation(super::DelegationError::UnverifiableDid(ref method))) if method == "key"),
            "{result:?}"
        );
    }
    use super::*;
    use crate::migrations::Migrator;
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;

    async fn database() -> sea_orm::DbConn {
        let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        db
    }

    async fn insert_delegation(db: &sea_orm::DbConn, id: Hash, delegator: &str, delegatee: &str) {
        for actor_id in [delegator, delegatee] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(db)
            .await
            .ok();
        }
        ActiveModel {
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
    }

    // ── DelegationRegistration New/Existing outcome tests ───────────────────

    /// Tests the DB-level ON CONFLICT behaviour that backs DelegationRegistration:
    /// first insert succeeds (→ New), second with same PK gets RecordNotInserted
    /// (→ Existing), both operations produce the same content hash, and the
    /// second insert does not duplicate the ability row.
    #[tokio::test]
    async fn delegation_row_first_insert_new_second_existing() {
        let db = database().await;

        let ser_a = b"delegation-new-existing-bytes-A".to_vec();
        let hash_a = crate::hash::hash(&ser_a);

        for actor in ["did:key:ne-delegator", "did:key:ne-delegatee"] {
            actor::ActiveModel {
                id: Set(actor.to_string()),
            }
            .insert(&db)
            .await
            .ok();
        }

        let model = || ActiveModel {
            id: Set(hash_a),
            delegator: Set("did:key:ne-delegator".to_string()),
            delegatee: Set("did:key:ne-delegatee".to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(ser_a.clone()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        };

        // First insert → row is new.
        let first = Entity::insert(model())
            .on_conflict(OnConflict::column(Column::Id).do_nothing().to_owned())
            .exec(&db)
            .await;
        let first_reg = match first {
            Ok(_) => DelegationRegistration::New(hash_a),
            Err(DbErr::RecordNotInserted) => DelegationRegistration::Existing(hash_a),
            Err(e) => panic!("unexpected error: {e}"),
        };

        // Ability row for the first insert.
        abilities::Entity::insert(abilities::ActiveModel {
            delegation: Set(hash_a),
            resource: Set("tinycloud:did:key:ne-delegator:files/kv/doc"
                .parse()
                .unwrap()),
            ability: Set("tinycloud.kv/get".to_string().try_into().unwrap()),
            caveats: Set(Default::default()),
        })
        .exec(&db)
        .await
        .unwrap();

        // Second insert → Existing (RecordNotInserted).
        let second = Entity::insert(model())
            .on_conflict(OnConflict::column(Column::Id).do_nothing().to_owned())
            .exec(&db)
            .await;
        let second_reg = match second {
            Ok(_) => DelegationRegistration::New(hash_a),
            Err(DbErr::RecordNotInserted) => DelegationRegistration::Existing(hash_a),
            Err(e) => panic!("unexpected error: {e}"),
        };

        assert!(first_reg.is_new(), "first insert must be New");
        assert!(
            matches!(second_reg, DelegationRegistration::Existing(_)),
            "second insert must be Existing"
        );
        assert_eq!(
            first_reg.hash(),
            second_reg.hash(),
            "both registrations must report the same hash"
        );

        // Exactly one ability row — second save must not duplicate.
        let count = abilities::Entity::find()
            .filter(abilities::Column::Delegation.eq(hash_a))
            .count(&db)
            .await
            .unwrap();
        assert_eq!(count, 1, "Existing must not insert duplicate ability rows");
    }

    /// Two delegations with distinct serialization bytes produce distinct hashes
    /// and neither satisfies the other's exact-hash idempotency predicate.
    #[tokio::test]
    async fn distinct_delegations_yield_distinct_hashes() {
        let db = database().await;

        let ser_a = b"delegation-distinct-alpha".to_vec();
        let ser_b = b"delegation-distinct-beta".to_vec();
        let hash_a = crate::hash::hash(&ser_a);
        let hash_b = crate::hash::hash(&ser_b);

        assert_ne!(
            hash_a, hash_b,
            "distinct serialization bytes must produce distinct hashes"
        );

        for actor in ["did:key:dist-a", "did:key:dist-b"] {
            actor::ActiveModel {
                id: Set(actor.to_string()),
            }
            .insert(&db)
            .await
            .ok();
        }

        for (hash, ser) in [(hash_a, ser_a), (hash_b, ser_b)] {
            Entity::insert(ActiveModel {
                id: Set(hash),
                delegator: Set("did:key:dist-a".to_string()),
                delegatee: Set("did:key:dist-b".to_string()),
                expiry: Set(None),
                issued_at: Set(None),
                not_before: Set(None),
                facts: Set(None),
                serialization: Set(ser),
                serialization_format: Set(0),
                first_seen_at: Default::default(),
            })
            .on_conflict(OnConflict::column(Column::Id).do_nothing().to_owned())
            .exec(&db)
            .await
            .unwrap();
        }

        // hash_a row exists but hash_b lookup returns it — must not.
        let row_for_a = Entity::find_by_id(hash_a).one(&db).await.unwrap();
        let row_for_b = Entity::find_by_id(hash_b).one(&db).await.unwrap();
        assert!(row_for_a.is_some());
        assert!(row_for_b.is_some());
        // Neither hash satisfies the other delegation's exact-byte predicate.
        assert_ne!(
            row_for_a.unwrap().id,
            row_for_b.unwrap().id,
            "distinct delegations must not share a primary key"
        );
    }

    #[tokio::test]
    async fn new_child_from_revoked_parent_is_rejected() {
        let db = database().await;
        let parent_id = crate::hash::hash(b"revoked-parent");
        insert_delegation(&db, parent_id, "did:key:owner", "did:key:holder").await;
        revocation::ActiveModel {
            id: Set(crate::hash::hash(b"parent-revocation")),
            revoker: Set("did:key:owner".to_string()),
            revoked: Set(parent_id),
            serialization: Set(b"parent-revocation".to_vec()),
            revoked_at: Set(Some(OffsetDateTime::now_utc())),
        }
        .insert(&db)
        .await
        .unwrap();

        let error = ensure_parent_active(&db, &parent_id)
            .await
            .expect_err("a revoked parent must not authorize a new child");
        assert!(matches!(
            error,
            Error::InvalidDelegation(DelegationError::ParentRevoked(_))
        ));
    }

    /// TC-1791: an SQL grant with a caveat outside the
    /// constrained-statements profile is refused.
    #[tokio::test]
    async fn sql_delegation_with_unsupported_caveat_key_is_refused() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.sql/read",
            "files/sql/main",
            serde_json::json!({"tables": ["a"]}),
        );
        let result = validate(&db, &info).await;
        assert!(
            matches!(
                result,
                Err(Error::InvalidDelegation(
                    DelegationError::UnsupportedCaveat(_)
                ))
            ),
            "expected UnsupportedCaveat, got {result:?}"
        );
    }

    fn assert_unsupported_caveat(result: Result<(), Error>) {
        assert!(
            matches!(
                result,
                Err(Error::InvalidDelegation(
                    DelegationError::UnsupportedCaveat(_)
                ))
            ),
            "expected UnsupportedCaveat, got {result:?}"
        );
    }

    /// TC-1791: a constrained-statements entry mixed with other keys is refused.
    #[tokio::test]
    async fn sql_delegation_mixing_profile_with_other_keys_is_refused() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.sql/read",
            "files/sql/main",
            serde_json::json!({
                "constrained-statements": constrained_profile(),
                "tables": ["a"]
            }),
        );
        assert_unsupported_caveat(validate(&db, &info).await);
    }

    /// TC-1791: the SQL caveat rule applies to the wildcard SQL ability.
    #[tokio::test]
    async fn sql_wildcard_delegation_with_unsupported_caveat_is_refused() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.sql/*",
            "files/sql/main",
            serde_json::json!({"tables": ["a"]}),
        );
        assert_unsupported_caveat(validate(&db, &info).await);
    }

    /// TC-1791: a caveat array of an empty object and a profile is refused,
    /// because the empty object at index 0 is not a profile.
    #[tokio::test]
    async fn sql_delegation_with_empty_object_beside_profile_is_refused() {
        let db = database().await;
        let mut info = root_delegation_info(
            "tinycloud.sql/read",
            "files/sql/main",
            serde_json::json!({}),
        );
        info.capabilities[0].caveats = crate::types::Caveats(std::collections::BTreeMap::from([
            ("0".to_string(), serde_json::json!({})),
            ("1".to_string(), constrained_profile()),
        ]));
        assert_unsupported_caveat(validate(&db, &info).await);
    }

    /// TC-1791: the SQL caveat rule applies to the admin SQL ability.
    #[tokio::test]
    async fn sql_admin_delegation_with_unsupported_caveat_is_refused() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.sql/admin",
            "files/sql/main",
            serde_json::json!({"tables": ["a"]}),
        );
        assert_unsupported_caveat(validate(&db, &info).await);
    }

    /// TC-1791: a chained (non-owner) SQL delegation with an unsupported caveat
    /// is refused before the parent check runs.
    #[tokio::test]
    async fn chained_sql_delegation_with_unsupported_caveat_is_refused() {
        let db = database().await;
        let mut info = root_delegation_info(
            "tinycloud.sql/read",
            "files/sql/main",
            serde_json::json!({"tables": ["a"]}),
        );
        info.delegator = "did:key:z6MkchainedDelegatorNotOwner".to_string();
        assert_unsupported_caveat(validate(&db, &info).await);
    }

    /// TC-1791: a chained SQL delegation with a supported profile reaches the
    /// parent check and is rejected there for missing parents.
    #[tokio::test]
    async fn chained_sql_delegation_with_constrained_profile_reaches_parent_check() {
        let db = database().await;
        let mut info = root_delegation_info(
            "tinycloud.sql/read",
            "files/sql/main",
            constrained_profile(),
        );
        info.delegator = "did:key:z6MkchainedDelegatorNotOwner".to_string();
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(DelegationError::MissingParents))
        ));
    }

    /// TC-1791: DuckDB accepts empty caveats only, so a constrained-statements
    /// profile is refused.
    #[tokio::test]
    async fn duckdb_delegation_with_constrained_profile_is_refused() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.duckdb/read",
            "files/duckdb/main",
            constrained_profile(),
        );
        assert_unsupported_caveat(validate(&db, &info).await);
    }

    /// TC-1791: a DuckDB grant without caveats is accepted.
    #[tokio::test]
    async fn duckdb_delegation_without_caveats_is_accepted() {
        let db = database().await;
        let mut info = root_delegation_info(
            "tinycloud.duckdb/write",
            "files/duckdb/main",
            constrained_profile(),
        );
        info.capabilities[0].caveats = crate::types::Caveats(std::collections::BTreeMap::new());
        validate(&db, &info)
            .await
            .expect("a DuckDB grant without caveats is accepted");
    }

    /// TC-1791: a direct constrained-statements profile is a supported SQL caveat.
    #[tokio::test]
    async fn sql_delegation_with_constrained_profile_is_accepted() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.sql/read",
            "files/sql/main",
            constrained_profile(),
        );
        validate(&db, &info)
            .await
            .expect("a constrained-statements profile is accepted");
    }

    /// TC-1791: a constrained-statements profile nested under its own key is accepted.
    #[tokio::test]
    async fn sql_delegation_with_nested_constrained_profile_is_accepted() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.sql/read",
            "files/sql/main",
            serde_json::json!({"constrained-statements": constrained_profile()}),
        );
        validate(&db, &info)
            .await
            .expect("a nested constrained-statements profile is accepted");
    }

    /// TC-1791: an SQL grant without caveats is not affected by the profile rule.
    #[tokio::test]
    async fn sql_delegation_without_caveats_is_accepted() {
        let db = database().await;
        let mut info = root_delegation_info(
            "tinycloud.sql/read",
            "files/sql/main",
            constrained_profile(),
        );
        info.capabilities[0].caveats = crate::types::Caveats(std::collections::BTreeMap::new());
        validate(&db, &info)
            .await
            .expect("an SQL grant without caveats is accepted");
    }

    /// TC-1791: DuckDB gets the same refusal as SQL for non-profile caveats.
    #[tokio::test]
    async fn duckdb_delegation_with_unsupported_caveat_key_is_refused() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.duckdb/write",
            "files/duckdb/main",
            serde_json::json!({"readOnly": true}),
        );
        let result = validate(&db, &info).await;
        assert!(
            matches!(
                result,
                Err(Error::InvalidDelegation(
                    DelegationError::UnsupportedCaveat(_)
                ))
            ),
            "expected UnsupportedCaveat, got {result:?}"
        );
    }

    /// TC-1791: the profile rule is scoped to SQL and DuckDB abilities.
    #[tokio::test]
    async fn non_sql_delegation_caveats_are_not_checked_by_sql_rule() {
        let db = database().await;
        let info = root_delegation_info(
            "tinycloud.kv/read",
            "files/kv/main",
            serde_json::json!({"tables": ["a"]}),
        );
        validate(&db, &info)
            .await
            .expect("only SQL and DuckDB caveats are checked by this rule");
    }

    fn constrained_profile() -> serde_json::Value {
        serde_json::json!({
            "mode": "constrained-statements",
            "readOnly": true,
            "statements": [{"name": "recent", "sql": "SELECT 1"}]
        })
    }

    fn root_delegation_info(
        ability: &str,
        path: &str,
        nb: serde_json::Value,
    ) -> util::DelegationInfo {
        use crate::test_support::did_resolution::signed_ucan;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
        let delegator = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let ucan = signed_ucan(
            delegator,
            &JWK::generate_ed25519().unwrap(),
            Algorithm::EdDSA,
        );
        util::DelegationInfo {
            capabilities: vec![util::Capability {
                resource: format!("tinycloud:{}:{path}", delegator.trim_start_matches("did:"))
                    .parse()
                    .unwrap(),
                ability: ability.to_string().try_into().unwrap(),
                caveats: crate::types::Caveats(std::collections::BTreeMap::from([(
                    "0".to_string(),
                    nb,
                )])),
            }],
            delegator: delegator.to_string(),
            delegate: "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH".to_string(),
            parents: vec![],
            delegation: tinycloud_auth::authorization::TinyCloudDelegation::Ucan(Box::new(ucan)),
            expiry: None,
            not_before: None,
            issued_at: None,
            delegation_mode: util::DelegationMode::Attenuable,
        }
    }

    const KEY_OWNER: &str = "did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    const KEY_RESOURCE: &str = "urn:tinycloud:encryption:did:pkh:eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed:default/docs/tinychat";
    const OTHER_DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn key_delegation_info(delegator: &str, ability: &str) -> util::DelegationInfo {
        use crate::test_support::did_resolution::signed_ucan;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
        let ucan = signed_ucan(
            OTHER_DID,
            &JWK::generate_ed25519().unwrap(),
            Algorithm::EdDSA,
        );
        util::DelegationInfo {
            capabilities: vec![util::Capability {
                resource: KEY_RESOURCE.parse().unwrap(),
                ability: ability.to_string().try_into().unwrap(),
                caveats: crate::types::Caveats::default(),
            }],
            delegator: delegator.to_string(),
            delegate: OTHER_DID.to_string(),
            parents: vec![],
            delegation: tinycloud_auth::authorization::TinyCloudDelegation::Ucan(Box::new(ucan)),
            expiry: None,
            not_before: None,
            issued_at: None,
            delegation_mode: util::DelegationMode::Attenuable,
        }
    }

    /// The key owner is root authority for keys under its own namespace.
    #[tokio::test]
    async fn owner_issued_key_grant_is_admitted_without_parents() {
        let db = database().await;
        let info = key_delegation_info(KEY_OWNER, "tinycloud.encryption/key.create");
        validate(&db, &info)
            .await
            .expect("owner is root authority for own keys");
    }

    // test-ruling: TC-3663 tinycloud-core/src/models/delegation.rs new test only (2026-11-22)
    /// TC-3663: a grant that needs no parent's authority, citing a parent
    /// that is not stored, is refused as a missing parent by both the
    /// lock-free precheck and the transaction's validation. Before, it passed
    /// both, and the edge insert failed on its foreign key: a 500, not a 401.
    #[tokio::test]
    async fn root_grant_citing_an_unstored_parent_is_refused_as_missing() {
        let db = database().await;
        use crate::events::SerializedEvent;
        let ability = "tinycloud.encryption/key.create";
        let unstored = crate::hash::hash(b"tc3663 unstored parent");
        let info = key_grant_info(KEY_OWNER, KEY_RESOURCE, ability, &[unstored]);
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(DelegationError::MissingParents))
        ));
        // `validate`'s flags: SQL caveats off, named keys on.
        let prechecked =
            precheck_standing(&db, &SerializedEvent(info, Vec::new()), false, true, None).await;
        assert!(
            matches!(
                prechecked,
                Err(Error::InvalidDelegation(DelegationError::MissingParents))
            ),
            "{prechecked:?}"
        );

        let stored = crate::hash::hash(b"tc3663 stored parent");
        insert_delegation(&db, stored, OTHER_DID, KEY_OWNER).await;
        let info = key_grant_info(KEY_OWNER, KEY_RESOURCE, ability, &[stored]);
        validate(&db, &info)
            .await
            .expect("a stored parent is accepted as before");
        precheck_standing(&db, &SerializedEvent(info, Vec::new()), false, true, None)
            .await
            .expect("a stored parent passes the precheck as before");
    }

    /// A delegator that does not own the key must cite parents.
    #[tokio::test]
    async fn non_owner_key_grant_without_parents_is_refused() {
        let db = database().await;
        let info = key_delegation_info(OTHER_DID, "tinycloud.encryption/key.create");
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(DelegationError::MissingParents))
        ));
    }

    /// Without named keys, a grant on a key or a key prefix is refused for
    /// the key's owner and for anyone else, before any parent is looked up;
    /// a grant on the bare network is not affected.
    #[tokio::test]
    async fn named_key_grants_are_refused_when_named_keys_are_off() {
        let db = database().await;
        let key = KEY_RESOURCE.to_string();
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/");
        let network = format!("urn:tinycloud:encryption:{KEY_OWNER}:default");
        for delegator in [KEY_OWNER, OTHER_DID] {
            for resource in [&key, &prefix] {
                let info = key_grant_info(delegator, resource, KEY_DECRYPT, &[]);
                let refused = validate_with(&db, &info, false, false, None).await;
                assert!(
                    matches!(
                        refused,
                        Err(Error::InvalidDelegation(
                            DelegationError::NamedKeysUnavailable
                        ))
                    ),
                    "{delegator} on {resource}: {refused:?}"
                );
            }
        }
        assert_eq!(
            DelegationError::NamedKeysUnavailable.to_string(),
            "named_keys_unavailable: named keys are not enabled on this node"
        );
        let info = key_grant_info(KEY_OWNER, &network, KEY_DECRYPT, &[]);
        validate_with(&db, &info, false, false, None)
            .await
            .expect("the owner's bare network grant is not a named-key grant");
        let info = key_grant_info(KEY_OWNER, &key, KEY_DECRYPT, &[]);
        validate_with(&db, &info, false, true, None)
            .await
            .expect("the same grant is admitted with named keys on");
    }

    #[tokio::test]
    async fn child_delegation_uses_renewed_parent_effective_expiry() {
        use crate::keys::Secrets;
        use sea_orm::sea_query::Value;
        use sea_orm::{ConnectionTrait, DbBackend, Statement};
        use time::OffsetDateTime;

        fn db_datetime(value: OffsetDateTime) -> time::PrimitiveDateTime {
            let utc = value.to_offset(time::UtcOffset::UTC);
            utc.date().with_time(utc.time())
        }

        let db = database().await;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let original = crate::hash::hash(b"renewal-child-original");
        let lease = crate::hash::hash(b"renewal-child-lease");
        let ancestor = crate::hash::hash(b"renewal-child-ancestor");
        let original_expiry = OffsetDateTime::from_unix_timestamp(now - 60).unwrap();
        let lease_expiry = OffsetDateTime::from_unix_timestamp(now + 86_400).unwrap();
        let ancestor_expiry = OffsetDateTime::from_unix_timestamp(now + 7_200).unwrap();
        let prefix = "tinycloud:did:key:other:files/kv";
        insert_parent_grant(
            &db,
            ancestor,
            "did:key:other",
            "did:key:other",
            prefix,
            "tinycloud.kv/get",
        )
        .await;
        insert_parent_grant(
            &db,
            original,
            "did:key:other",
            "did:key:actor",
            prefix,
            "tinycloud.kv/get",
        )
        .await;
        insert_delegation(&db, lease, "did:key:other", "did:key:lease").await;
        for (id, expiry) in [
            (original, original_expiry),
            (lease, lease_expiry),
            (ancestor, ancestor_expiry),
        ] {
            db.execute(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "UPDATE delegation SET expiry = $1 WHERE id = $2",
                [
                    Value::TimeDateTime(Some(Box::new(db_datetime(expiry)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(id)))),
                ],
            ))
            .await
            .unwrap();
            db.execute(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "INSERT INTO delegation_cid_alias (id, canonical, encrypted) VALUES ($1,$1,FALSE)",
                [Value::Bytes(Some(Box::new(Vec::<u8>::from(id))))],
            ))
            .await
            .unwrap();
        }
        for child in [original, lease] {
            db.execute(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "INSERT INTO parent_delegation (parent, child) VALUES ($1,$2)",
                [
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(ancestor)))),
                    Value::Bytes(Some(Box::new(Vec::<u8>::from(child)))),
                ],
            ))
            .await
            .unwrap();
        }
        let secret = crate::keys::StaticSecret::new(vec![7; 32]).unwrap();
        let stable_did = secret.renewal_node_did().unwrap();
        let (renewer_did, epoch, audience) = crate::renewal::renewal_identity(&secret);
        let original_cid = original.to_cid(0x55).to_string();
        let lease_cid = lease.to_cid(0x55).to_string();
        let end = now + 1_800;
        let end_text = OffsetDateTime::from_unix_timestamp(end)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let signer = crate::renewal::RenewalSigner::from_seed(
            secret.derive_key(crate::renewal::RENEWER_KEY_CONTEXT),
            stable_did.clone(),
            epoch,
        );
        let (signed_bytes, signature, stamp_cid) = signer
            .sign_stamp(&original_cid, &lease_cid, 1, &lease_cid, &end_text)
            .unwrap();
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO renewal_lease (original_canonical, lease_cid, state, generation, grantor, renewer_did, renewer_epoch, lease_expiry, original_expiry, period_seconds, audience_public_key) VALUES ($1,$2,'active',1,'did:key:other',$3,$4,$5,$6,2592000,$7)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::String(Some(Box::new(renewer_did.clone()))),
                Value::BigInt(Some(epoch as i64)),
                Value::TimeDateTime(Some(Box::new(db_datetime(lease_expiry)))),
                Value::TimeDateTime(Some(Box::new(db_datetime(original_expiry)))),
                Value::Bytes(Some(Box::new(audience.to_vec()))),
            ],
        )).await.unwrap();
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO renewal_stamp (cid, original_canonical, lease_cid, generation, previous_stamp_cid, renewer_epoch, new_end, signed_bytes, signature, replay_hash) VALUES ($1,$2,$3,1,$4,$5,$6,$7,$8,$9)",
            [
                Value::Bytes(Some(Box::new(Vec::<u8>::from(crate::hash::hash(&signed_bytes))))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(original)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::Bytes(Some(Box::new(Vec::<u8>::from(lease)))),
                Value::BigInt(Some(epoch as i64)),
                Value::TimeDateTime(Some(Box::new(db_datetime(OffsetDateTime::from_unix_timestamp(end).unwrap())))),
                Value::Bytes(Some(Box::new(signed_bytes.to_vec()))),
                Value::Bytes(Some(Box::new(signature))),
                Value::Bytes(Some(Box::new(vec![1; 32]))),
            ],
        )).await.unwrap();

        let child_resource = "tinycloud:did:key:other:files/kv/doc";
        let mut child = key_grant_info(
            "did:key:actor",
            child_resource,
            "tinycloud.kv/get",
            &[original],
        );
        child.expiry = Some(OffsetDateTime::from_unix_timestamp(now + 1_200).unwrap());
        assert!(validate_with(&db, &child, false, true, None).await.is_err());
        validate_with(
            &db,
            &child,
            false,
            true,
            Some((&stable_did, &renewer_did, epoch)),
        )
        .await
        .unwrap();
        let renewer_grant = key_grant_info(&renewer_did, child_resource, "tinycloud.kv/get", &[]);
        assert!(matches!(
            validate_with(
                &db,
                &renewer_grant,
                false,
                true,
                Some((&stable_did, &renewer_did, epoch)),
            )
            .await,
            Err(Error::InvalidDelegation(
                DelegationError::UnauthorizedDelegator(_)
            ))
        ));
        assert_eq!(
            stamp_cid,
            crate::hash::hash(&signed_bytes).to_cid(0x55).to_string()
        );
    }

    /// key.delete is refused even when the owner issues it.
    #[tokio::test]
    async fn owner_issued_key_delete_is_refused() {
        let db = database().await;
        let info = key_delegation_info(KEY_OWNER, "tinycloud.encryption/key.delete");
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::KeyDeleteNotDelegable
            ))
        ));
    }

    /// key.delete refusal runs before the parent check, so a non-owner
    /// delete without parents reports the delete refusal.
    #[tokio::test]
    async fn non_owner_key_delete_is_refused_before_parent_check() {
        let db = database().await;
        let info = key_delegation_info(OTHER_DID, "tinycloud.encryption/key.delete");
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::KeyDeleteNotDelegable
            ))
        ));
    }

    /// key.delete is refused for the owner even when a parent is cited. The
    /// refusal runs before the root-authority filter and the parent branches.
    #[tokio::test]
    async fn owner_issued_key_delete_with_parent_is_refused() {
        let db = database().await;
        let parent = crate::hash::hash(b"owner-delete-with-parent");
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/");
        insert_parent_grant(&db, parent, KEY_OWNER, OTHER_DID, &prefix, KEY_DECRYPT).await;
        let info = key_grant_info(
            KEY_OWNER,
            KEY_RESOURCE,
            "tinycloud.encryption/key.delete",
            &[parent],
        );
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::KeyDeleteNotDelegable
            ))
        ));
    }

    /// key.delete is refused on every key and prefix resource shape, for the
    /// owner and for anyone else.
    #[tokio::test]
    async fn key_delete_is_refused_on_every_prefix_and_key_shape() {
        let db = database().await;
        let base = format!("urn:tinycloud:encryption:{KEY_OWNER}:default");
        for resource in [
            format!("{base}/apps/foo/"),
            format!("{base}/apps/foo/x/"),
            format!("{base}/apps/foo/x"),
            format!("{base}/apps/"),
            format!("{base}/apps/foo"),
            format!("{base}/secrets/"),
            format!("{base}/appsx/y/"),
            base.clone(),
        ] {
            for delegator in [KEY_OWNER, OTHER_DID] {
                let info =
                    key_grant_info(delegator, &resource, "tinycloud.encryption/key.delete", &[]);
                let refused = validate(&db, &info).await;
                assert!(
                    matches!(
                        refused,
                        Err(Error::InvalidDelegation(
                            DelegationError::KeyDeleteNotDelegable
                        ))
                    ),
                    "{delegator} on {resource}: {refused:?}"
                );
            }
        }
    }

    fn key_grant_info(
        delegator: &str,
        resource: &str,
        ability: &str,
        parents: &[Hash],
    ) -> util::DelegationInfo {
        use crate::test_support::did_resolution::signed_ucan;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
        let ucan = signed_ucan(
            OTHER_DID,
            &JWK::generate_ed25519().unwrap(),
            Algorithm::EdDSA,
        );
        util::DelegationInfo {
            capabilities: vec![util::Capability {
                resource: resource.parse().unwrap(),
                ability: ability.to_string().try_into().unwrap(),
                caveats: crate::types::Caveats::default(),
            }],
            delegator: delegator.to_string(),
            delegate: OTHER_DID.to_string(),
            parents: parents.iter().map(|parent| parent.to_cid(0x55)).collect(),
            delegation: tinycloud_auth::authorization::TinyCloudDelegation::Ucan(Box::new(ucan)),
            expiry: None,
            not_before: None,
            issued_at: None,
            delegation_mode: util::DelegationMode::Attenuable,
        }
    }

    /// Inserts a grant (delegation row plus ability row) that a child can cite.
    async fn insert_parent_grant(
        db: &sea_orm::DbConn,
        id: Hash,
        delegator: &str,
        delegatee: &str,
        resource: &str,
        ability: &str,
    ) {
        insert_delegation(db, id, delegator, delegatee).await;
        abilities::Entity::insert(abilities::ActiveModel {
            delegation: Set(id),
            resource: Set(resource.parse().unwrap()),
            ability: Set(ability.to_string().try_into().unwrap()),
            caveats: Set(Default::default()),
        })
        .exec(db)
        .await
        .unwrap();
    }

    const KEY_DECRYPT: &str = "tinycloud.encryption/decrypt";

    /// A prefix grant cited as a parent covers a key below it.
    #[tokio::test]
    async fn key_prefix_grant_covers_key_below_it_through_parent() {
        let db = database().await;
        let parent = crate::hash::hash(b"prefix-grant-covers-key");
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/");
        insert_parent_grant(&db, parent, KEY_OWNER, OTHER_DID, &prefix, KEY_DECRYPT).await;
        let key = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/x");
        let info = key_grant_info(OTHER_DID, &key, KEY_DECRYPT, &[parent]);
        validate(&db, &info)
            .await
            .expect("parent prefix covers key below it");
    }

    /// A child prefix wider than the parent's prefix is not covered.
    #[tokio::test]
    async fn broader_child_prefix_is_not_covered_by_parent() {
        let db = database().await;
        let parent = crate::hash::hash(b"prefix-grant-narrow");
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/");
        insert_parent_grant(&db, parent, KEY_OWNER, OTHER_DID, &prefix, KEY_DECRYPT).await;
        let child = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/");
        let info = key_grant_info(OTHER_DID, &child, KEY_DECRYPT, &[parent]);
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::UnauthorizedCapability(_, _)
            ))
        ));
    }

    /// A parent issued in another owner's namespace does not cover this owner's key.
    #[tokio::test]
    async fn parent_for_other_owner_does_not_cover_key() {
        const OTHER_OWNER: &str = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let db = database().await;
        let parent = crate::hash::hash(b"prefix-grant-other-owner");
        let prefix = format!("urn:tinycloud:encryption:{OTHER_OWNER}:default/docs/foo/");
        insert_parent_grant(&db, parent, OTHER_OWNER, OTHER_DID, &prefix, KEY_DECRYPT).await;
        let key = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/x");
        let info = key_grant_info(OTHER_DID, &key, KEY_DECRYPT, &[parent]);
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::UnauthorizedCapability(_, _)
            ))
        ));
    }

    /// key.delete is refused in a chain even when a parent grants the key's prefix.
    #[tokio::test]
    async fn chained_key_delete_is_refused_with_parent_cited() {
        let db = database().await;
        let parent = crate::hash::hash(b"prefix-grant-for-chained-delete");
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/");
        insert_parent_grant(&db, parent, KEY_OWNER, OTHER_DID, &prefix, KEY_DECRYPT).await;
        let info = key_grant_info(
            OTHER_DID,
            KEY_RESOURCE,
            "tinycloud.encryption/key.delete",
            &[parent],
        );
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::KeyDeleteNotDelegable
            ))
        ));
    }

    /// Malformed key identifiers are not root authority, even for the owner,
    /// and a valid parent prefix does not cover them.
    #[tokio::test]
    async fn malformed_key_identifiers_are_refused_in_delegations() {
        let db = database().await;
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/");
        let mut skipped = 0;
        for (index, resource) in key_id::MALFORMED_KEY_IDS.iter().enumerate() {
            // Ids that fail URI parsing cannot be built into a capability, so there is nothing to admit or refuse.
            if resource.parse::<crate::types::Resource>().is_err() {
                skipped += 1;
                continue;
            }
            let owner_info =
                key_grant_info(KEY_OWNER, resource, "tinycloud.encryption/key.create", &[]);
            assert!(
                matches!(
                    validate(&db, &owner_info).await,
                    Err(Error::InvalidDelegation(DelegationError::MissingParents))
                ),
                "owner-issued malformed key {} accepted: {resource}",
                index + 7
            );
            let parent = crate::hash::hash(resource.as_bytes());
            insert_parent_grant(&db, parent, KEY_OWNER, OTHER_DID, &prefix, KEY_DECRYPT).await;
            let info = key_grant_info(OTHER_DID, resource, KEY_DECRYPT, &[parent]);
            assert!(
                matches!(
                    validate(&db, &info).await,
                    Err(Error::InvalidDelegation(
                        DelegationError::UnauthorizedCapability(_, _)
                    ))
                ),
                "parent covered malformed key {}: {resource}",
                index + 7
            );
        }
        assert_eq!(
            skipped, 4,
            "URI-invalid key identifiers in MALFORMED_KEY_IDS"
        );
    }

    /// Inserts a terminal grant (`disableSubDelegation: true`) that a child may cite.
    async fn insert_terminal_parent_grant(
        db: &sea_orm::DbConn,
        id: Hash,
        delegator: &str,
        delegatee: &str,
        resource: &str,
        ability: &str,
    ) {
        for actor_id in [delegator, delegatee] {
            actor::ActiveModel {
                id: Set(actor_id.to_string()),
            }
            .insert(db)
            .await
            .ok();
        }
        ActiveModel {
            id: Set(id),
            delegator: Set(delegator.to_string()),
            delegatee: Set(delegatee.to_string()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(Some(Facts(BTreeMap::from([(
                DelegationMode::FACT_KEY.to_string(),
                serde_json::json!("terminal"),
            )])))),
            serialization: Set(id.as_ref().to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(db)
        .await
        .unwrap();
        abilities::Entity::insert(abilities::ActiveModel {
            delegation: Set(id),
            resource: Set(resource.parse().unwrap()),
            ability: Set(ability.to_string().try_into().unwrap()),
            caveats: Set(Default::default()),
        })
        .exec(db)
        .await
        .unwrap();
    }

    /// A terminal grant cannot be cited as a parent for a redelegation, even when it covers the child's resource.
    #[tokio::test]
    async fn terminal_parent_grant_cannot_be_redelegated() {
        let db = database().await;
        let parent = crate::hash::hash(b"terminal-parent-grant");
        let prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/");
        insert_terminal_parent_grant(&db, parent, KEY_OWNER, OTHER_DID, &prefix, KEY_DECRYPT).await;
        let key = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/x");
        let info = key_grant_info(OTHER_DID, &key, KEY_DECRYPT, &[parent]);
        assert!(
            matches!(
                validate(&db, &info).await,
                Err(Error::InvalidDelegation(
                    DelegationError::TerminalParentCannotRedelegate
                ))
            ),
            "terminal parent accepted for redelegation"
        );
    }

    fn app_key() -> String {
        format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foo/x")
    }

    fn app_prefix() -> String {
        format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foo/")
    }

    const KEY_DELETE: &str = "tinycloud.encryption/key.delete";

    /// key.delete on a key or prefix under `apps/` is refused in every shape
    /// of delegation: owner root, non-owner, with a parent, chained, and a SIWE
    /// root whose app id is bound to its domain.
    #[tokio::test]
    async fn app_key_delete_is_refused_in_every_delegation() {
        let db = database().await;
        let parent = crate::hash::hash(b"app-prefix-grant-for-delete");
        insert_parent_grant(
            &db,
            parent,
            KEY_OWNER,
            OTHER_DID,
            &app_prefix(),
            KEY_DECRYPT,
        )
        .await;
        let refused = |result: Result<(), Error>| {
            matches!(
                result,
                Err(Error::InvalidDelegation(
                    DelegationError::KeyDeleteNotDelegable
                ))
            )
        };
        for resource in [app_key(), app_prefix()] {
            let owner = key_grant_info(KEY_OWNER, &resource, KEY_DELETE, &[]);
            assert!(
                refused(validate(&db, &owner).await),
                "owner root {resource}"
            );
            let stranger = key_grant_info(OTHER_DID, &resource, KEY_DELETE, &[]);
            assert!(
                refused(validate(&db, &stranger).await),
                "non-owner {resource}"
            );
            let owner_with_parent = key_grant_info(KEY_OWNER, &resource, KEY_DELETE, &[parent]);
            assert!(
                refused(validate(&db, &owner_with_parent).await),
                "owner with parent {resource}"
            );
            let chained = key_grant_info(OTHER_DID, &resource, KEY_DELETE, &[parent]);
            assert!(refused(validate(&db, &chained).await), "chained {resource}");
        }
        let tail = ["apps/xyz.tinycloud.listen/x", "apps/xyz.tinycloud.listen/"];
        for tail in tail {
            let info = siwe_key_grants("listen.tinycloud.xyz", &[(tail, KEY_DELETE)]);
            assert!(
                refused(validate(&db, &info).await),
                "bound SIWE root {tail}"
            );
        }
    }

    /// A prefix grant cited as a parent covers a key and a narrower prefix
    /// below it, under `apps/`.
    #[tokio::test]
    async fn app_prefix_grant_covers_app_keys_below_it_through_parent() {
        let db = database().await;
        let parent = crate::hash::hash(b"app-prefix-grant-covers");
        insert_parent_grant(
            &db,
            parent,
            KEY_OWNER,
            OTHER_DID,
            &app_prefix(),
            KEY_DECRYPT,
        )
        .await;
        for child in [
            app_key(),
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foo/a/b"),
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foo/sub/"),
        ] {
            let info = key_grant_info(OTHER_DID, &child, KEY_DECRYPT, &[parent]);
            validate(&db, &info)
                .await
                .unwrap_or_else(|e| panic!("{child}: {e}"));
        }
        // Not the prefix's own key name, a sibling app id, nor the owner's other namespaces.
        for child in [
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foobar/x"),
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foo.bar/x"),
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/bar/x"),
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/docs/foo/x"),
            format!("urn:tinycloud:encryption:{KEY_OWNER}:other/apps/foo/x"),
        ] {
            let info = key_grant_info(OTHER_DID, &child, KEY_DECRYPT, &[parent]);
            assert!(
                matches!(
                    validate(&db, &info).await,
                    Err(Error::InvalidDelegation(
                        DelegationError::UnauthorizedCapability(_, _)
                    ))
                ),
                "{child} covered"
            );
        }
    }

    /// A child prefix wider than the parent's prefix is not covered, under `apps/`.
    #[tokio::test]
    async fn broader_app_prefix_is_not_covered_by_parent() {
        let db = database().await;
        let parent = crate::hash::hash(b"app-prefix-grant-narrow");
        let narrow = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/foo/x/");
        insert_parent_grant(&db, parent, KEY_OWNER, OTHER_DID, &narrow, KEY_DECRYPT).await;
        let info = key_grant_info(OTHER_DID, &app_prefix(), KEY_DECRYPT, &[parent]);
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::UnauthorizedCapability(_, _)
            ))
        ));
    }

    /// A parent issued in another owner's namespace does not cover an `apps/` key.
    #[tokio::test]
    async fn app_parent_for_other_owner_does_not_cover_key() {
        const OTHER_OWNER: &str = "did:pkh:eip155:1:0x0000000000000000000000000000000000000001";
        let db = database().await;
        let parent = crate::hash::hash(b"app-prefix-grant-other-owner");
        let prefix = format!("urn:tinycloud:encryption:{OTHER_OWNER}:default/apps/foo/");
        insert_parent_grant(&db, parent, OTHER_OWNER, OTHER_DID, &prefix, KEY_DECRYPT).await;
        let info = key_grant_info(OTHER_DID, &app_key(), KEY_DECRYPT, &[parent]);
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::UnauthorizedCapability(_, _)
            ))
        ));
    }

    /// A terminal grant on an `apps/` prefix cannot be cited for a redelegation.
    #[tokio::test]
    async fn terminal_app_parent_grant_cannot_be_redelegated() {
        let db = database().await;
        let parent = crate::hash::hash(b"terminal-app-parent-grant");
        insert_terminal_parent_grant(
            &db,
            parent,
            KEY_OWNER,
            OTHER_DID,
            &app_prefix(),
            KEY_DECRYPT,
        )
        .await;
        let info = key_grant_info(OTHER_DID, &app_key(), KEY_DECRYPT, &[parent]);
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::TerminalParentCannotRedelegate
            ))
        ));
    }

    /// With named keys off, a grant on an `apps/` key or prefix is refused for
    /// the owner and for anyone else, before any parent is looked up.
    #[tokio::test]
    async fn app_key_grants_are_refused_when_named_keys_are_off() {
        let db = database().await;
        for delegator in [KEY_OWNER, OTHER_DID] {
            for resource in [app_key(), app_prefix()] {
                let info = key_grant_info(delegator, &resource, KEY_DECRYPT, &[]);
                let refused = validate_with(&db, &info, false, false, None).await;
                assert!(
                    matches!(
                        refused,
                        Err(Error::InvalidDelegation(
                            DelegationError::NamedKeysUnavailable
                        ))
                    ),
                    "{delegator} on {resource}: {refused:?}"
                );
            }
        }
    }

    fn wire(list: serde_json::Value) -> Caveats {
        let entries = list.as_array().expect("a list");
        if entries.len() == 1 && entries[0] == serde_json::json!({}) {
            return Caveats::default();
        }
        Caveats(
            entries
                .iter()
                .enumerate()
                .map(|(index, entry)| (index.to_string(), entry.clone()))
                .collect(),
        )
    }

    /// TC-1791: the per-hop containment of the delegated form goes through the
    /// same `caveats_contain_child` as every other caveat (S1 to S8).
    #[test]
    fn delegated_form_hops_are_contained_per_axis() {
        use serde_json::json;
        const SQL: &str = "tinycloud.sql/read";
        let ok = |parent: serde_json::Value, child: serde_json::Value| {
            caveats_contain_child(SQL, &wire(parent), &wire(child), true)
        };
        assert!(ok(
            json!([{"tables": ["Notes", "t2"]}]),
            json!([{"tables": ["Notes"]}])
        )
        .is_ok()); // S1
        assert!(ok(
            json!([{"tables": ["Notes"]}]),
            json!([{"tables": ["Notes", "plain"]}])
        )
        .is_err()); // S2
        assert!(ok(json!([{}]), json!([{"tables": ["Notes"]}])).is_ok()); // S3
        assert!(ok(json!([{"readOnly": true}]), json!([{"readOnly": false}])).is_err()); // S4
        assert!(ok(json!([{"readOnly": true}]), json!([{}])).is_err()); // S4
        assert!(ok(json!([{}]), json!([{"readOnly": true}])).is_ok()); // S4
        assert!(ok(
            json!([{"columns": ["id"]}]),
            json!([{"columns": ["id", "body"]}])
        )
        .is_err()); // S5
        assert!(ok(json!([{"columns": ["id"]}]), json!([{"columns": ["id"]}])).is_ok()); // S5
        assert!(ok(
            json!([{"tables": ["notes"]}]),
            json!([{"tables": ["NOTES"]}])
        )
        .is_ok()); // S6
        assert!(ok(json!([{}]), json!([{}])).is_ok()); // S7
        assert!(ok(json!([{"tables": ["a"]}]), json!([{}])).is_err()); // S7
        assert!(ok(json!([{"tables": ["Notes"]}]), json!([{"readOnly": true}])).is_err()); // S8
                                                                                           // A parent of only empty entries imposes nothing, in any shape.
        assert!(ok(json!([{}, {}]), json!([{"tables": ["a"]}])).is_ok());
        assert!(ok(json!([{}, {}]), json!([{}])).is_ok());
        assert!(ok(json!([{}, {}]), json!([{}, {}])).is_ok());
        // A profile and the delegated form do not mix across a hop.
        let profile = json!({"mode": "constrained-statements", "readOnly": true,
                             "statements": [{"name": "n", "sql": "SELECT 1"}]});
        assert!(ok(json!([{"tables": ["a"]}]), json!([profile.clone()])).is_err());
        assert!(ok(json!([profile]), json!([{"tables": ["a"]}])).is_err());
        // Other services: equal caveats, or an empty parent.
        let kv = |parent: serde_json::Value, child: serde_json::Value| {
            caveats_contain_child("tinycloud.kv/get", &wire(parent), &wire(child), true)
        };
        assert!(kv(json!([{}, {}]), json!([{"tables": ["a"]}])).is_err());
        assert!(kv(json!([{}]), json!([{"tables": ["a"]}])).is_ok());

        // Setting off: SQL caveats are contained as every other caveat is
        // (equal caveats, or an empty parent).
        let off = |parent: serde_json::Value, child: serde_json::Value| {
            caveats_contain_child(SQL, &wire(parent), &wire(child), false)
        };
        assert!(off(json!([{}, {}]), json!([{"tables": ["a"]}])).is_err());
        assert!(off(json!([{}, {}]), json!([{}])).is_err());
        assert!(off(json!([{}]), json!([{"tables": ["a"]}])).is_ok());
        assert!(off(json!([{"tables": ["a"]}]), json!([{"tables": ["a"]}])).is_ok());
        assert!(off(json!([{"tables": ["a"]}]), json!([{"tables": ["A"]}])).is_err());
        assert!(off(json!([{"tables": ["a"]}]), json!([{}])).is_err());
    }

    // Domain binding of app ids in SIWE roots.

    /// A SIWE CACAO from the fixed test address with `scheme` (None: absent)
    /// and `domain`, granting each `(resource tail under the key owner's
    /// `default` network, ability)`. The delegator is the address's did:pkh;
    /// resources use that owner.
    fn siwe_key_grants_with_scheme(
        scheme: Option<&str>,
        domain: &str,
        grants: &[(&str, &str)],
    ) -> util::DelegationInfo {
        use std::collections::BTreeMap;
        use tinycloud_auth::cacaos::siwe::{Message, Version};
        use tinycloud_auth::cacaos::siwe_cacao::{Header, Signature, SiweCacao};
        let message = |domain: &str| Message {
            scheme: scheme.map(|scheme| scheme.parse().unwrap()),
            domain: domain.parse().unwrap(),
            address: [1; 20],
            statement: None,
            uri: crate::test_support::did_resolution::HOLDER.parse().unwrap(),
            version: Version::V1,
            chain_id: 1,
            nonce: "siwenonce".into(),
            issued_at: "2020-01-01T00:00:00Z".parse().unwrap(),
            expiration_time: Some("2100-01-01T00:00:00Z".parse().unwrap()),
            not_before: None,
            request_id: None,
            resources: vec![],
        };
        let wrap = |message: Message| {
            tinycloud_auth::authorization::TinyCloudDelegation::Cacao(Box::new(SiweCacao::new(
                message.into(),
                Signature::from([0u8; 65]),
                Header,
            )))
        };
        let owner = util::DelegationInfo::try_from(wrap(message(domain)))
            .unwrap()
            .delegator;
        let mut recap = tinycloud_auth::siwe_recap::Capability::<serde_json::Value>::new();
        for (tail, ability) in grants {
            recap.with_action(
                format!("urn:tinycloud:encryption:{owner}:default/{tail}")
                    .parse()
                    .unwrap_or_else(|e| panic!("resource {tail}: {e:?}")),
                ability.parse().unwrap(),
                vec![BTreeMap::<String, serde_json::Value>::new()],
            );
        }
        util::DelegationInfo::try_from(wrap(recap.build_message(message(domain)).unwrap())).unwrap()
    }

    /// As [`siwe_key_grants_with_scheme`], with scheme `https`.
    fn siwe_key_grants(domain: &str, grants: &[(&str, &str)]) -> util::DelegationInfo {
        siwe_key_grants_with_scheme(Some("https"), domain, grants)
    }

    const KEY_CREATE: &str = "tinycloud.encryption/key.create";
    const KEY_BLOCK: &str = "tinycloud.encryption/key.block";
    const KEY_UNBLOCK: &str = "tinycloud.encryption/key.unblock";

    fn app_binding_refused(result: Result<(), Error>) -> bool {
        matches!(
            result,
            Err(Error::InvalidDelegation(DelegationError::AppIdNotBound))
        )
    }

    #[tokio::test]
    async fn siwe_root_needs_the_app_id_bound_to_its_domain() {
        let db = database().await;
        let domain = "listen.tinycloud.xyz";
        for tail in [
            "apps/xyz.tinycloud.listen/x",
            "apps/xyz.tinycloud.listen.digest/x/y",
            "apps/xyz.tinycloud.listen/",
            "apps/xyz.tinycloud.listen.digest/sub/",
        ] {
            for ability in [KEY_CREATE, KEY_DECRYPT, KEY_UNBLOCK, KEY_BLOCK] {
                let info = siwe_key_grants(domain, &[(tail, ability)]);
                validate(&db, &info)
                    .await
                    .unwrap_or_else(|e| panic!("{tail} {ability}: {e}"));
            }
        }
        for tail in [
            "apps/xyz.tinycloud.listenx/x",
            "apps/xyz.tinycloud/x",
            "apps/xyz.tinycloud.other/x",
            "apps/xyz.tinycloud.other/",
            "apps/io.github.alice.app/x",
        ] {
            for ability in [KEY_CREATE, KEY_DECRYPT, KEY_UNBLOCK] {
                let info = siwe_key_grants(domain, &[(tail, ability)]);
                assert!(
                    app_binding_refused(validate(&db, &info).await),
                    "{tail} {ability}"
                );
            }
        }
    }

    /// `key.block` on any app prefix is the one ability a root may grant
    /// without a bound domain; any other ability beside it is checked.
    #[tokio::test]
    async fn siwe_root_block_on_a_foreign_app_id_is_the_only_unbound_grant() {
        let db = database().await;
        let domain = "notes.tinycloud.xyz";
        let foreign = "apps/xyz.tinycloud.listen/";
        let info = siwe_key_grants(domain, &[(foreign, KEY_BLOCK)]);
        validate(&db, &info).await.expect("block is exempt");
        let info = siwe_key_grants(
            domain,
            &[
                (foreign, KEY_BLOCK),
                ("apps/xyz.tinycloud.notes/", KEY_CREATE),
            ],
        );
        validate(&db, &info).await.expect("own app id is bound");
        let info = siwe_key_grants(
            domain,
            &[
                ("apps/xyz.tinycloud.notes/", KEY_CREATE),
                (foreign, KEY_DECRYPT),
            ],
        );
        assert!(app_binding_refused(validate(&db, &info).await));
        let info = siwe_key_grants(domain, &[(foreign, KEY_BLOCK), (foreign, KEY_UNBLOCK)]);
        assert!(app_binding_refused(validate(&db, &info).await));
    }

    #[tokio::test]
    async fn siwe_domain_with_a_port_or_userinfo_binds_nothing() {
        let db = database().await;
        for domain in [
            "listen.tinycloud.xyz:8443",
            "listen.tinycloud.xyz:443",
            "user@listen.tinycloud.xyz",
            "localhost",
            "tinycloud",
            "127.0.0.1",
        ] {
            let info = siwe_key_grants(domain, &[("apps/xyz.tinycloud.listen/", KEY_CREATE)]);
            assert!(
                app_binding_refused(validate(&db, &info).await),
                "domain {domain}"
            );
        }
    }

    /// The SIWE scheme must be absent (EIP-4361: https) or `https`.
    #[tokio::test]
    async fn siwe_scheme_other_than_https_binds_nothing() {
        let db = database().await;
        let grants = [("apps/xyz.tinycloud.listen/x", KEY_CREATE)];
        for scheme in ["http", "wss", "ws", "ftp"] {
            let info = siwe_key_grants_with_scheme(Some(scheme), "listen.tinycloud.xyz", &grants);
            assert!(
                app_binding_refused(validate(&db, &info).await),
                "scheme {scheme}"
            );
        }
        for scheme in [None, Some("https")] {
            let info = siwe_key_grants_with_scheme(scheme, "listen.tinycloud.xyz", &grants);
            validate(&db, &info)
                .await
                .unwrap_or_else(|e| panic!("scheme {scheme:?}: {e}"));
        }
        // `key.block` is exempt whatever the scheme.
        let info = siwe_key_grants_with_scheme(
            Some("http"),
            "listen.tinycloud.xyz",
            &[("apps/xyz.tinycloud.listen/x", KEY_BLOCK)],
        );
        validate(&db, &info).await.expect("block is exempt");
    }

    /// Schemes are case-insensitive (RFC 3986).
    #[tokio::test]
    async fn siwe_scheme_https_is_matched_ignoring_case() {
        let db = database().await;
        let grants = [("apps/xyz.tinycloud.listen/x", KEY_CREATE)];
        for scheme in ["HTTPS", "Https"] {
            let info = siwe_key_grants_with_scheme(Some(scheme), "listen.tinycloud.xyz", &grants);
            validate(&db, &info)
                .await
                .unwrap_or_else(|e| panic!("scheme {scheme}: {e}"));
        }
        let info = siwe_key_grants_with_scheme(Some("HTTP"), "listen.tinycloud.xyz", &grants);
        assert!(app_binding_refused(validate(&db, &info).await));
    }

    #[tokio::test]
    async fn siwe_domain_with_an_empty_port_binds_nothing() {
        let db = database().await;
        let info = siwe_key_grants(
            "listen.tinycloud.xyz:",
            &[("apps/xyz.tinycloud.listen/x", KEY_CREATE)],
        );
        assert!(app_binding_refused(validate(&db, &info).await));
    }

    #[tokio::test]
    async fn domain_binding_covers_only_keys_under_apps_and_only_siwe_roots() {
        let db = database().await;
        // Outside `apps/` any domain may be used.
        let info = siwe_key_grants("localhost", &[("docs/a", KEY_CREATE)]);
        validate(&db, &info).await.expect("ordinary key");
        let info = siwe_key_grants("localhost", &[("appsx/y", KEY_DECRYPT)]);
        validate(&db, &info).await.expect("ordinary key");
        // A UCAN root is not checked.
        let resource = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/anything/x");
        let info = key_grant_info(KEY_OWNER, &resource, KEY_CREATE, &[]);
        validate(&db, &info)
            .await
            .expect("UCAN roots are unchecked");
        // A SIWE that is not issued by the key's owner is not a root: it is
        // judged by its parents.
        let mut info = siwe_key_grants("listen.tinycloud.xyz", &[("docs/a", KEY_CREATE)]);
        info.capabilities[0].resource =
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/apps/other.app/x")
                .parse()
                .unwrap();
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(DelegationError::MissingParents))
        ));
    }

    #[tokio::test]
    async fn shared_host_binding_vectors_decide_siwe_roots() {
        let db = database().await;
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/encryption/app-key-vectors.json"
        ))
        .unwrap();
        let cases = vectors["hostBinding"].as_array().unwrap();
        assert_eq!(cases.len(), 23);
        let (mut decided, mut skipped) = (0, 0);
        for case in cases {
            let origin = case["origin"].as_str().unwrap();
            let id = case["id"].as_str().unwrap();
            let bound = case["bound"].as_bool().unwrap();
            let (scheme, domain) = origin.split_once("://").unwrap();
            // A SIWE domain is an ASCII authority and an app id is ASCII: a
            // Unicode host name or id cannot be carried (those cases are
            // decided on the host in `app_id`).
            if !domain.is_ascii() || !id.is_ascii() {
                skipped += 1;
                continue;
            }
            decided += 1;
            let info = siwe_key_grants_with_scheme(
                Some(scheme),
                domain,
                &[(&format!("apps/{id}/x"), KEY_CREATE)],
            );
            let result = validate(&db, &info).await;
            if bound {
                result.unwrap_or_else(|e| panic!("origin {origin} id {id}: {e}"));
            } else {
                assert!(app_binding_refused(result), "origin {origin} id {id}");
            }
        }
        assert_eq!((decided, skipped), (20, 3));
    }

    /// TC-3076: a child may expire at its parent's exact instant, milliseconds
    /// included, as node-sdk's useDelegation asks; one millisecond later is
    /// refused.
    #[tokio::test]
    async fn a_child_may_expire_at_its_parents_millisecond_but_not_after() {
        use sea_orm::sea_query::Expr;
        use time::{format_description::well_known::Rfc3339, OffsetDateTime};
        let db = database().await;
        let parent = crate::hash::hash(b"tc3076-parent");
        let prefix = "tinycloud:did:key:other:files/kv";
        insert_parent_grant(
            &db,
            parent,
            "did:key:other",
            "did:key:actor",
            prefix,
            "tinycloud.kv/get",
        )
        .await;
        let parent_expiry = OffsetDateTime::parse("2027-11-15T23:12:08.053Z", &Rfc3339).unwrap();
        Entity::update_many()
            .col_expr(Column::Expiry, Expr::value(parent_expiry))
            .filter(Column::Id.eq(parent))
            .exec(&db)
            .await
            .unwrap();
        let child_at = |expiry: &str| {
            let mut child = key_grant_info(
                "did:key:actor",
                "tinycloud:did:key:other:files/kv/doc",
                "tinycloud.kv/get",
                &[parent],
            );
            child.expiry = Some(OffsetDateTime::parse(expiry, &Rfc3339).unwrap());
            child
        };
        for accepted in ["2027-11-15T23:12:08.000Z", "2027-11-15T23:12:08.053Z"] {
            validate(&db, &child_at(accepted))
                .await
                .unwrap_or_else(|error| panic!("{accepted}: {error}"));
        }
        let refused = validate(&db, &child_at("2027-11-15T23:12:08.054Z")).await;
        assert!(
            matches!(
                refused,
                Err(Error::InvalidDelegation(
                    DelegationError::ExpiryExceedsParent
                ))
            ),
            "{refused:?}"
        );
    }

    /// TC-3076: only the parent's own signed second is read at full
    /// precision; a renewed end and an ancestor's cap are used as the graph
    /// computed them.
    #[test]
    fn the_parent_end_is_exact_only_where_it_is_the_signed_expiry() {
        use time::{format_description::well_known::Rfc3339, OffsetDateTime};
        let signed = OffsetDateTime::parse("2027-11-15T23:12:08.053Z", &Rfc3339).unwrap();
        let second = signed.unix_timestamp();
        let at = |seconds: i64| OffsetDateTime::from_unix_timestamp(seconds).unwrap();
        // No renewal: the graph's end is the signed second; the signed instant counts.
        assert_eq!(
            parent_end_for_child(Some(second), Some(signed)),
            Some(signed)
        );
        // Renewed past the signed expiry: the renewed end, unchanged.
        assert_eq!(
            parent_end_for_child(Some(second + 600), Some(signed)),
            Some(at(second + 600))
        );
        // Capped by an ancestor before it: the cap, unchanged.
        assert_eq!(
            parent_end_for_child(Some(second - 1), Some(signed)),
            Some(at(second - 1))
        );
        // No graph end: the signed expiry; no expiry at all: none.
        assert_eq!(parent_end_for_child(None, Some(signed)), Some(signed));
        assert_eq!(parent_end_for_child(None, None), None);
        // No signed expiry and an unbounded graph end: no expiry, as before.
        assert_eq!(parent_end_for_child(Some(i64::MAX), None), None);
    }

    #[tokio::test]
    async fn biometrics_grants_enforce_exact_default_voiceprint_key_and_actions() {
        use crate::events::SerializedEvent;
        let db = database().await;
        let bio_key =
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/biometrics/voiceprint/v1");

        async fn assert_both_accept(db: &sea_orm::DbConn, info: util::DelegationInfo, label: &str) {
            precheck_standing(
                db,
                &SerializedEvent(info.clone(), Vec::new()),
                false,
                true,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("precheck {label}: {e}"));
            validate(db, &info)
                .await
                .unwrap_or_else(|e| panic!("validate {label}: {e}"));
        }

        async fn assert_both_refuse(
            db: &sea_orm::DbConn,
            info: util::DelegationInfo,
            expected_bio: bool,
            label: &str,
        ) {
            let pre = precheck_standing(
                db,
                &SerializedEvent(info.clone(), Vec::new()),
                false,
                true,
                None,
            )
            .await;
            let val = validate(db, &info).await;
            for (phase, res) in [("precheck", pre), ("validate", val)] {
                if expected_bio {
                    assert!(
                        matches!(
                            res,
                            Err(Error::InvalidDelegation(
                                DelegationError::BiometricsGrantNotAllowed
                            ))
                        ),
                        "{phase} {label}: got {res:?}"
                    );
                } else {
                    assert!(
                        matches!(
                            res,
                            Err(Error::InvalidDelegation(
                                DelegationError::KeyDeleteNotDelegable
                            ))
                        ),
                        "{phase} {label}: got {res:?}"
                    );
                }
            }
        }

        // Owner grants on exact default/biometrics/voiceprint/v1 with decrypt and/or key.create pass.
        assert_both_accept(
            &db,
            key_grant_info(KEY_OWNER, &bio_key, KEY_DECRYPT, &[]),
            "owner decrypt",
        )
        .await;
        assert_both_accept(
            &db,
            key_grant_info(KEY_OWNER, &bio_key, KEY_CREATE, &[]),
            "owner key.create",
        )
        .await;
        let mut both = key_grant_info(KEY_OWNER, &bio_key, KEY_DECRYPT, &[]);
        both.capabilities.push(util::Capability {
            resource: bio_key.parse().unwrap(),
            ability: KEY_CREATE.to_string().try_into().unwrap(),
            caveats: crate::types::Caveats::default(),
        });
        assert_both_accept(&db, both, "owner decrypt+key.create").await;

        // Sibling paths outside `biometrics/` stay unaffected.
        for sibling in [
            "default/biometricsx/v1",
            "default/biometricsx/",
            "default/apps/com.example.app/biometrics/v1",
        ] {
            let res = format!("urn:tinycloud:encryption:{KEY_OWNER}:{sibling}");
            assert_both_accept(
                &db,
                key_grant_info(KEY_OWNER, &res, KEY_DECRYPT, &[]),
                sibling,
            )
            .await;
        }

        // Wider paths, other biometrics paths, prefixes, and non-default networks are refused.
        for bad_tail in [
            "default/biometrics/",
            "default/biometrics/voiceprint/",
            "default/biometrics/voiceprint/v1/",
            "default/biometrics",
            "default/biometrics/other",
            "default/biometrics/voiceprint/v2",
            "work/biometrics/voiceprint/v1",
        ] {
            let res = format!("urn:tinycloud:encryption:{KEY_OWNER}:{bad_tail}");
            assert_both_refuse(
                &db,
                key_grant_info(KEY_OWNER, &res, KEY_DECRYPT, &[]),
                true,
                bad_tail,
            )
            .await;
        }

        // Disallowed actions on exact default/biometrics/voiceprint/v1 are refused.
        for bad_action in [
            KEY_BLOCK,
            KEY_UNBLOCK,
            "tinycloud.encryption/network.create",
            "tinycloud.encryption/network.revoke",
            "tinycloud.encryption/*",
        ] {
            assert_both_refuse(
                &db,
                key_grant_info(KEY_OWNER, &bio_key, bad_action, &[]),
                true,
                bad_action,
            )
            .await;
        }
        assert_both_refuse(
            &db,
            key_grant_info(KEY_OWNER, &bio_key, "tinycloud.encryption/key.delete", &[]),
            false,
            "key.delete",
        )
        .await;

        // Child delegations: decrypt is allowed, key.create and wider targets/actions are refused.
        let owner_parent = crate::hash::hash(b"bio-owner-parent");
        insert_parent_grant(
            &db,
            owner_parent,
            KEY_OWNER,
            OTHER_DID,
            &bio_key,
            KEY_DECRYPT,
        )
        .await;
        abilities::Entity::insert(abilities::ActiveModel {
            delegation: Set(owner_parent),
            resource: Set(bio_key.parse().unwrap()),
            ability: Set(KEY_CREATE.to_string().try_into().unwrap()),
            caveats: Set(Default::default()),
        })
        .exec(&db)
        .await
        .unwrap();

        assert_both_accept(
            &db,
            key_grant_info(OTHER_DID, &bio_key, KEY_DECRYPT, &[owner_parent]),
            "child decrypt",
        )
        .await;
        assert_both_refuse(
            &db,
            key_grant_info(OTHER_DID, &bio_key, KEY_CREATE, &[owner_parent]),
            true,
            "child key.create",
        )
        .await;
        assert_both_refuse(
            &db,
            key_grant_info(OTHER_DID, &bio_key, KEY_BLOCK, &[owner_parent]),
            true,
            "child key.block",
        )
        .await;
        assert_both_refuse(
            &db,
            key_grant_info(
                OTHER_DID,
                &format!("urn:tinycloud:encryption:{KEY_OWNER}:default/biometrics/"),
                KEY_DECRYPT,
                &[owner_parent],
            ),
            true,
            "child prefix",
        )
        .await;
        assert_both_refuse(
            &db,
            key_grant_info(
                OTHER_DID,
                &format!("urn:tinycloud:encryption:{KEY_OWNER}:work/biometrics/voiceprint/v1"),
                KEY_DECRYPT,
                &[owner_parent],
            ),
            true,
            "child work network",
        )
        .await;
    }

    #[tokio::test]
    async fn biometrics_child_delegation_rejects_preexisting_invalid_stored_proofs() {
        let db = database().await;
        let bio_key =
            format!("urn:tinycloud:encryption:{KEY_OWNER}:default/biometrics/voiceprint/v1");
        let bio_prefix = format!("urn:tinycloud:encryption:{KEY_OWNER}:default/biometrics/");
        const MIDDLE: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

        // 1. Direct stored parent with a biometrics/ prefix.
        let bad_parent = crate::hash::hash(b"bio-stored-bad-prefix-parent");
        insert_parent_grant(
            &db,
            bad_parent,
            KEY_OWNER,
            OTHER_DID,
            &bio_prefix,
            KEY_DECRYPT,
        )
        .await;
        let child = key_grant_info(OTHER_DID, &bio_key, KEY_DECRYPT, &[bad_parent]);
        assert!(matches!(
            validate(&db, &child).await,
            Err(Error::InvalidDelegation(
                DelegationError::UnauthorizedCapability(_, _)
            ))
        ));

        // 2. Stored valid child whose stored root ancestor held a biometrics/ prefix.
        let bad_root = crate::hash::hash(b"bio-stored-bad-prefix-root");
        let mid_grant = crate::hash::hash(b"bio-stored-mid-exact-grant");
        insert_parent_grant(&db, bad_root, KEY_OWNER, MIDDLE, &bio_prefix, KEY_DECRYPT).await;
        insert_parent_grant(&db, mid_grant, MIDDLE, OTHER_DID, &bio_key, KEY_DECRYPT).await;
        parent_delegations::ActiveModel {
            child: Set(mid_grant),
            parent: Set(bad_root),
        }
        .insert(&db)
        .await
        .unwrap();

        let grandchild = key_grant_info(OTHER_DID, &bio_key, KEY_DECRYPT, &[mid_grant]);
        assert!(matches!(
            validate(&db, &grandchild).await,
            Err(Error::InvalidDelegation(
                DelegationError::UnauthorizedCapability(_, _)
            ))
        ));
    }

    fn signing_info(
        delegator: &str,
        delegate: &str,
        caps: Vec<(&str, &str, crate::types::Caveats)>,
        parents: &[Hash],
    ) -> util::DelegationInfo {
        use crate::test_support::did_resolution::signed_ucan;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
        let ucan = signed_ucan(
            delegate,
            &JWK::generate_ed25519().unwrap(),
            Algorithm::EdDSA,
        );
        util::DelegationInfo {
            capabilities: caps
                .into_iter()
                .map(|(res, ab, caveats)| util::Capability {
                    resource: res.parse().unwrap(),
                    ability: ab.to_string().try_into().unwrap(),
                    caveats,
                })
                .collect(),
            delegator: delegator.to_string(),
            delegate: delegate.to_string(),
            parents: parents.iter().map(|p| p.to_cid(0x55)).collect(),
            delegation: tinycloud_auth::authorization::TinyCloudDelegation::Ucan(Box::new(ucan)),
            expiry: None,
            not_before: None,
            issued_at: None,
            delegation_mode: util::DelegationMode::Attenuable,
        }
    }

    fn valid_signing_scope(aud: &str, ttl: u64, inv: u64) -> crate::types::Caveats {
        use crate::signing_keys::key_id::{
            scope_to_caveats, SigningScopeCaveat, EMAIL_CREDENTIAL_VCT, EMAIL_KEY_HELD_PROFILE,
        };
        scope_to_caveats(&SigningScopeCaveat {
            allowed_disclosures: ["/emailDomain".to_string()].into_iter().collect(),
            allowed_audiences: [aud.to_string()].into_iter().collect(),
            credential_profile: EMAIL_KEY_HELD_PROFILE.to_string(),
            credential_type: EMAIL_CREDENTIAL_VCT.to_string(),
            max_ttl_seconds: ttl,
            max_invocations: inv,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn signing_key_delete_is_never_delegable() {
        let db = database().await;
        let res = format!("urn:tinycloud:signing:{KEY_OWNER}:credentials/email");
        let info = signing_info(
            KEY_OWNER,
            OTHER_DID,
            vec![(
                &res,
                "tinycloud.signing/key.delete",
                crate::types::Caveats::default(),
            )],
            &[],
        );
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::KeyDeleteNotDelegable
            ))
        ));
    }

    #[tokio::test]
    async fn signing_malformed_urn_and_missing_scope_are_refused() {
        let db = database().await;
        let malformed = format!("urn:tinycloud:signing:{KEY_OWNER}:credentials/../bad");
        let info = signing_info(
            KEY_OWNER,
            OTHER_DID,
            vec![(
                &malformed,
                "tinycloud.signing/key.create",
                crate::types::Caveats::default(),
            )],
            &[],
        );
        assert!(matches!(
            validate(&db, &info).await,
            Err(Error::InvalidDelegation(
                DelegationError::InvalidSigningResource(_)
            ))
        ));

        let valid_res = format!("urn:tinycloud:signing:{KEY_OWNER}:credentials/email");
        let no_scope = signing_info(
            KEY_OWNER,
            OTHER_DID,
            vec![(
                &valid_res,
                "tinycloud.signing/sign.kb-jwt",
                crate::types::Caveats::default(),
            )],
            &[],
        );
        assert!(matches!(
            validate(&db, &no_scope).await,
            Err(Error::InvalidDelegation(
                DelegationError::InvalidSigningScope(_)
            ))
        ));

        let witness_scope = valid_signing_scope("https://witness.credentials.org", 60, 5);
        let with_witness = signing_info(
            KEY_OWNER,
            OTHER_DID,
            vec![(&valid_res, "tinycloud.signing/sign.kb-jwt", witness_scope)],
            &[],
        );
        assert!(matches!(
            validate(&db, &with_witness).await,
            Err(Error::InvalidDelegation(
                DelegationError::InvalidSigningScope(_)
            ))
        ));

        // Configured witness audience is refused when threaded into validation.
        let custom_witness_scope = valid_signing_scope("https://witness.example.net", 60, 5);
        let with_custom_witness = signing_info(
            KEY_OWNER,
            OTHER_DID,
            vec![(
                &valid_res,
                "tinycloud.signing/sign.kb-jwt",
                custom_witness_scope,
            )],
            &[],
        );
        assert!(matches!(
            validate_with_witnesses(
                &db,
                &with_custom_witness,
                false,
                true,
                None,
                None,
                &["https://witness.example.net".to_string()],
            )
            .await,
            Err(Error::InvalidDelegation(
                DelegationError::InvalidSigningScope(_)
            ))
        ));
    }

    #[tokio::test]
    async fn signing_scope_containment_allows_narrowing_and_refuses_widening() {
        let parent_res = format!("urn:tinycloud:signing:{KEY_OWNER}:credentials/apps/");
        let child_res = format!("urn:tinycloud:signing:{KEY_OWNER}:credentials/apps/email");
        let parent = valid_signing_scope("https://app.example", 120, 10);
        let narrower = valid_signing_scope("https://app.example", 60, 5);
        let wider = valid_signing_scope("https://other.example", 60, 5);
        let bigger_ttl = valid_signing_scope("https://app.example", 240, 5);

        let p_res: Resource = parent_res.parse().unwrap();
        let c_res: Resource = child_res.parse().unwrap();
        assert!(p_res.owned_by(KEY_OWNER));
        assert!(c_res.extends(&p_res));
        assert!(
            caveats_contain_child("tinycloud.signing/sign.kb-jwt", &parent, &narrower, false)
                .is_ok()
        );
        assert!(
            caveats_contain_child("tinycloud.signing/sign.kb-jwt", &parent, &wider, false).is_err()
        );
        assert!(caveats_contain_child(
            "tinycloud.signing/sign.kb-jwt",
            &parent,
            &bigger_ttl,
            false
        )
        .is_err());
    }

    #[tokio::test]
    async fn signing_kb_jwt_session_isolation_blocks_key_mgmt_decrypt_and_raw_credential_kv() {
        let db = database().await;
        let signing_res = format!("urn:tinycloud:signing:{KEY_OWNER}:credentials/email");
        let scope = valid_signing_scope("https://app.example", 60, 5);
        let owner_space = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

        // Same owner identity must own both resources when testing owner co-grants.
        let signing_res_key_owner =
            format!("urn:tinycloud:signing:{owner_space}:credentials/apps/demo/email");
        let bad_key_mgmt = signing_info(
            owner_space,
            OTHER_DID,
            vec![
                (
                    &signing_res_key_owner,
                    "tinycloud.signing/sign.kb-jwt",
                    scope.clone(),
                ),
                (
                    &signing_res_key_owner,
                    "tinycloud.signing/key.create",
                    crate::types::Caveats::default(),
                ),
            ],
            &[],
        );
        assert!(matches!(
            validate(&db, &bad_key_mgmt).await,
            Err(Error::InvalidDelegation(
                DelegationError::SigningSessionIsolation(_)
            ))
        ));

        let enc_res = format!("urn:tinycloud:encryption:{owner_space}:default/apps/demo/k");
        let bad_decrypt = signing_info(
            owner_space,
            OTHER_DID,
            vec![
                (
                    &signing_res_key_owner,
                    "tinycloud.signing/sign.kb-jwt",
                    scope.clone(),
                ),
                (
                    &enc_res,
                    "tinycloud.encryption/decrypt",
                    crate::types::Caveats::default(),
                ),
            ],
            &[],
        );
        assert!(matches!(
            validate(&db, &bad_decrypt).await,
            Err(Error::InvalidDelegation(
                DelegationError::SigningSessionIsolation(_)
            ))
        ));

        let raw_cred_kv = format!(
            "tinycloud:{}:default/kv/credentials/email",
            owner_space.trim_start_matches("did:")
        );
        let bad_cred_kv = signing_info(
            owner_space,
            OTHER_DID,
            vec![
                (
                    &signing_res_key_owner,
                    "tinycloud.signing/sign.kb-jwt",
                    scope.clone(),
                ),
                (
                    &raw_cred_kv,
                    "tinycloud.kv/get",
                    crate::types::Caveats::default(),
                ),
            ],
            &[],
        );
        assert!(matches!(
            validate(&db, &bad_cred_kv).await,
            Err(Error::InvalidDelegation(
                DelegationError::SigningSessionIsolation(_)
            ))
        ));

        let bad_short_alias_kv = signing_info(
            owner_space,
            OTHER_DID,
            vec![
                (
                    &signing_res_key_owner,
                    "tinycloud.signing/sign.kb-jwt",
                    scope.clone(),
                ),
                (&raw_cred_kv, "kv/get", crate::types::Caveats::default()),
            ],
            &[],
        );
        assert!(matches!(
            validate(&db, &bad_short_alias_kv).await,
            Err(Error::InvalidDelegation(
                DelegationError::SigningSessionIsolation(_)
            ))
        ));

        let root_kv = format!(
            "tinycloud:{}:default/kv",
            owner_space.trim_start_matches("did:")
        );
        let bad_root_kv = signing_info(
            owner_space,
            OTHER_DID,
            vec![
                (
                    &signing_res_key_owner,
                    "tinycloud.signing/sign.kb-jwt",
                    scope.clone(),
                ),
                (
                    &root_kv,
                    "tinycloud.kv/get",
                    crate::types::Caveats::default(),
                ),
            ],
            &[],
        );
        assert!(matches!(
            validate(&db, &bad_root_kv).await,
            Err(Error::InvalidDelegation(
                DelegationError::SigningSessionIsolation(_)
            ))
        ));

        // App-scoped KV path is allowed alongside sign.kb-jwt.
        let app_kv = format!(
            "tinycloud:{}:default/kv/apps/demo/state",
            owner_space.trim_start_matches("did:")
        );
        let ok_app_session = signing_info(
            owner_space,
            OTHER_DID,
            vec![
                (
                    &signing_res_key_owner,
                    "tinycloud.signing/sign.kb-jwt",
                    scope.clone(),
                ),
                (
                    &app_kv,
                    "tinycloud.kv/get",
                    crate::types::Caveats::default(),
                ),
            ],
            &[],
        );
        validate(&db, &ok_app_session).await.unwrap();

        // signing/key.unblock is refused in all delegations (Bobbie Should-Fix).
        let bad_unblock = signing_info(
            owner_space,
            OTHER_DID,
            vec![(
                &signing_res_key_owner,
                "tinycloud.signing/key.unblock",
                crate::types::Caveats::default(),
            )],
            &[],
        );
        assert!(matches!(
            validate(&db, &bad_unblock).await,
            Err(Error::InvalidDelegation(
                DelegationError::SigningKeyUnblockNotDelegable
            ))
        ));
        let bad_unblock_alias = signing_info(
            owner_space,
            OTHER_DID,
            vec![(
                &signing_res_key_owner,
                "signing/key.unblock",
                crate::types::Caveats::default(),
            )],
            &[],
        );
        assert!(matches!(
            validate(&db, &bad_unblock_alias).await,
            Err(Error::InvalidDelegation(
                DelegationError::SigningKeyUnblockNotDelegable
            ))
        ));

        // Nested credentials path and kv/metadata are isolated away from sign.kb-jwt.
        let nested_cred_kv = format!(
            "tinycloud:{}:default/kv/apps/credentials/email",
            owner_space.trim_start_matches("did:")
        );
        for (res_str, ab_str) in [
            (nested_cred_kv.as_str(), "tinycloud.kv/metadata"),
            (nested_cred_kv.as_str(), "kv/get"),
            (raw_cred_kv.as_str(), "tinycloud.kv/metadata"),
        ] {
            let bad_nested = signing_info(
                owner_space,
                OTHER_DID,
                vec![
                    (
                        &signing_res_key_owner,
                        "tinycloud.signing/sign.kb-jwt",
                        scope.clone(),
                    ),
                    (res_str, ab_str, crate::types::Caveats::default()),
                ],
                &[],
            );
            assert!(
                matches!(
                    validate(&db, &bad_nested).await,
                    Err(Error::InvalidDelegation(
                        DelegationError::SigningSessionIsolation(_)
                    ))
                ),
                "expected session isolation refusal for ({res_str}, {ab_str})"
            );
        }

        drop(signing_res);
    }
}
