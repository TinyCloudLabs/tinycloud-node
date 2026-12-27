//! TC-405 unified addressed-share control plane.
//!
//! The data plane deliberately remains the ordinary TinyCloud delegation
//! graph.  This module owns only the extra evidence needed to admit a
//! policy-session UCAN: the sibling-root registration, signed status, the
//! challenge/claim replay boundary, and the first-admission gate.

use crate::delivery_limiter::FetchLimiter;
use crate::issuer_set::{
    is_org_issuer_did, IssuerSet, IssuerWindowError, ORG_MEMBERSHIP_FREE_PROFILE,
    ORG_MEMBERSHIP_PROFILE, ORG_MEMBERSHIP_VCT,
};
use base64::{decode_config, encode_config, URL_SAFE_NO_PAD};
use rand::RngCore;
use rocket::{http::Status, serde::json::Json, State};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use tinycloud_auth::authorization::TinyCloudDelegation;
use tinycloud_auth::multihash_codetable::MultihashDigest;
use tinycloud_auth::share_email_evidence::{verify_detached_ed25519, IssuerKey};
use tinycloud_auth::ssi::{
    dids::DIDBuf,
    jwk::{Algorithm, Base64urlUInt, OctetParams, Params, JWK},
};
use tinycloud_auth::{
    identity::{did_principal_matches, parse_pkh_did},
    resource::{ResourceId, SpaceId},
};
use tinycloud_core::{
    encryption_network::key_id::{self, EncryptionResource, KeyLocation},
    encryption_network::{EncryptionService, EncryptionServiceError, NetworkId},
    events::{Delegation, SerializedEvent},
    hash::{hash, Hash},
    keys::StaticSecret,
    models::{
        abilities, compute_binding_root, delegation as delegation_model,
        invocation as invocation_model, policy_v3_challenge, policy_v3_registration,
        policy_v3_root, policy_v3_session, revocation, session_retire,
        share_invitation_authorization_jti, space,
    },
    relationships::parent_delegations,
    sea_orm::{
        sea_query::{Alias, Expr, JoinType, Query},
        ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction,
        EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
    },
    types::{Facts, SpaceIdWrap},
    util::{DelegationInfo, InvocationInfo},
    RecoveringConnection,
};

use crate::{
    authorization::AuthHeaderGetter,
    config::ShareEmailConfig,
    delivery_link::{open_link_record, utc_millis, ShortLink},
    links_fetch::{LinkFetchError, LinkRecordFetcher},
};
use tinycloud_core::encryption::{maybe_decrypt_cow, ColumnEncryption, RowBinding};

#[derive(Deserialize)]
struct UcanFactsPeek {
    fct: Option<Vec<UcanFactItem>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum UcanFactItem {
    Object { profile: Option<String> },
    Other(serde::de::IgnoredAny),
}

fn has_policy_facts(facts: Option<&Facts>) -> bool {
    facts.is_some_and(|facts| {
        facts.0.contains_key("xyz.tinycloud.policy/session-fact")
            || facts.0.contains_key("xyz.tinycloud.policy/root-profile")
    })
}

/// Fast plaintext check on delegation bytes so non-policy delegations skip full
/// CBOR/UCAN decoding and SHA-256 content hashing on ordinary /invoke requests.
fn may_be_policy_session_delegation(
    tinycloud: &crate::TinyCloud,
    id: Hash,
    serialization: &[u8],
    format: i16,
) -> bool {
    let Ok(plaintext) = maybe_decrypt_cow(
        tinycloud.encryption(),
        serialization,
        RowBinding::new("delegation", "serialization", &[id.as_ref()]),
        format,
    ) else {
        return false;
    };
    let Ok(token) = std::str::from_utf8(&plaintext) else {
        return false;
    };
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if header.is_empty() || payload.is_empty() || sig.is_empty() {
        return false;
    }
    if !header
        .bytes()
        .chain(payload.bytes())
        .chain(sig.bytes())
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    let Ok(decoded_payload) = decode_config(payload, URL_SAFE_NO_PAD) else {
        return true;
    };
    let Ok(peek) = serde_json::from_slice::<UcanFactsPeek>(&decoded_payload) else {
        return true;
    };
    peek.fct.is_some_and(|facts| {
        facts.len() == 1
            && matches!(
                &facts[0],
                UcanFactItem::Object {
                    profile: Some(profile)
                } if profile == POLICY_SESSION_PROFILE
            )
    })
}

struct ParentProbeRow {
    id: Hash,
    facts: Option<Facts>,
    serialization: Vec<u8>,
    serialization_format: i16,
}

impl ParentProbeRow {
    /// Whether the stored parent carries the compute binding root-profile
    /// fact, read from the already-loaded row with no further statements.
    fn has_compute_root_fact(&self, tinycloud: &crate::TinyCloud) -> bool {
        delegation_model::stored_row_is_compute_root(
            &self.id,
            self.facts.as_ref(),
            &self.serialization,
            self.serialization_format,
            tinycloud.encryption(),
        )
    }
}

struct ParentProbe {
    is_root: bool,
    is_session: bool,
    /// A `compute_binding_root` row exists for the parent CID, matched on
    /// both the canonical raw-codec form and the CID as cited.
    is_compute_root: bool,
    row: Option<ParentProbeRow>,
}

async fn load_single_parent_probe<C: ConnectionTrait>(
    conn: &C,
    cid: tinycloud_auth::ipld_core::cid::Cid,
) -> Result<ParentProbe, AuthorizationError> {
    let cid_string = stored_cid(cid);
    let cited_cid_string = cid.to_string();
    let parent_hash = Hash::from(cid);
    let root_subquery = Query::select()
        .expr(Expr::cust("1"))
        .from(policy_v3_root::Entity)
        .and_where(Expr::col(policy_v3_root::Column::RootCid).eq(cid_string.as_str()))
        .to_owned();
    let session_subquery = Query::select()
        .expr(Expr::cust("1"))
        .from(policy_v3_session::Entity)
        .and_where(Expr::col(policy_v3_session::Column::SessionCid).eq(cid_string.as_str()))
        .to_owned();
    let compute_root_subquery = Query::select()
        .expr(Expr::cust("1"))
        .from(compute_binding_root::Entity)
        .and_where(
            Expr::col(compute_binding_root::Column::RootCid)
                .eq(cid_string.as_str())
                .or(Expr::col(compute_binding_root::Column::RootCid).eq(cited_cid_string.as_str())),
        )
        .to_owned();
    let probe_subquery = Query::select()
        .expr_as(Expr::cust("1"), Alias::new("_one"))
        .to_owned();
    let query = Query::select()
        .expr_as(Expr::exists(root_subquery), Alias::new("is_root"))
        .expr_as(Expr::exists(session_subquery), Alias::new("is_session"))
        .expr_as(
            Expr::exists(compute_root_subquery),
            Alias::new("is_compute_root"),
        )
        .expr_as(
            Expr::col((delegation_model::Entity, delegation_model::Column::Id)),
            Alias::new("del_id"),
        )
        .expr_as(
            Expr::col((delegation_model::Entity, delegation_model::Column::Facts)),
            Alias::new("del_facts"),
        )
        .expr_as(
            Expr::col((
                delegation_model::Entity,
                delegation_model::Column::Serialization,
            )),
            Alias::new("del_serialization"),
        )
        .expr_as(
            Expr::col((
                delegation_model::Entity,
                delegation_model::Column::SerializationFormat,
            )),
            Alias::new("del_format"),
        )
        .from_subquery(probe_subquery, Alias::new("_probe"))
        .join(
            JoinType::LeftJoin,
            delegation_model::Entity,
            Expr::col((delegation_model::Entity, delegation_model::Column::Id)).eq(parent_hash),
        )
        .to_owned();
    let row = conn
        .query_one(conn.get_database_backend().build(&query))
        .await?
        .ok_or("policy-parent-probe-missing")?;
    let is_root: bool = row.try_get("", "is_root")?;
    let is_session: bool = row.try_get("", "is_session")?;
    let is_compute_root: bool = row.try_get("", "is_compute_root")?;
    let del_id: Option<Hash> = row.try_get("", "del_id")?;
    let probe = match del_id {
        Some(id) => Some(ParentProbeRow {
            id,
            facts: row.try_get("", "del_facts")?,
            serialization: row.try_get("", "del_serialization")?,
            serialization_format: row.try_get("", "del_format")?,
        }),
        None => None,
    };
    Ok(ParentProbe {
        is_root,
        is_session,
        is_compute_root,
        row: probe,
    })
}

type AuthorizationError = Box<dyn std::error::Error + Send + Sync>;

/// Preserve the database source until the HTTP boundary, where the node's
/// existing classifier distinguishes a retryable outage from a refusal.
pub(crate) fn authorization_failure(error: AuthorizationError) -> (Status, String) {
    match error.downcast_ref::<tinycloud_core::sea_orm::DbErr>() {
        Some(db) => crate::routes::database_failure(
            tinycloud_core::failure_diagnostic::Service::Other,
            db,
            false,
            error.to_string(),
        ),
        None => {
            let message = error.to_string();
            let status = if message == "compute-authority-root-non-transferable" {
                Status::Unauthorized
            } else {
                Status::Forbidden
            };
            (status, message)
        }
    }
}

fn policy_refusal(error: AuthorizationError, reason: &'static str) -> AuthorizationError {
    if error.is::<tinycloud_core::sea_orm::DbErr>() {
        error
    } else {
        reason.into()
    }
}

pub const POLICY_SESSION_PROFILE: &str = "policy-session-ucan/v1";
pub const POLICY_V1_SCHEMA: &str = "xyz.tinycloud.policy/policy/v1";
pub const POLICY_V2_SCHEMA: &str = "xyz.tinycloud.policy/policy/v2";
pub const POLICY_CREDENTIAL_REQUIREMENT_V1: &str = "TinyCloudPolicyCredentialRequirement";
pub const CREDENTIAL_PRESENTATION_V3_SCHEMA: &str = "xyz.tinycloud.policy/presentation/v3";
const CREDENTIAL_PRESENTATION_V3_DOMAIN: &[u8] = b"xyz.tinycloud.policy/Presentation/v3\0";
pub const CREDENTIAL_PRESENTATION_V4_SCHEMA: &str = "xyz.tinycloud.policy/presentation/v4";
const CREDENTIAL_PRESENTATION_V4_DOMAIN: &[u8] = b"xyz.tinycloud.policy/Presentation/v4\0";
const CREDENTIAL_ID_AUDIT_V4_DOMAIN: &[u8] = b"xyz.tinycloud.policy/CredentialIdAudit/v4\0";
const PRESENTATION_JTI_AUDIT_V4_DOMAIN: &[u8] = b"xyz.tinycloud.policy/PresentationJtiAudit/v4\0";
pub const POLICY_ENFORCEMENT_V2_SCHEMA: &str = "xyz.tinycloud.policy/enforcement-delegation/v2";
pub const ATTESTED_ENFORCER_V2_SCHEMA: &str = "xyz.tinycloud.policy/attested-enforcer/v2";
pub const ROOT_STATUS_V1_SCHEMA: &str = "xyz.tinycloud.policy/root-status/v1";
pub const ROOT_REVOCATION_V1_SCHEMA: &str = "xyz.tinycloud.policy/root-revocation/v1";
pub const LAST_V2_CREATE_AT: &str = "2026-09-30T00:00:00Z";
pub const MAX_LEGACY_ENVELOPE_EXPIRES_AT: &str = "2026-12-29T00:00:00Z";
pub const LAST_V2_READ_AT: &str = "2027-01-05T00:00:00Z";

const STATUS_DOMAIN: &[u8] = b"xyz.tinycloud.policy/RootStatusCheckpoint/v1\0";
const CONTENT_SOURCE_DOMAIN: &[u8] = b"xyz.tinycloud.policy/ContentSource/v1\0";
const CAPABILITY_CEILING_DOMAIN: &[u8] = b"xyz.tinycloud.policy/PolicyCapability/v1\0";
const NATIVE_PROJECTION_DOMAIN: &[u8] = b"xyz.tinycloud.policy/NativeProjection/v1\0";
/// Default lifetime of a minted policy session when the holder does not ask
/// for a longer grant (older clients reject anything longer).
const MAX_SESSION_TTL_SECONDS: i64 = 60;
const DELIVERY_ADMISSION_DOMAIN: &[u8] = b"xyz.tinycloud.policy/delivery-admission/v1\0";
pub(crate) const SEALED_ENVELOPE_AAD: &[u8] = b"tinycloud-share-envelope-v1";
pub(crate) const SEALED_ENVELOPE_VERSION: u8 = 1;
pub(crate) const SEALED_ENVELOPE_NONCE_BYTES: usize = 12;
pub(crate) const SEALED_ENVELOPE_TAG_BYTES: usize = 16;
// The reviewed `tinycloud.email-proof/v1` descriptor defines a 300-second
// freshness bound for its non-revocable status. This is pinned here rather
// than trusting the unsigned transport envelope around the SD-JWT.
const EMAIL_PROOF_STATUS_FRESHNESS_SECONDS: i64 = 300;
const INVITATION_REQUEST_SCHEMA: &str = "xyz.tinycloud.credentials/invitation-request/v1";
const DELIVERY_ADMISSION_SCHEMA: &str = "xyz.tinycloud.policy/delivery-admission/v1";
/// OpenCredentials profile whose signed `emailDomain` claim backs domain shares.
const EMAIL_DOMAIN_PROOF_PROFILE: &str = "tinycloud.email-domain-proof/v1";
/// How many of the policy owner's own delegations are tried as proof of the
/// authority its policy roots grant, out of how many recent rows.
const MAX_OWNER_AUTHORITY_CANDIDATES: usize = 32;
/// Holder binding of the org-membership rows: the credential is bound to the
/// member's account, not to a session key.
const ORG_MEMBERSHIP_BINDING_DOMAIN: &str = "tinycloud.credentials/org-binding/v1";
/// Longest lifetime (`exp - iat`) of a paid org-membership credential, and the
/// `maxAgeSeconds` an org-membership requirement carries.
const ORG_MEMBERSHIP_MAX_AGE_SECONDS: u64 = 31_536_000;
/// Longest lifetime of a free org-membership credential.
const ORG_MEMBERSHIP_FREE_MAX_LIFETIME_SECONDS: i64 = 2_592_000;
/// Claims an org-membership requirement may ask for.
const ORG_MEMBERSHIP_CLAIMS: &[&str] = &["membershipType", "role"];
/// Ceiling selector that gives each member the subtree named by their own
/// account address: `<resource>/<EIP-55 address>`.
const WRITER_PREFIX_SELECTOR: &str = "writer-prefix";
const MAX_OWNER_AUTHORITY_ROWS: u64 = 256;

#[derive(Clone)]
struct DeliveryRuntime {
    target_origin: String,
    return_origin: String,
    invitation_origin: String,
    /// Reads the record a short link points at, from the configured links API.
    links: Arc<dyn LinkRecordFetcher>,
}

#[derive(Clone)]
pub struct PolicyV3Runtime {
    pub conn: RecoveringConnection,
    pub node_did: String,
    signer: StaticSecret,
    credential_issuers: IssuerSet,
    delivery: Option<DeliveryRuntime>,
    sqlite_writer_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    fetch_limiter: Arc<FetchLimiter>,
}

impl PolicyV3Runtime {
    pub fn new(
        conn: impl Into<RecoveringConnection>,
        node_did: impl Into<String>,
        signer: StaticSecret,
    ) -> Self {
        Self {
            conn: conn.into(),
            node_did: node_did.into(),
            signer,
            credential_issuers: IssuerSet::default(),
            delivery: None,
            sqlite_writer_lock: None,
            fetch_limiter: Arc::new(FetchLimiter::default()),
        }
    }

    /// The limits on links fetches made for delivery authorizations.
    pub fn fetch_limiter(&self) -> &Arc<FetchLimiter> {
        &self.fetch_limiter
    }

    pub fn with_sqlite_writer_lock(mut self, lock: Option<Arc<tokio::sync::Mutex<()>>>) -> Self {
        self.sqlite_writer_lock = lock;
        self
    }

    /// Install the operator-pinned credential issuer set used by policy/v2
    /// admission. Policy/v1 remains available without it.
    pub fn with_credential_issuers(mut self, issuers: IssuerSet) -> Self {
        self.credential_issuers = issuers;
        self
    }

    /// Install one OpenCredentials issuer as a one-entry set (the legacy
    /// single-issuer configuration).
    pub fn with_credential_issuer(self, issuer: IssuerKey) -> Self {
        self.with_credential_issuers(IssuerSet::from_legacy(&issuer))
    }

    /// Configure the Node-owned, proof-producing delivery boundary. The
    /// signing key must be the same derived key published in the operator's
    /// trust bundle; an absent or mismatched key keeps v3 delivery disabled.
    /// `links` reads the record for the short link a delivery is authorized
    /// for.
    pub fn with_delivery(
        mut self,
        config: &ShareEmailConfig,
        links: Arc<dyn LinkRecordFetcher>,
    ) -> anyhow::Result<Self> {
        if !config.enabled {
            return Ok(self);
        }
        let invitation_origin = config
            .email_origin
            .clone()
            .ok_or_else(|| anyhow::anyhow!("v3 credential-invitation origin is missing"))?;
        let configured = config
            .invitation_public_key
            .as_deref()
            .and_then(|value| decode_config(value, URL_SAFE_NO_PAD).ok())
            .and_then(|value| <[u8; 32]>::try_from(value).ok())
            .ok_or_else(|| anyhow::anyhow!("v3 delivery invitation public key is invalid"))?;
        if configured != self.signer.share_invitation_public_key() {
            anyhow::bail!("v3 delivery invitation signing key does not match configured trust");
        }
        self.fetch_limiter = Arc::new(FetchLimiter::new(
            config.links_fetch_per_invoker_per_minute,
            config.links_fetch_global_per_minute,
        ));
        self.delivery = Some(DeliveryRuntime {
            target_origin: config.target_origin.clone(),
            return_origin: config.return_origin.clone(),
            invitation_origin,
            links,
        });
        Ok(self)
    }

    #[cfg(test)]
    async fn is_registered_policy_root(&self, cid: &str) -> Result<bool, AuthorizationError> {
        Ok(policy_v3_root::Entity::find_by_id(cid.to_owned())
            .one(&self.conn)
            .await?
            .is_some())
    }

    pub async fn first_admission_allowed(
        &self,
        tinycloud: &crate::TinyCloud,
        event: &Delegation,
    ) -> Result<(), AuthorizationError> {
        if !is_policy_session(&event.0) {
            return Ok(());
        }
        let Ok(encoded) = std::str::from_utf8(event.serialized_bytes()) else {
            return Err("policy-session-bytes-invalid".into());
        };
        let Ok(reparsed) = decode_delegation(encoded) else {
            return Err("policy-session-decode-invalid".into());
        };
        if reparsed.serialized_bytes() != event.serialized_bytes()
            || reparsed.content_hash() != event.content_hash()
            || !is_policy_session(&reparsed.0)
            || reparsed.0.parents.len() != 2
        {
            return Err("policy-session-roundtrip-invalid".into());
        }
        let policy_cid = fact(&event.0.delegation, "policyCid").unwrap_or_default();
        let Some(registration) = policy_v3_registration::Entity::find_by_id(policy_cid)
            .one(&self.conn)
            .await?
        else {
            return Err("policy-session-registration-missing".into());
        };
        let proofs: Vec<String> = event.0.parents.iter().copied().map(stored_cid).collect();
        if proofs
            != [
                registration.policy_root_cid.clone(),
                registration.enforcement_root_cid.clone(),
            ]
        {
            return Err("policy-session-proof-order-invalid".into());
        }
        let enforcer_did = self
            .authenticated_registration_enforcer(&registration, OffsetDateTime::now_utc())
            .await
            .map_err(|error| policy_refusal(error, "policy-session-enforcer-invalid"))?;
        if fact(&event.0.delegation, "recipientDid") != Some(event.0.delegate.as_str())
            || fact(&event.0.delegation, "enforcerDid") != Some(enforcer_did.as_str())
            || fact(&event.0.delegation, "nodeAudience") != Some(self.node_did.as_str())
        {
            return Err("policy-session-facts-invalid".into());
        }
        let session_cid = event.content_hash().to_cid(0x55).to_string();
        let Some(session) = policy_v3_session::Entity::find_by_id(session_cid.clone())
            .one(&self.conn)
            .await?
        else {
            return Err("policy-session-admission-missing".into());
        };
        if session.state != "admitted"
            || session.session_cid != session_cid
            || session.authorization_bytes != event.serialized_bytes()
            || session.recipient_did != event.0.delegate
        {
            return Err("policy-session-admission-mismatch".into());
        }
        for cid in [
            &registration.policy_root_cid,
            &registration.enforcement_root_cid,
        ] {
            let Some(root) = policy_v3_root::Entity::find_by_id(cid.clone())
                .one(&self.conn)
                .await?
            else {
                return Err("policy-session-root-missing".into());
            };
            validate_persisted_root(&root, cid, &registration.policy_cid, &self.node_did)
                .await
                .map_err(|_| "policy-session-root-status-invalid")?;
            validate_root_liveness(
                &self.conn,
                &root,
                cid,
                &self.node_did,
                OffsetDateTime::now_utc(),
                true,
            )
            .await
            .map_err(|error| policy_refusal(error, "policy-session-root-status-invalid"))?;
            let parsed_cid = match tinycloud_auth::ipld_core::cid::Cid::try_from(cid.as_str()) {
                Ok(cid) => cid,
                Err(_) => return Err("policy-session-root-cid-invalid".into()),
            };
            let Some((_, graph_root)) = tinycloud
                .load_signed_delegation(parsed_cid)
                .await
                .map_err(|error| policy_refusal(error, "policy-session-root-graph-unavailable"))?
            else {
                return Err("policy-session-root-graph-missing".into());
            };
            if graph_root.serialized_bytes() != root.authorization_bytes {
                return Err("policy-session-root-graph-mismatch".into());
            }
        }
        Ok(())
    }

    /// Public `/delegate` is an ordinary import surface.  Policy roots are
    /// control-plane evidence and may only enter the ordinary graph through
    /// registration; the first S0 enters it through the verified mint
    /// transition.  This closes the one-root child path without changing
    /// ordinary delegation admission.
    pub async fn ordinary_admission_allowed(
        &self,
        tinycloud: &crate::TinyCloud,
        event: &Delegation,
    ) -> Result<(), AuthorizationError> {
        // Compute binding roots stay out of the ordinary graph on every
        // admission path, policy-session delegations included.
        if crate::compute::is_compute_binding_root(&event.0) {
            return Err("compute-authority-root-non-transferable".into());
        }
        crate::compute::refuse_binding_root_proofs_auth(
            &self.conn,
            &event.0.parents,
            tinycloud.encryption(),
        )
        .await?;
        if is_policy_session(&event.0) {
            if event.0.parents.len() == 2 {
                return self.first_admission_allowed(tinycloud, event).await;
            }
            // A descendant carries the same protected profile fact and one
            // immediate parent. It is ordinary graph data, but it may enter
            // only below an already admitted S0; roots can never be used as
            // a one-parent substitute for the conjunctive mint.
            if event.0.parents.len() != 1 {
                return Err("policy-session-parent-count-invalid".into());
            }
            // Validate the whole chain up to the admitted S0, then compare the
            // child with its *immediate* parent (S0 for a first hop, an
            // earlier descendant for deeper hops).
            self.validate_policy_chain(tinycloud, event.0.parents[0])
                .await
                .map_err(|error| policy_refusal(error, "policy-session-parent-invalid"))?;
            let Some((_, parent)) = tinycloud
                .load_signed_delegation(event.0.parents[0])
                .await
                .map_err(|error| policy_refusal(error, "policy-session-parent-invalid"))?
            else {
                return Err("policy-session-parent-invalid".into());
            };
            return (event.0.delegator == parent.0.delegate
                && descendant_time_is_narrower(&event.0, &parent.0)
                && descendant_profile_is_inherited(&event.0, &parent.0)
                && capabilities_are_contained(&event.0.capabilities, &parent.0.capabilities)
                && verify_signed_delegation(&event.0.delegation).await.is_ok())
            .then_some(())
            .ok_or_else(|| "policy-session-descendant-invalid".into());
        }
        if event.0.parents.is_empty() && is_policy_root(&event.0.delegation) {
            return Err("policy-root-requires-registration".into());
        }
        if !event.0.parents.is_empty() {
            // Unknown registration must fail closed, preserving database
            // failures as retryable rather than refusing valid authority.
            let parent_cids = event
                .0
                .parents
                .iter()
                .copied()
                .map(stored_cid)
                .collect::<Vec<_>>();
            if policy_v3_root::Entity::find()
                .filter(policy_v3_root::Column::RootCid.is_in(parent_cids))
                .one(&self.conn)
                .await?
                .is_some()
            {
                return Err("policy-root-cannot-be-ordinary-parent".into());
            }
        }
        Ok(())
    }

    /// Sibling roots are stored in the ordinary graph only so S0 can have
    /// normal proof edges. Neither root is invocation authority, cited alone
    /// or beside other proofs: a registered policy's conditions hold only
    /// through a session minted from both roots.
    pub(crate) async fn refuse_policy_root_proofs(
        &self,
        parents: &[tinycloud_auth::ipld_core::cid::Cid],
        encryption: Option<&ColumnEncryption>,
    ) -> Result<(), AuthorizationError> {
        if parents.is_empty() {
            return Ok(());
        }
        crate::compute::refuse_binding_root_proofs_auth(&self.conn, parents, encryption).await?;
        let parent_cids = parents.iter().copied().map(stored_cid).collect::<Vec<_>>();
        if policy_v3_root::Entity::find()
            .filter(policy_v3_root::Column::RootCid.is_in(parent_cids))
            .one(&self.conn)
            .await?
            .is_some()
        {
            return Err("policy-root-cannot-authorize-invocation".into());
        }
        Ok(())
    }

    /// Authorize a policy-session invocation against its registered policy.
    /// Decrypt callers must supply the request body before any key release.
    pub async fn authorize_invocation(
        &self,
        tinycloud: &crate::TinyCloud,
        invocation: &InvocationInfo,
        decrypt_body: Option<&Value>,
        now: OffsetDateTime,
    ) -> Result<bool, AuthorizationError> {
        if invocation.parents.is_empty() {
            return Ok(false);
        }
        if invocation.parents.len() != 1 {
            // Reject before ordinary fallback: D_enforce's audience is the
            // enforcer, so an enforcer-signed invocation would otherwise collapse AND.
            // This also refuses compute binding root proofs.
            self.refuse_policy_root_proofs(&invocation.parents, tinycloud.encryption())
                .await?;
            let parent_cids = invocation
                .parents
                .iter()
                .copied()
                .map(stored_cid)
                .collect::<Vec<_>>();
            let session_cids: std::collections::HashSet<String> = policy_v3_session::Entity::find()
                .select_only()
                .column(policy_v3_session::Column::SessionCid)
                .filter(policy_v3_session::Column::SessionCid.is_in(parent_cids))
                .into_tuple()
                .all(&self.conn)
                .await?
                .into_iter()
                .collect();
            let parent_hashes = invocation
                .parents
                .iter()
                .copied()
                .map(Hash::from)
                .collect::<Vec<_>>();
            let probe_rows: std::collections::HashMap<Hash, ParentProbeRow> =
                delegation_model::Entity::find()
                    .select_only()
                    .column(delegation_model::Column::Id)
                    .column(delegation_model::Column::Facts)
                    .column(delegation_model::Column::Serialization)
                    .column(delegation_model::Column::SerializationFormat)
                    .filter(delegation_model::Column::Id.is_in(parent_hashes))
                    .into_tuple::<(Hash, Option<Facts>, Vec<u8>, i16)>()
                    .all(&self.conn)
                    .await?
                    .into_iter()
                    .map(|(id, facts, serialization, serialization_format)| {
                        (
                            id,
                            ParentProbeRow {
                                id,
                                facts,
                                serialization,
                                serialization_format,
                            },
                        )
                    })
                    .collect();

            for parent in invocation.parents.iter().copied() {
                let parent_hash = Hash::from(parent);
                let is_session = session_cids.contains(&stored_cid(parent));
                let row = probe_rows.get(&parent_hash);
                let protected =
                    is_session || row.is_some_and(|r| has_policy_facts(r.facts.as_ref()));
                if !protected {
                    let Some(row) = row else {
                        continue;
                    };
                    if !may_be_policy_session_delegation(
                        tinycloud,
                        row.id,
                        &row.serialization,
                        row.serialization_format,
                    ) {
                        continue;
                    }
                }
                let loaded = match tinycloud.load_signed_delegation(parent).await {
                    Ok(parent) => parent,
                    Err(error) if error.is::<tinycloud_core::sea_orm::DbErr>() => {
                        return Err(error)
                    }
                    Err(_) if protected => return Err("policy-session-invalid".into()),
                    Err(_) => None,
                };
                if loaded.is_some_and(|(_, event)| is_policy_session(&event.0)) {
                    return Err("policy-session-requires-one-immediate-parent".into());
                }
            }
            return Ok(false);
        }

        let parent_cid = invocation.parents[0];
        let ParentProbe {
            is_root,
            is_session,
            is_compute_root,
            row: probe,
        } = load_single_parent_probe(&self.conn, parent_cid).await?;
        // The single-parent probe already carries everything the compute
        // binding root refusal needs, so it adds no statements here.
        if is_compute_root
            || probe
                .as_ref()
                .is_some_and(|row| row.has_compute_root_fact(tinycloud))
        {
            return Err("compute-authority-root-non-transferable".into());
        }
        if is_root {
            return Err("policy-root-cannot-authorize-invocation".into());
        }
        let protected = is_session
            || probe
                .as_ref()
                .is_some_and(|r| has_policy_facts(r.facts.as_ref()));
        if !protected {
            let Some(row) = probe else {
                return Ok(false);
            };
            if !may_be_policy_session_delegation(
                tinycloud,
                row.id,
                &row.serialization,
                row.serialization_format,
            ) {
                return Ok(false);
            }
        }
        let loaded = match tinycloud.load_signed_delegation(parent_cid).await {
            Ok(parent) => parent,
            Err(error) if error.is::<tinycloud_core::sea_orm::DbErr>() => return Err(error),
            Err(_) if protected => return Err("policy-session-invalid".into()),
            Err(_) => None,
        };
        let Some((immediate_row, immediate)) = loaded else {
            return Ok(false);
        };
        if !is_policy_session(&immediate.0) {
            return Ok(false);
        }
        if immediate_row.delegatee != invocation.invoker
            || immediate.0.delegate != invocation.invoker
        {
            // Principal/audience mismatch is an ordinary graph authorization
            // failure. Defer it to the existing authorization path so TC-405
            // does not change its status contract or error vocabulary.
            return Ok(false);
        }
        if !capabilities_are_contained(&invocation.capabilities, &immediate.0.capabilities) {
            return Err("policy-invocation-capability-widening".into());
        }
        let (row, session, policy) = self
            .validate_policy_chain(tinycloud, invocation.parents[0])
            .await?;
        let payload = invocation.invocation.payload();
        let invocation_expiry =
            OffsetDateTime::from_unix_timestamp(payload.expiration.as_seconds() as i64)
                .map_err(|_| "policy-invocation-time-invalid")?;
        let invocation_not_before = payload
            .not_before
            .and_then(|value| OffsetDateTime::from_unix_timestamp(value.as_seconds() as i64).ok())
            .ok_or("policy-invocation-not-before-missing")?;
        if invocation_expiry - invocation_not_before > Duration::seconds(60) {
            return Err("policy-invocation-lifetime-too-long".into());
        }
        // Long-lived sessions are bounded at mint by the policy and root
        // expiries (also re-checked through the roots on every invocation);
        // revocation of a root, session or descendant applies immediately.
        let expires = session.0.expiry.ok_or("policy-session-invalid")?;
        let not_before = session.0.not_before.ok_or("policy-session-invalid")?;
        if now < not_before || now >= expires {
            return Err("policy-session-expired".into());
        }
        let registration = policy_v3_registration::Entity::find_by_id(row.policy_cid.clone())
            .one(&self.conn)
            .await?
            .ok_or("policy-registration-missing")?;
        let proof_cids: Vec<String> = session.0.parents.iter().copied().map(stored_cid).collect();
        if proof_cids
            != [
                registration.policy_root_cid.clone(),
                registration.enforcement_root_cid.clone(),
            ]
            || fact(&session.0.delegation, "policyCid") != Some(registration.policy_cid.as_str())
            || fact(&session.0.delegation, "policyDelegationCid")
                != Some(registration.policy_root_cid.as_str())
            || fact(&session.0.delegation, "enforcementDelegationCid")
                != Some(registration.enforcement_root_cid.as_str())
        {
            return Err("policy-session-proof-index-mismatch".into());
        }
        let policy_root = policy_v3_root::Entity::find_by_id(registration.policy_root_cid.clone())
            .one(&self.conn)
            .await?
            .ok_or("policy-root-missing")?;
        let enforcement_root =
            policy_v3_root::Entity::find_by_id(registration.enforcement_root_cid.clone())
                .one(&self.conn)
                .await?
                .ok_or("enforcement-root-missing")?;
        let policy_root = decode_delegation(
            std::str::from_utf8(&policy_root.authorization_bytes)
                .map_err(|_| "policy-root-invalid")?,
        )
        .map_err(|_| "policy-root-invalid")?;
        let enforcement_root = decode_delegation(
            std::str::from_utf8(&enforcement_root.authorization_bytes)
                .map_err(|_| "enforcement-root-invalid")?,
        )
        .map_err(|_| "enforcement-root-invalid")?;
        for key in [
            "ownerDid",
            "policyId",
            "policyDigestHex",
            "contentSourceDigestHex",
            "capabilityCeilingHashHex",
            "nativeProjectionHashHex",
        ] {
            if fact(&session.0.delegation, key) != fact(&policy_root.0.delegation, key)
                || fact(&session.0.delegation, key) != fact(&enforcement_root.0.delegation, key)
            {
                return Err("policy-session-fact-index-mismatch".into());
            }
        }
        let authenticated_enforcer = self
            .authenticated_registration_enforcer(&registration, now)
            .await?;
        if fact(&session.0.delegation, "enforcerDid") != Some(authenticated_enforcer.as_str())
            || fact(&session.0.delegation, "enforcerDid")
                != fact(&enforcement_root.0.delegation, "enforcerDid")
            || fact(&session.0.delegation, "nodeAudience") != Some(self.node_did.as_str())
            || fact(&session.0.delegation, "recipientDid") != Some(session.0.delegate.as_str())
        {
            return Err("policy-session-principal-binding-mismatch".into());
        }
        for root_cid in [
            registration.policy_root_cid,
            registration.enforcement_root_cid,
        ] {
            let root = policy_v3_root::Entity::find_by_id(root_cid.clone())
                .one(&self.conn)
                .await?
                .ok_or("policy-root-missing")?;
            validate_persisted_root(&root, &root_cid, &registration.policy_cid, &self.node_did)
                .await?;
            let root_hash = tinycloud_auth::ipld_core::cid::Cid::try_from(root_cid.as_str())
                .map_err(|_| "policy-root-invalid")?;
            let (_, graph_root) = tinycloud
                .load_signed_delegation(root_hash)
                .await
                .map_err(|error| policy_refusal(error, "policy-root-unavailable"))?
                .ok_or("policy-root-graph-missing")?;
            if graph_root.serialized_bytes() != root.authorization_bytes {
                return Err("policy-root-graph-mismatch".into());
            }
            validate_root_liveness(&self.conn, &root, &root_cid, &self.node_did, now, true).await?;
        }
        validate_registered_decrypt_source(&policy, invocation, decrypt_body)?;
        Ok(true)
    }

    /// Walk a policy chain from exact stored Authorization bytes. Every
    /// descendant is checked against its immediate signed parent; only S0 has
    /// a session index row. Database abilities, facts, and edges are checked
    /// as projections and can never substitute for the signed bytes.
    async fn validate_policy_chain(
        &self,
        tinycloud: &crate::TinyCloud,
        start: tinycloud_auth::ipld_core::cid::Cid,
    ) -> Result<(policy_v3_session::Model, Delegation, Value), AuthorizationError> {
        let mut current_cid = start;
        let mut child: Option<Delegation> = None;
        let mut visited = std::collections::HashSet::new();
        for _ in 0..=8 {
            if !visited.insert(stored_cid(current_cid)) {
                return Err("policy-session-cycle".into());
            }
            let Some((row, event)) = tinycloud
                .load_signed_delegation(current_cid)
                .await
                .map_err(|error| policy_refusal(error, "policy-session-invalid"))?
            else {
                return Err("policy-session-parent-missing".into());
            };
            verify_signed_delegation(&event.0.delegation)
                .await
                .map_err(|_| "policy-session-signature-invalid")?;
            self.validate_graph_projection(&row, &event).await?;
            if !is_policy_session(&event.0) {
                return Err("policy-session-protected-fact-missing".into());
            }
            if let Some(child) = child.as_ref() {
                if child.0.delegator != event.0.delegate
                    || !descendant_time_is_narrower(&child.0, &event.0)
                    || !descendant_profile_is_inherited(&child.0, &event.0)
                    || !capabilities_are_contained(&child.0.capabilities, &event.0.capabilities)
                {
                    return Err("policy-session-descendant-invalid".into());
                }
            }
            if event.0.parents.len() == 2 {
                let session_cid = event.content_hash().to_cid(0x55).to_string();
                let index = policy_v3_session::Entity::find_by_id(session_cid.clone())
                    .one(&self.conn)
                    .await?
                    .ok_or("policy-session-index-missing")?;
                if index.state != "admitted"
                    || index.session_cid != session_cid
                    || index.authorization_bytes != event.serialized_bytes()
                    || index.recipient_did != event.0.delegate
                    || fact(&event.0.delegation, "claimJti") != Some(index.claim_jti.as_str())
                    || fact(&event.0.delegation, "claimDigestHex")
                        != Some(index.claim_digest_hex.as_str())
                    || fact(&event.0.delegation, "vpDigestHex")
                        != Some(index.vp_digest_hex.as_str())
                    || event.0.not_before.map(format_time).as_deref()
                        != Some(index.not_before.as_str())
                    || event.0.expiry.map(format_time).as_deref() != Some(index.expires_at.as_str())
                {
                    return Err("policy-session-index-mismatch".into());
                }
                let registration =
                    policy_v3_registration::Entity::find_by_id(index.policy_cid.clone())
                        .one(&self.conn)
                        .await?
                        .ok_or("policy-registration-missing")?;
                let policy = validate_registration_projection(&registration)
                    .map_err(|_| "policy-registration-projection-mismatch")?;
                let proofs = event
                    .0
                    .parents
                    .iter()
                    .copied()
                    .map(stored_cid)
                    .collect::<Vec<_>>();
                if proofs
                    != [
                        registration.policy_root_cid.clone(),
                        registration.enforcement_root_cid.clone(),
                    ]
                    || fact(&event.0.delegation, "policyCid")
                        != Some(registration.policy_cid.as_str())
                {
                    return Err("policy-session-proof-index-mismatch".into());
                }
                self.authorize_roots(&registration, OffsetDateTime::now_utc())
                    .await?;
                for root_cid in event.0.parents.iter().copied() {
                    let Some((_, root)) = tinycloud
                        .load_signed_delegation(root_cid)
                        .await
                        .map_err(|error| policy_refusal(error, "policy-root-invalid"))?
                    else {
                        return Err("policy-root-missing".into());
                    };
                    if !capabilities_are_contained(&event.0.capabilities, &root.0.capabilities) {
                        return Err("policy-session-capability-widening".into());
                    }
                }
                return Ok((index, event, policy));
            }
            if event.0.parents.len() != 1 {
                return Err("policy-session-parent-count-invalid".into());
            }
            child = Some(event);
            current_cid = child.as_ref().unwrap().0.parents[0];
        }
        Err("policy-session-depth-exceeded".into())
    }

    /// Resolve the anti-Sybil caller principal for an already-authorized policy
    /// session (`policy-claim:<claimDigestHex>` when non-empty, else
    /// `recipientDid`), or `None` when `parents` do not cite a policy session.
    pub(crate) async fn session_principal(
        &self,
        tinycloud: &crate::TinyCloud,
        parents: &[tinycloud_auth::ipld_core::cid::Cid],
    ) -> Result<Option<String>, AuthorizationError> {
        if parents.len() != 1 {
            return Ok(None);
        }
        let parent_cid = parents[0];
        let ParentProbe {
            is_root,
            is_session,
            row: probe,
            ..
        } = load_single_parent_probe(&self.conn, parent_cid).await?;
        if is_root {
            return Ok(None);
        }
        let protected = is_session
            || probe
                .as_ref()
                .is_some_and(|r| has_policy_facts(r.facts.as_ref()));
        if !protected {
            let Some(row) = probe else {
                return Ok(None);
            };
            if !may_be_policy_session_delegation(
                tinycloud,
                row.id,
                &row.serialization,
                row.serialization_format,
            ) {
                return Ok(None);
            }
        }
        let (row, _session, _policy) = self.validate_policy_chain(tinycloud, parent_cid).await?;
        if !row.claim_digest_hex.is_empty() {
            Ok(Some(format!("policy-claim:{}", row.claim_digest_hex)))
        } else {
            Ok(Some(row.recipient_did))
        }
    }

    async fn validate_graph_projection(
        &self,
        row: &delegation_model::Model,
        event: &Delegation,
    ) -> Result<(), AuthorizationError> {
        if row.delegator != event.0.delegator
            || row.delegatee != event.0.delegate
            || row.expiry != event.0.expiry
            || row.not_before != event.0.not_before
        {
            return Err("policy-session-row-projection-mismatch".into());
        }
        let expected_fact = match &event.0.delegation {
            TinyCloudDelegation::Ucan(ucan) => {
                ucan.payload().facts.as_ref().and_then(|f| f.first())
            }
            _ => None,
        };
        if row
            .facts
            .as_ref()
            .and_then(|facts| facts.0.get("xyz.tinycloud.policy/session-fact"))
            != expected_fact
        {
            return Err("policy-session-fact-projection-mismatch".into());
        }
        let stored = abilities::Entity::find()
            .filter(abilities::Column::Delegation.eq(row.id))
            .all(&self.conn)
            .await?;
        let mut stored = stored
            .into_iter()
            .map(|ability| {
                canonical_json_value(&serde_json::json!({
                    "resource": ability.resource,
                    "ability": ability.ability,
                    "caveats": ability.caveats,
                }))
            })
            .collect::<Vec<_>>();
        let mut signed = event
            .0
            .capabilities
            .iter()
            .map(|capability| canonical_json_value(&serde_json::to_value(capability).unwrap()))
            .collect::<Vec<_>>();
        stored.sort();
        signed.sort();
        if stored != signed {
            return Err("policy-session-ability-projection-mismatch".into());
        }
        let mut stored_parents = parent_delegations::Entity::find()
            .filter(parent_delegations::Column::Child.eq(row.id))
            .all(&self.conn)
            .await?
            .into_iter()
            .map(|link| link.parent.to_cid(0x55).to_string())
            .collect::<Vec<_>>();
        let mut signed_parents = event
            .0
            .parents
            .iter()
            .copied()
            .map(stored_cid)
            .collect::<Vec<_>>();
        stored_parents.sort();
        signed_parents.sort();
        if stored_parents != signed_parents {
            return Err("policy-session-edge-projection-mismatch".into());
        }
        Ok(())
    }
}

/// A policy root is parentless, so the ordinary graph admits it without
/// checking that its signer may grant what it carries. Require that here: at
/// `at`, the owner must hold every root capability as root authority or
/// through one of its own ordinary delegations, by the same rules as an
/// invocation by the owner (revocation, every chain window, caveat
/// containment). A policy session or root is never owner authority: a
/// recipient could otherwise re-publish what it was shared under a policy of
/// its own that the original owner cannot revoke.
///
/// Candidate delegations are read with `encryption`; one that names or
/// carries a compute binding root profile, or whose serialization cannot be
/// decrypted, is not owner authority.
pub(crate) async fn owner_holds_capabilities_with_encryption<C: ConnectionTrait>(
    conn: &C,
    owner_did: &str,
    capabilities: &[tinycloud_core::util::Capability],
    at: OffsetDateTime,
    encryption: Option<&ColumnEncryption>,
) -> Result<(), AuthorizationError> {
    let rows = delegation_model::Entity::find()
        .filter(
            Condition::any()
                .add(delegation_model::Column::Delegatee.eq(owner_did))
                .add(delegation_model::Column::Delegatee.like(format!("{owner_did}#%"))),
        )
        .filter(
            Condition::any()
                .add(delegation_model::Column::Expiry.is_null())
                .add(delegation_model::Column::Expiry.gt(at)),
        )
        .order_by_with_nulls(
            delegation_model::Column::IssuedAt,
            tinycloud_core::sea_orm::Order::Desc,
            tinycloud_core::sea_orm::sea_query::NullOrdering::Last,
        )
        .limit(MAX_OWNER_AUTHORITY_ROWS)
        .all(conn)
        .await?;
    let non_policy = rows
        .into_iter()
        .filter(|row| {
            !row.facts.as_ref().is_some_and(|facts| {
                facts.0.contains_key("xyz.tinycloud.policy/session-fact")
                    || facts.0.contains_key("xyz.tinycloud.policy/root-profile")
            }) && !delegation_model::stored_row_is_compute_root(
                &row.id,
                row.facts.as_ref(),
                &row.serialization,
                row.serialization_format,
                encryption,
            )
        })
        .collect::<Vec<_>>();
    let candidate_cids = non_policy
        .iter()
        .map(|row| row.id.to_cid(0x55).to_string())
        .collect::<Vec<_>>();
    let compute_roots: std::collections::HashSet<String> = if candidate_cids.is_empty() {
        std::collections::HashSet::new()
    } else {
        tinycloud_core::models::compute_binding_root::Entity::find()
            .select_only()
            .column(tinycloud_core::models::compute_binding_root::Column::RootCid)
            .filter(
                tinycloud_core::models::compute_binding_root::Column::RootCid.is_in(candidate_cids),
            )
            .into_tuple()
            .all(conn)
            .await?
            .into_iter()
            .collect()
    };
    let candidates = non_policy
        .into_iter()
        .filter(|row| !compute_roots.contains(&row.id.to_cid(0x55).to_string()))
        .take(MAX_OWNER_AUTHORITY_CANDIDATES)
        .collect::<Vec<_>>();
    'capabilities: for capability in capabilities {
        let capability = std::slice::from_ref(capability);
        match invocation_model::authorize_holder(conn, owner_did, capability, &[], at).await {
            Ok(()) => continue,
            Err(invocation_model::Error::Db(error)) => return Err(error.into()),
            Err(invocation_model::Error::InvalidInvocation(_)) => {}
        }
        for candidate in &candidates {
            let proof = [candidate.id.to_cid(0x55)];
            match invocation_model::authorize_holder(conn, owner_did, capability, &proof, at).await
            {
                Ok(()) => continue 'capabilities,
                Err(invocation_model::Error::Db(error)) => return Err(error.into()),
                Err(invocation_model::Error::InvalidInvocation(_)) => {}
            }
        }
        return Err("policy-owner-not-authorized".into());
    }
    Ok(())
}

/// [`owner_holds_capabilities_with_encryption`] over a database without
/// column encryption.
#[cfg(test)]
pub(crate) async fn owner_holds_capabilities<C: ConnectionTrait>(
    conn: &C,
    owner_did: &str,
    capabilities: &[tinycloud_core::util::Capability],
    at: OffsetDateTime,
) -> Result<(), AuthorizationError> {
    owner_holds_capabilities_with_encryption(conn, owner_did, capabilities, at, None).await
}

/// The CID a cited proof names a delegation by, in the form the graph and the
/// policy tables store: its multihash under the raw codec. The graph resolves
/// a proof by its multihash alone, so another codec or multibase spelling of
/// the same proof names the same delegation and must match the same rows.
fn stored_cid(cid: tinycloud_auth::ipld_core::cid::Cid) -> String {
    tinycloud_core::hash::Hash::from(cid)
        .to_cid(0x55)
        .to_string()
}

/// Expiry of a newly minted policy session: the holder's requested expiry
/// (or the legacy 60 seconds) capped by every authority it derives from.
fn session_expiry(
    now: OffsetDateTime,
    requested: Option<&str>,
    root_expires_at: &str,
    policy_expires_at: Option<&str>,
    account_expires_at: Option<OffsetDateTime>,
) -> Result<OffsetDateTime, (Status, String)> {
    let invalid = || (Status::BadRequest, "session-expiry-invalid".to_owned());
    let mut expires = match requested {
        None => now + Duration::seconds(MAX_SESSION_TTL_SECONDS),
        Some(value) => {
            let requested = parse_time(value).map_err(|_| invalid())?;
            if format_time(requested) != value || requested <= now {
                return Err(invalid());
            }
            requested
        }
    };
    // Core requires every delegation to sit inside its parents' windows, so a
    // session ends strictly before the roots it is proven by.
    let root = parse_time(root_expires_at)
        .map_err(|_| (Status::Forbidden, "policy-root-expiry-invalid".to_owned()))?;
    expires = expires.min(root - Duration::seconds(1));
    if let Some(policy) = policy_expires_at {
        let policy = parse_time(policy)
            .map_err(|_| (Status::Forbidden, "policy-time-invalid".to_owned()))?;
        expires = expires.min(policy);
    }
    if let Some(account) = account_expires_at {
        expires = expires.min(account);
    }
    Ok(expires)
}

fn capabilities_are_contained(
    child: &[tinycloud_core::util::Capability],
    parent: &[tinycloud_core::util::Capability],
) -> bool {
    child.iter().all(|candidate| {
        parent.iter().any(|ceiling| {
            candidate.resource.extends(&ceiling.resource)
                && tinycloud_core::policy_capability::ability_matches(
                    ceiling.ability.as_ref().as_ref(),
                    candidate.ability.as_ref().as_ref(),
                )
                // A copied selector is not authority for a descendant of an
                // exact resource, even if the caveat itself is unchanged.
                && ceiling.caveats.0.values().all(|value| {
                    value.get("type").and_then(Value::as_str)
                        != Some("xyz.tinycloud.resource/selector")
                        || value.get("kind").and_then(Value::as_str) != Some("exact")
                        || candidate.resource == ceiling.resource
                })
                && tinycloud_core::policy_capability::selector_caveats_contain(
                    &ceiling.caveats.0,
                    &candidate.caveats.0,
                )
                .unwrap_or(candidate.caveats == ceiling.caveats)
        })
    })
}

fn validate_registered_decrypt_source(
    policy: &Value,
    invocation: &InvocationInfo,
    body: Option<&Value>,
) -> Result<(), &'static str> {
    use subtle::ConstantTimeEq;
    const MISMATCH: &str = "policy-decrypt-content-source-mismatch";
    let mut decrypts = invocation
        .capabilities
        .iter()
        .filter(|capability| {
            capability.ability.as_ref().as_ref()
                == tinycloud_core::encryption_network::DECRYPT_ACTION
        })
        .peekable();
    if decrypts.peek().is_none() {
        return Ok(());
    }
    // `policy` comes from the validated registration bytes, never request
    // facts or caller-supplied contentSource metadata.
    let source = policy.get("contentSource").ok_or(MISMATCH)?;
    let body = body.ok_or(MISMATCH)?;
    let network = source
        .get("encryptionNetwork")
        .and_then(Value::as_str)
        .ok_or(MISMATCH)?;
    let key_path = source.get("encryptionKeyPath").and_then(Value::as_str);
    for capability in decrypts {
        let resource = capability.resource.to_string();
        let matches_source = match key_path {
            Some(path) => {
                resource
                    .strip_prefix(network)
                    .and_then(|suffix| suffix.strip_prefix('/'))
                    == Some(path)
            }
            None => resource == network,
        };
        if !matches_source {
            return Err(MISMATCH);
        }
    }
    // Network equality also binds the owner DID; a delegated policy owner
    // need not be the owner of the source's encryption network.
    if body.get("networkId").and_then(Value::as_str) != Some(network)
        || body.get("keyPath").and_then(Value::as_str) != key_path
    {
        return Err(MISMATCH);
    }
    // Path-scoped shares bind raw wrapped bytes and always require a digest.
    // Legacy immutable sources use the signed wire digest when present; older
    // digest-less policies retain their prior readable behavior.
    let immutable = source.get("mode").and_then(Value::as_str) == Some("immutable");
    if key_path.is_some() || immutable {
        if body.get("keyVersion").and_then(Value::as_u64)
            != source.get("keyVersion").and_then(Value::as_u64)
        {
            return Err(MISMATCH);
        }
        if let Some(digest) = source
            .get("encryptedSymmetricKeyDigestHex")
            .and_then(Value::as_str)
        {
            let mut expected = [0_u8; 32];
            hex::decode_to_slice(digest, &mut expected).map_err(|_| MISMATCH)?;
            let actual = if key_path.is_some() {
                let wrapped = base64::decode(
                    body.get("encryptedSymmetricKey")
                        .and_then(Value::as_str)
                        .ok_or(MISMATCH)?,
                )
                .map_err(|_| MISMATCH)?;
                Sha256::digest(&wrapped)
            } else {
                let wrapped = body.get("encryptedSymmetricKey").ok_or(MISMATCH)?;
                if !wrapped.is_string() {
                    return Err(MISMATCH);
                }
                Sha256::digest(canonical_json_value(wrapped))
            };
            if !bool::from(actual[..].ct_eq(&expected)) {
                return Err(MISMATCH);
            }
        } else if key_path.is_some() {
            return Err(MISMATCH);
        }
    }
    Ok(())
}

async fn validate_persisted_root(
    root: &policy_v3_root::Model,
    root_cid: &str,
    policy_cid: &str,
    node_did: &str,
) -> Result<(), &'static str> {
    let event = persisted_root_projection(root, root_cid, policy_cid, node_did)?;
    verify_signed_delegation(&event.0.delegation)
        .await
        .map_err(|_| "policy-root-signature-invalid")?;
    for space in event.0.spaces() {
        tinycloud_core::request_telemetry::observe_space(space);
    }
    Ok(())
}

/// [`validate_persisted_root`] for a root whose signature was verified before
/// the caller's transaction (TC-2986): everything but the signature, which
/// `root_cid` binds to those same bytes, plus the time window.
fn validate_verified_persisted_root(
    root: &policy_v3_root::Model,
    root_cid: &str,
    policy_cid: &str,
    node_did: &str,
) -> Result<(), &'static str> {
    let event = persisted_root_projection(root, root_cid, policy_cid, node_did)?;
    let TinyCloudDelegation::Ucan(ucan) = &event.0.delegation else {
        return Err("policy-root-signature-invalid");
    };
    ucan.payload()
        .validate_time(None)
        .map_err(|_| "policy-root-signature-invalid")?;
    for space in event.0.spaces() {
        tinycloud_core::request_telemetry::observe_space(space);
    }
    Ok(())
}

/// The stored root, checked against its CID, policy, node and role.
fn persisted_root_projection(
    root: &policy_v3_root::Model,
    root_cid: &str,
    policy_cid: &str,
    node_did: &str,
) -> Result<tinycloud_core::events::Delegation, &'static str> {
    let encoded =
        std::str::from_utf8(&root.authorization_bytes).map_err(|_| "policy-root-invalid")?;
    let event = decode_delegation(encoded).map_err(|_| "policy-root-invalid")?;
    if event.serialized_bytes() != root.authorization_bytes.as_slice()
        || event.content_hash().to_cid(0x55).to_string() != root_cid
        || !event.0.parents.is_empty()
        || fact(&event.0.delegation, "policyCid") != Some(policy_cid)
        || fact(&event.0.delegation, "nodeAudience") != Some(node_did)
    {
        return Err("policy-root-projection-mismatch");
    }
    if !is_policy_root(&event.0.delegation) {
        return Err("policy-root-fact-schema-invalid");
    }
    let expected_role = match root.role.as_str() {
        "policy-authority" | "policy-enforcement" => root.role.as_str(),
        _ => return Err("policy-root-role-invalid"),
    };
    if fact(&event.0.delegation, "role") != Some(expected_role) {
        return Err("policy-root-role-invalid");
    }
    Ok(event)
}

/// Observe only content-addressed root bytes already authenticated by durable
/// node status/revocation state. Never substitute the root CID or ownerDid.
fn observe_stored_root_target(root: &policy_v3_root::Model, root_cid: &str) {
    let Some(context) = tinycloud_core::request_telemetry::current() else {
        return;
    };
    let Ok(encoded) = std::str::from_utf8(&root.authorization_bytes) else {
        return;
    };
    let Ok(event) = decode_delegation(encoded) else {
        return;
    };
    if event.content_hash().to_cid(0x55).to_string() == root_cid {
        for space in event.0.spaces() {
            context.observe_space(space);
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterRequest {
    pub policy_cid: String,
    pub policy: Value,
    pub policy_root: String,
    pub enforcement_root: String,
    pub content_source_digest_hex: String,
    pub native_projection_hash_hex: String,
    pub attested_enforcer_binding: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterResponse {
    pub policy_cid: String,
    pub policy_root_cid: String,
    pub enforcement_root_cid: String,
}

/// The body of `POST /policy/v3/deliveries/authorize`. The node reads the
/// share record from the short link in `shareUrl`; the link's fragment holds
/// the key, so this type has no `Debug` output that includes it.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeliveryAuthorizationRequest {
    pub share_url: String,
    pub recipient_email: String,
    pub document_name: String,
    pub jti: String,
    pub expires_at: String,
    pub request_body_digest: String,
}

impl std::fmt::Debug for DeliveryAuthorizationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeliveryAuthorizationRequest(..)")
    }
}

/// The delivery authorization body as a data guard. Rocket's `Json` guard
/// logs the whole request body when parsing fails, and this body holds a link
/// with its key; this guard reads and parses the same JSON with the same
/// statuses (413, 422, 400) and a failure value that carries nothing.
pub struct DeliveryBody(pub DeliveryAuthorizationRequest);

/// Why [`DeliveryBody`] refused a body. Fieldless: Rocket prints this value.
#[derive(Debug)]
pub struct DeliveryBodyRejected;

/// A delivery authorization refusal: the status and the fixed code, and for a
/// rate-limit refusal the seconds to wait as `Retry-After`.
pub struct DeliveryFailure {
    status: Status,
    body: String,
    retry_after: Option<u64>,
}

impl<'r> rocket::response::Responder<'r, 'static> for DeliveryFailure {
    fn respond_to(self, request: &'r rocket::Request<'_>) -> rocket::response::Result<'static> {
        let mut response = (self.status, self.body).respond_to(request)?;
        if let Some(seconds) = self.retry_after {
            response.set_header(rocket::http::Header::new(
                "Retry-After",
                seconds.to_string(),
            ));
        }
        Ok(response)
    }
}

#[rocket::async_trait]
impl<'r> rocket::data::FromData<'r> for DeliveryBody {
    type Error = DeliveryBodyRejected;

    async fn from_data(
        req: &'r rocket::Request<'_>,
        data: rocket::Data<'r>,
    ) -> rocket::data::Outcome<'r, Self> {
        use rocket::outcome::Outcome;
        let limit = req
            .limits()
            .get("json")
            .unwrap_or(rocket::data::Limits::JSON);
        let text = match data.open(limit).into_string().await {
            Ok(text) if text.is_complete() => text.into_inner(),
            Ok(_) => return Outcome::Error((Status::PayloadTooLarge, DeliveryBodyRejected)),
            Err(_) => return Outcome::Error((Status::BadRequest, DeliveryBodyRejected)),
        };
        match serde_json::from_str::<DeliveryAuthorizationRequest>(&text) {
            Ok(request) => Outcome::Success(Self(request)),
            Err(error) if error.classify() == serde_json::error::Category::Data => {
                Outcome::Error((Status::UnprocessableEntity, DeliveryBodyRejected))
            }
            Err(_) => Outcome::Error((Status::BadRequest, DeliveryBodyRejected)),
        }
    }
}

fn delivery_request_digest(request: &DeliveryAuthorizationRequest) -> Result<String, ()> {
    let mut value = serde_json::to_value(request).map_err(|_| ())?;
    value.as_object_mut().ok_or(())?.remove("requestBodyDigest");
    Ok(encode_config(
        Sha256::digest(canonical_json_value(&value)),
        URL_SAFE_NO_PAD,
    ))
}

fn delivery_replay_request_matches(
    existing: &share_invitation_authorization_jti::Model,
    request: &DeliveryAuthorizationRequest,
    sender_key_did: &str,
) -> bool {
    existing.binding_json.get("version").and_then(Value::as_u64) == Some(3)
        && existing
            .binding_json
            .get("requestBodyDigest")
            .and_then(Value::as_str)
            == Some(request.request_body_digest.as_str())
        && existing
            .binding_json
            .get("senderKeyDid")
            .and_then(Value::as_str)
            == Some(sender_key_did)
}

fn delivery_email(value: &str) -> Option<String> {
    let (local, domain) = value.rsplit_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || value.len() > 254
        || value.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f)
        || !domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        return None;
    }
    Some(format!(
        "{}@{}",
        local.to_ascii_lowercase(),
        domain.to_ascii_lowercase()
    ))
}

/// A canonical recipient domain as the SDK writes it into an `emailDomain`
/// matcher: two or more lowercase ASCII DNS labels, no IP literal.
fn is_canonical_delivery_domain(value: &str) -> bool {
    let labels = value.split('.').collect::<Vec<_>>();
    value.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        && !labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The delivery request's `expiresAt`: exactly `YYYY-MM-DDTHH:mm:ss.SSSZ`
/// (UTC, three fractional digits; the string is signed into the admission and
/// echoed as sent, so one instant has one spelling), after `now` and at most
/// five minutes after it. The window applies to the parsed instant.
fn delivery_request_expiry(expires_at: &str, now: OffsetDateTime) -> Option<OffsetDateTime> {
    let expires = utc_millis(expires_at)?;
    (expires > now && expires <= now + Duration::minutes(5)).then_some(expires)
}

fn v3_registration_is_live(
    registration: &policy_v3_registration::Model,
    now: OffsetDateTime,
) -> bool {
    parse_time(&registration.expires_at)
        .is_ok_and(|expires| format_time(expires) == registration.expires_at && expires > now)
}

type V3DeliveryProjection<'a> = (&'a serde_json::Map<String, Value>, &'a str, Vec<String>);

fn v3_envelope_delivery_projection<'a>(
    envelope: &'a Value,
    registration: &policy_v3_registration::Model,
    delivery: &DeliveryRuntime,
    request: &DeliveryAuthorizationRequest,
) -> Result<V3DeliveryProjection<'a>, ()> {
    let object = envelope.as_object().ok_or(())?;
    let signature = object
        .get("signature")
        .and_then(Value::as_object)
        .ok_or(())?;
    if signature.len() != 3
        || signature.get("algorithm").and_then(Value::as_str) != Some("Ed25519")
        || signature.get("signerDid").and_then(Value::as_str)
            != Some(registration.owner_did.as_str())
    {
        return Err(());
    }
    let signature_bytes = signature
        .get("value")
        .and_then(Value::as_str)
        .and_then(|value| decode_config(value, URL_SAFE_NO_PAD).ok())
        .ok_or(())?;
    let mut unsigned = envelope.clone();
    unsigned.as_object_mut().ok_or(())?.remove("signature");
    let mut signing_bytes = b"xyz.tinycloud.share/envelope/v3\0".to_vec();
    signing_bytes.extend_from_slice(&canonical_json_value(&unsigned));
    verify_detached_ed25519(
        &registration.owner_did,
        &Sha256::digest(signing_bytes),
        &signature_bytes,
    )
    .map_err(|_| ())?;

    let policy = object.get("policy").ok_or(())?;
    if object.get("version").and_then(Value::as_u64) != Some(3)
        || canonical_json_value(policy) != registration.policy_bytes
        || object.get("policyCid").and_then(Value::as_str) != Some(registration.policy_cid.as_str())
        || object
            .get("policyRoot")
            .and_then(Value::as_object)
            .and_then(|root| root.get("cid"))
            .and_then(Value::as_str)
            != Some(registration.policy_root_cid.as_str())
        || object
            .get("enforcementRoot")
            .and_then(Value::as_object)
            .and_then(|root| root.get("cid"))
            .and_then(Value::as_str)
            != Some(registration.enforcement_root_cid.as_str())
        || object.get("contentSourceDigestHex").and_then(Value::as_str)
            != Some(registration.content_source_digest_hex.as_str())
        || object.get("contentSource") != policy.get("contentSource")
        || object.get("expiry").and_then(Value::as_str) != Some(registration.expires_at.as_str())
    {
        return Err(());
    }
    let target = object.get("target").and_then(Value::as_object).ok_or(())?;
    let binding = object
        .get("attestedEnforcerBinding")
        .and_then(Value::as_object)
        .ok_or(())?;
    let registered_binding: Value =
        serde_json::from_slice(&registration.attested_enforcer_binding_bytes).map_err(|_| ())?;
    let node_audience = binding
        .get("nodeAudience")
        .and_then(Value::as_str)
        .ok_or(())?;
    if target.get("origin").and_then(Value::as_str) != Some(delivery.target_origin.as_str())
        || target.get("nodeAudience").and_then(Value::as_str) != Some(node_audience)
        || object.get("attestedEnforcerBinding") != Some(&registered_binding)
    {
        return Err(());
    }
    let matcher = object
        .get("recipientMatcher")
        .and_then(Value::as_object)
        .ok_or(())?;
    let recipient = delivery_email(&request.recipient_email).ok_or(())?;
    let matcher_value = matcher.get("value").and_then(Value::as_str);
    // `deliveryEmail` is optional. When the owner pinned one, only that
    // address can be emailed.
    let pinned = object.get("deliveryEmail");
    let admitted = match matcher.get("kind").and_then(Value::as_str) {
        // Exact-email shares keep the 1.17.2 contract: the request names the
        // matched mailbox (compared canonically) and a pinned address exactly,
        // so a mixed-case local part still works.
        Some("exactEmail") => {
            matcher_value.and_then(delivery_email).as_deref() == Some(recipient.as_str())
                && pinned
                    .is_none_or(|pinned| pinned.as_str() == Some(request.recipient_email.as_str()))
        }
        // One domain share may be emailed to any number of mailboxes at
        // exactly that domain (no subdomains). The issuer lowercases domain
        // mailboxes, so the request must already be canonical; the Node names
        // each address in its signed admission.
        Some("emailDomain") => matcher_value.is_some_and(|domain| {
            is_canonical_delivery_domain(domain)
                && recipient == request.recipient_email
                && recipient.rsplit_once('@').map(|(_, at)| at) == Some(domain)
                && pinned.is_none_or(|pinned| pinned.as_str() == Some(recipient.as_str()))
        }),
        _ => false,
    };
    if matcher.len() != 2 || !admitted {
        return Err(());
    }
    let display_name = object
        .get("display")
        .and_then(Value::as_object)
        .and_then(|display| display.get("filename"))
        .and_then(Value::as_str)
        .ok_or(())?;
    if display_name != request.document_name {
        return Err(());
    }
    let actions = object
        .get("actions")
        .and_then(Value::as_array)
        .ok_or(())?
        .iter()
        .map(|value| value.as_str().map(ToOwned::to_owned).ok_or(()))
        .collect::<Result<Vec<_>, _>>()?;
    if actions.is_empty() {
        return Err(());
    }
    Ok((object, display_name, actions))
}

/// What a v3 delivery may email: a share that grants read under the
/// OpenCredentials email credential. A domain share can reach many mailboxes,
/// so only the owner key that signed its policy may ask, and only when the
/// policy requires the domain-proof profile.
fn v3_delivery_terms_allowed(
    envelope: &serde_json::Map<String, Value>,
    actions: &[String],
    sender_key_did: &str,
    owner_did: &str,
) -> bool {
    let requirement = envelope
        .get("policy")
        .and_then(|policy| policy.get("credentialRequirement"));
    let identifier = |field: &str| {
        requirement
            .and_then(|requirement| requirement.get(field))
            .and_then(|value| value.get("id"))
            .and_then(Value::as_str)
    };
    let domain_share = envelope
        .get("recipientMatcher")
        .and_then(|matcher| matcher.get("kind"))
        .and_then(Value::as_str)
        == Some("emailDomain");
    actions.iter().any(|action| action == "read")
        && identifier("credentialType") == Some("opencredentials.email/v1")
        && (!domain_share
            || (sender_key_did == owner_did
                && identifier("profile") == Some(EMAIL_DOMAIN_PROOF_PROFILE)))
}

fn normal_invocation_allows_v3_delivery(
    invocation: &InvocationInfo,
    envelope: &serde_json::Map<String, Value>,
) -> bool {
    let Some(resource) = envelope
        .get("contentSource")
        .and_then(Value::as_object)
        .and_then(|source| source.get("kvResource"))
        .and_then(Value::as_str)
    else {
        return false;
    };
    invocation.capabilities.len() == 1
        && invocation.capabilities.iter().any(|capability| {
            capability.resource.to_string() == resource
                && matches!(
                    capability.ability.as_ref().as_ref(),
                    "tinycloud.kv/get" | "tinycloud.kv/metadata"
                )
        })
}

struct DeliveryAuthorizationReceipt {
    value: Value,
    authorization_digest: String,
}

/// What a delivery receipt is built from besides the request: the link's `c`
/// is the admission's `envelopeRef`, and `request.share_url` is the admission's
/// `returnLink`, byte for byte.
struct DeliveryReceiptSource<'a> {
    request: &'a DeliveryAuthorizationRequest,
    registration: &'a policy_v3_registration::Model,
    envelope_ref: &'a str,
    resource: &'a str,
    credential_type: &'a str,
    sender_key_did: &'a str,
    audience: &'a str,
}

/// The delivery admission v1 before it is signed: the same fields as v0.
fn delivery_admission_value(source: &DeliveryReceiptSource<'_>, issued_at: &str) -> Value {
    serde_json::json!({
        "schema": DELIVERY_ADMISSION_SCHEMA,
        "policyId": source.registration.policy_cid,
        "ownerDid": source.registration.owner_did,
        "recipient": source.request.recipient_email,
        "resource": source.resource,
        "actions": ["tinycloud.kv/get"],
        "credentialType": source.credential_type,
        "returnLink": source.request.share_url,
        "envelopeRef": source.envelope_ref,
        "label": source.request.document_name,
        "shareExpiresAt": source.registration.expires_at,
        "senderKeyDid": source.sender_key_did,
        "audience": source.audience,
        "issuedAt": issued_at,
        "expiresAt": source.request.expires_at,
        "nonce": source.request.jti,
    })
}

/// Sign the admission: Ed25519 over `SHA-256(domain ‖ JCS(admission))`, then
/// attach the detached signature object.
fn sign_delivery_admission(
    admission: &mut Value,
    signer: &tinycloud_core::libp2p::identity::Keypair,
    signer_did: &str,
) -> Result<(), (Status, String)> {
    let mut signed = DELIVERY_ADMISSION_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical_json_value(admission));
    let signature = signer
        .sign(&Sha256::digest(signed))
        .map_err(|error| (Status::InternalServerError, error.to_string()))?;
    admission["signature"] = serde_json::json!({
        "suite": "eddsa-ed25519-sha256-jcs-v1",
        "signerDid": signer_did,
        "value": encode_config(signature, URL_SAFE_NO_PAD),
    });
    Ok(())
}

fn build_delivery_authorization_receipt(
    source: &DeliveryReceiptSource<'_>,
    issued_at: &str,
    signer: &tinycloud_core::libp2p::identity::Keypair,
    signer_did: &str,
) -> Result<DeliveryAuthorizationReceipt, (Status, String)> {
    let invitation_request = serde_json::json!({
        "schema": INVITATION_REQUEST_SCHEMA,
        "policyId": source.registration.policy_cid,
        "recipient": source.request.recipient_email,
        "resource": source.resource,
        "credentialType": source.credential_type,
        "returnLink": source.request.share_url,
        "envelopeRef": source.envelope_ref,
        "label": source.request.document_name,
        "shareExpiresAt": source.registration.expires_at,
        "audience": source.audience,
        "issuedAt": issued_at,
        "expiresAt": source.request.expires_at,
        "nonce": source.request.jti,
    });
    let mut admission = delivery_admission_value(source, issued_at);
    let authorization_digest = encode_config(
        Sha256::digest(canonical_json_value(&admission)),
        URL_SAFE_NO_PAD,
    );
    sign_delivery_admission(&mut admission, signer, signer_did)?;
    Ok(DeliveryAuthorizationReceipt {
        value: serde_json::json!({
            "request": invitation_request,
            "admission": admission,
        }),
        authorization_digest,
    })
}

#[post("/policy/v3/deliveries/authorize", format = "json", data = "<request>")]
pub async fn authorize_delivery(
    request: DeliveryBody,
    runtime: &State<PolicyV3Runtime>,
    tinycloud: &State<crate::TinyCloud>,
    invocation: AuthHeaderGetter<InvocationInfo>,
) -> Result<Json<Value>, DeliveryFailure> {
    let mut retry_after = None;
    authorize_delivery_inner(request, runtime, tinycloud, invocation, &mut retry_after)
        .await
        .map_err(|(status, body)| DeliveryFailure {
            status,
            body,
            retry_after,
        })
}

/// Log the check that refused a delivery authorization and return the answer
/// unchanged. The line holds a fixed reason name and the status and nothing
/// else: never a link, key, address, DID, identifier or error text.
fn refuse(reason: &'static str, status: Status, body: &str) -> (Status, String) {
    tracing::warn!(
        error_class = "delivery_refused",
        reason,
        status = status.code,
        "delivery authorization refused"
    );
    (status, body.to_owned())
}

/// As [`refuse`] for a storage failure, whose answer carries the error's own
/// text (unchanged) while the log line does not.
fn refuse_db(reason: &'static str, error: impl std::fmt::Display) -> (Status, String) {
    let (status, body) = db_error(error);
    refuse(reason, status, &body)
}

async fn authorize_delivery_inner(
    request: DeliveryBody,
    runtime: &PolicyV3Runtime,
    tinycloud: &crate::TinyCloud,
    invocation: AuthHeaderGetter<InvocationInfo>,
    retry_after: &mut Option<u64>,
) -> Result<Json<Value>, (Status, String)> {
    let delivery = runtime.delivery.as_ref().ok_or_else(|| {
        refuse(
            "runtime_delivery_none",
            Status::ServiceUnavailable,
            "delivery-unavailable",
        )
    })?;
    invocation_model::verify_and_authorize(
        &runtime.conn,
        &invocation.0 .0,
        OffsetDateTime::now_utc(),
    )
    .await
    .map_err(|error| match error {
        invocation_model::Error::Db(error) => authorization_failure(error.into()),
        invocation_model::Error::InvalidInvocation(_) => refuse(
            "invocation_unauthorized",
            Status::Unauthorized,
            "delivery-authorization-invalid",
        ),
    })?;
    // The same policy gate as `/invoke`: a registered root never authorizes,
    // and a policy session holds every condition of its policy.
    let invocation_refused = |error: AuthorizationError| {
        if error.is::<tinycloud_core::sea_orm::DbErr>() {
            authorization_failure(error)
        } else {
            refuse(
                "policy_invocation_refused",
                Status::Forbidden,
                "delivery-authorization-invalid",
            )
        }
    };
    let session_policy_cid = if runtime
        .authorize_invocation(tinycloud, &invocation.0 .0, None, OffsetDateTime::now_utc())
        .await
        .map_err(invocation_refused)?
    {
        let (_, session) = tinycloud
            .load_signed_delegation(invocation.0 .0.parents[0])
            .await
            .map_err(invocation_refused)?
            .ok_or_else(|| invocation_refused("policy-session-invalid".into()))?;
        Some(
            fact(&session.0.delegation, "policyCid")
                .ok_or_else(|| invocation_refused("policy-session-invalid".into()))?
                .to_owned(),
        )
    } else {
        None
    };
    let request = request.0;
    let invalid =
        |reason: &'static str| refuse(reason, Status::BadRequest, "delivery-authorization-invalid");
    if delivery_request_digest(&request).as_deref() != Ok(request.request_body_digest.as_str()) {
        return Err(invalid("request_digest_mismatch"));
    }
    if decode_config(&request.jti, URL_SAFE_NO_PAD)
        .ok()
        .is_none_or(|value| value.len() != 16)
    {
        return Err(invalid("jti_length"));
    }
    // Only the short `v=4` form on the share path, at the configured share
    // origin. The link is never logged or echoed from here on.
    let link = ShortLink::parse(&request.share_url, &delivery.return_origin)
        .ok_or_else(|| invalid("share_url_not_short_form"))?;
    let sender_key_did = invocation.0 .0.invoker.as_str();
    let replay = share_invitation_authorization_jti::Entity::find_by_id(request.jti.clone())
        .one(&runtime.conn)
        .await
        .map_err(|error| refuse_db("db_error_jti_lookup", error))?;
    if replay.as_ref().is_some_and(|existing| {
        !delivery_replay_request_matches(existing, &request, sender_key_did)
    }) {
        return Err(refuse(
            "replay_request_mismatch",
            Status::Conflict,
            "delivery-authorization-replayed",
        ));
    }
    // The request's own `expiresAt` is checked before anything costs a token
    // or a fetch: a malformed, expired or too distant value is refused here.
    delivery_request_expiry(&request.expires_at, OffsetDateTime::now_utc())
        .ok_or_else(|| invalid("expiry_invalid"))?;
    // The links API limits reads per client address and the node reads from
    // one: a request that reaches the fetch first passes the per-invoker and
    // node-wide limits. Nothing was fetched, opened or stored for a request
    // refused here, and the answer names neither the invoker nor the link.
    if let Err(refused) = runtime
        .fetch_limiter
        .check(sender_key_did, std::time::Instant::now())
    {
        *retry_after = Some(refused.retry_after_secs);
        // Reported by the limiter's own aggregated line (one per scope per
        // minute); a line per refused request would be an unbounded flood.
        return Err((Status::TooManyRequests, "delivery-rate-limited".to_owned()));
    }
    // One read of the record, no retries, no other source. The API's 404 and
    // every outage have their own answers; everything else about the record
    // is the sender's.
    let fetched = delivery
        .links
        .fetch(link.id())
        .await
        .map_err(|error| match error {
            LinkFetchError::NotFound => refuse(
                "links_not_found",
                Status::NotFound,
                "delivery-link-unavailable",
            ),
            LinkFetchError::Unavailable => refuse(
                "links_unavailable",
                Status::ServiceUnavailable,
                "delivery-links-unavailable",
            ),
            LinkFetchError::RecordHeaderInvalid => invalid("links_record_header_invalid"),
        })?;
    let now = OffsetDateTime::now_utc();
    let opened =
        open_link_record(&link, &fetched, now).map_err(|_| invalid("record_open_failed"))?;
    // The envelope is the plaintext of the record, in its canonical form.
    let envelope_value: Value =
        serde_json::from_slice(&opened.plaintext).map_err(|_| invalid("envelope_not_json"))?;
    if canonical_json_value(&envelope_value) != opened.plaintext {
        return Err(invalid("envelope_not_canonical"));
    }
    let policy_cid = envelope_value
        .get("policyCid")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("policy_cid_missing"))?;
    let registration = policy_v3_registration::Entity::find_by_id(policy_cid.to_owned())
        .one(&runtime.conn)
        .await
        .map_err(|error| refuse_db("db_error_registration", error))?
        .ok_or_else(|| {
            refuse(
                "registration_not_found",
                Status::NotFound,
                "delivery-authorization-invalid",
            )
        })?;
    // A policy session delivers only a share under its own policy.
    if session_policy_cid.is_some_and(|cid| cid != registration.policy_cid) {
        return Err(refuse(
            "policy_session_other_policy",
            Status::Forbidden,
            "delivery-authorization-invalid",
        ));
    }
    // The link cannot outlive the share, and one key issued the record, signed
    // the envelope and owns the registration.
    let share_expires = parse_time(&registration.expires_at).map_err(|_| {
        refuse(
            "registration_expiry_unparsable",
            Status::Forbidden,
            "delivery-authorization-invalid",
        )
    })?;
    opened
        .within_share_expiry(share_expires)
        .map_err(|_| invalid("share_expiry"))?;
    opened
        .bind_issuer(
            envelope_value
                .pointer("/signature/signerDid")
                .and_then(Value::as_str),
            &registration.owner_did,
        )
        .map_err(|_| invalid("issuer_binding"))?;
    let forbidden =
        |reason: &'static str| refuse(reason, Status::Forbidden, "delivery-authorization-invalid");
    if !v3_registration_is_live(&registration, now) {
        return Err(forbidden("registration_not_live"));
    }
    let (envelope, _, actions) =
        v3_envelope_delivery_projection(&envelope_value, &registration, delivery, &request)
            .map_err(|_| forbidden("envelope_projection_failed"))?;
    if !normal_invocation_allows_v3_delivery(&invocation.0 .0, envelope) {
        return Err(refuse(
            "invocation_not_allowed",
            Status::Unauthorized,
            "delivery-authorization-invalid",
        ));
    }
    for cid in [
        &registration.policy_root_cid,
        &registration.enforcement_root_cid,
    ] {
        let root = policy_v3_root::Entity::find_by_id(cid.to_owned())
            .one(&runtime.conn)
            .await
            .map_err(|error| refuse_db("db_error_root", error))?
            .ok_or_else(|| forbidden("root_missing"))?;
        validate_root_liveness(&runtime.conn, &root, cid, &runtime.node_did, now, true)
            .await
            .map_err(|error| {
                if error.is::<tinycloud_core::sea_orm::DbErr>() {
                    authorization_failure(error)
                } else {
                    forbidden("root_not_live")
                }
            })?;
    }
    let resource = envelope
        .get("contentSource")
        .and_then(Value::as_object)
        .and_then(|value| value.get("kvResource"))
        .and_then(Value::as_str)
        .ok_or_else(|| forbidden("content_resource_missing"))?;
    let policy = envelope
        .get("policy")
        .and_then(Value::as_object)
        .ok_or_else(|| forbidden("policy_missing"))?;
    let share_expires_at = envelope
        .get("expiry")
        .and_then(Value::as_str)
        .ok_or_else(|| forbidden("envelope_expiry_missing"))?;
    let credential_type = policy
        .get("credentialRequirement")
        .and_then(Value::as_object)
        .and_then(|requirement| requirement.get("credentialType"))
        .and_then(Value::as_object)
        .and_then(|credential_type| credential_type.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| forbidden("credential_type_missing"))?;
    if !v3_delivery_terms_allowed(envelope, &actions, sender_key_did, &registration.owner_did) {
        return Err(forbidden("delivery_terms_not_allowed"));
    }
    if share_expires_at != registration.expires_at {
        return Err(forbidden("envelope_expiry_mismatch"));
    }
    // Digests and ids only: no link, no key, no recipient.
    let binding_json = serde_json::json!({
        "version": 3,
        "policyCid": policy_cid,
        "shareCid": link.cid(),
        "policyId": registration.policy_cid,
        "requestBodyDigest": request.request_body_digest,
        "senderKeyDid": sender_key_did,
    });
    let signer = runtime.signer.node_keypair();
    let source = DeliveryReceiptSource {
        request: &request,
        registration: &registration,
        envelope_ref: link.cid(),
        resource,
        credential_type,
        sender_key_did,
        audience: &delivery.invitation_origin,
    };
    let replayed =
        |reason: &'static str| refuse(reason, Status::Conflict, "delivery-authorization-replayed");
    let signing_failed =
        |(status, body): (Status, String)| refuse("receipt_signing_failed", status, &body);
    let _writer = match &runtime.sqlite_writer_lock {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let replay = match replay {
        Some(existing) => Some(existing),
        None => share_invitation_authorization_jti::Entity::find_by_id(request.jti.clone())
            .one(&runtime.conn)
            .await
            .map_err(|error| refuse_db("db_error_jti_relookup", error))?,
    };
    if let Some(existing) = replay {
        if !delivery_replay_request_matches(&existing, &request, sender_key_did)
            || existing.binding_json != binding_json
            || existing.expires_at != request.expires_at
            || existing.consumed_at.is_none()
            || !parse_time(&existing.issued_at)
                .is_ok_and(|issued_at| format_time(issued_at) == existing.issued_at)
        {
            return Err(replayed("replay_binding_mismatch"));
        }
        let receipt = build_delivery_authorization_receipt(
            &source,
            &existing.issued_at,
            &signer,
            &runtime.node_did,
        )
        .map_err(signing_failed)?;
        if receipt.authorization_digest != existing.authorization_digest {
            return Err(replayed("replay_digest_mismatch"));
        }
        return Ok(Json(receipt.value));
    }

    let issued_at = format_time(now);
    let receipt =
        build_delivery_authorization_receipt(&source, &issued_at, &signer, &runtime.node_did)
            .map_err(signing_failed)?;
    let insert = share_invitation_authorization_jti::ActiveModel {
        jti: Set(request.jti.clone()),
        authorization_digest: Set(receipt.authorization_digest.clone()),
        binding_json: Set(binding_json.clone()),
        issued_at: Set(issued_at),
        expires_at: Set(request.expires_at.clone()),
        consumed_at: Set(Some(format_time(now))),
    }
    .insert(&runtime.conn)
    .await;
    if insert.is_ok() {
        return Ok(Json(receipt.value));
    }

    // A concurrent exact retry may have won the durable JTI insert. Recover
    // only the same request binding; storage failures without a matching row
    // remain fail closed.
    let existing = share_invitation_authorization_jti::Entity::find_by_id(request.jti.clone())
        .one(&runtime.conn)
        .await
        .map_err(|error| refuse_db("db_error_jti_recovery", error))?
        .ok_or_else(|| {
            refuse(
                "jti_insert_unrecovered",
                Status::InternalServerError,
                "delivery-unavailable",
            )
        })?;
    if !delivery_replay_request_matches(&existing, &request, sender_key_did)
        || existing.binding_json != binding_json
        || existing.expires_at != request.expires_at
        || existing.consumed_at.is_none()
    {
        return Err(replayed("replay_recovered_binding_mismatch"));
    }
    let recovered = build_delivery_authorization_receipt(
        &source,
        &existing.issued_at,
        &signer,
        &runtime.node_did,
    )
    .map_err(signing_failed)?;
    if recovered.authorization_digest != existing.authorization_digest {
        return Err(replayed("replay_recovered_digest_mismatch"));
    }
    Ok(Json(recovered.value))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnforcerBindingRequest {
    pub root_expires_at: String,
    #[serde(default)]
    pub enforcer_did: Option<String>,
}

#[post("/policy/v3/enforcer-bindings", format = "json", data = "<request>")]
pub async fn issue_enforcer_binding(
    request: Json<EnforcerBindingRequest>,
    runtime: &State<PolicyV3Runtime>,
) -> Result<Json<Value>, (Status, String)> {
    let request = request.into_inner();
    let now = OffsetDateTime::now_utc();
    let root_expiry = parse_time(&request.root_expires_at)
        .map_err(|_| (Status::BadRequest, "enforcer-binding-time-invalid".into()))?;
    if format_time(root_expiry) != request.root_expires_at || root_expiry <= now {
        return Err((Status::BadRequest, "enforcer-binding-time-invalid".into()));
    }
    // The binding is embedded in the immutable v3 envelope and revalidated at
    // mint time. It therefore covers the requested root lifetime; root
    // liveness itself remains bounded by independently renewable 300-second
    // status checkpoints.
    let expires = root_expiry;
    let enforcer_did = request
        .enforcer_did
        .as_deref()
        .unwrap_or(runtime.node_did.as_str());
    enforcer_did
        .parse::<DIDBuf>()
        .map_err(|_| (Status::BadRequest, "enforcer-did-invalid".into()))?;
    let binding_material = serde_json::json!({
        "enforcerDid": enforcer_did,
        "nodeAudience": runtime.node_did,
    });
    let mut value = serde_json::json!({
        "schema": ATTESTED_ENFORCER_V2_SCHEMA,
        "enforcerDid": enforcer_did,
        "nodeAudience": runtime.node_did,
        "attestationBindingDigestHex": hex::encode(Sha256::digest(canonical_json_value(&binding_material))),
        "issuedAt": format_time(now),
        "expiresAt": format_time(expires),
    });
    let mut signed = b"xyz.tinycloud.policy/AttestedEnforcerBinding/v2\0".to_vec();
    signed.extend_from_slice(&canonical_json_value(&value));
    let signature = runtime
        .signer
        .node_keypair()
        .sign(&Sha256::digest(signed))
        .map_err(|error| (Status::InternalServerError, error.to_string()))?;
    value["signature"] = serde_json::json!({
        "suite": "Ed25519",
        "signerDid": runtime.node_did,
        "value": base64::encode_config(signature, URL_SAFE_NO_PAD),
    });
    validate_attested_enforcer_binding(&value, enforcer_did, &runtime.node_did, root_expiry, now)?;
    Ok(Json(value))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChallengeRequest {
    pub policy_cid: String,
    pub recipient_did: String,
    #[serde(default)]
    pub requested_capabilities: Vec<Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub nonce: String,
    pub policy_cid: String,
    pub recipient_did: String,
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_audience: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MintRequest {
    pub policy_cid: String,
    pub challenge_id: String,
    pub nonce: String,
    #[serde(default)]
    pub claim: Value,
    #[serde(default)]
    pub requirement: Value,
    #[serde(default)]
    pub credential: Value,
    /// CID returned by the ordinary `/delegate` import of the holder's active
    /// TinyCloud account session. This is only an address into Node's stored
    /// authorization graph; policy/v2 re-verifies the exact signed CACAO.
    #[serde(default)]
    account_authorization_cid: RequestField<String>,
    /// Exact recipient-owned credentials space covered by the account
    /// authorization. This is independent of the sender-owned content source.
    #[serde(default)]
    credential_space_id: RequestField<String>,
    #[serde(default)]
    pub presentation: Value,
    /// Optional RFC 3339 expiry the holder asks for. The minted session lasts
    /// until the earliest of this, the policy expiry, the policy roots'
    /// expiry, and (account path) the account authorization's expiry.
    /// Without it the session keeps the legacy 60-second lifetime.
    #[serde(default)]
    pub requested_expires_at: Option<String>,
}

#[derive(Debug, Default)]
enum RequestField<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

impl<'de, T> Deserialize<'de> for RequestField<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match Option::<T>::deserialize(deserializer)? {
            Some(value) => Self::Value(value),
            None => Self::Null,
        })
    }
}

impl<T> RequestField<T> {
    fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }

    fn is_some(&self) -> bool {
        matches!(self, Self::Value(_))
    }

    fn is_none(&self) -> bool {
        !self.is_some()
    }

    fn as_ref(&self) -> Option<&T> {
        match self {
            Self::Value(value) => Some(value),
            Self::Missing | Self::Null => None,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MintResponse {
    pub session_cid: String,
    pub authorization: String,
    pub admitted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusRequest {
    pub root_cid: String,
    pub checkpoint: Value,
    #[serde(default)]
    pub revocation: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootRevocationRequest {
    pub revocation: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusRenewalRequest {
    pub root_cid: String,
    pub renewal: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    pub root_cid: String,
    pub sequence: i64,
    pub state: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusCheckpointResponse {
    pub root_cid: String,
    pub state: String,
    pub checkpoint: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation: Option<Value>,
}

#[post("/policy/v3/policies", format = "json", data = "<request>")]
pub async fn register_policy(
    request: Json<RegisterRequest>,
    runtime: &State<PolicyV3Runtime>,
    tinycloud: &State<crate::TinyCloud>,
    encryption: &State<EncryptionService>,
) -> Result<Json<RegisterResponse>, (Status, String)> {
    let request = request.into_inner();
    let policy_bytes = canonical_json(&request.policy)?;
    validate_policy_document(&request.policy, &policy_bytes, &request.policy_cid)?;
    let projections = registration_projections(&request.policy)?;
    require_pinned_org_issuer(&request.policy, &runtime.credential_issuers)?;
    if request.content_source_digest_hex != projections.content_source_digest_hex
        || request.native_projection_hash_hex != projections.native_projection_hash_hex
    {
        return Err((Status::Forbidden, "registration-projection-mismatch".into()));
    }
    let (policy_root_cid, policy_root) = decode_root(&request.policy_root)?;
    let (enforcement_root_cid, enforcement_root) = decode_root(&request.enforcement_root)?;
    // TC-2986: verified once, before any lock; the registration's
    // transaction does not verify them again.
    let verified = preverify_root(tinycloud, &policy_root, "policy-root-signature-invalid")
        .await?
        .union(
            preverify_root(
                tinycloud,
                &enforcement_root,
                "enforcement-root-signature-invalid",
            )
            .await?,
        );
    if !is_policy_root(&policy_root.0.delegation) || !is_policy_root(&enforcement_root.0.delegation)
    {
        return Err((Status::Forbidden, "root-fact-schema-invalid".into()));
    }
    validate_root_pair(
        &request,
        &policy_root.0,
        &enforcement_root.0,
        &runtime.node_did,
        &projections,
    )?;
    let attested_enforcer_binding_bytes = validate_attested_enforcer_binding(
        &request.attested_enforcer_binding,
        fact(&enforcement_root.0.delegation, "enforcerDid")
            .ok_or((Status::Forbidden, "enforcer-binding-invalid".into()))?,
        &runtime.node_did,
        enforcement_root
            .0
            .expiry
            .ok_or((Status::Forbidden, "enforcement-root-expiry-missing".into()))?,
        OffsetDateTime::now_utc(),
    )?;
    let policy_digest_hex = policy_digest_hex(&request.policy)?;
    if fact(&policy_root.0.delegation, "policyDigestHex") != Some(policy_digest_hex.as_str())
        || fact(&enforcement_root.0.delegation, "policyDigestHex")
            != Some(policy_digest_hex.as_str())
        || fact(&policy_root.0.delegation, "ownerDid")
            != request.policy.get("ownerDid").and_then(Value::as_str)
        || fact(&enforcement_root.0.delegation, "ownerDid")
            != request.policy.get("ownerDid").and_then(Value::as_str)
    {
        return Err((Status::Forbidden, "policy-digest-mismatch".into()));
    }
    let owner_did = request
        .policy
        .get("ownerDid")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "policy-owner-missing".into()))?;
    for root in [&policy_root, &enforcement_root] {
        owner_holds_capabilities_with_encryption(
            &runtime.conn,
            owner_did,
            &root.0.capabilities,
            OffsetDateTime::now_utc(),
            tinycloud.encryption(),
        )
        .await
        .map_err(authorization_failure)?;
    }
    for root in [&policy_root, &enforcement_root] {
        for space in root.0.spaces() {
            tinycloud_core::request_telemetry::observe_space(space);
        }
    }
    if let Some(existing) = policy_v3_registration::Entity::find_by_id(request.policy_cid.clone())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
    {
        if existing.policy_bytes == policy_bytes
            && existing.policy_root_cid == policy_root_cid
            && existing.enforcement_root_cid == enforcement_root_cid
        {
            return Ok(Json(RegisterResponse {
                policy_cid: request.policy_cid,
                policy_root_cid,
                enforcement_root_cid,
            }));
        }
        return Err((Status::Conflict, "policy-registration-conflict".into()));
    }
    // A registration the node already stores answered above. A new share
    // registration must bind its content source to one share key, which the
    // node records in the registration's transaction.
    let share_key = if is_compute_binding_content_source(&request.policy) {
        None
    } else {
        require_bound_content_source(&request.policy)?;
        Some(share_key_location(&request.policy)?)
    };

    let now = OffsetDateTime::now_utc();
    let policy_status = initial_status_checkpoint(
        runtime,
        &policy_root_cid,
        "policy-authority",
        &policy_root.0,
        now,
    )?;
    let enforcement_status = initial_status_checkpoint(
        runtime,
        &enforcement_root_cid,
        "policy-enforcement",
        &enforcement_root.0,
        now,
    )?;

    let registration = policy_v3_registration::ActiveModel {
        policy_cid: Set(request.policy_cid.clone()),
        policy_bytes: Set(policy_bytes.clone()),
        policy_digest_hex: Set(policy_digest_hex),
        owner_did: Set(fact(
            &decode_delegation(&request.policy_root)?.0.delegation,
            "ownerDid",
        )
        .unwrap_or_default()
        .to_owned()),
        policy_root_cid: Set(policy_root_cid.clone()),
        enforcement_root_cid: Set(enforcement_root_cid.clone()),
        content_source_digest_hex: Set(projections.content_source_digest_hex),
        native_projection_hash_hex: Set(projections.native_projection_hash_hex),
        attested_enforcer_binding_bytes: Set(attested_enforcer_binding_bytes),
        registered_at: Set(format_time(now)),
        expires_at: Set(root_expiry(&request.policy_root)
            .unwrap_or_else(|_| format_time(now + Duration::seconds(MAX_SESSION_TTL_SECONDS)))),
    };
    let root_delegations = vec![
        decode_delegation(&request.policy_root)?,
        decode_delegation(&request.enforcement_root)?,
    ];
    // TC-732: this transaction appends to `event_order`, so it takes the
    // per-space sequence locks like every other sequence producer: in-process
    // before BEGIN, then in the database right after it.
    let sequence_spaces = root_delegations
        .iter()
        .flat_map(|delegation| delegation.0.spaces().cloned())
        .collect::<Vec<_>>();
    let verified = tinycloud
        .precheck_delegation_batch_verified(&root_delegations, &verified)
        .await
        .map_err(|error| {
            let status = if matches!(
                error,
                tinycloud_core::db::TxError::InvalidDelegation(
                    tinycloud_core::models::delegation::DelegationError::TerminalParentCannotRedelegate
                )
            ) {
                Status::Unauthorized
            } else {
                Status::Forbidden
            };
            (status, error.to_string())
        })?;
    let _sequence_guards = tinycloud
        .acquire_space_sequence_guards(&sequence_spaces)
        .await;
    let _writer = match &runtime.sqlite_writer_lock {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let txn = tinycloud_core::db::begin_write_transaction(&runtime.conn, None)
        .await
        .map_err(db_error)?;
    tinycloud_core::space_purge_records::operation(&txn)
        .await
        .map_err(db_error)?;
    let roots = [
        (
            policy_root_cid.clone(),
            "policy-authority",
            request.policy_root.into_bytes(),
            policy_status,
        ),
        (
            enforcement_root_cid.clone(),
            "policy-enforcement",
            request.enforcement_root.into_bytes(),
            enforcement_status,
        ),
    ];
    let written = register_policy_writes_verified(
        &txn,
        tinycloud,
        &sequence_spaces,
        root_delegations,
        registration,
        &request.policy_cid,
        roots,
        &verified,
    )
    .await;
    // The owner was shown above to hold decrypt on this exact key, so a share
    // registration records it; a full key limit refuses the registration.
    let written = match (written, share_key.as_ref()) {
        (Ok(()), Some(share_key)) => encryption
            .record_deterministic_key_in(&txn, share_key)
            .await
            .map_err(share_key_error),
        (Ok(()), None) => Ok(()),
        (Err(err), _) => Err(err),
    };
    match written {
        Ok(()) => txn.commit().await.map_err(db_error)?,
        Err(err) => {
            let _ = txn.rollback().await;
            return Err(err);
        }
    }
    Ok(Json(RegisterResponse {
        policy_cid: request.policy_cid,
        policy_root_cid,
        enforcement_root_cid,
    }))
}

/// The writes of `register_policy`, inside the transaction its caller opened.
/// The caller commits when this returns `Ok` and rolls back on `Err`.
#[cfg(test)]
async fn register_policy_writes(
    txn: &DatabaseTransaction,
    tinycloud: &crate::TinyCloud,
    sequence_spaces: &[SpaceId],
    root_delegations: Vec<Delegation>,
    registration: policy_v3_registration::ActiveModel,
    policy_cid: &str,
    roots: [(String, &'static str, Vec<u8>, Vec<u8>); 2],
) -> Result<(), (Status, String)> {
    register_policy_writes_verified(
        txn,
        tinycloud,
        sequence_spaces,
        root_delegations,
        registration,
        policy_cid,
        roots,
        &tinycloud_core::db::PreVerified::default(),
    )
    .await
}

/// As `register_policy_writes`, with the roots' signatures in `verified`
/// checked before `txn` opened (TC-2986).
#[allow(clippy::too_many_arguments)]
async fn register_policy_writes_verified(
    txn: &DatabaseTransaction,
    tinycloud: &crate::TinyCloud,
    sequence_spaces: &[SpaceId],
    root_delegations: Vec<Delegation>,
    registration: policy_v3_registration::ActiveModel,
    policy_cid: &str,
    roots: [(String, &'static str, Vec<u8>, Vec<u8>); 2],
    verified: &tinycloud_core::db::PreVerified,
) -> Result<(), (Status, String)> {
    tinycloud_core::kv_sync::lock_space_sequences(txn, sequence_spaces)
        .await
        .map_err(db_error)?;
    // The normal graph rows, abilities, and signed-byte projections share one
    // SQL transaction. A failure in either side leaves no partial authority.
    tinycloud
        .delegate_batch_in_transaction_verified(txn, root_delegations, verified)
        .await
        .map_err(|error| (Status::Forbidden, error.to_string()))?;
    registration
        .insert(txn)
        .await
        .map_err(|e| (Status::Conflict, e.to_string()))?;
    for (cid, role, bytes, status) in roots {
        let checked_at = status_field(&status, "checkedAt")
            .ok_or((Status::InternalServerError, "status-invalid".into()))?;
        let fresh_until = status_field(&status, "freshUntil")
            .ok_or((Status::InternalServerError, "status-invalid".into()))?;
        policy_v3_root::ActiveModel {
            root_cid: Set(cid),
            policy_cid: Set(policy_cid.to_owned()),
            role: Set(role.to_owned()),
            authorization_bytes: Set(bytes),
            status_checkpoint_bytes: Set(Some(status)),
            previous_checkpoint_digest_hex: Set(None),
            status_sequence: Set(1),
            admission_epoch: Set(0),
            status_checked_at: Set(Some(checked_at)),
            status_fresh_until: Set(Some(fresh_until)),
            revoked_at: Set(None),
            revocation_bytes: Set(None),
        }
        .insert(txn)
        .await
        .map_err(|e| (Status::Conflict, e.to_string()))?;
    }
    Ok(())
}

#[post("/policy/v3/challenges", format = "json", data = "<request>")]
pub async fn challenge(
    request: Json<ChallengeRequest>,
    runtime: &State<PolicyV3Runtime>,
) -> Result<Json<ChallengeResponse>, (Status, String)> {
    let request = request.into_inner();
    let registration = policy_v3_registration::Entity::find_by_id(request.policy_cid.clone())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
        .ok_or((Status::NotFound, "policy-registration-missing".into()))?;
    let policy = validate_registration_projection(&registration)?;
    runtime
        .authorize_roots(&registration, OffsetDateTime::now_utc())
        .await
        .map_err(authorization_failure)?;
    request
        .recipient_did
        .parse::<DIDBuf>()
        .map_err(|_| (Status::BadRequest, "recipient-did-invalid".into()))?;
    let requested_capabilities = validate_requested_policy_capabilities_for(
        &request.requested_capabilities,
        policy
            .get("capabilityCeiling")
            .and_then(Value::as_array)
            .ok_or((Status::Forbidden, "policy-registration-corrupt".into()))?,
        WriterScope::Unbound,
    )?;
    let mut nonce_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = base64::encode_config(nonce_bytes, URL_SAFE_NO_PAD);
    let mut challenge_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut challenge_bytes);
    let challenge_id = format!("pec_{}", hex::encode(challenge_bytes));
    let now = OffsetDateTime::now_utc();
    let expires_at = now + Duration::seconds(300);
    policy_v3_challenge::ActiveModel {
        challenge_id: Set(challenge_id.clone()),
        policy_cid: Set(request.policy_cid.clone()),
        recipient_did: Set(request.recipient_did.clone()),
        nonce_hash_hex: Set(hex::encode(Sha256::digest(nonce.as_bytes()))),
        requested_capabilities: Set(Value::Array(requested_capabilities)),
        issued_at: Set(format_time(now)),
        expires_at: Set(format_time(expires_at)),
        consumed_at: Set(None),
    }
    .insert(&runtime.conn)
    .await
    .map_err(db_error)?;
    Ok(Json(ChallengeResponse {
        challenge_id,
        nonce,
        policy_cid: request.policy_cid,
        recipient_did: request.recipient_did,
        expires_at: format_time(expires_at),
        node_audience: (policy.get("schema").and_then(Value::as_str) == Some(POLICY_V2_SCHEMA))
            .then(|| runtime.node_did.clone()),
    }))
}

#[post("/policy/v3/delegations", format = "json", data = "<request>")]
pub async fn mint(
    request: Json<MintRequest>,
    runtime: &State<PolicyV3Runtime>,
    tinycloud: &State<crate::TinyCloud>,
) -> Result<Json<MintResponse>, (Status, String)> {
    let request = request.into_inner();
    let challenge = policy_v3_challenge::Entity::find_by_id(request.challenge_id.clone())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
        .ok_or((Status::NotFound, "challenge-not-found".into()))?;
    let now = OffsetDateTime::now_utc();
    if challenge.policy_cid != request.policy_cid
        || parse_time(&challenge.expires_at).map_err(bad)? <= now
        || hex::encode(Sha256::digest(request.nonce.as_bytes())) != challenge.nonce_hash_hex
    {
        return Err((Status::Unauthorized, "challenge-invalid".into()));
    }
    if request.presentation.is_null() {
        return Err((Status::BadRequest, "presentation-required".into()));
    }
    let registration = policy_v3_registration::Entity::find_by_id(request.policy_cid.clone())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
        .ok_or((Status::NotFound, "policy-registration-missing".into()))?;
    let registered_policy = validate_registration_projection(&registration)?;
    let credential_admission =
        registered_policy.get("schema").and_then(Value::as_str) == Some(POLICY_V2_SCHEMA);
    let accountless_credential_admission = credential_admission
        && request.presentation.get("schema").and_then(Value::as_str)
            == Some(CREDENTIAL_PRESENTATION_V4_SCHEMA);
    if credential_admission {
        if request.requirement.is_null()
            || request.credential.is_null()
            || !request.claim.is_null()
            || if accountless_credential_admission {
                !request.account_authorization_cid.is_missing()
                    || !request.credential_space_id.is_missing()
            } else {
                request.account_authorization_cid.is_none() || request.credential_space_id.is_none()
            }
        {
            return Err((
                Status::BadRequest,
                "credential-admission-request-invalid".into(),
            ));
        }
    } else if request.claim.is_null()
        || !request.requirement.is_null()
        || !request.credential.is_null()
        || request.account_authorization_cid.is_some()
        || request.credential_space_id.is_some()
    {
        return Err((Status::BadRequest, "claim-and-presentation-required".into()));
    }
    let policy_root = policy_v3_root::Entity::find_by_id(registration.policy_root_cid.clone())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
        .ok_or((Status::Forbidden, "policy-root-missing".into()))?;
    let policy_root = decode_delegation(
        std::str::from_utf8(&policy_root.authorization_bytes)
            .map_err(|_| (Status::Forbidden, "policy-root-invalid".into()))?,
    )?;
    let enforcement_root =
        policy_v3_root::Entity::find_by_id(registration.enforcement_root_cid.clone())
            .one(&runtime.conn)
            .await
            .map_err(db_error)?
            .ok_or((Status::Forbidden, "policy-root-missing".into()))?;
    let enforcement_root = decode_delegation(
        std::str::from_utf8(&enforcement_root.authorization_bytes)
            .map_err(|_| (Status::Forbidden, "policy-root-invalid".into()))?,
    )?;
    let enforcer_did = fact(&enforcement_root.0.delegation, "enforcerDid")
        .ok_or((Status::Forbidden, "sibling-root-mismatch".into()))?;
    runtime
        .authorize_roots(&registration, now)
        .await
        .map_err(authorization_failure)?;
    // Policies registered before owners had to hold what they grant are
    // checked here too: the owner must have held every root capability when
    // the policy was registered. (Owner sessions may since have expired.)
    let registered_at = parse_time(&registration.registered_at)
        .map_err(|_| (Status::Forbidden, "policy-registration-invalid".into()))?;
    for root in [&policy_root, &enforcement_root] {
        owner_holds_capabilities_with_encryption(
            &runtime.conn,
            &registration.owner_did,
            &root.0.capabilities,
            registered_at,
            tinycloud.encryption(),
        )
        .await
        .map_err(authorization_failure)?;
    }
    for (cid, expected) in [
        (&registration.policy_root_cid, &policy_root),
        (&registration.enforcement_root_cid, &enforcement_root),
    ] {
        let parsed_cid = cid
            .parse()
            .map_err(|_| (Status::Forbidden, "policy-root-invalid".into()))?;
        let Some((_, graph_root)) =
            tinycloud
                .load_signed_delegation(parsed_cid)
                .await
                .map_err(|error| {
                    authorization_failure(policy_refusal(error, "policy-root-graph-invalid"))
                })?
        else {
            return Err((Status::Forbidden, "policy-root-graph-missing".into()));
        };
        if graph_root.serialized_bytes() != expected.serialized_bytes() {
            return Err((Status::Forbidden, "policy-root-graph-mismatch".into()));
        }
    }

    let policy_owner_did = fact(&policy_root.0.delegation, "ownerDid")
        .ok_or((Status::Forbidden, "policy-owner-missing".into()))?;
    let requested = challenge
        .requested_capabilities
        .as_array()
        .ok_or((Status::Forbidden, "requested-capabilities-invalid".into()))?;
    let account_owner_proof = if credential_admission && !accountless_credential_admission {
        Some(
            authenticate_account_owner(
                request
                    .account_authorization_cid
                    .as_ref()
                    .map(String::as_str),
                request.credential_space_id.as_ref().map(String::as_str),
                &challenge.recipient_did,
                runtime,
                tinycloud,
            )
            .await?,
        )
    } else {
        None
    };
    let claim_context = ClaimPresentationContext {
        challenge_id: &request.challenge_id,
        nonce: &request.nonce,
        policy_cid: &request.policy_cid,
        owner_did: policy_owner_did,
        recipient_did: &challenge.recipient_did,
        authenticated_account_owner: account_owner_proof
            .as_ref()
            .map(|proof| proof.owner_did.as_str()),
        now,
    };
    let credential_admission_result = if credential_admission {
        Some(if accountless_credential_admission {
            validate_credential_admission_v4(
                &request.requirement,
                &request.credential,
                &request.presentation,
                &registered_policy,
                &claim_context,
                runtime,
                requested,
            )?
        } else {
            validate_credential_admission_v3(
                &request.requirement,
                &request.credential,
                &request.presentation,
                &registered_policy,
                &claim_context,
                runtime,
                requested,
            )?
        })
    } else {
        validate_claim_and_presentation(&request.claim, &request.presentation, &claim_context)?;
        if request
            .presentation
            .get("holderDid")
            .and_then(Value::as_str)
            != Some(challenge.recipient_did.as_str())
            || request.claim.get("holderDid").and_then(Value::as_str)
                != Some(challenge.recipient_did.as_str())
        {
            return Err((Status::Forbidden, "recipient-binding-invalid".into()));
        }
        None
    };
    // This is the in-process evaluator boundary. It returns an opaque value
    // consumed below; no caller-supplied Authorization or serialized decision
    // can construct the mint transition by itself.
    let evaluation_context = CurrentAllowContext {
        challenge: &challenge,
        policy_root: &policy_root.0.delegation,
        enforcement_root: &enforcement_root.0.delegation,
        policy_root_cid: &registration.policy_root_cid,
        enforcement_root_cid: &registration.enforcement_root_cid,
        node_did: &runtime.node_did,
        now,
    };
    let allow = evaluate_current_allow(
        (!credential_admission).then_some(&request.claim),
        &request.presentation,
        &evaluation_context,
    )?;
    // A writer-prefix grant is narrowed here to the authenticated account's
    // own folder; without an account it grants nothing.
    let writer = account_owner_proof
        .as_ref()
        .and_then(|proof| writer_address(&proof.owner_did));
    validate_requested_policy_capabilities_for(
        requested,
        registered_policy
            .get("capabilityCeiling")
            .and_then(Value::as_array)
            .ok_or((Status::Forbidden, "policy-registration-corrupt".into()))?,
        writer
            .as_deref()
            .map_or(WriterScope::None, WriterScope::Account),
    )?;
    let (claim_jti, claim_digest, vp_digest, credential_evidence_digest) =
        if let Some(admission) = credential_admission_result.as_ref() {
            (
                admission.claim_jti.as_str(),
                admission.envelope_digest_hex.clone(),
                admission.presentation_digest_hex.clone(),
                hex::encode(
                    decode_config(&admission.credential_digest, URL_SAFE_NO_PAD)
                        .map_err(|_| (Status::Forbidden, "credential-digest-invalid".into()))?,
                ),
            )
        } else {
            let claim_jti = request
                .claim
                .get("jti")
                .and_then(Value::as_str)
                .ok_or((Status::Forbidden, "claim-jti-missing".into()))?;
            let vp_bytes = decode_config(
                request
                    .presentation
                    .get("vpBytesBase64")
                    .and_then(Value::as_str)
                    .ok_or((Status::Forbidden, "presentation-bytes-missing".into()))?,
                URL_SAFE_NO_PAD,
            )
            .map_err(|_| (Status::Forbidden, "presentation-bytes-invalid".into()))?;
            let evidence = request
                .claim
                .get("credentialEvidence")
                .map(credential_evidence_digest)
                .transpose()?
                .ok_or((Status::Forbidden, "credential-evidence-missing".into()))?;
            (
                claim_jti,
                digest_value(&request.claim),
                hex::encode(Sha256::digest(vp_bytes)),
                evidence,
            )
        };
    let mut facts = serde_json::Map::new();
    for key in [
        "ownerDid",
        "policyId",
        "policyDigestHex",
        "contentSourceDigestHex",
        "capabilityCeilingHashHex",
        "nativeProjectionHashHex",
    ] {
        let value = fact(&policy_root.0.delegation, key)
            .or_else(|| fact(&enforcement_root.0.delegation, key))
            .ok_or((Status::Forbidden, "sibling-root-mismatch".into()))?;
        facts.insert(key.to_owned(), Value::String(value.to_owned()));
    }
    let decision_context_digest = allow._decision_context_digest_hex;
    let mut issuance_audit = serde_json::json!({
        "challengeId": request.challenge_id,
        "claimDigestHex": claim_digest.clone(),
        "vpDigestHex": vp_digest.clone(),
        "decisionContextDigestHex": decision_context_digest.clone(),
    });
    if let Some(account_owner) = credential_admission_result
        .as_ref()
        .and_then(|admission| admission.credential_space_owner_did.as_ref())
    {
        issuance_audit["credentialSpaceOwnerDid"] = Value::String(account_owner.clone());
    }
    let v4_audit_digests = credential_admission_result.as_ref().and_then(|admission| {
        admission.presentation_jti.as_ref().map(|presentation_jti| {
            (
                audit_identifier_digest_hex(
                    CREDENTIAL_ID_AUDIT_V4_DOMAIN,
                    &admission.credential_id,
                ),
                audit_identifier_digest_hex(PRESENTATION_JTI_AUDIT_V4_DOMAIN, presentation_jti),
            )
        })
    });
    if let Some((credential_id_digest, presentation_jti_digest)) = v4_audit_digests.as_ref() {
        issuance_audit["credentialIdAuditDigestHex"] = Value::String(credential_id_digest.clone());
        issuance_audit["presentationJtiAuditDigestHex"] =
            Value::String(presentation_jti_digest.clone());
    }
    let issuance_audit_digest = digest_value(&issuance_audit);
    for (key, value) in [
        ("profile", POLICY_SESSION_PROFILE.to_owned()),
        ("policyCid", request.policy_cid.clone()),
        ("policyDelegationCid", registration.policy_root_cid.clone()),
        (
            "enforcementDelegationCid",
            registration.enforcement_root_cid.clone(),
        ),
        ("enforcerDid", enforcer_did.to_owned()),
        ("nodeAudience", runtime.node_did.clone()),
        ("recipientDid", challenge.recipient_did.clone()),
        ("challengeId", request.challenge_id.clone()),
        ("claimDigestHex", claim_digest.clone()),
        ("claimJti", claim_jti.to_owned()),
        ("vpDigestHex", vp_digest.clone()),
        ("credentialEvidenceDigestHex", credential_evidence_digest),
        ("decisionContextDigestHex", decision_context_digest),
        ("issuanceAuditDigestHex", issuance_audit_digest),
    ] {
        facts.insert(key.to_owned(), Value::String(value));
    }
    if let Some((credential_id_digest, presentation_jti_digest)) = v4_audit_digests {
        facts.insert(
            "credentialIdAuditDigestHex".to_owned(),
            Value::String(credential_id_digest),
        );
        facts.insert(
            "presentationJtiAuditDigestHex".to_owned(),
            Value::String(presentation_jti_digest),
        );
    }
    // Only path-scoped Share sources are terminal sessions. Other policy
    // profiles retain their existing descendant-delegation contract.
    let depth = if registered_policy["contentSource"]
        .get("encryptionKeyPath")
        .is_some()
    {
        0_u64
    } else {
        8_u64
    };
    facts.insert("remainingRedelegationDepth".to_owned(), Value::from(depth));
    let not_before = now.unix_timestamp();
    let expires = session_expiry(
        now,
        request.requested_expires_at.as_deref(),
        &registration.expires_at,
        registered_policy.get("expiresAt").and_then(Value::as_str),
        [
            account_owner_proof
                .as_ref()
                .and_then(|proof| proof.expires_at),
            credential_admission_result
                .as_ref()
                .and_then(|admission| admission.credential_expires_at),
        ]
        .into_iter()
        .flatten()
        .min(),
    )?
    .unix_timestamp();
    if expires <= not_before {
        return Err((Status::Forbidden, "session-time-invalid".into()));
    }
    let node_keypair = runtime.signer.node_keypair();
    let node_public_key = node_keypair
        .public()
        .try_into_ed25519()
        .map_err(|error| (Status::InternalServerError, error.to_string()))?
        .to_bytes();
    let header = serde_json::json!({
        "alg": "EdDSA",
        "jwk": {
            "alg": "EdDSA",
            "crv": "Ed25519",
            "kty": "OKP",
            "x": encode_config(node_public_key, URL_SAFE_NO_PAD),
        },
        "typ": "JWT",
        "ucv": "0.10.0",
    });
    let payload = serde_json::json!({
        "att": attenuation_for_policy_capabilities(&allow.approved_capabilities)?,
        "aud": challenge.recipient_did,
        "exp": expires,
        "fct": [Value::Object(facts)],
        "iss": runtime.node_did,
        "nbf": not_before,
        "nnc": request.nonce,
        "prf": [registration.policy_root_cid, registration.enforcement_root_cid],
    });
    let header_segment = encode_config(canonical_json_value(&header), URL_SAFE_NO_PAD);
    let payload_segment = encode_config(canonical_json_value(&payload), URL_SAFE_NO_PAD);
    let signing_input = format!("{header_segment}.{payload_segment}");
    let signature = node_keypair
        .sign(signing_input.as_bytes())
        .map_err(|error| (Status::InternalServerError, error.to_string()))?;
    let encoded = format!(
        "{signing_input}.{}",
        encode_config(signature, URL_SAFE_NO_PAD)
    );
    let event = decode_delegation(&encoded)?;
    let session = &event.0;
    if !is_policy_session(session) || session.parents.len() != 2 {
        return Err((
            Status::InternalServerError,
            "node-minted-profile-invalid".into(),
        ));
    }
    let session_cid = event.content_hash().to_cid(0x55).to_string();
    let session_bytes = event.serialized_bytes().to_vec();
    let session_model = policy_v3_session::ActiveModel {
        session_cid: Set(session_cid.clone()),
        policy_cid: Set(request.policy_cid.clone()),
        authorization_bytes: Set(session_bytes.clone()),
        recipient_did: Set(session.delegate.clone()),
        claim_jti: Set(claim_jti.to_owned()),
        claim_digest_hex: Set(claim_digest.clone()),
        vp_digest_hex: Set(vp_digest.clone()),
        state: Set("admitted".into()),
        not_before: Set(session
            .not_before
            .map(format_time)
            .unwrap_or_else(|| format_time(now))),
        expires_at: Set(session
            .expiry
            .map(format_time)
            .ok_or((Status::Forbidden, "session-expiry-missing".into()))?),
        admitted_at: Set(Some(format_time(now))),
    };
    // Challenge/JTI consumption, the exact S0 graph rows (delegation,
    // abilities, ordered signed proofs), and the admitted session index are a
    // single SQL commit. Any failure rolls the whole transition back.
    // TC-732: per-space sequence locks before the row locks below; see
    // `register_policy`.
    let sequence_spaces = event.0.spaces().cloned().collect::<Vec<_>>();
    // TC-2986 + TC-3810: verify signature and preflight terminal ancestors
    // before acquiring space/writer locks or opening the transaction.
    let verified = tinycloud
        .preverify_delegation(&event)
        .await
        .map_err(|error| (Status::Forbidden, error.to_string()))?;
    let verified = tinycloud
        .precheck_delegation_batch_verified(std::slice::from_ref(&event), &verified)
        .await
        .map_err(|error| {
            let status = if matches!(
                error,
                tinycloud_core::db::TxError::InvalidDelegation(
                    tinycloud_core::models::delegation::DelegationError::TerminalParentCannotRedelegate
                )
            ) {
                Status::Unauthorized
            } else {
                Status::Forbidden
            };
            (status, error.to_string())
        })?;
    let _sequence_guards = tinycloud
        .acquire_space_sequence_guards(&sequence_spaces)
        .await;
    let _writer = match &runtime.sqlite_writer_lock {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let txn = tinycloud_core::db::begin_write_transaction(&runtime.conn, None)
        .await
        .map_err(db_error)?;
    tinycloud_core::space_purge_records::operation(&txn)
        .await
        .map_err(db_error)?;
    tinycloud_core::kv_sync::lock_space_sequences(&txn, &sequence_spaces)
        .await
        .map_err(db_error)?;
    // The recipient's retire lock before any policy row, as a status renewal
    // takes them. The account proof and the stored session need it too.
    session_retire::lock_did(&txn, &challenge.recipient_did)
        .await
        .map_err(db_error)?;
    if let Some(proof) = account_owner_proof.as_ref() {
        validate_locked_account_owner(&txn, proof).await?;
    }
    let locked_challenge = policy_v3_challenge::Entity::find_by_id(request.challenge_id.clone())
        .lock_exclusive()
        .one(&txn)
        .await
        .map_err(db_error)?
        .ok_or((Status::Unauthorized, "challenge-invalid".into()))?;
    if locked_challenge.policy_cid != challenge.policy_cid
        || locked_challenge.recipient_did != challenge.recipient_did
        || locked_challenge.nonce_hash_hex != challenge.nonce_hash_hex
        || locked_challenge.requested_capabilities != challenge.requested_capabilities
        || locked_challenge.issued_at != challenge.issued_at
        || locked_challenge.expires_at != challenge.expires_at
        || locked_challenge.consumed_at.is_some()
        || parse_time(&locked_challenge.expires_at).map_err(bad)? <= now
        || hex::encode(Sha256::digest(request.nonce.as_bytes())) != locked_challenge.nonce_hash_hex
    {
        return Err((Status::Unauthorized, "challenge-invalid".into()));
    }
    let locked_registration =
        policy_v3_registration::Entity::find_by_id(registration.policy_cid.clone())
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(db_error)?
            .ok_or((Status::Conflict, "policy-registration-changed".into()))?;
    validate_registration_projection(&locked_registration)?;
    if locked_registration.policy_bytes != registration.policy_bytes
        || locked_registration.policy_root_cid != registration.policy_root_cid
        || locked_registration.enforcement_root_cid != registration.enforcement_root_cid
        || locked_registration.attested_enforcer_binding_bytes
            != registration.attested_enforcer_binding_bytes
    {
        return Err((Status::Conflict, "policy-registration-changed".into()));
    }
    for root_cid in [
        &registration.policy_root_cid,
        &registration.enforcement_root_cid,
    ] {
        let root = policy_v3_root::Entity::find_by_id(root_cid.clone())
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(db_error)?
            .ok_or((Status::Forbidden, "policy-root-missing".into()))?;
        // TC-2986: `authorize_roots` verified this CID's signature before
        // BEGIN, and the CID binds the bytes; only the projection, time
        // window and liveness are checked under the locks.
        validate_verified_persisted_root(
            &root,
            root_cid,
            &registration.policy_cid,
            &runtime.node_did,
        )
        .map_err(|error| (Status::Forbidden, error.into()))?;
        validate_root_liveness(&txn, &root, root_cid, &runtime.node_did, now, true)
            .await
            .map_err(authorization_failure)?;
        if root.revoked_at.is_some()
            || root.revocation_bytes.is_some()
            || root
                .status_fresh_until
                .as_deref()
                .and_then(|value| parse_time(value).ok())
                .is_none_or(|fresh_until| fresh_until <= now)
        {
            return Err((Status::Conflict, "policy-root-state-changed".into()));
        }
        let locked = policy_v3_root::Entity::update_many()
            .col_expr(
                policy_v3_root::Column::AdmissionEpoch,
                Expr::value(root.admission_epoch + 1),
            )
            .filter(policy_v3_root::Column::RootCid.eq(root_cid.clone()))
            .filter(policy_v3_root::Column::AdmissionEpoch.eq(root.admission_epoch))
            .filter(policy_v3_root::Column::StatusSequence.eq(root.status_sequence))
            .filter(policy_v3_root::Column::RevokedAt.is_null())
            .filter(policy_v3_root::Column::RevocationBytes.is_null())
            .exec(&txn)
            .await
            .map_err(db_error)?;
        if locked.rows_affected != 1 {
            return Err((Status::Conflict, "policy-root-state-changed".into()));
        }
    }
    // TC-2986: the claim, presentation and credential admission, the
    // requested capabilities and the allow decision were evaluated before
    // BEGIN, at this same `now`, from inputs shown equal under the locks
    // above: the challenge's fields, the registration's policy bytes and
    // root CIDs, and the roots those CIDs content-address. Their result
    // cannot differ here, so they are not run again while holding the locks.
    let reserved = policy_v3_challenge::Entity::update_many()
        .col_expr(
            policy_v3_challenge::Column::ConsumedAt,
            Expr::value(format_time(now)),
        )
        .filter(policy_v3_challenge::Column::ChallengeId.eq(request.challenge_id.clone()))
        .filter(policy_v3_challenge::Column::ConsumedAt.is_null())
        .exec(&txn)
        .await
        .map_err(db_error)?;
    if reserved.rows_affected != 1 {
        return Err((Status::Unauthorized, "challenge-invalid".into()));
    }

    session_model.insert(&txn).await.map_err(|_| {
        (
            Status::Conflict,
            "claim-jti-or-session-already-consumed".into(),
        )
    })?;
    tinycloud
        .delegate_batch_in_transaction_verified(&txn, vec![event], &verified)
        .await
        .map_err(|error| (Status::Forbidden, error.to_string()))?;
    txn.commit().await.map_err(db_error)?;
    Ok(Json(MintResponse {
        session_cid,
        authorization: encoded,
        admitted: true,
    }))
}

impl PolicyV3Runtime {
    async fn authenticated_registration_enforcer(
        &self,
        registration: &policy_v3_registration::Model,
        now: OffsetDateTime,
    ) -> Result<String, AuthorizationError> {
        let root = policy_v3_root::Entity::find_by_id(registration.enforcement_root_cid.clone())
            .one(&self.conn)
            .await?
            .ok_or("enforcement-root-missing")?;
        let event = decode_delegation(
            std::str::from_utf8(&root.authorization_bytes)
                .map_err(|_| "enforcement-root-invalid")?,
        )
        .map_err(|_| "enforcement-root-invalid")?;
        let enforcer_did = fact(&event.0.delegation, "enforcerDid")
            .ok_or("enforcer-binding-invalid")?
            .to_owned();
        let binding: Value = serde_json::from_slice(&registration.attested_enforcer_binding_bytes)
            .map_err(|_| "enforcer-binding-invalid")?;
        validate_attested_enforcer_binding(
            &binding,
            &enforcer_did,
            &self.node_did,
            event.0.expiry.ok_or("enforcer-binding-invalid")?,
            now,
        )
        .map_err(|_| "enforcer-binding-invalid")?;
        Ok(enforcer_did)
    }

    async fn authorize_roots(
        &self,
        registration: &policy_v3_registration::Model,
        now: OffsetDateTime,
    ) -> Result<(), AuthorizationError> {
        let policy = validate_registration_projection(registration)
            .map_err(|_| "policy-registration-projection-mismatch")?;
        let mut roots = Vec::new();
        for cid in [
            &registration.policy_root_cid,
            &registration.enforcement_root_cid,
        ] {
            let root = policy_v3_root::Entity::find_by_id(cid.clone())
                .one(&self.conn)
                .await?
                .ok_or("root-missing")?;
            validate_persisted_root(&root, cid, &registration.policy_cid, &self.node_did).await?;
            validate_root_liveness(&self.conn, &root, cid, &self.node_did, now, true).await?;
            let encoded = std::str::from_utf8(&root.authorization_bytes)
                .map_err(|_| "policy-root-invalid")?;
            roots.push(decode_delegation(encoded).map_err(|_| "policy-root-invalid")?);
        }
        let projections = registration_projections(&policy)
            .map_err(|_| "policy-registration-projection-mismatch")?;
        let request = RegisterRequest {
            policy_cid: registration.policy_cid.clone(),
            policy,
            policy_root: std::str::from_utf8(roots[0].serialized_bytes())
                .map_err(|_| "policy-root-invalid")?
                .to_owned(),
            enforcement_root: std::str::from_utf8(roots[1].serialized_bytes())
                .map_err(|_| "policy-root-invalid")?
                .to_owned(),
            content_source_digest_hex: registration.content_source_digest_hex.clone(),
            native_projection_hash_hex: registration.native_projection_hash_hex.clone(),
            attested_enforcer_binding: serde_json::from_slice(
                &registration.attested_enforcer_binding_bytes,
            )
            .map_err(|_| "enforcer-binding-invalid")?,
        };
        validate_root_pair(
            &request,
            &roots[0].0,
            &roots[1].0,
            &self.node_did,
            &projections,
        )
        .map_err(|_| "sibling-root-mismatch")?;
        validate_attested_enforcer_binding(
            &request.attested_enforcer_binding,
            fact(&roots[1].0.delegation, "enforcerDid").ok_or("enforcer-binding-invalid")?,
            &self.node_did,
            roots[1].0.expiry.ok_or("enforcer-binding-invalid")?,
            now,
        )
        .map_err(|_| "enforcer-binding-invalid")?;
        Ok(())
    }
}

fn validate_stored_root_status(
    root: &policy_v3_root::Model,
    root_cid: &str,
    node_did: &str,
    now: OffsetDateTime,
    require_fresh: bool,
) -> Result<(), &'static str> {
    if root.revoked_at.is_some() || root.revocation_bytes.is_some() {
        validate_stored_revocation(root, root_cid, node_did, now)?;
        return Err("root-revoked");
    }
    let bytes = root
        .status_checkpoint_bytes
        .as_deref()
        .ok_or("root-status-missing")?;
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "root-status-invalid")?;
    if canonical_json_value(&value) != bytes {
        return Err("root-status-not-canonical");
    }
    let object = value.as_object().ok_or("root-status-invalid")?;
    const STATUS_KEYS: &[&str] = &[
        "schema",
        "targetCid",
        "targetRole",
        "ownerDid",
        "nodeAudience",
        "state",
        "sequence",
        "checkedAt",
        "freshUntil",
        "revokedAt",
        "revocationCid",
        "previousCheckpointDigestHex",
        "issuerDid",
        "signature",
    ];
    if object
        .keys()
        .any(|key| !STATUS_KEYS.contains(&key.as_str()))
    {
        return Err("root-status-unknown-field");
    }
    if object.get("schema").and_then(Value::as_str) != Some(ROOT_STATUS_V1_SCHEMA)
        || object.get("targetCid").and_then(Value::as_str) != Some(root_cid)
        || object.get("targetRole").and_then(Value::as_str) != Some(root.role.as_str())
        || object.get("issuerDid").and_then(Value::as_str) != Some(node_did)
        || object.get("nodeAudience").and_then(Value::as_str) != Some(node_did)
        || object.get("state").and_then(Value::as_str) != Some("active")
        || object.get("sequence").and_then(Value::as_i64) != Some(root.status_sequence)
        || object.get("checkedAt").and_then(Value::as_str) != root.status_checked_at.as_deref()
        || object.get("freshUntil").and_then(Value::as_str) != root.status_fresh_until.as_deref()
        || object.get("state").and_then(Value::as_str) == Some("active")
            && (object.get("revokedAt").is_some() || object.get("revocationCid").is_some())
    {
        return Err("root-status-projection-mismatch");
    }
    let checked = parse_time(
        object
            .get("checkedAt")
            .and_then(Value::as_str)
            .ok_or("root-status-invalid")?,
    )
    .map_err(|_| "root-status-invalid")?;
    let fresh = parse_time(
        object
            .get("freshUntil")
            .and_then(Value::as_str)
            .ok_or("root-status-invalid")?,
    )
    .map_err(|_| "root-status-invalid")?;
    let advertised_expiry = root_advertised_expiry(root)?;
    if checked > now
        || checked >= advertised_expiry
        || fresh != advertised_expiry
        || (require_fresh && advertised_expiry <= now)
    {
        return Err("root-not-live");
    }
    let previous_digest = object
        .get("previousCheckpointDigestHex")
        .and_then(Value::as_str);
    if root.status_sequence == 1 {
        if previous_digest.is_some() {
            return Err("root-status-chain-invalid");
        }
    } else if previous_digest != root.previous_checkpoint_digest_hex.as_deref() {
        return Err("root-status-chain-invalid");
    }
    let signature = object
        .get("signature")
        .and_then(Value::as_object)
        .and_then(|signature| signature.get("signerDid"))
        .and_then(Value::as_str)
        .ok_or("root-status-signature-missing")?;
    if signature != node_did {
        return Err("root-status-signature-invalid");
    }
    let signature = object
        .get("signature")
        .and_then(Value::as_object)
        .and_then(|signature| signature.get("value"))
        .and_then(Value::as_str)
        .ok_or("root-status-signature-missing")?;
    if object
        .get("signature")
        .and_then(Value::as_object)
        .and_then(|signature| signature.get("suite"))
        .and_then(Value::as_str)
        != Some("Ed25519")
    {
        return Err("root-status-signature-invalid");
    }
    let signature =
        decode_config(signature, URL_SAFE_NO_PAD).map_err(|_| "root-status-signature-invalid")?;
    let mut unsigned = value;
    unsigned
        .as_object_mut()
        .ok_or("root-status-invalid")?
        .remove("signature");
    let mut signed = STATUS_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical_json_value(&unsigned));
    let signed_digest = Sha256::digest(signed);
    tinycloud_auth::share_email_evidence::verify_detached_ed25519(
        node_did,
        &signed_digest,
        &signature,
    )
    .map_err(|_| "root-status-signature-invalid")
}

/// Policy status is an authenticated projection of this node's durable
/// authorization graph, not a lease that depends on a separate owner daemon.
/// The node therefore keeps an active root usable until the root's signed
/// expiry, while consulting the generic revocation graph on every use. This
/// makes an SDK `/revoke` immediately authoritative for Policy/v3 admission
/// and delivery as well as ordinary invocation authorization.
async fn validate_root_liveness<C: ConnectionTrait>(
    db: &C,
    root: &policy_v3_root::Model,
    root_cid: &str,
    node_did: &str,
    now: OffsetDateTime,
    require_fresh: bool,
) -> Result<(), AuthorizationError> {
    validate_stored_root_status(root, root_cid, node_did, now, require_fresh)?;
    if is_root_generically_revoked(db, root_cid).await? {
        return Err("root-revoked".into());
    }
    Ok(())
}

async fn is_root_generically_revoked<C: ConnectionTrait>(
    db: &C,
    root_cid: &str,
) -> Result<bool, AuthorizationError> {
    let cid = tinycloud_auth::ipld_core::cid::Cid::try_from(root_cid)
        .map_err(|_| "policy-root-invalid")?;
    Ok(revocation::is_revoked(db, &tinycloud_core::hash::Hash::from(cid)).await?)
}

fn root_advertised_expiry(root: &policy_v3_root::Model) -> Result<OffsetDateTime, &'static str> {
    decode_delegation(
        std::str::from_utf8(&root.authorization_bytes).map_err(|_| "policy-root-invalid")?,
    )
    .map_err(|_| "policy-root-invalid")?
    .0
    .expiry
    .ok_or("policy-root-expiry-missing")
}

fn validate_stored_revocation(
    root: &policy_v3_root::Model,
    root_cid: &str,
    node_did: &str,
    now: OffsetDateTime,
) -> Result<(), &'static str> {
    let revocation_bytes = root
        .revocation_bytes
        .as_deref()
        .ok_or("root-revocation-bytes-missing")?;
    let revocation: Value =
        serde_json::from_slice(revocation_bytes).map_err(|_| "root-revocation-invalid")?;
    if canonical_json_value(&revocation) != revocation_bytes {
        return Err("root-revocation-not-canonical");
    }
    let root_event = decode_delegation(
        std::str::from_utf8(&root.authorization_bytes).map_err(|_| "policy-root-invalid")?,
    )
    .map_err(|_| "policy-root-invalid")?;
    let owner = fact(&root_event.0.delegation, "ownerDid").ok_or("policy-root-owner-missing")?;
    let (_, digest, revoked_at) = validate_root_revocation(
        &revocation,
        root_cid,
        &root.role,
        owner,
        fact(&root_event.0.delegation, "enforcerDid"),
        node_did,
        now,
    )
    .map_err(|_| "root-revocation-invalid")?;
    if root.revoked_at.as_deref() != Some(format_time(revoked_at).as_str()) {
        return Err("root-revocation-projection-mismatch");
    }
    let checkpoint_bytes = root
        .status_checkpoint_bytes
        .as_deref()
        .ok_or("root-status-missing")?;
    let checkpoint: Value =
        serde_json::from_slice(checkpoint_bytes).map_err(|_| "root-status-invalid")?;
    if canonical_json_value(&checkpoint) != checkpoint_bytes
        || checkpoint.get("state").and_then(Value::as_str) != Some("revoked")
        || checkpoint.get("targetCid").and_then(Value::as_str) != Some(root_cid)
        || checkpoint.get("targetRole").and_then(Value::as_str) != Some(root.role.as_str())
        || checkpoint.get("sequence").and_then(Value::as_i64) != Some(root.status_sequence)
        || checkpoint.get("revocationCid").and_then(Value::as_str) != Some(digest.as_str())
        || checkpoint.get("revokedAt").and_then(Value::as_str) != root.revoked_at.as_deref()
    {
        return Err("root-status-projection-mismatch");
    }
    verify_signed_json(&checkpoint, STATUS_DOMAIN, node_did)
        .map_err(|_| "root-status-signature-invalid")?;
    Ok(())
}

fn initial_status_checkpoint(
    runtime: &PolicyV3Runtime,
    root_cid: &str,
    role: &str,
    root: &DelegationInfo,
    now: OffsetDateTime,
) -> Result<Vec<u8>, (Status, String)> {
    let checked_at = format_time(now);
    // A status checkpoint does not grant authority by itself. Its active
    // lifetime is exactly the signed root lifetime; revocation is checked
    // from the same durable graph on every admission, delivery, and invoke.
    let fresh_until = format_time(
        root.expiry
            .ok_or((Status::Forbidden, "policy-root-expiry-missing".into()))?,
    );
    let mut unsigned = serde_json::json!({
        "schema": ROOT_STATUS_V1_SCHEMA,
        "targetCid": root_cid,
        "targetRole": role,
        "ownerDid": fact(&root.delegation, "ownerDid").ok_or((Status::Forbidden, "root-owner-missing".into()))?,
        "nodeAudience": runtime.node_did.clone(),
        "state": "active",
        "sequence": 1,
        "checkedAt": checked_at,
        "freshUntil": fresh_until,
        "issuerDid": runtime.node_did.clone(),
    });
    let mut signed = STATUS_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical_json_value(&unsigned));
    let signature = runtime
        .signer
        .node_keypair()
        .sign(&Sha256::digest(signed))
        .map_err(|error| (Status::InternalServerError, error.to_string()))?;
    unsigned["signature"] = serde_json::json!({
        "suite": "Ed25519",
        "signerDid": runtime.node_did.clone(),
        "value": base64::encode_config(signature, URL_SAFE_NO_PAD),
    });
    Ok(canonical_json_value(&unsigned))
}

fn checkpoint_predecessor_digest(bytes: &[u8]) -> Result<String, ()> {
    let mut value: Value = serde_json::from_slice(bytes).map_err(|_| ())?;
    value.as_object_mut().ok_or(())?.remove("signature");
    let mut signed = STATUS_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical_json_value(&value));
    Ok(hex::encode(Sha256::digest(signed)))
}

#[allow(dead_code)]
async fn ingest_status_checkpoint_unmounted(
    request: Json<StatusRequest>,
    runtime: &State<PolicyV3Runtime>,
) -> Result<Json<StatusResponse>, (Status, String)> {
    let request = request.into_inner();
    let root = policy_v3_root::Entity::find_by_id(request.root_cid.clone())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
        .ok_or((Status::NotFound, "policy-root-missing".into()))?;
    if root.revoked_at.is_some() || root.revocation_bytes.is_some() {
        return Err((Status::Conflict, "status-rollback".into()));
    }
    if is_root_generically_revoked(&runtime.conn, &request.root_cid)
        .await
        .map_err(authorization_failure)?
    {
        return Err((Status::Conflict, "root-revoked".into()));
    }
    validate_persisted_root(
        &root,
        &request.root_cid,
        &root.policy_cid,
        &runtime.node_did,
    )
    .await
    .map_err(|error| (Status::Forbidden, error.to_string()))?;
    if canonical_json_value(&request.checkpoint)
        != serde_json::to_vec(&request.checkpoint)
            .map_err(|_| (Status::BadRequest, "status-invalid".into()))?
    {
        return Err((Status::Forbidden, "status-not-canonical".into()));
    }
    let object = request
        .checkpoint
        .as_object()
        .ok_or((Status::BadRequest, "status-invalid".into()))?;
    const STATUS_KEYS: &[&str] = &[
        "schema",
        "targetCid",
        "targetRole",
        "ownerDid",
        "nodeAudience",
        "state",
        "sequence",
        "checkedAt",
        "freshUntil",
        "revokedAt",
        "revocationCid",
        "previousCheckpointDigestHex",
        "issuerDid",
        "signature",
    ];
    if object
        .keys()
        .any(|key| !STATUS_KEYS.contains(&key.as_str()))
    {
        return Err((Status::BadRequest, "status-unknown-field".into()));
    }
    let root_delegation = decode_delegation(
        std::str::from_utf8(&root.authorization_bytes)
            .map_err(|_| (Status::Forbidden, "root-invalid".into()))?,
    )?;
    let root_expiry = root_delegation
        .0
        .expiry
        .ok_or((Status::Forbidden, "root-expiry-missing".into()))?;
    if object.get("schema").and_then(Value::as_str) != Some(ROOT_STATUS_V1_SCHEMA)
        || object.get("issuerDid").and_then(Value::as_str) != Some(runtime.node_did.as_str())
        || object.get("targetCid").and_then(Value::as_str) != Some(request.root_cid.as_str())
        || object.get("targetRole").and_then(Value::as_str) != Some(root.role.as_str())
        || object.get("ownerDid").and_then(Value::as_str)
            != Some(root_delegation.0.delegator.as_str())
        || object.get("nodeAudience").and_then(Value::as_str) != Some(runtime.node_did.as_str())
    {
        return Err((Status::Forbidden, "status-invalid".into()));
    }
    let sequence = object
        .get("sequence")
        .and_then(Value::as_i64)
        .ok_or((Status::BadRequest, "status-invalid".into()))?;
    if sequence != root.status_sequence + 1 {
        return Err((Status::Conflict, "status-rollback".into()));
    }
    let previous_digest = object
        .get("previousCheckpointDigestHex")
        .and_then(Value::as_str);
    if root.status_sequence == 0 {
        if previous_digest.is_some() {
            return Err((Status::Conflict, "status-chain-invalid".into()));
        }
    } else {
        let expected_previous = root
            .status_checkpoint_bytes
            .as_ref()
            .and_then(|bytes| checkpoint_predecessor_digest(bytes).ok());
        if previous_digest != expected_previous.as_deref() {
            return Err((Status::Conflict, "status-chain-invalid".into()));
        }
    }
    let checked = object
        .get("checkedAt")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "status-invalid".into()))?;
    let fresh = object
        .get("freshUntil")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "status-invalid".into()))?;
    let now = OffsetDateTime::now_utc();
    let checked_at = parse_time(checked).map_err(bad)?;
    let fresh_until = parse_time(fresh).map_err(bad)?;
    if checked_at > now
        || checked_at >= root_expiry
        || root_expiry <= now
        || fresh_until != root_expiry
    {
        return Err((Status::Forbidden, "status-stale".into()));
    }
    let mut unsigned = request.checkpoint.clone();
    unsigned.as_object_mut().unwrap().remove("signature");
    let mut signed = STATUS_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical_json_value(&unsigned));
    let signature = object
        .get("signature")
        .and_then(Value::as_object)
        .and_then(|s| s.get("value"))
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, "status-signature-missing".into()))?;
    if object
        .get("signature")
        .and_then(Value::as_object)
        .and_then(|s| s.get("signerDid"))
        .and_then(Value::as_str)
        != Some(runtime.node_did.as_str())
    {
        return Err((Status::Forbidden, "status-signature-invalid".into()));
    }
    if object
        .get("signature")
        .and_then(Value::as_object)
        .and_then(|s| s.get("suite"))
        .and_then(Value::as_str)
        != Some("Ed25519")
    {
        return Err((Status::Forbidden, "status-signature-invalid".into()));
    }
    let signature = decode_config(signature, URL_SAFE_NO_PAD)
        .map_err(|_| (Status::Forbidden, "status-signature-invalid".into()))?;
    let signed_digest = Sha256::digest(signed);
    tinycloud_auth::share_email_evidence::verify_detached_ed25519(
        &runtime.node_did,
        &signed_digest,
        &signature,
    )
    .map_err(|_| (Status::Forbidden, "status-signature-invalid".into()))?;
    let state = object
        .get("state")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "status-state-invalid".into()))?
        .to_owned();
    if root.revoked_at.is_some() && state != "revoked" {
        return Err((Status::Conflict, "status-rollback".into()));
    }
    let revoked_at = object
        .get("revokedAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if state != "active" && state != "revoked" {
        return Err((Status::BadRequest, "status-state-invalid".into()));
    }
    let revocation_bytes = if state == "revoked" {
        let revocation = request
            .revocation
            .as_ref()
            .and_then(Value::as_object)
            .ok_or((Status::Forbidden, "root-revocation-missing".into()))?;
        const REVOCATION_KEYS: &[&str] = &[
            "schema",
            "targetCid",
            "targetRole",
            "ownerDid",
            "nodeAudience",
            "revokedAt",
            "reason",
            "issuerDid",
            "signature",
        ];
        if revocation
            .keys()
            .any(|key| !REVOCATION_KEYS.contains(&key.as_str()))
        {
            return Err((Status::Forbidden, "root-revocation-unknown-field".into()));
        }
        if canonical_json_value(request.revocation.as_ref().unwrap())
            != serde_json::to_vec(request.revocation.as_ref().unwrap())
                .map_err(|_| (Status::Forbidden, "root-revocation-invalid".into()))?
        {
            return Err((Status::Forbidden, "root-revocation-invalid".into()));
        }
        if revocation.get("schema").and_then(Value::as_str) != Some(ROOT_REVOCATION_V1_SCHEMA)
            || revocation.get("targetCid").and_then(Value::as_str)
                != Some(request.root_cid.as_str())
            || revocation.get("targetRole").and_then(Value::as_str) != Some(root.role.as_str())
            || revocation.get("ownerDid").and_then(Value::as_str)
                != Some(root_delegation.0.delegator.as_str())
            || revocation.get("nodeAudience").and_then(Value::as_str)
                != Some(runtime.node_did.as_str())
            || revocation.get("revokedAt").and_then(Value::as_str) != revoked_at.as_deref()
            || revocation.get("reason").and_then(Value::as_str).is_none()
        {
            return Err((Status::Forbidden, "root-revocation-invalid".into()));
        }
        let mut unsigned = request.revocation.as_ref().unwrap().clone();
        let signature = unsigned
            .as_object_mut()
            .and_then(|object| object.remove("signature"))
            .and_then(|value| value.as_object().cloned())
            .ok_or((
                Status::Forbidden,
                "root-revocation-signature-missing".into(),
            ))?;
        let signer = signature.get("signerDid").and_then(Value::as_str).ok_or((
            Status::Forbidden,
            "root-revocation-signature-invalid".into(),
        ))?;
        let value = signature.get("value").and_then(Value::as_str).ok_or((
            Status::Forbidden,
            "root-revocation-signature-invalid".into(),
        ))?;
        let enforcer_did = match &root_delegation.0.delegation {
            TinyCloudDelegation::Ucan(ucan) => ucan
                .payload()
                .facts
                .as_ref()
                .and_then(|facts| facts.first())
                .and_then(Value::as_object)
                .and_then(|facts| facts.get("enforcerDid"))
                .and_then(Value::as_str),
            _ => None,
        };
        if signer != root_delegation.0.delegator
            && !(root.role == "policy-enforcement" && Some(signer) == enforcer_did)
        {
            return Err((
                Status::Forbidden,
                "root-revocation-signature-invalid".into(),
            ));
        }
        if revocation.get("issuerDid").and_then(Value::as_str) != Some(signer) {
            return Err((Status::Forbidden, "root-revocation-invalid".into()));
        }
        if signature.get("suite").and_then(Value::as_str) != Some("Ed25519") {
            return Err((
                Status::Forbidden,
                "root-revocation-signature-invalid".into(),
            ));
        }
        let mut signed = b"xyz.tinycloud.policy/RootRevocation/v1\0".to_vec();
        signed.extend_from_slice(&canonical_json_value(&unsigned));
        let revocation_digest = hex::encode(Sha256::digest(&signed));
        if object.get("revocationCid").and_then(Value::as_str) != Some(revocation_digest.as_str()) {
            return Err((Status::Forbidden, "root-revocation-digest-invalid".into()));
        }
        let signature = decode_config(value, URL_SAFE_NO_PAD).map_err(|_| {
            (
                Status::Forbidden,
                "root-revocation-signature-invalid".into(),
            )
        })?;
        let signed_digest = Sha256::digest(signed);
        tinycloud_auth::share_email_evidence::verify_detached_ed25519(
            signer,
            &signed_digest,
            &signature,
        )
        .map_err(|_| {
            (
                Status::Forbidden,
                "root-revocation-signature-invalid".into(),
            )
        })?;
        Some(canonical_json_value(request.revocation.as_ref().unwrap()))
    } else {
        if request.revocation.is_some() || revoked_at.is_some() {
            return Err((
                Status::Forbidden,
                "active-status-revocation-mismatch".into(),
            ));
        }
        None
    };
    let txn = tinycloud_core::db::begin_write_transaction(&runtime.conn, None)
        .await
        .map_err(db_error)?;
    tinycloud_core::space_purge_records::operation(&txn)
        .await
        .map_err(db_error)?;
    let updated = policy_v3_root::Entity::update_many()
        .col_expr(
            policy_v3_root::Column::PreviousCheckpointDigestHex,
            Expr::value(
                root.status_checkpoint_bytes
                    .as_ref()
                    .and_then(|bytes| checkpoint_predecessor_digest(bytes).ok()),
            ),
        )
        .col_expr(
            policy_v3_root::Column::StatusCheckpointBytes,
            Expr::value(canonical_json_value(&request.checkpoint)),
        )
        .col_expr(
            policy_v3_root::Column::StatusSequence,
            Expr::value(sequence),
        )
        .col_expr(
            policy_v3_root::Column::StatusCheckedAt,
            Expr::value(checked.to_owned()),
        )
        .col_expr(
            policy_v3_root::Column::StatusFreshUntil,
            Expr::value(fresh.to_owned()),
        )
        .col_expr(policy_v3_root::Column::RevokedAt, Expr::value(revoked_at))
        .col_expr(
            policy_v3_root::Column::RevocationBytes,
            Expr::value(revocation_bytes),
        )
        .filter(policy_v3_root::Column::RootCid.eq(request.root_cid.clone()))
        .filter(policy_v3_root::Column::StatusSequence.eq(root.status_sequence))
        .exec(&txn)
        .await
        .map_err(db_error)?;
    if updated.rows_affected != 1 {
        return Err((Status::Conflict, "status-concurrent-update".into()));
    }
    if state == "revoked" {
        tinycloud_core::space_purge_records::request_all(&txn)
            .await
            .map_err(db_error)?;
    }
    txn.commit().await.map_err(db_error)?;
    Ok(Json(StatusResponse {
        root_cid: request.root_cid,
        sequence,
        state,
    }))
}

#[post("/policy/v3/status", format = "json", data = "<request>")]
pub async fn status(
    request: Json<StatusRenewalRequest>,
    runtime: &State<PolicyV3Runtime>,
) -> Result<Json<StatusResponse>, (Status, String)> {
    let request = request.into_inner();
    let root = policy_v3_root::Entity::find_by_id(request.root_cid.clone())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
        .ok_or((Status::NotFound, "policy-root-missing".into()))?;
    if root.revoked_at.is_some() || root.revocation_bytes.is_some() {
        return Err((Status::Conflict, "root-revoked".into()));
    }
    if is_root_generically_revoked(&runtime.conn, &request.root_cid)
        .await
        .map_err(authorization_failure)?
    {
        return Err((Status::Conflict, "root-revoked".into()));
    }
    validate_persisted_root(
        &root,
        &request.root_cid,
        &root.policy_cid,
        &runtime.node_did,
    )
    .await
    .map_err(|error| (Status::Forbidden, error.into()))?;
    let root_event = decode_delegation(
        std::str::from_utf8(&root.authorization_bytes)
            .map_err(|_| (Status::Forbidden, "policy-root-invalid".into()))?,
    )?;
    let root_expiry = root_event
        .0
        .expiry
        .ok_or((Status::Forbidden, "policy-root-expiry-missing".into()))?;
    if root_expiry <= OffsetDateTime::now_utc() {
        return Err((Status::Forbidden, "policy-root-expired".into()));
    }
    let owner = fact(&root_event.0.delegation, "ownerDid")
        .ok_or((Status::Forbidden, "policy-root-owner-missing".into()))?;
    let sequence = root.status_sequence + 1;
    let previous = root
        .status_checkpoint_bytes
        .as_deref()
        .and_then(|bytes| checkpoint_predecessor_digest(bytes).ok())
        .ok_or((Status::Conflict, "status-chain-invalid".into()))?;
    validate_status_renewal(
        &request.renewal,
        &request.root_cid,
        owner,
        &runtime.node_did,
        sequence,
        &previous,
        OffsetDateTime::now_utc(),
    )?;
    let now = OffsetDateTime::now_utc();
    let checkpoint = signed_status_checkpoint(
        runtime,
        &request.root_cid,
        &root.role,
        owner,
        "active",
        sequence,
        root_expiry,
        now,
        Some(previous.clone()),
        None,
        None,
    )?;
    let txn = tinycloud_core::db::begin_write_transaction(&runtime.conn, None)
        .await
        .map_err(db_error)?;
    tinycloud_core::space_purge_records::operation(&txn)
        .await
        .map_err(db_error)?;
    // A key that signed out reads and revokes, but renews no more.
    session_retire::lock_did(&txn, owner)
        .await
        .map_err(db_error)?;
    if signed_out(&txn, owner).await? {
        return Err((Status::Forbidden, "status-renewal-session-retired".into()));
    }
    let updated = policy_v3_root::Entity::update_many()
        .col_expr(
            policy_v3_root::Column::StatusCheckpointBytes,
            Expr::value(checkpoint),
        )
        .col_expr(
            policy_v3_root::Column::PreviousCheckpointDigestHex,
            Expr::value(previous),
        )
        .col_expr(
            policy_v3_root::Column::StatusSequence,
            Expr::value(sequence),
        )
        .col_expr(
            policy_v3_root::Column::StatusCheckedAt,
            Expr::value(format_time(now)),
        )
        .col_expr(
            policy_v3_root::Column::StatusFreshUntil,
            Expr::value(format_time(root_expiry)),
        )
        .filter(policy_v3_root::Column::RootCid.eq(request.root_cid.clone()))
        .filter(policy_v3_root::Column::StatusSequence.eq(root.status_sequence))
        .filter(policy_v3_root::Column::RevokedAt.is_null())
        .exec(&txn)
        .await
        .map_err(db_error)?;
    if updated.rows_affected != 1 {
        return Err((Status::Conflict, "status-concurrent-update".into()));
    }
    txn.commit().await.map_err(db_error)?;
    Ok(Json(StatusResponse {
        root_cid: request.root_cid,
        sequence,
        state: "active".into(),
    }))
}

/// Return the exact current signed checkpoint so an owner can bind the next
/// renewal to its sequence and predecessor digest. The checkpoint is public
/// liveness evidence; it cannot grant or widen authority.
#[get("/policy/v3/status/<root_cid>")]
pub async fn get_status(
    root_cid: &str,
    runtime: &State<PolicyV3Runtime>,
) -> Result<Json<StatusCheckpointResponse>, (Status, String)> {
    let root = policy_v3_root::Entity::find_by_id(root_cid.to_owned())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
        .ok_or((Status::NotFound, "policy-root-missing".into()))?;
    let generic_revocation = is_root_generically_revoked(&runtime.conn, root_cid)
        .await
        .map_err(authorization_failure)?;
    if root.revoked_at.is_none() {
        validate_stored_root_status(
            &root,
            root_cid,
            &runtime.node_did,
            OffsetDateTime::now_utc(),
            false,
        )
        .map_err(|error| (Status::Forbidden, error.into()))?;
    } else {
        validate_stored_revocation(
            &root,
            root_cid,
            &runtime.node_did,
            OffsetDateTime::now_utc(),
        )
        .map_err(|error| (Status::Forbidden, error.into()))?;
    }
    observe_stored_root_target(&root, root_cid);
    let checkpoint: Value = serde_json::from_slice(
        root.status_checkpoint_bytes
            .as_deref()
            .ok_or((Status::Forbidden, "root-status-missing".into()))?,
    )
    .map_err(|_| (Status::Forbidden, "root-status-invalid".into()))?;
    let revocation = root
        .revocation_bytes
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()
        .map_err(|_| (Status::Forbidden, "root-revocation-invalid".into()))?;
    Ok(Json(StatusCheckpointResponse {
        root_cid: root_cid.to_owned(),
        state: if root.revoked_at.is_some() || generic_revocation {
            "revoked"
        } else {
            "active"
        }
        .into(),
        checkpoint,
        revocation,
    }))
}

#[post("/revoke", rank = 1, format = "json", data = "<request>")]
pub async fn revoke_root(
    request: Json<RootRevocationRequest>,
    runtime: &State<PolicyV3Runtime>,
    tinycloud: &State<crate::TinyCloud>,
) -> Result<Json<crate::routes::RevokeResponse>, (Status, String)> {
    let request = request.into_inner();
    let object = request
        .revocation
        .as_object()
        .ok_or((Status::BadRequest, "root-revocation-invalid".into()))?;
    let root_cid = object
        .get("targetCid")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "root-revocation-target-missing".into()))?
        .to_owned();
    let root = policy_v3_root::Entity::find_by_id(root_cid.clone())
        .one(&runtime.conn)
        .await
        .map_err(db_error)?
        .ok_or((Status::NotFound, "policy-root-missing".into()))?;
    if let Some(existing) = root.revocation_bytes.as_deref() {
        if existing == canonical_json_value(&request.revocation) {
            observe_stored_root_target(&root, &root_cid);
            return Ok(Json(crate::routes::RevokeResponse {
                revoked: true,
                cid: root_cid,
            }));
        }
        return Err((Status::Conflict, "root-revocation-irreversible".into()));
    }
    validate_persisted_root(&root, &root_cid, &root.policy_cid, &runtime.node_did)
        .await
        .map_err(|error| (Status::Forbidden, error.into()))?;
    let root_event = decode_delegation(
        std::str::from_utf8(&root.authorization_bytes)
            .map_err(|_| (Status::Forbidden, "policy-root-invalid".into()))?,
    )?;
    let root_expiry = root_event
        .0
        .expiry
        .ok_or((Status::Forbidden, "policy-root-expiry-missing".into()))?;
    let owner = fact(&root_event.0.delegation, "ownerDid")
        .ok_or((Status::Forbidden, "policy-root-owner-missing".into()))?;
    let (revocation_bytes, revocation_digest, revoked_at) = validate_root_revocation(
        &request.revocation,
        &root_cid,
        &root.role,
        owner,
        fact(&root_event.0.delegation, "enforcerDid"),
        &runtime.node_did,
        OffsetDateTime::now_utc(),
    )?;
    // The root's signer or another node's enforcer.
    let issuer = object.get("issuerDid").and_then(Value::as_str);
    if tinycloud
        .is_own_principal(issuer.unwrap_or_default(), root_event.0.spaces())
        .await
        .map_err(db_error)?
    {
        return Err((Status::Forbidden, "root-revocation-issuer-invalid".into()));
    }
    let previous = root
        .status_checkpoint_bytes
        .as_deref()
        .and_then(|bytes| checkpoint_predecessor_digest(bytes).ok())
        .ok_or((Status::Conflict, "status-chain-invalid".into()))?;
    let sequence = root.status_sequence + 1;
    let checkpoint = signed_status_checkpoint(
        runtime,
        &root_cid,
        &root.role,
        owner,
        "revoked",
        sequence,
        root_expiry,
        OffsetDateTime::now_utc(),
        Some(previous.clone()),
        Some(format_time(revoked_at)),
        Some(revocation_digest),
    )?;
    let txn = tinycloud_core::db::begin_write_transaction(&runtime.conn, None)
        .await
        .map_err(db_error)?;
    tinycloud_core::space_purge_records::operation(&txn)
        .await
        .map_err(db_error)?;
    let updated = policy_v3_root::Entity::update_many()
        .col_expr(
            policy_v3_root::Column::StatusCheckpointBytes,
            Expr::value(checkpoint),
        )
        .col_expr(
            policy_v3_root::Column::PreviousCheckpointDigestHex,
            Expr::value(previous),
        )
        .col_expr(
            policy_v3_root::Column::StatusSequence,
            Expr::value(sequence),
        )
        .col_expr(
            policy_v3_root::Column::StatusCheckedAt,
            Expr::value(format_time(OffsetDateTime::now_utc())),
        )
        .col_expr(
            policy_v3_root::Column::StatusFreshUntil,
            Expr::value(format_time(root_expiry)),
        )
        .col_expr(
            policy_v3_root::Column::RevokedAt,
            Expr::value(format_time(revoked_at)),
        )
        .col_expr(
            policy_v3_root::Column::RevocationBytes,
            Expr::value(revocation_bytes),
        )
        .filter(policy_v3_root::Column::RootCid.eq(root_cid.clone()))
        .filter(policy_v3_root::Column::StatusSequence.eq(root.status_sequence))
        .filter(policy_v3_root::Column::RevokedAt.is_null())
        .exec(&txn)
        .await
        .map_err(db_error)?;
    if updated.rows_affected != 1 {
        return Err((Status::Conflict, "root-revocation-concurrent".into()));
    }
    tinycloud_core::space_purge_records::request_all(&txn)
        .await
        .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    Ok(Json(crate::routes::RevokeResponse {
        revoked: true,
        cid: root_cid,
    }))
}

fn validate_status_renewal(
    value: &Value,
    root_cid: &str,
    owner: &str,
    node_did: &str,
    sequence: i64,
    previous: &str,
    now: OffsetDateTime,
) -> Result<(), (Status, String)> {
    let object = value
        .as_object()
        .ok_or((Status::BadRequest, "status-renewal-invalid".into()))?;
    const KEYS: &[&str] = &[
        "schema",
        "targetCid",
        "ownerDid",
        "nodeAudience",
        "issuedAt",
        "nonce",
        "sequence",
        "previousCheckpointDigestHex",
        "signature",
    ];
    if object.len() != KEYS.len()
        || object.keys().any(|key| !KEYS.contains(&key.as_str()))
        || object.get("schema").and_then(Value::as_str)
            != Some("xyz.tinycloud.policy/root-status-renewal/v1")
        || object.get("targetCid").and_then(Value::as_str) != Some(root_cid)
        || object.get("ownerDid").and_then(Value::as_str) != Some(owner)
        || object.get("nodeAudience").and_then(Value::as_str) != Some(node_did)
        || object.get("sequence").and_then(Value::as_i64) != Some(sequence)
        || object
            .get("previousCheckpointDigestHex")
            .and_then(Value::as_str)
            != Some(previous)
        || object
            .get("nonce")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err((Status::Forbidden, "status-renewal-invalid".into()));
    }
    let issued = object
        .get("issuedAt")
        .and_then(Value::as_str)
        .and_then(|value| parse_time(value).ok())
        .ok_or((Status::Forbidden, "status-renewal-time-invalid".into()))?;
    if issued > now || now - issued > Duration::seconds(60) {
        return Err((Status::Forbidden, "status-renewal-time-invalid".into()));
    }
    verify_signed_json(value, b"xyz.tinycloud.policy/RootStatusRenewal/v1\0", owner)
}

fn validate_root_revocation(
    value: &Value,
    root_cid: &str,
    role: &str,
    owner: &str,
    enforcer: Option<&str>,
    node_did: &str,
    now: OffsetDateTime,
) -> Result<(Vec<u8>, String, OffsetDateTime), (Status, String)> {
    let object = value
        .as_object()
        .ok_or((Status::BadRequest, "root-revocation-invalid".into()))?;
    const KEYS: &[&str] = &[
        "schema",
        "targetCid",
        "targetRole",
        "ownerDid",
        "nodeAudience",
        "revokedAt",
        "reason",
        "issuerDid",
        "signature",
    ];
    if object.len() != KEYS.len()
        || object.keys().any(|key| !KEYS.contains(&key.as_str()))
        || object.get("schema").and_then(Value::as_str) != Some(ROOT_REVOCATION_V1_SCHEMA)
        || object.get("targetCid").and_then(Value::as_str) != Some(root_cid)
        || object.get("targetRole").and_then(Value::as_str) != Some(role)
        || object.get("ownerDid").and_then(Value::as_str) != Some(owner)
        || object.get("nodeAudience").and_then(Value::as_str) != Some(node_did)
        || object
            .get("reason")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err((Status::Forbidden, "root-revocation-invalid".into()));
    }
    let issuer = object
        .get("issuerDid")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, "root-revocation-issuer-invalid".into()))?;
    if issuer != owner && !(role == "policy-enforcement" && enforcer == Some(issuer)) {
        return Err((Status::Forbidden, "root-revocation-issuer-invalid".into()));
    }
    let revoked_at_text = object
        .get("revokedAt")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, "root-revocation-time-invalid".into()))?;
    let revoked_at = parse_time(revoked_at_text)
        .map_err(|_| (Status::Forbidden, "root-revocation-time-invalid".into()))?;
    if format_time(revoked_at) != revoked_at_text || revoked_at > now + Duration::seconds(60) {
        return Err((Status::Forbidden, "root-revocation-time-invalid".into()));
    }
    verify_signed_json(value, b"xyz.tinycloud.policy/RootRevocation/v1\0", issuer)?;
    let mut unsigned = value.clone();
    unsigned.as_object_mut().unwrap().remove("signature");
    let mut preimage = b"xyz.tinycloud.policy/RootRevocation/v1\0".to_vec();
    preimage.extend_from_slice(&canonical_json_value(&unsigned));
    Ok((
        canonical_json_value(value),
        hex::encode(Sha256::digest(preimage)),
        revoked_at,
    ))
}

fn verify_signed_json(
    value: &Value,
    domain: &[u8],
    expected_signer: &str,
) -> Result<(), (Status, String)> {
    let mut unsigned = value.clone();
    let signature = unsigned
        .as_object_mut()
        .and_then(|object| object.remove("signature"))
        .and_then(|value| value.as_object().cloned())
        .ok_or((Status::Forbidden, "signature-missing".into()))?;
    if signature.len() != 3
        || signature.get("suite").and_then(Value::as_str) != Some("Ed25519")
        || signature.get("signerDid").and_then(Value::as_str) != Some(expected_signer)
    {
        return Err((Status::Forbidden, "signature-invalid".into()));
    }
    let signature = signature
        .get("value")
        .and_then(Value::as_str)
        .and_then(|value| decode_config(value, URL_SAFE_NO_PAD).ok())
        .filter(|bytes| bytes.len() == 64)
        .ok_or((Status::Forbidden, "signature-invalid".into()))?;
    let mut signed = domain.to_vec();
    signed.extend_from_slice(&canonical_json_value(&unsigned));
    tinycloud_auth::share_email_evidence::verify_detached_ed25519(
        expected_signer,
        &Sha256::digest(signed),
        &signature,
    )
    .map_err(|_| (Status::Forbidden, "signature-invalid".into()))
}

#[allow(clippy::too_many_arguments)]
fn signed_status_checkpoint(
    runtime: &PolicyV3Runtime,
    root_cid: &str,
    role: &str,
    owner: &str,
    state: &str,
    sequence: i64,
    root_expiry: OffsetDateTime,
    now: OffsetDateTime,
    previous: Option<String>,
    revoked_at: Option<String>,
    revocation_cid: Option<String>,
) -> Result<Vec<u8>, (Status, String)> {
    let mut object = serde_json::json!({
        "schema": ROOT_STATUS_V1_SCHEMA,
        "targetCid": root_cid,
        "targetRole": role,
        "ownerDid": owner,
        "nodeAudience": runtime.node_did,
        "state": state,
        "sequence": sequence,
        "checkedAt": format_time(now),
        "freshUntil": format_time(root_expiry),
        "issuerDid": runtime.node_did,
    });
    if let Some(previous) = previous {
        object["previousCheckpointDigestHex"] = Value::String(previous);
    }
    if let Some(revoked_at) = revoked_at {
        object["revokedAt"] = Value::String(revoked_at);
    }
    if let Some(revocation_cid) = revocation_cid {
        object["revocationCid"] = Value::String(revocation_cid);
    }
    let mut signed = STATUS_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical_json_value(&object));
    let signature = runtime
        .signer
        .node_keypair()
        .sign(&Sha256::digest(signed))
        .map_err(|error| (Status::InternalServerError, error.to_string()))?;
    object["signature"] = serde_json::json!({
        "suite": "Ed25519",
        "signerDid": runtime.node_did,
        "value": base64::encode_config(signature, URL_SAFE_NO_PAD),
    });
    Ok(canonical_json_value(&object))
}

pub fn is_policy_session(delegation: &DelegationInfo) -> bool {
    let TinyCloudDelegation::Ucan(ucan) = &delegation.delegation else {
        return false;
    };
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
        && object.get("profile").and_then(Value::as_str) == Some(POLICY_SESSION_PROFILE)
        && object.keys().all(|key| {
            REQUIRED_FACTS.contains(&key.as_str()) || V4_AUDIT_FACTS.contains(&key.as_str())
        })
        && REQUIRED_FACTS
            .iter()
            .filter(|key| **key != "remainingRedelegationDepth")
            .all(|key| {
                object
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.is_empty())
            })
        && (!has_v4_audit
            || V4_AUDIT_FACTS.iter().all(|key| {
                object
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(is_lower_hex_digest)
            }))
        && object
            .get("remainingRedelegationDepth")
            .and_then(Value::as_u64)
            .is_some_and(|depth| depth <= 8)
}

fn descendant_profile_is_inherited(child: &DelegationInfo, parent: &DelegationInfo) -> bool {
    const INHERITED_FACTS: &[&str] = &[
        "profile",
        "policyCid",
        "policyDelegationCid",
        "enforcementDelegationCid",
        "enforcerDid",
        "nodeAudience",
        "recipientDid",
        "ownerDid",
        "policyId",
        "policyDigestHex",
        "contentSourceDigestHex",
        "capabilityCeilingHashHex",
        "nativeProjectionHashHex",
        "challengeId",
        "claimDigestHex",
        "claimJti",
        "vpDigestHex",
        "credentialEvidenceDigestHex",
        "decisionContextDigestHex",
        "issuanceAuditDigestHex",
        "credentialIdAuditDigestHex",
        "presentationJtiAuditDigestHex",
    ];
    INHERITED_FACTS
        .iter()
        .all(|key| fact(&child.delegation, key) == fact(&parent.delegation, key))
        && profile_depth(&child.delegation)
            .zip(profile_depth(&parent.delegation))
            .is_some_and(|(child_depth, parent_depth)| {
                parent_depth > 0 && child_depth == parent_depth - 1
            })
}

fn descendant_time_is_narrower(child: &DelegationInfo, parent: &DelegationInfo) -> bool {
    let not_before_ok = match (child.not_before, parent.not_before) {
        (Some(child), Some(parent)) => child > parent,
        (None, Some(_)) => false,
        _ => true,
    };
    let expiry_ok = match (child.expiry, parent.expiry) {
        (Some(child), Some(parent)) => child < parent,
        _ => false,
    };
    not_before_ok && expiry_ok
}

fn profile_depth(delegation: &TinyCloudDelegation) -> Option<u64> {
    let TinyCloudDelegation::Ucan(ucan) = delegation else {
        return None;
    };
    ucan.payload().facts.as_ref()?.iter().find_map(|value| {
        value
            .as_object()?
            .get("remainingRedelegationDepth")
            .and_then(Value::as_u64)
    })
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
    let Some(object) = facts[0].as_object() else {
        return false;
    };
    let Some(role) = object.get("role").and_then(Value::as_str) else {
        return false;
    };
    let required = [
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
    let enforcement_only = ["enforcerDid"];
    let allowed = if role == "policy-enforcement" {
        required
            .iter()
            .chain(enforcement_only.iter())
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    } else if role == "policy-authority" {
        required
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    } else {
        return false;
    };
    object.len() == allowed.len()
        && object.keys().all(|key| allowed.contains(key.as_str()))
        && object.get("mode").and_then(Value::as_str)
            == Some(if role == "policy-authority" {
                "policy-source"
            } else {
                "conditional-mint"
            })
        && allowed.iter().all(|key| {
            object
                .get(*key)
                .and_then(Value::as_str)
                .is_some_and(|v| !v.is_empty())
        })
}

fn fact<'a>(delegation: &'a TinyCloudDelegation, key: &str) -> Option<&'a str> {
    let TinyCloudDelegation::Ucan(ucan) = delegation else {
        return None;
    };
    ucan.payload().facts.as_ref()?.iter().find_map(|value| {
        let object = value.as_object()?;
        let prefixed = format!("xyz.tinycloud.policy/{key}");
        object
            .get(key)
            .or_else(|| object.get(&prefixed))
            .and_then(Value::as_str)
    })
}

fn validate_policy_document(
    policy: &Value,
    canonical_bytes: &[u8],
    policy_cid: &str,
) -> Result<(), (Status, String)> {
    let object = policy
        .as_object()
        .ok_or((Status::BadRequest, "policy-invalid".into()))?;
    const POLICY_V1_KEYS: &[&str] = &[
        "schema",
        "policyId",
        "ownerDid",
        "createdAt",
        "expiresAt",
        "contentSource",
        "capabilityCeiling",
        "signature",
    ];
    const POLICY_V2_KEYS: &[&str] = &[
        "schema",
        "policyId",
        "ownerDid",
        "createdAt",
        "expiresAt",
        "contentSource",
        "capabilityCeiling",
        "credentialRequirement",
        "signature",
    ];
    let schema = object
        .get("schema")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "policy-invalid".into()))?;
    let expected_keys = match schema {
        POLICY_V1_SCHEMA => POLICY_V1_KEYS,
        POLICY_V2_SCHEMA => POLICY_V2_KEYS,
        _ => return Err((Status::BadRequest, "policy-schema-unsupported".into())),
    };
    if object
        .keys()
        .any(|key| !expected_keys.contains(&key.as_str()))
        || (schema == POLICY_V2_SCHEMA
            && (object.len() < expected_keys.len() - 1 || object.len() > expected_keys.len()))
    {
        return Err((Status::BadRequest, "policy-unknown-field".into()));
    }
    if object.get("policyId").and_then(Value::as_str).is_none()
        || object.get("ownerDid").and_then(Value::as_str).is_none()
        || object.get("createdAt").and_then(Value::as_str).is_none()
        || object
            .get("contentSource")
            .and_then(Value::as_object)
            .is_none()
        || object
            .get("capabilityCeiling")
            .and_then(Value::as_array)
            .is_none()
        || object.get("signature").and_then(Value::as_object).is_none()
    {
        return Err((Status::BadRequest, "policy-invalid".into()));
    }
    if schema == POLICY_V2_SCHEMA {
        validate_policy_credential_requirement(
            object
                .get("credentialRequirement")
                .ok_or((Status::BadRequest, "credential-requirement-missing".into()))?,
        )?;
    }
    let created_text = object.get("createdAt").and_then(Value::as_str).unwrap();
    let created =
        parse_time(created_text).map_err(|_| (Status::BadRequest, "policy-time-invalid".into()))?;
    if format_time(created) != created_text || created > OffsetDateTime::now_utc() {
        return Err((Status::BadRequest, "policy-time-invalid".into()));
    }
    if let Some(expires_text) = object.get("expiresAt").and_then(Value::as_str) {
        let expires = parse_time(expires_text)
            .map_err(|_| (Status::BadRequest, "policy-time-invalid".into()))?;
        if format_time(expires) != expires_text
            || expires <= created
            || expires <= OffsetDateTime::now_utc()
        {
            return Err((Status::BadRequest, "policy-time-invalid".into()));
        }
    }
    let expected = tinycloud_auth::ipld_core::cid::Cid::new_v1(
        0x55,
        tinycloud_auth::multihash_codetable::Code::Sha2_256.digest(canonical_bytes),
    )
    .to_string();
    if expected != policy_cid {
        return Err((Status::Forbidden, "policy-cid-mismatch".into()));
    }
    let signature = object
        .get("signature")
        .and_then(Value::as_object)
        .ok_or((Status::BadRequest, "policy-invalid".into()))?;
    if signature.len() != 3
        || signature
            .keys()
            .any(|key| !["suite", "signerDid", "value"].contains(&key.as_str()))
        || signature.get("suite").and_then(Value::as_str) != Some("Ed25519")
        || signature.get("signerDid").and_then(Value::as_str)
            != object.get("ownerDid").and_then(Value::as_str)
    {
        return Err((Status::Forbidden, "policy-signature-invalid".into()));
    }
    let signature_value = signature
        .get("value")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, "policy-signature-invalid".into()))?;
    let signature = decode_config(signature_value, URL_SAFE_NO_PAD)
        .map_err(|_| (Status::Forbidden, "policy-signature-invalid".into()))?;
    if signature.len() != 64 {
        return Err((Status::Forbidden, "policy-signature-invalid".into()));
    }
    let mut unsigned = policy.clone();
    let unsigned_object = unsigned
        .as_object_mut()
        .ok_or((Status::BadRequest, "policy-invalid".into()))?;
    unsigned_object.remove("policyId");
    unsigned_object.remove("signature");
    let mut signing_bytes = schema.as_bytes().to_vec();
    signing_bytes.extend_from_slice(b"\0");
    signing_bytes.extend_from_slice(&canonical_json_value(&unsigned));
    let digest = Sha256::digest(signing_bytes);
    tinycloud_auth::share_email_evidence::verify_detached_ed25519(
        object
            .get("ownerDid")
            .and_then(Value::as_str)
            .ok_or((Status::BadRequest, "policy-invalid".into()))?,
        &digest,
        &signature,
    )
    .map_err(|_| (Status::Forbidden, "policy-signature-invalid".into()))?;
    let policy_digest = Sha256::digest({
        let mut unsigned_without_id = policy.clone();
        let unsigned_object = unsigned_without_id
            .as_object_mut()
            .ok_or((Status::BadRequest, "policy-invalid".into()))?;
        unsigned_object.remove("policyId");
        unsigned_object.remove("signature");
        let mut preimage = schema.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend_from_slice(&canonical_json_value(&unsigned_without_id));
        preimage
    });
    let expected_policy_id = format!("pol_{}", base32_lower(&policy_digest));
    if object.get("policyId").and_then(Value::as_str) != Some(expected_policy_id.as_str()) {
        return Err((Status::Forbidden, "policy-id-mismatch".into()));
    }
    Ok(())
}

fn validate_policy_credential_requirement(
    value: &Value,
) -> Result<&serde_json::Map<String, Value>, (Status, String)> {
    let object = value
        .as_object()
        .ok_or((Status::BadRequest, "credential-requirement-invalid".into()))?;
    const KEYS: &[&str] = &[
        "type",
        "version",
        "requirementDigest",
        "descriptorDigest",
        "issuerDid",
        "issuerKid",
        "profile",
        "credentialType",
    ];
    // `issuerKid` is optional: a policy always names the issuer and may also
    // pin one of its keys. Every other key is required.
    let expected_keys = if object.contains_key("issuerKid") {
        KEYS.len()
    } else {
        KEYS.len() - 1
    };
    if object.len() != expected_keys
        || object.keys().any(|key| !KEYS.contains(&key.as_str()))
        || object.get("type").and_then(Value::as_str) != Some(POLICY_CREDENTIAL_REQUIREMENT_V1)
        || object.get("version").and_then(Value::as_u64) != Some(1)
        || !object
            .get("requirementDigest")
            .and_then(Value::as_str)
            .is_some_and(is_base64url_digest)
        || !object
            .get("descriptorDigest")
            .and_then(Value::as_str)
            .is_some_and(is_base64url_digest)
        || object
            .get("issuerDid")
            .and_then(Value::as_str)
            .is_none_or(|value| !value.starts_with("did:"))
        || object
            .get("issuerKid")
            .is_some_and(|kid| kid.as_str().is_none_or(str::is_empty))
        || !versioned_identifier(object.get("profile"))
        || !versioned_identifier(object.get("credentialType"))
    {
        return Err((Status::BadRequest, "credential-requirement-invalid".into()));
    }
    // The org-membership family: a policy names the paid row, an org issuer
    // and the org credential type. The free row is admitted through the
    // request's `admittedRows`, never named here.
    let profile = identifier_id(object.get("profile"));
    let org_issuer = object
        .get("issuerDid")
        .and_then(Value::as_str)
        .is_some_and(is_org_issuer_did);
    let org_family = profile == Some(ORG_MEMBERSHIP_PROFILE);
    if profile == Some(ORG_MEMBERSHIP_FREE_PROFILE)
        || org_family != org_issuer
        || org_family && identifier_id(object.get("credentialType")) != Some(ORG_MEMBERSHIP_VCT)
    {
        return Err((Status::BadRequest, "credential-requirement-invalid".into()));
    }
    Ok(object)
}

fn identifier_id(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_object)
        .and_then(|object| object.get("id"))
        .and_then(Value::as_str)
}

/// Whether a validated policy projection names the org-membership family.
fn is_org_membership_projection(projection: &serde_json::Map<String, Value>) -> bool {
    identifier_id(projection.get("profile")) == Some(ORG_MEMBERSHIP_PROFILE)
}

fn versioned_identifier(value: Option<&Value>) -> bool {
    value.and_then(Value::as_object).is_some_and(|object| {
        object.len() == 2
            && object.get("version").and_then(Value::as_u64) == Some(1)
            && object.get("id").and_then(Value::as_str).is_some_and(|id| {
                id.len() <= 131
                    && id
                        .bytes()
                        .next()
                        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                    && id.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'.' | b'_' | b'-' | b'/')
                    })
            })
    })
}

fn is_base64url_digest(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn canonical_digest_base64url(value: &Value) -> String {
    base64::encode_config(Sha256::digest(canonical_json_value(value)), URL_SAFE_NO_PAD)
}

fn decode_root(
    value: &str,
) -> Result<(String, tinycloud_core::events::Delegation), (Status, String)> {
    let event = decode_delegation(value)?;
    if !event.0.parents.is_empty() {
        return Err((Status::Forbidden, "root-must-not-have-proofs".into()));
    }
    Ok((event.content_hash().to_cid(0x55).to_string(), event))
}

fn decode_delegation(value: &str) -> Result<tinycloud_core::events::Delegation, (Status, String)> {
    SerializedEvent::<DelegationInfo>::from_header_ser::<TinyCloudDelegation>(value)
        .map_err(|e| (Status::BadRequest, e.to_string()))
}

async fn verify_signed_delegation(delegation: &TinyCloudDelegation) -> Result<(), ()> {
    let TinyCloudDelegation::Ucan(ucan) = delegation else {
        return Err(());
    };
    tinycloud_core::did_resolution::verify_ucan_signature(ucan)
        .await
        .map_err(|_| ())?;
    ucan.payload().validate_time(None).map_err(|_| ())
}

/// Verify a policy root before any lock (TC-2986): a UCAN within its time
/// window, whose signature the core checks and records so the root's
/// registration transaction does not check it again.
async fn preverify_root(
    tinycloud: &crate::TinyCloud,
    root: &Delegation,
    refusal: &'static str,
) -> Result<tinycloud_core::db::PreVerified, (Status, String)> {
    let refused = || (Status::Forbidden, refusal.to_owned());
    let TinyCloudDelegation::Ucan(ucan) = &root.0.delegation else {
        return Err(refused());
    };
    ucan.payload().validate_time(None).map_err(|_| refused())?;
    tinycloud
        .preverify_delegation(root)
        .await
        .map_err(|_| refused())
}

struct RegistrationProjections {
    content_source_digest_hex: String,
    capability_ceiling_hash_hex: String,
    native_projection_hash_hex: String,
    attenuation: Value,
}

/// A new registration's content source names the one share key it opens
/// (`encryptionKeyPath`) and that key's digest (`encryptedSymmetricKeyDigestHex`),
/// mutable or immutable. This runs only when a registration is stored;
/// `registration_projections` also validates stored registrations, which keep
/// their original shape.
fn require_bound_content_source(policy: &Value) -> Result<(), (Status, String)> {
    let source = policy
        .get("contentSource")
        .and_then(Value::as_object)
        .ok_or((Status::BadRequest, "content-source-invalid".into()))?;
    if !source.contains_key("encryptionKeyPath") {
        return Err((
            Status::BadRequest,
            "content-source-key-path-required".into(),
        ));
    }
    if !source.contains_key("encryptedSymmetricKeyDigestHex") {
        return Err((
            Status::BadRequest,
            "content-source-key-digest-required".into(),
        ));
    }
    Ok(())
}

/// An org-membership policy names an org issuer this node pins for one of the
/// org rows. Issuers are never looked up; an unlisted or inactive one cannot be named.
fn require_pinned_org_issuer(policy: &Value, issuers: &IssuerSet) -> Result<(), (Status, String)> {
    require_pinned_org_issuer_at(policy, issuers, OffsetDateTime::now_utc())
}

fn require_pinned_org_issuer_at(
    policy: &Value,
    issuers: &IssuerSet,
    now: OffsetDateTime,
) -> Result<(), (Status, String)> {
    let Some(requirement) = policy
        .get("credentialRequirement")
        .and_then(Value::as_object)
        .filter(|projection| is_org_membership_projection(projection))
    else {
        return Ok(());
    };
    let issuer = requirement
        .get("issuerDid")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let supports_active_org = |entry: &crate::issuer_set::IssuerSetEntry| {
        entry.check_now(now).is_ok()
            && (entry.admits(ORG_MEMBERSHIP_VCT, ORG_MEMBERSHIP_PROFILE)
                || entry.admits(ORG_MEMBERSHIP_VCT, ORG_MEMBERSHIP_FREE_PROFILE))
    };
    let pinned = is_org_issuer_did(issuer)
        && match requirement.get("issuerKid") {
            Some(kid) => kid
                .as_str()
                .filter(|kid| !kid.is_empty())
                .and_then(|kid| issuers.resolve_pinned_issuer(issuer, kid))
                .is_some_and(supports_active_org),
            None => issuers.entries_for(issuer).any(supports_active_org),
        };
    if pinned {
        Ok(())
    } else {
        Err((Status::Forbidden, "credential-issuer-untrusted".into()))
    }
}

/// The share key a new registration's content source names, as
/// `registration_projections` validated it: `<encryptionNetwork>/<encryptionKeyPath>`.
fn share_key_location(policy: &Value) -> Result<KeyLocation, (Status, String)> {
    let source = policy.get("contentSource");
    let field = |name| source.and_then(|s| s.get(name)).and_then(Value::as_str);
    let (Some(network), Some(path)) = (field("encryptionNetwork"), field("encryptionKeyPath"))
    else {
        return Err((Status::BadRequest, "content-source-invalid".into()));
    };
    match key_id::parse(&format!("{network}/{path}")) {
        Ok(EncryptionResource::Key(loc)) => Ok(loc),
        _ => Err((Status::BadRequest, "content-source-invalid".into())),
    }
}

fn share_key_error(err: EncryptionServiceError) -> (Status, String) {
    match err {
        EncryptionServiceError::Db(err) => db_error(err),
        other => crate::routes::encryption::map_service_err(other),
    }
}

fn is_compute_binding_content_source(policy: &Value) -> bool {
    policy
        .get("contentSource")
        .and_then(|source| source.get("kind"))
        .and_then(Value::as_str)
        == Some("compute-binding")
}

fn registration_projections(policy: &Value) -> Result<RegistrationProjections, (Status, String)> {
    let object = policy
        .as_object()
        .ok_or((Status::BadRequest, "policy-invalid".into()))?;
    let source = object
        .get("contentSource")
        .and_then(Value::as_object)
        .ok_or((Status::BadRequest, "content-source-invalid".into()))?;
    if source.get("kind").and_then(Value::as_str) == Some("compute-binding") {
        return compute_registration_projections(object, source);
    }
    const SOURCE_KEYS: &[&str] = &[
        "shareId",
        "kvResource",
        "selector",
        "encryptionNetwork",
        "encryptionKeyPath",
        "encryptedSymmetricKeyDigestHex",
        "keyVersion",
        "mode",
        "initialCiphertextDigestHex",
    ];
    if source
        .keys()
        .any(|key| !SOURCE_KEYS.contains(&key.as_str()))
        || source
            .get("shareId")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        || source
            .get("keyVersion")
            .and_then(Value::as_u64)
            .is_none_or(|v| v == 0)
        || !matches!(
            source.get("mode").and_then(Value::as_str),
            Some("mutable" | "immutable")
        )
        || source.get("mode").and_then(Value::as_str) == Some("immutable")
            && source.get("initialCiphertextDigestHex").is_none()
        || source.contains_key("encryptionKeyPath")
            && !source.contains_key("encryptedSymmetricKeyDigestHex")
    {
        return Err((Status::BadRequest, "content-source-invalid".into()));
    }
    for key in [
        "encryptedSymmetricKeyDigestHex",
        "initialCiphertextDigestHex",
    ] {
        if let Some(value) = source.get(key) {
            if !value.as_str().is_some_and(is_lower_hex_digest) {
                return Err((Status::BadRequest, "content-source-digest-invalid".into()));
            }
        }
    }
    let kv_resource = source
        .get("kvResource")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "content-source-invalid".into()))?;
    let (source_space, source_path) = parse_policy_kv_resource(kv_resource)?;
    let selector = source
        .get("selector")
        .and_then(Value::as_str)
        .filter(|value| matches!(*value, "exact" | "prefix"))
        .ok_or((Status::BadRequest, "content-source-invalid".into()))?;
    let encryption_network = source
        .get("encryptionNetwork")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "content-source-invalid".into()))?;
    validate_policy_encryption_network(encryption_network)?;
    let encryption_resource = if let Some(key_path) = source.get("encryptionKeyPath") {
        let share_id = source.get("shareId").and_then(Value::as_str).unwrap();
        let expected_path = format!("share/{share_id}");
        let network = encryption_network
            .parse::<NetworkId>()
            .map_err(|_| (Status::BadRequest, "content-source-invalid".into()))?;
        let leaf = format!("{encryption_network}/{expected_path}");
        if key_path.as_str() != Some(expected_path.as_str())
            || network.name() != "default"
            || network.to_string() != encryption_network
            || !matches!(key_id::parse(&leaf), Ok(EncryptionResource::Key(_)))
        {
            return Err((Status::BadRequest, "content-source-invalid".into()));
        }
        leaf
    } else {
        encryption_network.to_owned()
    };

    let capabilities = object
        .get("capabilityCeiling")
        .and_then(Value::as_array)
        .filter(|values| !values.is_empty())
        .ok_or((Status::BadRequest, "capability-ceiling-invalid".into()))?;
    let mut canonical_capabilities = Vec::new();
    let mut native = Vec::new();
    let mut attenuation = serde_json::Map::new();
    let mut saw_source_kv = false;
    let mut saw_source_encryption = false;
    // A writer-prefix entry is only meaningful when every holder is an
    // account: the org-membership family binds credentials to one.
    let account_bound_requirement = object
        .get("credentialRequirement")
        .and_then(|requirement| requirement.get("profile"))
        .and_then(|profile| profile.get("id"))
        .and_then(Value::as_str)
        == Some(ORG_MEMBERSHIP_PROFILE);
    for capability in capabilities {
        let cap = capability
            .as_object()
            .ok_or((Status::BadRequest, "capability-invalid".into()))?;
        match cap.get("kind").and_then(Value::as_str) {
            Some("kv") => {
                if cap.len() != 4
                    || cap.keys().any(|key| {
                        !["kind", "resource", "selector", "actions"].contains(&key.as_str())
                    })
                {
                    return Err((Status::BadRequest, "capability-invalid".into()));
                }
                let resource = cap
                    .get("resource")
                    .and_then(Value::as_str)
                    .ok_or((Status::BadRequest, "capability-invalid".into()))?;
                let (space, path) = parse_policy_kv_resource(resource)?;
                let kind = cap
                    .get("selector")
                    .and_then(Value::as_str)
                    .filter(|value| {
                        matches!(*value, "exact" | "prefix")
                            || *value == WRITER_PREFIX_SELECTOR && account_bound_requirement
                    })
                    .ok_or((Status::BadRequest, "capability-invalid".into()))?;
                let actions = canonical_policy_actions(cap.get("actions"), true)?;
                // The roots carry a writer-prefix entry as a prefix grant on
                // its resource; the per-writer narrowing happens at mint.
                let caveat = serde_json::json!({
                    "kind": if kind == WRITER_PREFIX_SELECTOR { "prefix" } else { kind },
                    "type": "xyz.tinycloud.resource/selector",
                    "value": resource,
                });
                let mut abilities = serde_json::Map::new();
                for action in &actions {
                    abilities.insert(action.clone(), Value::Array(vec![caveat.clone()]));
                }
                merge_attenuation(&mut attenuation, resource, abilities)?;
                let native_caveat = if kind == WRITER_PREFIX_SELECTOR {
                    serde_json::json!({
                        "kind": WRITER_PREFIX_SELECTOR,
                        "type": "xyz.tinycloud.resource/writer-prefix",
                        "value": resource,
                    })
                } else {
                    caveat
                };
                native.push(serde_json::json!({
                    "service": "tinycloud.kv",
                    "space": space,
                    "path": path,
                    "actions": actions,
                    "caveat": native_caveat,
                }));
                saw_source_kv |= resource == kv_resource
                    && kind == selector
                    && space == source_space
                    && path == source_path;
            }
            Some("encryption") => {
                if cap.len() != 3
                    || cap
                        .keys()
                        .any(|key| !["kind", "resource", "action"].contains(&key.as_str()))
                {
                    return Err((Status::BadRequest, "capability-invalid".into()));
                }
                let resource = cap
                    .get("resource")
                    .and_then(Value::as_str)
                    .ok_or((Status::BadRequest, "capability-invalid".into()))?;
                if source.contains_key("encryptionKeyPath") {
                    validate_policy_encryption_resource(resource)?;
                } else {
                    validate_policy_encryption_network(resource)?;
                }
                if cap.get("action").and_then(Value::as_str) != Some("tinycloud.encryption/decrypt")
                {
                    return Err((Status::BadRequest, "capability-invalid".into()));
                }
                if source.contains_key("encryptionKeyPath") && resource != encryption_resource {
                    return Err((
                        Status::Forbidden,
                        "content-source-capability-mismatch".into(),
                    ));
                }
                if attenuation
                    .insert(
                        resource.to_owned(),
                        serde_json::json!({"tinycloud.encryption/decrypt": [{}]}),
                    )
                    .is_some()
                {
                    return Err((Status::BadRequest, "capability-duplicate".into()));
                }
                native.push(serde_json::json!({
                    "service": "tinycloud.encryption",
                    "space": resource,
                    "path": resource,
                    "actions": ["tinycloud.encryption/decrypt"],
                }));
                saw_source_encryption |= resource == encryption_resource;
            }
            _ => return Err((Status::BadRequest, "capability-invalid".into())),
        }
        canonical_capabilities.push(capability.clone());
    }
    if !saw_source_kv || !saw_source_encryption {
        return Err((
            Status::Forbidden,
            "content-source-capability-mismatch".into(),
        ));
    }
    canonical_capabilities.sort_by_key(canonical_json_value);
    native.sort_by_key(canonical_json_value);
    Ok(RegistrationProjections {
        content_source_digest_hex: domain_digest_hex(
            CONTENT_SOURCE_DOMAIN,
            &Value::Object(source.clone()),
        ),
        capability_ceiling_hash_hex: domain_digest_hex(
            CAPABILITY_CEILING_DOMAIN,
            &Value::Array(canonical_capabilities),
        ),
        native_projection_hash_hex: domain_digest_hex(
            NATIVE_PROJECTION_DOMAIN,
            &Value::Array(native),
        ),
        attenuation: Value::Object(attenuation),
    })
}

fn compute_registration_projections(
    object: &serde_json::Map<String, Value>,
    source: &serde_json::Map<String, Value>,
) -> Result<RegistrationProjections, (Status, String)> {
    const COMPUTE_SOURCE_KEYS: &[&str] = &["kind", "space", "bindingId", "bindingResource"];
    if source.len() != COMPUTE_SOURCE_KEYS.len()
        || source
            .keys()
            .any(|key| !COMPUTE_SOURCE_KEYS.contains(&key.as_str()))
    {
        return Err((Status::BadRequest, "content-source-invalid".into()));
    }
    let space = source
        .get("space")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or((Status::BadRequest, "content-source-invalid".into()))?;
    let parsed_space = space
        .parse::<SpaceId>()
        .map_err(|_| (Status::BadRequest, "content-source-invalid".into()))?;
    let binding_id = source
        .get("bindingId")
        .and_then(Value::as_str)
        .filter(|id| tinycloud_compute::binding::validate_binding_id(id))
        .ok_or((Status::BadRequest, "content-source-invalid".into()))?;
    let binding_resource = source
        .get("bindingResource")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "content-source-invalid".into()))?;
    let (res_space, res_binding_id) = parse_policy_compute_resource(binding_resource)?;
    if parsed_space.to_string() != space || res_space != space || res_binding_id != binding_id {
        return Err((Status::BadRequest, "content-source-invalid".into()));
    }

    let capabilities = object
        .get("capabilityCeiling")
        .and_then(Value::as_array)
        .filter(|values| !values.is_empty())
        .ok_or((Status::BadRequest, "capability-ceiling-invalid".into()))?;
    let mut canonical_capabilities = Vec::with_capacity(capabilities.len());
    let mut native = Vec::with_capacity(capabilities.len());
    let mut attenuation = serde_json::Map::new();
    let mut saw_binding_compute = false;
    for capability in capabilities {
        let cap = capability
            .as_object()
            .ok_or((Status::BadRequest, "capability-invalid".into()))?;
        if cap.get("kind").and_then(Value::as_str) != Some("compute")
            || cap.len() != 3
            || cap
                .keys()
                .any(|key| !["kind", "resource", "action"].contains(&key.as_str()))
        {
            return Err((Status::BadRequest, "capability-invalid".into()));
        }
        let resource = cap
            .get("resource")
            .and_then(Value::as_str)
            .ok_or((Status::BadRequest, "capability-invalid".into()))?;
        let (cap_space, cap_binding_id) = parse_policy_compute_resource(resource)?;
        if cap.get("action").and_then(Value::as_str) != Some("tinycloud.compute/execute") {
            return Err((Status::BadRequest, "capability-invalid".into()));
        }
        if attenuation
            .insert(
                resource.to_owned(),
                serde_json::json!({"tinycloud.compute/execute": [{}]}),
            )
            .is_some()
        {
            return Err((Status::BadRequest, "capability-duplicate".into()));
        }
        native.push(serde_json::json!({
            "service": "tinycloud.compute",
            "space": cap_space,
            "path": format!("bindings/{cap_binding_id}"),
            "actions": ["tinycloud.compute/execute"],
        }));
        saw_binding_compute |= resource == binding_resource;
        canonical_capabilities.push(capability.clone());
    }
    if !saw_binding_compute {
        return Err((
            Status::Forbidden,
            "content-source-capability-mismatch".into(),
        ));
    }
    canonical_capabilities.sort_by_key(canonical_json_value);
    native.sort_by_key(canonical_json_value);
    Ok(RegistrationProjections {
        content_source_digest_hex: domain_digest_hex(
            CONTENT_SOURCE_DOMAIN,
            &Value::Object(source.clone()),
        ),
        capability_ceiling_hash_hex: domain_digest_hex(
            CAPABILITY_CEILING_DOMAIN,
            &Value::Array(canonical_capabilities),
        ),
        native_projection_hash_hex: domain_digest_hex(
            NATIVE_PROJECTION_DOMAIN,
            &Value::Array(native),
        ),
        attenuation: Value::Object(attenuation),
    })
}

pub(crate) fn parse_policy_compute_resource(
    value: &str,
) -> Result<(String, String), (Status, String)> {
    let resource = value
        .parse::<ResourceId>()
        .map_err(|_| (Status::BadRequest, "compute-resource-invalid".into()))?;
    let space_name = resource.space().name().as_str();
    if space_name.eq_ignore_ascii_case("secrets") || space_name.eq_ignore_ascii_case("biometrics") {
        return Err((Status::BadRequest, "compute-resource-invalid".into()));
    }
    let binding_id = resource
        .path()
        .filter(|_| {
            resource.service().as_str() == "compute"
                && resource.query().is_none()
                && resource.fragment().is_none()
        })
        .and_then(|path| path.as_str().strip_prefix("bindings/"))
        .filter(|id| tinycloud_compute::binding::validate_binding_id(id))
        .ok_or((Status::BadRequest, "compute-resource-invalid".into()))?;
    Ok((resource.space().to_string(), binding_id.to_owned()))
}

/// Adds one resource's abilities to a root attenuation. Two ceiling entries
/// on the same resource merge when they grant different actions under the
/// same caveat; any overlap or caveat difference is a duplicate.
fn merge_attenuation(
    attenuation: &mut serde_json::Map<String, Value>,
    resource: &str,
    abilities: serde_json::Map<String, Value>,
) -> Result<(), (Status, String)> {
    let duplicate = || (Status::BadRequest, "capability-duplicate".to_owned());
    match attenuation.get_mut(resource) {
        None => {
            attenuation.insert(resource.to_owned(), Value::Object(abilities));
            Ok(())
        }
        Some(Value::Object(existing)) => {
            for (action, caveats) in abilities {
                if existing.contains_key(&action)
                    || existing.values().any(|present| *present != caveats)
                {
                    return Err(duplicate());
                }
                existing.insert(action, caveats);
            }
            Ok(())
        }
        Some(_) => Err(duplicate()),
    }
}

fn domain_digest_hex(domain: &[u8], value: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(canonical_json_value(value));
    hex::encode(hasher.finalize())
}

fn audit_identifier_digest_hex(domain: &[u8], identifier: &str) -> String {
    domain_digest_hex(domain, &Value::String(identifier.to_owned()))
}

fn is_lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn parse_policy_kv_resource(value: &str) -> Result<(String, String), (Status, String)> {
    // Policy/v2 SDKs use the ordinary TinyCloud resource form so the minted
    // capabilities flow directly through `/delegate` and `/invoke`. Keep the
    // original `tinycloud://<logical-space>/kv/<path>` parser below byte-for-
    // byte compatible for policy/v1 and already-registered documents.
    if !value.starts_with("tinycloud://") {
        let resource = value
            .parse::<ResourceId>()
            .map_err(|_| (Status::BadRequest, "kv-resource-invalid".into()))?;
        let path = resource
            .path()
            .filter(|_| {
                resource.service().as_str() == "kv"
                    && resource.query().is_none()
                    && resource.fragment().is_none()
            })
            .ok_or((Status::BadRequest, "kv-resource-invalid".into()))?;
        if path.as_str().is_empty()
            || path.as_str().starts_with('/')
            || path.as_str().ends_with('/')
            || path.as_str().contains("//")
            || path
                .as_str()
                .split('/')
                .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        {
            return Err((Status::BadRequest, "kv-resource-invalid".into()));
        }
        return Ok((resource.space().to_string(), path.to_string()));
    }
    let rest = value
        .strip_prefix("tinycloud://")
        .ok_or((Status::BadRequest, "kv-resource-invalid".into()))?;
    let (space, path) = rest
        .split_once("/kv/")
        .ok_or((Status::BadRequest, "kv-resource-invalid".into()))?;
    if space.is_empty()
        || space.contains([':', '/', '?', '#', '%'])
        || path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
    {
        return Err((Status::BadRequest, "kv-resource-invalid".into()));
    }
    Ok((space.to_owned(), path.to_owned()))
}

fn validate_policy_encryption_resource(value: &str) -> Result<(), (Status, String)> {
    if validate_policy_encryption_network(value).is_ok()
        || matches!(key_id::parse(value), Ok(EncryptionResource::Key(_)))
    {
        Ok(())
    } else {
        Err((Status::BadRequest, "encryption-resource-invalid".into()))
    }
}

fn validate_policy_encryption_network(value: &str) -> Result<(), (Status, String)> {
    let rest = value
        .strip_prefix("urn:tinycloud:encryption:")
        .ok_or((Status::BadRequest, "encryption-resource-invalid".into()))?;
    let (owner, network) = rest
        .rsplit_once(':')
        .ok_or((Status::BadRequest, "encryption-resource-invalid".into()))?;
    if !owner.starts_with("did:")
        || owner.len() <= 4
        || network.is_empty()
        || network.contains([':', '/', '%', '?', '#'])
    {
        return Err((Status::BadRequest, "encryption-resource-invalid".into()));
    }
    Ok(())
}

fn canonical_policy_actions(
    value: Option<&Value>,
    kv: bool,
) -> Result<Vec<String>, (Status, String)> {
    let array = value
        .and_then(Value::as_array)
        .filter(|values| !values.is_empty())
        .ok_or((Status::BadRequest, "capability-actions-invalid".into()))?;
    let actions = array
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or((Status::BadRequest, "capability-actions-invalid".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut sorted = actions.clone();
    sorted.sort();
    sorted.dedup();
    if sorted != actions
        || kv
            && sorted.iter().any(|action| {
                !matches!(
                    action.as_str(),
                    "tinycloud.kv/del"
                        | "tinycloud.kv/get"
                        | "tinycloud.kv/list"
                        | "tinycloud.kv/metadata"
                        | "tinycloud.kv/put"
                )
            })
    {
        return Err((Status::BadRequest, "capability-actions-invalid".into()));
    }
    Ok(sorted)
}

fn canonical_value_set(values: &[Value]) -> Vec<Vec<u8>> {
    let mut values = values.iter().map(canonical_json_value).collect::<Vec<_>>();
    values.sort();
    values
}

/// Which writer folder a request may name under a writer-prefix entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriterScope<'a> {
    /// No account is bound: writer-prefix entries grant nothing.
    None,
    /// At challenge, before the account is known: any well-formed writer
    /// folder. Mint checks it again against the authenticated account.
    Unbound,
    /// The authenticated account's EIP-55 address (`0x...`).
    Account(&'a str),
}

/// The `0x` EIP-55 address of an account DID, the writer folder its holder
/// may name. Only `did:pkh:eip155:1` accounts write to a team space.
fn writer_address(account_did: &str) -> Option<String> {
    parse_pkh_did(account_did)
        .ok()
        .flatten()
        .filter(|pkh| pkh.chain_id == 1)
        .map(|pkh| pkh.address)
}

/// A key below a writer-prefix entry: `<entry>/<writer>[/<rest>]`, where
/// `<writer>` is a checksummed address the scope allows and no segment is
/// empty, `.`, `..`, or holds `%`, `\` or a control character.
fn writer_prefix_contains(parent: &str, child: &str, scope: WriterScope<'_>) -> bool {
    let Some(rest) = child
        .strip_prefix(parent)
        .and_then(|suffix| suffix.strip_prefix('/'))
    else {
        return false;
    };
    if rest
        .split('/')
        .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        || rest
            .chars()
            .any(|c| c == '%' || c == '\\' || c.is_control())
    {
        return false;
    }
    let writer = rest.split('/').next().unwrap_or_default();
    let checksummed = tinycloud_auth::identity::canonicalize_eip155_address(writer)
        .is_ok_and(|canonical| canonical == writer);
    checksummed
        && match scope {
            WriterScope::None => false,
            WriterScope::Unbound => true,
            WriterScope::Account(address) => writer == address,
        }
}

#[cfg(test)]
fn validate_requested_policy_capabilities(
    requested: &[Value],
    ceiling: &[Value],
) -> Result<Vec<Value>, (Status, String)> {
    validate_requested_policy_capabilities_for(requested, ceiling, WriterScope::None)
}

fn validate_requested_policy_capabilities_for(
    requested: &[Value],
    ceiling: &[Value],
    writer: WriterScope<'_>,
) -> Result<Vec<Value>, (Status, String)> {
    if requested.is_empty() {
        return Err((Status::BadRequest, "requested-capabilities-empty".into()));
    }
    let mut approved = Vec::with_capacity(requested.len());
    for candidate in requested {
        let object = candidate
            .as_object()
            .ok_or((Status::BadRequest, "requested-capability-invalid".into()))?;
        let contained = match object.get("kind").and_then(Value::as_str) {
            Some("kv") => {
                if object.len() != 4
                    || object.keys().any(|key| {
                        !["kind", "resource", "selector", "actions"].contains(&key.as_str())
                    })
                {
                    false
                } else {
                    let resource = object.get("resource").and_then(Value::as_str);
                    let selector = object.get("selector").and_then(Value::as_str);
                    let actions = canonical_policy_actions(object.get("actions"), true)?;
                    resource.is_some_and(|value| parse_policy_kv_resource(value).is_ok())
                        && matches!(selector, Some("exact" | "prefix"))
                        && ceiling.iter().any(|entry| {
                            let Some(parent) = entry.as_object() else {
                                return false;
                            };
                            let parent_resource = parent.get("resource").and_then(Value::as_str);
                            let parent_selector = parent.get("selector").and_then(Value::as_str);
                            let resource_contained =
                                match (parent_resource, resource, parent_selector) {
                                    (Some(parent), Some(child), Some("exact")) => {
                                        parent == child && selector == Some("exact")
                                    }
                                    (Some(parent), Some(child), Some("prefix")) => {
                                        parent == child
                                            || child
                                                .strip_prefix(parent)
                                                .is_some_and(|suffix| suffix.starts_with('/'))
                                    }
                                    (Some(parent), Some(child), Some(WRITER_PREFIX_SELECTOR)) => {
                                        writer_prefix_contains(parent, child, writer)
                                    }
                                    _ => false,
                                };
                            parent.get("kind").and_then(Value::as_str) == Some("kv")
                                && resource_contained
                                && parent.get("actions").and_then(Value::as_array).is_some_and(
                                    |parent_actions| {
                                        actions.iter().all(|action| {
                                            parent_actions
                                                .iter()
                                                .any(|value| value.as_str() == Some(action))
                                        })
                                    },
                                )
                        })
                }
            }
            Some("encryption") => {
                object.len() == 3
                    && object
                        .keys()
                        .all(|key| ["kind", "resource", "action"].contains(&key.as_str()))
                    && object.get("action").and_then(Value::as_str)
                        == Some("tinycloud.encryption/decrypt")
                    && object
                        .get("resource")
                        .and_then(Value::as_str)
                        .is_some_and(|value| validate_policy_encryption_resource(value).is_ok())
                    && ceiling
                        .iter()
                        .any(|entry| canonical_json_value(entry) == canonical_json_value(candidate))
            }
            Some("compute") => {
                object.len() == 3
                    && object
                        .keys()
                        .all(|key| ["kind", "resource", "action"].contains(&key.as_str()))
                    && object.get("action").and_then(Value::as_str)
                        == Some("tinycloud.compute/execute")
                    && object
                        .get("resource")
                        .and_then(Value::as_str)
                        .is_some_and(|value| parse_policy_compute_resource(value).is_ok())
                    && ceiling
                        .iter()
                        .any(|entry| canonical_json_value(entry) == canonical_json_value(candidate))
            }
            _ => false,
        };
        if !contained {
            return Err((
                Status::Forbidden,
                "requested-capability-not-contained".into(),
            ));
        }
        approved.push(candidate.clone());
    }
    approved.sort_by_key(canonical_json_value);
    if approved.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err((Status::BadRequest, "requested-capability-duplicate".into()));
    }
    Ok(approved)
}

fn attenuation_for_policy_capabilities(capabilities: &[Value]) -> Result<Value, (Status, String)> {
    let mut attenuation = serde_json::Map::new();
    for capability in capabilities {
        let object = capability
            .as_object()
            .ok_or((Status::BadRequest, "capability-invalid".into()))?;
        let resource = object
            .get("resource")
            .and_then(Value::as_str)
            .ok_or((Status::BadRequest, "capability-invalid".into()))?;
        let abilities = match object.get("kind").and_then(Value::as_str) {
            Some("kv") => {
                let selector = object
                    .get("selector")
                    .and_then(Value::as_str)
                    .ok_or((Status::BadRequest, "capability-invalid".into()))?;
                let caveat = serde_json::json!({
                    "kind": selector,
                    "type": "xyz.tinycloud.resource/selector",
                    "value": resource,
                });
                let actions = canonical_policy_actions(object.get("actions"), true)?;
                Value::Object(
                    actions
                        .into_iter()
                        .map(|action| (action, Value::Array(vec![caveat.clone()])))
                        .collect(),
                )
            }
            Some("encryption") => serde_json::json!({"tinycloud.encryption/decrypt": [{}]}),
            Some("compute") => serde_json::json!({"tinycloud.compute/execute": [{}]}),
            _ => return Err((Status::BadRequest, "capability-invalid".into())),
        };
        let Value::Object(abilities) = abilities else {
            return Err((Status::BadRequest, "capability-invalid".into()));
        };
        merge_attenuation(&mut attenuation, resource, abilities)?;
    }
    Ok(Value::Object(attenuation))
}

fn attenuation_contains(parent: &Value, child: &Value) -> bool {
    let (Some(parent), Some(child)) = (parent.as_object(), child.as_object()) else {
        return false;
    };
    child.iter().all(|(resource, child_abilities)| {
        let Some(child_abilities) = child_abilities.as_object() else {
            return false;
        };
        child_abilities.iter().all(|(ability, child_caveats)| {
            parent.iter().any(|(parent_resource, parent_abilities)| {
                parent_abilities
                    .as_object()
                    .and_then(|abilities| abilities.get(ability))
                    .is_some_and(|parent_caveats| {
                        attenuation_caveats_contain(
                            parent_resource,
                            parent_caveats,
                            resource,
                            child_caveats,
                        )
                    })
            })
        })
    })
}

fn attenuation_caveats_contain(
    parent_resource: &str,
    parent: &Value,
    child_resource: &str,
    child: &Value,
) -> bool {
    if parent_resource == child_resource
        && canonical_json_value(parent) == canonical_json_value(child)
    {
        return true;
    }
    fn selector(value: &Value) -> Option<(&str, &str)> {
        let values = value.as_array()?;
        if values.len() != 1 {
            return None;
        }
        let object = values[0].as_object()?;
        if object.len() != 3
            || object.get("type").and_then(Value::as_str) != Some("xyz.tinycloud.resource/selector")
            || object
                .keys()
                .any(|key| !["type", "kind", "value"].contains(&key.as_str()))
        {
            return None;
        }
        Some((
            object.get("kind").and_then(Value::as_str)?,
            object.get("value").and_then(Value::as_str)?,
        ))
    }
    let (Some((parent_kind, parent_value)), Some((child_kind, child_value))) =
        (selector(parent), selector(child))
    else {
        return false;
    };
    parent_kind == "prefix"
        && matches!(child_kind, "exact" | "prefix")
        && parent_value == parent_resource
        && child_value == child_resource
        && (child_resource == parent_resource
            || child_resource
                .strip_prefix(parent_resource)
                .is_some_and(|suffix| suffix.starts_with('/')))
}

fn validate_attested_enforcer_binding(
    value: &Value,
    enforcer_did: &str,
    node_did: &str,
    root_expiry: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<Vec<u8>, (Status, String)> {
    let object = value
        .as_object()
        .ok_or((Status::BadRequest, "enforcer-binding-invalid".into()))?;
    const KEYS: &[&str] = &[
        "schema",
        "enforcerDid",
        "nodeAudience",
        "attestationBindingDigestHex",
        "issuedAt",
        "expiresAt",
        "signature",
    ];
    if object.len() != KEYS.len()
        || object.keys().any(|key| !KEYS.contains(&key.as_str()))
        || object.get("schema").and_then(Value::as_str) != Some(ATTESTED_ENFORCER_V2_SCHEMA)
        || object.get("enforcerDid").and_then(Value::as_str) != Some(enforcer_did)
        || object.get("nodeAudience").and_then(Value::as_str) != Some(node_did)
        || !object
            .get("attestationBindingDigestHex")
            .and_then(Value::as_str)
            .is_some_and(is_lower_hex_digest)
    {
        return Err((Status::Forbidden, "enforcer-binding-invalid".into()));
    }
    let binding_material = serde_json::json!({
        "enforcerDid": enforcer_did,
        "nodeAudience": node_did,
    });
    let expected_binding_digest =
        hex::encode(Sha256::digest(canonical_json_value(&binding_material)));
    if object
        .get("attestationBindingDigestHex")
        .and_then(Value::as_str)
        != Some(expected_binding_digest.as_str())
    {
        return Err((Status::Forbidden, "enforcer-binding-invalid".into()));
    }
    let issued_text = object
        .get("issuedAt")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, "enforcer-binding-time-invalid".into()))?;
    let expires_text = object
        .get("expiresAt")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, "enforcer-binding-time-invalid".into()))?;
    let issued = parse_time(issued_text)
        .map_err(|_| (Status::Forbidden, "enforcer-binding-time-invalid".into()))?;
    let expires = parse_time(expires_text)
        .map_err(|_| (Status::Forbidden, "enforcer-binding-time-invalid".into()))?;
    if format_time(issued) != issued_text
        || format_time(expires) != expires_text
        || issued > now
        || expires <= now
        || expires > root_expiry
    {
        return Err((Status::Forbidden, "enforcer-binding-time-invalid".into()));
    }
    verify_signed_json(
        value,
        b"xyz.tinycloud.policy/AttestedEnforcerBinding/v2\0",
        node_did,
    )?;
    Ok(canonical_json_value(value))
}

fn validate_root_pair(
    request: &RegisterRequest,
    policy: &DelegationInfo,
    enforcement: &DelegationInfo,
    node_did: &str,
    projections: &RegistrationProjections,
) -> Result<(), (Status, String)> {
    let policy_role = fact(&policy.delegation, "role");
    let enforcement_role = fact(&enforcement.delegation, "role");
    let policy_owner = request
        .policy
        .get("ownerDid")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "policy-owner-missing".into()))?;
    let policy_id = request
        .policy
        .get("policyId")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "policy-id-missing".into()))?;
    let digest = policy_digest_hex(&request.policy)?;
    let root_attenuation = |delegation: &TinyCloudDelegation| -> Option<Value> {
        let TinyCloudDelegation::Ucan(ucan) = delegation else {
            return None;
        };
        serde_json::to_value(&ucan.payload().attenuation).ok()
    };
    if policy_role != Some("policy-authority")
        || enforcement_role != Some("policy-enforcement")
        || policy.delegator != enforcement.delegator
        || policy.delegator != policy_owner
        || fact(&policy.delegation, "ownerDid") != Some(policy_owner)
        || fact(&enforcement.delegation, "ownerDid") != Some(policy_owner)
        || fact(&policy.delegation, "policyId") != Some(policy_id)
        || fact(&enforcement.delegation, "policyId") != Some(policy_id)
        || fact(&policy.delegation, "policyDigestHex") != Some(digest.as_str())
        || fact(&enforcement.delegation, "policyDigestHex") != Some(digest.as_str())
        || fact(&policy.delegation, "policyCid") != Some(request.policy_cid.as_str())
        || fact(&enforcement.delegation, "policyCid") != Some(request.policy_cid.as_str())
        || policy.expiry != enforcement.expiry
        || policy.not_before != enforcement.not_before
        || policy.not_before.is_none()
        || policy.expiry.is_none()
        || policy.delegate != format!("did:tinycloud:policy:{}", digest)
        || enforcement.delegate != fact(&enforcement.delegation, "enforcerDid").unwrap_or_default()
        || fact(&policy.delegation, "nodeAudience") != Some(node_did)
        || fact(&enforcement.delegation, "nodeAudience") != Some(node_did)
        || fact(&policy.delegation, "contentSourceDigestHex")
            != Some(projections.content_source_digest_hex.as_str())
        || fact(&enforcement.delegation, "contentSourceDigestHex")
            != Some(projections.content_source_digest_hex.as_str())
        || fact(&policy.delegation, "capabilityCeilingHashHex")
            != Some(projections.capability_ceiling_hash_hex.as_str())
        || fact(&enforcement.delegation, "capabilityCeilingHashHex")
            != Some(projections.capability_ceiling_hash_hex.as_str())
        || fact(&policy.delegation, "nativeProjectionHashHex")
            != Some(projections.native_projection_hash_hex.as_str())
        || fact(&enforcement.delegation, "nativeProjectionHashHex")
            != Some(projections.native_projection_hash_hex.as_str())
        || root_attenuation(&policy.delegation).as_ref() != Some(&projections.attenuation)
        || root_attenuation(&enforcement.delegation).as_ref() != Some(&projections.attenuation)
        || canonical_root_capabilities(policy) != canonical_root_capabilities(enforcement)
    {
        return Err((Status::Forbidden, "sibling-root-mismatch".into()));
    }
    let created_at = request
        .policy
        .get("createdAt")
        .and_then(Value::as_str)
        .ok_or((Status::BadRequest, "policy-time-invalid".into()))
        .and_then(|value| {
            parse_time(value).map_err(|_| (Status::BadRequest, "policy-time-invalid".into()))
        })?;
    let policy_expires_at = request
        .policy
        .get("expiresAt")
        .and_then(Value::as_str)
        .map(parse_time)
        .transpose()
        .map_err(|_| (Status::BadRequest, "policy-time-invalid".into()))?;
    if policy
        .not_before
        .is_some_and(|not_before| not_before < created_at)
        || policy_expires_at.is_some_and(|expires_at| {
            policy
                .expiry
                .is_some_and(|root_expiry| root_expiry > expires_at)
        })
    {
        return Err((Status::Forbidden, "root-validity-outside-policy".into()));
    }
    if request.policy_cid.is_empty()
        || request.policy_cid == session_cid_from_bytes(request.policy_root.as_bytes())
        || request.policy_cid == session_cid_from_bytes(request.enforcement_root.as_bytes())
    {
        return Err((Status::Forbidden, "policy-cid-invalid".into()));
    }
    Ok(())
}

fn canonical_root_capabilities(value: &DelegationInfo) -> Vec<Vec<u8>> {
    let mut capabilities = value
        .capabilities
        .iter()
        .filter_map(|capability| serde_json::to_value(capability).ok())
        .map(|capability| canonical_json_value(&capability))
        .collect::<Vec<_>>();
    capabilities.sort();
    capabilities
}

fn root_expiry(value: &str) -> Result<String, ()> {
    let event = decode_delegation(value).map_err(|_| ())?;
    event.0.expiry.map(format_time).ok_or(())
}

fn canonical_json(value: &Value) -> Result<Vec<u8>, (Status, String)> {
    Ok(canonical_json_value(value))
}
fn canonical_json_value(value: &Value) -> Vec<u8> {
    tinycloud_core::policy_capability::jcs::canonicalize(value)
}

fn status_field(bytes: &[u8], name: &str) -> Option<String> {
    serde_json::from_slice::<Value>(bytes)
        .ok()?
        .as_object()?
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn digest_value(value: &Value) -> String {
    hex::encode(Sha256::digest(canonical_json_value(value)))
}

fn policy_digest_hex(policy: &Value) -> Result<String, (Status, String)> {
    let mut unsigned = policy
        .as_object()
        .cloned()
        .ok_or((Status::BadRequest, "policy-invalid".into()))?;
    unsigned.remove("policyId");
    unsigned.remove("signature");
    let schema = policy
        .get("schema")
        .and_then(Value::as_str)
        .filter(|schema| matches!(*schema, POLICY_V1_SCHEMA | POLICY_V2_SCHEMA))
        .ok_or((Status::BadRequest, "policy-schema-unsupported".into()))?;
    let mut preimage = schema.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&canonical_json_value(&Value::Object(unsigned)));
    Ok(hex::encode(Sha256::digest(preimage)))
}

fn validate_registration_projection(
    registration: &policy_v3_registration::Model,
) -> Result<Value, (Status, String)> {
    let policy: Value = serde_json::from_slice(&registration.policy_bytes)
        .map_err(|_| (Status::Forbidden, "policy-registration-corrupt".into()))?;
    if canonical_json_value(&policy) != registration.policy_bytes {
        return Err((Status::Forbidden, "policy-registration-corrupt".into()));
    }
    validate_policy_document(
        &policy,
        &registration.policy_bytes,
        &registration.policy_cid,
    )?;
    let projections = registration_projections(&policy)?;
    if policy_digest_hex(&policy)? != registration.policy_digest_hex
        || policy.get("ownerDid").and_then(Value::as_str) != Some(registration.owner_did.as_str())
        || projections.content_source_digest_hex != registration.content_source_digest_hex
        || projections.native_projection_hash_hex != registration.native_projection_hash_hex
    {
        return Err((
            Status::Forbidden,
            "policy-registration-projection-mismatch".into(),
        ));
    }
    Ok(policy)
}

struct ClaimPresentationContext<'a> {
    challenge_id: &'a str,
    nonce: &'a str,
    policy_cid: &'a str,
    owner_did: &'a str,
    recipient_did: &'a str,
    authenticated_account_owner: Option<&'a str>,
    now: OffsetDateTime,
}

fn validate_claim_and_presentation(
    claim: &Value,
    presentation: &Value,
    context: &ClaimPresentationContext<'_>,
) -> Result<(), (Status, String)> {
    let ClaimPresentationContext {
        challenge_id,
        nonce,
        policy_cid,
        owner_did,
        recipient_did,
        now,
        ..
    } = context;
    let claim = claim
        .as_object()
        .ok_or((Status::BadRequest, "claim-invalid".into()))?;
    let presentation = presentation
        .as_object()
        .ok_or((Status::BadRequest, "presentation-invalid".into()))?;
    const CLAIM_KEYS: &[&str] = &[
        "schema",
        "jti",
        "challengeId",
        "nonce",
        "policyCid",
        "issuerDid",
        "subjectDid",
        "holderDid",
        "recipientDid",
        "requestedCapabilities",
        "credentialEvidence",
        "issuedAt",
        "expiresAt",
        "signature",
    ];
    const PRESENTATION_KEYS: &[&str] = &[
        "schema",
        "jti",
        "challengeId",
        "nonce",
        "policyCid",
        "holderDid",
        "subjectDid",
        "requestedCapabilities",
        "vpBytesBase64",
        "issuedAt",
        "expiresAt",
        "signature",
    ];
    if claim.len() != CLAIM_KEYS.len()
        || claim.keys().any(|key| !CLAIM_KEYS.contains(&key.as_str()))
        || presentation.len() != PRESENTATION_KEYS.len()
        || presentation
            .keys()
            .any(|key| !PRESENTATION_KEYS.contains(&key.as_str()))
        || claim.get("schema").and_then(Value::as_str) != Some("xyz.tinycloud.policy/claim/v2")
        || presentation.get("schema").and_then(Value::as_str)
            != Some("xyz.tinycloud.policy/presentation/v2")
    {
        return Err((
            Status::BadRequest,
            "claim-or-presentation-schema-invalid".into(),
        ));
    }
    if claim.get("policyCid").and_then(Value::as_str) != Some(policy_cid)
        || presentation.get("policyCid").and_then(Value::as_str) != Some(policy_cid)
        || claim.get("issuerDid").and_then(Value::as_str) != Some(owner_did)
        || claim.get("subjectDid").and_then(Value::as_str) != Some(recipient_did)
        || presentation.get("subjectDid").and_then(Value::as_str) != Some(recipient_did)
    {
        return Err((Status::Forbidden, "claim-principal-binding-invalid".into()));
    }
    for (object, name) in [(claim, "claim"), (presentation, "presentation")] {
        if object.get("challengeId").and_then(Value::as_str) != Some(challenge_id)
            || object.get("nonce").and_then(Value::as_str) != Some(nonce)
            || object.get("jti").and_then(Value::as_str).is_none()
        {
            return Err((Status::Forbidden, format!("{name}-binding-invalid")));
        }
        let signature = object
            .get("signature")
            .and_then(Value::as_object)
            .ok_or((Status::Forbidden, format!("{name}-signature-missing")))?;
        if signature.len() != 3
            || signature
                .keys()
                .any(|key| !["suite", "signerDid", "value"].contains(&key.as_str()))
            || signature.get("suite").and_then(Value::as_str) != Some("Ed25519")
            || signature.get("signerDid").and_then(Value::as_str).is_none()
            || signature.get("value").and_then(Value::as_str).is_none()
        {
            return Err((Status::Forbidden, format!("{name}-signature-invalid")));
        }
        let expected_signer = if name == "claim" {
            owner_did
        } else {
            recipient_did
        };
        if signature.get("signerDid").and_then(Value::as_str) != Some(expected_signer) {
            return Err((Status::Forbidden, format!("{name}-signer-untrusted")));
        }
        let mut unsigned = Value::Object(object.clone());
        unsigned
            .as_object_mut()
            .expect("object was created from a map")
            .remove("signature");
        let domain = if name == "claim" {
            b"xyz.tinycloud.policy/Claim/v2\0".as_slice()
        } else {
            b"xyz.tinycloud.policy/Presentation/v2\0".as_slice()
        };
        let mut signed = domain.to_vec();
        signed.extend_from_slice(&canonical_json_value(&unsigned));
        let signature_bytes = decode_config(
            signature
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            URL_SAFE_NO_PAD,
        )
        .map_err(|_| (Status::Forbidden, format!("{name}-signature-invalid")))?;
        if signature_bytes.len() != 64 {
            return Err((Status::Forbidden, format!("{name}-signature-invalid")));
        }
        tinycloud_auth::share_email_evidence::verify_detached_ed25519(
            expected_signer,
            &Sha256::digest(signed),
            &signature_bytes,
        )
        .map_err(|_| (Status::Forbidden, format!("{name}-signature-invalid")))?;
    }
    if presentation
        .get("holderDid")
        .and_then(Value::as_str)
        .is_none()
    {
        return Err((Status::Forbidden, "presentation-holder-missing".into()));
    }
    if presentation.get("holderDid").and_then(Value::as_str) != Some(recipient_did)
        || claim.get("recipientDid").and_then(Value::as_str) != Some(recipient_did)
    {
        return Err((Status::Forbidden, "recipient-binding-invalid".into()));
    }
    for (object, label) in [(claim, "claim"), (presentation, "presentation")] {
        let issued = object
            .get("issuedAt")
            .and_then(Value::as_str)
            .ok_or((Status::Forbidden, format!("{label}-time-invalid")))?;
        let expires = object
            .get("expiresAt")
            .and_then(Value::as_str)
            .ok_or((Status::Forbidden, format!("{label}-time-invalid")))?;
        let issued_at =
            parse_time(issued).map_err(|_| (Status::Forbidden, format!("{label}-time-invalid")))?;
        let expires_at = parse_time(expires)
            .map_err(|_| (Status::Forbidden, format!("{label}-time-invalid")))?;
        if format_time(issued_at) != issued
            || format_time(expires_at) != expires
            || issued_at > *now
            || expires_at <= *now
            || expires_at - issued_at > Duration::seconds(300)
        {
            return Err((Status::Forbidden, format!("{label}-time-invalid")));
        }
    }
    credential_evidence_digest(
        claim
            .get("credentialEvidence")
            .ok_or((Status::Forbidden, "credential-evidence-missing".into()))?,
    )?;
    if claim["credentialEvidence"]
        .as_array()
        .is_none_or(|evidence| {
            evidence.iter().any(|descriptor| {
                descriptor.get("issuerDid").and_then(Value::as_str) != Some(owner_did)
                    || descriptor.get("subjectDid").and_then(Value::as_str) != Some(recipient_did)
            })
        })
    {
        return Err((
            Status::Forbidden,
            "credential-principal-binding-invalid".into(),
        ));
    }
    let vp = presentation
        .get("vpBytesBase64")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, "presentation-bytes-missing".into()))?;
    if decode_config(vp, URL_SAFE_NO_PAD).is_err() {
        return Err((Status::Forbidden, "presentation-bytes-invalid".into()));
    }
    Ok(())
}

fn credential_evidence_digest(value: &Value) -> Result<String, (Status, String)> {
    let evidence = value
        .as_array()
        .filter(|items| !items.is_empty())
        .ok_or((Status::Forbidden, "credential-evidence-invalid".into()))?;
    let mut normalized = Vec::with_capacity(evidence.len());
    for descriptor in evidence {
        let object = descriptor
            .as_object()
            .ok_or((Status::Forbidden, "credential-evidence-invalid".into()))?;
        if object.len() != 4
            || object.keys().any(|key| {
                !["format", "issuerDid", "subjectDid", "digestHex"].contains(&key.as_str())
            })
            || object
                .get("format")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || object
                .get("issuerDid")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || object
                .get("subjectDid")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || !object
                .get("digestHex")
                .and_then(Value::as_str)
                .is_some_and(is_lower_hex_digest)
        {
            return Err((Status::Forbidden, "credential-evidence-invalid".into()));
        }
        normalized.push(descriptor.clone());
    }
    normalized.sort_by_key(canonical_json_value);
    Ok(domain_digest_hex(
        b"xyz.tinycloud.policy/CredentialEvidence/v1\0",
        &Value::Array(normalized),
    ))
}

struct CredentialAdmission {
    claim_jti: String,
    credential_id: String,
    presentation_jti: Option<String>,
    credential_digest: String,
    envelope_digest_hex: String,
    presentation_digest_hex: String,
    credential_space_owner_did: Option<String>,
    /// A session never outlives the credential that admitted it.
    credential_expires_at: Option<OffsetDateTime>,
}

struct AccountOwnerProof {
    cid: tinycloud_auth::ipld_core::cid::Cid,
    row: delegation_model::Model,
    owner_did: String,
    space: SpaceId,
    expires_at: Option<OffsetDateTime>,
    // Canonical identities, not the chosen legacy row, remain guarded until
    // admission commits or rolls back. Revoke uses these same guards exclusive.
    _chain_guards: Vec<tokio::sync::OwnedRwLockReadGuard<()>>,
}

/// Authenticate the policy/v2 credential owner from an already-admitted
/// ordinary TinyCloud account session. The CID is only an address: authority
/// comes from the exact stored CACAO bytes, their current signature/time, the
/// separately addressed credentials-space authority, the holder audience,
/// and the hosted-space and revocation state in this Node.
async fn authenticate_account_owner(
    authorization_cid: Option<&str>,
    credential_space_id: Option<&str>,
    holder_did: &str,
    runtime: &PolicyV3Runtime,
    tinycloud: &crate::TinyCloud,
) -> Result<AccountOwnerProof, (Status, String)> {
    let cid = authorization_cid
        .ok_or((Status::BadRequest, "account-authorization-required".into()))?
        .parse::<tinycloud_auth::ipld_core::cid::Cid>()
        .map_err(|_| (Status::Forbidden, "account-authorization-invalid".into()))?;
    let (row, event) = tinycloud
        .load_signed_delegation(cid)
        .await
        .map_err(|error| {
            authorization_failure(policy_refusal(error, "account-authorization-invalid"))
        })?
        .ok_or((Status::Forbidden, "account-authorization-missing".into()))?;
    if event.0.delegation_mode == tinycloud_core::util::DelegationMode::Invalid {
        return Err((Status::Forbidden, "account-authorization-invalid".into()));
    }
    if !holder_did.starts_with("did:key:") {
        return Err((Status::Forbidden, "account-holder-invalid".into()));
    }
    if !event.0.parents.is_empty() {
        return Err((Status::Forbidden, "account-authorization-not-root".into()));
    }
    if event.0.delegate != holder_did {
        return Err((
            Status::Forbidden,
            "account-authorization-audience-invalid".into(),
        ));
    }
    if row.delegator != event.0.delegator
        || row.delegatee != event.0.delegate
        || row.expiry != event.0.expiry
        || row.not_before != event.0.not_before
        || row.issued_at != event.0.issued_at
    {
        return Err((
            Status::Forbidden,
            "account-authorization-projection-invalid".into(),
        ));
    }
    let TinyCloudDelegation::Cacao(cacao) = &event.0.delegation else {
        return Err((Status::Forbidden, "account-authorization-not-cacao".into()));
    };
    cacao.verify().await.map_err(|_| {
        (
            Status::Forbidden,
            "account-authorization-signature-invalid".into(),
        )
    })?;
    if !cacao.payload().valid_now() {
        return Err((Status::Forbidden, "account-authorization-inactive".into()));
    }

    let owner_did = event.0.delegator.clone();
    if parse_pkh_did(&owner_did)
        .map_err(|_| (Status::Forbidden, "credential-space-owner-invalid".into()))?
        .is_none()
    {
        return Err((Status::Forbidden, "credential-space-owner-invalid".into()));
    }
    let credentials_space = credential_space_id
        .ok_or((Status::BadRequest, "credential-space-required".into()))?
        .parse::<SpaceId>()
        .map_err(|_| (Status::Forbidden, "credential-space-invalid".into()))?;
    if credentials_space.name().as_str() != "credentials"
        || parse_pkh_did(credentials_space.did().as_str())
            .map_err(|_| (Status::Forbidden, "credential-space-invalid".into()))?
            .is_none()
        || !did_principal_matches(credentials_space.did().as_str(), &owner_did)
    {
        return Err((
            Status::Forbidden,
            "credential-space-owner-binding-invalid".into(),
        ));
    }
    // The holder is a session of the owner's.
    if tinycloud
        .is_own_principal(holder_did, std::iter::once(&credentials_space))
        .await
        .map_err(|error| (Status::InternalServerError, error.to_string()))?
    {
        return Err((Status::Forbidden, "account-holder-invalid".into()));
    }
    let hosted_credentials_space = tinycloud_core::types::Resource::from(
        credentials_space
            .clone()
            .to_resource("space".parse().map_err(bad)?, None, None, None),
    );
    let credential_namespace =
        tinycloud_core::types::Resource::from(credentials_space.clone().to_resource(
            "kv".parse().map_err(bad)?,
            Some("v1/".parse().map_err(bad)?),
            None,
            None,
        ));
    let hosts_space = event.0.capabilities.iter().any(|capability| {
        capability.ability.as_ref().as_ref() == "tinycloud.space/host"
            && capability.resource == hosted_credentials_space
    });
    let controls_credential_namespace =
        ["tinycloud.kv/get", "tinycloud.kv/put"]
            .iter()
            .all(|ability| {
                event.0.capabilities.iter().any(|capability| {
                    capability.ability.as_ref().as_ref() == *ability
                        && credential_namespace.extends(&capability.resource)
                })
            });
    if !hosts_space && !controls_credential_namespace {
        return Err((
            Status::Forbidden,
            "account-authorization-capability-mismatch".into(),
        ));
    }
    let chain_guards = tinycloud
        .guard_delegation_chains(&[row.id])
        .await
        .map_err(db_error)?;
    if revocation::is_revoked(&runtime.conn, &row.id)
        .await
        .map_err(db_error)?
        || signed_out(&runtime.conn, holder_did).await?
        || space::Entity::find_by_id(SpaceIdWrap(credentials_space.clone()))
            .one(&runtime.conn)
            .await
            .map_err(db_error)?
            .is_none()
    {
        return Err((Status::Forbidden, "account-authorization-inactive".into()));
    }
    Ok(AccountOwnerProof {
        cid,
        row,
        owner_did,
        space: credentials_space,
        expires_at: event.0.expiry,
        _chain_guards: chain_guards,
    })
}

/// Whether the session key `did` signed out (`POST /session/retire`).
async fn signed_out<C: ConnectionTrait>(db: &C, did: &str) -> Result<bool, (Status, String)> {
    Ok(
        session_retire::live_retired_at(db, did, OffsetDateTime::now_utc())
            .await
            .map_err(db_error)?
            .is_some(),
    )
}

/// Checks `proof` again in the mint's `transaction`, which holds the retire
/// lock of its holder.
async fn validate_locked_account_owner(
    transaction: &DatabaseTransaction,
    proof: &AccountOwnerProof,
) -> Result<(), (Status, String)> {
    let locked = delegation_model::Entity::find_by_id(proof.row.id)
        .lock_exclusive()
        .one(transaction)
        .await
        .map_err(db_error)?
        .ok_or((Status::Conflict, "account-authorization-changed".into()))?;
    if locked != proof.row
        || locked.id != tinycloud_core::hash::Hash::from(proof.cid)
        || proof
            .expires_at
            .is_some_and(|expires_at| expires_at <= OffsetDateTime::now_utc())
        || revocation::is_revoked(transaction, &locked.id)
            .await
            .map_err(db_error)?
        || signed_out(transaction, &proof.row.delegatee).await?
        || space::Entity::find_by_id(SpaceIdWrap(proof.space.clone()))
            .one(transaction)
            .await
            .map_err(db_error)?
            .is_none()
    {
        return Err((Status::Conflict, "account-authorization-changed".into()));
    }
    Ok(())
}

fn validate_credential_admission_v3(
    requirement: &Value,
    credential: &Value,
    presentation: &Value,
    policy: &Value,
    context: &ClaimPresentationContext<'_>,
    runtime: &PolicyV3Runtime,
    requested_capabilities: &[Value],
) -> Result<CredentialAdmission, (Status, String)> {
    let projection = validate_policy_credential_requirement(
        policy
            .get("credentialRequirement")
            .ok_or((Status::Forbidden, "credential-requirement-missing".into()))?,
    )?;
    validate_request_local_requirement(requirement, projection)?;
    if runtime.credential_issuers.is_empty() {
        return Err((
            Status::ServiceUnavailable,
            "credential-issuer-unavailable".into(),
        ));
    }
    let verified = verify_opencredentials_credential_for(
        credential,
        requirement,
        projection,
        &runtime.credential_issuers,
        context.recipient_did,
        context.authenticated_account_owner,
        context.now,
    )?;
    let presentation = presentation
        .as_object()
        .ok_or((Status::BadRequest, "presentation-invalid".into()))?;
    const PRESENTATION_KEYS: &[&str] = &[
        "schema",
        "jti",
        "challengeId",
        "nonce",
        "policyCid",
        "nodeAudience",
        "holderDid",
        "subjectDid",
        "credentialSpaceOwnerDid",
        "credentialDigest",
        "requirementDigest",
        "descriptorDigest",
        "requestedCapabilities",
        "issuedAt",
        "expiresAt",
        "signature",
    ];
    let presentation_jti_opt = presentation
        .get("jti")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    if presentation.len() != PRESENTATION_KEYS.len()
        || presentation
            .keys()
            .any(|key| !PRESENTATION_KEYS.contains(&key.as_str()))
        || presentation.get("schema").and_then(Value::as_str)
            != Some(CREDENTIAL_PRESENTATION_V3_SCHEMA)
        || presentation_jti_opt.is_none()
        || presentation.get("challengeId").and_then(Value::as_str) != Some(context.challenge_id)
        || presentation.get("nonce").and_then(Value::as_str) != Some(context.nonce)
        || presentation.get("policyCid").and_then(Value::as_str) != Some(context.policy_cid)
        || presentation.get("nodeAudience").and_then(Value::as_str)
            != Some(runtime.node_did.as_str())
        || presentation.get("holderDid").and_then(Value::as_str) != Some(context.recipient_did)
        || presentation.get("subjectDid").and_then(Value::as_str) != Some(context.recipient_did)
        || presentation.get("credentialDigest").and_then(Value::as_str)
            != Some(verified.credential_digest.as_str())
        || presentation
            .get("requirementDigest")
            .and_then(Value::as_str)
            != projection.get("requirementDigest").and_then(Value::as_str)
        || presentation.get("descriptorDigest").and_then(Value::as_str)
            != Some(verified.descriptor_digest.as_str())
        || canonical_value_set(
            presentation
                .get("requestedCapabilities")
                .and_then(Value::as_array)
                .ok_or((
                    Status::Forbidden,
                    "presentation-capabilities-mismatch".into(),
                ))?,
        ) != canonical_value_set(requested_capabilities)
    {
        return Err((
            Status::Forbidden,
            "credential-presentation-binding-invalid".into(),
        ));
    }
    let account_owner = presentation
        .get("credentialSpaceOwnerDid")
        .and_then(Value::as_str)
        .ok_or((
            Status::Forbidden,
            "credential-space-owner-binding-invalid".into(),
        ))?;
    if Some(account_owner) != context.authenticated_account_owner {
        return Err((
            Status::Forbidden,
            "credential-space-owner-binding-invalid".into(),
        ));
    }
    let signer = validate_v3_presentation_signature(presentation, context.recipient_did)?;
    if signer != context.recipient_did {
        return Err((Status::Forbidden, "presentation-signer-untrusted".into()));
    }
    validate_fresh_window(presentation, context.now, "presentation")?;
    let Some(presentation_jti) = presentation_jti_opt else {
        return Err((
            Status::Forbidden,
            "credential-presentation-binding-invalid".into(),
        ));
    };
    let (claim_jti, presentation_jti) = if is_org_membership_projection(projection) {
        (
            presentation_replay_key(
                CREDENTIAL_PRESENTATION_V3_SCHEMA,
                context.recipient_did,
                presentation_jti,
            ),
            Some(presentation_jti.to_owned()),
        )
    } else {
        (verified.credential_id.clone(), None)
    };
    Ok(CredentialAdmission {
        claim_jti,
        credential_id: verified.credential_id,
        presentation_jti,
        credential_digest: verified.credential_digest,
        envelope_digest_hex: digest_value(credential),
        presentation_digest_hex: hex::encode(Sha256::digest(canonical_json_value(&Value::Object(
            presentation.clone(),
        )))),
        credential_space_owner_did: Some(account_owner.to_owned()),
        credential_expires_at: Some(verified.expires_at),
    })
}

fn validate_credential_admission_v4(
    requirement: &Value,
    credential: &Value,
    presentation: &Value,
    policy: &Value,
    context: &ClaimPresentationContext<'_>,
    runtime: &PolicyV3Runtime,
    requested_capabilities: &[Value],
) -> Result<CredentialAdmission, (Status, String)> {
    let projection = validate_policy_credential_requirement(
        policy
            .get("credentialRequirement")
            .ok_or((Status::Forbidden, "credential-requirement-missing".into()))?,
    )?;
    validate_request_local_requirement(requirement, projection)?;
    // Org-membership credentials are bound to an account; the accountless
    // path has none to compare them with.
    if is_org_membership_projection(projection) {
        return Err((
            Status::Forbidden,
            "credential-profile-requires-account".into(),
        ));
    }
    if runtime.credential_issuers.is_empty() {
        return Err((
            Status::ServiceUnavailable,
            "credential-issuer-unavailable".into(),
        ));
    }
    let verified = verify_opencredentials_credential(
        credential,
        requirement,
        projection,
        &runtime.credential_issuers,
        context.recipient_did,
        context.now,
    )?;
    let presentation_jti = validate_accountless_presentation_v4(
        presentation,
        context,
        runtime,
        requested_capabilities,
        &verified.credential_digest,
        projection
            .get("requirementDigest")
            .and_then(Value::as_str)
            .ok_or((Status::Forbidden, "credential-requirement-invalid".into()))?,
        projection
            .get("descriptorDigest")
            .and_then(Value::as_str)
            .ok_or((Status::Forbidden, "credential-requirement-invalid".into()))?,
    )?;
    let claim_jti = presentation_replay_key(
        CREDENTIAL_PRESENTATION_V4_SCHEMA,
        context.recipient_did,
        &presentation_jti,
    );
    Ok(CredentialAdmission {
        claim_jti,
        credential_id: verified.credential_id,
        presentation_jti: Some(presentation_jti),
        credential_digest: verified.credential_digest,
        envelope_digest_hex: digest_value(credential),
        presentation_digest_hex: hex::encode(Sha256::digest(canonical_json_value(presentation))),
        credential_space_owner_did: None,
        credential_expires_at: Some(verified.expires_at),
    })
}

fn presentation_replay_key(schema: &str, holder_did: &str, presentation_jti: &str) -> String {
    let value = serde_json::json!({
        "schema": schema,
        "holderDid": holder_did,
        "jti": presentation_jti,
    });
    let mut preimage = b"xyz.tinycloud.policy/PresentationReplay/v1\0".to_vec();
    preimage.extend_from_slice(&canonical_json_value(&value));
    format!(
        "presentation:{}",
        encode_config(Sha256::digest(preimage), URL_SAFE_NO_PAD)
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_accountless_presentation_v4(
    presentation: &Value,
    context: &ClaimPresentationContext<'_>,
    runtime: &PolicyV3Runtime,
    requested_capabilities: &[Value],
    credential_digest: &str,
    requirement_digest: &str,
    descriptor_digest: &str,
) -> Result<String, (Status, String)> {
    let presentation = presentation
        .as_object()
        .ok_or((Status::BadRequest, "presentation-invalid".into()))?;
    const PRESENTATION_KEYS: &[&str] = &[
        "schema",
        "jti",
        "challengeId",
        "nonce",
        "policyCid",
        "nodeAudience",
        "holderDid",
        "subjectDid",
        "credentialDigest",
        "requirementDigest",
        "descriptorDigest",
        "requestedCapabilities",
        "issuedAt",
        "expiresAt",
        "signature",
    ];
    let jti = presentation
        .get("jti")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or((
            Status::Forbidden,
            "credential-presentation-binding-invalid".into(),
        ))?;
    let holder = presentation.get("holderDid").and_then(Value::as_str);
    if presentation.len() != PRESENTATION_KEYS.len()
        || presentation
            .keys()
            .any(|key| !PRESENTATION_KEYS.contains(&key.as_str()))
        || presentation.get("schema").and_then(Value::as_str)
            != Some(CREDENTIAL_PRESENTATION_V4_SCHEMA)
        || presentation.get("challengeId").and_then(Value::as_str) != Some(context.challenge_id)
        || presentation.get("nonce").and_then(Value::as_str) != Some(context.nonce)
        || presentation.get("policyCid").and_then(Value::as_str) != Some(context.policy_cid)
        || presentation.get("nodeAudience").and_then(Value::as_str)
            != Some(runtime.node_did.as_str())
        || holder != Some(context.recipient_did)
        || presentation.get("subjectDid").and_then(Value::as_str) != holder
        || !context.recipient_did.starts_with("did:key:")
        || ['#', '?', '/']
            .iter()
            .any(|separator| context.recipient_did.contains(*separator))
        || presentation.get("credentialDigest").and_then(Value::as_str) != Some(credential_digest)
        || presentation
            .get("requirementDigest")
            .and_then(Value::as_str)
            != Some(requirement_digest)
        || presentation.get("descriptorDigest").and_then(Value::as_str) != Some(descriptor_digest)
        || canonical_value_set(
            presentation
                .get("requestedCapabilities")
                .and_then(Value::as_array)
                .ok_or((
                    Status::Forbidden,
                    "presentation-capabilities-mismatch".into(),
                ))?,
        ) != canonical_value_set(requested_capabilities)
    {
        return Err((
            Status::Forbidden,
            "credential-presentation-binding-invalid".into(),
        ));
    }
    validate_presentation_signature(
        presentation,
        context.recipient_did,
        CREDENTIAL_PRESENTATION_V4_DOMAIN,
    )?;
    validate_fresh_window(presentation, context.now, "presentation")?;
    Ok(jti.to_owned())
}

fn validate_request_local_requirement(
    requirement: &Value,
    projection: &serde_json::Map<String, Value>,
) -> Result<(), (Status, String)> {
    let object = requirement
        .as_object()
        .ok_or((Status::BadRequest, "credential-requirement-invalid".into()))?;
    const REQUIRED_KEYS: &[&str] = &["type", "version", "profile", "credentialType", "claims"];
    const ALLOWED_KEYS: &[&str] = &[
        "type",
        "version",
        "profile",
        "credentialType",
        "claims",
        "maxAgeSeconds",
        "admittedRows",
    ];
    let org_family = is_org_membership_projection(projection);
    if object
        .keys()
        .any(|key| !ALLOWED_KEYS.contains(&key.as_str()))
        || object.contains_key("admittedRows") != org_family
        || org_family && !valid_org_membership_requirement(object, projection)
        || !REQUIRED_KEYS.iter().all(|key| object.contains_key(*key))
        || object.get("type").and_then(Value::as_str) != Some("TinyCloudCredentialRequirement")
        || object.get("version").and_then(Value::as_u64) != Some(1)
        || !versioned_identifier(object.get("profile"))
        || !versioned_identifier(object.get("credentialType"))
        || object.get("profile") != projection.get("profile")
        || object.get("credentialType") != projection.get("credentialType")
        || object
            .get("claims")
            .and_then(Value::as_object)
            .is_none_or(|claims| {
                // Only the org family admits every holder of a credential;
                // every other requirement names at least one claim.
                claims.is_empty() && !org_family
                    || claims.iter().any(|(name, value)| {
                        name.is_empty()
                            || name.len() > 128
                            || value
                                .as_str()
                                .is_none_or(|value| value.is_empty() || value.len() > 4096)
                    })
            })
        || object.get("maxAgeSeconds").is_some_and(|value| {
            value
                .as_u64()
                .is_none_or(|seconds| seconds == 0 || seconds > i64::MAX as u64)
        })
        || projection.get("requirementDigest").and_then(Value::as_str)
            != Some(canonical_digest_base64url(requirement).as_str())
    {
        return Err((
            Status::Forbidden,
            "credential-requirement-substituted".into(),
        ));
    }
    Ok(())
}

/// The org-membership parts of a request-local requirement: claims limited
/// to `role` and `membershipType`, `maxAgeSeconds` within the paid row's
/// lifetime, and `admittedRows` naming exactly the paid row (with the policy's
/// descriptor digest) and then the free row.
fn valid_org_membership_requirement(
    object: &serde_json::Map<String, Value>,
    projection: &serde_json::Map<String, Value>,
) -> bool {
    let claims_ok = object
        .get("claims")
        .and_then(Value::as_object)
        .is_some_and(|claims| {
            claims.iter().all(|(name, value)| {
                ORG_MEMBERSHIP_CLAIMS.contains(&name.as_str())
                    && value.as_str().is_some_and(|value| match name.as_str() {
                        "role" => matches!(value, "member" | "admin"),
                        _ => is_membership_type(value),
                    })
            })
        });
    let max_age_ok = object
        .get("maxAgeSeconds")
        .and_then(Value::as_u64)
        .is_some_and(|seconds| seconds <= ORG_MEMBERSHIP_MAX_AGE_SECONDS);
    let rows_ok = object
        .get("admittedRows")
        .and_then(Value::as_array)
        .is_some_and(|rows| {
            rows.len() == 2
                && rows
                    .iter()
                    .zip([ORG_MEMBERSHIP_PROFILE, ORG_MEMBERSHIP_FREE_PROFILE])
                    .all(|(row, expected)| {
                        row.as_object().is_some_and(|row| {
                            row.len() == 2
                                && versioned_identifier(row.get("profile"))
                                && identifier_id(row.get("profile")) == Some(expected)
                                && row
                                    .get("descriptorDigest")
                                    .and_then(Value::as_str)
                                    .is_some_and(is_base64url_digest)
                        })
                    })
                && rows[0].get("descriptorDigest") == projection.get("descriptorDigest")
                && rows[1].get("descriptorDigest") != projection.get("descriptorDigest")
        });
    claims_ok && max_age_ok && rows_ok
}

/// A `membershipType` slug: `^[a-z0-9][a-z0-9-]{0,62}$`.
fn is_membership_type(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Compares an org-membership subject with the authenticated account as
/// principals: `did:pkh:eip155:1`, address case-insensitive, but a mixed-case
/// address must carry a valid checksum.
fn org_holder_matches(value: Option<&str>, account: &str) -> bool {
    let Some(value) = value else {
        return false;
    };
    let Some(address) = value.strip_prefix("did:pkh:eip155:1:") else {
        return false;
    };
    let hex = address.strip_prefix("0x").unwrap_or_default();
    let mixed =
        hex.bytes().any(|b| b.is_ascii_uppercase()) && hex.bytes().any(|b| b.is_ascii_lowercase());
    let Ok(canonical) = tinycloud_auth::identity::canonicalize_eip155_address(address) else {
        return false;
    };
    if mixed && canonical != address {
        return false;
    }
    writer_address(account).is_some_and(|expected| expected == canonical)
}

struct VerifiedOpenCredential {
    credential_id: String,
    credential_digest: String,
    /// The descriptor digest of the row the credential was issued under. A
    /// presentation binds this one.
    descriptor_digest: String,
    expires_at: OffsetDateTime,
}

fn pinned_profile_status_freshness_seconds(
    projection: &serde_json::Map<String, Value>,
) -> Option<i64> {
    let profile = projection
        .get("profile")
        .and_then(Value::as_object)
        .and_then(|profile| profile.get("id"))
        .and_then(Value::as_str);
    let credential_type = projection
        .get("credentialType")
        .and_then(Value::as_object)
        .and_then(|credential_type| credential_type.get("id"))
        .and_then(Value::as_str);
    // Both reviewed OpenCredentials mailbox profiles (exact email and email
    // domain) declare the same 300-second status freshness. The pin applies
    // even when a policy's own requirement omits or relaxes maxAgeSeconds.
    (matches!(
        profile,
        Some("tinycloud.email-proof/v1" | "tinycloud.email-domain-proof/v1")
    ) && credential_type == Some("opencredentials.email/v1"))
    .then_some(EMAIL_PROOF_STATUS_FRESHNESS_SECONDS)
}

fn issuer_window_code(error: IssuerWindowError) -> &'static str {
    match error {
        IssuerWindowError::NotYetValid => "credential-issuer-not-yet-valid",
        IssuerWindowError::Stopped => "credential-issuer-stopped",
        IssuerWindowError::Retired => "credential-issuer-retired",
    }
}

fn verify_opencredentials_credential(
    envelope: &Value,
    requirement: &Value,
    projection: &serde_json::Map<String, Value>,
    issuers: &IssuerSet,
    expected_holder: &str,
    now: OffsetDateTime,
) -> Result<VerifiedOpenCredential, (Status, String)> {
    verify_opencredentials_credential_for(
        envelope,
        requirement,
        projection,
        issuers,
        expected_holder,
        None,
        now,
    )
}

/// Verifies an issued credential against a policy's requirement. A session-key
/// credential names `expected_holder`; an org-membership credential names the
/// authenticated `account` instead and is refused without one.
fn verify_opencredentials_credential_for(
    envelope: &Value,
    requirement: &Value,
    projection: &serde_json::Map<String, Value>,
    issuers: &IssuerSet,
    expected_holder: &str,
    account: Option<&str>,
    now: OffsetDateTime,
) -> Result<VerifiedOpenCredential, (Status, String)> {
    if issuers.is_empty() {
        return Err((Status::Forbidden, "credential-issuer-untrusted".into()));
    }
    let envelope = envelope
        .as_object()
        .ok_or((Status::BadRequest, "credential-envelope-invalid".into()))?;
    let org_family = is_org_membership_projection(projection);
    if org_family && account.is_none() {
        return Err((
            Status::Forbidden,
            "credential-profile-requires-account".into(),
        ));
    }
    // The row the credential was issued under. For the org family the signed
    // profile selects one of the request's admitted rows (paid or free);
    // otherwise it is the row the policy names.
    let (row_profile, row_descriptor) = if org_family {
        requirement
            .get("admittedRows")
            .and_then(Value::as_array)
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row.get("profile") == envelope.get("profile"))
            })
            .map(|row| {
                (
                    row.get("profile"),
                    row.get("descriptorDigest").and_then(Value::as_str),
                )
            })
            .ok_or((Status::Forbidden, "credential-envelope-invalid".into()))?
    } else {
        (
            projection.get("profile"),
            projection.get("descriptorDigest").and_then(Value::as_str),
        )
    };
    let row_profile_id = identifier_id(row_profile);
    let holder_matches = |value: Option<&str>| match account {
        Some(account) if org_family => org_holder_matches(value, account),
        _ => value == Some(expected_holder),
    };
    let binding_domain = if org_family {
        ORG_MEMBERSHIP_BINDING_DOMAIN
    } else {
        "tinycloud.credentials/holder-binding/v1"
    };
    const ENVELOPE_KEYS: &[&str] = &[
        "type",
        "version",
        "protocol",
        "profile",
        "credentialType",
        "schema",
        "format",
        "issuerDid",
        "issuerKid",
        "subjectDid",
        "holderDid",
        "claims",
        "claimsDigest",
        "descriptorDigest",
        "credentialId",
        "issuedAt",
        "notBefore",
        "expiresAt",
        "status",
        "credential",
    ];
    if envelope.len() != ENVELOPE_KEYS.len()
        || envelope
            .keys()
            .any(|key| !ENVELOPE_KEYS.contains(&key.as_str()))
        || envelope.get("type").and_then(Value::as_str) != Some("OpenCredentialsIssuedCredential")
        || envelope.get("version").and_then(Value::as_u64) != Some(1)
        || envelope.get("protocol").and_then(Value::as_str)
            != Some("tinycloud.credentials/acquisition/v1")
        || envelope.get("format").and_then(Value::as_str) != Some("vc+sd-jwt")
        || envelope.get("profile") != row_profile
        || envelope.get("credentialType") != projection.get("credentialType")
        || envelope.get("schema").and_then(Value::as_str)
            != projection
                .get("credentialType")
                .and_then(Value::as_object)
                .and_then(|value| value.get("id"))
                .and_then(Value::as_str)
        || envelope.get("issuerDid").and_then(Value::as_str)
            != projection.get("issuerDid").and_then(Value::as_str)
        || projection
            .get("issuerKid")
            .is_some_and(|named| envelope.get("issuerKid") != Some(named))
        || envelope
            .get("issuerKid")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        || !holder_matches(envelope.get("subjectDid").and_then(Value::as_str))
        || !holder_matches(envelope.get("holderDid").and_then(Value::as_str))
        || envelope.get("descriptorDigest").and_then(Value::as_str) != row_descriptor
        || envelope
            .get("status")
            .and_then(Value::as_object)
            .is_none_or(|status| {
                status.len() != 2
                    || status.get("method").and_then(Value::as_str) != Some("none")
                    || status
                        .get("freshnessSeconds")
                        .and_then(Value::as_u64)
                        .is_none_or(|seconds| seconds == 0)
            })
    {
        return Err((Status::Forbidden, "credential-envelope-invalid".into()));
    }
    // The policy names the issuer (and may pin its kid). The pair that selects
    // the pinned entry comes from the policy's issuer and the envelope kid; a
    // credential from an issuer the policy does not name never reaches a key.
    // The lookup pair comes from the signed JWT header `kid` when present (it
    // must then agree with the envelope kid, which in turn agrees with the
    // policy's pinned kid). Only the header is read here, never a claim.
    let envelope_kid = envelope
        .get("issuerKid")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let header_kid = envelope
        .get("credential")
        .and_then(Value::as_str)
        .and_then(|credential| credential.split('~').next())
        .and_then(|compact| compact.split('.').next())
        .and_then(|header| decode_base64url_json(header).ok())
        .and_then(|header| header.get("kid").and_then(Value::as_str).map(str::to_owned));
    if header_kid
        .as_deref()
        .is_some_and(|header_kid| header_kid != envelope_kid)
    {
        return Err((Status::Forbidden, "credential-signature-invalid".into()));
    }
    let issuer = issuers
        .resolve_pinned_issuer(
            projection
                .get("issuerDid")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            header_kid.as_deref().unwrap_or(envelope_kid),
        )
        .ok_or((Status::Forbidden, "credential-issuer-untrusted".into()))?;
    // Configured entries require the header `kid` (held-profile spec 3.1, 6).
    // The legacy single-issuer entry keeps accepting a header without one.
    if issuer.require_typ && header_kid.is_none() {
        return Err((Status::Forbidden, "credential-signature-invalid".into()));
    }
    let profile_id = row_profile_id.unwrap_or_default();
    let credential_type_id = projection
        .get("credentialType")
        .and_then(Value::as_object)
        .and_then(|value| value.get("id"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !issuer.admits(credential_type_id, profile_id) {
        return Err((Status::Forbidden, "credential-issuer-untrusted".into()));
    }
    issuer
        .check_now(now)
        .map_err(|error| (Status::Forbidden, issuer_window_code(error).into()))?;
    let credential = envelope
        .get("credential")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 65_536)
        .ok_or((Status::Forbidden, "credential-invalid".into()))?;
    let mut sd_parts = credential.split('~');
    let compact = sd_parts
        .next()
        .ok_or((Status::Forbidden, "credential-invalid".into()))?;
    let disclosures = sd_parts.filter(|part| !part.is_empty()).collect::<Vec<_>>();
    let jwt = compact.split('.').collect::<Vec<_>>();
    if jwt.len() != 3 || jwt.iter().any(|part| part.is_empty()) {
        return Err((Status::Forbidden, "credential-invalid".into()));
    }
    let header = decode_base64url_json(jwt[0])?;
    let payload = decode_base64url_json(jwt[1])?;
    if header.get("alg").and_then(Value::as_str) != Some("EdDSA")
        || match header.get("typ") {
            Some(value) => value.as_str() != Some("vc+sd-jwt"),
            None => issuer.require_typ,
        }
        || header
            .get("kid")
            .is_some_and(|value| value.as_str() != Some(issuer.kid.as_str()))
    {
        return Err((Status::Forbidden, "credential-signature-invalid".into()));
    }
    let signature = decode_base64url(jwt[2])?;
    if signature.len() != 64 {
        return Err((Status::Forbidden, "credential-signature-invalid".into()));
    }
    verify_issuer_signature(
        &issuer.public_key,
        format!("{}.{}", jwt[0], jwt[1]).as_bytes(),
        &signature,
    )?;
    // Only now is the signed `iat` trusted: a key retired before this
    // credential was issued, or not yet valid when it was, cannot vouch for it.
    let signed_iat = payload
        .get("iat")
        .and_then(Value::as_i64)
        .and_then(|iat| OffsetDateTime::from_unix_timestamp(iat).ok())
        .ok_or((Status::Forbidden, "credential-time-invalid".into()))?;
    issuer
        .check_issued_at(signed_iat)
        .map_err(|error| (Status::Forbidden, issuer_window_code(error).into()))?;
    let mut disclosed = payload
        .as_object()
        .cloned()
        .ok_or((Status::Forbidden, "credential-invalid".into()))?;
    let signed_disclosures = disclosed
        .get("_sd")
        .and_then(Value::as_array)
        .cloned()
        .ok_or((Status::Forbidden, "credential-invalid".into()))?;
    if disclosed.get("_sd_alg").and_then(Value::as_str) != Some("sha-256")
        || signed_disclosures.iter().any(|digest| {
            digest
                .as_str()
                .is_none_or(|digest| !is_base64url_digest(digest))
        })
    {
        return Err((Status::Forbidden, "credential-invalid".into()));
    }
    for disclosure in disclosures {
        let digest = base64::encode_config(Sha256::digest(disclosure.as_bytes()), URL_SAFE_NO_PAD);
        if !signed_disclosures
            .iter()
            .any(|candidate| candidate.as_str() == Some(digest.as_str()))
        {
            return Err((Status::Forbidden, "credential-disclosure-invalid".into()));
        }
        let item = decode_base64url_json_array(disclosure)?;
        if item.len() != 3 || item[0].as_str().is_none() || item[1].as_str().is_none() {
            return Err((Status::Forbidden, "credential-disclosure-invalid".into()));
        }
        let Some(name) = item[1].as_str() else {
            return Err((Status::Forbidden, "credential-disclosure-invalid".into()));
        };
        if disclosed.insert(name.to_owned(), item[2].clone()).is_some() {
            return Err((Status::Forbidden, "credential-disclosure-invalid".into()));
        }
    }
    let binding = disclosed
        .get("holderBinding")
        .and_then(Value::as_object)
        .ok_or((
            Status::Forbidden,
            "credential-holder-binding-invalid".into(),
        ))?;
    if disclosed.get("iss").and_then(Value::as_str) != Some(issuer.issuer_did.as_str())
        || !holder_matches(disclosed.get("sub").and_then(Value::as_str))
        || disclosed.get("vct").and_then(Value::as_str) != Some(credential_type_id)
        || disclosed.get("profile").and_then(Value::as_str) != row_profile_id
        || disclosed.get("profileVersion").and_then(Value::as_u64) != Some(1)
        || disclosed.get("descriptorDigest").and_then(Value::as_str) != row_descriptor
        || binding.len() != 2
        || !holder_matches(binding.get("did").and_then(Value::as_str))
        || binding.get("signingDomain").and_then(Value::as_str) != Some(binding_domain)
    {
        return Err((
            Status::Forbidden,
            "credential-holder-binding-invalid".into(),
        ));
    }
    let requirement_claims = requirement
        .get("claims")
        .and_then(Value::as_object)
        .ok_or((Status::Forbidden, "credential-requirement-invalid".into()))?;
    let envelope_claims = envelope
        .get("claims")
        .and_then(Value::as_object)
        .ok_or((Status::Forbidden, "credential-claims-invalid".into()))?;
    if requirement_claims.iter().any(|(name, expected)| {
        disclosed.get(name) != Some(expected) || envelope_claims.get(name) != Some(expected)
    }) || canonical_digest_base64url(&Value::Object(envelope_claims.clone()))
        != envelope
            .get("claimsDigest")
            .and_then(Value::as_str)
            .unwrap_or_default()
    {
        return Err((
            Status::Forbidden,
            "credential-requirement-not-satisfied".into(),
        ));
    }
    validate_credential_time(
        envelope,
        &disclosed,
        requirement,
        pinned_profile_status_freshness_seconds(projection),
        now,
    )?;
    let issued_at = disclosed.get("iat").and_then(Value::as_i64);
    let expires_at = disclosed
        .get("exp")
        .and_then(Value::as_i64)
        .and_then(|exp| OffsetDateTime::from_unix_timestamp(exp).ok())
        .ok_or((Status::Forbidden, "credential-time-invalid".into()))?;
    // Each org row has its own longest lifetime (held-credential profile).
    let max_lifetime = match row_profile_id {
        Some(ORG_MEMBERSHIP_PROFILE) => Some(ORG_MEMBERSHIP_MAX_AGE_SECONDS as i64),
        Some(ORG_MEMBERSHIP_FREE_PROFILE) => Some(ORG_MEMBERSHIP_FREE_MAX_LIFETIME_SECONDS),
        _ => None,
    };
    if max_lifetime.is_some_and(|seconds| {
        issued_at.is_none_or(|iat| expires_at.unix_timestamp() - iat > seconds)
    }) {
        return Err((Status::Forbidden, "credential-time-invalid".into()));
    }
    let credential_id = disclosed
        .get("jti")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or((Status::Forbidden, "credential-invalid".into()))?;
    if envelope.get("credentialId").and_then(Value::as_str) != Some(credential_id) {
        return Err((Status::Forbidden, "credential-invalid".into()));
    }
    Ok(VerifiedOpenCredential {
        credential_id: credential_id.to_owned(),
        credential_digest: base64::encode_config(
            Sha256::digest(credential.as_bytes()),
            URL_SAFE_NO_PAD,
        ),
        descriptor_digest: row_descriptor.unwrap_or_default().to_owned(),
        expires_at,
    })
}

fn validate_v3_presentation_signature<'a>(
    presentation: &'a serde_json::Map<String, Value>,
    expected_holder: &'a str,
) -> Result<&'a str, (Status, String)> {
    validate_presentation_signature(
        presentation,
        expected_holder,
        CREDENTIAL_PRESENTATION_V3_DOMAIN,
    )?;
    Ok(expected_holder)
}

fn validate_presentation_signature(
    presentation: &serde_json::Map<String, Value>,
    expected_holder: &str,
    domain: &[u8],
) -> Result<(), (Status, String)> {
    let signature = presentation
        .get("signature")
        .and_then(Value::as_object)
        .ok_or((Status::Forbidden, "presentation-signature-missing".into()))?;
    let signer = signature
        .get("signerDid")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, "presentation-signature-invalid".into()))?;
    if signature.len() != 3
        || signature.get("suite").and_then(Value::as_str) != Some("Ed25519")
        || signer != expected_holder
    {
        return Err((Status::Forbidden, "presentation-signer-untrusted".into()));
    }
    let bytes = decode_base64url(
        signature
            .get("value")
            .and_then(Value::as_str)
            .ok_or((Status::Forbidden, "presentation-signature-invalid".into()))?,
    )?;
    let mut unsigned = Value::Object(presentation.clone());
    unsigned
        .as_object_mut()
        .ok_or((Status::Forbidden, "presentation-signature-invalid".into()))?
        .remove("signature");
    let mut preimage = domain.to_vec();
    preimage.extend_from_slice(&canonical_json_value(&unsigned));
    verify_detached_ed25519(signer, &Sha256::digest(preimage), &bytes)
        .map_err(|_| (Status::Forbidden, "presentation-signature-invalid".into()))?;
    Ok(())
}

fn validate_fresh_window(
    object: &serde_json::Map<String, Value>,
    now: OffsetDateTime,
    label: &str,
) -> Result<(), (Status, String)> {
    let issued_text = object
        .get("issuedAt")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, format!("{label}-time-invalid")))?;
    let expires_text = object
        .get("expiresAt")
        .and_then(Value::as_str)
        .ok_or((Status::Forbidden, format!("{label}-time-invalid")))?;
    let issued = parse_time(issued_text)
        .map_err(|_| (Status::Forbidden, format!("{label}-time-invalid")))?;
    let expires = parse_time(expires_text)
        .map_err(|_| (Status::Forbidden, format!("{label}-time-invalid")))?;
    if format_time(issued) != issued_text
        || format_time(expires) != expires_text
        || issued > now
        || expires <= now
        || expires - issued > Duration::seconds(300)
    {
        return Err((Status::Forbidden, format!("{label}-time-invalid")));
    }
    Ok(())
}

fn validate_credential_time(
    envelope: &serde_json::Map<String, Value>,
    disclosed: &serde_json::Map<String, Value>,
    requirement: &Value,
    status_freshness_seconds: Option<i64>,
    now: OffsetDateTime,
) -> Result<(), (Status, String)> {
    let issued = parse_time(
        envelope
            .get("issuedAt")
            .and_then(Value::as_str)
            .ok_or((Status::Forbidden, "credential-time-invalid".into()))?,
    )
    .map_err(|_| (Status::Forbidden, "credential-time-invalid".into()))?;
    let not_before = parse_time(
        envelope
            .get("notBefore")
            .and_then(Value::as_str)
            .ok_or((Status::Forbidden, "credential-time-invalid".into()))?,
    )
    .map_err(|_| (Status::Forbidden, "credential-time-invalid".into()))?;
    let expires = parse_time(
        envelope
            .get("expiresAt")
            .and_then(Value::as_str)
            .ok_or((Status::Forbidden, "credential-time-invalid".into()))?,
    )
    .map_err(|_| (Status::Forbidden, "credential-time-invalid".into()))?;
    if issued > now
        || not_before > now
        || expires <= now
        || disclosed.get("iat").and_then(Value::as_i64) != Some(issued.unix_timestamp())
        || disclosed.get("nbf").and_then(Value::as_i64) != Some(not_before.unix_timestamp())
        || disclosed.get("exp").and_then(Value::as_i64) != Some(expires.unix_timestamp())
        || requirement
            .get("maxAgeSeconds")
            .and_then(Value::as_i64)
            .is_some_and(|max_age| now - issued > Duration::seconds(max_age))
        || status_freshness_seconds.is_some_and(|seconds| now - issued > Duration::seconds(seconds))
    {
        return Err((Status::Forbidden, "credential-time-invalid".into()));
    }
    Ok(())
}

fn decode_base64url(value: &str) -> Result<Vec<u8>, (Status, String)> {
    let bytes = decode_config(value, URL_SAFE_NO_PAD)
        .map_err(|_| (Status::Forbidden, "credential-encoding-invalid".into()))?;
    if base64::encode_config(&bytes, URL_SAFE_NO_PAD) != value {
        return Err((Status::Forbidden, "credential-encoding-invalid".into()));
    }
    Ok(bytes)
}

fn decode_base64url_json(value: &str) -> Result<Value, (Status, String)> {
    serde_json::from_slice(&decode_base64url(value)?)
        .map_err(|_| (Status::Forbidden, "credential-json-invalid".into()))
}

fn decode_base64url_json_array(value: &str) -> Result<Vec<Value>, (Status, String)> {
    decode_base64url_json(value)?
        .as_array()
        .cloned()
        .ok_or((Status::Forbidden, "credential-json-invalid".into()))
}

fn verify_issuer_signature(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8],
) -> Result<(), (Status, String)> {
    let key = JWK::from(Params::OKP(OctetParams {
        curve: "Ed25519".to_owned(),
        public_key: Base64urlUInt(public_key.to_vec()),
        private_key: None,
    }));
    tinycloud_auth::ssi::claims::jws::verify_bytes(Algorithm::EdDSA, message, &key, signature)
        .map_err(|_| (Status::Forbidden, "credential-signature-invalid".into()))
}

struct CurrentAllow {
    _decision_context_digest_hex: String,
    approved_capabilities: Vec<Value>,
}

struct CurrentAllowContext<'a> {
    challenge: &'a policy_v3_challenge::Model,
    policy_root: &'a TinyCloudDelegation,
    enforcement_root: &'a TinyCloudDelegation,
    policy_root_cid: &'a str,
    enforcement_root_cid: &'a str,
    node_did: &'a str,
    now: OffsetDateTime,
}

fn evaluate_current_allow(
    legacy_claim: Option<&Value>,
    presentation: &Value,
    context: &CurrentAllowContext<'_>,
) -> Result<CurrentAllow, (Status, String)> {
    let CurrentAllowContext {
        challenge,
        policy_root,
        enforcement_root,
        policy_root_cid,
        enforcement_root_cid,
        node_did,
        now,
    } = context;
    // The evaluator result is derived from the signed policy roots and the
    // challenge request.  A caller-supplied `decision: Allow` is not an
    // authority input: every requested capability must be present in both
    // independently signed root ceilings.
    let requested = challenge
        .requested_capabilities
        .as_array()
        .ok_or((Status::Forbidden, "requested-capabilities-invalid".into()))?;
    if requested.is_empty() {
        return Err((Status::Forbidden, "policy-evaluator-denied".into()));
    }
    let approved_attenuation = attenuation_for_policy_capabilities(requested)?;
    for root in [policy_root, enforcement_root] {
        let TinyCloudDelegation::Ucan(ucan) = root else {
            return Err((Status::Forbidden, "policy-root-invalid".into()));
        };
        let root_attenuation = serde_json::to_value(&ucan.payload().attenuation)
            .map_err(|_| (Status::Forbidden, "policy-root-invalid".into()))?;
        if !attenuation_contains(&root_attenuation, &approved_attenuation) {
            return Err((Status::Forbidden, "policy-evaluator-denied".into()));
        }
    }
    let mut capability_sources = vec![(presentation, "presentation-capabilities-mismatch")];
    if let Some(claim) = legacy_claim {
        capability_sources.push((claim, "claim-capabilities-mismatch"));
    }
    for (source, label) in capability_sources {
        let supplied = source
            .get("requestedCapabilities")
            .and_then(Value::as_array)
            .ok_or((Status::Forbidden, label.into()))?;
        if canonical_value_set(supplied) != canonical_value_set(requested) {
            return Err((Status::Forbidden, label.into()));
        }
    }
    let policy_digest = fact(policy_root, "policyDigestHex")
        .ok_or((Status::Forbidden, "sibling-root-mismatch".into()))?;
    let enforcer_did = fact(enforcement_root, "enforcerDid")
        .ok_or((Status::Forbidden, "sibling-root-mismatch".into()))?;
    let context = serde_json::json!({
        "policyCid": challenge.policy_cid,
        "policyDigestHex": policy_digest,
        "policyDelegationCid": policy_root_cid,
        "enforcementDelegationCid": enforcement_root_cid,
        "enforcerDid": enforcer_did,
        "nodeAudience": node_did,
        "recipientDid": challenge.recipient_did,
        "challengeId": challenge.challenge_id,
        "nonceHashHex": challenge.nonce_hash_hex,
        "claimDigestHex": legacy_claim.map(digest_value),
        "presentationDigestHex": digest_value(presentation),
        "evaluatedAt": format_time(*now),
    });
    Ok(CurrentAllow {
        _decision_context_digest_hex: digest_value(&context),
        approved_capabilities: requested.clone(),
    })
}
fn session_cid_from_bytes(bytes: &[u8]) -> String {
    hash(bytes).to_cid(0x55).to_string()
}

fn base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut output = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer = 0_u16;
    let mut bits = 0_u8;
    for byte in bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            output.push(ALPHABET[((buffer >> (bits - 5)) & 0x1f) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        output.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    output
}
fn parse_time(value: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(value, &Rfc3339)
}
fn format_time(value: OffsetDateTime) -> String {
    value.format(&Rfc3339).expect("RFC3339")
}
fn bad(error: impl std::fmt::Display) -> (Status, String) {
    (Status::BadRequest, error.to_string())
}
fn db_error(error: impl std::fmt::Display) -> (Status, String) {
    (Status::ServiceUnavailable, error.to_string())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn policy_registration_refuses_both_local_web_roots_before_resolution() {
        use crate::did_resolution_test_support::*;
        use rocket::{
            figment::providers::Serialized, http::ContentType, local::asynchronous::Client,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::default();
        config.storage.datadir = dir.path().into();
        config.storage.database = Some("sqlite::memory:".into());
        config.keys = serde_json::from_value(serde_json::json!({"type":"static", "secret":base64::encode_config([41; 32], base64::URL_SAFE_NO_PAD)})).unwrap();
        let figment = rocket::figment::Figment::from(rocket::Config {
            address: "127.0.0.1".parse().unwrap(),
            log_level: rocket::config::LogLevel::Off,
            ..rocket::Config::default()
        })
        .merge(Serialized::defaults(&config));
        let client = Client::tracked(
            crate::app_with_control(&figment, &config, None)
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        let first = bound_listener();
        let second = bound_listener();
        let key = JWK::generate_ed25519().unwrap();
        let roots: Vec<_> = [&first, &second]
            .into_iter()
            .map(|listener| {
                signed_ucan_with_proof(
                    &format!(
                        "did:web:127.0.0.1%3A{}",
                        listener.local_addr().unwrap().port()
                    ),
                    &key,
                    Algorithm::EdDSA,
                    false,
                )
                .encode()
                .unwrap()
            })
            .collect();
        let vector: Value = serde_json::from_str(include_str!(
            "../test-fixtures/tc-405-compact-authorization.json"
        ))
        .unwrap();
        let mut policy = vector["policy"]["value"].clone();
        let owner = StaticSecret::new(vec![43; 32]).unwrap();
        let now = OffsetDateTime::now_utc();
        policy["ownerDid"] = serde_json::json!(owner.node_did());
        policy["createdAt"] = serde_json::json!(format_time(now - Duration::seconds(10)));
        policy["expiresAt"] = serde_json::json!(format_time(now + Duration::minutes(10)));
        let unsigned = policy.as_object_mut().unwrap();
        unsigned.remove("signature");
        unsigned.remove("policyId");
        let mut preimage = POLICY_V1_SCHEMA.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend(canonical_json_value(&policy));
        let digest = Sha256::digest(preimage);
        policy["policyId"] = serde_json::json!(format!("pol_{}", base32_lower(&digest)));
        policy["signature"] = serde_json::json!({"suite":"Ed25519", "signerDid":owner.node_did(),
            "value":encode_config(owner.node_keypair().sign(&digest).unwrap(), URL_SAFE_NO_PAD)});
        let policy_cid = tinycloud_auth::ipld_core::cid::Cid::new_v1(
            0x55,
            tinycloud_auth::multihash_codetable::Code::Sha2_256
                .digest(&canonical_json_value(&policy)),
        )
        .to_string();
        let projections = registration_projections(&policy).unwrap();
        let request = serde_json::json!({
            "policyCid":policy_cid, "policy":policy, "policyRoot":roots[0], "enforcementRoot":roots[1],
            "contentSourceDigestHex":projections.content_source_digest_hex,
            "nativeProjectionHashHex":projections.native_projection_hash_hex,
            "attestedEnforcerBinding":null,
        });
        let response = client
            .post("/policy/v3/policies")
            .header(ContentType::JSON)
            .body(request.to_string())
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_string().await.unwrap();
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body, "policy-root-signature-invalid");
        assert_no_connections(&[&first, &second]).await;
    }

    #[tokio::test]
    async fn did_web_refusal_precedes_resolution() {
        use crate::did_resolution_test_support::*;
        use tinycloud_auth::ssi::jwk::{Algorithm, JWK};
        let listener = bound_listener();
        let issuer = format!(
            "did:web:127.0.0.1%3A{}",
            listener.local_addr().unwrap().port()
        );
        let ucan = signed_ucan(&issuer, &JWK::generate_ed25519().unwrap(), Algorithm::EdDSA);
        assert!(
            super::verify_signed_delegation(&TinyCloudDelegation::Ucan(Box::new(ucan)))
                .await
                .is_err()
        );
        assert_no_connections(&[&listener]).await;
    }
    use super::*;
    use base64::encode_config;
    use serde_json::json;
    use tinycloud_auth::authorization::HeaderEncode;
    use tinycloud_auth::ssi::dids::AnyDidMethod;
    use tinycloud_auth::ssi::{claims::jwt::NumericDate, ucan::Payload};
    use tinycloud_core::migrations::Migrator;
    use tinycloud_core::sea_orm::{Database, EntityTrait, TransactionTrait};
    use tinycloud_core::sea_orm_migration::MigratorTrait;

    fn tc500_v4_vector() -> Value {
        serde_json::from_str(include_str!(
            "../test-fixtures/tc-500-policy-presentation-v4.json"
        ))
        .unwrap()
    }

    async fn active_root_for_clock(
        runtime: &PolicyV3Runtime,
        now: OffsetDateTime,
        expiry: OffsetDateTime,
    ) -> anyhow::Result<policy_v3_root::Model> {
        let owner_jwk = JWK::generate_ed25519()?;
        let owner_did = tinycloud_auth::resolver::DID_METHODS
            .generate(&owner_jwk, "key")?
            .to_string();
        let owner_vm = format!("{owner_did}#{}", owner_did.trim_start_matches("did:key:"));
        let authorization = TinyCloudDelegation::Ucan(Box::new(
            Payload {
                issuer: owner_vm.parse()?,
                audience: runtime.node_did.parse()?,
                not_before: Some(NumericDate::try_from_seconds(now.unix_timestamp() as f64)?),
                expiration: NumericDate::try_from_seconds(expiry.unix_timestamp() as f64)?,
                nonce: Some("root-liveness-clock".into()),
                facts: Some(vec![json!({"ownerDid": owner_did})]),
                proof: vec![],
                attenuation: tinycloud_auth::ucan_capabilities_object::Capabilities::new(),
            }
            .sign(Algorithm::EdDSA, &owner_jwk)?,
        ))
        .encode()?;
        let event =
            decode_delegation(&authorization).map_err(|(_, error)| anyhow::anyhow!(error))?;
        let root_cid = event.content_hash().to_cid(0x55).to_string();
        let checkpoint =
            initial_status_checkpoint(runtime, &root_cid, "policy-authority", &event.0, now)
                .map_err(|(_, error)| anyhow::anyhow!(error))?;
        let checkpoint_value: Value = serde_json::from_slice(&checkpoint)?;
        tinycloud_core::models::actor::ActiveModel {
            id: Set(owner_did.clone()),
        }
        .insert(&runtime.conn)
        .await?;
        tinycloud_core::models::actor::ActiveModel {
            id: Set(runtime.node_did.clone()),
        }
        .insert(&runtime.conn)
        .await?;
        delegation_model::ActiveModel {
            id: Set(tinycloud_core::hash::Hash::from(
                root_cid.parse::<tinycloud_auth::ipld_core::cid::Cid>()?,
            )),
            delegator: Set(owner_did),
            delegatee: Set(runtime.node_did.clone()),
            expiry: Set(Some(expiry)),
            issued_at: Set(Some(now)),
            not_before: Set(Some(now)),
            facts: Set(None),
            serialization: Set(authorization.as_bytes().to_vec()),
            serialization_format: tinycloud_core::sea_orm::ActiveValue::Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&runtime.conn)
        .await?;
        Ok(policy_v3_root::Model {
            root_cid,
            policy_cid: "policy-clock".into(),
            role: "policy-authority".into(),
            authorization_bytes: authorization.into_bytes(),
            status_checkpoint_bytes: Some(checkpoint),
            previous_checkpoint_digest_hex: None,
            status_sequence: 1,
            admission_epoch: 0,
            status_checked_at: Some(
                checkpoint_value["checkedAt"]
                    .as_str()
                    .expect("checkpoint checkedAt")
                    .into(),
            ),
            status_fresh_until: Some(
                checkpoint_value["freshUntil"]
                    .as_str()
                    .expect("checkpoint freshUntil")
                    .into(),
            ),
            revoked_at: None,
            revocation_bytes: None,
        })
    }

    #[tokio::test]
    async fn root_liveness_uses_advertised_expiry_and_generic_revocation() -> anyhow::Result<()> {
        let db = Database::connect("sqlite::memory:").await?;
        Migrator::up(&db, None).await?;
        let signer = StaticSecret::new(vec![91; 32]).expect("a 32-byte static secret");
        let runtime = PolicyV3Runtime::new(db.clone(), signer.node_did(), signer);
        let checked_at = parse_time("2026-08-07T16:00:00Z")?;
        let root =
            active_root_for_clock(&runtime, checked_at, checked_at + Duration::minutes(30)).await?;

        // Injected time makes the former five-minute cliff explicit: no owner
        // daemon renewed this checkpoint, but the signed root is still live.
        let after_five_minutes = checked_at + Duration::seconds(301);
        assert!(validate_root_liveness(
            &db,
            &root,
            &root.root_cid,
            &runtime.node_did,
            after_five_minutes,
            true,
        )
        .await
        .is_ok());

        // A generic SDK `/revoke` is stored in this table. The Policy control
        // plane must deny it even though the signed status checkpoint itself
        // predates the revocation.
        tinycloud_core::models::actor::ActiveModel {
            id: Set("did:key:zGenericRevoker".into()),
        }
        .insert(&db)
        .await?;
        revocation::ActiveModel {
            id: Set(hash(b"root-liveness-generic-revocation")),
            revoker: Set("did:key:zGenericRevoker".into()),
            revoked: Set(tinycloud_core::hash::Hash::from(
                root.root_cid
                    .parse::<tinycloud_auth::ipld_core::cid::Cid>()?,
            )),
            serialization: Set(b"root-liveness-generic-revocation".to_vec()),
            revoked_at: Set(Some(after_five_minutes)),
        }
        .insert(&db)
        .await?;
        assert_eq!(
            validate_root_liveness(
                &db,
                &root,
                &root.root_cid,
                &runtime.node_did,
                after_five_minutes,
                true,
            )
            .await
            .map_err(authorization_failure),
            Err((Status::Forbidden, "root-revoked".into()))
        );
        Ok(())
    }

    #[tokio::test]
    async fn embedded_delivery_runtime_uses_node_key_and_fails_closed_on_trust_mismatch() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let signer = StaticSecret::new(vec![53; 32]).unwrap();
        let node_did = signer.node_did();
        let mut config = ShareEmailConfig {
            enabled: true,
            target_origin: "https://node.example".into(),
            node_audience: node_did.clone(),
            node_signing_kid: format!("{node_did}#delivery"),
            invitation_kid: format!("{node_did}#delivery"),
            credentials_origin: Some("https://witness.credentials.org".into()),
            email_origin: Some("https://witness.credentials.org".into()),
            invitation_public_key: Some(encode_config(
                signer.share_invitation_public_key(),
                URL_SAFE_NO_PAD,
            )),
            ..ShareEmailConfig::default()
        };
        let runtime = PolicyV3Runtime::new(db.clone(), node_did.clone(), signer.clone())
            .with_delivery(
                &config,
                Arc::new(crate::delivery_link::test_support::StubLinks::default()),
            )
            .unwrap();
        assert!(runtime.delivery.is_some());

        config.invitation_public_key = Some(encode_config([0_u8; 32], URL_SAFE_NO_PAD));
        assert!(PolicyV3Runtime::new(db, node_did, signer)
            .with_delivery(
                &config,
                Arc::new(crate::delivery_link::test_support::StubLinks::default()),
            )
            .is_err());
    }

    fn signed_tc500_v4_presentation(vector: &Value) -> Value {
        let mut presentation = vector["unsigned"].clone();
        presentation["signature"] = json!({
            "suite": "Ed25519",
            "signerDid": vector["holderDid"],
            "value": vector["signatureBase64Url"],
        });
        presentation
    }

    #[tokio::test]
    async fn policy_presentation_v4_accepts_frozen_accountless_vector() {
        let vector = tc500_v4_vector();
        let unsigned = &vector["unsigned"];
        assert_eq!(
            canonical_json_value(unsigned),
            vector["canonicalUnsigned"].as_str().unwrap().as_bytes()
        );
        let mut preimage = CREDENTIAL_PRESENTATION_V4_DOMAIN.to_vec();
        preimage.extend_from_slice(&canonical_json_value(unsigned));
        assert_eq!(
            encode_config(Sha256::digest(preimage), URL_SAFE_NO_PAD),
            vector["signingDigestBase64Url"]
        );

        let db = Database::connect("sqlite::memory:").await.unwrap();
        let runtime = PolicyV3Runtime::new(
            db,
            unsigned["nodeAudience"].as_str().unwrap(),
            StaticSecret::new(vec![51; 32]).unwrap(),
        );
        let presentation = signed_tc500_v4_presentation(&vector);
        let holder = vector["holderDid"].as_str().unwrap();
        let context = ClaimPresentationContext {
            challenge_id: unsigned["challengeId"].as_str().unwrap(),
            nonce: unsigned["nonce"].as_str().unwrap(),
            policy_cid: unsigned["policyCid"].as_str().unwrap(),
            owner_did: "did:key:zPolicyOwner",
            recipient_did: holder,
            authenticated_account_owner: None,
            now: parse_time("2026-08-07T16:00:30Z").unwrap(),
        };
        let jti = validate_accountless_presentation_v4(
            &presentation,
            &context,
            &runtime,
            unsigned["requestedCapabilities"].as_array().unwrap(),
            unsigned["credentialDigest"].as_str().unwrap(),
            unsigned["requirementDigest"].as_str().unwrap(),
            unsigned["descriptorDigest"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(jti, unsigned["jti"]);
    }

    #[tokio::test]
    async fn policy_presentation_v4_rejects_account_fields_and_binding_mismatches() {
        let vector = tc500_v4_vector();
        let unsigned = &vector["unsigned"];
        let holder = vector["holderDid"].as_str().unwrap();
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let runtime = PolicyV3Runtime::new(
            db,
            unsigned["nodeAudience"].as_str().unwrap(),
            StaticSecret::new(vec![52; 32]).unwrap(),
        );
        let context = ClaimPresentationContext {
            challenge_id: unsigned["challengeId"].as_str().unwrap(),
            nonce: unsigned["nonce"].as_str().unwrap(),
            policy_cid: unsigned["policyCid"].as_str().unwrap(),
            owner_did: "did:key:zPolicyOwner",
            recipient_did: holder,
            authenticated_account_owner: None,
            now: parse_time("2026-08-07T16:00:30Z").unwrap(),
        };
        let validate = |presentation: &Value| {
            validate_accountless_presentation_v4(
                presentation,
                &context,
                &runtime,
                unsigned["requestedCapabilities"].as_array().unwrap(),
                unsigned["credentialDigest"].as_str().unwrap(),
                unsigned["requirementDigest"].as_str().unwrap(),
                unsigned["descriptorDigest"].as_str().unwrap(),
            )
        };

        let original = signed_tc500_v4_presentation(&vector);
        for (field, replacement) in [
            ("challengeId", json!("different-challenge")),
            ("nonce", json!("different-nonce")),
            ("nodeAudience", json!("did:web:other-node.example")),
            ("holderDid", json!("did:key:zDifferentHolder")),
            ("subjectDid", json!("did:key:zDifferentSubject")),
            ("credentialDigest", json!("different-credential")),
            ("requirementDigest", json!("different-requirement")),
            ("descriptorDigest", json!("different-descriptor")),
            ("requestedCapabilities", json!([])),
        ] {
            let mut altered = original.clone();
            altered[field] = replacement;
            assert!(validate(&altered).is_err(), "accepted altered {field}");
        }

        let mut account_field = original.clone();
        account_field["credentialSpaceOwnerDid"] = json!("did:pkh:eip155:1:0x01");
        assert!(validate(&account_field).is_err());
        let mut bad_signature = original.clone();
        bad_signature["signature"]["value"] = json!(encode_config([0_u8; 64], URL_SAFE_NO_PAD));
        assert!(validate(&bad_signature).is_err());
        let mut untrusted_signer = original.clone();
        untrusted_signer["signature"]["signerDid"] = json!("did:key:zUntrustedSigner");
        assert!(validate(&untrusted_signer).is_err());
        assert!(validate(&original).is_ok());
    }

    #[test]
    fn exact_resource_read_only_and_decrypt_denial_matrix_is_fail_closed() {
        let resource = "tinycloud://applications/kv/shares/tc-500/document.txt";
        let encryption = "urn:tinycloud:encryption:did:key:zPolicyOwner:mainnet";
        let ceiling = vec![
            json!({
                "kind": "kv",
                "resource": resource,
                "selector": "exact",
                "actions": ["tinycloud.kv/get"]
            }),
            json!({
                "kind": "encryption",
                "resource": encryption,
                "action": "tinycloud.encryption/decrypt"
            }),
        ];
        let exact_read = json!({
            "kind": "kv",
            "resource": resource,
            "selector": "exact",
            "actions": ["tinycloud.kv/get"]
        });
        let exact_decrypt = json!({
            "kind": "encryption",
            "resource": encryption,
            "action": "tinycloud.encryption/decrypt"
        });
        assert!(validate_requested_policy_capabilities(
            &[exact_read.clone(), exact_decrypt],
            &ceiling,
        )
        .is_ok());

        for (case, capability) in [
            (
                "wrong-resource",
                json!({"kind":"kv","resource":format!("{resource}.other"),"selector":"exact","actions":["tinycloud.kv/get"]}),
            ),
            (
                "prefix-escalation",
                json!({"kind":"kv","resource":resource,"selector":"prefix","actions":["tinycloud.kv/get"]}),
            ),
            (
                "write-escalation",
                json!({"kind":"kv","resource":resource,"selector":"exact","actions":["tinycloud.kv/put"]}),
            ),
            (
                "list-escalation",
                json!({"kind":"kv","resource":resource,"selector":"exact","actions":["tinycloud.kv/list"]}),
            ),
            (
                "decrypt-resource-mismatch",
                json!({"kind":"encryption","resource":"urn:tinycloud:encryption:did:key:zPolicyOwner:testnet","action":"tinycloud.encryption/decrypt"}),
            ),
        ] {
            assert!(
                validate_requested_policy_capabilities(&[capability], &ceiling).is_err(),
                "accepted {case}"
            );
        }
        assert!(
            validate_requested_policy_capabilities(
                &[json!({
                    "kind": "encryption",
                    "resource": encryption,
                    "action": "tinycloud.encryption/decrypt"
                })],
                std::slice::from_ref(&exact_read),
            )
            .is_err(),
            "accepted decrypt escalation without an encryption ceiling"
        );
    }

    #[test]
    fn credential_and_presentation_time_denial_matrix_is_fail_closed() {
        let now = parse_time("2026-08-07T16:00:30Z").unwrap();
        let mut presentation = json!({
            "issuedAt": "2026-08-07T16:00:00Z",
            "expiresAt": "2026-08-07T16:01:00Z"
        })
        .as_object()
        .unwrap()
        .clone();
        assert!(validate_fresh_window(&presentation, now, "presentation").is_ok());
        for (case, field, value) in [
            ("not-yet-valid", "issuedAt", "2026-08-07T16:00:31Z"),
            ("expired", "expiresAt", "2026-08-07T16:00:30Z"),
            ("malformed", "expiresAt", "not-a-time"),
        ] {
            let original = presentation[field].clone();
            presentation.insert(field.into(), json!(value));
            assert!(
                validate_fresh_window(&presentation, now, "presentation").is_err(),
                "accepted {case} presentation"
            );
            presentation.insert(field.into(), original);
        }

        let requirement = json!({"maxAgeSeconds": 300});
        let disclosed =
            json!({"iat": 1786118400_i64, "nbf": 1786118400_i64, "exp": 1786118460_i64})
                .as_object()
                .unwrap()
                .clone();
        let base = json!({
            "issuedAt": "2026-08-07T16:00:00Z",
            "notBefore": "2026-08-07T16:00:00Z",
            "expiresAt": "2026-08-07T16:01:00Z"
        })
        .as_object()
        .unwrap()
        .clone();
        assert!(validate_credential_time(&base, &disclosed, &requirement, None, now).is_ok());

        // The caller obtains descriptor freshness from authenticated profile
        // material; envelope status is deliberately not an input here.
        assert!(validate_credential_time(&base, &disclosed, &requirement, Some(30), now).is_ok());
        assert!(validate_credential_time(
            &base,
            &disclosed,
            &requirement,
            Some(30),
            now + Duration::seconds(31),
        )
        .is_err());

        let mut not_yet_valid = base.clone();
        not_yet_valid.insert("notBefore".into(), json!("2026-08-07T16:00:31Z"));
        assert!(
            validate_credential_time(&not_yet_valid, &disclosed, &requirement, None, now).is_err()
        );
        let mut expired = base.clone();
        expired.insert("expiresAt".into(), json!("2026-08-07T16:00:30Z"));
        assert!(validate_credential_time(&expired, &disclosed, &requirement, None, now).is_err());
        let mut malformed = base;
        malformed.insert("notBefore".into(), json!("not-a-time"));
        assert!(validate_credential_time(&malformed, &disclosed, &requirement, None, now).is_err());
    }

    fn credential_envelope_stub(projection: &Value, holder: &str) -> Value {
        json!({
            "type": "OpenCredentialsIssuedCredential",
            "version": 1,
            "protocol": "tinycloud.credentials/acquisition/v1",
            "profile": projection["profile"],
            "credentialType": projection["credentialType"],
            "schema": "opencredentials.email/v1",
            "format": "vc+sd-jwt",
            "issuerDid": projection["issuerDid"],
            "issuerKid": projection["issuerKid"],
            "subjectDid": holder,
            "holderDid": holder,
            "claims": {"email": "alice@example.test"},
            "claimsDigest": "stub",
            "descriptorDigest": projection["descriptorDigest"],
            "credentialId": "stub",
            "issuedAt": "2026-08-07T16:00:00Z",
            "notBefore": "2026-08-07T16:00:00Z",
            "expiresAt": "2026-08-07T16:01:00Z",
            "status": {"method": "none", "freshnessSeconds": 60},
            "credential": "not-a-credential"
        })
    }

    /// Mints an issuer-signed email-domain credential whose signed
    /// disclosures and unsigned envelope claims can be varied independently.
    fn email_domain_credential(
        issuer_key: &tinycloud_core::libp2p::identity::ed25519::Keypair,
        projection: &Value,
        holder: &str,
        email: &str,
        signed_domain: &str,
        envelope_domain: &str,
        issued: OffsetDateTime,
    ) -> Value {
        let header = json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": projection["issuerKid"]});
        email_domain_credential_with_header(
            issuer_key,
            projection,
            holder,
            email,
            signed_domain,
            envelope_domain,
            issued,
            header,
            projection["issuerKid"].clone(),
        )
    }

    /// As [`email_domain_credential`], with the signed JWT header and the
    /// unsigned envelope `issuerKid` chosen by the caller.
    #[allow(clippy::too_many_arguments)]
    fn email_domain_credential_with_header(
        issuer_key: &tinycloud_core::libp2p::identity::ed25519::Keypair,
        projection: &Value,
        holder: &str,
        email: &str,
        signed_domain: &str,
        envelope_domain: &str,
        issued: OffsetDateTime,
        header: Value,
        envelope_kid: Value,
    ) -> Value {
        let disclose = |salt: &str, name: &str, value: &str| {
            encode_config(
                canonical_json_value(&json!([salt, name, value])),
                URL_SAFE_NO_PAD,
            )
        };
        let email_disclosure = disclose("salt-email", "email", email);
        let domain_disclosure = disclose("salt-domain", "emailDomain", signed_domain);
        let digest = |disclosure: &str| {
            encode_config(Sha256::digest(disclosure.as_bytes()), URL_SAFE_NO_PAD)
        };
        let expires = issued + Duration::seconds(600);
        let payload = json!({
            "iss": projection["issuerDid"], "sub": holder,
            "iat": issued.unix_timestamp(), "nbf": issued.unix_timestamp(), "exp": expires.unix_timestamp(),
            "jti": "credential-email-domain", "vct": "opencredentials.email/v1",
            "profile": projection["profile"]["id"], "profileVersion": 1,
            "descriptorDigest": projection["descriptorDigest"],
            "holderBinding": {"did": holder, "signingDomain": "tinycloud.credentials/holder-binding/v1"},
            "_sd_alg": "sha-256", "_sd": [digest(&email_disclosure), digest(&domain_disclosure)]
        });
        let signing_input = format!(
            "{}.{}",
            encode_config(canonical_json_value(&header), URL_SAFE_NO_PAD),
            encode_config(canonical_json_value(&payload), URL_SAFE_NO_PAD)
        );
        let compact = format!(
            "{signing_input}.{}~{email_disclosure}~{domain_disclosure}",
            encode_config(issuer_key.sign(signing_input.as_bytes()), URL_SAFE_NO_PAD)
        );
        let claims = json!({"email": email, "emailDomain": envelope_domain});
        json!({
            "type": "OpenCredentialsIssuedCredential", "version": 1,
            "protocol": "tinycloud.credentials/acquisition/v1",
            "profile": projection["profile"], "credentialType": projection["credentialType"],
            "schema": "opencredentials.email/v1", "format": "vc+sd-jwt",
            "issuerDid": projection["issuerDid"], "issuerKid": envelope_kid,
            "subjectDid": holder, "holderDid": holder,
            "claims": claims, "claimsDigest": canonical_digest_base64url(&claims),
            "descriptorDigest": projection["descriptorDigest"], "credentialId": "credential-email-domain",
            "issuedAt": format_time(issued), "notBefore": format_time(issued), "expiresAt": format_time(expires),
            "status": {"method": "none", "freshnessSeconds": 300},
            "credential": compact
        })
    }

    // ---- TC-1452: the pinned per-policy issuer set -------------------------

    const ORG_A: &str = "did:web:a.credentials.org";
    const ORG_B: &str = "did:web:b.credentials.org";

    struct SetFixture {
        requirement: Value,
        projection_value: Value,
        holder: &'static str,
        issued: OffsetDateTime,
    }

    impl SetFixture {
        fn new(issuer_did: &str, issuer_kid: Option<&str>, profile: &str) -> Self {
            let requirement = json!({
                "type": "TinyCloudCredentialRequirement", "version": 1,
                "profile": {"id": profile, "version": 1},
                "credentialType": {"id": "opencredentials.email/v1", "version": 1},
                "claims": {"emailDomain": "tinycloud.xyz"},
                "maxAgeSeconds": 300
            });
            let mut projection_value = json!({
                "type": POLICY_CREDENTIAL_REQUIREMENT_V1, "version": 1,
                "requirementDigest": canonical_digest_base64url(&requirement),
                "descriptorDigest": "DdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdD",
                "issuerDid": issuer_did,
                "profile": {"id": profile, "version": 1},
                "credentialType": {"id": "opencredentials.email/v1", "version": 1}
            });
            if let Some(kid) = issuer_kid {
                projection_value["issuerKid"] = json!(kid);
            }
            Self {
                requirement,
                projection_value,
                holder: "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd",
                issued: parse_time("2026-09-25T12:00:00Z").unwrap(),
            }
        }

        fn verify(
            &self,
            credential: &Value,
            set: &IssuerSet,
        ) -> Result<VerifiedOpenCredential, (Status, String)> {
            self.verify_at(credential, set, self.issued + Duration::seconds(30))
        }

        fn verify_at(
            &self,
            credential: &Value,
            set: &IssuerSet,
            now: OffsetDateTime,
        ) -> Result<VerifiedOpenCredential, (Status, String)> {
            let projection = validate_policy_credential_requirement(&self.projection_value)?;
            verify_opencredentials_credential(
                credential,
                &self.requirement,
                projection,
                set,
                self.holder,
                now,
            )
        }

        fn mint(
            &self,
            key: &tinycloud_core::libp2p::identity::ed25519::Keypair,
            header: Value,
            envelope_kid: &str,
        ) -> Value {
            let mut projection = self.projection_value.clone();
            projection["issuerKid"] = json!(envelope_kid);
            email_domain_credential_with_header(
                key,
                &projection,
                self.holder,
                "alice@tinycloud.xyz",
                "tinycloud.xyz",
                "tinycloud.xyz",
                self.issued,
                header,
                json!(envelope_kid),
            )
        }
    }

    fn issuer_config(
        did: &str,
        fragment: &str,
        key: &tinycloud_core::libp2p::identity::ed25519::Keypair,
    ) -> crate::issuer_set::CredentialIssuerConfig {
        crate::issuer_set::CredentialIssuerConfig {
            issuer_did: did.into(),
            kid: format!("{did}#{fragment}"),
            alg: "EdDSA".into(),
            public_key: encode_config(key.public().to_bytes(), URL_SAFE_NO_PAD),
            vcts: vec!["opencredentials.email/v1".into()],
            profiles: vec!["tinycloud.email-domain-proof/v1".into()],
            not_before: "2026-09-01T00:00:00Z".into(),
            retired_at: None,
            not_after: None,
        }
    }

    fn keypair() -> tinycloud_core::libp2p::identity::ed25519::Keypair {
        tinycloud_core::libp2p::identity::ed25519::Keypair::generate()
    }

    const DOMAIN_PROFILE: &str = "tinycloud.email-domain-proof/v1";

    fn forbidden(code: &str) -> Option<(Status, String)> {
        Some((Status::Forbidden, code.into()))
    }

    #[test]
    fn bounded_issuer_overlap_verifies_only_pinned_keys_until_deadline() {
        let issuer_did = "did:web:issuer.credentials.org";
        let old_key = keypair();
        let next_key = keypair();
        let wrong_key = keypair();
        let other_did_key = keypair();
        let old_kid = format!("{issuer_did}#email-signing-key-1");
        let next_kid = format!("{issuer_did}#email-signing-key-2");
        let old_issuer = tinycloud_auth::share_email_evidence::IssuerKey::new(
            issuer_did,
            "opencredentials.email/v1",
            1,
            old_kid.clone(),
            old_key.public().to_bytes(),
        );
        let mut next_config = issuer_config(issuer_did, "email-signing-key-2", &next_key);
        next_config.not_before = "2099-12-31T23:00:00Z".into();
        let end = "2100-01-01T00:05:00Z";
        let old_only = IssuerSet::from_legacy(&old_issuer);
        let new_only = IssuerSet::load(std::slice::from_ref(&next_config)).unwrap();
        let overlap = IssuerSet::load_with_legacy_not_after(
            std::slice::from_ref(&next_config),
            Some(&old_issuer),
            Some(end),
        )
        .unwrap();

        let issued = parse_time("2100-01-01T00:01:00Z").unwrap();
        let before_end = parse_time("2100-01-01T00:04:59Z").unwrap();
        let at_end = parse_time(end).unwrap();
        let old_fixture = {
            let mut fixture = SetFixture::new(issuer_did, Some(&old_kid), DOMAIN_PROFILE);
            fixture.issued = issued;
            fixture
        };
        let new_fixture = {
            let mut fixture = SetFixture::new(issuer_did, Some(&next_kid), DOMAIN_PROFILE);
            fixture.issued = issued;
            fixture
        };
        let old_credential = old_fixture.mint(
            &old_key,
            json!({"alg": "EdDSA", "kid": old_kid.clone()}),
            &old_kid,
        );
        let new_credential = new_fixture.mint(
            &next_key,
            json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": next_kid.clone()}),
            &next_kid,
        );

        assert!(old_fixture
            .verify_at(&old_credential, &old_only, before_end)
            .is_ok());
        assert_eq!(
            new_fixture
                .verify_at(&new_credential, &old_only, before_end)
                .err(),
            forbidden("credential-issuer-untrusted")
        );
        assert!(new_fixture
            .verify_at(&new_credential, &new_only, before_end)
            .is_ok());
        assert_eq!(
            old_fixture
                .verify_at(&old_credential, &new_only, before_end)
                .err(),
            forbidden("credential-issuer-untrusted")
        );
        assert!(old_fixture
            .verify_at(&old_credential, &overlap, before_end)
            .is_ok());
        assert!(new_fixture
            .verify_at(&new_credential, &overlap, before_end)
            .is_ok());
        assert_eq!(
            old_fixture
                .verify_at(&old_credential, &overlap, at_end)
                .err(),
            forbidden("credential-issuer-stopped")
        );
        assert!(new_fixture
            .verify_at(&new_credential, &overlap, at_end)
            .is_ok());

        let unknown_kid = format!("{issuer_did}#unknown");
        let unknown_fixture = SetFixture::new(issuer_did, Some(&unknown_kid), DOMAIN_PROFILE);
        let unknown = unknown_fixture.mint(
            &next_key,
            json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": unknown_kid.clone()}),
            &unknown_kid,
        );
        assert_eq!(
            unknown_fixture
                .verify_at(&unknown, &overlap, before_end)
                .err(),
            forbidden("credential-issuer-untrusted")
        );

        let wrong_signature = old_fixture.mint(
            &wrong_key,
            json!({"alg": "EdDSA", "kid": old_kid.clone()}),
            &old_kid,
        );
        assert_eq!(
            old_fixture
                .verify_at(&wrong_signature, &overlap, before_end)
                .err(),
            forbidden("credential-signature-invalid")
        );

        let other_did = "did:web:other.credentials.org";
        let other_kid = format!("{other_did}#email-signing-key-1");
        let other_fixture = SetFixture::new(other_did, Some(&other_kid), DOMAIN_PROFILE);
        let other_credential = other_fixture.mint(
            &other_did_key,
            json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": other_kid.clone()}),
            &other_kid,
        );
        assert_eq!(
            other_fixture
                .verify_at(&other_credential, &overlap, before_end)
                .err(),
            forbidden("credential-issuer-untrusted")
        );
    }

    #[test]
    fn issuer_set_requires_typ_for_configured_entries_only() {
        let key = keypair();
        let kid = format!("{ORG_A}#issuing-1");
        let fixture = SetFixture::new(ORG_A, Some(&kid), DOMAIN_PROFILE);
        let set = IssuerSet::load(&[issuer_config(ORG_A, "issuing-1", &key)]).unwrap();
        let good = fixture.mint(
            &key,
            json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": kid}),
            &kid,
        );
        assert!(fixture.verify(&good, &set).is_ok());
        let missing = fixture.mint(&key, json!({"alg": "EdDSA", "kid": kid}), &kid);
        assert_eq!(
            fixture.verify(&missing, &set).err(),
            forbidden("credential-signature-invalid")
        );
        for typ in [
            json!("dc+sd-jwt"),
            json!("JWT"),
            json!(""),
            json!(1),
            json!(null),
        ] {
            let wrong = fixture.mint(&key, json!({"alg": "EdDSA", "typ": typ, "kid": kid}), &kid);
            assert_eq!(
                fixture.verify(&wrong, &set).err(),
                forbidden("credential-signature-invalid"),
                "{typ}"
            );
        }
        // The legacy single-issuer entry keeps accepting a header with no
        // `typ`; a wrong `typ` is refused there too.
        let legacy_kid = format!("{ORG_A}#controller");
        let legacy_fixture = SetFixture::new(ORG_A, Some(&legacy_kid), DOMAIN_PROFILE);
        let legacy = IssuerSet::from_legacy(&IssuerKey::new(
            ORG_A,
            "opencredentials.email/v1",
            1,
            legacy_kid.clone(),
            key.public().to_bytes(),
        ));
        let no_typ = legacy_fixture.mint(
            &key,
            json!({"alg": "EdDSA", "kid": legacy_kid}),
            &legacy_kid,
        );
        assert!(legacy_fixture.verify(&no_typ, &legacy).is_ok());
        let wrong = legacy_fixture.mint(
            &key,
            json!({"alg": "EdDSA", "typ": "JWT", "kid": legacy_kid}),
            &legacy_kid,
        );
        assert!(legacy_fixture.verify(&wrong, &legacy).is_err());
    }

    #[test]
    fn issuer_set_requires_the_header_kid_and_it_must_agree_with_the_envelope() {
        let (key_1, key_2) = (keypair(), keypair());
        let (kid_1, kid_2) = (format!("{ORG_A}#issuing-1"), format!("{ORG_A}#issuing-2"));
        let set = IssuerSet::load(&[
            issuer_config(ORG_A, "issuing-1", &key_1),
            issuer_config(ORG_A, "issuing-2", &key_2),
        ])
        .unwrap();
        let unpinned = SetFixture::new(ORG_A, None, DOMAIN_PROFILE);
        let good = unpinned.mint(
            &key_1,
            json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": kid_1}),
            &kid_1,
        );
        assert!(unpinned.verify(&good, &set).is_ok());
        // No header kid: refused on a configured entry, even though the
        // envelope names one and the signature would verify.
        let no_kid = unpinned.mint(&key_1, json!({"alg": "EdDSA", "typ": "vc+sd-jwt"}), &kid_1);
        assert_eq!(
            unpinned.verify(&no_kid, &set).err(),
            forbidden("credential-signature-invalid")
        );
        // Header kid disagrees with the envelope kid, either way round.
        for (signer, header, envelope) in [
            (&key_1, &kid_2, &kid_1),
            (&key_2, &kid_2, &kid_1),
            (&key_1, &kid_1, &kid_2),
        ] {
            let mismatch = unpinned.mint(
                signer,
                json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": header}),
                envelope,
            );
            assert_eq!(
                unpinned.verify(&mismatch, &set).err(),
                forbidden("credential-signature-invalid")
            );
        }
        // Header and envelope agree with each other but not with the policy's
        // pinned kid.
        let pinned_2 = SetFixture::new(ORG_A, Some(&kid_2), DOMAIN_PROFILE);
        assert!(pinned_2.verify(&good, &set).is_err());
        // Legacy entry: a header without a kid still verifies, a mismatching
        // one does not.
        let legacy_kid = format!("{ORG_A}#controller");
        let legacy_key = keypair();
        let legacy = IssuerSet::from_legacy(&IssuerKey::new(
            ORG_A,
            "opencredentials.email/v1",
            1,
            legacy_kid.clone(),
            legacy_key.public().to_bytes(),
        ));
        let fixture = SetFixture::new(ORG_A, Some(&legacy_kid), DOMAIN_PROFILE);
        let bare = fixture.mint(
            &legacy_key,
            json!({"alg": "EdDSA", "typ": "vc+sd-jwt"}),
            &legacy_kid,
        );
        assert!(fixture.verify(&bare, &legacy).is_ok());
        let other = fixture.mint(
            &legacy_key,
            json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": kid_2}),
            &legacy_kid,
        );
        assert!(fixture.verify(&other, &legacy).is_err());
    }

    #[test]
    fn issuer_set_with_two_issuers_keeps_each_org_to_its_own_policies() {
        let (key_a, key_b) = (keypair(), keypair());
        let (kid_a, kid_b) = (format!("{ORG_A}#issuing-1"), format!("{ORG_B}#issuing-1"));
        let set = IssuerSet::load(&[
            issuer_config(ORG_A, "issuing-1", &key_a),
            issuer_config(ORG_B, "issuing-1", &key_b),
        ])
        .unwrap();
        let header = |kid: &str| json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": kid});
        let policy_a = SetFixture::new(ORG_A, Some(&kid_a), DOMAIN_PROFILE);
        let policy_b = SetFixture::new(ORG_B, Some(&kid_b), DOMAIN_PROFILE);
        let from_a = policy_a.mint(&key_a, header(&kid_a), &kid_a);
        let from_b = policy_b.mint(&key_b, header(&kid_b), &kid_b);
        assert!(policy_a.verify(&from_a, &set).is_ok());
        assert!(policy_b.verify(&from_b, &set).is_ok());
        // Org B's credential cannot satisfy org A's policy, however the
        // unsigned envelope is relabelled.
        assert!(policy_a.verify(&from_b, &set).is_err());
        let mut relabelled = from_b.clone();
        relabelled["issuerDid"] = json!(ORG_A);
        relabelled["issuerKid"] = json!(kid_a);
        assert_eq!(
            policy_a.verify(&relabelled, &set).err(),
            forbidden("credential-signature-invalid")
        );
        let mut kid_only = from_b.clone();
        kid_only["issuerKid"] = json!(kid_a);
        assert!(policy_a.verify(&kid_only, &set).is_err());
        // A policy that names the issuer without pinning a kid selects the
        // entry from the credential's kid.
        let unpinned = SetFixture::new(ORG_A, None, DOMAIN_PROFILE);
        assert!(unpinned.verify(&from_a, &set).is_ok());
        assert!(unpinned.verify(&from_b, &set).is_err());
    }

    #[test]
    fn issuer_set_unknown_kid_profile_vct_and_did_method_fail_closed() {
        let key = keypair();
        let kid = format!("{ORG_A}#issuing-1");
        let set = IssuerSet::load(&[issuer_config(ORG_A, "issuing-1", &key)]).unwrap();
        let header = |kid: &str| json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": kid});
        // Unknown kid under the right issuer.
        let other_kid = format!("{ORG_A}#issuing-2");
        let fixture = SetFixture::new(ORG_A, Some(&other_kid), DOMAIN_PROFILE);
        let credential = fixture.mint(&key, header(&other_kid), &other_kid);
        assert_eq!(
            fixture.verify(&credential, &set).err(),
            forbidden("credential-issuer-untrusted")
        );
        // Unknown unpinned kid.
        let unpinned = SetFixture::new(ORG_A, None, DOMAIN_PROFILE);
        assert_eq!(
            unpinned.verify(&credential, &set).err(),
            forbidden("credential-issuer-untrusted")
        );
        // A profile the entry does not list.
        let email_profile = SetFixture::new(ORG_A, Some(&kid), "tinycloud.email-proof/v1");
        let credential = email_profile.mint(&key, header(&kid), &kid);
        assert_eq!(
            email_profile.verify(&credential, &set).err(),
            forbidden("credential-issuer-untrusted")
        );
        // A DID method that is not on the allow-list never reaches a lookup.
        let ethr = SetFixture::new("did:ethr:0xabc", Some("did:ethr:0xabc#k"), DOMAIN_PROFILE);
        let credential = ethr.mint(&key, header("did:ethr:0xabc#k"), "did:ethr:0xabc#k");
        assert_eq!(
            ethr.verify(&credential, &set).err(),
            forbidden("credential-issuer-untrusted")
        );
    }

    #[test]
    fn issuer_set_validity_window_is_enforced_with_iat_checked_after_the_signature() {
        let key = keypair();
        let kid = format!("{ORG_A}#issuing-1");
        let fixture = SetFixture::new(ORG_A, Some(&kid), DOMAIN_PROFILE);
        let header = json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": kid});
        let credential = fixture.mint(&key, header.clone(), &kid);
        let with = |edit: &dyn Fn(&mut crate::issuer_set::CredentialIssuerConfig)| {
            let mut config = issuer_config(ORG_A, "issuing-1", &key);
            edit(&mut config);
            IssuerSet::load(&[config]).unwrap()
        };
        // now (2026-09-25T12:00:30Z) before notBefore.
        let early = with(&|c| c.not_before = "2026-09-26T00:00:00Z".into());
        assert_eq!(
            fixture.verify(&credential, &early).err(),
            forbidden("credential-issuer-not-yet-valid")
        );
        // iat before notBefore while now is after it.
        let back_dated = with(&|c| c.not_before = "2026-09-25T12:00:10Z".into());
        assert_eq!(
            fixture.verify(&credential, &back_dated).err(),
            forbidden("credential-issuer-not-yet-valid")
        );
        // notAfter is a hard stop on now; notAfter null is no stop.
        let stopped = with(&|c| c.not_after = Some("2026-09-25T12:00:30Z".into()));
        assert_eq!(
            fixture.verify(&credential, &stopped).err(),
            forbidden("credential-issuer-stopped")
        );
        let before_stop = with(&|c| c.not_after = Some("2026-09-25T12:00:31Z".into()));
        assert!(fixture.verify(&credential, &before_stop).is_ok());
        // retiredAt limits issuing, not verifying: iat < retiredAt passes even
        // though now is after retiredAt; iat >= retiredAt is refused.
        let retired_after = with(&|c| c.retired_at = Some("2026-09-25T12:00:01Z".into()));
        assert!(fixture.verify(&credential, &retired_after).is_ok());
        let retired_at_iat = with(&|c| c.retired_at = Some("2026-09-25T12:00:00Z".into()));
        assert_eq!(
            fixture.verify(&credential, &retired_at_iat).err(),
            forbidden("credential-issuer-retired")
        );
        // The retired check reads the signed iat only after the signature
        // verifies: a forged credential under a retired key fails on the
        // signature, not on retirement.
        let forger = keypair();
        let forged = fixture.mint(&forger, header, &kid);
        assert_eq!(
            fixture.verify(&forged, &retired_at_iat).err(),
            forbidden("credential-signature-invalid")
        );
    }

    #[test]
    fn issuer_set_happy_path_with_a_two_issuer_set_and_rotation() {
        let (old, new) = (keypair(), keypair());
        let (old_kid, new_kid) = (format!("{ORG_A}#issuing-1"), format!("{ORG_A}#issuing-2"));
        let mut retired = issuer_config(ORG_A, "issuing-1", &old);
        retired.retired_at = Some("2026-09-26T00:00:00Z".into());
        let mut current = issuer_config(ORG_A, "issuing-2", &new);
        current.not_before = "2026-09-26T00:00:00Z".into();
        let set = IssuerSet::load(&[retired, current]).unwrap();
        let header = |kid: &str| json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": kid});
        // A credential from the retired key issued before retiredAt verifies
        // under a policy that does not pin a kid.
        let unpinned = SetFixture::new(ORG_A, None, DOMAIN_PROFILE);
        let credential = unpinned.mint(&old, header(&old_kid), &old_kid);
        assert!(unpinned.verify(&credential, &set).is_ok());
        // A policy pinning the new kid refuses the old key's credential.
        let pinned_new = SetFixture::new(ORG_A, Some(&new_kid), DOMAIN_PROFILE);
        assert!(pinned_new.verify(&credential, &set).is_err());
    }

    #[test]
    fn policy_requirement_issuer_kid_is_optional_but_never_empty() {
        let kid = format!("{ORG_A}#issuing-1");
        let pinned = SetFixture::new(ORG_A, Some(&kid), DOMAIN_PROFILE);
        assert!(validate_policy_credential_requirement(&pinned.projection_value).is_ok());
        let unpinned = SetFixture::new(ORG_A, None, DOMAIN_PROFILE);
        assert!(validate_policy_credential_requirement(&unpinned.projection_value).is_ok());
        for bad in [json!(""), json!(null), json!(7)] {
            let mut projection = unpinned.projection_value.clone();
            projection["issuerKid"] = bad;
            assert!(validate_policy_credential_requirement(&projection).is_err());
        }
        let mut extra = unpinned.projection_value.clone();
        extra["org"] = json!("acme");
        assert!(validate_policy_credential_requirement(&extra).is_err());
    }

    #[test]
    fn email_domain_requirement_is_exact_equality_on_issuer_signed_domain() {
        let requirement = json!({
            "type": "TinyCloudCredentialRequirement", "version": 1,
            "profile": {"id": "tinycloud.email-domain-proof/v1", "version": 1},
            "credentialType": {"id": "opencredentials.email/v1", "version": 1},
            "claims": {"emailDomain": "tinycloud.xyz"},
            "maxAgeSeconds": 300
        });
        let projection_value = json!({
            "type": POLICY_CREDENTIAL_REQUIREMENT_V1, "version": 1,
            "requirementDigest": canonical_digest_base64url(&requirement),
            "descriptorDigest": "DdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdDdD",
            "issuerDid": "did:web:issuer.credentials.org",
            "issuerKid": "did:web:issuer.credentials.org#controller",
            "profile": {"id": "tinycloud.email-domain-proof/v1", "version": 1},
            "credentialType": {"id": "opencredentials.email/v1", "version": 1}
        });
        let projection = validate_policy_credential_requirement(&projection_value).unwrap();
        validate_request_local_requirement(&requirement, projection).unwrap();
        let holder = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
        let issuer_key = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let trusted = IssuerKey::new(
            "did:web:issuer.credentials.org",
            "opencredentials.email/v1",
            1,
            "did:web:issuer.credentials.org#controller",
            issuer_key.public().to_bytes(),
        );
        let issued = parse_time("2026-09-25T12:00:00Z").unwrap();
        let now = issued + Duration::seconds(30);
        let verify = |credential: &Value, holder_did: &str| {
            verify_opencredentials_credential(
                credential,
                &requirement,
                projection,
                &IssuerSet::from_legacy(&trusted),
                holder_did,
                now,
            )
        };
        let mint = |email: &str, signed: &str, envelope: &str| {
            email_domain_credential(
                &issuer_key,
                &projection_value,
                holder,
                email,
                signed,
                envelope,
                issued,
            )
        };

        assert!(verify(
            &mint("alice@tinycloud.xyz", "tinycloud.xyz", "tinycloud.xyz"),
            holder
        )
        .is_ok());

        // Suffixes, lookalikes, subdomains, case, trailing dots, and IDNA
        // spellings are different domains: exact equality only.
        for domain in [
            "sub.tinycloud.xyz",
            "tinycloud.xyz.evil",
            "eviltinycloud.xyz",
            "TinyCloud.xyz",
            "tinycloud.xyz.",
            "tinyclоud.xyz",
            "xn--tinycloud-xyz.example",
            "tinycloud.xyz\u{200b}",
        ] {
            let email = format!("alice@{domain}");
            assert_eq!(
                verify(&mint(&email, domain, domain), holder).err(),
                Some((
                    Status::Forbidden,
                    "credential-requirement-not-satisfied".into()
                )),
                "{domain}"
            );
        }

        // The unsigned envelope cannot vouch for a domain the issuer did not
        // sign, and a signed domain cannot be relabelled in the envelope.
        assert!(verify(
            &mint("alice@evil.example", "evil.example", "tinycloud.xyz"),
            holder
        )
        .is_err());
        assert!(verify(
            &mint("alice@tinycloud.xyz", "tinycloud.xyz", "evil.example"),
            holder
        )
        .is_err());

        // An extra unsigned disclosure, a duplicated claim, or a re-signed
        // payload are all rejected.
        let genuine = mint("alice@tinycloud.xyz", "tinycloud.xyz", "tinycloud.xyz");
        let forged_disclosure = encode_config(
            canonical_json_value(&json!(["salt-x", "emailDomain", "tinycloud.xyz"])),
            URL_SAFE_NO_PAD,
        );
        let mut unsigned = genuine.clone();
        unsigned["credential"] = json!(format!(
            "{}~{forged_disclosure}",
            genuine["credential"].as_str().unwrap()
        ));
        assert!(verify(&unsigned, holder).is_err());
        let compact = genuine["credential"].as_str().unwrap();
        let disclosures = compact.split('~').skip(1).collect::<Vec<_>>();
        let mut duplicated = genuine.clone();
        duplicated["credential"] = json!(format!("{compact}~{}", disclosures[1]));
        assert!(verify(&duplicated, holder).is_err());
        let mut tampered = genuine.clone();
        let (jwt, rest) = compact.split_once('~').unwrap();
        let parts = jwt.split('.').collect::<Vec<_>>();
        let mut payload: Value =
            serde_json::from_slice(&decode_config(parts[1], URL_SAFE_NO_PAD).unwrap()).unwrap();
        payload["sub"] = json!("did:key:zAttacker");
        tampered["credential"] = json!(format!(
            "{}.{}.{}~{rest}",
            parts[0],
            encode_config(canonical_json_value(&payload), URL_SAFE_NO_PAD),
            parts[2]
        ));
        assert!(verify(&tampered, holder).is_err());

        // Another holder cannot present this credential, and an exact-email
        // credential cannot satisfy the domain policy's profile.
        assert!(verify(
            &genuine,
            "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
        )
        .is_err());
        let mut exact_profile = genuine.clone();
        exact_profile["profile"] = json!({"id": "tinycloud.email-proof/v1", "version": 1});
        assert!(verify(&exact_profile, holder).is_err());
        // A genuinely issuer-signed exact-email credential (signed profile,
        // descriptor, and even a matching emailDomain disclosure) cannot
        // satisfy the domain policy either.
        let mut exact_projection = projection_value.clone();
        exact_projection["profile"] = json!({"id": "tinycloud.email-proof/v1", "version": 1});
        exact_projection["descriptorDigest"] = json!("1tg-qphmKBVtNwzVg9xyz-xxqt_xtMXAsQyXw46m8S0");
        let mut signed_exact = email_domain_credential(
            &issuer_key,
            &exact_projection,
            holder,
            "alice@tinycloud.xyz",
            "tinycloud.xyz",
            "tinycloud.xyz",
            issued,
        );
        // Relabel only the unsigned envelope as the domain profile, so the
        // rejection must come from the issuer-signed profile/descriptor.
        signed_exact["profile"] = projection_value["profile"].clone();
        signed_exact["descriptorDigest"] = projection_value["descriptorDigest"].clone();
        assert_eq!(
            verify(&signed_exact, holder).err(),
            Some((
                Status::Forbidden,
                "credential-holder-binding-invalid".into()
            ))
        );

        // The pinned 300-second mailbox-proof freshness applies to the domain
        // profile even when the owner's requirement omits maxAgeSeconds.
        let lenient_requirement = json!({
            "type": "TinyCloudCredentialRequirement", "version": 1,
            "profile": {"id": "tinycloud.email-domain-proof/v1", "version": 1},
            "credentialType": {"id": "opencredentials.email/v1", "version": 1},
            "claims": {"emailDomain": "tinycloud.xyz"}
        });
        let mut lenient_projection_value = projection_value.clone();
        lenient_projection_value["requirementDigest"] =
            json!(canonical_digest_base64url(&lenient_requirement));
        let lenient_projection =
            validate_policy_credential_requirement(&lenient_projection_value).unwrap();
        assert_eq!(
            pinned_profile_status_freshness_seconds(lenient_projection),
            Some(300)
        );
        let fresh = verify_opencredentials_credential(
            &genuine,
            &lenient_requirement,
            lenient_projection,
            &IssuerSet::from_legacy(&trusted),
            holder,
            issued + Duration::seconds(299),
        );
        assert!(fresh.as_ref().err().is_none(), "{:?}", fresh.err());
        assert_eq!(
            verify_opencredentials_credential(
                &genuine,
                &lenient_requirement,
                lenient_projection,
                &IssuerSet::from_legacy(&trusted),
                holder,
                issued + Duration::seconds(301)
            )
            .err(),
            Some((Status::Forbidden, "credential-time-invalid".into()))
        );
        // The exact-email pin is unchanged, and an unreviewed profile is not pinned.
        let mut exact_pin = projection_value.clone();
        exact_pin["profile"] = json!({"id": "tinycloud.email-proof/v1", "version": 1});
        assert_eq!(
            pinned_profile_status_freshness_seconds(exact_pin.as_object().unwrap()),
            Some(300)
        );
        let mut other_pin = projection_value.clone();
        other_pin["profile"] = json!({"id": "tinycloud.email-proof-lookalike/v1", "version": 1});
        assert_eq!(
            pinned_profile_status_freshness_seconds(other_pin.as_object().unwrap()),
            None
        );

        // The policy commits to the requirement digest: a request carrying a
        // different domain than the owner signed is a substitution.
        let mut substituted = requirement.clone();
        substituted["claims"]["emailDomain"] = json!("evil.example");
        assert!(validate_request_local_requirement(&substituted, projection).is_err());
    }

    #[test]
    fn wrong_issuer_holder_and_malformed_or_untrusted_evidence_are_denied() {
        let vector: Value = serde_json::from_str(include_str!(
            "../test-fixtures/tc-470-policy-credential-requirement.json"
        ))
        .unwrap();
        let requirement = &vector["sdkRequirement"];
        let projection = vector["policyProjection"].as_object().unwrap();
        let holder = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
        let issuer_key = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let trusted = IssuerKey::new(
            projection["issuerDid"].as_str().unwrap(),
            "opencredentials.email/v1",
            1,
            projection["issuerKid"].as_str().unwrap(),
            issuer_key.public().to_bytes(),
        );
        let now = parse_time("2026-08-07T16:00:30Z").unwrap();

        let mut wrong_issuer = credential_envelope_stub(&vector["policyProjection"], holder);
        wrong_issuer["issuerDid"] = json!("did:web:untrusted.example");
        assert!(verify_opencredentials_credential(
            &wrong_issuer,
            requirement,
            projection,
            &IssuerSet::from_legacy(&trusted),
            holder,
            now,
        )
        .is_err());

        let wrong_holder =
            credential_envelope_stub(&vector["policyProjection"], "did:key:zDifferentHolder");
        assert!(verify_opencredentials_credential(
            &wrong_holder,
            requirement,
            projection,
            &IssuerSet::from_legacy(&trusted),
            holder,
            now,
        )
        .is_err());
        assert!(verify_opencredentials_credential(
            &Value::Null,
            requirement,
            projection,
            &IssuerSet::from_legacy(&trusted),
            holder,
            now,
        )
        .is_err());

        let mut untrusted = trusted;
        untrusted.enabled = false;
        assert_eq!(
            verify_opencredentials_credential(
                &Value::Null,
                requirement,
                projection,
                &IssuerSet::from_legacy(&untrusted),
                holder,
                now,
            )
            .err()
            .unwrap(),
            (Status::Forbidden, "credential-issuer-untrusted".into())
        );
    }

    #[test]
    fn presentation_replay_key_is_separated_by_schema_holder_and_jti() {
        let holder = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
        let jti = "same-caller-controlled-jti";
        let v4 = presentation_replay_key(CREDENTIAL_PRESENTATION_V4_SCHEMA, holder, jti);
        assert_eq!(
            v4,
            presentation_replay_key(CREDENTIAL_PRESENTATION_V4_SCHEMA, holder, jti)
        );
        assert_ne!(v4, jti);
        assert_ne!(
            v4,
            presentation_replay_key(CREDENTIAL_PRESENTATION_V3_SCHEMA, holder, jti)
        );
        assert_ne!(
            v4,
            presentation_replay_key(
                CREDENTIAL_PRESENTATION_V4_SCHEMA,
                "did:key:z6MkgDifferentReceiver",
                jti,
            )
        );
        assert_ne!(
            v4,
            presentation_replay_key(CREDENTIAL_PRESENTATION_V4_SCHEMA, holder, "different-jti")
        );
    }

    fn policy_fixture() -> Value {
        let keypair = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let owner_did = tinycloud_core::keys::public_key_to_did_key(
            tinycloud_core::libp2p::identity::Keypair::from(keypair.clone()).public(),
        );
        let now = OffsetDateTime::now_utc() - Duration::seconds(1);
        let mut policy = json!({
            "schema": POLICY_V1_SCHEMA,
            "policyId": "policy-example",
            "ownerDid": owner_did,
            "createdAt": format_time(now),
            "expiresAt": format_time(now + Duration::seconds(300)),
            "contentSource": {"digestHex": "00"},
            "capabilityCeiling": [],
            "signature": {"suite": "Ed25519", "signerDid": "", "value": ""}
        });
        policy["signature"]["signerDid"] = policy["ownerDid"].clone();
        let mut digest_input = policy.clone();
        digest_input.as_object_mut().unwrap().remove("policyId");
        digest_input.as_object_mut().unwrap().remove("signature");
        let mut digest_preimage = POLICY_V1_SCHEMA.as_bytes().to_vec();
        digest_preimage.push(0);
        digest_preimage.extend_from_slice(&canonical_json_value(&digest_input));
        let policy_id = format!("pol_{}", base32_lower(&Sha256::digest(digest_preimage)));
        policy["policyId"] = Value::String(policy_id);
        let mut unsigned = policy.clone();
        unsigned.as_object_mut().unwrap().remove("policyId");
        unsigned.as_object_mut().unwrap().remove("signature");
        let mut signing_bytes = POLICY_V1_SCHEMA.as_bytes().to_vec();
        signing_bytes.extend_from_slice(b"\0");
        signing_bytes.extend_from_slice(&canonical_json_value(&unsigned));
        let signature = keypair.sign(&Sha256::digest(signing_bytes));
        policy["signature"]["value"] = Value::String(encode_config(signature, URL_SAFE_NO_PAD));
        policy
    }

    #[test]
    fn policy_cid_is_bound_to_the_full_canonical_document() {
        let policy = policy_fixture();
        let bytes = canonical_json_value(&policy);
        let cid = tinycloud_auth::ipld_core::cid::Cid::new_v1(
            0x55,
            tinycloud_auth::multihash_codetable::Code::Sha2_256.digest(&bytes),
        )
        .to_string();
        assert!(validate_policy_document(&policy, &bytes, &cid).is_ok());

        let mut altered = policy;
        altered["capabilityCeiling"] = json!(["tinycloud:read"]);
        let altered_bytes = canonical_json_value(&altered);
        assert!(validate_policy_document(&altered, &altered_bytes, &cid).is_err());
    }

    /// Every event and span field recorded on this thread while a test runs.
    /// It keeps no span registry, so spans that outlive the scope (a pool
    /// worker drops them on another thread) cannot trip another subscriber.
    #[derive(Clone, Default)]
    struct CapturedLog(
        Arc<parking_lot::Mutex<Vec<u8>>>,
        Arc<std::sync::atomic::AtomicU64>,
    );

    struct FieldWriter<'a>(&'a mut Vec<u8>);

    impl tracing::field::Visit for FieldWriter<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::io::Write;
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }

    impl tracing::Subscriber for CapturedLog {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            let mut log = self.0.lock();
            log.extend_from_slice(attributes.metadata().name().as_bytes());
            attributes.record(&mut FieldWriter(&mut log));
            log.push(b'\n');
            tracing::span::Id::from_u64(
                self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1,
            )
        }
        fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            let mut log = self.0.lock();
            values.record(&mut FieldWriter(&mut log));
            log.push(b'\n');
        }
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut log = self.0.lock();
            log.extend_from_slice(event.metadata().target().as_bytes());
            event.record(&mut FieldWriter(&mut log));
            log.push(b'\n');
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// The request body and the owner-signed envelope behind its link.
    #[derive(Clone)]
    struct FixtureRequest {
        inner: DeliveryAuthorizationRequest,
        envelope: Value,
    }

    impl std::ops::Deref for FixtureRequest {
        type Target = DeliveryAuthorizationRequest;
        fn deref(&self) -> &Self::Target {
            &self.inner
        }
    }

    impl std::ops::DerefMut for FixtureRequest {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.inner
        }
    }

    fn delivery_fixture() -> (
        tinycloud_core::libp2p::identity::ed25519::Keypair,
        policy_v3_registration::Model,
        DeliveryRuntime,
        FixtureRequest,
    ) {
        let owner = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let owner_did = tinycloud_core::keys::public_key_to_did_key(
            tinycloud_core::libp2p::identity::Keypair::from(owner.clone()).public(),
        );
        let policy = json!({
            "schema": POLICY_V2_SCHEMA,
            "ownerDid": owner_did,
            "contentSource": {"shareId":"share-v3","kvResource":"did:key:zOwner/kv/shares/share-v3/report.pdf"},
        });
        let policy_bytes = canonical_json_value(&policy);
        let mut registration = policy_v3_registration::Model {
            policy_cid: "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            policy_bytes,
            policy_digest_hex: "11".repeat(32),
            owner_did: owner_did.clone(),
            policy_root_cid: "bafkreibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            enforcement_root_cid: "bafkreicccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .into(),
            content_source_digest_hex: "22".repeat(32),
            native_projection_hash_hex: "33".repeat(32),
            attested_enforcer_binding_bytes: Vec::new(),
            registered_at: "2026-08-06T12:00:00Z".into(),
            expires_at: "2026-08-07T12:00:00Z".into(),
        };
        let delivery = DeliveryRuntime {
            target_origin: "https://tee.node.tinycloud.xyz".into(),
            return_origin: "https://share.tinycloud.xyz".into(),
            invitation_origin: "https://witness.credentials.org".into(),
            links: Arc::new(crate::delivery_link::test_support::StubLinks::default()),
        };
        let content_source = policy["contentSource"].clone();
        let mut envelope = json!({
            "version": 3,
            "shareId": "share-v3",
            "recipientMatcher": {"kind":"exactEmail","value":"alice@example.com"},
            "deliveryEmail": "alice@example.com",
            "actions": ["read"],
            "resource": {"kind":"exact","path":"shares/share-v3/report.pdf"},
            "target": {"origin": delivery.target_origin, "nodeAudience":"did:key:zEnforcer","spaceId":"did:key:zOwner"},
            "policy": policy,
            "policyCid": registration.policy_cid,
            "policyRoot": {"cid":registration.policy_root_cid,"authorization":"a.b.c","role":"policy-authority"},
            "enforcementRoot": {"cid":registration.enforcement_root_cid,"authorization":"d.e.f","role":"policy-enforcement"},
            "attestedEnforcerBinding": {"enforcerDid":"did:key:zEnforcer","nodeAudience":"did:key:zEnforcer"},
            "contentSource": content_source,
            "contentSourceDigestHex": registration.content_source_digest_hex,
            "expiry": registration.expires_at,
            "display": {"filename":"report.pdf"},
        });
        registration.attested_enforcer_binding_bytes =
            canonical_json_value(&envelope["attestedEnforcerBinding"]);
        let mut bytes = b"xyz.tinycloud.share/envelope/v3\0".to_vec();
        bytes.extend_from_slice(&canonical_json_value(&envelope));
        envelope["signature"] = json!({
            "algorithm":"Ed25519",
            "signerDid":owner_did,
            "value":encode_config(owner.sign(&Sha256::digest(bytes)), URL_SAFE_NO_PAD),
        });
        let built = crate::delivery_link::test_support::build(
            &canonical_json_value(&envelope),
            &owner,
            "2026-08-07T11:00:00.000Z",
        );
        let request = FixtureRequest {
            inner: DeliveryAuthorizationRequest {
                share_url: built.href,
                recipient_email: "alice@example.com".into(),
                document_name: "report.pdf".into(),
                jti: encode_config([7_u8; 16], URL_SAFE_NO_PAD),
                expires_at: "2026-08-06T12:05:00Z".into(),
                request_body_digest: "unused".into(),
            },
            envelope,
        };
        (owner, registration, delivery, request)
    }

    fn resign_delivery_envelope(
        envelope: &mut Value,
        owner: &tinycloud_core::libp2p::identity::ed25519::Keypair,
    ) {
        envelope.as_object_mut().unwrap().remove("signature");
        let mut bytes = b"xyz.tinycloud.share/envelope/v3\0".to_vec();
        bytes.extend_from_slice(&canonical_json_value(envelope));
        let owner_did = tinycloud_core::keys::public_key_to_did_key(
            tinycloud_core::libp2p::identity::Keypair::from(owner.clone()).public(),
        );
        envelope["signature"] = json!({
            "algorithm":"Ed25519",
            "signerDid":owner_did,
            "value":encode_config(owner.sign(&Sha256::digest(bytes)), URL_SAFE_NO_PAD),
        });
    }

    #[test]
    fn v3_delivery_rejects_owner_signed_registration_substitution() {
        let (owner, registration, delivery, mut request) = delivery_fixture();
        assert!(v3_envelope_delivery_projection(
            &request.envelope,
            &registration,
            &delivery,
            &request,
        )
        .is_ok());

        request.envelope["policyRoot"]["cid"] =
            Value::String("bafkreieeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into());
        resign_delivery_envelope(&mut request.envelope, &owner);
        assert!(v3_envelope_delivery_projection(
            &request.envelope,
            &registration,
            &delivery,
            &request,
        )
        .is_err());
    }

    #[test]
    fn v3_delivery_replay_binding_rejects_recipient_and_resource_rebinding() {
        let (_, registration, _, mut request) = delivery_fixture();
        let sender_key_did = "did:key:zSender";
        request.request_body_digest = delivery_request_digest(&request).unwrap();
        let existing = share_invitation_authorization_jti::Model {
            jti: request.jti.clone(),
            authorization_digest: "digest".into(),
            binding_json: json!({
                "version": 3,
                "policyCid": registration.policy_cid,
                "shareCid": ShortLink::parse(&request.share_url, crate::delivery_link::test_support::ORIGIN).unwrap().cid(),
                "policyId": registration.policy_cid,
                "requestBodyDigest": request.request_body_digest,
                "senderKeyDid": sender_key_did,
            }),
            issued_at: "2026-08-06T12:00:00Z".into(),
            expires_at: request.expires_at.clone(),
            consumed_at: Some("2026-08-06T12:00:00Z".into()),
        };
        assert!(delivery_replay_request_matches(
            &existing,
            &request,
            sender_key_did
        ));

        let mut rebound_recipient = request.clone();
        rebound_recipient.recipient_email = "mallory@example.com".into();
        rebound_recipient.request_body_digest =
            delivery_request_digest(&rebound_recipient).unwrap();
        assert!(!delivery_replay_request_matches(
            &existing,
            &rebound_recipient,
            sender_key_did
        ));

        let mut rebound_link = request.clone();
        rebound_link.share_url = crate::delivery_link::test_support::short_link(
            crate::delivery_link::test_support::ORIGIN,
            crate::delivery_link::test_support::LINK_ID,
            &crate::delivery_link::test_support::TEST_KEY,
            "bafkreieeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        );
        rebound_link.request_body_digest = delivery_request_digest(&rebound_link).unwrap();
        assert!(!delivery_replay_request_matches(
            &existing,
            &rebound_link,
            sender_key_did
        ));
        assert!(!delivery_replay_request_matches(
            &existing,
            &request,
            "did:key:zDifferentSender"
        ));

        let stored = existing.binding_json.to_string();
        assert!(!stored.contains("alice@example.com"));
        assert!(!stored.contains(&crate::delivery_link::test_support::b64(
            &crate::delivery_link::test_support::TEST_KEY
        )));
    }

    #[test]
    fn v3_delivery_rejects_owner_signed_untrusted_enforcer() {
        let (owner, registration, delivery, mut request) = delivery_fixture();
        request.envelope["target"]["nodeAudience"] = Value::String("did:key:zAttacker".into());
        request.envelope["attestedEnforcerBinding"] = json!({
            "enforcerDid":"did:key:zAttacker",
            "nodeAudience":"did:key:zAttacker",
        });
        resign_delivery_envelope(&mut request.envelope, &owner);

        assert!(v3_envelope_delivery_projection(
            &request.envelope,
            &registration,
            &delivery,
            &request,
        )
        .is_err());
    }

    #[test]
    fn session_expiry_honours_the_request_and_caps_at_every_authority() {
        let now = parse_time("2026-10-01T12:00:00Z").unwrap();
        let at = |seconds: i64| format_time(now + Duration::seconds(seconds));
        let expiry = |requested: Option<&str>, policy: Option<&str>, account: Option<i64>| {
            session_expiry(
                now,
                requested,
                &at(7200),
                policy,
                account.map(|seconds| now + Duration::seconds(seconds)),
            )
        };
        // Older clients send nothing and keep the 60-second session.
        assert_eq!(
            expiry(None, None, None).unwrap(),
            now + Duration::seconds(60)
        );
        assert_eq!(
            expiry(Some(&at(3600)), Some(&at(9000)), None).unwrap(),
            now + Duration::seconds(3600)
        );
        // Capped one second inside the roots, then by the policy and account.
        assert_eq!(
            expiry(Some(&at(9000)), None, None).unwrap(),
            now + Duration::seconds(7199)
        );
        assert_eq!(
            expiry(Some(&at(9000)), Some(&at(5400)), None).unwrap(),
            now + Duration::seconds(5400)
        );
        assert_eq!(
            expiry(Some(&at(9000)), Some(&at(5400)), Some(1800)).unwrap(),
            now + Duration::seconds(1800)
        );
        for invalid in [
            at(0),
            at(-1),
            "2026-10-01T13:00:00.000Z".to_owned(),
            "2026-10-01T13:00:00+00:00".to_owned(),
            "tomorrow".to_owned(),
        ] {
            let (status, error) = expiry(Some(&invalid), None, None).unwrap_err();
            assert_eq!(status, Status::BadRequest, "{invalid}");
            assert_eq!(error, "session-expiry-invalid");
        }
    }

    #[test]
    fn v3_delivery_admits_any_mailbox_at_exactly_the_matched_domain() {
        let (owner, registration, delivery, mut request) = delivery_fixture();
        request.envelope["recipientMatcher"] = json!({"kind":"emailDomain","value":"example.com"});
        request
            .envelope
            .as_object_mut()
            .unwrap()
            .remove("deliveryEmail");
        resign_delivery_envelope(&mut request.envelope, &owner);
        let admits = |request: &FixtureRequest| {
            v3_envelope_delivery_projection(&request.envelope, &registration, &delivery, request)
                .is_ok()
        };
        for (recipient, admitted) in [
            ("alice@example.com", true),
            ("bob@example.com", true),
            ("Bob@Example.com", false),
            ("bob@sub.example.com", false),
            ("bob@example.com.evil", false),
            ("bob@evilexample.com", false),
            ("bob@example.co", false),
            ("example.com", false),
        ] {
            let mut addressed = request.clone();
            addressed.recipient_email = recipient.into();
            assert_eq!(admits(&addressed), admitted, "{recipient}");
        }

        // The matcher must already be canonical; IP literals and single
        // labels are not domains.
        for domain in [
            "Example.com",
            "example.com.",
            "localhost",
            "1.2.3.4",
            "-example.com",
        ] {
            let mut odd = request.clone();
            odd.envelope["recipientMatcher"]["value"] = json!(domain);
            resign_delivery_envelope(&mut odd.envelope, &owner);
            odd.recipient_email = format!("bob@{}", domain.to_ascii_lowercase());
            assert!(!admits(&odd), "{domain}");
        }

        // An owner-pinned deliveryEmail still limits delivery to that address.
        let mut pinned = request.clone();
        pinned.envelope["deliveryEmail"] = json!("alice@example.com");
        resign_delivery_envelope(&mut pinned.envelope, &owner);
        pinned.recipient_email = "alice@example.com".into();
        assert!(admits(&pinned));
        pinned.recipient_email = "bob@example.com".into();
        assert!(!admits(&pinned));

        // Exact-email shares no longer need deliveryEmail, but still admit
        // only the matched mailbox.
        let (owner, registration, delivery, mut exact) = delivery_fixture();
        exact
            .envelope
            .as_object_mut()
            .unwrap()
            .remove("deliveryEmail");
        resign_delivery_envelope(&mut exact.envelope, &owner);
        assert!(
            v3_envelope_delivery_projection(&exact.envelope, &registration, &delivery, &exact)
                .is_ok()
        );
        exact.recipient_email = "bob@example.com".into();
        assert!(
            v3_envelope_delivery_projection(&exact.envelope, &registration, &delivery, &exact)
                .is_err()
        );
    }

    #[test]
    fn v3_delivery_keeps_the_exact_email_case_contract() {
        // 1.17.2 accepted a mixed-case local part for exact-email shares; the
        // request must still name the matched mailbox, and a pinned address
        // exactly.
        let (owner, registration, delivery, mut request) = delivery_fixture();
        request.envelope["recipientMatcher"] =
            json!({"kind":"exactEmail","value":"Alice.Smith@Example.com"});
        request.envelope["deliveryEmail"] = json!("Alice.Smith@example.com");
        resign_delivery_envelope(&mut request.envelope, &owner);
        let admits = |request: &FixtureRequest| {
            v3_envelope_delivery_projection(&request.envelope, &registration, &delivery, request)
                .is_ok()
        };
        for (recipient, admitted) in [
            ("Alice.Smith@example.com", true),
            ("alice.smith@example.com", false),
            ("Alice.Smith@Example.com", false),
            ("bob@example.com", false),
        ] {
            let mut addressed = request.clone();
            addressed.recipient_email = recipient.into();
            assert_eq!(admits(&addressed), admitted, "pinned: {recipient}");
        }
        // Without a pinned address, any case of the matched mailbox is the
        // matched mailbox.
        let mut unpinned = request.clone();
        unpinned
            .envelope
            .as_object_mut()
            .unwrap()
            .remove("deliveryEmail");
        resign_delivery_envelope(&mut unpinned.envelope, &owner);
        for (recipient, admitted) in [
            ("Alice.Smith@Example.com", true),
            ("alice.smith@example.com", true),
            ("bob@example.com", false),
        ] {
            let mut addressed = unpinned.clone();
            addressed.recipient_email = recipient.into();
            assert_eq!(admits(&addressed), admitted, "unpinned: {recipient}");
        }
    }

    #[test]
    fn v3_delivery_terms_require_read_and_the_owner_for_domain_shares() {
        let envelope = |kind: &str, profile: &str, credential_type: &str| {
            json!({
                "recipientMatcher": {"kind": kind, "value": "example.com"},
                "policy": {"credentialRequirement": {
                    "profile": {"id": profile, "version": 1},
                    "credentialType": {"id": credential_type, "version": 1}
                }}
            })
        };
        let allowed = |envelope: &Value, actions: &[&str], sender: &str| {
            let actions = actions
                .iter()
                .map(|action| action.to_string())
                .collect::<Vec<_>>();
            v3_delivery_terms_allowed(
                envelope.as_object().unwrap(),
                &actions,
                sender,
                "did:key:zOwner",
            )
        };
        let exact = envelope(
            "exactEmail",
            "tinycloud.email-proof/v1",
            "opencredentials.email/v1",
        );
        let domain = envelope(
            "emailDomain",
            EMAIL_DOMAIN_PROOF_PROFILE,
            "opencredentials.email/v1",
        );

        // Exact-email delivery is unchanged: any authorized reader may ask.
        assert!(allowed(&exact, &["read"], "did:key:zDelegate"));
        // Any share that grants read can be emailed, not only view-only ones.
        assert!(allowed(&exact, &["read", "edit"], "did:key:zOwner"));
        assert!(!allowed(&exact, &["edit"], "did:key:zOwner"));
        assert!(!allowed(
            &envelope(
                "exactEmail",
                "tinycloud.email-proof/v1",
                "opencredentials.phone/v1"
            ),
            &["read"],
            "did:key:zOwner"
        ));

        // A domain share is emailed only at the policy owner's request and
        // only under the domain-proof profile.
        assert!(allowed(&domain, &["read"], "did:key:zOwner"));
        assert!(allowed(&domain, &["read", "edit"], "did:key:zOwner"));
        assert!(!allowed(&domain, &["read"], "did:key:zDelegate"));
        assert!(!allowed(
            &envelope(
                "emailDomain",
                "tinycloud.email-proof/v1",
                "opencredentials.email/v1"
            ),
            &["read"],
            "did:key:zOwner"
        ));
    }

    #[test]
    fn v3_delivery_rejects_expired_registration() {
        let (_, registration, _, _) = delivery_fixture();
        assert!(v3_registration_is_live(
            &registration,
            parse_time("2026-08-07T11:59:59Z").unwrap(),
        ));
        assert!(!v3_registration_is_live(
            &registration,
            parse_time("2026-08-07T12:00:00Z").unwrap(),
        ));
    }

    #[tokio::test]
    async fn policy_v2_admits_v3_account_and_v4_accountless_receivers() -> anyhow::Result<()> {
        Box::pin(run_policy_v2_flow(PolicyOwner::SpaceOwner)).await
    }

    /// The real Share and CLI shape: the policy owner is a session key the
    /// space owner delegated to. It registers, mints and reads; once the
    /// space owner revokes that delegation, no new session can be minted.
    #[tokio::test]
    async fn policy_owner_may_be_a_session_the_space_owner_delegated_to() -> anyhow::Result<()> {
        Box::pin(run_policy_v2_flow(PolicyOwner::DelegatedSession)).await
    }

    /// The policy owner signs a valid, self-consistent policy over content in
    /// a space it holds no authority in (the victim hosts and seeds it).
    /// Registration must refuse it, so no session can ever read the bytes.
    #[tokio::test]
    async fn policy_registration_requires_the_owner_to_hold_what_it_grants() -> anyhow::Result<()> {
        Box::pin(run_policy_v2_flow(PolicyOwner::Unauthorized)).await
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PolicyOwner {
        /// The policy owner is the content space's owner.
        SpaceOwner,
        /// The policy owner is a session key the space owner delegated to.
        DelegatedSession,
        /// The policy owner holds nothing in the content space.
        Unauthorized,
    }

    #[derive(Clone, Copy)]
    struct MatrixContext<'a> {
        client: &'a rocket::local::asynchronous::Client,
        resource: &'a ResourceId,
        sender_cid: &'a tinycloud_auth::ipld_core::cid::Cid,
        jwk: &'a JWK,
        holder_did: &'a str,
        links: &'a crate::delivery_link::test_support::StubLinks,
        owner_key: &'a tinycloud_core::libp2p::identity::ed25519::Keypair,
        expires: OffsetDateTime,
        link_expires: &'a str,
        envelope: &'a Value,
        success_request: &'a DeliveryAuthorizationRequest,
        success_body: &'a str,
        log: &'a CapturedLog,
        second: Holder<'a>,
    }

    /// A key that invokes under a delegation of its own.
    #[derive(Clone, Copy)]
    struct Holder<'a> {
        cid: &'a tinycloud_auth::ipld_core::cid::Cid,
        jwk: &'a JWK,
        did: &'a str,
    }

    impl MatrixContext<'_> {
        /// POST a delivery authorization with a fresh invocation.
        async fn post(&self, nonce: &str, body: String) -> anyhow::Result<(Status, String)> {
            let (status, body, _) = self.post_full(nonce, body).await?;
            Ok((status, body))
        }

        /// As [`Self::post`], with the answer's `Retry-After` header.
        async fn post_full(
            &self,
            nonce: &str,
            body: String,
        ) -> anyhow::Result<(Status, String, Option<String>)> {
            self.post_as(self.first_holder(), nonce, body).await
        }

        fn first_holder(&self) -> Holder<'_> {
            Holder {
                cid: self.sender_cid,
                jwk: self.jwk,
                did: self.holder_did,
            }
        }

        /// POST as `holder`, who invokes under their own delegation.
        async fn post_as(
            &self,
            holder: Holder<'_>,
            nonce: &str,
            body: String,
        ) -> anyhow::Result<(Status, String, Option<String>)> {
            use tinycloud_auth::{
                authorization::{make_invocation, InvocationOptions},
                siwe_recap::Ability as RecapAbility,
            };
            let invocation = make_invocation(
                [(
                    self.resource.clone(),
                    ["tinycloud.kv/get".parse::<RecapAbility>()?],
                )],
                holder.cid,
                holder.jwk,
                &format!(
                    "{}#{}",
                    holder.did,
                    holder.did.trim_start_matches("did:key:")
                ),
                (OffsetDateTime::now_utc() + Duration::seconds(45)).unix_timestamp() as f64,
                InvocationOptions {
                    nonce: Some(nonce.into()),
                    ..InvocationOptions::default()
                },
            )?;
            let response = self
                .client
                .post("/policy/v3/deliveries/authorize")
                .header(rocket::http::ContentType::JSON)
                .header(rocket::http::Header::new(
                    "Authorization",
                    invocation.encode()?,
                ))
                .body(body)
                .dispatch()
                .await;
            let status = response.status();
            let retry_after = response.headers().get_one("Retry-After").map(str::to_owned);
            Ok((
                status,
                response.into_string().await.unwrap_or_default(),
                retry_after,
            ))
        }

        /// Send a request for `share_url` and expect `(status, code)`.
        async fn deliver(
            &self,
            n: u8,
            label: &str,
            share_url: String,
            expected: (Status, &str),
            bodies: &mut Vec<String>,
        ) -> anyhow::Result<()> {
            let expires_at = crate::delivery_link::test_support::millis(
                OffsetDateTime::now_utc() + Duration::minutes(4),
            );
            self.deliver_expiring(n, label, share_url, expires_at, expected, bodies)
                .await
        }

        /// As [`Self::deliver`], with the request's `expiresAt` as given.
        async fn deliver_expiring(
            &self,
            n: u8,
            label: &str,
            share_url: String,
            expires_at: String,
            expected: (Status, &str),
            bodies: &mut Vec<String>,
        ) -> anyhow::Result<()> {
            let (status, body, _) = self.send(n, share_url, expires_at).await?;
            assert_eq!((status, body.as_str()), expected, "{label}");
            bodies.push(body);
            Ok(())
        }

        /// Send a request for `share_url`; the answer's status, body and
        /// `Retry-After`.
        async fn send(
            &self,
            n: u8,
            share_url: String,
            expires_at: String,
        ) -> anyhow::Result<(Status, String, Option<String>)> {
            self.send_as(self.first_holder(), n, share_url, expires_at)
                .await
        }

        /// As [`Self::send`], invoking as `holder`.
        async fn send_as(
            &self,
            holder: Holder<'_>,
            n: u8,
            share_url: String,
            expires_at: String,
        ) -> anyhow::Result<(Status, String, Option<String>)> {
            let mut request = DeliveryAuthorizationRequest {
                share_url,
                recipient_email: "alice@example.test".into(),
                document_name: "document.txt".into(),
                jti: encode_config([100 + n; 16], URL_SAFE_NO_PAD),
                expires_at,
                request_body_digest: String::new(),
            };
            request.request_body_digest = delivery_request_digest(&request)
                .map_err(|_| anyhow::anyhow!("matrix request digest"))?;
            self.post_as(
                holder,
                &format!("slice5-matrix-{n}"),
                serde_json::to_string(&request)?,
            )
            .await
        }
    }

    /// The node's error table (every refusal is a fixed code with no text
    /// from the record) and the key-handling rule: neither the link nor its
    /// key reaches a log line, a response body or a stored row.
    async fn delivery_error_matrix(ctx: MatrixContext<'_>) -> anyhow::Result<()> {
        use crate::delivery_link::test_support as ts;
        use crate::links_fetch::LinkFetchError;
        let plaintext = canonical_json_value(ctx.envelope);
        // The matrix sends far more fetches from one invoker than the default
        // limits admit; the limits get their own checks at its end.
        let limiter = ctx
            .client
            .rocket()
            .state::<PolicyV3Runtime>()
            .unwrap()
            .fetch_limiter()
            .clone();
        limiter.set_limits(1000, 1000, 1000);
        let other_signer = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let base = ts::build(&plaintext, ctx.owner_key, ctx.link_expires);
        let key = ts::b64(&ts::TEST_KEY);
        let link_id = |n: usize| {
            let alphabet = b"234567";
            format!(
                "{}{}{}",
                "2".repeat(24),
                alphabet[n / 6] as char,
                alphabet[n % 6] as char
            )
        };
        let at_link = |id: &str| base.href.replace(ts::LINK_ID, id);
        let mut bodies = vec![];
        const LINK_GONE: &str = "delivery-link-unavailable";
        const LINKS_DOWN: &str = "delivery-links-unavailable";
        const INVALID: &str = "delivery-authorization-invalid";
        let not_found = (Status::NotFound, LINK_GONE);
        let down = (Status::ServiceUnavailable, LINKS_DOWN);
        let invalid = (Status::BadRequest, INVALID);

        // The API's answers.
        ctx.deliver(
            1,
            "unknown id",
            at_link(&link_id(1)),
            not_found,
            &mut bodies,
        )
        .await?;
        ctx.links.fail(&link_id(2), LinkFetchError::Unavailable);
        ctx.deliver(2, "api outage", at_link(&link_id(2)), down, &mut bodies)
            .await?;
        ctx.links
            .fail(&link_id(3), LinkFetchError::RecordHeaderInvalid);
        ctx.deliver(
            3,
            "no record header",
            at_link(&link_id(3)),
            invalid,
            &mut bodies,
        )
        .await?;

        // Each check on the record, the sender's to answer for.
        let mut tampered = ts::build(&plaintext, ctx.owner_key, ctx.link_expires);
        tampered.fetched.body[3] ^= 1;
        ctx.links.put(&link_id(4), &tampered);
        ctx.deliver(
            4,
            "cid mismatch",
            at_link(&link_id(4)),
            invalid,
            &mut bodies,
        )
        .await?;

        let mut forged = ts::build(&plaintext, ctx.owner_key, ctx.link_expires);
        forged.fetched.record_header = ts::record_header(
            &forged.header,
            Some(&ts::sign_header(&forged.header, &other_signer)),
        );
        ctx.links.put(&link_id(5), &forged);
        ctx.deliver(
            5,
            "bad signature",
            at_link(&link_id(5)),
            invalid,
            &mut bodies,
        )
        .await?;

        ctx.links.put(&link_id(6), &base);
        ctx.deliver(
            6,
            "key does not open the body",
            at_link(&link_id(6)).replace(&key, &ts::b64(&[0x5b; 32])),
            invalid,
            &mut bodies,
        )
        .await?;

        let expired = ts::build(&plaintext, ctx.owner_key, "2020-01-01T00:00:00.000Z");
        ctx.links.put(&link_id(7), &expired);
        ctx.deliver(
            7,
            "link expired",
            at_link(&link_id(7)),
            invalid,
            &mut bodies,
        )
        .await?;

        let outliving = ts::build(
            &plaintext,
            ctx.owner_key,
            &ts::millis(ctx.expires + Duration::hours(1)),
        );
        ctx.links.put(&link_id(8), &outliving);
        ctx.deliver(
            8,
            "link outlives the share",
            at_link(&link_id(8)),
            invalid,
            &mut bodies,
        )
        .await?;

        let other_issuer = ts::build(&plaintext, &other_signer, ctx.link_expires);
        ctx.links.put(&link_id(9), &other_issuer);
        ctx.deliver(
            9,
            "issuer is not the envelope signer",
            at_link(&link_id(9)),
            invalid,
            &mut bodies,
        )
        .await?;

        // Links the grammar refuses never reach the API.
        ctx.links.put(&link_id(10), &base);
        let fetches = ctx.links.fetch_count();
        for (n, (label, share_url)) in [
            (
                "another origin",
                at_link(&link_id(10)).replace("share.tinycloud.xyz", "share.example"),
            ),
            (
                "removed v=3 form",
                at_link(&link_id(10)).replace("#v=4", "#v=3"),
            ),
            (
                "compact registry link",
                format!("{}/s/{}#k={key}", ts::ORIGIN, link_id(10)),
            ),
            (
                "full link",
                format!("{}/s/full#v=4&k={key}&r=AAAA", ts::ORIGIN),
            ),
            ("courier path", at_link(&link_id(10)).replace("/s/", "/c/")),
        ]
        .into_iter()
        .enumerate()
        {
            ctx.deliver(10 + n as u8, label, share_url, invalid, &mut bodies)
                .await?;
        }
        assert_eq!(
            ctx.links.fetch_count(),
            fetches,
            "no fetch for a refused link"
        );

        // The request's `expiresAt` has one spelling, `YYYY-MM-DDTHH:mm:ss.SSSZ`;
        // a valid link and every other textual form of the instant is refused.
        let ms = ts::millis(OffsetDateTime::now_utc() + Duration::minutes(4));
        for (n, (label, expires_at)) in [
            ("whole second", format!("{}Z", &ms[..19])),
            ("trimmed fraction", format!("{}12Z", &ms[..20])),
            ("four-digit fraction", format!("{}0Z", &ms[..23])),
            ("numeric offset", format!("{}+00:00", &ms[..23])),
            ("lower-case z", format!("{}z", &ms[..23])),
        ]
        .into_iter()
        .enumerate()
        {
            ctx.deliver_expiring(
                30 + n as u8,
                label,
                at_link(&link_id(10)),
                expires_at,
                invalid,
                &mut bodies,
            )
            .await?;
        }

        // The plaintext must be the envelope's canonical JSON: a record whose
        // plaintext spells the same envelope with whitespace, with a repeated
        // key, or with its keys reordered is refused.
        let canonical = String::from_utf8(plaintext.clone())?;
        let reordered = {
            let mut object: Vec<_> = ctx
                .envelope
                .as_object()
                .unwrap()
                .iter()
                .map(|(key, value)| format!("{}:{}", json!(key), value))
                .collect();
            object.reverse();
            format!("{{{}}}", object.join(","))
        };
        for (n, (label, text)) in [
            ("whitespace", serde_json::to_string_pretty(ctx.envelope)?),
            (
                "repeated key",
                canonical.replacen('{', r#"{"version":3,"#, 1),
            ),
            ("reordered keys", reordered),
        ]
        .into_iter()
        .enumerate()
        {
            assert_ne!(text, canonical, "{label} differs from the canonical text");
            let built = ts::build(text.as_bytes(), ctx.owner_key, ctx.link_expires);
            ctx.links.put(&link_id(11 + n), &built);
            ctx.deliver(
                20 + n as u8,
                label,
                built.href.replace(ts::LINK_ID, &link_id(11 + n)),
                invalid,
                &mut bodies,
            )
            .await?;
        }

        // A body in the retired shape is refused as a whole.
        let old_shape = json!({
            "envelope": {},
            "sealedEnvelope": "AAAA",
            "envelopeKey": key,
            "shareCid": "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "recipientEmail": "alice@example.test",
            "shareUrl": ctx.success_request.share_url,
            "documentName": "document.txt",
            "jti": encode_config([99_u8; 16], URL_SAFE_NO_PAD),
            "expiresAt": ctx.success_request.expires_at,
            "requestBodyDigest": ctx.success_request.request_body_digest,
        });
        let (status, body) = ctx.post("slice5-old-shape", old_shape.to_string()).await?;
        assert_eq!(status, Status::UnprocessableEntity);
        bodies.push(body);

        // The fetch limits: a request over one is refused before any fetch,
        // with a fixed code and `Retry-After`, and names neither the invoker
        // nor the link.
        use crate::delivery_limiter::Scope;
        limiter.set_limits(20, 2, 110);
        let fetches = ctx.links.fetch_count();
        for n in 0..2_u8 {
            ctx.deliver(
                50 + n,
                "within the burst",
                at_link(&link_id(1)),
                not_found,
                &mut bodies,
            )
            .await?;
        }
        assert_eq!(ctx.links.fetch_count(), fetches + 2);
        let expires_at = ts::millis(OffsetDateTime::now_utc() + Duration::minutes(4));
        for n in 0..3_u8 {
            let (status, body, retry_after) = ctx
                .send(52 + n, at_link(&link_id(1)), expires_at.clone())
                .await?;
            assert_eq!(
                (status, body.as_str()),
                (Status::TooManyRequests, "delivery-rate-limited")
            );
            let seconds: u64 = retry_after.expect("Retry-After").parse()?;
            assert!((1..=3).contains(&seconds), "{seconds}");
            bodies.push(body);
        }
        assert_eq!(
            ctx.links.fetch_count(),
            fetches + 2,
            "a refused request does not reach the fetcher"
        );
        // A refusal logs nothing by itself; the aggregated line comes from
        // `report()`.
        let log_text = |ctx: &MatrixContext<'_>| String::from_utf8(ctx.log.0.lock().clone());
        assert!(!log_text(&ctx)?.contains("delivery_rate_limited"));
        // The limit is the invoker's own: another invoker with its own
        // delegation is admitted while the first is refused.
        for n in 0..2_u8 {
            let (status, body, _) = ctx
                .send_as(ctx.second, 56 + n, at_link(&link_id(1)), expires_at.clone())
                .await?;
            assert_eq!(
                (status, body.as_str()),
                (Status::NotFound, "delivery-link-unavailable"),
                "the second invoker reaches the fetch"
            );
            bodies.push(body);
        }
        assert_eq!(ctx.links.fetch_count(), fetches + 4);
        // The first invoker is still refused.
        let (status, body, _) = ctx
            .send(58, at_link(&link_id(1)), expires_at.clone())
            .await?;
        assert_eq!(
            (status, body.as_str()),
            (Status::TooManyRequests, "delivery-rate-limited")
        );
        bodies.push(body);
        assert!(!log_text(&ctx)?.contains("delivery_rate_limited"));
        assert_eq!(limiter.report(), vec![(Scope::Invoker, 4)]);
        assert_eq!(
            log_text(&ctx)?.matches("delivery_rate_limited").count(),
            1,
            "one aggregated line"
        );
        // The node-wide cap answers the same way.
        limiter.set_limits(110, 110, 1);
        ctx.deliver(
            60,
            "within the node-wide cap",
            at_link(&link_id(1)),
            not_found,
            &mut bodies,
        )
        .await?;
        let (status, body, retry_after) = ctx
            .send(61, at_link(&link_id(1)), expires_at.clone())
            .await?;
        assert_eq!(
            (status, body.as_str()),
            (Status::TooManyRequests, "delivery-rate-limited")
        );
        let seconds: u64 = retry_after.expect("Retry-After").parse()?;
        assert!((1..=60).contains(&seconds), "{seconds}");
        bodies.push(body);
        assert_eq!(ctx.links.fetch_count(), fetches + 5);
        assert_eq!(limiter.take_refusals(), vec![(Scope::Global, 1)]);
        // A request refused before the fetch step costs no token: a link the
        // grammar refuses, over and over, never trips the limit.
        limiter.set_limits(20, 1, 110);
        for n in 0..4_u8 {
            ctx.deliver(
                70 + n,
                "refused by the grammar",
                at_link(&link_id(1)).replace("#v=4", "#v=3"),
                invalid,
                &mut bodies,
            )
            .await?;
        }
        assert!(limiter.take_refusals().is_empty());

        // A request whose `expiresAt` is malformed, expired or more than five
        // minutes ahead is refused before the limiter: no fetch, no token
        // from the invoker's bucket and none from the node-wide window.
        let late = ts::millis(OffsetDateTime::now_utc() - Duration::minutes(1));
        let far = ts::millis(OffsetDateTime::now_utc() + Duration::minutes(10));
        let whole_second = format!("{}Z", &expires_at[..19]);
        for (limits, first_valid) in [((20, 1, 110), 83_u8), ((110, 110, 1), 90_u8)] {
            limiter.set_limits(limits.0, limits.1, limits.2);
            let fetches = ctx.links.fetch_count();
            for (n, (label, bad)) in [
                ("malformed", whole_second.clone()),
                ("expired", late.clone()),
                ("too far ahead", far.clone()),
            ]
            .into_iter()
            .enumerate()
            {
                ctx.deliver_expiring(
                    first_valid - 3 + n as u8,
                    label,
                    at_link(&link_id(1)),
                    bad,
                    invalid,
                    &mut bodies,
                )
                .await?;
            }
            assert_eq!(ctx.links.fetch_count(), fetches, "no fetch");
            assert_eq!(limiter.tracked_invokers(), 0, "no bucket was created");
            assert!(limiter.take_refusals().is_empty());
            // The one token and the one node-wide slot are still there.
            ctx.deliver(
                first_valid,
                "the one admitted request",
                at_link(&link_id(1)),
                not_found,
                &mut bodies,
            )
            .await?;
            assert_eq!(ctx.links.fetch_count(), fetches + 1);
            let (status, body, _) = ctx
                .send(first_valid + 1, at_link(&link_id(1)), expires_at.clone())
                .await?;
            assert_eq!(
                (status, body.as_str()),
                (Status::TooManyRequests, "delivery-rate-limited")
            );
            bodies.push(body);
            assert_eq!(limiter.take_refusals().len(), 1);
        }

        // The rest of the flow sends its own requests from this invoker.
        limiter.set_limits(1000, 1000, 1000);

        // Nothing that was logged, answered or stored holds the key or the
        // link. The one place the link appears is the receipt's own
        // `returnLink`, which the sender forwards.
        let log = String::from_utf8(ctx.log.0.lock().clone())?;
        let rows = share_invitation_authorization_jti::Entity::find()
            .all(&ctx.client.rocket().state::<PolicyV3Runtime>().unwrap().conn)
            .await?
            .iter()
            .map(|row| {
                format!(
                    "{} {} {} {} {} {:?}\n",
                    row.jti,
                    row.authorization_digest,
                    row.binding_json,
                    row.issued_at,
                    row.expires_at,
                    row.consumed_at
                )
            })
            .collect::<String>();
        assert!(rows.contains(&ctx.success_request.jti), "rows were read");
        let link = &ctx.success_request.share_url;
        let receipt_without_link = ctx.success_body.replace(link, "");
        for (what, text) in [
            ("log", &log),
            ("rows", &rows),
            ("receipt", &receipt_without_link),
        ]
        .into_iter()
        .chain(bodies.iter().map(|body| ("response", body)))
        {
            assert!(!text.contains(&key), "{what} holds the key");
            assert!(!text.contains("#v=4"), "{what} holds a link fragment");
            assert!(!text.contains(link.as_str()), "{what} holds the link");
        }
        assert!(!log.is_empty(), "the capture saw log output");
        Ok(())
    }

    /// A refused delivery authorization logs one `delivery_refused` line that
    /// names the check and holds no link, address, identifier or DID; the
    /// answer is the same as without the line.
    async fn delivery_refusal_reasons(ctx: MatrixContext<'_>) -> anyhow::Result<()> {
        use crate::delivery_link::test_support as ts;
        ctx.client
            .rocket()
            .state::<PolicyV3Runtime>()
            .unwrap()
            .fetch_limiter()
            .set_limits(1000, 1000, 1000);
        const INVALID: &str = "delivery-authorization-invalid";
        let mut bodies = vec![];
        let valid_url = ctx.success_request.share_url.clone();
        let jti = |n: u8| encode_config([100 + n; 16], URL_SAFE_NO_PAD);
        let host = ts::ORIGIN.trim_start_matches("https://");
        let key = ts::b64(&ts::TEST_KEY);
        let forbidden_in_line = |extra_jti: &str| {
            vec![
                host.to_owned(),
                "/s/".to_owned(),
                ts::LINK_ID.to_owned(),
                key.clone(),
                extra_jti.to_owned(),
                "alice@example.test".to_owned(),
                "did:".to_owned(),
            ]
        };
        let refusal_line = |before: usize, reason: &str, status: Status, jti: &str| {
            let log = String::from_utf8(ctx.log.0.lock()[before..].to_vec()).unwrap();
            let lines: Vec<&str> = log
                .lines()
                .filter(|line| line.contains("delivery_refused"))
                .collect();
            assert_eq!(lines.len(), 1, "{reason}: exactly one line in {log}");
            let line = lines[0];
            assert!(
                line.contains(&format!("reason={reason:?}")),
                "{reason}: {line}"
            );
            assert!(
                line.contains(&format!("status={}", status.code)),
                "{reason}: {line}"
            );
            for secret in forbidden_in_line(jti) {
                assert!(!line.contains(&secret), "{reason}: line holds {secret}");
            }
        };
        let mark = || ctx.log.0.lock().len();

        // The request body's digest does not match its fields.
        let mut request = DeliveryAuthorizationRequest {
            share_url: valid_url.clone(),
            recipient_email: "alice@example.test".into(),
            document_name: "document.txt".into(),
            jti: jti(140),
            expires_at: ts::millis(OffsetDateTime::now_utc() + Duration::minutes(4)),
            request_body_digest: String::new(),
        };
        request.request_body_digest = delivery_request_digest(&request)
            .map_err(|_| anyhow::anyhow!("refusal request digest"))?;
        // Always a different first character: the digest covers a
        // time-dependent `expiresAt`, so 1 run in 64 it already starts
        // with `_`, and writing `_` over it would leave it valid.
        let tampered = if request.request_body_digest.starts_with('_') {
            "A"
        } else {
            "_"
        };
        request.request_body_digest.replace_range(..1, tampered);
        let before = mark();
        let (status, body) = ctx
            .post("tc2047-digest", serde_json::to_string(&request)?)
            .await?;
        assert_eq!((status, body.as_str()), (Status::BadRequest, INVALID));
        refusal_line(before, "request_digest_mismatch", status, &request.jti);

        // A link that is not the short form.
        let before = mark();
        ctx.deliver(
            141,
            "retired link form",
            valid_url.replace("#v=4", "#v=3"),
            (Status::BadRequest, INVALID),
            &mut bodies,
        )
        .await?;
        refusal_line(
            before,
            "share_url_not_short_form",
            Status::BadRequest,
            &jti(141),
        );

        // An `expiresAt` already past.
        let before = mark();
        ctx.deliver_expiring(
            142,
            "expired request",
            valid_url.clone(),
            ts::millis(OffsetDateTime::now_utc() - Duration::minutes(1)),
            (Status::BadRequest, INVALID),
            &mut bodies,
        )
        .await?;
        refusal_line(before, "expiry_invalid", Status::BadRequest, &jti(142));

        // A record whose envelope names a policy nobody registered.
        let mut unregistered = ctx.envelope.clone();
        unregistered["policyCid"] =
            Value::String("bafkreibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into());
        let built = ts::build(
            &canonical_json_value(&unregistered),
            ctx.owner_key,
            ctx.link_expires,
        );
        let link_id = format!("{}55", "2".repeat(24));
        ctx.links.put(&link_id, &built);
        let before = mark();
        ctx.deliver(
            143,
            "unknown registration",
            built.href.replace(ts::LINK_ID, &link_id),
            (Status::NotFound, INVALID),
            &mut bodies,
        )
        .await?;
        refusal_line(
            before,
            "registration_not_found",
            Status::NotFound,
            &jti(143),
        );
        Ok(())
    }

    /// `dispatch()` with the request future built and boxed in a frame of its
    /// own. In a debug build, every `.dispatch().await` written inline keeps
    /// stack slots for the dispatch future in its caller's poll frame. Across
    /// the dozens of requests in [`run_policy_v2_flow`], those slots made its
    /// frame nearly half of the 2 MiB test-thread stack. Each `/invoke` runs on
    /// top of that frame, so the deepest one overflowed it under `duckdb`.
    trait BoxedDispatch<'c> {
        fn boxed_dispatch(
            self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = rocket::local::asynchronous::LocalResponse<'c>>
                    + 'c,
            >,
        >;
    }

    impl<'c> BoxedDispatch<'c> for rocket::local::asynchronous::LocalRequest<'c> {
        fn boxed_dispatch(
            self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = rocket::local::asynchronous::LocalResponse<'c>>
                    + 'c,
            >,
        > {
            Box::pin(self.dispatch())
        }
    }

    async fn run_policy_v2_flow(policy_owner: PolicyOwner) -> anyhow::Result<()> {
        use k256::ecdsa::SigningKey;
        use sha3::Keccak256;
        use tinycloud_auth::cacaos::siwe::encode_eip55;
        let captured_log = CapturedLog::default();
        let _log_capture = tracing::subscriber::set_default(captured_log.clone());

        let vector: Value = serde_json::from_str(include_str!(
            "../test-fixtures/tc-470-policy-credential-requirement.json"
        ))
        .unwrap();
        let requirement = vector["sdkRequirement"].clone();
        let projection = vector["policyProjection"].clone();
        assert_eq!(
            canonical_digest_base64url(&requirement),
            vector["requirementDigest"]
        );

        let owner_key = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let issuer_key = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let holder_key = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let enforcer_key = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let did = |key: &tinycloud_core::libp2p::identity::ed25519::Keypair| {
            tinycloud_core::keys::public_key_to_did_key(
                tinycloud_core::libp2p::identity::Keypair::from(key.clone()).public(),
            )
        };
        let owner_did = did(&owner_key);
        let holder_did = did(&holder_key);
        let enforcer_did = did(&enforcer_key);
        let account_key = SigningKey::from_bytes(&[0x47; 32].into())?;
        let account_public = account_key.verifying_key().to_encoded_point(false);
        let account_digest = Keccak256::digest(&account_public.as_bytes()[1..]);
        let account_address: [u8; 20] = account_digest[12..].try_into()?;
        let account_owner_did = format!("did:pkh:eip155:1:0x{}", encode_eip55(&account_address));
        let credentials_space =
            SpaceId::new(account_owner_did.parse::<DIDBuf>()?, "credentials".parse()?)?;
        let victim_key = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let victim_did = did(&victim_key);
        let content_owner_did = if policy_owner != PolicyOwner::SpaceOwner {
            &victim_did
        } else {
            &owner_did
        };
        let content_space = SpaceId::new(
            content_owner_did.parse::<DIDBuf>()?,
            "applications".parse()?,
        )?;
        let content_resource = content_space.clone().to_resource(
            "kv".parse()?,
            Some("shares/tc-470/document.txt".parse()?),
            None,
            None,
        );
        let node_secret = StaticSecret::new(vec![29; 32]).unwrap();
        let node_did = node_secret.node_did();
        let issuer_did = projection["issuerDid"].as_str().unwrap();
        let principals = [
            owner_did.as_str(),
            issuer_did,
            holder_did.as_str(),
            account_owner_did.as_str(),
            enforcer_did.as_str(),
            node_did.as_str(),
        ];
        for (index, principal) in principals.iter().enumerate() {
            assert!(!principals[..index].contains(principal));
        }
        assert_ne!(content_space, credentials_space);
        assert_eq!(content_space.did().as_str(), content_owner_did.as_str());
        assert_eq!(credentials_space.did().as_str(), account_owner_did);

        let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
        let issued = now - Duration::seconds(5);
        let expires = now + Duration::seconds(600);
        let requested = vec![json!({
            "kind": "kv",
            "resource": content_resource.to_string(),
            "selector": "exact",
            "actions": ["tinycloud.kv/get"]
        })];
        let encryption_resource = format!("urn:tinycloud:encryption:{content_owner_did}:mainnet");
        let ceiling = vec![
            json!({
                "kind": "kv",
                "resource": content_resource.to_string(),
                "selector": "exact",
                "actions": ["tinycloud.kv/get", "tinycloud.kv/metadata"]
            }),
            json!({
                "kind": "encryption",
                "resource": encryption_resource,
                "action": "tinycloud.encryption/decrypt"
            }),
        ];
        let content_source = json!({
            "shareId": "share-tc-470",
            "kvResource": content_resource.to_string(),
            "selector": "exact",
            "encryptionNetwork": encryption_resource,
            "encryptedSymmetricKeyDigestHex": "aa".repeat(32),
            "keyVersion": 1,
            "mode": "immutable",
            "initialCiphertextDigestHex": "bb".repeat(32)
        });
        let mut policy = json!({
            "schema": POLICY_V2_SCHEMA,
            "policyId": "pending",
            "ownerDid": owner_did,
            "createdAt": format_time(issued),
            "expiresAt": format_time(expires),
            "contentSource": content_source,
            "capabilityCeiling": ceiling,
            "credentialRequirement": projection,
            "signature": {"suite": "Ed25519", "signerDid": owner_did, "value": ""}
        });
        let mut policy_unsigned = policy.clone();
        policy_unsigned.as_object_mut().unwrap().remove("policyId");
        policy_unsigned.as_object_mut().unwrap().remove("signature");
        let mut policy_preimage = POLICY_V2_SCHEMA.as_bytes().to_vec();
        policy_preimage.push(0);
        policy_preimage.extend_from_slice(&canonical_json_value(&policy_unsigned));
        policy["policyId"] = json!(format!(
            "pol_{}",
            base32_lower(&Sha256::digest(&policy_preimage))
        ));
        policy["signature"]["value"] = json!(encode_config(
            owner_key.sign(&Sha256::digest(policy_preimage)),
            URL_SAFE_NO_PAD
        ));
        let policy_bytes = canonical_json_value(&policy);
        let policy_cid = tinycloud_auth::ipld_core::cid::Cid::new_v1(
            0x55,
            tinycloud_auth::multihash_codetable::Code::Sha2_256.digest(&policy_bytes),
        )
        .to_string();
        validate_policy_document(&policy, &policy_bytes, &policy_cid).unwrap();

        let disclosure = encode_config(
            canonical_json_value(&json!(["salt-tc-470", "email", "alice@example.test"])),
            URL_SAFE_NO_PAD,
        );
        let payload = json!({
            "iss": issuer_did,
            "sub": holder_did,
            "iat": issued.unix_timestamp(),
            "nbf": issued.unix_timestamp(),
            "exp": expires.unix_timestamp(),
            "jti": "credential-tc-470",
            "vct": "opencredentials.email/v1",
            "profile": "tinycloud.email-proof/v1",
            "profileVersion": 1,
            "descriptorDigest": vector["policyProjection"]["descriptorDigest"],
            "holderBinding": {
                "did": holder_did,
                "signingDomain": "tinycloud.credentials/holder-binding/v1"
            },
            "_sd_alg": "sha-256",
            "_sd": [encode_config(Sha256::digest(disclosure.as_bytes()), URL_SAFE_NO_PAD)]
        });
        let header = json!({
            "alg": "EdDSA",
            "typ": "vc+sd-jwt",
            "kid": vector["policyProjection"]["issuerKid"]
        });
        let encoded_header = encode_config(canonical_json_value(&header), URL_SAFE_NO_PAD);
        let encoded_payload = encode_config(canonical_json_value(&payload), URL_SAFE_NO_PAD);
        let signing_input = format!("{encoded_header}.{encoded_payload}");
        let compact = format!(
            "{signing_input}.{}~{disclosure}",
            encode_config(issuer_key.sign(signing_input.as_bytes()), URL_SAFE_NO_PAD)
        );
        let claims = json!({"email": "alice@example.test"});
        let credential = json!({
            "type": "OpenCredentialsIssuedCredential",
            "version": 1,
            "protocol": "tinycloud.credentials/acquisition/v1",
            "profile": {"id": "tinycloud.email-proof/v1", "version": 1},
            "credentialType": {"id": "opencredentials.email/v1", "version": 1},
            "schema": "opencredentials.email/v1",
            "format": "vc+sd-jwt",
            "issuerDid": issuer_did,
            "issuerKid": vector["policyProjection"]["issuerKid"],
            "subjectDid": holder_did,
            "holderDid": holder_did,
            "claims": claims,
            "claimsDigest": canonical_digest_base64url(&claims),
            "descriptorDigest": vector["policyProjection"]["descriptorDigest"],
            "credentialId": "credential-tc-470",
            "issuedAt": format_time(issued),
            "notBefore": format_time(issued),
            "expiresAt": format_time(expires),
            "status": {"method": "none", "freshnessSeconds": 300},
            "credential": compact
        });
        let credential_digest = encode_config(
            Sha256::digest(credential["credential"].as_str().unwrap().as_bytes()),
            URL_SAFE_NO_PAD,
        );
        let challenge_id = "challenge-tc-470";
        let nonce = "nonce-tc-470";
        let mut presentation = json!({
            "schema": CREDENTIAL_PRESENTATION_V3_SCHEMA,
            "jti": "presentation-tc-470",
            "challengeId": challenge_id,
            "nonce": nonce,
            "policyCid": policy_cid,
            "nodeAudience": node_did,
            "holderDid": holder_did,
            "subjectDid": holder_did,
            "credentialSpaceOwnerDid": account_owner_did,
            "credentialDigest": credential_digest,
            "requirementDigest": vector["requirementDigest"],
            "descriptorDigest": vector["policyProjection"]["descriptorDigest"],
            "requestedCapabilities": requested,
            "issuedAt": format_time(now),
            "expiresAt": format_time(now + Duration::seconds(60)),
            "signature": {"suite": "Ed25519", "signerDid": holder_did, "value": ""}
        });
        let mut unsigned_presentation = presentation.clone();
        unsigned_presentation
            .as_object_mut()
            .unwrap()
            .remove("signature");
        let mut presentation_preimage = CREDENTIAL_PRESENTATION_V3_DOMAIN.to_vec();
        presentation_preimage.extend_from_slice(&canonical_json_value(&unsigned_presentation));
        presentation["signature"]["value"] = json!(encode_config(
            holder_key.sign(&Sha256::digest(presentation_preimage)),
            URL_SAFE_NO_PAD
        ));

        let issuer = IssuerKey::new(
            issuer_did,
            "opencredentials.email/v1",
            1,
            vector["policyProjection"]["issuerKid"].as_str().unwrap(),
            issuer_key.public().to_bytes(),
        );
        let projection_object = projection.as_object().unwrap();
        assert!(verify_opencredentials_credential(
            &credential,
            &requirement,
            projection_object,
            &IssuerSet::from_legacy(&issuer),
            &holder_did,
            issued + Duration::seconds(299),
        )
        .is_ok());
        // The compact SD-JWT remains issuer-signed after this mutation. The
        // unsigned transport envelope must not be able to extend its pinned
        // descriptor freshness window.
        let mut freshness_mutated = credential.clone();
        freshness_mutated["status"]["freshnessSeconds"] = json!(3600);
        assert!(verify_opencredentials_credential(
            &freshness_mutated,
            &requirement,
            projection_object,
            &IssuerSet::from_legacy(&issuer),
            &holder_did,
            issued + Duration::seconds(301),
        )
        .is_err());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let delivery_config = ShareEmailConfig {
            enabled: true,
            target_origin: "https://node.example".into(),
            return_origin: "https://share.tinycloud.xyz".into(),
            email_origin: Some("https://witness.credentials.org".into()),
            invitation_public_key: Some(encode_config(
                node_secret.share_invitation_public_key(),
                URL_SAFE_NO_PAD,
            )),
            ..ShareEmailConfig::default()
        };
        let links = Arc::new(crate::delivery_link::test_support::StubLinks::default());
        let runtime = PolicyV3Runtime::new(db.clone(), node_did.clone(), node_secret)
            .with_credential_issuer(issuer)
            .with_delivery(&delivery_config, links.clone())?;
        let admission = validate_credential_admission_v3(
            &requirement,
            &credential,
            &presentation,
            &policy,
            &ClaimPresentationContext {
                challenge_id,
                nonce,
                policy_cid: presentation["policyCid"].as_str().unwrap(),
                owner_did: policy["ownerDid"].as_str().unwrap(),
                recipient_did: holder_did.as_str(),
                authenticated_account_owner: Some(&account_owner_did),
                now,
            },
            &runtime,
            presentation["requestedCapabilities"].as_array().unwrap(),
        )
        .map_err(|(_, error)| anyhow::anyhow!(error))?;
        assert_eq!(admission.claim_jti, "credential-tc-470");
        assert_eq!(
            admission.credential_space_owner_did.as_deref(),
            Some(account_owner_did.as_str())
        );

        let binding_material =
            json!({"enforcerDid": enforcer_did, "nodeAudience": runtime.node_did});
        let mut binding = json!({
            "schema": ATTESTED_ENFORCER_V2_SCHEMA,
            "enforcerDid": enforcer_did,
            "nodeAudience": runtime.node_did,
            "attestationBindingDigestHex": hex::encode(Sha256::digest(canonical_json_value(&binding_material))),
            "issuedAt": format_time(now),
            "expiresAt": format_time(now + Duration::seconds(60))
        });
        let mut binding_preimage = b"xyz.tinycloud.policy/AttestedEnforcerBinding/v2\0".to_vec();
        binding_preimage.extend_from_slice(&canonical_json_value(&binding));
        binding["signature"] = json!({
            "suite": "Ed25519",
            "signerDid": runtime.node_did,
            "value": encode_config(runtime.signer.node_keypair().sign(&Sha256::digest(binding_preimage)).unwrap(), URL_SAFE_NO_PAD)
        });
        validate_attested_enforcer_binding(
            &binding,
            enforcer_did.as_str(),
            runtime.node_did.as_str(),
            now + Duration::seconds(60),
            now,
        )
        .map_err(|(_, error)| anyhow::anyhow!(error))?;

        // Build the real sibling roots. Their authority is owner-signed, the
        // enforcement audience is deliberately distinct from Node, and the
        // ordinary attenuation is the same native TinyCloud KV resource that
        // the final `/invoke` reads.
        let projections =
            registration_projections(&policy).map_err(|(_, error)| anyhow::anyhow!(error))?;
        let owner_jwk = JWK::from(Params::OKP(OctetParams {
            curve: "Ed25519".to_owned(),
            public_key: Base64urlUInt(owner_key.public().to_bytes().to_vec()),
            private_key: Some(Base64urlUInt(owner_key.secret().as_ref().to_vec())),
        }));
        let owner_vm = format!("{owner_did}#{}", owner_did.trim_start_matches("did:key:"));
        let policy_digest =
            policy_digest_hex(&policy).map_err(|(_, error)| anyhow::anyhow!(error))?;
        let common_facts = json!({
            "ownerDid": owner_did,
            "policyId": policy["policyId"],
            "policyDigestHex": policy_digest,
            "policyCid": policy_cid,
            "contentSourceDigestHex": projections.content_source_digest_hex,
            "capabilityCeilingHashHex": projections.capability_ceiling_hash_hex,
            "nativeProjectionHashHex": projections.native_projection_hash_hex,
            "nodeAudience": runtime.node_did,
        });
        let root_authorization =
            |audience: &str, role: &str, mode: &str, enforcer: Option<&str>| {
                let mut facts = common_facts.as_object().unwrap().clone();
                facts.insert("role".into(), json!(role));
                facts.insert("mode".into(), json!(mode));
                if let Some(enforcer) = enforcer {
                    facts.insert("enforcerDid".into(), json!(enforcer));
                }
                let header = json!({
                    "alg": "EdDSA",
                    "jwk": {
                        "alg": "EdDSA",
                        "crv": "Ed25519",
                        "kty": "OKP",
                        "x": encode_config(owner_key.public().to_bytes(), URL_SAFE_NO_PAD),
                    },
                    "typ": "JWT",
                    "ucv": "0.10.0",
                });
                let payload = json!({
                    "att": projections.attenuation.clone(),
                    "aud": audience,
                    "exp": expires.unix_timestamp(),
                    "fct": [Value::Object(facts)],
                    "iss": owner_vm.clone(),
                    "nbf": issued.unix_timestamp(),
                    "nnc": format!("tc-470-{role}"),
                    "prf": [],
                });
                let protected = encode_config(canonical_json_value(&header), URL_SAFE_NO_PAD);
                let payload = encode_config(canonical_json_value(&payload), URL_SAFE_NO_PAD);
                let signing_input = format!("{protected}.{payload}");
                format!(
                    "{signing_input}.{}",
                    encode_config(owner_key.sign(signing_input.as_bytes()), URL_SAFE_NO_PAD)
                )
            };
        let policy_root_authorization = root_authorization(
            &format!("did:tinycloud:policy:{policy_digest}"),
            "policy-authority",
            "policy-source",
            None,
        );
        let enforcement_root_authorization = root_authorization(
            &enforcer_did,
            "policy-enforcement",
            "conditional-mint",
            Some(&enforcer_did),
        );

        use rocket::{http::ContentType, local::asynchronous::Client};
        use std::sync::Arc;
        use tinycloud_auth::{
            authorization::{make_invocation, InvocationOptions},
            cacaos::{
                siwe::{Message, Version},
                siwe_cacao::{Header as SiweHeader, Signature as SiweSignature, SiweCacao},
            },
            siwe_recap::{Ability as RecapAbility, Capability as RecapCapability},
            ucan_capabilities_object::Capabilities,
        };
        use tinycloud_core::{
            database_artifacts::SeaOrmDatabaseArtifactRepository,
            encryption::ColumnEncryption,
            encryption_network::{EncryptionService, LocalOneOfOneBackend},
            sql::SqlService,
            storage::{either::Either, StorageConfig as _},
        };

        let storage_dir = tempfile::TempDir::new()?;
        let storage = crate::storage::file_system::FileSystemConfig::new(storage_dir.path())
            .open()
            .await?;
        let tinycloud = crate::TinyCloud::new(
            db.clone().into(),
            Either::B(storage),
            StaticSecret::new(vec![0; 32]).map_err(|_| anyhow::anyhow!("invalid secret"))?,
        )
        .await?;
        let sql_dir = tempfile::TempDir::new()?;
        let sql_path = sql_dir.path().to_string_lossy().to_string();
        let sql_service = SqlService::new(
            sql_path,
            u64::MAX,
            Arc::new(SeaOrmDatabaseArtifactRepository::new(db.clone())),
        );
        let encryption_backend = Arc::new(LocalOneOfOneBackend::new(ColumnEncryption::new(
            runtime
                .signer
                .derive_key(b"tinycloud/encryption/network-seal"),
        )));
        let encryption = EncryptionService::new_with_node_keypair(
            db.clone(),
            runtime.signer.node_keypair(),
            encryption_backend,
        );
        let rocket = rocket::build()
            .mount(
                "/",
                rocket::routes![
                    register_policy,
                    issue_enforcer_binding,
                    authorize_delivery,
                    challenge,
                    mint,
                    crate::routes::delegate,
                    crate::routes::invoke,
                    crate::routes::revoke,
                    crate::routes::create_signed_kv_url,
                    crate::routes::signed_kv_get,
                    crate::routes::hooks::create_hook_ticket
                ],
            )
            .attach(crate::tracing::TracingFairing::for_test(
                &crate::config::Config::default().log.tracing,
            ))
            .manage(tinycloud)
            .manage(runtime.clone())
            .manage(sql_service)
            .manage(crate::config::Config::default())
            .manage(crate::quota::QuotaCache::new(None, None))
            .manage(crate::invocation_replay::InvocationReplayCache::new(
                db.clone(),
            ))
            .manage(crate::hooks::HookRuntime::new(
                crate::config::HooksConfig::default(),
                [31; 32],
            ))
            .manage(crate::BlockStage::from(
                crate::config::StagingStorage::Memory,
            ))
            .manage(encryption)
            .manage(crate::signed_urls::SignedUrlRuntime::new([33; 32]));
        // `crate::routes::invoke` takes the DuckDB service state under the
        // `duckdb` feature, as `lib.rs` manages it.
        #[cfg(feature = "duckdb")]
        let duckdb_dir = tempfile::TempDir::new()?;
        #[cfg(feature = "duckdb")]
        let rocket = rocket.manage(tinycloud_core::duckdb::DuckDbService::new(
            duckdb_dir.path().to_string_lossy().to_string(),
            u64::MAX,
            300,
            "256MB".into(),
            Arc::new(SeaOrmDatabaseArtifactRepository::new(db.clone())),
        ));
        let client = Client::tracked(rocket).await?;

        // The sender independently hosts and writes the sender-owned content
        // space through the ordinary graph. The recipient account proof below
        // never carries authority for this resource.
        // The content space's owner hosts and seeds it through the ordinary
        // graph: the policy owner itself, or a victim when the content is foreign.
        let content_owner_key = if policy_owner != PolicyOwner::SpaceOwner {
            &victim_key
        } else {
            &owner_key
        };
        let content_owner_jwk = JWK::from(Params::OKP(OctetParams {
            curve: "Ed25519".to_owned(),
            public_key: Base64urlUInt(content_owner_key.public().to_bytes().to_vec()),
            private_key: Some(Base64urlUInt(content_owner_key.secret().as_ref().to_vec())),
        }));
        let content_owner_vm = format!(
            "{content_owner_did}#{}",
            content_owner_did.trim_start_matches("did:key:")
        );
        let mut sender_capabilities = Capabilities::<Value>::new();
        sender_capabilities.with_action(
            content_space
                .clone()
                .to_resource("space".parse()?, None, None, None)
                .as_uri(),
            "tinycloud.space/host".parse::<RecapAbility>()?,
            [std::collections::BTreeMap::<String, Value>::new()],
        );
        sender_capabilities.with_action(
            content_resource.as_uri(),
            "tinycloud.kv/put".parse::<RecapAbility>()?,
            [std::collections::BTreeMap::<String, Value>::new()],
        );
        sender_capabilities.with_action(
            content_resource.as_uri(),
            "tinycloud.kv/get".parse::<RecapAbility>()?,
            [std::collections::BTreeMap::<String, Value>::new()],
        );
        let sender_authorization = TinyCloudDelegation::Ucan(Box::new(
            Payload {
                issuer: content_owner_vm.parse()?,
                audience: holder_did.parse()?,
                not_before: Some(NumericDate::try_from_seconds(
                    issued.unix_timestamp() as f64
                )?),
                expiration: NumericDate::try_from_seconds(expires.unix_timestamp() as f64)?,
                nonce: Some("tc470-sender-content".into()),
                facts: Some(vec![]),
                proof: vec![],
                attenuation: sender_capabilities.clone(),
            }
            .sign(Algorithm::EdDSA, &content_owner_jwk)?,
        ))
        .encode()?;
        let sender_response = client
            .post("/delegate")
            .header(rocket::http::Header::new(
                "Authorization",
                sender_authorization,
            ))
            .boxed_dispatch()
            .await;
        let sender_status = sender_response.status();
        let sender_body = sender_response.into_string().await.unwrap_or_default();
        assert_eq!(sender_status, Status::Ok, "sender /delegate: {sender_body}");
        let sender_cid = serde_json::from_str::<Value>(&sender_body)?["cid"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing sender delegation cid"))?
            .parse()?;

        // A second holder with the same authority: two invokers for the
        // limit that is kept per invoker.
        let second_holder_key = tinycloud_core::libp2p::identity::ed25519::Keypair::generate();
        let second_holder_did = did(&second_holder_key);
        let second_holder_jwk = JWK::from(Params::OKP(OctetParams {
            curve: "Ed25519".to_owned(),
            public_key: Base64urlUInt(second_holder_key.public().to_bytes().to_vec()),
            private_key: Some(Base64urlUInt(second_holder_key.secret().as_ref().to_vec())),
        }));
        let second_sender_response = client
            .post("/delegate")
            .header(rocket::http::Header::new(
                "Authorization",
                TinyCloudDelegation::Ucan(Box::new(
                    Payload {
                        issuer: content_owner_vm.parse()?,
                        audience: second_holder_did.parse()?,
                        not_before: Some(NumericDate::try_from_seconds(
                            issued.unix_timestamp() as f64
                        )?),
                        expiration: NumericDate::try_from_seconds(expires.unix_timestamp() as f64)?,
                        nonce: Some("slice5-second-sender-content".into()),
                        facts: Some(vec![]),
                        proof: vec![],
                        attenuation: sender_capabilities,
                    }
                    .sign(Algorithm::EdDSA, &content_owner_jwk)?,
                ))
                .encode()?,
            ))
            .boxed_dispatch()
            .await;
        let second_sender_status = second_sender_response.status();
        let second_sender_body = second_sender_response
            .into_string()
            .await
            .unwrap_or_default();
        assert_eq!(
            second_sender_status,
            Status::Ok,
            "second sender /delegate: {second_sender_body}"
        );
        let second_sender_cid: tinycloud_auth::ipld_core::cid::Cid =
            serde_json::from_str::<Value>(&second_sender_body)?["cid"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing second sender delegation cid"))?
                .parse()?;

        // A session the space owner delegated to may own a policy over what
        // that delegation covers, as the Share and CLI owners do.
        let owner_delegation_cid = if policy_owner == PolicyOwner::DelegatedSession {
            let mut owner_capabilities = Capabilities::<Value>::new();
            for ability in ["tinycloud.kv/get", "tinycloud.kv/metadata"] {
                owner_capabilities.with_action(
                    content_resource.as_uri(),
                    ability.parse::<RecapAbility>()?,
                    [std::collections::BTreeMap::<String, Value>::new()],
                );
            }
            owner_capabilities.with_action(
                encryption_resource.parse()?,
                "tinycloud.encryption/decrypt".parse::<RecapAbility>()?,
                [std::collections::BTreeMap::<String, Value>::new()],
            );
            let authorization = TinyCloudDelegation::Ucan(Box::new(
                Payload {
                    issuer: content_owner_vm.parse()?,
                    audience: owner_did.parse()?,
                    not_before: Some(NumericDate::try_from_seconds(
                        issued.unix_timestamp() as f64
                    )?),
                    expiration: NumericDate::try_from_seconds(expires.unix_timestamp() as f64)?,
                    nonce: Some("tc597-owner-session".into()),
                    facts: Some(vec![]),
                    proof: vec![],
                    attenuation: owner_capabilities,
                }
                .sign(Algorithm::EdDSA, &content_owner_jwk)?,
            ))
            .encode()?;
            let response = client
                .post("/delegate")
                .header(rocket::http::Header::new("Authorization", authorization))
                .boxed_dispatch()
                .await;
            let status = response.status();
            let body = response.into_string().await.unwrap_or_default();
            assert_eq!(status, Status::Ok, "owner session /delegate: {body}");
            Some(
                serde_json::from_str::<Value>(&body)?["cid"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing owner delegation cid"))?
                    .to_owned(),
            )
        } else {
            None
        };

        // Import the recipient's existing SDK account-session CACAO through
        // the real ordinary `/delegate` route. Its only signed authority is
        // the exact durable credential namespace used by the Web SDK.
        let mut recap = RecapCapability::<Value>::new();
        let credential_namespace =
            credentials_space
                .clone()
                .to_resource("kv".parse()?, Some("v1/".parse()?), None, None);
        for ability in ["tinycloud.kv/get", "tinycloud.kv/put"] {
            recap.with_action(
                credential_namespace.as_uri(),
                ability.parse::<RecapAbility>()?,
                [std::collections::BTreeMap::<String, Value>::new()],
            );
        }
        let account_message = recap.build_message(Message {
            scheme: Some("https".parse()?),
            domain: "tc470.test".parse()?,
            address: account_address,
            statement: None,
            uri: holder_did.parse()?,
            version: Version::V1,
            chain_id: 1,
            nonce: "tc470-account-session".into(),
            issued_at: issued.into(),
            expiration_time: Some(expires.into()),
            not_before: None,
            request_id: None,
            resources: vec![],
        })?;
        let (account_signature, recovery_id) =
            account_key.sign_prehash_recoverable(&account_message.eip191_hash()?)?;
        let mut account_signature_bytes = [0_u8; 65];
        account_signature_bytes[..64].copy_from_slice(account_signature.to_bytes().as_ref());
        account_signature_bytes[64] = u8::from(recovery_id) + 27;
        let account_authorization = TinyCloudDelegation::Cacao(Box::new(SiweCacao::new(
            account_message.into(),
            SiweSignature::from(account_signature_bytes),
            SiweHeader,
        )))
        .encode()?;
        let account_response = client
            .post("/delegate")
            .header(rocket::http::Header::new(
                "Authorization",
                account_authorization,
            ))
            .boxed_dispatch()
            .await;
        let account_status = account_response.status();
        let account_body = account_response.into_string().await.unwrap_or_default();
        assert_eq!(
            account_status,
            Status::Ok,
            "account /delegate: {account_body}"
        );
        let account_cid: tinycloud_auth::ipld_core::cid::Cid =
            serde_json::from_str::<Value>(&account_body)?["cid"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing account delegation cid"))?
                .parse()?;
        let (_, stored_account) = client
            .rocket()
            .state::<crate::TinyCloud>()
            .unwrap()
            .load_signed_delegation(account_cid)
            .await
            .map_err(anyhow::Error::msg)?
            .ok_or_else(|| anyhow::anyhow!("missing stored account authorization"))?;
        assert!(matches!(
            stored_account.0.delegation,
            TinyCloudDelegation::Cacao(_)
        ));
        space::ActiveModel {
            id: Set(SpaceIdWrap(credentials_space.clone())),
        }
        .insert(&client.rocket().state::<PolicyV3Runtime>().unwrap().conn)
        .await?;

        // Seed a real object via the ordinary data plane so the final read
        // proves authorization and content access rather than only admission.
        let mut holder_jwk = JWK::from(Params::OKP(OctetParams {
            curve: "Ed25519".to_owned(),
            public_key: Base64urlUInt(holder_key.public().to_bytes().to_vec()),
            private_key: Some(Base64urlUInt(holder_key.secret().as_ref().to_vec())),
        }));
        holder_jwk.algorithm = Some(Algorithm::EdDSA);
        let holder_vm = format!("{holder_did}#{}", holder_did.trim_start_matches("did:key:"));
        let seed = make_invocation(
            [(
                content_resource.clone(),
                ["tinycloud.kv/put".parse::<RecapAbility>()?],
            )],
            &sender_cid,
            &holder_jwk,
            &holder_vm,
            (OffsetDateTime::now_utc() + Duration::seconds(45)).unix_timestamp() as f64,
            InvocationOptions {
                nonce: Some("tc470-seed-content".into()),
                ..InvocationOptions::default()
            },
        )?;
        let seed_response = client
            .post("/invoke")
            .header(rocket::http::Header::new("Authorization", seed.encode()?))
            .header(ContentType::Plain)
            .body("tc-470-real-content")
            .boxed_dispatch()
            .await;
        assert_eq!(seed_response.status(), Status::Ok);

        let binding_response = client
            .post("/policy/v3/enforcer-bindings")
            .header(ContentType::JSON)
            .body(
                json!({
                    "rootExpiresAt": format_time(expires),
                    "enforcerDid": enforcer_did,
                })
                .to_string(),
            )
            .boxed_dispatch()
            .await;
        assert_eq!(binding_response.status(), Status::Ok);
        let live_binding: Value = binding_response.into_json().await.unwrap();
        let telemetry = tinycloud_core::request_telemetry::RequestContext::new(
            uuid::Uuid::new_v4(),
            std::sync::Arc::new(tinycloud_core::telemetry::Pseudonymizer::new(
                &StaticSecret::new(vec![29; 32]).unwrap(),
            )),
        );
        let registration = json!({
            "policyCid": policy_cid,
            "policy": policy,
            "policyRoot": policy_root_authorization,
            "enforcementRoot": enforcement_root_authorization,
            "contentSourceDigestHex": projections.content_source_digest_hex,
            "nativeProjectionHashHex": projections.native_projection_hash_hex,
            "attestedEnforcerBinding": live_binding,
        });
        let (register_status, register_body) = if policy_owner == PolicyOwner::Unauthorized {
            let register_response = tinycloud_core::request_telemetry::scope(
                telemetry.clone(),
                client
                    .post("/policy/v3/policies")
                    .header(ContentType::JSON)
                    .body(registration.to_string())
                    .boxed_dispatch(),
            )
            .await;
            (
                register_response.status(),
                register_response.into_string().await.unwrap_or_default(),
            )
        } else {
            // TC-2242: this policy has no `encryptionKeyPath`, a shape the
            // route refuses for a new registration. What follows is about a
            // registration that is already stored, so it is stored as one.
            // Boxed: this test's future is already near the test thread's stack.
            let stored = tinycloud_core::request_telemetry::scope(
                telemetry.clone(),
                Box::pin(super::test_harness::Harness::store_registration_on(
                    &client,
                    registration,
                )),
            )
            .await?;
            (Status::Ok, serde_json::to_string(&stored)?)
        };
        if policy_owner == PolicyOwner::Unauthorized {
            assert_eq!(
                register_status,
                Status::Forbidden,
                "register: {register_body}"
            );
            assert_eq!(register_body, "policy-owner-not-authorized");
            assert!(telemetry.hashes().account_hash.is_none());
            assert!(telemetry.hashes().space_hash.is_none());
            let conn = &client.rocket().state::<PolicyV3Runtime>().unwrap().conn;
            assert!(
                policy_v3_registration::Entity::find_by_id(policy_cid.clone())
                    .one(conn)
                    .await?
                    .is_none()
            );
            assert!(policy_v3_root::Entity::find().one(conn).await?.is_none());
            return Ok(());
        }
        assert_eq!(register_status, Status::Ok, "register: {register_body}");
        let expected_identity = tinycloud_core::request_telemetry::RequestContext::new(
            uuid::Uuid::new_v4(),
            std::sync::Arc::new(tinycloud_core::telemetry::Pseudonymizer::new(
                &StaticSecret::new(vec![29; 32]).unwrap(),
            )),
        );
        expected_identity.observe_space(&content_space);
        assert_eq!(telemetry.hashes(), expected_identity.hashes());
        let registered: Value = serde_json::from_str(&register_body)?;

        // Exercise the exact SDK/Rust seam used before email delivery accepts
        // an email: owner-signed envelope -> sealed `/s/<cid>#k=<key>` link
        // -> real ordinary invocation -> Node-signed delivery admission.
        let mut delivery_envelope = json!({
            "version": 3,
            "shareId": "share-tc-470",
            "recipientMatcher": {"kind":"exactEmail","value":"alice@example.test"},
            "deliveryEmail": "alice@example.test",
            "actions": ["read"],
            "resource": {"kind":"exact","path":"shares/tc-470/document.txt"},
            "target": {"origin":"https://node.example","nodeAudience":node_did,"spaceId":content_space.to_string()},
            "policy": policy,
            "policyCid": policy_cid,
            "policyRoot": {"cid":registered["policyRootCid"],"authorization":policy_root_authorization,"role":"policy-authority"},
            "enforcementRoot": {"cid":registered["enforcementRootCid"],"authorization":enforcement_root_authorization,"role":"policy-enforcement"},
            "attestedEnforcerBinding": live_binding,
            "contentSource": content_source,
            "contentSourceDigestHex": projections.content_source_digest_hex,
            "encryptionNetwork": encryption_resource,
            "expiry": format_time(expires),
            "display": {"filename":"document.txt"},
            "encrypted": true,
            "metadata": {"filename":"document.txt","mediaType":"text/plain","byteLength":19}
        });
        let mut envelope_preimage = b"xyz.tinycloud.share/envelope/v3\0".to_vec();
        envelope_preimage.extend_from_slice(&canonical_json_value(&delivery_envelope));
        delivery_envelope["signature"] = json!({
            "algorithm":"Ed25519",
            "signerDid":owner_did,
            "value":encode_config(owner_key.sign(&Sha256::digest(envelope_preimage)), URL_SAFE_NO_PAD),
        });
        let envelope_for_domain = delivery_envelope.clone();
        let link_expires = crate::delivery_link::test_support::millis(expires);
        let built_link = crate::delivery_link::test_support::build(
            &canonical_json_value(&delivery_envelope),
            &owner_key,
            &link_expires,
        );
        links.put(crate::delivery_link::test_support::LINK_ID, &built_link);
        let envelope_key =
            crate::delivery_link::test_support::b64(&crate::delivery_link::test_support::TEST_KEY);
        let mut delivery_request = DeliveryAuthorizationRequest {
            share_url: built_link.href.clone(),
            recipient_email: "alice@example.test".into(),
            document_name: "document.txt".into(),
            jti: encode_config([8_u8; 16], URL_SAFE_NO_PAD),
            expires_at: crate::delivery_link::test_support::millis(
                OffsetDateTime::now_utc() + Duration::minutes(4),
            ),
            request_body_digest: String::new(),
        };
        delivery_request.request_body_digest = delivery_request_digest(&delivery_request)
            .map_err(|_| anyhow::anyhow!("delivery request digest"))?;
        let delivery_jwk = JWK::from(Params::OKP(OctetParams {
            curve: "Ed25519".to_owned(),
            public_key: Base64urlUInt(holder_key.public().to_bytes().to_vec()),
            private_key: Some(Base64urlUInt(holder_key.secret().as_ref().to_vec())),
        }));
        let delivery_invocation = make_invocation(
            [(
                content_resource.clone(),
                ["tinycloud.kv/get".parse::<RecapAbility>()?],
            )],
            &sender_cid,
            &delivery_jwk,
            &format!("{holder_did}#{}", holder_did.trim_start_matches("did:key:")),
            (OffsetDateTime::now_utc() + Duration::seconds(45)).unix_timestamp() as f64,
            InvocationOptions {
                nonce: Some("tc498-delivery-intent".into()),
                ..InvocationOptions::default()
            },
        )?;
        let delivery_authorization = delivery_invocation.encode()?;
        let delivery_response = client
            .post("/policy/v3/deliveries/authorize")
            .header(ContentType::JSON)
            .header(rocket::http::Header::new(
                "Authorization",
                delivery_authorization.clone(),
            ))
            .body(serde_json::to_string(&delivery_request)?)
            .boxed_dispatch()
            .await;
        let delivery_status = delivery_response.status();
        let delivery_body = delivery_response.into_string().await.unwrap_or_default();
        assert_eq!(
            delivery_status,
            Status::Ok,
            "delivery authorization: {delivery_body}"
        );
        let delivery_receipt: Value = serde_json::from_str(&delivery_body)?;
        assert_eq!(
            delivery_receipt["admission"]["recipient"],
            "alice@example.test"
        );
        assert_eq!(
            delivery_receipt["admission"]["returnLink"],
            delivery_request.share_url
        );
        // `envelopeRef` is the link's `c`, in the admission and in the
        // invitation request the sender forwards.
        let link_cid = delivery_request.share_url.rsplit("&c=").next().unwrap();
        assert_eq!(delivery_receipt["admission"]["envelopeRef"], link_cid);
        assert_eq!(delivery_receipt["request"]["envelopeRef"], link_cid);
        assert_eq!(
            delivery_receipt["admission"]["audience"],
            "https://witness.credentials.org"
        );

        // Model the cross-service partial failure where Node authorized the
        // delivery but the OpenCredentials response was lost. The SDK retries
        // with the same idempotency-derived JTI and must recover the identical
        // signed receipt so it can safely retry credential invitation creation.
        let delivery_retry = client
            .post("/policy/v3/deliveries/authorize")
            .header(ContentType::JSON)
            .header(rocket::http::Header::new(
                "Authorization",
                delivery_authorization.clone(),
            ))
            .body(serde_json::to_string(&delivery_request)?)
            .boxed_dispatch()
            .await;
        let delivery_retry_status = delivery_retry.status();
        let delivery_retry_body = delivery_retry.into_string().await.unwrap_or_default();
        assert_eq!(
            delivery_retry_status,
            Status::Ok,
            "delivery authorization retry: {delivery_retry_body}"
        );
        assert_eq!(delivery_retry_body, delivery_body);
        let delivery_retry_receipt: Value = serde_json::from_str(&delivery_retry_body)?;
        assert_eq!(delivery_retry_receipt, delivery_receipt);

        let persisted_replay =
            share_invitation_authorization_jti::Entity::find_by_id(delivery_request.jti.clone())
                .one(&client.rocket().state::<PolicyV3Runtime>().unwrap().conn)
                .await?
                .ok_or_else(|| anyhow::anyhow!("missing delivery replay record"))?;
        assert_eq!(
            persisted_replay.binding_json["requestBodyDigest"],
            delivery_request.request_body_digest
        );
        assert_eq!(persisted_replay.binding_json["senderKeyDid"], holder_did);
        // `shareCid` in the stored binding is the link's `c`.
        assert_eq!(
            persisted_replay.binding_json["shareCid"],
            delivery_request.share_url.rsplit("&c=").next().unwrap()
        );
        let persisted_binding = persisted_replay.binding_json.to_string();
        assert!(!persisted_binding.contains("alice@example.test"));
        assert!(!persisted_binding.contains(&envelope_key));

        // Reusing the same JTI for a different signed body is a conflict, not
        // a second authorization. This is checked before envelope projection
        // so recipient/resource/link rebinding cannot change the error class.
        let mut rebound_request: DeliveryAuthorizationRequest =
            serde_json::from_value(serde_json::to_value(&delivery_request)?)?;
        rebound_request.expires_at = crate::delivery_link::test_support::millis(
            parse_time(&delivery_request.expires_at)? - Duration::seconds(1),
        );
        rebound_request.request_body_digest = delivery_request_digest(&rebound_request)
            .map_err(|_| anyhow::anyhow!("rebound delivery request digest"))?;
        let rebound_response = client
            .post("/policy/v3/deliveries/authorize")
            .header(ContentType::JSON)
            .header(rocket::http::Header::new(
                "Authorization",
                delivery_authorization,
            ))
            .body(serde_json::to_string(&rebound_request)?)
            .boxed_dispatch()
            .await;
        assert_eq!(rebound_response.status(), Status::Conflict);

        // A domain envelope may be emailed only at the policy owner's request.
        // The owner's delegate can read the file but cannot use the Node to
        // email the link to other mailboxes at the domain.
        let mut domain_envelope = envelope_for_domain;
        let unsigned_domain = domain_envelope.as_object_mut().unwrap();
        unsigned_domain.remove("signature");
        unsigned_domain.remove("deliveryEmail");
        domain_envelope["recipientMatcher"] = json!({"kind":"emailDomain","value":"example.test"});
        let mut domain_preimage = b"xyz.tinycloud.share/envelope/v3\0".to_vec();
        domain_preimage.extend_from_slice(&canonical_json_value(&domain_envelope));
        domain_envelope["signature"] = json!({
            "algorithm":"Ed25519",
            "signerDid":owner_did,
            "value":encode_config(owner_key.sign(&Sha256::digest(domain_preimage)), URL_SAFE_NO_PAD),
        });
        let domain_built = crate::delivery_link::test_support::build(
            &canonical_json_value(&domain_envelope),
            &owner_key,
            &link_expires,
        );
        let domain_link_id = "22222222222222222222222222";
        links.put(domain_link_id, &domain_built);
        let mut domain_request = DeliveryAuthorizationRequest {
            share_url: domain_built
                .href
                .replace(crate::delivery_link::test_support::LINK_ID, domain_link_id),
            recipient_email: "bob@example.test".into(),
            document_name: "document.txt".into(),
            jti: encode_config([9_u8; 16], URL_SAFE_NO_PAD),
            expires_at: crate::delivery_link::test_support::millis(
                OffsetDateTime::now_utc() + Duration::minutes(4),
            ),
            request_body_digest: String::new(),
        };
        domain_request.request_body_digest = delivery_request_digest(&domain_request)
            .map_err(|_| anyhow::anyhow!("domain delivery request digest"))?;
        let domain_delivery = make_invocation(
            [(
                content_resource.clone(),
                ["tinycloud.kv/get".parse::<RecapAbility>()?],
            )],
            &sender_cid,
            &delivery_jwk,
            &format!("{holder_did}#{}", holder_did.trim_start_matches("did:key:")),
            (OffsetDateTime::now_utc() + Duration::seconds(45)).unix_timestamp() as f64,
            InvocationOptions {
                nonce: Some("tc530-domain-delivery-from-delegate".into()),
                ..InvocationOptions::default()
            },
        )?;
        let domain_response = client
            .post("/policy/v3/deliveries/authorize")
            .header(ContentType::JSON)
            .header(rocket::http::Header::new(
                "Authorization",
                domain_delivery.encode()?,
            ))
            .body(serde_json::to_string(&domain_request)?)
            .boxed_dispatch()
            .await;
        assert_eq!(domain_response.status(), Status::Forbidden);

        // The node's error table, and the rule that neither the link nor its
        // key reaches a log line, a response body or a stored row. It runs as
        // a boxed future of its own so this test's stack frame stays small.
        let matrix_context = MatrixContext {
            client: &client,
            resource: &content_resource,
            sender_cid: &sender_cid,
            jwk: &delivery_jwk,
            holder_did: &holder_did,
            links: &links,
            owner_key: &owner_key,
            expires,
            link_expires: &link_expires,
            envelope: &delivery_envelope,
            success_request: &delivery_request,
            success_body: &delivery_body,
            log: &captured_log,
            second: Holder {
                cid: &second_sender_cid,
                jwk: &second_holder_jwk,
                did: &second_holder_did,
            },
        };
        Box::pin(delivery_error_matrix(matrix_context)).await?;
        // Each refusal logs the check that refused it, as a fixed reason.
        Box::pin(delivery_refusal_reasons(matrix_context)).await?;

        if std::env::var("TC498_EMIT_DELIVERY_RECEIPT").as_deref() == Ok("1") {
            let request = delivery_receipt["request"].clone();
            let mut proof_preimage = INVITATION_REQUEST_SCHEMA.as_bytes().to_vec();
            proof_preimage.push(0);
            proof_preimage.extend_from_slice(&canonical_json_value(&request));
            let proof = json!({
                "alg":"EdDSA",
                "kid":holder_did,
                "signature":encode_config(holder_key.sign(&Sha256::digest(proof_preimage)), URL_SAFE_NO_PAD),
            });
            let location_payload = format!(
                "{{\"version\":1,\"subject\":{},\"multiaddrs\":[\"/dns/node.example/tcp/443/tls/http\"],\"updated_at\":\"2026-08-22T00:00:00.000Z\",\"sequence\":1}}",
                serde_json::to_string(&owner_did)?
            );
            let location_record = json!({
                "version":1,
                "subject":owner_did,
                "multiaddrs":["/dns/node.example/tcp/443/tls/http"],
                "updated_at":"2026-08-22T00:00:00.000Z",
                "sequence":1,
                "signature":encode_config(owner_key.sign(location_payload.as_bytes()), URL_SAFE_NO_PAD),
            });
            println!(
                "TC498_DELIVERY_RECEIPT={}",
                json!({
                    "receipt": {
                        "request": request,
                        "admission": delivery_receipt["admission"],
                        "proof": proof,
                    },
                    "locationRecord": location_record,
                    "nodeOrigin": "https://node.example",
                    "nodeDid": node_did,
                })
            );
        }

        let challenge_response = client
            .post("/policy/v3/challenges")
            .header(ContentType::JSON)
            .body(
                json!({
                    "policyCid": policy_cid,
                    "recipientDid": holder_did,
                    "requestedCapabilities": requested,
                })
                .to_string(),
            )
            .boxed_dispatch()
            .await;
        assert_eq!(challenge_response.status(), Status::Ok);
        let challenge_value: Value = challenge_response.into_json().await.unwrap();
        let challenge_id = challenge_value["challengeId"].as_str().unwrap();
        let nonce = challenge_value["nonce"].as_str().unwrap();

        // Rebind the real issuer-signed SD-JWT presentation to the live
        // challenge. The complete requirement and credential remain local to
        // this one mint request.
        presentation["challengeId"] = json!(challenge_id);
        presentation["nonce"] = json!(nonce);
        presentation["jti"] = json!("presentation-tc-470-http");
        presentation["issuedAt"] = json!(format_time(OffsetDateTime::now_utc()));
        presentation["expiresAt"] = json!(format_time(
            OffsetDateTime::now_utc() + Duration::seconds(45)
        ));
        let mut unsigned_presentation = presentation.clone();
        unsigned_presentation
            .as_object_mut()
            .unwrap()
            .remove("signature");
        let mut presentation_preimage = CREDENTIAL_PRESENTATION_V3_DOMAIN.to_vec();
        presentation_preimage.extend_from_slice(&canonical_json_value(&unsigned_presentation));
        presentation["signature"]["value"] = json!(encode_config(
            holder_key.sign(&Sha256::digest(presentation_preimage)),
            URL_SAFE_NO_PAD
        ));
        let mint_response = client
            .post("/policy/v3/delegations")
            .header(ContentType::JSON)
            .body(
                json!({
                    "policyCid": policy_cid,
                    "challengeId": challenge_id,
                    "nonce": nonce,
                    "requirement": requirement,
                    "credential": credential,
                    "accountAuthorizationCid": account_cid.to_string(),
                    "credentialSpaceId": credentials_space.to_string(),
                    "presentation": presentation,
                })
                .to_string(),
            )
            .boxed_dispatch()
            .await;
        let mint_status = mint_response.status();
        let mint_body = mint_response.into_string().await.unwrap_or_default();
        assert_eq!(mint_status, Status::Ok, "mint: {mint_body}");
        let minted: Value = serde_json::from_str(&mint_body)?;
        let s0_authorization = minted["authorization"].as_str().unwrap();
        for segment in s0_authorization.split('.').take(2) {
            let bytes = decode_config(segment, URL_SAFE_NO_PAD)?;
            let value: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(bytes, canonical_json_value(&value));
        }
        let s0 =
            decode_delegation(s0_authorization).map_err(|(_, error)| anyhow::anyhow!(error))?;
        assert_eq!(fact(&s0.0.delegation, "credentialIdAuditDigestHex"), None);
        assert_eq!(
            fact(&s0.0.delegation, "presentationJtiAuditDigestHex"),
            None
        );

        // Holder redelegates S0 through the production `/delegate` route.
        // Preserve the authenticated facts, narrow depth/time, and use a
        // fresh reader key so `/invoke` must traverse the ordinary graph.
        let reader_jwk = JWK::generate_ed25519()?;
        let reader_did = tinycloud_auth::resolver::DID_METHODS
            .generate(&reader_jwk, "key")?
            .to_string();
        let mut child_facts = match &s0.0.delegation {
            TinyCloudDelegation::Ucan(ucan) => ucan.payload().facts.clone().unwrap(),
            TinyCloudDelegation::Cacao(_) => unreachable!(),
        };
        child_facts[0]["remainingRedelegationDepth"] = json!(7);
        let child_not_before = s0.0.not_before.unwrap() + Duration::milliseconds(1);
        let child_expiry = s0.0.expiry.unwrap() - Duration::seconds(1);
        let child = Payload {
            issuer: holder_vm.parse()?,
            audience: reader_did.parse()?,
            not_before: Some(NumericDate::try_from_seconds(
                child_not_before.unix_timestamp_nanos() as f64 / 1_000_000_000.0,
            )?),
            expiration: NumericDate::try_from_seconds(
                child_expiry.unix_timestamp_nanos() as f64 / 1_000_000_000.0,
            )?,
            nonce: Some("tc470-policy-child".into()),
            facts: Some(child_facts),
            proof: vec![s0.content_hash().to_cid(0x55)],
            attenuation: serde_json::from_value::<Capabilities<Value>>(
                attenuation_for_policy_capabilities(&requested)
                    .map_err(|(_, error)| anyhow::anyhow!(error))?,
            )?,
        }
        .sign(Algorithm::EdDSA, &holder_jwk)?;
        let child_authorization = TinyCloudDelegation::Ucan(Box::new(child)).encode()?;
        let child_response = client
            .post("/delegate")
            .header(rocket::http::Header::new(
                "Authorization",
                child_authorization,
            ))
            .boxed_dispatch()
            .await;
        let child_status = child_response.status();
        let child_body = child_response.into_string().await.unwrap_or_default();
        assert_eq!(
            child_status,
            Status::Ok,
            "policy child /delegate: {child_body}"
        );
        let child_cid = serde_json::from_str::<Value>(&child_body)?["cid"]
            .as_str()
            .unwrap()
            .parse()?;

        let mut reader_vm = reader_did.clone();
        reader_vm.push('#');
        reader_vm.push_str(reader_did.trim_start_matches("did:key:"));
        let invocation_now = OffsetDateTime::now_utc();
        let read = Payload {
            issuer: reader_vm.parse()?,
            audience: reader_did.parse()?,
            not_before: Some(NumericDate::try_from_seconds(
                invocation_now.unix_timestamp() as f64,
            )?),
            expiration: NumericDate::try_from_seconds(
                (invocation_now + Duration::seconds(30)).unix_timestamp() as f64,
            )?,
            nonce: Some("tc470-policy-read".into()),
            facts: Some(Vec::<Value>::new()),
            proof: vec![child_cid],
            attenuation: serde_json::from_value::<Capabilities<Value>>(
                attenuation_for_policy_capabilities(&requested)
                    .map_err(|(_, error)| anyhow::anyhow!(error))?,
            )?,
        }
        .sign(Algorithm::EdDSA, &reader_jwk)?;
        let read_response = client
            .post("/invoke")
            .header(rocket::http::Header::new("Authorization", read.encode()?))
            .boxed_dispatch()
            .await;
        let read_status = read_response.status();
        let read_body = read_response.into_bytes().await.unwrap_or_default();
        assert_eq!(read_status, Status::Ok, "read response: {read_body:?}");
        assert_eq!(read_body, b"tc-470-real-content");

        // TC-541: hooks requests pass the same Policy/v3 gate as `/invoke`.
        // Policies can only grant `kv` and `encryption` capabilities, so no
        // policy session can hold `tinycloud.hooks/*`: the reader's chain is
        // refused before the gate, and the content space's owner citing the
        // registered policy root — which the ordinary graph allows, the space
        // owner being root authority — is refused by the gate itself. The
        // space owner differs from the policy owner in the delegated-session
        // fixture, so the probe signs with the content owner's key.
        let hooks_resource = content_space.clone().to_resource(
            "hooks".parse()?,
            Some("kv/shares".parse()?),
            None,
            None,
        );
        let hooks_ticket = |authorization: String| {
            client
                .post("/hooks/tickets")
                .header(rocket::http::Header::new("Authorization", authorization))
                .header(ContentType::JSON)
                .body(
                    json!({"subscriptions":[{
                        "space": content_space.to_string(),
                        "service": "kv",
                        "pathPrefix": "shares",
                    }]})
                    .to_string(),
                )
                .boxed_dispatch()
        };
        let hooks_expiry = (OffsetDateTime::now_utc() + Duration::seconds(30)).unix_timestamp();
        let reader_hooks = make_invocation(
            [(
                hooks_resource.clone(),
                ["tinycloud.hooks/subscribe".parse::<RecapAbility>()?],
            )],
            &child_cid,
            &reader_jwk,
            &reader_vm,
            hooks_expiry as f64,
            InvocationOptions::default(),
        )?;
        let reader_response = hooks_ticket(reader_hooks.encode()?).await;
        assert_eq!(reader_response.status(), Status::Unauthorized);
        let policy_root: tinycloud_auth::ipld_core::cid::Cid = registered["policyRootCid"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing policy root cid"))?
            .parse()?;
        // Signed by the owner of `content_space` (root authority), which is
        // not the policy owner in the delegated-session fixture.
        let owner_hooks = make_invocation(
            [(
                hooks_resource,
                ["tinycloud.hooks/subscribe".parse::<RecapAbility>()?],
            )],
            &policy_root,
            &content_owner_jwk,
            &content_owner_vm,
            hooks_expiry as f64,
            InvocationOptions::default(),
        )?;
        let owner_response = hooks_ticket(owner_hooks.encode()?).await;
        assert_eq!(owner_response.status(), Status::Forbidden);
        assert_eq!(
            owner_response.into_string().await.unwrap_or_default(),
            "policy-root-cannot-authorize-invocation"
        );

        // The accountless v4 branch reuses the issuer credential and the
        // ordinary S0 mint, but deliberately has no account authorization or
        // credential-space input. The same receiver key spans credential,
        // challenge, presentation, delegation audience, and invocation.
        let v4_challenge_response = client
            .post("/policy/v3/challenges")
            .header(ContentType::JSON)
            .body(
                json!({
                    "policyCid": policy_cid,
                    "recipientDid": holder_did,
                    "requestedCapabilities": requested,
                })
                .to_string(),
            )
            .boxed_dispatch()
            .await;
        assert_eq!(v4_challenge_response.status(), Status::Ok);
        let v4_challenge: Value = v4_challenge_response.into_json().await.unwrap();
        let mut v4_presentation = presentation.clone();
        v4_presentation["schema"] = json!(CREDENTIAL_PRESENTATION_V4_SCHEMA);
        v4_presentation["jti"] = json!("presentation-tc-500-accountless-http");
        v4_presentation["challengeId"] = v4_challenge["challengeId"].clone();
        v4_presentation["nonce"] = v4_challenge["nonce"].clone();
        v4_presentation
            .as_object_mut()
            .unwrap()
            .remove("credentialSpaceOwnerDid");
        v4_presentation["issuedAt"] = json!(format_time(OffsetDateTime::now_utc()));
        v4_presentation["expiresAt"] = json!(format_time(
            OffsetDateTime::now_utc() + Duration::seconds(45)
        ));
        let mut unsigned_v4 = v4_presentation.clone();
        unsigned_v4.as_object_mut().unwrap().remove("signature");
        let mut v4_preimage = CREDENTIAL_PRESENTATION_V4_DOMAIN.to_vec();
        v4_preimage.extend_from_slice(&canonical_json_value(&unsigned_v4));
        v4_presentation["signature"]["value"] = json!(encode_config(
            holder_key.sign(&Sha256::digest(v4_preimage)),
            URL_SAFE_NO_PAD
        ));
        let v4_requested_expiry =
            format_time(OffsetDateTime::now_utc().replace_nanosecond(0)? + Duration::seconds(300));
        let v4_request_value = json!({
            "policyCid": policy_cid,
            "challengeId": v4_challenge["challengeId"],
            "nonce": v4_challenge["nonce"],
            "requirement": requirement,
            "credential": credential,
            "presentation": v4_presentation,
            "requestedExpiresAt": v4_requested_expiry,
        });
        for field in ["accountAuthorizationCid", "credentialSpaceId"] {
            let mut explicit_null = v4_request_value.clone();
            explicit_null[field] = Value::Null;
            let rejected = client
                .post("/policy/v3/delegations")
                .header(ContentType::JSON)
                .body(explicit_null.to_string())
                .boxed_dispatch()
                .await;
            assert_eq!(
                rejected.status(),
                Status::BadRequest,
                "accepted null {field}"
            );
        }
        let v4_request = v4_request_value.to_string();
        let v4_mint_response = client
            .post("/policy/v3/delegations")
            .header(ContentType::JSON)
            .body(v4_request.clone())
            .boxed_dispatch()
            .await;
        let v4_mint_status = v4_mint_response.status();
        let v4_mint_body = v4_mint_response.into_string().await.unwrap_or_default();
        assert_eq!(v4_mint_status, Status::Ok, "v4 mint: {v4_mint_body}");
        assert!(!v4_mint_body.contains(&account_owner_did));
        assert!(!v4_mint_body.contains("credentialSpaceOwnerDid"));
        let v4_minted: Value = serde_json::from_str(&v4_mint_body)?;
        let v4_authorization = v4_minted["authorization"].as_str().unwrap();
        let v4_s0 =
            decode_delegation(v4_authorization).map_err(|(_, error)| anyhow::anyhow!(error))?;
        assert_eq!(v4_s0.0.delegate, holder_did);
        // The receiver asked for five minutes instead of the legacy minute.
        assert_eq!(
            v4_s0.0.expiry.map(format_time).as_deref(),
            Some(v4_requested_expiry.as_str())
        );
        assert!(v4_s0.0.expiry.unwrap() - v4_s0.0.not_before.unwrap() > Duration::seconds(60));
        assert_eq!(
            fact(&v4_s0.0.delegation, "recipientDid"),
            Some(holder_did.as_str())
        );
        let expected_replay_key = presentation_replay_key(
            CREDENTIAL_PRESENTATION_V4_SCHEMA,
            &holder_did,
            "presentation-tc-500-accountless-http",
        );
        assert_eq!(
            fact(&v4_s0.0.delegation, "claimJti"),
            Some(expected_replay_key.as_str())
        );
        let expected_credential_id_audit =
            audit_identifier_digest_hex(CREDENTIAL_ID_AUDIT_V4_DOMAIN, "credential-tc-470");
        let expected_presentation_jti_audit = audit_identifier_digest_hex(
            PRESENTATION_JTI_AUDIT_V4_DOMAIN,
            "presentation-tc-500-accountless-http",
        );
        assert_eq!(
            fact(&v4_s0.0.delegation, "credentialIdAuditDigestHex"),
            Some(expected_credential_id_audit.as_str())
        );
        assert_eq!(
            fact(&v4_s0.0.delegation, "presentationJtiAuditDigestHex"),
            Some(expected_presentation_jti_audit.as_str())
        );
        let signed_v4_facts = match &v4_s0.0.delegation {
            TinyCloudDelegation::Ucan(ucan) => {
                serde_json::to_string(ucan.payload().facts.as_ref().unwrap())?
            }
            TinyCloudDelegation::Cacao(_) => unreachable!(),
        };
        assert!(!signed_v4_facts.contains("credential-tc-470"));
        assert!(!signed_v4_facts.contains("presentation-tc-500-accountless-http"));

        let v4_delegate_response = client
            .post("/delegate")
            .header(rocket::http::Header::new(
                "Authorization",
                v4_authorization.to_owned(),
            ))
            .boxed_dispatch()
            .await;
        let v4_delegate_status = v4_delegate_response.status();
        let v4_delegate_body = v4_delegate_response.into_string().await.unwrap_or_default();
        assert_eq!(
            v4_delegate_status,
            Status::Ok,
            "v4 ordinary /delegate: {v4_delegate_body}"
        );

        let v4_invocation_now = OffsetDateTime::now_utc();
        let v4_read = Payload {
            issuer: holder_vm.parse()?,
            audience: holder_did.parse()?,
            not_before: Some(NumericDate::try_from_seconds(
                v4_invocation_now.unix_timestamp() as f64,
            )?),
            expiration: NumericDate::try_from_seconds(
                (v4_invocation_now + Duration::seconds(30)).unix_timestamp() as f64,
            )?,
            nonce: Some("tc500-accountless-policy-read".into()),
            facts: Some(Vec::<Value>::new()),
            proof: vec![v4_s0.content_hash().to_cid(0x55)],
            attenuation: serde_json::from_value::<Capabilities<Value>>(
                attenuation_for_policy_capabilities(&requested)
                    .map_err(|(_, error)| anyhow::anyhow!(error))?,
            )?,
        }
        .sign(Algorithm::EdDSA, &holder_jwk)?;
        let v4_read_response = client
            .post("/invoke")
            .header(rocket::http::Header::new(
                "Authorization",
                v4_read.encode()?,
            ))
            .boxed_dispatch()
            .await;
        let v4_read_status = v4_read_response.status();
        let v4_read_body = v4_read_response.into_bytes().await.unwrap_or_default();
        assert_eq!(
            v4_read_status,
            Status::Ok,
            "v4 read response: {v4_read_body:?}"
        );
        assert_eq!(v4_read_body, b"tc-470-real-content");

        // Onward delegation from the long-lived session: holder -> reader A
        // -> reader B. Each hop is admitted against its immediate parent.
        let hop = |parent: &tinycloud_core::events::Delegation,
                   issuer_jwk: &JWK,
                   issuer_did: &str,
                   audience_did: &str,
                   nonce: &str|
         -> anyhow::Result<String> {
            let mut facts = match &parent.0.delegation {
                TinyCloudDelegation::Ucan(ucan) => ucan.payload().facts.clone().unwrap(),
                TinyCloudDelegation::Cacao(_) => unreachable!(),
            };
            let depth = facts[0]["remainingRedelegationDepth"].as_u64().unwrap();
            facts[0]["remainingRedelegationDepth"] = json!(depth - 1);
            let not_before = parent.0.not_before.unwrap() + Duration::milliseconds(1);
            let expiry = parent.0.expiry.unwrap() - Duration::seconds(1);
            let issuer_vm = format!("{issuer_did}#{}", issuer_did.trim_start_matches("did:key:"));
            let delegation = Payload {
                issuer: issuer_vm.parse()?,
                audience: audience_did.parse()?,
                not_before: Some(NumericDate::try_from_seconds(
                    not_before.unix_timestamp_nanos() as f64 / 1_000_000_000.0,
                )?),
                expiration: NumericDate::try_from_seconds(
                    expiry.unix_timestamp_nanos() as f64 / 1_000_000_000.0,
                )?,
                nonce: Some(nonce.into()),
                facts: Some(facts),
                proof: vec![parent.content_hash().to_cid(0x55)],
                attenuation: serde_json::from_value::<Capabilities<Value>>(
                    attenuation_for_policy_capabilities(&requested)
                        .map_err(|(_, error)| anyhow::anyhow!(error))?,
                )?,
            }
            .sign(Algorithm::EdDSA, issuer_jwk)?;
            Ok(TinyCloudDelegation::Ucan(Box::new(delegation)).encode()?)
        };
        let reader_a_jwk = JWK::generate_ed25519()?;
        let reader_a_did = tinycloud_auth::resolver::DID_METHODS
            .generate(&reader_a_jwk, "key")?
            .to_string();
        let reader_b_jwk = JWK::generate_ed25519()?;
        let reader_b_did = tinycloud_auth::resolver::DID_METHODS
            .generate(&reader_b_jwk, "key")?
            .to_string();
        let mut chain_tip = v4_s0;
        for (issuer_jwk, issuer_did, audience_did, nonce) in [
            (&holder_jwk, &holder_did, &reader_a_did, "tc529-child"),
            (
                &reader_a_jwk,
                &reader_a_did,
                &reader_b_did,
                "tc529-grandchild",
            ),
        ] {
            let authorization = hop(&chain_tip, issuer_jwk, issuer_did, audience_did, nonce)?;
            let response = client
                .post("/delegate")
                .header(rocket::http::Header::new(
                    "Authorization",
                    authorization.clone(),
                ))
                .boxed_dispatch()
                .await;
            let status = response.status();
            let body = response.into_string().await.unwrap_or_default();
            assert_eq!(status, Status::Ok, "{nonce} /delegate: {body}");
            chain_tip =
                decode_delegation(&authorization).map_err(|(_, error)| anyhow::anyhow!(error))?;
        }
        let grandchild_cid = chain_tip.content_hash().to_cid(0x55);
        let reader_b_vm = format!(
            "{reader_b_did}#{}",
            reader_b_did.trim_start_matches("did:key:")
        );
        let reader_b_invocation = |lifetime: i64, nonce: &str| -> anyhow::Result<String> {
            let now = OffsetDateTime::now_utc();
            Ok(Payload {
                issuer: reader_b_vm.parse()?,
                audience: reader_b_did.parse()?,
                not_before: Some(NumericDate::try_from_seconds(now.unix_timestamp() as f64)?),
                expiration: NumericDate::try_from_seconds(
                    (now + Duration::seconds(lifetime)).unix_timestamp() as f64,
                )?,
                nonce: Some(nonce.into()),
                facts: Some(Vec::<Value>::new()),
                proof: vec![grandchild_cid],
                attenuation: serde_json::from_value::<Capabilities<Value>>(
                    attenuation_for_policy_capabilities(&requested)
                        .map_err(|(_, error)| anyhow::anyhow!(error))?,
                )?,
            }
            .sign(Algorithm::EdDSA, &reader_b_jwk)?
            .encode()?)
        };
        let grandchild_read = client
            .post("/invoke")
            .header(rocket::http::Header::new(
                "Authorization",
                reader_b_invocation(30, "tc529-grandchild-read")?,
            ))
            .boxed_dispatch()
            .await;
        assert_eq!(grandchild_read.status(), Status::Ok);
        assert_eq!(
            grandchild_read.into_bytes().await.unwrap_or_default(),
            b"tc-470-real-content"
        );

        // /signed/kv runs the same policy gate as /invoke. A policy
        // invocation within the 60-second cap mints a working URL; a longer
        // one is refused by the gate even though the ordinary graph allows it.
        let signed_request = json!({
            "space": content_space.to_string(),
            "path": "shares/tc-470/document.txt",
        })
        .to_string();
        let signed = client
            .post("/signed/kv")
            .header(ContentType::JSON)
            .header(rocket::http::Header::new(
                "Authorization",
                reader_b_invocation(30, "tc529-grandchild-signed-url")?,
            ))
            .body(signed_request.clone())
            .boxed_dispatch()
            .await;
        let signed_status = signed.status();
        let signed_body = signed.into_string().await.unwrap_or_default();
        assert_eq!(signed_status, Status::Ok, "signed URL: {signed_body}");
        let signed_url = serde_json::from_str::<Value>(&signed_body)?["url"]
            .as_str()
            .unwrap()
            .to_owned();
        let signed_read = client.get(signed_url).boxed_dispatch().await;
        assert_eq!(signed_read.status(), Status::Ok);
        assert_eq!(
            signed_read.into_bytes().await.unwrap_or_default(),
            b"tc-470-real-content"
        );
        let long_signed = client
            .post("/signed/kv")
            .header(ContentType::JSON)
            .header(rocket::http::Header::new(
                "Authorization",
                reader_b_invocation(90, "tc529-grandchild-long-signed-url")?,
            ))
            .body(signed_request)
            .boxed_dispatch()
            .await;
        assert_eq!(long_signed.status(), Status::Forbidden);
        assert_eq!(
            long_signed.into_string().await.unwrap_or_default(),
            "policy-invocation-lifetime-too-long"
        );

        // A policy chain is never owner authority: reader B, which holds only
        // this chain, cannot publish a policy of its own over the content.
        assert_eq!(
            owner_holds_capabilities(
                &client.rocket().state::<PolicyV3Runtime>().unwrap().conn,
                &reader_b_did,
                &chain_tip.0.capabilities,
                OffsetDateTime::now_utc(),
            )
            .await
            .map_err(authorization_failure),
            Err((Status::Forbidden, "policy-owner-not-authorized".into()))
        );

        // A duplicate presentation remains a replay even while the roots are
        // otherwise live. Root revocation below is a separate denial reason.
        let replay = client
            .post("/policy/v3/delegations")
            .header(ContentType::JSON)
            .body(v4_request)
            .boxed_dispatch()
            .await;
        assert_eq!(replay.status(), Status::Unauthorized);

        if let Some(owner_delegation_cid) = owner_delegation_cid.as_deref() {
            // Revoking the delegation the policy owner held stops new
            // sessions, although the policy and its roots are untouched.
            let mut capabilities = Capabilities::<Value>::new();
            capabilities.with_action(
                format!("urn:cid:{owner_delegation_cid}").parse()?,
                "tinycloud.delegation/revoke".parse::<RecapAbility>()?,
                [std::collections::BTreeMap::<String, Value>::new()],
            );
            let revocation = tinycloud_auth::authorization::TinyCloudRevocation::Ucan(Box::new(
                Payload {
                    issuer: content_owner_vm.parse()?,
                    audience: content_owner_did.parse()?,
                    not_before: None,
                    expiration: NumericDate::try_from_seconds(
                        (OffsetDateTime::now_utc() + Duration::seconds(60)).unix_timestamp() as f64,
                    )?,
                    nonce: Some("tc597-owner-session-revoke".into()),
                    facts: Some(Vec::new()),
                    proof: Vec::new(),
                    attenuation: capabilities,
                }
                .sign(Algorithm::EdDSA, &content_owner_jwk)?,
            ));
            let revoked = client
                .post("/revoke")
                .header(rocket::http::Header::new(
                    "Authorization",
                    revocation.encode()?,
                ))
                .boxed_dispatch()
                .await;
            let revoked_status = revoked.status();
            let revoked_body = revoked.into_string().await.unwrap_or_default();
            assert_eq!(
                revoked_status,
                Status::Ok,
                "owner session revoke: {revoked_body}"
            );

            let challenge_response = client
                .post("/policy/v3/challenges")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "policyCid": policy_cid,
                        "recipientDid": holder_did,
                        "requestedCapabilities": requested,
                    })
                    .to_string(),
                )
                .boxed_dispatch()
                .await;
            assert_eq!(challenge_response.status(), Status::Ok);
            let fresh_challenge: Value = challenge_response.into_json().await.unwrap();
            let mut fresh = presentation.clone();
            fresh["schema"] = json!(CREDENTIAL_PRESENTATION_V4_SCHEMA);
            fresh["jti"] = json!("presentation-tc-597-after-owner-revoke");
            fresh["challengeId"] = fresh_challenge["challengeId"].clone();
            fresh["nonce"] = fresh_challenge["nonce"].clone();
            fresh
                .as_object_mut()
                .unwrap()
                .remove("credentialSpaceOwnerDid");
            fresh["issuedAt"] = json!(format_time(OffsetDateTime::now_utc()));
            fresh["expiresAt"] = json!(format_time(
                OffsetDateTime::now_utc() + Duration::seconds(45)
            ));
            let mut unsigned_fresh = fresh.clone();
            unsigned_fresh.as_object_mut().unwrap().remove("signature");
            let mut fresh_preimage = CREDENTIAL_PRESENTATION_V4_DOMAIN.to_vec();
            fresh_preimage.extend_from_slice(&canonical_json_value(&unsigned_fresh));
            fresh["signature"]["value"] = json!(encode_config(
                holder_key.sign(&Sha256::digest(fresh_preimage)),
                URL_SAFE_NO_PAD
            ));
            let refused = client
                .post("/policy/v3/delegations")
                .header(ContentType::JSON)
                .body(
                    json!({
                        "policyCid": policy_cid,
                        "challengeId": fresh_challenge["challengeId"],
                        "nonce": fresh_challenge["nonce"],
                        "requirement": requirement,
                        "credential": credential,
                        "presentation": fresh,
                    })
                    .to_string(),
                )
                .boxed_dispatch()
                .await;
            let refused_status = refused.status();
            let refused_body = refused.into_string().await.unwrap_or_default();
            assert_eq!(
                refused_status,
                Status::Forbidden,
                "mint after owner revoke: {refused_body}"
            );
            assert_eq!(refused_body, "policy-owner-not-authorized");
        }

        // SDK revocation writes the generic graph. Policy/v3 joins that
        // graph with its signed root status, so this one root revocation must
        // close the already-minted session plus new control-plane admission
        // and delivery. It intentionally does not fabricate a root-status
        // checkpoint.
        let policy_root_cid = registered["policyRootCid"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing policy root cid"))?
            .parse::<tinycloud_auth::ipld_core::cid::Cid>()?;
        let mut revoke_capabilities = Capabilities::<Value>::new();
        revoke_capabilities.with_action(
            format!("urn:cid:{policy_root_cid}").parse()?,
            "tinycloud.delegation/revoke".parse::<RecapAbility>()?,
            [std::collections::BTreeMap::<String, Value>::new()],
        );
        let generic_revoke = tinycloud_auth::authorization::TinyCloudRevocation::Ucan(Box::new(
            Payload {
                issuer: owner_vm.parse()?,
                audience: owner_did.parse()?,
                not_before: None,
                expiration: NumericDate::try_from_seconds(
                    (OffsetDateTime::now_utc() + Duration::seconds(60)).unix_timestamp() as f64,
                )?,
                nonce: Some("tc500-policy-root-generic-revoke".into()),
                facts: Some(Vec::new()),
                proof: Vec::new(),
                attenuation: revoke_capabilities,
            }
            .sign(Algorithm::EdDSA, &owner_jwk)?,
        ));
        let revoke_response = client
            .post("/revoke")
            .header(rocket::http::Header::new(
                "Authorization",
                generic_revoke.encode()?,
            ))
            .boxed_dispatch()
            .await;
        let revoke_status = revoke_response.status();
        let revoke_body = revoke_response.into_string().await.unwrap_or_default();
        assert_eq!(revoke_status, Status::Ok, "SDK root revoke: {revoke_body}");

        let post_revoke_now = OffsetDateTime::now_utc();
        let post_revoke_read = Payload {
            issuer: reader_vm.parse()?,
            audience: reader_did.parse()?,
            not_before: Some(NumericDate::try_from_seconds(
                post_revoke_now.unix_timestamp() as f64,
            )?),
            expiration: NumericDate::try_from_seconds(
                (post_revoke_now + Duration::seconds(30)).unix_timestamp() as f64,
            )?,
            nonce: Some("tc500-existing-session-after-root-revoke".into()),
            facts: Some(Vec::<Value>::new()),
            proof: vec![child_cid],
            attenuation: serde_json::from_value::<Capabilities<Value>>(
                attenuation_for_policy_capabilities(&requested)
                    .map_err(|(_, error)| anyhow::anyhow!(error))?,
            )?,
        }
        .sign(Algorithm::EdDSA, &reader_jwk)?;
        let post_revoke_invoke = client
            .post("/invoke")
            .header(rocket::http::Header::new(
                "Authorization",
                post_revoke_read.encode()?,
            ))
            .boxed_dispatch()
            .await;
        assert_eq!(post_revoke_invoke.status(), Status::Forbidden);

        let post_revoke_challenge = client
            .post("/policy/v3/challenges")
            .header(ContentType::JSON)
            .body(
                json!({
                    "policyCid": policy_cid,
                    "recipientDid": holder_did,
                    "requestedCapabilities": requested,
                })
                .to_string(),
            )
            .boxed_dispatch()
            .await;
        assert_eq!(post_revoke_challenge.status(), Status::Forbidden);

        let post_revoke_delivery = make_invocation(
            [(
                content_resource.clone(),
                ["tinycloud.kv/get".parse::<RecapAbility>()?],
            )],
            &sender_cid,
            &delivery_jwk,
            &format!("{holder_did}#{}", holder_did.trim_start_matches("did:key:")),
            (OffsetDateTime::now_utc() + Duration::seconds(45)).unix_timestamp() as f64,
            InvocationOptions {
                nonce: Some("tc500-delivery-after-root-revoke".into()),
                ..InvocationOptions::default()
            },
        )?;
        let post_revoke_delivery_response = client
            .post("/policy/v3/deliveries/authorize")
            .header(ContentType::JSON)
            .header(rocket::http::Header::new(
                "Authorization",
                post_revoke_delivery.encode()?,
            ))
            .body(serde_json::to_string(&delivery_request)?)
            .boxed_dispatch()
            .await;
        assert_eq!(post_revoke_delivery_response.status(), Status::Forbidden);
        Ok(())
    }

    #[test]
    fn v3_profile_and_cutoff_constants_are_stable() {
        assert_eq!(POLICY_SESSION_PROFILE, "policy-session-ucan/v1");
        assert!(LAST_V2_CREATE_AT < MAX_LEGACY_ENVELOPE_EXPIRES_AT);
        assert!(MAX_LEGACY_ENVELOPE_EXPIRES_AT < LAST_V2_READ_AT);
    }

    #[test]
    fn prefix_capability_containment_is_segment_bounded_at_every_boundary() {
        let root = "tinycloud://applications/kv/shares/root";
        let ceiling = vec![json!({
            "kind": "kv",
            "resource": root,
            "selector": "prefix",
            "actions": ["tinycloud.kv/get", "tinycloud.kv/list"]
        })];
        let child = json!({
            "kind": "kv",
            "resource": format!("{root}/folder/document.txt"),
            "selector": "exact",
            "actions": ["tinycloud.kv/get"]
        });
        assert!(
            validate_requested_policy_capabilities(std::slice::from_ref(&child), &ceiling).is_ok()
        );
        for mutation in [
            json!({"kind":"kv","resource":format!("{root}-sibling"),"selector":"exact","actions":["tinycloud.kv/get"]}),
            json!({"kind":"kv","resource":format!("{root}/folder/document.txt"),"selector":"exact","actions":["tinycloud.kv/put"]}),
        ] {
            assert!(validate_requested_policy_capabilities(&[mutation], &ceiling).is_err());
        }

        let parent = attenuation_for_policy_capabilities(&ceiling).unwrap();
        let exact_same = attenuation_for_policy_capabilities(&[json!({
            "kind":"kv","resource":root,"selector":"exact","actions":["tinycloud.kv/get"]
        })])
        .unwrap();
        let descendant = attenuation_for_policy_capabilities(&[child]).unwrap();
        let sibling = attenuation_for_policy_capabilities(&[json!({
            "kind":"kv","resource":format!("{root}-sibling"),"selector":"exact","actions":["tinycloud.kv/get"]
        })]).unwrap();
        assert!(attenuation_contains(&parent, &exact_same));
        assert!(attenuation_contains(&parent, &descendant));
        assert!(!attenuation_contains(&parent, &sibling));
    }

    #[test]
    fn mint_rejects_caller_supplied_authority() {
        assert!(serde_json::from_value::<MintRequest>(json!({
            "policyCid": "bafy-policy",
            "challengeId": "challenge",
            "authorization": "caller-controlled",
            "nonce": "nonce"
        }))
        .is_err());
    }

    #[tokio::test]
    async fn compact_cross_language_authorizations_are_exact_node_ucans() {
        let vector: Value = serde_json::from_str(include_str!(
            "../test-fixtures/tc-405-compact-authorization.json"
        ))
        .unwrap();
        let policy = vector["policy"]["value"].clone();
        let projections = registration_projections(&policy).unwrap();
        assert_eq!(
            projections.content_source_digest_hex,
            vector["projections"]["contentSourceDigestHex"]
        );
        assert_eq!(
            projections.capability_ceiling_hash_hex,
            vector["projections"]["capabilityCeilingHashHex"]
        );
        assert_eq!(
            projections.native_projection_hash_hex,
            vector["projections"]["nativeProjectionHashHex"]
        );
        let request = RegisterRequest {
            policy_cid: vector["policy"]["policyCid"].as_str().unwrap().to_owned(),
            policy,
            policy_root: vector["policyRoot"]["authorization"]
                .as_str()
                .unwrap()
                .to_owned(),
            enforcement_root: vector["enforcementRoot"]["authorization"]
                .as_str()
                .unwrap()
                .to_owned(),
            content_source_digest_hex: projections.content_source_digest_hex.clone(),
            native_projection_hash_hex: projections.native_projection_hash_hex.clone(),
            attested_enforcer_binding: Value::Null,
        };
        let (policy_cid, policy_root) = decode_root(&request.policy_root).unwrap();
        let (enforcement_cid, enforcement_root) = decode_root(&request.enforcement_root).unwrap();
        assert_eq!(policy_cid, vector["policyRoot"]["cid"]);
        assert_eq!(enforcement_cid, vector["enforcementRoot"]["cid"]);
        assert_eq!(
            policy_root.serialized_bytes(),
            request.policy_root.as_bytes()
        );
        assert_eq!(
            enforcement_root.serialized_bytes(),
            request.enforcement_root.as_bytes()
        );
        for root in [&policy_root.0.delegation, &enforcement_root.0.delegation] {
            let TinyCloudDelegation::Ucan(ucan) = root else {
                panic!("vector root must be UCAN");
            };
            ucan.verify_signature(&AnyDidMethod::default())
                .await
                .unwrap();
        }
        validate_root_pair(
            &request,
            &policy_root.0,
            &enforcement_root.0,
            vector["principals"]["nodeDid"].as_str().unwrap(),
            &projections,
        )
        .unwrap();

        let s0 = decode_delegation(vector["s0"]["authorization"].as_str().unwrap()).unwrap();
        assert_eq!(
            s0.content_hash().to_cid(0x55).to_string(),
            vector["s0"]["cid"]
        );
        assert_eq!(
            s0.0.parents
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec![policy_cid, enforcement_cid]
        );
        let s1 = decode_delegation(vector["s1"]["authorization"].as_str().unwrap()).unwrap();
        let s2 = decode_delegation(vector["s2"]["authorization"].as_str().unwrap()).unwrap();
        assert_eq!(
            s1.content_hash().to_cid(0x55).to_string(),
            vector["s1"]["cid"]
        );
        assert_eq!(
            s2.content_hash().to_cid(0x55).to_string(),
            vector["s2"]["cid"]
        );
        assert_eq!(s1.0.parents[0].to_string(), vector["s0"]["cid"]);
        assert_eq!(s2.0.parents[0].to_string(), vector["s1"]["cid"]);
        assert!(descendant_time_is_narrower(&s1.0, &s0.0));
        assert!(descendant_time_is_narrower(&s2.0, &s1.0));
        assert!(descendant_profile_is_inherited(&s1.0, &s0.0));
        assert!(descendant_profile_is_inherited(&s2.0, &s1.0));
        for descendant in [&s0.0.delegation, &s1.0.delegation, &s2.0.delegation] {
            let TinyCloudDelegation::Ucan(ucan) = descendant else {
                panic!("vector descendant must be UCAN");
            };
            ucan.verify_signature(&AnyDidMethod::default())
                .await
                .unwrap();
        }
    }

    #[test]
    fn registration_recomputes_and_rejects_projection_mutations() {
        let vector: Value = serde_json::from_str(include_str!(
            "../test-fixtures/tc-405-compact-authorization.json"
        ))
        .unwrap();
        let mut policy = vector["policy"]["value"].clone();
        let original = registration_projections(&policy).unwrap();
        policy["contentSource"]["keyVersion"] = json!(2);
        let changed = registration_projections(&policy).unwrap();
        assert_ne!(
            original.content_source_digest_hex,
            changed.content_source_digest_hex
        );
        policy = vector["policy"]["value"].clone();
        policy["capabilityCeiling"][0]["actions"] = json!(["tinycloud.kv/get"]);
        let changed = registration_projections(&policy).unwrap();
        assert_ne!(
            original.capability_ceiling_hash_hex,
            changed.capability_ceiling_hash_hex
        );
        assert_ne!(
            original.native_projection_hash_hex,
            changed.native_projection_hash_hex
        );
    }

    #[test]
    fn share_key_policy_projects_only_its_exact_decrypt_leaf() {
        let vector: Value = serde_json::from_str(include_str!(
            "../test-fixtures/tc-405-compact-authorization.json"
        ))
        .unwrap();
        let legacy = &vector["policy"]["value"];
        let legacy_projection = registration_projections(legacy).unwrap();
        let legacy_network = legacy["contentSource"]["encryptionNetwork"]
            .as_str()
            .unwrap();
        assert_eq!(
            legacy_projection.attenuation[legacy_network],
            json!({"tinycloud.encryption/decrypt": [{}]})
        );
        assert!(validate_requested_policy_capabilities(
            &[legacy["capabilityCeiling"][1].clone()],
            legacy["capabilityCeiling"].as_array().unwrap(),
        )
        .is_ok());
        let mut legacy_leaf = legacy.clone();
        legacy_leaf["capabilityCeiling"][1]["resource"] =
            json!(format!("{legacy_network}/share/share-405-vector"));
        assert!(registration_projections(&legacy_leaf).is_err());

        let mut policy = legacy.clone();
        let owner = policy["ownerDid"].as_str().unwrap().to_owned();
        let root = format!("urn:tinycloud:encryption:{owner}:default");
        let leaf = format!("{root}/share/share-405-vector");
        policy["contentSource"]["encryptionNetwork"] = json!(root);
        policy["contentSource"]["encryptionKeyPath"] = json!("share/share-405-vector");
        policy["capabilityCeiling"][1]["resource"] = json!(leaf);

        let projection = registration_projections(&policy).expect("exact share key projects");
        let mut delegated_owner = policy.clone();
        delegated_owner["ownerDid"] = json!("did:key:zDelegatedPolicyOwner");
        assert!(registration_projections(&delegated_owner).is_ok());
        assert_eq!(
            projection.attenuation[&leaf],
            json!({"tinycloud.encryption/decrypt": [{}]})
        );
        let requested = json!({
            "kind": "encryption",
            "resource": leaf,
            "action": "tinycloud.encryption/decrypt"
        });
        assert!(validate_requested_policy_capabilities(
            &[requested],
            policy["capabilityCeiling"].as_array().unwrap(),
        )
        .is_ok());

        for (case, resource) in [
            ("root default", root.clone()),
            ("other share", format!("{root}/share/other")),
            ("other path", format!("{root}/secrets/share-405-vector")),
            ("app key", format!("{root}/apps/example/secret")),
            ("network prefix", format!("{root}/share/")),
        ] {
            let mut changed = policy.clone();
            changed["capabilityCeiling"][1]["resource"] = json!(resource);
            assert!(
                registration_projections(&changed).is_err(),
                "accepted {case} as the source decrypt capability"
            );
            let requested = json!({
                "kind": "encryption",
                "resource": resource,
                "action": "tinycloud.encryption/decrypt"
            });
            assert!(
                validate_requested_policy_capabilities(
                    &[requested],
                    policy["capabilityCeiling"].as_array().unwrap(),
                )
                .is_err(),
                "accepted {case} under the exact share ceiling"
            );
        }
        let mut extra_root = policy.clone();
        extra_root["capabilityCeiling"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "kind": "encryption",
                "resource": root,
                "action": "tinycloud.encryption/decrypt"
            }));
        assert!(registration_projections(&extra_root).is_err());

        let wrong_network = format!("urn:tinycloud:encryption:{owner}:other");
        for (case, network, path) in [
            (
                "wrong owner",
                "urn:tinycloud:encryption:did:key:zOther:default",
                "share/share-405-vector",
            ),
            (
                "wrong network",
                wrong_network.as_str(),
                "share/share-405-vector",
            ),
            ("leaf as network", leaf.as_str(), "share/share-405-vector"),
            ("wrong source path", root.as_str(), "share/other"),
            (
                "nested source path",
                root.as_str(),
                "share/share-405-vector/child",
            ),
            (
                "encoded source path",
                root.as_str(),
                "share/share%2d405-vector",
            ),
        ] {
            let mut changed = policy.clone();
            changed["contentSource"]["encryptionNetwork"] = json!(network);
            changed["contentSource"]["encryptionKeyPath"] = json!(path);
            assert!(
                registration_projections(&changed).is_err(),
                "accepted {case}"
            );
        }
    }

    #[tokio::test]
    async fn challenge_and_session_rows_roll_back_together_and_jti_is_unique() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        policy_v3_challenge::ActiveModel {
            challenge_id: Set("challenge-rollback".into()),
            policy_cid: Set("policy".into()),
            recipient_did: Set("did:key:recipient".into()),
            nonce_hash_hex: Set("00".repeat(32)),
            requested_capabilities: Set(json!([{"kind":"encryption","resource":"urn:tinycloud:encryption:did:key:owner:mainnet","action":"tinycloud.encryption/decrypt"}])),
            issued_at: Set("2026-07-31T12:00:00Z".into()),
            expires_at: Set("2026-07-31T12:05:00Z".into()),
            consumed_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        let tx = db.begin().await.unwrap();
        policy_v3_challenge::Entity::update_many()
            .col_expr(
                policy_v3_challenge::Column::ConsumedAt,
                Expr::value("2026-07-31T12:00:01Z"),
            )
            .filter(policy_v3_challenge::Column::ChallengeId.eq("challenge-rollback"))
            .exec(&tx)
            .await
            .unwrap();
        test_session("session-rolled-back", "jti-once")
            .insert(&tx)
            .await
            .unwrap();
        tx.rollback().await.unwrap();

        assert!(
            policy_v3_challenge::Entity::find_by_id("challenge-rollback")
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .consumed_at
                .is_none()
        );
        assert!(policy_v3_session::Entity::find_by_id("session-rolled-back")
            .one(&db)
            .await
            .unwrap()
            .is_none());

        test_session("session-first", "jti-once")
            .insert(&db)
            .await
            .unwrap();
        assert!(test_session("session-second", "jti-once")
            .insert(&db)
            .await
            .is_err());
    }

    fn test_session(cid: &str, claim_jti: &str) -> policy_v3_session::ActiveModel {
        policy_v3_session::ActiveModel {
            session_cid: Set(cid.into()),
            policy_cid: Set("policy".into()),
            authorization_bytes: Set(cid.as_bytes().to_vec()),
            recipient_did: Set("did:key:recipient".into()),
            claim_jti: Set(claim_jti.into()),
            claim_digest_hex: Set("11".repeat(32)),
            vp_digest_hex: Set("22".repeat(32)),
            state: Set("admitted".into()),
            not_before: Set("2026-07-31T12:00:00Z".into()),
            expires_at: Set("2026-07-31T12:01:00Z".into()),
            admitted_at: Set(Some("2026-07-31T12:00:00Z".into())),
        }
    }

    #[tokio::test]
    async fn signed_descendant_tampering_and_proof_reordering_fail_verification() {
        let vector: Value = serde_json::from_str(include_str!(
            "../test-fixtures/tc-405-compact-authorization.json"
        ))
        .unwrap();
        let authorization = vector["s0"]["authorization"].as_str().unwrap();
        let mut parts = authorization
            .split('.')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let payload_bytes = decode_config(&parts[1], URL_SAFE_NO_PAD).unwrap();
        let mut payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
        payload["prf"].as_array_mut().unwrap().swap(0, 1);
        parts[1] = encode_config(canonical_json_value(&payload), URL_SAFE_NO_PAD);
        let reordered = parts.join(".");
        let event = decode_delegation(&reordered).unwrap();
        let TinyCloudDelegation::Ucan(ucan) = &event.0.delegation else {
            panic!("fixture must remain UCAN");
        };
        assert!(ucan
            .verify_signature(&AnyDidMethod::default())
            .await
            .is_err());

        let s0 = decode_delegation(authorization).unwrap();
        let s1 = decode_delegation(vector["s1"]["authorization"].as_str().unwrap()).unwrap();
        let s2 = decode_delegation(vector["s2"]["authorization"].as_str().unwrap()).unwrap();
        assert!(capabilities_are_contained(
            &s1.0.capabilities,
            &s0.0.capabilities
        ));
        assert!(capabilities_are_contained(
            &s2.0.capabilities,
            &s1.0.capabilities
        ));
        assert!(descendant_profile_is_inherited(&s1.0, &s0.0));
        assert!(descendant_profile_is_inherited(&s2.0, &s1.0));
    }

    #[tokio::test]
    async fn registered_sibling_roots_are_never_ordinary_parent_authority() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        policy_v3_root::ActiveModel {
            root_cid: Set("bafy-enforcement-root".into()),
            policy_cid: Set("bafy-policy".into()),
            role: Set("policy-enforcement".into()),
            authorization_bytes: Set(b"signed-root".to_vec()),
            status_checkpoint_bytes: Set(None),
            previous_checkpoint_digest_hex: Set(None),
            status_sequence: Set(1),
            admission_epoch: Set(0),
            status_checked_at: Set(None),
            status_fresh_until: Set(None),
            revoked_at: Set(None),
            revocation_bytes: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let runtime =
            PolicyV3Runtime::new(db, "did:key:zNode", StaticSecret::new(vec![7; 32]).unwrap());
        assert!(runtime
            .is_registered_policy_root("bafy-enforcement-root")
            .await
            .unwrap());
        assert!(!runtime
            .is_registered_policy_root("bafy-ordinary-parent")
            .await
            .unwrap());
    }

    #[test]
    fn golden_checkpoint_and_revocation_bytes_verify_and_tampering_fails() {
        let vector: Value = serde_json::from_str(include_str!(
            "../test-fixtures/tc-405-compact-authorization.json"
        ))
        .unwrap();
        let node = vector["principals"]["nodeDid"].as_str().unwrap();
        let owner = vector["principals"]["ownerDid"].as_str().unwrap();
        let enforcer = vector["principals"]["enforcerDid"].as_str().unwrap();
        let checkpoint = &vector["checkpoint"]["value"];
        verify_signed_json(checkpoint, STATUS_DOMAIN, node).unwrap();

        let revocation = &vector["revocation"]["value"];
        let target = revocation["targetCid"].as_str().unwrap();
        let (_, digest, _) = validate_root_revocation(
            revocation,
            target,
            "policy-enforcement",
            owner,
            Some(enforcer),
            node,
            OffsetDateTime::now_utc(),
        )
        .unwrap();
        assert_eq!(digest, vector["revocation"]["signatureDigestHex"]);

        let mut tampered = revocation.clone();
        tampered["reason"] = json!("substituted");
        assert!(validate_root_revocation(
            &tampered,
            target,
            "policy-enforcement",
            owner,
            Some(enforcer),
            node,
            OffsetDateTime::now_utc(),
        )
        .is_err());
    }

    #[test]
    fn compute_binding_policy_projections_and_capability_containment() {
        let space = "tinycloud:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK:default";
        let binding_id = "geofence.v1";
        let resource = format!("{space}/compute/bindings/{binding_id}");
        let policy = json!({
            "contentSource": {
                "kind": "compute-binding",
                "space": space,
                "bindingId": binding_id,
                "bindingResource": resource,
            },
            "capabilityCeiling": [
                {
                    "kind": "compute",
                    "resource": resource,
                    "action": "tinycloud.compute/execute",
                }
            ]
        });
        let projections = registration_projections(&policy).unwrap();
        assert_eq!(
            projections.attenuation[&resource],
            json!({"tinycloud.compute/execute": [{}]})
        );

        let ceiling = policy["capabilityCeiling"].as_array().unwrap();
        let requested = vec![json!({
            "kind": "compute",
            "resource": resource,
            "action": "tinycloud.compute/execute",
        })];
        let approved = validate_requested_policy_capabilities(&requested, ceiling).unwrap();
        assert_eq!(
            attenuation_for_policy_capabilities(&approved).unwrap(),
            projections.attenuation
        );

        // Non-execute actions and mixed share capabilities are refused.
        let bad_action = vec![json!({
            "kind": "compute",
            "resource": resource,
            "action": "tinycloud.compute/bind",
        })];
        assert!(validate_requested_policy_capabilities(&bad_action, ceiling).is_err());

        let mut mixed = policy.clone();
        mixed["capabilityCeiling"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "kind": "kv",
                "resource": format!("{space}/kv/data"),
                "selector": "exact",
                "actions": ["tinycloud.kv/get"]
            }));
        assert!(registration_projections(&mixed).is_err());

        let mut extra_key = policy.clone();
        extra_key["contentSource"]["extra"] = json!("nope");
        assert!(registration_projections(&extra_key).is_err());

        let mut legacy_uri = policy;
        let legacy_resource = format!("{space}/compute/{binding_id}");
        legacy_uri["contentSource"]["bindingResource"] = json!(legacy_resource);
        legacy_uri["capabilityCeiling"][0]["resource"] = json!(legacy_resource);
        assert!(registration_projections(&legacy_uri).is_err());
    }
}

#[cfg(test)]
#[path = "policy_v3/account_alias_tests.rs"]
mod account_alias_tests;

#[cfg(test)]
#[macro_use]
#[path = "policy_v3/test_harness.rs"]
mod test_harness;

#[cfg(test)]
#[path = "policy_v3/named_keys_gate_tests.rs"]
mod named_keys_gate_tests;

#[cfg(test)]
#[path = "policy_v3/secret_keys_tests.rs"]
mod secret_keys_tests;

#[cfg(test)]
#[path = "policy_v3/root_revocation_tests.rs"]
mod root_revocation_tests;

#[cfg(test)]
#[path = "policy_v3/root_registry_state_tests.rs"]
mod root_registry_state_tests;

#[cfg(test)]
#[path = "policy_v3/root_revocation_purge_tests.rs"]
mod root_revocation_purge_tests;

#[cfg(test)]
#[path = "policy_v3/encryption_owner_revocation_tests.rs"]
mod encryption_owner_revocation_tests;

#[cfg(test)]
#[path = "policy_v3/registration_probe_tests.rs"]
mod registration_probe_tests;

#[cfg(test)]
#[path = "policy_v3/delivery_admission_tests.rs"]
mod delivery_admission_tests;

#[cfg(test)]
#[path = "policy_v3/unbound_source_tests.rs"]
mod unbound_source_tests;

#[cfg(test)]
#[path = "policy_v3/share_key_record_tests.rs"]
mod share_key_record_tests;

#[cfg(test)]
#[path = "policy_v3/policy_root_proof_tests.rs"]
mod policy_root_proof_tests;

#[cfg(test)]
#[path = "policy_v3/mint_locked_inputs_tests.rs"]
mod mint_locked_inputs_tests;

#[cfg(test)]
#[path = "policy_v3/team_space_tests.rs"]
mod team_space_tests;
