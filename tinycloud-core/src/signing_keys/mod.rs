//! Node-managed Ed25519 signing keys (`urn:tinycloud:signing:`) with row-bound
//! authenticated storage, fsynced deletion ledger, audience policy,
//! owner-root re-bind proofs, and persistent quota enforcement.

pub mod chain;
pub mod delete_auth;
pub mod deletion_ledger;
pub mod kb_jwt;
pub mod key_id;
pub mod owner_auth;
pub mod quota;
pub mod rebind_auth;
mod renewed;
pub mod seal;
pub mod service;

pub use chain::{authorizing_grants, AuthorizingGrants, ChainGrant};
pub use delete_auth::{
    owner_from_delete_header, verify_owner_delete, SigningDeleteTarget, VerifiedSigningDelete,
    SIGNING_KEY_DELETE_FACT_TYPE, SIGNING_KEY_DELETE_URI_PREFIX,
};
pub use deletion_ledger::{
    SigningDeletionLedger, SigningDeletionLedgerError, SigningLedgerKey, SigningPruneReport,
    SigningReplayReport, KEY_STATE_ACTIVE, KEY_STATE_BLOCKED, KEY_STATE_DELETED,
};
pub use kb_jwt::{
    compute_rebind_timestamps, compute_sd_hash, rebind_domain_signing_bytes, sign_kb_jwt,
    sign_rebind_proof, validate_sd_hash, validate_source_credential_hash, verify_ed25519_jws,
    verify_kb_jwt, verify_rebind_signature, KbJwtClaims, KbJwtError, RebindProofKind,
    RebindTimestampInput, RebindTimestamps, SignedRebindProofPayload, HELD_EMAIL_TTL_SECONDS,
    KB_JWT_CLOCK_SKEW_SECS, KB_JWT_TYP, REBIND_DAY_SECONDS, REBIND_SOURCE_PROOF_TYPE,
    REBIND_TARGET_POP_TYPE, REBIND_TIME_BUCKET_SECONDS,
};
pub use key_id::{
    caveats_are_empty, caveats_contain_signing_scope, is_signing_urn, is_valid_witness_audience,
    is_witness_audience, normalize_audience, owned_by, parse, parse_signing_scope_caveat,
    scope_to_caveats, validate_canonical_https_origin, validate_canonical_signing_owner,
    validate_key_path, validate_opaque_app_alias, SigningKeyIdError, SigningKeyLocation,
    SigningResource, SigningScopeCaveat, DEFAULT_WITNESS_AUDIENCES, EMAIL_CREDENTIAL_VCT,
    EMAIL_HELD_PROFILE, EMAIL_KEY_HELD_PROFILE, SIGNING_KB_JWT_ACTION, SIGNING_KEY_BLOCK_ACTION,
    SIGNING_KEY_CREATE_ACTION, SIGNING_KEY_DELETE_ACTION, SIGNING_KEY_UNBLOCK_ACTION,
    SIGNING_NAMESPACE, SIGNING_URN_PREFIX,
};
pub use quota::{
    consume_all as consume_signing_quotas, QuotaCharge, SigningQuotaError, SigningQuotaStore,
    MAX_QUOTA_ROWS_PER_OWNER,
};
pub use rebind_auth::{
    owner_from_rebind_header, verify_owner_rebind, SigningRebindFacts, SigningRebindRequest,
    VerifiedOwnerRebind, SIGNING_REBIND_FACT_TYPE, SIGNING_REBIND_URI_PREFIX,
};
pub use seal::{
    SealError, SIGNING_PURPOSE_SD_JWT_KB_V1 as SIGNING_KEY_PURPOSE, SIGNING_PURPOSE_SD_JWT_KB_V1,
};
pub use service::{
    SignedKbJwt, SignedRebindProof, SigningDeleteOutcome, SigningEd25519PublicJwk,
    SigningKeyDescriptor, SigningService, SigningServiceError,
};
