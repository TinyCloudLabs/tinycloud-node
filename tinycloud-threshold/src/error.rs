//! Errors at decoding, context, lattice and ceremony boundaries.
use crate::ids::MemberIndex;

/// Failure before a key, signature or ciphertext can be returned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid encoding")]
    InvalidEncoding,
    #[error("invalid length")]
    InvalidLength,
    #[error("input exceeds its size cap")]
    LimitExceeded,
    #[error("member index outside 1..=6")]
    InvalidIndex,
    #[error("threshold is not one of the admissible shapes")]
    InvalidThreshold,
    #[error("cohort shape requires n >= 2t-1 or exactly 3-of-4")]
    UnsupportedFaultBudget,
    #[error("counter overflow")]
    CounterOverflow,
    #[error("key context mismatch")]
    ContextMismatch,
    #[error("identity does not match the capability check")]
    UnauthorizedIdentity,
    #[error("derived key belongs to another identity")]
    WrongIdentity,
    #[error("invalid escrowed ciphertext")]
    InvalidCiphertext,
    #[error("invalid HPKE key")]
    InvalidHpkeKey,
    #[error("invalid KEM key")]
    InvalidKemKey,
    #[error("invalid sealed dealing")]
    InvalidSealedDealing,
    #[error("derived key does not match the request")]
    InvalidDerivedKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid verifying key")]
    InvalidVerifyingKey,
    #[error("invalid subset mask")]
    InvalidSubsetMask,
    #[error("subset share does not match its commitment")]
    InvalidShareCommitment,
    #[error("conflicting values for one subset")]
    SubsetConflict,
    #[error("signing state already consumed")]
    SigningStateConsumed,
    #[error("commitment mismatch")]
    CommitmentMismatch,
    #[error("no batch slot satisfied the norm bounds; start a new signing session")]
    RejectionRetryNeeded,
    #[error("ceremony aborted")]
    CeremonyAborted,
    #[error("message digest mismatch")]
    MessageDigestMismatch,
    #[error("invalid activation context")]
    InvalidActivationContext,
    #[error("invalid ceremony")]
    InvalidCeremony,
    #[error("invalid round")]
    InvalidRound,
    #[error("invalid readiness receipt")]
    InvalidReadiness,
    #[error("not enough ready holders")]
    NotEnoughReady,
    #[error("candidate does not match certificate")]
    CandidateMismatch,
    #[error("fewer than t qualified dealers")]
    InsufficientQualified,
    #[error("not enough valid subset values")]
    InsufficientRecovery,
    #[error("no valid local share")]
    LocalShareUnavailable,
    #[error("a member's own message is absent from its closed round")]
    OwnMessageOmitted,
    #[error("reconstruction exceeds the cohort fault budget")]
    ExcessiveReconstruction,
}

/// Verification distinguishes context selection from a member's share check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShareError {
    #[error("key context mismatch")]
    ContextMismatch,
    #[error("invalid share from {member:?}")]
    Invalid { member: MemberIndex },
}

/// Combining never interprets mixed-context inputs as member faults.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CombineError {
    /// Raw entries exceed twice the current member count; no member is blamed.
    #[error("too many supplied share entries")]
    TooManyShares,
    #[error("request context mismatch")]
    ContextMismatch,
    #[error("mixed share contexts")]
    MixedContexts,
    #[error("invalid share from {member:?}")]
    Invalid { member: MemberIndex },
    #[error("not enough distinct shares")]
    NotEnoughShares,
    /// Every response verified but the envelope failed its consistency check.
    #[error("invalid escrowed ciphertext")]
    InvalidCiphertext,
}

/// Failure reported by the caller's DID signature verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("invalid signature")]
    Invalid,
}

/// Certificate validation against an external anchor and pinned predecessor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    #[error(transparent)]
    Invalid(#[from] Error),
    #[error("certificate anchor mismatch")]
    AnchorMismatch,
    #[error("invalid certificate signature")]
    InvalidSignature,
    #[error("invalid certificate lineage")]
    InvalidLineage,
    #[error("invalid certificate members")]
    InvalidMembers,
    #[error("invalid certificate commitments")]
    InvalidCommitments,
}
