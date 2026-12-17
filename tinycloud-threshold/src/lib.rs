//! Threshold ML-DSA-65 quorum signatures and replicated-secret-shared key
//! escrow with hybrid X-Wing HPKE.
//!
//! Quorum signatures are standard FIPS 204 ML-DSA-65 signatures produced by a
//! three-round threshold protocol over replicated secret shares. Escrowed data
//! keys are split across the same subset family and unwrapped in one round.
//! Details: TC-2220, TC-2222.
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::unreachable,
        clippy::todo
    )
)]

pub mod activation;
pub mod ceremony;
pub mod cert;
#[cfg(test)]
mod chain;
#[cfg(test)]
mod checkpoint;
pub mod context;
pub mod derive;
pub mod dkg;
pub mod dst;
pub(crate) mod encoding;
pub mod error;
pub mod escrow;
pub mod fault;
pub mod identity;
pub mod ids;
pub(crate) mod lattice;
pub mod mldsa_thresh;
pub mod reshare;
pub mod seal;
pub mod sign_audit;
pub mod store;
pub mod subsets;
#[cfg(test)]
mod vectors;

pub use activation::{
    activation_preimage, readiness_preimage, verify_activation, ReadinessReceipt, ReadyQuorum,
};
pub use ceremony::{
    AuthorizedCeremony, CeremonyKind, CeremonyRecipient, CeremonyStatement, ClosedRound,
    DidSignatureVerifier, MemberCohort, SignedStatement, TrustAnchor,
};
pub use cert::{
    succession_preimage, verify_certificate, verify_successor, CandidateShare, CertMember,
    CertificateBody, KeyShare, PublicMaterial, SignedCertificate, VerifiedCertificate,
};
pub use context::{AuthorizedDerivation, KeyContext};
pub use derive::{
    combine, issue_share, verify_share, SealedSubsetShare, TransportKeys, UnwrapRequest,
    UNWRAP_SHARE_CONTEXT,
};
pub use dkg::{
    dkg_start, dkg_verify_abort_blame, dkg_verify_audit_blame, dkg_verify_transcript,
    DkgAbortedTranscript, DkgBlame, DkgMember, DkgOutput, DkgRound1Msg, DkgRound2Msg, DkgRound3Msg,
    DkgRound4Msg, DkgRound5Msg, DkgTranscript, SubsetDealing, DKG_ROUNDS,
};
pub use encoding::{
    CEREMONY_MESSAGE_CAP, ESCROW_CAP, MESSAGE_CAP, SIGN_MESSAGE_CAP, TRANSCRIPT_CAP,
};
pub use error::{CertError, CombineError, Error, ShareError, SignatureError};
pub use escrow::{
    attestation_preimage, wrap_key, DataKey, EscrowHeaderBody, EscrowMode, EscrowSlots,
    EscrowedCiphertext, DATA_KEY_LEN, ESCROW_ATTEST_CONTEXT,
};
pub use fault::{verify_fault_proof, FaultProof, FaultVerdict, NotAFaultReason};
pub use identity::KeyIdentity;
pub use ids::{
    CeremonyId, CertDigest, Did, Epoch, KeyPath, KeyVersion, MemberIndex, NetworkUrn, RekeyCounter,
    RequestDigest, SignSessionId, SubsetMask, Threshold, TranscriptHash, WriteNonce,
    ADMISSIBLE_SHAPES, MAX_MEMBERS,
};
pub use mldsa_thresh::{
    combine_signature, sign_round1, sign_round2, sign_round3, verify_mldsa65,
    AuthenticatedSignRound, MemberSigningKey, MemberVerifyingKey, SignRound1Msg, SignRound1State,
    SignRound2Msg, SignRound2State, SignRound3Msg, SignRoundMessage, SignedSignEnvelope,
    SigningCohort, SigningShare, ThresholdMlDsaParams, MLDSA65_SIGNATURE_LEN,
    MLDSA65_VERIFYING_KEY_LEN,
};
pub use reshare::{
    reshare_attestation_preimage, reshare_commit_support, reshare_escrow_assemble,
    reshare_escrow_commit, reshare_escrow_deal, reshare_escrow_finish, reshare_escrow_header,
    reshare_escrow_slots, reshare_verify_dealings, AgreedSplit, CommitSupport, ReshareCommitMsg,
    ReshareDealing, ReshareMemberState, ReshareSlotsMsg, SubDealing, RESHARE_COMMIT_CONTEXT,
    RESHARE_DEAL_CONTEXT, RESHARE_SLOTS_CONTEXT,
};
pub use sign_audit::{
    audit_signing_session, find_round1_equivocator, MemberSignStats, SignAudit, SignFinding,
    SigningSessionTracker, SubsetPublicVectors,
};
pub use store::{
    AcceptOutcome, ActivationProof, ActivationRound1State, ActivationRound2State,
    RetiredGeneration, ShareStore, StoreError, PROOF_CAP,
};
