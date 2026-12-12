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

pub mod dst;
pub(crate) mod encoding;
pub mod error;
pub mod identity;
pub mod ids;
pub(crate) mod lattice;
pub mod seal;
pub mod subsets;

pub use encoding::{
    CEREMONY_MESSAGE_CAP, ESCROW_CAP, MESSAGE_CAP, SIGN_MESSAGE_CAP, TRANSCRIPT_CAP,
};
pub use error::{CertError, CombineError, Error, ShareError, SignatureError};
pub use identity::KeyIdentity;
pub use ids::{
    CeremonyId, CertDigest, Did, Epoch, KeyPath, KeyVersion, MemberIndex, NetworkUrn, RekeyCounter,
    RequestDigest, SignSessionId, SubsetMask, Threshold, TranscriptHash, WriteNonce,
    ADMISSIBLE_SHAPES, MAX_MEMBERS,
};
