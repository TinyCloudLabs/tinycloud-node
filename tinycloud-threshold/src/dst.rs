//! Frozen version-two domain tags, SHA-256 tagged hashing and SHAKE256
//! domain-separated expansion.

use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use crate::encoding::len_prefix;

macro_rules! domains {
    ($($name:ident = $value:literal;)*) => {
        $(pub(crate) const $name: &[u8] = $value;)*

        /// The complete frozen domain table.
        pub const DOMAINS: &[&[u8]] = &[$($name),*];
    };
}

domains! {
    KEY_ID_ENC = b"TC-THRESHOLD-V2-KEY-ID-ENC";
    KEY_CONTEXT = b"TC-THRESHOLD-V2-KEY-CONTEXT";
    DEALING = b"TC-THRESHOLD-V2-DEALING";
    DKG_RHO_COMMIT = b"TC-THRESHOLD-V2-DKG-RHO-COMMIT";
    DKG_RHO = b"TC-THRESHOLD-V2-DKG-RHO";
    DKG_SEED_COMMIT = b"TC-THRESHOLD-V2-DKG-SEED-COMMIT";
    DKG_TU_COMMIT = b"TC-THRESHOLD-V2-DKG-TU-COMMIT";
    CEREMONY_AUTH = b"TC-THRESHOLD-V2-CEREMONY-AUTH";
    CEREMONY_MSG = b"TC-THRESHOLD-V2-CEREMONY-MSG";
    ROUND_CLOSE = b"TC-THRESHOLD-V2-ROUND-CLOSE";
    TRANSCRIPT = b"TC-THRESHOLD-V2-TRANSCRIPT";
    NETWORK_CERT = b"TC-THRESHOLD-V2-NETWORK-CERT";
    CERT_STATEMENT = b"TC-THRESHOLD-V2-CERT-STATEMENT";
    SIGN_R1 = b"TC-THRESHOLD-V2-SIGN-R1";
    SIGN_ENV = b"TC-THRESHOLD-V2-SIGN-ENV";
    SIGN_VIEW = b"TC-THRESHOLD-V2-SIGN-VIEW";
    HYPERBALL = b"TC-THRESHOLD-V2-HYPERBALL";
    SUBSET_SEED = b"TC-THRESHOLD-V2-SUBSET-SEED";
    READY = b"TC-THRESHOLD-V2-READY";
    ACTIVATE = b"TC-THRESHOLD-V2-ACTIVATE";
    SUCCESSION_ATTEST = b"TC-THRESHOLD-V2-SUCCESSION";
    ESCROW_FO = b"TC-THRESHOLD-V2-ESCROW-FO";
    ESCROW_V = b"TC-THRESHOLD-V2-ESCROW-V";
    ESCROW_W = b"TC-THRESHOLD-V2-ESCROW-W";
    ESCROW_TAG = b"TC-THRESHOLD-V2-ESCROW-TAG";
    SUBSET_COMMIT = b"TC-THRESHOLD-V2-SUBSET-COMMIT";
    ESCROW_HDR = b"TC-THRESHOLD-V2-ESCROW-HDR";
    ESCROW_SLOT = b"TC-THRESHOLD-V2-ESCROW-SLOT";
    ESCROW_QUORUM_ATTEST = b"TC-THRESHOLD-V2-ESCROW-ATTEST";
    UNWRAP_REQUEST = b"TC-THRESHOLD-V2-UNWRAP-REQUEST";
    UNWRAP_SHARE = b"TC-THRESHOLD-V2-UNWRAP-SHARE";
    RSS_SPLIT = b"TC-THRESHOLD-V2-RSS-SPLIT";
    RESHARE_SUB_COMMIT = b"TC-THRESHOLD-V2-RESHARE-SUB-COMMIT";
    RESHARE_SLOT_FO = b"TC-THRESHOLD-V2-RESHARE-SLOT-FO";
}

/// `SHA-256(u32be(len(tag)) || tag || body)`.
///
/// Callers use the bounded, frozen tags above, never message-sized domains.
pub(crate) fn tagged_hash(tag: &[u8], body: &[u8]) -> [u8; 32] {
    tagged_hash_parts(tag, &[body])
}

/// [`tagged_hash`] over the concatenation of `parts`.
pub(crate) fn tagged_hash_parts(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    sha2::Digest::update(&mut hash, tag_len(tag).to_be_bytes());
    sha2::Digest::update(&mut hash, tag);
    for part in parts {
        sha2::Digest::update(&mut hash, part);
    }
    hash.finalize().into()
}

/// `SHAKE256(u32be(len(tag)) || tag || parts...)` read into `out`.
pub(crate) fn shake256_xof(tag: &[u8], parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::default();
    xof.update(&tag_len(tag).to_be_bytes());
    xof.update(tag);
    for part in parts {
        xof.update(part);
    }
    xof.finalize_xof().read(out);
}

/// Plain SHA-256 of a byte string.
pub(crate) fn sha256(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

fn tag_len(tag: &[u8]) -> u32 {
    len_prefix(tag.len(), u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_distinct_versioned_and_bounded() {
        for (i, a) in DOMAINS.iter().enumerate() {
            assert!(a.starts_with(b"TC-THRESHOLD-V2-"));
            assert!(a.len() < 64);
            for b in DOMAINS.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn tagged_hash_matches_definition_and_splits() {
        let mut manual = Sha256::new();
        sha2::Digest::update(&mut manual, 3u32.to_be_bytes());
        sha2::Digest::update(&mut manual, b"abc");
        sha2::Digest::update(&mut manual, b"body");
        let manual: [u8; 32] = manual.finalize().into();
        assert_eq!(tagged_hash(b"abc", b"body"), manual);
        assert_eq!(tagged_hash_parts(b"abc", &[b"bo", b"dy"]), manual);
        assert_ne!(tagged_hash(b"ab", b"cbody"), manual);
    }

    #[test]
    fn shake_expansion_is_prefix_consistent_and_tagged() {
        let mut long = [0u8; 96];
        let mut short = [0u8; 32];
        shake256_xof(b"T", &[b"x", b"y"], &mut long);
        shake256_xof(b"T", &[b"xy"], &mut short);
        assert_eq!(&long[..32], &short);
        let mut other = [0u8; 32];
        shake256_xof(b"U", &[b"xy"], &mut other);
        assert_ne!(short, other);
    }
}
