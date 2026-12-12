//! Candidate readiness receipts and quorum-attested owner activation.
//!
//! Each new holder signs a [`ReadinessReceipt`] with its ML-DSA-65 member key
//! once its candidate share is durably installed and bound. Activation needs
//! the ready quorum, the owner's approval of the exact receipt set and a
//! threshold signature by the candidate quorum over the same preimage.

use crate::ceremony::{verify_signature, DidSignatureVerifier, SignedStatement};
use crate::cert::{CertificateBody, VerifiedCertificate};
use crate::dst::{sha256, tagged_hash, ACTIVATE, READY};
use crate::encoding::{Decoder, Encoder};
use crate::error::Error;
use crate::ids::MemberIndex;
use crate::lattice::SIG_LEN;
use crate::mldsa_thresh::{verify_mldsa65, MemberSigningKey};

/// FIPS 204 context of readiness receipts.
pub const READY_CONTEXT: &[u8] = READY;
/// FIPS 204 context of the candidate quorum's activation signature.
pub const ACTIVATION_CONTEXT: &[u8] = ACTIVATE;
const VERSION: u8 = 2;
const RECEIPT_LEN: usize = 1 + 2 + SIG_LEN;

/// Member-signed claim of durable candidate installation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadinessReceipt {
    /// Candidate member position.
    pub index: MemberIndex,
    /// Member ML-DSA-65 signature over [`readiness_preimage`].
    pub signature: Box<[u8; SIG_LEN]>,
}

impl ReadinessReceipt {
    /// Sign the readiness preimage for `index` with the member key.
    pub fn sign(
        candidate: &CertificateBody,
        index: MemberIndex,
        key: &MemberSigningKey,
    ) -> Result<Self, Error> {
        let preimage = readiness_preimage(candidate, index)?;
        Ok(Self {
            index,
            signature: key.sign(READY_CONTEXT, &preimage)?,
        })
    }

    /// `02 || index:u16 || signature:3309`.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.u16(self.index.get());
        e.fixed(self.signature.as_slice());
        e.finish()
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, RECEIPT_LEN)?;
        if d.u8()? != VERSION {
            return Err(Error::InvalidEncoding);
        }
        let index = MemberIndex::new(d.u16()?)?;
        let signature = Box::new(d.fixed()?);
        d.finish()?;
        Ok(Self { index, signature })
    }
}

/// Ready-holder quorum policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadyQuorum {
    /// Every new holder must supply a receipt.
    AllHolders,
    /// Require `t + b` receipts, where `b` covers the shape's fault budget.
    WithOutageBudget(u16),
}

/// `TH(READY, digest || transcript || u16 index || SHA-256(mldsa65_vk || epoch_xwing_pk))`.
pub fn readiness_preimage(
    candidate: &CertificateBody,
    index: MemberIndex,
) -> Result<[u8; 32], Error> {
    let member = candidate
        .members()
        .iter()
        .find(|m| m.index == index)
        .ok_or(Error::InvalidReadiness)?;
    let mut keys = Vec::with_capacity(1952 + 1216);
    keys.extend_from_slice(member.mldsa65_vk.as_bytes());
    keys.extend_from_slice(member.epoch_xwing_pk.as_bytes());
    let mut e = Encoder::new();
    e.fixed(candidate.digest().as_bytes());
    e.fixed(candidate.transcript().as_bytes());
    e.u16(index.get());
    e.fixed(&sha256(&keys));
    Ok(tagged_hash(READY, &e.finish()))
}

fn receipt_indices(
    candidate: &CertificateBody,
    receipts: &[ReadinessReceipt],
) -> Result<(), Error> {
    let n = candidate.material().threshold().n();
    if receipts.len() > usize::from(n) {
        return Err(Error::InvalidReadiness);
    }
    let mut seen = 0u8;
    for receipt in receipts {
        if receipt.index.get() > n || seen & receipt.index.bit() != 0 {
            return Err(Error::InvalidReadiness);
        }
        seen |= receipt.index.bit();
    }
    Ok(())
}

/// `TH(ACTIVATE, 02 || digest || sorted receipt hashes)`; does not authenticate receipts.
///
/// The preimage fixes the exact receipt set that the owner and the candidate
/// quorum sign. The ready quorum is the owner's policy over that set, checked
/// by every verifier against the receipts themselves.
pub fn activation_preimage(
    candidate: &CertificateBody,
    receipts: &[ReadinessReceipt],
) -> Result<[u8; 32], Error> {
    receipt_indices(candidate, receipts)?;
    let mut hashes: Vec<[u8; 32]> = receipts
        .iter()
        .map(|r| tagged_hash(READY, &r.encode()))
        .collect();
    hashes.sort_unstable();
    let mut e = Encoder::new();
    e.u8(VERSION);
    e.fixed(candidate.digest().as_bytes());
    for hash in hashes {
        e.fixed(&hash);
    }
    Ok(tagged_hash(ACTIVATE, &e.finish()))
}

/// Verify every receipt under its certified member key and the ready quorum.
pub(crate) fn verify_receipts(
    candidate: &VerifiedCertificate,
    receipts: &[ReadinessReceipt],
    q: ReadyQuorum,
) -> Result<(), Error> {
    let body = candidate.body();
    receipt_indices(body, receipts)?;
    for receipt in receipts {
        let member = candidate
            .member(receipt.index)
            .map_err(|_| Error::InvalidReadiness)?;
        let preimage = readiness_preimage(body, receipt.index)?;
        member
            .mldsa65_vk
            .verify(READY_CONTEXT, &preimage, &receipt.signature)
            .map_err(|_| Error::InvalidReadiness)?;
    }
    let threshold = body.material().threshold();
    let required = match q {
        ReadyQuorum::AllHolders => threshold.n(),
        ReadyQuorum::WithOutageBudget(budget) => {
            let required = threshold
                .t()
                .checked_add(budget)
                .ok_or(Error::InvalidReadiness)?;
            if budget == 0 || budget < threshold.faults() || required > threshold.n() {
                return Err(Error::InvalidReadiness);
            }
            required
        }
    };
    if receipts.len() < usize::from(required) {
        return Err(Error::NotEnoughReady);
    }
    Ok(())
}

/// Verify receipts, the ready quorum, the owner approval and the quorum signature.
pub fn verify_activation(
    candidate: &VerifiedCertificate,
    receipts: &[ReadinessReceipt],
    q: ReadyQuorum,
    owner_activation: &SignedStatement,
    quorum_activation_signature: &[u8; SIG_LEN],
    v: &impl DidSignatureVerifier,
) -> Result<(), Error> {
    verify_receipts(candidate, receipts, q)?;
    let body = candidate.body();
    let expected = activation_preimage(body, receipts)?;
    if owner_activation.bytes != expected {
        return Err(Error::InvalidActivationContext);
    }
    verify_signature(
        v,
        &candidate.anchor().expected_owner,
        &expected,
        &owner_activation.signature,
    )?;
    if !verify_mldsa65(
        candidate.quorum_verifying_key(),
        ACTIVATION_CONTEXT,
        &expected,
        quorum_activation_signature,
    ) {
        return Err(Error::InvalidSignature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ceremony::tests::{owner, signers};
    use crate::cert::tests::{bound, dealt_generation, genesis};
    use crate::ids::{SubsetMask, Threshold};
    use crate::mldsa_thresh::tests::{assert_fips204_valid, sign_with_retries};
    use proptest::prelude::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn activation_requires_receipts_quorum_owner_and_candidate_quorum() {
        let s = signers();
        let th = Threshold::new(3, 4).unwrap();
        let g = dealt_generation(th, 20);
        let cert = genesis(&s, &g);
        let keys: Vec<MemberSigningKey> = g
            .keys
            .iter()
            .map(|k| MemberSigningKey::from_seed(*k.seed()))
            .collect();
        let d = bound(&cert, g);
        let receipts: Vec<ReadinessReceipt> = (1..=4)
            .map(|i| {
                let index = MemberIndex::new(i).unwrap();
                ReadinessReceipt::sign(cert.body(), index, &keys[usize::from(i - 1)]).unwrap()
            })
            .collect();
        for r in &receipts {
            assert_eq!(ReadinessReceipt::decode(&r.encode()).unwrap(), *r);
        }
        let pre = activation_preimage(cert.body(), &receipts).unwrap();
        let owner_act = s.statement(&owner(), pre.to_vec(), &pre);
        let mut rng = ChaCha20Rng::from_seed([20; 32]);
        let (qsig, _) = sign_with_retries(
            &d,
            SubsetMask::new(0b0111).unwrap(),
            &pre,
            ACTIVATION_CONTEXT,
            &mut rng,
        );
        assert_fips204_valid(cert.quorum_verifying_key(), &pre, ACTIVATION_CONTEXT, &qsig);
        verify_activation(
            &cert,
            &receipts,
            ReadyQuorum::AllHolders,
            &owner_act,
            &qsig,
            &s,
        )
        .unwrap();
        // Order of receipts does not matter.
        let mut rev = receipts.clone();
        rev.reverse();
        verify_activation(
            &cert,
            &rev,
            ReadyQuorum::WithOutageBudget(1),
            &owner_act,
            &qsig,
            &s,
        )
        .unwrap();

        // Budget below the fault budget, too large, or zero.
        for b in [0, 2] {
            assert_eq!(
                verify_activation(
                    &cert,
                    &receipts,
                    ReadyQuorum::WithOutageBudget(b),
                    &owner_act,
                    &qsig,
                    &s
                ),
                Err(Error::InvalidReadiness)
            );
        }
        // Too few receipts.
        let three = &receipts[..3];
        let pre3 = activation_preimage(cert.body(), three).unwrap();
        let owner3 = s.statement(&owner(), pre3.to_vec(), &pre3);
        assert_eq!(
            verify_activation(&cert, three, ReadyQuorum::AllHolders, &owner3, &qsig, &s),
            Err(Error::NotEnoughReady)
        );
        // Duplicate, altered and misattributed receipts.
        let mut dup = receipts.clone();
        dup[3] = dup[2].clone();
        assert_eq!(
            verify_activation(&cert, &dup, ReadyQuorum::AllHolders, &owner_act, &qsig, &s),
            Err(Error::InvalidReadiness)
        );
        let mut altered = receipts.clone();
        altered[0].signature[9] ^= 1;
        assert_eq!(
            verify_activation(
                &cert,
                &altered,
                ReadyQuorum::AllHolders,
                &owner_act,
                &qsig,
                &s
            ),
            Err(Error::InvalidReadiness)
        );
        let mut swapped = receipts.clone();
        swapped[0].index = MemberIndex::new(2).unwrap();
        swapped[1].index = MemberIndex::new(1).unwrap();
        assert_eq!(
            verify_activation(
                &cert,
                &swapped,
                ReadyQuorum::AllHolders,
                &owner_act,
                &qsig,
                &s
            ),
            Err(Error::InvalidReadiness)
        );
        // Owner approval of different bytes, bad owner signature, bad quorum signature.
        let wrong = s.statement(&owner(), pre3.to_vec(), &pre3);
        assert_eq!(
            verify_activation(&cert, &receipts, ReadyQuorum::AllHolders, &wrong, &qsig, &s),
            Err(Error::InvalidActivationContext)
        );
        let mut bad_owner = owner_act.clone();
        bad_owner.signature[3] ^= 1;
        assert_eq!(
            verify_activation(
                &cert,
                &receipts,
                ReadyQuorum::AllHolders,
                &bad_owner,
                &qsig,
                &s
            ),
            Err(Error::InvalidSignature)
        );
        let mut bad_q = qsig.clone();
        bad_q[50] ^= 1;
        assert_eq!(
            verify_activation(
                &cert,
                &receipts,
                ReadyQuorum::AllHolders,
                &owner_act,
                &bad_q,
                &s
            ),
            Err(Error::InvalidSignature)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn receipt_decoder_is_strict(bytes in proptest::collection::vec(any::<u8>(), 0..3400)) {
            if let Ok(r) = ReadinessReceipt::decode(&bytes) {
                prop_assert_eq!(r.encode(), bytes);
            }
        }
    }
}
