//! Independently checkable attribution of a malformed unwrap response.
//!
//! The reader discloses the faulty member's transport seed. The recipient
//! checks that it matches the request, that the member signed the response,
//! and that the opened values do not match the envelope's commitments.
//!
//! A proof opens one member's response, so it is confidential to the owner or
//! arbiter who receives it. The reader re-wraps the record under a fresh
//! [`DataKey`](crate::escrow::DataKey) once the fault is settled.

use crate::cert::VerifiedCertificate;
use crate::derive::{open_response, verify_share, SealedSubsetShare, UnwrapRequest};
use crate::encoding::{Decoder, Encoder, CEREMONY_MESSAGE_CAP, ESCROW_CAP, MESSAGE_CAP};
use crate::error::{Error, ShareError};
use crate::ids::MemberIndex;
use crate::seal::xwing_pk_from_seed;

const VERSION: u8 = 2;

/// A reader's evidence that a member returned a malformed response.
///
/// Confidential to the owner or arbiter; see the module documentation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultProof {
    /// The request the member answered.
    pub request: UnwrapRequest,
    /// The signed response.
    pub share: SealedSubsetShare,
    /// The transport seed for the responding member only.
    pub fault_transport_seed: [u8; 32],
}

impl FaultProof {
    /// `02 || lp(request) || lp(share) || seed`.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.lp(&self.request.encode());
        e.lp(&self.share.encode());
        e.fixed(&self.fault_transport_seed);
        e.finish()
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
        if d.u8()? != VERSION {
            return Err(Error::InvalidEncoding);
        }
        let request = UnwrapRequest::decode(d.lp(ESCROW_CAP.saturating_mul(2))?)?;
        let share = SealedSubsetShare::decode(d.lp(MESSAGE_CAP)?)?;
        let fault_transport_seed = d.fixed()?;
        d.finish()?;
        Ok(Self {
            request,
            share,
            fault_transport_seed,
        })
    }
}

/// Why a proof does not establish a fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotAFaultReason {
    /// The request or response belongs to another context or request.
    ContextMismatch,
    /// The disclosed seed does not match the request's transport key.
    InvalidTransportProof,
    /// The response is not signed by the named member.
    InvalidSignature,
    /// The response opens to values matching the envelope.
    ValidShare,
}

/// Outcome of checking a fault proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultVerdict {
    /// The named member signed a malformed response.
    Fault(MemberIndex),
    /// The proof does not establish a fault.
    NotAFault(NotAFaultReason),
}

/// Check a fault proof against `cert`.
pub fn verify_fault_proof(cert: &VerifiedCertificate, proof: &FaultProof) -> FaultVerdict {
    let request = &proof.request;
    let share = &proof.share;
    let member = share.index();
    let ctx = cert.key_context();
    let digest = ctx.digest();
    if request.context_digest() != &digest
        || share.context_digest != digest
        || share.request_digest != request.digest()
        || request.identity().network() != ctx.network()
        || request.ciphertext().header_body().check_cert(cert).is_err()
    {
        return FaultVerdict::NotAFault(NotAFaultReason::ContextMismatch);
    }
    let bound = match (
        xwing_pk_from_seed(&proof.fault_transport_seed),
        request.tpk_for(member),
    ) {
        (Ok(derived), Ok(expected)) => derived == *expected,
        _ => false,
    };
    if !bound {
        return FaultVerdict::NotAFault(NotAFaultReason::InvalidTransportProof);
    }
    match verify_share(cert, request, share) {
        Ok(()) => {}
        Err(ShareError::ContextMismatch) => {
            return FaultVerdict::NotAFault(NotAFaultReason::ContextMismatch)
        }
        Err(ShareError::Invalid { .. }) => {
            return FaultVerdict::NotAFault(NotAFaultReason::InvalidSignature)
        }
    }
    match open_response(request, share, &proof.fault_transport_seed, cert) {
        Ok(_) => FaultVerdict::NotAFault(NotAFaultReason::ValidShare),
        Err(_) => FaultVerdict::Fault(member),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive::combine;
    use crate::derive::tests::respond;
    use crate::dst::UNWRAP_SHARE;
    use crate::encoding::Encoder;
    use crate::error::CombineError;
    use crate::escrow::tests::{cohort, record_id};
    use crate::escrow::{wrap_key, DataKey};
    use crate::seal::seal;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn malformed_responses_are_attributed_and_valid_ones_are_not() {
        let mut rng = ChaCha20Rng::from_seed([0x90; 32]);
        let c = cohort(2, 3, 0x90);
        let id = record_id(&c.cert, 11);
        let key = DataKey::generate(&mut rng);
        let ct = wrap_key(&c.cert, &id, &key, &mut rng).unwrap();
        let (req, keys) = UnwrapRequest::new(&c.cert, id, ct, &mut rng).unwrap();
        let honest = respond(&c, &req, &[1, 2], &mut rng);
        let m1 = honest[0].index();
        let m2 = honest[1].index();

        let valid = FaultProof {
            request: req.clone(),
            share: honest[0].clone(),
            fault_transport_seed: keys.fault_seed(m1).unwrap(),
        };
        assert_eq!(FaultProof::decode(&valid.encode()).unwrap(), valid);
        assert_eq!(
            verify_fault_proof(&c.cert, &valid),
            FaultVerdict::NotAFault(NotAFaultReason::ValidShare)
        );

        // Member 2 seals garbage to its transport key and signs it.
        let rd = req.digest();
        let mut info = Encoder::new();
        info.fixed(UNWRAP_SHARE);
        info.fixed(rd.as_bytes());
        info.u16(m2.get());
        let sealed = seal(
            req.tpk_for(m2).unwrap(),
            &info.finish(),
            rd.as_bytes(),
            &[1, 3, 0, 0],
            &mut rng,
        )
        .unwrap();
        let mut bad = honest[1].clone();
        bad.sealed = sealed;
        bad.signature = c.keys[1]
            .sign(
                crate::derive::UNWRAP_SHARE_CONTEXT,
                &bad.signed_message(&c.cert),
            )
            .unwrap();
        assert_eq!(
            combine(&c.cert, &req, &keys, &[honest[0].clone(), bad.clone()]).err(),
            Some(CombineError::Invalid { member: m2 })
        );
        let proof = FaultProof {
            request: req.clone(),
            share: bad.clone(),
            fault_transport_seed: keys.fault_seed(m2).unwrap(),
        };
        assert_eq!(verify_fault_proof(&c.cert, &proof), FaultVerdict::Fault(m2));

        let wrong_seed = FaultProof {
            fault_transport_seed: keys.fault_seed(m1).unwrap(),
            ..proof.clone()
        };
        assert_eq!(
            verify_fault_proof(&c.cert, &wrong_seed),
            FaultVerdict::NotAFault(NotAFaultReason::InvalidTransportProof)
        );

        let mut unsigned = proof.clone();
        unsigned.share.signature[5] ^= 1;
        assert_eq!(
            verify_fault_proof(&c.cert, &unsigned),
            FaultVerdict::NotAFault(NotAFaultReason::InvalidSignature)
        );

        let c2 = cohort(2, 3, 0x91);
        assert_eq!(
            verify_fault_proof(&c2.cert, &proof),
            FaultVerdict::NotAFault(NotAFaultReason::ContextMismatch)
        );
    }
}
