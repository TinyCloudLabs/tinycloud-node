//! Interactive unwrap: a reader asks members to re-seal their subset values
//! to per-member transport keys, then combines a covering set of responses.

use rand_core::CryptoRng;

use crate::cert::{KeyShare, VerifiedCertificate};
use crate::context::AuthorizedDerivation;
use crate::dst::{tagged_hash, tagged_hash_parts, UNWRAP_REQUEST, UNWRAP_SHARE};
use crate::encoding::{Decoder, Encoder, CEREMONY_MESSAGE_CAP, MESSAGE_CAP};
use crate::error::{CombineError, Error, ShareError};
use crate::escrow::{
    check_bundle, decode_bundle, encode_bundle, open_member_slots, unwrap_key, DataKey, EscrowMode,
    EscrowedCiphertext, RecoveredSubsets, SubsetValue,
};
use crate::identity::KeyIdentity;
use crate::ids::{MemberIndex, RequestDigest};
use crate::mldsa_thresh::{MemberSigningKey, MLDSA65_SIGNATURE_LEN};
use crate::seal::{open, seal, SealedDealing, TransportSecretKey, XWingPublicKey};
use crate::subsets::{subsets_containing, subsets_for};

const VERSION: u8 = 2;
/// FIPS 204 context of a member's unwrap response signature.
pub const UNWRAP_SHARE_CONTEXT: &[u8] = b"TC-THRESHOLD-V2-UNWRAP-SHARE";

/// The reader's per-member transport secrets for one request.
pub struct TransportKeys {
    keys: Vec<(MemberIndex, TransportSecretKey)>,
}

impl TransportKeys {
    fn generate(n: u16, rng: &mut impl CryptoRng) -> Result<Self, Error> {
        let mut keys = Vec::with_capacity(usize::from(n));
        for i in 1..=n {
            keys.push((MemberIndex::new(i)?, TransportSecretKey::generate(rng)));
        }
        Ok(Self { keys })
    }

    fn key(&self, member: MemberIndex) -> Option<&TransportSecretKey> {
        self.keys.iter().find(|(i, _)| *i == member).map(|(_, k)| k)
    }

    /// The transport seed for `member`, disclosed only inside a fault proof.
    pub fn fault_seed(&self, member: MemberIndex) -> Option<[u8; 32]> {
        self.key(member).map(|k| *k.seed())
    }
}

/// A reader's request to unwrap one envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnwrapRequest {
    pub(crate) context_digest: [u8; 32],
    pub(crate) identity: KeyIdentity,
    pub(crate) ciphertext: EscrowedCiphertext,
    pub(crate) tpks: Vec<(MemberIndex, XWingPublicKey)>,
}

impl UnwrapRequest {
    /// Build a request with fresh per-member transport keys.
    pub fn new(
        cert: &VerifiedCertificate,
        identity: KeyIdentity,
        ciphertext: EscrowedCiphertext,
        rng: &mut impl CryptoRng,
    ) -> Result<(Self, TransportKeys), Error> {
        let ctx = cert.key_context();
        if identity.network() != ctx.network() {
            return Err(Error::ContextMismatch);
        }
        ciphertext.header_body().check_cert(cert)?;
        if ciphertext.header_body().mode() == EscrowMode::QuorumReshared {
            ciphertext.verify_attestation(cert)?;
        }
        let keys = TransportKeys::generate(ctx.threshold().n(), rng)?;
        let mut tpks = Vec::with_capacity(keys.keys.len());
        for (i, k) in &keys.keys {
            tpks.push((*i, k.public_key()?));
        }
        Ok((
            Self {
                context_digest: ctx.digest(),
                identity,
                ciphertext,
                tpks,
            },
            keys,
        ))
    }

    /// `02 || ctx || lp(identity) || lp(ciphertext) || u8 count || (u16 i || tpk)*`.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.fixed(&self.context_digest);
        e.lp(self.identity.as_bytes());
        e.lp(&self.ciphertext.encode());
        e.u8(u8::try_from(self.tpks.len()).unwrap_or(u8::MAX));
        for (i, pk) in &self.tpks {
            e.u16(i.get());
            e.fixed(pk.as_bytes());
        }
        e.finish()
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
        if d.u8()? != VERSION {
            return Err(Error::InvalidEncoding);
        }
        let context_digest = d.fixed()?;
        let identity = KeyIdentity::decode(d.lp(4096)?)?;
        let ciphertext = EscrowedCiphertext::decode(d.lp(crate::encoding::ESCROW_CAP)?)?;
        let count = d.u8()?;
        let mut tpks: Vec<(MemberIndex, XWingPublicKey)> = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let i = MemberIndex::new(d.u16()?)?;
            if tpks.last().is_some_and(|(p, _)| p.get() >= i.get()) {
                return Err(Error::InvalidEncoding);
            }
            let pk: [u8; crate::seal::XWING_PUBLIC_KEY_LEN] = d.fixed()?;
            tpks.push((i, XWingPublicKey::from_bytes(&pk)?));
        }
        d.finish()?;
        Ok(Self {
            context_digest,
            identity,
            ciphertext,
            tpks,
        })
    }

    /// `TH(UNWRAP_REQUEST, encode)`.
    pub fn digest(&self) -> RequestDigest {
        RequestDigest::new(tagged_hash(UNWRAP_REQUEST, &self.encode()))
    }

    /// Identity being unwrapped.
    pub fn identity(&self) -> &KeyIdentity {
        &self.identity
    }

    /// Envelope being unwrapped.
    pub fn ciphertext(&self) -> &EscrowedCiphertext {
        &self.ciphertext
    }

    /// Key-context digest the request is bound to.
    pub fn context_digest(&self) -> &[u8; 32] {
        &self.context_digest
    }

    /// Transport public key for `member`.
    pub fn tpk_for(&self, member: MemberIndex) -> Result<&XWingPublicKey, Error> {
        self.tpks
            .iter()
            .find(|(i, _)| *i == member)
            .map(|(_, pk)| pk)
            .ok_or(Error::InvalidIndex)
    }
}

/// One member's signed, re-sealed subset values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedSubsetShare {
    pub(crate) index: MemberIndex,
    pub(crate) context_digest: [u8; 32],
    pub(crate) request_digest: RequestDigest,
    pub(crate) sealed: SealedDealing,
    pub(crate) signature: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl SealedSubsetShare {
    /// `02 || u16 i || ctx || request || sealed || signature`.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.u16(self.index.get());
        e.fixed(&self.context_digest);
        e.fixed(self.request_digest.as_bytes());
        self.sealed.encode_into(&mut e);
        e.fixed(self.signature.as_slice());
        e.finish()
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, MESSAGE_CAP)?;
        if d.u8()? != VERSION {
            return Err(Error::InvalidEncoding);
        }
        let index = MemberIndex::new(d.u16()?)?;
        let context_digest = d.fixed()?;
        let request_digest = RequestDigest::new(d.fixed()?);
        let sealed = SealedDealing::decode_from(&mut d)?;
        let signature = Box::new(d.fixed::<MLDSA65_SIGNATURE_LEN>()?);
        d.finish()?;
        Ok(Self {
            index,
            context_digest,
            request_digest,
            sealed,
            signature,
        })
    }

    /// Responding member.
    pub fn index(&self) -> MemberIndex {
        self.index
    }

    pub(crate) fn signed_message(&self, cert: &VerifiedCertificate) -> [u8; 32] {
        share_preimage(&self.request_digest, cert, self.index, &self.sealed)
    }
}

fn share_preimage(
    request: &RequestDigest,
    cert: &VerifiedCertificate,
    index: MemberIndex,
    sealed: &SealedDealing,
) -> [u8; 32] {
    tagged_hash_parts(
        UNWRAP_SHARE,
        &[
            request.as_bytes(),
            cert.digest().as_bytes(),
            &index.get().to_be_bytes(),
            &sealed.encode(),
        ],
    )
}

pub(crate) fn transport_info(request: &RequestDigest, index: MemberIndex) -> Vec<u8> {
    let mut e = Encoder::new();
    e.fixed(UNWRAP_SHARE);
    e.fixed(request.as_bytes());
    e.u16(index.get());
    e.finish()
}

/// Open a response with the member's transport seed and check its values.
pub(crate) fn open_response(
    request: &UnwrapRequest,
    share: &SealedSubsetShare,
    transport_seed: &[u8; 32],
    cert: &VerifiedCertificate,
) -> Result<Vec<SubsetValue>, Error> {
    let pt = open(
        transport_seed,
        &transport_info(&share.request_digest, share.index),
        share.request_digest.as_bytes(),
        &share.sealed,
    )?;
    let values = decode_bundle(&pt)?;
    let expected = subsets_containing(share.index, cert.key_context().threshold());
    check_bundle(
        request.ciphertext.header_body(),
        &request.identity,
        &values,
        &expected,
    )?;
    Ok(values)
}

/// Answer an authorized request with this member's re-sealed subset values.
pub fn issue_share(
    auth: &AuthorizedDerivation,
    cert: &VerifiedCertificate,
    share: &KeyShare,
    key: &MemberSigningKey,
    rng: &mut impl CryptoRng,
) -> Result<SealedSubsetShare, Error> {
    let request = &auth.request;
    let ctx = cert.key_context();
    if share.context() != ctx || request.context_digest != ctx.digest() {
        return Err(Error::ContextMismatch);
    }
    let me = share.index();
    if key.verifying_key() != cert.member(me)?.mldsa65_vk {
        return Err(Error::WrongIdentity);
    }
    let ct = &request.ciphertext;
    ct.header_body().check_cert(cert)?;
    if ct.header_body().mode() == EscrowMode::QuorumReshared {
        ct.verify_attestation(cert)?;
    }
    let values = open_member_slots(
        ct,
        &request.identity,
        me,
        share.epoch_xwing_secret().seed(),
        ctx.threshold(),
    )?;
    let request_digest = request.digest();
    let sealed = seal(
        request.tpk_for(me)?,
        &transport_info(&request_digest, me),
        request_digest.as_bytes(),
        &encode_bundle(&values),
        rng,
    )?;
    let signature = key.sign(
        UNWRAP_SHARE_CONTEXT,
        &share_preimage(&request_digest, cert, me, &sealed),
    )?;
    Ok(SealedSubsetShare {
        index: me,
        context_digest: request.context_digest,
        request_digest,
        sealed,
        signature,
    })
}

/// Check a response's binding and member signature.
pub fn verify_share(
    cert: &VerifiedCertificate,
    request: &UnwrapRequest,
    share: &SealedSubsetShare,
) -> Result<(), ShareError> {
    let ctx = cert.key_context().digest();
    if request.context_digest != ctx
        || share.context_digest != ctx
        || share.request_digest != request.digest()
    {
        return Err(ShareError::ContextMismatch);
    }
    let invalid = ShareError::Invalid {
        member: share.index,
    };
    let member = cert.member(share.index).map_err(|_| invalid.clone())?;
    member
        .mldsa65_vk
        .verify(
            UNWRAP_SHARE_CONTEXT,
            &share.signed_message(cert),
            &share.signature,
        )
        .map_err(|_| invalid)
}

/// Combine responses covering every subset into the data key.
pub fn combine(
    cert: &VerifiedCertificate,
    request: &UnwrapRequest,
    keys: &TransportKeys,
    shares: &[SealedSubsetShare],
) -> Result<DataKey, CombineError> {
    let th = cert.key_context().threshold();
    if shares.len() > usize::from(th.n()).saturating_mul(2) {
        return Err(CombineError::TooManyShares);
    }
    let ctx = cert.key_context().digest();
    if request.context_digest != ctx {
        return Err(CombineError::ContextMismatch);
    }
    let request_digest = request.digest();
    if let Some(first) = shares.first() {
        if shares.iter().any(|s| {
            s.context_digest != first.context_digest || s.request_digest != first.request_digest
        }) {
            return Err(CombineError::MixedContexts);
        }
        if first.context_digest != ctx || first.request_digest != request_digest {
            return Err(CombineError::ContextMismatch);
        }
    }
    let mut seen: Vec<MemberIndex> = Vec::with_capacity(shares.len());
    let mut values: Vec<SubsetValue> = Vec::new();
    for share in shares {
        let member = share.index;
        verify_share(cert, request, share).map_err(|e| match e {
            ShareError::ContextMismatch => CombineError::ContextMismatch,
            ShareError::Invalid { member } => CombineError::Invalid { member },
        })?;
        if seen.contains(&member) {
            continue;
        }
        seen.push(member);
        let seed = keys
            .key(member)
            .map(|k| *k.seed())
            .ok_or(CombineError::Invalid { member })?;
        let opened = open_response(request, share, &seed, cert)
            .map_err(|_| CombineError::Invalid { member })?;
        for v in opened {
            match values.iter().find(|x| x.mask == v.mask) {
                Some(existing) => {
                    if !bool::from(existing.same(&v)) {
                        return Err(CombineError::Invalid { member });
                    }
                }
                None => values.push(v),
            }
        }
    }
    values.sort_by_key(|v| v.mask.get());
    let masks: Vec<_> = values.iter().map(|v| v.mask).collect();
    if masks != subsets_for(th) {
        return Err(CombineError::NotEnoughShares);
    }
    unwrap_key(
        cert,
        &request.identity,
        &request.ciphertext,
        &RecoveredSubsets { values },
    )
    .map_err(|_| CombineError::InvalidCiphertext)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::escrow::tests::{cohort, record_id, session_id, Cohort};
    use crate::escrow::wrap_key;
    use crate::ids::{KeyPath, KeyVersion};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    pub(crate) fn authorize(req: &UnwrapRequest) -> AuthorizedDerivation {
        let id = req.identity();
        AuthorizedDerivation::from_capability_check(
            req.clone(),
            id.network(),
            id.key_path(),
            id.key_version(),
        )
        .unwrap()
    }

    pub(crate) fn respond(
        c: &Cohort,
        req: &UnwrapRequest,
        members: &[u16],
        rng: &mut ChaCha20Rng,
    ) -> Vec<SealedSubsetShare> {
        let auth = authorize(req);
        members
            .iter()
            .map(|&i| {
                let p = usize::from(i - 1);
                issue_share(&auth, &c.cert, &c.shares[p], &c.keys[p], rng).unwrap()
            })
            .collect()
    }

    #[test]
    fn any_quorum_unwraps_record_and_session_keys() {
        let mut rng = ChaCha20Rng::from_seed([0x80; 32]);
        for (t, n) in [(2u16, 3u16), (3, 4)] {
            let c = cohort(t, n, 0x80);
            for id in [record_id(&c.cert, 7), session_id(&c.cert)] {
                let key = DataKey::generate(&mut rng);
                let ct = wrap_key(&c.cert, &id, &key, &mut rng).unwrap();
                let (req, keys) = UnwrapRequest::new(&c.cert, id, ct, &mut rng).unwrap();
                assert_eq!(UnwrapRequest::decode(&req.encode()).unwrap(), req);
                for active in crate::subsets::active_sets(c.cert.key_context().threshold()) {
                    let members: Vec<u16> = active.members().map(|m| m.get()).collect();
                    let shares = respond(&c, &req, &members, &mut rng);
                    for s in &shares {
                        assert_eq!(SealedSubsetShare::decode(&s.encode()).unwrap(), *s);
                        verify_share(&c.cert, &req, s).unwrap();
                    }
                    assert_eq!(combine(&c.cert, &req, &keys, &shares).unwrap(), key);
                    if members.len() > 1 {
                        assert_eq!(
                            combine(&c.cert, &req, &keys, &shares[1..]).err(),
                            Some(CombineError::NotEnoughShares)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn combine_bounds_and_context_checks() {
        let mut rng = ChaCha20Rng::from_seed([0x81; 32]);
        let c = cohort(2, 3, 0x81);
        let id = record_id(&c.cert, 8);
        let key = DataKey::generate(&mut rng);
        let ct = wrap_key(&c.cert, &id, &key, &mut rng).unwrap();
        let (req, keys) = UnwrapRequest::new(&c.cert, id.clone(), ct.clone(), &mut rng).unwrap();
        let shares = respond(&c, &req, &[1, 2], &mut rng);
        let many: Vec<_> = shares.iter().cycle().take(7).cloned().collect();
        assert_eq!(
            combine(&c.cert, &req, &keys, &many).err(),
            Some(CombineError::TooManyShares)
        );
        let dup: Vec<_> = shares.iter().cycle().take(4).cloned().collect();
        assert_eq!(combine(&c.cert, &req, &keys, &dup).unwrap(), key);

        let (req2, _) = UnwrapRequest::new(&c.cert, id, ct, &mut rng).unwrap();
        let other = respond(&c, &req2, &[3], &mut rng);
        let mixed = vec![shares[0].clone(), other[0].clone()];
        assert_eq!(
            combine(&c.cert, &req, &keys, &mixed).err(),
            Some(CombineError::MixedContexts)
        );
        assert_eq!(
            combine(&c.cert, &req, &keys, &other).err(),
            Some(CombineError::ContextMismatch)
        );
        assert_eq!(
            verify_share(&c.cert, &req, &other[0]),
            Err(ShareError::ContextMismatch)
        );

        let mut forged = shares[1].clone();
        forged.signature[0] ^= 1;
        let member = forged.index;
        assert_eq!(
            verify_share(&c.cert, &req, &forged),
            Err(ShareError::Invalid { member })
        );
        assert_eq!(
            combine(&c.cert, &req, &keys, &[shares[0].clone(), forged]).err(),
            Some(CombineError::Invalid { member })
        );
    }

    #[test]
    fn members_refuse_wrong_keys_and_foreign_envelopes() {
        let mut rng = ChaCha20Rng::from_seed([0x82; 32]);
        let c = cohort(2, 3, 0x82);
        let id = session_id(&c.cert);
        let ct = wrap_key(&c.cert, &id, &DataKey::generate(&mut rng), &mut rng).unwrap();
        let (req, _) = UnwrapRequest::new(&c.cert, id.clone(), ct.clone(), &mut rng).unwrap();
        let auth = authorize(&req);
        assert_eq!(
            issue_share(&auth, &c.cert, &c.shares[0], &c.keys[1], &mut rng).err(),
            Some(Error::WrongIdentity)
        );
        let c2 = cohort(2, 3, 0x83);
        assert_eq!(
            UnwrapRequest::new(&c2.cert, id, ct, &mut rng).err(),
            Some(Error::ContextMismatch)
        );
        assert_eq!(
            issue_share(&auth, &c2.cert, &c2.shares[0], &c2.keys[0], &mut rng).err(),
            Some(Error::ContextMismatch)
        );
    }

    #[test]
    fn capability_check_rejects_a_different_tuple() {
        let mut rng = ChaCha20Rng::from_seed([0x84; 32]);
        let c = cohort(2, 3, 0x84);
        let id = record_id(&c.cert, 9);
        let ct = wrap_key(&c.cert, &id, &DataKey::generate(&mut rng), &mut rng).unwrap();
        let (req, _) = UnwrapRequest::new(&c.cert, id.clone(), ct, &mut rng).unwrap();
        assert!(AuthorizedDerivation::from_capability_check(
            req.clone(),
            id.network(),
            &KeyPath::new("kv/other").unwrap(),
            id.key_version(),
        )
        .is_err());
        assert!(AuthorizedDerivation::from_capability_check(
            req,
            id.network(),
            id.key_path(),
            KeyVersion::new(2),
        )
        .is_err());
    }

    #[test]
    fn decoders_reject_trailing_bytes() {
        let mut rng = ChaCha20Rng::from_seed([0x85; 32]);
        let c = cohort(2, 3, 0x85);
        let id = record_id(&c.cert, 10);
        let ct = wrap_key(&c.cert, &id, &DataKey::generate(&mut rng), &mut rng).unwrap();
        let (req, _) = UnwrapRequest::new(&c.cert, id, ct, &mut rng).unwrap();
        let share = respond(&c, &req, &[2], &mut rng).remove(0);
        let mut b = req.encode();
        b.push(0);
        assert!(UnwrapRequest::decode(&b).is_err());
        let mut b = share.encode();
        b.push(0);
        assert!(SealedSubsetShare::decode(&b).is_err());
    }
}
