//! Network certificates, certificate lineage and bound key shares.
//!
//! A [`CertificateBody`] commits to the cohort, the quorum ML-DSA-65 verifying
//! key and one hash per subset public vector. The owner signs the body digest;
//! successors within one escrow root also carry a quorum signature from the
//! preceding cohort, kept outside the body in [`SignedCertificate`].

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ceremony::{
    decode_opt_digest, encode_opt_digest, text, verify_signature, DidSignatureVerifier,
    TrustAnchor, SIGNATURE_CAP,
};
use crate::context::KeyContext;
use crate::dst::{
    sha256, tagged_hash, tagged_hash_parts, CERT_STATEMENT, NETWORK_CERT, SUCCESSION_ATTEST,
};
use crate::encoding::{Decoder, Encoder, CEREMONY_MESSAGE_CAP};
use crate::error::{CertError, Error};
use crate::ids::{
    CertDigest, Did, Epoch, MemberIndex, NetworkUrn, RekeyCounter, SubsetMask, Threshold,
    TranscriptHash, MAX_MEMBERS,
};
use crate::lattice::{expand_a, pack_poly_q_vec, PK_LEN, SIG_LEN, VECK_Q_BYTES};
use crate::mldsa_thresh::{
    subset_public, verify_mldsa65, MemberVerifyingKey, SigningCohort, SigningShare,
};
use crate::seal::{xwing_pk_from_seed, EpochXWingSecretKey, XWingPublicKey, XWING_PUBLIC_KEY_LEN};
use crate::subsets::{subsets_containing, subsets_for};

const VERSION: u8 = 2;
/// FIPS 204 context of the predecessor quorum's succession signature.
pub const SUCCESSION_CONTEXT: &[u8] = SUCCESSION_ATTEST;
/// Largest encoded [`CandidateShare`].
pub const CANDIDATE_SHARE_CAP: usize = 398;
/// Largest encoded [`SignedCertificate`].
pub const SIGNED_CERTIFICATE_CAP: usize = CEREMONY_MESSAGE_CAP;

/// A certified member: identity, long-term signing key and epoch escrow key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertMember {
    /// Member position.
    pub index: MemberIndex,
    /// Member node identity.
    pub node: Did,
    /// Member signing key.
    pub mldsa65_vk: MemberVerifyingKey,
    /// Epoch escrow encapsulation key generated in the ceremony.
    pub epoch_xwing_pk: XWingPublicKey,
}

/// Public output of a key ceremony.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicMaterial {
    threshold: Threshold,
    quorum_verifying_key: Box<[u8; PK_LEN]>,
    subset_t_hashes: Vec<(SubsetMask, [u8; 32])>,
    members: Vec<CertMember>,
}

impl PublicMaterial {
    /// Assemble and validate ceremony output.
    pub(crate) fn new(
        threshold: Threshold,
        quorum_verifying_key: [u8; PK_LEN],
        subset_t_hashes: Vec<(SubsetMask, [u8; 32])>,
        members: Vec<CertMember>,
    ) -> Result<Self, CertError> {
        let material = Self {
            threshold,
            quorum_verifying_key: Box::new(quorum_verifying_key),
            subset_t_hashes,
            members,
        };
        material.validate()?;
        Ok(material)
    }

    fn validate(&self) -> Result<(), CertError> {
        self.threshold.check_cohort_budget()?;
        let n = self.threshold.n();
        if self.members.len() != usize::from(n) {
            return Err(CertError::InvalidMembers);
        }
        for (position, member) in self.members.iter().enumerate() {
            if usize::from(member.index.get()) != position.wrapping_add(1) {
                return Err(CertError::InvalidMembers);
            }
            let duplicate = self.members.iter().take(position).any(|other| {
                other.node == member.node
                    || other.mldsa65_vk == member.mldsa65_vk
                    || other.epoch_xwing_pk == member.epoch_xwing_pk
            });
            if duplicate {
                return Err(CertError::InvalidMembers);
            }
        }
        let masks: Vec<SubsetMask> = self.subset_t_hashes.iter().map(|(m, _)| *m).collect();
        if masks != subsets_for(self.threshold) {
            return Err(CertError::InvalidCommitments);
        }
        Ok(())
    }

    /// Threshold and cohort size.
    pub fn threshold(&self) -> Threshold {
        self.threshold
    }

    /// Quorum ML-DSA-65 verifying key.
    pub fn quorum_verifying_key(&self) -> &[u8; PK_LEN] {
        &self.quorum_verifying_key
    }

    /// `SHA-256(pack(t_U))` per subset in canonical order.
    pub fn subset_t_hashes(&self) -> &[(SubsetMask, [u8; 32])] {
        &self.subset_t_hashes
    }

    /// Index-ordered members.
    pub fn members(&self) -> &[CertMember] {
        &self.members
    }
}

/// Hash of a packed subset public vector.
pub(crate) fn subset_t_hash(t_u: &crate::lattice::VecK) -> [u8; 32] {
    let mut packed = Vec::with_capacity(VECK_Q_BYTES);
    pack_poly_q_vec(t_u, &mut packed);
    sha256(&packed)
}

/// Immutable certificate body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateBody {
    network: NetworkUrn,
    owner: Did,
    rekey: RekeyCounter,
    epoch: Epoch,
    genesis_t: u16,
    material: PublicMaterial,
    transcript: TranscriptHash,
    previous: Option<CertDigest>,
    previous_qvk: Option<Box<[u8; PK_LEN]>>,
}

impl CertificateBody {
    /// Assemble a body; structural rules are enforced here and on decode.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        network: NetworkUrn,
        owner: Did,
        rekey: RekeyCounter,
        epoch: Epoch,
        genesis_t: u16,
        material: PublicMaterial,
        transcript: TranscriptHash,
        previous: Option<(CertDigest, [u8; PK_LEN])>,
    ) -> Result<Self, CertError> {
        let (previous, previous_qvk) = match previous {
            Some((digest, qvk)) => (Some(digest), Some(Box::new(qvk))),
            None => (None, None),
        };
        let body = Self {
            network,
            owner,
            rekey,
            epoch,
            genesis_t,
            material,
            transcript,
            previous,
            previous_qvk,
        };
        body.validate()?;
        Ok(body)
    }

    fn validate(&self) -> Result<(), CertError> {
        self.material.validate()?;
        let t = self.material.threshold.t();
        if self.genesis_t == 0 || self.genesis_t > MAX_MEMBERS {
            return Err(CertError::InvalidLineage);
        }
        match (&self.previous, &self.previous_qvk) {
            (None, None) => {
                if self.epoch.get() != 0 || self.rekey.get() != 0 || self.genesis_t != t {
                    return Err(CertError::InvalidLineage);
                }
            }
            (Some(_), Some(prev_qvk)) => {
                if self.epoch.get() == 0
                    || bool::from(
                        prev_qvk
                            .as_slice()
                            .ct_eq(self.material.quorum_verifying_key.as_slice()),
                    )
                {
                    return Err(CertError::InvalidLineage);
                }
            }
            _ => return Err(CertError::InvalidLineage),
        }
        Ok(())
    }

    /// Canonical version-two encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.lp(self.network.as_bytes());
        e.lp(self.owner.as_bytes());
        e.u64(self.rekey.get());
        e.u64(self.epoch.get());
        e.u16(self.genesis_t);
        e.u16(self.material.threshold.t());
        e.u16(self.material.threshold.n());
        e.count_u16(self.material.members.len());
        for m in &self.material.members {
            e.u16(m.index.get());
            e.lp(m.node.as_bytes());
            e.fixed(m.mldsa65_vk.as_bytes());
            e.fixed(m.epoch_xwing_pk.as_bytes());
        }
        e.fixed(self.material.quorum_verifying_key.as_slice());
        e.count_u16(self.material.subset_t_hashes.len());
        for (mask, hash) in &self.material.subset_t_hashes {
            e.u8(mask.get());
            e.fixed(hash);
        }
        e.fixed(self.transcript.as_bytes());
        encode_opt_digest(&mut e, self.previous.as_ref());
        e.u8(u8::from(self.previous_qvk.is_some()));
        if let Some(qvk) = &self.previous_qvk {
            e.fixed(qvk.as_slice());
        }
        e.finish()
    }

    /// Strict canonical decoding with every structural rule applied.
    pub fn decode(bytes: &[u8]) -> Result<Self, CertError> {
        let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
        let body = Self::decode_from(&mut d)?;
        d.finish()?;
        Ok(body)
    }

    fn decode_from(d: &mut Decoder<'_>) -> Result<Self, CertError> {
        if d.u8()? != VERSION {
            return Err(Error::InvalidEncoding.into());
        }
        let network = NetworkUrn::new(text(d.lp(1024)?)?)?;
        let owner = Did::new(text(d.lp(256)?)?)?;
        let rekey = RekeyCounter::new(d.u64()?);
        let epoch = Epoch::new(d.u64()?);
        let genesis_t = d.u16()?;
        let threshold = Threshold::new(d.u16()?, d.u16()?)?;
        let count = d.u16()?;
        if count != threshold.n() {
            return Err(CertError::InvalidMembers);
        }
        let mut members = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let index = MemberIndex::new(d.u16()?)?;
            let node = Did::new(text(d.lp(256)?)?)?;
            let mldsa65_vk = MemberVerifyingKey::from_bytes(d.fixed()?);
            let epoch_xwing_pk = XWingPublicKey::from_bytes(&d.fixed::<XWING_PUBLIC_KEY_LEN>()?)?;
            members.push(CertMember {
                index,
                node,
                mldsa65_vk,
                epoch_xwing_pk,
            });
        }
        let qvk: [u8; PK_LEN] = d.fixed()?;
        let subset_count = d.u16()?;
        if usize::from(subset_count) != subsets_for(threshold).len() {
            return Err(CertError::InvalidCommitments);
        }
        let mut subset_t_hashes = Vec::with_capacity(usize::from(subset_count));
        for _ in 0..subset_count {
            let mask = SubsetMask::new(d.u8()?)?;
            subset_t_hashes.push((mask, d.fixed()?));
        }
        let transcript = TranscriptHash::new(d.fixed()?);
        let previous = decode_opt_digest(d)?;
        let previous_qvk = match d.u8()? {
            0 => None,
            1 => Some(Box::new(d.fixed::<PK_LEN>()?)),
            _ => return Err(Error::InvalidEncoding.into()),
        };
        let body = Self {
            network,
            owner,
            rekey,
            epoch,
            genesis_t,
            material: PublicMaterial {
                threshold,
                quorum_verifying_key: Box::new(qvk),
                subset_t_hashes,
                members,
            },
            transcript,
            previous,
            previous_qvk,
        };
        body.validate()?;
        Ok(body)
    }

    /// `TH(NETWORK_CERT, encode())`.
    pub fn digest(&self) -> CertDigest {
        CertDigest::new(tagged_hash(NETWORK_CERT, &self.encode()))
    }

    /// Owner signing preimage `TH(CERT_STATEMENT, digest)`.
    pub fn owner_statement(&self) -> [u8; 32] {
        tagged_hash(CERT_STATEMENT, self.digest().as_bytes())
    }

    /// Certified network.
    pub fn network(&self) -> &NetworkUrn {
        &self.network
    }

    /// Certifying owner.
    pub fn owner(&self) -> &Did {
        &self.owner
    }

    /// Escrow root counter.
    pub fn rekey(&self) -> RekeyCounter {
        self.rekey
    }

    /// Epoch.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Threshold of the cohort that created the current escrow root.
    pub fn genesis_t(&self) -> u16 {
        self.genesis_t
    }

    /// Ceremony output.
    pub fn material(&self) -> &PublicMaterial {
        &self.material
    }

    /// Index-ordered members.
    pub fn members(&self) -> &[CertMember] {
        &self.material.members
    }

    /// Final ceremony transcript hash.
    pub fn transcript(&self) -> TranscriptHash {
        self.transcript
    }

    /// Predecessor digest, absent only at genesis.
    pub fn previous(&self) -> Option<CertDigest> {
        self.previous
    }

    /// Predecessor quorum verifying key, absent only at genesis.
    pub fn previous_qvk(&self) -> Option<&[u8; PK_LEN]> {
        self.previous_qvk.as_deref()
    }
}

/// Predecessor quorum signing preimage: `TH(SUCCESSION_ATTEST, previous || next)`.
pub fn succession_preimage(previous: &CertDigest, next: &CertDigest) -> [u8; 32] {
    tagged_hash_parts(SUCCESSION_ATTEST, &[previous.as_bytes(), next.as_bytes()])
}

/// Certificate body plus owner signature and optional predecessor quorum signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedCertificate {
    /// Immutable body.
    pub body: CertificateBody,
    /// Owner signature over [`CertificateBody::owner_statement`].
    pub owner_signature: Vec<u8>,
    /// Predecessor quorum signature over [`succession_preimage`].
    pub previous_quorum_signature: Option<Box<[u8; SIG_LEN]>>,
}

impl SignedCertificate {
    /// `lp(body) || lp(owner_signature) || opt(previous_quorum_signature)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.lp(&self.body.encode());
        e.lp(&self.owner_signature);
        e.u8(u8::from(self.previous_quorum_signature.is_some()));
        if let Some(sig) = &self.previous_quorum_signature {
            e.fixed(sig.as_slice());
        }
        e.finish()
    }

    /// Strict canonical decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, CertError> {
        let mut d = Decoder::with_cap(bytes, SIGNED_CERTIFICATE_CAP)?;
        let body = CertificateBody::decode(d.lp(SIGNED_CERTIFICATE_CAP)?)?;
        let owner_signature = d.lp(SIGNATURE_CAP)?.to_vec();
        let previous_quorum_signature = match d.u8()? {
            0 => None,
            1 => Some(Box::new(d.fixed::<SIG_LEN>()?)),
            _ => return Err(Error::InvalidEncoding.into()),
        };
        d.finish()?;
        Ok(Self {
            body,
            owner_signature,
            previous_quorum_signature,
        })
    }
}

/// A certificate whose owner signature, anchor and quorum attestation verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCertificate {
    signed: SignedCertificate,
    anchor: TrustAnchor,
    digest: CertDigest,
    context: KeyContext,
}

/// Verify one certificate under the caller's anchor.
///
/// Checks the anchor, the owner signature and, when present, the predecessor
/// quorum signature under the body's `previous_qvk`. Genesis and rekey forms
/// carry no quorum signature and require `genesis_t == t`.
pub fn verify_certificate(
    anchor: &TrustAnchor,
    signed: &SignedCertificate,
    v: &impl DidSignatureVerifier,
) -> Result<VerifiedCertificate, CertError> {
    let body = &signed.body;
    body.validate()?;
    if body.owner != anchor.expected_owner || body.network != anchor.network {
        return Err(CertError::AnchorMismatch);
    }
    let digest = body.digest();
    verify_signature(
        v,
        &anchor.expected_owner,
        &body.owner_statement(),
        &signed.owner_signature,
    )
    .map_err(|_| CertError::InvalidSignature)?;
    match (
        &signed.previous_quorum_signature,
        body.previous,
        body.previous_qvk(),
    ) {
        (None, None, None) => {}
        (None, Some(_), Some(_)) => {
            if body.genesis_t != body.material.threshold.t() || body.rekey.get() == 0 {
                return Err(CertError::InvalidLineage);
            }
        }
        (Some(sig), Some(previous), Some(prev_qvk)) => {
            let preimage = succession_preimage(&previous, &digest);
            if !verify_mldsa65(prev_qvk, SUCCESSION_CONTEXT, &preimage, sig) {
                return Err(CertError::InvalidSignature);
            }
        }
        _ => return Err(CertError::InvalidLineage),
    }
    let context = KeyContext {
        network: body.network.clone(),
        rekey: body.rekey,
        epoch: body.epoch,
        certificate: digest,
        threshold: body.material.threshold,
    };
    Ok(VerifiedCertificate {
        signed: signed.clone(),
        anchor: anchor.clone(),
        digest,
        context,
    })
}

/// Verify `next` as the exact successor of the pinned `previous` certificate.
pub fn verify_successor(
    previous: &VerifiedCertificate,
    next: &SignedCertificate,
    v: &impl DidSignatureVerifier,
) -> Result<VerifiedCertificate, CertError> {
    let verified = verify_certificate(&previous.anchor, next, v)?;
    let p = previous.body();
    let b = verified.body();
    let epoch = p.epoch.checked_next()?;
    if b.previous != Some(previous.digest)
        || b.previous_qvk() != Some(p.material.quorum_verifying_key.as_ref())
        || b.epoch != epoch
    {
        return Err(CertError::InvalidLineage);
    }
    let succession = next.previous_quorum_signature.is_some();
    if succession {
        if b.rekey != p.rekey || b.genesis_t != p.genesis_t {
            return Err(CertError::InvalidLineage);
        }
    } else if b.rekey != p.rekey.checked_next()? {
        return Err(CertError::InvalidLineage);
    }
    Ok(verified)
}

impl VerifiedCertificate {
    /// Verified body.
    pub fn body(&self) -> &CertificateBody {
        &self.signed.body
    }

    /// Verified signed certificate.
    pub fn signed(&self) -> &SignedCertificate {
        &self.signed
    }

    /// Body digest.
    pub fn digest(&self) -> CertDigest {
        self.digest
    }

    /// Anchor supplied at verification.
    pub fn anchor(&self) -> &TrustAnchor {
        &self.anchor
    }

    /// Key context established by this certificate.
    pub fn key_context(&self) -> &KeyContext {
        &self.context
    }

    /// Member by index.
    pub fn member(&self, index: MemberIndex) -> Result<&CertMember, Error> {
        self.body()
            .members()
            .iter()
            .find(|m| m.index == index)
            .ok_or(Error::InvalidIndex)
    }

    /// Quorum ML-DSA-65 verifying key.
    pub fn quorum_verifying_key(&self) -> &[u8; PK_LEN] {
        self.body().material.quorum_verifying_key()
    }

    /// Signing cohort for threshold signing under this certificate.
    pub fn signing_cohort(&self) -> Result<SigningCohort, Error> {
        SigningCohort::new(
            self.digest,
            self.body().material.threshold,
            *self.quorum_verifying_key(),
            self.body()
                .members()
                .iter()
                .map(|m| (m.index, m.mldsa65_vk.clone()))
                .collect(),
        )
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SubsetSeed {
    #[zeroize(skip)]
    mask: SubsetMask,
    seed: Zeroizing<[u8; 32]>,
}

/// Private ceremony output for one member, pending certificate binding.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CandidateShare {
    #[zeroize(skip)]
    transcript: TranscriptHash,
    #[zeroize(skip)]
    index: MemberIndex,
    subsets: Vec<SubsetSeed>,
    epoch_xwing_seed: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for CandidateShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CandidateShare")
            .field("transcript", &self.transcript)
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

impl CandidateShare {
    pub(crate) fn new(
        transcript: TranscriptHash,
        index: MemberIndex,
        subsets: Vec<(SubsetMask, Zeroizing<[u8; 32]>)>,
        epoch_xwing_seed: Zeroizing<[u8; 32]>,
    ) -> Result<Self, Error> {
        let share = Self {
            transcript,
            index,
            subsets: subsets
                .into_iter()
                .map(|(mask, seed)| SubsetSeed { mask, seed })
                .collect(),
            epoch_xwing_seed,
        };
        share.check_masks()?;
        Ok(share)
    }

    fn check_masks(&self) -> Result<(), Error> {
        if self.subsets.is_empty() {
            return Err(Error::InvalidSubsetMask);
        }
        let mut previous = 0u8;
        for entry in &self.subsets {
            if entry.mask.get() <= previous || !entry.mask.contains(self.index) {
                return Err(Error::InvalidSubsetMask);
            }
            previous = entry.mask.get();
        }
        Ok(())
    }

    /// Ceremony transcript this share came from.
    pub fn transcript(&self) -> TranscriptHash {
        self.transcript
    }

    /// Member position.
    pub fn index(&self) -> MemberIndex {
        self.index
    }

    /// `02 || transcript || index || count || [(mask, seed)] || epoch_xwing_seed`.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.fixed(self.transcript.as_bytes());
        e.u16(self.index.get());
        e.count_u8(self.subsets.len());
        for entry in &self.subsets {
            e.u8(entry.mask.get());
            e.fixed(entry.seed.as_slice());
        }
        e.fixed(self.epoch_xwing_seed.as_slice());
        Zeroizing::new(e.finish())
    }

    /// Strict decoding of at most [`CANDIDATE_SHARE_CAP`] bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, CANDIDATE_SHARE_CAP)?;
        if d.u8()? != VERSION {
            return Err(Error::InvalidEncoding);
        }
        let transcript = TranscriptHash::new(d.fixed()?);
        let index = MemberIndex::new(d.u16()?)?;
        let count = d.u8()?;
        let mut subsets = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let mask = SubsetMask::new(d.u8()?)?;
            subsets.push((mask, Zeroizing::new(d.fixed()?)));
        }
        let epoch_xwing_seed = Zeroizing::new(d.fixed()?);
        d.finish()?;
        Self::new(transcript, index, subsets, epoch_xwing_seed)
    }
}

/// A member share bound to a verified certificate.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyShare {
    #[zeroize(skip)]
    context: KeyContext,
    #[zeroize(skip)]
    index: MemberIndex,
    subsets: Vec<SubsetSeed>,
    epoch_xwing_seed: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyShare")
            .field("context", &self.context)
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

impl KeyShare {
    /// Bind a candidate to its certificate after re-deriving every public value.
    pub(crate) fn bind(
        mut candidate: CandidateShare,
        cert: &VerifiedCertificate,
    ) -> Result<Self, Error> {
        let body = cert.body();
        if candidate.transcript != body.transcript {
            return Err(Error::CandidateMismatch);
        }
        let threshold = body.material.threshold;
        let member = cert.member(candidate.index)?;
        let masks: Vec<SubsetMask> = candidate.subsets.iter().map(|entry| entry.mask).collect();
        if masks != subsets_containing(candidate.index, threshold) {
            return Err(Error::InvalidSubsetMask);
        }
        let mut rho = [0u8; 32];
        rho.copy_from_slice(
            body.material
                .quorum_verifying_key
                .get(..32)
                .unwrap_or(&[0; 32]),
        );
        let a_hat = expand_a(&rho);
        for entry in &candidate.subsets {
            let expected = body
                .material
                .subset_t_hashes
                .iter()
                .find(|(m, _)| *m == entry.mask)
                .map(|(_, h)| h)
                .ok_or(Error::InvalidSubsetMask)?;
            let mut t_u = subset_public(&a_hat, &entry.seed);
            let hash = subset_t_hash(&t_u);
            t_u.zeroize();
            if !bool::from(hash.ct_eq(expected)) {
                return Err(Error::InvalidShareCommitment);
            }
        }
        if xwing_pk_from_seed(&candidate.epoch_xwing_seed)? != member.epoch_xwing_pk {
            return Err(Error::InvalidKemKey);
        }
        Ok(Self {
            context: cert.key_context().clone(),
            index: candidate.index,
            subsets: core::mem::take(&mut candidate.subsets),
            epoch_xwing_seed: core::mem::take(&mut candidate.epoch_xwing_seed),
        })
    }

    /// Context of the certificate this share is bound to.
    pub fn context(&self) -> &KeyContext {
        &self.context
    }

    /// Member position.
    pub fn index(&self) -> MemberIndex {
        self.index
    }

    /// Expanded signing material for threshold signing.
    pub fn signing_share(&self) -> Result<SigningShare, Error> {
        let seeds: Vec<(SubsetMask, &[u8; 32])> = self
            .subsets
            .iter()
            .map(|entry| (entry.mask, &*entry.seed))
            .collect();
        SigningShare::from_subset_seeds(self.index, self.context.threshold, &seeds)
    }

    /// Epoch escrow decapsulation key.
    pub fn epoch_xwing_secret(&self) -> EpochXWingSecretKey {
        EpochXWingSecretKey::from_seed(*self.epoch_xwing_seed)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ceremony::tests::{anchor, owner, signers, Signers};
    use crate::lattice::{shake256, vec_add_assign, zero_vec, VecK};
    use crate::mldsa_thresh::tests::{assert_fips204_valid, sign_with_retries, Dealt};
    use crate::mldsa_thresh::{quorum_verifying_key, MemberSigningKey};
    use proptest::prelude::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// Trusted-dealer generation: public material, candidate shares and member keys.
    pub(crate) struct Generation {
        pub(crate) material: PublicMaterial,
        pub(crate) transcript: TranscriptHash,
        pub(crate) candidates: Vec<CandidateShare>,
        pub(crate) keys: Vec<MemberSigningKey>,
    }

    /// Packed `t_U` of [`dealt_generation`], as Round 4 publishes them.
    pub(crate) fn dealt_t_values(threshold: Threshold, tag: u8) -> Vec<(SubsetMask, Vec<u8>)> {
        let mut rho = [0u8; 32];
        shake256(&[b"cert-dealer-rho", &[tag]], &mut rho);
        let a_hat = expand_a(&rho);
        subsets_for(threshold)
            .into_iter()
            .map(|mask| {
                let mut seed = [0u8; 32];
                shake256(&[b"cert-dealer-seed", &[tag, mask.get()]], &mut seed);
                (mask, crate::dkg::pack_t(&subset_public(&a_hat, &seed)))
            })
            .collect()
    }

    pub(crate) fn dealt_generation(threshold: Threshold, tag: u8) -> Generation {
        let mut rho = [0u8; 32];
        shake256(&[b"cert-dealer-rho", &[tag]], &mut rho);
        let a_hat = expand_a(&rho);
        let masks = subsets_for(threshold);
        let seeds: Vec<(SubsetMask, [u8; 32])> = masks
            .iter()
            .map(|mask| {
                let mut seed = [0u8; 32];
                shake256(&[b"cert-dealer-seed", &[tag, mask.get()]], &mut seed);
                (*mask, seed)
            })
            .collect();
        let mut t_sum: VecK = zero_vec();
        let mut hashes = Vec::new();
        for (mask, seed) in &seeds {
            let t_u = subset_public(&a_hat, seed);
            hashes.push((*mask, subset_t_hash(&t_u)));
            vec_add_assign(&mut t_sum, &t_u);
        }
        let qvk = quorum_verifying_key(&rho, &t_sum);
        let transcript = TranscriptHash::new([tag ^ 0x77; 32]);
        let mut members = Vec::new();
        let mut candidates = Vec::new();
        let mut keys = Vec::new();
        for i in 1..=threshold.n() {
            let index = MemberIndex::new(i).unwrap();
            let key = MemberSigningKey::from_seed([tag ^ (i as u8) ^ 0x5c; 32]);
            let epoch_seed = [tag.wrapping_mul(3) ^ (i as u8) ^ 0x33; 32];
            members.push(CertMember {
                index,
                node: Did::new(format!("did:key:node-{tag}-{i}")).unwrap(),
                mldsa65_vk: key.verifying_key(),
                epoch_xwing_pk: xwing_pk_from_seed(&epoch_seed).unwrap(),
            });
            keys.push(key);
            let mine = seeds
                .iter()
                .filter(|(m, _)| m.contains(index))
                .map(|(m, s)| (*m, Zeroizing::new(*s)))
                .collect();
            candidates.push(
                CandidateShare::new(transcript, index, mine, Zeroizing::new(epoch_seed)).unwrap(),
            );
        }
        Generation {
            material: PublicMaterial::new(threshold, qvk, hashes, members).unwrap(),
            transcript,
            candidates,
            keys,
        }
    }

    pub(crate) fn sign_cert(
        s: &Signers,
        body: CertificateBody,
        prev_sig: Option<Box<[u8; SIG_LEN]>>,
    ) -> SignedCertificate {
        SignedCertificate {
            owner_signature: s.sign(&owner(), &body.owner_statement()),
            body,
            previous_quorum_signature: prev_sig,
        }
    }

    pub(crate) fn genesis(s: &Signers, g: &Generation) -> VerifiedCertificate {
        let a = anchor();
        let body = CertificateBody::new(
            a.network.clone(),
            a.expected_owner.clone(),
            RekeyCounter::new(0),
            Epoch::new(0),
            g.material.threshold().t(),
            g.material.clone(),
            g.transcript,
            None,
        )
        .unwrap();
        verify_certificate(&a, &sign_cert(s, body, None), s).unwrap()
    }

    /// Bind every candidate of `g` and package for threshold signing.
    pub(crate) fn bound(cert: &VerifiedCertificate, g: Generation) -> Dealt {
        let mut shares = Vec::new();
        for c in g.candidates {
            let ks = KeyShare::bind(c, cert).unwrap();
            shares.push(ks.signing_share().unwrap());
        }
        Dealt {
            cohort: cert.signing_cohort().unwrap(),
            shares,
            keys: g.keys,
        }
    }

    pub(crate) fn successor_body(
        prev: &VerifiedCertificate,
        g: &Generation,
        rekey: bool,
    ) -> CertificateBody {
        let p = prev.body();
        CertificateBody::new(
            p.network().clone(),
            p.owner().clone(),
            if rekey {
                p.rekey().checked_next().unwrap()
            } else {
                p.rekey()
            },
            p.epoch().checked_next().unwrap(),
            if rekey {
                g.material.threshold().t()
            } else {
                p.genesis_t()
            },
            g.material.clone(),
            g.transcript,
            Some((prev.digest(), *prev.quorum_verifying_key())),
        )
        .unwrap()
    }

    #[test]
    fn genesis_binds_shares_and_signs_triple_verified() {
        let s = signers();
        let th = Threshold::new(2, 3).unwrap();
        let g = dealt_generation(th, 1);
        let cert = genesis(&s, &g);
        assert_eq!(cert.key_context().epoch(), Epoch::new(0));
        let encoded = cert.signed().encode();
        assert_eq!(SignedCertificate::decode(&encoded).unwrap(), *cert.signed());
        assert_eq!(
            CertificateBody::decode(&cert.body().encode()).unwrap(),
            *cert.body()
        );
        let d = bound(&cert, g);
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        let (sig, _) = sign_with_retries(&d, SubsetMask::new(0b011).unwrap(), b"m", b"c", &mut rng);
        assert_fips204_valid(cert.quorum_verifying_key(), b"m", b"c", &sig);
    }

    #[test]
    fn verification_rejects_anchor_signature_and_structure_faults() {
        let s = signers();
        let th = Threshold::new(2, 3).unwrap();
        let g = dealt_generation(th, 2);
        let cert = genesis(&s, &g);
        let signed = cert.signed().clone();
        let mut other = anchor();
        other.network = NetworkUrn::new("urn:other").unwrap();
        assert_eq!(
            verify_certificate(&other, &signed, &s).unwrap_err(),
            CertError::AnchorMismatch
        );
        let mut bad = signed.clone();
        bad.owner_signature[0] ^= 1;
        assert_eq!(
            verify_certificate(&anchor(), &bad, &s).unwrap_err(),
            CertError::InvalidSignature
        );
        let mut extra = signed.clone();
        extra.previous_quorum_signature = Some(Box::new([0; SIG_LEN]));
        assert_eq!(
            verify_certificate(&anchor(), &extra, &s).unwrap_err(),
            CertError::InvalidLineage
        );
        // Structural faults on decode.
        let mut members = g.material.members().to_vec();
        members.swap(0, 1);
        assert!(PublicMaterial::new(
            th,
            *g.material.quorum_verifying_key(),
            g.material.subset_t_hashes().to_vec(),
            members
        )
        .is_err());
        let mut dup = g.material.members().to_vec();
        dup[1].epoch_xwing_pk = dup[0].epoch_xwing_pk.clone();
        assert_eq!(
            PublicMaterial::new(
                th,
                *g.material.quorum_verifying_key(),
                g.material.subset_t_hashes().to_vec(),
                dup
            )
            .unwrap_err(),
            CertError::InvalidMembers
        );
        let mut hashes = g.material.subset_t_hashes().to_vec();
        hashes.pop();
        assert_eq!(
            PublicMaterial::new(
                th,
                *g.material.quorum_verifying_key(),
                hashes,
                g.material.members().to_vec()
            )
            .unwrap_err(),
            CertError::InvalidCommitments
        );
        let mut bytes = cert.body().encode();
        bytes.push(0);
        assert!(CertificateBody::decode(&bytes).is_err());
        let a = anchor();
        assert_eq!(
            CertificateBody::new(
                a.network.clone(),
                a.expected_owner.clone(),
                RekeyCounter::new(0),
                Epoch::new(1),
                2,
                g.material.clone(),
                g.transcript,
                None
            )
            .unwrap_err(),
            CertError::InvalidLineage
        );
        assert_eq!(
            CertificateBody::new(
                a.network,
                a.expected_owner,
                RekeyCounter::new(0),
                Epoch::new(1),
                2,
                g.material.clone(),
                g.transcript,
                Some((cert.digest(), *g.material.quorum_verifying_key()))
            )
            .unwrap_err(),
            CertError::InvalidLineage
        );
    }

    #[test]
    fn bind_rejects_wrong_seeds_transcripts_and_epoch_keys() {
        let s = signers();
        let th = Threshold::new(2, 3).unwrap();
        let cert = genesis(&s, &dealt_generation(th, 3));
        let fresh = || dealt_generation(th, 3).candidates;
        let mut c = fresh();
        let x = c.remove(0);
        let mut wrong = CandidateShare::decode(&x.encode()).unwrap();
        wrong.subsets[0].seed[0] ^= 1;
        assert_eq!(
            KeyShare::bind(wrong, &cert).unwrap_err(),
            Error::InvalidShareCommitment
        );
        let mut wrong = CandidateShare::decode(&x.encode()).unwrap();
        wrong.transcript = TranscriptHash::new([0; 32]);
        assert_eq!(
            KeyShare::bind(wrong, &cert).unwrap_err(),
            Error::CandidateMismatch
        );
        let mut wrong = CandidateShare::decode(&x.encode()).unwrap();
        wrong.epoch_xwing_seed[0] ^= 1;
        assert_eq!(
            KeyShare::bind(wrong, &cert).unwrap_err(),
            Error::InvalidKemKey
        );
        let mut wrong = CandidateShare::decode(&x.encode()).unwrap();
        wrong.subsets.pop();
        assert_eq!(
            KeyShare::bind(wrong, &cert).unwrap_err(),
            Error::InvalidSubsetMask
        );
        let other = dealt_generation(th, 4).candidates.remove(0);
        assert!(KeyShare::bind(other, &cert).is_err());
        assert!(KeyShare::bind(x, &cert).is_ok());
    }

    #[test]
    fn candidate_codec_is_bounded_and_strict() {
        let th = Threshold::new(3, 6).unwrap();
        let g = dealt_generation(th, 5);
        for c in &g.candidates {
            let bytes = c.encode();
            assert_eq!(bytes.len(), CANDIDATE_SHARE_CAP);
            let back = CandidateShare::decode(&bytes).unwrap();
            assert_eq!(back.encode(), bytes);
            let mut long = bytes.to_vec();
            long.push(0);
            assert_eq!(
                CandidateShare::decode(&long).unwrap_err(),
                Error::LimitExceeded
            );
        }
        let mut swapped = g.candidates[0].encode().to_vec();
        // Swap the first two (mask, seed) entries to break strict ordering.
        let first: Vec<u8> = swapped[36..69].to_vec();
        let second: Vec<u8> = swapped[69..102].to_vec();
        swapped[36..69].copy_from_slice(&second);
        swapped[69..102].copy_from_slice(&first);
        assert_eq!(
            CandidateShare::decode(&swapped).unwrap_err(),
            Error::InvalidSubsetMask
        );
        assert!(!format!("{:?}", g.candidates[0]).contains("subsets"));
    }

    #[test]
    fn successors_follow_lineage_rules() {
        let s = signers();
        let th = Threshold::new(2, 3).unwrap();
        let g0 = dealt_generation(th, 6);
        let c0 = genesis(&s, &g0);
        let d0 = bound(&c0, g0);
        let th1 = Threshold::new(3, 4).unwrap();
        let g1 = dealt_generation(th1, 7);
        let body1 = successor_body(&c0, &g1, false);
        let pre = succession_preimage(&c0.digest(), &body1.digest());
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        let (sig, _) = sign_with_retries(
            &d0,
            SubsetMask::new(0b101).unwrap(),
            &pre,
            SUCCESSION_CONTEXT,
            &mut rng,
        );
        assert_fips204_valid(c0.quorum_verifying_key(), &pre, SUCCESSION_CONTEXT, &sig);
        let signed1 = sign_cert(&s, body1.clone(), Some(sig.clone()));
        let c1 = verify_successor(&c0, &signed1, &s).unwrap();
        assert_eq!(c1.key_context().epoch(), Epoch::new(1));
        assert_eq!(c1.body().genesis_t(), 2);

        // Missing or altered succession signature.
        let unsigned = sign_cert(&s, body1.clone(), None);
        assert_eq!(
            verify_successor(&c0, &unsigned, &s).unwrap_err(),
            CertError::InvalidLineage
        );
        let mut altered = sig.clone();
        altered[10] ^= 1;
        assert_eq!(
            verify_successor(&c0, &sign_cert(&s, body1, Some(altered)), &s).unwrap_err(),
            CertError::InvalidSignature
        );
        // Rekey: counter advances, no quorum signature, genesis_t resets.
        let g2 = dealt_generation(th, 8);
        let rekey = sign_cert(&s, successor_body(&c1, &g2, true), None);
        let c2 = verify_successor(&c1, &rekey, &s).unwrap();
        assert_eq!(c2.key_context().rekey(), RekeyCounter::new(1));
        // A successor of the wrong predecessor fails.
        assert_eq!(
            verify_successor(&c0, &rekey, &s).unwrap_err(),
            CertError::InvalidLineage
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn certificate_and_candidate_decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = CertificateBody::decode(&bytes);
            let _ = SignedCertificate::decode(&bytes);
            let _ = CandidateShare::decode(&bytes);
        }
    }
}
