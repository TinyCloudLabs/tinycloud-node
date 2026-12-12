//! Three-round threshold ML-DSA-65 signing over replicated subset secrets.
//!
//! Every subset `U` of size `n - t + 1` holds one short secret `(s1_U, s2_U)`;
//! the quorum key is `t = A * sum(s1_U) + sum(s2_U)`. For an active set of
//! `t` members, each subset is assigned to exactly one active holder
//! ([`crate::subsets::recover_partial_secret`]), so the partial responses sum
//! to a standard FIPS 204 response for the full secret.
//!
//! Round 1 commits to `K` masked commitments sampled from a hyperball,
//! Round 2 reveals them together with the message representative, and
//! Round 3 returns a response per slot after a local rejection check. Any
//! party can combine the public rounds into a 3,309-byte ML-DSA-65
//! signature; the lowest slot that meets the FIPS 204 bounds is used.
//!
//! Each round message is carried in a [`SignedSignEnvelope`] signed by the
//! member's own ML-DSA-65 key, and [`AuthenticatedSignRound`] checks one
//! envelope per active member before any round consumes it.

use core::fmt;

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::dst::{shake256_xof, tagged_hash, SIGN_ENV, SIGN_R1, SIGN_VIEW, SUBSET_SEED};
use crate::encoding::{Decoder, Encoder, SIGN_MESSAGE_CAP};
use crate::error::Error;
use crate::ids::{CertDigest, MemberIndex, SignSessionId, SubsetMask, Threshold};
use crate::lattice::{
    center_mod_q, challenge_seed, excess_norm_sq, expand_a, expand_s, from_signed, make_hint,
    mat_vec, message_representative, neg_mod, pack_pk, pack_poly_q_vec, pack_signature,
    power2round_high, public_key_hash, round_q16, sample_hyperball, sample_in_ball, scalar_vec_mul,
    shake256, unpack_pk, unpack_poly_q_vec, vec_add_assign, vec_inf_norm, vec_ntt, vec_sub_assign,
    w1_encode, zero_vec, Matrix, VecK, VecL, BALL_DIM, BETA, D, GAMMA1, GAMMA2, K_DIM, L_DIM, N,
    PK_LEN, SIG_LEN, TR_LEN, VECK_Q_BYTES, VECL_Q_BYTES, Y_DIM,
};
use crate::subsets::{check_active_mask, recover_partial_secret, subsets_containing};

/// Encoded ML-DSA-65 verifying key length.
pub const MLDSA65_VERIFYING_KEY_LEN: usize = PK_LEN;
/// Encoded ML-DSA-65 signature length.
pub const MLDSA65_SIGNATURE_LEN: usize = SIG_LEN;
/// Maximum FIPS 204 context length.
pub const MAX_CONTEXT_LEN: usize = 255;
/// Length of a member key seed and of a subset seed.
pub const SEED_LEN: usize = 32;
/// FIPS 204 context for member-signed signing-round envelopes.
pub const SIGN_ENVELOPE_CONTEXT: &[u8] = SIGN_ENV;
const ENVELOPE_VERSION: u8 = 2;
const MESSAGE_VERSION: u8 = 2;
const COMMITMENT_LEN: usize = 32;
const VIEW_LEN: usize = 32;
const ROUND1: u8 = 1;
const ROUND2: u8 = 2;
const ROUND3: u8 = 3;

/// Per-shape signing parameters: batch size `K`, ellipsoid stretch `nu`,
/// acceptance radius `r` and sampling radius `r_prime`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThresholdMlDsaParams {
    /// Commitments per signing attempt.
    pub k_batch: u16,
    /// Ratio between the `y` and `e` radii.
    pub nu: u64,
    /// Acceptance radius.
    pub r: u64,
    /// Sampling radius.
    pub r_prime: u64,
}

impl ThresholdMlDsaParams {
    /// The parameters of one admissible shape.
    pub fn for_threshold(threshold: Threshold) -> Result<Self, Error> {
        let (k_batch, r, r_prime) = match (threshold.t(), threshold.n()) {
            (2, 3) => (5, 540_212, 540_378),
            (2, 4) => (6, 540_212, 540_378),
            (3, 4) => (20, 506_761, 506_928),
            (2, 5) => (8, 552_371, 552_575),
            (3, 5) => (62, 552_909, 553_145),
            (2, 6) => (8, 571_208, 571_412),
            (3, 6) => (95, 536_793, 537_058),
            _ => return Err(Error::InvalidThreshold),
        };
        Ok(Self {
            k_batch,
            nu: 6,
            r,
            r_prime,
        })
    }
}

// ------------------------------------------------------------ member keys

/// A member's own ML-DSA-65 key, stored as its 32-byte FIPS 204 seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MemberSigningKey([u8; SEED_LEN]);

impl fmt::Debug for MemberSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemberSigningKey(..)")
    }
}

impl MemberSigningKey {
    /// Wrap a FIPS 204 key-generation seed.
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        Self(seed)
    }

    /// Draw a fresh seed.
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut seed = [0u8; SEED_LEN];
        rng.fill_bytes(&mut seed);
        Self(seed)
    }

    /// The stored seed.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    fn expanded(&self) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
        let seed = Zeroizing::new(ml_dsa::B32::from(self.0));
        ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed)
    }

    /// The matching verifying key.
    pub fn verifying_key(&self) -> MemberVerifyingKey {
        let encoded = ml_dsa::Keypair::verifying_key(&self.expanded()).encode();
        let mut bytes = Box::new([0u8; PK_LEN]);
        bytes.copy_from_slice(encoded.as_slice());
        MemberVerifyingKey(bytes)
    }

    /// FIPS 204 signature under `ctx`, using the deterministic variant.
    ///
    /// Member messages are public and the same bytes always get the same
    /// signature, which keeps retransmissions and vectors reproducible.
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Result<Box<[u8; SIG_LEN]>, Error> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(Error::InvalidLength);
        }
        let signature = self
            .expanded()
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|_| Error::InvalidSignature)?;
        let encoded = signature.encode();
        let mut out = Box::new([0u8; SIG_LEN]);
        out.copy_from_slice(encoded.as_slice());
        Ok(out)
    }
}

/// An encoded ML-DSA-65 verifying key.
#[derive(Clone, PartialEq, Eq)]
pub struct MemberVerifyingKey(Box<[u8; PK_LEN]>);

impl fmt::Debug for MemberVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemberVerifyingKey(..)")
    }
}

impl MemberVerifyingKey {
    /// Wrap encoded key bytes. Every 1,952-byte string is a valid encoding.
    pub fn from_bytes(bytes: [u8; PK_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Wrap encoded key bytes from a slice of exact length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let mut out = Box::new([0u8; PK_LEN]);
        if bytes.len() != PK_LEN {
            return Err(Error::InvalidVerifyingKey);
        }
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; PK_LEN] {
        &self.0
    }

    /// Verify a FIPS 204 signature under `ctx`.
    pub fn verify(&self, ctx: &[u8], msg: &[u8], signature: &[u8; SIG_LEN]) -> Result<(), Error> {
        if verify_mldsa65(&self.0, ctx, msg, signature) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

/// Stock FIPS 204 ML-DSA-65 verification.
pub fn verify_mldsa65(
    vk: &[u8; PK_LEN],
    ctx: &[u8],
    msg: &[u8],
    signature: &[u8; SIG_LEN],
) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    if ctx.len() > MAX_CONTEXT_LEN {
        return false;
    }
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(&vk[..]) else {
        return false;
    };
    let Ok(enc_sig) = EncodedSignature::<MlDsa65>::try_from(&signature[..]) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&enc_sig) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&enc_vk).verify_with_context(msg, ctx, &sig)
}

// ------------------------------------------------------------ quorum keys

/// The short secret `(s1_U, s2_U)` expanded from a subset seed.
pub(crate) fn subset_secret(seed: &[u8; SEED_LEN]) -> (VecL, VecK) {
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    shake256_xof(SUBSET_SEED, &[seed], rho_prime.as_mut_slice());
    expand_s(&rho_prime)
}

/// `t_U = A * s1_U + s2_U` for a subset seed.
pub(crate) fn subset_public(a_hat: &Matrix, seed: &[u8; SEED_LEN]) -> VecK {
    let (mut s1, mut s2) = subset_secret(seed);
    let mut s1_hat = s1.clone();
    vec_ntt(&mut s1_hat);
    let mut t = mat_vec(a_hat, &s1_hat);
    vec_add_assign(&mut t, &s2);
    s1.zeroize();
    s1_hat.zeroize();
    s2.zeroize();
    t
}

/// `pkEncode(rho, Power2Round(sum t_U).t1)`.
pub(crate) fn quorum_verifying_key(rho: &[u8; 32], t_sum: &VecK) -> [u8; PK_LEN] {
    let mut t1: VecK = zero_vec();
    for (high, t) in t1.iter_mut().zip(t_sum.iter()) {
        for (h, c) in high.0.iter_mut().zip(t.0.iter()) {
            *h = power2round_high(*c);
        }
    }
    pack_pk(rho, &t1)
}

/// One subset secret held in the NTT domain.
#[derive(Zeroize, ZeroizeOnDrop)]
struct SubsetSecret {
    #[zeroize(skip)]
    mask: SubsetMask,
    s1_hat: VecL,
    s2_hat: VecK,
}

/// A member's signing material: one expanded secret per subset it holds.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningShare {
    #[zeroize(skip)]
    index: MemberIndex,
    #[zeroize(skip)]
    threshold: Threshold,
    subsets: Vec<SubsetSecret>,
}

impl fmt::Debug for SigningShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningShare")
            .field("index", &self.index)
            .field("threshold", &self.threshold)
            .finish_non_exhaustive()
    }
}

impl SigningShare {
    /// Expand the seeds of exactly the subsets containing `index`.
    pub(crate) fn from_subset_seeds(
        index: MemberIndex,
        threshold: Threshold,
        seeds: &[(SubsetMask, &[u8; SEED_LEN])],
    ) -> Result<Self, Error> {
        let expected = subsets_containing(index, threshold);
        let supplied: Vec<SubsetMask> = seeds.iter().map(|(mask, _)| *mask).collect();
        if supplied != expected {
            return Err(Error::InvalidSubsetMask);
        }
        let subsets = seeds
            .iter()
            .map(|(mask, seed)| {
                let (mut s1, mut s2) = subset_secret(seed);
                vec_ntt(&mut s1);
                vec_ntt(&mut s2);
                SubsetSecret {
                    mask: *mask,
                    s1_hat: s1,
                    s2_hat: s2,
                }
            })
            .collect();
        Ok(Self {
            index,
            threshold,
            subsets,
        })
    }

    /// This member's index.
    pub fn index(&self) -> MemberIndex {
        self.index
    }

    /// The cohort shape.
    pub fn threshold(&self) -> Threshold {
        self.threshold
    }

    /// Sum of the subset secrets this member contributes for `active`.
    fn partial_secret(&self, active: SubsetMask) -> Result<(VecL, VecK), Error> {
        let masks = recover_partial_secret(self.index, active, self.threshold)?;
        let mut s1: VecL = zero_vec();
        let mut s2: VecK = zero_vec();
        for mask in masks {
            let subset = self
                .subsets
                .iter()
                .find(|s| s.mask == mask)
                .ok_or(Error::LocalShareUnavailable)?;
            vec_add_assign(&mut s1, &subset.s1_hat);
            vec_add_assign(&mut s2, &subset.s2_hat);
        }
        Ok((s1, s2))
    }

    #[cfg(test)]
    pub(crate) fn partial_secret_for_test(
        &self,
        active: SubsetMask,
    ) -> Result<(VecL, VecK), Error> {
        self.partial_secret(active)
    }
}

/// The public data a signing round is checked against: the certificate
/// digest, the shape, the quorum key and every member's verifying key.
#[derive(Clone, Debug)]
pub struct SigningCohort {
    cert_digest: CertDigest,
    threshold: Threshold,
    quorum_vk: Box<[u8; PK_LEN]>,
    tr: [u8; TR_LEN],
    members: Vec<(MemberIndex, MemberVerifyingKey)>,
}

impl SigningCohort {
    /// Members must be exactly `1..=n` in ascending order.
    pub(crate) fn new(
        cert_digest: CertDigest,
        threshold: Threshold,
        quorum_vk: [u8; PK_LEN],
        members: Vec<(MemberIndex, MemberVerifyingKey)>,
    ) -> Result<Self, Error> {
        let in_order = members
            .iter()
            .zip(1u16..)
            .all(|((index, _), expected)| index.get() == expected);
        if !in_order || members.len() != usize::from(threshold.n()) {
            return Err(Error::InvalidIndex);
        }
        let tr = public_key_hash(&quorum_vk);
        Ok(Self {
            cert_digest,
            threshold,
            quorum_vk: Box::new(quorum_vk),
            tr,
            members,
        })
    }

    /// The certificate digest every envelope binds.
    pub fn cert_digest(&self) -> CertDigest {
        self.cert_digest
    }

    /// The cohort shape.
    pub fn threshold(&self) -> Threshold {
        self.threshold
    }

    /// The ML-DSA-65 quorum verifying key.
    pub fn quorum_verifying_key(&self) -> &[u8; PK_LEN] {
        &self.quorum_vk
    }

    /// A member's own verifying key.
    pub fn member_key(&self, index: MemberIndex) -> Result<&MemberVerifyingKey, Error> {
        self.members
            .iter()
            .find(|(i, _)| *i == index)
            .map(|(_, key)| key)
            .ok_or(Error::InvalidIndex)
    }
}

// ------------------------------------------------------------ round messages

mod sealed {
    pub trait Sealed {}
}

/// A signing-round message carried in a [`SignedSignEnvelope`].
pub trait SignRoundMessage: sealed::Sealed + Sized {
    /// The round number bound into the envelope.
    const ROUND: u8;
    /// Canonical encoding.
    fn encode(&self) -> Vec<u8>;
    /// Strict decoding.
    fn decode(bytes: &[u8]) -> Result<Self, Error>;
    /// The signing session.
    fn session_id(&self) -> &SignSessionId;
    /// The active signer set.
    fn active_mask(&self) -> SubsetMask;
}

fn encode_header(enc: &mut Encoder, session_id: &SignSessionId, active: SubsetMask) {
    enc.u8(MESSAGE_VERSION);
    enc.fixed(session_id.as_bytes());
    enc.u8(active.get());
}

fn decode_header(dec: &mut Decoder<'_>) -> Result<(SignSessionId, SubsetMask), Error> {
    if dec.u8()? != MESSAGE_VERSION {
        return Err(Error::InvalidEncoding);
    }
    let session_id = SignSessionId::new(dec.fixed()?);
    let active = SubsetMask::new(dec.u8()?).map_err(|_| Error::InvalidEncoding)?;
    Ok((session_id, active))
}

fn decode_batch(dec: &mut Decoder<'_>, per_slot: usize) -> Result<(u16, Vec<u8>), Error> {
    let k_batch = dec.u16()?;
    let buf = dec.lp(SIGN_MESSAGE_CAP)?;
    let expected = usize::from(k_batch)
        .checked_mul(per_slot)
        .ok_or(Error::InvalidLength)?;
    if k_batch == 0 || buf.len() != expected {
        return Err(Error::InvalidLength);
    }
    Ok((k_batch, buf.to_vec()))
}

/// Round 1: a commitment to this member's `K` masked commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRound1Msg {
    /// Signing session.
    pub session_id: SignSessionId,
    /// Active signer set.
    pub active_mask: SubsetMask,
    /// `SHAKE256(SIGN_R1 || session || cert || tr || u16be(j) || mask || w_buf)[..32]`.
    pub commitment: [u8; COMMITMENT_LEN],
}

impl sealed::Sealed for SignRound1Msg {}

impl SignRoundMessage for SignRound1Msg {
    const ROUND: u8 = ROUND1;

    fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        encode_header(&mut enc, &self.session_id, self.active_mask);
        enc.fixed(&self.commitment);
        enc.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut dec = Decoder::with_cap(bytes, SIGN_MESSAGE_CAP)?;
        let (session_id, active_mask) = decode_header(&mut dec)?;
        let commitment = dec.fixed()?;
        dec.finish()?;
        Ok(Self {
            session_id,
            active_mask,
            commitment,
        })
    }

    fn session_id(&self) -> &SignSessionId {
        &self.session_id
    }

    fn active_mask(&self) -> SubsetMask {
        self.active_mask
    }
}

/// Round 2: the opened commitments and the message representative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRound2Msg {
    /// Signing session.
    pub session_id: SignSessionId,
    /// Active signer set.
    pub active_mask: SubsetMask,
    /// FIPS 204 `mu` this member signs.
    pub mu: [u8; 64],
    /// Number of slots.
    pub k_batch: u16,
    /// `K` vectors `w_b`, 23 bits per coefficient.
    pub w_buf: Vec<u8>,
}

impl sealed::Sealed for SignRound2Msg {}

impl SignRoundMessage for SignRound2Msg {
    const ROUND: u8 = ROUND2;

    fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        encode_header(&mut enc, &self.session_id, self.active_mask);
        enc.fixed(&self.mu);
        enc.u16(self.k_batch);
        enc.lp(&self.w_buf);
        enc.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut dec = Decoder::with_cap(bytes, SIGN_MESSAGE_CAP)?;
        let (session_id, active_mask) = decode_header(&mut dec)?;
        let mu = dec.fixed()?;
        let (k_batch, w_buf) = decode_batch(&mut dec, VECK_Q_BYTES)?;
        dec.finish()?;
        Ok(Self {
            session_id,
            active_mask,
            mu,
            k_batch,
            w_buf,
        })
    }

    fn session_id(&self) -> &SignSessionId {
        &self.session_id
    }

    fn active_mask(&self) -> SubsetMask {
        self.active_mask
    }
}

/// Round 3: one response per slot; an all-zero slot marks a local rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRound3Msg {
    /// Signing session.
    pub session_id: SignSessionId,
    /// Active signer set.
    pub active_mask: SubsetMask,
    /// Hash of the Round 1 commitments and `mu` this member answered.
    pub view: [u8; VIEW_LEN],
    /// Number of slots.
    pub k_batch: u16,
    /// `K` vectors `z_b`, 23 bits per coefficient.
    pub z_buf: Vec<u8>,
}

impl sealed::Sealed for SignRound3Msg {}

impl SignRoundMessage for SignRound3Msg {
    const ROUND: u8 = ROUND3;

    fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        encode_header(&mut enc, &self.session_id, self.active_mask);
        enc.fixed(&self.view);
        enc.u16(self.k_batch);
        enc.lp(&self.z_buf);
        enc.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut dec = Decoder::with_cap(bytes, SIGN_MESSAGE_CAP)?;
        let (session_id, active_mask) = decode_header(&mut dec)?;
        let view = dec.fixed()?;
        let (k_batch, z_buf) = decode_batch(&mut dec, VECL_Q_BYTES)?;
        dec.finish()?;
        Ok(Self {
            session_id,
            active_mask,
            view,
            k_batch,
            z_buf,
        })
    }

    fn session_id(&self) -> &SignSessionId {
        &self.session_id
    }

    fn active_mask(&self) -> SubsetMask {
        self.active_mask
    }
}

// ------------------------------------------------------------ envelopes

/// A round message signed by its sender's member ML-DSA-65 key over
/// `02 || session_id || cert_digest || round || u16be(member) || lp(payload)`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedSignEnvelope {
    session_id: SignSessionId,
    cert_digest: CertDigest,
    round: u8,
    member: MemberIndex,
    payload: Vec<u8>,
    signature: Box<[u8; SIG_LEN]>,
}

impl fmt::Debug for SignedSignEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedSignEnvelope")
            .field("round", &self.round)
            .field("member", &self.member)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

fn envelope_body(
    session_id: &SignSessionId,
    cert_digest: &CertDigest,
    round: u8,
    member: MemberIndex,
    payload: &[u8],
) -> Vec<u8> {
    let mut enc = Encoder::new();
    enc.u8(ENVELOPE_VERSION);
    enc.fixed(session_id.as_bytes());
    enc.fixed(cert_digest.as_bytes());
    enc.u8(round);
    enc.u16(member.get());
    enc.lp(payload);
    enc.finish()
}

impl SignedSignEnvelope {
    /// Sign `msg` as `member` of `cohort`.
    pub fn sign<M: SignRoundMessage>(
        key: &MemberSigningKey,
        cohort: &SigningCohort,
        member: MemberIndex,
        msg: &M,
    ) -> Result<Self, Error> {
        let payload = msg.encode();
        let body = envelope_body(
            msg.session_id(),
            &cohort.cert_digest,
            M::ROUND,
            member,
            &payload,
        );
        let signature = key.sign(SIGN_ENVELOPE_CONTEXT, &body)?;
        Ok(Self {
            session_id: *msg.session_id(),
            cert_digest: cohort.cert_digest,
            round: M::ROUND,
            member,
            payload,
            signature,
        })
    }

    /// The sender.
    pub fn member(&self) -> MemberIndex {
        self.member
    }

    /// The round number.
    pub fn round(&self) -> u8 {
        self.round
    }

    /// The session identifier.
    pub fn session_id(&self) -> &SignSessionId {
        &self.session_id
    }

    /// Check the signature and decode a single envelope for `cohort`.
    pub(crate) fn verify_payload<M: SignRoundMessage>(
        &self,
        cohort: &SigningCohort,
    ) -> Result<M, Error> {
        if self.cert_digest != cohort.cert_digest || self.round != M::ROUND {
            return Err(Error::InvalidRound);
        }
        let body = envelope_body(
            &self.session_id,
            &self.cert_digest,
            self.round,
            self.member,
            &self.payload,
        );
        cohort
            .member_key(self.member)?
            .verify(SIGN_ENVELOPE_CONTEXT, &body, &self.signature)?;
        let msg = M::decode(&self.payload)?;
        if msg.session_id() != &self.session_id {
            return Err(Error::InvalidRound);
        }
        check_active_mask(msg.active_mask(), cohort.threshold)?;
        if !msg.active_mask().contains(self.member) {
            return Err(Error::InvalidIndex);
        }
        Ok(msg)
    }

    /// `body || signature`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = envelope_body(
            &self.session_id,
            &self.cert_digest,
            self.round,
            self.member,
            &self.payload,
        );
        out.extend_from_slice(self.signature.as_slice());
        out
    }

    /// Strict decoding; the signature is checked by [`AuthenticatedSignRound::verify`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let cap = SIGN_MESSAGE_CAP.saturating_add(4_096);
        let mut dec = Decoder::with_cap(bytes, cap)?;
        if dec.u8()? != ENVELOPE_VERSION {
            return Err(Error::InvalidEncoding);
        }
        let session_id = SignSessionId::new(dec.fixed()?);
        let cert_digest = CertDigest::new(dec.fixed()?);
        let round = dec.u8()?;
        let member = MemberIndex::new(dec.u16()?).map_err(|_| Error::InvalidEncoding)?;
        let payload = dec.lp(SIGN_MESSAGE_CAP)?.to_vec();
        let signature = Box::new(dec.fixed::<SIG_LEN>()?);
        dec.finish()?;
        Ok(Self {
            session_id,
            cert_digest,
            round,
            member,
            payload,
            signature,
        })
    }

    #[cfg(test)]
    pub(crate) fn payload_mut(&mut self) -> &mut Vec<u8> {
        &mut self.payload
    }
}

/// One verified round: exactly one member-signed message per active member.
#[derive(Clone, Debug)]
pub struct AuthenticatedSignRound<M> {
    session_id: SignSessionId,
    cert_digest: CertDigest,
    active_mask: SubsetMask,
    entries: Vec<(MemberIndex, M)>,
}

impl AuthenticatedSignRound<SignRound1Msg> {
    /// Round 1 commitments, members ascending.
    pub(crate) fn commitments(
        &self,
    ) -> impl Iterator<Item = (MemberIndex, [u8; COMMITMENT_LEN])> + '_ {
        self.entries
            .iter()
            .map(|(member, msg)| (*member, msg.commitment))
    }
}

impl<M: SignRoundMessage> AuthenticatedSignRound<M> {
    /// Check coverage, binding and every member signature, then decode.
    pub fn verify(
        cohort: &SigningCohort,
        session_id: &SignSessionId,
        active_mask: SubsetMask,
        envelopes: &[SignedSignEnvelope],
    ) -> Result<Self, Error> {
        check_active_mask(active_mask, cohort.threshold)?;
        if envelopes.len() != usize::from(cohort.threshold.t()) {
            return Err(Error::InvalidRound);
        }
        let mut seen = 0u8;
        let mut entries = Vec::with_capacity(envelopes.len());
        for envelope in envelopes {
            let bit = envelope.member.bit();
            if !active_mask.contains(envelope.member) || seen & bit != 0 {
                return Err(Error::InvalidIndex);
            }
            seen |= bit;
            if envelope.session_id != *session_id
                || envelope.cert_digest != cohort.cert_digest
                || envelope.round != M::ROUND
            {
                return Err(Error::InvalidRound);
            }
            let body = envelope_body(
                &envelope.session_id,
                &envelope.cert_digest,
                envelope.round,
                envelope.member,
                &envelope.payload,
            );
            cohort.member_key(envelope.member)?.verify(
                SIGN_ENVELOPE_CONTEXT,
                &body,
                &envelope.signature,
            )?;
            let msg = M::decode(&envelope.payload)?;
            if msg.session_id() != session_id || msg.active_mask() != active_mask {
                return Err(Error::InvalidRound);
            }
            entries.push((envelope.member, msg));
        }
        entries.sort_by_key(|(member, _)| *member);
        Ok(Self {
            session_id: *session_id,
            cert_digest: cohort.cert_digest,
            active_mask,
            entries,
        })
    }

    /// Whether this round was verified for exactly this session, cohort and active set.
    pub(crate) fn belongs_to(
        &self,
        session_id: &SignSessionId,
        cert: &CertDigest,
        active: SubsetMask,
    ) -> bool {
        self.session_id == *session_id && self.cert_digest == *cert && self.active_mask == active
    }

    /// The signing session.
    pub fn session_id(&self) -> &SignSessionId {
        &self.session_id
    }

    /// The active signer set.
    pub fn active_mask(&self) -> SubsetMask {
        self.active_mask
    }

    /// A member's message.
    pub fn get(&self, member: MemberIndex) -> Option<&M> {
        self.entries
            .iter()
            .find(|(index, _)| *index == member)
            .map(|(_, msg)| msg)
    }

    /// All messages in ascending member order.
    pub fn entries(&self) -> &[(MemberIndex, M)] {
        &self.entries
    }

    #[cfg(test)]
    pub(crate) fn entries_mut(&mut self) -> &mut Vec<(MemberIndex, M)> {
        &mut self.entries
    }
}

// ------------------------------------------------------------ signing

/// State after Round 1. Consumed by [`sign_round2`]; never cloned or stored.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SignRound1State {
    #[zeroize(skip)]
    member: MemberIndex,
    #[zeroize(skip)]
    session_id: SignSessionId,
    #[zeroize(skip)]
    active_mask: SubsetMask,
    #[zeroize(skip)]
    cert_digest: CertDigest,
    st: Zeroizing<Vec<i64>>,
    w_buf: Vec<u8>,
    #[zeroize(skip)]
    commitment: [u8; COMMITMENT_LEN],
}

impl fmt::Debug for SignRound1State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignRound1State(..)")
    }
}

/// State after Round 2. Consumed by [`sign_round3`]; never cloned or stored.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SignRound2State {
    #[zeroize(skip)]
    member: MemberIndex,
    #[zeroize(skip)]
    session_id: SignSessionId,
    #[zeroize(skip)]
    active_mask: SubsetMask,
    #[zeroize(skip)]
    cert_digest: CertDigest,
    st: Zeroizing<Vec<i64>>,
    #[zeroize(skip)]
    commitment: [u8; COMMITMENT_LEN],
    #[zeroize(skip)]
    r1_commitments: Vec<(MemberIndex, [u8; COMMITMENT_LEN])>,
    #[zeroize(skip)]
    mu: [u8; 64],
}

impl fmt::Debug for SignRound2State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignRound2State(..)")
    }
}

impl SignRound2State {
    /// Whether this state's message representative is `msg` under `ctx`
    /// for `cohort`.
    pub(crate) fn binds_message(&self, cohort: &SigningCohort, msg: &[u8], ctx: &[u8]) -> bool {
        ctx.len() <= MAX_CONTEXT_LEN
            && cohort.cert_digest == self.cert_digest
            && bool::from(self.mu.ct_eq(&message_representative(&cohort.tr, ctx, msg)))
    }
}

pub(crate) fn r1_commitment(
    session_id: &SignSessionId,
    cert_digest: &CertDigest,
    tr: &[u8; TR_LEN],
    member: MemberIndex,
    active: SubsetMask,
    w_buf: &[u8],
) -> [u8; COMMITMENT_LEN] {
    let mut out = [0u8; COMMITMENT_LEN];
    shake256(
        &[
            SIGN_R1,
            session_id.as_bytes(),
            cert_digest.as_bytes(),
            tr,
            &member.get().to_be_bytes(),
            &[active.get()],
            w_buf,
        ],
        &mut out,
    );
    out
}

/// `TH(SIGN_VIEW, session || cert || mask || mu || (u16be(i) || commitment_i)*)`,
/// members ascending. With the openings checked, this fixes the Round 2 a
/// member answered.
pub(crate) fn signing_view(
    session_id: &SignSessionId,
    cert_digest: &CertDigest,
    active: SubsetMask,
    mu: &[u8; 64],
    commitments: impl Iterator<Item = (MemberIndex, [u8; COMMITMENT_LEN])>,
) -> [u8; VIEW_LEN] {
    let mut enc = Encoder::new();
    enc.fixed(session_id.as_bytes());
    enc.fixed(cert_digest.as_bytes());
    enc.u8(active.get());
    enc.fixed(mu);
    for (member, commitment) in commitments {
        enc.u16(member.get());
        enc.fixed(&commitment);
    }
    tagged_hash(SIGN_VIEW, &enc.finish())
}

fn check_signer(
    share: &SigningShare,
    cohort: &SigningCohort,
    active: SubsetMask,
) -> Result<(), Error> {
    if share.threshold != cohort.threshold {
        return Err(Error::ContextMismatch);
    }
    check_active_mask(active, cohort.threshold)?;
    if !active.contains(share.index) {
        return Err(Error::InvalidIndex);
    }
    Ok(())
}

pub(crate) fn matrix_for(cohort: &SigningCohort) -> (Box<Matrix>, VecK) {
    let (rho, t1) = unpack_pk(&cohort.quorum_vk);
    (expand_a(&rho), t1)
}

/// Round 1 with fresh randomness.
pub fn sign_round1(
    share: &SigningShare,
    cohort: &SigningCohort,
    session_id: SignSessionId,
    active_mask: SubsetMask,
    rng: &mut impl CryptoRng,
) -> Result<(SignRound1Msg, SignRound1State), Error> {
    let mut rhop = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(rhop.as_mut_slice());
    sign_round1_with_seed(share, cohort, session_id, active_mask, &rhop)
}

/// Round 1 from a 64-byte sampling seed.
pub(crate) fn sign_round1_with_seed(
    share: &SigningShare,
    cohort: &SigningCohort,
    session_id: SignSessionId,
    active_mask: SubsetMask,
    rhop: &[u8; 64],
) -> Result<(SignRound1Msg, SignRound1State), Error> {
    check_signer(share, cohort, active_mask)?;
    let params = ThresholdMlDsaParams::for_threshold(cohort.threshold)?;
    let (a_hat, _) = matrix_for(cohort);
    let slots = usize::from(params.k_batch);
    let mut st = Zeroizing::new(Vec::with_capacity(slots.saturating_mul(BALL_DIM)));
    let mut w_buf = Vec::with_capacity(slots.saturating_mul(VECK_Q_BYTES));
    for batch in 0..params.k_batch {
        let sample = sample_hyperball(params.r_prime, params.nu, rhop, batch);
        st.extend_from_slice(&sample.st);
        let mut y_hat = sample.y.clone();
        vec_ntt(&mut y_hat);
        let mut w = mat_vec(&a_hat, &y_hat);
        y_hat.zeroize();
        vec_add_assign(&mut w, &sample.e);
        pack_poly_q_vec(&w, &mut w_buf);
    }
    let commitment = r1_commitment(
        &session_id,
        &cohort.cert_digest,
        &cohort.tr,
        share.index,
        active_mask,
        &w_buf,
    );
    let msg = SignRound1Msg {
        session_id,
        active_mask,
        commitment,
    };
    let state = SignRound1State {
        member: share.index,
        session_id,
        active_mask,
        cert_digest: cohort.cert_digest,
        st,
        w_buf,
        commitment,
    };
    Ok((msg, state))
}

/// Round 2: open the commitments once Round 1 is complete and bind `mu`.
pub fn sign_round2(
    mut state: SignRound1State,
    cohort: &SigningCohort,
    msg: &[u8],
    ctx: &[u8],
    r1: &AuthenticatedSignRound<SignRound1Msg>,
) -> Result<(SignRound2Msg, SignRound2State), Error> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidLength);
    }
    if cohort.cert_digest != state.cert_digest
        || !r1.belongs_to(&state.session_id, &state.cert_digest, state.active_mask)
    {
        return Err(Error::InvalidRound);
    }
    let own = r1.get(state.member).ok_or(Error::OwnMessageOmitted)?;
    if !bool::from(own.commitment.ct_eq(&state.commitment)) {
        return Err(Error::OwnMessageOmitted);
    }
    let mu = message_representative(&cohort.tr, ctx, msg);
    let params = ThresholdMlDsaParams::for_threshold(cohort.threshold)?;
    let r1_commitments: Vec<(MemberIndex, [u8; COMMITMENT_LEN])> = r1.commitments().collect();
    let out = SignRound2Msg {
        session_id: state.session_id,
        active_mask: state.active_mask,
        mu,
        k_batch: params.k_batch,
        w_buf: core::mem::take(&mut state.w_buf),
    };
    let next = SignRound2State {
        member: state.member,
        session_id: state.session_id,
        active_mask: state.active_mask,
        cert_digest: state.cert_digest,
        st: core::mem::take(&mut state.st),
        commitment: state.commitment,
        r1_commitments,
        mu,
    };
    Ok((out, next))
}

/// Sum of every member's `w_b` for each slot.
pub(crate) fn aggregate_w(
    r2: &AuthenticatedSignRound<SignRound2Msg>,
    slots: usize,
) -> Result<Vec<VecK>, Error> {
    let mut sums: Vec<VecK> = (0..slots).map(|_| zero_vec()).collect();
    for (_, msg) in r2.entries() {
        for (sum, chunk) in sums.iter_mut().zip(msg.w_buf.chunks_exact(VECK_Q_BYTES)) {
            let w = unpack_poly_q_vec::<K_DIM>(chunk).ok_or(Error::InvalidEncoding)?;
            vec_add_assign(sum, &w);
        }
    }
    Ok(sums)
}

/// Round 3: check every opening and `mu`, then answer each slot.
pub fn sign_round3(
    state: SignRound2State,
    share: &SigningShare,
    cohort: &SigningCohort,
    r1: &AuthenticatedSignRound<SignRound1Msg>,
    r2: &AuthenticatedSignRound<SignRound2Msg>,
) -> Result<SignRound3Msg, Error> {
    check_signer(share, cohort, state.active_mask)?;
    if share.index != state.member
        || cohort.cert_digest != state.cert_digest
        || !r1.belongs_to(&state.session_id, &state.cert_digest, state.active_mask)
        || !r2.belongs_to(&state.session_id, &state.cert_digest, state.active_mask)
    {
        return Err(Error::InvalidRound);
    }
    let own = r1.get(state.member).ok_or(Error::OwnMessageOmitted)?;
    if !bool::from(own.commitment.ct_eq(&state.commitment)) {
        return Err(Error::OwnMessageOmitted);
    }
    if r1.entries().len() != state.r1_commitments.len()
        || r1
            .commitments()
            .zip(state.r1_commitments.iter())
            .any(|((m1, c1), (m2, c2))| m1 != *m2 || !bool::from(c1.ct_eq(c2)))
    {
        return Err(Error::CommitmentMismatch);
    }
    let params = ThresholdMlDsaParams::for_threshold(cohort.threshold)?;
    for member in state.active_mask.members() {
        let opened = r2.get(member).ok_or(Error::InvalidRound)?;
        let committed = r1.get(member).ok_or(Error::InvalidRound)?;
        if !bool::from(opened.mu.ct_eq(&state.mu)) {
            return Err(Error::MessageDigestMismatch);
        }
        if opened.k_batch != params.k_batch {
            return Err(Error::InvalidRound);
        }
        let recomputed = r1_commitment(
            &state.session_id,
            &cohort.cert_digest,
            &cohort.tr,
            member,
            state.active_mask,
            &opened.w_buf,
        );
        if !bool::from(recomputed.ct_eq(&committed.commitment)) {
            return Err(Error::CommitmentMismatch);
        }
    }
    let slots = usize::from(params.k_batch);
    let w_sums = aggregate_w(r2, slots)?;
    let (mut s1_hat, mut s2_hat) = share.partial_secret(state.active_mask)?;

    let mut z_buf = Vec::with_capacity(slots.saturating_mul(VECL_Q_BYTES));
    let mut zf = Zeroizing::new(vec![0i64; BALL_DIM]);
    let mut z: VecL = zero_vec();
    for (w, st) in w_sums.iter().zip(state.st.chunks_exact(BALL_DIM)) {
        let c_tilde = challenge_seed(&state.mu, &w1_encode(w));
        let mut c_hat = sample_in_ball(&c_tilde);
        c_hat.ntt();
        let mut cs1 = scalar_vec_mul(&c_hat, &s1_hat);
        let mut cs2 = scalar_vec_mul(&c_hat, &s2_hat);
        let coeffs = cs1.iter().chain(cs2.iter()).flat_map(|p| p.0.iter());
        for ((out, c), s) in zf.iter_mut().zip(coeffs).zip(st.iter()) {
            *out = center_mod_q(*c).wrapping_shl(16).wrapping_add(*s);
        }
        cs1.zeroize();
        cs2.zeroize();
        let reject = excess_norm_sq(&zf, params.r, params.nu);
        let (zf_y, _) = zf.split_at(Y_DIM);
        for (poly, chunk) in z.iter_mut().zip(zf_y.chunks_exact(N)) {
            for (c, v) in poly.0.iter_mut().zip(chunk.iter()) {
                *c = from_signed(round_q16(*v)) & 0u32.wrapping_sub(u32::from(!reject));
            }
        }
        pack_poly_q_vec(&z, &mut z_buf);
    }
    z.zeroize();
    s1_hat.zeroize();
    s2_hat.zeroize();
    Ok(SignRound3Msg {
        session_id: state.session_id,
        active_mask: state.active_mask,
        view: signing_view(
            &state.session_id,
            &state.cert_digest,
            state.active_mask,
            &state.mu,
            state.r1_commitments.iter().copied(),
        ),
        k_batch: params.k_batch,
        z_buf,
    })
}

/// Combine the public Rounds 2 and 3 into a FIPS 204 signature.
///
/// Returns [`Error::RejectionRetryNeeded`] when no slot meets the bounds;
/// the signers then start a new session. [`crate::sign_audit`] checks each
/// member's public messages of a session on their own.
pub fn combine_signature(
    cohort: &SigningCohort,
    msg: &[u8],
    ctx: &[u8],
    r2: &AuthenticatedSignRound<SignRound2Msg>,
    r3: &AuthenticatedSignRound<SignRound3Msg>,
) -> Result<Box<[u8; SIG_LEN]>, Error> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidLength);
    }
    let (session, cert, active) = (r2.session_id, cohort.cert_digest, r2.active_mask);
    if !r2.belongs_to(&session, &cert, active) || !r3.belongs_to(&session, &cert, active) {
        return Err(Error::InvalidRound);
    }
    check_active_mask(r2.active_mask, cohort.threshold)?;
    let mu = message_representative(&cohort.tr, ctx, msg);
    let params = ThresholdMlDsaParams::for_threshold(cohort.threshold)?;
    let opened = r2.entries().iter().map(|(member, msg)| {
        let commitment = r1_commitment(&session, &cert, &cohort.tr, *member, active, &msg.w_buf);
        (*member, commitment)
    });
    let view = signing_view(&session, &cert, active, &mu, opened);
    for member in active.members() {
        let opened = r2.get(member).ok_or(Error::InvalidRound)?;
        let response = r3.get(member).ok_or(Error::InvalidRound)?;
        if opened.mu != mu {
            return Err(Error::MessageDigestMismatch);
        }
        if opened.k_batch != params.k_batch || response.k_batch != params.k_batch {
            return Err(Error::InvalidRound);
        }
        if response.view != view {
            return Err(Error::CommitmentMismatch);
        }
    }
    let slots = usize::from(params.k_batch);
    let w_sums = aggregate_w(r2, slots)?;
    let (a_hat, t1) = matrix_for(cohort);
    let mut t1_hat = t1;
    for poly in t1_hat.iter_mut() {
        for c in poly.0.iter_mut() {
            *c = c.wrapping_shl(D);
        }
    }
    vec_ntt(&mut t1_hat);

    for (slot, w) in w_sums.iter().enumerate() {
        let start = slot.checked_mul(VECL_Q_BYTES).ok_or(Error::InvalidLength)?;
        let end = start
            .checked_add(VECL_Q_BYTES)
            .ok_or(Error::InvalidLength)?;
        let mut z: VecL = zero_vec();
        let mut complete = true;
        for (_, response) in r3.entries() {
            let chunk = response.z_buf.get(start..end).ok_or(Error::InvalidLength)?;
            let part = unpack_poly_q_vec::<L_DIM>(chunk).ok_or(Error::InvalidEncoding)?;
            if part.iter().all(|p| p.0.iter().all(|c| *c == 0)) {
                complete = false;
            }
            vec_add_assign(&mut z, &part);
        }
        if !complete || vec_inf_norm(&z) >= GAMMA1.saturating_sub(BETA) {
            continue;
        }
        let c_tilde = challenge_seed(&mu, &w1_encode(w));
        let mut c_hat = sample_in_ball(&c_tilde);
        c_hat.ntt();
        let mut z_hat = z.clone();
        vec_ntt(&mut z_hat);
        let mut r_prime = mat_vec(&a_hat, &z_hat);
        let ct1 = scalar_vec_mul(&c_hat, &t1_hat);
        vec_sub_assign(&mut r_prime, &ct1);
        let mut f = r_prime.clone();
        vec_sub_assign(&mut f, w);
        if vec_inf_norm(&f) >= GAMMA2 {
            continue;
        }
        let mut hint = [[0u8; N]; K_DIM];
        for ((row, fp), rp) in hint.iter_mut().zip(f.iter()).zip(r_prime.iter()) {
            for ((h, fc), rc) in row.iter_mut().zip(fp.0.iter()).zip(rp.0.iter()) {
                *h = make_hint(neg_mod(*fc), *rc);
            }
        }
        let Some(sig) = pack_signature(&c_tilde, &z, &hint) else {
            continue;
        };
        if verify_mldsa65(&cohort.quorum_vk, ctx, msg, &sig) {
            return Ok(Box::new(sig));
        }
    }
    Err(Error::RejectionRetryNeeded)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::subsets::{active_sets, subsets_for};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// Every signature must pass three independent FIPS 204 verifiers.
    pub(crate) fn assert_fips204_valid(
        vk: &[u8; PK_LEN],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; SIG_LEN],
    ) {
        assert!(verify_mldsa65(vk, ctx, msg, sig), "ml-dsa rejected");
        let lk = libcrux_ml_dsa::MLDSAVerificationKey::new(*vk);
        let ls = libcrux_ml_dsa::MLDSASignature::new(*sig);
        assert!(
            libcrux_ml_dsa::ml_dsa_65::verify(&lk, msg, ctx, &ls).is_ok(),
            "libcrux-ml-dsa rejected"
        );
        use fips204::traits::{SerDes, Verifier};
        let fk = fips204::ml_dsa_65::PublicKey::try_from_bytes(*vk).unwrap();
        assert!(fk.verify(msg, sig, ctx), "fips204 rejected");
    }

    pub(crate) struct Dealt {
        pub(crate) cohort: SigningCohort,
        pub(crate) shares: Vec<SigningShare>,
        pub(crate) keys: Vec<MemberSigningKey>,
    }

    /// Trusted-dealer key generation for tests.
    pub(crate) fn deal(threshold: Threshold, tag: u8) -> Dealt {
        let mut rho = [0u8; 32];
        shake256(&[b"test-dealer-rho", &[tag]], &mut rho);
        let a_hat = expand_a(&rho);
        let masks = subsets_for(threshold);
        let seeds: Vec<(SubsetMask, [u8; 32])> = masks
            .iter()
            .map(|mask| {
                let mut seed = [0u8; 32];
                shake256(&[b"test-dealer-seed", &[tag, mask.get()]], &mut seed);
                (*mask, seed)
            })
            .collect();
        let mut t_sum: VecK = zero_vec();
        for (_, seed) in &seeds {
            vec_add_assign(&mut t_sum, &subset_public(&a_hat, seed));
        }
        let qvk = quorum_verifying_key(&rho, &t_sum);
        let mut keys = Vec::new();
        let mut members = Vec::new();
        let mut shares = Vec::new();
        for i in 1..=threshold.n() {
            let index = MemberIndex::new(i).unwrap();
            let key = MemberSigningKey::from_seed([tag ^ (i as u8) ^ 0xa0; 32]);
            members.push((index, key.verifying_key()));
            keys.push(key);
            let mine: Vec<(SubsetMask, &[u8; 32])> = seeds
                .iter()
                .filter(|(mask, _)| mask.contains(index))
                .map(|(mask, seed)| (*mask, seed))
                .collect();
            shares.push(SigningShare::from_subset_seeds(index, threshold, &mine).unwrap());
        }
        let cohort =
            SigningCohort::new(CertDigest::new([tag; 32]), threshold, qvk, members).unwrap();
        Dealt {
            cohort,
            shares,
            keys,
        }
    }

    pub(crate) struct Rounds {
        pub(crate) r1: AuthenticatedSignRound<SignRound1Msg>,
        pub(crate) r2: AuthenticatedSignRound<SignRound2Msg>,
        pub(crate) r3: AuthenticatedSignRound<SignRound3Msg>,
    }

    fn signers(_d: &Dealt, active: SubsetMask) -> Vec<usize> {
        active.members().map(|m| usize::from(m.get() - 1)).collect()
    }

    /// Run the three rounds honestly once.
    pub(crate) fn run_rounds(
        d: &Dealt,
        active: SubsetMask,
        session: SignSessionId,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut ChaCha20Rng,
    ) -> Rounds {
        let who = signers(d, active);
        let mut states = Vec::new();
        let mut env1 = Vec::new();
        for i in &who {
            let (m, s) = sign_round1(&d.shares[*i], &d.cohort, session, active, rng).unwrap();
            env1.push(
                SignedSignEnvelope::sign(&d.keys[*i], &d.cohort, d.shares[*i].index(), &m).unwrap(),
            );
            states.push(s);
        }
        let r1 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env1).unwrap();
        let mut states2 = Vec::new();
        let mut env2 = Vec::new();
        for (i, s) in who.iter().zip(states) {
            let (m, s2) = sign_round2(s, &d.cohort, msg, ctx, &r1).unwrap();
            env2.push(
                SignedSignEnvelope::sign(&d.keys[*i], &d.cohort, d.shares[*i].index(), &m).unwrap(),
            );
            states2.push(s2);
        }
        let r2 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env2).unwrap();
        let mut env3 = Vec::new();
        for (i, s) in who.iter().zip(states2) {
            let m = sign_round3(s, &d.shares[*i], &d.cohort, &r1, &r2).unwrap();
            env3.push(
                SignedSignEnvelope::sign(&d.keys[*i], &d.cohort, d.shares[*i].index(), &m).unwrap(),
            );
        }
        let r3 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env3).unwrap();
        Rounds { r1, r2, r3 }
    }

    /// Sign with retries; returns the signature and the number of sessions.
    pub(crate) fn sign_with_retries(
        d: &Dealt,
        active: SubsetMask,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut ChaCha20Rng,
    ) -> (Box<[u8; SIG_LEN]>, u32) {
        for attempt in 1..=40u32 {
            let mut sid = [0u8; 32];
            rand_chacha::rand_core::Rng::fill_bytes(rng, &mut sid);
            let session = SignSessionId::new(sid);
            let rounds = run_rounds(d, active, session, msg, ctx, rng);
            match combine_signature(&d.cohort, msg, ctx, &rounds.r2, &rounds.r3) {
                Ok(sig) => return (sig, attempt),
                Err(Error::RejectionRetryNeeded) => continue,
                Err(e) => panic!("combine failed: {e:?}"),
            }
        }
        panic!("no signature after 40 sessions");
    }

    fn shapes() -> Vec<Threshold> {
        crate::ids::ADMISSIBLE_SHAPES
            .iter()
            .map(|(t, n)| Threshold::new(*t, *n).unwrap())
            .collect()
    }

    #[test]
    fn params_cover_every_shape() {
        let expected = [
            (5, 540_212, 540_378),
            (6, 540_212, 540_378),
            (20, 506_761, 506_928),
            (8, 552_371, 552_575),
            (62, 552_909, 553_145),
            (8, 571_208, 571_412),
            (95, 536_793, 537_058),
        ];
        for (th, (k, r, rp)) in shapes().into_iter().zip(expected) {
            let p = ThresholdMlDsaParams::for_threshold(th).unwrap();
            assert_eq!((p.k_batch, p.nu, p.r, p.r_prime), (k, 6, r, rp));
            // Largest Round 2 payload stays below the signing-message cap.
            assert!(usize::from(k) * VECK_Q_BYTES + 200 < SIGN_MESSAGE_CAP);
        }
    }

    #[test]
    fn member_keys_sign_and_verify() {
        let key = MemberSigningKey::from_seed([3; 32]);
        let vk = key.verifying_key();
        let sig = key.sign(b"ctx", b"msg").unwrap();
        vk.verify(b"ctx", b"msg", &sig).unwrap();
        assert_fips204_valid(vk.as_bytes(), b"msg", b"ctx", &sig);
        assert_eq!(
            vk.verify(b"ctx", b"other", &sig),
            Err(Error::InvalidSignature)
        );
        assert_eq!(key.sign(&[0; 256], b"msg"), Err(Error::InvalidLength));
        assert_eq!(format!("{key:?}"), "MemberSigningKey(..)");
    }

    #[test]
    fn every_shape_signs_with_one_active_set() {
        let mut rng = ChaCha20Rng::from_seed([11; 32]);
        for (tag, th) in shapes().into_iter().enumerate() {
            let d = deal(th, tag as u8);
            let active = active_sets(th)[0];
            let (sig, _) = sign_with_retries(&d, active, b"threshold message", b"", &mut rng);
            assert_fips204_valid(
                d.cohort.quorum_verifying_key(),
                b"threshold message",
                b"",
                &sig,
            );
        }
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn every_shape_signs_with_every_active_set() {
        let mut rng = ChaCha20Rng::from_seed([12; 32]);
        for (tag, th) in shapes().into_iter().enumerate() {
            let d = deal(th, 0x40 | tag as u8);
            for active in active_sets(th) {
                let ctx = [active.get(); 7];
                let (sig, _) = sign_with_retries(&d, active, b"all sets", &ctx, &mut rng);
                assert_fips204_valid(d.cohort.quorum_verifying_key(), b"all sets", &ctx, &sig);
            }
        }
    }

    #[test]
    fn retries_converge_and_contexts_bind() {
        let th = Threshold::new(2, 3).unwrap();
        let d = deal(th, 0x21);
        let mut rng = ChaCha20Rng::from_seed([13; 32]);
        let active = SubsetMask::new(0b011).unwrap();
        let mut total = 0;
        for i in 0..4u8 {
            let ctx = vec![i; 255];
            let (sig, attempts) = sign_with_retries(&d, active, b"m", &ctx, &mut rng);
            total += attempts;
            assert_fips204_valid(d.cohort.quorum_verifying_key(), b"m", &ctx, &sig);
            assert!(!verify_mldsa65(
                d.cohort.quorum_verifying_key(),
                b"",
                b"m",
                &sig
            ));
        }
        assert!(total <= 24, "{total} sessions for 4 signatures");
    }

    fn round1_envelopes(
        d: &Dealt,
        active: SubsetMask,
        session: SignSessionId,
        rng: &mut ChaCha20Rng,
    ) -> (Vec<SignRound1State>, Vec<SignedSignEnvelope>) {
        let mut states = Vec::new();
        let mut env = Vec::new();
        for i in signers(d, active) {
            let (m, s) = sign_round1(&d.shares[i], &d.cohort, session, active, rng).unwrap();
            env.push(
                SignedSignEnvelope::sign(&d.keys[i], &d.cohort, d.shares[i].index(), &m).unwrap(),
            );
            states.push(s);
        }
        (states, env)
    }

    #[test]
    fn rounds_reject_tampering_and_equivocation() {
        let th = Threshold::new(2, 3).unwrap();
        let d = deal(th, 0x31);
        let mut rng = ChaCha20Rng::from_seed([14; 32]);
        let active = SubsetMask::new(0b101).unwrap();
        let session = SignSessionId::new([5; 32]);

        // Envelope checks.
        let (_, env) = round1_envelopes(&d, active, session, &mut rng);
        let mut altered = env.clone();
        altered[0].payload_mut()[40] ^= 1;
        assert_eq!(
            AuthenticatedSignRound::<SignRound1Msg>::verify(&d.cohort, &session, active, &altered)
                .unwrap_err(),
            Error::InvalidSignature
        );
        let dup = vec![env[0].clone(), env[0].clone()];
        assert_eq!(
            AuthenticatedSignRound::<SignRound1Msg>::verify(&d.cohort, &session, active, &dup)
                .unwrap_err(),
            Error::InvalidIndex
        );
        assert_eq!(
            AuthenticatedSignRound::<SignRound1Msg>::verify(&d.cohort, &session, active, &env[..1])
                .unwrap_err(),
            Error::InvalidRound
        );
        assert_eq!(
            AuthenticatedSignRound::<SignRound2Msg>::verify(&d.cohort, &session, active, &env)
                .unwrap_err(),
            Error::InvalidRound
        );
        let other = SignSessionId::new([6; 32]);
        assert_eq!(
            AuthenticatedSignRound::<SignRound1Msg>::verify(&d.cohort, &other, active, &env)
                .unwrap_err(),
            Error::InvalidRound
        );
        let encoded: Vec<Vec<u8>> = env.iter().map(SignedSignEnvelope::encode).collect();
        let decoded: Vec<SignedSignEnvelope> = encoded
            .iter()
            .map(|b| SignedSignEnvelope::decode(b).unwrap())
            .collect();
        assert_eq!(decoded, env);
        assert!(SignedSignEnvelope::decode(&encoded[0][..encoded[0].len() - 1]).is_err());

        // Context length.
        let (states, env) = round1_envelopes(&d, active, session, &mut rng);
        let r1 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env).unwrap();
        let mut states = states.into_iter();
        let s = states.next().unwrap();
        assert_eq!(
            sign_round2(s, &d.cohort, b"m", &[0; 256], &r1).unwrap_err(),
            Error::InvalidLength
        );

        // Own commitment replaced.
        let (states, env) = round1_envelopes(&d, active, session, &mut rng);
        let mut r1 =
            AuthenticatedSignRound::<SignRound1Msg>::verify(&d.cohort, &session, active, &env)
                .unwrap();
        r1.entries_mut()[0].1.commitment[0] ^= 1;
        let s = states.into_iter().next().unwrap();
        assert_eq!(
            sign_round2(s, &d.cohort, b"m", b"", &r1).unwrap_err(),
            Error::OwnMessageOmitted
        );

        // mu equivocation and commitment tampering before any secret use.
        let rounds_for = |msgs: [&[u8]; 2], tamper_w: bool, rng: &mut ChaCha20Rng| {
            let (states, env) = round1_envelopes(&d, active, session, rng);
            let r1 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env).unwrap();
            let mut s2s = Vec::new();
            let mut env2 = Vec::new();
            for ((i, s), m) in signers(&d, active).into_iter().zip(states).zip(msgs) {
                let (mut out, s2) = sign_round2(s, &d.cohort, m, b"", &r1).unwrap();
                if tamper_w && i == 2 {
                    out.w_buf[7] ^= 1;
                }
                env2.push(
                    SignedSignEnvelope::sign(&d.keys[i], &d.cohort, d.shares[i].index(), &out)
                        .unwrap(),
                );
                s2s.push(s2);
            }
            let r2 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env2).unwrap();
            let s = s2s.into_iter().next().unwrap();
            sign_round3(s, &d.shares[0], &d.cohort, &r1, &r2)
        };
        assert_eq!(
            rounds_for([b"m", b"other"], false, &mut rng).unwrap_err(),
            Error::MessageDigestMismatch
        );
        assert_eq!(
            rounds_for([b"m", b"m"], true, &mut rng).unwrap_err(),
            Error::CommitmentMismatch
        );
        assert!(rounds_for([b"m", b"m"], false, &mut rng).is_ok());

        // Replacing a co-signer's Round 1 commitment after Round 2 must be refused even when
        // the replacement Round 2 opens the replacement Round 1 validly.
        let (states, env1) = round1_envelopes(&d, active, session, &mut rng);
        let r1 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env1).unwrap();
        let mut states = states.into_iter();
        let s1_member1 = states.next().unwrap();
        let (out2_member1, s2_member1) =
            sign_round2(s1_member1, &d.cohort, b"m", b"", &r1).unwrap();
        let env2_member1 =
            SignedSignEnvelope::sign(&d.keys[0], &d.cohort, d.shares[0].index(), &out2_member1)
                .unwrap();

        let (m1_new_member3, s1_new_member3) =
            sign_round1(&d.shares[2], &d.cohort, session, active, &mut rng).unwrap();
        let env1_new_member3 =
            SignedSignEnvelope::sign(&d.keys[2], &d.cohort, d.shares[2].index(), &m1_new_member3)
                .unwrap();
        let r1_swapped = AuthenticatedSignRound::verify(
            &d.cohort,
            &session,
            active,
            &[env1[0].clone(), env1_new_member3],
        )
        .unwrap();
        let (out2_new_member3, _) =
            sign_round2(s1_new_member3, &d.cohort, b"m", b"", &r1_swapped).unwrap();
        let env2_new_member3 = SignedSignEnvelope::sign(
            &d.keys[2],
            &d.cohort,
            d.shares[2].index(),
            &out2_new_member3,
        )
        .unwrap();
        let r2_swapped = AuthenticatedSignRound::verify(
            &d.cohort,
            &session,
            active,
            &[env2_member1, env2_new_member3],
        )
        .unwrap();
        assert_eq!(
            sign_round3(
                s2_member1,
                &d.shares[0],
                &d.cohort,
                &r1_swapped,
                &r2_swapped
            )
            .unwrap_err(),
            Error::CommitmentMismatch
        );
    }

    #[test]
    fn combine_rejects_tampered_responses_and_messages() {
        let th = Threshold::new(2, 3).unwrap();
        let d = deal(th, 0x41);
        let mut rng = ChaCha20Rng::from_seed([15; 32]);
        let active = SubsetMask::new(0b110).unwrap();
        let rounds = loop {
            let mut sid = [0u8; 32];
            rand_chacha::rand_core::Rng::fill_bytes(&mut rng, &mut sid);
            let r = run_rounds(&d, active, SignSessionId::new(sid), b"m", b"c", &mut rng);
            if combine_signature(&d.cohort, b"m", b"c", &r.r2, &r.r3).is_ok() {
                break r;
            }
        };
        assert_eq!(
            combine_signature(&d.cohort, b"x", b"c", &rounds.r2, &rounds.r3).unwrap_err(),
            Error::MessageDigestMismatch
        );
        assert_eq!(
            combine_signature(&d.cohort, b"m", &[0; 256], &rounds.r2, &rounds.r3).unwrap_err(),
            Error::InvalidLength
        );
        let mut r3 = rounds.r3.clone();
        for (_, m) in r3.entries_mut().iter_mut() {
            for b in m.z_buf.iter_mut().step_by(97) {
                *b ^= 0x10;
            }
        }
        assert!(matches!(
            combine_signature(&d.cohort, b"m", b"c", &rounds.r2, &r3).unwrap_err(),
            Error::RejectionRetryNeeded | Error::InvalidEncoding
        ));
        let mut r3 = rounds.r3.clone();
        r3.entries_mut()[0].1.z_buf.truncate(10);
        assert!(combine_signature(&d.cohort, b"m", b"c", &rounds.r2, &r3).is_err());
        assert!(!rounds.r1.entries().is_empty());
    }

    #[test]
    fn messages_roundtrip_and_reject_bad_lengths() {
        let session = SignSessionId::new([1; 32]);
        let active = SubsetMask::new(0b011).unwrap();
        let m1 = SignRound1Msg {
            session_id: session,
            active_mask: active,
            commitment: [9; 32],
        };
        assert_eq!(m1.encode().len(), 66);
        assert_eq!(SignRound1Msg::decode(&m1.encode()).unwrap(), m1);
        let m2 = SignRound2Msg {
            session_id: session,
            active_mask: active,
            mu: [2; 64],
            k_batch: 2,
            w_buf: vec![0; 2 * VECK_Q_BYTES],
        };
        assert_eq!(SignRound2Msg::decode(&m2.encode()).unwrap(), m2);
        let mut bad = m2.clone();
        bad.w_buf.pop();
        assert_eq!(
            SignRound2Msg::decode(&bad.encode()),
            Err(Error::InvalidLength)
        );
        let m3 = SignRound3Msg {
            session_id: session,
            active_mask: active,
            view: [3; 32],
            k_batch: 1,
            z_buf: vec![0; VECL_Q_BYTES],
        };
        assert_eq!(SignRound3Msg::decode(&m3.encode()).unwrap(), m3);
        let mut zero = m3.clone();
        zero.k_batch = 0;
        zero.z_buf.clear();
        assert_eq!(
            SignRound3Msg::decode(&zero.encode()),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn signing_share_requires_exact_subsets() {
        let th = Threshold::new(2, 3).unwrap();
        let index = MemberIndex::new(1).unwrap();
        let seed = [1u8; 32];
        let masks = subsets_containing(index, th);
        let one: Vec<(SubsetMask, &[u8; 32])> = vec![(masks[0], &seed)];
        assert_eq!(
            SigningShare::from_subset_seeds(index, th, &one).unwrap_err(),
            Error::InvalidSubsetMask
        );
        let all: Vec<(SubsetMask, &[u8; 32])> = masks.iter().map(|m| (*m, &seed)).collect();
        let share = SigningShare::from_subset_seeds(index, th, &all).unwrap();
        assert!(!format!("{share:?}").contains("s1"));
    }
}
