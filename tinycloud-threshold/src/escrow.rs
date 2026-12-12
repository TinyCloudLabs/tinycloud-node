//! Data-key escrow with derandomised replicated secret sharing.
//!
//! A writer wraps a 32-byte [`DataKey`] offline against a verified
//! certificate. Every subset `U` of the shape's family receives a share
//! `s_U` and a blinding value `beta_U` derived from the writer's random
//! `sigma` and the key; both are committed in the immutable header and sealed
//! to the epoch X-Wing keys of the members holding `U`. Unwrapping re-derives
//! every value from the recovered `sigma` and compares the whole envelope in
//! constant time (`Direct`), or checks the quorum attestation of a reshared
//! envelope (`QuorumReshared`).

use core::fmt;

use rand_core::CryptoRng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::cert::VerifiedCertificate;
use crate::dst::{
    sha256, shake256_xof, tagged_hash, tagged_hash_parts, ESCROW_FO, ESCROW_HDR,
    ESCROW_QUORUM_ATTEST, ESCROW_SLOT, ESCROW_TAG, ESCROW_V, ESCROW_W, SUBSET_COMMIT,
};
use crate::encoding::{Decoder, Encoder, ESCROW_CAP};
use crate::error::Error;
use crate::identity::KeyIdentity;
use crate::ids::{CertDigest, Epoch, MemberIndex, RekeyCounter, SubsetMask};
use crate::mldsa_thresh::{verify_mldsa65, MLDSA65_SIGNATURE_LEN};
use crate::seal::{open, seal_with_ikm, SealedDealing, SEAL_IKM_LEN};
use crate::subsets::{subsets_containing, subsets_for};

const VERSION: u8 = 2;
/// FIPS 204 context of the quorum attestation on a reshared envelope.
pub const ESCROW_ATTEST_CONTEXT: &[u8] = b"TC-THRESHOLD-V2-ESCROW-ATTEST";
/// Length of a data key.
pub const DATA_KEY_LEN: usize = 32;
const SUBSET_VALUE_LEN: usize = 1 + 32 + 32;

/// A 32-byte symmetric data key.
#[derive(Clone)]
pub struct DataKey(Zeroizing<[u8; DATA_KEY_LEN]>);

impl DataKey {
    /// Wrap raw key bytes.
    pub fn from_bytes(bytes: [u8; DATA_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Draw a fresh key.
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut key = Zeroizing::new([0u8; DATA_KEY_LEN]);
        rng.fill_bytes(key.as_mut_slice());
        Self(key)
    }

    /// Borrow the key bytes.
    pub fn as_bytes(&self) -> &[u8; DATA_KEY_LEN] {
        &self.0
    }
}

impl PartialEq for DataKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&*other.0))
    }
}

impl Eq for DataKey {}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataKey(..)")
    }
}

/// Envelope mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowMode {
    /// Written by a data writer; one slot per member.
    Direct = 1,
    /// Produced by a cohort reshare; one slot per `(subset, member)` and a quorum attestation.
    QuorumReshared = 2,
}

impl EscrowMode {
    fn from_u8(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Direct),
            2 => Ok(Self::QuorumReshared),
            _ => Err(Error::InvalidEncoding),
        }
    }
}

/// Immutable envelope header; its digest is the HPKE `aad` of every slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowHeaderBody {
    pub(crate) mode: EscrowMode,
    pub(crate) cert_digest: CertDigest,
    pub(crate) rekey: RekeyCounter,
    pub(crate) epoch: Epoch,
    pub(crate) v: [u8; 32],
    pub(crate) w: [u8; 32],
    pub(crate) c_payload: [u8; 32],
    pub(crate) subset_commits: Vec<(SubsetMask, [u8; 32])>,
}

impl EscrowHeaderBody {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.encode_into(&mut e);
        e.finish()
    }

    fn encode_into(&self, e: &mut Encoder) {
        e.u8(VERSION);
        e.u8(self.mode as u8);
        e.fixed(self.cert_digest.as_bytes());
        e.u64(self.rekey.get());
        e.u64(self.epoch.get());
        e.fixed(&self.v);
        e.fixed(&self.w);
        e.fixed(&self.c_payload);
        e.u8(u8::try_from(self.subset_commits.len()).unwrap_or(u8::MAX));
        for (mask, commit) in &self.subset_commits {
            e.u8(mask.get());
            e.fixed(commit);
        }
    }

    fn decode_from(d: &mut Decoder<'_>) -> Result<Self, Error> {
        if d.u8()? != VERSION {
            return Err(Error::InvalidEncoding);
        }
        let mode = EscrowMode::from_u8(d.u8()?)?;
        let cert_digest = CertDigest::new(d.fixed()?);
        let rekey = RekeyCounter::new(d.u64()?);
        let epoch = Epoch::new(d.u64()?);
        let v = d.fixed()?;
        let w = d.fixed()?;
        let c_payload = d.fixed()?;
        let count = d.u8()?;
        let mut subset_commits: Vec<(SubsetMask, [u8; 32])> =
            Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let mask = SubsetMask::new(d.u8()?)?;
            if subset_commits
                .last()
                .is_some_and(|(m, _)| m.get() >= mask.get())
            {
                return Err(Error::InvalidEncoding);
            }
            subset_commits.push((mask, d.fixed()?));
        }
        Ok(Self {
            mode,
            cert_digest,
            rekey,
            epoch,
            v,
            w,
            c_payload,
            subset_commits,
        })
    }

    /// `TH(ESCROW_HDR, encode)`.
    pub fn digest(&self) -> [u8; 32] {
        tagged_hash(ESCROW_HDR, &self.encode())
    }

    /// Envelope mode.
    pub fn mode(&self) -> EscrowMode {
        self.mode
    }

    /// Certificate the slots are sealed under.
    pub fn cert_digest(&self) -> CertDigest {
        self.cert_digest
    }

    /// Rekey counter of the escrow root.
    pub fn rekey(&self) -> RekeyCounter {
        self.rekey
    }

    /// Epoch of the certificate the slots are sealed under.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Subset commitments, ascending by mask.
    pub fn subset_commits(&self) -> &[(SubsetMask, [u8; 32])] {
        &self.subset_commits
    }

    pub(crate) fn commit_for(&self, mask: SubsetMask) -> Result<&[u8; 32], Error> {
        self.subset_commits
            .iter()
            .find(|(m, _)| *m == mask)
            .map(|(_, c)| c)
            .ok_or(Error::InvalidSubsetMask)
    }

    /// The header belongs to `cert` and covers exactly its subset family.
    pub(crate) fn check_cert(&self, cert: &VerifiedCertificate) -> Result<(), Error> {
        let ctx = cert.key_context();
        let masks: Vec<SubsetMask> = self.subset_commits.iter().map(|(m, _)| *m).collect();
        if self.cert_digest != cert.digest()
            || self.rekey != ctx.rekey()
            || self.epoch != ctx.epoch()
            || masks != subsets_for(ctx.threshold())
        {
            return Err(Error::ContextMismatch);
        }
        Ok(())
    }
}

/// Envelope slots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EscrowSlots {
    /// `Direct`: member `i`'s bundle of every subset containing `i`.
    PerMember(Vec<(MemberIndex, SealedDealing)>),
    /// `QuorumReshared`: one subset value per `(U, k)` with `k` in `U`.
    PerSubsetMember(Vec<(SubsetMask, MemberIndex, SealedDealing)>),
}

impl EscrowSlots {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.encode_into(&mut e);
        e.finish()
    }

    fn encode_into(&self, e: &mut Encoder) {
        match self {
            Self::PerMember(slots) => {
                e.u8(EscrowMode::Direct as u8);
                e.u16(u16::try_from(slots.len()).unwrap_or(u16::MAX));
                for (i, sealed) in slots {
                    e.u16(i.get());
                    sealed.encode_into(e);
                }
            }
            Self::PerSubsetMember(slots) => {
                e.u8(EscrowMode::QuorumReshared as u8);
                e.u16(u16::try_from(slots.len()).unwrap_or(u16::MAX));
                for (mask, k, sealed) in slots {
                    e.u8(mask.get());
                    e.u16(k.get());
                    sealed.encode_into(e);
                }
            }
        }
    }

    fn decode_from(d: &mut Decoder<'_>) -> Result<Self, Error> {
        let mode = EscrowMode::from_u8(d.u8()?)?;
        let count = d.u16()?;
        if count > 6 * 95 {
            return Err(Error::LimitExceeded);
        }
        match mode {
            EscrowMode::Direct => {
                let mut slots = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    let i = MemberIndex::new(d.u16()?)?;
                    slots.push((i, SealedDealing::decode_from(d)?));
                }
                Ok(Self::PerMember(slots))
            }
            EscrowMode::QuorumReshared => {
                let mut slots = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    let mask = SubsetMask::new(d.u8()?)?;
                    let k = MemberIndex::new(d.u16()?)?;
                    slots.push((mask, k, SealedDealing::decode_from(d)?));
                }
                Ok(Self::PerSubsetMember(slots))
            }
        }
    }
}

/// Header, slots and the outer quorum attestation of a reshared envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowedCiphertext {
    pub(crate) header_body: EscrowHeaderBody,
    pub(crate) slots: EscrowSlots,
    pub(crate) quorum_sig: Option<Box<[u8; MLDSA65_SIGNATURE_LEN]>>,
}

impl EscrowedCiphertext {
    /// `header || slots || opt(quorum_sig)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.header_body.encode_into(&mut e);
        self.slots.encode_into(&mut e);
        match &self.quorum_sig {
            Some(sig) => {
                e.u8(1);
                e.fixed(sig.as_slice());
            }
            None => e.u8(0),
        }
        e.finish()
    }

    /// Strict decoding bounded by [`ESCROW_CAP`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, ESCROW_CAP)?;
        let header_body = EscrowHeaderBody::decode_from(&mut d)?;
        let slots = EscrowSlots::decode_from(&mut d)?;
        let quorum_sig = match d.u8()? {
            0 => None,
            1 => Some(Box::new(d.fixed::<MLDSA65_SIGNATURE_LEN>()?)),
            _ => return Err(Error::InvalidEncoding),
        };
        d.finish()?;
        let ct = Self {
            header_body,
            slots,
            quorum_sig,
        };
        ct.check_shape()?;
        Ok(ct)
    }

    fn check_shape(&self) -> Result<(), Error> {
        match (self.header_body.mode, &self.slots, &self.quorum_sig) {
            (EscrowMode::Direct, EscrowSlots::PerMember(_), None)
            | (EscrowMode::QuorumReshared, EscrowSlots::PerSubsetMember(_), Some(_)) => Ok(()),
            _ => Err(Error::InvalidCiphertext),
        }
    }

    /// Immutable header.
    pub fn header_body(&self) -> &EscrowHeaderBody {
        &self.header_body
    }

    /// Slots.
    pub fn slots(&self) -> &EscrowSlots {
        &self.slots
    }

    /// Quorum attestation of a reshared envelope.
    pub fn quorum_sig(&self) -> Option<&[u8; MLDSA65_SIGNATURE_LEN]> {
        self.quorum_sig.as_deref()
    }

    /// `TH(ESCROW_QUORUM_ATTEST, header_digest || SHA-256(encode(slots)))`.
    pub fn attestation_preimage(&self) -> [u8; 32] {
        attestation_preimage(&self.header_body, &self.slots)
    }

    /// Check the quorum attestation under the certificate's quorum key.
    pub(crate) fn verify_attestation(&self, cert: &VerifiedCertificate) -> Result<(), Error> {
        let sig = self.quorum_sig.as_deref().ok_or(Error::InvalidCiphertext)?;
        if verify_mldsa65(
            cert.quorum_verifying_key(),
            ESCROW_ATTEST_CONTEXT,
            &self.attestation_preimage(),
            sig,
        ) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

/// `TH(ESCROW_QUORUM_ATTEST, header_digest || SHA-256(encode(slots)))`.
pub fn attestation_preimage(header: &EscrowHeaderBody, slots: &EscrowSlots) -> [u8; 32] {
    tagged_hash_parts(
        ESCROW_QUORUM_ATTEST,
        &[&header.digest(), &sha256(&slots.encode())],
    )
}

/// One subset share and blinding value.
#[derive(Clone)]
pub(crate) struct SubsetValue {
    pub(crate) mask: SubsetMask,
    pub(crate) s: Zeroizing<[u8; 32]>,
    pub(crate) beta: Zeroizing<[u8; 32]>,
}

impl SubsetValue {
    pub(crate) fn same(&self, other: &Self) -> Choice {
        self.mask.get().ct_eq(&other.mask.get())
            & self.s.ct_eq(&*other.s)
            & self.beta.ct_eq(&*other.beta)
    }
}

/// `TH(SUBSET_COMMIT, cert || lp(id) || u8(U) || s_U || beta_U)`.
pub(crate) fn subset_commit(cert: &CertDigest, id: &KeyIdentity, v: &SubsetValue) -> [u8; 32] {
    let lp = lp_id(id);
    tagged_hash_parts(
        SUBSET_COMMIT,
        &[
            cert.as_bytes(),
            &lp,
            &[v.mask.get()],
            v.s.as_slice(),
            v.beta.as_slice(),
        ],
    )
}

fn lp_id(id: &KeyIdentity) -> Vec<u8> {
    let mut e = Encoder::new();
    e.lp(id.as_bytes());
    e.finish()
}

/// `count:u8 || (u8 U || s_U || beta_U)*`.
pub(crate) fn encode_bundle(values: &[SubsetValue]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        1usize.saturating_add(values.len().saturating_mul(SUBSET_VALUE_LEN)),
    ));
    out.push(u8::try_from(values.len()).unwrap_or(u8::MAX));
    for v in values {
        out.push(v.mask.get());
        out.extend_from_slice(v.s.as_slice());
        out.extend_from_slice(v.beta.as_slice());
    }
    out
}

pub(crate) fn decode_bundle(bytes: &[u8]) -> Result<Vec<SubsetValue>, Error> {
    let (count, rest) = bytes.split_first().ok_or(Error::InvalidEncoding)?;
    if rest.len() != usize::from(*count).saturating_mul(SUBSET_VALUE_LEN) {
        return Err(Error::InvalidEncoding);
    }
    let mut out: Vec<SubsetValue> = Vec::with_capacity(usize::from(*count));
    for chunk in rest.chunks_exact(SUBSET_VALUE_LEN) {
        let (mask, tail) = chunk.split_first().ok_or(Error::InvalidEncoding)?;
        let (s, beta) = tail.split_at_checked(32).ok_or(Error::InvalidEncoding)?;
        let mask = SubsetMask::new(*mask)?;
        if out.last().is_some_and(|v| v.mask.get() >= mask.get()) {
            return Err(Error::InvalidEncoding);
        }
        out.push(SubsetValue {
            mask,
            s: Zeroizing::new(s.try_into().map_err(|_| Error::InvalidEncoding)?),
            beta: Zeroizing::new(beta.try_into().map_err(|_| Error::InvalidEncoding)?),
        });
    }
    Ok(out)
}

/// Check bundle masks are exactly `expected` and every value matches its header commitment.
pub(crate) fn check_bundle(
    header: &EscrowHeaderBody,
    id: &KeyIdentity,
    values: &[SubsetValue],
    expected: &[SubsetMask],
) -> Result<(), Error> {
    let masks: Vec<SubsetMask> = values.iter().map(|v| v.mask).collect();
    if masks != expected {
        return Err(Error::InvalidSubsetMask);
    }
    let mut ok = Choice::from(1);
    for v in values {
        ok &= subset_commit(&header.cert_digest, id, v).ct_eq(header.commit_for(v.mask)?);
    }
    if bool::from(ok) {
        Ok(())
    } else {
        Err(Error::InvalidShareCommitment)
    }
}

/// `ESCROW_SLOT || cert || u16 i` for a `Direct` slot.
pub(crate) fn direct_slot_info(cert: &CertDigest, i: MemberIndex) -> Vec<u8> {
    let mut e = Encoder::new();
    e.fixed(ESCROW_SLOT);
    e.fixed(cert.as_bytes());
    e.u16(i.get());
    e.finish()
}

/// `ESCROW_SLOT || cert || u8 U || u16 k` for a reshared slot.
pub(crate) fn reshared_slot_info(cert: &CertDigest, mask: SubsetMask, k: MemberIndex) -> Vec<u8> {
    let mut e = Encoder::new();
    e.fixed(ESCROW_SLOT);
    e.fixed(cert.as_bytes());
    e.u8(mask.get());
    e.u16(k.get());
    e.finish()
}

/// `lp(network) || u64 rekey || lp(id)`.
fn payload_prefix(id: &KeyIdentity, rekey: RekeyCounter) -> Vec<u8> {
    let mut e = Encoder::new();
    e.lp(id.network().as_bytes());
    e.u64(rekey.get());
    e.lp(id.as_bytes());
    e.finish()
}

fn xor32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
        *o = x ^ y;
    }
    out
}

pub(crate) fn xor_into(acc: &mut [u8; 32], v: &[u8; 32]) {
    for (a, b) in acc.iter_mut().zip(v) {
        *a ^= b;
    }
}

/// Deterministic `Direct` envelope for `(sigma, key)` under `cert`.
fn build_direct(
    cert: &VerifiedCertificate,
    id: &KeyIdentity,
    sigma: &[u8; 32],
    key: &DataKey,
) -> Result<EscrowedCiphertext, Error> {
    let ctx = cert.key_context();
    if id.network() != ctx.network() {
        return Err(Error::ContextMismatch);
    }
    let th = ctx.threshold();
    let masks = subsets_for(th);
    let n = usize::from(th.n());
    let cd = cert.digest();
    let lp = lp_id(id);
    let total = masks
        .len()
        .saturating_mul(64)
        .saturating_add(n.saturating_mul(SEAL_IKM_LEN));
    let mut stream = Zeroizing::new(vec![0u8; total]);
    shake256_xof(
        ESCROW_FO,
        &[cd.as_bytes(), &lp, sigma, key.as_bytes()],
        stream.as_mut_slice(),
    );
    let (subset_bytes, coin_bytes) = stream.split_at(masks.len().saturating_mul(64));
    let mut values = Vec::with_capacity(masks.len());
    for (mask, chunk) in masks.iter().zip(subset_bytes.chunks_exact(64)) {
        let (s, beta) = chunk.split_at(32);
        values.push(SubsetValue {
            mask: *mask,
            s: Zeroizing::new(s.try_into().map_err(|_| Error::InvalidLength)?),
            beta: Zeroizing::new(beta.try_into().map_err(|_| Error::InvalidLength)?),
        });
    }
    let mut s0 = Zeroizing::new([0u8; 32]);
    for v in &values {
        xor_into(&mut s0, &v.s);
    }
    let prefix = payload_prefix(id, ctx.rekey());
    let v = xor32(
        sigma,
        &tagged_hash_parts(ESCROW_V, &[&prefix, s0.as_slice()]),
    );
    let w = xor32(
        key.as_bytes(),
        &tagged_hash_parts(ESCROW_W, &[&prefix, sigma]),
    );
    let c_payload = tagged_hash_parts(ESCROW_TAG, &[&prefix, s0.as_slice(), sigma, key.as_bytes()]);
    let subset_commits = values
        .iter()
        .map(|val| (val.mask, subset_commit(&cd, id, val)))
        .collect();
    let header_body = EscrowHeaderBody {
        mode: EscrowMode::Direct,
        cert_digest: cd,
        rekey: ctx.rekey(),
        epoch: ctx.epoch(),
        v,
        w,
        c_payload,
        subset_commits,
    };
    let aad = header_body.digest();
    let mut slots = Vec::with_capacity(n);
    for (i, coins) in (1..=th.n()).zip(coin_bytes.chunks_exact(SEAL_IKM_LEN)) {
        let index = MemberIndex::new(i)?;
        let mine: Vec<SubsetValue> = values
            .iter()
            .filter(|val| val.mask.contains(index))
            .cloned()
            .collect();
        let coins: &[u8; SEAL_IKM_LEN] = coins.try_into().map_err(|_| Error::InvalidLength)?;
        let sealed = seal_with_ikm(
            &cert.member(index)?.epoch_xwing_pk,
            &direct_slot_info(&cd, index),
            &aad,
            &encode_bundle(&mine),
            coins,
        )?;
        slots.push((index, sealed));
    }
    Ok(EscrowedCiphertext {
        header_body,
        slots: EscrowSlots::PerMember(slots),
        quorum_sig: None,
    })
}

/// Wrap `key` for `id` under `cert` without contacting any member.
pub fn wrap_key(
    cert: &VerifiedCertificate,
    id: &KeyIdentity,
    key: &DataKey,
    rng: &mut impl CryptoRng,
) -> Result<EscrowedCiphertext, Error> {
    let mut sigma = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(sigma.as_mut_slice());
    build_direct(cert, id, &sigma, key)
}

/// Every subset value of an envelope, each checked against its commitment.
pub(crate) struct RecoveredSubsets {
    pub(crate) values: Vec<SubsetValue>,
}

/// Recover the data key from a complete, commitment-checked set of subset values.
pub(crate) fn unwrap_key(
    cert: &VerifiedCertificate,
    id: &KeyIdentity,
    ct: &EscrowedCiphertext,
    recovered: &RecoveredSubsets,
) -> Result<DataKey, Error> {
    let header = &ct.header_body;
    ct.check_shape()?;
    header.check_cert(cert)?;
    if id.network() != cert.key_context().network() {
        return Err(Error::ContextMismatch);
    }
    let masks: Vec<SubsetMask> = recovered.values.iter().map(|v| v.mask).collect();
    if masks != subsets_for(cert.key_context().threshold()) {
        return Err(Error::InsufficientRecovery);
    }
    let mut s0 = Zeroizing::new([0u8; 32]);
    for v in &recovered.values {
        xor_into(&mut s0, &v.s);
    }
    let prefix = payload_prefix(id, header.rekey);
    let sigma = Zeroizing::new(xor32(
        &header.v,
        &tagged_hash_parts(ESCROW_V, &[&prefix, s0.as_slice()]),
    ));
    let key = DataKey::from_bytes(xor32(
        &header.w,
        &tagged_hash_parts(ESCROW_W, &[&prefix, sigma.as_slice()]),
    ));
    let tag = tagged_hash_parts(
        ESCROW_TAG,
        &[&prefix, s0.as_slice(), sigma.as_slice(), key.as_bytes()],
    );
    let mut ok = tag.ct_eq(&header.c_payload);
    match header.mode {
        EscrowMode::Direct => {
            let rebuilt = build_direct(cert, id, &sigma, &key)?;
            let a = Zeroizing::new(rebuilt.encode());
            let b = Zeroizing::new(ct.encode());
            ok &= a.as_slice().ct_eq(b.as_slice());
        }
        EscrowMode::QuorumReshared => {
            ok &= Choice::from(u8::from(ct.verify_attestation(cert).is_ok()));
        }
    }
    if bool::from(ok) {
        Ok(key)
    } else {
        Err(Error::InvalidCiphertext)
    }
}

/// Open a member's slots and check every value against the header.
pub(crate) fn open_member_slots(
    ct: &EscrowedCiphertext,
    id: &KeyIdentity,
    me: MemberIndex,
    epoch_seed: &[u8; 32],
    threshold: crate::ids::Threshold,
) -> Result<Vec<SubsetValue>, Error> {
    let header = &ct.header_body;
    let aad = header.digest();
    let expected = subsets_containing(me, threshold);
    let values = match &ct.slots {
        EscrowSlots::PerMember(slots) => {
            let (_, sealed) = slots
                .iter()
                .find(|(i, _)| *i == me)
                .ok_or(Error::InvalidCiphertext)?;
            let pt = open(
                epoch_seed,
                &direct_slot_info(&header.cert_digest, me),
                &aad,
                sealed,
            )?;
            decode_bundle(&pt)?
        }
        EscrowSlots::PerSubsetMember(slots) => {
            let mut values = Vec::with_capacity(expected.len());
            for mask in &expected {
                let (_, _, sealed) = slots
                    .iter()
                    .find(|(m, k, _)| m == mask && *k == me)
                    .ok_or(Error::InvalidCiphertext)?;
                let pt = open(
                    epoch_seed,
                    &reshared_slot_info(&header.cert_digest, *mask, me),
                    &aad,
                    sealed,
                )?;
                let mut one = decode_bundle(&pt)?;
                if one.len() != 1 {
                    return Err(Error::InvalidCiphertext);
                }
                values.append(&mut one);
            }
            values
        }
    };
    check_bundle(header, id, &values, &expected)?;
    Ok(values)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ceremony::tests::{signers, Signers};
    use crate::cert::tests::{dealt_generation, genesis, Generation};
    use crate::cert::KeyShare;
    use crate::ids::{KeyPath, KeyVersion, NetworkUrn, Threshold, WriteNonce};
    use crate::mldsa_thresh::MemberSigningKey;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// A certified generation with bound key shares.
    pub(crate) struct Cohort {
        pub(crate) signers: Signers,
        pub(crate) cert: VerifiedCertificate,
        pub(crate) shares: Vec<KeyShare>,
        pub(crate) keys: Vec<MemberSigningKey>,
    }

    pub(crate) fn bind(
        cert: &VerifiedCertificate,
        g: Generation,
    ) -> (Vec<KeyShare>, Vec<MemberSigningKey>) {
        let shares = g
            .candidates
            .into_iter()
            .map(|c| KeyShare::bind(c, cert).unwrap())
            .collect();
        (shares, g.keys)
    }

    pub(crate) fn cohort(t: u16, n: u16, tag: u8) -> Cohort {
        let s = signers();
        let g = dealt_generation(Threshold::new(t, n).unwrap(), tag);
        let cert = genesis(&s, &g);
        let (shares, keys) = bind(&cert, g);
        Cohort {
            signers: s,
            cert,
            shares,
            keys,
        }
    }

    pub(crate) fn record_id(cert: &VerifiedCertificate, nonce: u8) -> KeyIdentity {
        KeyIdentity::record(
            cert.key_context().network(),
            &KeyPath::new("kv/records").unwrap(),
            KeyVersion::new(1),
            &WriteNonce::new([nonce; 16]),
        )
        .unwrap()
    }

    pub(crate) fn session_id(cert: &VerifiedCertificate) -> KeyIdentity {
        KeyIdentity::session(
            cert.key_context().network(),
            &KeyPath::new("sql/session").unwrap(),
            KeyVersion::new(3),
        )
        .unwrap()
    }

    /// Recover every subset value from all members' slots.
    pub(crate) fn recover_all(
        c: &Cohort,
        id: &KeyIdentity,
        ct: &EscrowedCiphertext,
    ) -> RecoveredSubsets {
        let th = c.cert.key_context().threshold();
        let mut values: Vec<SubsetValue> = Vec::new();
        for share in &c.shares {
            let seed = *share.epoch_xwing_secret().seed();
            for v in open_member_slots(ct, id, share.index(), &seed, th).unwrap() {
                if !values.iter().any(|x| x.mask == v.mask) {
                    values.push(v);
                }
            }
        }
        values.sort_by_key(|v| v.mask.get());
        RecoveredSubsets { values }
    }

    #[test]
    fn direct_wrap_unwraps_for_record_and_session_identities() {
        let c = cohort(2, 3, 0x70);
        let mut rng = ChaCha20Rng::from_seed([0x70; 32]);
        for id in [record_id(&c.cert, 1), session_id(&c.cert)] {
            let key = DataKey::generate(&mut rng);
            let ct = wrap_key(&c.cert, &id, &key, &mut rng).unwrap();
            assert_eq!(EscrowedCiphertext::decode(&ct.encode()).unwrap(), ct);
            let got = unwrap_key(&c.cert, &id, &ct, &recover_all(&c, &id, &ct)).unwrap();
            assert_eq!(got, key);
        }
    }

    #[test]
    fn envelope_sizes_match_the_plan() {
        let mut rng = ChaCha20Rng::from_seed([0x71; 32]);
        for (t, n, max) in [(2, 3, 4200), (3, 4, 6000)] {
            let c = cohort(t, n, 0x71);
            let id = record_id(&c.cert, 2);
            let ct = wrap_key(&c.cert, &id, &DataKey::generate(&mut rng), &mut rng).unwrap();
            assert!(ct.encode().len() < max, "{t}-of-{n}: {}", ct.encode().len());
        }
    }

    #[test]
    fn transplanted_identity_or_certificate_is_rejected() {
        let c = cohort(2, 3, 0x72);
        let mut rng = ChaCha20Rng::from_seed([0x72; 32]);
        let id = record_id(&c.cert, 3);
        let key = DataKey::generate(&mut rng);
        let ct = wrap_key(&c.cert, &id, &key, &mut rng).unwrap();
        let other = record_id(&c.cert, 4);
        let share = &c.shares[0];
        let th = c.cert.key_context().threshold();
        assert_eq!(
            open_member_slots(
                &ct,
                &other,
                share.index(),
                share.epoch_xwing_secret().seed(),
                th
            )
            .err(),
            Some(Error::InvalidShareCommitment)
        );
        let recovered = recover_all(&c, &id, &ct);
        assert_eq!(
            unwrap_key(&c.cert, &other, &ct, &recovered).err(),
            Some(Error::InvalidCiphertext)
        );
        let c2 = cohort(2, 3, 0x73);
        assert_eq!(
            unwrap_key(&c2.cert, &id, &ct, &recovered).err(),
            Some(Error::ContextMismatch)
        );
        let foreign = KeyIdentity::session(
            &NetworkUrn::new("urn:tinycloud:other").unwrap(),
            &KeyPath::new("p").unwrap(),
            KeyVersion::new(1),
        )
        .unwrap();
        assert_eq!(
            wrap_key(&c.cert, &foreign, &key, &mut rng).err(),
            Some(Error::ContextMismatch)
        );
    }

    #[test]
    fn every_header_and_slot_bit_flip_is_rejected() {
        let c = cohort(2, 3, 0x74);
        let mut rng = ChaCha20Rng::from_seed([0x74; 32]);
        let id = session_id(&c.cert);
        let key = DataKey::generate(&mut rng);
        let ct = wrap_key(&c.cert, &id, &key, &mut rng).unwrap();
        let recovered = recover_all(&c, &id, &ct);
        let bytes = ct.encode();
        let header_len = ct.header_body.encode().len();
        let step = if cfg!(debug_assertions) { 97 } else { 1 };
        let mut checked = 0;
        for pos in (0..bytes.len()).step_by(step).chain(2..header_len) {
            let mut b = bytes.clone();
            b[pos] ^= 0x01;
            let Ok(bad) = EscrowedCiphertext::decode(&b) else {
                continue;
            };
            checked += 1;
            assert!(
                unwrap_key(&c.cert, &id, &bad, &recovered).is_err(),
                "byte {pos}"
            );
        }
        assert!(checked > 0);
    }

    #[test]
    fn inconsistent_writer_values_fail_the_re_encryption_check() {
        // A writer that seals values not derived from sigma: commitments
        // match the sealed values, but the FO re-derivation does not.
        let c = cohort(2, 3, 0x75);
        let mut rng = ChaCha20Rng::from_seed([0x75; 32]);
        let id = session_id(&c.cert);
        let key = DataKey::generate(&mut rng);
        let honest = wrap_key(&c.cert, &id, &key, &mut rng).unwrap();
        let mut recovered = recover_all(&c, &id, &honest);
        recovered.values[0].beta[0] ^= 1;
        let mut ct = honest.clone();
        let cd = c.cert.digest();
        ct.header_body.subset_commits[0].1 = subset_commit(&cd, &id, &recovered.values[0]);
        assert_eq!(
            unwrap_key(&c.cert, &id, &ct, &recovered).err(),
            Some(Error::InvalidCiphertext)
        );
    }

    #[test]
    fn bundles_roundtrip_and_reject_disorder() {
        let v = |m: u8| SubsetValue {
            mask: SubsetMask::new(m).unwrap(),
            s: Zeroizing::new([m; 32]),
            beta: Zeroizing::new([m ^ 0xff; 32]),
        };
        let b = encode_bundle(&[v(3), v(5)]);
        let back = decode_bundle(&b).unwrap();
        assert_eq!(back.len(), 2);
        assert!(bool::from(back[1].same(&v(5))));
        assert!(decode_bundle(&encode_bundle(&[v(5), v(3)])).is_err());
        assert!(decode_bundle(&b[..b.len() - 1]).is_err());
        assert!(decode_bundle(&[]).is_err());
    }

    #[test]
    fn data_key_debug_is_redacted() {
        let k = DataKey::from_bytes([0xab; 32]);
        assert_eq!(format!("{k:?}"), "DataKey(..)");
    }
}
