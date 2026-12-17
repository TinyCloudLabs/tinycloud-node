//! Two-phase blind migration of escrowed data keys to a successor cohort.
//!
//! Phase A runs before the successor is activated: every online holder of an
//! old subset `U` splits `(s_U, beta_U)` deterministically across the new
//! family, commits to every piece and seals it to the new holders. Phase B
//! runs after activation: new members recombine their pieces, publish the new
//! subset commitments, build every `(U', k)` slot deterministically (so
//! offline members are covered) and the new quorum attests to the result.
//! Neither the key nor `s0` is reconstructed at any point.

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::cert::{KeyShare, VerifiedCertificate};
use crate::dst::{
    shake256_xof, tagged_hash, tagged_hash_parts, RESHARE_SLOT_FO, RESHARE_SUB_COMMIT, RSS_SPLIT,
};
use crate::encoding::{Decoder, Encoder, CEREMONY_MESSAGE_CAP};
use crate::error::Error;
use crate::escrow::{
    attestation_preimage, encode_bundle, open_member_slots, reshared_slot_info, subset_commit,
    xor_into, EscrowHeaderBody, EscrowMode, EscrowSlots, EscrowedCiphertext, SubsetValue,
};
use crate::identity::KeyIdentity;
use crate::ids::{CertDigest, MemberIndex, SubsetMask};
use crate::mldsa_thresh::{MemberSigningKey, MLDSA65_SIGNATURE_LEN};
use crate::seal::{open, seal, seal_with_ikm, SealedDealing, SEAL_IKM_LEN};
use crate::subsets::{subsets_containing, subsets_for};

const VERSION: u8 = 2;
const PIECE_LEN: usize = 64;
/// FIPS 204 context of a Phase A dealing package.
pub const RESHARE_DEAL_CONTEXT: &[u8] = b"TC-THRESHOLD-V2-RESHARE-DEAL";
/// FIPS 204 context of a Phase B commitment message.
pub const RESHARE_COMMIT_CONTEXT: &[u8] = b"TC-THRESHOLD-V2-RESHARE-COMMIT";
/// FIPS 204 context of a Phase B slot message.
pub const RESHARE_SLOTS_CONTEXT: &[u8] = b"TC-THRESHOLD-V2-RESHARE-SLOTS";

fn lp_id(id: &KeyIdentity) -> Vec<u8> {
    let mut e = Encoder::new();
    e.lp(id.as_bytes());
    e.finish()
}

fn sig_from(d: &mut Decoder<'_>) -> Result<Box<[u8; MLDSA65_SIGNATURE_LEN]>, Error> {
    Ok(Box::new(d.fixed::<MLDSA65_SIGNATURE_LEN>()?))
}

fn check_version(d: &mut Decoder<'_>) -> Result<(), Error> {
    if d.u8()? != VERSION {
        return Err(Error::InvalidEncoding);
    }
    Ok(())
}

fn verify_signed(
    cert: &VerifiedCertificate,
    member: MemberIndex,
    ctx: &[u8],
    body: &[u8],
    sig: &[u8; MLDSA65_SIGNATURE_LEN],
) -> Result<(), Error> {
    cert.member(member)?
        .mldsa65_vk
        .verify(ctx, &tagged_hash(ctx, body), sig)
}

/// Check that `next` directly succeeds `old` under the same master key.
fn check_succession(old: &VerifiedCertificate, next: &VerifiedCertificate) -> Result<(), Error> {
    let (o, n) = (old.key_context(), next.key_context());
    let successor = next.body().previous() == Some(old.digest())
        && n.network() == o.network()
        && n.rekey() == o.rekey()
        && o.epoch().checked_next().ok() == Some(n.epoch());
    if successor {
        Ok(())
    } else {
        Err(Error::ContextMismatch)
    }
}

/// `RESHARE_SUB_COMMIT || next || U || U' || u16 k` sealing label.
fn piece_info(next: &CertDigest, from: SubsetMask, to: SubsetMask, k: MemberIndex) -> Vec<u8> {
    let mut e = Encoder::new();
    e.fixed(RESHARE_SUB_COMMIT);
    e.fixed(next.as_bytes());
    e.u8(from.get());
    e.u8(to.get());
    e.u16(k.get());
    e.finish()
}

fn piece_commit(
    next: &CertDigest,
    id: &KeyIdentity,
    from: SubsetMask,
    to: SubsetMask,
    s: &[u8; 32],
    beta: &[u8; 32],
) -> [u8; 32] {
    tagged_hash_parts(
        RESHARE_SUB_COMMIT,
        &[
            next.as_bytes(),
            &lp_id(id),
            &[from.get()],
            &[to.get()],
            s,
            beta,
        ],
    )
}

/// Deterministically split `(s_U, beta_U)` across the successor family.
fn split(
    next: &CertDigest,
    id: &KeyIdentity,
    value: &SubsetValue,
    targets: &[SubsetMask],
) -> Result<Vec<SubsetValue>, Error> {
    let lp = lp_id(id);
    let mut pieces = Vec::with_capacity(targets.len());
    let mut s_acc = Zeroizing::new(*value.s);
    let mut b_acc = Zeroizing::new(*value.beta);
    let (last, rest) = targets.split_last().ok_or(Error::InvalidSubsetMask)?;
    for to in rest {
        let mut out = Zeroizing::new([0u8; PIECE_LEN]);
        shake256_xof(
            RSS_SPLIT,
            &[
                next.as_bytes(),
                &lp,
                &[value.mask.get()],
                &[to.get()],
                value.s.as_slice(),
                value.beta.as_slice(),
            ],
            out.as_mut_slice(),
        );
        let (s, beta) = out.split_at(32);
        let piece = SubsetValue {
            mask: *to,
            s: Zeroizing::new(s.try_into().map_err(|_| Error::InvalidLength)?),
            beta: Zeroizing::new(beta.try_into().map_err(|_| Error::InvalidLength)?),
        };
        xor_into(&mut s_acc, &piece.s);
        xor_into(&mut b_acc, &piece.beta);
        pieces.push(piece);
    }
    pieces.push(SubsetValue {
        mask: *last,
        s: s_acc,
        beta: b_acc,
    });
    Ok(pieces)
}

/// One old subset's piece for one new subset, sealed to each new holder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubDealing {
    /// Old subset.
    pub from: SubsetMask,
    /// New subset.
    pub to: SubsetMask,
    /// `C_{U->U'}`.
    pub commit: [u8; 32],
    /// One sealed piece per member of `to`, ascending.
    pub sealed: Vec<(MemberIndex, SealedDealing)>,
}

/// Phase A: a signed dealing from one old member for one envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReshareDealing {
    pub(crate) dealer: MemberIndex,
    pub(crate) old_cert: CertDigest,
    pub(crate) next_cert: CertDigest,
    pub(crate) header_digest: [u8; 32],
    pub(crate) entries: Vec<SubDealing>,
    pub(crate) signature: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl ReshareDealing {
    fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.u16(self.dealer.get());
        e.fixed(self.old_cert.as_bytes());
        e.fixed(self.next_cert.as_bytes());
        e.fixed(&self.header_digest);
        e.count_u16(self.entries.len());
        for entry in &self.entries {
            e.u8(entry.from.get());
            e.u8(entry.to.get());
            e.fixed(&entry.commit);
            e.count_u8(entry.sealed.len());
            for (k, sealed) in &entry.sealed {
                e.u16(k.get());
                sealed.encode_into(&mut e);
            }
        }
        e.finish()
    }

    /// Body followed by the dealer's signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body();
        out.extend_from_slice(self.signature.as_slice());
        out
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
        check_version(&mut d)?;
        let dealer = MemberIndex::new(d.u16()?)?;
        let old_cert = CertDigest::new(d.fixed()?);
        let next_cert = CertDigest::new(d.fixed()?);
        let header_digest = d.fixed()?;
        let count = d.u16()?;
        if count > 20 * 20 {
            return Err(Error::LimitExceeded);
        }
        let mut entries = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let from = SubsetMask::new(d.u8()?)?;
            let to = SubsetMask::new(d.u8()?)?;
            let commit = d.fixed()?;
            let holders = d.u8()?;
            let mut sealed = Vec::with_capacity(usize::from(holders));
            for _ in 0..holders {
                let k = MemberIndex::new(d.u16()?)?;
                sealed.push((k, SealedDealing::decode_from(&mut d)?));
            }
            entries.push(SubDealing {
                from,
                to,
                commit,
                sealed,
            });
        }
        let signature = sig_from(&mut d)?;
        d.finish()?;
        Ok(Self {
            dealer,
            old_cert,
            next_cert,
            header_digest,
            entries,
            signature,
        })
    }

    /// Dealing member of the retiring cohort.
    pub fn dealer(&self) -> MemberIndex {
        self.dealer
    }
}

/// Phase A: split this member's subset values of `ct` for the successor cohort.
pub fn reshare_escrow_deal(
    old_cert: &VerifiedCertificate,
    next_cert: &VerifiedCertificate,
    old_share: &KeyShare,
    key: &MemberSigningKey,
    id: &KeyIdentity,
    ct: &EscrowedCiphertext,
    rng: &mut impl CryptoRng,
) -> Result<ReshareDealing, Error> {
    check_succession(old_cert, next_cert)?;
    let old_ctx = old_cert.key_context();
    if old_share.context() != old_ctx {
        return Err(Error::ContextMismatch);
    }
    let me = old_share.index();
    if key.verifying_key() != old_cert.member(me)?.mldsa65_vk {
        return Err(Error::WrongIdentity);
    }
    let header = ct.header_body();
    header.check_cert(old_cert)?;
    if header.mode() == EscrowMode::QuorumReshared {
        ct.verify_attestation(old_cert)?;
    }
    let values = open_member_slots(
        ct,
        id,
        me,
        old_share.epoch_xwing_secret().seed(),
        old_ctx.threshold(),
    )?;
    let next = next_cert.digest();
    let header_digest = header.digest();
    let targets = subsets_for(next_cert.key_context().threshold());
    let mut entries = Vec::with_capacity(values.len().saturating_mul(targets.len()));
    for value in &values {
        for piece in split(&next, id, value, &targets)? {
            let mut sealed = Vec::new();
            let mut pt = Zeroizing::new([0u8; PIECE_LEN]);
            pt.get_mut(..32)
                .ok_or(Error::InvalidLength)?
                .copy_from_slice(piece.s.as_slice());
            pt.get_mut(32..)
                .ok_or(Error::InvalidLength)?
                .copy_from_slice(piece.beta.as_slice());
            for k in piece.mask.members() {
                let pk = &next_cert.member(k)?.epoch_xwing_pk;
                let info = piece_info(&next, value.mask, piece.mask, k);
                sealed.push((k, seal(pk, &info, &header_digest, pt.as_slice(), rng)?));
            }
            entries.push(SubDealing {
                from: value.mask,
                to: piece.mask,
                commit: piece_commit(&next, id, value.mask, piece.mask, &piece.s, &piece.beta),
                sealed,
            });
        }
    }
    let mut dealing = ReshareDealing {
        dealer: me,
        old_cert: old_cert.digest(),
        next_cert: next,
        header_digest,
        entries,
        signature: Box::new([0u8; MLDSA65_SIGNATURE_LEN]),
    };
    dealing.signature = key.sign(
        RESHARE_DEAL_CONTEXT,
        &tagged_hash(RESHARE_DEAL_CONTEXT, &dealing.body()),
    )?;
    Ok(dealing)
}

/// Agreed `C_{U->U'}` for every old and new subset pair.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgreedSplit {
    commits: Vec<(SubsetMask, SubsetMask, [u8; 32])>,
}

impl AgreedSplit {
    fn commit(&self, from: SubsetMask, to: SubsetMask) -> Result<&[u8; 32], Error> {
        self.commits
            .iter()
            .find(|(f, t, _)| *f == from && *t == to)
            .map(|(_, _, c)| c)
            .ok_or(Error::InsufficientRecovery)
    }
}

/// Check Phase A dealings: signatures, shape, quorum size and unanimous commitments.
pub fn reshare_verify_dealings(
    old_cert: &VerifiedCertificate,
    next_cert: &VerifiedCertificate,
    header: &EscrowHeaderBody,
    dealings: &[ReshareDealing],
) -> Result<AgreedSplit, Error> {
    check_succession(old_cert, next_cert)?;
    header.check_cert(old_cert)?;
    let old_th = old_cert.key_context().threshold();
    if dealings.len() > usize::from(old_th.n()) {
        return Err(Error::ExcessiveReconstruction);
    }
    let next = next_cert.digest();
    let header_digest = header.digest();
    let targets = subsets_for(next_cert.key_context().threshold());
    let mut seen: Vec<MemberIndex> = Vec::with_capacity(dealings.len());
    for d in dealings {
        if d.old_cert != old_cert.digest()
            || d.next_cert != next
            || d.header_digest != header_digest
        {
            return Err(Error::ContextMismatch);
        }
        if seen.contains(&d.dealer) {
            return Err(Error::InvalidCeremony);
        }
        seen.push(d.dealer);
        verify_signed(
            old_cert,
            d.dealer,
            RESHARE_DEAL_CONTEXT,
            &d.body(),
            &d.signature,
        )?;
        let mut expected = Vec::new();
        for from in subsets_containing(d.dealer, old_th) {
            for to in &targets {
                expected.push((from, *to));
            }
        }
        let shape: Vec<(SubsetMask, SubsetMask)> =
            d.entries.iter().map(|e| (e.from, e.to)).collect();
        if shape != expected {
            return Err(Error::InvalidCeremony);
        }
        for e in &d.entries {
            let holders: Vec<MemberIndex> = e.sealed.iter().map(|(k, _)| *k).collect();
            if holders != e.to.members().collect::<Vec<_>>() {
                return Err(Error::InvalidCeremony);
            }
        }
    }
    let quorum = usize::from(old_th.t().saturating_add(old_th.faults()));
    if seen.len() < quorum {
        return Err(Error::InsufficientQualified);
    }
    let mut commits = Vec::new();
    for from in subsets_for(old_th) {
        for to in &targets {
            let mut agreed: Option<[u8; 32]> = None;
            for e in dealings
                .iter()
                .flat_map(|d| d.entries.iter())
                .filter(|e| e.from == from && e.to == *to)
            {
                match agreed {
                    None => agreed = Some(e.commit),
                    Some(c) if c == e.commit => {}
                    Some(_) => return Err(Error::SubsetConflict),
                }
            }
            commits.push((from, *to, agreed.ok_or(Error::InsufficientQualified)?));
        }
    }
    Ok(AgreedSplit { commits })
}

/// Phase B, first message: a new member's commitments to its recombined subsets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReshareCommitMsg {
    pub(crate) member: MemberIndex,
    pub(crate) next_cert: CertDigest,
    pub(crate) old_header_digest: [u8; 32],
    pub(crate) commits: Vec<(SubsetMask, [u8; 32])>,
    pub(crate) signature: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl ReshareCommitMsg {
    fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.u16(self.member.get());
        e.fixed(self.next_cert.as_bytes());
        e.fixed(&self.old_header_digest);
        e.count_u8(self.commits.len());
        for (mask, c) in &self.commits {
            e.u8(mask.get());
            e.fixed(c);
        }
        e.finish()
    }

    /// Body followed by the member's signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body();
        out.extend_from_slice(self.signature.as_slice());
        out
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
        check_version(&mut d)?;
        let member = MemberIndex::new(d.u16()?)?;
        let next_cert = CertDigest::new(d.fixed()?);
        let old_header_digest = d.fixed()?;
        let count = d.u8()?;
        let mut commits = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            commits.push((SubsetMask::new(d.u8()?)?, d.fixed()?));
        }
        let signature = sig_from(&mut d)?;
        d.finish()?;
        Ok(Self {
            member,
            next_cert,
            old_header_digest,
            commits,
            signature,
        })
    }
}

/// A new member's recombined subset values, kept until its slots are built.
pub struct ReshareMemberState {
    member: MemberIndex,
    values: Vec<SubsetValue>,
}

/// Phase B, first step: recombine this member's subsets from Phase A pieces.
pub fn reshare_escrow_commit(
    old_cert: &VerifiedCertificate,
    next_cert: &VerifiedCertificate,
    new_share: &KeyShare,
    key: &MemberSigningKey,
    id: &KeyIdentity,
    old_header: &EscrowHeaderBody,
    dealings: &[ReshareDealing],
) -> Result<(ReshareCommitMsg, ReshareMemberState), Error> {
    let agreed = reshare_verify_dealings(old_cert, next_cert, old_header, dealings)?;
    let ctx = next_cert.key_context();
    if new_share.context() != ctx {
        return Err(Error::ContextMismatch);
    }
    let me = new_share.index();
    if key.verifying_key() != next_cert.member(me)?.mldsa65_vk {
        return Err(Error::WrongIdentity);
    }
    let next = next_cert.digest();
    let header_digest = old_header.digest();
    let seed = new_share.epoch_xwing_secret();
    let old_th = old_cert.key_context().threshold();
    let mut values = Vec::new();
    for to in subsets_containing(me, ctx.threshold()) {
        let mut s = Zeroizing::new([0u8; 32]);
        let mut beta = Zeroizing::new([0u8; 32]);
        for from in subsets_for(old_th) {
            let commit = agreed.commit(from, to)?;
            let info = piece_info(&next, from, to, me);
            let mut found = None;
            for e in dealings
                .iter()
                .flat_map(|d| d.entries.iter())
                .filter(|e| e.from == from && e.to == to)
            {
                let Some((_, sealed)) = e.sealed.iter().find(|(k, _)| *k == me) else {
                    continue;
                };
                let Ok(pt) = open(seed.seed(), &info, &header_digest, sealed) else {
                    continue;
                };
                let (Some(ps), Some(pb)) = (pt.get(..32), pt.get(32..)) else {
                    continue;
                };
                let (Ok(ps), Ok(pb)) = (<[u8; 32]>::try_from(ps), <[u8; 32]>::try_from(pb)) else {
                    continue;
                };
                let ps = Zeroizing::new(ps);
                let pb = Zeroizing::new(pb);
                if bool::from(piece_commit(&next, id, from, to, &ps, &pb).ct_eq(commit)) {
                    found = Some((ps, pb));
                    break;
                }
            }
            let (ps, pb) = found.ok_or(Error::InsufficientRecovery)?;
            xor_into(&mut s, &ps);
            xor_into(&mut beta, &pb);
        }
        values.push(SubsetValue { mask: to, s, beta });
    }
    let mut msg = ReshareCommitMsg {
        member: me,
        next_cert: next,
        old_header_digest: header_digest,
        commits: values
            .iter()
            .map(|v| (v.mask, subset_commit(&next, id, v)))
            .collect(),
        signature: Box::new([0u8; MLDSA65_SIGNATURE_LEN]),
    };
    msg.signature = key.sign(
        RESHARE_COMMIT_CONTEXT,
        &tagged_hash(RESHARE_COMMIT_CONTEXT, &msg.body()),
    )?;
    Ok((msg, ReshareMemberState { member: me, values }))
}

/// The commitment values reported for one subset, each with its supporters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitSupport {
    /// The subset.
    pub mask: SubsetMask,
    /// Every distinct value and the members that signed it, ascending. An
    /// agreed subset has exactly one entry.
    pub values: Vec<([u8; 32], Vec<MemberIndex>)>,
}

/// Verify the Phase B commitments of the `online` members and list who
/// supports which value.
///
/// `online` holds at least `t'` members, and each of them contributes exactly
/// one message, so every online holder of a subset reports its commitment.
/// When a subset has more than one value, the Phase A dealings decide which
/// supporters followed the protocol.
pub fn reshare_commit_support(
    next_cert: &VerifiedCertificate,
    old_header: &EscrowHeaderBody,
    online: SubsetMask,
    commits: &[ReshareCommitMsg],
) -> Result<Vec<CommitSupport>, Error> {
    let ctx = next_cert.key_context();
    if old_header.rekey() != ctx.rekey()
        || next_cert.body().previous() != Some(old_header.cert_digest())
        || old_header.epoch().checked_next().ok() != Some(ctx.epoch())
    {
        return Err(Error::ContextMismatch);
    }
    let th = ctx.threshold();
    for member in online.members() {
        next_cert.member(member)?;
    }
    if online.members().count() < usize::from(th.t()) {
        return Err(Error::InsufficientRecovery);
    }
    let mut senders: Vec<MemberIndex> = commits.iter().map(|m| m.member).collect();
    senders.sort_unstable();
    if online.members().any(|member| !senders.contains(&member)) {
        return Err(Error::InsufficientRecovery);
    }
    if !senders.into_iter().eq(online.members()) {
        return Err(Error::InvalidCeremony);
    }
    let next = next_cert.digest();
    let old_digest = old_header.digest();
    for m in commits {
        if m.next_cert != next || m.old_header_digest != old_digest {
            return Err(Error::ContextMismatch);
        }
        verify_signed(
            next_cert,
            m.member,
            RESHARE_COMMIT_CONTEXT,
            &m.body(),
            &m.signature,
        )?;
        let masks: Vec<SubsetMask> = m.commits.iter().map(|(u, _)| *u).collect();
        if masks != subsets_containing(m.member, th) {
            return Err(Error::InvalidCeremony);
        }
    }
    let mut support = Vec::new();
    for mask in subsets_for(th) {
        let mut values: Vec<([u8; 32], Vec<MemberIndex>)> = Vec::new();
        for member in online.members().filter(|m| mask.contains(*m)) {
            let value = commits
                .iter()
                .filter(|m| m.member == member)
                .flat_map(|m| m.commits.iter())
                .find(|(u, _)| *u == mask)
                .map(|(_, c)| *c)
                .ok_or(Error::InsufficientRecovery)?;
            match values.iter_mut().find(|(v, _)| *v == value) {
                Some((_, supporters)) => supporters.push(member),
                None => values.push((value, vec![member])),
            }
        }
        support.push(CommitSupport { mask, values });
    }
    Ok(support)
}

/// Assemble the successor header from the Phase B commitments of `online`.
///
/// Every online holder of a subset must support its commitment.
/// [`reshare_commit_support`] names the supporters after a
/// [`Error::SubsetConflict`].
pub fn reshare_escrow_header(
    next_cert: &VerifiedCertificate,
    old_header: &EscrowHeaderBody,
    online: SubsetMask,
    commits: &[ReshareCommitMsg],
) -> Result<EscrowHeaderBody, Error> {
    let mut subset_commits = Vec::new();
    for entry in reshare_commit_support(next_cert, old_header, online, commits)? {
        match entry.values.as_slice() {
            [(value, _)] => subset_commits.push((entry.mask, *value)),
            [] => return Err(Error::InsufficientRecovery),
            [_, _, ..] => return Err(Error::SubsetConflict),
        }
    }
    let ctx = next_cert.key_context();
    Ok(EscrowHeaderBody {
        mode: EscrowMode::QuorumReshared,
        cert_digest: next_cert.digest(),
        rekey: old_header.rekey(),
        epoch: ctx.epoch(),
        v: old_header.v,
        w: old_header.w,
        c_payload: old_header.c_payload,
        subset_commits,
    })
}

/// Phase B, second message: deterministic slots for every `(U', k)` with `U'` held.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReshareSlotsMsg {
    pub(crate) member: MemberIndex,
    pub(crate) header_digest: [u8; 32],
    pub(crate) slots: Vec<(SubsetMask, MemberIndex, SealedDealing)>,
    pub(crate) signature: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl ReshareSlotsMsg {
    fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.u8(VERSION);
        e.u16(self.member.get());
        e.fixed(&self.header_digest);
        e.count_u16(self.slots.len());
        for (mask, k, sealed) in &self.slots {
            e.u8(mask.get());
            e.u16(k.get());
            sealed.encode_into(&mut e);
        }
        e.finish()
    }

    /// Body followed by the member's signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body();
        out.extend_from_slice(self.signature.as_slice());
        out
    }

    /// Strict decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
        check_version(&mut d)?;
        let member = MemberIndex::new(d.u16()?)?;
        let header_digest = d.fixed()?;
        let count = d.u16()?;
        if count > 6 * 95 {
            return Err(Error::LimitExceeded);
        }
        let mut slots = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let mask = SubsetMask::new(d.u8()?)?;
            let k = MemberIndex::new(d.u16()?)?;
            slots.push((mask, k, SealedDealing::decode_from(&mut d)?));
        }
        let signature = sig_from(&mut d)?;
        d.finish()?;
        Ok(Self {
            member,
            header_digest,
            slots,
            signature,
        })
    }
}

fn reshared_slot(
    cert: &VerifiedCertificate,
    header_digest: &[u8; 32],
    value: &SubsetValue,
    k: MemberIndex,
) -> Result<SealedDealing, Error> {
    let mut ikm = Zeroizing::new([0u8; SEAL_IKM_LEN]);
    shake256_xof(
        RESHARE_SLOT_FO,
        &[
            header_digest,
            &[value.mask.get()],
            &k.get().to_be_bytes(),
            value.s.as_slice(),
            value.beta.as_slice(),
        ],
        ikm.as_mut_slice(),
    );
    seal_with_ikm(
        &cert.member(k)?.epoch_xwing_pk,
        &reshared_slot_info(&cert.digest(), value.mask, k),
        header_digest,
        &encode_bundle(core::slice::from_ref(value)),
        &ikm,
    )
}

/// Phase B, second step: build every slot of this member's subsets.
pub fn reshare_escrow_slots(
    next_cert: &VerifiedCertificate,
    state: &ReshareMemberState,
    key: &MemberSigningKey,
    id: &KeyIdentity,
    header: &EscrowHeaderBody,
) -> Result<ReshareSlotsMsg, Error> {
    header.check_cert(next_cert)?;
    if header.mode() != EscrowMode::QuorumReshared {
        return Err(Error::ContextMismatch);
    }
    if key.verifying_key() != next_cert.member(state.member)?.mldsa65_vk {
        return Err(Error::WrongIdentity);
    }
    let next = next_cert.digest();
    for v in &state.values {
        if !bool::from(subset_commit(&next, id, v).ct_eq(header.commit_for(v.mask)?)) {
            return Err(Error::InvalidShareCommitment);
        }
    }
    let header_digest = header.digest();
    let mut slots = Vec::new();
    for v in &state.values {
        for k in v.mask.members() {
            slots.push((v.mask, k, reshared_slot(next_cert, &header_digest, v, k)?));
        }
    }
    let mut msg = ReshareSlotsMsg {
        member: state.member,
        header_digest,
        slots,
        signature: Box::new([0u8; MLDSA65_SIGNATURE_LEN]),
    };
    msg.signature = key.sign(
        RESHARE_SLOTS_CONTEXT,
        &tagged_hash(RESHARE_SLOTS_CONTEXT, &msg.body()),
    )?;
    Ok(msg)
}

/// Assemble the successor slots, requiring byte-identical co-holder slots.
pub fn reshare_escrow_assemble(
    next_cert: &VerifiedCertificate,
    header: &EscrowHeaderBody,
    msgs: &[ReshareSlotsMsg],
) -> Result<EscrowSlots, Error> {
    header.check_cert(next_cert)?;
    if header.mode() != EscrowMode::QuorumReshared {
        return Err(Error::ContextMismatch);
    }
    let th = next_cert.key_context().threshold();
    if msgs.len() > usize::from(th.n()) {
        return Err(Error::InvalidCeremony);
    }
    let header_digest = header.digest();
    let mut seen = 0u8;
    for m in msgs {
        if m.header_digest != header_digest {
            return Err(Error::ContextMismatch);
        }
        verify_signed(
            next_cert,
            m.member,
            RESHARE_SLOTS_CONTEXT,
            &m.body(),
            &m.signature,
        )?;
        let bit = m.member.bit();
        if seen & bit != 0 {
            return Err(Error::InvalidCeremony);
        }
        seen |= bit;
        let mut expected = Vec::new();
        for mask in subsets_containing(m.member, th) {
            for k in mask.members() {
                expected.push((mask, k));
            }
        }
        let shape: Vec<(SubsetMask, MemberIndex)> =
            m.slots.iter().map(|(u, k, _)| (*u, *k)).collect();
        if shape != expected {
            return Err(Error::InvalidCeremony);
        }
    }
    let mut slots = Vec::new();
    for mask in subsets_for(th) {
        for k in mask.members() {
            let mut agreed: Option<&SealedDealing> = None;
            for (_, _, sealed) in msgs
                .iter()
                .flat_map(|m| m.slots.iter())
                .filter(|(u, j, _)| *u == mask && *j == k)
            {
                match agreed {
                    None => agreed = Some(sealed),
                    Some(a) if a == sealed => {}
                    Some(_) => return Err(Error::SubsetConflict),
                }
            }
            slots.push((mask, k, agreed.ok_or(Error::InsufficientRecovery)?.clone()));
        }
    }
    Ok(EscrowSlots::PerSubsetMember(slots))
}

/// Digest the successor quorum attests to.
pub fn reshare_attestation_preimage(header: &EscrowHeaderBody, slots: &EscrowSlots) -> [u8; 32] {
    attestation_preimage(header, slots)
}

/// Attach the successor quorum's attestation and check it.
pub fn reshare_escrow_finish(
    next_cert: &VerifiedCertificate,
    header: EscrowHeaderBody,
    slots: EscrowSlots,
    quorum_sig: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
) -> Result<EscrowedCiphertext, Error> {
    header.check_cert(next_cert)?;
    let ct = EscrowedCiphertext {
        header_body: header,
        slots,
        quorum_sig: Some(quorum_sig),
    };
    ct.verify_attestation(next_cert)?;
    // Canonical round trip pins the shape rules of the decoder.
    let encoded = ct.encode();
    let back = EscrowedCiphertext::decode(&encoded)?;
    Ok(back)
}

#[cfg(test)]
#[path = "reshare_relay.rs"]
pub(crate) mod relay;
