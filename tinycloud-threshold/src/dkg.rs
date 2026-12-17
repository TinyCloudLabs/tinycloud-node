//! Five-round replicated-secret-sharing key generation for threshold ML-DSA-65.
//!
//! Every subset `U` of the shape's family has a leader `min(U)` that samples
//! the subset seed, commits to it before the matrix seed is known, deals it
//! to the other holders of `U` under their ceremony X-Wing keys and finally
//! reveals the subset public vector `t_U`. Holders audit the opening and the
//! lattice relation. Any complaint or audit failure aborts the ceremony; a
//! completing ceremony never publishes a subset seed.
//!
//! | Round | Every member sends |
//! |---|---|
//! | 1 | `rho` commitment, fresh epoch X-Wing key, seed commitments `C_U` for led subsets |
//! | 2 | `rho` reveal |
//! | 3 | `H_tU` and sealed seeds for led subsets |
//! | 4 | complaints, `t_U` reveals for led subsets |
//! | 5 | audit status and the hash of the resulting quorum verifying key |

use core::fmt;

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::ceremony::{
    sign_ceremony_message, AuthorizedCeremony, CeremonyKind, ClosedRound, Decode, MemberCohort,
    SignedStatement,
};
use crate::cert::{
    subset_t_hash, CandidateShare, CertMember, CertificateBody, PublicMaterial, VerifiedCertificate,
};
use crate::dst::{
    sha256, tagged_hash_parts, DEALING, DKG_RHO, DKG_RHO_COMMIT, DKG_SEED_COMMIT, DKG_TU_COMMIT,
};
use crate::encoding::{Decoder, Encoder, CEREMONY_MESSAGE_CAP};
use crate::error::{CertError, Error};
use crate::ids::{MemberIndex, SubsetMask, Threshold, TranscriptHash};
use crate::lattice::{
    expand_a, pack_poly_q_vec, unpack_poly_q_vec, vec_add_assign, zero_vec, Matrix, VecK, PK_LEN,
    VECK_Q_BYTES,
};
use crate::mldsa_thresh::{quorum_verifying_key, subset_public, MemberSigningKey};
use crate::seal::{
    seal, xwing_pk_from_seed, CeremonyHpkeSecretKey, SealedDealing, XWingPublicKey,
    XWING_PUBLIC_KEY_LEN,
};
use crate::subsets::{leader_of, subsets_containing, subsets_for};

const VERSION: u8 = 2;
/// Number of closed rounds in a key ceremony.
pub const DKG_ROUNDS: u8 = 5;

fn led_subsets(member: MemberIndex, threshold: Threshold) -> Vec<SubsetMask> {
    subsets_for(threshold)
        .into_iter()
        .filter(|mask| leader_of(*mask).ok() == Some(member))
        .collect()
}

fn co_holders(mask: SubsetMask) -> Vec<MemberIndex> {
    let leader = leader_of(mask).ok();
    mask.members().filter(|m| Some(*m) != leader).collect()
}

fn rho_commit(cd: &[u8; 32], member: MemberIndex, rho: &[u8; 32]) -> [u8; 32] {
    tagged_hash_parts(DKG_RHO_COMMIT, &[cd, &member.get().to_be_bytes(), rho])
}

fn seed_commit(cd: &[u8; 32], mask: SubsetMask, seed: &[u8; 32]) -> [u8; 32] {
    tagged_hash_parts(DKG_SEED_COMMIT, &[cd, &[mask.get()], seed])
}

fn t_commit(cd: &[u8; 32], mask: SubsetMask, packed: &[u8]) -> [u8; 32] {
    tagged_hash_parts(DKG_TU_COMMIT, &[cd, &[mask.get()], packed])
}

fn dealing_info(cd: &[u8; 32], mask: SubsetMask, recipient: MemberIndex) -> Vec<u8> {
    let mut e = Encoder::new();
    e.fixed(DEALING);
    e.fixed(cd);
    e.u8(mask.get());
    e.u16(recipient.get());
    e.finish()
}

fn dealing_aad(c_u: &[u8; 32], h_tu: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(c_u);
    aad.extend_from_slice(h_tu);
    aad
}

pub(crate) fn pack_t(t_u: &VecK) -> Vec<u8> {
    let mut packed = Vec::with_capacity(VECK_Q_BYTES);
    pack_poly_q_vec(t_u, &mut packed);
    packed
}

fn decoder(bytes: &[u8], round: u8) -> Result<Decoder<'_>, Error> {
    let mut d = Decoder::with_cap(bytes, CEREMONY_MESSAGE_CAP)?;
    if d.u8()? != VERSION || d.u8()? != round {
        return Err(Error::InvalidEncoding);
    }
    Ok(d)
}

fn encoder(round: u8) -> Encoder {
    let mut e = Encoder::new();
    e.u8(VERSION);
    e.u8(round);
    e
}

fn decode_masked_hashes(d: &mut Decoder<'_>) -> Result<Vec<(SubsetMask, [u8; 32])>, Error> {
    let count = d.u8()?;
    let mut out = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        out.push((SubsetMask::new(d.u8()?)?, d.fixed()?));
    }
    Ok(out)
}

fn encode_masked_hashes(e: &mut Encoder, items: &[(SubsetMask, [u8; 32])]) {
    e.count_u8(items.len());
    for (mask, hash) in items {
        e.u8(mask.get());
        e.fixed(hash);
    }
}

/// Round 1: commitments and the fresh epoch escrow key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DkgRound1Msg {
    /// `TH(DKG_RHO_COMMIT, ceremony || u16 member || rho_i)`.
    pub rho_commit: [u8; 32],
    /// Fresh epoch X-Wing key for this member.
    pub epoch_xwing_pk: XWingPublicKey,
    /// `(U, C_U)` for every subset led by the sender, ascending.
    pub seed_commits: Vec<(SubsetMask, [u8; 32])>,
}

impl DkgRound1Msg {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = encoder(1);
        e.fixed(&self.rho_commit);
        e.fixed(self.epoch_xwing_pk.as_bytes());
        encode_masked_hashes(&mut e, &self.seed_commits);
        e.finish()
    }
}

impl Decode for DkgRound1Msg {
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = decoder(bytes, 1)?;
        let rho_commit = d.fixed()?;
        let epoch_xwing_pk = XWingPublicKey::from_bytes(&d.fixed::<XWING_PUBLIC_KEY_LEN>()?)?;
        let seed_commits = decode_masked_hashes(&mut d)?;
        d.finish()?;
        Ok(Self {
            rho_commit,
            epoch_xwing_pk,
            seed_commits,
        })
    }
}

/// Round 2: matrix-seed contribution reveal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DkgRound2Msg {
    /// The committed `rho_i`.
    pub rho: [u8; 32],
}

impl DkgRound2Msg {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = encoder(2);
        e.fixed(&self.rho);
        e.finish()
    }
}

impl Decode for DkgRound2Msg {
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = decoder(bytes, 2)?;
        let rho = d.fixed()?;
        d.finish()?;
        Ok(Self { rho })
    }
}

/// One sealed subset seed for one co-holder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubsetDealing {
    /// Subset.
    pub mask: SubsetMask,
    /// Co-holder receiving the seed.
    pub recipient: MemberIndex,
    /// Seed sealed to the recipient's ceremony X-Wing key.
    pub sealed: SealedDealing,
}

/// Round 3: `t_U` commitments and sealed seeds for led subsets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DkgRound3Msg {
    /// `(U, H_tU)` for led subsets, ascending.
    pub t_commits: Vec<(SubsetMask, [u8; 32])>,
    /// One dealing per led subset and co-holder, ascending by `(U, recipient)`.
    pub dealings: Vec<SubsetDealing>,
}

impl DkgRound3Msg {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = encoder(3);
        encode_masked_hashes(&mut e, &self.t_commits);
        e.count_u16(self.dealings.len());
        for dealing in &self.dealings {
            e.u8(dealing.mask.get());
            e.u16(dealing.recipient.get());
            dealing.sealed.encode_into(&mut e);
        }
        e.finish()
    }
}

impl Decode for DkgRound3Msg {
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = decoder(bytes, 3)?;
        let t_commits = decode_masked_hashes(&mut d)?;
        let count = d.u16()?;
        if count > u16::from(u8::MAX) {
            return Err(Error::LimitExceeded);
        }
        let mut dealings = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let mask = SubsetMask::new(d.u8()?)?;
            let recipient = MemberIndex::new(d.u16()?)?;
            let sealed = SealedDealing::decode_from(&mut d)?;
            dealings.push(SubsetDealing {
                mask,
                recipient,
                sealed,
            });
        }
        d.finish()?;
        Ok(Self {
            t_commits,
            dealings,
        })
    }
}

/// Round 4: complaints and `t_U` reveals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DkgRound4Msg {
    /// Subsets whose dealing to the sender failed to open or match `C_U`.
    pub complaints: Vec<SubsetMask>,
    /// `(U, PackPolyQVec(t_U))` for led subsets, ascending.
    pub t_reveals: Vec<(SubsetMask, Vec<u8>)>,
}

impl DkgRound4Msg {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = encoder(4);
        e.count_u8(self.complaints.len());
        for mask in &self.complaints {
            e.u8(mask.get());
        }
        e.count_u8(self.t_reveals.len());
        for (mask, packed) in &self.t_reveals {
            e.u8(mask.get());
            e.fixed(packed);
        }
        e.finish()
    }
}

impl Decode for DkgRound4Msg {
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = decoder(bytes, 4)?;
        let count = d.u8()?;
        let mut complaints = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            complaints.push(SubsetMask::new(d.u8()?)?);
        }
        let count = d.u8()?;
        let mut t_reveals = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let mask = SubsetMask::new(d.u8()?)?;
            t_reveals.push((mask, d.fixed::<VECK_Q_BYTES>()?.to_vec()));
        }
        d.finish()?;
        Ok(Self {
            complaints,
            t_reveals,
        })
    }
}

/// Round 5: audit outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DkgRound5Msg {
    /// Every held subset audited; `SHA-256` of the computed quorum verifying key.
    Ok([u8; 32]),
    /// Held subsets whose revealed `t_U` differs from `A s1 + s2`.
    LatticeMismatch(Vec<SubsetMask>),
}

impl DkgRound5Msg {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = encoder(5);
        match self {
            Self::Ok(hash) => {
                e.u8(0);
                e.fixed(hash);
            }
            Self::LatticeMismatch(masks) => {
                e.u8(1);
                e.count_u8(masks.len());
                for mask in masks {
                    e.u8(mask.get());
                }
            }
        }
        e.finish()
    }
}

impl Decode for DkgRound5Msg {
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = decoder(bytes, 5)?;
        let out = match d.u8()? {
            0 => Self::Ok(d.fixed()?),
            1 => {
                let count = d.u8()?;
                let mut masks = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    masks.push(SubsetMask::new(d.u8()?)?);
                }
                if masks.is_empty() {
                    return Err(Error::InvalidEncoding);
                }
                Self::LatticeMismatch(masks)
            }
            _ => return Err(Error::InvalidEncoding),
        };
        d.finish()?;
        Ok(out)
    }
}

/// Public ceremony output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DkgOutput {
    /// Quorum ML-DSA-65 verifying key `pkEncode(rho, t1)`.
    pub quorum_verifying_key: Box<[u8; PK_LEN]>,
    /// Fresh epoch X-Wing key per member, index-ordered.
    pub member_epoch_xwing_pks: Vec<(MemberIndex, XWingPublicKey)>,
    /// `SHA-256(PackPolyQVec(t_U))` per subset, canonical order.
    pub subset_t_hashes: Vec<(SubsetMask, [u8; 32])>,
    /// Hash of the fifth closed round.
    pub transcript_hash: TranscriptHash,
}

impl DkgOutput {
    /// Certificate material: recipient identities and keys with the ceremony output.
    pub fn public_material(
        &self,
        ceremony: &AuthorizedCeremony,
    ) -> Result<PublicMaterial, CertError> {
        let mut members = Vec::with_capacity(ceremony.recipients().len());
        for r in ceremony.recipients() {
            let epoch_xwing_pk = self
                .member_epoch_xwing_pks
                .iter()
                .find(|(i, _)| *i == r.index)
                .map(|(_, pk)| pk.clone())
                .ok_or(CertError::InvalidMembers)?;
            members.push(CertMember {
                index: r.index,
                node: r.node.clone(),
                mldsa65_vk: r.mldsa65_vk.clone(),
                epoch_xwing_pk,
            });
        }
        PublicMaterial::new(
            ceremony.threshold(),
            *self.quorum_verifying_key,
            self.subset_t_hashes.clone(),
            members,
        )
    }

    /// Candidate certificate body with the lineage fields required by the ceremony kind.
    pub fn candidate_body(
        &self,
        ceremony: &AuthorizedCeremony,
        current: Option<&VerifiedCertificate>,
    ) -> Result<CertificateBody, CertError> {
        let statement = ceremony.statement();
        let material = self.public_material(ceremony)?;
        let t = ceremony.threshold().t();
        let (genesis_t, previous) = match (ceremony.kind(), current) {
            (CeremonyKind::Genesis, None) => (t, None),
            (CeremonyKind::Rekey, Some(c)) => (t, Some((c.digest(), *c.quorum_verifying_key()))),
            (CeremonyKind::Reshare | CeremonyKind::Refresh, Some(c)) => (
                c.body().genesis_t(),
                Some((c.digest(), *c.quorum_verifying_key())),
            ),
            _ => return Err(CertError::InvalidLineage),
        };
        if let Some(c) = current {
            if statement.current != Some(c.digest()) {
                return Err(CertError::InvalidLineage);
            }
        }
        CertificateBody::new(
            statement.network.clone(),
            statement.owner.clone(),
            statement.rekey,
            statement.epoch,
            genesis_t,
            material,
            self.transcript_hash,
            previous,
        )
    }
}

/// Public state accumulated while replaying closed rounds.
struct Public {
    cd: [u8; 32],
    threshold: Threshold,
    transcript: TranscriptHash,
    rho_commits: Vec<[u8; 32]>,
    epoch_pks: Vec<XWingPublicKey>,
    seed_commits: Vec<(SubsetMask, [u8; 32])>,
    rho: [u8; 32],
    a_hat: Option<Box<Matrix>>,
    t_commits: Vec<(SubsetMask, [u8; 32])>,
    dealings: Vec<SubsetDealing>,
    t_values: Vec<(SubsetMask, Vec<u8>)>,
    qvk: Option<Box<[u8; PK_LEN]>>,
}

impl Public {
    fn new(c: &AuthorizedCeremony) -> Self {
        Self {
            cd: c.digest(),
            threshold: c.threshold(),
            transcript: TranscriptHash::new(c.digest()),
            rho_commits: Vec::new(),
            epoch_pks: Vec::new(),
            seed_commits: Vec::new(),
            rho: [0; 32],
            a_hat: None,
            t_commits: Vec::new(),
            dealings: Vec::new(),
            t_values: Vec::new(),
            qvk: None,
        }
    }

    /// One decoded message per member, index-ordered; any gap or duplicate aborts.
    fn collect<'a, M>(
        &mut self,
        closed: &'a ClosedRound<M>,
        round: u8,
        own: Option<(MemberIndex, &[u8])>,
    ) -> Result<Vec<&'a M>, Error> {
        if closed.ceremony_digest() != self.cd
            || closed.round() != round
            || closed.previous_hash() != self.transcript
        {
            return Err(Error::InvalidRound);
        }
        if let Some((me, sent)) = own {
            let mine: Vec<_> = closed
                .messages()
                .iter()
                .filter(|m| m.member() == me && m.cohort() == MemberCohort::Recipients)
                .collect();
            match mine.as_slice() {
                [only] if only.statement().bytes == sent => {}
                _ => return Err(Error::OwnMessageOmitted),
            }
        }
        let mut out = Vec::with_capacity(usize::from(self.threshold.n()));
        for i in 1..=self.threshold.n() {
            let index = MemberIndex::new(i)?;
            let mut found = closed
                .messages()
                .iter()
                .filter(|m| m.member() == index && m.cohort() == MemberCohort::Recipients);
            let first = found.next().ok_or(Error::InsufficientQualified)?;
            if found.next().is_some() {
                return Err(Error::InsufficientQualified);
            }
            out.push(
                first
                    .payload()
                    .as_ref()
                    .map_err(|_| Error::InsufficientQualified)?,
            );
        }
        if closed.messages().len() != out.len() {
            return Err(Error::InsufficientQualified);
        }
        self.transcript = closed.transcript_hash();
        Ok(out)
    }

    fn round1(&mut self, msgs: &[&DkgRound1Msg]) -> Result<(), Error> {
        for (position, msg) in msgs.iter().enumerate() {
            let index = MemberIndex::new(
                u16::try_from(position)
                    .map_err(|_| Error::InvalidIndex)?
                    .saturating_add(1),
            )?;
            let masks: Vec<SubsetMask> = msg.seed_commits.iter().map(|(m, _)| *m).collect();
            if masks != led_subsets(index, self.threshold)
                || self.epoch_pks.contains(&msg.epoch_xwing_pk)
            {
                return Err(Error::CeremonyAborted);
            }
            self.rho_commits.push(msg.rho_commit);
            self.epoch_pks.push(msg.epoch_xwing_pk.clone());
            self.seed_commits.extend(msg.seed_commits.iter().cloned());
        }
        self.seed_commits.sort_by_key(|(m, _)| m.get());
        Ok(())
    }

    fn round2(&mut self, msgs: &[&DkgRound2Msg]) -> Result<(), Error> {
        let mut parts: Vec<&[u8]> = vec![&self.cd];
        for ((position, msg), commit) in msgs.iter().enumerate().zip(&self.rho_commits) {
            let index = MemberIndex::new(
                u16::try_from(position)
                    .map_err(|_| Error::InvalidIndex)?
                    .saturating_add(1),
            )?;
            if !bool::from(rho_commit(&self.cd, index, &msg.rho).ct_eq(commit)) {
                return Err(Error::CommitmentMismatch);
            }
            parts.push(&msg.rho);
        }
        self.rho = tagged_hash_parts(DKG_RHO, &parts);
        self.a_hat = Some(expand_a(&self.rho));
        Ok(())
    }

    fn round3(&mut self, msgs: &[&DkgRound3Msg]) -> Result<(), Error> {
        for (position, msg) in msgs.iter().enumerate() {
            let index = MemberIndex::new(
                u16::try_from(position)
                    .map_err(|_| Error::InvalidIndex)?
                    .saturating_add(1),
            )?;
            let led = led_subsets(index, self.threshold);
            let masks: Vec<SubsetMask> = msg.t_commits.iter().map(|(m, _)| *m).collect();
            let expected: Vec<(SubsetMask, MemberIndex)> = led
                .iter()
                .flat_map(|mask| co_holders(*mask).into_iter().map(move |j| (*mask, j)))
                .collect();
            let got: Vec<(SubsetMask, MemberIndex)> =
                msg.dealings.iter().map(|d| (d.mask, d.recipient)).collect();
            if masks != led || got != expected {
                return Err(Error::CeremonyAborted);
            }
            self.t_commits.extend(msg.t_commits.iter().cloned());
            self.dealings.extend(msg.dealings.iter().cloned());
        }
        self.t_commits.sort_by_key(|(m, _)| m.get());
        Ok(())
    }

    fn round4(&mut self, msgs: &[&DkgRound4Msg]) -> Result<(), Error> {
        if msgs.iter().any(|m| !m.complaints.is_empty()) {
            return Err(Error::CeremonyAborted);
        }
        let mut t_sum: VecK = zero_vec();
        for (position, msg) in msgs.iter().enumerate() {
            let index = MemberIndex::new(
                u16::try_from(position)
                    .map_err(|_| Error::InvalidIndex)?
                    .saturating_add(1),
            )?;
            let masks: Vec<SubsetMask> = msg.t_reveals.iter().map(|(m, _)| *m).collect();
            if masks != led_subsets(index, self.threshold) {
                return Err(Error::CeremonyAborted);
            }
            for (mask, packed) in &msg.t_reveals {
                let committed = self
                    .t_commits
                    .iter()
                    .find(|(m, _)| m == mask)
                    .map(|(_, h)| h)
                    .ok_or(Error::CeremonyAborted)?;
                if !bool::from(t_commit(&self.cd, *mask, packed).ct_eq(committed)) {
                    return Err(Error::CommitmentMismatch);
                }
                let t_u: VecK = unpack_poly_q_vec(packed).ok_or(Error::CeremonyAborted)?;
                vec_add_assign(&mut t_sum, &t_u);
                self.t_values.push((*mask, packed.clone()));
            }
        }
        self.t_values.sort_by_key(|(m, _)| m.get());
        self.qvk = Some(Box::new(quorum_verifying_key(&self.rho, &t_sum)));
        Ok(())
    }

    /// Open the dealing of `mask` to `me`; `None` unless it yields the committed seed.
    fn open_dealing(
        &self,
        me: MemberIndex,
        secret: &CeremonyHpkeSecretKey,
        mask: SubsetMask,
    ) -> Option<Zeroizing<[u8; 32]>> {
        let c_u = self.seed_commits.iter().find(|(m, _)| *m == mask)?.1;
        let h_tu = self.t_commits.iter().find(|(m, _)| *m == mask)?.1;
        let dealing = self
            .dealings
            .iter()
            .find(|d| d.mask == mask && d.recipient == me)?;
        let opened = secret
            .open(
                &dealing_info(&self.cd, mask, me),
                &dealing_aad(&c_u, &h_tu),
                &dealing.sealed,
            )
            .ok()?;
        let seed: [u8; 32] = opened.as_slice().try_into().ok()?;
        let seed = Zeroizing::new(seed);
        bool::from(seed_commit(&self.cd, mask, &seed).ct_eq(&c_u)).then_some(seed)
    }

    /// Whether the revealed `t_U` is the public value of `seed`.
    fn reveals(&self, mask: SubsetMask, seed: &[u8; 32]) -> Result<bool, Error> {
        let a_hat = self.a_hat.as_deref().ok_or(Error::InvalidRound)?;
        let (_, revealed) = self
            .t_values
            .iter()
            .find(|(m, _)| *m == mask)
            .ok_or(Error::CeremonyAborted)?;
        Ok(bool::from(
            pack_t(&subset_public(a_hat, seed)).ct_eq(revealed),
        ))
    }

    fn qvk(&self) -> Result<&[u8; PK_LEN], Error> {
        self.qvk.as_deref().ok_or(Error::InvalidRound)
    }

    fn round5(&self, msgs: &[&DkgRound5Msg]) -> Result<DkgOutput, Error> {
        let hash = sha256(self.qvk()?);
        for msg in msgs {
            match msg {
                DkgRound5Msg::Ok(h) if bool::from(h.ct_eq(&hash)) => {}
                _ => return Err(Error::CeremonyAborted),
            }
        }
        let mut member_epoch_xwing_pks = Vec::with_capacity(self.epoch_pks.len());
        for (position, pk) in self.epoch_pks.iter().enumerate() {
            let index = MemberIndex::new(
                u16::try_from(position)
                    .map_err(|_| Error::InvalidIndex)?
                    .saturating_add(1),
            )?;
            member_epoch_xwing_pks.push((index, pk.clone()));
        }
        let mut subset_t_hashes = Vec::with_capacity(self.t_values.len());
        for (mask, packed) in &self.t_values {
            let t_u: VecK = unpack_poly_q_vec(packed).ok_or(Error::CeremonyAborted)?;
            subset_t_hashes.push((*mask, subset_t_hash(&t_u)));
        }
        Ok(DkgOutput {
            quorum_verifying_key: Box::new(*self.qvk()?),
            member_epoch_xwing_pks,
            subset_t_hashes,
            transcript_hash: self.transcript,
        })
    }
}

/// Member secrets held across rounds.
struct Secrets {
    key: MemberSigningKey,
    ceremony_secret: CeremonyHpkeSecretKey,
    epoch_seed: Zeroizing<[u8; 32]>,
    rho: Zeroizing<[u8; 32]>,
    held: Vec<(SubsetMask, Zeroizing<[u8; 32]>)>,
}

/// A member's ceremony state between rounds; each step consumes it.
pub struct DkgMember {
    ceremony: AuthorizedCeremony,
    me: MemberIndex,
    round: u8,
    sent: Vec<u8>,
    public: Public,
    secrets: Secrets,
}

impl fmt::Debug for DkgMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DkgMember")
            .field("member", &self.me)
            .field("round", &self.round)
            .finish_non_exhaustive()
    }
}

/// Start a ceremony: sample fresh secrets and sign the round-one message.
pub fn dkg_start(
    ceremony: &AuthorizedCeremony,
    me: MemberIndex,
    key: &MemberSigningKey,
    ceremony_secret: CeremonyHpkeSecretKey,
    rng: &mut impl CryptoRng,
) -> Result<(DkgMember, SignedStatement), Error> {
    let recipient = ceremony.recipient(me)?;
    if recipient.mldsa65_vk != key.verifying_key()
        || ceremony_secret.public_key()? != recipient.ceremony_xwing_pk
    {
        return Err(Error::WrongIdentity);
    }
    let cd = ceremony.digest();
    let mut epoch_seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(epoch_seed.as_mut_slice());
    let mut rho = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(rho.as_mut_slice());
    let mut held = Vec::new();
    let mut seed_commits = Vec::new();
    for mask in led_subsets(me, ceremony.threshold()) {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(seed.as_mut_slice());
        seed_commits.push((mask, seed_commit(&cd, mask, &seed)));
        held.push((mask, seed));
    }
    let msg = DkgRound1Msg {
        rho_commit: rho_commit(&cd, me, &rho),
        epoch_xwing_pk: xwing_pk_from_seed(&epoch_seed)?,
        seed_commits,
    };
    let member = DkgMember {
        public: Public::new(ceremony),
        ceremony: ceremony.clone(),
        me,
        round: 1,
        sent: Vec::new(),
        secrets: Secrets {
            key: key.clone(),
            ceremony_secret,
            epoch_seed,
            rho,
            held,
        },
    };
    member.send(msg.encode())
}

impl DkgMember {
    fn send(mut self, payload: Vec<u8>) -> Result<(Self, SignedStatement), Error> {
        let signed = sign_ceremony_message(
            &self.ceremony,
            self.round,
            MemberCohort::Recipients,
            self.me,
            &payload,
            &self.secrets.key,
        )?;
        self.sent = signed.bytes.clone();
        Ok((self, signed))
    }

    fn expect(&self, round: u8) -> Result<(), Error> {
        if self.round != round {
            return Err(Error::InvalidRound);
        }
        Ok(())
    }

    /// Member position.
    pub fn member(&self) -> MemberIndex {
        self.me
    }

    /// Consume closed round 1 and reveal `rho_i`.
    pub fn round2(
        mut self,
        closed: &ClosedRound<DkgRound1Msg>,
    ) -> Result<(Self, SignedStatement), Error> {
        self.expect(1)?;
        let msgs = self
            .public
            .collect(closed, 1, Some((self.me, &self.sent)))?;
        self.public.round1(&msgs)?;
        self.round = 2;
        let payload = DkgRound2Msg {
            rho: *self.secrets.rho,
        }
        .encode();
        self.send(payload)
    }

    /// Consume closed round 2, derive `A`, commit to `t_U` and deal led seeds.
    pub fn round3(
        mut self,
        closed: &ClosedRound<DkgRound2Msg>,
        rng: &mut impl CryptoRng,
    ) -> Result<(Self, SignedStatement), Error> {
        self.expect(2)?;
        let msgs = self
            .public
            .collect(closed, 2, Some((self.me, &self.sent)))?;
        self.public.round2(&msgs)?;
        let a_hat = self.public.a_hat.as_deref().ok_or(Error::InvalidRound)?;
        let cd = self.public.cd;
        let mut t_commits = Vec::new();
        let mut dealings = Vec::new();
        for (mask, seed) in &self.secrets.held {
            let h_tu = t_commit(&cd, *mask, &pack_t(&subset_public(a_hat, seed)));
            let c_u = seed_commit(&cd, *mask, seed);
            t_commits.push((*mask, h_tu));
            for j in co_holders(*mask) {
                let pk = &self.ceremony.recipient(j)?.ceremony_xwing_pk;
                let sealed = seal(
                    pk,
                    &dealing_info(&cd, *mask, j),
                    &dealing_aad(&c_u, &h_tu),
                    seed.as_slice(),
                    rng,
                )?;
                dealings.push(SubsetDealing {
                    mask: *mask,
                    recipient: j,
                    sealed,
                });
            }
        }
        self.round = 3;
        self.send(
            DkgRound3Msg {
                t_commits,
                dealings,
            }
            .encode(),
        )
    }

    /// Consume closed round 3, open dealings, complain on failure and reveal `t_U`.
    pub fn round4(
        mut self,
        closed: &ClosedRound<DkgRound3Msg>,
    ) -> Result<(Self, SignedStatement), Error> {
        self.expect(3)?;
        let msgs = self
            .public
            .collect(closed, 3, Some((self.me, &self.sent)))?;
        self.public.round3(&msgs)?;
        let mut complaints = Vec::new();
        let mut received = Vec::new();
        for mask in subsets_containing(self.me, self.public.threshold) {
            if leader_of(mask)? == self.me {
                continue;
            }
            let opened = self
                .public
                .open_dealing(self.me, &self.secrets.ceremony_secret, mask);
            match opened {
                Some(seed) => received.push((mask, seed)),
                None => complaints.push(mask),
            }
        }
        self.secrets.held.extend(received);
        self.secrets.held.sort_by_key(|(m, _)| m.get());
        let a_hat = self.public.a_hat.as_deref().ok_or(Error::InvalidRound)?;
        let t_reveals = self
            .secrets
            .held
            .iter()
            .filter(|(mask, _)| leader_of(*mask).ok() == Some(self.me))
            .map(|(mask, seed)| (*mask, pack_t(&subset_public(a_hat, seed))))
            .collect();
        self.round = 4;
        self.send(
            DkgRound4Msg {
                complaints,
                t_reveals,
            }
            .encode(),
        )
    }

    /// Consume closed round 4: abort on any complaint, audit held subsets, compute the key.
    pub fn round5(
        mut self,
        closed: &ClosedRound<DkgRound4Msg>,
    ) -> Result<(Self, SignedStatement), Error> {
        self.expect(4)?;
        let msgs = self
            .public
            .collect(closed, 4, Some((self.me, &self.sent)))?;
        self.public.round4(&msgs)?;
        let mut mismatched = Vec::new();
        for (mask, seed) in &self.secrets.held {
            if !self.public.reveals(*mask, seed)? {
                mismatched.push(*mask);
            }
        }
        let msg = if mismatched.is_empty() {
            DkgRound5Msg::Ok(sha256(self.public.qvk()?))
        } else {
            DkgRound5Msg::LatticeMismatch(mismatched)
        };
        self.round = 5;
        self.send(msg.encode())
    }

    /// Consume closed round 5 and emit the public output and this member's candidate share.
    pub fn finish(
        mut self,
        closed: &ClosedRound<DkgRound5Msg>,
    ) -> Result<(DkgOutput, CandidateShare), Error> {
        self.expect(5)?;
        let msgs = self
            .public
            .collect(closed, 5, Some((self.me, &self.sent)))?;
        let output = self.public.round5(&msgs)?;
        let held = core::mem::take(&mut self.secrets.held);
        let share = CandidateShare::new(
            output.transcript_hash,
            self.me,
            held,
            self.secrets.epoch_seed.clone(),
        )?;
        Ok((output, share))
    }
}

/// The five owner-closed rounds of one ceremony.
pub struct DkgTranscript<'a> {
    /// Round 1.
    pub r1: &'a ClosedRound<DkgRound1Msg>,
    /// Round 2.
    pub r2: &'a ClosedRound<DkgRound2Msg>,
    /// Round 3.
    pub r3: &'a ClosedRound<DkgRound3Msg>,
    /// Round 4.
    pub r4: &'a ClosedRound<DkgRound4Msg>,
    /// Round 5.
    pub r5: &'a ClosedRound<DkgRound5Msg>,
}

/// Deterministically replay a completed ceremony from its closed rounds.
pub fn dkg_verify_transcript(
    ceremony: &AuthorizedCeremony,
    t: &DkgTranscript<'_>,
) -> Result<DkgOutput, Error> {
    let mut p = Public::new(ceremony);
    let m1 = p.collect(t.r1, 1, None)?;
    p.round1(&m1)?;
    let m2 = p.collect(t.r2, 2, None)?;
    p.round2(&m2)?;
    let m3 = p.collect(t.r3, 3, None)?;
    p.round3(&m3)?;
    let m4 = p.collect(t.r4, 4, None)?;
    p.round4(&m4)?;
    let m5 = p.collect(t.r5, 5, None)?;
    p.round5(&m5)
}

/// The first four owner-closed rounds of an aborted ceremony.
pub struct DkgAbortedTranscript<'a> {
    /// Round 1.
    pub r1: &'a ClosedRound<DkgRound1Msg>,
    /// Round 2.
    pub r2: &'a ClosedRound<DkgRound2Msg>,
    /// Round 3.
    pub r3: &'a ClosedRound<DkgRound3Msg>,
    /// Round 4, containing the complaint.
    pub r4: &'a ClosedRound<DkgRound4Msg>,
}

/// Attribution of an aborted ceremony.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DkgBlame {
    /// The subset leader dealt a seed that does not open or match `C_U`, or
    /// revealed a `t_U` that is not the public value of that seed.
    Leader(MemberIndex),
    /// The leader's dealing and reveal are consistent with the checked rounds.
    Complainant(MemberIndex),
}

/// Open the dealing of `mask` with the ceremony seed the complainant disclosed.
fn disclosed_dealing(
    p: &Public,
    ceremony: &AuthorizedCeremony,
    complainant: MemberIndex,
    mask: SubsetMask,
    seed: &[u8; 32],
) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
    if xwing_pk_from_seed(seed)? != ceremony.recipient(complainant)?.ceremony_xwing_pk {
        return Err(Error::WrongIdentity);
    }
    let secret = CeremonyHpkeSecretKey::from_seed(*seed);
    Ok(p.open_dealing(complainant, &secret, mask))
}

/// Attribute a round-four complaint in an aborted ceremony.
///
/// The complainant discloses its ceremony-scoped X-Wing seed; the ceremony
/// has aborted, so nothing dealt under that key is ever used. This helper
/// never returns key material or a ceremony output.
pub fn dkg_verify_abort_blame(
    ceremony: &AuthorizedCeremony,
    t: &DkgAbortedTranscript<'_>,
    complainant: MemberIndex,
    mask: SubsetMask,
    complainant_ceremony_seed: &[u8; 32],
) -> Result<DkgBlame, Error> {
    let mut p = Public::new(ceremony);
    let m1 = p.collect(t.r1, 1, None)?;
    p.round1(&m1)?;
    let m2 = p.collect(t.r2, 2, None)?;
    p.round2(&m2)?;
    let m3 = p.collect(t.r3, 3, None)?;
    p.round3(&m3)?;
    let m4 = p.collect(t.r4, 4, None)?;
    let complained = m4
        .get(usize::from(complainant.get()).wrapping_sub(1))
        .is_some_and(|m| m.complaints.contains(&mask));
    if !complained {
        return Err(Error::InvalidRound);
    }
    let leader = leader_of(mask)?;
    if !subsets_for(ceremony.threshold()).contains(&mask)
        || !mask.contains(complainant)
        || leader == complainant
    {
        return Ok(DkgBlame::Complainant(complainant));
    }
    let opened = disclosed_dealing(&p, ceremony, complainant, mask, complainant_ceremony_seed)?;
    Ok(match opened {
        Some(_) => DkgBlame::Complainant(complainant),
        None => DkgBlame::Leader(leader),
    })
}

/// Attribute a round-five [`DkgRound5Msg::LatticeMismatch`] report.
///
/// The reporter discloses its ceremony-scoped X-Wing seed, as for a
/// round-four complaint. The leader is at fault when the dealt seed does not
/// produce the `t_U` it revealed, and also when it reports its own subset. A
/// reporter whose dealing does not open had to complain in round four.
pub fn dkg_verify_audit_blame(
    ceremony: &AuthorizedCeremony,
    t: &DkgTranscript<'_>,
    reporter: MemberIndex,
    mask: SubsetMask,
    reporter_ceremony_seed: &[u8; 32],
) -> Result<DkgBlame, Error> {
    let mut p = Public::new(ceremony);
    let m1 = p.collect(t.r1, 1, None)?;
    p.round1(&m1)?;
    let m2 = p.collect(t.r2, 2, None)?;
    p.round2(&m2)?;
    let m3 = p.collect(t.r3, 3, None)?;
    p.round3(&m3)?;
    let m4 = p.collect(t.r4, 4, None)?;
    p.round4(&m4)?;
    let m5 = p.collect(t.r5, 5, None)?;
    let reported = m5
        .get(usize::from(reporter.get()).wrapping_sub(1))
        .is_some_and(
            |m| matches!(m, DkgRound5Msg::LatticeMismatch(masks) if masks.contains(&mask)),
        );
    if !reported {
        return Err(Error::InvalidRound);
    }
    if !subsets_for(ceremony.threshold()).contains(&mask) || !mask.contains(reporter) {
        return Ok(DkgBlame::Complainant(reporter));
    }
    let leader = leader_of(mask)?;
    if leader == reporter {
        return Ok(DkgBlame::Leader(leader));
    }
    let opened = disclosed_dealing(&p, ceremony, reporter, mask, reporter_ceremony_seed)?;
    Ok(match opened {
        Some(seed) if !p.reveals(mask, &seed)? => DkgBlame::Leader(leader),
        _ => DkgBlame::Complainant(reporter),
    })
}

#[cfg(test)]
#[path = "dkg_relay.rs"]
pub(crate) mod relay;

#[cfg(test)]
#[path = "dkg_scenarios.rs"]
mod scenarios;

#[cfg(test)]
#[path = "dkg_omission.rs"]
mod omission;
