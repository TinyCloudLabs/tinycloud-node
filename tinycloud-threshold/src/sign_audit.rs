//! Per-member checks of one signing session's public messages.
//!
//! [`crate::combine_signature`] sees only the sum of the responses. This
//! module checks each member's envelope-signed messages against the subset
//! public vectors `t_U`, which key generation publishes in Round 4 and the
//! certificate pins by hash. For the subsets a member answers for,
//! `t_i = sum(t_U)`, and an accepted response satisfies
//! `w_i - (A * z_i - c * t_i) = e_i + c * s2_i`, so `z_i` and that residual lie
//! within the acceptance radius. Every input is public and no secret is used.

use crate::cert::VerifiedCertificate;
use crate::dst::sha256;
use crate::error::Error;
use crate::ids::{MemberIndex, SubsetMask, Threshold};
use crate::lattice::{
    center_mod_q, challenge_seed, excess_norm_sq, mat_vec, message_representative, public_key_hash,
    sample_in_ball, scalar_vec_mul, unpack_poly_q_vec, vec_add_assign, vec_ntt, vec_sub_assign,
    w1_encode, zero_vec, Matrix, VecK, VecL, BALL_DIM, K_DIM, L_DIM, VECK_Q_BYTES, VECL_Q_BYTES,
};
use crate::mldsa_thresh::{
    aggregate_w, matrix_for, r1_commitment, signing_view, AuthenticatedSignRound, SignRound1Msg,
    SignRound2Msg, SignRound3Msg, SignedSignEnvelope, ThresholdMlDsaParams, MAX_CONTEXT_LEN,
};
use crate::subsets::{active_sets, recover_partial_secret, subsets_for};

/// Norm added by rounding each of the 2,816 coordinates to an integer:
/// `sqrt(2816) / 2 < 27`.
const ROUNDING_SLACK: u64 = 27;

/// A member message that does not follow the protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignFinding {
    /// Round 2 names another message representative.
    OtherMessage,
    /// Round 2 is malformed or does not open the member's Round 1 commitment.
    InvalidOpening,
    /// Round 3 answers another Round 1 commitment set than the one supplied.
    /// A mismatched view on its own does not identify who changed Round 1;
    /// [`find_round1_equivocator`] checks two signed Round 1 envelopes from
    /// the same member for conflicting commitments.
    OtherView,
    /// Round 3 is malformed, or a non-zero slot lies outside the acceptance radius.
    InvalidResponse,
}

/// Outcome of [`audit_signing_session`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SignAudit {
    /// Members with a finding, ascending. Responses are checked only when
    /// every opening is valid.
    pub findings: Vec<(MemberIndex, SignFinding)>,
    /// All-zero (locally rejected) slots per checked response, ascending.
    pub rejected_slots: Vec<(MemberIndex, u16)>,
}

/// The subset public vectors pinned by a certificate.
#[derive(Clone, Debug)]
pub struct SubsetPublicVectors(Vec<(SubsetMask, VecK)>);

impl SubsetPublicVectors {
    /// Check the packed `t_U` values of key generation Round 4 against the certificate.
    pub fn verify(
        cert: &VerifiedCertificate,
        packed: &[(SubsetMask, Vec<u8>)],
    ) -> Result<Self, Error> {
        let pinned = cert.body().material().subset_t_hashes();
        if packed.len() != pinned.len() {
            return Err(Error::InvalidSubsetMask);
        }
        let mut out = Vec::with_capacity(pinned.len());
        for (mask, hash) in pinned {
            let (_, bytes) = packed
                .iter()
                .find(|(m, _)| m == mask)
                .ok_or(Error::InvalidSubsetMask)?;
            if sha256(bytes) != *hash {
                return Err(Error::CommitmentMismatch);
            }
            out.push((
                *mask,
                unpack_poly_q_vec(bytes).ok_or(Error::InvalidEncoding)?,
            ));
        }
        Ok(Self(out))
    }

    fn partial_sum(&self, masks: &[SubsetMask]) -> VecK {
        let mut sum: VecK = zero_vec();
        for (_, t_u) in self.0.iter().filter(|(m, _)| masks.contains(m)) {
            vec_add_assign(&mut sum, t_u);
        }
        sum
    }
}

/// One slot: `None` for a malformed vector, `Some(true)` for a local rejection.
fn check_slot(
    a_hat: &Matrix,
    t_hat: &VecK,
    params: &ThresholdMlDsaParams,
    c_tilde: &[u8; crate::lattice::CTILDE_LEN],
    w: &VecK,
    chunk: &[u8],
) -> Option<bool> {
    let z = unpack_poly_q_vec::<L_DIM>(chunk)?;
    if z.iter().all(|p| p.0.iter().all(|c| *c == 0)) {
        return Some(true);
    }
    let mut c_hat = sample_in_ball(c_tilde);
    c_hat.ntt();
    let mut z_hat: VecL = z.clone();
    vec_ntt(&mut z_hat);
    let mut answered = mat_vec(a_hat, &z_hat);
    vec_sub_assign(&mut answered, &scalar_vec_mul(&c_hat, t_hat));
    let mut residual = w.clone();
    vec_sub_assign(&mut residual, &answered);
    let scaled: Vec<i64> = z
        .iter()
        .chain(residual.iter())
        .flat_map(|p| p.0.iter())
        .map(|c| center_mod_q(*c).wrapping_shl(16))
        .collect();
    let radius = params.r.saturating_add(ROUNDING_SLACK);
    (scaled.len() == BALL_DIM && !excess_norm_sq(&scaled, radius, params.nu)).then_some(false)
}

/// Check every active member's messages of one session on their own.
///
/// The three rounds must come from one verified session of `cert`'s cohort.
pub fn audit_signing_session(
    cert: &VerifiedCertificate,
    t_values: &SubsetPublicVectors,
    msg: &[u8],
    ctx: &[u8],
    r1: &AuthenticatedSignRound<SignRound1Msg>,
    r2: &AuthenticatedSignRound<SignRound2Msg>,
    r3: &AuthenticatedSignRound<SignRound3Msg>,
) -> Result<SignAudit, Error> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidLength);
    }
    let cohort = cert.signing_cohort()?;
    let (session, active, digest) = (*r1.session_id(), r1.active_mask(), cert.digest());
    if !r1.belongs_to(&session, &digest, active)
        || !r2.belongs_to(&session, &digest, active)
        || !r3.belongs_to(&session, &digest, active)
    {
        return Err(Error::InvalidRound);
    }
    let threshold = cohort.threshold();
    if t_values
        .0
        .iter()
        .map(|(m, _)| *m)
        .ne(subsets_for(threshold))
    {
        return Err(Error::ContextMismatch);
    }
    let params = ThresholdMlDsaParams::for_threshold(threshold)?;
    let slots = usize::from(params.k_batch);
    let tr = public_key_hash(cohort.quorum_verifying_key());
    let mu = message_representative(&tr, ctx, msg);

    let mut audit = SignAudit::default();
    for (member, opened) in r2.entries() {
        let committed = r1.get(*member).ok_or(Error::InvalidRound)?;
        if opened.mu != mu {
            audit.findings.push((*member, SignFinding::OtherMessage));
        } else if opened.k_batch != params.k_batch
            || opened
                .w_buf
                .chunks(VECK_Q_BYTES)
                .any(|c| unpack_poly_q_vec::<K_DIM>(c).is_none())
            || r1_commitment(&session, &digest, &tr, *member, active, &opened.w_buf)
                != committed.commitment
        {
            audit.findings.push((*member, SignFinding::InvalidOpening));
        }
    }
    if !audit.findings.is_empty() {
        return Ok(audit);
    }

    let view = signing_view(&session, &digest, active, &mu, r1.commitments());
    let challenges: Vec<_> = aggregate_w(r2, slots)?
        .iter()
        .map(|w| challenge_seed(&mu, &w1_encode(w)))
        .collect();
    let (a_hat, _) = matrix_for(&cohort);
    for (member, response) in r3.entries() {
        if response.view != view {
            audit.findings.push((*member, SignFinding::OtherView));
            continue;
        }
        let opened = r2.get(*member).ok_or(Error::InvalidRound)?;
        let mut t_hat = t_values.partial_sum(&recover_partial_secret(*member, active, threshold)?);
        vec_ntt(&mut t_hat);
        let mut rejected = 0u16;
        let mut valid = response.k_batch == params.k_batch;
        for ((c_tilde, w), z) in challenges
            .iter()
            .zip(opened.w_buf.chunks_exact(VECK_Q_BYTES))
            .zip(response.z_buf.chunks_exact(VECL_Q_BYTES))
        {
            let w = unpack_poly_q_vec::<K_DIM>(w).ok_or(Error::InvalidEncoding)?;
            match check_slot(&a_hat, &t_hat, &params, c_tilde, &w, z) {
                Some(zero) => rejected = rejected.saturating_add(u16::from(zero)),
                None => valid = false,
            }
        }
        if valid {
            audit.rejected_slots.push((*member, rejected));
        } else {
            audit.findings.push((*member, SignFinding::InvalidResponse));
        }
    }
    Ok(audit)
}

/// Verify two signed Round 1 envelopes for the same member, session,
/// certificate and active set, returning `Some(member)` when their
/// commitments differ and `None` when they match.
pub fn find_round1_equivocator(
    cert: &VerifiedCertificate,
    first: &SignedSignEnvelope,
    second: &SignedSignEnvelope,
) -> Result<Option<MemberIndex>, Error> {
    let cohort = cert.signing_cohort()?;
    let m1 = first.verify_payload::<SignRound1Msg>(&cohort)?;
    let m2 = second.verify_payload::<SignRound1Msg>(&cohort)?;
    if first.member() != second.member()
        || first.session_id() != second.session_id()
        || m1.active_mask != m2.active_mask
    {
        return Err(Error::InvalidRound);
    }
    if m1.commitment != m2.commitment {
        Ok(Some(first.member()))
    } else {
        Ok(None)
    }
}

/// Per-member attempt and rejection counts recorded by [`SigningSessionTracker`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemberSignStats {
    /// Recorded attempts whose active set included this member.
    pub attempts: u32,
    /// Attempts that ended in retry rather than a combined signature.
    pub retries: u32,
    /// All-zero (locally rejected) slots observed across audited responses.
    pub rejected_slots: u64,
    /// Total slots checked across audited responses.
    pub checked_slots: u64,
    /// Explicit protocol findings returned by [`audit_signing_session`].
    pub findings: u32,
}

/// Deterministic active-set rotation and retry tracking across signing attempts.
///
/// Every admissible shape has `n > t`, so rotating through [`active_sets`]
/// cycles past any set containing a non-progressing member while recording
/// per-member retry, local-rejection and finding counts.
#[derive(Clone, Debug)]
pub struct SigningSessionTracker {
    k_batch: u16,
    first_set: SubsetMask,
    sets: Vec<SubsetMask>,
    cursor: usize,
    attempts_per_set: Vec<u32>,
    retries_per_set: Vec<u32>,
    members: Vec<(MemberIndex, MemberSignStats)>,
}

impl SigningSessionTracker {
    /// Start tracking attempts for a cohort threshold.
    pub fn new(threshold: Threshold) -> Result<Self, Error> {
        let params = ThresholdMlDsaParams::for_threshold(threshold)?;
        let sets = active_sets(threshold);
        let first_set = *sets.first().ok_or(Error::InvalidThreshold)?;
        let count = sets.len();
        let mut members = Vec::with_capacity(usize::from(threshold.n()));
        for i in 1..=threshold.n() {
            members.push((MemberIndex::new(i)?, MemberSignStats::default()));
        }
        Ok(Self {
            k_batch: params.k_batch,
            first_set,
            sets,
            cursor: 0,
            attempts_per_set: vec![0; count],
            retries_per_set: vec![0; count],
            members,
        })
    }

    /// All admissible active sets for this threshold.
    pub fn active_sets(&self) -> &[SubsetMask] {
        &self.sets
    }

    /// Next active set to try: prefers sets without faulted members, then
    /// fewest retries, then fewest attempts, rotating from the last set used.
    pub fn next_active_set(&self) -> SubsetMask {
        let len = self.sets.len();
        let best = self
            .sets
            .iter()
            .enumerate()
            .zip(
                self.attempts_per_set
                    .iter()
                    .zip(self.retries_per_set.iter()),
            )
            .min_by_key(|((idx, mask), (attempts, retries))| {
                let faulted = self
                    .members
                    .iter()
                    .any(|(member, stats)| stats.findings > 0 && mask.contains(*member));
                let offset = if *idx >= self.cursor {
                    idx.saturating_sub(self.cursor)
                } else {
                    len.saturating_sub(self.cursor).saturating_add(*idx)
                };
                (faulted, **retries, **attempts, offset)
            });
        best.map_or(self.first_set, |((_, mask), _)| *mask)
    }

    /// Record one attempt's outcome and optional per-member audit.
    pub fn record_attempt(
        &mut self,
        active: SubsetMask,
        succeeded: bool,
        audit: Option<&SignAudit>,
    ) -> Result<(), Error> {
        let pos = self
            .sets
            .iter()
            .position(|m| *m == active)
            .ok_or(Error::InvalidSubsetMask)?;
        if let Some(slot) = self.attempts_per_set.get_mut(pos) {
            *slot = slot.saturating_add(1);
        }
        if !succeeded {
            if let Some(slot) = self.retries_per_set.get_mut(pos) {
                *slot = slot.saturating_add(1);
            }
        }
        self.cursor = pos
            .checked_add(1)
            .and_then(|next| next.checked_rem(self.sets.len()))
            .unwrap_or(0);
        for (member, stats) in &mut self.members {
            if active.contains(*member) {
                stats.attempts = stats.attempts.saturating_add(1);
                if !succeeded {
                    stats.retries = stats.retries.saturating_add(1);
                }
            }
        }
        if let Some(audit) = audit {
            for (member, _) in &audit.findings {
                if let Some((_, stats)) = self.members.iter_mut().find(|(m, _)| m == member) {
                    stats.findings = stats.findings.saturating_add(1);
                }
            }
            for (member, rejected) in &audit.rejected_slots {
                if let Some((_, stats)) = self.members.iter_mut().find(|(m, _)| m == member) {
                    stats.rejected_slots =
                        stats.rejected_slots.saturating_add(u64::from(*rejected));
                    stats.checked_slots =
                        stats.checked_slots.saturating_add(u64::from(self.k_batch));
                }
            }
        }
        Ok(())
    }

    /// Stats for one member.
    pub fn member_stats(&self, member: MemberIndex) -> Option<MemberSignStats> {
        self.members
            .iter()
            .find(|(m, _)| *m == member)
            .map(|(_, stats)| *stats)
    }

    /// Stats for every member, ascending by index.
    pub fn all_member_stats(&self) -> &[(MemberIndex, MemberSignStats)] {
        &self.members
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::tests::dealt_t_values;
    use crate::escrow::tests::cohort;
    use crate::ids::{SignSessionId, Threshold};
    use crate::mldsa_thresh::tests::{run_rounds, Dealt, Rounds};
    use crate::subsets::active_sets;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    struct Setup {
        cert: VerifiedCertificate,
        values: SubsetPublicVectors,
        dealt: Dealt,
    }

    fn setup(t: u16, n: u16, tag: u8) -> Setup {
        let c = cohort(t, n, tag);
        let values = dealt_t_values(Threshold::new(t, n).unwrap(), tag);
        Setup {
            values: SubsetPublicVectors::verify(&c.cert, &values).unwrap(),
            dealt: Dealt {
                cohort: c.cert.signing_cohort().unwrap(),
                shares: c
                    .shares
                    .iter()
                    .map(|s| s.signing_share().unwrap())
                    .collect(),
                keys: c.keys,
            },
            cert: c.cert,
        }
    }

    fn audit(s: &Setup, msg: &[u8], r: &Rounds) -> SignAudit {
        audit_signing_session(&s.cert, &s.values, msg, b"ctx", &r.r1, &r.r2, &r.r3).unwrap()
    }

    #[test]
    fn honest_sessions_have_no_findings() {
        let mut rng = ChaCha20Rng::from_seed([0x51; 32]);
        let sessions = if cfg!(debug_assertions) { 1 } else { 8 };
        for (t, n) in crate::ids::ADMISSIBLE_SHAPES.iter().copied() {
            let s = setup(t, n, 0x50 ^ (n as u8));
            let params =
                ThresholdMlDsaParams::for_threshold(s.cert.key_context().threshold()).unwrap();
            let (mut accepted, mut checked) = (0u32, 0u32);
            let sets = active_sets(s.cert.key_context().threshold());
            for i in 0..sessions {
                let active = sets[usize::from(i) % sets.len()];
                let id = SignSessionId::new([i; 32]);
                let r = run_rounds(&s.dealt, active, id, b"m", b"ctx", &mut rng);
                let out = audit(&s, b"m", &r);
                assert!(out.findings.is_empty(), "{t}-of-{n}: {:?}", out.findings);
                assert_eq!(out.rejected_slots.len(), r.r3.entries().len());
                for (_, rejected) in out.rejected_slots {
                    checked += u32::from(params.k_batch);
                    accepted += u32::from(params.k_batch - rejected);
                }
            }
            assert!(accepted > 0 && accepted < checked, "{accepted}/{checked}");
        }
    }

    #[test]
    fn findings_name_the_member_and_the_round() {
        let s = setup(2, 3, 0x58);
        let mut rng = ChaCha20Rng::from_seed([0x58; 32]);
        let active = SubsetMask::new(0b110).unwrap();
        let (two, three) = (MemberIndex::new(2).unwrap(), MemberIndex::new(3).unwrap());
        // A session in which member 3 answered at least two slots.
        let k = usize::from(
            ThresholdMlDsaParams::for_threshold(s.cert.key_context().threshold())
                .unwrap()
                .k_batch,
        );
        let mut id = 0u8;
        let (rounds, slots) = loop {
            id += 1;
            let id = SignSessionId::new([id; 32]);
            let r = run_rounds(&s.dealt, active, id, b"m", b"ctx", &mut rng);
            let z = &r.r3.get(three).unwrap().z_buf;
            let answered: Vec<usize> = (0..k)
                .filter(|i| {
                    z[i * VECL_Q_BYTES..(i + 1) * VECL_Q_BYTES]
                        .iter()
                        .any(|b| *b != 0)
                })
                .collect();
            if answered.len() >= 2 {
                break (r, answered);
            }
        };
        let only = |out: SignAudit, finding| {
            assert_eq!(out.findings, vec![(three, finding)]);
        };

        // Two in-range responses exchanged between slots answer neither.
        let mut r = run_copy(&rounds);
        let z = &mut r.r3.entries_mut()[1].1.z_buf;
        let first = z[slots[0] * VECL_Q_BYTES..(slots[0] + 1) * VECL_Q_BYTES].to_vec();
        z.copy_within(
            slots[1] * VECL_Q_BYTES..(slots[1] + 1) * VECL_Q_BYTES,
            slots[0] * VECL_Q_BYTES,
        );
        z[slots[1] * VECL_Q_BYTES..(slots[1] + 1) * VECL_Q_BYTES].copy_from_slice(&first);
        let out = audit(&s, b"m", &r);
        assert_eq!(out.rejected_slots.len(), 1);
        assert_eq!(out.rejected_slots[0].0, two);
        only(out, SignFinding::InvalidResponse);

        // A coefficient outside `[0, q)`.
        let mut r = run_copy(&rounds);
        r.r3.entries_mut()[1].1.z_buf[..3].fill(0xff);
        only(audit(&s, b"m", &r), SignFinding::InvalidResponse);

        // A response to another commitment set.
        let mut r = run_copy(&rounds);
        r.r3.entries_mut()[1].1.view[0] ^= 1;
        only(audit(&s, b"m", &r), SignFinding::OtherView);
        assert_eq!(
            crate::combine_signature(&s.dealt.cohort, b"m", b"ctx", &r.r2, &r.r3),
            Err(Error::CommitmentMismatch)
        );

        // Round 2 of another opening, and of another message.
        let mut r = run_copy(&rounds);
        r.r2.entries_mut()[1].1.w_buf[0] ^= 1;
        only(audit(&s, b"m", &r), SignFinding::InvalidOpening);
        let mut r = run_copy(&rounds);
        r.r2.entries_mut()[1].1.mu[0] ^= 1;
        only(audit(&s, b"m", &r), SignFinding::OtherMessage);
    }

    fn run_copy(r: &Rounds) -> Rounds {
        Rounds {
            r1: r.r1.clone(),
            r2: r.r2.clone(),
            r3: r.r3.clone(),
        }
    }

    #[test]
    fn inputs_must_match_the_certificate() {
        let s = setup(2, 3, 0x59);
        let th = s.cert.key_context().threshold();
        let mut values = dealt_t_values(th, 0x59);
        values[1].1[0] ^= 1;
        assert_eq!(
            SubsetPublicVectors::verify(&s.cert, &values).unwrap_err(),
            Error::CommitmentMismatch
        );
        assert_eq!(
            SubsetPublicVectors::verify(&s.cert, &values[..2]).unwrap_err(),
            Error::InvalidSubsetMask
        );
        let other = setup(2, 3, 0x5a);
        let mut rng = ChaCha20Rng::from_seed([0x59; 32]);
        let r = run_rounds(
            &s.dealt,
            SubsetMask::new(0b011).unwrap(),
            SignSessionId::new([1; 32]),
            b"m",
            b"ctx",
            &mut rng,
        );
        assert_eq!(
            audit_signing_session(
                &other.cert,
                &other.values,
                b"m",
                b"ctx",
                &r.r1,
                &r.r2,
                &r.r3
            ),
            Err(Error::InvalidRound)
        );
    }

    #[test]
    fn round1_equivocation_helper_names_equivocating_member() {
        let s = setup(2, 3, 0x5b);
        let mut rng = ChaCha20Rng::from_seed([0x5b; 32]);
        let active = SubsetMask::new(0b011).unwrap();
        let session = SignSessionId::new([0x22; 32]);
        let (m1_a, _) = crate::mldsa_thresh::sign_round1(
            &s.dealt.shares[0],
            &s.dealt.cohort,
            session,
            active,
            &mut rng,
        )
        .unwrap();
        let (m1_b, _) = crate::mldsa_thresh::sign_round1(
            &s.dealt.shares[0],
            &s.dealt.cohort,
            session,
            active,
            &mut rng,
        )
        .unwrap();
        let env_a = SignedSignEnvelope::sign(
            &s.dealt.keys[0],
            &s.dealt.cohort,
            MemberIndex::new(1).unwrap(),
            &m1_a,
        )
        .unwrap();
        let env_b = SignedSignEnvelope::sign(
            &s.dealt.keys[0],
            &s.dealt.cohort,
            MemberIndex::new(1).unwrap(),
            &m1_b,
        )
        .unwrap();

        assert_eq!(
            find_round1_equivocator(&s.cert, &env_a, &env_b),
            Ok(Some(MemberIndex::new(1).unwrap()))
        );
        assert_eq!(find_round1_equivocator(&s.cert, &env_a, &env_a), Ok(None));

        let mut tampered = env_b.clone();
        tampered.payload_mut()[40] ^= 1;
        assert_eq!(
            find_round1_equivocator(&s.cert, &env_a, &tampered),
            Err(Error::InvalidSignature)
        );

        let (m1_other_member, _) = crate::mldsa_thresh::sign_round1(
            &s.dealt.shares[1],
            &s.dealt.cohort,
            session,
            active,
            &mut rng,
        )
        .unwrap();
        let env_other_member = SignedSignEnvelope::sign(
            &s.dealt.keys[1],
            &s.dealt.cohort,
            MemberIndex::new(2).unwrap(),
            &m1_other_member,
        )
        .unwrap();
        assert_eq!(
            find_round1_equivocator(&s.cert, &env_a, &env_other_member),
            Err(Error::InvalidRound)
        );
    }

    #[test]
    fn session_tracker_rotates_past_all_zero_responses_and_tracks_rates() {
        let s = setup(2, 3, 0x5c);
        let th = s.cert.key_context().threshold();
        let mut tracker = SigningSessionTracker::new(th).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0x5c; 32]);
        let two = MemberIndex::new(2).unwrap();

        // First set in 2-of-3 is {1, 2}. Member 2 zeros every slot so combine
        // returns RejectionRetryNeeded while audit reports no protocol findings.
        let first = tracker.next_active_set();
        assert_eq!(first, SubsetMask::new(0b011).unwrap());
        let mut r = run_rounds(
            &s.dealt,
            first,
            SignSessionId::new([1; 32]),
            b"msg",
            b"ctx",
            &mut rng,
        );
        r.r3.entries_mut()[1].1.z_buf.fill(0);
        assert_eq!(
            crate::combine_signature(&s.dealt.cohort, b"msg", b"ctx", &r.r2, &r.r3),
            Err(Error::RejectionRetryNeeded)
        );
        let audit_zero = audit(&s, b"msg", &r);
        assert!(audit_zero.findings.is_empty());
        tracker
            .record_attempt(first, false, Some(&audit_zero))
            .unwrap();

        // Tracker rotates to {1, 3}, excluding member 2, and succeeds cleanly.
        let second = tracker.next_active_set();
        assert!(!second.contains(two));
        let mut sig = None;
        for attempt in 2u8..32 {
            let r_ok = run_rounds(
                &s.dealt,
                second,
                SignSessionId::new([attempt; 32]),
                b"msg",
                b"ctx",
                &mut rng,
            );
            let a_ok = audit(&s, b"msg", &r_ok);
            assert!(a_ok.findings.is_empty());
            if let Ok(found) =
                crate::combine_signature(&s.dealt.cohort, b"msg", b"ctx", &r_ok.r2, &r_ok.r3)
            {
                tracker.record_attempt(second, true, Some(&a_ok)).unwrap();
                sig = Some(found);
                break;
            }
            tracker.record_attempt(second, false, Some(&a_ok)).unwrap();
        }
        let sig = sig.expect("honest active set {1, 3} produces a signature");
        crate::mldsa_thresh::tests::assert_fips204_valid(
            s.cert.body().material().quorum_verifying_key(),
            b"msg",
            b"ctx",
            &sig,
        );

        let stats_two = tracker.member_stats(two).unwrap();
        assert_eq!(stats_two.attempts, 1);
        assert_eq!(stats_two.retries, 1);
        assert_eq!(stats_two.rejected_slots, stats_two.checked_slots);
        assert_eq!(stats_two.findings, 0);

        // A member with an explicit audit finding is deprioritized in favor of
        // active sets excluding that member.
        let mut fault_audit = SignAudit::default();
        fault_audit
            .findings
            .push((MemberIndex::new(3).unwrap(), SignFinding::InvalidResponse));
        tracker
            .record_attempt(second, false, Some(&fault_audit))
            .unwrap();
        assert!(!tracker
            .next_active_set()
            .contains(MemberIndex::new(3).unwrap()));
        assert_eq!(
            tracker
                .member_stats(MemberIndex::new(3).unwrap())
                .unwrap()
                .findings,
            1
        );
    }

    #[test]
    fn session_tracker_rotates_when_audit_passes_and_combine_retries() {
        use crate::lattice::{from_signed, pack_poly_q_vec};
        use crate::mldsa_thresh::{sign_round1, sign_round2, sign_round3};

        let s = setup(2, 3, 0x5d);
        let th = s.cert.key_context().threshold();
        let params = ThresholdMlDsaParams::for_threshold(th).unwrap();
        let mut tracker = SigningSessionTracker::new(th).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0x5d; 32]);
        let (one, two) = (MemberIndex::new(1).unwrap(), MemberIndex::new(2).unwrap());

        // First set is {1, 2}. Member 2 sends an l2-bounded response whose
        // combined slots exceed the FIPS 204 infinity-norm bound, so audit
        // records no findings while combine returns RejectionRetryNeeded.
        let active = tracker.next_active_set();
        assert_eq!(active, SubsetMask::new(0b011).unwrap());
        let session = SignSessionId::new([0x33; 32]);
        let (m1_1, st1_1) = sign_round1(
            &s.dealt.shares[0],
            &s.dealt.cohort,
            session,
            active,
            &mut rng,
        )
        .unwrap();

        let (a_hat, _) = matrix_for(&s.dealt.cohort);
        let mut y_large: VecL = zero_vec();
        y_large[0].0[0] = from_signed(1_200_000);
        let mut y_large_hat = y_large.clone();
        vec_ntt(&mut y_large_hat);
        let w_large = mat_vec(&a_hat, &y_large_hat);
        let mut w_buf_2 = Vec::with_capacity(usize::from(params.k_batch) * VECK_Q_BYTES);
        for _ in 0..params.k_batch {
            pack_poly_q_vec(&w_large, &mut w_buf_2);
        }
        let tr = public_key_hash(s.dealt.cohort.quorum_verifying_key());
        let mu = message_representative(&tr, b"ctx", b"msg");
        let commit_2 = r1_commitment(&session, &s.cert.digest(), &tr, two, active, &w_buf_2);
        let m1_2 = SignRound1Msg {
            session_id: session,
            active_mask: active,
            commitment: commit_2,
        };
        let r1 = AuthenticatedSignRound::verify(
            &s.dealt.cohort,
            &session,
            active,
            &[
                SignedSignEnvelope::sign(&s.dealt.keys[0], &s.dealt.cohort, one, &m1_1).unwrap(),
                SignedSignEnvelope::sign(&s.dealt.keys[1], &s.dealt.cohort, two, &m1_2).unwrap(),
            ],
        )
        .unwrap();

        let (m2_1, st2_1) = sign_round2(st1_1, &s.dealt.cohort, b"msg", b"ctx", &r1).unwrap();
        let m2_2 = SignRound2Msg {
            session_id: session,
            active_mask: active,
            mu,
            k_batch: params.k_batch,
            w_buf: w_buf_2,
        };
        let r2 = AuthenticatedSignRound::verify(
            &s.dealt.cohort,
            &session,
            active,
            &[
                SignedSignEnvelope::sign(&s.dealt.keys[0], &s.dealt.cohort, one, &m2_1).unwrap(),
                SignedSignEnvelope::sign(&s.dealt.keys[1], &s.dealt.cohort, two, &m2_2).unwrap(),
            ],
        )
        .unwrap();

        let m3_1 = sign_round3(st2_1, &s.dealt.shares[0], &s.dealt.cohort, &r1, &r2).unwrap();
        let (s1_hat_2, _) = s.dealt.shares[1].partial_secret_for_test(active).unwrap();
        let w_sums = aggregate_w(&r2, usize::from(params.k_batch)).unwrap();
        let mut z_buf_2 = Vec::with_capacity(usize::from(params.k_batch) * VECL_Q_BYTES);
        for w in &w_sums {
            let c_tilde = challenge_seed(&mu, &w1_encode(w));
            let mut c_hat = sample_in_ball(&c_tilde);
            c_hat.ntt();
            let mut z2 = scalar_vec_mul(&c_hat, &s1_hat_2);
            vec_add_assign(&mut z2, &y_large);
            pack_poly_q_vec(&z2, &mut z_buf_2);
        }
        let m3_2 = SignRound3Msg {
            session_id: session,
            active_mask: active,
            view: signing_view(&session, &s.cert.digest(), active, &mu, r1.commitments()),
            k_batch: params.k_batch,
            z_buf: z_buf_2,
        };
        let r3 = AuthenticatedSignRound::verify(
            &s.dealt.cohort,
            &session,
            active,
            &[
                SignedSignEnvelope::sign(&s.dealt.keys[0], &s.dealt.cohort, one, &m3_1).unwrap(),
                SignedSignEnvelope::sign(&s.dealt.keys[1], &s.dealt.cohort, two, &m3_2).unwrap(),
            ],
        )
        .unwrap();

        assert_eq!(
            crate::combine_signature(&s.dealt.cohort, b"msg", b"ctx", &r2, &r3),
            Err(Error::RejectionRetryNeeded)
        );
        let retry_audit =
            audit_signing_session(&s.cert, &s.values, b"msg", b"ctx", &r1, &r2, &r3).unwrap();
        assert!(retry_audit.findings.is_empty());
        assert!(retry_audit.rejected_slots.contains(&(two, 0)));
        tracker
            .record_attempt(active, false, Some(&retry_audit))
            .unwrap();

        // Tracker rotates to {1, 3} (excluding member 2) and completes cleanly.
        let next = tracker.next_active_set();
        assert!(!next.contains(two));
        let mut ok_sig = None;
        for attempt in 1u8..32 {
            let r_ok = run_rounds(
                &s.dealt,
                next,
                SignSessionId::new([0x40 + attempt; 32]),
                b"msg",
                b"ctx",
                &mut rng,
            );
            let a_ok = audit(&s, b"msg", &r_ok);
            if let Ok(sig) =
                crate::combine_signature(&s.dealt.cohort, b"msg", b"ctx", &r_ok.r2, &r_ok.r3)
            {
                tracker.record_attempt(next, true, Some(&a_ok)).unwrap();
                ok_sig = Some(sig);
                break;
            }
            tracker.record_attempt(next, false, Some(&a_ok)).unwrap();
        }
        let sig = ok_sig.expect("rotated active set succeeds");
        crate::mldsa_thresh::tests::assert_fips204_valid(
            s.cert.body().material().quorum_verifying_key(),
            b"msg",
            b"ctx",
            &sig,
        );
        assert_eq!(tracker.member_stats(two).unwrap().retries, 1);
    }
}
