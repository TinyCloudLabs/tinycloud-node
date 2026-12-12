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
use crate::ids::{MemberIndex, SubsetMask};
use crate::lattice::{
    center_mod_q, challenge_seed, excess_norm_sq, mat_vec, message_representative, public_key_hash,
    sample_in_ball, scalar_vec_mul, unpack_poly_q_vec, vec_add_assign, vec_ntt, vec_sub_assign,
    w1_encode, zero_vec, Matrix, VecK, VecL, BALL_DIM, K_DIM, L_DIM, VECK_Q_BYTES, VECL_Q_BYTES,
};
use crate::mldsa_thresh::{
    aggregate_w, matrix_for, r1_commitment, signing_view, AuthenticatedSignRound, SignRound1Msg,
    SignRound2Msg, SignRound3Msg, ThresholdMlDsaParams, MAX_CONTEXT_LEN,
};
use crate::subsets::{recover_partial_secret, subsets_for};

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
    /// Round 3 answers other Round 1 commitments than the ones supplied. The
    /// envelopes the member answered show which commitment differs.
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
}
