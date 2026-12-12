//! Test-only owner relay driving real member states over signed closed rounds.
//!
//! Each scenario may rewrite, drop or add signed messages before the owner
//! closes a round. Rewritten payloads are re-signed with the sending member's
//! key, so checks beyond the signature are exercised.

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::*;
use crate::ceremony::tests::{
    anchor, authorize_genesis, close, members, owner, signers, statement, test_member, Signers,
    TestMember,
};
use crate::ceremony::{ceremony_message_preimage, CeremonyStatement};
use crate::cert::tests::sign_cert;
use crate::cert::{verify_certificate, verify_successor, KeyShare, SignedCertificate};

/// Byte offset of the payload inside a member ceremony message.
const PAYLOAD_OFFSET: usize = 1 + 32 + 1 + 1 + 2 + 4;

pub(crate) fn idx(i: u16) -> MemberIndex {
    MemberIndex::new(i).unwrap()
}

pub(crate) struct Fixture {
    pub(crate) signers: Signers,
    pub(crate) ceremony: AuthorizedCeremony,
    pub(crate) members: Vec<TestMember>,
    pub(crate) current: Option<VerifiedCertificate>,
}

pub(crate) fn genesis_fixture(t: u16, n: u16, tag: u8) -> Fixture {
    let s = signers();
    let (ceremony, members) = authorize_genesis(&s, Threshold::new(t, n).unwrap(), tag);
    Fixture {
        signers: s,
        ceremony,
        members,
        current: None,
    }
}

/// Long-lived nodes joining another ceremony: same identity and signing key,
/// fresh ceremony-scoped X-Wing key.
pub(crate) fn rejoin(nodes: &[TestMember], tag: u8) -> Vec<TestMember> {
    nodes
        .iter()
        .map(|m| TestMember {
            ceremony_xwing_seed: test_member(tag, m.index.get()).ceremony_xwing_seed,
            ..m.clone()
        })
        .collect()
}

/// A ceremony of `kind` succeeding `current` with a fresh cohort of shape `(t, n)`.
pub(crate) fn successor_fixture(
    s: Signers,
    current: VerifiedCertificate,
    kind: CeremonyKind,
    t: u16,
    n: u16,
    tag: u8,
) -> Fixture {
    let th = Threshold::new(t, n).unwrap();
    successor_with(s, current, kind, th, members(tag, th), tag)
}

/// [`successor_fixture`] for the given members.
pub(crate) fn successor_with(
    s: Signers,
    current: VerifiedCertificate,
    kind: CeremonyKind,
    th: Threshold,
    ms: Vec<TestMember>,
    tag: u8,
) -> Fixture {
    let ctx = current.key_context();
    let rekey = if kind == CeremonyKind::Rekey {
        ctx.rekey().checked_next().unwrap().get()
    } else {
        ctx.rekey().get()
    };
    let body: CeremonyStatement = statement(
        kind,
        tag,
        Some(current.digest()),
        th,
        rekey,
        ctx.epoch().get() + 1,
        &ms,
    );
    let signed = s.statement(&owner(), body.encode(), &body.signing_preimage());
    let ceremony = AuthorizedCeremony::verify_for(&current, &signed, &s).unwrap();
    Fixture {
        signers: s,
        ceremony,
        members: ms,
        current: Some(current),
    }
}

/// The payload bytes inside a signed member message.
pub(crate) fn payload(m: &SignedStatement) -> &[u8] {
    &m.bytes[PAYLOAD_OFFSET..]
}

/// Sender position of a signed member message.
pub(crate) fn sender(m: &SignedStatement) -> MemberIndex {
    idx(u16::from_be_bytes([m.bytes[35], m.bytes[36]]))
}

impl Fixture {
    pub(crate) fn key(&self, i: MemberIndex) -> &MemberSigningKey {
        &self.members[usize::from(i.get() - 1)].key
    }

    pub(crate) fn ceremony_seed(&self, i: MemberIndex) -> [u8; 32] {
        self.members[usize::from(i.get() - 1)].ceremony_xwing_seed
    }

    /// Re-sign a replacement payload as member `i` for `round`.
    pub(crate) fn resign(&self, round: u8, i: MemberIndex, payload: &[u8]) -> SignedStatement {
        let m = sign_ceremony_message(
            &self.ceremony,
            round,
            MemberCohort::Recipients,
            i,
            payload,
            self.key(i),
        )
        .unwrap();
        ceremony_message_preimage(&m.bytes).unwrap();
        m
    }

    fn close<M: Decode>(
        &self,
        round: u8,
        prev: &TranscriptHash,
        msgs: &[SignedStatement],
    ) -> (ClosedRound<M>, SignedStatement) {
        let closure = close(&self.signers, &self.ceremony, round, prev, msgs);
        let closed =
            ClosedRound::verify(&self.ceremony, round, prev, &closure, msgs, &self.signers)
                .unwrap();
        (closed, closure)
    }
}

/// Everything a relay run produced.
pub(crate) struct Run {
    pub(crate) outcomes: Vec<Result<(DkgOutput, CandidateShare), Error>>,
    pub(crate) r1: Option<ClosedRound<DkgRound1Msg>>,
    pub(crate) r2: Option<ClosedRound<DkgRound2Msg>>,
    pub(crate) r3: Option<ClosedRound<DkgRound3Msg>>,
    pub(crate) r4: Option<ClosedRound<DkgRound4Msg>>,
    pub(crate) r5: Option<ClosedRound<DkgRound5Msg>>,
    /// Raw closed rounds: (closure, messages) per round.
    pub(crate) raw: Vec<(SignedStatement, Vec<SignedStatement>)>,
}

impl Run {
    pub(crate) fn error_of(&self, i: u16) -> Option<Error> {
        self.outcomes[usize::from(i - 1)].as_ref().err().cloned()
    }

    pub(crate) fn transcript(&self) -> DkgTranscript<'_> {
        DkgTranscript {
            r1: self.r1.as_ref().unwrap(),
            r2: self.r2.as_ref().unwrap(),
            r3: self.r3.as_ref().unwrap(),
            r4: self.r4.as_ref().unwrap(),
            r5: self.r5.as_ref().unwrap(),
        }
    }

    pub(crate) fn verify(&self, f: &Fixture) -> Result<DkgOutput, Error> {
        dkg_verify_transcript(&f.ceremony, &self.transcript())
    }

    pub(crate) fn aborted(&self) -> DkgAbortedTranscript<'_> {
        DkgAbortedTranscript {
            r1: self.r1.as_ref().unwrap(),
            r2: self.r2.as_ref().unwrap(),
            r3: self.r3.as_ref().unwrap(),
            r4: self.r4.as_ref().unwrap(),
        }
    }

    /// The single output every member agreed on.
    pub(crate) fn agreed(&self) -> DkgOutput {
        let first = self.outcomes[0].as_ref().unwrap().0.clone();
        for o in &self.outcomes {
            assert_eq!(o.as_ref().unwrap().0, first);
        }
        first
    }
}

pub(crate) type Tamper<'a> = dyn FnMut(&Fixture, u8, &mut Vec<SignedStatement>) + 'a;

macro_rules! step {
    ($f:expr, $round:expr, $states:expr, $outcomes:expr, $prev:expr, $raw:expr, $tamper:expr, $ty:ty, $advance:expr) => {{
        let mut outbox: Vec<SignedStatement> =
            $states.iter().flatten().map(|(_, m)| m.clone()).collect();
        $tamper($f, $round, &mut outbox);
        let (closed, closure) = $f.close::<$ty>($round, &$prev, &outbox);
        $prev = closed.transcript_hash();
        $raw.push((closure, outbox));
        let mut next = Vec::new();
        for (i, slot) in $states.into_iter().enumerate() {
            match slot {
                Some((state, _)) => match $advance(state, &closed) {
                    Ok(v) => next.push(Some(v)),
                    Err(e) => {
                        $outcomes[i] = Err(e);
                        next.push(None);
                    }
                },
                None => next.push(None),
            }
        }
        (next, closed)
    }};
}

/// Drive all members through five rounds, applying `tamper` before each closure.
pub(crate) fn run(f: &Fixture, seed: u64, tamper: &mut Tamper<'_>) -> Run {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let n = f.ceremony.threshold().n();
    let mut outcomes: Vec<Result<(DkgOutput, CandidateShare), Error>> =
        (0..n).map(|_| Err(Error::InvalidRound)).collect();
    let mut states = Vec::new();
    for m in &f.members {
        let secret = CeremonyHpkeSecretKey::from_seed(m.ceremony_xwing_seed);
        states.push(Some(
            dkg_start(&f.ceremony, m.index, &m.key, secret, &mut rng).unwrap(),
        ));
    }
    let mut prev = TranscriptHash::new(f.ceremony.digest());
    let mut raw = Vec::new();
    let (states, r1) = step!(
        f,
        1,
        states,
        outcomes,
        prev,
        raw,
        tamper,
        DkgRound1Msg,
        |s: DkgMember, c| s.round2(c)
    );
    let (states, r2) = step!(
        f,
        2,
        states,
        outcomes,
        prev,
        raw,
        tamper,
        DkgRound2Msg,
        |s: DkgMember, c| s.round3(c, &mut rng)
    );
    let (states, r3) = step!(
        f,
        3,
        states,
        outcomes,
        prev,
        raw,
        tamper,
        DkgRound3Msg,
        |s: DkgMember, c| s.round4(c)
    );
    let (states, r4) = step!(
        f,
        4,
        states,
        outcomes,
        prev,
        raw,
        tamper,
        DkgRound4Msg,
        |s: DkgMember, c| s.round5(c)
    );
    let mut outbox: Vec<SignedStatement> =
        states.iter().flatten().map(|(_, m)| m.clone()).collect();
    tamper(f, 5, &mut outbox);
    let (r5, closure) = f.close::<DkgRound5Msg>(5, &prev, &outbox);
    raw.push((closure, outbox));
    for (i, slot) in states.into_iter().enumerate() {
        if let Some((state, _)) = slot {
            outcomes[i] = state.finish(&r5);
        }
    }
    Run {
        outcomes,
        r1: Some(r1),
        r2: Some(r2),
        r3: Some(r3),
        r4: Some(r4),
        r5: Some(r5),
        raw,
    }
}

pub(crate) fn honest(f: &Fixture, seed: u64) -> Run {
    run(f, seed, &mut |_, _, _| {})
}

/// Certify an honest run: owner signature, plus the predecessor quorum signature when required.
pub(crate) fn certify(
    f: &Fixture,
    run: &Run,
    previous: Option<&crate::mldsa_thresh::tests::Dealt>,
) -> VerifiedCertificate {
    let output = run.agreed();
    assert_eq!(run.verify(f).unwrap(), output);
    let body = output
        .candidate_body(&f.ceremony, f.current.as_ref())
        .unwrap();
    let prev_sig = match (f.ceremony.kind(), &f.current) {
        (CeremonyKind::Reshare | CeremonyKind::Refresh, Some(cur)) => {
            let d = previous.expect("predecessor quorum");
            let pre = crate::cert::succession_preimage(&cur.digest(), &body.digest());
            let active = crate::subsets::active_sets(cur.key_context().threshold())[0];
            let mut rng = ChaCha20Rng::seed_from_u64(u64::from(body.digest().as_bytes()[0]));
            let (sig, _) = crate::mldsa_thresh::tests::sign_with_retries(
                d,
                active,
                &pre,
                crate::cert::SUCCESSION_CONTEXT,
                &mut rng,
            );
            Some(sig)
        }
        _ => None,
    };
    let signed: SignedCertificate = sign_cert(&f.signers, body, prev_sig);
    match &f.current {
        None => verify_certificate(&anchor(), &signed, &f.signers).unwrap(),
        Some(cur) => verify_successor(cur, &signed, &f.signers).unwrap(),
    }
}

/// Bind every member's candidate share and package the cohort for signing.
pub(crate) fn bind_all(
    f: &Fixture,
    run: Run,
    cert: &VerifiedCertificate,
) -> crate::mldsa_thresh::tests::Dealt {
    let mut shares = Vec::new();
    for o in run.outcomes {
        let (_, candidate) = o.unwrap();
        shares.push(
            KeyShare::bind(candidate, cert)
                .unwrap()
                .signing_share()
                .unwrap(),
        );
    }
    crate::mldsa_thresh::tests::Dealt {
        cohort: cert.signing_cohort().unwrap(),
        shares,
        keys: f.members.iter().map(|m| m.key.clone()).collect(),
    }
}
