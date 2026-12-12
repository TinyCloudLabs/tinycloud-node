//! Key ceremony scenarios: completion, binding, signing, aborts and blame.

use proptest::prelude::*;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::relay::*;
use super::*;
use crate::ceremony::tests::signers;
use crate::cert::SUCCESSION_CONTEXT;
use crate::mldsa_thresh::tests::{assert_fips204_valid, sign_with_retries};
use crate::subsets::active_sets;

fn shapes() -> Vec<(u16, u16)> {
    if cfg!(debug_assertions) {
        vec![(2, 3), (3, 4)]
    } else {
        crate::ids::ADMISSIBLE_SHAPES.to_vec()
    }
}

#[test]
fn honest_ceremonies_agree_bind_and_sign() {
    for (k, (t, n)) in shapes().into_iter().enumerate() {
        let tag = 0x40 + u8::try_from(k).unwrap();
        let th = Threshold::new(t, n).unwrap();
        let f = genesis_fixture(t, n, tag);
        let r = honest(&f, u64::from(tag));
        let output = r.agreed();
        assert_eq!(r.verify(&f).unwrap(), output);
        assert_eq!(output.subset_t_hashes.len(), subsets_for(th).len());
        let cert = certify(&f, &r, None);
        let d = bind_all(&f, r, &cert);
        let mut rng = ChaCha20Rng::from_seed([tag; 32]);
        let sets = active_sets(th);
        let take = if cfg!(debug_assertions) {
            sets.len()
        } else {
            3
        };
        for active in sets.into_iter().take(take) {
            let (sig, _) = sign_with_retries(&d, active, b"dkg", b"ctx", &mut rng);
            assert_fips204_valid(cert.quorum_verifying_key(), b"dkg", b"ctx", &sig);
        }
    }
}

#[test]
fn reshare_and_rekey_ceremonies_certify_successors() {
    let f0 = genesis_fixture(2, 3, 0x50);
    let r0 = honest(&f0, 1);
    let c0 = certify(&f0, &r0, None);
    let d0 = bind_all(&f0, r0, &c0);

    // Reshare to 3-of-4: the outgoing quorum attests the successor.
    let f1 = successor_fixture(signers(), c0.clone(), CeremonyKind::Reshare, 3, 4, 0x51);
    let r1 = honest(&f1, 2);
    let c1 = certify(&f1, &r1, Some(&d0));
    let sig = c1.signed().previous_quorum_signature.as_ref().unwrap();
    let pre = crate::cert::succession_preimage(&c0.digest(), &c1.digest());
    assert_fips204_valid(c0.quorum_verifying_key(), &pre, SUCCESSION_CONTEXT, sig);
    assert_eq!(c1.body().genesis_t(), 2);
    let _ = bind_all(&f1, r1, &c1);

    // Rekey: a new quorum key, the owner alone certifies, the counter advances.
    let f2 = successor_fixture(signers(), c1.clone(), CeremonyKind::Rekey, 3, 4, 0x52);
    let r2 = honest(&f2, 3);
    let c2 = certify(&f2, &r2, None);
    assert_eq!(c2.key_context().rekey().get(), 1);
    assert_eq!(c2.body().genesis_t(), 3);
    assert!(c2.signed().previous_quorum_signature.is_none());
    let d2 = bind_all(&f2, r2, &c2);
    let active = *active_sets(Threshold::new(3, 4).unwrap()).last().unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x52; 32]);
    let (sig, _) = sign_with_retries(&d2, active, b"m", b"", &mut rng);
    assert_fips204_valid(c2.quorum_verifying_key(), b"m", b"", &sig);
}

#[test]
fn fresh_ceremonies_use_fresh_epoch_keys_and_quorum_keys() {
    let f = genesis_fixture(2, 3, 0x53);
    let a = honest(&f, 10).agreed();
    let b = honest(&f, 11).agreed();
    assert_ne!(a.quorum_verifying_key, b.quorum_verifying_key);
    for ((_, x), (_, y)) in a
        .member_epoch_xwing_pks
        .iter()
        .zip(&b.member_epoch_xwing_pks)
    {
        assert_ne!(x, y);
    }
}

fn position(out: &[SignedStatement], who: u16) -> usize {
    out.iter().position(|m| sender(m) == idx(who)).unwrap()
}

fn rewrite<M: Decode>(
    f: &Fixture,
    round: u8,
    out: &mut [SignedStatement],
    who: u16,
    edit: impl FnOnce(&mut M) -> Vec<u8>,
) {
    let pos = position(out, who);
    let mut msg = M::decode(payload(&out[pos])).unwrap();
    let bytes = edit(&mut msg);
    out[pos] = f.resign(round, idx(who), &bytes);
}

/// Plays a misbehaving member 1 from round 3 on: its own state rejects the
/// rewritten round-three message, so the tracker sends its later messages.
#[derive(Default)]
struct Leader {
    seed_commits: Vec<(SubsetMask, [u8; 32])>,
    a_hat: Option<Box<Matrix>>,
    reveals: Vec<(SubsetMask, Vec<u8>)>,
}

impl Leader {
    fn observe(&mut self, f: &Fixture, round: u8, out: &[SignedStatement]) {
        match round {
            1 => {
                let m = DkgRound1Msg::decode(payload(&out[position(out, 1)])).unwrap();
                self.seed_commits = m.seed_commits;
            }
            2 => {
                let cd = f.ceremony.digest();
                let rhos: Vec<[u8; 32]> = out
                    .iter()
                    .map(|m| DkgRound2Msg::decode(payload(m)).unwrap().rho)
                    .collect();
                let mut parts: Vec<&[u8]> = vec![&cd];
                parts.extend(rhos.iter().map(|r| r.as_slice()));
                self.a_hat = Some(expand_a(&tagged_hash_parts(DKG_RHO, &parts)));
            }
            _ => {}
        }
    }

    fn c_u(&self, mask: SubsetMask) -> [u8; 32] {
        self.seed_commits
            .iter()
            .find(|(m, _)| *m == mask)
            .unwrap()
            .1
    }

    /// Open the leader's seed for `mask` through its first co-holder.
    fn seed(&self, f: &Fixture, m: &DkgRound3Msg, mask: SubsetMask) -> [u8; 32] {
        let cd = f.ceremony.digest();
        let d = m.dealings.iter().find(|d| d.mask == mask).unwrap();
        let h = m.t_commits.iter().find(|(x, _)| *x == mask).unwrap().1;
        let secret = CeremonyHpkeSecretKey::from_seed(f.ceremony_seed(d.recipient));
        let pt = secret
            .open(
                &dealing_info(&cd, mask, d.recipient),
                &dealing_aad(&self.c_u(mask), &h),
                &d.sealed,
            )
            .unwrap();
        pt.as_slice().try_into().unwrap()
    }

    /// Record honest reveals for every led subset of the round-three message.
    fn record(&mut self, f: &Fixture, m: &DkgRound3Msg) {
        let a_hat = self.a_hat.as_deref().unwrap();
        let reveals = m
            .t_commits
            .iter()
            .map(|(mask, _)| {
                (
                    *mask,
                    pack_t(&subset_public(a_hat, &self.seed(f, m, *mask))),
                )
            })
            .collect();
        self.reveals = reveals;
    }

    fn send_round4(&self, f: &Fixture, out: &mut Vec<SignedStatement>) {
        let msg = DkgRound4Msg {
            complaints: Vec::new(),
            t_reveals: self.reveals.clone(),
        };
        out.insert(0, f.resign(4, idx(1), &msg.encode()));
    }
}

#[test]
fn bad_rho_reveal_aborts_every_member() {
    let f = genesis_fixture(2, 3, 0x54);
    let r = run(&f, 4, &mut |f, round, out| {
        if round == 2 {
            rewrite::<DkgRound2Msg>(f, 2, out, 2, |m| {
                m.rho[0] ^= 1;
                m.encode()
            });
        }
    });
    assert_eq!(r.error_of(1), Some(Error::CommitmentMismatch));
    assert_eq!(r.error_of(2), Some(Error::OwnMessageOmitted));
    assert_eq!(r.error_of(3), Some(Error::CommitmentMismatch));
}

#[test]
fn any_complaint_aborts_and_blames_a_corrupt_leader() {
    let f = genesis_fixture(3, 4, 0x55);
    let mut leader = Leader::default();
    let r = run(&f, 5, &mut |f, round, out| {
        leader.observe(f, round, out);
        match round {
            3 => rewrite::<DkgRound3Msg>(f, 3, out, 1, |m| {
                leader.record(f, m);
                let d = m
                    .dealings
                    .iter_mut()
                    .find(|d| d.recipient == idx(2))
                    .unwrap();
                d.sealed.ciphertext_mut()[0] ^= 1;
                m.encode()
            }),
            4 => leader.send_round4(f, out),
            _ => {}
        }
    });
    assert_eq!(r.error_of(1), Some(Error::OwnMessageOmitted));
    for i in 2..=4 {
        assert_eq!(r.error_of(i), Some(Error::CeremonyAborted), "member {i}");
    }
    assert_eq!(r.verify(&f), Err(Error::CeremonyAborted));
    let r4 = r.r4.as_ref().unwrap();
    let complainant = r4.messages().iter().find(|m| m.member() == idx(2)).unwrap();
    let complaint = complainant.payload().as_ref().unwrap().complaints[0];
    let blame = dkg_verify_abort_blame(
        &f.ceremony,
        &r.aborted(),
        idx(2),
        complaint,
        &f.ceremony_seed(idx(2)),
    );
    assert_eq!(blame, Ok(DkgBlame::Leader(idx(1))));
    assert_eq!(
        dkg_verify_abort_blame(
            &f.ceremony,
            &r.aborted(),
            idx(2),
            complaint,
            &f.ceremony_seed(idx(3))
        ),
        Err(Error::WrongIdentity)
    );
}

#[test]
fn a_false_complaint_also_aborts_and_blames_the_complainant() {
    let f = genesis_fixture(2, 3, 0x56);
    let target = subsets_containing(idx(2), f.ceremony.threshold())
        .into_iter()
        .find(|m| leader_of(*m).unwrap() == idx(1))
        .unwrap();
    let r = run(&f, 6, &mut |f, round, out| {
        if round == 4 {
            rewrite::<DkgRound4Msg>(f, 4, out, 2, |m| {
                m.complaints.push(target);
                m.encode()
            });
        }
    });
    assert_eq!(r.error_of(1), Some(Error::CeremonyAborted));
    assert_eq!(r.error_of(2), Some(Error::OwnMessageOmitted));
    assert_eq!(r.error_of(3), Some(Error::CeremonyAborted));
    let blame = dkg_verify_abort_blame(
        &f.ceremony,
        &r.aborted(),
        idx(2),
        target,
        &f.ceremony_seed(idx(2)),
    );
    assert_eq!(blame, Ok(DkgBlame::Complainant(idx(2))));
    // Member 3 raised no complaint on that subset.
    assert_eq!(
        dkg_verify_abort_blame(
            &f.ceremony,
            &r.aborted(),
            idx(3),
            target,
            &f.ceremony_seed(idx(3))
        ),
        Err(Error::InvalidRound)
    );
}

#[test]
fn out_of_family_complaint_or_audit_report_blames_complainant_not_leader() {
    let f = genesis_fixture(2, 3, 0x5e);
    let bogus = SubsetMask::new(0b111).unwrap();
    // In 2-of-3 the family has 2-element masks only; 0b111 is outside the family
    // even though it contains member 2 and has leader 1.
    let r_abort = run(&f, 13, &mut |f, round, out| {
        if round == 4 {
            rewrite::<DkgRound4Msg>(f, 4, out, 2, |m| {
                m.complaints.push(bogus);
                m.encode()
            });
        }
    });
    assert_eq!(r_abort.verify(&f), Err(Error::CeremonyAborted));
    assert_eq!(
        dkg_verify_abort_blame(
            &f.ceremony,
            &r_abort.aborted(),
            idx(2),
            bogus,
            &f.ceremony_seed(idx(2)),
        ),
        Ok(DkgBlame::Complainant(idx(2)))
    );

    let r_audit = run(&f, 14, &mut |f, round, out| {
        if round == 5 {
            rewrite::<DkgRound5Msg>(f, 5, out, 2, |_| {
                DkgRound5Msg::LatticeMismatch(vec![bogus]).encode()
            });
        }
    });
    assert_eq!(r_audit.verify(&f), Err(Error::CeremonyAborted));
    assert_eq!(
        dkg_verify_audit_blame(
            &f.ceremony,
            &r_audit.transcript(),
            idx(2),
            bogus,
            &f.ceremony_seed(idx(2)),
        ),
        Ok(DkgBlame::Complainant(idx(2)))
    );
}

#[test]
fn a_mismatched_reveal_is_reported_by_a_co_holder() {
    // Leader 1 commits to and reveals a `t_U` unrelated to its dealt seed and
    // re-seals the dealing so the opening still succeeds.
    let f = genesis_fixture(2, 3, 0x57);
    let cd = f.ceremony.digest();
    let target = led_subsets(idx(1), f.ceremony.threshold())[0];
    let fake = pack_t(&zero_vec());
    let mut leader = Leader::default();
    let mut rng = ChaCha20Rng::from_seed([0x57; 32]);
    let r = run(&f, 7, &mut |f, round, out| {
        leader.observe(f, round, out);
        match round {
            3 => rewrite::<DkgRound3Msg>(f, 3, out, 1, |m| {
                leader.record(f, m);
                let seed = leader.seed(f, m, target);
                let h = t_commit(&cd, target, &fake);
                m.t_commits
                    .iter_mut()
                    .find(|(x, _)| *x == target)
                    .unwrap()
                    .1 = h;
                for d in m.dealings.iter_mut().filter(|d| d.mask == target) {
                    let pk = f
                        .ceremony
                        .recipient(d.recipient)
                        .unwrap()
                        .ceremony_xwing_pk
                        .clone();
                    let info = dealing_info(&cd, target, d.recipient);
                    d.sealed = seal(
                        &pk,
                        &info,
                        &dealing_aad(&leader.c_u(target), &h),
                        &seed,
                        &mut rng,
                    )
                    .unwrap();
                }
                leader
                    .reveals
                    .iter_mut()
                    .find(|(x, _)| *x == target)
                    .unwrap()
                    .1 = fake.clone();
                m.encode()
            }),
            4 => leader.send_round4(f, out),
            5 => out.insert(0, f.resign(5, idx(1), &DkgRound5Msg::Ok([0; 32]).encode())),
            _ => {}
        }
    });
    assert_eq!(r.error_of(1), Some(Error::OwnMessageOmitted));
    assert_eq!(r.error_of(2), Some(Error::CeremonyAborted));
    assert_eq!(r.error_of(3), Some(Error::CeremonyAborted));
    let r5 = r.r5.as_ref().unwrap();
    let from2 = r5.messages().iter().find(|m| m.member() == idx(2)).unwrap();
    assert_eq!(
        from2.payload().as_ref().unwrap(),
        &DkgRound5Msg::LatticeMismatch(vec![target])
    );
    assert_eq!(r.verify(&f), Err(Error::CeremonyAborted));
    let blame = |who: u16, mask, seed| {
        dkg_verify_audit_blame(
            &f.ceremony,
            &r.transcript(),
            idx(who),
            mask,
            &f.ceremony_seed(idx(seed)),
        )
    };
    assert_eq!(blame(2, target, 2), Ok(DkgBlame::Leader(idx(1))));
    assert_eq!(blame(2, target, 3), Err(Error::WrongIdentity));
    // Member 1 reported nothing, and member 2 reported no other subset.
    assert_eq!(blame(1, target, 1), Err(Error::InvalidRound));
    let other = subsets_containing(idx(2), f.ceremony.threshold())
        .into_iter()
        .find(|m| *m != target)
        .unwrap();
    assert_eq!(blame(2, other, 2), Err(Error::InvalidRound));
}

#[test]
fn a_false_audit_report_aborts_and_blames_the_reporter() {
    let f = genesis_fixture(2, 3, 0x5d);
    let th = f.ceremony.threshold();
    let held = subsets_containing(idx(2), th);
    let own = led_subsets(idx(2), th)[0];
    let r = run(&f, 12, &mut |f, round, out| {
        if round == 5 {
            rewrite::<DkgRound5Msg>(f, 5, out, 2, |_| {
                DkgRound5Msg::LatticeMismatch(held.clone()).encode()
            });
        }
    });
    assert_eq!(r.verify(&f), Err(Error::CeremonyAborted));
    for mask in held.iter().copied() {
        let expected = if mask == own {
            DkgBlame::Leader(idx(2))
        } else {
            DkgBlame::Complainant(idx(2))
        };
        let blame = dkg_verify_audit_blame(
            &f.ceremony,
            &r.transcript(),
            idx(2),
            mask,
            &f.ceremony_seed(idx(2)),
        );
        assert_eq!(blame, Ok(expected));
    }
}

#[test]
fn verifier_rejects_rounds_from_another_ceremony() {
    let f = genesis_fixture(2, 3, 0x58);
    let r = honest(&f, 8);
    assert!(r.verify(&f).is_ok());
    let other = genesis_fixture(2, 3, 0x59);
    assert_eq!(r.verify(&other), Err(Error::InvalidRound));
}

#[test]
fn messages_roundtrip_and_reject_trailing_bytes() {
    fn check<M: Decode + PartialEq + core::fmt::Debug>(p: &[u8], encode: impl Fn(&M) -> Vec<u8>) {
        let m = M::decode(p).unwrap();
        assert_eq!(encode(&m), p);
        let mut long = p.to_vec();
        long.push(0);
        assert!(M::decode(&long).is_err());
        assert!(M::decode(&p[..p.len() - 1]).is_err());
    }
    let f = genesis_fixture(2, 3, 0x5a);
    let r = honest(&f, 9);
    for (round, (_, msgs)) in r.raw.iter().enumerate() {
        for m in msgs {
            let p = payload(m);
            match round {
                0 => check::<DkgRound1Msg>(p, DkgRound1Msg::encode),
                1 => check::<DkgRound2Msg>(p, DkgRound2Msg::encode),
                2 => check::<DkgRound3Msg>(p, DkgRound3Msg::encode),
                3 => check::<DkgRound4Msg>(p, DkgRound4Msg::encode),
                _ => check::<DkgRound5Msg>(p, DkgRound5Msg::encode),
            }
        }
    }
}

#[test]
fn start_rejects_keys_that_do_not_match_the_recipient() {
    let f = genesis_fixture(2, 3, 0x5c);
    let mut rng = ChaCha20Rng::from_seed([0x5c; 32]);
    let m = &f.members[0];
    let wrong = CeremonyHpkeSecretKey::from_seed(f.members[1].ceremony_xwing_seed);
    assert_eq!(
        dkg_start(&f.ceremony, m.index, &m.key, wrong, &mut rng).err(),
        Some(Error::WrongIdentity)
    );
    let right = CeremonyHpkeSecretKey::from_seed(m.ceremony_xwing_seed);
    assert_eq!(
        dkg_start(&f.ceremony, m.index, &f.members[1].key, right, &mut rng).err(),
        Some(Error::WrongIdentity)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]
    #[test]
    fn any_honest_seed_completes_and_replays(seed in any::<u64>()) {
        let f = genesis_fixture(2, 3, 0x5b);
        let r = honest(&f, seed);
        prop_assert_eq!(r.verify(&f).unwrap(), r.agreed());
    }
}

proptest! {
    #[test]
    fn round_decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = DkgRound1Msg::decode(&bytes);
        let _ = DkgRound2Msg::decode(&bytes);
        let _ = DkgRound3Msg::decode(&bytes);
        let _ = DkgRound4Msg::decode(&bytes);
        let _ = DkgRound5Msg::decode(&bytes);
    }
}
