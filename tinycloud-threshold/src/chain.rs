//! Eight generations of real ceremonies, carrying escrowed keys forward.
//!
//! `genesis 2-of-3 -> reshare 3-of-4 -> reshare 2-of-3 -> refresh ->
//! re-key 3-of-4 -> reshare 2-of-3 -> re-key 2-of-3 -> reshare 3-of-4`.
//! Every quorum signature and a member signature per generation are checked
//! by three independent FIPS 204 verifiers.

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use crate::ceremony::tests::signers;
use crate::ceremony::CeremonyKind;
use crate::cert::KeyShare;
use crate::derive::tests::{authorize, respond};
use crate::derive::{combine, issue_share, UnwrapRequest, UNWRAP_SHARE_CONTEXT};
use crate::dkg::relay::{certify, genesis_fixture, honest, successor_fixture, Fixture};
use crate::error::Error;
use crate::escrow::tests::{record_id, session_id, Cohort};
use crate::escrow::{wrap_key, DataKey, EscrowedCiphertext};
use crate::identity::KeyIdentity;
use crate::mldsa_thresh::tests::{assert_fips204_valid, sign_with_retries};
use crate::reshare::relay::{dealt, migrate, unwrap_with};
use crate::reshare::reshare_escrow_deal;
use crate::subsets::active_sets;

pub(crate) const STEPS: [(CeremonyKind, u16, u16); 7] = [
    (CeremonyKind::Reshare, 3, 4),
    (CeremonyKind::Reshare, 2, 3),
    (CeremonyKind::Refresh, 2, 3),
    (CeremonyKind::Rekey, 3, 4),
    (CeremonyKind::Reshare, 2, 3),
    (CeremonyKind::Rekey, 2, 3),
    (CeremonyKind::Reshare, 3, 4),
];

pub(crate) fn generation(f: &Fixture, seed: u64, previous: Option<&Cohort>) -> Cohort {
    let run = honest(f, seed);
    let d = previous.map(dealt);
    let cert = certify(f, &run, d.as_ref());
    let shares = run
        .outcomes
        .into_iter()
        .map(|o| KeyShare::bind(o.unwrap().1, &cert).unwrap())
        .collect();
    let keys = f.members.iter().map(|m| m.key.clone()).collect();
    Cohort { cert, shares, keys }
}

/// Unwrap with one quorum and check a member's response signature three ways.
fn check_envelope(
    c: &Cohort,
    id: &KeyIdentity,
    ct: &EscrowedCiphertext,
    key: &DataKey,
    pick: usize,
    rng: &mut ChaCha20Rng,
) {
    let sets = active_sets(c.cert.key_context().threshold());
    let active = sets[pick % sets.len()];
    let (req, keys) = UnwrapRequest::new(&c.cert, id.clone(), ct.clone(), rng).unwrap();
    let members: Vec<u16> = active.members().map(|m| m.get()).collect();
    let shares = respond(c, &req, &members, rng);
    let s = &shares[0];
    let vk = c.cert.member(s.index()).unwrap().mldsa65_vk.as_bytes();
    assert_fips204_valid(
        vk,
        &s.signed_message(&c.cert),
        UNWRAP_SHARE_CONTEXT,
        &s.signature,
    );
    assert_eq!(combine(&c.cert, &req, &keys, &shares).unwrap(), *key);
}

#[test]
fn eight_generation_chain() {
    let mut rng = ChaCha20Rng::from_seed([0xc0; 32]);
    let f0 = genesis_fixture(2, 3, 0xc0);
    let mut cur = generation(&f0, 0xc0, None);
    let record = record_id(&cur.cert, 0xc0);
    let record_key = DataKey::generate(&mut rng);
    let mut record_ct = wrap_key(&cur.cert, &record, &record_key, &mut rng).unwrap();
    let mut session = session_id(&cur.cert);
    let mut session_key = DataKey::generate(&mut rng);
    let mut session_ct = wrap_key(&cur.cert, &session, &session_key, &mut rng).unwrap();
    let mut certs = vec![cur.cert.digest()];

    for (g, (kind, t, n)) in STEPS.iter().enumerate() {
        let tag = 0xc1 + u8::try_from(g).unwrap();
        let f = successor_fixture(signers(), cur.cert.clone(), *kind, *t, *n, tag);
        let next = generation(&f, u64::from(tag), Some(&cur));
        let (pc, nc) = (cur.cert.key_context(), next.cert.key_context());
        assert_eq!(nc.epoch().get(), pc.epoch().get() + 1);
        if *kind == CeremonyKind::Rekey {
            assert_eq!(nc.rekey().get(), pc.rekey().get() + 1);
            // Envelopes under the old escrow root do not migrate or open.
            assert_eq!(
                reshare_escrow_deal(
                    &cur.cert,
                    &next.cert,
                    &cur.shares[0],
                    &cur.keys[0],
                    &record,
                    &record_ct,
                    &mut rng
                )
                .err(),
                Some(Error::ContextMismatch)
            );
            assert_eq!(
                UnwrapRequest::new(&next.cert, record.clone(), record_ct.clone(), &mut rng).err(),
                Some(Error::ContextMismatch)
            );
            // Authorized recovery through the outgoing quorum, then a fresh wrap.
            let active = active_sets(pc.threshold())[0];
            let k = unwrap_with(&cur, &record, &record_ct, active, &mut rng);
            assert_eq!(k, record_key);
            record_ct = wrap_key(&next.cert, &record, &record_key, &mut rng).unwrap();
            let k = unwrap_with(&cur, &session, &session_ct, active, &mut rng);
            assert_eq!(k, session_key);
            session = session_id(&next.cert);
            session_key = DataKey::generate(&mut rng);
            session_ct = wrap_key(&next.cert, &session, &session_key, &mut rng).unwrap();
        } else {
            assert_eq!(nc.rekey(), pc.rekey());
            let sig = next
                .cert
                .signed()
                .previous_quorum_signature
                .as_ref()
                .unwrap();
            let pre = crate::cert::succession_preimage(&cur.cert.digest(), &next.cert.digest());
            assert_fips204_valid(
                cur.cert.quorum_verifying_key(),
                &pre,
                crate::cert::SUCCESSION_CONTEXT,
                sig,
            );
            record_ct = migrate(&cur, &next, &record, &record_ct, &mut rng);
            session_ct = migrate(&cur, &next, &session, &session_ct, &mut rng);
        }
        // Retired shares are refused under the successor.
        let (req, _) =
            UnwrapRequest::new(&next.cert, record.clone(), record_ct.clone(), &mut rng).unwrap();
        assert_eq!(
            issue_share(
                &authorize(&req),
                &next.cert,
                &cur.shares[0],
                &cur.keys[0],
                &mut rng
            )
            .err(),
            Some(Error::ContextMismatch)
        );
        check_envelope(&next, &record, &record_ct, &record_key, g, &mut rng);
        check_envelope(&next, &session, &session_ct, &session_key, g + 1, &mut rng);

        let sets = active_sets(nc.threshold());
        let msg = [b"chain-generation-".as_slice(), &[tag]].concat();
        let (sig, _) = sign_with_retries(&dealt(&next), sets[g % sets.len()], &msg, b"", &mut rng);
        assert_fips204_valid(next.cert.quorum_verifying_key(), &msg, b"", &sig);
        certs.push(next.cert.digest());
        cur = next;
    }
    assert_eq!(certs.len(), 8);
    assert_eq!(cur.cert.key_context().epoch().get(), 7);
    assert_eq!(cur.cert.key_context().rekey().get(), 2);
}
