//! Relay harness for the two-phase blind envelope migration.

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::*;
use crate::ceremony::tests::signers;
use crate::cert::tests::{dealt_generation, sign_cert, successor_body};
use crate::cert::{succession_preimage, verify_successor, SUCCESSION_CONTEXT};
use crate::derive::tests::respond;
use crate::derive::{combine, issue_share, UnwrapRequest};
use crate::escrow::tests::{bind, cohort, record_id, session_id, Cohort};
use crate::escrow::{wrap_key, DataKey, ESCROW_ATTEST_CONTEXT};
use crate::ids::Threshold;
use crate::mldsa_thresh::tests::{assert_fips204_valid, sign_with_retries, Dealt};
use crate::subsets::active_sets;

/// Package a cohort for threshold signing.
pub(crate) fn dealt(c: &Cohort) -> Dealt {
    Dealt {
        cohort: c.cert.signing_cohort().unwrap(),
        shares: c
            .shares
            .iter()
            .map(|s| s.signing_share().unwrap())
            .collect(),
        keys: c.keys.clone(),
    }
}

/// Certify a dealt successor of `prev`, signed by the retiring quorum unless re-keyed.
pub(crate) fn successor(prev: &Cohort, t: u16, n: u16, tag: u8, rekey: bool) -> Cohort {
    let s = signers();
    let g = dealt_generation(Threshold::new(t, n).unwrap(), tag);
    let body = successor_body(&prev.cert, &g, rekey);
    let prev_sig = (!rekey).then(|| {
        let pre = succession_preimage(&prev.cert.digest(), &body.digest());
        let active = active_sets(prev.cert.key_context().threshold())[0];
        let mut rng = ChaCha20Rng::from_seed([tag; 32]);
        let (sig, _) = sign_with_retries(&dealt(prev), active, &pre, SUCCESSION_CONTEXT, &mut rng);
        assert_fips204_valid(
            prev.cert.quorum_verifying_key(),
            &pre,
            SUCCESSION_CONTEXT,
            &sig,
        );
        sig
    });
    let signed = sign_cert(&s, body, prev_sig);
    let cert = verify_successor(&prev.cert, &signed, &s).unwrap();
    let (shares, keys) = bind(&cert, g);
    Cohort { cert, shares, keys }
}

pub(crate) fn deal_all(
    old: &Cohort,
    next: &VerifiedCertificate,
    id: &KeyIdentity,
    ct: &EscrowedCiphertext,
    dealers: &[u16],
    rng: &mut ChaCha20Rng,
) -> Vec<ReshareDealing> {
    dealers
        .iter()
        .map(|&i| {
            let p = usize::from(i - 1);
            reshare_escrow_deal(&old.cert, next, &old.shares[p], &old.keys[p], id, ct, rng).unwrap()
        })
        .collect()
}

/// Run Phase B with the `online` new members and attest with them.
pub(crate) fn phase_b(
    old: &Cohort,
    next: &Cohort,
    id: &KeyIdentity,
    old_header: &EscrowHeaderBody,
    dealings: &[ReshareDealing],
    online: SubsetMask,
    rng: &mut ChaCha20Rng,
) -> Result<EscrowedCiphertext, Error> {
    let mut commits = Vec::new();
    let mut states = Vec::new();
    for j in online.members() {
        let p = usize::from(j.get() - 1);
        let (m, st) = reshare_escrow_commit(
            &old.cert,
            &next.cert,
            &next.shares[p],
            &next.keys[p],
            id,
            old_header,
            dealings,
        )?;
        assert_eq!(ReshareCommitMsg::decode(&m.encode()).unwrap(), m);
        commits.push(m);
        states.push((p, st));
    }
    let header = reshare_escrow_header(&next.cert, old_header, online, &commits)?;
    let mut msgs = Vec::new();
    for (p, st) in &states {
        let m = reshare_escrow_slots(&next.cert, st, &next.keys[*p], id, &header)?;
        assert_eq!(ReshareSlotsMsg::decode(&m.encode()).unwrap(), m);
        msgs.push(m);
    }
    let slots = reshare_escrow_assemble(&next.cert, &header, &msgs)?;
    let pre = reshare_attestation_preimage(&header, &slots);
    let (sig, _) = sign_with_retries(&dealt(next), online, &pre, ESCROW_ATTEST_CONTEXT, rng);
    assert_fips204_valid(
        next.cert.quorum_verifying_key(),
        &pre,
        ESCROW_ATTEST_CONTEXT,
        &sig,
    );
    reshare_escrow_finish(&next.cert, header, slots, sig)
}

pub(crate) fn quorum(c: &Cohort) -> u16 {
    let th = c.cert.key_context().threshold();
    th.t() + th.faults()
}

/// Migrate `ct` with every retiring member dealing and the first `t'` new members online.
pub(crate) fn migrate(
    old: &Cohort,
    next: &Cohort,
    id: &KeyIdentity,
    ct: &EscrowedCiphertext,
    rng: &mut ChaCha20Rng,
) -> EscrowedCiphertext {
    let n = old.cert.key_context().threshold().n();
    let dealers: Vec<u16> = (1..=n).collect();
    let dealings = deal_all(old, &next.cert, id, ct, &dealers, rng);
    for d in &dealings {
        assert_eq!(ReshareDealing::decode(&d.encode()).unwrap(), *d);
    }
    let online = active_sets(next.cert.key_context().threshold())[0];
    phase_b(old, next, id, ct.header_body(), &dealings, online, rng).unwrap()
}

/// Unwrap through the interactive path with the members of `active`.
pub(crate) fn unwrap_with(
    c: &Cohort,
    id: &KeyIdentity,
    ct: &EscrowedCiphertext,
    active: SubsetMask,
    rng: &mut ChaCha20Rng,
) -> DataKey {
    let (req, keys) = UnwrapRequest::new(&c.cert, id.clone(), ct.clone(), rng).unwrap();
    let members: Vec<u16> = active.members().map(|m| m.get()).collect();
    let shares = respond(c, &req, &members, rng);
    combine(&c.cert, &req, &keys, &shares).unwrap()
}

#[test]
fn blind_reshare_reaches_offline_members_and_retires_old_shares() {
    let mut rng = ChaCha20Rng::from_seed([0xa0; 32]);
    let c0 = cohort(2, 3, 0xa0);
    let c1 = successor(&c0, 3, 4, 0xa1, false);
    let c2 = successor(&c1, 2, 3, 0xa2, false);
    for id in [record_id(&c0.cert, 20), session_id(&c0.cert)] {
        let key = DataKey::generate(&mut rng);
        let ct0 = wrap_key(&c0.cert, &id, &key, &mut rng).unwrap();
        let ct1 = migrate(&c0, &c1, &id, &ct0, &mut rng);
        assert_eq!(ct1.header_body().mode(), EscrowMode::QuorumReshared);
        assert_eq!(EscrowedCiphertext::decode(&ct1.encode()).unwrap(), ct1);
        // Member 4 was offline during Phase B; it unwraps with its slots.
        for active in active_sets(c1.cert.key_context().threshold()) {
            assert_eq!(unwrap_with(&c1, &id, &ct1, active, &mut rng), key);
        }
        // Retired cohort and old envelope are refused under the successor.
        assert_eq!(
            UnwrapRequest::new(&c1.cert, id.clone(), ct0.clone(), &mut rng).err(),
            Some(Error::ContextMismatch)
        );
        let (req, _) = UnwrapRequest::new(&c1.cert, id.clone(), ct1.clone(), &mut rng).unwrap();
        let auth = crate::derive::tests::authorize(&req);
        assert_eq!(
            issue_share(&auth, &c1.cert, &c0.shares[0], &c0.keys[0], &mut rng).err(),
            Some(Error::ContextMismatch)
        );
        // A reshared envelope migrates again.
        let ct2 = migrate(&c1, &c2, &id, &ct1, &mut rng);
        let active = active_sets(c2.cert.key_context().threshold())[2];
        assert_eq!(unwrap_with(&c2, &id, &ct2, active, &mut rng), key);
    }
}

#[test]
fn dealing_checks_catch_conflicts_quorum_and_altered_messages() {
    let mut rng = ChaCha20Rng::from_seed([0xa3; 32]);
    let c0 = cohort(2, 3, 0xa3);
    let c1 = successor(&c0, 2, 3, 0xa4, false);
    let id = record_id(&c0.cert, 21);
    let ct = wrap_key(&c0.cert, &id, &DataKey::generate(&mut rng), &mut rng).unwrap();
    let h = ct.header_body();
    let all = deal_all(&c0, &c1.cert, &id, &ct, &[1, 2, 3], &mut rng);
    assert_eq!(quorum(&c0), 3);
    reshare_verify_dealings(&c0.cert, &c1.cert, h, &all).unwrap();

    // A single corrupt dealer is caught by an honest co-dealer.
    let mut bad = all.clone();
    bad[1].entries[0].commit[0] ^= 1;
    bad[1].signature = c0.keys[1]
        .sign(
            RESHARE_DEAL_CONTEXT,
            &crate::dst::tagged_hash(RESHARE_DEAL_CONTEXT, &bad[1].body()),
        )
        .unwrap();
    assert_eq!(
        reshare_verify_dealings(&c0.cert, &c1.cert, h, &bad).err(),
        Some(Error::SubsetConflict)
    );
    let mut altered = all.clone();
    altered[2].signature[0] ^= 1;
    assert_eq!(
        reshare_verify_dealings(&c0.cert, &c1.cert, h, &altered).err(),
        Some(Error::InvalidSignature)
    );
    assert_eq!(
        reshare_verify_dealings(&c0.cert, &c1.cert, h, &all[..2]).err(),
        Some(Error::InsufficientQualified)
    );
    let dup = vec![all[0].clone(), all[0].clone(), all[1].clone()];
    assert_eq!(
        reshare_verify_dealings(&c0.cert, &c1.cert, h, &dup).err(),
        Some(Error::InvalidCeremony)
    );
    let mut b = all[0].encode();
    b.push(0);
    assert!(ReshareDealing::decode(&b).is_err());

    // A re-keyed successor does not take part in blind migration.
    let rk = successor(&c0, 2, 3, 0xa5, true);
    assert_eq!(
        reshare_escrow_deal(
            &c0.cert,
            &rk.cert,
            &c0.shares[0],
            &c0.keys[0],
            &id,
            &ct,
            &mut rng
        )
        .err(),
        Some(Error::ContextMismatch)
    );
    assert_eq!(
        UnwrapRequest::new(&rk.cert, id.clone(), ct.clone(), &mut rng).err(),
        Some(Error::ContextMismatch)
    );
}

#[test]
fn phase_b_rejects_conflicting_slots_and_commitments() {
    let mut rng = ChaCha20Rng::from_seed([0xa6; 32]);
    let c0 = cohort(2, 3, 0xa6);
    let c1 = successor(&c0, 2, 3, 0xa7, false);
    let id = session_id(&c0.cert);
    let ct = wrap_key(&c0.cert, &id, &DataKey::generate(&mut rng), &mut rng).unwrap();
    let dealings = deal_all(&c0, &c1.cert, &id, &ct, &[1, 2, 3], &mut rng);
    let h = ct.header_body();
    let mut commits = Vec::new();
    let mut states = Vec::new();
    for p in 0..3 {
        let (m, st) = reshare_escrow_commit(
            &c0.cert,
            &c1.cert,
            &c1.shares[p],
            &c1.keys[p],
            &id,
            h,
            &dealings,
        )
        .unwrap();
        commits.push(m);
        states.push(st);
    }
    let online = SubsetMask::new(0b111).unwrap();
    let header = reshare_escrow_header(&c1.cert, h, online, &commits).unwrap();
    let mut bad = commits.clone();
    bad[0].commits[0].1[0] ^= 1;
    bad[0].signature = c1.keys[0]
        .sign(
            RESHARE_COMMIT_CONTEXT,
            &crate::dst::tagged_hash(RESHARE_COMMIT_CONTEXT, &bad[0].body()),
        )
        .unwrap();
    assert_eq!(
        reshare_escrow_header(&c1.cert, h, online, &bad).err(),
        Some(Error::SubsetConflict)
    );
    // The conflicting subset lists each value with the members behind it.
    let support = reshare_commit_support(&c1.cert, h, online, &bad).unwrap();
    let conflict: Vec<_> = support.iter().filter(|s| s.values.len() > 1).collect();
    assert_eq!(conflict.len(), 1);
    assert_eq!(conflict[0].mask, bad[0].commits[0].0);
    let supporters: Vec<Vec<u16>> = conflict[0]
        .values
        .iter()
        .map(|(_, who)| who.iter().map(|m| m.get()).collect())
        .collect();
    assert_eq!(supporters, vec![vec![1], vec![2]]);
    // Every online member reports once: none missing, none extra, none twice.
    for (mask, msgs, error) in [
        (0b111, &commits[..2], Error::InsufficientRecovery),
        (0b001, &commits[..1], Error::InsufficientRecovery),
        (0b011, &commits[..], Error::InvalidCeremony),
        (
            0b011,
            &[commits[0].clone(), commits[1].clone(), commits[1].clone()][..],
            Error::InvalidCeremony,
        ),
        (0b1011, &commits[..], Error::InvalidIndex),
    ] {
        let online = SubsetMask::new(mask).unwrap();
        assert_eq!(
            reshare_escrow_header(&c1.cert, h, online, msgs).err(),
            Some(error),
            "{mask:#b}"
        );
    }
    let two = SubsetMask::new(0b011).unwrap();
    assert_eq!(
        reshare_escrow_header(&c1.cert, h, two, &commits[..2]).unwrap(),
        header
    );
    let mut msgs: Vec<ReshareSlotsMsg> = states
        .iter()
        .enumerate()
        .map(|(p, st)| reshare_escrow_slots(&c1.cert, st, &c1.keys[p], &id, &header).unwrap())
        .collect();
    reshare_escrow_assemble(&c1.cert, &header, &msgs).unwrap();
    msgs[1].slots[0].2 = msgs[2].slots[0].2.clone();
    msgs[1].signature = c1.keys[1]
        .sign(
            RESHARE_SLOTS_CONTEXT,
            &crate::dst::tagged_hash(RESHARE_SLOTS_CONTEXT, &msgs[1].body()),
        )
        .unwrap();
    assert!(matches!(
        reshare_escrow_assemble(&c1.cert, &header, &msgs),
        Err(Error::SubsetConflict | Error::InvalidCeremony)
    ));
    // A wrong quorum signature is refused.
    let slots = reshare_escrow_assemble(&c1.cert, &header, &msgs[..1]);
    assert!(slots.is_err());
    // Duplicate slot messages or Direct headers are refused in Phase B.
    assert_eq!(
        reshare_escrow_assemble(&c1.cert, &header, &[msgs[0].clone(), msgs[0].clone()]),
        Err(Error::InvalidCeremony)
    );
    assert_eq!(
        reshare_escrow_assemble(
            &c1.cert,
            &header,
            &[
                msgs[0].clone(),
                msgs[1].clone(),
                msgs[2].clone(),
                msgs[0].clone()
            ]
        ),
        Err(Error::InvalidCeremony)
    );
    let direct_c1 = wrap_key(&c1.cert, &id, &DataKey::generate(&mut rng), &mut rng).unwrap();
    assert_eq!(
        reshare_escrow_assemble(&c1.cert, direct_c1.header_body(), &msgs),
        Err(Error::ContextMismatch)
    );
    assert_eq!(
        reshare_escrow_slots(
            &c1.cert,
            &states[0],
            &c1.keys[0],
            &id,
            direct_c1.header_body(),
        ),
        Err(Error::ContextMismatch)
    );
    // reshare_commit_support requires direct predecessor digest and epoch + 1.
    let c2 = successor(&c1, 2, 3, 0xa8, false);
    assert_eq!(
        reshare_commit_support(&c2.cert, h, online, &commits),
        Err(Error::ContextMismatch)
    );
}
