//! Share store persistence, activation signing and retirement.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rand_chacha::rand_core::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

use super::*;
use crate::ceremony::tests::{anchor, owner, signers, statement, Signers, TestMember};
use crate::ceremony::CeremonyKind;
use crate::dkg::relay::{certify, genesis_fixture, honest, Fixture, Run};
use crate::escrow::tests::{record_id, Cohort};
use crate::escrow::{wrap_key, DataKey};
use crate::ids::Threshold;
use crate::mldsa_thresh::tests::{assert_fips204_valid, sign_with_retries};
use crate::mldsa_thresh::{combine_signature, MemberSigningKey, SignedSignEnvelope};
use crate::reshare::relay::{dealt, phase_b, unwrap_with};
use crate::reshare::reshare_escrow_deal;
use crate::subsets::active_sets;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tc-threshold-store-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path, node: &Did) -> Result<ShareStore, StoreError> {
    ShareStore::open(dir, &anchor().network, anchor(), node.clone(), &signers())
}

fn net_dir(dir: &Path) -> PathBuf {
    store_dir(dir, &anchor().network)
}

fn share_file(dir: &Path, digest: &CertDigest) -> PathBuf {
    share_path(&net_dir(dir), digest)
}

/// A successor ceremony for the same nodes under a fresh ceremony id.
fn successor(s: Signers, current: &VerifiedCertificate, nodes: &[TestMember], tag: u8) -> Fixture {
    let ctx = current.key_context();
    let th = ctx.threshold();
    let body = statement(
        CeremonyKind::Reshare,
        tag,
        Some(current.digest()),
        th,
        ctx.rekey().get(),
        ctx.epoch().get() + 1,
        nodes,
    );
    let signed = s.statement(&owner(), body.encode(), &body.signing_preimage());
    let ceremony = AuthorizedCeremony::verify_for(current, &signed, &s).unwrap();
    Fixture {
        signers: s,
        ceremony,
        members: nodes.to_vec(),
        current: Some(current.clone()),
    }
}

/// Accept, install, receipt and mark every member's candidate.
fn install(
    stores: &[ShareStore],
    f: &Fixture,
    run: Run,
    cert: &VerifiedCertificate,
) -> Vec<ReadinessReceipt> {
    let mut receipts = Vec::new();
    for ((store, m), outcome) in stores.iter().zip(&f.members).zip(run.outcomes) {
        assert_eq!(
            store.accept_ceremony(&f.ceremony).unwrap(),
            AcceptOutcome::Fresh
        );
        assert_eq!(
            store.accept_ceremony(&f.ceremony).unwrap(),
            AcceptOutcome::Replay
        );
        let (_, candidate) = outcome.unwrap();
        let digest = store
            .install_candidate(cert.signed(), candidate, &f.ceremony, &signers())
            .unwrap();
        assert_eq!(digest, cert.digest());
        assert_eq!(store.pending_candidate(), Some((digest, m.index)));
        // Signing waits for the durable receipt record.
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        let active = active_sets(cert.key_context().threshold())[0];
        assert!(matches!(
            store.activation_sign_round1(SignSessionId::new([1; 32]), active, &mut rng),
            Err(StoreError::NoCandidate)
        ));
        receipts.push(ReadinessReceipt::sign(cert.body(), m.index, &m.key).unwrap());
        store.mark_receipt_sent().unwrap();
    }
    receipts
}

/// Run the three activation rounds through the stores until one signature combines.
fn activate(
    stores: &[ShareStore],
    keys: &[MemberSigningKey],
    cert: &VerifiedCertificate,
    receipts: &[ReadinessReceipt],
    rng: &mut ChaCha20Rng,
) -> ActivationProof {
    let cohort = cert.signing_cohort().unwrap();
    let th = cert.key_context().threshold();
    let active = active_sets(th)[active_sets(th).len() - 1];
    let who: Vec<usize> = active.members().map(|m| usize::from(m.get() - 1)).collect();
    let preimage = activation_preimage(cert.body(), receipts).unwrap();
    for _ in 0..40 {
        let mut sid = [0u8; 32];
        rng.fill_bytes(&mut sid);
        let session = SignSessionId::new(sid);
        let mut st1 = Vec::new();
        let mut env = Vec::new();
        for &p in &who {
            let (m, s) = stores[p]
                .activation_sign_round1(session, active, rng)
                .unwrap();
            env.push(SignedSignEnvelope::sign(&keys[p], &cohort, idx(p), &m).unwrap());
            st1.push(s);
        }
        let r1 = AuthenticatedSignRound::verify(&cohort, &session, active, &env).unwrap();
        let mut st2 = Vec::new();
        let mut env = Vec::new();
        for (&p, s) in who.iter().zip(st1) {
            let (m, s) = stores[p]
                .activation_sign_round2(s, receipts, ReadyQuorum::AllHolders, &r1)
                .unwrap();
            env.push(SignedSignEnvelope::sign(&keys[p], &cohort, idx(p), &m).unwrap());
            st2.push(s);
        }
        let r2 = AuthenticatedSignRound::verify(&cohort, &session, active, &env).unwrap();
        let mut env = Vec::new();
        for (&p, s) in who.iter().zip(st2) {
            let m = stores[p].activation_sign_round3(s, &r1, &r2).unwrap();
            env.push(SignedSignEnvelope::sign(&keys[p], &cohort, idx(p), &m).unwrap());
        }
        let r3 = AuthenticatedSignRound::verify(&cohort, &session, active, &env).unwrap();
        match combine_signature(&cohort, &preimage, ACTIVATION_CONTEXT, &r2, &r3) {
            Ok(sig) => {
                assert_fips204_valid(
                    cert.quorum_verifying_key(),
                    &preimage,
                    ACTIVATION_CONTEXT,
                    &sig,
                );
                return ActivationProof {
                    owner_activation: signers().statement(&owner(), preimage.to_vec(), &preimage),
                    receipts: receipts.to_vec(),
                    ready_quorum: ReadyQuorum::AllHolders,
                    quorum_activation_signature: sig,
                };
            }
            Err(Error::RejectionRetryNeeded) => continue,
            Err(e) => panic!("combine failed: {e:?}"),
        }
    }
    panic!("no activation signature after 40 sessions");
}

fn idx(p: usize) -> MemberIndex {
    MemberIndex::new(u16::try_from(p + 1).unwrap()).unwrap()
}

fn cohort_of(
    stores: &[ShareStore],
    cert: &VerifiedCertificate,
    keys: &[MemberSigningKey],
) -> Cohort {
    Cohort {
        cert: cert.clone(),
        shares: stores
            .iter()
            .map(|s| s.current_share().unwrap().unwrap())
            .collect(),
        keys: keys.to_vec(),
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn activation_signing_phase_a_activation_phase_b_and_freeze() {
    let mut rng = ChaCha20Rng::from_seed([0x50; 32]);
    let f0 = genesis_fixture(2, 3, 0x50);
    let nodes = f0.members.clone();
    let keys: Vec<MemberSigningKey> = nodes.iter().map(|m| m.key.clone()).collect();
    let dirs: Vec<TempDir> = nodes.iter().map(|_| TempDir::new()).collect();
    let mut stores: Vec<ShareStore> = dirs
        .iter()
        .zip(&nodes)
        .map(|(d, m)| open(&d.0, &m.node).unwrap())
        .collect();
    assert!(matches!(
        open(&dirs[0].0, &nodes[0].node),
        Err(StoreError::Busy)
    ));

    // Genesis: install, never export the candidate, activate through the stores.
    let run = honest(&f0, 0x50);
    let g0 = certify(&f0, &run, None);
    let receipts = install(&stores, &f0, run, &g0);
    for s in &stores {
        assert!(s.current_share().unwrap().is_none());
        assert!(s.pinned().is_none());
    }

    // Round 2 refuses receipts that do not verify or do not meet the quorum.
    {
        let cohort = g0.signing_cohort().unwrap();
        let active = active_sets(g0.key_context().threshold())[0];
        let session = SignSessionId::new([7; 32]);
        let mut st = Vec::new();
        let mut env = Vec::new();
        for m in active.members() {
            let p = usize::from(m.get() - 1);
            let (msg, s) = stores[p]
                .activation_sign_round1(session, active, &mut rng)
                .unwrap();
            env.push(SignedSignEnvelope::sign(&keys[p], &cohort, m, &msg).unwrap());
            st.push(s);
        }
        let r1 = AuthenticatedSignRound::verify(&cohort, &session, active, &env).unwrap();
        let mut forged = receipts.clone();
        forged[1].signature[0] ^= 1;
        let mut st = st.into_iter();
        assert!(matches!(
            stores[0].activation_sign_round2(
                st.next().unwrap(),
                &forged,
                ReadyQuorum::AllHolders,
                &r1
            ),
            Err(StoreError::Crypto(Error::InvalidReadiness))
        ));
        assert!(matches!(
            stores[1].activation_sign_round2(
                st.next().unwrap(),
                &receipts[..2],
                ReadyQuorum::AllHolders,
                &r1
            ),
            Err(StoreError::Crypto(Error::NotEnoughReady))
        ));
    }

    // Activation states are bound to their store and to the activation
    // message: a state moved to another store, or a Round 2 state built
    // over any other message or context, is refused.
    {
        let cohort = g0.signing_cohort().unwrap();
        let active = active_sets(g0.key_context().threshold())[0];
        let session = SignSessionId::new([8; 32]);
        let preimage = activation_preimage(g0.body(), &receipts).unwrap();
        let mut st = Vec::new();
        let mut env = Vec::new();
        for m in active.members() {
            let p = usize::from(m.get() - 1);
            let (msg, s) = stores[p]
                .activation_sign_round1(session, active, &mut rng)
                .unwrap();
            env.push(SignedSignEnvelope::sign(&keys[p], &cohort, m, &msg).unwrap());
            st.push((p, s));
        }
        let r1 = AuthenticatedSignRound::verify(&cohort, &session, active, &env).unwrap();
        let mut st = st.into_iter();
        let (p0, s0) = st.next().unwrap();
        let (p1, s1) = st.next().unwrap();
        // Another store's Round 1 state.
        assert!(matches!(
            stores[p1].activation_sign_round2(s0, &receipts, ReadyQuorum::AllHolders, &r1),
            Err(StoreError::ActivationState)
        ));
        // A Round 2 state over another message, presented as this store's.
        let (_, raw) = sign_round2(s1.inner, &cohort, b"other message", b"other-ctx", &r1).unwrap();
        let spliced = ActivationRound2State {
            store: stores[p1].tag,
            candidate: g0.digest(),
            preimage,
            inner: raw,
        };
        let session2 = SignSessionId::new([9; 32]);
        let (msg, s) = stores[p0]
            .activation_sign_round1(session2, active, &mut rng)
            .unwrap();
        let (msg1, s1b) = stores[p1]
            .activation_sign_round1(session2, active, &mut rng)
            .unwrap();
        let env = vec![
            SignedSignEnvelope::sign(&keys[p0], &cohort, idx(p0), &msg).unwrap(),
            SignedSignEnvelope::sign(&keys[p1], &cohort, idx(p1), &msg1).unwrap(),
        ];
        let r1b = AuthenticatedSignRound::verify(&cohort, &session2, active, &env).unwrap();
        let (m0, a0) = stores[p0]
            .activation_sign_round2(s, &receipts, ReadyQuorum::AllHolders, &r1b)
            .unwrap();
        let (m1, a1) = stores[p1]
            .activation_sign_round2(s1b, &receipts, ReadyQuorum::AllHolders, &r1b)
            .unwrap();
        let env = vec![
            SignedSignEnvelope::sign(&keys[p0], &cohort, idx(p0), &m0).unwrap(),
            SignedSignEnvelope::sign(&keys[p1], &cohort, idx(p1), &m1).unwrap(),
        ];
        let r2b = AuthenticatedSignRound::verify(&cohort, &session2, active, &env).unwrap();
        assert!(matches!(
            stores[p1].activation_sign_round3(spliced, &r1b, &r2b),
            Err(StoreError::ActivationState)
        ));
        // A Round 2 state taken to another store.
        assert!(matches!(
            stores[p1].activation_sign_round3(a0, &r1b, &r2b),
            Err(StoreError::ActivationState)
        ));
        drop(a1);
    }

    // A candidate whose certificate member is another node is refused.
    {
        let stray = TempDir::new();
        let store = open(&stray.0, &nodes[1].node).unwrap();
        assert_eq!(
            store.accept_ceremony(&f0.ceremony).unwrap(),
            AcceptOutcome::Fresh
        );
        let (_, other) = honest(&f0, 0x50).outcomes.remove(0).unwrap();
        assert!(matches!(
            store.install_candidate(g0.signed(), other, &f0.ceremony, &signers()),
            Err(StoreError::Crypto(Error::WrongIdentity))
        ));
        assert!(store.pending_candidate().is_none());
    }

    // A crash that loses a receipted share is refused, never guessed past.
    let net2 = net_dir(&dirs[2].0);
    let backup = TempDir::new();
    drop(stores.pop());
    copy_dir(&net2, &backup.0);
    fs::remove_file(share_file(&dirs[2].0, &g0.digest())).unwrap();
    assert!(matches!(
        open(&dirs[2].0, &nodes[2].node),
        Err(StoreError::Corrupt)
    ));
    fs::remove_dir_all(&net2).unwrap();
    copy_dir(&backup.0, &net2);
    let reopened = open(&dirs[2].0, &nodes[2].node).unwrap();
    assert_eq!(reopened.pending_candidate(), Some((g0.digest(), idx(2))));
    stores.push(reopened);

    let proof0 = activate(&stores, &keys, &g0, &receipts, &mut rng);
    for s in &stores {
        s.record_activation(g0.signed(), &proof0, &signers())
            .unwrap();
        s.record_activation(g0.signed(), &proof0, &signers())
            .unwrap();
        assert_eq!(s.pinned().unwrap().digest(), g0.digest());
        assert!(s.pending_candidate().is_none());
    }
    let old = cohort_of(&stores, &g0, &keys);

    // An escrowed data key under generation 0.
    let id = record_id(&g0, 0x50);
    let data_key = DataKey::generate(&mut rng);
    let ct = wrap_key(&g0, &id, &data_key, &mut rng).unwrap();

    // Generation 1: same nodes, fresh ceremony, installed as candidates.
    let f1 = successor(signers(), &g0, &nodes, 0x51);
    let run = honest(&f1, 0x51);
    let g1 = certify(&f1, &run, Some(&dealt(&old)));
    let receipts1 = install(&stores, &f1, run, &g1);
    for s in &stores {
        // The pinned share stays the only exportable one.
        assert_eq!(
            *s.current_share().unwrap().unwrap().context().certificate(),
            g0.digest()
        );
    }

    // Phase A: generation-0 holders deal while generation 0 is pinned.
    let dealings: Vec<_> = (0..3)
        .map(|p| {
            reshare_escrow_deal(&g0, &g1, &old.shares[p], &keys[p], &id, &ct, &mut rng).unwrap()
        })
        .collect();

    // Activation of generation 1 erases every generation-0 share file.
    let proof1 = activate(&stores, &keys, &g1, &receipts1, &mut rng);
    for (s, d) in stores.iter().zip(&dirs) {
        assert!(share_file(&d.0, &g0.digest()).exists());
        s.record_activation(g1.signed(), &proof1, &signers())
            .unwrap();
        assert!(!share_file(&d.0, &g0.digest()).exists());
        assert!(s.retired().iter().any(|r| r.digest == g0.digest()));
        assert_eq!(s.pinned().unwrap().digest(), g1.digest());
    }

    // Phase B: generation-1 holders combine with their activated shares.
    let next = cohort_of(&stores, &g1, &keys);
    let online = active_sets(g1.key_context().threshold())[1];
    let migrated = phase_b(
        &old,
        &next,
        &id,
        ct.header_body(),
        &dealings,
        online,
        &mut rng,
    )
    .unwrap();
    for active in active_sets(g1.key_context().threshold()) {
        assert_eq!(
            unwrap_with(&next, &id, &migrated, active, &mut rng),
            data_key
        );
    }
    // Generation-0 envelopes are no longer openable under generation 1.
    assert!(crate::derive::UnwrapRequest::new(&g1, id.clone(), ct.clone(), &mut rng).is_err());

    // Reopen converges on the same pin and retirement record.
    drop(stores.remove(0));
    stores.insert(0, open(&dirs[0].0, &nodes[0].node).unwrap());
    assert_eq!(stores[0].pinned().unwrap().digest(), g1.digest());
    assert!(stores[0].retired().iter().any(|r| r.digest == g0.digest()));
    assert_eq!(stores[0].current_share().unwrap().unwrap().index(), idx(0));

    // A second activated successor of generation 0 is equivocation: the
    // store persists the evidence and freezes, durably.
    let f2 = successor(signers(), &g0, &nodes, 0x52);
    let run = honest(&f2, 0x52);
    let fork = certify(&f2, &run, Some(&dealt(&old)));
    let fork_dealt = crate::dkg::relay::bind_all(&f2, run, &fork);
    let fork_receipts: Vec<ReadinessReceipt> = nodes
        .iter()
        .map(|m| ReadinessReceipt::sign(fork.body(), m.index, &m.key).unwrap())
        .collect();
    let pre = activation_preimage(fork.body(), &fork_receipts).unwrap();
    let active = active_sets(fork.key_context().threshold())[0];
    let (sig, _) = sign_with_retries(&fork_dealt, active, &pre, ACTIVATION_CONTEXT, &mut rng);
    let fork_proof = ActivationProof {
        owner_activation: signers().statement(&owner(), pre.to_vec(), &pre),
        receipts: fork_receipts,
        ready_quorum: ReadyQuorum::AllHolders,
        quorum_activation_signature: sig,
    };
    assert!(matches!(
        stores[1].record_activation(fork.signed(), &fork_proof, &signers()),
        Err(StoreError::Equivocation)
    ));
    assert!(stores[1].equivocation());
    assert!(matches!(
        stores[1].current_share(),
        Err(StoreError::Equivocation)
    ));
    drop(stores.remove(1));
    let frozen = open(&dirs[1].0, &nodes[1].node).unwrap();
    assert!(frozen.equivocation());
    assert!(matches!(
        frozen.current_share(),
        Err(StoreError::Equivocation)
    ));
    assert!(matches!(
        frozen.accept_ceremony(&f2.ceremony),
        Err(StoreError::Equivocation)
    ));
}

#[test]
fn open_sweeps_temps_and_unrecorded_shares() {
    let d = TempDir::new();
    let node = Did::new("did:key:node-sweep").unwrap();
    drop(open(&d.0, &node).unwrap());
    let net = net_dir(&d.0);
    let planted = [
        net.join("state.tmp-1-1"),
        net.join("proofs").join("abc.tmp"),
        net.join("dealt").join("x.tmp-9-9"),
        net.join("share-zz"),
        net.join(format!("share-{}", "ab".repeat(32))),
    ];
    for p in &planted {
        fs::write(p, [0x5a; 64]).unwrap();
    }
    let store = open(&d.0, &node).unwrap();
    for p in &planted {
        assert!(!p.exists(), "{p:?} survived open");
    }
    assert!(store.pinned().is_none());
    assert!(store.current_share().unwrap().is_none());
    assert!(matches!(
        store.activation_sign_round1(
            SignSessionId::new([0; 32]),
            active_sets(Threshold::new(2, 3).unwrap())[0],
            &mut ChaCha20Rng::from_seed([0; 32])
        ),
        Err(StoreError::NoCandidate)
    ));
    drop(store);

    // An orphan dealt marker consumes its ceremony id on the next open.
    let id = [0x42u8; 32];
    fs::write(net.join("dealt").join(hex(&id)), b"").unwrap();
    let store = open(&d.0, &node).unwrap();
    assert!(store
        .inner
        .lock()
        .unwrap()
        .state
        .seen_ceremonies
        .contains(&CeremonyId::new(id)));
}

#[test]
fn codecs_are_versioned_and_bounded() {
    let d = TempDir::new();
    let node = Did::new("did:key:node-codec").unwrap();
    drop(open(&d.0, &node).unwrap());
    let net = net_dir(&d.0);

    // State round trip at version 4; version 3 records are refused.
    let state = State {
        pin: Some(CertDigest::new([1; 32])),
        candidate: Some(CandidateRecord {
            digest: CertDigest::new([2; 32]),
            ceremony: CeremonyId::new([3; 32]),
            predecessor: Some(CertDigest::new([1; 32])),
            receipt_sent: true,
        }),
        active_ceremony: None,
        seen_ceremonies: vec![CeremonyId::new([3; 32])],
        retired: vec![RetiredGeneration {
            digest: CertDigest::new([4; 32]),
            predecessor: None,
            erased_at: 1,
        }],
        seq: 1,
        frozen: false,
    };
    let bytes = encode_state(&state);
    assert_eq!(bytes[0], 4);
    assert_eq!(encode_state(&decode_state(&bytes).unwrap()), bytes);
    let mut v3 = bytes.clone();
    v3[0] = 3;
    assert!(decode_state(&v3).is_err());
    fs::write(net.join("state"), &v3).unwrap();
    assert!(matches!(
        open(&d.0, &node),
        Err(StoreError::Crypto(Error::InvalidEncoding))
    ));
    fs::remove_file(net.join("state")).unwrap();

    // Share files above the candidate bound are refused before decoding.
    let big = net.join("big");
    fs::write(&big, vec![0u8; CANDIDATE_SHARE_CAP + 1]).unwrap();
    assert!(matches!(read_candidate(&big), Err(StoreError::Corrupt)));
    fs::write(&big, vec![2u8; 40]).unwrap();
    assert!(matches!(read_candidate(&big), Err(StoreError::Crypto(_))));
    fs::remove_file(&big).unwrap();

    // Proof records: unknown versions, trailing bytes and oversize input.
    assert!(decode_proof(&[1, 0]).is_err());
    assert!(decode_proof(&vec![PROOF_VERSION; PROOF_CAP + 1]).is_err());
}
