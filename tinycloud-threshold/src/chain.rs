//! Eight generations of real ceremonies, carrying escrowed keys forward.
//!
//! `genesis 2-of-3 -> reshare 3-of-4 -> reshare 2-of-3 -> refresh ->
//! re-key 3-of-4 -> reshare 2-of-3 -> re-key 2-of-3 -> reshare 3-of-4`.
//! Every quorum signature and a member signature per generation are checked
//! by three independent FIPS 204 verifiers. The chain test keeps one
//! `ShareStore` per node: candidates are installed, activated inside the
//! stores, and Phase B starts from the share each store exports afterwards.

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use crate::activation::ReadinessReceipt;
use crate::ceremony::tests::{members, signers, TestMember};
use crate::ceremony::CeremonyKind;
use crate::cert::{KeyShare, VerifiedCertificate};
use crate::derive::tests::{authorize, respond};
use crate::derive::{combine, issue_share, UnwrapRequest, UNWRAP_SHARE_CONTEXT};
use crate::dkg::relay::{certify, genesis_fixture, honest, rejoin, successor_with, Fixture};
use crate::error::Error;
use crate::escrow::tests::{record_id, session_id, Cohort};
use crate::escrow::{wrap_key, DataKey, EscrowedCiphertext};
use crate::identity::KeyIdentity;
use crate::ids::Threshold;
use crate::mldsa_thresh::tests::{assert_fips204_valid, sign_with_retries};
use crate::mldsa_thresh::MemberSigningKey;
use crate::reshare::relay::{deal_all, dealt, phase_b, unwrap_with};
use crate::reshare::{reshare_escrow_commit, reshare_escrow_deal};
use crate::store::tests::{activate, cohort_of, install, open, share_file, TempDir};
use crate::store::ShareStore;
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

/// Four long-lived nodes, one store each. Cohorts use the first `n` of them.
struct Nodes {
    members: Vec<TestMember>,
    keys: Vec<MemberSigningKey>,
    dirs: Vec<TempDir>,
    stores: Vec<ShareStore>,
}

impl Nodes {
    fn new(tag: u8) -> Self {
        let members = members(tag, Threshold::new(3, 4).unwrap());
        let dirs: Vec<TempDir> = members.iter().map(|_| TempDir::new()).collect();
        let stores = dirs
            .iter()
            .zip(&members)
            .map(|(d, m)| open(&d.0, &m.node).unwrap())
            .collect();
        Self {
            keys: members.iter().map(|m| m.key.clone()).collect(),
            members,
            dirs,
            stores,
        }
    }

    /// Run a ceremony and install its candidates without activating them.
    fn install(
        &self,
        f: &Fixture,
        seed: u64,
        previous: Option<&Cohort>,
    ) -> (VerifiedCertificate, Vec<ReadinessReceipt>) {
        let run = honest(f, seed);
        let d = previous.map(dealt);
        let cert = certify(f, &run, d.as_ref());
        let receipts = install(self.cohort_stores(&cert), f, run, &cert);
        (cert, receipts)
    }

    fn cohort_stores(&self, cert: &VerifiedCertificate) -> &[ShareStore] {
        &self.stores[..usize::from(cert.key_context().threshold().n())]
    }

    /// Sign the activation inside the stores and record it on every node,
    /// including nodes outside the cohort.
    fn activate(
        &mut self,
        cert: &VerifiedCertificate,
        receipts: &[ReadinessReceipt],
        previous: Option<&VerifiedCertificate>,
        rng: &mut ChaCha20Rng,
    ) -> Cohort {
        let stores = self.cohort_stores(cert);
        let proof = activate(stores, &self.keys, cert, receipts, rng);
        for (p, store) in self.stores.iter().enumerate() {
            let old = previous.map(|c| share_file(&self.dirs[p].0, &c.digest()));
            let holder = previous.is_some_and(|c| p < usize::from(c.key_context().threshold().n()));
            assert_eq!(old.as_ref().is_some_and(|f| f.exists()), holder);
            let retired = store.retired().len();
            store
                .record_activation(cert.signed(), &proof, &signers())
                .unwrap();
            assert_eq!(store.pinned().unwrap().digest(), cert.digest());
            assert!(old.is_none_or(|f| !f.exists()));
            let entries = store.retired();
            assert_eq!(entries.len(), retired + usize::from(previous.is_some()));
            assert!(previous.is_none_or(|c| entries.iter().any(|r| r.digest == c.digest())));
        }
        // A restart converges on the same pin and retirement record.
        let p = usize::from(cert.digest().as_bytes()[0]) % self.stores.len();
        let before = self.stores[p].retired();
        drop(self.stores.remove(p));
        let reopened = open(&self.dirs[p].0, &self.members[p].node).unwrap();
        assert_eq!(reopened.pinned().unwrap().digest(), cert.digest());
        assert_eq!(reopened.retired(), before);
        self.stores.insert(p, reopened);
        let n = usize::from(cert.key_context().threshold().n());
        for store in &self.stores[n..] {
            assert!(store.current_share().unwrap().is_none());
        }
        cohort_of(self.cohort_stores(cert), cert, &self.keys[..n])
    }
}

/// An envelope and the data key it carries.
struct Escrowed {
    id: KeyIdentity,
    key: DataKey,
    ct: EscrowedCiphertext,
}

impl Escrowed {
    fn wrap(cert: &VerifiedCertificate, id: KeyIdentity, rng: &mut ChaCha20Rng) -> Self {
        let key = DataKey::generate(rng);
        let ct = wrap_key(cert, &id, &key, rng).unwrap();
        Self { id, key, ct }
    }
}

#[test]
fn eight_generation_chain() {
    let mut rng = ChaCha20Rng::from_seed([0xc0; 32]);
    let mut nodes = Nodes::new(0xc0);
    let f0 = genesis_fixture(2, 3, 0xc0);
    let (c0, receipts) = nodes.install(&f0, 0xc0, None);
    let mut cur = nodes.activate(&c0, &receipts, None, &mut rng);
    let mut record = Escrowed::wrap(&cur.cert, record_id(&cur.cert, 0xc0), &mut rng);
    let mut session = Escrowed::wrap(&cur.cert, session_id(&cur.cert), &mut rng);

    for (g, (kind, t, n)) in STEPS.iter().enumerate() {
        let tag = 0xc1 + u8::try_from(g).unwrap();
        let th = Threshold::new(*t, *n).unwrap();
        let joining = rejoin(&nodes.members[..usize::from(*n)], tag);
        let f = successor_with(signers(), cur.cert.clone(), *kind, th, joining, tag);
        let (cert, receipts) = nodes.install(&f, u64::from(tag), Some(&cur));
        let (pc, nc) = (cur.cert.key_context(), cert.key_context());
        assert_eq!(nc.epoch().get(), pc.epoch().get() + 1);
        // Until activation each store serves the pinned generation only.
        for s in nodes.cohort_stores(&cur.cert) {
            let share = s.current_share().unwrap().unwrap();
            assert_eq!(*share.context().certificate(), cur.cert.digest());
        }

        let next = if *kind == CeremonyKind::Rekey {
            assert_eq!(nc.rekey().get(), pc.rekey().get() + 1);
            // Envelopes under the old escrow root do not migrate or open.
            assert_eq!(
                reshare_escrow_deal(
                    &cur.cert,
                    &cert,
                    &cur.shares[0],
                    &cur.keys[0],
                    &record.id,
                    &record.ct,
                    &mut rng
                )
                .err(),
                Some(Error::ContextMismatch)
            );
            assert_eq!(
                UnwrapRequest::new(&cert, record.id.clone(), record.ct.clone(), &mut rng).err(),
                Some(Error::ContextMismatch)
            );
            // Authorized recovery through the outgoing quorum, then a fresh wrap.
            let active = active_sets(pc.threshold())[0];
            for e in [&record, &session] {
                assert_eq!(unwrap_with(&cur, &e.id, &e.ct, active, &mut rng), e.key);
            }
            let next = nodes.activate(&cert, &receipts, Some(&cur.cert), &mut rng);
            record.ct = wrap_key(&cert, &record.id, &record.key, &mut rng).unwrap();
            session = Escrowed::wrap(&cert, session_id(&cert), &mut rng);
            next
        } else {
            assert_eq!(nc.rekey(), pc.rekey());
            let sig = cert.signed().previous_quorum_signature.as_ref().unwrap();
            let pre = crate::cert::succession_preimage(&cur.cert.digest(), &cert.digest());
            assert_fips204_valid(
                cur.cert.quorum_verifying_key(),
                &pre,
                crate::cert::SUCCESSION_CONTEXT,
                sig,
            );
            // Phase A under the pinned generation.
            let dealers: Vec<u16> = (1..=pc.threshold().n()).collect();
            let dealt: Vec<_> = [&record, &session]
                .into_iter()
                .map(|e| deal_all(&cur, &cert, &e.id, &e.ct, &dealers, &mut rng))
                .collect();
            // Phase B needs the activated share, which no store exports yet.
            assert_eq!(
                reshare_escrow_commit(
                    &cur.cert,
                    &cert,
                    &nodes.stores[0].current_share().unwrap().unwrap(),
                    &nodes.keys[0],
                    &record.id,
                    record.ct.header_body(),
                    &dealt[0],
                )
                .err(),
                Some(Error::ContextMismatch)
            );
            let next = nodes.activate(&cert, &receipts, Some(&cur.cert), &mut rng);
            let sets = active_sets(nc.threshold());
            let online = sets[(g + 1) % sets.len()];
            for (e, dealings) in [&mut record, &mut session].into_iter().zip(&dealt) {
                let header = e.ct.header_body().clone();
                e.ct = phase_b(&cur, &next, &e.id, &header, dealings, online, &mut rng).unwrap();
            }
            next
        };
        // Retired shares are refused under the successor.
        let (req, _) =
            UnwrapRequest::new(&next.cert, record.id.clone(), record.ct.clone(), &mut rng).unwrap();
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
        check_envelope(&next, &record.id, &record.ct, &record.key, g, &mut rng);
        check_envelope(
            &next,
            &session.id,
            &session.ct,
            &session.key,
            g + 1,
            &mut rng,
        );

        let sets = active_sets(nc.threshold());
        let msg = [b"chain-generation-".as_slice(), &[tag]].concat();
        let (sig, _) = sign_with_retries(&dealt(&next), sets[g % sets.len()], &msg, b"", &mut rng);
        assert_fips204_valid(next.cert.quorum_verifying_key(), &msg, b"", &sig);
        cur = next;
    }
    assert_eq!(cur.cert.key_context().epoch().get(), 7);
    assert_eq!(cur.cert.key_context().rekey().get(), 2);
    for s in &nodes.stores {
        assert_eq!(s.retired().len(), STEPS.len());
        assert!(!s.equivocation());
    }
}
