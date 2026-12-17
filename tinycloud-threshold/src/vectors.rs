//! Deterministic public fixtures for `vectors/v2/`.
//!
//! Every seed below is fixed test material. Each test regenerates one file
//! and compares it byte for byte; set `TC_THRESHOLD_REGEN_V2_VECTORS=1` to
//! rewrite the committed copy. Files built from full ceremonies are compared
//! in optimized builds, which is how CI runs the suite.

use rand_chacha::rand_core::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};

use crate::ceremony::tests::{owner, signers};
use crate::ceremony::{CeremonyKind, SignedStatement, CEREMONY_MESSAGE_CONTEXT};
use crate::cert::{SignedCertificate, VerifiedCertificate, SUCCESSION_CONTEXT};
use crate::chain::{generation, STEPS};
use crate::dkg::relay::{
    certify, genesis_fixture, honest, run, sender, successor_fixture, Fixture,
};
use crate::dst::{shake256_xof, tagged_hash, DOMAINS};
use crate::error::Error;
use crate::escrow::tests::{cohort, record_id, Cohort};
use crate::escrow::{build_direct, wrap_key, DataKey, EscrowedCiphertext, ESCROW_ATTEST_CONTEXT};
use crate::ids::{SignSessionId, Threshold, ADMISSIBLE_SHAPES};
use crate::lattice::{gaussian_pair_q45, neg_ln_u1_q60, sincos_u2_q60};
use crate::mldsa_thresh::tests::{assert_fips204_valid, deal, sign_with_retries, Dealt};
use crate::mldsa_thresh::{
    combine_signature, sign_round1, sign_round2, sign_round3, AuthenticatedSignRound,
    MemberSigningKey, SignedSignEnvelope, SIGN_ENVELOPE_CONTEXT,
};
use crate::reshare::relay::{deal_all, dealt, successor, unwrap_with};
use crate::reshare::{
    reshare_attestation_preimage, reshare_escrow_assemble, reshare_escrow_commit,
    reshare_escrow_finish, reshare_escrow_header, reshare_escrow_slots, RESHARE_COMMIT_CONTEXT,
    RESHARE_DEAL_CONTEXT, RESHARE_SLOTS_CONTEXT,
};
use crate::seal::{
    open, seal_with_ikm, xwing_pk_from_seed, SealedDealing, XWingPublicKey, LOW_ORDER_X25519,
    XWING_ENC_LEN, XWING_PUBLIC_KEY_LEN,
};
use crate::subsets::{active_sets, partition, subsets_for};

const OWNER_CONTEXT: &[u8] = b"owner";
const OWNER_SEED: u8 = 0xee;
const DKG_GENESIS_TAG: u8 = 0xd0;
const DKG_GENESIS_SEED: u64 = 0xd0;

fn h(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn check_file(name: &str, value: &Value) {
    let encoded = format!("{}\n", serde_json::to_string_pretty(value).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors/v2")
        .join(name);
    if std::env::var("TC_THRESHOLD_REGEN_V2_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &encoded).unwrap();
    }
    assert!(
        std::fs::read_to_string(&path).unwrap() == encoded,
        "{name} differs from the generator"
    );
}

fn owner_json() -> Value {
    let key = MemberSigningKey::from_seed([OWNER_SEED; 32]);
    json!({
        "did": owner().as_str(),
        "mldsa65_vk": h(key.verifying_key().as_bytes()),
        "context": text(OWNER_CONTEXT),
    })
}

fn contexts() -> Value {
    json!({
        "owner": text(OWNER_CONTEXT),
        "ceremony_message": text(CEREMONY_MESSAGE_CONTEXT),
        "succession": text(SUCCESSION_CONTEXT),
        "sign_envelope": text(SIGN_ENVELOPE_CONTEXT),
        "escrow_attest": text(ESCROW_ATTEST_CONTEXT),
        "reshare_deal": text(RESHARE_DEAL_CONTEXT),
        "reshare_commit": text(RESHARE_COMMIT_CONTEXT),
        "reshare_slots": text(RESHARE_SLOTS_CONTEXT),
    })
}

fn statement_json(s: &SignedStatement) -> Value {
    json!({"bytes": h(&s.bytes), "signature": h(&s.signature)})
}

fn signed_cert_json(s: &SignedCertificate) -> Value {
    json!({
        "body": h(&s.body.encode()),
        "digest": h(s.body.digest().as_bytes()),
        "owner_signature": h(&s.owner_signature),
        "previous_quorum_signature": s.previous_quorum_signature.as_ref().map(|x| h(x.as_slice())),
    })
}

fn cert_json(c: &VerifiedCertificate) -> Value {
    signed_cert_json(c.signed())
}

fn rounds_json(raw: &[(SignedStatement, Vec<SignedStatement>)]) -> Value {
    Value::Array(
        raw.iter()
            .zip(1u8..)
            .map(|((closure, msgs), round)| {
                json!({
                    "round": round,
                    "closure": statement_json(closure),
                    "messages": msgs.iter().map(statement_json).collect::<Vec<_>>(),
                })
            })
            .collect(),
    )
}

/// Owner-signed ceremony authorization, re-signed deterministically.
fn authorization(f: &Fixture) -> Value {
    let body = f.ceremony.statement();
    statement_json(
        &f.signers
            .statement(&owner(), body.encode(), &body.signing_preimage()),
    )
}

fn ceremony_json(f: &Fixture, seed: u64) -> (Value, VerifiedCertificate) {
    let r = honest(f, seed);
    let cert = certify(f, &r, None);
    assert_eq!(cert.body().transcript(), r.agreed().transcript_hash);
    let doc = json!({
        "kind": format!("{:?}", f.ceremony.kind()),
        "authorization": authorization(f),
        "ceremony_digest": h(&f.ceremony.digest()),
        "rounds": rounds_json(&r.raw),
        "certificate": cert_json(&cert),
        "ceremony_fixture_seeds": f.members.iter().map(|m| h(&m.ceremony_xwing_seed)).collect::<Vec<_>>(),
    });
    (doc, cert)
}

// ------------------------------------------------------------- primitives

fn fixed_point_cases() -> Vec<Value> {
    let mut rng = ChaCha20Rng::from_seed([0x51; 32]);
    let mut inputs: Vec<(u64, u64)> = vec![
        (1, 0),
        (2, 1 << 61),
        (u64::MAX, 1 << 62),
        (1 << 63, 3 << 61),
        ((1 << 63) - 1, 1 << 63),
        (0x0123_4567_89ab_cdef, 5 << 61),
        (0xfedc_ba98_7654_3210, 6 << 61),
        (3, 7 << 61),
        (u64::MAX - 1, u64::MAX),
    ];
    for _ in 0..24 {
        inputs.push((rng.next_u64(), rng.next_u64()));
    }
    inputs
        .into_iter()
        .map(|(u1, u2)| {
            let (cos, sin) = sincos_u2_q60(u2);
            let (g0, g1) = gaussian_pair_q45(u1, u2);
            json!({
                "u1": u1.to_string(),
                "u2": u2.to_string(),
                "neg_ln_q60": neg_ln_u1_q60(u1).to_string(),
                "cos_q60": cos.to_string(),
                "sin_q60": sin.to_string(),
                "g0_q45": g0.to_string(),
                "g1_q45": g1.to_string(),
            })
        })
        .collect()
}

fn primitives() -> Value {
    let message = b"tinycloud-threshold-v2";
    let tagged: Vec<Value> = DOMAINS
        .iter()
        .map(|d| json!({"domain": text(d), "message": h(message), "digest": h(&tagged_hash(d, message))}))
        .collect();
    let shake: Vec<Value> = [(DOMAINS[0], 32usize), (DOMAINS[1], 64), (DOMAINS[2], 136)]
        .iter()
        .map(|(d, len)| {
            let parts: [&[u8]; 2] = [b"part-one", b"part-two"];
            let mut out = vec![0u8; *len];
            shake256_xof(d, &parts, &mut out);
            json!({"domain": text(d), "parts": parts.iter().map(|p| h(p)).collect::<Vec<_>>(), "output": h(&out)})
        })
        .collect();
    let member_keys: Vec<Value> = [0x01u8, 0x42, 0xfe]
        .iter()
        .map(|s| {
            let key = MemberSigningKey::from_seed([*s; 32]);
            let msg = [b"member-message-".as_slice(), &[*s]].concat();
            let sig = key.sign(b"tc-member", &msg).unwrap();
            let vk = key.verifying_key();
            assert_fips204_valid(vk.as_bytes(), &msg, b"tc-member", &sig);
            json!({
                "fixture_seed": h(&[*s; 32]),
                "mldsa65_vk": h(vk.as_bytes()),
                "context": h(b"tc-member"),
                "message": h(&msg),
                "signature": h(sig.as_slice()),
            })
        })
        .collect();
    let xwing: Vec<Value> = [0x07u8, 0x80, 0xc3]
        .iter()
        .map(|s| {
            let pk = xwing_pk_from_seed(&[*s; 32]).unwrap();
            json!({"fixture_seed": h(&[*s; 32]), "xwing_pk": h(pk.as_bytes())})
        })
        .collect();
    let shapes: Vec<Value> = ADMISSIBLE_SHAPES
        .iter()
        .map(|(t, n)| {
            let th = Threshold::new(*t, *n).unwrap();
            let actives: Vec<Value> = active_sets(th)
                .into_iter()
                .map(|a| {
                    let assignment: Vec<Value> = partition(a, th)
                        .unwrap()
                        .into_iter()
                        .map(|(owner, mask)| json!([mask.get(), owner.get()]))
                        .collect();
                    json!({"active": a.get(), "assignment": assignment})
                })
                .collect();
            json!({
                "t": t,
                "n": n,
                "subsets": subsets_for(th).iter().map(|m| m.get()).collect::<Vec<_>>(),
                "active_sets": actives,
            })
        })
        .collect();
    json!({
        "version": 2,
        "suite": "tagged SHA-256 and SHAKE256 domains, ML-DSA-65 member keys, X-Wing keys, fixed-point Gaussian sampler, subset partition",
        "encoding": "hex bytes; fixed-point values as decimal strings",
        "tagged_hash": tagged,
        "shake256": shake,
        "mldsa65_member": member_keys,
        "xwing": xwing,
        "fixed_point": fixed_point_cases(),
        "shapes": shapes,
    })
}

#[test]
fn primitives_v2() {
    check_file("primitives-v2.json", &primitives());
}

// ------------------------------------------------------------- X-Wing and HPKE

/// Epoch X-Wing seeds of every member, in index order.
fn epoch_seeds(c: &Cohort) -> Vec<String> {
    c.shares
        .iter()
        .map(|s| h(s.epoch_xwing_secret().seed()))
        .collect()
}

fn envelope_json(c: &EscrowedCiphertext) -> Value {
    json!({
        "encoded": h(&c.encode()),
        "header": h(&c.header_body().encode()),
        "slots": h(&c.slots().encode()),
    })
}

/// `(seed fill, info, aad, message)`.
type SealedInput<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn sealed_cases() -> Vec<Value> {
    let long: Vec<u8> = (0u8..=255).cycle().take(1500).collect();
    let cases: [SealedInput<'_>; 4] = [
        (0x01, b"", b"", b""),
        (0x42, b"tc-info", b"", &[0x5a; 32]),
        (0x42, b"", b"tc-aad", &[0xa5; 64]),
        (0xfe, b"tc-info", b"tc-aad", &long),
    ];
    cases
        .iter()
        .zip(0x10u8..)
        .map(|((fill, info, aad, message), k)| {
            let seed = [*fill; 32];
            let pk = xwing_pk_from_seed(&seed).unwrap();
            let mut ikm = [0u8; 64];
            shake256_xof(DOMAINS[0], &[b"vector-ikm", &[k]], &mut ikm);
            let dealing = seal_with_ikm(&pk, info, aad, message, &ikm).unwrap();
            assert_eq!(
                seal_with_ikm(&pk, info, aad, message, &ikm).unwrap(),
                dealing
            );
            assert_eq!(&*open(&seed, info, aad, &dealing).unwrap(), message);
            json!({
                "fixture_seed": h(&seed),
                "info": h(info),
                "aad": h(aad),
                "message": h(message),
                "ikm": h(&ikm),
                "sealed": h(&dealing.encode()),
            })
        })
        .collect()
}

fn refused_public_keys() -> Vec<Value> {
    let pk = *xwing_pk_from_seed(&[0x42; 32]).unwrap().as_bytes();
    let mut cases: Vec<(&str, [u8; XWING_PUBLIC_KEY_LEN])> = LOW_ORDER_X25519
        .iter()
        .map(|point| {
            let mut bytes = pk;
            bytes[XWING_PUBLIC_KEY_LEN - 32..].copy_from_slice(point);
            ("x25519-small-order", bytes)
        })
        .collect();
    // ML-KEM coefficients are 12-bit little-endian; q = 3329 = 0xd01.
    let mut first = pk;
    first[0] = 0x01;
    first[1] = (first[1] & 0xf0) | 0x0d;
    cases.push(("mlkem-first-coefficient-q", first));
    let mut last = pk;
    last[1150] = (last[1150] & 0x0f) | 0xf0;
    last[1151] = 0xff;
    cases.push(("mlkem-last-coefficient-4095", last));
    cases
        .into_iter()
        .map(|(case, bytes)| {
            assert_eq!(
                XWingPublicKey::from_bytes(&bytes),
                Err(Error::InvalidKemKey),
                "{case}"
            );
            json!({"case": case, "pk": h(&bytes)})
        })
        .collect()
}

fn refused_encapsulations() -> Vec<Value> {
    let seed = [0x42; 32];
    let pk = xwing_pk_from_seed(&seed).unwrap();
    let sealed = seal_with_ikm(&pk, b"tc-info", b"tc-aad", b"message", &[0x24; 64])
        .unwrap()
        .encode();
    LOW_ORDER_X25519
        .iter()
        .map(|point| {
            let mut bytes = sealed.clone();
            // `02 || ML-KEM ciphertext || X25519 share || lp(ciphertext)`.
            bytes[1 + XWING_ENC_LEN - 32..1 + XWING_ENC_LEN].copy_from_slice(point);
            let dealing = SealedDealing::decode(&bytes).unwrap();
            assert_eq!(
                open(&seed, b"tc-info", b"tc-aad", &dealing),
                Err(Error::InvalidSealedDealing)
            );
            json!({
                "case": "x25519-small-order",
                "fixture_seed": h(&seed),
                "info": h(b"tc-info"),
                "aad": h(b"tc-aad"),
                "sealed": h(&bytes),
            })
        })
        .collect()
}

fn direct_envelope() -> Value {
    let c = cohort(2, 3, 0x9d);
    let id = record_id(&c.cert, 0x9d);
    let (sigma, key) = ([0x51; 32], DataKey::from_bytes([0x3c; 32]));
    let ct = build_direct(&c.cert, &id, &sigma, &key).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x9d; 32]);
    for active in active_sets(c.cert.key_context().threshold()) {
        assert_eq!(unwrap_with(&c, &id, &ct, active, &mut rng), key);
    }
    json!({
        "certificate": cert_json(&c.cert),
        "epoch_fixture_seeds": epoch_seeds(&c),
        "identity": h(id.as_bytes()),
        "sigma": h(&sigma),
        "unwrapped_hex": h(key.as_bytes()),
        "envelope": envelope_json(&ct),
    })
}

/// The published X-Wing answers are carried over; every other section is
/// generated.
#[test]
fn xwing_hpke() {
    let published: Value =
        serde_json::from_str(include_str!("../vectors/v2/xwing-hpke.json")).unwrap();
    let keys: Vec<Value> = [0x00u8, 0x01, 0x42]
        .iter()
        .map(|s| {
            let pk = xwing_pk_from_seed(&[*s; 32]).unwrap();
            json!({"fixture_seed": h(&[*s; 32]), "pk": h(pk.as_bytes())})
        })
        .collect();
    check_file(
        "xwing-hpke.json",
        &json!({
            "version": 2,
            "suite": "X-Wing KEM 0x647a, HKDF-SHA256 0x0001, ChaCha20-Poly1305 0x0003, RFC 9180 base mode",
            "source": published["source"],
            "xwing": published["xwing"],
            "public_keys": keys,
            "sealed": sealed_cases(),
            "refused_public_keys": refused_public_keys(),
            "refused_encapsulations": refused_encapsulations(),
            "direct_envelope": direct_envelope(),
        }),
    );
}

// ------------------------------------------------------------- certificates

fn cert_core() -> Value {
    let genesis = cohort(2, 3, 0xa1);
    let reshared = successor(&genesis, 3, 4, 0xa2, false);
    let rekeyed = successor(&reshared, 3, 4, 0xa3, true);
    let refreshed = successor(&rekeyed, 3, 4, 0xa4, false);
    let chain: Vec<Value> = [
        ("genesis", &genesis),
        ("reshare", &reshared),
        ("rekey", &rekeyed),
        ("refresh", &refreshed),
    ]
    .iter()
    .map(|(label, c)| {
        let mut v = cert_json(&c.cert);
        v["label"] = json!(label);
        v
    })
    .collect();
    let mut tampered = genesis.cert.signed().body.encode();
    let last = tampered.len() - 40;
    tampered[last] ^= 1;
    json!({
        "version": 2,
        "suite": "certificate body encoding, digests, owner statements and succession signatures",
        "owner": owner_json(),
        "contexts": contexts(),
        "certificates": chain,
        "tampered": [{"base": "genesis", "body": h(&tampered), "owner_signature": h(&genesis.cert.signed().owner_signature)}],
    })
}

#[test]
fn cert_core_v2() {
    check_file("cert-core-v2.json", &cert_core());
}

// ------------------------------------------------------------- key ceremonies

fn dkg_genesis() -> (Value, VerifiedCertificate) {
    let f = genesis_fixture(2, 3, DKG_GENESIS_TAG);
    let (doc, cert) = ceremony_json(&f, DKG_GENESIS_SEED);
    let value = json!({
        "version": 2,
        "suite": "five-round key ceremony, genesis 2-of-3",
        "owner": owner_json(),
        "contexts": contexts(),
        "ceremony": doc,
    });
    (value, cert)
}

#[test]
fn dkg_genesis_v2() {
    check_file("dkg-genesis-v2.json", &dkg_genesis().0);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release-only")]
fn dkg_rekey_v2() {
    let (genesis, cert) = dkg_genesis();
    let f = successor_fixture(signers(), cert, CeremonyKind::Rekey, 2, 3, 0xd1);
    let (doc, _) = ceremony_json(&f, 0xd1);
    check_file(
        "dkg-rekey-v2.json",
        &json!({
            "version": 2,
            "suite": "five-round key ceremony, re-key 2-of-3 succeeding dkg-genesis-v2",
            "owner": owner_json(),
            "contexts": contexts(),
            "previous_certificate": genesis["ceremony"]["certificate"].clone(),
            "ceremony": doc,
        }),
    );
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release-only")]
fn dkg_omission_v2() {
    let f = genesis_fixture(2, 3, DKG_GENESIS_TAG);
    let reference = honest(&f, DKG_GENESIS_SEED);
    let mut cases = Vec::new();
    for round in 1..=crate::dkg::DKG_ROUNDS {
        for who in 1..=3u16 {
            let r = run(&f, DKG_GENESIS_SEED, &mut |_, r, out| {
                if r == round {
                    out.retain(|m| sender(m).get() != who);
                }
            });
            let at = usize::from(round - 1);
            for k in 0..at {
                assert_eq!(r.raw[k], reference.raw[k]);
            }
            let kept: Vec<_> = reference.raw[at]
                .1
                .iter()
                .filter(|m| sender(m).get() != who)
                .cloned()
                .collect();
            assert_eq!(r.raw[at].1, kept);
            let mut errors = Vec::new();
            for i in 1..=3u16 {
                let e = r.error_of(i).unwrap();
                let expected = if i == who {
                    Error::OwnMessageOmitted
                } else {
                    Error::InsufficientQualified
                };
                assert_eq!(e, expected);
                errors.push(json!([i, format!("{e:?}")]));
            }
            let verifier = (round == crate::dkg::DKG_ROUNDS)
                .then(|| format!("{:?}", r.verify(&f).unwrap_err()));
            cases.push(json!({
                "round": round,
                "dropped": who,
                "closure": statement_json(&r.raw[at].0),
                "member_errors": errors,
                "verifier_error": verifier,
            }));
        }
    }
    check_file(
        "dkg-omission-v2.json",
        &json!({
            "version": 2,
            "suite": "single-message omission in every round of dkg-genesis-v2",
            "reference": "dkg-genesis-v2.json",
            "rule": "the sender of a dropped message reports OwnMessageOmitted; every other member reports InsufficientQualified; a verifier given the final round reports InsufficientQualified",
            "cases": cases,
        }),
    );
}

// ------------------------------------------------------------- reshare

#[test]
#[cfg_attr(debug_assertions, ignore = "release-only")]
fn reshare_v2() {
    let mut rng = ChaCha20Rng::from_seed([0xb0; 32]);
    let old = cohort(2, 3, 0xb0);
    let next = successor(&old, 3, 4, 0xb1, false);
    let id = record_id(&old.cert, 0xb0);
    let key = DataKey::from_bytes([0x3c; 32]);
    let ct = wrap_key(&old.cert, &id, &key, &mut rng).unwrap();
    let dealings = deal_all(&old, &next.cert, &id, &ct, &[1, 2, 3], &mut rng);
    let online = active_sets(next.cert.key_context().threshold())[0];
    let mut commits = Vec::new();
    let mut states = Vec::new();
    for j in online.members() {
        let p = usize::from(j.get() - 1);
        let (m, st) = reshare_escrow_commit(
            &old.cert,
            &next.cert,
            &next.shares[p],
            &next.keys[p],
            &id,
            ct.header_body(),
            &dealings,
        )
        .unwrap();
        commits.push(m);
        states.push((p, st));
    }
    let header = reshare_escrow_header(&next.cert, ct.header_body(), online, &commits).unwrap();
    let slot_msgs: Vec<_> = states
        .iter()
        .map(|(p, st)| reshare_escrow_slots(&next.cert, st, &next.keys[*p], &id, &header).unwrap())
        .collect();
    let slots = reshare_escrow_assemble(&next.cert, &header, &slot_msgs).unwrap();
    let pre = reshare_attestation_preimage(&header, &slots);
    let (sig, _) = sign_with_retries(&dealt(&next), online, &pre, ESCROW_ATTEST_CONTEXT, &mut rng);
    let migrated: EscrowedCiphertext =
        reshare_escrow_finish(&next.cert, header, slots, sig).unwrap();
    for active in active_sets(next.cert.key_context().threshold()) {
        assert_eq!(unwrap_with(&next, &id, &migrated, active, &mut rng), key);
    }
    check_file(
        "reshare-v2.json",
        &json!({
            "version": 2,
            "suite": "blind envelope reshare 2-of-3 to 3-of-4",
            "owner": owner_json(),
            "contexts": contexts(),
            "old_certificate": cert_json(&old.cert),
            "next_certificate": cert_json(&next.cert),
            "identity": h(id.as_bytes()),
            "unwrapped_hex": h(key.as_bytes()),
            "old_epoch_fixture_seeds": epoch_seeds(&old),
            "next_epoch_fixture_seeds": epoch_seeds(&next),
            "old_envelope": envelope_json(&ct),
            "dealings": dealings.iter().map(|d| h(&d.encode())).collect::<Vec<_>>(),
            "online": online.get(),
            "commits": commits.iter().map(|m| h(&m.encode())).collect::<Vec<_>>(),
            "slot_messages": slot_msgs.iter().map(|m| h(&m.encode())).collect::<Vec<_>>(),
            "new_envelope": envelope_json(&migrated),
        }),
    );
}

// ------------------------------------------------------------- signing

/// One successful three-round session, returning every envelope.
fn session(
    d: &Dealt,
    active: crate::ids::SubsetMask,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut ChaCha20Rng,
) -> (Box<[u8; crate::lattice::SIG_LEN]>, Vec<Vec<u8>>, u32) {
    let who: Vec<usize> = active.members().map(|m| usize::from(m.get() - 1)).collect();
    for attempt in 1..=40u32 {
        let mut sid = [0u8; 32];
        rng.fill_bytes(&mut sid);
        let session = SignSessionId::new(sid);
        let mut encoded = Vec::new();
        let mut env1 = Vec::new();
        let mut st1 = Vec::new();
        for i in &who {
            let (m, s) = sign_round1(&d.shares[*i], &d.cohort, session, active, rng).unwrap();
            env1.push(
                SignedSignEnvelope::sign(&d.keys[*i], &d.cohort, d.shares[*i].index(), &m).unwrap(),
            );
            st1.push(s);
        }
        let r1 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env1).unwrap();
        let mut env2 = Vec::new();
        let mut st2 = Vec::new();
        for (i, s) in who.iter().zip(st1) {
            let (m, s2) = sign_round2(s, &d.cohort, msg, ctx, &r1).unwrap();
            env2.push(
                SignedSignEnvelope::sign(&d.keys[*i], &d.cohort, d.shares[*i].index(), &m).unwrap(),
            );
            st2.push(s2);
        }
        let r2 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env2).unwrap();
        let mut env3 = Vec::new();
        for (i, s) in who.iter().zip(st2) {
            let m = sign_round3(s, &d.shares[*i], &d.cohort, &r1, &r2).unwrap();
            env3.push(
                SignedSignEnvelope::sign(&d.keys[*i], &d.cohort, d.shares[*i].index(), &m).unwrap(),
            );
        }
        let r3 = AuthenticatedSignRound::verify(&d.cohort, &session, active, &env3).unwrap();
        for e in env1.iter().chain(&env2).chain(&env3) {
            encoded.push(e.encode());
        }
        match combine_signature(&d.cohort, msg, ctx, &r2, &r3) {
            Ok(sig) => return (sig, encoded, attempt),
            Err(Error::RejectionRetryNeeded) => continue,
            Err(e) => panic!("combine failed: {e:?}"),
        }
    }
    panic!("no signature after 40 sessions");
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release-only")]
fn signing_v2() {
    let mut rng = ChaCha20Rng::from_seed([0x5e; 32]);
    let mut shapes = Vec::new();
    for ((t, n), tag) in ADMISSIBLE_SHAPES.iter().zip(0x70u8..) {
        let th = Threshold::new(*t, *n).unwrap();
        let d = deal(th, tag);
        let sets = active_sets(th);
        let mut sigs = Vec::new();
        for (k, active) in [sets[0], sets[sets.len() - 1]].into_iter().enumerate() {
            let msg = format!("signing-{t}-of-{n}-{k}").into_bytes();
            let ctx: &[u8] = if k == 0 { b"" } else { b"tc-quorum" };
            let (sig, envelopes, _) = session(&d, active, &msg, ctx, &mut rng);
            assert_fips204_valid(d.cohort.quorum_verifying_key(), &msg, ctx, &sig);
            let mut entry = json!({
                "active": active.get(),
                "message": h(&msg),
                "context": h(ctx),
                "signature": h(sig.as_slice()),
            });
            if *t == 2 && *n == 3 && k == 0 {
                entry["envelopes"] = json!(envelopes.iter().map(|e| h(e)).collect::<Vec<_>>());
            }
            sigs.push(entry);
        }
        shapes.push(json!({
            "t": t,
            "n": n,
            "cert_digest": h(&[tag; 32]),
            "quorum_vk": h(d.cohort.quorum_verifying_key()),
            "members": d.keys.iter().map(|k| h(k.verifying_key().as_bytes())).collect::<Vec<_>>(),
            "signatures": sigs,
        }));
    }
    check_file(
        "signing-v2.json",
        &json!({
            "version": 2,
            "suite": "three-round threshold ML-DSA-65 quorum signatures for every admissible shape",
            "contexts": contexts(),
            "shapes": shapes,
        }),
    );
}

// ------------------------------------------------------------- chain

#[test]
#[cfg_attr(debug_assertions, ignore = "release-only")]
fn chain_v2() {
    let mut rng = ChaCha20Rng::from_seed([0xc8; 32]);
    let f0 = genesis_fixture(2, 3, 0xc0);
    let mut cur = generation(&f0, 0xc0, None);
    let mut gens = Vec::new();
    let sign = |c: &Cohort, g: usize, rng: &mut ChaCha20Rng| {
        let sets = active_sets(c.cert.key_context().threshold());
        let msg = format!("chain-generation-{g}").into_bytes();
        let (sig, _) = sign_with_retries(&dealt(c), sets[g % sets.len()], &msg, b"tc-chain", rng);
        assert_fips204_valid(c.cert.quorum_verifying_key(), &msg, b"tc-chain", &sig);
        json!({"message": h(&msg), "context": h(b"tc-chain"), "signature": h(sig.as_slice())})
    };
    let mut first = cert_json(&cur.cert);
    first["kind"] = json!("Genesis");
    first["quorum_signature"] = sign(&cur, 0, &mut rng);
    gens.push(first);
    for (g, (kind, t, n)) in STEPS.iter().enumerate() {
        let tag = 0xc1 + u8::try_from(g).unwrap();
        let f = successor_fixture(signers(), cur.cert.clone(), *kind, *t, *n, tag);
        let next = generation(&f, u64::from(tag), Some(&cur));
        let mut entry = cert_json(&next.cert);
        entry["kind"] = json!(format!("{kind:?}"));
        entry["quorum_signature"] = sign(&next, g + 1, &mut rng);
        gens.push(entry);
        cur = next;
    }
    check_file(
        "chain-v2.json",
        &json!({
            "version": 2,
            "suite": "eight certified generations: genesis, reshare, reshare, refresh, re-key, reshare, re-key, reshare",
            "owner": owner_json(),
            "contexts": contexts(),
            "generations": gens,
        }),
    );
}
