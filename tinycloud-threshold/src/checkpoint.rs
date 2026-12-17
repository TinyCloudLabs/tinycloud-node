//! Fixed-input checkpoints: published ML-DSA-65 and X-Wing answers, and
//! pinned end-to-end digests for the default cohort shapes.

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::Deserialize;

use crate::derive::tests::respond;
use crate::derive::{combine, UnwrapRequest};
use crate::dst::sha256;
use crate::escrow::tests::{cohort, record_id, session_id};
use crate::escrow::{wrap_key, DataKey};
use crate::mldsa_thresh::tests::{assert_fips204_valid, sign_with_retries};
use crate::mldsa_thresh::{verify_mldsa65, MemberSigningKey, MLDSA65_SIGNATURE_LEN};
use crate::reshare::relay::dealt;
use crate::seal::xwing_pk_from_seed;
use crate::subsets::active_sets;

#[derive(Deserialize)]
struct Acvp {
    keygen: Vec<KeyGen>,
    sigver: Vec<SigVer>,
}

#[derive(Deserialize)]
struct KeyGen {
    #[serde(rename = "tcId")]
    tc_id: u32,
    fixture_seed: String,
    pk: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVer {
    tc_id: u32,
    pk: String,
    message: String,
    context: String,
    signature: String,
    test_passed: bool,
}

#[derive(Deserialize)]
struct XWingFile {
    xwing: Vec<XWingCase>,
}

#[derive(Deserialize)]
struct XWingCase {
    fixture_seed: String,
    pk: String,
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[test]
fn nist_acvp_mldsa65_keygen_and_sigver() {
    let acvp: Acvp = serde_json::from_str(include_str!("../vectors/v2/mldsa65-acvp.json")).unwrap();
    assert_eq!(acvp.keygen.len(), 10);
    for case in &acvp.keygen {
        let key = MemberSigningKey::from_seed(unhex(&case.fixture_seed));
        assert_eq!(
            hex::encode(key.verifying_key().as_bytes()),
            case.pk,
            "keyGen tcId {}",
            case.tc_id
        );
    }
    let (mut pass, mut fail) = (0, 0);
    for case in &acvp.sigver {
        let pk = unhex(&case.pk);
        let msg = hex::decode(&case.message).unwrap();
        let ctx = hex::decode(&case.context).unwrap();
        let Ok(sig) =
            <[u8; MLDSA65_SIGNATURE_LEN]>::try_from(hex::decode(&case.signature).unwrap())
        else {
            assert!(!case.test_passed);
            continue;
        };
        let ours = verify_mldsa65(&pk, &ctx, &msg, &sig);
        assert_eq!(ours, case.test_passed, "sigVer tcId {}", case.tc_id);
        if case.test_passed {
            assert_fips204_valid(&pk, &msg, &ctx, &sig);
            pass += 1;
        } else {
            let lk = libcrux_ml_dsa::MLDSAVerificationKey::new(pk);
            let ls = libcrux_ml_dsa::MLDSASignature::new(sig);
            assert!(libcrux_ml_dsa::ml_dsa_65::verify(&lk, &msg, &ctx, &ls).is_err());
            use fips204::traits::{SerDes, Verifier};
            let fk = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk);
            assert!(fk.map(|k| !k.verify(&msg, &sig, &ctx)).unwrap_or(true));
            fail += 1;
        }
    }
    assert!(pass > 0 && fail > 0);
}

#[test]
fn xwing_public_keys_match_published_answers() {
    let file: XWingFile =
        serde_json::from_str(include_str!("../vectors/v2/xwing-hpke.json")).unwrap();
    assert_eq!(file.xwing.len(), 3);
    for case in &file.xwing {
        let pk = xwing_pk_from_seed(&unhex(&case.fixture_seed)).unwrap();
        assert_eq!(hex::encode(pk.as_bytes()), case.pk);
    }
}

/// Deterministic wrap, every-quorum unwrap and every-quorum signing.
fn checkpoint(t: u16, n: u16, tag: u8) -> [u8; 32] {
    let c = cohort(t, n, tag);
    let mut rng = ChaCha20Rng::from_seed([tag; 32]);
    let mut transcript = Vec::new();
    transcript.extend_from_slice(c.cert.digest().as_bytes());
    for id in [record_id(&c.cert, tag), session_id(&c.cert)] {
        let key = DataKey::from_bytes([tag ^ 0x5a; 32]);
        let ct = wrap_key(&c.cert, &id, &key, &mut rng).unwrap();
        transcript.extend_from_slice(&sha256(&ct.encode()));
        for active in active_sets(c.cert.key_context().threshold()) {
            let (req, keys) =
                UnwrapRequest::new(&c.cert, id.clone(), ct.clone(), &mut rng).unwrap();
            let members: Vec<u16> = active.members().map(|m| m.get()).collect();
            let shares = respond(&c, &req, &members, &mut rng);
            assert_eq!(combine(&c.cert, &req, &keys, &shares).unwrap(), key);
        }
    }
    let d = dealt(&c);
    for active in active_sets(c.cert.key_context().threshold()) {
        let (sig, _) = sign_with_retries(&d, active, b"checkpoint", b"tc", &mut rng);
        assert_fips204_valid(c.cert.quorum_verifying_key(), b"checkpoint", b"tc", &sig);
    }
    sha256(&transcript)
}

#[test]
fn checkpoint_2of3() {
    assert_eq!(
        hex::encode(checkpoint(2, 3, 0xc2)),
        "5848f25dc4fa21c91523558e611afe06780c91443f5f551421e4c040f102e919"
    );
}

#[test]
fn checkpoint_3of4() {
    assert_eq!(
        hex::encode(checkpoint(3, 4, 0xc3)),
        "1876f67a027be09368176411523ce29240db62164696f1ffaa23e170a496944f"
    );
}
