//! Key wrap v3 (hybrid X25519 + ML-KEM-768): the shared vectors from the
//! JavaScript SDK, the pinned ML-KEM implementation against NIST ACVP
//! vectors, and the backend's network ML-KEM half.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ml_kem::kem::{Decapsulate, KeyExport, TryKeyInit};
use ml_kem::{ml_kem_768, B32};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::backend::{
    kem_key_id, ml_kem_768_public_key_is_reduced, open_wrapped_key, open_wrapped_key_v3,
    wrap_to_public_key, wrap_to_public_key_with_context, wrap_v3_with_material,
    wrapped_key_version, KemSeed, KeyBackend, KeyBackendError, KeyWrapContext, KeyWrapPurpose,
    KeyWrapVersion, LocalOneOfOneBackend, V3SealMaterial, ML_KEM_768_CIPHERTEXT_BYTES,
    ML_KEM_768_PUBLIC_KEY_BYTES,
};
use super::types::ALG_X25519_MLKEM768_HKDF_AES256GCM;
use crate::encryption::ColumnEncryption;

const NETWORK: &str = "urn:tinycloud:encryption:did:key:z6Mk:default";

fn fixture() -> Value {
    serde_json::from_str(include_str!("../../tests/fixtures/key-wrap-v3.json")).unwrap()
}

fn b64(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    b64(value).try_into().unwrap()
}

fn metadata_of(context: &Value) -> BTreeMap<String, String> {
    serde_json::from_value(context["metadata"].clone()).unwrap()
}

fn context_of<'a>(
    purpose: KeyWrapPurpose,
    context: &'a Value,
    metadata: &'a BTreeMap<String, String>,
) -> KeyWrapContext<'a> {
    KeyWrapContext {
        purpose,
        network_id: context["networkId"].as_str().unwrap(),
        key_path: context["keyPath"].as_str().unwrap(),
        key_version: context["keyVersion"].as_i64().unwrap(),
        metadata: Some(metadata),
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn seal(
    x25519_public: &[u8],
    kem_public: &[u8],
    plaintext: &[u8],
    context: &KeyWrapContext<'_>,
) -> Vec<u8> {
    let ephemeral = StaticSecret::random_from_rng(OsRng);
    wrap_v3_with_material(
        x25519_public,
        kem_public,
        plaintext,
        context,
        &V3SealMaterial {
            ephemeral: &ephemeral,
            salt: &random(),
            nonce: &random(),
            kem_message: &random(),
        },
    )
    .unwrap()
}

#[test]
fn shared_v3_vectors_open_and_reemit_byte_for_byte() {
    let fixture = fixture();
    let vectors = fixture["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 3);
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        assert_eq!(vector["version"], 3, "{name}");
        let secret = StaticSecret::from(array::<32>(&vector["recipientX25519PrivateKey"]));
        let kem_seed =
            KemSeed::from_zeroizing(Zeroizing::new(array::<64>(&vector["recipientKemSeed"])));
        let kem_public = b64(&vector["recipientKemPublicKey"]);
        assert_eq!(
            PublicKey::from(&secret).as_bytes().to_vec(),
            b64(&vector["recipientX25519PublicKey"]),
            "{name}"
        );
        assert_eq!(kem_seed.public_key(), kem_public, "{name}");
        assert_eq!(kem_public.len(), ML_KEM_768_PUBLIC_KEY_BYTES, "{name}");
        assert!(ml_kem_768_public_key_is_reduced(&kem_public), "{name}");
        assert_eq!(
            kem_key_id(&kem_public).to_vec(),
            b64(&vector["recipientKemKeyId"]),
            "{name}"
        );

        // The ML-KEM step alone matches the vector's intermediate values.
        let encoded =
            ml_kem::Key::<ml_kem_768::EncapsulationKey>::try_from(kem_public.as_slice()).unwrap();
        let encapsulation_key =
            <ml_kem_768::EncapsulationKey as TryKeyInit>::new(&encoded).unwrap();
        let (ciphertext, shared) = encapsulation_key
            .encapsulate_deterministic(&B32::from(array::<32>(&vector["kemMessage"])));
        assert_eq!(ciphertext.to_vec(), b64(&vector["kemCiphertext"]), "{name}");
        assert_eq!(ciphertext.len(), ML_KEM_768_CIPHERTEXT_BYTES, "{name}");
        assert_eq!(shared.to_vec(), b64(&vector["kemSharedSecret"]), "{name}");
        let ephemeral = StaticSecret::from(array::<32>(&vector["ephemeralPrivateKey"]));
        assert_eq!(
            PublicKey::from(&ephemeral).as_bytes().to_vec(),
            b64(&vector["ephemeralPublicKey"]),
            "{name}"
        );
        assert_eq!(
            ephemeral
                .diffie_hellman(&PublicKey::from(&secret))
                .as_bytes()
                .to_vec(),
            b64(&vector["x25519SharedSecret"]),
            "{name}"
        );

        let purpose: KeyWrapPurpose = serde_json::from_value(vector["purpose"].clone()).unwrap();
        let metadata = metadata_of(&vector["context"]);
        let context = context_of(purpose, &vector["context"], &metadata);
        let wrapped = b64(&vector["wrappedKey"]);
        assert_eq!(wrapped_key_version(&wrapped), KeyWrapVersion::V3, "{name}");
        assert_eq!(
            open_wrapped_key_v3(&secret, &kem_seed, &wrapped, &context).unwrap(),
            b64(&vector["plaintext"]),
            "{name}"
        );
        let emitted = wrap_v3_with_material(
            &b64(&vector["recipientX25519PublicKey"]),
            &kem_public,
            &b64(&vector["plaintext"]),
            &context,
            &V3SealMaterial {
                ephemeral: &ephemeral,
                salt: &array(&vector["salt"]),
                nonce: &array(&vector["nonce"]),
                kem_message: &array(&vector["kemMessage"]),
            },
        )
        .unwrap();
        assert_eq!(emitted, wrapped, "{name}");
        // Without the ML-KEM half, a v3 wrap never opens.
        assert!(matches!(
            open_wrapped_key(&secret, &wrapped, &context),
            Err(KeyBackendError::KemUnavailable)
        ));
    }
}

#[test]
fn shared_v3_negative_vectors_are_refused() {
    let fixture = fixture();
    let root = &fixture["vectors"][0];
    assert_eq!(root["name"], "network-root-v3");
    let fixture_x = StaticSecret::from(array::<32>(&root["recipientX25519PrivateKey"]));
    let fixture_kem = array::<64>(&root["recipientKemSeed"]);
    let other_x = StaticSecret::from(array::<32>(&fixture["otherRecipient"]["x25519PrivateKey"]));
    let other_kem = array::<64>(&fixture["otherRecipient"]["kemSeed"]);
    let negatives = fixture["negative"].as_array().unwrap();
    assert_eq!(negatives.len(), 24);
    for negative in negatives {
        let name = negative["name"].as_str().unwrap();
        let (secret, kem) = match negative["recipient"].as_str().unwrap() {
            "fixture" => (&fixture_x, fixture_kem),
            "other" => (&other_x, other_kem),
            "other-kem" => (&fixture_x, other_kem),
            "other-x25519" => (&other_x, fixture_kem),
            other => panic!("unknown recipient {other}"),
        };
        let context_value = if negative["context"].is_object() {
            &negative["context"]
        } else {
            &root["context"]
        };
        let metadata = metadata_of(context_value);
        let context = context_of(KeyWrapPurpose::NetworkKey, context_value, &metadata);
        let wrapped = b64(&negative["wrappedKey"]);
        assert!(
            open_wrapped_key_v3(
                secret,
                &KemSeed::from_zeroizing(Zeroizing::new(kem)),
                &wrapped,
                &context,
            )
            .is_err(),
            "{name} must be refused"
        );
    }
}

#[test]
#[allow(deprecated)]
fn pinned_ml_kem_matches_nist_acvp_vectors() {
    use ml_kem::ExpandedKeyEncoding;
    let acvp: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/ml-kem-768-acvp.json")).unwrap();
    let mut checked = 0;
    for vector in acvp["keyGen"].as_array().unwrap() {
        let mut seed = b64(&vector["d"]);
        seed.extend(b64(&vector["z"]));
        let seed: [u8; 64] = seed.try_into().unwrap();
        assert_eq!(
            KemSeed::from_zeroizing(Zeroizing::new(seed)).public_key(),
            b64(&vector["ek"]),
            "keyGen {}",
            vector["tcId"]
        );
        checked += 1;
    }
    for vector in acvp["encapsulation"].as_array().unwrap() {
        let ek = b64(&vector["ek"]);
        assert!(ml_kem_768_public_key_is_reduced(&ek));
        let encoded = ml_kem::Key::<ml_kem_768::EncapsulationKey>::try_from(ek.as_slice()).unwrap();
        let key = <ml_kem_768::EncapsulationKey as TryKeyInit>::new(&encoded).unwrap();
        let (ciphertext, shared) =
            key.encapsulate_deterministic(&B32::from(array::<32>(&vector["m"])));
        assert_eq!(
            ciphertext.to_vec(),
            b64(&vector["c"]),
            "encap {}",
            vector["tcId"]
        );
        assert_eq!(
            shared.to_vec(),
            b64(&vector["k"]),
            "encap {}",
            vector["tcId"]
        );
        checked += 1;
    }
    for vector in acvp["decapsulation"].as_array().unwrap() {
        let dk = b64(&vector["dk"]);
        let expanded =
            ml_kem::ExpandedDecapsulationKey::<ml_kem::MlKem768>::try_from(dk.as_slice()).unwrap();
        let key = ml_kem_768::DecapsulationKey::from_expanded_bytes(&expanded).unwrap();
        let ciphertext = ml_kem_768::Ciphertext::try_from(b64(&vector["c"]).as_slice()).unwrap();
        assert_eq!(
            key.decapsulate(&ciphertext).to_vec(),
            b64(&vector["k"]),
            "decap {} ({})",
            vector["tcId"],
            vector["reason"]
        );
        checked += 1;
    }
    for vector in acvp["encapsulationKeyCheck"].as_array().unwrap() {
        let ek = b64(&vector["ek"]);
        let passed = vector["testPassed"].as_bool().unwrap();
        assert_eq!(
            ml_kem_768_public_key_is_reduced(&ek),
            passed,
            "ek check {}",
            vector["tcId"]
        );
        let library = ml_kem::Key::<ml_kem_768::EncapsulationKey>::try_from(ek.as_slice())
            .ok()
            .and_then(|encoded| <ml_kem_768::EncapsulationKey as TryKeyInit>::new(&encoded).ok())
            .is_some();
        assert_eq!(library, passed, "library ek check {}", vector["tcId"]);
        checked += 1;
    }
    assert_eq!(checked, 9);
}

#[test]
fn backend_generates_a_random_sealed_kem_half_and_opens_all_three_formats() {
    let backend = LocalOneOfOneBackend::new(ColumnEncryption::new([7u8; 32]));
    let key = backend.generate().unwrap();
    let kem = backend.generate_kem().unwrap();
    let again = backend.generate_kem().unwrap();
    // A fresh seed each time, sealed with the versioned seal, never stored
    // in the clear and not derived from the X25519 secret.
    assert_ne!(kem.public_kem_key, again.public_kem_key);
    assert_eq!(kem.sealed_kem_seed[0], 0x01);
    assert_eq!(kem.public_kem_key.len(), ML_KEM_768_PUBLIC_KEY_BYTES);
    assert!(ml_kem_768_public_key_is_reduced(&kem.public_kem_key));

    let metadata = BTreeMap::from([("contentType".to_string(), "text/plain".to_string())]);
    let context = KeyWrapContext {
        purpose: KeyWrapPurpose::NetworkKey,
        network_id: NETWORK,
        key_path: "",
        key_version: 1,
        metadata: Some(&metadata),
    };
    let symmetric = random::<32>();
    let v3 = seal(&key.public_key, &kem.public_kem_key, &symmetric, &context);
    let v2 =
        wrap_to_public_key_with_context(&key.public_key, &symmetric, &context, KeyWrapVersion::V2)
            .unwrap();
    let v1 = wrap_to_public_key(&key.public_key, &symmetric).unwrap();
    for wrapped in [&v3, &v2, &v1] {
        assert_eq!(
            backend
                .unwrap_hybrid(
                    &key.sealed_private_key,
                    &kem.sealed_kem_seed,
                    wrapped,
                    &context
                )
                .unwrap(),
            symmetric
        );
    }
    // v1 and v2 still open through the X25519-only path; v3 does not.
    assert_eq!(
        backend
            .unwrap(&key.sealed_private_key, &v2, &context)
            .unwrap(),
        symmetric
    );
    assert_eq!(
        backend
            .unwrap(&key.sealed_private_key, &v1, &context)
            .unwrap(),
        symmetric
    );
    assert!(matches!(
        backend.unwrap(&key.sealed_private_key, &v3, &context),
        Err(KeyBackendError::KemUnavailable)
    ));
    // Another network's ML-KEM half does not open it.
    assert!(backend
        .unwrap_hybrid(
            &key.sealed_private_key,
            &again.sealed_kem_seed,
            &v3,
            &context
        )
        .is_err());
}

#[test]
fn backend_refuses_a_kem_seed_that_is_not_a_sealed_64_byte_seed() {
    let sealer = ColumnEncryption::new([7u8; 32]);
    let backend = LocalOneOfOneBackend::new(ColumnEncryption::new([7u8; 32]));
    let key = backend.generate().unwrap();
    let kem = backend.generate_kem().unwrap();
    let context = KeyWrapContext {
        purpose: KeyWrapPurpose::NetworkKey,
        network_id: NETWORK,
        key_path: "",
        key_version: 1,
        metadata: None,
    };
    let v3 = seal(&key.public_key, &kem.public_kem_key, &[9u8; 32], &context);
    let short = sealer.encrypt_legacy(&[1u8; 32]);
    let other_seal = ColumnEncryption::new([8u8; 32]).encrypt_legacy(&[1u8; 64]);
    for bad in [short, other_seal, vec![1u8; 64], Vec::new()] {
        assert!(matches!(
            backend.unwrap_hybrid(&key.sealed_private_key, &bad, &v3, &context),
            Err(KeyBackendError::SealedKeyUnreadable)
        ));
    }
}

#[test]
fn v3_checks_every_context_field_before_opening() {
    let secret = StaticSecret::random_from_rng(OsRng);
    let kem_seed = KemSeed::from_zeroizing(Zeroizing::new(random()));
    let metadata = BTreeMap::from([("app".to_string(), "notes".to_string())]);
    let context = KeyWrapContext {
        purpose: KeyWrapPurpose::NetworkKey,
        network_id: NETWORK,
        key_path: "docs/alpha",
        key_version: 2,
        metadata: Some(&metadata),
    };
    let wrapped = seal(
        PublicKey::from(&secret).as_bytes(),
        &kem_seed.public_key(),
        &[5u8; 32],
        &context,
    );
    assert_eq!(
        open_wrapped_key_v3(&secret, &kem_seed, &wrapped, &context).unwrap(),
        [5u8; 32]
    );
    let other_metadata = BTreeMap::from([("app".to_string(), "mail".to_string())]);
    for wrong in [
        KeyWrapContext {
            purpose: KeyWrapPurpose::ReceiverKey,
            ..context
        },
        KeyWrapContext {
            network_id: "urn:tinycloud:encryption:did:key:z6Mk:other",
            ..context
        },
        KeyWrapContext {
            key_path: "docs/beta",
            ..context
        },
        KeyWrapContext {
            key_version: 1,
            ..context
        },
        KeyWrapContext {
            metadata: Some(&other_metadata),
            ..context
        },
        KeyWrapContext {
            key_version: 0,
            ..context
        },
    ] {
        assert!(open_wrapped_key_v3(&secret, &kem_seed, &wrapped, &wrong).is_err());
    }
    // No outer metadata: the carried map is authenticated, not compared.
    assert!(open_wrapped_key_v3(
        &secret,
        &kem_seed,
        &wrapped,
        &KeyWrapContext {
            metadata: None,
            ..context
        }
    )
    .is_ok());
    // Every truncation fails closed.
    for length in [0, 4, 8, 100, wrapped.len() - 17, wrapped.len() - 1] {
        assert!(open_wrapped_key_v3(&secret, &kem_seed, &wrapped[..length], &context).is_err());
    }
}

#[test]
fn v3_is_detected_by_magic_and_never_written_for_a_receiver() {
    assert_eq!(wrapped_key_version(b"TCW3...."), KeyWrapVersion::V3);
    assert_eq!(wrapped_key_version(b"TCW2...."), KeyWrapVersion::V2);
    assert_eq!(wrapped_key_version(b"TCW1...."), KeyWrapVersion::V1);
    assert_eq!(KeyWrapVersion::V3.alg(), ALG_X25519_MLKEM768_HKDF_AES256GCM);
    let receiver = StaticSecret::random_from_rng(OsRng);
    let context = KeyWrapContext {
        purpose: KeyWrapPurpose::ReceiverKey,
        network_id: NETWORK,
        key_path: "",
        key_version: 1,
        metadata: None,
    };
    assert!(matches!(
        wrap_to_public_key_with_context(
            PublicKey::from(&receiver).as_bytes(),
            &[1u8; 32],
            &context,
            KeyWrapVersion::V3
        ),
        Err(KeyBackendError::KemUnavailable)
    ));
    // v1 writers never emit an ephemeral key that reads as a v2 or v3 frame.
    for _ in 0..64 {
        let wrapped =
            wrap_to_public_key(PublicKey::from(&receiver).as_bytes(), &[1u8; 32]).unwrap();
        assert_eq!(wrapped_key_version(&wrapped), KeyWrapVersion::V1);
    }
}

#[test]
fn v3_seal_refuses_a_malformed_kem_key() {
    let secret = StaticSecret::random_from_rng(OsRng);
    let context = KeyWrapContext {
        purpose: KeyWrapPurpose::NetworkKey,
        network_id: NETWORK,
        key_path: "",
        key_version: 1,
        metadata: None,
    };
    let good = KemSeed::from_zeroizing(Zeroizing::new(random())).public_key();
    let mut unreduced = good.clone();
    unreduced[0] = 0xff;
    unreduced[1] |= 0x0f;
    for bad in [unreduced, good[..1183].to_vec(), Vec::new()] {
        assert!(!ml_kem_768_public_key_is_reduced(&bad));
        let ephemeral = StaticSecret::random_from_rng(OsRng);
        assert!(matches!(
            wrap_v3_with_material(
                PublicKey::from(&secret).as_bytes(),
                &bad,
                &[1u8; 32],
                &context,
                &V3SealMaterial {
                    ephemeral: &ephemeral,
                    salt: &random(),
                    nonce: &random(),
                    kem_message: &random(),
                },
            ),
            Err(KeyBackendError::InvalidPublicKey)
        ));
    }
    // The encapsulation key a seed generates round-trips through export.
    let seed = KemSeed::from_zeroizing(Zeroizing::new(random()));
    let encoded =
        ml_kem::Key::<ml_kem_768::EncapsulationKey>::try_from(seed.public_key().as_slice())
            .unwrap();
    assert_eq!(
        <ml_kem_768::EncapsulationKey as TryKeyInit>::new(&encoded)
            .unwrap()
            .to_bytes()
            .to_vec(),
        seed.public_key()
    );
}

#[test]
fn v3_carries_exactly_one_32_byte_key() {
    let secret = StaticSecret::random_from_rng(OsRng);
    let kem_seed = KemSeed::from_zeroizing(Zeroizing::new(random()));
    let context = KeyWrapContext {
        purpose: KeyWrapPurpose::NetworkKey,
        network_id: NETWORK,
        key_path: "",
        key_version: 1,
        metadata: None,
    };
    let ephemeral = StaticSecret::random_from_rng(OsRng);
    for plaintext in [&[7u8; 31][..], &[7u8; 33][..], &[][..]] {
        assert!(wrap_v3_with_material(
            PublicKey::from(&secret).as_bytes(),
            &kem_seed.public_key(),
            plaintext,
            &context,
            &V3SealMaterial {
                ephemeral: &ephemeral,
                salt: &random(),
                nonce: &random(),
                kem_message: &random(),
            },
        )
        .is_err());
    }
    let wrapped = seal(
        PublicKey::from(&secret).as_bytes(),
        &kem_seed.public_key(),
        &[7u8; 32],
        &context,
    );
    assert_eq!(
        open_wrapped_key_v3(&secret, &kem_seed, &wrapped, &context).unwrap(),
        [7u8; 32]
    );
    let mut longer = wrapped.clone();
    longer.push(0);
    let shorter = &wrapped[..wrapped.len() - 1];
    for frame in [&longer[..], shorter] {
        assert!(matches!(
            open_wrapped_key_v3(&secret, &kem_seed, frame, &context),
            Err(KeyBackendError::InvalidWrappedKey)
        ));
    }
}
