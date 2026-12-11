//! Key attestations and named-key ML-KEM-768 halves (TC-2518): the shared
//! vectors in `tests/fixtures/key-attestation-v1.json`, which the JavaScript
//! SDK checks too. Every value comes from fixed test material, so the node
//! regenerates the file byte for byte; set `TC_WRITE_KEY_ATTESTATION_FIXTURE=1`
//! to rewrite it after an intended change.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sea_orm::{ConnectOptions, Database};
use sea_orm_migration::MigratorTrait;
use serde_json::{json, Value};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::backend::{
    named_kem_seed, named_key_secret, open_wrapped_key_v3, wrap_v3_with_material, KemSeed, KeySeed,
    KeyWrapContext, KeyWrapPurpose, LocalOneOfOneBackend, V3SealMaterial,
};
use super::canonical::{canonical_hash, canonical_json_bytes, hash_hex};
use super::service::EncryptionService;
use super::types::{NetworkKeyAttestation, ALG_X25519_MLKEM768_HKDF_AES256GCM};
use crate::encryption::ColumnEncryption;
use crate::keys::{public_key_to_did_key, StaticSecret as NodeStaticSecret};
use crate::migrations::Migrator;

const FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/key-attestation-v1.json"
);
const NETWORK: &str = "urn:tinycloud:encryption:did:key:z6Mk:default";
const NODE_SECRET_FILL: u8 = 0x33;
const NETWORK_SECRET_FILL: u8 = 0x41;
const NETWORK_KEM_SEED_FILL: u8 = 0x42;
const DELETABLE_SEED_FILL: u8 = 0x43;
const RECEIVER_SECRET_FILL: u8 = 0x51;
const RECEIVER_KEM_SEED_FILL: u8 = 0x52;
const PLAINTEXT_FILL: u8 = 0x61;

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

/// Fixed seal randomness for vector `index`.
fn material_bytes(index: u8) -> ([u8; 32], [u8; 32], [u8; 12], [u8; 32]) {
    (
        [0x70 + index; 32],
        [0x80 + index; 32],
        [0x90 + index; 12],
        [0xA0 + index; 32],
    )
}

fn seal_fixed(
    index: u8,
    x25519_public: &[u8],
    kem_public: &[u8],
    plaintext: &[u8],
    context: &KeyWrapContext<'_>,
) -> (Vec<u8>, Value) {
    let (ephemeral, salt, nonce, kem_message) = material_bytes(index);
    let ephemeral = StaticSecret::from(ephemeral);
    let wrapped = wrap_v3_with_material(
        x25519_public,
        kem_public,
        plaintext,
        context,
        &V3SealMaterial {
            ephemeral: &ephemeral,
            salt: &salt,
            nonce: &nonce,
            kem_message: &kem_message,
        },
    )
    .unwrap();
    let randomness = json!({
        "ephemeralPrivateKey": b64(ephemeral.as_bytes()),
        "salt": b64(&salt),
        "nonce": b64(&nonce),
        "kemMessage": b64(&kem_message),
    });
    (wrapped, randomness)
}

fn purpose_name(purpose: KeyWrapPurpose) -> &'static str {
    match purpose {
        KeyWrapPurpose::NetworkKey => "network-key",
        KeyWrapPurpose::ReceiverKey => "receiver-key",
    }
}

fn context_json(context: &KeyWrapContext<'_>) -> Value {
    json!({
        "purpose": purpose_name(context.purpose),
        "networkId": context.network_id,
        "keyPath": context.key_path,
        "keyVersion": context.key_version,
        "metadata": {},
    })
}

async fn node_service() -> EncryptionService {
    let db = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
        .await
        .unwrap();
    Migrator::up(&db, None).await.unwrap();
    let node = NodeStaticSecret::new(vec![NODE_SECRET_FILL; 32])
        .unwrap()
        .node_keypair();
    EncryptionService::new_with_node_keypair(
        db,
        node,
        Arc::new(LocalOneOfOneBackend::new(ColumnEncryption::new(
            [0xABu8; 32],
        ))),
    )
}

fn attestation_json(attestation: &NetworkKeyAttestation) -> Value {
    serde_json::to_value(attestation).unwrap()
}

/// The fixture the node generates from the fixed material above.
async fn generate() -> Value {
    let service = node_service().await;
    let node = NodeStaticSecret::new(vec![NODE_SECRET_FILL; 32])
        .unwrap()
        .node_keypair();
    let node_id = public_key_to_did_key(node.public());
    let node_public = node.public().try_into_ed25519().unwrap().to_bytes();

    let network_secret = [NETWORK_SECRET_FILL; 32];
    let network_public = PublicKey::from(&StaticSecret::from(network_secret));
    let network_kem_seed = KemSeed::from_zeroizing(Zeroizing::new([NETWORK_KEM_SEED_FILL; 64]));
    let network_kem_public = network_kem_seed.public_key();
    let network_attestation = service
        .sign_key_attestation(
            NETWORK,
            None,
            1,
            network_public.as_bytes(),
            &network_kem_public,
        )
        .unwrap();

    let plaintext = [PLAINTEXT_FILL; 32];
    let mut named = Vec::new();
    let keys: [(&str, Option<[u8; 32]>, i64); 2] = [
        ("apps/notes", None, 1),
        ("secrets/api-token", Some([DELETABLE_SEED_FILL; 32]), 2),
    ];
    for (index, (path, seed, key_version)) in keys.into_iter().enumerate() {
        let urn = format!("{NETWORK}/{path}");
        let key_seed = seed.map(|s| KeySeed::from_zeroizing(Zeroizing::new(s)));
        let secret = named_key_secret(&network_secret, &urn, key_seed.as_ref());
        let public = PublicKey::from(&secret);
        let kem_public = named_kem_seed(&network_kem_seed, &urn, key_seed.as_ref()).public_key();
        let attestation = service
            .sign_key_attestation(
                NETWORK,
                Some(path),
                key_version,
                public.as_bytes(),
                &kem_public,
            )
            .unwrap();
        let context = KeyWrapContext {
            purpose: KeyWrapPurpose::NetworkKey,
            network_id: NETWORK,
            key_path: path,
            key_version,
            metadata: None,
        };
        let (wrapped, randomness) = seal_fixed(
            index as u8,
            public.as_bytes(),
            &kem_public,
            &plaintext,
            &context,
        );
        named.push(json!({
            "keyPath": path,
            "keyUrn": urn,
            "keyVersion": key_version,
            "deletableSeed": seed.map(|seed| b64(&seed)),
            "publicEncryptionKey": b64(public.as_bytes()),
            "publicKemKey": b64(&kem_public),
            "publicKemKeyHash": hash_hex(&kem_public),
            "keyAttestation": attestation_json(&attestation),
            "envelope": {
                "context": context_json(&context),
                "randomness": randomness,
                "wrappedKey": b64(&wrapped),
            },
        }));
    }

    let receiver_secret = [RECEIVER_SECRET_FILL; 32];
    let receiver_public = PublicKey::from(&StaticSecret::from(receiver_secret));
    let receiver_kem_seed = [RECEIVER_KEM_SEED_FILL; 64];
    let receiver_kem_public =
        KemSeed::from_zeroizing(Zeroizing::new(receiver_kem_seed)).public_key();
    let receiver_kem_public_b64 = b64(&receiver_kem_public);
    let mut responses = Vec::new();
    for (index, (path, key_version)) in [("", 1i64), ("secrets/api-token", 2)]
        .into_iter()
        .enumerate()
    {
        let context = KeyWrapContext {
            purpose: KeyWrapPurpose::ReceiverKey,
            network_id: NETWORK,
            key_path: path,
            key_version,
            metadata: None,
        };
        let (wrapped, randomness) = seal_fixed(
            10 + index as u8,
            receiver_public.as_bytes(),
            &receiver_kem_public,
            &plaintext,
            &context,
        );
        responses.push(json!({
            "context": context_json(&context),
            "randomness": randomness,
            "alg": ALG_X25519_MLKEM768_HKDF_AES256GCM,
            "wrappedKey": b64(&wrapped),
        }));
    }

    json!({
        "description": "Key attestation and hybrid receiver vectors (TC-2518). Static public test material from fixed byte fills, generated by the node (key_attestation_tests.rs). Attestations are Ed25519-signed by nodeId over the canonical JSON without nodeSignature. Named keys derive their X25519 and ML-KEM-768 halves from the network secret and network ML-KEM seed (deletable keys also from deletableSeed); each envelope is a v3 seal to the named key with the listed randomness. receiverResponses are v3 seals of plaintext to the hybrid receiver keys, as a decrypt response carries them.",
        "nodeId": node_id,
        "nodePublicKey": b64(&node_public),
        "plaintext": b64(&plaintext),
        "network": {
            "networkId": NETWORK,
            "keyVersion": 1,
            "networkSecret": b64(&network_secret),
            "networkKemSeed": b64(&[NETWORK_KEM_SEED_FILL; 64]),
            "publicEncryptionKey": b64(network_public.as_bytes()),
            "publicKemKey": b64(&network_kem_public),
            "publicKemKeyHash": hash_hex(&network_kem_public),
            "keyAttestation": attestation_json(&network_attestation),
        },
        "namedKeys": named,
        "receiver": {
            "x25519PrivateKey": b64(&receiver_secret),
            "kemSeed": b64(&receiver_kem_seed),
            "publicKey": b64(receiver_public.as_bytes()),
            "kemPublicKey": receiver_kem_public_b64,
            "kemPublicKeyHash": canonical_hash(&Value::String(receiver_kem_public_b64.clone())),
        },
        "receiverResponses": responses,
    })
}

fn fixture_text(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).unwrap();
    text.push('\n');
    text
}

#[tokio::test]
async fn key_attestation_fixture_is_reproduced_by_the_node() {
    let generated = fixture_text(&generate().await);
    if std::env::var_os("TC_WRITE_KEY_ATTESTATION_FIXTURE").is_some() {
        std::fs::write(FIXTURE_PATH, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(FIXTURE_PATH).unwrap();
    assert_eq!(committed, generated, "regenerate key-attestation-v1.json");
}

fn verify_attestation(fixture: &Value, attestation: &Value) {
    let public =
        libp2p::identity::ed25519::PublicKey::try_from_bytes(&unb64(&fixture["nodePublicKey"]))
            .unwrap();
    let mut unsigned = attestation.clone();
    let signature = unb64(
        &unsigned
            .as_object_mut()
            .unwrap()
            .remove("nodeSignature")
            .unwrap(),
    );
    assert!(public.verify(&canonical_json_bytes(&unsigned), &signature));
    assert_eq!(attestation["nodeId"], fixture["nodeId"]);
}

#[test]
fn key_attestation_fixture_attestations_and_named_keys_open() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/key-attestation-v1.json")).unwrap();
    let plaintext = unb64(&fixture["plaintext"]);
    let network = &fixture["network"];
    verify_attestation(&fixture, &network["keyAttestation"]);
    assert_eq!(
        network["keyAttestation"]["publicKemKeyHash"],
        Value::String(hash_hex(&unb64(&network["publicKemKey"])))
    );
    assert!(network["keyAttestation"].get("keyPath").is_none());

    let network_secret: [u8; 32] = unb64(&network["networkSecret"]).try_into().unwrap();
    let network_kem_seed = KemSeed::from_zeroizing(Zeroizing::new(
        unb64(&network["networkKemSeed"]).try_into().unwrap(),
    ));
    for named in fixture["namedKeys"].as_array().unwrap() {
        verify_attestation(&fixture, &named["keyAttestation"]);
        assert_eq!(named["keyAttestation"]["keyPath"], named["keyPath"]);
        let urn = named["keyUrn"].as_str().unwrap();
        let seed = named["deletableSeed"].as_str().map(|seed| {
            KeySeed::from_zeroizing(Zeroizing::new(
                STANDARD.decode(seed).unwrap().try_into().unwrap(),
            ))
        });
        let secret = named_key_secret(&network_secret, urn, seed.as_ref());
        let kem_seed = named_kem_seed(&network_kem_seed, urn, seed.as_ref());
        assert_eq!(kem_seed.public_key(), unb64(&named["publicKemKey"]));
        let metadata = BTreeMap::new();
        let context = KeyWrapContext {
            purpose: KeyWrapPurpose::NetworkKey,
            network_id: NETWORK,
            key_path: named["keyPath"].as_str().unwrap(),
            key_version: named["keyVersion"].as_i64().unwrap(),
            metadata: Some(&metadata),
        };
        let wrapped = unb64(&named["envelope"]["wrappedKey"]);
        assert_eq!(
            open_wrapped_key_v3(&secret, &kem_seed, &wrapped, &context).unwrap(),
            plaintext
        );
        // The network key's halves do not open a named key's wrap.
        assert!(open_wrapped_key_v3(
            &StaticSecret::from(network_secret),
            &network_kem_seed,
            &wrapped,
            &context
        )
        .is_err());
    }
}
