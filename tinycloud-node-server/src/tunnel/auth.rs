//! First-frame compact UCAN authentication message for the tunnel relay.
//!
//! Sent as the first WebSocket text frame on `wss://.../v1/tunnel/{name}`:
//! `{"type":"auth","authorization":"<compact UCAN>"}`.

use serde::Serialize;
use tinycloud_core::keys::Keypair;

use crate::link::auth::{sign_compact_ucan, UcanInvocation};
use crate::link::client::encode_path_segment;
use crate::link::state::LinkAuthState;
use crate::link::LinkError;

pub const AUTH_FRAME_TYPE: &str = "auth";

/// First WebSocket text frame sent on `wss://.../v1/tunnel/{name}`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TunnelAuthFrame {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub authorization: String,
}

/// Build a signed first-frame compact UCAN auth message for `name` using
/// `auth` and a fresh single-use `nonce` from `POST /api/v1/nonce`.
pub fn build_auth_frame(
    keypair: &Keypair,
    auth: &LinkAuthState,
    name: &str,
    nonce: &str,
) -> Result<TunnelAuthFrame, LinkError> {
    let path = format!("/v1/tunnel/{}", encode_path_segment(name));
    let resource_path = format!("names/{name}");
    let authorization = sign_compact_ucan(
        keypair,
        &UcanInvocation {
            root_did: &auth.root_did,
            node_did: &auth.node_did,
            delegation_cid: &auth.delegation_cid,
            resource_path: &resource_path,
            ability: "tinycloud.link/tunnel",
            method: "CONNECT",
            path: &path,
            body: &[],
            nonce,
        },
    )?;
    Ok(TunnelAuthFrame {
        kind: AUTH_FRAME_TYPE,
        authorization,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};
    use libp2p_identity::ed25519 as ed25519_libp2p;
    use serde_json::Value;
    use tinycloud_core::keys::public_key_to_did_key;

    fn seed_keypair(seed: u8) -> (Keypair, String) {
        let sk = ed25519_libp2p::SecretKey::try_from_bytes([seed; 32]).expect("32 bytes");
        let ed_kp = ed25519_libp2p::Keypair::from(sk);
        let kp: Keypair = ed_kp.into();
        let did = public_key_to_did_key(kp.public());
        (kp, did)
    }

    fn verifying_key_from_did_key(did: &str) -> VerifyingKey {
        let multibase = did.strip_prefix("did:key:z").expect("did:key:z");
        let bytes = bs58::decode(multibase)
            .with_alphabet(bs58::Alphabet::BITCOIN)
            .into_vec()
            .expect("base58 decode");
        assert_eq!(bytes.len(), 34);
        assert_eq!(&bytes[..2], &[0xed, 0x01]);
        let pk: [u8; 32] = bytes[2..].try_into().unwrap();
        VerifyingKey::from_bytes(&pk).expect("valid Ed25519 key")
    }

    #[::core::prelude::v1::test]
    fn tunnel_auth_frame_builds_verifiable_compact_ucan() {
        let (kp, node_did) = seed_keypair(21);
        let auth = LinkAuthState {
            version: 1,
            service_url: "https://api.tinycloud.link".to_string(),
            delegation_cid: "bagaaiera_tunnel_cid".to_string(),
            root_did: "did:pkh:eip155:1:0x1111111111111111111111111111111111111111".to_string(),
            node_did: node_did.clone(),
            issued_at: "2026-12-01T00:00:00Z".to_string(),
            expires_at: "2027-03-01T00:00:00Z".to_string(),
            tos_version: "2026-11-01".to_string(),
        };

        let frame = build_auth_frame(&kp, &auth, "my-tunnel", "nonce-xyz").unwrap();
        assert_eq!(frame.kind, "auth");

        let serialized: Value = serde_json::to_value(&frame).unwrap();
        assert_eq!(serialized["type"], "auth");
        assert_eq!(serialized["authorization"], frame.authorization);

        let parts: Vec<&str> = frame.authorization.split('.').collect();
        assert_eq!(parts.len(), 3);

        let payload_bytes = base64::decode_config(parts[1], base64::URL_SAFE_NO_PAD).unwrap();
        let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(payload["aud"], "did:web:tinycloud.link");
        assert_eq!(payload["nnc"], "nonce-xyz");
        assert_eq!(payload["prf"][0], "bagaaiera_tunnel_cid");
        assert_eq!(payload["fct"][0]["method"], "CONNECT");
        assert_eq!(payload["fct"][0]["path"], "/v1/tunnel/my-tunnel");
        assert_eq!(
            payload["fct"][0]["bodySha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let expected_resource = format!("tinycloud:link:{}/names/my-tunnel", auth.root_did);
        assert!(payload["att"][expected_resource]["tinycloud.link/tunnel"].is_array());

        let sig_bytes = base64::decode_config(parts[2], base64::URL_SAFE_NO_PAD).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let vk = verifying_key_from_did_key(&node_did);
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify_strict(signing_input.as_bytes(), &sig)
            .expect("compact UCAN signature must verify");
    }
}
