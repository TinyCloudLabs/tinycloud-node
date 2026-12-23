//! The tokens nodes send each other: a UCAN one node signs with its own
//! Ed25519 `did:key`, addressed to the other and valid for a short time.
//!
//! A token stands on its own. A stored grant, such as the link from the key a
//! node hands out for a space to its DID, has a parent and lasts for years,
//! and is never taken for a request.
use serde_json::{Map, Value};
use time::OffsetDateTime;
use tinycloud_auth::{
    authorization::TinyCloudInvocation, resource::SpaceId, share_email_evidence::did_key_public_key,
};
use tinycloud_core::{
    did_resolution::verify_ucan_signature, host_grant::plain_did, host_log::HOST_LINK_NONCE,
};

/// Furthest ahead a token may expire. Nodes sign for a minute; the rest is
/// for clocks that differ.
const MAX_LIFETIME_SECS: f64 = 5.0 * 60.0;

/// A checked token from another node.
pub struct PeerToken {
    pub peer_did: String,
    ucan: TinyCloudInvocation,
}

impl PeerToken {
    /// Check `token` as a request or answer addressed to `audience`.
    pub async fn verify(token: &str, audience: &str) -> Result<Self, &'static str> {
        let ucan = TinyCloudInvocation::decode(token).map_err(|_| "Invalid UCAN token")?;
        let payload = ucan.payload();
        let peer_did = plain_did(payload.issuer.as_str()).to_string();
        if did_key_public_key(&peer_did).is_err() {
            return Err("Peer issuer must be an Ed25519 did:key");
        }
        if payload.audience.as_str() != audience {
            return Err("UCAN audience mismatch");
        }
        if payload.validate_time(None).is_err() {
            return Err("UCAN expired or not yet valid");
        }
        let latest = OffsetDateTime::now_utc().unix_timestamp() as f64 + MAX_LIFETIME_SECS;
        if payload.expiration.as_seconds() > latest {
            return Err("UCAN is valid for too long");
        }
        if !payload.proof.is_empty() || payload.nonce.as_deref() == Some(HOST_LINK_NONCE) {
            return Err("UCAN is not a peer request");
        }
        verify_ucan_signature(&ucan)
            .await
            .map_err(|_| "Invalid UCAN signature")?;
        Ok(Self { peer_did, ucan })
    }

    /// Whether the token grants `ability` on `space`.
    pub fn grants(&self, space: &SpaceId, ability: &str) -> bool {
        let space = space.to_string();
        let space_resource = format!("{space}/space");
        self.ucan
            .payload()
            .attenuation
            .abilities()
            .iter()
            .any(|(resource, actions)| {
                let resource = resource.as_str();
                (resource == space || resource == space_resource)
                    && actions
                        .iter()
                        .any(|(granted, _)| granted.as_ref() == ability)
            })
    }

    /// The signed fact of this `type`.
    pub fn fact(&self, kind: &str) -> Option<&Map<String, Value>> {
        self.ucan
            .payload()
            .facts
            .iter()
            .flatten()
            .filter_map(|fact| fact.as_object())
            .find(|fact| fact.get("type").and_then(Value::as_str) == Some(kind))
    }
}
