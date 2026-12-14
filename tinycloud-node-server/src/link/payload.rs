//! JSON request bodies for the `tinycloud.link` HTTP API.
//!
//! Compact UCAN authentication binds each request to the SHA-256 of the exact
//! wire body bytes, so callers serialize these bodies once into `Vec<u8>` via
//! [`to_json_bytes`] and pass those exact bytes to both UCAN signing and the
//! HTTP request builder.

use serde::{Deserialize, Serialize};

use super::LinkError;

/// Body sent as `POST /api/v1/nonce`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NonceRequestBody {
    pub node: String,
}

/// Body sent as `PUT /v1/names/{name}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NameClaimBody {
    #[serde(rename = "lanIps")]
    pub lan_ips: Vec<String>,
}

/// Body sent as `POST /v1/certs/{name}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CertRequestBody {
    pub csr: String,
}

pub fn to_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, LinkError> {
    serde_json::to_vec(value).map_err(|err| LinkError::Signing(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[::core::prelude::v1::test]
    fn nonce_request_body_serializes_expected_json() {
        let bytes = to_json_bytes(&NonceRequestBody {
            node: "did:key:z6MkTest".to_string(),
        })
        .unwrap();
        assert_eq!(bytes, br#"{"node":"did:key:z6MkTest"}"#);
    }

    #[::core::prelude::v1::test]
    fn name_claim_body_serializes_expected_json() {
        let bytes = to_json_bytes(&NameClaimBody {
            lan_ips: vec!["192.168.1.20".to_string()],
        })
        .unwrap();
        assert_eq!(bytes, br#"{"lanIps":["192.168.1.20"]}"#);
    }

    #[::core::prelude::v1::test]
    fn cert_request_body_serializes_expected_json() {
        let bytes = to_json_bytes(&CertRequestBody {
            csr: "-----BEGIN CERTIFICATE REQUEST-----\nabc\n-----END CERTIFICATE REQUEST-----"
                .to_string(),
        })
        .unwrap();
        assert_eq!(
            bytes,
            br#"{"csr":"-----BEGIN CERTIFICATE REQUEST-----\nabc\n-----END CERTIFICATE REQUEST-----"}"#
        );
    }
}
