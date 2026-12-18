use crate::resource::ResourceId;
use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use cacaos::siwe_cacao::SiweCacao;
use iri_string::types::UriString;
use iri_string::validate::Error as UriStringError;
use ssi::{
    claims::jwt::NumericDate,
    dids::{DIDBuf, DIDURLBuf, InvalidDID, InvalidDIDURL},
    jwk::JWK,
    ucan::{Payload, Ucan},
};
use std::str::FromStr;
use time::error::ComponentRange as TimestampRangeError;
use ucan_capabilities_object::Ability;
use uuid::Uuid;

pub use ipld_core::cid::Cid;
use serde_ipld_dagcbor;

pub trait HeaderEncode {
    fn encode(&self) -> Result<String, EncodingError>;
    fn decode(s: &str) -> Result<(Self, Vec<u8>), EncodingError>
    where
        Self: Sized;
}

#[derive(Clone, Debug)]
pub enum TinyCloudDelegation {
    Ucan(Box<Ucan>),
    Cacao(Box<SiweCacao>),
}

impl HeaderEncode for TinyCloudDelegation {
    fn encode(&self) -> Result<String, EncodingError> {
        Ok(match self {
            Self::Ucan(u) => u.encode()?,
            Self::Cacao(c) => {
                // Use the imported engine and trait method
                URL_SAFE.encode(serde_ipld_dagcbor::to_vec(c)?)
            }
        })
    }

    fn decode(s: &str) -> Result<(Self, Vec<u8>), EncodingError> {
        Ok(if s.contains('.') {
            (
                Self::Ucan(Box::new(Ucan::decode(s)?)),
                s.as_bytes().to_vec(),
            )
        } else {
            // Signature decoding canonicalizes v; payload serialization uses the
            // verifier's parsed issuer. Hash, persistence and revocation lookup
            // must all use these same canonical DAG-CBOR bytes.
            let v = URL_SAFE.decode(s)?;
            let cacao: SiweCacao = serde_ipld_dagcbor::from_slice(&v)?;
            let canonical = serde_ipld_dagcbor::to_vec(&cacao)?;
            (
                Self::Cacao(Box::new(cacao)),
                if canonical == v { v } else { canonical },
            )
        })
    }
}

impl TinyCloudDelegation {
    pub fn from_bytes(b: &[u8]) -> Result<Self, EncodingError> {
        match serde_ipld_dagcbor::from_slice(b) {
            Ok(cacao) => Ok(Self::Cacao(Box::new(cacao))),
            Err(_) => Ok(Self::Ucan(Box::new(Ucan::decode(
                &String::from_utf8_lossy(b),
            )?))),
        }
    }
}

// turn everything into url safe, b64-cacao or jwt

pub type TinyCloudInvocation = Ucan;

impl HeaderEncode for TinyCloudInvocation {
    fn encode(&self) -> Result<String, EncodingError> {
        Ok(self.encode()?)
    }
    fn decode(s: &str) -> Result<(Self, Vec<u8>), EncodingError> {
        Ok((Self::decode(s)?, s.as_bytes().to_vec()))
    }
}

#[derive(Debug, Clone)]
pub enum TinyCloudRevocation {
    Cacao(Box<SiweCacao>),
    /// W1 (audit P0 finding 5): did:key/UCAN-format revocation. Issued by a
    /// Grant Issuer or other did:key principal authorized to revoke. The
    /// UCAN payload's `attenuation` MUST cite the revoked delegation CID
    /// via the conventional `urn:cid:<cid>` resource form; the audience
    /// MUST be `ucan:<cid>` so existing parsing still resolves a target.
    Ucan(Box<Ucan>),
}

impl HeaderEncode for TinyCloudRevocation {
    fn encode(&self) -> Result<String, EncodingError> {
        match self {
            // Use the imported engine and trait method
            Self::Cacao(c) => Ok(URL_SAFE.encode(serde_ipld_dagcbor::to_vec(c)?)),
            Self::Ucan(u) => Ok(u.encode()?),
        }
    }
    fn decode(s: &str) -> Result<(Self, Vec<u8>), EncodingError> {
        if s.contains('.') {
            Ok((
                Self::Ucan(Box::new(Ucan::decode(s)?)),
                s.as_bytes().to_vec(),
            ))
        } else {
            // Use the imported engine and trait method
            let v = URL_SAFE.decode(s)?;
            Ok((
                Self::Cacao(Box::new(serde_ipld_dagcbor::from_slice(&v)?)),
                v,
            ))
        }
    }
}

impl TinyCloudRevocation {
    pub fn from_bytes(b: &[u8]) -> Result<Self, EncodingError> {
        if let Ok(s) = std::str::from_utf8(b) {
            if s.contains('.') {
                if let Ok(ucan) = Ucan::decode(s) {
                    return Ok(Self::Ucan(Box::new(ucan)));
                }
            }
        }
        Ok(Self::Cacao(Box::new(serde_ipld_dagcbor::from_slice(b)?)))
    }
}

/// Optional parameters for creating an invocation.
#[derive(Default)]
pub struct InvocationOptions {
    pub not_before: Option<f64>,
    pub nonce: Option<String>,
    pub facts: Option<Vec<serde_json::Value>>,
    /// Override the proof list for trusted internal composition paths.
    /// Ordinary callers leave this unset and receive the supplied delegation
    /// CID as the invocation proof.
    pub proof: Option<Vec<Cid>>,
}

pub fn make_invocation<A: IntoIterator<Item = Ability>>(
    invocation_target: impl IntoIterator<Item = (ResourceId, A)>,
    delegation: &Cid,
    jwk: &JWK,
    verification_method: &str,
    expiration: f64,
    options: InvocationOptions,
) -> Result<Ucan, InvocationError> {
    make_invocation_from_uris(
        invocation_target
            .into_iter()
            .map(|(resource, abilities)| (resource.as_uri(), abilities)),
        delegation,
        jwk,
        verification_method,
        expiration,
        options,
    )
}

pub fn make_invocation_from_uris<A: IntoIterator<Item = Ability>>(
    invocation_target: impl IntoIterator<Item = (UriString, A)>,
    delegation: &Cid,
    jwk: &JWK,
    verification_method: &str,
    expiration: f64,
    options: InvocationOptions,
) -> Result<Ucan, InvocationError> {
    Ok(Payload {
        issuer: DIDURLBuf::from_str(verification_method)?,
        audience: DIDBuf::from_str(
            verification_method
                .split('#')
                .next()
                .unwrap_or(verification_method),
        )?,
        not_before: options
            .not_before
            .map(NumericDate::try_from_seconds)
            .transpose()?,
        expiration: NumericDate::try_from_seconds(expiration)
            .map_err(InvocationError::NumericDateConversionError)?,
        nonce: Some(
            options
                .nonce
                .unwrap_or_else(|| format!("urn:uuid:{}", Uuid::new_v4())),
        ),
        facts: options.facts,
        proof: options.proof.unwrap_or_else(|| vec![*delegation]),
        attenuation: {
            let mut caps = ucan_capabilities_object::Capabilities::new();
            for (resource, abilities) in invocation_target {
                caps.with_actions(resource, abilities.into_iter().map(|a| (a, [])));
            }
            caps
        },
    }
    .sign(jwk.get_algorithm().unwrap_or_default(), jwk)?)
}

#[derive(Debug, thiserror::Error)]
pub enum InvocationError {
    #[error("Timestamp component out of range: {0}")] // Add variant for ComponentRange
    TimestampRange(#[from] TimestampRangeError),
    #[error("Invalid date format: {0}")]
    NumericDateConversionError(#[from] ssi::claims::jwt::NumericDateConversionError),
    #[error(transparent)]
    UCAN(#[from] ssi::ucan::error::Error),
    #[error(transparent)]
    UriString(#[from] UriStringError),
    #[error("Invalid DID URL: {0}")]
    InvalidDIDURL(#[from] InvalidDIDURL<String>),
    #[error("Invalid DID: {0}")]
    InvalidDID(#[from] InvalidDID<String>),
}

#[derive(Debug, thiserror::Error)]
pub enum EncodingError {
    #[error(transparent)]
    SSIError(#[from] ssi::ucan::error::Error),
    #[error(transparent)]
    IpldEncode(#[from] serde_ipld_dagcbor::EncodeError<std::collections::TryReserveError>),
    #[error(transparent)]
    IpldDecode(#[from] serde_ipld_dagcbor::DecodeError<core::convert::Infallible>),
    #[error(transparent)]
    Base64(#[from] base64::DecodeError),
}

pub enum CapabilitiesQuery {
    All,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::DID_METHODS;

    #[test]
    fn invocation_options_default_mints_nonce() {
        let jwk = JWK::generate_ed25519().expect("jwk");
        let mut verification_method = DID_METHODS.generate(&jwk, "key").expect("did").to_string();
        let fragment = verification_method
            .rsplit_once(':')
            .expect("did has fragment material")
            .1
            .to_string();
        verification_method.push('#');
        verification_method.push_str(&fragment);

        let invocation = make_invocation_from_uris(
            [(
                "tinycloud://example/kv/path".parse::<UriString>().unwrap(),
                ["tinycloud.kv/get".parse::<Ability>().unwrap()],
            )],
            &Cid::default(),
            &jwk,
            &verification_method,
            4_102_444_800.0,
            InvocationOptions::default(),
        )
        .expect("invocation");

        let nonce = invocation
            .payload()
            .nonce
            .as_deref()
            .expect("default invocation nonce");
        assert!(nonce.starts_with("urn:uuid:"));
    }
}
