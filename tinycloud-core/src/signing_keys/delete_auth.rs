//! Owner-signed direct authorization for `tinycloud.signing/key.delete`.

use sea_orm::ConnectionTrait;
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use tinycloud_auth::{
    cacaos::siwe::{encode_eip55, Message},
    siwe_recap::{Capability as Recap, VerificationError, RESOURCE_PREFIX},
};

use crate::{
    did_resolution::verify_ucan_signature, encryption_network::canonical::canonical_hash,
    hash::hash, util::InvocationInfo,
};

use super::{
    key_id::{
        self, validate_canonical_signing_owner, SigningKeyLocation, SigningResource,
        SIGNING_KEY_DELETE_ACTION, SIGNING_NAMESPACE, SIGNING_URN_PREFIX,
    },
    owner_auth::{
        check_cacao_lifetime, check_nonce, check_ucan_lifetime, decode_owner_credential,
        owner_kind, prune_and_consume_nonce, DecodedOwnerCredential, NoRecapCaveat,
        NonceConsumeError, OwnerKind,
    },
    service::SigningServiceError,
};

pub const SIGNING_KEY_DELETE_URI_PREFIX: &str = "urn:tinycloud:signing:key-delete:";
pub const SIGNING_KEY_DELETE_FACT_TYPE: &str = "tinycloud.signing.key-delete/v1";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningKeyDeleteFacts {
    #[serde(rename = "type")]
    pub fact_type: String,
    pub target_node: String,
    pub owner_did: String,
    pub key_path: String,
    pub nonce: String,
    pub body_hash: String,
}

fn refuse(detail: &str) -> SigningServiceError {
    SigningServiceError::OwnerOnly(detail.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningDeleteTarget {
    location: SigningKeyLocation,
    prefix: bool,
}

impl SigningDeleteTarget {
    pub fn parse(owner_did: &str, body_key_path: &str) -> Result<Self, SigningServiceError> {
        let canonical_owner = validate_canonical_signing_owner(owner_did).map_err(|_| {
            SigningServiceError::InvalidInput("invalid or non-canonical owner DID".to_string())
        })?;
        if let Some(stripped) = body_key_path.strip_suffix('/') {
            let urn =
                format!("{SIGNING_URN_PREFIX}{canonical_owner}:{SIGNING_NAMESPACE}/{stripped}/");
            let parsed = key_id::parse(&urn)
                .map_err(|e| SigningServiceError::InvalidKeyPath(e.to_string()))?;
            let SigningResource::Prefix(location) = parsed else {
                return Err(SigningServiceError::InvalidKeyPath(
                    "expected signing key prefix".to_string(),
                ));
            };
            Ok(Self {
                location,
                prefix: true,
            })
        } else {
            let location = SigningKeyLocation::new(&canonical_owner, body_key_path)
                .map_err(|e| SigningServiceError::InvalidKeyPath(e.to_string()))?;
            Ok(Self {
                location,
                prefix: false,
            })
        }
    }

    pub fn is_prefix(&self) -> bool {
        self.prefix
    }

    pub fn location(&self) -> &SigningKeyLocation {
        &self.location
    }

    pub fn key_path(&self) -> String {
        if self.prefix {
            format!("{}/", self.location.path())
        } else {
            self.location.path().to_string()
        }
    }

    pub fn urn(&self) -> String {
        if self.prefix {
            self.location.prefix_urn()
        } else {
            self.location.key_urn()
        }
    }

    pub fn siwe_statement(&self) -> Result<String, SigningServiceError> {
        let lead = if self.prefix {
            format!("Delete all TinyCloud signing keys under {}.", self.urn())
        } else {
            format!("Delete the TinyCloud signing key {}.", self.urn())
        };
        let mut recap = Recap::<Value>::default();
        recap
            .with_action_convert(
                self.urn(),
                SIGNING_KEY_DELETE_ACTION,
                Vec::<std::collections::BTreeMap<String, Value>>::new(),
            )
            .map_err(|_| refuse("the signing delete target cannot be stated"))?;
        Ok(format!("{lead} {}", recap.to_statement()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSigningDelete {
    pub owner: String,
    pub nonces: Vec<String>,
    pub exp: i64,
    pub auth_cid: String,
}

async fn verify_ucan(
    info: &InvocationInfo,
    node_did: &str,
    target: &SigningDeleteTarget,
    body_value: &Value,
    now: i64,
) -> Result<(Vec<String>, i64), SigningServiceError> {
    verify_ucan_signature(&info.invocation)
        .await
        .map_err(|_| refuse("invocation signature is invalid"))?;
    if info.invoker != target.location().owner_did() {
        return Err(refuse("the invoker is not the key owner"));
    }
    if !info.parents.is_empty() {
        return Err(refuse("a delete invocation cites no proofs"));
    }
    let payload = info.invocation.payload();
    if payload.audience != node_did {
        return Err(refuse("the invocation audience is not this node"));
    }
    let [cap] = info.capabilities.as_slice() else {
        return Err(refuse("a delete invocation carries exactly one capability"));
    };
    if cap.ability.to_string() != SIGNING_KEY_DELETE_ACTION
        || cap.resource.to_string() != target.urn()
        || !super::key_id::caveats_are_empty(&cap.caveats)
    {
        return Err(refuse(
            "the capability is not signing/key.delete on the requested target",
        ));
    }
    let fact = payload
        .facts
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|f| f.get("type").and_then(Value::as_str) == Some(SIGNING_KEY_DELETE_FACT_TYPE))
        .ok_or_else(|| refuse("tinycloud.signing.key-delete/v1 facts are missing"))?;
    let facts: SigningKeyDeleteFacts = serde_json::from_value(fact.clone())
        .map_err(|_| refuse("tinycloud.signing.key-delete/v1 facts are malformed"))?;
    if facts.fact_type != SIGNING_KEY_DELETE_FACT_TYPE
        || facts.target_node != node_did
        || facts.owner_did != target.location().owner_did()
        || facts.key_path != target.key_path()
    {
        return Err(refuse(
            "the signing key-delete facts do not match the request",
        ));
    }
    if let Some(body_nonce) = body_value.get("nonce").and_then(Value::as_str) {
        if body_nonce != facts.nonce {
            return Err(refuse("the delete nonce fact does not match the body"));
        }
    }
    if facts.body_hash != canonical_hash(body_value) {
        return Err(refuse(
            "the signing key-delete bodyHash does not match the body",
        ));
    }
    let exp = payload.expiration.as_seconds() as i64;
    let nbf = payload.not_before.map(|t| t.as_seconds() as i64);
    check_ucan_lifetime(nbf, exp, now).map_err(refuse)?;
    check_nonce(&facts.nonce).map_err(refuse)?;
    let mut nonces = vec![facts.nonce];
    if let Some(ucan_nonce) = payload.nonce.as_deref() {
        check_nonce(ucan_nonce).map_err(refuse)?;
        if ucan_nonce != nonces[0] {
            nonces.push(ucan_nonce.to_string());
        }
    }
    Ok((nonces, exp))
}

async fn verify_cacao(
    cacao: &tinycloud_auth::cacaos::siwe_cacao::SiweCacao,
    node_did: &str,
    target: &SigningDeleteTarget,
    now: i64,
) -> Result<(Vec<String>, i64), SigningServiceError> {
    cacao
        .verify()
        .await
        .map_err(|_| refuse("SIWE signature is invalid"))?;
    let message: Message = cacao
        .payload()
        .clone()
        .try_into()
        .map_err(|_| refuse("SIWE issuer is not a did:pkh:eip155 account"))?;
    let signer = format!(
        "did:pkh:eip155:{}:0x{}",
        message.chain_id,
        encode_eip55(&message.address)
    );
    if signer != target.location().owner_did() {
        return Err(refuse("the SIWE signer is not the key owner"));
    }
    let [resource] = message.resources.as_slice() else {
        return Err(refuse("the SIWE message carries exactly one resource"));
    };
    if !resource.as_str().starts_with(RESOURCE_PREFIX) {
        return Err(refuse("the SIWE resource is not a ReCap"));
    }
    let recap = Recap::<NoRecapCaveat>::extract_and_verify(&message)
        .map_err(|err| match err {
            VerificationError::IncorrectStatement(_) => {
                refuse("the SIWE statement does not state the delete")
            }
            VerificationError::Decoding(_) => {
                refuse("the SIWE ReCap is malformed or carries caveats")
            }
        })?
        .ok_or_else(|| refuse("the SIWE message carries no ReCap"))?;
    if !recap.proof().is_empty() {
        return Err(refuse("a delete ReCap cites no proofs"));
    }
    let mut caps = recap.abilities().iter();
    let (Some((urn, abilities)), None) = (caps.next(), caps.next()) else {
        return Err(refuse("the ReCap names exactly one resource"));
    };
    let mut names = abilities.keys();
    let (Some(ability), None) = (names.next(), names.next()) else {
        return Err(refuse("the ReCap names exactly one ability"));
    };
    if ability.to_string() != SIGNING_KEY_DELETE_ACTION || urn.as_str() != target.urn() {
        return Err(refuse(
            "the ReCap is not signing/key.delete on the requested target",
        ));
    }
    if message.uri.as_str() != format!("{SIGNING_KEY_DELETE_URI_PREFIX}{node_did}") {
        return Err(refuse("the SIWE uri does not name this node"));
    }
    if message.statement.as_deref() != Some(target.siwe_statement()?.as_str()) {
        return Err(refuse("the SIWE statement does not state the delete"));
    }
    let seconds = |t: &tinycloud_auth::cacaos::siwe::TimeStamp| -> i64 {
        let instant: &OffsetDateTime = t.as_ref();
        instant.unix_timestamp()
    };
    let iat = seconds(&message.issued_at);
    let exp = message
        .expiration_time
        .as_ref()
        .map(seconds)
        .ok_or_else(|| refuse("the SIWE message has no expiration"))?;
    let nbf = message.not_before.as_ref().map(seconds);
    check_cacao_lifetime(iat, nbf, exp, now).map_err(refuse)?;
    check_nonce(&message.nonce).map_err(refuse)?;
    Ok((vec![message.nonce.clone()], exp))
}

/// Extracts the canonical owner DID directly from an owner delete authorization header.
pub fn owner_from_delete_header(header: &str) -> Result<String, SigningServiceError> {
    let (credential, _) = decode_owner_credential(header).map_err(refuse)?;
    match credential {
        DecodedOwnerCredential::Ucan(info) => validate_canonical_signing_owner(&info.invoker)
            .map_err(|_| refuse("the invoker is not a valid canonical signing owner DID")),
        DecodedOwnerCredential::Cacao(cacao) => {
            let message: Message = cacao
                .payload()
                .clone()
                .try_into()
                .map_err(|_| refuse("SIWE issuer is not a did:pkh:eip155 account"))?;
            let signer = format!(
                "did:pkh:eip155:{}:0x{}",
                message.chain_id,
                encode_eip55(&message.address)
            );
            validate_canonical_signing_owner(&signer)
                .map_err(|_| refuse("the SIWE signer is not a canonical signing owner DID"))
        }
    }
}

pub async fn verify_owner_delete(
    header: &str,
    node_did: &str,
    target: &SigningDeleteTarget,
    body_value: &Value,
    now: i64,
) -> Result<VerifiedSigningDelete, SigningServiceError> {
    let owner = target.location().owner_did();
    let (credential, canonical) = decode_owner_credential(header).map_err(refuse)?;
    let auth_cid = hash(&canonical).to_cid(0x55).to_string();
    let (nonces, exp) = match (credential, owner_kind(owner).map_err(refuse)?) {
        (DecodedOwnerCredential::Ucan(info), OwnerKind::DidKey) => {
            verify_ucan(&info, node_did, target, body_value, now).await?
        }
        (DecodedOwnerCredential::Cacao(cacao), OwnerKind::DidPkh) => {
            verify_cacao(&cacao, node_did, target, now).await?
        }
        _ => {
            return Err(refuse(
                "the credential type does not match the key owner's DID method",
            ))
        }
    };
    Ok(VerifiedSigningDelete {
        owner: owner.to_string(),
        nonces,
        exp,
        auth_cid,
    })
}

pub async fn authorize_owner_delete<C: ConnectionTrait>(
    conn: &C,
    header: &str,
    node_did: &str,
    target: &SigningDeleteTarget,
    body_value: &Value,
) -> Result<VerifiedSigningDelete, SigningServiceError> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let verified = verify_owner_delete(header, node_did, target, body_value, now).await?;
    for nonce in &verified.nonces {
        prune_and_consume_nonce(conn, &verified.owner, nonce, verified.exp, now)
            .await
            .map_err(|err| match err {
                NonceConsumeError::Replay => {
                    refuse("nonce_replayed: the credential nonce was already used")
                }
                NonceConsumeError::Clock => refuse("the clock is out of range"),
                NonceConsumeError::Db(db) => SigningServiceError::Db(db),
            })?;
    }
    Ok(verified)
}
