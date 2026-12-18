//! Direct owner-root authorization for node signing-key re-bind proofs.
//! Accepts zero-proof short-TTL owner-root authorizations (same-owner symmetry
//! across `did:pkh` and `did:key`) and never accepts delegated chains.

use sea_orm::ConnectionTrait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use tinycloud_auth::{
    cacaos::siwe::{encode_eip55, Message},
    identity::did_principal_matches,
    share_email_evidence::did_key_public_key,
    siwe_recap::{Capability as Recap, VerificationError, RESOURCE_PREFIX},
};

use crate::{
    did_resolution::verify_ucan_signature, encryption_network::canonical::canonical_hash,
    hash::hash, util::InvocationInfo,
};

use super::{
    kb_jwt::{
        compute_rebind_timestamps, validate_rebind_nonce, validate_source_credential_hash,
        RebindProofKind, RebindTimestampInput, RebindTimestamps,
    },
    key_id::{
        is_valid_witness_audience, validate_canonical_signing_owner, SigningKeyLocation,
        MAX_SIGNING_TTL_SECS, SIGNING_KEY_CREATE_ACTION,
    },
    owner_auth::{
        check_cacao_lifetime, check_nonce, check_ucan_lifetime, decode_owner_credential,
        owner_kind, prune_and_consume_nonce, DecodedOwnerCredential, NoRecapCaveat,
        NonceConsumeError, OwnerKind,
    },
    service::SigningServiceError,
};

pub const SIGNING_REBIND_URI_PREFIX: &str = "urn:tinycloud:signing:rebind:";
pub const SIGNING_REBIND_FACT_TYPE: &str = "signing-rebind/v1";

fn refuse(detail: &str) -> SigningServiceError {
    SigningServiceError::OwnerOnly(detail.to_string())
}

fn default_rebind_proof_type() -> RebindProofKind {
    RebindProofKind::TargetPop
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningRebindRequest {
    #[serde(default = "default_rebind_proof_type")]
    pub proof_type: RebindProofKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_did: Option<String>,
    pub key_path: String,
    pub target_did: String,
    pub witness_audience: String,
    pub nonce: String,
    pub source_credential_hash: String,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebind_window: Option<RebindTimestampInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningRebindFacts {
    #[serde(rename = "type")]
    pub fact_type: String,
    pub target_node: String,
    pub owner_did: String,
    pub key_path: String,
    pub proof_type: RebindProofKind,
    pub target_did: String,
    pub witness_audience: String,
    pub nonce: String,
    pub source_credential_hash: String,
    pub ttl_secs: u64,
    #[serde(default)]
    pub rebind_window: Option<RebindTimestampInput>,
    pub body_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOwnerRebind {
    pub owner: String,
    pub key_path: String,
    pub proof_type: RebindProofKind,
    pub target_did: String,
    pub witness_audience: String,
    pub source_credential_hash: String,
    pub ttl_secs: u64,
    pub auth_nonce: String,
    pub exp: i64,
    pub clamped_exp: i64,
    pub rebind_timestamps: Option<RebindTimestamps>,
    pub auth_cid: String,
}

fn validate_target_did(
    canonical_owner: &str,
    target_did: &str,
) -> Result<String, SigningServiceError> {
    if target_did.starts_with("did:pkh:eip155:") {
        let canonical_target = validate_canonical_signing_owner(target_did)
            .map_err(|_| refuse("targetDid is not a valid canonical did:pkh"))?;
        if !did_principal_matches(&canonical_target, canonical_owner) {
            return Err(refuse("owner_required: did:pkh targetDid must match owner"));
        }
        return Ok(canonical_target);
    }
    if target_did.starts_with("did:key:z") {
        did_key_public_key(target_did)
            .map_err(|_| refuse("did:key targetDid is not a valid Ed25519 key"))?;
        return Ok(target_did.to_string());
    }
    Err(refuse(
        "targetDid must be a valid did:key or same-owner did:pkh",
    ))
}

pub fn rebind_siwe_statement(
    node_did: &str,
    loc: &SigningKeyLocation,
    req: &SigningRebindRequest,
) -> Result<String, SigningServiceError> {
    let mut lead = format!(
        "Authorize TinyCloud signing key re-bind {} on {} at {} for {} to {} (nonce {}, source {}, ttl {}s).",
        req.proof_type.as_str(),
        node_did,
        loc.key_urn(),
        req.target_did,
        req.witness_audience,
        req.nonce,
        req.source_credential_hash,
        req.ttl_secs,
    );
    if let Some(w) = &req.rebind_window {
        lead.push_str(&format!(
            " [window {}/{}/{}/{}/{}]",
            w.source_iat,
            w.source_exp,
            w.original_verified_at,
            w.issuer_not_before_ms,
            w.issuer_retired_at_ms
                .map_or_else(|| "none".to_string(), |v| v.to_string()),
        ));
    }
    let mut recap = Recap::<Value>::default();
    recap
        .with_action_convert(
            loc.key_urn(),
            SIGNING_KEY_CREATE_ACTION,
            Vec::<std::collections::BTreeMap<String, Value>>::new(),
        )
        .map_err(|_| refuse("the re-bind target cannot be stated"))?;
    Ok(format!("{lead} {}", recap.to_statement()))
}

/// Extracts the canonical owner DID from an owner re-bind authorization header.
pub fn owner_from_rebind_header(header: &str) -> Result<String, SigningServiceError> {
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

async fn verify_ucan(
    info: &InvocationInfo,
    node_did: &str,
    loc: &SigningKeyLocation,
    req: &SigningRebindRequest,
    body_value: &Value,
    now: i64,
) -> Result<(String, i64), SigningServiceError> {
    verify_ucan_signature(&info.invocation)
        .await
        .map_err(|_| refuse("invocation signature is invalid"))?;
    if !did_principal_matches(&info.invoker, loc.owner_did()) {
        return Err(refuse("owner_required: the invoker is not the key owner"));
    }
    if !info.parents.is_empty() {
        return Err(refuse(
            "owner_required: a re-bind authorization cites zero proofs",
        ));
    }
    let payload = info.invocation.payload();
    if payload.audience != node_did {
        return Err(refuse("the authorization audience is not this node"));
    }
    let [cap] = info.capabilities.as_slice() else {
        return Err(refuse(
            "a re-bind authorization carries exactly one capability",
        ));
    };
    if cap.ability.to_string() != SIGNING_KEY_CREATE_ACTION
        || cap.resource.to_string() != loc.key_urn()
        || !super::key_id::caveats_are_empty(&cap.caveats)
    {
        return Err(refuse("the capability does not match the re-bind key URN"));
    }
    let fact = payload
        .facts
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|f| f.get("type").and_then(Value::as_str) == Some(SIGNING_REBIND_FACT_TYPE))
        .ok_or_else(|| refuse("signing-rebind/v1 facts are missing"))?;
    let facts: SigningRebindFacts = serde_json::from_value(fact.clone())
        .map_err(|_| refuse("signing-rebind/v1 facts are malformed"))?;
    if facts.fact_type != SIGNING_REBIND_FACT_TYPE
        || facts.target_node != node_did
        || !did_principal_matches(&facts.owner_did, loc.owner_did())
        || facts.key_path != loc.path()
        || facts.proof_type != req.proof_type
        || facts.target_did != req.target_did
        || facts.witness_audience != req.witness_audience
        || facts.nonce != req.nonce
        || facts.source_credential_hash != req.source_credential_hash
        || facts.ttl_secs != req.ttl_secs
    {
        return Err(refuse("the signing-rebind facts do not match the request"));
    }
    if let Some(fact_window) = &facts.rebind_window {
        if req.rebind_window.as_ref() != Some(fact_window) {
            return Err(refuse(
                "the signing-rebind rebindWindow fact does not match the request",
            ));
        }
    }
    if facts.body_hash != canonical_hash(body_value) {
        return Err(refuse(
            "the signing-rebind bodyHash does not match the body",
        ));
    }
    let exp = payload.expiration.as_seconds() as i64;
    let nbf = payload.not_before.map(|t| t.as_seconds() as i64);
    check_ucan_lifetime(nbf, exp, now).map_err(refuse)?;
    let nonce = payload.nonce.as_deref().unwrap_or_default();
    check_nonce(nonce).map_err(refuse)?;
    Ok((nonce.to_string(), exp))
}

async fn verify_cacao(
    cacao: &tinycloud_auth::cacaos::siwe_cacao::SiweCacao,
    node_did: &str,
    loc: &SigningKeyLocation,
    req: &SigningRebindRequest,
    now: i64,
) -> Result<(String, i64), SigningServiceError> {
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
    if signer != loc.owner_did() {
        return Err(refuse(
            "owner_required: the SIWE signer is not the key owner",
        ));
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
                refuse("the SIWE statement does not state the re-bind")
            }
            VerificationError::Decoding(_) => {
                refuse("the SIWE ReCap is malformed or carries caveats")
            }
        })?
        .ok_or_else(|| refuse("the SIWE message carries no ReCap"))?;
    if !recap.proof().is_empty() {
        return Err(refuse("owner_required: a re-bind ReCap cites zero proofs"));
    }
    let mut caps = recap.abilities().iter();
    let (Some((urn, abilities)), None) = (caps.next(), caps.next()) else {
        return Err(refuse("the ReCap names exactly one resource"));
    };
    let mut names = abilities.keys();
    let (Some(ability), None) = (names.next(), names.next()) else {
        return Err(refuse("the ReCap names exactly one ability"));
    };
    if ability.to_string() != SIGNING_KEY_CREATE_ACTION || urn.as_str() != loc.key_urn() {
        return Err(refuse("the ReCap does not target the re-bind key URN"));
    }
    if message.uri.as_str() != format!("{SIGNING_REBIND_URI_PREFIX}{node_did}") {
        return Err(refuse("the SIWE uri does not name this node"));
    }
    if message.statement.as_deref() != Some(rebind_siwe_statement(node_did, loc, req)?.as_str()) {
        return Err(refuse(
            "the SIWE statement does not match the re-bind request",
        ));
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
    Ok((message.nonce.clone(), exp))
}

#[allow(clippy::too_many_arguments)]
pub async fn verify_owner_rebind(
    header: &str,
    node_did: &str,
    owner_did: &str,
    req: &SigningRebindRequest,
    body_value: &Value,
    configured_witnesses: &[String],
    now: i64,
) -> Result<VerifiedOwnerRebind, SigningServiceError> {
    let canonical_owner = validate_canonical_signing_owner(owner_did).map_err(|_| {
        SigningServiceError::InvalidInput("invalid or non-canonical owner DID".to_string())
    })?;
    if let Some(body_owner) = req.owner_did.as_deref() {
        let canonical_body_owner = validate_canonical_signing_owner(body_owner).map_err(|_| {
            SigningServiceError::InvalidInput("invalid or non-canonical body ownerDid".to_string())
        })?;
        if canonical_body_owner != canonical_owner {
            return Err(refuse("owner_required: body ownerDid mismatches signer"));
        }
    }
    let loc = SigningKeyLocation::new(&canonical_owner, &req.key_path)
        .map_err(|e| SigningServiceError::InvalidKeyPath(e.to_string()))?;
    if req.ttl_secs == 0 || req.ttl_secs > MAX_SIGNING_TTL_SECS {
        return Err(SigningServiceError::InvalidInput(
            "ttlSecs must be between 1 and 300".to_string(),
        ));
    }
    validate_rebind_nonce(&req.nonce)
        .map_err(|e| SigningServiceError::InvalidInput(e.to_string()))?;
    validate_source_credential_hash(&req.source_credential_hash)
        .map_err(|e| SigningServiceError::InvalidInput(e.to_string()))?;
    if !is_valid_witness_audience(&req.witness_audience, configured_witnesses) {
        return Err(SigningServiceError::InvalidInput(
            "witnessAudience must be a configured or built-in https:// witness origin".to_string(),
        ));
    }
    let rebind_timestamps = req
        .rebind_window
        .as_ref()
        .map(|window| compute_rebind_timestamps(now, window))
        .transpose()
        .map_err(|e| SigningServiceError::InvalidInput(e.to_string()))?;
    let target_did = validate_target_did(&canonical_owner, &req.target_did)?;
    let (credential, canonical) = decode_owner_credential(header).map_err(refuse)?;
    let auth_cid = hash(&canonical).to_cid(0x55).to_string();
    let (auth_nonce, exp) = match (credential, owner_kind(&canonical_owner).map_err(refuse)?) {
        (DecodedOwnerCredential::Ucan(info), OwnerKind::DidKey) => {
            verify_ucan(&info, node_did, &loc, req, body_value, now).await?
        }
        (DecodedOwnerCredential::Cacao(cacao), OwnerKind::DidPkh) => {
            verify_cacao(&cacao, node_did, &loc, req, now).await?
        }
        _ => {
            return Err(refuse(
                "the credential type does not match the key owner's DID method",
            ))
        }
    };
    let clamped_exp = now.saturating_add(req.ttl_secs as i64).min(exp);
    if clamped_exp <= now {
        return Err(refuse("owner authorization expires before rebind clamp"));
    }
    Ok(VerifiedOwnerRebind {
        owner: canonical_owner,
        key_path: loc.path().to_string(),
        proof_type: req.proof_type,
        target_did,
        witness_audience: req.witness_audience.clone(),
        source_credential_hash: req.source_credential_hash.clone(),
        ttl_secs: req.ttl_secs,
        auth_nonce,
        exp,
        clamped_exp,
        rebind_timestamps,
        auth_cid,
    })
}

pub async fn authorize_owner_rebind<C: ConnectionTrait>(
    conn: &C,
    header: &str,
    node_did: &str,
    owner_did: &str,
    req: &SigningRebindRequest,
    body_value: &Value,
    configured_witnesses: &[String],
) -> Result<VerifiedOwnerRebind, SigningServiceError> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let verified = verify_owner_rebind(
        header,
        node_did,
        owner_did,
        req,
        body_value,
        configured_witnesses,
        now,
    )
    .await?;
    prune_and_consume_nonce(
        conn,
        &verified.owner,
        &verified.auth_nonce,
        verified.exp,
        now,
    )
    .await
    .map_err(|err| match err {
        NonceConsumeError::Replay => {
            refuse("nonce_replayed: the credential nonce was already used")
        }
        NonceConsumeError::Clock => refuse("the clock is out of range"),
        NonceConsumeError::Db(db) => SigningServiceError::Db(db),
    })?;
    Ok(verified)
}
