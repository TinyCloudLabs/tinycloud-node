//! HTTP routes for the encryption network module.
//!
//! Layout:
//! - `POST /encryption/networks`                                  — create + ceremony for a network
//! - `GET  /encryption/networks/<network_id>`                     — fetch authoritative descriptor
//! - `GET  /.well-known/encryption/network/<name>`                — public discovery record
//! - `POST /encryption/networks/<network_id>/decrypt`             — UCAN-style decrypt invocation
//! - `POST /encryption/networks/<network_id>/revoke`              — admin revoke (placeholder)
//! - `POST /encryption/networks/<network_id>/keys`                — create a named key (`key-admin/v1`)
//! - `GET  /encryption/networks/<network_id>/keys/<key_path..>`   — authenticated describe (`key-describe/v1`)
//! - `GET  /encryption/networks/<network_id>/keys/<key_path..>`   — public key read (no auth)
//! - `POST /encryption/networks/<network_id>/key-actions/block`   — block a key (`key-admin/v1`)
//! - `POST /encryption/networks/<network_id>/key-actions/unblock` — unblock a key (`key-admin/v1`)
//! - `POST /encryption/networks/<network_id>/key-actions/delete`  — delete a key or every key under `apps/<app id>/` (owner-signed)

use rocket::request::{FromRequest, Outcome, Request};
use rocket::{
    form::FromForm,
    http::{
        uri::{error::PathError, Origin},
        Status,
    },
    serde::json::Json,
    State,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::PathBuf, time::Instant};

use super::public::{ClientIp, RateLimiter};
use super::InvokeError;
use crate::{authorization::AuthHeaderGetter, BlockStage, TinyCloud};
use tinycloud_core::encryption_network::{
    delete_auth::DeleteTarget,
    key_id::{KeyKind, KeyLocation},
    keys::{KeyDescriptor, KeyPublic},
    CreateNetworkRequest, DecryptResponseBody, EncryptionService, EncryptionServiceError,
    NetworkDescriptor, NetworkId, Threshold, WellKnownRecord, KEY_BLOCK_ACTION, KEY_CREATE_ACTION,
    KEY_UNBLOCK_ACTION, NETWORK_CREATE_ACTION, NETWORK_REVOKE_ACTION,
};
use tinycloud_core::{
    events::Invocation, models::invocation, util::InvocationInfo, TxError, TxStoreError,
};

#[derive(Debug, Deserialize)]
pub struct CreateNetworkBody {
    pub name: String,
    #[serde(rename = "ownerDid")]
    pub owner_did: String,
    #[serde(default = "default_threshold")]
    pub threshold: Threshold,
}

fn default_threshold() -> Threshold {
    Threshold::one_of_one()
}

/// This node's threshold member keys, when it manages them. A plain request
/// guard, not `&State`: a node without a share volume still launches.
pub struct ManagedMemberKeys<'r>(Option<&'r crate::threshold_member::MemberKeys>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ManagedMemberKeys<'r> {
    type Error = std::convert::Infallible;
    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(Self(request.rocket().state()))
    }
}

/// Optional off-CVM deletion-ledger backup coordinator. Plain request guard so
/// unit tests without backup state keep running unchanged.
pub struct ManagedDeletionLedgerBackup<'r>(
    Option<
        &'r std::sync::Arc<crate::storage::deletion_ledger_backup::DeletionLedgerBackupCoordinator>,
    >,
);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ManagedDeletionLedgerBackup<'r> {
    type Error = std::convert::Infallible;
    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(Self(request.rocket().state()))
    }
}

#[derive(Debug, Serialize)]
pub struct DescriptorView {
    pub descriptor: NetworkDescriptor,
}

#[derive(Debug, FromForm)]
pub struct WellKnownNetworkQuery {
    #[field(name = "ownerDid")]
    pub owner_did: Option<String>,
}

#[post("/encryption/networks", format = "json", data = "<body>")]
pub async fn create_network(
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<serde_json::Value>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<crate::policy_v3::PolicyV3Runtime>,
    member_keys: ManagedMemberKeys<'_>,
) -> Result<Json<DescriptorView>, InvokeError> {
    let invocation = authorization.0;
    let invocation_info = invocation.0.clone();
    verify_auth(
        "server.encryption.create.auth",
        invocation,
        tinycloud,
        policy_v3,
        service.node_did(),
    )
    .await?;

    let body_value = body.into_inner();
    let body: CreateNetworkBody = serde_json::from_value(body_value.clone())
        .map_err(|err| (Status::BadRequest, err.to_string()))?;
    let network_id = NetworkId::new(body.owner_did.clone(), body.name.clone())
        .map_err(|err| (Status::BadRequest, err.to_string()))?;
    let admin_start = Instant::now();
    let admin_result = service
        .verify_network_admin_authorized(
            &network_id,
            NETWORK_CREATE_ACTION,
            &invocation_info,
            &body_value,
        )
        .await;
    crate::prometheus::observe_span(
        "server.encryption.verify_admin",
        if admin_result.is_ok() { "ok" } else { "error" },
        admin_start.elapsed(),
    );
    admin_result.map_err(map_service_err)?;
    let req = CreateNetworkRequest {
        name: body.name,
        owner_did: body.owner_did,
        threshold: body.threshold,
    };
    let create_start = Instant::now();
    // A network this node holds a threshold member key for is never created
    // as a plain one.
    let create_result = crate::threshold_member::guard_plain_create(
        member_keys.0,
        &network_id,
        service.create_one_of_one_network(req),
    )
    .await
    .map_err(|error| {
        let status = match &error {
            crate::threshold_member::MemberKeyError::PendingThresholdMember => Status::Conflict,
            _ => Status::InternalServerError,
        };
        (status, error.to_string())
    })?;
    crate::prometheus::observe_span(
        "server.encryption.create_network",
        if create_result.is_ok() { "ok" } else { "error" },
        create_start.elapsed(),
    );
    let descriptor = create_result.map_err(map_service_err)?;
    Ok(Json(DescriptorView { descriptor }))
}

#[get("/encryption/networks/<network_id>")]
pub async fn get_network(
    network_id: &str,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<DescriptorView>, (Status, String)> {
    let net: NetworkId =
        network_id
            .parse()
            .map_err(|e: tinycloud_core::encryption_network::NetworkIdError| {
                (Status::BadRequest, e.to_string())
            })?;
    tinycloud
        .check_registry_encryption(net.owner_did())
        .await
        .map_err(super::registry_failure)?;
    let start = Instant::now();
    let result = service.get_network(&net).await;
    crate::prometheus::observe_span(
        "server.encryption.get_network",
        if result.is_ok() { "ok" } else { "error" },
        start.elapsed(),
    );
    let descriptor = result.map_err(map_service_err)?;
    Ok(Json(DescriptorView { descriptor }))
}

/// Discovery record published as `.well-known/encryption/network/<name>`.
/// Authoritative state still lives in the node DB; this endpoint just renders a
/// cache-friendly view of the active network for the given name.
#[get("/.well-known/encryption/network/<name>?<query..>")]
pub async fn well_known_network(
    name: &str,
    query: WellKnownNetworkQuery,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<WellKnownRecord>, (Status, String)> {
    if let Some(owner) = query.owner_did.as_deref() {
        tinycloud
            .check_registry_encryption(owner)
            .await
            .map_err(super::registry_failure)?;
    }
    // Name-only discovery resolves the owner before checking its destination.
    let start = Instant::now();
    let result = service
        .get_network_by_name(name, query.owner_did.as_deref())
        .await;
    crate::prometheus::observe_span(
        "server.encryption.get_network_by_name",
        if result.is_ok() { "ok" } else { "error" },
        start.elapsed(),
    );
    let descriptor = result.map_err(map_service_err)?;
    tinycloud
        .check_registry_encryption(descriptor.network_id.owner_did())
        .await
        .map_err(super::registry_failure)?;
    Ok(Json(WellKnownRecord::from(&descriptor)))
}

#[post(
    "/encryption/networks/<network_id>/decrypt",
    format = "json",
    data = "<body>"
)]
pub async fn decrypt(
    network_id: &str,
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<serde_json::Value>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<crate::policy_v3::PolicyV3Runtime>,
) -> Result<Json<DecryptResponseBody>, InvokeError> {
    let net: NetworkId =
        network_id
            .parse()
            .map_err(|e: tinycloud_core::encryption_network::NetworkIdError| {
                (Status::BadRequest, e.to_string())
            })?;
    let network = net.to_string();
    let body = body.into_inner();
    if body.get("keyPath").is_some() {
        return Err((
            Status::BadRequest,
            "key_path_invalid: keyPath is not accepted on the network decrypt route; use /invoke with a key capability"
                .to_string(),
        )
            .into());
    }
    let invocation_info = &authorization.0 .0;
    let capability = match invocation_info.capabilities.as_slice() {
        [capability]
            if capability.ability.as_ref().as_ref()
                == tinycloud_core::encryption_network::DECRYPT_ACTION =>
        {
            capability
        }
        _ => {
            return Err((
                Status::Forbidden,
                "direct decrypt requires exactly one decrypt capability".into(),
            )
                .into());
        }
    };
    if capability.resource.to_string() != network {
        return Err(map_service_err(EncryptionServiceError::NetworkMismatch).into());
    }
    if invocation_info.invocation.payload().audience != service.node_did() {
        return Err(map_service_err(EncryptionServiceError::AudienceMismatch).into());
    }
    crate::compute::refuse_binding_root_proofs(
        tinycloud.connection(),
        &invocation_info.parents,
        tinycloud.encryption(),
    )
    .await?;
    // Authorization must be read-only: `verify_auth` invokes every submitted
    // capability and could commit a KV mutation before a later refusal.
    let now = time::OffsetDateTime::now_utc();
    let auth_start = Instant::now();
    let auth_result = tinycloud.authorize_invocation(invocation_info, now).await;
    crate::prometheus::observe_span(
        "server.encryption.decrypt.auth",
        if auth_result.is_ok() { "ok" } else { "error" },
        auth_start.elapsed(),
    );
    auth_result.map_err(|error| {
        if let Some(code) = error.revocation_code() {
            return InvokeError::Revoked(code, error.to_string());
        }
        match &error {
            invocation::Error::Db(db_error) => super::database_failure(
                tinycloud_core::failure_diagnostic::Service::Other,
                db_error,
                false,
                error.to_string(),
            ),
            invocation::Error::InvalidInvocation(invocation::InvocationError::Registry(error)) => {
                super::registry_failure(*error)
            }
            _ => (Status::Unauthorized, error.to_string()),
        }
        .into()
    })?;
    // Same policy gate as `/invoke`: a policy-session chain must still be
    // live (roots, session, descendants) to decrypt through this route.
    policy_v3
        .authorize_invocation(tinycloud, invocation_info, Some(&body), now)
        .await
        .map_err(crate::policy_v3::authorization_failure)?;

    if body.get("networkId").and_then(serde_json::Value::as_str) != Some(network.as_str()) {
        return Err(map_service_err(EncryptionServiceError::NetworkMismatch).into());
    }
    let target = tinycloud_core::encryption_network::DecryptTarget::Root(net);
    let decrypt_start = Instant::now();
    let decrypt_result = service
        .decrypt_authorized(&target, invocation_info, &body)
        .await;
    crate::prometheus::observe_span(
        "server.encryption.decrypt_authorized",
        if decrypt_result.is_ok() {
            "ok"
        } else {
            "error"
        },
        decrypt_start.elapsed(),
    );
    let verified = decrypt_result.map_err(map_service_err)?;
    Ok(Json(verified.response))
}

#[post("/encryption/networks/<network_id>/revoke")]
pub async fn revoke_network(
    network_id: &str,
    authorization: AuthHeaderGetter<InvocationInfo>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<crate::policy_v3::PolicyV3Runtime>,
) -> Result<Status, InvokeError> {
    let invocation = authorization.0;
    let invocation_info = invocation.0.clone();
    verify_auth(
        "server.encryption.revoke.auth",
        invocation,
        tinycloud,
        policy_v3,
        service.node_did(),
    )
    .await?;

    let net: NetworkId =
        network_id
            .parse()
            .map_err(|e: tinycloud_core::encryption_network::NetworkIdError| {
                (Status::BadRequest, e.to_string())
            })?;
    let body = serde_json::json!({});
    let admin_start = Instant::now();
    let admin_result = service
        .verify_network_admin_authorized(&net, NETWORK_REVOKE_ACTION, &invocation_info, &body)
        .await;
    crate::prometheus::observe_span(
        "server.encryption.verify_revoke_admin",
        if admin_result.is_ok() { "ok" } else { "error" },
        admin_start.elapsed(),
    );
    admin_result.map_err(map_service_err)?;
    let revoke_start = Instant::now();
    let revoke_result = service.revoke_network(&net).await;
    crate::prometheus::observe_span(
        "server.encryption.revoke_network",
        if revoke_result.is_ok() { "ok" } else { "error" },
        revoke_start.elapsed(),
    );
    revoke_result.map_err(map_service_err)?;
    Ok(Status::NoContent)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateKeyBody {
    #[serde(rename = "keyPath")]
    pub key_path: String,
    #[serde(default)]
    pub deletable: bool,
}

#[derive(Debug, Deserialize)]
pub struct KeyPathBody {
    #[serde(rename = "keyPath")]
    pub key_path: String,
}

/// The body of a key delete: the key path and nothing else.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteKeyBody {
    #[serde(rename = "keyPath")]
    pub key_path: String,
}

/// Full key descriptor, returned by create, block, unblock and the
/// authenticated describe GET.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyDescriptorView {
    network_id: String,
    key_path: String,
    alg: String,
    key_version: i64,
    public_encryption_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_kem_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_kem_key_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_attestation: Option<tinycloud_core::encryption_network::NetworkKeyAttestation>,
    kind: String,
    state: &'static str,
    created_at: String,
    updated_at: String,
}

impl From<KeyDescriptor> for KeyDescriptorView {
    fn from(descriptor: KeyDescriptor) -> Self {
        Self {
            network_id: descriptor.network_id,
            key_path: descriptor.key_path,
            alg: descriptor.alg,
            key_version: descriptor.key_version,
            public_encryption_key: base64::encode(&descriptor.public_encryption_key),
            public_kem_key: descriptor.public_kem_key.as_deref().map(base64::encode),
            public_kem_key_hash: descriptor.public_kem_key_hash,
            key_attestation: descriptor.key_attestation,
            kind: descriptor.kind,
            state: descriptor.state.as_str(),
            created_at: descriptor.created_at,
            updated_at: descriptor.updated_at,
        }
    }
}

/// Public-only view served by the unauthenticated GET.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPublicView {
    network_id: String,
    key_path: String,
    alg: String,
    key_version: i64,
    public_encryption_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_kem_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_kem_key_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_attestation: Option<tinycloud_core::encryption_network::NetworkKeyAttestation>,
}

impl From<KeyPublic> for KeyPublicView {
    fn from(public: KeyPublic) -> Self {
        Self {
            network_id: public.network_id,
            key_path: public.key_path,
            alg: public.alg,
            key_version: public.key_version,
            public_encryption_key: base64::encode(&public.public_encryption_key),
            public_kem_key: public.public_kem_key.as_deref().map(base64::encode),
            public_kem_key_hash: public.public_kem_key_hash,
            key_attestation: public.key_attestation,
        }
    }
}

/// Parses the network id and key path. The network id must be in canonical form,
/// and any key path the grammar rejects is refused.
fn key_location(
    network_id: &str,
    key_path: &str,
) -> Result<(NetworkId, KeyLocation), (Status, String)> {
    let network = network_id
        .parse::<NetworkId>()
        .map_err(|err| (Status::BadRequest, err.to_string()))?;
    if network.to_string() != network_id {
        return Err((
            Status::BadRequest,
            "network id is not in canonical form".to_string(),
        ));
    }
    let location = KeyLocation::new(&network, key_path)
        .map_err(|err| map_service_err(EncryptionServiceError::KeyPathInvalid(err.to_string())))?;
    Ok((network, location))
}

/// Raw key path: the request path after `/networks/<network_id>/keys/`. Rocket's
/// decoded segments drop empty segments (and a `PathBuf` conversion would
/// normalize dot segments), so the key path is taken from the raw request path
/// and checked against the key grammar as received. Rocket
/// decodes the `<network_id>` parameter, so a percent-escape in the network id
/// breaks the raw prefix match; the detail then names the escape. Percent-escapes
/// in the key path are refused outright.
fn raw_key_path(origin: &Origin<'_>, network_id: &str) -> Result<String, (Status, String)> {
    let path = origin.path().as_str();
    let Some(raw) = path.strip_prefix(&format!("/encryption/networks/{network_id}/keys/")) else {
        return Err(if path.contains('%') {
            percent_refused()
        } else {
            map_service_err(EncryptionServiceError::KeyPathInvalid(
                "key path is not present in the request".to_string(),
            ))
        });
    };
    if raw.contains('%') {
        return Err(percent_refused());
    }
    Ok(raw.to_string())
}

fn percent_refused() -> (Status, String) {
    map_service_err(EncryptionServiceError::KeyPathInvalid(
        "percent-encoding is not accepted in key route URLs (send the network id and key path unencoded)".to_string(),
    ))
}

#[post(
    "/encryption/networks/<network_id>/keys",
    format = "json",
    data = "<body>"
)]
pub async fn create_encryption_key(
    network_id: &str,
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<serde_json::Value>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<crate::policy_v3::PolicyV3Runtime>,
) -> Result<Json<KeyDescriptorView>, InvokeError> {
    let invocation = authorization.0;
    let invocation_info = invocation.0.clone();
    verify_auth(
        "server.encryption.key_create.auth",
        invocation,
        tinycloud,
        policy_v3,
        service.node_did(),
    )
    .await?;

    let body_value = body.into_inner();
    let body: CreateKeyBody = serde_json::from_value(body_value.clone()).map_err(|err| {
        (
            Status::BadRequest,
            format!("request body is malformed: {err}"),
        )
    })?;
    let (network, location) = key_location(network_id, &body.key_path)?;
    service
        .verify_key_admin_authorized(
            &network,
            &location,
            KEY_CREATE_ACTION,
            &invocation_info,
            &body_value,
        )
        .await
        .map_err(map_key_service_err)?;
    let descriptor = service
        .create_key(&location, body.deletable)
        .await
        .map_err(map_key_service_err)?;
    Ok(Json(descriptor.into()))
}

/// Authenticated describe. Accepts a `decrypt`, `key.create`, `key.block` or
/// `key.unblock` capability on the exact key. Ranked ahead of the public GET,
/// which handles requests without an `Authorization` header.
#[get("/encryption/networks/<network_id>/keys/<key_path..>", rank = 1)]
pub async fn describe_encryption_key(
    network_id: &str,
    key_path: Result<PathBuf, PathError>,
    origin: &Origin<'_>,
    authorization: AuthHeaderGetter<InvocationInfo>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<crate::policy_v3::PolicyV3Runtime>,
) -> Result<Json<KeyDescriptorView>, InvokeError> {
    let invocation = authorization.0;
    let invocation_info = invocation.0.clone();
    verify_auth(
        "server.encryption.key_describe.auth",
        invocation,
        tinycloud,
        policy_v3,
        service.node_did(),
    )
    .await?;

    // Routing guard only; the key path is read from the raw request path.
    let _ = key_path;
    let key_path = raw_key_path(origin, network_id)?;
    let (network, location) = key_location(network_id, &key_path)?;
    service
        .verify_key_describe_authorized(&network, &location, &invocation_info)
        .await
        .map_err(map_key_service_err)?;
    let descriptor = service
        .describe_key(&location)
        .await
        .map_err(map_key_service_err)?;
    Ok(Json(descriptor.into()))
}

/// Unauthenticated public key read, rate-limited per client IP like the other
/// public routes. Returns the same shape for missing, blocked and active keys.
#[get("/encryption/networks/<network_id>/keys/<key_path..>", rank = 2)]
pub async fn public_encryption_key(
    network_id: &str,
    key_path: Result<PathBuf, PathError>,
    origin: &Origin<'_>,
    client_ip: ClientIp,
    rate_limiter: &State<RateLimiter>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<KeyPublicView>, (Status, String)> {
    rate_limiter
        .check(client_ip.0)
        .map_err(|status| (status, "Rate limit exceeded".to_string()))?;
    // Routing guard only; the key path is read from the raw request path.
    let _ = key_path;
    let key_path = raw_key_path(origin, network_id)?;
    let (network, location) = key_location(network_id, &key_path)?;
    if location.kind() == KeyKind::Deletable {
        return Err(map_service_err(EncryptionServiceError::KeyNotFound));
    }
    tinycloud
        .check_registry_encryption(network.owner_did())
        .await
        .map_err(super::registry_failure)?;
    let public = service
        .public_key(&location)
        .await
        .map_err(map_service_err)?;
    Ok(Json(public.into()))
}

#[post(
    "/encryption/networks/<network_id>/key-actions/block",
    format = "json",
    data = "<body>"
)]
pub async fn block_encryption_key(
    network_id: &str,
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<serde_json::Value>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<crate::policy_v3::PolicyV3Runtime>,
) -> Result<Json<KeyDescriptorView>, InvokeError> {
    let invocation = authorization.0;
    let invocation_info = invocation.0.clone();
    verify_auth(
        "server.encryption.key_block.auth",
        invocation,
        tinycloud,
        policy_v3,
        service.node_did(),
    )
    .await?;

    let body_value = body.into_inner();
    let body: KeyPathBody = serde_json::from_value(body_value.clone()).map_err(|err| {
        (
            Status::BadRequest,
            format!("request body is malformed: {err}"),
        )
    })?;
    let (network, location) = key_location(network_id, &body.key_path)?;
    service
        .verify_key_admin_authorized(
            &network,
            &location,
            KEY_BLOCK_ACTION,
            &invocation_info,
            &body_value,
        )
        .await
        .map_err(map_key_service_err)?;
    let descriptor = service
        .block_key(&location)
        .await
        .map_err(map_key_service_err)?;
    Ok(Json(descriptor.into()))
}

#[post(
    "/encryption/networks/<network_id>/key-actions/unblock",
    format = "json",
    data = "<body>"
)]
pub async fn unblock_encryption_key(
    network_id: &str,
    authorization: AuthHeaderGetter<InvocationInfo>,
    body: Json<serde_json::Value>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<crate::policy_v3::PolicyV3Runtime>,
) -> Result<Json<KeyDescriptorView>, InvokeError> {
    let invocation = authorization.0;
    let invocation_info = invocation.0.clone();
    verify_auth(
        "server.encryption.key_unblock.auth",
        invocation,
        tinycloud,
        policy_v3,
        service.node_did(),
    )
    .await?;

    let body_value = body.into_inner();
    let body: KeyPathBody = serde_json::from_value(body_value.clone()).map_err(|err| {
        (
            Status::BadRequest,
            format!("request body is malformed: {err}"),
        )
    })?;
    let (network, location) = key_location(network_id, &body.key_path)?;
    service
        .verify_key_admin_authorized(
            &network,
            &location,
            KEY_UNBLOCK_ACTION,
            &invocation_info,
            &body_value,
        )
        .await
        .map_err(map_key_service_err)?;
    let descriptor = service
        .unblock_key(&location)
        .await
        .map_err(map_key_service_err)?;
    Ok(Json(descriptor.into()))
}

/// The raw `Authorization` header. The delete route verifies the owner's
/// credential itself, so it takes the header as sent.
pub struct RawAuthorization(pub(crate) String);

impl RawAuthorization {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RawAuthorization {
    type Error = ();
    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match request.headers().get_one("Authorization") {
            Some(value) => Outcome::Success(Self(value.to_string())),
            None => Outcome::Error((Status::Unauthorized, ())),
        }
    }
}

/// The keys an owner-signed delete touched.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyDeleteView {
    key_path: String,
    state: &'static str,
    deleted: Vec<String>,
    already_deleted: Vec<String>,
    count: usize,
}

/// Deletes one key (`keyPath` without a trailing `/`) or every key under
/// `apps/<app id>/` (`keyPath` with one). The caller is the network owner and
/// signs the request itself: a UCAN invocation for a `did:key` owner, a SIWE
/// CACAO for a `did:pkh` owner. Neither is stored as a delegation.
#[post(
    "/encryption/networks/<network_id>/key-actions/delete",
    format = "json",
    data = "<body>"
)]
pub async fn delete_encryption_key(
    network_id: &str,
    authorization: RawAuthorization,
    body: Json<serde_json::Value>,
    service: &State<EncryptionService>,
    tinycloud: &State<TinyCloud>,
    ledger_backup: ManagedDeletionLedgerBackup<'_>,
) -> Result<Json<KeyDeleteView>, InvokeError> {
    let body_value = body.into_inner();
    let body: DeleteKeyBody = serde_json::from_value(body_value.clone()).map_err(|err| {
        (
            Status::BadRequest,
            format!("request body is malformed: {err}"),
        )
    })?;
    let network = network_id
        .parse::<NetworkId>()
        .map_err(|err| (Status::BadRequest, err.to_string()))?;
    if network.to_string() != network_id {
        return Err((
            Status::BadRequest,
            "network id is not in canonical form".to_string(),
        )
            .into());
    }
    tinycloud
        .check_registry_encryption(network.owner_did())
        .await
        .map_err(super::registry_failure)?;
    let target = DeleteTarget::parse(&network, &body.key_path).map_err(map_key_service_err)?;
    let verified = service
        .authorize_owner_delete(&authorization.0, &network, &target, &body_value)
        .await
        .map_err(map_key_service_err)?;
    let outcome = service
        .delete_keys(&network, &target, &verified)
        .await
        .map_err(map_key_service_err)?;
    if !outcome.deleted.is_empty() {
        if let Some(backup) = ledger_backup.0 {
            backup.trigger_async(crate::storage::deletion_ledger_backup::BackupReason::Delete);
        }
    }
    Ok(Json(KeyDeleteView {
        key_path: outcome.key_path,
        state: "deleted",
        count: outcome.deleted.len(),
        deleted: outcome.deleted,
        already_deleted: outcome.already_deleted,
    }))
}

pub(crate) async fn verify_auth(
    span: &'static str,
    invocation: Invocation,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<crate::policy_v3::PolicyV3Runtime>,
    node_did: &str,
) -> Result<(), InvokeError> {
    if invocation.0.invocation.payload().audience != node_did {
        return Err((
            Status::Unauthorized,
            EncryptionServiceError::AudienceMismatch.to_string(),
        )
            .into());
    }
    // Before the invocation is recorded: a registered policy root never
    // authorizes these routes, cited alone or beside other proofs.
    policy_v3
        .refuse_policy_root_proofs(&invocation.0.parents, tinycloud.encryption())
        .await
        .map_err(crate::policy_v3::authorization_failure)?;
    let start = Instant::now();
    let result = tinycloud
        .invoke::<BlockStage>(invocation, HashMap::new())
        .await
        .map(|_| ())
        // Infrastructure failures are not authorization failures (TC-1317):
        // a read-audit or transient database failure is retryable, and must
        // not tell the client its credentials were refused.
        .map_err(|err| {
            if let Some(code) = err.revocation_code() {
                return InvokeError::Revoked(code, err.to_string());
            }
            if matches!(err, TxStoreError::Tx(TxError::SpaceDeleted)) {
                return InvokeError::Deleted("space_deleted");
            }
            match &err {
                TxStoreError::Tx(TxError::SpaceNotFound) => (
                    Status::NotFound,
                    "space_not_found: space does not exist on this node".to_string(),
                ),
                TxStoreError::Tx(TxError::ReadAudit(error)) => super::read_audit_failure(
                    tinycloud_core::failure_diagnostic::Service::Other,
                    error,
                ),
                TxStoreError::Tx(TxError::Db(error) | TxError::EpochInsert(error)) => {
                    super::database_failure(
                        tinycloud_core::failure_diagnostic::Service::Other,
                        error,
                        false,
                        err.to_string(),
                    )
                }
                TxStoreError::Tx(TxError::Registry(error)) => super::registry_failure(*error),
                _ => (Status::Unauthorized, err.to_string()),
            }
            .into()
        });
    crate::prometheus::observe_span(
        span,
        if result.is_ok() { "ok" } else { "error" },
        start.elapsed(),
    );
    result
}

/// Error mapper for the key routes that take a JSON body. A malformed body or
/// invocation fact is a request-body error; every other error uses
/// `map_service_err`.
fn map_key_service_err(err: EncryptionServiceError) -> (Status, String) {
    match err {
        EncryptionServiceError::InvalidBody(detail) => (
            Status::BadRequest,
            format!("request body is malformed: {detail}"),
        ),
        other => map_service_err(other),
    }
}

pub(crate) fn map_service_err(err: EncryptionServiceError) -> (Status, String) {
    use tinycloud_core::failure_diagnostic::ErrorCode;
    let status = match &err {
        EncryptionServiceError::NetworkNotFound => Status::NotFound,
        EncryptionServiceError::NetworkAlreadyExists => Status::Conflict,
        EncryptionServiceError::Db(error) => {
            super::note_error_code(ErrorCode::for_db(error));
            Status::InternalServerError
        }
        EncryptionServiceError::Backend(_)
        | EncryptionServiceError::Signing(_)
        | EncryptionServiceError::CorruptKeyRow
        | EncryptionServiceError::StrayAppKeyRows(_)
        | EncryptionServiceError::StraySecretKeyRows(_)
        | EncryptionServiceError::StrayBiometricsKeyRows(_) => {
            super::note_error_code(ErrorCode::Encryption);
            Status::InternalServerError
        }
        EncryptionServiceError::AudienceMismatch
        | EncryptionServiceError::TargetNodeMismatch
        | EncryptionServiceError::OwnerMismatch
        | EncryptionServiceError::NetworkMismatch
        | EncryptionServiceError::Unauthorized
        | EncryptionServiceError::NetworkRevoked
        | EncryptionServiceError::NonceReplay
        | EncryptionServiceError::Expired
        | EncryptionServiceError::NotYetValid
        | EncryptionServiceError::SignatureInvalid(_)
        | EncryptionServiceError::WrongInvocationType
        | EncryptionServiceError::AlgKeyVersionMismatch
        | EncryptionServiceError::HashMismatch(_) => Status::Unauthorized,
        EncryptionServiceError::NetworkNotActive(_) => Status::Conflict,
        EncryptionServiceError::KeyExists => Status::Conflict,
        EncryptionServiceError::KeyNotDeletable => Status::Conflict,
        EncryptionServiceError::KeyNotFound => Status::NotFound,
        EncryptionServiceError::KeyDeleted
        | EncryptionServiceError::KeyBlocked
        | EncryptionServiceError::KeyLimitExceeded
        | EncryptionServiceError::KeyUnwrapFailed(_)
        | EncryptionServiceError::OwnerOnly(_) => Status::Forbidden,
        EncryptionServiceError::DeletionLedger(_) => {
            super::note_error_code(ErrorCode::KeyLedger);
            Status::InternalServerError
        }
        EncryptionServiceError::KeyPathInvalid(_) => Status::BadRequest,
        EncryptionServiceError::InvalidBody(_)
        | EncryptionServiceError::InvalidReceiverPublicKey
        | EncryptionServiceError::Base64(_) => Status::BadRequest,
    };
    (status, err.to_string())
}

#[cfg(feature = "dstack")]
pub fn _docs() {}

#[cfg(test)]
mod error_mapping_tests {
    use super::*;

    #[test]
    fn concurrent_duplicate_maps_to_conflict_but_other_database_errors_stay_internal() {
        assert_eq!(
            map_service_err(EncryptionServiceError::NetworkAlreadyExists).0,
            Status::Conflict
        );
        assert_eq!(
            map_service_err(EncryptionServiceError::Db(
                tinycloud_core::sea_orm::DbErr::Custom("database failure".to_string())
            ))
            .0,
            Status::InternalServerError
        );
    }
}
