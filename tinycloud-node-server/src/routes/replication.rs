use rocket::{
    http::{ContentType, Status},
    request::{FromRequest, Outcome, Request},
    serde::json::Json,
    Route, State,
};
use serde::Serialize;
use tinycloud_auth::{
    authorization::TinyCloudInvocation, resource::SpaceId, share_email_evidence::did_key_public_key,
};
use tinycloud_core::{
    did_resolution::verify_ucan_signature,
    host_log::{
        blake3_bytes, hash_from_blake3_digest, list_host_heads, list_peer_cursors, load_host_head,
        load_host_log_since, AuthLogPayload, HostHead, HOST_LOG_KIND_AUTH,
    },
};

use crate::replicator::{HeadResponse, LogAuthObject, LogResponse, Replicator, SyncSpaceReport};
use crate::routes::admin::AdminAuth;
use crate::TinyCloud;

/// Authenticated peer host identity extracted from an Ed25519 `did:key` UCAN
/// addressed to this node.
pub struct PeerHostAuth {
    pub peer_did: String,
    pub ucan: TinyCloudInvocation,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for PeerHostAuth {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(tinycloud) = request.rocket().state::<TinyCloud>() else {
            return Outcome::Error((Status::InternalServerError, "TinyCloud state missing"));
        };
        let Some(header) = request.headers().get_one("Authorization") else {
            return Outcome::Error((Status::Unauthorized, "Missing Authorization header"));
        };
        let token = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .unwrap_or(header)
            .trim();
        let Ok(ucan) = TinyCloudInvocation::decode(token) else {
            return Outcome::Error((Status::Unauthorized, "Invalid UCAN token"));
        };
        let issuer_raw = ucan.payload().issuer.as_str();
        let peer_did = issuer_raw
            .split('#')
            .next()
            .unwrap_or(issuer_raw)
            .to_string();
        if did_key_public_key(&peer_did).is_err() {
            return Outcome::Error((
                Status::Unauthorized,
                "Peer issuer must be an Ed25519 did:key",
            ));
        }
        let expected_audience = tinycloud.host_signer().host_did();
        if ucan.payload().audience.as_str() != expected_audience {
            return Outcome::Error((Status::Unauthorized, "UCAN audience mismatch"));
        }
        if ucan.payload().validate_time(None).is_err() {
            return Outcome::Error((Status::Unauthorized, "UCAN expired or not yet valid"));
        }
        if verify_ucan_signature(&ucan).await.is_err() {
            return Outcome::Error((Status::Unauthorized, "Invalid UCAN signature"));
        }
        Outcome::Success(PeerHostAuth { peer_did, ucan })
    }
}

async fn authorize_peer_for_space(
    peer: &PeerHostAuth,
    space_str: &str,
    replicator: &Replicator,
) -> Result<SpaceId, (Status, &'static str)> {
    let space: SpaceId = space_str
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID"))?;
    let expected_prefix = space.to_string();
    let expected_space_resource = format!("{expected_prefix}/space");
    let abilities = peer.ucan.payload().attenuation.abilities();
    let attenuation_ok = !abilities.is_empty()
        && abilities.iter().any(|(resource, actions)| {
            let r = resource.as_str();
            let resource_matches = r == expected_prefix || r == expected_space_resource;
            let ability_matches = actions
                .iter()
                .any(|(ability, _)| ability.as_ref() == "tinycloud.space/host");
            resource_matches && ability_matches
        });
    if !attenuation_ok {
        return Err((
            Status::Forbidden,
            "UCAN capability does not authorize host replication for requested space",
        ));
    }
    if !replicator
        .is_authorized_peer_for_space(&space, &peer.peer_did)
        .await
    {
        return Err((Status::Forbidden, "Peer is not authorized for this space"));
    }
    Ok(space)
}

#[rocket::get("/replication/spaces/<space>/head")]
pub async fn get_space_head(
    peer: PeerHostAuth,
    space: &str,
    tinycloud: &State<TinyCloud>,
    replicator: &State<Replicator>,
) -> Result<Json<HeadResponse>, (Status, &'static str)> {
    let space = authorize_peer_for_space(&peer, space, replicator).await?;
    let space_str = space.to_string();
    let self_did = tinycloud.host_signer().host_did();
    let head = load_host_head(tinycloud.connection(), &space_str, self_did)
        .await
        .map_err(|_| (Status::InternalServerError, "Failed loading host head"))?;
    Ok(Json(HeadResponse { head }))
}

#[rocket::get("/replication/spaces/<space>/log?<after_seq>&<limit>")]
pub async fn get_space_log(
    peer: PeerHostAuth,
    space: &str,
    after_seq: Option<i64>,
    limit: Option<u64>,
    tinycloud: &State<TinyCloud>,
    replicator: &State<Replicator>,
) -> Result<Json<LogResponse>, (Status, &'static str)> {
    let space = authorize_peer_for_space(&peer, space, replicator).await?;
    let space_str = space.to_string();
    let self_did = tinycloud.host_signer().host_did();
    let after_seq = after_seq.unwrap_or(0).max(0);
    let limit = limit.unwrap_or(100).clamp(1, 500);

    let head = load_host_head(tinycloud.connection(), &space_str, self_did)
        .await
        .map_err(|_| (Status::InternalServerError, "Failed loading host head"))?;
    let entries = load_host_log_since(
        tinycloud.connection(),
        &space_str,
        self_did,
        after_seq,
        limit,
    )
    .await
    .map_err(|_| (Status::InternalServerError, "Failed loading host log"))?;

    let mut auth_objects = Vec::new();
    let mut seen_cids = std::collections::HashSet::new();
    for entry in entries.iter().filter(|e| e.kind == HOST_LOG_KIND_AUTH) {
        if let Ok(auth) = serde_json::from_str::<AuthLogPayload>(&entry.payload_json) {
            if seen_cids.insert(auth.cid.clone()) {
                auth_objects.push(LogAuthObject {
                    auth_kind: auth.auth_kind,
                    cid: auth.cid,
                    raw_b64: auth.raw_b64,
                });
            }
        }
    }

    Ok(Json(LogResponse {
        head,
        entries,
        auth_objects,
    }))
}

#[rocket::get("/replication/spaces/<space>/blob/<hash>")]
pub async fn get_space_blob(
    peer: PeerHostAuth,
    space: &str,
    hash: &str,
    tinycloud: &State<TinyCloud>,
    replicator: &State<Replicator>,
) -> Result<(ContentType, Vec<u8>), (Status, &'static str)> {
    let space = authorize_peer_for_space(&peer, space, replicator).await?;
    let decoded =
        hex::decode(hash.as_bytes()).map_err(|_| (Status::BadRequest, "Invalid blob hash hex"))?;
    let digest: [u8; 32] = decoded
        .try_into()
        .map_err(|_| (Status::BadRequest, "Blob hash must be 32 bytes"))?;
    let multihash =
        hash_from_blake3_digest(&digest).map_err(|_| (Status::BadRequest, "Invalid hash"))?;

    let bytes = tinycloud
        .read_blob_vec(&space, &multihash)
        .await
        .map_err(|_| (Status::InternalServerError, "Failed reading blob"))?
        .ok_or((Status::NotFound, "Blob not found"))?;
    if blake3_bytes(&bytes) != digest {
        return Err((Status::InternalServerError, "Stored blob digest mismatch"));
    }
    Ok((ContentType::Binary, bytes))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerCursorStatus {
    pub space: String,
    pub peer_did: String,
    pub peer_url: String,
    pub last_host_seq: i64,
    pub updated_at_unix: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicationStatusResponse {
    pub node_did: String,
    pub enabled: bool,
    pub local_heads: Vec<HostHead>,
    pub peer_cursors: Vec<PeerCursorStatus>,
}

#[rocket::get("/admin/replication/status?<space>")]
pub async fn admin_replication_status(
    _admin: AdminAuth,
    space: Option<&str>,
    tinycloud: &State<TinyCloud>,
    replicator: &State<Replicator>,
) -> Result<Json<ReplicationStatusResponse>, (Status, &'static str)> {
    let local_heads = list_host_heads(tinycloud.connection(), space)
        .await
        .map_err(|_| (Status::InternalServerError, "Failed listing host heads"))?;
    let peer_cursors = list_peer_cursors(tinycloud.connection(), space)
        .await
        .map_err(|_| (Status::InternalServerError, "Failed listing peer cursors"))?
        .into_iter()
        .map(|row| PeerCursorStatus {
            space: row.space,
            peer_did: row.peer_did,
            peer_url: row.peer_url,
            last_host_seq: row.last_host_seq,
            updated_at_unix: row.updated_at.unix_timestamp(),
        })
        .collect();

    Ok(Json(ReplicationStatusResponse {
        node_did: tinycloud.host_signer().host_did().to_string(),
        enabled: replicator.config().enabled,
        local_heads,
        peer_cursors,
    }))
}

#[rocket::post("/admin/replication/sync/<space>")]
pub async fn admin_replication_sync(
    _admin: AdminAuth,
    space: &str,
    replicator: &State<Replicator>,
) -> Result<Json<SyncSpaceReport>, (Status, String)> {
    let space: SpaceId = space
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID".to_string()))?;
    let report = replicator
        .sync_space_once(&space)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    Ok(Json(report))
}

pub fn routes() -> Vec<Route> {
    rocket::routes![
        get_space_head,
        get_space_log,
        get_space_blob,
        admin_replication_status,
        admin_replication_sync,
    ]
}
