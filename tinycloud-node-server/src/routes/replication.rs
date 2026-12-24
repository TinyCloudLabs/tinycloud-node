use rocket::{
    futures::io::AsyncRead,
    http::{ContentType, Header, Status},
    request::{FromRequest, Outcome, Request},
    response::{self, Responder, Response},
    serde::json::Json,
    Route, State,
};
use serde::Serialize;
use tinycloud_auth::{
    authorization::TinyCloudInvocation, resource::SpaceId, share_email_evidence::did_key_public_key,
};
use tinycloud_core::{
    did_resolution::verify_ucan_signature,
    hash::Hash,
    host_log::{
        hash_from_blake3_digest, list_host_heads, list_peer_cursors, load_host_head,
        load_host_log_since, oldest_host_log_seq, AuthLogPayload, HostHead, HOST_LOG_KIND_AUTH,
    },
    models::compute_artifact,
    sea_orm::{EntityTrait, QuerySelect},
    storage::Content,
};
use tokio_util::compat::FuturesAsyncReadCompatExt;

use crate::auth_guards::STREAM_MAX_CHUNK_SIZE;
use crate::replicator::{
    HeadResponse, LogAuthObject, LogResponse, PeerAuthorization, Replicator, RevokedResponse,
    SyncSpaceReport, MAX_REPLICATED_BLOB_BYTES,
};
use crate::routes::admin::AdminAuth;
use crate::TinyCloud;

/// Longest time a peer request may be valid for. Nodes sign for a minute.
const MAX_PEER_REQUEST_SECS: f64 = 5.0 * 60.0;

/// Whether `ucan` has the form of a request a node signs for itself: no
/// parent, and valid for a short time only.
fn is_peer_request(ucan: &TinyCloudInvocation) -> bool {
    let payload = ucan.payload();
    payload.proof.is_empty()
        && payload.not_before.is_some_and(|start| {
            payload.expiration.as_seconds() - start.as_seconds() <= MAX_PEER_REQUEST_SECS
        })
}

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
        if !is_peer_request(&ucan) {
            return Outcome::Error((Status::Unauthorized, "UCAN is not a peer request"));
        }
        if verify_ucan_signature(&ucan).await.is_err() {
            return Outcome::Error((Status::Unauthorized, "Invalid UCAN signature"));
        }
        Outcome::Success(PeerHostAuth { peer_did, ucan })
    }
}

type Refusal = (Status, &'static str);

/// Why a peer gets no log page.
#[derive(rocket::Responder)]
pub enum LogRefusal {
    Plain(Refusal),
    /// The owner revoked the peer's approval. It gets the signed revocations
    /// and nothing else of the space.
    Revoked((Status, Json<RevokedResponse>)),
}

impl From<Refusal> for LogRefusal {
    fn from(refusal: Refusal) -> Self {
        Self::Plain(refusal)
    }
}

impl From<LogRefusal> for Refusal {
    fn from(refusal: LogRefusal) -> Self {
        match refusal {
            LogRefusal::Plain(refusal) => refusal,
            LogRefusal::Revoked((status, _)) => (status, NOT_AUTHORIZED),
        }
    }
}

const NOT_AUTHORIZED: &str = "Peer is not authorized for this space";

async fn authorize_peer_for_space(
    peer: &PeerHostAuth,
    space_str: &str,
    replicator: &Replicator,
) -> Result<SpaceId, LogRefusal> {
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
        )
            .into());
    }
    match replicator
        .is_authorized_peer_for_space(&space, &peer.peer_did)
        .await
    {
        PeerAuthorization::Authorized => Ok(space),
        PeerAuthorization::Denied => Err((Status::Forbidden, NOT_AUTHORIZED).into()),
        PeerAuthorization::Revoked(revocations) => {
            let revocations = revocations
                .iter()
                .map(|raw| base64::encode_config(raw, base64::URL_SAFE_NO_PAD))
                .collect();
            Err(LogRefusal::Revoked((
                Status::Forbidden,
                Json(RevokedResponse { revocations }),
            )))
        }
        PeerAuthorization::RateLimited => Err((
            Status::TooManyRequests,
            "Too many peer lookups for this host; retry later",
        )
            .into()),
    }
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

/// One page of this node's log for `space` after `after_seq`. A non-empty
/// page comes with a head signed for its own last entry, so the puller can
/// check the whole page before applying any of it. The signed delegation and
/// revocation bytes its `auth` entries name are loaded from their tables and
/// sent alongside. `410 Gone` when entries after `after_seq` were pruned. A
/// peer whose approval the owner revoked gets `403` with the signed
/// revocations ([`RevokedResponse`]) and no entry.
#[rocket::get("/replication/spaces/<space>/log?<after_seq>&<limit>")]
pub async fn get_space_log(
    peer: PeerHostAuth,
    space: &str,
    after_seq: Option<i64>,
    limit: Option<u64>,
    tinycloud: &State<TinyCloud>,
    replicator: &State<Replicator>,
) -> Result<Json<LogResponse>, LogRefusal> {
    let space = authorize_peer_for_space(&peer, space, replicator).await?;
    let space_str = space.to_string();
    let signer = tinycloud.host_signer();
    let self_did = signer.host_did();
    let after_seq = after_seq.unwrap_or(0).max(0);
    let limit = limit.unwrap_or(100).clamp(1, 500);

    let entries = load_host_log_since(
        tinycloud.connection(),
        &space_str,
        self_did,
        after_seq,
        limit,
    )
    .await
    .map_err(|_| (Status::InternalServerError, "Failed loading host log"))?;
    let first_needed = after_seq + 1;
    let pruned = match entries.first() {
        Some(first) => first.host_seq > first_needed,
        None => oldest_host_log_seq(tinycloud.connection(), &space_str, self_did)
            .await
            .map_err(|_| (Status::InternalServerError, "Failed loading host log"))?
            .is_some_and(|oldest| oldest > first_needed),
    };
    if pruned {
        return Err((
            Status::Gone,
            "Host log entries after this sequence were pruned",
        )
            .into());
    }

    let head = match entries.last() {
        Some(last) => Some(signer.build_head(
            space_str.clone(),
            last.host_seq,
            last.entry_hash,
            last.stamp,
        )),
        None => load_host_head(tinycloud.connection(), &space_str, self_did)
            .await
            .map_err(|_| (Status::InternalServerError, "Failed loading host head"))?,
    };

    let mut auth_objects = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in entries.iter().filter(|e| e.kind == HOST_LOG_KIND_AUTH) {
        let Ok(auth) = serde_json::from_str::<AuthLogPayload>(&entry.payload_json) else {
            continue;
        };
        if !seen.insert(auth.object_id_hex.clone()) {
            continue;
        }
        let Some(id) = hex::decode(auth.object_id_hex.as_bytes())
            .ok()
            .and_then(|bytes| Hash::try_from(bytes).ok())
        else {
            continue;
        };
        // An object no longer stored (purged) is left out; the puller skips
        // that entry.
        let bytes = tinycloud
            .load_auth_object_bytes(&auth.auth_kind, id)
            .await
            .map_err(|_| (Status::InternalServerError, "Failed loading auth object"))?;
        if let Some(bytes) = bytes {
            auth_objects.push(LogAuthObject {
                auth_kind: auth.auth_kind,
                cid: auth.cid,
                raw_b64: base64::encode_config(&bytes, base64::URL_SAFE_NO_PAD),
            });
        }
    }

    Ok(Json(LogResponse {
        head,
        entries,
        auth_objects,
    }))
}

/// A stored blob streamed with its length. The puller checks its digest.
pub struct BlobResponse<R>(Content<R>);

impl<'r, R> Responder<'r, 'static> for BlobResponse<R>
where
    R: 'static + AsyncRead + Send,
{
    fn respond_to(self, _: &'r Request<'_>) -> response::Result<'static> {
        let content_length = self.0.len();
        let mut response = Response::build()
            .header(ContentType::Binary)
            .streamed_body(self.0.compat())
            .max_chunk_size(STREAM_MAX_CHUNK_SIZE)
            .finalize();
        response.set_header(Header::new("Content-Length", content_length.to_string()));
        Ok(response)
    }
}

/// Stream one blob of `space` by its BLAKE3 digest, up to
/// [`MAX_REPLICATED_BLOB_BYTES`] (`413` above it).
#[rocket::get("/replication/spaces/<space>/blob/<hash>")]
pub async fn get_space_blob(
    peer: PeerHostAuth,
    space: &str,
    hash: &str,
    tinycloud: &State<TinyCloud>,
    replicator: &State<Replicator>,
) -> Result<
    BlobResponse<<crate::BlockStores as tinycloud_core::storage::ImmutableReadStore>::Readable>,
    (Status, &'static str),
> {
    let space = authorize_peer_for_space(&peer, space, replicator).await?;
    let decoded =
        hex::decode(hash.as_bytes()).map_err(|_| (Status::BadRequest, "Invalid blob hash hex"))?;
    let digest: [u8; 32] = decoded
        .try_into()
        .map_err(|_| (Status::BadRequest, "Blob hash must be 32 bytes"))?;
    let multihash =
        hash_from_blake3_digest(&digest).map_err(|_| (Status::BadRequest, "Invalid hash"))?;

    let content = tinycloud
        .read_blob(&space, &multihash)
        .await
        .map_err(|_| (Status::InternalServerError, "Failed reading blob"))?
        .ok_or((Status::NotFound, "Blob not found"))?;
    if content.len() > MAX_REPLICATED_BLOB_BYTES as u64 {
        return Err((
            Status::PayloadTooLarge,
            "Blob exceeds the replication size limit",
        ));
    }
    Ok(BlobResponse(content))
}

/// The WebAssembly bytes of one compute artifact of `space`, named by its
/// function CID. A peer pulls it for the compute binding entries of the
/// space's host log.
#[rocket::get("/replication/spaces/<space>/compute/artifacts/<cid>")]
pub async fn get_space_compute_artifact(
    peer: PeerHostAuth,
    space: &str,
    cid: &str,
    tinycloud: &State<TinyCloud>,
    replicator: &State<Replicator>,
) -> Result<(ContentType, Vec<u8>), (Status, &'static str)> {
    let space = authorize_peer_for_space(&peer, space, replicator).await?;
    let function_cid: tinycloud_compute::FunctionCid = cid
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid function CID"))?;
    let key = (space.to_string(), function_cid.to_string());
    let read_failed = |_| {
        (
            Status::InternalServerError,
            "Failed reading compute artifact",
        )
    };
    // The recorded size is checked before the bytes are read; the
    // precompiled cache, this host's own, is never read here.
    let size_bytes = compute_artifact::Entity::find_by_id(key.clone())
        .select_only()
        .column(compute_artifact::Column::SizeBytes)
        .into_tuple::<i64>()
        .one(tinycloud.connection())
        .await
        .map_err(read_failed)?
        .ok_or((Status::NotFound, "Compute artifact not found"))?;
    let too_large = (
        Status::PayloadTooLarge,
        "Compute artifact exceeds the replication size limit",
    );
    if usize::try_from(size_bytes).map_or(true, |size| size > MAX_REPLICATED_BLOB_BYTES) {
        return Err(too_large);
    }
    let wasm_bytes = compute_artifact::Entity::find_by_id(key)
        .select_only()
        .column(compute_artifact::Column::WasmBytes)
        .into_tuple::<Vec<u8>>()
        .one(tinycloud.connection())
        .await
        .map_err(read_failed)?
        .ok_or((Status::NotFound, "Compute artifact not found"))?;
    if wasm_bytes.len() > MAX_REPLICATED_BLOB_BYTES {
        return Err(too_large);
    }
    Ok((ContentType::Binary, wasm_bytes))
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
        get_space_compute_artifact,
        admin_replication_status,
        admin_replication_sync,
    ]
}
