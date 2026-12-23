use rocket::{
    futures::io::AsyncRead,
    http::{ContentType, Header, Status},
    request::{FromRequest, Outcome, Request},
    response::{self, Responder, Response},
    serde::json::Json,
    Route, State,
};
use serde::Serialize;
use tinycloud_auth::resource::SpaceId;
use tinycloud_core::{
    hash::Hash,
    host_log::{
        hash_from_blake3_digest, list_host_heads, list_peer_cursors, load_host_head,
        load_host_log_since, oldest_host_log_seq, AuthLogPayload, HostHead, HOST_LOG_KIND_AUTH,
        PEER_PULL_ABILITY, PEER_REGISTER_ABILITY, PEER_REGISTRATION_FACT,
    },
    models::compute_artifact,
    policy_capability::ability_matches,
    sea_orm::{EntityTrait, QuerySelect},
    storage::Content,
    util::InvocationInfo,
};
use tokio_util::compat::FuturesAsyncReadCompatExt;

use super::signing::{normalize_ability, verify_signing_invocation};
use super::InvokeError;
use crate::auth_guards::STREAM_MAX_CHUNK_SIZE;
use crate::authorization::AuthHeaderGetter;
use crate::config::Config;
use crate::invocation_replay::InvocationReplayCache;
use crate::policy_v3::PolicyV3Runtime;
use crate::replicator::peer_token::PeerToken;
use crate::replicator::peers::{
    ConnectPeerRequest, ConnectPeerResponse, PeerView, RegisterPeerRequest, RegisterPeerResponse,
    Registration,
};
use crate::replicator::{
    HeadResponse, LogAuthObject, LogResponse, PeerAuthorization, Replicator, RevokedResponse,
    SyncSpaceReport, MAX_REPLICATED_BLOB_BYTES,
};
use crate::routes::admin::AdminAuth;
use crate::TinyCloud;

/// Another node, authenticated by the token it sent to this one.
pub struct PeerHostAuth {
    token: PeerToken,
    /// The token as sent.
    raw: String,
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
        let raw = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .unwrap_or(header)
            .trim();
        match PeerToken::verify(raw, tinycloud.host_signer().host_did()).await {
            Ok(token) => Outcome::Success(PeerHostAuth {
                token,
                raw: raw.to_string(),
            }),
            Err(message) => Outcome::Error((Status::Unauthorized, message)),
        }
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

/// The space a peer's token is for; it must be the one in the route, and the
/// token must be for this kind of request.
fn peer_token_space(
    peer: &PeerHostAuth,
    space_str: &str,
    ability: &str,
) -> Result<SpaceId, (Status, &'static str)> {
    let space: SpaceId = space_str
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID"))?;
    if !peer.token.grants(&space, ability) {
        return Err((
            Status::Forbidden,
            "UCAN capability does not authorize host replication for requested space",
        ));
    }
    Ok(space)
}

async fn authorize_peer_for_space(
    peer: &PeerHostAuth,
    space_str: &str,
    replicator: &Replicator,
) -> Result<SpaceId, LogRefusal> {
    let space = peer_token_space(peer, space_str, PEER_PULL_ABILITY)?;
    match replicator
        .is_authorized_peer_for_space(&space, &peer.token.peer_did)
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

/// The ability an owner manages a space's peers with. A hosting node never
/// has it: its approval grants `tinycloud.space/host` only.
const MANAGE_PEERS: &str = "tinycloud.space/peers";

/// Check that the request comes from the owner of `space`, or from a session
/// the owner granted [`MANAGE_PEERS`] on it, and use the request up.
async fn authorize_owner(
    span: &'static str,
    space: &str,
    authorization: AuthHeaderGetter<InvocationInfo>,
    tinycloud: &TinyCloud,
    policy_v3: &PolicyV3Runtime,
    replay: &InvocationReplayCache,
    config: &Config,
) -> Result<SpaceId, InvokeError> {
    let space: SpaceId = space
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID".to_string()))?;
    let verified = verify_signing_invocation(
        span,
        authorization.0,
        tinycloud,
        policy_v3,
        config,
        tinycloud.host_signer().host_did(),
    )
    .await?;
    let allowed = verified.info().capabilities.iter().any(|cap| {
        cap.resource.tinycloud_resource().is_some_and(|resource| {
            resource.space() == &space
                && resource.service().as_str() == "space"
                && resource.path().is_none()
        }) && ability_matches(&normalize_ability(&cap.ability.to_string()), MANAGE_PEERS)
    });
    if !allowed {
        return Err((
            Status::Forbidden,
            format!("owner_required: this request does not grant {MANAGE_PEERS} on this space"),
        )
            .into());
    }
    verified.consume(replay, config).await?;
    Ok(space)
}

/// A node registers as a peer for `space` with the owner's approval for it to
/// host that space. Its token says where the node can be reached and which
/// address it sends the registration to.
#[rocket::post(
    "/replication/spaces/<space>/peers/register",
    format = "json",
    data = "<body>"
)]
pub async fn register_peer(
    peer: PeerHostAuth,
    space: &str,
    body: Json<RegisterPeerRequest>,
    replicator: &State<Replicator>,
) -> Result<Json<RegisterPeerResponse>, (Status, String)> {
    let space = peer_token_space(&peer, space, PEER_REGISTER_ABILITY)
        .map_err(|(status, text)| (status, text.to_string()))?;
    let malformed = || {
        (
            Status::BadRequest,
            "the token is not a peer registration".to_string(),
        )
    };
    let fact = peer
        .token
        .fact(PEER_REGISTRATION_FACT)
        .ok_or_else(malformed)?;
    let url = match fact.get("url") {
        None | Some(serde_json::Value::Null) => None,
        Some(url) => Some(url.as_str().ok_or_else(malformed)?),
    };
    let to = fact
        .get("to")
        .and_then(|to| to.as_str())
        .ok_or_else(malformed)?;
    let registration = Registration {
        token: &peer.raw,
        peer_did: &peer.token.peer_did,
        url,
        to,
    };
    replicator
        .register_peer(&space, registration, &body)
        .await
        .map(Json)
}

/// The owner asks this node to register at another node and work with it.
#[rocket::post(
    "/replication/spaces/<space>/peers/connect",
    format = "json",
    data = "<body>"
)]
#[allow(clippy::too_many_arguments)]
pub async fn connect_peer(
    authorization: AuthHeaderGetter<InvocationInfo>,
    space: &str,
    body: Json<ConnectPeerRequest>,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
    replicator: &State<Replicator>,
) -> Result<Json<ConnectPeerResponse>, InvokeError> {
    let space = authorize_owner(
        "server.replication.peers_connect.auth",
        space,
        authorization,
        tinycloud,
        policy_v3,
        replay,
        config,
    )
    .await?;
    Ok(Json(replicator.connect_peer(&space, &body).await?))
}

/// The nodes this node remembers for `space`, for its owner: who asked, who
/// is waiting, who is in and who is blocked.
#[rocket::get("/replication/spaces/<space>/peers")]
pub async fn list_peers(
    authorization: AuthHeaderGetter<InvocationInfo>,
    space: &str,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
    replicator: &State<Replicator>,
) -> Result<Json<PeersResponse>, InvokeError> {
    let space = authorize_owner(
        "server.replication.peers_list.auth",
        space,
        authorization,
        tinycloud,
        policy_v3,
        replay,
        config,
    )
    .await?;
    Ok(Json(PeersResponse {
        approval_required: config.replication.require_peer_approval,
        peers: replicator.list_peers(&space).await?,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeersResponse {
    /// Whether a new node waits here until the owner accepts it.
    pub approval_required: bool,
    pub peers: Vec<PeerView>,
}

/// The owner accepts (`approve`) a remembered node, or refuses (`block`) any
/// node.
#[rocket::post("/replication/spaces/<space>/peers/<node_id>/<decision>", rank = 2)]
#[allow(clippy::too_many_arguments)]
pub async fn decide_peer(
    authorization: AuthHeaderGetter<InvocationInfo>,
    space: &str,
    node_id: &str,
    decision: &str,
    tinycloud: &State<TinyCloud>,
    policy_v3: &State<PolicyV3Runtime>,
    replay: &State<InvocationReplayCache>,
    config: &State<Config>,
    replicator: &State<Replicator>,
) -> Result<Status, InvokeError> {
    let accept = match decision {
        "approve" => true,
        "block" => false,
        _ => return Err((Status::NotFound, "Unknown peer action".to_string()).into()),
    };
    let space = authorize_owner(
        "server.replication.peers_decide.auth",
        space,
        authorization,
        tinycloud,
        policy_v3,
        replay,
        config,
    )
    .await?;
    if accept {
        replicator.accept_peer(&space, node_id).await?;
    } else {
        replicator.block_peer(&space, node_id).await?;
    }
    Ok(Status::NoContent)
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
        register_peer,
        connect_peer,
        list_peers,
        decide_peer,
    ]
}
