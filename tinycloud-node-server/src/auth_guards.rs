use anyhow::Result;
use rocket::{
    data::{Capped, FromData},
    futures::io::AsyncRead,
    http::{ContentType, Header, Status},
    request::{FromRequest, Outcome, Request},
    response::{Responder, Response},
    serde::json::Json,
    Data,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};
use tinycloud_auth::{authorization::TinyCloudDelegation, ipld_core::cid::Cid, resource::SpaceId};
use tinycloud_core::{
    events::Delegation, hash::Hash, types::Metadata, util::Capability, InvocationOutcome,
    KvValueDetails,
};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tracing::{info_span, Instrument};

#[derive(Debug)]
pub enum DataHolder<O, M = O> {
    None,
    One(O),
    Many(Vec<M>),
}

#[derive(Debug)]
pub struct InvOut<R>(pub InvocationOutcome<R>);

pub type DataIn<'a> = DataHolder<Data<'a>, (SpaceId, String, Metadata, Capped<&'a [u8]>)>;
pub type DataOut<R> = DataHolder<InvOut<R>>;

#[derive(Serialize)]
struct KvBatchWriteResponse {
    written: Vec<String>,
    count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KvBatchReadResponse {
    results: Vec<KvBatchReadResponseItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KvBatchReadResponseItem {
    key: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headers: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<KvBatchReadError>,
}

#[derive(Serialize)]
struct KvBatchReadError {
    code: &'static str,
    message: String,
}

fn kv_batch_read_response(items: Vec<tinycloud_core::KvBatchReadItem>) -> KvBatchReadResponse {
    let results = items
        .into_iter()
        .map(|item| match item.value {
            Some(value) => {
                let mut headers = filter_stored_object_metadata(value.metadata).0;
                headers.insert("etag".to_string(), kv_etag(value.hash));
                if let Some(data) = value.data.as_ref() {
                    headers.insert("content-length".to_string(), data.len().to_string());
                }
                KvBatchReadResponseItem {
                    key: item.path.to_string(),
                    ok: true,
                    data_base64: value.data.map(base64::encode),
                    headers: Some(headers),
                    error: None,
                }
            }
            None => KvBatchReadResponseItem {
                key: item.path.to_string(),
                ok: false,
                data_base64: None,
                headers: None,
                error: Some(KvBatchReadError {
                    code: "KV_NOT_FOUND",
                    message: format!("Key not found: {}", item.path),
                }),
            },
        })
        .collect();
    KvBatchReadResponse { results }
}

struct KvListResponse(
    Vec<tinycloud_auth::resource::Path>,
    bool,
    Option<String>,
    Option<Vec<KvValueDetails>>,
);

/// One `kv/list` entry when the request asked for entries (TC-2492). Size
/// and write time are absent when unknown or not visible to the caller.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KvListEntry {
    key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
}

impl<'r> Responder<'r, 'static> for KvListResponse {
    fn respond_to(self, request: &'r Request<'_>) -> rocket::response::Result<'static> {
        let KvListResponse(paths, truncated, next_cursor, details) = self;
        let mut response = match details {
            Some(details) => Json(
                paths
                    .into_iter()
                    .zip(details)
                    .map(|(path, details)| KvListEntry {
                        key: path.to_string(),
                        size: details.size,
                        // Whole seconds, as in a head's `Last-Modified`.
                        updated_at: details
                            .modified
                            .and_then(|modified| modified.replace_nanosecond(0).ok())
                            .and_then(|modified| modified.format(&Rfc3339).ok()),
                    })
                    .collect::<Vec<_>>(),
            )
            .respond_to(request)?,
            None => Json(paths).respond_to(request)?,
        };
        response.set_header(Header::new("x-tinycloud-truncated", truncated.to_string()));
        if let Some(next_cursor) = next_cursor {
            response.set_header(Header::new("x-tinycloud-next-cursor", next_cursor));
        }
        Ok(response)
    }
}

struct KvMutationResponse(Option<Hash>);

fn kv_etag(hash: Hash) -> String {
    format!("\"blake3-{}\"", hex::encode(hash.as_ref()))
}

/// The ETag of a batch KV read's state (TC-3217). Its own prefix keeps it
/// from ever equalling a single value's `blake3-` tag.
fn kv_batch_etag(state: Hash) -> String {
    format!("\"kv-batch-{}\"", hex::encode(state.as_ref()))
}

/// The batch states an `If-None-Match` names (TC-3217): every
/// [`kv_batch_etag`] in its list, weak or strong. Any other tag names none.
pub(crate) fn kv_batch_states(if_none_match: Option<&str>) -> Vec<[u8; 32]> {
    if_none_match
        .into_iter()
        .flat_map(|value| value.split(','))
        .filter_map(|tag| {
            let hex = weak_entity_tag(tag.trim())
                .strip_prefix("\"kv-batch-")?
                .strip_suffix('"')?;
            <[u8; 32]>::try_from(hex::decode(hex).ok()?).ok()
        })
        .collect()
}

/// A batch KV read's `ETag` and `Cache-Control` on `response` (TC-3217).
fn set_kv_batch_validators(response: &mut Response<'_>, state: Hash) {
    response.set_header(Header::new("ETag", kv_batch_etag(state)));
    response.set_header(Header::new("Cache-Control", "private, no-cache"));
}

fn weak_entity_tag(value: &str) -> &str {
    value.strip_prefix("W/").unwrap_or(value)
}

pub(crate) fn if_none_match_matches(value: Option<&str>, etag: &str) -> bool {
    let etag = weak_entity_tag(etag.trim());
    value.is_some_and(|value| {
        let value = value.trim();
        value == "*"
            || value
                .split(',')
                .any(|candidate| weak_entity_tag(candidate.trim()) == etag)
    })
}

impl<'r> Responder<'r, 'static> for KvMutationResponse {
    fn respond_to(self, request: &'r Request<'_>) -> rocket::response::Result<'static> {
        let mut response = ().respond_to(request)?;
        if let Some(hash) = self.0 {
            response.set_header(Header::new("ETag", kv_etag(hash)));
        }
        Ok(response)
    }
}

struct KvMetadataResponse(Metadata, Hash, KvValueDetails);

impl<'r> Responder<'r, 'static> for KvMetadataResponse {
    fn respond_to(self, request: &'r Request<'_>) -> rocket::response::Result<'static> {
        let mut response = ObjectHeaders(self.0).respond_to(request)?;
        response.set_header(Header::new("ETag", kv_etag(self.1)));
        // The body is empty, so the stored size can't be its Content-Length.
        if let Some(size) = self.2.size {
            response.set_header(Header::new("x-tinycloud-content-length", size.to_string()));
        }
        if let Some(modified) = self.2.modified {
            response.set_header(Header::new("Last-Modified", http_date(modified)));
        }
        Ok(response)
    }
}

/// An HTTP-date (RFC 9110 IMF-fixdate), e.g. `Fri, 13 Nov 2026 15:00:00 GMT`.
fn http_date(time: OffsetDateTime) -> String {
    let time = time.to_offset(UtcOffset::UTC);
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        &time.weekday().to_string()[..3],
        time.day(),
        &time.month().to_string()[..3],
        time.year(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

#[async_trait]
impl<'r> FromData<'r> for DataIn<'r> {
    type Error = anyhow::Error;

    async fn from_data(
        req: &'r Request<'_>,
        data: Data<'r>,
    ) -> rocket::outcome::Outcome<Self, (Status, Self::Error), (Data<'r>, Status)> {
        let req_span = req
            .local_cache(|| Option::<crate::tracing::TracingSpan>::None)
            .as_ref()
            .unwrap();
        let span = info_span!(parent: &req_span.0, "data_in");
        // Instrumenting async block to handle yielding properly
        async move {
            let timer = crate::prometheus::enabled().then(|| {
                crate::prometheus::AUTHORIZATION_HISTOGRAM
                    .with_label_values(&["invoke"])
                    .start_timer()
            });

            let res = rocket::outcome::Outcome::Success(DataIn::One(data));

            if let Some(timer) = timer {
                timer.observe_duration();
            }
            res
        }
        .instrument(span)
        .await
    }
}

impl<'r, R> Responder<'r, 'static> for InvOut<R>
where
    R: 'static + AsyncRead + Send,
{
    fn respond_to(self, request: &'r Request<'_>) -> rocket::response::Result<'static> {
        match self.0 {
            InvocationOutcome::KvList(list, truncated, next_cursor, details) => {
                KvListResponse(list, truncated, next_cursor, details).respond_to(request)
            }
            InvocationOutcome::KvSync(page) => {
                let Some(node_did) = page.node_did.clone() else {
                    return Err(Status::InternalServerError);
                };
                Json(
                    crate::routes::kv_sync::kv_sync_response(
                        &page,
                        node_did,
                        filter_stored_object_metadata,
                    )
                    .map_err(|_| Status::InternalServerError)?,
                )
                .respond_to(request)
            }
            InvocationOutcome::KvDelete(hash) => KvMutationResponse(hash).respond_to(request),
            InvocationOutcome::KvMetadata(meta) => meta
                .map(|(metadata, hash, details)| KvMetadataResponse(metadata, hash, details))
                .respond_to(request),
            InvocationOutcome::KvWrite(hash) => KvMutationResponse(Some(hash)).respond_to(request),
            InvocationOutcome::KvBatchWrite(written) => {
                let written = written
                    .into_iter()
                    .map(|path| path.to_string())
                    .collect::<Vec<_>>();
                Json(KvBatchWriteResponse {
                    count: written.len(),
                    written,
                })
                .respond_to(request)
            }
            InvocationOutcome::KvBatchRead(items, state) => {
                let mut response = Json(kv_batch_read_response(items)).respond_to(request)?;
                if let Some(state) = state {
                    set_kv_batch_validators(&mut response, state);
                }
                Ok(response)
            }
            InvocationOutcome::KvBatchUnchanged(state) => {
                let mut response = Response::build().status(Status::NotModified).finalize();
                set_kv_batch_validators(&mut response, state);
                Ok(response)
            }
            // `invoke_impl` takes a batch read's state into its response.
            InvocationOutcome::KvBatchState(_) => Err(Status::InternalServerError),
            InvocationOutcome::KvRead(data) => data
                .map(|(md, hash, c)| KVResponse(c, md, hash))
                .respond_to(request),
            InvocationOutcome::OpenSessions(sessions) => Json(
                sessions
                    .into_iter()
                    .map(|(hash, del)| {
                        Ok((
                            hash.to_cid(0x55).to_string(),
                            CapJsonRep::from_delegation(del)?,
                        ))
                    })
                    .collect::<Result<HashMap<String, CapJsonRep>>>()
                    .map_err(|_| Status::InternalServerError)?,
            )
            .respond_to(request),
            InvocationOutcome::DelegationChain(chain) => Json(
                chain
                    .into_iter()
                    .map(CapJsonRep::from_delegation)
                    .collect::<Result<Vec<CapJsonRep>>>()
                    .map_err(|_| Status::InternalServerError)?,
            )
            .respond_to(request),
            InvocationOutcome::SqlResult(json) => Json(json).respond_to(request),
            InvocationOutcome::SqlExport(export) => {
                let len = usize::try_from(export.len()).map_err(|_| Status::InternalServerError)?;
                let reader = export
                    .into_async_reader()
                    .map_err(|_| Status::InternalServerError)?;
                Response::build()
                    .header(ContentType::new("application", "x-sqlite3"))
                    .sized_body(len, reader)
                    .ok()
            }
            InvocationOutcome::DuckDbResult(json) => Json(json).respond_to(request),
            InvocationOutcome::DuckDbExport(data) => Response::build()
                .header(ContentType::new("application", "x-duckdb"))
                .sized_body(data.len(), std::io::Cursor::new(data))
                .ok(),
            InvocationOutcome::DuckDbArrow(data) => Response::build()
                .header(ContentType::new("application", "vnd.apache.arrow.stream"))
                .sized_body(data.len(), std::io::Cursor::new(data))
                .ok(),
            InvocationOutcome::EncryptionDecrypt(response) => Json(response).respond_to(request),
            InvocationOutcome::RenewalStamp(value) => Json(value).respond_to(request),
            InvocationOutcome::SpaceInfo(json) => Json(json).respond_to(request),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::io::Cursor;
    use rocket::{get, http::Header, local::asynchronous::Client, routes};
    use tinycloud_core::{hash::hash, KvBatchReadItem, KvBatchReadValue};

    type HistoricalDb = tinycloud_core::db::SpaceDatabase<
        tinycloud_core::sea_orm::DatabaseConnection,
        tinycloud_core::storage::memory::MemoryStore,
        tinycloud_core::keys::StaticSecret,
    >;
    #[get("/renewal-stamp")]
    fn renewal_stamp_response() -> InvOut<Cursor<Vec<u8>>> {
        InvOut(InvocationOutcome::RenewalStamp(serde_json::json!({
            "stampCid": "bafkr4iewc5ewhaccw5xh3cvxokvkehjvf76atyhvftq4i4eq7ayneimt3e"
        })))
    }

    #[tokio::test]
    async fn renewal_stamp_outcome_is_json() -> Result<()> {
        let client =
            Client::tracked(rocket::build().mount("/", routes![renewal_stamp_response])).await?;
        let response = client.get("/renewal-stamp").dispatch().await;

        assert_eq!(response.status(), Status::Ok);
        assert_eq!(response.content_type(), Some(ContentType::JSON));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&response.into_string().await.unwrap())?,
            serde_json::json!({
                "stampCid": "bafkr4iewc5ewhaccw5xh3cvxokvkehjvf76atyhvftq4i4eq7ayneimt3e"
            })
        );
        Ok(())
    }

    #[get("/historical/<cid>?<chain>")]
    async fn historical_delegation_response(
        db: &rocket::State<HistoricalDb>,
        cid: &str,
        chain: bool,
    ) -> Result<InvOut<Cursor<Vec<u8>>>, Status> {
        let cid: Cid = cid.parse().map_err(|_| Status::BadRequest)?;
        let (_, event) = db
            .load_signed_delegation(cid)
            .await
            .map_err(|_| Status::InternalServerError)?
            .ok_or(Status::NotFound)?;
        Ok(InvOut(if chain {
            InvocationOutcome::DelegationChain(vec![event])
        } else {
            InvocationOutcome::OpenSessions(HashMap::from([(Hash::from(cid), event)]))
        }))
    }

    #[tokio::test]
    async fn historical_list_and_chain_json_preserve_raw_header_cids() -> Result<()> {
        use tinycloud_core::{keys::StaticSecret, sea_orm::Database, storage::memory::MemoryStore};
        let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tinycloud-core/tests/fixtures/tc1071/generated");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture_dir.join("manifest.json"))?)?;
        let fixture = manifest
            .as_array()
            .unwrap()
            .iter()
            .find(|fixture| fixture["database"] == "active.sqlite")
            .unwrap();
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("caps.sqlite");
        std::fs::copy(fixture_dir.join("active.sqlite"), &path)?;
        let db = HistoricalDb::new(
            Database::connect(format!("sqlite:{}?mode=rwc", path.display())).await?,
            MemoryStore::default(),
            StaticSecret::new(vec![31; 32]).unwrap(),
        )
        .await?;
        let client = Client::tracked(
            rocket::build()
                .manage(db)
                .mount("/", routes![historical_delegation_response]),
        )
        .await?;
        for row in fixture["rows"].as_array().unwrap() {
            for (id, header) in [("raw_cid", "header"), ("child_cid", "child_header")] {
                let cid = row[id].as_str().unwrap();
                let header = row[header].as_str().unwrap();
                for chain in [false, true] {
                    let response = client
                        .get(format!("/historical/{cid}?chain={chain}"))
                        .dispatch()
                        .await;
                    assert_eq!(response.status(), Status::Ok);
                    let json: serde_json::Value =
                        serde_json::from_str(&response.into_string().await.unwrap())?;
                    let record = if chain { &json[0] } else { &json[cid] };
                    let raw = record["raw"].as_str().unwrap();
                    assert_eq!(raw, header);
                    let bytes = if raw.contains('.') {
                        raw.as_bytes().to_vec()
                    } else {
                        base64::decode_config(raw, base64::URL_SAFE)?
                    };
                    assert_eq!(hash(&bytes).to_cid(0x55).to_string(), cid);
                    if id == "child_cid" {
                        let parents: Vec<Cid> = serde_json::from_value(record["parents"].clone())?;
                        assert_eq!(
                            parents,
                            vec![row["raw_cid"].as_str().unwrap().parse::<Cid>()?]
                        );
                    }
                }
            }
        }
        Ok(())
    }

    #[get("/")]
    fn conditional_kv_response() -> KVResponse<Cursor<Vec<u8>>> {
        let content = b"hello".to_vec();
        KVResponse::new(
            Metadata(BTreeMap::from([
                (
                    "Cache-Control".to_string(),
                    "public, max-age=31536000".to_string(),
                ),
                (
                    "CDN-Cache-Control".to_string(),
                    "public, max-age=31536000".to_string(),
                ),
                (
                    "Surrogate-Control".to_string(),
                    "public, max-age=31536000".to_string(),
                ),
            ])),
            hash(&content),
            tinycloud_core::storage::Content::new(content.len() as u64, Cursor::new(content)),
        )
    }

    #[tokio::test]
    async fn matching_kv_etag_returns_a_bodyless_304() {
        let client = Client::tracked(rocket::build().mount("/", routes![conditional_kv_response]))
            .await
            .unwrap();

        let first = client.get("/").dispatch().await;
        assert_eq!(first.status(), Status::Ok);
        let etag = first.headers().get_one("ETag").unwrap().to_string();
        assert_eq!(
            first.headers().get_one("Cache-Control"),
            Some("private, no-cache")
        );
        assert!(first.headers().get_one("CDN-Cache-Control").is_none());
        assert!(first.headers().get_one("Surrogate-Control").is_none());
        assert_eq!(first.into_string().await.as_deref(), Some("hello"));

        let second = client
            .get("/")
            .header(Header::new("If-None-Match", format!("W/{etag}")))
            .dispatch()
            .await;
        assert_eq!(second.status(), Status::NotModified);
        assert!(second.headers().get_one("Content-Length").is_none());
        assert!(second.into_string().await.is_none());
    }

    #[get("/put?<written>")]
    fn mutation_response(written: bool) -> KvMutationResponse {
        KvMutationResponse(written.then(|| hash(b"hello")))
    }

    #[get("/metadata")]
    fn metadata_response() -> KvMetadataResponse {
        KvMetadataResponse(
            Metadata(BTreeMap::from([(
                "Content-Type".to_string(),
                "text/plain".to_string(),
            )])),
            hash(b"hello"),
            Default::default(),
        )
    }

    /// TC-1432: the KV put and metadata/HEAD responses carry a strong ETag, so
    /// the node forbids CDN re-encoding on them. A put that wrote nothing has
    /// no ETag and no `Cache-Control`.
    #[tokio::test]
    async fn kv_put_and_metadata_etags_carry_no_transform() {
        let client = Client::tracked(crate::attach_response_fairings(
            rocket::build().mount("/", routes![mutation_response, metadata_response]),
        ))
        .await
        .unwrap();

        for path in ["/put?written=true", "/metadata"] {
            let response = client.get(path).dispatch().await;
            assert_eq!(response.status(), Status::Ok, "{path}");
            assert_eq!(
                response.headers().get_one("ETag"),
                Some(kv_etag(hash(b"hello")).as_str()),
                "{path}"
            );
            assert_eq!(
                response.headers().get_one("Cache-Control"),
                Some("no-transform"),
                "{path}"
            );
        }

        let unwritten = client.get("/put?written=false").dispatch().await;
        assert_eq!(unwritten.status(), Status::Ok);
        assert!(unwritten.headers().get_one("ETag").is_none());
        assert!(unwritten.headers().get_one("Cache-Control").is_none());
    }

    #[test]
    fn if_none_match_uses_weak_comparison_for_lists_and_wildcard() {
        let etag = "\"blake3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"";
        assert!(if_none_match_matches(
            Some("W/\"blake3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
            etag
        ));
        assert!(if_none_match_matches(
            Some("\"other\", W/\"blake3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
            etag
        ));
        assert!(if_none_match_matches(Some("*"), etag));
    }

    #[test]
    fn batch_read_response_keeps_successes_and_missing_keys_in_order() {
        let response = kv_batch_read_response(vec![
            KvBatchReadItem {
                path: "found".parse().unwrap(),
                value: Some(KvBatchReadValue {
                    metadata: Metadata(BTreeMap::from([(
                        "content-type".to_string(),
                        "text/plain".to_string(),
                    )])),
                    hash: hash(b"hello"),
                    data: Some(b"hello".to_vec()),
                }),
            },
            KvBatchReadItem {
                path: "missing".parse().unwrap(),
                value: None,
            },
        ]);

        let json = serde_json::to_value(response).unwrap();
        assert_eq!(json["results"][0]["key"], "found");
        assert_eq!(json["results"][0]["ok"], true);
        assert_eq!(json["results"][0]["dataBase64"], "aGVsbG8=");
        assert_eq!(json["results"][0]["headers"]["content-length"], "5");
        assert_eq!(json["results"][1]["key"], "missing");
        assert_eq!(json["results"][1]["ok"], false);
        assert_eq!(json["results"][1]["error"]["code"], "KV_NOT_FOUND");
    }

    #[test]
    fn object_response_drops_hop_by_hop_headers() {
        for header in NON_REPLAYABLE_OBJECT_HEADERS {
            assert!(!is_replayable_object_header(header));
        }
        assert!(is_replayable_object_header("content-type"));
    }

    #[test]
    fn stored_object_metadata_allows_only_safe_headers() {
        let metadata = filter_stored_object_metadata(Metadata(BTreeMap::from([
            ("content-type".to_string(), "text/plain".to_string()),
            ("content-encoding".to_string(), "gzip".to_string()),
            ("content-language".to_string(), "en".to_string()),
            ("content-disposition".to_string(), "inline".to_string()),
            ("x-tinycloud-meta-owner".to_string(), "alice".to_string()),
            ("authorization".to_string(), "Bearer secret".to_string()),
            ("cookie".to_string(), "session=secret".to_string()),
            ("user-agent".to_string(), "client".to_string()),
            ("content-length".to_string(), "999".to_string()),
            ("transfer-encoding".to_string(), "chunked".to_string()),
            (
                "cache-control".to_string(),
                "public, max-age=31536000".to_string(),
            ),
            (
                "cdn-cache-control".to_string(),
                "public, max-age=31536000".to_string(),
            ),
            (
                "surrogate-control".to_string(),
                "public, max-age=31536000".to_string(),
            ),
        ])));

        assert_eq!(
            metadata.0,
            BTreeMap::from([
                ("content-type".to_string(), "text/plain".to_string()),
                ("content-encoding".to_string(), "gzip".to_string()),
                ("content-language".to_string(), "en".to_string()),
                ("content-disposition".to_string(), "inline".to_string()),
                ("x-tinycloud-meta-owner".to_string(), "alice".to_string()),
            ])
        );
    }

    #[get("/")]
    fn authenticated_stream() -> KVResponse<Cursor<Vec<u8>>> {
        let body = vec![b'a'; 32 * 1024 * 1024];
        KVResponse(
            tinycloud_core::storage::Content::new(body.len() as u64, Cursor::new(body)),
            Metadata(
                [
                    (
                        "content-type".to_string(),
                        "application/octet-stream".to_string(),
                    ),
                    ("transfer-encoding".to_string(), "chunked".to_string()),
                ]
                .into_iter()
                .collect(),
            ),
            hash(b"authenticated-stream"),
        )
    }

    #[tokio::test]
    async fn authenticated_response_headers_and_body_are_observed() -> Result<()> {
        let client =
            Client::tracked(rocket::build().mount("/", rocket::routes![authenticated_stream]))
                .await?;
        let response = client.get("/").dispatch().await;

        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            response.headers().get_one("Content-Length"),
            Some("33554432")
        );
        assert!(response.headers().get_one("Transfer-Encoding").is_none());
        assert_eq!(response.into_bytes().await.unwrap().len(), 32 * 1024 * 1024);
        Ok(())
    }

    #[tokio::test]
    async fn kv_responder_sets_streaming_postconditions() -> Result<()> {
        let client = Client::tracked(rocket::build()).await?;
        let request = client.get("/");
        let body = vec![b'k'; 32 * 1024];
        let response = KVResponse::new(
            Metadata(
                [
                    (
                        "content-type".to_string(),
                        "application/octet-stream".to_string(),
                    ),
                    ("transfer-encoding".to_string(), "chunked".to_string()),
                ]
                .into_iter()
                .collect(),
            ),
            hash(b"direct-authenticated-stream"),
            tinycloud_core::storage::Content::new(body.len() as u64, Cursor::new(body)),
        )
        .respond_to(request.inner())
        .map_err(|status| anyhow::anyhow!("KVResponse failed: {status}"))?;

        assert_eq!(response.body().max_chunk_size(), STREAM_MAX_CHUNK_SIZE);
        assert_eq!(response.headers().get_one("Content-Length"), Some("32768"));
        assert!(response.headers().get_one("Transfer-Encoding").is_none());
        Ok(())
    }
}

impl<'r, R> Responder<'r, 'static> for DataOut<R>
where
    R: 'static + AsyncRead + Send,
{
    fn respond_to(self, request: &'r Request<'_>) -> rocket::response::Result<'static> {
        let start = Instant::now();
        let response = match self {
            DataHolder::None => ().respond_to(request),
            DataHolder::One(inv) => inv.respond_to(request),
            DataHolder::Many(_invs) => Err(Status::NotImplemented),
        };
        crate::prometheus::observe_stage(
            crate::prometheus::InvocationStage::ResponseHandling,
            crate::prometheus::StageOutcome::from(response.is_ok()),
            start.elapsed(),
        );
        response
    }
}

#[derive(Serialize, Deserialize)]
pub struct CapJsonRep {
    pub capabilities: Vec<Capability>,
    pub delegator: String,
    pub delegate: String,
    pub parents: Vec<Cid>,
    raw: String,
}

impl CapJsonRep {
    /// Return the exact persisted header, whose bytes hash to the advertised
    /// CID. Re-encoding a decoded historical CACAO would change that identity.
    pub fn from_delegation(d: Delegation) -> Result<Self> {
        let raw = match &d.0.delegation {
            TinyCloudDelegation::Ucan(_) => std::str::from_utf8(d.serialized_bytes())?.to_owned(),
            TinyCloudDelegation::Cacao(_) => {
                base64::encode_config(d.serialized_bytes(), base64::URL_SAFE)
            }
        };
        Ok(Self {
            capabilities: d.0.capabilities,
            delegator: d.0.delegator,
            delegate: d.0.delegate,
            parents: d.0.parents,
            raw,
        })
    }
}

pub struct ObjectHeaders(pub Metadata);

pub(crate) const STREAM_MAX_CHUNK_SIZE: usize = 256 * 1024;

const STORED_OBJECT_HEADERS: &[&str] = &[
    "content-type",
    "content-encoding",
    "content-language",
    "content-disposition",
];

pub(crate) fn is_storable_object_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    STORED_OBJECT_HEADERS.contains(&name.as_str()) || name.starts_with("x-tinycloud-meta-")
}

pub(crate) fn filter_stored_object_metadata(metadata: Metadata) -> Metadata {
    Metadata(
        metadata
            .0
            .into_iter()
            .filter(|(key, _)| is_storable_object_header(key))
            .collect(),
    )
}

const NON_REPLAYABLE_OBJECT_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(crate) fn is_replayable_object_header(name: &str) -> bool {
    is_storable_object_header(name)
        && !NON_REPLAYABLE_OBJECT_HEADERS
            .iter()
            .any(|header| name.eq_ignore_ascii_case(header))
}

#[async_trait]
impl<'r> FromRequest<'r> for ObjectHeaders {
    type Error = anyhow::Error;
    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let md: BTreeMap<String, String> = request
            .headers()
            .iter()
            .map(|h| (h.name.into_string(), h.value.to_string()))
            .collect();
        Outcome::Success(ObjectHeaders(Metadata(md)))
    }
}

impl<'r> Responder<'r, 'static> for ObjectHeaders {
    fn respond_to(self, _: &'r Request<'_>) -> rocket::response::Result<'static> {
        let mut r = Response::build();
        for (k, v) in self.0 .0 {
            if is_replayable_object_header(&k) {
                r.header(Header::new(k, v));
            }
        }
        Ok(r.finalize())
    }
}

pub struct KVResponse<R>(tinycloud_core::storage::Content<R>, pub Metadata, pub Hash);

impl<R> KVResponse<R> {
    pub fn new(md: Metadata, hash: Hash, reader: tinycloud_core::storage::Content<R>) -> Self {
        Self(reader, md, hash)
    }
}

impl<'r, R> Responder<'r, 'static> for KVResponse<R>
where
    R: 'static + AsyncRead + Send,
{
    fn respond_to(self, r: &'r Request<'_>) -> rocket::response::Result<'static> {
        let KVResponse(content, metadata, hash) = self;
        let content_length = content.len();
        let etag = kv_etag(hash);
        let not_modified = if_none_match_matches(r.headers().get_one("If-None-Match"), &etag);
        let mut response = Response::build_from(ObjectHeaders(metadata).respond_to(r)?);
        response.header(Header::new("ETag", etag));
        response.header(Header::new("Cache-Control", "private, no-cache"));
        if not_modified {
            response.status(Status::NotModified);
        } else {
            response
                .header(Header::new("Content-Length", content_length.to_string()))
                // must ensure that Metadata::respond_to does not set the body of the response
                .streamed_body(content.compat())
                .max_chunk_size(STREAM_MAX_CHUNK_SIZE);
        }
        Ok(response.finalize())
    }
}
