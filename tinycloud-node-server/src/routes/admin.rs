use rocket::{
    http::Status,
    request::{FromRequest, Outcome, Request},
    serde::json::Json,
    State,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

use crate::quota::QuotaCache;
use crate::TinyCloud;
use tinycloud_auth::resource::SpaceId;
use tinycloud_core::renewal::{self, RenewalSwitch};
use tinycloud_core::request_telemetry;
use tinycloud_core::sql::store::cutover::{CopyBackTarget, CutoverCoordinator, CutoverError};
use tinycloud_core::sql::types::SqlError;
use tinycloud_core::sql::SqlService;

/// Request guard that validates `Authorization: Bearer <TINYCLOUD_ADMIN_SECRET>`.
pub struct AdminAuth;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AdminAuth {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let secret = match std::env::var("TINYCLOUD_ADMIN_SECRET") {
            Ok(s) if !s.is_empty() => s,
            _ => return Outcome::Error((Status::ServiceUnavailable, "Admin API not configured")),
        };

        let header = match request.headers().get_one("Authorization") {
            Some(h) => h,
            None => return Outcome::Error((Status::Unauthorized, "Missing Authorization header")),
        };

        let token = match header.strip_prefix("Bearer ") {
            Some(t) => t,
            None => return Outcome::Error((Status::Unauthorized, "Invalid Authorization format")),
        };

        if token.as_bytes().ct_eq(secret.as_bytes()).into() {
            Outcome::Success(AdminAuth)
        } else {
            Outcome::Error((Status::Unauthorized, "Invalid admin secret"))
        }
    }
}

#[derive(Deserialize)]
pub struct SetQuotaRequest {
    pub limit_bytes: u64,
}

#[derive(Serialize)]
pub struct QuotaResponse {
    pub space_id: String,
    pub override_bytes: Option<u64>,
    pub effective_limit_bytes: Option<u64>,
    pub current_usage_bytes: Option<u64>,
}

#[derive(Serialize)]
pub struct QuotaListResponse {
    pub overrides: HashMap<String, u64>,
    pub default_limit_bytes: Option<u64>,
}

#[derive(Serialize)]
pub struct SpaceUsage {
    pub space_id: String,
    pub usage_bytes: Option<u64>,
}

#[derive(Serialize)]
pub struct UsageResponse {
    pub spaces: Vec<SpaceUsage>,
    pub count: usize,
}

/// Set an admin quota override for a space.
///
/// Overrides are held in memory only and DO NOT survive a node restart
/// (tracked in issue #104) — re-apply them after deploys, or set durable
/// limits through the billing sidecar instead.
#[put("/admin/quota/<space_id>", data = "<body>")]
pub async fn set_quota(
    _auth: AdminAuth,
    space_id: &str,
    body: Json<SetQuotaRequest>,
    quota_cache: &State<QuotaCache>,
) -> Result<Json<QuotaResponse>, (Status, String)> {
    let sid: tinycloud_auth::resource::SpaceId = space_id
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID".into()))?;
    tinycloud_core::request_telemetry::observe_space(&sid);
    quota_cache.set_limit(&sid, body.limit_bytes).await;
    Ok(Json(QuotaResponse {
        space_id: space_id.to_string(),
        override_bytes: Some(body.limit_bytes),
        effective_limit_bytes: Some(body.limit_bytes),
        current_usage_bytes: None,
    }))
}

/// Drop a space's admin override and mark any remote-cached limit stale.
///
/// The billing sidecar calls this after a plan change: the stale value is
/// served for at most one more write while the node refreshes the limit in
/// the background (writes are never blocked on the quota service).
#[delete("/admin/quota/<space_id>")]
pub async fn delete_quota(
    _auth: AdminAuth,
    space_id: &str,
    quota_cache: &State<QuotaCache>,
) -> Result<Json<QuotaResponse>, (Status, String)> {
    let sid: tinycloud_auth::resource::SpaceId = space_id
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID".into()))?;
    tinycloud_core::request_telemetry::observe_space(&sid);
    quota_cache.remove_limit(&sid).await;
    let effective = quota_cache.default_limit().map(|l| l.as_u64());
    Ok(Json(QuotaResponse {
        space_id: space_id.to_string(),
        override_bytes: None,
        effective_limit_bytes: effective,
        current_usage_bytes: None,
    }))
}

#[get("/admin/quota/<space_id>")]
pub async fn get_quota(
    _auth: AdminAuth,
    space_id: &str,
    quota_cache: &State<QuotaCache>,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<QuotaResponse>, (Status, String)> {
    let sid: tinycloud_auth::resource::SpaceId = space_id
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID".into()))?;
    tinycloud_core::request_telemetry::observe_space(&sid);
    let override_bytes = quota_cache.get_override(&sid).await;
    // Never resolve via get_limit() here: it pulls from the remote quota
    // service, and that service calls this endpoint per owned space to compute
    // usage — on a cold cache the two recurse into a mutual-call storm.
    // Report only what is already known locally (override/cached, else the
    // env default).
    let effective = match override_bytes {
        Some(b) => Some(b),
        None => match quota_cache.get_cached_remote(&sid).await {
            Some(b) => Some(b),
            None => quota_cache.default_limit().map(|l| l.as_u64()),
        },
    };
    let usage = tinycloud
        .store_size(&sid)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    Ok(Json(QuotaResponse {
        space_id: space_id.to_string(),
        override_bytes,
        effective_limit_bytes: effective,
        current_usage_bytes: usage,
    }))
}

#[get("/admin/quota")]
pub async fn list_quotas(
    _auth: AdminAuth,
    quota_cache: &State<QuotaCache>,
) -> Json<QuotaListResponse> {
    let overrides = quota_cache.list_overrides().await;
    for target in overrides.keys() {
        if let Ok(space) = target.parse() {
            tinycloud_core::request_telemetry::observe_space(&space);
        }
    }
    Json(QuotaListResponse {
        overrides,
        default_limit_bytes: quota_cache.default_limit().map(|l| l.as_u64()),
    })
}

/// Enumerate every space on the node with its authoritative metered usage
/// (`store_size`: KV block bytes + SQL/DuckDB artifact bytes, per #89).
/// Sorted by usage descending, with unknown (`null`) usage last. No
/// pagination: with a few hundred spaces this is a single pass.
#[get("/admin/usage")]
pub async fn get_usage(
    _auth: AdminAuth,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<UsageResponse>, (Status, String)> {
    let space_ids = tinycloud
        .list_space_ids_for_usage()
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    for sid in &space_ids {
        tinycloud_core::request_telemetry::observe_space(sid);
    }

    let mut spaces = Vec::with_capacity(space_ids.len());
    for sid in space_ids {
        let usage = tinycloud
            .store_size(&sid)
            .await
            .map_err(|e| (Status::InternalServerError, e.to_string()))?;
        spaces.push(SpaceUsage {
            space_id: sid.to_string(),
            usage_bytes: usage,
        });
    }

    // Descending by usage; `None` (unknown) sorts last.
    sort_usage_desc_nulls_last(&mut spaces);

    let count = spaces.len();
    Ok(Json(UsageResponse { spaces, count }))
}

/// Sort spaces by usage descending, with unknown (`None`) usage last.
fn sort_usage_desc_nulls_last(spaces: &mut [SpaceUsage]) {
    spaces.sort_by(|a, b| match (a.usage_bytes, b.usage_bytes) {
        (Some(x), Some(y)) => y.cmp(&x),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRenewalsRequest {
    pub paused: bool,
}

/// Node-wide renewal STOP-ALL switch state.
#[get("/admin/renewals")]
pub async fn get_renewals(
    _auth: AdminAuth,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<RenewalSwitch>, (Status, String)> {
    renewal::renewal_switch(tinycloud.connection())
        .await
        .map(Json)
        .map_err(|_| switch_unavailable())
}

/// Pause (`{"paused":true}`) or resume all scheduled renewals. Persisted in
/// the node database: survives restarts and applies to every node on it.
/// While paused no stamp is issued; lease registration and existing stamps
/// are unchanged. See `docs/runbooks/renewal-leases.md`.
#[put("/admin/renewals", data = "<body>")]
pub async fn set_renewals(
    _auth: AdminAuth,
    body: Json<SetRenewalsRequest>,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<RenewalSwitch>, (Status, String)> {
    let switch = tinycloud
        .set_renewals_paused(body.paused)
        .await
        .map_err(|_| switch_unavailable())?;
    // Fixed text per state: the log shipper keys warnings by message.
    if switch.paused {
        ::tracing::warn!(
            event = "renewal_scheduler_switch",
            paused = true,
            "renewals paused node-wide"
        );
    } else {
        ::tracing::warn!(
            event = "renewal_scheduler_switch",
            paused = false,
            "renewals resumed node-wide"
        );
    }
    Ok(Json(switch))
}

fn switch_unavailable() -> (Status, String) {
    (
        Status::ServiceUnavailable,
        "renewal switch unavailable".to_owned(),
    )
}

fn sql_store_unavailable() -> (Status, String) {
    (
        Status::ServiceUnavailable,
        "sql_store coordinator unavailable".to_owned(),
    )
}

#[derive(Serialize)]
pub struct SqlStoreSwitchStatus {
    pub paused: bool,
}

#[derive(Deserialize)]
pub struct SetSqlStoreSwitchRequest {
    pub paused: bool,
}

#[derive(Deserialize)]
pub struct SqlStoreDatabaseRequest {
    pub space: String,
    pub db: String,
}

#[derive(Deserialize)]
pub struct SqlStoreCopyBackRequest {
    pub space: String,
    pub db: String,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Serialize)]
pub struct SqlStoreCutoverResponse {
    pub cutover_revision: i64,
    pub epoch: i64,
    pub anchor_seq: u64,
    pub seed_seq: u64,
    pub bytes: u64,
    pub sha256: String,
    pub materialized_from_pg: bool,
}

#[derive(Serialize)]
pub struct SqlStoreCopyBackResponse {
    pub old_pg_revision: Option<i64>,
    pub local_seq: u64,
    pub new_pg_revision: i64,
    pub target: String,
    pub bytes: u64,
}

fn parse_space_and_db(space_raw: &str, db: &str) -> Result<(SpaceId, String), (Status, String)> {
    let space: SpaceId = space_raw
        .parse()
        .map_err(|_| (Status::BadRequest, "invalid space id".to_owned()))?;
    if db.is_empty()
        || db != db.trim()
        || db.chars().any(char::is_control)
        || db.contains(['/', '\\', '\0'])
        || db.contains("..")
    {
        return Err((Status::BadRequest, "invalid database id".to_owned()));
    }
    Ok((space, db.to_owned()))
}

fn parse_copy_back_target(target: Option<&str>) -> Result<CopyBackTarget, (Status, String)> {
    match target.unwrap_or("shadow") {
        "shadow" => Ok(CopyBackTarget::Shadow),
        "pg_master" => Ok(CopyBackTarget::PgMaster),
        _ => Err((
            Status::BadRequest,
            "invalid copy-back target (expected shadow or pg_master)".to_owned(),
        )),
    }
}

fn cutover_error_status(err: &CutoverError) -> Status {
    match err {
        CutoverError::CutoversPaused
        | CutoverError::KeysLocked
        | CutoverError::Sql(SqlError::Unavailable | SqlError::Busy(_))
        | CutoverError::Store(_) => Status::ServiceUnavailable,
        CutoverError::SpaceDeleted => Status::Gone,
        CutoverError::SpaceNotAllowlisted => Status::Forbidden,
        CutoverError::Key(_) => Status::BadRequest,
        CutoverError::AlreadyInFlight
        | CutoverError::StoreNotConditionalPut
        | CutoverError::ActiveNodesLackFreeze
        | CutoverError::WrongMode { .. }
        | CutoverError::NotOwner
        | CutoverError::UploaderNotClean(_)
        | CutoverError::RestoreCheckFailed(_)
        | CutoverError::LocalVerificationFailed(_)
        | CutoverError::ArtifactMovedOn
        | CutoverError::StaleSeed { .. }
        | CutoverError::SizeCapExceeded { .. }
        | CutoverError::DatabaseArtifact(_) => Status::Conflict,
        CutoverError::Mode(_)
        | CutoverError::Database(_)
        | CutoverError::Io(_)
        | CutoverError::Sql(_) => Status::InternalServerError,
    }
}

fn cutover_error_public_message(err: &CutoverError) -> &'static str {
    match err {
        CutoverError::CutoversPaused => "cutovers are paused",
        CutoverError::KeysLocked => "at-rest keys are locked",
        CutoverError::AlreadyInFlight => "cutover or copy-back already in flight",
        CutoverError::StoreNotConditionalPut => "object store conditional put required",
        CutoverError::ActiveNodesLackFreeze => "active cluster nodes do not all support freeze",
        CutoverError::SpaceNotAllowlisted => "space is not allowlisted for sql store",
        CutoverError::WrongMode { .. } => "unexpected sql store mode",
        CutoverError::NotOwner => "database does not belong to this node",
        CutoverError::UploaderNotClean(_) => "shadow uploader backlog is not clean",
        CutoverError::RestoreCheckFailed(_) => "restore verification failed",
        CutoverError::SizeCapExceeded { .. } => "database exceeds copy-back size limit",
        CutoverError::LocalVerificationFailed(_) => "local working copy verification failed",
        CutoverError::StaleSeed { .. } => "stale store-master sequence counter",
        CutoverError::ArtifactMovedOn => "postgres artifact revision moved on",
        CutoverError::SpaceDeleted => "space deleted",
        CutoverError::DatabaseArtifact(_) => "postgres artifact error",
        CutoverError::Mode(_) => "sql store mode transition error",
        CutoverError::Key(_) => "invalid database key",
        CutoverError::Store(_) => "object store unavailable",
        CutoverError::Sql(SqlError::Busy(_)) => "database temporarily busy",
        CutoverError::Sql(SqlError::Unavailable) => "database unavailable",
        CutoverError::Sql(_) => "sql service error",
        CutoverError::Database(_) => "control database error",
        CutoverError::Io(_) => "local storage error",
    }
}

/// Kill switch status: whether new SQL store-master cutovers are paused.
#[get("/admin/sql-store/cutovers")]
pub async fn get_sql_store_cutovers(
    _auth: AdminAuth,
    coord: &State<Option<std::sync::Arc<CutoverCoordinator>>>,
) -> Result<Json<SqlStoreSwitchStatus>, (Status, String)> {
    let coord = coord.inner().as_ref().ok_or_else(sql_store_unavailable)?;
    Ok(Json(SqlStoreSwitchStatus {
        paused: coord.cutovers_paused(),
    }))
}

/// Kill switch: pause (`{"paused":true}`) or resume new SQL store-master
/// cutovers while leaving copy-back and active store-master DBs running.
#[put("/admin/sql-store/cutovers", data = "<body>")]
pub async fn set_sql_store_cutovers(
    _auth: AdminAuth,
    body: Json<SetSqlStoreSwitchRequest>,
    coord: &State<Option<std::sync::Arc<CutoverCoordinator>>>,
) -> Result<Json<SqlStoreSwitchStatus>, (Status, String)> {
    let coord = coord.inner().as_ref().ok_or_else(sql_store_unavailable)?;
    coord.set_cutovers_paused(body.paused);
    ::tracing::info!(
        event = "sql_store_cutovers_switch",
        paused = body.paused,
        "sql_store cutovers switch updated"
    );
    Ok(Json(SqlStoreSwitchStatus {
        paused: coord.cutovers_paused(),
    }))
}

/// Kill switch status: whether store-master SQL writes are manually paused.
#[get("/admin/sql-store/writes")]
pub async fn get_sql_store_writes(
    _auth: AdminAuth,
    sql: &State<SqlService>,
) -> Json<SqlStoreSwitchStatus> {
    Json(SqlStoreSwitchStatus {
        paused: sql.store_master_writes_paused(),
    })
}

/// Kill switch: pause (`{"paused":true}`) or resume store-master SQL writes
/// (returns `503` with `Retry-After` while paused; reads continue).
#[put("/admin/sql-store/writes", data = "<body>")]
pub async fn set_sql_store_writes(
    _auth: AdminAuth,
    body: Json<SetSqlStoreSwitchRequest>,
    sql: &State<SqlService>,
) -> Json<SqlStoreSwitchStatus> {
    sql.set_store_master_writes_paused(body.paused);
    ::tracing::info!(
        event = "sql_store_writes_switch",
        paused = body.paused,
        "sql_store writes switch updated"
    );
    Json(SqlStoreSwitchStatus {
        paused: sql.store_master_writes_paused(),
    })
}

/// Run a fenced SQL store-master cutover (`shadow -> store_master`) for one DB.
#[post("/admin/sql-store/cutover", data = "<body>")]
pub async fn trigger_sql_store_cutover(
    _auth: AdminAuth,
    body: Json<SqlStoreDatabaseRequest>,
    coord: &State<Option<std::sync::Arc<CutoverCoordinator>>>,
) -> Result<Json<SqlStoreCutoverResponse>, (Status, String)> {
    let coord = coord.inner().as_ref().ok_or_else(sql_store_unavailable)?;
    let (space, db) = parse_space_and_db(&body.space, &body.db)?;
    let db_hash =
        request_telemetry::db_hash("sql", &space, &db).unwrap_or_else(|| "none".to_owned());
    let report = coord.cutover(&space, &db).await.map_err(|err| {
        ::tracing::info!(
            event = "sql_store_cutover_refused",
            db_hash = %db_hash,
            "sql_store cutover refused"
        );
        (
            cutover_error_status(&err),
            cutover_error_public_message(&err).to_owned(),
        )
    })?;
    Ok(Json(SqlStoreCutoverResponse {
        cutover_revision: report.cutover_revision,
        epoch: report.epoch,
        anchor_seq: report.anchor_seq,
        seed_seq: report.seed_seq,
        bytes: report.bytes,
        sha256: report.sha256,
        materialized_from_pg: report.materialized_from_pg,
    }))
}

/// Kill switch: copy a store-master database back to Postgres (`copying_back ->
/// shadow | pg_master`).
#[post("/admin/sql-store/copy-back", data = "<body>")]
pub async fn trigger_sql_store_copy_back(
    _auth: AdminAuth,
    body: Json<SqlStoreCopyBackRequest>,
    coord: &State<Option<std::sync::Arc<CutoverCoordinator>>>,
) -> Result<Json<SqlStoreCopyBackResponse>, (Status, String)> {
    let coord = coord.inner().as_ref().ok_or_else(sql_store_unavailable)?;
    let (space, db) = parse_space_and_db(&body.space, &body.db)?;
    let target = parse_copy_back_target(body.target.as_deref())?;
    let db_hash =
        request_telemetry::db_hash("sql", &space, &db).unwrap_or_else(|| "none".to_owned());
    let report = coord.copy_back(&space, &db, target).await.map_err(|err| {
        ::tracing::info!(
            event = "sql_store_copy_back_refused",
            db_hash = %db_hash,
            "sql_store copy-back refused"
        );
        (
            cutover_error_status(&err),
            cutover_error_public_message(&err).to_owned(),
        )
    })?;
    Ok(Json(SqlStoreCopyBackResponse {
        old_pg_revision: report.old_pg_revision,
        local_seq: report.local_seq,
        new_pg_revision: report.new_pg_revision,
        target: report.target.as_store_mode().as_str().to_owned(),
        bytes: report.bytes,
    }))
}

#[cfg(test)]
mod test {
    use super::*;

    fn su(space_id: &str, usage_bytes: Option<u64>) -> SpaceUsage {
        SpaceUsage {
            space_id: space_id.to_string(),
            usage_bytes,
        }
    }

    #[tokio::test]
    async fn sort_orders_desc_with_nulls_last() {
        let mut spaces = vec![
            su("a", Some(10)),
            su("b", None),
            su("c", Some(100)),
            su("d", None),
            su("e", Some(50)),
        ];
        sort_usage_desc_nulls_last(&mut spaces);
        let order: Vec<(&str, Option<u64>)> = spaces
            .iter()
            .map(|s| (s.space_id.as_str(), s.usage_bytes))
            .collect();
        assert_eq!(
            order,
            vec![
                ("c", Some(100)),
                ("e", Some(50)),
                ("a", Some(10)),
                ("b", None),
                ("d", None),
            ]
        );
    }

    #[test]
    fn sql_store_admin_parsers_and_status_mapping() {
        assert!(parse_copy_back_target(None).is_ok());
        assert_eq!(
            parse_copy_back_target(Some("shadow")).unwrap(),
            CopyBackTarget::Shadow
        );
        assert_eq!(
            parse_copy_back_target(Some("pg_master")).unwrap(),
            CopyBackTarget::PgMaster
        );
        assert!(parse_copy_back_target(Some("other")).is_err());

        assert!(parse_space_and_db("not-a-space", "v2n").is_err());
        assert!(parse_space_and_db(
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default",
            "../evil"
        )
        .is_err());
        assert!(parse_space_and_db(
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default",
            " v2n"
        )
        .is_err());
        assert!(parse_space_and_db(
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default",
            "v2n\n"
        )
        .is_err());
        let (sp, db) = parse_space_and_db(
            "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000001:default",
            "v2n",
        )
        .unwrap();
        assert_eq!(db, "v2n");
        assert!(sp.to_string().contains(":default"));

        assert_eq!(
            cutover_error_status(&CutoverError::CutoversPaused),
            Status::ServiceUnavailable
        );
        assert_eq!(
            cutover_error_status(&CutoverError::SpaceNotAllowlisted),
            Status::Forbidden
        );
        assert_eq!(
            cutover_error_status(&CutoverError::AlreadyInFlight),
            Status::Conflict
        );
        assert_eq!(
            cutover_error_status(&CutoverError::StoreNotConditionalPut),
            Status::Conflict
        );
        let io_err = CutoverError::Io("/srv/data/internal-path: errno 28".into());
        let public = cutover_error_public_message(&io_err);
        assert_eq!(public, "local storage error");
        assert!(!public.contains("internal-path"));
    }
}
