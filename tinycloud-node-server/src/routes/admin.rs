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
use time::{Duration as TimeDuration, OffsetDateTime};
use tinycloud_core::encryption_network::EncryptionService;
use tinycloud_core::keys::Secrets;
use tinycloud_core::operator_hosting::{
    self, HostingEviction, OwnerAllowlistEntry, OwnerStatus, PurgeOwnerReport,
};
use tinycloud_core::renewal::{self, RenewalSwitch};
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

/// Set a persistent operator quota override for a space.
#[put("/admin/quota/<space_id>", data = "<body>")]
pub async fn set_quota(
    _auth: AdminAuth,
    space_id: &str,
    body: Json<SetQuotaRequest>,
    quota_cache: &State<QuotaCache>,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<QuotaResponse>, (Status, String)> {
    let sid: tinycloud_auth::resource::SpaceId = space_id
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID".into()))?;
    tinycloud_core::request_telemetry::observe_space(&sid);
    operator_hosting::set_space_quota(tinycloud.connection(), &sid.to_string(), body.limit_bytes)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    quota_cache.set_limit(&sid, body.limit_bytes).await;
    Ok(Json(QuotaResponse {
        space_id: space_id.to_string(),
        override_bytes: Some(body.limit_bytes),
        effective_limit_bytes: Some(body.limit_bytes),
        current_usage_bytes: None,
    }))
}

/// Drop a space's admin override and mark any remote-cached limit stale.
#[delete("/admin/quota/<space_id>")]
pub async fn delete_quota(
    _auth: AdminAuth,
    space_id: &str,
    quota_cache: &State<QuotaCache>,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<QuotaResponse>, (Status, String)> {
    let sid: tinycloud_auth::resource::SpaceId = space_id
        .parse()
        .map_err(|_| (Status::BadRequest, "Invalid space ID".into()))?;
    tinycloud_core::request_telemetry::observe_space(&sid);
    operator_hosting::delete_space_quota(tinycloud.connection(), &sid.to_string())
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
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
        .list_space_ids()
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminOwnerView {
    #[serde(flatten)]
    pub entry: OwnerAllowlistEntry,
    pub used_bytes: u64,
    pub spaces_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminOwnersResponse {
    pub owners: Vec<AdminOwnerView>,
    pub machine_used_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_limit_bytes: Option<u64>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PutOwnerRequest {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub status: Option<OwnerStatus>,
    #[serde(default, alias = "max_storage_bytes")]
    pub max_storage_bytes: Option<u64>,
    #[serde(default, alias = "max_spaces")]
    pub max_spaces: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteOwnerResponse {
    pub owner_did: String,
    pub deleted: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EvictOwnerRequest {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default, alias = "grace_days")]
    pub grace_days: Option<i64>,
    #[serde(default, alias = "grace_seconds")]
    pub grace_seconds: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvictOwnerResponse {
    pub owner: OwnerAllowlistEntry,
    pub eviction: HostingEviction,
}

async fn owner_view_for(
    tinycloud: &TinyCloud,
    entry: OwnerAllowlistEntry,
) -> Result<AdminOwnerView, (Status, String)> {
    let used_bytes = tinycloud
        .owner_store_size(&entry.owner_did)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let spaces_count = tinycloud
        .owner_space_ids(&entry.owner_did)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?
        .len();
    Ok(AdminOwnerView {
        entry,
        used_bytes,
        spaces_count,
    })
}

#[get("/admin/owners")]
pub async fn get_owners(
    _auth: AdminAuth,
    tinycloud: &State<TinyCloud>,
    config: &State<crate::config::Config>,
) -> Result<Json<AdminOwnersResponse>, (Status, String)> {
    let entries = operator_hosting::list_owners(tinycloud.connection())
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let mut owners = Vec::with_capacity(entries.len());
    for entry in entries {
        owners.push(owner_view_for(tinycloud, entry).await?);
    }
    let machine_used_bytes = tinycloud
        .total_store_size()
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    Ok(Json(AdminOwnersResponse {
        owners,
        machine_used_bytes,
        machine_limit_bytes: config.hosting.machine_storage_limit.map(|b| b.as_u64()),
    }))
}

#[put("/admin/owners/<owner_did>", data = "<body>")]
pub async fn put_owner(
    _auth: AdminAuth,
    owner_did: &str,
    body: Json<PutOwnerRequest>,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<AdminOwnerView>, (Status, String)> {
    let req = body.into_inner();
    let canon = operator_hosting::canonicalize_owner_did(owner_did)
        .map_err(|e| (Status::BadRequest, e.to_string()))?;
    let entry = operator_hosting::set_owner_policy(
        tinycloud.connection(),
        &canon,
        req.label,
        req.status.unwrap_or(OwnerStatus::Active),
        req.max_storage_bytes,
        req.max_spaces,
    )
    .await
    .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    tinycloud.invalidate_owner_hosting_cache().await;
    Ok(Json(owner_view_for(tinycloud, entry).await?))
}

#[delete("/admin/owners/<owner_did>")]
pub async fn delete_owner(
    _auth: AdminAuth,
    owner_did: &str,
    tinycloud: &State<TinyCloud>,
) -> Result<Json<DeleteOwnerResponse>, (Status, String)> {
    let canon = operator_hosting::canonicalize_owner_did(owner_did)
        .map_err(|e| (Status::BadRequest, e.to_string()))?;
    let deleted = operator_hosting::delete_owner(tinycloud.connection(), &canon)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    tinycloud.invalidate_owner_hosting_cache().await;
    Ok(Json(DeleteOwnerResponse {
        owner_did: canon,
        deleted,
    }))
}

#[post("/admin/owners/<owner_did>/evict", data = "<body>")]
pub async fn evict_owner(
    _auth: AdminAuth,
    owner_did: &str,
    body: Option<Json<EvictOwnerRequest>>,
    tinycloud: &State<TinyCloud>,
    encryption: Option<&State<EncryptionService>>,
) -> Result<Json<EvictOwnerResponse>, (Status, String)> {
    let req = body.map(|b| b.into_inner()).unwrap_or_default();
    let canon = operator_hosting::canonicalize_owner_did(owner_did)
        .map_err(|e| (Status::BadRequest, e.to_string()))?;
    let keypair = tinycloud
        .secrets()
        .node_signing_keypair()
        .or_else(|| encryption.and_then(|enc| enc.node_keypair().cloned()))
        .ok_or_else(|| {
            (
                Status::InternalServerError,
                "node signing key unavailable".to_string(),
            )
        })?;
    let node_did = tinycloud_core::keys::public_key_to_did_key(keypair.public());

    let issued_at = OffsetDateTime::now_utc();
    let grace_duration = if let Some(secs) = req.grace_seconds {
        if secs < 0 {
            return Err((
                Status::BadRequest,
                "graceSeconds must be non-negative".into(),
            ));
        }
        TimeDuration::seconds(secs)
    } else if let Some(days) = req.grace_days {
        if days < 0 {
            return Err((Status::BadRequest, "graceDays must be non-negative".into()));
        }
        TimeDuration::days(days)
    } else {
        TimeDuration::days(7)
    };
    let grace_until = issued_at + grace_duration;
    let eviction = operator_hosting::sign_hosting_eviction(
        &keypair,
        &node_did,
        &canon,
        req.reason,
        issued_at,
        grace_until,
    )
    .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let eviction_json = serde_json::to_string(&eviction)
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let owner = operator_hosting::begin_owner_eviction(
        tinycloud.connection(),
        &canon,
        grace_until,
        eviction_json,
    )
    .await
    .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    tinycloud.invalidate_owner_hosting_cache().await;
    Ok(Json(EvictOwnerResponse { owner, eviction }))
}

pub(crate) async fn execute_owner_purge(
    tinycloud: &TinyCloud,
    config: &crate::config::Config,
    owner_did: &str,
    sql_service: Option<&SqlService>,
    #[cfg(feature = "duckdb")] duckdb_service: Option<&tinycloud_core::duckdb::DuckDbService>,
    quota_cache: Option<&QuotaCache>,
) -> Result<PurgeOwnerReport, (Status, String)> {
    let canon = operator_hosting::canonicalize_owner_did(owner_did)
        .map_err(|e| (Status::BadRequest, e.to_string()))?;
    let spaces = tinycloud
        .owner_space_ids(&canon)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    let sql_objects = crate::space_purge_executor::PurgeSqlObjects::open(&config.storage)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    for space in &spaces {
        if let Some(sql) = sql_service {
            sql.drain_and_evict_space(space)
                .await
                .map_err(|e| (Status::InternalServerError, e.to_string()))?;
        }
        #[cfg(feature = "duckdb")]
        if let Some(duckdb) = duckdb_service {
            duckdb
                .drain_and_evict_space(space)
                .await
                .map_err(|e| (Status::InternalServerError, e.to_string()))?;
        }
        let prefix = crate::storage::sql_object::purge::SqlPhysicalPrefix::for_space(space);
        match &sql_objects {
            crate::space_purge_executor::PurgeSqlObjects::S3(store) => {
                while !store
                    .purge_prefix_batch(&prefix)
                    .await
                    .map_err(|e| (Status::InternalServerError, e.to_string()))?
                {}
            }
            crate::space_purge_executor::PurgeSqlObjects::FileSystem(store) => {
                while !store
                    .purge_prefix_batch(&prefix)
                    .await
                    .map_err(|e| (Status::InternalServerError, e.to_string()))?
                {}
            }
        }
    }
    let report = tinycloud
        .purge_owner_spaces_local(&canon)
        .await
        .map_err(|e| (Status::InternalServerError, e.to_string()))?;
    if let Some(cache) = quota_cache {
        for space in &spaces {
            cache.remove_limit(space).await;
        }
    }
    Ok(report)
}

#[cfg(feature = "duckdb")]
#[post("/admin/owners/<owner_did>/purge")]
pub async fn purge_owner(
    _auth: AdminAuth,
    owner_did: &str,
    tinycloud: &State<TinyCloud>,
    config: &State<crate::config::Config>,
    quota_cache: &State<QuotaCache>,
    sql_service: Option<&State<SqlService>>,
    duckdb_service: Option<&State<tinycloud_core::duckdb::DuckDbService>>,
) -> Result<Json<PurgeOwnerReport>, (Status, String)> {
    execute_owner_purge(
        tinycloud.inner(),
        config.inner(),
        owner_did,
        sql_service.map(|s| s.inner()),
        duckdb_service.map(|d| d.inner()),
        Some(quota_cache.inner()),
    )
    .await
    .map(Json)
}

#[cfg(not(feature = "duckdb"))]
#[post("/admin/owners/<owner_did>/purge")]
pub async fn purge_owner(
    _auth: AdminAuth,
    owner_did: &str,
    tinycloud: &State<TinyCloud>,
    config: &State<crate::config::Config>,
    quota_cache: &State<QuotaCache>,
    sql_service: Option<&State<SqlService>>,
) -> Result<Json<PurgeOwnerReport>, (Status, String)> {
    execute_owner_purge(
        tinycloud.inner(),
        config.inner(),
        owner_did,
        sql_service.map(|s| s.inner()),
        Some(quota_cache.inner()),
    )
    .await
    .map(Json)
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
}
