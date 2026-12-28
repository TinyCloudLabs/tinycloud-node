use std::collections::{BTreeMap, BTreeSet};

use sea_orm::{ConnectionTrait, DbBackend, DbErr, Statement, Value};
use time::OffsetDateTime;
use tinycloud_auth::{ipld_core::cid::multihash::Multihash, multihash_codetable::Code};

use crate::{
    auth_graph::{AuthGraphSnapshot, ChainTraversalError},
    hash::Hash,
    models::delegation::normalize_signing_ability,
    policy_capability::ability_matches,
    renewal::{self, RenewalNodeIdentity},
    types::Resource,
};

use super::{authorizing_grants, ChainGrant, SIGNING_KB_JWT_ACTION};

/// Blake3-256 multihash prefix (`code = 0x1e`, `size = 0x20`) prepended to the
/// 32-byte digest stored in `signing_quota.quota_key` (`grant:<hex>:<resource>`)
/// to match `renewal_lease.original_canonical` (34-byte multihash).
const BLAKE3_MULTIHASH_PREFIX_HEX: &str = "1e20";

pub(super) fn grant_key(key: &str) -> Option<(Hash, &str)> {
    let (id, resource) = key.strip_prefix("grant:")?.split_once(':')?;
    let digest = hex::decode(id).ok()?;
    if digest.len() != 32 {
        return None;
    }
    let mh = Multihash::wrap(u64::from(Code::Blake3_256), &digest).ok()?;
    Some((Hash::from(mh), resource))
}

pub(super) async fn grant_window<C: ConnectionTrait>(
    db: &C,
    identity: &RenewalNodeIdentity,
    id: Hash,
    now: i64,
) -> Result<Option<AuthGraphSnapshot>, DbErr> {
    match Box::pin(AuthGraphSnapshot::load_with_renewal_identity(
        db,
        &[id],
        &identity.stable_node_did,
        &identity.renewer_did,
        identity.epoch,
        now,
    ))
    .await
    {
        Ok(graph) => Ok(Some(graph)),
        Err(ChainTraversalError::Db(error)) => Err(error),
        Err(ChainTraversalError::LimitExceeded) => Ok(None),
    }
}

/// Expired signing counters for `owner` whose grant has a live renewal lease.
/// One query keeps owners without renewals to a single probe; the authorization
/// graph, not the lease's presence, determines each grant's current end.
async fn expired_leased_counters<C: ConnectionTrait>(
    db: &C,
    owner: &str,
    now: i64,
    now_str: &str,
) -> Result<Vec<(String, String)>, DbErr> {
    let backend = db.get_database_backend();
    let now = OffsetDateTime::from_unix_timestamp(now)
        .map_err(|error| DbErr::Custom(error.to_string()))?;
    let lease_cutoff = match backend {
        DbBackend::Postgres => Value::TimeDateTimeWithTimeZone(Some(Box::new(now))),
        DbBackend::Sqlite | DbBackend::MySql => now.date().with_time(now.time()).into(),
    };
    let sql = match backend {
        DbBackend::Postgres => {
            format!(
                "SELECT q.quota_key, q.expires_at
                 FROM signing_quota q
                 WHERE q.owner_did = $1
                   AND q.expires_at <= $2
                   AND q.quota_key LIKE 'grant:%'
                   AND EXISTS (
                       SELECT 1 FROM renewal_lease l
                       WHERE l.original_canonical = CASE
                           WHEN length(q.quota_key) > 71
                            AND substr(q.quota_key, 71, 1) = ':'
                            AND substr(q.quota_key, 7, 64) ~ '^[0-9a-fA-F]{{64}}$'
                           THEN decode('{BLAKE3_MULTIHASH_PREFIX_HEX}' || substr(q.quota_key, 7, 64), 'hex')
                       END
                         AND l.lease_expiry > $3
                   )"
            )
        }
        DbBackend::Sqlite => {
            format!(
                "SELECT q.quota_key, q.expires_at
                 FROM signing_quota q
                 WHERE q.owner_did = $1
                   AND q.expires_at <= $2
                   AND q.quota_key LIKE 'grant:%'
                   AND EXISTS (
                       SELECT 1 FROM renewal_lease l
                       WHERE length(q.quota_key) > 71
                         AND substr(q.quota_key, 71, 1) = ':'
                         AND l.original_canonical = unhex('{BLAKE3_MULTIHASH_PREFIX_HEX}' || substr(q.quota_key, 7, 64))
                         AND l.lease_expiry > $3
                   )"
            )
        }
        DbBackend::MySql => {
            format!(
                "SELECT q.quota_key, q.expires_at
                 FROM signing_quota q
                 WHERE q.owner_did = ?
                   AND q.expires_at <= ?
                   AND q.quota_key LIKE 'grant:%'
                   AND EXISTS (
                       SELECT 1 FROM renewal_lease l
                       WHERE CHAR_LENGTH(q.quota_key) > 71
                         AND SUBSTRING(q.quota_key, 71, 1) = ':'
                         AND l.original_canonical = UNHEX(CONCAT('{BLAKE3_MULTIHASH_PREFIX_HEX}', SUBSTRING(q.quota_key, 7, 64)))
                         AND l.lease_expiry > ?
                   )"
            )
        }
    };
    let rows = db
        .query_all(Statement::from_sql_and_values(
            backend,
            sql,
            [owner.into(), now_str.into(), lease_cutoff],
        ))
        .await?;
    rows.into_iter()
        .map(|row| {
            Ok((
                row.try_get("", "quota_key")?,
                row.try_get("", "expires_at")?,
            ))
        })
        .collect()
}

pub(super) struct RetainedCounter {
    pub key: String,
    pub previous_expiry: String,
    pub end: i64,
    pub apps: BTreeSet<String>,
}

/// Resolve expired counters under the same locks used when a stamp is issued.
/// SQLite's write transaction already excludes concurrent stamps. PostgreSQL
/// takes the advisory locks in ascending key order, matching session retirement.
pub(super) async fn retained_counters<C: ConnectionTrait>(
    db: &C,
    identity: &RenewalNodeIdentity,
    owner: &str,
    now: i64,
    now_str: &str,
) -> Result<Vec<RetainedCounter>, DbErr> {
    let candidates = expired_leased_counters(db, owner, now, now_str).await?;
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let mut grants: BTreeMap<Hash, Vec<(String, String, String)>> = BTreeMap::new();
    for (key, expiry) in candidates {
        if let Some((id, resource)) = grant_key(&key) {
            let resource = resource.to_string();
            grants.entry(id).or_default().push((key, expiry, resource));
        }
    }
    let mut ids: Vec<Hash> = grants.keys().copied().collect();
    if db.get_database_backend() == DbBackend::Postgres {
        ids.sort_unstable_by_key(renewal::original_lock_key);
        for id in &ids {
            renewal::lock_original(db, id)
                .await
                .map_err(|error| match error {
                    renewal::RenewalStoreError::Db(error) => error,
                    other => DbErr::Custom(other.to_string()),
                })?;
        }
    }

    let mut retained = Vec::new();
    for id in ids {
        let Some(graph) = grant_window(db, identity, id, now).await? else {
            continue;
        };
        let Some(end) = graph.effective_expiry(&id).filter(|end| *end > now) else {
            continue;
        };
        let Some(grant) = graph.delegation(&id) else {
            continue;
        };
        let chain_ids = graph.chain_ids_from(&id);
        for (key, previous_expiry, resource) in grants.remove(&id).unwrap_or_default() {
            let Ok(resource) = resource.parse::<Resource>() else {
                continue;
            };
            let chain = chain_ids
                .iter()
                .filter_map(|&node| {
                    let row = graph.delegation(&node)?;
                    let signs = graph.abilities(&node).iter().any(|held| {
                        let ability = normalize_signing_ability(held.ability.as_ref().as_ref());
                        ability_matches(&ability, SIGNING_KB_JWT_ACTION)
                            && resource.extends(&held.resource)
                    });
                    Some((
                        node,
                        ChainGrant {
                            delegator: row.delegator.clone(),
                            delegatee: row.delegatee.clone(),
                            signs,
                            parents: graph.parents(&node).to_vec(),
                        },
                    ))
                })
                .collect();
            let apps = authorizing_grants(owner, &grant.delegatee, [id], &chain)
                .map_err(|error| DbErr::Custom(error.to_string()))?
                .app_principals;
            retained.push(RetainedCounter {
                key,
                previous_expiry,
                end,
                apps,
            });
        }
    }
    Ok(retained)
}
