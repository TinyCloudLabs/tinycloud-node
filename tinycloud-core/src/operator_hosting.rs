use std::collections::HashSet;
use std::str::FromStr;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sea_orm::{
    ActiveValue::Set, ColumnTrait, Condition, ConnectionTrait, DatabaseBackend,
    DatabaseTransaction, DbErr, EntityTrait, QueryFilter, QueryOrder, Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tinycloud_auth::identity::{canonicalize_principal, did_principal_matches};
use tinycloud_auth::ipld_core::cid::multibase;
use tinycloud_auth::resource::SpaceId;

use crate::encryption::ColumnEncryption;
use crate::hash::Hash;
use crate::keys::{Keypair, PublicKey};
use crate::models::{operator_allowlist, operator_space_quota};

/// Lifecycle status of an owner hosted on this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerStatus {
    Active,
    Evicting,
    Evicted,
    Denied,
}

impl OwnerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Evicting => "evicting",
            Self::Evicted => "evicted",
            Self::Denied => "denied",
        }
    }
}

impl FromStr for OwnerStatus {
    type Err = DbErr;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "active" => Ok(Self::Active),
            "evicting" => Ok(Self::Evicting),
            "evicted" => Ok(Self::Evicted),
            "denied" => Ok(Self::Denied),
            _ => Err(DbErr::Custom(format!(
                "invalid owner hosting status: {value}"
            ))),
        }
    }
}

/// Signed receipt issued when a node admits an owner's hosting request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostingAcceptance {
    pub version: u8,
    pub kind: String,
    pub node_did: String,
    pub owner_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_storage_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_spaces: Option<u32>,
    pub accepted_at: String,
    pub signature: String,
}

/// Signed eviction notice issued when an operator begins an owner's eviction grace period.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostingEviction {
    pub version: u8,
    pub kind: String,
    pub node_did: String,
    pub owner_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub issued_at: String,
    pub grace_until: String,
    pub signature: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedHostingAcceptance<'a> {
    version: u8,
    kind: &'a str,
    node_did: &'a str,
    owner_did: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_storage_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_spaces: Option<u32>,
    accepted_at: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedHostingEviction<'a> {
    version: u8,
    kind: &'a str,
    node_did: &'a str,
    owner_did: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    issued_at: &'a str,
    grace_until: &'a str,
}

/// Canonical domain view of an `operator_allowlist` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerAllowlistEntry {
    pub owner_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub status: OwnerStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_storage_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_spaces: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceptance_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eviction_json: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl TryFrom<operator_allowlist::Model> for OwnerAllowlistEntry {
    type Error = DbErr;

    fn try_from(row: operator_allowlist::Model) -> Result<Self, Self::Error> {
        let max_storage_bytes = row
            .max_storage_bytes
            .map(u64::try_from)
            .transpose()
            .map_err(|_| DbErr::Custom("invalid negative owner storage quota".into()))?;
        let max_spaces = row
            .max_spaces
            .map(u32::try_from)
            .transpose()
            .map_err(|_| DbErr::Custom("invalid negative owner space limit".into()))?;
        let format_ts = |ts: OffsetDateTime| -> Result<String, DbErr> {
            ts.format(&Rfc3339)
                .map_err(|e| DbErr::Custom(format!("failed to format timestamp: {e}")))
        };
        Ok(Self {
            owner_did: row.owner_did,
            label: row.label,
            status: row.status.parse()?,
            max_storage_bytes,
            max_spaces,
            grace_until: row.grace_until.map(format_ts).transpose()?,
            acceptance_json: row.acceptance_json,
            eviction_json: row.eviction_json,
            created_at: format_ts(row.created_at)?,
            updated_at: format_ts(row.updated_at)?,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct OwnerAllowlistUpsert {
    pub label: Option<String>,
    pub status: Option<OwnerStatus>,
    pub max_storage_bytes: Option<u64>,
    pub max_spaces: Option<u32>,
    pub grace_until: Option<OffsetDateTime>,
    pub acceptance_json: Option<String>,
    pub eviction_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeOwnerReport {
    pub owner_did: String,
    pub purged_spaces: Vec<String>,
    pub blocks_removed: u64,
    pub rows_deleted: u64,
}

/// Canonicalize an owner DID principal across verifiable DID methods.
pub fn canonicalize_owner_did(raw: &str) -> Result<String, DbErr> {
    canonicalize_principal(raw).map_err(|e| DbErr::Custom(format!("invalid owner DID: {e}")))
}

fn sign_canonical_jcs<T: Serialize>(keypair: &Keypair, payload: &T) -> Result<String, DbErr> {
    let canonical =
        serde_jcs::to_vec(payload).map_err(|e| DbErr::Custom(format!("JCS encode error: {e}")))?;
    let sig = keypair
        .sign(&canonical)
        .map_err(|e| DbErr::Custom(format!("signing failed: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(sig))
}

fn ed25519_pubkey_from_did_key(did: &str) -> Result<PublicKey, DbErr> {
    let multibase_key = did
        .strip_prefix("did:key:")
        .ok_or_else(|| DbErr::Custom("expected did:key node signer".into()))?;
    let (_, raw) = multibase::decode(multibase_key)
        .map_err(|_| DbErr::Custom("invalid did:key multibase encoding".into()))?;
    let ed_bytes = raw
        .strip_prefix(&[0xed, 0x01])
        .ok_or_else(|| DbErr::Custom("expected Ed25519 did:key multicodec".into()))?;
    let ed_pk = libp2p::identity::ed25519::PublicKey::try_from_bytes(ed_bytes)
        .map_err(|_| DbErr::Custom("invalid Ed25519 public key bytes".into()))?;
    Ok(PublicKey::from(ed_pk))
}

fn verify_canonical_jcs<T: Serialize>(
    node_did: &str,
    payload: &T,
    signature_b64: &str,
) -> Result<bool, DbErr> {
    let pubkey = ed25519_pubkey_from_did_key(node_did)?;
    let canonical =
        serde_jcs::to_vec(payload).map_err(|e| DbErr::Custom(format!("JCS encode error: {e}")))?;
    let Ok(sig) = URL_SAFE_NO_PAD.decode(signature_b64.as_bytes()) else {
        return Ok(false);
    };
    Ok(pubkey.verify(&canonical, &sig))
}

pub fn sign_hosting_acceptance(
    keypair: &Keypair,
    node_did: &str,
    owner_did: &str,
    max_storage_bytes: Option<u64>,
    max_spaces: Option<u32>,
    now: OffsetDateTime,
) -> Result<HostingAcceptance, DbErr> {
    let owner_did = canonicalize_owner_did(owner_did)?;
    let accepted_at = now
        .format(&Rfc3339)
        .map_err(|e| DbErr::Custom(format!("timestamp format failed: {e}")))?;
    let unsigned = UnsignedHostingAcceptance {
        version: 1,
        kind: "tinycloud.hosting.acceptance.v1",
        node_did,
        owner_did: &owner_did,
        max_storage_bytes,
        max_spaces,
        accepted_at: &accepted_at,
    };
    let signature = sign_canonical_jcs(keypair, &unsigned)?;
    Ok(HostingAcceptance {
        version: 1,
        kind: "tinycloud.hosting.acceptance.v1".to_string(),
        node_did: node_did.to_string(),
        owner_did,
        max_storage_bytes,
        max_spaces,
        accepted_at,
        signature,
    })
}

pub fn verify_hosting_acceptance(acceptance: &HostingAcceptance) -> Result<bool, DbErr> {
    let unsigned = UnsignedHostingAcceptance {
        version: acceptance.version,
        kind: &acceptance.kind,
        node_did: &acceptance.node_did,
        owner_did: &acceptance.owner_did,
        max_storage_bytes: acceptance.max_storage_bytes,
        max_spaces: acceptance.max_spaces,
        accepted_at: &acceptance.accepted_at,
    };
    verify_canonical_jcs(&acceptance.node_did, &unsigned, &acceptance.signature)
}

pub fn sign_hosting_eviction(
    keypair: &Keypair,
    node_did: &str,
    owner_did: &str,
    reason: Option<String>,
    issued_at: OffsetDateTime,
    grace_until: OffsetDateTime,
) -> Result<HostingEviction, DbErr> {
    let owner_did = canonicalize_owner_did(owner_did)?;
    let issued_str = issued_at
        .format(&Rfc3339)
        .map_err(|e| DbErr::Custom(format!("timestamp format failed: {e}")))?;
    let grace_str = grace_until
        .format(&Rfc3339)
        .map_err(|e| DbErr::Custom(format!("timestamp format failed: {e}")))?;
    let unsigned = UnsignedHostingEviction {
        version: 1,
        kind: "tinycloud.hosting.eviction.v1",
        node_did,
        owner_did: &owner_did,
        reason: reason.as_deref(),
        issued_at: &issued_str,
        grace_until: &grace_str,
    };
    let signature = sign_canonical_jcs(keypair, &unsigned)?;
    Ok(HostingEviction {
        version: 1,
        kind: "tinycloud.hosting.eviction.v1".to_string(),
        node_did: node_did.to_string(),
        owner_did,
        reason,
        issued_at: issued_str,
        grace_until: grace_str,
        signature,
    })
}

pub fn verify_hosting_eviction(eviction: &HostingEviction) -> Result<bool, DbErr> {
    let unsigned = UnsignedHostingEviction {
        version: eviction.version,
        kind: &eviction.kind,
        node_did: &eviction.node_did,
        owner_did: &eviction.owner_did,
        reason: eviction.reason.as_deref(),
        issued_at: &eviction.issued_at,
        grace_until: &eviction.grace_until,
    };
    verify_canonical_jcs(&eviction.node_did, &unsigned, &eviction.signature)
}

pub async fn list_owners<C: ConnectionTrait>(conn: &C) -> Result<Vec<OwnerAllowlistEntry>, DbErr> {
    let rows = operator_allowlist::Entity::find()
        .order_by_asc(operator_allowlist::Column::CreatedAt)
        .order_by_asc(operator_allowlist::Column::OwnerDid)
        .all(conn)
        .await?;
    rows.into_iter()
        .map(OwnerAllowlistEntry::try_from)
        .collect()
}

pub fn find_owner_in_slice(
    entries: &[OwnerAllowlistEntry],
    owner_did: &str,
) -> Result<Option<OwnerAllowlistEntry>, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    if let Some(exact) = entries.iter().find(|entry| entry.owner_did == canon) {
        return Ok(Some(exact.clone()));
    }
    Ok(entries
        .iter()
        .find(|entry| did_principal_matches(&canon, &entry.owner_did))
        .cloned())
}

pub async fn get_owner<C: ConnectionTrait>(
    conn: &C,
    owner_did: &str,
) -> Result<Option<OwnerAllowlistEntry>, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    if let Some(row) = operator_allowlist::Entity::find_by_id(canon.clone())
        .one(conn)
        .await?
    {
        return Ok(Some(OwnerAllowlistEntry::try_from(row)?));
    }
    let all = operator_allowlist::Entity::find().all(conn).await?;
    for row in all {
        if did_principal_matches(&canon, &row.owner_did) {
            return Ok(Some(OwnerAllowlistEntry::try_from(row)?));
        }
    }
    Ok(None)
}

pub async fn upsert_owner<C: ConnectionTrait>(
    conn: &C,
    owner_did: &str,
    patch: OwnerAllowlistUpsert,
) -> Result<OwnerAllowlistEntry, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    let now = OffsetDateTime::now_utc();
    let max_storage_bytes = patch
        .max_storage_bytes
        .map(i64::try_from)
        .transpose()
        .map_err(|_| DbErr::Custom("max_storage_bytes exceeds i64::MAX".into()))?;
    let max_spaces = patch
        .max_spaces
        .map(i32::try_from)
        .transpose()
        .map_err(|_| DbErr::Custom("max_spaces exceeds i32::MAX".into()))?;

    let existing = operator_allowlist::Entity::find_by_id(canon.clone())
        .one(conn)
        .await?;
    let model = match existing {
        Some(prev) => {
            let status = patch
                .status
                .map(|s| s.as_str().to_string())
                .unwrap_or(prev.status);
            let active = operator_allowlist::ActiveModel {
                owner_did: Set(canon),
                label: Set(patch.label.or(prev.label)),
                status: Set(status),
                max_storage_bytes: Set(max_storage_bytes.or(prev.max_storage_bytes)),
                max_spaces: Set(max_spaces.or(prev.max_spaces)),
                grace_until: Set(patch.grace_until.or(prev.grace_until)),
                acceptance_json: Set(patch.acceptance_json.or(prev.acceptance_json)),
                eviction_json: Set(patch.eviction_json.or(prev.eviction_json)),
                created_at: Set(prev.created_at),
                updated_at: Set(now),
            };
            operator_allowlist::Entity::update(active)
                .exec(conn)
                .await?
        }
        None => {
            let active = operator_allowlist::ActiveModel {
                owner_did: Set(canon),
                label: Set(patch.label),
                status: Set(patch
                    .status
                    .unwrap_or(OwnerStatus::Active)
                    .as_str()
                    .to_string()),
                max_storage_bytes: Set(max_storage_bytes),
                max_spaces: Set(max_spaces),
                grace_until: Set(patch.grace_until),
                acceptance_json: Set(patch.acceptance_json),
                eviction_json: Set(patch.eviction_json),
                created_at: Set(now),
                updated_at: Set(now),
            };
            operator_allowlist::Entity::insert(active)
                .exec_with_returning(conn)
                .await?
        }
    };
    OwnerAllowlistEntry::try_from(model)
}

/// Explicitly replace optional quota/status fields for an allowed/updated owner.
pub async fn set_owner_policy<C: ConnectionTrait>(
    conn: &C,
    owner_did: &str,
    label: Option<String>,
    status: OwnerStatus,
    max_storage_bytes: Option<u64>,
    max_spaces: Option<u32>,
) -> Result<OwnerAllowlistEntry, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    let now = OffsetDateTime::now_utc();
    let max_storage_bytes = max_storage_bytes
        .map(i64::try_from)
        .transpose()
        .map_err(|_| DbErr::Custom("max_storage_bytes exceeds i64::MAX".into()))?;
    let max_spaces = max_spaces
        .map(i32::try_from)
        .transpose()
        .map_err(|_| DbErr::Custom("max_spaces exceeds i32::MAX".into()))?;
    let existing = operator_allowlist::Entity::find_by_id(canon.clone())
        .one(conn)
        .await?;
    let model = match existing {
        Some(prev) => {
            let active = operator_allowlist::ActiveModel {
                owner_did: Set(canon),
                label: Set(label.or(prev.label)),
                status: Set(status.as_str().to_string()),
                max_storage_bytes: Set(max_storage_bytes),
                max_spaces: Set(max_spaces),
                grace_until: Set(if status == OwnerStatus::Active {
                    None
                } else {
                    prev.grace_until
                }),
                acceptance_json: Set(prev.acceptance_json),
                eviction_json: Set(if status == OwnerStatus::Active {
                    None
                } else {
                    prev.eviction_json
                }),
                created_at: Set(prev.created_at),
                updated_at: Set(now),
            };
            operator_allowlist::Entity::update(active)
                .exec(conn)
                .await?
        }
        None => {
            let active = operator_allowlist::ActiveModel {
                owner_did: Set(canon),
                label: Set(label),
                status: Set(status.as_str().to_string()),
                max_storage_bytes: Set(max_storage_bytes),
                max_spaces: Set(max_spaces),
                grace_until: Set(None),
                acceptance_json: Set(None),
                eviction_json: Set(None),
                created_at: Set(now),
                updated_at: Set(now),
            };
            operator_allowlist::Entity::insert(active)
                .exec_with_returning(conn)
                .await?
        }
    };
    OwnerAllowlistEntry::try_from(model)
}

pub async fn delete_owner<C: ConnectionTrait>(conn: &C, owner_did: &str) -> Result<bool, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    let res = operator_allowlist::Entity::delete_by_id(canon)
        .exec(conn)
        .await?;
    Ok(res.rows_affected > 0)
}

/// Pin `owner_did` as the first active owner when `operator_allowlist` is empty
/// (used under `owner_only` mode when `hosting.owner_dids` is empty so a fresh
/// personal node never locks out its own owner). Returns `Ok(Some(entry))` if
/// allowed/pinned as `Active`, or `Ok(None)` if another owner is already pinned
/// or `owner_did` is not `Active`.
pub async fn try_auto_pin_first_owner<C: ConnectionTrait + TransactionTrait>(
    conn: &C,
    owner_did: &str,
    default_max_storage_bytes: Option<u64>,
    default_max_spaces: Option<u32>,
    acceptance_json: Option<String>,
) -> Result<Option<OwnerAllowlistEntry>, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    let tx = conn.begin().await?;
    if tx.get_database_backend() == DatabaseBackend::Postgres {
        // Constant lock namespace distinct from purge guard.
        tx.execute(Statement::from_string(
            DatabaseBackend::Postgres,
            "SELECT pg_advisory_xact_lock(748201931)",
        ))
        .await?;
    }
    let existing = operator_allowlist::Entity::find().all(&tx).await?;
    if existing.is_empty() {
        let entry = upsert_owner(
            &tx,
            &canon,
            OwnerAllowlistUpsert {
                status: Some(OwnerStatus::Active),
                max_storage_bytes: default_max_storage_bytes,
                max_spaces: default_max_spaces,
                acceptance_json,
                ..Default::default()
            },
        )
        .await?;
        tx.commit().await?;
        return Ok(Some(entry));
    }
    if let Some(found) = existing
        .into_iter()
        .find(|row| did_principal_matches(&canon, &row.owner_did))
    {
        let mut entry = OwnerAllowlistEntry::try_from(found)?;
        if entry.status == OwnerStatus::Active {
            if entry.acceptance_json.is_none() && acceptance_json.is_some() {
                entry = upsert_owner(
                    &tx,
                    &canon,
                    OwnerAllowlistUpsert {
                        acceptance_json,
                        ..Default::default()
                    },
                )
                .await?;
            }
            tx.commit().await?;
            return Ok(Some(entry));
        }
    }
    tx.rollback().await?;
    Ok(None)
}

pub async fn record_acceptance_if_absent<C: ConnectionTrait>(
    conn: &C,
    owner_did: &str,
    acceptance_json: String,
) -> Result<OwnerAllowlistEntry, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    upsert_owner(
        conn,
        &canon,
        OwnerAllowlistUpsert {
            status: Some(OwnerStatus::Active),
            acceptance_json: Some(acceptance_json),
            ..Default::default()
        },
    )
    .await
}

pub async fn begin_owner_eviction<C: ConnectionTrait>(
    conn: &C,
    owner_did: &str,
    grace_until: OffsetDateTime,
    eviction_json: String,
) -> Result<OwnerAllowlistEntry, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    let now = OffsetDateTime::now_utc();
    let existing = operator_allowlist::Entity::find_by_id(canon.clone())
        .one(conn)
        .await?;
    let model = match existing {
        Some(prev) => {
            let active = operator_allowlist::ActiveModel {
                owner_did: Set(canon),
                label: Set(prev.label),
                status: Set(OwnerStatus::Evicting.as_str().to_string()),
                max_storage_bytes: Set(prev.max_storage_bytes),
                max_spaces: Set(prev.max_spaces),
                grace_until: Set(Some(grace_until)),
                acceptance_json: Set(prev.acceptance_json),
                eviction_json: Set(Some(eviction_json)),
                created_at: Set(prev.created_at),
                updated_at: Set(now),
            };
            operator_allowlist::Entity::update(active)
                .exec(conn)
                .await?
        }
        None => {
            let active = operator_allowlist::ActiveModel {
                owner_did: Set(canon),
                label: Set(None),
                status: Set(OwnerStatus::Evicting.as_str().to_string()),
                max_storage_bytes: Set(None),
                max_spaces: Set(None),
                grace_until: Set(Some(grace_until)),
                acceptance_json: Set(None),
                eviction_json: Set(Some(eviction_json)),
                created_at: Set(now),
                updated_at: Set(now),
            };
            operator_allowlist::Entity::insert(active)
                .exec_with_returning(conn)
                .await?
        }
    };
    OwnerAllowlistEntry::try_from(model)
}

pub async fn mark_owner_evicted<C: ConnectionTrait>(
    conn: &C,
    owner_did: &str,
) -> Result<OwnerAllowlistEntry, DbErr> {
    let canon = canonicalize_owner_did(owner_did)?;
    upsert_owner(
        conn,
        &canon,
        OwnerAllowlistUpsert {
            status: Some(OwnerStatus::Evicted),
            ..Default::default()
        },
    )
    .await
}

pub async fn list_space_quotas<C: ConnectionTrait>(conn: &C) -> Result<Vec<(String, u64)>, DbErr> {
    let rows = operator_space_quota::Entity::find()
        .order_by_asc(operator_space_quota::Column::SpaceId)
        .all(conn)
        .await?;
    rows.into_iter()
        .map(|row| {
            let limit = u64::try_from(row.limit_bytes)
                .map_err(|_| DbErr::Custom("negative space quota limit".into()))?;
            Ok((row.space_id, limit))
        })
        .collect()
}

pub async fn set_space_quota<C: ConnectionTrait>(
    conn: &C,
    space_id: &str,
    limit_bytes: u64,
) -> Result<(), DbErr> {
    let limit_i64 = i64::try_from(limit_bytes)
        .map_err(|_| DbErr::Custom("space quota exceeds i64::MAX".into()))?;
    let now = OffsetDateTime::now_utc();
    let existing = operator_space_quota::Entity::find_by_id(space_id.to_string())
        .one(conn)
        .await?;
    match existing {
        Some(_) => {
            operator_space_quota::Entity::update(operator_space_quota::ActiveModel {
                space_id: Set(space_id.to_string()),
                limit_bytes: Set(limit_i64),
                updated_at: Set(now),
            })
            .exec(conn)
            .await?;
        }
        None => {
            operator_space_quota::Entity::insert(operator_space_quota::ActiveModel {
                space_id: Set(space_id.to_string()),
                limit_bytes: Set(limit_i64),
                updated_at: Set(now),
            })
            .exec(conn)
            .await?;
        }
    }
    Ok(())
}

pub async fn delete_space_quota<C: ConnectionTrait>(
    conn: &C,
    space_id: &str,
) -> Result<bool, DbErr> {
    let res = operator_space_quota::Entity::delete_by_id(space_id.to_string())
        .exec(conn)
        .await?;
    Ok(res.rows_affected > 0)
}

/// Collect distinct KV block `(space, value, generation)` pairs belonging to `spaces`
/// before database rows are deleted.
pub(crate) async fn collect_kv_blocks_for_spaces<C: ConnectionTrait>(
    conn: &C,
    spaces: &[SpaceId],
) -> Result<Vec<(SpaceId, Hash, i64)>, DbErr> {
    let backend = conn.get_database_backend();
    let mut blocks = HashSet::new();
    for space in spaces {
        let space_str = space.to_string();
        for sql in [
            "SELECT DISTINCT value, generation FROM kv_write WHERE space = $1",
            "SELECT DISTINCT value, generation FROM kv_orphan_candidate WHERE space = $1",
        ] {
            let rows = conn
                .query_all(Statement::from_sql_and_values(
                    backend,
                    sql,
                    [space_str.clone().into()],
                ))
                .await?;
            for row in rows {
                let value: Hash = row.try_get("", "value")?;
                let generation: i64 = row.try_get("", "generation")?;
                blocks.insert((space.clone(), value, generation));
            }
        }
    }
    Ok(blocks.into_iter().collect())
}

/// Portable database purge of all rows belonging to `spaces` plus orphan
/// signed-record cleanup (`delegation`, `invocation`, `revocation`,
/// `renewal_lease`, `renewal_stamp`, `actor`) while preserving
/// `revocation_tombstone`, `renewal_lease_stop`, and any records shared with
/// other live spaces, and marking `owner_did` as `'evicted'`.
pub(crate) async fn purge_owner_spaces_db_tx(
    tx: &DatabaseTransaction,
    owner_did: &str,
    spaces: &[SpaceId],
    encryption: Option<&ColumnEncryption>,
) -> Result<u64, DbErr> {
    let backend = tx.get_database_backend();
    let mut rows_deleted: u64 = 0;
    let mut seed_records: HashSet<Hash> = HashSet::new();

    for space in spaces {
        let space_str = space.to_string();

        // Collect record IDs naming this space before deleting capability/event links.
        for sql in [
            "SELECT DISTINCT event AS id FROM event_order WHERE space = $1",
            "SELECT DISTINCT delegation AS id FROM ability WHERE (resource = $1 OR substr(resource, 1, length($1) + 1) = $1 || '/')",
            "SELECT DISTINCT invocation AS id FROM invoked_abilities WHERE (resource = $1 OR substr(resource, 1, length($1) + 1) = $1 || '/')",
        ] {
            let rows = tx
                .query_all(Statement::from_sql_and_values(
                    backend,
                    sql,
                    [space_str.clone().into()],
                ))
                .await?;
            for row in rows {
                seed_records.insert(row.try_get("", "id")?);
            }
        }

        // 1. Database-phase space leaves.
        for sql in [
            "DELETE FROM hook_delivery WHERE subscription_id IN (SELECT id FROM hook_subscription WHERE space_id = $1)",
            "DELETE FROM hook_subscription WHERE space_id = $1",
            "DELETE FROM signed_kv_ticket WHERE space_id = $1",
            "DELETE FROM database_artifact WHERE space = $1",
            "DELETE FROM sql_wal_mark WHERE space = $1",
            "DELETE FROM database_alias WHERE space = $1",
            "DELETE FROM database_legacy_artifact WHERE space = $1",
            "DELETE FROM meeting_legacy_write_guard WHERE space = $1",
            "DELETE FROM sql_database WHERE space = $1",
            "DELETE FROM operator_space_quota WHERE space_id = $1",
        ] {
            rows_deleted += tx
                .execute(Statement::from_sql_and_values(
                    backend,
                    sql,
                    [space_str.clone().into()],
                ))
                .await?
                .rows_affected();
        }

        // 2. Objects-phase inventory tables (PostgreSQL also owns chunked artifact tables).
        for sql in [
            "DELETE FROM kv_orphan_attempt WHERE space = $1",
            "DELETE FROM kv_orphan_candidate WHERE space = $1",
            "DELETE FROM kv_blob_generation WHERE space = $1",
            "DELETE FROM sql_store_object WHERE space = $1",
            "DELETE FROM sql_store_manifest WHERE space = $1",
            "DELETE FROM sql_store_mode WHERE space = $1",
        ] {
            rows_deleted += tx
                .execute(Statement::from_sql_and_values(
                    backend,
                    sql,
                    [space_str.clone().into()],
                ))
                .await?
                .rows_affected();
        }
        if backend == DatabaseBackend::Postgres {
            for sql in [
                "UPDATE artifact_part SET state = 'deleting' WHERE space = $1 AND state <> 'deleting'",
                "DELETE FROM artifact_chunk WHERE space = $1",
                "DELETE FROM artifact_part WHERE space = $1",
                "DELETE FROM artifact_space_owner WHERE space = $1",
            ] {
                rows_deleted += tx
                    .execute(Statement::from_sql_and_values(
                        backend,
                        sql,
                        [space_str.clone().into()],
                    ))
                    .await?
                    .rows_affected();
            }
        }

        // 3. Completion-phase KV, epoch, event, ability, and space tables.
        for sql in [
            "DELETE FROM current_kv WHERE space = $1",
            "DELETE FROM kv_delete WHERE space = $1",
            "DELETE FROM kv_erasure_release WHERE space = $1",
            "DELETE FROM kv_erasure WHERE space = $1",
            "DELETE FROM kv_write WHERE space = $1",
            "DELETE FROM event_order WHERE space = $1",
            "DELETE FROM epoch_order WHERE space = $1",
            "DELETE FROM epoch_head WHERE space = $1",
            "DELETE FROM epoch WHERE space = $1",
            "DELETE FROM ability WHERE (resource = $1 OR substr(resource, 1, length($1) + 1) = $1 || '/')",
            "DELETE FROM invoked_abilities WHERE (resource = $1 OR substr(resource, 1, length($1) + 1) = $1 || '/')",
            "DELETE FROM space WHERE id = $1",
        ] {
            rows_deleted += tx
                .execute(Statement::from_sql_and_values(
                    backend,
                    sql,
                    [space_str.clone().into()],
                ))
                .await?
                .rows_affected();
        }
    }

    // 4. Clean up orphaned signed records no longer tied to any remaining space,
    //    preserving tombstones and stopped renewal leases.
    if !seed_records.is_empty() {
        rows_deleted += cleanup_orphaned_records(tx, seed_records, encryption).await?;
    }

    mark_owner_evicted(tx, owner_did).await?;
    Ok(rows_deleted)
}

async fn cleanup_orphaned_records(
    tx: &DatabaseTransaction,
    seeds: HashSet<Hash>,
    encryption: Option<&ColumnEncryption>,
) -> Result<u64, DbErr> {
    use crate::models::{
        abilities, actor, delegation, delegation_cid_alias, delegation_mode, invocation,
        invocation_replay, revocation,
    };
    use crate::relationships::{invoked_abilities, parent_delegations};

    let backend = tx.get_database_backend();

    // Expand parent closure from the space-linked seeds to find delegations/invocations/revocations
    // associated only with purged spaces.
    let mut closure: HashSet<Hash> = HashSet::new();
    let mut queue: Vec<Hash> = seeds.into_iter().collect();
    while !queue.is_empty() {
        let batch: Vec<Hash> = queue.drain(..).filter(|id| closure.insert(*id)).collect();
        if batch.is_empty() {
            continue;
        }
        for page in batch.chunks(64) {
            let parents = parent_delegations::Entity::find()
                .filter(
                    Condition::any()
                        .add(parent_delegations::Column::Child.is_in(page.iter().copied()))
                        .add(parent_delegations::Column::Parent.is_in(page.iter().copied())),
                )
                .all(tx)
                .await?;
            for edge in parents {
                if !closure.contains(&edge.parent) {
                    queue.push(edge.parent);
                }
                if !closure.contains(&edge.child) {
                    queue.push(edge.child);
                }
            }
            let aliases = delegation_cid_alias::Entity::find()
                .filter(
                    Condition::any()
                        .add(delegation_cid_alias::Column::Id.is_in(page.iter().copied()))
                        .add(delegation_cid_alias::Column::Canonical.is_in(page.iter().copied())),
                )
                .all(tx)
                .await?;
            for alias in aliases {
                if !closure.contains(&alias.id) {
                    queue.push(alias.id);
                }
                if !closure.contains(&alias.canonical) {
                    queue.push(alias.canonical);
                }
            }
            let revocations = revocation::Entity::find()
                .filter(revocation::Column::Revoked.is_in(page.iter().copied()))
                .all(tx)
                .await?;
            for rev in revocations {
                if !closure.contains(&rev.id) {
                    queue.push(rev.id);
                }
            }
        }
    }

    // Also include any renewal leases whose original is in the closure.
    let closure_vec: Vec<Hash> = closure.iter().copied().collect();
    for page in closure_vec.chunks(64) {
        let values: Vec<sea_orm::Value> = page
            .iter()
            .copied()
            .map(|h| Vec::<u8>::from(h).into())
            .collect();
        let placeholders = (1..=values.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(",");
        let lease_rows = tx
            .query_all(Statement::from_sql_and_values(
                backend,
                format!(
                    "SELECT lease_cid FROM renewal_lease WHERE original_canonical IN ({placeholders})"
                ),
                values,
            ))
            .await?;
        for row in lease_rows {
            let cid =
                Hash::try_from(row.try_get::<Vec<u8>>("", "lease_cid")?).map_err(DbErr::from)?;
            closure.insert(cid);
        }
    }

    // Any node still referenced by another live space's abilities, invoked abilities,
    // or event_order keeps all of its ancestors and leases alive.
    let mut keep: HashSet<Hash> = HashSet::new();
    let all_candidates: Vec<Hash> = closure.iter().copied().collect();
    for page in all_candidates.chunks(64) {
        for ab in abilities::Entity::find()
            .filter(abilities::Column::Delegation.is_in(page.iter().copied()))
            .all(tx)
            .await?
        {
            keep.insert(ab.delegation);
        }
        for ia in invoked_abilities::Entity::find()
            .filter(invoked_abilities::Column::Invocation.is_in(page.iter().copied()))
            .all(tx)
            .await?
        {
            keep.insert(ia.invocation);
        }
        for eo in crate::relationships::event_order::Entity::find()
            .filter(crate::relationships::event_order::Column::Event.is_in(page.iter().copied()))
            .all(tx)
            .await?
        {
            keep.insert(eo.event);
        }
    }
    let mut keep_queue: Vec<Hash> = keep.iter().copied().collect();
    while !keep_queue.is_empty() {
        let batch: Vec<Hash> = std::mem::take(&mut keep_queue);
        for page in batch.chunks(64) {
            for edge in parent_delegations::Entity::find()
                .filter(parent_delegations::Column::Child.is_in(page.iter().copied()))
                .all(tx)
                .await?
            {
                if closure.contains(&edge.parent) && keep.insert(edge.parent) {
                    keep_queue.push(edge.parent);
                }
            }
        }
    }

    let orphan_ids: HashSet<Hash> = closure.difference(&keep).copied().collect();
    if orphan_ids.is_empty() {
        return Ok(0);
    }

    // Delegate tombstone writing, stopped lease preservation, renewal cleanup,
    // and record/actor deletion to the shared purge records helper.
    crate::space_purge_records::remove_records_with_encryption_for_cleanup(
        tx,
        &orphan_ids,
        encryption,
    )
    .await?;

    // Remove remaining replay cache markers tied solely to deleted invocations if any remain.
    let ids_vec: Vec<Hash> = orphan_ids.into_iter().collect();
    let mut extra_deleted = 0u64;
    for page in ids_vec.chunks(64) {
        let res = invocation_replay::Entity::delete_many()
            .filter(invocation_replay::Column::ContentHash.is_in(page.iter().copied()))
            .exec(tx)
            .await?;
        extra_deleted += res.rows_affected;
    }
    let _ = (
        actor::Column::Id,
        delegation::Column::Id,
        delegation_mode::Column::DelegationId,
        invocation::Column::Id,
    );
    Ok(extra_deleted + ids_vec.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use crate::models::space;
    use crate::storage::memory::MemoryStore;
    use crate::storage::{HashBuffer, ImmutableReadStore, ImmutableWriteStore};
    use futures::io::AsyncWriteExt;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;
    use tinycloud_auth::resolver::DID_METHODS;
    use tinycloud_auth::ssi::jwk::JWK;

    async fn test_db() -> sea_orm::DatabaseConnection {
        let mut opts = ConnectOptions::new("sqlite::memory:".to_string());
        opts.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opts).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        db
    }

    #[test]
    fn acceptance_and_eviction_signatures_round_trip() {
        let secret = crate::keys::StaticSecret::new(vec![0x33; 32]).unwrap();
        let node_did = secret.node_did();
        let keypair = secret.node_keypair();
        let owner = "did:pkh:eip155:1:0xAbCdEf0123456789AbCdEf0123456789AbCdEf01";
        let now = OffsetDateTime::now_utc();

        let acceptance =
            sign_hosting_acceptance(&keypair, &node_did, owner, Some(1024 * 1024), Some(4), now)
                .unwrap();
        assert!(verify_hosting_acceptance(&acceptance).unwrap());

        let mut tampered = acceptance.clone();
        tampered.max_spaces = Some(99);
        assert!(!verify_hosting_acceptance(&tampered).unwrap());

        let eviction = sign_hosting_eviction(
            &keypair,
            &node_did,
            owner,
            Some("policy".to_string()),
            now,
            now + time::Duration::days(7),
        )
        .unwrap();
        assert!(verify_hosting_eviction(&eviction).unwrap());

        let mut bad_eviction = eviction.clone();
        bad_eviction.grace_until = "2099-01-01T00:00:00Z".to_string();
        assert!(!verify_hosting_eviction(&bad_eviction).unwrap());
    }

    #[tokio::test]
    async fn allowlist_quota_and_auto_pin_crud_on_sqlite() {
        let db = test_db().await;
        let owner_a = format!(
            "{}",
            DID_METHODS
                .generate(&JWK::generate_ed25519().unwrap(), "key")
                .unwrap()
        );
        let owner_b = format!(
            "{}",
            DID_METHODS
                .generate(&JWK::generate_ed25519().unwrap(), "key")
                .unwrap()
        );

        let pinned = try_auto_pin_first_owner(&db, &owner_a, Some(10_000), Some(3), None)
            .await
            .unwrap()
            .expect("empty allowlist auto-pins first owner");
        assert_eq!(pinned.status, OwnerStatus::Active);
        assert_eq!(pinned.max_storage_bytes, Some(10_000));
        assert_eq!(pinned.max_spaces, Some(3));

        // Second distinct owner is refused auto-pin.
        assert!(
            try_auto_pin_first_owner(&db, &owner_b, Some(10_000), Some(3), None)
                .await
                .unwrap()
                .is_none()
        );

        // Quota CRUD.
        let space_a = format!(
            "tinycloud:{}:default",
            owner_a.strip_prefix("did:").unwrap()
        );
        set_space_quota(&db, &space_a, 4096).await.unwrap();
        assert_eq!(
            list_space_quotas(&db).await.unwrap(),
            vec![(space_a.clone(), 4096)]
        );
        assert!(delete_space_quota(&db, &space_a).await.unwrap());
        assert!(list_space_quotas(&db).await.unwrap().is_empty());

        // Eviction + deletion.
        let grace = OffsetDateTime::now_utc() + time::Duration::days(7);
        let ev = begin_owner_eviction(&db, &owner_a, grace, "{}".to_string())
            .await
            .unwrap();
        assert_eq!(ev.status, OwnerStatus::Evicting);
        assert!(delete_owner(&db, &owner_a).await.unwrap());
        assert!(get_owner(&db, &owner_a).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn purge_owner_spaces_local_clears_blocks_rows_and_marks_evicted() {
        let conn = test_db().await;
        let store = MemoryStore::default();
        let db = crate::SpaceDatabase::new(
            conn.clone(),
            store,
            crate::keys::StaticSecret::new(vec![0x55; 32]).unwrap(),
        )
        .await
        .unwrap();

        let owner_a = DID_METHODS
            .generate(&JWK::generate_ed25519().unwrap(), "key")
            .unwrap();
        let owner_b = DID_METHODS
            .generate(&JWK::generate_ed25519().unwrap(), "key")
            .unwrap();
        let space_a = SpaceId::new(owner_a.clone(), "docs".parse().unwrap()).unwrap();
        let space_b = SpaceId::new(owner_b.clone(), "docs".parse().unwrap()).unwrap();

        for s in [&space_a, &space_b] {
            space::Entity::insert(space::ActiveModel {
                id: Set(crate::types::SpaceIdWrap(s.clone())),
            })
            .exec(&conn)
            .await
            .unwrap();
        }
        set_space_quota(&conn, &space_a.to_string(), 50_000)
            .await
            .unwrap();

        // Persist a block and reference it via kv_write for owner_a's space.
        let mut staged = HashBuffer::new(Vec::new());
        staged.write_all(b"friend-data-payload").await.unwrap();
        let value = db.storage().persist(&space_a, staged, 0).await.unwrap();
        assert!(db.storage().contains(&space_a, &value, 0).await.unwrap());

        conn.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO actor (id) VALUES (?)",
            [owner_a.to_string().into()],
        ))
        .await
        .unwrap();
        let inv = crate::hash::hash(b"inv-a");
        let epoch = crate::hash::hash(b"epoch-a");
        conn.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO invocation (id, invoker, issued_at, facts, serialization, serialization_format) VALUES (?,?,CURRENT_TIMESTAMP,NULL,?,0)",
            [inv.into(), owner_a.to_string().into(), vec![1u8].into()],
        ))
        .await
        .unwrap();
        conn.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO epoch (seq, id, space) VALUES (1,?,?)",
            [epoch.into(), space_a.to_string().into()],
        ))
        .await
        .unwrap();
        conn.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO event_order (seq, epoch, epoch_seq, event, space) VALUES (1,?,1,?,?)",
            [epoch.into(), inv.into(), space_a.to_string().into()],
        ))
        .await
        .unwrap();
        conn.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO kv_write (space,key,invocation,seq,epoch,epoch_seq,value,metadata,generation,size) VALUES (?,'k',?,1,?,1,?,'{}',0,19)",
            [space_a.to_string().into(), inv.into(), epoch.into(), value.into()],
        ))
        .await
        .unwrap();
        conn.execute(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO current_kv (space,key,invocation,seq,epoch,epoch_seq,value,metadata,generation,deleted) VALUES (?,'k',?,1,?,1,?,'{}',0,false)",
            [space_a.to_string().into(), inv.into(), epoch.into(), value.into()],
        ))
        .await
        .unwrap();

        assert_eq!(db.owner_store_size(&owner_a.to_string()).await.unwrap(), 19);
        assert_eq!(db.total_store_size().await.unwrap(), 19);

        let report = db
            .purge_owner_spaces_local(&owner_a.to_string())
            .await
            .unwrap();
        assert_eq!(report.purged_spaces, vec![space_a.to_string()]);
        assert_eq!(report.blocks_removed, 1);

        assert!(!db.storage().contains(&space_a, &value, 0).await.unwrap());
        assert_eq!(db.owner_store_size(&owner_a.to_string()).await.unwrap(), 0);
        assert_eq!(db.total_store_size().await.unwrap(), 0);
        assert!(list_space_quotas(&conn).await.unwrap().is_empty());
        assert_eq!(db.list_space_ids().await.unwrap(), vec![space_b.clone()]);
        let entry = get_owner(&conn, &owner_a.to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry.status, OwnerStatus::Evicted);
    }
}
