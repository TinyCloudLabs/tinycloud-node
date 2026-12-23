//! Peer records for host replication: which other nodes this node remembers
//! for a space, and the check of the owner approval a node shows to become
//! one.
//!
//! The approval is the delegation a node already holds to host the space: the
//! owner's own signature granting `tinycloud.space/host` to that node's DID.
//! A record never replaces it. It adds the peer's address, whether the owner
//! still has to accept it, and whether the owner blocked it.
use crate::hash::hash;
use crate::host_grant::{is_host_resource, is_unrestricted, plain_did, HOST_ABILITY};
use crate::models::{delegation, replication_peer};
use crate::util::DelegationInfo;
use sea_orm::{
    sea_query::{Expr, OnConflict},
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use std::collections::HashSet;
use time::{Duration, OffsetDateTime};
use tinycloud_auth::{
    authorization::TinyCloudDelegation, identity::did_principal_matches, resource::SpaceId,
};

/// Peers remembered per space, blocked ones not counted.
pub const MAX_PEERS_PER_SPACE: u64 = 64;
/// Peers remembered per DID the owner approved. A node that shows up under
/// new DIDs replaces its own records, not those of others.
pub const MAX_PEERS_PER_APPROVAL: usize = 4;
/// Blocked DIDs kept per space.
pub const MAX_BLOCKED_PER_SPACE: usize = 256;
/// Shortest time between two updates of a record's `last_seen`.
pub const LAST_SEEN_INTERVAL: Duration = Duration::minutes(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerStatus {
    Active,
    /// Waits for the owner. Refused only while the node requires approval.
    Pending,
    /// Refused whatever else would let it in.
    Blocked,
}

impl PeerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Pending => "pending",
            Self::Blocked => "blocked",
        }
    }
}

impl replication_peer::Model {
    /// The stored status; a value this node does not know counts as blocked.
    pub fn peer_status(&self) -> PeerStatus {
        match self.status.as_str() {
            "active" => PeerStatus::Active,
            "pending" => PeerStatus::Pending,
            _ => PeerStatus::Blocked,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("the approval is not a signed delegation")]
    Malformed,
    #[error("the approval's signature is not valid")]
    Signature,
    #[error("the approval is not signed by the owner of this space")]
    NotOwner,
    #[error("the approval names a different node")]
    OtherNode,
    #[error("the approval must grant hosting of this space and nothing else")]
    Scope,
    #[error("the approval expired or is not valid yet")]
    Time,
}

/// What a node shows to prove that a space's owner lets it host the space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostApproval {
    /// The owner's signed approval, as stored.
    pub owner: Vec<u8>,
    /// Set when the owner approved the node's key for this space rather than
    /// its DID: that key's own grant to the DID
    /// ([`crate::host_log::sign_host_link_ucan`]).
    pub link: Option<Vec<u8>>,
}

impl HostApproval {
    /// Check that the owner of `space` currently lets `node_did` host it, and
    /// that nothing else is granted. Whether the approval was revoked is not
    /// checked here. Returns the DID the owner approved.
    pub async fn check(
        &self,
        space: &SpaceId,
        node_did: &str,
        now: OffsetDateTime,
    ) -> Result<String, ApprovalError> {
        let owner = parse(&self.owner)?;
        if !owner.parents.is_empty()
            || !did_principal_matches(space.did().as_str(), &owner.delegator)
        {
            return Err(ApprovalError::NotOwner);
        }
        let Some(link) = &self.link else {
            check_grant(&owner, space, node_did, now).await?;
            return Ok(plain_did(&owner.delegate).to_string());
        };
        let link = parse(link)?;
        if link.parents != [hash(&self.owner).to_cid(0x55)] {
            return Err(ApprovalError::NotOwner);
        }
        check_grant(&owner, space, &link.delegator, now).await?;
        check_grant(&link, space, node_did, now).await?;
        Ok(plain_did(&link.delegator).to_string())
    }
}

fn parse(raw: &[u8]) -> Result<DelegationInfo, ApprovalError> {
    let parsed = TinyCloudDelegation::from_bytes(raw).map_err(|_| ApprovalError::Malformed)?;
    DelegationInfo::try_from(parsed).map_err(|_| ApprovalError::Malformed)
}

/// Check that `info` is signed, valid now, and lets `holder` host `space` and
/// do nothing else.
async fn check_grant(
    info: &DelegationInfo,
    space: &SpaceId,
    holder: &str,
    now: OffsetDateTime,
) -> Result<(), ApprovalError> {
    if !did_principal_matches(&info.delegate, holder) {
        return Err(ApprovalError::OtherNode);
    }
    let hosting_only = !info.capabilities.is_empty()
        && info.capabilities.iter().all(|cap| {
            cap.ability.as_ref().as_ref() == HOST_ABILITY
                && is_host_resource(&cap.resource, space)
                && is_unrestricted(&cap.caveats)
        });
    if !hosting_only {
        return Err(ApprovalError::Scope);
    }
    if info.not_before.is_some_and(|start| now < start) || info.expiry.is_some_and(|end| end <= now)
    {
        return Err(ApprovalError::Time);
    }
    delegation::check_signature(&info.delegation)
        .await
        .map_err(|_| ApprovalError::Signature)
}

pub async fn get<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
) -> Result<Option<replication_peer::Model>, DbErr> {
    replication_peer::Entity::find_by_id((space.to_string(), peer_did.to_string()))
        .one(db)
        .await
}

/// Every record of `space`, first seen first.
pub async fn list<C: ConnectionTrait>(
    db: &C,
    space: &str,
) -> Result<Vec<replication_peer::Model>, DbErr> {
    replication_peer::Entity::find()
        .filter(replication_peer::Column::Space.eq(space))
        .order_by_asc(replication_peer::Column::FirstSeen)
        .order_by_asc(replication_peer::Column::PeerDid)
        .all(db)
        .await
}

/// Spaces with at least one peer this node knows an address for.
pub async fn spaces_with_address<C: ConnectionTrait>(db: &C) -> Result<Vec<String>, DbErr> {
    replication_peer::Entity::find()
        .select_only()
        .column(replication_peer::Column::Space)
        .distinct()
        .filter(replication_peer::Column::Url.is_not_null())
        .filter(is_blocked().not())
        .into_tuple()
        .all(db)
        .await
}

/// The DIDs the owner blocked in `space`.
pub async fn blocked<C: ConnectionTrait>(db: &C, space: &str) -> Result<HashSet<String>, DbErr> {
    let dids: Vec<String> = replication_peer::Entity::find()
        .select_only()
        .column(replication_peer::Column::PeerDid)
        .filter(replication_peer::Column::Space.eq(space))
        .filter(is_blocked())
        .into_tuple()
        .all(db)
        .await?;
    Ok(dids.into_iter().collect())
}

/// A status this node does not know counts as blocked.
fn is_blocked() -> sea_orm::sea_query::SimpleExpr {
    replication_peer::Column::Status
        .is_not_in([PeerStatus::Active.as_str(), PeerStatus::Pending.as_str()])
}

/// Remember `peer_did` for `space` unless it is remembered already, with
/// `status` for a new record. `host_did` is the DID the owner approved. Its
/// oldest records make room for a new one, or for one that comes to it from
/// another approval. `None` when the space's records are full.
pub async fn remember<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    host_did: &str,
    url: Option<&str>,
    status: PeerStatus,
) -> Result<Option<replication_peer::Model>, DbErr> {
    let known = get(db, space, peer_did).await?;
    if let Some(row) = &known {
        if row.host_did == host_did || row.peer_status() == PeerStatus::Blocked {
            return Ok(known);
        }
    }
    let others: Vec<replication_peer::Model> = list(db, space)
        .await?
        .into_iter()
        .filter(|row| row.peer_status() != PeerStatus::Blocked && row.peer_did != peer_did)
        .collect();
    let mut same_host: Vec<&replication_peer::Model> = others
        .iter()
        .filter(|row| row.host_did == host_did)
        .collect();
    same_host.sort_by_key(|row| (row.peer_status() == PeerStatus::Active, row.last_seen));
    let excess = (same_host.len() + 1).saturating_sub(MAX_PEERS_PER_APPROVAL);
    if known.is_none() && others.len() - excess >= MAX_PEERS_PER_SPACE as usize {
        return Ok(None);
    }
    for row in &same_host[..excess] {
        forget(db, space, &row.peer_did).await?;
    }
    if known.is_some() {
        return Ok(known);
    }
    insert(db, space, peer_did, host_did, url, status).await?;
    get(db, space, peer_did).await
}

/// Insert a record. A concurrent insert of the same peer keeps its own row.
async fn insert<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    host_did: &str,
    url: Option<&str>,
    status: PeerStatus,
) -> Result<(), DbErr> {
    let now = OffsetDateTime::now_utc();
    let row = replication_peer::Model {
        space: space.to_string(),
        peer_did: peer_did.to_string(),
        host_did: host_did.to_string(),
        url: url.map(str::to_string),
        status: status.as_str().to_string(),
        first_seen: now,
        last_seen: now,
    };
    replication_peer::Entity::insert(replication_peer::ActiveModel::from(row))
        .on_conflict(
            OnConflict::columns([
                replication_peer::Column::Space,
                replication_peer::Column::PeerDid,
            ])
            .do_nothing()
            .to_owned(),
        )
        .do_nothing()
        .exec(db)
        .await?;
    Ok(())
}

/// Delete the record of `peer_did`, unless it is blocked.
pub async fn forget<C: ConnectionTrait>(db: &C, space: &str, peer_did: &str) -> Result<(), DbErr> {
    replication_peer::Entity::delete_many()
        .filter(replication_peer::Column::Space.eq(space))
        .filter(replication_peer::Column::PeerDid.eq(peer_did))
        .filter(is_blocked().not())
        .exec(db)
        .await?;
    Ok(())
}

/// Block `peer_did`, known or not, together with the DIDs the owner
/// `approved` for it, so that it cannot return under another DID. `false`
/// when the space's blocked DIDs are full.
pub async fn block<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    approved: &[String],
) -> Result<bool, DbErr> {
    let record = get(db, space, peer_did).await?;
    let host_did = record
        .map(|record| record.host_did)
        .filter(|did| did != peer_did)
        .or_else(|| approved.first().cloned())
        .unwrap_or_else(|| peer_did.to_string());
    let mut dids = vec![peer_did];
    for did in std::iter::once(&host_did).chain(approved) {
        if !dids.contains(&did.as_str()) {
            dids.push(did);
        }
    }
    let known = blocked(db, space).await?;
    let added = dids.iter().filter(|did| !known.contains(**did)).count();
    if added > 0 && known.len() + added > MAX_BLOCKED_PER_SPACE {
        return Ok(false);
    }
    for did in dids {
        // An approved DID stands for itself.
        let host = if did == peer_did { &host_did } else { did };
        insert(db, space, did, host, None, PeerStatus::Blocked).await?;
        set_status(db, space, did, PeerStatus::Blocked).await?;
    }
    set_host_did(db, space, peer_did, &host_did).await?;
    Ok(true)
}

/// Accept a known peer; `false` when the peer is not known. The `also` DIDs
/// are unblocked with it: what [`block`] blocked together with it.
pub async fn accept<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    also: &[String],
) -> Result<bool, DbErr> {
    if !set_status(db, space, peer_did, PeerStatus::Active).await? {
        return Ok(false);
    }
    for did in also {
        let Some(row) = get(db, space, did).await? else {
            continue;
        };
        if row.peer_status() != PeerStatus::Blocked {
            continue;
        }
        if row.url.is_some() {
            set_status(db, space, did, PeerStatus::Active).await?;
        } else {
            replication_peer::Entity::delete_by_id((space.to_string(), did.clone()))
                .exec(db)
                .await?;
        }
    }
    Ok(true)
}

async fn set_host_did<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    host_did: &str,
) -> Result<(), DbErr> {
    replication_peer::Entity::update_many()
        .col_expr(replication_peer::Column::HostDid, Expr::value(host_did))
        .filter(replication_peer::Column::Space.eq(space))
        .filter(replication_peer::Column::PeerDid.eq(peer_did))
        .exec(db)
        .await?;
    Ok(())
}

/// Record the address a known peer gave, the DID the owner approved, and that
/// it was seen now. The status is not touched.
pub async fn update_address<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    host_did: &str,
    url: Option<&str>,
) -> Result<(), DbErr> {
    replication_peer::Entity::update_many()
        .col_expr(replication_peer::Column::HostDid, Expr::value(host_did))
        .col_expr(
            replication_peer::Column::Url,
            Expr::value(url.map(str::to_string)),
        )
        .col_expr(
            replication_peer::Column::LastSeen,
            Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(replication_peer::Column::Space.eq(space))
        .filter(replication_peer::Column::PeerDid.eq(peer_did))
        .exec(db)
        .await?;
    Ok(())
}

/// Update `last_seen` when it is older than [`LAST_SEEN_INTERVAL`].
pub async fn touch<C: ConnectionTrait>(
    db: &C,
    record: &replication_peer::Model,
) -> Result<(), DbErr> {
    let now = OffsetDateTime::now_utc();
    if now - record.last_seen < LAST_SEEN_INTERVAL {
        return Ok(());
    }
    replication_peer::Entity::update_many()
        .col_expr(replication_peer::Column::LastSeen, Expr::value(now))
        .filter(replication_peer::Column::Space.eq(record.space.as_str()))
        .filter(replication_peer::Column::PeerDid.eq(record.peer_did.as_str()))
        .exec(db)
        .await?;
    Ok(())
}

/// Set a known peer's status; `false` when the peer is not known.
async fn set_status<C: ConnectionTrait>(
    db: &C,
    space: &str,
    peer_did: &str,
    status: PeerStatus,
) -> Result<bool, DbErr> {
    let updated = replication_peer::Entity::update_many()
        .col_expr(
            replication_peer::Column::Status,
            Expr::value(status.as_str()),
        )
        .filter(replication_peer::Column::Space.eq(space))
        .filter(replication_peer::Column::PeerDid.eq(peer_did))
        .exec(db)
        .await?;
    Ok(updated.rows_affected > 0)
}

#[cfg(test)]
#[path = "replication_peers/approval_tests.rs"]
mod approval_tests;
