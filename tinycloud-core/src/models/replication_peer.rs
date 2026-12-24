//! A node this node remembers for one space: another host the space's owner
//! approved. The row holds no authority: a peer may only replicate while the
//! owner's `tinycloud.space/host` delegation to it is active
//! (see `replication_peers`).
use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "replication_peer")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub space: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub peer_did: String,
    /// The DID the owner approved: the peer's own, or the key the peer hands
    /// out for the space.
    pub host_did: String,
    /// Where this node pulls from the peer; `None` when the peer gave no
    /// address, so it can only pull from here.
    #[sea_orm(column_type = "Text", nullable)]
    pub url: Option<String>,
    /// `active`, `pending` or `blocked` (`replication_peers::PeerStatus`).
    pub status: String,
    pub first_seen: OffsetDateTime,
    /// Last registration or authorized pull, updated at most every
    /// `replication_peers::LAST_SEEN_INTERVAL`.
    pub last_seen: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
