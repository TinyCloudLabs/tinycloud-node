use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "peer_cursor")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub space: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub peer_did: String,
    pub peer_url: String,
    pub last_host_seq: i64,
    pub updated_at: OffsetDateTime,
    /// `entry_hash` of the entry at `last_host_seq`, verified when it was
    /// pulled; the next page must link to it.
    #[sea_orm(nullable)]
    pub last_entry_hash: Option<Vec<u8>>,
    /// HLC stamp (`l`, `c`) of the entry at `last_host_seq`. A log the peer
    /// started again must be stamped after it.
    #[sea_orm(nullable)]
    pub last_stamp_l: Option<i64>,
    #[sea_orm(nullable)]
    pub last_stamp_c: Option<i64>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
