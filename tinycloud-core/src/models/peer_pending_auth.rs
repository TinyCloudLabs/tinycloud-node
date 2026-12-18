use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

/// An `auth` entry pulled from a peer's host log whose delegation or
/// revocation could not apply yet (its target or parent had not arrived).
/// The peer cursor moves past the entry; the object is fetched again by its
/// content hash and retried on later passes until it applies, is refused for
/// good, or runs out of retries.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "peer_pending_auth")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub space: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub peer_did: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub host_seq: i64,
    /// `delegation` or `revocation`.
    pub auth_kind: String,
    pub cid: String,
    /// Content hash of the signed object, from the verified log entry.
    pub object_id_hex: String,
    pub attempts: i32,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
