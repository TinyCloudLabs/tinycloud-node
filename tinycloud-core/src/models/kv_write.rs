use crate::hash::Hash;
use crate::types::{Metadata, Path, SpaceIdWrap};
use crate::{models::*, relationships::*};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "kv_write")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub space: SpaceIdWrap,
    #[sea_orm(primary_key)]
    pub key: Path,
    #[sea_orm(primary_key)]
    pub invocation: Hash,
    pub seq: i64,
    pub epoch: Hash,
    pub epoch_seq: i64,
    pub value: Hash,
    #[sea_orm(default_value = 0)]
    pub generation: i64,
    pub metadata: Metadata,
    /// The stored value's size in bytes; `None` for writes recorded before
    /// sizes were (TC-2492).
    #[sea_orm(nullable)]
    pub size: Option<i64>,
    #[sea_orm(nullable)]
    pub stamp_l: Option<i64>,
    #[sea_orm(nullable)]
    pub stamp_c: Option<i32>,
    #[sea_orm(nullable)]
    pub stamp_h: Option<Vec<u8>>,
    #[sea_orm(nullable)]
    pub origin_host: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "invocation::Entity",
        from = "Column::Invocation",
        to = "invocation::Column::Id"
    )]
    Invocation,
    #[sea_orm(has_many = "kv_delete::Entity")]
    Deleted,
    #[sea_orm(
        belongs_to = "event_order::Entity",
        from = "(Column::Epoch, Column::EpochSeq, Column::Space)",
        to = "(event_order::Column::Epoch, event_order::Column::EpochSeq, event_order::Column::Space)"
    )]
    Ordering,
}

impl Related<invocation::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Invocation.def()
    }
}

impl Related<kv_delete::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Deleted.def()
    }
}

impl Related<event_order::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Ordering.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
