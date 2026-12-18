use crate::hash::Hash;
use crate::types::{Metadata, Path, SpaceIdWrap};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "current_kv")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub space: SpaceIdWrap,
    #[sea_orm(primary_key)]
    pub key: Path,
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
    pub deleted: bool,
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
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
