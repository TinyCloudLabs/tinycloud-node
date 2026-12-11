use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "host_log")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub space: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub host_did: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub host_seq: i64,
    pub prev_hash: Vec<u8>,
    pub kind: String,
    pub stamp_l: i64,
    pub stamp_c: i32,
    pub stamp_h: Vec<u8>,
    pub payload_json: String,
    pub entry_hash: Vec<u8>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
