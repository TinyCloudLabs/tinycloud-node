use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "compute_binding")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub space_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub binding_id: String,
    pub space_alias: String,
    pub function_cid: String,
    pub output_schema_hash_hex: String,
    pub manifest_json: String,
    pub binding_root_cid: String,
    pub owner_did: String,
    pub confirmed_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// HLC stamp of the last write; `None` on rows written before
    /// `m20261220_000000_compute_binding_stamp`.
    pub stamp_l: Option<i64>,
    pub stamp_c: Option<i32>,
    pub stamp_h: Option<Vec<u8>>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
