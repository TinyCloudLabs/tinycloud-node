use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "compute_artifact")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub space_id: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub function_cid: String,
    pub wasm_bytes: Vec<u8>,
    pub precompiled_tier: String,
    pub precompiled_wasmtime_version: String,
    pub precompiled_target_triple: String,
    pub precompiled_bytes: Vec<u8>,
    pub precompiled_mac: Vec<u8>,
    pub size_bytes: i64,
    pub precompiled_size_bytes: i64,
    pub created_at: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
