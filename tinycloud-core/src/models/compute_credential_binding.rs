use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "compute_credential_binding")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub space: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub binding_id: String,
    pub owner_did: String,
    pub key_path: String,
    pub credential_kv_path: String,
    pub function_cid: String,
    pub wasm_bytes: Vec<u8>,
    pub precompiled_bytes: Vec<u8>,
    pub wasmtime_version: String,
    pub target_triple: String,
    pub execution_tier: String,
    pub artifact_mac: Vec<u8>,
    pub policy_json: String,
    pub output_schema_json: String,
    pub limits_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
