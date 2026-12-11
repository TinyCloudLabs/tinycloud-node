use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "operator_allowlist")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub owner_did: String,
    pub label: Option<String>,
    pub status: String,
    pub max_storage_bytes: Option<i64>,
    pub max_spaces: Option<i32>,
    pub grace_until: Option<OffsetDateTime>,
    pub acceptance_json: Option<String>,
    pub eviction_json: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
