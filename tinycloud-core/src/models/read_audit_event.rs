use crate::hash::Hash;
use sea_orm::entity::prelude::*;
use serde_json::Value as JsonValue;
use time::OffsetDateTime;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "read_audit_event")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub issued_at: OffsetDateTime,
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Hash,
    pub invoker: String,
    pub space: Option<String>,
    pub abilities: JsonValue,
    pub serialization: Vec<u8>,
    pub serialization_format: i16,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
