use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "compute_binding_root")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub root_cid: String,
    pub space_id: String,
    pub binding_id: String,
    pub owner_did: String,
    pub authorization_bytes: Vec<u8>,
    pub created_at: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
