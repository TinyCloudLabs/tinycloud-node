use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "compute_quota_daily")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub quota_key: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub utc_day: i64,
    pub space_id: String,
    pub used: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
