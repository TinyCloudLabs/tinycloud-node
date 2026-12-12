//! Active node version compatibility record for `TC-1491` artifact freeze
//! gating (`sql_store_node_version`, design §6.1).
//!
//! Nodes register their software version and whether they enforce the
//! `database_artifact.frozen` guard. Cutover refuses while any active node in
//! the fleet does not report freeze support, ensuring no overlapping old binary
//! can write a stale Postgres artifact update before DB triggers or cutover.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "sql_store_node_version")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub node_id: String,
    pub version: String,
    pub supports_artifact_freeze: bool,
    pub last_seen_at: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
