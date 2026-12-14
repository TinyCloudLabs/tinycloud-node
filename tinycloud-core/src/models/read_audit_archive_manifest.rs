use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "read_audit_archive_manifest")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub archive_id: String,
    pub source_kind: String,
    pub partition_name: Option<String>,
    pub window_start: OffsetDateTime,
    pub window_end: OffsetDateTime,
    pub row_count: i64,
    pub uncompressed_bytes: i64,
    pub compressed_bytes: i64,
    pub content_sha256: String,
    pub compressed_sha256: String,
    pub row_id_digest: String,
    pub object_key: String,
    pub manifest_key: String,
    pub status: String,
    pub archived_at: OffsetDateTime,
    pub dropped_at: Option<OffsetDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
