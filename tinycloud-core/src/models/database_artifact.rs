use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "database_artifact")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub service: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub space: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub name: String,
    pub revision: i64,
    pub content_hash: String,
    pub payload: Vec<u8>,
    pub size_bytes: i64,
    pub backend: String,
    pub storage_mode: String,
    pub created_at: String,
    pub updated_at: String,
    pub checkpoint_size_bytes: i64,
    pub checkpoint_content_hash: String,
    pub delta_payload: Option<Vec<u8>>,
    pub delta_content_hash: Option<String>,
    pub delta_size_bytes: i64,
    pub frozen: bool,
    /// How `payload` is stored: `NULL` legacy plaintext, `1` TCE1
    /// (`at_rest::PayloadEncoding`).
    pub payload_encoding: Option<i16>,
    /// How `delta_payload` is stored, like `payload_encoding`.
    pub delta_encoding: Option<i16>,
    /// The row's manifest tag: a TCE1 seal of nothing, bound to the row's
    /// revision, hashes, sizes, encodings and whether it has a delta
    /// (`docs/at-rest/INTERFACES.md` §8). `NULL` on rows mode `off` wrote.
    pub manifest: Option<Vec<u8>>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
