//! Which legacy `invocation` rows the read-audit archiver has already archived.
//!
//! The legacy invocation archiver writes one row here for every invocation it
//! archived into a verified part (`archive_id` names the part's
//! `read_audit_archive_manifest` row) while `drop_after_verify` is off, and for
//! every invocation it had nothing to archive for because a space it names was
//! purged (`archive_id` NULL). The `retention.read_audit_days` prune uses these
//! rows when legacy archiving is on: it deletes an expired invocation only once
//! it is listed here with a verified (or dropped) manifest, so no read audit
//! row is deleted before it is in the archive.
//!
//! Rows go away with their invocation (both prunes, the archiver's verified
//! drop and the space purge records GC). The four columns are the whole table:
//! an opaque content hash, a copy of its `issued_at`, an archive id and a time.
//! A column named like a principal or a space would make
//! `space_purge_table_inventory` require a classification.

use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

use crate::hash::Hash;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "read_audit_archived_invocation")]
pub struct Model {
    /// `invocation.id` of the archived row.
    #[sea_orm(primary_key, auto_increment = false)]
    pub invocation_id: Hash,
    /// Copy of `invocation.issued_at`, so the prune finds expired rows by
    /// index without scanning the not-yet-expired ones.
    pub issued_at: OffsetDateTime,
    /// The `read_audit_archive_manifest.archive_id` of the part holding the
    /// row. `NULL`: nothing to archive, a space the row names was purged.
    pub archive_id: Option<String>,
    /// When the archiver wrote this row.
    pub recorded_at: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
