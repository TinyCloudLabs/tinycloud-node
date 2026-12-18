//! The manifest: the published frontier of each database's store copy and the
//! inventory of its objects (TC-1491 contract, section 4).
//!
//! Publication is a compare-and-set on one `sql_store_manifest` row. The
//! publisher uploads and records its object first; the CAS and the object's
//! `uploaded -> published` flip commit in one transaction, and the flip must
//! change exactly one row or the CAS rolls back.

use async_trait::async_trait;
use sea_orm::{
    sea_query::{Expr, OnConflict},
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, EntityTrait,
    QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

use super::key::{DbRef, Lineage, ObjectKey, ObjectKind, PublishId};
use super::object::SqlStoreError;
use crate::at_rest::{ciphertext_len, PayloadEncoding};
use crate::models::{
    sql_store_manifest as manifest, sql_store_mode as mode, sql_store_object as object,
};

/// The only epoch in the shadow phase (contract 4.4).
pub const SHADOW_EPOCH: i64 = 0;
/// Longest `space` / `db_id` the `varchar(255)` columns hold.
const MAX_ID_CHARS: usize = 255;

/// The `format` each object kind must be recorded with.
pub(crate) const SNAPSHOT_FORMAT: &str = "sqlite-v1";
pub(crate) const SEGMENT_FORMAT: &str = "wal-cum-v1";
pub(crate) const DELTA_FORMAT: &str = "wal-delta-v1";

fn required_format(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Snapshot => SNAPSHOT_FORMAT,
        ObjectKind::Segment => SEGMENT_FORMAT,
    }
}

/// Whether an object of `kind` may be recorded with `format`: a segment is
/// `wal-cum-v1` or `wal-delta-v1`.
fn accepts_format(kind: ObjectKind, format: &str) -> bool {
    format == required_format(kind) || (kind == ObjectKind::Segment && format == DELTA_FORMAT)
}

/// The format of the segment `from_seq..=to_seq` on `base_seq`. It is a
/// function of position, so one key never names two formats: a delta that
/// starts at `base_seq + 1` carries the bytes of a cumulative segment, and is
/// one.
pub(crate) fn segment_format(base_seq: u64, from_seq: u64) -> &'static str {
    if from_seq == base_seq + 1 {
        SEGMENT_FORMAT
    } else {
        DELTA_FORMAT
    }
}

/// Current time in the canonical `created_at` form.
pub fn now_timestamp() -> String {
    canonical_format(OffsetDateTime::now_utc())
}

/// Formats `at` in canonical fixed-width UTC RFC 3339 form.
pub(crate) fn canonical_timestamp_from(at: OffsetDateTime) -> String {
    canonical_format(at.to_offset(UtcOffset::UTC))
}

/// Fixed-width UTC form `YYYY-MM-DDTHH:MM:SS.ffffffZ`, so text comparison
/// orders by time. `at` must already be in UTC.
fn canonical_format(at: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.microsecond(),
    )
}

/// Parses an RFC 3339 timestamp and returns its canonical UTC form.
fn canonical_timestamp(text: &str) -> Result<String, SqlStoreError> {
    let at = OffsetDateTime::parse(text, &Rfc3339)
        .map_err(|_| SqlStoreError::Invalid("created_at is not an RFC 3339 timestamp"))?;
    // Converting to UTC can leave the representable range, so it is checked.
    let utc = at
        .checked_to_offset(UtcOffset::UTC)
        .filter(|utc| (0..=9999).contains(&utc.year()))
        .ok_or(SqlStoreError::Invalid("created_at is out of range"))?;
    Ok(canonical_format(utc))
}

/// An inventory row's state. There is no `orphan` state: an `uploaded` row
/// that no frontier reaches is an orphan, and GC derives that by query
/// (contract 3.3, slice 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectState {
    Uploaded,
    Published,
}

impl ObjectState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uploaded => "uploaded",
            Self::Published => "published",
        }
    }
    fn parse(text: &str) -> Result<Self, SqlStoreError> {
        match text {
            "uploaded" => Ok(Self::Uploaded),
            "published" => Ok(Self::Published),
            _ => Err(SqlStoreError::Invalid("unknown object state")),
        }
    }
}

/// An uploaded object to register. Its position fields come from the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRecord {
    pub key: ObjectKey,
    /// `sqlite-v1` for a snapshot; for a segment `wal-cum-v1` (the cumulative
    /// WAL since the checkpoint) or `wal-delta-v1` (the WAL bytes of the
    /// revisions it spans).
    pub format: String,
    pub bytes: u64,
    pub encoding: PayloadEncoding,
    pub plaintext_sha256: Option<[u8; 32]>,
    pub plaintext_bytes: Option<u64>,
    pub created_at: String,
}

impl ObjectRecord {
    pub fn plaintext(
        key: ObjectKey,
        format: impl Into<String>,
        bytes: u64,
        created_at: impl Into<String>,
    ) -> Self {
        Self {
            key,
            format: format.into(),
            bytes,
            encoding: PayloadEncoding::LegacyPlaintext,
            plaintext_sha256: None,
            plaintext_bytes: None,
            created_at: created_at.into(),
        }
    }

    pub fn encrypted(
        key: ObjectKey,
        format: impl Into<String>,
        cipher_bytes: u64,
        plaintext_sha256: [u8; 32],
        plaintext_bytes: u64,
        created_at: impl Into<String>,
    ) -> Self {
        Self {
            key,
            format: format.into(),
            bytes: cipher_bytes,
            encoding: PayloadEncoding::Tce1,
            plaintext_sha256: Some(plaintext_sha256),
            plaintext_bytes: Some(plaintext_bytes),
            created_at: created_at.into(),
        }
    }
}

pub(crate) type EncodedRecordColumns = (Option<i16>, Option<String>, Option<i64>);
pub(crate) type DecodedRowEncoding = (PayloadEncoding, Option<[u8; 32]>, Option<u64>);

pub(crate) fn encode_record_columns(
    record: &ObjectRecord,
) -> Result<EncodedRecordColumns, SqlStoreError> {
    match record.encoding {
        PayloadEncoding::LegacyPlaintext => {
            if record.plaintext_sha256.is_some() || record.plaintext_bytes.is_some() {
                return Err(SqlStoreError::Invalid(
                    "plaintext object must not carry encryption metadata",
                ));
            }
            Ok((None, None, None))
        }
        PayloadEncoding::Tce1 => {
            let (Some(plain_sha), Some(plain_bytes)) =
                (record.plaintext_sha256, record.plaintext_bytes)
            else {
                return Err(SqlStoreError::Invalid(
                    "encrypted object requires plaintext digest and size",
                ));
            };
            let expected_cipher = ciphertext_len(plain_bytes)
                .map_err(|_| SqlStoreError::Invalid("plaintext size exceeds TCE1 maximum"))?;
            if expected_cipher != record.bytes {
                return Err(SqlStoreError::Invalid(
                    "encrypted object size disagrees with TCE1 length",
                ));
            }
            Ok((
                record.encoding.to_column(),
                Some(hex::encode(plain_sha)),
                Some(to_i64(plain_bytes)?),
            ))
        }
    }
}

pub(crate) fn decode_row_encoding(
    bytes: u64,
    encoding: Option<i16>,
    plaintext_sha256: Option<&str>,
    plaintext_bytes: Option<i64>,
) -> Result<DecodedRowEncoding, &'static str> {
    let enc = PayloadEncoding::from_column(encoding)
        .map_err(|_| "object encoding is invalid or unsupported")?;
    match enc {
        PayloadEncoding::LegacyPlaintext => {
            if plaintext_sha256.is_some() || plaintext_bytes.is_some() {
                return Err("plaintext object carries unexpected encryption metadata");
            }
            Ok((enc, None, None))
        }
        PayloadEncoding::Tce1 => {
            let Some(sha_hex) = plaintext_sha256 else {
                return Err("encrypted object is missing plaintext digest");
            };
            if sha_hex.len() != 64
                || !sha_hex
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err("encrypted object plaintext digest is malformed");
            }
            let sha: [u8; 32] = hex::decode(sha_hex)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("encrypted object plaintext digest is malformed")?;
            let Some(pbytes_raw) = plaintext_bytes else {
                return Err("encrypted object is missing plaintext size");
            };
            let pbytes = u64::try_from(pbytes_raw)
                .map_err(|_| "encrypted object plaintext size is negative")?;
            let expected_cipher = ciphertext_len(pbytes)
                .map_err(|_| "encrypted object plaintext size exceeds TCE1 maximum")?;
            if expected_cipher != bytes {
                return Err("encrypted object ciphertext size disagrees with TCE1 length");
            }
            Ok((enc, Some(sha), Some(pbytes)))
        }
    }
}

/// The manifest row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frontier {
    pub lineage: Lineage,
    pub epoch: i64,
    pub revision: i64,
    pub base_snapshot_key: String,
    pub base_seq: u64,
    pub base_checkpoint_cid: String,
    pub last_seq: u64,
    pub publish_id: String,
    pub published_at: String,
    pub frontier_bytes: u64,
}

impl Frontier {
    /// What a publisher compares against.
    pub fn token(&self) -> CasToken {
        CasToken {
            epoch: self.epoch,
            lineage: self.lineage.clone(),
            revision: self.revision,
        }
    }

    pub(crate) fn from_model(m: manifest::Model) -> Result<Self, SqlStoreError> {
        let nonneg = |v: i64| u64::try_from(v).map_err(|_| SqlStoreError::Invalid("negative seq"));
        Ok(Self {
            lineage: Lineage::parse(&m.lineage)?,
            epoch: m.epoch,
            revision: m.revision,
            base_snapshot_key: m.base_snapshot_key,
            base_seq: nonneg(m.base_seq)?,
            base_checkpoint_cid: m.base_checkpoint_cid,
            last_seq: nonneg(m.last_seq)?,
            publish_id: m.publish_id,
            published_at: m.published_at,
            frontier_bytes: nonneg(m.frontier_bytes)?,
        })
    }
}

/// The state a publish expects to replace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasToken {
    pub epoch: i64,
    pub lineage: Lineage,
    pub revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishKind {
    /// A new chain in the current lineage (`object` is a snapshot).
    Snapshot,
    /// Append to the current chain. `base_snapshot_key` and the request's
    /// `base_checkpoint_cid` must still be the manifest's.
    Segment { base_snapshot_key: String },
    /// Append a `wal-delta-v1` object: the WAL bytes of `from_seq..=to_seq`,
    /// published only while `last_seq` is exactly `from_seq - 1`. The same
    /// base requirements as `Segment`.
    Delta { base_snapshot_key: String },
    /// Start `object.lineage()` on top of a different `token.lineage`.
    LineageSwitch,
}

impl PublishKind {
    /// The `format` the published object must be recorded with.
    fn format(&self) -> &'static str {
        match self {
            Self::Snapshot | Self::LineageSwitch => SNAPSHOT_FORMAT,
            Self::Segment { .. } => SEGMENT_FORMAT,
            Self::Delta { .. } => DELTA_FORMAT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publish {
    pub kind: PublishKind,
    /// The new object; it must already be recorded as `uploaded`.
    pub object: ObjectKey,
    /// The artifact's `checkpoint_content_hash` this publish is cut from.
    pub base_checkpoint_cid: String,
    /// Bytes of the snapshot and segment(s) needed to restore after this.
    pub frontier_bytes: u64,
    pub publish_id: PublishId,
    pub now: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    Published(Frontier),
    /// The CAS matched nothing (stale epoch, lineage or revision, a regressing
    /// `last_seq`, or a lost first-publish race). Not an error. Carries the
    /// current row, if any.
    Lost(Option<Frontier>),
}

/// Objects to record and publish in one control-database transaction
/// ([`SqlManifest::publish_chain`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishChain {
    /// Either a snapshot followed by zero or more segments on it, or one or
    /// more segments on the expected frontier's base snapshot.
    pub objects: Vec<ObjectRecord>,
    /// The artifact's `checkpoint_content_hash` the chain is cut from.
    pub base_checkpoint_cid: String,
    pub publish_id: PublishId,
    pub now: String,
}

#[async_trait]
pub trait SqlManifest: Send + Sync {
    async fn current(&self, db: &DbRef<'_>) -> Result<Option<Frontier>, SqlStoreError>;

    /// Compare-and-set (contract 4.1). `expected` is `None` only for the first
    /// publication, which must be a snapshot.
    async fn publish_cas(
        &self,
        db: &DbRef<'_>,
        expected: Option<&CasToken>,
        publish: Publish,
    ) -> Result<PublishOutcome, SqlStoreError>;

    /// Register an uploaded object as `uploaded`. Idempotent: an existing row
    /// with the same size returns its current state; a different size is a
    /// `Conflict`.
    async fn record_object(
        &self,
        db: &DbRef<'_>,
        record: &ObjectRecord,
    ) -> Result<ObjectState, SqlStoreError>;

    async fn list_objects(
        &self,
        db: &DbRef<'_>,
        state: Option<ObjectState>,
    ) -> Result<Vec<ObjectRecord>, SqlStoreError>;

    /// Record every object of `chain` as `uploaded` and CAS-publish them in
    /// order, in one transaction (contract 4.1). `expected` is the frontier
    /// the caller planned against (`None` for a first publication). A
    /// leading snapshot publishes as `Snapshot` in `expected`'s lineage,
    /// `LineageSwitch` in another, or as the first row; every segment chains
    /// on the previous step. The chain must end at or above
    /// `expected.last_seq`.
    ///
    /// A CAS lost on the first object commits the inventory rows (they stay
    /// `uploaded`) and returns `Lost` with the current row. A CAS lost on a
    /// later object rolls everything back and is an error: in one
    /// transaction the earlier steps fixed the row it checks against.
    async fn publish_chain(
        &self,
        db: &DbRef<'_>,
        expected: Option<&Frontier>,
        chain: PublishChain,
    ) -> Result<PublishOutcome, SqlStoreError>;

    /// Compare-and-set publish a chain under an explicit store-mode `epoch`
    /// and `owner_node` (`design §7`), checking `sql_store_mode` inside the
    /// manifest transaction so a stale node is fenced before committing even
    /// when a new owner has not published yet.
    async fn publish_chain_at_epoch(
        &self,
        db: &DbRef<'_>,
        expected: Option<&Frontier>,
        chain: PublishChain,
        epoch: i64,
        owner_node: &str,
    ) -> Result<PublishOutcome, SqlStoreError>;
}

/// [`SqlManifest`] on the control database (Postgres, MySQL or SQLite).
#[derive(Clone)]
pub struct DbSqlManifest {
    db: DatabaseConnection,
    purge_fence: Option<std::sync::Arc<crate::space_purge_fence::SpacePurgeFence>>,
}

impl DbSqlManifest {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            purge_fence: None,
        }
    }

    /// Enforce `SpacePurgeFence` inside publish transactions and object
    /// registration (`design §8b`), preventing manifest resurrection on purge.
    pub fn with_space_purge_fence(
        mut self,
        fence: std::sync::Arc<crate::space_purge_fence::SpacePurgeFence>,
    ) -> Self {
        self.purge_fence = Some(fence);
        self
    }

    async fn check_purge_fence_txn(
        &self,
        txn: &DatabaseTransaction,
        db: &DbRef<'_>,
    ) -> Result<(), SqlStoreError> {
        let Some(fence) = &self.purge_fence else {
            return Ok(());
        };
        let space_id: tinycloud_auth::resource::SpaceId = db
            .space
            .parse()
            .map_err(|_| SqlStoreError::Invalid("invalid space id"))?;
        Self::map_fence_result(fence.lock_live(txn, &space_id).await)
    }

    async fn check_purge_fence_conn(&self, db: &DbRef<'_>) -> Result<(), SqlStoreError> {
        let Some(fence) = &self.purge_fence else {
            return Ok(());
        };
        let space_id: tinycloud_auth::resource::SpaceId = db
            .space
            .parse()
            .map_err(|_| SqlStoreError::Invalid("invalid space id"))?;
        Self::map_fence_result(fence.check(&self.db, &space_id).await)
    }

    fn map_fence_result(
        result: Result<(), crate::space_purge_fence::FenceError>,
    ) -> Result<(), SqlStoreError> {
        match result {
            Ok(()) => Ok(()),
            Err(crate::space_purge_fence::FenceError::Deleted) => {
                Err(SqlStoreError::Invalid("space purged"))
            }
            Err(crate::space_purge_fence::FenceError::Unavailable) => {
                Err(SqlStoreError::Backend("space lifecycle unavailable".into()))
            }
            Err(crate::space_purge_fence::FenceError::Database(error)) => {
                Err(SqlStoreError::Manifest(error))
            }
        }
    }

    async fn verify_store_master_mode_txn(
        txn: &DatabaseTransaction,
        db: &DbRef<'_>,
        epoch: i64,
        owner_node: &str,
    ) -> Result<bool, SqlStoreError> {
        let mut query = mode::Entity::find_by_id((db.space.to_owned(), db.db_id.to_owned()));
        if matches!(
            txn.get_database_backend(),
            DbBackend::Postgres | DbBackend::MySql
        ) {
            query = query.lock_shared();
        }
        let Some(row) = query.one(txn).await? else {
            return Ok(false);
        };
        Ok(row.mode == "store_master"
            && row.owner_node.as_deref() == Some(owner_node)
            && row.epoch == epoch)
    }

    async fn verify_shadow_mode_txn<C: ConnectionTrait>(
        txn: &C,
        db: &DbRef<'_>,
    ) -> Result<bool, SqlStoreError> {
        use crate::models::sql_store_mode;
        use sea_orm::DbBackend;
        let mut query =
            sql_store_mode::Entity::find_by_id((db.space.to_owned(), db.db_id.to_owned()));
        if matches!(
            txn.get_database_backend(),
            DbBackend::Postgres | DbBackend::MySql
        ) {
            query = query.lock_shared();
        }
        let Some(row) = query.one(txn).await? else {
            return Ok(true);
        };
        Ok(matches!(
            row.mode.as_str(),
            "pg_master" | "shadow" | "cutting_over"
        ))
    }

    async fn publish_chain_with_epoch(
        &self,
        db: &DbRef<'_>,
        expected: Option<&Frontier>,
        chain: PublishChain,
        target_epoch: i64,
        store_master_owner: Option<&str>,
    ) -> Result<PublishOutcome, SqlStoreError> {
        check_db(db)?;
        let Some(last) = chain.objects.last() else {
            return Err(SqlStoreError::Invalid("empty publish chain"));
        };
        if expected.is_some_and(|f| last.key.to_seq() < f.last_seq) {
            return Err(SqlStoreError::Invalid(
                "publish chain would regress last_seq",
            ));
        }
        let txn = self.db.begin().await?;
        match self
            .chain_in(&txn, db, expected, &chain, target_epoch, store_master_owner)
            .await
        {
            Ok(ChainStep::Won(frontier)) => {
                txn.commit().await?;
                Ok(PublishOutcome::Published(frontier))
            }
            Ok(ChainStep::Lost) => {
                txn.commit().await?;
                Ok(PublishOutcome::Lost(Self::read(&self.db, db).await?))
            }
            Err(err) => {
                let _ = txn.rollback().await;
                Err(err)
            }
        }
    }
}

pub(super) fn check_db(db: &DbRef<'_>) -> Result<(), SqlStoreError> {
    ObjectKey::db_prefix(db)?;
    if db.space.chars().count() > MAX_ID_CHARS || db.db_id.chars().count() > MAX_ID_CHARS {
        return Err(SqlStoreError::Invalid("space or database id too long"));
    }
    Ok(())
}

fn to_i64(v: u64) -> Result<i64, SqlStoreError> {
    i64::try_from(v).map_err(|_| SqlStoreError::Invalid("value exceeds i64"))
}

/// The primary key filter of one object row.
pub(crate) fn object_pk(
    db: &DbRef<'_>,
    key: &ObjectKey,
) -> Result<sea_orm::Condition, SqlStoreError> {
    use object::Column as C;
    Ok(sea_orm::Condition::all()
        .add(C::Space.eq(db.space))
        .add(C::DbId.eq(db.db_id))
        .add(C::Lineage.eq(key.lineage().as_str()))
        .add(C::Kind.eq(key.kind().as_str()))
        .add(C::BaseSeq.eq(to_i64(key.base_seq())?))
        .add(C::FromSeq.eq(to_i64(key.from_seq())?))
        .add(C::ToSeq.eq(to_i64(key.to_seq())?))
        .add(C::ContentHash.eq(key.content_hash())))
}

fn manifest_row(
    db: &DbRef<'_>,
    p: &Publish,
    epoch: i64,
    revision: i64,
) -> Result<manifest::ActiveModel, SqlStoreError> {
    Ok(manifest::ActiveModel {
        space: Set(db.space.to_owned()),
        db_id: Set(db.db_id.to_owned()),
        lineage: Set(p.object.lineage().to_string()),
        epoch: Set(epoch),
        revision: Set(revision),
        base_snapshot_key: Set(p.object.as_str().to_owned()),
        base_seq: Set(to_i64(p.object.base_seq())?),
        base_checkpoint_cid: Set(p.base_checkpoint_cid.clone()),
        last_seq: Set(to_i64(p.object.to_seq())?),
        publish_id: Set(p.publish_id.to_string()),
        published_at: Set(p.now.clone()),
        frontier_bytes: Set(to_i64(p.frontier_bytes)?),
    })
}

/// What the transactional part of a publish decided.
enum PublishStep {
    /// The CAS and the object flip ran; carries the frontier read in the same transaction.
    Won(Option<Frontier>),
    /// The CAS lost; the caller rolls back and reads the winner.
    Lost,
}

impl DbSqlManifest {
    async fn read<C: ConnectionTrait>(
        conn: &C,
        db: &DbRef<'_>,
    ) -> Result<Option<Frontier>, SqlStoreError> {
        manifest::Entity::find_by_id((db.space.to_owned(), db.db_id.to_owned()))
            .one(conn)
            .await?
            .map(Frontier::from_model)
            .transpose()
    }

    /// The row-level CAS of one publish; returns rows affected (0 or 1).
    async fn cas<C: ConnectionTrait>(
        conn: &C,
        db: &DbRef<'_>,
        token: &CasToken,
        p: &Publish,
        target_epoch: i64,
    ) -> Result<u64, SqlStoreError> {
        use manifest::Column as C_;
        let at = to_i64(p.object.to_seq())?;
        let mut update = manifest::Entity::update_many()
            .col_expr(C_::Epoch, Expr::value(target_epoch))
            .col_expr(C_::Revision, Expr::col(C_::Revision).add(1))
            .col_expr(C_::PublishId, Expr::value(p.publish_id.to_string()))
            .col_expr(C_::PublishedAt, Expr::value(p.now.clone()))
            .col_expr(C_::FrontierBytes, Expr::value(to_i64(p.frontier_bytes)?))
            .col_expr(C_::LastSeq, Expr::value(at))
            .filter(C_::Space.eq(db.space))
            .filter(C_::DbId.eq(db.db_id))
            .filter(C_::Epoch.eq(token.epoch))
            .filter(C_::Epoch.lte(target_epoch))
            .filter(C_::Revision.eq(token.revision));
        match &p.kind {
            PublishKind::Snapshot => {
                update = update
                    .col_expr(
                        C_::BaseSnapshotKey,
                        Expr::value(p.object.as_str().to_owned()),
                    )
                    .col_expr(C_::BaseSeq, Expr::value(at))
                    .col_expr(
                        C_::BaseCheckpointCid,
                        Expr::value(p.base_checkpoint_cid.clone()),
                    )
                    .filter(C_::Lineage.eq(token.lineage.as_str()))
                    .filter(C_::LastSeq.lte(at));
            }
            PublishKind::LineageSwitch => {
                update = update
                    .col_expr(C_::Lineage, Expr::value(p.object.lineage().to_string()))
                    .col_expr(
                        C_::BaseSnapshotKey,
                        Expr::value(p.object.as_str().to_owned()),
                    )
                    .col_expr(C_::BaseSeq, Expr::value(at))
                    .col_expr(
                        C_::BaseCheckpointCid,
                        Expr::value(p.base_checkpoint_cid.clone()),
                    )
                    .filter(C_::Lineage.eq(token.lineage.as_str()));
            }
            PublishKind::Segment { base_snapshot_key }
            | PublishKind::Delta { base_snapshot_key } => {
                // publish_cas has already checked from_seq.
                let from_prev = to_i64(p.object.from_seq() - 1)?;
                update = update
                    .filter(C_::Lineage.eq(token.lineage.as_str()))
                    .filter(C_::BaseSnapshotKey.eq(base_snapshot_key.as_str()))
                    .filter(C_::BaseSeq.eq(to_i64(p.object.base_seq())?))
                    .filter(C_::BaseCheckpointCid.eq(p.base_checkpoint_cid.as_str()));
                update = if matches!(p.kind, PublishKind::Delta { .. }) {
                    // wal-delta-v1 covers exactly the revisions after the
                    // frontier: a delta never overlaps and never skips.
                    update.filter(C_::LastSeq.eq(from_prev))
                } else {
                    // wal-cum-v1 is cumulative from base_seq + 1: last_seq in
                    // [from_seq - 1, to_seq), no gap, and it strictly advances.
                    update
                        .filter(C_::LastSeq.gte(from_prev))
                        .filter(C_::LastSeq.lt(at))
                };
            }
        }
        Ok(update.exec(conn).await?.rows_affected)
    }

    /// The transactional part of one publish. Returns with `txn` still open;
    /// the caller commits after `Won` and rolls back on every other outcome,
    /// including the errors returned here.
    async fn publish_in(
        txn: &DatabaseTransaction,
        db: &DbRef<'_>,
        expected: Option<&CasToken>,
        publish: &Publish,
        target_epoch: i64,
    ) -> Result<PublishStep, SqlStoreError> {
        let obj = &publish.object;
        let won = match expected {
            // INSERT … ON CONFLICT DO NOTHING: a raw primary-key violation
            // would abort the whole Postgres transaction.
            None => {
                let inserted =
                    manifest::Entity::insert(manifest_row(db, publish, target_epoch, 0)?)
                        .on_conflict(
                            OnConflict::columns([manifest::Column::Space, manifest::Column::DbId])
                                .do_nothing()
                                .to_owned(),
                        )
                        .exec_without_returning(txn)
                        .await?;
                inserted == 1
            }
            Some(token) => Self::cas(txn, db, token, publish, target_epoch).await? == 1,
        };
        if !won {
            return Ok(PublishStep::Lost);
        }
        let flipped = object::Entity::update_many()
            .col_expr(
                object::Column::State,
                Expr::value(ObjectState::Published.as_str()),
            )
            .filter(object_pk(db, obj)?)
            .filter(object::Column::State.eq(ObjectState::Uploaded.as_str()))
            .filter(object::Column::Format.eq(publish.kind.format()))
            .exec(txn)
            .await?
            .rows_affected;
        if flipped != 1 {
            return Err(SqlStoreError::ObjectNotUploaded);
        }
        Ok(PublishStep::Won(Self::read(txn, db).await?))
    }

    /// Insert one inventory row as `uploaded`, or report the existing row's state.
    async fn record_in<C: ConnectionTrait>(
        conn: &C,
        db: &DbRef<'_>,
        record: &ObjectRecord,
    ) -> Result<ObjectState, SqlStoreError> {
        let key = &record.key;
        if !accepts_format(key.kind(), &record.format) {
            return Err(SqlStoreError::Invalid(
                "object format does not match its kind",
            ));
        }
        let created_at = canonical_timestamp(&record.created_at)?;
        let (encoding, plaintext_sha256, plaintext_bytes) = encode_record_columns(record)?;
        let row = object::ActiveModel {
            space: Set(db.space.to_owned()),
            db_id: Set(db.db_id.to_owned()),
            lineage: Set(key.lineage().to_string()),
            kind: Set(key.kind().as_str().to_owned()),
            base_seq: Set(to_i64(key.base_seq())?),
            from_seq: Set(to_i64(key.from_seq())?),
            to_seq: Set(to_i64(key.to_seq())?),
            content_hash: Set(key.content_hash()),
            format: Set(record.format.clone()),
            key: Set(key.as_str().to_owned()),
            bytes: Set(to_i64(record.bytes)?),
            encoding: Set(encoding),
            plaintext_sha256: Set(plaintext_sha256.clone()),
            plaintext_bytes: Set(plaintext_bytes),
            state: Set(ObjectState::Uploaded.as_str().to_owned()),
            created_at: Set(created_at),
        };
        use object::Column as C;
        let inserted = object::Entity::insert(row)
            .on_conflict(
                OnConflict::columns([
                    C::Space,
                    C::DbId,
                    C::Lineage,
                    C::Kind,
                    C::BaseSeq,
                    C::FromSeq,
                    C::ToSeq,
                    C::ContentHash,
                ])
                .do_nothing()
                .to_owned(),
            )
            .exec_without_returning(conn)
            .await?;
        if inserted == 1 {
            return Ok(ObjectState::Uploaded);
        }
        let existing = object::Entity::find()
            .filter(object_pk(db, key)?)
            .one(conn)
            .await?
            .ok_or(SqlStoreError::Invalid("object row vanished"))?;
        if existing.bytes != to_i64(record.bytes)?
            || existing.encoding != encoding
            || existing.plaintext_sha256 != plaintext_sha256
            || existing.plaintext_bytes != plaintext_bytes
        {
            return Err(SqlStoreError::Conflict);
        }
        ObjectState::parse(&existing.state)
    }

    /// The recorded size of the object stored under `key`.
    async fn object_bytes<C: ConnectionTrait>(
        conn: &C,
        db: &DbRef<'_>,
        key: &str,
    ) -> Result<u64, SqlStoreError> {
        let row = object::Entity::find()
            .filter(object::Column::Space.eq(db.space))
            .filter(object::Column::DbId.eq(db.db_id))
            .filter(object::Column::Key.eq(key))
            .one(conn)
            .await?
            .ok_or(SqlStoreError::Invalid("base snapshot is not recorded"))?;
        u64::try_from(row.bytes).map_err(|_| SqlStoreError::Invalid("negative size"))
    }

    /// The transactional part of [`SqlManifest::publish_chain`]. Returns with
    /// `txn` open; the caller commits after `Won` or `Lost` and rolls back on
    /// an error.
    async fn chain_in(
        &self,
        txn: &DatabaseTransaction,
        db: &DbRef<'_>,
        expected: Option<&Frontier>,
        chain: &PublishChain,
        target_epoch: i64,
        store_master_owner: Option<&str>,
    ) -> Result<ChainStep, SqlStoreError> {
        self.check_purge_fence_txn(txn, db).await?;
        if let Some(owner_node) = store_master_owner {
            if !Self::verify_store_master_mode_txn(txn, db, target_epoch, owner_node).await? {
                return Ok(ChainStep::Lost);
            }
        } else if target_epoch > SHADOW_EPOCH && !Self::verify_shadow_mode_txn(txn, db).await? {
            return Ok(ChainStep::Lost);
        }
        for record in &chain.objects {
            Self::record_in(txn, db, record).await?;
        }
        let mut current = expected.cloned();
        let mut base_bytes = None;
        for (i, record) in chain.objects.iter().enumerate() {
            let obj = &record.key;
            let kind = match (obj.kind(), &current) {
                (ObjectKind::Snapshot, _) if i > 0 => {
                    return Err(SqlStoreError::Invalid(
                        "only the first object of a chain can be a snapshot",
                    ))
                }
                (ObjectKind::Snapshot, Some(f)) if &f.lineage != obj.lineage() => {
                    PublishKind::LineageSwitch
                }
                (ObjectKind::Snapshot, _) => PublishKind::Snapshot,
                (ObjectKind::Segment, Some(f)) if record.format == DELTA_FORMAT => {
                    PublishKind::Delta {
                        base_snapshot_key: f.base_snapshot_key.clone(),
                    }
                }
                (ObjectKind::Segment, Some(f)) => PublishKind::Segment {
                    base_snapshot_key: f.base_snapshot_key.clone(),
                },
                (ObjectKind::Segment, None) => {
                    return Err(SqlStoreError::Invalid("a segment needs a published base"))
                }
            };
            let frontier_bytes = match (&kind, base_bytes) {
                // A delta adds its bytes to the chain the frontier needs.
                (PublishKind::Delta { .. }, _) => {
                    current.as_ref().map_or(0, |f| f.frontier_bytes) + record.bytes
                }
                (PublishKind::Segment { .. }, Some(base)) => base + record.bytes,
                (PublishKind::Segment { base_snapshot_key }, None) => {
                    let base = Self::object_bytes(txn, db, base_snapshot_key).await?;
                    base_bytes = Some(base);
                    base + record.bytes
                }
                _ => {
                    base_bytes = Some(record.bytes);
                    record.bytes
                }
            };
            let token = current.as_ref().map(Frontier::token);
            let publish = Publish {
                kind,
                object: obj.clone(),
                base_checkpoint_cid: chain.base_checkpoint_cid.clone(),
                frontier_bytes,
                publish_id: chain.publish_id.clone(),
                now: chain.now.clone(),
            };
            check_publish(&publish, token.as_ref())?;
            match Self::publish_in(txn, db, token.as_ref(), &publish, target_epoch).await? {
                PublishStep::Lost if i == 0 => return Ok(ChainStep::Lost),
                PublishStep::Lost => {
                    return Err(SqlStoreError::Invalid(
                        "publish chain lost its CAS after the first object",
                    ))
                }
                PublishStep::Won(Some(frontier)) => current = Some(frontier),
                PublishStep::Won(None) => {
                    return Err(SqlStoreError::Invalid(
                        "manifest row vanished after publish",
                    ))
                }
            }
        }
        current
            .map(ChainStep::Won)
            .ok_or(SqlStoreError::Invalid("empty publish chain"))
    }

    /// Lock and read `sql_store_manifest` for `db` inside an open control-DB
    /// transaction (`SELECT ... FOR UPDATE` on Postgres/MySQL), so `SEED` is
    /// computed atomically against the lineage row (`design §5.3`, `§6`).
    pub async fn lock_frontier_in_txn(
        txn: &DatabaseTransaction,
        db: &DbRef<'_>,
    ) -> Result<Option<Frontier>, SqlStoreError> {
        check_db(db)?;
        let mut query = manifest::Entity::find_by_id((db.space.to_owned(), db.db_id.to_owned()));
        if matches!(
            txn.get_database_backend(),
            DbBackend::Postgres | DbBackend::MySql
        ) {
            query = query.lock_exclusive();
        }
        query.one(txn).await?.map(Frontier::from_model).transpose()
    }

    /// Re-anchor `sql_store_manifest` onto a newly verified store-master
    /// local snapshot inside an active cutover transaction (`design §6` step 5).
    /// Requires the caller to hold the purge fence / mode flip at `target_epoch`
    /// owned by `store_master_owner` and never regresses `last_seq`.
    pub async fn reanchor_for_cutover_in_txn(
        &self,
        txn: &DatabaseTransaction,
        db: &DbRef<'_>,
        expected: Option<&Frontier>,
        chain: PublishChain,
        target_epoch: i64,
        store_master_owner: &str,
    ) -> Result<PublishOutcome, SqlStoreError> {
        check_db(db)?;
        if store_master_owner.trim().is_empty() {
            return Err(SqlStoreError::Invalid(
                "store-master owner_node is required",
            ));
        }
        if chain.objects.len() != 1 || chain.objects[0].key.kind() != ObjectKind::Snapshot {
            return Err(SqlStoreError::Invalid(
                "cutover lineage re-anchor requires a single snapshot object",
            ));
        }
        let target_seq = chain.objects[0].key.to_seq();
        if expected.is_some_and(|f| target_seq < f.last_seq) {
            return Err(SqlStoreError::Invalid(
                "cutover lineage re-anchor would regress last_seq",
            ));
        }
        match self
            .chain_in(
                txn,
                db,
                expected,
                &chain,
                target_epoch,
                Some(store_master_owner),
            )
            .await?
        {
            ChainStep::Won(frontier) => Ok(PublishOutcome::Published(frontier)),
            ChainStep::Lost => Ok(PublishOutcome::Lost(Self::read(txn, db).await?)),
        }
    }
}

/// What the transactional part of a chain publish decided.
enum ChainStep {
    Won(Frontier),
    /// The first CAS lost; the inventory rows are kept.
    Lost,
}

/// A publish's kind must match its object and the token it replaces.
fn check_publish(publish: &Publish, expected: Option<&CasToken>) -> Result<(), SqlStoreError> {
    let obj = &publish.object;
    match (&publish.kind, expected) {
        (PublishKind::Snapshot, None) if obj.kind() == ObjectKind::Snapshot => {}
        (PublishKind::Snapshot, Some(t))
            if obj.kind() == ObjectKind::Snapshot && obj.lineage() == &t.lineage => {}
        (PublishKind::LineageSwitch, Some(t))
            if obj.kind() == ObjectKind::Snapshot && obj.lineage() != &t.lineage => {}
        (PublishKind::Segment { .. } | PublishKind::Delta { .. }, Some(t))
            if obj.kind() == ObjectKind::Segment && obj.lineage() == &t.lineage => {}
        _ => {
            return Err(SqlStoreError::Invalid(
                "publish kind does not match its inputs",
            ))
        }
    }
    match publish.kind {
        PublishKind::Segment { .. } if obj.from_seq() != obj.base_seq() + 1 => {
            return Err(SqlStoreError::Invalid("segment must start at base_seq + 1"))
        }
        PublishKind::Delta { .. } if obj.from_seq() <= obj.base_seq() + 1 => {
            return Err(SqlStoreError::Invalid(
                "a delta must start after base_seq + 1",
            ))
        }
        _ => {}
    }
    Ok(())
}

#[async_trait]
impl SqlManifest for DbSqlManifest {
    async fn current(&self, db: &DbRef<'_>) -> Result<Option<Frontier>, SqlStoreError> {
        check_db(db)?;
        Self::read(&self.db, db).await
    }

    async fn publish_cas(
        &self,
        db: &DbRef<'_>,
        expected: Option<&CasToken>,
        publish: Publish,
    ) -> Result<PublishOutcome, SqlStoreError> {
        check_db(db)?;
        check_publish(&publish, expected)?;
        let txn = self.db.begin().await?;
        let target_epoch = expected.map_or(SHADOW_EPOCH, |t| t.epoch.max(SHADOW_EPOCH));
        let step = match async {
            self.check_purge_fence_txn(&txn, db).await?;
            Self::publish_in(&txn, db, expected, &publish, target_epoch).await
        }
        .await
        {
            Ok(step) => step,
            Err(err) => {
                let _ = txn.rollback().await;
                return Err(err);
            }
        };
        match step {
            PublishStep::Lost => {
                txn.rollback().await?;
                Ok(PublishOutcome::Lost(Self::read(&self.db, db).await?))
            }
            PublishStep::Won(published) => {
                txn.commit().await?;
                match published {
                    Some(frontier) => Ok(PublishOutcome::Published(frontier)),
                    None => Err(SqlStoreError::Invalid(
                        "manifest row vanished after publish",
                    )),
                }
            }
        }
    }

    async fn record_object(
        &self,
        db: &DbRef<'_>,
        record: &ObjectRecord,
    ) -> Result<ObjectState, SqlStoreError> {
        check_db(db)?;
        self.check_purge_fence_conn(db).await?;
        Self::record_in(&self.db, db, record).await
    }

    async fn publish_chain(
        &self,
        db: &DbRef<'_>,
        expected: Option<&Frontier>,
        chain: PublishChain,
    ) -> Result<PublishOutcome, SqlStoreError> {
        let target_epoch = expected.map_or(SHADOW_EPOCH, |f| f.epoch.max(SHADOW_EPOCH));
        self.publish_chain_with_epoch(db, expected, chain, target_epoch, None)
            .await
    }

    async fn publish_chain_at_epoch(
        &self,
        db: &DbRef<'_>,
        expected: Option<&Frontier>,
        chain: PublishChain,
        epoch: i64,
        owner_node: &str,
    ) -> Result<PublishOutcome, SqlStoreError> {
        if owner_node.trim().is_empty() {
            return Err(SqlStoreError::Invalid(
                "store-master owner_node is required",
            ));
        }
        if expected.is_some_and(|f| f.epoch > epoch) {
            return Err(SqlStoreError::Invalid(
                "manifest epoch does not match store mode epoch",
            ));
        }
        self.publish_chain_with_epoch(db, expected, chain, epoch, Some(owner_node))
            .await
    }

    async fn list_objects(
        &self,
        db: &DbRef<'_>,
        state: Option<ObjectState>,
    ) -> Result<Vec<ObjectRecord>, SqlStoreError> {
        check_db(db)?;
        let mut query = object::Entity::find()
            .filter(object::Column::Space.eq(db.space))
            .filter(object::Column::DbId.eq(db.db_id));
        if let Some(state) = state {
            query = query.filter(object::Column::State.eq(state.as_str()));
        }
        let rows = query
            .order_by_asc(object::Column::Lineage)
            .order_by_asc(object::Column::BaseSeq)
            .order_by_asc(object::Column::FromSeq)
            .order_by_asc(object::Column::ToSeq)
            .all(&self.db)
            .await?;
        rows.into_iter()
            .map(|row| {
                let hash: [u8; 32] = hex::decode(&row.content_hash)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or(SqlStoreError::Invalid("bad content hash"))?;
                let lineage = Lineage::parse(&row.lineage)?;
                let kind = ObjectKind::parse(&row.kind)
                    .ok_or(SqlStoreError::Invalid("unknown object kind"))?;
                let (base, from, to) = (
                    u64::try_from(row.base_seq),
                    u64::try_from(row.from_seq),
                    u64::try_from(row.to_seq),
                );
                let (Ok(base), Ok(from), Ok(to)) = (base, from, to) else {
                    return Err(SqlStoreError::Invalid("negative seq"));
                };
                let dbref = DbRef {
                    space: &row.space,
                    db_id: &row.db_id,
                };
                let key = match kind {
                    ObjectKind::Snapshot => ObjectKey::snapshot(&dbref, &lineage, base, &hash)?,
                    ObjectKind::Segment => {
                        ObjectKey::segment(&dbref, &lineage, base, from, to, &hash)?
                    }
                };
                let bytes = u64::try_from(row.bytes)
                    .map_err(|_| SqlStoreError::Invalid("negative size"))?;
                let (encoding, plaintext_sha256, plaintext_bytes) = decode_row_encoding(
                    bytes,
                    row.encoding,
                    row.plaintext_sha256.as_deref(),
                    row.plaintext_bytes,
                )
                .map_err(SqlStoreError::Invalid)?;
                Ok(ObjectRecord {
                    key,
                    format: row.format,
                    bytes,
                    encoding,
                    plaintext_sha256,
                    plaintext_bytes,
                    created_at: row.created_at,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::Migrator;
    use crate::sql::store::object::sha256;
    use crate::test_support::PostgresTestSchema;
    use sea_orm::{ConnectOptions, Database};
    use sea_orm_migration::MigratorTrait;
    use std::sync::Arc;

    const DB: DbRef<'static> = DbRef {
        space: "tinycloud:pkh:eip155:1:0xAb://default",
        db_id: "v2dabc",
    };
    const CID: &str = "ckpt-1";

    async fn sqlite() -> DbSqlManifest {
        // One connection: `sqlite::memory:` is private to each connection.
        let mut options = ConnectOptions::new("sqlite::memory:".to_string());
        options.max_connections(1).sqlx_logging(false);
        let conn = Database::connect(options).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        DbSqlManifest::new(conn)
    }

    fn snap(lineage: &Lineage, at: u64, tag: &str) -> ObjectKey {
        ObjectKey::snapshot(&DB, lineage, at, &sha256(tag.as_bytes())).unwrap()
    }

    fn seg(lineage: &Lineage, base: u64, from: u64, to: u64, tag: &str) -> ObjectKey {
        ObjectKey::segment(&DB, lineage, base, from, to, &sha256(tag.as_bytes())).unwrap()
    }

    async fn record(m: &DbSqlManifest, key: &ObjectKey) -> ObjectState {
        let format = match key.kind() {
            ObjectKind::Snapshot => "sqlite-v1",
            ObjectKind::Segment => "wal-cum-v1",
        };
        m.record_object(
            &DB,
            &ObjectRecord::plaintext(key.clone(), format, 10, "2026-10-21T00:00:00Z"),
        )
        .await
        .unwrap()
    }

    fn publish(kind: PublishKind, object: &ObjectKey, cid: &str) -> Publish {
        Publish {
            kind,
            object: object.clone(),
            base_checkpoint_cid: cid.into(),
            frontier_bytes: 20,
            publish_id: PublishId::random(),
            now: "2026-10-21T00:01:00Z".into(),
        }
    }

    async fn first(m: &DbSqlManifest, lineage: &Lineage, at: u64) -> Frontier {
        let key = snap(lineage, at, "first");
        record(m, &key).await;
        match m
            .publish_cas(&DB, None, publish(PublishKind::Snapshot, &key, CID))
            .await
            .unwrap()
        {
            PublishOutcome::Published(f) => f,
            other => panic!("first publish lost: {other:?}"),
        }
    }

    async fn segment_outcome(
        m: &DbSqlManifest,
        f: &Frontier,
        from: u64,
        to: u64,
        tag: &str,
        cid: &str,
    ) -> Result<PublishOutcome, SqlStoreError> {
        let key = seg(&f.lineage, f.base_seq, from, to, tag);
        record(m, &key).await;
        m.publish_cas(
            &DB,
            Some(&f.token()),
            publish(
                PublishKind::Segment {
                    base_snapshot_key: f.base_snapshot_key.clone(),
                },
                &key,
                cid,
            ),
        )
        .await
    }

    async fn publish_segment(
        m: &DbSqlManifest,
        f: &Frontier,
        from: u64,
        to: u64,
        tag: &str,
        cid: &str,
    ) -> PublishOutcome {
        segment_outcome(m, f, from, to, tag, cid).await.unwrap()
    }

    fn lost(outcome: PublishOutcome) -> Option<Frontier> {
        match outcome {
            PublishOutcome::Lost(current) => current,
            other => panic!("expected the CAS to lose, got {other:?}"),
        }
    }

    async fn state_of(m: &DbSqlManifest, key: &ObjectKey) -> ObjectState {
        // Recording is idempotent and reports the current state.
        record(m, key).await
    }

    async fn first_publish_is_a_single_winner(m: DbSqlManifest) {
        let l1 = Lineage::random();
        let f = first(&m, &l1, 5).await;
        assert_eq!((f.revision, f.last_seq, f.base_seq, f.epoch), (0, 5, 5, 0));
        assert_eq!(f.base_checkpoint_cid, CID);
        // A second first-publish loses without aborting anything.
        let l2 = Lineage::random();
        let other = snap(&l2, 9, "other");
        record(&m, &other).await;
        let current = lost(
            m.publish_cas(&DB, None, publish(PublishKind::Snapshot, &other, CID))
                .await
                .unwrap(),
        );
        assert_eq!(current.unwrap(), f);
        assert_eq!(state_of(&m, &other).await, ObjectState::Uploaded);
        assert_eq!(
            state_of(&m, &snap(&l1, 5, "first")).await,
            ObjectState::Published
        );
    }

    async fn segments_are_contiguous_and_advance(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        // A gap (6 is missing) is an invalid request, not a lost CAS.
        assert!(matches!(
            segment_outcome(&m, &f, 8, 9, "gap", CID).await,
            Err(SqlStoreError::Invalid(_))
        ));
        // The refused segment is recorded but never applied.
        let gap = seg(&f.lineage, f.base_seq, 8, 9, "gap");
        assert_eq!(state_of(&m, &gap).await, ObjectState::Uploaded);
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f);
        // Cumulative WAL segments always start at base_seq + 1.
        let PublishOutcome::Published(f1) = publish_segment(&m, &f, 6, 8, "a", CID).await else {
            panic!("append lost");
        };
        assert_eq!((f1.revision, f1.last_seq, f1.base_seq), (1, 8, 5));
        let PublishOutcome::Published(f2) = publish_segment(&m, &f1, 6, 12, "b", CID).await else {
            panic!("second append lost");
        };
        assert_eq!((f2.revision, f2.last_seq), (2, 12));
        // A regression (to <= last_seq) loses even with the right token.
        assert!(lost(publish_segment(&m, &f2, 6, 11, "back", CID).await).is_some());
        assert!(lost(publish_segment(&m, &f2, 6, 12, "same", CID).await).is_some());
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f2);
    }

    async fn segment_from_must_follow_base_seq(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        // from_seq = base_seq + 2 skips one sequence number. No frontier accepts
        // this key, so it is refused as invalid rather than reported as a lost CAS.
        let skipped = seg(&f.lineage, 5, 7, 9, "skip");
        assert!(matches!(
            segment_outcome(&m, &f, 7, 9, "skip", CID).await,
            Err(SqlStoreError::Invalid(_))
        ));
        assert_eq!(state_of(&m, &skipped).await, ObjectState::Uploaded);
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f);
        // from_seq = base_seq + 1 is the only accepted start.
        let PublishOutcome::Published(f1) = publish_segment(&m, &f, 6, 8, "a", CID).await else {
            panic!("base_seq + 1 segment lost");
        };
        // The frontier is at 8. A segment from 9 passes the last_seq check
        // (8 >= 9 - 1), so only the from_seq rule refuses it.
        let gap = seg(&f.lineage, 5, 9, 12, "gap");
        assert!(matches!(
            segment_outcome(&m, &f1, 9, 12, "gap", CID).await,
            Err(SqlStoreError::Invalid(_))
        ));
        assert_eq!(state_of(&m, &gap).await, ObjectState::Uploaded);
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f1);
    }

    async fn object_state_flip_checks_the_format(m: DbSqlManifest) {
        let key = snap(&Lineage::random(), 5, "flip");
        record(&m, &key).await;
        // Corrupt the stored format behind the manifest's back.
        object::Entity::update_many()
            .col_expr(object::Column::Format, Expr::value("wal-cum-v1"))
            .filter(object::Column::Key.eq(key.as_str()))
            .exec(&m.db)
            .await
            .unwrap();
        assert!(matches!(
            m.publish_cas(&DB, None, publish(PublishKind::Snapshot, &key, CID))
                .await,
            Err(SqlStoreError::ObjectNotUploaded)
        ));
        assert!(m.current(&DB).await.unwrap().is_none());
    }

    async fn stale_epoch_lineage_and_revision_are_rejected(m: DbSqlManifest) {
        let l = Lineage::random();
        let f = first(&m, &l, 5).await;
        let key = seg(&l, 5, 6, 7, "s");
        record(&m, &key).await;
        let kind = PublishKind::Segment {
            base_snapshot_key: f.base_snapshot_key.clone(),
        };
        for token in [
            CasToken {
                epoch: 1,
                ..f.token()
            },
            CasToken {
                revision: 7,
                ..f.token()
            },
            CasToken {
                lineage: Lineage::random(),
                ..f.token()
            },
        ] {
            // A foreign-lineage token is a caller error (the key names its
            // lineage); the other two are CAS losses.
            let result = m
                .publish_cas(&DB, Some(&token), publish(kind.clone(), &key, CID))
                .await;
            if token.lineage != l {
                assert!(matches!(result, Err(SqlStoreError::Invalid(_))));
            } else {
                assert!(lost(result.unwrap()).is_some());
            }
        }
        // A snapshot publish on a stale lineage is lost the same way.
        let newer = snap(&l, 9, "newer");
        record(&m, &newer).await;
        let stale = CasToken {
            epoch: 3,
            ..f.token()
        };
        assert!(lost(
            m.publish_cas(
                &DB,
                Some(&stale),
                publish(PublishKind::Snapshot, &newer, "ckpt-2")
            )
            .await
            .unwrap()
        )
        .is_some());
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f);
    }

    async fn segments_need_the_matching_checkpoint(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        // The artifact's checkpoint changed: appending would apply the WAL to
        // the wrong base, so the CAS loses and a new snapshot is needed.
        assert!(lost(publish_segment(&m, &f, 6, 7, "x", "ckpt-OTHER").await).is_some());
        // A segment bound to another snapshot key loses too.
        let key = seg(&f.lineage, 5, 6, 7, "y");
        record(&m, &key).await;
        let wrong = PublishKind::Segment {
            base_snapshot_key: "sql/v1/elsewhere".into(),
        };
        assert!(lost(
            m.publish_cas(&DB, Some(&f.token()), publish(wrong, &key, CID))
                .await
                .unwrap()
        )
        .is_some());
        // A new snapshot in the same lineage re-bases the chain.
        let s2 = snap(&f.lineage, 9, "second");
        record(&m, &s2).await;
        let PublishOutcome::Published(f2) = m
            .publish_cas(
                &DB,
                Some(&f.token()),
                publish(PublishKind::Snapshot, &s2, "ckpt-2"),
            )
            .await
            .unwrap()
        else {
            panic!("snapshot lost");
        };
        assert_eq!((f2.revision, f2.base_seq, f2.last_seq), (1, 9, 9));
        assert_eq!(f2.base_checkpoint_cid, "ckpt-2");
        assert_eq!(f2.lineage, f.lineage);
        // Segments now follow the new base only.
        let old_base = seg(&f2.lineage, 5, 6, 12, "old-base");
        record(&m, &old_base).await;
        let kind = PublishKind::Segment {
            base_snapshot_key: f2.base_snapshot_key.clone(),
        };
        assert!(lost(
            m.publish_cas(&DB, Some(&f2.token()), publish(kind, &old_base, "ckpt-2"))
                .await
                .unwrap()
        )
        .is_some());
        // The snapshot's own `last_seq <= at_seq` guard: no regression.
        let behind = snap(&f.lineage, 3, "behind");
        record(&m, &behind).await;
        assert!(lost(
            m.publish_cas(
                &DB,
                Some(&f2.token()),
                publish(PublishKind::Snapshot, &behind, CID)
            )
            .await
            .unwrap()
        )
        .is_some());
    }

    async fn lineage_switch_keeps_revision_monotonic(m: DbSqlManifest) {
        let old = Lineage::random();
        let f = first(&m, &old, 20).await;
        let new = Lineage::random();
        let s = snap(&new, 4, "fresh");
        record(&m, &s).await;
        // Same lineage as the token is not a switch.
        assert!(matches!(
            m.publish_cas(
                &DB,
                Some(&f.token()),
                publish(PublishKind::Snapshot, &s, CID)
            )
            .await,
            Err(SqlStoreError::Invalid(_))
        ));
        let PublishOutcome::Published(f2) = m
            .publish_cas(
                &DB,
                Some(&f.token()),
                publish(PublishKind::LineageSwitch, &s, "ckpt-2"),
            )
            .await
            .unwrap()
        else {
            panic!("switch lost");
        };
        assert_eq!(f2.lineage, new);
        assert_eq!((f2.revision, f2.last_seq, f2.base_seq), (1, 4, 4));
        assert_eq!(f2.base_checkpoint_cid, "ckpt-2");
        // The writer that still holds the old lineage is stale now.
        let late = snap(&new, 8, "late");
        record(&m, &late).await;
        assert!(lost(
            m.publish_cas(
                &DB,
                Some(&f.token()),
                publish(PublishKind::LineageSwitch, &late, CID)
            )
            .await
            .unwrap()
        )
        .is_some());
    }

    async fn lost_response_is_reconciled_by_publish_id(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        let key = seg(&f.lineage, 5, 6, 9, "r");
        record(&m, &key).await;
        let attempt = publish(
            PublishKind::Segment {
                base_snapshot_key: f.base_snapshot_key.clone(),
            },
            &key,
            CID,
        );
        let pid = attempt.publish_id.to_string();
        // The response is lost; the caller re-reads instead of re-issuing.
        m.publish_cas(&DB, Some(&f.token()), attempt.clone())
            .await
            .unwrap();
        let current = m.current(&DB).await.unwrap().unwrap();
        assert_eq!(
            (current.revision, current.publish_id.as_str()),
            (1, pid.as_str())
        );
        // Re-issuing blindly is a loss (the token is stale), never a double publish.
        assert!(lost(m.publish_cas(&DB, Some(&f.token()), attempt).await.unwrap()).is_some());
        // Segment-CAS retry after another publisher won: re-derive the range
        // from current.last_seq + 1 on the new revision.
        let PublishOutcome::Published(f2) =
            publish_segment(&m, &current, 6, 14, "retry", CID).await
        else {
            panic!("retry lost");
        };
        assert_eq!((f2.revision, f2.last_seq), (2, 14));
    }

    async fn state_flips_are_conditional(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        let key = seg(&f.lineage, 5, 6, 7, "o");
        record(&m, &key).await;
        let kind = PublishKind::Segment {
            base_snapshot_key: f.base_snapshot_key.clone(),
        };
        let PublishOutcome::Published(f2) = m
            .publish_cas(&DB, Some(&f.token()), publish(kind, &key, CID))
            .await
            .unwrap()
        else {
            panic!("publish lost");
        };
        assert_eq!(f2.last_seq, 7);
        // Recording again is idempotent and reports the flipped state.
        assert_eq!(state_of(&m, &key).await, ObjectState::Published);
        // An object that was never recorded cannot be published.
        let ghost = seg(&f2.lineage, 5, 6, 20, "ghost");
        assert!(matches!(
            m.publish_cas(
                &DB,
                Some(&f2.token()),
                publish(
                    PublishKind::Segment {
                        base_snapshot_key: f2.base_snapshot_key.clone()
                    },
                    &ghost,
                    CID
                )
            )
            .await,
            Err(SqlStoreError::ObjectNotUploaded)
        ));
        assert_eq!(
            m.current(&DB).await.unwrap().unwrap(),
            f2,
            "CAS rolled back"
        );
    }

    /// A publish whose read-back fails in Rust after the manifest row UPDATE
    /// ends its write transaction, so the row lock it took is released. The
    /// fault is a `BEFORE UPDATE` trigger storing a negative `frontier_bytes`,
    /// which `from_model` refuses as `negative seq`. A PostgreSQL statement
    /// error would abort the transaction and free the lock by itself, so the
    /// fault is Rust-side. PostgreSQL only; the probe runs in CI, not locally.
    #[tokio::test]
    async fn postgres_failed_readback_publish_releases_its_manifest_row_lock() {
        use sea_orm::ConnectionTrait;

        const FAIL_READBACK_SQL: &str = "
CREATE FUNCTION tc1836_fail_manifest_readback() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.frontier_bytes := -1;
    RETURN NEW;
END
$$;
CREATE TRIGGER tc1836_fail_manifest_readback BEFORE UPDATE ON sql_store_manifest
    FOR EACH ROW EXECUTE FUNCTION tc1836_fail_manifest_readback();
";
        let Some(fixture) =
            PostgresTestSchema::new("postgres_sql_store_failed_readback_row_lock").await
        else {
            return;
        };
        let m = DbSqlManifest::new(fixture.connect(10).await);
        let f = first(&m, &Lineage::random(), 5).await;
        let key = seg(&f.lineage, f.base_seq, 6, 7, "readback");
        record(&m, &key).await;
        m.db.execute_unprepared(FAIL_READBACK_SQL).await.unwrap();
        assert!(matches!(
            m.publish_cas(
                &DB,
                Some(&f.token()),
                publish(
                    PublishKind::Segment {
                        base_snapshot_key: f.base_snapshot_key.clone(),
                    },
                    &key,
                    CID,
                ),
            )
            .await,
            Err(SqlStoreError::Invalid("negative seq"))
        ));
        // The refused publish has returned, so its manifest row lock must be
        // released. Fresh session on its own thread, not the manifest's pool.
        fixture
            .execute_blocking(&format!(
                "SELECT space FROM sql_store_manifest WHERE space = '{}' AND db_id = '{}' FOR UPDATE NOWAIT",
                DB.space, DB.db_id
            ))
            .expect("manifest row lock released after the failed read-back");
        // The CAS rolled back: with the trigger gone, the row still holds `f`.
        m.db.execute_unprepared("DROP TRIGGER tc1836_fail_manifest_readback ON sql_store_manifest")
            .await
            .unwrap();
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f, "CAS rolled back");
    }

    async fn inventory_listing_and_conflicts(m: DbSqlManifest) {
        let l = Lineage::random();
        let a = snap(&l, 1, "a");
        assert_eq!(record(&m, &a).await, ObjectState::Uploaded);
        assert_eq!(record(&m, &a).await, ObjectState::Uploaded);
        let different_size =
            ObjectRecord::plaintext(a.clone(), "sqlite-v1", 11, "2026-10-21T00:00:00Z");
        assert!(matches!(
            m.record_object(&DB, &different_size).await,
            Err(SqlStoreError::Conflict)
        ));
        record(&m, &seg(&l, 1, 2, 3, "b")).await;
        let all = m.list_objects(&DB, None).await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].key, a);
        assert!(m
            .list_objects(&DB, Some(ObjectState::Published))
            .await
            .unwrap()
            .is_empty());
        // Another database in the same space is separate.
        let other = DbRef {
            db_id: "v2dother",
            ..DB
        };
        assert!(m.list_objects(&other, None).await.unwrap().is_empty());
        assert!(m.current(&other).await.unwrap().is_none());
        // Over-long or empty ids are refused before touching the database.
        let long = "x".repeat(256);
        assert!(m
            .current(&DbRef {
                space: &long,
                db_id: "d"
            })
            .await
            .is_err());
        assert!(m
            .current(&DbRef {
                space: "",
                db_id: "d"
            })
            .await
            .is_err());
    }

    async fn concurrent_publishers_have_one_winner(m: DbSqlManifest) {
        let m = Arc::new(m);
        // First publication: eight racers.
        let l = Lineage::random();
        let mut keys = Vec::new();
        for i in 0..8u64 {
            let key = snap(&l, 5, &format!("racer-{i}"));
            record(&m, &key).await;
            keys.push(key);
        }
        let mut tasks = Vec::new();
        for key in keys {
            let m = m.clone();
            tasks.push(tokio::spawn(async move {
                m.publish_cas(&DB, None, publish(PublishKind::Snapshot, &key, CID))
                    .await
            }));
        }
        let mut winners = 0;
        for task in tasks {
            if matches!(task.await.unwrap().unwrap(), PublishOutcome::Published(_)) {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "first publish");
        // Appends from one revision: eight racers, one winner.
        let f = m.current(&DB).await.unwrap().unwrap();
        let mut tasks = Vec::new();
        for i in 0..8u64 {
            let key = seg(&f.lineage, 5, 6, 7 + i, &format!("seg-{i}"));
            record(&m, &key).await;
            let (m, token, kind) = (
                m.clone(),
                f.token(),
                PublishKind::Segment {
                    base_snapshot_key: f.base_snapshot_key.clone(),
                },
            );
            tasks.push(tokio::spawn(async move {
                m.publish_cas(&DB, Some(&token), publish(kind, &key, CID))
                    .await
            }));
        }
        let mut winners = 0;
        for task in tasks {
            if matches!(task.await.unwrap().unwrap(), PublishOutcome::Published(_)) {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "append");
        let after = m.current(&DB).await.unwrap().unwrap();
        assert_eq!(after.revision, f.revision + 1);
        let published = m
            .list_objects(&DB, Some(ObjectState::Published))
            .await
            .unwrap();
        assert_eq!(published.len(), 2, "one snapshot and one segment");
    }

    async fn object_format_must_match_its_kind(m: DbSqlManifest) {
        let l = Lineage::random();
        let s = snap(&l, 1, "fmt-s");
        let g = seg(&l, 1, 2, 3, "fmt-g");
        for (key, format) in [(&s, "wal-cum-v1"), (&g, "sqlite-v1")] {
            let rec = ObjectRecord::plaintext(key.clone(), format, 10, "2026-10-21T00:00:00Z");
            assert!(matches!(
                m.record_object(&DB, &rec).await,
                Err(SqlStoreError::Invalid(_))
            ));
        }
        assert!(m.list_objects(&DB, None).await.unwrap().is_empty());
    }

    async fn created_at_is_stored_canonically(m: DbSqlManifest) {
        let l = Lineage::random();
        let rec = ObjectRecord::plaintext(
            snap(&l, 1, "ts-a"),
            "sqlite-v1",
            10,
            "2026-10-21T02:00:00+02:00",
        );
        assert_eq!(
            m.record_object(&DB, &rec).await.unwrap(),
            ObjectState::Uploaded
        );
        let listed = m.list_objects(&DB, None).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].created_at, "2026-10-21T00:00:00.000000Z");
        let malformed = ObjectRecord::plaintext(snap(&l, 2, "ts-b"), "sqlite-v1", 10, "not a time");
        assert!(matches!(
            m.record_object(&DB, &malformed).await,
            Err(SqlStoreError::Invalid(_))
        ));
    }

    #[test]
    fn created_at_out_of_range_is_invalid_not_a_panic() {
        // Both inputs are valid RFC 3339, but UTC conversion leaves years 0..=9999.
        for text in ["9999-12-31T23:30:00-01:00", "0000-01-01T00:30:00+01:00"] {
            assert!(matches!(
                canonical_timestamp(text),
                Err(SqlStoreError::Invalid(_))
            ));
        }
    }

    fn rec(key: &ObjectKey) -> ObjectRecord {
        ObjectRecord::plaintext(
            key.clone(),
            required_format(key.kind()),
            10,
            "2026-10-21T00:00:00Z",
        )
    }

    fn chain(keys: &[&ObjectKey]) -> PublishChain {
        PublishChain {
            objects: keys.iter().map(|k| rec(k)).collect(),
            base_checkpoint_cid: CID.into(),
            publish_id: PublishId::random(),
            now: "2026-10-21T00:01:00Z".into(),
        }
    }

    async fn chain_bootstrap_publishes_snapshot_and_segment_atomically(m: DbSqlManifest) {
        let l = Lineage::random();
        let (s, g) = (snap(&l, 0, "boot"), seg(&l, 0, 1, 7, "wal"));
        let PublishOutcome::Published(f) =
            m.publish_chain(&DB, None, chain(&[&s, &g])).await.unwrap()
        else {
            panic!("bootstrap chain lost");
        };
        assert_eq!(
            (
                f.base_seq,
                f.last_seq,
                f.frontier_bytes,
                f.base_snapshot_key.as_str()
            ),
            (0, 7, 20, s.as_str())
        );
        assert_eq!(f.base_checkpoint_cid, CID);
        assert_eq!(state_of(&m, &s).await, ObjectState::Published);
        assert_eq!(state_of(&m, &g).await, ObjectState::Published);
    }

    async fn chain_lost_first_cas_keeps_the_inventory(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        let l = Lineage::random();
        let (s, g) = (snap(&l, 0, "late"), seg(&l, 0, 1, 9, "late-wal"));
        let current = lost(m.publish_chain(&DB, None, chain(&[&s, &g])).await.unwrap());
        assert_eq!(current.unwrap(), f);
        assert_eq!(state_of(&m, &s).await, ObjectState::Uploaded);
        assert_eq!(state_of(&m, &g).await, ObjectState::Uploaded);
    }

    async fn chain_switches_lineage_then_appends_on_the_recorded_base(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        let l2 = Lineage::random();
        let (s, g) = (snap(&l2, 0, "switch"), seg(&l2, 0, 1, 9, "switch-wal"));
        let PublishOutcome::Published(f2) = m
            .publish_chain(&DB, Some(&f), chain(&[&s, &g]))
            .await
            .unwrap()
        else {
            panic!("switch chain lost");
        };
        assert_eq!((f2.lineage.clone(), f2.last_seq), (l2.clone(), 9));
        assert!(f2.revision > f.revision, "revision stays monotonic");
        // A segment-only chain sizes its frontier from the recorded base.
        let g2 = seg(&l2, 0, 1, 12, "more-wal");
        let PublishOutcome::Published(f3) = m
            .publish_chain(&DB, Some(&f2), chain(&[&g2]))
            .await
            .unwrap()
        else {
            panic!("segment chain lost");
        };
        assert_eq!((f3.last_seq, f3.frontier_bytes), (12, 20));
        assert_eq!(f3.base_snapshot_key, s.as_str());
    }

    async fn chain_loss_after_the_first_step_rolls_everything_back(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        let l = f.lineage.clone();
        // The segment names a base the snapshot step does not leave behind.
        let (s, g) = (snap(&l, 9, "mid"), seg(&l, 3, 4, 12, "mid-wal"));
        assert!(matches!(
            m.publish_chain(&DB, Some(&f), chain(&[&s, &g])).await,
            Err(SqlStoreError::Invalid(_))
        ));
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f);
        assert_eq!(m.list_objects(&DB, None).await.unwrap().len(), 1);
        // A chain ending below the frontier is refused before any write.
        assert!(matches!(
            m.publish_chain(&DB, Some(&f), chain(&[&snap(&l, 3, "old")]))
                .await,
            Err(SqlStoreError::Invalid(_))
        ));
        assert_eq!(m.list_objects(&DB, None).await.unwrap().len(), 1);
    }

    macro_rules! on_both {
        ($($name:ident),* $(,)?) => {$(
            mod $name {
                use super::*;
                #[tokio::test]
                async fn sqlite() {
                    super::$name(super::sqlite().await).await;
                }
                #[tokio::test]
                async fn postgres() {
                    let Some(fixture) = PostgresTestSchema::new(concat!(
                        "postgres_sql_store_",
                        stringify!($name)
                    ))
                    .await
                    else {
                        return;
                    };
                    super::$name(DbSqlManifest::new(fixture.connect(10).await)).await;
                }
            }
        )*};
    }

    on_both!(
        first_publish_is_a_single_winner,
        segments_are_contiguous_and_advance,
        stale_epoch_lineage_and_revision_are_rejected,
        segments_need_the_matching_checkpoint,
        lineage_switch_keeps_revision_monotonic,
        lost_response_is_reconciled_by_publish_id,
        state_flips_are_conditional,
        chain_bootstrap_publishes_snapshot_and_segment_atomically,
        chain_lost_first_cas_keeps_the_inventory,
        chain_switches_lineage_then_appends_on_the_recorded_base,
        chain_loss_after_the_first_step_rolls_everything_back,
        inventory_listing_and_conflicts,
        concurrent_publishers_have_one_winner,
        object_format_must_match_its_kind,
        created_at_is_stored_canonically,
        segment_from_must_follow_base_seq,
        object_state_flip_checks_the_format,
    );

    // ---- TC-1491 P3: wal-delta-v1 ---------------------------------------

    fn delta_rec(key: &ObjectKey) -> ObjectRecord {
        ObjectRecord::plaintext(key.clone(), DELTA_FORMAT, 10, "2026-10-21T00:00:00Z")
    }

    fn delta_kind(f: &Frontier) -> PublishKind {
        PublishKind::Delta {
            base_snapshot_key: f.base_snapshot_key.clone(),
        }
    }

    /// Record `from..=to` on the frontier's base as a `wal-delta-v1` object
    /// and publish it as one.
    async fn delta_outcome(
        m: &DbSqlManifest,
        f: &Frontier,
        from: u64,
        to: u64,
        tag: &str,
    ) -> Result<PublishOutcome, SqlStoreError> {
        let key = seg(&f.lineage, f.base_seq, from, to, tag);
        m.record_object(&DB, &delta_rec(&key)).await.unwrap();
        m.publish_cas(
            &DB,
            Some(&f.token()),
            publish(delta_kind(f), &key, &f.base_checkpoint_cid),
        )
        .await
    }

    async fn publish_delta(
        m: &DbSqlManifest,
        f: &Frontier,
        from: u64,
        to: u64,
        tag: &str,
    ) -> Frontier {
        match delta_outcome(m, f, from, to, tag).await.unwrap() {
            PublishOutcome::Published(f) => f,
            other => panic!("delta {from}..={to} lost: {other:?}"),
        }
    }

    fn delta_chain(key: &ObjectKey, cid: &str) -> PublishChain {
        PublishChain {
            objects: vec![delta_rec(key)],
            base_checkpoint_cid: cid.into(),
            publish_id: PublishId::random(),
            now: "2026-10-21T00:01:00Z".into(),
        }
    }

    async fn a_delta_after_a_cumulative_segment_passes_and_a_cumulative_one_heals(
        m: DbSqlManifest,
    ) {
        let f = first(&m, &Lineage::random(), 5).await;
        let PublishOutcome::Published(f1) = publish_segment(&m, &f, 6, 8, "cum", CID).await else {
            panic!("cumulative append lost");
        };
        // A delta continues the cumulative segment, and deltas chain.
        let f2 = publish_delta(&m, &f1, 9, 12, "d1").await;
        assert_eq!((f2.revision, f2.last_seq, f2.base_seq), (2, 12, 5));
        assert_eq!(f2.base_snapshot_key, f.base_snapshot_key);
        let f3 = publish_delta(&m, &f2, 13, 13, "d2").await;
        assert_eq!((f3.revision, f3.last_seq), (3, 13));
        // A cumulative segment over the whole base is still accepted after
        // deltas (it is what heals a gap), and a delta follows it.
        let PublishOutcome::Published(f4) = publish_segment(&m, &f3, 6, 20, "heal", CID).await
        else {
            panic!("healing segment lost");
        };
        assert_eq!((f4.revision, f4.last_seq), (4, 20));
        let f5 = publish_delta(&m, &f4, 21, 25, "d3").await;
        assert_eq!((f5.revision, f5.last_seq), (5, 25));
        for key in [
            seg(&f.lineage, 5, 9, 12, "d1"),
            seg(&f.lineage, 5, 13, 13, "d2"),
            seg(&f.lineage, 5, 21, 25, "d3"),
        ] {
            assert_eq!(state_of(&m, &key).await, ObjectState::Published);
        }
    }

    async fn a_delta_must_start_exactly_after_the_frontier(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        let PublishOutcome::Published(f1) = publish_segment(&m, &f, 6, 8, "cum", CID).await else {
            panic!("cumulative append lost");
        };
        let f2 = publish_delta(&m, &f1, 9, 12, "d1").await;
        // The frontier is at 12. A delta that overlaps it, or leaves a gap,
        // loses even with the right token: the last_seq predicate is exact.
        for (from, to, tag) in [
            (9, 14, "overlap-from-the-start"),
            (12, 14, "overlap-by-one"),
            (8, 14, "overlap-the-cumulative-end"),
            (14, 16, "gap-of-one"),
            (20, 22, "gap"),
        ] {
            let current = lost(delta_outcome(&m, &f2, from, to, tag).await.unwrap());
            assert_eq!(current.as_ref(), Some(&f2), "{tag}");
            let key = seg(&f.lineage, 5, from, to, tag);
            assert_eq!(state_of(&m, &key).await, ObjectState::Uploaded, "{tag}");
        }
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f2);
        // The cumulative rule stays lax: the same frontier accepts a segment
        // from base_seq + 1 that overlaps what is published.
        let PublishOutcome::Published(f3) = publish_segment(&m, &f2, 6, 13, "cum-over", CID).await
        else {
            panic!("cumulative segment lost");
        };
        assert_eq!(f3.last_seq, 13);
        // And the exact next delta goes through.
        assert_eq!(publish_delta(&m, &f3, 14, 16, "next").await.last_seq, 16);
    }

    async fn a_delta_starts_after_base_seq_plus_one_and_a_cumulative_segment_at_it(
        m: DbSqlManifest,
    ) {
        let f = first(&m, &Lineage::random(), 5).await;
        // from = base_seq + 1 is a cumulative segment's place, not a delta's.
        assert!(matches!(
            delta_outcome(&m, &f, 6, 8, "at-base").await,
            Err(SqlStoreError::Invalid(_))
        ));
        // And a cumulative segment may not start past it.
        assert!(matches!(
            segment_outcome(&m, &f, 7, 9, "past-base", CID).await,
            Err(SqlStoreError::Invalid(_))
        ));
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f);
        // The same two refusals through a chain, where the object's recorded
        // format picks the kind.
        let at_base = seg(&f.lineage, 5, 6, 8, "chain-at-base");
        assert!(matches!(
            m.publish_chain(&DB, Some(&f), delta_chain(&at_base, CID))
                .await,
            Err(SqlStoreError::Invalid(_))
        ));
        let past_base = seg(&f.lineage, 5, 7, 9, "chain-past-base");
        assert!(matches!(
            m.publish_chain(&DB, Some(&f), chain(&[&past_base])).await,
            Err(SqlStoreError::Invalid(_))
        ));
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f);
    }

    async fn the_recorded_format_must_match_the_publish_kind(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        let PublishOutcome::Published(f1) = publish_segment(&m, &f, 6, 8, "cum", CID).await else {
            panic!("cumulative append lost");
        };
        // A wal-delta-v1 object in a cumulative segment's place, published as
        // a cumulative segment: the state flip refuses it and the whole
        // publish rolls back.
        let as_delta = seg(&f.lineage, 5, 6, 9, "delta-format-at-base");
        m.record_object(&DB, &delta_rec(&as_delta)).await.unwrap();
        assert!(matches!(
            m.publish_cas(
                &DB,
                Some(&f1.token()),
                publish(
                    PublishKind::Segment {
                        base_snapshot_key: f1.base_snapshot_key.clone()
                    },
                    &as_delta,
                    CID
                ),
            )
            .await,
            Err(SqlStoreError::ObjectNotUploaded)
        ));
        // A wal-cum-v1 object in a delta's place, published as a delta (its
        // exact last_seq predicate holds): refused the same way.
        let as_cum = seg(&f.lineage, 5, 9, 12, "cum-format-after-base");
        record(&m, &as_cum).await;
        assert!(matches!(
            m.publish_cas(
                &DB,
                Some(&f1.token()),
                publish(delta_kind(&f1), &as_cum, CID)
            )
            .await,
            Err(SqlStoreError::ObjectNotUploaded)
        ));
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f1);
        for key in [&as_delta, &as_cum] {
            assert_eq!(state_of(&m, key).await, ObjectState::Uploaded);
        }
    }

    async fn delta_chains_add_their_bytes_and_a_cumulative_segment_replaces_them(m: DbSqlManifest) {
        let l = Lineage::random();
        let (s, g) = (snap(&l, 0, "boot"), seg(&l, 0, 1, 7, "wal"));
        let PublishOutcome::Published(f) =
            m.publish_chain(&DB, None, chain(&[&s, &g])).await.unwrap()
        else {
            panic!("bootstrap chain lost");
        };
        assert_eq!(f.frontier_bytes, 20, "snapshot + cumulative segment");
        let d1 = seg(&l, 0, 8, 12, "d1");
        let PublishOutcome::Published(f1) = m
            .publish_chain(&DB, Some(&f), delta_chain(&d1, CID))
            .await
            .unwrap()
        else {
            panic!("delta chain lost");
        };
        assert_eq!((f1.last_seq, f1.frontier_bytes), (12, 30));
        let d2 = seg(&l, 0, 13, 15, "d2");
        let PublishOutcome::Published(f2) = m
            .publish_chain(&DB, Some(&f1), delta_chain(&d2, CID))
            .await
            .unwrap()
        else {
            panic!("second delta chain lost");
        };
        assert_eq!((f2.last_seq, f2.frontier_bytes), (15, 40));
        // A cumulative segment covers the base again: snapshot + itself.
        let cum = seg(&l, 0, 1, 20, "heal");
        let PublishOutcome::Published(f3) = m
            .publish_chain(&DB, Some(&f2), chain(&[&cum]))
            .await
            .unwrap()
        else {
            panic!("cumulative chain lost");
        };
        assert_eq!((f3.last_seq, f3.frontier_bytes), (20, 20));
        for key in [&d1, &d2] {
            assert_eq!(state_of(&m, key).await, ObjectState::Published);
        }
    }

    async fn a_delta_for_a_superseded_checkpoint_is_never_published(m: DbSqlManifest) {
        let f = first(&m, &Lineage::random(), 5).await;
        let PublishOutcome::Published(f1) = publish_segment(&m, &f, 6, 8, "cum", CID).await else {
            panic!("cumulative append lost");
        };
        // A delta built on the old checkpoint, uploaded and waiting.
        let late = seg(&f.lineage, 5, 9, 12, "late");
        m.record_object(&DB, &delta_rec(&late)).await.unwrap();
        // The checkpoint moves: a new snapshot and segment in a new lineage.
        let l2 = Lineage::random();
        let (s2, g2) = (snap(&l2, 0, "ck2"), seg(&l2, 0, 1, 9, "ck2-wal"));
        let mut switch = chain(&[&s2, &g2]);
        switch.base_checkpoint_cid = "ckpt-2".into();
        let PublishOutcome::Published(f2) = m.publish_chain(&DB, Some(&f1), switch).await.unwrap()
        else {
            panic!("lineage switch lost");
        };
        // The old frontier's token is stale, and the old lineage's delta
        // fails the CAS against the new frontier even with its token.
        let stale = lost(
            m.publish_cas(&DB, Some(&f1.token()), publish(delta_kind(&f1), &late, CID))
                .await
                .unwrap(),
        );
        assert_eq!(stale.as_ref(), Some(&f2));
        assert!(matches!(
            m.publish_cas(&DB, Some(&f2.token()), publish(delta_kind(&f1), &late, CID),)
                .await,
            Err(SqlStoreError::Invalid(_))
        ));
        // Same lineage, the right token, a delta from the new base but the
        // old checkpoint's cid: the cid predicate loses.
        let wrong_cid = seg(&l2, 0, 10, 12, "wrong-cid");
        m.record_object(&DB, &delta_rec(&wrong_cid)).await.unwrap();
        let stale = lost(
            m.publish_cas(
                &DB,
                Some(&f2.token()),
                publish(delta_kind(&f2), &wrong_cid, CID),
            )
            .await
            .unwrap(),
        );
        assert_eq!(stale.as_ref(), Some(&f2));
        assert_eq!(m.current(&DB).await.unwrap().unwrap(), f2);
        for key in [&late, &wrong_cid] {
            assert_eq!(state_of(&m, key).await, ObjectState::Uploaded);
        }
        // The delta on the right checkpoint goes through.
        let right = seg(&l2, 0, 10, 12, "right-cid");
        m.record_object(&DB, &delta_rec(&right)).await.unwrap();
        let PublishOutcome::Published(f3) = m
            .publish_cas(
                &DB,
                Some(&f2.token()),
                publish(delta_kind(&f2), &right, "ckpt-2"),
            )
            .await
            .unwrap()
        else {
            panic!("delta on the current checkpoint lost");
        };
        assert_eq!(f3.last_seq, 12);
    }

    async fn publish_chain_at_epoch_checks_mode_bumps_epoch_and_rejects_stale_owner_even_before_winner_publishes(
        m: DbSqlManifest,
    ) {
        use crate::sql::store::mode::{
            begin_copy_back, complete_copy_back, mark_owner_lost, read_mode, reclaim_owner_lost,
            transition_row, Expected, ReclaimSource, StoreMode,
        };
        use std::time::Duration;

        // Establish shadow frontier at epoch 0.
        let l0 = Lineage::random();
        let s0 = snap(&l0, 5, "s0");
        let PublishOutcome::Published(f0) =
            m.publish_chain(&DB, None, chain(&[&s0])).await.unwrap()
        else {
            panic!("shadow publish lost");
        };
        assert_eq!(f0.epoch, 0);

        // Cut over mode to store_master at epoch 1 owned by node-a.
        let e = transition_row(&m.db, &DB, None, StoreMode::Shadow, None)
            .await
            .unwrap();
        let e = transition_row(
            &m.db,
            &DB,
            Some(Expected {
                mode: StoreMode::Shadow,
                epoch: e,
            }),
            StoreMode::CuttingOver,
            None,
        )
        .await
        .unwrap();
        let epoch1 = transition_row(
            &m.db,
            &DB,
            Some(Expected {
                mode: StoreMode::CuttingOver,
                epoch: e,
            }),
            StoreMode::StoreMaster,
            Some("node-a"),
        )
        .await
        .unwrap();
        assert_eq!(epoch1, 1);

        // Wrong owner cannot publish even at epoch 1.
        let g1_bad = seg(&l0, 5, 6, 7, "bad-owner");
        let lost_owner = m
            .publish_chain_at_epoch(&DB, Some(&f0), chain(&[&g1_bad]), epoch1, "node-b")
            .await
            .unwrap();
        assert!(matches!(lost_owner, PublishOutcome::Lost(_)));

        // Right owner publishes at epoch 1 on top of epoch 0 frontier; manifest.epoch bumps 0 -> 1.
        let g1 = seg(&l0, 5, 6, 7, "ok-1");
        let PublishOutcome::Published(f1) = m
            .publish_chain_at_epoch(&DB, Some(&f0), chain(&[&g1]), epoch1, "node-a")
            .await
            .unwrap()
        else {
            panic!("cutover publish lost");
        };
        assert_eq!((f1.epoch, f1.last_seq), (1, 7));

        // Move mode to owner_lost (epoch 2) and node-b reclaim (epoch 3), BEFORE node-b publishes!
        let ep_lost = mark_owner_lost(&m.db, &DB, epoch1, Duration::ZERO, Some("stopped"))
            .await
            .unwrap();
        let grant_b = reclaim_owner_lost(
            &m.db,
            &DB,
            ep_lost,
            "node-b",
            ReclaimSource::StoreFrontier,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(grant_b.epoch, 3);

        // Manifest STILL has epoch = 1 because node-b hasn't published yet.
        assert_eq!(m.current(&DB).await.unwrap().unwrap().epoch, 1);

        // Stale node-a at epoch 1 MUST lose immediately via sql_store_mode check!
        let stale_seg = seg(&l0, 5, 6, 9, "stale-a");
        let stale_outcome = m
            .publish_chain_at_epoch(&DB, Some(&f1), chain(&[&stale_seg]), epoch1, "node-a")
            .await
            .unwrap();
        assert!(matches!(stale_outcome, PublishOutcome::Lost(_)));

        // Also test expected == None first publish sets epoch = epoch3 (NOT 0).
        let db2 = DbRef {
            space: "tinycloud:pkh:eip155:1:0xabc:fresh-ep",
            db_id: "main",
        };
        let e = transition_row(&m.db, &db2, None, StoreMode::Shadow, None)
            .await
            .unwrap();
        let e = transition_row(
            &m.db,
            &db2,
            Some(Expected {
                mode: StoreMode::Shadow,
                epoch: e,
            }),
            StoreMode::CuttingOver,
            None,
        )
        .await
        .unwrap();
        let ep_fresh = transition_row(
            &m.db,
            &db2,
            Some(Expected {
                mode: StoreMode::CuttingOver,
                epoch: e,
            }),
            StoreMode::StoreMaster,
            Some("node-a"),
        )
        .await
        .unwrap();
        let s_fresh = ObjectKey::snapshot(&db2, &l0, 1, &[0x11; 32]).unwrap();
        let rec_fresh =
            ObjectRecord::plaintext(s_fresh, SNAPSHOT_FORMAT, 16, "2026-10-21T00:00:00Z");
        let PublishOutcome::Published(f_fresh) = m
            .publish_chain_at_epoch(
                &db2,
                None,
                PublishChain {
                    objects: vec![rec_fresh],
                    base_checkpoint_cid: "cid-fresh".into(),
                    publish_id: PublishId::random(),
                    now: "2026-10-21T00:01:00Z".into(),
                },
                ep_fresh,
                "node-a",
            )
            .await
            .unwrap()
        else {
            panic!("fresh store-master publish lost");
        };
        assert_eq!(f_fresh.epoch, ep_fresh);

        // Node-b publishes on top of f1 (manifest.epoch 1 -> 3).
        let g3 = seg(&l0, 5, 6, 10, "ok-b");
        let PublishOutcome::Published(f3) = m
            .publish_chain_at_epoch(&DB, Some(&f1), chain(&[&g3]), grant_b.epoch, "node-b")
            .await
            .unwrap()
        else {
            panic!("reclaimed owner publish lost");
        };
        assert_eq!((f3.epoch, f3.last_seq), (3, 10));

        // Shadow publish_chain must still be refused while StoreMaster or CopyingBack.
        let l1 = Lineage::random();
        let s_after_cb = snap(&l1, 12, "after-cb");
        let stale_shadow = lost(
            m.publish_chain(&DB, Some(&f3), chain(&[&s_after_cb]))
                .await
                .unwrap(),
        );
        assert_eq!(stale_shadow.as_ref(), Some(&f3));

        // Simulate complete_copy_back returning to Shadow at unchanged epoch (3),
        // then publishing a Shadow snapshot atop f3 without forcing Epoch <= 0.
        begin_copy_back(&m.db, &DB, grant_b.epoch, "node-b")
            .await
            .unwrap();
        let cb_shadow = lost(
            m.publish_chain(&DB, Some(&f3), chain(&[&s_after_cb]))
                .await
                .unwrap(),
        );
        assert_eq!(cb_shadow.as_ref(), Some(&f3));
        complete_copy_back(&m.db, &DB, grant_b.epoch, "node-b", StoreMode::Shadow)
            .await
            .unwrap();
        let mode_after_cb = read_mode(&m.db, &DB).await.unwrap().unwrap();
        assert_eq!(mode_after_cb.mode, StoreMode::Shadow);
        assert_eq!(mode_after_cb.epoch, 3);
        let PublishOutcome::Published(f_shadow_after_cb) = m
            .publish_chain(&DB, Some(&f3), chain(&[&s_after_cb]))
            .await
            .unwrap()
        else {
            panic!("shadow publish at epoch >= 1 after copy-back should succeed");
        };
        assert_eq!(
            (f_shadow_after_cb.epoch, f_shadow_after_cb.last_seq),
            (3, 12)
        );
    }

    async fn encrypted_record_metadata_invariants_and_conflict_checks(m: DbSqlManifest) {
        let l = Lineage::random();
        let plain_sha = [0x33u8; 32];
        let plain_bytes = 4096u64;
        let cipher_bytes = ciphertext_len(plain_bytes).unwrap();
        let key = snap(&l, 3, "tce1-snap");

        // Reject plaintext record carrying encryption metadata.
        let mut bad_plain = ObjectRecord::plaintext(
            key.clone(),
            SNAPSHOT_FORMAT,
            plain_bytes,
            "2026-12-18T00:00:00Z",
        );
        bad_plain.plaintext_sha256 = Some(plain_sha);
        assert!(matches!(
            m.record_object(&DB, &bad_plain).await,
            Err(SqlStoreError::Invalid(_))
        ));

        // Reject encrypted record with wrong ciphertext size.
        let bad_size = ObjectRecord::encrypted(
            key.clone(),
            SNAPSHOT_FORMAT,
            cipher_bytes + 1,
            plain_sha,
            plain_bytes,
            "2026-12-18T00:00:00Z",
        );
        assert!(matches!(
            m.record_object(&DB, &bad_size).await,
            Err(SqlStoreError::Invalid(_))
        ));

        // Valid TCE1 record succeeds and lists back with exact encoding metadata.
        let valid = ObjectRecord::encrypted(
            key.clone(),
            SNAPSHOT_FORMAT,
            cipher_bytes,
            plain_sha,
            plain_bytes,
            "2026-12-18T00:00:00Z",
        );
        assert_eq!(
            m.record_object(&DB, &valid).await.unwrap(),
            ObjectState::Uploaded
        );
        // Idempotent retry succeeds.
        assert_eq!(
            m.record_object(&DB, &valid).await.unwrap(),
            ObjectState::Uploaded
        );
        // Re-recording the same key with a different plaintext digest conflicts.
        let conflict = ObjectRecord::encrypted(
            key.clone(),
            SNAPSHOT_FORMAT,
            cipher_bytes,
            [0x44u8; 32],
            plain_bytes,
            "2026-12-18T00:00:00Z",
        );
        assert!(matches!(
            m.record_object(&DB, &conflict).await,
            Err(SqlStoreError::Conflict)
        ));

        let listed = m.list_objects(&DB, None).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].encoding, PayloadEncoding::Tce1);
        assert_eq!(listed[0].plaintext_sha256, Some(plain_sha));
        assert_eq!(listed[0].plaintext_bytes, Some(plain_bytes));
        assert_eq!(listed[0].bytes, cipher_bytes);
    }

    on_both!(
        a_delta_after_a_cumulative_segment_passes_and_a_cumulative_one_heals,
        a_delta_must_start_exactly_after_the_frontier,
        a_delta_starts_after_base_seq_plus_one_and_a_cumulative_segment_at_it,
        the_recorded_format_must_match_the_publish_kind,
        delta_chains_add_their_bytes_and_a_cumulative_segment_replaces_them,
        a_delta_for_a_superseded_checkpoint_is_never_published,
        publish_chain_at_epoch_checks_mode_bumps_epoch_and_rejects_stale_owner_even_before_winner_publishes,
        encrypted_record_metadata_invariants_and_conflict_checks,
    );
}
