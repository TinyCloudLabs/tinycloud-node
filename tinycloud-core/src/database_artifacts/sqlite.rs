use std::sync::Arc;

use rusqlite::{params, DatabaseName, OptionalExtension};
use tokio::sync::OwnedSemaphorePermit;

use super::{
    envelope_error, ArtifactKey, ArtifactMeta, ArtifactPart, DatabaseArtifactError, EnvelopeError,
};
use crate::db_pool::RecoveringConnection;

/// A slice offset and what a test runs once at that slice, after the row
/// lookup and before the BLOB is opened.
#[cfg(test)]
type BeforeBlobOpen = (usize, std::cell::RefCell<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(test)]
tokio::task_local! {
    pub(super) static BEFORE_BLOB_OPEN: BeforeBlobOpen;
}

pub(super) struct PartReader {
    row: Arc<PartRow>,
    buffer: Vec<u8>,
}

struct PartRow {
    service: String,
    space: String,
    name: String,
    revision: i64,
    checkpoint_hash: String,
    part: ArtifactPart,
    column: &'static str,
    select: String,
    expected: u64,
}

enum Slice {
    Changed,
    WrongLength(u64),
    Data(Vec<u8>),
}

impl PartReader {
    pub(super) fn new(
        key: &ArtifactKey<'_>,
        meta: &ArtifactMeta,
        part: ArtifactPart,
        expected: u64,
    ) -> Self {
        let column = match part {
            ArtifactPart::Checkpoint => "payload",
            ArtifactPart::Wal => "delta_payload",
        };
        Self {
            row: Arc::new(PartRow {
                service: key.service.to_owned(),
                space: key.space.to_owned(),
                name: key.name.to_owned(),
                revision: meta.revision,
                checkpoint_hash: meta.checkpoint_content_hash.clone(),
                part,
                column,
                select: format!(
                    "SELECT rowid, typeof({column}) = 'blob' FROM database_artifact \
                     WHERE service = ?1 AND space = ?2 AND name = ?3 AND revision = ?4 \
                     AND checkpoint_content_hash = ?5"
                ),
                expected,
            }),
            buffer: Vec::new(),
        }
    }

    pub(super) async fn read(
        &mut self,
        pool: &RecoveringConnection,
        offset: u64,
        len: u64,
        sealed: bool,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<&[u8], DatabaseArtifactError> {
        let offset = usize::try_from(offset)
            .map_err(|_| DatabaseArtifactError::PayloadTooLarge(self.row.expected))?;
        let row = self.row.clone();
        let mut buffer = std::mem::take(&mut self.buffer);
        #[cfg(test)]
        let before_blob_open = BEFORE_BLOB_OPEN
            .try_with(|(at, hook)| hook.borrow_mut().take_if(|_| *at == offset))
            .ok()
            .flatten();
        let slice = pool
            .sqlite_read(move |db| {
                let _permit = permit;
                let tx = db.transaction()?;
                let selected: Option<(i64, bool)> = tx
                    .query_row(
                        &row.select,
                        params![
                            row.service,
                            row.space,
                            row.name,
                            row.revision,
                            row.checkpoint_hash
                        ],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((id, is_blob)) = selected else {
                    return Ok(Slice::Changed);
                };
                if !is_blob {
                    return Ok(Slice::WrongLength(0));
                }
                #[cfg(test)]
                if let Some(hook) = before_blob_open {
                    hook();
                }
                // Look up the revision and open its rowid in the same snapshot.
                // blob_open doesn't materialize the value. Read only the slice
                // and close both the handle and snapshot before giving it away.
                let blob = tx.blob_open(
                    DatabaseName::Main,
                    "database_artifact",
                    row.column,
                    id,
                    true,
                )?;
                let actual = blob.len() as u64;
                if actual != row.expected {
                    return Ok(Slice::WrongLength(actual));
                }
                buffer.resize(len as usize, 0);
                blob.read_at_exact(&mut buffer, offset)?;
                drop(blob);
                tx.commit()?;
                Ok(Slice::Data(buffer))
            })
            .await?;
        self.buffer = match slice {
            Slice::Changed => return Err(DatabaseArtifactError::ArtifactChanged),
            Slice::WrongLength(_) if sealed => {
                return Err(envelope_error(self.row.part, EnvelopeError::Integrity));
            }
            Slice::WrongLength(actual) => {
                return Err(DatabaseArtifactError::SizeMismatch {
                    part: self.row.part.as_str(),
                    expected: self.row.expected,
                    actual,
                })
            }
            Slice::Data(buffer) => buffer,
        };
        Ok(&self.buffer)
    }
}
