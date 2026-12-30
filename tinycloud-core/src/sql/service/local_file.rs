//! A database file on this node without a saved copy (TC-4952).
//!
//! A database gets no file before its first save, so such a file holds data
//! that was confirmed once: the node database was restored from an older
//! backup, or the file is from before saved copies existed. It may be the only
//! copy. It is checked and saved from a private copy, read back like any saved
//! database, and only then replaced. Until then it is not changed or removed,
//! whatever goes wrong.
//!
//! The save can fail to say what it did, or another copy can be saved first.
//! The next look at the repository then finds a saved copy, which must not
//! replace the file unless it is this very database. So a [`Takeover`] is on
//! disk before the save is tried, and stays until an image it names was read
//! back and is in place. A restart does not forget it.

use super::*;
use crate::{
    database_artifacts::{release_staging, staging_path},
    database_migration::is_digest_name,
    sql::store::local::hash_private_file,
};

/// The files SQLite needs beside the main file to read what was committed.
const SIDE_FILES: [&str; 2] = ["-wal", "-journal"];

/// A take-over that has begun: the directory `<database>.takeover` beside the
/// file. It holds hard links to the original files, so they outlast whatever
/// happens to the names they are linked from, and the SHA-256 of every image
/// this node made from them and may have saved. Only such an image may replace
/// them, and any of them may: they hold the same database.
pub(super) struct Takeover {
    dir: PathBuf,
    images: Vec<String>,
}

impl Takeover {
    fn dir(path: &Path) -> PathBuf {
        side_file(path, ".takeover")
    }

    /// The take-over pending for the database at `path`. One that cannot be
    /// read is an error, never "none".
    async fn pending(path: &Path) -> Result<Option<Self>, SqlError> {
        let dir = Self::dir(path);
        match tokio::fs::symlink_metadata(&dir).await {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(metadata) if metadata.is_dir() => {}
            _ => return Err(SqlError::Unavailable),
        }
        let images: Vec<String> = tokio::fs::read_to_string(dir.join("image"))
            .await
            .map_err(|_| SqlError::Unavailable)?
            .lines()
            .map(str::to_owned)
            .collect();
        let takeover = Self { dir, images };
        if takeover.images.is_empty()
            || takeover.images.iter().any(|image| image.len() != 64)
            || !holds_database(&takeover.original()).await?
        {
            return Err(SqlError::Unavailable);
        }
        Ok(Some(takeover))
    }

    /// The original main file; its side files are beside it.
    fn original(&self) -> PathBuf {
        self.dir.join("original.db")
    }

    /// Record on disk that `image` is about to be saved for the database at
    /// `path`. Nothing is visible under the final name before it is complete.
    fn begin(path: &Path, image: String) -> std::io::Result<Self> {
        let staged = staging_path(path);
        let built = (|| {
            std::fs::create_dir(&staged)?;
            let takeover = Self {
                dir: staged.clone(),
                images: vec![image],
            };
            for suffix in std::iter::once("").chain(SIDE_FILES) {
                let link = side_file(&takeover.original(), suffix);
                match std::fs::hard_link(side_file(path, suffix), &link) {
                    Ok(()) => std::fs::File::open(&link)?.sync_all()?,
                    Err(error)
                        if !suffix.is_empty() && error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            takeover.record_images()?;
            let dir = Self::dir(path);
            std::fs::rename(&staged, &dir)?;
            sync_parent(&dir)?;
            Ok(Self {
                dir,
                images: takeover.images,
            })
        })();
        if built.is_err() {
            let _ = std::fs::remove_dir_all(&staged);
        }
        release_staging(&staged);
        built
    }

    /// Try again with a take-over that is there already. The image is the same
    /// unless another SQLite version made it. The earlier ones stay named: a
    /// save that gave no answer can still arrive, before this one does.
    fn begin_again(mut self, image: String) -> std::io::Result<Self> {
        if !self.images.contains(&image) {
            self.images.push(image);
        }
        self.record_images()?;
        sync_parent(&self.dir)?;
        Ok(self)
    }

    fn record_images(&self) -> std::io::Result<()> {
        use std::io::Write;
        let (staged, image) = (self.dir.join("image.new"), self.dir.join("image"));
        let mut file = std::fs::File::create(&staged)?;
        for image in &self.images {
            writeln!(file, "{image}")?;
        }
        file.sync_all()?;
        std::fs::rename(&staged, &image)?;
        sync_parent(&image)
    }

    /// The image is in place at `path`: the originals may go. The record
    /// disappears in one step, under a name the sweep of stale staging files
    /// removes if this process dies here.
    fn end(self, path: &Path) -> std::io::Result<()> {
        // It belongs to the original, not to the image.
        match std::fs::remove_file(side_file(path, "-journal")) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let stale = staging_path(path);
        let ended = std::fs::rename(&self.dir, &stale).and_then(|()| sync_parent(&self.dir));
        if ended.is_ok() {
            let _ = std::fs::remove_dir_all(&stale);
        }
        release_staging(&stale);
        ended
    }
}

fn sync_parent(path: &Path) -> std::io::Result<()> {
    path.parent().map_or(Ok(()), |dir| {
        std::fs::File::open(dir).and_then(|dir| dir.sync_all())
    })
}

/// Whether a database without a saved copy has a file to take over.
pub(super) async fn to_take_over(path: &Path) -> Result<bool, SqlError> {
    Ok(Takeover::pending(path).await?.is_some() || holds_database(path).await?)
}

/// Whether the file at `path` holds a database. A WAL without its main file
/// does not: nothing can read it.
pub(super) async fn holds_database(path: &Path) -> Result<bool, SqlError> {
    match tokio::fs::metadata(path).await {
        Ok(metadata) if metadata.is_file() => Ok(metadata.len() > 0),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(SqlError::Unavailable),
    }
}

impl SqlService {
    /// The take-over of this database that did not finish, if any. While it
    /// waits after a failure, the saved copy is not even loaded.
    pub(super) async fn pending_takeover(
        &self,
        space: &SpaceId,
        db_name: &str,
    ) -> Result<Option<Takeover>, HydrationOutcome> {
        let refused = |error| hydration_failure(error, "local_file");
        let takeover = Takeover::pending(&self.cache_path(space, db_name))
            .await
            .map_err(refused)?;
        if takeover.is_some() {
            let key = (space.to_string(), db_name.to_string());
            if let Some(error) = self.checkpoint_backoff_error(&key) {
                return Err(refused(error));
            }
        }
        Ok(takeover)
    }

    /// The database has no saved copy. If there is a file, save it and load
    /// the copy into `sink`; `None` if there is nothing to take over.
    /// `takeover` is on disk from before the save is tried.
    pub(super) async fn take_over_local_file(
        &self,
        space: &SpaceId,
        db_name: &str,
        takeover: &mut Option<Takeover>,
        sink: &mut CacheFileSink,
    ) -> Result<Option<ArtifactMeta>, HydrationOutcome> {
        let refused = |error| hydration_failure(error, "local_file");
        let path = self.cache_path(space, db_name);
        if takeover.is_none() && !holds_database(&path).await.map_err(refused)? {
            self.note_files_under_old_names(space, db_name).await;
            return Ok(None);
        }
        let key = (space.to_string(), db_name.to_string());
        // A file that was refused is not copied again for every request.
        if let Some(error) = self.checkpoint_backoff_error(&key) {
            return Err(refused(error));
        }
        // Held until the saved copy is staged beside the file: the private
        // copy is gone by then.
        let _room = self
            .save_local_file(space, db_name, &path, takeover)
            .await
            .map_err(|error| self.refuse_takeover(&key, error))?;
        match self.load_artifact(space, db_name, sink).await? {
            Some(meta) => Ok(Some(meta)),
            None => Err(refused(SqlError::Unavailable)),
        }
    }

    /// Put the saved copy staged in `sink` in the place of the file, if it is
    /// an image `takeover` names, and end the take-over. Until that is done
    /// no actor may start: a write would make the saved copy another one.
    pub(super) async fn finish_takeover(
        &self,
        space: &SpaceId,
        db_name: &str,
        takeover: Takeover,
        meta: Option<ArtifactMeta>,
        sink: CacheFileSink,
    ) -> Result<(), HydrationOutcome> {
        let key = (space.to_string(), db_name.to_string());
        let doubt = || self.refuse_takeover(&key, SqlError::Unavailable);
        let (Some(meta), Some(staged)) = (meta, sink.staged_checkpoint_alone()) else {
            return Err(doubt());
        };
        let staged = staged.to_path_buf();
        // What is about to be put in place, not what its metadata says.
        let image = tokio::task::spawn_blocking(move || hash_private_file(&staged)).await;
        if !matches!(image, Ok(Ok(image)) if takeover.images.contains(&image)) {
            return Err(doubt());
        }
        let (bytes, revision) = (meta.size_bytes, meta.revision);
        let checkpoint = meta.checkpoint_content_hash.clone();
        let path = self.cache_path(space, db_name);
        let ended = match self.seed_cache(space, db_name, Some(meta), sink).await {
            Ok(()) => tokio::task::spawn_blocking(move || takeover.end(&path))
                .await
                .is_ok_and(|ended| ended.is_ok()),
            Err(_) => false,
        };
        if !ended {
            self.lineage.remove(&key);
            return Err(doubt());
        }
        self.checkpoint_backoff.remove(&key);
        tracing::warn!(
            event = "sql_local_file_taken_over",
            bytes,
            "A database file without a saved copy was saved and taken over"
        );
        self.notify_shadow(space, db_name, revision, &checkpoint);
        Ok(())
    }

    fn refuse_takeover(&self, key: &(String, String), error: SqlError) -> HydrationOutcome {
        if !matches!(error, SqlError::SpaceDeleted) {
            self.back_off(key, &error);
        }
        tracing::warn!(
            event = "sql_local_file_refused",
            error_class = match error {
                SqlError::LocalCopyUnreadable => "unreadable",
                SqlError::DatabaseSizeLimit => "size_limit",
                SqlError::DiskHeadroom => "disk_headroom",
                SqlError::SpaceDeleted => "space_deleted",
                _ => "unavailable",
            },
            "A database file without a saved copy could not be taken over; its data is kept"
        );
        hydration_failure(error, "local_file")
    }

    /// Check a private copy of the file at `path` and save it as the first
    /// saved copy, which fails if there is one by now or the space is deleted.
    /// If a take-over has begun, its originals are the source: the file itself
    /// may be gone or replaced since.
    async fn save_local_file(
        &self,
        space: &SpaceId,
        db_name: &str,
        path: &Path,
        takeover: &mut Option<Takeover>,
    ) -> Result<Option<ReservationGuard>, SqlError> {
        // The working copy of a store-master database is not ours to save.
        if !matches!(
            self.mode_access(space, db_name).await?,
            crate::sql::store::local::ModeAccess::PgMaster
        ) || tokio::fs::try_exists(crate::sql::store::local::seq_path(path))
            .await
            .unwrap_or(true)
        {
            return Err(SqlError::Unavailable);
        }
        let space = space.to_string();
        let path = path.to_path_buf();
        let source = takeover
            .as_ref()
            .map_or_else(|| path.clone(), Takeover::original);
        let main_bytes = tokio::fs::metadata(&source)
            .await
            .map_err(|_| SqlError::Unavailable)?
            .len();
        let mut side_bytes = 0u64;
        for suffix in SIDE_FILES {
            if let Ok(metadata) = tokio::fs::metadata(side_file(&source, suffix)).await {
                side_bytes = side_bytes.saturating_add(metadata.len());
            }
        }
        // Side files can make the database larger or smaller than its main
        // file, so with them only the image is judged, below.
        let limit = self
            .artifact_repository
            .effective_max_write_bytes("sql", &space, db_name);
        if limit != 0 && side_bytes == 0 && main_bytes > limit {
            return Err(SqlError::DatabaseSizeLimit);
        }
        // The copy of the WAL is still there while it is folded in.
        let room = self.reserve_temp_disk(
            "local-file",
            main_bytes.saturating_add(side_bytes.saturating_mul(2)),
        )?;
        let chunked = self
            .artifact_repository
            .chunked_checkpoints("sql", &space, db_name);
        let begun = takeover.take();
        let (_private_dir, copy, payload, begun) = tokio::task::spawn_blocking(move || {
            let doubt = |_: std::io::Error| SqlError::Unavailable;
            let (private_dir, copy) = checked_copy(&source)?;
            if limit != 0 && copy.as_file().metadata().map_err(doubt)?.len() > limit {
                return Err(SqlError::DatabaseSizeLimit);
            }
            let image = hash_private_file(copy.path()).map_err(doubt)?;
            let begun = match begun {
                Some(begun) => begun.begin_again(image),
                None => Takeover::begin(&path, image),
            }
            .map_err(doubt)?;
            let payload = if chunked {
                Vec::new()
            } else {
                std::fs::read(copy.path()).map_err(doubt)?
            };
            Ok((private_dir, copy, payload, begun))
        })
        .await
        .map_err(|_| SqlError::Unavailable)??;
        *takeover = Some(begun);
        let save = async {
            if chunked {
                self.artifact_repository
                    .save_snapshot("sql", &space, db_name, copy, ArtifactExpectation::Absent)
                    .await
                    .map(|_| ())
            } else {
                drop(copy);
                self.artifact_repository
                    .save(
                        "sql",
                        &space,
                        db_name,
                        payload.into(),
                        ArtifactExpectation::Absent,
                    )
                    .await
                    .map(|_| ())
            }
        };
        match tokio::time::timeout(self.bounds.artifact_transfer, save).await {
            Ok(Ok(())) => Ok(room),
            Ok(Err(error)) => Err(match artifact_error_to_sql(error) {
                error @ (SqlError::SpaceDeleted | SqlError::DatabaseSizeLimit) => error,
                _ => SqlError::Unavailable,
            }),
            // It may have been saved: then a later request finds that copy and
            // the take-over ends if it is an image made from this file.
            Err(_) => Err(SqlError::Unavailable),
        }
    }

    /// Files under the names of before the identity migration (TC-780) belong
    /// to no database the node can name now. Say once per space that they are
    /// there; they stay untouched.
    async fn note_files_under_old_names(&self, space: &SpaceId, db_name: &str) {
        let space = space.to_string();
        if !is_digest_name(db_name) || !self.old_names_noted.insert(space.clone()) {
            return;
        }
        let Ok(mut entries) = tokio::fs::read_dir(Path::new(&self.base_path).join(&space)).await
        else {
            return;
        };
        let mut files = 0u64;
        while let Ok(Some(entry)) = entries.next_entry().await {
            let file = entry.file_name();
            let Some(name) = file.to_str().and_then(|file| file.strip_suffix(".db")) else {
                continue;
            };
            if !is_digest_name(name)
                && matches!(
                    self.artifact_repository
                        .load_meta("sql", &space, name)
                        .await,
                    Ok(None)
                )
            {
                files += 1;
            }
        }
        if files > 0 {
            tracing::warn!(
                event = "sql_files_under_old_names",
                files,
                "Database files under old names have no saved copy; they are not used"
            );
        }
    }
}

fn side_file(path: &Path, suffix: &str) -> PathBuf {
    let mut side = path.as_os_str().to_owned();
    side.push(suffix);
    PathBuf::from(side)
}

/// A checked copy of the database at `source` in one file, with everything
/// that was committed. Opening the file itself could already change it: SQLite
/// folds the WAL in when the last connection closes.
fn checked_copy(source: &Path) -> Result<(tempfile::TempDir, tempfile::NamedTempFile), SqlError> {
    let doubt = |_: std::io::Error| SqlError::Unavailable;
    // Keep the database and SQLite's side files private and on the filesystem
    // whose free space was checked, regardless of TMPDIR or the source mode.
    let private_dir = tempfile::Builder::new()
        .prefix(".take-over-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(source.parent().ok_or(SqlError::Unavailable)?)
        .map_err(doubt)?;
    let copy = tempfile::NamedTempFile::new_in(&private_dir).map_err(doubt)?;
    std::fs::copy(source, copy.path()).map_err(doubt)?;
    for suffix in SIDE_FILES {
        match std::fs::copy(side_file(source, suffix), side_file(copy.path(), suffix)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(SqlError::Unavailable)
            }
            _ => {}
        }
    }
    let unreadable = |error: rusqlite::Error| match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt) => {
            SqlError::LocalCopyUnreadable
        }
        _ => SqlError::Unavailable,
    };
    let conn = rusqlite::Connection::open_with_flags(
        copy.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(unreadable)?;
    let verdict: String = conn
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(unreadable)?;
    if verdict != "ok" {
        return Err(SqlError::LocalCopyUnreadable);
    }
    let busy: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .map_err(unreadable)?;
    if busy != 0 {
        return Err(SqlError::Unavailable);
    }
    conn.close().map_err(|(_, error)| unreadable(error))?;
    Ok((private_dir, copy))
}
