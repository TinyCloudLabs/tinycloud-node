//! Streaming TCE1 encryption and authenticated decryption for `sql/v1/`
//! object-store bodies (`TC-1491 P4.5`).
//!
//! Bodies stream file-to-file in 64 KiB segments via [`EncryptReader`] and
//! [`DecryptReader`] inside blocking tasks so neither the Tokio executor nor
//! node RSS grows with database size. Output files use `0600` permissions and
//! are discarded on any error before any unverified plaintext is returned.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::io::AsyncReadExt;
use sha2::{Digest, Sha256};

use crate::at_rest::{
    ciphertext_len, BlobIdentity, DataKeyError, DataKeyProvider, DecryptReader, EncryptReader,
    EnvelopeError, Header, HEADER_LEN,
};

use super::key::{DbRef, KeyError, Lineage, ObjectKey, ObjectKind};
use super::object::{discard_download, private_file_options, SqlStoreError};

const STREAM_BUF_LEN: usize = 64 * 1024;

/// Output metadata of sealing a plaintext database or WAL segment into `TCE1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedObject {
    pub cipher_bytes: u64,
    pub cipher_sha256: [u8; 32],
    pub plaintext_bytes: u64,
    pub plaintext_sha256: [u8; 32],
}

struct SyncAsyncRead<R>(R);

impl<R: Read + Unpin> futures::io::AsyncRead for SyncAsyncRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(self.0.read(buf))
    }
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    bytes: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn finish(self) -> (u64, [u8; 32]) {
        (self.bytes, self.hasher.finalize().into())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes = self.bytes.saturating_add(n as u64);
        }
        Ok(n)
    }
}

/// Logical store-object coordinates whose key and AAD always agree
/// (`ObjectKind::Snapshot` sets `base_seq == from_seq == to_seq`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealTarget {
    Snapshot {
        at_seq: u64,
    },
    Segment {
        base_seq: u64,
        from_seq: u64,
        to_seq: u64,
    },
}

impl SealTarget {
    pub fn kind(self) -> ObjectKind {
        match self {
            Self::Snapshot { .. } => ObjectKind::Snapshot,
            Self::Segment { .. } => ObjectKind::Segment,
        }
    }

    pub fn base_seq(self) -> u64 {
        match self {
            Self::Snapshot { at_seq } => at_seq,
            Self::Segment { base_seq, .. } => base_seq,
        }
    }

    pub fn from_seq(self) -> u64 {
        match self {
            Self::Snapshot { at_seq } => at_seq,
            Self::Segment { from_seq, .. } => from_seq,
        }
    }

    pub fn to_seq(self) -> u64 {
        match self {
            Self::Snapshot { at_seq } => at_seq,
            Self::Segment { to_seq, .. } => to_seq,
        }
    }

    pub fn from_key(key: &ObjectKey) -> Self {
        match key.kind() {
            ObjectKind::Snapshot => Self::Snapshot {
                at_seq: key.base_seq(),
            },
            ObjectKind::Segment => Self::Segment {
                base_seq: key.base_seq(),
                from_seq: key.from_seq(),
                to_seq: key.to_seq(),
            },
        }
    }

    pub fn build_key(
        self,
        db: &DbRef<'_>,
        lineage: &Lineage,
        sha256: &[u8; 32],
    ) -> Result<ObjectKey, KeyError> {
        match self {
            Self::Snapshot { at_seq } => ObjectKey::snapshot(db, lineage, at_seq, sha256),
            Self::Segment {
                base_seq,
                from_seq,
                to_seq,
            } => ObjectKey::segment(db, lineage, base_seq, from_seq, to_seq, sha256),
        }
    }
}

struct CleanupOnDrop<'a>(Option<&'a Path>);

impl Drop for CleanupOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            discard_download(path);
        }
    }
}

/// Canonical AAD identity binding a `TCE1` ciphertext in `sql/v1/` to its
/// database coordinates, lineage, sequence span, format, and plaintext digest.
pub(crate) fn object_identity<'a>(
    db: &'a DbRef<'_>,
    lineage: &'a str,
    target: SealTarget,
    format: &'a str,
    plaintext_sha256_hex: &'a str,
    plaintext_bytes: u64,
) -> BlobIdentity<'a> {
    BlobIdentity::SqlStoreObject {
        space: db.space,
        db_id: db.db_id,
        lineage,
        kind: target.kind().as_str(),
        base_seq: target.base_seq(),
        from_seq: target.from_seq(),
        to_seq: target.to_seq(),
        format,
        plaintext_sha256: plaintext_sha256_hex,
        plaintext_bytes,
    }
}

fn map_key_error(err: DataKeyError, for_read: bool) -> SqlStoreError {
    match err {
        DataKeyError::Locked | DataKeyError::NotPrepared => {
            SqlStoreError::EncryptionUnavailable("at-rest keys are locked or unprepared")
        }
        DataKeyError::SpacePurged => {
            if for_read {
                SqlStoreError::EncryptionUnavailable("space data keys were purged")
            } else {
                SqlStoreError::EncryptionKeyPurged("space data keys were purged")
            }
        }
        DataKeyError::UnknownKey { .. } => {
            if for_read {
                SqlStoreError::EncryptionIntegrity("unknown data key for sql store object")
            } else {
                SqlStoreError::EncryptionKeyPurged("space data key unavailable for deleted space")
            }
        }
        DataKeyError::Backend(_) => SqlStoreError::EncryptionUnavailable("at-rest key store error"),
    }
}

/// Stream-encrypt `plain_path` (`plain_bytes`, `plain_sha256`) into `cipher_path`
/// under `space`'s active data key. On any error, `cipher_path` is discarded.
/// Like [`SqlObjectStore::put_file`](super::SqlObjectStore::put_file), it must
/// not be given a file that a database engine in this process can have open.
#[allow(clippy::too_many_arguments)]
pub async fn seal_file_for_store(
    provider: &dyn DataKeyProvider,
    db: &DbRef<'_>,
    lineage: &Lineage,
    target: SealTarget,
    format: &str,
    plain_path: &Path,
    plain_bytes: u64,
    plain_sha256: [u8; 32],
    cipher_path: &Path,
) -> Result<SealedObject, SqlStoreError> {
    let expected_cipher_bytes = ciphertext_len(plain_bytes)
        .map_err(|_| SqlStoreError::Invalid("plaintext too large for TCE1"))?;
    let dek = provider
        .current_key(db.space)
        .await
        .map_err(|e| map_key_error(e, false))?;

    let space_owned = db.space.to_owned();
    let db_id_owned = db.db_id.to_owned();
    let lineage_owned = lineage.to_string();
    let format_owned = format.to_owned();
    let plain_hex = hex::encode(plain_sha256);
    let plain_path_buf = plain_path.to_path_buf();
    let cipher_path_buf = cipher_path.to_path_buf();
    let mut guard = CleanupOnDrop(Some(cipher_path));

    let result = tokio::task::spawn_blocking(move || -> Result<SealedObject, SqlStoreError> {
        let plain_file =
            File::open(&plain_path_buf).map_err(|e| SqlStoreError::file("open", &e))?;
        let actual_plain_len = plain_file
            .metadata()
            .map_err(|e| SqlStoreError::file("stat", &e))?
            .len();
        if actual_plain_len != plain_bytes {
            return Err(SqlStoreError::EncryptionIntegrity(
                "plaintext size changed before sealing",
            ));
        }

        let cipher_file = private_file_options()
            .open(&cipher_path_buf)
            .map_err(|e| SqlStoreError::file("create ciphertext", &e))?;
        let mut writer = BufWriter::with_capacity(STREAM_BUF_LEN, cipher_file);

        let dbref = DbRef {
            space: &space_owned,
            db_id: &db_id_owned,
        };
        let identity = object_identity(
            &dbref,
            &lineage_owned,
            target,
            &format_owned,
            &plain_hex,
            plain_bytes,
        );
        let hashing_plain =
            HashingReader::new(BufReader::with_capacity(STREAM_BUF_LEN, plain_file));
        let mut reader =
            EncryptReader::new(&dek, &identity, plain_bytes, SyncAsyncRead(hashing_plain))
                .map_err(|_| SqlStoreError::Invalid("plaintext too large for TCE1"))?;

        let mut cipher_hasher = Sha256::new();
        let mut cipher_bytes = 0u64;
        let mut buf = vec![0u8; STREAM_BUF_LEN];
        loop {
            let n = futures::executor::block_on(reader.read(&mut buf))
                .map_err(|_| SqlStoreError::EncryptionIntegrity("stream encryption failed"))?;
            if n == 0 {
                break;
            }
            cipher_hasher.update(&buf[..n]);
            writer
                .write_all(&buf[..n])
                .map_err(|e| SqlStoreError::file("write ciphertext", &e))?;
            cipher_bytes = cipher_bytes.saturating_add(n as u64);
        }
        writer
            .flush()
            .map_err(|e| SqlStoreError::file("flush ciphertext", &e))?;
        let cipher_file = writer
            .into_inner()
            .map_err(|e| SqlStoreError::file("flush ciphertext", e.error()))?;
        cipher_file
            .sync_all()
            .map_err(|e| SqlStoreError::file("sync ciphertext", &e))?;

        let (read_plain_bytes, read_plain_sha256) = reader.into_inner().0.finish();
        if read_plain_bytes != plain_bytes || read_plain_sha256 != plain_sha256 {
            return Err(SqlStoreError::EncryptionIntegrity(
                "plaintext changed while sealing",
            ));
        }
        if cipher_bytes != expected_cipher_bytes {
            return Err(SqlStoreError::EncryptionIntegrity(
                "sealed ciphertext size differs from TCE1 envelope expectation",
            ));
        }

        Ok(SealedObject {
            cipher_bytes,
            cipher_sha256: cipher_hasher.finalize().into(),
            plaintext_bytes: plain_bytes,
            plaintext_sha256: plain_sha256,
        })
    })
    .await
    .map_err(|_| SqlStoreError::EncryptionUnavailable("sealing task failed"))?;

    if result.is_ok() {
        guard.0 = None;
    }
    result
}

/// Authenticate and stream-decrypt `cipher_path` (`expected_cipher_bytes`)
/// into `plain_path`, verifying `expected_plain_bytes` and
/// `expected_plain_sha256`. On any error, `plain_path` is discarded.
#[allow(clippy::too_many_arguments)]
pub async fn open_file_from_store(
    provider: &dyn DataKeyProvider,
    db: &DbRef<'_>,
    key: &ObjectKey,
    format: &str,
    expected_cipher_bytes: u64,
    expected_plain_bytes: u64,
    expected_plain_sha256: [u8; 32],
    cipher_path: &Path,
    plain_path: &Path,
) -> Result<(), SqlStoreError> {
    let expected_envelope_cipher = ciphertext_len(expected_plain_bytes).map_err(|_| {
        SqlStoreError::EncryptionIntegrity("expected plaintext length invalid for TCE1")
    })?;
    if expected_envelope_cipher != expected_cipher_bytes {
        return Err(SqlStoreError::EncryptionIntegrity(
            "recorded ciphertext length disagrees with expected plaintext length",
        ));
    }

    let cipher_for_header = cipher_path.to_path_buf();
    let header = tokio::task::spawn_blocking(move || -> Result<Header, SqlStoreError> {
        let mut f = File::open(&cipher_for_header)
            .map_err(|e| SqlStoreError::file("open ciphertext", &e))?;
        let file_len = f
            .metadata()
            .map_err(|e| SqlStoreError::file("stat ciphertext", &e))?
            .len();
        if file_len != expected_cipher_bytes || file_len < HEADER_LEN as u64 {
            return Err(SqlStoreError::EncryptionIntegrity(
                "ciphertext length differs from inventory",
            ));
        }
        let mut hdr = [0u8; HEADER_LEN];
        f.read_exact(&mut hdr)
            .map_err(|_| SqlStoreError::EncryptionIntegrity("truncated TCE1 header"))?;
        let parsed = Header::parse(&hdr).map_err(|e| match e {
            EnvelopeError::Unsupported { .. } => {
                SqlStoreError::EncryptionIntegrity("unsupported TCE header version")
            }
            _ => SqlStoreError::EncryptionIntegrity("invalid TCE1 header"),
        })?;
        if parsed.plaintext_len() != expected_plain_bytes
            || parsed.ciphertext_len() != expected_cipher_bytes
        {
            return Err(SqlStoreError::EncryptionIntegrity(
                "TCE1 header size differs from inventory",
            ));
        }
        Ok(parsed)
    })
    .await
    .map_err(|_| SqlStoreError::EncryptionUnavailable("header parse task failed"))??;

    let dek = provider
        .key(db.space, header.dek_id())
        .await
        .map_err(|e| map_key_error(e, true))?;

    let space_owned = db.space.to_owned();
    let db_id_owned = db.db_id.to_owned();
    let lineage_owned = key.lineage().to_string();
    let target = SealTarget::from_key(key);
    let format_owned = format.to_owned();
    let expected_plain_hex = hex::encode(expected_plain_sha256);
    let cipher_path_buf = cipher_path.to_path_buf();
    let plain_path_buf = plain_path.to_path_buf();
    let mut guard = CleanupOnDrop(Some(plain_path));

    let result = tokio::task::spawn_blocking(move || -> Result<(), SqlStoreError> {
        let mut cipher_file =
            File::open(&cipher_path_buf).map_err(|e| SqlStoreError::file("open ciphertext", &e))?;
        let file_len = cipher_file
            .metadata()
            .map_err(|e| SqlStoreError::file("stat ciphertext", &e))?
            .len();
        if file_len != expected_cipher_bytes {
            return Err(SqlStoreError::EncryptionIntegrity(
                "ciphertext length differs from inventory",
            ));
        }
        cipher_file
            .seek(SeekFrom::Start(HEADER_LEN as u64))
            .map_err(|e| SqlStoreError::file("seek ciphertext", &e))?;

        let plain_file = private_file_options()
            .open(&plain_path_buf)
            .map_err(|e| SqlStoreError::file("create plaintext", &e))?;
        let mut writer = BufWriter::with_capacity(STREAM_BUF_LEN, plain_file);

        let dbref = DbRef {
            space: &space_owned,
            db_id: &db_id_owned,
        };
        let identity = object_identity(
            &dbref,
            &lineage_owned,
            target,
            &format_owned,
            &expected_plain_hex,
            expected_plain_bytes,
        );
        let mut reader = DecryptReader::new(
            &dek,
            &identity,
            &header,
            SyncAsyncRead(BufReader::with_capacity(STREAM_BUF_LEN, cipher_file)),
        )
        .map_err(|_| SqlStoreError::EncryptionIntegrity("TCE1 decrypt setup rejected object"))?;

        let mut hasher = Sha256::new();
        let mut total_plain = 0u64;
        let mut buf = vec![0u8; STREAM_BUF_LEN];
        loop {
            let n = futures::executor::block_on(reader.read(&mut buf))
                .map_err(|_| SqlStoreError::EncryptionIntegrity("TCE1 authentication failed"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            writer
                .write_all(&buf[..n])
                .map_err(|e| SqlStoreError::file("write plaintext", &e))?;
            total_plain = total_plain.saturating_add(n as u64);
        }
        if total_plain != expected_plain_bytes {
            return Err(SqlStoreError::EncryptionIntegrity(
                "decrypted size differs from expected plaintext bytes",
            ));
        }
        let actual_sha: [u8; 32] = hasher.finalize().into();
        if actual_sha != expected_plain_sha256 {
            return Err(SqlStoreError::EncryptionIntegrity(
                "decrypted SHA-256 differs from expected plaintext hash",
            ));
        }
        writer
            .flush()
            .map_err(|e| SqlStoreError::file("flush plaintext", &e))?;
        let plain_file = writer
            .into_inner()
            .map_err(|e| SqlStoreError::file("flush plaintext", e.error()))?;
        plain_file
            .sync_all()
            .map_err(|e| SqlStoreError::file("sync plaintext", &e))?;
        Ok(())
    })
    .await
    .map_err(|_| SqlStoreError::EncryptionUnavailable("decrypt task failed"))?;

    if result.is_ok() {
        guard.0 = None;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::at_rest::{FixedKeyProvider, HEADER_LEN, SEGMENT_LEN};
    use crate::sql::store::object::sha256;
    use tempfile::TempDir;

    const DB: DbRef<'static> = DbRef {
        space: "tinycloud:pkh:eip155:1:0xAb://default",
        db_id: "main",
    };

    #[tokio::test]
    async fn seal_and_open_round_trips_multi_segment_objects_and_hides_plaintext() {
        let dir = TempDir::new().unwrap();
        let provider = FixedKeyProvider::new([0x11; 32]);
        let lineage = Lineage::random();

        // > 2 segments (~150 KiB) starting with SQLite magic bytes.
        let mut payload = b"SQLite format 3\0".to_vec();
        payload.extend(std::iter::repeat_n(0x42u8, SEGMENT_LEN * 2 + 12345));
        let plain_sha = sha256(&payload);
        let plain_len = payload.len() as u64;

        let plain_path = dir.path().join("plain.db");
        let cipher_path = dir.path().join("cipher.tce1");
        let opened_path = dir.path().join("opened.db");
        std::fs::write(&plain_path, &payload).unwrap();

        let target = SealTarget::Snapshot { at_seq: 7 };
        let sealed = seal_file_for_store(
            &provider,
            &DB,
            &lineage,
            target,
            "sqlite-v1",
            &plain_path,
            plain_len,
            plain_sha,
            &cipher_path,
        )
        .await
        .unwrap();

        let cipher_bytes = std::fs::read(&cipher_path).unwrap();
        assert_eq!(&cipher_bytes[0..4], b"TCE1");
        assert!(!cipher_bytes
            .windows(b"SQLite format 3".len())
            .any(|w| w == b"SQLite format 3"));
        assert_eq!(sealed.cipher_bytes, cipher_bytes.len() as u64);
        assert_eq!(sealed.cipher_sha256, sha256(&cipher_bytes));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cipher_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let key = target
            .build_key(&DB, &lineage, &sealed.cipher_sha256)
            .unwrap();
        open_file_from_store(
            &provider,
            &DB,
            &key,
            "sqlite-v1",
            sealed.cipher_bytes,
            plain_len,
            plain_sha,
            &cipher_path,
            &opened_path,
        )
        .await
        .unwrap();

        assert_eq!(std::fs::read(&opened_path).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&opened_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn tamper_truncation_wrong_aad_and_missing_key_fail_closed() {
        let dir = TempDir::new().unwrap();
        let provider = FixedKeyProvider::new([0x22; 32]);
        let lineage = Lineage::random();
        let payload = vec![0x33u8; 4096];
        let plain_sha = sha256(&payload);
        let plain_len = payload.len() as u64;

        let plain_path = dir.path().join("wal.seg");
        let cipher_path = dir.path().join("wal.seg.tce1");
        let opened_path = dir.path().join("wal.seg.out");
        std::fs::write(&plain_path, &payload).unwrap();

        let target = SealTarget::Segment {
            base_seq: 7,
            from_seq: 8,
            to_seq: 10,
        };
        let sealed = seal_file_for_store(
            &provider,
            &DB,
            &lineage,
            target,
            "wal-delta-v1",
            &plain_path,
            plain_len,
            plain_sha,
            &cipher_path,
        )
        .await
        .unwrap();
        let key = target
            .build_key(&DB, &lineage, &sealed.cipher_sha256)
            .unwrap();

        // 1. Flip a ciphertext byte -> integrity failure & no leftover plaintext.
        let mut tampered = std::fs::read(&cipher_path).unwrap();
        let flip_idx = HEADER_LEN + 10;
        tampered[flip_idx] ^= 0xff;
        let tampered_path = dir.path().join("tampered.tce1");
        std::fs::write(&tampered_path, &tampered).unwrap();
        let err = open_file_from_store(
            &provider,
            &DB,
            &key,
            "wal-delta-v1",
            sealed.cipher_bytes,
            plain_len,
            plain_sha,
            &tampered_path,
            &opened_path,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionIntegrity(_)),
            "{err:?}"
        );
        assert_eq!(std::fs::read(&opened_path).map(|b| b.len()).unwrap_or(0), 0);

        // 2. Truncated ciphertext -> integrity failure.
        let truncated_path = dir.path().join("truncated.tce1");
        std::fs::write(
            &truncated_path,
            &std::fs::read(&cipher_path).unwrap()[..HEADER_LEN + 5],
        )
        .unwrap();
        let err = open_file_from_store(
            &provider,
            &DB,
            &key,
            "wal-delta-v1",
            sealed.cipher_bytes,
            plain_len,
            plain_sha,
            &truncated_path,
            &opened_path,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionIntegrity(_)),
            "{err:?}"
        );

        // 3. Cross-AAD swap (format mismatch) -> integrity failure.
        let err = open_file_from_store(
            &provider,
            &DB,
            &key,
            "wal-cum-v1",
            sealed.cipher_bytes,
            plain_len,
            plain_sha,
            &cipher_path,
            &opened_path,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionIntegrity(_)),
            "{err:?}"
        );

        // 4. Locked, wrong-key, and crypto-shredded refusal.
        let locked = FixedKeyProvider::new([0x22; 32]).locked();
        let err = seal_file_for_store(
            &locked,
            &DB,
            &lineage,
            target,
            "wal-delta-v1",
            &plain_path,
            plain_len,
            plain_sha,
            &dir.path().join("locked.tce1"),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionUnavailable(_)),
            "{err:?}"
        );

        let err = open_file_from_store(
            &locked,
            &DB,
            &key,
            "wal-delta-v1",
            sealed.cipher_bytes,
            plain_len,
            plain_sha,
            &cipher_path,
            &opened_path,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionUnavailable(_)),
            "{err:?}"
        );

        let wrong_provider = FixedKeyProvider::new([0x77; 32]);
        let err = open_file_from_store(
            &wrong_provider,
            &DB,
            &key,
            "wal-delta-v1",
            sealed.cipher_bytes,
            plain_len,
            plain_sha,
            &cipher_path,
            &opened_path,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionIntegrity(_)),
            "{err:?}"
        );

        provider.purge_space(DB.space);
        let err = open_file_from_store(
            &provider,
            &DB,
            &key,
            "wal-delta-v1",
            sealed.cipher_bytes,
            plain_len,
            plain_sha,
            &cipher_path,
            &opened_path,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionUnavailable(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn zero_byte_and_exact_segment_len_objects_round_trip() {
        let dir = TempDir::new().unwrap();
        let provider = FixedKeyProvider::new([0x44; 32]);
        let lineage = Lineage::random();

        for (name, payload, target, fmt) in [
            (
                "empty",
                Vec::<u8>::new(),
                SealTarget::Segment {
                    base_seq: 1,
                    from_seq: 2,
                    to_seq: 2,
                },
                "wal-delta-v1",
            ),
            (
                "exact_segment",
                vec![0x5au8; SEGMENT_LEN],
                SealTarget::Snapshot { at_seq: 3 },
                "sqlite-v1",
            ),
        ] {
            let plain_sha = sha256(&payload);
            let plain_len = payload.len() as u64;
            let plain_path = dir.path().join(format!("{name}.bin"));
            let cipher_path = dir.path().join(format!("{name}.tce1"));
            let opened_path = dir.path().join(format!("{name}.out"));
            std::fs::write(&plain_path, &payload).unwrap();

            let sealed = seal_file_for_store(
                &provider,
                &DB,
                &lineage,
                target,
                fmt,
                &plain_path,
                plain_len,
                plain_sha,
                &cipher_path,
            )
            .await
            .unwrap();
            let key = target
                .build_key(&DB, &lineage, &sealed.cipher_sha256)
                .unwrap();
            open_file_from_store(
                &provider,
                &DB,
                &key,
                fmt,
                sealed.cipher_bytes,
                plain_len,
                plain_sha,
                &cipher_path,
                &opened_path,
            )
            .await
            .unwrap();
            assert_eq!(std::fs::read(&opened_path).unwrap(), payload);
        }
    }

    #[tokio::test]
    async fn lineage_swap_aad_and_purged_space_write_error_mapping() {
        let dir = TempDir::new().unwrap();
        let provider = FixedKeyProvider::new([0x88; 32]);
        let lineage_a = Lineage::random();
        let lineage_b = Lineage::random();
        let payload = vec![0x9bu8; 1024];
        let plain_sha = sha256(&payload);
        let plain_len = payload.len() as u64;
        let plain_path = dir.path().join("seg.bin");
        let cipher_path = dir.path().join("seg.tce1");
        let opened_path = dir.path().join("seg.out");
        std::fs::write(&plain_path, &payload).unwrap();

        let target = SealTarget::Segment {
            base_seq: 4,
            from_seq: 5,
            to_seq: 6,
        };
        let sealed = seal_file_for_store(
            &provider,
            &DB,
            &lineage_a,
            target,
            "wal-delta-v1",
            &plain_path,
            plain_len,
            plain_sha,
            &cipher_path,
        )
        .await
        .unwrap();

        // Wrong lineage must fail AAD authentication.
        let wrong_lineage_key = target
            .build_key(&DB, &lineage_b, &sealed.cipher_sha256)
            .unwrap();
        let err = open_file_from_store(
            &provider,
            &DB,
            &wrong_lineage_key,
            "wal-delta-v1",
            sealed.cipher_bytes,
            plain_len,
            plain_sha,
            &cipher_path,
            &opened_path,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionIntegrity(_)),
            "{err:?}"
        );

        // Purged space maps to permanent `EncryptionKeyPurged` on seal.
        provider.purge_space(DB.space);
        let err = seal_file_for_store(
            &provider,
            &DB,
            &lineage_a,
            target,
            "wal-delta-v1",
            &plain_path,
            plain_len,
            plain_sha,
            &dir.path().join("purged.tce1"),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SqlStoreError::EncryptionKeyPurged(_)),
            "{err:?}"
        );
    }
}
