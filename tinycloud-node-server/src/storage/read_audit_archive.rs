//! S3 and local-filesystem stores for verified Option B read-audit archives.
//!
//! Mirrors the separation and safety conventions of [`super::purge_ledger`]:
//! the archive bucket or directory must stay separate from block storage, its
//! bucket also from the purge ledger and deletion ledger backup buckets,
//! credentials are redacted in `Debug`, and every upload verifies exact size
//! and SHA-256 integrity before Postgres partition/row deletion is permitted.

use super::{
    deletion_ledger_backup::DeletionLedgerBackupConfig,
    purge_ledger::{same_s3_bucket, DataStoreLocation, PurgeLedgerConfig},
};
use aws_sdk_s3::{
    config::{Credentials, Region},
    error::ProvideErrorMetadata,
    operation::head_object::HeadObjectError,
    primitives::ByteStream,
    types::{ChecksumAlgorithm, ChecksumMode},
    Client,
};
use rocket::http::hyper::Uri;
use serde::{Deserialize, Serialize};
use serde_with::{serde_as, DisplayFromStr};
use sha2::{Digest, Sha256};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use tinycloud_core::db::{
    validate_archive_key, ArchiveStoreError, ReadAuditArchiveStore, VerifiedObject,
};

/// Destination store for archived read-audit bundles (`[retention.read_audit_archive.store]`).
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum ReadAuditArchiveStoreConfig {
    Local { path: PathBuf },
    S3(S3ReadAuditArchiveConfig),
}

/// Dedicated S3 bucket configuration for verified read-audit archives.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Hash, PartialEq, Eq)]
pub struct S3ReadAuditArchiveConfig {
    pub bucket: String,
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub endpoint: Option<Uri>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<String>,
}

impl std::fmt::Debug for S3ReadAuditArchiveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3ReadAuditArchiveConfig")
            .field("bucket", &self.bucket)
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl ReadAuditArchiveStoreConfig {
    /// Validate archive store configuration and ensure it does not share the
    /// block store bucket or directory.
    pub fn validate_separate_from(&self, data: &DataStoreLocation<'_>) -> Result<(), String> {
        match (self, data) {
            (Self::S3(archive), _) if archive.bucket.trim().is_empty() => {
                Err("retention.read_audit_archive.store.bucket must not be empty".into())
            }
            (Self::S3(archive), _)
                if archive.access_key_id.is_some() != archive.secret_access_key.is_some() =>
            {
                Err("retention.read_audit_archive.store: set both access_key_id and secret_access_key, or neither".into())
            }
            (Self::S3(archive), DataStoreLocation::S3 { bucket, .. })
                if same_s3_bucket(&archive.bucket, bucket) =>
            {
                Err("retention.read_audit_archive.store.bucket must not be the block storage bucket".into())
            }
            (Self::Local { path }, _) if path.as_os_str().is_empty() => {
                Err("retention.read_audit_archive.store.path must not be empty".into())
            }
            (Self::Local { path }, DataStoreLocation::Local(blocks)) => {
                let archive = std::path::absolute(path)
                    .map_err(|error| format!("retention.read_audit_archive.store: {error}"))?;
                let blocks = std::path::absolute(blocks)
                    .map_err(|error| format!("retention.read_audit_archive.store: {error}"))?;
                if archive.starts_with(&blocks) || blocks.starts_with(&archive) {
                    Err("retention.read_audit_archive.store.path must not overlap the block storage path".into())
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    /// Refuse an archive bucket that is also the purge ledger bucket or the
    /// deletion ledger backup bucket. Only S3 stores are compared. The backup
    /// checks its own bucket against the purge ledger.
    pub fn validate_separate_from_ledgers(
        &self,
        purge_ledger: Option<&PurgeLedgerConfig>,
        backup: Option<&DeletionLedgerBackupConfig>,
    ) -> Result<(), String> {
        let Self::S3(archive) = self else {
            return Ok(());
        };
        if let Some(PurgeLedgerConfig::S3(ledger)) = purge_ledger {
            if same_s3_bucket(&archive.bucket, &ledger.bucket) {
                return Err("retention.read_audit_archive.store.bucket must not be the purge ledger bucket (storage.purge_ledger.bucket)".into());
            }
        }
        if let Some(DeletionLedgerBackupConfig::S3(backup)) = backup {
            if same_s3_bucket(&archive.bucket, &backup.bucket) {
                return Err("retention.read_audit_archive.store.bucket must not be the deletion ledger backup bucket (encryption_network.deletion_ledger_backup.bucket)".into());
            }
        }
        Ok(())
    }

    pub async fn open(&self) -> Result<ReadAuditArchiveStoreHandle, ArchiveStoreError> {
        Ok(match self {
            Self::Local { path } => {
                ReadAuditArchiveStoreHandle::Local(FsReadAuditArchiveStore::new(path.clone())?)
            }
            Self::S3(config) => {
                ReadAuditArchiveStoreHandle::S3(S3ReadAuditArchiveStore::new(config).await)
            }
        })
    }
}

/// Runtime store handle backed by either local filesystem or S3.
#[derive(Debug, Clone)]
pub enum ReadAuditArchiveStoreHandle {
    Local(FsReadAuditArchiveStore),
    S3(S3ReadAuditArchiveStore),
}

#[async_trait::async_trait]
impl ReadAuditArchiveStore for ReadAuditArchiveStoreHandle {
    async fn put_object(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
        sha256_b64: &str,
        sha256_hex: &str,
    ) -> Result<(), ArchiveStoreError> {
        match self {
            Self::Local(store) => {
                store
                    .put_object(key, body, content_type, sha256_b64, sha256_hex)
                    .await
            }
            Self::S3(store) => {
                store
                    .put_object(key, body, content_type, sha256_b64, sha256_hex)
                    .await
            }
        }
    }

    async fn put_file(
        &self,
        key: &str,
        path: &Path,
        content_type: &str,
        sha256_b64: &str,
        sha256_hex: &str,
        expected_bytes: u64,
    ) -> Result<(), ArchiveStoreError> {
        match self {
            Self::Local(store) => {
                store
                    .put_file(
                        key,
                        path,
                        content_type,
                        sha256_b64,
                        sha256_hex,
                        expected_bytes,
                    )
                    .await
            }
            Self::S3(store) => {
                store
                    .put_file(
                        key,
                        path,
                        content_type,
                        sha256_b64,
                        sha256_hex,
                        expected_bytes,
                    )
                    .await
            }
        }
    }

    async fn verify_object(
        &self,
        key: &str,
        expected_bytes: u64,
        expected_sha256_hex: &str,
    ) -> Result<VerifiedObject, ArchiveStoreError> {
        match self {
            Self::Local(store) => {
                store
                    .verify_object(key, expected_bytes, expected_sha256_hex)
                    .await
            }
            Self::S3(store) => {
                store
                    .verify_object(key, expected_bytes, expected_sha256_hex)
                    .await
            }
        }
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, ArchiveStoreError> {
        match self {
            Self::Local(store) => store.get_object(key).await,
            Self::S3(store) => store.get_object(key).await,
        }
    }
}

/// S3 read-audit archive client with SHA-256 upload and read-back verification.
#[derive(Debug, Clone)]
pub struct S3ReadAuditArchiveStore {
    client: Client,
    bucket: String,
}

impl S3ReadAuditArchiveStore {
    pub async fn new(config: &S3ReadAuditArchiveConfig) -> Self {
        let general = crate::storage::s3::aws_config().await;
        let mut builder = aws_sdk_s3::config::Builder::from(&general);
        if let Some(endpoint) = &config.endpoint {
            builder = builder
                .endpoint_url(endpoint.to_string())
                .force_path_style(true);
        }
        if let Some(region) = &config.region {
            builder = builder.region(Region::new(region.clone()));
        }
        if let (Some(id), Some(secret)) = (&config.access_key_id, &config.secret_access_key) {
            builder = builder.credentials_provider(Credentials::new(
                id,
                secret,
                None,
                None,
                "tinycloud-read-audit-archive",
            ));
        }
        Self {
            client: Client::from_conf(builder.build()),
            bucket: config.bucket.clone(),
        }
    }
}

#[async_trait::async_trait]
impl ReadAuditArchiveStore for S3ReadAuditArchiveStore {
    async fn put_object(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
        sha256_b64: &str,
        sha256_hex: &str,
    ) -> Result<(), ArchiveStoreError> {
        validate_archive_key(key)?;
        match self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .if_none_match("*")
            .content_type(content_type)
            .checksum_algorithm(ChecksumAlgorithm::Sha256)
            .checksum_sha256(sha256_b64)
            .metadata("sha256", sha256_hex)
            .body(ByteStream::from(body.to_vec()))
            .send()
            .await
        {
            Ok(_) => Ok(()),
            Err(error)
                if error.as_service_error().and_then(|e| e.code())
                    == Some("PreconditionFailed") =>
            {
                match self.verify_object(key, body.len() as u64, sha256_hex).await {
                    Ok(_) => Ok(()),
                    Err(ArchiveStoreError::IntegrityMismatch { .. }) => {
                        Err(ArchiveStoreError::Conflict(format!(
                            "archive object {key} already exists with different bytes"
                        )))
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(ArchiveStoreError::Backend(format!(
                "s3 put_object {key}: {error}"
            ))),
        }
    }

    async fn put_file(
        &self,
        key: &str,
        path: &Path,
        content_type: &str,
        sha256_b64: &str,
        sha256_hex: &str,
        expected_bytes: u64,
    ) -> Result<(), ArchiveStoreError> {
        validate_archive_key(key)?;
        let body = ByteStream::from_path(path).await.map_err(|error| {
            ArchiveStoreError::Backend(format!("s3 put_file open {key}: {error}"))
        })?;
        match self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .if_none_match("*")
            .content_type(content_type)
            .checksum_algorithm(ChecksumAlgorithm::Sha256)
            .checksum_sha256(sha256_b64)
            .metadata("sha256", sha256_hex)
            .body(body)
            .send()
            .await
        {
            Ok(_) => Ok(()),
            Err(error)
                if error.as_service_error().and_then(|e| e.code())
                    == Some("PreconditionFailed") =>
            {
                match self.verify_object(key, expected_bytes, sha256_hex).await {
                    Ok(_) => Ok(()),
                    Err(ArchiveStoreError::IntegrityMismatch { .. }) => {
                        Err(ArchiveStoreError::Conflict(format!(
                            "archive object {key} already exists with different bytes"
                        )))
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(ArchiveStoreError::Backend(format!(
                "s3 put_file {key}: {error}"
            ))),
        }
    }

    async fn verify_object(
        &self,
        key: &str,
        expected_bytes: u64,
        expected_sha256_hex: &str,
    ) -> Result<VerifiedObject, ArchiveStoreError> {
        validate_archive_key(key)?;
        let head = match self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(key)
            .checksum_mode(ChecksumMode::Enabled)
            .send()
            .await
        {
            Ok(head) => head,
            Err(error)
                if matches!(error.as_service_error(), Some(HeadObjectError::NotFound(_))) =>
            {
                return Err(ArchiveStoreError::NotFound(format!(
                    "archive object {key} missing on S3"
                )));
            }
            Err(error) => {
                return Err(ArchiveStoreError::Backend(format!(
                    "s3 head_object {key}: {error}"
                )));
            }
        };

        let size_bytes = u64::try_from(head.content_length().unwrap_or(-1)).map_err(|_| {
            ArchiveStoreError::Backend(format!("s3 head_object {key}: invalid content length"))
        })?;
        if size_bytes != expected_bytes {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: format!("{expected_bytes} bytes"),
                actual: format!("{size_bytes} bytes"),
            });
        }

        if let Some(b64) = head.checksum_sha256() {
            let raw = base64::decode_config(b64, base64::STANDARD).map_err(|error| {
                ArchiveStoreError::Backend(format!(
                    "s3 head_object {key}: invalid checksum_sha256 base64: {error}"
                ))
            })?;
            let actual_hex = hex::encode(raw);
            if actual_hex != expected_sha256_hex {
                return Err(ArchiveStoreError::IntegrityMismatch {
                    key: key.to_owned(),
                    expected: expected_sha256_hex.to_owned(),
                    actual: actual_hex,
                });
            }
            return Ok(VerifiedObject {
                size_bytes,
                sha256_hex: actual_hex,
            });
        }

        // If the S3-compatible endpoint omitted `checksum_sha256` on HEAD,
        // stream the object back chunk-by-chunk and verify its full SHA-256 locally.
        let mut output = match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(output) => output,
            Err(error) if error.as_service_error().is_some_and(|e| e.is_no_such_key()) => {
                return Err(ArchiveStoreError::NotFound(format!(
                    "archive object {key} missing on S3"
                )));
            }
            Err(error) => {
                return Err(ArchiveStoreError::Backend(format!(
                    "s3 get_object {key}: {error}"
                )));
            }
        };
        let mut actual_size = 0u64;
        let mut hasher = Sha256::new();
        while let Some(chunk) = output
            .body
            .try_next()
            .await
            .map_err(|error| ArchiveStoreError::Backend(format!("s3 read {key}: {error}")))?
        {
            actual_size += chunk.len() as u64;
            hasher.update(&chunk);
        }
        let actual_hex = hex::encode(hasher.finalize());
        if actual_size != expected_bytes || actual_hex != expected_sha256_hex {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: format!("{expected_bytes}:{expected_sha256_hex}"),
                actual: format!("{actual_size}:{actual_hex}"),
            });
        }
        Ok(VerifiedObject {
            size_bytes: actual_size,
            sha256_hex: actual_hex,
        })
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, ArchiveStoreError> {
        validate_archive_key(key)?;
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(output) => output
                .body
                .collect()
                .await
                .map(|data| data.into_bytes().to_vec())
                .map_err(|error| ArchiveStoreError::Backend(format!("s3 read {key}: {error}"))),
            Err(error) if error.as_service_error().is_some_and(|e| e.is_no_such_key()) => Err(
                ArchiveStoreError::NotFound(format!("archive object {key} missing on S3")),
            ),
            Err(error) => Err(ArchiveStoreError::Backend(format!(
                "s3 get_object {key}: {error}"
            ))),
        }
    }
}

/// Local filesystem archive store (single-host nodes and tests).
#[derive(Debug, Clone)]
pub struct FsReadAuditArchiveStore {
    root: PathBuf,
}

impl FsReadAuditArchiveStore {
    pub fn new(root: PathBuf) -> Result<Self, ArchiveStoreError> {
        std::fs::create_dir_all(&root)
            .map_err(|error| ArchiveStoreError::Backend(format!("create archive dir: {error}")))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

fn checked_parent(root: &Path, key: &str, create: bool) -> Result<PathBuf, ArchiveStoreError> {
    validate_archive_key(key)?;
    let mut current = root.to_owned();
    let parts: Vec<_> = key.split('/').collect();
    for part in &parts[..parts.len() - 1] {
        current.push(part);
        if create {
            match std::fs::create_dir(&current) {
                Ok(()) => {
                    if let Some(parent) = current.parent() {
                        std::fs::File::open(parent)
                            .and_then(|dir| dir.sync_all())
                            .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
                    }
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(ArchiveStoreError::Backend(error.to_string())),
            }
        }
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Err(ArchiveStoreError::NotFound(format!(
                    "archive object {key} not found"
                )))
            }
            Err(error) => return Err(ArchiveStoreError::Backend(error.to_string())),
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(ArchiveStoreError::InvalidKey(format!(
                "invalid archive directory segment in {key}"
            )));
        }
    }
    Ok(current)
}

#[async_trait::async_trait]
impl ReadAuditArchiveStore for FsReadAuditArchiveStore {
    async fn put_object(
        &self,
        key: &str,
        body: &[u8],
        _content_type: &str,
        _sha256_b64: &str,
        sha256_hex: &str,
    ) -> Result<(), ArchiveStoreError> {
        validate_archive_key(key)?;
        let actual_hex = hex::encode(Sha256::digest(body));
        if actual_hex != sha256_hex {
            return Err(ArchiveStoreError::IntegrityMismatch {
                key: key.to_owned(),
                expected: sha256_hex.to_owned(),
                actual: actual_hex,
            });
        }

        let root = self.root.clone();
        let key = key.to_owned();
        let body = body.to_vec();
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let parent = checked_parent(&root, &key, true)?;
            let destination = root.join(&key);
            let mut temporary = NamedTempFile::new_in(&parent)
                .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            temporary
                .write_all(&body)
                .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            temporary
                .as_file()
                .sync_all()
                .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            match temporary.persist_noclobber(&destination) {
                Ok(_) => {}
                Err(error) if error.error.kind() == ErrorKind::AlreadyExists => {
                    let metadata = std::fs::symlink_metadata(&destination)
                        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
                    if !metadata.is_file() || metadata.file_type().is_symlink() {
                        return Err(ArchiveStoreError::InvalidKey(format!(
                            "archive destination {key} is not a regular file"
                        )));
                    }
                    let existing = std::fs::read(&destination)
                        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
                    if existing != body {
                        return Err(ArchiveStoreError::Conflict(format!(
                            "archive object {key} already exists with different bytes"
                        )));
                    }
                }
                Err(error) => return Err(ArchiveStoreError::Backend(error.error.to_string())),
            }
            std::fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?
    }

    async fn put_file(
        &self,
        key: &str,
        path: &Path,
        _content_type: &str,
        _sha256_b64: &str,
        sha256_hex: &str,
        expected_bytes: u64,
    ) -> Result<(), ArchiveStoreError> {
        validate_archive_key(key)?;
        let root = self.root.clone();
        let key = key.to_owned();
        let src_path = path.to_owned();
        let expected_sha = sha256_hex.to_owned();
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            const CHUNK: usize = 64 * 1024;
            let parent = checked_parent(&root, &key, true)?;
            let destination = root.join(&key);
            let mut src = std::fs::File::open(&src_path)
                .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            let mut temporary = NamedTempFile::new_in(&parent)
                .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            let mut buf = vec![0u8; CHUNK];
            loop {
                let n = src
                    .read(&mut buf)
                    .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total += n as u64;
                temporary
                    .write_all(&buf[..n])
                    .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            }
            let actual_hex = hex::encode(hasher.finalize());
            if total != expected_bytes || actual_hex != expected_sha {
                return Err(ArchiveStoreError::IntegrityMismatch {
                    key,
                    expected: format!("{expected_bytes}:{expected_sha}"),
                    actual: format!("{total}:{actual_hex}"),
                });
            }
            temporary
                .as_file()
                .sync_all()
                .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            match temporary.persist_noclobber(&destination) {
                Ok(_) => {}
                Err(error) if error.error.kind() == ErrorKind::AlreadyExists => {
                    let metadata = std::fs::symlink_metadata(&destination)
                        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
                    if !metadata.is_file() || metadata.file_type().is_symlink() {
                        return Err(ArchiveStoreError::InvalidKey(format!(
                            "archive destination {key} is not a regular file"
                        )));
                    }
                    let mut existing = std::fs::File::open(&destination)
                        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
                    let mut ex_hash = Sha256::new();
                    let mut ex_len = 0u64;
                    loop {
                        let n = existing
                            .read(&mut buf)
                            .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
                        if n == 0 {
                            break;
                        }
                        ex_hash.update(&buf[..n]);
                        ex_len += n as u64;
                    }
                    let ex_hex = hex::encode(ex_hash.finalize());
                    if ex_len != expected_bytes || ex_hex != expected_sha {
                        return Err(ArchiveStoreError::Conflict(format!(
                            "archive object {key} already exists with different bytes"
                        )));
                    }
                }
                Err(error) => return Err(ArchiveStoreError::Backend(error.error.to_string())),
            }
            std::fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?
    }

    async fn verify_object(
        &self,
        key: &str,
        expected_bytes: u64,
        expected_sha256_hex: &str,
    ) -> Result<VerifiedObject, ArchiveStoreError> {
        validate_archive_key(key)?;
        let root = self.root.clone();
        let key_owned = key.to_owned();
        let expected_sha = expected_sha256_hex.to_owned();
        tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let _ = checked_parent(&root, &key_owned, false)?;
            let path = root.join(&key_owned);
            let mut file = match std::fs::symlink_metadata(&path) {
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Err(ArchiveStoreError::NotFound(format!(
                        "archive object {key_owned} not found"
                    )))
                }
                Err(error) => return Err(ArchiveStoreError::Backend(error.to_string())),
                Ok(meta) => {
                    if !meta.is_file() || meta.file_type().is_symlink() {
                        return Err(ArchiveStoreError::InvalidKey(format!(
                            "archive object {key_owned} is not a regular file"
                        )));
                    }
                    std::fs::File::open(&path)
                        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?
                }
            };
            let mut hasher = Sha256::new();
            let mut size_bytes = 0u64;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                size_bytes += n as u64;
            }
            let actual_hex = hex::encode(hasher.finalize());
            if size_bytes != expected_bytes || actual_hex != expected_sha {
                return Err(ArchiveStoreError::IntegrityMismatch {
                    key: key_owned,
                    expected: format!("{expected_bytes}:{expected_sha}"),
                    actual: format!("{size_bytes}:{actual_hex}"),
                });
            }
            Ok(VerifiedObject {
                size_bytes,
                sha256_hex: actual_hex,
            })
        })
        .await
        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, ArchiveStoreError> {
        validate_archive_key(key)?;
        let root = self.root.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || {
            let _ = checked_parent(&root, &key, false)?;
            let path = root.join(&key);
            match std::fs::symlink_metadata(&path) {
                Err(error) if error.kind() == ErrorKind::NotFound => Err(
                    ArchiveStoreError::NotFound(format!("archive object {key} not found")),
                ),
                Err(error) => Err(ArchiveStoreError::Backend(error.to_string())),
                Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
                    Err(ArchiveStoreError::InvalidKey(format!(
                        "archive object {key} is not a regular file"
                    )))
                }
                Ok(_) => std::fs::read(path).map_err(|e| ArchiveStoreError::Backend(e.to_string())),
            }
        })
        .await
        .map_err(|e| ArchiveStoreError::Backend(e.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::encode_config;

    fn digest_pair(bytes: &[u8]) -> (String, String) {
        let digest = Sha256::digest(bytes);
        (encode_config(digest, base64::STANDARD), hex::encode(digest))
    }

    #[tokio::test]
    async fn local_store_round_trip_idempotency_conflict_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
        let key = "read-audit/v1/partitions/read_audit_event_w2026w40/test.jsonl.gz";
        let payload = b"sample-archive-bytes";
        let (b64, hex_sha) = digest_pair(payload);

        store
            .put_object(key, payload, "application/gzip", &b64, &hex_sha)
            .await
            .unwrap();
        // Identical retry succeeds idempotently.
        store
            .put_object(key, payload, "application/gzip", &b64, &hex_sha)
            .await
            .unwrap();

        let verified = store
            .verify_object(key, payload.len() as u64, &hex_sha)
            .await
            .unwrap();
        assert_eq!(verified.size_bytes, payload.len() as u64);
        assert_eq!(verified.sha256_hex, hex_sha);
        assert_eq!(store.get_object(key).await.unwrap(), payload);

        // Divergent bytes on the same key must fail closed.
        let other = b"divergent-archive-bytes";
        let (other_b64, other_hex) = digest_pair(other);
        let err = store
            .put_object(key, other, "application/gzip", &other_b64, &other_hex)
            .await
            .unwrap_err();
        assert!(matches!(err, ArchiveStoreError::Conflict(_)), "{err:?}");

        // Tampering with stored file fails verify_object.
        std::fs::write(dir.path().join(key), b"corrupted-data-bytes").unwrap();
        let err = store
            .verify_object(key, payload.len() as u64, &hex_sha)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ArchiveStoreError::IntegrityMismatch { .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn local_store_rejects_traversal_and_unsafe_keys() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
        for bad in [
            "",
            "/leading/slash",
            "../escape",
            "a/../b",
            "a/.hidden/b",
            "a//b",
            "space in/key",
        ] {
            assert!(
                matches!(
                    store.get_object(bad).await,
                    Err(ArchiveStoreError::InvalidKey(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn store_config_validates_separation_credentials_and_redacts_secret() {
        let s3_data = DataStoreLocation::S3 {
            bucket: "data-bucket",
            endpoint: None,
        };
        let same = ReadAuditArchiveStoreConfig::S3(S3ReadAuditArchiveConfig {
            bucket: "data-bucket".into(),
            endpoint: None,
            region: None,
            access_key_id: None,
            secret_access_key: None,
        });
        assert!(same.validate_separate_from(&s3_data).is_err());

        let separate = ReadAuditArchiveStoreConfig::S3(S3ReadAuditArchiveConfig {
            bucket: "audit-archive-bucket".into(),
            endpoint: None,
            region: Some("us-east-1".into()),
            access_key_id: Some("AKIAEXAMPLE".into()),
            secret_access_key: Some("top-secret-archive-key".into()),
        });
        assert!(separate.validate_separate_from(&s3_data).is_ok());
        assert!(!format!("{separate:?}").contains("top-secret-archive-key"));

        let unpaired = ReadAuditArchiveStoreConfig::S3(S3ReadAuditArchiveConfig {
            bucket: "audit-archive-bucket".into(),
            endpoint: None,
            region: None,
            access_key_id: Some("AKIAEXAMPLE".into()),
            secret_access_key: None,
        });
        assert!(unpaired.validate_separate_from(&s3_data).is_err());

        let blocks = PathBuf::from("/srv/tinycloud/blocks");
        let fs_data = DataStoreLocation::Local(&blocks);
        for bad in [
            "/srv/tinycloud/blocks",
            "/srv/tinycloud/blocks/audit",
            "/srv/tinycloud",
        ] {
            let cfg = ReadAuditArchiveStoreConfig::Local { path: bad.into() };
            assert!(cfg.validate_separate_from(&fs_data).is_err(), "{bad}");
        }
        let ok_fs = ReadAuditArchiveStoreConfig::Local {
            path: "/srv/tinycloud/read-audit-archive".into(),
        };
        assert!(ok_fs.validate_separate_from(&fs_data).is_ok());
    }

    fn check_s3(archive: (&str, Option<&str>), blocks: (&str, Option<&str>)) -> Result<(), String> {
        let endpoint: Option<Uri> = blocks.1.map(|e| e.parse().unwrap());
        ReadAuditArchiveStoreConfig::S3(S3ReadAuditArchiveConfig {
            bucket: archive.0.into(),
            endpoint: archive.1.map(|e| e.parse().unwrap()),
            region: None,
            access_key_id: None,
            secret_access_key: None,
        })
        .validate_separate_from(&DataStoreLocation::S3 {
            bucket: blocks.0,
            endpoint: endpoint.as_ref(),
        })
    }

    #[test]
    fn archive_bucket_name_is_compared_with_and_without_an_endpoint() {
        let explicit = Some("https://s3.us-west-1.amazonaws.com");
        for (archive, blocks) in [(None, explicit), (explicit, None)] {
            assert_eq!(
                check_s3(("node-data", archive), ("node-data", blocks)).unwrap_err(),
                "retention.read_audit_archive.store.bucket must not be the block storage bucket",
                "{archive:?} {blocks:?}"
            );
        }
    }

    #[test]
    fn archive_bucket_name_is_compared_across_regional_and_default_endpoints() {
        let default = Some("https://s3.amazonaws.com");
        let regional = Some("https://s3.us-west-1.amazonaws.com");
        for (archive, blocks) in [(default, regional), (regional, default)] {
            assert!(
                check_s3(("node-data", archive), ("node-data", blocks)).is_err(),
                "{archive:?} {blocks:?}"
            );
        }
    }

    #[test]
    fn archive_bucket_name_is_compared_without_surrounding_whitespace() {
        assert!(check_s3((" node-data\n", None), ("node-data", None)).is_err());
        assert!(check_s3(("node-data", None), ("\tnode-data ", None)).is_err());
    }

    #[test]
    fn archive_accepts_a_different_bucket_name_on_every_endpoint_form() {
        let endpoints = [
            None,
            Some("https://s3.amazonaws.com"),
            Some("https://s3.us-west-1.amazonaws.com"),
            Some("http://127.0.0.1:9000"),
        ];
        for archive in endpoints {
            for blocks in endpoints {
                assert_eq!(
                    check_s3(("node-read-audit", archive), ("node-data", blocks)),
                    Ok(()),
                    "{archive:?} {blocks:?}"
                );
            }
        }
    }

    #[derive(Clone, Default)]
    struct MockS3ArchiveState {
        objects: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
        head_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        get_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        omit_head_checksum: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    async fn mock_archive_head(
        axum::extract::State(state): axum::extract::State<MockS3ArchiveState>,
        axum::extract::Path(rest): axum::extract::Path<String>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse as _;
        state
            .head_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let Some((_bucket, key)) = rest.split_once('/') else {
            return axum::http::StatusCode::BAD_REQUEST.into_response();
        };
        let guard = state.objects.lock().unwrap();
        let Some(bytes) = guard.get(key) else {
            return axum::http::StatusCode::NOT_FOUND.into_response();
        };
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_LENGTH,
            bytes.len().to_string().parse().unwrap(),
        );
        if !state
            .omit_head_checksum
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let b64 = base64::encode_config(Sha256::digest(bytes), base64::STANDARD);
            headers.insert("x-amz-checksum-sha256", b64.parse().unwrap());
        }
        (axum::http::StatusCode::OK, headers).into_response()
    }

    async fn mock_archive_get(
        axum::extract::State(state): axum::extract::State<MockS3ArchiveState>,
        axum::extract::Path(rest): axum::extract::Path<String>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse as _;
        state
            .get_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let Some((_bucket, key)) = rest.split_once('/') else {
            return axum::http::StatusCode::BAD_REQUEST.into_response();
        };
        let guard = state.objects.lock().unwrap();
        let Some(bytes) = guard.get(key) else {
            return (
                axum::http::StatusCode::NOT_FOUND,
                [("content-type", "application/xml")],
                "<Error><Code>NoSuchKey</Code></Error>",
            )
                .into_response();
        };
        (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_LENGTH, bytes.len().to_string())],
            bytes.clone(),
        )
            .into_response()
    }

    async fn mock_archive_put(
        axum::extract::State(state): axum::extract::State<MockS3ArchiveState>,
        axum::extract::Path(rest): axum::extract::Path<String>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> axum::response::Response {
        use axum::response::IntoResponse as _;
        let Some((_bucket, key)) = rest.split_once('/') else {
            return axum::http::StatusCode::BAD_REQUEST.into_response();
        };
        let if_none_match = headers
            .get("if-none-match")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let checksum = headers
            .get("x-amz-checksum-sha256")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let expected_b64 = base64::encode_config(Sha256::digest(&body), base64::STANDARD);
        if checksum.as_deref() != Some(expected_b64.as_str()) {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                [("content-type", "application/xml")],
                "<Error><Code>BadDigest</Code></Error>",
            )
                .into_response();
        }
        let mut guard = state.objects.lock().unwrap();
        if if_none_match.as_deref() == Some("*") && guard.contains_key(key) {
            return (
                axum::http::StatusCode::PRECONDITION_FAILED,
                [("content-type", "application/xml")],
                r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>PreconditionFailed</Code><Message>Precondition failed</Message></Error>"#,
            )
                .into_response();
        }
        guard.insert(key.to_owned(), body.to_vec());
        (axum::http::StatusCode::OK, [("etag", "\"ok\"")]).into_response()
    }

    #[tokio::test]
    async fn s3_put_file_streaming_and_412_verified_via_head_without_get_object() {
        let state = MockS3ArchiveState::default();
        let app = axum::Router::new()
            .route(
                "/*rest",
                axum::routing::head(mock_archive_head)
                    .get(mock_archive_get)
                    .put(mock_archive_put),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = S3ReadAuditArchiveConfig {
            bucket: "archive-test-bucket".into(),
            endpoint: Some(format!("http://{addr}").parse().unwrap()),
            region: Some("us-east-1".into()),
            access_key_id: Some("AKIAEXAMPLE".into()),
            secret_access_key: Some("secret-example".into()),
        };
        let store = S3ReadAuditArchiveStore::new(&cfg).await;

        let mut tmp = NamedTempFile::new().unwrap();
        let payload = vec![0x5Au8; 128 * 1024];
        std::io::Write::write_all(&mut tmp, &payload).unwrap();
        let (b64, hex_sha) = digest_pair(&payload);
        let key = "read-audit/v1/partitions/read_audit_event_w2026w40/part-0001.jsonl.gz.tce1";

        // 1. Streaming put_file succeeds.
        store
            .put_file(
                key,
                tmp.path(),
                "application/octet-stream",
                &b64,
                &hex_sha,
                payload.len() as u64,
            )
            .await
            .unwrap();
        assert_eq!(state.get_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 2. Duplicate put_file receives 412 PreconditionFailed and verifies ONLY via HeadObject (get_calls == 0).
        store
            .put_file(
                key,
                tmp.path(),
                "application/octet-stream",
                &b64,
                &hex_sha,
                payload.len() as u64,
            )
            .await
            .unwrap();
        assert_eq!(
            state.head_calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            state.get_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "412 verification must use HeadObject checksum without GetObject when HEAD returns checksum"
        );

        // 3. Divergent 412 returns Conflict without downloading via GetObject.
        let mut other = NamedTempFile::new().unwrap();
        let diff = vec![0x11u8; payload.len()];
        std::io::Write::write_all(&mut other, &diff).unwrap();
        let (diff_b64, diff_hex) = digest_pair(&diff);
        let err = store
            .put_file(
                key,
                other.path(),
                "application/octet-stream",
                &diff_b64,
                &diff_hex,
                diff.len() as u64,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ArchiveStoreError::Conflict(_)), "{err:?}");
        assert_eq!(state.get_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 4. When HEAD omits x-amz-checksum-sha256, verify_object streams GetObject chunk-by-chunk.
        state
            .omit_head_checksum
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let verified = store
            .verify_object(key, payload.len() as u64, &hex_sha)
            .await
            .unwrap();
        assert_eq!(verified.size_bytes, payload.len() as u64);
        assert_eq!(verified.sha256_hex, hex_sha);
        assert_eq!(state.get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        server.abort();
    }
}
