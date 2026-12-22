//! Durable off-CVM backup and verification for `deletions.jsonl`.
//!
//! Snapshots are AEAD-encrypted (`XChaCha20Poly1305`) before leaving the node,
//! written to unique timestamped immutable object keys, and paired with
//! HMAC-SHA256 authenticated manifests containing counts, timestamps, and
//! digests only (never DIDs, key paths, or operation ids).

use std::{
    io::{Error as IoError, ErrorKind, Write as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
};

use aws_sdk_s3::{
    config::{Credentials, Region},
    error::ProvideErrorMetadata,
    primitives::ByteStream,
    types::ChecksumAlgorithm,
    Client,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rocket::http::hyper::Uri;
use serde::{Deserialize, Serialize};
use serde_with::{serde_as, DisplayFromStr};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use tinycloud_core::encryption_network::deletion_ledger::{
    summarize_bytes, validate_path, DeletionLedger, DeletionLedgerError,
    DeletionLedgerSnapshotStats,
};
use zeroize::{Zeroize, Zeroizing};

use super::purge_ledger::{same_s3_bucket, DataStoreLocation};

pub const DEFAULT_PREFIX: &str = "_deletion-ledger-backup/";
pub const MANIFEST_VERSION: u32 = 1;
pub const BACKUP_LOG_TARGET: &str = "tinycloud::deletion_ledger_backup";

const SNAPSHOT_MAGIC: &[u8; 4] = b"TDLB";
const SNAPSHOT_FORMAT_VERSION: u8 = 1;
const SNAPSHOT_NONCE_LEN: usize = 24;
const SNAPSHOT_TAG_LEN: usize = 16;
const HKDF_SALT: &[u8] = b"tinycloud/deletion-ledger-backup/v1";
const HKDF_ENC_INFO: &[u8] = b"snapshot-aead-xchacha20poly1305/v1";
const HKDF_MAC_INFO: &[u8] = b"manifest-hmac-sha256/v1";
const KEY_FP_DOMAIN: &[u8] = b"tinycloud/deletion-ledger-backup/key-fp/v1";
const SNAPSHOT_AAD_DOMAIN: &[u8] = b"tinycloud/deletion-ledger-backup/snapshot/v1";
const MANIFEST_MAC_DOMAIN: &[u8] = b"tinycloud/deletion-ledger-backup/manifest/v1";
const DEDUP_MAX_AGE: Duration = Duration::hours(24);
pub const PERIODIC_REFRESH_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);

type ManifestHmac = Hmac<Sha256>;

/// 32-byte key protecting off-CVM `deletions.jsonl` backups (snapshot AEAD +
/// manifest HMAC). Accepts 64-char hex, standard base64, or base64url (unpadded).
/// Never serialized and always redacted in `Debug`.
#[derive(Deserialize, Clone, Hash, PartialEq, Eq)]
#[serde(transparent)]
pub struct BackupEncryptionKey(String);

impl BackupEncryptionKey {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn decode(&self) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let trimmed = self.0.trim();
        let mut decoded = if trimmed.len() == 64 {
            hex::decode(trimmed).map_err(|_| {
                "encryption_network.deletion_ledger_backup.encryption_key must be a valid 32-byte hex or base64 key"
            })?
        } else {
            base64::decode_config(trimmed, base64::STANDARD)
                .or_else(|_| base64::decode_config(trimmed, base64::URL_SAFE_NO_PAD))
                .or_else(|_| base64::decode_config(trimmed, base64::STANDARD_NO_PAD))
                .map_err(|_| {
                    "encryption_network.deletion_ledger_backup.encryption_key must be a valid 32-byte hex or base64 key"
                })?
        };
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err(
                "encryption_network.deletion_ledger_backup.encryption_key must decode to exactly 32 bytes",
            );
        }
        if decoded.iter().all(|byte| *byte == 0) {
            decoded.zeroize();
            return Err(
                "encryption_network.deletion_ledger_backup.encryption_key must not be all zeros",
            );
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(key)
    }
}

impl std::fmt::Debug for BackupEncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupEncryptionKey(<redacted>)")
    }
}

impl Drop for BackupEncryptionKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone)]
struct BackupCipher {
    enc_key: Zeroizing<[u8; 32]>,
    mac_key: Zeroizing<[u8; 32]>,
    key_fingerprint: String,
}

impl std::fmt::Debug for BackupCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupCipher")
            .field("key_fingerprint", &self.key_fingerprint)
            .finish_non_exhaustive()
    }
}

impl BackupCipher {
    fn from_key(key: &BackupEncryptionKey) -> Result<Self, BackupError> {
        let master = key
            .decode()
            .map_err(|_| BackupError::Config("invalid deletion ledger backup encryption_key"))?;
        let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), master.as_slice());
        let mut enc_key = Zeroizing::new([0u8; 32]);
        let mut mac_key = Zeroizing::new([0u8; 32]);
        hkdf.expand(HKDF_ENC_INFO, enc_key.as_mut())
            .map_err(|_| BackupError::Config("failed to derive backup encryption subkey"))?;
        hkdf.expand(HKDF_MAC_INFO, mac_key.as_mut())
            .map_err(|_| BackupError::Config("failed to derive backup authentication subkey"))?;
        let mut fp_hasher = Sha256::new();
        fp_hasher.update(KEY_FP_DOMAIN);
        fp_hasher.update(master.as_slice());
        let fp_digest = fp_hasher.finalize();
        let key_fingerprint = hex::encode(&fp_digest[..8]);
        Ok(Self {
            enc_key,
            mac_key,
            key_fingerprint,
        })
    }

    fn key_fingerprint(&self) -> &str {
        &self.key_fingerprint
    }

    fn encrypt_snapshot(
        &self,
        plaintext: &[u8],
        snapshot_key: &str,
        version: u32,
        plaintext_sha256: &str,
        nonce: &[u8; SNAPSHOT_NONCE_LEN],
    ) -> Result<Vec<u8>, BackupError> {
        let aad = snapshot_aad(snapshot_key, version, plaintext_sha256);
        let cipher = XChaCha20Poly1305::new(self.enc_key.as_ref().into());
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| BackupError::Integrity("snapshot encryption failed"))?;
        let mut out =
            Vec::with_capacity(SNAPSHOT_MAGIC.len() + 1 + SNAPSHOT_NONCE_LEN + ciphertext.len());
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.push(SNAPSHOT_FORMAT_VERSION);
        out.extend_from_slice(nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decrypt_snapshot(
        &self,
        sealed: &[u8],
        snapshot_key: &str,
        version: u32,
        plaintext_sha256: &str,
    ) -> Result<Vec<u8>, BackupError> {
        let header_len = SNAPSHOT_MAGIC.len() + 1 + SNAPSHOT_NONCE_LEN;
        if sealed.len() < header_len + SNAPSHOT_TAG_LEN {
            return Err(BackupError::Integrity("encrypted snapshot is truncated"));
        }
        if &sealed[..SNAPSHOT_MAGIC.len()] != SNAPSHOT_MAGIC {
            return Err(BackupError::Integrity("invalid encrypted snapshot header"));
        }
        if sealed[SNAPSHOT_MAGIC.len()] != SNAPSHOT_FORMAT_VERSION {
            return Err(BackupError::Integrity(
                "unsupported encrypted snapshot format version",
            ));
        }
        let nonce_start = SNAPSHOT_MAGIC.len() + 1;
        let mut nonce = [0u8; SNAPSHOT_NONCE_LEN];
        nonce.copy_from_slice(&sealed[nonce_start..header_len]);
        let ciphertext = &sealed[header_len..];
        let aad = snapshot_aad(snapshot_key, version, plaintext_sha256);
        let cipher = XChaCha20Poly1305::new(self.enc_key.as_ref().into());
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| BackupError::Integrity("snapshot decryption or authentication failed"))
    }

    fn sign_manifest(
        &self,
        manifest: &DeletionLedgerBackupManifest,
    ) -> Result<String, BackupError> {
        let mut mac = <ManifestHmac as Mac>::new_from_slice(self.mac_key.as_ref())
            .map_err(|_| BackupError::Config("invalid backup authentication subkey"))?;
        mac.update(&manifest_mac_input(manifest));
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn verify_manifest(
        &self,
        manifest: &DeletionLedgerBackupManifest,
        expected_manifest_key: &str,
    ) -> Result<(), BackupError> {
        if manifest.hmac_sha256.len() != 64
            || !manifest
                .hmac_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(BackupError::Integrity("invalid backup manifest MAC format"));
        }
        let tag = hex::decode(&manifest.hmac_sha256)
            .map_err(|_| BackupError::Integrity("invalid backup manifest MAC encoding"))?;
        let mut mac = <ManifestHmac as Mac>::new_from_slice(self.mac_key.as_ref())
            .map_err(|_| BackupError::Config("invalid backup authentication subkey"))?;
        mac.update(&manifest_mac_input(manifest));
        mac.verify_slice(&tag)
            .map_err(|_| BackupError::Integrity("backup manifest authentication failed"))?;
        if manifest.version != MANIFEST_VERSION {
            return Err(BackupError::Integrity(
                "unsupported backup manifest version",
            ));
        }
        if manifest.manifest_key != expected_manifest_key {
            return Err(BackupError::Integrity(
                "backup manifest key does not match fetched object",
            ));
        }
        Ok(())
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("len-prefixed field fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn snapshot_aad(snapshot_key: &str, version: u32, plaintext_sha256: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        SNAPSHOT_AAD_DOMAIN.len() + snapshot_key.len() + plaintext_sha256.len() + 16,
    );
    push_len_prefixed(&mut aad, SNAPSHOT_AAD_DOMAIN);
    push_len_prefixed(&mut aad, snapshot_key.as_bytes());
    aad.extend_from_slice(&version.to_be_bytes());
    push_len_prefixed(&mut aad, plaintext_sha256.as_bytes());
    aad
}

fn manifest_mac_input(manifest: &DeletionLedgerBackupManifest) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    push_len_prefixed(&mut buf, MANIFEST_MAC_DOMAIN);
    buf.extend_from_slice(&manifest.version.to_be_bytes());
    push_len_prefixed(&mut buf, manifest.manifest_key.as_bytes());
    push_len_prefixed(&mut buf, manifest.snapshot_key.as_bytes());
    push_len_prefixed(&mut buf, manifest.sha256.as_bytes());
    push_len_prefixed(&mut buf, manifest.ciphertext_sha256.as_bytes());
    buf.extend_from_slice(&manifest.bytes.to_be_bytes());
    buf.extend_from_slice(&manifest.ciphertext_bytes.to_be_bytes());
    buf.extend_from_slice(&(manifest.lines as u64).to_be_bytes());
    buf.extend_from_slice(&(manifest.operations as u64).to_be_bytes());
    buf.extend_from_slice(&(manifest.key_entries as u64).to_be_bytes());
    buf.extend_from_slice(&(manifest.committed as u64).to_be_bytes());
    buf.extend_from_slice(&(manifest.aborted as u64).to_be_bytes());
    match &manifest.newest_deleted_at {
        Some(value) => {
            buf.push(1);
            push_len_prefixed(&mut buf, value.as_bytes());
        }
        None => buf.push(0),
    }
    buf.push(u8::from(manifest.torn_tail));
    push_len_prefixed(&mut buf, manifest.reason.as_str().as_bytes());
    push_len_prefixed(&mut buf, manifest.recorded_at.as_bytes());
    buf
}

/// `[encryption_network.deletion_ledger_backup]`: off-CVM backup target for
/// `deletions.jsonl` (`Local` for single-host/tests; `S3` for production).
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum DeletionLedgerBackupConfig {
    Local {
        path: PathBuf,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default, skip_serializing)]
        encryption_key: Option<BackupEncryptionKey>,
    },
    S3(S3DeletionLedgerBackupConfig),
}

/// Dedicated S3 bucket (or prefix) for encrypted `deletions.jsonl` backups.
/// Credentials are optional: when both are set they authenticate only this
/// client; when neither is set the default AWS credential chain is used.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Hash, PartialEq, Eq)]
pub struct S3DeletionLedgerBackupConfig {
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
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing)]
    pub encryption_key: Option<BackupEncryptionKey>,
}

impl std::fmt::Debug for S3DeletionLedgerBackupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3DeletionLedgerBackupConfig")
            .field("bucket", &self.bucket)
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "<redacted>"),
            )
            .field("prefix", &self.prefix)
            .field(
                "encryption_key",
                &self.encryption_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Validates and normalizes an object-key prefix, ensuring a single trailing `/`.
pub fn normalize_prefix(raw: Option<&str>) -> Result<String, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_PREFIX.to_string());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("encryption_network.deletion_ledger_backup.prefix must not be empty".into());
    }
    if trimmed.len() > 512 || trimmed.starts_with('/') {
        return Err(
            "encryption_network.deletion_ledger_backup.prefix must be a relative key prefix <= 512 bytes"
                .into(),
        );
    }
    let normalized = if trimmed.ends_with('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}/")
    };
    let body = &normalized[..normalized.len() - 1];
    if body.is_empty()
        || body.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                || !part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
        })
    {
        return Err(
            "encryption_network.deletion_ledger_backup.prefix has an invalid segment".into(),
        );
    }
    Ok(normalized)
}

fn validate_key(prefix: &str, key: &str) -> Result<(), BackupError> {
    let Some(suffix) = key.strip_prefix(prefix) else {
        return Err(BackupError::Integrity("invalid backup key prefix"));
    };
    if key.len() > 1024
        || suffix.is_empty()
        || suffix.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                || !part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
        })
    {
        return Err(BackupError::Integrity("invalid backup key"));
    }
    Ok(())
}

fn check_non_overlapping_dir(
    backup: &Path,
    other: &Path,
    message: &'static str,
) -> Result<(), String> {
    let backup = abs_path(backup)?;
    let other = abs_path(other)?;
    if backup.starts_with(&other) || other.starts_with(&backup) {
        return Err(message.into());
    }
    Ok(())
}

impl DeletionLedgerBackupConfig {
    fn encryption_key(&self) -> Option<&BackupEncryptionKey> {
        match self {
            Self::Local { encryption_key, .. } => encryption_key.as_ref(),
            Self::S3(s3) => s3.encryption_key.as_ref(),
        }
    }

    /// Static syntax validation safe before `storage.resolve()`.
    pub fn validate_syntax(&self) -> Result<(), String> {
        let key = self.encryption_key().ok_or_else(|| {
            "encryption_network.deletion_ledger_backup.encryption_key is required".to_string()
        })?;
        key.decode()?;
        match self {
            Self::Local { path, prefix, .. } => {
                if path.as_os_str().is_empty() {
                    return Err(
                        "encryption_network.deletion_ledger_backup.path must not be empty".into(),
                    );
                }
                normalize_prefix(prefix.as_deref())?;
                Ok(())
            }
            Self::S3(s3) => {
                if s3.bucket.trim().is_empty() {
                    return Err(
                        "encryption_network.deletion_ledger_backup.bucket must not be empty".into(),
                    );
                }
                match (&s3.access_key_id, &s3.secret_access_key) {
                    (Some(id), Some(secret)) => {
                        if id.trim().is_empty() || secret.trim().is_empty() {
                            return Err(
                                "encryption_network.deletion_ledger_backup: access_key_id and secret_access_key must not be empty"
                                    .into(),
                            );
                        }
                    }
                    (None, None) => {}
                    _ => {
                        return Err(
                            "encryption_network.deletion_ledger_backup: set both access_key_id and secret_access_key, or neither"
                                .into(),
                        );
                    }
                }
                normalize_prefix(s3.prefix.as_deref())?;
                Ok(())
            }
        }
    }

    /// Refuses storage overlapping the block store, the purge ledger store, or
    /// the live `deletion_ledger_path`.
    /// S3 stores are compared by bucket name, whatever the endpoints.
    pub fn validate_separate_from(
        &self,
        data: &DataStoreLocation<'_>,
        ledger_path: Option<&Path>,
        purge_ledger: Option<&DataStoreLocation<'_>>,
    ) -> Result<(), String> {
        self.validate_syntax()?;
        match (self, data) {
            (Self::S3(backup), DataStoreLocation::S3 { bucket, .. })
                if same_s3_bucket(&backup.bucket, bucket) =>
            {
                return Err(
                    "encryption_network.deletion_ledger_backup.bucket must not be the block storage bucket"
                        .into(),
                );
            }
            (Self::Local { path, .. }, DataStoreLocation::Local(blocks)) => {
                check_non_overlapping_dir(
                    path,
                    blocks,
                    "encryption_network.deletion_ledger_backup.path must not overlap the block storage path",
                )?;
            }
            _ => {}
        }
        if let Some(purge) = purge_ledger {
            match (self, purge) {
                (Self::S3(backup), DataStoreLocation::S3 { bucket, .. })
                    if same_s3_bucket(&backup.bucket, bucket) =>
                {
                    return Err(
                        "encryption_network.deletion_ledger_backup.bucket must not be the purge ledger bucket"
                            .into(),
                    );
                }
                (Self::Local { path, .. }, DataStoreLocation::Local(purge_path)) => {
                    check_non_overlapping_dir(
                        path,
                        purge_path,
                        "encryption_network.deletion_ledger_backup.path must not overlap the purge ledger path",
                    )?;
                }
                _ => {}
            }
        }
        if let Self::Local { path, .. } = self {
            let backup = abs_path(path)?;
            check_not_ledger_path(&backup, ledger_path)?;
        }
        Ok(())
    }

    pub async fn open(&self) -> Result<DeletionLedgerBackup, BackupError> {
        self.validate_syntax()
            .map_err(|_| BackupError::Config("invalid deletion ledger backup configuration"))?;
        let key = self
            .encryption_key()
            .ok_or(BackupError::Config("missing backup encryption_key"))?;
        let cipher = BackupCipher::from_key(key)?;
        let backend = match self {
            Self::Local { path, prefix, .. } => {
                let prefix = normalize_prefix(prefix.as_deref())
                    .map_err(|_| BackupError::Config("invalid deletion ledger backup prefix"))?;
                DeletionLedgerBackupBackend::Local(LocalDeletionLedgerBackup::new(
                    path.clone(),
                    prefix,
                )?)
            }
            Self::S3(cfg) => {
                let prefix = normalize_prefix(cfg.prefix.as_deref())
                    .map_err(|_| BackupError::Config("invalid deletion ledger backup prefix"))?;
                DeletionLedgerBackupBackend::S3(S3DeletionLedgerBackup::new(cfg, prefix).await)
            }
        };
        Ok(DeletionLedgerBackup { backend, cipher })
    }
}

fn abs_path(path: &Path) -> Result<PathBuf, String> {
    std::path::absolute(path)
        .map_err(|error| format!("encryption_network.deletion_ledger_backup: {error}"))
}

fn check_not_ledger_path(backup: &Path, ledger_path: Option<&Path>) -> Result<(), String> {
    let Some(ledger_path) = ledger_path else {
        return Ok(());
    };
    let ledger = abs_path(ledger_path)?;
    if backup == ledger
        || ledger.starts_with(backup)
        || backup.starts_with(&ledger)
        || ledger.parent() == Some(backup)
    {
        return Err(
            "encryption_network.deletion_ledger_backup.path must not share or contain the live deletion_ledger_path directory"
                .into(),
        );
    }
    Ok(())
}

/// Fixed trigger label recorded in each backup manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupReason {
    Startup,
    Delete,
    Prune,
    Periodic,
    Manual,
}

impl BackupReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Delete => "delete",
            Self::Prune => "prune",
            Self::Periodic => "periodic",
            Self::Manual => "manual",
        }
    }

    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Startup, _) | (_, Self::Startup) => Self::Startup,
            (Self::Manual, _) | (_, Self::Manual) => Self::Manual,
            (Self::Periodic, _) | (_, Self::Periodic) => Self::Periodic,
            (Self::Prune, _) | (_, Self::Prune) => Self::Prune,
            (Self::Delete, Self::Delete) => Self::Delete,
        }
    }
}

/// Authenticated manifest written for each encrypted backup. Counts,
/// timestamps, digests, and HMAC only: zero DIDs, key paths, or operation ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeletionLedgerBackupManifest {
    pub version: u32,
    pub manifest_key: String,
    pub snapshot_key: String,
    pub sha256: String,
    pub ciphertext_sha256: String,
    pub bytes: u64,
    pub ciphertext_bytes: u64,
    pub lines: usize,
    pub operations: usize,
    pub key_entries: usize,
    pub committed: usize,
    pub aborted: usize,
    pub newest_deleted_at: Option<String>,
    pub torn_tail: bool,
    pub reason: BackupReason,
    pub recorded_at: String,
    pub hmac_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionLedgerBackupReceipt {
    pub manifest_key: String,
    pub snapshot_key: String,
    pub sha256: String,
    pub ciphertext_sha256: String,
    pub bytes: u64,
    pub ciphertext_bytes: u64,
    pub lines: usize,
    pub operations: usize,
    pub key_entries: usize,
    pub committed: usize,
    pub aborted: usize,
    pub newest_deleted_at: Option<String>,
    pub torn_tail: bool,
    pub reason: BackupReason,
    pub recorded_at: String,
    pub key_fingerprint: String,
    pub deduplicated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionLedgerBackupVerification {
    pub manifest_key: String,
    pub snapshot_key: String,
    pub sha256: String,
    pub ciphertext_sha256: String,
    pub bytes: u64,
    pub ciphertext_bytes: u64,
    pub lines: usize,
    pub operations: usize,
    pub key_entries: usize,
    pub committed: usize,
    pub aborted: usize,
    pub newest_deleted_at: Option<String>,
    pub torn_tail: bool,
    pub reason: BackupReason,
    pub recorded_at: String,
    pub key_fingerprint: String,
    pub verified: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("deletion ledger backup I/O error: {0}")]
    Io(#[from] IoError),
    #[error("deletion ledger error: {0}")]
    Ledger(#[from] DeletionLedgerError),
    #[error("deletion ledger backup integrity check failed: {0}")]
    Integrity(&'static str),
    #[error("deletion ledger backup missing: {0}")]
    Missing(&'static str),
    #[error("deletion ledger backup configuration error: {0}")]
    Config(&'static str),
    #[error("deletion ledger backup manifest decode error: {0}")]
    Decode(#[from] serde_json::Error),
}

impl BackupError {
    /// Fixed low-cardinality kind string safe for structured logs.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::Ledger(_) => "ledger",
            Self::Integrity(_) => "integrity",
            Self::Missing(_) => "missing",
            Self::Config(_) => "config",
            Self::Decode(_) => "decode",
        }
    }
}

pub fn log_backup_succeeded(reason: BackupReason, receipt: &DeletionLedgerBackupReceipt) {
    ::tracing::info!(
        target: BACKUP_LOG_TARGET,
        event = "deletion_ledger_backup_succeeded",
        backup_reason = reason.as_str(),
        deduplicated = receipt.deduplicated,
        sha256 = %receipt.sha256,
        bytes = receipt.bytes,
        lines = receipt.lines,
        operations = receipt.operations,
        key_entries = receipt.key_entries,
        committed = receipt.committed,
        aborted = receipt.aborted,
        "deletion ledger backup completed"
    );
}

pub fn log_backup_failed(reason: BackupReason, error: &BackupError) {
    ::tracing::error!(
        target: BACKUP_LOG_TARGET,
        event = "deletion_ledger_backup_failed",
        backup_reason = reason.as_str(),
        backup_error_kind = error.kind(),
        "deletion ledger backup failed"
    );
}

#[rocket::async_trait]
pub trait DeletionLedgerBackupStore: Send + Sync {
    fn prefix(&self) -> &str;
    async fn put_immutable(&self, key: &str, body: &[u8]) -> Result<(), BackupError>;
    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, BackupError>;
    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, BackupError>;
}

#[derive(Debug, Clone)]
pub struct LocalDeletionLedgerBackup {
    root: PathBuf,
    prefix: String,
}

impl LocalDeletionLedgerBackup {
    pub fn new(root: PathBuf, prefix: String) -> Result<Self, IoError> {
        std::fs::create_dir_all(&root)?;
        Ok(Self { root, prefix })
    }
}

fn checked_parent(
    root: &Path,
    prefix: &str,
    key: &str,
    create: bool,
) -> Result<PathBuf, BackupError> {
    validate_key(prefix, key)?;
    let mut current = root.to_owned();
    let parts: Vec<_> = key.split('/').collect();
    for part in &parts[..parts.len() - 1] {
        current.push(part);
        if create {
            match std::fs::create_dir(&current) {
                Ok(()) => {
                    std::fs::File::open(current.parent().unwrap())?.sync_all()?;
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        let metadata = std::fs::symlink_metadata(&current)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(BackupError::Integrity("invalid backup directory"));
        }
    }
    Ok(current)
}

#[rocket::async_trait]
impl DeletionLedgerBackupStore for LocalDeletionLedgerBackup {
    fn prefix(&self) -> &str {
        &self.prefix
    }

    async fn put_immutable(&self, key: &str, body: &[u8]) -> Result<(), BackupError> {
        validate_key(&self.prefix, key)?;
        let root = self.root.clone();
        let prefix = self.prefix.clone();
        let key = key.to_owned();
        let body = body.to_vec();
        tokio::task::spawn_blocking(move || {
            let parent = checked_parent(&root, &prefix, &key, true)?;
            let destination = root.join(&key);
            let mut temporary = NamedTempFile::new_in(&parent)?;
            temporary.write_all(&body)?;
            temporary.as_file().sync_all()?;
            match temporary.persist_noclobber(&destination) {
                Ok(_) => {}
                Err(error) if error.error.kind() == ErrorKind::AlreadyExists => {
                    let metadata = std::fs::symlink_metadata(&destination)?;
                    if !metadata.is_file() || metadata.file_type().is_symlink() {
                        return Err(BackupError::Integrity("invalid existing backup object"));
                    }
                    if std::fs::read(&destination)? != body {
                        return Err(BackupError::Integrity(
                            "existing backup object does not match snapshot",
                        ));
                    }
                }
                Err(error) => return Err(error.error.into()),
            }
            std::fs::File::open(parent)?.sync_all()?;
            Ok(())
        })
        .await
        .map_err(|error| IoError::other(error.to_string()))?
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, BackupError> {
        validate_key(&self.prefix, key)?;
        let root = self.root.clone();
        let prefix = self.prefix.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || {
            match checked_parent(&root, &prefix, &key, false) {
                Ok(_) => {}
                Err(BackupError::Io(error)) if error.kind() == ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            }
            let path = root.join(&key);
            match std::fs::symlink_metadata(&path) {
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
                Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
                    Err(BackupError::Integrity("invalid backup object"))
                }
                Ok(_) => Ok(Some(std::fs::read(path)?)),
            }
        })
        .await
        .map_err(|error| IoError::other(error.to_string()))?
    }

    async fn list_keys(&self, list_prefix: &str) -> Result<Vec<String>, BackupError> {
        let root = self.root.clone();
        let store_prefix = self.prefix.clone();
        let list_prefix = list_prefix.to_owned();
        tokio::task::spawn_blocking(move || {
            let start = root.join(list_prefix.trim_end_matches('/'));
            let mut pending = vec![start.clone()];
            let mut entries = Vec::new();
            while let Some(directory) = pending.pop() {
                let metadata = match std::fs::symlink_metadata(&directory) {
                    Err(error) if error.kind() == ErrorKind::NotFound && directory == start => {
                        return Ok(entries);
                    }
                    other => other?,
                };
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(BackupError::Integrity("invalid backup directory"));
                }
                for object in std::fs::read_dir(directory)? {
                    let object = object?;
                    if object.file_name().to_string_lossy().starts_with(".tmp") {
                        continue;
                    }
                    let path = object.path();
                    let key = path
                        .strip_prefix(&root)
                        .map_err(|error| IoError::other(error.to_string()))?
                        .to_str()
                        .ok_or_else(|| BackupError::Integrity("non-UTF8 backup key"))?
                        .to_owned();
                    let kind = object.file_type()?;
                    if kind.is_dir() {
                        pending.push(path);
                    } else if kind.is_file() {
                        validate_key(&store_prefix, &key)?;
                        if key.starts_with(&list_prefix) {
                            entries.push(key);
                        }
                    } else {
                        return Err(BackupError::Integrity("invalid backup entry"));
                    }
                }
            }
            entries.sort();
            Ok(entries)
        })
        .await
        .map_err(|error| IoError::other(error.to_string()))?
    }
}

#[derive(Debug, Clone)]
pub struct S3DeletionLedgerBackup {
    client: Client,
    bucket: String,
    prefix: String,
}

impl S3DeletionLedgerBackup {
    pub async fn new(config: &S3DeletionLedgerBackupConfig, prefix: String) -> Self {
        let mut builder = match (
            &config.region,
            &config.access_key_id,
            &config.secret_access_key,
        ) {
            (Some(region), Some(id), Some(secret)) => aws_sdk_s3::config::Builder::new()
                .behavior_version(super::s3::behavior_version())
                .http_client(super::s3::http_client())
                .region(Region::new(region.clone()))
                .credentials_provider(Credentials::new(
                    id,
                    secret,
                    None,
                    None,
                    "tinycloud-deletion-ledger-backup",
                )),
            _ => {
                let general = super::s3::aws_config().await;
                let mut builder = aws_sdk_s3::config::Builder::from(&general);
                if let Some(region) = &config.region {
                    builder = builder.region(Region::new(region.clone()));
                }
                if let (Some(id), Some(secret)) = (&config.access_key_id, &config.secret_access_key)
                {
                    builder = builder.credentials_provider(Credentials::new(
                        id,
                        secret,
                        None,
                        None,
                        "tinycloud-deletion-ledger-backup",
                    ));
                }
                builder
            }
        };
        if let Some(endpoint) = &config.endpoint {
            builder = builder
                .endpoint_url(endpoint.to_string())
                .force_path_style(true);
        }
        Self {
            client: Client::from_conf(builder.build()),
            bucket: config.bucket.clone(),
            prefix,
        }
    }
}

#[rocket::async_trait]
impl DeletionLedgerBackupStore for S3DeletionLedgerBackup {
    fn prefix(&self) -> &str {
        &self.prefix
    }

    async fn put_immutable(&self, key: &str, body: &[u8]) -> Result<(), BackupError> {
        validate_key(&self.prefix, key)?;
        match self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .if_none_match("*")
            .checksum_algorithm(ChecksumAlgorithm::Sha256)
            .body(ByteStream::from(body.to_vec()))
            .send()
            .await
        {
            Ok(_) => Ok(()),
            Err(error)
                if error.as_service_error().and_then(|e| e.code())
                    == Some("PreconditionFailed")
                    || error
                        .raw_response()
                        .is_some_and(|raw| raw.status().as_u16() == 412) =>
            {
                if self.get_object(key).await?.as_deref() == Some(body) {
                    Ok(())
                } else {
                    Err(BackupError::Integrity(
                        "existing backup object does not match snapshot",
                    ))
                }
            }
            Err(error) => Err(IoError::other(error).into()),
        }
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, BackupError> {
        validate_key(&self.prefix, key)?;
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(object) => Ok(Some(
                object
                    .body
                    .collect()
                    .await
                    .map_err(IoError::other)?
                    .into_bytes()
                    .to_vec(),
            )),
            Err(error)
                if error.as_service_error().is_some_and(|e| e.is_no_such_key())
                    || error
                        .raw_response()
                        .is_some_and(|raw| raw.status().as_u16() == 404) =>
            {
                Ok(None)
            }
            Err(error) => Err(IoError::other(error).into()),
        }
    }

    async fn list_keys(&self, list_prefix: &str) -> Result<Vec<String>, BackupError> {
        let mut pages = self
            .client
            .list_objects_v2()
            .bucket(&self.bucket)
            .prefix(list_prefix)
            .into_paginator()
            .send();
        let mut entries = Vec::new();
        while let Some(page) = pages.try_next().await.map_err(IoError::other)? {
            for item in page.contents() {
                let key = item
                    .key()
                    .ok_or(BackupError::Integrity("missing backup object key"))?;
                if key.ends_with('/') && item.size() == Some(0) {
                    continue;
                }
                validate_key(&self.prefix, key)?;
                entries.push(key.to_owned());
            }
        }
        entries.sort();
        Ok(entries)
    }
}

#[derive(Debug, Clone)]
enum DeletionLedgerBackupBackend {
    Local(LocalDeletionLedgerBackup),
    S3(S3DeletionLedgerBackup),
}

#[derive(Debug, Clone)]
pub struct DeletionLedgerBackup {
    backend: DeletionLedgerBackupBackend,
    cipher: BackupCipher,
}

#[rocket::async_trait]
impl DeletionLedgerBackupStore for DeletionLedgerBackup {
    fn prefix(&self) -> &str {
        match &self.backend {
            DeletionLedgerBackupBackend::Local(local) => local.prefix(),
            DeletionLedgerBackupBackend::S3(s3) => s3.prefix(),
        }
    }

    async fn put_immutable(&self, key: &str, body: &[u8]) -> Result<(), BackupError> {
        match &self.backend {
            DeletionLedgerBackupBackend::Local(local) => local.put_immutable(key, body).await,
            DeletionLedgerBackupBackend::S3(s3) => s3.put_immutable(key, body).await,
        }
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, BackupError> {
        match &self.backend {
            DeletionLedgerBackupBackend::Local(local) => local.get_object(key).await,
            DeletionLedgerBackupBackend::S3(s3) => s3.get_object(key).await,
        }
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, BackupError> {
        match &self.backend {
            DeletionLedgerBackupBackend::Local(local) => local.list_keys(prefix).await,
            DeletionLedgerBackupBackend::S3(s3) => s3.list_keys(prefix).await,
        }
    }
}

impl DeletionLedgerBackup {
    fn snapshots_prefix(&self) -> String {
        format!("{}snapshots/", self.prefix())
    }

    fn manifests_prefix(&self) -> String {
        format!("{}manifests/", self.prefix())
    }

    fn object_stamp(now: OffsetDateTime, sha256: &str, nonce: &[u8; SNAPSHOT_NONCE_LEN]) -> String {
        let short = &sha256[..16.min(sha256.len())];
        let nonce_short = hex::encode(&nonce[..8]);
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}.{:09}Z-{short}-{nonce_short}",
            now.year(),
            now.month() as u8,
            now.day(),
            now.hour(),
            now.minute(),
            now.second(),
            now.nanosecond(),
        )
    }

    fn snapshot_key_for(&self, stamp: &str) -> String {
        format!("{}snapshots/{stamp}.enc", self.prefix())
    }

    fn manifest_key_for(&self, stamp: &str) -> String {
        format!("{}manifests/{stamp}.json", self.prefix())
    }

    async fn upload_verified_snapshot(
        &self,
        bytes: &[u8],
        stats: &DeletionLedgerSnapshotStats,
        reason: BackupReason,
    ) -> Result<DeletionLedgerBackupReceipt, BackupError> {
        let now = OffsetDateTime::now_utc();
        let recorded_at = now
            .format(&Rfc3339)
            .map_err(|error| IoError::other(error.to_string()))?;
        let mut nonce = [0u8; SNAPSHOT_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let stamp = Self::object_stamp(now, &stats.sha256, &nonce);
        let snapshot_key = self.snapshot_key_for(&stamp);
        let manifest_key = self.manifest_key_for(&stamp);

        let sealed = self.cipher.encrypt_snapshot(
            bytes,
            &snapshot_key,
            MANIFEST_VERSION,
            &stats.sha256,
            &nonce,
        )?;
        let ciphertext_sha256 = hex::encode(Sha256::digest(&sealed));
        let ciphertext_bytes = sealed.len() as u64;

        self.put_immutable(&snapshot_key, &sealed).await?;
        let stored = self
            .get_object(&snapshot_key)
            .await?
            .ok_or(BackupError::Missing("uploaded snapshot unreadable"))?;
        if stored.len() != sealed.len() || stored != sealed {
            return Err(BackupError::Integrity(
                "uploaded snapshot read-back mismatch",
            ));
        }

        let mut manifest = DeletionLedgerBackupManifest {
            version: MANIFEST_VERSION,
            manifest_key: manifest_key.clone(),
            snapshot_key: snapshot_key.clone(),
            sha256: stats.sha256.clone(),
            ciphertext_sha256: ciphertext_sha256.clone(),
            bytes: stats.bytes,
            ciphertext_bytes,
            lines: stats.lines,
            operations: stats.operations,
            key_entries: stats.key_entries,
            committed: stats.committed,
            aborted: stats.aborted,
            newest_deleted_at: stats.newest_deleted_at.clone(),
            torn_tail: stats.torn_tail,
            reason,
            recorded_at: recorded_at.clone(),
            hmac_sha256: String::new(),
        };
        manifest.hmac_sha256 = self.cipher.sign_manifest(&manifest)?;
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        self.put_immutable(&manifest_key, &manifest_bytes).await?;

        Ok(DeletionLedgerBackupReceipt {
            manifest_key,
            snapshot_key,
            sha256: stats.sha256.clone(),
            ciphertext_sha256,
            bytes: stats.bytes,
            ciphertext_bytes,
            lines: stats.lines,
            operations: stats.operations,
            key_entries: stats.key_entries,
            committed: stats.committed,
            aborted: stats.aborted,
            newest_deleted_at: stats.newest_deleted_at.clone(),
            torn_tail: stats.torn_tail,
            reason,
            recorded_at,
            key_fingerprint: self.cipher.key_fingerprint().to_owned(),
            deduplicated: false,
        })
    }

    /// Snapshots `ledger`, encrypts it, and writes an authenticated backup + manifest.
    pub async fn backup_ledger(
        &self,
        ledger: &Arc<DeletionLedger>,
        reason: BackupReason,
    ) -> Result<DeletionLedgerBackupReceipt, BackupError> {
        let (bytes, stats) = ledger.snapshot_bytes_async().await?;
        self.upload_verified_snapshot(&bytes, &stats, reason).await
    }

    async fn load_latest_verified(
        &self,
    ) -> Result<(Vec<u8>, DeletionLedgerBackupVerification), BackupError> {
        let mut manifests = self.list_keys(&self.manifests_prefix()).await?;
        let manifest_key = manifests.pop().ok_or(BackupError::Missing(
            "no deletion ledger backup manifests found",
        ))?;
        let manifest_bytes = self
            .get_object(&manifest_key)
            .await?
            .ok_or(BackupError::Missing("backup manifest disappeared"))?;
        let manifest: DeletionLedgerBackupManifest = serde_json::from_slice(&manifest_bytes)?;
        self.cipher.verify_manifest(&manifest, &manifest_key)?;
        if !manifest.snapshot_key.starts_with(&self.snapshots_prefix()) {
            return Err(BackupError::Integrity(
                "backup manifest snapshot key is outside snapshots prefix",
            ));
        }
        validate_key(self.prefix(), &manifest.snapshot_key)?;

        let sealed = self
            .get_object(&manifest.snapshot_key)
            .await?
            .ok_or(BackupError::Missing(
                "referenced snapshot object is missing",
            ))?;
        if sealed.len() as u64 != manifest.ciphertext_bytes
            || hex::encode(Sha256::digest(&sealed)) != manifest.ciphertext_sha256
        {
            return Err(BackupError::Integrity(
                "encrypted snapshot digest or size does not match manifest",
            ));
        }
        let snapshot = self.cipher.decrypt_snapshot(
            &sealed,
            &manifest.snapshot_key,
            manifest.version,
            &manifest.sha256,
        )?;
        let stats = summarize_bytes(&snapshot)?;
        if stats.sha256 != manifest.sha256
            || stats.bytes != manifest.bytes
            || stats.lines != manifest.lines
            || stats.operations != manifest.operations
            || stats.key_entries != manifest.key_entries
            || stats.committed != manifest.committed
            || stats.aborted != manifest.aborted
            || stats.newest_deleted_at != manifest.newest_deleted_at
            || stats.torn_tail != manifest.torn_tail
        {
            return Err(BackupError::Integrity(
                "snapshot digest or counts do not match manifest",
            ));
        }
        let verification = DeletionLedgerBackupVerification {
            manifest_key,
            snapshot_key: manifest.snapshot_key,
            sha256: manifest.sha256,
            ciphertext_sha256: manifest.ciphertext_sha256,
            bytes: manifest.bytes,
            ciphertext_bytes: manifest.ciphertext_bytes,
            lines: manifest.lines,
            operations: manifest.operations,
            key_entries: manifest.key_entries,
            committed: manifest.committed,
            aborted: manifest.aborted,
            newest_deleted_at: manifest.newest_deleted_at,
            torn_tail: manifest.torn_tail,
            reason: manifest.reason,
            recorded_at: manifest.recorded_at,
            key_fingerprint: self.cipher.key_fingerprint().to_owned(),
            verified: true,
        };
        Ok((snapshot, verification))
    }

    /// Verifies the latest backup manifest and decrypts/verifies its snapshot.
    pub async fn verify_latest_backup(
        &self,
    ) -> Result<DeletionLedgerBackupVerification, BackupError> {
        let (_bytes, verification) = self.load_latest_verified().await?;
        Ok(verification)
    }

    /// Verifies and decrypts the latest backup, then atomically writes it to
    /// `dest` (`0600` on Unix). Refuses to overwrite an existing non-empty file
    /// unless `force`.
    pub async fn restore_latest_backup(
        &self,
        dest: &Path,
        force: bool,
    ) -> Result<DeletionLedgerBackupVerification, BackupError> {
        validate_path(dest).map_err(DeletionLedgerError::Path)?;
        let (bytes, verification) = self.load_latest_verified().await?;
        let dest = dest.to_path_buf();
        tokio::task::spawn_blocking(move || write_restored_file(&dest, &bytes, force))
            .await
            .map_err(|error| IoError::other(error.to_string()))??;
        Ok(verification)
    }
}

fn write_restored_file(dest: &Path, bytes: &[u8], force: bool) -> Result<(), BackupError> {
    match std::fs::symlink_metadata(dest) {
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
            return Err(BackupError::Integrity(
                "destination deletion ledger path is not a regular file",
            ));
        }
        Ok(metadata) if !force && metadata.len() > 0 => {
            return Err(BackupError::Integrity(
                "destination deletion ledger is non-empty (pass --force to overwrite)",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = dest
        .parent()
        .ok_or(BackupError::Config("restore path has no parent directory"))?;
    std::fs::create_dir_all(parent)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(dest).map_err(|error| error.error)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Debug, Clone)]
struct LastBackedUp {
    sha256: String,
    ciphertext_sha256: String,
    ciphertext_bytes: u64,
    manifest_key: String,
    snapshot_key: String,
    recorded_at: String,
    uploaded_at: OffsetDateTime,
}

#[derive(Debug, Default)]
struct PendingTrigger {
    running: bool,
    pending_reason: Option<BackupReason>,
}

/// Serializes off-CVM deletion-ledger backups, coalesces burst async triggers
/// into a single background worker, and deduplicates unchanged runtime digests
/// within the same day.
#[derive(Debug)]
pub struct DeletionLedgerBackupCoordinator {
    ledger: Arc<DeletionLedger>,
    store: Arc<DeletionLedgerBackup>,
    last: tokio::sync::Mutex<Option<LastBackedUp>>,
    pending: StdMutex<PendingTrigger>,
    idle: tokio::sync::Notify,
}

impl DeletionLedgerBackupCoordinator {
    pub fn new(ledger: Arc<DeletionLedger>, store: Arc<DeletionLedgerBackup>) -> Self {
        Self {
            ledger,
            store,
            last: tokio::sync::Mutex::new(None),
            pending: StdMutex::new(PendingTrigger::default()),
            idle: tokio::sync::Notify::new(),
        }
    }

    pub fn store(&self) -> &Arc<DeletionLedgerBackup> {
        &self.store
    }

    pub async fn backup_now(
        &self,
        reason: BackupReason,
    ) -> Result<DeletionLedgerBackupReceipt, BackupError> {
        let mut last = self.last.lock().await;
        let (bytes, stats) = self.ledger.snapshot_bytes_async().await?;
        let now = OffsetDateTime::now_utc();
        if matches!(reason, BackupReason::Delete | BackupReason::Prune) {
            if let Some(prev) = last.as_ref().filter(|prev| {
                prev.sha256 == stats.sha256 && now - prev.uploaded_at < DEDUP_MAX_AGE
            }) {
                return Ok(DeletionLedgerBackupReceipt {
                    manifest_key: prev.manifest_key.clone(),
                    snapshot_key: prev.snapshot_key.clone(),
                    sha256: stats.sha256,
                    ciphertext_sha256: prev.ciphertext_sha256.clone(),
                    bytes: stats.bytes,
                    ciphertext_bytes: prev.ciphertext_bytes,
                    lines: stats.lines,
                    operations: stats.operations,
                    key_entries: stats.key_entries,
                    committed: stats.committed,
                    aborted: stats.aborted,
                    newest_deleted_at: stats.newest_deleted_at,
                    torn_tail: stats.torn_tail,
                    reason,
                    recorded_at: prev.recorded_at.clone(),
                    key_fingerprint: self.store.cipher.key_fingerprint().to_owned(),
                    deduplicated: true,
                });
            }
        }
        let receipt = self
            .store
            .upload_verified_snapshot(&bytes, &stats, reason)
            .await?;
        *last = Some(LastBackedUp {
            sha256: receipt.sha256.clone(),
            ciphertext_sha256: receipt.ciphertext_sha256.clone(),
            ciphertext_bytes: receipt.ciphertext_bytes,
            manifest_key: receipt.manifest_key.clone(),
            snapshot_key: receipt.snapshot_key.clone(),
            recorded_at: receipt.recorded_at.clone(),
            uploaded_at: now,
        });
        Ok(receipt)
    }

    /// Triggers an asynchronous off-CVM backup, coalescing bursts so at most
    /// one worker runs at a time and always captures the final ledger state.
    pub fn trigger_async(self: &Arc<Self>, reason: BackupReason) {
        let mut state = self
            .pending
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if state.running {
            state.pending_reason = Some(match state.pending_reason {
                Some(existing) => existing.merge(reason),
                None => reason,
            });
            return;
        }
        state.running = true;
        drop(state);

        let this = Arc::clone(self);
        tokio::spawn(async move {
            struct RunningReset<'a> {
                coordinator: &'a DeletionLedgerBackupCoordinator,
                armed: bool,
            }
            impl Drop for RunningReset<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        let mut state = self
                            .coordinator
                            .pending
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner());
                        state.running = false;
                        state.pending_reason = None;
                        self.coordinator.idle.notify_waiters();
                    }
                }
            }

            let mut guard = RunningReset {
                coordinator: &this,
                armed: true,
            };
            let mut current_reason = reason;
            loop {
                match this.backup_now(current_reason).await {
                    Ok(receipt) => log_backup_succeeded(current_reason, &receipt),
                    Err(error) => log_backup_failed(current_reason, &error),
                }
                let mut state = this
                    .pending
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                match state.pending_reason.take() {
                    Some(next_reason) => current_reason = next_reason,
                    None => {
                        state.running = false;
                        guard.armed = false;
                        this.idle.notify_waiters();
                        break;
                    }
                }
            }
        });
    }

    /// Waits until any in-flight or coalesced async backup worker finishes.
    pub async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let running = self
                .pending
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .running;
            if !running {
                return;
            }
            notified.await;
        }
    }

    /// Spawns a periodic refresh loop that triggers a non-deduplicated
    /// [`BackupReason::Periodic`] backup every `interval` until `shutdown`
    /// resolves, keeping quiet nodes fresh inside S3's 14-day lifecycle window.
    pub fn spawn_periodic_refresh<F>(
        self: Arc<Self>,
        interval: std::time::Duration,
        shutdown: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let period = interval.max(std::time::Duration::from_millis(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        self.trigger_async(BackupReason::Periodic);
                    }
                    _ = &mut shutdown => break,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Bytes,
        extract::{Path as AxumPath, Query, State},
        http::{HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::get,
        Router,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tinycloud_core::encryption_network::deletion_ledger::{Intent, LedgerKey, Record};

    const TEST_KEY_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const OTHER_KEY_HEX: &str = "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201";

    fn test_key() -> BackupEncryptionKey {
        BackupEncryptionKey::new(TEST_KEY_HEX)
    }

    fn intent(op: &str) -> Record {
        Record::Intent(Intent {
            op: op.to_string(),
            network_id: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK:default"
                .to_string(),
            keys: vec![LedgerKey {
                key_path: format!("apps/a/{op}/k"),
                key_version: 1,
            }],
            deleted_at: "2026-12-14T18:00:00Z".to_string(),
        })
    }

    #[test]
    fn backup_key_formats_validation_and_redaction() {
        let raw = [0x42u8; 32];
        let hex_key = BackupEncryptionKey::new(hex::encode(raw));
        let b64_key = BackupEncryptionKey::new(base64::encode_config(raw, base64::STANDARD));
        let b64u_key =
            BackupEncryptionKey::new(base64::encode_config(raw, base64::URL_SAFE_NO_PAD));
        assert_eq!(*hex_key.decode().unwrap(), raw);
        assert_eq!(*b64_key.decode().unwrap(), raw);
        assert_eq!(*b64u_key.decode().unwrap(), raw);
        assert!(!format!("{hex_key:?}").contains(&hex::encode(raw)));
        assert_eq!(format!("{hex_key:?}"), "BackupEncryptionKey(<redacted>)");

        for bad in [
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0102",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            &base64::encode_config([0u8; 16], base64::STANDARD),
            &base64::encode_config([0u8; 32], base64::STANDARD),
        ] {
            let err = BackupEncryptionKey::new(bad).decode().unwrap_err();
            assert!(!err.contains("0102"), "error leaked key bytes");
        }
    }

    #[test]
    fn backup_config_separation_and_secret_redaction() {
        let cfg = DeletionLedgerBackupConfig::S3(S3DeletionLedgerBackupConfig {
            bucket: "node-ledger-backups".into(),
            endpoint: None,
            region: Some("us-west-1".into()),
            access_key_id: Some("AKIAEXAMPLE".into()),
            secret_access_key: Some("super-secret-value".into()),
            prefix: None,
            encryption_key: Some(test_key()),
        });
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("super-secret-value"));
        assert!(!debug.contains(TEST_KEY_HEX));
        let serialized = serde_json::to_string(&cfg).unwrap();
        assert!(!serialized.contains(TEST_KEY_HEX));

        let same_blocks = DataStoreLocation::S3 {
            bucket: "node-ledger-backups",
            endpoint: None,
        };
        assert!(cfg
            .validate_separate_from(&same_blocks, None, None)
            .is_err());

        let other_blocks = DataStoreLocation::S3 {
            bucket: "tinycloud-production-blocks",
            endpoint: None,
        };
        assert!(cfg
            .validate_separate_from(&other_blocks, None, None)
            .is_ok());

        let same_purge_ledger = DataStoreLocation::S3 {
            bucket: "node-ledger-backups",
            endpoint: None,
        };
        assert!(cfg
            .validate_separate_from(&other_blocks, None, Some(&same_purge_ledger))
            .is_err());

        let endpoint_cfg = DeletionLedgerBackupConfig::S3(S3DeletionLedgerBackupConfig {
            bucket: "node-ledger-backups".into(),
            endpoint: Some("http://127.0.0.1:9000/".parse().unwrap()),
            region: Some("us-east-1".into()),
            access_key_id: None,
            secret_access_key: None,
            prefix: Some("custom/".into()),
            encryption_key: Some(test_key()),
        });
        let purge_without_slash = DataStoreLocation::S3 {
            bucket: "node-ledger-backups",
            endpoint: Some(&"http://127.0.0.1:9000".parse().unwrap()),
        };
        assert!(endpoint_cfg
            .validate_separate_from(&other_blocks, None, Some(&purge_without_slash))
            .is_err());

        let missing_key = DeletionLedgerBackupConfig::S3(S3DeletionLedgerBackupConfig {
            bucket: "node-ledger-backups".into(),
            endpoint: None,
            region: None,
            access_key_id: None,
            secret_access_key: None,
            prefix: None,
            encryption_key: None,
        });
        assert!(missing_key
            .validate_separate_from(&other_blocks, None, None)
            .is_err());

        let bad_pair = DeletionLedgerBackupConfig::S3(S3DeletionLedgerBackupConfig {
            bucket: "node-ledger-backups".into(),
            endpoint: None,
            region: None,
            access_key_id: Some("AKIAEXAMPLE".into()),
            secret_access_key: None,
            prefix: None,
            encryption_key: Some(test_key()),
        });
        assert!(bad_pair
            .validate_separate_from(&other_blocks, None, None)
            .is_err());

        let local_blocks = DataStoreLocation::Local(Path::new("/srv/node/blocks"));
        let overlapping = DeletionLedgerBackupConfig::Local {
            path: "/srv/node/blocks/sub".into(),
            prefix: None,
            encryption_key: Some(test_key()),
        };
        assert!(overlapping
            .validate_separate_from(&local_blocks, None, None)
            .is_err());

        let local_purge = DataStoreLocation::Local(Path::new("/srv/node/purge-ledger"));
        let overlapping_purge = DeletionLedgerBackupConfig::Local {
            path: "/srv/node/purge-ledger/sub".into(),
            prefix: None,
            encryption_key: Some(test_key()),
        };
        assert!(overlapping_purge
            .validate_separate_from(&local_blocks, None, Some(&local_purge))
            .is_err());

        let same_ledger_dir = DeletionLedgerBackupConfig::Local {
            path: "/srv/node/ledger".into(),
            prefix: None,
            encryption_key: Some(test_key()),
        };
        assert!(same_ledger_dir
            .validate_separate_from(
                &local_blocks,
                Some(Path::new("/srv/node/ledger/deletions.jsonl")),
                None,
            )
            .is_err());
    }

    /// Checks a backup bucket against the block store, then against the purge
    /// ledger beside an unrelated block store.
    fn check_s3(
        backup: (&str, Option<&str>),
        other: (&str, Option<&str>),
    ) -> [Result<(), String>; 2] {
        let cfg = DeletionLedgerBackupConfig::S3(S3DeletionLedgerBackupConfig {
            bucket: backup.0.into(),
            endpoint: backup.1.map(|e| e.parse().unwrap()),
            region: None,
            access_key_id: None,
            secret_access_key: None,
            prefix: None,
            encryption_key: Some(test_key()),
        });
        let endpoint: Option<Uri> = other.1.map(|e| e.parse().unwrap());
        let other = DataStoreLocation::S3 {
            bucket: other.0,
            endpoint: endpoint.as_ref(),
        };
        let unrelated = DataStoreLocation::S3 {
            bucket: "unrelated-blocks",
            endpoint: None,
        };
        [
            cfg.validate_separate_from(&other, None, None),
            cfg.validate_separate_from(&unrelated, None, Some(&other)),
        ]
    }

    #[test]
    fn backup_bucket_name_is_compared_with_and_without_an_endpoint() {
        let explicit = Some("https://s3.us-west-1.amazonaws.com");
        for (backup, other) in [(None, explicit), (explicit, None)] {
            let [blocks, purge] = check_s3(("node-data", backup), ("node-data", other));
            assert_eq!(
                blocks.unwrap_err(),
                "encryption_network.deletion_ledger_backup.bucket must not be the block storage bucket",
                "{backup:?} {other:?}"
            );
            assert_eq!(
                purge.unwrap_err(),
                "encryption_network.deletion_ledger_backup.bucket must not be the purge ledger bucket",
                "{backup:?} {other:?}"
            );
        }
    }

    #[test]
    fn backup_bucket_name_is_compared_across_regional_and_default_endpoints() {
        let default = Some("https://s3.amazonaws.com");
        let regional = Some("https://s3.us-west-1.amazonaws.com");
        for (backup, other) in [(default, regional), (regional, default)] {
            for checked in check_s3(("node-data", backup), ("node-data", other)) {
                assert!(checked.is_err(), "{backup:?} {other:?}");
            }
        }
    }

    #[test]
    fn backup_bucket_name_is_compared_without_surrounding_whitespace() {
        let explicit = Some("http://127.0.0.1:9000");
        for (backup, other) in [(" node-data\n", "node-data"), ("node-data", "\tnode-data ")] {
            for endpoint in [None, explicit] {
                for checked in check_s3((backup, None), (other, endpoint)) {
                    assert!(checked.is_err(), "{backup:?} {other:?} {endpoint:?}");
                }
            }
        }
    }

    #[test]
    fn backup_accepts_a_different_bucket_name_on_every_endpoint_form() {
        let endpoints = [
            None,
            Some("https://s3.amazonaws.com"),
            Some("https://s3.us-west-1.amazonaws.com"),
            Some("http://127.0.0.1:9000"),
        ];
        for backup in endpoints {
            for other in endpoints {
                assert_eq!(
                    check_s3(("node-ledger-backups", backup), ("node-data", other)),
                    [Ok(()), Ok(())],
                    "{backup:?} {other:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn backup_verify_tamper_dedup_and_restore_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("live/deletions.jsonl");
        std::fs::create_dir_all(ledger_path.parent().unwrap()).unwrap();
        let ledger = Arc::new(DeletionLedger::open(&ledger_path).unwrap());

        let backup_root = dir.path().join("backup-store");
        let backup = Arc::new(
            DeletionLedgerBackupConfig::Local {
                path: backup_root.clone(),
                prefix: None,
                encryption_key: Some(test_key()),
            }
            .open()
            .await
            .unwrap(),
        );
        let coordinator = DeletionLedgerBackupCoordinator::new(ledger.clone(), backup.clone());

        // 1. Empty startup backup & verify
        let r0 = coordinator.backup_now(BackupReason::Startup).await.unwrap();
        assert!(!r0.deduplicated);
        assert_eq!(r0.bytes, 0);
        assert_eq!(r0.lines, 0);
        assert!(r0.snapshot_key.ends_with(".enc"));
        let v0 = backup.verify_latest_backup().await.unwrap();
        assert!(v0.verified);
        assert_eq!(v0.sha256, r0.sha256);

        // 2. Append delete records, backup, verify snapshot on disk is encrypted
        ledger.append(&intent("op1")).unwrap();
        ledger.append(&Record::committed("op1")).unwrap();
        let r1 = coordinator.backup_now(BackupReason::Delete).await.unwrap();
        assert!(!r1.deduplicated);
        assert_eq!(r1.lines, 2);
        assert_eq!(r1.operations, 1);
        assert_eq!(r1.committed, 1);

        let sealed_bytes = std::fs::read(backup_root.join(&r1.snapshot_key)).unwrap();
        assert!(sealed_bytes.starts_with(SNAPSHOT_MAGIC));
        assert!(
            !sealed_bytes.windows(4).any(|w| w == b"did:"),
            "ciphertext must not contain plaintext DID"
        );
        assert!(
            !sealed_bytes.windows(7).any(|w| w == b"keyPath"),
            "ciphertext must not contain plaintext keyPath"
        );

        let r1_dup = coordinator.backup_now(BackupReason::Delete).await.unwrap();
        assert!(r1_dup.deduplicated);
        assert_eq!(r1_dup.manifest_key, r1.manifest_key);

        let v1 = backup.verify_latest_backup().await.unwrap();
        assert_eq!(v1.sha256, r1.sha256);
        assert_eq!(v1.lines, 2);

        // 3. Repeated Startup/Manual backups with unchanged digest produce distinct
        // fresh snapshot objects so earlier lifecycle expirations cannot orphan newer manifests.
        let r2 = coordinator.backup_now(BackupReason::Manual).await.unwrap();
        assert!(!r2.deduplicated);
        assert_eq!(r2.sha256, r1.sha256);
        assert_ne!(r2.snapshot_key, r1.snapshot_key);
        assert_ne!(r2.manifest_key, r1.manifest_key);
        std::fs::remove_file(backup_root.join(&r1.snapshot_key)).unwrap();
        let v2 = backup.verify_latest_backup().await.unwrap();
        assert!(v2.verified);
        assert_eq!(v2.snapshot_key, r2.snapshot_key);

        // 4. Restore refuses non-empty target without force, succeeds with force
        let non_empty_dest = dir.path().join("restore/existing.jsonl");
        std::fs::create_dir_all(non_empty_dest.parent().unwrap()).unwrap();
        std::fs::write(&non_empty_dest, b"existing\n").unwrap();
        assert!(backup
            .restore_latest_backup(&non_empty_dest, false)
            .await
            .is_err());

        let restored = backup
            .restore_latest_backup(&non_empty_dest, true)
            .await
            .unwrap();
        assert_eq!(restored.sha256, r2.sha256);
        assert_eq!(
            std::fs::read(&non_empty_dest).unwrap(),
            std::fs::read(&ledger_path).unwrap()
        );

        // 5. Wrong encryption key refuses verify
        let wrong_key_backup = DeletionLedgerBackupConfig::Local {
            path: backup_root.clone(),
            prefix: None,
            encryption_key: Some(BackupEncryptionKey::new(OTHER_KEY_HEX)),
        }
        .open()
        .await
        .unwrap();
        assert_eq!(
            wrong_key_backup
                .verify_latest_backup()
                .await
                .unwrap_err()
                .kind(),
            "integrity"
        );

        // 6. Tampering with manifest (without updating MAC) fails verification
        let manifest_file = backup_root.join(&v2.manifest_key);
        let original_manifest = std::fs::read(&manifest_file).unwrap();
        let mut parsed: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
        parsed["operations"] = serde_json::json!(99);
        std::fs::write(&manifest_file, serde_json::to_vec(&parsed).unwrap()).unwrap();
        assert_eq!(
            backup.verify_latest_backup().await.unwrap_err().kind(),
            "integrity"
        );
        std::fs::write(&manifest_file, &original_manifest).unwrap();

        // 7. Renaming an authentic older manifest to a newer key fails manifest_key check
        let renamed_manifest_key = format!(
            "{}manifests/99991231T235959.000000000Z-0000000000000000.json",
            backup.prefix()
        );
        let renamed_path = backup_root.join(&renamed_manifest_key);
        std::fs::write(&renamed_path, &original_manifest).unwrap();
        assert_eq!(
            backup.verify_latest_backup().await.unwrap_err().kind(),
            "integrity"
        );
        std::fs::remove_file(&renamed_path).unwrap();

        // 8. Corrupting ciphertext fails verification
        let snap_file = backup_root.join(&v2.snapshot_key);
        let mut tampered_ct = std::fs::read(&snap_file).unwrap();
        let last_idx = tampered_ct.len() - 1;
        tampered_ct[last_idx] ^= 0xff;
        std::fs::write(&snap_file, &tampered_ct).unwrap();
        let err = backup.verify_latest_backup().await.unwrap_err();
        assert_eq!(err.kind(), "integrity");
    }

    #[tokio::test]
    async fn trigger_async_coalesces_bursts_and_captures_final_state() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("live/deletions.jsonl");
        std::fs::create_dir_all(ledger_path.parent().unwrap()).unwrap();
        let ledger = Arc::new(DeletionLedger::open(&ledger_path).unwrap());

        let backup_root = dir.path().join("backup-store");
        let backup = Arc::new(
            DeletionLedgerBackupConfig::Local {
                path: backup_root.clone(),
                prefix: None,
                encryption_key: Some(test_key()),
            }
            .open()
            .await
            .unwrap(),
        );
        let coordinator = Arc::new(DeletionLedgerBackupCoordinator::new(
            ledger.clone(),
            backup.clone(),
        ));

        for i in 0..20 {
            let op = format!("op{i:02}");
            ledger.append(&intent(&op)).unwrap();
            ledger.append(&Record::committed(&op)).unwrap();
            coordinator.trigger_async(BackupReason::Delete);
        }
        coordinator.wait_idle().await;

        let verified = backup.verify_latest_backup().await.unwrap();
        assert_eq!(verified.operations, 20);
        assert_eq!(verified.committed, 20);
        assert_eq!(verified.lines, 40);

        let manifests = backup.list_keys(&backup.manifests_prefix()).await.unwrap();
        assert!(
            manifests.len() < 20,
            "expected burst coalescing, got {} manifests",
            manifests.len()
        );
    }

    type RecordedPutHeaders = Arc<StdMutex<Vec<(String, Option<String>, Option<String>)>>>;

    #[derive(Clone, Default)]
    struct MockS3State {
        objects: Arc<StdMutex<BTreeMap<String, Vec<u8>>>>,
        put_headers: RecordedPutHeaders,
        list_calls: Arc<AtomicUsize>,
        bare_404_keys: Arc<StdMutex<Vec<String>>>,
        list_page_size: usize,
    }

    fn xml_escape(input: &str) -> String {
        input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    async fn mock_s3_get_or_list(
        State(state): State<MockS3State>,
        AxumPath(rest): AxumPath<String>,
        Query(params): Query<HashMap<String, String>>,
    ) -> Response {
        let Some((_bucket, key)) = rest.split_once('/').or(Some((rest.as_str(), ""))) else {
            return StatusCode::BAD_REQUEST.into_response();
        };

        if key.is_empty() && params.get("list-type").map(String::as_str) == Some("2") {
            state.list_calls.fetch_add(1, Ordering::SeqCst);
            let prefix = params.get("prefix").map(String::as_str).unwrap_or("");
            let after = params.get("continuation-token").map(String::as_str);
            let objects = state.objects.lock().unwrap();
            let matching: Vec<(&String, &Vec<u8>)> = objects
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .filter(|(k, _)| after.is_none_or(|token| k.as_str() > token))
                .collect();
            let page_size = state.list_page_size.max(1);
            let is_truncated = matching.len() > page_size;
            let page: Vec<_> = matching.into_iter().take(page_size).collect();
            let next_token = if is_truncated {
                page.last().map(|(k, _)| (*k).clone())
            } else {
                None
            };
            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
            );
            xml.push_str("<Name>test-bucket</Name>");
            xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(prefix)));
            xml.push_str(&format!("<MaxKeys>{page_size}</MaxKeys>"));
            xml.push_str(&format!("<IsTruncated>{is_truncated}</IsTruncated>"));
            if let Some(token) = next_token {
                xml.push_str(&format!(
                    "<NextContinuationToken>{}</NextContinuationToken>",
                    xml_escape(&token)
                ));
            }
            for (k, v) in page {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{}</Size></Contents>",
                    xml_escape(k),
                    v.len()
                ));
            }
            xml.push_str("</ListBucketResult>");
            return (StatusCode::OK, [("content-type", "application/xml")], xml).into_response();
        }

        if state.bare_404_keys.lock().unwrap().iter().any(|k| k == key) {
            return (StatusCode::NOT_FOUND, "not found").into_response();
        }
        let objects = state.objects.lock().unwrap();
        match objects.get(key) {
            Some(bytes) => (StatusCode::OK, bytes.clone()).into_response(),
            None => (
                StatusCode::NOT_FOUND,
                [("content-type", "application/xml")],
                r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>"#,
            )
                .into_response(),
        }
    }

    async fn mock_s3_put(
        State(state): State<MockS3State>,
        AxumPath(rest): AxumPath<String>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let Some((_bucket, key)) = rest.split_once('/') else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let if_none_match = headers
            .get("if-none-match")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let checksum = headers
            .get("x-amz-checksum-sha256")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let expected_checksum = base64::encode_config(Sha256::digest(&body), base64::STANDARD);
        if checksum.as_deref() != Some(expected_checksum.as_str()) {
            return (
                StatusCode::BAD_REQUEST,
                [("content-type", "application/xml")],
                "<Error><Code>BadDigest</Code></Error>",
            )
                .into_response();
        }
        state
            .put_headers
            .lock()
            .unwrap()
            .push((key.to_owned(), if_none_match.clone(), checksum));
        let mut objects = state.objects.lock().unwrap();
        if if_none_match.as_deref() == Some("*") && objects.contains_key(key) {
            return (
                StatusCode::PRECONDITION_FAILED,
                [("content-type", "application/xml")],
                r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>PreconditionFailed</Code><Message>Precondition failed</Message></Error>"#,
            )
                .into_response();
        }
        objects.insert(key.to_owned(), body.to_vec());
        (StatusCode::OK, [("etag", "\"mock-etag\"")]).into_response()
    }

    async fn spawn_mock_s3(page_size: usize) -> (String, MockS3State, tokio::task::JoinHandle<()>) {
        let state = MockS3State {
            list_page_size: page_size,
            ..Default::default()
        };
        let app = Router::new()
            .route("/*rest", get(mock_s3_get_or_list).put(mock_s3_put))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state, handle)
    }

    #[tokio::test]
    async fn s3_backup_http_mock_pagination_precondition_404_and_tamper_checks() {
        let (endpoint, state, server) = spawn_mock_s3(2).await;

        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("deletions.jsonl");
        let ledger = Arc::new(DeletionLedger::open(&ledger_path).unwrap());
        ledger.append(&intent("op1")).unwrap();
        ledger.append(&Record::committed("op1")).unwrap();

        let backup = DeletionLedgerBackupConfig::S3(S3DeletionLedgerBackupConfig {
            bucket: "test-bucket".into(),
            endpoint: Some(endpoint.parse().unwrap()),
            region: Some("us-east-1".into()),
            access_key_id: Some("test-key".into()),
            secret_access_key: Some("test-secret".into()),
            prefix: Some("prod/ledger/".into()),
            encryption_key: Some(test_key()),
        })
        .open()
        .await
        .unwrap();

        // 1. Bare HTTP 404 (without S3 XML NoSuchKey) and XML 404 both return Ok(None)
        let bare_key = "prod/ledger/manifests/missing-bare.json";
        state.bare_404_keys.lock().unwrap().push(bare_key.into());
        assert_eq!(backup.get_object(bare_key).await.unwrap(), None);
        assert_eq!(
            backup
                .get_object("prod/ledger/manifests/missing-xml.json")
                .await
                .unwrap(),
            None
        );

        // 2. Upload 3 backups -> 6 PUTs (all if-none-match: * + valid x-amz-checksum-sha256)
        let r1 = backup
            .backup_ledger(&ledger, BackupReason::Startup)
            .await
            .unwrap();
        let r2 = backup
            .backup_ledger(&ledger, BackupReason::Manual)
            .await
            .unwrap();
        let r3 = backup
            .backup_ledger(&ledger, BackupReason::Manual)
            .await
            .unwrap();
        assert_ne!(r1.snapshot_key, r2.snapshot_key);
        assert_ne!(r2.snapshot_key, r3.snapshot_key);

        let put_headers = state.put_headers.lock().unwrap().clone();
        assert_eq!(put_headers.len(), 6);
        for (key, if_none_match, checksum) in &put_headers {
            assert_eq!(if_none_match.as_deref(), Some("*"), "{key}");
            assert!(checksum.is_some(), "{key}");
        }

        // Stored snapshot in S3 is encrypted, never plaintext
        let stored_ct = state.objects.lock().unwrap()[&r3.snapshot_key].clone();
        assert!(stored_ct.starts_with(SNAPSHOT_MAGIC));
        assert!(!stored_ct.windows(4).any(|w| w == b"did:"));

        // 3. Multi-page list_objects_v2 pagination (page_size = 2 across 3 manifests => 2+ pages)
        state.list_calls.store(0, Ordering::SeqCst);
        let verified = backup.verify_latest_backup().await.unwrap();
        assert!(verified.verified);
        assert_eq!(verified.manifest_key, r3.manifest_key);
        assert_eq!(state.list_calls.load(Ordering::SeqCst), 2);

        let restored = dir.path().join("restored/deletions.jsonl");
        backup
            .restore_latest_backup(&restored, false)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&restored).unwrap(),
            std::fs::read(&ledger_path).unwrap()
        );

        // 4. 412 PreconditionFailed: matching body succeeds idempotently; mismatch fails closed
        backup
            .put_immutable(&r3.snapshot_key, &stored_ct)
            .await
            .unwrap();
        let err = backup
            .put_immutable(&r3.snapshot_key, b"different-bytes")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "integrity");

        // 5. Tampered manifest in S3 fails verification
        let orig_manifest = state.objects.lock().unwrap()[&r3.manifest_key].clone();
        let mut parsed: serde_json::Value = serde_json::from_slice(&orig_manifest).unwrap();
        parsed["committed"] = serde_json::json!(99);
        state.objects.lock().unwrap().insert(
            r3.manifest_key.clone(),
            serde_json::to_vec(&parsed).unwrap(),
        );
        assert_eq!(
            backup.verify_latest_backup().await.unwrap_err().kind(),
            "integrity"
        );
        state
            .objects
            .lock()
            .unwrap()
            .insert(r3.manifest_key.clone(), orig_manifest);

        // 6. Corrupted ciphertext in S3 fails verification
        let mut bad_ct = stored_ct;
        let idx = bad_ct.len() - 2;
        bad_ct[idx] ^= 0x55;
        state
            .objects
            .lock()
            .unwrap()
            .insert(r3.snapshot_key.clone(), bad_ct);
        assert_eq!(
            backup.verify_latest_backup().await.unwrap_err().kind(),
            "integrity"
        );

        server.abort();
    }

    #[test]
    fn backup_log_emitters_match_shipper_json_schema() {
        #[derive(Clone, Default)]
        struct Capture(Arc<StdMutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Capture {
                self.clone()
            }
        }

        let receipt = DeletionLedgerBackupReceipt {
            manifest_key: "_deletion-ledger-backup/manifests/m.json".into(),
            snapshot_key: "_deletion-ledger-backup/snapshots/s.enc".into(),
            sha256: "a".repeat(64),
            ciphertext_sha256: "b".repeat(64),
            bytes: 128,
            ciphertext_bytes: 173,
            lines: 2,
            operations: 1,
            key_entries: 3,
            committed: 1,
            aborted: 0,
            newest_deleted_at: None,
            torn_tail: false,
            reason: BackupReason::Startup,
            recorded_at: "2026-12-14T18:00:00Z".into(),
            key_fingerprint: BackupCipher::from_key(&test_key())
                .unwrap()
                .key_fingerprint()
                .to_owned(),
            deduplicated: false,
        };
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(capture.clone())
            .finish();
        ::tracing::subscriber::with_default(subscriber, || {
            log_backup_succeeded(BackupReason::Startup, &receipt);
            log_backup_failed(
                BackupReason::Delete,
                &BackupError::Integrity("tampered manifest"),
            );
        });
        let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);

        assert_eq!(lines[0]["level"], "INFO");
        assert_eq!(lines[0]["target"], BACKUP_LOG_TARGET);
        let ok_fields = lines[0]["fields"].as_object().unwrap();
        assert_eq!(ok_fields.len(), 11);
        assert_eq!(ok_fields["event"], "deletion_ledger_backup_succeeded");
        assert_eq!(ok_fields["backup_reason"], "startup");
        assert_eq!(ok_fields["deduplicated"], false);
        assert_eq!(ok_fields["sha256"], "a".repeat(64));

        assert_eq!(lines[1]["level"], "ERROR");
        assert_eq!(lines[1]["target"], BACKUP_LOG_TARGET);
        let err_fields = lines[1]["fields"].as_object().unwrap();
        assert_eq!(err_fields.len(), 4);
        assert_eq!(err_fields["event"], "deletion_ledger_backup_failed");
        assert_eq!(err_fields["backup_reason"], "delete");
        assert_eq!(err_fields["backup_error_kind"], "integrity");
    }

    #[tokio::test]
    async fn periodic_backup_bypasses_dedup_and_refreshes_quiet_node() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("deletions.jsonl");
        let ledger = Arc::new(DeletionLedger::open(&ledger_path).unwrap());
        ledger.append(&intent("op1")).unwrap();
        ledger.append(&Record::committed("op1")).unwrap();

        let backup_root = dir.path().join("backup-store");
        let backup = Arc::new(
            DeletionLedgerBackupConfig::Local {
                path: backup_root,
                prefix: None,
                encryption_key: Some(test_key()),
            }
            .open()
            .await
            .unwrap(),
        );
        let coordinator = Arc::new(DeletionLedgerBackupCoordinator::new(ledger, backup.clone()));

        let startup = coordinator.backup_now(BackupReason::Startup).await.unwrap();
        assert!(!startup.deduplicated);

        let dedup = coordinator.backup_now(BackupReason::Delete).await.unwrap();
        assert!(dedup.deduplicated);
        assert_eq!(dedup.manifest_key, startup.manifest_key);

        let periodic = coordinator
            .backup_now(BackupReason::Periodic)
            .await
            .unwrap();
        assert!(!periodic.deduplicated);
        assert_ne!(periodic.manifest_key, startup.manifest_key);
        assert_ne!(periodic.snapshot_key, startup.snapshot_key);

        assert_eq!(
            BackupReason::Delete.merge(BackupReason::Periodic),
            BackupReason::Periodic
        );
        assert_eq!(
            BackupReason::Prune.merge(BackupReason::Periodic),
            BackupReason::Periodic
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let handle = Arc::clone(&coordinator).spawn_periodic_refresh(
            std::time::Duration::from_millis(25),
            async move {
                let _ = shutdown_rx.await;
            },
        );

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let manifests = backup.list_keys(&backup.manifests_prefix()).await.unwrap();
            if manifests.len() >= 3 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for periodic backup refresh; manifests={}",
                manifests.len()
            );
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }

        let _ = shutdown_tx.send(());
        handle.await.unwrap();
        coordinator.wait_idle().await;

        let verified = backup.verify_latest_backup().await.unwrap();
        assert!(verified.verified);
        assert_eq!(verified.reason, BackupReason::Periodic);
    }

    #[tokio::test]
    async fn s3_list_keys_ignores_empty_folder_markers_and_rejects_non_empty_slash_keys() {
        let (endpoint, state, server) = spawn_mock_s3(10).await;

        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("deletions.jsonl");
        let ledger = Arc::new(DeletionLedger::open(&ledger_path).unwrap());
        ledger.append(&intent("op1")).unwrap();
        ledger.append(&Record::committed("op1")).unwrap();

        let backup = DeletionLedgerBackupConfig::S3(S3DeletionLedgerBackupConfig {
            bucket: "test-bucket".into(),
            endpoint: Some(endpoint.parse().unwrap()),
            region: Some("us-east-1".into()),
            access_key_id: Some("test-key".into()),
            secret_access_key: Some("test-secret".into()),
            prefix: Some("prod/ledger/".into()),
            encryption_key: Some(test_key()),
        })
        .open()
        .await
        .unwrap();

        let receipt = backup
            .backup_ledger(&ledger, BackupReason::Startup)
            .await
            .unwrap();

        // Empty S3 Console folder marker ending in '/' is ignored.
        state
            .objects
            .lock()
            .unwrap()
            .insert("prod/ledger/manifests/".into(), Vec::new());

        let listed = backup.list_keys(&backup.manifests_prefix()).await.unwrap();
        assert_eq!(listed, vec![receipt.manifest_key.clone()]);

        let verified = backup.verify_latest_backup().await.unwrap();
        assert!(verified.verified);
        assert_eq!(verified.manifest_key, receipt.manifest_key);

        // Non-empty key ending in '/' is rejected as an integrity violation.
        state
            .objects
            .lock()
            .unwrap()
            .insert("prod/ledger/manifests/bogus/".into(), b"x".to_vec());
        assert_eq!(
            backup.verify_latest_backup().await.unwrap_err().kind(),
            "integrity"
        );

        server.abort();
    }
}
