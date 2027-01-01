//! Node key storage and backup helpers: the node identity and the at-rest
//! root ([`KeySlot`]), kept by one key provider per data root.
//!
//! The encrypted-file backend protects against casual copying and backup
//! leakage. It does not defend against a root attacker or a fully compromised
//! local machine.

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json as json;
use serde_with::{
    base64::{Base64, UrlSafe},
    formats::Unpadded,
    serde_as,
};
use std::{
    env, fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tinycloud_core::keys::StaticSecret;
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "macos")]
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::{CFData, CFDataRef},
    dictionary::CFDictionary,
    string::CFString,
};
#[cfg(target_os = "macos")]
use core_foundation_sys::{
    array::CFArrayRef,
    base::{CFAllocatorRef, CFGetTypeID, CFRelease, CFTypeRef},
    dictionary::CFDictionaryRef,
    error::CFErrorRef,
    string::CFStringRef,
};
#[cfg(target_os = "macos")]
use security_framework_sys::{
    access_control::kSecAttrAccessibleAfterFirstUnlock,
    base::{errSecDuplicateItem, errSecItemNotFound},
    item::{
        kSecAttrAccessGroup, kSecAttrAccount, kSecAttrLabel, kSecAttrService,
        kSecAttrSynchronizable, kSecAttrSynchronizableAny, kSecClass, kSecClassGenericPassword,
        kSecMatchLimit, kSecMatchLimitAll, kSecReturnAttributes, kSecReturnData,
        kSecUseAuthenticationUI, kSecUseAuthenticationUISkip, kSecUseDataProtectionKeychain,
        kSecValueData,
    },
    keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete},
};
#[cfg(target_os = "macos")]
#[repr(C)]
struct OpaqueSecTask(std::ffi::c_void);
#[cfg(target_os = "macos")]
type SecTaskRef = *mut OpaqueSecTask;
#[cfg(target_os = "macos")]
extern "C" {
    static kSecAttrAccessible: CFStringRef;
    fn SecTaskCreateFromSelf(allocator: CFAllocatorRef) -> SecTaskRef;
    fn SecTaskCopyValueForEntitlement(
        task: SecTaskRef,
        entitlement: CFStringRef,
        error: *mut CFErrorRef,
    ) -> CFTypeRef;
}
#[cfg(feature = "dstack")]
use std::future::Future;

use crate::{
    config::{Keys, KeysConfig},
    node_control::paths::{KeyBackend, SERVICE_LABEL},
};

const STATIC_ENV_KEY: &str = "TINYCLOUD_KEYS_SECRET";
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_NO_DEFAULT_KEYCHAIN: i32 = -25307;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_AUTH_FAILED: i32 = -25293;
/// The bundle `node key backup` writes and `node key restore` reads: the
/// identity and, when the provider holds one, the at-rest root, sealed
/// together under one passphrase. The AAD also binds the bundle's node DID.
const BACKUP_AAD: &[u8] = b"tinycloud-node/key-backup/v2";
const FILE_KEY_LEN: usize = 32;
/// The at-rest root is exactly this long.
pub const AT_REST_ROOT_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const KEK_SALT_LEN: usize = 16;
const FILE_VERSION: u8 = 1;
const BACKUP_VERSION: u8 = 2;
const CUSTODY_MARKER_FILE: &str = "custody.json";
const CUSTODY_MARKER_VERSION: u8 = 1;
const MIGRATE_LOCK_FILE: &str = ".migrate.lock";
const KEYCHAIN_SLOT_PREFIX: &str = "xyz.tinycloud.node.slot.";
const NODE_ID_BYTES: usize = 16;

/// Plain-English user message when a data root pinned to macOS Keychain is
/// opened by an unentitled binary.
pub const MSG_KEYCHAIN_UNENTITLED: &str =
    "TinyCloud Node can't access its macOS Keychain keys from this build. Reinstall TinyCloud Node.app in /Applications and restart.";

/// Plain-English user message when a data root pinned to macOS Keychain
/// cannot find its key in Keychain.
pub const MSG_KEYCHAIN_KEY_MISSING: &str =
    "Your node's key isn't in macOS Keychain right now, so TinyCloud Node stopped to protect your data. Sign back in to iCloud Keychain (System Settings -> Apple Account -> iCloud -> Passwords & Keychain), or restore from backup with: tinycloud node key restore <backup-file>.";

/// Plain-English message printed after migrating local keys to macOS Keychain.
pub const MSG_MIGRATION_SUCCESS: &str =
    "Moved your node keys into macOS Keychain (syncs across your Macs when iCloud Keychain is on). Your node ID didn't change.";

/// Plain-English message printed when keys are already in macOS Keychain.
pub const MSG_MIGRATION_ALREADY_MIGRATED: &str =
    "Your node keys are already in macOS Keychain (syncs across your Macs when iCloud Keychain is on). Your node ID didn't change.";

/// Calm non-blocking tip printed after Keychain migration.
pub const MSG_MIGRATION_BACKUP_TIP: &str =
    "Your node keys are now in iCloud Keychain. To save an offline copy too, run: tinycloud node key backup";

/// Plain-English message when `adopt-icloud` sees an incomplete iCloud sync.
pub const MSG_ICLOUD_SYNCING_TRY_AGAIN: &str =
    "Your node keys are still syncing through iCloud Keychain. Wait a minute and try again.";

/// Plain-English next step printed after `adopt-icloud`.
pub const MSG_ADOPT_NEXT_STEP: &str =
    "Stop TinyCloud Node on your old Mac first, then run: tinycloud-node node service restart";

/// Plain-English message when macOS Keychain is locked.
pub const MSG_KEYCHAIN_LOCKED: &str =
    "macOS Keychain is locked right now. Unlock your Mac and try again.";

/// Plain-English message when macOS Keychain is unavailable in the session.
pub const MSG_KEYCHAIN_UNAVAILABLE: &str =
    "macOS Keychain isn't available in this session right now.";

/// Plain-English message when Keychain access was canceled or denied.
pub const MSG_KEYCHAIN_ACCESS_DENIED: &str = "macOS Keychain access was canceled or denied.";

/// Plain-English message for other macOS Keychain operation errors.
pub const MSG_KEYCHAIN_OPERATION_FAILED: &str =
    "macOS Keychain couldn't complete the request right now. Unlock your Mac and try again.";

/// Plain-English message when `custody.json` cannot be read or parsed.
pub const MSG_CUSTODY_MARKER_UNREADABLE: &str =
    "Your node's key custody file couldn't be read. Restore from backup with: tinycloud node key restore <backup-file>.";

/// Which secret a [`KeyProvider`] holds. Both slots share one custody domain
/// per data root (one keychain account, or one `<data_root>/keys/`
/// directory); each slot has its own keychain item, or its own sealed file
/// and KEK file, so removing one never touches the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySlot {
    /// The node identity: keychain service `xyz.tinycloud.node.identity`,
    /// files `identity.key.enc` and `kek.secret`.
    Identity,
    /// The at-rest root (`at_rest.root_source = "provider"`): keychain
    /// service `xyz.tinycloud.node.at-rest`, files `at-rest.key.enc` and
    /// `at-rest.kek.secret`.
    AtRestRoot,
}

impl KeySlot {
    pub fn keychain_service(self) -> &'static str {
        match self {
            Self::Identity => "xyz.tinycloud.node.identity",
            Self::AtRestRoot => "xyz.tinycloud.node.at-rest",
        }
    }

    pub fn keychain_label(self) -> &'static str {
        match self {
            Self::Identity => "TinyCloud Node Identity",
            Self::AtRestRoot => "TinyCloud Node Encryption Key",
        }
    }

    fn sealed_file_name(self) -> &'static str {
        match self {
            Self::Identity => "identity.key.enc",
            Self::AtRestRoot => "at-rest.key.enc",
        }
    }

    fn kek_file_name(self) -> &'static str {
        match self {
            Self::Identity => "kek.secret",
            Self::AtRestRoot => "at-rest.kek.secret",
        }
    }

    /// AAD of the sealed payload and of the wrapped file key: a file moved
    /// to the other slot does not open.
    fn file_aads(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Identity => (
                b"tinycloud-node/encrypted-file/v1",
                b"tinycloud-node/encrypted-file/key-wrap/v1",
            ),
            Self::AtRestRoot => (
                b"tinycloud-node/encrypted-file/at-rest/v1",
                b"tinycloud-node/encrypted-file/at-rest/key-wrap/v1",
            ),
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Self::Identity => "identity secret",
            Self::AtRestRoot => "at-rest root",
        }
    }

    /// Identity secrets are at least 32 bytes; the at-rest root is exactly
    /// [`AT_REST_ROOT_LEN`].
    fn check_len(self, secret: &[u8]) -> Result<()> {
        match self {
            Self::Identity if secret.len() < 32 => bail!(
                "stored identity secret must be at least 32 bytes, got {}",
                secret.len()
            ),
            Self::AtRestRoot if secret.len() != AT_REST_ROOT_LEN => bail!(
                "stored at-rest root must be {AT_REST_ROOT_LEN} bytes, got {}",
                secret.len()
            ),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityPurpose {
    Serve,
    Probe,
    Backup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySourceKind {
    StaticEnv,
    StaticConfig,
    Dstack,
    Provider,
    Missing,
}

#[derive(Clone)]
pub struct IdentityState {
    pub source: IdentitySourceKind,
    pub backend: Option<KeyBackend>,
    pub secret: Option<StaticSecret>,
    pub node_did: Option<String>,
    pub identity_ready: bool,
    pub created: bool,
}

impl std::fmt::Debug for IdentityState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityState")
            .field("source", &self.source)
            .field("backend", &self.backend)
            .field(
                "secret",
                &self.secret.as_ref().map(|secret| secret.as_bytes().len()),
            )
            .field("node_did", &self.node_did)
            .field("identity_ready", &self.identity_ready)
            .field("created", &self.created)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentitySnapshot {
    pub contract_version: String,
    pub identity_ready: bool,
    pub key_backend: Option<KeyBackend>,
    pub node_did: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupResult {
    pub contract_version: String,
    pub backup_path: String,
    pub key_backend: KeyBackend,
    pub node_did: String,
    /// Whether the bundle carries the at-rest root.
    pub at_rest_root: bool,
}

/// What `node key restore` wrote into the key provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub contract_version: String,
    pub key_backend: KeyBackend,
    pub node_did: String,
    /// Whether the bundle's at-rest root was restored.
    pub at_rest_root: bool,
    /// The command to run next.
    pub next_step: String,
}

/// Non-secret custody marker written at `<data_root>/keys/custody.json`
/// (`0600`) whenever a data root stores keys in macOS Keychain. Pins the
/// backend, per-node iCloud Keychain recovery slot (`node_id`), and expected
/// node DID so a missing key or unentitled binary fails closed instead of
/// generating a replacement identity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyCustodyMarker {
    pub version: u8,
    pub backend: KeyBackend,
    pub node_id: String,
    pub node_did: String,
    #[serde(default)]
    pub at_rest_root_stored: bool,
}

/// Structured custody-health state surfaced by `service status` and `doctor`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum KeyCustodyStatus {
    Ok,
    Unentitled,
    KeyMissing,
    DidMismatch,
    Error,
}

/// Classification of plain-English macOS Keychain errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeychainErrorKind {
    Locked,
    Unavailable,
    AccessDenied,
    Unentitled,
    Other,
}

/// Plain-English macOS Keychain error returned to callers (with raw OSStatus
/// logged separately at debug level only).
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct PlainKeychainError {
    pub kind: KeychainErrorKind,
    pub message: &'static str,
}

/// Custody identity or slot conflict during Keychain migration.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct KeyCustodyConflictError(pub String);

/// Returns true when an error came from a Keychain custody conflict rather than
/// a transient Keychain or lock error.
pub fn is_custody_conflict_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<KeyCustodyConflictError>().is_some()
}

/// Maps any custody inspection failure to a plain-English user message with no
/// raw OSStatus codes or file paths.
pub fn plain_custody_error_message(err: &anyhow::Error) -> String {
    if let Some(plain) = err.downcast_ref::<PlainKeychainError>() {
        return plain.message.to_string();
    }
    MSG_CUSTODY_MARKER_UNREADABLE.to_string()
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn map_macos_keychain_status(status: i32) -> PlainKeychainError {
    match status {
        ERR_SEC_MISSING_ENTITLEMENT => PlainKeychainError {
            kind: KeychainErrorKind::Unentitled,
            message: MSG_KEYCHAIN_UNENTITLED,
        },
        ERR_SEC_INTERACTION_NOT_ALLOWED => PlainKeychainError {
            kind: KeychainErrorKind::Locked,
            message: MSG_KEYCHAIN_LOCKED,
        },
        ERR_SEC_NOT_AVAILABLE | ERR_SEC_NO_DEFAULT_KEYCHAIN => PlainKeychainError {
            kind: KeychainErrorKind::Unavailable,
            message: MSG_KEYCHAIN_UNAVAILABLE,
        },
        ERR_SEC_USER_CANCELED | ERR_SEC_AUTH_FAILED => PlainKeychainError {
            kind: KeychainErrorKind::AccessDenied,
            message: MSG_KEYCHAIN_ACCESS_DENIED,
        },
        _ => PlainKeychainError {
            kind: KeychainErrorKind::Other,
            message: MSG_KEYCHAIN_OPERATION_FAILED,
        },
    }
}

#[cfg(target_os = "macos")]
fn macos_keychain_status_error(operation: &'static str, status: i32) -> anyhow::Error {
    tracing::debug!(
        operation,
        os_status = status,
        "macOS Keychain operation returned an OSStatus error"
    );
    anyhow::Error::new(map_macos_keychain_status(status))
}

/// Result of inspecting a data root's local custody marker against Keychain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyCustodyCheck {
    pub status: KeyCustodyStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_node_did: Option<String>,
}

/// Result of `node key migrate-keychain`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrateKeychainResult {
    pub contract_version: String,
    pub migrated: bool,
    pub already_migrated: bool,
    pub key_backend: KeyBackend,
    pub node_id: String,
    pub node_did: String,
    pub at_rest_root: bool,
    pub message: String,
    pub backup_tip: String,
}

/// One per-node recovery slot visible in the app's iCloud Keychain access group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IcloudSlotSummary {
    pub node_id: String,
    pub node_did: String,
    pub at_rest_root: bool,
}

/// Result of `node key list-icloud`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ListIcloudResult {
    pub contract_version: String,
    pub slots: Vec<IcloudSlotSummary>,
}

/// Selector for `node key adopt-icloud`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdoptSelector {
    pub node_id: Option<String>,
    pub node_did: Option<String>,
}

/// Result of `node key adopt-icloud`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdoptIcloudResult {
    pub contract_version: String,
    pub adopted: bool,
    pub already_adopted: bool,
    pub key_backend: KeyBackend,
    pub node_id: String,
    pub node_did: String,
    pub at_rest_root: bool,
    pub next_step: String,
}

/// Advisory `flock` guard over `<data_root>/keys/.migrate.lock`.
/// `serve` holds a shared lock (`LOCK_SH`); `migrate-keychain`, `adopt-icloud`,
/// and Keychain `restore` hold an exclusive non-blocking lock (`LOCK_EX | LOCK_NB`).
#[cfg(unix)]
pub struct KeyCustodyLock {
    _file: fs::File,
}

#[cfg(not(unix))]
pub struct KeyCustodyLock;

#[cfg(unix)]
impl KeyCustodyLock {
    fn acquire_with_wait(
        data_root: &Path,
        exclusive_nonblocking: bool,
        wait: Option<(std::time::Duration, std::time::Duration)>,
    ) -> Result<Self> {
        use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};

        let keys_dir = data_root.join("keys");
        fs::create_dir_all(&keys_dir)
            .with_context(|| format!("failed to create {}", keys_dir.display()))?;
        let lock_path = keys_dir.join(MIGRATE_LOCK_FILE);
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(crate::private_file::PRIVATE_FILE_MODE)
            .open(&lock_path)
            .with_context(|| format!("failed to open {}", lock_path.display()))?;
        let op = if exclusive_nonblocking {
            libc::LOCK_EX | libc::LOCK_NB
        } else {
            libc::LOCK_SH
        };
        let deadline = wait.map(|(timeout, _)| std::time::Instant::now() + timeout);
        loop {
            // SAFETY: `file` remains open for the lifetime of `KeyCustodyLock`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
            if rc == 0 {
                return Ok(Self { _file: file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if exclusive_nonblocking && err.kind() == std::io::ErrorKind::WouldBlock {
                if let (Some((_, interval)), Some(deadline)) = (wait, deadline) {
                    let now = std::time::Instant::now();
                    if now < deadline {
                        let step = interval.min(deadline.saturating_duration_since(now));
                        if !step.is_zero() {
                            std::thread::sleep(step);
                        }
                        continue;
                    }
                }
                bail!("TinyCloud Node is currently running or migrating keys in this data directory. Stop the node first, then try again.");
            }
            return Err(err).with_context(|| format!("failed to lock {}", lock_path.display()));
        }
    }
}

#[cfg(not(unix))]
impl KeyCustodyLock {
    fn acquire_with_wait(
        _data_root: &Path,
        _exclusive_nonblocking: bool,
        _wait: Option<(std::time::Duration, std::time::Duration)>,
    ) -> Result<Self> {
        Ok(Self)
    }
}

/// Acquires a shared lock held for the lifetime of `serve` so key migration
/// never overlaps an active server process.
pub fn acquire_key_serve_lock(data_root: &Path) -> Result<KeyCustodyLock> {
    KeyCustodyLock::acquire_with_wait(data_root, false, None)
}

/// Acquires an exclusive non-blocking lock for key migration, restore, or
/// iCloud slot adoption.
pub fn acquire_key_migration_lock(data_root: &Path) -> Result<KeyCustodyLock> {
    KeyCustodyLock::acquire_with_wait(data_root, true, None)
}

pub fn custody_marker_path(data_root: &Path) -> PathBuf {
    data_root.join("keys").join(CUSTODY_MARKER_FILE)
}

pub fn is_valid_node_id(node_id: &str) -> bool {
    node_id.len() == NODE_ID_BYTES * 2
        && node_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn generate_node_id() -> String {
    let mut bytes = [0u8; NODE_ID_BYTES];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn keychain_slot_account(node_id: &str) -> String {
    format!("{KEYCHAIN_SLOT_PREFIX}{node_id}")
}

pub fn parse_keychain_slot_account(account: &str) -> Option<&str> {
    let suffix = account.strip_prefix(KEYCHAIN_SLOT_PREFIX)?;
    if is_valid_node_id(suffix) {
        Some(suffix)
    } else {
        None
    }
}

/// Validates that an Apple Team ID consists of 10 ASCII uppercase alphanumeric characters.
pub fn is_valid_apple_team_id(team_id: &str) -> bool {
    team_id.len() == 10
        && team_id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Validates that a keychain access group string matches `<10-char-TeamID>.xyz.tinycloud.node`.
pub fn is_valid_team_access_group(group: &str) -> bool {
    let suffix = format!(".{SERVICE_LABEL}");
    let Some(team_id) = group.strip_suffix(&suffix) else {
        return false;
    };
    is_valid_apple_team_id(team_id)
}

pub fn read_custody_marker(data_root: &Path) -> Result<Option<KeyCustodyMarker>> {
    let path = custody_marker_path(data_root);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", path.display()));
        }
    };
    let marker: KeyCustodyMarker =
        json::from_slice(&bytes).with_context(|| format!("failed to parse {}", path.display()))?;
    if marker.version != CUSTODY_MARKER_VERSION {
        bail!("unsupported key custody marker version {}", marker.version);
    }
    if marker.backend != KeyBackend::MacosKeychain {
        bail!("unsupported key custody backend {:?}", marker.backend);
    }
    if !is_valid_node_id(&marker.node_id) {
        bail!("invalid nodeId in {}", path.display());
    }
    if marker.node_did.trim().is_empty() {
        bail!("missing nodeDid in {}", path.display());
    }
    Ok(Some(marker))
}

fn write_custody_marker(data_root: &Path, marker: &KeyCustodyMarker) -> Result<()> {
    let path = custody_marker_path(data_root);
    ensure_parent_dir(&path)?;
    write_private_json_file(&path, marker)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeychainLookup {
    Found(Vec<u8>),
    Missing,
    EntitlementMissing,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeychainAddResult {
    Added,
    Duplicate,
    EntitlementMissing,
}

trait KeychainStore {
    fn check_entitlement(&self) -> Result<bool>;
    fn lookup(&self, slot: KeySlot, account: &str) -> Result<KeychainLookup>;
    fn add_only(&self, slot: KeySlot, account: &str, secret: &[u8]) -> Result<KeychainAddResult>;
    fn list_accounts(&self, slot: KeySlot) -> Result<Vec<String>>;
}

fn store_secret_add_only_verified(
    store: &dyn KeychainStore,
    slot: KeySlot,
    account: &str,
    secret: &[u8],
) -> Result<()> {
    slot.check_len(secret)?;
    match store.add_only(slot, account, secret)? {
        KeychainAddResult::Added => {}
        KeychainAddResult::Duplicate => match store.lookup(slot, account)? {
            KeychainLookup::Found(existing) => {
                let existing = Zeroizing::new(existing);
                if existing.as_slice().ct_eq(secret).unwrap_u8() != 1 {
                    return Err(anyhow::Error::new(KeyCustodyConflictError(format!(
                        "macOS Keychain already holds a different {} in slot {}; refusing to overwrite an existing synced key",
                        slot.noun(),
                        account
                    ))));
                }
            }
            KeychainLookup::Missing => {
                bail!(
                    "macOS Keychain reported an existing {} in slot {} but it could not be read back",
                    slot.noun(),
                    account
                );
            }
            KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
        },
        KeychainAddResult::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
    }

    match store.lookup(slot, account)? {
        KeychainLookup::Found(readback) => {
            let readback = Zeroizing::new(readback);
            if readback.as_slice().ct_eq(secret).unwrap_u8() != 1 {
                bail!(
                    "macOS Keychain read-back verification failed for {} in slot {}",
                    slot.noun(),
                    account
                );
            }
            Ok(())
        }
        KeychainLookup::Missing => bail!(
            "macOS Keychain read-back verification could not find {} in slot {}",
            slot.noun(),
            account
        ),
        KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
    }
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct PlatformKeychainStore;

#[cfg(target_os = "macos")]
impl KeychainStore for PlatformKeychainStore {
    fn check_entitlement(&self) -> Result<bool> {
        Ok(pinned_keychain_access_group().is_some())
    }

    fn lookup(&self, slot: KeySlot, account: &str) -> Result<KeychainLookup> {
        let Some(access_group) = pinned_keychain_access_group() else {
            return Ok(KeychainLookup::EntitlementMissing);
        };
        let query = macos_lookup_query(slot.keychain_service(), account, access_group);
        let mut result: CFTypeRef = std::ptr::null_mut();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        match status {
            0 => {
                let secret = macos_copy_result_bytes(result)?;
                slot.check_len(&secret)?;
                Ok(KeychainLookup::Found(secret))
            }
            s if s == errSecItemNotFound => Ok(KeychainLookup::Missing),
            s if s == ERR_SEC_MISSING_ENTITLEMENT => Ok(KeychainLookup::EntitlementMissing),
            s => Err(macos_keychain_status_error("lookup", s)),
        }
    }

    fn add_only(&self, slot: KeySlot, account: &str, secret: &[u8]) -> Result<KeychainAddResult> {
        let Some(access_group) = pinned_keychain_access_group() else {
            return Ok(KeychainAddResult::EntitlementMissing);
        };
        let add_query = macos_add_query(
            slot.keychain_service(),
            account,
            slot.keychain_label(),
            secret,
            access_group,
        );
        let status = unsafe { SecItemAdd(add_query.as_concrete_TypeRef(), std::ptr::null_mut()) };
        match status {
            0 => Ok(KeychainAddResult::Added),
            s if s == errSecDuplicateItem => Ok(KeychainAddResult::Duplicate),
            s if s == ERR_SEC_MISSING_ENTITLEMENT => Ok(KeychainAddResult::EntitlementMissing),
            s => Err(macos_keychain_status_error("write", s)),
        }
    }

    fn list_accounts(&self, slot: KeySlot) -> Result<Vec<String>> {
        let Some(access_group) = pinned_keychain_access_group() else {
            bail!("{MSG_KEYCHAIN_UNENTITLED}");
        };
        let query = macos_list_query(slot.keychain_service(), access_group);
        let mut result: CFTypeRef = std::ptr::null_mut();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        match status {
            0 => macos_copy_account_list(result),
            s if s == errSecItemNotFound => Ok(Vec::new()),
            s if s == ERR_SEC_MISSING_ENTITLEMENT => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
            s => Err(macos_keychain_status_error("list", s)),
        }
    }
}

#[cfg(not(target_os = "macos"))]
#[derive(Default)]
struct PlatformKeychainStore;

#[cfg(not(target_os = "macos"))]
impl KeychainStore for PlatformKeychainStore {
    fn check_entitlement(&self) -> Result<bool> {
        Ok(false)
    }

    fn lookup(&self, _slot: KeySlot, _account: &str) -> Result<KeychainLookup> {
        Ok(KeychainLookup::EntitlementMissing)
    }

    fn add_only(
        &self,
        _slot: KeySlot,
        _account: &str,
        _secret: &[u8],
    ) -> Result<KeychainAddResult> {
        Ok(KeychainAddResult::EntitlementMissing)
    }

    fn list_accounts(&self, _slot: KeySlot) -> Result<Vec<String>> {
        bail!("{MSG_KEYCHAIN_UNENTITLED}")
    }
}

/// Returns whether the current binary carries the pinned macOS Keychain access
/// group entitlement (`<TEAMID>.xyz.tinycloud.node`). Always `false` off macOS.
pub fn is_macos_keychain_entitled() -> bool {
    PlatformKeychainStore.check_entitlement().unwrap_or(false)
}

/// The at-rest root held by the key provider ([`KeySlot::AtRestRoot`]).
/// Debug shows no key material.
pub struct AtRestRootState {
    pub backend: KeyBackend,
    /// Where the root is kept, for operators.
    pub location: String,
    pub root: Option<Zeroizing<[u8; AT_REST_ROOT_LEN]>>,
    /// The root was generated by this call.
    pub created: bool,
}

impl std::fmt::Debug for AtRestRootState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestRootState")
            .field("backend", &self.backend)
            .field("location", &self.location)
            .field("root", &self.root.is_some())
            .field("created", &self.created)
            .finish()
    }
}

pub trait KeyProvider: Send + Sync {
    fn backend(&self) -> KeyBackend;
    /// Where the identity is stored, for operators. Never key material.
    fn location(&self) -> String;
    fn load_secret(&self) -> Result<Option<Vec<u8>>>;
    fn store_secret(&self, secret: &[u8]) -> Result<()>;
    fn delete_secret(&self) -> Result<()>;
}

/// The backend that keeps `data_root`'s keys. Both slots always use the
/// same one.
///
/// Precedence:
/// 1. If `<data_root>/keys/custody.json` pins `macos-keychain`, always return
///    `KeyBackend::MacosKeychain` (even if leftover encrypted files remain).
/// 2. Else if `<data_root>/keys/identity.key.enc` exists, return
///    `KeyBackend::EncryptedFile`.
/// 3. Else on macOS: if this binary carries the pinned keychain access group
///    entitlement (`<TEAMID>.xyz.tinycloud.node`), return
///    `KeyBackend::MacosKeychain`; otherwise `KeyBackend::EncryptedFile`.
/// 4. Elsewhere: `KeyBackend::EncryptedFile`.
pub fn provider_backend(data_root: &Path) -> Result<KeyBackend> {
    provider_backend_with_store(data_root, &PlatformKeychainStore)
}

fn provider_backend_with_store(data_root: &Path, store: &dyn KeychainStore) -> Result<KeyBackend> {
    if let Some(marker) = read_custody_marker(data_root)? {
        return Ok(marker.backend);
    }
    if EncryptedFileProvider::new(data_root, KeySlot::Identity).has_secret() {
        return Ok(KeyBackend::EncryptedFile);
    }
    if store.check_entitlement()? {
        Ok(KeyBackend::MacosKeychain)
    } else {
        #[cfg(target_os = "macos")]
        tracing::info!(
            keys_dir = %data_root.join("keys").display(),
            "this binary has no keychain-access-group entitlement; node keys are kept in encrypted files"
        );
        Ok(KeyBackend::EncryptedFile)
    }
}

/// Inspects a data root's local custody marker against Keychain reachability.
/// Returns `Ok(None)` when the data root is not pinned to macOS Keychain.
pub fn inspect_key_custody(data_root: &Path) -> Result<Option<KeyCustodyCheck>> {
    inspect_key_custody_with_store(data_root, &PlatformKeychainStore)
}

fn inspect_key_custody_with_store(
    data_root: &Path,
    store: &dyn KeychainStore,
) -> Result<Option<KeyCustodyCheck>> {
    let Some(marker) = read_custody_marker(data_root)? else {
        return Ok(None);
    };
    let account = keychain_slot_account(&marker.node_id);
    match store.lookup(KeySlot::Identity, &account)? {
        KeychainLookup::EntitlementMissing => Ok(Some(KeyCustodyCheck {
            status: KeyCustodyStatus::Unentitled,
            message: Some(MSG_KEYCHAIN_UNENTITLED.to_string()),
            node_id: Some(marker.node_id),
            expected_node_did: Some(marker.node_did),
        })),
        KeychainLookup::Missing => Ok(Some(KeyCustodyCheck {
            status: KeyCustodyStatus::KeyMissing,
            message: Some(MSG_KEYCHAIN_KEY_MISSING.to_string()),
            node_id: Some(marker.node_id),
            expected_node_did: Some(marker.node_did),
        })),
        KeychainLookup::Found(secret_bytes) => {
            let secret = StaticSecret::new(secret_bytes).map_err(|bytes| {
                anyhow!(
                    "stored identity secret must be at least 32 bytes, got {}",
                    bytes.len()
                )
            })?;
            let actual_did = secret.node_did();
            if actual_did != marker.node_did {
                return Ok(Some(KeyCustodyCheck {
                    status: KeyCustodyStatus::DidMismatch,
                    message: Some(format!(
                        "macOS Keychain holds a different node identity ({actual_did}) than expected ({}); restore from backup with: tinycloud node key restore <backup-file>.",
                        marker.node_did
                    )),
                    node_id: Some(marker.node_id),
                    expected_node_did: Some(marker.node_did),
                }));
            }
            match store.lookup(KeySlot::AtRestRoot, &account)? {
                KeychainLookup::Found(_) => {}
                KeychainLookup::Missing => {
                    return Ok(Some(KeyCustodyCheck {
                        status: KeyCustodyStatus::KeyMissing,
                        message: Some(MSG_KEYCHAIN_KEY_MISSING.to_string()),
                        node_id: Some(marker.node_id),
                        expected_node_did: Some(marker.node_did),
                    }));
                }
                KeychainLookup::EntitlementMissing => {
                    return Ok(Some(KeyCustodyCheck {
                        status: KeyCustodyStatus::Unentitled,
                        message: Some(MSG_KEYCHAIN_UNENTITLED.to_string()),
                        node_id: Some(marker.node_id),
                        expected_node_did: Some(marker.node_did),
                    }));
                }
            }
            Ok(Some(KeyCustodyCheck {
                status: KeyCustodyStatus::Ok,
                message: None,
                node_id: Some(marker.node_id),
                expected_node_did: Some(marker.node_did),
            }))
        }
    }
}

/// Atomically migrates local encrypted node keys (`<data_root>/keys/`) into a
/// per-node iCloud Keychain recovery slot, verifying read-back and writing
/// `custody.json` before removing local encrypted key files.
pub fn migrate_to_macos_keychain(
    keys: Option<&KeysConfig>,
    data_root: &Path,
) -> Result<MigrateKeychainResult> {
    migrate_to_macos_keychain_with_store_and_wait(keys, data_root, &PlatformKeychainStore, None)
}

/// Atomically migrates local encrypted node keys (`<data_root>/keys/`) into a
/// per-node iCloud Keychain recovery slot, waiting up to `lock_wait` for any
/// shutting-down server process to release `.migrate.lock`.
pub fn migrate_to_macos_keychain_with_wait(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    lock_wait: std::time::Duration,
) -> Result<MigrateKeychainResult> {
    migrate_to_macos_keychain_with_store_and_wait(
        keys,
        data_root,
        &PlatformKeychainStore,
        Some((lock_wait, std::time::Duration::from_millis(100))),
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn migrate_to_macos_keychain_with_store(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    store: &dyn KeychainStore,
) -> Result<MigrateKeychainResult> {
    migrate_to_macos_keychain_with_store_and_wait(keys, data_root, store, None)
}

fn migrate_to_macos_keychain_with_store_and_wait(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    store: &dyn KeychainStore,
    lock_wait: Option<(std::time::Duration, std::time::Duration)>,
) -> Result<MigrateKeychainResult> {
    if env::var_os(STATIC_ENV_KEY).is_some() {
        bail!("{STATIC_ENV_KEY} is set, so the node identity comes from the environment; unset it before migrating keys to macOS Keychain")
    }
    match keys.map(|keys| &keys.source) {
        None | Some(Keys::Auto) | Some(Keys::Provider) => {}
        Some(_) => bail!(
            "keys.type is not \"provider\" or \"auto\", so the node identity is not kept by the key provider"
        ),
    }

    let _lock = KeyCustodyLock::acquire_with_wait(data_root, true, lock_wait)?;

    if !store.check_entitlement()? {
        bail!("{MSG_KEYCHAIN_UNENTITLED}");
    }

    let id_file = EncryptedFileProvider::new(data_root, KeySlot::Identity);
    let at_rest_file = EncryptedFileProvider::new(data_root, KeySlot::AtRestRoot);
    let existing_marker = read_custody_marker(data_root)?;

    if !id_file.has_secret() && !at_rest_file.has_secret() {
        if let Some(mut marker) = existing_marker {
            let account = keychain_slot_account(&marker.node_id);
            match store.lookup(KeySlot::Identity, &account)? {
                KeychainLookup::Found(bytes) => {
                    let secret = StaticSecret::new(bytes).map_err(|b| {
                        anyhow!(
                            "stored identity secret must be at least 32 bytes, got {}",
                            b.len()
                        )
                    })?;
                    let actual_did = secret.node_did();
                    if actual_did != marker.node_did {
                        return Err(anyhow::Error::new(KeyCustodyConflictError(format!(
                            "macOS Keychain holds a different node identity ({actual_did}) than expected ({})",
                            marker.node_did
                        ))));
                    }
                    if let Some(keys) = keys {
                        keys.check_node_did(&actual_did)?;
                    }
                    match store.lookup(KeySlot::AtRestRoot, &account)? {
                        KeychainLookup::Found(_) => {}
                        KeychainLookup::Missing => bail!("{MSG_KEYCHAIN_KEY_MISSING}"),
                        KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
                    }
                    if !marker.at_rest_root_stored {
                        marker.at_rest_root_stored = true;
                        write_custody_marker(data_root, &marker)?;
                    }
                    return Ok(MigrateKeychainResult {
                        contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION
                            .to_string(),
                        migrated: false,
                        already_migrated: true,
                        key_backend: KeyBackend::MacosKeychain,
                        node_id: marker.node_id,
                        node_did: marker.node_did,
                        at_rest_root: true,
                        message: MSG_MIGRATION_ALREADY_MIGRATED.to_string(),
                        backup_tip: MSG_MIGRATION_BACKUP_TIP.to_string(),
                    });
                }
                KeychainLookup::Missing => bail!("{MSG_KEYCHAIN_KEY_MISSING}"),
                KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
            }
        }
        bail!(
            "no local encrypted node keys found in {}",
            data_root.join("keys").display()
        );
    }

    let identity_bytes = Zeroizing::new(
        id_file
            .load_secret()?
            .ok_or_else(|| anyhow!("local encrypted node identity file is missing"))?,
    );
    let identity = StaticSecret::new(identity_bytes.to_vec()).map_err(|bytes| {
        anyhow!(
            "stored identity secret must be at least 32 bytes, got {}",
            bytes.len()
        )
    })?;
    let expected_did = identity.node_did();
    if let Some(keys) = keys {
        keys.check_node_did(&expected_did)?;
    }
    let at_rest_bytes = at_rest_file.load_secret()?.map(Zeroizing::new);

    let (node_id, marker_had_at_rest) = match existing_marker {
        Some(marker) if marker.node_did == expected_did => {
            (marker.node_id, marker.at_rest_root_stored)
        }
        Some(marker) => {
            return Err(anyhow::Error::new(KeyCustodyConflictError(format!(
                "this data directory is already pinned to a different Keychain identity ({}); refusing to replace it with local identity ({expected_did})",
                marker.node_did
            ))));
        }
        None => (generate_node_id(), false),
    };
    let account = keychain_slot_account(&node_id);

    // Add-only store + read-back verification for every slot.
    store_secret_add_only_verified(
        store,
        KeySlot::Identity,
        &account,
        identity_bytes.as_slice(),
    )?;
    if let Some(ref root) = at_rest_bytes {
        store_secret_add_only_verified(store, KeySlot::AtRestRoot, &account, root.as_slice())?;
    } else {
        // Resumed migration after partial file removal keeps the existing Keychain
        // at-rest root; an Option A node that never had one gets a new at-rest
        // root stored add-only so every Keychain slot holds both keys.
        match store.lookup(KeySlot::AtRestRoot, &account)? {
            KeychainLookup::Found(existing_root) => {
                KeySlot::AtRestRoot.check_len(&existing_root)?;
            }
            KeychainLookup::Missing => {
                if marker_had_at_rest {
                    bail!("{MSG_KEYCHAIN_KEY_MISSING}");
                }
                let root = generate_at_rest_root();
                store_secret_add_only_verified(
                    store,
                    KeySlot::AtRestRoot,
                    &account,
                    root.as_slice(),
                )?;
            }
            KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
        }
    }

    // Re-verify DID and at-rest root presence from Keychain read-back before writing custody marker.
    match store.lookup(KeySlot::Identity, &account)? {
        KeychainLookup::Found(readback) => {
            let readback_secret = StaticSecret::new(readback).map_err(|b| {
                anyhow!(
                    "stored identity secret must be at least 32 bytes, got {}",
                    b.len()
                )
            })?;
            if readback_secret.node_did() != expected_did {
                return Err(anyhow::Error::new(KeyCustodyConflictError(
                    "macOS Keychain read-back node DID mismatch; local key files were kept untouched"
                        .to_string(),
                )));
            }
        }
        KeychainLookup::Missing => {
            bail!(
                "macOS Keychain read-back verification failed; local key files were kept untouched"
            );
        }
        KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
    }
    match store.lookup(KeySlot::AtRestRoot, &account)? {
        KeychainLookup::Found(_) => {}
        KeychainLookup::Missing => {
            bail!(
                "macOS Keychain read-back verification failed for at-rest root; local key files were kept untouched"
            );
        }
        KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
    }

    // Write custody marker BEFORE removing any encrypted key file so any
    // interruption after this point resolves cleanly to MacosKeychain.
    let marker = KeyCustodyMarker {
        version: CUSTODY_MARKER_VERSION,
        backend: KeyBackend::MacosKeychain,
        node_id: node_id.clone(),
        node_did: expected_did.clone(),
        at_rest_root_stored: true,
    };
    write_custody_marker(data_root, &marker)?;

    // Remove local encrypted key files (at-rest first, identity last).
    if at_rest_file.has_secret() {
        at_rest_file.delete_secret()?;
    }
    id_file.delete_secret()?;

    let final_backend = provider_backend_with_store(data_root, store)?;
    if final_backend != KeyBackend::MacosKeychain {
        bail!("expected key backend to be macos-keychain after migration, got {final_backend:?}");
    }

    Ok(MigrateKeychainResult {
        contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION.to_string(),
        migrated: true,
        already_migrated: false,
        key_backend: KeyBackend::MacosKeychain,
        node_id,
        node_did: expected_did,
        at_rest_root: true,
        message: MSG_MIGRATION_SUCCESS.to_string(),
        backup_tip: MSG_MIGRATION_BACKUP_TIP.to_string(),
    })
}

/// Lists all per-node iCloud Keychain recovery slots visible to this app.
pub fn list_icloud_slots() -> Result<ListIcloudResult> {
    list_icloud_slots_with_store(&PlatformKeychainStore)
}

fn list_icloud_slots_with_store(store: &dyn KeychainStore) -> Result<ListIcloudResult> {
    if !store.check_entitlement()? {
        bail!("{MSG_KEYCHAIN_UNENTITLED}");
    }
    let accounts = store.list_accounts(KeySlot::Identity)?;
    let mut slots = Vec::new();
    for account in accounts {
        let Some(node_id) = parse_keychain_slot_account(&account) else {
            continue;
        };
        if let KeychainLookup::Found(bytes) = store.lookup(KeySlot::Identity, &account)? {
            let bytes = Zeroizing::new(bytes);
            if let Ok(secret) = StaticSecret::new(bytes.to_vec()) {
                let at_rest_root = matches!(
                    store.lookup(KeySlot::AtRestRoot, &account)?,
                    KeychainLookup::Found(_)
                );
                slots.push(IcloudSlotSummary {
                    node_id: node_id.to_string(),
                    node_did: secret.node_did(),
                    at_rest_root,
                });
            }
        }
    }
    slots.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    slots.dedup_by(|a, b| a.node_id == b.node_id);
    Ok(ListIcloudResult {
        contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION.to_string(),
        slots,
    })
}

/// Explicitly adopts a synced per-node iCloud Keychain recovery slot into a
/// clean local data root ("Move my node to this Mac").
pub fn adopt_icloud_slot(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    selector: &AdoptSelector,
) -> Result<AdoptIcloudResult> {
    adopt_icloud_slot_with_store(keys, data_root, selector, &PlatformKeychainStore)
}

fn adopt_icloud_slot_with_store(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    selector: &AdoptSelector,
    store: &dyn KeychainStore,
) -> Result<AdoptIcloudResult> {
    if env::var_os(STATIC_ENV_KEY).is_some() {
        bail!("{STATIC_ENV_KEY} is set, so the node identity comes from the environment; unset it before adopting a Keychain node")
    }
    match keys.map(|keys| &keys.source) {
        None | Some(Keys::Auto) | Some(Keys::Provider) => {}
        Some(_) => bail!(
            "keys.type is not \"provider\" or \"auto\", so the node identity is not kept by the key provider"
        ),
    }

    let _lock = acquire_key_migration_lock(data_root)?;

    let listed = list_icloud_slots_with_store(store)?;
    if listed.slots.is_empty() {
        bail!("no TinyCloud Node recovery keys were found in macOS Keychain. Sign in to iCloud Keychain or restore from backup with: tinycloud node key restore <backup-file>.");
    }

    let matching: Vec<&IcloudSlotSummary> = listed
        .slots
        .iter()
        .filter(|slot| {
            selector
                .node_id
                .as_deref()
                .map(|id| slot.node_id == id)
                .unwrap_or(true)
                && selector
                    .node_did
                    .as_deref()
                    .map(|did| slot.node_did == did)
                    .unwrap_or(true)
        })
        .collect();

    let chosen = match matching.as_slice() {
        [only] => *only,
        [] => bail!("no matching TinyCloud Node recovery key was found in macOS Keychain"),
        many => {
            let dids: Vec<&str> = many.iter().map(|s| s.node_did.as_str()).collect();
            bail!(
                "found {} TinyCloud Node recovery keys in macOS Keychain ({}); pass --node-did <did> to choose which node to move to this Mac",
                many.len(),
                dids.join(", ")
            );
        }
    };

    if let Some(keys) = keys {
        keys.check_node_did(&chosen.node_did)?;
    }

    if !chosen.at_rest_root {
        bail!("{MSG_ICLOUD_SYNCING_TRY_AGAIN}");
    }

    if let Some(mut existing) = read_custody_marker(data_root)? {
        if existing.node_id == chosen.node_id && existing.node_did == chosen.node_did {
            if !existing.at_rest_root_stored {
                existing.at_rest_root_stored = true;
                write_custody_marker(data_root, &existing)?;
            }
            return Ok(AdoptIcloudResult {
                contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION.to_string(),
                adopted: false,
                already_adopted: true,
                key_backend: KeyBackend::MacosKeychain,
                node_id: existing.node_id,
                node_did: existing.node_did,
                at_rest_root: true,
                next_step: MSG_ADOPT_NEXT_STEP.to_string(),
            });
        }
        bail!(
            "this Mac already has a TinyCloud Node identity ({}); refusing to replace it",
            existing.node_did
        );
    }

    if EncryptedFileProvider::new(data_root, KeySlot::Identity).has_secret()
        || EncryptedFileProvider::new(data_root, KeySlot::AtRestRoot).has_secret()
    {
        bail!("this Mac already has local encrypted node keys; refusing to replace them");
    }

    let marker = KeyCustodyMarker {
        version: CUSTODY_MARKER_VERSION,
        backend: KeyBackend::MacosKeychain,
        node_id: chosen.node_id.clone(),
        node_did: chosen.node_did.clone(),
        at_rest_root_stored: true,
    };
    write_custody_marker(data_root, &marker)?;

    Ok(AdoptIcloudResult {
        contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION.to_string(),
        adopted: true,
        already_adopted: false,
        key_backend: KeyBackend::MacosKeychain,
        node_id: chosen.node_id.clone(),
        node_did: chosen.node_did.clone(),
        at_rest_root: true,
        next_step: MSG_ADOPT_NEXT_STEP.to_string(),
    })
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacosStoreOutcome {
    Stored,
    Duplicate,
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
enum MacosLookupOutcome {
    Found(Vec<u8>),
    Missing,
    EntitlementMissing,
}

pub fn default_backup_path(data_root: &Path) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or_default();
    data_root
        .join("backups")
        .join(format!("node-key-{stamp}.bundle"))
}

/// The node identity `keys` resolves to. With `keys.expected_node_did` set,
/// any other DID is an error, so no caller (serve, the control plane, link,
/// tunnel, backup) can use or report it.
pub fn resolve_identity_state(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    purpose: IdentityPurpose,
) -> Result<IdentityState> {
    let state = resolve_identity_source(keys.map(|keys| &keys.source), data_root, purpose)?;
    if let (Some(keys), Some(node_did)) = (keys, state.node_did.as_deref()) {
        keys.check_node_did(node_did)?;
    }
    Ok(state)
}

fn resolve_identity_source(
    keys: Option<&Keys>,
    data_root: &Path,
    purpose: IdentityPurpose,
) -> Result<IdentityState> {
    if let Some(secret) = resolve_static_env_secret()? {
        return Ok(static_state(IdentitySourceKind::StaticEnv, secret));
    }

    match keys {
        Some(Keys::Static(static_cfg)) => {
            let secret = StaticSecret::try_from(static_cfg.clone())
                .map_err(|err| anyhow!(err))
                .context("failed to load static identity secret from config")?;
            Ok(static_state(IdentitySourceKind::StaticConfig, secret))
        }
        None | Some(Keys::Auto) => resolve_auto_state(data_root, purpose),
        Some(Keys::Provider) => resolve_provider_state(data_root, purpose),
        #[cfg(feature = "dstack")]
        Some(Keys::Dstack) => resolve_dstack_state(purpose),
        #[cfg(feature = "dstack")]
        Some(Keys::DstackKmsEpoch(source)) => resolve_kms_epoch_state(&source.legacy, purpose),
    }
}

/// A probe reports the root only once serve fetched it, so status calls
/// never reach the KMS; serve and backup fetch it (once per process).
#[cfg(feature = "dstack")]
fn resolve_kms_epoch_state(
    legacy: &crate::config::LegacyKmsEpoch,
    purpose: IdentityPurpose,
) -> Result<IdentityState> {
    let secret = match purpose {
        IdentityPurpose::Probe => crate::dstack_kms::fetched_node_root(),
        IdentityPurpose::Serve | IdentityPurpose::Backup => Some(
            block_on_async(crate::dstack_kms::node_root(legacy))
                .context("failed to load the historical KMS epoch node identity")?,
        ),
    };
    let node_did = secret.as_ref().map(StaticSecret::node_did);
    let ready = secret.is_some();
    Ok(identity_state(
        IdentitySourceKind::Dstack,
        secret,
        node_did,
        ready,
        false,
    ))
}

/// Writes the passphrase-sealed backup bundle: the node identity and, when
/// the key provider holds one, the at-rest root.
pub fn backup_identity(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    passphrase: &[u8],
    output: Option<PathBuf>,
) -> Result<BackupResult> {
    #[cfg(feature = "dstack")]
    if let Some(KeysConfig {
        source: Keys::DstackKmsEpoch(_),
        ..
    }) = keys
    {
        bail!(
            "refusing to back up a DstackKmsEpoch identity: it is a migration bridge on an \
             exposed KMS root epoch; re-key the node instead of exporting it"
        );
    }
    let state = resolve_identity_state(keys, data_root, IdentityPurpose::Backup)?;
    let secret = state
        .secret
        .ok_or_else(|| anyhow!("node identity is not ready"))?;
    let node_did = state
        .node_did
        .ok_or_else(|| anyhow!("node identity is not ready"))?;
    let backend = state
        .backend
        .ok_or_else(|| anyhow!("node identity backend unavailable"))?;
    let at_rest = resolve_at_rest_root_state(data_root, IdentityPurpose::Backup)?;
    let node_id = read_custody_marker(data_root)?.map(|m| m.node_id);
    let output_path = output.unwrap_or_else(|| default_backup_path(data_root));
    let bundle = build_backup_bundle_with_node_id(
        &BackupPayload {
            identity_secret: secret.as_bytes().to_vec(),
            at_rest_root: at_rest.root.as_ref().map(|root| root.to_vec()),
        },
        backend,
        &node_did,
        node_id,
        passphrase,
    )?;

    ensure_parent_dir(&output_path)?;
    write_private_json_file(&output_path, &bundle)?;

    Ok(BackupResult {
        contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION.to_string(),
        backup_path: output_path.display().to_string(),
        key_backend: backend,
        node_did,
        at_rest_root: at_rest.root.is_some(),
    })
}

/// The at-rest root the key provider keeps for `data_root`. With
/// [`IdentityPurpose::Serve`] a missing root is generated (32 bytes from the
/// OS RNG) and stored; [`IdentityPurpose::Probe`] and
/// [`IdentityPurpose::Backup`] only load it. Nothing here uses the network.
pub fn resolve_at_rest_root_state(
    data_root: &Path,
    purpose: IdentityPurpose,
) -> Result<AtRestRootState> {
    resolve_at_rest_root_state_with_store(data_root, purpose, &PlatformKeychainStore)
}

fn resolve_at_rest_root_state_with_store(
    data_root: &Path,
    purpose: IdentityPurpose,
    store: &dyn KeychainStore,
) -> Result<AtRestRootState> {
    let _serve_lock = if purpose == IdentityPurpose::Serve {
        Some(acquire_key_serve_lock(data_root)?)
    } else {
        None
    };

    if let Some(marker) = read_custody_marker(data_root)? {
        let account = keychain_slot_account(&marker.node_id);
        let location = format!(
            "macOS keychain item {} / {}",
            KeySlot::AtRestRoot.keychain_service(),
            account
        );
        match store.lookup(KeySlot::AtRestRoot, &account)? {
            KeychainLookup::Found(stored) => {
                KeySlot::AtRestRoot.check_len(&stored)?;
                let stored = Zeroizing::new(stored);
                let mut root = Zeroizing::new([0u8; AT_REST_ROOT_LEN]);
                root.copy_from_slice(&stored);
                return Ok(AtRestRootState {
                    backend: KeyBackend::MacosKeychain,
                    location,
                    root: Some(root),
                    created: false,
                });
            }
            KeychainLookup::EntitlementMissing => {
                if purpose == IdentityPurpose::Probe {
                    return Ok(AtRestRootState {
                        backend: KeyBackend::MacosKeychain,
                        location,
                        root: None,
                        created: false,
                    });
                }
                bail!("{MSG_KEYCHAIN_UNENTITLED}");
            }
            KeychainLookup::Missing => {
                if purpose == IdentityPurpose::Probe {
                    return Ok(AtRestRootState {
                        backend: KeyBackend::MacosKeychain,
                        location,
                        root: None,
                        created: false,
                    });
                }
                bail!("{MSG_KEYCHAIN_KEY_MISSING}");
            }
        }
    }

    let backend = provider_backend_with_store(data_root, store)?;
    if backend == KeyBackend::MacosKeychain {
        // Without a custody marker yet (before identity creation), probe/backup
        // simply report no root.
        let location = format!(
            "macOS keychain item {}",
            KeySlot::AtRestRoot.keychain_service()
        );
        if purpose != IdentityPurpose::Serve {
            return Ok(AtRestRootState {
                backend,
                location,
                root: None,
                created: false,
            });
        }
        bail!("cannot create an at-rest root in macOS Keychain before the node identity is initialized");
    }

    let provider = provider_for(data_root, backend, KeySlot::AtRestRoot)?;
    let location = provider.location();
    if let Some(stored) = provider.load_secret()? {
        let stored = Zeroizing::new(stored);
        let mut root = Zeroizing::new([0u8; AT_REST_ROOT_LEN]);
        root.copy_from_slice(&stored);
        return Ok(AtRestRootState {
            backend,
            location,
            root: Some(root),
            created: false,
        });
    }
    if purpose != IdentityPurpose::Serve {
        return Ok(AtRestRootState {
            backend,
            location,
            root: None,
            created: false,
        });
    }
    let mut root = Zeroizing::new([0u8; AT_REST_ROOT_LEN]);
    OsRng.fill_bytes(root.as_mut_slice());
    provider
        .store_secret(root.as_slice())
        .context("failed to store the at-rest root")?;
    tracing::info!("created the at-rest root at {location}");
    Ok(AtRestRootState {
        backend,
        location,
        root: Some(root),
        created: true,
    })
}

/// Restores a backup bundle into this data root's key provider: the node
/// identity and, when the bundle carries one, the at-rest root.
///
/// Nothing is written while any slot holds a different secret, unless
/// `force` is set on the encrypted-file backend; on macOS Keychain, restore
/// uses add-only per-node slots and never deletes or overwrites a differing
/// synced Keychain item. The node must not be running; restart it afterwards.
pub fn restore_keys(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    bundle_path: &Path,
    passphrase: &[u8],
    force: bool,
) -> Result<RestoreResult> {
    restore_keys_with_store(
        keys,
        data_root,
        bundle_path,
        passphrase,
        force,
        &PlatformKeychainStore,
    )
}

fn restore_keys_with_store(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    bundle_path: &Path,
    passphrase: &[u8],
    force: bool,
    store: &dyn KeychainStore,
) -> Result<RestoreResult> {
    if env::var_os(STATIC_ENV_KEY).is_some() {
        bail!("{STATIC_ENV_KEY} is set, so the node identity comes from the environment; unset it to restore into the key provider")
    }
    match keys.map(|keys| &keys.source) {
        None | Some(Keys::Auto) | Some(Keys::Provider) => {}
        Some(_) => bail!(
            "keys.type is not \"provider\" or \"auto\", so the node identity is not kept by the key provider; restore needs keys.type = \"provider\""
        ),
    }
    let restored = read_backup_bundle(bundle_path, passphrase)?;
    let identity = StaticSecret::new(restored.payload.identity_secret.clone())
        .map_err(|_| anyhow!("the backup bundle's identity secret is shorter than 32 bytes"))?;
    let node_did = identity.node_did();
    if node_did != restored.node_did {
        bail!("the backup bundle's identity does not match its node DID");
    }
    if let Some(keys) = keys {
        keys.check_node_did(&node_did)?;
    }

    let _lock = acquire_key_migration_lock(data_root)?;
    let backend = provider_backend_with_store(data_root, store)?;
    if backend == KeyBackend::MacosKeychain {
        if !store.check_entitlement()? {
            bail!("{MSG_KEYCHAIN_UNENTITLED}");
        }

        let existing_marker = read_custody_marker(data_root)?;
        if let Some(ref marker) = existing_marker {
            if marker.node_did != node_did {
                bail!(
                    "this Mac already holds a different TinyCloud Node identity ({}); refusing to switch it to {node_did}. To move a node onto this Mac, start from a clean data directory and run: tinycloud-node node key adopt-icloud",
                    marker.node_did
                );
            }
        }

        let target_node_id = match existing_marker {
            Some(ref marker) if marker.node_did == node_did => marker.node_id.clone(),
            _ => match restored.node_id.as_deref() {
                Some(id) if is_valid_node_id(id) => id.to_string(),
                _ => generate_node_id(),
            },
        };
        let account = keychain_slot_account(&target_node_id);

        // Pre-check every slot without deleting or overwriting any differing
        // synced item (even when --force is set).
        match store.lookup(KeySlot::Identity, &account)? {
            KeychainLookup::Found(existing) => {
                let existing = Zeroizing::new(existing);
                if existing
                    .as_slice()
                    .ct_eq(restored.payload.identity_secret.as_slice())
                    .unwrap_u8()
                    != 1
                {
                    bail!(
                        "macOS Keychain already holds a different node identity in slot {account}; refusing to overwrite a synced key"
                    );
                }
            }
            KeychainLookup::Missing => {}
            KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
        }
        let existing_at_rest = match store.lookup(KeySlot::AtRestRoot, &account)? {
            KeychainLookup::Found(existing) => {
                let existing = Zeroizing::new(existing);
                if let Some(ref root) = restored.payload.at_rest_root {
                    if existing.as_slice().ct_eq(root.as_slice()).unwrap_u8() != 1 {
                        bail!(
                            "macOS Keychain already holds a different at-rest root in slot {account}; refusing to overwrite a synced key"
                        );
                    }
                } else {
                    KeySlot::AtRestRoot.check_len(&existing)?;
                }
                true
            }
            KeychainLookup::Missing => false,
            KeychainLookup::EntitlementMissing => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
        };

        store_secret_add_only_verified(
            store,
            KeySlot::Identity,
            &account,
            restored.payload.identity_secret.as_slice(),
        )
        .context("failed to restore the identity secret")?;

        let has_at_rest = if let Some(ref root) = restored.payload.at_rest_root {
            store_secret_add_only_verified(store, KeySlot::AtRestRoot, &account, root.as_slice())
                .context("failed to restore the at-rest root")?;
            true
        } else if existing_at_rest {
            true
        } else if existing_marker
            .as_ref()
            .is_some_and(|m| m.at_rest_root_stored)
        {
            false
        } else {
            let root = generate_at_rest_root();
            store_secret_add_only_verified(store, KeySlot::AtRestRoot, &account, root.as_slice())
                .context("failed to create the at-rest root")?;
            true
        };

        let at_rest_root_stored = existing_marker
            .as_ref()
            .map(|m| m.at_rest_root_stored)
            .unwrap_or(false)
            || has_at_rest;
        let marker = KeyCustodyMarker {
            version: CUSTODY_MARKER_VERSION,
            backend: KeyBackend::MacosKeychain,
            node_id: target_node_id,
            node_did: node_did.clone(),
            at_rest_root_stored,
        };
        write_custody_marker(data_root, &marker)?;

        return Ok(RestoreResult {
            contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION.to_string(),
            key_backend: backend,
            node_did,
            at_rest_root: has_at_rest,
            next_step: "tinycloud-node node service restart".to_owned(),
        });
    }

    let identity_provider = provider_for(data_root, backend, KeySlot::Identity)?;
    let root_provider = provider_for(data_root, backend, KeySlot::AtRestRoot)?;
    let wanted: Vec<(&dyn KeyProvider, KeySlot, &[u8])> = std::iter::once((
        identity_provider.as_ref(),
        KeySlot::Identity,
        restored.payload.identity_secret.as_slice(),
    ))
    .chain(
        restored
            .payload
            .at_rest_root
            .as_deref()
            .map(|root| (root_provider.as_ref(), KeySlot::AtRestRoot, root)),
    )
    .collect();

    // Check every slot before writing any.
    let mut writes = Vec::new();
    for (provider, slot, secret) in wanted {
        match provider.load_secret()?.map(Zeroizing::new) {
            Some(existing) if existing.as_slice() == secret => {}
            Some(_) if !force => {
                let held = match slot {
                    KeySlot::Identity => format!(
                        "a different node identity ({})",
                        identity_provider
                            .load_secret()?
                            .map(Zeroizing::new)
                            .and_then(|existing| StaticSecret::new(existing.to_vec()).ok())
                            .map(|existing| existing.node_did())
                            .unwrap_or_default()
                    ),
                    KeySlot::AtRestRoot => "a different at-rest root".to_owned(),
                };
                bail!(
                    "{} holds {held}; nothing was restored. Pass --force to replace it",
                    provider.location()
                )
            }
            _ => writes.push((provider, slot, secret)),
        }
    }
    for (provider, slot, secret) in writes {
        provider
            .store_secret(secret)
            .with_context(|| format!("failed to restore the {}", slot.noun()))?;
    }

    Ok(RestoreResult {
        contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION.to_string(),
        key_backend: backend,
        node_did,
        at_rest_root: restored.payload.at_rest_root.is_some(),
        next_step: "tinycloud-node node service restart".to_owned(),
    })
}

pub fn identity_snapshot(state: &IdentityState) -> IdentitySnapshot {
    IdentitySnapshot {
        contract_version: crate::node_control::paths::CONTROL_CONTRACT_VERSION.to_string(),
        identity_ready: state.identity_ready,
        key_backend: state.backend,
        node_did: state.node_did.clone(),
    }
}

pub fn identity_did(secret: &StaticSecret) -> String {
    secret.node_did()
}

pub fn provider_for(
    data_root: &Path,
    backend: KeyBackend,
    slot: KeySlot,
) -> Result<Box<dyn KeyProvider>> {
    match backend {
        KeyBackend::MacosKeychain => {
            #[cfg(target_os = "macos")]
            {
                Ok(Box::new(MacosKeychainProvider::new(data_root, slot)?))
            }

            #[cfg(not(target_os = "macos"))]
            {
                bail!("macOS keychain backend is unavailable on this platform")
            }
        }
        KeyBackend::EncryptedFile => Ok(Box::new(EncryptedFileProvider::new(data_root, slot))),
        KeyBackend::Static => bail!("static secrets are not a provider backend"),
        KeyBackend::Dstack => bail!("dstack is not a provider backend"),
    }
}

fn resolve_static_env_secret() -> Result<Option<StaticSecret>> {
    match env::var(STATIC_ENV_KEY) {
        Ok(rendered) => {
            let decoded = base64::decode_config(rendered.trim(), base64::URL_SAFE_NO_PAD)
                .context("failed to decode TINYCLOUD_KEYS_SECRET as url-safe base64")?;
            Ok(Some(StaticSecret::new(decoded).map_err(|bytes| {
                anyhow!(
                    "static identity secret must be at least 32 bytes, got {}",
                    bytes.len()
                )
            })?))
        }
        Err(env::VarError::NotPresent) => Ok(None),
        Err(err) => Err(err).context("failed to read TINYCLOUD_KEYS_SECRET"),
    }
}

fn static_state(source: IdentitySourceKind, secret: StaticSecret) -> IdentityState {
    let node_did = secret.node_did();
    identity_state(source, Some(secret), Some(node_did), true, false)
}

fn resolve_auto_state(data_root: &Path, purpose: IdentityPurpose) -> Result<IdentityState> {
    #[cfg(feature = "dstack")]
    {
        match env::var("TINYCLOUD_TEE_MODE").ok().as_deref() {
            Some("dstack") => return resolve_dstack_state(purpose),
            Some("off") => return resolve_provider_state(data_root, purpose),
            _ => {
                if crate::dstack::is_available() {
                    ::tracing::info!("dstack socket detected, using TEE key derivation");
                    return resolve_dstack_state(purpose);
                }
            }
        }
    }

    resolve_provider_state(data_root, purpose)
}

#[cfg(feature = "dstack")]
fn resolve_dstack_state(purpose: IdentityPurpose) -> Result<IdentityState> {
    #[cfg(feature = "dstack")]
    {
        match block_on_async(crate::dstack::get_key("tinycloud/keys/primary")) {
            Ok(key_bytes) => {
                let secret = StaticSecret::new(key_bytes)
                    .map_err(|bytes| anyhow!("dstack key too short: {} bytes", bytes.len()))?;
                let node_did = secret.node_did();
                Ok(identity_state(
                    IdentitySourceKind::Dstack,
                    Some(secret),
                    Some(node_did),
                    true,
                    false,
                ))
            }
            Err(err) => match purpose {
                IdentityPurpose::Probe => Ok(identity_state(
                    IdentitySourceKind::Dstack,
                    None,
                    None,
                    false,
                    false,
                )),
                IdentityPurpose::Serve | IdentityPurpose::Backup => {
                    Err(err).context("failed to load dstack node identity key")
                }
            },
        }
    }

    #[cfg(not(feature = "dstack"))]
    {
        match purpose {
            IdentityPurpose::Probe => Ok(identity_state(
                IdentitySourceKind::Dstack,
                None,
                None,
                false,
                false,
            )),
            IdentityPurpose::Serve | IdentityPurpose::Backup => {
                bail!("dstack support is not enabled in this build")
            }
        }
    }
}

fn resolve_provider_state(data_root: &Path, purpose: IdentityPurpose) -> Result<IdentityState> {
    resolve_provider_state_with_store(data_root, purpose, &PlatformKeychainStore)
}

fn resolve_provider_state_with_store(
    data_root: &Path,
    purpose: IdentityPurpose,
    store: &dyn KeychainStore,
) -> Result<IdentityState> {
    let _serve_lock = if purpose == IdentityPurpose::Serve {
        Some(acquire_key_serve_lock(data_root)?)
    } else {
        None
    };

    // If this data root is pinned to macOS Keychain via custody.json, enforce
    // fail-closed lookups — never silently generate a new identity or fall back
    // to encrypted files.
    if let Some(marker) = read_custody_marker(data_root)? {
        let account = keychain_slot_account(&marker.node_id);
        return match store.lookup(KeySlot::Identity, &account)? {
            KeychainLookup::Found(secret_bytes) => {
                let secret = StaticSecret::new(secret_bytes).map_err(|bytes| {
                    anyhow!(
                        "stored identity secret must be at least 32 bytes, got {}",
                        bytes.len()
                    )
                })?;
                let node_did = secret.node_did();
                if node_did != marker.node_did {
                    bail!(
                        "macOS Keychain holds a different node identity ({node_did}) than expected ({}); restore from backup with: tinycloud node key restore <backup-file>.",
                        marker.node_did
                    );
                }
                Ok(provider_identity_state(
                    KeyBackend::MacosKeychain,
                    Some(secret),
                    Some(node_did),
                    true,
                    false,
                ))
            }
            KeychainLookup::EntitlementMissing => match purpose {
                IdentityPurpose::Probe => Ok(provider_identity_state(
                    KeyBackend::MacosKeychain,
                    None,
                    None,
                    false,
                    false,
                )),
                IdentityPurpose::Serve | IdentityPurpose::Backup => {
                    bail!("{MSG_KEYCHAIN_UNENTITLED}")
                }
            },
            KeychainLookup::Missing => match purpose {
                IdentityPurpose::Probe => Ok(provider_identity_state(
                    KeyBackend::MacosKeychain,
                    None,
                    None,
                    false,
                    false,
                )),
                IdentityPurpose::Serve | IdentityPurpose::Backup => {
                    bail!("{MSG_KEYCHAIN_KEY_MISSING}")
                }
            },
        };
    }

    let backend = provider_backend_with_store(data_root, store)?;
    if backend == KeyBackend::MacosKeychain {
        return match purpose {
            IdentityPurpose::Serve => {
                let node_id = generate_node_id();
                let account = keychain_slot_account(&node_id);
                let secret = generate_identity_secret();
                let at_rest_root = generate_at_rest_root();
                store_secret_add_only_verified(store, KeySlot::Identity, &account, &secret)
                    .context("failed to create first node identity secret")?;
                store_secret_add_only_verified(
                    store,
                    KeySlot::AtRestRoot,
                    &account,
                    at_rest_root.as_slice(),
                )
                .context("failed to create first node at-rest root")?;
                let secret = StaticSecret::new(secret.to_vec())
                    .expect("generated identity secret is always 32 bytes");
                let node_did = secret.node_did();
                let marker = KeyCustodyMarker {
                    version: CUSTODY_MARKER_VERSION,
                    backend: KeyBackend::MacosKeychain,
                    node_id,
                    node_did: node_did.clone(),
                    at_rest_root_stored: true,
                };
                write_custody_marker(data_root, &marker)?;
                tracing::info!("created a new node identity in macOS Keychain ({node_did})");
                Ok(provider_identity_state(
                    KeyBackend::MacosKeychain,
                    Some(secret),
                    Some(node_did),
                    true,
                    true,
                ))
            }
            IdentityPurpose::Probe => Ok(provider_identity_state(
                KeyBackend::MacosKeychain,
                None,
                None,
                false,
                false,
            )),
            IdentityPurpose::Backup => bail!("node identity is not ready"),
        };
    }

    let provider = provider_for(data_root, backend, KeySlot::Identity)?;
    match provider.load_secret()? {
        Some(secret_bytes) => {
            let secret = StaticSecret::new(secret_bytes).map_err(|bytes| {
                anyhow!(
                    "stored identity secret must be at least 32 bytes, got {}",
                    bytes.len()
                )
            })?;
            let node_did = secret.node_did();
            Ok(provider_identity_state(
                backend,
                Some(secret),
                Some(node_did),
                true,
                false,
            ))
        }
        None => match purpose {
            IdentityPurpose::Serve => {
                let secret = generate_identity_secret();
                provider
                    .store_secret(&secret)
                    .context("failed to create first node identity secret")?;
                let secret = StaticSecret::new(secret.to_vec())
                    .expect("generated identity secret is always 32 bytes");
                let node_did = secret.node_did();
                // Once per identity: a restart loads it and logs nothing here.
                tracing::warn!(
                    "created a new node identity at {} ({node_did})",
                    provider.location()
                );
                Ok(provider_identity_state(
                    backend,
                    Some(secret),
                    Some(node_did),
                    true,
                    true,
                ))
            }
            IdentityPurpose::Probe => {
                Ok(provider_identity_state(backend, None, None, false, false))
            }
            IdentityPurpose::Backup => bail!("node identity is not ready"),
        },
    }
}

#[cfg(feature = "dstack")]
fn block_on_async<F>(future: F) -> F::Output
where
    F: Future,
{
    if let Ok(handle) = rocket::tokio::runtime::Handle::try_current() {
        rocket::tokio::task::block_in_place(|| handle.block_on(future))
    } else {
        let runtime = rocket::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("temporary tokio runtime should build");
        runtime.block_on(future)
    }
}

/// An identity kept by the key provider, on `backend`.
fn provider_identity_state(
    backend: KeyBackend,
    secret: Option<StaticSecret>,
    node_did: Option<String>,
    identity_ready: bool,
    created: bool,
) -> IdentityState {
    IdentityState {
        source: IdentitySourceKind::Provider,
        backend: Some(backend),
        secret,
        node_did,
        identity_ready,
        created,
    }
}

/// An identity from any source but the key provider.
fn identity_state(
    source: IdentitySourceKind,
    secret: Option<StaticSecret>,
    node_did: Option<String>,
    identity_ready: bool,
    created: bool,
) -> IdentityState {
    IdentityState {
        source,
        backend: match source {
            IdentitySourceKind::StaticEnv | IdentitySourceKind::StaticConfig => {
                Some(KeyBackend::Static)
            }
            IdentitySourceKind::Dstack => Some(KeyBackend::Dstack),
            IdentitySourceKind::Provider | IdentitySourceKind::Missing => None,
        },
        secret,
        node_did,
        identity_ready,
        created,
    }
}

fn generate_identity_secret() -> [u8; FILE_KEY_LEN] {
    let mut secret = [0u8; FILE_KEY_LEN];
    OsRng.fill_bytes(&mut secret);
    secret
}

fn generate_at_rest_root() -> Zeroizing<[u8; AT_REST_ROOT_LEN]> {
    let mut root = Zeroizing::new([0u8; AT_REST_ROOT_LEN]);
    OsRng.fill_bytes(root.as_mut_slice());
    root
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    Ok(())
}

fn write_private_json_file<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let rendered = json::to_vec_pretty(value)?;
    crate::private_file::write_private_file_atomic(path, &rendered)
}

fn write_private_bytes_file(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::private_file::write_private_file_atomic(path, bytes)
}

fn derive_scrypt_key(password: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    // Keep local KDF costs practical while still using scrypt for KEK derivation.
    let params = scrypt::Params::new(15, 8, 1, 32).expect("valid scrypt params");
    let mut output = [0u8; 32];
    scrypt::scrypt(password, salt, &params, &mut output).context("scrypt key derivation failed")?;
    Ok(output)
}

fn nonce_bytes() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

fn salt_bytes() -> [u8; KEK_SALT_LEN] {
    let mut salt = [0u8; KEK_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

fn encrypt_xchacha(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .context("xchacha20poly1305 key initialization failed")?;
    let cipher_nonce = XNonce::from(*nonce);
    cipher
        .encrypt(
            &cipher_nonce,
            chacha20poly1305::aead::Payload {
                msg: plaintext,
                aad,
            },
        )
        .context("xchacha20poly1305 encryption failed")
}

fn decrypt_xchacha(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .context("xchacha20poly1305 key initialization failed")?;
    let cipher_nonce = XNonce::from(*nonce);
    cipher
        .decrypt(
            &cipher_nonce,
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad,
            },
        )
        .context("xchacha20poly1305 decryption failed")
}

/// The backup file: public metadata, and the [`BackupPayload`] sealed under
/// a key derived from the passphrase (scrypt, XChaCha20-Poly1305).
#[serde_as]
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupBundle {
    version: u8,
    backend: KeyBackend,
    node_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_id: Option<String>,
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    kdf_salt: Vec<u8>,
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    nonce: Vec<u8>,
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    ciphertext: Vec<u8>,
}

/// The sealed part of a [`BackupBundle`]. Zeroed on drop.
#[serde_as]
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupPayload {
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    identity_secret: Vec<u8>,
    #[serde_as(as = "Option<Base64<UrlSafe, Unpadded>>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    at_rest_root: Option<Vec<u8>>,
}

impl std::fmt::Debug for RestoredBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoredBundle")
            .field("node_did", &self.node_did)
            .field("at_rest_root", &self.payload.at_rest_root.is_some())
            .finish()
    }
}

impl Drop for BackupPayload {
    fn drop(&mut self) {
        self.identity_secret.zeroize();
        if let Some(root) = self.at_rest_root.as_mut() {
            root.zeroize();
        }
    }
}

/// A backup bundle opened with its passphrase. Debug shows no key material.
struct RestoredBundle {
    node_did: String,
    node_id: Option<String>,
    payload: BackupPayload,
}

fn backup_aad(node_did: &str) -> Vec<u8> {
    let mut aad = BACKUP_AAD.to_vec();
    aad.push(0);
    aad.extend_from_slice(node_did.as_bytes());
    aad
}

#[cfg(test)]
fn build_backup_bundle(
    payload: &BackupPayload,
    backend: KeyBackend,
    node_did: &str,
    passphrase: &[u8],
) -> Result<BackupBundle> {
    build_backup_bundle_with_node_id(payload, backend, node_did, None, passphrase)
}

fn build_backup_bundle_with_node_id(
    payload: &BackupPayload,
    backend: KeyBackend,
    node_did: &str,
    node_id: Option<String>,
    passphrase: &[u8],
) -> Result<BackupBundle> {
    if passphrase.is_empty() {
        bail!("passphrase is required")
    }
    KeySlot::Identity.check_len(&payload.identity_secret)?;
    if let Some(root) = &payload.at_rest_root {
        KeySlot::AtRestRoot.check_len(root)?;
    }
    let kdf_salt = salt_bytes();
    let outer_key = Zeroizing::new(derive_scrypt_key(passphrase, &kdf_salt)?);
    let nonce = nonce_bytes();
    let plaintext = Zeroizing::new(json::to_vec(payload)?);
    let ciphertext = encrypt_xchacha(&outer_key, &nonce, &backup_aad(node_did), &plaintext)?;

    Ok(BackupBundle {
        version: BACKUP_VERSION,
        backend,
        node_did: node_did.to_string(),
        node_id,
        kdf_salt: kdf_salt.to_vec(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

fn decode_backup_bundle(bundle: &BackupBundle, passphrase: &[u8]) -> Result<RestoredBundle> {
    if bundle.version != BACKUP_VERSION {
        bail!("unsupported backup bundle version {}", bundle.version)
    }
    let outer_key = Zeroizing::new(derive_scrypt_key(passphrase, &bundle.kdf_salt)?);
    let nonce: [u8; NONCE_LEN] = bundle
        .nonce
        .as_slice()
        .try_into()
        .context("invalid backup nonce length")?;
    let plaintext = Zeroizing::new(
        decrypt_xchacha(
            &outer_key,
            &nonce,
            &backup_aad(&bundle.node_did),
            &bundle.ciphertext,
        )
        .context("the passphrase does not open this backup bundle")?,
    );
    let payload: BackupPayload =
        json::from_slice(&plaintext).context("the backup bundle's sealed keys do not parse")?;
    KeySlot::Identity.check_len(&payload.identity_secret)?;
    if let Some(root) = &payload.at_rest_root {
        KeySlot::AtRestRoot.check_len(root)?;
    }
    Ok(RestoredBundle {
        node_did: bundle.node_did.clone(),
        node_id: bundle.node_id.clone(),
        payload,
    })
}

#[serde_as]
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedIdentityFileV1 {
    version: u8,
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    kek_salt: Vec<u8>,
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    wrapped_file_key_nonce: Vec<u8>,
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    wrapped_file_key_ciphertext: Vec<u8>,
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    payload_nonce: Vec<u8>,
    #[serde_as(as = "Base64<UrlSafe, Unpadded>")]
    payload_ciphertext: Vec<u8>,
}

/// One [`KeySlot`] in `<data_root>/keys/`: the secret sealed under a random
/// file key, which is wrapped under a key derived from the slot's own KEK
/// file. Each slot has its own sealed file and KEK file.
pub struct EncryptedFileProvider {
    slot: KeySlot,
    keys_dir: PathBuf,
    secret_path: PathBuf,
    kek_secret_path: PathBuf,
}

impl EncryptedFileProvider {
    pub fn new(data_root: &Path, slot: KeySlot) -> Self {
        let keys_dir = data_root.join("keys");
        Self {
            slot,
            secret_path: keys_dir.join(slot.sealed_file_name()),
            kek_secret_path: keys_dir.join(slot.kek_file_name()),
            keys_dir,
        }
    }

    /// Whether this slot's sealed file exists.
    pub fn has_secret(&self) -> bool {
        self.secret_path.exists()
    }

    fn ensure_kek_secret(&self) -> Result<Vec<u8>> {
        match fs::read(&self.kek_secret_path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                ensure_parent_dir(&self.kek_secret_path)?;
                fs::create_dir_all(&self.keys_dir)
                    .with_context(|| format!("failed to create {}", self.keys_dir.display()))?;
                let secret = generate_identity_secret();
                write_private_bytes_file(&self.kek_secret_path, &secret)?;
                Ok(secret.to_vec())
            }
            Err(err) => Err(err)
                .with_context(|| format!("failed to read {}", self.kek_secret_path.display())),
        }
    }

    fn load_kek_secret(&self) -> Result<Option<Vec<u8>>> {
        match fs::read(&self.kek_secret_path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err)
                .with_context(|| format!("failed to read {}", self.kek_secret_path.display())),
        }
    }
}

impl KeyProvider for EncryptedFileProvider {
    fn backend(&self) -> KeyBackend {
        KeyBackend::EncryptedFile
    }

    fn location(&self) -> String {
        self.secret_path.display().to_string()
    }

    fn load_secret(&self) -> Result<Option<Vec<u8>>> {
        if !self.secret_path.exists() {
            return Ok(None);
        }
        let (payload_aad, wrap_aad) = self.slot.file_aads();
        let rendered = fs::read(&self.secret_path)
            .with_context(|| format!("failed to read {}", self.secret_path.display()))?;
        let blob: EncryptedIdentityFileV1 = json::from_slice(&rendered)
            .with_context(|| format!("failed to parse {}", self.secret_path.display()))?;
        if blob.version != FILE_VERSION {
            bail!(
                "unsupported encrypted {} file version {}",
                self.slot.noun(),
                blob.version
            );
        }
        let kek_secret = self
            .load_kek_secret()?
            .ok_or_else(|| anyhow!("missing KEK secret at {}", self.kek_secret_path.display()))?;
        let kek = derive_scrypt_key(&kek_secret, &blob.kek_salt)?;
        let wrapped_nonce: [u8; NONCE_LEN] = blob
            .wrapped_file_key_nonce
            .as_slice()
            .try_into()
            .context("invalid wrapped file key nonce length")?;
        let wrapped_file_key = Zeroizing::new(decrypt_xchacha(
            &kek,
            &wrapped_nonce,
            wrap_aad,
            &blob.wrapped_file_key_ciphertext,
        )?);
        if wrapped_file_key.len() != FILE_KEY_LEN {
            bail!(
                "wrapped file key must be 32 bytes, got {}",
                wrapped_file_key.len()
            );
        }
        let file_key: [u8; FILE_KEY_LEN] = wrapped_file_key
            .as_slice()
            .try_into()
            .context("wrapped file key length mismatch")?;
        let payload_nonce: [u8; NONCE_LEN] = blob
            .payload_nonce
            .as_slice()
            .try_into()
            .context("invalid payload nonce length")?;
        let secret = decrypt_xchacha(
            &file_key,
            &payload_nonce,
            payload_aad,
            &blob.payload_ciphertext,
        )?;
        self.slot.check_len(&secret)?;
        Ok(Some(secret))
    }

    fn store_secret(&self, secret: &[u8]) -> Result<()> {
        self.slot.check_len(secret)?;
        let (payload_aad, wrap_aad) = self.slot.file_aads();
        ensure_parent_dir(&self.secret_path)?;
        fs::create_dir_all(&self.keys_dir)
            .with_context(|| format!("failed to create {}", self.keys_dir.display()))?;
        let kek_secret = self.ensure_kek_secret()?;
        let kek_salt = salt_bytes();
        let kek = derive_scrypt_key(&kek_secret, &kek_salt)?;
        let file_key = generate_identity_secret();
        let wrapped_file_key_nonce = nonce_bytes();
        let payload_nonce = nonce_bytes();
        let wrapped_file_key_ciphertext =
            encrypt_xchacha(&kek, &wrapped_file_key_nonce, wrap_aad, &file_key)?;
        let payload_ciphertext = encrypt_xchacha(&file_key, &payload_nonce, payload_aad, secret)?;
        let blob = EncryptedIdentityFileV1 {
            version: FILE_VERSION,
            kek_salt: kek_salt.to_vec(),
            wrapped_file_key_nonce: wrapped_file_key_nonce.to_vec(),
            wrapped_file_key_ciphertext,
            payload_nonce: payload_nonce.to_vec(),
            payload_ciphertext,
        };
        write_private_json_file(&self.secret_path, &blob)
    }

    /// Removes this slot's sealed file and KEK file only.
    fn delete_secret(&self) -> Result<()> {
        match fs::remove_file(&self.secret_path) {
            Ok(()) => (),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to remove {}", self.secret_path.display()))
            }
        }
        match fs::remove_file(&self.kek_secret_path) {
            Ok(()) => (),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to remove {}", self.kek_secret_path.display())
                })
            }
        }
        Ok(())
    }
}

/// One [`KeySlot`] as an item of the data-protection keychain: service
/// [`KeySlot::keychain_service`], per-node slot account
/// `xyz.tinycloud.node.slot.<node_id>` (shared by both slots of a node),
/// synchronizable through iCloud Keychain, accessible after first unlock.
#[cfg(target_os = "macos")]
pub struct MacosKeychainProvider {
    slot: KeySlot,
    service: String,
    account: String,
}

#[cfg(target_os = "macos")]
impl MacosKeychainProvider {
    pub fn new(data_root: &Path, slot: KeySlot) -> Result<Self> {
        let marker = read_custody_marker(data_root)?.ok_or_else(|| {
            anyhow!(
                "missing key custody marker at {}; cannot open macOS Keychain slot without a nodeId",
                custody_marker_path(data_root).display()
            )
        })?;
        Ok(Self::for_node_id(&marker.node_id, slot))
    }

    pub fn for_node_id(node_id: &str, slot: KeySlot) -> Self {
        Self {
            slot,
            service: slot.keychain_service().to_string(),
            account: keychain_slot_account(node_id),
        }
    }
}

#[cfg(target_os = "macos")]
impl KeyProvider for MacosKeychainProvider {
    fn backend(&self) -> KeyBackend {
        KeyBackend::MacosKeychain
    }

    fn location(&self) -> String {
        format!("macOS keychain item {} / {}", self.service, self.account)
    }

    fn load_secret(&self) -> Result<Option<Vec<u8>>> {
        match self.lookup()? {
            MacosLookupOutcome::Found(secret) => {
                self.slot.check_len(&secret)?;
                Ok(Some(secret))
            }
            MacosLookupOutcome::Missing => Ok(None),
            MacosLookupOutcome::EntitlementMissing => Err(anyhow!("{MSG_KEYCHAIN_UNENTITLED}")),
        }
    }

    /// Add-only store: on duplicate, verifies the existing item is identical
    /// instead of deleting and re-adding a synced item.
    fn store_secret(&self, secret: &[u8]) -> Result<()> {
        self.slot.check_len(secret)?;
        match self.try_store(secret) {
            Ok(MacosStoreOutcome::Stored) => Ok(()),
            Ok(MacosStoreOutcome::Duplicate) => match self.lookup()? {
                MacosLookupOutcome::Found(existing) => {
                    let existing = Zeroizing::new(existing);
                    if existing.as_slice().ct_eq(secret).unwrap_u8() == 1 {
                        Ok(())
                    } else {
                        Err(anyhow!(
                            "macOS Keychain already holds a different {} in slot {}; refusing to overwrite a synced item",
                            self.slot.noun(),
                            self.account
                        ))
                    }
                }
                MacosLookupOutcome::Missing => Err(anyhow!(
                    "macOS Keychain reported a duplicate item that could not be read back"
                )),
                MacosLookupOutcome::EntitlementMissing => Err(anyhow!("{MSG_KEYCHAIN_UNENTITLED}")),
            },
            Err(status) if status == ERR_SEC_MISSING_ENTITLEMENT => {
                Err(anyhow!("{MSG_KEYCHAIN_UNENTITLED}"))
            }
            Err(status) => Err(macos_keychain_status_error("write", status)),
        }
    }

    fn delete_secret(&self) -> Result<()> {
        let Some(access_group) = pinned_keychain_access_group() else {
            bail!("{MSG_KEYCHAIN_UNENTITLED}");
        };
        let query = macos_delete_query(&self.service, &self.account, access_group);
        let status = unsafe { SecItemDelete(query.as_concrete_TypeRef()) };
        match status {
            0 => Ok(()),
            s if s == errSecItemNotFound => Ok(()),
            s if s == ERR_SEC_MISSING_ENTITLEMENT => bail!("{MSG_KEYCHAIN_UNENTITLED}"),
            s => Err(macos_keychain_status_error("delete", s)),
        }
    }
}

#[cfg(target_os = "macos")]
impl MacosKeychainProvider {
    fn lookup(&self) -> Result<MacosLookupOutcome> {
        let Some(access_group) = pinned_keychain_access_group() else {
            return Ok(MacosLookupOutcome::EntitlementMissing);
        };
        let query = macos_lookup_query(&self.service, &self.account, access_group);
        let mut result: CFTypeRef = std::ptr::null_mut();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        match status {
            0 => Ok(MacosLookupOutcome::Found(macos_copy_result_bytes(result)?)),
            s if s == errSecItemNotFound => Ok(MacosLookupOutcome::Missing),
            s if s == ERR_SEC_MISSING_ENTITLEMENT => Ok(MacosLookupOutcome::EntitlementMissing),
            s => Err(macos_keychain_status_error("lookup", s)),
        }
    }

    fn try_store(&self, secret: &[u8]) -> Result<MacosStoreOutcome, i32> {
        let Some(access_group) = pinned_keychain_access_group() else {
            return Err(ERR_SEC_MISSING_ENTITLEMENT);
        };
        let add_query = macos_add_query(
            &self.service,
            &self.account,
            self.slot.keychain_label(),
            secret,
            access_group,
        );
        let status = unsafe { SecItemAdd(add_query.as_concrete_TypeRef(), std::ptr::null_mut()) };
        match status {
            0 => Ok(MacosStoreOutcome::Stored),
            s if s == errSecDuplicateItem => Ok(MacosStoreOutcome::Duplicate),
            s => Err(s),
        }
    }
}

/// Resolves the pinned `<TEAMID>.xyz.tinycloud.node` keychain access group
/// from this process's own signed `keychain-access-groups` entitlement.
#[cfg(target_os = "macos")]
fn pinned_keychain_access_group() -> Option<&'static str> {
    use std::sync::OnceLock;

    static GROUP: OnceLock<Option<String>> = OnceLock::new();
    GROUP
        .get_or_init(|| {
            let task = unsafe { SecTaskCreateFromSelf(std::ptr::null()) };
            if task.is_null() {
                return None;
            }
            let entitlement_key = CFString::new("keychain-access-groups");
            let mut err: CFErrorRef = std::ptr::null_mut();
            let raw = unsafe {
                SecTaskCopyValueForEntitlement(
                    task,
                    entitlement_key.as_concrete_TypeRef(),
                    &mut err,
                )
            };
            unsafe {
                CFRelease(task as CFTypeRef);
                if !err.is_null() {
                    CFRelease(err as CFTypeRef);
                }
            }
            if raw.is_null() {
                return None;
            }
            if unsafe { CFGetTypeID(raw) } != CFArray::<CFType>::type_id() {
                unsafe { CFRelease(raw) };
                return None;
            }
            let arr: CFArray<CFType> =
                unsafe { CFArray::wrap_under_create_rule(raw as CFArrayRef) };
            for item in arr.iter() {
                if let Some(s) = item.downcast::<CFString>() {
                    let rendered = s.to_string();
                    if is_valid_team_access_group(&rendered) {
                        return Some(rendered);
                    }
                }
            }
            None
        })
        .as_deref()
}

/// The class, service, account, and pinned access group of an item in the
/// data-protection keychain.
#[cfg(target_os = "macos")]
fn macos_common_pairs(service: &str, account: &str, access_group: &str) -> Vec<(CFString, CFType)> {
    vec![
        (
            unsafe { CFString::wrap_under_get_rule(kSecClass) },
            unsafe { CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType() },
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecAttrService) },
            CFString::from(service).into_CFType(),
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecAttrAccount) },
            CFString::from(account).into_CFType(),
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecAttrAccessGroup) },
            CFString::from(access_group).into_CFType(),
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain) },
            CFBoolean::true_value().into_CFType(),
        ),
    ]
}

#[cfg(target_os = "macos")]
fn macos_lookup_query(
    service: &str,
    account: &str,
    access_group: &str,
) -> CFDictionary<CFString, CFType> {
    let mut pairs = macos_common_pairs(service, account, access_group);
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationUI) },
        unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationUISkip).into_CFType() },
    ));
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizable) },
        unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizableAny).into_CFType() },
    ));
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecReturnData) },
        CFBoolean::true_value().into_CFType(),
    ));
    CFDictionary::from_CFType_pairs(&pairs)
}

#[cfg(target_os = "macos")]
fn macos_delete_query(
    service: &str,
    account: &str,
    access_group: &str,
) -> CFDictionary<CFString, CFType> {
    let mut pairs = macos_common_pairs(service, account, access_group);
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizable) },
        unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizableAny).into_CFType() },
    ));
    CFDictionary::from_CFType_pairs(&pairs)
}

#[cfg(target_os = "macos")]
fn macos_add_query(
    service: &str,
    account: &str,
    label: &str,
    secret: &[u8],
    access_group: &str,
) -> CFDictionary<CFString, CFType> {
    let mut pairs = macos_common_pairs(service, account, access_group);
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecAttrLabel) },
        CFString::from(label).into_CFType(),
    ));
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizable) },
        CFBoolean::true_value().into_CFType(),
    ));
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecAttrAccessible) },
        unsafe { CFString::wrap_under_get_rule(kSecAttrAccessibleAfterFirstUnlock) }.into_CFType(),
    ));
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecValueData) },
        CFData::from_buffer(secret).into_CFType(),
    ));
    CFDictionary::from_CFType_pairs(&pairs)
}

#[cfg(target_os = "macos")]
fn macos_list_query(service: &str, access_group: &str) -> CFDictionary<CFString, CFType> {
    let pairs = vec![
        (
            unsafe { CFString::wrap_under_get_rule(kSecClass) },
            unsafe { CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType() },
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecAttrService) },
            CFString::from(service).into_CFType(),
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecAttrAccessGroup) },
            CFString::from(access_group).into_CFType(),
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain) },
            CFBoolean::true_value().into_CFType(),
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationUI) },
            unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationUISkip).into_CFType() },
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizable) },
            unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizableAny).into_CFType() },
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecMatchLimit) },
            unsafe { CFString::wrap_under_get_rule(kSecMatchLimitAll).into_CFType() },
        ),
        (
            unsafe { CFString::wrap_under_get_rule(kSecReturnAttributes) },
            CFBoolean::true_value().into_CFType(),
        ),
    ];
    CFDictionary::from_CFType_pairs(&pairs)
}

#[cfg(target_os = "macos")]
fn macos_extract_account_from_dict(dict: &CFDictionary, account_key: &CFString) -> Option<String> {
    let raw_val = dict.find(account_key.as_CFTypeRef())?;
    if raw_val.is_null() {
        return None;
    }
    let val = unsafe { CFType::wrap_under_get_rule(*raw_val) };
    val.downcast::<CFString>().map(|s| s.to_string())
}

#[cfg(target_os = "macos")]
fn macos_copy_account_list(result: CFTypeRef) -> Result<Vec<String>> {
    if result.is_null() {
        return Ok(Vec::new());
    }
    let account_key = unsafe { CFString::wrap_under_get_rule(kSecAttrAccount) };
    let type_id = unsafe { CFGetTypeID(result) };
    let mut accounts = Vec::new();
    if type_id == CFArray::<CFType>::type_id() {
        let arr: CFArray<CFType> = unsafe { CFArray::wrap_under_create_rule(result as CFArrayRef) };
        for item in arr.iter() {
            if let Some(dict) = item.downcast::<CFDictionary>() {
                if let Some(account) = macos_extract_account_from_dict(&dict, &account_key) {
                    accounts.push(account);
                }
            }
        }
    } else if type_id == CFDictionary::<*const std::ffi::c_void, *const std::ffi::c_void>::type_id()
    {
        let dict: CFDictionary =
            unsafe { CFDictionary::wrap_under_create_rule(result as CFDictionaryRef) };
        if let Some(account) = macos_extract_account_from_dict(&dict, &account_key) {
            accounts.push(account);
        }
    } else {
        unsafe { CFRelease(result) };
        bail!("macOS keychain list returned unexpected data");
    }
    Ok(accounts)
}

#[cfg(target_os = "macos")]
fn macos_copy_result_bytes(result: CFTypeRef) -> Result<Vec<u8>> {
    if result.is_null() {
        bail!("macOS keychain lookup returned no data");
    }

    let type_id = unsafe { CFGetTypeID(result) };
    if type_id != CFData::type_id() {
        unsafe {
            CFRelease(result);
        }
        bail!("macOS keychain lookup returned unexpected data");
    }

    let data = unsafe { CFData::wrap_under_create_rule(result as CFDataRef) };
    Ok(data.bytes().to_vec())
}

fn read_backup_bundle(path: &Path, passphrase: &[u8]) -> Result<RestoredBundle> {
    let rendered = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let bundle: BackupBundle = json::from_slice(&rendered)
        .with_context(|| format!("{} is not a node key backup bundle", path.display()))?;
    decode_backup_bundle(&bundle, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[derive(Default)]
    struct EnvGuard {
        key: &'static str,
        previous: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = env::var(key).ok();
            env::set_var(key, value);
            Self { key, previous }
        }

        fn unset(key: &'static str) -> Self {
            let previous = env::var(key).ok();
            env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => env::set_var(self.key, value),
                None => env::remove_var(self.key),
            }
        }
    }

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::test_support::env_lock()
    }

    // Matches macOS Security framework plain-English messages when Keychain is
    // unentitled, unavailable, or locked in the current session. Defined
    // unconditionally so runtime `cfg!(target_os = "macos")` call sites compile
    // on all platforms.
    fn is_no_keychain_error(rendered: &str) -> bool {
        rendered.contains(MSG_KEYCHAIN_UNENTITLED)
            || rendered.contains(MSG_KEYCHAIN_UNAVAILABLE)
            || rendered.contains(MSG_KEYCHAIN_LOCKED)
    }

    fn encode_env_secret(secret: &[u8]) -> String {
        base64::encode_config(secret, base64::URL_SAFE_NO_PAD)
    }

    #[::core::prelude::v1::test]
    fn encrypted_file_roundtrip_and_wrong_kek_fails() {
        let temp = tempdir().unwrap();
        let provider = EncryptedFileProvider::new(temp.path(), KeySlot::Identity);
        let secret = [7u8; FILE_KEY_LEN];

        provider.store_secret(&secret).unwrap();
        let reloaded = provider.load_secret().unwrap().unwrap();
        assert_eq!(reloaded, secret);

        fs::write(provider.kek_secret_path.clone(), [9u8; KEK_SALT_LEN]).unwrap();
        let err = provider.load_secret().unwrap_err();
        let rendered = format!("{err:#}");
        assert!(rendered.contains("decrypt") || rendered.contains("failed"));
    }

    #[::core::prelude::v1::test]
    fn provider_selection_prefers_static_env() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _env = EnvGuard::set(STATIC_ENV_KEY, &encode_env_secret(&[1u8; 32]));
        let state = resolve_identity_state(
            Some(&Keys::Provider.into()),
            temp.path(),
            IdentityPurpose::Probe,
        )
        .unwrap();
        assert_eq!(state.source, IdentitySourceKind::StaticEnv);
        assert_eq!(state.backend, Some(KeyBackend::Static));
        assert!(state.identity_ready);
        assert!(state.node_did.is_some());
    }

    #[::core::prelude::v1::test]
    fn provider_selection_prefers_static_config() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let static_cfg: crate::config::Static = json::from_value(serde_json::json!({
            "secret": encode_env_secret(&[2u8; 32]),
        }))
        .unwrap();
        let state = resolve_identity_state(
            Some(&Keys::Static(static_cfg).into()),
            temp.path(),
            IdentityPurpose::Probe,
        )
        .unwrap();
        assert_eq!(state.source, IdentitySourceKind::StaticConfig);
        assert_eq!(state.backend, Some(KeyBackend::Static));
        assert!(state.identity_ready);
        assert!(state.node_did.is_some());
    }

    /// TC-3554: with `keys.expected_node_did` set, no caller (the control
    /// plane's probe included) gets an identity with another DID.
    #[::core::prelude::v1::test]
    fn a_pinned_node_did_refuses_any_other_identity() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let secret = [3u8; 32];
        let did = StaticSecret::new(secret.to_vec()).unwrap().node_did();
        let keys = |pin: &str| -> crate::config::KeysConfig {
            json::from_value(serde_json::json!({
                "type": "static",
                "secret": encode_env_secret(&secret),
                "expected_node_did": pin,
            }))
            .unwrap()
        };
        let other = StaticSecret::new(vec![4u8; 32]).unwrap().node_did();
        for purpose in [
            IdentityPurpose::Probe,
            IdentityPurpose::Serve,
            IdentityPurpose::Backup,
        ] {
            let err = resolve_identity_state(Some(&keys(&other)), temp.path(), purpose)
                .expect_err("a different DID is refused");
            assert!(err.to_string().contains("expected_node_did"), "{err}");
            let state = resolve_identity_state(Some(&keys(&did)), temp.path(), purpose).unwrap();
            assert_eq!(state.node_did.as_deref(), Some(did.as_str()));
        }
    }

    /// TC-3554: the epoch-0 bridge identity is never exported, and the refusal
    /// comes before any KMS fetch.
    #[cfg(feature = "dstack")]
    #[::core::prelude::v1::test]
    fn a_kms_epoch_identity_is_never_backed_up() {
        let temp = tempdir().unwrap();
        let keys: crate::config::KeysConfig = json::from_value(serde_json::json!({
            "type": "dstack_kms_epoch",
            "legacy": {
                "kms_url": "https://127.0.0.1:1",
                "root_epoch": 0,
                "kms_root_pubkey": "unreachable",
                "kms_ca_cert": "unreachable",
                "app_id": "35".repeat(20),
                "expected_did": "did:key:z6Mki14g4VZeY9fra5wUt8m5DmYkmAfWDtUKecu65Kd1uWU9",
            },
        }))
        .unwrap();
        let output = temp.path().join("backup.json");
        let err = backup_identity(
            Some(&keys),
            temp.path(),
            b"correct horse battery staple",
            Some(output.clone()),
        )
        .expect_err("a DstackKmsEpoch identity is refused for backup");
        assert!(
            err.to_string()
                .contains("refusing to back up a DstackKmsEpoch identity"),
            "{err:#}"
        );
        assert!(!output.exists());
    }

    #[::core::prelude::v1::test]
    fn first_run_generation_uses_auto_provider_backend() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let _tee_mode = EnvGuard::set("TINYCLOUD_TEE_MODE", "off");
        #[cfg(target_os = "macos")]
        let _cleanup = KeychainCleanup::for_data_root(temp.path());
        let state = match resolve_identity_state(None, temp.path(), IdentityPurpose::Serve) {
            Ok(state) => state,
            Err(err) => {
                let rendered = format!("{err:#}");
                if cfg!(target_os = "macos") && is_no_keychain_error(&rendered) {
                    return;
                }
                panic!("auto first run failed: {rendered}");
            }
        };

        assert_eq!(state.source, IdentitySourceKind::Provider);
        assert_eq!(state.backend, Some(provider_backend(temp.path()).unwrap()));
        assert!(state.identity_ready);
        assert!(state.secret.is_some());
        assert!(state.node_did.is_some());
    }

    #[::core::prelude::v1::test]
    fn backup_bundle_seals_and_verifies() {
        let secret = StaticSecret::new(vec![3u8; FILE_KEY_LEN]).unwrap();
        let root = [5u8; AT_REST_ROOT_LEN];
        let bundle = build_backup_bundle(
            &BackupPayload {
                identity_secret: secret.as_bytes().to_vec(),
                at_rest_root: Some(root.to_vec()),
            },
            KeyBackend::EncryptedFile,
            &secret.node_did(),
            b"correct horse battery staple",
        )
        .unwrap();
        assert_eq!(bundle.version, 2);

        let recovered = decode_backup_bundle(&bundle, b"correct horse battery staple").unwrap();
        assert_eq!(recovered.payload.identity_secret, secret.as_bytes());
        assert_eq!(recovered.payload.at_rest_root.as_deref(), Some(&root[..]));
        assert_eq!(recovered.node_did, secret.node_did());

        let err = decode_backup_bundle(&bundle, b"wrong passphrase").unwrap_err();
        assert!(format!("{err:#}").contains("does not open"), "{err:#}");

        // The node DID is bound to the sealed keys.
        let mut relabelled = bundle;
        relabelled.node_did = StaticSecret::new(vec![4u8; 32]).unwrap().node_did();
        assert!(decode_backup_bundle(&relabelled, b"correct horse battery staple").is_err());
    }

    /// Brief 3A (1): each slot has its own sealed file and KEK file, so
    /// removing one slot leaves the other loadable.
    #[::core::prelude::v1::test]
    fn encrypted_file_slots_are_isolated() {
        let temp = tempdir().unwrap();
        let identity = EncryptedFileProvider::new(temp.path(), KeySlot::Identity);
        let root = EncryptedFileProvider::new(temp.path(), KeySlot::AtRestRoot);
        identity.store_secret(&[1u8; 32]).unwrap();
        root.store_secret(&[2u8; AT_REST_ROOT_LEN]).unwrap();
        let keys = temp.path().join("keys");
        for name in [
            "identity.key.enc",
            "kek.secret",
            "at-rest.key.enc",
            "at-rest.kek.secret",
        ] {
            assert!(keys.join(name).exists(), "{name}");
        }

        identity.delete_secret().unwrap();
        assert!(!keys.join("identity.key.enc").exists());
        assert!(!keys.join("kek.secret").exists());
        assert_eq!(
            root.load_secret().unwrap().unwrap(),
            [2u8; AT_REST_ROOT_LEN]
        );
        assert!(identity.load_secret().unwrap().is_none());

        identity.store_secret(&[3u8; 32]).unwrap();
        root.delete_secret().unwrap();
        assert!(!keys.join("at-rest.key.enc").exists());
        assert!(!keys.join("at-rest.kek.secret").exists());
        assert_eq!(identity.load_secret().unwrap().unwrap(), [3u8; 32]);
        assert!(root.load_secret().unwrap().is_none());
    }

    /// A sealed file moved into the other slot does not open there.
    #[::core::prelude::v1::test]
    fn encrypted_file_slots_do_not_open_each_other() {
        let temp = tempdir().unwrap();
        let identity = EncryptedFileProvider::new(temp.path(), KeySlot::Identity);
        let root = EncryptedFileProvider::new(temp.path(), KeySlot::AtRestRoot);
        identity.store_secret(&[1u8; 32]).unwrap();
        let keys = temp.path().join("keys");
        fs::copy(keys.join("identity.key.enc"), keys.join("at-rest.key.enc")).unwrap();
        fs::copy(keys.join("kek.secret"), keys.join("at-rest.kek.secret")).unwrap();
        assert!(root.load_secret().is_err());
    }

    #[::core::prelude::v1::test]
    fn at_rest_root_is_exactly_32_bytes() {
        let temp = tempdir().unwrap();
        let root = EncryptedFileProvider::new(temp.path(), KeySlot::AtRestRoot);
        assert!(root.store_secret(&[1u8; 31]).is_err());
        assert!(root.store_secret(&[1u8; 33]).is_err());
        assert!(!root.has_secret());
    }

    #[::core::prelude::v1::test]
    fn at_rest_root_is_created_once_for_serve_only() {
        let temp = tempdir().unwrap();
        if cfg!(target_os = "macos") {
            return;
        }
        let probe = resolve_at_rest_root_state(temp.path(), IdentityPurpose::Probe).unwrap();
        assert!(probe.root.is_none() && !probe.created);
        let backup = resolve_at_rest_root_state(temp.path(), IdentityPurpose::Backup).unwrap();
        assert!(backup.root.is_none());

        let first = resolve_at_rest_root_state(temp.path(), IdentityPurpose::Serve).unwrap();
        assert!(first.created);
        assert_eq!(first.backend, KeyBackend::EncryptedFile);
        let again = resolve_at_rest_root_state(temp.path(), IdentityPurpose::Serve).unwrap();
        assert!(!again.created);
        assert!(!format!("{again:?}").contains('[')); // no key bytes in Debug
        assert_eq!(*again.root.unwrap(), *first.root.unwrap());
    }

    fn provider_keys() -> crate::config::KeysConfig {
        Keys::Provider.into()
    }

    /// Brief 3A (2): the unified bundle carries the identity and the at-rest
    /// root; restore puts both back into an empty data root.
    #[::core::prelude::v1::test]
    fn backup_and_restore_carry_identity_and_at_rest_root() {
        if cfg!(target_os = "macos") {
            return;
        }
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let source = tempdir().unwrap();
        let keys = provider_keys();
        let identity =
            resolve_identity_state(Some(&keys), source.path(), IdentityPurpose::Serve).unwrap();
        let root = resolve_at_rest_root_state(source.path(), IdentityPurpose::Serve)
            .unwrap()
            .root
            .unwrap();
        let bundle = source.path().join("backup.bundle");
        let passphrase = b"correct horse battery staple";
        let backup =
            backup_identity(Some(&keys), source.path(), passphrase, Some(bundle.clone())).unwrap();
        assert!(backup.at_rest_root);
        assert_eq!(Some(backup.node_did.clone()), identity.node_did);
        let rendered = fs::read_to_string(&bundle).unwrap();
        assert!(!rendered.contains(&encode_env_secret(root.as_slice())));

        let target = tempdir().unwrap();
        let err = restore_keys(Some(&keys), target.path(), &bundle, b"wrong", false).unwrap_err();
        assert!(format!("{err:#}").contains("does not open"), "{err:#}");
        assert!(!target.path().join("keys").exists());

        let restored =
            restore_keys(Some(&keys), target.path(), &bundle, passphrase, false).unwrap();
        assert!(restored.at_rest_root);
        assert_eq!(restored.node_did, backup.node_did);
        let reloaded =
            resolve_identity_state(Some(&keys), target.path(), IdentityPurpose::Probe).unwrap();
        assert_eq!(reloaded.node_did, identity.node_did);
        let reloaded_root = resolve_at_rest_root_state(target.path(), IdentityPurpose::Probe)
            .unwrap()
            .root
            .unwrap();
        assert_eq!(*reloaded_root, *root);

        // Restoring the same bundle again changes nothing and succeeds.
        restore_keys(Some(&keys), target.path(), &bundle, passphrase, false).unwrap();
    }

    /// A data root that holds different keys is not overwritten without
    /// `--force`, and nothing is written when any slot differs.
    #[::core::prelude::v1::test]
    fn restore_refuses_to_replace_different_keys_without_force() {
        if cfg!(target_os = "macos") {
            return;
        }
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let keys = provider_keys();
        let source = tempdir().unwrap();
        resolve_identity_state(Some(&keys), source.path(), IdentityPurpose::Serve).unwrap();
        resolve_at_rest_root_state(source.path(), IdentityPurpose::Serve).unwrap();
        let bundle = source.path().join("backup.bundle");
        backup_identity(Some(&keys), source.path(), b"pass", Some(bundle.clone())).unwrap();

        // Same identity, different at-rest root: refused, identity untouched.
        let target = tempdir().unwrap();
        restore_keys(Some(&keys), target.path(), &bundle, b"pass", false).unwrap();
        let root_provider = EncryptedFileProvider::new(target.path(), KeySlot::AtRestRoot);
        root_provider
            .store_secret(&[9u8; AT_REST_ROOT_LEN])
            .unwrap();
        let err = restore_keys(Some(&keys), target.path(), &bundle, b"pass", false).unwrap_err();
        assert!(format!("{err:#}").contains("--force"), "{err:#}");
        assert_eq!(
            root_provider.load_secret().unwrap().unwrap(),
            [9u8; AT_REST_ROOT_LEN]
        );

        // A different identity: refused, with its DID named.
        let other = tempdir().unwrap();
        let other_identity =
            resolve_identity_state(Some(&keys), other.path(), IdentityPurpose::Serve).unwrap();
        let err = restore_keys(Some(&keys), other.path(), &bundle, b"pass", false).unwrap_err();
        assert!(
            format!("{err:#}").contains(other_identity.node_did.as_deref().unwrap()),
            "{err:#}"
        );
        assert!(!EncryptedFileProvider::new(other.path(), KeySlot::AtRestRoot).has_secret());

        // --force replaces both.
        let restored = restore_keys(Some(&keys), other.path(), &bundle, b"pass", true).unwrap();
        let reloaded =
            resolve_identity_state(Some(&keys), other.path(), IdentityPurpose::Probe).unwrap();
        assert_eq!(
            reloaded.node_did.as_deref(),
            Some(restored.node_did.as_str())
        );
    }

    #[::core::prelude::v1::test]
    fn restore_refuses_identities_the_provider_does_not_keep() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let bundle = temp.path().join("missing.bundle");
        {
            let _env = EnvGuard::set(STATIC_ENV_KEY, &encode_env_secret(&[1u8; 32]));
            let err = restore_keys(None, temp.path(), &bundle, b"pass", false).unwrap_err();
            assert!(err.to_string().contains(STATIC_ENV_KEY), "{err:#}");
        }
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let static_keys: crate::config::KeysConfig = json::from_value(serde_json::json!({
            "type": "static",
            "secret": encode_env_secret(&[2u8; 32]),
        }))
        .unwrap();
        let err =
            restore_keys(Some(&static_keys), temp.path(), &bundle, b"pass", false).unwrap_err();
        assert!(err.to_string().contains("keys.type"), "{err:#}");
    }

    #[::core::prelude::v1::test]
    fn encrypted_file_provider_is_gated_by_provider_config() {
        let _lock = env_lock();
        let temp = tempdir().unwrap();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let state = match resolve_identity_state(
            Some(&Keys::Provider.into()),
            temp.path(),
            IdentityPurpose::Serve,
        ) {
            Ok(state) => state,
            Err(err) => {
                let rendered = format!("{err:#}");
                if cfg!(target_os = "macos") && is_no_keychain_error(&rendered) {
                    return;
                }
                panic!("provider-backed first run failed: {rendered}");
            }
        };

        assert_eq!(state.source, IdentitySourceKind::Provider);
        assert_eq!(state.backend, Some(provider_backend(temp.path()).unwrap()));
        assert!(state.identity_ready);
        assert!(state.secret.is_some());
        assert!(state.node_did.is_some());

        #[cfg(not(target_os = "macos"))]
        {
            assert!(state.created);
            assert!(temp.path().join("keys").join("identity.key.enc").exists());
            assert!(temp.path().join("keys").join("kek.secret").exists());
        }

        #[cfg(target_os = "macos")]
        {
            if let Ok(provider) =
                provider_for(temp.path(), KeyBackend::MacosKeychain, KeySlot::Identity)
            {
                let _ = provider.delete_secret();
            }
        }
    }

    #[cfg(target_os = "macos")]
    struct KeychainCleanup(PathBuf);

    #[cfg(target_os = "macos")]
    impl KeychainCleanup {
        fn for_data_root(data_root: &Path) -> Self {
            Self(data_root.to_path_buf())
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for KeychainCleanup {
        fn drop(&mut self) {
            if let Ok(Some(marker)) = read_custody_marker(&self.0) {
                let _ = MacosKeychainProvider::for_node_id(&marker.node_id, KeySlot::Identity)
                    .delete_secret();
                let _ = MacosKeychainProvider::for_node_id(&marker.node_id, KeySlot::AtRestRoot)
                    .delete_secret();
            }
        }
    }

    #[cfg(target_os = "macos")]
    struct ProviderCleanup<'a>(&'a MacosKeychainProvider);

    #[cfg(target_os = "macos")]
    impl Drop for ProviderCleanup<'_> {
        fn drop(&mut self) {
            let _ = self.0.delete_secret();
        }
    }

    #[cfg(target_os = "macos")]
    #[::core::prelude::v1::test]
    fn keychain_roundtrip_uses_namespaced_item_and_deletes_it() {
        let random = rand::random::<u64>();
        let provider = MacosKeychainProvider {
            slot: KeySlot::Identity,
            service: format!("xyz.tinycloud.node.test-{random}"),
            account: keychain_slot_account(&generate_node_id()),
        };
        let secret = [9u8; FILE_KEY_LEN];
        let _cleanup = ProviderCleanup(&provider);

        let _ = provider.delete_secret();
        match provider.store_secret(&secret) {
            Ok(()) => {}
            Err(err) => {
                let rendered = format!("{err:#}");
                assert!(
                    !rendered.contains("-34018")
                        && !rendered.contains("-25291")
                        && !rendered.contains("-25307"),
                    "raw OSStatus leaked into error: {rendered}"
                );
                if is_no_keychain_error(&rendered) {
                    return;
                }
                panic!("keychain roundtrip failed: {rendered}");
            }
        }

        let loaded = provider.load_secret().unwrap().unwrap();
        assert_eq!(loaded, secret);

        provider.delete_secret().unwrap();
        assert!(provider.load_secret().unwrap().is_none());
    }

    #[derive(Default)]
    struct MemoryKeychainStore {
        entitled: std::sync::atomic::AtomicBool,
        corrupt_readback: std::sync::atomic::AtomicBool,
        hide_on_readback: std::sync::atomic::AtomicBool,
        entries: std::sync::Mutex<std::collections::HashMap<(String, String), Vec<u8>>>,
    }

    impl MemoryKeychainStore {
        fn entitled() -> Self {
            Self {
                entitled: std::sync::atomic::AtomicBool::new(true),
                corrupt_readback: std::sync::atomic::AtomicBool::new(false),
                hide_on_readback: std::sync::atomic::AtomicBool::new(false),
                entries: std::sync::Mutex::new(std::collections::HashMap::new()),
            }
        }

        fn set_entitled(&self, value: bool) {
            self.entitled
                .store(value, std::sync::atomic::Ordering::SeqCst);
        }

        fn remove(&self, slot: KeySlot, account: &str) {
            self.entries
                .lock()
                .unwrap()
                .remove(&(slot.keychain_service().to_string(), account.to_string()));
        }

        fn insert_raw(&self, slot: KeySlot, account: &str, secret: Vec<u8>) {
            self.entries.lock().unwrap().insert(
                (slot.keychain_service().to_string(), account.to_string()),
                secret,
            );
        }

        fn get_raw(&self, slot: KeySlot, account: &str) -> Option<Vec<u8>> {
            self.entries
                .lock()
                .unwrap()
                .get(&(slot.keychain_service().to_string(), account.to_string()))
                .cloned()
        }
    }

    impl KeychainStore for MemoryKeychainStore {
        fn check_entitlement(&self) -> Result<bool> {
            Ok(self.entitled.load(std::sync::atomic::Ordering::SeqCst))
        }

        fn lookup(&self, slot: KeySlot, account: &str) -> Result<KeychainLookup> {
            if !self.entitled.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(KeychainLookup::EntitlementMissing);
            }
            if self
                .hide_on_readback
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(KeychainLookup::Missing);
            }
            match self
                .entries
                .lock()
                .unwrap()
                .get(&(slot.keychain_service().to_string(), account.to_string()))
                .cloned()
            {
                Some(mut bytes) => {
                    if self
                        .corrupt_readback
                        .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        bytes[0] ^= 0xff;
                    }
                    Ok(KeychainLookup::Found(bytes))
                }
                None => Ok(KeychainLookup::Missing),
            }
        }

        fn add_only(
            &self,
            slot: KeySlot,
            account: &str,
            secret: &[u8],
        ) -> Result<KeychainAddResult> {
            if !self.entitled.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(KeychainAddResult::EntitlementMissing);
            }
            let mut map = self.entries.lock().unwrap();
            let key = (slot.keychain_service().to_string(), account.to_string());
            if map.contains_key(&key) {
                return Ok(KeychainAddResult::Duplicate);
            }
            map.insert(key, secret.to_vec());
            Ok(KeychainAddResult::Added)
        }

        fn list_accounts(&self, slot: KeySlot) -> Result<Vec<String>> {
            if !self.entitled.load(std::sync::atomic::Ordering::SeqCst) {
                bail!("{MSG_KEYCHAIN_UNENTITLED}");
            }
            let service = slot.keychain_service();
            let map = self.entries.lock().unwrap();
            Ok(map
                .keys()
                .filter(|(svc, _)| svc == service)
                .map(|(_, acct)| acct.clone())
                .collect())
        }
    }

    #[::core::prelude::v1::test]
    fn access_group_validation_requires_ten_char_team_id_and_service_label() {
        assert!(is_valid_team_access_group("AB12CD34EF.xyz.tinycloud.node"));
        assert!(!is_valid_team_access_group("AB12CD34EF.*"));
        assert!(!is_valid_team_access_group("ab12cd34ef.xyz.tinycloud.node"));
        assert!(!is_valid_team_access_group("SHORT.xyz.tinycloud.node"));
        assert!(!is_valid_team_access_group("AB12CD34EF.xyz.tinycloud.exo"));
    }

    #[::core::prelude::v1::test]
    fn per_node_slot_gives_two_macs_independent_identities_without_collision() {
        let store = MemoryKeychainStore::entitled();
        let mac_a = tempdir().unwrap();
        let mac_b = tempdir().unwrap();

        let state_a =
            resolve_provider_state_with_store(mac_a.path(), IdentityPurpose::Serve, &store)
                .unwrap();
        let state_b =
            resolve_provider_state_with_store(mac_b.path(), IdentityPurpose::Serve, &store)
                .unwrap();

        assert!(state_a.created);
        assert!(state_b.created);
        assert_eq!(state_a.backend, Some(KeyBackend::MacosKeychain));
        assert_eq!(state_b.backend, Some(KeyBackend::MacosKeychain));
        assert_ne!(state_a.node_did, state_b.node_did);

        let marker_a = read_custody_marker(mac_a.path()).unwrap().unwrap();
        let marker_b = read_custody_marker(mac_b.path()).unwrap().unwrap();
        assert_ne!(marker_a.node_id, marker_b.node_id);
        assert_eq!(Some(marker_a.node_did), state_a.node_did);
        assert_eq!(Some(marker_b.node_did), state_b.node_did);

        // Rebooting either Mac loads its exact identity without creating a new one.
        let reload_a =
            resolve_provider_state_with_store(mac_a.path(), IdentityPurpose::Serve, &store)
                .unwrap();
        assert!(!reload_a.created);
        assert_eq!(reload_a.node_did, state_a.node_did);
    }

    #[::core::prelude::v1::test]
    fn custody_marker_fails_closed_when_unentitled_or_key_missing_and_never_regenerates() {
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();

        let first =
            resolve_provider_state_with_store(data.path(), IdentityPurpose::Serve, &store).unwrap();
        let marker = read_custody_marker(data.path()).unwrap().unwrap();
        let account = keychain_slot_account(&marker.node_id);

        // Unentitled build: fails closed with plain-English copy (no raw OSStatus).
        store.set_entitled(false);
        let err = resolve_provider_state_with_store(data.path(), IdentityPurpose::Serve, &store)
            .unwrap_err();
        let rendered = format!("{err:#}");
        assert_eq!(rendered, MSG_KEYCHAIN_UNENTITLED);
        assert!(!rendered.contains("-34018"));
        assert!(!EncryptedFileProvider::new(data.path(), KeySlot::Identity).has_secret());

        let custody = inspect_key_custody_with_store(data.path(), &store)
            .unwrap()
            .unwrap();
        assert_eq!(custody.status, KeyCustodyStatus::Unentitled);
        assert_eq!(custody.message.as_deref(), Some(MSG_KEYCHAIN_UNENTITLED));

        // Entitled again, but key removed / iCloud signed out: fails closed and never generates a new DID.
        store.set_entitled(true);
        store.remove(KeySlot::Identity, &account);
        let err = resolve_provider_state_with_store(data.path(), IdentityPurpose::Serve, &store)
            .unwrap_err();
        let rendered = format!("{err:#}");
        assert_eq!(rendered, MSG_KEYCHAIN_KEY_MISSING);
        assert!(!rendered.contains("-25300"));
        assert_eq!(
            read_custody_marker(data.path()).unwrap().unwrap().node_did,
            first.node_did.unwrap()
        );

        let custody = inspect_key_custody_with_store(data.path(), &store)
            .unwrap()
            .unwrap();
        assert_eq!(custody.status, KeyCustodyStatus::KeyMissing);
        assert_eq!(custody.message.as_deref(), Some(MSG_KEYCHAIN_KEY_MISSING));
    }

    #[::core::prelude::v1::test]
    fn custody_marker_fails_closed_when_at_rest_root_missing_after_initial_creation() {
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();

        resolve_provider_state_with_store(data.path(), IdentityPurpose::Serve, &store).unwrap();
        let marker = read_custody_marker(data.path()).unwrap().unwrap();
        assert!(marker.at_rest_root_stored);
        let root =
            resolve_at_rest_root_state_with_store(data.path(), IdentityPurpose::Serve, &store)
                .unwrap();
        assert!(!root.created);
        assert!(root.root.is_some());

        // Removing the synced at-rest root must fail closed rather than creating a replacement root.
        store.remove(KeySlot::AtRestRoot, &keychain_slot_account(&marker.node_id));
        let err =
            resolve_at_rest_root_state_with_store(data.path(), IdentityPurpose::Serve, &store)
                .unwrap_err();
        assert_eq!(format!("{err:#}"), MSG_KEYCHAIN_KEY_MISSING);

        // Even if an older marker says at_rest_root_stored=false, serve must never mint
        // a new at-rest root into a Keychain slot.
        let mut lowered = marker.clone();
        lowered.at_rest_root_stored = false;
        write_custody_marker(data.path(), &lowered).unwrap();
        let err =
            resolve_at_rest_root_state_with_store(data.path(), IdentityPurpose::Serve, &store)
                .unwrap_err();
        assert_eq!(format!("{err:#}"), MSG_KEYCHAIN_KEY_MISSING);
        assert!(store
            .get_raw(KeySlot::AtRestRoot, &keychain_slot_account(&marker.node_id))
            .is_none());
    }

    #[::core::prelude::v1::test]
    fn custody_marker_takes_precedence_over_leftover_encrypted_files() {
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();

        let id_file = EncryptedFileProvider::new(data.path(), KeySlot::Identity);
        let secret = [11u8; 32];
        id_file.store_secret(&secret).unwrap();
        let expected_did = StaticSecret::new(secret.to_vec()).unwrap().node_did();
        assert_eq!(
            provider_backend_with_store(data.path(), &store).unwrap(),
            KeyBackend::EncryptedFile
        );

        let node_id = generate_node_id();
        let account = keychain_slot_account(&node_id);
        store.insert_raw(KeySlot::Identity, &account, secret.to_vec());
        write_custody_marker(
            data.path(),
            &KeyCustodyMarker {
                version: CUSTODY_MARKER_VERSION,
                backend: KeyBackend::MacosKeychain,
                node_id,
                node_did: expected_did.clone(),
                at_rest_root_stored: false,
            },
        )
        .unwrap();

        // Even while identity.key.enc is still on disk, custody.json wins.
        assert!(id_file.has_secret());
        assert_eq!(
            provider_backend_with_store(data.path(), &store).unwrap(),
            KeyBackend::MacosKeychain
        );
        let state =
            resolve_provider_state_with_store(data.path(), IdentityPurpose::Serve, &store).unwrap();
        assert_eq!(state.backend, Some(KeyBackend::MacosKeychain));
        assert_eq!(state.node_did.as_deref(), Some(expected_did.as_str()));
    }

    #[::core::prelude::v1::test]
    fn migrate_to_macos_keychain_migrates_verifies_writes_marker_and_removes_files_idempotently() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();
        let keys = provider_keys();

        let id_file = EncryptedFileProvider::new(data.path(), KeySlot::Identity);
        let at_rest_file = EncryptedFileProvider::new(data.path(), KeySlot::AtRestRoot);
        let id_secret = [21u8; 32];
        let at_rest_secret = [22u8; AT_REST_ROOT_LEN];
        id_file.store_secret(&id_secret).unwrap();
        at_rest_file.store_secret(&at_rest_secret).unwrap();
        let expected_did = StaticSecret::new(id_secret.to_vec()).unwrap().node_did();

        let result =
            migrate_to_macos_keychain_with_store(Some(&keys), data.path(), &store).unwrap();
        assert!(result.migrated);
        assert!(!result.already_migrated);
        assert_eq!(result.key_backend, KeyBackend::MacosKeychain);
        assert_eq!(result.node_did, expected_did);
        assert!(result.at_rest_root);
        assert_eq!(result.message, MSG_MIGRATION_SUCCESS);
        assert_eq!(result.backup_tip, MSG_MIGRATION_BACKUP_TIP);
        assert!(!id_file.has_secret());
        assert!(!at_rest_file.has_secret());

        let marker = read_custody_marker(data.path()).unwrap().unwrap();
        assert_eq!(marker.node_id, result.node_id);
        assert_eq!(marker.node_did, expected_did);
        assert!(marker.at_rest_root_stored);

        // Both slots resolve identically from Keychain.
        let reloaded_id =
            resolve_provider_state_with_store(data.path(), IdentityPurpose::Serve, &store).unwrap();
        assert_eq!(reloaded_id.node_did.as_deref(), Some(expected_did.as_str()));
        let reloaded_root =
            resolve_at_rest_root_state_with_store(data.path(), IdentityPurpose::Serve, &store)
                .unwrap();
        assert_eq!(reloaded_root.root.unwrap().as_slice(), &at_rest_secret);

        // Re-running migration is idempotent and uses the already-migrated message.
        let rerun = migrate_to_macos_keychain_with_store(Some(&keys), data.path(), &store).unwrap();
        assert!(!rerun.migrated);
        assert!(rerun.already_migrated);
        assert_eq!(rerun.node_id, result.node_id);
        assert_eq!(rerun.node_did, expected_did);
        assert_eq!(rerun.message, MSG_MIGRATION_ALREADY_MIGRATED);
        assert!(!rerun.message.starts_with("Moved"));
    }

    #[::core::prelude::v1::test]
    fn migrate_to_macos_keychain_preserves_files_on_readback_failure() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let store = MemoryKeychainStore::entitled();
        store
            .corrupt_readback
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let data = tempdir().unwrap();
        let keys = provider_keys();

        let id_file = EncryptedFileProvider::new(data.path(), KeySlot::Identity);
        let at_rest_file = EncryptedFileProvider::new(data.path(), KeySlot::AtRestRoot);
        id_file.store_secret(&[31u8; 32]).unwrap();
        at_rest_file
            .store_secret(&[32u8; AT_REST_ROOT_LEN])
            .unwrap();

        let err =
            migrate_to_macos_keychain_with_store(Some(&keys), data.path(), &store).unwrap_err();
        assert!(format!("{err:#}").contains("read-back verification failed"));
        assert!(id_file.has_secret());
        assert!(at_rest_file.has_secret());
        assert!(read_custody_marker(data.path()).unwrap().is_none());
    }

    #[::core::prelude::v1::test]
    fn migrate_to_macos_keychain_refuses_differing_existing_keychain_slot_without_overwriting() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();
        let keys = provider_keys();

        let id_secret = [41u8; 32];
        let local_at_rest = [42u8; AT_REST_ROOT_LEN];
        let other_at_rest = [99u8; AT_REST_ROOT_LEN];
        let expected_did = StaticSecret::new(id_secret.to_vec()).unwrap().node_did();
        let node_id = generate_node_id();
        let account = keychain_slot_account(&node_id);

        // Pre-seed a matching identity + matching custody marker (resumed migration),
        // but a DIFFERENT at-rest root in Keychain.
        EncryptedFileProvider::new(data.path(), KeySlot::Identity)
            .store_secret(&id_secret)
            .unwrap();
        EncryptedFileProvider::new(data.path(), KeySlot::AtRestRoot)
            .store_secret(&local_at_rest)
            .unwrap();
        store.insert_raw(KeySlot::Identity, &account, id_secret.to_vec());
        store.insert_raw(KeySlot::AtRestRoot, &account, other_at_rest.to_vec());
        write_custody_marker(
            data.path(),
            &KeyCustodyMarker {
                version: CUSTODY_MARKER_VERSION,
                backend: KeyBackend::MacosKeychain,
                node_id,
                node_did: expected_did,
                at_rest_root_stored: false,
            },
        )
        .unwrap();

        let err =
            migrate_to_macos_keychain_with_store(Some(&keys), data.path(), &store).unwrap_err();
        assert!(format!("{err:#}").contains("refusing to overwrite"));
        // Existing synced Keychain item is untouched and local files stay intact.
        assert_eq!(
            store.get_raw(KeySlot::AtRestRoot, &account).as_deref(),
            Some(other_at_rest.as_slice())
        );
        assert!(EncryptedFileProvider::new(data.path(), KeySlot::Identity).has_secret());
        assert!(EncryptedFileProvider::new(data.path(), KeySlot::AtRestRoot).has_secret());
    }

    #[cfg(unix)]
    #[::core::prelude::v1::test]
    fn migrate_to_macos_keychain_refuses_while_serve_lock_is_held() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();
        let keys = provider_keys();

        EncryptedFileProvider::new(data.path(), KeySlot::Identity)
            .store_secret(&[51u8; 32])
            .unwrap();
        let _serve_guard = acquire_key_serve_lock(data.path()).unwrap();

        let err =
            migrate_to_macos_keychain_with_store(Some(&keys), data.path(), &store).unwrap_err();
        assert!(format!("{err:#}").contains("currently running"));
        assert!(EncryptedFileProvider::new(data.path(), KeySlot::Identity).has_secret());
    }

    #[::core::prelude::v1::test]
    fn list_and_adopt_icloud_slot_moves_node_explicitly_and_refuses_non_empty_dir() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let store = MemoryKeychainStore::entitled();
        let keys = provider_keys();

        // Mac A boots and creates a synced recovery slot (identity + at-rest root).
        let mac_a = tempdir().unwrap();
        let state_a =
            resolve_provider_state_with_store(mac_a.path(), IdentityPurpose::Serve, &store)
                .unwrap();
        let root_a =
            resolve_at_rest_root_state_with_store(mac_a.path(), IdentityPurpose::Serve, &store)
                .unwrap()
                .root
                .unwrap();
        let did_a = state_a.node_did.unwrap();

        // Single slot auto-selects on a clean Mac C.
        let mac_c = tempdir().unwrap();
        let listed = list_icloud_slots_with_store(&store).unwrap();
        assert_eq!(listed.slots.len(), 1);
        assert_eq!(listed.slots[0].node_did, did_a);
        assert!(listed.slots[0].at_rest_root);

        let adopted = adopt_icloud_slot_with_store(
            Some(&keys),
            mac_c.path(),
            &AdoptSelector::default(),
            &store,
        )
        .unwrap();
        assert!(adopted.adopted);
        assert_eq!(adopted.node_did, did_a);
        assert!(adopted.at_rest_root);

        // Mac C now resolves Mac A's exact DID and at-rest root.
        let c_id = resolve_provider_state_with_store(mac_c.path(), IdentityPurpose::Serve, &store)
            .unwrap();
        assert_eq!(c_id.node_did.as_deref(), Some(did_a.as_str()));
        let c_root =
            resolve_at_rest_root_state_with_store(mac_c.path(), IdentityPurpose::Serve, &store)
                .unwrap()
                .root
                .unwrap();
        assert_eq!(*c_root, *root_a);

        // Mac B adds a second synced slot -> clean Mac D must specify --node-did.
        let mac_b = tempdir().unwrap();
        let did_b = resolve_provider_state_with_store(mac_b.path(), IdentityPurpose::Serve, &store)
            .unwrap()
            .node_did
            .unwrap();
        let mac_d = tempdir().unwrap();
        let err = adopt_icloud_slot_with_store(
            Some(&keys),
            mac_d.path(),
            &AdoptSelector::default(),
            &store,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("--node-did"));

        let adopted_b = adopt_icloud_slot_with_store(
            Some(&keys),
            mac_d.path(),
            &AdoptSelector {
                node_id: None,
                node_did: Some(did_b.clone()),
            },
            &store,
        )
        .unwrap();
        assert_eq!(adopted_b.node_did, did_b);

        // Adopting a different slot into a Mac that already has one is refused.
        let err = adopt_icloud_slot_with_store(
            Some(&keys),
            mac_d.path(),
            &AdoptSelector {
                node_id: None,
                node_did: Some(did_a),
            },
            &store,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("already has a TinyCloud Node identity"));
    }

    #[::core::prelude::v1::test]
    fn keychain_restore_uses_per_node_slot_and_never_overwrites_differing_synced_slot() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let store = MemoryKeychainStore::entitled();
        let keys = provider_keys();

        let id_secret = StaticSecret::new(vec![61u8; 32]).unwrap();
        let at_rest = [62u8; AT_REST_ROOT_LEN];
        let node_id = generate_node_id();
        let bundle_dir = tempdir().unwrap();
        let bundle_path = bundle_dir.path().join("mac.bundle");
        let bundle = build_backup_bundle_with_node_id(
            &BackupPayload {
                identity_secret: id_secret.as_bytes().to_vec(),
                at_rest_root: Some(at_rest.to_vec()),
            },
            KeyBackend::MacosKeychain,
            &id_secret.node_did(),
            Some(node_id.clone()),
            b"passphrase",
        )
        .unwrap();
        write_private_json_file(&bundle_path, &bundle).unwrap();

        // Clean restore into Keychain populates the bundle's own node_id slot and custody.json.
        let target = tempdir().unwrap();
        let restored = restore_keys_with_store(
            Some(&keys),
            target.path(),
            &bundle_path,
            b"passphrase",
            false,
            &store,
        )
        .unwrap();
        assert_eq!(restored.key_backend, KeyBackend::MacosKeychain);
        assert_eq!(restored.node_did, id_secret.node_did());
        let marker = read_custody_marker(target.path()).unwrap().unwrap();
        assert_eq!(marker.node_id, node_id);
        assert!(marker.at_rest_root_stored);

        // If another Mac holds a DIFFERENT secret in that same Keychain slot,
        // even --force must refuse to overwrite or delete it.
        let other_target = tempdir().unwrap();
        let conflicting_store = MemoryKeychainStore::entitled();
        let account = keychain_slot_account(&node_id);
        let existing_other = [77u8; 32];
        conflicting_store.insert_raw(KeySlot::Identity, &account, existing_other.to_vec());
        let err = restore_keys_with_store(
            Some(&keys),
            other_target.path(),
            &bundle_path,
            b"passphrase",
            true,
            &conflicting_store,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("refusing to overwrite"));
        assert_eq!(
            conflicting_store
                .get_raw(KeySlot::Identity, &account)
                .as_deref(),
            Some(existing_other.as_slice())
        );
    }

    #[::core::prelude::v1::test]
    fn adopt_icloud_refuses_slot_missing_at_rest_root_and_lone_stray_at_rest_file() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let store = MemoryKeychainStore::entitled();
        let keys = provider_keys();

        // Seed only the identity item in iCloud Keychain (at-rest root still syncing).
        let node_id = generate_node_id();
        let account = keychain_slot_account(&node_id);
        let secret = StaticSecret::new(vec![71u8; 32]).unwrap();
        store.insert_raw(KeySlot::Identity, &account, secret.as_bytes().to_vec());

        let clean_dir = tempdir().unwrap();
        let err = adopt_icloud_slot_with_store(
            Some(&keys),
            clean_dir.path(),
            &AdoptSelector::default(),
            &store,
        )
        .unwrap_err();
        assert_eq!(format!("{err:#}"), MSG_ICLOUD_SYNCING_TRY_AGAIN);
        assert!(read_custody_marker(clean_dir.path()).unwrap().is_none());

        // Once the at-rest root arrives, a lone stray at-rest.key.enc on disk is still refused.
        store.insert_raw(KeySlot::AtRestRoot, &account, vec![72u8; AT_REST_ROOT_LEN]);
        let stray_dir = tempdir().unwrap();
        EncryptedFileProvider::new(stray_dir.path(), KeySlot::AtRestRoot)
            .store_secret(&[73u8; AT_REST_ROOT_LEN])
            .unwrap();
        let err = adopt_icloud_slot_with_store(
            Some(&keys),
            stray_dir.path(),
            &AdoptSelector::default(),
            &store,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("local encrypted node keys"));
        assert!(read_custody_marker(stray_dir.path()).unwrap().is_none());

        // Clean directory adopts cleanly, warns to stop the old Mac first, and upgrades legacy flags.
        let adopted = adopt_icloud_slot_with_store(
            Some(&keys),
            clean_dir.path(),
            &AdoptSelector::default(),
            &store,
        )
        .unwrap();
        assert!(adopted.adopted);
        assert!(adopted.at_rest_root);
        assert_eq!(adopted.next_step, MSG_ADOPT_NEXT_STEP);
        assert!(adopted.next_step.contains("old Mac"));
        assert!(
            read_custody_marker(clean_dir.path())
                .unwrap()
                .unwrap()
                .at_rest_root_stored
        );

        // Idempotent re-adoption upgrades an older at_rest_root_stored=false marker to true.
        write_custody_marker(
            clean_dir.path(),
            &KeyCustodyMarker {
                version: CUSTODY_MARKER_VERSION,
                backend: KeyBackend::MacosKeychain,
                node_id: node_id.clone(),
                node_did: secret.node_did(),
                at_rest_root_stored: false,
            },
        )
        .unwrap();
        let readopted = adopt_icloud_slot_with_store(
            Some(&keys),
            clean_dir.path(),
            &AdoptSelector::default(),
            &store,
        )
        .unwrap();
        assert!(readopted.already_adopted);
        assert!(readopted.at_rest_root);
        assert_eq!(readopted.next_step, MSG_ADOPT_NEXT_STEP);
        assert!(
            read_custody_marker(clean_dir.path())
                .unwrap()
                .unwrap()
                .at_rest_root_stored
        );
    }

    #[::core::prelude::v1::test]
    fn migrate_to_macos_keychain_resumed_after_partial_cleanup_preserves_at_rest_root_stored() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let keys = provider_keys();

        // Case 1: Resumed migration where at-rest.key.enc was already removed,
        // identity.key.enc remains, and both keys + marker are in Keychain.
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();
        let id_secret = [81u8; 32];
        let existing_root = [82u8; AT_REST_ROOT_LEN];
        let did = StaticSecret::new(id_secret.to_vec()).unwrap().node_did();
        let node_id = generate_node_id();
        let account = keychain_slot_account(&node_id);

        EncryptedFileProvider::new(data.path(), KeySlot::Identity)
            .store_secret(&id_secret)
            .unwrap();
        store.insert_raw(KeySlot::Identity, &account, id_secret.to_vec());
        store.insert_raw(KeySlot::AtRestRoot, &account, existing_root.to_vec());
        write_custody_marker(
            data.path(),
            &KeyCustodyMarker {
                version: CUSTODY_MARKER_VERSION,
                backend: KeyBackend::MacosKeychain,
                node_id: node_id.clone(),
                node_did: did,
                at_rest_root_stored: true,
            },
        )
        .unwrap();

        let resumed =
            migrate_to_macos_keychain_with_store(Some(&keys), data.path(), &store).unwrap();
        assert!(resumed.migrated);
        assert!(resumed.at_rest_root);
        assert!(!EncryptedFileProvider::new(data.path(), KeySlot::Identity).has_secret());
        assert_eq!(
            store.get_raw(KeySlot::AtRestRoot, &account).as_deref(),
            Some(existing_root.as_slice())
        );
        assert!(
            read_custody_marker(data.path())
                .unwrap()
                .unwrap()
                .at_rest_root_stored
        );

        // Removing the Keychain at-rest item afterward must fail closed.
        store.remove(KeySlot::AtRestRoot, &account);
        let err =
            resolve_at_rest_root_state_with_store(data.path(), IdentityPurpose::Serve, &store)
                .unwrap_err();
        assert_eq!(format!("{err:#}"), MSG_KEYCHAIN_KEY_MISSING);

        // Case 2: Option A node with identity.key.enc and no at-rest.key.enc gets
        // a newly generated at-rest root stored in Keychain during migration.
        let opt_a_store = MemoryKeychainStore::entitled();
        let opt_a_data = tempdir().unwrap();
        EncryptedFileProvider::new(opt_a_data.path(), KeySlot::Identity)
            .store_secret(&[83u8; 32])
            .unwrap();
        let migrated_opt_a =
            migrate_to_macos_keychain_with_store(Some(&keys), opt_a_data.path(), &opt_a_store)
                .unwrap();
        assert!(migrated_opt_a.migrated);
        assert!(migrated_opt_a.at_rest_root);
        let opt_a_marker = read_custody_marker(opt_a_data.path()).unwrap().unwrap();
        assert!(opt_a_marker.at_rest_root_stored);
        assert!(opt_a_store
            .get_raw(
                KeySlot::AtRestRoot,
                &keychain_slot_account(&opt_a_marker.node_id)
            )
            .is_some());
    }

    #[::core::prelude::v1::test]
    fn keychain_restore_without_at_rest_root_preserves_flag_and_refuses_force_did_switch() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let keys = provider_keys();
        let bundle_dir = tempdir().unwrap();

        // Part A: Existing Keychain slot with identity + at-rest root (at_rest_root_stored: true).
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();
        let id_secret = StaticSecret::new(vec![91u8; 32]).unwrap();
        let at_rest = [92u8; AT_REST_ROOT_LEN];
        let node_id = generate_node_id();
        let account = keychain_slot_account(&node_id);
        store.insert_raw(KeySlot::Identity, &account, id_secret.as_bytes().to_vec());
        store.insert_raw(KeySlot::AtRestRoot, &account, at_rest.to_vec());
        write_custody_marker(
            data.path(),
            &KeyCustodyMarker {
                version: CUSTODY_MARKER_VERSION,
                backend: KeyBackend::MacosKeychain,
                node_id: node_id.clone(),
                node_did: id_secret.node_did(),
                at_rest_root_stored: true,
            },
        )
        .unwrap();

        let id_only_bundle_path = bundle_dir.path().join("id-only.bundle");
        let id_only_bundle = build_backup_bundle_with_node_id(
            &BackupPayload {
                identity_secret: id_secret.as_bytes().to_vec(),
                at_rest_root: None,
            },
            KeyBackend::MacosKeychain,
            &id_secret.node_did(),
            Some(node_id.clone()),
            b"passphrase",
        )
        .unwrap();
        write_private_json_file(&id_only_bundle_path, &id_only_bundle).unwrap();

        let restored = restore_keys_with_store(
            Some(&keys),
            data.path(),
            &id_only_bundle_path,
            b"passphrase",
            false,
            &store,
        )
        .unwrap();
        assert!(restored.at_rest_root);
        assert_eq!(
            store.get_raw(KeySlot::AtRestRoot, &account).as_deref(),
            Some(at_rest.as_slice())
        );
        assert!(
            read_custody_marker(data.path())
                .unwrap()
                .unwrap()
                .at_rest_root_stored
        );

        // If the Keychain at-rest item is later removed, serve still fails closed.
        store.remove(KeySlot::AtRestRoot, &account);
        let err =
            resolve_at_rest_root_state_with_store(data.path(), IdentityPurpose::Serve, &store)
                .unwrap_err();
        assert_eq!(format!("{err:#}"), MSG_KEYCHAIN_KEY_MISSING);

        // Part B: Fresh restore from an identity-only bundle ensures an at-rest root is created.
        let fresh_store = MemoryKeychainStore::entitled();
        let fresh_data = tempdir().unwrap();
        let fresh_restored = restore_keys_with_store(
            Some(&keys),
            fresh_data.path(),
            &id_only_bundle_path,
            b"passphrase",
            false,
            &fresh_store,
        )
        .unwrap();
        assert!(fresh_restored.at_rest_root);
        assert!(
            read_custody_marker(fresh_data.path())
                .unwrap()
                .unwrap()
                .at_rest_root_stored
        );
        assert!(fresh_store.get_raw(KeySlot::AtRestRoot, &account).is_some());

        // Part C: Restoring a different DID over an existing Keychain node refuses even with --force.
        let other_secret = StaticSecret::new(vec![93u8; 32]).unwrap();
        let other_bundle_path = bundle_dir.path().join("other.bundle");
        let other_bundle = build_backup_bundle_with_node_id(
            &BackupPayload {
                identity_secret: other_secret.as_bytes().to_vec(),
                at_rest_root: Some([94u8; AT_REST_ROOT_LEN].to_vec()),
            },
            KeyBackend::MacosKeychain,
            &other_secret.node_did(),
            Some(generate_node_id()),
            b"passphrase",
        )
        .unwrap();
        write_private_json_file(&other_bundle_path, &other_bundle).unwrap();

        let err = restore_keys_with_store(
            Some(&keys),
            fresh_data.path(),
            &other_bundle_path,
            b"passphrase",
            true,
            &fresh_store,
        )
        .unwrap_err();
        let rendered = format!("{err:#}");
        assert!(rendered.contains("adopt-icloud"), "{rendered}");
        assert_eq!(
            read_custody_marker(fresh_data.path())
                .unwrap()
                .unwrap()
                .node_did,
            id_secret.node_did()
        );
    }

    #[cfg(unix)]
    #[::core::prelude::v1::test]
    fn encrypted_file_restore_refuses_while_serve_lock_is_held() {
        if cfg!(target_os = "macos") {
            return;
        }
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let keys = provider_keys();

        let src = tempdir().unwrap();
        let id_secret = StaticSecret::new(vec![95u8; 32]).unwrap();
        let bundle_path = src.path().join("ef.bundle");
        let bundle = build_backup_bundle(
            &BackupPayload {
                identity_secret: id_secret.as_bytes().to_vec(),
                at_rest_root: Some([96u8; AT_REST_ROOT_LEN].to_vec()),
            },
            KeyBackend::EncryptedFile,
            &id_secret.node_did(),
            b"passphrase",
        )
        .unwrap();
        write_private_json_file(&bundle_path, &bundle).unwrap();

        let target = tempdir().unwrap();
        let _serve_guard = acquire_key_serve_lock(target.path()).unwrap();
        let err = restore_keys(
            Some(&keys),
            target.path(),
            &bundle_path,
            b"passphrase",
            false,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("currently running"));
    }

    #[cfg(unix)]
    #[::core::prelude::v1::test]
    fn migrate_lock_wait_retries_until_serve_lock_releases() {
        let _lock = env_lock();
        let _env = EnvGuard::unset(STATIC_ENV_KEY);
        let store = MemoryKeychainStore::entitled();
        let data = tempdir().unwrap();
        let keys = provider_keys();

        EncryptedFileProvider::new(data.path(), KeySlot::Identity)
            .store_secret(&[97u8; 32])
            .unwrap();
        let serve_guard = acquire_key_serve_lock(data.path()).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            drop(serve_guard);
        });

        let result = migrate_to_macos_keychain_with_store_and_wait(
            Some(&keys),
            data.path(),
            &store,
            Some((
                std::time::Duration::from_secs(2),
                std::time::Duration::from_millis(25),
            )),
        )
        .unwrap();
        releaser.join().unwrap();
        assert!(result.migrated);
        assert!(result.at_rest_root);
    }

    #[::core::prelude::v1::test]
    fn macos_osstatus_mapping_uses_plain_english_with_no_raw_codes() {
        let cases = [
            (
                ERR_SEC_INTERACTION_NOT_ALLOWED,
                KeychainErrorKind::Locked,
                MSG_KEYCHAIN_LOCKED,
            ),
            (
                ERR_SEC_MISSING_ENTITLEMENT,
                KeychainErrorKind::Unentitled,
                MSG_KEYCHAIN_UNENTITLED,
            ),
            (
                ERR_SEC_NOT_AVAILABLE,
                KeychainErrorKind::Unavailable,
                MSG_KEYCHAIN_UNAVAILABLE,
            ),
            (
                ERR_SEC_NO_DEFAULT_KEYCHAIN,
                KeychainErrorKind::Unavailable,
                MSG_KEYCHAIN_UNAVAILABLE,
            ),
            (
                ERR_SEC_USER_CANCELED,
                KeychainErrorKind::AccessDenied,
                MSG_KEYCHAIN_ACCESS_DENIED,
            ),
            (
                ERR_SEC_AUTH_FAILED,
                KeychainErrorKind::AccessDenied,
                MSG_KEYCHAIN_ACCESS_DENIED,
            ),
            (
                -99999,
                KeychainErrorKind::Other,
                MSG_KEYCHAIN_OPERATION_FAILED,
            ),
        ];

        for (code, expected_kind, expected_msg) in cases {
            let mapped = map_macos_keychain_status(code);
            assert_eq!(mapped.kind, expected_kind);
            assert_eq!(mapped.message, expected_msg);
            assert!(!mapped.message.contains(&code.to_string()), "{mapped:?}");
            let err = anyhow::Error::new(mapped);
            let rendered = plain_custody_error_message(&err);
            assert_eq!(rendered, expected_msg);
        }

        let locked = map_macos_keychain_status(-25308);
        assert!(locked
            .message
            .contains("macOS Keychain is locked right now"));
    }
}
