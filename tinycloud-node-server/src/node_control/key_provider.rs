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
use tinycloud_core::keys::StaticSecret;
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "macos")]
use core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::{CFData, CFDataRef},
    dictionary::CFDictionary,
    string::CFString,
};
#[cfg(target_os = "macos")]
use core_foundation_sys::base::{CFGetTypeID, CFRelease, CFTypeRef};
#[cfg(target_os = "macos")]
use core_foundation_sys::string::CFStringRef;
#[cfg(target_os = "macos")]
use security_framework_sys::{
    access_control::kSecAttrAccessibleAfterFirstUnlock,
    base::{errSecDuplicateItem, errSecItemNotFound},
    item::{
        kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecAttrSynchronizableAny,
        kSecClass, kSecClassGenericPassword, kSecReturnData, kSecUseAuthenticationUI,
        kSecUseAuthenticationUISkip, kSecUseDataProtectionKeychain, kSecValueData,
    },
    keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete},
};
#[cfg(target_os = "macos")]
extern "C" {
    static kSecAttrAccessible: CFStringRef;
}
#[cfg(target_os = "macos")]
use sha2::{Digest, Sha256};
#[cfg(feature = "dstack")]
use std::future::Future;

use crate::{
    config::{Keys, KeysConfig},
    node_control::paths::KeyBackend,
};

#[cfg(target_os = "macos")]
use super::paths::SERVICE_LABEL;

const STATIC_ENV_KEY: &str = "TINYCLOUD_KEYS_SECRET";
#[cfg(target_os = "macos")]
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;
#[cfg(target_os = "macos")]
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
#[cfg(target_os = "macos")]
const ERR_SEC_NO_DEFAULT_KEYCHAIN: i32 = -25307;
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
/// macOS: the data-protection keychain, whose items are synchronizable
/// (iCloud Keychain), as the signed binaries carry the keychain-access-group
/// entitlement. A binary without that entitlement, and a data root whose
/// identity is already in `<data_root>/keys/`, use the encrypted files
/// there instead; the node never uses the classic login keychain.
/// Elsewhere: the encrypted files.
pub fn provider_backend(data_root: &Path) -> Result<KeyBackend> {
    #[cfg(target_os = "macos")]
    {
        if EncryptedFileProvider::new(data_root, KeySlot::Identity).has_secret() {
            return Ok(KeyBackend::EncryptedFile);
        }
        match MacosKeychainProvider::new(data_root, KeySlot::Identity).lookup()? {
            MacosLookupOutcome::Found(_) | MacosLookupOutcome::Missing => {
                Ok(KeyBackend::MacosKeychain)
            }
            MacosLookupOutcome::EntitlementMissing => {
                tracing::info!(
                    keys_dir = %data_root.join("keys").display(),
                    "this binary has no keychain-access-group entitlement; node keys are kept in encrypted files"
                );
                Ok(KeyBackend::EncryptedFile)
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = data_root;
        Ok(KeyBackend::EncryptedFile)
    }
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
    let output_path = output.unwrap_or_else(|| default_backup_path(data_root));
    let bundle = build_backup_bundle(
        &BackupPayload {
            identity_secret: secret.as_bytes().to_vec(),
            at_rest_root: at_rest.root.as_ref().map(|root| root.to_vec()),
        },
        backend,
        &node_did,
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
    let backend = provider_backend(data_root)?;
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
/// `force` is set; a slot that already holds the bundle's secret is left
/// as it is. The node must not be running; restart it afterwards.
pub fn restore_keys(
    keys: Option<&KeysConfig>,
    data_root: &Path,
    bundle_path: &Path,
    passphrase: &[u8],
    force: bool,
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

    let backend = provider_backend(data_root)?;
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
                Ok(Box::new(MacosKeychainProvider::new(data_root, slot)))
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
    let backend = provider_backend(data_root)?;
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
    payload: BackupPayload,
}

fn backup_aad(node_did: &str) -> Vec<u8> {
    let mut aad = BACKUP_AAD.to_vec();
    aad.push(0);
    aad.extend_from_slice(node_did.as_bytes());
    aad
}

fn build_backup_bundle(
    payload: &BackupPayload,
    backend: KeyBackend,
    node_did: &str,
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
/// [`KeySlot::keychain_service`], account [`keychain_account`] (shared by
/// both slots of a data root), synchronizable through iCloud Keychain,
/// accessible after first unlock.
#[cfg(target_os = "macos")]
pub struct MacosKeychainProvider {
    slot: KeySlot,
    service: String,
    account: String,
}

#[cfg(target_os = "macos")]
impl MacosKeychainProvider {
    pub fn new(data_root: &Path, slot: KeySlot) -> Self {
        Self {
            slot,
            service: slot.keychain_service().to_string(),
            account: keychain_account(data_root),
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
            MacosLookupOutcome::EntitlementMissing => Err(anyhow!(
                "keychain lookup failed with status {}",
                ERR_SEC_MISSING_ENTITLEMENT
            )),
        }
    }

    fn store_secret(&self, secret: &[u8]) -> Result<()> {
        self.slot.check_len(secret)?;
        match self.try_store(secret) {
            Ok(MacosStoreOutcome::Stored) => Ok(()),
            Ok(MacosStoreOutcome::Duplicate) => {
                self.delete_secret()?;
                match self.try_store(secret) {
                    Ok(MacosStoreOutcome::Stored) => Ok(()),
                    Ok(MacosStoreOutcome::Duplicate) => Err(anyhow!(
                        "keychain update failed with status {}",
                        errSecDuplicateItem
                    )),
                    Err(status) => Err(anyhow!("keychain insert failed with status {}", status)),
                }
            }
            Err(status) => Err(anyhow!("keychain insert failed with status {}", status)),
        }
    }

    fn delete_secret(&self) -> Result<()> {
        let query = macos_delete_query(&self.service, &self.account);
        let status = unsafe { SecItemDelete(query.as_concrete_TypeRef()) };
        match status {
            0 => Ok(()),
            s if s == errSecItemNotFound => Ok(()),
            s if s == ERR_SEC_MISSING_ENTITLEMENT => Ok(()),
            s if s == ERR_SEC_NOT_AVAILABLE || s == ERR_SEC_NO_DEFAULT_KEYCHAIN => Ok(()),
            _ => Err(anyhow!("keychain delete failed with status {}", status)),
        }
    }
}

#[cfg(target_os = "macos")]
impl MacosKeychainProvider {
    fn lookup(&self) -> Result<MacosLookupOutcome> {
        let query = macos_lookup_query(&self.service, &self.account);
        let mut result: CFTypeRef = std::ptr::null_mut();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        match status {
            0 => Ok(MacosLookupOutcome::Found(macos_copy_result_bytes(result)?)),
            s if s == errSecItemNotFound => Ok(MacosLookupOutcome::Missing),
            s if s == ERR_SEC_MISSING_ENTITLEMENT => Ok(MacosLookupOutcome::EntitlementMissing),
            s => Err(anyhow!("keychain lookup failed with status {}", s)),
        }
    }

    fn try_store(&self, secret: &[u8]) -> Result<MacosStoreOutcome, i32> {
        let add_query = macos_add_query(&self.service, &self.account, secret);
        let status = unsafe { SecItemAdd(add_query.as_concrete_TypeRef(), std::ptr::null_mut()) };
        match status {
            0 => Ok(MacosStoreOutcome::Stored),
            s if s == errSecDuplicateItem => Ok(MacosStoreOutcome::Duplicate),
            s => Err(s),
        }
    }
}

/// The class, service and account of an item, in the data-protection
/// keychain.
#[cfg(target_os = "macos")]
fn macos_common_pairs(service: &str, account: &str) -> Vec<(CFString, CFType)> {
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
            unsafe { CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain) },
            CFBoolean::true_value().into_CFType(),
        ),
    ]
}

#[cfg(target_os = "macos")]
fn macos_lookup_query(service: &str, account: &str) -> CFDictionary<CFString, CFType> {
    let mut pairs = macos_common_pairs(service, account);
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
fn macos_delete_query(service: &str, account: &str) -> CFDictionary<CFString, CFType> {
    let mut pairs = macos_common_pairs(service, account);
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizable) },
        unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizableAny).into_CFType() },
    ));
    CFDictionary::from_CFType_pairs(&pairs)
}

#[cfg(target_os = "macos")]
fn macos_add_query(service: &str, account: &str, secret: &[u8]) -> CFDictionary<CFString, CFType> {
    let mut pairs = macos_common_pairs(service, account);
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

/// The keychain account of `data_root`'s items, shared by both slots.
#[cfg(target_os = "macos")]
fn keychain_account(data_root: &Path) -> String {
    let digest = Sha256::digest(data_root.display().to_string().as_bytes());
    format!("{SERVICE_LABEL}.identity.{}", hex::encode(digest))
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

    // Matches macOS Security framework "no keychain available" status codes.
    // Defined unconditionally so runtime `cfg!(target_os = "macos")` call sites
    // compile on all platforms.
    fn is_no_keychain_error(rendered: &str) -> bool {
        rendered.contains("-25291") || rendered.contains("-25307")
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
        let provider = MacosKeychainProvider::new(temp.path());
        #[cfg(target_os = "macos")]
        let _cleanup = KeychainCleanup(&provider);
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
    struct KeychainCleanup<'a>(&'a MacosKeychainProvider);

    #[cfg(target_os = "macos")]
    impl Drop for KeychainCleanup<'_> {
        fn drop(&mut self) {
            let _ = self.0.delete_secret();
        }
    }

    #[cfg(target_os = "macos")]
    #[::core::prelude::v1::test]
    fn keychain_roundtrip_uses_namespaced_item_and_deletes_it() {
        let temp = tempdir().unwrap();
        let random = rand::random::<u64>();
        let provider = MacosKeychainProvider {
            slot: KeySlot::Identity,
            service: format!("xyz.tinycloud.node.test-{random}"),
            account: keychain_account(temp.path()),
        };
        let secret = [9u8; FILE_KEY_LEN];
        let _cleanup = KeychainCleanup(&provider);

        let _ = provider.delete_secret();
        match provider.store_secret(&secret) {
            Ok(()) => {}
            Err(err) => {
                let rendered = format!("{err:#}");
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
}
