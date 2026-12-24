use crate::{
    allow_list::SpaceAllowListService,
    storage::{
        file_system::FileSystemConfig,
        purge_ledger::{DataStoreLocation, PurgeLedgerConfig},
        s3::S3BlockConfig,
    },
    BlockConfig, BlockStage,
};
use base64::{decode_config, URL_SAFE_NO_PAD};
use rocket::data::ByteUnit;
use serde::{Deserialize, Serialize};
use serde_with::{
    base64::{Base64, UrlSafe},
    formats::Unpadded,
    serde_as, FromInto,
};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use time::OffsetDateTime;
use tinycloud_core::db_pool::{StatementTimeoutMode, StatementTimeouts};
use tinycloud_core::keys::StaticSecret;
use tinycloud_core::sql::DdlPolicy;

/// The OpenCredentials service that consumes a node-authorized generic
/// credential-invitation receipt in production. Keep this exact origin pinned:
/// a syntactically valid alternate host is a different audience.
const PRODUCTION_SHARE_EMAIL_ORIGIN: &str = "https://witness.credentials.org";

#[derive(Serialize, Deserialize, Debug, Default, Clone, Hash, PartialEq, Eq)]
pub struct Config {
    pub log: Logging,
    pub storage: Storage,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub invocation: InvocationConfig,
    #[serde(default)]
    pub invocation_replay: InvocationReplayConfig,
    pub spaces: SpacesConfig,
    #[serde(default)]
    pub hooks: HooksConfig,
    #[serde(default)]
    pub tc_bench: TcBenchConfig,
    pub relay: Relay,
    #[serde(default)]
    pub telemetry: Telemetry,
    pub prometheus: Prometheus,
    pub cors: bool,
    #[serde(default)]
    pub keys: KeysConfig,
    #[serde(default)]
    pub tee: TeeConfig,
    #[serde(default)]
    pub public_spaces: PublicSpacesConfig,
    #[serde(default)]
    pub session_retire: SessionRetireConfig,
    #[serde(default)]
    pub space_create_limit: SpaceCreateLimitConfig,
    #[serde(default)]
    pub share_email: ShareEmailConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub kv_erasure: KvErasureConfig,
    #[serde(default)]
    pub epoch_head_backfill: EpochHeadBackfillConfig,
    #[serde(default)]
    pub sql_store: SqlStoreConfig,
    #[serde(default)]
    pub encryption_network: EncryptionNetworkConfig,
    #[serde(default)]
    pub column_encryption: ColumnEncryptionConfig,
    #[serde(default)]
    pub sql: SqlConfig,
    #[serde(default)]
    pub replication: ReplicationConfig,
    #[serde(default)]
    pub at_rest: AtRestConfig,
    /// `[compute]`: compute bindings. Off unless `enabled = true`.
    #[serde(default)]
    pub compute: tinycloud_compute::ComputeConfig,
    /// `TINYCLOUD_HOST_ID` (e.g. `node-prod-1`): the stable, non-secret host
    /// identifier signed into space lifecycle requests, `[a-z0-9-]{1,63}`.
    /// Set together with `purge_ledger_keys`; both absent keeps space
    /// lifecycle off (TC-2871).
    #[serde(default)]
    pub host_id: Option<String>,
    /// `TINYCLOUD_PURGE_LEDGER_KEYS`: the purge ledger's HMAC keys. Secret;
    /// never serialized or printed.
    #[serde(default, skip_serializing)]
    pub purge_ledger_keys: Option<PurgeLedgerKeys>,
}

#[derive(Default, Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
#[serde(default)]
pub struct StaticPeerConfig {
    pub did: String,
    pub url: String,
    /// Spaces replicated with this peer: an explicit list of space IDs, or
    /// `["*"]` for every space. Empty means none.
    #[serde(default)]
    pub spaces: Vec<String>,
}

/// `spaces` entry that matches every space.
pub const ALL_SPACES: &str = "*";

impl StaticPeerConfig {
    pub fn all_spaces(&self) -> bool {
        self.spaces.iter().any(|s| s == ALL_SPACES)
    }

    pub fn covers(&self, space: &str) -> bool {
        self.spaces.iter().any(|s| s == ALL_SPACES || s == space)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
#[serde(default)]
pub struct ReplicationConfig {
    pub enabled: bool,
    pub poll_interval_ms: u64,
    #[serde(default)]
    pub peers: Vec<StaticPeerConfig>,
    pub registry_url: Option<String>,
    /// Days of `host_log` history kept for peers to pull; older entries are
    /// pruned (each log's newest entry is always kept). `0` keeps everything.
    /// A peer whose cursor falls behind the kept range can no longer catch
    /// up from this node's log.
    pub log_retention_days: u64,
    /// Scheduled retries of a pulled delegation or revocation whose parent,
    /// target or space has not arrived. After the last one it is dropped.
    /// Retries back off from 2 s to 10 min, so 24 retries span about 2.6 h.
    /// A validly signed revocation whose target or proof has not arrived is
    /// not retried here: it is kept (`pending_revocation`) and applied when
    /// the delegation arrives (see `keep_pending_revocations`).
    pub pending_auth_max_attempts: u32,
    /// Keep a pulled revocation whose target or proof has not arrived until
    /// that delegation is stored. When off, such a revocation is retried as
    /// a pending entry, and the hourly prune deletes every kept revocation
    /// (the rollback drain in docs/releasing.md).
    pub keep_pending_revocations: bool,
    /// Days a revocation stays kept while its delegation has not arrived;
    /// the hourly prune deletes older ones. `0` is read as `1`.
    pub pending_revocation_max_age_days: u64,
    /// The address other nodes reach this one at. Other nodes can only
    /// register here when it is set and they use this address. This node
    /// sends it when it registers as a peer; without it, it can pull from the
    /// peer, but the peer cannot pull from it.
    pub public_url: Option<String>,
    /// A node that shows up with the owner's approval to host a space waits
    /// until the owner accepts it here as well. Off: that approval is enough.
    pub require_peer_approval: bool,
    /// Let peers use private and loopback addresses, and plain `http` to
    /// them. For nodes on one home or office network; a node that hosts
    /// spaces for other people should leave it off.
    pub allow_private_peer_addresses: bool,
}

impl Default for ReplicationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            poll_interval_ms: 5_000,
            peers: Vec::new(),
            registry_url: None,
            log_retention_days: 0,
            pending_auth_max_attempts: 24,
            keep_pending_revocations: true,
            pending_revocation_max_age_days: 30,
            public_url: None,
            require_peer_approval: false,
            allow_private_peer_addresses: false,
        }
    }
}

impl ReplicationConfig {
    /// Whether this node has anyone to replicate with: static peers or a
    /// registry. The registry admission configured for the node counts too
    /// (`registry_admission`).
    pub fn has_peer_source(&self, registry_admission: bool) -> bool {
        !self.peers.is_empty() || self.registry_url.is_some() || registry_admission
    }
}

/// The purge ledger's HMAC keys, accepted only in the JSON form
/// `{"active_key_id":"plk-YYYYMMDD","keys":{"<id>":"<base64url, at least 32 bytes>"}}`.
/// The bare single-key form is refused. Debug output is redacted.
#[derive(Deserialize, Clone, Hash, PartialEq, Eq)]
#[serde(transparent)]
pub struct PurgeLedgerKeys(String);

impl PurgeLedgerKeys {
    pub fn new(raw: String) -> Self {
        Self(raw)
    }
    /// The raw secret, for `LedgerKeys::from_config` only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PurgeLedgerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PurgeLedgerKeys(<redacted>)")
    }
}

impl Config {
    /// Resolve and validate `[database.tls]`. Call after `storage.resolve()`.
    ///
    /// `share_email.postgres_tls` is a deprecated alias, read whether or not
    /// share email is enabled. When `database.tls` is left at its default
    /// and the alias is set, the alias is copied into `database.tls`. When
    /// both are set and differ, `database.tls` wins, except that the node
    /// refuses to start when the alias asks for `verify-full` and
    /// `database.tls` does not: dropping an enforcement the operator
    /// configured is never a silent precedence rule. Each case logs a
    /// warning.
    ///
    /// On a node whose database is not PostgreSQL a non-default policy is
    /// ignored and logged.
    pub fn resolve_database_tls(&mut self) -> Result<(), &'static str> {
        let legacy = DatabaseTlsConfig::from(&self.share_email.postgres_tls);
        let default = DatabaseTlsConfig::default();
        if legacy != default {
            if self.database.tls == default {
                ::tracing::info!(
                    "share_email.postgres_tls is deprecated; its value now configures database.tls (TINYCLOUD_DATABASE__TLS__*), which should be set instead"
                );
                self.database.tls = legacy;
            } else if self.database.tls == legacy {
                ::tracing::info!(
                    "share_email.postgres_tls is deprecated and repeats database.tls; remove it"
                );
            } else if legacy.enforces_verify_full() && !self.database.tls.enforces_verify_full() {
                return Err("share_email.postgres_tls (deprecated) sets sslmode = \"verify-full\" but database.tls does not; set database.tls.sslmode = \"verify-full\" or remove the deprecated setting");
            } else {
                ::tracing::info!(
                    "share_email.postgres_tls is deprecated and differs from database.tls; database.tls is used"
                );
            }
        }
        let database = self.storage.database();
        if !is_postgres_database(database) {
            if self.database.tls != default {
                ::tracing::info!("database.tls is ignored: the node database is not PostgreSQL");
            }
            if let Some(read_url) = self.database.read_url.as_deref() {
                if read_url.trim().is_empty() || !is_postgres_database(read_url) {
                    return Err("database.read_url must be a PostgreSQL URL");
                }
                ::tracing::info!(
                    "database.read_url is ignored: the node database is not PostgreSQL"
                );
            }
            return Ok(());
        }
        self.database.tls.validate_for_postgres(database)?;
        if let Some(read_url) = self.database.read_url.as_deref() {
            if read_url.trim().is_empty() || !is_postgres_database(read_url) {
                return Err("database.read_url must be a PostgreSQL URL");
            }
            self.database.tls.validate_for_postgres(read_url)?;
        }
        Ok(())
    }

    /// Space lifecycle is on when `host_id` and `purge_ledger_keys` are both
    /// set, and off when both are absent. Call after `storage.resolve()`.
    /// Messages never carry the key value.
    pub fn validate_space_lifecycle(&self) -> Result<(), String> {
        let (host, keys) = match (&self.host_id, &self.purge_ledger_keys) {
            (None, None) => return Ok(()),
            (Some(host), Some(keys)) => (host, keys),
            _ => {
                return Err(
                    "space lifecycle: set host_id (TINYCLOUD_HOST_ID) and purge_ledger_keys (TINYCLOUD_PURGE_LEDGER_KEYS) together, or neither"
                        .into(),
                )
            }
        };
        if host.is_empty()
            || host.len() > 63
            || !host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("host_id must match [a-z0-9-]{1,63}".into());
        }
        if !keys.expose().trim_start().starts_with('{') {
            return Err(
                "purge_ledger_keys must be the JSON form {\"active_key_id\":…,\"keys\":{…}}; the bare-key form is refused"
                    .into(),
            );
        }
        tinycloud_core::space_purge_ledger::LedgerKeys::from_config(keys.expose().to_owned())
            .map_err(|_| "purge_ledger_keys is not a valid key set".to_owned())?;
        if self.storage.purge_ledger.is_none() {
            return Err("space lifecycle needs [storage.purge_ledger]".into());
        }
        if !self.storage.database().starts_with("postgres") {
            return Err("space lifecycle requires PostgreSQL".into());
        }
        Ok(())
    }

    /// Refuses a deletion-ledger backup target that shares the block store,
    /// the purge ledger store, or the live `deletion_ledger_path`. Call after
    /// `storage.resolve()`.
    pub fn validate_deletion_ledger_backup(&self) -> Result<(), String> {
        let Some(backup) = &self.encryption_network.deletion_ledger_backup else {
            return Ok(());
        };
        if self.encryption_network.deletion_ledger_path.is_none() {
            return Err(
                "encryption_network.deletion_ledger_backup requires encryption_network.deletion_ledger_path"
                    .into(),
            );
        }
        let data = match &self.storage.blocks {
            BlockConfig::A(s3) => DataStoreLocation::S3 {
                bucket: &s3.bucket,
                endpoint: s3.endpoint.as_ref(),
            },
            BlockConfig::B(fs) => DataStoreLocation::Local(fs.path()),
        };
        let purge_ledger = self.storage.purge_ledger.as_ref().map(|cfg| match cfg {
            PurgeLedgerConfig::S3(s3) => DataStoreLocation::S3 {
                bucket: &s3.bucket,
                endpoint: s3.endpoint.as_ref(),
            },
            PurgeLedgerConfig::Local { path } => DataStoreLocation::Local(path.as_path()),
        });
        backup.validate_separate_from(
            &data,
            self.encryption_network.deletion_ledger_path.as_deref(),
            purge_ledger.as_ref(),
        )
    }

    /// Validate Option B read-audit archive configuration against block storage and at-rest encryption.
    /// While the archive is enabled, its S3 bucket must also differ from the purge ledger bucket and
    /// the deletion ledger backup bucket.
    pub fn validate_retention_read_audit_archive(&self) -> Result<(), String> {
        if self.retention.read_audit_archive.enabled && !crate::at_rest::enabled(&self.at_rest) {
            return Err(
                "retention.read_audit_archive.enabled = true requires at_rest encryption to be enabled and unlocked (no plaintext archive mode)"
                    .into(),
            );
        }
        self.retention
            .validate_read_audit_archive(&self.storage.data_store_location())?;
        let archive = &self.retention.read_audit_archive;
        match &archive.store {
            Some(store) if archive.enabled => store.validate_separate_from_ledgers(
                self.storage.purge_ledger.as_ref(),
                self.encryption_network.deletion_ledger_backup.as_ref(),
            ),
            _ => Ok(()),
        }
    }

    /// Validate Postgres adaptive batched read-only invocation replay settings.
    pub fn validate_invocation_replay(&self) -> Result<(), String> {
        self.invocation_replay.validate()
    }

    /// Fail closed unless at-rest encryption is configured before `[sql_store]` uploads run,
    /// or the operator has chosen plaintext uploads with `sql_store.allow_plaintext = true`.
    pub fn validate_sql_store_encryption(&self) -> Result<(), String> {
        if self.sql_store.enabled
            && !self.sql_store.allow_plaintext
            && !crate::at_rest::enabled(&self.at_rest)
        {
            return Err(
                "sql_store.enabled = true requires at_rest encryption to be enabled and unlocked (or set sql_store.allow_plaintext = true to upload SQL objects unencrypted)"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Recorded column reads may require encrypted storage when explicitly enabled.
#[derive(Serialize, Deserialize, Debug, Default, Clone, Hash, PartialEq, Eq)]
pub struct ColumnEncryptionConfig {
    #[serde(default)]
    pub strict: bool,
}

/// Release gates for the encryption network routes. `named_keys_v1`
/// advertises the `encryption-named-keys-v1` feature in `/info` and turns on
/// named keys: the key create, describe, public key, block, unblock and
/// delete routes are mounted, delegations may grant on key and key-prefix
/// resources, and named-key decrypt is served on `POST /invoke`. It stays off
/// until named keys are live on OpenKey; while off, those routes answer 404
/// and key resources are refused with `named_keys_unavailable`.
///
/// `deletion_ledger_path` is the append-only file, outside the database, that
/// records every deleted key (one JSON line each). It is required while
/// `named_keys_v1` is on, and must be an absolute path.
///
/// `key_cap_per_network`, `key_cap_per_app_prefix` and `key_cap_secrets` cap
/// the live (not deleted) named keys of one network: outside `secrets`,
/// under one `apps/<app id>/` prefix, and at or under `secrets`. Unset means
/// the node's default (1000, 100, 1000); a set value must be above 0.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct EncryptionNetworkConfig {
    #[serde(default)]
    pub named_keys_v1: bool,
    /// Select v2 response wraps independently of incoming-wrap policy.
    #[serde(default)]
    pub key_wrap_v2: bool,
    /// Require v2 incoming network-key wraps.
    #[serde(default)]
    pub key_wrap_require_v2: bool,
    /// Give each network created from now on an ML-KEM-768 half (key wrap
    /// v3) and advertise it as `publicKemKey` with its hash and a signed key
    /// attestation. On by default. A network that has a half opens v3 wraps
    /// either way.
    #[serde(default = "default_true")]
    pub network_kem_v3: bool,
    /// Give existing active networks without an ML-KEM-768 half one, in a
    /// resumable background job that starts after launch. Each network is
    /// updated by an atomic conditional write, so the job is idempotent and
    /// safe to restart.
    #[serde(default)]
    pub network_kem_backfill: bool,
    #[serde(default)]
    pub deletion_ledger_path: Option<std::path::PathBuf>,
    /// Optional off-CVM durable backup target for `deletions.jsonl`.
    #[serde(default)]
    pub deletion_ledger_backup:
        Option<crate::storage::deletion_ledger_backup::DeletionLedgerBackupConfig>,
    /// A threshold member's share directory: an absolute path on a private
    /// volume that only this node's container mounts. When set, the node is
    /// made non-dumpable and the directory must exist with mode 0700, be
    /// owned by the process and take an exclusive lock, or the start is
    /// refused (TC-2224). Unset: the node is not a threshold member and no
    /// check runs.
    #[serde(default)]
    pub threshold_share_dir: Option<std::path::PathBuf>,
    #[serde(default)]
    pub key_cap_per_network: Option<u64>,
    #[serde(default)]
    pub key_cap_per_app_prefix: Option<u64>,
    #[serde(default)]
    pub key_cap_secrets: Option<u64>,
}

impl Default for EncryptionNetworkConfig {
    fn default() -> Self {
        Self {
            named_keys_v1: false,
            key_wrap_v2: false,
            key_wrap_require_v2: false,
            network_kem_v3: true,
            network_kem_backfill: false,
            deletion_ledger_path: None,
            deletion_ledger_backup: None,
            threshold_share_dir: None,
            key_cap_per_network: None,
            key_cap_per_app_prefix: None,
            key_cap_secrets: None,
        }
    }
}

impl EncryptionNetworkConfig {
    /// Startup validation. Does not touch the filesystem; the ledger file is
    /// opened when the node starts.
    pub fn validate(&self) -> Result<(), String> {
        for (name, cap) in [
            ("key_cap_per_network", self.key_cap_per_network),
            ("key_cap_per_app_prefix", self.key_cap_per_app_prefix),
            ("key_cap_secrets", self.key_cap_secrets),
        ] {
            if cap == Some(0) {
                return Err(format!("encryption_network.{name} must be above 0"));
            }
        }
        match (&self.deletion_ledger_path, self.named_keys_v1) {
            (None, true) => {
                return Err(
                    "encryption_network.deletion_ledger_path is required when named_keys_v1 is on"
                        .to_string(),
                )
            }
            (None, false) => {}
            (Some(path), _) => {
                tinycloud_core::encryption_network::deletion_ledger::validate_path(path).map_err(
                    |reason| format!("encryption_network.deletion_ledger_path {reason}"),
                )?;
            }
        }
        if let Some(backup) = &self.deletion_ledger_backup {
            backup.validate_syntax()?;
            if self.deletion_ledger_path.is_none() {
                return Err(
                    "encryption_network.deletion_ledger_backup requires encryption_network.deletion_ledger_path"
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

/// `[global.sql]` release gate for delegated SQL caveats (TC-1791).
/// `delegated_caveats_enforced` admits the `tables` / `columns` / `readOnly`
/// caveat form on `tinycloud.sql/*` delegations, enforces it from the
/// delegation chain when a request runs, and advertises
/// `sql-delegated-caveats-v1` in `/info`. Off: such a delegation is refused as
/// an unsupported caveat and nothing is advertised.
#[derive(Serialize, Deserialize, Debug, Default, Clone, Hash, PartialEq, Eq)]
pub struct SqlConfig {
    #[serde(default)]
    pub delegated_caveats_enforced: bool,
}

/// Encryption at rest (TC-887). Off by default; see `docs/at-rest-escrow.md`.
#[derive(Serialize, Deserialize, Debug, Default, Clone, Hash, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AtRestConfig {
    /// `off` writes plaintext; `encrypt` and `strict` are refused at boot
    /// unless the at-rest gate passes.
    #[serde(default)]
    pub mode: AtRestMode,
    /// Where the root that seals the at-rest root key comes from.
    #[serde(default)]
    pub root_source: AtRestRootSource,
    #[serde(default)]
    pub escrow: AtRestEscrowConfig,
    /// Self-hosted Static-root nodes only: acknowledge that no escrow exists,
    /// so losing the root loses encrypted data. Refused inside a TEE.
    #[serde(default)]
    pub escrow_none: bool,
    /// `root_source = "provider"` on a dstack TEE node. Refused otherwise.
    #[serde(default)]
    pub provider_root_in_tee: bool,
}

pub use tinycloud_core::at_rest::AtRestMode;

/// The root under which the node seals its at-rest root key (ARK).
#[derive(Serialize, Deserialize, Debug, Default, Clone, Copy, Hash, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AtRestRootSource {
    /// The node's own root key, with the escrow gate: `encrypt` and `strict`
    /// need a verified escrow (or `escrow_none` on a self-hosted node).
    #[default]
    Escrow,
    /// A 32-byte key from the environment (`TINYCLOUD_AT_REST_ROOT_KEY`,
    /// standard base64). No escrow: whoever holds the key and the stored
    /// key rows can open the ARK. See `docs/at-rest-escrow.md`.
    Env,
    /// A 32-byte key kept by the node's key provider next to its identity
    /// (macOS: the data-protection keychain, synchronized through iCloud
    /// Keychain; elsewhere `<datadir>/keys/at-rest.key.enc`). Generated on
    /// the node at its first start and loaded thereafter; `node key backup`
    /// and `node key restore` carry it with the identity. No escrow.
    Provider,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone, Hash, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AtRestEscrowConfig {
    /// Exactly three holders. Setting them provisions the at-rest root key
    /// and its escrow bundle at boot, even with `mode = "off"`.
    #[serde(default)]
    pub recipients: Vec<tinycloud_at_rest_escrow::HolderRecipient>,
    /// The escrow fingerprint a ceremony verified (`tinycloud-at-rest record-efp`).
    #[serde(default)]
    pub verified_fp: Option<String>,
    /// Accept X25519 software-key holders (tests and self-host only).
    #[serde(default)]
    pub allow_software: bool,
    /// Before the escrow ceremony only: let a corrected holder list re-split
    /// the escrow at boot. The node allows it only while no fingerprint is
    /// pinned, the escrow was never verified, and no data key was ever made;
    /// otherwise a holder change still refuses the boot.
    #[serde(default)]
    pub allow_resplit_before_verify: bool,
}

/// Production exact-email composition.  The capability remains unavailable
/// until every trust/key/dependency field is configured; there are no fake
/// adapters or development credentials in this configuration surface.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct ShareEmailConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_share_target_origin")]
    pub target_origin: String,
    #[serde(default = "default_share_node_audience")]
    pub node_audience: String,
    #[serde(default = "default_share_return_origin")]
    pub return_origin: String,
    /// The links API the node reads a share record from for a delivery
    /// authorization: exactly `https://host[:port]`. The link never names an
    /// API origin; this is the only source. Validated when the configuration
    /// loads, and the node refuses to start with an invalid value.
    #[serde(default = "default_share_links_origin")]
    pub links_origin: String,
    /// For a self-hosted links API on a private network: permit a
    /// `links_origin` whose host is, or resolves to, a private, loopback,
    /// link-local or CGNAT address.
    #[serde(default)]
    pub links_origin_allow_private: bool,
    /// Links fetches one authenticated invoker may start in a minute (a burst
    /// of five, then refilled at this rate). A request over it is answered
    /// `429 delivery-rate-limited` before any fetch.
    #[serde(default = "default_links_fetch_per_invoker_per_minute")]
    pub links_fetch_per_invoker_per_minute: u32,
    /// Links fetches the node starts in any 60 seconds, for all invokers; kept
    /// below the links API's per-address read allowance.
    #[serde(default = "default_links_fetch_global_per_minute")]
    pub links_fetch_global_per_minute: u32,
    /// The only browser origin allowed to call the node's share-email API.
    /// This is deliberately a list so the deployed value is visible in the
    /// configuration and cannot accidentally become a wildcard.
    #[serde(default = "default_share_allowed_origins")]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_share_node_signing_kid")]
    pub node_signing_kid: String,
    #[serde(default = "default_share_invitation_kid")]
    pub invitation_kid: String,
    #[serde(default)]
    pub invitation_public_key: Option<String>,
    #[serde(default = "default_share_issuer_did")]
    pub issuer_did: String,
    #[serde(default = "default_share_issuer_vct")]
    pub issuer_vct: String,
    #[serde(default = "default_share_issuer_kid")]
    pub issuer_kid: String,
    #[serde(default = "default_share_issuer_key_version")]
    pub issuer_key_version: u64,
    #[serde(default)]
    pub issuer_public_key: Option<String>,
    /// Hard stop for the legacy issuer while a same-DID next key overlaps.
    /// Must be paired with exactly one same-DID `credential_issuers` entry.
    #[serde(default)]
    pub issuer_not_after: Option<String>,
    /// The pinned per-policy issuer set (TC-1452): the explicit entries, each
    /// `{issuerDid, kid, alg, publicKey, vcts, profiles, notBefore, retiredAt?,
    /// notAfter?}`. The legacy single issuer above, when its public key is
    /// set, joins as one more entry. A same-DID second key requires an explicit
    /// future `issuer_not_after`.
    #[serde(default)]
    pub credential_issuers: Vec<crate::issuer_set::CredentialIssuerConfig>,
    /// Operator-delivered owner-signed authority material. A missing or
    /// unreadable source keeps the capability unavailable.
    #[serde(default)]
    pub authority_material_path: Option<String>,
    /// The mounted, public environment trust bundle shared with Share and
    /// OpenCredentials. Individual trust fields are legacy test overrides;
    /// production composition resolves them from this file.
    #[serde(default)]
    pub trust_bundle_path: Option<String>,
    /// TC-397: the same trust document delivered inline and base64-encoded
    /// instead of as a mounted file. Canonical env form is
    /// `TINYCLOUD_SHARE_EMAIL__TRUST_BUNDLE_BASE64`.
    ///
    /// The release image is `FROM scratch`, so an inline environment value is
    /// supported where a read-only trust-bundle mount is unavailable. It is
    /// base64 rather than raw JSON because Figment's `Env`
    /// provider interprets brace- and bracket-delimited values as structured
    /// data; a base64 token passes through Figment, YAML and dstack's sealed
    /// environment storage byte-for-byte.
    ///
    /// At most one of this and [`Self::trust_bundle_path`] may be set. Two
    /// sources for one document is exactly the divergence this bundle exists
    /// to prevent, so configuring both is a startup error rather than a
    /// silent precedence rule.
    #[serde(default)]
    pub trust_bundle_base64: Option<String>,
    /// Optional legacy assertions for the shared bundle's service origins.
    /// They are never a source of production trust.
    #[serde(default)]
    pub share_origin: Option<String>,
    #[serde(default)]
    pub registry_origin: Option<String>,
    #[serde(default)]
    pub credentials_origin: Option<String>,
    /** Audience allowed to consume a Node-authorized email delivery. */
    #[serde(default)]
    pub email_origin: Option<String>,
    #[serde(default)]
    pub postgres_tls: ShareEmailPostgresTlsConfig,
    #[serde(default = "default_share_readiness_max_age")]
    pub readiness_max_age_seconds: u64,
    #[serde(default = "default_share_clock_skew")]
    pub clock_skew_seconds: i64,
    #[serde(default = "default_share_challenge_ttl")]
    pub challenge_ttl_seconds: u64,
    #[serde(default = "default_share_space_name")]
    pub space_name: String,
}

fn default_share_target_origin() -> String {
    String::new()
}
fn default_share_node_audience() -> String {
    String::new()
}
fn default_share_return_origin() -> String {
    "https://share.tinycloud.xyz".to_owned()
}
fn default_share_links_origin() -> String {
    "https://api.tinycloud.xyz".to_owned()
}
fn default_links_fetch_per_invoker_per_minute() -> u32 {
    crate::delivery_limiter::DEFAULT_PER_INVOKER_PER_MINUTE
}
fn default_links_fetch_global_per_minute() -> u32 {
    crate::delivery_limiter::DEFAULT_GLOBAL_PER_MINUTE
}
fn default_share_allowed_origins() -> Vec<String> {
    vec![default_share_return_origin()]
}
fn default_share_node_signing_kid() -> String {
    String::new()
}
fn default_share_invitation_kid() -> String {
    String::new()
}
fn default_share_issuer_did() -> String {
    String::new()
}
fn default_share_issuer_vct() -> String {
    tinycloud_auth::share_email_evidence::EMAIL_VCT.to_owned()
}
fn default_share_issuer_kid() -> String {
    String::new()
}
fn default_share_issuer_key_version() -> u64 {
    1
}
fn default_share_clock_skew() -> i64 {
    30
}
fn default_share_challenge_ttl() -> u64 {
    120
}
fn default_share_space_name() -> String {
    "default".to_owned()
}
fn default_share_readiness_max_age() -> u64 {
    300
}

/// Deprecated alias of `[database.tls]` ([`DatabaseTlsConfig`]), kept so an
/// existing `TINYCLOUD_SHARE_EMAIL__POSTGRES_TLS__*` setting keeps its effect.
/// [`Config::resolve_database_tls`] copies it into `database.tls` when that is
/// left at its default, whether or not share email is enabled. Share email
/// itself places no requirement on the node's database connection.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct ShareEmailPostgresTlsConfig {
    #[serde(default = "default_share_postgres_sslmode")]
    pub sslmode: String,
    /// Deprecated alias of `database.tls.root_cert_path`.
    #[serde(default)]
    pub root_cert_path: Option<String>,
}

fn default_share_postgres_sslmode() -> String {
    "disabled".to_owned()
}

impl Default for ShareEmailPostgresTlsConfig {
    fn default() -> Self {
        Self {
            sslmode: default_share_postgres_sslmode(),
            root_cert_path: None,
        }
    }
}

impl Default for ShareEmailConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            target_origin: default_share_target_origin(),
            node_audience: default_share_node_audience(),
            return_origin: default_share_return_origin(),
            links_origin: default_share_links_origin(),
            links_origin_allow_private: false,
            links_fetch_per_invoker_per_minute:
                crate::delivery_limiter::DEFAULT_PER_INVOKER_PER_MINUTE,
            links_fetch_global_per_minute: crate::delivery_limiter::DEFAULT_GLOBAL_PER_MINUTE,
            allowed_origins: default_share_allowed_origins(),
            node_signing_kid: default_share_node_signing_kid(),
            invitation_kid: default_share_invitation_kid(),
            invitation_public_key: None,
            issuer_did: default_share_issuer_did(),
            issuer_vct: default_share_issuer_vct(),
            issuer_kid: default_share_issuer_kid(),
            issuer_key_version: default_share_issuer_key_version(),
            issuer_public_key: None,
            issuer_not_after: None,
            credential_issuers: Vec::new(),
            authority_material_path: None,
            trust_bundle_path: None,
            trust_bundle_base64: None,
            share_origin: None,
            registry_origin: None,
            credentials_origin: None,
            email_origin: None,
            postgres_tls: ShareEmailPostgresTlsConfig::default(),
            readiness_max_age_seconds: default_share_readiness_max_age(),
            clock_skew_seconds: default_share_clock_skew(),
            challenge_ttl_seconds: default_share_challenge_ttl(),
            space_name: default_share_space_name(),
        }
    }
}

impl ShareEmailConfig {
    /// The links fetch limits: each at least 1, the node-wide one at most 110
    /// (the links API allows 120 reads a minute per client address). Checked
    /// when the configuration loads; the node does not start otherwise.
    pub fn validate_links_fetch_limits(&self) -> Result<(), &'static str> {
        crate::delivery_limiter::validate_limits(
            self.links_fetch_per_invoker_per_minute,
            self.links_fetch_global_per_minute,
        )
    }

    /// The links origin checks, run whenever the configuration loads: the
    /// value must be exactly `https://host[:port]`, and its host must not be a
    /// private, loopback, link-local or CGNAT address unless
    /// `links_origin_allow_private` is set. When delivery is enabled the host
    /// is also resolved here and every answer is checked the same way; a
    /// failed lookup does not stop the start, because every fetch vets the
    /// address it connects to.
    pub fn validate_links_origin(&self) -> Result<crate::links_fetch::LinksOrigin, &'static str> {
        self.validate_links_origin_with(&|host, port| {
            if !self.enabled {
                return None;
            }
            let host = host.to_owned();
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = sender.send(
                    std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
                        .map(|addresses| addresses.map(|address| address.ip()).collect::<Vec<_>>()),
                );
            });
            receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .ok()?
                .ok()
        })
    }

    fn validate_links_origin_with(
        &self,
        resolve: &dyn Fn(&str, u16) -> Option<Vec<std::net::IpAddr>>,
    ) -> Result<crate::links_fetch::LinksOrigin, &'static str> {
        crate::links_fetch::LinksOrigin::validate(
            &self.links_origin,
            self.links_origin_allow_private,
            Some(resolve),
        )
    }

    /// The issuer pin checks for the legacy single issuer. They run whenever
    /// `issuer_public_key` is set, whether or not `enabled` is on: the key is
    /// used by policy/v3 credential admission either way.
    pub fn validate_issuer_pin(&self) -> Result<(), &'static str> {
        let Some(public_key) = self.issuer_public_key.as_deref() else {
            return Ok(());
        };
        if self.issuer_did != tinycloud_auth::share_email_evidence::OPEN_CREDENTIALS_ISSUER_DID
            || self.issuer_vct != tinycloud_auth::share_email_evidence::EMAIL_VCT
            || !canonical_kid_matches(&self.issuer_kid, &self.issuer_did)
            || self.issuer_key_version == 0
            || !canonical_key(public_key)
            || (!allows_hermetic_fixture() && is_fixture_public_key(public_key))
        {
            return Err("share email issuer pin is invalid");
        }
        Ok(())
    }

    /// Builds the pinned issuer set: the explicit `credential_issuers` plus the
    /// legacy single issuer as one entry. A same-DID additional key is allowed
    /// only with a future hard stop for the legacy key.
    pub fn credential_issuer_set(&self) -> anyhow::Result<crate::issuer_set::IssuerSet> {
        use anyhow::Context as _;
        self.validate_issuer_pin()
            .map_err(|error| anyhow::anyhow!(error))?;
        let same_did: Vec<_> = self
            .credential_issuers
            .iter()
            .filter(|entry| entry.issuer_did == self.issuer_did)
            .collect();
        let legacy_not_after = match (self.issuer_not_after.as_deref(), same_did.as_slice()) {
            (None, []) => None,
            (Some(end), [next]) => {
                let end_time = crate::issuer_set::parse_utc(end)
                    .ok_or_else(|| anyhow::anyhow!("issuer overlap end must be UTC RFC 3339"))?;
                if end_time <= OffsetDateTime::now_utc() {
                    anyhow::bail!("issuer overlap end time has already passed");
                }
                let next_start = crate::issuer_set::parse_utc(&next.not_before)
                    .ok_or_else(|| anyhow::anyhow!("next issuer notBefore must be UTC RFC 3339"))?;
                if next_start > end_time
                    || next.retired_at.is_some()
                    || next.not_after.is_some()
                    || next.vcts != [self.issuer_vct.clone()]
                    || next.profiles.len() != 2
                    || !next
                        .profiles
                        .iter()
                        .any(|profile| profile == "tinycloud.email-proof/v1")
                    || !next
                        .profiles
                        .iter()
                        .any(|profile| profile == "tinycloud.email-domain-proof/v1")
                {
                    anyhow::bail!("issuer overlap entry is invalid");
                }
                Some(end)
            }
            _ => anyhow::bail!(
                "same-DID issuer overlap requires exactly one next key and a bounded end"
            ),
        };
        let legacy = self
            .issuer_public_key
            .as_deref()
            .map(|encoded| -> anyhow::Result<_> {
                let public_key: [u8; 32] = decode_config(encoded, URL_SAFE_NO_PAD)
                    .context("policy credential issuer public key must be canonical base64url")?
                    .try_into()
                    .map_err(|_| {
                        anyhow::anyhow!("policy credential issuer public key must be 32 bytes")
                    })?;
                Ok(tinycloud_auth::share_email_evidence::IssuerKey::new(
                    self.issuer_did.clone(),
                    self.issuer_vct.clone(),
                    self.issuer_key_version,
                    self.issuer_kid.clone(),
                    public_key,
                ))
            })
            .transpose()?;
        crate::issuer_set::IssuerSet::load_with_legacy_not_after(
            &self.credential_issuers,
            legacy.as_ref(),
            legacy_not_after,
        )
        .context("credential issuer set is invalid")
    }

    pub fn resolve_trust_bundle(&self) -> Result<Self, &'static str> {
        if !self.enabled {
            return Ok(self.clone());
        }
        let Some(bytes) = self.trust_bundle_bytes()? else {
            if allows_hermetic_fixture() {
                return Ok(self.clone());
            }
            return Err("share email trust bundle is required");
        };
        let bundle: ShareEmailTrustBundle =
            serde_json::from_slice(&bytes).map_err(|_| "share email trust bundle is invalid")?;
        bundle.validate()?;
        bundle.matches_config(self)?;
        let mut resolved = self.clone();
        resolved.target_origin = bundle.node_origin;
        resolved.node_audience = bundle.node_audience;
        resolved.return_origin = bundle.return_origin.clone();
        resolved.allowed_origins = vec![bundle.return_origin];
        resolved.credentials_origin = Some(bundle.credentials_origin.clone());
        resolved.email_origin = Some(bundle.email_origin.clone());
        resolved.node_signing_kid = bundle.node_invitation_kid.clone();
        resolved.invitation_kid = bundle.node_invitation_kid;
        resolved.invitation_public_key = Some(bundle.node_invitation_public_key);
        resolved.issuer_did = bundle.issuer_did;
        resolved.issuer_vct = bundle.issuer_vct;
        resolved.issuer_kid = bundle.issuer_kid;
        resolved.issuer_key_version = bundle.issuer_key_version as u64;
        resolved.issuer_public_key = Some(bundle.issuer_public_key);
        resolved.issuer_not_after = bundle.issuer_not_after;
        if let Some(next_issuer) = bundle.next_issuer {
            resolved.credential_issuers.push(next_issuer);
        }
        Ok(resolved)
    }

    /// Reads the trust document from whichever single source is configured.
    /// `Ok(None)` means no source at all, which only the hermetic-fixture
    /// build tolerates.
    ///
    /// The size ceiling is applied to the *decoded* document either way, and
    /// to the encoded form first so a hostile environment variable cannot
    /// make the node allocate an unbounded buffer before the check runs.
    fn trust_bundle_bytes(&self) -> Result<Option<Vec<u8>>, &'static str> {
        const MAX_BUNDLE_BYTES: usize = 64 * 1024;
        match (
            self.trust_bundle_path.as_deref(),
            self.trust_bundle_base64.as_deref(),
        ) {
            (Some(_), Some(_)) => Err("share email trust bundle has two sources"),
            (Some(path), None) => {
                let bytes = fs::read(path).map_err(|_| "share email trust bundle is unreadable")?;
                if bytes.len() > MAX_BUNDLE_BYTES {
                    return Err("share email trust bundle is too large");
                }
                Ok(Some(bytes))
            }
            (None, Some(encoded)) => {
                if encoded.len() > MAX_BUNDLE_BYTES * 2 {
                    return Err("share email trust bundle is too large");
                }
                let bytes = base64::decode(encoded)
                    .map_err(|_| "share email inline trust bundle is not base64")?;
                if bytes.len() > MAX_BUNDLE_BYTES {
                    return Err("share email trust bundle is too large");
                }
                Ok(Some(bytes))
            }
            (None, None) => Ok(None),
        }
    }

    /// Full legacy v1 validation: everything the v2/database path checks,
    /// plus the `authority_material_path` the v1 authority-material provider
    /// (and `share_email::compose`) requires. The v2 policy-sharing path does
    /// not load that provider, so it must not be gated on this method.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        self.resolve_trust_bundle()?.validate_fields()
    }

    /// Validation shared by both the legacy v1 authority-material provider
    /// and the v2 policy-sharing path: trust bundle identity, origins, keys,
    /// issuer pinning and timing bounds. Does not require
    /// `authority_material_path`, which only the legacy v1 path needs.
    pub fn validate_v2(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        self.resolve_trust_bundle()?.validate_common_fields()
    }

    fn validate_common_fields(&self) -> Result<(), &'static str> {
        if !allows_hermetic_fixture() && uses_fixture_identity(self) {
            return Err("share email production trust bundle contains a fixture identity");
        }
        if tinycloud_core::share_email::TargetOrigin::parse(self.target_origin.clone()).is_err()
            || tinycloud_core::share_email::TargetOrigin::parse(self.return_origin.clone()).is_err()
            || self.allowed_origins.len() != 1
            || self.allowed_origins.first() != Some(&self.return_origin)
            || self.allowed_origins.iter().any(|origin| {
                origin == "*"
                    || tinycloud_core::share_email::TargetOrigin::parse(origin.clone()).is_err()
            })
            || tinycloud_core::share_email::Did::parse(self.node_audience.clone()).is_err()
            || !origin_audience_matches(&self.target_origin, &self.node_audience)
            || self.node_signing_kid != self.invitation_kid
            || !canonical_kid_matches(&self.node_signing_kid, &self.node_audience)
            || self.issuer_did.is_empty()
            || self.issuer_did != tinycloud_auth::share_email_evidence::OPEN_CREDENTIALS_ISSUER_DID
            || self.issuer_vct != tinycloud_auth::share_email_evidence::EMAIL_VCT
            || !canonical_kid_matches(&self.issuer_kid, &self.issuer_did)
            || self.issuer_key_version == 0
            || self.clock_skew_seconds < 0
            || self.clock_skew_seconds > 300
            || self.challenge_ttl_seconds == 0
            || self.challenge_ttl_seconds > 120
            || self.invitation_public_key.is_none()
            || self.issuer_public_key.is_none()
            || self.readiness_max_age_seconds == 0
            || self.readiness_max_age_seconds > 300
            || self.credentials_origin.as_deref().is_none_or(|origin| {
                tinycloud_core::share_email::TargetOrigin::parse(origin.to_owned()).is_err()
            })
            || self.credentials_origin.as_deref() == Some(self.target_origin.as_str())
            || self.credentials_origin.as_deref() == Some(self.return_origin.as_str())
            || self.email_origin.as_deref().is_none_or(|origin| {
                tinycloud_core::share_email::TargetOrigin::parse(origin.to_owned()).is_err()
            })
            || self.email_origin.as_deref() == Some(self.target_origin.as_str())
            || self.email_origin.as_deref() == Some(self.return_origin.as_str())
        {
            return Err("share email configuration is incomplete");
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), &'static str> {
        self.validate_common_fields()?;
        if self.authority_material_path.is_none()
            || self
                .authority_material_path
                .as_deref()
                .is_some_and(|path| path.trim().is_empty())
        {
            return Err("share email configuration is incomplete");
        }
        Ok(())
    }
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
struct ShareEmailTrustBundle {
    version: String,
    share_origin: String,
    return_origin: String,
    registry_origin: String,
    credentials_origin: String,
    /// Exact audience allowed to consume a node-authorized delivery receipt.
    /// This is required because the email delivery service must never accept a receipt minted
    /// for another service.
    email_origin: String,
    node_origin: String,
    node_audience: String,
    node_invitation_kid: String,
    node_invitation_public_key: String,
    node_key_version: u32,
    node_enabled: bool,
    issuer_did: String,
    issuer_vct: String,
    issuer_kid: String,
    issuer_public_key: String,
    issuer_key_version: u32,
    issuer_enabled: bool,
    #[serde(default)]
    issuer_not_after: Option<String>,
    #[serde(default)]
    next_issuer: Option<crate::issuer_set::CredentialIssuerConfig>,
}

impl ShareEmailTrustBundle {
    fn validate(&self) -> Result<(), &'static str> {
        let fixture_origin = allows_hermetic_fixture()
            && canonical_https_origin_with_optional_port(&self.share_origin);
        let fixture_node_origin = allows_hermetic_fixture()
            && canonical_https_origin_with_optional_port(&self.node_origin);
        let overlap_valid = match (self.issuer_not_after.as_deref(), self.next_issuer.as_ref()) {
            (None, None) => true,
            (Some(end), Some(next)) => {
                let end_time = crate::issuer_set::parse_utc(end);
                let next_start = crate::issuer_set::parse_utc(&next.not_before);
                end_time.is_some_and(|end| end > OffsetDateTime::now_utc())
                    && next_start
                        .zip(end_time)
                        .is_some_and(|(start, end)| start <= end)
                    && next.issuer_did == self.issuer_did
                    && next.kid != self.issuer_kid
                    && canonical_kid_matches(&next.kid, &next.issuer_did)
                    && next.alg == "EdDSA"
                    && next.vcts.len() == 1
                    && next.vcts[0] == self.issuer_vct
                    && next.profiles.len() == 2
                    && next
                        .profiles
                        .iter()
                        .any(|v| v == "tinycloud.email-proof/v1")
                    && next
                        .profiles
                        .iter()
                        .any(|v| v == "tinycloud.email-domain-proof/v1")
                    && next.retired_at.is_none()
                    && next.not_after.is_none()
                    && canonical_key(&next.public_key)
                    && next.public_key != self.issuer_public_key
            }
            _ => false,
        };
        if self.version != "tinycloud.share-email-trust-bundle/v1"
            || (!fixture_origin && self.share_origin != "https://share.tinycloud.xyz")
            || self.return_origin != self.share_origin
            || !canonical_https_origin(&self.registry_origin)
            || self.credentials_origin != "https://witness.credentials.org"
            || !canonical_https_origin(&self.email_origin)
            || (!allows_hermetic_fixture() && self.email_origin != PRODUCTION_SHARE_EMAIL_ORIGIN)
            || (!allows_hermetic_fixture() && self.email_origin != self.credentials_origin)
            || (!canonical_https_origin(&self.node_origin) && !fixture_node_origin)
            || self.node_audience
                != format!(
                    "did:web:{}",
                    host_of(&self.node_origin).ok_or("trust bundle node origin")?
                )
            || self.node_invitation_kid
                != format!(
                    "{}#invitation-key-{}",
                    self.node_audience, self.node_key_version
                )
            || self.node_key_version == 0
            || !self.node_enabled
            || self.issuer_did != "did:web:issuer.credentials.org"
            || self.issuer_vct != "opencredentials.email/v1"
            || !canonical_kid_matches(&self.issuer_kid, &self.issuer_did)
            || self.issuer_key_version == 0
            || !self.issuer_enabled
            || !canonical_key(&self.node_invitation_public_key)
            || !canonical_key(&self.issuer_public_key)
            || !overlap_valid
            || (!allows_hermetic_fixture() && self.contains_fixture_material())
        {
            return Err("share email trust bundle is inconsistent");
        }
        Ok(())
    }

    fn matches_config(&self, config: &ShareEmailConfig) -> Result<(), &'static str> {
        let matches = config.target_origin.is_empty() || config.target_origin == self.node_origin;
        let matches = matches
            && (config.node_audience.is_empty() || config.node_audience == self.node_audience)
            && (config.return_origin == default_share_return_origin()
                || config.return_origin == self.return_origin)
            && (config.allowed_origins == default_share_allowed_origins()
                || config.allowed_origins == vec![self.return_origin.clone()])
            && (config.node_signing_kid.is_empty()
                || config.node_signing_kid == self.node_invitation_kid)
            && (config.invitation_kid.is_empty()
                || config.invitation_kid == self.node_invitation_kid)
            && (config.invitation_public_key.is_none()
                || config.invitation_public_key.as_deref()
                    == Some(self.node_invitation_public_key.as_str()))
            && (config.issuer_did.is_empty() || config.issuer_did == self.issuer_did)
            && config.issuer_vct == self.issuer_vct
            && (config.issuer_kid.is_empty() || config.issuer_kid == self.issuer_kid)
            && (config.issuer_key_version == default_share_issuer_key_version()
                || config.issuer_key_version == self.issuer_key_version as u64)
            && (config.issuer_public_key.is_none()
                || config.issuer_public_key.as_deref() == Some(self.issuer_public_key.as_str()))
            && config
                .share_origin
                .as_deref()
                .is_none_or(|value| value == self.share_origin)
            && config
                .registry_origin
                .as_deref()
                .is_none_or(|value| value == self.registry_origin)
            && config
                .credentials_origin
                .as_deref()
                .is_none_or(|value| value == self.credentials_origin)
            && config
                .email_origin
                .as_deref()
                .is_none_or(|value| value == self.email_origin);
        if matches {
            Ok(())
        } else {
            Err("share email trust bundle disagrees with configured trust")
        }
    }

    fn contains_fixture_material(&self) -> bool {
        [
            &self.share_origin,
            &self.return_origin,
            &self.registry_origin,
            &self.credentials_origin,
            &self.node_origin,
            &self.node_audience,
            &self.node_invitation_kid,
            &self.issuer_did,
            &self.issuer_vct,
            &self.issuer_kid,
        ]
        .into_iter()
        .any(|value| contains_placeholder(value))
            || contains_placeholder(&self.email_origin)
            || is_fixture_public_key(&self.node_invitation_public_key)
            || is_fixture_public_key(&self.issuer_public_key)
            || self
                .next_issuer
                .as_ref()
                .is_some_and(|next| is_fixture_public_key(&next.public_key))
    }
}

fn canonical_https_origin(value: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.origin().ascii_serialization() == value
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
}

fn canonical_https_origin_with_optional_port(value: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.origin().ascii_serialization() == value
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

fn host_of(value: &str) -> Option<String> {
    Some(reqwest::Url::parse(value).ok()?.host_str()?.to_owned())
}

fn canonical_key(value: &str) -> bool {
    let Ok(bytes) = decode_config(value, URL_SAFE_NO_PAD) else {
        return false;
    };
    bytes.len() == 32 && base64::encode_config(bytes, URL_SAFE_NO_PAD) == value
}

fn contains_placeholder(value: &str) -> bool {
    value.to_ascii_lowercase().contains("example")
        || value.to_ascii_lowercase().contains("localhost")
        || value.to_ascii_lowercase().contains("127.0.0.1")
        || value.to_ascii_lowercase().contains("fixture")
        || value.to_ascii_lowercase().contains("placeholder")
        || value.to_ascii_lowercase().contains("seed")
        || value.to_ascii_lowercase().contains("test")
}

#[cfg(feature = "mounted-fixture")]
pub(crate) fn allows_hermetic_fixture() -> bool {
    true
}

#[cfg(not(feature = "mounted-fixture"))]
pub(crate) fn allows_hermetic_fixture() -> bool {
    false
}

fn uses_fixture_identity(config: &ShareEmailConfig) -> bool {
    is_placeholder_domain(&config.target_origin)
        || is_placeholder_domain(&config.node_audience)
        || is_placeholder_domain(&config.issuer_did)
        || config
            .invitation_public_key
            .as_deref()
            .is_some_and(is_fixture_public_key)
        || config
            .issuer_public_key
            .as_deref()
            .is_some_and(is_fixture_public_key)
}

fn is_placeholder_domain(value: &str) -> bool {
    let host = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("did:web:"))
        .unwrap_or(value)
        .split(['/', ':'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".example")
        || host.ends_with(".invalid")
        || host.ends_with(".test")
}

fn is_repeated_test_key(value: Option<&str>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let Ok(bytes) = decode_config(value, URL_SAFE_NO_PAD) else {
        return false;
    };
    bytes.len() == 32 && bytes.windows(2).all(|pair| pair[0] == pair[1])
}

pub(crate) fn is_fixture_public_key(value: &str) -> bool {
    const FROZEN_NODE_PUBLIC_KEY: &str = "IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI";
    const FROZEN_ISSUER_PUBLIC_KEY: &str = "Ivwpd5Lwtv_Av8_bftsMCqFOAlo2XsDjQuhuOCnLdLY";
    value == FROZEN_NODE_PUBLIC_KEY
        || value == FROZEN_ISSUER_PUBLIC_KEY
        || is_repeated_test_key(Some(value))
}

fn canonical_kid_matches(kid: &str, did: &str) -> bool {
    let Some((prefix, fragment)) = kid.split_once('#') else {
        return false;
    };
    prefix == did
        && !fragment.is_empty()
        && !fragment.contains('#')
        && !fragment.chars().any(char::is_whitespace)
}

fn origin_audience_matches(origin: &str, audience: &str) -> bool {
    let Some(host) = origin
        .strip_prefix("https://")
        .and_then(|value| value.split_once(':').map(|(host, _)| host).or(Some(value)))
    else {
        return false;
    };
    audience == format!("did:web:{host}")
}

fn is_postgres_database(database: &str) -> bool {
    database.starts_with("postgres://") || database.starts_with("postgresql://")
}

fn is_supported_sql_store_database(database: &str) -> bool {
    let scheme = database
        .split_once(':')
        .map_or(database, |(scheme, _)| scheme);
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "postgres" | "postgresql" | "sqlite"
    )
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct PublicSpacesConfig {
    #[serde(default = "default_rate_limit_per_minute")]
    pub rate_limit_per_minute: u32,
    #[serde(default = "default_rate_limit_burst")]
    pub rate_limit_burst: u32,
    #[serde(default = "default_public_storage_limit")]
    pub storage_limit: ByteUnit,
}

fn default_rate_limit_per_minute() -> u32 {
    60
}

fn default_rate_limit_burst() -> u32 {
    10
}

fn default_public_storage_limit() -> ByteUnit {
    ByteUnit::Mebibyte(10)
}

impl Default for PublicSpacesConfig {
    fn default() -> Self {
        Self {
            rate_limit_per_minute: default_rate_limit_per_minute(),
            rate_limit_burst: default_rate_limit_burst(),
            storage_limit: default_public_storage_limit(),
        }
    }
}

/// TC-4519: an optional node-wide limit on NEW space creation through
/// `/delegate` (see `space_create_limit`). Off by default. Environment form:
/// `TINYCLOUD_SPACE_CREATE_LIMIT__ENABLED`, `__PER_MINUTE`, `__BURST`.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct SpaceCreateLimitConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Sustained new spaces a minute across the whole node.
    #[serde(default = "default_space_create_per_minute")]
    pub per_minute: u32,
    /// New spaces that may be created at once from a full bucket.
    #[serde(default = "default_space_create_burst")]
    pub burst: u32,
}

fn default_space_create_per_minute() -> u32 {
    crate::space_create_limit::DEFAULT_PER_MINUTE
}

fn default_space_create_burst() -> u32 {
    crate::space_create_limit::DEFAULT_BURST
}

impl SpaceCreateLimitConfig {
    /// A zero rate or burst would refuse every new space, so an enabled limit
    /// with either refuses to start.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.enabled && (self.per_minute == 0 || self.burst == 0) {
            return Err("space_create_limit.per_minute and burst must be at least 1");
        }
        Ok(())
    }
}

impl Default for SpaceCreateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            per_minute: default_space_create_per_minute(),
            burst: default_space_create_burst(),
        }
    }
}

/// TC-3443: `POST /session/retire` (sign-out). A retired session key stays
/// refused for at least `ttl_secs`, and until the latest-expiring delegation
/// the node holds for it ends.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct SessionRetireConfig {
    #[serde(default = "default_session_retire_ttl_secs")]
    pub ttl_secs: u64,
    /// Per-client-IP requests per minute; also the burst.
    #[serde(default = "default_session_retire_rate_limit_per_minute")]
    pub rate_limit_per_minute: u32,
}

fn default_session_retire_ttl_secs() -> u64 {
    30 * 24 * 60 * 60
}

fn default_session_retire_rate_limit_per_minute() -> u32 {
    10
}

impl SessionRetireConfig {
    pub fn ttl(&self) -> time::Duration {
        time::Duration::seconds(i64::try_from(self.ttl_secs).unwrap_or(i64::MAX))
    }

    /// A zero TTL would let a retire lapse at once for a key holding no
    /// longer grant, so the node refuses to start with it.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.ttl_secs == 0 {
            return Err("session_retire.ttl_secs must be greater than 0");
        }
        Ok(())
    }
}

impl Default for SessionRetireConfig {
    fn default() -> Self {
        Self {
            ttl_secs: default_session_retire_ttl_secs(),
            rate_limit_per_minute: default_session_retire_rate_limit_per_minute(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct TcBenchConfig {
    #[serde(default = "default_tc_bench_region")]
    pub region: String,
    #[serde(default)]
    pub worker_bundle_sha256: Option<String>,
    #[serde(default)]
    pub wasm_bundle_sha256: Option<String>,
}

fn default_tc_bench_region() -> String {
    "phala-cvm".to_string()
}

impl Default for TcBenchConfig {
    fn default() -> Self {
        Self {
            region: default_tc_bench_region(),
            worker_bundle_sha256: None,
            wasm_bundle_sha256: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct HooksConfig {
    #[serde(default = "default_hooks_max_ticket_ttl_seconds")]
    pub max_ticket_ttl_seconds: u64,
    #[serde(default = "default_hooks_max_scopes_per_ticket")]
    pub max_scopes_per_ticket: usize,
    #[serde(default = "default_hooks_max_active_sse_streams")]
    pub max_active_sse_streams: usize,
    #[serde(default = "default_hooks_sse_broadcast_capacity")]
    pub sse_broadcast_capacity: usize,
    #[serde(default = "default_hooks_max_webhook_subscriptions_per_space")]
    pub max_webhook_subscriptions_per_space: usize,
    #[serde(default = "default_hooks_webhook_timeout_seconds")]
    pub webhook_timeout_seconds: u64,
    #[serde(default = "default_hooks_webhook_max_attempts")]
    pub webhook_max_attempts: usize,
}

fn default_hooks_max_ticket_ttl_seconds() -> u64 {
    300
}

fn default_hooks_max_scopes_per_ticket() -> usize {
    32
}

fn default_hooks_max_active_sse_streams() -> usize {
    100
}

fn default_hooks_sse_broadcast_capacity() -> usize {
    1024
}

fn default_hooks_max_webhook_subscriptions_per_space() -> usize {
    5
}

fn default_hooks_webhook_timeout_seconds() -> u64 {
    10
}

fn default_hooks_webhook_max_attempts() -> usize {
    5
}

impl Default for HooksConfig {
    fn default() -> Self {
        Self {
            max_ticket_ttl_seconds: default_hooks_max_ticket_ttl_seconds(),
            max_scopes_per_ticket: default_hooks_max_scopes_per_ticket(),
            max_active_sse_streams: default_hooks_max_active_sse_streams(),
            sse_broadcast_capacity: default_hooks_sse_broadcast_capacity(),
            max_webhook_subscriptions_per_space: default_hooks_max_webhook_subscriptions_per_space(
            ),
            webhook_timeout_seconds: default_hooks_webhook_timeout_seconds(),
            webhook_max_attempts: default_hooks_webhook_max_attempts(),
        }
    }
}

impl HooksConfig {
    /// Reject retry budgets outside the supported bound rather than silently truncating.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.webhook_max_attempts > 10 {
            return Err("hooks.webhook_max_attempts must not exceed 10");
        }
        Ok(())
    }
}

/// `[kv_erasure] mode`, also `TINYCLOUD_KV_ERASURE_MODE`. No mode in
/// this binary may release history or remove bytes.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Hash, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum KvErasureMode {
    #[default]
    Off,
    DryRun,
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq, Default)]
pub struct KvErasureConfig {
    #[serde(default)]
    pub mode: KvErasureMode,
}

#[cfg(test)]
mod kv_erasure_config_tests {
    use super::*;

    #[test]
    fn default_is_off_and_enforce_is_refused() {
        assert_eq!(KvErasureConfig::default().mode, KvErasureMode::Off);
        assert_eq!(
            serde_json::from_str::<KvErasureConfig>(r#"{"mode":"dry_run"}"#)
                .unwrap()
                .mode,
            KvErasureMode::DryRun
        );
        let error = serde_json::from_str::<KvErasureConfig>(r#"{"mode":"enforce"}"#)
            .unwrap_err()
            .to_string();
        assert!(error.contains("enforce"), "{error}");
    }
}

/// Retention sweep policy for terminal `hook_delivery` rows, expired
/// `signed_kv_ticket` rows (TC-287), and unreferenced legacy read-invocation
/// `parent_delegation` edges.
///
/// Disabled by default: no data is deleted unless an operator opts in. When
/// `enabled`, a background sweeper prunes rows older than the per-category
/// windows in bounded batches. When `prune_invocation_parent_edges` is also
/// enabled, it prunes up to `max_batches_per_sweep` batches of `batch_rows`
/// unreferenced legacy read-invocation `parent_delegation` edges per sweep
/// while preserving all delegation, revocation, `current_kv`,
/// `kv_write`/`kv_delete`, `event_order`, erasure, and purge-residue edges.
/// All fields are `TINYCLOUD_RETENTION_*` env-overridable through the same
/// Figment mechanism as the other sections.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct RetentionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_retention_hook_delivered_days")]
    pub hook_delivered_days: u32,
    #[serde(default = "default_retention_hook_dead_letter_days")]
    pub hook_dead_letter_days: u32,
    #[serde(default = "default_retention_ticket_expired_days")]
    pub ticket_expired_days: u32,
    #[serde(default = "default_retention_batch_rows")]
    pub batch_rows: u64,
    /// When `true` (default `false`), prune `parent_delegation` rows whose
    /// `child` is not referenced by `delegation`, `revocation`, `kv_write`,
    /// `kv_delete` (`invocation_id` or `deleted_invocation_id`), `current_kv`,
    /// `event_order`, `kv_erasure`, `kv_erasure_release`, or
    /// `space_purge_shared_residue` (`record_kind = 'invocation'`) — i.e.,
    /// unreferenced legacy read-invocation edges left from before TC-3259.
    #[serde(default)]
    pub prune_invocation_parent_edges: bool,
    /// Maximum number of `batch_rows` batches deleted per retention sweep when
    /// `prune_invocation_parent_edges` is `true` (default `10`).
    #[serde(default = "default_retention_max_batches_per_sweep")]
    pub max_batches_per_sweep: u32,
    /// Delete unreferenced read invocations older than this many days. With
    /// `read_audit_archive.archive_legacy_invocations` on, only invocations
    /// the archiver has already archived are deleted; the others stay until a
    /// later sweep archives them.
    #[serde(default)]
    pub read_audit_days: Option<u32>,
    #[serde(default)]
    pub delegation_expired_days: Option<u32>,
    #[serde(default)]
    pub read_audit_archive: ReadAuditArchiveConfig,
}

/// Option B weekly partitioned read-audit storage and verified S3 archiver.
/// All active sweep/drop flags default to disabled so operators enable them
/// deliberately in stages (`TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__*`).
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct ReadAuditArchiveConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub storage_mode: tinycloud_core::ReadAuditStorageMode,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub archive_legacy_invocations: bool,
    #[serde(default)]
    pub drop_after_verify: bool,
    #[serde(default = "default_read_audit_partition_lookahead_weeks")]
    pub partition_lookahead_weeks: u32,
    #[serde(default = "default_read_audit_max_partitions_per_sweep")]
    pub max_partitions_per_sweep: u32,
    #[serde(default = "default_read_audit_max_part_rows")]
    pub max_part_rows: u64,
    #[serde(default = "default_read_audit_max_part_uncompressed_bytes")]
    pub max_part_uncompressed_bytes: u64,
    #[serde(default = "default_read_audit_archive_prefix")]
    pub prefix: String,
    #[serde(default)]
    pub store: Option<crate::storage::read_audit_archive::ReadAuditArchiveStoreConfig>,
}

fn default_read_audit_partition_lookahead_weeks() -> u32 {
    4
}

fn default_read_audit_max_partitions_per_sweep() -> u32 {
    2
}

fn default_read_audit_max_part_rows() -> u64 {
    tinycloud_core::db::DEFAULT_MAX_PART_ROWS
}

fn default_read_audit_max_part_uncompressed_bytes() -> u64 {
    tinycloud_core::db::DEFAULT_MAX_PART_UNCOMPRESSED_BYTES
}

fn default_read_audit_archive_prefix() -> String {
    "read-audit/v1/".to_owned()
}

impl Default for ReadAuditArchiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            storage_mode: tinycloud_core::ReadAuditStorageMode::LegacyInvocation,
            retention_days: None,
            archive_legacy_invocations: false,
            drop_after_verify: false,
            partition_lookahead_weeks: default_read_audit_partition_lookahead_weeks(),
            max_partitions_per_sweep: default_read_audit_max_partitions_per_sweep(),
            max_part_rows: default_read_audit_max_part_rows(),
            max_part_uncompressed_bytes: default_read_audit_max_part_uncompressed_bytes(),
            prefix: default_read_audit_archive_prefix(),
            store: None,
        }
    }
}

impl RetentionConfig {
    pub fn validate_read_audit_archive(&self, data: &DataStoreLocation<'_>) -> Result<(), String> {
        let cfg = &self.read_audit_archive;
        tinycloud_core::db::validate_archive_prefix(&cfg.prefix)?;
        if !(1..=52).contains(&cfg.partition_lookahead_weeks) {
            return Err(
                "retention.read_audit_archive.partition_lookahead_weeks must be between 1 and 52"
                    .into(),
            );
        }
        if !(1..=52).contains(&cfg.max_partitions_per_sweep) {
            return Err(
                "retention.read_audit_archive.max_partitions_per_sweep must be between 1 and 52"
                    .into(),
            );
        }
        if cfg.max_part_rows == 0 {
            return Err("retention.read_audit_archive.max_part_rows must be at least 1".into());
        }
        if cfg.max_part_uncompressed_bytes == 0 {
            return Err(
                "retention.read_audit_archive.max_part_uncompressed_bytes must be at least 1"
                    .into(),
            );
        }
        if cfg.drop_after_verify && !cfg.enabled {
            return Err(
                "retention.read_audit_archive.drop_after_verify requires retention.read_audit_archive.enabled = true"
                    .into(),
            );
        }
        if cfg.archive_legacy_invocations && !cfg.enabled {
            return Err(
                "retention.read_audit_archive.archive_legacy_invocations requires retention.read_audit_archive.enabled = true"
                    .into(),
            );
        }
        if let Some(store) = &cfg.store {
            store.validate_separate_from(data)?;
        }
        if cfg.enabled {
            match cfg.retention_days {
                None => {
                    return Err(
                        "retention.read_audit_archive.retention_days must be set when retention.read_audit_archive.enabled = true"
                            .into(),
                    );
                }
                Some(days) if days < 7 => {
                    return Err(
                        "retention.read_audit_archive.retention_days must be at least 7".into(),
                    );
                }
                Some(_) => {}
            }
            if cfg.store.is_none() {
                return Err(
                    "retention.read_audit_archive.store must be configured when retention.read_audit_archive.enabled = true"
                        .into(),
                );
            }
        }
        Ok(())
    }
}

fn default_retention_hook_delivered_days() -> u32 {
    7
}

fn default_retention_hook_dead_letter_days() -> u32 {
    30
}

fn default_retention_ticket_expired_days() -> u32 {
    7
}

fn default_retention_batch_rows() -> u64 {
    5000
}

fn default_retention_max_batches_per_sweep() -> u32 {
    10
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hook_delivered_days: default_retention_hook_delivered_days(),
            hook_dead_letter_days: default_retention_hook_dead_letter_days(),
            ticket_expired_days: default_retention_ticket_expired_days(),
            batch_rows: default_retention_batch_rows(),
            prune_invocation_parent_edges: false,
            max_batches_per_sweep: default_retention_max_batches_per_sweep(),
            read_audit_days: None,
            delegation_expired_days: None,
            read_audit_archive: ReadAuditArchiveConfig::default(),
        }
    }
}

/// The online `epoch_head` backfill (TC-1274): one pass over every space
/// after the node starts serving, rewriting a space's cached head epochs
/// only when they are not provably current. Writes stay correct without it;
/// it moves each space's one-time history scan off its first write.
///
/// On by default and deliberately slow. Section `[epoch_head_backfill]`;
/// env `TINYCLOUD_EPOCH_HEAD_BACKFILL__ENABLED`,
/// `TINYCLOUD_EPOCH_HEAD_BACKFILL__SPACES_PER_SECOND`,
/// `TINYCLOUD_EPOCH_HEAD_BACKFILL__PROGRESS_EVERY`.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct EpochHeadBackfillConfig {
    #[serde(default = "default_epoch_head_backfill_enabled")]
    pub enabled: bool,
    /// Upper bound on spaces checked per second. After each space the task
    /// also pauses at least as long as that space took.
    #[serde(default = "default_epoch_head_backfill_spaces_per_second")]
    pub spaces_per_second: u32,
    /// Log a progress line every this many spaces.
    #[serde(default = "default_epoch_head_backfill_progress_every")]
    pub progress_every: u32,
}

fn default_epoch_head_backfill_enabled() -> bool {
    true
}

fn default_epoch_head_backfill_spaces_per_second() -> u32 {
    2
}

fn default_epoch_head_backfill_progress_every() -> u32 {
    500
}

impl Default for EpochHeadBackfillConfig {
    fn default() -> Self {
        Self {
            enabled: default_epoch_head_backfill_enabled(),
            spaces_per_second: default_epoch_head_backfill_spaces_per_second(),
            progress_every: default_epoch_head_backfill_progress_every(),
        }
    }
}

impl EpochHeadBackfillConfig {
    /// The pacing fields matter only when the backfill runs, so a disabled
    /// backfill accepts any values.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        if self.spaces_per_second == 0 {
            return Err("epoch_head_backfill.spaces_per_second must be at least 1; set enabled = false to turn the backfill off");
        }
        if self.progress_every == 0 {
            return Err("epoch_head_backfill.progress_every must be at least 1");
        }
        Ok(())
    }
}

/// The SQL block-store shadow upload (TC-1491; `docs/sql-block-store-contract.md`).
///
/// Off by default. Postgres stays master: an enabled node copies snapshots and
/// change segments of the allowlisted spaces' databases to the block store, and
/// records them in `sql_store_manifest`. Section `[sql_store]`; env
/// `TINYCLOUD_SQL_STORE__ENABLED`, `TINYCLOUD_SQL_STORE__UPLOAD_INTERVAL_SECS`,
/// `TINYCLOUD_SQL_STORE__UPLOAD_BYTES`, `TINYCLOUD_SQL_STORE__SPACES`,
/// `TINYCLOUD_SQL_STORE__RETENTION__HISTORY_DAYS__<TIER>`, ...
/// `[sql_store]` configuration for the SQL store-master and shadow uploader.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct SqlStoreConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Stop starting new cutovers (`shadow -> cutting_over`); active operations
    /// finish and copy-back stays available.
    #[serde(default)]
    pub cutovers_paused: bool,
    /// Upload this long after a database's first un-uploaded commit. Default
    /// 60 s for every tier.
    #[serde(default = "default_sql_store_upload_interval_secs")]
    pub upload_interval_secs: u64,
    /// Refuse store-master writes once an object-store outage lasts this
    /// many seconds.
    #[serde(default = "default_sql_store_outage_deadline_secs")]
    pub store_outage_deadline_secs: u64,
    /// Or once this many bytes are pending (checked between transactions).
    #[serde(default = "default_sql_store_upload_bytes")]
    pub upload_bytes: ByteUnit,
    /// Node-wide un-uploaded bytes at which the spool sheds.
    #[serde(default = "default_sql_store_backlog_cap")]
    pub backlog_cap: ByteUnit,
    /// A new snapshot at most this often.
    #[serde(default = "default_sql_store_snapshot_every_secs")]
    pub snapshot_every_secs: u64,
    #[serde(default = "default_sql_store_orphan_after_secs")]
    pub orphan_after_secs: u64,
    /// Refuse writes at the cap. Off in the shadow phase, where refusing buys
    /// no durability.
    #[serde(default)]
    pub enforce_backlog_cap: bool,
    /// Space IDs whose databases are uploaded. **Empty means none**, even
    /// when `enabled` (fail-closed, contract D7).
    #[serde(default)]
    pub spaces: Vec<String>,
    #[serde(default)]
    pub retention: SqlStoreRetentionConfig,
    /// Seconds to keep draining pending uploads at shutdown.
    #[serde(default = "default_sql_store_drain_secs")]
    pub drain_secs: u64,
    /// Maximum number of concurrent PostgreSQL operations the uploader may run (1 to 4).
    #[serde(default = "default_sql_store_pg_concurrency")]
    pub pg_concurrency: u32,
    /// Minimum time between snapshots of one database.
    #[serde(default = "default_sql_store_snapshot_min_interval_secs")]
    pub snapshot_min_interval_secs: u64,
    /// Bytes the uploader may upload for one database per UTC day. Captures over the budget are shed, not queued.
    #[serde(default = "default_sql_store_daily_upload_byte_budget")]
    pub daily_upload_byte_budget: ByteUnit,
    /// Disk bytes the local upload spool may hold. Captures are shed before the spool would exceed this.
    #[serde(default = "default_sql_store_spool_cap")]
    pub spool_cap: ByteUnit,
    /// Operator choice: upload SQL objects unencrypted while `at_rest` is disabled.
    /// Off by default (fail closed). It never downgrades a node whose `at_rest`
    /// is configured: a locked keyring pauses uploads instead.
    #[serde(default)]
    pub allow_plaintext: bool,
}

/// History window per tier id (`free`, `paid`, ...). Absent keeps everything.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq, Default)]
pub struct SqlStoreRetentionConfig {
    #[serde(default)]
    pub default_history_days: Option<u32>,
    #[serde(default)]
    pub history_days: std::collections::BTreeMap<String, u32>,
}

fn default_sql_store_upload_interval_secs() -> u64 {
    60
}

fn default_sql_store_outage_deadline_secs() -> u64 {
    120
}

fn default_sql_store_upload_bytes() -> ByteUnit {
    ByteUnit::Mebibyte(8)
}

fn default_sql_store_backlog_cap() -> ByteUnit {
    ByteUnit::Mebibyte(64)
}

fn default_sql_store_snapshot_every_secs() -> u64 {
    24 * 60 * 60
}

fn default_sql_store_orphan_after_secs() -> u64 {
    24 * 60 * 60
}

fn default_sql_store_drain_secs() -> u64 {
    8
}

fn default_sql_store_pg_concurrency() -> u32 {
    2
}

fn default_sql_store_snapshot_min_interval_secs() -> u64 {
    15 * 60
}

fn default_sql_store_daily_upload_byte_budget() -> ByteUnit {
    ByteUnit::Gibibyte(2)
}

fn default_sql_store_spool_cap() -> ByteUnit {
    ByteUnit::Gibibyte(1)
}

impl Default for SqlStoreConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cutovers_paused: false,
            upload_interval_secs: default_sql_store_upload_interval_secs(),
            store_outage_deadline_secs: default_sql_store_outage_deadline_secs(),
            upload_bytes: default_sql_store_upload_bytes(),
            backlog_cap: default_sql_store_backlog_cap(),
            snapshot_every_secs: default_sql_store_snapshot_every_secs(),
            orphan_after_secs: default_sql_store_orphan_after_secs(),
            enforce_backlog_cap: false,
            spaces: Vec::new(),
            retention: SqlStoreRetentionConfig::default(),
            drain_secs: default_sql_store_drain_secs(),
            pg_concurrency: default_sql_store_pg_concurrency(),
            snapshot_min_interval_secs: default_sql_store_snapshot_min_interval_secs(),
            daily_upload_byte_budget: default_sql_store_daily_upload_byte_budget(),
            spool_cap: default_sql_store_spool_cap(),
            allow_plaintext: false,
        }
    }
}

impl SqlStoreConfig {
    /// The fields matter only when the feature is on, so a disabled store
    /// accepts any values.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        if self.upload_interval_secs < 1 {
            return Err("sql_store.upload_interval_secs must be at least 1");
        }
        if self.store_outage_deadline_secs < 1 {
            return Err("sql_store.store_outage_deadline_secs must be at least 1");
        }
        if self.upload_bytes < ByteUnit::Mebibyte(1) {
            return Err("sql_store.upload_bytes must be at least 1 MiB");
        }
        if self.backlog_cap < self.upload_bytes {
            return Err("sql_store.backlog_cap must be at least sql_store.upload_bytes");
        }
        if self.snapshot_every_secs < 1 || self.orphan_after_secs < 1 {
            return Err("sql_store.snapshot_every_secs and orphan_after_secs must be at least 1");
        }
        if self.spaces.iter().any(|space| space.trim().is_empty()) {
            return Err("sql_store.spaces must not contain an empty space ID");
        }
        if self.drain_secs < 1 {
            return Err("sql_store.drain_secs must be at least 1");
        }
        if !(1..=4).contains(&self.pg_concurrency) {
            return Err("sql_store.pg_concurrency must be between 1 and 4");
        }
        if self.snapshot_min_interval_secs < 1 {
            return Err("sql_store.snapshot_min_interval_secs must be at least 1");
        }
        if self.daily_upload_byte_budget.as_u64() == 0 {
            return Err("sql_store.daily_upload_byte_budget must be greater than 0");
        }
        if self.spool_cap < self.upload_bytes {
            return Err("sql_store.spool_cap must be at least sql_store.upload_bytes");
        }
        Ok(())
    }

    /// Checks that need the database backend and the space list. Runs only
    /// when `enabled`. Empty `spaces` stays valid and uploads nothing
    /// (fail-closed allowlist).
    pub fn validate_for_database(&self, database: &str) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        if !is_supported_sql_store_database(database) {
            return Err("sql_store supports PostgreSQL and SQLite control databases");
        }
        if self
            .spaces
            .iter()
            .any(|space| !matches!(space.parse::<tinycloud_auth::resource::SpaceId>(), Ok(id) if id.to_string() == *space))
        {
            return Err("sql_store.spaces must contain only canonical space IDs");
        }
        Ok(())
    }

    pub fn upload_policy(&self) -> tinycloud_core::sql::store::UploadPolicy {
        tinycloud_core::sql::store::UploadPolicy {
            interval: Duration::from_secs(self.upload_interval_secs),
            max_bytes: self.upload_bytes.as_u64(),
            backlog_cap: self.backlog_cap.as_u64(),
            snapshot_every: Duration::from_secs(self.snapshot_every_secs),
            orphan_after: Duration::from_secs(self.orphan_after_secs),
            enforce_backlog_cap: self.enforce_backlog_cap,
        }
    }

    pub fn retention_policy(&self) -> tinycloud_core::sql::store::RetentionPolicy {
        tinycloud_core::sql::store::RetentionPolicy::new(
            self.retention.default_history_days,
            self.retention.history_days.clone(),
        )
    }

    /// Per-database un-uploaded backlog age and byte limits (`2 * upload_interval_secs`,
    /// `2 * upload_bytes` = `16 MiB` default, separate from node-wide `backlog_cap`).
    pub fn store_backlog_bounds(&self) -> (Duration, u64) {
        (
            Duration::from_secs(self.upload_interval_secs.saturating_mul(2).max(1)),
            self.upload_bytes.as_u64().saturating_mul(2),
        )
    }

    /// Whether `space`'s databases are uploaded: the feature is on and the
    /// space is listed. An empty list uploads nothing.
    pub fn uploads_space(&self, space: &str) -> bool {
        self.enabled && self.spaces.iter().any(|s| s == space)
    }
}

/// `[keys]`: where the node identity comes from, plus an optional pin on the
/// DID that identity must have.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq, Default)]
pub struct KeysConfig {
    #[serde(flatten)]
    pub source: Keys,
    /// `keys.expected_node_did` (`TINYCLOUD_KEYS__EXPECTED_NODE_DID`): when
    /// set, the node refuses to start, and the control plane refuses to
    /// report an identity, unless the resolved node DID equals this value.
    /// Applies to every key source (TC-3554).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_node_did: Option<String>,
}

impl From<Keys> for KeysConfig {
    fn from(source: Keys) -> Self {
        Self {
            source,
            expected_node_did: None,
        }
    }
}

impl KeysConfig {
    /// Refuse a node DID other than the pinned one, if a pin is configured.
    pub fn check_node_did(&self, node_did: &str) -> anyhow::Result<()> {
        match &self.expected_node_did {
            Some(expected) if expected != node_did => anyhow::bail!(
                "node identity {node_did} is not the pinned keys.expected_node_did {expected}; \
                 refusing to use it"
            ),
            _ => Ok(()),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq, Default)]
#[serde(tag = "type")]
pub enum Keys {
    #[serde(rename = "static", alias = "Static")]
    Static(Static),
    #[cfg(feature = "dstack")]
    #[serde(rename = "dstack", alias = "Dstack")]
    Dstack,
    /// The app root of a historical dstack KMS root epoch, fetched from the
    /// KMS inside the TEE and verified fail-closed once, then sealed in the
    /// database's `root_wrap` under a key of the current root (TC-3554,
    /// docs/tc-3554-kms-epoch-fetch.md).
    #[cfg(feature = "dstack")]
    #[serde(rename = "dstack_kms_epoch", alias = "DstackKmsEpoch")]
    DstackKmsEpoch(DstackKmsEpoch),
    #[default]
    #[serde(rename = "auto", alias = "Auto")]
    Auto,
    #[serde(rename = "provider", alias = "Provider")]
    Provider,
}

/// `keys.type = "DstackKmsEpoch"`; every value is public and pinned in the
/// attested compose (`TINYCLOUD_KEYS__LEGACY__*`).
#[cfg(feature = "dstack")]
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct DstackKmsEpoch {
    pub legacy: LegacyKmsEpoch,
}

#[cfg(feature = "dstack")]
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct LegacyKmsEpoch {
    /// Transport: the dstack-key-recovery sidecar's unix socket. Set this or
    /// `kms_url` + `kms_ca_cert`, never both; there is no runtime fallback.
    /// Needed only while the database holds no `root_wrap` blob: the boot
    /// that fetches the root seals it there, and later boots open it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_recovery_socket: Option<String>,
    /// Transport: the KMS origin, `https://host[:port]`, fetched over our own
    /// RA-TLS client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_url: Option<String>,
    /// The KMS RPC CA certificate, standard base64 of its DER. The only TLS
    /// trust anchor for `kms_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_ca_cert: Option<String>,
    /// The KMS root epoch to fetch; the response must carry exactly this.
    pub root_epoch: u32,
    /// That epoch's KMS root secp256k1 key, SEC1 compressed, hex.
    pub kms_root_pubkey: String,
    /// This app's 20-byte dstack app id, hex.
    pub app_id: String,
    /// The node DID the fetched root must derive.
    pub expected_did: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct TeeConfig {
    #[serde(default = "default_tee_mode")]
    pub mode: TeeMode,
    #[serde(default)]
    pub attestation: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq, Default)]
pub enum TeeMode {
    #[default]
    Auto,
    Dstack,
    Off,
}

fn default_tee_mode() -> TeeMode {
    TeeMode::Auto
}

impl Default for TeeConfig {
    fn default() -> Self {
        Self {
            mode: TeeMode::Auto,
            attestation: false,
        }
    }
}

#[serde_as]
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq, Default)]
pub struct Static {
    #[serde_as(as = "Option<Base64<UrlSafe, Unpadded>>")]
    secret: Option<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum SecretInitError {
    #[error("Secret required to be at least 32 bytes, but was {0}")]
    NotEnoughEntropy(usize),
    #[error("Missing secret")]
    MissingSecret,
}

impl TryFrom<Static> for StaticSecret {
    type Error = SecretInitError;
    fn try_from(s: Static) -> Result<Self, Self::Error> {
        let secret = s.secret.ok_or(SecretInitError::MissingSecret)?;
        StaticSecret::new(secret).map_err(|v| SecretInitError::NotEnoughEntropy(v.len()))
    }
}

#[derive(Serialize, Deserialize, Debug, Default, Clone, Hash, PartialEq, Eq)]
pub struct Logging {
    pub format: LoggingFormat,
    pub tracing: Tracing,
    /// Exact HTTP(S) origins permitted to receive request correlation IDs.
    /// Service URLs are not implicitly first-party; empty means no forwarding.
    #[serde(default)]
    pub request_id_first_party_origins: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone, Hash, PartialEq, Eq)]
pub enum LoggingFormat {
    #[default]
    Text,
    Json,
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct Tracing {
    pub traceheader: String,
    pub enabled: bool,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone, Hash, PartialEq, Eq)]
pub struct SpacesConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowlist: Option<SpaceAllowListService>,
    /// Explicit registry v2 origin. When set, current owner-signed membership
    /// authorizes hosting and data mode; ordinary capability checks still apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_v2: Option<String>,
    /// How long the last confirmed registry record keeps admitting reads and
    /// writes while the registry is unreachable (TC-2481). 0 (the default)
    /// turns the cache off; at most 300; requires `registry_v2`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub registry_cache_max_age_seconds: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl SpacesConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.registry_cache_max_age_seconds == 0 {
            return Ok(());
        }
        if self.registry_v2.is_none() {
            return Err("spaces.registry_cache_max_age_seconds requires spaces.registry_v2");
        }
        if self.registry_cache_max_age_seconds
            > tinycloud_core::registry_admission::MAX_OUTAGE_CACHE.as_secs()
        {
            return Err("spaces.registry_cache_max_age_seconds must be at most 300");
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct SqlStorageConfig {
    /// Opt-in PostgreSQL checkpoint parts (TC-2917); requires explicit capacities.
    #[serde(default)]
    pub chunked_artifacts: bool,
    #[serde(default = "default_sql_chunked_bytes")]
    pub chunked_artifact_max_bytes: ByteUnit,
    #[serde(default = "default_sql_chunked_bytes")]
    pub chunked_account_max_bytes: ByteUnit,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_sql_memory_threshold")]
    pub memory_threshold: ByteUnit,
    /// How long a SQL request waits for its database's operation lock
    /// before answering `503 sql_busy: lock_wait` (TC-1274).
    #[serde(default = "default_sql_lock_wait_timeout_ms")]
    pub lock_wait_timeout_ms: u64,
    /// How long a SQL request waits for its database to be hydrated before
    /// answering `503 sql_busy: hydration` or `artifact_transfer`. The
    /// hydration itself keeps going (see `hydration_max_ms`).
    #[serde(default = "default_sql_hydration_wait_timeout_ms")]
    pub hydration_wait_timeout_ms: u64,
    /// How long a durable artifact load or save that a request awaits may
    /// take before the request answers `sql_busy: artifact_transfer` (or
    /// `outcome_unknown` if the save may have been applied).
    #[serde(default = "default_sql_artifact_transfer_timeout_ms")]
    pub artifact_transfer_timeout_ms: u64,
    /// How long a hydration's own artifact load may take. It outlives the
    /// callers that gave up on it, so the database still warms.
    #[serde(default = "default_sql_hydration_max_ms")]
    pub hydration_max_ms: u64,
    /// How long an idle database actor stays resident before it exits; the
    /// next request then hydrates the database again from its artifact
    /// (TC-4519). Default 300 seconds.
    #[serde(default = "default_sql_actor_idle_timeout_secs")]
    pub actor_idle_timeout_secs: u64,
    /// `PRAGMA synchronous` of file-backed databases (TC-1491): `full` makes
    /// every local COMMIT fsync the WAL before it returns, `normal` fsyncs
    /// only at checkpoints. `normal` is the rollback flag.
    #[serde(default)]
    pub synchronous: tinycloud_core::sql::durability::Synchronous,
    /// Per-database size cap (TC-1491). A write that would grow a database past
    /// it is rolled back before COMMIT (`507 sql_database_size_limit`).
    /// **0 (the default) = no cap.** The limit is Sam's decision (card
    /// `sql-storage-report-read`); set it by config once he answers.
    #[serde(default = "default_sql_max_database_bytes")]
    pub max_database_bytes: ByteUnit,
    /// Free disk that must remain after the worst-case growth of every write
    /// in flight (TC-1491); a write that would eat into it is rolled back
    /// before COMMIT (`507 sql_disk_headroom`). **0 (the default) = the check
    /// is off** (no reservation, no free-space reads). The limit is Sam's
    /// decision (card `sql-storage-report-read`).
    #[serde(default = "default_sql_min_free_bytes")]
    pub min_free_bytes: ByteUnit,
    /// Whether a schema-changing statement (CREATE, ALTER, DROP of tables,
    /// views and indexes) needs `tinycloud.sql/schema` (TC-1581). `sql/write`
    /// covers data statements only. `"enforce"` (the default) refuses the
    /// statement; `"log"` runs it and records it without any request content;
    /// `"off"` keeps the earlier behaviour, where `write` also sufficed.
    #[serde(default)]
    pub ddl_requires_schema: DdlPolicy,
    /// The largest SQL or DuckDB artifact payload the node saves in one
    /// statement (TC-2961). A larger whole checkpoint is refused before it is
    /// sent (`507 sql_database_size_limit`): it travels as one parameter, and
    /// the server needs a multiple of it in memory, so one tenant's database
    /// could take down the shared primary. On by default, 64 MiB; 0 turns it
    /// off, for local tests only.
    #[serde(default = "default_sql_max_artifact_write_bytes")]
    pub max_artifact_write_bytes: ByteUnit,
    /// The largest stored SQL or DuckDB checkpoint or WAL delta the node
    /// loads (TC-2961). A larger database is refused before any of it is
    /// read (`507 sql_database_size_limit`) instead of being loaded whole.
    /// On by default, 64 MiB; 0 turns it off. Otherwise `validate` refuses
    /// it below `max_artifact_write_bytes`, or with that off.
    #[serde(default = "default_sql_max_artifact_read_bytes")]
    pub max_artifact_read_bytes: ByteUnit,
    /// Per-space cap on SQL exports still being prepared or downloaded.
    /// Default 2; 0 and values above 64 are refused at startup. A full
    /// cap answers `429 sql_export_busy` with `Retry-After`.
    #[serde(default = "default_sql_max_in_flight_exports_per_space")]
    pub max_in_flight_exports_per_space: usize,
    /// How fast the at-rest re-seal job (TC-887) copies plaintext chunked
    /// artifact parts into sealed ones, in plaintext bytes per second, on
    /// average. Default 4 MiB/s; 0 turns the job off. Otherwise `validate`
    /// refuses it below 256 KiB/s, so a 1 MiB chunk copies well within its
    /// part's upload lease.
    #[serde(default = "default_sql_part_reseal_bytes_per_second")]
    pub part_reseal_bytes_per_second: ByteUnit,
}

/// The slowest re-seal pace `validate` accepts.
pub const MIN_PART_RESEAL_BYTES_PER_SECOND: u64 = 256 * 1024;

fn default_sql_part_reseal_bytes_per_second() -> ByteUnit {
    ByteUnit::Mebibyte(4)
}

fn default_sql_chunked_bytes() -> ByteUnit {
    ByteUnit::Byte(0)
}

fn default_sql_max_database_bytes() -> ByteUnit {
    ByteUnit::Byte(0)
}

fn default_sql_min_free_bytes() -> ByteUnit {
    ByteUnit::Byte(0)
}

fn default_sql_max_artifact_write_bytes() -> ByteUnit {
    ByteUnit::Byte(tinycloud_core::database_artifacts::DEFAULT_MAX_ARTIFACT_WRITE_BYTES)
}

fn default_sql_max_artifact_read_bytes() -> ByteUnit {
    ByteUnit::Byte(tinycloud_core::database_artifacts::DEFAULT_MAX_ARTIFACT_READ_BYTES)
}

fn default_sql_max_in_flight_exports_per_space() -> usize {
    tinycloud_core::sql::DEFAULT_MAX_IN_FLIGHT_EXPORTS_PER_SPACE
}

fn default_sql_memory_threshold() -> ByteUnit {
    ByteUnit::Mebibyte(10)
}

fn default_sql_lock_wait_timeout_ms() -> u64 {
    30_000
}

fn default_sql_hydration_wait_timeout_ms() -> u64 {
    30_000
}

fn default_sql_artifact_transfer_timeout_ms() -> u64 {
    45_000
}

fn default_sql_hydration_max_ms() -> u64 {
    600_000
}

fn default_sql_actor_idle_timeout_secs() -> u64 {
    tinycloud_core::sql::durability::DEFAULT_ACTOR_IDLE_TIMEOUT.as_secs()
}

impl SqlStorageConfig {
    /// The local durability policy the SQL actors run under.
    pub fn durability(&self) -> tinycloud_core::sql::durability::DurabilityPolicy {
        tinycloud_core::sql::durability::DurabilityPolicy {
            synchronous: self.synchronous,
            max_database_bytes: self.max_database_bytes.as_u64(),
            min_free_bytes: self.min_free_bytes.as_u64(),
            idle_timeout: Duration::from_secs(self.actor_idle_timeout_secs),
            ..Default::default()
        }
    }

    pub fn wait_bounds(&self) -> tinycloud_core::sql::SqlWaitBounds {
        tinycloud_core::sql::SqlWaitBounds {
            lock_wait: Duration::from_millis(self.lock_wait_timeout_ms),
            hydration_wait: Duration::from_millis(self.hydration_wait_timeout_ms),
            artifact_transfer: Duration::from_millis(self.artifact_transfer_timeout_ms),
            hydration_max: Duration::from_millis(self.hydration_max_ms),
        }
    }

    /// Refuse an artifact read limit below the write limit (TC-2961): the
    /// databases between the two would be saved, then refused on every load.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.actor_idle_timeout_secs == 0 {
            return Err("storage.sql.actor_idle_timeout_secs must be at least 1");
        }
        if !(1..=64).contains(&self.max_in_flight_exports_per_space) {
            return Err("storage.sql.max_in_flight_exports_per_space must be between 1 and 64");
        }
        let reseal = self.part_reseal_bytes_per_second.as_u64();
        if reseal != 0 && reseal < MIN_PART_RESEAL_BYTES_PER_SECOND {
            return Err(
                "storage.sql.part_reseal_bytes_per_second must be 0 (off) or at least 256 KiB",
            );
        }
        let read = self.max_artifact_read_bytes.as_u64();
        let write = self.max_artifact_write_bytes.as_u64();
        if read != 0 && (write == 0 || read < write) {
            return Err(
                "storage.sql.max_artifact_read_bytes must be 0 (off) or at least storage.sql.max_artifact_write_bytes (and that must not be 0)",
            );
        }
        Ok(())
    }
}

impl Default for SqlStorageConfig {
    fn default() -> Self {
        Self {
            chunked_artifacts: false,
            chunked_artifact_max_bytes: default_sql_chunked_bytes(),
            chunked_account_max_bytes: default_sql_chunked_bytes(),
            path: None,
            memory_threshold: default_sql_memory_threshold(),
            lock_wait_timeout_ms: default_sql_lock_wait_timeout_ms(),
            hydration_wait_timeout_ms: default_sql_hydration_wait_timeout_ms(),
            artifact_transfer_timeout_ms: default_sql_artifact_transfer_timeout_ms(),
            hydration_max_ms: default_sql_hydration_max_ms(),
            actor_idle_timeout_secs: default_sql_actor_idle_timeout_secs(),
            synchronous: Default::default(),
            max_database_bytes: default_sql_max_database_bytes(),
            min_free_bytes: default_sql_min_free_bytes(),
            ddl_requires_schema: DdlPolicy::default(),
            max_artifact_write_bytes: default_sql_max_artifact_write_bytes(),
            max_artifact_read_bytes: default_sql_max_artifact_read_bytes(),
            max_in_flight_exports_per_space: default_sql_max_in_flight_exports_per_space(),
            part_reseal_bytes_per_second: default_sql_part_reseal_bytes_per_second(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct DuckDbStorageConfig {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_duckdb_memory_threshold")]
    pub memory_threshold: ByteUnit,
    #[serde(default = "default_duckdb_idle_timeout")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_duckdb_max_memory")]
    pub max_memory_per_connection: String,
    /// Free disk the node keeps behind the DuckDB cache (TC-2917); a write
    /// or import short of it answers `507 duckdb_disk_headroom`. Unset: 2 GiB
    /// when chunked artifact storage is enabled, otherwise 0 (off). The
    /// 2 GiB default is provisional until the `storage_headroom` event shows
    /// real headroom on production nodes.
    #[serde(default)]
    pub min_free_bytes: Option<ByteUnit>,
    /// The most one DuckDB connection may spill to its temporary directory.
    /// Unset: 1 GiB when chunked artifact storage is enabled, otherwise
    /// DuckDB's own default. 0 keeps DuckDB's default.
    #[serde(default)]
    pub max_temp_directory_size: Option<ByteUnit>,
}

/// Flag-on default of `storage.duckdb.min_free_bytes` (TC-2917, provisional).
#[cfg(feature = "duckdb")]
const CHUNKED_DUCKDB_MIN_FREE_BYTES: u64 = 2 << 30;
/// Flag-on default of `storage.duckdb.max_temp_directory_size` (TC-2917).
#[cfg(feature = "duckdb")]
const CHUNKED_DUCKDB_MAX_TEMP_DIRECTORY_BYTES: u64 = 1 << 30;

#[cfg(feature = "duckdb")]
impl DuckDbStorageConfig {
    /// The DuckDB free-space floor in effect: the configured value, else the
    /// flag-on default when chunked artifact storage is enabled, else 0 (off).
    pub fn effective_min_free_bytes(&self, chunked: bool) -> u64 {
        self.min_free_bytes.map_or(
            if chunked {
                CHUNKED_DUCKDB_MIN_FREE_BYTES
            } else {
                0
            },
            |value| value.as_u64(),
        )
    }

    /// The DuckDB disk policy. `chunked` is whether chunked artifact storage
    /// is enabled, which sets the defaults; `budget` is the node-wide disk
    /// budget shared with SQL.
    pub fn disk_policy(
        &self,
        chunked: bool,
        budget: std::sync::Arc<tinycloud_core::sql::durability::DiskBudget>,
    ) -> tinycloud_core::duckdb::disk::DuckDbDiskPolicy {
        tinycloud_core::duckdb::disk::DuckDbDiskPolicy {
            min_free_bytes: self.effective_min_free_bytes(chunked),
            max_temp_directory_bytes: self.max_temp_directory_size.map_or(
                if chunked {
                    CHUNKED_DUCKDB_MAX_TEMP_DIRECTORY_BYTES
                } else {
                    0
                },
                |value| value.as_u64(),
            ),
            budget,
            ..Default::default()
        }
    }
}

fn default_duckdb_memory_threshold() -> ByteUnit {
    ByteUnit::Mebibyte(10)
}

fn default_duckdb_idle_timeout() -> u64 {
    300
}

fn default_duckdb_max_memory() -> String {
    "128MB".to_string()
}

impl Default for DuckDbStorageConfig {
    fn default() -> Self {
        Self {
            path: None,
            memory_threshold: default_duckdb_memory_threshold(),
            idle_timeout_secs: default_duckdb_idle_timeout(),
            max_memory_per_connection: default_duckdb_max_memory(),
            min_free_bytes: None,
            max_temp_directory_size: None,
        }
    }
}

#[serde_as]
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct Storage {
    /// Root directory for all local data (database, blocks, sql, duckdb).
    /// Individual paths can still be overridden explicitly.
    #[serde(default = "default_datadir")]
    pub datadir: PathBuf,
    #[serde_as(as = "FromInto<BlockStorage>")]
    #[serde(default = "fs_store")]
    pub blocks: BlockConfig,
    #[serde_as(as = "FromInto<StagingStorage>")]
    #[serde(default = "memory_stage")]
    pub staging: BlockStage,
    #[serde(default)]
    pub database: Option<String>,
    pub limit: Option<ByteUnit>,
    #[serde(default)]
    pub sql: SqlStorageConfig,
    #[serde(default)]
    pub duckdb: DuckDbStorageConfig,
    /// `[storage.purge_ledger]`: the space-purge ledger's own store (TC-2871),
    /// never the block store. Local block storage defaults it to
    /// `<datadir>/purge-ledger`; S3 block storage has no default, and the
    /// purge stays unavailable until a ledger bucket is configured.
    #[serde(default)]
    pub purge_ledger: Option<PurgeLedgerConfig>,
}

fn default_datadir() -> PathBuf {
    PathBuf::from("./data")
}

/// The folder that holds space content on macOS (TC-1445). Spotlight skips
/// any folder whose name ends in `.noindex`, the same convention Xcode uses
/// for its caches, so space data stays out of the Spotlight index.
pub const MACOS_CONTENT_DIR: &str = "Storage.noindex";

/// Where space content lives under `datadir` on the given platform.
pub fn content_dir_for(datadir: &Path, macos: bool) -> PathBuf {
    if macos {
        datadir.join(MACOS_CONTENT_DIR)
    } else {
        datadir.to_path_buf()
    }
}

impl Storage {
    /// The folder that holds space content: the metadata database, blocks,
    /// SQL, DuckDB and the purge ledger. On macOS it is
    /// `{datadir}/Storage.noindex`, elsewhere `datadir` itself. The node
    /// identity, link and tunnel state stay keyed to `datadir`.
    pub fn content_dir(&self) -> PathBuf {
        content_dir_for(&self.datadir, cfg!(target_os = "macos"))
    }

    /// Resolve all unset paths relative to the content folder (see
    /// [`Storage::content_dir`]).
    /// Call this after config extraction so that overrides from
    /// tinycloud.toml or TINYCLOUD_ env vars take precedence.
    pub fn resolve(&mut self) {
        let content = self.content_dir();
        let dir = &content;

        if self.database.is_none() {
            self.database = Some(format!("sqlite:{}", dir.join("caps.db").display()));
        }

        if self.sql.path.is_none() {
            self.sql.path = Some(dir.join("sql").to_string_lossy().into_owned());
        }

        if self.duckdb.path.is_none() {
            self.duckdb.path = Some(dir.join("duckdb").to_string_lossy().into_owned());
        }

        // Resolve blocks path if it's the Local variant with the empty default
        if let BlockConfig::B(ref fs) = self.blocks {
            if fs.path().as_os_str().is_empty() {
                self.blocks = BlockConfig::B(FileSystemConfig::new(dir.join("blocks")));
            }
        }

        if self.purge_ledger.is_none() && matches!(self.blocks, BlockConfig::B(_)) {
            self.purge_ledger = Some(PurgeLedgerConfig::Local {
                path: dir.join("purge-ledger"),
            });
        }

        if self.limit.map(|limit| limit.as_u64()) == Some(0) {
            self.limit = None;
        }
    }

    /// Get the database connection string. Panics if called before resolve().
    pub fn database(&self) -> &str {
        self.database
            .as_deref()
            .expect("Storage::resolve() must be called before accessing database")
    }

    /// Location of the primary block store for store-separation validation.
    pub fn data_store_location(&self) -> DataStoreLocation<'_> {
        match &self.blocks {
            BlockConfig::A(s3) => DataStoreLocation::S3 {
                bucket: &s3.bucket,
                endpoint: s3.endpoint.as_ref(),
            },
            BlockConfig::B(fs) => DataStoreLocation::Local(fs.path()),
        }
    }

    /// Refuse a purge ledger that shares the block store. Call after resolve().
    pub fn validate_purge_ledger(&self) -> Result<(), String> {
        let Some(ledger) = &self.purge_ledger else {
            return Ok(());
        };
        let data = self.data_store_location();
        ledger.validate_separate_from(&data)
    }
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            datadir: default_datadir(),
            blocks: BlockStorage::default().into(),
            staging: StagingStorage::default().into(),
            database: None,
            limit: None,
            sql: SqlStorageConfig::default(),
            duckdb: DuckDbStorageConfig::default(),
            purge_ledger: None,
        }
    }
}

fn memory_stage() -> BlockStage {
    StagingStorage::Memory.into()
}

fn fs_store() -> BlockConfig {
    BlockStorage::default().into()
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum BlockStorage {
    Local(FileSystemConfig),
    S3(S3BlockConfig),
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq, Default)]
pub enum StagingStorage {
    FileSystem,
    #[default]
    Memory,
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct Relay {
    pub address: String,
    pub port: u16,
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq, Default)]
pub struct Telemetry {
    pub enabled: bool,
}

/// `[global.cache]`: bounded sharded LRU cache for immutable content-addressed
/// authorization graph nodes only. Env form:
/// `TINYCLOUD_CACHE__AUTH_GRAPH_ENABLED`, `TINYCLOUD_CACHE__AUTH_GRAPH_MAX_BYTES`.
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
#[serde(default)]
pub struct CacheConfig {
    pub auth_graph_enabled: bool,
    pub auth_graph_max_bytes: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            auth_graph_enabled: true,
            auth_graph_max_bytes: tinycloud_core::DEFAULT_AUTH_GRAPH_MAX_BYTES,
        }
    }
}

impl CacheConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.auth_graph_enabled && self.auth_graph_max_bytes == 0 {
            return Err("cache.auth_graph_max_bytes must be > 0");
        }
        Ok(())
    }
}

/// Capability-database connection tuning. Env-overridable through the same
/// Figment mechanism as the other sections; the canonical env form is
/// `TINYCLOUD_DATABASE__MAX_CONNECTIONS` (the double-underscore provider is the
/// one that preserves the underscore inside the leaf key).
#[derive(Serialize, Deserialize, Clone, Hash, PartialEq, Eq)]
pub struct DatabaseConfig {
    /// Optional PostgreSQL read-replica URL (`TINYCLOUD_DATABASE__READ_URL`)
    /// used strictly for non-authoritative background discovery and read-only
    /// admin stats. When unset, those callers reuse the primary pool. Redacted
    /// in `Debug` output and never serialized.
    #[serde(default, skip_serializing)]
    pub read_url: Option<String>,
    /// Maximum connections in the PostgreSQL read-replica pool (default `2`).
    #[serde(default = "default_database_read_max_connections")]
    pub read_max_connections: u32,
    /// Maximum connections in the PostgreSQL capability-database pool. The
    /// SQLite path uses its own fixed pool and ignores this value.
    #[serde(default = "default_database_max_connections")]
    pub max_connections: u32,
    /// Stop SQL and DuckDB invocations during the TC-780 identity cutover.
    /// Canonical environment form: TINYCLOUD_DATABASE__WRITE_FENCE=true.
    #[serde(default)]
    pub write_fence: bool,
    /// Close a pooled connection that has sat idle this long, so it is
    /// recycled before a NAT, load balancer or proxy idle cutoff drops it
    /// silently (TC-1054). 210 s sits strictly below the common 4-minute
    /// middlebox cutoff, AWS NAT Gateway's 350 s and PlanetScale PSBouncer's
    /// 600 s `server_idle_timeout`. sqlx's reaper enforces it every
    /// `min(idle_timeout, max_lifetime)`; the TC-951 acquire hook pings any
    /// connection idle 60 s or more before reuse, and keepalive probes every
    /// 15 s keep middlebox state alive meanwhile. PostgreSQL and MySQL only.
    #[serde(default = "default_database_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Close a pooled connection this long after it was opened (TC-1054);
    /// PlanetScale asks for at most 24 h, and PSBouncer's `server_lifetime`
    /// is 3600 s. PostgreSQL and MySQL only.
    #[serde(default = "default_database_max_lifetime_secs")]
    pub max_lifetime_secs: u64,
    /// How PostgreSQL's `statement_timeout` is applied (TC-1054): `session`
    /// (once per connection, the default), `local` (per explicit
    /// transaction; one more round trip each, autocommit statements
    /// uncovered) or `off`. See `StatementTimeoutMode`.
    #[serde(default)]
    pub statement_timeout_mode: StatementTimeoutMode,
    /// PostgreSQL `statement_timeout` for every statement, in milliseconds.
    /// Zero disables it.
    #[serde(default = "default_database_statement_timeout_ms")]
    pub statement_timeout_ms: u64,
    /// Client-side bound on each pooled capability-database statement and
    /// `BEGIN`, in milliseconds. On PostgreSQL the driver also bounds direct
    /// SeaORM transaction statements and `COMMIT` (an uncertain commit is
    /// never replayed). SQLite and MySQL direct transaction statements
    /// bypass the pooled wrapper. Zero disables the client bound.
    #[serde(default = "default_database_client_statement_timeout_ms")]
    pub client_statement_timeout_ms: u64,
    /// Client-side bound on each reserved read-audit pool statement. Zero
    /// disables it.
    #[serde(default = "default_database_read_audit_statement_timeout_ms")]
    pub read_audit_statement_timeout_ms: u64,
    /// PostgreSQL `idle_in_transaction_session_timeout`, in milliseconds, set
    /// once on every pooled connection (TC-2954): the server ends a session
    /// that sits idle inside a transaction this long, so a leaked or stalled
    /// transaction cannot hold its locks and pooled connection indefinitely.
    /// It must exceed the longest legitimate hold, a protected legacy meeting
    /// write's upload (`KV_UPLOAD_TIMEOUT`, 240 s); `validate` refuses less.
    /// Zero disables it. Not set in `statement_timeout_mode = "local"`: a
    /// session `SET` behind a transaction-pooling proxy would land on
    /// whichever server connection served it and reach the proxy's other
    /// clients.
    #[serde(default = "default_database_idle_in_transaction_timeout_ms")]
    pub idle_in_transaction_timeout_ms: u64,
    /// Enable TCP keepalive and `TCP_USER_TIMEOUT` on PostgreSQL connection
    /// sockets, so a connection the network silently drops fails within tens
    /// of seconds instead of the kernel's ~15 min retransmission timeout
    /// (TC-1054). Set by the vendored sqlx-core as each connection connects
    /// (`vendor/sqlx-core/PATCH.md`); the interval, count and user timeout
    /// are Linux only, elsewhere only the idle time applies.
    #[serde(default = "default_true")]
    pub tcp_keepalive: bool,
    /// Seconds a connection is idle before the first keepalive probe.
    #[serde(default = "default_database_tcp_keepalive_idle_secs")]
    pub tcp_keepalive_idle_secs: u64,
    /// Seconds between unanswered keepalive probes.
    #[serde(default = "default_database_tcp_keepalive_interval_secs")]
    pub tcp_keepalive_interval_secs: u64,
    /// Unanswered keepalive probes before the connection is dropped.
    #[serde(default = "default_database_tcp_keepalive_retries")]
    pub tcp_keepalive_retries: u32,
    /// `TCP_USER_TIMEOUT` in milliseconds: how long sent data may go
    /// unacknowledged before the connection is dropped. Zero leaves the
    /// kernel default.
    #[serde(default = "default_database_tcp_user_timeout_ms")]
    pub tcp_user_timeout_ms: u64,
    /// The time budget of one database operation's single retry, in
    /// milliseconds (TC-2610). An operation (`/delegate`, the `/invoke`
    /// authorization step, a KV read, a read-audit batch, the metadata read
    /// that starts a SQL hydration) whose connection is lost is run once more
    /// only when nothing can have committed, and only if the first run leaves
    /// room in this budget for a short backoff and a second run; the second
    /// run is stopped when the budget ends. Statements, `BEGIN` and `COMMIT`
    /// are not retried on their own. It is not a request or per-db lock
    /// deadline: acquisition waits, legitimate transfers and queueing behind
    /// the lock add to it (those are bounded by `invocation.deadline_ms` and
    /// the `storage.sql` wait bounds, TC-1274).
    #[serde(default = "default_database_retry_window_ms")]
    pub retry_window_ms: u64,
    /// How long an authorized read waits for its audit record to commit
    /// before it is answered `503 read_audit_busy` (TC-1317). Its data is
    /// never returned without the record. Kept below `storage.sql`'s lock wait
    /// and the `/invoke` deadline, so the typed answer comes first.
    #[serde(default = "default_database_read_audit_wait_ms")]
    pub read_audit_wait_ms: u64,
    /// PostgreSQL connections reserved for committing read-audit batches
    /// (TC-4512), a separate pool of this size next to the `max_connections`
    /// pool, so a saturated main pool cannot time out audit batches. Every
    /// container then holds `max_connections` + this many. 0 shares the main
    /// pool. PostgreSQL only; SQLite audit batches share the writer lock.
    #[serde(default = "default_database_read_audit_connections")]
    pub read_audit_connections: u32,
    /// Maximum adaptive coalescing window in milliseconds for `Partitioned`
    /// read-audit batches when another flush is already in flight (default
    /// `15`). Flushes immediately (0 ms) when idle.
    #[serde(default = "default_database_read_audit_linger_ms")]
    pub read_audit_linger_ms: u64,
    /// The node-side TLS policy for the PostgreSQL connections (`[database.tls]`,
    /// env `TINYCLOUD_DATABASE__TLS__SSLMODE` and
    /// `TINYCLOUD_DATABASE__TLS__ROOT_CERT_PATH`). Applies to the main and the
    /// read-audit pools. See [`DatabaseTlsConfig`].
    #[serde(default)]
    pub tls: DatabaseTlsConfig,
}

impl std::fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("read_url", &self.read_url.as_ref().map(|_| "<redacted>"))
            .field("read_max_connections", &self.read_max_connections)
            .field("max_connections", &self.max_connections)
            .field("write_fence", &self.write_fence)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("max_lifetime_secs", &self.max_lifetime_secs)
            .field("statement_timeout_mode", &self.statement_timeout_mode)
            .field("statement_timeout_ms", &self.statement_timeout_ms)
            .field(
                "client_statement_timeout_ms",
                &self.client_statement_timeout_ms,
            )
            .field(
                "read_audit_statement_timeout_ms",
                &self.read_audit_statement_timeout_ms,
            )
            .field(
                "idle_in_transaction_timeout_ms",
                &self.idle_in_transaction_timeout_ms,
            )
            .field("tcp_keepalive", &self.tcp_keepalive)
            .field("tcp_keepalive_idle_secs", &self.tcp_keepalive_idle_secs)
            .field(
                "tcp_keepalive_interval_secs",
                &self.tcp_keepalive_interval_secs,
            )
            .field("tcp_keepalive_retries", &self.tcp_keepalive_retries)
            .field("tcp_user_timeout_ms", &self.tcp_user_timeout_ms)
            .field("retry_window_ms", &self.retry_window_ms)
            .field("read_audit_wait_ms", &self.read_audit_wait_ms)
            .field("read_audit_connections", &self.read_audit_connections)
            .field("read_audit_linger_ms", &self.read_audit_linger_ms)
            .field("tls", &self.tls)
            .finish()
    }
}

/// `[database.tls]`: the node-side TLS policy for its PostgreSQL connections.
///
/// `sslmode` is `"disabled"` (the default: no node-side policy, the database
/// URL decides) or `"verify-full"` (the node refuses to start unless a
/// connection that leaves the host verifies the server certificate's chain
/// and host name). No other value is accepted, so a weaker mode such as
/// `require` or `verify-ca` cannot be configured in the belief that it is
/// enforced.
///
/// Under `verify-full`, a URL whose target leaves the host must carry exactly
/// one `sslmode=verify-full`, and the pools also set that mode on the driver.
/// Client certificates (`sslcert`, `sslkey`) are allowed; `sslrootcert` (use
/// `root_cert_path`), `sslpassword`, `sslcrl` and `hostaddr` are refused. A
/// unix socket, `localhost` or loopback address target is exempt from the
/// mode requirement, since it never leaves the host. The target is the one the
/// driver resolves from the URL (sqlx's `PgConnectOptions`).
///
/// `root_cert_path` optionally names a private CA bundle; when set it must be
/// an existing file, and both pools trust it in addition to sqlx's default
/// public root set. Unset, `verify-full` verifies against that default set
/// (TC-363), which is what a managed provider with a publicly chained
/// certificate needs.
///
/// On a node whose database is not PostgreSQL the block is ignored with a
/// startup warning. `share_email.postgres_tls` is a deprecated alias,
/// resolved by [`Config::resolve_database_tls`].
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct DatabaseTlsConfig {
    #[serde(default = "default_database_tls_sslmode")]
    pub sslmode: String,
    #[serde(default)]
    pub root_cert_path: Option<String>,
}

const DATABASE_TLS_DISABLED: &str = "disabled";
const DATABASE_TLS_VERIFY_FULL: &str = "verify-full";

fn default_database_tls_sslmode() -> String {
    DATABASE_TLS_DISABLED.to_owned()
}

impl Default for DatabaseTlsConfig {
    fn default() -> Self {
        Self {
            sslmode: default_database_tls_sslmode(),
            root_cert_path: None,
        }
    }
}

impl From<&ShareEmailPostgresTlsConfig> for DatabaseTlsConfig {
    fn from(legacy: &ShareEmailPostgresTlsConfig) -> Self {
        Self {
            sslmode: legacy.sslmode.clone(),
            root_cert_path: legacy.root_cert_path.clone(),
        }
    }
}

/// URL parameters refused under `verify-full`: a second trust root next to
/// `root_cert_path` (sqlx reads all three spellings), settings the driver does
/// not support, and `hostaddr`, which replaces the host the certificate is
/// checked against.
const DATABASE_TLS_FORBIDDEN_QUERY: [&str; 7] = [
    "sslrootcert",
    "ssl-root-cert",
    "ssl-ca",
    "sslpassword",
    "sslcrl",
    "sslcrldir",
    "hostaddr",
];

impl DatabaseTlsConfig {
    /// Whether the node enforces `verify-full`.
    pub fn enforces_verify_full(&self) -> bool {
        self.sslmode == DATABASE_TLS_VERIFY_FULL
    }

    /// Validate the policy against the node's PostgreSQL URL. Called before
    /// any connection is opened.
    pub fn validate_for_postgres(&self, database: &str) -> Result<(), &'static str> {
        use tinycloud_core::sea_orm::sqlx::postgres::{PgConnectOptions, PgSslMode};

        if self.sslmode != DATABASE_TLS_DISABLED && self.sslmode != DATABASE_TLS_VERIFY_FULL {
            return Err("database.tls.sslmode must be \"disabled\" or \"verify-full\"");
        }
        if let Some(root_cert) = self.root_cert_path.as_deref() {
            if root_cert.trim().is_empty()
                || !fs::metadata(root_cert)
                    .map(|metadata| metadata.is_file())
                    .unwrap_or(false)
            {
                return Err("database.tls.root_cert_path must name an existing file");
            }
        }
        if !self.enforces_verify_full() {
            return Ok(());
        }
        // The keys as the driver reads them (percent-decoded), checked before
        // the driver parses the URL.
        let url: sqlx_core::Url = database
            .parse()
            .map_err(|_| "database URL is not a valid PostgreSQL URL")?;
        let mut sslmode_count = 0usize;
        for (key, _) in url.query_pairs() {
            if DATABASE_TLS_FORBIDDEN_QUERY.contains(&key.as_ref()) {
                return Err("database.tls.sslmode = \"verify-full\" refuses sslrootcert, ssl-root-cert, ssl-ca, sslpassword, sslcrl, sslcrldir and hostaddr in the database URL; set database.tls.root_cert_path for a private CA");
            }
            if key == "sslmode" || key == "ssl-mode" {
                sslmode_count += 1;
            }
        }
        let options: PgConnectOptions = database
            .parse()
            .map_err(|_| "database URL is not a valid PostgreSQL URL")?;
        if is_local_postgres_target(&options) {
            return Ok(());
        }
        if sslmode_count != 1 || !matches!(options.get_ssl_mode(), PgSslMode::VerifyFull) {
            return Err("database.tls.sslmode = \"verify-full\" requires the database URL to carry exactly one sslmode=verify-full");
        }
        Ok(())
    }

    /// Apply the policy to the driver options a pool connects with: under
    /// `verify-full`, a connection that leaves the host is set to
    /// `verify-full` explicitly, whatever the URL parsed to.
    pub fn apply_to_postgres(
        &self,
        options: tinycloud_core::sea_orm::sqlx::postgres::PgConnectOptions,
    ) -> tinycloud_core::sea_orm::sqlx::postgres::PgConnectOptions {
        if self.enforces_verify_full() && !is_local_postgres_target(&options) {
            options.ssl_mode(tinycloud_core::sea_orm::sqlx::postgres::PgSslMode::VerifyFull)
        } else {
            options
        }
    }
}

/// Whether the driver connects without leaving the host: a unix socket (the
/// options' socket, or a host that is a path, as the driver treats it), the
/// name `localhost`, or a loopback address.
fn is_local_postgres_target(
    options: &tinycloud_core::sea_orm::sqlx::postgres::PgConnectOptions,
) -> bool {
    let host = options.get_host();
    if options.get_socket().is_some() || host.starts_with('/') {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.to_canonical().is_loopback())
}

fn default_database_max_connections() -> u32 {
    100
}

fn default_database_idle_timeout_secs() -> u64 {
    210
}

fn default_true() -> bool {
    true
}

fn default_database_max_lifetime_secs() -> u64 {
    1800
}

fn default_database_statement_timeout_ms() -> u64 {
    30_000
}

fn default_database_client_statement_timeout_ms() -> u64 {
    20_000
}

fn default_database_read_audit_statement_timeout_ms() -> u64 {
    4_000
}

fn default_database_idle_in_transaction_timeout_ms() -> u64 {
    300_000
}

/// PostgreSQL's largest millisecond timeout setting (`INT_MAX`).
const POSTGRES_MAX_TIMEOUT_MS: u64 = i32::MAX as u64;

fn default_database_tcp_keepalive_idle_secs() -> u64 {
    15
}

fn default_database_tcp_keepalive_interval_secs() -> u64 {
    5
}

fn default_database_tcp_keepalive_retries() -> u32 {
    3
}

fn default_database_tcp_user_timeout_ms() -> u64 {
    30_000
}

fn default_database_retry_window_ms() -> u64 {
    10_000
}

fn default_database_read_audit_wait_ms() -> u64 {
    tinycloud_core::DEFAULT_READ_AUDIT_WAIT.as_millis() as u64
}

fn default_database_read_max_connections() -> u32 {
    2
}

fn default_database_read_audit_connections() -> u32 {
    4
}

fn default_database_read_audit_linger_ms() -> u64 {
    tinycloud_core::DEFAULT_READ_AUDIT_LINGER.as_millis() as u64
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            read_url: None,
            read_max_connections: default_database_read_max_connections(),
            max_connections: default_database_max_connections(),
            write_fence: false,
            idle_timeout_secs: default_database_idle_timeout_secs(),
            max_lifetime_secs: default_database_max_lifetime_secs(),
            statement_timeout_mode: StatementTimeoutMode::default(),
            statement_timeout_ms: default_database_statement_timeout_ms(),
            client_statement_timeout_ms: default_database_client_statement_timeout_ms(),
            read_audit_statement_timeout_ms: default_database_read_audit_statement_timeout_ms(),
            idle_in_transaction_timeout_ms: default_database_idle_in_transaction_timeout_ms(),
            tcp_keepalive: true,
            tcp_keepalive_idle_secs: default_database_tcp_keepalive_idle_secs(),
            tcp_keepalive_interval_secs: default_database_tcp_keepalive_interval_secs(),
            tcp_keepalive_retries: default_database_tcp_keepalive_retries(),
            tcp_user_timeout_ms: default_database_tcp_user_timeout_ms(),
            retry_window_ms: default_database_retry_window_ms(),
            read_audit_wait_ms: default_database_read_audit_wait_ms(),
            read_audit_connections: default_database_read_audit_connections(),
            read_audit_linger_ms: default_database_read_audit_linger_ms(),
            tls: DatabaseTlsConfig::default(),
        }
    }
}

impl DatabaseConfig {
    /// Reject settings that would make the node unusable (TC-1317): a zero
    /// read-audit wait would answer every authorized read `read_audit_busy`,
    /// an idle-in-transaction timeout within the legacy upload hold would
    /// fail legitimate writes (TC-2954), and a timeout above PostgreSQL's
    /// largest (`INT_MAX` ms) would fail every connection after startup.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.read_audit_wait_ms == 0 {
            return Err("database.read_audit_wait_ms must be greater than zero");
        }
        if self.read_max_connections == 0 || self.read_max_connections > 64 {
            return Err("database.read_max_connections must be between 1 and 64");
        }
        if self.read_audit_connections > 16 {
            return Err("database.read_audit_connections must be at most 16");
        }
        if self.read_audit_linger_ms > 500 {
            return Err("database.read_audit_linger_ms must be at most 500");
        }
        if self.client_statement_timeout_ms != 0
            && self.statement_timeout_mode != StatementTimeoutMode::Off
            && self.statement_timeout_ms != 0
            && self.client_statement_timeout_ms >= self.statement_timeout_ms
        {
            return Err("database.client_statement_timeout_ms must be below database.statement_timeout_ms when both are enabled");
        }
        if self.read_audit_statement_timeout_ms != 0
            && self.statement_timeout_mode != StatementTimeoutMode::Off
            && self.statement_timeout_ms != 0
            && self.read_audit_statement_timeout_ms >= self.statement_timeout_ms
        {
            return Err("database.read_audit_statement_timeout_ms must be below database.statement_timeout_ms when both are enabled");
        }
        if self.read_audit_statement_timeout_ms != 0
            && self.read_audit_statement_timeout_ms >= self.read_audit_wait_ms
        {
            return Err("database.read_audit_statement_timeout_ms must be below database.read_audit_wait_ms");
        }
        if self.idle_in_transaction_timeout_ms != 0
            && u128::from(self.idle_in_transaction_timeout_ms)
                <= tinycloud_core::db::KV_UPLOAD_TIMEOUT.as_millis()
        {
            return Err(
                "database.idle_in_transaction_timeout_ms must be 0 (off) or exceed the 240 s legacy upload hold",
            );
        }
        for (value, error) in [
            (
                self.idle_in_transaction_timeout_ms,
                "database.idle_in_transaction_timeout_ms must be at most 2147483647",
            ),
            (
                self.statement_timeout_ms,
                "database.statement_timeout_ms must be at most 2147483647",
            ),
        ] {
            if value > POSTGRES_MAX_TIMEOUT_MS {
                return Err(error);
            }
        }
        Ok(())
    }

    /// The statement that sets the pool's idle-in-transaction timeout on a new
    /// connection, or `None` when it is off or the statement timeout mode is
    /// `local` (a transaction-pooling proxy).
    pub fn idle_in_transaction_statement(&self) -> Option<String> {
        (self.idle_in_transaction_timeout_ms > 0
            && self.statement_timeout_mode != StatementTimeoutMode::Local)
            .then(|| {
                format!(
                    "SET idle_in_transaction_session_timeout = {}",
                    self.idle_in_transaction_timeout_ms
                )
            })
    }

    /// The pool's PostgreSQL `statement_timeout` policy.
    pub fn statement_timeouts(&self) -> StatementTimeouts {
        StatementTimeouts {
            mode: self.statement_timeout_mode,
            base: Duration::from_millis(self.statement_timeout_ms),
        }
    }

    /// The keepalive settings for PostgreSQL sockets, or `None` when off.
    /// Out-of-range values (Linux caps `TCP_KEEPCNT` at 127 and
    /// `TCP_KEEPIDLE` and `TCP_KEEPINTVL` at 32767 s) make every connect
    /// fail, so the node does not start.
    pub fn tcp_keepalive(&self) -> Option<sqlx_core::net::tcp_keepalive::TcpKeepalive> {
        self.tcp_keepalive
            .then(|| sqlx_core::net::tcp_keepalive::TcpKeepalive {
                idle: Duration::from_secs(self.tcp_keepalive_idle_secs.max(1)),
                interval: Duration::from_secs(self.tcp_keepalive_interval_secs.max(1)),
                retries: self.tcp_keepalive_retries.max(1),
                user_timeout: (self.tcp_user_timeout_ms > 0)
                    .then(|| Duration::from_millis(self.tcp_user_timeout_ms)),
            })
    }
}

/// Admission bounds for `/invoke` (TC-341). Env-overridable through the same
/// Figment mechanism as the other sections; the canonical env form is
/// `TINYCLOUD_INVOCATION__MAX_LIFETIME_SECS` (the double-underscore provider is
/// the one that preserves the underscore inside the leaf key).
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct InvocationConfig {
    /// Maximum accepted lifetime, in seconds, of an invocation's signed
    /// expiration relative to now. Invocations claiming `exp > now +
    /// max_lifetime_secs` are rejected before the durable replay-cache write,
    /// and a persisted replay row can never outlive `now + max_lifetime_secs +
    /// clock skew` regardless of the claimed expiration. This bounds the
    /// durable `invocation_replay` table against an unverified sender pinning
    /// rows arbitrarily far into the future.
    #[serde(default = "default_invocation_max_lifetime_secs")]
    pub max_lifetime_secs: u64,
    /// `/invoke` deadline in milliseconds (TC-1274); zero turns it off. A
    /// request that has not begun a write by then is stopped and answered
    /// `503 request_timeout`; one that has completes and reports its outcome.
    /// The default sits below the ingress's 60 s, so the node answers first.
    #[serde(default = "default_invocation_deadline_ms")]
    pub deadline_ms: u64,
}

fn default_invocation_max_lifetime_secs() -> u64 {
    300
}

fn default_invocation_deadline_ms() -> u64 {
    55_000
}

impl InvocationConfig {
    pub fn deadline(&self) -> Option<Duration> {
        (self.deadline_ms > 0).then(|| Duration::from_millis(self.deadline_ms))
    }
}

impl Default for InvocationConfig {
    fn default() -> Self {
        Self {
            max_lifetime_secs: default_invocation_max_lifetime_secs(),
            deadline_ms: default_invocation_deadline_ms(),
        }
    }
}

/// Multi-node-safe adaptive zero-idle batched Postgres read-only replay
/// settings (`[invocation_replay]`).
#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct InvocationReplayConfig {
    /// Maximum coalescing window (ms) while another flush is in flight
    /// (default `5`; max `50`). When idle, flushes run immediately (0 ms).
    #[serde(default = "default_read_replay_batch_linger_ms")]
    pub read_batch_linger_ms: u64,
    /// Maximum rows coalesced into one stabilized `UNNEST` INSERT
    /// (default `64`; valid range `1..=512`).
    #[serde(default = "default_read_replay_max_batch_size")]
    pub read_batch_max_size: usize,
    /// Maximum approximate bytes coalesced into one replay batch (default `65536`).
    #[serde(default = "default_read_replay_max_batch_bytes")]
    pub read_batch_max_bytes: usize,
}

fn default_read_replay_batch_linger_ms() -> u64 {
    crate::invocation_replay::DEFAULT_READ_REPLAY_BATCH_LINGER_MS
}

fn default_read_replay_max_batch_size() -> usize {
    crate::invocation_replay::DEFAULT_READ_REPLAY_MAX_BATCH_SIZE
}

fn default_read_replay_max_batch_bytes() -> usize {
    crate::invocation_replay::DEFAULT_READ_REPLAY_MAX_BATCH_BYTES
}

impl Default for InvocationReplayConfig {
    fn default() -> Self {
        Self {
            read_batch_linger_ms: default_read_replay_batch_linger_ms(),
            read_batch_max_size: default_read_replay_max_batch_size(),
            read_batch_max_bytes: default_read_replay_max_batch_bytes(),
        }
    }
}

impl InvocationReplayConfig {
    pub fn batch_config(&self) -> crate::invocation_replay::ReadReplayBatchConfig {
        crate::invocation_replay::ReadReplayBatchConfig {
            linger: std::time::Duration::from_millis(self.read_batch_linger_ms),
            max_batch_size: self.read_batch_max_size,
            max_batch_bytes: self.read_batch_max_bytes,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.read_batch_linger_ms > 50 {
            return Err("invocation_replay.read_batch_linger_ms must be at most 50".into());
        }
        if self.read_batch_max_size == 0 || self.read_batch_max_size > 512 {
            return Err("invocation_replay.read_batch_max_size must be between 1 and 512".into());
        }
        if self.read_batch_max_bytes < 64 {
            return Err("invocation_replay.read_batch_max_bytes must be at least 64".into());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
pub struct Prometheus {
    pub port: u16,
}

impl Default for Tracing {
    fn default() -> Tracing {
        Tracing {
            enabled: false,
            traceheader: "TinyCloud-Trace-Id".to_string(),
        }
    }
}

impl Default for BlockStorage {
    fn default() -> BlockStorage {
        BlockStorage::Local(FileSystemConfig::default())
    }
}

impl Default for Relay {
    fn default() -> Self {
        Self {
            address: "127.0.0.1".into(),
            port: 8081,
        }
    }
}

impl Default for Prometheus {
    fn default() -> Self {
        Self { port: 8001 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    /// TC-1445: on macOS space content goes under `Storage.noindex`, which
    /// Spotlight skips; elsewhere it stays directly under `datadir`.
    #[test]
    fn content_dir_is_a_noindex_folder_only_on_macos() {
        let datadir = Path::new("/srv/node");
        assert_eq!(
            content_dir_for(datadir, true),
            Path::new("/srv/node/Storage.noindex")
        );
        assert_eq!(content_dir_for(datadir, false), datadir);
        assert!(MACOS_CONTENT_DIR.ends_with(".noindex"));
    }

    /// TC-1445: every derived storage path sits under the content folder,
    /// while `datadir` itself (which keys the node identity) is unchanged.
    #[test]
    fn resolve_puts_every_derived_path_under_the_content_dir() {
        let mut storage = Storage {
            datadir: PathBuf::from("/srv/node"),
            ..Storage::default()
        };
        storage.resolve();
        let content = storage.content_dir();
        assert_eq!(storage.datadir, Path::new("/srv/node"));
        assert_eq!(
            storage.database(),
            format!("sqlite:{}", content.join("caps.db").display())
        );
        assert_eq!(
            storage.sql.path.as_deref(),
            Some(content.join("sql").to_string_lossy().as_ref())
        );
        assert_eq!(
            storage.duckdb.path.as_deref(),
            Some(content.join("duckdb").to_string_lossy().as_ref())
        );
        let BlockConfig::B(ref fs) = storage.blocks else {
            panic!("default block storage is local");
        };
        assert_eq!(fs.path(), content.join("blocks"));
        assert_eq!(
            storage.purge_ledger,
            Some(PurgeLedgerConfig::Local {
                path: content.join("purge-ledger"),
            })
        );
    }

    /// TC-4519: the wait for a cold load is the `hydration_wait_timeout_ms`
    /// key (env `TINYCLOUD_STORAGE__SQL__HYDRATION_WAIT_TIMEOUT_MS`), 30 s
    /// when unset; the other bounds do not move with it.
    #[test]
    fn the_hydration_wait_follows_its_config_key() {
        let unset = SqlStorageConfig::default().wait_bounds();
        assert_eq!(unset.hydration_wait, Duration::from_secs(30));

        let set: SqlStorageConfig =
            serde_json::from_str(r#"{"hydration_wait_timeout_ms": 45000}"#).unwrap();
        let bounds = set.wait_bounds();
        assert_eq!(bounds.hydration_wait, Duration::from_secs(45));
        assert_eq!(bounds.lock_wait, unset.lock_wait);
        assert_eq!(bounds.artifact_transfer, unset.artifact_transfer);
        assert_eq!(bounds.hydration_max, unset.hydration_max);
    }

    #[cfg(feature = "duckdb")]
    #[test]
    fn duckdb_disk_bounds_default_on_only_with_chunked_storage() {
        let budget = std::sync::Arc::new(tinycloud_core::sql::durability::DiskBudget::default());
        let unset = DuckDbStorageConfig::default();
        let on = unset.disk_policy(true, budget.clone());
        assert_eq!(
            (on.min_free_bytes, on.max_temp_directory_bytes),
            (2 << 30, 1 << 30)
        );
        let off = unset.disk_policy(false, budget.clone());
        assert_eq!((off.min_free_bytes, off.max_temp_directory_bytes), (0, 0));
        let set = DuckDbStorageConfig {
            min_free_bytes: Some(ByteUnit::Byte(0)),
            max_temp_directory_size: Some(ByteUnit::Mebibyte(256)),
            ..Default::default()
        };
        let explicit = set.disk_policy(true, budget.clone());
        assert_eq!(
            (explicit.min_free_bytes, explicit.max_temp_directory_bytes),
            (0, 256 << 20)
        );
        assert!(std::sync::Arc::ptr_eq(&explicit.budget, &budget));
    }

    /// With chunked artifacts on, the DuckDB floor must hold one artifact
    /// ceiling; 0 (off) is refused too. With chunked artifacts off nothing is
    /// required.
    #[cfg(feature = "duckdb")]
    #[test]
    fn chunked_artifacts_require_a_duckdb_floor_of_one_artifact_ceiling() {
        const GIB: u64 = 1 << 30;
        let chunked = |ceiling: u64, floor: Option<u64>| {
            let mut config = Config::default();
            config.storage.database = Some("postgres://test@localhost/test".into());
            config.storage.sql.chunked_artifacts = true;
            config.storage.sql.chunked_artifact_max_bytes = ByteUnit::Byte(ceiling);
            config.storage.sql.chunked_account_max_bytes = ByteUnit::Byte(ceiling * 4);
            config.storage.duckdb.min_free_bytes = floor.map(ByteUnit::Byte);
            config
        };
        let mut flag_off = Config::default();
        flag_off.storage.duckdb.min_free_bytes = Some(ByteUnit::Byte(1));
        for (label, config, accepted) in [
            (
                "default floor (2 GiB), ceiling 2 GiB",
                chunked(2 * GIB, None),
                true,
            ),
            (
                "default floor (2 GiB), ceiling 2 GiB + 1",
                chunked(2 * GIB + 1, None),
                false,
            ),
            (
                "floor 4 GiB, ceiling 3 GiB",
                chunked(3 * GIB, Some(4 * GIB)),
                true,
            ),
            (
                "floor 1 GiB, ceiling 3 GiB",
                chunked(3 * GIB, Some(GIB)),
                false,
            ),
            ("floor 0 (off), ceiling 1 GiB", chunked(GIB, Some(0)), false),
            ("flag off, floor 1 byte", flag_off, true),
        ] {
            assert_eq!(
                crate::resolve_runtime_config(&config).is_ok(),
                accepted,
                "{label}"
            );
        }
    }

    #[test]
    fn column_encryption_strict_defaults_off_and_accepts_opt_in() {
        assert!(!Config::default().column_encryption.strict);
        assert!(
            !serde_json::from_str::<ColumnEncryptionConfig>("{}")
                .unwrap()
                .strict
        );
        assert!(
            serde_json::from_str::<ColumnEncryptionConfig>(r#"{"strict":true}"#)
                .unwrap()
                .strict
        );
    }

    #[test]
    fn storage_keyrings_separate_purposes_and_apply_strict_mode() {
        use tinycloud_core::encryption::RowBinding;

        let root = tinycloud_core::keys::StaticSecret::new(vec![7; 32]).unwrap();
        let binding = RowBinding::new("hook_subscription", "encrypted_secret", &[b"hook"]);
        let config = Config::default();
        let (columns, webhooks) = crate::storage_keyrings(&root, &config.column_encryption);
        let sealed = columns.encrypt(b"stored bytes", binding);
        assert!(webhooks.decrypt_recorded(&sealed, binding, 2).is_err());
        let legacy_seed = tinycloud_core::ColumnEncryption::for_purpose(
            root.derive_key(b"tinycloud/hooks/webhook-secrets"),
            root.derive_key(b"tinycloud/hooks/webhook-secrets"),
            tinycloud_core::encryption::EncryptionPurpose::Columns,
        );
        assert!(legacy_seed.decrypt_recorded(&sealed, binding, 2).is_err());
        let sealed = webhooks.encrypt(b"stored bytes", binding);
        assert!(columns.decrypt_recorded(&sealed, binding, 2).is_err());
        let legacy = tinycloud_core::ColumnEncryption::new(
            root.derive_key(b"tinycloud/hooks/webhook-secrets"),
        )
        .encrypt_legacy(b"legacy bytes");
        for ring in [&columns, &webhooks] {
            assert_eq!(
                ring.decrypt_recorded(&legacy, binding, 0).unwrap(),
                b"legacy bytes"
            );
            assert_eq!(
                ring.decrypt_recorded(b"plaintext", binding, 0).unwrap(),
                b"plaintext"
            );
        }
        let (columns, webhooks) =
            crate::storage_keyrings(&root, &ColumnEncryptionConfig { strict: true });
        for ring in [&columns, &webhooks] {
            assert!(ring.decrypt_recorded(b"plaintext", binding, 0).is_err());
            assert_eq!(
                ring.decrypt_recorded(&legacy, binding, 0).unwrap(),
                b"legacy bytes"
            );
        }
    }

    /// TC-1581: `[global.storage.sql] ddl_requires_schema` defaults to
    /// `enforce` and accepts only `off`, `log` and `enforce`.
    #[test]
    fn tc1581_ddl_requires_schema_defaults_to_enforce_and_parses_its_values() {
        assert_eq!(
            SqlStorageConfig::default().ddl_requires_schema,
            DdlPolicy::Enforce
        );
        assert_eq!(
            serde_json::from_str::<SqlStorageConfig>("{}")
                .unwrap()
                .ddl_requires_schema,
            DdlPolicy::Enforce
        );
        for (value, expected) in [
            ("off", DdlPolicy::Off),
            ("log", DdlPolicy::Log),
            ("enforce", DdlPolicy::Enforce),
        ] {
            let config: SqlStorageConfig =
                serde_json::from_str(&format!(r#"{{"ddl_requires_schema":"{value}"}}"#)).unwrap();
            assert_eq!(config.ddl_requires_schema, expected, "{value}");
        }
        for invalid in ["warn", "true", "Enforce", ""] {
            assert!(
                serde_json::from_str::<SqlStorageConfig>(&format!(
                    r#"{{"ddl_requires_schema":"{invalid}"}}"#
                ))
                .is_err(),
                "{invalid:?} must be rejected"
            );
        }
    }

    #[test]
    fn tc1132_startup_validates_retry_budget_bounds() {
        for attempts in [0, 1, 10] {
            let mut config = Config::default();
            config.hooks.webhook_max_attempts = attempts;
            assert!(crate::resolve_runtime_config(&config).is_ok());
        }
        for attempts in [11, usize::MAX] {
            let mut config = Config::default();
            config.hooks.webhook_max_attempts = attempts;
            assert!(crate::resolve_runtime_config(&config).is_err());
        }
    }

    /// TC-1317: a zero read-audit wait would answer every read busy, so the
    /// node refuses to start with it.
    #[test]
    fn tc1317_startup_rejects_a_zero_read_audit_wait() {
        for (wait_ms, ok) in [(0, false), (1, false), (20_000, true)] {
            let mut config = Config::default();
            config.database.read_audit_wait_ms = wait_ms;
            assert_eq!(
                crate::resolve_runtime_config(&config).is_ok(),
                ok,
                "{wait_ms}"
            );
        }
    }

    #[test]
    fn client_statement_bounds_default_parse_and_validate() {
        let defaults = DatabaseConfig::default();
        assert_eq!(defaults.read_audit_connections, 4);
        let parsed: DatabaseConfig = serde_json::from_str(
            r#"{"client_statement_timeout_ms":0,"read_audit_statement_timeout_ms":0,"read_audit_connections":0}"#,
        )
        .unwrap();
        assert!(parsed.validate().is_ok());
        for (client_ms, audit_ms, wait_ms) in [
            (30_000, defaults.read_audit_statement_timeout_ms, 20_000),
            (defaults.client_statement_timeout_ms, 30_000, 20_000),
            (defaults.client_statement_timeout_ms, 20_000, 20_000),
        ] {
            let mut config = defaults.clone();
            config.client_statement_timeout_ms = client_ms;
            config.read_audit_statement_timeout_ms = audit_ms;
            config.read_audit_wait_ms = wait_ms;
            assert!(config.validate().is_err());
        }
        let mut config = Config::default();
        config.invocation.deadline_ms = defaults.client_statement_timeout_ms;
        assert!(crate::resolve_runtime_config(&config)
            .unwrap_err()
            .to_string()
            .contains("database.client_statement_timeout_ms must be below invocation.deadline_ms"));
        config.database.client_statement_timeout_ms = 0;
        config.invocation.deadline_ms = defaults.read_audit_statement_timeout_ms;
        assert!(crate::resolve_runtime_config(&config)
            .unwrap_err()
            .to_string()
            .contains(
                "database.read_audit_statement_timeout_ms must be below invocation.deadline_ms"
            ));
        config.invocation.deadline_ms = 0;
        assert!(crate::resolve_runtime_config(&config).is_ok());
    }

    /// TC-3443: a zero session-retire TTL refuses to start.
    #[test]
    fn tc3443_startup_rejects_a_zero_session_retire_ttl() {
        for (ttl_secs, ok) in [(0, false), (1, true), (2_592_000, true)] {
            let mut config = Config::default();
            config.session_retire.ttl_secs = ttl_secs;
            let resolved = crate::resolve_runtime_config(&config);
            assert_eq!(resolved.is_ok(), ok, "{ttl_secs}");
            if !ok {
                assert!(resolved
                    .unwrap_err()
                    .to_string()
                    .contains("session_retire.ttl_secs must be greater than 0"));
            }
        }
    }

    /// TC-2954: the idle-in-transaction timeout is on by default (300 s) and,
    /// when on, must outlast the 240 s a protected legacy write holds its
    /// transaction.
    #[test]
    fn tc2954_startup_rejects_an_idle_in_transaction_timeout_within_the_upload_hold() {
        assert_eq!(
            Config::default().database.idle_in_transaction_timeout_ms,
            300_000
        );
        for (timeout_ms, ok) in [
            (0, true),
            (1, false),
            (240_000, false),
            (240_001, true),
            (2_147_483_647, true),
            (2_147_483_648, false),
        ] {
            let mut config = Config::default();
            config.database.idle_in_transaction_timeout_ms = timeout_ms;
            assert_eq!(
                crate::resolve_runtime_config(&config).is_ok(),
                ok,
                "{timeout_ms}"
            );
        }
    }

    /// TC-2961: a read limit below the write limit would make databases
    /// between the two writable and then unloadable, so the node refuses to
    /// start with it. 0 turns the read limit off.
    #[test]
    fn startup_refuses_an_artifact_read_limit_below_the_write_limit() {
        let mib = |n: u64| ByteUnit::Byte(n * 1024 * 1024);
        for (write, read, ok) in [
            (mib(64), mib(64), true),
            (mib(64), mib(128), true),
            (mib(64), ByteUnit::Byte(0), true),
            (ByteUnit::Byte(0), ByteUnit::Byte(0), true),
            (mib(64), ByteUnit::Byte(64 * 1024 * 1024 - 1), false),
            (ByteUnit::Byte(0), mib(64), false),
        ] {
            let mut config = Config::default();
            config.storage.sql.max_artifact_write_bytes = write;
            config.storage.sql.max_artifact_read_bytes = read;
            assert_eq!(
                crate::resolve_runtime_config(&config).is_ok(),
                ok,
                "write {write:?} read {read:?}"
            );
        }
    }

    /// Chunked artifacts on a non-PostgreSQL database are switched off with a
    /// warning; the node still starts and stores SQL artifacts whole.
    #[test]
    fn chunked_artifacts_on_non_postgres_are_ignored_not_refused() {
        for database in [None, Some("mysql://test@localhost/test")] {
            let mut config = Config::default();
            config.storage.database = database.map(str::to_string);
            config.storage.sql.chunked_artifacts = true;
            let resolved = crate::resolve_runtime_config(&config)
                .unwrap_or_else(|e| panic!("{database:?}: {e:#}"));
            assert!(!resolved.storage.sql.chunked_artifacts, "{database:?}");
        }
        let mut postgres = Config::default();
        postgres.storage.database = Some("postgres://test@localhost/test".into());
        postgres.storage.sql.chunked_artifacts = true;
        postgres.storage.sql.chunked_artifact_max_bytes = ByteUnit::Byte(320 << 20);
        postgres.storage.sql.chunked_account_max_bytes = ByteUnit::Byte(4 << 30);
        assert!(
            crate::resolve_runtime_config(&postgres)
                .unwrap()
                .storage
                .sql
                .chunked_artifacts
        );
    }

    /// TC-887: the re-seal pace is 4 MiB/s by default, 0 turns the job off,
    /// and a pace below 256 KiB/s is refused at startup.
    #[test]
    fn part_reseal_pace_defaults_and_floor() {
        assert_eq!(
            Config::default()
                .storage
                .sql
                .part_reseal_bytes_per_second
                .as_u64(),
            4 * 1024 * 1024
        );
        let parsed: SqlStorageConfig =
            toml::from_str(r#"part_reseal_bytes_per_second = "1 MiB""#).unwrap();
        assert_eq!(parsed.part_reseal_bytes_per_second.as_u64(), 1024 * 1024);
        for (pace, ok) in [
            (0, true),
            (MIN_PART_RESEAL_BYTES_PER_SECOND, true),
            (MIN_PART_RESEAL_BYTES_PER_SECOND - 1, false),
            (1, false),
        ] {
            let mut config = Config::default();
            config.storage.sql.part_reseal_bytes_per_second = ByteUnit::Byte(pace);
            assert_eq!(
                crate::resolve_runtime_config(&config).is_ok(),
                ok,
                "pace {pace}"
            );
        }
    }

    #[test]
    fn chunked_artifact_limits_parse_byte_units_and_raw_integers() {
        let from_units: SqlStorageConfig = toml::from_str(
            r#"
            chunked_artifacts = true
            chunked_artifact_max_bytes = "320 MiB"
            chunked_account_max_bytes = "4 GiB"
            "#,
        )
        .unwrap();
        assert!(from_units.chunked_artifacts);
        assert_eq!(
            from_units.chunked_artifact_max_bytes.as_u64(),
            320 * 1024 * 1024
        );
        assert_eq!(
            from_units.chunked_account_max_bytes.as_u64(),
            4 * 1024 * 1024 * 1024
        );

        let from_raw: SqlStorageConfig = toml::from_str(
            r#"
            chunked_artifacts = true
            chunked_artifact_max_bytes = 335544320
            chunked_account_max_bytes = 4294967296
            "#,
        )
        .unwrap();
        assert_eq!(from_raw.chunked_artifact_max_bytes.as_u64(), 335_544_320);
        assert_eq!(from_raw.chunked_account_max_bytes.as_u64(), 4_294_967_296);
    }

    /// TC-2954: a statement timeout above PostgreSQL's largest is refused at
    /// startup instead of failing every connection after the old node has
    /// stopped.
    #[test]
    fn startup_rejects_a_statement_timeout_postgres_cannot_hold() {
        for (base, ok) in [(2_147_483_647, true), (2_147_483_648, false)] {
            let mut config = Config::default();
            config.database.statement_timeout_ms = base;
            assert_eq!(crate::resolve_runtime_config(&config).is_ok(), ok, "{base}");
        }
    }

    /// TC-2954: behind a transaction-pooling proxy (`local` mode) the
    /// session-level idle-in-transaction timeout is not set.
    #[test]
    fn the_idle_in_transaction_timeout_is_not_set_in_local_mode() {
        let mut database = Config::default().database;
        assert!(database.idle_in_transaction_statement().is_some());
        database.statement_timeout_mode = StatementTimeoutMode::Local;
        assert_eq!(database.idle_in_transaction_statement(), None);
        database.statement_timeout_mode = StatementTimeoutMode::Off;
        assert!(database.idle_in_transaction_statement().is_some());
    }

    /// TC-1491: off by default, 60 s / 8 MiB for every tier, and nothing is
    /// validated while the feature is off.
    #[test]
    fn sql_store_defaults_match_the_contract() {
        let config = SqlStoreConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.upload_interval_secs, 60);
        assert_eq!(config.upload_bytes, ByteUnit::Mebibyte(8));
        assert!(!config.enforce_backlog_cap);
        assert!(config.spaces.is_empty());
        let policy = config.upload_policy();
        assert_eq!(policy, tinycloud_core::sql::store::UploadPolicy::default());
        assert_eq!(config.retention_policy().history_days("free"), None);
        assert_eq!(Config::default().sql_store, config);
    }

    #[test]
    fn encryption_network_named_keys_is_off_by_default() {
        assert!(!Config::default().encryption_network.named_keys_v1);
        let config: EncryptionNetworkConfig = toml::from_str("").unwrap();
        assert!(!config.named_keys_v1);
    }

    #[test]
    fn encryption_network_named_keys_parses_from_toml() {
        let config: EncryptionNetworkConfig = toml::from_str("named_keys_v1 = true").unwrap();
        assert!(config.named_keys_v1);
    }

    #[test]
    fn encryption_network_wrap_v2_is_default_off_and_opt_in() {
        assert!(!Config::default().encryption_network.key_wrap_v2);
        let default: EncryptionNetworkConfig = toml::from_str("").unwrap();
        assert!(!default.key_wrap_v2);
        let enabled: EncryptionNetworkConfig = toml::from_str("key_wrap_v2 = true").unwrap();
        assert!(enabled.key_wrap_v2);
        assert!(enabled.validate().is_ok());
    }

    #[test]
    fn encryption_network_kem_v3_is_default_on_and_the_backfill_opt_in() {
        assert!(Config::default().encryption_network.network_kem_v3);
        assert!(!Config::default().encryption_network.network_kem_backfill);
        let default: EncryptionNetworkConfig = toml::from_str("").unwrap();
        assert!(default.network_kem_v3);
        assert!(!default.network_kem_backfill);
        assert_eq!(default, EncryptionNetworkConfig::default());
        let disabled: EncryptionNetworkConfig = toml::from_str("network_kem_v3 = false").unwrap();
        assert!(!disabled.network_kem_v3);
        let backfill: EncryptionNetworkConfig =
            toml::from_str("network_kem_backfill = true").unwrap();
        assert!(backfill.network_kem_backfill && backfill.network_kem_v3);
        assert!(!backfill.key_wrap_v2);
        assert!(!backfill.key_wrap_require_v2);
        assert!(backfill.validate().is_ok());
    }

    #[test]
    fn encryption_network_require_v2_is_default_off_and_independent() {
        assert!(!Config::default().encryption_network.key_wrap_require_v2);
        let default: EncryptionNetworkConfig = toml::from_str("").unwrap();
        assert!(!default.key_wrap_require_v2);
        let enabled: EncryptionNetworkConfig =
            toml::from_str("key_wrap_require_v2 = true").unwrap();
        assert!(enabled.key_wrap_require_v2);
        assert!(!enabled.key_wrap_v2);
        assert!(enabled.validate().is_ok());
    }

    #[test]
    fn deletion_ledger_path_is_required_while_named_keys_are_on() {
        let off: EncryptionNetworkConfig = toml::from_str("").unwrap();
        assert!(off.validate().is_ok());

        let missing: EncryptionNetworkConfig = toml::from_str("named_keys_v1 = true").unwrap();
        assert!(missing
            .validate()
            .unwrap_err()
            .contains("deletion_ledger_path is required"));

        let present: EncryptionNetworkConfig = toml::from_str(
            "named_keys_v1 = true\ndeletion_ledger_path = \"/var/lib/tinycloud/ledger.jsonl\"",
        )
        .unwrap();
        assert!(present.validate().is_ok());
    }

    #[test]
    fn deletion_ledger_path_must_be_an_absolute_file_path() {
        for bad in ["", "ledger.jsonl", "/var/lib/", "/a/../b"] {
            let config = EncryptionNetworkConfig {
                named_keys_v1: false,
                key_wrap_v2: false,
                key_wrap_require_v2: false,
                deletion_ledger_path: Some(bad.into()),
                ..Default::default()
            };
            assert!(config.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn key_caps_are_unset_by_default_and_refuse_zero() {
        let default: EncryptionNetworkConfig = toml::from_str("").unwrap();
        assert_eq!(default.key_cap_per_network, None);
        assert_eq!(default.key_cap_per_app_prefix, None);
        assert_eq!(default.key_cap_secrets, None);
        let set: EncryptionNetworkConfig = toml::from_str(
            "key_cap_per_network = 5\nkey_cap_per_app_prefix = 2\nkey_cap_secrets = 3",
        )
        .unwrap();
        assert_eq!(set.key_cap_per_network, Some(5));
        assert_eq!(set.key_cap_per_app_prefix, Some(2));
        assert_eq!(set.key_cap_secrets, Some(3));
        assert!(set.validate().is_ok());
        for name in [
            "key_cap_per_network",
            "key_cap_per_app_prefix",
            "key_cap_secrets",
        ] {
            let zero: EncryptionNetworkConfig = toml::from_str(&format!("{name} = 0")).unwrap();
            let err = zero.validate().unwrap_err();
            assert!(err.contains(name) && err.contains("above 0"), "{err}");
        }
    }

    #[test]
    fn threshold_share_dir_is_unset_by_default_and_parses() {
        let default: EncryptionNetworkConfig = toml::from_str("").unwrap();
        assert_eq!(default.threshold_share_dir, None);
        let set: EncryptionNetworkConfig =
            toml::from_str("threshold_share_dir = \"/var/lib/tinycloud/threshold\"").unwrap();
        assert_eq!(
            set.threshold_share_dir,
            Some("/var/lib/tinycloud/threshold".into())
        );
    }

    #[test]
    fn deletion_ledger_backup_config_requires_ledger_path_and_parses_s3() {
        let key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let missing_ledger: EncryptionNetworkConfig = toml::from_str(&format!(
            r#"
[deletion_ledger_backup]
type = "Local"
path = "/tmp/ledger-backup"
encryption_key = "{key}"
"#,
        ))
        .unwrap();
        assert!(missing_ledger.validate().is_err());

        let missing_key: EncryptionNetworkConfig = toml::from_str(
            r#"
named_keys_v1 = true
deletion_ledger_path = "/var/lib/tinycloud/ledger/deletions.jsonl"
[deletion_ledger_backup]
type = "S3"
bucket = "tinycloud-node-deletion-ledger-backup"
region = "us-west-1"
prefix = "prod/deletions/"
"#,
        )
        .unwrap();
        assert!(missing_key.validate().is_err());

        let valid: EncryptionNetworkConfig = toml::from_str(&format!(
            r#"
named_keys_v1 = true
deletion_ledger_path = "/var/lib/tinycloud/ledger/deletions.jsonl"
[deletion_ledger_backup]
type = "S3"
bucket = "tinycloud-node-deletion-ledger-backup"
region = "us-west-1"
prefix = "prod/deletions/"
encryption_key = "{key}"
"#,
        ))
        .unwrap();
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn deletion_ledger_backup_rejects_overlap_with_purge_ledger() {
        use crate::storage::deletion_ledger_backup::{
            BackupEncryptionKey, DeletionLedgerBackupConfig, S3DeletionLedgerBackupConfig,
        };
        use crate::storage::purge_ledger::S3PurgeLedgerConfig;

        let key = BackupEncryptionKey::new(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        );

        let mut s3_cfg = Config::default();
        s3_cfg.storage.blocks = BlockConfig::A(S3BlockConfig {
            bucket: "tinycloud-production-blocks".into(),
            endpoint: None,
        });
        s3_cfg.storage.purge_ledger = Some(PurgeLedgerConfig::S3(S3PurgeLedgerConfig {
            bucket: "tinycloud-node-purge-ledger".into(),
            endpoint: None,
            region: Some("us-west-1".into()),
            access_key_id: None,
            secret_access_key: None,
        }));
        s3_cfg.encryption_network.deletion_ledger_path =
            Some(PathBuf::from("/var/lib/tinycloud/ledger/deletions.jsonl"));
        s3_cfg.encryption_network.deletion_ledger_backup = Some(DeletionLedgerBackupConfig::S3(
            S3DeletionLedgerBackupConfig {
                bucket: "tinycloud-node-purge-ledger".into(),
                endpoint: None,
                region: Some("us-west-1".into()),
                access_key_id: None,
                secret_access_key: None,
                prefix: Some("backup/".into()),
                encryption_key: Some(key.clone()),
            },
        ));
        assert!(s3_cfg.validate_deletion_ledger_backup().is_err());

        let mut local_cfg = Config::default();
        local_cfg.storage.datadir = PathBuf::from("/tmp/node-data");
        local_cfg.storage.resolve();
        local_cfg.encryption_network.deletion_ledger_path =
            Some(PathBuf::from("/tmp/node-ledger/deletions.jsonl"));
        local_cfg.encryption_network.deletion_ledger_backup =
            Some(DeletionLedgerBackupConfig::Local {
                path: PathBuf::from("/tmp/node-data/purge-ledger/nested"),
                prefix: None,
                encryption_key: Some(key),
            });
        assert!(local_cfg.validate_deletion_ledger_backup().is_err());
    }

    /// An S3 store as `(bucket, endpoint)`.
    type BucketForm = (&'static str, Option<&'static str>);

    /// A node with S3 blocks and the given S3 stores.
    fn node_with_s3_stores(
        archive: Option<BucketForm>,
        purge_ledger: Option<BucketForm>,
        backup: Option<BucketForm>,
    ) -> Config {
        use crate::storage::{
            deletion_ledger_backup::{
                BackupEncryptionKey, DeletionLedgerBackupConfig, S3DeletionLedgerBackupConfig,
            },
            purge_ledger::S3PurgeLedgerConfig,
            read_audit_archive::{ReadAuditArchiveStoreConfig, S3ReadAuditArchiveConfig},
        };
        let uri = |endpoint: Option<&str>| endpoint.map(|e| e.parse().unwrap());

        let mut config = Config::default();
        config.storage.blocks = BlockConfig::A(S3BlockConfig {
            bucket: "node-data".into(),
            endpoint: None,
        });
        config.at_rest.mode = tinycloud_core::at_rest::AtRestMode::Encrypt;
        if let Some((bucket, endpoint)) = archive {
            config.retention.read_audit_archive.enabled = true;
            config.retention.read_audit_archive.retention_days = Some(30);
            config.retention.read_audit_archive.store =
                Some(ReadAuditArchiveStoreConfig::S3(S3ReadAuditArchiveConfig {
                    bucket: bucket.into(),
                    endpoint: uri(endpoint),
                    region: None,
                    access_key_id: None,
                    secret_access_key: None,
                }));
        }
        config.storage.purge_ledger = purge_ledger.map(|(bucket, endpoint)| {
            PurgeLedgerConfig::S3(S3PurgeLedgerConfig {
                bucket: bucket.into(),
                endpoint: uri(endpoint),
                region: None,
                access_key_id: None,
                secret_access_key: None,
            })
        });
        if let Some((bucket, endpoint)) = backup {
            config.encryption_network.deletion_ledger_path =
                Some("/var/lib/tinycloud/ledger/deletions.jsonl".into());
            config.encryption_network.deletion_ledger_backup = Some(
                DeletionLedgerBackupConfig::S3(S3DeletionLedgerBackupConfig {
                    bucket: bucket.into(),
                    endpoint: uri(endpoint),
                    region: None,
                    access_key_id: None,
                    secret_access_key: None,
                    prefix: None,
                    encryption_key: Some(BackupEncryptionKey::new(
                        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                    )),
                }),
            );
        }
        config
    }

    /// The checks `--validate-config` and startup run, as one error text.
    fn resolve_error(config: &Config) -> Option<String> {
        crate::resolve_runtime_config(config)
            .err()
            .map(|error| format!("{error:#}"))
    }

    const EQUAL_BUCKET_FORMS: [(BucketForm, BucketForm); 5] = [
        (("shared", None), ("shared", None)),
        (("shared", None), ("shared", Some("http://127.0.0.1:9000"))),
        (("shared", Some("http://127.0.0.1:9000")), ("shared", None)),
        (
            ("shared", Some("https://s3.amazonaws.com")),
            ("shared", Some("https://s3.us-west-1.amazonaws.com")),
        ),
        ((" shared", None), ("shared ", None)),
    ];

    #[test]
    fn archive_and_purge_ledger_need_different_buckets() {
        for (archive, ledger) in EQUAL_BUCKET_FORMS {
            assert_eq!(
                resolve_error(&node_with_s3_stores(Some(archive), Some(ledger), None)).as_deref(),
                Some("retention.read_audit_archive.store.bucket must not be the purge ledger bucket (storage.purge_ledger.bucket)"),
                "{archive:?} {ledger:?}"
            );
        }
    }

    #[test]
    fn archive_and_deletion_ledger_backup_need_different_buckets() {
        for (archive, backup) in EQUAL_BUCKET_FORMS {
            assert_eq!(
                resolve_error(&node_with_s3_stores(Some(archive), None, Some(backup))).as_deref(),
                Some("retention.read_audit_archive.store.bucket must not be the deletion ledger backup bucket (encryption_network.deletion_ledger_backup.bucket)"),
                "{archive:?} {backup:?}"
            );
        }
    }

    #[test]
    fn deletion_ledger_backup_and_purge_ledger_need_different_buckets() {
        for (backup, ledger) in EQUAL_BUCKET_FORMS {
            assert_eq!(
                resolve_error(&node_with_s3_stores(None, Some(ledger), Some(backup))).as_deref(),
                Some("encryption_network.deletion_ledger_backup.bucket must not be the purge ledger bucket"),
                "{backup:?} {ledger:?}"
            );
        }
    }

    #[test]
    fn stores_with_their_own_buckets_resolve_together_in_pairs_and_alone() {
        let archive = Some(("node-read-audit", None));
        let ledger = Some((
            "node-purge-ledger",
            Some("https://s3.us-west-1.amazonaws.com"),
        ));
        let backup = Some(("node-ledger-backups", Some("http://127.0.0.1:9000")));
        for (archive, ledger, backup) in [
            (archive, ledger, backup),
            (archive, ledger, None),
            (archive, None, backup),
            (None, ledger, backup),
            (archive, None, None),
            (None, ledger, None),
            (None, None, backup),
        ] {
            assert_eq!(
                resolve_error(&node_with_s3_stores(archive, ledger, backup)),
                None,
                "{archive:?} {ledger:?} {backup:?}"
            );
        }
    }

    #[test]
    fn a_disabled_archive_is_not_compared_with_the_ledger_buckets() {
        let shared = Some(("shared", None));
        for (ledger, backup) in [(shared, None), (None, shared)] {
            let mut config = node_with_s3_stores(shared, ledger, backup);
            config.retention.read_audit_archive.enabled = false;
            assert_eq!(resolve_error(&config), None, "{ledger:?} {backup:?}");
        }
    }

    #[test]
    fn sql_delegated_caveats_is_off_by_default_and_parses_from_toml() {
        assert!(!Config::default().sql.delegated_caveats_enforced);
        let config: SqlConfig = toml::from_str("").unwrap();
        assert!(!config.delegated_caveats_enforced);
        let config: SqlConfig = toml::from_str("delegated_caveats_enforced = true").unwrap();
        assert!(config.delegated_caveats_enforced);
    }

    #[test]
    fn sql_export_capacity_defaults_to_2_per_space_and_refuses_invalid_limits() {
        assert_eq!(
            SqlStorageConfig::default().max_in_flight_exports_per_space,
            2
        );
        let parsed: SqlStorageConfig =
            toml::from_str("max_in_flight_exports_per_space = 64").unwrap();
        assert_eq!(parsed.max_in_flight_exports_per_space, 64);
        for (limit, valid) in [(0, false), (1, true), (2, true), (64, true), (65, false)] {
            let mut config = Config::default();
            config.storage.sql.max_in_flight_exports_per_space = limit;
            assert_eq!(
                crate::resolve_runtime_config(&config).is_ok(),
                valid,
                "{limit}"
            );
        }
    }

    /// A space ID in the canonical form that `validate_for_database` accepts.
    fn canonical_fixture() -> String {
        format!("tinycloud:pkh:eip155:1:0x{}:default", "ab".repeat(20))
            .parse::<tinycloud_auth::resource::SpaceId>()
            .unwrap()
            .to_string()
    }

    #[test]
    fn sql_store_parses_from_toml_and_fills_defaults() {
        let config: SqlStoreConfig = toml::from_str(
            r#"
            enabled = true
            upload_interval_secs = 30
            upload_bytes = "4 MiB"
            spaces = ["tinycloud:pkh:eip155:1:0xab://default"]
            [retention]
            history_days = { free = 7, paid = 30 }
            "#,
        )
        .unwrap();
        assert!(config.enabled);
        assert_eq!(config.upload_interval_secs, 30);
        assert_eq!(config.upload_bytes, ByteUnit::Mebibyte(4));
        assert_eq!(config.backlog_cap, ByteUnit::Mebibyte(64));
        assert!(config.validate().is_ok());
        assert!(config.uploads_space("tinycloud:pkh:eip155:1:0xab://default"));
        assert!(!config.uploads_space("tinycloud:other"));
        let retention = config.retention_policy();
        assert_eq!(retention.history_days("free"), Some(7));
        assert_eq!(retention.history_days("paid"), Some(30));
        assert_eq!(retention.history_days("team"), None);
    }

    #[test]
    fn sql_store_empty_allowlist_uploads_nothing_even_when_enabled() {
        let config = SqlStoreConfig {
            enabled: true,
            ..SqlStoreConfig::default()
        };
        assert!(config.validate().is_ok());
        assert!(!config.uploads_space("tinycloud:pkh:eip155:1:0xab://default"));
        let off = SqlStoreConfig {
            spaces: vec!["tinycloud:x".into()],
            ..SqlStoreConfig::default()
        };
        assert!(
            !off.uploads_space("tinycloud:x"),
            "disabled uploads nothing"
        );
    }

    #[test]
    fn sql_store_settings_are_checked_only_when_enabled() {
        let bad = |edit: fn(&mut SqlStoreConfig)| {
            let mut config = SqlStoreConfig {
                enabled: true,
                ..SqlStoreConfig::default()
            };
            edit(&mut config);
            config
        };
        for config in [
            bad(|c| c.upload_interval_secs = 0),
            bad(|c| c.upload_bytes = ByteUnit::Kibibyte(512)),
            bad(|c| c.backlog_cap = ByteUnit::Mebibyte(4)),
            bad(|c| c.snapshot_every_secs = 0),
            bad(|c| c.orphan_after_secs = 0),
            bad(|c| c.spaces = vec![" ".into()]),
        ] {
            assert!(config.validate().is_err(), "{config:?}");
            let disabled = SqlStoreConfig {
                enabled: false,
                ..config.clone()
            };
            assert!(disabled.validate().is_ok());
            let refused = crate::resolve_runtime_config(&Config {
                sql_store: config.clone(),
                ..Config::default()
            })
            .unwrap_err();
            assert_eq!(refused.to_string(), config.validate().unwrap_err());
        }
    }

    #[test]
    fn sql_store_new_settings_parse_and_are_bounded() {
        let config: SqlStoreConfig = toml::from_str(
            r#"
            enabled = true
            drain_secs = 3
            pg_concurrency = 4
            snapshot_min_interval_secs = 600
            daily_upload_byte_budget = "3 GiB"
            spool_cap = "2 GiB"
            "#,
        )
        .unwrap();
        assert_eq!(config.drain_secs, 3);
        assert_eq!(config.pg_concurrency, 4);
        assert_eq!(config.snapshot_min_interval_secs, 600);
        assert_eq!(config.daily_upload_byte_budget, ByteUnit::Gibibyte(3));
        assert_eq!(config.spool_cap, ByteUnit::Gibibyte(2));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn sql_store_new_setting_defaults_and_pg_concurrency_floor() {
        let defaults = SqlStoreConfig::default();
        assert_eq!(defaults.drain_secs, 8);
        assert_eq!(defaults.pg_concurrency, 2);
        assert_eq!(defaults.snapshot_min_interval_secs, 900);
        assert_eq!(defaults.daily_upload_byte_budget, ByteUnit::Gibibyte(2));
        assert_eq!(defaults.spool_cap, ByteUnit::Gibibyte(1));
        let floor = SqlStoreConfig {
            enabled: true,
            pg_concurrency: 1,
            ..SqlStoreConfig::default()
        };
        assert!(floor.validate().is_ok());
    }

    #[test]
    fn sql_store_new_settings_are_bounded_when_enabled() {
        let mutations: [fn(&mut SqlStoreConfig); 6] = [
            |c| c.drain_secs = 0,
            |c| c.pg_concurrency = 0,
            |c| c.pg_concurrency = 5,
            |c| c.snapshot_min_interval_secs = 0,
            |c| c.daily_upload_byte_budget = ByteUnit::Byte(0),
            |c| c.spool_cap = ByteUnit::Mebibyte(4),
        ];
        for mutate in mutations {
            let mut config = SqlStoreConfig {
                enabled: true,
                ..SqlStoreConfig::default()
            };
            mutate(&mut config);
            assert!(config.validate().is_err());
        }
        let disabled = SqlStoreConfig {
            drain_secs: 0,
            ..SqlStoreConfig::default()
        };
        assert!(disabled.validate().is_ok());
    }

    #[test]
    fn sql_store_refuses_enable_mysql_and_non_canonical_spaces() {
        let postgres = "postgres://localhost/tinycloud";
        let enabled = SqlStoreConfig {
            enabled: true,
            spaces: vec![canonical_fixture()],
            ..SqlStoreConfig::default()
        };
        for database in [
            postgres,
            "postgresql://localhost/tinycloud",
            "sqlite:./data/caps.db",
        ] {
            assert_eq!(
                enabled.validate_for_database(database),
                Ok(()),
                "{database}"
            );
        }
        for database in [
            "mysql://localhost/tinycloud",
            "MYSQL://localhost/tinycloud",
            "mysql:tinycloud",
        ] {
            assert_eq!(
                enabled.validate_for_database(database),
                Err("sql_store supports PostgreSQL and SQLite control databases"),
                "{database}"
            );
        }
        let lowercase = format!("tinycloud:pkh:eip155:1:0x{}:default", "ab".repeat(20));
        let chain_id = format!("tinycloud:pkh:eip155:01:0x{}:default", "ab".repeat(20));
        for space in [
            "tinycloud:pkh:eip155:1:0xab://default".to_owned(),
            lowercase,
            chain_id,
        ] {
            let bad_space = SqlStoreConfig {
                enabled: true,
                spaces: vec![space.clone()],
                ..SqlStoreConfig::default()
            };
            assert_eq!(
                bad_space.validate_for_database(postgres),
                Err("sql_store.spaces must contain only canonical space IDs"),
                "{space}"
            );
        }
        let disabled = SqlStoreConfig {
            spaces: vec!["not a space".to_owned()],
            ..SqlStoreConfig::default()
        };
        assert!(disabled.validate_for_database(postgres).is_ok());

        let zero_outage = SqlStoreConfig {
            enabled: true,
            store_outage_deadline_secs: 0,
            ..SqlStoreConfig::default()
        };
        assert_eq!(
            zero_outage.validate(),
            Err("sql_store.store_outage_deadline_secs must be at least 1")
        );
        let paused_cutovers = SqlStoreConfig {
            enabled: true,
            cutovers_paused: true,
            store_outage_deadline_secs: 45,
            ..SqlStoreConfig::default()
        };
        assert!(paused_cutovers.validate().is_ok());
        assert!(paused_cutovers.validate_for_database(postgres).is_ok());

        let defaults = SqlStoreConfig::default();
        assert_eq!(
            defaults.store_backlog_bounds(),
            (
                Duration::from_secs(120),
                tinycloud_core::sql::store::local::DEFAULT_MAX_BACKLOG_BYTES,
            )
        );
        assert_eq!(defaults.store_backlog_bounds().1, 16 * 1024 * 1024);
    }

    /// TC-1274: a running backfill needs a positive rate and progress
    /// interval; a disabled one boots whatever its pacing says.
    #[test]
    fn epoch_head_backfill_pacing_is_checked_only_when_enabled() {
        for (enabled, spaces_per_second, progress_every, ok) in [
            (true, 1, 1, true),
            (true, 0, 500, false),
            (true, 2, 0, false),
            (false, 0, 0, true),
        ] {
            let config = Config {
                epoch_head_backfill: EpochHeadBackfillConfig {
                    enabled,
                    spaces_per_second,
                    progress_every,
                },
                ..Config::default()
            };
            assert_eq!(
                crate::resolve_runtime_config(&config).is_ok(),
                ok,
                "enabled {enabled}, {spaces_per_second}/s, every {progress_every}"
            );
        }
    }

    fn enabled_config() -> ShareEmailConfig {
        ShareEmailConfig {
            enabled: true,
            target_origin: "https://node.internal.tinycloud".into(),
            node_audience: "did:web:node.internal.tinycloud".into(),
            node_signing_kid: "did:web:node.internal.tinycloud#invitation-key-1".into(),
            invitation_kid: "did:web:node.internal.tinycloud#invitation-key-1".into(),
            invitation_public_key: Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".into()),
            issuer_did: "did:web:issuer.credentials.org".into(),
            issuer_kid: "did:web:issuer.credentials.org#email-signing-key-1".into(),
            issuer_public_key: Some("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA".into()),
            authority_material_path: Some("/run/tinycloud/authority-material.json".into()),
            ..ShareEmailConfig::default()
        }
    }

    fn explicit_issuer(fragment: &str, key: &str) -> crate::issuer_set::CredentialIssuerConfig {
        crate::issuer_set::CredentialIssuerConfig {
            issuer_did: "did:web:acme.credentials.org".into(),
            kid: format!("did:web:acme.credentials.org#{fragment}"),
            alg: "EdDSA".into(),
            public_key: key.into(),
            vcts: vec!["opencredentials.email/v1".into()],
            profiles: vec!["tinycloud.email-held/v1".into()],
            not_before: "2026-10-01T00:00:00Z".into(),
            retired_at: None,
            not_after: None,
        }
    }

    #[test]
    fn issuer_pin_checks_run_whenever_the_issuer_key_is_set() {
        // enabled is off, so the trust-bundle path never validated this.
        let mut config = ShareEmailConfig {
            issuer_did: "did:web:issuer.credentials.org".into(),
            issuer_kid: "did:web:issuer.credentials.org#email-signing-key-1".into(),
            issuer_public_key: Some("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA".into()),
            ..ShareEmailConfig::default()
        };
        assert_eq!(config.credential_issuer_set().unwrap().len(), 1);
        // No key set: nothing to pin, no legacy entry.
        let mut unset = config.clone();
        unset.issuer_public_key = None;
        unset.issuer_did.clear();
        assert!(unset.credential_issuer_set().unwrap().is_empty());
        for edit in [
            (|c: &mut ShareEmailConfig| c.issuer_did = "did:web:other.example".into())
                as fn(&mut ShareEmailConfig),
            |c| c.issuer_did.clear(),
            |c| c.issuer_vct = "opencredentials.email/v2".into(),
            |c| c.issuer_kid = "did:web:other.example#k".into(),
            |c| c.issuer_kid = "did:web:issuer.credentials.org".into(),
            |c| c.issuer_key_version = 0,
            |c| c.issuer_public_key = Some("AQID".into()),
            |c| c.issuer_public_key = Some("Ivwpd5Lwtv_Av8_bftsMCqFOAlo2XsDjQuhuOCnLdLY".into()),
        ] {
            let mut bad = config.clone();
            edit(&mut bad);
            assert!(bad.credential_issuer_set().is_err());
        }
        config.enabled = false;
        assert!(config.validate_issuer_pin().is_ok());
    }

    #[test]
    fn credential_issuer_set_joins_the_legacy_issuer_and_refuses_bad_sets() {
        let key = &base64::encode_config(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .to_bytes(),
            URL_SAFE_NO_PAD,
        );
        let mut config = enabled_config();
        config.credential_issuers = vec![explicit_issuer("issuing-1", key)];
        let set = config.credential_issuer_set().unwrap();
        assert_eq!(set.len(), 2);
        assert!(set
            .resolve_pinned_issuer(
                "did:web:acme.credentials.org",
                "did:web:acme.credentials.org#issuing-1"
            )
            .is_some());
        assert!(set
            .resolve_pinned_issuer(
                "did:web:issuer.credentials.org",
                "did:web:issuer.credentials.org#email-signing-key-1"
            )
            .is_some());
        // Each set-load violation stops startup, with share-email off as well.
        for edit in [
            (|e: &mut crate::issuer_set::CredentialIssuerConfig| e.alg = "ES256K".into())
                as fn(&mut crate::issuer_set::CredentialIssuerConfig),
            |e| e.kid = "did:web:acme.credentials.org".into(),
            |e| e.not_before = "2026-10-01T00:00:00+00:00".into(),
            |e| e.public_key = "AQID".into(),
            |e| {
                e.retired_at = Some("2027-02-01T00:00:00Z".into());
                e.not_after = Some("2027-01-01T00:00:00Z".into());
            },
        ] {
            for enabled in [true, false] {
                let mut bad = enabled_config();
                bad.enabled = enabled;
                let mut entry = explicit_issuer("issuing-1", key);
                edit(&mut entry);
                bad.credential_issuers = vec![entry];
                assert!(bad.credential_issuer_set().is_err());
            }
        }
        // A duplicate kid refuses the set.
        let mut duplicate = enabled_config();
        duplicate.credential_issuers = vec![
            explicit_issuer("issuing-1", key),
            explicit_issuer("issuing-1", key),
        ];
        assert!(duplicate.credential_issuer_set().is_err());
        // The preflight that runs before the node starts catches it too.
        let preflight = Config {
            share_email: ShareEmailConfig {
                credential_issuers: vec![explicit_issuer("issuing-1", "AQID")],
                ..ShareEmailConfig::default()
            },
            ..Config::default()
        };
        assert!(crate::resolve_runtime_config(&preflight).is_err());
    }

    #[test]
    fn credential_issuers_parse_from_the_documented_json_shape() {
        let parsed: Vec<crate::issuer_set::CredentialIssuerConfig> = serde_json::from_str(
            r#"[{"issuerDid":"did:web:acme.credentials.org","kid":"did:web:acme.credentials.org#issuing-1",
            "alg":"EdDSA","publicKey":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
            "vcts":["opencredentials.email/v1"],"profiles":["tinycloud.email-held/v1"],
            "notBefore":"2026-10-01T00:00:00Z","retiredAt":null,"notAfter":null}]"#,
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);
    }

    /// The exact `emailOrigin` (generic invitation audience) the committed
    /// production document carries. Share's schema requires the field; the
    /// node's must accept it.
    const PRODUCTION_EMAIL_ORIGIN: &str = PRODUCTION_SHARE_EMAIL_ORIGIN;

    fn bundle_document(config: &ShareEmailConfig) -> serde_json::Value {
        serde_json::json!({
            "version": "tinycloud.share-email-trust-bundle/v1",
            "shareOrigin": "https://share.tinycloud.xyz",
            "returnOrigin": config.return_origin.clone(),
            "registryOrigin": "https://registry.tinycloud.xyz",
            "credentialsOrigin": "https://witness.credentials.org",
            "emailOrigin": PRODUCTION_EMAIL_ORIGIN,
            "nodeOrigin": config.target_origin.clone(),
            "nodeAudience": config.node_audience.clone(),
            "nodeInvitationKid": config.invitation_kid.clone(),
            "nodeInvitationPublicKey": config.invitation_public_key.clone(),
            "nodeKeyVersion": 1,
            "nodeEnabled": true,
            "issuerDid": config.issuer_did.clone(),
            "issuerVct": config.issuer_vct.clone(),
            "issuerKid": config.issuer_kid.clone(),
            "issuerPublicKey": config.issuer_public_key.clone(),
            "issuerKeyVersion": config.issuer_key_version,
            "issuerEnabled": true
        })
    }

    fn install_bundle(config: &mut ShareEmailConfig) -> NamedTempFile {
        let file = NamedTempFile::new().expect("temporary trust bundle");
        let bundle = serde_json::json!({
            "version": "tinycloud.share-email-trust-bundle/v1",
            "shareOrigin": "https://share.tinycloud.xyz",
            "returnOrigin": config.return_origin.clone(),
            "registryOrigin": "https://registry.tinycloud.xyz",
            "credentialsOrigin": "https://witness.credentials.org",
            "emailOrigin": PRODUCTION_EMAIL_ORIGIN,
            "nodeOrigin": config.target_origin.clone(),
            "nodeAudience": config.node_audience.clone(),
            "nodeInvitationKid": config.invitation_kid.clone(),
            "nodeInvitationPublicKey": config.invitation_public_key.clone(),
            "nodeKeyVersion": 1,
            "nodeEnabled": true,
            "issuerDid": config.issuer_did.clone(),
            "issuerVct": config.issuer_vct.clone(),
            "issuerKid": config.issuer_kid.clone(),
            "issuerPublicKey": config.issuer_public_key.clone(),
            "issuerKeyVersion": config.issuer_key_version,
            "issuerEnabled": true
        });
        file.as_file()
            .write_all(serde_json::to_string(&bundle).unwrap().as_bytes())
            .expect("trust bundle write");
        config.trust_bundle_path = Some(file.path().display().to_string());
        file
    }

    fn overlap_bundle(
        config: &ShareEmailConfig,
        old_not_after: &str,
        next_public_key: &str,
    ) -> serde_json::Value {
        let mut bundle = bundle_document(config);
        bundle["issuerNotAfter"] = serde_json::json!(old_not_after);
        bundle["nextIssuer"] = serde_json::json!({
            "issuerDid": "did:web:issuer.credentials.org",
            "kid": "did:web:issuer.credentials.org#email-signing-key-2",
            "alg": "EdDSA",
            "publicKey": next_public_key,
            "vcts": ["opencredentials.email/v1"],
            "profiles": ["tinycloud.email-proof/v1", "tinycloud.email-domain-proof/v1"],
            "notBefore": "2026-10-01T00:00:00Z",
            "retiredAt": null,
            "notAfter": null
        });
        bundle
    }

    #[cfg(not(feature = "mounted-fixture"))]
    #[test]
    fn trust_bundle_accepts_legacy_single_key_unchanged_and_bounded_same_did_overlap() {
        let old_config = enabled_config();
        let mut old_only = old_config.clone();
        let _old_file = install_bundle(&mut old_only);
        assert!(old_only.resolve_trust_bundle().is_ok());

        let next_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32])
            .verifying_key()
            .to_bytes();
        let next_key = base64::encode_config(next_key, URL_SAFE_NO_PAD);
        let mut overlap = old_config;
        let bundle = overlap_bundle(&overlap, "2100-01-01T00:00:00Z", &next_key);
        let file = NamedTempFile::new().expect("temporary trust bundle");
        fs::write(file.path(), serde_json::to_vec(&bundle).unwrap()).expect("trust bundle write");
        overlap.trust_bundle_path = Some(file.path().display().to_string());

        let resolved = overlap.resolve_trust_bundle().expect("bounded overlap");
        let set = resolved
            .credential_issuer_set()
            .expect("overlap issuer set");
        assert_eq!(set.len(), 2);
        let old = set
            .resolve_pinned_issuer(
                "did:web:issuer.credentials.org",
                "did:web:issuer.credentials.org#email-signing-key-1",
            )
            .expect("old issuer");
        let next = set
            .resolve_pinned_issuer(
                "did:web:issuer.credentials.org",
                "did:web:issuer.credentials.org#email-signing-key-2",
            )
            .expect("next issuer");
        assert!(old.not_after.is_some());
        assert!(next.not_after.is_none());
        let end = crate::issuer_set::parse_utc("2100-01-01T00:00:00Z").unwrap();
        assert_eq!(
            old.check_now(end),
            Err(crate::issuer_set::IssuerWindowError::Stopped)
        );
        assert!(next.check_now(end).is_ok());
        let preflight = Config {
            share_email: overlap,
            ..Config::default()
        };
        assert!(
            crate::resolve_runtime_config(&preflight).is_ok(),
            "valid bounded overlap must pass the same preflight used at startup"
        );
    }

    #[cfg(not(feature = "mounted-fixture"))]
    #[test]
    fn trust_bundle_rejects_unbounded_expired_malformed_and_duplicate_overlap_keys() {
        let config = enabled_config();
        let next_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32])
            .verifying_key()
            .to_bytes();
        let next_key = base64::encode_config(next_key, URL_SAFE_NO_PAD);
        let next_entry = || {
            serde_json::json!({
                "issuerDid": "did:web:issuer.credentials.org",
                "kid": "did:web:issuer.credentials.org#email-signing-key-2",
                "alg": "EdDSA",
                "publicKey": next_key,
                "vcts": ["opencredentials.email/v1"],
                "profiles": ["tinycloud.email-proof/v1", "tinycloud.email-domain-proof/v1"],
                "notBefore": "2026-10-01T00:00:00Z",
                "retiredAt": null,
                "notAfter": null
            })
        };
        let mut duplicate_key = next_entry();
        duplicate_key["publicKey"] =
            serde_json::json!("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA");
        let mut duplicate_kid = next_entry();
        duplicate_kid["kid"] =
            serde_json::json!("did:web:issuer.credentials.org#email-signing-key-1");
        let mut wrong_did = next_entry();
        wrong_did["issuerDid"] = serde_json::json!("did:web:other.example");
        wrong_did["kid"] = serde_json::json!("did:web:other.example#email-signing-key-2");
        let mut after_end = next_entry();
        after_end["notBefore"] = serde_json::json!("2101-01-01T00:00:00Z");
        let mut malformed = next_entry();
        malformed["publicKey"] = serde_json::json!("AQID");
        let mut next_expiry = next_entry();
        next_expiry["notAfter"] = serde_json::json!("2101-01-01T00:00:00Z");

        let cases = [
            ("overlap without end", None, Some(next_entry())),
            ("end without next key", Some("2100-01-01T00:00:00Z"), None),
            (
                "expired overlap",
                Some("2000-01-01T00:00:00Z"),
                Some(next_entry()),
            ),
            ("malformed end", Some("not-a-time"), Some(next_entry())),
            (
                "duplicate public key",
                Some("2100-01-01T00:00:00Z"),
                Some(duplicate_key),
            ),
            (
                "duplicate kid",
                Some("2100-01-01T00:00:00Z"),
                Some(duplicate_kid),
            ),
            (
                "different DID",
                Some("2100-01-01T00:00:00Z"),
                Some(wrong_did),
            ),
            (
                "empty overlap window",
                Some("2100-01-01T00:00:00Z"),
                Some(after_end),
            ),
            (
                "next key has another end",
                Some("2100-01-01T00:00:00Z"),
                Some(next_expiry),
            ),
            (
                "malformed key",
                Some("2100-01-01T00:00:00Z"),
                Some(malformed),
            ),
        ];
        for (label, end, next) in cases {
            let mut bundle = bundle_document(&config);
            if let Some(end) = end {
                bundle["issuerNotAfter"] = serde_json::json!(end);
            }
            if let Some(next) = next {
                bundle["nextIssuer"] = next;
            }
            let file = NamedTempFile::new().expect("temporary trust bundle");
            fs::write(file.path(), serde_json::to_vec(&bundle).unwrap())
                .expect("trust bundle write");
            let mut candidate = config.clone();
            candidate.trust_bundle_path = Some(file.path().display().to_string());
            assert!(
                candidate
                    .resolve_trust_bundle()
                    .and_then(|resolved| resolved
                        .credential_issuer_set()
                        .map_err(|_| "issuer set invalid"))
                    .is_err(),
                "{label}"
            );
            let preflight = Config {
                share_email: candidate,
                ..Config::default()
            };
            assert!(
                crate::resolve_runtime_config(&preflight).is_err(),
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn enabled_share_email_requires_complete_trust_material() {
        let config = ShareEmailConfig {
            enabled: true,
            ..ShareEmailConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn production_requires_the_authoritative_trust_bundle() {
        let config = enabled_config();
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle is required")
        );
    }

    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn legacy_email_origin_is_startup_fatal() {
        let mut config = enabled_config();
        let mut document = bundle_document(&config);
        document["emailOrigin"] = serde_json::Value::String("https://email.tinycloud.xyz".into());
        let file = NamedTempFile::new().expect("temporary trust bundle");
        fs::write(file.path(), serde_json::to_vec(&document).unwrap()).expect("trust bundle write");
        config.trust_bundle_path = Some(file.path().display().to_string());
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle is inconsistent")
        );
    }

    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn production_rejects_unreadable_and_malformed_trust_bundles() {
        let mut config = enabled_config();
        config.trust_bundle_path = Some("/tmp/tinycloud-share-email-missing-bundle".into());
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle is unreadable")
        );

        let mut config = enabled_config();
        let file = NamedTempFile::new().expect("temporary malformed bundle");
        file.as_file()
            .write_all(b"not-json")
            .expect("malformed bundle write");
        config.trust_bundle_path = Some(file.path().display().to_string());
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle is invalid")
        );
    }

    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn production_rejects_trust_bundle_conflicts_and_fixture_identities() {
        let mut config = enabled_config();
        let _file = install_bundle(&mut config);
        config.target_origin = "https://different.internal.tinycloud".into();
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle disagrees with configured trust")
        );

        let mut config = enabled_config();
        let file = install_bundle(&mut config);
        let bundle = serde_json::json!({
            "version": "tinycloud.share-email-trust-bundle/v1",
            "shareOrigin": "https://share.tinycloud.xyz",
            "returnOrigin": "https://share.tinycloud.xyz",
            "registryOrigin": "https://registry.tinycloud.xyz",
            "credentialsOrigin": "https://witness.credentials.org",
            "emailOrigin": PRODUCTION_EMAIL_ORIGIN,
            "nodeOrigin": "https://node.example",
            "nodeAudience": "did:web:node.example",
            "nodeInvitationKid": "did:web:node.example#invitation-key-1",
            "nodeInvitationPublicKey": config.invitation_public_key,
            "nodeKeyVersion": 1,
            "nodeEnabled": true,
            "issuerDid": "did:web:issuer.credentials.org",
            "issuerVct": "opencredentials.email/v1",
            "issuerKid": "did:web:issuer.credentials.org#email-signing-key-1",
            "issuerPublicKey": config.issuer_public_key,
            "issuerKeyVersion": 1,
            "issuerEnabled": true
        });
        fs::write(file.path(), serde_json::to_vec(&bundle).unwrap()).expect("fixture bundle write");
        config.target_origin.clear();
        config.node_audience.clear();
        config.node_signing_kid.clear();
        config.invitation_kid.clear();
        config.issuer_did.clear();
        config.issuer_kid.clear();
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle is inconsistent")
        );
    }

    /// The same required invitation origin is consumed by the delivery runtime.
    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn a_trust_bundle_carrying_the_production_invitation_origin_is_accepted() {
        let mut config = enabled_config();
        let file = NamedTempFile::new().expect("temporary trust bundle");
        fs::write(
            file.path(),
            serde_json::to_vec(&bundle_document(&config)).unwrap(),
        )
        .expect("trust bundle write");
        config.trust_bundle_path = Some(file.path().display().to_string());

        let resolved = config
            .resolve_trust_bundle()
            .expect("a bundle carrying emailOrigin must be accepted");

        // The delivery runtime consumes this as the exact receipt audience.
        assert_eq!(
            resolved.email_origin.as_deref(),
            Some(PRODUCTION_EMAIL_ORIGIN)
        );
        assert!(config.validate().is_ok());
    }

    /// The required field must be a canonical HTTPS origin with no path,
    /// query, fragment, port, or credentials.
    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn a_malformed_email_origin_is_rejected() {
        for malformed in [
            "http://email.tinycloud.xyz",
            "https://email.tinycloud.xyz/send",
            "https://email.tinycloud.xyz/?queue=1",
            "https://email.tinycloud.xyz#fragment",
            "https://operator:secret@email.tinycloud.xyz",
            "https://email.tinycloud.xyz:8443",
            "email.tinycloud.xyz",
            "https://api.share.tinycloud.xyz",
            "",
            // Caught by the placeholder scan rather than the origin shape.
            "https://email.localhost",
            "https://email.test.tinycloud.xyz",
        ] {
            let mut config = enabled_config();
            let mut document = bundle_document(&config);
            document["emailOrigin"] = serde_json::Value::String(malformed.to_owned());
            let file = NamedTempFile::new().expect("temporary trust bundle");
            fs::write(file.path(), serde_json::to_vec(&document).unwrap())
                .expect("trust bundle write");
            config.trust_bundle_path = Some(file.path().display().to_string());

            assert_eq!(
                config.resolve_trust_bundle(),
                Err("share email trust bundle is inconsistent"),
                "emailOrigin {malformed:?} must be rejected"
            );
        }
    }

    /// Widening the schema by one known field must not widen it by two: a key
    /// the node has never heard of is still fatal.
    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn an_unknown_trust_bundle_field_is_still_rejected() {
        let mut config = enabled_config();
        let mut document = bundle_document(&config);
        document["smtpOrigin"] = serde_json::Value::String("https://smtp.tinycloud.xyz".into());
        let file = NamedTempFile::new().expect("temporary trust bundle");
        fs::write(file.path(), serde_json::to_vec(&document).unwrap()).expect("trust bundle write");
        config.trust_bundle_path = Some(file.path().display().to_string());

        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle is invalid")
        );
    }

    /// TC-397: nothing could deliver a bundle file into the release
    /// container. It is `FROM scratch`, so there is no shell to decode one
    /// with, and a dstack deployment uploads only a compose file, so there is
    /// no host path to bind-mount from. The document has to be able to arrive
    /// as an opaque environment variable, and when it does it must resolve to
    /// exactly the same trust as the mounted form.
    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn an_inline_base64_trust_bundle_resolves_the_same_trust_as_a_mounted_one() {
        let mut mounted = enabled_config();
        let _file = install_bundle(&mut mounted);
        let from_file = mounted
            .resolve_trust_bundle()
            .expect("mounted bundle resolves");

        let mut inline = enabled_config();
        inline.trust_bundle_base64 = Some(base64::encode(
            serde_json::to_vec(&bundle_document(&inline)).unwrap(),
        ));
        let from_env = inline
            .resolve_trust_bundle()
            .expect("inline bundle resolves");

        assert_eq!(from_env.target_origin, from_file.target_origin);
        assert_eq!(from_env.node_audience, from_file.node_audience);
        assert_eq!(from_env.return_origin, from_file.return_origin);
        assert_eq!(from_env.allowed_origins, from_file.allowed_origins);
        assert_eq!(from_env.node_signing_kid, from_file.node_signing_kid);
        assert_eq!(from_env.invitation_kid, from_file.invitation_kid);
        assert_eq!(
            from_env.invitation_public_key,
            from_file.invitation_public_key
        );
        assert_eq!(from_env.issuer_did, from_file.issuer_did);
        assert_eq!(from_env.issuer_kid, from_file.issuer_kid);
        assert_eq!(from_env.issuer_public_key, from_file.issuer_public_key);
        assert_eq!(from_env.credentials_origin, from_file.credentials_origin);
        assert!(inline.validate().is_ok());
    }

    /// Two sources for one document is the drift this bundle exists to
    /// prevent, so it is a startup error rather than a precedence rule.
    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn two_trust_bundle_sources_are_a_startup_error() {
        let mut config = enabled_config();
        let _file = install_bundle(&mut config);
        config.trust_bundle_base64 = Some(base64::encode(
            serde_json::to_vec(&bundle_document(&config)).unwrap(),
        ));

        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle has two sources")
        );
    }

    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn an_undecodable_or_oversized_inline_trust_bundle_is_rejected() {
        let mut config = enabled_config();
        config.trust_bundle_base64 = Some("not base64!".into());
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email inline trust bundle is not base64")
        );

        let mut config = enabled_config();
        config.trust_bundle_base64 = Some(base64::encode(b"not-json"));
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle is invalid")
        );

        let mut config = enabled_config();
        config.trust_bundle_base64 = Some(base64::encode(vec![b'x'; 64 * 1024 + 1]));
        assert_eq!(
            config.resolve_trust_bundle(),
            Err("share email trust bundle is too large")
        );
    }

    #[tokio::test]
    async fn wildcard_or_extra_browser_origins_are_rejected() {
        let mut config = enabled_config();
        config.allowed_origins = vec!["*".into()];
        assert!(config.validate().is_err());

        config.allowed_origins = vec![config.return_origin.clone(), "https://evil.example".into()];
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn issuer_vct_is_pinned_to_the_frozen_opencredentials_profile() {
        let mut config = enabled_config();
        config.issuer_vct = "opencredentials.email/test".into();
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn production_rejects_placeholder_and_repeated_fixture_trust() {
        let mut config = enabled_config();
        config.target_origin = "https://node.example".into();
        if !allows_hermetic_fixture() {
            assert!(config.validate().is_err());
        }

        let mut config = enabled_config();
        config.invitation_public_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
        if !allows_hermetic_fixture() {
            assert!(config.validate().is_err());
        }
    }

    /// `[database.tls]` with the given mode and root.
    fn database_tls(sslmode: &str, root: Option<&str>) -> DatabaseTlsConfig {
        DatabaseTlsConfig {
            sslmode: sslmode.into(),
            root_cert_path: root.map(str::to_owned),
        }
    }

    /// A node configuration on `database` with `share_email`.
    fn node_on(database: &str, share_email: ShareEmailConfig) -> Config {
        let mut config = Config {
            share_email,
            ..Config::default()
        };
        config.storage.database = Some(database.into());
        config
    }

    /// Enabled share email on the v2 path, with its trust bundle installed.
    fn share_email_v2() -> (ShareEmailConfig, NamedTempFile) {
        let mut config = enabled_config();
        config.authority_material_path = None;
        let bundle = install_bundle(&mut config);
        (config, bundle)
    }

    fn resolve(config: &Config) -> Result<Config, String> {
        crate::resolve_runtime_config(config).map_err(|error| format!("{error:#}"))
    }

    /// The warnings `run` logs, as text.
    fn notices_of<T>(run: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(::tracing::Level::INFO)
            .without_time()
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let value = ::tracing::subscriber::with_default(subscriber, run);
        let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        (value, text)
    }

    const REMOTE_VERIFY_FULL: &str =
        "postgresql://user:password@db.example/share?sslmode=verify-full";

    #[test]
    fn database_tls_defaults_to_no_policy_and_parses_from_config() {
        assert_eq!(
            DatabaseConfig::default().tls,
            database_tls("disabled", None)
        );
        let parsed: DatabaseConfig = serde_json::from_value(serde_json::json!({
            "tls": {"sslmode": "verify-full", "root_cert_path": "/run/tinycloud/postgres-ca.pem"}
        }))
        .unwrap();
        assert_eq!(
            parsed.tls,
            database_tls("verify-full", Some("/run/tinycloud/postgres-ca.pem"))
        );
        let mode_only: DatabaseConfig =
            serde_json::from_value(serde_json::json!({"tls": {"sslmode": "verify-full"}})).unwrap();
        assert_eq!(mode_only.tls, database_tls("verify-full", None));
        // No policy: the URL decides, whatever it says.
        for url in [
            "postgresql://user:password@db.example/share",
            "postgresql://user:password@db.example/share?sslmode=disable",
            "postgresql://user:password@db.example/share?sslrootcert=/tmp/ca.pem&hostaddr=10.0.0.1",
        ] {
            assert_eq!(
                DatabaseTlsConfig::default().validate_for_postgres(url),
                Ok(()),
                "{url}"
            );
        }
    }

    /// TC-363 still holds: `verify-full` with no private bundle verifies
    /// against the default public roots, and only exactly one
    /// `sslmode=verify-full` in a URL that leaves the host satisfies it.
    #[test]
    fn verify_full_requires_exactly_one_url_sslmode_verify_full_for_a_remote_host() {
        let tls = database_tls("verify-full", None);
        for url in [
            REMOTE_VERIFY_FULL,
            "postgres://user:password@db.example:6543/share?sslmode=verify-full",
            "postgres://user:password@db.example/share?application_name=node&sslmode=verify-full",
            // The driver reads the mode case-insensitively and in either spelling.
            "postgres://user:password@db.example/share?sslmode=VERIFY-FULL",
            "postgres://user:password@db.example/share?ssl-mode=verify-full",
            "postgres://user:password@10.0.0.5/share?sslmode=verify-full",
            "postgres://user:password@[2001:db8::1]/share?sslmode=verify-full",
        ] {
            assert_eq!(tls.validate_for_postgres(url), Ok(()), "{url}");
        }
        for url in [
            "postgresql://user:password@db.example/share",
            "postgresql://user:password@db.example/share?sslmode=require",
            "postgresql://user:password@db.example/share?sslmode=verify-ca",
            "postgresql://user:password@db.example/share?sslmode=prefer",
            "postgresql://user:password@db.example/share?sslmode=disable",
            "postgresql://user:password@db.example/share?sslmode=verify-full&sslmode=require",
            "postgresql://user:password@db.example/share?sslmode=verify-full&sslmode=verify-full",
            "postgresql://user:password@db.example/share?sslmode=verify-full&ssl-mode=disable",
            // A percent-encoded key is the key the driver reads.
            "postgresql://user:password@db.example/share?sslmode=verify-full&ssl%6Dode=disable",
            // A `host` parameter replaces the URL host.
            "postgresql://user:password@localhost/share?host=db.example",
            "postgresql://user:password@localhost.example/share",
            "postgresql://user:password@127.0.0.1.example/share",
        ] {
            assert!(tls.validate_for_postgres(url).is_err(), "{url}");
        }
        assert_eq!(
            tls.validate_for_postgres("postgresql://user:password@db.example/share"),
            Err("database.tls.sslmode = \"verify-full\" requires the database URL to carry exactly one sslmode=verify-full")
        );
    }

    #[test]
    fn verify_full_refuses_a_url_trust_root_and_unsupported_tls_parameters() {
        let tls = database_tls("verify-full", None);
        for parameter in [
            "sslrootcert=/tmp/other.pem",
            "ssl-root-cert=/tmp/other.pem",
            "ssl-ca=/tmp/other.pem",
            "sslpassword=secret",
            "sslcrl=/tmp/crl.pem",
            "sslcrldir=/tmp/crl",
            "hostaddr=10.0.0.1",
            "ssl%72ootcert=/tmp/other.pem",
        ] {
            for host in ["db.example", "localhost"] {
                let url = format!(
                    "postgresql://user:password@{host}/share?sslmode=verify-full&{parameter}"
                );
                assert!(tls.validate_for_postgres(&url).is_err(), "{url}");
            }
        }
    }

    /// Client-certificate authentication (mTLS) is allowed under
    /// `verify-full`.
    #[test]
    fn verify_full_accepts_a_client_certificate_url() {
        let tls = database_tls("verify-full", None);
        for url in [
            "postgresql://node@db.example/share?sslmode=verify-full&sslcert=/run/tinycloud/client.pem&sslkey=/run/tinycloud/client.key",
            "postgresql://node@db.example/share?ssl-cert=/run/tinycloud/client.pem&ssl-key=/run/tinycloud/client.key&sslmode=verify-full",
        ] {
            assert_eq!(tls.validate_for_postgres(url), Ok(()), "{url}");
        }
        let config = Config {
            database: DatabaseConfig {
                tls: tls.clone(),
                ..DatabaseConfig::default()
            },
            ..node_on(
                "postgresql://node@db.example/share?sslmode=verify-full&sslcert=/run/tinycloud/client.pem&sslkey=/run/tinycloud/client.key",
                ShareEmailConfig::default(),
            )
        };
        assert_eq!(
            resolve(&config).map(|resolved| resolved.database.tls),
            Ok(tls)
        );
    }

    /// A connection that never leaves the host needs no TLS under
    /// `verify-full`: loopback names and addresses and unix sockets, in each
    /// form the driver reads.
    #[test]
    fn verify_full_exempts_loopback_and_unix_socket_targets() {
        let tls = database_tls("verify-full", None);
        for url in [
            "postgres://user:password@localhost/share",
            "postgres://user:password@LOCALHOST:5433/share",
            "postgres://user:password@localhost./share",
            "postgres://user:password@127.0.0.1/share",
            "postgres://user:password@127.4.5.6:6000/share?sslmode=disable",
            "postgres://user:password@[::1]/share",
            "postgres://user:password@[::ffff:127.0.0.1]/share",
            "postgres://user:password@%2Fvar%2Frun%2Fpostgresql/share",
            "postgres://user:password@%2Ftmp:5433/share?sslmode=disable",
            "postgres:///share?host=/var/run/postgresql",
            "postgres://user:password@db.example/share?host=/var/run/postgresql",
            "postgres://user:password@db.example/share?host=localhost",
        ] {
            assert_eq!(tls.validate_for_postgres(url), Ok(()), "{url}");
            let config = Config {
                database: DatabaseConfig {
                    tls: tls.clone(),
                    ..DatabaseConfig::default()
                },
                ..node_on(url, ShareEmailConfig::default())
            };
            assert!(resolve(&config).is_ok(), "{url}");
        }
    }

    /// Only `disabled` and `verify-full` exist, so a weaker mode is never
    /// configured in the belief that it is enforced.
    #[test]
    fn database_tls_refuses_every_other_sslmode() {
        for sslmode in [
            "require",
            "verify-ca",
            "prefer",
            "allow",
            "disable",
            "Verify-Full",
            "verify_full",
            "",
        ] {
            let tls = database_tls(sslmode, None);
            for url in [REMOTE_VERIFY_FULL, "postgres://user@localhost/share"] {
                assert_eq!(
                    tls.validate_for_postgres(url),
                    Err("database.tls.sslmode must be \"disabled\" or \"verify-full\""),
                    "{sslmode} {url}"
                );
            }
            let config = Config {
                database: DatabaseConfig {
                    tls,
                    ..DatabaseConfig::default()
                },
                ..node_on(REMOTE_VERIFY_FULL, ShareEmailConfig::default())
            };
            assert!(resolve(&config)
                .unwrap_err()
                .contains("database.tls.sslmode must be"));
        }
    }

    #[test]
    fn database_tls_root_cert_path_must_be_an_existing_file() {
        let file = NamedTempFile::new().expect("temporary CA bundle");
        let path = file.path().display().to_string();
        let directory = tempfile::tempdir().unwrap();
        for sslmode in ["verify-full", "disabled"] {
            assert_eq!(
                database_tls(sslmode, Some(&path)).validate_for_postgres(REMOTE_VERIFY_FULL),
                Ok(())
            );
            for missing in [
                "/tmp/tinycloud-no-such-ca-bundle.pem",
                "   ",
                "",
                &directory.path().display().to_string(),
            ] {
                assert_eq!(
                    database_tls(sslmode, Some(missing)).validate_for_postgres(REMOTE_VERIFY_FULL),
                    Err("database.tls.root_cert_path must name an existing file"),
                    "{sslmode} {missing:?}"
                );
            }
        }
    }

    /// The enforced policy reaches the driver: a remote target is set to
    /// `verify-full` whatever the URL parsed to; a local one, or no policy,
    /// leaves the parsed options as they were.
    #[test]
    fn verify_full_policy_is_set_on_the_driver_options_for_remote_targets() {
        use tinycloud_core::sea_orm::sqlx::postgres::{PgConnectOptions, PgSslMode};
        let enforce = database_tls("verify-full", None);
        let options: PgConnectOptions = "postgres://user@db.example/share?sslmode=require"
            .parse()
            .unwrap();
        assert!(matches!(
            enforce.apply_to_postgres(options.clone()).get_ssl_mode(),
            PgSslMode::VerifyFull
        ));
        assert!(matches!(
            DatabaseTlsConfig::default()
                .apply_to_postgres(options)
                .get_ssl_mode(),
            PgSslMode::Require
        ));
        for url in [
            "postgres://user@127.0.0.1/share?sslmode=disable",
            "postgres://user@localhost/share?sslmode=disable",
            "postgres://user@%2Ftmp/share?sslmode=disable",
        ] {
            let options: PgConnectOptions = url.parse().unwrap();
            assert!(
                matches!(
                    enforce.apply_to_postgres(options).get_ssl_mode(),
                    PgSslMode::Disable
                ),
                "{url}"
            );
        }
    }

    /// Share email places no requirement on the node's database connection:
    /// enabled on PostgreSQL with no TLS policy at all, it resolves, and the
    /// policy stays off.
    #[cfg(not(feature = "mounted-fixture"))]
    #[test]
    fn share_email_on_postgres_without_a_tls_policy_resolves() {
        let (share_email, _bundle) = share_email_v2();
        for url in [
            "postgresql://user:password@db.example/share",
            "postgresql://user:password@db.example/share?sslmode=require",
            REMOTE_VERIFY_FULL,
        ] {
            let resolved = resolve(&node_on(url, share_email.clone())).unwrap();
            assert!(resolved.share_email.enabled);
            assert_eq!(resolved.database.tls, DatabaseTlsConfig::default(), "{url}");
        }
        // The share email validation itself still runs.
        let mut incomplete = share_email.clone();
        incomplete.issuer_vct = "opencredentials.email/test".into();
        assert!(resolve(&node_on(REMOTE_VERIFY_FULL, incomplete)).is_err());
    }

    /// With share email enabled the database policy is enforced exactly as
    /// without it.
    #[cfg(not(feature = "mounted-fixture"))]
    #[test]
    fn database_tls_is_enforced_the_same_with_share_email_enabled() {
        let (share_email, _bundle) = share_email_v2();
        for enabled in [true, false] {
            let mut share_email = share_email.clone();
            share_email.enabled = enabled;
            let mut config = node_on("postgresql://user:password@db.example/share", share_email);
            config.database.tls = database_tls("verify-full", None);
            assert!(resolve(&config)
                .unwrap_err()
                .contains("requires the database URL to carry exactly one sslmode=verify-full"));
            config.storage.database = Some(REMOTE_VERIFY_FULL.into());
            assert!(resolve(&config).is_ok(), "{enabled}");
        }
    }

    #[cfg(not(feature = "mounted-fixture"))]
    #[test]
    fn v2_validation_succeeds_without_legacy_authority_material() {
        let (config, _trust_bundle) = share_email_v2();
        assert!(
            config.validate_v2().is_ok(),
            "v2 validation must not require the legacy authority_material_path"
        );
        assert!(
            config.validate().is_err(),
            "full legacy v1 validation must still require authority_material_path"
        );
    }

    /// On a node whose database is not PostgreSQL a `[database.tls]` block,
    /// even an invalid one, is ignored and logged.
    #[test]
    fn a_non_postgres_node_ignores_database_tls_with_a_warning() {
        for database in ["sqlite::memory:", "mysql://user@db.example/tinycloud"] {
            for tls in [
                database_tls("verify-full", None),
                database_tls("verify-full", Some("/tmp/tinycloud-no-such-ca-bundle.pem")),
                database_tls("require", None),
            ] {
                let mut config = node_on(database, ShareEmailConfig::default());
                config.database.tls = tls;
                let (resolved, warnings) = notices_of(|| resolve(&config));
                assert!(resolved.is_ok(), "{database}: {resolved:?}");
                assert!(
                    warnings
                        .contains("database.tls is ignored: the node database is not PostgreSQL"),
                    "{warnings}"
                );
            }
            let (resolved, warnings) =
                notices_of(|| resolve(&node_on(database, ShareEmailConfig::default())));
            assert!(resolved.is_ok());
            assert!(!warnings.contains("database.tls"), "{warnings}");
        }
    }

    /// Share email enabled on SQLite with the deprecated `postgres_tls` set
    /// used to be refused; it now resolves, the setting ignored with a
    /// warning, and the node's database works.
    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn share_email_on_sqlite_with_postgres_tls_set_resolves_and_connects() {
        use tinycloud_core::sea_orm::{ConnectionTrait as _, DbBackend, Statement};
        let (mut share_email, _bundle) = share_email_v2();
        share_email.postgres_tls.sslmode = "verify-full".into();
        let config = node_on("sqlite::memory:", share_email);
        let (resolved, warnings) = notices_of(|| resolve(&config));
        let resolved = resolved.unwrap();
        assert!(resolved.share_email.enabled);
        assert!(
            warnings.contains("share_email.postgres_tls is deprecated"),
            "{warnings}"
        );
        assert!(warnings.contains("database.tls is ignored"), "{warnings}");
        let connection = crate::connect_database(&resolved).await.unwrap();
        let row = connection
            .query_one(Statement::from_string(DbBackend::Sqlite, "SELECT 1 AS one"))
            .await
            .unwrap()
            .expect("one row");
        assert_eq!(row.try_get::<i32>("", "one").unwrap(), 1);
    }

    /// `share_email.postgres_tls` is a deprecated alias: with `database.tls`
    /// at its default it is copied there, whether or not share email is
    /// enabled, with a deprecation notice.
    #[cfg(not(feature = "mounted-fixture"))]
    #[test]
    fn the_deprecated_share_email_alias_configures_database_tls() {
        let root = NamedTempFile::new().expect("temporary CA bundle");
        let root = root.path().display().to_string();
        let (enabled, _bundle) = share_email_v2();
        for share_email in [enabled, ShareEmailConfig::default()] {
            for legacy in [
                database_tls("verify-full", None),
                database_tls("verify-full", Some(&root)),
                database_tls("disabled", Some(&root)),
            ] {
                let mut share_email = share_email.clone();
                share_email.postgres_tls = ShareEmailPostgresTlsConfig {
                    sslmode: legacy.sslmode.clone(),
                    root_cert_path: legacy.root_cert_path.clone(),
                };
                let config = node_on(REMOTE_VERIFY_FULL, share_email);
                let (resolved, warnings) = notices_of(|| resolve(&config));
                assert_eq!(resolved.unwrap().database.tls, legacy);
                assert!(
                    warnings.contains("share_email.postgres_tls is deprecated"),
                    "{warnings}"
                );
            }
        }
        // The alias is validated as database.tls is.
        let mut config = node_on(
            "postgresql://user:password@db.example/share",
            ShareEmailConfig::default(),
        );
        config.share_email.postgres_tls.sslmode = "verify-full".into();
        assert!(resolve(&config)
            .unwrap_err()
            .contains("requires the database URL to carry exactly one sslmode=verify-full"));
        config.share_email.postgres_tls.sslmode = "require".into();
        config.storage.database = Some(REMOTE_VERIFY_FULL.into());
        assert!(resolve(&config)
            .unwrap_err()
            .contains("database.tls.sslmode must be"));
        // Nothing set: no warning.
        let (resolved, warnings) =
            notices_of(|| resolve(&node_on(REMOTE_VERIFY_FULL, ShareEmailConfig::default())));
        assert_eq!(resolved.unwrap().database.tls, DatabaseTlsConfig::default());
        assert!(!warnings.contains("postgres_tls"), "{warnings}");
    }

    /// Both set: equal is a deprecation notice; different, `database.tls`
    /// wins with a notice, unless the alias asks for `verify-full` and
    /// `database.tls` does not, which is refused.
    #[test]
    fn database_tls_wins_over_a_differing_alias_unless_it_drops_verify_full() {
        let first = NamedTempFile::new().unwrap();
        let first = first.path().display().to_string();
        let second = NamedTempFile::new().unwrap();
        let second = second.path().display().to_string();
        let with = |database: DatabaseTlsConfig, legacy: DatabaseTlsConfig| {
            let mut config = node_on(REMOTE_VERIFY_FULL, ShareEmailConfig::default());
            config.database.tls = database;
            config.share_email.postgres_tls = ShareEmailPostgresTlsConfig {
                sslmode: legacy.sslmode,
                root_cert_path: legacy.root_cert_path,
            };
            notices_of(|| resolve(&config))
        };
        let (resolved, warnings) = with(
            database_tls("verify-full", Some(&first)),
            database_tls("verify-full", Some(&first)),
        );
        assert_eq!(
            resolved.unwrap().database.tls,
            database_tls("verify-full", Some(&first))
        );
        assert!(warnings.contains("repeats database.tls"), "{warnings}");
        for (database, legacy) in [
            (
                database_tls("verify-full", Some(&first)),
                database_tls("verify-full", Some(&second)),
            ),
            (
                database_tls("verify-full", None),
                database_tls("verify-full", Some(&second)),
            ),
            (
                database_tls("verify-full", Some(&first)),
                database_tls("disabled", Some(&second)),
            ),
            (
                database_tls("disabled", Some(&first)),
                database_tls("disabled", Some(&second)),
            ),
        ] {
            let (resolved, warnings) = with(database.clone(), legacy);
            assert_eq!(resolved.unwrap().database.tls, database);
            assert!(warnings.contains("database.tls is used"), "{warnings}");
        }
        let (resolved, _) = with(
            database_tls("disabled", Some(&first)),
            database_tls("verify-full", None),
        );
        assert!(resolved
            .unwrap_err()
            .contains("share_email.postgres_tls (deprecated) sets sslmode = \"verify-full\" but database.tls does not"));
    }

    /// Against the PostgreSQL test server: share email enabled with no TLS
    /// policy, and a `verify-full` policy on a loopback or socket URL with no
    /// `sslmode`, each resolve, and the main and read-audit pools connect.
    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn postgres_pools_connect_under_the_database_tls_policy() {
        use tinycloud_core::sea_orm::{ConnectionTrait as _, DbBackend, Statement};
        const TEST: &str = "postgres_pools_connect_under_the_database_tls_policy";
        let Some(url) = crate::test_support::postgres_test_url(TEST) else {
            return;
        };
        let (share_email, _bundle) = share_email_v2();
        let options: tinycloud_core::sea_orm::sqlx::postgres::PgConnectOptions =
            url.parse().unwrap();
        let mut policies = vec![DatabaseTlsConfig::default()];
        if is_local_postgres_target(&options) {
            policies.push(database_tls("verify-full", None));
        }
        for tls in policies {
            let mut config = node_on(&url, share_email.clone());
            config.database.tls = tls.clone();
            config.database.read_audit_connections = 1;
            let resolved = resolve(&config).unwrap();
            assert_eq!(resolved.database.tls, tls);
            let main = crate::connect_database(&resolved).await.unwrap();
            let audit = crate::connect_read_audit_pool(&resolved)
                .await
                .unwrap()
                .expect("a PostgreSQL read-audit pool");
            for pool in [&main, &audit] {
                let row = pool
                    .query_one(Statement::from_string(
                        DbBackend::Postgres,
                        "SELECT 1 AS one",
                    ))
                    .await
                    .unwrap()
                    .expect("one row");
                assert_eq!(row.try_get::<i32>("", "one").unwrap(), 1, "{tls:?}");
            }
        }
    }

    /// Against a TLS PostgreSQL server that requires a client certificate
    /// (`TINYCLOUD_TEST_POSTGRES_TLS_URL`, a `verify-full` URL with
    /// `sslcert`/`sslkey`, and `TINYCLOUD_TEST_POSTGRES_TLS_ROOT_CERT`, the
    /// private CA that signed the server certificate): under the
    /// `verify-full` policy with that `root_cert_path`, set directly or
    /// through the deprecated alias, both pools connect over TLS with the
    /// client certificate; without the private root the server certificate
    /// does not verify. Skipped when either is unset.
    #[cfg(not(feature = "mounted-fixture"))]
    #[tokio::test]
    async fn postgres_pools_connect_with_a_client_certificate_and_a_private_root() {
        use tinycloud_core::sea_orm::{ConnectionTrait as _, DbBackend, Statement};
        let (Ok(url), Ok(root)) = (
            std::env::var("TINYCLOUD_TEST_POSTGRES_TLS_URL"),
            std::env::var("TINYCLOUD_TEST_POSTGRES_TLS_ROOT_CERT"),
        ) else {
            eprintln!("skipping: TINYCLOUD_TEST_POSTGRES_TLS_URL or _ROOT_CERT is unset");
            return;
        };
        let (share_email, _bundle) = share_email_v2();
        let direct = {
            let mut config = node_on(&url, share_email.clone());
            config.database.tls = database_tls("verify-full", Some(&root));
            config
        };
        let alias = {
            let mut config = node_on(&url, share_email.clone());
            config.share_email.postgres_tls.sslmode = "verify-full".into();
            config.share_email.postgres_tls.root_cert_path = Some(root.clone());
            config
        };
        for mut config in [direct, alias] {
            config.database.read_audit_connections = 1;
            let resolved = resolve(&config).unwrap();
            assert_eq!(
                resolved.database.tls,
                database_tls("verify-full", Some(&root))
            );
            let main = crate::connect_database(&resolved).await.unwrap();
            let audit = crate::connect_read_audit_pool(&resolved)
                .await
                .unwrap()
                .expect("a PostgreSQL read-audit pool");
            for pool in [&main, &audit] {
                let row = pool
                    .query_one(Statement::from_string(
                        DbBackend::Postgres,
                        "SELECT ssl, client_dn IS NOT NULL AND client_dn <> '' AS client_cert \
                         FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
                    ))
                    .await
                    .unwrap()
                    .expect("this connection's TLS row");
                assert!(row.try_get::<bool>("", "ssl").unwrap());
                assert!(row.try_get::<bool>("", "client_cert").unwrap());
            }
        }
        let mut no_root = node_on(&url, share_email);
        no_root.database.tls = database_tls("verify-full", None);
        let resolved = resolve(&no_root).unwrap();
        assert!(crate::connect_database(&resolved).await.is_err());
    }

    #[test]
    fn links_origin_defaults_to_the_public_api_and_reads_from_configuration() {
        let defaults = ShareEmailConfig::default();
        assert_eq!(defaults.links_origin, "https://api.tinycloud.xyz");
        assert!(!defaults.links_origin_allow_private);
        assert!(defaults.validate_links_origin().is_ok());

        let empty: ShareEmailConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(empty.links_origin, "https://api.tinycloud.xyz");
        assert!(!empty.links_origin_allow_private);
        let set: ShareEmailConfig = serde_json::from_value(serde_json::json!({
            "links_origin": "https://links.example.org:8443",
            "links_origin_allow_private": true,
        }))
        .unwrap();
        assert_eq!(set.links_origin, "https://links.example.org:8443");
        assert!(set.links_origin_allow_private);
    }

    #[test]
    fn links_origin_must_be_https_host_and_port_and_a_public_host() {
        let with = |origin: &str, allow_private: bool| ShareEmailConfig {
            links_origin: origin.into(),
            links_origin_allow_private: allow_private,
            ..ShareEmailConfig::default()
        };
        for refused in [
            "",
            "http://api.tinycloud.xyz",
            "https://api.tinycloud.xyz/",
            "https://api.tinycloud.xyz/v1",
            "https://api.tinycloud.xyz?x=1",
            "https://api.tinycloud.xyz#x",
            "https://user@api.tinycloud.xyz",
            "https://127.0.0.1",
            "https://10.1.2.3:8443",
            "https://169.254.169.254",
            "https://100.64.0.1",
            "https://[::1]",
            "https://localhost",
        ] {
            assert!(
                with(refused, false).validate_links_origin().is_err(),
                "{refused}"
            );
        }
        // The self-host flag admits a private host, never a malformed value.
        assert!(with("https://10.1.2.3:8443", true)
            .validate_links_origin()
            .is_ok());
        assert!(with("https://localhost", true)
            .validate_links_origin()
            .is_ok());
        assert!(with("https://10.1.2.3/v1", true)
            .validate_links_origin()
            .is_err());
        assert!(with("http://10.1.2.3", true)
            .validate_links_origin()
            .is_err());
    }

    #[test]
    fn links_origin_with_a_trailing_dot_is_refused_at_load() {
        for origin in [
            "https://api.tinycloud.xyz.",
            "https://links.example.org.:8443",
        ] {
            for allow_private in [false, true] {
                let config = ShareEmailConfig {
                    links_origin: origin.into(),
                    links_origin_allow_private: allow_private,
                    ..ShareEmailConfig::default()
                };
                assert!(config.validate_links_origin().is_err(), "{origin}");
            }
        }
    }

    #[test]
    fn links_origin_host_that_resolves_to_a_private_address_is_refused() {
        let config = |allow_private| ShareEmailConfig {
            links_origin: "https://links.example.org".into(),
            links_origin_allow_private: allow_private,
            ..ShareEmailConfig::default()
        };
        let private = |_: &str, _: u16| Some(vec!["10.0.0.9".parse().unwrap()]);
        let mixed = |_: &str, _: u16| {
            Some(vec![
                "93.184.216.34".parse().unwrap(),
                "169.254.169.254".parse().unwrap(),
            ])
        };
        let public = |_: &str, _: u16| Some(vec!["93.184.216.34".parse().unwrap()]);
        assert!(config(false).validate_links_origin_with(&private).is_err());
        assert!(config(false).validate_links_origin_with(&mixed).is_err());
        assert!(config(false).validate_links_origin_with(&public).is_ok());
        assert!(config(true).validate_links_origin_with(&private).is_ok());
    }

    #[test]
    fn the_node_refuses_to_start_with_an_invalid_links_origin() {
        let mut config = Config::default();
        assert!(crate::resolve_runtime_config(&config).is_ok());
        for invalid in [
            "http://api.tinycloud.xyz",
            "https://api.tinycloud.xyz/links",
            "https://127.0.0.1",
        ] {
            config.share_email.links_origin = invalid.into();
            assert!(crate::resolve_runtime_config(&config).is_err(), "{invalid}");
        }
        config.share_email.links_origin = "https://127.0.0.1".into();
        config.share_email.links_origin_allow_private = true;
        assert!(crate::resolve_runtime_config(&config).is_ok());
    }

    #[test]
    fn mysql_accepts_delete_recording_and_the_count_worker_at_boot() {
        let mut config = Config::default();
        config.storage.database = Some("mysql://localhost/unused".into());
        assert!(crate::resolve_runtime_config(&config).is_ok());
        config.kv_erasure.mode = KvErasureMode::DryRun;
        crate::resolve_runtime_config(&config).unwrap();
    }
}

#[cfg(test)]
mod pr3_tests {
    use super::*;

    #[test]
    fn database_read_url_redaction_default_pool_and_tls_validation() {
        let mut config = Config::default();
        assert!(config.database.read_url.is_none());
        assert_eq!(config.database.read_max_connections, 2);
        assert!(config.cache.auth_graph_enabled);
        assert_eq!(config.cache.auth_graph_max_bytes, 64 * 1024 * 1024);

        let secret = "super-secret-replica-password";
        config.database.read_url = Some(format!(
            "postgresql://reader:{secret}@replica.example/tinycloud?sslmode=verify-full"
        ));
        let debug = format!("{:?}", config.database);
        assert!(!debug.contains(secret), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        let json = serde_json::to_string(&config.database).unwrap();
        assert!(!json.contains(secret), "{json}");
        assert!(!json.contains("read_url"), "{json}");

        config.storage.database =
            Some("postgresql://node@primary.example/tinycloud?sslmode=verify-full".into());
        config.database.tls.sslmode = "verify-full".into();
        config.database.read_url = Some("   ".into());
        assert!(config.resolve_database_tls().is_err());
        config.database.read_url = Some("mysql://reader@replica.example/tinycloud".into());
        assert!(config.resolve_database_tls().is_err());
        config.database.read_url = Some("postgresql://reader@replica.example/tinycloud".into());
        assert!(config.resolve_database_tls().is_err());
        config.database.read_url =
            Some("postgresql://reader@replica.example/tinycloud?sslmode=verify-full".into());
        assert!(config.resolve_database_tls().is_ok());

        config.database.read_max_connections = 0;
        assert!(config.database.validate().is_err());
        config.database.read_max_connections = 65;
        assert!(config.database.validate().is_err());
        config.database.read_max_connections = 2;
        assert!(config.database.validate().is_ok());

        config.invocation_replay.read_batch_linger_ms = 51;
        assert!(config.validate_invocation_replay().is_err());
        config.invocation_replay.read_batch_linger_ms = 5;
        config.invocation_replay.read_batch_max_size = 0;
        assert!(config.validate_invocation_replay().is_err());
        config.invocation_replay.read_batch_max_size = 64;
        assert!(config.validate_invocation_replay().is_ok());
    }
}
