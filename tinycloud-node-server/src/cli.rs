use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use serde_json::Value;
use std::{
    fs,
    future::Future,
    io::{self, Write},
    path::PathBuf,
};

use crate::{
    link::{
        auth::{MAX_DELEGATION_DAYS, MIN_DELEGATION_DAYS},
        commands::{
            AuthArgs, EnableArgs, LinkStatusReport, RevokeArgs, StartUrlArgs, WaitAuthArgs,
        },
    },
    node_control::{key_provider::AdoptSelector, paths::Profile, service},
    runtime,
    tunnel::commands::{TunnelEnableArgs, TunnelStatusReport},
};

#[derive(Debug, Parser)]
#[command(name = "tinycloud-node", version, disable_help_subcommand = true)]
pub struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the server in foreground mode.
    Serve(ServeArgs),
    /// Node service management and diagnostics.
    Node(NodeArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Base config file to load.
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct NodeArgs {
    #[command(subcommand)]
    command: NodeCommand,
}

#[derive(Debug, Args)]
struct DeletionLedgerArgs {
    #[command(subcommand)]
    command: DeletionLedgerCommand,
}

#[derive(Debug, Subcommand)]
enum DeletionLedgerCommand {
    /// Re-apply the deletion ledger to the database (seed NULL, state
    /// `deleted`). Idempotent.
    Replay(ReplayArgs),
    /// Snapshot the deletion ledger and upload a verified backup to the
    /// configured `[encryption_network.deletion_ledger_backup]` store.
    Backup(DeletionLedgerBackupArgs),
    /// Verify the latest off-CVM deletion-ledger backup without SSH
    /// (checks manifest schema, SHA-256, bytes, lines, and operations).
    VerifyBackup(DeletionLedgerConfigArgs),
    /// Download, verify, and atomically write the latest backup to the
    /// deletion ledger path. Run with the node stopped.
    RestoreBackup(RestoreBackupArgs),
}

#[derive(Debug, Args)]
struct ReplayArgs {
    /// Base config file to load (the database comes from its storage section).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Ledger file; defaults to `encryption_network.deletion_ledger_path`.
    #[arg(long)]
    ledger: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct DeletionLedgerConfigArgs {
    /// Base config file to load.
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct DeletionLedgerBackupArgs {
    /// Base config file to load.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Ledger file; defaults to `encryption_network.deletion_ledger_path`.
    #[arg(long)]
    ledger: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct RestoreBackupArgs {
    /// Base config file to load.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Destination path; defaults to `encryption_network.deletion_ledger_path`.
    #[arg(long)]
    output: Option<PathBuf>,

    /// Overwrite an existing non-empty destination file.
    #[arg(long)]
    force: bool,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct PurgeLedgerArgs {
    #[command(subcommand)]
    command: PurgeLedgerCommand,
}

#[derive(Debug, Subcommand)]
enum PurgeLedgerCommand {
    /// Verify every purge-ledger record and re-apply it to the database and
    /// stores (restore runbook step 7). Prints counts only. Idempotent.
    Reconcile(PurgeReconcileArgs),
}

#[derive(Debug, Args)]
struct PurgeReconcileArgs {
    /// Base config file to load (database, stores and ledger come from it;
    /// TINYCLOUD_HOST_ID and TINYCLOUD_PURGE_LEDGER_KEYS from the environment).
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Subcommand)]
enum NodeCommand {
    Service(ServiceArgs),
    Status(JsonArgs),
    Logs(LogsArgs),
    Doctor(JsonArgs),
    Key(KeyArgs),
    /// LAN HTTPS via tinycloud.link (claim a `<name>.local.tinycloud.link`
    /// name and manage the LAN TLS listener).
    Link(LinkArgs),
    /// Remote HTTPS via the tinycloud.link tunnel relay (requires an
    /// existing `link enable`d name).
    Tunnel(TunnelArgs),
    /// The append-only ledger of deleted encryption keys.
    DeletionLedger(DeletionLedgerArgs),
    /// The space purge ledger (TC-2871).
    PurgeLedger(PurgeLedgerArgs),
    /// The SQL-store shadow copy (TC-1491).
    SqlStore(SqlStoreArgs),
}

#[derive(Debug, Args)]
struct SqlStoreArgs {
    #[command(subcommand)]
    command: SqlStoreCommand,
}

#[derive(Debug, Subcommand)]
enum SqlStoreCommand {
    /// Restore a sample of allowlisted databases from their published
    /// frontier and compare each with Postgres at the same revision. Prints
    /// a per-database report; fails when any database is `mismatch` or
    /// `unreadable`.
    RestoreCheck(RestoreCheckArgs),
}

#[derive(Debug, Args)]
struct RestoreCheckArgs {
    /// Base config file to load (database, stores and `[sql_store] spaces`
    /// come from it).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Databases to check, chosen uniformly over the allowlisted spaces.
    #[arg(long, default_value_t = 10)]
    sample: usize,

    /// Seed for the sample (a fixed seed checks the same databases again).
    #[arg(long)]
    seed: Option<u64>,

    /// Scratch directory; defaults to `{content_dir}/sql-store-restore-check`.
    #[arg(long = "scratch-dir")]
    scratch_dir: Option<PathBuf>,

    /// Bytes the scratch copies may hold at once; defaults to
    /// `[sql_store] spool_cap`.
    #[arg(long = "scratch-bytes")]
    scratch_bytes: Option<u64>,

    /// Write the run's metrics to this Prometheus textfile.
    #[arg(long = "metrics-file")]
    metrics_file: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct ServiceArgs {
    #[command(subcommand)]
    command: ServiceCommand,
}

#[derive(Debug, Subcommand)]
enum ServiceCommand {
    Install(InstallArgs),
    Uninstall,
    Start,
    Stop,
    Restart,
    Status(JsonArgs),
}

#[derive(Debug, Args, Default)]
struct InstallArgs {
    /// Write a configuration with encryption at rest off. Personal profiles
    /// (macOS user, Linux user) otherwise turn it on, with the at-rest root
    /// kept by the node's key provider. Applies to the configuration this
    /// install writes; an existing configuration is left as it is.
    #[arg(long = "no-encryption-at-rest")]
    no_encryption_at_rest: bool,
}

#[derive(Debug, Args)]
struct KeyArgs {
    #[command(subcommand)]
    command: KeyCommand,
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// Write a passphrase-sealed bundle of the node identity and, when kept
    /// by the key provider, the at-rest root.
    Backup(BackupArgs),
    Export(JsonArgs),
    /// Restore a `node key backup` bundle into the key provider: the node
    /// identity and the at-rest root it carries. Run with the node stopped.
    Restore(RestoreArgs),
    /// Move local encrypted node keys into macOS Keychain (per-node iCloud
    /// recovery slot). Run with the node stopped.
    MigrateKeychain(JsonArgs),
    /// List per-node recovery keys stored in macOS Keychain for this app.
    ListIcloud(JsonArgs),
    /// Adopt an existing macOS Keychain recovery key into this clean node
    /// directory ("Move my node to this Mac"). Run with the node stopped.
    AdoptIcloud(AdoptIcloudArgs),
}

#[derive(Debug, Args, Default)]
struct AdoptIcloudArgs {
    /// Node DID of the synced recovery slot to adopt.
    #[arg(long = "node-did")]
    node_did: Option<String>,

    /// Per-node recovery slot ID to adopt.
    #[arg(long = "node-id")]
    node_id: Option<String>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct LinkArgs {
    #[command(subcommand)]
    command: LinkCommand,
}

#[derive(Debug, Subcommand)]
enum LinkCommand {
    /// Claim `<name>.local.tinycloud.link` and provision a real TLS cert.
    Enable(LinkEnableArgs),
    /// Delete the claim and remove local link state.
    Disable(ConfigJsonArgs),
    /// Show the current link state.
    Status(ConfigJsonArgs),
    /// Renew the cert (and re-claim on IP change).
    Renew(ConfigJsonArgs),
    /// Print an OpenKey authorization URL and verification code.
    StartUrl(LinkStartUrlArgs),
    /// Wait for OpenKey authorization approval and persist auth.json.
    WaitAuth(LinkWaitAuthArgs),
    /// Authorize this node with tinycloud.link via OpenKey.
    Auth(LinkAuthArgs),
    /// Revoke this node's OpenKey delegation and remove local auth.json.
    Revoke(LinkRevokeArgs),
}

fn parse_delegation_days(raw: &str) -> Result<u16, String> {
    let value: u16 = raw.parse().map_err(|_| {
        format!(
            "invalid delegation days `{raw}`: expected integer {MIN_DELEGATION_DAYS}..={MAX_DELEGATION_DAYS}"
        )
    })?;
    if !(MIN_DELEGATION_DAYS..=MAX_DELEGATION_DAYS).contains(&value) {
        return Err(format!(
            "delegation days `{value}` must be between {MIN_DELEGATION_DAYS} and {MAX_DELEGATION_DAYS}"
        ));
    }
    Ok(value)
}

#[derive(Debug, Args, Default)]
struct LinkEnableArgs {
    /// Name label to claim under `local.tinycloud.link` (defaults to a generated `tc-<12 base32>` label).
    name: Option<String>,

    /// Override the link service base URL (default: https://api.tinycloud.link).
    #[arg(long = "service-url")]
    service_url: Option<String>,

    /// Bind address for the LAN TLS listener (default: 0.0.0.0:8443).
    #[arg(long)]
    bind: Option<String>,

    /// Requested OpenKey delegation lifetime in days (1-3650, default: 365).
    #[arg(long, value_parser = parse_delegation_days)]
    days: Option<u16>,

    /// Do not block waiting for browser approval if authorization is needed.
    #[arg(long = "no-wait")]
    no_wait: bool,

    /// Base config file to load (defaults to the installed node service config).
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args, Default)]
struct LinkStartUrlArgs {
    /// Optional name label to pre-fill in the authorization prompt.
    #[arg(long)]
    name: Option<String>,

    /// Requested OpenKey delegation lifetime in days (1-3650, default: 365).
    #[arg(long, value_parser = parse_delegation_days)]
    days: Option<u16>,

    /// Request renewal of an existing OpenKey delegation.
    #[arg(long)]
    renew: bool,

    /// Override the link service base URL (default: https://api.tinycloud.link).
    #[arg(long = "service-url")]
    service_url: Option<String>,

    /// Base config file to load (defaults to the installed node service config).
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args, Default)]
struct LinkWaitAuthArgs {
    /// Override the link service base URL (default: https://api.tinycloud.link).
    #[arg(long = "service-url")]
    service_url: Option<String>,

    /// Previous delegation CID to wait past during renewal.
    #[arg(long = "previous-cid")]
    previous_cid: Option<String>,

    /// Maximum seconds to wait for approval (default: 900).
    #[arg(long)]
    timeout: Option<u64>,

    /// Base config file to load (defaults to the installed node service config).
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args, Default)]
struct LinkAuthArgs {
    /// Optional name label to pre-fill in the authorization prompt.
    #[arg(long)]
    name: Option<String>,

    /// Requested OpenKey delegation lifetime in days (1-3650, default: 365).
    #[arg(long, value_parser = parse_delegation_days)]
    days: Option<u16>,

    /// Force renewal even if an active delegation already exists.
    #[arg(long)]
    renew: bool,

    /// Do not block waiting for browser approval if authorization is needed.
    #[arg(long = "no-wait")]
    no_wait: bool,

    /// Maximum seconds to wait for approval (default: 900).
    #[arg(long)]
    timeout: Option<u64>,

    /// Override the link service base URL (default: https://api.tinycloud.link).
    #[arg(long = "service-url")]
    service_url: Option<String>,

    /// Base config file to load (defaults to the installed node service config).
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args, Default)]
struct LinkRevokeArgs {
    /// Override the link service base URL (default: https://api.tinycloud.link).
    #[arg(long = "service-url")]
    service_url: Option<String>,

    /// Base config file to load (defaults to the installed node service config).
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct TunnelArgs {
    #[command(subcommand)]
    command: TunnelCommand,
}

#[derive(Debug, Subcommand)]
enum TunnelCommand {
    /// Enable the outbound tunnel for the name already claimed via `link
    /// enable`.
    Enable(TunnelEnableCliArgs),
    /// Disable the tunnel (the `link` name claim itself is untouched).
    Disable(ConfigJsonArgs),
    /// Show the current tunnel state.
    Status(ConfigJsonArgs),
}

#[derive(Debug, Args, Default)]
struct TunnelEnableCliArgs {
    /// Override the tunnel relay base URL (default: the link service's own
    /// `--service-url`, usually https://api.tinycloud.link).
    #[arg(long = "service-url")]
    service_url: Option<String>,

    /// Requested OpenKey delegation lifetime in days (1-3650, default: 365).
    #[arg(long, value_parser = parse_delegation_days)]
    days: Option<u16>,

    /// Do not block waiting for browser approval if authorization is needed.
    #[arg(long = "no-wait")]
    no_wait: bool,

    /// Base config file to load (defaults to the installed node service config).
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args, Default)]
struct ConfigJsonArgs {
    /// Base config file to load (defaults to the installed node service config).
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args, Default)]
struct JsonArgs {
    /// Emit JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args, Default)]
struct LogsArgs {
    /// Emit JSON.
    #[arg(long)]
    json: bool,

    /// Number of log lines to tail.
    #[arg(long)]
    lines: Option<u32>,
}

#[derive(Debug, Args, Default)]
struct BackupArgs {
    /// Output path for the sealed backup bundle.
    #[arg(long)]
    output: Option<PathBuf>,

    /// Read the passphrase from a file instead of prompting.
    #[arg(long = "passphrase-file")]
    passphrase_file: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args, Default)]
struct RestoreArgs {
    /// The bundle written by `node key backup`.
    bundle: PathBuf,

    /// Read the passphrase from a file instead of prompting.
    #[arg(long = "passphrase-file")]
    passphrase_file: Option<PathBuf>,

    /// Replace a different identity or at-rest root already in the key
    /// provider.
    #[arg(long)]
    force: bool,

    #[command(flatten)]
    json: JsonArgs,
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve(args) => block_on(run_serve(args)),
        Commands::Node(args) => run_node(args),
    }
}

fn block_on<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    rocket::tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime should build")
        .block_on(future)
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    let config_path = args
        .config
        .unwrap_or_else(|| runtime::serve_profile_config_path(Profile::default_for_host()));
    let figment = runtime::serve_config_figment(&config_path)?;
    let config_path = if config_path.is_absolute() {
        config_path
    } else {
        std::env::current_dir()?.join(config_path)
    };
    runtime::launch_with_figment(figment, config_path).await
}

fn run_node(args: NodeArgs) -> Result<()> {
    match args.command {
        NodeCommand::Service(service_args) => run_service(service_args.command),
        NodeCommand::Status(args) => emit_control_json(service::node_status_body()?, args.json),
        NodeCommand::Logs(args) => {
            emit_control_json(service::node_logs_body(args.lines)?, args.json)
        }
        NodeCommand::Doctor(args) => emit_json(&service::node_doctor()?, args.json),
        NodeCommand::Key(args) => run_key(args.command),
        NodeCommand::Link(args) => run_link(args.command),
        NodeCommand::Tunnel(args) => run_tunnel(args.command),
        NodeCommand::DeletionLedger(args) => run_deletion_ledger(args.command),
        NodeCommand::PurgeLedger(args) => run_purge_ledger(args.command),
        NodeCommand::SqlStore(args) => match args.command {
            SqlStoreCommand::RestoreCheck(args) => {
                crate::at_rest::RootEnv::take()?.stash();
                block_on(sql_store_restore_check(args))
            }
        },
    }
}

/// Route link subcommands. All actions link the KeyProvider library in-process
/// (the same model as `node key backup`) so OpenKey node
/// proofs and compact UCANs can be signed with the node's Ed25519 identity.
fn run_link(command: LinkCommand) -> Result<()> {
    match command {
        LinkCommand::Enable(args) => {
            let report = service::node_link_enable(
                EnableArgs {
                    name: args.name,
                    service_url: args.service_url,
                    bind: args.bind,
                    days: args.days,
                    no_wait: args.no_wait,
                },
                args.config.as_deref(),
            )?;
            emit_link_status(&report, args.json.json)
        }
        LinkCommand::Disable(args) => {
            let report = service::node_link_disable(args.config.as_deref())?;
            emit_link_status(&report, args.json.json)
        }
        LinkCommand::Status(args) => {
            let report = service::node_link_status(args.config.as_deref())?;
            emit_link_status(&report, args.json.json)
        }
        LinkCommand::Renew(args) => {
            let report = service::node_link_renew(args.config.as_deref())?;
            emit_link_status(&report, args.json.json)
        }
        LinkCommand::StartUrl(args) => {
            let report = service::node_link_start_url(
                StartUrlArgs {
                    name: args.name,
                    days: args.days,
                    renew: args.renew,
                    service_url: args.service_url,
                },
                args.config.as_deref(),
            )?;
            emit_json(&report, args.json.json)
        }
        LinkCommand::WaitAuth(args) => {
            let report = service::node_link_wait_auth(
                WaitAuthArgs {
                    service_url: args.service_url,
                    previous_cid: args.previous_cid,
                    timeout_secs: args.timeout,
                },
                args.config.as_deref(),
            )?;
            emit_json(&report, args.json.json)
        }
        LinkCommand::Auth(args) => {
            let report = service::node_link_auth(
                AuthArgs {
                    name: args.name,
                    days: args.days,
                    renew: args.renew,
                    no_wait: args.no_wait,
                    timeout_secs: args.timeout,
                    service_url: args.service_url,
                },
                args.config.as_deref(),
            )?;
            emit_json(&report, args.json.json)
        }
        LinkCommand::Revoke(args) => {
            let report = service::node_link_revoke(
                RevokeArgs {
                    service_url: args.service_url,
                },
                args.config.as_deref(),
            )?;
            emit_json(&report, args.json.json)
        }
    }
}

fn emit_link_status(report: &LinkStatusReport, json: bool) -> Result<()> {
    emit_json(report, json)
}

/// Route tunnel subcommands. Unlike `link`, these don't dial the relay
/// themselves — `enable` verifies an active OpenKey delegation and persists
/// `tunnelEnabled` on `link/state.json` (under its existing lock) for
/// `serve`'s tunnel task to read on (re)start. See `tunnel::commands`.
fn run_tunnel(command: TunnelCommand) -> Result<()> {
    match command {
        TunnelCommand::Enable(args) => {
            let report = service::node_tunnel_enable(
                TunnelEnableArgs {
                    service_url: args.service_url,
                    days: args.days,
                    no_wait: args.no_wait,
                },
                args.config.as_deref(),
            )?;
            emit_tunnel_status(&report, args.json.json)
        }
        TunnelCommand::Disable(args) => {
            let report = service::node_tunnel_disable(args.config.as_deref())?;
            emit_tunnel_status(&report, args.json.json)
        }
        TunnelCommand::Status(args) => {
            let report = service::node_tunnel_status(args.config.as_deref())?;
            emit_tunnel_status(&report, args.json.json)
        }
    }
}

fn emit_tunnel_status(report: &TunnelStatusReport, json: bool) -> Result<()> {
    emit_json(report, json)
}

fn run_key(command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Backup(args) => {
            let passphrase = load_passphrase(args.passphrase_file)?;
            let result = service::node_key_backup(&passphrase, args.output)?;
            emit_json(&result, args.json.json)
        }
        KeyCommand::Export(args) => emit_control_json(service::node_key_export_body()?, args.json),
        KeyCommand::Restore(args) => {
            let passphrase = load_passphrase(args.passphrase_file)?;
            let result = service::node_key_restore(&args.bundle, &passphrase, args.force)?;
            emit_json(&result, args.json.json)
        }
        KeyCommand::MigrateKeychain(args) => {
            let result = service::node_key_migrate_keychain()?;
            if args.json {
                emit_json(&result, true)
            } else {
                println!("{}", result.message);
                println!("{}", result.backup_tip);
                Ok(())
            }
        }
        KeyCommand::ListIcloud(args) => {
            let result = service::node_key_list_icloud()?;
            emit_json(&result, args.json)
        }
        KeyCommand::AdoptIcloud(args) => {
            let selector = AdoptSelector {
                node_id: args.node_id,
                node_did: args.node_did,
            };
            let result = service::node_key_adopt_icloud(&selector)?;
            emit_json(&result, args.json.json)
        }
    }
}

fn run_service(command: ServiceCommand) -> Result<()> {
    match command {
        ServiceCommand::Install(args) => service::install(if args.no_encryption_at_rest {
            service::EncryptionAtRest::Off
        } else {
            service::EncryptionAtRest::ProfileDefault
        }),
        ServiceCommand::Uninstall => service::uninstall(),
        ServiceCommand::Start => service::start(),
        ServiceCommand::Stop => service::stop(),
        ServiceCommand::Restart => service::restart(),
        ServiceCommand::Status(args) => {
            let status = service::service_status()?;
            emit_json(&status, args.json)
        }
    }
}

/// Re-apply the deletion ledger to the node database: every key the ledger
/// names is set to `deleted` with no seed. Run it as the first step of any
/// database restore, before the node starts.
fn run_deletion_ledger(command: DeletionLedgerCommand) -> Result<()> {
    match command {
        DeletionLedgerCommand::Replay(args) => block_on(replay_deletion_ledger(args)),
        DeletionLedgerCommand::Backup(args) => block_on(backup_deletion_ledger(args)),
        DeletionLedgerCommand::VerifyBackup(args) => block_on(verify_deletion_ledger_backup(args)),
        DeletionLedgerCommand::RestoreBackup(args) => {
            block_on(restore_deletion_ledger_backup(args))
        }
    }
}

fn load_runtime_config(config: Option<PathBuf>) -> Result<crate::config::Config> {
    let config_path =
        config.unwrap_or_else(|| runtime::serve_profile_config_path(Profile::default_for_host()));
    let figment = runtime::serve_config_figment(&config_path)?;
    crate::resolve_runtime_config(&figment.extract::<crate::config::Config>()?)
}

fn open_configured_ledger_backup_store(
    config: &crate::config::Config,
) -> Result<&crate::storage::deletion_ledger_backup::DeletionLedgerBackupConfig> {
    config
        .encryption_network
        .deletion_ledger_backup
        .as_ref()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no deletion ledger backup store: set encryption_network.deletion_ledger_backup"
            )
        })
}

async fn replay_deletion_ledger(args: ReplayArgs) -> Result<()> {
    let config = load_runtime_config(args.config)?;
    let ledger = args
        .ledger
        .or_else(|| config.encryption_network.deletion_ledger_path.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no deletion ledger: pass --ledger or set encryption_network.deletion_ledger_path"
            )
        })?;
    let db = crate::connect_database(&config).await?;
    let report = tinycloud_core::encryption_network::deletion_ledger::replay(&db, &ledger).await?;
    emit_json(&report, args.json.json)?;
    if report.refused > 0 {
        anyhow::bail!(
            "the ledger has {} key entr(ies) that are not valid keys; every valid entry was applied",
            report.refused
        );
    }
    Ok(())
}

async fn backup_deletion_ledger(args: DeletionLedgerBackupArgs) -> Result<()> {
    let config = load_runtime_config(args.config)?;
    let backup_cfg = open_configured_ledger_backup_store(&config)?;
    let ledger_path = args
        .ledger
        .or_else(|| config.encryption_network.deletion_ledger_path.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no deletion ledger: pass --ledger or set encryption_network.deletion_ledger_path"
            )
        })?;
    let ledger = std::sync::Arc::new(
        tokio::task::spawn_blocking(move || {
            tinycloud_core::encryption_network::deletion_ledger::DeletionLedger::open(&ledger_path)
        })
        .await??,
    );
    let store = backup_cfg.open().await?;
    let receipt = store
        .backup_ledger(
            &ledger,
            crate::storage::deletion_ledger_backup::BackupReason::Manual,
        )
        .await?;
    emit_json(&receipt, args.json.json)
}

async fn verify_deletion_ledger_backup(args: DeletionLedgerConfigArgs) -> Result<()> {
    let config = load_runtime_config(args.config)?;
    let store = open_configured_ledger_backup_store(&config)?.open().await?;
    let verification = store.verify_latest_backup().await?;
    emit_json(&verification, args.json.json)
}

async fn restore_deletion_ledger_backup(args: RestoreBackupArgs) -> Result<()> {
    let config = load_runtime_config(args.config)?;
    let store = open_configured_ledger_backup_store(&config)?.open().await?;
    let dest = args
        .output
        .or_else(|| config.encryption_network.deletion_ledger_path.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no destination path: pass --output or set encryption_network.deletion_ledger_path"
            )
        })?;
    let verification = store.restore_latest_backup(&dest, args.force).await?;
    emit_json(&verification, args.json.json)
}

/// Re-apply the space purge ledger to the restored database and stores. Run
/// it with the node stopped, after the database restore; the node runs the
/// same pass at every start before it serves.
fn run_purge_ledger(command: PurgeLedgerCommand) -> Result<()> {
    match command {
        PurgeLedgerCommand::Reconcile(args) => block_on(reconcile_purge_ledger(args)),
    }
}

async fn reconcile_purge_ledger(args: PurgeReconcileArgs) -> Result<()> {
    let config_path = args
        .config
        .unwrap_or_else(|| runtime::serve_profile_config_path(Profile::default_for_host()));
    let figment = runtime::serve_config_figment(&config_path)?;
    let config = crate::resolve_runtime_config(&figment.extract::<crate::config::Config>()?)?;
    let report = crate::reconcile_purge_ledger(&config).await?;
    emit_json(&report, args.json.json)
}

async fn sql_store_restore_check(args: RestoreCheckArgs) -> Result<()> {
    let config_path = args
        .config
        .unwrap_or_else(|| runtime::serve_profile_config_path(Profile::default_for_host()));
    let figment = runtime::serve_config_figment(&config_path)?;
    let config = crate::resolve_runtime_config(&figment.extract::<crate::config::Config>()?)?;
    let options = crate::sql_restore_check::RestoreCheckOptions {
        sample: args.sample,
        seed: args.seed,
        scratch_dir: args
            .scratch_dir
            .unwrap_or_else(|| config.storage.content_dir().join("sql-store-restore-check")),
        scratch_bytes: args
            .scratch_bytes
            .unwrap_or_else(|| config.sql_store.spool_cap.as_u64()),
        metrics_file: args.metrics_file,
    };
    let report = crate::sql_restore_check::run(&config, &options).await?;
    emit_json(&report, args.json.json)?;
    if !report.passed() {
        anyhow::bail!(
            "restore check failed: {} mismatch, {} unreadable of {} sampled",
            report.mismatch,
            report.unreadable,
            report.sampled
        );
    }
    Ok(())
}

fn emit_json<T: serde::Serialize>(value: &T, json: bool) -> Result<()> {
    if json {
        print!("{}", serde_json::to_string(value)?);
        io::stdout().flush()?;
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

fn emit_control_json(body: String, json: bool) -> Result<()> {
    if json {
        print!("{}", body);
        io::stdout().flush()?;
        return Ok(());
    }

    match serde_json::from_str::<Value>(&body) {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value)?),
        Err(_) => println!("{}", body),
    }
    Ok(())
}

fn load_passphrase(passphrase_file: Option<PathBuf>) -> Result<Vec<u8>> {
    match passphrase_file {
        Some(path) => {
            let mut bytes = fs::read(&path)?;
            while matches!(bytes.last(), Some(b'\n' | b'\r')) {
                bytes.pop();
            }
            if bytes.is_empty() {
                return Err(anyhow::anyhow!("passphrase file is empty"));
            }
            Ok(bytes)
        }
        None => {
            let passphrase = rpassword::prompt_password("Passphrase: ")?;
            if passphrase.is_empty() {
                return Err(anyhow::anyhow!("passphrase is required"));
            }
            Ok(passphrase.into_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[::core::prelude::v1::test]
    fn key_migrate_keychain_parses_without_force_and_rejects_force() {
        let parsed = Cli::try_parse_from([
            "tinycloud-node",
            "node",
            "key",
            "migrate-keychain",
            "--json",
        ]);
        assert!(parsed.is_ok());

        let with_force = Cli::try_parse_from([
            "tinycloud-node",
            "node",
            "key",
            "migrate-keychain",
            "--force",
        ]);
        assert!(with_force.is_err());

        let list = Cli::try_parse_from(["tinycloud-node", "node", "key", "list-icloud", "--json"]);
        assert!(list.is_ok());

        let adopt = Cli::try_parse_from([
            "tinycloud-node",
            "node",
            "key",
            "adopt-icloud",
            "--node-did",
            "did:key:z6Mktest",
            "--json",
        ]);
        assert!(adopt.is_ok());
    }
}
