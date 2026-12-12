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
    link::commands::{EnableArgs, LinkStatusReport},
    node_control::{paths::Profile, service},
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
    /// Operator hosting allowlists, per-owner/space quotas, eviction, and limits.
    Hosting(HostingArgs),
}

#[derive(Debug, Args)]
struct HostingArgs {
    #[command(subcommand)]
    command: HostingCommand,
}

#[derive(Debug, Subcommand)]
enum HostingCommand {
    /// Allow an owner DID to host spaces on this node.
    Allow(HostingAllowArgs),
    /// Deny an owner DID from hosting new spaces on this node.
    Deny(HostingOwnerArgs),
    /// Set a storage or space limit for an owner DID or a specific space.
    Quota(HostingQuotaArgs),
    /// List operator-managed owners, usage counts, and machine storage limit.
    List(HostingConfigArgs),
    /// Place an owner DID into read-only eviction grace period and sign an eviction notice.
    Evict(HostingEvictArgs),
    /// Erase all spaces, KV blocks, and database artifacts for an evicted owner DID.
    Purge(HostingPurgeArgs),
    /// Update or inspect machine-wide and default owner hosting limits in the config file.
    Limit(HostingLimitArgs),
}

#[derive(Debug, Args)]
struct HostingConfigArgs {
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct HostingAllowArgs {
    owner_did: String,

    #[arg(long)]
    label: Option<String>,

    #[arg(long)]
    storage: Option<String>,

    #[arg(long)]
    spaces: Option<u32>,

    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct HostingOwnerArgs {
    owner_did: String,

    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct HostingQuotaArgs {
    owner_did: Option<String>,

    #[arg(long)]
    space: Option<String>,

    #[arg(long)]
    storage: Option<String>,

    #[arg(long)]
    spaces: Option<u32>,

    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct HostingEvictArgs {
    owner_did: String,

    #[arg(long = "grace-days", default_value_t = 7)]
    grace_days: i64,

    #[arg(long = "grace-seconds")]
    grace_seconds: Option<i64>,

    #[arg(long)]
    reason: Option<String>,

    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct HostingPurgeArgs {
    owner_did: String,

    #[arg(long, short = 'y')]
    yes: bool,

    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
}

#[derive(Debug, Args)]
struct HostingLimitArgs {
    /// Hosting mode: open, owner_only, or allowlist.
    #[arg(long)]
    mode: Option<String>,

    /// Machine-wide storage limit (e.g. "500GiB" or bytes).
    #[arg(long)]
    machine: Option<String>,

    /// Default per-owner storage limit (e.g. "10GiB" or bytes).
    #[arg(long = "default-owner")]
    default_owner: Option<String>,

    /// Default maximum number of spaces per owner.
    #[arg(long = "default-spaces")]
    default_spaces: Option<u32>,

    #[arg(long)]
    config: Option<PathBuf>,

    #[command(flatten)]
    json: JsonArgs,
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

#[derive(Debug, Args, Default)]
struct ServiceInstallArgs {
    /// Pin an initial owner DID into `[hosting].owner_dids` when writing config.
    #[arg(long = "owner-did")]
    owner_did: Option<String>,
}

#[derive(Debug, Subcommand)]
enum ServiceCommand {
    Install(ServiceInstallArgs),
    Uninstall,
    Start,
    Stop,
    Restart,
    Status(JsonArgs),
}

#[derive(Debug, Args)]
struct KeyArgs {
    #[command(subcommand)]
    command: KeyCommand,
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    Backup(BackupArgs),
    Export(JsonArgs),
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
    Disable(JsonArgs),
    /// Show the current link state.
    Status(JsonArgs),
    /// Renew the cert (and re-claim on IP change).
    Renew(JsonArgs),
}

#[derive(Debug, Args, Default)]
struct LinkEnableArgs {
    /// The name label to claim under `local.tinycloud.link`.
    name: String,

    /// Override the link service base URL (default: https://api.tinycloud.link).
    #[arg(long = "service-url")]
    service_url: Option<String>,

    /// Bind address for the LAN TLS listener (default: 0.0.0.0:8443).
    #[arg(long)]
    bind: Option<String>,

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
    Disable(JsonArgs),
    /// Show the current tunnel state.
    Status(JsonArgs),
}

#[derive(Debug, Args, Default)]
struct TunnelEnableCliArgs {
    /// Override the tunnel relay base URL (default: the link service's own
    /// `--service-url`, usually https://api.tinycloud.link).
    #[arg(long = "service-url")]
    service_url: Option<String>,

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
            SqlStoreCommand::RestoreCheck(args) => block_on(sql_store_restore_check(args)),
        },
        NodeCommand::Hosting(args) => block_on(run_hosting(args.command)),
    }
}

/// Route link subcommands. All actions link the KeyProvider library in-process
/// (the same documented trust boundary as `node key backup`) so canonical
/// service payloads can be signed with the node's Ed25519 identity.
fn run_link(command: LinkCommand) -> Result<()> {
    match command {
        LinkCommand::Enable(args) => {
            let report = service::node_link_enable(EnableArgs {
                name: args.name,
                service_url: args.service_url,
                bind: args.bind,
            })?;
            emit_link_status(&report, args.json.json)
        }
        LinkCommand::Disable(args) => {
            let report = service::node_link_disable()?;
            emit_link_status(&report, args.json)
        }
        LinkCommand::Status(args) => {
            let report = service::node_link_status()?;
            emit_link_status(&report, args.json)
        }
        LinkCommand::Renew(args) => {
            let report = service::node_link_renew()?;
            emit_link_status(&report, args.json)
        }
    }
}

fn emit_link_status(report: &LinkStatusReport, json: bool) -> Result<()> {
    emit_json(report, json)
}

/// Route tunnel subcommands. Unlike `link`, these don't dial the relay
/// themselves — they persist config on the same `link/state.json` (under
/// its existing lock) that `serve`'s tunnel task reads on (re)start. See
/// `tunnel::commands`.
fn run_tunnel(command: TunnelCommand) -> Result<()> {
    match command {
        TunnelCommand::Enable(args) => {
            let report = service::node_tunnel_enable(TunnelEnableArgs {
                service_url: args.service_url,
            })?;
            emit_tunnel_status(&report, args.json.json)
        }
        TunnelCommand::Disable(args) => {
            let report = service::node_tunnel_disable()?;
            emit_tunnel_status(&report, args.json)
        }
        TunnelCommand::Status(args) => {
            let report = service::node_tunnel_status()?;
            emit_tunnel_status(&report, args.json)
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
    }
}

fn run_service(command: ServiceCommand) -> Result<()> {
    match command {
        ServiceCommand::Install(args) => service::install_with_owner(args.owner_did.as_deref()),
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
    }
}

async fn replay_deletion_ledger(args: ReplayArgs) -> Result<()> {
    let config_path = args
        .config
        .unwrap_or_else(|| runtime::serve_profile_config_path(Profile::default_for_host()));
    let figment = runtime::serve_config_figment(&config_path)?;
    let config = crate::resolve_runtime_config(&figment.extract::<crate::config::Config>()?)?;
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

fn load_hosting_config(config_path: Option<PathBuf>) -> Result<(PathBuf, crate::config::Config)> {
    let path = config_path
        .unwrap_or_else(|| runtime::serve_profile_config_path(Profile::default_for_host()));
    let figment = runtime::serve_config_figment(&path)?;
    let config = crate::resolve_runtime_config(&figment.extract::<crate::config::Config>()?)?;
    Ok((path, config))
}

fn parse_byte_limit(raw: &str) -> Result<u64> {
    raw.trim()
        .parse::<rocket::data::ByteUnit>()
        .map(|b| b.as_u64())
        .map_err(|_| anyhow::anyhow!("invalid byte size `{raw}`"))
}

fn parse_hosting_mode(raw: &str) -> Result<crate::config::HostingMode> {
    match raw.trim() {
        "open" => Ok(crate::config::HostingMode::Open),
        "owner_only" => Ok(crate::config::HostingMode::OwnerOnly),
        "allowlist" => Ok(crate::config::HostingMode::Allowlist),
        other => anyhow::bail!(
            "invalid hosting mode `{other}` (expected open, owner_only, or allowlist)"
        ),
    }
}

async fn run_hosting(command: HostingCommand) -> Result<()> {
    use tinycloud_core::operator_hosting::{self, OwnerStatus};
    match command {
        HostingCommand::Allow(args) => {
            let (_, config) = load_hosting_config(args.config)?;
            let conn = crate::open_cli_database(&config).await?;
            let max_storage = args.storage.as_deref().map(parse_byte_limit).transpose()?;
            let entry = operator_hosting::set_owner_policy(
                &conn,
                &args.owner_did,
                args.label,
                OwnerStatus::Active,
                max_storage,
                args.spaces,
            )
            .await?;
            emit_json(&entry, args.json.json)
        }
        HostingCommand::Deny(args) => {
            let (_, config) = load_hosting_config(args.config)?;
            let conn = crate::open_cli_database(&config).await?;
            let entry = operator_hosting::set_owner_policy(
                &conn,
                &args.owner_did,
                None,
                OwnerStatus::Denied,
                None,
                None,
            )
            .await?;
            emit_json(&entry, args.json.json)
        }
        HostingCommand::Quota(args) => {
            let (_, config) = load_hosting_config(args.config)?;
            let conn = crate::open_cli_database(&config).await?;
            let storage = args.storage.as_deref().map(parse_byte_limit).transpose()?;
            if let Some(space_str) = args.space {
                let space: tinycloud_auth::resource::SpaceId = space_str
                    .parse()
                    .map_err(|e| anyhow::anyhow!("invalid space id: {e}"))?;
                let bytes = storage.ok_or_else(|| {
                    anyhow::anyhow!("--storage is required when setting a space quota")
                })?;
                operator_hosting::set_space_quota(&conn, &space.to_string(), bytes).await?;
                let value = serde_json::json!({
                    "spaceId": space.to_string(),
                    "limitBytes": bytes,
                });
                return emit_json(&value, args.json.json);
            }
            let owner_did = args
                .owner_did
                .ok_or_else(|| anyhow::anyhow!("specify an owner DID or --space <space_id>"))?;
            let patch = operator_hosting::OwnerAllowlistUpsert {
                max_storage_bytes: storage,
                max_spaces: args.spaces,
                ..Default::default()
            };
            let entry = operator_hosting::upsert_owner(&conn, &owner_did, patch).await?;
            emit_json(&entry, args.json.json)
        }
        HostingCommand::List(args) => {
            let (_, config) = load_hosting_config(args.config)?;
            let conn = crate::open_cli_database(&config).await?;
            let entries = operator_hosting::list_owners(&conn).await?;
            let quotas = operator_hosting::list_space_quotas(&conn).await?;
            let (owners, machine_used_bytes) = match crate::resolve_node_secret_for_cli(&config)
                .await
            {
                Ok(secret) => {
                    let tinycloud = crate::open_cli_tinycloud(&config, secret).await?;
                    let mut views = Vec::with_capacity(entries.len());
                    for entry in entries {
                        let used_bytes = tinycloud.owner_store_size(&entry.owner_did).await?;
                        let spaces_count = tinycloud.owner_space_ids(&entry.owner_did).await?.len();
                        views.push(serde_json::json!({
                            "ownerDid": entry.owner_did,
                            "label": entry.label,
                            "status": entry.status,
                            "maxStorageBytes": entry.max_storage_bytes,
                            "maxSpaces": entry.max_spaces,
                            "graceUntil": entry.grace_until,
                            "createdAt": entry.created_at,
                            "updatedAt": entry.updated_at,
                            "usedBytes": used_bytes,
                            "spacesCount": spaces_count,
                        }));
                    }
                    let total = tinycloud.total_store_size().await?;
                    (views, total)
                }
                Err(_) => {
                    let views = entries
                        .into_iter()
                        .map(|entry| {
                            serde_json::json!({
                                "ownerDid": entry.owner_did,
                                "label": entry.label,
                                "status": entry.status,
                                "maxStorageBytes": entry.max_storage_bytes,
                                "maxSpaces": entry.max_spaces,
                                "graceUntil": entry.grace_until,
                                "createdAt": entry.created_at,
                                "updatedAt": entry.updated_at,
                                "usedBytes": 0u64,
                                "spacesCount": 0usize,
                            })
                        })
                        .collect();
                    (views, 0u64)
                }
            };
            let space_quotas: Vec<_> = quotas
                .into_iter()
                .map(|(space_id, limit_bytes)| {
                    serde_json::json!({ "spaceId": space_id, "limitBytes": limit_bytes })
                })
                .collect();
            let value = serde_json::json!({
                "mode": config.hosting.mode,
                "owners": owners,
                "spaceQuotas": space_quotas,
                "machineUsedBytes": machine_used_bytes,
                "machineLimitBytes": config.hosting.machine_storage_limit.map(|b| b.as_u64()),
                "defaultOwnerStorageBytes": config.hosting.default_owner_storage_bytes.map(|b| b.as_u64()),
                "defaultOwnerMaxSpaces": config.hosting.default_owner_max_spaces,
            });
            emit_json(&value, args.json.json)
        }
        HostingCommand::Evict(args) => {
            let (_, config) = load_hosting_config(args.config)?;
            let conn = crate::open_cli_database(&config).await?;
            let secret = crate::resolve_node_secret_for_cli(&config).await?;
            let keypair = secret.node_keypair();
            let node_did = secret.node_did();
            let canon = operator_hosting::canonicalize_owner_did(&args.owner_did)?;
            let issued_at = time::OffsetDateTime::now_utc();
            let grace_duration = if let Some(secs) = args.grace_seconds {
                if secs < 0 {
                    anyhow::bail!("--grace-seconds must be non-negative");
                }
                time::Duration::seconds(secs)
            } else {
                if args.grace_days < 0 {
                    anyhow::bail!("--grace-days must be non-negative");
                }
                time::Duration::days(args.grace_days)
            };
            let grace_until = issued_at + grace_duration;
            let eviction = operator_hosting::sign_hosting_eviction(
                &keypair,
                &node_did,
                &canon,
                args.reason,
                issued_at,
                grace_until,
            )?;
            let eviction_json = serde_json::to_string(&eviction)?;
            let owner =
                operator_hosting::begin_owner_eviction(&conn, &canon, grace_until, eviction_json)
                    .await?;
            let value = serde_json::json!({
                "owner": owner,
                "eviction": eviction,
            });
            emit_json(&value, args.json.json)
        }
        HostingCommand::Purge(args) => {
            if !args.yes {
                anyhow::bail!("Refusing to purge owner data without --yes");
            }
            let (_, config) = load_hosting_config(args.config)?;
            let report = crate::purge_owner_spaces_for_cli(&config, &args.owner_did).await?;
            emit_json(&report, args.json.json)
        }
        HostingCommand::Limit(args) => {
            let config_path = args
                .config
                .clone()
                .unwrap_or_else(|| runtime::serve_profile_config_path(Profile::default_for_host()));
            let mode = args.mode.as_deref().map(parse_hosting_mode).transpose()?;
            let machine = args.machine.as_deref().map(parse_byte_limit).transpose()?;
            let default_owner = args
                .default_owner
                .as_deref()
                .map(parse_byte_limit)
                .transpose()?;
            if machine == Some(0) {
                anyhow::bail!("--machine must be greater than zero");
            }
            if default_owner == Some(0) {
                anyhow::bail!("--default-owner must be greater than zero");
            }
            if args.default_spaces == Some(0) {
                anyhow::bail!("--default-spaces must be greater than zero");
            }
            if mode.is_some()
                || machine.is_some()
                || default_owner.is_some()
                || args.default_spaces.is_some()
            {
                let mut root: toml::Table = if config_path.exists() {
                    let text = fs::read_to_string(&config_path)?;
                    toml::from_str(&text)?
                } else {
                    toml::Table::new()
                };
                let profile_key = if root
                    .get("default")
                    .and_then(|v| v.as_table())
                    .is_some_and(|t| t.contains_key("hosting") || !root.contains_key("global"))
                {
                    "default"
                } else {
                    "global"
                };
                let profile_table = root
                    .entry(profile_key.to_string())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                    .as_table_mut()
                    .ok_or_else(|| anyhow::anyhow!("`[{profile_key}]` must be a TOML table"))?;
                let hosting_table = profile_table
                    .entry("hosting".to_string())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                    .as_table_mut()
                    .ok_or_else(|| {
                        anyhow::anyhow!("`[{profile_key}.hosting]` must be a TOML table")
                    })?;
                if let Some(m) = mode {
                    let mode_str = match m {
                        crate::config::HostingMode::Open => "open",
                        crate::config::HostingMode::OwnerOnly => "owner_only",
                        crate::config::HostingMode::Allowlist => "allowlist",
                    };
                    hosting_table.insert(
                        "mode".to_string(),
                        toml::Value::String(mode_str.to_string()),
                    );
                }
                if let Some(bytes) = machine {
                    let val = i64::try_from(bytes)
                        .map_err(|_| anyhow::anyhow!("machine storage limit exceeds i64::MAX"))?;
                    hosting_table.insert(
                        "machine_storage_limit".to_string(),
                        toml::Value::Integer(val),
                    );
                }
                if let Some(bytes) = default_owner {
                    let val = i64::try_from(bytes).map_err(|_| {
                        anyhow::anyhow!("default owner storage limit exceeds i64::MAX")
                    })?;
                    hosting_table.insert(
                        "default_owner_storage_bytes".to_string(),
                        toml::Value::Integer(val),
                    );
                }
                if let Some(spaces) = args.default_spaces {
                    hosting_table.insert(
                        "default_owner_max_spaces".to_string(),
                        toml::Value::Integer(i64::from(spaces)),
                    );
                }
                if let Some(parent) = config_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&config_path, toml::to_string_pretty(&root)?)?;
            }
            let (_, resolved) = load_hosting_config(Some(config_path))?;
            let value = serde_json::json!({
                "mode": resolved.hosting.mode,
                "ownerDids": resolved.hosting.owner_dids,
                "machineStorageLimit": resolved.hosting.machine_storage_limit.map(|b| b.as_u64()),
                "defaultOwnerStorageBytes": resolved.hosting.default_owner_storage_bytes.map(|b| b.as_u64()),
                "defaultOwnerMaxSpaces": resolved.hosting.default_owner_max_spaces,
            });
            emit_json(&value, args.json.json)
        }
    }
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
