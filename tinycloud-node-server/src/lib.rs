extern crate anyhow;
#[allow(unused_imports)]
#[macro_use]
extern crate rocket;
#[macro_use]
#[allow(unused_imports)]
extern crate async_trait;
#[cfg(test)]
extern crate tokio;

use anyhow::{Context, Result};
use rocket::{
    fairing::AdHoc,
    figment::Figment,
    http::{Header, Method},
    Build, Rocket, Route,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

pub mod allow_list;
pub mod at_rest;
pub mod auth_guards;
pub mod authorization;
pub mod cli;
pub mod compute;
pub mod config;
pub mod delivery_limiter;
pub mod delivery_link;
pub mod dstack;
#[cfg(feature = "dstack")]
pub mod dstack_kms;
pub mod egress;
pub mod epoch_head_backfill;
pub mod hooks;
pub mod invocation_replay;
pub mod issuer_set;
pub mod link;
pub mod links_fetch;
pub mod links_read_auth;
pub mod node_control;
mod node_health;
pub mod policy_v3;
pub mod prometheus;
pub mod quota;
pub mod renewal;
pub mod replicator;
pub mod routes;
pub mod runtime;
pub mod share_email;
#[cfg(tinycloud_legacy_share_v2)]
pub mod share_v2;
pub mod space_create_limit;
#[cfg(not(tinycloud_legacy_share_v2))]
pub mod share_v2 {
    #[derive(serde::Serialize)]
    pub struct CapabilityDescriptor {}

    pub struct ShareV2Runtime;

    impl ShareV2Runtime {
        pub fn capability(&self) -> Option<CapabilityDescriptor> {
            None
        }
    }
}
pub mod private_file;
pub mod signed_urls;
pub mod sql_restore_check;
pub mod sql_store;
pub mod storage;
pub mod tee;
pub mod threshold_member;
pub mod threshold_share;
pub mod tls_provider;
mod tracing;
pub mod tunnel;
pub mod webhook_dispatcher;
pub mod webhook_headers;

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
pub(crate) mod test_support {
    use std::sync::{Mutex, OnceLock};

    pub fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    /// Sets a process environment variable for the lifetime of the guard and
    /// restores the previous value on drop. Hold [`env_lock`] across it.
    #[allow(dead_code)]
    pub struct EnvGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        #[allow(dead_code)]
        pub fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    /// Resolve the PostgreSQL URL that the `postgres_*` tests connect to, or
    /// `None` when they skip. The rule is in [`postgres_gate`].
    pub fn postgres_test_url(test: &str) -> Option<String> {
        postgres_gate(
            std::env::var("TINYCLOUD_TEST_POSTGRES_URL").ok(),
            std::env::var_os("GITHUB_ACTIONS").map(|value| value.to_string_lossy().into_owned()),
            std::env::var("TINYCLOUD_ALLOW_LOCAL_PG").ok(),
            test,
        )
    }

    /// Decides whether a PostgreSQL-backed test connects. Pure, so the rule is
    /// unit-tested without touching the process environment.
    ///
    /// A test connects only when `url` is set and non-empty AND either
    /// `github_actions` is `"true"` (set by GitHub Actions) or `allow_local` is
    /// `"1"` (an isolated server the developer started). Otherwise it skips with
    /// one line on stderr. When `github_actions` is `"true"` and `url` is not, it
    /// panics: the CI job must never skip these tests silently (TC-381).
    pub fn postgres_gate(
        url: Option<String>,
        github_actions: Option<String>,
        allow_local: Option<String>,
        test: &str,
    ) -> Option<String> {
        let Some(url) = url.filter(|url| !url.trim().is_empty()) else {
            if github_actions.as_deref() == Some("true") {
                panic!(
                    "{test} requires TINYCLOUD_TEST_POSTGRES_URL, which is unset (or empty) on GitHub Actions. \
                     This test must not be allowed to skip on GitHub Actions — see TC-381. Check the \
                     `postgres` service container and the `env:` block in .github/workflows/rust.yml."
                );
            }
            skip_postgres_test(test);
            return None;
        };
        if github_actions.as_deref() == Some("true") || allow_local.as_deref() == Some("1") {
            return Some(url);
        }
        skip_postgres_test(test);
        None
    }

    fn skip_postgres_test(test: &str) {
        use std::io::Write;
        // Written to the process stderr directly: libtest captures `eprintln!` output of passing tests.
        let _ = writeln!(
            std::io::stderr(),
            "skipping {test}: PostgreSQL-backed tests run only on GitHub Actions (or with TINYCLOUD_ALLOW_LOCAL_PG=1 for an isolated server you started yourself); not connecting"
        );
    }

    #[cfg(test)]
    mod postgres_gate_tests {
        use super::postgres_gate;

        const URL: &str = "postgres://gate.invalid:1/x";
        const TEST: &str = "gate_case";

        fn some(value: &str) -> Option<String> {
            Some(value.to_owned())
        }

        #[test]
        fn ci_true_without_github_actions_skips_even_when_the_url_is_set() {
            // `CI` is not an input to the rule. With GITHUB_ACTIONS and the local
            // opt-in both unset, a set URL is never connected to.
            assert_eq!(postgres_gate(some(URL), None, None, TEST), None);
        }

        #[test]
        fn url_with_github_actions_true_connects() {
            assert_eq!(
                postgres_gate(some(URL), some("true"), None, TEST),
                some(URL)
            );
        }

        #[test]
        fn url_with_github_actions_other_than_true_skips() {
            for github_actions in ["1", "TRUE", "false", ""] {
                assert_eq!(
                    postgres_gate(some(URL), some(github_actions), None, TEST),
                    None,
                    "GITHUB_ACTIONS={github_actions:?}"
                );
            }
        }

        #[test]
        fn url_with_allow_local_one_connects() {
            assert_eq!(postgres_gate(some(URL), None, some("1"), TEST), some(URL));
        }

        #[test]
        fn url_with_allow_local_other_than_one_skips() {
            for allow in ["true", "0"] {
                assert_eq!(
                    postgres_gate(some(URL), None, some(allow), TEST),
                    None,
                    "TINYCLOUD_ALLOW_LOCAL_PG={allow:?}"
                );
            }
        }

        #[test]
        fn url_unset_without_github_actions_skips() {
            assert_eq!(postgres_gate(None, None, None, TEST), None);
        }

        #[test]
        fn blank_url_without_github_actions_skips() {
            assert_eq!(postgres_gate(some("  "), None, None, TEST), None);
        }

        #[test]
        #[should_panic(expected = "requires TINYCLOUD_TEST_POSTGRES_URL")]
        fn url_unset_with_github_actions_true_panics() {
            postgres_gate(None, some("true"), None, TEST);
        }

        #[test]
        #[should_panic(expected = "requires TINYCLOUD_TEST_POSTGRES_URL")]
        fn blank_url_with_github_actions_true_panics() {
            postgres_gate(some(""), some("true"), None, TEST);
        }
    }
}

use config::{BlockStorage, Config, Keys, StagingStorage};
use hooks::HookRuntime;
use invocation_replay::InvocationReplayCache;
use node_control::control::ControlPlaneHandle;
use node_control::key_provider::{self, IdentityPurpose};
use policy_v3::{
    authorize_delivery as authorize_policy_v3_delivery, challenge as policy_v3_challenge,
    get_status as get_policy_v3_status, issue_enforcer_binding as policy_v3_enforcer_binding,
    mint as policy_v3_mint, register_policy as register_policy_v3,
    revoke_root as revoke_policy_v3_root, status as policy_v3_status, PolicyV3Runtime,
};
use quota::QuotaCache;
#[cfg(feature = "tc-bench-v1")]
use routes::tc_bench::{
    auth_verify as tc_bench_auth_verify, block_get as tc_bench_block_get,
    block_put as tc_bench_block_put, health as tc_bench_health, kv_get as tc_bench_kv_get,
    kv_put as tc_bench_kv_put, BenchState,
};
use routes::{
    admin::{
        delete_quota, get_quota, get_renewals, get_sql_store_cutovers, get_sql_store_writes,
        get_usage, list_quotas, set_quota, set_renewals, set_sql_store_cutovers,
        set_sql_store_writes, trigger_sql_store_copy_back, trigger_sql_store_cutover,
    },
    admin_stats::get_stats,
    at_rest::{
        at_rest_escrow, at_rest_escrow_record, at_rest_recovery, at_rest_recovery_share,
        at_rest_status,
    },
    attestation::attestation,
    create_signed_kv_url, delegate, delegation_query, delegation_status,
    encryption::{
        block_encryption_key, create_encryption_key, create_network as create_encryption_network,
        decrypt as encryption_decrypt, delete_encryption_key, describe_encryption_key,
        get_network as get_encryption_network, public_encryption_key,
        revoke_network as revoke_encryption_network, unblock_encryption_key,
        well_known_network as encryption_well_known,
    },
    hooks::{create_hook_ticket, create_webhook, delete_webhook, hook_events, list_webhooks},
    info, invoke,
    node_keys::{node_keys, NodePublicKeys},
    open_host_key,
    public::{public_kv_get, public_kv_head, public_kv_list, public_kv_options, RateLimiter},
    renewal_state_control, revoke,
    session::{retire_session, SessionRetireRuntime},
    signed_kv_get,
    util_routes::*,
    version,
};
use storage::{
    file_system::{FileSystemConfig, FileSystemStore, TempFileSystemStage},
    s3::{S3BlockConfig, S3BlockStore},
};
use tee::TeeContext;
#[cfg(feature = "duckdb")]
use tinycloud_core::duckdb::DuckDbService;
#[cfg(not(feature = "duckdb"))]
use tinycloud_core::space_purge_cache::DuckDbCacheStore;
use tinycloud_core::{
    database_artifacts::{DatabaseArtifactRepository, SeaOrmDatabaseArtifactRepository},
    db_pool::PoolRecovery,
    encryption_network::{EncryptionService, LocalOneOfOneBackend},
    keys::{SecretsSetup, StaticSecret},
    sea_orm::{ConnectOptions, Database},
    sql::SqlService,
    sql_sizes::{SizeTrackingArtifactRepository, SqlSizes},
    storage::{either::Either, memory::MemoryStaging, StorageConfig},
    ColumnEncryption, RecoveringConnection, SpaceDatabase,
};
use webhook_dispatcher::{spawn_webhook_dispatcher, WebhookDispatcher};

pub type BlockStores = Either<S3BlockStore, FileSystemStore>;
pub type BlockConfig = Either<S3BlockConfig, FileSystemConfig>;
pub type BlockStage = Either<TempFileSystemStage, MemoryStaging>;

/// Builds the serving storage rings, retaining the prior key for legacy reads.
pub fn storage_keyrings(
    key_setup: &StaticSecret,
    config: &config::ColumnEncryptionConfig,
) -> (ColumnEncryption, ColumnEncryption) {
    use tinycloud_core::encryption::EncryptionPurpose;

    let root = key_setup.derive_key(b"tinycloud/column-encryption/root");
    let legacy_key = key_setup.derive_key(b"tinycloud/hooks/webhook-secrets");
    (
        ColumnEncryption::for_purpose(root, legacy_key, EncryptionPurpose::Columns)
            .with_strict(config.strict),
        ColumnEncryption::for_purpose(root, legacy_key, EncryptionPurpose::Webhooks)
            .with_strict(config.strict),
    )
}

impl From<BlockStorage> for BlockConfig {
    fn from(c: BlockStorage) -> BlockConfig {
        match c {
            BlockStorage::S3(s) => Self::A(s),
            BlockStorage::Local(l) => Self::B(l),
        }
    }
}

impl From<BlockConfig> for BlockStorage {
    fn from(c: BlockConfig) -> Self {
        match c {
            BlockConfig::A(a) => Self::S3(a),
            BlockConfig::B(b) => Self::Local(b),
        }
    }
}

impl From<StagingStorage> for BlockStage {
    fn from(c: StagingStorage) -> Self {
        match c {
            StagingStorage::Memory => Self::B(MemoryStaging),
            StagingStorage::FileSystem => Self::A(TempFileSystemStage),
        }
    }
}

impl From<BlockStage> for StagingStorage {
    fn from(c: BlockStage) -> Self {
        match c {
            BlockStage::B(_) => Self::Memory,
            BlockStage::A(_) => Self::FileSystem,
        }
    }
}

pub type TinyCloud = SpaceDatabase<RecoveringConnection, BlockStores, StaticSecret>;

/// Size of the SQLite connection pool used for the capability database.
const SQLITE_MAX_CONNECTIONS: u32 = 16;

/// SQLite tuning for the capability database. Extracted into a free function
/// so it can be exercised directly by a test that reads the pragmas back off
/// a live pooled connection, rather than only asserting that the builder was
/// called.
///
/// NOTE: `synchronous = "NORMAL"` is a durability trade-off under WAL mode —
/// it cannot corrupt the database, but it can lose the last committed
/// transaction(s) on power loss / host crash, which weakens the "commits
/// before acknowledgment" contract documented in
/// docs/read-audit-durability.md. This must be reviewed by a human before
/// merging; see the PR description.
fn sqlite_connect_options(database: &str) -> ConnectOptions {
    let mut connect_opts = ConnectOptions::from(database);
    connect_opts.max_connections(SQLITE_MAX_CONNECTIONS);
    connect_opts.map_sqlx_sqlite_opts(|opts| {
        opts.create_if_missing(true)
            .pragma("journal_mode", "WAL")
            .busy_timeout(std::time::Duration::from_secs(5))
            .pragma("synchronous", "NORMAL") // durability trade-off, see above
            .pragma("cache_size", "-65536") // 64 MiB page cache per connection
            .pragma("mmap_size", "268435456") // 256 MiB mmap per connection
            .pragma("temp_store", "MEMORY")
            .pragma("wal_autocheckpoint", "1000") // explicit; matches SQLite's compiled-in default
    });
    connect_opts
}

/// sqlx logs the text of every statement (placeholders, never bound values)
/// at INFO, and of statements slower than 1 s at WARN. Keep statement text out
/// of production logs (TC-961): a statement built with an inline literal would
/// carry it.
const STATEMENT_LOG_LEVEL: tracing_log::log::LevelFilter = tracing_log::log::LevelFilter::Debug;
const SLOW_STATEMENT_THRESHOLD: std::time::Duration = std::time::Duration::from_secs(1);

/// Open the node's capability-database pool from the resolved configuration.
///
/// Postgres gets [`postgres_pool`]: no unconditional pre-acquire ping, plus
/// connection-loss recovery (TC-951). MySQL keeps sqlx's default pre-acquire
/// ping, since no recovery hook exists for it here. Both, and SQLite, are
/// wrapped in a [`RecoveringConnection`], which retries a `BEGIN` or a
/// read-only statement once after a lost connection.
pub async fn connect_database(tinycloud_config: &Config) -> Result<RecoveringConnection> {
    let database = tinycloud_config.storage.database();
    if database.starts_with("sqlite") {
        // WAL permits readers to progress while the core's shared writer lock
        // serializes mutations and durable read-audit batches. A one-connection
        // pool made every authenticated read wait behind audit writes.
        let mut connect_opts = sqlite_connect_options(database);
        connect_opts
            .sqlx_logging_level(STATEMENT_LOG_LEVEL)
            .sqlx_slow_statements_logging_settings(STATEMENT_LOG_LEVEL, SLOW_STATEMENT_THRESHOLD);
        return Ok(
            RecoveringConnection::new(Database::connect(connect_opts).await?)
                .with_retry_window(Duration::from_millis(
                    tinycloud_config.database.retry_window_ms,
                ))
                .with_client_statement_timeout(
                    Duration::from_millis(tinycloud_config.database.client_statement_timeout_ms),
                    "main",
                ),
        );
    }
    let mut connect_opts = ConnectOptions::from(database);
    connect_opts
        .max_connections(tinycloud_config.database.max_connections)
        // Recycle connections before a middlebox idle cutoff drops them
        // silently (TC-1054).
        .idle_timeout(Duration::from_secs(
            tinycloud_config.database.idle_timeout_secs,
        ))
        .max_lifetime(Duration::from_secs(
            tinycloud_config.database.max_lifetime_secs,
        ));
    if database.starts_with("postgres://") || database.starts_with("postgresql://") {
        return postgres_pool(
            connect_opts,
            tinycloud_config.database.tls.root_cert_path.as_deref(),
            &tinycloud_config.database,
        )
        .await;
    }
    connect_opts
        .sqlx_logging_level(STATEMENT_LOG_LEVEL)
        .sqlx_slow_statements_logging_settings(STATEMENT_LOG_LEVEL, SLOW_STATEMENT_THRESHOLD);
    Ok(
        RecoveringConnection::new(Database::connect(connect_opts).await?)
            .with_retry_window(Duration::from_millis(
                tinycloud_config.database.retry_window_ms,
            ))
            .with_client_statement_timeout(
                Duration::from_millis(tinycloud_config.database.client_statement_timeout_ms),
                "main",
            ),
    )
}

/// The read-replica PostgreSQL pool for strictly non-authoritative background
/// discovery and read-only admin stats. Returns `(primary.clone(), false)` when
/// `database.read_url` is unset or the primary backend is not PostgreSQL.
pub async fn connect_read_database(
    tinycloud_config: &Config,
    primary: &RecoveringConnection,
) -> Result<(RecoveringConnection, bool)> {
    let Some(read_url) = tinycloud_config.database.read_url.as_deref() else {
        return Ok((primary.clone(), false));
    };
    let primary_url = tinycloud_config.storage.database();
    if !(primary_url.starts_with("postgres://") || primary_url.starts_with("postgresql://")) {
        return Ok((primary.clone(), false));
    }
    let mut connect_opts = ConnectOptions::from(read_url);
    connect_opts
        .max_connections(tinycloud_config.database.read_max_connections)
        .idle_timeout(Duration::from_secs(
            tinycloud_config.database.idle_timeout_secs,
        ))
        .max_lifetime(Duration::from_secs(
            tinycloud_config.database.max_lifetime_secs,
        ));
    let pool = postgres_pool_with_recovery_named(
        connect_opts,
        tinycloud_config.database.tls.root_cert_path.as_deref(),
        &tinycloud_config.database,
        PoolRecovery::new(),
        "read",
        tinycloud_config.database.client_statement_timeout_ms,
    )
    .await?;
    Ok((pool, true))
}

/// The reserved pool the read-audit drain commits on (TC-4512), or `None` when
/// the audit shares the main pool: SQLite and MySQL (their audit batches share
/// the writer lock, or have no pool recovery hook here) and
/// `database.read_audit_connections = 0`. It has the main pool's connection
/// settings, timeouts and recovery hook, and its own, small `max_connections`.
pub async fn connect_read_audit_pool(
    tinycloud_config: &Config,
) -> Result<Option<RecoveringConnection>> {
    let database = tinycloud_config.storage.database();
    let connections = tinycloud_config.database.read_audit_connections;
    if connections == 0
        || !(database.starts_with("postgres://") || database.starts_with("postgresql://"))
    {
        return Ok(None);
    }
    let mut connect_opts = ConnectOptions::from(database);
    connect_opts
        .max_connections(connections)
        .idle_timeout(Duration::from_secs(
            tinycloud_config.database.idle_timeout_secs,
        ))
        .max_lifetime(Duration::from_secs(
            tinycloud_config.database.max_lifetime_secs,
        ));
    Ok(Some(
        postgres_pool_with_recovery_named(
            connect_opts,
            tinycloud_config.database.tls.root_cert_path.as_deref(),
            &tinycloud_config.database,
            PoolRecovery::new(),
            "audit",
            tinycloud_config.database.read_audit_statement_timeout_ms,
        )
        .await?,
    ))
}

static POSTGRES_CONNECTIONS_OPENED: AtomicU64 = AtomicU64::new(0);

/// PostgreSQL connections the node's pools have opened in this process.
pub fn postgres_connections_opened() -> u64 {
    POSTGRES_CONNECTIONS_OPENED.load(Ordering::Relaxed)
}

/// Build the Postgres pool for `connect_opts` (its URL and pool settings).
///
/// sqlx pings every pooled connection before handing it out by default. Most
/// statements run directly on the pool, so with the database a WAN round trip
/// away that ping doubled the cost of nearly every statement. It is off here;
/// instead the pool's [`PoolRecovery`] hook pings only the idle connections
/// that predate an observed connection loss or have been idle for a minute,
/// and [`RecoveringConnection`] retries the statement that observed a loss
/// when that is safe.
///
/// Every new connection then gets, from `database` (TC-1054):
/// - TCP keepalive and `TCP_USER_TIMEOUT` on its socket, set by the vendored
///   sqlx-core's `connect_tcp` as it connects (`vendor/sqlx-core/PATCH.md`),
///   so a connection the network drops silently fails within tens of
///   seconds instead of hanging for up to ~15 min. A connect whose options
///   cannot be set fails;
/// - a PostgreSQL driver client deadline for each statement, including
///   statements and `COMMIT` inside an opaque SeaORM transaction; and
/// - in [`tinycloud_core::db_pool::StatementTimeoutMode::Session`], `SET statement_timeout`, so a
///   statement stuck on a live connection fails server-side. Migrations
///   lift it for their own transaction ([`tinycloud_core::db::migrate`]).
///
/// sea-orm's `Database::connect` cannot install these hooks, so the pool is
/// built here with the same connect options it would have applied: the URL,
/// statement logging, and the configured TLS root certificate. No search
/// path is configured, and the pool connects eagerly, as before.
pub async fn postgres_pool(
    connect_opts: ConnectOptions,
    root_cert_path: Option<&str>,
    database: &config::DatabaseConfig,
) -> Result<RecoveringConnection> {
    postgres_pool_with_recovery_named(
        connect_opts,
        root_cert_path,
        database,
        PoolRecovery::new(),
        "main",
        database.client_statement_timeout_ms,
    )
    .await
}

/// [`postgres_pool`] with a given recovery state. Production uses
/// [`postgres_pool`]; tests use this to shorten the idle threshold
/// ([`PoolRecovery::with_idle_revalidation`]).
pub async fn postgres_pool_with_recovery(
    connect_opts: ConnectOptions,
    root_cert_path: Option<&str>,
    database: &config::DatabaseConfig,
    recovery: Arc<PoolRecovery>,
) -> Result<RecoveringConnection> {
    postgres_pool_with_recovery_named(
        connect_opts,
        root_cert_path,
        database,
        recovery,
        "main",
        database.client_statement_timeout_ms,
    )
    .await
}

async fn postgres_pool_with_recovery_named(
    connect_opts: ConnectOptions,
    root_cert_path: Option<&str>,
    database: &config::DatabaseConfig,
    recovery: Arc<PoolRecovery>,
    pool_name: &'static str,
    client_statement_timeout_ms: u64,
) -> Result<RecoveringConnection> {
    use tinycloud_core::sea_orm::{
        sqlx::{postgres::PgConnectOptions, ConnectOptions as _, Executor as _, Postgres},
        SqlxPostgresConnector,
    };

    let mut options = connect_opts
        .get_url()
        .parse::<PgConnectOptions>()?
        .log_statements(STATEMENT_LOG_LEVEL)
        .log_slow_statements(STATEMENT_LOG_LEVEL, SLOW_STATEMENT_THRESHOLD);
    if let Some(root_cert_path) = root_cert_path {
        options = options.ssl_root_cert(root_cert_path);
    }
    options = database.tls.apply_to_postgres(options);
    // Registered per connect target before the pool opens its first
    // connection; the vendored sqlx-core applies it in `connect_tcp`.
    let keepalive = database.tcp_keepalive();
    sqlx_core::net::tcp_keepalive::set_tcp_keepalive(
        options.get_host(),
        options.get_port(),
        keepalive,
    );
    let statement_timeouts = database.statement_timeouts();
    let session_statement = statement_timeouts.session_statement();
    let idle_in_transaction_statement = database.idle_in_transaction_statement();
    // The value in effect: 0 when off or in `local` statement-timeout mode.
    let idle_in_transaction_timeout_ms = if idle_in_transaction_statement.is_some() {
        database.idle_in_transaction_timeout_ms
    } else {
        0
    };
    let driver_timeout = (client_statement_timeout_ms != 0)
        .then(|| Duration::from_millis(client_statement_timeout_ms));
    let pool = recovery
        .install(
            connect_opts
                .sqlx_pool_options::<Postgres>()
                .test_before_acquire(false),
        )
        .after_connect(move |conn, _meta| {
            let session_statement = session_statement.clone();
            let idle_in_transaction_statement = idle_in_transaction_statement.clone();
            Box::pin(async move {
                POSTGRES_CONNECTIONS_OPENED.fetch_add(1, Ordering::Relaxed);
                for statement in [session_statement, idle_in_transaction_statement]
                    .into_iter()
                    .flatten()
                {
                    conn.execute(statement.as_str()).await?;
                }
                conn.set_client_statement_timeout(
                    driver_timeout,
                    pool_name,
                    tinycloud_core::db_pool::observe_driver_client_timeout,
                );
                Ok(())
            })
        })
        .connect_with(options)
        .await?;
    // After a deploy, `sockets_configured >= connections_opened` shows every
    // connection got its keepalive options (a connect that cannot set them
    // fails, with a warning from sqlx-core).
    ::tracing::info!(
        statement_timeout_mode = ?statement_timeouts.mode,
        statement_timeout_ms = statement_timeouts.base.as_millis() as u64,
        idle_in_transaction_timeout_ms,
        retry_window_ms = database.retry_window_ms,
        tcp_keepalive = keepalive.is_some(),
        tcp_keepalive_idle_secs = keepalive.map(|k| k.idle.as_secs()),
        tcp_keepalive_interval_secs = keepalive.map(|k| k.interval.as_secs()),
        tcp_keepalive_retries = keepalive.map(|k| k.retries),
        tcp_user_timeout_ms = keepalive
            .and_then(|k| k.user_timeout)
            .map(|t| t.as_millis() as u64),
        sockets_configured = sqlx_core::net::tcp_keepalive::sockets_configured(),
        connections_opened = postgres_connections_opened(),
        "PostgreSQL pool connection limits"
    );
    prometheus::set_db_pool_timeouts(statement_timeouts, idle_in_transaction_timeout_ms);
    Ok(RecoveringConnection::with_recovery(
        SqlxPostgresConnector::from_sqlx_postgres_pool(pool),
        recovery,
    )
    .with_statement_timeouts(statement_timeouts)
    .with_retry_window(Duration::from_millis(database.retry_window_ms))
    .with_client_statement_timeout(
        Duration::from_millis(client_statement_timeout_ms),
        pool_name,
    ))
}

fn node_replay_cache(tinycloud: &TinyCloud) -> InvocationReplayCache {
    InvocationReplayCache::new(tinycloud.connection().clone())
        .with_sqlite_writer_lock(tinycloud.sqlite_writer_lock())
}

/// The node's artifact repository. It seals SQL and DuckDB artifacts by the
/// node's at-rest state, so building it declares that seal path (TC-887).
fn node_artifact_repository(
    tinycloud: &TinyCloud,
    at_rest: &Arc<at_rest::AtRestRuntime>,
) -> SeaOrmDatabaseArtifactRepository {
    at_rest.declare_seal_path(at_rest::SealPath::SqlArtifacts);
    SeaOrmDatabaseArtifactRepository::new(tinycloud.connection().clone())
        .with_sqlite_writer_lock(tinycloud.sqlite_writer_lock())
        .with_at_rest(at_rest.clone())
        .with_parts_resealed(at_rest.sql_parts_resealed())
        .with_space_purge_fence(tinycloud.space_purge_fence().cloned())
}

/// TC-887: the at-rest re-seal job. In `encrypt` and `strict` it converts
/// plaintext SQL artifact parts into sealed copies while the keys are
/// unlocked, at about `bytes_per_second` of plaintext. In `strict` it stops
/// once it has stored the completion record; from then on every repository,
/// on this node and on any node that reads the record, refuses plaintext
/// parts. In `encrypt` it keeps checking for parts a node in mode `off`
/// writes. Progress and the parts left are exported as metrics.
async fn reseal_artifact_parts(
    repository: SeaOrmDatabaseArtifactRepository,
    at_rest: Arc<at_rest::AtRestRuntime>,
    bytes_per_second: u64,
    shutdown: rocket::Shutdown,
) {
    use tinycloud_core::database_artifacts::chunks::{reseal_failure_class, ResealState};
    const IDLE: Duration = Duration::from_secs(10);
    const BUSY: Duration = Duration::from_millis(250);
    const DONE: Duration = Duration::from_secs(60);
    const COUNT_EVERY: Duration = Duration::from_secs(30);
    tokio::pin!(shutdown);
    let mut state = ResealState::new(bytes_per_second);
    let mut counted: Option<std::time::Instant> = None;
    let mut announced = false;
    let mut wait = Duration::ZERO;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {},
            _ = &mut shutdown => return,
        }
        wait = IDLE;
        if !at_rest.encrypting() {
            continue;
        }
        let pass = repository.reseal_plaintext_parts(&mut state, 16).await;
        let complete = matches!(&pass, Ok(progress) if progress.complete);
        if complete || counted.is_none_or(|at| at.elapsed() >= COUNT_EVERY) {
            if let Ok(counts) = repository.reseal_counts().await {
                prometheus::set_sql_part_reseal_remaining(counts, state.failing_parts());
            }
            counted = Some(std::time::Instant::now());
        }
        match pass {
            Ok(progress) => {
                prometheus::observe_sql_part_reseal(
                    progress.parts,
                    progress.bytes,
                    &progress.failures,
                );
                if progress.complete {
                    if !announced {
                        ::tracing::info!(
                            event = "artifact_part_reseal_completed",
                            mode = at_rest.mode_name(),
                            "Plaintext SQL artifact parts re-sealed"
                        );
                        announced = true;
                    }
                    if at_rest.mode() == tinycloud_core::at_rest::AtRestMode::Strict {
                        return;
                    }
                    wait = DONE;
                } else {
                    announced = false;
                    if progress.parts > 0 || !progress.failures.is_empty() {
                        wait = BUSY;
                    }
                }
            }
            // Retried on the next tick. A failing part is logged, with its
            // reason class, by the pass; the error itself is not logged.
            Err(error) => {
                let class = reseal_failure_class(&error);
                prometheus::observe_sql_part_reseal(0, 0, &[class]);
                ::tracing::info!(
                    event = "artifact_part_reseal_deferred",
                    error_class = class,
                    "SQL artifact part re-seal deferred"
                );
            }
        }
    }
}

/// TC-2871: the space lifecycle runtime and its ledger, present only when
/// `host_id` and `purge_ledger_keys` are set (checked together by
/// `resolve_runtime_config`). With lifecycle off, lifecycle state in the
/// configured ledger or in the database stops the start.
pub(crate) async fn space_lifecycle_runtime(
    config: &Config,
    conn: &RecoveringConnection,
) -> Result<
    Option<(
        space_lifecycle::LifecycleRuntime,
        Arc<storage::purge_ledger::PurgeLedger>,
    )>,
> {
    use storage::purge_ledger::{PurgeLedgerConfig, PurgeLedgerStore};
    let (Some(host_id), Some(keys)) = (&config.host_id, &config.purge_ledger_keys) else {
        let ledger = match &config.storage.purge_ledger {
            // A local ledger directory that was never created holds no records.
            Some(PurgeLedgerConfig::Local { path }) if !path.exists() => None,
            Some(ledger) => Some(ledger.open().await?),
            None => None,
        };
        space_lifecycle::LifecycleRuntime::refuse_unconfigured(
            conn,
            ledger.as_ref().map(|ledger| ledger as &dyn PurgeLedgerStore),
        )
        .await
        .context(
            "space lifecycle is off (TINYCLOUD_HOST_ID and TINYCLOUD_PURGE_LEDGER_KEYS unset) but lifecycle state exists, or the purge ledger is unreadable",
        )?;
        return Ok(None);
    };
    let ledger = Arc::new(
        config
            .storage
            .purge_ledger
            .as_ref()
            .context("space lifecycle needs [storage.purge_ledger]")?
            .open()
            .await?,
    );
    let runtime = space_lifecycle::LifecycleRuntime::from_settings(
        conn.clone(),
        ledger.clone(),
        Some(host_id.clone()),
        Some(keys.expose().to_owned()),
    )
    .await
    .context("space lifecycle runtime unavailable")?
    .context("space lifecycle runtime unavailable")?;
    Ok(Some((runtime, ledger)))
}

/// `tinycloud node purge-ledger reconcile` (restore runbook step 7): the pass
/// the node runs before it serves, run once against the configured database
/// and stores. Idempotent. Run it with the node stopped.
pub async fn reconcile_purge_ledger(
    config: &Config,
) -> Result<space_lifecycle::reconcile::ReconcileReport> {
    Box::pin(reconcile_purge_ledger_inner(config)).await
}

async fn reconcile_purge_ledger_inner(
    config: &Config,
) -> Result<space_lifecycle::reconcile::ReconcileReport> {
    let conn = connect_database(config).await?;
    Box::pin(tinycloud_core::db::migrate(&conn)).await?;
    let (runtime, ledger) = Box::pin(space_lifecycle_runtime(config, &conn))
        .await?
        .context("space lifecycle is off: set TINYCLOUD_HOST_ID and TINYCLOUD_PURGE_LEDGER_KEYS")?;
    let deleting_fences = tinycloud_core::kv_orphans::deleting_fences(&conn).await?;
    let blocks: BlockStores = match &config.storage.blocks {
        Either::A(s3) => Either::A(Box::pin(s3.open_with_deleting(&deleting_fences)).await?),
        Either::B(local) => Either::B(Box::pin(local.open()).await?),
    };
    let repository: Arc<dyn DatabaseArtifactRepository> = Arc::new(
        SeaOrmDatabaseArtifactRepository::new(conn.clone())
            .with_space_purge_fence(Some(runtime.fence.clone())),
    );
    let sql = &config.storage.sql;
    let stores = space_purge_executor::PurgeStores {
        blocks,
        ledger,
        sql: SqlService::new(
            sql.path
                .clone()
                .context("storage.sql.path is not resolved")?,
            sql.memory_threshold.as_u64(),
            repository.clone(),
        ),
        #[cfg(feature = "duckdb")]
        duckdb: Some({
            let duckdb = &config.storage.duckdb;
            DuckDbService::new(
                duckdb
                    .path
                    .clone()
                    .context("storage.duckdb.path is not resolved")?,
                duckdb.memory_threshold.as_u64(),
                duckdb.idle_timeout_secs,
                duckdb.max_memory_per_connection.clone(),
                repository,
            )
        }),
        #[cfg(not(feature = "duckdb"))]
        duckdb: Some(DuckDbCacheStore::new(
            config
                .storage
                .duckdb
                .path
                .clone()
                .context("storage.duckdb.path is not resolved")?,
        )),
        sql_objects: space_purge_executor::PurgeSqlObjects::open(&config.storage).await?,
        encryption: None,
        at_rest_keyring: None,
        // The node holds the ledger's lock while it runs; this command is
        // run with the node stopped.
        deletions: match config.encryption_network.deletion_ledger_path.clone() {
            Some(path) => {
                let ledger = tokio::task::spawn_blocking(move || {
                    tinycloud_core::encryption_network::deletion_ledger::DeletionLedger::open(&path)
                })
                .await?
                .map_err(|error| {
                    anyhow::anyhow!("deletion ledger could not be opened: {}", error.kind())
                })?;
                // The next node start finds this file and reports it `empty`,
                // not `missing` (TC-4177): say so here, where it can be seen.
                if ledger.created() {
                    eprintln!(
                        "deletion ledger file did not exist and was created empty; the next node start will report ledger_file=empty, not missing"
                    );
                }
                Some(Arc::new(ledger))
            }
            None => None,
        },
        deletion_ledger_backup: None,
        signing_deletions: match config.compute.signing_deletion_ledger_path.clone() {
            Some(path) => {
                let ledger = tokio::task::spawn_blocking(move || {
                    tinycloud_core::signing_keys::SigningDeletionLedger::open(&path)
                })
                .await?
                .map_err(|error| {
                    anyhow::anyhow!("signing deletion ledger could not be opened: {error}")
                })?;
                Some(Arc::new(ledger))
            }
            None => None,
        },
    };
    let runtime = runtime.with_storage_layout(stores.layout().map_err(anyhow::Error::msg)?);
    Box::pin(runtime.reconcile(&stores))
        .await
        .context("purge ledger reconciliation failed")
}

pub async fn app(config: &Figment) -> Result<Rocket<Build>> {
    let tinycloud_config = config.extract::<Config>()?;
    Box::pin(app_with_control(config, &tinycloud_config, None)).await
}

/// Resolve startup configuration without opening a key, database, or socket.
/// The deploy job invokes this on the candidate image before stopping the node.
pub fn resolve_runtime_config(tinycloud_config: &Config) -> Result<Config> {
    let mut resolved = tinycloud_config.clone();
    resolved.hooks.validate().map_err(anyhow::Error::msg)?;
    if let Ok(mode) = std::env::var("TINYCLOUD_KV_ERASURE_MODE") {
        resolved.kv_erasure.mode = match mode.as_str() {
            "off" => config::KvErasureMode::Off,
            "dry_run" => config::KvErasureMode::DryRun,
            _ => anyhow::bail!(
                "kv_erasure.mode={mode} is unavailable: this binary supports only off and dry_run; enforce cannot erase data"
            ),
        };
    }
    resolved.database.validate().map_err(anyhow::Error::msg)?;
    resolved.cache.validate().map_err(anyhow::Error::msg)?;
    resolved
        .compute
        .validate()
        .map_err(|e| anyhow::anyhow!("compute: {e}"))?;
    if resolved.compute.enabled && resolved.compute.signing_deletion_ledger_path.is_none() {
        anyhow::bail!(
            "compute.signing_deletion_ledger_path must be configured when [compute].enabled = true"
        );
    }
    if let Some(ledger_path) = resolved.compute.signing_deletion_ledger_path.as_deref() {
        tinycloud_core::signing_keys::deletion_ledger::validate_path(ledger_path)
            .map_err(|e| anyhow::anyhow!("compute.signing_deletion_ledger_path: {e}"))?;
    }
    if resolved.invocation.deadline_ms != 0 && resolved.database.client_statement_timeout_ms != 0 {
        anyhow::ensure!(
            resolved.database.client_statement_timeout_ms < resolved.invocation.deadline_ms,
            "database.client_statement_timeout_ms must be below invocation.deadline_ms when both are enabled"
        );
    }
    if resolved.invocation.deadline_ms != 0
        && resolved.database.read_audit_statement_timeout_ms != 0
    {
        anyhow::ensure!(
            resolved.database.read_audit_statement_timeout_ms < resolved.invocation.deadline_ms,
            "database.read_audit_statement_timeout_ms must be below invocation.deadline_ms when both are enabled"
        );
    }
    resolved
        .storage
        .sql
        .validate()
        .map_err(anyhow::Error::msg)?;
    resolved
        .epoch_head_backfill
        .validate()
        .map_err(anyhow::Error::msg)?;
    resolved.sql_store.validate().map_err(anyhow::Error::msg)?;
    resolved.spaces.validate().map_err(anyhow::Error::msg)?;
    resolved
        .session_retire
        .validate()
        .map_err(anyhow::Error::msg)?;
    resolved
        .space_create_limit
        .validate()
        .map_err(anyhow::Error::msg)?;
    resolved
        .encryption_network
        .validate()
        .map_err(anyhow::Error::msg)?;
    tracing::RequestIdOrigins::new(&resolved.log.request_id_first_party_origins)
        .map_err(anyhow::Error::msg)?;
    resolved.storage.resolve();
    // Chunked artifacts are stored in PostgreSQL tables only. On any other
    // database the flag has nothing to act on, so it is switched off with a
    // notice instead of stopping the node.
    if resolved.storage.sql.chunked_artifacts
        && !resolved.storage.database().starts_with("postgres")
    {
        ::tracing::info!(
            "storage.sql.chunked_artifacts = true is ignored: chunked artifacts need a PostgreSQL database; SQL artifacts are stored whole"
        );
        resolved.storage.sql.chunked_artifacts = false;
    }
    if resolved.storage.sql.chunked_artifacts {
        let artifact_cap = resolved.storage.sql.chunked_artifact_max_bytes.as_u64();
        let account_cap = resolved.storage.sql.chunked_account_max_bytes.as_u64();
        anyhow::ensure!(
            artifact_cap > 0
                && account_cap > 0
                && artifact_cap <= i64::MAX as u64
                && account_cap <= i64::MAX as u64,
            "chunked artifacts require explicit positive capacities within int64"
        );
        // A DuckDB write's reservation is its database's size when it starts.
        // The save then copies the database as the write left it, which can be
        // larger, so the floor must hold one artifact ceiling for that copy.
        #[cfg(feature = "duckdb")]
        anyhow::ensure!(
            resolved.storage.duckdb.effective_min_free_bytes(true) >= artifact_cap,
            "storage.duckdb.min_free_bytes must be at least storage.sql.chunked_artifact_max_bytes when chunked artifacts are enabled"
        );
    }
    resolved
        .storage
        .validate_purge_ledger()
        .map_err(anyhow::Error::msg)?;
    resolved
        .validate_deletion_ledger_backup()
        .map_err(anyhow::Error::msg)?;
    resolved
        .validate_retention_read_audit_archive()
        .map_err(anyhow::Error::msg)?;
    resolved
        .validate_invocation_replay()
        .map_err(anyhow::Error::msg)?;
    resolved
        .validate_sql_store_encryption()
        .map_err(anyhow::Error::msg)?;
    resolved
        .validate_space_lifecycle()
        .map_err(anyhow::Error::msg)?;
    resolved
        .sql_store
        .validate_for_database(resolved.storage.database())
        .map_err(anyhow::Error::msg)?;
    resolved
        .resolve_database_tls()
        .map_err(anyhow::Error::msg)?;
    resolved.share_email = resolved
        .share_email
        .resolve_trust_bundle()
        .map_err(|error| anyhow::anyhow!(error))?;
    resolved
        .share_email
        .validate_v2()
        .map_err(|error| anyhow::anyhow!(error))?;
    resolved.share_email.credential_issuer_set()?;
    resolved
        .share_email
        .validate_links_origin()
        .map_err(|error| anyhow::anyhow!(error))?;
    resolved
        .share_email
        .validate_links_fetch_limits()
        .map_err(|error| anyhow::anyhow!(error))?;
    Ok(resolved)
}

/// The at-rest part of `--validate-config`: the same [`at_rest::check_config`]
/// the node runs at startup, with the root variables `main` took
/// ([`at_rest::RootEnv::take`]). It opens no key, database or socket, so the
/// guest agent counts as absent: with a TEE indicated, at-rest is refused
/// here, because its TEE checks run only at boot inside the TEE.
pub fn validate_at_rest(tinycloud_config: &Config, root_env: &at_rest::RootEnv) -> Result<()> {
    // No key is opened: a `provider` root is read from the key provider
    // only at boot.
    let roots = at_rest::EnvRoots::read(&tinycloud_config.at_rest, root_env)?;
    at_rest::check_config(
        &tinycloud_config.at_rest,
        roots.previous.as_ref(),
        at_rest::STORAGE_SEALS_EVERY_WRITE,
        at_rest::TeeState {
            indicated: dstack_indication(&tinycloud_config.tee),
            present: false,
        },
    )
}

/// The named-key routes. Mounted only while `named_keys_v1` is on, so with it
/// off these paths answer as any unmounted path does.
fn named_key_routes() -> Vec<Route> {
    rocket::routes![
        create_encryption_key,
        describe_encryption_key,
        public_encryption_key,
        block_encryption_key,
        unblock_encryption_key,
        delete_encryption_key,
    ]
}

/// Signing key lifecycle and app-facing compute routes. Mounted only while
/// `[compute] enabled = true`.
pub fn compute_signing_routes() -> Vec<Route> {
    rocket::routes![
        routes::signing::create_signing_key,
        routes::signing::describe_signing_key,
        routes::signing::block_signing_key,
        routes::signing::unblock_signing_key,
        routes::signing::sign_kb_jwt_route,
        routes::signing::delete_signing_key,
        routes::signing::rebind_signing_key_proof,
        routes::compute_credential::create_compute_alias,
        routes::compute_credential::put_compute_binding,
        routes::compute_credential::present_compute_credential,
    ]
}

/// The public Node surface keeps policy admission separate from the generic
/// delegation and invocation data plane. Share-specific data routes are not
/// mounted.
fn production_routes(named_keys_v1: bool) -> Vec<Route> {
    let mut routes = rocket::routes![
        healthcheck,
        cors,
        info,
        version,
        node_keys,
        open_host_key,
        invoke,
        delegate,
        delegation_query,
        delegation_status,
        renewal_state_control,
        revoke,
        retire_session,
        create_signed_kv_url,
        signed_kv_get,
        create_hook_ticket,
        hook_events,
        create_webhook,
        list_webhooks,
        delete_webhook,
        public_kv_get,
        public_kv_head,
        public_kv_list,
        public_kv_options,
        attestation,
        at_rest_status,
        at_rest_escrow,
        at_rest_escrow_record,
        at_rest_recovery,
        at_rest_recovery_share,
        set_quota,
        delete_quota,
        get_quota,
        list_quotas,
        get_usage,
        get_renewals,
        set_renewals,
        get_sql_store_cutovers,
        set_sql_store_cutovers,
        get_sql_store_writes,
        set_sql_store_writes,
        trigger_sql_store_cutover,
        trigger_sql_store_copy_back,
        get_stats,
        create_encryption_network,
        get_encryption_network,
        encryption_well_known,
        encryption_decrypt,
        revoke_encryption_network,
        register_policy_v3,
        get_policy_v3_status,
        policy_v3_enforcer_binding,
        authorize_policy_v3_delivery,
        policy_v3_challenge,
        policy_v3_mint,
        policy_v3_status,
        revoke_policy_v3_root,
    ];
    if named_keys_v1 {
        routes.extend(named_key_routes());
    }
    routes
}

/// Opens the deletion ledger for a node start. Unit tests wait for a held
/// lock for a fraction of a second instead of a minute.
fn open_deletion_ledger(
    path: &std::path::Path,
) -> Result<
    tinycloud_core::encryption_network::deletion_ledger::DeletionLedger,
    tinycloud_core::encryption_network::deletion_ledger::DeletionLedgerError,
> {
    use tinycloud_core::encryption_network::deletion_ledger::DeletionLedger;
    #[cfg(test)]
    return DeletionLedger::open_waiting(
        path,
        Duration::from_millis(50),
        Duration::from_millis(200),
    );
    #[cfg(not(test))]
    DeletionLedger::open(path)
}

/// What a failing deletion ledger means for this start, for its alert line.
fn ledger_failure_consequence(named_keys_v1: bool) -> &'static str {
    if named_keys_v1 {
        "named_keys_v1 is on, so the node does not start"
    } else {
        "named keys are off; the node serves"
    }
}

/// The one line a node logs per start about its deletion ledger, after replay
/// (TC-4177): the file's state (`missing` means this open created it), size,
/// delete operations, key entries, `committed` and `aborted` lines, the newest
/// `deletedAt` of any intent (`none` with no operation) and whether the final
/// line is not a whole record. Counts and a timestamp only, so two starts can
/// be compared across an OS move or deploy. It is info level: a missing or
/// empty ledger is normal on a first start, so this line states a fact and
/// does not alarm.
fn log_deletion_ledger_start(
    ledger: &tinycloud_core::encryption_network::deletion_ledger::DeletionLedger,
) {
    match ledger.start_summary() {
        Ok(summary) => ::tracing::info!(
            event = "deletion_ledger_start",
            ledger_file = summary.file.as_str(),
            bytes = summary.bytes,
            operations = summary.operations,
            key_entries = summary.key_entries,
            committed = summary.committed,
            aborted = summary.aborted,
            newest_deleted_at = summary.newest_deleted_at.as_deref().unwrap_or("none"),
            torn_tail = summary.torn_tail,
            "deletion ledger at start"
        ),
        // The file's content could not be read: only `missing` is known.
        Err(error) => ::tracing::info!(
            event = "deletion_ledger_start",
            ledger_file = if ledger.created() {
                "missing"
            } else {
                "unread"
            },
            error_kind = error.kind(),
            "deletion ledger counts unavailable at start"
        ),
    }
}

/// Settings the node no longer reads that a deployment may still set, in
/// its file or environment. Configuration extraction ignores unknown keys,
/// so each is named once at startup instead of being dropped silently.
///
/// `did_resolution.network_methods` (TC-1500): the node verifies only DIDs
/// whose keys it derives offline, and no setting enables another method.
const REMOVED_SETTINGS: &[&str] = &[
    "database.bulk_statement_timeout_ms",
    "did_resolution.network_methods",
];

fn removed_settings(config: &Figment) -> Vec<&'static str> {
    REMOVED_SETTINGS
        .iter()
        .copied()
        .filter(|setting| config.find_value(setting).is_ok())
        .collect()
}

pub async fn app_with_control(
    config: &Figment,
    tinycloud_config: &Config,
    control: Option<ControlPlaneHandle>,
) -> Result<Rocket<Build>> {
    Box::pin(app_with_control_inner(
        config,
        tinycloud_config,
        control,
        None,
    ))
    .await
}

pub async fn app_with_compute_worker(
    config: &Figment,
    tinycloud_config: &Config,
    worker_program: std::path::PathBuf,
) -> Result<Rocket<Build>> {
    Box::pin(app_with_control_inner(
        config,
        tinycloud_config,
        None,
        Some(worker_program),
    ))
    .await
}

async fn app_with_control_inner(
    config: &Figment,
    tinycloud_config: &Config,
    control: Option<ControlPlaneHandle>,
    worker_program: Option<std::path::PathBuf>,
) -> Result<Rocket<Build>> {
    // TC-887: the at-rest root variables, out of the environment before
    // anything else reads it (`main` already took them; tests haven't).
    let root_env = at_rest::RootEnv::for_boot()?;
    let tinycloud_config = resolve_runtime_config(tinycloud_config)?;
    // TC-2224: a configured threshold share dir means this node is a member.
    // The member is made non-dumpable as early as the config is known -
    // before any database connect or migration and long before routes - so
    // nothing that touches a share ever runs dumpable. Unset: nothing runs.
    if tinycloud_config
        .encryption_network
        .threshold_share_dir
        .is_some()
    {
        if let Err(error) = threshold_share::set_process_nondumpable() {
            anyhow::bail!(
                "threshold_share_dir_rejected: {error} (error_kind {})",
                error.kind()
            );
        }
    }
    let request_id_origins =
        tracing::RequestIdOrigins::new(&tinycloud_config.log.request_id_first_party_origins)
            .map_err(anyhow::Error::msg)?;
    let quota_url = std::env::var("TINYCLOUD_QUOTA_URL").ok();
    let egress_policy = Arc::new(egress::EgressPolicy::from_config(
        &tinycloud_config,
        quota_url.as_deref(),
    )?);
    if egress_policy.refresh().await.is_err() {
        ::tracing::warn!("webhook egress closed: internal endpoint lookup failed");
    }
    tinycloud_core::did_resolution::set_refusal_observer(
        prometheus::observe_did_resolution_refused,
    );
    lazy_static::initialize(&prometheus::DID_RESOLUTION_REFUSED);

    // Ensure local storage directories exist.
    // SQLite file paths and local dirs are resources the server owns — auto-create them.
    // Remote backends (Postgres, S3) are left alone; connection errors surface naturally.
    ensure_local_dirs(&tinycloud_config.storage).await?;

    prometheus::set_enabled(tinycloud_config.telemetry.enabled);

    // `log_level` (`TINYCLOUD_LOG_LEVEL`) sets the default application log
    // level; `RUST_LOG` overrides it.
    tracing::tracing_try_init(
        &tinycloud_config.log,
        config.extract_inner::<rocket::config::LogLevel>("log_level")?,
    )?;

    ::tracing::info!(offline_methods = ?tinycloud_core::did_resolution::OFFLINE_DID_METHODS,
        "did resolution policy");
    for setting in removed_settings(config) {
        ::tracing::warn!(
            setting,
            "removed setting is set and ignored; delete it from the configuration"
        );
    }

    // TC-3554: a `DstackKmsEpoch` root opens from the database's `root_wrap`
    // blob, so that source connects the database itself; nothing else
    // touches it before the identity checks below pass.
    let (key_setup, early_database, key_custody_lock): (
        StaticSecret,
        Option<RecoveringConnection>,
        Option<key_provider::KeyCustodyLock>,
    ) = match &tinycloud_config.keys.source {
        #[cfg(feature = "dstack")]
        Keys::DstackKmsEpoch(source) => {
            let (root, database) = Box::pin(dstack_kms::wrapped_node_root(&source.legacy, || {
                connect_database(&tinycloud_config)
            }))
            .await?;
            (root, Some(database), None)
        }
        keys => match Box::pin(resolve_keys(keys, &tinycloud_config.tee)).await? {
            Some(key_setup) => (key_setup, None, None),
            None => {
                // Acquire the shared key-custody lock only after TEE/static
                // checks pass and we enter local key-provider custody, holding
                // it for the lifetime of Rocket so key migration never overlaps
                // an active `serve` instance.
                let lock = key_provider::acquire_key_serve_lock(&tinycloud_config.storage.datadir)?;
                // The node's stored identity, generated on its first start. The
                // control plane only probed it at spawn, so publish what serve
                // resolved.
                let identity = key_provider::resolve_identity_state(
                    Some(&tinycloud_config.keys),
                    &tinycloud_config.storage.datadir,
                    IdentityPurpose::Serve,
                )?;
                if let Some(control) = control.as_ref() {
                    control
                        .set_identity_snapshot(key_provider::identity_snapshot(&identity))
                        .await;
                }
                let key_setup = identity
                    .secret
                    .ok_or_else(|| anyhow::anyhow!("node identity is not ready"))?;
                (key_setup, None, Some(lock))
            }
        },
    };
    // TC-3554: a pinned node DID is checked before anything uses the key or
    // writes to the database (other than `root_wrap`), and for every other
    // key source before the database is opened.
    tinycloud_config
        .keys
        .check_node_did(&key_setup.node_did())?;
    let pseudonymizer =
        std::sync::Arc::new(tinycloud_core::telemetry::Pseudonymizer::new(&key_setup));
    let tracing_fairing = tracing::TracingFairing::new(
        &tinycloud_config.log.tracing,
        std::sync::Arc::clone(&pseudonymizer),
    );
    // TC-359: publish the derived public halves so an operator can read the
    // invitation key a dstack-keyed node actually signs with.
    let (column_encryption, webhook_encryption) =
        storage_keyrings(&key_setup, &tinycloud_config.column_encryption);
    let hook_runtime = HookRuntime::new(tinycloud_config.hooks.clone(), hooks::random_ticket_key());
    let signed_url_runtime =
        signed_urls::SignedUrlRuntime::new(key_setup.derive_key(b"tinycloud/kv/signed-urls"));

    // Initialize TEE context if running in dstack mode
    let tee_context: Option<TeeContext> =
        resolve_dstack_tee_context(&tinycloud_config.at_rest, &key_setup.node_did()).await?;
    // Test-only, key-derived fallback for hosts with no real dstack TEE
    // (local dev, canonical local-launch harnesses). Gated by the
    // `local-tee` feature, which is never part of a production build. It
    // never overrides a real dstack-attested context above.
    #[cfg(feature = "local-tee")]
    let tee_context = tee_context.or_else(|| {
        ::tracing::warn!(
            "share-v2 local-tee feature active: deriving a deterministic, non-attested TEE identity from node key material"
        );
        Some(TeeContext::derive_local(&key_setup))
    });

    let database_connection = match early_database {
        Some(database) => database,
        None => connect_database(&tinycloud_config).await?,
    };
    // SQL/DuckDB artifact-size mirror folded into `store_size`. Empty here;
    // wired into SpaceDatabase, then seeded
    // from DB truth AFTER `TinyCloud::new` runs migrations (see below).
    let sql_sizes = SqlSizes::new();
    let seed_conn = database_connection.clone();

    // Encryption module: seal network private keys with the same kind of derived
    // key used for DB column encryption. In DStack mode the seal is rooted in
    // the dstack-derived `key_setup`, so this naturally lifts the network
    // private key into DStack-derived key management.
    let encryption_seal =
        ColumnEncryption::new(key_setup.derive_key(b"tinycloud/encryption/network-seal"));
    let encryption_backend = std::sync::Arc::new(LocalOneOfOneBackend::new(encryption_seal));
    let node_keypair = key_setup.node_keypair();
    let kem_backfill_backend = encryption_backend.clone();
    let encryption_service = EncryptionService::new_with_node_keypair(
        database_connection.clone(),
        node_keypair,
        encryption_backend,
    )
    .with_key_wrap_v2(tinycloud_config.encryption_network.key_wrap_v2)
    .with_key_wrap_require_v2(tinycloud_config.encryption_network.key_wrap_require_v2)
    .with_network_kem(tinycloud_config.encryption_network.network_kem_v3)
    .with_key_cap_per_network(
        tinycloud_config
            .encryption_network
            .key_cap_per_network
            .unwrap_or(tinycloud_core::encryption_network::keys::DEFAULT_KEY_CAP_PER_NETWORK),
    )
    .with_key_cap_per_app_prefix(
        tinycloud_config
            .encryption_network
            .key_cap_per_app_prefix
            .unwrap_or(tinycloud_core::encryption_network::keys::DEFAULT_KEY_CAP_PER_APP_PREFIX),
    )
    .with_key_cap_secrets(
        tinycloud_config
            .encryption_network
            .key_cap_secrets
            .unwrap_or(tinycloud_core::encryption_network::keys::DEFAULT_KEY_CAP_SECRETS),
    );

    // TC-887: at-rest state, before block storage opens so storage can hold
    // it; the keyring is installed after migrations (`at_rest::setup`).
    let at_rest_runtime = at_rest::AtRestRuntime::new(&tinycloud_config.at_rest);

    // Migrate before opening S3: its one bucket listing both reconstructs
    // SpaceSizes and records which in-flight DELETE fences were counted.
    // Object sizes come from that listing; a separate HEAD afterwards could
    // observe a DELETE in progress. The boot migration is bounded by
    // `lock_timeout`; the second pass in `new_with_encryption` finds the
    // history current, then runs the CID-alias backfill with the column key
    // before any request is served.
    Box::pin(tinycloud_core::db::migrate(&database_connection)).await?;
    let lifecycle = Box::pin(space_lifecycle_runtime(&tinycloud_config, &seed_conn)).await?;
    let deleting_fences = tinycloud_core::kv_orphans::deleting_fences(&database_connection).await?;
    let mut block_store: BlockStores = match &tinycloud_config.storage.blocks {
        Either::A(s3) => Either::A(Box::pin(s3.open_with_deleting(&deleting_fences)).await?),
        Either::B(local) => Either::B(Box::pin(local.open()).await?),
    };
    // TC-887: before the orphan collector's clone, so it names sealed copies.
    storage::attach_at_rest(&mut block_store, &at_rest_runtime);
    let orphan_store = block_store.clone();
    let tinycloud = Box::pin(TinyCloud::new_with_encryption(
        database_connection,
        block_store,
        key_setup.setup(()).await?,
        Some(column_encryption.clone()),
    ))
    .await?
    .with_sql_sizes(sql_sizes.clone())
    .with_delegated_sql_caveats(tinycloud_config.sql.delegated_caveats_enforced)
    .with_named_keys(tinycloud_config.encryption_network.named_keys_v1)
    .with_host_log(tinycloud_config.replication.enabled)
    .with_pending_revocations(tinycloud_config.replication.keep_pending_revocations)
    .with_registry_admission(
        tinycloud_config
            .spaces
            .registry_v2
            .as_deref()
            .map(|origin| {
                tinycloud_core::registry_admission::RegistryAdmission::new(
                    origin,
                    key_setup.node_did(),
                )
                .and_then(|admission| {
                    admission.with_outage_cache(Duration::from_secs(
                        tinycloud_config.spaces.registry_cache_max_age_seconds,
                    ))
                })
                .map(Arc::new)
            })
            .transpose()?,
    );
    // SQL and DuckDB requests need a first artifact inventory. Nothing else
    // does, so startup and readiness do not wait for it. A configured write
    // fence answers without one.
    if !tinycloud_config.database.write_fence {
        tinycloud.start_artifact_inventory();
        tinycloud.clear_own_retires().await?;
    }
    // TC-2871: with lifecycle on, every space data path consults the fence,
    // and the fence refuses all space traffic until reconciliation succeeds.
    let tinycloud = match &lifecycle {
        Some((runtime, _)) => tinycloud.with_space_purge_fence(runtime.fence.clone()),
        None => tinycloud,
    };
    let (read_database, has_separate_read_pool) =
        connect_read_database(&tinycloud_config, &seed_conn).await?;
    let tinycloud = tinycloud
        .with_read_pool(read_database, has_separate_read_pool)
        .with_auth_graph_cache(
            tinycloud_config.cache.auth_graph_enabled,
            tinycloud_config.cache.auth_graph_max_bytes,
        );
    let tinycloud = match connect_read_audit_pool(&tinycloud_config).await? {
        Some(pool) => tinycloud.with_read_audit_pool(
            pool,
            tinycloud_config.database.read_audit_connections as usize,
        ),
        None => tinycloud,
    };
    let tinycloud = tinycloud
        .with_read_audit_storage_mode(tinycloud_config.retention.read_audit_archive.storage_mode);
    if tinycloud_config.retention.read_audit_archive.storage_mode
        == tinycloud_core::ReadAuditStorageMode::Partitioned
    {
        let boot_now = time::OffsetDateTime::now_utc();
        let boot_cutoff = tinycloud_config
            .retention
            .read_audit_archive
            .enabled
            .then_some(tinycloud_config.retention.read_audit_archive.retention_days)
            .flatten()
            .map(|days| archive_cutoff_utc(boot_now, days));
        tinycloud_core::read_audit_partition::ensure_weekly_partitions_after(
            &seed_conn,
            boot_now,
            1,
            tinycloud_config
                .retention
                .read_audit_archive
                .partition_lookahead_weeks,
            boot_cutoff,
        )
        .await?;
    }
    let renewer_epoch = tinycloud
        .renewal_identity()
        .map(|identity| identity.epoch)
        .ok_or_else(|| anyhow::anyhow!("node renewal identity is not initialized"))?;
    let node_public_keys = NodePublicKeys::derive_at_epoch(&key_setup, renewer_epoch);
    tinycloud.set_read_audit_wait(Duration::from_millis(
        tinycloud_config.database.read_audit_wait_ms,
    ));
    tinycloud.set_read_audit_linger(Duration::from_millis(
        tinycloud_config.database.read_audit_linger_ms,
    ));
    // With `threshold_share_dir` set, the node is a threshold member and was
    // already made non-dumpable at the top of startup. The share directory
    // must still be a private, owned, lockable dir, or the start is refused
    // before any route is served (TC-2224). The returned guard holds the
    // directory's lock until Rocket drops it, so a second node on the same
    // volume is refused for as long as this one runs. Unset, nothing runs.
    let threshold_share_guard = match tinycloud_config
        .encryption_network
        .threshold_share_dir
        .as_deref()
    {
        Some(dir) => match threshold_share::guard_threshold_share_dir(dir) {
            Ok(guard) => Some(guard),
            Err(error) => anyhow::bail!(
                "threshold_share_dir_rejected: {error} (error_kind {})",
                error.kind()
            ),
        },
        None => None,
    };
    // With `named_keys_v1` on, a deletion ledger that cannot be opened or
    // replayed stops the start: the node never serves with the gate quietly
    // off. With it off, the failure is logged and the rest of the node serves.
    let named_keys_enabled = tinycloud_config.encryption_network.named_keys_v1;
    let deletion_ledger = match tinycloud_config
        .encryption_network
        .deletion_ledger_path
        .as_deref()
        .map(|path| open_deletion_ledger(path).map_err(|error| (path, error)))
        .transpose()
    {
        Ok(ledger) => ledger.map(Arc::new),
        Err((path, error)) => {
            ::tracing::error!(
                event = "deletion_ledger_open_failed",
                error_kind = error.kind(),
                "deletion ledger could not be opened: {}",
                ledger_failure_consequence(named_keys_enabled)
            );
            if named_keys_enabled {
                anyhow::bail!(
                    "deletion_ledger_open_failed: {error} ({}, error_kind {}); named_keys_v1 is on, so the node does not start",
                    path.display(),
                    error.kind()
                );
            }
            None
        }
    };
    let encryption_service = encryption_service
        .with_sqlite_writer_lock(tinycloud.sqlite_writer_lock())
        .with_deletion_ledger(deletion_ledger.clone());
    // The ML-KEM backfill job uses its own service on the same database,
    // backend and writer lock; it needs no node keypair.
    let kem_backfill = tinycloud_config
        .encryption_network
        .network_kem_backfill
        .then(|| {
            std::sync::Arc::new(
                EncryptionService::new(
                    seed_conn.clone(),
                    encryption_service.node_did().to_owned(),
                    kem_backfill_backend,
                )
                .with_sqlite_writer_lock(tinycloud.sqlite_writer_lock()),
            )
        });
    // Runs after the migrations: a key row under `apps/`, `secrets/`, or
    // `biometrics/` that is not a deletable key stops the node from starting.
    tinycloud_core::encryption_network::keys::ensure_no_deterministic_app_keys(&seed_conn).await?;
    // The deletion ledger is replayed onto the database before any route is
    // served, so a delete that a restore or a crash left out is applied
    // first.
    if let Some(ledger) = &deletion_ledger {
        match ledger.replay_at_start(&seed_conn).await {
            Ok(report) => {
                if ledger.dropped_tail_bytes() > 0 || report.applied > 0 || report.torn_tail {
                    ::tracing::warn!(
                        event = "deletion_ledger_replayed",
                        operations = report.operations,
                        aborted_operations = report.aborted_operations,
                        applied = report.applied,
                        not_deletable = report.not_deletable,
                        newer_version = report.newer_version,
                        dropped_tail_bytes = ledger.dropped_tail_bytes(),
                        torn_tail = report.torn_tail,
                        "deletion ledger replayed at start"
                    );
                }
                log_deletion_ledger_start(ledger);
            }
            Err(error) => {
                ::tracing::error!(
                    event = "deletion_ledger_replay_failed",
                    error_kind = error.kind(),
                    "deletion ledger replay failed: {}",
                    ledger_failure_consequence(named_keys_enabled)
                );
                if named_keys_enabled {
                    anyhow::bail!(
                        "deletion_ledger_replay_failed: {error} ({}, error_kind {}); named_keys_v1 is on, so the node does not start",
                        ledger.path().display(),
                        error.kind()
                    );
                }
            }
        }
    }
    let deletion_ledger_backup = match (
        &deletion_ledger,
        &tinycloud_config.encryption_network.deletion_ledger_backup,
    ) {
        (Some(ledger), Some(backup_cfg)) => match backup_cfg.open().await {
            Ok(store) => {
                let coordinator = Arc::new(
                    storage::deletion_ledger_backup::DeletionLedgerBackupCoordinator::new(
                        Arc::clone(ledger),
                        Arc::new(store),
                    ),
                );
                match coordinator
                    .backup_now(storage::deletion_ledger_backup::BackupReason::Startup)
                    .await
                {
                    Ok(receipt) => {
                        storage::deletion_ledger_backup::log_backup_succeeded(
                            storage::deletion_ledger_backup::BackupReason::Startup,
                            &receipt,
                        );
                    }
                    Err(error) => {
                        storage::deletion_ledger_backup::log_backup_failed(
                            storage::deletion_ledger_backup::BackupReason::Startup,
                            &error,
                        );
                    }
                }
                Some(coordinator)
            }
            Err(error) => {
                storage::deletion_ledger_backup::log_backup_failed(
                    storage::deletion_ledger_backup::BackupReason::Startup,
                    &error,
                );
                None
            }
        },
        _ => None,
    };
    let tinycloud = tinycloud
        .with_named_keys(named_keys_enabled)
        .with_witness_audiences(tinycloud_config.compute.witness_audiences.clone());
    let routes = production_routes(named_keys_enabled);
    #[cfg(feature = "tc-bench-v1")]
    let mut routes = routes;

    #[cfg(feature = "tc-bench-v1")]
    routes.extend(rocket::routes![
        tc_bench_auth_verify,
        tc_bench_kv_put,
        tc_bench_kv_get,
        tc_bench_block_put,
        tc_bench_block_get,
        tc_bench_health,
    ]);
    let raw_artifact_repository = node_artifact_repository(&tinycloud, &at_rest_runtime)
        .with_max_write_bytes(
            tinycloud_config
                .storage
                .sql
                .max_artifact_write_bytes
                .as_u64(),
        )
        .with_max_read_bytes(
            tinycloud_config
                .storage
                .sql
                .max_artifact_read_bytes
                .as_u64(),
        )
        .with_chunk_limits(
            tinycloud_config.storage.sql.chunked_artifacts.then_some(
                tinycloud_core::database_artifacts::chunks::ChunkLimits {
                    artifact_bytes: tinycloud_config
                        .storage
                        .sql
                        .chunked_artifact_max_bytes
                        .as_u64(),
                    account_bytes: tinycloud_config
                        .storage
                        .sql
                        .chunked_account_max_bytes
                        .as_u64(),
                },
            ),
        );
    raw_artifact_repository.configure_chunked_storage().await?;
    let artifact_collector = raw_artifact_repository
        .chunk_storage_active()
        .await?
        .then_some(raw_artifact_repository.clone());
    // TC-887: `encrypt` and `strict` re-seal the plaintext parts written
    // before at-rest was on; `strict` then refuses plaintext parts.
    let part_reseal_pace = tinycloud_config
        .storage
        .sql
        .part_reseal_bytes_per_second
        .as_u64();
    let part_resealer = (at_rest_runtime.mode() != tinycloud_core::at_rest::AtRestMode::Off
        && part_reseal_pace != 0)
        .then(|| (raw_artifact_repository.clone(), part_reseal_pace));
    let database_artifact_repository: Arc<dyn DatabaseArtifactRepository> = Arc::new(
        SizeTrackingArtifactRepository::new(Arc::new(raw_artifact_repository), sql_sizes.clone()),
    );

    // Seed the SQL-size mirror AFTER `TinyCloud::new` ran migrations — the
    // `database_artifact` table now exists (seeding before migrations would
    // fail boot on a fresh datadir). Runs before Rocket serves any request.
    sql_sizes.seed_from(&seed_conn).await?;
    tinycloud_core::sql::store::mode::record_node_version(
        &seed_conn,
        &key_setup.node_did(),
        env!("CARGO_PKG_VERSION"),
        true,
    )
    .await
    .map_err(|error| anyhow::anyhow!("sql_store node version registration: {error}"))?;
    // TC-1578: the S3 block store sizes spaces from objects with bytes, so a
    // hosted space with no blocks has no entry after a restart. Give every
    // space in the table one (existing byte counts are kept).
    let seeded_spaces = tinycloud.seed_store_sizes().await?;
    ::tracing::info!(spaces = seeded_spaces, "seeded block-store space sizes");
    // TC-887: at-rest keys (after migrations). Off unless configured; an
    // `encrypt`/`strict` mode whose escrow gate fails stops the boot here.
    Box::pin(at_rest::setup(
        &at_rest_runtime,
        &tinycloud_config.at_rest,
        &tinycloud_config.storage,
        key_setup.as_bytes(),
        &root_env,
        seed_conn.clone(),
        tinycloud.sqlite_writer_lock(),
        tinycloud.space_purge_fence().cloned(),
        tee_context.as_ref(),
        dstack_indication(&tinycloud_config.tee),
    ))
    .await?;
    at_rest_runtime.spawn_gate_retry(std::time::Duration::from_secs(30));
    #[cfg(feature = "tc-bench-v1")]
    let bench_state = BenchState::new(
        &tinycloud_config.tc_bench,
        seed_conn.clone(),
        if tinycloud_config.storage.database().starts_with("sqlite") {
            1
        } else {
            100
        },
    )
    .await?;

    // One disk budget for the node: SQL and DuckDB writes reserve from it.
    let sql_durability = tinycloud_config.storage.sql.durability();
    #[cfg(feature = "duckdb")]
    let disk_budget = sql_durability.budget.clone();
    let sql_store_enabled = tinycloud_config.sql_store.enabled;
    let sql_store_allowlist =
        tinycloud_core::sql::store::SpaceAllowlist::new(tinycloud_config.sql_store.spaces.clone());
    let mut sql_service = SqlService::new(
        tinycloud_config.storage.sql.path.clone().expect("resolved"),
        tinycloud_config.storage.sql.memory_threshold.as_u64(),
        database_artifact_repository.clone(),
    )
    .with_wait_bounds(tinycloud_config.storage.sql.wait_bounds())
    .with_max_in_flight_exports_per_space(
        tinycloud_config.storage.sql.max_in_flight_exports_per_space,
    )
    .with_durability(sql_durability)
    .with_ddl_policy(tinycloud_config.storage.sql.ddl_requires_schema)
    .with_retry_policy(seed_conn.retry_policy())
    .with_sql_sizes(sql_sizes.clone())
    .with_store_backlog_bounds(
        tinycloud_config.sql_store.store_backlog_bounds().0,
        tinycloud_config.sql_store.store_backlog_bounds().1,
    )
    .with_store_outage_deadline(Duration::from_secs(
        tinycloud_config.sql_store.store_outage_deadline_secs,
    ));
    if let Some(fence) = tinycloud.space_purge_fence().cloned() {
        sql_service = sql_service.with_space_purge_fence(fence, seed_conn.clone());
    }
    let sql_store_gate = Arc::new(tinycloud_core::sql::store::local::LeasedModeGate::new(
        seed_conn.clone(),
        key_setup.node_did(),
    ));
    if sql_store_enabled {
        sql_service = sql_service.with_store_master_gate(sql_store_gate.clone());
    }
    let sql_store_encryption = validate_sql_store_boot(&tinycloud_config, &at_rest_runtime)?;
    let (sql_store_shadow, cutover_coordinator) = if sql_store_enabled
        && !sql_store_allowlist.is_empty()
    {
        let sql_store_cfg = tinycloud_config.sql_store.clone();
        let storage_cfg = tinycloud_config.storage.clone();
        let artifacts = database_artifact_repository.clone();
        let backend = sql_store::SqlStoreObjectBackend::open(&storage_cfg)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let backend_store = backend.as_object_store();
        let cutover_allowlist = sql_store_allowlist.clone();
        let handle = sql_store::maybe_build_for_node(
            true,
            sql_store_allowlist,
            tinycloud.connection().sea_orm_connection(),
            &backend,
            async move {
                Ok(sql_store::ShadowRuntime {
                    store: backend_store,
                    artifacts,
                    scratch_dir: storage_cfg.content_dir().join("sql-store-scratch"),
                    scratch_bytes: sql_store_cfg.spool_cap.as_u64(),
                    scheduler: tinycloud_core::sql::store::shadow::scheduler::SchedulerConfig {
                        policy: tinycloud_core::sql::store::shadow::machine::Policy {
                            interval: Duration::from_secs(sql_store_cfg.upload_interval_secs),
                            ..Default::default()
                        },
                        upload_bytes: sql_store_cfg.upload_bytes.as_u64(),
                        pg_concurrency: usize::try_from(sql_store_cfg.pg_concurrency).unwrap_or(2),
                        daily_upload_byte_budget: sql_store_cfg.daily_upload_byte_budget.as_u64(),
                        ..Default::default()
                    },
                    metrics: Arc::new(tinycloud_core::sql::store::shadow::metrics::NoopMetrics),
                })
            },
            tinycloud.space_purge_fence().cloned(),
            Some(sql_store_gate.clone()),
            Some(sql_service.clone()),
            sql_store_encryption.clone(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(handle) = handle {
            sql_service = sql_service.with_shadow(handle.sink());
            let coord = Arc::new(
                tinycloud_core::sql::store::cutover::CutoverCoordinator::new(
                    tinycloud_core::sql::store::cutover::CutoverDeps {
                        control: tinycloud.connection().sea_orm_connection().clone(),
                        store: handle.store(),
                        sql_service: sql_service.clone(),
                        disk: tinycloud_core::sql::store::shadow::budget::DiskBudget::new(
                            handle.scratch_dir().to_path_buf(),
                            handle.scratch_bytes(),
                        ),
                        node_id: key_setup.node_did(),
                        scheduler: Some(handle.clean_probe()),
                        allowlist: cutover_allowlist,
                        restore_metrics: Arc::new(
                            tinycloud_core::sql::store::shadow::metrics::NoopMetrics,
                        ),
                        encryption: sql_store_encryption.clone(),
                    },
                    tinycloud_core::sql::store::cutover::CutoverConfig {
                        initial_cutovers_paused: tinycloud_config.sql_store.cutovers_paused,
                        ..Default::default()
                    },
                ),
            );
            let boot = coord.recover_on_boot().await?;
            ::tracing::info!(
                event = "sql_store_boot_recovery",
                aborted_cutting_over = boot.aborted_cutting_over,
                reopened_store_master = boot.reopened_store_master,
                fenced_store_master = boot.fenced_store_master,
                aborted_copying_back = boot.aborted_copying_back,
                "sql_store boot recovery completed"
            );
            (Some(handle), Some(coord))
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    let mut policy_v3_runtime =
        PolicyV3Runtime::new(seed_conn.clone(), key_setup.node_did(), key_setup.clone())
            .with_sqlite_writer_lock(tinycloud.sqlite_writer_lock());
    if tinycloud_config.share_email.enabled {
        let links_origin =
            links_fetch::LinksOrigin::parse(&tinycloud_config.share_email.links_origin)
                .map_err(|error| anyhow::anyhow!(error))?;
        let links = Arc::new(
            links_fetch::ApiLinkFetcher::new(
                egress_policy.clone(),
                links_origin,
                tinycloud_config.share_email.links_origin_allow_private,
            )
            // Every read is signed with the node identity key, the key that
            // signs the delivery admission.
            .with_read_signer(links_read_auth::ReadSigner::new(key_setup.clone())),
        );
        policy_v3_runtime =
            policy_v3_runtime.with_delivery(&tinycloud_config.share_email, links)?;
    }
    let signing_deletion_ledger = match tinycloud_config
        .compute
        .signing_deletion_ledger_path
        .as_deref()
        .map(tinycloud_core::signing_keys::SigningDeletionLedger::open)
        .transpose()
    {
        Ok(ledger) => ledger.map(Arc::new),
        Err(error) => {
            ::tracing::error!(
                event = "deletion_ledger_open_failed",
                error_kind = error.kind(),
                "deletion ledger could not be opened: {}",
                if tinycloud_config.compute.enabled {
                    "signing deletion ledger; compute is on, so the node does not start"
                } else {
                    "signing deletion ledger; compute is off; the node serves"
                }
            );
            if tinycloud_config.compute.enabled {
                anyhow::bail!("signing_deletion_ledger_open_failed: {error}");
            }
            None
        }
    };
    if let Some(ledger) = &signing_deletion_ledger {
        if let Err(error) = ledger.replay_at_start(&seed_conn).await {
            ::tracing::error!(
                event = "deletion_ledger_replay_failed",
                error_kind = error.kind(),
                "deletion ledger replay failed: {}",
                if tinycloud_config.compute.enabled {
                    "signing deletion ledger; compute is on, so the node does not start"
                } else {
                    "signing deletion ledger; compute is off; the node serves"
                }
            );
            if tinycloud_config.compute.enabled {
                anyhow::bail!("signing_deletion_ledger_replay_failed: {error}");
            }
        }
    }
    if tinycloud_config.compute.enabled && signing_deletion_ledger.is_none() {
        anyhow::bail!(
            "compute.signing_deletion_ledger_path is required when [compute].enabled = true"
        );
    }
    let signing_keyring = ColumnEncryption::for_signing_keys(
        key_setup.derive_key(b"tinycloud/column-encryption/root"),
    );
    let signing_service = tinycloud_core::signing_keys::SigningService::new(
        seed_conn.clone(),
        signing_keyring,
        key_setup.node_did(),
        tinycloud_config.compute.witness_audiences.clone(),
        signing_deletion_ledger.clone(),
    );
    let compute_alias_store =
        tinycloud_core::compute_aliases::ComputeAliasStore::new(seed_conn.clone());
    let compute_binding_store =
        tinycloud_core::compute_bindings::ComputeBindingStore::new(seed_conn.clone());
    let node_compute_signer =
        compute::NodeComputeSigner::derive_from_root(key_setup.as_bytes(), key_setup.node_did());
    let signing_quota_store =
        tinycloud_core::signing_keys::SigningQuotaStore::new(seed_conn.clone())
            .with_sqlite_writer_lock(tinycloud.sqlite_writer_lock())
            .with_renewal_identity(tinycloud.renewal_identity());

    // The pinned issuer set is built (and every set-load rule applied) whether
    // or not share-email is enabled; a violation stops the node from starting.
    let credential_issuers = tinycloud_config.share_email.credential_issuer_set()?;
    let compute_issuers = Arc::new(credential_issuers.clone());
    if !credential_issuers.is_empty() {
        policy_v3_runtime = policy_v3_runtime.with_credential_issuers(credential_issuers);
    }
    let delivery_fetch_limiter = policy_v3_runtime.fetch_limiter().clone();

    #[cfg(feature = "duckdb")]
    let duckdb_service = DuckDbService::new(
        tinycloud_config
            .storage
            .duckdb
            .path
            .clone()
            .expect("resolved"),
        tinycloud_config.storage.duckdb.memory_threshold.as_u64(),
        tinycloud_config.storage.duckdb.idle_timeout_secs,
        tinycloud_config
            .storage
            .duckdb
            .max_memory_per_connection
            .clone(),
        database_artifact_repository,
    )
    // Keyed on the configured flag, as the startup floor check is.
    .with_disk_policy(
        tinycloud_config
            .storage
            .duckdb
            .disk_policy(tinycloud_config.storage.sql.chunked_artifacts, disk_budget),
    );
    #[cfg(feature = "duckdb")]
    duckdb_service.sweep_stale_cache_files().await;

    // TC-2871 (restore runbook step 7): verify every purge-ledger record and
    // reconcile before anything serves. Any failure stops the start.
    let lifecycle = match lifecycle {
        Some((runtime, ledger)) => {
            let stores = Arc::new(space_purge_executor::PurgeStores {
                blocks: orphan_store.clone(),
                ledger,
                sql: sql_service.clone(),
                #[cfg(feature = "duckdb")]
                duckdb: Some(duckdb_service.clone()),
                #[cfg(not(feature = "duckdb"))]
                duckdb: Some(DuckDbCacheStore::new(
                    tinycloud_config
                        .storage
                        .duckdb
                        .path
                        .clone()
                        .expect("resolved"),
                )),
                sql_objects: space_purge_executor::PurgeSqlObjects::open(&tinycloud_config.storage)
                    .await?,
                encryption: Some(column_encryption),
                deletions: deletion_ledger.clone(),
                deletion_ledger_backup: deletion_ledger_backup.clone(),
                at_rest_keyring: at_rest_runtime.keyring().cloned(),
                signing_deletions: signing_deletion_ledger.clone(),
            });
            let runtime = runtime.with_storage_layout(stores.layout().map_err(anyhow::Error::msg)?);
            let report = Box::pin(runtime.reconcile(&stores))
                .await
                .context("purge ledger reconciliation failed; space data is not served")?;
            report.log();
            Some((runtime, stores))
        }
        None => None,
    };

    // Billing shares TINYCLOUD_ADMIN_SECRET with the node (it calls the
    // node's admin API with it) and accepts it on quota fetches (TC-627).
    let quota_cache = QuotaCache::new(tinycloud_config.storage.limit, quota_url)
        .with_request_id_origins(&request_id_origins)
        .with_service_secret(std::env::var("TINYCLOUD_ADMIN_SECRET").ok());
    let invocation_replay_cache = node_replay_cache(&tinycloud)
        .with_read_batch_config(tinycloud_config.invocation_replay.batch_config());

    let rate_limiter = RateLimiter::new(&tinycloud_config.public_spaces);
    let space_create_limiter =
        space_create_limit::SpaceCreateLimiter::new(&tinycloud_config.space_create_limit);
    // TC-3443: the retire request's audience is this node's DID, the one
    // owner-signed key deletes are addressed to.
    let session_retire_runtime = SessionRetireRuntime::new(
        encryption_service.node_did().to_owned(),
        &tinycloud_config.session_retire,
    );
    let webhook_dispatcher = WebhookDispatcher::new(
        tinycloud.clone(),
        tinycloud_config.hooks.clone(),
        webhook_encryption.clone(),
        egress_policy.clone(),
    )?;
    spawn_webhook_dispatcher(webhook_dispatcher);

    let staging_store = tinycloud_config.storage.staging.open().await?;
    let replicator = replicator::Replicator::new(
        tinycloud.clone(),
        staging_store.clone(),
        tinycloud_config.replication.clone(),
        tinycloud_config.compute.clone(),
    )?;
    let archive_provider = validate_read_audit_archive_boot(&tinycloud_config, &at_rest_runtime)?;
    let archive_store = if tinycloud_config.retention.enabled
        && tinycloud_config.retention.read_audit_archive.enabled
    {
        match &tinycloud_config.retention.read_audit_archive.store {
            Some(store_cfg) => Some(
                store_cfg
                    .open()
                    .await
                    .map_err(|error| anyhow::anyhow!("open read-audit archive store: {error}"))?,
            ),
            None => None,
        }
    } else {
        None
    };
    let mut compute_service =
        compute::ComputeService::new(tinycloud_config.compute.clone(), key_setup.clone())
            .map_err(anyhow::Error::msg)?;
    if let Some(program) = worker_program {
        compute_service = compute_service.with_worker_program(program);
    }
    Ok(build_rocket(RocketBuildInputs {
        config,
        tinycloud_config: &tinycloud_config,
        control,
        routes,
        artifact_collector,
        part_resealer,
        kem_backfill,
        egress_policy,
        delivery_fetch_limiter,
        tracing_fairing,
        tinycloud,
        node_public_keys,
        sql_service,
        sql_store_gate,
        sql_store_enabled,
        sql_store_shadow,
        cutover_coordinator,
        seed_conn,
        node_did: key_setup.node_did(),
        renewal_scheduler_secret: key_setup,
        orphan_store,
        #[cfg(feature = "tc-bench-v1")]
        bench_state,
        #[cfg(feature = "duckdb")]
        duckdb_service,
        quota_cache,
        invocation_replay_cache,
        hook_runtime,
        signed_url_runtime,
        webhook_encryption,
        rate_limiter,
        session_retire_runtime,
        space_create_limiter,
        tee_context,
        at_rest_runtime,
        encryption_service,
        policy_v3_runtime,
        staging_store,
        replicator,
        lifecycle,
        threshold_share_guard,
        key_custody_lock,
        deletion_ledger_backup,
        archive_store,
        archive_provider,
        compute_service,
        signing_service,
        compute_alias_store,
        compute_binding_store,
        node_compute_signer,
        signing_quota_store,
        compute_issuers,
    }))
}

fn unlocked_at_rest_provider(
    feature: &str,
    cfg: &config::Config,
    at_rest_runtime: &at_rest::AtRestRuntime,
) -> anyhow::Result<Arc<dyn tinycloud_core::at_rest::DataKeyProvider>> {
    if !at_rest::enabled(&cfg.at_rest) {
        anyhow::bail!("{feature} requires at_rest encryption to be enabled and unlocked");
    }
    let provider = at_rest_runtime.provider().ok_or_else(|| {
        anyhow::anyhow!("{feature} requires an initialized at_rest DataKeyProvider")
    })?;
    if let Some(keyring) = at_rest_runtime.keyring() {
        if keyring.state() != tinycloud_core::at_rest::KeyringState::Unlocked {
            anyhow::bail!("{feature} refuses to boot while at_rest keyring is locked");
        }
    }
    provider.object_name_key().map_err(|e| {
        anyhow::anyhow!("{feature} requires an unlocked at_rest DataKeyProvider: {e}")
    })?;
    Ok(provider)
}

/// The at-rest provider a sealing feature runs with at boot. A node whose
/// keyring booted locked (an escrow node waiting for its holders) still
/// starts: the feature gets the keyring and pauses while the keys are locked,
/// then resumes on its own once recovery unlocks them. Nothing falls back to
/// plaintext. A node without at_rest is refused here; the callers decide
/// whether a plaintext opt-in applies.
fn boot_at_rest_provider(
    feature: &str,
    cfg: &config::Config,
    at_rest_runtime: &at_rest::AtRestRuntime,
) -> anyhow::Result<Arc<dyn tinycloud_core::at_rest::DataKeyProvider>> {
    if !at_rest::enabled(&cfg.at_rest) {
        anyhow::bail!("{feature} requires at_rest encryption to be enabled");
    }
    let provider = at_rest_runtime.provider().ok_or_else(|| {
        anyhow::anyhow!("{feature} requires an initialized at_rest DataKeyProvider")
    })?;
    if provider.object_name_key().is_err() {
        ::tracing::info!(
            event = "at_rest_feature_paused_keys_locked",
            feature,
            "at-rest keys are locked: {feature} is paused until escrow recovery unlocks them"
        );
    }
    Ok(provider)
}

fn validate_read_audit_archive_boot(
    cfg: &config::Config,
    at_rest_runtime: &at_rest::AtRestRuntime,
) -> anyhow::Result<Option<Arc<dyn tinycloud_core::at_rest::DataKeyProvider>>> {
    if !cfg.retention.read_audit_archive.enabled {
        return Ok(None);
    }
    boot_at_rest_provider(
        "retention.read_audit_archive.enabled = true",
        cfg,
        at_rest_runtime,
    )
    .map(Some)
}

fn validate_sql_store_boot(
    cfg: &config::Config,
    at_rest_runtime: &at_rest::AtRestRuntime,
) -> anyhow::Result<Option<Arc<dyn tinycloud_core::at_rest::DataKeyProvider>>> {
    if !cfg.sql_store.enabled {
        return Ok(None);
    }
    match boot_at_rest_provider("sql_store.enabled = true", cfg, at_rest_runtime) {
        Ok(provider) => Ok(Some(provider)),
        Err(err) if cfg.sql_store.allow_plaintext && !at_rest::enabled(&cfg.at_rest) => {
            ::tracing::warn!(
                reason = %err,
                "sql_store.allow_plaintext = true enabled: uploading unencrypted SQL objects because at_rest is disabled"
            );
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

async fn resolve_dstack_tee_context(
    at_rest_cfg: &config::AtRestConfig,
    enforcer_did: &str,
) -> Result<Option<TeeContext>> {
    #[cfg(feature = "dstack")]
    {
        if dstack::is_available() {
            match dstack::get_info().await {
                Ok(info) => {
                    ::tracing::info!(
                        app_id = %info.app_id,
                        compose_hash = %info.compose_hash,
                        "Running in dstack TEE mode"
                    );
                    Ok(Some(TeeContext {
                        app_id: info.app_id,
                        compose_hash: info.compose_hash,
                        instance_id: info.instance_id,
                        enforcer_did: enforcer_did.to_owned(),
                    }))
                }
                Err(e) => {
                    // TC-887: at-rest must not boot as non-TEE when it
                    // can't tell; that would skip its TEE checks.
                    at_rest::refuse_unknown_tee(at_rest_cfg, &e)?;
                    ::tracing::warn!("dstack socket available but get_info failed: {}", e);
                    Ok(None)
                }
            }
        } else {
            Ok(None)
        }
    }
    #[cfg(not(feature = "dstack"))]
    {
        let _ = (at_rest_cfg, enforcer_did);
        Ok(None)
    }
}

pub(crate) async fn unlock_cli_at_rest(
    config: &Config,
    conn: &RecoveringConnection,
) -> Result<Option<CliAtRest>> {
    if !at_rest::enabled(&config.at_rest) {
        return Ok(None);
    }
    let root_env = at_rest::RootEnv::for_boot()?;
    let (node_root_bytes, enforcer_did): (Vec<u8>, String) = match &config.keys.source {
        #[cfg(feature = "dstack")]
        Keys::DstackKmsEpoch(source) => {
            let db = conn.clone();
            let (secret, _db) =
                Box::pin(dstack_kms::wrapped_node_root(&source.legacy, move || {
                    let db = db.clone();
                    async move { Ok(db) }
                }))
                .await?;
            (secret.as_bytes().to_vec(), secret.node_did())
        }
        keys => match Box::pin(resolve_keys(keys, &config.tee)).await? {
            Some(secret) => (secret.as_bytes().to_vec(), secret.node_did()),
            None => {
                let identity = key_provider::resolve_identity_state(
                    Some(&config.keys),
                    &config.storage.datadir,
                    IdentityPurpose::Probe,
                )?;
                match identity.secret {
                    Some(secret) => (secret.as_bytes().to_vec(), secret.node_did()),
                    None => {
                        if config.at_rest.root_source == config::AtRestRootSource::Escrow {
                            anyhow::bail!("node identity is required to unlock escrow at_rest keys")
                        }
                        (vec![0u8; 32], identity.node_did.unwrap_or_default())
                    }
                }
            }
        },
    };
    let runtime = at_rest::AtRestRuntime::new(&config.at_rest);
    runtime.declare_seal_path(at_rest::SealPath::Blocks);
    runtime.declare_seal_path(at_rest::SealPath::SqlArtifacts);
    let tee_context = resolve_dstack_tee_context(&config.at_rest, &enforcer_did).await?;
    Box::pin(at_rest::setup(
        &runtime,
        &config.at_rest,
        &config.storage,
        &node_root_bytes,
        &root_env,
        conn.clone(),
        None,
        None,
        tee_context.as_ref(),
        dstack_indication(&config.tee),
    ))
    .await?;
    let provider = unlocked_at_rest_provider("sql-store restore-check", config, &runtime)?;
    Ok(Some(CliAtRest { runtime, provider }))
}

/// A CLI tool's unlocked at-rest state: the runtime, which reads sealed
/// SQL artifacts by the node's mode (TC-887), and its key provider.
pub(crate) struct CliAtRest {
    pub runtime: Arc<at_rest::AtRestRuntime>,
    pub provider: Arc<dyn tinycloud_core::at_rest::DataKeyProvider>,
}

struct RocketBuildInputs<'a> {
    config: &'a Figment,
    tinycloud_config: &'a Config,
    control: Option<ControlPlaneHandle>,
    routes: Vec<Route>,
    artifact_collector: Option<SeaOrmDatabaseArtifactRepository>,
    /// TC-887: the at-rest re-seal job and its pace in plaintext bytes per
    /// second, see [`reseal_artifact_parts`].
    part_resealer: Option<(SeaOrmDatabaseArtifactRepository, u64)>,
    kem_backfill: Option<Arc<EncryptionService>>,
    egress_policy: Arc<egress::EgressPolicy>,
    delivery_fetch_limiter: Arc<delivery_limiter::FetchLimiter>,
    tracing_fairing: tracing::TracingFairing,
    tinycloud: TinyCloud,
    node_public_keys: NodePublicKeys,
    sql_service: SqlService,
    sql_store_gate: Arc<tinycloud_core::sql::store::local::LeasedModeGate>,
    sql_store_enabled: bool,
    sql_store_shadow: Option<sql_store::ShadowHandle>,
    cutover_coordinator: Option<Arc<tinycloud_core::sql::store::cutover::CutoverCoordinator>>,
    seed_conn: RecoveringConnection,
    node_did: String,
    renewal_scheduler_secret: StaticSecret,
    orphan_store: BlockStores,
    #[cfg(feature = "tc-bench-v1")]
    bench_state: BenchState,
    #[cfg(feature = "duckdb")]
    duckdb_service: DuckDbService,
    quota_cache: QuotaCache,
    invocation_replay_cache: InvocationReplayCache,
    hook_runtime: HookRuntime,
    signed_url_runtime: signed_urls::SignedUrlRuntime,
    webhook_encryption: ColumnEncryption,
    rate_limiter: RateLimiter,
    session_retire_runtime: SessionRetireRuntime,
    space_create_limiter: space_create_limit::SpaceCreateLimiter,
    tee_context: Option<TeeContext>,
    at_rest_runtime: Arc<at_rest::AtRestRuntime>,
    encryption_service: EncryptionService,
    policy_v3_runtime: PolicyV3Runtime,
    staging_store: BlockStage,
    replicator: replicator::Replicator,
    lifecycle: Option<(
        space_lifecycle::LifecycleRuntime,
        Arc<space_purge_executor::PurgeStores>,
    )>,
    threshold_share_guard: Option<threshold_share::ThresholdShareGuard>,
    key_custody_lock: Option<key_provider::KeyCustodyLock>,
    deletion_ledger_backup:
        Option<Arc<storage::deletion_ledger_backup::DeletionLedgerBackupCoordinator>>,
    archive_store: Option<crate::storage::read_audit_archive::ReadAuditArchiveStoreHandle>,
    archive_provider: Option<Arc<dyn tinycloud_core::at_rest::DataKeyProvider>>,
    compute_service: compute::ComputeService,
    signing_service: tinycloud_core::signing_keys::SigningService,
    compute_alias_store: tinycloud_core::compute_aliases::ComputeAliasStore,
    compute_binding_store: tinycloud_core::compute_bindings::ComputeBindingStore,
    node_compute_signer: compute::NodeComputeSigner,
    signing_quota_store: tinycloud_core::signing_keys::SigningQuotaStore,
    compute_issuers: Arc<crate::issuer_set::IssuerSet>,
}

fn build_rocket(inputs: RocketBuildInputs<'_>) -> Rocket<Build> {
    let RocketBuildInputs {
        config,
        tinycloud_config,
        control,
        routes,
        artifact_collector,
        part_resealer,
        kem_backfill,
        egress_policy,
        delivery_fetch_limiter,
        tracing_fairing,
        tinycloud,
        node_public_keys,
        sql_service,
        sql_store_gate,
        sql_store_enabled,
        sql_store_shadow,
        cutover_coordinator,
        seed_conn,
        node_did,
        renewal_scheduler_secret,
        orphan_store,
        #[cfg(feature = "tc-bench-v1")]
        bench_state,
        #[cfg(feature = "duckdb")]
        duckdb_service,
        quota_cache,
        invocation_replay_cache,
        hook_runtime,
        signed_url_runtime,
        webhook_encryption,
        rate_limiter,
        session_retire_runtime,
        space_create_limiter,
        tee_context,
        at_rest_runtime,
        encryption_service,
        policy_v3_runtime,
        staging_store,
        replicator,
        lifecycle,
        threshold_share_guard,
        key_custody_lock,
        deletion_ledger_backup,
        archive_store,
        archive_provider,
        compute_service,
        signing_service,
        compute_alias_store,
        compute_binding_store,
        node_compute_signer,
        signing_quota_store,
        compute_issuers,
    } = inputs;

    let sql_service_for_leases = sql_service.clone();
    let replay_cleanup = invocation_replay_cache.clone();
    // TC-341: the periodic sweep also reclaims rows beyond the lifetime cap.
    let replay_max_lifetime_secs = tinycloud_config.invocation.max_lifetime_secs;
    let retire_cleanup = tinycloud.clone();
    let orphan_conn = seed_conn.clone();
    let erasure_mode = tinycloud_config.kv_erasure.mode;
    let erasure_conn = seed_conn.clone();
    let erasure_store = orphan_store.clone();
    // TC-326: capture handles for the telemetry DB sampler before `tinycloud`
    // is moved into Rocket-managed state below.
    let telemetry_enabled = tinycloud_config.telemetry.enabled;
    let telemetry_tinycloud = tinycloud.clone();
    let backfill_tinycloud = tinycloud.clone();
    let renewal_scheduler_tinycloud = tinycloud.clone();
    let retention_purge_fence = tinycloud.space_purge_fence().cloned();

    let reseal_at_rest = at_rest_runtime.clone();
    let rocket = rocket::custom(config)
        .attach(AdHoc::on_liftoff("artifact-part-collector", move |rocket| {
            let collector=artifact_collector.clone();
            let shutdown=rocket.shutdown();
            Box::pin(async move {
                if let Some(collector)=collector {
                    tokio::spawn(async move {
                        let mut interval=tokio::time::interval(Duration::from_secs(10));
                        tokio::pin!(shutdown);
                        loop {
                            tokio::select! {
                                _=interval.tick()=> {
                                    let pass = node_health::track(
                                        node_health::Job::ArtifactParts,
                                        node_health::bounded(Duration::from_secs(1), collector.reap_unused_parts(128)),
                                    );
                                    if !pass.await {
                                        ::tracing::warn!(event="artifact_part_collection_failed", "Artifact part collection deferred");
                                    }
                                },
                                _=&mut shutdown=>break,
                            }
                        }
                    });
                }
            })
        }))
        .attach(AdHoc::on_liftoff("artifact-part-reseal", move |rocket| {
            let resealer = part_resealer.clone();
            let at_rest = reseal_at_rest.clone();
            let shutdown = rocket.shutdown();
            Box::pin(async move {
                if let Some((repository, pace)) = resealer {
                    tokio::spawn(reseal_artifact_parts(repository, at_rest, pace, shutdown));
                }
            })
        }))
        .attach(AdHoc::on_liftoff("network-kem-backfill", move |_rocket| {
            let service = kem_backfill.clone();
            Box::pin(async move {
                if let Some(service) = service {
                    tokio::spawn(async move {
                        service
                            .run_network_kem_backfill(64, Duration::from_millis(250))
                            .await;
                    });
                }
            })
        }))
        .attach(AdHoc::on_liftoff("webhook-egress-refresh", {
            let policy = egress_policy.clone();
            move |rocket| {
                let policy = policy.clone();
                let shutdown = rocket.shutdown();
                Box::pin(async move {
                    tokio::spawn(egress::run_refresh(policy, shutdown));
                })
            }
        }))
        .attach(AdHoc::on_liftoff("delivery-rate-limit-report", {
            let limiter = delivery_fetch_limiter.clone();
            move |rocket| {
                let limiter = limiter.clone();
                let shutdown = rocket.shutdown();
                Box::pin(async move {
                    tokio::spawn(delivery_limiter::run_report(limiter, shutdown));
                })
            }
        }))
        .mount(
            "/",
            routes
                .into_iter()
                .map(tracing::instrument_route)
                .collect::<Vec<_>>(),
        )
        .mount(
            "/",
            if tinycloud_config.replication.enabled {
                routes::replication::routes()
                    .into_iter()
                    .map(tracing::instrument_route)
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            },
        )
        .attach(AdHoc::config::<Config>())
        .attach(tracing_fairing)
        .attach(AdHoc::on_liftoff("renewal-scheduler", move |rocket| {
            let tinycloud = renewal_scheduler_tinycloud.clone();
            let secret = renewal_scheduler_secret.clone();
            let shutdown = rocket.shutdown();
            Box::pin(async move {
                tokio::spawn(async move {
                    let mut period;
                    tokio::pin!(shutdown);
                    loop {
                        match node_health::track(
                            node_health::Job::Renewal,
                            Box::pin(renewal::scheduler_tick_next_wait(&tinycloud, &secret)),
                        )
                        .await
                        {
                            Ok(next_wait) => period = next_wait,
                            Err(error) => {
                                period = renewal::scheduler_interval();
                                ::tracing::warn!(
                                    event = "renewal_scheduler_tick_failed",
                                    code = renewal::tick_failure_code(&error),
                                    "internal renewal scheduler pass failed"
                                );
                            }
                        }
                        tokio::select! {
                            _ = tokio::time::sleep(period) => {}
                            _ = &mut shutdown => break,
                        }
                    }
                });
            })
        }))
        .attach(AdHoc::on_liftoff(
            "invocation-replay-cleanup",
            move |rocket| {
                let replay_cleanup = replay_cleanup.clone();
                let retire_cleanup = retire_cleanup.clone();
                let shutdown = rocket.shutdown();
                Box::pin(async move {
                    tokio::spawn(async move {
                        replay_cleanup_pass(&replay_cleanup, &retire_cleanup, replay_max_lifetime_secs)
                            .await;
                        let period = std::time::Duration::from_secs(60);
                        let mut interval =
                            tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                        tokio::pin!(shutdown);
                        loop {
                            tokio::select! {
                                _ = interval.tick() => {
                                    replay_cleanup_pass(
                                        &replay_cleanup,
                                        &retire_cleanup,
                                        replay_max_lifetime_secs,
                                    )
                                    .await;
                                }
                                _ = &mut shutdown => break,
                            }
                        }
                    });
                })
            },
        ))
        .attach(AdHoc::on_liftoff("kv-erasure-dry-run", move |rocket| {
            let conn = erasure_conn.clone();
            let store = erasure_store.clone();
            let shutdown = rocket.shutdown();
            Box::pin(async move {
                if erasure_mode == config::KvErasureMode::DryRun {
                    tokio::spawn(async move {
                        let mut interval = tokio::time::interval(Duration::from_secs(60));
                        let mut cursor = None;
                        tokio::pin!(shutdown);
                        loop {
                            tokio::select! {
                                _ = interval.tick() => {
                                    let started = std::time::Instant::now();
                                    match tinycloud_core::kv_erasure::dry_run(&conn, &store, cursor.as_ref()).await {
                                        Ok((counts, next)) => {
                                            cursor = next;
                                            ::tracing::info!(
                                            target: "tinycloud::kv_erasure",
                                            rows_due = counts.rows_due,
                                            kv_write_rows = counts.writes,
                                            blobs = counts.blobs,
                                            bytes = counts.bytes,
                                            kept_live = counts.kept_live,
                                            kept_history = counts.kept_history,
                                            tier_free = counts.tier_free,
                                            tier_paid = counts.tier_paid,
                                            tier_unknown = counts.tier_unknown,
                                            elapsed_ms = started.elapsed().as_millis() as u64,
                                                "kv erasure dry-run counts"
                                            );
                                        },
                                        Err(_) => ::tracing::info!(
                                            target: "tinycloud::kv_erasure",
                                            rows_due = 0,
                                            kv_write_rows = 0,
                                            blobs = 0,
                                            bytes = 0,
                                            kept_live = 0,
                                            kept_history = 0,
                                            tier_free = 0,
                                            tier_paid = 0,
                                            tier_unknown = 0,
                                            elapsed_ms = started.elapsed().as_millis() as u64,
                                            "kv erasure dry-run counts unavailable"
                                        ),
                                    }
                                }
                                _ = &mut shutdown => break,
                            }
                        }
                    });
                }
            })
        }))
        .attach(AdHoc::on_liftoff("kv-orphan-cleanup", move |rocket| {
            let conn = orphan_conn.clone();
            let store = orphan_store.clone();
            let purge_fence = rocket
                .state::<TinyCloud>()
                .and_then(|db| db.space_purge_fence().cloned());
            let shutdown = rocket.shutdown();
            Box::pin(async move {
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                    tokio::pin!(shutdown);
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {
                                let result = tokio::select! {
                                    result = node_health::track(node_health::Job::KvOrphans, async {
                                        let _collector = match &purge_fence {
                                            Some(fence) => Some(fence.collector_operation().await),
                                            None => None,
                                        };
                                        tinycloud_core::kv_orphans::drain_candidates_for_interval(
                                            &conn, &store, tinycloud_core::kv_orphans::ORPHAN_GRACE,
                                        ).await
                                    }) => result,
                                    _ = &mut shutdown => break,
                                };
                                if let Err(error) = result {
                                    ::tracing::warn!(%error, "KV orphan collection failed");
                                }
                            }
                            _ = &mut shutdown => break,
                        }
                    }
                });
            })
        }))
        .manage(tinycloud.clone())
        .manage(node_public_keys)
        .manage(sql_service);

    let rocket = rocket.manage(cutover_coordinator);
    let rocket = attach_sql_store_lifecycle(
        rocket,
        SqlStoreLifecycle {
            sql_store_gate,
            sql_service: sql_service_for_leases,
            sql_store_enabled,
            sql_store_shadow,
            shadow_drain_timeout: Duration::from_secs(tinycloud_config.sql_store.drain_secs),
            version_conn: seed_conn.clone(),
            version_node_did: node_did,
        },
    );
    #[cfg(feature = "tc-bench-v1")]
    let rocket = rocket.manage(bench_state);
    #[cfg(feature = "duckdb")]
    let rocket = rocket.manage(duckdb_service);
    let replicator_worker = replicator.clone();
    let replication_enabled = tinycloud_config.replication.enabled;
    let rocket = rocket
        .manage(quota_cache)
        .manage(invocation_replay_cache)
        .manage(hook_runtime)
        .manage(signed_url_runtime)
        .manage(webhook_encryption)
        .manage(egress_policy)
        .manage(rate_limiter)
        .manage(session_retire_runtime)
        .manage(space_create_limiter)
        .manage(tee_context)
        .manage(at_rest_runtime)
        .manage(encryption_service)
        .manage(policy_v3_runtime)
        .manage(seed_conn.clone())
        .manage(staging_store)
        .manage(replicator)
        .manage(compute_service)
        .manage(signing_service)
        .manage(compute_alias_store)
        .manage(compute_binding_store)
        .manage(node_compute_signer)
        .manage(signing_quota_store)
        .manage(compute_issuers);
    let rocket = if replication_enabled {
        rocket.attach(AdHoc::on_liftoff("host-replicator", move |rocket| {
            let replicator = replicator_worker.clone();
            let shutdown = rocket.shutdown();
            Box::pin(async move {
                tokio::spawn(async move {
                    replicator.run_loop(shutdown).await;
                });
            })
        }))
    } else {
        rocket
    };

    // TC-287: opt-in retention sweeper. Mirrors the invocation-replay cleanup
    // fairing above — an on-liftoff task that prunes terminal hook deliveries
    // and expired signed KV tickets every 5 minutes and stops on shutdown.
    let rocket = if tinycloud_config.retention.enabled {
        let retention_conn = seed_conn.clone();
        let retention_read_conn = tinycloud.read_connection().clone();
        let retention_config = tinycloud_config.retention.clone();
        let archive_store = archive_store.clone();
        let archive_provider = archive_provider.clone();
        let archive_purge_fence = retention_purge_fence.clone();
        rocket.attach(AdHoc::on_liftoff("retention-sweeper", move |rocket| {
            let retention_conn = retention_conn.clone();
            let retention_read_conn = retention_read_conn.clone();
            let retention_config = retention_config.clone();
            let archive_store = archive_store.clone();
            let archive_provider = archive_provider.clone();
            let archive_purge_fence = archive_purge_fence.clone();
            let shutdown = rocket.shutdown();
            Box::pin(async move {
                tokio::spawn(async move {
                    let store_ref = archive_store
                        .as_ref()
                        .map(|store| store as &dyn tinycloud_core::db::ReadAuditArchiveStore);
                    let provider_ref = archive_provider.as_deref();
                    let fence_ref = archive_purge_fence.as_deref();
                    let mut parent_edge_cursor = None;
                    let mut delegation_cursor = Default::default();
                    tokio::pin!(shutdown);
                    if !retention_start_delay(RETENTION_START_DELAY, &mut shutdown).await {
                        return;
                    }
                    node_health::track(
                        node_health::Job::Retention,
                        run_retention_sweep_with_archive_and_read_pool(
                            &retention_read_conn,
                            &retention_conn,
                            &retention_config,
                            store_ref,
                            provider_ref,
                            fence_ref,
                            &mut parent_edge_cursor,
                            &mut delegation_cursor,
                        ),
                    )
                    .await;
                    let mut interval = retention_interval(RETENTION_SWEEP_PERIOD);
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {
                                node_health::track(
                                    node_health::Job::Retention,
                                    run_retention_sweep_with_archive_and_read_pool(
                                        &retention_read_conn,
                                        &retention_conn,
                                        &retention_config,
                                        store_ref,
                                        provider_ref,
                                        fence_ref,
                                        &mut parent_edge_cursor,
                                        &mut delegation_cursor,
                                    ),
                                )
                                .await;
                            }
                            _ = &mut shutdown => break,
                        }
                    }
                });
            })
        }))
    } else if tinycloud_config.retention.read_audit_archive.storage_mode
        == tinycloud_core::ReadAuditStorageMode::Partitioned
    {
        let partition_conn = seed_conn.clone();
        let lookahead = tinycloud_config
            .retention
            .read_audit_archive
            .partition_lookahead_weeks;
        rocket.attach(AdHoc::on_liftoff(
            "read-audit-partition-maintainer",
            move |rocket| {
                let partition_conn = partition_conn.clone();
                let shutdown = rocket.shutdown();
                Box::pin(async move {
                    tokio::spawn(async move {
                        let ensure_partitions = || async {
                            match tinycloud_core::read_audit_partition::ensure_weekly_partitions(
                                &partition_conn,
                                time::OffsetDateTime::now_utc(),
                                1,
                                lookahead,
                            )
                            .await
                            {
                                Ok(created) => {
                                    if created > 0 {
                                        ::tracing::info!(
                                            created,
                                            "retention: ensured weekly read-audit partitions"
                                        );
                                    }
                                    true
                                }
                                Err(error) => {
                                    ::tracing::info!(
                                        error_class = tinycloud_core::db_pool::transient_error_class(&error)
                                            .unwrap_or("database"),
                                        "retention: weekly read-audit partition ensure failed"
                                    );
                                    false
                                }
                            }
                        };
                        node_health::track(node_health::Job::Retention, ensure_partitions()).await;
                        let period = std::time::Duration::from_secs(3600);
                        let mut interval = tokio::time::interval_at(
                            tokio::time::Instant::now() + period,
                            period,
                        );
                        tokio::pin!(shutdown);
                        loop {
                            tokio::select! {
                                _ = interval.tick() => {
                                    node_health::track(node_health::Job::Retention, ensure_partitions()).await;
                                }
                                _ = &mut shutdown => break,
                            }
                        }
                    });
                })
            },
        ))
    } else {
        rocket
    };

    let rocket = if tinycloud_config.compute.enabled {
        let mut all_compute_routes = routes::compute::compute_routes();
        all_compute_routes.extend(compute_signing_routes());
        rocket.mount(
            "/",
            all_compute_routes
                .into_iter()
                .map(tracing::instrument_route)
                .collect::<Vec<_>>(),
        )
    } else {
        rocket
    };

    // TC-2871: the lifecycle routes, their catcher, the purge worker and the
    // runtime reconciler exist only with lifecycle on; off, the routes 404.
    let rocket = match lifecycle {
        Some((runtime, stores)) => rocket
            .mount(
                "/",
                rocket::routes![
                    space_lifecycle::list_my_spaces,
                    space_lifecycle::retire_owner,
                    space_lifecycle::purge_space,
                    space_lifecycle::purge_status,
                ]
                .into_iter()
                .map(tracing::instrument_route)
                .collect::<Vec<_>>(),
            )
            .register(
                "/space",
                rocket::catchers![space_lifecycle::lifecycle_error],
            )
            .attach(AdHoc::on_liftoff("space-purge-worker", {
                let runtime = runtime.clone();
                let stores = stores.clone();
                move |rocket| {
                    let shutdown = rocket.shutdown();
                    let (runtime, stores) = (runtime.clone(), stores.clone());
                    Box::pin(async move {
                        tokio::spawn(space_purge_executor::run_purge_worker(
                            runtime, stores, shutdown,
                        ));
                    })
                }
            }))
            .attach(AdHoc::on_liftoff("space-purge-reconciler", {
                let runtime = runtime.clone();
                move |rocket| {
                    let shutdown = rocket.shutdown();
                    let (runtime, stores) = (runtime.clone(), stores.clone());
                    Box::pin(async move {
                        tokio::spawn(space_lifecycle::reconcile::run_reconciler(
                            runtime, stores, shutdown,
                        ));
                    })
                }
            }))
            .manage(runtime),
        None => rocket,
    };

    // TC-1274: one gentle pass that fills the `epoch_head` cache of spaces
    // written before it existed. Writes stay correct without it.
    let rocket = if tinycloud_config.epoch_head_backfill.enabled {
        let backfill_config = tinycloud_config.epoch_head_backfill.clone();
        rocket.attach(AdHoc::on_liftoff("epoch-head-backfill", move |rocket| {
            let tinycloud = backfill_tinycloud.clone();
            let backfill_config = backfill_config.clone();
            let shutdown = rocket.shutdown();
            Box::pin(async move {
                tokio::spawn(async move {
                    epoch_head_backfill::run(&tinycloud, &backfill_config, shutdown).await;
                });
            })
        }))
    } else {
        rocket
    };

    // TC-326: pool + read-audit telemetry sampler. Gated on telemetry.enabled;
    // an on-liftoff task that samples the DB pool gauges, probes pool-acquire
    // latency, and advances the read-audit commit counters every 5 seconds,
    // stopping on shutdown. Mirrors the retention-sweeper fairing above.
    let rocket = if telemetry_enabled {
        let telemetry_conn = seed_conn.clone();
        rocket.attach(AdHoc::on_liftoff("telemetry-db-sampler", move |rocket| {
            let telemetry_conn = telemetry_conn.clone();
            let telemetry_tinycloud = telemetry_tinycloud.clone();
            let shutdown = rocket.shutdown();
            Box::pin(async move {
                tokio::spawn(async move {
                    let mut last_read_audit = tinycloud_core::ReadAuditHealth::default();
                    let period = std::time::Duration::from_secs(5);
                    let mut interval =
                        tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                    tokio::pin!(shutdown);
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {
                                sample_db_telemetry(
                                    &telemetry_conn,
                                    &telemetry_tinycloud,
                                    &mut last_read_audit,
                                )
                                .await;
                            }
                            _ = &mut shutdown => break,
                        }
                    }
                });
            })
        }))
    } else {
        rocket
    };

    // TC-2917: every 5 minutes, report the free bytes behind each local store
    // as a log event (shipped by the log sidecar) and as a gauge. Operators
    // have no shell on the node; this is how they see disk headroom.
    let headroom_stores = local_stores(&tinycloud_config.storage);
    let rocket = rocket.attach(AdHoc::on_liftoff("storage-headroom", move |rocket| {
        let stores = headroom_stores.clone();
        let shutdown = rocket.shutdown();
        Box::pin(async move {
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(STORAGE_HEADROOM_PERIOD);
                tokio::pin!(shutdown);
                loop {
                    tokio::select! {
                        _ = interval.tick() => {
                            // `statvfs` is a blocking syscall: keep it off the async
                            // workers, which are few (one per CPU), so a slow disk
                            // cannot stall request handling (TC-4519).
                            let stores = stores.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                report_storage_headroom(&stores)
                            })
                            .await;
                        }
                        _ = &mut shutdown => break,
                    }
                }
            });
        })
    }));

    // TC-4464: every minute, one `node health` line (CPU, memory, runtime,
    // requests in flight, the main pool) and one line per background job,
    // shipped by the log sidecar. Operators have no metrics port access.
    let health_conn = seed_conn.clone();
    let rocket = rocket.attach(AdHoc::on_liftoff("node-health", move |rocket| {
        let conn = health_conn.clone();
        let shutdown = rocket.shutdown();
        Box::pin(async move {
            tokio::spawn(async move {
                let mut sampler = node_health::Sampler::new(&conn);
                let period = node_health::NODE_HEALTH_PERIOD;
                let mut interval =
                    tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                // A stalled runtime delays the next row instead of catching up
                // with back-to-back rows of interval_ms near 0.
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tokio::pin!(shutdown);
                loop {
                    tokio::select! {
                        _ = interval.tick() => sampler.report(&conn),
                        _ = &mut shutdown => break,
                    }
                }
            });
        })
    }));
    // TC-2224: the member holds the share directory's lock for as long as
    // Rocket lives; a second node on the same volume is refused at its own
    // guard.
    let rocket = match threshold_share_guard {
        Some(guard) => rocket.manage(guard),
        None => rocket,
    };
    let rocket = match key_custody_lock {
        Some(lock) => rocket.manage(lock),
        None => rocket,
    };
    let rocket = match deletion_ledger_backup {
        Some(coordinator) => {
            let periodic = Arc::clone(&coordinator);
            rocket.manage(coordinator).attach(AdHoc::on_liftoff(
                "deletion-ledger-backup-periodic",
                move |rocket| {
                    let coordinator = Arc::clone(&periodic);
                    let shutdown = rocket.shutdown();
                    Box::pin(async move {
                        coordinator.spawn_periodic_refresh(
                            storage::deletion_ledger_backup::PERIODIC_REFRESH_INTERVAL,
                            shutdown,
                        );
                    })
                },
            ))
        }
        None => rocket,
    };

    let rocket = if let Some(control) = control {
        let control_running = control.clone();
        let control_stopping = control.clone();
        rocket
            .attach(AdHoc::on_liftoff("control-plane-running", move |_| {
                let control = control_running.clone();
                Box::pin(async move {
                    control.mark_running();
                })
            }))
            .attach(AdHoc::on_shutdown("control-plane-stopping", move |_| {
                let control = control_stopping.clone();
                Box::pin(async move {
                    control.mark_stopping();
                })
            }))
    } else {
        rocket
    };

    let rocket = attach_response_fairings(rocket);

    if tinycloud_config.cors {
        rocket.attach(cors_fairing())
    } else {
        rocket
    }
}

struct SqlStoreLifecycle {
    sql_store_gate: Arc<tinycloud_core::sql::store::local::LeasedModeGate>,
    sql_service: SqlService,
    sql_store_enabled: bool,
    sql_store_shadow: Option<sql_store::ShadowHandle>,
    shadow_drain_timeout: Duration,
    version_conn: RecoveringConnection,
    version_node_did: String,
}

fn attach_sql_store_lifecycle(
    rocket: Rocket<Build>,
    lifecycle: SqlStoreLifecycle,
) -> Rocket<Build> {
    let SqlStoreLifecycle {
        sql_store_gate,
        sql_service,
        sql_store_enabled,
        sql_store_shadow,
        shadow_drain_timeout,
        version_conn,
        version_node_did,
    } = lifecycle;
    let shadow_handle_slot: Arc<tokio::sync::Mutex<Option<sql_store::ShadowHandle>>> =
        Arc::new(tokio::sync::Mutex::new(sql_store_shadow));
    let lease_heartbeat_shutdown: Arc<
        tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    > = Arc::new(tokio::sync::Mutex::new(None));
    let lease_heartbeat_handle: Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let lease_shutdown_tx_slot = lease_heartbeat_shutdown.clone();
    let lease_shutdown_tx_stop = lease_heartbeat_shutdown;
    let lease_handle_start = lease_heartbeat_handle.clone();
    let lease_handle_stop = lease_heartbeat_handle;

    rocket
        .attach(AdHoc::on_shutdown(
            "sql-store-shadow-drain",
            move |_| {
                let handle_slot = Arc::clone(&shadow_handle_slot);
                Box::pin(async move {
                    if let Some(handle) = handle_slot.lock().await.take() {
                        let report = handle.drain(shadow_drain_timeout).await;
                        ::tracing::info!(
                            event = "sql_store_shadow_drained",
                            databases = report.databases.len(),
                            abandoned_jobs = report.abandoned_jobs,
                            "sql_store shadow scheduler drained"
                        );
                    }
                })
            },
        ))
        .attach(AdHoc::on_liftoff(
            "sql-store-lease-heartbeat",
            move |_| {
                let gate = sql_store_gate.clone();
                let sql = sql_service.clone();
                let tx_slot = lease_shutdown_tx_slot.clone();
                let handle_slot = lease_handle_start.clone();
                Box::pin(async move {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let handle = tinycloud_core::sql::store::local::spawn_lease_heartbeat(
                        gate,
                        tinycloud_core::sql::store::mode::DEFAULT_LEASE_RENEW_INTERVAL,
                        sql_store_enabled,
                        move |key| {
                            let sql = sql.clone();
                            async move {
                                ::tracing::info!(
                                    event = "sql_store_lease_lost_or_expired",
                                    reason = "lease_lost_or_expired",
                                    "sql_store lease lost or expired; closing store-master actor"
                                );
                                sql.close_store_master_actor(&key.0, &key.1).await;
                            }
                        },
                        rx,
                    );
                    *tx_slot.lock().await = Some(tx);
                    *handle_slot.lock().await = Some(handle);
                })
            },
        ))
        .attach(AdHoc::on_shutdown(
            "sql-store-lease-heartbeat-stop",
            move |_| {
                let tx_slot = lease_shutdown_tx_stop.clone();
                let handle_slot = lease_handle_stop.clone();
                Box::pin(async move {
                    if let Some(tx) = tx_slot.lock().await.take() {
                        let _ = tx.send(());
                    }
                    if let Some(handle) = handle_slot.lock().await.take() {
                        let _ = handle.await;
                    }
                })
            },
        ))
        .attach(AdHoc::on_liftoff(
            "sql-store-node-version-heartbeat",
            move |rocket| {
                let conn = version_conn.clone();
                let node_id = version_node_did.clone();
                let shutdown = rocket.shutdown();
                Box::pin(async move {
                    tokio::spawn(async move {
                        let period = std::time::Duration::from_secs(60);
                        let mut interval =
                            tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        tokio::pin!(shutdown);
                        loop {
                            tokio::select! {
                                _ = interval.tick() => {
                                    if let Err(error) = tinycloud_core::sql::store::mode::record_node_version(
                                        &conn,
                                        &node_id,
                                        env!("CARGO_PKG_VERSION"),
                                        true,
                                    ).await {
                                        ::tracing::info!(
                                            %error,
                                            event = "sql_store_node_version_heartbeat_failed",
                                            reason = "node_version_heartbeat_failed",
                                            "sql_store node version heartbeat update failed"
                                        );
                                    }
                                }
                                _ = &mut shutdown => break,
                            }
                        }
                    });
                })
            },
        ))
}

/// The response fairings every node mounts, in the order they must run.
///
/// [`no_transform_fairing`] runs after [`share_security_fairing`] because that
/// fairing replaces `Cache-Control` on the share paths.
fn attach_response_fairings(rocket: Rocket<Build>) -> Rocket<Build> {
    rocket
        .attach(share_security_fairing())
        .attach(retry_after_fairing())
        .attach(no_transform_fairing())
}

/// `Cache-Control: no-transform` on every response that carries an `ETag`
/// (TC-1432).
///
/// A CDN that re-encodes a response (gzip/brotli) must turn a strong `ETag`
/// into a weak one (RFC 9110 8.8.3), and a weak `ETag` is refused by `If-Match`
/// (RFC 9110 13.1.1). TinyCloud's KV compare-and-swap needs the strong
/// `"blake3-<hex>"` value to survive the edge, so the node forbids the
/// re-encoding. Existing `Cache-Control` directives are kept. Responses
/// without an `ETag` are untouched.
fn no_transform_fairing() -> AdHoc {
    AdHoc::on_response("etag-no-transform", |_, response| {
        Box::pin(async move { add_no_transform_to_etag_response(response) })
    })
}

fn add_no_transform_to_etag_response(response: &mut rocket::Response<'_>) {
    if !response.headers().contains("ETag") {
        return;
    }
    let existing: Vec<String> = response
        .headers()
        .get("Cache-Control")
        .map(str::to_owned)
        .collect();
    let has_no_transform = existing.iter().any(|value| {
        value.split(',').any(|directive| {
            directive
                .split('=')
                .next()
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("no-transform"))
        })
    });
    if has_no_transform {
        return;
    }
    let mut directives: Vec<&str> = existing
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .collect();
    directives.push("no-transform");
    response.set_header(Header::new("Cache-Control", directives.join(", ")));
}

/// How long, in seconds, a browser may reuse a CORS preflight result for the
/// generic data plane before sending another `OPTIONS`.
///
/// Without `Access-Control-Max-Age` Chromium caches a preflight for only 5 s,
/// so most `/invoke` calls paid an extra round trip through the TEE gateway.
/// 7200 is Chromium's upper bound (Firefox allows 86400; WebKit clamps to
/// 600). It also bounds how long a browser can keep acting on a cached
/// preflight after the policy in [`cors_fairing`] is tightened.
const CORS_PREFLIGHT_MAX_AGE_SECS: u32 = 7200;

/// `Retry-After` on a failure that is safe to retry (TC-1054, TC-1274).
///
/// Routes report retryable `503`s as plain-text bodies beginning with
/// [`routes::UNAVAILABLE_RETRYABLE`] or [`routes::REQUEST_TIMEOUT`]
/// (`Retry-After: 1`), or [`routes::SQL_BUSY`] (`Retry-After: 5`).
/// Export capacity refusals are `429` with [`routes::SQL_EXPORT_BUSY`]
/// (`Retry-After: 1`). Other `503`s and `429`s get no header.
fn retry_after_fairing() -> AdHoc {
    AdHoc::on_response("Retry-After", |_, resp| {
        Box::pin(async move {
            let status = resp.status();
            if status != rocket::http::Status::ServiceUnavailable
                && status != rocket::http::Status::TooManyRequests
            {
                return;
            }
            let Ok(body) = resp.body_mut().to_string().await else {
                return;
            };
            let retry_after = if status == rocket::http::Status::TooManyRequests {
                body.starts_with(routes::SQL_EXPORT_BUSY)
                    .then_some(routes::RETRY_AFTER_SECS)
            } else if body.starts_with(routes::SQL_BUSY)
                || body.starts_with(routes::READ_AUDIT_BUSY)
            {
                Some(routes::SQL_BUSY_RETRY_AFTER_SECS)
            } else if body.starts_with(routes::UNAVAILABLE_RETRYABLE)
                || body.starts_with(routes::REQUEST_TIMEOUT)
            {
                Some(routes::RETRY_AFTER_SECS)
            } else {
                None
            };
            if let Some(secs) = retry_after {
                resp.set_header(Header::new("Retry-After", secs.to_string()));
            }
            resp.set_sized_body(body.len(), std::io::Cursor::new(body));
        })
    })
}

fn cors_fairing() -> AdHoc {
    AdHoc::on_response("CORS", |request, resp| {
        Box::pin(async move {
            // No `/policy/v3/` handler authenticates with cookies or ambient
            // credentials (Authorization header, signed invocations, or public
            // endpoints), so these paths get the same wildcard CORS as
            // `/invoke`, minus `Allow-Credentials`, which a wildcard origin
            // cannot use anyway (TC-2192).
            let is_policy_path = is_mounted_share_path(request.uri().path().as_str());
            resp.set_header(Header::new("Access-Control-Allow-Origin", "*"));
            resp.set_header(Header::new(
                // allow these methods for requests
                "Access-Control-Allow-Methods",
                "POST, PUT, GET, OPTIONS, DELETE",
            ));
            resp.set_header(Header::new(
                // expose response headers to browser-run scripts
                "Access-Control-Expose-Headers",
                "*, Authorization, X-Request-Id",
            ));
            resp.set_header(Header::new(
                // allow custom headers + Authorization in requests
                "Access-Control-Allow-Headers",
                "*, Authorization, X-Request-Id",
            ));
            if !is_policy_path {
                resp.set_header(Header::new("Access-Control-Allow-Credentials", "true"));
            }
            if request.method() == Method::Options {
                // only meaningful on a preflight response; lets the browser
                // skip the OPTIONS round trip on subsequent requests
                resp.set_header(Header::new(
                    "Access-Control-Max-Age",
                    CORS_PREFLIGHT_MAX_AGE_SECS.to_string(),
                ));
            }
        })
    })
}

fn share_security_fairing() -> AdHoc {
    AdHoc::on_response("share-email-security-headers", move |request, response| {
        Box::pin(async move {
            if is_mounted_share_path(request.uri().path().as_str()) {
                response.set_header(Header::new("Cache-Control", "no-store"));
                response.set_header(Header::new("X-Content-Type-Options", "nosniff"));
                response.set_header(Header::new("Referrer-Policy", "no-referrer"));
            }
        })
    })
}

fn is_mounted_share_path(path: &str) -> bool {
    path.starts_with("/policy/v3/")
}

#[cfg(test)]
mod production_route_tests {
    use super::{named_key_routes, production_routes};

    #[test]
    fn generic_data_plane_and_embedded_policy_admission_are_mounted_without_share_data_routes() {
        let routes: std::collections::HashSet<_> = production_routes(true)
            .into_iter()
            .map(|route| format!("{} {}", route.method, route.uri))
            .collect();

        // The four routes the post-deploy workflow probes
        // (.github/workflows/docker.yml, guarded by
        // scripts/check-deployment-policy-probes.mjs) must all be mounted, or
        // a release deploys, mutates production, and only then fails its probe.
        for route in [
            "POST /delegate",
            "POST /invoke",
            "POST /policy/v3/enforcer-bindings",
            "POST /policy/v3/policies",
            "POST /policy/v3/challenges",
            "POST /policy/v3/delegations",
            "POST /policy/v3/deliveries/authorize",
        ] {
            assert!(routes.contains(route), "missing required route: {route}");
        }
        for route in [
            "POST /share/v1/read",
            "POST /share/v2/invoke",
            "POST /share/v2/deliveries/authorize",
            "POST /share/v3/policy/challenges",
            "POST /share/v3/policy/delegations",
        ] {
            assert!(
                !routes.contains(route),
                "retired share data route is mounted: {route}"
            );
        }
        assert!(
            routes
                .iter()
                .all(|route| !route.split_once(' ').unwrap().1.starts_with("/share/")),
            "production routes must not mount any /share/* handler"
        );
    }

    /// The six key routes are mounted only with `named_keys_v1` on; the
    /// network routes are mounted either way.
    #[test]
    fn named_key_routes_are_mounted_only_when_named_keys_are_on() {
        let describe = |routes: Vec<rocket::Route>| -> Vec<String> {
            routes
                .into_iter()
                .map(|route| format!("{} {}", route.method, route.uri))
                .collect()
        };
        let key_routes = describe(named_key_routes());
        assert_eq!(key_routes.len(), 6, "{key_routes:?}");
        let off = describe(production_routes(false));
        let on = describe(production_routes(true));
        for route in &key_routes {
            assert!(!off.contains(route), "mounted while off: {route}");
            assert!(on.contains(route), "missing while on: {route}");
        }
        for route in [
            "POST /encryption/networks",
            "GET /encryption/networks/<network_id>",
            "POST /encryption/networks/<network_id>/decrypt",
            "POST /encryption/networks/<network_id>/revoke",
        ] {
            let route = route.to_string();
            assert!(off.contains(&route), "missing while off: {route}");
            assert!(on.contains(&route), "missing while on: {route}");
        }
        assert_eq!(on.len(), off.len() + 6);
    }

    #[test]
    fn compute_signing_routes_are_not_in_production_routes() {
        let describe = |routes: Vec<rocket::Route>| -> Vec<String> {
            routes
                .into_iter()
                .map(|route| format!("{} {}", route.method, route.uri))
                .collect()
        };
        let cs_routes = describe(crate::compute_signing_routes());
        assert_eq!(cs_routes.len(), 10, "{cs_routes:?}");
        let off = describe(production_routes(false));
        let on = describe(production_routes(true));
        for route in &cs_routes {
            assert!(!off.contains(route), "mounted while compute off: {route}");
            assert!(!on.contains(route), "mounted while compute off: {route}");
        }
    }
}

/// One telemetry sample tick: update the DB pool gauges, probe pool-acquire
/// latency (the `DbPoolAcquire` span), and update the read-audit metrics.
/// `last_read_audit` carries the previous cumulative counts so the monotonic
/// counters advance by deltas.
///
/// sea-orm couples pool acquisition with `BEGIN` on the generic connection, so
/// the request-path `DbTxBegin` span cannot separate the two. This sampler is
/// the one place the concrete pool is reachable, so it hosts the standalone
/// pool-acquire probe (bounded by a short timeout so it never delays shutdown).
async fn sample_db_telemetry(
    conn: &RecoveringConnection,
    tinycloud: &TinyCloud,
    last_read_audit: &mut tinycloud_core::ReadAuditHealth,
) {
    use tinycloud_core::sea_orm::{ConnectionTrait, DatabaseBackend};

    macro_rules! sample_pool {
        ($pool:expr) => {{
            let pool = $pool;
            crate::prometheus::set_db_pool_gauges(pool.size() as i64, pool.num_idle() as i64);
            let acquire_start = std::time::Instant::now();
            let acquired =
                tokio::time::timeout(std::time::Duration::from_secs(2), pool.acquire()).await;
            crate::prometheus::observe_stage(
                crate::prometheus::InvocationStage::DbPoolAcquire,
                crate::prometheus::StageOutcome::from(matches!(acquired, Ok(Ok(_)))),
                acquire_start.elapsed(),
            );
        }};
    }
    let pool = conn.sea_orm_connection();
    match pool.get_database_backend() {
        DatabaseBackend::Postgres => sample_pool!(pool.get_postgres_connection_pool()),
        DatabaseBackend::Sqlite => sample_pool!(pool.get_sqlite_connection_pool()),
        DatabaseBackend::MySql => sample_pool!(pool.get_mysql_connection_pool()),
    }

    let read_audit = tinycloud.read_audit_health();
    crate::prometheus::observe_read_audit(last_read_audit, &read_audit);
    *last_read_audit = read_audit;
}

/// How often [`report_storage_headroom`] runs.
const STORAGE_HEADROOM_PERIOD: std::time::Duration = std::time::Duration::from_secs(300);

/// The local stores whose filesystem headroom is reported, by the label they
/// are reported under.
fn local_stores(storage: &config::Storage) -> Vec<(&'static str, PathBuf)> {
    let mut stores = Vec::new();
    if let Some(path) = &storage.sql.path {
        stores.push(("sql", PathBuf::from(path)));
    }
    #[cfg(feature = "duckdb")]
    if let Some(path) = &storage.duckdb.path {
        stores.push(("duckdb", PathBuf::from(path)));
    }
    stores
}

/// The granularity of the free bytes in the shipped headroom event: exact
/// values every 5 minutes would let a quiet node's write volume be inferred
/// by whoever reads the logs; 64 MiB steps still show headroom.
const STORAGE_HEADROOM_STEP_BYTES: u64 = 64 << 20;

/// The log target of the headroom event. It is not a module path, so no other
/// line in the node can carry it by accident.
const STORAGE_HEADROOM_TARGET: &str = "tinycloud::disk_headroom";

/// One `statvfs` per store: the exact free bytes go to the gauge, and one
/// `storage headroom` event per store carries them rounded down to
/// [`STORAGE_HEADROOM_STEP_BYTES`]; the log sidecar ships it with only these
/// two fields. A store that cannot be read is skipped.
fn report_storage_headroom(stores: &[(&'static str, PathBuf)]) {
    use tinycloud_core::sql::durability::{FreeSpace, StatvfsFreeSpace};
    for (store, path) in stores {
        if let Ok(free_bytes) = StatvfsFreeSpace.free_bytes(path) {
            crate::prometheus::set_storage_free_bytes(store, free_bytes);
            ::tracing::info!(
                target: STORAGE_HEADROOM_TARGET,
                store = *store,
                free_bytes = free_bytes - free_bytes % STORAGE_HEADROOM_STEP_BYTES,
                "storage headroom"
            );
        }
    }
}

/// Run one retention sweep: prune terminal hook deliveries and expired signed
/// KV tickets older than the configured windows, and optionally unreferenced
/// legacy read-invocation `parent_delegation` edges, in bounded batches. Errors
/// are logged (not fatal) — this is a periodic background maintenance pass.
/// `read_invocation_scope` limits the `read_audit_days` prune: with legacy
/// read-audit archiving on it deletes only already-archived invocations.
/// True when every prune succeeded.
#[cfg(test)]
async fn run_retention_sweep<
    C: tinycloud_core::sea_orm::ConnectionTrait + tinycloud_core::sea_orm::TransactionTrait,
>(
    conn: &C,
    retention: &config::RetentionConfig,
    read_invocation_scope: tinycloud_core::db::ReadInvocationPruneScope,
) -> bool {
    let mut parent_edge_cursor = None;
    let mut delegation_cursor = Default::default();
    run_retention_sweep_with_cursor(
        conn,
        retention,
        read_invocation_scope,
        &mut parent_edge_cursor,
        &mut delegation_cursor,
    )
    .await
}

#[cfg(test)]
async fn run_retention_sweep_with_cursor<
    C: tinycloud_core::sea_orm::ConnectionTrait + tinycloud_core::sea_orm::TransactionTrait,
>(
    conn: &C,
    retention: &config::RetentionConfig,
    read_invocation_scope: tinycloud_core::db::ReadInvocationPruneScope,
    parent_edge_cursor: &mut Option<(tinycloud_core::hash::Hash, tinycloud_core::hash::Hash)>,
    delegation_cursor: &mut tinycloud_core::db::DelegationPruneCursor,
) -> bool {
    run_retention_sweep_with_cursor_and_read_pool(
        conn,
        conn,
        retention,
        read_invocation_scope,
        parent_edge_cursor,
        delegation_cursor,
    )
    .await
}

async fn run_retention_sweep_with_cursor_and_read_pool<
    R: tinycloud_core::sea_orm::ConnectionTrait,
    C: tinycloud_core::sea_orm::ConnectionTrait + tinycloud_core::sea_orm::TransactionTrait,
>(
    read_conn: &R,
    conn: &C,
    retention: &config::RetentionConfig,
    read_invocation_scope: tinycloud_core::db::ReadInvocationPruneScope,
    parent_edge_cursor: &mut Option<(tinycloud_core::hash::Hash, tinycloud_core::hash::Hash)>,
    delegation_cursor: &mut tinycloud_core::db::DelegationPruneCursor,
) -> bool {
    use time::format_description::well_known::Rfc3339;

    let sweep_started = tokio::time::Instant::now();
    let mut summary = RetentionSweepSummary::default();
    let mut succeeded = true;
    let now = time::OffsetDateTime::now_utc();
    let cutoff = |days: u32| {
        (now - time::Duration::days(days as i64))
            .format(&Rfc3339)
            .expect("current timestamps should format as RFC3339")
    };

    let delivered_before = cutoff(retention.hook_delivered_days);
    let started = tokio::time::Instant::now();
    let result = tinycloud_core::db::prune_delivered_hook_deliveries(
        conn,
        &delivered_before,
        retention.batch_rows,
    )
    .await;
    summary.hook_delivered = RetentionStepSummary::finished(started, &result);
    match result {
        Ok(deleted) if deleted > 0 => {
            ::tracing::info!(deleted, "retention: pruned delivered hook deliveries")
        }
        Ok(_) => {}
        Err(error) => {
            succeeded = false;
            ::tracing::warn!(
                error_class =
                    tinycloud_core::db_pool::transient_error_class(&error).unwrap_or("database"),
                "retention: delivered hook delivery prune failed"
            )
        }
    }

    let dead_letter_before = cutoff(retention.hook_dead_letter_days);
    let started = tokio::time::Instant::now();
    let result = tinycloud_core::db::prune_dead_letter_hook_deliveries(
        conn,
        &dead_letter_before,
        retention.batch_rows,
    )
    .await;
    summary.hook_dead_letter = RetentionStepSummary::finished(started, &result);
    match result {
        Ok(deleted) if deleted > 0 => {
            ::tracing::info!(deleted, "retention: pruned dead-letter hook deliveries")
        }
        Ok(_) => {}
        Err(error) => {
            succeeded = false;
            ::tracing::warn!(
                error_class =
                    tinycloud_core::db_pool::transient_error_class(&error).unwrap_or("database"),
                "retention: dead-letter hook delivery prune failed"
            )
        }
    }

    let expired_before = cutoff(retention.ticket_expired_days);
    let started = tokio::time::Instant::now();
    let result = tinycloud_core::db::prune_expired_signed_kv_tickets(
        conn,
        &expired_before,
        retention.batch_rows,
    )
    .await;
    summary.signed_ticket = RetentionStepSummary::finished(started, &result);
    match result {
        Ok(deleted) if deleted > 0 => {
            ::tracing::info!(deleted, "retention: pruned expired signed KV tickets")
        }
        Ok(_) => {}
        Err(error) => {
            succeeded = false;
            ::tracing::warn!(
                error_class =
                    tinycloud_core::db_pool::transient_error_class(&error).unwrap_or("database"),
                "retention: signed KV ticket prune failed"
            )
        }
    }

    if retention.prune_invocation_parent_edges {
        let started = tokio::time::Instant::now();
        let result = tinycloud_core::db::prune_invocation_parent_delegations_with_cursor(
            conn,
            retention.batch_rows,
            retention.max_batches_per_sweep,
            parent_edge_cursor,
        )
        .await;
        summary.parent_edge = RetentionStepSummary::finished(started, &result);
        match result {
            Ok(deleted) if deleted > 0 => {
                ::tracing::info!(deleted, "retention: pruned invocation parent delegations")
            }
            Ok(_) => {}
            Err(error) => {
                succeeded = false;
                ::tracing::info!(
                    error_class = tinycloud_core::db_pool::transient_error_class(&error)
                        .unwrap_or("database"),
                    "retention: invocation parent delegation prune failed"
                )
            }
        }
    }

    if let Some(days) = retention.read_audit_days {
        let older_than = now - time::Duration::days(days as i64);
        let started = tokio::time::Instant::now();
        let result = tinycloud_core::db::prune_expired_read_invocations_with(
            conn,
            older_than,
            retention.batch_rows,
            retention.max_batches_per_sweep,
            read_invocation_scope,
        )
        .await;
        summary.read_invocation = RetentionStepSummary::finished(started, &result);
        match result {
            Ok(deleted) if deleted > 0 => {
                ::tracing::info!(deleted, "retention: pruned expired read invocations")
            }
            Ok(_) => {}
            Err(error) => {
                succeeded = false;
                ::tracing::info!(
                    error_class = tinycloud_core::db_pool::transient_error_class(&error)
                        .unwrap_or("database"),
                    "retention: expired read invocation prune failed"
                )
            }
        }
    }

    if let Some(days) = retention.delegation_expired_days {
        const EXPIRY_SKEW: time::Duration = time::Duration::seconds(60);
        let expired_before = now - time::Duration::days(days as i64);
        let started = tokio::time::Instant::now();
        let result = tinycloud_core::db::prune_expired_delegations_with_cursor_and_read_pool(
            read_conn,
            conn,
            expired_before,
            now,
            EXPIRY_SKEW,
            retention.batch_rows,
            retention.max_batches_per_sweep,
            delegation_cursor,
        )
        .await;
        summary.delegation = RetentionStepSummary::finished(started, &result);
        summary.delegation_set_aside = delegation_cursor
            .set_aside_in_last_sweep()
            .min(LOG_SAFE_INTEGER_MAX);
        match result {
            Ok(deleted) if deleted > 0 => {
                ::tracing::info!(deleted, "retention: pruned expired or revoked delegations")
            }
            Ok(_) => {}
            Err(error) => {
                succeeded = false;
                ::tracing::info!(
                    error_class = tinycloud_core::db_pool::transient_error_class(&error)
                        .unwrap_or("database"),
                    "retention: expired delegation prune failed"
                )
            }
        }
    }
    summary.elapsed_ms = elapsed_ms(sweep_started.elapsed());
    emit_retention_sweep_summary(&summary);
    succeeded
}

pub const RETENTION_SWEEP_LOG_TARGET: &str = "tinycloud::retention_sweep";
pub const RETENTION_SWEEP_SUMMARY_EVENT: &str = "retention_sweep_summary";
pub const RETENTION_SWEEP_SUMMARY_MESSAGE: &str = "retention sweep summary";

/// Largest integer the log schema admits (`Number.MAX_SAFE_INTEGER`).
const LOG_SAFE_INTEGER_MAX: u64 = 9_007_199_254_740_991;

fn elapsed_ms(elapsed: std::time::Duration) -> u64 {
    u64::try_from(elapsed.as_millis())
        .unwrap_or(u64::MAX)
        .min(LOG_SAFE_INTEGER_MAX)
}

/// How one step of a retention sweep ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RetentionStepOutcome {
    Ok,
    Failed,
    /// Not configured on this node.
    #[default]
    Skipped,
}

impl RetentionStepOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

/// One step of a retention sweep: its outcome, wall time and rows deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RetentionStepSummary {
    outcome: RetentionStepOutcome,
    elapsed_ms: u64,
    deleted: u64,
}

impl RetentionStepSummary {
    fn finished<E>(started: tokio::time::Instant, result: &Result<u64, E>) -> Self {
        let (outcome, deleted) = match result {
            Ok(deleted) => (
                RetentionStepOutcome::Ok,
                (*deleted).min(LOG_SAFE_INTEGER_MAX),
            ),
            Err(_) => (RetentionStepOutcome::Failed, 0),
        };
        Self {
            outcome,
            elapsed_ms: elapsed_ms(started.elapsed()),
            deleted,
        }
    }
}

/// The steps of one retention sweep, in the order they run, and the sweep's
/// wall time. Aggregate counts, durations and fixed outcomes only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RetentionSweepSummary {
    elapsed_ms: u64,
    hook_delivered: RetentionStepSummary,
    hook_dead_letter: RetentionStepSummary,
    signed_ticket: RetentionStepSummary,
    parent_edge: RetentionStepSummary,
    read_invocation: RetentionStepSummary,
    delegation: RetentionStepSummary,
    /// Delegation families whose deletion reached its time limit.
    delegation_set_aside: u64,
}

impl RetentionSweepSummary {
    fn any_failed(&self) -> bool {
        [
            self.hook_delivered,
            self.hook_dead_letter,
            self.signed_ticket,
            self.parent_edge,
            self.read_invocation,
            self.delegation,
        ]
        .iter()
        .any(|step| step.outcome == RetentionStepOutcome::Failed)
    }
}

/// One line per sweep on [`RETENTION_SWEEP_LOG_TARGET`]: info, or warn when a
/// step failed. Its fields are listed in log-shipper/retention-sweep.mjs.
fn emit_retention_sweep_summary(summary: &RetentionSweepSummary) {
    let s = summary;
    if s.any_failed() {
        ::tracing::warn!(
            target: RETENTION_SWEEP_LOG_TARGET,
            event = RETENTION_SWEEP_SUMMARY_EVENT,
            elapsed_ms = s.elapsed_ms,
            hook_delivered_ms = s.hook_delivered.elapsed_ms,
            hook_delivered_deleted = s.hook_delivered.deleted,
            hook_delivered_outcome = s.hook_delivered.outcome.as_str(),
            hook_dead_letter_ms = s.hook_dead_letter.elapsed_ms,
            hook_dead_letter_deleted = s.hook_dead_letter.deleted,
            hook_dead_letter_outcome = s.hook_dead_letter.outcome.as_str(),
            signed_ticket_ms = s.signed_ticket.elapsed_ms,
            signed_ticket_deleted = s.signed_ticket.deleted,
            signed_ticket_outcome = s.signed_ticket.outcome.as_str(),
            parent_edge_ms = s.parent_edge.elapsed_ms,
            parent_edge_deleted = s.parent_edge.deleted,
            parent_edge_outcome = s.parent_edge.outcome.as_str(),
            read_invocation_ms = s.read_invocation.elapsed_ms,
            read_invocation_deleted = s.read_invocation.deleted,
            read_invocation_outcome = s.read_invocation.outcome.as_str(),
            delegation_ms = s.delegation.elapsed_ms,
            delegation_deleted = s.delegation.deleted,
            delegation_set_aside = s.delegation_set_aside,
            delegation_outcome = s.delegation.outcome.as_str(),
            "{RETENTION_SWEEP_SUMMARY_MESSAGE}"
        );
    } else {
        ::tracing::info!(
            target: RETENTION_SWEEP_LOG_TARGET,
            event = RETENTION_SWEEP_SUMMARY_EVENT,
            elapsed_ms = s.elapsed_ms,
            hook_delivered_ms = s.hook_delivered.elapsed_ms,
            hook_delivered_deleted = s.hook_delivered.deleted,
            hook_delivered_outcome = s.hook_delivered.outcome.as_str(),
            hook_dead_letter_ms = s.hook_dead_letter.elapsed_ms,
            hook_dead_letter_deleted = s.hook_dead_letter.deleted,
            hook_dead_letter_outcome = s.hook_dead_letter.outcome.as_str(),
            signed_ticket_ms = s.signed_ticket.elapsed_ms,
            signed_ticket_deleted = s.signed_ticket.deleted,
            signed_ticket_outcome = s.signed_ticket.outcome.as_str(),
            parent_edge_ms = s.parent_edge.elapsed_ms,
            parent_edge_deleted = s.parent_edge.deleted,
            parent_edge_outcome = s.parent_edge.outcome.as_str(),
            read_invocation_ms = s.read_invocation.elapsed_ms,
            read_invocation_deleted = s.read_invocation.deleted,
            read_invocation_outcome = s.read_invocation.outcome.as_str(),
            delegation_ms = s.delegation.elapsed_ms,
            delegation_deleted = s.delegation.deleted,
            delegation_set_aside = s.delegation_set_aside,
            delegation_outcome = s.delegation.outcome.as_str(),
            "{RETENTION_SWEEP_SUMMARY_MESSAGE}"
        );
    }
}

pub const RETENTION_ARCHIVE_LOG_TARGET: &str = "tinycloud::retention_archive";
pub const RETENTION_ARCHIVE_FAILED_EVENT: &str = "retention_archive_failed";
pub const RETENTION_ARCHIVE_FAILED_MESSAGE: &str = "retention: read-audit archive failed";

fn archive_error_class(error: &tinycloud_core::db::RetentionArchiveError) -> &'static str {
    match error {
        tinycloud_core::db::RetentionArchiveError::Db(db_err) => {
            tinycloud_core::db_pool::transient_error_class(db_err).unwrap_or("database")
        }
        tinycloud_core::db::RetentionArchiveError::Store(_) => "archive_store",
        tinycloud_core::db::RetentionArchiveError::Integrity(_) => "archive_integrity",
        tinycloud_core::db::RetentionArchiveError::Serialize(_) => "archive_serialize",
        tinycloud_core::db::RetentionArchiveError::Io(_) => "archive_io",
        tinycloud_core::db::RetentionArchiveError::Key(_)
        | tinycloud_core::db::RetentionArchiveError::Envelope(_)
        | tinycloud_core::db::RetentionArchiveError::Crypto(_) => "archive_crypto",
        tinycloud_core::db::RetentionArchiveError::InvalidPrefix(_)
        | tinycloud_core::db::RetentionArchiveError::InvalidPartition(_)
        | tinycloud_core::db::RetentionArchiveError::InvalidConfig(_) => "archive_config",
    }
}

fn archive_cutoff_utc(now: time::OffsetDateTime, retention_days: u32) -> time::OffsetDateTime {
    (now - time::Duration::days(retention_days as i64))
        .to_offset(time::UtcOffset::UTC)
        .date()
        .midnight()
        .assume_utc()
}

fn emit_retention_archive_failed(error_class: &'static str) {
    ::tracing::warn!(
        target: RETENTION_ARCHIVE_LOG_TARGET,
        event = RETENTION_ARCHIVE_FAILED_EVENT,
        error_class = error_class,
        "{RETENTION_ARCHIVE_FAILED_MESSAGE}"
    );
}

#[cfg(test)]
async fn run_retention_sweep_with_archive<
    C: tinycloud_core::sea_orm::ConnectionTrait + tinycloud_core::sea_orm::TransactionTrait,
>(
    conn: &C,
    retention: &config::RetentionConfig,
    archive_store: Option<&dyn tinycloud_core::db::ReadAuditArchiveStore>,
    archive_provider: Option<&dyn tinycloud_core::at_rest::DataKeyProvider>,
    purge_fence: Option<&tinycloud_core::space_purge_fence::SpacePurgeFence>,
) -> bool {
    let mut parent_edge_cursor = None;
    let mut delegation_cursor = Default::default();
    run_retention_sweep_with_archive_and_cursor(
        conn,
        retention,
        archive_store,
        archive_provider,
        purge_fence,
        &mut parent_edge_cursor,
        &mut delegation_cursor,
    )
    .await
}

/// Time between the starts of two retention sweeps.
const RETENTION_SWEEP_PERIOD: std::time::Duration = std::time::Duration::from_secs(300);

/// Delay before the first retention sweep after liftoff. The renewal
/// scheduler ticks at liftoff and then on its own 300 s period, so this
/// offsets the two periodic jobs by half a period.
const RETENTION_START_DELAY: std::time::Duration = std::time::Duration::from_secs(150);

/// Waits `delay`, or until `shutdown` resolves. Returns whether the delay
/// elapsed (`false` on shutdown).
async fn retention_start_delay<F: std::future::Future + Unpin>(
    delay: std::time::Duration,
    shutdown: &mut F,
) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(delay) => true,
        _ = shutdown => false,
    }
}

/// The retention task timer: first tick one `period` from now, then every
/// `period`. A tick missed while a sweep runs fires once when the sweep ends,
/// and the following tick is a full `period` after it
/// ([`tokio::time::MissedTickBehavior::Delay`]).
fn retention_interval(period: std::time::Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

#[cfg(test)]
async fn run_retention_sweep_with_archive_and_cursor<
    C: tinycloud_core::sea_orm::ConnectionTrait + tinycloud_core::sea_orm::TransactionTrait,
>(
    conn: &C,
    retention: &config::RetentionConfig,
    archive_store: Option<&dyn tinycloud_core::db::ReadAuditArchiveStore>,
    archive_provider: Option<&dyn tinycloud_core::at_rest::DataKeyProvider>,
    purge_fence: Option<&tinycloud_core::space_purge_fence::SpacePurgeFence>,
    parent_edge_cursor: &mut Option<(tinycloud_core::hash::Hash, tinycloud_core::hash::Hash)>,
    delegation_cursor: &mut tinycloud_core::db::DelegationPruneCursor,
) -> bool {
    run_retention_sweep_with_archive_and_read_pool(
        conn,
        conn,
        retention,
        archive_store,
        archive_provider,
        purge_fence,
        parent_edge_cursor,
        delegation_cursor,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_retention_sweep_with_archive_and_read_pool<
    R: tinycloud_core::sea_orm::ConnectionTrait,
    C: tinycloud_core::sea_orm::ConnectionTrait + tinycloud_core::sea_orm::TransactionTrait,
>(
    read_conn: &R,
    conn: &C,
    retention: &config::RetentionConfig,
    archive_store: Option<&dyn tinycloud_core::db::ReadAuditArchiveStore>,
    archive_provider: Option<&dyn tinycloud_core::at_rest::DataKeyProvider>,
    purge_fence: Option<&tinycloud_core::space_purge_fence::SpacePurgeFence>,
    parent_edge_cursor: &mut Option<(tinycloud_core::hash::Hash, tinycloud_core::hash::Hash)>,
    delegation_cursor: &mut tinycloud_core::db::DelegationPruneCursor,
) -> bool {
    let mut succeeded = true;
    let now = time::OffsetDateTime::now_utc();
    let cfg = &retention.read_audit_archive;
    let older_than = cfg
        .enabled
        .then_some(cfg.retention_days)
        .flatten()
        .map(|days| archive_cutoff_utc(now, days));

    if cfg.storage_mode == tinycloud_core::ReadAuditStorageMode::Partitioned {
        match tinycloud_core::read_audit_partition::ensure_weekly_partitions_after(
            conn,
            now,
            1,
            cfg.partition_lookahead_weeks,
            older_than,
        )
        .await
        {
            Ok(created) if created > 0 => {
                ::tracing::info!(created, "retention: ensured weekly read-audit partitions");
            }
            Ok(_) => {}
            Err(error) => {
                succeeded = false;
                ::tracing::info!(
                    error_class = tinycloud_core::db_pool::transient_error_class(&error)
                        .unwrap_or("database"),
                    "retention: weekly read-audit partition ensure failed"
                );
            }
        }
    }

    if cfg.enabled {
        match (older_than, archive_store, archive_provider) {
            // A node that booted locked (escrow recovery pending) keeps its
            // keyring as the provider. Nothing can be sealed, so nothing is
            // archived, detached or pruned by the archiver until the keys
            // unlock; the next sweep after recovery resumes on its own. The
            // pass still counts as failed (`archive_crypto`) and sets
            // `tinycloud_paused_keys_locked{feature="read_audit_archive"}`, so
            // a paused archive stays visible.
            (Some(_), Some(_), Some(provider)) if provider.object_name_key().is_err() => {
                succeeded = false;
                emit_retention_archive_failed("archive_crypto");
                tinycloud_core::telemetry::set_paused_keys_locked(
                    tinycloud_core::telemetry::KeysLockedPause::ReadAuditArchive,
                    true,
                );
            }
            (Some(cutoff), Some(store), Some(provider)) => {
                tinycloud_core::telemetry::set_paused_keys_locked(
                    tinycloud_core::telemetry::KeysLockedPause::ReadAuditArchive,
                    false,
                );
                if conn.get_database_backend() == tinycloud_core::sea_orm::DbBackend::Postgres {
                    let opts = tinycloud_core::db::PartitionArchiveOptions {
                        older_than: cutoff,
                        prefix: cfg.prefix.clone(),
                        max_partitions_per_sweep: cfg.max_partitions_per_sweep,
                        drop_after_verify: cfg.drop_after_verify,
                        page_rows: retention.batch_rows,
                        max_part_rows: cfg.max_part_rows,
                        max_part_uncompressed_bytes: cfg.max_part_uncompressed_bytes,
                    };
                    match tinycloud_core::db::archive_and_drop_expired_pg_partitions(
                        conn,
                        store,
                        provider,
                        purge_fence,
                        &opts,
                    )
                    .await
                    {
                        Ok(report)
                            if report.partitions_archived > 0
                                || report.partitions_dropped > 0
                                || report.rows_skipped_purged > 0 =>
                        {
                            ::tracing::info!(
                                partitions_archived = report.partitions_archived,
                                partitions_dropped = report.partitions_dropped,
                                rows_archived = report.rows_archived,
                                rows_skipped_purged = report.rows_skipped_purged,
                                compressed_bytes = report.compressed_bytes_archived,
                                "retention: archived weekly read-audit partitions"
                            );
                        }
                        Ok(_) => {}
                        Err(error) => {
                            succeeded = false;
                            emit_retention_archive_failed(archive_error_class(&error));
                        }
                    }
                } else {
                    let opts = tinycloud_core::db::BatchArchiveOptions {
                        older_than: cutoff,
                        prefix: cfg.prefix.clone(),
                        batch_rows: retention.batch_rows,
                        max_batches_per_sweep: retention.max_batches_per_sweep,
                        drop_after_verify: cfg.drop_after_verify,
                        max_part_rows: cfg.max_part_rows,
                        max_part_uncompressed_bytes: cfg.max_part_uncompressed_bytes,
                    };
                    match tinycloud_core::db::archive_and_prune_read_audit_event_batches(
                        conn,
                        store,
                        provider,
                        purge_fence,
                        &opts,
                    )
                    .await
                    {
                        Ok(report) if report.batches_archived > 0 || report.rows_deleted > 0 => {
                            ::tracing::info!(
                                batches_archived = report.batches_archived,
                                rows_archived = report.rows_archived,
                                rows_skipped_purged = report.rows_skipped_purged,
                                rows_deleted = report.rows_deleted,
                                compressed_bytes = report.compressed_bytes_archived,
                                "retention: archived read-audit batches"
                            );
                        }
                        Ok(_) => {}
                        Err(error) => {
                            succeeded = false;
                            emit_retention_archive_failed(archive_error_class(&error));
                        }
                    }
                }

                if cfg.archive_legacy_invocations {
                    let opts = tinycloud_core::db::BatchArchiveOptions {
                        older_than: cutoff,
                        prefix: cfg.prefix.clone(),
                        batch_rows: retention.batch_rows,
                        max_batches_per_sweep: retention.max_batches_per_sweep,
                        drop_after_verify: cfg.drop_after_verify,
                        max_part_rows: cfg.max_part_rows,
                        max_part_uncompressed_bytes: cfg.max_part_uncompressed_bytes,
                    };
                    match tinycloud_core::db::archive_and_prune_legacy_read_invocations(
                        conn,
                        store,
                        provider,
                        purge_fence,
                        &opts,
                    )
                    .await
                    {
                        Ok(report) if report.batches_archived > 0 || report.rows_deleted > 0 => {
                            ::tracing::info!(
                                batches_archived = report.batches_archived,
                                rows_archived = report.rows_archived,
                                rows_skipped_purged = report.rows_skipped_purged,
                                rows_deleted = report.rows_deleted,
                                compressed_bytes = report.compressed_bytes_archived,
                                "retention: archived legacy read invocations"
                            );
                        }
                        Ok(_) => {}
                        Err(error) => {
                            succeeded = false;
                            emit_retention_archive_failed(archive_error_class(&error));
                        }
                    }
                }
            }
            _ => {
                succeeded = false;
                emit_retention_archive_failed("archive_config");
            }
        }
    }

    // Runs after the archive steps above, so rows they archived in this sweep
    // are already listed. With legacy archiving on, the `read_audit_days`
    // prune deletes only archived invocations, also when the archive step
    // above failed or could not run (unarchived rows wait for a later sweep).
    let read_invocation_scope = if cfg.archive_legacy_invocations {
        tinycloud_core::db::ReadInvocationPruneScope::ArchivedOnly
    } else {
        tinycloud_core::db::ReadInvocationPruneScope::Unreferenced
    };
    if !run_retention_sweep_with_cursor_and_read_pool(
        read_conn,
        conn,
        retention,
        read_invocation_scope,
        parent_edge_cursor,
        delegation_cursor,
    )
    .await
    {
        succeeded = false;
    }

    succeeded
}

/// One invocation-replay cleanup pass, with expired session retires on the
/// same tick (TC-3443). Either failing fails the pass.
async fn replay_cleanup_pass(
    replay: &InvocationReplayCache,
    retire: &TinyCloud,
    max_lifetime_secs: u64,
) {
    node_health::track(node_health::Job::ReplayCleanup, async {
        let replay = replay
            .cleanup(time::OffsetDateTime::now_utc(), max_lifetime_secs)
            .await;
        let retire = retire.prune_session_retires().await;
        replay.is_ok() && retire.is_ok()
    })
    .await;
}

/// The node key from a Static or dstack key source. `None` means the key is
/// the node's stored identity: provider keys, and Auto outside a TEE. Where
/// the environment indicates a dstack TEE, provider keys always refuse and
/// Auto refuses when no dstack key is available, so a TEE node never runs
/// under a local DID. For Auto, `TINYCLOUD_TEE_MODE=off` is checked first and
/// opts out of TEE detection.
pub(crate) async fn resolve_keys(
    keys: &Keys,
    tee: &config::TeeConfig,
) -> Result<Option<StaticSecret>> {
    match keys {
        Keys::Static(s) => Ok(Some(s.clone().try_into()?)),
        #[cfg(feature = "dstack")]
        Keys::Dstack => {
            let key_bytes = dstack::get_key("tinycloud/keys/primary").await?;
            StaticSecret::new(key_bytes)
                .map(Some)
                .map_err(|v| anyhow::anyhow!("dstack key too short: {} bytes", v.len()))
        }
        #[cfg(feature = "dstack")]
        Keys::DstackKmsEpoch(_) => anyhow::bail!(
            "keys.type = DstackKmsEpoch opens its root from the database (root_wrap) at serve; \
             it has no database-free resolution"
        ),
        Keys::Auto => {
            // Check TINYCLOUD_TEE_MODE env var first
            match std::env::var("TINYCLOUD_TEE_MODE").ok().as_deref() {
                #[cfg(feature = "dstack")]
                Some("dstack") => {
                    let key_bytes = dstack::get_key("tinycloud/keys/primary").await?;
                    StaticSecret::new(key_bytes)
                        .map(Some)
                        .map_err(|v| anyhow::anyhow!("dstack key too short: {} bytes", v.len()))
                }
                Some("off") => Ok(None),
                _ => {
                    // Auto-detect: check for dstack socket
                    #[cfg(feature = "dstack")]
                    if dstack::is_available() {
                        ::tracing::info!("dstack socket detected, using TEE key derivation");
                        let key_bytes = dstack::get_key("tinycloud/keys/primary").await?;
                        return StaticSecret::new(key_bytes).map(Some).map_err(|v| {
                            anyhow::anyhow!("dstack key too short: {} bytes", v.len())
                        });
                    }
                    if let Some(hint) = dstack_indication(tee) {
                        anyhow::bail!(
                            "refusing to create a new node identity: {hint} indicates a dstack TEE, \
                             but no dstack key is available (socket {}{}). Start the node with its \
                             dstack socket, or remove {hint} if this host is not a TEE.",
                            dstack::socket_path(),
                            if cfg!(feature = "dstack") {
                                ""
                            } else {
                                "; this build has no dstack support"
                            },
                        );
                    }
                    Ok(None)
                }
            }
        }
        Keys::Provider => {
            if let Some(hint) = dstack_indication(tee) {
                anyhow::bail!(
                    "refusing keys.type = provider: {hint} indicates a dstack TEE, where the node \
                     key must come from dstack. Use keys.type = Dstack, or remove {hint} if this \
                     host is not a TEE."
                );
            }
            Ok(None)
        }
    }
}

/// Why the environment looks like a dstack deployment, if it does: the TEE
/// mode the node reads, the key type dstack deployments set, an explicit
/// dstack socket, or a dstack socket this build cannot use. Variable names
/// match case-insensitively, as figment's `TINYCLOUD_` prefix does.
fn dstack_indication(tee: &config::TeeConfig) -> Option<&'static str> {
    let env_is_dstack = |name: &str| {
        std::env::vars_os().any(|(key, value)| {
            key.to_str()
                .is_some_and(|key| key.eq_ignore_ascii_case(name))
                && value
                    .to_str()
                    .is_some_and(|value| value.eq_ignore_ascii_case("dstack"))
        })
    };
    if env_is_dstack("TINYCLOUD_TEE_MODE") {
        Some("TINYCLOUD_TEE_MODE=dstack")
    } else if tee.mode == config::TeeMode::Dstack {
        Some("tee.mode = \"Dstack\"")
    } else if env_is_dstack("TINYCLOUD_KEYS_TYPE") || env_is_dstack("TINYCLOUD_KEYS__TYPE") {
        Some("TINYCLOUD_KEYS_TYPE=Dstack")
    } else if std::env::var_os("DSTACK_SIMULATOR_ENDPOINT").is_some() {
        Some("DSTACK_SIMULATOR_ENDPOINT")
    } else if dstack::is_available() {
        Some("the dstack socket")
    } else {
        None
    }
}

/// Ensure local storage directories exist before connecting.
///
/// For local resources (SQLite file paths, filesystem dirs), create them
/// automatically. For remote backends (Postgres, S3), do nothing — connection
/// errors from those backends are already descriptive.
async fn ensure_local_dirs(storage: &config::Storage) -> Result<()> {
    let database = storage.database();

    // SQLite: ensure the parent directory of the database file exists.
    // Connection strings look like "sqlite:./data/caps.db" or "sqlite::memory:".
    if let Some(path) = database.strip_prefix("sqlite:") {
        if path != ":memory:" && !path.starts_with(":memory:") {
            // Strip query params (e.g., "?mode=rwc")
            let file_path = path.split('?').next().unwrap_or(path);
            if let Some(parent) = Path::new(file_path).parent() {
                if !parent.as_os_str().is_empty() {
                    tokio::fs::create_dir_all(parent).await.with_context(|| {
                        format!("creating database directory: {}", parent.display())
                    })?;
                }
            }
        }
    }

    // SQL storage paths are always local filesystem.
    if let Some(ref sql_path) = storage.sql.path {
        tokio::fs::create_dir_all(sql_path)
            .await
            .with_context(|| format!("creating SQL storage directory: {}", sql_path))?;
    }
    #[cfg(feature = "duckdb")]
    if let Some(ref duckdb_path) = storage.duckdb.path {
        tokio::fs::create_dir_all(duckdb_path)
            .await
            .with_context(|| format!("creating DuckDB storage directory: {}", duckdb_path))?;
    }

    Ok(())
}

#[cfg(test)]
mod sqlite_tuning_tests {
    use super::*;
    use tinycloud_core::sea_orm::{
        ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement,
    };

    async fn pragma(db: &DatabaseConnection, name: &str) -> String {
        let row = db
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!("PRAGMA {name}"),
            ))
            .await
            .unwrap()
            .expect("pragma returns a row");
        row.try_get_by_index::<i64>(0)
            .map(|v| v.to_string())
            .or_else(|_| row.try_get_by_index::<String>(0))
            .unwrap()
    }

    /// Asserts the SQLite tuning pragmas as read back off a real, live pooled
    /// connection handed out by `sqlite_connect_options` — not merely that the
    /// builder was called. Run against unmodified `sqlite_connect_options` (no
    /// `synchronous`/`cache_size`/`mmap_size`/`temp_store` pragmas) this test
    /// failed with `synchronous == "2"` (FULL), which is the empirical proof
    /// that FULL was the shipped default before this change.
    #[tokio::test]
    async fn sqlite_pragmas_are_applied_on_live_pooled_connections() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite:{}?mode=rwc", dir.path().join("caps.db").display());
        let db = Database::connect(sqlite_connect_options(&url))
            .await
            .unwrap();
        assert_eq!(pragma(&db, "journal_mode").await, "wal");
        assert_eq!(pragma(&db, "synchronous").await, "1"); // 1 = NORMAL, 2 = FULL
        assert_eq!(pragma(&db, "cache_size").await, "-65536");
        assert_eq!(pragma(&db, "temp_store").await, "2"); // 2 = MEMORY
        assert_eq!(pragma(&db, "mmap_size").await, "268435456");
    }

    async fn artifact_save_preserves_delegation_snapshot(delta: bool) {
        use tinycloud_core::{
            database_artifacts::ArtifactExpectation,
            hash::hash,
            models::{actor, delegation},
            sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait, PaginatorTrait},
            storage::{either::Either, StorageConfig},
        };

        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite:{}?mode=rwc",
            directory.path().join("caps.db").display()
        );
        let connection = Database::connect(sqlite_connect_options(&url))
            .await
            .unwrap();
        let blocks = storage::file_system::FileSystemConfig::new(directory.path().join("blocks"))
            .open()
            .await
            .unwrap();
        let node = TinyCloud::new(
            connection.into(),
            Either::B(blocks),
            tinycloud_core::keys::StaticSecret::new(vec![7u8; 64]).unwrap(),
        )
        .await
        .unwrap();
        // Exercise the production repository wiring as well as its write path.
        let repository = node_artifact_repository(
            &node,
            &at_rest::AtRestRuntime::new(&config::AtRestConfig::default()),
        );
        let actor_id = "did:key:artifact-snapshot-fixture";
        actor::ActiveModel {
            id: Set(actor_id.to_owned()),
        }
        .insert(node.connection())
        .await
        .unwrap();
        repository
            .save(
                "sql",
                "space",
                "main",
                vec![1; 100].into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();

        let gate = node.sqlite_writer_lock().unwrap();
        let writer = gate.lock().await;
        let transaction = node.readable().await.unwrap();
        delegation::Entity::find()
            .count(&transaction)
            .await
            .unwrap();
        let mut save = tokio::spawn(async move {
            if delta {
                repository
                    .save_delta(
                        "sql",
                        "space",
                        "main",
                        vec![2; 12].into(),
                        ArtifactExpectation::Any,
                    )
                    .await
                    .map(|saved| saved.revision)
            } else {
                repository
                    .save(
                        "sql",
                        "space",
                        "main",
                        vec![3; 120].into(),
                        ArtifactExpectation::Any,
                    )
                    .await
                    .map(|saved| saved.revision)
            }
        });
        let early = tokio::time::timeout(std::time::Duration::from_millis(100), &mut save).await;

        delegation::ActiveModel {
            id: Set(hash(b"artifact-delegation-write-snapshot")),
            delegator: Set(actor_id.to_owned()),
            delegatee: Set(actor_id.to_owned()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(b"synthetic database race fixture".to_vec()),
            serialization_format: tinycloud_core::sea_orm::ActiveValue::Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&transaction)
        .await
        .expect("artifact persistence must not invalidate the delegation snapshot");
        transaction.commit().await.unwrap();
        assert!(
            early.is_err(),
            "artifact persistence must wait for the node's writer gate"
        );
        drop(writer);
        assert_eq!(save.await.unwrap().unwrap(), 2);
    }

    #[tokio::test]
    async fn artifact_checkpoint_cannot_invalidate_a_delegation_write_snapshot() {
        artifact_save_preserves_delegation_snapshot(false).await;
    }

    #[tokio::test]
    async fn artifact_delta_cannot_invalidate_a_delegation_write_snapshot() {
        artifact_save_preserves_delegation_snapshot(true).await;
    }
}

#[cfg(test)]
mod share_security_fairing_tests {
    use super::share_security_fairing;
    use rocket::{http::Header, local::asynchronous::Client, options, routes};

    #[options("/policy/v3/challenges")]
    fn policy_admission_preflight() {}

    #[options("/v1/config")]
    fn non_share_preflight() {}

    #[tokio::test]
    async fn policy_admission_preflight_keeps_security_headers() {
        let client = Client::tracked(
            rocket::build()
                .mount(
                    "/",
                    routes![policy_admission_preflight, non_share_preflight],
                )
                .attach(share_security_fairing()),
        )
        .await
        .expect("valid Rocket instance");

        for path in ["/policy/v3/challenges"] {
            let response = client
                .options(path)
                .header(Header::new("Origin", "https://share.tinycloud.xyz"))
                .header(Header::new("Access-Control-Request-Method", "POST"))
                .header(Header::new(
                    "Access-Control-Request-Headers",
                    "authorization,content-type,x-request-id",
                ))
                .dispatch()
                .await;

            assert_eq!(response.status(), rocket::http::Status::Ok, "{path}");
            assert_eq!(
                response.headers().get_one("Cache-Control"),
                Some("no-store"),
                "{path}"
            );
            assert_eq!(
                response.headers().get_one("X-Content-Type-Options"),
                Some("nosniff"),
                "{path}"
            );
            assert_eq!(
                response.headers().get_one("Referrer-Policy"),
                Some("no-referrer"),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn non_share_preflight_does_not_receive_share_cors_headers() {
        let client = Client::tracked(
            rocket::build()
                .mount(
                    "/",
                    routes![policy_admission_preflight, non_share_preflight],
                )
                .attach(share_security_fairing()),
        )
        .await
        .expect("valid Rocket instance");

        let response = client.options("/v1/config").dispatch().await;

        assert_eq!(response.status(), rocket::http::Status::Ok);
        assert!(response
            .headers()
            .get_one("Access-Control-Allow-Origin")
            .is_none());
        assert!(response
            .headers()
            .get_one("Access-Control-Allow-Headers")
            .is_none());
    }
}

#[cfg(test)]
mod cors_fairing_tests {
    use super::{cors_fairing, share_security_fairing};
    use crate::routes::util_routes;
    use rocket::{
        http::{Header, Status},
        local::asynchronous::Client,
        post, routes,
    };

    #[post("/invoke")]
    fn invoke() {}

    /// Mirrors production: the real catch-all `OPTIONS` route, with the share
    /// fairing attached before the generic CORS fairing.
    async fn client() -> Client {
        Client::tracked(
            rocket::build()
                .mount("/", routes![util_routes::cors, invoke])
                .attach(share_security_fairing())
                .attach(cors_fairing()),
        )
        .await
        .expect("valid Rocket instance")
    }

    #[tokio::test]
    async fn invoke_preflight_is_cacheable_without_widening_the_policy() {
        let client = client().await;
        let response = client
            .options("/invoke")
            .header(Header::new("Origin", "https://tinycloud.chat"))
            .header(Header::new("Access-Control-Request-Method", "POST"))
            .header(Header::new(
                "Access-Control-Request-Headers",
                "authorization,content-type,x-request-id",
            ))
            .dispatch()
            .await;

        assert_eq!(response.status(), Status::Ok);
        let headers = response.headers();
        assert_eq!(headers.get_one("Access-Control-Max-Age"), Some("7200"));
        assert_eq!(headers.get_one("Access-Control-Allow-Origin"), Some("*"));
        let methods: std::collections::BTreeSet<_> = headers
            .get_one("Access-Control-Allow-Methods")
            .unwrap()
            .split(',')
            .map(str::trim)
            .collect();
        assert_eq!(
            methods,
            std::collections::BTreeSet::from(["DELETE", "GET", "OPTIONS", "POST", "PUT",])
        );
        let allowed = headers
            .get_one("Access-Control-Allow-Headers")
            .unwrap()
            .to_ascii_lowercase();
        let allowed: std::collections::BTreeSet<_> = allowed.split(',').map(str::trim).collect();
        assert_eq!(
            allowed,
            std::collections::BTreeSet::from(["*", "authorization", "x-request-id"])
        );
        assert!(headers
            .get_one("Access-Control-Expose-Headers")
            .unwrap()
            .split(',')
            .any(|name| name.trim().eq_ignore_ascii_case("x-request-id")));
        assert_eq!(
            headers.get_one("Access-Control-Allow-Credentials"),
            Some("true")
        );
    }

    #[tokio::test]
    async fn max_age_is_not_sent_on_actual_responses() {
        let client = client().await;

        let response = client
            .post("/invoke")
            .header(Header::new("Origin", "https://tinycloud.chat"))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            response.headers().get_one("Access-Control-Allow-Origin"),
            Some("*")
        );
        assert!(response
            .headers()
            .get_one("Access-Control-Max-Age")
            .is_none());

        // `/policy/v3/*` gets the generic CORS policy, same as `/invoke`
        let response = client
            .options("/policy/v3/challenges")
            .header(Header::new("Origin", "https://share.tinycloud.xyz"))
            .header(Header::new("Access-Control-Request-Method", "POST"))
            .dispatch()
            .await;
        assert_eq!(
            response.headers().get_one("Access-Control-Allow-Origin"),
            Some("*")
        );
        assert_eq!(
            response.headers().get_one("Access-Control-Max-Age"),
            Some("7200")
        );
    }

    #[post("/policy/v3/enforcer-bindings")]
    fn enforcer_bindings() {}

    #[post("/policy/v3/challenges")]
    fn challenges() {}

    /// Like [`client`], plus real `POST` handlers under `/policy/v3/`.
    async fn policy_client() -> Client {
        Client::tracked(
            rocket::build()
                .mount(
                    "/",
                    routes![util_routes::cors, invoke, enforcer_bindings, challenges],
                )
                .attach(share_security_fairing())
                .attach(cors_fairing()),
        )
        .await
        .expect("valid Rocket instance")
    }

    fn assert_policy_cors(response: &rocket::local::asynchronous::LocalResponse<'_>, what: &str) {
        let headers = response.headers();
        assert_eq!(
            headers.get_one("Access-Control-Allow-Origin"),
            Some("*"),
            "{what}"
        );
        assert!(
            headers
                .get_one("Access-Control-Allow-Credentials")
                .is_none(),
            "{what}: credentials must not be allowed"
        );
        assert_eq!(headers.get_one("Cache-Control"), Some("no-store"), "{what}");
        assert_eq!(
            headers.get_one("X-Content-Type-Options"),
            Some("nosniff"),
            "{what}"
        );
        assert_eq!(
            headers.get_one("Referrer-Policy"),
            Some("no-referrer"),
            "{what}"
        );
    }

    #[tokio::test]
    async fn policy_v3_preflight_and_post_match_invoke_for_any_origin() {
        let client = policy_client().await;
        for origin in ["https://tinycloud.chat", "tauri://localhost"] {
            for path in ["/policy/v3/enforcer-bindings", "/policy/v3/challenges"] {
                let response = client
                    .options(path)
                    .header(Header::new("Origin", origin))
                    .header(Header::new("Access-Control-Request-Method", "POST"))
                    .header(Header::new(
                        "Access-Control-Request-Headers",
                        "authorization,content-type,x-request-id",
                    ))
                    .dispatch()
                    .await;
                assert_eq!(response.status(), Status::Ok, "{origin} {path}");
                assert_policy_cors(&response, &format!("preflight {origin} {path}"));
                let headers = response.headers();
                assert_eq!(
                    headers.get_one("Access-Control-Max-Age"),
                    Some("7200"),
                    "{origin} {path}"
                );
                let allowed = headers
                    .get_one("Access-Control-Allow-Headers")
                    .unwrap()
                    .to_ascii_lowercase();
                let allowed: std::collections::BTreeSet<_> =
                    allowed.split(',').map(str::trim).collect();
                assert_eq!(
                    allowed,
                    std::collections::BTreeSet::from(["*", "authorization", "x-request-id"]),
                    "{origin} {path}"
                );
                assert!(headers
                    .get_one("Access-Control-Allow-Methods")
                    .unwrap()
                    .split(',')
                    .any(|m| m.trim() == "POST"));

                let response = client
                    .post(path)
                    .header(Header::new("Origin", origin))
                    .dispatch()
                    .await;
                assert_eq!(response.status(), Status::Ok, "{origin} {path}");
                assert_policy_cors(&response, &format!("POST {origin} {path}"));
            }
        }
    }
}

#[cfg(test)]
mod did_resolution_test_support {
    include!("../../tinycloud-core/tests/support/did_resolution.rs");
}

#[cfg(test)]
mod retry_after_fairing_tests {
    use super::{cors_fairing, retry_after_fairing, routes};
    use rocket::{get, http::Status, local::asynchronous::Client, routes};

    #[get("/retryable")]
    fn retryable() -> (Status, String) {
        (
            Status::ServiceUnavailable,
            format!("{}: pool exhausted", routes::UNAVAILABLE_RETRYABLE),
        )
    }

    #[get("/unknown")]
    fn unknown() -> (Status, String) {
        (
            Status::InternalServerError,
            format!(
                "{}: the write may have been applied",
                routes::OUTCOME_UNKNOWN
            ),
        )
    }

    #[get("/fenced")]
    fn fenced() -> (Status, String) {
        (
            Status::ServiceUnavailable,
            "SQL identity cutover fence is active".to_string(),
        )
    }

    #[get("/busy")]
    fn busy() -> (Status, String) {
        let error =
            tinycloud_core::sql::SqlError::Busy(tinycloud_core::sql::SqlBusyStage::LockWait);
        (Status::ServiceUnavailable, error.to_string())
    }

    #[get("/timeout")]
    fn timeout() -> (Status, String) {
        (
            Status::ServiceUnavailable,
            routes::REQUEST_TIMEOUT_BODY.to_string(),
        )
    }

    #[get("/read-audit-busy")]
    fn read_audit_busy() -> (Status, String) {
        (
            Status::ServiceUnavailable,
            tinycloud_core::ReadAuditError::Busy.to_string(),
        )
    }

    /// TC-1054: clients tell a retryable database failure (503,
    /// `unavailable_retryable`, `Retry-After`) from one whose write may have
    /// applied (500, `outcome_unknown`, no `Retry-After`); CORS still applies.
    #[tokio::test]
    async fn only_retryable_database_failures_carry_retry_after() {
        let client = Client::tracked(
            rocket::build()
                .mount(
                    "/",
                    routes![retryable, unknown, fenced, busy, timeout, read_audit_busy],
                )
                .attach(retry_after_fairing())
                .attach(cors_fairing()),
        )
        .await
        .expect("valid Rocket instance");

        let response = client.get("/retryable").dispatch().await;
        assert_eq!(response.status(), Status::ServiceUnavailable);
        assert_eq!(response.headers().get_one("Retry-After"), Some("1"));
        assert_eq!(
            response.headers().get_one("Access-Control-Allow-Origin"),
            Some("*")
        );
        let body = response.into_string().await.unwrap();
        assert_eq!(body, "unavailable_retryable: pool exhausted", "body kept");

        // TC-1274, TC-1317: a busy database or a backlogged read audit asks
        // for a longer pause than a request that timed out before writing.
        for (path, retry_after) in [("/busy", "5"), ("/read-audit-busy", "5"), ("/timeout", "1")] {
            let response = client.get(path).dispatch().await;
            assert_eq!(response.status(), Status::ServiceUnavailable, "{path}");
            assert_eq!(
                response.headers().get_one("Retry-After"),
                Some(retry_after),
                "{path}"
            );
            assert_eq!(
                response.headers().get_one("Access-Control-Allow-Origin"),
                Some("*"),
                "{path}"
            );
        }

        for path in ["/unknown", "/fenced"] {
            let response = client.get(path).dispatch().await;
            assert!(
                response.headers().get_one("Retry-After").is_none(),
                "{path}"
            );
            assert_eq!(
                response.headers().get_one("Access-Control-Allow-Origin"),
                Some("*"),
                "{path}"
            );
            assert!(!response.into_string().await.unwrap().is_empty(), "{path}");
        }
    }

    #[get("/export/<other>")]
    async fn export_sql(
        other: bool,
        sql: &rocket::State<tinycloud_core::sql::SqlService>,
        spaces: &rocket::State<(
            tinycloud_auth::resource::SpaceId,
            tinycloud_auth::resource::SpaceId,
        )>,
    ) -> Result<crate::auth_guards::InvOut<futures::io::Cursor<Vec<u8>>>, (Status, String)> {
        let space = if other { &spaces.1 } else { &spaces.0 };
        let export = sql
            .export_file(space, "main")
            .await
            .map_err(|error| (routes::sql_error_to_status(&error), error.to_string()))?;
        Ok(crate::auth_guards::InvOut(
            tinycloud_core::InvocationOutcome::SqlExport(export),
        ))
    }

    #[tokio::test]
    async fn unread_exports_are_limited_per_space_without_blocking_other_spaces() {
        use tinycloud_auth::{
            resolver::DID_METHODS,
            ssi::{dids::DIDBuf, jwk::JWK},
        };
        use tinycloud_core::{
            database_artifacts::SeaOrmDatabaseArtifactRepository,
            migrations::Migrator,
            sea_orm::Database,
            sea_orm_migration::MigratorTrait,
            sql::{SqlRequest, SqlService},
        };

        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let repo = std::sync::Arc::new(SeaOrmDatabaseArtifactRepository::new(db));
        let jwk = JWK::generate_ed25519().unwrap();
        let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
        let space =
            tinycloud_auth::resource::SpaceId::new(did.clone(), "export-cap".parse().unwrap())
                .unwrap();
        let other = tinycloud_auth::resource::SpaceId::new(did, "other".parse().unwrap()).unwrap();
        let cache = tempfile::TempDir::new().unwrap();
        let sql = SqlService::new(cache.path().to_string_lossy().into_owned(), 0, repo);
        for space in [&space, &other] {
            sql.execute(
                space,
                "main",
                SqlRequest::Execute {
                    schema: None,
                    sql: "CREATE TABLE items (id INTEGER)".into(),
                    params: vec![],
                },
                None,
                "tinycloud.sql/schema".into(),
            )
            .await
            .unwrap();
        }
        let client = Client::tracked(
            rocket::build()
                .mount("/", routes![export_sql])
                .manage(sql)
                .manage((space, other))
                .attach(retry_after_fairing()),
        )
        .await
        .unwrap();

        let mut held = Vec::new();
        for _ in 0..2 {
            let response = client.get("/export/false").dispatch().await;
            assert_eq!(response.status(), Status::Ok);
            held.push(response); // Deliberately leave both bodies unread.
        }
        let refused = client.get("/export/false").dispatch().await;
        assert_eq!(refused.status(), Status::new(429));
        assert_eq!(refused.headers().get_one("Retry-After"), Some("1"));
        drop(refused);

        let other_space = client.get("/export/true").dispatch().await;
        assert_eq!(other_space.status(), Status::Ok);
        drop(other_space);
        drop(held.pop());
        let resumed = client.get("/export/false").dispatch().await;
        assert_eq!(resumed.status(), Status::Ok);
        drop(resumed);
        drop(held);
    }

    /// An artifact store that never answers, so a cold SQL database never
    /// finishes hydrating.
    struct StalledArtifacts;

    #[async_trait::async_trait]
    impl tinycloud_core::database_artifacts::DatabaseArtifactRepository for StalledArtifacts {
        async fn load_meta(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<
            Option<tinycloud_core::database_artifacts::ArtifactMeta>,
            tinycloud_core::database_artifacts::DatabaseArtifactError,
        > {
            std::future::pending().await
        }

        async fn read_chunks(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &tinycloud_core::database_artifacts::ArtifactMeta,
            _: &mut dyn tinycloud_core::database_artifacts::ArtifactSink,
        ) -> Result<(), tinycloud_core::database_artifacts::DatabaseArtifactError> {
            std::future::pending().await
        }

        async fn save(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: ::bytes::Bytes,
            _: tinycloud_core::database_artifacts::ArtifactExpectation,
        ) -> Result<
            tinycloud_core::database_artifacts::DatabaseArtifact,
            tinycloud_core::database_artifacts::DatabaseArtifactError,
        > {
            std::future::pending().await
        }

        async fn save_delta(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: ::bytes::Bytes,
            _: tinycloud_core::database_artifacts::ArtifactExpectation,
        ) -> Result<
            tinycloud_core::database_artifacts::DeltaSave,
            tinycloud_core::database_artifacts::DatabaseArtifactError,
        > {
            std::future::pending().await
        }
    }

    /// A SQL read through the `/invoke` deadline wrapper and the real SQL
    /// service, as the route runs it.
    #[rocket::post("/stalled-sql")]
    async fn stalled_sql(
        config: &rocket::State<crate::config::Config>,
        sql: &rocket::State<tinycloud_core::sql::SqlService>,
        space: &rocket::State<tinycloud_auth::resource::SpaceId>,
    ) -> Result<String, routes::InvokeError> {
        routes::with_invoke_deadline(
            config,
            Box::pin(async move {
                sql.execute(
                    space,
                    "a",
                    tinycloud_core::sql::SqlRequest::Query {
                        sql: "SELECT 1".into(),
                        params: Vec::new(),
                        max_rows: None,
                        max_bytes: None,
                    },
                    None,
                    "tinycloud.sql/read".into(),
                )
                .await
                .map(|_| "served".to_string())
                .map_err(|error| (routes::sql_error_to_status(&error), error.to_string()).into())
            }),
        )
        .await
    }

    /// TC-1274: over HTTP, a SQL request stalled in hydration is answered at
    /// the deadline with `503 request_timeout`, `Retry-After: 1` and CORS.
    #[tokio::test]
    async fn a_stalled_sql_request_is_answered_at_its_deadline() {
        use tinycloud_auth::{
            resolver::DID_METHODS,
            ssi::{dids::DIDBuf, jwk::JWK},
        };
        let jwk = JWK::generate_ed25519().unwrap();
        let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
        let space =
            tinycloud_auth::resource::SpaceId::new(did, "default".parse().unwrap()).unwrap();
        let cache = tempfile::TempDir::new().unwrap();
        let sql = tinycloud_core::sql::SqlService::new(
            cache.path().to_string_lossy().into_owned(),
            u64::MAX,
            std::sync::Arc::new(StalledArtifacts),
        );
        let mut config = crate::config::Config::default();
        config.invocation.deadline_ms = 300;
        let client = Client::tracked(
            rocket::build()
                .mount("/", rocket::routes![stalled_sql])
                .manage(config)
                .manage(sql)
                .manage(space)
                .attach(retry_after_fairing())
                .attach(cors_fairing()),
        )
        .await
        .expect("valid Rocket instance");

        let started = std::time::Instant::now();
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.post("/stalled-sql").dispatch(),
        )
        .await
        .expect("the deadline must answer the request");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(response.status(), Status::ServiceUnavailable);
        assert_eq!(response.headers().get_one("Retry-After"), Some("1"));
        assert_eq!(
            response.headers().get_one("Access-Control-Allow-Origin"),
            Some("*")
        );
        assert_eq!(
            response.into_string().await.unwrap(),
            routes::REQUEST_TIMEOUT_BODY
        );
    }
}

/// TC-1432: every `ETag`-bearing response forbids CDN re-encoding, which would
/// weaken the strong `ETag` that `If-Match` compare-and-swap needs.
#[cfg(test)]
mod no_transform_fairing_tests {
    use super::attach_response_fairings;
    use crate::{auth_guards::KVResponse, signed_urls::SignedKvReadResponse};
    use futures::io::Cursor;
    use rocket::{
        get,
        http::{Header, Status},
        local::asynchronous::Client,
        response::Response,
        routes,
    };
    use std::collections::BTreeMap;
    use tinycloud_core::{hash::hash, storage::Content, types::Metadata};

    const ETAG: &str =
        "\"blake3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"";

    struct Stub(Response<'static>);

    impl<'r> rocket::response::Responder<'r, 'static> for Stub {
        fn respond_to(self, _: &'r rocket::Request<'_>) -> rocket::response::Result<'static> {
            Ok(self.0)
        }
    }

    fn stub(
        etag: bool,
        cache_control: &'static [&'static str],
        status: Status,
    ) -> Response<'static> {
        let mut response = Response::build();
        response.status(status);
        if etag {
            response.header(Header::new("ETag", ETAG));
        }
        for value in cache_control {
            response.header_adjoin(Header::new("Cache-Control", *value));
        }
        response
            .sized_body(2, std::io::Cursor::new("ok"))
            .finalize()
    }

    #[get("/etag")]
    fn etag_only() -> Stub {
        Stub(stub(true, &[], Status::Ok))
    }

    #[get("/etag-private")]
    fn etag_private() -> Stub {
        Stub(stub(true, &["private, no-cache"], Status::Ok))
    }

    #[get("/etag-no-store")]
    fn etag_no_store() -> Stub {
        Stub(stub(true, &["no-store"], Status::Ok))
    }

    #[get("/etag-two-headers")]
    fn etag_two_headers() -> Stub {
        Stub(stub(true, &["private", "max-age=0"], Status::Ok))
    }

    #[get("/etag-already")]
    fn etag_already() -> Stub {
        Stub(stub(true, &["No-Transform, private"], Status::Ok))
    }

    #[get("/etag-empty-cache-control")]
    fn etag_empty_cache_control() -> Stub {
        Stub(stub(true, &[""], Status::Ok))
    }

    #[get("/etag-304")]
    fn etag_not_modified() -> Stub {
        Stub(stub(true, &["private, no-cache"], Status::NotModified))
    }

    #[get("/etag-412")]
    fn etag_precondition_failed() -> Stub {
        Stub(stub(true, &["private"], Status::PreconditionFailed))
    }

    #[get("/plain")]
    fn plain() -> Stub {
        Stub(stub(false, &[], Status::Ok))
    }

    #[get("/plain-cache")]
    fn plain_cache() -> Stub {
        Stub(stub(false, &["public, max-age=60"], Status::Ok))
    }

    #[get("/policy/v3/etag")]
    fn share_path_etag() -> Stub {
        Stub(stub(true, &["public, max-age=60"], Status::Ok))
    }

    #[get("/policy/v3/plain")]
    fn share_path_plain() -> Stub {
        Stub(stub(false, &[], Status::Ok))
    }

    #[get("/kv")]
    fn kv() -> KVResponse<Cursor<Vec<u8>>> {
        let content = b"hello".to_vec();
        KVResponse::new(
            Metadata(BTreeMap::new()),
            hash(&content),
            Content::new(content.len() as u64, Cursor::new(content)),
        )
    }

    #[get("/signed/<variant>")]
    fn signed(variant: &str) -> SignedKvReadResponse<Cursor<Vec<u8>>> {
        let hash = hash(b"hello world");
        let metadata = Metadata(BTreeMap::new());
        match variant {
            "full" => SignedKvReadResponse::Full {
                metadata,
                hash,
                content: Content::new(11, Cursor::new(b"hello world".to_vec())),
            },
            _ => SignedKvReadResponse::Unsatisfiable {
                hash,
                total_size: 11,
            },
        }
    }

    async fn client() -> Client {
        Client::tracked(attach_response_fairings(rocket::build().mount(
            "/",
            routes![
                etag_only,
                etag_private,
                etag_no_store,
                etag_two_headers,
                etag_already,
                etag_empty_cache_control,
                etag_not_modified,
                etag_precondition_failed,
                plain,
                plain_cache,
                share_path_etag,
                share_path_plain,
                kv,
                signed,
            ],
        )))
        .await
        .expect("valid Rocket instance")
    }

    async fn cache_control(client: &Client, path: &str) -> (Status, Vec<String>, bool) {
        let response = client.get(path).dispatch().await;
        let status = response.status();
        let values = response
            .headers()
            .get("Cache-Control")
            .map(str::to_owned)
            .collect();
        let etag = response.headers().get_one("ETag").is_some();
        (status, values, etag)
    }

    #[tokio::test]
    async fn etag_response_without_cache_control_gets_no_transform() {
        let client = client().await;
        let response = client.get("/etag").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(response.headers().get_one("ETag"), Some(ETAG));
        assert_eq!(
            response.headers().get_one("Cache-Control"),
            Some("no-transform")
        );
        assert_eq!(response.into_string().await.as_deref(), Some("ok"));
    }

    #[tokio::test]
    async fn existing_cache_control_directives_are_preserved() {
        let client = client().await;
        for (path, expected) in [
            ("/etag-private", "private, no-cache, no-transform"),
            ("/etag-no-store", "no-store, no-transform"),
            ("/etag-two-headers", "private, max-age=0, no-transform"),
            ("/etag-empty-cache-control", "no-transform"),
        ] {
            let (status, values, etag) = cache_control(&client, path).await;
            assert_eq!(status, Status::Ok, "{path}");
            assert!(etag, "{path}");
            assert_eq!(values, vec![expected.to_string()], "{path}");
        }
    }

    #[tokio::test]
    async fn an_existing_no_transform_is_not_duplicated() {
        let client = client().await;
        let (_, values, _) = cache_control(&client, "/etag-already").await;
        assert_eq!(values, vec!["No-Transform, private".to_string()]);
    }

    #[tokio::test]
    async fn not_modified_and_precondition_failed_etag_responses_get_no_transform() {
        let client = client().await;
        for (path, status) in [
            ("/etag-304", Status::NotModified),
            ("/etag-412", Status::PreconditionFailed),
        ] {
            let (got, values, etag) = cache_control(&client, path).await;
            assert_eq!(got, status, "{path}");
            assert!(etag, "{path}");
            assert_eq!(values.len(), 1, "{path}");
            assert!(values[0].ends_with(", no-transform"), "{path}: {values:?}");
        }
    }

    #[tokio::test]
    async fn responses_without_an_etag_are_unchanged() {
        let client = client().await;
        let (_, values, etag) = cache_control(&client, "/plain").await;
        assert!(values.is_empty() && !etag);
        let (_, values, etag) = cache_control(&client, "/plain-cache").await;
        assert_eq!(values, vec!["public, max-age=60".to_string()]);
        assert!(!etag);
        // An absent route (404 catcher) carries no ETag either.
        let (status, values, _) = cache_control(&client, "/missing").await;
        assert_eq!(status, Status::NotFound);
        assert!(values.is_empty());
    }

    /// The share fairing replaces `Cache-Control` with `no-store`; the
    /// `no-transform` merge must run after it.
    #[tokio::test]
    async fn share_paths_keep_no_store_and_add_no_transform_only_with_an_etag() {
        let client = client().await;
        let (_, values, _) = cache_control(&client, "/policy/v3/etag").await;
        assert_eq!(values, vec!["no-store, no-transform".to_string()]);
        let (_, values, _) = cache_control(&client, "/policy/v3/plain").await;
        assert_eq!(values, vec!["no-store".to_string()]);
    }

    #[tokio::test]
    async fn kv_get_responder_keeps_status_etag_and_body() {
        let client = client().await;
        let response = client.get("/kv").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            response.headers().get_one("Cache-Control"),
            Some("private, no-cache, no-transform")
        );
        let etag = response.headers().get_one("ETag").unwrap().to_string();
        assert!(etag.starts_with("\"blake3-") && !etag.starts_with("W/"));
        assert_eq!(response.into_string().await.as_deref(), Some("hello"));

        let not_modified = client
            .get("/kv")
            .header(Header::new("If-None-Match", etag.clone()))
            .dispatch()
            .await;
        assert_eq!(not_modified.status(), Status::NotModified);
        assert_eq!(not_modified.headers().get_one("ETag"), Some(etag.as_str()));
        assert_eq!(
            not_modified.headers().get_one("Cache-Control"),
            Some("private, no-cache, no-transform")
        );
        assert!(not_modified.into_string().await.is_none());
    }

    #[tokio::test]
    async fn signed_url_responses_keep_no_store_and_add_no_transform() {
        let client = client().await;
        for (path, status) in [
            ("/signed/full", Status::Ok),
            ("/signed/unsatisfiable", Status::RangeNotSatisfiable),
        ] {
            let response = client.get(path).dispatch().await;
            assert_eq!(response.status(), status, "{path}");
            assert!(response.headers().get_one("ETag").is_some(), "{path}");
            assert_eq!(
                response.headers().get_one("Cache-Control"),
                Some("private, no-store, no-transform"),
                "{path}"
            );
        }
    }
}

#[cfg(test)]
mod removed_settings_tests {
    use super::*;
    use rocket::figment::{providers::Serialized, value::Value};

    /// TC-2961 and TC-1500: `database.bulk_statement_timeout_ms` and
    /// `did_resolution.network_methods` are gone; a deployment that still
    /// sets one, with any value, is told so, and a default one is not.
    #[test]
    fn a_set_removed_setting_is_named() {
        let defaults = Figment::from(Serialized::defaults(Config::default()));
        assert!(removed_settings(&defaults).is_empty());
        let old = defaults
            .clone()
            .merge(("database.bulk_statement_timeout_ms", 120_000));
        assert_eq!(
            removed_settings(&old),
            ["database.bulk_statement_timeout_ms"]
        );
        assert!(
            old.extract::<Config>().is_ok(),
            "still ignored, not refused"
        );
        for value in [
            Value::from(true),
            Value::from(false),
            Value::from(vec!["web"]),
        ] {
            let old = defaults
                .clone()
                .merge(("did_resolution.network_methods", value));
            assert_eq!(removed_settings(&old), ["did_resolution.network_methods"]);
            assert!(
                old.extract::<Config>().is_ok(),
                "still ignored, not refused"
            );
        }
    }
}

/// TC-4497: the node's real `deletion_ledger_start` output is the shipper's test fixture. Vector's sanitizer admits
/// the line only if its fields match exactly; the hand-built fixtures it first shipped with missed `torn_tail` and the
/// failure variant's `ledger_file`, so production dropped the line. A field added to or removed from
/// `log_deletion_ledger_start` fails this test until `log-shipper/fixtures/ledger-start-node-lines.json`, and so the
/// sanitizer cases fed from it, are updated with it.
#[cfg(test)]
mod deletion_ledger_start_line_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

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

    /// The one JSON line `log_deletion_ledger_start` writes through the node's JSON log format, without its timestamp.
    fn emitted(
        ledger: &tinycloud_core::encryption_network::deletion_ledger::DeletionLedger,
    ) -> serde_json::Value {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(capture.clone())
            .finish();
        ::tracing::subscriber::with_default(subscriber, || log_deletion_ledger_start(ledger));
        let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.lines().count(), 1, "one line per start: {text}");
        serde_json::from_str(text.lines().next().unwrap()).unwrap()
    }

    #[test]
    fn the_start_line_is_what_the_shipper_fixture_says() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../log-shipper/fixtures/ledger-start-node-lines.json"
        ))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();

        // A start that created the ledger file.
        let created_path = dir.path().join("created.jsonl");
        let created = open_deletion_ledger(&created_path).unwrap();
        assert_eq!(emitted(&created), fixture["success_created"]);
        // The file's content cannot be read (here: it is gone): `ledger_file` is `missing` for a created
        // file and `unread` for one that existed.
        std::fs::remove_file(&created_path).unwrap();
        assert_eq!(emitted(&created), fixture["failure_created"]);
        drop(created);

        // A start over an existing, still empty ledger file.
        let existing_path = dir.path().join("existing.jsonl");
        drop(open_deletion_ledger(&existing_path).unwrap());
        let existing = open_deletion_ledger(&existing_path).unwrap();
        assert_eq!(emitted(&existing), fixture["success_empty"]);
        std::fs::remove_file(&existing_path).unwrap();
        assert_eq!(emitted(&existing), fixture["failure_existing"]);
    }
}

#[cfg(test)]
mod read_audit_pool_tests {
    use super::*;

    fn config(database: &str, connections: u32) -> Config {
        let mut config = Config::default();
        config.storage.database = Some(database.to_string());
        config.database.read_audit_connections = connections;
        config
    }

    /// TC-4512: only PostgreSQL gets a reserved audit pool, and 0 turns it off.
    #[tokio::test]
    async fn the_reserved_audit_pool_is_postgres_only_and_sized_by_config() {
        assert!(connect_read_audit_pool(&config("sqlite::memory:", 2))
            .await
            .unwrap()
            .is_none());
        const TEST: &str = "the_reserved_audit_pool_is_postgres_only_and_sized_by_config";
        let Some(url) = crate::test_support::postgres_test_url(TEST) else {
            return;
        };
        assert!(connect_read_audit_pool(&config(&url, 0))
            .await
            .unwrap()
            .is_none());
        let pool = connect_read_audit_pool(&config(&url, 3))
            .await
            .unwrap()
            .expect("a PostgreSQL URL with connections > 0 gets a pool");
        assert_eq!(
            pool.sea_orm_connection()
                .get_postgres_connection_pool()
                .options()
                .get_max_connections(),
            3
        );
        assert!(pool.recovery().is_some(), "the main pool's recovery hook");
    }
}

#[cfg(test)]
mod retention_sweep_parent_edge_tests {
    use super::*;
    use tinycloud_core::{
        hash::hash,
        migrations::Migrator,
        models::{actor, delegation, invocation},
        relationships::parent_delegations,
        sea_orm::{ActiveModelTrait, ActiveValue::Set, Database, EntityTrait, PaginatorTrait},
        sea_orm_migration::MigratorTrait,
    };

    #[test]
    fn retention_config_defaults_disable_parent_edge_prune() {
        let cfg = config::RetentionConfig::default();
        assert!(!cfg.prune_invocation_parent_edges);
        assert_eq!(cfg.max_batches_per_sweep, 10);
        assert_eq!(cfg.read_audit_days, None);
        assert_eq!(cfg.delegation_expired_days, None);
    }

    #[tokio::test]
    async fn run_retention_sweep_respects_read_audit_and_delegation_expired_days() {
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();

        let actor_id = "did:key:sweep-audit-del-test".to_string();
        actor::ActiveModel {
            id: Set(actor_id.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let now = time::OffsetDateTime::now_utc();
        let old = now - time::Duration::days(45);
        let del_id = hash(b"sweep-old-expired-del");
        delegation::ActiveModel {
            id: Set(del_id),
            delegator: Set(actor_id.clone()),
            delegatee: Set(actor_id.clone()),
            expiry: Set(Some(old)),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(b"del".to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&conn)
        .await
        .unwrap();

        let inv_id = hash(b"sweep-old-read-inv");
        invocation::ActiveModel {
            id: Set(inv_id),
            invoker: Set(actor_id),
            issued_at: Set(old),
            facts: Set(None),
            serialization: Set(b"inv".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();

        let mut cfg = config::RetentionConfig {
            enabled: true,
            batch_rows: 10,
            max_batches_per_sweep: 2,
            ..Default::default()
        };
        assert!(
            run_retention_sweep(
                &conn,
                &cfg,
                tinycloud_core::db::ReadInvocationPruneScope::Unreferenced
            )
            .await
        );
        assert!(invocation::Entity::find_by_id(inv_id)
            .one(&conn)
            .await
            .unwrap()
            .is_some());
        assert!(delegation::Entity::find_by_id(del_id)
            .one(&conn)
            .await
            .unwrap()
            .is_some());

        cfg.read_audit_days = Some(30);
        cfg.delegation_expired_days = Some(30);
        assert!(
            run_retention_sweep(
                &conn,
                &cfg,
                tinycloud_core::db::ReadInvocationPruneScope::Unreferenced
            )
            .await
        );
        assert!(invocation::Entity::find_by_id(inv_id)
            .one(&conn)
            .await
            .unwrap()
            .is_none());
        assert!(delegation::Entity::find_by_id(del_id)
            .one(&conn)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn run_retention_sweep_respects_prune_invocation_parent_edges_and_max_batches() {
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();

        let actor_id = "did:key:sweep-parent-test".to_string();
        actor::ActiveModel {
            id: Set(actor_id.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let root_del = hash(b"sweep-root-del");
        delegation::ActiveModel {
            id: Set(root_del),
            delegator: Set(actor_id.clone()),
            delegatee: Set(actor_id.clone()),
            expiry: Set(None),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(b"del".to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&conn)
        .await
        .unwrap();

        for i in 0..3u8 {
            let inv_id = hash(&[b"sweep-inv-".as_slice(), &[i]].concat());
            invocation::ActiveModel {
                id: Set(inv_id),
                invoker: Set(actor_id.clone()),
                issued_at: Set(time::OffsetDateTime::now_utc()),
                facts: Set(None),
                serialization: Set(vec![i]),
                serialization_format: Set(0),
            }
            .insert(&conn)
            .await
            .unwrap();
            parent_delegations::ActiveModel {
                child: Set(inv_id),
                parent: Set(root_del),
            }
            .insert(&conn)
            .await
            .unwrap();
        }

        let mut cfg = config::RetentionConfig {
            enabled: true,
            batch_rows: 2,
            max_batches_per_sweep: 1,
            ..Default::default()
        };
        assert!(
            run_retention_sweep(
                &conn,
                &cfg,
                tinycloud_core::db::ReadInvocationPruneScope::Unreferenced
            )
            .await
        );
        assert_eq!(
            parent_delegations::Entity::find()
                .count(&conn)
                .await
                .unwrap(),
            3,
            "default prune_invocation_parent_edges=false leaves edges untouched"
        );

        cfg.prune_invocation_parent_edges = true;
        assert!(
            run_retention_sweep(
                &conn,
                &cfg,
                tinycloud_core::db::ReadInvocationPruneScope::Unreferenced
            )
            .await
        );
        assert_eq!(
            parent_delegations::Entity::find()
                .count(&conn)
                .await
                .unwrap(),
            1,
            "1 batch of 2 prunes 2 of 3 invocation edges"
        );

        assert!(
            run_retention_sweep(
                &conn,
                &cfg,
                tinycloud_core::db::ReadInvocationPruneScope::Unreferenced
            )
            .await
        );
        assert_eq!(
            parent_delegations::Entity::find()
                .count(&conn)
                .await
                .unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod retention_read_audit_days_tests;

#[cfg(test)]
mod retention_archive_sweep_tests {
    use super::*;
    use crate::storage::purge_ledger::DataStoreLocation;
    use crate::storage::read_audit_archive::{
        FsReadAuditArchiveStore, ReadAuditArchiveStoreConfig, S3ReadAuditArchiveConfig,
    };
    use tinycloud_core::{
        hash::hash,
        migrations::Migrator,
        models::{actor, invocation, read_audit_event},
        sea_orm::{ActiveModelTrait, ActiveValue::Set, Database, EntityTrait, PaginatorTrait},
        sea_orm_migration::MigratorTrait,
        types::SpaceIdWrap,
    };

    #[test]
    fn read_audit_archive_defaults_are_completely_disabled() {
        let cfg = config::RetentionConfig::default();
        let archive = &cfg.read_audit_archive;
        assert!(!cfg.enabled);
        assert!(!archive.enabled);
        assert_eq!(
            archive.storage_mode,
            tinycloud_core::ReadAuditStorageMode::LegacyInvocation
        );
        assert_eq!(archive.retention_days, None);
        assert!(!archive.archive_legacy_invocations);
        assert!(!archive.drop_after_verify);
        assert_eq!(archive.partition_lookahead_weeks, 4);
        assert_eq!(archive.max_partitions_per_sweep, 2);
        assert_eq!(archive.max_part_rows, 25_000);
        assert_eq!(archive.max_part_uncompressed_bytes, 32 * 1024 * 1024);
        assert_eq!(archive.prefix, "read-audit/v1/");
        assert!(archive.store.is_none());
    }

    #[test]
    fn read_audit_archive_validation_rejects_contradictory_and_incomplete_configs() {
        let blocks = std::path::PathBuf::from("/srv/tinycloud/blocks");
        let data = DataStoreLocation::Local(&blocks);
        let valid_store = ReadAuditArchiveStoreConfig::Local {
            path: "/srv/tinycloud/read-audit-archive".into(),
        };

        let default_cfg = config::RetentionConfig::default();
        assert!(default_cfg.validate_read_audit_archive(&data).is_ok());

        // Enabled without store.
        let mut missing_store = config::RetentionConfig::default();
        missing_store.read_audit_archive.enabled = true;
        missing_store.read_audit_archive.retention_days = Some(30);
        assert!(missing_store.validate_read_audit_archive(&data).is_err());

        // Enabled without retention_days or with retention_days < 7 is rejected.
        let mut missing_days = config::RetentionConfig::default();
        missing_days.read_audit_archive.enabled = true;
        missing_days.read_audit_archive.store = Some(valid_store.clone());
        assert!(missing_days.validate_read_audit_archive(&data).is_err());
        for bad_days in [0, 1, 6] {
            missing_days.read_audit_archive.retention_days = Some(bad_days);
            assert!(
                missing_days.validate_read_audit_archive(&data).is_err(),
                "retention_days={bad_days} must be rejected (< 7)"
            );
        }
        missing_days.read_audit_archive.retention_days = Some(7);
        assert!(missing_days.validate_read_audit_archive(&data).is_ok());

        // Zero part caps rejected.
        let mut zero_part_rows = missing_days.clone();
        zero_part_rows.read_audit_archive.max_part_rows = 0;
        assert!(zero_part_rows.validate_read_audit_archive(&data).is_err());
        let mut zero_part_bytes = missing_days.clone();
        zero_part_bytes
            .read_audit_archive
            .max_part_uncompressed_bytes = 0;
        assert!(zero_part_bytes.validate_read_audit_archive(&data).is_err());

        // drop_after_verify / archive_legacy_invocations without enabled.
        let mut drop_without_enable = config::RetentionConfig::default();
        drop_without_enable.read_audit_archive.drop_after_verify = true;
        assert!(drop_without_enable
            .validate_read_audit_archive(&data)
            .is_err());

        let mut legacy_without_enable = config::RetentionConfig::default();
        legacy_without_enable
            .read_audit_archive
            .archive_legacy_invocations = true;
        assert!(legacy_without_enable
            .validate_read_audit_archive(&data)
            .is_err());

        // archive_legacy_invocations combines with read_audit_days: the prune
        // then deletes only archived rows (retention_read_audit_days_tests).
        let mut combined = config::RetentionConfig {
            read_audit_days: Some(30),
            ..Default::default()
        };
        combined.read_audit_archive.enabled = true;
        combined.read_audit_archive.retention_days = Some(30);
        combined.read_audit_archive.archive_legacy_invocations = true;
        combined.read_audit_archive.store = Some(valid_store.clone());
        assert!(combined.validate_read_audit_archive(&data).is_ok());

        // Invalid prefix / lookahead / max_partitions.
        let mut bad_prefix = config::RetentionConfig::default();
        bad_prefix.read_audit_archive.prefix = "/bad/../prefix".into();
        assert!(bad_prefix.validate_read_audit_archive(&data).is_err());

        let mut bad_lookahead = config::RetentionConfig::default();
        bad_lookahead.read_audit_archive.partition_lookahead_weeks = 0;
        assert!(bad_lookahead.validate_read_audit_archive(&data).is_err());

        let mut bad_max_parts = config::RetentionConfig::default();
        bad_max_parts.read_audit_archive.max_partitions_per_sweep = 99;
        assert!(bad_max_parts.validate_read_audit_archive(&data).is_err());

        // S3 store same bucket as block storage is rejected.
        let s3_data = DataStoreLocation::S3 {
            bucket: "shared-bucket",
            endpoint: None,
        };
        let mut same_bucket = config::RetentionConfig::default();
        same_bucket.read_audit_archive.enabled = true;
        same_bucket.read_audit_archive.retention_days = Some(30);
        same_bucket.read_audit_archive.store =
            Some(ReadAuditArchiveStoreConfig::S3(S3ReadAuditArchiveConfig {
                bucket: "shared-bucket".into(),
                endpoint: None,
                region: None,
                access_key_id: None,
                secret_access_key: None,
            }));
        assert!(same_bucket.validate_read_audit_archive(&s3_data).is_err());
    }

    #[tokio::test]
    async fn run_retention_sweep_with_archive_honors_dry_run_and_verified_drop() {
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();

        let actor_id = "did:key:sweep-archive-test".to_string();
        actor::ActiveModel {
            id: Set(actor_id.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let now = time::OffsetDateTime::now_utc();
        let old = now - time::Duration::days(45);
        let recent = now - time::Duration::days(10);

        let old_event_id = hash(b"sweep-old-event");
        read_audit_event::ActiveModel {
            issued_at: Set(old),
            id: Set(old_event_id),
            invoker: Set(actor_id.clone()),
            space: Set(None),
            abilities: Set(serde_json::json!([])),
            serialization: Set(b"old-event".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();

        let recent_event_id = hash(b"sweep-recent-event");
        read_audit_event::ActiveModel {
            issued_at: Set(recent),
            id: Set(recent_event_id),
            invoker: Set(actor_id.clone()),
            space: Set(None),
            abilities: Set(serde_json::json!([])),
            serialization: Set(b"recent-event".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();

        let old_inv_id = hash(b"sweep-old-legacy-inv");
        invocation::ActiveModel {
            id: Set(old_inv_id),
            invoker: Set(actor_id),
            issued_at: Set(old),
            facts: Set(None),
            serialization: Set(b"old-inv".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();
        let _ = SpaceIdWrap;

        let dir = tempfile::tempdir().unwrap();
        let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
        let key_provider = tinycloud_core::at_rest::FixedKeyProvider::new([0x51u8; 32]);

        // Default-off archive config leaves everything untouched.
        let mut cfg = config::RetentionConfig {
            enabled: true,
            batch_rows: 100,
            max_batches_per_sweep: 5,
            ..Default::default()
        };
        assert!(
            run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&key_provider), None)
                .await
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            2
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 1);

        // Stage 2: archive-only leaves rows in DB while writing verified archives.
        cfg.read_audit_archive.enabled = true;
        cfg.read_audit_archive.storage_mode = tinycloud_core::ReadAuditStorageMode::Partitioned;
        cfg.read_audit_archive.retention_days = Some(30);
        cfg.read_audit_archive.archive_legacy_invocations = true;
        cfg.read_audit_archive.drop_after_verify = false;
        assert!(
            run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&key_provider), None)
                .await
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            2
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 1);
        assert_eq!(
            tinycloud_core::db::archive_manifest_status_counts(&conn)
                .await
                .unwrap()
                .get("verified"),
            Some(&2)
        );

        // Stage 3: verified drop removes ONLY old rows and preserves recent 10d read.
        cfg.read_audit_archive.drop_after_verify = true;
        assert!(
            run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&key_provider), None)
                .await
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            1
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 0);
        assert_eq!(
            tinycloud_core::db::archive_manifest_status_counts(&conn)
                .await
                .unwrap()
                .get("dropped"),
            Some(&2)
        );
    }

    /// A node whose keyring booted locked starts with the archive paused:
    /// no bundle is written and no row is dropped while the keys are locked,
    /// and the first sweep after unlock archives and drops as configured.
    #[tokio::test]
    async fn run_retention_sweep_with_archive_pauses_while_keys_are_locked() {
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let actor_id = "did:key:sweep-archive-locked".to_string();
        actor::ActiveModel {
            id: Set(actor_id.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();
        let old = time::OffsetDateTime::now_utc() - time::Duration::days(45);
        read_audit_event::ActiveModel {
            issued_at: Set(old),
            id: Set(hash(b"locked-old-event")),
            invoker: Set(actor_id.clone()),
            space: Set(None),
            abilities: Set(serde_json::json!([])),
            serialization: Set(b"old-event".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();
        invocation::ActiveModel {
            id: Set(hash(b"locked-old-legacy-inv")),
            invoker: Set(actor_id),
            issued_at: Set(old),
            facts: Set(None),
            serialization: Set(b"old-inv".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
        let mut cfg = config::RetentionConfig {
            enabled: true,
            batch_rows: 100,
            max_batches_per_sweep: 5,
            ..Default::default()
        };
        cfg.read_audit_archive.enabled = true;
        cfg.read_audit_archive.storage_mode = tinycloud_core::ReadAuditStorageMode::Partitioned;
        cfg.read_audit_archive.retention_days = Some(30);
        cfg.read_audit_archive.archive_legacy_invocations = true;
        cfg.read_audit_archive.drop_after_verify = true;

        let locked = tinycloud_core::at_rest::FixedKeyProvider::new([0x52u8; 32]).locked();
        assert!(
            !run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&locked), None).await,
            "a paused archive counts as a failed pass"
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            1
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 1);
        assert!(tinycloud_core::db::archive_manifest_status_counts(&conn)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        let unlocked = tinycloud_core::at_rest::FixedKeyProvider::new([0x52u8; 32]);
        assert!(
            run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&unlocked), None)
                .await
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            0
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 0);
        assert_eq!(
            tinycloud_core::db::archive_manifest_status_counts(&conn)
                .await
                .unwrap()
                .get("dropped"),
            Some(&2)
        );
    }

    #[tokio::test]
    async fn run_retention_sweep_with_archive_aligns_legacy_archive_and_event_order_history_prune()
    {
        use tinycloud_core::{
            models::{delegation, epoch, space},
            relationships::{event_order, parent_delegations},
        };

        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();

        let actor_id = "did:key:sweep-history-align".to_string();
        actor::ActiveModel {
            id: Set(actor_id.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let space_id: tinycloud_auth::resource::SpaceId = format!(
            "tinycloud:{}:default",
            actor_id.strip_prefix("did:").unwrap()
        )
        .parse()
        .unwrap();
        let space_wrap = SpaceIdWrap(space_id);
        space::ActiveModel {
            id: Set(space_wrap.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let epoch_id = hash(b"sweep-align-epoch-0");
        epoch::ActiveModel {
            seq: Set(0),
            id: Set(epoch_id),
            space: Set(space_wrap.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let now = time::OffsetDateTime::now_utc();
        let old = now - time::Duration::days(45);
        let recent = now - time::Duration::days(10);

        let old_del = hash(b"sweep-align-old-del");
        delegation::ActiveModel {
            id: Set(old_del),
            delegator: Set(actor_id.clone()),
            delegatee: Set(actor_id.clone()),
            expiry: Set(Some(old)),
            issued_at: Set(None),
            not_before: Set(None),
            facts: Set(None),
            serialization: Set(b"old-del".to_vec()),
            serialization_format: Set(0),
            first_seen_at: Default::default(),
        }
        .insert(&conn)
        .await
        .unwrap();
        event_order::ActiveModel {
            seq: Set(1),
            epoch: Set(epoch_id),
            epoch_seq: Set(1),
            event: Set(old_del),
            space: Set(space_wrap.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let ordered_inv = hash(b"sweep-align-ordered-inv");
        invocation::ActiveModel {
            id: Set(ordered_inv),
            invoker: Set(actor_id.clone()),
            issued_at: Set(old),
            facts: Set(None),
            serialization: Set(b"ordered-inv".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();
        event_order::ActiveModel {
            seq: Set(2),
            epoch: Set(epoch_id),
            epoch_seq: Set(2),
            event: Set(ordered_inv),
            space: Set(space_wrap.clone()),
        }
        .insert(&conn)
        .await
        .unwrap();

        let legacy_read = hash(b"sweep-align-legacy-read");
        invocation::ActiveModel {
            id: Set(legacy_read),
            invoker: Set(actor_id.clone()),
            issued_at: Set(old),
            facts: Set(None),
            serialization: Set(b"legacy-read".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();
        parent_delegations::ActiveModel {
            child: Set(legacy_read),
            parent: Set(old_del),
        }
        .insert(&conn)
        .await
        .unwrap();

        read_audit_event::ActiveModel {
            issued_at: Set(old),
            id: Set(hash(b"sweep-align-old-event")),
            invoker: Set(actor_id.clone()),
            space: Set(None),
            abilities: Set(serde_json::json!([])),
            serialization: Set(b"old-event".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();
        read_audit_event::ActiveModel {
            issued_at: Set(recent),
            id: Set(hash(b"sweep-align-recent-event")),
            invoker: Set(actor_id),
            space: Set(None),
            abilities: Set(serde_json::json!([])),
            serialization: Set(b"recent-event".to_vec()),
            serialization_format: Set(0),
        }
        .insert(&conn)
        .await
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
        let key_provider = tinycloud_core::at_rest::FixedKeyProvider::new([0x61u8; 32]);

        // Stage 0: all retention and archive flags default OFF.
        let default_cfg = config::RetentionConfig::default();
        assert!(
            run_retention_sweep_with_archive(
                &conn,
                &default_cfg,
                Some(&store),
                Some(&key_provider),
                None,
            )
            .await
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            2
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 2);
        assert_eq!(delegation::Entity::find().count(&conn).await.unwrap(), 1);
        assert_eq!(event_order::Entity::find().count(&conn).await.unwrap(), 2);
        assert_eq!(
            parent_delegations::Entity::find()
                .count(&conn)
                .await
                .unwrap(),
            1
        );

        // Stage 2: archive-only keeps legacy_read + parent_delegation intact, holding old_del + its event_order entry.
        let mut cfg = config::RetentionConfig {
            enabled: true,
            batch_rows: 100,
            max_batches_per_sweep: 5,
            delegation_expired_days: Some(30),
            ..Default::default()
        };
        cfg.read_audit_archive.enabled = true;
        cfg.read_audit_archive.storage_mode = tinycloud_core::ReadAuditStorageMode::Partitioned;
        cfg.read_audit_archive.retention_days = Some(30);
        cfg.read_audit_archive.archive_legacy_invocations = true;
        cfg.read_audit_archive.drop_after_verify = false;
        assert!(
            run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&key_provider), None)
                .await
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            2
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 2);
        assert_eq!(delegation::Entity::find().count(&conn).await.unwrap(), 1);
        assert_eq!(event_order::Entity::find().count(&conn).await.unwrap(), 2);
        assert_eq!(
            parent_delegations::Entity::find()
                .count(&conn)
                .await
                .unwrap(),
            1
        );

        // Stage 3: verified drop removes old_event, legacy_read, and parent_delegation first, unblocking old_del + its non-head event_order in the same sweep.
        cfg.read_audit_archive.drop_after_verify = true;
        assert!(
            run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&key_provider), None)
                .await
        );
        assert_eq!(
            read_audit_event::Entity::find().count(&conn).await.unwrap(),
            1
        );
        assert_eq!(invocation::Entity::find().count(&conn).await.unwrap(), 1);
        assert!(invocation::Entity::find_by_id(ordered_inv)
            .one(&conn)
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            parent_delegations::Entity::find()
                .count(&conn)
                .await
                .unwrap(),
            0
        );
        assert_eq!(delegation::Entity::find().count(&conn).await.unwrap(), 0);
        assert_eq!(event_order::Entity::find().count(&conn).await.unwrap(), 1);
        assert_eq!(epoch::Entity::find().count(&conn).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn archive_requires_unlocked_at_rest_and_rejects_off_or_locked_boot() {
        let valid_store = ReadAuditArchiveStoreConfig::Local {
            path: "/srv/tinycloud/read-audit-archive".into(),
        };
        let mut cfg = config::Config::default();
        cfg.retention.enabled = true;
        cfg.retention.read_audit_archive.enabled = true;
        cfg.retention.read_audit_archive.retention_days = Some(30);
        cfg.retention.read_audit_archive.store = Some(valid_store);

        // Fail closed in config validation when at_rest is off (no plaintext mode).
        cfg.at_rest.mode = tinycloud_core::at_rest::AtRestMode::Off;
        let cfg_err = cfg.validate_retention_read_audit_archive().unwrap_err();
        assert!(cfg_err.contains("at_rest"), "{cfg_err}");

        // Fail closed at boot when at_rest_runtime has no provider yet.
        cfg.at_rest.mode = tinycloud_core::at_rest::AtRestMode::Encrypt;
        cfg.at_rest.escrow_none = true;
        let uninitialized = at_rest::AtRestRuntime::new(&cfg.at_rest);
        assert!(validate_read_audit_archive_boot(&cfg, &uninitialized).is_err());

        let tmp = tempfile::tempdir().unwrap();
        cfg.storage.datadir = tmp.path().to_path_buf();

        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let seed_conn = tinycloud_core::RecoveringConnection::new(db.clone());
        let root_env = at_rest::RootEnv::new(None, None);

        // Boot 1 with node_root = [0x11; 32] succeeds and provisions unlocked ARK.
        let unlocked_runtime = at_rest::AtRestRuntime::new(&cfg.at_rest);
        unlocked_runtime.declare_seal_path(at_rest::SealPath::Blocks);
        unlocked_runtime.declare_seal_path(at_rest::SealPath::SqlArtifacts);
        at_rest::setup(
            &unlocked_runtime,
            &cfg.at_rest,
            &cfg.storage,
            &[0x11u8; 32],
            &root_env,
            seed_conn.clone(),
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert!(validate_read_audit_archive_boot(&cfg, &unlocked_runtime)
            .unwrap()
            .is_some());

        // Boot 2 against same DB with wrong node_root = [0x22; 32] leaves the
        // keyring Locked, as on an escrow node waiting for recovery. The node
        // still boots: the archive gets the locked keyring (never plaintext)
        // and pauses until the keys unlock.
        let locked_runtime = at_rest::AtRestRuntime::new(&cfg.at_rest);
        locked_runtime.declare_seal_path(at_rest::SealPath::Blocks);
        locked_runtime.declare_seal_path(at_rest::SealPath::SqlArtifacts);
        at_rest::setup(
            &locked_runtime,
            &cfg.at_rest,
            &cfg.storage,
            &[0x22u8; 32],
            &root_env,
            seed_conn,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let paused = validate_read_audit_archive_boot(&cfg, &locked_runtime)
            .unwrap()
            .expect("archive keeps the locked keyring");
        assert!(paused.object_name_key().is_err());
    }

    #[tokio::test]
    async fn archive_allows_at_rest_mode_off_with_env_root_and_chunked_sql_artifacts() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = config::Config::default();
        cfg.storage.datadir = tmp.path().join("data");
        cfg.storage.resolve();
        cfg.retention.enabled = true;
        cfg.retention.read_audit_archive.enabled = true;
        cfg.retention.read_audit_archive.retention_days = Some(30);
        cfg.retention.read_audit_archive.store = Some(ReadAuditArchiveStoreConfig::Local {
            path: tmp.path().join("read-audit-archive"),
        });
        cfg.storage.sql.chunked_artifacts = true;
        cfg.storage.sql.chunked_artifact_max_bytes =
            rocket::data::ByteUnit::Byte(320 * 1024 * 1024);
        cfg.storage.sql.chunked_account_max_bytes =
            rocket::data::ByteUnit::Byte(4 * 1024 * 1024 * 1024);
        cfg.at_rest.mode = tinycloud_core::at_rest::AtRestMode::Off;
        cfg.at_rest.root_source = config::AtRestRootSource::Env;

        cfg.validate_retention_read_audit_archive().unwrap();

        let env_key_bytes: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        let env_key_b64 = base64::encode(env_key_bytes);
        let root_env = at_rest::RootEnv::new(Some(zeroize::Zeroizing::new(env_key_b64)), None);
        at_rest::check_config(
            &cfg.at_rest,
            None,
            at_rest::STORAGE_SEALS_EVERY_WRITE,
            at_rest::TeeState {
                indicated: None,
                present: false,
            },
        )
        .unwrap();

        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let seed_conn = tinycloud_core::RecoveringConnection::new(db.clone());

        let runtime = at_rest::AtRestRuntime::new(&cfg.at_rest);
        runtime.declare_seal_path(at_rest::SealPath::Blocks);
        runtime.declare_seal_path(at_rest::SealPath::SqlArtifacts);
        at_rest::setup(
            &runtime,
            &cfg.at_rest,
            &cfg.storage,
            &[0x11u8; 32],
            &root_env,
            seed_conn,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();

        assert!(validate_read_audit_archive_boot(&cfg, &runtime)
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn sweeper_emits_bounded_retention_archive_failed_event_and_skips_expired_lookback_partitions(
    ) {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct JsonCapture(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for JsonCapture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for JsonCapture {
            type Writer = JsonCapture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let mut opts = tinycloud_core::sea_orm::ConnectOptions::new("sqlite::memory:".to_string());
        opts.max_connections(1).sqlx_logging(false);
        let conn = Database::connect(opts).await.unwrap();
        Migrator::up(&conn, None).await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let store = FsReadAuditArchiveStore::new(dir.path().to_path_buf()).unwrap();
        let mut cfg = config::RetentionConfig {
            enabled: true,
            ..Default::default()
        };
        cfg.read_audit_archive.enabled = true;
        cfg.read_audit_archive.retention_days = Some(7);

        let captured = JsonCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(captured.clone())
            .with_max_level(::tracing::Level::WARN)
            .finish();
        let _second = ::tracing::Dispatch::new(::tracing::subscriber::NoSubscriber::default());
        let _guard = ::tracing::subscriber::set_default(subscriber);
        ::tracing::callsite::rebuild_interest_cache();

        // Missing provider triggers archive_config event.
        assert!(!run_retention_sweep_with_archive(&conn, &cfg, Some(&store), None, None).await);
        // Locked provider triggers archive_crypto event.
        let locked = tinycloud_core::at_rest::FixedKeyProvider::new([1u8; 32]).locked();
        assert!(
            !run_retention_sweep_with_archive(&conn, &cfg, Some(&store), Some(&locked), None).await
        );
        drop(_guard);

        let raw = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = raw
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|ev: &serde_json::Value| ev["target"] == RETENTION_ARCHIVE_LOG_TARGET)
            .collect();
        assert!(
            events.iter().any(|ev| {
                ev["level"] == "WARN"
                    && ev["fields"]["event"] == RETENTION_ARCHIVE_FAILED_EVENT
                    && ev["fields"]["error_class"] == "archive_config"
            }),
            "expected archive_config event in {raw}"
        );
        assert!(
            events.iter().any(|ev| {
                ev["level"] == "WARN"
                    && ev["fields"]["event"] == RETENTION_ARCHIVE_FAILED_EVENT
                    && ev["fields"]["error_class"] == "archive_crypto"
            }),
            "expected archive_crypto event in {raw}"
        );
    }

    #[test]
    fn archive_cutoff_snaps_utc_midnight_and_identifies_expired_past_week_partition() {
        let now = time::OffsetDateTime::parse(
            "2026-12-16T15:23:45Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let cutoff = archive_cutoff_utc(now, 7);
        assert_eq!(
            cutoff,
            time::OffsetDateTime::parse(
                "2026-12-09T00:00:00Z",
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap()
        );
        // Same UTC day later tick yields the exact same cutoff.
        assert_eq!(
            archive_cutoff_utc(now + time::Duration::hours(5), 7),
            cutoff
        );

        let windows = tinycloud_core::read_audit_partition::iso_week_windows_around(now, 2, 2);
        // Past week 2 back (w2026w49) ends 2026-12-07T00:00:00Z <= 2026-12-09T00:00:00Z and must be skipped,
        // while w2026w50 ends 2026-12-14T00:00:00Z > cutoff and stays active.
        assert_eq!(windows[0].name, "read_audit_event_w2026w49");
        assert!(windows[0].end <= cutoff);
        assert_eq!(windows[1].name, "read_audit_event_w2026w50");
        assert!(windows[1].end > cutoff);
    }

    #[test]
    fn retention_archive_failed_event_carries_the_message_field_the_shipper_matches() {
        use std::collections::BTreeSet;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct JsonCapture(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for JsonCapture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for JsonCapture {
            type Writer = JsonCapture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let captured = JsonCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(captured.clone())
            .with_max_level(::tracing::Level::WARN)
            .finish();
        let guard = ::tracing::subscriber::set_default(subscriber);
        ::tracing::callsite::rebuild_interest_cache();
        emit_retention_archive_failed("archive_store");
        drop(guard);

        let raw = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = raw
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|ev: &serde_json::Value| ev["target"] == RETENTION_ARCHIVE_LOG_TARGET)
            .collect();
        assert_eq!(events.len(), 1, "expected one archive event in {raw}");
        let event = &events[0];
        assert_eq!(event["level"], "WARN");
        let fields = event["fields"].as_object().unwrap();
        assert_eq!(fields["message"], RETENTION_ARCHIVE_FAILED_MESSAGE);
        assert_eq!(fields["event"], RETENTION_ARCHIVE_FAILED_EVENT);
        assert_eq!(fields["error_class"], "archive_store");

        // sanitize.vrl keeps the event only when `fields` holds exactly these keys.
        let keys: BTreeSet<&str> = fields.keys().map(String::as_str).collect();
        assert_eq!(keys, BTreeSet::from(["error_class", "event", "message"]));
        let vrl = include_str!("../../log-shipper/sanitize.vrl");
        let vrl_match = vrl
            .lines()
            .find(|line| line.contains("msg == __RETENTION_ARCHIVE_FAILED_MESSAGE__"))
            .expect("sanitize.vrl matches the archive-failed message");
        assert!(vrl_match.contains(&format!("length(f) == {}", keys.len())));
        assert!(vrl_match.contains("ra_event == __RETENTION_ARCHIVE_FAILED_EVENT__"));
        assert!(vrl.contains("ra_event = string(f.event)"));
        assert!(vrl.contains("ra_class = string(f.error_class)"));

        // diagnostics.json maps the same message to the event code.
        let diagnostics: serde_json::Value =
            serde_json::from_str(include_str!("../../log-shipper/diagnostics.json")).unwrap();
        assert_eq!(
            diagnostics["exact"][RETENTION_ARCHIVE_FAILED_MESSAGE],
            RETENTION_ARCHIVE_FAILED_EVENT
        );
    }
}

#[cfg(test)]
mod validate_sql_store_encryption_tests {
    use super::*;
    use tinycloud_core::migrations::Migrator;
    use tinycloud_core::sea_orm::Database;
    use tinycloud_core::sea_orm_migration::MigratorTrait;

    fn declared_runtime(cfg: &config::AtRestConfig) -> std::sync::Arc<at_rest::AtRestRuntime> {
        let runtime = at_rest::AtRestRuntime::new(cfg);
        runtime.declare_seal_path(at_rest::SealPath::Blocks);
        runtime.declare_seal_path(at_rest::SealPath::SqlArtifacts);
        runtime
    }

    #[tokio::test]
    async fn sql_store_encryption_validation_requires_at_rest_unless_allow_plaintext() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = config::Config::default();
        cfg.storage.datadir = tmp.path().join("data");
        cfg.storage.resolve();
        cfg.sql_store.enabled = true;
        cfg.sql_store.allow_plaintext = false;
        cfg.at_rest.mode = tinycloud_core::at_rest::AtRestMode::Off;

        let err = cfg.validate_sql_store_encryption().unwrap_err();
        assert!(err.contains("at_rest"), "{err}");

        let uninit = at_rest::AtRestRuntime::new(&cfg.at_rest);
        assert!(validate_sql_store_boot(&cfg, &uninit).is_err());

        // Opt-in plaintext escape hatch warns and proceeds when `at_rest` is absent.
        cfg.sql_store.allow_plaintext = true;
        assert!(cfg.validate_sql_store_encryption().is_ok());
        assert!(validate_sql_store_boot(&cfg, &uninit).unwrap().is_none());

        // With `allow_plaintext = false`, `mode = "off" + root_source = "env" + chunked_artifacts = true`
        // satisfies config validation and unlocks the DataKeyProvider for TCE1 SQL store uploads.
        cfg.sql_store.allow_plaintext = false;
        cfg.storage.sql.chunked_artifacts = true;
        cfg.at_rest.mode = tinycloud_core::at_rest::AtRestMode::Off;
        cfg.at_rest.root_source = config::AtRestRootSource::Env;
        cfg.validate_sql_store_encryption().unwrap();

        let env_key_bytes: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        let root_env = at_rest::RootEnv::new(
            Some(zeroize::Zeroizing::new(base64::encode(env_key_bytes))),
            None,
        );
        at_rest::check_config(
            &cfg.at_rest,
            None,
            at_rest::STORAGE_SEALS_EVERY_WRITE,
            at_rest::TeeState {
                indicated: None,
                present: false,
            },
        )
        .unwrap();

        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        let seed_conn = tinycloud_core::RecoveringConnection::new(db);
        let runtime = declared_runtime(&cfg.at_rest);
        at_rest::setup(
            &runtime,
            &cfg.at_rest,
            &cfg.storage,
            &[0x13u8; 32],
            &root_env,
            seed_conn.clone(),
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert!(validate_sql_store_boot(&cfg, &runtime).unwrap().is_some());

        // Locked keyring: `at_rest` is enabled but the keys cannot be opened.
        cfg.at_rest.mode = tinycloud_core::at_rest::AtRestMode::Encrypt;
        cfg.at_rest.root_source = config::AtRestRootSource::Escrow;
        cfg.at_rest.escrow_none = true;
        cfg.storage.sql.chunked_artifacts = false;
        let locked_runtime = declared_runtime(&cfg.at_rest);
        let root_empty = at_rest::RootEnv::new(None, None);
        at_rest::setup(
            &locked_runtime,
            &cfg.at_rest,
            &cfg.storage,
            &[0x13u8; 32],
            &root_empty,
            seed_conn.clone(),
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let wrong_node = declared_runtime(&cfg.at_rest);
        at_rest::setup(
            &wrong_node,
            &cfg.at_rest,
            &cfg.storage,
            &[0x24u8; 32],
            &root_empty,
            seed_conn,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        // A locked keyring (escrow recovery pending) no longer stops the
        // node: the SQL store gets the locked keyring and its uploads and
        // cutovers pause until recovery unlocks it.
        let paused = validate_sql_store_boot(&cfg, &wrong_node)
            .unwrap()
            .expect("sql_store keeps the locked keyring");
        assert!(paused.object_name_key().is_err());

        // `allow_plaintext = true` must never downgrade a configured, locked
        // `at_rest` node to plaintext uploads.
        cfg.sql_store.allow_plaintext = true;
        assert!(validate_sql_store_boot(&cfg, &wrong_node)
            .unwrap()
            .is_some_and(|provider| provider.object_name_key().is_err()));
    }
}

pub mod space_lifecycle;
pub mod space_purge_executor;
pub mod space_purge_owner_erasure;

#[cfg(test)]
mod retention_timer_tests {
    use super::{retention_interval, RETENTION_SWEEP_PERIOD};
    use std::time::Duration;
    use tokio::time::{Instant, MissedTickBehavior};

    #[tokio::test(start_paused = true)]
    async fn retention_interval_delays_missed_ticks() {
        let interval = retention_interval(RETENTION_SWEEP_PERIOD);
        assert_eq!(interval.missed_tick_behavior(), MissedTickBehavior::Delay);
        assert_eq!(interval.period(), Duration::from_secs(300));
    }

    #[tokio::test(start_paused = true)]
    async fn retention_interval_first_tick_is_one_period_out() {
        let period = RETENTION_SWEEP_PERIOD;
        let started = Instant::now();
        let mut interval = retention_interval(period);
        interval.tick().await;
        assert_eq!(started.elapsed(), period);
    }

    /// After a sweep that outlasts several periods, the missed tick fires
    /// once and the next one is a full period later: no back-to-back burst.
    #[tokio::test(start_paused = true)]
    async fn retention_interval_waits_full_period_after_long_sweep() {
        let period = RETENTION_SWEEP_PERIOD;
        let mut interval = retention_interval(period);
        interval.tick().await;

        // A sweep spanning five periods.
        tokio::time::sleep(period * 5).await;

        let sweep_end = Instant::now();
        interval.tick().await;
        assert_eq!(
            sweep_end.elapsed(),
            Duration::ZERO,
            "the missed tick fires once"
        );
        let next = tokio::time::timeout(period - Duration::from_secs(1), interval.tick()).await;
        assert!(next.is_err(), "no further tick before a full period");
        interval.tick().await;
        assert_eq!(sweep_end.elapsed(), period);
    }
}

#[cfg(test)]
mod retention_sweep_summary_tests {
    use super::*;
    use serde_json::Value;
    use std::sync::{Arc, Mutex};
    use tinycloud_core::{
        migrations::Migrator,
        sea_orm::{Database, DatabaseConnection},
        sea_orm_migration::MigratorTrait,
    };

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// A field list the shipper declares in log-shipper/retention-sweep.mjs,
    /// as the one-line JSON array it is written as.
    fn shipped(name: &str) -> Vec<String> {
        let prefix = format!("export const {name} = Object.freeze(");
        let line = include_str!("../../log-shipper/retention-sweep.mjs")
            .lines()
            .find_map(|line| line.strip_prefix(prefix.as_str())?.strip_suffix(");"))
            .unwrap_or_else(|| panic!("retention-sweep.mjs declares {name} on one line"));
        serde_json::from_str(line).unwrap()
    }

    /// Runs one sweep with default retention settings and returns its result
    /// and the summary lines it logged.
    async fn sweep_summaries(conn: &DatabaseConnection) -> (bool, Vec<Value>) {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(::tracing::Level::INFO)
            .with_writer(captured.clone())
            .finish();
        let guard = ::tracing::subscriber::set_default(subscriber);
        let succeeded = run_retention_sweep(
            conn,
            &config::RetentionConfig::default(),
            tinycloud_core::db::ReadInvocationPruneScope::Unreferenced,
        )
        .await;
        drop(guard);
        let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let summaries = output
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| event["target"] == RETENTION_SWEEP_LOG_TARGET)
            .collect();
        (succeeded, summaries)
    }

    /// The line carries exactly the message, the event and the fields the
    /// shipper admits: every counter an integer, every outcome from its set.
    fn assert_shipped_shape(summary: &Value) {
        let fields = summary["fields"].as_object().unwrap();
        assert_eq!(fields["message"], RETENTION_SWEEP_SUMMARY_MESSAGE);
        assert_eq!(fields["event"], RETENTION_SWEEP_SUMMARY_EVENT);
        let counters = shipped("RETENTION_SWEEP_COUNTERS");
        let outcome_fields = shipped("RETENTION_SWEEP_OUTCOME_FIELDS");
        let outcomes = shipped("RETENTION_SWEEP_OUTCOMES");
        let mut expected: Vec<String> = ["message", "event"]
            .into_iter()
            .map(String::from)
            .chain(counters.iter().cloned())
            .chain(outcome_fields.iter().cloned())
            .collect();
        expected.sort_unstable();
        let mut keys: Vec<String> = fields.keys().cloned().collect();
        keys.sort_unstable();
        assert_eq!(keys, expected);
        for counter in &counters {
            let value = fields[counter.as_str()].as_u64();
            assert!(
                value.is_some_and(|value| value <= LOG_SAFE_INTEGER_MAX),
                "{counter} is a bounded non-negative integer"
            );
        }
        for field in &outcome_fields {
            let value = fields[field.as_str()].as_str().unwrap();
            assert!(outcomes.iter().any(|outcome| outcome == value), "{field}");
        }
    }

    #[tokio::test]
    async fn a_sweep_logs_one_info_summary_with_each_step_outcome() {
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        let (succeeded, summaries) = sweep_summaries(&conn).await;
        assert!(succeeded);
        assert_eq!(summaries.len(), 1, "one summary line per sweep");
        let summary = &summaries[0];
        assert_eq!(summary["level"], "INFO");
        assert_shipped_shape(summary);
        let fields = &summary["fields"];
        for step in ["hook_delivered", "hook_dead_letter", "signed_ticket"] {
            assert_eq!(fields[format!("{step}_outcome")], "ok", "{step}");
            assert_eq!(fields[format!("{step}_deleted")], 0, "{step}");
        }
        // Off by default: never run, reported as skipped with zero counts.
        for step in ["parent_edge", "read_invocation", "delegation"] {
            assert_eq!(fields[format!("{step}_outcome")], "skipped", "{step}");
            assert_eq!(fields[format!("{step}_ms")], 0, "{step}");
            assert_eq!(fields[format!("{step}_deleted")], 0, "{step}");
        }
        assert_eq!(fields["delegation_set_aside"], 0);
    }

    #[tokio::test]
    async fn a_sweep_with_a_failed_step_logs_the_summary_at_warn() {
        // No tables: each enabled step fails.
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        let (succeeded, summaries) = sweep_summaries(&conn).await;
        assert!(!succeeded);
        assert_eq!(summaries.len(), 1, "one summary line per sweep");
        let summary = &summaries[0];
        assert_eq!(summary["level"], "WARN");
        assert_shipped_shape(summary);
        let fields = &summary["fields"];
        for step in ["hook_delivered", "hook_dead_letter", "signed_ticket"] {
            assert_eq!(fields[format!("{step}_outcome")], "failed", "{step}");
            assert_eq!(fields[format!("{step}_deleted")], 0, "{step}");
        }
        for step in ["parent_edge", "read_invocation", "delegation"] {
            assert_eq!(fields[format!("{step}_outcome")], "skipped", "{step}");
        }
    }

    #[test]
    fn the_summary_carries_the_set_aside_count_at_both_levels() {
        for (outcome, level) in [
            (RetentionStepOutcome::Ok, "INFO"),
            (RetentionStepOutcome::Failed, "WARN"),
        ] {
            let captured = Captured::default();
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_writer(captured.clone())
                .finish();
            ::tracing::subscriber::with_default(subscriber, || {
                emit_retention_sweep_summary(&RetentionSweepSummary {
                    delegation: RetentionStepSummary {
                        outcome,
                        ..Default::default()
                    },
                    delegation_set_aside: 3,
                    ..Default::default()
                })
            });
            let summary: Value = serde_json::from_slice(&captured.0.lock().unwrap()).unwrap();
            assert_eq!(summary["level"], level);
            assert_shipped_shape(&summary);
            assert_eq!(summary["fields"]["delegation_set_aside"], 3);
        }
    }

    #[test]
    fn step_summary_clamps_counts_to_the_log_schema() {
        let started = tokio::time::Instant::now();
        let ok = RetentionStepSummary::finished(started, &Ok::<u64, ()>(u64::MAX));
        assert_eq!(ok.outcome, RetentionStepOutcome::Ok);
        assert_eq!(ok.deleted, LOG_SAFE_INTEGER_MAX);
        let failed = RetentionStepSummary::finished(started, &Err::<u64, ()>(()));
        assert_eq!(failed.outcome, RetentionStepOutcome::Failed);
        assert_eq!(failed.deleted, 0);
        assert_eq!(
            elapsed_ms(std::time::Duration::from_secs(u64::MAX)),
            LOG_SAFE_INTEGER_MAX
        );
        assert_eq!(RetentionStepSummary::default().outcome.as_str(), "skipped");
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_sweep_waits_half_a_period_unless_shut_down() {
        assert_eq!(RETENTION_START_DELAY, std::time::Duration::from_secs(150));
        assert_eq!(RETENTION_START_DELAY * 2, RETENTION_SWEEP_PERIOD);

        let started = tokio::time::Instant::now();
        let mut running = std::future::pending::<()>();
        assert!(retention_start_delay(RETENTION_START_DELAY, &mut running).await);
        assert_eq!(started.elapsed(), RETENTION_START_DELAY);

        let started = tokio::time::Instant::now();
        let mut shut_down = std::future::ready(());
        assert!(!retention_start_delay(RETENTION_START_DELAY, &mut shut_down).await);
        assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    }
}
