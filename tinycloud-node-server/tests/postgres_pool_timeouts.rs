//! TC-1054: the PostgreSQL pool bounds statements on dead and slow
//! connections, so one stuck round trip cannot wedge a SQL database's
//! operation lock.
//!
//! - TCP keepalive and `TCP_USER_TIMEOUT` are set on every pool socket
//!   (read back with `getsockopt`).
//! - `statement_timeout` applies per session, is lifted for migrations, and
//!   surfaces as a retryable `SqlError::Unavailable` (503) that releases the
//!   database's lock.
//! - Large artifacts still persist and hydrate under the default limits.
//!
//! PostgreSQL-backed tests connect only when `TINYCLOUD_TEST_POSTGRES_URL` is set
//! and either `GITHUB_ACTIONS=true` (GitHub Actions) or `TINYCLOUD_ALLOW_LOCAL_PG=1`
//! (an isolated server you started yourself). Otherwise they skip. On GitHub
//! Actions, an unset URL fails the test (TC-381).
//!
//! ```text
//! TINYCLOUD_ALLOW_LOCAL_PG=1 \
//! TINYCLOUD_TEST_POSTGRES_URL=postgres://<user>:<password>@<host>:<port>/<database> \
//!   cargo test -p tinycloud-node --test postgres_pool_timeouts
//! ```
//!
//! The `blackhole_*` tests also need `TINYCLOUD_TEST_BLACKHOLE=1` and
//! `iptables` (as root, or through passwordless `sudo -n`). They put an
//! in-test TCP proxy between the pool and PostgreSQL and drop the packets of
//! chosen proxy connections, by their exact loopback 4-tuple, so the pool
//! sees a real network black hole: no FIN, no RST, no ACK. A userspace proxy
//! that merely stops forwarding cannot do that, since its kernel still ACKs
//! data and keepalive probes. CI runs them (`.github/workflows/rust.yml`).
//! On a shared host, run the test binary inside a throwaway network
//! namespace instead, e.g. in the PostgreSQL container's:
//!
//! ```text
//! docker run -d --name tc1054-pg --cap-add NET_ADMIN -e POSTGRES_PASSWORD=postgres postgres:16
//! docker exec tc1054-pg sh -c 'apt-get update && apt-get install -y iptables'
//! cargo test -p tinycloud-node --test postgres_pool_timeouts --no-run   # note the binary path
//! docker cp target/debug/deps/postgres_pool_timeouts-<hash> tc1054-pg:/t
//! docker exec -e TINYCLOUD_TEST_BLACKHOLE=1 \
//!   -e TINYCLOUD_ALLOW_LOCAL_PG=1 \
//!   -e TINYCLOUD_TEST_POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres \
//!   tc1054-pg /t blackhole --test-threads 1 --nocapture
//! ```

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tinycloud::config::Config;
use tinycloud_auth::resolver::DID_METHODS;
use tinycloud_auth::resource::SpaceId;
use tinycloud_auth::ssi::dids::DIDBuf;
use tinycloud_auth::ssi::jwk::JWK;
use tinycloud_core::database_artifacts::{
    ArtifactExpectation, DatabaseArtifact, DatabaseArtifactError, DatabaseArtifactRepository,
    MemorySink, SeaOrmDatabaseArtifactRepository,
};
use tinycloud_core::db_pool::{
    classify_failure, is_client_commit_timeout, is_client_statement_timeout, is_connection_error,
    is_transient_error, track_writes, transient_error_class, StatementTimeoutMode,
    TransientFailure,
};
use tinycloud_core::db_retry::Replay;
use tinycloud_core::sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement,
    TransactionTrait,
};
use tinycloud_core::sql::{SqlError, SqlRequest, SqlResponse, SqlService, SqlValue};
use tinycloud_core::RecoveringConnection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn postgres_url(test: &str) -> Option<String> {
    common::postgres_test_url(test)
}

/// Held by the tests that move whole checkpoints over 8 MiB or time a
/// refusal, so they do not run at once: on a shared debug-build server one
/// test's transfer can push another's timed statement past its bound.
static LARGE_TRANSFERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The black-hole tests' URL, when `TINYCLOUD_TEST_BLACKHOLE=1` allows them.
fn blackhole_url(test: &str) -> Option<String> {
    if std::env::var("TINYCLOUD_TEST_BLACKHOLE").as_deref() != Ok("1") {
        assert!(
            std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true"),
            "{test} requires TINYCLOUD_TEST_BLACKHOLE=1 on GitHub Actions (TC-1054)"
        );
        use std::io::Write;
        // Written to the process stderr directly: libtest captures `eprintln!` output of passing tests.
        let _ = writeln!(
            std::io::stderr(),
            "skipping {test}: TINYCLOUD_TEST_BLACKHOLE is not 1"
        );
        return None;
    }
    postgres_url(test)
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "tinycloud=info,tinycloud_core::db_pool=warn,tinycloud_core::sql=warn",
        ))
        .try_init();
}

/// A throwaway schema on the test server.
struct Schema {
    admin: DatabaseConnection,
    name: String,
}

impl Schema {
    async fn new(url: &str, test: &str) -> Self {
        init_tracing();
        let admin = Database::connect(ConnectOptions::new(url.to_owned()))
            .await
            .expect("connect to the test server");
        let name = format!(
            "tc1054_{test}_{}_{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos() % 1_000_000_000_000
        );
        admin
            .execute_unprepared(&format!("CREATE SCHEMA {}", name))
            .await
            .expect("create the test schema");
        Self { admin, name }
    }

    /// `url` with this schema on the search path, pointed at `via` (a test
    /// proxy) when given.
    fn url(&self, url: &str, via: Option<SocketAddr>) -> String {
        let mut url = reqwest::Url::parse(url).expect("TINYCLOUD_TEST_POSTGRES_URL is a URL");
        if let Some(via) = via {
            url.set_host(Some(&via.ip().to_string())).unwrap();
            url.set_port(Some(via.port())).unwrap();
        }
        url.query_pairs_mut()
            .append_pair("application_name", &self.name)
            .append_pair("options", &format!("-c search_path={}", self.name));
        url.to_string()
    }

    async fn drop(self) {
        let _ = self
            .admin
            .execute_unprepared(&format!("DROP SCHEMA {} CASCADE", self.name))
            .await;
    }

    async fn exec(&self, sql: &str) {
        self.admin.execute_unprepared(sql).await.unwrap();
    }

    async fn i64(&self, sql: &str) -> i64 {
        self.admin
            .query_one(statement(sql))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index::<i64>(0)
            .unwrap()
    }

    /// The `main` artifact row's revision and checkpoint hash.
    async fn main_row(&self) -> (i64, String) {
        let row = self
            .admin
            .query_one(statement(&format!(
                "SELECT revision, checkpoint_content_hash FROM {}.database_artifact \
                 WHERE name = 'main'",
                self.name
            )))
            .await
            .unwrap()
            .unwrap();
        (
            row.try_get_by_index(0).unwrap(),
            row.try_get_by_index(1).unwrap(),
        )
    }

    /// Wait until `want` of this schema's pool sessions match `what`.
    async fn wait_for_sessions(&self, what: &str, want: i64) {
        let sql = format!(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = '{}' AND {what}",
            self.name
        );
        let started = Instant::now();
        while self.i64(&sql).await < want {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "no session with {what}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Every update of an artifact row now counts an attempt and takes
    /// `seconds` inside PostgreSQL.
    async fn slow_updates(&self, seconds: f64) {
        let name = &self.name;
        self.exec(&format!(
            "CREATE SEQUENCE {name}.attempts; \
             CREATE FUNCTION {name}.slow() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM nextval('{name}.attempts'); PERFORM pg_sleep({seconds}); \
             RETURN NEW; END $$; \
             CREATE TRIGGER slow BEFORE UPDATE ON {name}.database_artifact \
             FOR EACH ROW EXECUTE FUNCTION {name}.slow();"
        ))
        .await;
    }

    /// How many artifact updates reached the server since `slow_updates`.
    async fn update_attempts(&self) -> i64 {
        self.i64(&format!(
            "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM {}.attempts",
            self.name
        ))
        .await
    }
}

/// The production pool (`connect_database`) for `url`, with `tune` applied
/// to the default configuration.
async fn pool(url: String, tune: impl FnOnce(&mut Config)) -> RecoveringConnection {
    let mut config = Config::default();
    config.storage.database = Some(url);
    config.database.max_connections = 6;
    tune(&mut config);
    tinycloud::connect_database(&config)
        .await
        .expect("production pool connects")
}

fn upstream_addr(url: &str) -> SocketAddr {
    let url = reqwest::Url::parse(url).unwrap();
    let host = match url.host_str().unwrap_or("127.0.0.1") {
        "localhost" => "127.0.0.1",
        host => host,
    };
    format!("{host}:{}", url.port().unwrap_or(5432))
        .parse()
        .expect("the test server is addressed by IP")
}

fn statement(sql: &str) -> Statement {
    Statement::from_string(DbBackend::Postgres, sql)
}

async fn backend_pid(conn: &RecoveringConnection) -> i32 {
    conn.query_one(statement("SELECT pg_backend_pid()"))
        .await
        .unwrap()
        .unwrap()
        .try_get_by_index(0)
        .unwrap()
}

async fn show_statement_timeout<C: ConnectionTrait>(conn: &C) -> String {
    conn.query_one(statement("SHOW statement_timeout"))
        .await
        .unwrap()
        .unwrap()
        .try_get_by_index::<String>(0)
        .unwrap()
}

/// `SHOW statement_timeout` on a pool whose limit is 1 ms, where the SHOW
/// itself can be cancelled (SQLSTATE 57014) under load. Retries only that
/// error, at most `TRIES` times; any other error, or running out of tries,
/// fails the test.
async fn show_statement_timeout_retrying_cancel<C: ConnectionTrait>(conn: &C) -> String {
    const TRIES: usize = 20;
    for attempt in 1..=TRIES {
        match conn.query_one(statement("SHOW statement_timeout")).await {
            Ok(row) => {
                return row.unwrap().try_get_by_index::<String>(0).unwrap();
            }
            Err(error)
                if attempt < TRIES && transient_error_class(&error) == Some("sqlstate_57014") => {}
            Err(error) => {
                panic!("SHOW statement_timeout failed on try {attempt}/{TRIES}: {error:?}")
            }
        }
    }
    unreachable!("the last try returns or panics")
}

async fn show<C: ConnectionTrait>(conn: &C, setting: &str) -> String {
    conn.query_one(statement(&format!("SHOW {setting}")))
        .await
        .unwrap()
        .unwrap()
        .try_get_by_index::<String>(0)
        .unwrap()
}

fn test_space(name: &str) -> SpaceId {
    let jwk = JWK::generate_ed25519().unwrap();
    let did: DIDBuf = DID_METHODS.generate(&jwk, "key").unwrap();
    SpaceId::new(did, name.parse().unwrap()).unwrap()
}

fn sql_service(pool: &RecoveringConnection, cache: &tempfile::TempDir) -> SqlService {
    SqlService::new(
        cache.path().to_string_lossy().into_owned(),
        u64::MAX,
        Arc::new(SeaOrmDatabaseArtifactRepository::new(pool.clone())),
    )
}

fn insert_blob(bytes: usize) -> SqlRequest {
    SqlRequest::Execute {
        schema: Some(vec![
            "CREATE TABLE IF NOT EXISTS items (body BLOB)".to_string()
        ]),
        sql: "INSERT INTO items (body) VALUES (?)".to_string(),
        params: vec![SqlValue::Blob(vec![7u8; bytes])],
    }
}

fn count_items() -> SqlRequest {
    SqlRequest::Query {
        sql: "SELECT COUNT(*) FROM items".to_string(),
        params: Vec::new(),
        max_rows: None,
        max_bytes: None,
    }
}

async fn write(
    service: &SqlService,
    space: &SpaceId,
    db: &str,
    bytes: usize,
) -> Result<(), SqlError> {
    service
        .execute(
            space,
            db,
            insert_blob(bytes),
            None,
            "tinycloud.sql/admin".into(),
        )
        .await
        .map(|_| ())
}

async fn count(service: &SqlService, space: &SpaceId, db: &str) -> Result<i64, SqlError> {
    let result = service
        .execute(space, db, count_items(), None, "tinycloud.sql/read".into())
        .await?;
    match result.response {
        SqlResponse::Query(query) => match query.rows.as_slice() {
            [row] => match row.as_slice() {
                [SqlValue::Integer(count)] => Ok(*count),
                other => panic!("unexpected row {other:?}"),
            },
            other => panic!("unexpected rows {other:?}"),
        },
        other => panic!("expected a query response, got {other:?}"),
    }
}

/// Every pool socket carries the configured keepalive and
/// `TCP_USER_TIMEOUT`, read back from the kernel with `getsockopt`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_pool_sockets_carry_keepalive_and_user_timeout() {
    let Some(url) = postgres_url("postgres_pool_sockets_carry_keepalive_and_user_timeout") else {
        return;
    };
    let schema = Schema::new(&url, "keepalive").await;
    // Settings are registered per connect target: a proxy of its own.
    let proxy = Proxy::start(upstream_addr(&url), None).await;
    // A socket to the same target that sqlx did not open, before and after
    // the pool connects: never touched.
    let before = std::net::TcpStream::connect(proxy.addr).unwrap();
    let conn = pool(schema.url(&url, Some(proxy.addr)), |config| {
        config.database.tcp_keepalive_idle_secs = 7;
        config.database.tcp_keepalive_interval_secs = 3;
        config.database.tcp_keepalive_retries = 4;
        config.database.tcp_user_timeout_ms = 11_000;
    })
    .await;
    let pool = conn.sea_orm_connection().get_postgres_connection_pool();
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(pool.acquire().await.unwrap());
    }
    let after = std::net::TcpStream::connect(proxy.addr).unwrap();
    let foreign = [before.local_addr().unwrap(), after.local_addr().unwrap()];

    let port = proxy.addr.port();
    let mut configured = 0;
    let mut inbound = 0;
    for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        // SAFETY: borrowed for getsockopt only; the pool keeps these open.
        let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
        let socket = socket2::SockRef::from(&fd);
        let local = socket.local_addr().ok().and_then(|addr| addr.as_socket());
        let peer = socket.peer_addr().ok().and_then(|addr| addr.as_socket());
        // Inbound: the proxy's listener and the sockets it accepted.
        if local.is_some_and(|local| local.port() == port) {
            inbound += 1;
            assert!(
                !socket.keepalive().unwrap(),
                "inbound sockets are untouched"
            );
            assert_eq!(socket.tcp_user_timeout().unwrap(), None);
            continue;
        }
        if !peer.is_some_and(|peer| peer.port() == port) {
            continue;
        }
        if local.is_some_and(|local| foreign.contains(&local)) {
            assert!(
                !socket.keepalive().unwrap(),
                "only sqlx's sockets are configured"
            );
            assert_eq!(socket.tcp_user_timeout().unwrap(), None);
            continue;
        }
        configured += 1;
        assert_eq!(socket.keepalive_time().unwrap(), Duration::from_secs(7));
        assert!(socket.keepalive().unwrap(), "SO_KEEPALIVE");
        assert_eq!(socket.keepalive_interval().unwrap(), Duration::from_secs(3));
        assert_eq!(socket.keepalive_retries().unwrap(), 4);
        assert_eq!(
            socket.tcp_user_timeout().unwrap(),
            Some(Duration::from_millis(11_000))
        );
    }
    assert_eq!(
        configured,
        pool.size() as usize,
        "every connection of the pool is configured"
    );
    assert!(
        inbound > pool.size() as usize,
        "the proxy's sockets were checked"
    );
    drop(held);
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// The session `statement_timeout` bounds a statement on a live connection
/// with a transient error (57014); migrations run with none; `local` and
/// `off` behave as documented.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_statement_timeout_modes_scopes_and_migrations() {
    let Some(url) = postgres_url("postgres_statement_timeout_modes_scopes_and_migrations") else {
        return;
    };
    let schema = Schema::new(&url, "modes").await;

    // The production default.
    let default = pool(schema.url(&url, None), |_| {}).await;
    assert_eq!(show_statement_timeout(&default).await, "30s");

    let session = pool(schema.url(&url, None), |config| {
        config.database.statement_timeout_ms = 300;
    })
    .await;
    assert_eq!(show_statement_timeout(&session).await, "300ms");
    let started = Instant::now();
    let error = session
        .execute(statement("SELECT pg_sleep(2)"))
        .await
        .expect_err("a statement past the timeout is cancelled");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert!(is_transient_error(&error), "{error:?}");
    assert_eq!(transient_error_class(&error), Some("sqlstate_57014"));

    // Migrations are exempt: they apply from scratch on a pool whose every
    // other statement must finish within 1 ms.
    let strict = pool(schema.url(&url, None), |config| {
        config.database.statement_timeout_ms = 1;
    })
    .await;
    assert_eq!(show_statement_timeout_retrying_cancel(&strict).await, "1ms");
    tinycloud_core::db::migrate(&strict)
        .await
        .expect("migrations run without a statement timeout");

    let local = pool(schema.url(&url, None), |config| {
        config.database.statement_timeout_mode = StatementTimeoutMode::Local;
        config.database.statement_timeout_ms = 300;
    })
    .await;
    assert_eq!(
        show_statement_timeout(&local).await,
        "0",
        "no session timeout"
    );
    local
        .execute(statement("SELECT pg_sleep(0.5)"))
        .await
        .expect("autocommit statements are not covered in local mode");
    let transaction = local.begin().await.unwrap();
    assert_eq!(show_statement_timeout(&transaction).await, "300ms");
    let error = transaction
        .execute(statement("SELECT pg_sleep(2)"))
        .await
        .expect_err("explicit transactions are covered in local mode");
    assert!(is_transient_error(&error), "{error:?}");
    drop(transaction);

    let off = pool(schema.url(&url, None), |config| {
        config.database.statement_timeout_mode = StatementTimeoutMode::Off;
    })
    .await;
    assert_eq!(show_statement_timeout(&off).await, "0");

    for conn in [default, session, strict, local, off] {
        conn.sea_orm_connection().clone().close().await.unwrap();
    }
    schema.drop().await;
}

/// TC-2954: every pooled connection carries an idle-in-transaction timeout,
/// 300 s by default, so the server ends a transaction left idle that long and
/// a fresh connection serves the next request; 0 turns it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_idle_in_transaction_timeout_ends_an_abandoned_transaction() {
    let Some(url) =
        postgres_url("postgres_idle_in_transaction_timeout_ends_an_abandoned_transaction")
    else {
        return;
    };
    let schema = Schema::new(&url, "idletx").await;
    let setting = "idle_in_transaction_session_timeout";

    let default = pool(schema.url(&url, None), |_| {}).await;
    assert_eq!(show(&default, setting).await, "5min");
    let off = pool(schema.url(&url, None), |config| {
        config.database.idle_in_transaction_timeout_ms = 0;
    })
    .await;
    assert_eq!(show(&off, setting).await, "0");

    // Below the legacy upload hold `validate` refuses; the pool itself takes it.
    let short = pool(schema.url(&url, None), |config| {
        config.database.idle_in_transaction_timeout_ms = 300;
    })
    .await;
    let transaction = short.begin().await.unwrap();
    let abandoned = transaction
        .query_one(statement("SELECT pg_backend_pid()"))
        .await
        .unwrap()
        .unwrap()
        .try_get_by_index::<i32>(0)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    // The request whose transaction was ended gets one prompt error of the
    // connection class: the routes answer it 503 unavailable_retryable, or
    // 500 outcome_unknown once a write began (TC-1054). Statements inside a
    // transaction are never retried, so nothing reconnects in a loop.
    let started = Instant::now();
    let error = transaction
        .execute(statement("SELECT 1"))
        .await
        .expect_err("the server ended the idle transaction");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
    assert!(is_transient_error(&error), "{error:?}");
    drop(transaction);
    let next = short
        .query_one(statement("SELECT pg_backend_pid()"))
        .await
        .expect("a fresh connection serves the next request")
        .unwrap()
        .try_get_by_index::<i32>(0)
        .unwrap();
    assert_ne!(next, abandoned, "the ended session is not reused");
    // The ended session is closed, not kept: one replacement serves the pool.
    let pool = short.sea_orm_connection().get_postgres_connection_pool();
    tokio::time::timeout(Duration::from_secs(5), async {
        while pool.size() != 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the pool holds exactly the replacement connection");
    for conn in [default, off, short] {
        conn.sea_orm_connection().clone().close().await.unwrap();
    }
    schema.drop().await;
}

/// TC-4642: a connection now serves for hours, so what one request does to it
/// must not reach the next. Refused statements, rolled-back and abandoned
/// transactions and statement timeouts leave the same session usable: no open
/// transaction, no row, the pool's settings, and no more prepared statements
/// than one round of them needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_failures_leave_a_long_lived_connection_clean() {
    let Some(url) = postgres_url("postgres_failures_leave_a_long_lived_connection_clean") else {
        return;
    };
    let schema = Schema::new(&url, "longlived").await;
    let conn = pool(schema.url(&url, None), |config| {
        config.database.max_connections = 1;
        config.database.statement_timeout_ms = 500;
    })
    .await;
    schema
        .exec(&format!(
            "CREATE TABLE {}.kept (id bigint PRIMARY KEY)",
            schema.name
        ))
        .await;
    let insert = |id: i64| {
        Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO kept (id) VALUES ($1)",
            [id.into()],
        )
    };
    let session = backend_pid(&conn).await;
    let mut prepared = Vec::new();
    for round in 0..5 {
        conn.execute(insert(round)).await.unwrap();

        // Refused outside a transaction, and inside one.
        conn.execute(insert(round))
            .await
            .expect_err("a duplicate key is refused");
        let transaction = conn.begin().await.unwrap();
        transaction.execute(insert(1_000 + round)).await.unwrap();
        transaction
            .execute(insert(round))
            .await
            .expect_err("a duplicate key is refused");
        transaction
            .execute(insert(2_000 + round))
            .await
            .expect_err("the transaction is aborted");
        transaction.rollback().await.unwrap();

        // Rolled back, and dropped without an answer.
        let transaction = conn.begin().await.unwrap();
        transaction.execute(insert(3_000 + round)).await.unwrap();
        transaction.rollback().await.unwrap();
        let transaction = conn.begin().await.unwrap();
        transaction.execute(insert(4_000 + round)).await.unwrap();
        drop(transaction);

        // The server stops a write that takes too long.
        let error = conn
            .execute(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO kept (id) SELECT $1 FROM pg_sleep(5)",
                [(5_000 + round).into()],
            ))
            .await
            .expect_err("the write exceeds the statement timeout");
        assert_eq!(transient_error_class(&error), Some("sqlstate_57014"));

        assert_eq!(backend_pid(&conn).await, session, "round {round}");
        assert_eq!(show_statement_timeout(&conn).await, "500ms");
        prepared.push(
            conn.query_one(statement("SELECT count(*) FROM pg_prepared_statements"))
                .await
                .unwrap()
                .unwrap()
                .try_get_by_index::<i64>(0)
                .unwrap(),
        );
    }
    assert_eq!(prepared[1], prepared[4], "{prepared:?}");
    assert_eq!(
        schema
            .i64(&format!(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE pid = {session} AND state = 'idle'"
            ))
            .await,
        1,
        "the session is outside any transaction"
    );
    // Only the five accepted inserts, each once.
    assert_eq!(
        schema
            .i64(&format!("SELECT count(*) FROM {}.kept", schema.name))
            .await,
        5
    );
    assert_eq!(
        schema
            .i64(&format!("SELECT max(id) FROM {}.kept", schema.name))
            .await,
        4
    );
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// A statement timeout on the SQL persistence path is a bounded, retryable
/// `Unavailable` (503): the database's operation lock is released, the
/// next request on it succeeds, and other databases are unaffected. A full
/// checkpoint over 8 MiB is no exception (TC-2961): it runs under the same
/// base timeout and nothing of it is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_sql_statement_timeout_is_retryable_and_releases_the_lock() {
    let Some(url) =
        postgres_url("postgres_sql_statement_timeout_is_retryable_and_releases_the_lock")
    else {
        return;
    };
    let _serial = LARGE_TRANSFERS.lock().await;
    let schema = Schema::new(&url, "sqllock").await;
    let conn = pool(schema.url(&url, None), |config| {
        config.database.statement_timeout_ms = 500;
    })
    .await;
    tinycloud_core::db::migrate(&conn).await.unwrap();
    let cache = tempfile::TempDir::new().unwrap();
    // Back-off off here: the TC-2961 back-off is covered by its own test.
    let service =
        sql_service(&conn, &cache).with_checkpoint_backoff(Duration::ZERO, Duration::ZERO);
    let space = test_space("sqllock");
    write(&service, &space, "a", 1024).await.unwrap();
    write(&service, &space, "b", 1024).await.unwrap();

    // Every artifact update of `a` now takes 1.5 s inside PostgreSQL.
    let name = &schema.name;
    schema
        .admin
        .execute_unprepared(&format!(
            "CREATE FUNCTION {name}.slow_artifact() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_sleep(1.5); RETURN NEW; END $$; \
             CREATE TRIGGER slow_artifact BEFORE UPDATE ON {name}.database_artifact \
             FOR EACH ROW WHEN (NEW.name = 'a') EXECUTE FUNCTION {name}.slow_artifact();"
        ))
        .await
        .unwrap();

    // A delta persist hits the base timeout: bounded, retryable.
    let started = Instant::now();
    let error = write(&service, &space, "a", 1024)
        .await
        .expect_err("the delta update exceeds the statement timeout");
    assert!(matches!(error, SqlError::Unavailable), "{error:?}");
    assert!(
        started.elapsed() < Duration::from_millis(1_400),
        "{:?}",
        started.elapsed()
    );

    // The lock was released: the next request on `a` re-hydrates and runs
    // at once, without the refused write. `b` was never affected.
    let next = tokio::time::timeout(Duration::from_secs(5), count(&service, &space, "a"))
        .await
        .expect("the failed request released the database lock");
    assert_eq!(next.unwrap(), 1);
    write(&service, &space, "b", 1024).await.unwrap();
    assert_eq!(count(&service, &space, "b").await.unwrap(), 2);

    // TC-2961: a full checkpoint (a WAL over 8 MiB) is one autocommit UPDATE
    // under the same base timeout: refused, retryable, the lock released,
    // and nothing of it applied.
    let error = write(&service, &space, "a", 9 * 1024 * 1024)
        .await
        .expect_err("the full checkpoint update exceeds the statement timeout");
    assert!(matches!(error, SqlError::Unavailable), "{error:?}");
    let next = tokio::time::timeout(Duration::from_secs(5), count(&service, &space, "a"))
        .await
        .expect("the failed checkpoint save released the database lock");
    assert_eq!(next.unwrap(), 1);

    schema
        .admin
        .execute_unprepared(&format!(
            "DROP TRIGGER slow_artifact ON {name}.database_artifact"
        ))
        .await
        .unwrap();
    write(&service, &space, "a", 1024).await.unwrap();
    let cold_cache = tempfile::TempDir::new().unwrap();
    let cold = sql_service(&conn, &cold_cache);
    assert_eq!(count(&cold, &space, "a").await.unwrap(), 2);
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// Large artifacts (a delta just under the 8 MiB bound, then a full
/// checkpoint past it) persist and hydrate under the default limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_large_artifacts_persist_under_default_timeouts() {
    let Some(url) = postgres_url("postgres_large_artifacts_persist_under_default_timeouts") else {
        return;
    };
    let schema = Schema::new(&url, "large").await;
    let conn = pool(schema.url(&url, None), |_| {}).await;
    tinycloud_core::db::migrate(&conn).await.unwrap();
    let cache = tempfile::TempDir::new().unwrap();
    let service = sql_service(&conn, &cache);
    let space = test_space("large");
    write(&service, &space, "big", 1024).await.unwrap();
    write(&service, &space, "big", 7 * 1024 * 1024)
        .await
        .unwrap();
    write(&service, &space, "big", 9 * 1024 * 1024)
        .await
        .unwrap();
    let (delta, checkpoint): (i64, i64) = schema
        .admin
        .query_one(statement(&format!(
            "SELECT delta_size_bytes, checkpoint_size_bytes FROM {}.database_artifact",
            schema.name
        )))
        .await
        .unwrap()
        .map(|row| {
            (
                row.try_get_by_index(0).unwrap(),
                row.try_get_by_index(1).unwrap(),
            )
        })
        .unwrap();
    assert_eq!(
        delta, 0,
        "the last write replaced the WAL with a checkpoint"
    );
    assert!(checkpoint > 16 * 1024 * 1024, "{checkpoint}");

    let cold_cache = tempfile::TempDir::new().unwrap();
    let cold = sql_service(&conn, &cold_cache);
    assert_eq!(count(&cold, &space, "big").await.unwrap(), 3);
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// TC-2961: a whole-checkpoint save over 8 MiB, its first INSERT and a full
/// checkpoint UPDATE, sends no `BEGIN`: each is one autocommit statement on
/// the production pool, so no transaction stays open while the payload
/// uploads. The proxy sees every byte the pool sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_checkpoint_saves_send_no_begin() {
    let Some(url) = postgres_url("postgres_checkpoint_saves_send_no_begin") else {
        return;
    };
    let _serial = LARGE_TRANSFERS.lock().await;
    let schema = Schema::new(&url, "nobegin").await;
    let direct = pool(schema.url(&url, None), |_| {}).await;
    tinycloud_core::db::migrate(&direct).await.unwrap();
    let proxy = Proxy::start(upstream_addr(&url), None).await;
    let conn = pool(schema.url(&url, Some(proxy.addr)), |_| {}).await;
    let repository = SeaOrmDatabaseArtifactRepository::new(conn.clone());
    let large = 9 * 1024 * 1024;

    let created = repository
        .save(
            "sql",
            "space",
            "main",
            vec![1; large].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
    repository
        .save(
            "sql",
            "space",
            "main",
            vec![2; large].into(),
            ArtifactExpectation::Derived {
                revision: created.revision,
                checkpoint_content_hash: created.checkpoint_content_hash,
            },
        )
        .await
        .unwrap();
    assert_eq!(proxy.simple_queries(b"BEGIN"), 0, "no transaction");
    // The pool's own transactions do pass the proxy.
    conn.begin().await.unwrap().commit().await.unwrap();
    assert_eq!(proxy.simple_queries(b"BEGIN"), 1);

    for conn in [direct, conn] {
        conn.sea_orm_connection().clone().close().await.unwrap();
    }
    schema.drop().await;
}

fn derived(artifact: &DatabaseArtifact) -> ArtifactExpectation {
    ArtifactExpectation::Derived {
        revision: artifact.revision,
        checkpoint_content_hash: artifact.checkpoint_content_hash.clone(),
    }
}

/// TC-2961 (Bobbie's #592 review): a whole-checkpoint save read revision 1
/// on checkpoint A; before its UPDATE lands, a delta save moves the row to
/// revision 2 on the same checkpoint A. The checkpoint hash still matches,
/// so only the revision in the UPDATE's predicate refuses the stale save;
/// without it the delta would be lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_checkpoint_save_after_a_concurrent_delta_is_refused() {
    let Some(url) = postgres_url("postgres_a_checkpoint_save_after_a_concurrent_delta_is_refused")
    else {
        return;
    };
    let _serial = LARGE_TRANSFERS.lock().await;
    let schema = Schema::new(&url, "casdelta").await;
    let conn = pool(schema.url(&url, None), |_| {}).await;
    tinycloud_core::db::migrate(&conn).await.unwrap();
    let repository = Arc::new(SeaOrmDatabaseArtifactRepository::new(conn.clone()));
    let large = 9 * 1024 * 1024;
    let seed = repository
        .save(
            "sql",
            "space",
            "main",
            vec![1; large].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();

    // Hold the row so the save's UPDATE waits behind it.
    let holder = schema.admin.begin().await.unwrap();
    holder
        .execute_unprepared(&format!(
            "SELECT 1 FROM {}.database_artifact WHERE name = 'main' FOR UPDATE",
            schema.name
        ))
        .await
        .unwrap();
    let save = {
        let (repository, expected) = (repository.clone(), derived(&seed));
        tokio::spawn(async move {
            repository
                .save("sql", "space", "main", vec![9; large].into(), expected)
                .await
        })
    };
    schema
        .wait_for_sessions(
            "wait_event_type = 'Lock' AND (query LIKE 'UPDATE%' OR query LIKE 'WITH%UPDATE%')",
            1,
        )
        .await;
    // What a delta save does to the row: the next revision, same checkpoint.
    holder
        .execute_unprepared(&format!(
            "UPDATE {}.database_artifact SET revision = revision + 1, \
             delta_payload = '\\x01', delta_size_bytes = 1, delta_content_hash = 'delta' \
             WHERE name = 'main'",
            schema.name
        ))
        .await
        .unwrap();
    holder.commit().await.unwrap();

    let result = save.await.unwrap();
    assert!(
        matches!(&result, Err(DatabaseArtifactError::Backend(message))
            if message == "concurrent database artifact update"),
        "{result:?}"
    );
    assert_eq!(
        schema.main_row().await,
        (seed.revision + 1, seed.checkpoint_content_hash),
        "the delta's row stands"
    );
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// TC-2961 (Bobbie's #592 review): a whole-checkpoint UPDATE that the
/// server's statement timeout cancels is refused once. It is not retried,
/// not tracked as possibly applied, and the row is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_timed_out_checkpoint_update_is_refused_once_and_not_applied() {
    let Some(url) =
        postgres_url("postgres_a_timed_out_checkpoint_update_is_refused_once_and_not_applied")
    else {
        return;
    };
    let _serial = LARGE_TRANSFERS.lock().await;
    let schema = Schema::new(&url, "updtimeout").await;
    let conn = pool(schema.url(&url, None), |config| {
        config.database.statement_timeout_ms = 500;
    })
    .await;
    tinycloud_core::db::migrate(&conn).await.unwrap();
    let repository = SeaOrmDatabaseArtifactRepository::new(conn.clone());
    let large = 9 * 1024 * 1024;
    let seed = repository
        .save(
            "sql",
            "space",
            "main",
            vec![1; large].into(),
            ArtifactExpectation::Absent,
        )
        .await
        .unwrap();
    schema.slow_updates(1.5).await;

    let (result, applied) = track_writes(repository.save(
        "sql",
        "space",
        "main",
        vec![2; large].into(),
        derived(&seed),
    ))
    .await;
    let class = match &result {
        Err(DatabaseArtifactError::Db(error)) => transient_error_class(error),
        _ => None,
    };
    assert_eq!(class, Some("sqlstate_57014"), "{result:?}");
    assert!(!applied, "a refused autocommit statement did not apply");
    assert_eq!(schema.update_attempts().await, 1, "never retried");
    assert_eq!(
        schema.main_row().await,
        (seed.revision, seed.checkpoint_content_hash),
        "nothing written"
    );
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// Hydration is a series of 4 MiB slice statements, each under the BASE
/// statement timeout (TC-822): a large artifact hydrates through a pool whose
/// base timeout is far below the whole-artifact transfer, and a slice whose
/// server-side work outlasts the base timeout is cancelled as a transient
/// error rather than holding the pool. The slow case reads the artifact
/// through a view that sleeps 1 s per row, standing in for detoasting a
/// large payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_hydration_slices_run_under_the_base_timeout() {
    let Some(url) = postgres_url("postgres_hydration_slices_run_under_the_base_timeout") else {
        return;
    };
    let schema = Schema::new(&url, "bulkload").await;
    let direct = pool(schema.url(&url, None), |_| {}).await;
    tinycloud_core::db::migrate(&direct).await.unwrap();
    let space = test_space("bulkload");
    {
        let cache = tempfile::TempDir::new().unwrap();
        let seed = sql_service(&direct, &cache);
        for _ in 0..3 {
            write(&seed, &space, "a", 4 * 1024 * 1024).await.unwrap();
        }
    }
    let strict = pool(schema.url(&url, None), |config| {
        config.database.statement_timeout_ms = 500;
    })
    .await;
    let repository = Arc::new(SeaOrmDatabaseArtifactRepository::new(strict.clone()));
    let cache = tempfile::TempDir::new().unwrap();
    let service = SqlService::new(
        cache.path().to_string_lossy().into_owned(),
        u64::MAX,
        repository.clone(),
    );
    assert_eq!(
        count(&service, &space, "a").await.unwrap(),
        3,
        "a multi-slice artifact hydrates under the 500 ms base timeout"
    );

    let meta = repository
        .load_meta("sql", &space.to_string(), "a")
        .await
        .unwrap()
        .expect("the artifact exists");
    let name = &schema.name;
    schema
        .admin
        .execute_unprepared(&format!(
            "ALTER TABLE {name}.database_artifact RENAME TO database_artifact_rows; \
             CREATE FUNCTION {name}.slow_row() RETURNS boolean LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_sleep(1); RETURN true; END $$; \
             CREATE VIEW {name}.database_artifact AS \
             SELECT * FROM {name}.database_artifact_rows WHERE {name}.slow_row();"
        ))
        .await
        .unwrap();
    let error = repository
        .read_chunks(
            "sql",
            &space.to_string(),
            "a",
            &meta,
            &mut MemorySink::default(),
        )
        .await
        .expect_err("a slice that outlasts the 500 ms base timeout is cancelled");
    match &error {
        DatabaseArtifactError::Db(error) => {
            assert_eq!(
                transient_error_class(error),
                Some("sqlstate_57014"),
                "{error:?}"
            )
        }
        other => panic!("expected a database error, got {other:?}"),
    }
    for conn in [direct, strict] {
        conn.sea_orm_connection().clone().close().await.unwrap();
    }
    schema.drop().await;
}

/// Fail-closed (TC-1054): a connect whose keepalive options cannot be set
/// fails in the patched sqlx-core, so the pool never hands out a connection
/// without them. Linux caps `TCP_KEEPCNT` at 127, so 1000 fails every
/// connect.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_unconfigurable_keepalive_admits_no_connection() {
    let Some(url) = postgres_url("postgres_unconfigurable_keepalive_admits_no_connection") else {
        return;
    };
    let schema = Schema::new(&url, "failclosed").await;
    // A target of its own: settings are registered per connect target.
    let proxy = Proxy::start(upstream_addr(&url), None).await;
    let mut config = Config::default();
    config.database.tcp_keepalive_retries = 1000;
    let mut options = ConnectOptions::new(schema.url(&url, Some(proxy.addr)));
    options
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(2));
    let started = Instant::now();
    let error = tinycloud::postgres_pool_with_recovery(
        options,
        None,
        &config.database,
        tinycloud_core::db_pool::PoolRecovery::new(),
    )
    .await
    .expect_err("no connection was admitted");
    assert!(
        format!("{error:#}").contains("os error 22"),
        "the setsockopt failure (EINVAL) failed the connect: {error:#}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    schema.drop().await;
}

// ---------------------------------------------------------------------------
// Black-hole tests.

/// One client connection through the [`Proxy`].
struct Link {
    /// The pool's end of the connection.
    client: SocketAddr,
    /// Bytes forwarded from PostgreSQL to the pool.
    down: Arc<AtomicU64>,
    /// Bytes forwarded from the pool to PostgreSQL.
    up: Arc<Mutex<Vec<u8>>>,
}

/// A TCP proxy between a pool and PostgreSQL that records its connections
/// and can throttle what it forwards to the pool.
struct Proxy {
    addr: SocketAddr,
    links: Arc<Mutex<Vec<Link>>>,
}

impl Proxy {
    async fn start(upstream: SocketAddr, down_bytes_per_sec: Option<u64>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let links = Arc::new(Mutex::new(Vec::new()));
        let registry = Arc::clone(&links);
        tokio::spawn(async move {
            while let Ok((client, peer)) = listener.accept().await {
                let Ok(server) = TcpStream::connect(upstream).await else {
                    continue;
                };
                let down = Arc::new(AtomicU64::new(0));
                let up = Arc::new(Mutex::new(Vec::new()));
                registry.lock().unwrap().push(Link {
                    client: peer,
                    down: Arc::clone(&down),
                    up: Arc::clone(&up),
                });
                tokio::spawn(pipe(client, server, down, up, down_bytes_per_sec));
            }
        });
        Self { addr, links }
    }

    /// Start counting forwarded bytes afresh on every connection.
    fn reset_counters(&self) {
        for link in self.links.lock().unwrap().iter() {
            link.down.store(0, Ordering::Relaxed);
        }
    }

    fn clients(&self) -> Vec<SocketAddr> {
        self.links
            .lock()
            .unwrap()
            .iter()
            .map(|link| link.client)
            .collect()
    }

    /// Connections that have forwarded more than `bytes` to the pool.
    fn streaming(&self, bytes: u64) -> Vec<SocketAddr> {
        self.links
            .lock()
            .unwrap()
            .iter()
            .filter(|link| link.down.load(Ordering::Relaxed) > bytes)
            .map(|link| link.client)
            .collect()
    }

    /// How many simple-protocol queries (`Q` messages) the pool sent whose
    /// text starts with `prefix`, over every connection.
    fn simple_queries(&self, prefix: &[u8]) -> usize {
        self.links
            .lock()
            .unwrap()
            .iter()
            .map(|link| {
                let up = link.up.lock().unwrap();
                up.windows(5 + prefix.len())
                    .filter(|window| window[0] == b'Q' && window[5..] == *prefix)
                    .count()
            })
            .sum()
    }
}

async fn pipe(
    client: TcpStream,
    server: TcpStream,
    down: Arc<AtomicU64>,
    up: Arc<Mutex<Vec<u8>>>,
    rate: Option<u64>,
) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n @ 1..) = client_read.read(&mut buf).await {
            up.lock().unwrap().extend_from_slice(&buf[..n]);
            if server_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    });
    let mut buf = vec![0u8; 16 * 1024];
    while let Ok(n @ 1..) = server_read.read(&mut buf).await {
        if client_write.write_all(&buf[..n]).await.is_err() {
            break;
        }
        down.fetch_add(n as u64, Ordering::Relaxed);
        if let Some(rate) = rate {
            tokio::time::sleep(Duration::from_secs_f64(n as f64 / rate as f64)).await;
        }
    }
    up.abort();
}

/// `iptables` DROP rules for chosen proxy connections, removed on drop.
/// Each rule matches one direction of one connection's exact loopback
/// 4-tuple, so nothing else on the host is affected.
struct Blackhole {
    proxy: SocketAddr,
    clients: Vec<SocketAddr>,
}

impl Blackhole {
    fn new(proxy: SocketAddr) -> Self {
        Self {
            proxy,
            clients: Vec::new(),
        }
    }

    fn rules(&self, client: SocketAddr) -> [Vec<String>; 2] {
        let rule = |from: SocketAddr, to: SocketAddr| {
            [
                "OUTPUT",
                "-p",
                "tcp",
                "-s",
                &from.ip().to_string(),
                "--sport",
                &from.port().to_string(),
                "-d",
                &to.ip().to_string(),
                "--dport",
                &to.port().to_string(),
                "-j",
                "DROP",
            ]
            .map(str::to_owned)
            .to_vec()
        };
        [rule(client, self.proxy), rule(self.proxy, client)]
    }

    fn drop_packets_of(&mut self, client: SocketAddr) {
        if self.clients.contains(&client) {
            return;
        }
        for rule in self.rules(client) {
            iptables("-I", &rule);
        }
        self.clients.push(client);
    }
}

impl Drop for Blackhole {
    fn drop(&mut self) {
        for client in std::mem::take(&mut self.clients) {
            for rule in self.rules(client) {
                iptables("-D", &rule);
            }
        }
    }
}

fn iptables(action: &str, rule: &[String]) {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let mut command = if root {
        std::process::Command::new("iptables")
    } else {
        let mut sudo = std::process::Command::new("sudo");
        sudo.args(["-n", "iptables"]);
        sudo
    };
    let status = command
        .args(["-w", action])
        .args(rule)
        .status()
        .expect("run iptables");
    assert!(status.success(), "iptables {action} {rule:?}: {status}");
}

/// Keepalive tuned for tests: a dead connection is detected in about 3 s.
fn fast_keepalive(config: &mut Config) {
    config.database.tcp_keepalive_idle_secs = 1;
    config.database.tcp_keepalive_interval_secs = 1;
    config.database.tcp_keepalive_retries = 2;
    config.database.tcp_user_timeout_ms = 3_000;
}

async fn settle_idle(conn: &RecoveringConnection, count: usize) {
    let pool = conn.sea_orm_connection().get_postgres_connection_pool();
    let mut held = Vec::new();
    for _ in 0..count {
        held.push(pool.acquire().await.unwrap());
    }
    drop(held);
    for _ in 0..400 {
        if pool.num_idle() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("pool did not settle at {count} idle connections");
}

/// (a) Idle pooled connections the network silently drops (TC-1054 exp 5
/// and 6; 1.20.4 hung such requests for minutes). Without keepalive a
/// statement on one still hangs; with it, the statement ends within
/// seconds, and the pool then serves again on fresh connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blackhole_idle_connections_fail_fast_and_recover() {
    let Some(url) = blackhole_url("blackhole_idle_connections_fail_fast_and_recover") else {
        return;
    };
    let schema = Schema::new(&url, "bhidle").await;

    // Control: the black hole is real. No keepalive, so the statement on a
    // dead connection is still waiting after 8 s.
    let proxy = Proxy::start(upstream_addr(&url), None).await;
    let mut blackhole = Blackhole::new(proxy.addr);
    let unprotected = pool(schema.url(&url, Some(proxy.addr)), |config| {
        config.database.tcp_keepalive = false;
        config.database.max_connections = 1;
    })
    .await;
    settle_idle(&unprotected, 1).await;
    for client in proxy.clients() {
        blackhole.drop_packets_of(client);
    }
    let hung = tokio::time::timeout(
        Duration::from_secs(8),
        unprotected.query_one(statement("SELECT 1")),
    )
    .await;
    assert!(
        hung.is_err(),
        "without keepalive the statement hangs: {hung:?}"
    );

    let proxy = Proxy::start(upstream_addr(&url), None).await;
    let mut blackhole = Blackhole::new(proxy.addr);
    let conn = pool(schema.url(&url, Some(proxy.addr)), |config| {
        fast_keepalive(config);
        config.database.max_connections = 4;
    })
    .await;
    settle_idle(&conn, 3).await;
    let dead = proxy.clients();
    for client in &dead {
        blackhole.drop_packets_of(*client);
    }

    // The first statement draws a dead connection: it ends within the
    // bound, either with a transient error or, after its one read retry,
    // with a result.
    let started = Instant::now();
    let first = tokio::time::timeout(
        Duration::from_secs(20),
        conn.query_one(statement("SELECT 1")),
    )
    .await
    .expect("a statement on a dead connection is bounded");
    let elapsed = started.elapsed();
    eprintln!("first statement after the black hole: {elapsed:?} {first:?}");
    if let Err(error) = &first {
        assert!(is_transient_error(error), "{error:?}");
    }
    // Recovery: dead connections are replaced, so statements succeed again.
    let started = Instant::now();
    for _ in 0..4 {
        tokio::time::timeout(
            Duration::from_secs(20),
            conn.query_one(statement("SELECT 1")),
        )
        .await
        .expect("bounded")
        .expect("the pool serves from fresh connections");
    }
    eprintln!("recovered in {:?}", started.elapsed());
    assert!(
        proxy.clients().iter().any(|client| !dead.contains(client)),
        "fresh connections were opened"
    );
    drop(blackhole);
    schema.drop().await;
}

/// (b, c) A connection that dies mid-hydration, while the request holds its
/// database's operation lock (TC-1054 exp 4; 1.20.4 hung 156 s). Every
/// connection streaming the large artifact is black-holed. The attempt
/// fails after one detection (test keepalive detects in about 3 s) and is not
/// retried: only the metadata read of a hydration has a retry owner, and the
/// payload reads do not. The request ends with a retryable `Unavailable`.
/// The lock is
/// released, so the next request on the database hydrates and succeeds;
/// another database is served throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blackhole_mid_hydration_releases_the_database_lock() {
    let Some(url) = blackhole_url("blackhole_mid_hydration_releases_the_database_lock") else {
        return;
    };
    let (elapsed, cut) = mid_hydration_blackhole(&url, "bhlock", |_| {}).await;
    assert_eq!(cut, 1, "the attempt was cut once and not retried");
    // One detection (about 3 s), never a second.
    assert!(elapsed < Duration::from_secs(9), "{elapsed:?}");
}

/// The retry window (TC-1054, Opus): a hydration whose connection loss took
/// longer than the window to detect is not retried, so it waits for one
/// detection, not two. In production the window is 10 s and a detection
/// about 30 s, so connection-loss detection costs a read at most about 40 s;
/// this bounds the retry, not the request or the per-db lock hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blackhole_mid_hydration_waits_for_one_detection_only() {
    let Some(url) = blackhole_url("blackhole_mid_hydration_waits_for_one_detection_only") else {
        return;
    };
    let (elapsed, cut) = mid_hydration_blackhole(&url, "bhbound", |config| {
        config.database.retry_window_ms = 1_000;
    })
    .await;
    assert_eq!(cut, 1, "no retry after a slow detection");
    // Under 1 s of transfer before the cut, plus one detection (about 3 s).
    assert!(elapsed < Duration::from_secs(6), "{elapsed:?}");
}

/// The case CI found: a hydration statement draws an idle connection that
/// died silently, and a later slice on the next connection is cut
/// mid-transfer. Hydration is a series of independently retried statements
/// (TC-822), so the request waits for at most three detections: the dead idle
/// connection (the metadata statement, retried once), then the cut slice and
/// its one retry. Never more: each statement retries once, within the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blackhole_dead_idle_connection_then_cut_hydration_waits_three_detections_at_most() {
    let Some(url) = blackhole_url(
        "blackhole_dead_idle_connection_then_cut_hydration_waits_three_detections_at_most",
    ) else {
        return;
    };
    let (elapsed, _) = mid_hydration_blackhole_with(&url, "bhidlecut", |_| {}, true).await;
    assert!(elapsed < Duration::from_secs(14), "{elapsed:?}");
}

/// Black-hole every connection streaming db `a`'s hydration on a cold node,
/// check the request on `a` fails retryably while db `b` is served, then
/// that the next request on `a` succeeds. Returns the failed request's
/// duration and how many connections were cut.
async fn mid_hydration_blackhole(
    url: &str,
    name: &'static str,
    tune: impl FnOnce(&mut Config),
) -> (Duration, usize) {
    mid_hydration_blackhole_with(url, name, tune, false).await
}

/// [`mid_hydration_blackhole`]; with `kill_idle`, every idle pooled
/// connection is black-holed first too, so the hydration's `BEGIN` may draw
/// a dead one (and db `b` is not expected to be served meanwhile).
async fn mid_hydration_blackhole_with(
    url: &str,
    name: &'static str,
    tune: impl FnOnce(&mut Config),
    kill_idle: bool,
) -> (Duration, usize) {
    let schema = Schema::new(url, name).await;
    // 4 MiB/s to the pool: a 12 MiB hydration takes about 3 s.
    let proxy = Arc::new(Proxy::start(upstream_addr(url), Some(4 * 1024 * 1024)).await);
    let conn = pool(schema.url(url, Some(proxy.addr)), |config| {
        fast_keepalive(config);
        tune(config);
    })
    .await;
    tinycloud_core::db::migrate(&conn).await.unwrap();
    let space = test_space(name);
    {
        let cache = tempfile::TempDir::new().unwrap();
        let seed = sql_service(&conn, &cache);
        for _ in 0..3 {
            write(&seed, &space, "a", 4 * 1024 * 1024).await.unwrap();
        }
        write(&seed, &space, "b", 1024).await.unwrap();
    }

    // A cold node: the next request on each database hydrates it. Only
    // traffic from here on marks a connection as streaming the artifact.
    let cache = tempfile::TempDir::new().unwrap();
    let service = Arc::new(sql_service(&conn, &cache));
    proxy.reset_counters();
    let blackhole = Arc::new(Mutex::new(Blackhole::new(proxy.addr)));
    if kill_idle {
        for client in proxy.clients() {
            blackhole.lock().unwrap().drop_packets_of(client);
        }
    }
    let cutting = Arc::new(AtomicBool::new(true));
    let cutter = {
        let (proxy, blackhole, cutting) = (proxy.clone(), blackhole.clone(), cutting.clone());
        tokio::spawn(async move {
            while cutting.load(Ordering::Relaxed) {
                for client in proxy.streaming(1024 * 1024) {
                    blackhole.lock().unwrap().drop_packets_of(client);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let other = {
        let (service, space, cutting) = (service.clone(), space.clone(), cutting.clone());
        tokio::spawn(async move {
            let mut latencies = Vec::new();
            while !kill_idle && cutting.load(Ordering::Relaxed) {
                let started = Instant::now();
                let rows = count(&service, &space, "b")
                    .await
                    .expect("db b is unaffected");
                assert_eq!(rows, 1);
                latencies.push(started.elapsed());
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            latencies
        })
    };

    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(45), count(&service, &space, "a"))
        .await
        .expect("a request whose connection died mid-statement is bounded");
    let elapsed = started.elapsed();
    eprintln!("hydration through the black hole: {elapsed:?} {result:?}");
    assert!(matches!(result, Err(SqlError::Unavailable)), "{result:?}");
    assert!(
        !blackhole.lock().unwrap().clients.is_empty(),
        "the hydration was cut mid-transfer"
    );

    cutting.store(false, Ordering::Relaxed);
    cutter.await.unwrap();
    let latencies = other.await.unwrap();
    eprintln!("db b during the black hole: {latencies:?}");
    assert!(kill_idle || latencies.len() >= 3, "{latencies:?}");
    assert!(
        latencies
            .iter()
            .all(|latency| *latency < Duration::from_secs(5)),
        "{latencies:?}"
    );

    // The lock was released: the next request on `a` hydrates and succeeds.
    let started = Instant::now();
    let rows = tokio::time::timeout(Duration::from_secs(45), count(&service, &space, "a"))
        .await
        .expect("the database lock was released")
        .expect("the next request on the database succeeds");
    assert_eq!(rows, 3);
    eprintln!("next request on a: {:?}", started.elapsed());
    let cut = blackhole.lock().unwrap().clients.len();
    drop(blackhole);
    schema.drop().await;
    (elapsed, cut)
}

/// Both PostgreSQL pools configure their own driver deadlines, even for
/// statements inside direct SeaORM transactions that bypass the wrapper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_audit_pool_has_its_own_direct_transaction_deadline() {
    let Some(url) = postgres_url("postgres_audit_pool_has_its_own_direct_transaction_deadline")
    else {
        return;
    };
    let schema = Schema::new(&url, "auditdriver").await;
    let mut config = Config::default();
    config.storage.database = Some(schema.url(&url, None));
    config.database.max_connections = 1;
    config.database.read_audit_connections = 1;
    config.database.statement_timeout_mode = StatementTimeoutMode::Off;
    config.database.client_statement_timeout_ms = 1_500;
    config.database.read_audit_statement_timeout_ms = 100;
    let main = tinycloud::connect_database(&config).await.unwrap();
    let audit = tinycloud::connect_read_audit_pool(&config)
        .await
        .unwrap()
        .expect("PostgreSQL reserved audit pool");

    let main_tx = main.sea_orm_connection().begin().await.unwrap();
    main_tx
        .execute_unprepared("SELECT pg_sleep(0.35)")
        .await
        .expect("main pool has the longer driver deadline");
    main_tx.commit().await.unwrap();

    let audit_tx = audit.sea_orm_connection().begin().await.unwrap();
    let error = audit_tx
        .execute_unprepared("SELECT pg_sleep(0.35)")
        .await
        .expect_err("audit pool has the shorter driver deadline");
    assert!(is_client_statement_timeout(&error), "{error:?}");
    drop(audit_tx);
    main.sea_orm_connection().clone().close().await.unwrap();
    audit.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// Disabling the client deadline must also disable it inside a direct
/// PostgreSQL transaction, not only in the pooled wrapper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_zero_client_deadline_allows_direct_transaction_statement() {
    let Some(url) =
        postgres_url("postgres_zero_client_deadline_allows_direct_transaction_statement")
    else {
        return;
    };
    let schema = Schema::new(&url, "zerodriver").await;
    let conn = pool(schema.url(&url, None), |config| {
        config.database.statement_timeout_mode = StatementTimeoutMode::Off;
        config.database.client_statement_timeout_ms = 0;
    })
    .await;
    let tx = conn.sea_orm_connection().begin().await.unwrap();
    tx.execute_unprepared("SELECT pg_sleep(0.2)")
        .await
        .expect("zero disables the driver deadline");
    tx.commit().await.unwrap();
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// Direct SeaORM transaction statements bypass the pooled wrapper. The
/// PostgreSQL driver bounds each one, permanently discards its timed-out
/// socket, and honors migration-style SET LOCAL exemptions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_direct_transaction_statement_deadline_and_exemption() {
    let Some(url) = postgres_url("postgres_direct_transaction_statement_deadline_and_exemption")
    else {
        return;
    };
    let schema = Schema::new(&url, "txclienttimeout").await;
    let conn = pool(schema.url(&url, None), |config| {
        config.database.max_connections = 1;
        config.database.statement_timeout_mode = StatementTimeoutMode::Off;
        config.database.client_statement_timeout_ms = 150;
    })
    .await;
    let before = backend_pid(&conn).await;
    let tx = conn.sea_orm_connection().begin().await.unwrap();
    let started = Instant::now();
    let error = tx
        .execute_unprepared("SELECT pg_sleep(0.5)")
        .await
        .expect_err("direct transaction statement must reach the client deadline");
    assert!(is_client_statement_timeout(&error), "{error:?}");
    assert!(started.elapsed() < Duration::from_millis(450));
    drop(tx);
    let after = tokio::time::timeout(Duration::from_secs(6), backend_pid(&conn))
        .await
        .expect("a new connection opens after the timed-out socket is discarded");
    assert_ne!(before, after, "a timed-out socket must not be pooled");

    let exempt = conn.sea_orm_connection().begin().await.unwrap();
    exempt
        .execute_unprepared(tinycloud_core::db_pool::EXEMPT_STATEMENT_TIMEOUT)
        .await
        .unwrap();
    exempt
        .execute_unprepared("SELECT pg_sleep(0.3)")
        .await
        .expect("a migration-style statement is exempt from the client deadline");
    tokio::time::sleep(Duration::from_millis(200)).await;
    exempt
        .commit()
        .await
        .expect("an exempt transaction commits");
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}

/// A deferred trigger holds COMMIT on the wire beyond the client deadline.
/// Even a direct SeaORM transaction without task-local write tracking must
/// report unknown outcome and must not replay the operation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_direct_commit_timeout_is_unknown_and_never_replayed() {
    let Some(url) = postgres_url("postgres_direct_commit_timeout_is_unknown_and_never_replayed")
    else {
        return;
    };
    let schema = Schema::new(&url, "commitclienttimeout").await;
    schema
        .exec(&format!(
            "CREATE TABLE {}.slow_commit_row (id bigint PRIMARY KEY); \
             CREATE FUNCTION {}.slow_commit() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_sleep(0.4); RETURN NEW; END $$; \
             CREATE CONSTRAINT TRIGGER slow_commit AFTER INSERT ON {}.slow_commit_row \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {}.slow_commit();",
            schema.name, schema.name, schema.name, schema.name
        ))
        .await;
    let conn = pool(schema.url(&url, None), |config| {
        config.database.max_connections = 1;
        config.database.statement_timeout_mode = StatementTimeoutMode::Off;
        config.database.client_statement_timeout_ms = 150;
    })
    .await;
    let before = backend_pid(&conn).await;
    let attempts = AtomicU64::new(0);
    let started = Instant::now();
    let (result, applied) = tinycloud_core::db_retry::retry_owner(
        "commit_timeout_test",
        conn.retry_policy(),
        Replay::IdempotentStatement,
        || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async {
                let tx = conn.sea_orm_connection().begin().await?;
                tx.execute_unprepared(
                    "INSERT INTO slow_commit_row (id) VALUES (1) ON CONFLICT DO NOTHING",
                )
                .await?;
                tx.commit().await
            }
        },
        |error: &tinycloud_core::sea_orm::DbErr| Some(error),
    )
    .await;
    let error = result.expect_err("an unacknowledged COMMIT must not succeed");
    assert!(started.elapsed() < Duration::from_millis(450));
    assert!(is_client_commit_timeout(&error), "{error:?}");
    assert!(!is_connection_error(&error), "{error:?}");
    assert_eq!(
        tinycloud_core::failure_diagnostic::failure_kind(&error),
        "statement_timeout"
    );
    assert_eq!(
        classify_failure(&error, false),
        Some(TransientFailure::OutcomeUnknown)
    );
    assert!(
        applied,
        "retry owner reports an uncertain COMMIT as applied"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "COMMIT must not replay");
    // Whether the insert committed is deliberately not asserted: COMMIT may
    // finish after the client disconnects. The caller must report an error.
    let after = tokio::time::timeout(Duration::from_secs(6), backend_pid(&conn))
        .await
        .expect("a new connection opens after the uncertain COMMIT");
    assert_ne!(before, after, "a timed-out socket must not be pooled");
    conn.sea_orm_connection().clone().close().await.unwrap();
    schema.drop().await;
}
