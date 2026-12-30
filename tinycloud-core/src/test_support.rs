//! Shared helpers for tinycloud-core's own tests.

/// Resolve the PostgreSQL URL that the `postgres_*` tests connect to, or
/// `None` when they skip. The rule is in [`postgres_gate`].
pub(crate) fn postgres_test_url(test: &str) -> Option<String> {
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
pub(crate) fn postgres_gate(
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

/// A name no other fixture of this run has: the clock alone is not enough,
/// two tests starting together can read the same instant (a duplicate
/// `CREATE DATABASE` / `CREATE SCHEMA` fails the test), so a process-wide
/// counter breaks the tie.
fn unique_name(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{prefix}_{}_{}_{}",
        std::process::id(),
        time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// A migrated connection to a throwaway schema on the
/// `TINYCLOUD_TEST_POSTGRES_URL` database (`search_path` is that schema). The
/// schema is dropped when this goes out of scope, including while a failed
/// assertion unwinds. `Drop` cannot await, so the drop runs on its own thread
/// and runtime and is joined before the test returns.
pub(crate) struct PostgresTestSchema {
    pub(crate) conn: sea_orm::DatabaseConnection,
    url: String,
    schema: String,
}

impl PostgresTestSchema {
    /// `None` (skip) only where `postgres_test_url` allows it: never on GitHub Actions.
    pub(crate) async fn new(test: &str) -> Option<Self> {
        Self::migrated_through(test, None).await
    }

    /// Like [`Self::new`], but applies only the first `steps` migrations
    /// (all of them when `None`), so a test can start from an older release's
    /// schema.
    pub(crate) async fn migrated_through(test: &str, steps: Option<u32>) -> Option<Self> {
        use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
        use sea_orm_migration::MigratorTrait;

        let url = postgres_test_url(test)?;
        // Two tests of one process can read the same clock tick, so the name also
        // carries a process-wide counter.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let schema = format!(
            "tc_test_{}_{}_{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let admin = Database::connect(sea_orm::ConnectOptions::new(url.clone()))
            .await
            .expect("connect to PostgreSQL test database");
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE SCHEMA {schema}"),
            ))
            .await
            .expect("create isolated test schema");
        admin.close().await.expect("close admin connection");
        let mut fixture = Self {
            conn: Default::default(),
            url,
            schema,
        };
        fixture.conn = fixture.connect(4).await;
        crate::migrations::Migrator::up(&fixture.conn, steps)
            .await
            .expect("migrate isolated test schema");
        Some(fixture)
    }

    /// Another pool of `max_connections` on the same isolated schema.
    pub(crate) async fn connect(&self, max_connections: u32) -> sea_orm::DatabaseConnection {
        let mut options = sea_orm::ConnectOptions::new(self.url.clone());
        options
            .max_connections(max_connections)
            .sqlx_logging(false)
            .set_schema_search_path(self.schema.clone());
        #[cfg(feature = "postgres")]
        {
            let application_name = self.schema.clone();
            options
                .map_sqlx_postgres_opts(move |options| options.application_name(&application_name));
        }
        sea_orm::Database::connect(options)
            .await
            .expect("connect to isolated test schema")
    }

    /// Run `sql` on a fresh connection to the schema, from a thread and
    /// runtime of its own, and block the calling thread until it finishes.
    /// A `#[tokio::test]` runtime has one thread, so none of its tasks run
    /// meanwhile: this observes what the caller left behind before any task
    /// it spawned (such as sqlx's drop-time rollback) could run.
    pub(crate) fn execute_blocking(&self, sql: &str) -> Result<(), sea_orm::DbErr> {
        execute_in_schema_blocking(self.url.clone(), self.schema.clone(), sql)
    }
}

/// `PostgresTestSchema::execute_blocking` for callers that hold only a URL and
/// a schema name. Same guarantees: a fresh single-connection session on the
/// schema, run from a thread and runtime of its own, joined before returning.
pub(crate) fn execute_in_schema_blocking(
    url: String,
    schema: String,
    sql: &str,
) -> Result<(), sea_orm::DbErr> {
    use sea_orm::ConnectionTrait;

    let sql = sql.to_owned();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("blocking probe runtime")
            .block_on(async move {
                let mut options = sea_orm::ConnectOptions::new(url);
                options
                    .max_connections(1)
                    .sqlx_logging(false)
                    .set_schema_search_path(schema);
                let db = sea_orm::Database::connect(options).await?;
                db.execute_unprepared(&sql).await.map(|_| ())
            })
    })
    .join()
    .expect("blocking probe thread")
}

impl Drop for PostgresTestSchema {
    fn drop(&mut self) {
        use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement};

        let (url, schema) = (self.url.clone(), self.schema.clone());
        let dropped = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("schema drop runtime")
                .block_on(async move {
                    let admin = Database::connect(ConnectOptions::new(url)).await?;
                    // DROP SCHEMA waits for every lock held in the schema. A
                    // transaction the test dropped without commit or rollback
                    // is rolled back by a task sqlx spawned on the test's
                    // runtime, which cannot run while this thread is joined:
                    // end this fixture's sessions still holding locks first.
                    // A relation lock is not ownership: unqualified ANALYZE
                    // visits other schemas regardless of search_path. Only
                    // terminate pools tagged by this fixture's connect().
                    // Best effort: a terminate that fails (for example on a
                    // session that already exited) must not stop the schema
                    // from being dropped below.
                    let _ = admin
                        .execute(Statement::from_sql_and_values(
                            DbBackend::Postgres,
                            "SELECT pg_terminate_backend(holders.pid) FROM ( \
                               SELECT DISTINCT l.pid FROM pg_locks l \
                               JOIN pg_class c ON c.oid = l.relation \
                               JOIN pg_namespace n ON n.oid = c.relnamespace \
                               JOIN pg_stat_activity a ON a.pid = l.pid \
                                 AND a.backend_type = 'client backend' \
                               WHERE l.database = (SELECT oid FROM pg_database \
                                                   WHERE datname = current_database()) \
                                 AND n.nspname = $1 AND l.pid <> pg_backend_pid() \
                                 AND a.application_name = $1 \
                             ) holders",
                            [schema.clone().into()],
                        ))
                        .await;
                    admin
                        .execute(Statement::from_string(
                            DbBackend::Postgres,
                            format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
                        ))
                        .await
                        .map(|_| ())
                })
        })
        .join();
        if !matches!(dropped, Ok(Ok(()))) {
            eprintln!("failed to drop isolated test schema {}", self.schema);
        }
    }
}

/// A migrated connection to a throwaway DATABASE on the server behind
/// `TINYCLOUD_TEST_POSTGRES_URL`, dropped (with its sessions) when this goes
/// out of scope.
///
/// Use this instead of [`PostgresTestSchema`] for tests that run
/// `CREATE INDEX CONCURRENTLY`, or that hold a transaction open while one
/// runs. That statement waits for every open transaction of its *database*
/// that predates its snapshots, whatever schema they work in: in the shared
/// test database it queues behind the other tests' long migration
/// transactions (and they behind it, under enough parallelism), which looks
/// like a hang. A database of its own can only wait on its own test.
pub(crate) struct PostgresTestDatabase {
    pub(crate) conn: sea_orm::DatabaseConnection,
    admin_url: String,
    url: String,
    name: String,
}

impl PostgresTestDatabase {
    /// Like [`PostgresTestSchema::migrated_through`], in a database of its own.
    pub(crate) async fn migrated_through(test: &str, steps: Option<u32>) -> Option<Self> {
        use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
        use sea_orm_migration::MigratorTrait;

        let admin_url = postgres_test_url(test)?;
        let name = unique_name("tc_test_db");
        let admin = Database::connect(sea_orm::ConnectOptions::new(admin_url.clone()))
            .await
            .expect("connect to PostgreSQL test server");
        admin
            .execute(Statement::from_string(
                DbBackend::Postgres,
                format!("CREATE DATABASE {name}"),
            ))
            .await
            .expect("create isolated test database");
        admin.close().await.expect("close admin connection");
        let mut fixture = Self {
            conn: Default::default(),
            url: url_with_database(&admin_url, &name),
            admin_url,
            name,
        };
        fixture.conn = fixture.connect(4).await;
        crate::migrations::Migrator::up(&fixture.conn, steps)
            .await
            .expect("migrate isolated test database");
        Some(fixture)
    }

    /// The database's name; unique per fixture, so usable in cluster-wide
    /// names such as roles.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Another pool of `max_connections` on the same isolated database.
    pub(crate) async fn connect(&self, max_connections: u32) -> sea_orm::DatabaseConnection {
        let mut options = sea_orm::ConnectOptions::new(self.url.clone());
        options.max_connections(max_connections).sqlx_logging(false);
        sea_orm::Database::connect(options)
            .await
            .expect("connect to isolated test database")
    }

    /// A pool of `max_connections` that reaches this database through a
    /// [`DelayProxy`] with the given round-trip time.
    pub(crate) async fn connect_delayed(
        &self,
        max_connections: u32,
        round_trip: std::time::Duration,
    ) -> (sea_orm::DatabaseConnection, DelayProxy) {
        let proxy = DelayProxy::start(&self.url, round_trip);
        let mut options =
            sea_orm::ConnectOptions::new(url_through_local_port(&self.url, proxy.port));
        options.max_connections(max_connections).sqlx_logging(false);
        let conn = sea_orm::Database::connect(options)
            .await
            .expect("connect through the delay proxy");
        (conn, proxy)
    }
}

impl Drop for PostgresTestDatabase {
    fn drop(&mut self) {
        use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement};

        let (url, name) = (self.admin_url.clone(), self.name.clone());
        let dropped = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("database drop runtime")
                .block_on(async move {
                    Database::connect(ConnectOptions::new(url))
                        .await?
                        .execute(Statement::from_string(
                            DbBackend::Postgres,
                            format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
                        ))
                        .await
                        .map(|_| ())
                })
        })
        .join();
        if !matches!(dropped, Ok(Ok(()))) {
            eprintln!("failed to drop isolated test database {}", self.name);
        }
    }
}

/// `url` with its database name replaced, keeping credentials and query.
fn url_with_database(url: &str, database: &str) -> String {
    let authority_end = url
        .find("://")
        .and_then(|scheme| url[scheme + 3..].find('/').map(|slash| scheme + 3 + slash))
        .expect("the test database URL names a database");
    let query = url[authority_end..]
        .find('?')
        .map_or("", |at| &url[authority_end + at..]);
    format!("{}/{database}{query}", &url[..authority_end])
}

/// A throwaway database on the `TINYCLOUD_TEST_MYSQL_URL` server holding only
/// the tables a test creates, by hand or by running a single migration: the
/// full migrator does not run on MySQL, so these tests exercise the
/// production statements against those tables. `None` (skip) when the variable
/// is unset; CI has no MySQL service, so these run only where a developer
/// points them at a disposable server. The database is dropped with this.
pub(crate) struct MySqlTestDatabase {
    pub(crate) conn: sea_orm::DatabaseConnection,
    admin_url: String,
    url: String,
    name: String,
}

impl MySqlTestDatabase {
    pub(crate) async fn new(test: &str, ddl: &[&str]) -> Option<Self> {
        use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};

        let Some(admin_url) = std::env::var("TINYCLOUD_TEST_MYSQL_URL")
            .ok()
            .filter(|url| !url.trim().is_empty())
        else {
            eprintln!("skipping {test} (TINYCLOUD_TEST_MYSQL_URL unset)");
            return None;
        };
        let name = unique_name("tc_test_my");
        let admin = Database::connect(sea_orm::ConnectOptions::new(admin_url.clone()))
            .await
            .expect("connect to MySQL test server");
        admin
            .execute(Statement::from_string(
                DbBackend::MySql,
                format!("CREATE DATABASE {name}"),
            ))
            .await
            .expect("create isolated test database");
        admin.close().await.expect("close admin connection");
        let mut fixture = Self {
            conn: Default::default(),
            url: url_with_database(&admin_url, &name),
            admin_url,
            name,
        };
        fixture.conn = fixture.connect(4).await;
        for statement in ddl {
            fixture
                .conn
                .execute(Statement::from_string(DbBackend::MySql, *statement))
                .await
                .expect("create test table");
        }
        Some(fixture)
    }

    /// Another pool of `max_connections` on the same isolated database.
    pub(crate) async fn connect(&self, max_connections: u32) -> sea_orm::DatabaseConnection {
        let mut options = sea_orm::ConnectOptions::new(self.url.clone());
        options.max_connections(max_connections).sqlx_logging(false);
        sea_orm::Database::connect(options)
            .await
            .expect("connect to isolated test database")
    }
}

impl Drop for MySqlTestDatabase {
    fn drop(&mut self) {
        use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement};

        let (url, name) = (self.admin_url.clone(), self.name.clone());
        let dropped = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("database drop runtime")
                .block_on(async move {
                    Database::connect(ConnectOptions::new(url))
                        .await?
                        .execute(Statement::from_string(
                            DbBackend::MySql,
                            format!("DROP DATABASE IF EXISTS {name}"),
                        ))
                        .await
                        .map(|_| ())
                })
        })
        .join();
        if !matches!(dropped, Ok(Ok(()))) {
            eprintln!("failed to drop isolated test database {}", self.name);
        }
    }
}

/// Typed log events captured from the `tracing` calls a test makes.
///
/// A thread-scoped subscriber can miss events while other threads of this
/// parallel test process register the same callsites, so this installs one
/// process-wide subscriber (first use) that records the events carrying an
/// `event` field, from INFO up. Nothing else in the library's tests
/// installs a subscriber. [`capture_events`] serializes its callers, so a
/// test sees only the events of its own run.
pub(crate) mod events {
    use std::sync::{Arc, Mutex, OnceLock};
    use tracing_subscriber::{filter::LevelFilter, layer::SubscriberExt, Layer};

    #[derive(Clone, Debug)]
    pub(crate) struct CapturedEvent {
        pub(crate) level: tracing::Level,
        /// The `event` field.
        pub(crate) event: String,
        /// The log message.
        pub(crate) message: String,
        /// Every other field, rendered, for tests that look for leaked data.
        pub(crate) fields: String,
    }

    #[derive(Default)]
    struct Fields {
        event: Option<String>,
        message: String,
        others: String,
    }

    impl tracing::field::Visit for Fields {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "event" {
                self.event = Some(value.to_string());
            } else {
                self.record_debug(field, &value);
            }
        }
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.message = format!("{value:?}");
            } else {
                self.others
                    .push_str(&format!("{}={value:?} ", field.name()));
            }
        }
    }

    struct Capture(Arc<Mutex<Vec<CapturedEvent>>>);

    impl<S: tracing::Subscriber> Layer<S> for Capture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            if let Some(name) = fields.event {
                self.0.lock().unwrap().push(CapturedEvent {
                    level: *event.metadata().level(),
                    event: name,
                    message: fields.message,
                    fields: fields.others,
                });
            }
        }
    }

    static STORE: OnceLock<Arc<Mutex<Vec<CapturedEvent>>>> = OnceLock::new();
    static ONE_CAPTURE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Run `run`, and return its output with the captured WARN and ERROR
    /// events whose `event` starts with `prefix`, in order.
    pub(crate) async fn capture_events<F: std::future::Future>(
        prefix: &str,
        run: F,
    ) -> (F::Output, Vec<CapturedEvent>) {
        capture_events_from(tracing::Level::WARN, prefix, run).await
    }

    /// [`capture_events`] with every event at `level` or more severe; INFO is
    /// the least severe level recorded.
    pub(crate) async fn capture_events_from<F: std::future::Future>(
        level: tracing::Level,
        prefix: &str,
        run: F,
    ) -> (F::Output, Vec<CapturedEvent>) {
        let _alone = ONE_CAPTURE_AT_A_TIME.lock().await;
        let store = STORE.get_or_init(|| {
            let store = Arc::new(Mutex::new(Vec::new()));
            tracing::subscriber::set_global_default(
                tracing_subscriber::registry()
                    .with(Capture(store.clone()).with_filter(LevelFilter::INFO)),
            )
            .expect("another tracing subscriber is already the process default");
            store
        });
        store.lock().unwrap().clear();
        let output = run.await;
        let captured = store
            .lock()
            .unwrap()
            .drain(..)
            .filter(|event| event.level <= level && event.event.starts_with(prefix))
            .collect();
        (output, captured)
    }
}

pub(crate) mod did_resolution {
    include!("../tests/support/did_resolution.rs");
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

#[cfg(test)]
mod postgres_schema_fixture_tests {
    use std::time::Duration;

    use sea_orm::{ConnectionTrait, TransactionTrait};

    use super::PostgresTestSchema;

    // A transaction dropped without commit or rollback is rolled back by a task
    // sqlx spawns on the dropping runtime. Dropping the fixture blocks that
    // runtime's only thread, so the task cannot run and DROP SCHEMA must not
    // wait for the transaction's locks.
    #[tokio::test]
    async fn postgres_schema_drop_ends_a_transaction_left_to_drop_time_rollback() {
        let Some(fixture) = PostgresTestSchema::new(
            "postgres_schema_drop_ends_a_transaction_left_to_drop_time_rollback",
        )
        .await
        else {
            return;
        };
        let db = fixture.connect(1).await;
        let tx = db.begin().await.unwrap();
        tx.execute_unprepared("SELECT 1 FROM encryption_network FOR UPDATE")
            .await
            .unwrap();
        drop(tx);

        let (done, dropped) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(fixture);
            let _ = done.send(());
        });
        dropped.recv_timeout(Duration::from_secs(30)).expect(
            "dropping the schema fixture waits on a transaction left to drop-time rollback",
        );
    }

    // ANALYZE without a table list visits every schema, regardless of
    // search_path. A lock in our schema does not make its backend ours.
    #[tokio::test]
    async fn postgres_schema_drop_preserves_a_foreign_session_holding_a_schema_lock() {
        use sea_orm::{ConnectOptions, Database, DbBackend, Statement};

        let Some(fixture) = PostgresTestSchema::new(
            "postgres_schema_drop_preserves_a_foreign_session_holding_a_schema_lock",
        )
        .await
        else {
            return;
        };
        let schema = fixture.schema.clone();
        let mut options = ConnectOptions::new(fixture.url.clone());
        options.max_connections(2).sqlx_logging(false);
        let foreign = Database::connect(options).await.unwrap();
        let tx = foreign.begin().await.unwrap();
        tx.execute_unprepared(&format!("SELECT 1 FROM {schema}.encryption_network"))
            .await
            .unwrap();

        let (done, dropped) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(fixture);
            let _ = done.send(());
        });

        // Wait until cleanup either finishes (the bug kills our transaction)
        // or reaches DROP SCHEMA, which must wait for our live transaction.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let reached_drop: bool = foreign
                .query_one(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1) \
                     OR EXISTS (SELECT 1 FROM pg_stat_activity \
                                WHERE query = $2 AND wait_event_type = 'Lock')",
                    [
                        schema.clone().into(),
                        format!("DROP SCHEMA IF EXISTS {schema} CASCADE").into(),
                    ],
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get_by_index(0)
                .unwrap();
            if reached_drop {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "schema cleanup stalled"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let still_connected = tx.execute_unprepared("SELECT 1").await;
        let rollback = tx.rollback().await;
        dropped
            .recv_timeout(Duration::from_secs(30))
            .expect("schema cleanup must finish after the foreign lock is released");
        still_connected.expect("schema cleanup terminated another test's session");
        rollback.unwrap();
        let remaining: i64 = foreign
            .query_one(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT count(*) FROM pg_namespace WHERE nspname = $1",
                [schema.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap();
        assert_eq!(remaining, 0, "schema cleanup left its schema behind");
        foreign.close().await.unwrap();
    }
}

/// One time a session held the exclusive purge lock, as a [`DelayProxy`] saw it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PurgeLockHold {
    /// Round trips from the message that takes the lock up to and including
    /// the one that ends the transaction.
    pub(crate) round_trips: usize,
    /// The SQL texts sent in them. A statement the client already prepared on
    /// that connection is not sent again and not listed.
    pub(crate) sql: Vec<String>,
    /// From the arrival of the first of these messages at the server to the
    /// arrival of the last. Includes the wait for the lock.
    pub(crate) held: std::time::Duration,
}

/// A TCP proxy in front of the PostgreSQL test server that delivers every byte
/// half a round-trip time late in each direction, like a server a network hop
/// away. It delays without limiting throughput, and records what each session
/// sends while it holds the exclusive purge lock.
pub(crate) struct DelayProxy {
    port: u16,
    holds: std::sync::Arc<std::sync::Mutex<Vec<PurgeLockHold>>>,
}

impl DelayProxy {
    /// Starts a proxy to the server of `url` on a local port. Its threads end
    /// with their connections; the accepting one ends with the process.
    pub(crate) fn start(url: &str, round_trip: std::time::Duration) -> Self {
        let upstream = url_host_and_port(url);
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind delay proxy");
        let port = listener.local_addr().expect("delay proxy address").port();
        let holds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = holds.clone();
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let Ok(server) = std::net::TcpStream::connect(&upstream) else {
                    continue;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let (Ok(client_out), Ok(server_out)) = (client.try_clone(), server.try_clone())
                else {
                    continue;
                };
                let mut frontend = FrontendMessages::new(recorded.clone());
                delay_stream(client, server_out, round_trip / 2, move |bytes| {
                    frontend.arrived(bytes)
                });
                delay_stream(server, client_out, round_trip / 2, |_| ());
            }
        });
        Self { port, holds }
    }

    /// The holds of the exclusive purge lock that ended so far.
    pub(crate) fn holds(&self) -> Vec<PurgeLockHold> {
        self.holds.lock().expect("recorded holds").clone()
    }
}

/// Copies `from` to `to`, writing each chunk `delay` after it was read and
/// handing it to `arrived` just before.
fn delay_stream(
    mut from: std::net::TcpStream,
    mut to: std::net::TcpStream,
    delay: std::time::Duration,
    mut arrived: impl FnMut(&[u8]) + Send + 'static,
) {
    use std::io::{Read, Write};

    let (sender, receiver) = std::sync::mpsc::channel::<(std::time::Instant, Vec<u8>)>();
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 64 * 1024];
        while let Ok(read @ 1..) = from.read(&mut buffer) {
            let due = std::time::Instant::now() + delay;
            if sender.send((due, buffer[..read].to_vec())).is_err() {
                break;
            }
        }
    });
    std::thread::spawn(move || {
        for (due, bytes) in receiver {
            std::thread::sleep(due.saturating_duration_since(std::time::Instant::now()));
            arrived(&bytes);
            if to.write_all(&bytes).is_err() {
                break;
            }
        }
        let _ = to.shutdown(std::net::Shutdown::Both);
    });
}

/// Reads the PostgreSQL messages of one client connection and records the
/// exclusive purge lock holds in `holds`.
struct FrontendMessages {
    unread: Vec<u8>,
    started: bool,
    hold: Option<(std::time::Instant, PurgeLockHold)>,
    holds: std::sync::Arc<std::sync::Mutex<Vec<PurgeLockHold>>>,
}

impl FrontendMessages {
    fn new(holds: std::sync::Arc<std::sync::Mutex<Vec<PurgeLockHold>>>) -> Self {
        Self {
            unread: Vec::new(),
            started: false,
            hold: None,
            holds,
        }
    }

    fn arrived(&mut self, bytes: &[u8]) {
        self.unread.extend_from_slice(bytes);
        loop {
            // The startup message has no type byte.
            let header = usize::from(self.started);
            let Some(length) = self.unread.get(header..header + 4) else {
                return;
            };
            let length = u32::from_be_bytes(length.try_into().expect("four bytes")) as usize;
            if self.unread.len() < header + length {
                return;
            }
            let message: Vec<u8> = self.unread.drain(..header + length).collect();
            if self.started {
                self.message(message[0], &message[5..]);
            }
            self.started = true;
        }
    }

    fn message(&mut self, kind: u8, body: &[u8]) {
        let text = |bytes: &[u8]| {
            let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        };
        // Query, or Parse with its statement name first.
        let sql = match kind {
            b'Q' => Some(text(body)),
            b'P' => body
                .iter()
                .position(|b| *b == 0)
                .map(|name| text(&body[name + 1..])),
            _ => None,
        };
        if self.hold.is_none()
            && sql
                .as_deref()
                .is_some_and(|sql| sql.contains("pg_advisory_xact_lock(1413698384"))
        {
            self.hold = Some((std::time::Instant::now(), PurgeLockHold::default()));
        }
        let Some((since, hold)) = &mut self.hold else {
            return;
        };
        // The server answers a Query and a Sync, and the client waits for it.
        if matches!(kind, b'Q' | b'S') {
            hold.round_trips += 1;
        }
        let ended = sql
            .as_deref()
            .is_some_and(|sql| matches!(sql, "COMMIT" | "ROLLBACK"));
        hold.sql.extend(sql);
        if ended {
            hold.held = since.elapsed();
            let hold = std::mem::take(hold);
            self.hold = None;
            self.holds.lock().expect("recorded holds").push(hold);
        }
    }
}

/// The host and port of `url`, a database URL with an authority.
fn url_host_and_port(url: &str) -> (String, u16) {
    let authority = url
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?']).next().unwrap_or(rest))
        .expect("the test database URL has an authority");
    let host = authority.rsplit('@').next().unwrap_or(authority);
    match host.rsplit_once(':') {
        Some((host, port)) => (host.to_owned(), port.parse().expect("a port number")),
        None => (host.to_owned(), 5432),
    }
}

/// `url` pointed at `port` on this machine, without TLS.
fn url_through_local_port(url: &str, port: u16) -> String {
    let (scheme, rest) = url
        .split_once("://")
        .expect("the test database URL has a scheme");
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    let login = authority
        .rsplit_once('@')
        .map_or(String::new(), |(login, _)| format!("{login}@"));
    let separator = if tail.contains('?') { '&' } else { '?' };
    format!("{scheme}://{login}127.0.0.1:{port}{tail}{separator}sslmode=disable")
}

/// Whether this process holds a POSIX record lock on `path`, as SQLite takes
/// them. The kernel lists a lock with the descriptor that took it.
/// The list of all processes, `/proc/locks`, would not do: it is read in
/// pieces, and an entry can be missed while other locks come and go.
#[cfg(target_os = "linux")]
pub(crate) fn process_locks(path: &std::path::Path) -> bool {
    let path = path.canonicalize().unwrap();
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter(|fd| std::fs::read_link(fd.path()).is_ok_and(|file| file == path))
        .any(|fd| {
            let info = std::path::Path::new("/proc/self/fdinfo").join(fd.file_name());
            std::fs::read_to_string(info).is_ok_and(|info| info.contains("POSIX"))
        })
}

/// Runs an ignored test of this program in a process of its own, where no other
/// test disturbs what belongs to the process.
#[cfg(target_os = "linux")]
#[track_caller]
pub(crate) fn run_alone(test: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--ignored", "--test-threads=1"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
}

/// Another program that uses a database file: this test binary again, in a
/// process of its own, running [`outside_program`].
#[cfg(target_os = "linux")]
pub(crate) struct OutsideProgram {
    child: std::process::Child,
    answers: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
}

#[cfg(target_os = "linux")]
impl OutsideProgram {
    pub(crate) fn start(database: &std::path::Path) -> Self {
        use std::io::BufRead;
        use std::process::{Command, Stdio};
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "test_support::outside_program"])
            .args(["--ignored", "--nocapture", "--test-threads=1"])
            .env("TC_OUTSIDE_DATABASE", database)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let answers = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        Self { child, answers }
    }

    /// `open`, `close`, or a statement; the answer is `ok` or the error.
    pub(crate) fn tell(&mut self, command: &str) -> String {
        use std::io::Write;
        writeln!(self.child.stdin.as_mut().unwrap(), "{command}").unwrap();
        self.answers
            .by_ref()
            .map(Result::unwrap)
            .find_map(|line| Some(line.split_once("outside: ")?.1.to_owned()))
            .expect("the outside program answers")
    }
}

#[cfg(target_os = "linux")]
impl Drop for OutsideProgram {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "other tests start it as a program of its own"]
fn outside_program() {
    let Some(database) = std::env::var_os("TC_OUTSIDE_DATABASE") else {
        return;
    };
    let mut connection = None;
    for line in std::io::stdin().lines() {
        let answer = match line.unwrap().as_str() {
            "open" => rusqlite::Connection::open(&database).map(|opened| connection = Some(opened)),
            "close" => {
                connection = None;
                Ok(())
            }
            statement => connection.as_ref().unwrap().execute_batch(statement),
        };
        println!(
            "\noutside: {}",
            answer.map_or_else(
                |error| error.to_string().replace('\n', " "),
                |()| "ok".into()
            )
        );
    }
}
