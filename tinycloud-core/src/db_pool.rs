//! Connection-loss recovery for the node's shared database pool (TC-951).
//!
//! The Postgres pool no longer pings an idle connection before handing it
//! out: the database is a WAN round trip away, and that ping doubled the
//! cost of nearly every statement. A connection that the server, a proxy or
//! the network dropped while it sat idle therefore fails on its first use
//! instead of being replaced at acquire. Two mechanisms make that safe:
//!
//! - [`RecoveringConnection`] never retries a statement, a `BEGIN` or a
//!   `COMMIT` itself. It records a connection loss ([`PoolRecovery`]),
//!   tracks writes ([`track_writes`]) and reports timeouts to the overload
//!   signal. A lost connection is retried only by the one owner of the whole
//!   operation ([`crate::db_retry::retry_owner`], TC-2610), and only when
//!   nothing can have committed.
//! - [`PoolRecovery`] remembers when a connection loss was last observed.
//!   The pool's `before_acquire` hook pings an idle connection only if it
//!   was released at or before that instant, or has sat idle for at least
//!   [`IDLE_REVALIDATE_AFTER`]. Every acquisition after the first observed
//!   loss is therefore checked, and so is every connection an idle reaper
//!   (`idle_session_timeout`, a NAT or load balancer) may have closed, while
//!   a pool in normal use costs no extra round trip.
//!
//! What this does not cover: statements that had already acquired a dead
//! connection when the first loss was observed (a concurrent wave right
//! after a failover) each meet that connection. Their operation's owner
//! retries it once on a checked connection if nothing committed. A reaper
//! faster than [`IDLE_REVALIDATE_AFTER`] is covered only by the loss rule:
//! the first statement on each reaped connection fails.
//!
//! sqlx pings a connection when it is released to the pool and closes it if
//! that ping fails, so a connection is known to be live when it enters the
//! idle queue; it can only go stale while it sits there.
//!
//! A client-side deadline drops pooled statement and `BEGIN` futures before
//! an unresponsive proxy can hold them until the request deadline. On
//! PostgreSQL the driver also bounds statements inside opaque SeaORM
//! transactions, including `COMMIT`, and poisons a timed-out socket.
//! SQLite and MySQL direct transaction statements still bypass the wrapper.
//! TC-1054's TCP keepalive, `TCP_USER_TIMEOUT`, and PostgreSQL
//! [`StatementTimeouts`] provide independent server/socket bounds.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use sea_orm::{
    error::{RuntimeErr, SqlxError},
    AccessMode, ConnectionTrait, DatabaseBackend, DatabaseConnection, DatabaseTransaction, DbErr,
    ExecResult, IsolationLevel, QueryResult, Statement, TransactionError, TransactionTrait,
};

use crate::{
    db_retry::RetryPolicy,
    telemetry::{observe_db_connection_event, DbConnectionEvent},
};

/// The node's pooled database connection.
///
/// It delegates every operation to the wrapped sea-orm connection and
/// applies the connection-loss policy described in the [module docs](self).
/// It deliberately does not `Deref` to [`DatabaseConnection`]: every
/// production statement on the shared pool goes through this type, and the
/// compiler finds any code that would bypass it.
#[derive(Clone, Debug)]
pub struct RecoveringConnection {
    conn: DatabaseConnection,
    recovery: Option<Arc<PoolRecovery>>,
    statement_timeouts: Option<StatementTimeouts>,
    client_statement_timeout: Option<Duration>,
    pool_name: &'static str,
    retry_window: Option<Duration>,
}

impl RecoveringConnection {
    /// Wrap a connection whose pool has no [`PoolRecovery`] hook. Statements
    /// still get the retry policy; the pool's own acquire checks (sqlx's
    /// default pre-acquire ping on MySQL, a local file on SQLite) cover the
    /// rest.
    pub fn new(conn: DatabaseConnection) -> Self {
        Self {
            conn,
            recovery: None,
            statement_timeouts: None,
            client_statement_timeout: None,
            pool_name: "main",
            retry_window: None,
        }
    }

    /// Wrap a connection whose pool was built with
    /// [`PoolRecovery::install`] on the same `recovery`.
    pub fn with_recovery(conn: DatabaseConnection, recovery: Arc<PoolRecovery>) -> Self {
        Self {
            conn,
            recovery: Some(recovery),
            statement_timeouts: None,
            client_statement_timeout: None,
            pool_name: "main",
            retry_window: None,
        }
    }

    /// Record the `statement_timeout` policy the pool was built with, so
    /// [`Self::begin`] can scope it in [`StatementTimeoutMode::Local`].
    /// PostgreSQL only; other backends ignore it.
    pub fn with_statement_timeouts(mut self, statement_timeouts: StatementTimeouts) -> Self {
        self.statement_timeouts = Some(statement_timeouts);
        self
    }

    /// The operation budget (TC-2610, `database.retry_window_ms`): the
    /// longest an operation, its backoff and its one retry may take. A pool
    /// without it never retries.
    pub fn with_retry_window(mut self, window: Duration) -> Self {
        self.retry_window = Some(window);
        self
    }

    /// Bound each pooled operation on the client. A zero duration disables
    /// this bound; the PostgreSQL server-side statement timeout remains separate.
    pub fn with_client_statement_timeout(
        mut self,
        timeout: Duration,
        pool_name: &'static str,
    ) -> Self {
        self.client_statement_timeout = (!timeout.is_zero()).then_some(timeout);
        self.pool_name = pool_name;
        self
    }

    /// Commit an explicit transaction with the same bound as a pooled
    /// statement. A timeout is outcome-unknown: the owner must not replay
    /// non-idempotent work or report success.
    pub async fn commit_transaction(&self, transaction: DatabaseTransaction) -> Result<(), DbErr> {
        self.bound("commit", "commit", transaction.commit()).await
    }

    /// The [`RetryPolicy`] for [`crate::db_retry::retry_owner`], if a budget
    /// was set with [`Self::with_retry_window`].
    pub fn retry_policy(&self) -> Option<RetryPolicy> {
        self.retry_window.map(RetryPolicy::new)
    }

    /// The `statement_timeout` policy, when one was recorded.
    pub fn statement_timeouts(&self) -> Option<StatementTimeouts> {
        self.statement_timeouts
    }

    /// The pool's recovery state, when it has one.
    pub fn recovery(&self) -> Option<&Arc<PoolRecovery>> {
        self.recovery.as_ref()
    }

    /// The underlying sea-orm connection.
    ///
    /// This bypasses the connection-loss policy. Use it only where an API
    /// accepts nothing else and a lost connection needs no recovery: running
    /// migrations at boot (`sea-orm-migration` only accepts the raw
    /// connection, and a failure aborts startup), reading the sqlx pool's
    /// size and probing acquire latency for telemetry, and closing the pool.
    pub fn sea_orm_connection(&self) -> &DatabaseConnection {
        &self.conn
    }

    /// Record an observed connection loss.
    fn lost(&self, operation: &'static str, error: &DbErr) {
        if let Some(recovery) = &self.recovery {
            recovery.mark_lost();
        }
        observe_db_connection_event(DbConnectionEvent::Lost);
        // Never the statement text or its values (TC-961).
        tracing::warn!(
            operation,
            error_class = connection_error_class(error).unwrap_or("other"),
            "database connection lost"
        );
    }

    /// Record a failed statement: a lost connection, or a timeout that
    /// suppresses retries ([`crate::db_retry::OverloadSignal`]).
    fn observe_failure(&self, operation: &'static str, error: &DbErr) {
        if is_connection_error(error) {
            self.lost(operation, error);
        }
        crate::db_retry::note_failure(error);
    }

    /// Run one operation, dropping its future on a client-side timeout.
    /// On PostgreSQL the vendored pool discards a poisoned connection even
    /// if a later release ping gets an answer from a proxy.
    async fn run<T, F, Fut>(
        &self,
        operation: &'static str,
        kind: &'static str,
        faultable: bool,
        attempt: F,
    ) -> Result<T, DbErr>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, DbErr>>,
    {
        let result = match fault::take(faultable) {
            Some(error) => Err(error),
            None => self.bound(kind, operation, attempt()).await,
        };
        if let Err(error) = &result {
            self.observe_failure(operation, error);
        }
        result
    }

    async fn bound<T>(
        &self,
        kind: &'static str,
        operation: &'static str,
        attempt: impl Future<Output = Result<T, DbErr>>,
    ) -> Result<T, DbErr> {
        let Some(limit) = self.client_statement_timeout else {
            return attempt.await;
        };
        let began = Instant::now();
        match tokio::time::timeout(limit, sqlx_core::pool::close_on_cancel(attempt)).await {
            Ok(result) => result,
            Err(_) => {
                observe_db_connection_event(DbConnectionEvent::ClientStatementTimedOut);
                tracing::warn!(
                    event = "db_client_statement_timeout",
                    pool = self.pool_name,
                    statement_kind = kind,
                    operation,
                    elapsed_ms = began.elapsed().as_millis() as u64,
                    "database client statement timed out"
                );
                Err(DbErr::Custom(
                    if kind == "commit" {
                        CLIENT_COMMIT_TIMEOUT
                    } else {
                        CLIENT_STATEMENT_TIMEOUT
                    }
                    .into(),
                ))
            }
        }
    }

    /// [`Self::run`] for a statement that the attempt consumes; a write is
    /// tracked for [`track_writes`].
    async fn run_statement<T, F, Fut>(
        &self,
        operation: &'static str,
        stmt: Statement,
        attempt: F,
    ) -> Result<T, DbErr>
    where
        F: FnOnce(Statement) -> Fut,
        Fut: Future<Output = Result<T, DbErr>>,
    {
        let read_only = is_read_only_statement(&stmt.sql);
        let kind = statement_kind(&stmt.sql);
        let in_flight = InFlightWrite::arm(!read_only);
        let result = match fault::take(read_only) {
            Some(error) => Err(error),
            None => self.bound(kind, operation, attempt(stmt)).await,
        };
        if let Err(error) = &result {
            self.observe_failure(operation, error);
        }
        in_flight.disarm();
        if !read_only {
            note_write_outcome(&result);
        }
        result
    }

    /// Run a trusted, internally generated SQLite SELECT with a built-in that
    /// is outside the generic read-only statement classifier.
    #[cfg(feature = "sqlite")]
    pub(crate) async fn query_one_sqlite_read(
        &self,
        stmt: Statement,
    ) -> Result<Option<QueryResult>, DbErr> {
        self.run("query", "select", true, || self.conn.query_one(stmt))
            .await
    }

    /// Run one bounded read on a checked-out SQLite connection. The operation
    /// may finish after cancellation, but it does not yield a cursor, snapshot
    /// or connection to the caller.
    #[cfg(feature = "sqlite")]
    pub(crate) async fn sqlite_read<T: Send + 'static>(
        &self,
        read: impl FnOnce(&mut rusqlite::Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, DbErr> {
        struct AbortQueued(tokio::task::AbortHandle);
        impl Drop for AbortQueued {
            fn drop(&mut self) {
                self.0.abort();
            }
        }

        let sqlx_err = |error| DbErr::Query(RuntimeErr::SqlxError(error));
        let sqlite_err =
            |error: rusqlite::Error| DbErr::Query(RuntimeErr::Internal(error.to_string()));
        self.run("query", "select", true, || async move {
            let mut connection = self
                .conn
                .get_sqlite_connection_pool()
                .acquire()
                .await
                .map_err(sqlx_err)?;
            let runtime = tokio::runtime::Handle::current();
            let mut timer = sqlx_core::request_telemetry::QueryTimer::new();
            timer.pause();
            let work = tokio::task::spawn_blocking(move || {
                let mut handle = runtime
                    .block_on(connection.lock_handle())
                    .map_err(sqlx_err)?;
                // SAFETY: SQLx parks its worker until `handle` is dropped.
                // rusqlite borrows the same bundled SQLite handle without
                // owning it, and all statements and blobs die before it.
                let mut db =
                    unsafe { rusqlite::Connection::from_handle(handle.as_raw_handle().as_ptr()) }
                        .map_err(sqlite_err)?;
                timer.resume();
                read(&mut db).map_err(sqlite_err)
            });
            let _abort = AbortQueued(work.abort_handle());
            work.await
                .map_err(|error| DbErr::Custom(error.to_string()))?
        })
        .await
    }

    /// Pre-upload authorization and orphan registration share one connection.
    /// Reserve SQLite's database writer before authorization reads, just like
    /// the other write paths: a separate collector connection must not commit
    /// after our snapshot and turn registration into SQLITE_BUSY_SNAPSHOT.
    /// This transaction changes only retryable candidate metadata and commits
    /// before blob persistence, so its uncertain outcome cannot mean a
    /// user-visible KV write committed.
    pub(crate) async fn begin_preparatory(&self) -> Result<DatabaseTransaction, DbErr> {
        let transaction = self
            .run("begin_preparatory", "begin", true, || {
                crate::db::begin_write_transaction(&self.conn, None)
            })
            .await?;
        // A read-write transaction: a loss after this point is uncertain.
        note_transaction_began();
        self.scope_local_timeout(transaction).await
    }
}

impl RecoveringConnection {
    /// Apply [`StatementTimeoutMode::Local`] to a transaction just begun.
    async fn scope_local_timeout(
        &self,
        transaction: DatabaseTransaction,
    ) -> Result<DatabaseTransaction, DbErr> {
        if let Some(timeouts) = self.statement_timeouts {
            if timeouts.mode == StatementTimeoutMode::Local
                && timeouts.is_enabled()
                && self.conn.get_database_backend() == DatabaseBackend::Postgres
            {
                self.bound(
                    "other",
                    "set_local_timeout",
                    transaction.execute_unprepared(&set_local_statement_timeout(timeouts.base)),
                )
                .await?;
            }
        }
        Ok(transaction)
    }
}

/// How the node's PostgreSQL pool applies `statement_timeout` (TC-1054).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum StatementTimeoutMode {
    /// `SET statement_timeout` once per connection, when the pool opens it.
    /// It costs no round trip per request and covers every statement,
    /// autocommit ones included. Behind a transaction-pooling proxy
    /// (PgBouncer, PlanetScale PSBouncer) the `SET` lands on whichever server
    /// connection served it, so coverage is best-effort there and the setting
    /// can reach other clients of the proxy. The migrations' exemption
    /// ([`EXEMPT_STATEMENT_TIMEOUT`]) uses `SET LOCAL` and stays inside its
    /// transaction.
    #[default]
    Session,
    /// `SET LOCAL statement_timeout` at the start of every explicit
    /// transaction: safe under transaction pooling, but one more round trip
    /// per transaction, and autocommit statements get no timeout.
    Local,
    /// No statement timeout.
    Off,
}

/// The PostgreSQL `statement_timeout` policy of the node's pool (TC-1054).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementTimeouts {
    pub mode: StatementTimeoutMode,
    /// The timeout of every statement. Zero disables it, like
    /// [`StatementTimeoutMode::Off`].
    pub base: Duration,
}

impl StatementTimeouts {
    fn is_enabled(&self) -> bool {
        self.mode != StatementTimeoutMode::Off && !self.base.is_zero()
    }

    /// The statement to run on each new connection, in
    /// [`StatementTimeoutMode::Session`].
    pub fn session_statement(&self) -> Option<String> {
        (self.mode == StatementTimeoutMode::Session && self.is_enabled())
            .then(|| format!("SET statement_timeout = {}", millis(self.base)))
    }
}

/// Lift the statement timeout for the rest of the current transaction. Run
/// first in the transaction that applies the schema migrations: a migration
/// or a backfill may run for minutes.
pub const EXEMPT_STATEMENT_TIMEOUT: &str = "SET LOCAL statement_timeout = 0";

/// Fixed error marker: no statement text or bind values enter error reporting.
pub const CLIENT_STATEMENT_TIMEOUT: &str = "client_statement_timeout";
/// A separate marker for an uncertain PostgreSQL COMMIT, including one made
/// directly on a SeaORM transaction without a [`track_writes`] scope.
pub const CLIENT_COMMIT_TIMEOUT: &str = "client_commit_timeout";

fn is_driver_timeout(error: &DbErr, marker: &str) -> bool {
    match error {
        DbErr::Conn(RuntimeErr::SqlxError(SqlxError::Io(io)))
        | DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Io(io)))
        | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Io(io))) => {
            io.kind() == std::io::ErrorKind::TimedOut && io.to_string() == marker
        }
        _ => false,
    }
}

/// A fixed client deadline marker, either from the pool wrapper or the
/// PostgreSQL driver. Other socket timeouts remain connection errors.
pub fn is_client_statement_timeout(error: &DbErr) -> bool {
    matches!(error, DbErr::Custom(marker) if marker == CLIENT_STATEMENT_TIMEOUT)
        || is_driver_timeout(error, CLIENT_STATEMENT_TIMEOUT)
}

/// A client-side COMMIT timeout, whether raised by the pooled wrapper or the
/// PostgreSQL driver; its outcome is unknown even without write tracking.
pub fn is_client_commit_timeout(error: &DbErr) -> bool {
    matches!(error, DbErr::Custom(marker) if marker == CLIENT_COMMIT_TIMEOUT)
        || is_driver_timeout(error, CLIENT_COMMIT_TIMEOUT)
}

/// Driver callback for transaction statements that bypass `RecoveringConnection`.
/// The caller supplies fixed pool and statement labels, never SQL or binds.
pub fn observe_driver_client_timeout(pool: &'static str, kind: &'static str, elapsed_ms: u64) {
    observe_db_connection_event(DbConnectionEvent::ClientStatementTimedOut);
    crate::db_retry::stamp_overload("statement_timeout");
    tracing::warn!(
        event = "db_client_statement_timeout",
        pool,
        statement_kind = kind,
        elapsed_ms,
        "database client statement timed out"
    );
}

fn statement_kind(sql: &str) -> &'static str {
    let first = sql
        .trim_start()
        .split(|c: char| !c.is_ascii_alphabetic())
        .next();
    match first {
        Some(word) if word.eq_ignore_ascii_case("SELECT") => "select",
        Some(word) if word.eq_ignore_ascii_case("INSERT") => "insert",
        Some(word) if word.eq_ignore_ascii_case("UPDATE") => "update",
        Some(word) if word.eq_ignore_ascii_case("DELETE") => "delete",
        Some(word) if word.eq_ignore_ascii_case("BEGIN") => "begin",
        Some(word) if word.eq_ignore_ascii_case("COMMIT") => "commit",
        _ => "other",
    }
}

fn set_local_statement_timeout(timeout: Duration) -> String {
    format!("SET LOCAL statement_timeout = {}", millis(timeout))
}

/// A PostgreSQL duration in milliseconds, at least 1 (0 would disable it).
fn millis(timeout: Duration) -> u128 {
    timeout.as_millis().max(1)
}

/// Whether `error` is worth retrying a little later: the connection was lost,
/// the pool had none to give, the statement was cancelled (57014, which a
/// `statement_timeout` raises), or the transaction lost a serialization race
/// or deadlock (40001, 40P01). Whether the client may retry also depends on
/// whether a write may have taken effect ([`classify_failure`], TC-1054).
pub fn is_transient_error(error: &DbErr) -> bool {
    transient_error_class(error).is_some()
}

/// The class of a [transient](is_transient_error) error, safe to log
/// (TC-961), or `None` for any other error.
pub fn transient_error_class(error: &DbErr) -> Option<&'static str> {
    if is_client_statement_timeout(error) || is_client_commit_timeout(error) {
        return Some("statement_timeout");
    }
    if let Some(class) = connection_error_class(error) {
        return Some(class);
    }
    if matches!(error, DbErr::ConnectionAcquire(_)) {
        return Some("pool_acquire");
    }
    let (DbErr::Conn(RuntimeErr::SqlxError(SqlxError::Database(error)))
    | DbErr::Exec(RuntimeErr::SqlxError(SqlxError::Database(error)))
    | DbErr::Query(RuntimeErr::SqlxError(SqlxError::Database(error)))) = error
    else {
        return None;
    };
    match error.code().as_deref() {
        Some("57014") => Some("sqlstate_57014"),
        Some("40001") => Some("sqlstate_40001"),
        Some("40P01") => Some("sqlstate_40P01"),
        _ => None,
    }
}

impl From<DatabaseConnection> for RecoveringConnection {
    fn from(conn: DatabaseConnection) -> Self {
        Self::new(conn)
    }
}

#[async_trait::async_trait]
impl ConnectionTrait for RecoveringConnection {
    fn get_database_backend(&self) -> DatabaseBackend {
        self.conn.get_database_backend()
    }

    async fn execute(&self, stmt: Statement) -> Result<ExecResult, DbErr> {
        self.run_statement("execute", stmt, |stmt| self.conn.execute(stmt))
            .await
    }

    async fn execute_unprepared(&self, sql: &str) -> Result<ExecResult, DbErr> {
        let read_only = is_read_only_statement(sql);
        let in_flight = InFlightWrite::arm(!read_only);
        let result = self
            .run("execute", statement_kind(sql), read_only, || {
                self.conn.execute_unprepared(sql)
            })
            .await;
        in_flight.disarm();
        if !read_only {
            note_write_outcome(&result);
        }
        result
    }

    async fn query_one(&self, stmt: Statement) -> Result<Option<QueryResult>, DbErr> {
        self.run_statement("query", stmt, |stmt| self.conn.query_one(stmt))
            .await
    }

    async fn query_all(&self, stmt: Statement) -> Result<Vec<QueryResult>, DbErr> {
        self.run_statement("query", stmt, |stmt| self.conn.query_all(stmt))
            .await
    }

    fn support_returning(&self) -> bool {
        self.conn.support_returning()
    }

    fn is_mock_connection(&self) -> bool {
        self.conn.is_mock_connection()
    }
}

#[async_trait::async_trait]
impl TransactionTrait for RecoveringConnection {
    /// `BEGIN` runs once; a lost connection is retried by the operation's
    /// owner ([`crate::db_retry::retry_owner`]), which knows nothing
    /// committed. In [`StatementTimeoutMode::Local`] the transaction then
    /// sets its `statement_timeout` (one more round trip).
    async fn begin(&self) -> Result<DatabaseTransaction, DbErr> {
        let transaction = self
            .run("begin", "begin", true, || self.conn.begin())
            .await?;
        // The opaque SeaORM transaction bypasses this pooled-operation bound.
        note_transaction_began();
        self.scope_local_timeout(transaction).await
    }

    async fn begin_with_config(
        &self,
        isolation_level: Option<IsolationLevel>,
        access_mode: Option<AccessMode>,
    ) -> Result<DatabaseTransaction, DbErr> {
        let transaction = self
            .run("begin", "begin", true, || {
                self.conn.begin_with_config(isolation_level, access_mode)
            })
            .await?;
        if access_mode != Some(AccessMode::ReadOnly) {
            note_transaction_began();
            if let Some(error) = fault::take_after_begin() {
                return Err(error);
            }
        }
        self.scope_local_timeout(transaction).await
    }

    /// sea-orm's `transaction`, on top of [`Self::begin`]. The
    /// callback runs exactly once.
    async fn transaction<F, T, E>(&self, callback: F) -> Result<T, TransactionError<E>>
    where
        F: for<'c> FnOnce(
                &'c DatabaseTransaction,
            ) -> Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'c>>
            + Send,
        T: Send,
        E: std::fmt::Display + std::fmt::Debug + Send,
    {
        let transaction = self.begin().await.map_err(TransactionError::Connection)?;
        run_transaction(self, transaction, callback).await
    }

    async fn transaction_with_config<F, T, E>(
        &self,
        callback: F,
        isolation_level: Option<IsolationLevel>,
        access_mode: Option<AccessMode>,
    ) -> Result<T, TransactionError<E>>
    where
        F: for<'c> FnOnce(
                &'c DatabaseTransaction,
            ) -> Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'c>>
            + Send,
        T: Send,
        E: std::fmt::Display + std::fmt::Debug + Send,
    {
        let transaction = self
            .begin_with_config(isolation_level, access_mode)
            .await
            .map_err(TransactionError::Connection)?;
        run_transaction(self, transaction, callback).await
    }
}

/// sea-orm's `DatabaseTransaction::run` (crate-private there): commit when
/// the callback succeeds, roll back when it fails, and report a failed
/// commit or rollback as a connection error.
async fn run_transaction<F, T, E>(
    conn: &RecoveringConnection,
    transaction: DatabaseTransaction,
    callback: F,
) -> Result<T, TransactionError<E>>
where
    F: for<'c> FnOnce(
            &'c DatabaseTransaction,
        ) -> Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'c>>
        + Send,
    T: Send,
    E: std::fmt::Display + std::fmt::Debug + Send,
{
    let result = callback(&transaction)
        .await
        .map_err(TransactionError::Transaction);
    if result.is_ok() {
        conn.bound("commit", "commit", transaction.commit())
            .await
            .map_err(TransactionError::Connection)?;
    } else {
        conn.bound("other", "rollback", transaction.rollback())
            .await
            .map_err(TransactionError::Connection)?;
    }
    result
}

/// How long a pooled connection may sit idle before the acquire hook
/// checks it regardless of losses: idle reapers (PostgreSQL's
/// `idle_session_timeout`, NAT and load-balancer timeouts) close
/// connections without any statement observing it. In normal use the
/// webhook dispatcher's 1 Hz poll and request traffic rotate through the
/// FIFO idle queue, so a connection is reused within seconds and this
/// never fires.
pub const IDLE_REVALIDATE_AFTER: Duration = Duration::from_secs(60);

/// Pool-wide record of the last observed connection loss (TC-951).
///
/// A pool built with [`PoolRecovery::install`] pings an idle connection
/// before handing it out only if the connection was released to the pool at
/// or before the last loss that [`RecoveringConnection`] observed, or has
/// been idle for at least the idle threshold ([`IDLE_REVALIDATE_AFTER`]). A
/// failed ping makes sqlx close that connection and open a new one in its
/// place.
#[derive(Debug)]
pub struct PoolRecovery {
    origin: Instant,
    idle_revalidate_after: Duration,
    /// Nanoseconds after `origin` of the last observed loss, plus one; zero
    /// means no loss has been observed.
    lost_at: AtomicU64,
    losses: AtomicU64,
    revalidations: AtomicU64,
    revalidation_failures: AtomicU64,
}

/// Counters a [`PoolRecovery`] has accumulated since it was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolRecoveryStats {
    /// Statements or `BEGIN`s that failed with a connection-class error.
    pub losses: u64,
    /// Idle connections pinged by the acquire hook.
    pub revalidations: u64,
    /// Of those, the ones whose ping failed and that were closed.
    pub revalidation_failures: u64,
}

impl Default for PoolRecovery {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            idle_revalidate_after: IDLE_REVALIDATE_AFTER,
            lost_at: AtomicU64::new(0),
            losses: AtomicU64::new(0),
            revalidations: AtomicU64::new(0),
            revalidation_failures: AtomicU64::new(0),
        }
    }
}

impl PoolRecovery {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// A recovery state with a different idle threshold than
    /// [`IDLE_REVALIDATE_AFTER`]. Tests only: they cannot wait a minute.
    pub fn with_idle_revalidation(idle_revalidate_after: Duration) -> Arc<Self> {
        Arc::new(Self {
            idle_revalidate_after,
            ..Self::default()
        })
    }

    /// Record that a connection of this pool was found dead now.
    pub fn mark_lost(&self) {
        self.losses.fetch_add(1, Ordering::Relaxed);
        let now = u64::try_from(self.origin.elapsed().as_nanos())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1);
        self.lost_at.fetch_max(now, Ordering::AcqRel);
    }

    /// Whether a connection that has been idle for `idle_for` may be dead:
    /// it was released at or before the last observed loss, or it has been
    /// idle long enough for an idle reaper to have closed it.
    pub fn needs_revalidation(&self, idle_for: Duration) -> bool {
        if idle_for >= self.idle_revalidate_after {
            return true;
        }
        let lost_at = self.lost_at.load(Ordering::Acquire);
        if lost_at == 0 {
            return false;
        }
        let lost_at = Duration::from_nanos(lost_at - 1);
        match self.origin.elapsed().checked_sub(idle_for) {
            Some(released_at) => released_at <= lost_at,
            // Released before this pool's recovery state existed.
            None => true,
        }
    }

    pub fn stats(&self) -> PoolRecoveryStats {
        PoolRecoveryStats {
            losses: self.losses.load(Ordering::Relaxed),
            revalidations: self.revalidations.load(Ordering::Relaxed),
            revalidation_failures: self.revalidation_failures.load(Ordering::Relaxed),
        }
    }

    /// Add the re-validation hook to a Postgres pool's options. The options
    /// must keep `test_before_acquire(false)`; this hook replaces that
    /// unconditional ping.
    #[cfg(feature = "postgres")]
    pub fn install(
        self: &Arc<Self>,
        options: sea_orm::sqlx::pool::PoolOptions<sea_orm::sqlx::Postgres>,
    ) -> sea_orm::sqlx::pool::PoolOptions<sea_orm::sqlx::Postgres> {
        use sea_orm::sqlx::Connection;

        let recovery = Arc::clone(self);
        options.before_acquire(move |conn, meta| {
            if !recovery.needs_revalidation(meta.idle_for) {
                return Box::pin(KeepConnection);
            }
            let recovery = Arc::clone(&recovery);
            Box::pin(async move {
                recovery.revalidations.fetch_add(1, Ordering::Relaxed);
                observe_db_connection_event(DbConnectionEvent::Revalidated);
                match conn.ping().await {
                    Ok(()) => Ok(true),
                    Err(error) => {
                        // sqlx closes the connection and opens a new one in its place.
                        recovery
                            .revalidation_failures
                            .fetch_add(1, Ordering::Relaxed);
                        observe_db_connection_event(DbConnectionEvent::RevalidationFailed);
                        Err(error)
                    }
                }
            })
        })
    }
}

/// The acquire hook's verdict for a connection that needs no check. It is
/// zero-sized, so the steady-state hook boxes it without allocating.
#[cfg(feature = "postgres")]
struct KeepConnection;

#[cfg(feature = "postgres")]
impl Future for KeepConnection {
    type Output = Result<bool, sea_orm::sqlx::Error>;

    fn poll(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
        std::task::Poll::Ready(Ok(true))
    }
}

/// Whether `error` means the connection it ran on is gone, so the statement
/// may never have reached the server or its result was lost.
///
/// Pool exhaustion (`PoolTimedOut`) and a closed pool (`PoolClosed`, which
/// sea-orm reports as `ConnectionAcquire(ConnectionClosed)`) are not: a
/// retry cannot help, and neither are serialization failures and deadlocks
/// (40001, 40P01), which the routes already answer with 503.
pub fn is_connection_error(error: &DbErr) -> bool {
    connection_error_class(error).is_some()
}

pub(crate) fn connection_error_class(error: &DbErr) -> Option<&'static str> {
    if is_client_statement_timeout(error) || is_client_commit_timeout(error) {
        return None;
    }
    let (DbErr::Conn(RuntimeErr::SqlxError(error))
    | DbErr::Exec(RuntimeErr::SqlxError(error))
    | DbErr::Query(RuntimeErr::SqlxError(error))) = error
    else {
        return None;
    };
    match error {
        SqlxError::Io(_) => Some("io"),
        SqlxError::Tls(_) => Some("tls"),
        SqlxError::Protocol(_) => Some("protocol"),
        SqlxError::WorkerCrashed => Some("worker_crashed"),
        SqlxError::Database(error) => match error.code().as_deref() {
            // The server ended this session (PostgreSQL 16 errcodes):
            // 57P01 admin_shutdown, 57P02 crash_shutdown, 57P03
            // cannot_connect_now, 57P04 database_dropped, 57P05
            // idle_session_timeout, and 25P03
            // idle_in_transaction_session_timeout. Not 57014
            // (query_canceled) or 57000: the session survives those.
            Some("57P01") => Some("sqlstate_57P01"),
            Some("57P02") => Some("sqlstate_57P02"),
            Some("57P03") => Some("sqlstate_57P03"),
            Some("57P04") => Some("sqlstate_57P04"),
            Some("57P05") => Some("sqlstate_57P05"),
            Some("25P03") => Some("sqlstate_25P03"),
            // Class 08: connection exception.
            Some(code) if code.starts_with("08") => Some("sqlstate_08"),
            _ => None,
        },
        _ => None,
    }
}

/// What one [`track_writes`] scope has seen.
#[derive(Debug, Default)]
pub(crate) struct WriteState {
    applied: AtomicBool,
    explicit_transaction: AtomicBool,
}

impl WriteState {
    /// A write may have taken effect.
    pub(crate) fn applied(&self) -> bool {
        self.applied.load(Ordering::SeqCst)
    }

    /// An explicit transaction began, so a `COMMIT` may be on the wire.
    pub(crate) fn explicit_transaction(&self) -> bool {
        self.explicit_transaction.load(Ordering::SeqCst)
    }
}

tokio::task_local! {
    /// Set within [`track_writes`] once a write may have taken effect.
    pub(crate) static WRITE_MAY_HAVE_APPLIED: Arc<WriteState>;
}

/// Run `operation` and report whether any write it issued through a
/// [`RecoveringConnection`] may have taken effect: an explicit read-write
/// transaction was begun (its statements and `COMMIT` are not observed
/// individually), or a write statement succeeded, lost its connection, or
/// reached the client deadline before its result arrived. A write the server
/// refused (a server statement timeout, a constraint) or that never got a
/// connection does not count.
///
/// The routes use it to tell a failure that is safe to retry from one whose
/// outcome is unknown ([`classify_failure`], TC-1054).
pub fn track_writes<F: Future>(operation: F) -> impl Future<Output = (F::Output, bool)> {
    // Boxed before the scope future is built: the operations tracked are
    // whole request handlers, and holding one inline in every caller's
    // state overflows the test threads' stacks in debug builds.
    let operation = Box::pin(operation);
    WRITE_MAY_HAVE_APPLIED.scope(Arc::new(WriteState::default()), async move {
        let output = operation.await;
        (output, WRITE_MAY_HAVE_APPLIED.with(|state| state.applied()))
    })
}

fn note_write_may_have_applied() {
    let _ = WRITE_MAY_HAVE_APPLIED.try_with(|state| state.applied.store(true, Ordering::SeqCst));
}

/// An explicit read-write transaction began: from here on a write may take
/// effect, and a client timeout inside the transaction has an unknown outcome.
pub(crate) fn note_transaction_began() {
    let _ = WRITE_MAY_HAVE_APPLIED.try_with(|state| {
        state.applied.store(true, Ordering::SeqCst);
        state.explicit_transaction.store(true, Ordering::SeqCst);
    });
}

#[cfg(test)]
pub(crate) fn note_write_outcome_for_tests<T>(result: &Result<T, DbErr>) {
    note_write_outcome(result);
}

#[cfg(test)]
pub(crate) fn arm_in_flight_write() -> InFlightWrite {
    InFlightWrite::arm(true)
}

/// Record a write statement's result for [`track_writes`].
fn note_write_outcome<T>(result: &Result<T, DbErr>) {
    match result {
        Ok(_) => note_write_may_have_applied(),
        Err(error)
            if is_connection_error(error)
                || is_client_statement_timeout(error)
                || is_client_commit_timeout(error) =>
        {
            note_write_may_have_applied()
        }
        Err(_) => {}
    }
}

/// A write statement that may already be on the wire (TC-1274).
///
/// Dropping the statement's future does not cancel it on the server: the
/// released connection is only pinged, which waits for the statement to
/// finish, so an autocommit write dropped by a timeout can still commit. If
/// the future is dropped before its result arrives, the guard notes the write
/// as possibly applied, so [`track_writes`] reports an unknown outcome
/// instead of a safe retry.
pub(crate) struct InFlightWrite {
    armed: bool,
}

impl InFlightWrite {
    fn arm(write: bool) -> Self {
        Self { armed: write }
    }

    /// The result arrived; [`note_write_outcome`] classifies it.
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightWrite {
    fn drop(&mut self) {
        if self.armed {
            note_write_may_have_applied();
        }
    }
}

/// Fault injection for the tests of what an operation does when its
/// connection is lost (TC-2346). SQLite has no connection to lose, so a
/// test scopes a [`fault::Plan`] around a request: while the request runs
/// inside [`track_writes`], its next read-only statements and `BEGIN`s fail
/// with the plan's error, as they would on a dead connection, and pass
/// through the pool wrapper's own retry policy and the write tracker like
/// any real loss. Never part of a production build (`test-util`).
#[cfg(feature = "test-util")]
pub mod fault {
    use std::future::Future;
    use std::sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    };

    use sea_orm::DbErr;

    tokio::task_local! {
        static PLAN: Plan;
    }

    /// Fails the next `count` read-only statements or `BEGIN`s, then passes
    /// everything through. Two failures defeat the pool wrapper's one
    /// statement retry, so the operation itself fails.
    #[derive(Clone)]
    pub struct Plan {
        remaining: Arc<AtomicU32>,
        after_begin: Arc<AtomicU32>,
        injected: Arc<AtomicU32>,
        error: fn() -> DbErr,
    }

    impl Plan {
        pub fn new(count: u32, error: fn() -> DbErr) -> Self {
            Self {
                remaining: Arc::new(AtomicU32::new(count)),
                after_begin: Arc::default(),
                injected: Arc::default(),
                error,
            }
        }

        /// Also fail the next `count` read-write transactions right after
        /// their `BEGIN` succeeded: the transaction began on the server and
        /// the connection is then lost, so a write may have applied.
        pub fn after_begin(self, count: u32) -> Self {
            self.after_begin.store(count, Ordering::SeqCst);
            self
        }

        /// How many failures have been injected so far.
        pub fn injected(&self) -> u32 {
            self.injected.load(Ordering::SeqCst)
        }

        /// Run `future` with this plan in force.
        pub async fn scope<F: Future>(&self, future: F) -> F::Output {
            PLAN.scope(self.clone(), future).await
        }
    }

    /// The next injected failure, if a plan is in force, the caller is inside
    /// [`super::track_writes`] and `retryable` (a read or a `BEGIN`).
    pub(super) fn take(retryable: bool) -> Option<DbErr> {
        if !retryable || super::WRITE_MAY_HAVE_APPLIED.try_with(|_| ()).is_err() {
            return None;
        }
        PLAN.try_with(|plan| {
            plan.remaining
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .ok()
                .map(|_| {
                    plan.injected.fetch_add(1, Ordering::SeqCst);
                    (plan.error)()
                })
        })
        .ok()
        .flatten()
    }

    /// The failure to inject right after a read-write `BEGIN` succeeded, if
    /// a plan asks for one ([`Plan::after_begin`]).
    pub(super) fn take_after_begin() -> Option<DbErr> {
        if super::WRITE_MAY_HAVE_APPLIED.try_with(|_| ()).is_err() {
            return None;
        }
        PLAN.try_with(|plan| {
            plan.after_begin
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .ok()
                .map(|_| {
                    plan.injected.fetch_add(1, Ordering::SeqCst);
                    (plan.error)()
                })
        })
        .ok()
        .flatten()
    }
}

#[cfg(not(feature = "test-util"))]
mod fault {
    use sea_orm::DbErr;

    #[inline(always)]
    pub(super) fn take(_retryable: bool) -> Option<DbErr> {
        None
    }

    #[inline(always)]
    pub(super) fn take_after_begin() -> Option<DbErr> {
        None
    }
}

/// How a [transient](is_transient_error) failure of an operation may be
/// reported to its client (TC-1054).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransientFailure {
    /// No write of the operation can have taken effect: the pool had no
    /// connection to give, a connection was lost before any write was
    /// sent, the operation only read, or the server refused an autocommit
    /// statement (statement timeout, serialization failure, deadlock). A
    /// fresh attempt is safe.
    Retryable,
    /// A write may have committed before the failure: its connection was
    /// lost after the write or `COMMIT` was sent, or any transient failure
    /// came after a read-write transaction began (even a refused
    /// statement, which aborts it: the statements and `COMMIT` of a
    /// transaction are not observed one by one). The client must read the
    /// state back before deciding to retry.
    OutcomeUnknown,
}

/// Classify `error`, the failure of an operation that may have written
/// (`write_may_have_applied`, from [`track_writes`]), or `None` when it is
/// not transient.
pub fn classify_failure(error: &DbErr, write_may_have_applied: bool) -> Option<TransientFailure> {
    is_transient_error(error).then_some(
        if write_may_have_applied || is_client_commit_timeout(error) {
            TransientFailure::OutcomeUnknown
        } else {
            TransientFailure::Retryable
        },
    )
}

/// Keywords that make a statement unsafe to run twice, wherever they occur
/// as a bare word.
const WRITE_KEYWORDS: [&str; 5] = ["INSERT", "UPDATE", "DELETE", "MERGE", "INTO"];

/// The only bare words a read-only statement may put directly before `(`:
/// SQL keywords that open a subquery, a list or a grouping, and the pure
/// built-in aggregates and functions the node's generated SQL uses. A call
/// of anything else (`nextval`, `setval`, `pg_advisory_lock`,
/// `pg_terminate_backend`, `set_config`, `lo_*`, a user-defined function)
/// may have side effects, so it makes the statement non-retryable.
const CALL_ALLOWLIST: [&str; 37] = [
    // keywords
    "SELECT",
    "FROM",
    "WHERE",
    "AND",
    "OR",
    "NOT",
    "IN",
    "EXISTS",
    "ANY",
    "ALL",
    "SOME",
    "AS",
    "ON",
    "USING",
    "JOIN",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "VALUES",
    "BY",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "WHEN",
    "THEN",
    "ELSE",
    "IS",
    "LIKE",
    // pure built-ins
    "COUNT",
    "MAX",
    "MIN",
    "SUM",
    "AVG",
    "COALESCE",
    "LOWER",
    "UPPER",
    "SUBSTR",
];

#[derive(Debug, PartialEq, Eq)]
enum Token<'a> {
    /// An unquoted word: a keyword, an identifier, a number or `$n`.
    Word(&'a str),
    /// A double-quoted identifier.
    Quoted,
    Punct(u8),
}

/// Split `sql` into tokens, or `None` for an unterminated quoted
/// identifier. The caller has already rejected string literals, comments
/// and non-ASCII text.
fn tokens(sql: &str) -> Option<Vec<Token<'_>>> {
    let bytes = sql.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte.is_ascii_whitespace() {
            i += 1;
        } else if byte == b'"' {
            i += 1;
            loop {
                match bytes.get(i) {
                    None => return None,
                    Some(b'"') if bytes.get(i + 1) == Some(&b'"') => i += 2,
                    Some(b'"') => break,
                    Some(_) => i += 1,
                }
            }
            i += 1;
            tokens.push(Token::Quoted);
        } else if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            tokens.push(Token::Word(&sql[start..i]));
        } else {
            tokens.push(Token::Punct(byte));
            i += 1;
        }
    }
    Some(tokens)
}

/// Whether running `sql` a second time cannot change the database.
///
/// Deliberately conservative: anything it cannot prove harmless is "no",
/// and a wrong "no" only costs a retry. True only when all of these hold:
///
/// - the text is ASCII, with no `;` (anywhere, even in a literal), no
///   comment (`--`, `/*`), no string literal or dollar quote (`'`, `$` not
///   followed by a digit), no `&` (`U&"..."` identifiers), no `\`, no
///   `::` cast (which could run a user-defined cast), and no backtick or
///   square bracket (MySQL and SQLite quoted identifiers, which the
///   tokenizer does not model, so a quoted call there could slip through);
/// - the first token is `SELECT` or `WITH`;
/// - no bare `INSERT`, `UPDATE` (also `FOR UPDATE`), `DELETE`, `MERGE` or
///   `INTO` (`SELECT ... INTO` creates a table);
/// - every `(` follows punctuation, a word in [`CALL_ALLOWLIST`] that is not
///   qualified (`schema.count(` is a different function), or a quoted
///   identifier right after `WITH` or `WITH RECURSIVE` (a CTE's column
///   list). A quoted name anywhere else before `(` may be a call.
///   Whitespace between a name and `(` changes nothing.
pub fn is_read_only_statement(sql: &str) -> bool {
    // Writes are most statements; reject them before scanning or allocating.
    let first_word = sql
        .trim_start()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if !(first_word.eq_ignore_ascii_case("SELECT") || first_word.eq_ignore_ascii_case("WITH")) {
        return false;
    }
    if !sql.is_ascii()
        || sql.contains([';', '\'', '&', '\\', '`', '[', ']'])
        || sql.contains("--")
        || sql.contains("/*")
        || sql.contains("::")
    {
        return false;
    }
    let bytes = sql.as_bytes();
    if bytes
        .iter()
        .enumerate()
        .any(|(i, b)| *b == b'$' && !bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
    {
        return false;
    }
    let Some(tokens) = tokens(sql) else {
        return false;
    };
    let is_word = |token: Option<&Token<'_>>, keyword: &str| matches!(token, Some(Token::Word(word)) if word.eq_ignore_ascii_case(keyword));
    if !(is_word(tokens.first(), "SELECT") || is_word(tokens.first(), "WITH")) {
        return false;
    }
    for (i, token) in tokens.iter().enumerate() {
        match token {
            Token::Word(word)
                if WRITE_KEYWORDS
                    .iter()
                    .any(|keyword| word.eq_ignore_ascii_case(keyword)) =>
            {
                return false;
            }
            Token::Punct(b'(') => {
                let before = i.checked_sub(1).map(|j| &tokens[j]);
                let before_that = i.checked_sub(2).map(|j| &tokens[j]);
                let allowed = match before {
                    None | Some(Token::Punct(b'.')) => false,
                    Some(Token::Punct(_)) => true,
                    Some(Token::Word(word)) => {
                        !matches!(before_that, Some(Token::Punct(b'.')))
                            && CALL_ALLOWLIST
                                .iter()
                                .any(|allowed| word.eq_ignore_ascii_case(allowed))
                    }
                    Some(Token::Quoted) => {
                        is_word(before_that, "WITH") || is_word(before_that, "RECURSIVE")
                    }
                };
                if !allowed {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hash::hash,
        migrations::Migrator,
        models::{actor, delegation, invocation_replay},
    };
    use sea_orm::{
        error::ConnAcquireErr,
        sea_query::{OnConflict, Query},
        ActiveModelTrait,
        ActiveValue::Set,
        ColumnTrait, Database, DbBackend, EntityTrait, PaginatorTrait, QueryFilter, QueryTrait,
    };
    use sea_orm_migration::MigratorTrait;
    use std::{borrow::Cow, error::Error as StdError, fmt, io};

    #[derive(Debug)]
    struct FakeDatabaseError(&'static str);

    impl fmt::Display for FakeDatabaseError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "database error {}", self.0)
        }
    }

    impl StdError for FakeDatabaseError {}

    impl sea_orm::sqlx::error::DatabaseError for FakeDatabaseError {
        fn message(&self) -> &str {
            "fake"
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.0))
        }

        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sea_orm::sqlx::error::ErrorKind {
            sea_orm::sqlx::error::ErrorKind::Other
        }
    }

    fn sqlstate(code: &'static str) -> SqlxError {
        SqlxError::Database(Box::new(FakeDatabaseError(code)))
    }

    /// Every way sea-orm wraps an sqlx error.
    fn wrapped(make: impl Fn() -> SqlxError) -> [DbErr; 3] {
        [
            DbErr::Conn(RuntimeErr::SqlxError(make())),
            DbErr::Exec(RuntimeErr::SqlxError(make())),
            DbErr::Query(RuntimeErr::SqlxError(make())),
        ]
    }

    #[test]
    fn connection_class_errors_are_recognized_in_every_wrapper() {
        let positives: [fn() -> SqlxError; 13] = [
            || SqlxError::Io(io::Error::from(io::ErrorKind::ConnectionReset)),
            || SqlxError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)),
            || SqlxError::Io(io::Error::from(io::ErrorKind::BrokenPipe)),
            || SqlxError::Tls("tls session closed".into()),
            || SqlxError::Protocol("unexpected message".into()),
            || SqlxError::WorkerCrashed,
            || sqlstate("57P01"),
            || sqlstate("57P02"),
            || sqlstate("57P03"),
            || sqlstate("57P04"),
            || sqlstate("57P05"),
            || sqlstate("25P03"),
            || sqlstate("08006"),
        ];
        for make in positives {
            for error in wrapped(make) {
                assert!(is_connection_error(&error), "{error:?}");
            }
        }
        for code in ["08000", "08003", "08001", "08P01"] {
            assert!(is_connection_error(&DbErr::Query(RuntimeErr::SqlxError(
                sqlstate(code)
            ))));
        }
    }

    #[test]
    fn driver_deadlines_are_statement_timeouts_not_connection_losses() {
        for marker in [CLIENT_STATEMENT_TIMEOUT, CLIENT_COMMIT_TIMEOUT] {
            for error in wrapped(|| SqlxError::Io(io::Error::new(io::ErrorKind::TimedOut, marker)))
            {
                assert!(!is_connection_error(&error), "{error:?}");
                assert_eq!(transient_error_class(&error), Some("statement_timeout"));
                assert_eq!(
                    classify_failure(&error, false),
                    Some(if marker == CLIENT_COMMIT_TIMEOUT {
                        TransientFailure::OutcomeUnknown
                    } else {
                        TransientFailure::Retryable
                    })
                );
            }
        }
        for error in wrapped(|| SqlxError::Io(io::Error::from(io::ErrorKind::TimedOut))) {
            assert!(is_connection_error(&error), "{error:?}");
        }
    }

    #[test]
    fn other_errors_are_not_connection_errors() {
        let negatives: [fn() -> SqlxError; 9] = [
            || SqlxError::PoolTimedOut,
            || SqlxError::PoolClosed,
            || SqlxError::RowNotFound,
            || SqlxError::ColumnNotFound("c".into()),
            || sqlstate("40001"),
            || sqlstate("40P01"),
            || sqlstate("23505"),
            || sqlstate("57014"),
            || sqlstate("42P01"),
        ];
        for make in negatives {
            for error in wrapped(make) {
                assert!(!is_connection_error(&error), "{error:?}");
            }
        }
        for error in [
            // sea-orm's mapping of `PoolTimedOut` and `PoolClosed` at acquire.
            DbErr::ConnectionAcquire(ConnAcquireErr::Timeout),
            DbErr::ConnectionAcquire(ConnAcquireErr::ConnectionClosed),
            DbErr::Exec(RuntimeErr::Internal("io".into())),
            DbErr::Custom("connection reset".into()),
            DbErr::RecordNotFound("row".into()),
        ] {
            assert!(!is_connection_error(&error), "{error:?}");
        }
    }

    fn closure_edges_statement() -> &'static str {
        // `auth_graph::load_closure_edges`, as sea-query renders it for Postgres.
        r#"WITH RECURSIVE "authorization_edges" ("child", "parent") AS (SELECT "child", "parent" FROM "parent_delegations" WHERE "child" IN ($1, $2) UNION SELECT "parent_delegations"."child", "parent_delegations"."parent" FROM "parent_delegations" INNER JOIN "authorization_edges" ON "parent_delegations"."child" = "authorization_edges"."parent") SELECT "authorization_edges"."child", "authorization_edges"."parent" FROM "authorization_edges" LIMIT $3"#
    }

    #[test]
    fn only_reads_are_classified_read_only() {
        let select = delegation::Entity::find()
            .filter(delegation::Column::Delegator.eq("did:key:z"))
            .build(DbBackend::Postgres)
            .sql;
        assert!(select.starts_with("SELECT"), "{select}");
        let replay_insert = Query::insert()
            .into_table(invocation_replay::Entity)
            .columns([
                invocation_replay::Column::ContentHash,
                invocation_replay::Column::ExpiresAt,
            ])
            .values_panic([
                hash(b"replay").into(),
                time::OffsetDateTime::UNIX_EPOCH.into(),
            ])
            .on_conflict(
                OnConflict::column(invocation_replay::Column::ContentHash)
                    .do_nothing()
                    .to_owned(),
            )
            .to_owned();
        let replay_insert = DbBackend::Postgres.build(&replay_insert).sql;
        assert!(replay_insert.contains("ON CONFLICT"), "{replay_insert}");

        for read in [
            select.as_str(),
            closure_edges_statement(),
            "select 1",
            "  SELECT \"kv_delete\".\"key\" FROM \"kv_delete\"",
            "SELECT \"updated_at\", \"deleted\" FROM \"t\"",
            "WITH x AS (SELECT 1) SELECT * FROM x",
        ] {
            assert!(is_read_only_statement(read), "{read}");
        }
        for not_read in [
            replay_insert.as_str(),
            // The read-audit batch: a data-modifying CTE.
            r#"WITH "batch" ("id", "invoker") AS (VALUES ($1, $2)) INSERT INTO "invocation" ("id", "invoker") SELECT "id", "invoker" FROM "batch" ON CONFLICT DO NOTHING"#,
            r#"WITH "moved" AS (DELETE FROM "a" RETURNING *) SELECT * FROM "moved""#,
            "with u as (update t set x = 1 returning x) select x from u",
            "WITH m AS (SELECT 1) MERGE INTO t USING m ON true WHEN MATCHED THEN DO NOTHING",
            "SELECT * INTO new_table FROM t",
            "SELECT 1; DELETE FROM t",
            "SELECT * FROM t FOR UPDATE",
            "INSERT INTO t VALUES (1)",
            "UPDATE t SET x = 1",
            "DELETE FROM t",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SET search_path = x",
            "(SELECT 1)",
            "/* SELECT */ DELETE FROM t",
            "",
            "   ",
        ] {
            assert!(!is_read_only_statement(not_read), "{not_read}");
        }
    }

    /// Calls that may have side effects, and every way to hide one, are
    /// never classified read-only (Astra's review of TC-951).
    #[test]
    fn side_effects_and_hidden_calls_are_not_read_only() {
        for unsafe_sql in [
            // Volatile and side-effecting functions, bare or bound.
            "SELECT nextval('s')",
            "SELECT nextval($1)",
            "SELECT setval($1, $2)",
            "SELECT currval($1)",
            "SELECT pg_advisory_lock($1)",
            "SELECT pg_advisory_xact_lock($1)",
            "SELECT pg_terminate_backend($1)",
            "SELECT set_config($1, $2, $3)",
            "SELECT lo_create($1)",
            "SELECT lo_unlink($1)",
            "SELECT my_function($1)",
            "SELECT \"t\".\"c\" FROM \"t\" WHERE \"t\".\"c\" = touch($1)",
            "WITH x AS (SELECT nextval($1)) SELECT * FROM x",
            // Whitespace between the name and `(`.
            "SELECT nextval ($1)",
            "SELECT nextval\n($1)",
            "SELECT nextval\t\r\n  ($1)",
            // Qualified calls: an allowlisted basename is a different function.
            "SELECT evil.count($1)",
            "SELECT pg_catalog.count(*) FROM t",
            "SELECT \"evil\".\"count\"(*) FROM t",
            "SELECT \"evil\".count(*) FROM t",
            // Quoted and escaped names before `(`.
            "SELECT \"count\"(*) FROM t",
            "SELECT \"nextval\"($1)",
            "SELECT \"nextval\" ($1)",
            "SELECT U&\"nextval\"($1)",
            "SELECT u&\"\\006Eextval\"($1)",
            "SELECT 1, \"f\"($1) AS x",
            // MySQL/SQLite quoted identifiers, plain and qualified.
            "SELECT `my_write_function`(1)",
            "SELECT [my_write_function](1)",
            "SELECT `evil`.`count`(*) FROM t",
            "SELECT [evil].count(*) FROM t",
            // Comments, which must never be stripped before classifying.
            "SELECT nextval/*x*/($1)",
            "SELECT 1 -- harmless",
            "SELECT /* */ 1",
            // Multiple statements, a `;` in a literal included.
            "SELECT 1; TRUNCATE TABLE t",
            "SELECT 1;",
            "SELECT 'a;b'",
            // Writes, locks, table creation.
            "SELECT * INTO new_table FROM t",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * FROM t FOR NO KEY UPDATE",
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            // Casts, literals, dollar quotes, non-ASCII.
            "SELECT $1::regclass",
            "SELECT $tag$x$tag$",
            "SELECT E'\\x'",
            "SELECT nеxtval($1)",
            // Not a statement we classify.
            "TRUNCATE TABLE t",
            "VALUES (1)",
            "(SELECT 1)",
            "SELECT \"unterminated",
        ] {
            assert!(!is_read_only_statement(unsafe_sql), "{unsafe_sql}");
        }
        for read in [
            "SELECT COUNT(*) FROM t WHERE c IN ($1, $2)",
            "SELECT count (*) FROM t",
            "SELECT MAX(\"t\".\"seq\") AS \"m\" FROM \"t\" WHERE NOT EXISTS (SELECT $1)",
            "SELECT coalesce(\"a\", $1) FROM \"t\" WHERE \"b\" = ANY($2)",
            "WITH \"x\" (\"a\") AS (SELECT $1) SELECT \"a\" FROM \"x\"",
        ] {
            assert!(is_read_only_statement(read), "{read}");
        }
    }

    /// Every autocommit statement PostgreSQL logged for sign-in, KV put,
    /// KV get and SQL in the TC-946 lab (texts with `$n`, no values). Each
    /// read must stay retryable, so the allowlist cannot silently switch
    /// recovery off on the hot paths, and each write must not.
    #[test]
    fn logged_autocommit_statements_keep_their_classification() {
        let corpus = include_str!("../tests/fixtures/postgres-autocommit-statements.txt");
        let (mut reads, mut writes) = (0, 0);
        for statement in corpus.lines().filter(|line| !line.trim().is_empty()) {
            let words = statement
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>();
            let writes_rows = words.iter().any(|word| {
                ["INSERT", "UPDATE", "DELETE"]
                    .iter()
                    .any(|keyword| word.eq_ignore_ascii_case(keyword))
            });
            let read = matches!(words.first(), Some(&"SELECT") | Some(&"WITH")) && !writes_rows;
            assert_eq!(is_read_only_statement(statement), read, "{statement}");
            if read {
                reads += 1;
            } else {
                writes += 1;
            }
        }
        assert_eq!((reads, writes), (20, 12));
    }

    #[test]
    fn long_idle_connections_are_revalidated_without_a_loss() {
        let recovery = PoolRecovery::new();
        assert!(!recovery.needs_revalidation(IDLE_REVALIDATE_AFTER - Duration::from_millis(1)));
        assert!(recovery.needs_revalidation(IDLE_REVALIDATE_AFTER));
        let fast = PoolRecovery::with_idle_revalidation(Duration::from_millis(500));
        assert!(!fast.needs_revalidation(Duration::from_millis(499)));
        assert!(fast.needs_revalidation(Duration::from_millis(500)));
        assert_eq!(fast.stats(), PoolRecoveryStats::default());
    }

    #[test]
    fn revalidation_covers_only_connections_released_before_a_loss() {
        // The loss rule alone: no idle threshold.
        let recovery = PoolRecovery::with_idle_revalidation(Duration::MAX);
        assert!(!recovery.needs_revalidation(Duration::from_secs(3600)));
        std::thread::sleep(Duration::from_millis(20));
        recovery.mark_lost();
        // Idle since before the loss: may be dead.
        assert!(recovery.needs_revalidation(Duration::from_millis(10)));
        // Released before this recovery state existed.
        assert!(recovery.needs_revalidation(Duration::from_secs(3600)));
        std::thread::sleep(Duration::from_millis(20));
        // Released after the loss: it passed sqlx's release ping since.
        assert!(!recovery.needs_revalidation(Duration::from_millis(5)));
        assert!(!recovery.needs_revalidation(Duration::ZERO));
        assert_eq!(recovery.stats().losses, 1);
    }

    #[test]
    fn transient_errors_are_connection_losses_timeouts_and_conflicts() {
        for code in ["57014", "40001", "40P01", "57P01", "08006"] {
            for error in wrapped(|| sqlstate(code)) {
                assert!(is_transient_error(&error), "{code} in {error:?}");
            }
        }
        for code in ["23505", "42P01", "57000"] {
            for error in wrapped(|| sqlstate(code)) {
                assert!(!is_transient_error(&error), "{code} in {error:?}");
            }
        }
        for error in wrapped(|| SqlxError::Io(io::Error::from(io::ErrorKind::TimedOut))) {
            assert_eq!(transient_error_class(&error), Some("io"));
        }
        assert_eq!(
            transient_error_class(&DbErr::ConnectionAcquire(ConnAcquireErr::Timeout)),
            Some("pool_acquire")
        );
        assert_eq!(
            transient_error_class(&wrapped(|| sqlstate("57014"))[1]),
            Some("sqlstate_57014")
        );
        assert!(!is_transient_error(&DbErr::Custom("x".into())));
    }

    #[test]
    fn statement_timeouts_render_per_mode() {
        let timeouts = |mode, base_ms| StatementTimeouts {
            mode,
            base: Duration::from_millis(base_ms),
        };
        assert_eq!(
            timeouts(StatementTimeoutMode::Session, 30_000)
                .session_statement()
                .as_deref(),
            Some("SET statement_timeout = 30000")
        );
        assert_eq!(
            timeouts(StatementTimeoutMode::Local, 30_000).session_statement(),
            None
        );
        assert_eq!(
            timeouts(StatementTimeoutMode::Off, 30_000).session_statement(),
            None
        );
        assert_eq!(
            timeouts(StatementTimeoutMode::Session, 0).session_statement(),
            None
        );
        assert_eq!(
            set_local_statement_timeout(Duration::from_secs(120)),
            "SET LOCAL statement_timeout = 120000"
        );
        // A sub-millisecond timeout must not become 0, which disables it.
        assert_eq!(
            set_local_statement_timeout(Duration::from_micros(10)),
            "SET LOCAL statement_timeout = 1"
        );
        assert_eq!(
            StatementTimeoutMode::default(),
            StatementTimeoutMode::Session
        );
    }

    /// What counts as a write that may have taken effect (TC-1054): a
    /// read-write `BEGIN` and a write statement that succeeded; not reads,
    /// read-only transactions, or writes the database refused.
    #[tokio::test]
    async fn track_writes_marks_only_writes_that_may_have_applied() {
        let conn = sqlite().await;
        let select = || Statement::from_string(DbBackend::Sqlite, "SELECT COUNT(*) FROM actor");
        let ((), applied) = track_writes(async {
            conn.query_one(select()).await.unwrap();
            conn.execute_unprepared("SELECT 1").await.unwrap();
            conn.begin_with_config(None, Some(AccessMode::ReadOnly))
                .await
                .unwrap()
                .rollback()
                .await
                .unwrap();
        })
        .await;
        assert!(!applied, "reads only");

        let (refused, applied) = track_writes(async {
            conn.execute_unprepared("INSERT INTO no_such_table VALUES (1)")
                .await
        })
        .await;
        assert!(refused.is_err());
        assert!(!applied, "a refused write did not apply");

        let (_, applied) = track_writes(async {
            conn.execute_unprepared("INSERT INTO actor (id) VALUES ('did:key:tracked')")
                .await
                .unwrap();
        })
        .await;
        assert!(applied, "an acknowledged write");

        let (_, applied) = track_writes(async {
            conn.begin().await.unwrap().rollback().await.unwrap();
        })
        .await;
        assert!(applied, "a read-write transaction may commit");

        let timeout = DbErr::Custom(CLIENT_STATEMENT_TIMEOUT.into());
        let ((), applied) = track_writes(async {
            note_write_outcome_for_tests(&Err::<(), _>(timeout));
        })
        .await;
        assert!(
            applied,
            "an in-flight write timed out with an unknown outcome"
        );
        assert_eq!(
            classify_failure(&DbErr::Custom(CLIENT_STATEMENT_TIMEOUT.into()), applied),
            Some(TransientFailure::OutcomeUnknown),
            "a timed-out write or COMMIT is never reported as retryable"
        );

        // Outside `track_writes` nothing is recorded, and nothing fails.
        conn.execute_unprepared("DELETE FROM actor").await.unwrap();
        assert_eq!(
            classify_failure(&wrapped(|| sqlstate("08006"))[1], false),
            Some(TransientFailure::Retryable)
        );
        assert_eq!(
            classify_failure(&wrapped(|| sqlstate("08006"))[1], true),
            Some(TransientFailure::OutcomeUnknown)
        );
        assert_eq!(
            classify_failure(&wrapped(|| sqlstate("23505"))[1], true),
            None
        );
    }

    /// `local` mode issues nothing off PostgreSQL.
    #[tokio::test]
    async fn local_mode_issues_nothing_off_postgres() {
        let local = sqlite().await.with_statement_timeouts(StatementTimeouts {
            mode: StatementTimeoutMode::Local,
            base: Duration::from_millis(1),
        });
        local.begin().await.unwrap().commit().await.unwrap();
    }

    async fn sqlite() -> RecoveringConnection {
        let conn = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&conn, None).await.unwrap();
        RecoveringConnection::new(conn)
    }

    #[tokio::test]
    async fn transaction_commits_on_ok_and_rolls_back_on_err_like_sea_orm() {
        let conn = sqlite().await;
        let committed = conn
            .transaction::<_, (), DbErr>(|txn| {
                Box::pin(async move {
                    actor::ActiveModel {
                        id: Set("did:key:committed".into()),
                    }
                    .insert(txn)
                    .await?;
                    Ok(())
                })
            })
            .await;
        assert!(committed.is_ok());
        let rolled_back = conn
            .transaction::<_, (), DbErr>(|txn| {
                Box::pin(async move {
                    actor::ActiveModel {
                        id: Set("did:key:rolled-back".into()),
                    }
                    .insert(txn)
                    .await?;
                    Err(DbErr::Custom("callback failed".into()))
                })
            })
            .await;
        assert!(matches!(
            rolled_back,
            Err(TransactionError::Transaction(DbErr::Custom(ref message))) if message == "callback failed"
        ));
        let ids: Vec<String> = actor::Entity::find()
            .all(&conn)
            .await
            .unwrap()
            .into_iter()
            .map(|actor| actor.id)
            .collect();
        assert_eq!(ids, vec!["did:key:committed".to_string()]);
        assert_eq!(actor::Entity::find().count(&conn).await.unwrap(), 1);
    }
}

#[cfg(test)]
#[path = "db_pool/release_tests.rs"]
mod release_tests;
