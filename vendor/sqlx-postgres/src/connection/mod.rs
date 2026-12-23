use std::borrow::Cow;
use std::fmt::{self, Debug, Formatter};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::HashMap;
use futures_core::future::BoxFuture;
use futures_util::FutureExt;
use sqlx_core::pool::CancelToken;

use crate::common::StatementCache;
use crate::error::Error;
use crate::ext::ustr::UStr;
use crate::io::StatementId;
use crate::message::{
    BackendMessageFormat, Close, Query, ReadyForQuery, ReceivedMessage, Terminate,
    TransactionStatus,
};
use crate::statement::PgStatementMetadata;
use crate::transaction::Transaction;
use crate::types::Oid;
use crate::{PgConnectOptions, PgTypeInfo, Postgres};

pub(crate) use sqlx_core::connection::*;

pub use self::stream::PgStream;

pub(crate) mod describe;
mod establish;
mod executor;
mod sasl;
mod stream;
mod tls;

#[derive(Clone)]
struct ClientStatementTimeout {
    limit: Duration,
    pool: &'static str,
    on_timeout: fn(&'static str, &'static str, u64),
    expired: Arc<AtomicBool>,
}

pub(crate) struct ClientStatementDeadline {
    started: Instant,
    expires: Instant,
    kind: &'static str,
    timeout: ClientStatementTimeout,
}

impl ClientStatementDeadline {
    fn expired(&self) -> Error {
        self.timeout.expired.store(true, Ordering::Release);
        (self.timeout.on_timeout)(
            self.timeout.pool,
            self.kind,
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            if self.kind == "commit" {
                "client_commit_timeout"
            } else {
                "client_statement_timeout"
            },
        ))
    }
}

pub(crate) async fn with_statement_deadline<T>(
    deadline: Option<&ClientStatementDeadline>,
    future: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let Some(deadline) = deadline else {
        return future.await;
    };
    let remaining = deadline.expires.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(deadline.expired());
    }
    let result = sqlx_core::rt::timeout(remaining, future).await;
    if Instant::now() >= deadline.expires {
        return Err(deadline.expired());
    }
    result.map_err(|_| deadline.expired())?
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
        Some(word) if word.eq_ignore_ascii_case("COMMIT") || word.eq_ignore_ascii_case("END") => {
            "commit"
        }
        _ => "other",
    }
}

/// A connection to a PostgreSQL database.
///
/// See [`PgConnectOptions`] for connection URL reference.
pub struct PgConnection {
    pub(crate) inner: Box<PgConnectionInner>,
}

pub struct PgConnectionInner {
    // underlying TCP or UDS stream,
    // wrapped in a potentially TLS stream,
    // wrapped in a buffered stream
    pub(crate) stream: PgStream,

    // process id of this backend
    // used to send cancel requests
    #[allow(dead_code)]
    process_id: u32,

    // secret key of this backend
    // used to send cancel requests
    #[allow(dead_code)]
    secret_key: u32,

    // sequence of statement IDs for use in preparing statements
    // in PostgreSQL, the statement is prepared to a user-supplied identifier
    next_statement_id: StatementId,

    // cache statement by query string to the id and columns
    cache_statement: StatementCache<(StatementId, Arc<PgStatementMetadata>)>,

    // cache user-defined types by id <-> info
    cache_type_info: HashMap<Oid, PgTypeInfo>,
    cache_type_oid: HashMap<UStr, Oid>,
    cache_elem_type_to_array: HashMap<Oid, Oid>,

    // number of ReadyForQuery messages that we are currently expecting
    pub(crate) pending_ready_for_query_count: usize,

    // current transaction status
    transaction_status: TransactionStatus,
    pub(crate) transaction_depth: usize,
    // A client-side timeout may cancel work on a connection held by a SeaORM transaction.
    // Retain the operation's token until release, even after the scoped future is dropped.
    close_on_cancel: Vec<Arc<CancelToken>>,
    client_statement_timeout: Option<ClientStatementTimeout>,
    // Shared by all configurations so a deadline expiring after a reconfiguration
    // can still poison this socket permanently.
    client_statement_timeout_expired: Option<Arc<AtomicBool>>,
    client_statement_timeout_exempt: bool,

    log_settings: LogSettings,
}

impl PgConnection {
    /// Set a client-side deadline per statement on this connection. The default is disabled.
    /// A timeout permanently marks the connection for hard close by its pool.
    pub fn set_client_statement_timeout(
        &mut self,
        limit: Option<Duration>,
        pool: &'static str,
        on_timeout: fn(&'static str, &'static str, u64),
    ) {
        self.inner.client_statement_timeout = limit.map(|limit| {
            let expired = self
                .inner
                .client_statement_timeout_expired
                .get_or_insert_with(|| Arc::new(AtomicBool::new(false)))
                .clone();
            ClientStatementTimeout {
                limit,
                pool,
                on_timeout,
                expired,
            }
        });
    }

    pub(crate) fn client_statement_deadline(
        &self,
        sql: &str,
        include_begin: bool,
    ) -> Option<ClientStatementDeadline> {
        // The outer RecoveringConnection timer owns scoped operations. Ordinary work on an
        // opaque transaction has no such scope; raw BEGIN also needs coverage without one.
        // A dropped result stream can leave the prior ReadyForQuery unread; until it is
        // drained we cannot tell whether the exempt transaction has already ended.
        if (self.inner.client_statement_timeout_exempt
            && self.inner.pending_ready_for_query_count == 0)
            || (!include_begin
                && self.inner.transaction_depth == 0
                && self.inner.pending_ready_for_query_count == 0
                && matches!(self.inner.transaction_status, TransactionStatus::Idle))
            || sqlx_core::pool::current_cancel_token().is_some()
        {
            return None;
        }
        self.inner.client_statement_timeout.as_ref().map(|timeout| {
            let started = Instant::now();
            ClientStatementDeadline {
                started,
                expires: started + timeout.limit,
                kind: if include_begin {
                    "begin"
                } else {
                    statement_kind(sql)
                },
                timeout: timeout.clone(),
            }
        })
    }

    fn set_transaction_status(&mut self, status: TransactionStatus) {
        let idle = matches!(&status, TransactionStatus::Idle);
        self.inner.transaction_status = status;
        if idle {
            self.inner.client_statement_timeout_exempt = false;
        }
    }

    fn cancel_token_poisoned(&self) -> bool {
        self.inner
            .close_on_cancel
            .iter()
            .any(|token| token.is_poisoned())
    }

    /// the version number of the server in `libpq` format
    pub fn server_version_num(&self) -> Option<u32> {
        self.inner.stream.server_version_num
    }

    // will return when the connection is ready for another query
    pub(crate) async fn wait_until_ready(&mut self) -> Result<(), Error> {
        // This is reached by query execution, raw BEGIN and awaited COMMIT/ROLLBACK, including
        // operations on an already-borrowed SeaORM DatabaseTransaction. Stamp its token before
        // the first I/O await; after cancellation, refuse further work on that same socket.
        if self.cancel_token_poisoned() || self.client_statement_timeout_poisoned() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection was cancelled during a prior operation",
            )));
        }
        if let Some(token) = sqlx_core::pool::current_cancel_token() {
            // A transaction can have overlapping scoped operations. Keep every live token,
            // pruning only scopes whose owner completed without cancellation.
            self.inner
                .close_on_cancel
                .retain(|active| !active.is_complete() || active.is_poisoned());
            if !self
                .inner
                .close_on_cancel
                .iter()
                .any(|active| Arc::ptr_eq(active, &token))
            {
                self.inner.close_on_cancel.push(token);
            }
        }
        if !self.inner.stream.write_buffer_mut().is_empty() {
            self.inner.stream.flush().await?;
        }

        while self.inner.pending_ready_for_query_count > 0 {
            let message = self.inner.stream.recv().await?;

            if let BackendMessageFormat::ReadyForQuery = message.format {
                self.handle_ready_for_query(message)?;
            }
        }

        Ok(())
    }

    async fn recv_ready_for_query(&mut self) -> Result<(), Error> {
        let r: ReadyForQuery = self.inner.stream.recv_expect().await?;

        self.inner.pending_ready_for_query_count -= 1;
        self.set_transaction_status(r.transaction_status);

        Ok(())
    }

    #[inline(always)]
    fn handle_ready_for_query(&mut self, message: ReceivedMessage) -> Result<(), Error> {
        self.inner.pending_ready_for_query_count = self
            .inner
            .pending_ready_for_query_count
            .checked_sub(1)
            .ok_or_else(|| err_protocol!("received more ReadyForQuery messages than expected"))?;

        self.set_transaction_status(message.decode::<ReadyForQuery>()?.transaction_status);

        Ok(())
    }

    pub(crate) fn exempt_client_statement_timeout(&mut self) {
        if self.inner.transaction_depth == 1
            && matches!(
                self.inner.transaction_status,
                TransactionStatus::Transaction
            )
        {
            self.inner.client_statement_timeout_exempt = true;
        }
    }

    fn client_statement_timeout_poisoned(&self) -> bool {
        self.inner
            .client_statement_timeout_expired
            .as_ref()
            .is_some_and(|expired| expired.load(Ordering::Acquire))
    }

    /// Queue a simple query (not prepared) to execute the next time this connection is used.
    ///
    /// Used for rolling back transactions and releasing advisory locks.
    #[inline(always)]
    pub(crate) fn queue_simple_query(&mut self, query: &str) -> Result<(), Error> {
        self.inner.stream.write_msg(Query(query))?;
        self.inner.pending_ready_for_query_count += 1;

        Ok(())
    }

    pub(crate) fn in_transaction(&self) -> bool {
        match self.inner.transaction_status {
            TransactionStatus::Transaction => true,
            TransactionStatus::Error | TransactionStatus::Idle => false,
        }
    }
}

impl Debug for PgConnection {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConnection").finish()
    }
}

impl Connection for PgConnection {
    type Database = Postgres;

    type Options = PgConnectOptions;

    fn close(mut self) -> BoxFuture<'static, Result<(), Error>> {
        // The normal, graceful termination procedure is that the frontend sends a Terminate
        // message and immediately closes the connection.

        // On receipt of this message, the backend closes the
        // connection and terminates.

        Box::pin(async move {
            self.inner.stream.send(Terminate).await?;
            self.inner.stream.shutdown().await?;

            Ok(())
        })
    }

    fn close_hard(mut self) -> BoxFuture<'static, Result<(), Error>> {
        Box::pin(async move {
            self.inner.stream.shutdown().await?;

            Ok(())
        })
    }

    fn ping(&mut self) -> BoxFuture<'_, Result<(), Error>> {
        // Users were complaining about this showing up in query statistics on the server.
        // By sending a comment we avoid an error if the connection was in the middle of a rowset
        // self.execute("/* SQLx ping */").map_ok(|_| ()).boxed()

        Box::pin(async move {
            // The simplest call-and-response that's possible.
            self.write_sync();
            self.wait_until_ready().await
        })
    }

    fn begin(&mut self) -> BoxFuture<'_, Result<Transaction<'_, Self::Database>, Error>>
    where
        Self: Sized,
    {
        Transaction::begin(self, None)
    }

    fn begin_with(
        &mut self,
        statement: impl Into<Cow<'static, str>>,
    ) -> BoxFuture<'_, Result<Transaction<'_, Self::Database>, Error>>
    where
        Self: Sized,
    {
        Transaction::begin(self, Some(statement.into()))
    }

    fn cached_statements_size(&self) -> usize {
        self.inner.cache_statement.len()
    }

    fn clear_cached_statements(&mut self) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            self.inner.cache_type_oid.clear();

            let mut cleared = 0_usize;

            self.wait_until_ready().await?;

            while let Some((id, _)) = self.inner.cache_statement.remove_lru() {
                self.inner.stream.write_msg(Close::Statement(id))?;
                cleared += 1;
            }

            if cleared > 0 {
                self.write_sync();
                self.inner.stream.flush().await?;

                self.wait_for_close_complete(cleared).await?;
                self.recv_ready_for_query().await?;
            }

            Ok(())
        })
    }

    fn shrink_buffers(&mut self) {
        self.inner.stream.shrink_buffers();
    }

    #[doc(hidden)]
    fn flush(&mut self) -> BoxFuture<'_, Result<(), Error>> {
        self.wait_until_ready().boxed()
    }

    #[doc(hidden)]
    fn should_flush(&self) -> bool {
        !self.inner.stream.write_buffer().is_empty()
    }

    #[doc(hidden)]
    fn in_server_transaction_block(&self) -> bool {
        !matches!(self.inner.transaction_status, TransactionStatus::Idle)
    }

    #[doc(hidden)]
    fn was_cancelled(&self) -> bool {
        self.cancel_token_poisoned() || self.client_statement_timeout_poisoned()
    }

    #[doc(hidden)]
    fn is_clean_idle(&self) -> bool {
        !self.was_cancelled()
            && self.inner.transaction_depth == 0
            && self.inner.pending_ready_for_query_count == 0
            && matches!(self.inner.transaction_status, TransactionStatus::Idle)
            && self.inner.stream.write_buffer().is_empty()
            && self.inner.stream.read_buffer_is_empty()
    }

    #[doc(hidden)]
    fn clear_cancel_tokens_on_release(&mut self) {
        self.inner.close_on_cancel.clear();
    }
}

// Implement `AsMut<Self>` so that `PgConnection` can be wrapped in
// a `PgAdvisoryLockGuard`.
//
// See: https://github.com/launchbadge/sqlx/issues/2520
impl AsMut<PgConnection> for PgConnection {
    fn as_mut(&mut self) -> &mut PgConnection {
        self
    }
}
