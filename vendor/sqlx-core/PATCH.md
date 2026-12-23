# TinyCloud patch to sqlx-core 0.8.6 (TC-1054)

This is crates.io `sqlx-core` 0.8.6 (`sqlx-core-0.8.6.crate`, sha256
`ee6798b1838b6a0f69c007c133b8df5866302197e404e8b6ee8ed3e3a5e68dc6`),
unpacked verbatim in one commit and patched in the next. It is wired into
the workspace through `[patch.crates-io]` in the root `Cargo.toml` (and in
the excluded `test/m1-realdata-e2e` and `test/w5-policy-runtime-node-e2e`
manifests).

## Why

A PostgreSQL connection that the network drops silently (no FIN, no RST)
hung a statement for up to about 15 minutes. While it waited, it held the
node's per-database SQL lock (TC-1054). TCP keepalive and `TCP_USER_TIMEOUT`
bound that to tens of seconds. sqlx 0.8 can't set either: `connect_tcp` only
calls `TcpStream::connect` and `set_nodelay`, and it offers no socket or
connector hook.

## The delta

- `src/net/tcp_keepalive.rs` (new): a process-global registry of
  `TcpKeepalive` settings, keyed by connect target (host, port), with
  `set_tcp_keepalive`, `tcp_keepalive` and `sockets_configured`.
- `src/net/socket/mod.rs`, `connect_tcp` (tokio runtime): right after
  `set_nodelay`, before the stream is used for anything (TLS, startup), the
  connected stream is configured if its target is registered:
  - on Linux: `TCP_USER_TIMEOUT`, then `SO_KEEPALIVE` with `TCP_KEEPIDLE`,
    `TCP_KEEPINTVL` and `TCP_KEEPCNT` (through socket2);
  - elsewhere: `SO_KEEPALIVE` with the idle time only.

  A failure fails the connect (fail-closed), with a `tracing` warning.
- `src/net/mod.rs`: `pub mod tcp_keepalive;`.
- `src/lib.rs`: `#![allow(warnings)]`. Cargo caps the lints of a crates.io
  dependency, but not of a path dependency, so without it the workspace's
  `-D warnings` CI would fail on upstream's own warnings.
- `Cargo.toml`: a `socket2` 0.5 dependency (`all` features), which is
  already in the lock graph through tokio.

The async-std path of `connect_tcp` is not patched; the node uses tokio.

## Removal

Drop this directory and the `[patch]` entries when upstream sqlx supports
TCP keepalive or user timeout, or when sea-orm moves to an sqlx that does
(TC-1061).

## Request-local database timing (TC-959)

`src/request_telemetry.rs` contains data-free, per-request atomic counters and
poll-scoped context propagation. No SQL, bind values, identity strings, or errors
are stored in these counters. `QueryLogger` captures one timer when constructed
and records it once on drop, independent of diagnostic `finish()` calls.

`PoolInner::acquire` measures the actual acquisition future, including closed
pools, timeout, and cancellation. Its connection establishment, health checks,
and acquisition hooks are polled without request query attribution; their time
still belongs to acquisition. SQL executed through acquired connections and
transactions retains the request context.

PostgreSQL raw BEGIN/SAVEPOINT needs the paired `sqlx-postgres` driver hook:
SeaORM calls its transaction manager directly, bypassing the generic SQLx
transaction wrapper. Invalid nested custom-BEGIN validation does not count SQL.
MySQL awaited controls already use the logger. SQLite worker propagation and
raw awaited controls use the accompanying `sqlx-sqlite` patch.

Detached drop-triggered rollback, connection release/health checks, startup
initialization, and explicit prepare/describe metadata operations are excluded.
Query timing follows the driver execution/logger lifetime, including streaming
execution; it is not server-side CPU time. The PostgreSQL driver hook covers
both direct SQLx and direct SeaORM transaction-manager callers.

Boundary regressions live in `tinycloud-core/tests/sqlx_request_telemetry.rs` so
they run in the root workspace against the paired patched crates and lockfile.
Remove these request-telemetry patches once an upstream equivalent supplies
request-scoped acquisition and driver-execution hooks.

The PostgreSQL boundary regressions use `TINYCLOUD_TEST_POSTGRES_URL` only at
test runtime, require it in CI, and otherwise print an explicit local skip.
They use SELECT-only statements and test raw BEGIN/SAVEPOINT through SQLx and
SeaORM, validation, success/failure, awaited commit/rollback, and acquisition
timeout/closed-pool failure. MySQL has no integration-test server in this suite.

## Bounded release ping (TC-2035)

### Why

sqlx returns a dropped connection to the pool through
`Floating::return_to_pool`, which pings it first. A connection whose statement
future was dropped mid-flight (a caller's timeout, a cancelled request) still
owes that statement's reply, and the ping waits for it. If the peer never
answers (a stalled proxy or socket), nothing bounds that wait: the spawned
release task, the socket and the pool permit are held for good. The read-audit
drain hit this: a batch commit that never returned stopped the drain, and
dropping its future from a timeout would have held the pool slot instead.

### The delta

- `src/pool/connection.rs`: `RELEASE_PING_TIMEOUT` (5 s). In
  `Floating::return_to_pool`, the release ping runs under
  `crate::rt::timeout(self.guard.pool.options.release_ping_timeout, ..)`. A
  timeout is handled like a failed ping: `warn!` log, then `close_hard()`, itself
  bounded by `CLOSE_ON_DROP_TIMEOUT` (on that timeout the future is dropped, which
  closes the socket and releases the permit). The pool opens a replacement on
  the next acquire; the permit is released on every path.
- `src/pool/options.rs`: `PoolOptions::release_ping_timeout(Duration)` and a
  `release_ping_timeout` field (default `RELEASE_PING_TIMEOUT`, copied in `Clone`
  and `new`). The node leaves the default; a test shortens it for one pool.

### Effect

Pool-wide. Any released connection whose ping does not answer within the bound is
closed instead of held. A live server finishing a long dropped statement is no
longer waited for; closing the socket makes the server abort it.

### Re-applying on a vendor bump

Re-apply the two hunks above to the new `pool/connection.rs` (the ping in
`return_to_pool`, and the new const) and `pool/options.rs` (the field, `Clone`,
`new`, the setter). The regression is
`read_audit::tests::tc2035_a_stalled_connection_is_closed_and_its_pool_slot_freed`
in `tinycloud-core`, which uses a listener that never answers after startup. Drop
this patch when upstream bounds the release ping.

## No pooled connection inside a transaction (TC-2954)

### Why

The release ping (`Sync`, then wait for `ReadyForQuery`) records the server's
transaction status but accepts any status, so a session still inside a
transaction could go back to the idle queue. The next borrower's autocommit
statements then run inside that transaction: acknowledged, and lost when it
ends without a commit. The cause seen in practice, a request deadline dropping
a future while its BEGIN is in flight, is fixed in the paired `sqlx-postgres`
patch (upstream #4394); this is the backstop for any other way a session can be
released with a transaction open.

### The delta

- `src/connection.rs`: a hidden `Connection::in_server_transaction_block` with a
  default of `false`. `sqlx-postgres` overrides it (status not idle); the other
  drivers, and `AnyConnection`, keep the default.
- `src/pool/connection.rs`, `Floating::return_to_pool`: after a successful
  release ping, a connection whose `in_server_transaction_block()` is true is
  closed (graceful, bounded by `CLOSE_ON_DROP_TIMEOUT`) instead of released.
  Closing the session makes the server roll the transaction back, and a
  `warn!` ("closing a pooled connection released inside a transaction")
  records each such leak. The pool opens a replacement on the next acquire.
  The `warn!` carries `target: "tinycloud_core::db_pool"` (TC-4464): the node
  drops every `sqlx*` target before logging, so under the default target the
  line was never written; the node's log shipper names it
  `db_pool_closed_in_transaction`.

### Re-applying on a vendor bump

Re-apply both hunks. The regressions are `db_pool::release_tests` in
`tinycloud-core`: `postgres_a_connection_released_inside_a_transaction_is_closed`
for this backstop. Drop it if upstream refuses to pool a connection whose
server status is not idle.

## Pool acquisition counters (TC-4464)

### Why

The node ships one health line a minute to Better Stack. The pool's size and
idle count were already readable, but not how many callers wait for a
connection, how long they wait, or how often a wait times out or is
cancelled by a request deadline. Those are what a saturated pool looks like.

### The delta

- `src/pool/acquire_stats.rs` (new): `PoolAcquireStats` (cumulative
  `acquired`, `timed_out`, `cancelled`, `failed`, total `wait`, and the
  `waiting` gauge) and the crate-private counters with an `AcquireAttempt`
  drop guard. An attempt is counted as cancelled unless its result was seen;
  its elapsed time goes to the total and to a running maximum.
- `src/pool/inner.rs`: `PoolInner::acquire_counters`; `PoolInner::acquire`
  arms an `AcquireAttempt` next to the request `PoolTimer` and records the
  outcome (closed pool, timeout, other error, success) before returning.
- `src/pool/mod.rs`: `Pool::acquire_stats()` and
  `Pool::take_acquire_wait_max()` (the longest wait since the previous call,
  which resets it; one periodic reader), and the `PoolAcquireStats` export.

Counts and durations only: no SQL, options or error text. `try_acquire` does
not wait and is not counted.

`src/pool/inner.rs` also logs the slow-acquire warning ("acquired connection,
but time to acquire exceeded slow threshold") under
`target: "tinycloud_core::db_pool"` instead of `sqlx::pool::acquire`, for the
same reason; the shipper names it `db_pool_acquire_slow`. The fast-acquire
line keeps its sqlx target and stays dropped.

### Re-applying on a vendor bump

Re-apply the three hunks and the slow-acquire target. The regression is
`pool_acquire_stats_count_each_outcome_and_the_waiters` in
`tinycloud-core/tests/sqlx_request_telemetry.rs`.

## Cancellation-safe release of timed-out pooled operations (TC-4519)

`src/pool/close_on_cancel.rs` adds the opt-in
`sqlx_core::pool::close_on_cancel(future)` wrapper. The caller wraps the
SeaORM/SQLx operation *inside* its client-side timeout. A per-operation token
is available only while polling that future, and is attached to each
`PoolConnection` it acquires. PostgreSQL also records it on an already-borrowed
connection when that connection starts work. Nested scopes link separate
tokens to their parent: an inner timeout does not cancel the outer retry
owner, but cancelling the owner poisons connections retained by its children.
If the operation is cancelled, its wrapper
poisons the token **before** its inner future (and any borrowed connection)
is dropped. A successfully completed operation does not poison it. The
poll-scoped context is restored before another task runs on the same thread;
the token is not a pool-wide or thread-wide timeout flag.

`src/pool/connection.rs` closes a poisoned borrowed connection instead of
running its release ping, and carries the token into an already-started
release task. It also checks the PostgreSQL driver's cancellation flag for
work on a connection borrowed before this scope. It checks again after the
release ping, before putting the
connection in the idle queue: even a proxy that acknowledges the ping after
the client deadline cannot return that cancelled operation's connection to
another borrower. On a successful release it clears the PostgreSQL driver's
prior operation tokens before pooling the connection, so a later cancellation
cannot poison an unrelated borrower. Hard close is bounded by the existing
close timeout and the pool permit is freed on every path. Ordinary operations
still use the existing release/transaction checks unchanged.

An existing SeaORM `DatabaseTransaction` holds a connection outside later
statement scopes. The paired `sqlx-postgres` hook stamps the currently polled
scope's token on that raw connection during query, BEGIN and awaited transaction
controls, preventing its eventual re-pooling even if a statement times out
before the transaction drops. Callers must still place client-side timeouts
around those transaction operations (or the encompassing transaction):
unwrapped work does not acquire a cancellation deadline automatically.

On a vendor bump re-apply the scoped wrapper, connection token field at
reattachment, `Connection::was_cancelled`/`clear_cancel_tokens_on_release`
for raw driver poisoning without borrower bleed, cancellation close-on-drop
check, and both release checks (before hooks and after ping). Remove when
upstream offers an equivalent per-operation timeout cancellation hook with
post-ping refusal to re-pool.

## Write-locking BEGIN request (R3)

### Why

sea-orm 1.1 begins every SQLite transaction with a plain, deferred `BEGIN`
and offers no way to pass a custom statement. A transaction that will write
then takes the SQLite write lock only at its first write, after its reads, so
TinyCloud ran a no-op `UPDATE epoch SET seq = seq WHERE 0` right after `BEGIN`
to take it up front (TC-899). That is one statement per write transaction, two
per KV put.

### The delta

`src/write_begin.rs` (new, exported from `src/lib.rs`): a thread-local flag
and `scope(future)`, which sets the flag only while that future is polled
(the same pattern as `request_telemetry::scope`). `requested()` reads it. The
paired `sqlx-sqlite` patch begins an outermost transaction with
`BEGIN IMMEDIATE` when it is set. Drivers that do not read the flag are
unaffected.

### Re-applying on a vendor bump

Copy `src/write_begin.rs` and its `pub mod` line. Remove when sea-orm can pass
a custom `BEGIN` statement for SQLite.

## Skip release ping on clean idle connections

### Why

When a connection is returned to the pool after completing normally, sending an
extra bare `Sync` ping adds one round trip per checkout.

### The delta

- `src/net/socket/buffered.rs`: `ReadBuffer::is_empty` and
  `BufferedSocket::read_buffer_is_empty`.
- `src/connection.rs`: hidden `Connection::is_clean_idle(&self) -> bool`
  (defaults to `false`).
- `sqlx-postgres/src/connection/mod.rs`: overrides `is_clean_idle` to return
  `true` only when not cancelled, `transaction_depth == 0`,
  `pending_ready_for_query_count == 0`, `transaction_status == Idle`, and both
  write and read buffers are empty.
- `src/pool/connection.rs`, `Floating::return_to_pool`: after checking
  cancellation, pool closure, max lifetime, and `after_release`, skips
  `self.raw.ping().await` when `!self.raw.was_cancelled()`, the cancel token is
  not poisoned, and `self.raw.is_clean_idle()` holds. Dirty, in-transaction,
  pending, or cancelled connections still take the existing ping and close paths.
