# TinyCloud patch to sqlx-postgres 0.8.6 (TC-959)

Source: crates.io `sqlx-postgres` 0.8.6, SHA-256
`db58fcd5a53cf07c184b154801ff91347e4c30d17a3562a635ff028ad5deda46`.
The registry-only `.cargo-ok` marker is omitted. Local differences are documented
below. Root and excluded harness `[patch.crates-io]` entries select this directory
alongside the matching sqlx-core/sqlx-sqlite patches.

## Boundary

`src/transaction.rs`, `PgTransactionManager::begin`, creates a request
`QueryTimer` after nested-custom-BEGIN validation and before queueing the raw
BEGIN/SAVEPOINT. Its lifetime covers the actual awaited readiness response,
including failure and cancellation, after pool acquisition has completed.

These controls do not use SQLx's `QueryLogger`. SeaORM also calls this transaction
manager directly, bypassing SQLx's generic `Transaction::begin` wrapper. A hook
only in that wrapper therefore misses real node transactions. The core generic
wrapper is deliberately unchanged; the driver hook covers both callers without
double-counting. Awaited commit/rollback already execute through `QueryLogger`.
Detached drop/cancel-cleanup rollback is excluded, not timed as mere queueing.

No SQL, values, identities or error strings are copied into telemetry. A scope
without request metrics adds no query count or timer clock read. Connection
initialization/acquisition housekeeping is unscoped by sqlx-core's acquisition
hook, while its full elapsed time remains pool acquisition time.

## Build hygiene under denied warnings

The original registry archive checksum above identifies the unpatched source.
`src/connection/sasl.rs` borrows the SCRAM digest bytes directly instead of using
the deprecated `GenericArray::as_slice`; this does not allocate or copy.
The unused private `Flush` encoder, internal re-export and frontend discriminator
are removed after checking all crate references. The only references were its
definition/implementation and that re-export; `message` is private and does not
export it from the crate. Remaining protocol discriminators are explicit bytes
and are unchanged. No lint allowance is added.

## Evidence and removal

`tinycloud-core/tests/sqlx_request_telemetry.rs` exercises direct SQLx and direct
SeaORM transactions, controls, failures and pool exhaustion on local PostgreSQL.
The SeaORM regression failed before this hook with query_count=0 at successful
BEGIN. A real-node `/healthz` smoke exposed the same missing boundary; it reports
one BEGIN after this patch. See `docs/request-telemetry.md` for complete semantics.

Remove this vendored driver and its overrides once upstream SQLx provides an
equivalent driver-level request execution hook; removing only the generic wrapper
instrumentation is not an equivalent replacement.

## BEGIN cancelled in flight, and the server transaction status (TC-2954)

`src/transaction.rs`, `PgTransactionManager::begin`, raises `transaction_depth`
before awaiting the BEGIN/SAVEPOINT reply instead of after it, and lowers it again
when the reply shows no transaction began (`BeginFailed`). This is upstream sqlx
#4394 (issues #4385/#4393/#4423). Before it, a future dropped during that await
(the node's request deadline) left the server inside a transaction while the depth
was still zero, so both drop guards' `start_rollback` queued nothing; the pool then
handed that session to the next borrower, whose acknowledged autocommit writes ran
inside the leftover transaction and were lost when it ended.

`src/connection/mod.rs` implements sqlx-core's hidden
`Connection::in_server_transaction_block` from the `ReadyForQuery` transaction
status (anything but idle). sqlx-core's pool release uses it to close a session
still inside a transaction after the release ping (see sqlx-core `PATCH.md`).

Regressions: `db_pool::release_tests` in `tinycloud-core` (both `postgres_*`).
Drop the `begin` hunk once the vendored version includes #4394.

## Client cancellation on an existing transaction connection (TC-4519)

`PgConnectionInner` keeps the active operation token from
`sqlx_core::pool::close_on_cancel`. `wait_until_ready`, used by ordinary query
execution, raw BEGIN and awaited COMMIT/ROLLBACK, captures that token before
I/O even when SeaORM acquired the transaction connection before this scoped
operation began. It refuses to run more work after the token is poisoned.
`Connection::was_cancelled` reports that state to the pool on drop and both
sides of its release ping, so a late proxy ACK cannot make a timed-out
transaction session reusable. Multiple overlapping operation tokens remain
attached until they and their enclosing scopes finish; only then are
unpoisoned tokens pruned. On successful
pool release `clear_cancel_tokens_on_release` removes them all, so an operation
that cancels only *after* its connection was safely returned cannot poison
another borrower's session.

This cancellation-token scope is opt-in and does not impose a deadline by
itself. The driver deadline below covers transaction statements that are not
wrapped in a cancellation scope. Re-apply alongside the sqlx-core scoped
wrapper and pool release checks on a vendor bump.

## Client statement deadlines inside opaque transactions (TC-4519)

`PgConnection::set_client_statement_timeout(limit: Option<Duration>,
pool: &'static str, on_timeout: fn(&'static str, &'static str, u64))`
configures an opt-in per-statement client deadline after connection setup.
The callback receives only the pool name, statement kind
(`select`/`insert`/`update`/`delete`/`begin`/`commit`/`other`) and elapsed
milliseconds, never SQL or bind values. On expiry the driver returns SQLx
`Error::Io` with `TimedOut` and the fixed `client_statement_timeout` marker
(or `client_commit_timeout` for COMMIT/END, whose outcome may be unknown),
marks the connection cancelled, and the patched pool hard-closes it even
when a proxy acknowledges the release ping. The default is disabled.

The deadline covers execution preparation and the entire result stream with
one absolute clock, including SELECT rows, deferred errors and awaited COMMIT;
explicit prepare/describe operations use the same bound inside transactions.
Raw BEGIN/SAVEPOINT uses the same deadline across its awaited response.
No whole-transaction timer is installed: idle time between statements is
unbounded (including the KV upload wait). The exact command
`SET LOCAL statement_timeout = 0` exempts subsequent statements and COMMIT
in the outer transaction after the command completes successfully; the
exemption is cleared on server `ReadyForQuery` Idle. The command itself is
still bounded. The driver skips an operation already carrying the core pool's
scoped cancellation token, avoiding duplicate timeout callbacks for pooled
statements/BEGIN. It otherwise bounds statements within a transaction and
raw BEGIN, not unrelated autocommit or connection initialization work.
Like any pull-based stream, a stream not being polled cannot trigger the
deadline until polling resumes. Dropping a partly consumed stream ends its
deadline; normal connection/transaction cleanup remains responsible for
draining or closing the connection.

