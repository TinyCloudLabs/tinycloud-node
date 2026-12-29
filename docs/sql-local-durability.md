# SQL local durability and reservation before commit (TC-1491, slice 1a)

Postgres stays the master copy of every SQL database. This slice makes the node's
**local** commit durable and refuses, before COMMIT, a write that would not fit.
It adds no migration, no schema change and no new storage.

## What a request does

A write request runs in one transaction (an outermost `SAVEPOINT`, so every
write request, whether a single statement, a `Batch` or an `Execute` with `schema` statements, is all-or-nothing):

1. **Limits.** `PRAGMA max_page_count = min(per-database cap, current pages + owner budget / page size)`. SQLite enforces it itself, mid-statement, so the bound is exact. Not applied to the `Forbid` path (budget 0), which keeps its own guard.
2. The statements run.
3. **Pre-commit gate** (`precommit_gate` in `sql/database.rs`).
   - Owner budget and cap are re-checked against the page growth of the open transaction.
   - Disk: reserve `unspilled WAL bound + pending checkpoint growth` in the node-wide `DiskBudget`, where pending checkpoint growth is the growth of the main file that the next checkpoint will cause (all pages committed since the last checkpoint). A request that wrote nothing reserves nothing. The reservation succeeds only if `free bytes - other in-flight reservations - this reservation >= min_free_bytes`.
4. `COMMIT` (`RELEASE` of the outermost savepoint). With `synchronous = FULL` the WAL is fsynced before it returns.
5. The reservation shrinks to the checkpoint growth (the WAL bytes are on disk now). The in-flight part ends at COMMIT and is released by `SqlService` when the request's outcome is known; the checkpoint growth stays held until a checkpoint runs or the connection closes.

Any error before COMMIT is a `ROLLBACK` of the whole transaction. Nothing is committed and then reported as failed.

### Why the disk bound is sound for index, trigger and foreign-key amplification

At COMMIT SQLite appends one WAL frame (`page size + 24` bytes) per dirty page that has not already spilled to the WAL. Dirty pages are a subset of the connection's page cache, so `SQLITE_DBSTATUS_CACHE_USED` (heap bytes of the cache) bounds them, whatever the SQL text or payload was: index entries, the pages of every b-tree touched, freelist, overflow and trigger-written pages are all just pages. A page dirtied twice in a transaction still costs one frame. WAL bytes that already spilled are on disk and already out of the free space the gate reads. The main file grows at the next checkpoint by the transaction's page growth, which is why that term is reserved and held until a checkpoint runs.

`the_unspilled_wal_bound_covers_what_commit_appends` checks the bound against real commits (1 to 100 000 rows, six indexes, plus an update of half the rows).

What is **not** exact: `free bytes` is a `statvfs` snapshot, so another process on the same filesystem can still take the space after the check (the `min_free_bytes` floor is the margin for that). The reservation covers this process's concurrent databases only. The progress handler that stops a statement early only watches free space, not the cache.

If free space cannot be read the write is refused (`Internal`), never allowed.

## fsync policy

- `PRAGMA synchronous` is set on every file-backed connection: `FULL` by default, in `open_connection` and, before the copy, in `promote_to_file`. With WAL, `FULL` fsyncs the WAL on every COMMIT. `NORMAL` (the rollback flag) fsyncs only at checkpoints.
- SQLite itself fsyncs the directory when it first creates a `-wal` file (the unix VFS `UNIXFILE_DIRSYNC` flag on a new WAL), but not for the main database file. So the node fsyncs: the directories it creates for a database (`create_dir_all_durable`), the directory after `promote_to_file` creates the database file, and the directory after the renames in `CacheFileSink::commit` (the parts are already `sync_all`'d before the rename).
- Deleting ordinary stale cache files before hydration is not directory-synced: Postgres is master and the cache is re-creatable. A local file pending takeover is not ordinary cache.
- `FULL` is necessary, not sufficient. It does not prove the CVM volume honours flushes.
- Databases below `memory_threshold` (10 MiB) are in-memory SQLite: there is no local file to fsync, and their durability is the Postgres save, as before. Store-master (1b) needs them file-backed.
- A database that has never been saved stays in memory, whatever its size. Once its first save succeeds, it can move to a local file if it exceeds `memory_threshold` and the promotion has enough disk space and succeeds.

## A local file without a saved copy

The node can find a file for a database that has no saved copy: the node database was restored from an older backup, or the file is from before saved copies existed. The file may be the only copy of the data, so the first request to the database, including an export, attempts to take it over:

1. The node checks a private copy (`PRAGMA quick_check`), folds in the WAL and checks the resulting size.
2. It records the pending takeover on disk, in `<database>.db.takeover` beside the file, with hard links to the original files and the SHA-256 of the checked image. Only then does it save the image, and only if there is still no saved copy and the space is live. A later try that produces other bytes from the same files adds its checksum to the first.
3. It reads the saved copy back. It installs it, and clears the pending takeover, only if it is one of these images. If a different copy won the first save, or the node cannot determine what was saved, requests are refused rather than loading the other copy. Restarting does not clear a pending takeover: the next request checks the saved copy again, or repeats the save if there is none.

The node logs `sql_local_file_taken_over` or `sql_local_file_refused` at `WARN`, without the space or database name. Refusal responses:

- `409 sql_local_copy_unreadable`: the file is damaged or not a database. Somebody has to look at it.
- `507 sql_database_size_limit`: it is larger than a saved copy may be.
- `507 sql_disk_headroom`: there is no room for the copy.
- `503 unavailable_retryable`: anything else. After a failure the next try waits, like after a failed checkpoint save.

A full space does not stop the take-over; the database counts towards the space from then on. Restoring only the node database does not undo an SQL database created after that backup if its local file is still present. Deleting a space removes its files, with or without a saved copy.

### When another copy was saved first

A saved copy can appear while the node is taking a file over, for example from another node that uses the same node database. The node then keeps both copies and refuses the database until somebody chooses one. This needs access to the node's data folder. On a server hosted by TinyCloud only the operator has it: contact TinyCloud support.

Do not delete or empty the folder `<name>.db.takeover` to get past the refusal: it can hold the only complete local copy. Going back to an older version is no way around it either: that version does not know the folder and can replace or delete `<name>.db`.

`<sql path>` below is the folder the node is configured with, `storage.sql.path`. If it is not set, it is `<datadir>/sql`.

**When to investigate a possible conflict.** Requests to the database keep getting `503 unavailable_retryable`, also after a restart, the log repeats `sql_local_file_refused` with `error_class` `unavailable`, and both of these exist:

- a folder `<sql path>/<space>/<name>.db.takeover`: `find <sql path> -type d -name '*.db.takeover'`
- a row in the node database: `SELECT revision, updated_at FROM database_artifact WHERE service = 'sql' AND space = '<space>' AND name = '<name>'`

Take `<space>` and `<name>` from the path that `find` prints: the name of the folder above, and the name of the found folder without `.db.takeover`. The node database uses exactly these two. Do not work them out from the name an app uses. If there is no row, nothing has to be chosen: the node tries to save the file again at a later request. The log line alone is not enough, because other failures write it too.

**What is where.** The folder holds the original files (`original.db` and, if there were any, `original.db-wal` and `original.db-journal`) and `image`, the SHA-256 of the checked copy the node made from them. There can be several, one per line: a later try can produce other bytes with the same data, and each of these copies may take the place of the file. The checksums in the node database are calculated differently and cannot be compared with it. The other copy is in the node database.

**Look at the local copy.** Stop the node. Copy the whole folder to a place outside `<sql path>` and open only that copy:

    cp -r <sql path>/<space>/<name>.db.takeover <other place>/look
    sqlite3 <other place>/look/original.db

Do not open the files in the folder itself, or `<name>.db` beside it: SQLite changes them when it opens and closes them. Do not copy `original.db` alone: the newest rows can be in `original.db-wal`.

**Look at the saved copy.** The node does not export it while it refuses the database, and there is no command that reads it from the node database. It can be looked at after the next step, which keeps the local copy.

**Continue with the saved copy.** With the node stopped, move the folder `<name>.db.takeover` to a place outside `<sql path>`, and start the node. The next request loads the saved copy and replaces `<name>.db`. From then on the moved folder is the only place with the local copy, so look at it only through a further copy. The node no longer knows the moved folder: deleting the space does not delete it, so remove it when it is no longer needed.

**Continue with the local copy.** There is no safe way to do this today. No command replaces a saved copy with a file, and changing or deleting rows in the node database by hand is not supported. What is possible: continue with the saved copy, then write the missing data from the local copy into the database with ordinary requests. The node does not merge the two.

## Outcomes in this phase

| | meaning |
|---|---|
| **Rejected** | Rolled back before COMMIT: no effect on the local file, Postgres or any later snapshot. Reservation refusals (`sql_database_size_limit`, `sql_disk_headroom`, owner budget `402`), `SQLITE_FULL`, any statement error (the whole request), and a COMMIT that returns an error. |
| **Committed** | The local COMMIT returned and, for a file-backed database with `FULL`, its WAL fsync did; and the Postgres save succeeded. Only then is success returned. |
| **Unknown** | Unchanged TC-1274 `outcome_unknown`: the Postgres save was sent and its outcome is not known. |

Unchanged on purpose: a failed Postgres save discards the local state. A local commit that was never released (the process died after COMMIT, before the response) is dropped when the service next re-hydrates from Postgres, which is correct while Postgres is master.

**COMMIT error.** If COMMIT's fsync fails after the WAL frames were written, SQLite reports the error and the request is reported as rejected, but the commit can still appear when the file is next opened. That is harmless here: the node discards the local state (`CommitFailed`) and re-hydrates from Postgres, which never saw the write. Under store-master (1b and later) it is an outcome-unknown case: keep the local WAL and answer `outcome_unknown`.

A kill -9 test cannot inject "after COMMIT, before its fsync completed"; `before_commit`, `after_commit` and `before_response` seams cover the cuts that exist. SIGKILL does not drop the page cache, so the tests prove the commit protocol, not power loss.

## Settings

`[global.storage.sql]`; env `TINYCLOUD_STORAGE__SQL__<NAME>` (the legacy single-underscore form works for names without an underscore).

| key | default | meaning |
|---|---|---|
| `synchronous` | `"full"` | `"full"` or `"normal"`; the rollback flag. This is the durability fix, not a limit. |
| `max_database_bytes` | `0` (no cap) | per-database size cap, enforced by SQLite's `max_page_count` |
| `min_free_bytes` | `0` (check off) | disk kept free after all in-flight reservations; `0` disables the gate, the reservation and the free-space checks before COMMIT (a full-disk error still reads free space once, see Errors) |
| `max_artifact_write_bytes` | `64 MiB` (on) | the largest SQL or DuckDB artifact payload saved in one statement (TC-2961). A larger whole checkpoint is refused before it is sent, with `507 sql_database_size_limit`, and the local change is discarded. `0` turns it off, for local tests only |
| `max_artifact_read_bytes` | `64 MiB` (on) | the largest stored SQL or DuckDB checkpoint or WAL delta the node loads (TC-2961). A larger database is refused before any of it is read, with `507 sql_database_size_limit`, instead of being loaded whole. `0` turns it off; otherwise the node refuses to start with it below `max_artifact_write_bytes` (or with that off), since databases between the two would be saved and then unloadable |

**`max_database_bytes` and `min_free_bytes` are off by default.** They are Sam's decision (card `sql-storage-report-read`) and are set by config once he answers; an unmeasured cap could refuse real users' databases. The mechanism is fully tested with explicit values. What stays on by default besides `synchronous`: the transaction per write request, the owner-budget limit and the two artifact limits below.

**The artifact write limit is on by default (TC-2961).** A whole checkpoint is saved as one parameter of one statement, and PostgreSQL needs a multiple of it in memory, so one tenant's large database could take down the shared primary. A database whose checkpoint exceeds 64 MiB cannot persist a write until artifacts are stored in bounded parts (TC-2917). After a whole-checkpoint save fails or is refused, the database's writes are refused without reloading it (`507` after a refusal, `503 unavailable_retryable` after a failure) for 30 s, doubling per further failure up to 15 min; reads are not affected, and a successful checkpoint save ends the back-off. A save cut while it still waits for its large-transfer slot (below) sent nothing and starts no back-off. The back-off is held in the node's memory: a restart clears it, and each node instance keeps its own.

**The artifact read limit is on by default (TC-2961).** A database whose stored checkpoint or WAL delta exceeds 64 MiB is not loaded: every request to it is answered `507 sql_database_size_limit` until artifacts are stored in bounded parts (TC-2917). A database already stored over the limit becomes unreadable, not only unwritable; count such rows before deploying the limit or lowering it.

**Loaded SQL databases over the save limit are read-only (TC-1491).** Hydration
retains the stored checkpoint size alongside the actor's lineage. If it exceeds
`max_artifact_write_bytes` (and that limit is nonzero), every SQL mutation is
refused before execution with `507 sql_database_size_limit`, including small
writes that would fit in a WAL delta, DDL, schema initialization and writable
PRAGMAs. No snapshot or checkpoint is read for the refusal. Reads and exports
continue to work within the read limit. Reloading recomputes admission from
durable metadata; discarding the database clears it with lineage. This is always
on, uses the existing save limit, and adds no configuration switch.

**At most two artifact transfers over 8 MiB run at once per node (TC-2961)**, shared by every tenant and by SQL and DuckDB, first come first served, with no per-tenant share. Further ones wait holding no database connection. How long one can wait and run depends on its path:
- a SQL checkpoint save: wait and upload together within `artifact_transfer_timeout_ms` (45 s); a save cut while still waiting answers `503` and starts no back-off;
- a SQL load: wait and download together within `hydration_max_ms` (600 s), in a task that outlives its callers, who answer `503` after `hydration_wait_timeout_ms` (30 s);
- DuckDB: bounded only by the `/invoke` request deadline where it applies.
Transfers of 8 MiB or less are not counted.

**Owner budget is not switchable and can refuse a write today's code allows.** `max_page_count` is set from the owner's remaining quota (`limit - used`, the same `storage_check` read as before). Today a write that overshoots a non-zero remainder is allowed once and only the next one is refused with 402; now the overshooting write itself is refused with 402 before COMMIT. The comparison is the database's page growth against the remainder, the unit the quota already charges (logical database size); growth that frees pages elsewhere in the file is not counted, so it is never stricter than the charge.

## Errors

| error | HTTP | body prefix |
|---|---|---|
| per-database size cap | 507 | `sql_database_size_limit:` |
| disk headroom | 507 | `sql_disk_headroom:` |
| owner budget (existing `StorageWouldGrow`) | 402 | the TC-619 quota body |
| local COMMIT failed | 500 | `sql_commit_failed:` |
| the only copy is a local file the node cannot read | 409 | `sql_local_copy_unreadable:` |

507, not 413: the SQL client maps 413 to `SQL_RESPONSE_TOO_LARGE`, the KV and quota clients read it as an exhausted storage plan, and TC-1012's 413 is the request body cap.

A write that fails because the disk is full is answered as `sql_disk_headroom` (507) in every configuration. When SQLite reports the database full, the node reads the free space once; if it is below a fixed floor of 16 database pages, the disk is the cause, whatever `min_free_bytes` is set to. Otherwise the owner budget (402) or the per-database cap (`sql_database_size_limit`, 507) is the cause.

## Scope notes

**What counts as a write.** `Execute`, `Batch` and `ExecuteStatement` are always wrapped (a read inside a batch is wrapped too; only telemetry notices). A single `Query` is wrapped, gated and reserved when `parser::classify_sql` says it is not read-only. That classification covers writes nested in a query tree (TC-1585): a `WITH … INSERT` or `WITH … UPDATE` is a write, so it gets the transaction, the owner budget, the size cap and the pre-commit gate like any other write. The answer does not depend on the caller's abilities; a read-tier grant is only a shortcut (its writes are refused anyway). The route uses the same classifier (`sql_request_is_write`) to decide whether to read the owner's budget, and calls the `*_authorized` service entry points (`execute_with_budget_authorized`, `execute_without_growth_authorized`, `execute_authorized`), so the budget path carries the per-statement authority of TC-1581. `needs_transaction` is the one place this is decided for a request.

**PRAGMA.** A request that carries a `PRAGMA` (admin only) runs in the same transaction as any other write request, and is limited, gated and reserved like one. The actor's connection reset after a request that held a non-report `PRAGMA` (TC-1586) runs after the request, after the transaction has ended. `PRAGMA synchronous` is not on the admin allow-list, so it cannot be read or set through a request.

**Retire order.** When that reset fails, the actor is retired (deregistered before the error reply, TC-1594 tracks closing the connection first). The pre-commit gate and the reservation release are on the same path as before: the reservation is released by a drop guard in `SqlService::execute_locked` when the request returns, whatever the actor did, so the retire order does not change it. A request that triggers the reset held a `PRAGMA`; its transaction and its reservation have ended before the reset runs. The actor also retires when a connection is still inside a transaction after a request.

The withdrawn `Publication` entry point keeps its capabilities read available;
other commands also receive the oversized-checkpoint refusal when applicable.
DuckDB is unchanged: it has the analogous small-WAL/full-checkpoint issue and is
not enabled in production.
