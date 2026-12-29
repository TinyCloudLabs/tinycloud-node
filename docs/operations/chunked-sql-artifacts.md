# Opt-in database artifact parts

Opt-in SQL and DuckDB persistence stores checkpoints and cumulative WAL as immutable PostgreSQL parts.
Each payload statement carries at most 1 MiB. A metadata-only compare-and-swap
publishes a sealed part; successful writes retain the existing durability and
lineage semantics. Hydration verifies the part CID before publishing its cache.

What this page says about DuckDB applies to builds with the `duckdb` feature.
Container images and release archives do not enable it: they open no DuckDB
database, keep stored ones, and delete a space's DuckDB parts and local files
with the space.

A database stored in parts is not held to the single-row read limit
(`storage.sql.max_artifact_read_bytes`, TC-2961): each statement reads at most
1 MiB, and hydration stages the parts in files beside the cache. Its size is
bounded by the artifact and account capacities when it is written; a read does
not re-check them, so a database written under a larger capacity still loads
whole after the capacity is lowered. A read into a sink that keeps the whole
artifact in memory waits for one of the node's large-transfer slots when it
exceeds 8 MiB. A SQL export of a database in parts is held to neither the read
limit nor a slot yet; that is required before the switch is enabled.

The switch is off by default. Set explicit capacities before enabling:

```toml
[storage.sql]
chunked_artifacts = false
chunked_artifact_max_bytes = 0
chunked_account_max_bytes = 0
```

Both capacities must be positive when enabled. No capacity defaults are chosen
by this slice. The account capacity is charged to the space owner, across its
spaces, including legacy live artifacts, staged uploads and retained parts.
Reservations are atomic per owner. Quota refusal uses the SQL storage refusal.

After a checkpoint, file-backed SQL mutations can publish an owned cumulative WAL
smaller than 8 MiB without rewriting the checkpoint. Larger WALs and writes
forbidden from growing use a fresh checkpoint. In-memory databases use
checkpoints. Both kinds of part use the same 1 MiB statement limit, and the
artifact ceiling covers checkpoint plus WAL together. Conversion of existing
artifacts follows separately. Enabling parts does not convert legacy rows or
bypass their single-row read limit: an existing legacy checkpoint or WAL over
64 MiB still answers `507 sql_database_size_limit` with the default limits.
The train includes no converter for those rows. Already-published parts load
without that single-row limit, including with the switch off.
Aborted and superseded parts enter a fenced deleting state; reclamation deletes
at most one payload chunk per statement and releases its charge only after all
bytes are gone. A periodic collector recovers uploads whose 120-second lease
expired. Lease expiry determines eligibility; part identity and state fence
uploads against concurrent reclamation. Active sealed uploads retain their lease
until publication. Deleted artifacts are reclaimed by the same mechanism.
DuckDB uses owned checkpoint and WAL files under the same capacities. Its
imports stream the already-buffered public request into bounded artifact
statements. Legacy data remains readable. Drain
older writers before enabling this format; turning the switch off does not
convert published parts back to legacy blobs. Current readers understand both
layouts; legacy persistence refuses a database already using parts.

With at-rest encryption on (TC-887, `at_rest.mode = "encrypt"` or `"strict"`),
each part is written sealed: every chunk of up to 1 MiB of plaintext is its own
TCE1 envelope, bound to the row, the part's kind, id, plaintext size and chunk
count, and the chunk's position (`docs/at-rest/INTERFACES.md` §4 and §8).
`artifact_part.encoding` records it per part (`NULL` = plaintext, `1` = TCE1),
migration `m20261220_000000_artifact_part_encoding`. A row's parts may differ:
a plaintext checkpoint can carry a sealed WAL.

- **Accounting:** `size_bytes`, `chunk_count` and the content hashes stay those
  of the plaintext. Reservations, credits and reclamation charge the bytes a
  part stores, `artifact_part_stored_bytes(size_bytes, encoding)`, so a sealed
  part's charge includes the envelope overhead (64 bytes per chunk plus 16 per
  64 KiB segment). `chunked_artifact_max_bytes` still caps the plaintext size.
- **Quota for rewrites:** a write that replaces a part with one of no more
  plaintext bytes is admitted even when sealing it puts the account over its
  cap, so an account filled with plaintext parts can still be rewritten after
  `encrypt` is on. A larger write is admitted only within the cap.
- **Re-seal job (`artifact-part-reseal`):** runs in `encrypt` and `strict` while
  the keys are unlocked. It copies a published plaintext part into a sealed part
  with the same plaintext, checked against the part's hash, and swaps it in at
  the same revision with a new manifest tag. A write that lands first wins and
  the copy is dropped. The copy is charged with no quota check, so a full
  account still converts; the overlap ends when the collector frees the
  plaintext part. A copy left by a stopped process is freed once its lease runs
  out. A frozen row (SQL store cutover) is converted once it is unfrozen.
  - **Pace:** `storage.sql.part_reseal_bytes_per_second` (default `4 MiB`,
    minimum `256 KiB`; `0` turns the job off) caps the plaintext copied per
    second.
  - **Failures:** a part whose copy fails for a reason other than contention is
    tried again after a wait that starts at 10 s and doubles per failure, up to
    an hour. Each failure is logged at warn with `stage=artifact_part_reseal`, an
    `error_class` (`hash_mismatch`, `size_mismatch`, `integrity`, `database`,
    `other`) and the failure count. A part whose bytes do not match its hash or
    size cannot be read either way; it is reported but does not hold up
    completion.
  - **Metrics:** `tinycloud_sql_part_reseal_remaining_parts{state}` (`tagged`,
    `untagged`, `frozen`, and `failing` for parts waiting to be retried),
    `tinycloud_sql_part_resealed_total{unit="parts"|"bytes"}` and
    `tinycloud_sql_part_reseal_failures_total{reason}`. The job logs
    `artifact_part_reseal_completed` when a walk finds nothing left to convert,
    and `artifact_part_reseal_deferred` for a pass that could not run.
- **`encrypt`:** reads plaintext and sealed parts and writes sealed parts only.
  The job converts every plaintext part of an unfrozen row.
- **`strict`:** reads sealed parts. Before conversion is recorded it also reads
  the plaintext parts of a row whose manifest tag verifies (a row a node in
  `encrypt` or `strict` wrote), and the job converts those. It refuses
  (`LegacyPlaintextRefused`) the plaintext parts of a row without a manifest tag
  (a row written in mode `off`), never converts them and does not tag a WAL
  written over such a checkpoint. When a walk finds no tagged plaintext part
  left on any row, frozen rows included, the job stores a completion record in
  `artifact_part_strict`: an authenticated tag under a key derived from the
  deployment's object-name key (`docs/at-rest/INTERFACES.md` §4). Every node in
  `strict` that reads a valid record refuses every plaintext part from then on,
  across restarts, as it refuses legacy single-row payloads; the job does not
  run again. A record that is missing or does not verify counts as not
  recorded, and the job runs again and stores a new one.
- **Order:** run `encrypt` until `tinycloud_sql_part_reseal_remaining_parts`
  reports no `tagged`, `untagged` or `frozen` parts, then switch to `strict`.
  Rows still holding untagged plaintext parts when `strict` starts become
  unreadable until a node in `encrypt` rewrites or converts them. With the job
  off (`part_reseal_bytes_per_second = 0`) `strict` never records completion.
- **Rollback:** a build without this change cannot read sealed parts, and the
  migration is forward-only. Roll back below it only with no sealed part
  (`SELECT count(*) FROM artifact_part WHERE encoding IS NOT NULL`); a
  deregister rollback must include `m20261220_000000_artifact_part_encoding`.

Do not enable for prolonged operation until the approved ceiling load acceptance and
remaining conversion slice is complete. On each test release, report
reserved, staged and retained bytes from the following metadata-only inventory:

```sql
SELECT a.owner, a.legacy_bytes, a.reserved_bytes, a.credit_bytes,
  a.legacy_bytes+a.reserved_bytes-a.credit_bytes AS quota_bytes,
  (SELECT COALESCE(sum(octet_length(c.payload)),0)
   FROM artifact_chunk c JOIN artifact_part stored
   USING (service,space,name,part_id) WHERE stored.owner=a.owner) AS stored_chunk_bytes,
  COALESCE(sum(p.size_bytes) FILTER (WHERE p.state='uploading'),0) AS uploading_bytes,
  COALESCE(sum(p.size_bytes) FILTER (
    WHERE p.state IN ('sealed','deleting') AND NOT EXISTS (
      SELECT 1 FROM database_artifact d WHERE d.service=p.service
        AND d.space=p.space AND d.name=p.name
        AND (d.checkpoint_part_id=p.part_id OR d.delta_part_id=p.part_id)
    )),0) AS retained_bytes
FROM artifact_account a LEFT JOIN artifact_part p ON p.owner=a.owner
GROUP BY a.owner,a.legacy_bytes,a.reserved_bytes,a.credit_bytes;
```

No content is selected by this inventory. Existing-row conversion and the
approved isolated-copy procedure are outside this first slice. Explicit SQL
exports still return their complete response body; the transfer-buffer bound
applies to persistence and hydration, not that public response format.

Quota enforcement is activated atomically with an exact-owner metadata inventory.
After activation, the same database owner-row lock accounts for legacy SQL and
DuckDB writes, including writes made by an older binary. This activation remains
in force if a reader starts with the feature switch off. Database triggers also
refuse a legacy update of a published checkpoint-parts layout atomically; the
layout marker and generation are metadata, not payload contents. A flag-off
legacy read or write adds no client-side layout probe.

Before the first activation, the quota trigger is disabled: legacy requests add
no client layout probes or quota queries. The field-only layout guard remains
installed for mixed-version writes. First activation enables owner accounting
under the same short writer fence used for its initial inventory.
After activation, switching off new chunked databases does not disable support
for already-published parts: current nodes continue their file-based writes
using the persisted capacities, and keep the collector running.

Operators use the value-free `artifact_part_collection_failed` event to investigate deferred reclamation.

A replacement may overlap its current database's bytes: at most one replacement
per database receives a credit, bounded by the smaller of current and staged
sizes. Full staged bytes remain visible in `reserved_bytes`. A pending shrink
never releases capacity for another database. Credit is released only when the
old part is reclaimed, or the staged upload is reclaimed after abort; legacy
replacement credit is released atomically with publication. Admission evaluates
account usage minus the current database size plus its proposed replacement.
Thus a full account can shrink, cannot grow above its quota, and cannot reuse
the same database's credit for a second simultaneous replacement.

Published parts have a distinct state and infinite lease, and are excluded from
both global and owner-local reclamation indexes. Inline cleanup is best effort,
scoped to the uploading owner, at most 16 steps and 100 ms per pass; its errors
do not fail the save. A writer first prioritizes its own database's eligible
predecessors for at most two seconds; active upload leases are never stolen.
Failed owners are excluded for the remainder of a collection pass so other
owners can continue. Owner-lock waits at reservation are bounded at 50 ms. Background passes are limited to 128 steps and one second
per 10-second tick. GC lock acquisition waits at most 50 ms per statement.
An owner already above its quota can replace a database with an equal or
smaller image; that exception admits no growth and does not free pending shrink
capacity for other databases.

A WAL publication checks the exact durable revision and checkpoint CID. It
replaces only the WAL pointer and logical CID, advancing the layout generation;
the checkpoint pointer and bytes remain unchanged. Readers verify each part CID
and the combined logical CID, then recheck both pointers and the generation
before publishing the cache. A full checkpoint retires both previous parts.
Each retired part releases its charge and associated overlap credit only after
its final chunk is removed, so a partially collected pair stays accounted.

Roll out WAL-capable readers to every instance before enabling the switch.
Checkpoint-only part readers fail closed on WAL layouts. Schema changes are
forward-only (the two PostgreSQL migrations' `down` refuses). Both `up` steps
are re-runnable: running `up` again after deleting BOTH `seaql_migrations` rows
(`m20261113_020000_artifact_chunk_wal` and
`m20261113_030000_artifact_part_lifecycle`) is tested. Booting the previous
image on the changed schema after such a row-only delete is proposed but
untested. Switching the feature off keeps existing layouts readable and
writable by the current binary, and does not downgrade their format.

New DuckDB databases with parts enabled start file-backed under the existing
node data directory, regardless of the in-memory threshold. Their actor fence
protects checkpoint/WAL copies. Closing or idle-evicting an actor removes its
cache files after the native connection is closed; the next access rehydrates
from durable parts. The files are renamed aside while the actor's registration
is held and deleted after it is released, so other databases' lookups do not
wait on the deletion; if the process stops in between, the next hydration of
that database removes them. A spill directory left by a stopped process does
not block hydration, and an import that fails leaves no staged or imported
file. Legacy actors retain their existing storage behavior.

For disk headroom, each successfully persisted open database retains at most
the configured artifact ceiling in checkpoint plus cumulative WAL. A full
checkpoint also needs an owned temporary copy while streaming, and old/new
versions overlap in PostgreSQL until their deletions commit. PostgreSQL can reuse deleted storage after vacuum; relation files need not
shrink. Size refusal occurs after native execution.

DuckDB keeps disk headroom on the filesystem behind its cache. Both limits key
on `storage.sql.chunked_artifacts`: with it on, `storage.duckdb.min_free_bytes`
defaults to 2 GiB and `storage.duckdb.max_temp_directory_size` to 1 GiB per
connection; with it off both stay off unless set. The 2 GiB floor is
provisional until the `storage_headroom` event shows real headroom on
production nodes; operators tune it by config. With chunked artifacts on, the
node refuses to start unless the floor is at least
`storage.sql.chunked_artifact_max_bytes`, so the floor cannot be turned off
(0) while they are on: a write's save copies the database once more, and the
write's claim is kept until that copy is on disk. Leave a margin above that.

- A write is any request that can change the database: executes, batches,
  imports, and any query that is not purely plain `SELECT`-style queries and
  `EXPLAIN` without `ANALYZE` (so an admin's `PREPARE … AS INSERT` and
  `EXECUTE`, `CALL`, `CREATE SCHEMA` and the like count). SQL that fails to
  parse or is refused also counts, so while free space is below the floor it
  answers `507 duckdb_disk_headroom` rather than its 400 or 403.
- Before a write runs, it reserves its local database files' size (the bound
  of the snapshot copy its save can take); an import reserves twice its size.
  Reservations share the node-wide budget with SQL. A reservation that would
  leave less than the floor is refused with `507 duckdb_disk_headroom` and
  nothing runs.
- While a write runs, it is interrupted whenever free space is below what
  other operations hold plus the floor. It answers `507 duckdb_disk_headroom`,
  and the database's local copy is dropped and reloaded from its last saved
  artifact on the next request. So nothing from the request is kept: not a
  transaction that committed just before the interrupt was reported, and not
  the earlier statements of a non-transactional batch.
- A statement that spills past the per-connection limit also answers
  `507 duckdb_disk_headroom`. Read-only queries and exports reserve nothing and
  are not interrupted for headroom; only the spill limit applies to them.
- Hydration is not gated: it writes at most the artifact ceiling and is freed
  at eviction.
- At startup, before it serves, the node removes what a stopped process left in
  the DuckDB cache: spill directories and staging or renamed-aside files. The
  cache files themselves stay, because a legacy database reopens them.

**Where DuckDB's working files live in the dstack image.** The runtime image
sets no working directory and ships `tinycloud.toml` with `datadir = "./data"`,
so the content folder is `/data` and the DuckDB cache is `/data/duckdb`. Each
file-backed database keeps its main file (`<space>/<name>.duckdb`), `.wal` and
spill directory (`.tmp`) there, and a save's snapshot copies sit beside them. `TMPDIR` is `/data` too.
`docker-compose.dstack-postgres.yaml` mounts a volume only at `/data/sql`
(`sql-data`), so all of these are on the container's writable layer, which
has no size limit of its own. What bounds them is what is described above:
the compose sets `storage.sql.chunked_artifacts`, so the 2 GiB free-space
floor (measured with `statvfs` on the filesystem behind `/data/duckdb`, which
is the one backing the writable layer) and the 1 GiB spill limit per
connection apply; a database's artifact is at most
`storage.sql.chunked_artifact_max_bytes` (320 MiB there); and each connection
has `storage.duckdb.max_memory_per_connection` (128 MB by default). The cache
does not outlive the container: a database is reloaded from its saved
artifact on first use. With chunked artifacts on, new databases start
file-backed; a legacy database without a cache file starts in memory until it
passes `storage.duckdb.memory_threshold` (10 MiB), and DuckDB's default spill
location for an in-memory database is `.tmp` in the working directory (`/`),
under the same per-connection spill limit.

A follow-up compose change, not made here because it changes the attested
compose hash: mount a dedicated named volume at `/data/duckdb` (owned by
`1000:1000`, as `/data/sql` is) so DuckDB's files leave the writable layer,
and set `TINYCLOUD_STORAGE__DUCKDB__MIN_FREE_BYTES` and
`TINYCLOUD_STORAGE__DUCKDB__MAX_TEMP_DIRECTORY_SIZE` explicitly so the
compose hash attests the limits rather than their defaults.

Artifact, account and single-statement capacity refusals return 507. Existing
per-space growth refusals retain 402. A concurrent replacement or contended
reservation returns a retryable 503 without checkpoint back-off; staged
bookkeeping does not turn this positive pre-publication refusal into an
unknown write outcome. A genuinely lost publish reply retains its existing
unknown-outcome behavior. Expired uploads remain counted until collection.

An old-format checkpoint can be replaced by a full owned snapshot before WAL
parts attach. For DuckDB, both legacy and owned-WAL persistence first compare
the local main file's length and CID with the stored checkpoint under the
actor fence. A mismatch requires a complete checkpoint, including blocks
written directly to the main file by a large insert.

The feature remains off. Conversion and the ceiling-load benchmark still need
their separate acceptance before activation.
