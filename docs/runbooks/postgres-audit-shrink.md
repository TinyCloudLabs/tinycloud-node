# PostgreSQL Audit and Metadata Shrink Operator Runbook

This runbook covers pre-deploy concurrent index creation, node retention sweep configuration (`TINYCLOUD_RETENTION__*`), and online disk reclamation for PostgreSQL deployments.

---

## 1. Pre-Deploy Concurrent Indexes (Required Before Node Boot)

On non-empty PostgreSQL databases, the boot migrations require three indexes to be built **online and outside any transaction** before deploying the new node image. If any of these indexes are absent, invalid, mis-shaped, or still building on a non-empty table, the node refuses to lock the table and exits cleanly with instructions.

Connect to the PostgreSQL primary in autocommit mode (for example via `psql` without `BEGIN`; never inside a migration transaction):

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_invocation_issued_at
    ON invocation (issued_at);

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_epoch_order_pk_space_parent_child
    ON epoch_order (space, parent, child);

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_ability_pk_delegation_ability_resource
    ON ability (delegation, ability, resource);
```

### Verify All Three Indexes

Confirm every index is valid, ready, and live (`t` in all three boolean columns):

```sql
SELECT c.relname,
       i.indisunique,
       i.indisvalid,
       i.indisready,
       i.indislive
FROM pg_index i
JOIN pg_class c ON c.oid = i.indexrelid
WHERE c.relname IN (
    'idx_invocation_issued_at',
    'idx_epoch_order_pk_space_parent_child',
    'idx_ability_pk_delegation_ability_resource'
)
ORDER BY c.relname;
```

Expected rows:
- `idx_invocation_issued_at`: `indisunique = f`, `indisvalid = t`, `indisready = t`, `indislive = t`
- `idx_epoch_order_pk_space_parent_child`: `indisunique = t`, `indisvalid = t`, `indisready = t`, `indislive = t`
- `idx_ability_pk_delegation_ability_resource`: `indisunique = t`, `indisvalid = t`, `indisready = t`, `indislive = t`

If a `CREATE [UNIQUE] INDEX CONCURRENTLY` command was cancelled or failed, PostgreSQL leaves an unusable (`indisvalid = f`) index behind and `IF NOT EXISTS` will not replace it. Drop only the failed index concurrently and re-run its creation statement:

```sql
DROP INDEX CONCURRENTLY IF EXISTS <failed_index_name>;
```

### What Boot Does Next

Once all three concurrent indexes exist in a valid state:
1. `m20261211_000000_invocation_issued_at_index` validates `idx_invocation_issued_at` without acquiring a write-blocking lock.
2. `m20261211_010000_consolidate_epoch_order_and_ability_pks` promotes the two pre-built unique indexes to primary keys using metadata-only swaps (`ALTER TABLE ... DROP CONSTRAINT ...`, `ALTER TABLE ... ADD CONSTRAINT ... PRIMARY KEY USING INDEX ...`) and drops the subsumed secondary indexes (`idx_epoch_order_space_parent_child` and `idx_ability_delegation_ability`).

Deploy the node image only after verification passes. Ensure no long-running transactions hold open locks on `epoch_order` or `ability` during the brief metadata swap at boot. The swap waits at most 500 ms for its table lock and tries three times; if a long-running transaction still holds a lock on `epoch_order` or `ability`, the migration stops without changes and the node exits, so restart it once that transaction ends.

---

## 2. Retention Sweep Configuration (`TINYCLOUD_RETENTION__*`)

> **Safety Gate:** All retention, partitioning, archival, and drop flags default to OFF (`false` or unset). Deploy Part 2B (`m20261211_*` + bounded pruners) first, verify cluster health, and enable Option B stages deliberately only when rollout is approved.

After deploying the node image, bounded retention sweeps are controlled under `[retention]` or via environment variables (`TINYCLOUD_RETENTION__*`). All new shrink sweepers default to disabled (`false` or unset) so operators can enable them deliberately.

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `TINYCLOUD_RETENTION__ENABLED` | `false` | Master enable switch for the hourly retention job. |
| `TINYCLOUD_RETENTION__BATCH_ROWS` | `5000` | Maximum rows processed per transaction batch. |
| `TINYCLOUD_RETENTION__MAX_BATCHES_PER_SWEEP` | `10` | Maximum transaction batches run per hourly sweep for legacy invocation edge pruning, read-audit pruning, and expired/revoked delegation pruning. |
| `TINYCLOUD_RETENTION__PRUNE_INVOCATION_PARENT_EDGES` | `false` | Deletes historical `parent_delegation` edges whose `child` is not a stored `delegation` or `revocation`. Never deletes delegation or revocation edges. |
| `TINYCLOUD_RETENTION__READ_AUDIT_DAYS` | unset (`None`) | When set to an integer day count, deletes unreferenced `invocation` rows (and their `invoked_abilities` and `parent_delegation` child edges) older than the retention window while preserving all writes, deletes, ordering, erasures, shared purge residue, and replay rows. With `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ARCHIVE_LEGACY_INVOCATIONS=true` it deletes only rows the Option B archiver has already archived (see [Combining `READ_AUDIT_DAYS` with legacy archiving](#combining-read_audit_days-with-legacy-archiving)). |
| `TINYCLOUD_RETENTION__DELEGATION_EXPIRED_DAYS` | unset (`None`) | When set to an integer day count, deletes expired or revoked leaf `delegation` rows past the grace window while honoring all renewal, policy, session-graph, shared-residue, and revocation-tombstone safety guards. Deletes commit in transactions of at most 250 whole alias families each, so the purge lock is held briefly at any `BATCH_ROWS`. The `event_order` history entries of the deleted delegations and revocations go with them; `epoch` rows and each space's newest entry stay, so every space keeps its sequence (a delegation whose entry is its space's newest is pruned by a later sweep). A `tinycloud.kv/sync` cursor whose floor names a deleted entry restarts with a fresh bootstrap. |

Signed revocations and their grants stay until the grant's effective expiry. A grant without an end becomes eligible for clean-up 365 days after revocation, or after the configured grace period if longer. Grants to retired recipients use the configured grace period from revocation, regardless of which happened first. If a signed revocation is removed before the grant ends, its hash tombstone stays. Dependency and purge guards still apply.

### Rollout Sequence

1. Verify `TINYCLOUD_RETENTION__ENABLED=true` and confirm `BATCH_ROWS` / `MAX_BATCHES_PER_SWEEP` match primary I/O headroom.
2. Enable `TINYCLOUD_RETENTION__PRUNE_INVOCATION_PARENT_EDGES=true` first to drain historical invocation edges in bounded transactions. You can temporarily increase `TINYCLOUD_RETENTION__MAX_BATCHES_PER_SWEEP` during catch-up if replica lag and WAL generation stay within normal thresholds, then return it to the steady-state value.
3. Set `TINYCLOUD_RETENTION__READ_AUDIT_DAYS` (for example `30` or per your operational retention policy) and `TINYCLOUD_RETENTION__DELEGATION_EXPIRED_DAYS` (for example `30`) once the cluster is steady.
4. Monitor table dead tuples and sweep logs (`retention: pruned ...`) to confirm clean progress.

---

## 3. Zero-Downtime Disk Reclamation

PostgreSQL `DELETE` operations mark rows dead and make pages reusable internally (`VACUUM`), but standard `VACUUM` rarely shrinks physical table file size (`pg_relation_size`) on disk when live tuples remain near the end of the heap. Reclaim OS disk space online without taking an extended `ACCESS EXCLUSIVE` lock using one of the approaches below.

### Option A: `pg_repack` (Recommended When Extension Is Available)

Run `pg_repack` one table at a time during low-traffic windows, verifying sufficient free storage exists for a temporary shadow copy of the largest target table plus its indexes:

```bash
# Dry-run / verify extension connectivity first
pg_repack --dry-run --no-superuser-check -d "$DATABASE_URL" --table invocation

# Compact tables sequentially (order from largest freed space downward)
for tbl in parent_delegation invoked_abilities invocation ability delegation; do
  pg_repack --no-superuser-check -d "$DATABASE_URL" --table "$tbl"
done
```

Operational safeguards:
- Check free disk headroom before compacting large tables (`>= 1.2x` current table + index size).
- Monitor replication lag and WAL throughput between tables; pause or increase `--wait-timeout` if replica lag rises.
- Run `ANALYZE` on compacted tables after `pg_repack` completes so planner statistics stay current.

### Option B: Managed Online Table-Swap / Index Compaction (Without `pg_repack`)

On managed PostgreSQL platforms (such as PlanetScale Postgres) where superuser/unprivileged extensions may be restricted, or when reclaiming bloat without `pg_repack`:

1. Ensure autovacuum or manual `VACUUM (VERBOSE, ANALYZE) <table>;` has reclaimed free space maps on affected tables so newly ingested rows reuse existing heap pages instead of growing disk further.
2. Compact bloated B-tree indexes online with zero write downtime:
   ```sql
   REINDEX INDEX CONCURRENTLY idx_invocation_issued_at;
   REINDEX TABLE CONCURRENTLY invoked_abilities;
   REINDEX TABLE CONCURRENTLY parent_delegation;
   ```
3. To reclaim physical heap size without downtime when `pg_repack` is unavailable, use your managed database provider's zero-downtime logical replica / branch-and-cutover workflow (create a synced replica/branch, rewrite or compact tables there, verify checksums/row counts, and cut over connection endpoints atomically).
4. **Never run `VACUUM FULL` or `CLUSTER` on live primary tables**: both hold `ACCESS EXCLUSIVE` for the full rewrite duration and block all reads and writes.

---

## 4. Health & Size Verification

Inspect table and index sizes alongside live vs. dead tuple estimates (metadata-only, non-blocking):

```sql
SELECT relname,
       pg_size_pretty(pg_table_size(relid))     AS heap_and_toast,
       pg_size_pretty(pg_indexes_size(relid))   AS indexes,
       pg_size_pretty(pg_total_relation_size(relid)) AS total,
       n_live_tup,
       n_dead_tup
FROM pg_stat_user_tables
WHERE schemaname = 'public'
  AND relname IN (
      'invocation',
      'invoked_abilities',
      'parent_delegation',
      'delegation',
      'ability',
      'epoch_order'
  )
ORDER BY pg_total_relation_size(relid) DESC;
```

---

## 5. Rollback Notes

- Retention configuration rollback: unset `TINYCLOUD_RETENTION__READ_AUDIT_DAYS`, `TINYCLOUD_RETENTION__DELEGATION_EXPIRED_DAYS`, and set `TINYCLOUD_RETENTION__PRUNE_INVOCATION_PARENT_EDGES=false` in configuration and restart/reload.
- Schema rollbacks follow the repository's forward-compatible deployment rules: before booting a previous binary, verify index compatibility and avoid dropping indexes still used by concurrent readers (`DROP INDEX CONCURRENTLY` only when no live release depends on the index).

---

## 6. Option B: Weekly Read-Audit Partitions and Verified S3 Archival (`keep-all-reads-30d-s3-archive`)

Option B keeps **all** read-audit logs (both owner self-reads and delegated reads) in PostgreSQL for at least 30 days, archives older records to a dedicated S3 bucket as `.jsonl.gz` + `.manifest.json` bundles with SHA-256 and `row_id_digest` verification, and drops old weekly partitions or legacy read rows only after S3 read-back verification succeeds.

### Architecture Overview

1. **Weekly PostgreSQL partitions (`read_audit_event`):**
   - `m20261214_000000_read_audit_partitioned_archive` creates the range-partitioned `read_audit_event` table (`PARTITION BY RANGE (issued_at)`, including an indexed nullable `space` column plus `invoker` index for fast per-space purge deletes) and the operational `read_audit_archive_manifest` ledger table without locking existing tables (`invocation`, `invoked_abilities`, `parent_delegation`, `kv_write`, `kv_delete`).
   - Weekly UTC Monday-to-Monday partitions (`read_audit_event_wYYYYwWW`) are pre-created ahead of traffic (`partition_lookahead_weeks = 4`) and created on demand if needed, using a 500 ms `lock_timeout` with three retries, no `DEFAULT` partition, and skipping already-expired past windows (`window.end <= cutoff`).
2. **Client-side `TCE1` encryption, per-space crypto-shredding, and streaming S3 archival (`retention_archive`):**
   - Closed partitions whose entire week ended before the UTC midnight cutoff (`window_end <= cutoff`) are streamed in bounded keyset pages per space into temporary files (`max_part_rows = 25000`, `max_part_uncompressed_bytes = 33554432`), gzipped, sealed client-side under `TCE1` (`BlobIdentity::ReadAuditArchive`), and uploaded via streaming `put_file` (`if_none_match("*")` + SHA-256 checksums) alongside opaque `.manifest.json` and partition `.index.json` files.
   - Single-space bundles seal directly under that space's active `at_rest` DEK; multi-space bundles derive a per-space-set DEK via HKDF-SHA256 over every referenced live space's DEK so purging any referenced space renders the archive permanently unreadable. When `retention.read_audit_archive.enabled = true`, the node requires `at_rest` and refuses to boot without it (there is no plaintext archive mode). A node whose keyring boots locked (escrow recovery pending) starts with the archive paused: nothing is uploaded, detached or deleted until the keys unlock, each sweep logs `retention_archive_failed` with `error_class = "archive_crypto"` meanwhile, and the next sweep after recovery resumes.
   - Before any partition is detached or any row is deleted, the archiver checks `HeadObject` (`ChecksumMode::Enabled`, falling back to streaming `GetObject` SHA-256 only when HEAD omits checksums) and reads back/parses the manifest and partition index, recording `'verified'` receipts in `read_audit_archive_manifest`.
3. **Lock-safe detach, re-check, and drop:**
   - When `drop_after_verify = true`, the partition is detached via `ALTER TABLE read_audit_event DETACH PARTITION ... CONCURRENTLY` (or `FINALIZE` if recovering an interrupted detach).
   - After detach freezes the table against new inserts, the archiver recomputes row count and `row_id_digest` directly from the detached table. If any late-arriving row landed before detach completed, it re-archives and re-verifies the frozen table before calling `DROP TABLE` with a 500 ms `lock_timeout` and marking manifests `'dropped'`.
4. **Alignment with `event_order` history pruning and sweep cadence:**
   - Partitioned `read_audit_event` rows do not enter `event_order`. When archiving historical read invocations (`archive_legacy_invocations = true`), Option B preserves every `invocation` referenced by `event_order`.
   - When `TINYCLOUD_RETENTION__ENABLED=true`, the retention sweeper runs at boot and every 5 minutes, executing Option B archival/drops before the `READ_AUDIT_DAYS` read-invocation prune and bounded delegation pruning. When `TINYCLOUD_RETENTION__ENABLED=false` with `STORAGE_MODE=partitioned`, the standalone `read-audit-partition-maintainer` runs at boot and hourly to keep weekly partitions pre-created.

### S3 Bucket, IAM Setup, and 365-Day Lifecycle Expiration

Create a dedicated S3 archive bucket separate from the block storage bucket (`storage.blocks`), the purge ledger bucket (`storage.purge_ledger`) and the deletion ledger backup bucket (`encryption_network.deletion_ledger_backup`), with versioning and server-side encryption enabled. Configure an S3 lifecycle rule to expire archived objects and noncurrent versions after **365 days** (`Expiration = 365 days`, `NoncurrentVersionExpiration = 365 days`, applied across the archive bucket / prefix). Grant the node archive credential only:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject"],
      "Resource": "arn:aws:s3:::<read-audit-archive-bucket>/*"
    },
    {
      "Effect": "Deny",
      "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"],
      "Resource": "arn:aws:s3:::<read-audit-archive-bucket>/*"
    }
  ]
}
```

Example S3 Lifecycle Configuration (365-day expiration including noncurrent versions):

```json
{
  "Rules": [
    {
      "ID": "read-audit-archive-expire-365d",
      "Status": "Enabled",
      "Filter": { "Prefix": "read-audit/v1/" },
      "Expiration": { "Days": 365 },
      "NoncurrentVersionExpiration": { "NoncurrentDays": 365 },
      "AbortIncompleteMultipartUpload": { "DaysAfterInitiation": 7 }
    }
  ]
}
```

### Environment Variables (`TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__*`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ENABLED` | `false` | Master enable switch for Option B archival and drop operations. Requires `at_rest`; while the keyring is locked the archive pauses instead of stopping the node. |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORAGE_MODE` | `legacy_invocation` | Read-audit write target (`legacy_invocation` or `partitioned`). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__RETENTION_DAYS` | unset (`None`) | Minimum hot retention age in PostgreSQL before archival (minimum `7`, for example `30`). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ARCHIVE_LEGACY_INVOCATIONS` | `false` | Archives and (when `drop_after_verify = true`) prunes unreferenced legacy read rows from `invocation` using the exact Part 2B exclusion predicates. Can be combined with `TINYCLOUD_RETENTION__READ_AUDIT_DAYS`, which then deletes only archived rows (see below). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__DROP_AFTER_VERIFY` | `false` | When `false`, uploads and verifies bundles without detaching partitions or deleting rows; archived legacy read rows are listed in `read_audit_archived_invocation` and not uploaded again. When `true`, detaches/drops verified partitions and prunes verified legacy read rows. |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__PARTITION_LOOKAHEAD_WEEKS` | `4` | Future weekly partitions kept pre-created (`1..=52`). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__MAX_PARTITIONS_PER_SWEEP` | `2` | Maximum expired weekly partitions processed per 5-minute retention sweep (`1..=52`). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__MAX_PART_ROWS` | `25000` | Maximum archived rows per `.jsonl.gz.tce1` part bundle (`>= 1`). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__MAX_PART_UNCOMPRESSED_BYTES` | `33554432` | Maximum uncompressed JSONL bytes (`32 MiB`) per `.jsonl.gz.tce1` part bundle (`>= 1`). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__PREFIX` | `read-audit/v1/` | S3 key prefix for `.jsonl.gz.tce1` part bundles, `.manifest.json` sidecars, and `.index.json` partition indexes. |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORE__TYPE` | unset (`None`) | Archive store backend (`S3` or `Local`). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORE__BUCKET` | unset | Dedicated S3 bucket name. It must differ from the `storage.blocks`, `storage.purge_ledger` and `encryption_network.deletion_ledger_backup` bucket names, also when the endpoints differ. |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORE__REGION` | unset | Optional AWS/S3 region override. |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORE__ENDPOINT` | unset | Optional S3-compatible endpoint URL. |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORE__ACCESS_KEY_ID` | unset | Optional dedicated archive access key ID (must pair with secret key). |
| `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORE__SECRET_ACCESS_KEY` | unset | Optional dedicated archive secret key (redacted in logs/Debug). |

### Combining `READ_AUDIT_DAYS` with legacy archiving

`TINYCLOUD_RETENTION__READ_AUDIT_DAYS` and `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ARCHIVE_LEGACY_INVOCATIONS=true` can be set together. No legacy read row is deleted before it is in a verified archive bundle:

- **Order within a sweep.** The archive steps (partitions or event batches, then legacy invocations) run first; the `READ_AUDIT_DAYS` prune runs after them in the same sweep, so rows archived by that sweep can be pruned by it.
- **What the prune deletes.** With legacy archiving on, the prune deletes an `invocation` row only when it is older than `READ_AUDIT_DAYS`, matches the Part 2B exclusion predicates (re-checked under the purge operation lock), and is listed in `read_audit_archived_invocation` under a `read_audit_archive_manifest` row whose status is `verified` or `dropped`. Rows the archiver had nothing to archive for because a space they name was purged are listed without a manifest and are deleted too. Rows past `READ_AUDIT_DAYS` that are not listed stay until a later sweep archives them. Rows in the replicated serialization format are never archived and so are kept.
- **Archive step failed or skipped.** The prune still deletes only listed rows when the archive step fails or cannot run in a sweep (for example a locked `at_rest` keyring, an unreachable store, or no store configured), so a failed archive never turns into an unarchived delete. The sweep reports the failure as `retention_archive_failed`.
- **`DROP_AFTER_VERIFY=false`.** The archiver archives rows older than `RETENTION_DAYS` and lists them; the prune deletes them once they are also older than `READ_AUDIT_DAYS`. With `READ_AUDIT_DAYS` greater than `RETENTION_DAYS` (for example archive at 30 days, keep hot until 90), rows are archived at 30 days and deleted at 90. With `READ_AUDIT_DAYS` smaller than `RETENTION_DAYS`, rows are deleted at `RETENTION_DAYS`, right after they are archived: the effective hot window is the larger of the two.
- **`DROP_AFTER_VERIFY=true`.** The archiver itself deletes rows once their bundle is verified, at `RETENTION_DAYS`. A smaller `READ_AUDIT_DAYS` cannot delete earlier (those rows are not archived yet); a larger one has nothing left to delete. Setting `READ_AUDIT_DAYS` then only removes listed rows left from an earlier `DROP_AFTER_VERIFY=false` stage.
- **Backends.** The legacy archiver and this prune are tested on PostgreSQL and SQLite. They use no backend-specific SQL, but they are not tested on MySQL, where the node's schema migrations do not yet complete.
- **Migration.** `m20261220_010000_read_audit_archived_invocation` creates the empty `read_audit_archived_invocation` table (invocation hash, its `issued_at`, archive id, time; indexed by `issued_at`) without locking existing tables. Rows archived by a `DROP_AFTER_VERIFY=false` stage that ran before this migration are not listed; the next sweep archives and lists them again. Listings are deleted with their invocation (by either prune, by the verified drop, and by a space purge). A listing whose manifest is no longer `verified` or `dropped` (or no longer exists) does not count: the prune keeps the row, and the next archive pass archives it again and replaces the listing.

### Staged Zero-Downtime Rollout Sequence

1. **Stage 0 — Deploy with all Option B switches OFF:**
   - Ensure Part 2B pre-deploy concurrent indexes (`section 1`) are valid and deploy the node image with defaults (`STORAGE_MODE=legacy_invocation`, `ENABLED=false`). Boot runs `m20261214_000000_read_audit_partitioned_archive`, creating the empty partitioned parent `read_audit_event` and `read_audit_archive_manifest` without locking existing tables.
2. **Stage 1 — Enable partitioned read-audit writes:**
   - Set `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORAGE_MODE=partitioned`.
   - At boot and hourly thereafter, the node ensures weekly partitions covering `[now - 1w, now + 4w]` exist. Both owner self-reads and delegated reads write to `read_audit_event` with zero disruption to `invocation`.
3. **Stage 2 — Archive-only dry run (`drop_after_verify=false`):**
   - Set `TINYCLOUD_RETENTION__ENABLED=true`, `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ENABLED=true`, `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__RETENTION_DAYS=30`, `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ARCHIVE_LEGACY_INVOCATIONS=true`, `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__DROP_AFTER_VERIFY=false`, and configure `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORE__*`. Leave `TINYCLOUD_RETENTION__READ_AUDIT_DAYS` unset for a pure dry run; if it is set, the sweep deletes legacy read rows older than it once they are archived and verified (see [Combining `READ_AUDIT_DAYS` with legacy archiving](#combining-read_audit_days-with-legacy-archiving)).
   - Each sweep archives up to `MAX_BATCHES_PER_SWEEP` × `BATCH_ROWS` further legacy rows: archived rows are listed in `read_audit_archived_invocation` and not uploaded again.
   - Inspect S3 objects and `read_audit_archive_manifest` (`status = 'verified'`) to confirm archive integrity before enabling drops.
4. **Stage 3 — Enable verified drops and legacy backlog archival:**
   - Set `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__DROP_AFTER_VERIFY=true`.
   - The sweep drains historical unreferenced read invocations from `invocation` (archiving first, verifying checksums, then deleting) and concurrently detaches, re-verifies, and drops expired weekly `read_audit_event` partitions older than 30 days.
5. **Stage 4 — One-time legacy table reclamation and steady state:**
   - Once `invocation` backlog drain (and any enabled `TINYCLOUD_RETENTION__DELEGATION_EXPIRED_DAYS` delegation + matching `event_order` history cleanup) finishes, run Section 3 (`pg_repack` or managed online compaction) once on `invocation`, `invoked_abilities`, `parent_delegation`, `delegation`, `revocation`, and `event_order`.
   - In steady state, set `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ARCHIVE_LEGACY_INVOCATIONS=false`. Weekly read-audit expiration then reclaims disk immediately via `DROP TABLE` on detached partitions with zero vacuum bloat.

### Option B Verification Queries

Inspect attached/detached weekly partitions and archive manifest receipts:

```sql
SELECT c.relname AS partition_name,
       i.inhdetachpending,
       pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size
FROM pg_inherits i
JOIN pg_class p ON p.oid = i.inhparent
JOIN pg_class c ON c.oid = i.inhrelid
JOIN pg_namespace n ON n.oid = p.relnamespace
WHERE n.nspname = current_schema()
  AND p.relname = 'read_audit_event'
ORDER BY c.relname;

SELECT status,
       source_kind,
       COUNT(*) AS bundles,
       COALESCE(SUM(row_count), 0) AS total_rows,
       COALESCE(SUM(compressed_bytes), 0) AS total_compressed_bytes
FROM read_audit_archive_manifest
GROUP BY status, source_kind
ORDER BY status, source_kind;
```

Verify an uploaded `.jsonl.gz.tce1` part bundle's SHA-256 and inspect its `.manifest.json` / `.index.json` sidecars locally (decryption requires the node's unlocked `at_rest` keyring and live space DEKs):

```bash
sha256sum part-0001-*.jsonl.gz.tce1
jq '{schema_version, scope_kind, scope_tag, row_count, compressed_bytes, encrypted_bytes}' part-0001-*.manifest.json
```

### Option B Rollback Notes

- To halt all Option B archival/drops immediately without changing schema: set `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ENABLED=false`, `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__DROP_AFTER_VERIFY=false` and `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__ARCHIVE_LEGACY_INVOCATIONS=false` and reload/restart. If `TINYCLOUD_RETENTION__READ_AUDIT_DAYS` is set, unset it as well: without legacy archiving it deletes expired read rows whether or not they were archived.
- Rolling back to an image without `m20261220_010000_read_audit_archived_invocation` requires unsetting `TINYCLOUD_RETENTION__READ_AUDIT_DAYS` or `ARCHIVE_LEGACY_INVOCATIONS` first (that image refuses the combination). The migration is on the reviewed additive rollback list (`ops/rollback/additive-migrations.json`): with the table empty and its `seaql_migrations` row removed, the previous image boots with the table left in place (steps in `docs/releasing.md`, "Rolling back across an additive migration"). Deleting the listings first only means the affected rows are archived again before the prune can delete them.
- To return new read-audit writes to `invocation` while keeping `read_audit_event` intact for inspection: set `TINYCLOUD_RETENTION__READ_AUDIT_ARCHIVE__STORAGE_MODE=legacy_invocation` and reload/restart.
