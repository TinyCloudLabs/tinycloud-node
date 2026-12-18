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

After deploying the node image, bounded retention sweeps are controlled under `[retention]` or via environment variables (`TINYCLOUD_RETENTION__*`). All new shrink sweepers default to disabled (`false` or unset) so operators can enable them deliberately.

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `TINYCLOUD_RETENTION__ENABLED` | `false` | Master enable switch for the hourly retention job. |
| `TINYCLOUD_RETENTION__BATCH_ROWS` | `5000` | Maximum rows processed per transaction batch. |
| `TINYCLOUD_RETENTION__MAX_BATCHES_PER_SWEEP` | `10` | Maximum transaction batches run per hourly sweep for legacy invocation edge pruning, read-audit pruning, and expired/revoked delegation pruning. |
| `TINYCLOUD_RETENTION__PRUNE_INVOCATION_PARENT_EDGES` | `false` | Deletes historical `parent_delegation` edges whose `child` is not a stored `delegation` or `revocation`. Never deletes delegation or revocation edges. |
| `TINYCLOUD_RETENTION__READ_AUDIT_DAYS` | unset (`None`) | When set to an integer day count, deletes unreferenced `invocation` rows (and their `invoked_abilities` and `parent_delegation` child edges) older than the retention window while preserving all writes, deletes, ordering, erasures, shared purge residue, and replay rows. |
| `TINYCLOUD_RETENTION__DELEGATION_EXPIRED_DAYS` | unset (`None`) | When set to an integer day count, deletes expired or revoked leaf `delegation` rows past the grace window while honoring all renewal, policy, session-graph, shared-residue, and revocation-tombstone safety guards. Deletes commit in transactions of at most 250 whole alias families each, so the purge lock is held briefly at any `BATCH_ROWS`. The `event_order` history entries of the deleted delegations and revocations go with them; `epoch` rows and each space's newest entry stay, so every space keeps its sequence (a delegation whose entry is its space's newest is pruned by a later sweep). A `tinycloud.kv/sync` cursor whose floor names a deleted entry restarts with a fresh bootstrap. |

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
