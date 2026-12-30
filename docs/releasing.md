# Releasing tinycloud-node

**Version numbers in this repo are chosen by hand.** release-plz is configured
and runs on every push to `main`, but it structurally cannot bump the version —
see [Why the version bump is manual](#why-the-version-bump-is-manual). Do not
assume a green Release-plz run means anything was released.

The version in `tinycloud-node-server/Cargo.toml` is the single source of truth.
The git tag, the GitHub Release, the GHCR image tag and the deployed CVM all
have to agree with it. When they don't, "which build is prod running?" stops
having an answer — that is how prod ran 1.8.0 for weeks while the team debugged
a feature that was not in the deployed binary.

## Who owns what

| Step | Owner | Trigger |
| --- | --- | --- |
| Bump `Cargo.toml` + write the `CHANGELOG.md` entry | **a human, in a PR** | you decide to release |
| Create the `vX.Y.Z` git tag | `release-plz` (`release` job in `.github/workflows/release-plz.yml`) | the version-bump PR lands on `main` |
| Build binaries + create the GitHub Release | `cargo-dist` (`.github/workflows/release.yml`) | the `vX.Y.Z` tag |
| Build + push GHCR images | `.github/workflows/docker.yml` | the `vX.Y.Z` tag push |
| Deploy the dstack image to the Phala prod CVM | `docker.yml` `deploy-phala` job | **manual** `workflow_dispatch` with `deploy_phala`, on the `vX.Y.Z` tag or `main` only — see [Promoting to production](#promoting-to-production-main-only) |

The `release` job genuinely works: it reads the version out of `Cargo.toml` and
creates the matching tag. Everything downstream of the tag is automated except
the production promotion, which is a deliberate manual dispatch. Only
the version *number* is manual.

On `main` pushes, the ordinary GHCR image gets `main`, `edge`, and the
short commit SHA; the dstack image gets `dstack-main`, `dstack-edge`,
and its prefixed short SHA. Neither floating release tag (`latest` for the
ordinary image, `dstack` for the dstack image) moves on a main push.
A `v*` tag push or published GitHub Release on that tag publishes the
version tags and both floating release tags.
Both are mutable; pin production and self-hosted compose files to a verified
digest instead.

## Cutting a release

1. Land your feature PRs on `main` as usual. `main` stays at the previously
   released version in between releases; that is normal.
2. Open a `chore(release): X.Y.Z` PR that does exactly two things:
   - set `version` in `tinycloud-node-server/Cargo.toml` to the new version,
   - add the corresponding `CHANGELOG.md` section.
   Choose the number from the commits since the last tag
   (`git log --oneline "$(git describe --tags --abbrev=0)"..main`) using normal
   semver rules.
3. Merge it. The `release` job tags `vX.Y.Z` on that `main` commit and the
   tag drives `cargo-dist` and the image build. If the tag does not appear,
   the release owner tags the merge commit on `main` by hand — never a commit
   that is not on `main`.
4. Promote the tag's image to production and verify it — next section. Nothing
   deploys automatically.

Do **not** hand-edit a version onto an in-flight release branch, and do not type
a version into the `docker.yml` `image_version` input that `Cargo.toml` does not
already claim. Both have happened (`0b48da2`, and the image tagged `1.10.0`
built from a `1.9.0` tree); the `version-guard` job now blocks the second one.

## The CVM must run a permitted OS image

The `deploy-phala` job in `docker.yml` refuses to deploy, and fails after a
deploy, unless the `tinycloud-node` CVM reports a permitted production image:
`.os.is_dev == false` with the name and hash pinned in `PHALA_OS_IMAGE` /
`PHALA_OS_IMAGE_HASH` (`dstack-0.6.6`), or (while `PHALA_OS_SWITCH_FROM` /
`PHALA_OS_SWITCH_FROM_HASH` remain configured ahead of the one-way OS move)
exact `dstack-0.5.15`. Once the move completes, removing `PHALA_OS_SWITCH_FROM`
and `PHALA_OS_SWITCH_FROM_HASH` locks deployments to `dstack-0.6.6` exclusively.

`scripts/ci/phala-dev-os-allowlist.txt` is empty (TC-3838 / TC-962):
production runs only the permitted production image without host SSH. The guard
still validates any explicitly listed dev hash against `download.dstack.org`
(`mr_<hash>.tar.gz`, `sha256sum sha256sum.txt`, and `sha256sum -c`) if added
by a reviewed PR.

Anything else fails closed: an unknown dev hash, a missing field, a failed fetch
or a hash mismatch. The allowlist is changed only by a reviewed PR. The logic is
`scripts/ci/phala-os-guard.sh`, tested by `scripts/ci/test-phala-os-guard.sh`.
The CVM is read through `scripts/ci/phala-cvm-json.sh` (tested by
`scripts/ci/test-phala-cvm-json.sh`), which retries an empty or non-JSON Phala
read up to 4 times. The check after the deploy runs last, after the quota
restore, so a failed read there fails the run without skipping the restore.
A normal deploy never changes the OS. If the check fails, set it by hand, then
re-run:

```sh
phala cvms get tinycloud-node --json | jq .os
phala api -X PATCH /cvms/tinycloud-node/os-image -F os_image_name=dstack-0.6.6
```

The deploy does not pass `--image`/`--no-dev-os` (they are ignored for an
existing CVM anyway); the PATCH is what changes the OS. Phala moves an OS
forward only: a CVM on dstack 0.6 cannot go back to 0.5.

### Pre-launch script

Every deploy passes `--pre-launch-script scripts/ci/phala-prelaunch.sh`. The
file is Phala's official pre-launch script, byte for byte, from
`Dstack-TEE/dstack-examples` (`phala-cloud-prelaunch-script/prelaunch.sh`). It
works on dstack 0.5 and 0.6 (0.6 runs it in strict mode on a read-only root
filesystem). `DSTACK_AUTHORIZED_KEYS` is retired (`RETIRED` in `sync.mjs`,
removed from the sealed env, and `dstack-authorized-keys` deleted from the
repository). The `version-guard` job fails unless its sha256 equals
`PHALA_PRELAUNCH_SHA256`
(`c452d7122315255914858880fa3d7931f965f57d04631ead4b7164736bcd0765`). To update
it, copy the new official file unchanged and update the hash in the same PR.
A new script changes the app's compose hash; the deploy records the new hash.

### Moving the node to dstack 0.6.6 (TC-962)

The node already runs production `dstack-0.5.15` (`is_dev: false`, so host SSH is
already off) until this one-time move onto `dstack-0.6.6`. It runs through
the normal deploy, dispatched with `deploy_phala` and `switch_os_image` on:

1. The check before the deploy also requires the CVM to be on exactly
   `PHALA_OS_SWITCH_FROM` / `PHALA_OS_SWITCH_FROM_HASH` (then it moves) or on
   `PHALA_OS_IMAGE` already (nothing to move). Anything else fails before any
   change. A rollback dispatch cannot move the OS.
2. The deploy runs as usual and installs the pre-launch script while the CVM
   is still on 0.5, dropping `ssh-gateway` and retiring `DSTACK_AUTHORIZED_KEYS`.
3. "Move the CVM to the pinned OS image" sends the PATCH above and waits up to
   about 20 minutes until Phala reports `dstack-0.6.6`, its pinned hash and a
   running CVM. It fails on timeout.
4. The usual version, ingress, identity and OS checks then run on the new OS.

Order and backups:

- Run it last in the TC-962 order, after every other server is on 0.6.6 and
  after TC-963 and the durable `deletions.jsonl` backup change have landed and
  deployed on `dstack-0.5.15`.
- Back up first, the same day (14-day maximum retention):
  - Postgres: take a named full database backup (a PlanetScale backup or
    branch), as in `docs/kv-sync.md`.
  - `deletions.jsonl`: because production runs `is_dev: false` with no host SSH,
    deploy the in-node durable backup (`[encryption_network.deletion_ledger_backup]`)
    on `0.5.15` first, confirm `deletion_ledger_backup_succeeded`, and verify
    the backup manifest matches `deletion_ledger_start` (`bytes`, `operations`,
    `key_entries`, `committed`, `aborted`) before dispatching the move:

    ```sh
    tinycloud-node node deletion-ledger verify-backup --config <config> --json
    ```

  - The blocks bucket and the purge ledger bucket are not touched by the move.
    The CVM's data disk carries over; the backups cover the case where it
    does not.

After the node runs `dstack-0.6.6`:

- Confirm read-only (without printing env values) that port `10022` refuses
  connections on the app and instance gateway URLs, and that
  `DSTACK_AUTHORIZED_KEYS` is absent from the CVM's `allowed_envs`
  (`phala cvms get tinycloud-node --json`, names only).
- Remove `PHALA_OS_SWITCH_FROM` and `PHALA_OS_SWITCH_FROM_HASH` in a follow-up PR.

Other post-deploy reads (the `/info` identity-root check and the compose-file GET)
go through `scripts/ci/retry-read.sh`, which reruns a read that exits non-zero once
after 5 s and logs only the attempt number and exit code. A second failure fails
the step. Deploys, quota writes and restores are never wrapped in it.

## Operator steps before a node deploy

A migration that indexes a large PostgreSQL table cannot be built by the boot:
the boot runs every pending migration in one transaction, so a plain
`CREATE INDEX` holds a SHARE lock on the table, blocking its writes, for the
whole build. For these, the operator builds the index online first. **Order:
operator step, then the node deploy.**

An index that only speeds up reads is **performance-only**: the node boots and
serves without it, so its migration never builds it on a non-empty table and
never fails the boot over it. It logs a typed event and keeps serving; an
index built later is picked up by the planner with no restart.

### Backup retention limit (TC-2869)

No PlanetScale backup of the production database
(`tinycloud-node-production-usw`) may be kept longer than **14 days**. TinyChat's
consent copy tells users that backups of our database clear within 14 days of
a deletion, and the TinyChat backend keeps its data in this database.

- **Manual backups** (pre- or post-release, before a cutover, any other
  reason): set an expiry of 14 days or less when you take the backup.
- **Scheduled backup policies**: retention of 14 days or less.
- **Any change to backup retention** (a new policy, a longer expiry on an
  existing backup, a restored copy kept around) needs a check against the
  TinyChat consent copy before it is made.

Policies on 2026-11-12: "Production daily" (every 12 hours, kept 2 days),
"Production daily, kept 7 days" (daily, kept 7 days), and "Development daily"
(every 12 hours, kept 2 days, development branches).

### Column encryption cutover (TC-2682)

Before changing stored values, stop writers and take a **fresh, consistent
backup**. Record the matching release and key configuration. Use the v2 column
release and its corresponding maintenance tooling.

Keep this order:

1. Re-encrypt **every format-0 cell** to bound v2 under the correct purpose ring,
   setting its `*_format=2` in the **same UPDATE** as the ciphertext. Verify that
   no format-0 cells remain in the affected columns.
2. Remove the legacy v1 storage key from the serving column and webhook rings.
   The serving API must support constructing these rings without that key
   before proceeding.
3. **Only then** enable `[global.column_encryption] strict = true`
   (`TINYCLOUD_COLUMN_ENCRYPTION__STRICT=true`). Verify startup, reads and writes
   before resuming writers.

Keep strict mode off until the first two steps are complete. Enabling it while
format-0 plaintext remains can fail startup during legacy-record checks.

Treat this as a **one-way cutover**. For rollback, stop the service, copy the
folder with the local app databases (`storage.sql.path`, by default
`<datadir>/sql`) where the host allows it,
and restore the fresh pre-cutover backup with its matching prior release and key
configuration. Do not use a binary-only rollback on the converted database.

### Gate: out-of-band steps before a node release (TC-2062)

The production workflow checks the [out-of-band indexes](#verify-out-of-band-indexes-before-and-after-deploy-tc-2062)
before and after ordinary production deploys. For other out-of-band steps
listed here, such as a database plan or size change, record the validity query
output in the release record before deploying.

### Before a release rollback: run the migration guard first

Do this before any `DELETE` or other database change made for a release
rollback (`rollback_release=true`). Every rollback statement in the sections
below applies only after both checks here have accepted the target. The workflow
repeats them, but only after the migration rows are gone, and it knows only the
release running now.

Use a full clone, not a shallow one, from the repo root on current `main`:

```sh
git fetch --tags origin main
git switch --detach origin/main
```

**Look-up 1, `<running>`: the image Phala is configured to run.** In the Phala
console, open the `tinycloud-node` CVM's current compose. Inspect the node image
in GHCR by its pinned digest and take its `org.opencontainers.image.revision`
label. Do not use a tag or the last successful run.

**Look-up 2, `<newest>`: the highest release that may have written to this
database.** Start at the database's creation or at a verified checkpoint that
records the highest possible writer through that point. Account for all
deploys from there to now, including direct Phala deploys and all workflow
attempts. For workflow attempts, check Actions → Docker Container →
`deploy-phala` → `Deploy to Phala Cloud` against the Phala deployment records.
Include an image if the deploy could have installed it, even if the run later
failed or was cancelled. `Deployment image:` only shows what was selected.
A recent window is not a complete history, even if it includes `<running>`.
Do not use output from a failed fetch, even if it contains a matching line.

Use the revision of the highest version (compare the numbers, not the dates)
from the verified history. Alternatively, document a conservative upper bound
with evidence covering the same period. For example, records that establish
which release digests could have reached this database through any deploy path
bound what could have written to it. Use the highest release in that set,
including the checkpoint's bound if there is one, and verify that its rollback
floor is no lower than any other candidate's. Record the period, evidence and
chosen revision in the rollback notes.

**Stop before editing the database and escalate to the release owner** if the
pinned revision is uncertain, or if gaps, missing logs or ambiguous attempts
leave you without a verified history or an evidenced upper bound.

**Then check the target,** version `X.Y.Z` at commit `<target>`
(`git rev-parse 'vX.Y.Z^{commit}'`, the same value as `rollback_image_revision`):

```sh
python3 scripts/ci/lowest-rollback-version.py rollback X.Y.Z <newest>
python3 scripts/ci/rollback-migration-guard.py <target> <running>
```

All commits are full 40-character hashes. Without `--database` both checks read
only the repository and need no database access.

- **Exit 0** from both: the target is accepted. Either the migration sources are
  identical and no migration step is needed, or the output names the
  migrations the target lacks. Only the steps for those migrations apply. Their
  database checks run later, in the rollback workflow.
- **Exit 1** from either: the target is refused, and the output gives the
  reason. Stop here and run no `DELETE`. If the reason starts with `git could
  not`, a commit is missing from the clone: fetch it and run the command again.

Treat any other exit code like exit 1.

The guard accepts only targets whose migration sources are identical or whose
migration diff matches `ops/rollback/additive-migrations.json`. Targets earlier
than 1.26.47 are not accepted, because existing migration files changed between
1.26.46 and 1.26.47.

### Lowest version for a rollback

`ops/rollback/lowest-version.json` names the lowest version a running release
may go back to, with a one-line reason. Every rollback in `docker.yml` reads it
from the **running** revision, not from the target or from `main`, and stops
before the deploy when the target is below it, whether or not the migrations
differ. A running release without the file (1.26.62 and earlier) sets no limit;
a malformed file or an unknown running revision is refused. The way on from a
refusal is a newer release. The check covers `docker.yml` only: a deploy made
directly at Phala, in its console or with its command line, is not covered.

The running revision is the label of the image in the compose Phala holds for
the CVM, never an answer of the live node, so a rollback also works while the
node is down. If Phala does not answer, nothing is deployed: every deploy goes
through Phala, so dispatch again once its API answers.

**After a rollback**, the limit of the newest release that has run still
applies, but the workflow reads only the release now running, whose limit may
be lower or missing. That is why
[look-up 2](#before-a-release-rollback-run-the-migration-guard-first) comes
before going back further.

The release after which older servers no longer start raises the value, in its
release PR, even when it has no migration. Keep the reason to this plain form:
`Older versions cannot read data written by this release`. CI refuses a value
that goes down, disappears, or is above the version in
`tinycloud-node-server/Cargo.toml`. Setting it to the version being released
means that release cannot be rolled back.

A deploy that fails is not rolled back automatically: the run ends red and an
operator dispatches the next step, which passes the same check.

### Rollback plans: who owns the tables a release creates (TC-3755)

A table created by a migration at boot is owned by the role the node connects
as (in production, its own PlanetScale API role, `pscale_api_…`). The older
tables, such as `delegation` and `seaql_migrations`, are owned by `postgres`,
and `postgres` is not a member of the node's role. An operator role that
inherits `postgres` can therefore alter the old tables but **cannot `DROP` a
table the release creates**. Only the node's own sealed credential can, or a
PlanetScale `roles/{id}/reassign`, which changes ownership in production and
needs its own GO. This bit 1.26.18: the pre-deploy ownership read of the
existing tables passed, but `session_retire` and `sql_store_owner` were then
created under the node's role, and the staged down-migration could not run.

So, for any release whose migrations create tables:

1. A pre-deploy ownership check of existing tables **does not prove** that a
   down-migration is runnable. The release plan states the rollback as
   fix-forward only, unless its down path drops nothing the release creates.
2. Re-read the owners of the new tables on the replica after the deploy
   (`SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public'
   AND tablename IN (...)`) and record them in the release record.
3. Deleting a migration's `seaql_migrations` row needs only `postgres`. After
   that, the previous image boots with the release's additive tables and
   columns left in place. Going forward again then needs that migration's `up`
   to be idempotent (`IF NOT EXISTS`); otherwise the boot fails with "already
   exists".
   The image rollback must still pass `docker.yml`'s `require_rollback_release`:
   it refuses a rollback whose migration sources differ from the running image,
   whatever the `seaql_migrations` rows say (TC-4496), unless every migration
   the target lacks is on the reviewed list
   `ops/rollback/additive-migrations.json` (see "Audited rollback to a prior N0
   release"). The TC-2917 chunked artifact migrations
   (`m20261113_020000_artifact_chunk_wal`,
   `m20261113_030000_artifact_part_lifecycle`) are not on that list. Their
   deregister path is valid only while the chunked-artifacts flag is off and no
   `artifact_part` row has `delta_part_id` set. Without deleting the rows the
   previous binary restart-loops on the unknown `seaql_migrations` rows, so the
   posture for a release carrying them is fix-forward only.

### Verify out-of-band indexes before and after deploy (TC-2062)

`docker.yml` checks the release indexes on the PlanetScale primary before
deploying to Phala. The workflow takes the catalog rows from the pinned
image's revision, including for an existing digest, a compose-only deploy
of the running image, or an OS move. For 1.26.62 it uses the catalog recorded
by #965. An image without a supported catalog cannot pass this check.

The same inventory is checked in the last deploy step once the new version is
healthy, after quota reconciliation and the provenance steps. A failed
pre-deploy check stops deployment. A failed post-deploy check fails the run
without rolling back or suppressing the Write Probe. Both index checks are
skipped for explicit `rollback_release` or `rollback_pre_n0` dispatches;
the existing rollback checks still apply.

Each index is reported as `yes` or `no`. For a check of the current `main`
catalog without a build or deploy, use **Actions → Production Index Check →
Run workflow** on `main`.

For emergency inspection, run the workflow's
[two catalog queries](../scripts/ci/release-indexes.sql) from an authenticated
`psql` session at the repository root:

```sql
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
SELECT pg_catalog.pg_is_in_recovery();
\i scripts/ci/release-indexes.sql
ROLLBACK;
```

`pg_is_in_recovery` must be `f` (the primary). Expect six performance rows
and three Part 2B rows, with every validity, readiness, liveness, and
`expected_definition` flag `t`. The definition check includes key order and,
where specified, collation and partial predicates. `NULL` validity flags
indicate a missing index. For a `no`, consult the corresponding section below.
Add new out-of-band release indexes to `release-indexes.sql`.

The Part 2B query uses the current catalog names: `m20261211_010000` renames
the pre-built unique indexes to `pk-epoch_order` and `pk-ability`, and leaves
`idx_invocation_issued_at` unchanged. Only on a database **before** that
migration, use this historical emergency query for the three pre-built indexes:

```sql
SELECT c.relname, i.indisunique, i.indisvalid, i.indisready, i.indislive FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname IN ('idx_invocation_issued_at','idx_epoch_order_pk_space_parent_child','idx_ability_pk_delegation_ability_resource') ORDER BY c.relname;
```

On that schema, expect three rows, with all validity/readiness/liveness flags
`t`. Only the two pre-built primary-key indexes are unique.

### `idx_current_kv_space_deleted_key_c` (TC-1274, `m20261020_000000_current_kv_key_c_index`)

Ships in the release after 1.21.2. It lets the KV list range select seek on
its byte-order key bounds instead of reading and filtering every live key of
the space. **Performance-only:** the node boots and serves without the index,
and KV lists are slower until it exists. When it is missing on a non-empty
`current_kv`, the node logs `current_kv_c_index_missing` (WARN) and keeps
serving.

1. On the PlanetScale primary, **outside any transaction** (the console, or
   `psql` without `BEGIN`; never through the node or a migration runner):

   ```sql
   CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_current_kv_space_deleted_key_c ON current_kv (space, deleted, (key COLLATE "C"));
   ```

   Writes to `current_kv` continue during the build. It waits for transactions
   that were open when it started, so it can sit in "waiting for old
   transactions" while one is open; it does not block them. Build time grows
   with the row count of `current_kv`. Measured locally on an unthrottled
   PostgreSQL 16: 3.9 s for 1,000,000 rows (112 MB heap, 109 MB index). A
   CPU-limited primary is slower; the index is about the size of the existing
   `idx_current_kv_space_deleted_key`.

2. Check the result. All three columns must be `t`:

   ```sql
   SELECT i.indisvalid, i.indisready, i.indislive FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'idx_current_kv_space_deleted_key_c';
   ```

3. If the build was cancelled or failed, the index is left INVALID, and
   `IF NOT EXISTS` would skip it. Drop it and redo step 1:

   ```sql
   DROP INDEX CONCURRENTLY idx_current_kv_space_deleted_key_c;
   ```

4. Deploy the node. At boot the migration reads `pg_index` for that exact name
   and **never takes a lock on `current_kv` for a build and never fails the
   boot over the index**:
   - a valid, ready, live btree of that name on `current_kv` with the shape
     above (columns `space, deleted, key`, the third in collation
     `pg_catalog.C`, the first two in their own columns' collations, default
     operator classes, ascending, no predicate,
     expression or INCLUDE): **no DDL, no lock, no warning**, and the index
     keeps its OID;
   - no such index and `current_kv` **empty** (a fresh or test database): the
     migration builds it, which is instant;
   - no such index and `current_kv` **not empty**: nothing is built. The node
     logs one `current_kv_c_index_missing` warning, boots and serves with slower
     KV lists, and the migration is recorded as applied. Run step 1 whenever
     convenient; the planner uses the index as soon as it is valid. A restart
     is not needed;
   - the right shape but INVALID, not ready or not live (a failed or still
     running `CREATE INDEX CONCURRENTLY`): one `current_kv_c_index_invalid`
     warning. The index is left alone. If no build is running, follow step 3
     and redo step 1;
   - the name with another shape (for example the existing
     `(space, deleted, key)` shape, `COLLATE "POSIX"`, DESC, another operator
     class, INCLUDE, a predicate, another table, or a non-index relation): one
     `current_kv_c_index_wrong_shape` error-level log. The object is left
     alone, the node serves, and lists are slower. Run
     `DROP INDEX CONCURRENTLY idx_current_kv_space_deleted_key_c;` and then
     step 1.

   The log text is constant (no key, space or value; production logs are
   public, TC-961). The log shipper maps the `warn`/`error` record to
   `node_warning` / `node_error` with an unclassified code, so look for the
   event name in the node's own container log.

Rollback: `DROP INDEX CONCURRENTLY IF EXISTS idx_current_kv_space_deleted_key_c;`
is safe at any time; the list range select goes back to filtering the space,
and nothing else uses the index. A node image from before this migration
refuses to start while `seaql_migrations` lists a migration it does not ship, so
a binary rollback also needs
`DELETE FROM seaql_migrations WHERE version = 'm20261020_000000_current_kv_key_c_index';`
first. The migration's `down` keeps the index.

### `idx_kv_write_space_value` (TC-2062, `m20261026_000000_kv_write_space_value_index`)

The blob reference probe that ends every KV write carrying a blob
(`finish_candidates`, `kv_orphans.rs`) asks whether `kv_write` has a row for
`(space, value, generation)`. No index contains `value`, so without this index
the probe reads every `kv_write` row of the space and filters. In production
(PlanetScale Insights, 2026-10-26) that statement was about 20% of database
execution time, at about 14.7k rows read per call. With the index it is one
index-only lookup. **Performance-only:** the node boots and serves without the
index, and blob-carrying KV writes stay slow until it exists. When it is
missing on a non-empty `kv_write`, the node logs `kv_write_value_index_missing`
(WARN) and keeps serving.

**Run step 1 BEFORE the deploy that carries this migration.** The statement
can also be run now, on the running release: the planner uses the index as soon
as it is valid, with no restart.

1. On the PlanetScale primary, as the role that owns `kv_write`, **outside any
   transaction** (the console, or `psql` without `BEGIN`; never through the node
   or a migration runner). Lift the console's statement timeout for the
   session first:

   ```sql
   SET statement_timeout = 0;
   CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_write_space_value ON kv_write (space, value, generation);
   ```

   Writes to `kv_write` continue during the build. It waits for transactions
   that were open when it started, so it can sit in "waiting for old
   transactions" while one is open; it does not block them. Every later insert
   into `kv_write` maintains one more index entry. Size and time scale with the
   row count of `kv_write`: about 152 bytes per row (measured with 73-character
   space ids and 34-byte values) and about 4.6 µs per row. Measured locally on an
   unthrottled PostgreSQL 14: 6.3 s for 1,360,000 rows, 198 MB. As an estimate,
   not a measurement of production: 10 million rows is about 1.5 GB and 1 minute
   on that setup, so expect several times that on the primary. The build's WAL
   is replicated to the replicas.

2. Check the result. All three columns must be `t`:

   ```sql
   SELECT i.indisvalid, i.indisready, i.indislive FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'idx_kv_write_space_value';
   ```

3. If the build was cancelled or failed, the index is left INVALID, and
   `IF NOT EXISTS` would skip it. Drop it and redo step 1:

   ```sql
   DROP INDEX CONCURRENTLY IF EXISTS idx_kv_write_space_value;
   ```

4. Deploy the node. At boot the migration reads `pg_index` for that exact name
   and **never takes a lock on `kv_write` for a build and never fails the boot
   over the index**:
   - a valid, ready, live btree of that name on `kv_write` with columns
     `space, value, generation`, ascending, default operator classes, each in
     its column's own collation, no predicate, expression or INCLUDE: **no DDL,
     no lock, no warning**, and the index keeps its OID;
   - no such index and `kv_write` **empty** (a fresh or test database): the
     migration builds it, which is instant;
   - no such index and `kv_write` **not empty**: nothing is built. The node logs
     one `kv_write_value_index_missing` warning, boots and serves, and the
     migration is recorded as applied. Run step 1 whenever convenient; a restart
     is not needed;
   - the right shape but INVALID, not ready or not live (a failed or still
     running `CREATE INDEX CONCURRENTLY`): one `kv_write_value_index_invalid`
     warning. The index is left alone. If no build is running, follow step 3
     and redo step 1;
   - the name with another shape (another column list or order, DESC, another
     operator class or collation, INCLUDE, a predicate, another table, or a
     non-index relation): one `kv_write_value_index_wrong_shape` error-level
     log. The object is left alone and the node serves. Run
     `DROP INDEX CONCURRENTLY IF EXISTS idx_kv_write_space_value;` and then
     step 1.

   The log text is constant (no key, space or value; production logs are
   public, TC-961), so look for the event name in the node's own container log.

Rollback: `DROP INDEX CONCURRENTLY IF EXISTS idx_kv_write_space_value;` is safe
at any time; the reference probe goes back to reading the space's rows, and
nothing else uses the index. A node image from before this migration refuses to
start while `seaql_migrations` lists a migration it does not ship, so a binary
rollback also needs
`DELETE FROM seaql_migrations WHERE version = 'm20261026_000000_kv_write_space_value_index';`
first. The migration's `down` keeps the index.

### Retention indexes (`m20261223_000000_retention_indexes`)

Three indexes serve the retention sweep's reads:

- `idx_delegation_expiry_id` returns expired delegations in the order the sweep
  reads them;
- `idx_revocation_revoked_at` finds revocations past the grace period;
- `idx_kv_delete_deleted_invocation` answers whether a KV delete names an
  invocation as the one it deleted.

**Performance-only:** the node boots and serves without them, and a sweep only
reads more rows. Run step 1 before the deploy that carries this migration on any
database whose three tables have rows and which lacks one of the indexes. Where
all three are already valid there is nothing to do: the migration leaves them as
they are.

1. As the role that owns the tables, **outside any transaction**, one statement
   at a time:

   ```sql
   SET statement_timeout = 0;
   CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_delete_deleted_invocation ON kv_delete (deleted_invocation_id);
   CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_delegation_expiry_id ON delegation (expiry, id) WHERE expiry IS NOT NULL;
   CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_revocation_revoked_at ON revocation (revoked_at) WHERE revoked_at IS NOT NULL;
   ```

   Writes to the tables continue during each build. It waits for transactions
   that were open when it started and does not block them.

2. Check the result. Expect three rows, every flag `t`:

   ```sql
   SELECT c.relname, i.indisvalid, i.indisready, i.indislive FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname IN ('idx_kv_delete_deleted_invocation','idx_delegation_expiry_id','idx_revocation_revoked_at') ORDER BY c.relname;
   ```

3. A cancelled or failed build leaves its index INVALID, and `IF NOT EXISTS`
   would skip it. When no build is running, drop that index with
   `DROP INDEX CONCURRENTLY IF EXISTS <name>;` and redo its statement from
   step 1.

4. Deploy the node. At boot the migration reads `pg_index` for each exact name.
   It never builds an index on a table with rows, waits at most 2 s per index
   for a lock on an empty table, and never fails the boot over an index. Every
   event is logged at info with the index's name in `index`:
   - valid, ready and live with the definition above: no DDL, nothing logged;
   - missing and the table empty (a fresh database): created;
   - missing and the table not empty: logs `retention_index_missing` with
     `reason` `table_not_empty`. The same event with `reason` `build_failed`
     means the build on an empty table did not get its lock or was refused. Run
     step 1;
   - the definition above but not valid, not ready or not live: logs
     `retention_index_invalid`. If a build is still running, wait for it;
     otherwise do step 3;
   - that name with another definition: logs `retention_index_wrong_shape`. Drop
     it as in step 3 and run step 1.

   The migration is recorded as applied in every case, so it does not check
   again at the next boot; use the query in step 2.

Rollback: a node image from before this migration refuses to start while
`seaql_migrations` lists a migration it does not ship, so a binary rollback also
needs
`DELETE FROM seaql_migrations WHERE version = 'm20261223_000000_retention_indexes';`
first. The indexes can stay: an older image runs with them, and the migration's
`down` keeps them. The next deploy of this release records the migration again
and leaves valid indexes as they are.

### Foreign key index on kv_write (`m20261225_000000_kv_write_epoch_seq_index`)

`idx_kv_write_epoch_seq` serves the foreign key from `kv_write` to
`event_order`. When an `event_order` row is deleted, PostgreSQL looks for
`kv_write` rows that still point at it. Without the index that check reads every
`kv_write` row of the space.

**Performance-only:** the node boots and serves without it. On a table with rows
the node builds it online at boot, before it serves, and logs
`kv_write_epoch_index_not_built` at info when it could not. To keep the build out
of the boot, or when the node's role does not own `kv_write`, build it before the
deploy:

1. As the role that owns the table, **outside any transaction**:

   ```sql
   SET statement_timeout = 0;
   CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_kv_write_epoch_seq ON kv_write (epoch, epoch_seq);
   ```

   Writes continue during the build. It waits for transactions that were open
   when it started and does not block them.

2. Check the result. Expect one row, every flag `t`:

   ```sql
   SELECT i.indisvalid, i.indisready, i.indislive FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'idx_kv_write_epoch_seq';
   ```

3. A cancelled or failed build leaves the index INVALID. The next boot drops it
   and builds it again. By hand: when no build is running,
   `DROP INDEX CONCURRENTLY IF EXISTS idx_kv_write_epoch_seq;` and step 1.

The event's `reason` is `build_failed` (a lock wait of the build reached 2 s, or
the statement was refused), `build_in_progress` (another session is building it),
`wrong_shape` (another definition under this name; drop it and run step 1) or
`probe_failed`. The migration is recorded in every case, and every boot checks
again.

Rollback: a binary rollback also needs
`DELETE FROM seaql_migrations WHERE version = 'm20261225_000000_kv_write_epoch_seq_index';`
first. The index can stay: an older image runs with it, and the migration's
`down` keeps it.

### Part 2B concurrent indexes (`m20261211_000000`, `m20261211_010000`)

Before deploying a binary carrying `m20261211_000000_invocation_issued_at_index`
or `m20261211_010000_consolidate_epoch_order_and_ability_pks` against a
non-empty PostgreSQL database, build these three indexes **online and outside
any transaction** on the primary (see `docs/runbooks/postgres-audit-shrink.md`
Section 1 for full operator guidance):

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_invocation_issued_at
    ON invocation (issued_at);

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_epoch_order_pk_space_parent_child
    ON epoch_order (space, parent, child);

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_ability_pk_delegation_ability_resource
    ON ability (delegation, ability, resource);
```

1. Before `m20261211_010000` runs, verify every flag (`indisvalid`, `indisready`,
   `indislive`) is `t` using the Part 2B pre-deploy query (and after boot, use
   the post-deploy query checking `idx_invocation_issued_at`, `pk-epoch_order`,
   and `pk-ability`) in
   [Verify out-of-band indexes before and after deploy (TC-2062)](#verify-out-of-band-indexes-before-and-after-deploy-tc-2062).
   If any pre-deploy build failed or was cancelled, `IF NOT EXISTS` leaves the
   invalid index behind; drop only that index with
   `DROP INDEX CONCURRENTLY IF EXISTS <failed_index_name>;` and re-run its
   `CREATE` statement. Once `pk-epoch_order` and `pk-ability` exist on those
   target key columns, never rebuild `idx_epoch_order_pk_*` or
   `idx_ability_pk_*`.
2. Unlike the performance-only indexes above, if any of these three indexes is
   absent, invalid, or mis-shaped on a non-empty table at startup, the node
   refuses to take an unguarded table lock and exits cleanly instead of booting.
3. During startup after all three indexes are valid, `m20261211_010000`
   promotes `idx_epoch_order_pk_space_parent_child` and
   `idx_ability_pk_delegation_ability_resource` to primary keys via metadata
   swaps (`lock_timeout = '500ms'`, 3 attempts) and drops the subsumed
   secondary indexes. Ensure no long-running transactions hold open locks on
   `epoch_order` or `ability` across deploy start.

## Promoting to production (main-only)

Production is built and promoted **only from `main`** (TC-940, 2026-10-13).
There is no release branch. Immutable digest promotions require
`refs/heads/main`; normal build dispatches may also use a `vX.Y.Z` tag in
main's history (`scripts/ci/check-deploy-ref.sh`, before builds and again
inside `deploy-phala`). Other refs fail `Deploy refused (main-only)`.

**Release order:** approved #310 must never merge alone. Land #310 and its
stacked recovery changes atomically as one lineage, preserving emergency
re-promotion and security rollback first. #309's sidecar compose then ships
on the unchanged 1.20.6 image under that lineage's exact raw-hash lock. The
later main release lands this template lock and the 95m ingress body cap,
and is promoted by one dispatch (see
[Main release with N0 log shipping](#main-release-with-n0-log-shipping-one-dispatch)).
These docs grant no merge or dispatch authority. Merging either workflow
change is a push, not a deployment dispatch.

### The `production` environment (TC-971)

The ref check above runs inside the workflow file of the dispatched ref, so it
only protects refs whose `docker.yml` already has it. `workflow_dispatch` runs
the workflow file at the selected ref, and repository or organization secrets
are readable by every ref. To close that, every job that reads production
secrets runs in GitHub's `production` environment. All deploy secrets,
including `PROD_TINYCLOUD_ADMIN_SECRET`, exist only there and are consumed
only inside the deploy job.

| Workflow | Job | Production secrets |
| --- | --- | --- |
| `docker.yml` | `deploy-phala` | `PHALA_CLOUD_API_KEY` and the `PROD_TINYCLOUD_*` sealed config |
| `docker.yml` | `rollback-audit` | `PROD_TINYCLOUD_DATABASE_URL` |
| `export-share-invitation-descriptor.yml` | `export` | `PROD_TINYCLOUD_KEYS_SECRET` |

Environment settings (Settings → Environments → `production`):

- Deployment branches and tags: **Selected branches and tags**, with the branch
  rule `main` and the tag rule `v*`. GitHub rejects a job for any other ref
  before it starts.
- Required reviewers: none. Wait timer: none.
- Secrets: `PHALA_CLOUD_API_KEY`, `PROD_TINYCLOUD_DATABASE_URL`,
  `PROD_TINYCLOUD_S3_BUCKET`, `PROD_TINYCLOUD_S3_ENDPOINT`,
  `PROD_TINYCLOUD_AWS_ACCESS_KEY_ID`, `PROD_TINYCLOUD_AWS_SECRET_ACCESS_KEY`,
  `PROD_TINYCLOUD_AWS_REGION`, `PROD_TINYCLOUD_QUOTA_URL`,
  `PROD_TINYCLOUD_SHARE_TRUST_BUNDLE_BASE64`,
  `PROD_TINYCLOUD_CLOUDFLARE_API_TOKEN`, `PROD_TINYCLOUD_DSTACK_GATEWAY_DOMAIN`,
  `PROD_TINYCLOUD_CERTBOT_EMAIL`, `PROD_TINYCLOUD_KEYS_SECRET`,
  `PROD_TINYCLOUD_ADMIN_SECRET`, `PROD_TINYCLOUD_BETTERSTACK_SOURCE_TOKEN`.
- None of these may also exist as a repository secret; this repository
  must not be selected for the organization secret `PHALA_CLOUD_API_KEY`. A
  same-named repository or organization secret is still readable by a job
  without `environment: production`.
- `NODE_STATS_READ_TOKEN` (TC-1482, read-only `GET /admin/stats`) is not in
  that list and is not passed to the CVM by `docker.yml` or the compose files,
  so the route is disabled (`404`) in a deployment until a reviewed change adds
  it: a `PROD_TINYCLOUD_NODE_STATS_READ_TOKEN` environment secret, the
  `PHALA_ENV_` pass-through and a compose `environment` line (which changes the
  reviewed compose hash). Its value must be at least 32 bytes (generate it with
  `openssl rand -hex 32`; a shorter value disables the route) and must differ from
  `PROD_TINYCLOUD_ADMIN_SECRET`; the node disables the route if they are equal.
- `PROD_TINYCLOUD_CLOUDFLARE_TUNNEL_TOKEN` (TC-4194) is the connector token of
  the Cloudflare Tunnel run by the `cloudflared` compose service. It is
  optional and deliberately not in the required list: `docker.yml` passes it
  as `PHALA_ENV_CLOUDFLARE_TUNNEL_TOKEN` and writes `CLOUDFLARE_TUNNEL_TOKEN`
  into the sealed env only when it is set and single-line. Unset, the node,
  ingress and log shipper deploy unchanged and the connector (no published
  ports) cannot authenticate: it exits once at startup (exit 255, cloudflared's
  usage error) and stays down, because its `restart` renders `unless-stopped`
  only when the token is set (TC-4466). After a deploy has sealed it, the CVM's
  `allowed_envs` contains the name and `sync.mjs` refuses any later deploy
  that omits the secret, so the tunnel cannot be dropped by accident.

What this blocks: a dispatch on an unlocked branch fails the environment's
branch policy, even if that branch edits `docker.yml` to name the environment.
A dispatch on an old tag or branch whose `docker.yml` predates this section
runs without the environment and gets empty secrets, so its deploy fails (in
current workflows, at `Missing required GitHub secret for Phala deploy`).

What it does not block: `v*` is a name filter, not a check on the tagged
commit. Anyone who can push a `v*` tag can tag a commit off `main` whose
`docker.yml` names `production` and drops `scripts/ci/check-deploy-ref.sh`.
Treat tag creators as production operators, and restrict creating, updating
and deleting `v*` tags to release automation and admins with a tag ruleset.
The organization `PHALA_CLOUD_API_KEY` is also shared with other repositories.
Deselecting this repository doesn't stop those repositories from using the
key. A production-only Phala key that is stored only in this environment
closes that gap.

`TC780_CUTOVER_READY` is a repository variable kept for the TC-780 rollback
runbook only: the frozen release line
`Codex/roman/rollback-meeting-node-20260915` still gates its `docker.yml`
jobs on it. The `docker.yml` on `main` no longer reads it; delete it once
the rollback window closes (the runbook has its own `TC780_ROLLBACK_ARMED`
check). `GITHUB_TOKEN` is the automatic token.

The quota steps send `PROD_TINYCLOUD_ADMIN_SECRET` to billing's
`/api/admin/storage-comp/:space_id` as well as to the node's admin API.
Billing's storage-comp guard checks the Worker secret
`TINYCLOUD_ADMIN_SECRET`, which is the node/billing shared admin value:
billing uses it for its own calls to the node's `/admin/*` routes, and a
rotation updates three holders together: the `production` environment secret,
the `tinycloud-billing` Worker secret and the internal Pages project secret.
Then redeploy the node. No separate billing runner secret exists; rotating the
shared value must update all holders together, or the quota steps fail
closed with `quota API rejected the request`. The value is never passed in
argv/logs and never added to the CVM env or `allowed_envs` under a billing
name. A missing credential or an incompatible billing URL fails before
compose/CVM mutation. `PROD_TINYCLOUD_QUOTA_URL` is billing's base URL (the
node's `TINYCLOUD_QUOTA_URL`, to which the node appends `/api/quota/<space>`):
a bare HTTPS origin. The preflight also accepts that origin with the
`/api/quota` path; any other path, `http`, credentials, a query or fragment,
or CR/LF fails it. The quota steps take only its host and port and
call billing's fixed `/api/admin/storage-comp/` path; no URL is printed.

### `NODE_STATS_READ_TOKEN` (TC-1482): compose hash change

`docker-compose.dstack-postgres.yaml` passes the optional bearer for the
read-only `GET /admin/stats` to the node as `NODE_STATS_READ_TOKEN:
"${NODE_STATS_READ_TOKEN:-}"`. This ships in the same release as the route
(the release after 1.21.2) and **changes the compose hash**: the N0 template
lock in `docker.yml` moves to the hash above and
`scripts/ci/fixtures/tc959-n0-compose.yaml` stays byte-identical to the
compose. Release notes for that release must say so.

- The secret is the `production` environment secret
  `PROD_TINYCLOUD_NODE_STATS_READ_TOKEN`. The deploy step maps it to
  `PHALA_ENV_NODE_STATS_READ_TOKEN` and writes it to the sealed
  `.phala-prod.env` (mode 0600, removed afterwards) like the other secrets;
  the value is never in a file in the repository, in argv or in logs.
- It is **optional**. It is not in the deploy step's `required_vars`. Unset
  or empty, the line is not written, the node starts normally and the route
  is disabled (`404`, as for an unknown route). `--validate-config` and the
  compose validation do not read it. A multi-line value fails before any CVM
  mutation.
- When set, the deploy step **refuses**, before it writes the sealed file and
  with a constant message that names no value, a token that equals
  `PROD_TINYCLOUD_ADMIN_SECRET` (`NODE_STATS_READ_TOKEN must differ from
  TINYCLOUD_ADMIN_SECRET`) and a token shorter than 32 bytes
  (`NODE_STATS_READ_TOKEN must be at least 32 bytes`; surrounding whitespace
  is not counted). The node itself keeps the route at `404` for either value,
  so without this check the mistake would surface only as OpenKey's `503`.
- `ops/rollback/pre-n0-compose.yaml` and `pre-n0-stop-local-logs.yaml` are not
  changed: they are pinned by raw hash, restore the 1.20.6 image, which does
  not read this variable, and the rollback leaves the route absent.

Items for the release notes of the release that ships this:

- **(a) Registration.** No registration is needed if production uses Phala's
  centralized KMS. Amos confirms that before the deploy with
  `phala cvms get tinycloud-node` (output stays private). If it is an on-chain
  KMS, a reviewed `addComposeHash` is needed first. dstack's `compose_hash`
  changes at the deploy, and again when the first deploy adds the token name
  to `allowed_envs`.
- **(b) Node DID.** The node DID is unchanged across the compose-hash change:
  the key path is `tinycloud/keys/primary`, derived from the app id and that
  path. The post-deploy DID and key-fingerprint gate stays. A change that
  does move the DID (a new app id, or an unrecovered KMS root) must also
  update every service that pins the node or renewer DID (OpenKey,
  OpenCredentials) in the same change window; see
  [Dependent pins](tc-3554-kms-epoch-fetch.md#dependent-pins-who-else-trusts-this-did).
- **(c) Rule: never delete or blank `PROD_TINYCLOUD_NODE_STATS_READ_TOKEN`
  while the name is in the CVM's `allowed_envs`.** A later deploy without it
  fails closed before any CVM mutation with exactly
  `::error::allowed_envs synchronization failed during complete whitelist validation; response details withheld.`
  (the whitelist check requires every allowed name to be present in the sealed
  file), and it also blocks rollback and same-image recovery, which use the same
  deploy step. Removing the name later is a manual, reviewed Phala
  control-plane operation: set `allowed_envs` without the name and a
  re-encrypted env set without it (this changes `compose_hash` again), then
  delete the secret.
- **(d) First deploy.** The first deploy with the token set restarts the CVM
  twice: dstack skips the not-yet-allowed key, so the route is `404` on that
  boot, and the post-deploy sync adds the name. [inference from the sync code;
  not observed live]
- **(e) Token.** Bobbie generates a 32-byte hex token (`openssl rand -hex 32`,
  64 characters). Amos puts it into the Phala env through the deploy, by
  setting the `production` environment secret from stdin, never printed. The
  same value is set as OpenKey's `NODE_STATS_READ_TOKEN`.

Every `deploy_phala=true` command must explicitly include
**`-f authorize_quota_values=true`**. This authorizes the reviewed values
and authority in `ops/quota-overrides.json` for that one dispatch; it is
not N0-specific or permission to silently reuse old values. Missing
authorization or missing/unknown authority fails before any compose,
CVM or whitelist mutation.

`authority=billing` is current (TC-1162/TC-1164): billing is the quota
authority for both of Sam's spaces, verifying the reviewed account-wide
budget floor (`account_floor_bytes=5368709120`, 5 GiB) and minimum
per-space write headroom (`headroom_bytes=268435456`, 256 MiB) in
`ops/quota-overrides.json` (`overrides` keeps `applications=5368709120`
and `secrets=1073741824` as the canonical targets and `node-override`
fallback limits). Billing mode is read-only after the last restart and
required health: both exact spaces must exist once with positive usage in
authenticated `/admin/usage`, which lists every space on the node
unpaginated (~107 bytes a space); the script reads up to 16 MiB of it and
fails closed above that, while other quota bodies stay capped at 64 KiB.
It never PUTs/DELETEs a node override. Billing grants one shared
account-wide budget and computes each space's `storage_limit_bytes` as
`account_limit_bytes - other_spaces_usage`; for each target space, the
script requires `active=true`, `account_limit_bytes >= account_floor_bytes`,
`storage_limit_bytes >= usage_bytes + headroom_bytes`, and node GET
`override_bytes=null`. Missing, inactive or insufficient comps fail
`billing authority does not cover reviewed account pool and space headroom (failed: …)`;
a non-null override fails `stale legacy override`. A cold node cache is not
a failure: billing is authoritative and the node fetches on the next write
(≤60 s TTL). Do not compare incremental account `comp_bytes` with absolute
account or space limits.

Ordering rule: the flip to `billing` is merged only after both spaces are
billing comps with their node overrides cleared, and before any further
`deploy_phala` dispatch. Merged before that migration, the next dispatch
restarts the node (wiping its in-memory overrides) and billing-mode
reconcile then fails without restoring them (no comp covers the reviewed account pool and space headroom).
Left unmerged after the migration, the next dispatch refuses in
node-override mode with `authority mismatch: flip to billing`.
Reverting to `authority=node-override` requires a
reviewed PR. In that legacy mode, before ANY PUT both billing storage-comp
reads must prove no active comp (404 logs only `billing storage-comp
unavailable`; valid `active:false` also permits the restore); an active comp
fails `authority mismatch: flip to billing`. Each PUT requires GET readback
of both override and effective values. In both modes, auth/5xx/transport/
malformed responses fail closed and never count as absence.
No raw response, identity list, credential or error body is logged.
Any attempted restart without verified reconciliation is fatal
**OVERRIDES UNVERIFIED**, requiring authorized operator/TC-1161 fallback.
In `authority=billing`, when the deploy mutated nothing quota-related and only
the verification did not run (for example a transient read failed earlier in
the job), clear it without redeploying: on the operator's GO, dispatch

```sh
gh workflow run quota-verify.yml -R TinyCloudLabs/tinycloud-node --ref main
```

It runs only `scripts/ci/reconcile-quota.py` (GET-only in billing mode) and
refuses under any other authority or ref. A green run is the verification; a
red one stays OVERRIDES UNVERIFIED (TC-3881).

If a job that names the environment ever runs before the environment exists,
GitHub creates `production` with no branch policy. Create the environment and
its branch policy before any workflow that names it runs.

1. **Get the digest.** The tag push runs `docker.yml`, whose `build-dstack`
   job pushes `ghcr.io/tinycloudlabs/tinycloud-node:X.Y.Z-dstack`. Copy the
   digest from that job's log, then confirm its labels from the registry
   (the mutable tag can race, so always promote by digest):

   ```sh
   docker buildx imagetools inspect ghcr.io/tinycloudlabs/tinycloud-node@sha256:<digest> \
     --format '{{ json .Image.Config.Labels }}'   # revision == tag commit, version == X.Y.Z-dstack
   ```

2. **Promote the recorded immutable digest from main:**

   ```sh
   gh workflow run docker.yml -R TinyCloudLabs/tinycloud-node --ref main \
     -f deploy_phala=true -f authorize_quota_values=true \
     -f image_version=X.Y.Z \
     -f deploy_image_digest=sha256:<recorded digest> \
     -f rollback_image_version=X.Y.Z \
     -f rollback_image_revision=<recorded 40-character OCI revision> \
     -f sql_identity_fence=false
   ```

   - `image_version` and recorded labels describe the immutable image,
     never an unrelated current crate version. The revision must be in
     main history. A future non-N0 digest uses this same contract.
   - The reviewed N0 compose is locked as a template: its raw bytes with
     the single node digest normalized. Only a recorded *released* main
     image may fill that pin; see
     [Main release with N0 log shipping](#main-release-with-n0-log-shipping-one-dispatch).
     Before #309 lands,
     the ordinary main `:dstack` compose supports forward image
     promotions without installing the sidecar.
   - `-f sql_identity_fence=false` must be stated. The input has no usable
     default: it defaults to `unset`, and the version guard refuses any
     `deploy_phala=true` dispatch with `unset` before any build or CVM
     mutation. `true` re-fences SQL/DuckDB and writes in production (503s);
     on 2026-11-28 a deploy that omitted the flag got the old default `true`.
   - The production ancestry guard still applies: the revision prod is running
     must be an ancestor of the dispatched commit. Every production revision is
     on `main`, so a normal release passes it. Do not set
     `allow_non_descendant` for a release.
   - After a history rewrite of `main`, the running image's OCI revision label
     names a commit id that is no longer on `main`. Record that id and its
     `main` twin as one `<old> <new>` line in `ops/rewritten-revisions.txt`
     in a reviewed PR. The guard (`scripts/ci/resolve-running-revision.sh`,
     tested by `scripts/ci/test-resolve-running-revision.sh`) then compares
     against the twin, and only when it is on `main` with the identical tree.
     Find the twin with
     `git log main --format='%H %T' | grep "$(git rev-parse <old>^{tree})"`.

3. **Verify.** The workflow itself polls `node.tinycloud.xyz/version` and the
   Policy/v3 routes. A CVM can need longer to start than the 300 s ready wait
   of `phala deploy --wait`. When that wait ends first, the deploy step keeps
   polling the node's own `/healthz` (2xx) and `/version` (`.version` equal to
   the version being deployed) every 10 s for up to
   `NODE_READY_EXTRA_WAIT_SECONDS` (a `deploy-phala` job setting, 600 s), then
   continues into the quota restore and the compose capture as usual
   (`scripts/ci/wait-node-version.sh`, tested by
   `scripts/ci/test-wait-node-version.sh`). If the node does not answer healthy
   at that version in time, or the deploy fails in any other way, the step
   fails as before. Then check by hand:

   - `/info` reports the new version and the expected feature set:

     ```sh
     curl -fsS https://tee.node.tinycloud.xyz/info | jq '{version, features, inTEE}'
     ```

     Compare `features` with the previous release (1.20.1 reports `kv`,
     `delegation`, `sharing`, `sql`, `hooks`, `signed-urls`, `encryption`,
     `kv-sync-v1`, `kv-sync-root`, `tee`).
     A release that includes TC-2132 also reports `delegation-issued-query-v1`;
     without it `POST /delegation/query` answers `direction: "issued"` with 400.
     A release that includes TC-3174 also reports `hooks-effective-end-v1`:
     hook tickets and stream opens use the current effective end (renewal
     stamps included); without it a renewed grant's hooks stop at its signed
     expiry.
     A release that includes TC-4850 also reports
     `delegation-inherited-start-v1`: a child delegation may leave out its
     `not_before` under a parent that has one; without it `POST /delegate`
     answers 401 to such a child. Upgrade every host of a space before
     clients rely on it.
   - Every PostgreSQL connection got its TCP keepalive options (TC-1054,
     1.20.5 on). The production logs are private, so this is read from
     `/info`, which carries two counts (no hosts or errors):

     ```sh
     curl -fsS https://tee.node.tinycloud.xyz/info \
       | jq -e '.postgres.sockets_configured >= .postgres.connections_opened
                and .postgres.connections_opened > 0'
     ```

     It must print `true`. `connections_opened` without matching
     `sockets_configured` means the pool connected to a target the vendored
     sqlx-core was not told about, so its connections run without keepalive.
   - Large headers still reach the node (TC-910 raised the ingress header
     buffers to `4 32k`, TC-4249 to `4 256k`). A ~93 KB and a ~200 KB
     `Authorization` header must get the node's own `401 Unauthorized` page,
     not an nginx `400 Request Header Or Cookie Too Large` or a reset
     connection. curl 7.81 over TLS stops sending after 128 KiB (131,072 B) of
     one request header, so a header line of 131,000 B or more hangs (exit 28)
     against any server, nginx or not (TC-4263; plain HTTP is fine). One `-H`
     argument is also capped at 128 KiB (HTTP/2: 64 KiB). Use Node `fetch`
     or write the request raw over HTTP/1.1:

     ```sh
     for n in 93000 200000; do
       { printf 'POST /delegate HTTP/1.1\r\nHost: tee.node.tinycloud.xyz\r\nContent-Length: 0\r\nConnection: close\r\nAuthorization: '
         head -c "$n" /dev/zero | tr '\0' a; printf '\r\n\r\n'; sleep 3; } \
         | openssl s_client -quiet -connect tee.node.tinycloud.xyz:443 \
             -servername tee.node.tinycloud.xyz 2>/dev/null | head -n 1   # expect HTTP/1.1 401
     done
     ```
   - Login, KV and SQL work end to end with a throwaway key, not a real
     account: create a key-only `tc` profile (`tc init --key-only`), then
     `tc auth login --method local`, and do a KV put/get and a SQL query in
     that profile's space. This exercises `/delegate`, `/invoke` KV and SQL.
     Run it with stderr visible (no `2>/dev/null`), so a failing request shows
     its error rather than an empty result.
   - Delegated SQL caveats (TC-1791): after a deploy that changes caveat
     handling (the `sql.delegated_caveats_enforced` setting, its N0, or code
     in `models/delegation.rs` or the SQL caveat checks), run the caveat
     probe against the live node. It signs with throwaway keys kept in a
     state file you name, outside any repository; the first run creates the
     file (mode 0600), and later runs reuse its one `caveatprobe` space. Do
     not commit or paste the file:

     ```sh
     cargo build --manifest-path test/caveat-probe/Cargo.toml
     test/caveat-probe/target/debug/tinycloud-caveat-probe https://tee.node.tinycloud.xyz ~/.cache/tc1791-probe.json
     ```

     It prints one `step status= expected= code= PASS|FAIL` line per step and
     exits 0 only on `result PASS`. With the setting off, only `e-delegate`
     fails (401 `unsupported-caveat`); any other failure is a regression.
     Details: `test/caveat-probe/src/main.rs`.
4. **Watch.** The `promote-watch` job then dispatches the Write Probe's dense
   promote watch (TC-1176): signed-in KV and SQL reads every 30 s for 5 min,
   then every 5 min for 60 min, paging team@ through Better Stack on 2 reads
   in a row over 5 s or failing. The 2026-10-14 read hang began ~40 min after
   a promote, which is why it runs for an hour. Check the run titled
   `Write Probe (dense promote watch)`; to start one by hand:
   `gh workflow run write-probe.yml -R TinyCloudLabs/tinycloud-node --ref main -f mode=dense`.
   The deploy run's `promote-watch` job only dispatches the dense run, so it
   can finish before the watch does: read the dense run itself (its
   `Promote watch` step, and the final `dense watch done: N samples, F failed`
   line).
   Details: `test/probe/README.md`.

### Main release with N0 log shipping (one dispatch)

Ships a main release on #309's log sidecar compose. Before dispatching,
`main` must contain the combined workflow lineage, #309, the template-lock
change that also raises the ingress `CLIENT_MAX_BODY_SIZE` to `95m`, and the
merged `chore(release): 1.21.0` commit tagged `v1.21.0`. Take the digest and
labels of the tag build's `1.21.0-dstack` image as in step 1 above:

```sh
gh workflow run docker.yml -R TinyCloudLabs/tinycloud-node --ref main \
  -f deploy_phala=true \
  -f authorize_quota_values=true \
  -f image_version=1.21.0 \
  -f deploy_image_digest=sha256:<release-dstack-digest> \
  -f rollback_image_version=1.21.0 \
  -f rollback_image_revision=<release-commit-sha> \
  -f sql_identity_fence=false
```

`rollback_image_version` and `rollback_image_revision` name the image being
**deployed** (here the release), not an image to roll back to. Despite the
input names, they are the recorded labels of `deploy_image_digest`.

Before any CVM mutation the workflow requires:

- an explicit `sql_identity_fence` (`false` in production; the default `unset`
  is refused by the version guard);
- the main compose, with its one node digest replaced by 64 zeros, to hash
  to the reviewed N0 template
  **`99603aa40f3e210afc3a84b02e450eedffc3776e4d164449b2c0f0fe66271d4d`**
  (raw `c41341467c28b6ad6b0a3f6b9029488b8414866e39674f4557ad188d3b086109` normalized). Before the `sql_local_file_taken_over`, `sql_local_file_refused` and `sql_files_under_old_names` codes in the Vector config, the template was
  `b4de5730260ac6d8e29f29d5b268fd6c256ff3646a3374d489e65fb5114f9a9d`
  (raw `fcf5026b86d412987d1bb3497ba79aed802da925e0c208a974aef9d175720422` normalized). Before the `delegation_set_aside` field in the Vector config, the template was
  `ace8f379763353f321095d6c703d528a92df23a9a963563d5096b2b6b6331b67`
  (raw `75e9cda06c582d5171d1bc324d475d166d5a83e5b3e57318c62ab9b73280010e` normalized). Before the `retention_sweep_summary` event in the Vector config, the template was
  `3d55fe69776bd4f9f569130a54922ae3a08bb64a066e5c65428a05f4f423b4cd`
  (raw `640e2e8c1a1700ca33c412be0335d5ce77e149192786bf21a2374902a0081f4a` normalized). Before replication peer discovery through the node registry (`TINYCLOUD_REPLICATION__REGISTRY_URL`, `TINYCLOUD_REPLICATION__LOG_RETENTION_DAYS`), the template was
  `fba1d3dfeaba20b60c69bc303ea29430ea3f9ed4f822121ac756d48a6be4ae83`
  (raw `4fe534dc90960c763a66cea1569ef9dd528cde264a4ee23791e817e5be025c9d` normalized). Before the host replication turn-on (`TINYCLOUD_REPLICATION__ENABLED`), the template was
  `4016091b3728820b3b52fadcecd2476d4a235931f4bd0ce4aea3796570b44586`
  (raw `7ed25ae06d3dfce4bda73a640f128fee06d5d8d764628d07e99f724801beb6fa` normalized). Before the hosted Asymmetric Compute env settings, the template was
  `22f2e0cd7514482f4b0910a0aa920a3ec71d4c8e8b78054e4dd73000b854ab74`
  (raw `7aa7b4eb…` normalized). Before the TC-2518 OpenSSL 3.5 ingress digest pin, the template was
  `3fc1fa20668ccee6cd46428fbfba5a2a2d8d747b2625f156e21c320eddb63e53`
  (raw `53d7b7ede5a481372324dedb234c3c9d4f99be0da16dd16aabd4b2f2ccefc409` normalized). Before the TC-1491 P4.5 `sql_store_plaintext_uploads_enabled` diagnostic in the Vector config, the template was
  `2f9fb3b94640fe3e9c530b3894819103c3cb7a91b12ead501ee0840e44151573`
  (raw `86e5a50661a6e433f9e1825db908d14022d218169e649826d009f42454a20871` normalized). Before the Option B Stage 1 partitioned read-audit and Part 2B bounded retention pruner env settings, the template was
  `28406d30cb9e4871fc84132666d86f3719610b79d2dbaffbed4e1682b0c79829`
  (raw `6ae2653c206ea5fe7e50ef999d85a228277d3e0feeda2674b008654ea9132143` normalized). Before the durable deletion-ledger backup events (`deletion_ledger_backup_succeeded`, `deletion_ledger_backup_failed`) in the Vector config, the template was
  `86e0b4acca08d1f553e629f0c984d0da665635c8742bf3bcb691f546b40105d6`
  (raw `5728321888023ae43b5ba35f80ac4da21770cfb7ddf3856e80d521bc4db02ed5` normalized). Before the TC-3838 removal of `ssh-gateway`, the template was
  `a97b1d7dfa6a61f3af35dc2d7c9bb90f03ee8b4847ff27181c5225466165fa3b`
  (raw `3b26934058122f785f487706360122925d2b82eae53062b61bf9d0099de5f0ec` normalized); before the TC-887 `at_rest_artifact_write_refused_*` Vector diagnostics, the template was
  `ddead320e75c78b626b8de293ca0537bd120e1c30006e470c357ae67f4890248`
  (raw `e9d1dab7eeac848841ede629b20c35c8d0260e9b9394d670c7edc5db2a32200e` normalized); before the TC-2518 `network_kem_backfill` turn-on, the template was
  `a0f66216713e5adf8ac6470d8a47ef27d23be12429ddc4236d46fb2ea0e1a75b`
  (raw `76450951…` normalized); before the TC-2518 `network_kem_key_mismatch` / `network_kem_backfill_failed` Vector diagnostics, the template was
  `30faebbe4721704fd09f0d18aa2bcf84af66680bd757362c2ad457554db8316f`
  (raw `f227da869f29b325d0509233b9994fc8229ee45e82b69ae5467e950b6571a969` normalized). Before the TC-1491 P4.2b persistent `sql-data` named volume (`/data/sql`), the template was
  `31c14583d1d2e46cfc0506accdace710c2a59003f0f4ce8d0b33584d75f5e8dc`
  (raw `1fdba2807461b0479186be25237696aba81a260c1b015635e4dae787df8e532e` normalized). Before the TC-2917 / TC-2930 chunked SQL artifacts env lines (`TINYCLOUD_STORAGE__SQL__CHUNKED_ARTIFACTS=true`, `CHUNKED_ARTIFACT_MAX_BYTES=320 MiB`, `CHUNKED_ACCOUNT_MAX_BYTES=4 GiB`), the template was
  `551c7026c8b1c2bc738bb35207078c7b13f70623885909e0df6102d2b5fa8f9f`
  (raw `da33998cc6b375c7090b72df96612e7ff1b1242867731ed54b6f342214f89c87` normalized). Before the TC-4519 `db_client_statement_timeout` diagnostic mapping and regenerated Vector config, the template was
  `cab152dc62760f2de4941b74c6381eeacddb059c4f4fce01eba5d6599fa7b19f`
  (raw `0539c3a001bd8145152200a50282095636bff58fd4d2973c1ee879fbeed33f07` normalized). Before the TC-4519 `artifact_save_slow` event code, its message mapping, its `bytes` and `save_mode` fields and its Vector `slow_load` block (the log-shipper schema, pinned to tinycloud-dev-sam, admits the code) the template was
  `d4b15add168e550842b7362102f1a8298e6b80dc7765dcdf9ea904a7aaebeaa4`
  (raw `59d7c2f46740fb72b5543759f3b337536849f76b65a8a5c22d5d47463f1f8919` normalized). Before the TC-4519 `hydration_slow_load` event code, its message mapping and its shipped `elapsed_ms` in the Vector config (the log-shipper schema, pinned to tinycloud-dev-sam e553c1d3, admits the code) the template was
  `0e08af988fc58501643b9c1440046065e9a50b0f586b6e00c59b7618d38d1cc3`
  (raw `120812e4ba97574deddcc8d2233a0467aa8639529aa1ec809729a2ac61914157` normalized). Before the TC-4546 `ROCKET_MAX_BLOCKING=4096` env (it was 1024) the template was
  `cda5f5150323b740b59bc8b056dd55e0507f6c07a114001d0b91330aca28ebea`
  (raw `3ebd7e856907b387f1a07cfaa51d8f0fe341fbb6610f8435ea7645797678d4f0` normalized). Before the TC-4519 `TINYCLOUD_STORAGE__SQL__HYDRATION_WAIT_TIMEOUT_MS=45000` env the template was
  `0ec47aa9e8119d6d4f51ee7bf0038b11264ffd7323376951f9db4d46782eae82`
  (raw `a332170aa60ce749f03ee81707c1f1cae9b164c93e7bfbaaa56b5234b495a4c8` normalized). Before the TC-4519 `space_guard_slow_wait` and `large_transfer_slow_wait` event codes in the Vector config (the log-shipper schema, pinned to tinycloud-dev-sam a4308df0, admits both) the template was
  `a8bd6a7983ae220a4daff41ca8420af884aedf3ef8692213915cb046665d3cba`
  (raw `d26dfc479b679813d22fd6f4091a68a3a6fc0b35d5f389cf7e2a912333822f91` normalized). Before the TC-4519 `node_request` `sql_queue_ms` field in the Vector config (the sanitizer now also admits `sql_queue_ms` on status below 400) and the `TINYCLOUD_STORAGE__SQL__ACTOR_IDLE_TIMEOUT_SECS=1800` env the template was
  `4d0197690621bf11d7b5205ea672e145830a60cc97b233881f88deab6b0f6b20`
  (raw `50fbb7eddbc85fa612fd19b8b97ec6b90ce09f7041dbbeb05017258c1e30d8ab` normalized). Before the TC-4519 node_request statement timing fields in the Vector config (the sanitizer now admits `lock_wait_ms`, `slowest_stmt_ms`, `slowest_stmt_op` and `slowest_stmt_table` on status below 400) the template was
  `146ee91f4cdfe48dd8b116de83c45936849d05dbbda24b0ad972e11651f76a71`
  (raw `643f972c604dd377b0485661fd55778d423a47a97af57e7d5c03fd05208f40d1` normalized). Before the TC-4519 node host health line in the Vector config (the sanitizer now admits `node host health`) the template was
  `1a6a090e7208f60ebdc7a4ce0137af648733cf8b74940aeae8ba495d935763e1`
  (raw `c196d21f0aa8feb48c7cfc5e9a2f66751f70ca065a046a5311f99ff15debe59f` normalized). Before the TC-4497 deletion ledger start shape in the Vector config (the sanitizer now accepts the node's real `deletion_ledger_start` fields) the template was
  `86ffe6b3be75877b3a35dee1ab42a073860c370c09536148c0dd9b89b7859ba2`
  (raw `53a78d72e291efa6f588f0e0ef308211ede3a214360671a07b405a637875e7d7` normalized). Before the TC-4464 node health and job health events (`node_health`, `node_job_health`) and the `db_pool_closed_in_transaction` / `db_pool_acquire_slow` pool warning codes in the Vector config the template was
  `0391bb7d6b9bd65ab5af5b461bdefc09b688cac397fdc83d8a91e48643ff14f4`
  (raw `867b6da2ba7f907c722c4d2b20ab9cb6d28e774c3a687f8040a60bbf4107cd41` normalized). Before the TC-4466 `cloudflared` restart policy (`unless-stopped` only when `CLOUDFLARE_TUNNEL_TOKEN` is set, otherwise Docker's default `no`) the template was `b7cd7a5bc8836bb083a08ccaf1735171d2c01da2376281f3106c32edf2f23050`
  (raw `cb780f0b5470a5931e00b515eced445c5a9814d51a673b31b14959d422de2007` normalized). Before the database pool of 20 (`TINYCLOUD_DATABASE__MAX_CONNECTIONS`, was 10) the template was `5323f6267154b9507b267e4ab6d8ca48a7d22b0d14197574ab73b0e4b8c70ceb`
  (raw `763caa5b744c82c9e19017a7c6b2f928a322617427c4e91e9d7f319d3caa15eb` normalized). Before the TC-4308 `node_request` DB timing fields on 5xx lines (`pool_wait_ms`, `query_time_ms`, `query_count`) and the `node_request_5xx` cap of 8 per minute in the Vector config the template was `693f06e86e0ea576a435b891214e9aaf528204c66131d85f53b4a805f8c47a60` (raw `ef81b59ff3034ff17c049ac281173c4ac69ee8036f4d6333b19ed260c60e71b9` normalized); before the TC-4177 deletion ledger start line (`deletion_ledger_start`), the TC-4190 `duckdb_cache_cleanup_failed` code and the four TC-1491 P4.2a codes (`store_master_mode_unreadable_refused`, `store_master_backstop_rotation_failed`, `shadow_local_working_copy_missing`, `shadow_local_read_failed`) in the Vector config the template was `a6902dd53525d2392146ef913f81bbdd19248116304a7f100fab206666e6b71c`
  (raw `a52a126def0557db35c46c37477646cb7c2d26490b873b72223235e15c56d69c` normalized, with the TC-4249 ingress pin); before that pin the template was `91802e6cbec5eee1473d8bb63def043cc9e676c807b87904408bf44a2bc12adb`
  (raw `68f008731b6c013a79dad6f17a0d7a4d141505c31b52a8a98f1acdb571c059d4` normalized). Before the TC-4194 `cloudflared` connector service (pinned by digest, no published ports, on its own `cf-edge` network shared only with `tinycloud`, optional sealed `CLOUDFLARE_TUNNEL_TOKEN`) the template was `8c8785fbc80e2dc16358abe0304cec32235367c9b9cfc5e1776704f7019af4f8`
  (raw `7cc95bde531f100148a8bbcc8a8d104144d75e382873362dd6fb76b88403f27e` normalized). Before TC-3973 startup diagnostics and reindex counts in the Vector config the template was `e0f99bcca6f220c65d81cad15504790099d634243ea701350a509e995b672aa0`
  (raw `a8fb25f7c3608cbf69911d054825fd4dd0da0a9a78fc5c8ff7701bf346693b6b` normalized). Before the TC-3284 named node diagnostics (every node warning and error message mapped to its own `event_code`) in the Vector config the template was `97a180a43ec70c7950e717417c5455b13ede1a3adab5a196f65b5aa21dcc5271`
  (raw `bced82d3f0e975c176cf35b72cea0bc26c9aa4acf5212304b946c068db1d6394` normalized); before the TC-3284 deletion ledger error events (`deletion_ledger_open_failed`, `deletion_ledger_replay_failed`, `deletion_ledger_unrepaired`) in the Vector config the template was `db348152c6b7a03beb42373299400b35bc0badf8b188988d9406192b4b88a540`
  (raw `27287a3823d35deb91ebfd4f28dc56ace262d6044313134e23c65e2216cf379f` normalized); before the TC-3834 `node_request` `error_code` in the Vector config the template was `cc219eb5a05deda365a9683b6c6dc407eb872cb77d9f3954a819d1805ddd2249`
  (raw `02d907552b74066b0d49f1088cc0b7ba9ca3e842eb9c1444b3cd778474498eb9` normalized); before the TC-3739 `node_request` DB timing fields (`pool_wait_ms`, `query_time_ms`, `query_count`) in the Vector config the template was `c6d05e1e4d8c15c384c7b3a86e8a8f9e3560d17efbb9b0236b9e724f1dfe8f46`
  (raw `46287bc31dc09649b0679bacfe611ee24ad5ced5c51cd7909821dee895c1f6d2` normalized); before the TC-1491 `TINYCLOUD_STORAGE__SQL__MAX_DATABASE_BYTES` / `MIN_FREE_BYTES` env lines the template was `e5f1c356d68fe9dfac3d1f93109ded95108a8def42984b4bbeab1a29c5ee05ea`
  (raw `d1d2ef49f3c69c802b9a1e26a48488aae6f370fe5205d3d2d709cdb4cfa907d5` normalized); before the TC-1791 `TINYCLOUD_SQL__DELEGATED_CAVEATS_ENFORCED` env line the template was `e1cf031b7f042ed006e625fd8e7026a6ca4a2dd636dd0f567b60a7f0ad32570e`
  (raw `f4f51e75076f21c7bd05e93e24d08ffe7290e2f9567fe1ed4daca7ec0e9ad7a5` normalized); before the TC-287 `TINYCLOUD_RETENTION__ENABLED` env line the template was `6a577c6dc138b456b4ff514564fe7aeb17c8fa94c85335db75719f2e30e57ea7`
  (raw `272f43b8d969478388c57f089cf352db1eadb1b8e8cf73b3fe09f3bb34b1f468` normalized). With the TC-3554 key-recovery sidecar (1.26.14), before the node opened its root from `root_wrap`, the template was `70c71aa0acb7ebe157a1c1fac3e30fb3536b7cc21ba51d4013f905599c22ea4f`
  (raw `8e6029591516134f3706a170fe402e81f816216475eeac01072aa6facbc415a9` normalized); before the TC-3554 key-recovery sidecar and `DstackKmsEpoch` epoch-0 pins the template was `417719648a0c0daac6f0de186bdcda2c992a3fc8504fbf509c9b26a1dec9c5da`
  (raw `d6af7a704ba532a2f9fce5166f4c7f05125e31f33e5cabf885b35efac61aa8b9` normalized); before the TC-1491 `TINYCLOUD_STORAGE__SQL__MAX_ARTIFACT_READ_BYTES` env line the template was `90841a34e6ea5b581374f50abe70e580496e6814bc83f61f20fd4c9e090e5d51`
  (raw `5419a6fbb73efe8b4430e4ab76d5e2970b2c9204525854e23f59dbdc01f4e250` normalized; before the TC-2917 `node_storage_headroom` event (the node's disk headroom line shipped as an individual event) in the Vector config the template was `9d0cd8a2…`, raw `d703d69b…`; before the TC-2346 `db_operation_retried` and `db_operation_retry_skipped_slow` warning codes in the Vector config the template was `c9bcbea9…`, raw `298ea356…`; before the TC-1777 named-keys gate env lines (`TINYCLOUD_ENCRYPTION_NETWORK__NAMED_KEYS_V1`, `…__DELETION_LEDGER_PATH`) and the `deletion-ledger` volume the template was `8df7e0f2…`, raw `192dfb7e407fa591d4f0232b95e43a41a85dd18add1d4976e70ebdbff5ddebca`; before the TC-1843 per-minute caps on 4xx and 5xx request events and on the 5xx diagnostic, and the `errors_dropped` event (the dropped count), in the Vector config the template was `7c3456dc…`, raw `d0e72bde…`; before the TC-1840 `db_failure_5xx` event (the node's 5xx diagnostic line shipped as an individual event) in the Vector config the template was `c91e5b7a…`, raw `99013c40…`; before the TC-950 pool of 10 (`TINYCLOUD_DATABASE__MAX_CONNECTIONS` 15 to 10) the template was `79469f97…`, raw `32a002ef…`; before the three `current_kv_c_index_*` warning codes in the Vector config (TC-1274 `current_kv` C-index migration) the template was `87b5d12a…`, raw `d1fcd665…`; before the optional TC-1482 `NODE_STATS_READ_TOKEN` env line and the TC-1482 route in the Vector config the template was `7fabba70…`, raw `1228d81927fc0a3fbba85745103e77b3112606f5d314d15974d400b222409350`: the 1.21.0 compose
  `d95bfb707871c1d626c4a8f2b8d32d354103edbb5077847c6a21fe5f7f6cfa50`, template
  `51f8e9e9…`, with only the embedded Vector config regenerated for TC-1274's,
  TC-1317's and TC-1482's route and warning codes (TC-1274 and TC-1317 were template `7fabba70…`, raw `1228d819…`); TC-1274 alone was template `00938226…`, raw
  `b25b8414…`. That compose is the #349 compose
  `c33c23021589163b62a71ef245b7194717711922027629f155bdd5cff806b8c7`, which
  keeps `TINYCLOUD_EPOCH_HEAD_BACKFILL__ENABLED: "false"`, with only
  `CLIENT_MAX_BODY_SIZE=32m` → `95m`). Ingress, socat, Vector and the log
  profile stay byte-exact;
- the deployed compose to differ from that template only by
  `deploy_image_digest`;
- the exact spliced compose sent to Phala to pass `config -q` under the
  guest's docker compose v2.26.0 (sha256-pinned release binary; placeholders
  for required `${NAME:?}` inputs), after the image is pinned and before the
  deploy step;
- OCI labels `1.21.0-dstack` / `<release-commit-sha>`, the `v1.21.0` tag on
  that commit, its `Cargo.toml` at `1.21.0`, and the commit in main history.
  An untagged, mislabelled, feature-variant or freshly built image is
  refused;
- the release revision to be a **strict descendant** of the revision running
  in production (read from the CVM's pinned image by the ancestry guard).
  A downgrade (for example 1.20.5 or 1.0.0) or an unknown running revision is
  refused. The same revision as running is accepted only for the exact image
  digest Phala's current compose runs: a config-only deployment (TC-3765, see
  [A compose-only change on the running image](#a-compose-only-change-on-the-running-image)).
  The same ancestry rule makes the 12c same-image command refuse an image older
  than the running revision once 1.21.0 is live, so it cannot downgrade across
  migrations. The [audited rollback](#audited-rollback-to-a-prior-n0-release) is
  the only downgrade route.

Sealed preflight, `BETTERSTACK_SOURCE_TOKEN` sealing with the
`allowed_envs` sync, and the general quota reconciliation run as on every
deploy. The template's comment naming 1.20.6 is reviewed text, not image
identity; `/version` and the labels report the release. Reproduce the
template hash from any ref:

```sh
git show main:docker-compose.dstack-postgres.yaml \
  | sed -E '/^    image: ghcr\.io\/tinycloudlabs\/tinycloud-node@sha256:/s/[0-9a-f]{64}$/0000000000000000000000000000000000000000000000000000000000000000/' \
  | sha256sum
```

To go back from a release, use the
[audited rollback](#audited-rollback-to-a-prior-n0-release).

## What each deploy publishes (TC-3839)

Provenance is checked with `gh attestation verify`, and every check pins who
signed it. Without these flags, any workflow on any branch of this repository
can produce provenance the command accepts:

```sh
gh attestation verify <subject> -R TinyCloudLabs/tinycloud-node \
  --signer-workflow TinyCloudLabs/tinycloud-node/.github/workflows/docker.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners
```

For an image built by a release-tag push, use `--source-ref refs/tags/v<version>`
instead. Accept no other ref.

- **Build provenance.** `build-dstack` and `build-ingress` sign SLSA provenance
  for every pushed image with `actions/attest-build-provenance`, which needs
  `id-token: write` and `attestations: write` on those two jobs. The provenance
  is pushed to GHCR next to the image. The subject is
  `oci://ghcr.io/tinycloudlabs/tinycloud-node@<digest>` (or
  `tinycloud-node-ingress`). PR builds of the ingress image are not pushed, so
  they are not attested. Images built before TC-3839 have no provenance, so a
  rollback to one of them deploys an image that cannot be checked this way.
- **The measured manifest.** After every check of a successful `deploy-phala`
  (the deploy, the version check and the ingress check, then the Policy/v3
  probes, the identity-root check and the named-keys check; a failed
  quota step does not skip them or what follows, TC-4534, but the run still
  ends red and reports the overrides unverified):
  1. *Capture the deployed app-compose.json* reads the CVM's compose file
     (`phala api /cvms/tinycloud-node/compose_file`). It refuses one that is
     not a JSON object or that carries `encrypted_env`. It writes the file as
     compact, key-sorted JSON (`jq -cjS .`). Those are the bytes dstack
     hashes: on 1.26.19 they hashed to the attested `1dc2fe4a…`, while the
     pretty-printed response does not.
  2. It requires that their SHA-256 equals the `compose_hash` the live node
     reports from `/attestation`. CI does not verify that quote; a verifier
     does, by replaying RTMR3 to the same hash.
  3. *Sign provenance for the deployed app-compose.json* (`actions/attest`)
     signs `app-compose-<hash>.json`. This is the deploy job's only use of
     `id-token: write` and `attestations: write`. Nothing needs
     `contents: write`: releases are immutable, so no asset is uploaded.
  4. The file is kept as the run artifact `app-compose-<hash>` for 90 days.
     Check it with the command above, with `app-compose-<hash>.json` as the
     subject, then compare its SHA-256 with the replayed compose hash.
  A mismatch fails the deploy run after the deploy: production already runs
  the new compose, and nothing is signed until the cause is understood.

## Rolling back

Keep the digest, actual OCI version and actual revision of every promoted
image. Sealed-runtime preflight is mandatory on recovery, rollback and
forward paths; an image that cannot validate config fails before restart.
The same general quota authority/reconciliation gate runs after the final
env operation plus version/ingress health, before ancillary Policy probes.
The downstream watcher cannot skip quota restoration.

For column encryption cutovers, use the backup-based rollback in
[Column encryption cutover](#column-encryption-cutover-tc-2682).

### A compose-only change on the running image

The production compose is the reviewed N0 template (locked by the template
hash in `docker.yml`), and the compose on `main` is the one that gets
deployed. For any image digest other than the reviewed 1.20.6 image, the
N0-template path requires a released image (`require_release`): its tag commit
must descend from the revision running in production. A compose change (for
example a flag turn-on) can ship without a new release by promoting the image
that is already running: the release revision may equal the running revision
only when the selected digest equals the digest pinned in Phala's current
compose (TC-3765). The same revision under any other digest, or a running image
the ancestry guard cannot read, is refused ("…or the exact running image digest
for a config-only deployment"). `allow_non_descendant` does not help here: it
skips the ancestry guard, so the running image is unknown and the pin step
refuses.

1. Merge the compose change (the compose, its byte-identical fixture
   `scripts/ci/fixtures/tc959-n0-compose.yaml`, the template hash in
   `docker.yml` and the hashes in this file move together).
2. Use the promotion command above with the **running** image's digest,
   version and revision (from the `Deployment image:` line of the run that
   deployed it).

Rolling back a compose-only change is the same path in reverse: revert the
compose change on `main` (compose, fixture, template hash), then promote the
running digest again. A change that needs new node code still ships as a
release (version bump in `Cargo.toml` and the three lockfiles, `[Unreleased]`
moved under the new version). To restore an earlier node image while retaining
the current N0 compose, use the explicit audited rollback below. The same-image
recovery command below is for the reviewed 1.20.6 image only and is refused
once a later release is running.

### Switching Compute off

For a function that must stop at once: this stops every function on this node.
A single function of the node's template registry is withdrawn by a normal release.

1. Save `/info`. If `features` lists `compute-v1`, the node read the whole signing
   deletion ledger at its last start; with compute on it does not start otherwise.
2. In one PR, set `TINYCLOUD_COMPUTE__ENABLED` to `"false"` in
   `docker-compose.dstack-postgres.yaml` and `scripts/ci/fixtures/tc959-n0-compose.yaml`,
   and `n0_template_hash` (not `pre_n0_template_hash`) in `.github/workflows/docker.yml` to:

   ```sh
   sed -E "s|^(    image: ghcr\.io/tinycloudlabs/tinycloud-node@sha256:)[0-9a-f]{64}$|\1$(printf '%064d' 0)|" docker-compose.dstack-postgres.yaml | sha256sum
   ```

   `python3 scripts/ci/test-deploy-recovery.py` passes only with all three. Keep
   `TINYCLOUD_COMPUTE__SIGNING_DELETION_LEDGER_PATH` and its file: the node reads
   the ledger at every start and when it erases an owner, also with compute off.
3. Merge and promote the running image, as above. `/info` then has no `compute`,
   `compute-v1` or `signing-keys-v1`, and the same `nodeId`. The start logs no
   `deletion_ledger_open_failed` or `deletion_ledger_replay_failed`.

Compute and signing routes then answer `404`: no deploy, bind, call or signature,
and no signing key can be created, blocked or deleted. KV, SQL, sign-in, grants,
revocations, encryption and space deletion go on. Bindings, keys and counters stay
stored. Other hosts of a space keep running its bindings.

To switch on again, revert the PR and promote the same way. `/info` lists both
features again, with the saved `nodeId` and `compute.receiptSignerDid`.

### Audited rollback to a prior N0 release

Use this only when the earlier image is compatible with the production
database and stored data. `rollback_release=true` requires the current
reviewed N0 compose, a named digest, matching OCI version/revision labels, the
matching `vX.Y.Z` tag and crate version, and a target revision that is a
strict ancestor of the currently running image. The normal guard still
requires the running revision to be an ancestor of dispatched `main`; do not
set `allow_non_descendant`.

The workflow also compares the migration source tree under
`tinycloud-core/src/migrations` at the target and running revisions.
Identical trees pass, as before (the 1.25.13 to 1.25.17 diff is empty). A
difference passes only when it is additive-only: every file the target lacks is
a new migration listed in `ops/rollback/additive-migrations.json` (each entry
carries a reviewed content hash, a one-line reason, the test that proves it,
and a database precondition), `mod.rs` changes only by registering those
migrations, and no migration file is modified, deleted or renamed. Any other
difference is refused before deployment. This is a conservative compatibility
check, not a substitute for checking other stored-data compatibility. Before
dispatch, verify the digest and OCI labels against the `Deployment image:` line
in the summary of the successful run that deployed that release.

Start with
[the lowest version check and the migration guard](#before-a-release-rollback-run-the-migration-guard-first).
Continue below, and delete no migration row, until both exit 0.

**Rolling back across an additive migration.** The workflow never writes to the
database, so the `seaql_migrations` row is removed by the operator, as the
database owner (`postgres`; see the table-ownership notes above), before the
dispatch. For `m20261204_000000_encryption_network_kem` (1.26.34, two nullable
`encryption_network` columns, `network_kem_v3` off):

1. Read-only check; the result must be `0`. Any other value means a network
   already holds an ML-KEM key that the older node cannot open, so the release
   is fix-forward only:

   ```sql
   SELECT count(*) FROM encryption_network WHERE sealed_kem_seed IS NOT NULL;
   ```

2. Remove the migration's row. The columns stay in place, and the older node
   ignores them. Without this step the older image refuses to start:

   ```sql
   DELETE FROM seaql_migrations
   WHERE version = 'm20261204_000000_encryption_network_kem';
   ```

3. Keep `network_kem_v3` off (since TC-2518 it defaults on, so set
   `TINYCLOUD_ENCRYPTION_NETWORK__NETWORK_KEM_V3=false` and leave
   `network_kem_backfill` off), then dispatch the rollback below. The step
   `Verify rollback database compatibility` repeats both checks read-only and
   fails before any deployment if the count is not `0` or the row is still
   present.

Run the `DELETE` immediately before the dispatch. If the newer node restarts in
between, its migration records the row again and the older image then crash-loops
at boot with a missing-migration error. That is an outage, not data loss: delete
the row again if the older node fails to boot. If
you abandon the rollback and the newer node restarts, its migration is
re-runnable: it finds the columns, does nothing to them and records the row
again.

For `m20261220_010000_read_audit_archived_invocation` (one new table,
`read_audit_archived_invocation`, written only when `retention.read_audit_days`
runs together with `retention.read_audit_archive.archive_legacy_invocations`)
and `m20261220_020000_compute_mysql_payload_columns` (same release; it widens
compute payload columns on MySQL only and changes nothing on PostgreSQL, so it
has no data precondition of its own and its allowlist entry repeats the
read-audit one):

1. Read-only check; the result must be `0`. The table is empty unless that
   combination has run:

   ```sql
   SELECT count(*) FROM read_audit_archived_invocation
   WHERE invocation_id IS NOT NULL;
   ```

   If it is not `0`, first unset `retention.read_audit_days` or
   `archive_legacy_invocations` on the newer node (the previous release
   refuses that combination at startup), then remove the listings with
   `DELETE FROM read_audit_archived_invocation;`. A listing only records that
   an invocation is already in the archive; without it the invocation is
   archived again by a later pass, and nothing is pruned on its account.

2. Remove both migrations' rows in one statement. The table stays in place,
   has no foreign keys, and the older node never reads it:

   ```sql
   DELETE FROM seaql_migrations
   WHERE version IN ('m20261220_010000_read_audit_archived_invocation',
                     'm20261220_020000_compute_mysql_payload_columns');
   ```

3. Dispatch the rollback below. `Verify rollback database compatibility`
   repeats the checks read-only for both migrations. Going forward again, the
   read-audit migration finds the table (`IF NOT EXISTS`) and the compute one
   finds nothing to change; both change nothing and record their rows again.

The same timing applies: run the `DELETE` immediately before the dispatch.

For `m20261220_030000_pending_revocation` (one new table, `pending_revocation`,
written by host replication for a pulled revocation that arrives before its
delegation, and emptied as those delegations are stored):

1. Read-only check; the result must be `0`. The gauge
   `tinycloud_replication_pending_revocations` shows the same count:

   ```sql
   SELECT count(*) FROM pending_revocation WHERE serialization IS NOT NULL;
   ```

   If it is not `0`, drain the table as the database owner:

   ```sql
   DELETE FROM pending_revocation;
   ```

   Deleting a row has the same effect as the age limit
   (`replication.pending_revocation_max_age_days`, 365 days by default)
   removing it. Where the newer node's configuration can be changed instead,
   `TINYCLOUD_REPLICATION__KEEP_PENDING_REVOCATIONS=false` and a restart
   drain it too: the node then keeps no new rows, and the replication prune
   (at startup, then hourly) deletes the kept ones.

2. Remove the migration's row. The table stays in place, has no foreign keys,
   and the older node never reads it:

   ```sql
   DELETE FROM seaql_migrations
   WHERE version = 'm20261220_030000_pending_revocation';
   ```

3. Dispatch the rollback below. `Verify rollback database compatibility`
   repeats the checks read-only and fails before any deployment if a row was
   kept after the drain; drain again and re-dispatch. Going forward again, the
   migration finds the table (`IF NOT EXISTS`), changes nothing and records
   its row again.

Run both `DELETE`s immediately before the dispatch, as above.

For `m20261223_000000_retention_indexes` (three performance-only indexes, no
table or column, no data precondition): remove the migration's row immediately
before the dispatch. The indexes stay and an older node runs with them:

```sql
DELETE FROM seaql_migrations
WHERE version = 'm20261223_000000_retention_indexes';
```

Going forward again, the migration finds the indexes, changes nothing and
records its row again.

For `m20261225_000000_kv_write_epoch_seq_index` (one performance-only index, no
table or column, no data precondition), do the same:

```sql
DELETE FROM seaql_migrations
WHERE version = 'm20261225_000000_kv_write_epoch_seq_index';
```

A migration joins the list by a reviewed change to
`ops/rollback/additive-migrations.json`. Editing a listed migration file
changes its hash and fails the guard's test until the entry is reviewed again.

The one-line `rollback_reason` must be 12–300 characters: the first character
is an ASCII letter or digit; later characters may be ASCII letters or digits,
spaces, or `. , ; : ( ) / _ + -`. It is retained in the workflow inputs and
run summary with the digest, version and revision. The explicit quota
authorization is still required for each dispatch. Keep
`rollback_pre_n0=false` and `rollback_privacy_mode=unselected`; this does not
use the captured 1.20.6 compose rollback.

The form of the command, shown with the recorded 1.25.13 image. It applies only
when the image is an ancestor of the currently running release and the
migration guard accepts it:

```sh
gh workflow run docker.yml -R TinyCloudLabs/tinycloud-node --ref main \
  -f deploy_phala=true \
  -f authorize_quota_values=true \
  -f rollback_release=true \
  -f rollback_reason="Incident: restore the last known-good node release" \
  -f image_version=1.25.13 \
  -f deploy_image_digest=sha256:55c26f455f793cb3d23d1675db566d7ecf4020c3156028ee61190c8e14d59be3 \
  -f rollback_image_version=1.25.13 \
  -f rollback_image_revision=50b0986a969af818a658ec92461cce7007e3b0a1 \
  -f sql_identity_fence=false \
  -f named_keys_v1=true \
  -f allow_non_descendant=false \
  -f rollback_pre_n0=false \
  -f rollback_privacy_mode=unselected
```

### Emergency same-image recovery (12c)

> **History, no longer works. Do not use this in an emergency.** 1.20.6 does not
> start on a database that later releases have migrated, and the workflow
> refuses it. Use the [audited rollback](#audited-rollback-to-a-prior-n0-release)
> or deploy a newer release.

After the combined workflow is reviewed/landed and a named operator has fresh
values authorization, this is the single copy-paste recovery command. It uses
the **current main compose**, whether the exact pre-N0 template or the exact
reviewed N0 bytes. It does not opt into an N0-only snapshot or change the
current logging policy. No command has been dispatched by this work.

```sh
gh workflow run docker.yml -R TinyCloudLabs/tinycloud-node --ref main \
  -f deploy_phala=true \
  -f authorize_quota_values=true \
  -f image_version=1.20.6 \
  -f deploy_image_digest=sha256:4bdae4fc232d886bb56bfbce4ec62ed4b8fb4e1369a01f6afb73d06dd68c188f \
  -f rollback_image_version=1.20.6 \
  -f rollback_image_revision=e18578ff9162986ddd813259c60f73866e3e60d1 \
  -f sql_identity_fence=false
```

The served/OCI identity remains **1.20.6-dstack / e18578ff9162986ddd813259c60f73866e3e60d1**.
With the template lock on main this redeploys exactly main's raw compose
`fcf5026b86d412987d1bb3497ba79aed802da925e0c208a974aef9d175720422`
(main's reviewed N0 compose without the TC-3838 `ssh-gateway` service, with the durable deletion-ledger backup Vector config, Option B Stage 1 partitioned read-audit plus Part 2B bounded retention pruner env settings, the TC-1491 P4.5 `sql_store_plaintext_uploads_enabled` diagnostic, the TC-2518 OpenSSL 3.5 ingress pin, hosted Asymmetric Compute env settings, host replication turned on with registry peer discovery, and the `retention_sweep_summary` event with `delegation_set_aside` in the Vector config), whatever digest
main's template currently pins. **Since TC-3554 only 1.26.15 or later boots
on this compose, and only once the database holds the `root_wrap` blob:**
1.26.14 needs the sidecar this compose lacks,
and an older binary does not know `DstackKmsEpoch`; both refuse to start, so
this command and any rollback below 1.26.15 fail closed rather
than serve under the moved KMS root. Since the host replication turn-on,
this compose sets both `TINYCLOUD_COMPUTE__ENABLED` and
`TINYCLOUD_REPLICATION__ENABLED`. A main image built between the compute
routes (#890) and the change that lets compute run with replication refuses
to start with both on, so promoting one of those images fails closed. It is not a rollback of a
later release across a schema migration. Current pre-N0 tag/pinned
equivalents are separately hash-checked; arbitrary same-image config
substitutions fail before mutation.

From 1.26.15 the node's root lives in the database (`root_wrap`, TC-3554,
`docs/tc-3554-kms-epoch-fetch.md`). A database backup restore carries the
`root_wrap` row, so the restored node opens the same root without a fetch.
A fresh or empty database has no row, and the node refuses to start on this
sidecar-free compose until one boot on the sidecar compose (1.26.15's) has
sealed it. That refusal is expected; it is not a fault in the restore.
A restore that opens the same `root_wrap` row keeps the DID, so the services
that pin it stay valid. If the node comes back under a new DID, follow
[Dependent pins](tc-3554-kms-epoch-fetch.md#dependent-pins-who-else-trusts-this-did)
before the node serves account setup or renewals.

### TC-1302 captured pre-N0 rollback

> **History, no longer works. Do not use this in an emergency.** 1.20.6 does not
> start on a database that later releases have migrated, and the workflow
> refuses it once the running release names a lowest version. Use the
> [audited rollback](#audited-rollback-to-a-prior-n0-release) or deploy a newer
> release.

This is a compose rollback, not merely a node digest selection. The source
`ops/rollback/pre-n0-compose.yaml` is byte-identical to Amos's capture:
raw SHA256 **`df239749ca0a9c09893a855ae2a8abb94090b8556515ad002105c58ac91f4c91`**.
Its provenance was reconstructed from the frozen public template with only
the immutable node pin; the private saved file's contents were not read.
Its comment about opt-in `-duckdb` images is historical: current images do not
contain DuckDB and there is no `-duckdb` tag. The comment
is part of the pinned bytes, so it is left as captured (the same holds for
`pre-n0-stop-local-logs.yaml`).
The node/ingress images, app env, storage and ingress topology stay fixed.
Other paths, symlinks, source drift and edited variants fail before mutation.

**The pre-N0 composes still retain `ssh-gateway` on port 10022.** Both files predate the
TC-3838 removal and are hash-pinned, so their bytes stay unchanged. Rolling back to either
requires explicit operator sign-off and an immediate roll-forward once resolved.

**Privacy choice remains pending Sam's explicit card answer.** The default
is `unselected`, which refuses rollback. Amos records the approved choice in
repository variable `TC959_ROLLBACK_PRIVACY_MODE`; the chosen input must match.
Neither command below is authorization to choose that policy. Use exactly
the command matching Sam's answer; do not add an override/bypass flag.

If Sam explicitly selects **keep prior json-file logging**, retain the
captured 3×50 MB local logging policy:

```sh
gh workflow run docker.yml -R TinyCloudLabs/tinycloud-node --ref main \
  -f deploy_phala=true \
  -f authorize_quota_values=true \
  -f rollback_pre_n0=true \
  -f rollback_privacy_mode=keep-json-file \
  -f image_version=1.20.6 \
  -f deploy_image_digest=sha256:4bdae4fc232d886bb56bfbce4ec62ed4b8fb4e1369a01f6afb73d06dd68c188f \
  -f rollback_image_version=1.20.6 \
  -f rollback_image_revision=e18578ff9162986ddd813259c60f73866e3e60d1 \
  -f sql_identity_fence=false
```

If Sam explicitly selects **stop FUTURE local logs**, the reviewed derivative
sets only the node and ingress logging drivers to `none`:

```sh
gh workflow run docker.yml -R TinyCloudLabs/tinycloud-node --ref main \
  -f deploy_phala=true \
  -f authorize_quota_values=true \
  -f rollback_pre_n0=true \
  -f rollback_privacy_mode=stop-future-local-logs \
  -f image_version=1.20.6 \
  -f deploy_image_digest=sha256:4bdae4fc232d886bb56bfbce4ec62ed4b8fb4e1369a01f6afb73d06dd68c188f \
  -f rollback_image_version=1.20.6 \
  -f rollback_image_revision=e18578ff9162986ddd813259c60f73866e3e60d1 \
  -f sql_identity_fence=false
```

That derivative's raw SHA256 is
`315ceca54bf8bfefe2b395b4097fe38ed8ec847fa0688bc873220bd65efc99ec`.
Both the original capture and the selected derivative are fixed-path/hash
validated. **Stopping future logs does not delete existing files. There is
NO truncation/deletion path in this PR.** Any destructive action needs a
separate explicit authorization and reviewed procedure.

Never silently restore raw retention on forward/current-compose promotion:
the privacy input is rollback-only and mutually exclusive. Existing private
logs/private sysinfo flags remain; operator readback must preserve
logs/sysinfo/tcbinfo = false/false/true. Do not use retired branches or tags
for these digest commands. `allow_non_descendant` is not normally needed;
all recorded revisions must remain in main history. Binary rollback across
a database schema migration still needs a separate DB-safety decision.


## macOS signing and notarization

On a `vX.Y.Z` tag, `release.yml` signs the `aarch64-apple-darwin` and
`x86_64-apple-darwin` binaries with Developer ID, the hardened runtime and a
secure timestamp, and notarizes them, before the GitHub Release and the
Homebrew formula are written. Pull request runs build no release artifacts and
never see these secrets.

`build-local-artifacts` builds every target, including macOS, with no
`environment:`; `dist build` itself does not sign. For each macOS artifact the
`sign-macos-artifacts` job, on `macos-15` in the `macos-release` environment,
then replaces it with a signed one before `build-global-artifacts` runs.
`macos-release` holds the same secret names as tinychat's `desktop-release`
environment:

| Secret | Used for |
| --- | --- |
| `APPLE_CERTIFICATE` | base64 of the Developer ID Application certificate and key (`.p12`) |
| `APPLE_CERTIFICATE_PASSWORD` | the `.p12` export password |
| `APPLE_SIGNING_IDENTITY` | `Developer ID Application: <name> (<APPLE_TEAM_ID>)` |
| `APPLE_TEAM_ID` | the 10-character Team ID the signature must carry |
| `APPLE_API_KEY` | App Store Connect API key ID, for `notarytool` |
| `APPLE_API_ISSUER` | App Store Connect issuer ID (UUID), for `notarytool` |
| `APPLE_API_PRIVATE_KEY` | contents of the App Store Connect `AuthKey_<id>.p8` (`-----BEGIN PRIVATE KEY-----`) |

`scripts/ci/macos-signing.sh` does the work and never prints a secret value.
Each step gets only the secrets it uses, and none is written to `$GITHUB_ENV`.

1. `check`: with all seven secrets set it checks their shapes and the job goes
   on to sign. With none set, the release keeps the binaries as `dist build`
   wrote them. A partial or malformed set fails the job with the names
   involved.
2. `sign`: imports the certificate into a temporary keychain, signs every
   Mach-O binary in each `*-apple-darwin.tar.xz` with
   `codesign --force --options runtime --timestamp`, verifies it, re-packs the
   archive, and rewrites the archive's `.sha256` file and its `sha256` in the
   artifact's `dist-manifest.json`. `build-global-artifacts` reads those
   checksums for `sha256.sum`, the installers and the Homebrew formula, so
   they match the signed archives. The keychain is deleted when the step ends.
3. `notarize`: checks each binary in the signed archives with
   `codesign --verify --strict` and `codesign -dvvv` (Developer ID authority,
   `TeamIdentifier`, hardened runtime, `Timestamp=`), submits them with
   `xcrun notarytool submit --wait`, and requires the status `Accepted` and no
   issues in `xcrun notarytool log`. Notarization does not change the binaries.
   Gatekeeper reads the ticket of a standalone binary online; `stapler` applies
   to app bundles, disk images and installer packages.
4. The job uploads the signed artifact under the same name, and
   `build-global-artifacts` and `host` run only after every macOS artifact has
   been signed.

`scripts/ci/test-macos-signing.sh` (run by `rust.yml`) covers all three
subcommands, with stand-ins for `codesign`, `security`, `xcrun` and `ditto`.

The data-protection keychain items described in `docs/at-rest-escrow.md` need
the `keychain-access-groups` entitlement, which macOS accepts only when a
Developer ID provisioning profile for the node's App ID authorizes it, and
macOS reads that profile from an app bundle
(`Contents/embedded.provisionprofile`). The binaries in the release archives
are standalone, so they are signed without that entitlement and keep node keys
in `<datadir>/keys/`.

## Why the version bump is manual

release-plz decides the next version by comparing the local crate against the
**cargo registry**, not against git tags. `publish = false` only skips
`cargo publish`; it does not stop the comparison. The crates.io name
`tinycloud-node` is a reserved `0.0.1` placeholder, so on every push to `main`
where `HEAD` is ahead of the newest `v*` tag, release-plz logs:

```
INFO tinycloud-node: local version (1.9.0) > registry version (0.0.1). Only changelog will be updated.
INFO the repository is already up-to-date
release_pr_output: {"prs":[]}
```

It concludes a human already bumped the version, never computes a next version,
and exits 0. Thirty-five consecutive post-tag runs reported success while doing
nothing, which is why nobody noticed: 1.8.0, 1.9.0 and 1.10.0 were all
hand-chosen. The `release-pr` job now writes a job summary and a warning
annotation saying it did not bump anything, so the no-op is visible on the run.

### What would fix it

`git_only = true`
([docs](https://release-plz.dev/docs/config#the-git_only-field)) tells
release-plz to resolve the last release from git tags instead of the registry.
It is the supported fix and it resolves the tag correctly here
(`Latest release of package tinycloud-node: tag v1.10.0 (version 1.10.0)`), but
it cannot be enabled yet: git-only mode runs
`cargo package --allow-dirty --workspace` in a worktree at the release tag, and
this workspace is not packageable.

1. `dependencies/{siwe,siwe-recap,cacao}/Cargo.toml` set
   `license-file = "../LICENSE.md"`, which does not exist — the license is at
   the repo root. Three-line fix.
2. **Blocking:** `siwe-recap` depends on `ucan-capabilities-object` and
   `tinycloud-auth` depends on `ssi`, both unpublished TinyCloud git forks.
   `cargo package` rejects any git or path dependency without a version
   requirement, so `cargo package --workspace` cannot succeed until those forks
   are published to crates.io or vendored into the tree.

Once (2) is resolved, set `git_only = true` on the `tinycloud-node` package in
`release-plz.toml`, delete the manual steps above, and release-plz will open
real release PRs.

## Manual image builds

`docker.yml` accepts a `workflow_dispatch` `image_version` input. The
`version-guard` job validates it — along with the release tag and any tag ref —
against `tinycloud-node-server/Cargo.toml` at the checked-out ref, and fails the
workflow if they disagree. You cannot label an image with a version the source
tree does not claim. To ship a new version, land the version-bump PR first.
