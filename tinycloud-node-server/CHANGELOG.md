# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.26.71](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.70...v1.26.71) - 2027-01-04

### Fixed

- Retention: when a node has a delegation and its signed revocation, it keeps the revocation at least until the delegation ends. A revoked delegation with no end becomes eligible for cleanup one year after the revocation, or after the configured grace period if that is longer. Delegations to retired recipients keep the existing grace period, and other cleanup and erasure rules still apply. No migration.
- Host replication: a revocation received before its delegation waits for up to 365 days by default (`replication.pending_revocation_max_age_days`). A value you set yourself still applies. The limits on the number of waiting revocations are unchanged. No migration.

## [1.26.70](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.69...v1.26.70) - 2026-12-30

### Fixed

- *(sql)* On the first request, the node checks the local SQL file and tries to save it if there’s no saved copy. If the save is confirmed, the node serves the database from that copy.
- *(sql)* A damaged file stays in place and requests get `409 sql_local_copy_unreadable`. If a different copy was saved first, the node keeps both and requests get `503` until an operator resolves the conflict. See ["A local file without a saved copy"](https://github.com/TinyCloudLabs/tinycloud-node/blob/v1.26.70/docs/sql-local-durability.md#a-local-file-without-a-saved-copy)
- *(sql)* A new database gets a local file only after its first save. No migration and no new setting

## [1.26.69](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.68...v1.26.69) - 2026-12-29

### Changed

- *(db)* PostgreSQL and MySQL connections are replaced after 60 minutes instead of 30 (`database.max_lifetime_secs`, default now `3600`), so prepared statements are used more often. `1800` restores the earlier value
- No migration and no new setting

## [1.26.68](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.67...v1.26.68) - 2026-12-29

### Changed

- *(sqlite)* SQL and DuckDB artifacts on SQLite open large checkpoints and WAL files using bounded incremental reads. Storage formats, limits, and PostgreSQL are unchanged. No migration and no new setting

## [1.26.67](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.66...v1.26.67) - 2026-12-29

### Changed

- *(duckdb)* Container images are built without DuckDB, like the release archives. `tinycloud.duckdb/*` requests return `501`, and `/info` does not list `duckdb`. Files, SQL databases, sign-ins and delegations work as before
- *(duckdb)* Switching images does not delete durable DuckDB artifacts or DuckDB files on retained volumes. They are deleted with their space. With the PostgreSQL compose, rolling back to a DuckDB-enabled image reopens the durable artifact
- No migration and no new setting. DuckDB settings are still accepted

## [1.26.66](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.65...v1.26.66) - 2026-12-29

### Fixed

- *(sql)* A database's old connection is closed before a new one opens it. No migration, no new setting

## [1.26.65](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.64...v1.26.65) - 2026-12-27

### Changed

- *(auth)* Requests are checked for the role of the key that signs them. Apps that use the SDK need no change
- *(replication)* The hosts of a space are named by its owner or a session of the owner's. Nodes that sync with each other each need their own key
- *(hooks)* Hook tickets end when the node restarts, or earlier at their own expiry. The SDK asks for a new ticket when it reconnects. A client of your own that keeps a ticket must ask for a new one after a `401`
- *(session)* After `POST /session/retire`, a key can still stop a renewal it registered, revoke its policy roots and read their state. Renewing the status of a policy root returns `403 status-renewal-session-retired`
- No migration and no new setting

## [1.26.64](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.63...v1.26.64) - 2026-12-27

### Changed

- *(compute)* A binding can be created and run until its root's signed end, while every grant above the root is valid, renewals included. See ["How long a binding runs"](https://github.com/TinyCloudLabs/tinycloud-node/blob/v1.26.64/docs/compute.md#how-long-a-binding-runs)
- *(compute)* `allowCustomCode: false` on a `tinycloud.compute/bind` grant accepts only bindings that match one of the node's templates
- *(compute)* While the SQL identity fence is on, function SQL reads are refused, like SQL requests to `/invoke`
- *(signing)* A grant's `maxInvocations` counts all its uses, across renewals. An owner can have up to 60,000 signing quota rows, and each app has its own share of them
- *(replication)* Each host applies its own space limits and purge state to functions and bindings from peers
- None of these changes needs a migration or a new setting

## [1.26.63](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.62...v1.26.63) - 2026-12-27

### Fixed

- *(replication)* A stored KV value or deletion without a clock stamp is ordered against writes from other hosts by the time this host saved it
- *(kv)* `/invoke` reads and writes return `503` with `Retry-After` for block-storage failures that the node treats as temporary. Other block-storage failures return `500`
- Neither change needs a migration or a new setting

## [1.26.62](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.61...v1.26.62) - 2026-12-26

### Fixed

- *(replication)* The clock that orders writes moves on to the next millisecond when its counter reaches its limit. No migration and no new setting

## [1.26.61](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.60...v1.26.61) - 2026-12-25

### Added

- *(delegation)* A child delegation may leave `not_before` out when its parent has one, and is then usable from the latest `not_before` in its chain. `/info` lists the feature `delegation-inherited-start-v1`. No migration and no new setting ([#947](https://github.com/TinyCloudLabs/tinycloud-node/pull/947))

### Changed

- *(delegation)* `expiresAt` in `POST /delegation/query` is the current end of a grant, the same time as `effective_expiry` in `/delegation/status`. A grant without an `effective_expiry` lists its signed end as before ([#946](https://github.com/TinyCloudLabs/tinycloud-node/pull/946))

## [1.26.60](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.59...v1.26.60) - 2026-12-24

### Changed

- *(policy)* The authorization graph, delegation status and renewal read the state of a policy root from the root registry together with the `revocation` table. `/delegation/status` returns a null `effective_expiry` for a revoked root and for the grants under it. No migration and no new setting ([#953](https://github.com/TinyCloudLabs/tinycloud-node/pull/953))

## [1.26.59](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.58...v1.26.59) - 2026-12-24

### Changed

- *(replication)* A request from another node is a token that node signs for itself, without a parent, and valid for at most 5 minutes from its start. Nodes already sign their requests this way, for one minute, so running nodes need no change ([#949](https://github.com/TinyCloudLabs/tinycloud-node/pull/949))

## [1.26.58](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.57...v1.26.58) - 2026-12-24

### Changed

- *(performance)* Replay records and read audit events are written in adaptive batches: at once when no write is in flight, together when requests arrive in a burst. Webhook deliveries start right after the commit, with a 60 s sweep as a fallback, and the renewal scheduler reads its leases in pages ([#930](https://github.com/TinyCloudLabs/tinycloud-node/pull/930))
- *(cache)* `cache.auth_graph_enabled`, on by default, keeps immutable delegation graph entries in memory (64 MiB by default). Every request still checks revocation, renewal, session and space state in the primary database ([#930](https://github.com/TinyCloudLabs/tinycloud-node/pull/930))
- *(database)* `TINYCLOUD_DATABASE__READ_URL` and `database.read_max_connections` (default 2) are an optional read pool for background discovery and read-only admin statistics. Without a URL these reads use the primary pool, as before ([#930](https://github.com/TinyCloudLabs/tinycloud-node/pull/930))

## [1.26.57](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.56...v1.26.57) - 2026-12-24

### Fixed

- *(delegation)* `POST /delegation/query` lists a renewed grant with its current renewed end: `expiresAt` is the same time as `effective_expiry` in `/delegation/status`. Every other grant lists its signed end as before, and response keys, status and order are unchanged ([#944](https://github.com/TinyCloudLabs/tinycloud-node/pull/944))

## [1.26.56](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.55...v1.26.56) - 2026-12-23

### Changed

- *(retention)* On PostgreSQL, the expired-delegation prune sends at most 5 statements while it holds the exclusive purge lock, for any number of families and tables. Which delegations are deleted and the time limits are unchanged. A sweep ends after 3 families in a row whose deletion reached its time limit. `retention_sweep_summary` has a new integer field `delegation_set_aside`, which changes the Vector config in the production compose ([#942](https://github.com/TinyCloudLabs/tinycloud-node/pull/942))

## [1.26.55](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.54...v1.26.55) - 2026-12-23

### Fixed

- *(replication)* Updates how a peer's host delegation is looked up and limits the size of a log page

## [1.26.54](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.53...v1.26.54) - 2026-12-23

### Changed

- *(retention)* On PostgreSQL, one transaction of the expired-delegation prune holds the exclusive purge lock for a bounded time: 500 ms per statement, no new statement later than 500 ms after the lock is taken, and at most 5 families per transaction instead of 25. A group that reaches a limit is rolled back and retried in halves; a family that reaches it alone is set aside until the expired branch has been read to its end. Which delegations are eligible is unchanged ([#937](https://github.com/TinyCloudLabs/tinycloud-node/pull/937))
- *(retention)* On PostgreSQL, deleting old `event_order` rows no longer reads every `kv_write` row of the space. Migration `m20261225_000000_kv_write_epoch_seq_index` adds `idx_kv_write_epoch_seq` on `kv_write (epoch, epoch_seq)`: built online at boot on a table with rows, before the node serves; the node boots without it and tries again at the next boot (`docs/releasing.md`, section "Foreign key index on kv_write") ([#938](https://github.com/TinyCloudLabs/tinycloud-node/pull/938))
- *(database)* On PostgreSQL, migration `m20261224_000000_retention_and_renewal_indexes` adds four performance-only indexes, built online at boot on tables with rows, and `m20261224_010000_storage_hygiene_and_autovacuum` sets autovacuum options and LZ4 column compression. The weekly read-audit archive takes unverified weeks first, and the history prune looks up each space's newest event once per batch ([#925](https://github.com/TinyCloudLabs/tinycloud-node/pull/925))

## [1.26.53](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.52...v1.26.53) - 2026-12-23

### Changed

- *(database)* On PostgreSQL, KV writes and deletes, delegation saves and host log appends are sent as fewer, set-based statements inside the same commit transactions, and a pooled connection that is known to be clean and idle is returned without a ping. What is stored is unchanged ([#842](https://github.com/TinyCloudLabs/tinycloud-node/pull/842))
- *(retention)* On PostgreSQL, the expired-delegation prune reads expired delegations in `(expiry, id)` order and continues from its position in the next sweep, and the parent-edge prune checks `current_kv` for a whole window in one query. Which delegations are deleted is unchanged. Migration `m20261223_000000_retention_indexes` covers three performance-only indexes: created on an empty table, otherwise built by the operator (`docs/releasing.md`, section "Retention indexes"); the node boots without them ([#931](https://github.com/TinyCloudLabs/tinycloud-node/pull/931))

## [1.26.52](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.51...v1.26.52) - 2026-12-22

### Changed

- *(database)* SQL and DuckDB requests no longer run the inventory scan of artifacts from before the identity migration. One background task per process runs it at boot, without delaying readiness, and again when the last answer is 30 s old; requests use the last answer meanwhile. If scans keep failing, a clear answer is used for up to 15 minutes from the start of its scan. With no usable answer, SQL and DuckDB requests get `503` `unavailable_retryable` with `Retry-After: 1`; a request waits up to 2 s for the first scan. Each scan logs one `artifact_inventory_scan` line with its duration, row count and outcome ([#927](https://github.com/TinyCloudLabs/tinycloud-node/pull/927))

### Fixed

- *(retention)* The read-audit archive failure warning carries its `message` field, so the log shipper forwards it as `retention_archive_failed` with its `error_class` ([#923](https://github.com/TinyCloudLabs/tinycloud-node/pull/923))

## [1.26.51](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.50...v1.26.51) - 2026-12-22

### Changed

- *(retention)* The retention sweep checks its wall-time budget between discovery pages and before each step of the expired-delegation prune, and before each reference-probe chunk of the invocation parent-edge prune; the first page or window of a sweep always runs, so every sweep makes progress. The first sweep starts 150 s after startup (`RETENTION_START_DELAY`), away from the renewal scheduler. Each sweep logs one `retention_sweep_summary` line with its elapsed time and, per step, its duration, rows deleted and outcome; the log shipper forwards it. The production compose pins the updated log-shipper config ([#922](https://github.com/TinyCloudLabs/tinycloud-node/pull/922))
- *(ci)* When the 300 s ready wait of `phala deploy --wait` ends before the CVM reports ready, the production deploy keeps polling the node's `/healthz` and `/version` for up to 600 s and continues once the node answers healthy at the deployed version ([#921](https://github.com/TinyCloudLabs/tinycloud-node/pull/921))

## [1.26.50](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.49...v1.26.50) - 2026-12-22

### Fixed

- *(retention)* The retention sweep paces delegation pruning: 25 families per purge-lock transaction (was 250), a 50 ms pause between lock transactions, a 60 s soft budget per sweep and, on PostgreSQL, a 2 s lock timeout per lock transaction; a sweep that hits the budget or the lock timeout returns what it deleted and the next sweep continues. A tick missed while a sweep runs fires once when it ends instead of in a burst ([#918](https://github.com/TinyCloudLabs/tinycloud-node/pull/918))

### Changed

- *(storage)* The store-separation checks at startup and in `--validate-config` compare S3 buckets by name across endpoint forms, and also compare the read-audit archive bucket with the purge ledger and deletion ledger backup buckets while the archive is enabled ([#916](https://github.com/TinyCloudLabs/tinycloud-node/pull/916))

## [1.26.49](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.48...v1.26.49) - 2026-12-21

### Added

- *(compute)* Any host holding a space runs its compute calls: a non-primary node with an active `tinycloud.space/host` delegation for the space (and, with a node registry configured, listed in the owner's registry record) runs the call under the binding's root and signs the receipt with its own key; daily limits are counted per host. Host replication finds the other hosts of a space through the node registry. Production compose sets `TINYCLOUD_REPLICATION__REGISTRY_URL` and `TINYCLOUD_REPLICATION__LOG_RETENTION_DAYS: "0"`; the N0 template pin moves to `3d55fe69…` (raw `640e2e8c…`) ([#913](https://github.com/TinyCloudLabs/tinycloud-node/pull/913))

## [1.26.48](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.47...v1.26.48) - 2026-12-21

### Fixed

- *(retention)* The background retention pruners scan large PostgreSQL tables in bounded windows: the parent-edge prune walks `(parent, child)` pairs in keyset windows and keeps its cursor across ticks, and expired and revoked delegation discovery run as two separate indexed queries. No migration; rolling back is a binary rollback ([#911](https://github.com/TinyCloudLabs/tinycloud-node/pull/911))

## [1.26.47](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.46...v1.26.47) - 2026-12-20

### Added

- *(at-rest)* Chunked SQL artifact parts are sealed with TCE1 under `at_rest.mode = "encrypt"` or `"strict"`, with a paced background reseal job (`artifact-part-reseal`) and new `artifact_part.encoding` and `artifact_part_strict` (migration `m20261220_000000_artifact_part_encoding`, PostgreSQL). Off unless at-rest encryption is configured; production does not set it ([#903](https://github.com/TinyCloudLabs/tinycloud-node/pull/903))

- *(replication)* Revocations received before their delegation are kept (new `pending_revocation` table, migration `m20261220_030000_pending_revocation`, additive) and applied when the delegation is stored; kept rows expire after `replication.pending_revocation_max_age_days` (default 30), and `replication.keep_pending_revocations = false` drains them. Rollback: drain `pending_revocation` first (see `docs/releasing.md`) ([#910](https://github.com/TinyCloudLabs/tinycloud-node/pull/910))

### Changed

- *(config)* Feature flags no longer block each other at startup: escrow nodes with a locked keyring start with the SQL store or read-audit archive on and pause them until keys unlock (`tinycloud_paused_keys_locked`), chunked artifacts are ignored on SQLite and MySQL, compute and KV erasure `dry_run` are allowed on MySQL, and read-audit pruning combines with legacy archiving (migrations `m20261220_010000_read_audit_archived_invocation`, additive, and `m20261220_020000_compute_mysql_payload_columns`, MySQL only) ([#904](https://github.com/TinyCloudLabs/tinycloud-node/pull/904))

### Fixed

- *(artifacts)* A chunked write whose publish does not apply ends its transaction before cleanup, and cleanup retries briefly instead of leaving the part to its lease ([#903](https://github.com/TinyCloudLabs/tinycloud-node/pull/903))
- *(artifacts)* Chunked cleanup passes stop between statements at their deadline instead of being cut mid-statement, so a pass no longer leaves the owner's account row locked after the write has moved on ([#909](https://github.com/TinyCloudLabs/tinycloud-node/pull/909))
- *(ci)* The workspace unit test step may run 40 minutes instead of 25; it was timing out on busy runners after every test passed
- *(tests)* Deterministic host replication and retention prune tests ([#906](https://github.com/TinyCloudLabs/tinycloud-node/pull/906), [#907](https://github.com/TinyCloudLabs/tinycloud-node/pull/907))

### Rollback

- Fix-forward only below this release: #903 edits test assertions in shipped migration files, which the rollback guard refuses to cross. Production has no sealed parts, so no data step is needed.

## [1.26.46](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.45...v1.26.46) - 2026-12-20

### Added

- *(compute)* Compute and host replication run together: bindings replicate through the host log as `compute` entries checked on the replica against the origin's rules, artifacts are fetched from the origin through a peer-authenticated route, binding versions are ordered by HLC stamp (new nullable `compute_binding.stamp_l/stamp_c/stamp_h` columns), and only a binding's primary runs it (`421 compute_forward_required` elsewhere) ([#901](https://github.com/TinyCloudLabs/tinycloud-node/pull/901))

### Changed

- *(compose)* Enable host replication (`TINYCLOUD_REPLICATION__ENABLED`) next to compute in `docker-compose.dstack-postgres.yaml`; peers and registry stay unset. The N0 template hash is refreshed ([#901](https://github.com/TinyCloudLabs/tinycloud-node/pull/901))
- *(ci)* `clippy (workspace, duckdb)` also checks `tinycloud-node` with the `dstack` feature alone ([#901](https://github.com/TinyCloudLabs/tinycloud-node/pull/901))

## [1.26.45](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.44...v1.26.45) - 2026-12-20

### Added

- *(sql-store)* Fenced cutover coordinator, bounded copy-back job, pre-commit growth cap, admin kill switches, and `[sql_store]` runtime wiring (default disabled) ([#892](https://github.com/TinyCloudLabs/tinycloud-node/pull/892))
- *(sql-store)* Client-side streaming TCE1 encryption and authenticated decryption for `sql/v1/` snapshots and WAL objects with additive manifest columns (`encoding`, `plaintext_sha256`, `plaintext_bytes`) and `docs/feature-flags.json` registration ([#896](https://github.com/TinyCloudLabs/tinycloud-node/pull/896))
- *(db)* Weekly range-partitioned `read_audit_event` storage with indexed space column and streaming TCE1-encrypted S3 read-audit archiver with per-space and multi-space crypto-shredding, default-off retention switches ([#881](https://github.com/TinyCloudLabs/tinycloud-node/pull/881))
- *(compute)* Phase 2a HTTP compute routes (`/compute/artifacts`, `/compute/bindings`, `/invoke`), `tinycloud.compute/*` capabilities, Landlock ABI v1-v6 and seccomp-bpf worker isolation, authenticated precompiled artifact cache, per-space caps, and daily quota accounting ([#890](https://github.com/TinyCloudLabs/tinycloud-node/pull/890))
- *(compute)* Node-custodied signing keys (`tinycloud.signing/*`), host-verified SD-JWT credential binding, opaque space aliases (`tcsa_...`), signed compute receipts, and `GET /info` capability metadata ([#889](https://github.com/TinyCloudLabs/tinycloud-node/pull/889))

### Changed

- *(compute)* Enable hosted Asymmetric Compute (`tinycloud.compute/*` and `tinycloud.signing/*`) on `docker-compose.dstack-postgres.yaml`, update `docs/feature-flags.json`, and handle `EPERM` on Landlock ABI probing while keeping seccomp-bpf isolation active ([#898](https://github.com/TinyCloudLabs/tinycloud-node/pull/898))
- *(rollout)* Allow `dstack-0.5.15` and `dstack-0.6.6` alongside `dstack-0.5.12` for `at_rest.root_source = "env"`, enable Stage 1 partitioned read-audit routing and Part 2B bounded retention pruners in `docker-compose.dstack-postgres.yaml`, and add Part 2B concurrent PostgreSQL index docs ([#894](https://github.com/TinyCloudLabs/tinycloud-node/pull/894))
- *(compose)* Pin `dstack-ingress` to the `nginx:1.30.9-trixie` / OpenSSL 3.5 (`X25519MLKEM768`) image digest and refresh the N0 compose template hash ([#897](https://github.com/TinyCloudLabs/tinycloud-node/pull/897))

### Fixed

- *(dstack)* Destructure the `(StaticSecret, RecoveringConnection)` tuple in `unlock_cli_at_rest` and add a CI check for `cargo check -p tinycloud-node --features dstack --all-targets` ([#900](https://github.com/TinyCloudLabs/tinycloud-node/pull/900))

### Other

- *(deps)* Update pinned `wasmtime` dependency in `tinycloud-compute` from 51.0.1 to 51.0.2 ([#895](https://github.com/TinyCloudLabs/tinycloud-node/pull/895))

## [1.26.44](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.43...v1.26.44) - 2026-12-18

### Added

- *(replication)* Multi-host KV replication: hybrid-logical-clock stamps, a signed per-host log, and peer sync between nodes that host the same space, with bounded retries for delegations and revocations that arrive before their parents ([#859](https://github.com/TinyCloudLabs/tinycloud-node/pull/859))
- *(compute)* WebAssembly runtime, tier ceilings and pinned-primary quotas ([#879](https://github.com/TinyCloudLabs/tinycloud-node/pull/879))
- *(encryption)* Durable deletion-ledger backup and CLI verification ([#882](https://github.com/TinyCloudLabs/tinycloud-node/pull/882))
- *(db)* Lock-safe audit/primary-key migrations, bounded shrink pruners, and runbook (Part 2B) ([#869](https://github.com/TinyCloudLabs/tinycloud-node/pull/869))

### Changed

- *(ingress)* Ingress base upgraded to nginx 1.30 / OpenSSL 3.5 with X25519MLKEM768 ([#891](https://github.com/TinyCloudLabs/tinycloud-node/pull/891))
- *(build)* Move tinycloud-node to dstack 0.6.6 and retire host SSH ([#883](https://github.com/TinyCloudLabs/tinycloud-node/pull/883))

### Other

- *(ci,deps)* Merge-queue triggers (`#888`) and fips204 dev-dependency 0.5.1 (`#885`)

## [1.26.43](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.42...v1.26.43) - 2026-12-17

### Added

- *(sharing)* Team Spaces admit organization-membership credential holders (`tinycloud-node` server side for org shared spaces) ([#843](https://github.com/TinyCloudLabs/tinycloud-node/pull/843))
- *(encryption)* Turn on the production network ML-KEM-768 key backfill (`network_kem_backfill`) in compose ([#877](https://github.com/TinyCloudLabs/tinycloud-node/pull/877))
- *(encryption)* Add TC-887 disk encryption sealing, slot-isolated KeyProvider, and personal-node default encryption (TC-1445) ([#863](https://github.com/TinyCloudLabs/tinycloud-node/pull/863)), make biometrics named keys deletable ([#864](https://github.com/TinyCloudLabs/tinycloud-node/pull/864)), and register at-rest artifact write log-shipper event codes ([#873](https://github.com/TinyCloudLabs/tinycloud-node/pull/873))
- *(auth)* Implement `tinycloud.link` OpenKey approval, email-credential verification, and compact UCAN authentication ([#867](https://github.com/TinyCloudLabs/tinycloud-node/pull/867))
- *(threshold)* Add threshold ML-DSA-65 quorum signatures and RSS key escrow with X-Wing HPKE library ([#872](https://github.com/TinyCloudLabs/tinycloud-node/pull/872))
- *(sql-store)* Add TC-1491 P4.2c/P4.3 artifact freeze, lease fencing, backlog bounds, store hydration, and recovery ([#861](https://github.com/TinyCloudLabs/tinycloud-node/pull/861), [#875](https://github.com/TinyCloudLabs/tinycloud-node/pull/875))
- *(quota)* Optional node-wide limit on new space creation (default off) ([#806](https://github.com/TinyCloudLabs/tinycloud-node/pull/806))

### Fixed & Performance

- *(quota)* Verify billing account pool and per-space headroom in quota reconciliation ([#874](https://github.com/TinyCloudLabs/tinycloud-node/pull/874))
- *(share)* Batch shared-folder child classification ([#876](https://github.com/TinyCloudLabs/tinycloud-node/pull/876)), seek past subtrees when paging large shared folders ([#884](https://github.com/TinyCloudLabs/tinycloud-node/pull/884)), and preserve tombstone coverage for descendants after purge ([#814](https://github.com/TinyCloudLabs/tinycloud-node/pull/814))
- *(db)* Disable `vacuum_truncate` on `invocation_replay` ([#809](https://github.com/TinyCloudLabs/tinycloud-node/pull/809))

### Other

- *(ci,docs)* Resolve rewritten running revisions (`#866`), point key-wrap v3 fixture fingerprints at rewritten commit (`#870`), allowlist `Cargo.lock` dependency names (`#871`), reclaim DuckDB runner disk (`#880`), Developer ID macOS signing & notarization (`#878`), and note curl 128 KiB header limit (`#754`)

## [1.26.42](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.41...v1.26.42) - 2026-12-11

### Added

- *(encryption)* Hybrid X25519 + ML-KEM-768 key wrap (v3) for network root keys and named keys. The node publishes each key's ML-KEM-768 public key with a node-signed attestation, answers decrypt requests that carry a hybrid receiver key with a v3 wrap, and prefers X25519MLKEM768 for outbound TLS. `network_kem_v3` is on by default; the new `network_kem_backfill` switch (off by default) adds the ML-KEM-768 half to existing networks ([#846](https://github.com/TinyCloudLabs/tinycloud-node/pull/846))
- *(sql)* Local working-copy hardening: a SQL commit with an unknown outcome keeps the local working copy and answers `outcome_unknown`, and that database refuses reads, writes and exports until the copy is recovered ([#856](https://github.com/TinyCloudLabs/tinycloud-node/pull/856))
- *(node)* On macOS a local node keeps its space content in `<datadir>/Storage.noindex` ([#850](https://github.com/TinyCloudLabs/tinycloud-node/pull/850))

### Changed

- *(deploy)* The production compose enables chunked SQL artifacts (320 MiB per artifact, 4 GiB per account) ([#855](https://github.com/TinyCloudLabs/tinycloud-node/pull/855)) and mounts a persistent `sql-data` volume at `/data/sql` ([#857](https://github.com/TinyCloudLabs/tinycloud-node/pull/857))

### Other

- *(test)* Container-recreate drill for the SQL store ([#757](https://github.com/TinyCloudLabs/tinycloud-node/pull/757))
- *(ci)* Gitleaks allowlist for the key attestation fixtures ([#853](https://github.com/TinyCloudLabs/tinycloud-node/pull/853))

## [1.26.41](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.40...v1.26.41) - 2026-12-10

### Changed

- *(core, node)* Fewer SQL statements per `/invoke` and SQLite read-only `/invoke` no longer waits for the writer lock: folds the replay lookup into the authorization-graph round trip, uses a drop-guarded `BEGIN IMMEDIATE` for write transactions, and records/spends replay rows on `413` responses ([#847](https://github.com/TinyCloudLabs/tinycloud-node/pull/847))
- *(sdk-wasm, sdk-rs)* Trims `tinycloud-sdk-wasm` by removing the `vault_*` bindings and their crypto crates (moved to JS in `js-sdk#1320`), replacing `chrono` with standard/`js_sys` timestamps, enabling wasm32-only `ssi` `ed25519` features, dropping unused `tinycloud-sdk-rs` dependencies, and refreshing `test/load/signer/Cargo.lock` ([#845](https://github.com/TinyCloudLabs/tinycloud-node/pull/845))

### Fixed

- *(test)* Made the statement-timeout modes test deterministic ([#848](https://github.com/TinyCloudLabs/tinycloud-node/pull/848))

## [1.26.40](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.39...v1.26.40) - 2026-12-10

### Changed

- *(core)* Fewer PostgreSQL round trips per write `/invoke` (second step), with no change in what is accepted or stored: a KV put's commit transaction writes the invocation's actor, invocation, ability, parent and leading `kv_write` rows in one statement (still after the shared purge guard; the `current_kv` upsert stays its own statement), the purge fence's live check ensures and share-locks its rows in one statement (two the first time a space or owner is seen, which preserves the per-row path's refusal of a fence committed meanwhile; if the rows stay invisible it refuses rather than proceeding), and a purge-fenced SQL WAL-delta save is one statement instead of a transaction of eight round trips, with the fence check, the base revision and checkpoint check, and the WAL mark together. Measured on PostgreSQL 14: a KV put 33 → 29 round trips, two blobs 38 → 33 ([#840](https://github.com/TinyCloudLabs/tinycloud-node/pull/840))
- *(core, node)* Fewer SQL queries and less authorization decoding per `/invoke`, with all chain-guard, space-purge, replay and policy-verification behaviour kept: a delegated read's parent checks batch the `policy_v3` root lookups and answer a single-parent root, session and delegation probe in one query, ordinary non-policy delegations skip the full CBOR/UCAN decode and content hash, the authorization snapshot omits its unused renewal branches when no renewal identity is asked for and folds the space-existence check into its load, and the SQLite KV orphan paths each use a single statement. A delegated read's budget goes from 11 to 10 queries ([#837](https://github.com/TinyCloudLabs/tinycloud-node/pull/837))

## [1.26.39](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.38...v1.26.39) - 2026-12-09

### Changed

- *(core)* Fewer PostgreSQL round trips per write `/invoke`, with no change in what is accepted or stored: a KV put loads its proofs' ancestor closure once for its pre-checks instead of three times (the commit transaction still loads its own under the sequence lock and chain guards), skips the current-row read when the put has no precondition for the key, builds its live-bus hook events from the invocation instead of re-reading the committed rows, and the prepare transaction reuses the route's purge-fence probe. A SQL write's WAL-delta save checks its base revision and checkpoint hash in the compare-and-swap UPDATE instead of reading them first. Measured on PostgreSQL 14: a KV put 43 → 33 round trips, a SQL write 24 → 22 ([#838](https://github.com/TinyCloudLabs/tinycloud-node/pull/838))

### Fixed

- *(core)* `POST /delegate` calls to one `did:key` delegatee no longer hold a database connection while they wait their turn: the node queues them in memory, after its chain and space guards and before taking a connection for the transaction, so a burst of delegations to one key cannot fill the pool ([#836](https://github.com/TinyCloudLabs/tinycloud-node/pull/836))
- *(node)* The storage-headroom report (`statvfs` per store, every 5 minutes) runs on the blocking pool instead of an async worker, so a slow data disk cannot stall request handling ([#834](https://github.com/TinyCloudLabs/tinycloud-node/pull/834))

### CI

- The logship boundary job has a 50-minute timeout instead of 35 minutes ([#833](https://github.com/TinyCloudLabs/tinycloud-node/pull/833))

## [1.26.38](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.37...v1.26.38) - 2026-12-08

### Fixed

- *(db)* Capability-database statements have a 20 s client-side limit (`0` disables) and the reserved read-audit statements a 4 s limit; a statement that exceeds it drops its connection instead of hanging, and the PostgreSQL driver bounds direct SeaORM transaction statements and `COMMIT` individually (no whole-transaction timer; a timed-out `COMMIT` has an unknown outcome and is never replayed; SQLite/MySQL direct transaction statements are not covered). PostgreSQL read audits use four reserved connections and four drain workers by default, so a stuck audit batch no longer holds up another; a timed-out audit batch never confirms its read (fail closed). Invalid timeout relationships refuse startup. The key-deletion `lock_timeout` is 15 s so PostgreSQL's own lock error fires before the 20 s client limit. New log event `db_client_statement_timeout`. The regenerated Vector config in the N0 compose moves the deploy gate's reviewed N0 template pin (log-shipper config only; no env, service, image, volume or healthcheck change). A `rollback_release` to v1.26.37 runs the new compose with the old image. Uses up to 24 database connections per container (20 main plus 4 audit; 48 during a rollout against 44 before) (TC-4519) ([#829](https://github.com/TinyCloudLabs/tinycloud-node/pull/829))

### Security

- *(deps)* Bump `serde_json` to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650); `Cargo.lock` only ([#831](https://github.com/TinyCloudLabs/tinycloud-node/pull/831))

## [1.26.37](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.36...v1.26.37) - 2026-12-06

### Added

- *(sql)* The SQL change from 1.26.35 ([#815](https://github.com/TinyCloudLabs/tinycloud-node/pull/815), withdrawn in 1.26.36) is back: >64 MiB chunked SQL writes, the export guard and pipelined chunk uploads (TC-2930, TC-2917) ([#825](https://github.com/TinyCloudLabs/tinycloud-node/pull/825)). It now also caps in-flight SQL exports per space (default 2, `[global.storage.sql].max_in_flight_exports_per_space`, 1 to 64): a further concurrent export of the same space answers 429 `sql_export_busy` with `Retry-After: 1`, and an export no longer holds the node-wide large-transfer slot while it streams.
- *(kv)* KV deletes record when they were accepted, and an erasure mode (default `off`) can count what would be erased (TC-2471) ([#813](https://github.com/TinyCloudLabs/tinycloud-node/pull/813)). No content is erased by this change. It adds the migration `m20261206_000000_kv_erasure_counts`.

### Changed

- *(ci)* A tested rollback across additive-only migrations is allowed by the deploy workflow's rollback guard (TC-4579) ([#821](https://github.com/TinyCloudLabs/tinycloud-node/pull/821))

## [1.26.36](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.35...v1.26.36) - 2026-12-06

### Fixed

- Normalize UCAN delegation identity handling (TC-4366) ([#762](https://github.com/TinyCloudLabs/tinycloud-node/pull/762))

### Reverted

- The SQL export change from 1.26.35 ([#815](https://github.com/TinyCloudLabs/tinycloud-node/pull/815)) is withdrawn for rework ([#822](https://github.com/TinyCloudLabs/tinycloud-node/pull/822))

## [1.26.35](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.34...v1.26.35) - 2026-12-06

### Added

- *(sql)* unblock >64 MiB chunked SQL writes, export guard, and pipelined chunk uploads (TC-2930, TC-2917) ([#815](https://github.com/TinyCloudLabs/tinycloud-node/pull/815)) (withdrawn in 1.26.36; relanded in 1.26.37)

## [1.26.34](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.26.33...v1.26.34) - 2026-12-06

### Added

- *(encryption)* network ML-KEM-768 half and hybrid key wrap v3 unwrap, flag-off ([#796](https://github.com/TinyCloudLabs/tinycloud-node/pull/796))

### Fixed

- *(cli)* rename binary from `tinycloud` to `tinycloud-node` ([#812](https://github.com/TinyCloudLabs/tinycloud-node/pull/812))

## [1.26.33](https://github.com/TinyCloudLabs/tinycloud-node/compare/v0.0.1...v1.26.33) - 2026-12-06

- Preserve database failures during delegation and authorization lookups,
  including hook routes, as server errors. Transient failures before any
  data-plane write use `503 unavailable_retryable` instead of an authorization
  refusal (TC-2514).

- Recheck hook ticket delegation revocation when event streams open and use
  literal segment-prefix matching for hook subscriptions.

## [1.14.0](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.13.0...v1.14.0) - 2026-08-05

### Added

- Add the Policy/v3 owner-root registration, attested-enforcer binding,
  credential challenge, and ordinary delegation mint path
  ([#208](https://github.com/TinyCloudLabs/tinycloud-node/pull/208),
  [#209](https://github.com/TinyCloudLabs/tinycloud-node/pull/209)).
- Admit holder-bound OpenCredentials evidence into Policy/v3 delegation
  minting for the Share receiver flow
  ([#210](https://github.com/TinyCloudLabs/tinycloud-node/pull/210)).
- Add a synthetic end-to-end write probe for production health
  ([#195](https://github.com/TinyCloudLabs/tinycloud-node/pull/195)).

### Fixed

- Accept non-TinyCloud resource URIs in verifier capability extraction and
  expose the authority-matching verifier helpers
  ([#192](https://github.com/TinyCloudLabs/tinycloud-node/pull/192),
  [#213](https://github.com/TinyCloudLabs/tinycloud-node/pull/213)).
- Accept Blake3 delegation CIDs in the share-email claim path
  ([#198](https://github.com/TinyCloudLabs/tinycloud-node/pull/198)).
- Preserve Share delivery authorization across browser CORS preflight
  ([#190](https://github.com/TinyCloudLabs/tinycloud-node/pull/190)).

## [1.10.0](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.9.0...v1.10.0) - 2026-07-28

### Added

- Add owner-rooted sharing v2 registration
  ([#168](https://github.com/TinyCloudLabs/tinycloud-node/pull/168))
- Support sharing experience flows end to end
  ([#159](https://github.com/TinyCloudLabs/tinycloud-node/pull/159))

### Changed

- *(perf)* Add missing request-path secondary indexes
  ([#160](https://github.com/TinyCloudLabs/tinycloud-node/pull/160))
- *(perf)* Enable release build optimizations and replace the musl allocator
  ([#161](https://github.com/TinyCloudLabs/tinycloud-node/pull/161))
- *(perf)* Fix shipped runtime defaults (log level, SQLite pragmas, blocking pool)
  ([#162](https://github.com/TinyCloudLabs/tinycloud-node/pull/162))
- *(perf)* Bound Prometheus route-label cardinality
  ([#163](https://github.com/TinyCloudLabs/tinycloud-node/pull/163))
- *(perf)* Stream object responses in useful chunks
  ([#164](https://github.com/TinyCloudLabs/tinycloud-node/pull/164))
- *(perf)* Enlarge the upload copy buffer and fix partial-write hashing
  ([#165](https://github.com/TinyCloudLabs/tinycloud-node/pull/165))
- *(perf)* Allowlist stored object metadata headers
  ([#166](https://github.com/TinyCloudLabs/tinycloud-node/pull/166))

### Fixed

- Add revision CAS to full-checkpoint artifact save
  ([#169](https://github.com/TinyCloudLabs/tinycloud-node/pull/169))
- Use an ungrouped per-space `MAX(seq)` lookup in transact
  ([#170](https://github.com/TinyCloudLabs/tinycloud-node/pull/170))
- TTL prune for terminal `hook_delivery` rows and expired signed tickets
  ([#172](https://github.com/TinyCloudLabs/tinycloud-node/pull/172))

### Other

- *(ci)* Pin the phala CLI to 1.1.19 to unbreak the Phala deploy
  ([#171](https://github.com/TinyCloudLabs/tinycloud-node/pull/171))

## [1.9.0](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.8.0...v1.9.0) - 2026-07-25

### Added

- Add a reproducible production invoke performance baseline and stage-level
  instrumentation ([#147](https://github.com/TinyCloudLabs/tinycloud-node/pull/147))
- Execute KV batch reads in one authenticated invocation
  ([#151](https://github.com/TinyCloudLabs/tinycloud-node/pull/151))
- Add range-capable signed blob reads
  ([#155](https://github.com/TinyCloudLabs/tinycloud-node/pull/155))
- Add a benchmark-enabled node container image
  ([#154](https://github.com/TinyCloudLabs/tinycloud-node/pull/154))

### Changed

- Snapshot the authorization graph once per invocation
  ([#148](https://github.com/TinyCloudLabs/tinycloud-node/pull/148))
- Persist replay protection across restarts
  ([#150](https://github.com/TinyCloudLabs/tinycloud-node/pull/150))
- Materialize current KV state for direct reads
  ([#149](https://github.com/TinyCloudLabs/tinycloud-node/pull/149))
- Group-commit authenticated read audits
  ([#152](https://github.com/TinyCloudLabs/tinycloud-node/pull/152))
- Persist incremental SQL and DuckDB WAL artifacts
  ([#153](https://github.com/TinyCloudLabs/tinycloud-node/pull/153))

## [1.6.1](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.6.0...v1.6.1) - 2026-07-18

### Fixed

- *(sql)* allow schema-authorized `DROP TABLE` operations ([#134](https://github.com/TinyCloudLabs/tinycloud-node/pull/134))
- *(sql)* scope DDL authorization to the exact operation and database, rejecting unauthorized cascading writes ([#136](https://github.com/TinyCloudLabs/tinycloud-node/pull/136))

## [1.6.0](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.5.0...v1.6.0) - 2026-07-18

### Added

- *(kv)* add bounded conditional CRUD primitives ([#128](https://github.com/TinyCloudLabs/tinycloud-node/pull/128))
- *(sql)* enforce bounded single-statement queries ([#127](https://github.com/TinyCloudLabs/tinycloud-node/pull/127))

## [1.4.10](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.9...v1.4.10) - 2026-07-16

### Added

- add signed account-scoped delegation history queries with lifecycle filtering and pagination

### Other

- update Cargo.toml dependencies

## [1.4.9](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.8...v1.4.9) - 2026-07-16

### Fixed

- quota: never block writes on the quota service — stale-while-revalidate cache, bounded ≤3s first-sight fetch, fail-open to last-known/env default, failure backoff (#104, #105)
- clear clippy 1.97 lints in vendored siwe, tinycloud-auth, tinycloud-core (#118)

## [1.4.8](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.7...v1.4.8) - 2026-07-15

### Other

- update Cargo.toml dependencies

## [1.4.7](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.6...v1.4.7) - 2026-07-14

### Fixed

- prevent PostgreSQL epoch serialization conflicts during concurrent authenticated operations ([#110](https://github.com/TinyCloudLabs/tinycloud-node/pull/110))
- report retryable serialization failures and deadlocks as service-unavailable errors instead of authorization failures ([#110](https://github.com/TinyCloudLabs/tinycloud-node/pull/110))

## [1.4.6](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.5...v1.4.6) - 2026-07-13

### Other

- update Cargo.toml dependencies

## [1.4.5](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.4...v1.4.5) - 2026-07-08

### Other

- update Cargo.toml dependencies

## [1.4.4](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.3...v1.4.4) - 2026-07-04

### Other

- update Cargo.toml dependencies

## [1.4.2](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.1...v1.4.2) - 2026-06-08

### Fixed

- canonicalize PKH DID addresses ([#71](https://github.com/TinyCloudLabs/tinycloud-node/pull/71))
- vendor OpenSSL for aarch64 release builds ([#72](https://github.com/TinyCloudLabs/tinycloud-node/pull/72))

### Other

- align owner DID terminology ([#69](https://github.com/TinyCloudLabs/tinycloud-node/pull/69))
- hard migrate encryption owner did column ([#70](https://github.com/TinyCloudLabs/tinycloud-node/pull/70))

## [1.4.1](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.4.0...v1.4.1) - 2026-06-05

### Other

- update Cargo.toml dependencies

## [1.4.0](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.3.5...v1.4.0) - 2026-06-05

### Added

- Add the TinyCloud encryption network module and one-of-one decrypt flow.

## [1.3.5](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.3.4...v1.3.5) - 2026-06-05

### Added

- Add the TinyCloud encryption network module and one-of-one decrypt flow.

## [1.3.4](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.3.3...v1.3.4) - 2026-05-18

### Other

- update Cargo.toml dependencies

## [1.3.3](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.3.2...v1.3.3) - 2026-04-28

### Other

- update Cargo.toml dependencies

## [1.3.2](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.3.1...v1.3.2) - 2026-04-27

### Other

- update Cargo.toml dependencies

## [1.3.1](https://github.com/TinyCloudLabs/tinycloud-node/compare/v1.3.0...v1.3.1) - 2026-04-27

### Other

- update Cargo.toml dependencies

## [1.3.0](https://github.com/TinyCloudLabs/tinycloud-node/releases/tag/v1.3.0) - 2026-04-27

### Added

- add write hooks server support through phase 4 ([#44](https://github.com/TinyCloudLabs/tinycloud-node/pull/44))
- add per-space storage quotas with admin API ([#32](https://github.com/TinyCloudLabs/tinycloud-node/pull/32))

### Fixed

- update dstack GetKey response to match new API format ([#35](https://github.com/TinyCloudLabs/tinycloud-node/pull/35))

### Other

- replace changesets with release-plz + cargo-dist ([#49](https://github.com/TinyCloudLabs/tinycloud-node/pull/49))
- version packages ([#46](https://github.com/TinyCloudLabs/tinycloud-node/pull/46))
- version packages ([#41](https://github.com/TinyCloudLabs/tinycloud-node/pull/41))
- version packages ([#30](https://github.com/TinyCloudLabs/tinycloud-node/pull/30))
- rename crates and reorganize workspace ([#31](https://github.com/TinyCloudLabs/tinycloud-node/pull/31))
