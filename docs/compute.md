# TinyCloud Asymmetric Compute: runtime, credential binding, and quotas

A space owner binds an immutable WebAssembly function (identified by its
CIDv1 Blake3 hash) to a narrow output schema. A caller invokes the binding and
receives only the schema-clamped answer. The node-side code lives in the
`tinycloud-compute` crate. This page covers its configuration and behaviour.

## Configuration

```toml
[compute]
enabled = true            # off by default; /info lists "compute-v1" when on
profile = "hosted"        # "hosted" (Free/Paid by plan) or "local"
signing_deletion_ledger_path = "/var/lib/tinycloud/ledger/signing-deletions.jsonl" # required when enabled = true
# execution_tier = "cranelift"     # default; "pulley" selects the interpreter
# network_isolation = "required"   # default for hosted; "best-effort" for local

[compute.local]           # read only when profile = "local"
# daily_calls = 10000     # unset = unlimited
# max_fuel = 1000000000
# fuel_metering = true    # false: the wall-clock ceiling alone stops calls
# max_duration_ms = 10000
# max_memory_bytes = 268435456
```

The node checks the section at startup (`--validate-config` included), so
inconsistent ceilings stop the boot with a configuration error.

## Tiers

| Ceiling | Free | Paid | Local sovereign (defaults) |
|---|---|---|---|
| Calls per space per UTC day | 1,000 | 100,000 | unlimited (owner-set) |
| Wall clock per call | 100 ms | 2 s | 10 s |
| Linear memory | 16 MiB | 64 MiB | 256 MiB |
| Fuel per call | 25M | 250M | 1B (metering can be turned off) |
| Input / output | 32 KiB / 32 KiB | 256 KiB / 256 KiB | 4 MiB / 4 MiB |
| Function size | 4 MiB | 8 MiB | 32 MiB |

A binding may ask for lower ceilings. Admission refuses any request above the
tier, including an output schema whose largest canonical answer exceeds the
tier's output ceiling.

## Execution

- **Engine**: Wasmtime with fuel metering, an epoch deadline, and a memory
  and table limiter. Cranelift ahead-of-time code is the default: it runs the
  Free fuel ceiling in about 4 ms, so fuel, not the clock, ends a call. The
  Pulley interpreter is an operator option.
- **Imports**: only a WASI preview 1 subset. Stdin carries the input, stdout
  the output (capped at the tier's output ceiling), the clock reads the
  invocation time, and there are no files, sockets or environment variables.
- **Worker process**: each call runs in `tinycloud-node compute-worker`, a
  fresh child process with an empty environment. On Linux it enters empty
  user and network namespaces, sets `no_new_privs`, lowers its core and
  file-descriptor rlimits, and applies both a deny-all Landlock filesystem
  ruleset and a thread-synchronized seccomp-bpf syscall filter before spawning
  runtime threads. The parent kills it when the call's wall clock plus
  500 ms passes. `network_isolation = "required"` refuses to run a call when
  the network namespace cannot be entered, while `"best-effort"` falls back
  only on network namespacing while retaining filesystem and syscall lockdown.
- **Output clamping**: the output must parse as JSON and match the bound
  schema. The node returns canonical JSON (sorted keys, no whitespace).
  Anything else is refused. Schemas are a closed subset: every string needs
  `maxLength` (or `enum`/`const`), every array `maxItems`, and every object
  `additionalProperties: false`.

## Custom code confirmation

A binding names its provenance: `template` (a function the node's template
registry pins, with its schema) or `custom`. Admission of custom code, an
unknown template, or a template whose function or schema differs from the pin
returns `CustomCodeNeedsConfirmation` with the function CID and the output
schema hash. The binding is admitted only with a `CustomCodeConfirmation`
from the space owner for exactly that CID and schema hash. The route requires
direct space-owner invocation and an owner-signed binding root for custom code
confirmations, checks that delegated `tinycloud.compute/bind` caveats are
satisfied, and refuses restricted spaces (`secrets`, `biometrics`). A confirmation for
any other function or schema is refused.

## Routing and quotas

- `routing.mode = "pinned-primary"` is the only mode: the binding names one
  primary node; other nodes forward the call there.
- The primary counts calls per space, per binding and per caller (DID hashed)
  for each UTC day. All three counters advance atomically in one transaction
  against the configured database (`compute_quota_daily`), or none does, so the
  daily limit is exact across concurrent connections. Counters reset at 00:00 UTC.
- A call is counted only once a worker slot is free, so a `503 compute_busy`
  response leaves the daily counters unchanged.
- Compute runs on PostgreSQL and SQLite. On PostgreSQL the counter rows are
  read `FOR UPDATE` in the admitting transaction; SQLite serializes admissions
  behind its writer lock. On MySQL compute is no longer refused at startup, and
  the quota (also `FOR UPDATE`), signing-quota and binding statements have MySQL
  forms tested against MySQL 8.4. The node's schema migrations do not yet
  complete on MySQL (`m20230510_101010_init_tables` fails with error 1074), so
  a MySQL node cannot run compute end to end yet.
- Compute runs in single-host mode. A node with `[replication] enabled = true`
  refuses to start with compute enabled, and binding roots are stored without a
  host-log entry, so they stay on the host that registered the binding.

## Host requirements

On Linux the worker creates one user namespace and one network namespace per
call and stacks a deny-all Landlock filesystem ruleset with a seccomp-bpf
syscall filter before launching worker threads. With
`network_isolation = "required"` the host and its container runtime must allow
user/network namespacing; otherwise each call returns a setup error that names the isolation step.
The worker's `IsolationReport` (`networkNamespace`, `noNewPrivs`, `rlimits`,
`filesystemIsolated`, `landlock`) shows what each call applied.

## Precompilation

Untrusted WebAssembly modules (up to 32 MiB) are compiled in a bounded worker
subprocess (`compute-worker --mode compile`) with concurrency semaphores,
memory and duration limits, and per-space artifact count and storage caps before
any artifact is stored. Cached precompiled artifacts carry Wasmtime version,
target triple, tier, and a node-keyed HMAC tag and are transparently recompiled
in the compile worker if any metadata or tag does not match.

## Credential binding and node signing keys

Asymmetric Compute supports privacy-preserving held credential presentation using
node-managed Ed25519 signing keys:

- **Signing key custody (`tinycloud.signing/*`)**: Keys are created per owner and
  key path under `urn:tinycloud:signing:<owner>:credentials/<path>`
  (`purpose = "sd-jwt-kb/v1"`), protected by authenticated encryption at rest,
  and isolated from `kv`/`vfs` raw credential reads and guest WASM. Deletion
  (`tinycloud.signing/key.delete`) and unblocking (`tinycloud.signing/key.unblock`)
  require direct owner-root authorization; erasure is recorded in a crash-safe
  deletion ledger (`signing_deletion_ledger_path`).
- **Presentation scope (`CredentialBindingPolicy` & signing caveats)**:
  `POST /signing/sign/kb-jwt` and credential bindings require explicit non-empty
  `allowedDisclosures`, `allowedAudiences`, `credentialProfile`,
  `credentialType`, bounded TTL (`<= 300s`), and persistent ancestor+binding
  invocation quotas, alongside `D2CredentialBinding` verification of issuer
  signatures (`typ = "vc+sd-jwt"`), `holderBinding`, `cnf.jwk`, and RFC 9901
  `kb+jwt` signing using the node clock. Witness origins are excluded from
  `kb+jwt` signing, while owner-root re-bind proofs use domain-separated
  Ed25519 signatures (`tinycloud.credentials/rebind-target-pop/v1` and
  `tinycloud.credentials/rebind-source-proof/v1`) with clamped expirations.
- **App-facing opaque spaces & credential bindings**: Bindings are registered
  with `PUT /compute/spaces/<space>/bindings/<binding_id>` (defaulting the
  owner credential store path to `credentials/<keyPath>`), executed in the
  isolated `compute-worker` process on `POST /compute/spaces/<space_alias>/bindings/<binding_id>/present`,
  clamped to the bound output schema, and attested in `xyz.tinycloud.compute/ExecutionReceipt/v1`
  receipts signed with a dedicated HKDF-derived receipt key advertised on `/info`
  using opaque per-app space aliases (`tcsa_<32 base32>`). See
  [`docs/feature-flags.json`](./feature-flags.json) for the `[compute].enabled`
  rollout registry entry.

## HTTP routes and receipts

When `[compute] enabled = true`, the node mounts both the general compute
routes (`tinycloud.compute/{deploy,bind,execute,list}`) and the signing /
credential-binding routes (`tinycloud.signing/*`):

- `PUT /<space>/compute/artifacts/<cid>` (`tinycloud.compute/deploy`): verifies
  the Blake3-256 CIDv1 digest, compiles the WebAssembly module in a bounded
  compile worker, and persists the artifact.
- `PUT /<space>/compute/bindings/<binding-id>` (`tinycloud.compute/bind`):
  admits a `BindingSpec` together with a non-transferable
  `compute-binding-root/v1` authority root and optional
  `CustomCodeConfirmation`, assigning an opaque `spaceAlias` (`ca_...`) and
  `invokePath`.
- `GET /<space>/compute/bindings` and
  `GET /<space>/compute/bindings/<binding-id>` (`tinycloud.compute/list`):
  return registered binding metadata for the space.
- `POST /<space_or_alias>/compute/bindings/<binding-id>/invoke`
  (`tinycloud.compute/execute`): validates caller authority and the stored
  root, enforces daily quotas under `pinned-primary` routing, runs the module
  with read-only KV and SQL host calls (`tinycloud_compute_v1::host_call` and
  `tinycloud_compute_v1::host_read_response`), clamps output to the binding's
  output schema, and returns a node-signed `ComputeReceipt/v1` carrying the
  opaque `spaceAlias`.
- `POST /signing/keys`, `GET /signing/keys/<owner>/credentials/<key_path>`,
  `POST /signing/key-actions/{block,unblock,delete,rebind-proof}`,
  `POST /signing/sign/kb-jwt`, `POST /compute/aliases`,
  `PUT /compute/spaces/<space>/bindings/<binding_id>`, and
  `POST /compute/spaces/<space_alias>/bindings/<binding_id>/present`: manage
  node-held credential keys and execute app-scoped credential bindings.

Read-only host calls accept JSON requests on `tinycloud_compute_v1::host_call`:
`{"op":"kv-get","key":"..."}` (returns `{"valueBase64":"...","sizeBytes":N}`)
and `{"op":"sql-query","database":"...","sql":"...","params":[...]}` (returns
`{"columns":[...],"rows":[...],"rowCount":N}`).
