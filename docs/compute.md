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
  fresh child process with an empty environment. On Linux it keeps only its
  standard streams open, enters empty user and network namespaces, sets
  `no_new_privs`, lowers its core and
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

A `tinycloud.compute/bind` grant with `allowCustomCode: false` accepts only
bindings that match one of the node's templates. Any other binding is refused
with `403 bind_caveat_violation`, even if the owner confirmed it.

## How long a binding runs

A binding runs until its root's signed end, while every grant above the root is
valid, renewals included. Otherwise a call is refused:

- `401 compute_binding_root_expired`: the root is outside its signed validity
  window.
- `401 compute_binding_root_revoked`: the root or a grant above it was revoked.
- `403 compute_binding_authority_revoked`: a grant above the root has ended or
  no longer covers what the root grants.

To run the function again, bind it again with a new root: under valid grants,
or signed by the space owner without citing a grant. Custom code always needs an
owner-signed root.

## Routing and quotas

- `routing.mode = "pinned-primary"` is the only mode: the binding names one
  primary node, which must be the node the binding is made on. The primary
  runs calls, and so does any other node that holds the space (an active
  `tinycloud.space/host` delegation to it); other nodes answer
  `421 compute_forward_required` with the primary.
- The node that runs a call counts it per space, per binding and per caller
  (DID hashed) for each UTC day. All three counters advance atomically in one transaction
  against the configured database (`compute_quota_daily`), or none does, so the
  daily limit is exact across concurrent connections. Counters reset at 00:00 UTC.
  The counters are this host's own: with replication, every daily limit
  counts each host's calls (see
  [Compute with replication](#compute-with-replication)).
- A call is counted only once a worker slot is free, so a `503 compute_busy`
  response leaves the daily counters unchanged.
- Compute runs on PostgreSQL and SQLite. On PostgreSQL the counter rows are
  read `FOR UPDATE` in the admitting transaction; SQLite serializes admissions
  behind its writer lock. On MySQL compute is no longer refused at startup, and
  the quota (also `FOR UPDATE`), signing-quota and binding statements have MySQL
  forms tested against MySQL 8.4. The node's schema migrations do not yet
  complete on MySQL (`m20230510_101010_init_tables` fails with error 1074), so
  a MySQL node cannot run compute end to end yet.
- Compute and `[replication] enabled = true` run together; see
  [Compute with replication](#compute-with-replication).

## Compute with replication

With `[replication] enabled = true`, each binding a host admits is written to
that host's log, and its replication peers pull it like other space data:

- `PUT /<space>/compute/bindings/<binding-id>` appends two host-log entries in
  the transaction that stores the binding. An `auth` entry carries the
  binding's `compute-binding-root/v1` root delegation. A `compute` entry
  carries the binding row: binding id, space alias, function CID, output
  schema hash, manifest, root CID and token, owner, confirmation, timestamps
  and artifact size.
- `PUT` accepts only a manifest whose `routing.primary` is this node. Any
  other primary answers `400 binding_primary_not_this_node` with the primary
  and this node's DID, and nothing is stored: make the binding on its primary.
- A peer checks a `compute` entry before storing it, with the rules the
  origin applied when the binding was made:
  - the manifest matches the entry (space, binding id, function CID, output
    schema hash) and its `routing.primary` is the host whose log the entry
    came from;
  - the root token hashes to the entry's root CID, is validly signed, is
    delegated to that host, carries the `compute-binding-root/v1` profile for
    this space, binding, function and schema, and cites no compute binding
    root as a proof;
  - the root is inside its `nbf`/`exp` window;
  - the root's issuer is the space owner, or holds on this host what the root
    grants (the same check `PUT` applies on the origin); a binding with
    custom-code confirmation needs an owner-signed root;
  - neither the root nor a delegation it derives from is revoked on this
    host.

  The owner stored with the binding is the root's issuer. An entry that
  fails a check is skipped and logged; later entries still apply.
- The root is stored in the peer's delegation graph with the same checks as
  any pulled delegation, where its root-profile fact keeps it refused as a
  parent or proof, as on the host that made it. If the peer refuses the
  root, the entry is skipped and no binding is stored. If the root's parents
  have not arrived yet, the page is retried on the next pull.
- A peer that lacks the artifact fetches its WebAssembly bytes from the host
  that logged the binding (`GET /replication/spaces/<space>/compute/artifacts/<cid>`,
  peer-authenticated like the other replication routes). The route reads the
  artifact's stored size first and answers `413` above the replication blob
  limit. The peer stores the bytes only if they hash to the function CID and
  their length matches the size in the entry. Bytes that do not match fail
  the pull of that page, which stops at the entry and is retried; nothing
  from the entry is stored. If the artifact is gone from that host, or the
  entry's size is above the replication blob limit, the entry is skipped.
- A peer applies its own per-space artifact limits
  (`compute.max_artifacts_per_space`, `compute.max_space_artifact_bytes`) to
  artifacts it fetches. An entry whose artifact does not fit is skipped, and later
  entries still apply. Neither its artifact nor its binding is stored; its
  root may already be in the peer's delegation graph. A peer that skips a
  newer version of a binding keeps running the version it has. An artifact
  the space already holds is not counted again. To make room, raise the
  limit. The skipped entry is not pulled again then: bind again on the origin to log a
  new version.
- For a purged space, or while the fence state is unavailable, neither the
  binding nor its artifact is stored and the page fails at that entry. The
  page is retried on the next pull; a purged space is not pulled again.
- The binding is stored under the same space alias, unless that alias is
  already taken on the peer, in which case it assigns a new one. A root CID
  already stored here for a different binding is left as it is and the entry
  is skipped.
- Each binding version carries the hybrid logical clock stamp of the write
  that made it (`compute_binding.stamp_l`, `stamp_c`, `stamp_h`). When two
  hosts write the same binding id, every host keeps the version with the
  greater stamp, ordered by time, then counter, then the write's hash, so
  equal times resolve the same way everywhere. A rebind on a host is stamped
  after the version it replaces, whichever host wrote that version. A
  binding stored before this column existed has no stamp and orders below
  any stamped version. Like KV entries, a `compute` entry stamped more than
  10 seconds ahead of the peer's clock is deferred until the peer's clock
  catches up. `updatedAt` is informational and does not decide the order.
- A binding runs on its `routing.primary` and on every other host that holds
  the space: one with an active `tinycloud.space/host` delegation to its DID
  for the binding's space and, when a node registry is configured
  (`[replication] registry_url` or `[spaces] registry_v2`), listed for the
  space in the owner's current registry record. The registry answer is
  cached per space for 60 seconds, so a change to the owner's record applies
  within that window; a revocation of the host delegation applies once the
  host has it, either posted to it or pulled from a peer. A holder runs the call under the binding's root,
  which is delegated to the primary, with the same checks the primary
  applies (validity window, revocation, the issuer still holding what the
  root grants, the manifest's admission), and signs the receipt with its own
  node key; the receipt's `nodeDid` names the host that ran the call. A host
  that neither is the primary nor holds the space answers
  `421 compute_forward_required` with the primary, as does a holder that
  cannot admit the manifest because a presentation it needs is not available
  there. Where a call runs is decided after the caller's invocation is
  verified and before the binding's root and the manifest's admission are
  checked. A binding whose root was delegated to a
  host other than its primary answers `403 compute_binding_root_other_host`.
  To move a binding, bind it on the new primary with a manifest naming that
  host; the newer version replaces the old one on every host, which then run
  it under the new root.

These parts stay on each host and are not replicated:

- Daily quota counters (`compute_quota_daily`). Each host keeps its own
  daily counters: it counts the calls it runs and applies the per-space,
  per-binding and per-caller daily limits to them. Moving a binding to
  another primary does not reset any host's count.
- Precompiled artifact caches. A peer stores the WebAssembly bytes without
  the origin's precompiled code and compiles its own when it runs the
  artifact.
- Node-held signing keys, credential bindings, signing nonces and signing
  quotas, the signing deletion ledger, and app aliases.
- Artifacts deployed without a binding, and bindings stored before
  replication was enabled. Bind again (the same manifest is accepted) to
  write the binding to the host log.
- Per-space artifact limits. Each host applies its own, to deploys and to
  artifacts it fetches from a peer.

Every replication peer must run a node version that knows the `compute`
host-log entry kind: an older peer stops pulling a space's log at the first
`compute` entry. A peer with compute disabled still stores pulled bindings,
so they are in place if compute is enabled there later.

## Host requirements

On Linux the worker creates one user namespace and one network namespace per
call and stacks a deny-all Landlock filesystem ruleset with a seccomp-bpf
syscall filter before launching worker threads. With
`network_isolation = "required"` the host and its container runtime must allow
user/network namespacing; otherwise each call returns a setup error that names the isolation step.
The worker's `IsolationReport` (`networkNamespace`, `noNewPrivs`, `rlimits`,
`filesystemIsolated`, `landlock`) shows what each call applied. `landlock` is
`true` when the kernel supports Landlock. The seccomp-bpf filter denies opening
files and sockets on every kernel.

Docker's default seccomp profile refuses the namespaces. Run the container with
[`deploy/seccomp/compute-worker.json`](../deploy/seccomp/compute-worker.json)
to use `"required"`. It is Docker's default profile from
[`moby/profiles/seccomp` v0.3.0](https://github.com/moby/profiles/blob/seccomp/v0.3.0/seccomp/default.json)
plus one rule, `unshare(CLONE_NEWUSER | CLONE_NEWNET)`, and it needs no added
capability. The rule is the last entry of `syscalls`; it can be added to
another version's default profile, such as the one your engine ships:

```sh
docker run --security-opt seccomp=deploy/seccomp/compute-worker.json …
```

Compose takes the same path under `security_opt`. The host kernel must also let
unprivileged processes create user namespaces.
`scripts/ci/test-compute-container-isolation.py <image>` checks an image under
both profiles. It runs the containers with `--security-opt apparmor=unconfined`;
on a host with `kernel.apparmor_restrict_unprivileged_userns=1`, set it to 0
first.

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
  `invokePath`. The manifest's `routing.primary` must be this node
  (`400 binding_primary_not_this_node` otherwise).
- `GET /<space>/compute/bindings` and
  `GET /<space>/compute/bindings/<binding-id>` (`tinycloud.compute/list`):
  return registered binding metadata for the space.
- `POST /<space_or_alias>/compute/bindings/<binding-id>/invoke`
  (`tinycloud.compute/execute`): validates caller authority and the stored
  root, enforces this host's daily quotas under `pinned-primary` routing
  (on the primary or a host that holds the space), runs the module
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
`{"columns":[...],"rows":[...],"rowCount":N}`). While the SQL identity fence
is on, `sql-query` returns the internal error code (`7`), as SQL requests to
`/invoke` answer `503`; `kv-get` is not affected.
