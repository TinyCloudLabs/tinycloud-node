# Compute over Data: runtime and quotas

A space owner binds an immutable WebAssembly function (identified by its
CIDv1 Blake3 hash) to a narrow output schema. A caller invokes the binding and
receives only the schema-clamped answer. The node-side code lives in the
`tinycloud-compute` crate. This page covers its configuration and behaviour.

## Configuration

```toml
[compute]
enabled = true            # off by default; /info lists "compute-v1" when on
profile = "hosted"        # "hosted" (Free/Paid by plan) or "local"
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
  user and network namespaces, sets `no_new_privs`, and lowers its core and
  file-descriptor rlimits. The parent kills it when the call's wall clock plus
  500 ms passes. `network_isolation = "required"` refuses to run a call when
  the namespace cannot be entered.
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
from the space owner for exactly that CID and schema hash. The route that
calls admission authenticates the owner; admission checks that the
confirmation names the owner, the CID and the schema hash. A confirmation for
any other function or schema is refused.

## Routing and quotas

- `routing.mode = "pinned-primary"` is the only mode: the binding names one
  primary node; other nodes forward the call there.
- The primary counts calls per space, per binding and per caller (DID hashed)
  for each UTC day. All three counters advance together in one SQLite
  `BEGIN IMMEDIATE` transaction, or none does, so the daily limit is exact
  across concurrent connections. Counters reset at 00:00 UTC.

## Host requirements

On Linux the worker creates one user namespace and one network namespace per
call. With `network_isolation = "required"` the host and its container runtime
must allow this; otherwise each call returns a setup error that names the
isolation step. The worker's `IsolationReport` (`networkNamespace`,
`noNewPrivs`, `rlimits`) shows what each call applied.

## Credential binding

Bindings that read a credential presentation go through the
`CredentialBinding` trait. The default `NoCredentialBinding` refuses every
such binding at admission.
