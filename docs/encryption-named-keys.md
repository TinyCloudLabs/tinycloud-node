# Named encryption keys

Named keys are served only while `[global.encryption_network] named_keys_v1` is
on (default off). With it off the key routes are not mounted and key resources
are refused.

A key is named by `urn:tinycloud:encryption:<owner>:<network>/<path>`. A prefix
grant is the same URN with one trailing `/`.

## Key-wrap formats

Root and named keys accept both `x25519-aes256gcm/v1` wraps and TCW2
`x25519-hkdf-aes256gcm/v2` wraps. Network and key descriptors keep the v1
algorithm identifier because their key material supports either format.
Request `alg` identifies the incoming wrap; response `alg` identifies the
returned receiver wrap independently.

`[global.encryption_network] key_wrap_v2 = false` keeps response writes on v1.
Set it to `true` (or `TINYCLOUD_ENCRYPTION_NETWORK__KEY_WRAP_V2=true`) only when
receiving clients support v2. Independently, `key_wrap_require_v2 = true` (or
`TINYCLOUD_ENCRYPTION_NETWORK__KEY_WRAP_REQUIRE_V2=true`) rejects v1 incoming
network-key wraps for root and named-key decrypt. This reader policy defaults
to `false` and does not require v2 receiver responses: v2 requests may still
receive signed v1 responses while `key_wrap_v2` remains off.
TCW2 uses X25519, HKDF-SHA256 and AES-256-GCM with a canonical authenticated
header binding the recipient, purpose, network, exact key path, key version
and string metadata. Receiver wraps use empty metadata. Key version is checked
against the network or named-key row before opening.
V1 writers reroll ephemeral public keys whose prefix is `TCW2`, keeping format
detection unambiguous. Header strings must be valid Unicode; malformed escaped
surrogates are rejected by JSON parsing. Stored network secrets and named-key
seeds require versioned encrypted seals, never plaintext.

### Hybrid key wrap (v3)

TCW3 `x25519-mlkem768-hkdf-aes256gcm/v3` adds ML-KEM-768 (FIPS 203) to the
X25519 agreement, so a wrap stays sealed if either one holds. Its header is
the v2 header plus `kem`, `recipientKemKeyId` (SHA-256 of the recipient's
ML-KEM key) and `kemCiphertext`; the AES-256-GCM key is HKDF-SHA256 over the
ML-KEM secret followed by the X25519 secret, with both ciphertexts and both
recipient keys in the info. The format is shared with the JavaScript SDK and
checked against its vectors.

A network created while `[global.encryption_network] network_kem_v3` is on
(the default; env `TINYCLOUD_ENCRYPTION_NETWORK__NETWORK_KEM_V3`) gets an
ML-KEM half: a fresh random 64-byte seed, sealed like the X25519 secret and
never derived from it. Its encapsulation key is advertised as `publicKemKey`
on the network descriptor, with `publicKemKeyHash` (hex SHA-256) and a
`keyAttestation`; a network without a half omits all three. The creation
transcript of a network with a half is the canonical hash of
`{type: "tinycloud.encryption.network-key-transcript/v1",
publicEncryptionKeyHash, publicKemKeyHash}`.

`keyAttestation` is a `tinycloud.encryption.network-key-attestation/v1`
object: `networkId`, `keyPath` (named keys only), `keyVersion`, `alg` (the v3
identifier), `publicEncryptionKeyHash`, `publicKemKeyHash`, `nodeId` and
`nodeSignature`, an Ed25519 signature by `nodeId` over the canonical JSON of
the other fields. Clients check it against a network member before sealing a
v3 wrap. On every load the node re-derives the ML-KEM key from the sealed seed
and refuses a network whose stored key does not match.

Each named key of a network with a half has its own ML-KEM-768 key, derived
per key path (and per-key seed for deletable keys) from the network seed with
HKDF-SHA256 (salt `tinycloud.encryption.named-kem-key/v1`, info
`deterministic\n<urn>` or `seeded\n<urn>`; deterministic keys stay at version 1,
while a deletable key first extracts with its own seed and rotates by issuing a
fresh seed, so deleting that seed removes both halves). Key descriptors and `GET`
key public views carry `publicKemKey`, `publicKemKeyHash` and a `keyAttestation`
with `keyPath`.

Root and named keys of a network with a half open v1, v2 and v3 wraps. A v3
request to a network without a half is refused as an algorithm mismatch.
`key_wrap_require_v2` accepts v3 as well as v2.

A decrypt request may carry `receiverKemPublicKey` (base64 ML-KEM-768
encapsulation key, covered by the body hash). The response is then a v3 wrap to
both receiver keys, with `alg` set to the v3 identifier and
`receiverKemPublicKeyHash` set to the canonical hash of the base64 string.
Without it the response follows `key_wrap_v2`. A malformed receiver ML-KEM key
is refused with 400.

`network_kem_backfill` (default off, env
`TINYCLOUD_ENCRYPTION_NETWORK__NETWORK_KEM_BACKFILL`) gives existing networks a
half after start-up, in batches in `network_id` order. Each network is updated
by a conditional update in its own transaction with a completed `kem-backfill`
ceremony row, so a run stopped at any point resumes safely and never replaces a
half. It logs counts only. Data keys live in client-signed KV envelopes, so the
node never rewrites them; clients re-wrap envelopes to v3.

Details: TC-2518

## Key paths

A path is 1 to 8 segments of `[a-z0-9][a-z0-9._-]{0,63}` joined by `/`, at most
255 bytes.

The first segment `apps` is reserved. A path whose first segment is exactly
`apps` must be `apps/<app id>/<name>[/<more>]` for a key (at least three
segments) and `apps/<app id>/[<more>/]` for a prefix (at least two segments
before the trailing `/`). `apps`, `apps/<app id>` and the prefix `apps/` are
refused in delegations and invocations. `appsx/...` and `apps.x/...` are
ordinary paths. An app id matches `^[a-z0-9][a-z0-9._-]{0,63}$` as a whole
string; it is validated, never changed.

The first segment `secrets` is reserved for secret keys, one per secret:
`secrets/<name>` for a global secret and `secrets/scoped/<scope>/<name>` for a
scoped one (the names are lowercase, as every segment is). It has no extra
depth rule. The exact key `secrets/scoped` and the prefix `secrets/scoped/`
never cover each other. `secretsx/...` is an ordinary path.

The first segment `biometrics` is reserved for per-account biometric keys, such
as `biometrics/voiceprint/v1`. `biometricsx/...` is an ordinary path.

## Key kinds

The kind follows from the path.

| Path | Kind | Secret |
| --- | --- | --- |
| first segment `apps`, `secrets` or `biometrics` | `deletable` | HKDF-SHA256(ikm = HKDF-Extract(salt = seed, ikm = network secret), salt = `tinycloud.encryption.named-key/v1`, info = `seeded\n` + key URN) |
| any other | `deterministic` | HKDF-SHA256(ikm = network secret, salt = `tinycloud.encryption.named-key/v1`, info = `deterministic\n` + key URN) |

The seed of a deletable key is 32 bytes from the operating system's random
source, made at `key.create`, sealed with the same column key as the network
secret and stored in `encryption_network_key.sealed_seed`. A seed is opened only
with the strict unseal. A deletable row that is not `deleted` and has no
seed, and a row whose kind the path does not imply, is a corrupt row (500).

## Create

`POST /encryption/networks/<network>/keys` with `{ "keyPath": "...", "deletable": bool }`.
`deletable` must equal the kind the path implies (`true` under `apps/`, `secrets/`, and `biometrics/`, `false`
elsewhere), otherwise 400 `key_path_invalid`. Unknown fields are refused with
400. Live keys (every state but `deleted`) are capped per network, each over
the limit answering 403 `key_limit_exceeded`:

| Budget | Counts | Default | Setting (`[global.encryption_network]`, env `TINYCLOUD_ENCRYPTION_NETWORK__…`) |
|---|---|---|---|
| per network | every key not at or under `secrets` | 1000 | `key_cap_per_network` / `KEY_CAP_PER_NETWORK` |
| per app | keys under one `apps/<app id>/`, `apps/<app id>/secrets/…` included (they also count per network) | 100 | `key_cap_per_app_prefix` / `KEY_CAP_PER_APP_PREFIX` |
| secrets | keys at `secrets` or under `secrets/` (they do not count per network) | 1000 | `key_cap_secrets` / `KEY_CAP_SECRETS` |

Each setting must be above 0; 0 stops the node from starting. Prefixes are
compared byte for byte (`substr`), never with `LIKE`. A `deleted` row counts
in no budget, so reusing one is checked like a new key.

- A new path creates the row (`keyVersion` 1, state `active`).
- An existing `active` deterministic key answers with its descriptor.
- Any other existing row answers `key_exists` (409). A `blocked` row is not
  changed.
- A `deleted` deletable row is reused if the caps allow: new seed, state
  `active`, `keyVersion` + 1.
- A `deleted` deterministic row answers `key_deleted` (403).

### Share keys recorded by a policy registration

A Policy/v3 registration (`POST /policy/v3/policies`) whose `contentSource`
names `encryptionKeyPath` `share/<shareId>` records that key on the source's
`default` network in the registration's own transaction, under the network
row lock, so a publisher encrypts to the public key and never calls create.
The registration already requires its owner to hold `decrypt` on that exact
key as the network owner or through the owner's own delegations (a policy
session is never that authority).

- A missing key is created as `create` would (`keyVersion` 1, state
  `active`) and counts toward the same per-network limit. At the limit the
  registration answers 403 `key_limit_exceeded` and stores nothing.
- An existing key is left as it is, whatever its state: a `blocked` key stays
  blocked.
- The network must exist and be active (`network_not_found` 404,
  `network_not_active` 409); otherwise nothing is stored.
- A registration the node already stores answers as before and records
  nothing.

## State guards

Create, block and unblock run under the network row lock. Block and unblock
write only while the stored state is `active` or `blocked`; on a `deleted` row
they answer 403 `key_deleted` and change nothing.

## Public key GET

`GET /encryption/networks/<network>/keys/<path>` without `Authorization`:

- Under `apps/`, `secrets/`, and `biometrics/` (deletable keys) every path answers 404
  `key_not_found`, with the same body and
  headers whether the key exists, is blocked or deleted, is missing, or
  belongs to another owner or network.
- Elsewhere it answers the derived public key for every valid path on an active
  network.

The authenticated GET (a `key-describe/v1` invocation) returns the full
descriptor, including `kind` (`deterministic` or `deletable`) and `state`
(`active`, `blocked` or `deleted`). It, or the `key.create` answer, is the only
source of a deletable key's public key; a writer checks that `state` is
`active` before it encrypts to the key.

## Grants on secret keys

A key or key prefix in a delegation covers an invocation on an exact key below
it, so no grant shape is special to `secrets/`:

- `decrypt` (or `key.create`) on the exact key `secrets/<name>` covers only that
  key: not a sibling, not a key below it, not the bare network.
- `key.create` (or `decrypt`) on the prefix `secrets/` covers every key below
  it. The invocation still names the exact key; a prefix is never invoked.
- The holder of an exact-key grant can re-delegate it, attenuated, unless the
  grant is a UCAN with the `delegationMode` fact `terminal`. A re-delegation to
  a sibling key, the prefix, the network or another ability is refused.

## Grants on biometric keys

Grants under `biometrics/` are restricted to the exact per-account voiceprint
key on the owner's `default` network (`default/biometrics/voiceprint/v1`):

- Prefixes under `biometrics/`, other paths under `biometrics/`, and any
  non-`default` network are refused in delegations and when evaluating existing
  proof chains.
- An owner grant may carry only `decrypt` or `key.create`.
- A child delegation may carry only `decrypt` (`key.create` is not
  re-delegated).

## Decrypt

`POST /invoke` with `decrypt` on the exact key. For a deletable key the
request's `keyVersion` must equal the row's version, otherwise 403
`key_deleted`; a `deleted` row answers 403 `key_deleted`.

## SIWE roots under `apps/<app id>`

A SIWE (CACAO) delegation issued by the key owner that carries any ability
other than `key.block` on a key or prefix under `apps/<app id>` requires the
app id to be bound to the SIWE `domain`. The SIWE `scheme` is absent or
`https`. The domain has no port (and no empty port or user info), is a DNS name
of at least two labels (no IP literal, no `localhost`, no trailing dot), and the
app id equals its labels reversed and joined with `.`, or starts with that and
`.` (the domain is compared in its lowercase ASCII form). UCAN delegations are
not checked. A refusal answers `app_id_not_bound`.

## Delete

`POST /encryption/networks/<network>/key-actions/delete` with body
`{ "keyPath": "<path>" }`. The network owner signs the request; it is never a
delegation and `key.delete` is refused in every delegation.

- `keyPath` without a trailing `/` deletes one key. A deterministic key (a path
  outside `apps/`, `secrets/`, and `biometrics/`) answers 409 `key_not_deletable`; a missing key answers 404
  `key_not_found`.
- `keyPath` `apps/<app id>/` (exactly two segments and one trailing `/`) deletes
  every key under it. Any other path ending in `/` answers 400
  `key_path_invalid`. Keys are selected by an exact byte comparison of the
  prefix, so `apps/foo_bar/` never selects `apps/foo.bar/…`. If a selected row
  is not a deletable key, nothing changes and the answer is 409
  `key_not_deletable`.
- A deleted key keeps its row with state `deleted` and no seed. `keyVersion` is
  unchanged until the path is created again.
- Deleting a secret's key does not end grants on its path; a key re-created
  under the same path while a grant is live is readable by that grant.
- The response is `{ keyPath, state: "deleted", deleted, alreadyDeleted,
  count }`; `deleted` lists the keys this call deleted (in path order),
  `alreadyDeleted` those that already were, and `count` is the length of
  `deleted`. Repeating a delete changes nothing.
- Each deleted key adds one `encryption_audit` row (outcome `deleted`, request
  hash `sha256(credential CID || 0x00 || key path)`) and one line in the
  deletion ledger.

Credential for a `did:key` owner: a UCAN invocation by the owner, no proofs,
one capability `tinycloud.encryption/key.delete` on the exact key or prefix URN
(a prefix keeps its trailing `/`), `key-admin/v1` facts naming this node, the
network, the body `keyPath`, the action and the body hash, and a nonce.

Credential for a `did:pkh:eip155` owner: a SIWE CACAO signed by the owner whose
ReCap is exactly `{ <key or prefix URN>: ["tinycloud.encryption/key.delete"] }`,
whose only resource is that ReCap, whose `uri` is
`urn:tinycloud:encryption:key-delete:<node DID>`, and whose statement is
`Delete all TinyCloud keys under <prefix URN>.` (a prefix) or
`Delete the TinyCloud key <key URN>.` (one key), then a space and the ReCap
text. The URL network and the body `keyPath` must name the ReCap URN.

Both credentials last at most 300 seconds. A SIWE credential measures
`exp - iat`, with `iat` and `nbf` at most 30 seconds ahead. A UCAN has no `iat`,
so it must carry `nbf` (the time it was signed): `nbf` at most 30 seconds
ahead, `now < exp` and `exp - nbf` at most 300 seconds. The `(owner, nonce)`
pair is consumed before the keys are touched, so a delete that fails after
verification still uses up the signature; it is kept until 30 seconds after
`exp`, and pairs past that are removed. Credential refusals answer 403
`owner_only`.

### Deletion ledger

`[global.encryption_network] deletion_ledger_path` names an append-only file
outside the database; it is required while `named_keys_v1` is on. The file is
created with mode 0600 and is never rotated. One JSON line per delete
operation: `{ "op", "networkId", "keys": [{ "keyPath", "keyVersion" }],
"deletedAt" }`, where `op` is the CID of the owner's credential. The line is
written and fsynced after the delete's database changes and before the
transaction commits. After the commit the node appends `{"committed": <op>}`.
If the commit fails, the node reads the rows again and appends `committed`
when every key is `deleted` at that version and `aborted` only when the commit
did not happen; when the rows cannot be read the operation stays open. If the
ledger cannot be written, or the file was renamed or removed, the delete is
rolled back and answers 500 `deletion_ledger_unavailable`. An append whose write
or fsync fails is cut back to the file's length before it, so the file never
holds a partial line before a later one.

While the node runs, the ledger is locked: it takes an exclusive lock (`flock`)
on the file `<deletion_ledger_path>.lock`, created with mode 0600 and never
removed. A second process that opens the same ledger tries the lock every
500 ms for up to 60 seconds and logs `deletion_ledger_lock_wait` once. After
that it fails to open the ledger with `error_kind` `lock_held`, which is
handled as any other open failure (below). A failed append that could not be
cut back logs `deletion_ledger_unrepaired`, and later appends fail.

The node image contains the directory `/var/lib/tinycloud/ledger`, owned by
uid 1000 (the node's user) with mode 0700; a volume mounted there is writable
by the node.

At every start, before any route is served, the node replays the ledger onto
the database (as `tinycloud-node node deletion-ledger replay` does) and closes each
operation that was still open with a `committed` line. If the ledger cannot be
opened or replayed, the node logs the event `deletion_ledger_open_failed` or
`deletion_ledger_replay_failed` with an `error_kind`, and then:

- with `named_keys_v1` on, the start fails with an error naming the event, the
  ledger path and the `error_kind`; the node never serves with the gate quietly
  off;
- with `named_keys_v1` off, the rest of the node starts and serves.

After a successful replay, every start logs one info line, `deletion_ledger_start`
(TC-4177), so an OS move or a deploy can compare the ledger before and after:
`ledger_file` (`missing` when this start's open found no file and created an
empty one, `empty`, or `present`; the open decides it under the ledger lock,
before it creates the file), `bytes`, `operations` (intent lines),
`key_entries` (keys they name), `committed` and `aborted` (lines of each kind),
`newest_deleted_at` (the latest `deletedAt` of any intent, aborted ones
included; `none` with no operation) and `torn_tail` (the final line is not a
whole record). If the file cannot be read the line carries `ledger_file`
(`missing` or `unread`) and `error_kind` instead of the counts. Counts, flags
and one timestamp: no operation id, network id or key path.

Read the counts with two things in mind. They are taken after the replay, which
appends a `committed` line for each operation it closes, so a start that closed
open operations shows more `committed` lines and bytes than the file held before
it. And an owner-erasure prune (`prune_owners`) removes settled operations, so
counts and bytes can drop between starts without the ledger having been lost.
`missing` is seen only by the first open: `tinycloud-node node purge-ledger
reconcile` also creates a missing ledger (it prints a notice on stderr when it
does), after which the node reports `empty`.

This release only logs the line. It ships to Better Stack with the logship
bundle (TC-4177/TC-4190); until then the log shipper drops it
(`filtered_level`).

The log shipper sends `deletion_ledger_open_failed`, `deletion_ledger_replay_failed`
and `deletion_ledger_unrepaired` to Better Stack as individual events with only
their `error_kind` (`io`, `path`, `encode`, `moved`, `lock_held`, `malformed`,
`refused` or `db`), never the message or the path. Each fires at most once per
process, so they bypass the caps and the count reducer. A line with any other
`error_kind`, an extra field, or from another level or target ships only as an
`unclassified` `node_error` count.

**When restoring the node DB from a PlanetScale backup, keep the node's existing disk (and its ledger) in place and boot normally, so the ledger replay re-shreds keys deleted after the backup. Never restore the DB onto a fresh disk without the ledger unless you accept that later deletions are undone.**

Before restoring a database, stop the node and disable its automatic restart.
After the restore, before the node starts, run
`tinycloud-node node deletion-ledger replay [--config <file>] [--ledger <file>]`. It
sets every key of every committed or still-open operation to `deleted` with no
seed. It skips aborted operations, rows that are not deletable keys, rows with
a newer `keyVersion`, and entries whose network or key path is not valid
(reported as `refused`; the command then exits non-zero after applying the rest).
A final line that is not a whole record is reported as `tornTail`; a malformed
line anywhere else stops the replay. Replay is idempotent.

## Startup check

The node does not start while a row in `encryption_network_key` under `apps/`
or `secrets/` (or at the path `apps` or `secrets`) has a kind other than
`deletable`. The error names the segment and the count. List such rows with:

```sql
SELECT network_id, key_path, kind FROM encryption_network_key
WHERE (key_path = 'apps' OR substr(key_path, 1, 5) = 'apps/'
    OR key_path = 'secrets' OR substr(key_path, 1, 8) = 'secrets/')
  AND kind <> 'deletable';
```

The node deletes no data; remove or move the rows, then start the node.
