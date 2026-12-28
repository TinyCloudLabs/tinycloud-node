# Revoking a Policy/v3 root (TC-1423)

A policy has two roots, the policy root and the enforcement root. Both are
signed by the policy owner (`ownerDid`), which may be an agent or session key
of the space owner. There are two ways to revoke a root, both `POST /revoke`.

## Generic route (SIWE or UCAN)

The root is an ordinary delegation in the graph, so the core revocation rules
apply. These principals may revoke it:

- the root's signer (its delegator, `ownerDid`);
- the owner of a space or encryption network that the root's abilities
  touch, for example the wallet (did:pkh, over SIWE) that owns the content
  space or the encryption network of an agent-signed root. The network's
  owner is the owner DID in its URN; a key or key-prefix URN counts as its
  network (TC-3858);
- the holder of a revoke control that one of them granted. A
  `<space>/delegation` control covers the root's kv rows. The root's
  `encryption/decrypt` row needs a control that names that exact encryption
  network (typed control scope), so a space-only control gets 403 on a
  decrypt-bearing root.

Recipients, session holders, other agents of the same owner, and unrelated
principals get 403. The revocation applies on every later use:

- admitted sessions' reads, and reads by their re-shared children, get `403
  root-revoked`;
- the decrypt route authorizes the session chain before the policy checks, so
  a decrypt gets the core `401 delegation-ancestor-revoked`;
- challenge and mint are refused.

A policy session grants only kv and decrypt, so it can't mint a hook ticket
(`401 Unauthorized Action`). There is then no hook stream to close, and the
300-second bound for open streams after a JSON-route revocation doesn't apply
to policy roots.

## JSON route (`RootRevocation/v1`)

The root's own signer uses this route. The signature is Ed25519. The space owner
gets `403 root-revocation-issuer-invalid` and uses the generic route.

## Client rule

- The root's own signer uses the JSON route.
- The owner's wallet uses the generic route on the root CID, over SIWE. The
  holder of a revoke control uses it too, citing its control.

## Confirming a revocation

Confirm on the CID you revoked, with `POST /delegation/status`, or with the
owner listing where the node offers it. The status reads both the generic
revocation record and the policy root record, so a root revoked over either
route, and its descendants, report `revoked` with a null `effective_expiry`.

On `/invoke`, `/delegate`, `/signed/kv`, the encryption network and key routes
(including decrypt) and the hooks routes, a `401` refusal caused by a revocation
has a JSON body `{"code": ..., "error": ...}`. `code` is `delegation_revoked` (the cited
grant itself), `parent_revoked` (its direct parent) or `ancestor_revoked` (a
higher ancestor); `error` keeps the text, such as `delegation-revoked: <cid>`.
Switch on `code`, not on the text.
An exact repeat of a `/delegate` request for a CID already stored is an
idempotent acknowledgement, not a new grant. It can return `200` with empty
`activated` and `skipped` lists even after revocation; it does not reactivate
the delegation, and subsequent use still fails with the applicable revocation
code.

After a generic revocation of a root, `GET /policy/v3/status/<root>` returns
`state: revoked` over the last signed checkpoint, whose own `state` stays
`active`. Clients that require the two to match (the released SDK) report an
error, so this route is not a confirmation. Renewal (`POST
/policy/v3/status`) returns `409 root-revoked`.

Renewal needs a session that is still signed in: after `POST /session/retire`
for the owner's key it returns `403 status-renewal-session-retired`. That key
can still read the status and revoke the root.

After a JSON-route revocation, both `state` values are `revoked`.

The released SDK parser also rejects a checkpoint whose `freshUntil` is more
than 300 seconds after `checkedAt`. The node sets `freshUntil` to the root's
expiry, so the parser may reject a root that lives longer than 5 minutes even
while it is active (TC-1450).
