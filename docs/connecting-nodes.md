# Connecting two nodes

Two nodes that the same owner approved to host a space can find each other,
remember each other as peers and keep that space in sync. The owner's
signature is the only trust they need: no operator adds the other node to a
configuration file, and neither node has to be in the node registry.

Both nodes need `[replication] enabled = true`. The node that is connected to
(A below) also needs `replication.public_url`, the address others reach it at.

An approval to host is an approval to take full part: a node that hosts a
space holds its data, and what it changes or deletes there reaches every other
node of that space. Approve only nodes you would trust with the space itself.

## Steps

1. The owner hosts the space on node A and on node B, as for any single node.
   Each node now holds an owner-signed `tinycloud.space/host` approval for
   itself. The SDK has the owner approve the key a node hands out for that
   space (`/peer/generate/<space>`); an approval for the node's own DID works
   too.
2. The owner tells B to connect to A:

   ```http
   POST /replication/spaces/<space>/peers/connect
   Authorization: <invocation of tinycloud.space/peers on <space>/space>
   Content-Type: application/json

   {"url": "https://node-a.example.com", "nodeId": "did:key:z6Mk…"}
   ```

   `url` must be exactly A's `replication.public_url`; A refuses a
   registration sent to any other address. `nodeId` is optional; with it, B
   refuses any other node at that address.
3. B registers at A and shows its approval. A checks that the owner of the
   space signed it for B, stores it and remembers B. A answers with its own
   approval, and B checks and remembers A the same way. When the owner
   approved the key for the space, the node also shows a link: a grant from
   that key to the node's DID, which ends when the approval does.

The answer holds `status` (`active`, or `pending` when A waits for the owner)
and `twoWay` (`false` when B has no `replication.public_url`: B then pulls
from A, and A cannot pull from B).

Each space is connected on its own.

## Accepting nodes by hand (optional)

With `replication.require_peer_approval = true` on A, a new node stays
`pending` and gets nothing until the owner accepts it on A:

| Request | Effect |
| --- | --- |
| `GET /replication/spaces/<space>/peers` | Lists the nodes A has seen, with status and address |
| `POST /replication/spaces/<space>/peers/<nodeId>/approve` | Accepts a pending or blocked node |
| `POST /replication/spaces/<space>/peers/<nodeId>/block` | Refuses the node, although its approval is valid |

The list and `block` work without the setting too. Nodes already remembered
as active stay active when the setting is turned on.

The list shows each node as `active`, `pending`, `blocked` or `cancelled`. The
last one means that the owner's approval ended; such a node gets nothing. When
the owner approved the key a node hands out for the space, `approvedAs` holds
that key's DID.

`block` covers the approved key as well as the node: no node gets in with an
approval that passes through a blocked DID, and `approve` undoes both. A node
that the owner approved in another way as well keeps that other approval.

A node that A has not seen yet can be blocked in advance. Use the DID you
approved: the node's own, or the key from `/peer/generate/<space>`. With the
node's own DID, the key it shows is blocked as soon as it registers.

The setting holds back nodes that rely on the owner's approval alone. Nodes in
`replication.peers` or in the owner's node registry record are let in without
it. `block` applies to all of them.

## Ending it

Revoke the `tinycloud.space/host` approval of the node that leaves. Every
request and every pull checks that approval, so the relation ends on each node
as soon as the revocation reaches it. Post it to the node that stays. `block`
on that node has the same effect there and can be undone.

A node whose approval was revoked stays out until the owner approves it again,
also when it is listed in `replication.peers` or in the owner's node registry
record. Revoking the approval of the key a node hands out for the space counts
for the node.

## Permissions

The owner calls need `tinycloud.space/peers` on `<space>/space`, from the
owner's key or from a session the owner granted it to. `tinycloud.space/host`
does not include it.

## Settings

| Setting (`[replication]`) | Default | Meaning |
| --- | --- | --- |
| `public_url` | unset | Address other nodes use to reach this one; without it, other nodes cannot connect to it |
| `require_peer_approval` | `false` | New nodes wait for the owner |
| `allow_private_peer_addresses` | `false` | Allow private and loopback peer addresses, and plain `http` to them |

Leave `allow_private_peer_addresses` off on a node that hosts spaces for other
people. A node never calls link-local addresses or the host its own database
runs on, with or without the setting.

## Limits

- A space keeps at most 64 peers, and at most 4 per DID the owner approved.
  A fifth takes the place of the one of those 4 seen longest ago.
- What a peer sends counts towards the owner's storage limit like the owner's
  own writes. When the limit is reached, replication into this node waits and
  goes on once the limit is raised.
- Compute functions from a peer are stored within this node's own compute
  limits for the space. One that is over them is left out, and so are all of
  them where compute is off; everything else still arrives.
