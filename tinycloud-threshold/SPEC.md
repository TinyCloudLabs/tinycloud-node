# tinycloud-threshold protocol specification, version 2

Threshold ML-DSA-65 quorum signatures and replicated-secret-shared key escrow with hybrid X-Wing HPKE. Every quorum signature is a standard FIPS 204 ML-DSA-65 signature under the certificate's quorum verifying key.

Details: TC-2220, TC-2222.

## 1. Parties and shapes

- **Owner.** Authorizes ceremonies, orders and closes every ceremony round, signs certificates and approves activation. Owner signatures are checked through the integrating `DidSignatureVerifier`.
- **Members.** Node processes holding an ML-DSA-65 member key (32-byte seed) and, per epoch, an X-Wing escrow key (32-byte seed).
- **Readers and writers.** A writer wraps a 32-byte data key offline against a verified certificate. A reader unwraps it with one round of member responses.

Admissible shapes `(t, n)`: `(2,3)`, `(2,4)`, `(3,4)`, `(2,5)`, `(3,5)`, `(2,6)`, `(3,6)`. `MAX_MEMBERS = 6`. Any other shape is refused at decoding.

## 2. Subset family

For a shape `(t, n)` the family is every `U ⊆ {1..n}` with `|U| = n − t + 1`, encoded as a `u8` bitmask (bit `i−1` for member `i`) and listed in ascending mask order. Any `t` members meet every subset. The leader of `U` is `min(U)`.

**Partition for an active set `S` (`|S| = t`).** Subsets are taken in order of fewest active holders first (ties by ascending mask). Each goes to its least-loaded active holder (ties by lowest index). The result is listed by ascending mask. Each subset has exactly one owner in `S`, so the owners' partial secrets sum to the full secret.

## 3. Encodings

- Integers are big-endian. `lp(x) = u32be(len(x)) || x`. `opt(x) = 00` or `01 || x`.
- Decoders are strict: exact lengths, canonical values, no trailing bytes, and a size cap checked before parsing.

| Cap | Bytes |
|---|---|
| `MESSAGE` | 65,536 |
| `ESCROW` | 131,072 |
| `CEREMONY_MESSAGE` | 262,144 |
| `SIGN_MESSAGE` | 524,288 |
| `TRANSCRIPT` | 16,777,216 |
| Signature cap | 4,627 |

**Tagged hash.** `TH(tag, parts) = SHA-256(u32be(len(tag)) || tag || parts)`.
**Tagged expansion.** `XOF(tag, parts, len)` is SHAKE256 over the same framing.

**Raw tags.** Three inputs carry the full tag string without the length prefix: HPKE `info` strings (§6.1, §6.2, §10), the Round 1 commitment (`SIGN-R1`, §5) and the hyperball stream (`HYPERBALL`, §5). Every following field is fixed-length or length-prefixed.

### 3.1 Domain tags

All 34 tags are frozen and start with `TC-THRESHOLD-V2-` (listed here without the prefix):

`KEY-ID-ENC`, `KEY-CONTEXT`, `DEALING`, `DKG-RHO-COMMIT`, `DKG-RHO`, `DKG-SEED-COMMIT`, `DKG-TU-COMMIT`, `CEREMONY-AUTH`, `CEREMONY-MSG`, `ROUND-CLOSE`, `TRANSCRIPT`, `NETWORK-CERT`, `CERT-STATEMENT`, `SIGN-R1`, `SIGN-ENV`, `SIGN-VIEW`, `HYPERBALL`, `SUBSET-SEED`, `READY`, `ACTIVATE`, `SUCCESSION`, `ESCROW-FO`, `ESCROW-V`, `ESCROW-W`, `ESCROW-TAG`, `SUBSET-COMMIT`, `ESCROW-HDR`, `ESCROW-SLOT`, `ESCROW-ATTEST`, `UNWRAP-REQUEST`, `UNWRAP-SHARE`, `RSS-SPLIT`, `RESHARE-SUB-COMMIT`, `RESHARE-SLOT-FO`.

FIPS 204 contexts reuse the full tag strings: member ceremony messages `CEREMONY-MSG`, signing envelopes `SIGN-ENV`, readiness `READY`, activation `ACTIVATE`, succession `SUCCESSION`, escrow attestation `ESCROW-ATTEST`, unwrap responses `UNWRAP-SHARE`, and reshare `RESHARE-DEAL`, `RESHARE-COMMIT`, `RESHARE-SLOTS`.

## 4. ML-DSA-65 parameters

`q = 8380417`, `N = 256`, `(k, l) = (6, 5)`, `η = 4`, `τ = 49`, `β = 196`, `d = 13`, `γ1 = 2^19`, `γ2 = 261888`, `ω = 55`, `c̃` 48 bytes. Verifying key 1,952 bytes, signature 3,309 bytes.

Member keys are FIPS 204 key generation from a 32-byte seed. A subset secret `(s1_U, s2_U)` is `ExpandS(XOF(SUBSET-SEED, seed_U, 64))`. The quorum key is `t = A · Σ s1_U + Σ s2_U`, published as a standard ML-DSA-65 verifying key with `t1` and `tr = H(vk)`.

## 5. Threshold signing

Three rounds over the active set `S`. Per-shape parameters (`ν = 6` throughout):

| Shape | `K` slots | `r` | `r'` |
|---|---|---|---|
| 2-of-3 | 5 | 540212 | 540378 |
| 2-of-4 | 6 | 540212 | 540378 |
| 3-of-4 | 20 | 506761 | 506928 |
| 2-of-5 | 8 | 552371 | 552575 |
| 3-of-5 | 62 | 552909 | 553145 |
| 2-of-6 | 8 | 571208 | 571412 |
| 3-of-6 | 95 | 536793 | 537058 |

**Hyperball sampler.** For slot `b`, 1,409 pairs of 64-bit uniforms are read from `SHAKE256(HYPERBALL || ρ' || u16le(b))`. Each pair gives two Gaussians by Box–Muller in Q18.45 fixed point: `−ln(u1)` and `(cos, sin)(2π·u2)` in Q60 by table reduction plus fixed-degree polynomials, a fixed-iteration integer square root, and a 96-iteration restoring division. The 2,818 Gaussians are normalized, the first 2,816 coordinates are scaled to the ellipsoid `|y|²/ν² + |e|² ≤ r'²` and kept as Q.16 values, and `(y, e)` is the rounded point. No floating point and no hardware division are used. The Q60 logarithm and trigonometric steps and every rounding step depend only on the public stream position and the uniform input, never on a secret value.

**Rounds.** Each payload starts with `02 || session(32) || u8 active_mask`.

| Round | Payload after the header |
|---|---|
| 1 | `commitment(32) = SHAKE256(SIGN-R1 || session || cert_digest || tr || u16 member || mask || w_buf)[..32]` |
| 2 | `μ(64) || u16 K || lp(w_buf)`, `K` vectors `w_b` at 23 bits per coefficient |
| 3 | `view(32) || u16 K || lp(z_buf)`, `K` vectors `z_b` at 23 bits per coefficient; an all-zero slot is a local rejection |

`μ = SHAKE256(tr || 00 || u8 len(ctx) || ctx || msg, 64)`, the FIPS 204 message representative. `view = TH(SIGN-VIEW, session || cert_digest || mask || μ || (u16 i || commitment_i)*)`, members ascending. Round 2 records the verified Round 1 commitments before releasing `w_buf`; Round 3 checks that the supplied Round 1 commitments match those recorded in Round 2, checks every Round 1 opening and that all members sent the same `μ`, then answers each slot with the member's partial response for the subsets it owns in the partition, applying the local `r` bound. `combine_signature` sums the public rounds and emits a 3,309-byte FIPS 204 signature from the lowest slot that meets the FIPS 204 bounds; otherwise it returns `RejectionRetryNeeded` and the signers start a new session.

**Per-member audit and retry rotation.** `audit_signing_session` checks each member's messages of one session on their own. With `t_i = Σ t_U` over the subsets the member answers for, an accepted response satisfies `w_i − (A·z_i − c·t_i) = e_i + c·s2_i`, so `(z_i, residual)` lies inside the acceptance radius plus the rounding slack `√2816 / 2 < 27`. A member whose opening, `μ` or response fails this check is named; `OtherView` records a mismatched view, and `find_round1_equivocator` checks two signed Round 1 envelopes from the same member for conflicting commitments. `SigningSessionTracker` rotates through `active_sets` on `RejectionRetryNeeded` and records per-member retry, local-rejection and finding counts. All inputs are public.

**Member signatures.** Member keys sign envelopes, ceremony messages, receipts and responses with deterministic FIPS 204 signing; transcripts never hash signature bytes (§6).

**Envelope.** `02 || session(32) || cert_digest(32) || round || u16 member || lp(payload) || sig(3309)`. The member signs the bytes before `sig` under context `TC-THRESHOLD-V2-SIGN-ENV`. `AuthenticatedSignRound` accepts exactly one valid envelope per active member before any round consumes it.

## 6. Ceremonies

Kinds: `Genesis = 1`, `Reshare = 2`, `Refresh = 3`, `Rekey = 4`.

**Statement.** `02 || kind || id(32) || lp(network) || lp(owner) || opt(current_cert_digest) || u16 t || u16 n || u64 rekey || u64 epoch || u16 count || count × (u16 index || lp(node) || mldsa65_vk(1952) || xwing_pk(1216))`. The ceremony digest is `TH(CEREMONY-AUTH, statement)`; the owner signs it. The initial link is `H0 = digest`.

**Member message.** `02 || digest || round || cohort || u16 member || lp(payload)`, cohort `1 = Recipients`, `2 = Current`. The member signs `TH(CEREMONY-MSG, bytes)` under context `TC-THRESHOLD-V2-CEREMONY-MSG`.

**Closure.** `02 || digest || round || TH(TRANSCRIPT, u16 count || count × lp(message)) || H_{k−1}`. The owner signs `TH(ROUND-CLOSE, closure)`. The chain advances as `H_k = TH(TRANSCRIPT, H_{k−1} || lp(closure))`. Signatures are verified on their own and are not hashed into the chain, so the transcript depends only on the signed bytes. A round closes only with a message from every recipient.

Recipients' ceremony X-Wing keys are distinct within a statement and used for one ceremony only.

### 6.1 Key generation

Every ceremony kind runs the same five rounds and produces a fresh quorum key for its cohort. Every payload starts with `02 || round`.

| Round | Every member sends |
|---|---|
| 1 | `TH(DKG-RHO-COMMIT, digest || u16 i || ρ_i)`, a fresh epoch X-Wing key, and `C_U = TH(DKG-SEED-COMMIT, digest || U || seed_U)` for each led subset |
| 2 | `ρ_i`; then `ρ = TH(DKG-RHO, …all ρ_i)` and `A = ExpandA(ρ)` |
| 3 | `H_tU = TH(DKG-TU-COMMIT, digest || U || pack(t_U))` and `seed_U` sealed to each other holder of `U` (§9, info `DEALING || digest || U || u16 recipient`, AAD `C_U || H_tU`) |
| 4 | complaints, and `t_U` for led subsets |
| 5 | audit status and the hash of the resulting quorum verifying key |

Holders open their dealings and check `C_U`, `H_tU` and `t_U = A·s1_U + s2_U`. Any complaint or failed audit aborts the ceremony. A round-four complaint is attributed by `dkg_verify_abort_blame` and a round-five `LatticeMismatch` report by `dkg_verify_audit_blame`: the reporter discloses its ceremony X-Wing seed, verifiers open the leader's dealing and recompute the relation, and either the leader or the reporter is named. A completed ceremony never publishes a subset seed.

**Payloads.** R1 `rho_commit(32) || epoch_xwing_pk(1216) || u8 count || (u8 U || C_U)*`. R2 `ρ_i(32)`. R3 `u8 count || (u8 U || H_tU)* || u16 count || (u8 U || u16 recipient || sealed)*`. R4 `u8 count || complaint masks || u8 count || (u8 U || pack(t_U))*`, `pack` at 23 bits per coefficient (4,416 bytes). R5 `00 || SHA-256(qvk)` or `01 || u8 count || masks`. Subsets are listed in ascending mask order; `ρ = TH(DKG-RHO, digest || ρ_1 || … || ρ_n)`. Certificate subset hashes are `SHA-256(pack(t_U))`. `dkg_verify_transcript` recomputes the outcome from the signed records.

Reshare, refresh and re-key ceremonies are pinned to the current certificate. Reshare and refresh keep `rekey` and the escrow root; the preceding quorum signs the succession (§7). A refresh keeps the shape; a reshare may change it. A re-key increments `rekey` and starts a new escrow root.

### 6.2 Escrow migration (reshare and refresh)

Two phases move escrowed keys to a successor cohort without reconstructing any data key or `s0`:

- **Phase A**, before activation: at least `t + f` old members deal, and each holder of an old subset `U` splits `(s_U, β_U)` deterministically across the new family (`RSS-SPLIT`), commits to every piece (`RESHARE-SUB-COMMIT`) and seals it to the new holders. Messages are signed under `RESHARE-DEAL`.
- **Phase B**, after activation: at least `t′` online new members each publish exactly one commitment message for every subset they hold (`RESHARE-COMMIT`). A subset commitment enters the header only when every online holder of the subset supports the same value; `reshare_commit_support` names the supporters of each value. Members then build every `(U', k)` slot deterministically (`RESHARE-SLOT-FO`) so offline members are covered, and the new quorum attests to the result (`RESHARE-SLOTS`, `ESCROW-ATTEST`). Phase B takes an activated share from the store.

**Encodings.** With `old` and `next` the certificate digests and `h = TH(ESCROW-HDR, old_header)`:

- Piece `j` of `(U → U′_j)` is `XOF(RSS-SPLIT, next || lp(id) || U || U′_j || s_U || β_U, 64)` as `s || β`; the last piece is the XOR remainder, so the pieces XOR to `(s_U, β_U)`.
- Piece commitment `TH(RESHARE-SUB-COMMIT, next || lp(id) || U || U′ || s || β)`. Each piece is sealed to every holder `k` of `U′` with info `RESHARE-SUB-COMMIT || next || U || U′ || u16 k`, AAD `h`, plaintext `s || β`.
- Dealing `02 || u16 dealer || old || next || h || u16 count || (U || U′ || commit || u8 holders || (u16 k || sealed)*)*`; commitment message `02 || u16 member || next || h || u8 count || (U′ || commit_U′)*`; slot message `02 || u16 member || header_digest || u16 count || (U′ || u16 k || sealed)*`. Each is followed by a member signature over `TH(context, body)` under `RESHARE-DEAL`, `RESHARE-COMMIT` or `RESHARE-SLOTS`.
- The new subset value is the XOR of every old subset's piece for `U′`. The new header carries `V`, `W` and `c_payload` unchanged and the new subset commitments (§10). Slot `(U′, k)` seals the one-value bundle under info `ESCROW-SLOT || next || u8 U′ || u16 k`, AAD the new header digest, with input keying material `XOF(RESHARE-SLOT-FO, header_digest || U′ || u16 k || s || β, 64)`.

## 7. Certificates

**Body.** `02 || lp(network) || lp(owner) || u64 rekey || u64 epoch || u16 genesis_t || u16 t || u16 n || u16 count || count × (u16 index || lp(node) || mldsa65_vk || epoch_xwing_pk) || qvk(1952) || u16 subsets || subsets × (u8 mask || hash(32)) || transcript(32) || opt(previous_digest) || opt(previous_qvk)`.

- `digest = TH(NETWORK-CERT, body)`. The owner signs `TH(CERT-STATEMENT, digest)`.
- A successor in the same escrow root carries a quorum signature by `previous_qvk` over `TH(SUCCESSION, previous_digest || digest)` under context `TC-THRESHOLD-V2-SUCCESSION`. It keeps `rekey` and `genesis_t`.
- A re-key successor has no quorum signature, `rekey + 1` and `genesis_t = t`.

## 8. Readiness and activation

- **Receipt.** `02 || u16 index || sig(3309)`, a member signature over `TH(READY, digest || transcript || u16 index || SHA-256(mldsa65_vk || epoch_xwing_pk))` under the `READY` context, issued once the candidate share is durably installed and bound.
- **Ready quorum.** `AllHolders`, or `t + b` receipts where `b` covers the shape's fault budget. The quorum is the owner's policy over the exact receipt set the owner signs, so the preimage carries the receipts and not the policy.
- **Activation preimage.** `TH(ACTIVATE, 02 || digest || sorted receipt hashes)`. Activation needs the ready quorum, the owner's approval of the exact receipt set, and a threshold signature by the candidate quorum over the same preimage under the `ACTIVATE` context.

## 9. Hybrid X-Wing HPKE

RFC 9180 base mode with X-Wing (`XWingRejectNonContrib`, KEM `0x647a`), HKDF-SHA256 (`0x0001`) and ChaCha20-Poly1305 (`0x0003`); one message per context, sequence number zero. Secret keys are 32-byte seeds; public keys are 1,216 bytes; encapsulations are 1,120 bytes. Deterministic encapsulation takes 64 bytes of input keying material: the ML-KEM-768 message, then the ephemeral X25519 scalar. Public keys whose X25519 part is one of the seven small-order encodings, or whose ML-KEM part has a coefficient of at least 3329, are refused; decapsulation refuses an all-zero X25519 shared value.

**Sealed value.** `02 || enc(1120) || lp(ciphertext)`.

## 10. Escrow

**Wrap (Direct).** The writer samples `σ` (32 bytes) and expands `XOF(ESCROW-FO, cert_digest || lp(id) || σ || key)` into `(s_U, β_U)` per subset and one 64-byte encapsulation seed per member. With `s0 = ⊕ s_U` and `prefix = lp(network) || u64 rekey || lp(id)`:

- `V = σ ⊕ TH(ESCROW-V, prefix || s0)`
- `W = key ⊕ TH(ESCROW-W, prefix || σ)`
- `c_payload = TH(ESCROW-TAG, prefix || s0 || σ || key)`
- `commit_U = TH(SUBSET-COMMIT, cert_digest || lp(id) || U || s_U || β_U)`

The `ESCROW-FO` output is read in order: `s_U || β_U` (64 bytes) for each subset in ascending mask order, then 64 bytes of input keying material for each member `1..n`.

**Header.** `02 || mode || cert_digest(32) || u64 rekey || u64 epoch || V(32) || W(32) || c_payload(32) || u8 count || count × (u8 mask || commit(32))`. Mode `1 = Direct`, `2 = QuorumReshared`.

**Slots.** Every slot uses AAD `TH(ESCROW-HDR, header)`. Its plaintext is a bundle `u8 count || (u8 mask || s_U || β_U)*`, strictly ascending by mask.

- Direct: `01 || u16 n || (u16 i || sealed)*`; member `i`'s slot holds every subset containing `i`, under info `ESCROW-SLOT || cert_digest || u16 i`.
- QuorumReshared: `02 || u16 count || (u8 U || u16 k || sealed)*`, one-value bundles under info `ESCROW-SLOT || cert_digest || u8 U || u16 k` (§6.2).

**Envelope.** `header || slots || opt(quorum_sig(3309))`.

**Unwrap.** The reader sends a request `02 || context_digest(32) || lp(identity) || lp(envelope) || u8 count || (u16 i || transport_pk(1216))*`, digest `r = TH(UNWRAP-REQUEST, request)`. Member `i` answers with `02 || u16 i || context_digest || r || sealed || sig(3309)`: its bundle sealed to its transport key under info `UNWRAP-SHARE || r || u16 i` and AAD `r`, signed over `TH(UNWRAP-SHARE, r || cert_digest || u16 i || sealed)` under the `UNWRAP-SHARE` context. With a covering set of responses: `s0 = ⊕ s_U`, `σ = V ⊕ TH(ESCROW-V, prefix || s0)`, `key = W ⊕ TH(ESCROW-W, prefix || σ)`, then the tag is checked. `Direct` envelopes are rebuilt from `σ` and compared in constant time as a whole. `QuorumReshared` envelopes are checked against the attestation `TH(ESCROW-ATTEST, TH(ESCROW-HDR, header) || SHA-256(slots))` signed by the quorum key.

**Fault attribution.** For a malformed response the reader builds `02 || lp(request) || lp(response) || transport_seed(32)` for that member. A holder of the proof checks that the seed matches the request, that the member signed the response, and that the opened values differ from the header commitments. The proof opens that member's response, so it goes only to the owner or an arbiter, and the referenced data key is re-wrapped under a fresh `DataKey`.

## 11. Durable share store (layout v4)

Under `<dir>/<network-hash>/`:

- `lock`: exclusive lock for the store's lifetime.
- `state`: pinned certificate, pending candidate, accepted ceremony ids and retired generations.
- `proofs/<cert-digest>`: signed certificate and, once activated, the activation statement, receipts, ready quorum policy and quorum activation signature.
- `share-<cert-digest>`: this member's share.
- `dealt/<ceremony-id>`: consumed ceremony ids.

Every write is write-temp, fsync, rename, fsync-directory. A member keeps at most one current generation and one candidate, and installs only a candidate whose certificate names its own node at the share's index. The candidate quorum signs its activation through the store (`activation_sign_round1..3`): the round states are opaque, tied to the store that issued them, and Round 3 requires `μ` of the pending activation preimage, so an unactivated share never leaves it and signs nothing else. Overwriting before unlinking is best-effort erasure; separation of per-epoch keys is what retires old material. Retirement commits `state` before unlinking a share.

## 12. Implementation rules

- `#![deny(unsafe_code)]`; outside tests `unwrap`, `expect`, `panic`, indexing, unchecked arithmetic, `unreachable` and `todo` are denied.
- Code touching secret values in `lattice`, `mldsa_thresh` and `escrow` uses masks, full-table scans and fixed-iteration loops. Release assembly for these modules contains no hardware division, square root or integer-to-float conversion instructions.
- Every quorum and member signature in the test suite is checked by three FIPS 204 verifiers: `ml-dsa`, `libcrux-ml-dsa` and `fips204`.

## 13. Vectors

`vectors/v2/` holds ten JSON documents. `vectors/check/` checks them with `@noble/post-quantum`, `@noble/hashes` and `@noble/ciphers` only, recomputing primitives, HPKE sealing, ceremony openings, escrow migration and signing openings and verifying every signature (including combined quorum signatures); see its README for what each document checks.

| Document | Contents |
|---|---|
| `mldsa65-acvp.json` | FIPS 204 key generation and signature verification cases |
| `xwing-hpke.json` | X-Wing key generation, encapsulation and decapsulation; HPKE seal and open with fixed input keying material; refused public keys and encapsulations; a complete Direct escrow envelope |
| `primitives-v2.json` | Domain tags, tagged hashes, encodings, subset families, partitions, fixed-point sampler values |
| `cert-core-v2.json` | Certificates, succession and re-key lineage |
| `dkg-genesis-v2.json`, `dkg-rekey-v2.json` | Complete signed key ceremonies |
| `dkg-omission-v2.json` | Ceremonies with one message dropped |
| `reshare-v2.json` | Escrow envelopes before and after migration |
| `signing-v2.json` | Signed signing rounds and the combined signature for every shape |
| `chain-v2.json` | Eight generations of ceremonies, certificates and activations |
