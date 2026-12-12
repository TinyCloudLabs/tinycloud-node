# Independent vector checker

Independent TypeScript verification of the ten committed `../v2/` documents,
using `@noble/post-quantum` 0.8.0 (`ml_dsa65`, `ml_kem768_x25519`),
`@noble/hashes` 2.5.0 (SHA-256, SHAKE, HKDF) and `@noble/ciphers` 2.4.0
(ChaCha20-Poly1305) with Bun. Every input is public fixture data. `hpke.ts`
implements RFC 9180 base mode over X-Wing, `ring.ts` the ML-DSA-65 key relation
`t = A·s1 + s2`, `dkg.ts` key ceremony recomputation and `escrow.ts` escrow
envelopes and their migration.

```sh
bun install --frozen-lockfile && bun run check
```

`check` runs the Bun tests, TypeScript checking and the vector CLI over all ten
documents. The `threshold` CI job runs this command. To check selected files:

```sh
bun run vectors /absolute/path/to/document.json
```

| Document | What is recomputed |
|---|---|
| `mldsa65-acvp.json` | NIST ACVP ML-DSA-65 key generation from seed and signature verification verdicts |
| `xwing-hpke.json` | X-Wing key generation, encapsulation and decapsulation; HPKE seal with fixed input keying material and open; refused public keys and encapsulations; the Direct escrow envelope rebuilt byte for byte from `σ` and the data key, then opened by every member |
| `primitives-v2.json` | Tagged SHA-256 and SHAKE256 domains, member keys and signatures, X-Wing keys, the fixed-point Gaussian sampler bit for bit, subset families and partitions |
| `cert-core-v2.json` | Certificate decoding, digests, owner signatures, succession signatures, lineage rules and a tampered body |
| `dkg-genesis-v2.json`, `dkg-rekey-v2.json` | Owner authorization, every round closure and member message signature, transcript chaining and certificate binding; every round payload, commitment opening and sealed dealing, `t_U = A·s1_U + s2_U` from each subset seed, the quorum verifying key, epoch keys and certificate subset hashes |
| `dkg-omission-v2.json` | Closure bodies for every single-message omission and the expected outcomes |
| `reshare-v2.json` | Certificate lineage; the old envelope opened and rebuilt; every dealing's split pieces, commitments and sealed copies; the new header and every deterministic slot; commitment and slot messages; the data key recovered from the new envelope; the successor quorum attestation |
| `signing-v2.json` | Quorum signatures for every admissible shape; member-signed round envelopes, payload layouts, `μ`, Round 1 commitment openings and the signing view |
| `chain-v2.json` | Eight certified generations and a quorum signature from each |

The CLI exits nonzero on any schema, byte or signature disagreement. Its
default paths are relative to the CLI module, not the calling directory.
Specification: `../../SPEC.md`. Details: TC-2220, TC-2222.
