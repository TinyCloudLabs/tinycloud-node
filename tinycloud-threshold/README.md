# tinycloud-threshold

Threshold ML-DSA-65 quorum signatures and replicated-secret-shared key escrow with hybrid X-Wing HPKE. Quorum signatures are standard FIPS 204 ML-DSA-65 signatures. The protocol and byte layouts are in [SPEC.md](SPEC.md).

Details: TC-2220, TC-2222.

The crate is a workspace member with `publish = false`. No other workspace crate depends on it; the node server remains the default member. Release-plz neither releases nor publishes it.

## Surface

| Module | Contents |
|---|---|
| `subsets` | Subset families, leaders and balanced partitions for the admissible shapes |
| `lattice` | ML-DSA-65 ring arithmetic, encodings and the fixed-point hyperball sampler (crate-private) |
| `mldsa_thresh` | Member keys, three-round threshold signing, signed round envelopes, signature combination |
| `sign_audit` | Per-member signing audit, Round 1 equivocation check and retry active-set tracker |
| `seal` | Hybrid X-Wing HPKE sealing |
| `ceremony` | Owner-authorized ceremony statements, member messages and owner-closed rounds |
| `dkg` | Five-round key generation and `dkg_verify_transcript` |
| `cert` | Network certificates, succession and re-key lineage, bound key shares |
| `activation` | Readiness receipts and quorum-signed activation |
| `escrow`, `derive`, `fault` | Data-key wrap, one-round unwrap and response fault attribution for the owner or an arbiter |
| `reshare` | Two-phase escrow migration to a successor cohort |
| `store` | Durable share store with in-store activation signing and retirement |
| `identity`, `ids`, `context`, `dst`, `error` | Identities, bounded identifiers, key contexts, domain tags, errors |

`#![deny(unsafe_code)]` applies to the whole crate. Outside tests, `unwrap`, `expect`, `panic`, indexing, unchecked arithmetic, `unreachable` and `todo` are denied.

## Checks

Use the workspace's pinned Rust 1.97.1 toolchain:

```sh
cargo fmt --all -- --check
cargo clippy --locked -p tinycloud-threshold --all-targets -- -D warnings
cargo test --locked -p tinycloud-threshold
PROPTEST_CASES=1024 cargo test --locked -p tinycloud-threshold --release
cargo deny --manifest-path tinycloud-threshold/Cargo.toml --locked --config tinycloud-threshold/deny.toml check licenses bans advisories sources
(cd tinycloud-threshold/vectors/check && bun install --frozen-lockfile && bun run check)
```

The `threshold` job in `.github/workflows/rust.yml` runs the release suite, the crate-scoped cargo-deny policy and the independent vector checker. Workspace test, build, formatting and clippy jobs also include this member.

Every quorum signature and member signature produced by the test suite is verified by three FIPS 204 implementations: `ml-dsa`, `libcrux-ml-dsa` and `fips204`. The eight-generation chain test (`chain.rs`) runs genesis, reshares, a refresh and re-keys with real ceremonies, carrying escrowed keys forward, with one durable share store per node for installation, activation, retirement and restart.

**Assembly check.** The secret-dependent paths in `lattice`, `mldsa_thresh` and `escrow` use no hardware division, square root or integer-to-float conversion. To inspect the release assembly:

```sh
cargo rustc --locked -p tinycloud-threshold --release --lib -- --emit=asm
```

## Vectors

`vectors/v2/` holds ten JSON documents of public test values; every seed in them is fixed test material. The Rust tests in `src/vectors.rs` regenerate nine of them and compare every byte. Documents built from full ceremonies are compared in optimized builds. To update them deliberately:

```sh
TC_THRESHOLD_REGEN_V2_VECTORS=1 cargo test --locked -p tinycloud-threshold --release --lib vectors::
```

`mldsa65-acvp.json` holds published FIPS 204 answers. `xwing-hpke.json` holds the published X-Wing answers together with generated HPKE, key-refusal and Direct escrow envelope sections.

`vectors/check/` is a separate Bun program that checks the documents against SPEC.md with `@noble/post-quantum`, `@noble/hashes` and `@noble/ciphers`, without the Rust implementation. It recomputes primitives, HPKE sealing, key ceremony openings and the lattice relation, escrow envelopes and their migration, and signing round openings, and verifies every signature and lineage rule. The combined quorum signatures are verified, not recomputed. See [vectors/check/README.md](vectors/check/README.md).

## Fuzzing

`fuzz/` has cargo-fuzz targets for the decoders, DKG transcript replay, escrow unwrap and signature combination.

## Dependencies and licence

This crate uses the workspace's [TinyCloud EGPL v1.5](../LICENSE.md) through `license-file`. Production dependencies: `ml-dsa`, `hpke`, `sha2`, `shake`, `subtle`, `zeroize`, `rand_core`, `thiserror` and, on Unix, `libc`. Development dependencies: `libcrux-ml-dsa`, `fips204`, `proptest`, `rand_chacha`, `serde`, `serde_json` and `hex`.

The crate-scoped `deny.toml` includes development and build dependencies. It allows Apache-2.0, MIT, BSD-3-Clause, ISC and Unicode-3.0, with a hash-pinned EGPL clarification and exception for this crate only. Registry sources are restricted to crates.io.
