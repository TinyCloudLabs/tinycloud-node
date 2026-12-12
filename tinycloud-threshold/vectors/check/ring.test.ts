import { expect, test } from "bun:test";
import { shake256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { concat, u8 } from "./bytes.ts";
import { expandA, packVector, publicVector, unpackVector, verifyingKey } from "./ring.ts";

test("the key relation reproduces FIPS 204 key generation", () => {
  for (const tag of [0, 1, 0x42, 0xff]) {
    const seed = new Uint8Array(32).fill(tag);
    const expanded = shake256(concat(seed, u8(6), u8(5)), { dkLen: 128 });
    const rho = expanded.slice(0, 32);
    const t = publicVector(expandA(rho), expanded.slice(32, 96));
    expect(verifyingKey(rho, t)).toEqual(ml_dsa65.keygen(seed).publicKey);
    expect(unpackVector(packVector(t))).toEqual(t);
  }
});

test("a packed coefficient at q is refused", () => {
  const packed = new Uint8Array(4416);
  packed.set([0x01, 0xe0, 0x7f]);
  expect(() => unpackVector(packed)).toThrow("coefficient range");
});
