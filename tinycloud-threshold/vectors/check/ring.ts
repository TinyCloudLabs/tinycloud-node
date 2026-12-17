// ML-DSA-65 key relation `t = A·s1 + s2` from FIPS 204, for public fixture seeds.
import { shake128, shake256 } from "@noble/hashes/sha3.js";
import { check, concat, domain, taggedXof, u8 } from "./bytes.ts";

const Q = 8380417;
const N = 256;
const K = 6;
const L = 5;
const D = 13;
const ETA = 4;
export const VECK_BYTES = (K * N * 23) / 8;
export const VECL_BYTES = (L * N * 23) / 8;

/** Coefficients in `[0, q)`. Products stay below 2^46, so doubles are exact. */
export type Poly = number[];

function brv8(x: number): number {
  let r = 0;
  for (let i = 0; i < 8; i++) r |= ((x >> i) & 1) << (7 - i);
  return r;
}

function pow(base: number, exp: number): number {
  let r = 1;
  for (let b = base, e = exp; e > 0; e >>= 1, b = (b * b) % Q) if (e & 1) r = (r * b) % Q;
  return r;
}

const ZETAS = Array.from({ length: N }, (_, i) => pow(1753, brv8(i)));

function ntt(p: Poly): Poly {
  const w = p.slice();
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[++m]!;
      for (let j = start; j < start + len; j++) {
        const t = (z * w[j + len]!) % Q;
        w[j + len] = (w[j]! - t + Q) % Q;
        w[j] = (w[j]! + t) % Q;
      }
    }
  }
  return w;
}

function invNtt(p: Poly): Poly {
  const w = p.slice();
  let m = N;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = Q - ZETAS[--m]!;
      for (let j = start; j < start + len; j++) {
        const t = w[j]!;
        w[j] = (t + w[j + len]!) % Q;
        w[j + len] = (z * ((t - w[j + len]! + Q) % Q)) % Q;
      }
    }
  }
  const f = pow(N, Q - 2);
  return w.map((c) => (c * f) % Q);
}

function add(a: Poly, b: Poly): Poly {
  return a.map((c, i) => (c + b[i]!) % Q);
}

/** `ExpandA(ρ)`, in the NTT domain. */
export function expandA(rho: Uint8Array): Poly[][] {
  return Array.from({ length: K }, (_, r) =>
    Array.from({ length: L }, (_, s) => {
      const stream = shake128(concat(rho, u8(s), u8(r)), { dkLen: 168 * 8 });
      const out: Poly = [];
      for (let i = 0; out.length < N; i += 3) {
        check(i + 2 < stream.length, "matrix stream length");
        const c = stream[i]! | (stream[i + 1]! << 8) | ((stream[i + 2]! & 0x7f) << 16);
        if (c < Q) out.push(c);
      }
      return out;
    }),
  );
}

/** `ExpandS(ρ')`: five `s1` and six `s2` polynomials. */
function expandS(rhoPrime: Uint8Array): Poly[] {
  return Array.from({ length: L + K }, (_, r) => {
    const stream = shake256(concat(rhoPrime, u8(r), u8(0)), { dkLen: 136 * 6 });
    const out: Poly = [];
    for (let i = 0; out.length < N; i++) {
      check(i < stream.length, "secret stream length");
      for (const half of [stream[i]! & 15, stream[i]! >> 4]) {
        if (half < 9 && out.length < N) out.push((ETA - half + Q) % Q);
      }
    }
    return out;
  });
}

/** `A·s1 + s2` for the FIPS 204 secret stream `ρ'`. */
export function publicVector(aHat: Poly[][], rhoPrime: Uint8Array): Poly[] {
  const s = expandS(rhoPrime);
  const s1 = s.slice(0, L).map(ntt);
  return aHat.map((row, r) => {
    let acc: Poly = new Array<number>(N).fill(0);
    for (const [j, a] of row.entries()) acc = add(acc, a.map((c, i) => (c * s1[j]![i]!) % Q));
    return add(invNtt(acc), s[L + r]!);
  });
}

/** `t_U` of a subset seed (SPEC.md §4). */
export function subsetPublic(aHat: Poly[][], seed: Uint8Array): Poly[] {
  return publicVector(aHat, taggedXof(domain("SUBSET-SEED"), 64, seed));
}

export function sumVectors(vectors: Poly[][]): Poly[] {
  return vectors.reduce((acc, v) => acc.map((p, i) => add(p, v[i]!)));
}

function pack(coefficients: number[], bits: number): Uint8Array {
  const out = new Uint8Array((coefficients.length * bits) / 8);
  let at = 0;
  for (const c of coefficients) {
    for (let b = 0; b < bits; b++, at++) if ((c >> b) & 1) out[at >> 3]! |= 1 << (at & 7);
  }
  return out;
}

/** Six polynomials at 23 bits per coefficient. */
export function packVector(v: Poly[]): Uint8Array {
  return pack(v.flat(), 23);
}

export function unpackVector(bytes: Uint8Array): Poly[] {
  check(bytes.length === VECK_BYTES, "packed vector length");
  return Array.from({ length: K }, (_, p) =>
    Array.from({ length: N }, (_, i) => {
      let c = 0;
      const start = (p * N + i) * 23;
      for (let b = 0; b < 23; b++) c |= ((bytes[(start + b) >> 3]! >> ((start + b) & 7)) & 1) << b;
      check(c < Q, "coefficient range");
      return c;
    }),
  );
}

/** `pkEncode(ρ, t1)` with `t1 = Power2Round(t)`. */
export function verifyingKey(rho: Uint8Array, t: Poly[]): Uint8Array {
  const half = 1 << (D - 1);
  return concat(rho, pack(t.flat().map((c) => (c + half - 1) >> D), 10));
}
