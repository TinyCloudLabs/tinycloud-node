import { expect, test } from "bun:test";
import { clz64, gaussianPairQ45, isqrt, negLnU1Q60, sinCosU2Q60, tableDrift } from "./fixed.ts";

const Q60 = 2 ** 60;

test("tabulated constants match their definitions", () => {
  expect(tableDrift()).toBeLessThan(1024);
});

test("leading-zero count", () => {
  for (let s = 0n; s < 64n; s++) expect(clz64(1n << s)).toBe(63 - Number(s));
  expect(clz64((1n << 64n) - 1n)).toBe(0);
});

test("integer square root", () => {
  for (const x of [0n, 1n, 2n, 3n, 4n, 99n, (1n << 100n) + 7n, (1n << 128n) - 1n]) {
    const r = isqrt(x);
    expect(r * r <= x && (r + 1n) * (r + 1n) > x).toBe(true);
  }
});

test("logarithm accuracy and range", () => {
  for (const u1 of [1n, 2n, 1n << 32n, 1n << 63n, (1n << 64n) - 1n, 0x0123456789abcdefn]) {
    const exact = -Math.log(Number(u1) / 2 ** 64);
    expect(Math.abs(Number(negLnU1Q60(u1)) / Q60 - exact)).toBeLessThan(1e-12);
  }
  expect(negLnU1Q60(1n) < 45n * (1n << 60n)).toBe(true);
});

test("sine and cosine accuracy", () => {
  for (let k = 0n; k < 64n; k++) {
    const u2 = (k * ((1n << 64n) / 64n) + 12345n) % (1n << 64n);
    const angle = (2 * Math.PI * Number(u2)) / 2 ** 64;
    const [c, s] = sinCosU2Q60(u2);
    expect(Math.abs(Number(c) / Q60 - Math.cos(angle))).toBeLessThan(1e-12);
    expect(Math.abs(Number(s) / Q60 - Math.sin(angle))).toBeLessThan(1e-12);
  }
});

test("Gaussian pair radius", () => {
  const [g0, g1] = gaussianPairQ45(1n << 63n, 0n);
  expect(g1).toBe(0n);
  expect(Math.abs(Number(g0) / 2 ** 45 - Math.sqrt(2 * Math.log(2)))).toBeLessThan(1e-9);
});
