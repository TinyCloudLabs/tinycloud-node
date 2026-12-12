// Integer reference for the SPEC.md §4.3 fixed-point Gaussian sampler.
// All arithmetic is BigInt with explicit two's-complement wrapping.

const i64 = (x: bigint) => BigInt.asIntN(64, x);
const u64 = (x: bigint) => BigInt.asUintN(64, x);
const i128 = (x: bigint) => BigInt.asIntN(128, x);
const u128 = (x: bigint) => BigInt.asUintN(128, x);

const SCALE60 = 1n << 60n;
const LN2_Q60 = 799_144_290_325_165_979n;
const PI_OVER_4_Q60 = 905_502_432_259_640_355n;
const Q60 = 2 ** 60;

function roundQ60(x: number): bigint {
  // Constants are rebuilt from their definitions and checked against SPEC.md.
  return BigInt(Math.round(x * Q60));
}

/** `round(2^60 * 32 / (33 + 2j))` and `round(2^60 * ln((33 + 2j) / 32))`, per SPEC.md §4.3. */
export const INV_C_Q60: readonly bigint[] = [
  1_117_984_489_315_730_401n, 1_054_099_661_354_831_521n, 997_121_301_281_597_385n,
  945_986_875_574_848_801n, 899_841_174_327_295_201n, 857_988_096_451_607_052n,
  819_855_292_164_868_961n, 784_967_832_923_810_707n, 752_928_329_539_165_372n,
  723_401_728_380_766_730n, 696_103_549_951_303_835n, 670_790_693_589_438_241n,
  647_254_178_024_896_548n, 625_313_358_430_832_258n, 604_811_281_105_231_201n,
  585_610_922_974_906_401n,
];
export const LN_C_Q60: readonly bigint[] = [
  35_477_307_009_321_985n, 103_315_784_827_581_626n, 167_383_461_231_764_586n,
  228_077_553_649_899_151n, 285_735_642_984_858_962n, 340_647_044_887_039_015n,
  393_061_593_610_613_396n, 443_196_514_296_174_253n, 491_241_862_131_341_475n,
  537_364_872_706_467_888n, 581_713_475_075_080_035n, 624_419_153_753_339_093n,
  665_599_299_288_599_926n, 705_359_153_292_709_077n, 743_793_429_105_827_201n,
  780_987_670_914_373_246n,
];

function factorial(k: number): bigint {
  let f = 1n;
  for (let i = 2n; i <= BigInt(k); i++) f *= i;
  return f;
}

/** Nearest integer to `num / den` for positive operands. */
function roundDiv(num: bigint, den: bigint): bigint {
  return (2n * num + den) / (2n * den);
}

const TAYLOR_Q60_DESC = [9, 8, 7, 6, 5, 4, 3, 2, 1].map((k) => roundDiv(SCALE60, BigInt(k)));
const SIN_Q60_DESC = [15, 13, 11, 9, 7, 5, 3, 1].map((k) => roundDiv(SCALE60, factorial(k)));
const COS_Q60_DESC = [16, 14, 12, 10, 8, 6, 4, 2, 0].map((k) => roundDiv(SCALE60, factorial(k)));

/** Float cross-check of the tabulated constants (exact to the nearest unit is not required here). */
export function tableDrift(): number {
  let worst = 0;
  for (let j = 0; j < 16; j++) {
    const inv = roundQ60(32 / (33 + 2 * j));
    const ln = roundQ60(Math.log((33 + 2 * j) / 32));
    worst = Math.max(
      worst,
      Math.abs(Number(inv - INV_C_Q60[j]!)),
      Math.abs(Number(ln - LN_C_Q60[j]!)),
    );
  }
  return worst;
}

function mulQ60(a: bigint, b: bigint): bigint {
  return i64(i128(a * b) >> 60n);
}

function mask(bit: bigint): bigint {
  return (bit & 1n) === 1n ? (1n << 64n) - 1n : 0n;
}

export function clz64(x: bigint): number {
  check64(x);
  let n = 0n;
  let v = x;
  for (const s of [32n, 16n, 8n, 4n, 2n, 1n]) {
    const m = mask(v >> (64n - s) === 0n ? 1n : 0n);
    n |= s & m;
    v = (u64(v << s) & m) | (v & ~m & ((1n << 64n) - 1n));
  }
  return Number(n);
}

function check64(x: bigint): void {
  if (x < 0n || x >= 1n << 64n) throw new RangeError("u64 out of range");
}

/** `-ln(u1 / 2^64)` at scale `2^60`. */
export function negLnU1Q60(u1: bigint): bigint {
  const lz = clz64(u1);
  const mQ60 = i64(u64(u1 << BigInt(lz)) >> 3n);
  const bucket = Number((mQ60 >> 56n) & 0xfn);
  const invC = INV_C_Q60[bucket]!;
  const lnC = LN_C_Q60[bucket]!;
  const r = i64(mulQ60(mQ60, invC) - SCALE60);
  let p = 0n;
  for (const coeff of TAYLOR_Q60_DESC) p = i64(coeff - mulQ60(r, p));
  const ln1p = mulQ60(r, p);
  return i128(BigInt(lz + 1) * LN2_Q60 - i64(lnC + ln1p));
}

/** `(cos, sin)` of `2 pi u2 / 2^64` at scale `2^60`. */
export function sinCosU2Q60(u2: bigint): [bigint, bigint] {
  check64(u2);
  const octant = (u2 >> 61n) & 7n;
  const low = u2 & ((1n << 61n) - 1n);
  const mirrored = u64((1n << 61n) - low);
  const odd = mask(octant);
  const rem = (mirrored & odd) | (low & ~odd & ((1n << 64n) - 1n));
  const t = i64(u128(rem * PI_OVER_4_Q60) >> 61n);
  const t2 = mulQ60(t, t);
  let s = 0n;
  for (const coeff of SIN_Q60_DESC) s = i64(coeff - mulQ60(t2, s));
  const sin = mulQ60(t, s);
  let cos = 0n;
  for (const coeff of COS_Q60_DESC) cos = i64(coeff - mulQ60(t2, cos));
  const swap = i64(mask((octant + 1n) >> 1n));
  const negSin = i64(mask(octant >> 2n));
  const negCos = i64(mask(u64(octant + 2n) >> 2n));
  const s1 = (cos & swap) | (sin & ~swap);
  const c1 = (sin & swap) | (cos & ~swap);
  return [i64((c1 ^ negCos) - negCos), i64((s1 ^ negSin) - negSin)];
}

/** `floor(sqrt(x))`. */
export function isqrt(x: bigint): bigint {
  if (x < 2n) return x;
  let r = BigInt(Math.floor(Math.sqrt(Number(x))));
  while (r * r > x) r -= 1n;
  while ((r + 1n) * (r + 1n) <= x) r += 1n;
  return r;
}

/** Two standard Gaussians at scale `2^45` from `(u1, u2)`. */
export function gaussianPairQ45(u1: bigint, u2: bigint): [bigint, bigint] {
  const negLn = negLnU1Q60(u1 | 1n);
  const nonneg = negLn & ~(negLn >> 127n);
  const radSq = u128(u128(nonneg) * 2n);
  const rad = i128(isqrt(u128(radSq << 30n)));
  const [cos, sin] = sinCosU2Q60(u2);
  return [i64(i128(rad * cos) >> 60n), i64(i128(rad * sin) >> 60n)];
}
