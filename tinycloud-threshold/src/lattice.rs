//! FIPS 204 ML-DSA-65 ring arithmetic, encodings and the fixed-point
//! hyperball sampler used by threshold signing.
//!
//! Every routine that touches secret values runs in time independent of
//! those values: reductions use masks, table lookups scan the whole table,
//! and square roots and divisions use fixed-iteration restoring loops. No
//! floating-point and no hardware division instructions are used.

use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::dst::HYPERBALL;

/// The ML-DSA modulus `q = 2^23 - 2^13 + 1`.
pub const Q: u32 = 8_380_417;
/// Polynomial degree.
pub const N: usize = 256;
/// Rows of the public matrix.
pub const K_DIM: usize = 6;
/// Columns of the public matrix.
pub const L_DIM: usize = 5;
/// Secret coefficient bound.
pub const ETA: u32 = 4;
/// Nonzero challenge coefficients.
pub const TAU: usize = 49;
/// `tau * eta`.
pub const BETA: u32 = 196;
/// Dropped bits of `t`.
pub const D: u32 = 13;
/// Response coefficient range.
pub const GAMMA1: u32 = 1 << 19;
/// Low-order rounding range.
pub const GAMMA2: u32 = 261_888;
/// `2 * gamma2`.
pub const ALPHA: u32 = 523_776;
/// Maximum hint weight.
pub const OMEGA: usize = 55;
/// Challenge seed length.
pub const CTILDE_LEN: usize = 48;
/// Encoded public key length.
pub const PK_LEN: usize = 1_952;
/// Encoded signature length.
pub const SIG_LEN: usize = 3_309;
/// One polynomial packed at 23 bits per coefficient.
pub const POLY_Q_BYTES: usize = 736;
/// A length-`k` vector packed at 23 bits per coefficient.
pub const VECK_Q_BYTES: usize = 4_416;
/// A length-`l` vector packed at 23 bits per coefficient.
pub const VECL_Q_BYTES: usize = 3_680;
/// Encoded `w1` length.
pub const W1_BYTES: usize = 768;
/// Public-key hash length.
pub const TR_LEN: usize = 64;
/// Message representative length.
pub const MU_LEN: usize = 64;
/// Coordinates of the `(y, e)` hyperball.
pub const BALL_DIM: usize = 2_816;
/// Coordinates belonging to `y`.
pub const Y_DIM: usize = 1_280;
const GAUSSIAN_PAIRS: usize = 1_409;
const HINT_BYTES: usize = 61;
const T1_POLY_BYTES: usize = 320;

const QINV_NEG: u32 = 4_236_238_847;
const R2_MOD_Q: u32 = 2_365_951;
const INV_N_MONT: u32 = 16_382;

/// `1753^brv(k) * 2^32 mod q` for `k = 0..256`.
const ZETAS_MONT: [u32; N] = [
    4193792, 25847, 5771523, 7861508, 237124, 7602457, 7504169, 466468, 1826347, 2353451, 8021166,
    6288512, 3119733, 5495562, 3111497, 2680103, 2725464, 1024112, 7300517, 3585928, 7830929,
    7260833, 2619752, 6271868, 6262231, 4520680, 6980856, 5102745, 1757237, 8360995, 4010497,
    280005, 2706023, 95776, 3077325, 3530437, 6718724, 4788269, 5842901, 3915439, 4519302, 5336701,
    3574422, 5512770, 3539968, 8079950, 2348700, 7841118, 6681150, 6736599, 3505694, 4558682,
    3507263, 6239768, 6779997, 3699596, 811944, 531354, 954230, 3881043, 3900724, 5823537, 2071892,
    5582638, 4450022, 6851714, 4702672, 5339162, 6927966, 3475950, 2176455, 6795196, 7122806,
    1939314, 4296819, 7380215, 5190273, 5223087, 4747489, 126922, 3412210, 7396998, 2147896,
    2715295, 5412772, 4686924, 7969390, 5903370, 7709315, 7151892, 8357436, 7072248, 7998430,
    1349076, 1852771, 6949987, 5037034, 264944, 508951, 3097992, 44288, 7280319, 904516, 3958618,
    4656075, 8371839, 1653064, 5130689, 2389356, 8169440, 759969, 7063561, 189548, 4827145,
    3159746, 6529015, 5971092, 8202977, 1315589, 1341330, 1285669, 6795489, 7567685, 6940675,
    5361315, 4499357, 4751448, 3839961, 2091667, 3407706, 2316500, 3817976, 5037939, 2244091,
    5933984, 4817955, 266997, 2434439, 7144689, 3513181, 4860065, 4621053, 7183191, 5187039,
    900702, 1859098, 909542, 819034, 495491, 6767243, 8337157, 7857917, 7725090, 5257975, 2031748,
    3207046, 4823422, 7855319, 7611795, 4784579, 342297, 286988, 5942594, 4108315, 3437287,
    5038140, 1735879, 203044, 2842341, 2691481, 5790267, 1265009, 4055324, 1247620, 2486353,
    1595974, 4613401, 1250494, 2635921, 4832145, 5386378, 1869119, 1903435, 7329447, 7047359,
    1237275, 5062207, 6950192, 7929317, 1312455, 3306115, 6417775, 7100756, 1917081, 5834105,
    7005614, 1500165, 777191, 2235880, 3406031, 7838005, 5548557, 6709241, 6533464, 5796124,
    4656147, 594136, 4603424, 6366809, 2432395, 2454455, 8215696, 1957272, 3369112, 185531,
    7173032, 5196991, 162844, 1616392, 3014001, 810149, 1652634, 4686184, 6581310, 5341501,
    3523897, 3866901, 269760, 2213111, 7404533, 1717735, 472078, 7953734, 1723600, 6577327,
    1910376, 6712985, 7276084, 8119771, 4546524, 5441381, 6144432, 7959518, 6094090, 183443,
    7403526, 1612842, 4834730, 7826001, 3919660, 8332111, 7018208, 3937738, 1400424, 7534263,
    1976782,
];

/// A polynomial with coefficients in `[0, q)`.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub(crate) struct Poly(pub(crate) [u32; N]);

impl Default for Poly {
    fn default() -> Self {
        Self([0; N])
    }
}

impl core::fmt::Debug for Poly {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Poly(..)")
    }
}

/// A vector of `l` polynomials.
pub(crate) type VecL = [Poly; L_DIM];
/// A vector of `k` polynomials.
pub(crate) type VecK = [Poly; K_DIM];
/// The expanded public matrix in the NTT domain.
pub(crate) type Matrix = [[Poly; L_DIM]; K_DIM];

pub(crate) fn zero_vec<const M: usize>() -> [Poly; M] {
    core::array::from_fn(|_| Poly::default())
}

// ---------------------------------------------------------------- field

/// `x - q` if `x >= q`, for `x < 2q`.
#[inline(always)]
fn reduce_once(x: u32) -> u32 {
    let r = x.wrapping_sub(Q);
    let mask = 0u32.wrapping_sub(r.wrapping_shr(31));
    r.wrapping_add(Q & mask)
}

#[inline(always)]
pub(crate) fn add_mod(a: u32, b: u32) -> u32 {
    reduce_once(a.wrapping_add(b))
}

#[inline(always)]
pub(crate) fn sub_mod(a: u32, b: u32) -> u32 {
    reduce_once(a.wrapping_add(Q).wrapping_sub(b))
}

#[inline(always)]
pub(crate) fn neg_mod(a: u32) -> u32 {
    sub_mod(0, a)
}

/// Montgomery reduction of `x < q * 2^32` to `x * 2^-32 mod q`.
#[inline(always)]
fn mont_reduce(x: u64) -> u32 {
    let m = (x as u32).wrapping_mul(QINV_NEG);
    let t = x
        .wrapping_add(u64::from(m).wrapping_mul(u64::from(Q)))
        .wrapping_shr(32);
    reduce_once(t as u32)
}

#[inline(always)]
fn mont_mul(a: u32, b: u32) -> u32 {
    mont_reduce(u64::from(a).wrapping_mul(u64::from(b)))
}

/// `a * b mod q` for `a, b < q`.
#[inline(always)]
pub(crate) fn mul_mod(a: u32, b: u32) -> u32 {
    mont_mul(mont_mul(a, b), R2_MOD_Q)
}

/// Map a signed value with `|x| < q` into `[0, q)`.
#[inline(always)]
pub(crate) fn from_signed(x: i64) -> u32 {
    let mask = x.wrapping_shr(63);
    let lifted = x.wrapping_add(i64::from(Q) & mask);
    reduce_once(lifted as u32)
}

/// Centered representative in `[-(q-1)/2, (q-1)/2]`.
#[inline(always)]
pub(crate) fn center_mod_q(u: u32) -> i64 {
    let half = (Q.wrapping_sub(1)).wrapping_shr(1);
    let above = u64::from(half.wrapping_sub(u).wrapping_shr(31) & 1);
    i64::from(u).wrapping_sub((above.wrapping_mul(u64::from(Q))) as i64)
}

/// Half-up rounding of a Q.16 fixed-point value.
#[inline(always)]
pub(crate) fn round_q16(v: i64) -> i64 {
    v.wrapping_add(32_768).wrapping_shr(16)
}

// ---------------------------------------------------------------- polys

impl Poly {
    pub(crate) fn add_assign(&mut self, other: &Poly) {
        for (a, b) in self.0.iter_mut().zip(other.0.iter()) {
            *a = add_mod(*a, *b);
        }
    }

    pub(crate) fn sub_assign(&mut self, other: &Poly) {
        for (a, b) in self.0.iter_mut().zip(other.0.iter()) {
            *a = sub_mod(*a, *b);
        }
    }

    /// Pointwise product of two NTT-domain polynomials.
    pub(crate) fn pointwise(&self, other: &Poly) -> Poly {
        let mut out = Poly::default();
        for ((o, a), b) in out.0.iter_mut().zip(self.0.iter()).zip(other.0.iter()) {
            *o = mul_mod(*a, *b);
        }
        out
    }

    /// Forward NTT (FIPS 204 Algorithm 41).
    pub(crate) fn ntt(&mut self) {
        let mut zetas = ZETAS_MONT.iter().skip(1).copied();
        ntt_level::<128, 256>(&mut self.0, &mut zetas);
        ntt_level::<64, 128>(&mut self.0, &mut zetas);
        ntt_level::<32, 64>(&mut self.0, &mut zetas);
        ntt_level::<16, 32>(&mut self.0, &mut zetas);
        ntt_level::<8, 16>(&mut self.0, &mut zetas);
        ntt_level::<4, 8>(&mut self.0, &mut zetas);
        ntt_level::<2, 4>(&mut self.0, &mut zetas);
        ntt_level::<1, 2>(&mut self.0, &mut zetas);
    }

    /// Inverse NTT (FIPS 204 Algorithm 42).
    pub(crate) fn inv_ntt(&mut self) {
        let mut zetas = ZETAS_MONT.iter().skip(1).rev().map(|z| neg_mod(*z));
        inv_ntt_level::<1, 2>(&mut self.0, &mut zetas);
        inv_ntt_level::<2, 4>(&mut self.0, &mut zetas);
        inv_ntt_level::<4, 8>(&mut self.0, &mut zetas);
        inv_ntt_level::<8, 16>(&mut self.0, &mut zetas);
        inv_ntt_level::<16, 32>(&mut self.0, &mut zetas);
        inv_ntt_level::<32, 64>(&mut self.0, &mut zetas);
        inv_ntt_level::<64, 128>(&mut self.0, &mut zetas);
        inv_ntt_level::<128, 256>(&mut self.0, &mut zetas);
        for a in self.0.iter_mut() {
            *a = mont_mul(INV_N_MONT, *a);
        }
    }

    /// Infinity norm of the centered representatives.
    pub(crate) fn inf_norm(&self) -> u32 {
        self.0
            .iter()
            .map(|c| center_mod_q(*c).unsigned_abs() as u32)
            .fold(0, ct_max_u32)
    }
}

#[inline(always)]
fn ct_max_u32(a: u32, b: u32) -> u32 {
    let (_, borrow) = a.overflowing_sub(b);
    u32::conditional_select(&a, &b, subtle::Choice::from(u8::from(borrow)))
}

fn ntt_level<const LEN: usize, const STEP: usize>(
    coeffs: &mut [u32; N],
    zetas: &mut impl Iterator<Item = u32>,
) {
    for chunk in coeffs.chunks_exact_mut(STEP) {
        let zeta = zetas.next().unwrap_or(0);
        let (lo, hi) = chunk.split_at_mut(LEN);
        for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
            let t = mont_mul(zeta, *b);
            *b = sub_mod(*a, t);
            *a = add_mod(*a, t);
        }
    }
}

fn inv_ntt_level<const LEN: usize, const STEP: usize>(
    coeffs: &mut [u32; N],
    zetas: &mut impl Iterator<Item = u32>,
) {
    for chunk in coeffs.chunks_exact_mut(STEP) {
        let zeta = zetas.next().unwrap_or(0);
        let (lo, hi) = chunk.split_at_mut(LEN);
        for (a, b) in lo.iter_mut().zip(hi.iter_mut()) {
            let t = *a;
            *a = add_mod(t, *b);
            *b = mont_mul(zeta, sub_mod(t, *b));
        }
    }
}

pub(crate) fn vec_ntt<const M: usize>(v: &mut [Poly; M]) {
    v.iter_mut().for_each(Poly::ntt);
}

pub(crate) fn vec_inv_ntt<const M: usize>(v: &mut [Poly; M]) {
    v.iter_mut().for_each(Poly::inv_ntt);
}

pub(crate) fn vec_add_assign<const M: usize>(a: &mut [Poly; M], b: &[Poly; M]) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        x.add_assign(y);
    }
}

pub(crate) fn vec_sub_assign<const M: usize>(a: &mut [Poly; M], b: &[Poly; M]) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        x.sub_assign(y);
    }
}

/// `c * v` for an NTT-domain scalar `c_hat` and NTT-domain vector `v_hat`,
/// returned in the normal domain.
pub(crate) fn scalar_vec_mul<const M: usize>(c_hat: &Poly, v_hat: &[Poly; M]) -> [Poly; M] {
    let mut out: [Poly; M] = zero_vec();
    for (o, v) in out.iter_mut().zip(v_hat.iter()) {
        *o = c_hat.pointwise(v);
        o.inv_ntt();
    }
    out
}

/// `A * v` for an NTT-domain vector, returned in the normal domain.
pub(crate) fn mat_vec(a_hat: &Matrix, v_hat: &VecL) -> VecK {
    let mut out: VecK = zero_vec();
    for (o, row) in out.iter_mut().zip(a_hat.iter()) {
        for (a, v) in row.iter().zip(v_hat.iter()) {
            o.add_assign(&a.pointwise(v));
        }
        o.inv_ntt();
    }
    out
}

pub(crate) fn vec_inf_norm<const M: usize>(v: &[Poly; M]) -> u32 {
    v.iter().map(Poly::inf_norm).fold(0, ct_max_u32)
}

// ---------------------------------------------------------------- hashing

/// FIPS 204 `H`: SHAKE256 over the concatenated parts.
pub(crate) fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::default();
    for part in parts {
        xof.update(part);
    }
    xof.finalize_xof().read(out);
}

/// `tr = H(pk, 64)`.
pub(crate) fn public_key_hash(pk: &[u8; PK_LEN]) -> [u8; TR_LEN] {
    let mut tr = [0u8; TR_LEN];
    shake256(&[pk], &mut tr);
    tr
}

/// Pure ML-DSA message representative `H(tr || 0 || |ctx| || ctx || M, 64)`.
/// The caller bounds `ctx` to 255 bytes.
pub(crate) fn message_representative(tr: &[u8; TR_LEN], ctx: &[u8], msg: &[u8]) -> [u8; MU_LEN] {
    let ctx_len = u8::try_from(ctx.len()).unwrap_or(u8::MAX);
    let mut mu = [0u8; MU_LEN];
    shake256(&[tr, &[0, ctx_len], ctx, msg], &mut mu);
    mu
}

/// `c_tilde = H(mu || w1Encode(w1), 48)`.
pub(crate) fn challenge_seed(mu: &[u8; MU_LEN], w1: &[u8; W1_BYTES]) -> [u8; CTILDE_LEN] {
    let mut out = [0u8; CTILDE_LEN];
    shake256(&[mu, w1], &mut out);
    out
}

// ---------------------------------------------------------------- sampling

/// FIPS 204 Algorithm 30 `RejNTTPoly` from a 34-byte seed.
fn rej_ntt_poly(seed: &[u8; 34]) -> Poly {
    let mut xof = Shake128::default();
    xof.update(seed);
    let mut reader = xof.finalize_xof();
    let mut poly = Poly::default();
    for slot in poly.0.iter_mut() {
        loop {
            let mut b = [0u8; 3];
            reader.read(&mut b);
            let [b0, b1, b2] = b;
            let v = u32::from(b0)
                | u32::from(b1).wrapping_shl(8)
                | u32::from(b2 & 0x7f).wrapping_shl(16);
            if v < Q {
                *slot = v;
                break;
            }
        }
    }
    poly
}

/// FIPS 204 Algorithm 32 `ExpandA`.
pub(crate) fn expand_a(rho: &[u8; 32]) -> Box<Matrix> {
    let mut a: Box<Matrix> = Box::new(core::array::from_fn(|_| zero_vec()));
    for (r, row) in (0u8..).zip(a.iter_mut()) {
        for (s, entry) in (0u8..).zip(row.iter_mut()) {
            let mut seed = [0u8; 34];
            let (head, tail) = seed.split_at_mut(32);
            head.copy_from_slice(rho);
            tail.copy_from_slice(&[s, r]);
            *entry = rej_ntt_poly(&seed);
        }
    }
    a
}

/// FIPS 204 Algorithm 31 `RejBoundedPoly` for `eta = 4`.
fn rej_bounded_poly(rho_prime: &[u8; 64], nonce: u16) -> Poly {
    let mut xof = Shake256::default();
    xof.update(rho_prime);
    xof.update(&nonce.to_le_bytes());
    let mut reader = xof.finalize_xof();
    let mut poly = Poly::default();
    let mut slots = poly.0.iter_mut();
    let mut pending = slots.next();
    while pending.is_some() {
        let mut byte = [0u8; 1];
        reader.read(&mut byte);
        let [b] = byte;
        for z in [b & 0x0f, b.wrapping_shr(4)] {
            if z < 9 {
                if let Some(slot) = pending.take() {
                    *slot = reduce_once(Q.wrapping_add(ETA).wrapping_sub(u32::from(z)));
                    pending = slots.next();
                }
            }
        }
    }
    poly
}

/// FIPS 204 Algorithm 33 `ExpandS`.
pub(crate) fn expand_s(rho_prime: &[u8; 64]) -> (VecL, VecK) {
    let mut s1: VecL = zero_vec();
    let mut s2: VecK = zero_vec();
    for (r, p) in (0u16..).zip(s1.iter_mut()) {
        *p = rej_bounded_poly(rho_prime, r);
    }
    for (r, p) in (5u16..).zip(s2.iter_mut()) {
        *p = rej_bounded_poly(rho_prime, r);
    }
    (s1, s2)
}

/// FIPS 204 Algorithm 29 `SampleInBall`.
pub(crate) fn sample_in_ball(c_tilde: &[u8; CTILDE_LEN]) -> Poly {
    let mut xof = Shake256::default();
    xof.update(c_tilde);
    let mut reader = xof.finalize_xof();
    let mut sign_bytes = [0u8; 8];
    reader.read(&mut sign_bytes);
    let signs = u64::from_le_bytes(sign_bytes);
    let mut c = Poly::default();
    for (k, i) in (0u32..).zip((N.saturating_sub(TAU))..N) {
        let j = loop {
            let mut byte = [0u8; 1];
            reader.read(&mut byte);
            let [j] = byte;
            if usize::from(j) <= i {
                break usize::from(j);
            }
        };
        let cj = c.0.get(j).copied().unwrap_or(0);
        if let Some(ci) = c.0.get_mut(i) {
            *ci = cj;
        }
        let negative = signs.wrapping_shr(k) & 1 == 1;
        if let Some(slot) = c.0.get_mut(j) {
            *slot = if negative { Q.wrapping_sub(1) } else { 1 };
        }
    }
    c
}

// ---------------------------------------------------------------- rounding

/// FIPS 204 Algorithm 35 `Power2Round`, returning `t1`.
pub(crate) fn power2round_high(t: u32) -> u32 {
    t.wrapping_add((1 << (D - 1)) - 1).wrapping_shr(D)
}

/// FIPS 204 Algorithm 36 `Decompose` for `gamma2 = (q-1)/32`, without
/// division: returns `(r1, r0)` with `r1` in `0..16`.
pub(crate) fn decompose(r: u32) -> (u32, i32) {
    let mut r1 = r.wrapping_add(127).wrapping_shr(7);
    r1 = r1.wrapping_mul(1025).wrapping_add(1 << 21).wrapping_shr(22);
    r1 &= 15;
    let mut r0 = (r as i32).wrapping_sub((r1.wrapping_mul(ALPHA)) as i32);
    let half = ((Q - 1) / 2) as i32;
    r0 = r0.wrapping_sub(half.wrapping_sub(r0).wrapping_shr(31) & (Q as i32));
    (r1, r0)
}

pub(crate) fn high_bits(r: u32) -> u32 {
    decompose(r).0
}

/// FIPS 204 Algorithm 39 `MakeHint(z, r)`: whether adding `z` to `r`
/// changes the high bits.
pub(crate) fn make_hint(z: u32, r: u32) -> u8 {
    let before = high_bits(r);
    let after = high_bits(add_mod(r, z));
    u8::from(!bool::from(before.ct_eq(&after)))
}

/// FIPS 204 Algorithm 40 `UseHint(h, r)`.
pub(crate) fn use_hint(h: u8, r: u32) -> u32 {
    let (r1, r0) = decompose(r);
    if h == 0 {
        return r1;
    }
    if r0 > 0 {
        r1.wrapping_add(1) & 15
    } else {
        r1.wrapping_sub(1) & 15
    }
}

// ---------------------------------------------------------------- packing

fn pack_bits(values: impl Iterator<Item = u32>, bits: u32, out: &mut Vec<u8>) {
    let mask = 1u64.wrapping_shl(bits).wrapping_sub(1);
    let mut acc: u64 = 0;
    let mut filled: u32 = 0;
    for v in values {
        acc |= (u64::from(v) & mask).wrapping_shl(filled);
        filled = filled.wrapping_add(bits);
        while filled >= 8 {
            out.push(acc as u8);
            acc = acc.wrapping_shr(8);
            filled = filled.wrapping_sub(8);
        }
    }
    if filled > 0 {
        out.push(acc as u8);
    }
}

fn unpack_bits(bytes: &[u8], bits: u32, out: &mut [u32]) {
    let mask = 1u64.wrapping_shl(bits).wrapping_sub(1);
    let mut acc: u64 = 0;
    let mut filled: u32 = 0;
    let mut input = bytes.iter();
    for slot in out.iter_mut() {
        while filled < bits {
            let byte = input.next().copied().unwrap_or(0);
            acc |= u64::from(byte).wrapping_shl(filled);
            filled = filled.wrapping_add(8);
        }
        *slot = (acc & mask) as u32;
        acc = acc.wrapping_shr(bits);
        filled = filled.wrapping_sub(bits);
    }
}

/// Pack coefficients in `[0, q)` at 23 bits each.
pub(crate) fn pack_poly_q_vec<const M: usize>(v: &[Poly; M], out: &mut Vec<u8>) {
    for p in v {
        pack_bits(p.0.iter().copied(), 23, out);
    }
}

/// Unpack 23-bit coefficients, rejecting any value `>= q`.
pub(crate) fn unpack_poly_q_vec<const M: usize>(bytes: &[u8]) -> Option<[Poly; M]> {
    let expected = POLY_Q_BYTES.checked_mul(M)?;
    if bytes.len() != expected {
        return None;
    }
    let mut out: [Poly; M] = zero_vec();
    for (p, chunk) in out.iter_mut().zip(bytes.chunks_exact(POLY_Q_BYTES)) {
        unpack_bits(chunk, 23, &mut p.0);
        if p.0.iter().any(|c| *c >= Q) {
            return None;
        }
    }
    Some(out)
}

/// `pkEncode(rho, t1)` (FIPS 204 Algorithm 22).
pub(crate) fn pack_pk(rho: &[u8; 32], t1: &VecK) -> [u8; PK_LEN] {
    let mut bytes = Vec::with_capacity(PK_LEN);
    bytes.extend_from_slice(rho);
    for p in t1 {
        pack_bits(p.0.iter().copied(), 10, &mut bytes);
    }
    let mut out = [0u8; PK_LEN];
    if bytes.len() == PK_LEN {
        out.copy_from_slice(&bytes);
    }
    out
}

/// `pkDecode` (FIPS 204 Algorithm 23).
pub(crate) fn unpack_pk(pk: &[u8; PK_LEN]) -> ([u8; 32], VecK) {
    let (rho_bytes, rest) = pk.split_at(32);
    let mut rho = [0u8; 32];
    rho.copy_from_slice(rho_bytes);
    let mut t1: VecK = zero_vec();
    for (p, chunk) in t1.iter_mut().zip(rest.chunks_exact(T1_POLY_BYTES)) {
        unpack_bits(chunk, 10, &mut p.0);
    }
    (rho, t1)
}

/// `w1Encode` (FIPS 204 Algorithm 28) of the high bits of `w`.
pub(crate) fn w1_encode(w: &VecK) -> [u8; W1_BYTES] {
    let mut bytes = Vec::with_capacity(W1_BYTES);
    for p in w {
        pack_bits(p.0.iter().map(|c| high_bits(*c)), 4, &mut bytes);
    }
    let mut out = [0u8; W1_BYTES];
    if bytes.len() == W1_BYTES {
        out.copy_from_slice(&bytes);
    }
    out
}

/// `sigEncode` (FIPS 204 Algorithm 26) for `z` with centered coefficients
/// in `(-gamma1, gamma1]` and a hint of weight at most `omega`.
pub(crate) fn pack_signature(
    c_tilde: &[u8; CTILDE_LEN],
    z: &VecL,
    hint: &[[u8; N]; K_DIM],
) -> Option<[u8; SIG_LEN]> {
    let mut bytes = Vec::with_capacity(SIG_LEN);
    bytes.extend_from_slice(c_tilde);
    for p in z {
        pack_bits(
            p.0.iter()
                .map(|c| (i64::from(GAMMA1).wrapping_sub(center_mod_q(*c))) as u32),
            20,
            &mut bytes,
        );
    }
    let hint_bytes = pack_hint(hint)?;
    bytes.extend_from_slice(&hint_bytes);
    let mut out = [0u8; SIG_LEN];
    if bytes.len() != SIG_LEN {
        return None;
    }
    out.copy_from_slice(&bytes);
    Some(out)
}

/// `HintBitPack` (FIPS 204 Algorithm 20); `None` if the weight exceeds omega.
pub(crate) fn pack_hint(hint: &[[u8; N]; K_DIM]) -> Option<[u8; HINT_BYTES]> {
    let mut out = [0u8; HINT_BYTES];
    let (positions, counts) = out.split_at_mut(OMEGA);
    let mut index = 0usize;
    for (row, count) in hint.iter().zip(counts.iter_mut()) {
        for (j, h) in (0u8..=255).zip(row.iter()) {
            if *h != 0 {
                let slot = positions.get_mut(index)?;
                *slot = j;
                index = index.checked_add(1)?;
            }
        }
        *count = u8::try_from(index).ok()?;
    }
    Some(out)
}

/// `HintBitUnpack` (FIPS 204 Algorithm 21) with strict canonical checks.
pub(crate) fn unpack_hint(bytes: &[u8; HINT_BYTES]) -> Option<[[u8; N]; K_DIM]> {
    let (positions, counts) = bytes.split_at(OMEGA);
    let mut hint = [[0u8; N]; K_DIM];
    let mut index = 0usize;
    for (row, count) in hint.iter_mut().zip(counts.iter()) {
        let end = usize::from(*count);
        if end < index || end > OMEGA {
            return None;
        }
        let mut previous: Option<u8> = None;
        for position in positions.get(index..end)? {
            if previous.is_some_and(|p| p >= *position) {
                return None;
            }
            previous = Some(*position);
            *row.get_mut(usize::from(*position))? = 1;
        }
        index = end;
    }
    if positions.get(index..)?.iter().any(|b| *b != 0) {
        return None;
    }
    Some(hint)
}

// ---------------------------------------------------------------- fixed point

const SCALE60: i64 = 1 << 60;
const LN2_Q60: i64 = 799_144_290_325_165_979;
const PI_OVER_4_Q60: u64 = 905_502_432_259_640_355;
/// `round(2^60 * 32 / (33 + 2j))`.
const INV_C_Q60: [i64; 16] = [
    1_117_984_489_315_730_401,
    1_054_099_661_354_831_521,
    997_121_301_281_597_385,
    945_986_875_574_848_801,
    899_841_174_327_295_201,
    857_988_096_451_607_052,
    819_855_292_164_868_961,
    784_967_832_923_810_707,
    752_928_329_539_165_372,
    723_401_728_380_766_730,
    696_103_549_951_303_835,
    670_790_693_589_438_241,
    647_254_178_024_896_548,
    625_313_358_430_832_258,
    604_811_281_105_231_201,
    585_610_922_974_906_401,
];
/// `round(2^60 * ln((33 + 2j) / 32))`.
const LN_C_Q60: [i64; 16] = [
    35_477_307_009_321_985,
    103_315_784_827_581_626,
    167_383_461_231_764_586,
    228_077_553_649_899_151,
    285_735_642_984_858_962,
    340_647_044_887_039_015,
    393_061_593_610_613_396,
    443_196_514_296_174_253,
    491_241_862_131_341_475,
    537_364_872_706_467_888,
    581_713_475_075_080_035,
    624_419_153_753_339_093,
    665_599_299_288_599_926,
    705_359_153_292_709_077,
    743_793_429_105_827_201,
    780_987_670_914_373_246,
];
/// `round(2^60 / k)` for `k = 9, 8, ..., 1`.
const TAYLOR_Q60_DESC: [i64; 9] = [
    128_102_389_400_760_775,
    144_115_188_075_855_872,
    164_703_072_086_692_425,
    192_153_584_101_141_163,
    230_584_300_921_369_395,
    288_230_376_151_711_744,
    384_307_168_202_282_325,
    576_460_752_303_423_488,
    1_152_921_504_606_846_976,
];
/// `round(2^60 / k!)` for `k = 15, 13, ..., 1`.
const SIN_Q60_DESC: [i64; 8] = [
    881_658,
    185_148_170,
    28_883_114_493,
    3_177_142_594_265,
    228_754_266_787_073,
    9_607_679_205_057_058,
    192_153_584_101_141_163,
    1_152_921_504_606_846_976,
];
/// `round(2^60 / k!)` for `k = 16, 14, ..., 0`.
const COS_Q60_DESC: [i64; 9] = [
    55_104,
    13_224_869,
    2_406_926_208,
    317_714_259_426,
    28_594_283_348_384,
    1_601_279_867_509_510,
    48_038_396_025_285_291,
    576_460_752_303_423_488,
    1_152_921_504_606_846_976,
];

#[inline(always)]
fn mul_q60(a: i64, b: i64) -> i64 {
    (i128::from(a).wrapping_mul(i128::from(b))).wrapping_shr(60) as i64
}

/// All-ones if `bit` is one, else zero.
#[inline(always)]
fn mask_u64(bit: u64) -> u64 {
    0u64.wrapping_sub(bit & 1)
}

/// Leading zeros of a nonzero `u64` with a fixed six-step search.
pub(crate) fn clz_u64_ct(x: u64) -> u32 {
    let mut n: u64 = 0;
    let mut v = x;
    for s in [32u32, 16, 8, 4, 2, 1] {
        let top = v.wrapping_shr(64u32.wrapping_sub(s));
        let zero = u64::from(top.ct_eq(&0).unwrap_u8());
        let m = mask_u64(zero);
        n |= u64::from(s) & m;
        v = (v.wrapping_shl(s) & m) | (v & !m);
    }
    n as u32
}

/// Left shift by `s < 64` through a fixed six-stage barrel shifter.
pub(crate) fn shl_u64_ct(x: u64, s: u32) -> u64 {
    let mut v = x;
    for b in 0..6u32 {
        let m = mask_u64(u64::from(s.wrapping_shr(b)));
        v = (v.wrapping_shl(1u32.wrapping_shl(b)) & m) | (v & !m);
    }
    v
}

/// `floor(sqrt(x))` by 64-iteration restoring square root.
pub(crate) fn isqrt_u128(x: u128) -> u128 {
    let mut rem: u128 = 0;
    let mut root: u128 = 0;
    for i in (0..64u32).rev() {
        rem = rem.wrapping_shl(2) | (x.wrapping_shr(i.wrapping_mul(2)) & 3);
        root = root.wrapping_shl(1);
        let trial = root.wrapping_shl(1) | 1;
        let (diff, borrow) = rem.overflowing_sub(trial);
        let m = 0u128.wrapping_sub(u128::from(!borrow));
        rem = (diff & m) | (rem & !m);
        root |= 1 & m;
    }
    root
}

/// `floor(num / den)` for `num < 2^96` and `den >= 1`, by 96-iteration
/// restoring division.
pub(crate) fn udiv_u128_ct_96(num: u128, den: u128) -> u128 {
    let mut quotient: u128 = 0;
    let mut rem: u128 = 0;
    for i in (0..96u32).rev() {
        rem = rem.wrapping_shl(1) | (num.wrapping_shr(i) & 1);
        let (diff, borrow) = rem.overflowing_sub(den);
        let m = 0u128.wrapping_sub(u128::from(!borrow));
        rem = (diff & m) | (rem & !m);
        quotient |= 1u128.wrapping_shl(i) & m;
    }
    quotient
}

/// `-ln(u1 / 2^64)` at scale `2^60` for `u1 >= 1`. The result is below
/// `45 * 2^60`, so it is carried in an `i128`.
pub(crate) fn neg_ln_u1_q60(u1: u64) -> i128 {
    let lz = clz_u64_ct(u1);
    let m_q60 = shl_u64_ct(u1, lz).wrapping_shr(3) as i64;
    let bucket = (m_q60.wrapping_shr(56) & 0xf) as u64;
    let mut inv_c: i64 = 0;
    let mut ln_c: i64 = 0;
    for (j, (inv, ln)) in (0u64..).zip(INV_C_Q60.iter().zip(LN_C_Q60.iter())) {
        let hit = j.ct_eq(&bucket);
        inv_c.conditional_assign(inv, hit);
        ln_c.conditional_assign(ln, hit);
    }
    let r = mul_q60(m_q60, inv_c).wrapping_sub(SCALE60);
    let mut p: i64 = 0;
    for coeff in TAYLOR_Q60_DESC {
        p = coeff.wrapping_sub(mul_q60(r, p));
    }
    let ln_one_plus_r = mul_q60(r, p);
    i128::from(lz)
        .wrapping_add(1)
        .wrapping_mul(i128::from(LN2_Q60))
        .wrapping_sub(i128::from(ln_c.wrapping_add(ln_one_plus_r)))
}

/// `(cos, sin)` of `2 pi u2 / 2^64` in Q4.60.
pub(crate) fn sincos_u2_q60(u2: u64) -> (i64, i64) {
    let octant = u2.wrapping_shr(61) & 7;
    let low = u2 & ((1u64 << 61) - 1);
    let mirrored = (1u64 << 61).wrapping_sub(low);
    let odd = mask_u64(octant);
    let rem = (mirrored & odd) | (low & !odd);
    let t = (u128::from(rem).wrapping_mul(u128::from(PI_OVER_4_Q60))).wrapping_shr(61) as i64;
    let t2 = mul_q60(t, t);
    let mut s: i64 = 0;
    for coeff in SIN_Q60_DESC {
        s = coeff.wrapping_sub(mul_q60(t2, s));
    }
    let sin = mul_q60(t, s);
    let mut cos: i64 = 0;
    for coeff in COS_Q60_DESC {
        cos = coeff.wrapping_sub(mul_q60(t2, cos));
    }
    let swap = mask_u64(octant.wrapping_add(1).wrapping_shr(1)) as i64;
    let neg_sin = mask_u64(octant.wrapping_shr(2)) as i64;
    let neg_cos = mask_u64(octant.wrapping_add(2).wrapping_shr(2)) as i64;
    let s1 = (cos & swap) | (sin & !swap);
    let c1 = (sin & swap) | (cos & !swap);
    let s2 = (s1 ^ neg_sin).wrapping_sub(neg_sin);
    let c2 = (c1 ^ neg_cos).wrapping_sub(neg_cos);
    (c2, s2)
}

/// Two independent standard Gaussians in Q18.45 from `(u1, u2)`.
pub(crate) fn gaussian_pair_q45(u1: u64, u2: u64) -> (i64, i64) {
    let neg_ln = neg_ln_u1_q60(u1 | 1);
    let nonneg = neg_ln & !neg_ln.wrapping_shr(127);
    let rad_sq_q60 = (nonneg as u128).wrapping_mul(2);
    let rad_q45 = isqrt_u128(rad_sq_q60.wrapping_shl(30)) as i128;
    let (cos, sin) = sincos_u2_q60(u2);
    let g0 = rad_q45.wrapping_mul(i128::from(cos)).wrapping_shr(60) as i64;
    let g1 = rad_q45.wrapping_mul(i128::from(sin)).wrapping_shr(60) as i64;
    (g0, g1)
}

/// One hyperball sample: the Q.16 point `st` and its rounded `(y, e)`.
pub(crate) struct HyperballSample {
    pub(crate) st: Zeroizing<Vec<i64>>,
    pub(crate) y: VecL,
    pub(crate) e: VecK,
}

impl Drop for HyperballSample {
    fn drop(&mut self) {
        self.y.zeroize();
        self.e.zeroize();
    }
}

/// Uniform sample from the ellipsoid `|y|^2 / nu^2 + |e|^2 <= r'^2` in
/// dimension 2816, as Q.16 fixed-point coordinates.
///
/// Draws 2818 Gaussians from `SHAKE256(tag || rhop || u16le(batch))`,
/// normalizes the full vector and keeps the first 2816 coordinates.
pub(crate) fn sample_hyperball(
    r_prime: u64,
    nu: u64,
    rhop: &[u8; 64],
    batch: u16,
) -> HyperballSample {
    let mut stream = Zeroizing::new(vec![0u8; GAUSSIAN_PAIRS.saturating_mul(16)]);
    let mut xof = Shake256::default();
    xof.update(HYPERBALL);
    xof.update(rhop);
    xof.update(&batch.to_le_bytes());
    xof.finalize_xof().read(stream.as_mut_slice());

    let mut g = Zeroizing::new(Vec::with_capacity(GAUSSIAN_PAIRS.saturating_mul(2)));
    for pair in stream.chunks_exact(16) {
        let mut u1 = [0u8; 8];
        let mut u2 = [0u8; 8];
        let (a, b) = pair.split_at(8);
        u1.copy_from_slice(a);
        u2.copy_from_slice(b);
        let (g0, g1) = gaussian_pair_q45(u64::from_le_bytes(u1), u64::from_le_bytes(u2));
        g.push(g0);
        g.push(g1);
        u1.zeroize();
        u2.zeroize();
    }
    let sum_sq = g.iter().fold(0u128, |acc, v| {
        let a = u128::from(v.unsigned_abs());
        acc.wrapping_add(a.wrapping_mul(a))
    });
    let raw_norm = isqrt_u128(sum_sq);
    let is_zero = mask_u64(u64::from(raw_norm.ct_eq(&0).unwrap_u8()));
    let norm = raw_norm | u128::from(is_zero & 1);

    let y_scale = u128::from(nu)
        .wrapping_mul(u128::from(r_prime))
        .wrapping_shl(16);
    let e_scale = u128::from(r_prime).wrapping_shl(16);
    let mut st = Zeroizing::new(Vec::with_capacity(BALL_DIM));
    for (i, v) in g.iter().take(BALL_DIM).enumerate() {
        let scale = if i < Y_DIM { y_scale } else { e_scale };
        let num = u128::from(v.unsigned_abs()).wrapping_mul(scale);
        let mag = udiv_u128_ct_96(num, norm) as i64;
        let sign = v.wrapping_shr(63);
        st.push((mag ^ sign).wrapping_sub(sign));
    }
    let mut y: VecL = zero_vec();
    let mut e: VecK = zero_vec();
    let (st_y, st_e) = st.split_at(Y_DIM.min(st.len()));
    for (p, chunk) in y.iter_mut().zip(st_y.chunks_exact(N)) {
        for (c, v) in p.0.iter_mut().zip(chunk.iter()) {
            *c = from_signed(round_q16(*v));
        }
    }
    for (p, chunk) in e.iter_mut().zip(st_e.chunks_exact(N)) {
        for (c, v) in p.0.iter_mut().zip(chunk.iter()) {
            *c = from_signed(round_q16(*v));
        }
    }
    HyperballSample { st, y, e }
}

/// Whether `|v_y|^2 + nu^2 |v_e|^2 > (nu * r * 2^16)^2` for Q.16 `zf`.
pub(crate) fn excess_norm_sq(zf: &[i64], r: u64, nu: u64) -> bool {
    let mut y_sum: u128 = 0;
    let mut e_sum: u128 = 0;
    for (i, v) in zf.iter().take(BALL_DIM).enumerate() {
        let a = u128::from(v.unsigned_abs());
        let sq = a.wrapping_mul(a);
        let in_y = mask_u64(u64::from(i < Y_DIM));
        let m = u128::from(in_y) | u128::from(in_y).wrapping_shl(64);
        y_sum = y_sum.wrapping_add(sq & m);
        e_sum = e_sum.wrapping_add(sq & !m);
    }
    let nu_sq = u128::from(nu).wrapping_mul(u128::from(nu));
    let total = y_sum.wrapping_add(e_sum.wrapping_mul(nu_sq));
    let bound = u128::from(nu).wrapping_mul(u128::from(r)).wrapping_shl(16);
    let (_, borrow) = bound.wrapping_mul(bound).overflowing_sub(total);
    borrow
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Signature, SigningKey,
        VerifyingKey,
    };
    use rand_chacha::rand_core::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    fn rng(tag: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([tag; 32])
    }

    fn random_poly(r: &mut ChaCha20Rng) -> Poly {
        let mut p = Poly::default();
        for c in p.0.iter_mut() {
            *c = r.next_u32() % Q;
        }
        p
    }

    fn schoolbook(a: &Poly, b: &Poly) -> Poly {
        let mut acc = [0i128; 2 * N];
        for (i, x) in a.0.iter().enumerate() {
            for (j, y) in b.0.iter().enumerate() {
                acc[i + j] += i128::from(*x) * i128::from(*y);
            }
        }
        let mut out = Poly::default();
        for i in 0..N {
            let v = (acc[i] - acc[i + N]).rem_euclid(i128::from(Q));
            out.0[i] = v as u32;
        }
        out
    }

    #[test]
    fn field_helpers_match_reference() {
        let mut r = rng(1);
        for _ in 0..10_000 {
            let a = r.next_u32() % Q;
            let b = r.next_u32() % Q;
            assert_eq!(add_mod(a, b), (a + b) % Q);
            assert_eq!(sub_mod(a, b), (a + Q - b) % Q);
            assert_eq!(
                mul_mod(a, b),
                ((u64::from(a) * u64::from(b)) % u64::from(Q)) as u32
            );
            let c = center_mod_q(a);
            assert!(c.unsigned_abs() <= u64::from((Q - 1) / 2));
            assert_eq!(from_signed(c), a);
        }
        assert_eq!(center_mod_q(Q - 1), -1);
        assert_eq!(center_mod_q((Q - 1) / 2), i64::from((Q - 1) / 2));
        assert_eq!(center_mod_q(Q.div_ceil(2)), -i64::from((Q - 1) / 2));
        assert_eq!(round_q16(32_768), 1);
        assert_eq!(round_q16(32_767), 0);
        assert_eq!(round_q16(-32_768), 0);
        assert_eq!(round_q16(-32_769), -1);
    }

    #[test]
    fn ntt_roundtrip_and_product() {
        let mut r = rng(2);
        for _ in 0..8 {
            let a = random_poly(&mut r);
            let b = random_poly(&mut r);
            let mut x = a.clone();
            x.ntt();
            let mut back = x.clone();
            back.inv_ntt();
            assert_eq!(back, a);
            let mut y = b.clone();
            y.ntt();
            let mut prod = x.pointwise(&y);
            prod.inv_ntt();
            assert_eq!(prod, schoolbook(&a, &b));
        }
        let mut one = Poly::default();
        one.0[0] = 1;
        one.ntt();
        assert!(one.0.iter().all(|c| *c == 1));
    }

    fn decompose_reference(r: u32) -> (u32, i32) {
        let alpha = ALPHA as i64;
        let mut r0 = i64::from(r) % alpha;
        if r0 > alpha / 2 {
            r0 -= alpha;
        }
        if i64::from(r) - r0 == i64::from(Q) - 1 {
            (0, (r0 - 1) as i32)
        } else {
            (((i64::from(r) - r0) / alpha) as u32, r0 as i32)
        }
    }

    #[test]
    fn decompose_matches_reference_everywhere() {
        for r in 0..Q {
            assert_eq!(decompose(r), decompose_reference(r), "r = {r}");
        }
        assert_eq!(power2round_high(0), 0);
        assert_eq!(power2round_high(4096), 0);
        assert_eq!(power2round_high(4097), 1);
        assert_eq!(power2round_high(Q - 1), (Q - 1 + 4095) >> 13);
    }

    #[test]
    fn hints_recover_high_bits_across_boundaries() {
        let mut points: Vec<u32> = vec![0, 1, Q - 1, Q - 2, (Q - 1) / 2, GAMMA2, GAMMA2 + 1];
        for m in 1..16u32 {
            let base = m * ALPHA;
            for d in [0u32, 1, 2] {
                points.push((base + Q - d) % Q);
                points.push((base + d) % Q);
                points.push((base - GAMMA2 + d) % Q);
                points.push((base + GAMMA2 - d) % Q);
            }
        }
        let mut r = rng(3);
        for _ in 0..20_000 {
            points.push(r.next_u32() % Q);
        }
        let deltas: Vec<i64> = vec![
            0,
            1,
            -1,
            2,
            -2,
            i64::from(GAMMA2),
            -i64::from(GAMMA2),
            1000,
            -1000,
        ];
        for (n, base) in points.iter().enumerate() {
            let mut ds = deltas.clone();
            ds.push(i64::from(r.next_u32() % (2 * GAMMA2 + 1)) - i64::from(GAMMA2));
            for d in ds {
                // `r_sum = w + f`, `z = -f`; MakeHint(z, r_sum) lets UseHint recover HighBits(w).
                let f = from_signed(d);
                let w = *base;
                let r_sum = add_mod(w, f);
                let z = neg_mod(f);
                let h = make_hint(z, r_sum);
                assert_eq!(use_hint(h, r_sum), high_bits(w), "case {n} w={w} f={d}");
            }
        }
    }

    #[test]
    fn packers_roundtrip_and_reject_noncanonical() {
        let mut r = rng(4);
        let v: VecL = core::array::from_fn(|_| random_poly(&mut r));
        let mut bytes = Vec::new();
        pack_poly_q_vec(&v, &mut bytes);
        assert_eq!(bytes.len(), VECL_Q_BYTES);
        assert_eq!(unpack_poly_q_vec::<L_DIM>(&bytes), Some(v.clone()));
        assert_eq!(unpack_poly_q_vec::<L_DIM>(&bytes[1..]), None);
        let mut bad = bytes.clone();
        bad[0] = 0xff;
        bad[1] = 0xff;
        bad[2] = 0x7f;
        assert_eq!(unpack_poly_q_vec::<L_DIM>(&bad), None);

        let rho = [7u8; 32];
        let t1: VecK = core::array::from_fn(|_| {
            let mut p = Poly::default();
            for c in p.0.iter_mut() {
                *c = r.next_u32() & 0x3ff;
            }
            p
        });
        let pk = pack_pk(&rho, &t1);
        assert_eq!(unpack_pk(&pk), (rho, t1));

        let mut hint = [[0u8; N]; K_DIM];
        hint[0][3] = 1;
        hint[0][200] = 1;
        hint[2][0] = 1;
        hint[5][255] = 1;
        let packed = pack_hint(&hint).unwrap();
        assert_eq!(unpack_hint(&packed), Some(hint));
        let mut unsorted = packed;
        unsorted.swap(0, 1);
        assert_eq!(unpack_hint(&unsorted), None);
        let mut trailing = packed;
        trailing[OMEGA - 1] = 9;
        assert_eq!(unpack_hint(&trailing), None);
        let mut decreasing = packed;
        decreasing[OMEGA + 3] = 1;
        assert_eq!(unpack_hint(&decreasing), None);
        let mut heavy = [[0u8; N]; K_DIM];
        for (i, row) in heavy.iter_mut().enumerate() {
            for c in row.iter_mut().skip(i).step_by(K_DIM).take(10) {
                *c = 1;
            }
        }
        assert_eq!(pack_hint(&heavy), None);
    }

    struct TestKey {
        rho: [u8; 32],
        a_hat: Box<Matrix>,
        s1_hat: VecL,
        s2_hat: VecK,
        t0_hat: VecK,
        pk: [u8; PK_LEN],
    }

    /// FIPS 204 Algorithm 6 built from this module's primitives.
    fn keygen_internal(xi: &[u8; 32]) -> TestKey {
        let mut seeds = [0u8; 128];
        shake256(&[xi, &[K_DIM as u8, L_DIM as u8]], &mut seeds);
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&seeds[..32]);
        let mut rho_prime = [0u8; 64];
        rho_prime.copy_from_slice(&seeds[32..96]);
        let a_hat = expand_a(&rho);
        let (s1, s2) = expand_s(&rho_prime);
        let mut s1_hat = s1.clone();
        vec_ntt(&mut s1_hat);
        let mut t = mat_vec(&a_hat, &s1_hat);
        vec_add_assign(&mut t, &s2);
        let mut t1: VecK = zero_vec();
        let mut t0: VecK = zero_vec();
        for ((tp, t1p), t0p) in t.iter().zip(t1.iter_mut()).zip(t0.iter_mut()) {
            for ((c, h), l) in tp.0.iter().zip(t1p.0.iter_mut()).zip(t0p.0.iter_mut()) {
                *h = power2round_high(*c);
                *l = sub_mod(*c, *h << D);
            }
        }
        let pk = pack_pk(&rho, &t1);
        let mut s2_hat = s2;
        vec_ntt(&mut s2_hat);
        let mut t0_hat = t0;
        vec_ntt(&mut t0_hat);
        TestKey {
            rho,
            a_hat,
            s1_hat,
            s2_hat,
            t0_hat,
            pk,
        }
    }

    fn mldsa_verify(pk: &[u8; PK_LEN], ctx: &[u8], msg: &[u8], sig: &[u8; SIG_LEN]) -> bool {
        let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(&pk[..]).unwrap();
        let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
        let enc_sig = EncodedSignature::<MlDsa65>::try_from(&sig[..]).unwrap();
        match Signature::<MlDsa65>::decode(&enc_sig) {
            Some(s) => vk.verify_with_context(msg, ctx, &s),
            None => false,
        }
    }

    #[test]
    fn keygen_matches_ml_dsa() {
        for b in [0u8, 1, 0x42, 0xff] {
            let xi = [b; 32];
            let ours = keygen_internal(&xi);
            let theirs = SigningKey::<MlDsa65>::from_seed(&xi.into())
                .verifying_key()
                .encode();
            assert_eq!(&ours.pk[..], theirs.as_slice());
            assert_eq!(unpack_pk(&ours.pk).0, ours.rho);
        }
    }

    /// Single-party FIPS 204 signing from this module's primitives, with an
    /// arbitrary mask: exercises challenge, hint and signature encodings.
    #[test]
    fn single_party_signatures_verify_with_ml_dsa() {
        let key = keygen_internal(&[9u8; 32]);
        let tr = public_key_hash(&key.pk);
        let mut r = rng(5);
        for (ctx, msg) in [(&b""[..], &b"hello"[..]), (&[3u8; 255][..], &b""[..])] {
            let mu = message_representative(&tr, ctx, msg);
            let sig = loop {
                let y: VecL = core::array::from_fn(|_| {
                    let mut p = Poly::default();
                    for c in p.0.iter_mut() {
                        let v = i64::from(r.next_u32() % (2 * GAMMA1)) - i64::from(GAMMA1) + 1;
                        *c = from_signed(v);
                    }
                    p
                });
                let mut y_hat = y.clone();
                vec_ntt(&mut y_hat);
                let w = mat_vec(&key.a_hat, &y_hat);
                let c_tilde = challenge_seed(&mu, &w1_encode(&w));
                let mut c_hat = sample_in_ball(&c_tilde);
                assert_eq!(c_hat.0.iter().filter(|x| **x != 0).count(), TAU);
                c_hat.ntt();
                let mut z = scalar_vec_mul(&c_hat, &key.s1_hat);
                vec_add_assign(&mut z, &y);
                if vec_inf_norm(&z) >= GAMMA1 - BETA {
                    continue;
                }
                let cs2 = scalar_vec_mul(&c_hat, &key.s2_hat);
                let mut w_cs2 = w.clone();
                vec_sub_assign(&mut w_cs2, &cs2);
                let low_ok = w_cs2
                    .iter()
                    .flat_map(|p| p.0.iter())
                    .all(|c| decompose(*c).1.unsigned_abs() < GAMMA2 - BETA);
                if !low_ok {
                    continue;
                }
                let ct0 = scalar_vec_mul(&c_hat, &key.t0_hat);
                if vec_inf_norm(&ct0) >= GAMMA2 {
                    continue;
                }
                let mut hint = [[0u8; N]; K_DIM];
                for ((row, a), b) in hint.iter_mut().zip(w_cs2.iter()).zip(ct0.iter()) {
                    for ((h, x), t) in row.iter_mut().zip(a.0.iter()).zip(b.0.iter()) {
                        *h = make_hint(neg_mod(*t), add_mod(*x, *t));
                    }
                }
                if let Some(sig) = pack_signature(&c_tilde, &z, &hint) {
                    break sig;
                }
            };
            assert!(mldsa_verify(&key.pk, ctx, msg, &sig));
            assert!(!mldsa_verify(&key.pk, ctx, b"other", &sig));
        }
    }

    #[test]
    fn constant_time_helpers_match_native() {
        let mut r = rng(6);
        let mut xs: Vec<u64> = vec![1, 2, 3, u64::MAX, 1 << 63, (1 << 63) - 1, 0x10000];
        for _ in 0..2_000 {
            let s = r.next_u32() % 64;
            xs.push((r.next_u64() >> s) | 1);
        }
        for x in &xs {
            assert_eq!(clz_u64_ct(*x), x.leading_zeros());
            for s in [0u32, 1, 5, 31, 32, 63] {
                assert_eq!(shl_u64_ct(*x, s), x << s);
            }
        }
        let mut wides: Vec<u128> = vec![0, 1, 2, 3, 4, u128::MAX, (1 << 97) - 1, 1 << 96];
        for _ in 0..2_000 {
            let s = r.next_u32() % 128;
            wides.push((u128::from(r.next_u64()) << 64 | u128::from(r.next_u64())) >> s);
        }
        for x in &wides {
            let s = isqrt_u128(*x);
            assert!(s * s <= *x);
            assert!((s + 1).checked_mul(s + 1).is_none_or(|v| v > *x));
            let num = *x >> 32;
            for den in [1u128, 3, 0xffff_ffff, 1 << 51, (1 << 51) + 12_345] {
                assert_eq!(udiv_u128_ct_96(num, den), num / den);
            }
        }
    }

    const Q60: f64 = 1_152_921_504_606_846_976.0;

    #[test]
    fn log_and_trig_match_float_reference() {
        let mut r = rng(7);
        let mut us: Vec<u64> = vec![1, 2, 3, u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) + 1];
        for b in 0..64u32 {
            us.push(1u64 << b);
            us.push((1u64 << b) | 1);
        }
        for _ in 0..50_000 {
            let s = r.next_u32() % 64;
            us.push((r.next_u64() >> s) | 1);
        }
        let mut worst_ln = 0f64;
        for u in &us {
            let got = neg_ln_u1_q60(*u) as f64 / Q60;
            let want = 64.0 * core::f64::consts::LN_2 - (*u as f64).ln();
            worst_ln = worst_ln.max((got - want).abs());
        }
        assert!(worst_ln < 2e-14, "ln error {worst_ln}");

        let mut worst_trig = 0f64;
        let mut angles: Vec<u64> = (0..8u64)
            .flat_map(|o| {
                [
                    o << 61,
                    (o << 61) | 1,
                    (o << 61) + (1 << 60),
                    ((o + 1) << 61).wrapping_sub(1),
                ]
            })
            .collect();
        for _ in 0..50_000 {
            angles.push(r.next_u64());
        }
        for u in &angles {
            let (c, s) = sincos_u2_q60(*u);
            let theta = (*u as f64) * (2.0 * core::f64::consts::PI / 18_446_744_073_709_551_616.0);
            worst_trig = worst_trig
                .max((c as f64 / Q60 - theta.cos()).abs())
                .max((s as f64 / Q60 - theta.sin()).abs());
        }
        assert!(worst_trig < 1e-14, "trig error {worst_trig}");

        let (g0, g1) = gaussian_pair_q45(1, 0);
        let rad = (2.0 * 64.0 * core::f64::consts::LN_2).sqrt();
        assert!(((g0 as f64) / 2f64.powi(45) - rad).abs() < 1e-9);
        assert!(g1.abs() < 1 << 10);
        let (g0, g1) = gaussian_pair_q45(u64::MAX, u64::MAX);
        assert!(g0.abs() < 1 << 30 && g1.abs() < 1 << 30);
    }

    #[test]
    fn hyperball_samples_stay_inside_and_are_deterministic() {
        let shapes: [(u64, u64); 3] = [(6, 540_378), (6, 506_928), (6, 571_412)];
        for (i, (nu, r_prime)) in shapes.iter().enumerate() {
            let rhop = [i as u8; 64];
            let a = sample_hyperball(*r_prime, *nu, &rhop, 0);
            let b = sample_hyperball(*r_prime, *nu, &rhop, 0);
            let c = sample_hyperball(*r_prime, *nu, &rhop, 1);
            assert_eq!(a.st.len(), BALL_DIM);
            assert_eq!(*a.st, *b.st);
            assert_ne!(*a.st, *c.st);
            assert!(!excess_norm_sq(&a.st, *r_prime, *nu));
            // Inside the ball, but close to its surface (2 of 2818 coordinates dropped).
            assert!(excess_norm_sq(&a.st, r_prime * 99 / 100, *nu));
            for (p, chunk) in a.y.iter().zip(a.st[..Y_DIM].chunks_exact(N)) {
                for (cf, v) in p.0.iter().zip(chunk) {
                    assert_eq!(center_mod_q(*cf), round_q16(*v));
                }
            }
            for (p, chunk) in a.e.iter().zip(a.st[Y_DIM..].chunks_exact(N)) {
                for (cf, v) in p.0.iter().zip(chunk) {
                    assert_eq!(center_mod_q(*cf), round_q16(*v));
                }
            }
        }
    }

    #[test]
    fn hyperball_radial_profile_is_plausible() {
        // For a uniform point in the unit ball of dimension 2818, the
        // projected squared radius of 2816 coordinates averages 2816/2818.
        let (nu, r_prime) = (6u64, 540_378u64);
        let mut total = 0f64;
        let samples = 16;
        for b in 0..samples {
            let s = sample_hyperball(r_prime, nu, &[0x5a; 64], b);
            let scale_y = (nu * r_prime) as f64 * 65_536.0;
            let scale_e = r_prime as f64 * 65_536.0;
            let mut sum = 0f64;
            for (i, v) in s.st.iter().enumerate() {
                let x = *v as f64 / if i < Y_DIM { scale_y } else { scale_e };
                sum += x * x;
            }
            total += sum;
        }
        let mean = total / f64::from(samples);
        assert!((mean - 2816.0 / 2818.0).abs() < 0.01, "mean {mean}");
    }
}
