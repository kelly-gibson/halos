//! Constant-time pure-Rust RFC 8032 Ed25519 implementation (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero external dependencies).
//!
//! - Field arithmetic modulo `p = 2^255 - 19` in 5x51-bit radix representation
//! - Extended twisted Edwards coordinates `(X : Y : Z : T)` with complete
//!   unified addition (`add-2008-hwcd`) and constant-time scalar multiplication
//! - Exact constant-time scalar reduction modulo `L = 2^252 + 27742317777372353535851937790883648493`
//! - Strict RFC 8032 verification rejecting non-canonical `S >= L`, non-canonical
//!   field encodings `y >= p`, non-canonical zero (`x == 0 && sign == 1`), and
//!   low-order torsion public keys (`8 * A == O`)

use core::fmt;
use core::hint::black_box;

use crate::sha512::Sha512;

/// Cryptographic signing and verification errors.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SignError {
    /// Signature scalar `S` was non-canonical (`S >= L`).
    NonCanonicalScalar,
    /// Compressed Edwards point encoding was invalid or non-canonical (`y >= p`).
    InvalidPoint,
    /// Public key decoded to a low-order torsion point (`8 * A == O`).
    SmallOrderKey,
    /// Ed25519 verification equation failed.
    InvalidSignature,
    /// Signed bundle was shorter than the minimum header + 136-byte `HLOSSIG2` trailer.
    TruncatedTrailer,
    /// Signed bundle trailer did not begin with `SIG_TRAILER_MAGIC_V2` (`b"HLOSSIG2"`).
    BadTrailerMagic,
    /// Trailer `key_id` did not match `BLAKE3_derive("HALOS-v0.6.0-SIGN-KEYID-v2", pubkey)[0..8]`.
    KeyIdMismatch,
    /// Trailer `rollback_svn` was `0` or lower than `min_rollback_svn`.
    RollbackSvnTooLow,
    /// Trailer `target_arch_flags` had undefined bits (`bits 4..32`) or omitted `ARCH_FLAG_X86_64`.
    InvalidArchFlags,
    /// Trailer `reserved` field was non-zero.
    NonZeroReserved,
    /// Signer public key in trailer did not match the expected pinned public key.
    PublicKeyMismatch,
    /// Public key matched the hardcoded RFC 8032 / repository test-seed blocklist.
    BlocklistedPublicKey,
    /// Underlying `HALOS_BUNDLE` v2 failed structural validation.
    InvalidBundle,
    /// Whole-bundle BLAKE3 digest did not match the bundle header before signature check.
    DigestMismatch,
    /// Per-entry BLAKE3 digest did not match at entry `index`.
    EntryDigestMismatch(usize),
}

/// Constant-time 8-byte equality comparison (no secret-dependent early exit).
#[inline]
pub fn ct_eq_8(a: &[u8; 8], b: &[u8; 8]) -> bool {
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    black_box(diff) == 0
}

/// Constant-time 32-byte equality comparison (no secret-dependent early exit).
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    black_box(diff) == 0
}

#[inline]
fn ct_select_u64(choice: u64, a: u64, b: u64) -> u64 {
    let mask = black_box(0u64.wrapping_sub(choice & 1));
    (a & !mask) | (b & mask)
}

// ---------------------------------------------------------------------------
// Field arithmetic modulo p = 2^255 - 19 (radix 2^51, 5 limbs)
// ---------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;
const MASK51_128: u128 = (1u128 << 51) - 1;

/// Field element modulo `p = 2^255 - 19`, kept reduced with limbs 0,1,3,4 < 2^51, limb 2 <= 2^51.
#[derive(Copy, Clone)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);

// Curve constants for Ed25519 (-x^2 + y^2 = 1 + d*x^2*y^2):
// d = -121665 / 121666 mod p
const ED_D: Fe = Fe([
    0x3_4dca_1359_78a3,
    0x1_a828_3b15_6ebd,
    0x5_e7a2_6001_c029,
    0x7_39c6_63a0_3cbb,
    0x5_2036_cee2_b6ff,
]);
// 2 * d mod p
const ED_2D: Fe = Fe([
    0x6_9b94_26b2_f159,
    0x3_5050_762a_dd7a,
    0x3_cf44_c003_8052,
    0x6_738c_c740_7977,
    0x2_406d_9dc5_6dff,
]);
// sqrt(-1) = 2^((p - 1) / 4) mod p
const SQRT_M1: Fe = Fe([
    0x6_1b27_4a0e_a0b0,
    0x0_d5a5_fc8f_189d,
    0x7_ef5e_9cbd_0c60,
    0x7_8595_a680_4c9e,
    0x2_b832_4804_fc1d,
]);
// Standard Ed25519 base point B = (BASE_X, BASE_Y, 1, BASE_T)
const BASE_X: Fe = Fe([
    0x6_2d60_8f25_d51a,
    0x4_12a4_b4f6_592a,
    0x7_5b71_71a4_b31d,
    0x1_ff60_5271_18fe,
    0x2_1693_6d3c_d6e5,
]);
const BASE_Y: Fe = Fe([
    0x6_6666_6666_6658,
    0x4_cccc_cccc_cccc,
    0x1_9999_9999_9999,
    0x3_3333_3333_3333,
    0x6_6666_6666_6666,
]);
const BASE_T: Fe = Fe([
    0x6_8ab3_a5b7_dda3,
    0x0_0eea_2a5e_adbb,
    0x2_af8d_f483_c27e,
    0x3_32b3_7527_4732,
    0x6_7875_f0fd_78b7,
]);

impl Fe {
    #[inline]
    fn ct_select(choice: u64, a: Self, b: Self) -> Self {
        Self([
            ct_select_u64(choice, a.0[0], b.0[0]),
            ct_select_u64(choice, a.0[1], b.0[1]),
            ct_select_u64(choice, a.0[2], b.0[2]),
            ct_select_u64(choice, a.0[3], b.0[3]),
            ct_select_u64(choice, a.0[4], b.0[4]),
        ])
    }

    #[inline]
    fn reduce_u64(mut h: [u64; 5]) -> Self {
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;
        c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        Self(h)
    }

    #[inline]
    fn reduce_u128(mut t: [u128; 5]) -> Self {
        let mut c = t[0] >> 51;
        t[0] &= MASK51_128;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= MASK51_128;
        t[2] += c;
        c = t[2] >> 51;
        t[2] &= MASK51_128;
        t[3] += c;
        c = t[3] >> 51;
        t[3] &= MASK51_128;
        t[4] += c;
        c = t[4] >> 51;
        t[4] &= MASK51_128;
        t[0] += c * 19;
        c = t[0] >> 51;
        t[0] &= MASK51_128;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= MASK51_128;
        t[2] += c;
        Self([
            lo_u64(t[0]),
            lo_u64(t[1]),
            lo_u64(t[2]),
            lo_u64(t[3]),
            lo_u64(t[4]),
        ])
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::reduce_u64([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 2*p before subtracting so every limb stays strictly positive.
        const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
        const TWO_PN: u64 = 2 * ((1u64 << 51) - 1);
        Self::reduce_u64([
            self.0[0] + TWO_P0 - rhs.0[0],
            self.0[1] + TWO_PN - rhs.0[1],
            self.0[2] + TWO_PN - rhs.0[2],
            self.0[3] + TWO_PN - rhs.0[3],
            self.0[4] + TWO_PN - rhs.0[4],
        ])
    }

    #[inline]
    fn neg(self) -> Self {
        FE_ZERO.sub(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let a0 = u128::from(self.0[0]);
        let a1 = u128::from(self.0[1]);
        let a2 = u128::from(self.0[2]);
        let a3 = u128::from(self.0[3]);
        let a4 = u128::from(self.0[4]);

        let b0 = u128::from(rhs.0[0]);
        let b1 = u128::from(rhs.0[1]);
        let b2 = u128::from(rhs.0[2]);
        let b3 = u128::from(rhs.0[3]);
        let b4 = u128::from(rhs.0[4]);

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        Self::reduce_u128([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    #[inline]
    fn sq_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    /// Compute `(self^(2^250 - 1), self^11)` shared by `invert` and `pow22523`.
    fn pow22501(self) -> (Self, Self) {
        let t0 = self.sq(); // 2
        let t1 = t0.sq().sq(); // 8
        let t2 = self.mul(t1); // 9
        let t3 = t0.mul(t2); // 11
        let t4 = t3.sq(); // 22
        let t5 = t2.mul(t4); // 31 = 2^5 - 1

        let t6 = t5.sq_n(5).mul(t5); // 2^10 - 1
        let t7 = t6.sq_n(10).mul(t6); // 2^20 - 1
        let t8 = t7.sq_n(20).mul(t7); // 2^40 - 1
        let t9 = t8.sq_n(10).mul(t6); // 2^50 - 1
        let t10 = t9.sq_n(50).mul(t9); // 2^100 - 1
        let t11 = t10.sq_n(100).mul(t10); // 2^200 - 1
        let t12 = t11.sq_n(50).mul(t9); // 2^250 - 1
        (t12, t3)
    }

    /// Multiplicative inverse `self^(p - 2) = self^(2^255 - 21) mod p`.
    fn invert(self) -> Self {
        let (t12, t3) = self.pow22501();
        t12.sq_n(5).mul(t3) // (2^250 - 1) * 32 + 11 = 2^255 - 21
    }

    /// Compute `self^((p - 5) / 8) = self^(2^252 - 3) mod p`.
    fn pow22523(self) -> Self {
        let (t12, _) = self.pow22501();
        t12.sq_n(2).mul(self) // (2^250 - 1) * 4 + 1 = 2^252 - 3
    }

    /// Canonical little-endian 32-byte encoding in `[0, p - 1]`.
    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce_u64(self.0).0;

        // Constant-time conditional subtraction of p = 2^255 - 19:
        // q = (h + 19) >> 255 is 1 iff h >= p, else 0.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    /// Strictly decode a 255-bit little-endian integer (with bit 255 cleared),
    /// rejecting any non-canonical value `>= p = 2^255 - 19`.
    fn from_bytes_strict(bytes: &[u8; 32]) -> Option<Self> {
        let mut masked = *bytes;
        masked[31] &= 0x7F;

        let w0 = u64::from_le_bytes([
            masked[0], masked[1], masked[2], masked[3], masked[4], masked[5], masked[6], masked[7],
        ]);
        let w1 = u64::from_le_bytes([
            masked[8], masked[9], masked[10], masked[11], masked[12], masked[13], masked[14],
            masked[15],
        ]);
        let w2 = u64::from_le_bytes([
            masked[16], masked[17], masked[18], masked[19], masked[20], masked[21], masked[22],
            masked[23],
        ]);
        let w3 = u64::from_le_bytes([
            masked[24], masked[25], masked[26], masked[27], masked[28], masked[29], masked[30],
            masked[31],
        ]);

        let fe = Self([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ]);

        // Value is strictly `< p` iff canonical re-encoding matches `masked`.
        if ct_eq_32(&fe.to_bytes(), &masked) {
            Some(fe)
        } else {
            None
        }
    }

    #[inline]
    fn ct_eq(self, rhs: Self) -> bool {
        ct_eq_32(&self.to_bytes(), &rhs.to_bytes())
    }

    #[inline]
    fn is_zero(self) -> bool {
        ct_eq_32(&self.to_bytes(), &[0u8; 32])
    }

    #[inline]
    fn is_negative(self) -> u8 {
        self.to_bytes()[0] & 1
    }
}

// ---------------------------------------------------------------------------
// Extended twisted Edwards points (X : Y : Z : T)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone)]
struct ExtendedPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtendedPoint {
    const IDENTITY: Self = Self {
        x: FE_ZERO,
        y: FE_ONE,
        z: FE_ONE,
        t: FE_ZERO,
    };

    const BASE: Self = Self {
        x: BASE_X,
        y: BASE_Y,
        z: FE_ONE,
        t: BASE_T,
    };

    #[inline]
    fn ct_select(choice: u64, a: Self, b: Self) -> Self {
        Self {
            x: Fe::ct_select(choice, a.x, b.x),
            y: Fe::ct_select(choice, a.y, b.y),
            z: Fe::ct_select(choice, a.z, b.z),
            t: Fe::ct_select(choice, a.t, b.t),
        }
    }

    /// Complete unified addition (`add-2008-hwcd`) for `a = -1`.
    fn add(self, rhs: Self) -> Self {
        let term_a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let term_b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let term_c = self.t.mul(ED_2D).mul(rhs.t);
        let z_prod = self.z.mul(rhs.z);
        let term_d = z_prod.add(z_prod);
        let term_e = term_b.sub(term_a);
        let term_f = term_d.sub(term_c);
        let term_g = term_d.add(term_c);
        let term_h = term_b.add(term_a);
        Self {
            x: term_e.mul(term_f),
            y: term_g.mul(term_h),
            z: term_f.mul(term_g),
            t: term_e.mul(term_h),
        }
    }

    /// Point doubling (`dbl-2008-hwcd`) for `a = -1`.
    fn double(self) -> Self {
        let term_a = self.x.sq();
        let term_b = self.y.sq();
        let z2 = self.z.sq();
        let term_c = z2.add(z2);
        let term_d = term_a.neg();
        let term_e = self.x.add(self.y).sq().sub(term_a).sub(term_b);
        let term_g = term_d.add(term_b);
        let term_f = term_g.sub(term_c);
        let term_h = term_d.sub(term_b);
        Self {
            x: term_e.mul(term_f),
            y: term_g.mul(term_h),
            z: term_f.mul(term_g),
            t: term_e.mul(term_h),
        }
    }

    #[inline]
    fn neg(self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// Constant-time scalar multiplication `[scalar] * self` (256-bit LE scalar).
    fn scalar_mul_ct(self, scalar: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        for byte_idx in (0..32).rev() {
            let byte = scalar[byte_idx];
            for bit_idx in (0..8).rev() {
                acc = acc.double();
                let bit = u64::from((byte >> bit_idx) & 1);
                let added = acc.add(self);
                acc = Self::ct_select(bit, acc, added);
            }
        }
        acc
    }

    /// Compress to canonical 32-byte RFC 8032 representation.
    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut bytes = y.to_bytes();
        bytes[31] |= x.is_negative() << 7;
        bytes
    }

    /// Strictly decompress a 32-byte RFC 8032 point encoding.
    fn from_bytes_strict(bytes: &[u8; 32]) -> Result<Self, SignError> {
        let sign_bit = bytes[31] >> 7;
        let y = Fe::from_bytes_strict(bytes).ok_or(SignError::InvalidPoint)?;

        let y2 = y.sq();
        let u = y2.sub(FE_ONE); // y^2 - 1
        let v = ED_D.mul(y2).add(FE_ONE); // d * y^2 + 1

        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());

        let vx2 = v.mul(x.sq());
        if vx2.ct_eq(u) {
            // x is valid
        } else if vx2.ct_eq(u.neg()) {
            x = x.mul(SQRT_M1);
        } else {
            return Err(SignError::InvalidPoint);
        }

        // RFC 8032 §5.1.3: x == 0 with sign_bit == 1 is non-canonical.
        if x.is_zero() && sign_bit == 1 {
            return Err(SignError::InvalidPoint);
        }

        if x.is_negative() != sign_bit {
            x = x.neg();
        }

        Ok(Self {
            x,
            y,
            z: FE_ONE,
            t: x.mul(y),
        })
    }

    /// Returns `true` iff `self` represents the group identity `(0, 1)`.
    fn is_identity(self) -> bool {
        // X/Z == 0 and Y/Z == 1 <=> X == 0 and Y == Z (since Z != 0).
        self.x.is_zero() && self.y.ct_eq(self.z)
    }

    /// Returns `true` iff `self` lies in the 8-torsion subgroup (`[8]P == O`).
    fn is_small_order(self) -> bool {
        self.double().double().double().is_identity()
    }
}

// ---------------------------------------------------------------------------
// Scalar arithmetic modulo L = 2^252 + 27742317777372353535851937790883648493
// ---------------------------------------------------------------------------

const ORDER_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

fn u64x4_from_le_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
    ]
}

fn u64x4_to_le_bytes(limbs: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limbs[i].to_le_bytes());
    }
    out
}

/// Constant-time check that 256-bit little-endian scalar `s` is strictly `< L`.
pub fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let w = u64x4_from_le_bytes(s);
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = w[i].overflowing_sub(ORDER_L[i]);
        let (_, b2) = d1.overflowing_sub(borrow);
        borrow = u64::from(b1) | u64::from(b2);
    }
    // Strictly less than L iff subtracting L produces a borrow out of limb 3.
    black_box(borrow) == 1
}

/// Constant-time exact reduction of a 512-bit little-endian integer modulo `L`.
fn scalar_reduce_512(words: [u64; 8]) -> [u8; 32] {
    let mut rem = [0u64; 5];

    for word_idx in (0..8).rev() {
        let w = words[word_idx];
        for bit_idx in (0..64).rev() {
            let bit = (w >> bit_idx) & 1;

            // rem = (rem << 1) | bit
            let mut carry = bit;
            for limb in &mut rem {
                let next_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next_carry;
            }

            // diff = rem - L (5-limb subtraction)
            let mut diff = [0u64; 5];
            let mut borrow = 0u64;
            for i in 0..5 {
                let l_limb = if i < 4 { ORDER_L[i] } else { 0 };
                let (d1, b1) = rem[i].overflowing_sub(l_limb);
                let (d2, b2) = d1.overflowing_sub(borrow);
                diff[i] = d2;
                borrow = u64::from(b1) | u64::from(b2);
            }

            // Select diff iff borrow == 0 (i.e., rem >= L).
            let take_diff = borrow ^ 1;
            for i in 0..5 {
                rem[i] = ct_select_u64(take_diff, rem[i], diff[i]);
            }
        }
    }

    u64x4_to_le_bytes([rem[0], rem[1], rem[2], rem[3]])
}

/// Reduce a 64-byte little-endian SHA-512 output modulo `L`.
fn scalar_reduce_64(bytes: &[u8; 64]) -> [u8; 32] {
    let mut words = [0u64; 8];
    for (i, word) in words.iter_mut().enumerate() {
        let off = i * 8;
        *word = u64::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
    }
    scalar_reduce_512(words)
}

/// Compute `(a * b + c) mod L` in constant time.
fn scalar_muladd(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let aw = u64x4_from_le_bytes(a);
    let bw = u64x4_from_le_bytes(b);
    let cw = u64x4_from_le_bytes(c);

    // Full 512-bit product + 256-bit addend fits in 8 u64 words without overflow
    // since (2^256 - 1)^2 + (2^256 - 1) = 2^512 - 2^256 < 2^512.
    let mut acc = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let prod = u128::from(aw[i]) * u128::from(bw[j]) + u128::from(acc[i + j]) + carry;
            acc[i + j] = lo_u64(prod);
            carry = prod >> 64;
        }
        acc[i + 4] = lo_u64(carry);
    }

    let mut carry = 0u128;
    for i in 0..8 {
        let c_limb = if i < 4 { u128::from(cw[i]) } else { 0 };
        let sum = u128::from(acc[i]) + c_limb + carry;
        acc[i] = lo_u64(sum);
        carry = sum >> 64;
    }

    scalar_reduce_512(acc)
}

#[inline]
const fn lo_u64(val: u128) -> u64 {
    let b = val.to_le_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
fn clamp_scalar(mut s: [u8; 32]) -> [u8; 32] {
    s[0] &= 0xF8;
    s[31] &= 0x7F;
    s[31] |= 0x40;
    s
}

// ---------------------------------------------------------------------------
// Public RFC 8032 Ed25519 API
// ---------------------------------------------------------------------------

/// Ed25519 64-byte signature `(R || S)`.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct Signature([u8; 64]);

impl Signature {
    /// Construct a [`Signature`] from raw 64 bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 64-byte signature.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Return the raw 64-byte signature by value.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; 64] {
        self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signature({:02x}{:02x}{:02x}{:02x}..{:02x}{:02x})",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[62], self.0[63]
        )
    }
}

/// Ed25519 32-byte compressed public verifying key.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct VerifyingKey([u8; 32]);

impl VerifyingKey {
    /// Validate and construct a [`VerifyingKey`] from 32 compressed bytes,
    /// rejecting invalid curve points and small-order torsion keys.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, SignError> {
        let point = ExtendedPoint::from_bytes_strict(bytes)?;
        if point.is_small_order() {
            return Err(SignError::SmallOrderKey);
        }
        Ok(Self(*bytes))
    }

    /// Borrow the raw 32-byte public key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return the raw 32-byte public key by value.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Strictly verify an Ed25519 signature over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), SignError> {
        verify(&self.0, msg, &sig.0)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VerifyingKey({:02x}{:02x}{:02x}{:02x}..{:02x}{:02x})",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[30], self.0[31]
        )
    }
}

/// Ed25519 32-byte secret signing seed (key-redacted `Debug`).
#[derive(Clone)]
pub struct SigningKey {
    seed: [u8; 32],
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.seed);
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey([REDACTED])")
    }
}

impl SigningKey {
    /// Construct a [`SigningKey`] from a 32-byte RFC 8032 secret seed.
    #[inline]
    pub const fn from_bytes(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Export the raw 32-byte secret seed (for host key-file serialization only).
    #[inline]
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.seed
    }

    /// Expand seed into `(clamped_scalar_a, nonce_prefix)`.
    fn expand(&self) -> ([u8; 32], [u8; 32]) {
        let mut h = Sha512::new();
        h.update(&self.seed);
        let mut digest = h.finalize();

        let mut a = [0u8; 32];
        let mut prefix = [0u8; 32];
        a.copy_from_slice(&digest[0..32]);
        prefix.copy_from_slice(&digest[32..64]);
        crate::zeroize_bytes(&mut digest);
        (clamp_scalar(a), prefix)
    }

    /// Derive the corresponding 32-byte Ed25519 [`VerifyingKey`].
    pub fn verifying_key(&self) -> VerifyingKey {
        let (mut a, mut prefix) = self.expand();
        let pub_point = ExtendedPoint::BASE.scalar_mul_ct(&a);
        crate::zeroize_bytes(&mut a);
        crate::zeroize_bytes(&mut prefix);
        VerifyingKey(pub_point.to_bytes())
    }

    /// Sign `msg` deterministically per RFC 8032 §5.1.6.
    pub fn sign(&self, msg: &[u8]) -> Signature {
        let (mut a, mut prefix) = self.expand();
        let pub_bytes = ExtendedPoint::BASE.scalar_mul_ct(&a).to_bytes();

        // r = SHA-512(prefix || msg) mod L
        let mut h_r = Sha512::new();
        h_r.update(&prefix);
        h_r.update(msg);
        let mut r_digest = h_r.finalize();
        let mut r = scalar_reduce_64(&r_digest);
        crate::zeroize_bytes(&mut r_digest);

        // R = [r]B
        let r_bytes = ExtendedPoint::BASE.scalar_mul_ct(&r).to_bytes();

        // k = SHA-512(R || A || msg) mod L
        let mut h_k = Sha512::new();
        h_k.update(&r_bytes);
        h_k.update(&pub_bytes);
        h_k.update(msg);
        let k = scalar_reduce_64(&h_k.finalize());

        // S = (r + k * a) mod L
        let s_bytes = scalar_muladd(&k, &a, &r);

        crate::zeroize_bytes(&mut a);
        crate::zeroize_bytes(&mut prefix);
        crate::zeroize_bytes(&mut r);

        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&r_bytes);
        sig[32..64].copy_from_slice(&s_bytes);
        Signature(sig)
    }
}

/// Strictly verify an RFC 8032 Ed25519 signature over `msg`.
///
/// Rejects:
/// - Non-canonical `S >= L` (`SignError::NonCanonicalScalar`)
/// - Non-canonical or off-curve `pubkey` encodings (`SignError::InvalidPoint`)
/// - Low-order torsion public keys `8 * A == O` (`SignError::SmallOrderKey`)
/// - Equation mismatch `[S]B - [k]A != R`, small-order `R` (`8 * R == O`), or
///   non-canonical/off-curve `R` (`SignError::InvalidSignature`, since
///   `r_point.to_bytes()` is always a canonical on-curve encoding)
#[inline(never)]
pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), SignError> {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[0..32]);
    s_bytes.copy_from_slice(&sig[32..64]);

    // 1. Strictly reject non-canonical S >= L.
    if !scalar_is_canonical(&s_bytes) {
        return Err(SignError::NonCanonicalScalar);
    }

    // 2. Strictly decode public key A and reject low-order torsion keys.
    let a_point = ExtendedPoint::from_bytes_strict(pubkey)?;
    if a_point.is_small_order() {
        return Err(SignError::SmallOrderKey);
    }

    // 3. Compute k = SHA-512(R || A || msg) mod L.
    let mut h_k = Sha512::new();
    h_k.update(&r_bytes);
    h_k.update(pubkey);
    h_k.update(msg);
    let k = scalar_reduce_64(&h_k.finalize());

    // 4. Strict group equation check: `r_point = [S]B - [k]A`, requiring both
    // non-small-order `R` (`BOOT-SUPPLY-CHAIN-SPEC §2.2`) and constant-time
    // canonical encoding equality `r_point.to_bytes() == R`.
    let sb = ExtendedPoint::BASE.scalar_mul_ct(&s_bytes);
    let ka = a_point.scalar_mul_ct(&k);
    let r_point = sb.add(ka.neg());

    if !r_point.is_small_order() && ct_eq_32(&r_point.to_bytes(), &r_bytes) {
        Ok(())
    } else {
        Err(SignError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_forged_signature_with_small_order_r() {
        let sk = SigningKey::from_bytes([0x5D; 32]);
        let (a, _prefix) = sk.expand();
        let pk = sk.verifying_key().to_bytes();
        let msg = b"HALOS v0.6.0 small-order R forgery test";

        // Forge (R = O, S = k * a mod L) so [S]B - [k]A == O == R holds
        // algebraically, proving rejection is specifically due to `!r_point.is_small_order()`.
        let r_identity = ExtendedPoint::IDENTITY.to_bytes();
        let mut h_k = Sha512::new();
        h_k.update(&r_identity);
        h_k.update(&pk);
        h_k.update(msg);
        let k = scalar_reduce_64(&h_k.finalize());
        let s_forged = scalar_muladd(&k, &a, &[0u8; 32]);

        let a_point = ExtendedPoint::from_bytes_strict(&pk).unwrap();
        let r_check = ExtendedPoint::BASE
            .scalar_mul_ct(&s_forged)
            .add(a_point.scalar_mul_ct(&k).neg());
        assert!(r_check.is_small_order());
        assert!(ct_eq_32(&r_check.to_bytes(), &r_identity));

        let mut forged_sig = [0u8; 64];
        forged_sig[0..32].copy_from_slice(&r_identity);
        forged_sig[32..64].copy_from_slice(&s_forged);
        assert_eq!(verify(&pk, msg, &forged_sig), Err(SignError::InvalidSignature));
    }
}
