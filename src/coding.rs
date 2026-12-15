//! Table-free `WOTS-MT` Combinatorial Number System (CNS) unranking (`0 B` ROM) and
//! little-endian `H_MSG_FIN` selector parsing for `BLINCS-128` (`SLINCS-128[BLAKE3]`).

use crate::params::{FORS_A, FORS_K, FORS_MASK, HYPER_MASK, N, WOTS_LEN};

/// Decoded `H_MSG_FIN` challenge: 16 eleven-bit FORS leaf indices `x_{0..15}` and 30-bit slot `J`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Selector {
    pub(crate) fors_idx: [u16; FORS_K],
    pub(crate) j: u32,
}

/// Extract sixteen 11-bit FORS leaf indices (bits `[0..176)`) and 30-bit hypertree slot `J`
/// (bits `[176..206)`, i.e. low 30 bits of `le32(x[22..26])`) from the 32-byte `H_MSG_FIN` digest.
#[inline]
pub(crate) fn parse_selector(x: &[u8; 32]) -> Selector {
    let mut fors_idx = [0u16; FORS_K];
    for (i, slot) in fors_idx.iter_mut().enumerate() {
        let bit = i * FORS_A;
        let byte = bit >> 3;
        let shift = bit & 7;
        let w0 = u32::from(x[byte]);
        let w1 = u32::from(x[byte + 1]);
        let w2 = u32::from(x[byte + 2]);
        let val = ((w0 | (w1 << 8) | (w2 << 16)) >> shift) & u32::from(FORS_MASK);
        *slot = u16::try_from(val).expect("val <= 2047");
    }
    let j = u32::from_le_bytes([x[22], x[23], x[24], x[25]]) & HYPER_MASK;
    Selector { fors_idx, j }
}

/// On-the-fly integer binomial coefficient `C(n, k)` (`0 B` ROM; max intermediate `< 2^62`).
#[inline]
const fn comb_u64(n: u32, k: u32) -> u64 {
    if k > n {
        return 0;
    }
    let m = if k > n - k { n - k } else { k };
    let mut res = 1u64;
    let mut i = 1u32;
    while i <= m {
        res = (res * ((n - m + i) as u64)) / (i as u64);
        i += 1;
    }
    res
}

// Compile-time initial binomial seeds for the four WOTS-MT slices (0 B runtime lookup table):
// C(63, 23), C(40, 14), C(26, 12), C(14, 9).
const INIT_C0: u64 = comb_u64(63, 23);
const INIT_C1: u64 = comb_u64(40, 14);
const INIT_C2: u64 = comb_u64(26, 12);
const INIT_C3: u64 = comb_u64(14, 9);

const _: () = {
    assert!(1u64 << 57 < comb_u64(64, 23));
    assert!(1u64 << 35 < comb_u64(41, 14));
    assert!(1u64 << 24 < comb_u64(27, 12));
    assert!(1u64 << 12 < comb_u64(15, 9));
};

/// Exact odd-modulus inverse `inv` mod `2^64` (`0 B` ROM Newton-Raphson: 5 -> 10 -> 20 -> 40 -> 64 bits).
#[inline(always)]
const fn odd_inv_u64(x: u32) -> (u32, u64) {
    let tz = x.trailing_zeros();
    let d = (x >> tz) as u64;
    let mut inv = (3u64.wrapping_mul(d)) ^ 2;
    inv = inv.wrapping_mul(2u64.wrapping_sub(d.wrapping_mul(inv)));
    inv = inv.wrapping_mul(2u64.wrapping_sub(d.wrapping_mul(inv)));
    inv = inv.wrapping_mul(2u64.wrapping_sub(d.wrapping_mul(inv)));
    inv = inv.wrapping_mul(2u64.wrapping_sub(d.wrapping_mul(inv)));
    (tz, inv)
}

/// Exact odd-modulus inverse `inv` mod `2^32` (`0 B` ROM Newton-Raphson: 5 -> 10 -> 20 -> 32 bits).
#[inline(always)]
const fn odd_inv_u32(x: u32) -> (u32, u32) {
    let tz = x.trailing_zeros();
    let d = x >> tz;
    let mut inv = (3u32.wrapping_mul(d)) ^ 2;
    inv = inv.wrapping_mul(2u32.wrapping_sub(d.wrapping_mul(inv)));
    inv = inv.wrapping_mul(2u32.wrapping_sub(d.wrapping_mul(inv)));
    inv = inv.wrapping_mul(2u32.wrapping_sub(d.wrapping_mul(inv)));
    (tz, inv)
}

/// Branchless single Pascal-triangle unranking step in `u64` (exact division by `x` via `(num >> tz) * inv`).
#[inline(always)]
fn cns_step_u64(x: u32, tz: u32, inv: u64, c: &mut u64, m: &mut u32, r: &mut u64, pm: &mut u64) {
    let pick = (*m > 0) && (*r >= *c);
    let fac = if pick { *m } else { x.wrapping_sub(*m) };
    *pm |= u64::from(pick) << x;
    *r = if pick { *r - *c } else { *r };
    *m -= u32::from(pick);
    *c = if *m > 0 { (c.wrapping_mul(u64::from(fac)) >> tz).wrapping_mul(inv) } else { 0 };
}

/// Branchless single Pascal-triangle unranking step in `u32` (for `x <= 26`, where `max c * fac < 2^28`).
#[inline(always)]
fn cns_step_u32(x: u32, tz: u32, inv: u32, c: &mut u32, m: &mut u32, r: &mut u32, pm: &mut u64) {
    let pick = (*m > 0) && (*r >= *c);
    let fac = if pick { *m } else { x.wrapping_sub(*m) };
    *pm |= u64::from(pick) << x;
    *r = if pick { *r - *c } else { *r };
    *m -= u32::from(pick);
    *c = if *m > 0 { (c.wrapping_mul(fac) >> tz).wrapping_mul(inv) } else { 0 };
}

/// Compute the four independent CNS subset bitmasks `(pm0, pm1, pm2, pm3)` in lockstep (`x = 63..=1`)
/// sharing a single `0 B` ROM odd-inverse per `x`, switching to `u32` for `x <= 26`.
#[inline(always)]
fn wots_mt_unrank_masks(digest16: &[u8; N]) -> (u64, u64, u64, u64) {
    let lo = u64::from_le_bytes([digest16[0], digest16[1], digest16[2], digest16[3], digest16[4], digest16[5], digest16[6], digest16[7]]);
    let hi = u64::from_le_bytes([digest16[8], digest16[9], digest16[10], digest16[11], digest16[12], digest16[13], digest16[14], digest16[15]]);

    let mut r0 = lo & ((1u64 << 57) - 1);
    let mut r1 = ((lo >> 57) | (hi << 7)) & ((1u64 << 35) - 1);
    let mut r2 = u32::try_from((hi >> 28) & ((1u64 << 24) - 1)).expect("24-bit rank");
    let mut r3 = u32::try_from((hi >> 52) & ((1u64 << 12) - 1)).expect("12-bit rank");

    let (mut c0, mut m0, mut pm0) = (INIT_C0, 23u32, 0u64);
    let (mut c1, mut m1, mut pm1) = (INIT_C1, 14u32, 0u64);
    let (mut c2, mut m2, mut pm2) = (u32::try_from(INIT_C2).expect("C(26,12) < 2^24"), 12u32, 0u64);
    let (mut c3, mut m3, mut pm3) = (u32::try_from(INIT_C3).expect("C(14,9) < 2^11"), 9u32, 0u64);

    #[cfg(not(target_arch = "arm"))]
    {
        macro_rules! step1 {
            ($($x:literal),*) => { $( { const P: (u32, u64) = odd_inv_u64($x); cns_step_u64($x, P.0, P.1, &mut c0, &mut m0, &mut r0, &mut pm0); } )* };
        }
        macro_rules! step2 {
            ($($x:literal),*) => { $( { const P: (u32, u64) = odd_inv_u64($x); cns_step_u64($x, P.0, P.1, &mut c0, &mut m0, &mut r0, &mut pm0); cns_step_u64($x, P.0, P.1, &mut c1, &mut m1, &mut r1, &mut pm1); } )* };
        }
        step1!(63, 62, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48, 47, 46, 45, 44, 43, 42, 41);
        step2!(40, 39, 38, 37, 36, 35, 34, 33, 32, 31, 30, 29, 28, 27);
        let (mut c0s, mut r0s) = (u32::try_from(c0).expect("c0 < 2^25"), u32::try_from(r0).expect("r0 < 2^25"));
        let (mut c1s, mut r1s) = (u32::try_from(c1).expect("c1 < 2^25"), u32::try_from(r1).expect("r1 < 2^25"));
        macro_rules! step3 {
            ($($x:literal),*) => { $( { const P: (u32, u32) = odd_inv_u32($x); cns_step_u32($x, P.0, P.1, &mut c0s, &mut m0, &mut r0s, &mut pm0); cns_step_u32($x, P.0, P.1, &mut c1s, &mut m1, &mut r1s, &mut pm1); cns_step_u32($x, P.0, P.1, &mut c2, &mut m2, &mut r2, &mut pm2); } )* };
        }
        macro_rules! step4 {
            ($($x:literal),*) => { $( { const P: (u32, u32) = odd_inv_u32($x); cns_step_u32($x, P.0, P.1, &mut c0s, &mut m0, &mut r0s, &mut pm0); cns_step_u32($x, P.0, P.1, &mut c1s, &mut m1, &mut r1s, &mut pm1); cns_step_u32($x, P.0, P.1, &mut c2, &mut m2, &mut r2, &mut pm2); cns_step_u32($x, P.0, P.1, &mut c3, &mut m3, &mut r3, &mut pm3); } )* };
        }
        step3!(26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15);
        step4!(14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1);
    }
    #[cfg(target_arch = "arm")]
    {
        for x in (41u32..=63).rev() {
            let (tz, inv) = odd_inv_u64(x);
            cns_step_u64(x, tz, inv, &mut c0, &mut m0, &mut r0, &mut pm0);
        }
        for x in (27u32..=40).rev() {
            let (tz, inv) = odd_inv_u64(x);
            cns_step_u64(x, tz, inv, &mut c0, &mut m0, &mut r0, &mut pm0);
            cns_step_u64(x, tz, inv, &mut c1, &mut m1, &mut r1, &mut pm1);
        }
        let (mut c0s, mut r0s) = (u32::try_from(c0).expect("c0 < 2^25"), u32::try_from(r0).expect("r0 < 2^25"));
        let (mut c1s, mut r1s) = (u32::try_from(c1).expect("c1 < 2^25"), u32::try_from(r1).expect("r1 < 2^25"));
        for x in (15u32..=26).rev() {
            let (tz, inv) = odd_inv_u32(x);
            cns_step_u32(x, tz, inv, &mut c0s, &mut m0, &mut r0s, &mut pm0);
            cns_step_u32(x, tz, inv, &mut c1s, &mut m1, &mut r1s, &mut pm1);
            cns_step_u32(x, tz, inv, &mut c2, &mut m2, &mut r2, &mut pm2);
        }
        for x in (1u32..=14).rev() {
            let (tz, inv) = odd_inv_u32(x);
            cns_step_u32(x, tz, inv, &mut c0s, &mut m0, &mut r0s, &mut pm0);
            cns_step_u32(x, tz, inv, &mut c1s, &mut m1, &mut r1s, &mut pm1);
            cns_step_u32(x, tz, inv, &mut c2, &mut m2, &mut r2, &mut pm2);
            cns_step_u32(x, tz, inv, &mut c3, &mut m3, &mut r3, &mut pm3);
        }
    }
    pm0 |= u64::from(m0 > 0);
    pm1 |= u64::from(m1 > 0);
    pm2 |= u64::from(m2 > 0);
    pm3 |= u64::from(m3 > 0);
    (pm0, pm1, pm2, pm3)
}

/// Host-only (`22 KiB`, L1D-resident) lookup tables for 2-bit speculative CNS unranking:
/// `BINOM` (`12 KiB`), `C15_9` (`8 KiB` direct 12-bit mask), and `BYTE_POS` (`2 KiB` byte-to-indices).
/// Embedded 32-bit ARM targets (`#[cfg(target_arch = "arm")]`) and standalone `blincs-verify` keep `0 B` ROM.
#[cfg(not(target_arch = "arm"))]
const BINOM: [[u64; 24]; 64] = {
    let mut t = [[0u64; 24]; 64];
    let mut n = 0usize;
    while n < 64 {
        t[n][0] = 1;
        let mut k = 1usize;
        while k < 24 && k <= n {
            t[n][k] = t[n - 1][k - 1] + t[n - 1][k];
            k += 1;
        }
        n += 1;
    }
    t
};

#[cfg(not(target_arch = "arm"))]
const C15_9: [u16; 4096] = {
    let mut out = [0u16; 4096];
    let mut ri = 0usize;
    while ri < 4096 {
        let mut r = ri as u64;
        let mut m = 9usize;
        let mut pm = 0u16;
        let mut x = 14usize;
        while x >= 1 {
            let c = BINOM[x][m];
            if m > 0 && r >= c {
                pm |= 1u16 << x;
                r -= c;
                m -= 1;
            }
            x -= 1;
        }
        if m > 0 {
            pm |= 1;
        }
        out[ri] = pm;
        ri += 1;
    }
    out
};

#[cfg(not(target_arch = "arm"))]
const BYTE_POS: [[u8; 8]; 256] = {
    let mut t = [[0u8; 8]; 256];
    let mut b = 0usize;
    while b < 256 {
        let mut n = 0usize;
        let mut i = 0u8;
        while i < 8 {
            if ((b >> i) & 1) != 0 {
                t[b][n] = i;
                n += 1;
            }
            i += 1;
        }
        b += 1;
    }
    t
};

#[cfg(not(target_arch = "arm"))]
#[inline(always)]
fn step2_binom<const X: usize>(m: &mut usize, r: &mut u64, pm: &mut u64) {
    let row0 = &BINOM[X];
    let row1 = &BINOM[X - 1];
    let cm = *m;
    let c0 = row0[cm];
    let c1s = row1[cm];
    let c1p = row1[cm.saturating_sub(1)];
    let p0 = (cm > 0) && (*r >= c0);
    let r1 = if p0 { *r - c0 } else { *r };
    let m1 = cm - usize::from(p0);
    let c1 = if p0 { c1p } else { c1s };
    let p1 = (m1 > 0) && (r1 >= c1);
    *r = if p1 { r1 - c1 } else { r1 };
    *m = m1 - usize::from(p1);
    *pm |= (u64::from(p0) << X) | (u64::from(p1) << (X - 1));
}

/// Branchless direct active-bucket unranking for wide `WOTS-MT` verification: returns `active[0..41]`
/// where `active[0..6]` = `v=4`, `[6..15]` = `v=3`, `[15..27]` = `v=2`, `[27..41]` = `v=1`.
#[cfg(not(target_arch = "arm"))]
#[inline]
pub(crate) fn wots_mt_unrank_active(digest16: &[u8; N]) -> [u8; 41] {
    let lo = u64::from_le_bytes([digest16[0], digest16[1], digest16[2], digest16[3], digest16[4], digest16[5], digest16[6], digest16[7]]);
    let hi = u64::from_le_bytes([digest16[8], digest16[9], digest16[10], digest16[11], digest16[12], digest16[13], digest16[14], digest16[15]]);

    let mut r0 = lo & ((1u64 << 57) - 1);
    let mut r1 = ((lo >> 57) | (hi << 7)) & ((1u64 << 35) - 1);
    let mut r2 = (hi >> 28) & ((1u64 << 24) - 1);
    let r3 = usize::try_from((hi >> 52) & 0xFFF).expect("12-bit rank");

    let (mut m0, mut pm0) = (23usize, 0u64);
    let (mut m1, mut pm1) = (14usize, 0u64);
    let (mut m2, mut pm2) = (12usize, 0u64);

    let c63 = BINOM[63][23];
    if r0 >= c63 {
        r0 -= c63;
        m0 = 22;
        pm0 = 1u64 << 63;
    }
    macro_rules! u0 {
        ($($x:literal),*) => { $( step2_binom::<$x>(&mut m0, &mut r0, &mut pm0); )* };
    }
    macro_rules! u01 {
        ($($x:literal),*) => { $( step2_binom::<$x>(&mut m0, &mut r0, &mut pm0); step2_binom::<$x>(&mut m1, &mut r1, &mut pm1); )* };
    }
    macro_rules! u012 {
        ($($x:literal),*) => { $( step2_binom::<$x>(&mut m0, &mut r0, &mut pm0); step2_binom::<$x>(&mut m1, &mut r1, &mut pm1); step2_binom::<$x>(&mut m2, &mut r2, &mut pm2); )* };
    }
    u0!(62, 60, 58, 56, 54, 52, 50, 48, 46, 44, 42);
    u01!(40, 38, 36, 34, 32, 30, 28);
    u012!(26, 24, 22, 20, 18, 16, 14, 12, 10, 8, 6, 4, 2);
    pm0 |= u64::from(m0 > 0);
    pm1 |= u64::from(m1 > 0);
    pm2 |= u64::from(m2 > 0);
    let pm3 = u64::from(C15_9[r3]);

    // Unpack the 41 active positions of !pm0 in 8 unaligned u64 stores (1 byte-table load + 1 add each).
    // Maximum pre-store `n1` is `41` (all 41 active bits in earlier bytes), so `n1 + 8 <= 49`.
    let mut a1 = [0u8; 49];
    let mut n1 = 0usize;
    let inv0 = !pm0;
    for k in 0..8usize {
        let b = usize::try_from((inv0 >> (k * 8)) & 0xFF).expect("byte");
        let base = u64::try_from(k * 8).expect("k < 8") * 0x0101_0101_0101_0101u64;
        let w = u64::from_le_bytes(BYTE_POS[b]) + base;
        a1[n1..n1 + 8].copy_from_slice(&w.to_le_bytes());
        n1 += usize::try_from(b.count_ones()).expect("popcnt <= 8");
    }

    let mut a2 = [0u8; 28];
    let mut a3 = [0u8; 16];
    let mut b1 = [0u8; 15];
    let mut b2 = [0u8; 13];
    let mut b3 = [0u8; 10];
    let mut b4 = [0u8; 7];

    let (mut p1, mut n2) = (0usize, 0usize);
    for (i, &ch) in a1.iter().enumerate().take(41) {
        let bit = usize::from(((pm1 >> i) & 1) != 0);
        b1[p1] = ch;
        p1 += bit;
        a2[n2] = ch;
        n2 += 1 - bit;
    }
    let (mut p2, mut n3) = (0usize, 0usize);
    for (i, &ch) in a2.iter().enumerate().take(27) {
        let bit = usize::from(((pm2 >> i) & 1) != 0);
        b2[p2] = ch;
        p2 += bit;
        a3[n3] = ch;
        n3 += 1 - bit;
    }
    let (mut p3, mut p4) = (0usize, 0usize);
    for (i, &ch) in a3.iter().enumerate().take(15) {
        let bit = usize::from(((pm3 >> i) & 1) != 0);
        b3[p3] = ch;
        p3 += bit;
        b4[p4] = ch;
        p4 += 1 - bit;
    }
    assert!(n1 == 41 && p1 == 14 && p2 == 12 && p3 == 9 && p4 == 6);
    let mut active = [0u8; 41];
    active[0..6].copy_from_slice(&b4[..6]);
    active[6..15].copy_from_slice(&b3[..9]);
    active[15..27].copy_from_slice(&b2[..12]);
    active[27..41].copy_from_slice(&b1[..14]);
    active
}

/// Table-free bit-sliced fixed-type `WOTS-MT` unranking (`BLINCS_SPEC.tex` Algorithm 1):
/// maps a 16-byte digest injectively to 64 verifier step counts `v[0..64] in {0..=4}` with
/// exact fixed multiplicities `(23, 14, 12, 9, 6)` and exact sum `89`.
#[inline]
pub(crate) fn wots_mt_unrank(digest16: &[u8; N]) -> [u8; WOTS_LEN] {
    let (pm0, pm1, pm2, pm3) = wots_mt_unrank_masks(digest16);

    let mut digits = [4u8; WOTS_LEN];
    let mut avail = [0u8; WOTS_LEN];
    let mut n1 = 0usize;
    for (i, d_slot) in digits.iter_mut().enumerate() {
        let bit = usize::from(((pm0 >> i) & 1) != 0);
        *d_slot = if bit != 0 { 0 } else { 4 };
        avail[n1] = u8::try_from(i).expect("i < 64");
        n1 += 1 - bit;
    }
    let mut n2 = 0usize;
    for i in 0..41usize {
        let ch = avail[i];
        let bit = usize::from(((pm1 >> i) & 1) != 0);
        let idx = usize::from(ch);
        digits[idx] = if bit != 0 { 1 } else { digits[idx] };
        avail[n2] = ch;
        n2 += 1 - bit;
    }
    let mut n3 = 0usize;
    for i in 0..27usize {
        let ch = avail[i];
        let bit = usize::from(((pm2 >> i) & 1) != 0);
        let idx = usize::from(ch);
        digits[idx] = if bit != 0 { 2 } else { digits[idx] };
        avail[n3] = ch;
        n3 += 1 - bit;
    }
    for (i, &ch) in avail.iter().enumerate().take(15) {
        let bit = ((pm3 >> i) & 1) != 0;
        let idx = usize::from(ch);
        digits[idx] = if bit { 3 } else { digits[idx] };
    }
    digits
}
