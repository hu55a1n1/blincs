//! Message-selector bit extraction and host-accelerated `WOTS-MT` unranking.
//!
//! Standalone table-free CNS unranking lives once in `blincs-verify`; this module adds the
//! `22 KiB` L1D-resident host (`std` + non-ARM) lookup tables (`BINOM`, `C15_9`, `BYTE_POS`)
//! so `no_std` and 32-bit ARM builds keep `0 B` lookup-table ROM while desktop/server builds
//! get 2-bit speculative CNS unranking for both signing and verification.

use crate::params::{FORS_K, N, WOTS_LEN};

/// Parsed selector fields extracted from `X = H_MSG_FIN(P, D_msg)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Selector {
    pub(crate) fors_idx: [u16; FORS_K],
    pub(crate) j: u32,
}

#[inline]
pub(crate) fn parse_selector(x: &[u8; 32]) -> Selector {
    let (fors_idx, j) = blincs_verify::__internal::parse_selector(x);
    Selector { fors_idx, j }
}

/// Host-only (`std` + non-ARM, `22 KiB`, L1D-resident) lookup tables for 2-bit speculative CNS
/// unranking: `BINOM` (`12 KiB`), `C15_9` (`8 KiB` direct 12-bit mask), and `BYTE_POS` (`2 KiB`).
/// `#![no_std]` builds, 32-bit ARM targets, and standalone `blincs-verify` keep `0 B` ROM.
#[cfg(all(feature = "std", not(target_arch = "arm")))]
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

#[cfg(all(feature = "std", not(target_arch = "arm")))]
const C15_9: [u16; 4096] = {
    let mut t = [0u16; 4096];
    let mut r_init = 0usize;
    while r_init < 4096 {
        let mut r = r_init as u64;
        let mut m = 9usize;
        let mut mask = 0u16;
        let mut x = 14usize;
        loop {
            let c = BINOM[x][m];
            if m > 0 && r >= c {
                r -= c;
                m -= 1;
                mask |= 1u16 << x;
            }
            if x == 0 {
                break;
            }
            x -= 1;
        }
        t[r_init] = mask;
        r_init += 1;
    }
    t
};

#[cfg(all(feature = "std", not(target_arch = "arm")))]
const BYTE_POS: [[u8; 8]; 256] = {
    let mut t = [[0u8; 8]; 256];
    let mut b = 0usize;
    while b < 256 {
        let mut out = [0u8; 8];
        let mut n = 0usize;
        let mut bit = 0usize;
        while bit < 8 {
            if ((b >> bit) & 1) != 0 {
                out[n] = bit as u8;
                n += 1;
            }
            bit += 1;
        }
        t[b] = out;
        b += 1;
    }
    t
};

/// 2-bit speculative table-driven CNS unranking step for bits `(X, X - 1)`.
#[cfg(all(feature = "std", not(target_arch = "arm")))]
#[inline(always)]
fn step2_binom<const X: usize>(m: &mut usize, r: &mut u64, pm: &mut u64) {
    let cm = *m;
    let c0 = BINOM[X][cm];
    let c1s = BINOM[X - 1][cm];
    let c1p = BINOM[X - 1][cm.saturating_sub(1)];
    let p0 = (cm > 0) && (*r >= c0);
    let r1 = if p0 { *r - c0 } else { *r };
    let m1 = cm - usize::from(p0);
    let c1 = if p0 { c1p } else { c1s };
    let p1 = (m1 > 0) && (r1 >= c1);
    *r = if p1 { r1 - c1 } else { r1 };
    *m = m1 - usize::from(p1);
    *pm |= (u64::from(p0) << X) | (u64::from(p1) << (X - 1));
}

#[cfg(all(feature = "std", not(target_arch = "arm")))]
#[inline]
fn wots_mt_unrank_masks_fast(digest16: &[u8; N]) -> (u64, u64, u64, u64) {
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
    (pm0, pm1, pm2, pm3)
}

/// Branchless direct active-bucket unranking for wide `WOTS-MT` verification: returns `active[0..41]`
/// where `active[0..6]` = `v=4`, `[6..15]` = `v=3`, `[15..27]` = `v=2`, `[27..41]` = `v=1`.
#[cfg(all(feature = "std", not(target_arch = "arm")))]
#[inline]
pub(crate) fn wots_mt_unrank_active(digest16: &[u8; N]) -> [u8; 41] {
    let (pm0, pm1, pm2, pm3) = wots_mt_unrank_masks_fast(digest16);
    // Unpack the 41 active positions of !pm0 in 8 unaligned u64 stores (1 byte-table load + 1 add each).
    // Maximum pre-store `n1` is `41`, so `n1 + 8 <= 49`.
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
    assert!(n1 == 41);
    blincs_verify::__internal::partition_active_buckets(&a1, pm1, pm2, pm3)
}

#[cfg(all(not(feature = "std"), not(target_arch = "arm")))]
#[inline]
pub(crate) fn wots_mt_unrank_active(digest16: &[u8; N]) -> [u8; 41] {
    blincs_verify::__internal::wots_mt_unrank_active(digest16)
}

/// Fixed-type `WOTS-MT` unranking: maps a 16-byte digest injectively to 64 verifier step counts
/// `v[0..64] in {0..=4}` with exact fixed multiplicities `(23, 14, 12, 9, 6)` and exact sum `89`.
#[inline]
pub(crate) fn wots_mt_unrank(digest16: &[u8; N]) -> [u8; WOTS_LEN] {
    #[cfg(all(feature = "std", not(target_arch = "arm")))]
    {
        let active = wots_mt_unrank_active(digest16);
        let mut digits = [0u8; WOTS_LEN];
        for (i, &ch) in active.iter().enumerate() {
            digits[usize::from(ch)] = if i < 6 {
                4
            } else if i < 15 {
                3
            } else if i < 27 {
                2
            } else {
                1
            };
        }
        digits
    }
    #[cfg(any(not(feature = "std"), target_arch = "arm"))]
    {
        blincs_verify::__internal::wots_mt_unrank(digest16)
    }
}
