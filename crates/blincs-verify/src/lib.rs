//! Standalone `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation, zero-ROM-table verifier
//! for BLINCS (`SLINCS-128[BLAKE3]`, rev `2026-12-10-r2`).
//!
//! Provides two independent verification entry points:
//! - [`VerifyingKey::verify`]: wide-batched SIMD verification over an in-memory `&[u8; 6656]`
//!   signature (16-lane FORS + zero-copy 4-wave ping-pong `WOTS-MT` on desktop/server, low-stack
//!   16-chain `WOTS-MT` chunking on 32-bit ARM).
//! - [`VerifyingKey::verify_streaming`]: strict single-pass forward-streaming verification consuming
//!   bytes `0..6656` monotonically with zero full-signature buffer (~1.5 KiB streaming working
//!   storage, excluding caller and BLAKE3 kernel frames).

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Hash, Mode, convenience, initialize};
use core::error::Error;
use core::fmt;
#[cfg(feature = "std")]
use std::io::{self, Write};

const RECHECK_CHUNK_LIMIT: usize = 16_384;

/// Normative suite identifier for BLINCS (`SLINCS-128[BLAKE3]`).
pub const SUITE_NAME: &str = "SLINCS-128[BLAKE3]";
/// Byte length of a [`VerifyingKey`] (`48` bytes: `P(32) || root(16)`).
pub const VERIFYING_KEY_LEN: usize = 48;
/// Byte length of a BLINCS wire signature (`6,656` bytes).
pub const SIGNATURE_LEN: usize = 6_656;

const N: usize = 16;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;

const HT_LAYERS: usize = 3;
const H_L0: usize = 8;
const H_L1: usize = 8;
const H_L2: usize = 14;
const HYPER_MASK: u32 = (1u32 << 30) - 1;

const WOTS_STEPS: u8 = 4;
const WOTS_LEN: usize = 64;
const WOTS_LAYER_LEN: usize = WOTS_LEN * N;

const FORS_K: usize = 16;
const FORS_A: usize = 11;
const FORS_MASK: u16 = (1u16 << FORS_A) - 1;
const FORS_RECORD_LEN: usize = (1 + FORS_A) * N;

const WIRE_SALT_OFF: usize = 0;
const WIRE_FORS_OFF: usize = 32;
const WIRE_L0_WOTS_OFF: usize = 3_104;
const WIRE_L0_AUTH_OFF: usize = 4_128;
const WIRE_L1_WOTS_OFF: usize = 4_256;
const WIRE_L1_AUTH_OFF: usize = 5_280;
const WIRE_L2_WOTS_OFF: usize = 5_408;
const WIRE_L2_AUTH_OFF: usize = 6_432;

const DOM_K_MSG: u64 = 0x1;
const DOM_H_MSG_FIN: u64 = 0x2;
const DOM_FORS_LEAF: u64 = 0x5;
const DOM_FORS_NODE: u64 = 0x6;
const DOM_FORS_QUAD: u64 = 0x7;
const DOM_WOTS_CHAIN: u64 = 0x9;
const DOM_WOTS_QUAD: u64 = 0xA;
const DOM_HT_NODE: u64 = 0xB;

#[inline]
const fn t_k_msg() -> u64 {
    DOM_K_MSG << 54
}
#[inline]
const fn t_h_msg_fin() -> u64 {
    DOM_H_MSG_FIN << 54
}
#[inline]
const fn t_fors_leaf(j: u32, tree: u8, leaf: u16) -> u64 {
    (DOM_FORS_LEAF << 54) | ((j as u64) << 15) | ((tree as u64) << 11) | (leaf as u64)
}
#[inline]
const fn t_fors_node(j: u32, tree: u8, h: u8, u: u16) -> u64 {
    (DOM_FORS_NODE << 54) | ((j as u64) << 19) | ((tree as u64) << 15) | ((h as u64) << 11) | (u as u64)
}
#[inline]
const fn t_fors_quad(j: u32, lvl: u8, q: u8) -> u64 {
    (DOM_FORS_QUAD << 54) | ((j as u64) << 4) | ((lvl as u64) << 2) | (q as u64)
}
#[inline]
const fn t_wots_chain(layer: u8, tree: u32, leaf: u16, c: u8, step: u8) -> u64 {
    (DOM_WOTS_CHAIN << 54) | ((layer as u64) << 44) | ((tree as u64) << 22) | ((leaf as u64) << 8) | ((c as u64) << 2) | (step as u64)
}
#[inline]
const fn t_wots_quad(layer: u8, tree: u32, leaf: u16, lvl: u8, q: u8) -> u64 {
    (DOM_WOTS_QUAD << 54) | ((layer as u64) << 42) | ((tree as u64) << 20) | ((leaf as u64) << 6) | ((lvl as u64) << 4) | (q as u64)
}
#[inline]
const fn t_ht_node(layer: u8, tree: u32, h: u8, u: u16) -> u64 {
    (DOM_HT_NODE << 54) | ((layer as u64) << 40) | ((tree as u64) << 18) | ((h as u64) << 14) | (u as u64)
}

/// Error returned when a signature does not verify under a [`VerifyingKey`] and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSignature;

impl fmt::Display for InvalidSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid BLINCS signature")
    }
}

impl Error for InvalidSignature {}

/// Streaming byte sink passed to [`VerifyingKey::verify_with`], [`VerifyingKey::verify_streaming`],
/// and `blincs`'s streaming signing methods.
///
/// Feed raw message bytes via [`Sink::update`] (or `std::io::Write` / `std::io::copy` when the
/// `std` feature is enabled). The underlying keyed-BLAKE3 key (`K_msg` or `K_salt`) is initialized
/// before the caller's closure runs and is never exposed through this type. Each callback receives
/// `&mut Sink<'s>` under a higher-ranked `for<'s>` bound, preventing nested callbacks from
/// exchanging two sinks between independently scoped invocations in safe Rust.
pub struct Sink<'a> {
    hasher: &'a mut convenience::Hasher,
    recheck_hasher: Option<&'a mut convenience::Hasher>,
    total_bytes: u64,
}

impl fmt::Debug for Sink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sink").field("total_bytes", &self.total_bytes).finish()
    }
}

impl<'a> Sink<'a> {
    #[inline]
    fn new(hasher: &'a mut convenience::Hasher, recheck_hasher: Option<&'a mut convenience::Hasher>) -> Self {
        Self { hasher, recheck_hasher, total_bytes: 0 }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.total_bytes =
            u64::try_from(bytes.len()).ok().and_then(|n| self.total_bytes.checked_add(n)).expect("BLINCS: streamed message exceeds u64::MAX bytes");
        if let Some(recheck) = &mut self.recheck_hasher {
            for chunk in bytes.chunks(RECHECK_CHUNK_LIMIT) {
                self.hasher.update(chunk);
                recheck.update(chunk);
            }
        } else {
            self.hasher.update(bytes);
        }
    }

    /// Feed a slice of message bytes into the keyed-BLAKE3 stream (`H_MSG` or `H_SALT`).
    ///
    /// **Crash-Only contract:** panics immediately if the cumulative byte count would exceed
    /// `u64::MAX` (`18.4` exabytes, BLAKE3's defined length bound).
    pub fn update(&mut self, bytes: &[u8]) {
        self.push(bytes);
    }
}

#[cfg(feature = "std")]
impl Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.push(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[inline(never)]
fn hash_message_with<E>(key: &[u8; 32], produce: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), E>) -> Result<([u8; 32], u64), E> {
    initialize();
    let mut primary = convenience::Hasher::new(Mode::Keyed(key), None);
    let mut sink = Sink::new(&mut primary, None);
    produce(&mut sink)?;
    let total_bytes = sink.total_bytes;
    Ok((*primary.finalize().as_bytes(), total_bytes))
}

/// Error returned by [`VerifyingKey::verify_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError<E> {
    /// The signature failed cryptographic verification.
    InvalidSignature,
    /// The caller's message producer returned an error.
    Producer(E),
}

impl<E: fmt::Display> fmt::Display for VerifyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignature => fmt::Display::fmt(&InvalidSignature, f),
            Self::Producer(e) => write!(f, "message producer failed: {e}"),
        }
    }
}

impl<E: Error + 'static> Error for VerifyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Producer(e) => Some(e),
            Self::InvalidSignature => None,
        }
    }
}

/// Error returned by [`VerifyingKey::verify_streaming`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamVerifyError<R, M = R> {
    /// The signature failed cryptographic verification.
    InvalidSignature,
    /// The caller's forward signature reader returned an error.
    Reader(R),
    /// The caller's message producer returned an error.
    Message(M),
}

impl<R: fmt::Display, M: fmt::Display> fmt::Display for StreamVerifyError<R, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignature => fmt::Display::fmt(&InvalidSignature, f),
            Self::Reader(e) => write!(f, "signature reader failed: {e}"),
            Self::Message(e) => write!(f, "message producer failed: {e}"),
        }
    }
}

impl<R: Error + 'static, M: Error + 'static> Error for StreamVerifyError<R, M> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Reader(e) => Some(e),
            Self::Message(e) => Some(e),
            Self::InvalidSignature => None,
        }
    }
}

/// 48-byte BLINCS (`SLINCS-128[BLAKE3]`) verifying key (`PK = P(32) || root(16)`).
#[derive(Clone, Copy)]
pub struct VerifyingKey {
    bytes: [u8; VERIFYING_KEY_LEN],
}

impl VerifyingKey {
    /// Construct a `VerifyingKey` from its 48-byte canonical wire encoding (`P(32) || root(16)`).
    #[inline]
    pub fn from_bytes(bytes: &[u8; VERIFYING_KEY_LEN]) -> Self {
        initialize();
        Self { bytes: *bytes }
    }

    /// View the 48-byte canonical wire encoding (`P(32) || root(16)`).
    #[inline]
    pub fn as_bytes(&self) -> &[u8; VERIFYING_KEY_LEN] {
        &self.bytes
    }

    /// View the 16-byte layer-2 Merkle root (`PK[32..48]`).
    #[inline]
    pub fn root(&self) -> &[u8; N] {
        self.bytes[KEY_LEN..].try_into().unwrap()
    }

    #[inline]
    fn split(&self) -> ([u8; KEY_LEN], [u8; N]) {
        let mut p = [0u8; KEY_LEN];
        let mut root = [0u8; N];
        p.copy_from_slice(&self.bytes[..KEY_LEN]);
        root.copy_from_slice(&self.bytes[KEY_LEN..]);
        (p, root)
    }

    /// Verify a `6,656 B` wire signature over an in-memory `message` using the wide-batched SIMD path.
    pub fn verify(&self, message: &[u8], sig: &[u8; SIGNATURE_LEN]) -> Result<(), InvalidSignature> {
        let (p, root) = self.split();
        let pub_th = TreeHasher::new(Mode::Keyed(&p)).on_this_core();
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let k_msg = *pub_th.compress_at(&r, t_k_msg()).as_bytes();
        let d_msg = if message.len() <= 64 {
            *TreeHasher::new(Mode::Keyed(&k_msg)).on_this_core().compress_at(message, 0).as_bytes()
        } else {
            *convenience::hash_with(Mode::Keyed(&k_msg), message).as_bytes()
        };
        let x = *pub_th.compress_at(&d_msg, t_h_msg_fin()).as_bytes();
        if verify_slice_from_x(&pub_th, &root, &x, sig) { Ok(()) } else { Err(InvalidSignature) }
    }

    /// Verify a `6,656 B` wire signature over a streamed message in a single forward pass.
    pub fn verify_with<E>(&self, sig: &[u8; SIGNATURE_LEN], feed: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), E>) -> Result<(), VerifyError<E>> {
        let (p, root) = self.split();
        let pub_th = TreeHasher::new(Mode::Keyed(&p)).on_this_core();
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let k_msg = *pub_th.compress_at(&r, t_k_msg()).as_bytes();
        let (d_msg, _) = hash_message_with(&k_msg, feed).map_err(VerifyError::Producer)?;
        let x = *pub_th.compress_at(&d_msg, t_h_msg_fin()).as_bytes();
        if verify_slice_from_x(&pub_th, &root, &x, sig) { Ok(()) } else { Err(VerifyError::InvalidSignature) }
    }

    /// Single-pass forward-streaming verification consuming the `6,656 B` signature strictly
    /// monotonically from byte `0` to `6,656` via `read_exact` (zero full-signature buffer)
    /// while streaming the message into [`Sink`] (never exposing `K_msg` to the caller).
    /// It does not probe for EOF. If the input must contain only one signature, check for trailing bytes yourself.
    pub fn verify_streaming<R, M>(
        &self,
        mut read_exact: impl FnMut(&mut [u8]) -> Result<(), R>,
        feed_message: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), M>,
    ) -> Result<(), StreamVerifyError<R, M>> {
        let (p, root) = self.split();
        let pub_th = TreeHasher::new(Mode::Keyed(&p)).on_this_core();

        // 1. Read 32 B salt R -> K_msg -> stream message into Sink -> D_msg -> X -> (fors_idx[16], J).
        let mut r = [0u8; SALT_LEN];
        read_exact(&mut r).map_err(StreamVerifyError::Reader)?;
        let k_msg = *pub_th.compress_at(&r, t_k_msg()).as_bytes();
        let (d_msg, _) = hash_message_with(&k_msg, feed_message).map_err(StreamVerifyError::Message)?;
        let x = *pub_th.compress_at(&d_msg, t_h_msg_fin()).as_bytes();
        let (fors_idx, j) = parse_selector(&x);
        let (trees, leaves) = ht_coords(j);

        // 2. Stream 16 FORS records (192 B each) -> QuadFold16 -> val_0.
        let mut cur = stream_fors(&pub_th, j, &fors_idx, &mut read_exact)?;

        // 3. Stream 3 hypertree layers [8, 8, 14] (WOTS-MT in 256 B chunks + auth path).
        let heights = [H_L0, H_L1, H_L2];
        for (l, &height) in heights.iter().enumerate() {
            let l_u8 = u8::try_from(l).expect("l < 3");
            let wpk = stream_wots_layer(&pub_th, l_u8, trees[l], leaves[l], &cur, &mut read_exact)?;
            cur = stream_ht_path(&pub_th, l_u8, trees[l], leaves[l], height, wpk, &mut read_exact)?;
        }

        if ct_eq_16(&cur, &root) { Ok(()) } else { Err(StreamVerifyError::InvalidSignature) }
    }
}

#[inline]
fn compress_at_n(th: &TreeHasher, input: &[u8], counter: u64) -> [u8; N] {
    let full = *th.compress_at(input, counter).as_bytes();
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

#[inline]
fn order_pair(dst: &mut [u8; 32], cur: &[u8; N], sib: &[u8; N], right_child: bool) {
    let off_cur = usize::from(right_child) * N;
    let off_sib = N - off_cur;
    dst[off_cur..off_cur + N].copy_from_slice(cur);
    dst[off_sib..off_sib + N].copy_from_slice(sib);
}

#[inline]
fn parse_selector(x: &[u8; 32]) -> ([u16; FORS_K], u32) {
    let mut fors_idx = [0u16; FORS_K];
    for (i, slot) in fors_idx.iter_mut().enumerate() {
        let bit = i * FORS_A;
        let byte = bit >> 3;
        let shift = bit & 7;
        let w0 = u32::from(x[byte]);
        let w1 = u32::from(x[byte + 1]);
        let w2 = u32::from(x[byte + 2]);
        *slot = u16::try_from(((w0 | (w1 << 8) | (w2 << 16)) >> shift) & u32::from(FORS_MASK)).expect("fits u16");
    }
    let j = u32::from_le_bytes([x[22], x[23], x[24], x[25]]) & HYPER_MASK;
    (fors_idx, j)
}

#[inline]
fn ht_coords(j: u32) -> ([u32; HT_LAYERS], [u16; HT_LAYERS]) {
    let leaf0 = u16::try_from(j & 0xFF).expect("leaf0 < 256");
    let tree0 = j >> H_L0;
    let leaf1 = u16::try_from(tree0 & 0xFF).expect("leaf1 < 256");
    let tree1 = tree0 >> H_L1;
    let leaf2 = u16::try_from(tree1).expect("leaf2 < 16384");
    ([tree0, tree1, 0], [leaf0, leaf1, leaf2])
}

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

const INIT_C0: u64 = comb_u64(63, 23);
const INIT_C1: u64 = comb_u64(40, 14);
const INIT_C2: u64 = comb_u64(26, 12);
const INIT_C3: u64 = comb_u64(14, 9);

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

#[inline(always)]
fn cns_step_u64(x: u32, tz: u32, inv: u64, c: &mut u64, m: &mut u32, r: &mut u64, pm: &mut u64) {
    let pick = (*m > 0) && (*r >= *c);
    let fac = if pick { *m } else { x.wrapping_sub(*m) };
    *pm |= u64::from(pick) << x;
    *r = if pick { *r - *c } else { *r };
    *m -= u32::from(pick);
    *c = if *m > 0 { (c.wrapping_mul(u64::from(fac)) >> tz).wrapping_mul(inv) } else { 0 };
}

#[inline(always)]
fn cns_step_u32(x: u32, tz: u32, inv: u32, c: &mut u32, m: &mut u32, r: &mut u32, pm: &mut u64) {
    let pick = (*m > 0) && (*r >= *c);
    let fac = if pick { *m } else { x.wrapping_sub(*m) };
    *pm |= u64::from(pick) << x;
    *r = if pick { *r - *c } else { *r };
    *m -= u32::from(pick);
    *c = if *m > 0 { (c.wrapping_mul(fac) >> tz).wrapping_mul(inv) } else { 0 };
}

#[cfg(any(target_arch = "arm", test))]
#[inline]
fn wots_mt_unrank_masks_loop(digest16: &[u8; N]) -> (u64, u64, u64, u64) {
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
    pm0 |= u64::from(m0 > 0);
    pm1 |= u64::from(m1 > 0);
    pm2 |= u64::from(m2 > 0);
    pm3 |= u64::from(m3 > 0);
    (pm0, pm1, pm2, pm3)
}

#[inline(always)]
fn wots_mt_unrank_masks(digest16: &[u8; N]) -> (u64, u64, u64, u64) {
    #[cfg(target_arch = "arm")]
    {
        wots_mt_unrank_masks_loop(digest16)
    }
    #[cfg(not(target_arch = "arm"))]
    {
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

        pm0 |= u64::from(m0 > 0);
        pm1 |= u64::from(m1 > 0);
        pm2 |= u64::from(m2 > 0);
        pm3 |= u64::from(m3 > 0);
        (pm0, pm1, pm2, pm3)
    }
}

#[cfg(not(target_arch = "arm"))]
#[inline]
fn partition_active_buckets(a1: &[u8], pm1: u64, pm2: u64, pm3: u64) -> [u8; 41] {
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
    assert!(p1 == 14 && p2 == 12 && p3 == 9 && p4 == 6);
    let mut active = [0u8; 41];
    active[0..6].copy_from_slice(&b4[..6]);
    active[6..15].copy_from_slice(&b3[..9]);
    active[15..27].copy_from_slice(&b2[..12]);
    active[27..41].copy_from_slice(&b1[..14]);
    active
}

#[cfg(not(target_arch = "arm"))]
#[inline]
fn wots_mt_unrank_active(digest16: &[u8; N]) -> [u8; 41] {
    let (pm0, pm1, pm2, pm3) = wots_mt_unrank_masks(digest16);
    let mut a1 = [0u8; 42];
    let mut n1 = 0usize;
    for i in 0..64usize {
        let keep = usize::from(((pm0 >> i) & 1) == 0);
        a1[n1] = u8::try_from(i).expect("i < 64");
        n1 += keep;
    }
    assert!(n1 == 41);
    partition_active_buckets(&a1, pm1, pm2, pm3)
}

#[inline]
fn wots_mt_unrank(digest16: &[u8; N]) -> [u8; WOTS_LEN] {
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

#[inline]
fn fold_fors_quad(pub_th: &TreeHasher, j: u32, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let (blk0, rem0) = roots.as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    let b0 = t_fors_quad(j, 0, 0);
    let ctr0 = [b0, b0 + 1, b0 + 2, b0 + 3];
    let mut mid4 = [[0u8; N]; 4];
    pub_th.compress_many_at_trunc16(blk0, &ctr0, &mut mid4);
    compress_at_n(pub_th, mid4.as_flattened(), t_fors_quad(j, 1, 0))
}

#[inline(never)]
fn stream_fors<R, M>(
    pub_th: &TreeHasher,
    j: u32,
    fors_idx: &[u16; FORS_K],
    read_exact: &mut impl FnMut(&mut [u8]) -> Result<(), R>,
) -> Result<[u8; N], StreamVerifyError<R, M>> {
    let mut roots = [[0u8; N]; FORS_K];
    let mut s_i = [0u8; N];
    let mut sib = [0u8; N];
    let mut pair = [0u8; 32];
    for (i, &fidx) in fors_idx.iter().enumerate() {
        let i_u8 = u8::try_from(i).expect("i < 16");
        read_exact(&mut s_i).map_err(StreamVerifyError::Reader)?;
        let mut y = compress_at_n(pub_th, &s_i, t_fors_leaf(j, i_u8, fidx));
        let mut idx = usize::from(fidx);
        for h in 1..=FORS_A {
            read_exact(&mut sib).map_err(StreamVerifyError::Reader)?;
            order_pair(&mut pair, &y, &sib, (idx & 1) != 0);
            idx >>= 1;
            y = compress_at_n(pub_th, &pair, t_fors_node(j, i_u8, u8::try_from(h).expect("h <= 11"), u16::try_from(idx).expect("u < 1024")));
        }
        roots[i] = y;
    }
    Ok(fold_fors_quad(pub_th, j, &roots))
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn verify_wots_chunk16(
    pub_th: &TreeHasher,
    layer: u8,
    tree: u32,
    leaf: u16,
    v: &[u8; WOTS_LEN],
    chunk: usize,
    grp: &mut [[u8; N]; 16],
    step_in: &mut [[u8; N]; 16],
    step_ctr: &mut [u64; 16],
    step_idx: &mut [u8; 16],
    step_out: &mut [[u8; N]; 16],
    q_ctr: &mut [u64; 4],
) -> [u8; N] {
    let q_base = chunk * 4;
    let c_base = chunk * 16;
    for step in 0..WOTS_STEPS {
        let min_v = WOTS_STEPS - step;
        let mut cnt = 0usize;
        for (k, &elem) in grp.iter().enumerate() {
            let c = c_base + k;
            if v[c] >= min_v {
                step_in[cnt] = elem;
                step_ctr[cnt] = t_wots_chain(layer, tree, leaf, u8::try_from(c).expect("c < 64"), step);
                step_idx[cnt] = u8::try_from(k).expect("k < 16");
                cnt += 1;
            }
        }
        if cnt > 0 {
            pub_th.compress_many_at_trunc16(&step_in[..cnt], &step_ctr[..cnt], &mut step_out[..cnt]);
            for i in 0..cnt {
                grp[usize::from(step_idx[i])] = step_out[i];
            }
        }
    }
    for (q_rel, slot) in q_ctr.iter_mut().enumerate() {
        *slot = t_wots_quad(layer, tree, leaf, 0, u8::try_from(q_base + q_rel).expect("q < 16"));
    }
    let (blks4, rem) = grp.as_flattened().as_chunks::<64>();
    assert!(rem.is_empty());
    let mut q4 = [[0u8; N]; 4];
    pub_th.compress_many_at_trunc16(blks4, q_ctr, &mut q4);
    compress_at_n(pub_th, q4.as_flattened(), t_wots_quad(layer, tree, leaf, 1, u8::try_from(chunk).expect("chunk < 4")))
}

#[inline(never)]
fn stream_wots_layer<R, M>(
    pub_th: &TreeHasher,
    layer: u8,
    tree: u32,
    leaf: u16,
    digest: &[u8; N],
    read_exact: &mut impl FnMut(&mut [u8]) -> Result<(), R>,
) -> Result<[u8; N], StreamVerifyError<R, M>> {
    let v = wots_mt_unrank(digest);
    let mut mid4 = [[0u8; N]; 4];
    let mut grp = [[0u8; N]; 16];
    let mut step_in = [[0u8; N]; 16];
    let mut step_ctr = [0u64; 16];
    let mut step_idx = [0u8; 16];
    let mut step_out = [[0u8; N]; 16];
    let mut q_ctr = [0u64; 4];

    for (chunk, mid_slot) in mid4.iter_mut().enumerate() {
        read_exact(grp.as_flattened_mut()).map_err(StreamVerifyError::Reader)?;
        *mid_slot = verify_wots_chunk16(pub_th, layer, tree, leaf, &v, chunk, &mut grp, &mut step_in, &mut step_ctr, &mut step_idx, &mut step_out, &mut q_ctr);
    }
    Ok(compress_at_n(pub_th, mid4.as_flattened(), t_wots_quad(layer, tree, leaf, 2, 0)))
}

#[inline(never)]
fn stream_ht_path<R, M>(
    pub_th: &TreeHasher,
    layer: u8,
    tree: u32,
    leaf: u16,
    height: usize,
    mut cur: [u8; N],
    read_exact: &mut impl FnMut(&mut [u8]) -> Result<(), R>,
) -> Result<[u8; N], StreamVerifyError<R, M>> {
    let mut idx = usize::from(leaf);
    let mut sib = [0u8; N];
    let mut pair = [0u8; 32];
    for h in 1..=height {
        read_exact(&mut sib).map_err(StreamVerifyError::Reader)?;
        order_pair(&mut pair, &cur, &sib, (idx & 1) != 0);
        idx >>= 1;
        cur = compress_at_n(pub_th, &pair, t_ht_node(layer, tree, u8::try_from(h).expect("h <= 14"), u16::try_from(idx).expect("u < 8192")));
    }
    Ok(cur)
}

#[inline]
fn verify_slice_from_x(pub_th: &TreeHasher, expected_root: &[u8; N], x: &[u8; 32], sig: &[u8; SIGNATURE_LEN]) -> bool {
    #[cfg(not(target_arch = "arm"))]
    {
        verify_slice_from_x_with(pub_th, expected_root, x, sig, wots_mt_unrank_active)
    }
    #[cfg(target_arch = "arm")]
    {
        verify_slice_from_x_with(pub_th, expected_root, x, sig, |_| [0u8; 41])
    }
}

#[inline(always)]
fn verify_slice_from_x_with<F>(pub_th: &TreeHasher, expected_root: &[u8; N], x: &[u8; 32], sig: &[u8; SIGNATURE_LEN], unrank_active: F) -> bool
where
    F: Fn(&[u8; N]) -> [u8; 41],
{
    #[cfg(target_arch = "arm")]
    let _ = &unrank_active;
    let (fors_idx, j) = parse_selector(x);
    let (trees, leaves) = ht_coords(j);
    let (sig_chunks, sig_rem) = sig.as_chunks::<N>();
    assert!(sig_rem.is_empty());

    let mut fors_indices = [0u32; FORS_K];
    let mut fors_leaf_ctrs = [0u64; FORS_K];
    let mut fors_node_bases = [0u64; FORS_K];
    for (i, &fidx) in fors_idx.iter().enumerate() {
        let i_u8 = u8::try_from(i).expect("i < 16");
        fors_indices[i] = u32::from(fidx);
        fors_leaf_ctrs[i] = t_fors_leaf(j, i_u8, fidx);
        fors_node_bases[i] = t_fors_node(j, i_u8, 1, 0);
    }
    let mut cur_fors = [[0u8; N]; FORS_K];
    pub_th.compress_merkle_paths_trunc16(
        &sig_chunks[WIRE_FORS_OFF / N..WIRE_FORS_OFF / N + FORS_K * (FORS_RECORD_LEN / N)],
        FORS_RECORD_LEN / N,
        FORS_A,
        &fors_indices,
        Some(&fors_leaf_ctrs),
        &fors_node_bases,
        1u64 << 11,
        &mut cur_fors,
    );
    let mut cur = fold_fors_quad(pub_th, j, &cur_fors);

    #[cfg(not(target_arch = "arm"))]
    let mut wots_sc = WotsVerifyScratch::new();
    let layer_meta: [(usize, usize, usize); HT_LAYERS] =
        [(WIRE_L0_WOTS_OFF, WIRE_L0_AUTH_OFF, H_L0), (WIRE_L1_WOTS_OFF, WIRE_L1_AUTH_OFF, H_L1), (WIRE_L2_WOTS_OFF, WIRE_L2_AUTH_OFF, H_L2)];
    for (l, &(wots_off, auth_off, height)) in layer_meta.iter().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        #[cfg(not(target_arch = "arm"))]
        let node = verify_wots_slice_with(&mut wots_sc, pub_th, l_u8, trees[l], leaves[l], &cur, &sig[wots_off..wots_off + WOTS_LAYER_LEN], &unrank_active);
        #[cfg(target_arch = "arm")]
        let node = verify_wots_slice_low_stack(pub_th, l_u8, trees[l], leaves[l], &cur, &sig[wots_off..wots_off + WOTS_LAYER_LEN]);
        let auth_chunk = auth_off / N;
        cur = pub_th.compress_merkle_path_trunc16(
            &node,
            &sig_chunks[auth_chunk..auth_chunk + height],
            u32::from(leaves[l]),
            t_ht_node(l_u8, trees[l], 1, 0),
            1u64 << 14,
        );
    }
    ct_eq_16(&cur, expected_root)
}

#[cfg(not(target_arch = "arm"))]
const WOTS_WAVE_CAP: usize = if cfg!(target_arch = "aarch64") { 23 } else { 32 };

#[cfg(not(target_arch = "arm"))]
struct WotsVerifyScratch {
    endpoints: [[u8; N]; WOTS_LEN],
    w_a: [[u8; N]; WOTS_WAVE_CAP],
    w_b: [[u8; N]; WOTS_WAVE_CAP],
    w_ctr: [u64; WOTS_WAVE_CAP],
    mid16: [[u8; N]; 16],
    mid4: [[u8; N]; 4],
}

#[cfg(not(target_arch = "arm"))]
impl WotsVerifyScratch {
    #[inline]
    fn new() -> Self {
        Self {
            endpoints: [[0u8; N]; WOTS_LEN],
            w_a: [[0u8; N]; WOTS_WAVE_CAP],
            w_b: [[0u8; N]; WOTS_WAVE_CAP],
            w_ctr: [0u64; WOTS_WAVE_CAP],
            mid16: [[0u8; N]; 16],
            mid4: [[0u8; N]; 4],
        }
    }
}

#[cfg(all(test, not(target_arch = "arm")))]
#[inline]
fn verify_wots_slice(pub_th: &TreeHasher, layer: u8, tree: u32, leaf: u16, digest: &[u8; N], wots_wire: &[u8]) -> [u8; N] {
    let mut sc = WotsVerifyScratch::new();
    verify_wots_slice_with(&mut sc, pub_th, layer, tree, leaf, digest, wots_wire, &wots_mt_unrank_active)
}

#[cfg(not(target_arch = "arm"))]
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn verify_wots_slice_with<F>(
    sc: &mut WotsVerifyScratch,
    pub_th: &TreeHasher,
    layer: u8,
    tree: u32,
    leaf: u16,
    digest: &[u8; N],
    wots_wire: &[u8],
    unrank_active: &F,
) -> [u8; N]
where
    F: Fn(&[u8; N]) -> [u8; 41],
{
    let (wots_chunks, rem) = wots_wire.as_chunks::<N>();
    assert!(rem.is_empty() && wots_chunks.len() == WOTS_LEN);
    let w_dst = unrank_active(digest);

    sc.endpoints.copy_from_slice(wots_chunks);

    #[cfg(target_arch = "aarch64")]
    {
        for (s, &c_u8) in w_dst[0..6].iter().enumerate() {
            sc.w_a[s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[s] = t_wots_chain(layer, tree, leaf, c_u8, 0);
        }
        for (s, &c_u8) in w_dst[6..15].iter().enumerate() {
            sc.w_a[6 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[6 + s] = t_wots_chain(layer, tree, leaf, c_u8, 1);
        }
        for (s, &c_u8) in w_dst[15..22].iter().enumerate() {
            sc.w_a[15 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[15 + s] = t_wots_chain(layer, tree, leaf, c_u8, 2);
        }
        pub_th.compress_many_at_trunc16(&sc.w_a[..22], &sc.w_ctr[..22], &mut sc.w_b[..22]);
        for ctr in &mut sc.w_ctr[..22] {
            *ctr += 1;
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..22], &sc.w_ctr[..22], &mut sc.w_a[..22]);
        for (&c_u8, &val) in w_dst[15..22].iter().zip(&sc.w_a[15..22]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for ctr in &mut sc.w_ctr[..15] {
            *ctr += 1;
        }
        for (s, &c_u8) in w_dst[22..27].iter().enumerate() {
            sc.w_a[15 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[15 + s] = t_wots_chain(layer, tree, leaf, c_u8, 2);
        }
        for (s, &c_u8) in w_dst[27..29].iter().enumerate() {
            sc.w_a[20 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[20 + s] = t_wots_chain(layer, tree, leaf, c_u8, 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_a[..22], &sc.w_ctr[..22], &mut sc.w_b[..22]);
        for (&c_u8, &val) in w_dst[6..15].iter().zip(&sc.w_b[6..15]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for (&c_u8, &val) in w_dst[27..29].iter().zip(&sc.w_b[20..22]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for ctr in &mut sc.w_ctr[..6] {
            *ctr += 1;
        }
        for s in 0..5 {
            sc.w_b[6 + s] = sc.w_b[15 + s];
            sc.w_ctr[6 + s] = sc.w_ctr[15 + s] + 1;
        }
        for (s, &c_u8) in w_dst[29..41].iter().enumerate() {
            sc.w_b[11 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[11 + s] = t_wots_chain(layer, tree, leaf, c_u8, 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..23], &sc.w_ctr[..23], &mut sc.w_a[..23]);
        for (&c_u8, &val) in w_dst[0..6].iter().zip(&sc.w_a[0..6]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for (&c_u8, &val) in w_dst[22..27].iter().zip(&sc.w_a[6..11]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for (&c_u8, &val) in w_dst[29..41].iter().zip(&sc.w_a[11..23]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for (s, &c_u8) in w_dst[0..6].iter().enumerate() {
            sc.w_a[s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[s] = t_wots_chain(layer, tree, leaf, c_u8, 0);
        }
        for (s, &c_u8) in w_dst[6..15].iter().enumerate() {
            sc.w_a[6 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[6 + s] = t_wots_chain(layer, tree, leaf, c_u8, 1);
        }
        for (s, &c_u8) in w_dst[15..27].iter().enumerate() {
            sc.w_a[15 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[15 + s] = t_wots_chain(layer, tree, leaf, c_u8, 2);
        }
        for (s, &c_u8) in w_dst[27..32].iter().enumerate() {
            sc.w_a[27 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[27 + s] = t_wots_chain(layer, tree, leaf, c_u8, 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_a[..32], &sc.w_ctr[..32], &mut sc.w_b[..32]);
        for (&c_u8, &val) in w_dst[27..32].iter().zip(&sc.w_b[27..32]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for ctr in &mut sc.w_ctr[..27] {
            *ctr += 1;
        }
        for (s, &c_u8) in w_dst[32..37].iter().enumerate() {
            sc.w_b[27 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[27 + s] = t_wots_chain(layer, tree, leaf, c_u8, 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..32], &sc.w_ctr[..32], &mut sc.w_a[..32]);
        for (&c_u8, &val) in w_dst[15..27].iter().zip(&sc.w_a[15..27]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for (&c_u8, &val) in w_dst[32..37].iter().zip(&sc.w_a[27..32]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for ctr in &mut sc.w_ctr[..15] {
            *ctr += 1;
        }
        sc.w_a[15] = wots_chunks[usize::from(w_dst[37])];
        sc.w_ctr[15] = t_wots_chain(layer, tree, leaf, w_dst[37], 3);
        pub_th.compress_many_at_trunc16(&sc.w_a[..16], &sc.w_ctr[..16], &mut sc.w_b[..16]);
        for (&c_u8, &val) in w_dst[6..15].iter().zip(&sc.w_b[6..15]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        sc.endpoints[usize::from(w_dst[37])] = sc.w_b[15];
        for ctr in &mut sc.w_ctr[..6] {
            *ctr += 1;
        }
        for (s, &c_u8) in w_dst[38..41].iter().enumerate() {
            sc.w_b[6 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[6 + s] = t_wots_chain(layer, tree, leaf, c_u8, 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..9], &sc.w_ctr[..9], &mut sc.w_a[..9]);
        for (&c_u8, &val) in w_dst[0..6].iter().zip(&sc.w_a[0..6]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for (&c_u8, &val) in w_dst[38..41].iter().zip(&sc.w_a[6..9]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
    }

    let base0 = t_wots_quad(layer, tree, leaf, 0, 0);
    for (q, slot) in sc.w_ctr.iter_mut().take(16).enumerate() {
        *slot = base0 + u64::try_from(q).expect("q < 16");
    }
    let (blk0, rem0) = sc.endpoints.as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    pub_th.compress_many_at_trunc16(blk0, &sc.w_ctr[..16], &mut sc.mid16);

    let base1 = t_wots_quad(layer, tree, leaf, 1, 0);
    let ctr4 = [base1, base1 + 1, base1 + 2, base1 + 3];
    let (blk4, rem1) = sc.mid16.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    pub_th.compress_many_at_trunc16(blk4, &ctr4, &mut sc.mid4);
    compress_at_n(pub_th, sc.mid4.as_flattened(), t_wots_quad(layer, tree, leaf, 2, 0))
}

#[cfg(any(target_arch = "arm", test))]
#[inline(never)]
fn verify_wots_slice_low_stack(pub_th: &TreeHasher, layer: u8, tree: u32, leaf: u16, digest: &[u8; N], wots_wire: &[u8]) -> [u8; N] {
    let v = wots_mt_unrank(digest);
    let mut mid4 = [[0u8; N]; 4];
    let mut grp = [[0u8; N]; 16];
    let mut step_in = [[0u8; N]; 16];
    let mut step_ctr = [0u64; 16];
    let mut step_idx = [0u8; 16];
    let mut step_out = [[0u8; N]; 16];
    let mut q_ctr = [0u64; 4];

    for (chunk, mid_slot) in mid4.iter_mut().enumerate() {
        let c_base = chunk * 16;
        for (k, g) in grp.iter_mut().enumerate() {
            let off = (c_base + k) * N;
            g.copy_from_slice(&wots_wire[off..off + N]);
        }
        *mid_slot = verify_wots_chunk16(pub_th, layer, tree, leaf, &v, chunk, &mut grp, &mut step_in, &mut step_ctr, &mut step_idx, &mut step_out, &mut q_ctr);
    }
    compress_at_n(pub_th, mid4.as_flattened(), t_wots_quad(layer, tree, leaf, 2, 0))
}

#[inline]
fn ct_eq_16(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x[..N].copy_from_slice(a);
    y[..N].copy_from_slice(b);
    Hash::from_bytes(x) == y
}

#[inline]
fn ct_eq_48(a: &[u8; VERIFYING_KEY_LEN], b: &[u8; VERIFYING_KEY_LEN]) -> bool {
    let mut a0 = [0u8; 32];
    let mut b0 = [0u8; 32];
    a0.copy_from_slice(&a[..32]);
    b0.copy_from_slice(&b[..32]);
    let mut a1 = [0u8; N];
    let mut b1 = [0u8; N];
    a1.copy_from_slice(&a[32..]);
    b1.copy_from_slice(&b[32..]);
    (Hash::from_bytes(a0) == b0) & ct_eq_16(&a1, &b1)
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_48(&self.bytes, &other.bytes)
    }
}

impl Eq for VerifyingKey {}

impl AsRef<[u8]> for VerifyingKey {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerifyingKey").field(&self.bytes).finish()
    }
}

/// Semver-exempt internal sharing seam consumed exclusively by the exact-version-pinned
/// `blincs` crate so public-domain constants, table-free WOTS-MT unranking, and single-signature
/// verification have exactly one Rust owner while `blincs-verify` remains 100% standalone,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, and `0 B` lookup-table ROM.
#[doc(hidden)]
pub mod __internal {
    use super::*;

    pub const N: usize = super::N;
    pub const KEY_LEN: usize = super::KEY_LEN;
    pub const SALT_LEN: usize = super::SALT_LEN;
    pub const HT_LAYERS: usize = super::HT_LAYERS;
    pub const H_L0: usize = super::H_L0;
    pub const H_L1: usize = super::H_L1;
    pub const H_L2: usize = super::H_L2;
    pub const HYPER_MASK: u32 = super::HYPER_MASK;
    pub const WOTS_STEPS: u8 = super::WOTS_STEPS;
    pub const WOTS_LEN: usize = super::WOTS_LEN;
    pub const WOTS_LAYER_LEN: usize = super::WOTS_LAYER_LEN;
    pub const FORS_K: usize = super::FORS_K;
    pub const FORS_A: usize = super::FORS_A;
    pub const FORS_RECORD_LEN: usize = super::FORS_RECORD_LEN;
    pub const WIRE_SALT_OFF: usize = super::WIRE_SALT_OFF;
    pub const WIRE_FORS_OFF: usize = super::WIRE_FORS_OFF;
    pub const WIRE_L0_WOTS_OFF: usize = super::WIRE_L0_WOTS_OFF;
    pub const WIRE_L0_AUTH_OFF: usize = super::WIRE_L0_AUTH_OFF;
    pub const WIRE_L1_WOTS_OFF: usize = super::WIRE_L1_WOTS_OFF;
    pub const WIRE_L1_AUTH_OFF: usize = super::WIRE_L1_AUTH_OFF;
    pub const WIRE_L2_WOTS_OFF: usize = super::WIRE_L2_WOTS_OFF;
    pub const WIRE_L2_AUTH_OFF: usize = super::WIRE_L2_AUTH_OFF;

    #[inline]
    pub const fn t_k_msg() -> u64 {
        super::t_k_msg()
    }
    #[inline]
    pub const fn t_h_msg_fin() -> u64 {
        super::t_h_msg_fin()
    }
    #[inline]
    pub const fn t_fors_leaf(j: u32, tree: u8, leaf: u16) -> u64 {
        super::t_fors_leaf(j, tree, leaf)
    }
    #[inline]
    pub const fn t_fors_node(j: u32, tree: u8, h: u8, u: u16) -> u64 {
        super::t_fors_node(j, tree, h, u)
    }
    #[inline]
    pub const fn t_fors_quad(j: u32, lvl: u8, q: u8) -> u64 {
        super::t_fors_quad(j, lvl, q)
    }
    #[inline]
    pub const fn t_wots_chain(layer: u8, tree: u32, leaf: u16, c: u8, step: u8) -> u64 {
        super::t_wots_chain(layer, tree, leaf, c, step)
    }
    #[inline]
    pub const fn t_wots_quad(layer: u8, tree: u32, leaf: u16, lvl: u8, q: u8) -> u64 {
        super::t_wots_quad(layer, tree, leaf, lvl, q)
    }
    #[inline]
    pub const fn t_ht_node(layer: u8, tree: u32, h: u8, u: u16) -> u64 {
        super::t_ht_node(layer, tree, h, u)
    }
    #[inline]
    pub fn parse_selector(x: &[u8; 32]) -> ([u16; FORS_K], u32) {
        super::parse_selector(x)
    }
    #[inline]
    pub fn ht_coords(j: u32) -> ([u32; HT_LAYERS], [u16; HT_LAYERS]) {
        super::ht_coords(j)
    }
    #[inline]
    pub fn ct_eq_16(a: &[u8; N], b: &[u8; N]) -> bool {
        super::ct_eq_16(a, b)
    }
    #[inline]
    pub fn ct_eq_48(a: &[u8; VERIFYING_KEY_LEN], b: &[u8; VERIFYING_KEY_LEN]) -> bool {
        super::ct_eq_48(a, b)
    }
    #[inline]
    pub fn fold_fors_quad(pub_th: &TreeHasher, j: u32, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
        super::fold_fors_quad(pub_th, j, roots)
    }
    #[inline]
    pub fn wots_mt_unrank(digest16: &[u8; N]) -> [u8; WOTS_LEN] {
        super::wots_mt_unrank(digest16)
    }
    #[cfg(not(target_arch = "arm"))]
    #[inline]
    pub fn wots_mt_unrank_active(digest16: &[u8; N]) -> [u8; 41] {
        super::wots_mt_unrank_active(digest16)
    }
    #[cfg(not(target_arch = "arm"))]
    #[inline]
    pub fn partition_active_buckets(a1: &[u8], pm1: u64, pm2: u64, pm3: u64) -> [u8; 41] {
        super::partition_active_buckets(a1, pm1, pm2, pm3)
    }
    #[inline(always)]
    pub fn verify_slice_from_x_with<F>(pub_th: &TreeHasher, expected_root: &[u8; N], x: &[u8; 32], sig: &[u8; SIGNATURE_LEN], unrank_active: F) -> bool
    where
        F: Fn(&[u8; N]) -> [u8; 41],
    {
        super::verify_slice_from_x_with(pub_th, expected_root, x, sig, unrank_active)
    }

    #[inline]
    pub fn hash_message_with<E>(key: &[u8; 32], produce: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), E>) -> Result<([u8; 32], u64), E> {
        super::hash_message_with(key, produce)
    }

    pub struct StreamRecheck {
        pub digest: [u8; 32],
        pub recheck_salt: [u8; 32],
        pub total_bytes: u64,
    }

    #[inline(never)]
    pub fn hash_message_with_recheck<E>(
        k_msg: &[u8; 32],
        k_salt: &[u8; 32],
        produce: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), E>,
    ) -> Result<StreamRecheck, E> {
        initialize();
        let mut primary = convenience::Hasher::new(Mode::Keyed(k_msg), None);
        let mut recheck = convenience::Hasher::new(Mode::Keyed(k_salt), None);
        let mut sink = Sink::new(&mut primary, Some(&mut recheck));
        produce(&mut sink)?;
        let total_bytes = sink.total_bytes;
        let digest = *primary.finalize().as_bytes();
        let recheck_salt = *recheck.finalize().as_bytes();
        Ok(StreamRecheck { digest, recheck_salt, total_bytes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "arm"))]
    #[test]
    fn arm_low_stack_wots_matches_wide_slice_path() {
        initialize();
        let key = [0x42u8; 32];
        let pub_th = TreeHasher::new(Mode::Keyed(&key)).on_this_core();
        let digest = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut wire = [0u8; WOTS_LAYER_LEN];
        for (i, b) in wire.iter_mut().enumerate() {
            *b = u8::try_from((i * 37 + 13) & 0xFF).expect("fits u8");
        }
        let wide = verify_wots_slice(&pub_th, 1, 1000, 123, &digest, &wire);
        let low = verify_wots_slice_low_stack(&pub_th, 1, 1000, 123, &digest, &wire);
        assert_eq!(wide, low);
    }

    #[cfg(not(target_arch = "arm"))]
    #[test]
    fn arm_loop_cns_unrank_matches_unrolled_masks() {
        let mut st = 0x9E37_79B9_7F4A_7C15u64;
        for case in 0..2_000usize {
            let mut dig = [0u8; N];
            if case == 0 {
                dig = [0x00; N];
            } else if case == 1 {
                dig = [0xFF; N];
            } else if case < 130 {
                let bit = case - 2;
                dig[bit / 8] = 1u8 << (bit % 8);
            } else {
                for chunk in dig.chunks_exact_mut(8) {
                    st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    chunk.copy_from_slice(&st.to_le_bytes());
                }
            }
            assert_eq!(wots_mt_unrank_masks_loop(&dig), wots_mt_unrank_masks(&dig), "mismatch at case {case}");
        }
    }

    #[test]
    #[should_panic(expected = "exceeds u64::MAX")]
    fn sink_update_overflow_aborts_fail_closed() {
        let k1 = [0x11u8; 32];
        let _ = hash_message_with(&k1, |sink| {
            sink.total_bytes = u64::MAX - 2;
            sink.update(b"12345");
            Ok::<(), ()>(())
        });
    }

    #[cfg(feature = "std")]
    #[test]
    fn sink_write_feeds_exact_bytes() {
        let key = [0x33u8; 32];
        let (got, len) = hash_message_with(&key, |sink| -> io::Result<()> {
            sink.write_all(b"hello ")?;
            sink.write_all(b"blincs")?;
            sink.flush()?;
            Ok(())
        })
        .unwrap();
        assert_eq!(len, 12);
        let want = *convenience::hash_with(Mode::Keyed(&key), b"hello blincs").as_bytes();
        assert_eq!(got, want);
    }

    #[cfg(feature = "std")]
    #[test]
    #[should_panic(expected = "exceeds u64::MAX")]
    fn sink_write_overflow_aborts_fail_closed() {
        let key = [0x33u8; 32];
        let _ = hash_message_with(&key, |sink| -> io::Result<()> {
            sink.total_bytes = u64::MAX - 2;
            sink.write_all(b"12345")?;
            Ok(())
        });
    }
}
