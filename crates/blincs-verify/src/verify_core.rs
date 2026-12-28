//! Zero-allocation `#![no_std]` Option 3 + SME2-Contiguous Design X verification core.
//!
//! Uses 11-way level-major SIMD FORS, 4-call `Fold11`, 4-wave LPT lockstep SIMD `WOTS-MT`
//! (`32+32+16+9` on x86-64 / `22+22+22+23` on AArch64), batched `QuadFold64`, binary-heap
//! `HT_NODE`, and constant-time 24-byte `H_VK` commitment comparison.

use crate::coding::{parse_selector, wots_mt_buckets};
use crate::shape::{
    BASE_HEADER_LEN, FORS_A, FORS_K, KEY_LEN, N, SALT_LEN, Shape, T_H_MSG_X, T_K_MSG, VERIFYING_KEY_LEN, VK_DOMAIN_PREFIX, WOTS_LAYER_LEN, WOTS_LEN, t_fors,
    t_fors_fold, t_fors_leaf, t_ht_node, t_wots_chain, t_wots_fold,
};
use blake3_servil_core::throughput::Compressor;
use blake3_servil_core::{Mode, convenience, initialize};

/// Constant-time fixed-length byte-array equality check.
#[inline]
pub fn ct_eq<const LEN: usize>(a: &[u8; LEN], b: &[u8; LEN]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < LEN {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    core::hint::black_box(diff) == 0
}

/// Constant-time slice equality check (returns `false` immediately on length mismatch).
#[inline]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Ensure `blake3-servil-core` runtime ISA detection is initialized.
#[inline]
pub fn ensure_init() {
    initialize();
}

/// Build the 64-byte preimage `"BLINCS-VK-v1" || P[32] || root[16] || shape4[4]` for `H_VK`.
#[inline]
fn build_vk_block(p: &[u8; KEY_LEN], root: &[u8; N], shape4: [u8; 4]) -> [u8; 64] {
    let mut blk = [0u8; 64];
    blk[0..12].copy_from_slice(VK_DOMAIN_PREFIX);
    blk[12..44].copy_from_slice(p);
    blk[44..60].copy_from_slice(root);
    blk[60..64].copy_from_slice(&shape4);
    blk
}

/// Compute the 24-byte unkeyed verifying-key commitment
/// `VK = BLAKE3("BLINCS-VK-v1" || P[32] || root[16] || shape4[4])[0..24]`.
#[inline]
pub fn compute_vk(p: &[u8; KEY_LEN], root: &[u8; N], shape4: [u8; 4]) -> [u8; VERIFYING_KEY_LEN] {
    ensure_init();
    let blk = build_vk_block(p, root, shape4);
    let digest = convenience::hash(&blk);
    let mut vk = [0u8; VERIFYING_KEY_LEN];
    vk.copy_from_slice(&digest.as_bytes()[..VERIFYING_KEY_LEN]);
    vk
}

/// Single-block `thash_block(K, input, counter, 16)` helper.
#[inline(always)]
pub fn compress_at_16(th: &Compressor, input: &[u8], counter: u64) -> [u8; N] {
    let full = *th.compress_at(input, counter).as_bytes();
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// Parsed and staged-validated Option 3 signature header (checked BEFORE hashing `M`).
#[derive(Clone, Copy, Debug)]
pub struct ParsedHeader {
    pub shape: Shape,
    pub e_hi: u32,
    pub p: [u8; KEY_LEN],
    pub r: [u8; SALT_LEN],
}

/// Staged upfront header check per BLINCS Option 3 spec:
/// 1. `sig.len() >= 68`
/// 2. valid `shape4` (`ver = 1`, `d in 1..=4`, `h_l in 1..=40`, `8 <= H <= 46`, canonical `has_e_hi`)
/// 3. exact `sig.len() == shape.sig_len()` (which enforces `sig.len() >= 72` when `has_e_hi`)
/// 4. when `has_e_hi`, canonical `e_hi < 2^(H - h_0 - 13)` (else `e_hi = 0`)
#[inline]
pub fn parse_and_validate_header(sig: &[u8]) -> Option<ParsedHeader> {
    if sig.len() < BASE_HEADER_LEN {
        return None;
    }
    let s4 = [sig[0], sig[1], sig[2], sig[3]];
    let shape = Shape::from_bytes(s4).ok()?;
    if sig.len() != shape.sig_len() {
        return None;
    }
    let hdr_len = shape.header_len();
    let e_hi = if shape.has_e_hi() {
        let e = u32::from_le_bytes([sig[4], sig[5], sig[6], sig[7]]);
        if e >= shape.e_hi_limit() {
            return None;
        }
        e
    } else {
        0
    };
    let mut p = [0u8; KEY_LEN];
    let mut r = [0u8; SALT_LEN];
    p.copy_from_slice(&sig[hdr_len - 64..hdr_len - 32]);
    r.copy_from_slice(&sig[hdr_len - 32..hdr_len]);
    Some(ParsedHeader { shape, e_hi, p, r })
}

/// Compute `K_MSG = thash(P, R[0..28] || VK[0..24] || shape4 || u32le(e_hi), t_kdf(0xC, 0), 32)` (60 B).
#[inline]
pub fn derive_k_msg(pub_th: &Compressor, vk: &[u8; VERIFYING_KEY_LEN], r: &[u8; SALT_LEN], shape: Shape, e_hi: u32) -> [u8; KEY_LEN] {
    let mut msg60 = [0u8; 60];
    msg60[0..28].copy_from_slice(&r[0..28]);
    msg60[28..52].copy_from_slice(vk);
    msg60[52..56].copy_from_slice(&shape.to_bytes());
    msg60[56..60].copy_from_slice(&e_hi.to_le_bytes());
    *pub_th.compress_at(&msg60, T_K_MSG).as_bytes()
}

/// Compute `X = thash(P, D_MSG[32] || R[32], t_kdf(0x1, 0), 32)` (64 B).
#[inline]
pub fn derive_x(pub_th: &Compressor, d_msg: &[u8; 32], r: &[u8; SALT_LEN]) -> [u8; 32] {
    let mut blk64 = [0u8; 64];
    blk64[0..32].copy_from_slice(d_msg);
    blk64[32..64].copy_from_slice(r);
    *pub_th.compress_at(&blk64, T_H_MSG_X).as_bytes()
}

/// Create a streaming keyed-BLAKE3 hasher pre-loaded with
/// `[0u8; ZERO_PREFIX] || 0x00 || u8(|ctx|) || ctx` (`ZERO_PREFIX = 0` for `D_MSG`, `8` for `D_SALT`).
#[inline]
pub fn framed_hasher<const ZERO_PREFIX: usize>(key: &[u8; KEY_LEN], ctx: &[u8], msg_len: Option<u64>) -> convenience::Hasher {
    let total_len = msg_len.and_then(|l| l.checked_add((ZERO_PREFIX + 2 + ctx.len()) as u64));
    let mut h = convenience::Hasher::new(Mode::Keyed(key), total_len);
    if ZERO_PREFIX > 0 {
        h.update(&[0u8; ZERO_PREFIX]);
    }
    h.update(&[0x00, ctx.len() as u8]);
    h.update(ctx);
    h
}

/// Compute `B3Keyed(key, [0u8; ZERO_PREFIX] || ctxFrame(ctx, msg))` with a zero-overhead
/// single-block fast path when `ZERO_PREFIX + 2 + ctx.len() + msg.len() <= 64`.
#[inline]
pub fn hash_framed_slice<const ZERO_PREFIX: usize>(key: &[u8; KEY_LEN], ctx: &[u8], msg: &[u8]) -> [u8; 32] {
    let prefix_len = ZERO_PREFIX + 2;
    let framed_len = prefix_len + ctx.len() + msg.len();
    if framed_len <= 64 {
        let mut blk = [0u8; 64];
        blk[ZERO_PREFIX] = 0x00;
        blk[ZERO_PREFIX + 1] = ctx.len() as u8;
        blk[prefix_len..prefix_len + ctx.len()].copy_from_slice(ctx);
        blk[prefix_len + ctx.len()..framed_len].copy_from_slice(msg);
        *Compressor::new(Mode::Keyed(key)).on_this_core().compress_at(&blk[..framed_len], 0).as_bytes()
    } else {
        let mut h = framed_hasher::<ZERO_PREFIX>(key, ctx, Some(msg.len() as u64));
        h.update(msg);
        *h.finalize().as_bytes()
    }
}

/// Walk a Design X binary-heap `HT_NODE` authentication path from `leaf` at `leaf_index`
/// up `hl` levels for `(layer, tree)`, reading `hl` contiguous 16-byte siblings from `auth_bytes`.
#[inline]
pub fn walk_ht_path(pub_th: &Compressor, leaf: &[u8; N], auth_bytes: &[u8], layer: u8, tree: u64, hl: u8, leaf_index: u64) -> [u8; N] {
    debug_assert_eq!(auth_bytes.len(), usize::from(hl) * N);
    let mut cur = *leaf;
    let mut u = leaf_index;
    let mut pair = [0u8; 32];
    for h in 1..=hl {
        let sib_off = usize::from(h - 1) * N;
        let sib = &auth_bytes[sib_off..sib_off + N];
        if (u & 1) == 0 {
            pair[0..N].copy_from_slice(&cur);
            pair[N..32].copy_from_slice(sib);
        } else {
            pair[0..N].copy_from_slice(sib);
            pair[N..32].copy_from_slice(&cur);
        }
        u >>= 1;
        cur = compress_at_16(pub_th, &pair, t_ht_node(layer, tree, hl, h, u));
    }
    cur
}

/// 4-call `Fold11` (`4+4+3 -> 3 -> 1`): folds 11 FORS tree roots into `val_0`.
#[inline]
pub fn fold11(pub_th: &Compressor, j: u64, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let mut g01_in = [[0u8; 64]; 2];
    for k in 0..4 {
        g01_in[0][k * 16..(k + 1) * 16].copy_from_slice(&roots[k]);
        g01_in[1][k * 16..(k + 1) * 16].copy_from_slice(&roots[4 + k]);
    }
    let g0 = compress_at_16(pub_th, &g01_in[0], t_fors_fold(j, 0));
    let g1 = compress_at_16(pub_th, &g01_in[1], t_fors_fold(j, 1));
    let mut g2_in = [0u8; 48];
    g2_in[0..16].copy_from_slice(&roots[8]);
    g2_in[16..32].copy_from_slice(&roots[9]);
    g2_in[32..48].copy_from_slice(&roots[10]);
    let g2 = compress_at_16(pub_th, &g2_in, t_fors_fold(j, 2));
    let mut top_in = [0u8; 48];
    top_in[0..16].copy_from_slice(&g0);
    top_in[16..32].copy_from_slice(&g1);
    top_in[32..48].copy_from_slice(&g2);
    compress_at_16(pub_th, &top_in, t_fors_fold(j, 3))
}

/// 21-call batched `QuadFold64` (`64 -> 16 -> 4 -> 1`) at hypertree address `(layer, pos)`.
#[inline]
pub fn quadfold64(pub_th: &Compressor, layer: u8, pos: u64, endpoints: &[[u8; N]; WOTS_LEN]) -> [u8; N] {
    let (blk0, rem0) = endpoints.as_flattened().as_chunks::<64>();
    debug_assert!(rem0.is_empty() && blk0.len() == 16);
    let mut ctr0 = [0u64; 16];
    let base = t_wots_fold(layer, pos, 0);
    for (i, c) in ctr0.iter_mut().enumerate() {
        *c = base | (i as u64);
    }
    let mut mid16 = [[0u8; N]; 16];
    pub_th.compress_many_at_trunc16(blk0, &ctr0, &mut mid16);

    let (blk1, rem1) = mid16.as_flattened().as_chunks::<64>();
    debug_assert!(rem1.is_empty() && blk1.len() == 4);
    let ctr1 = [base | 16, base | 17, base | 18, base | 19];
    let mut mid4 = [[0u8; N]; 4];
    pub_th.compress_many_at_trunc16(blk1, &ctr1, &mut mid4);

    compress_at_16(pub_th, mid4.as_flattened(), base | 20)
}

/// Reusable stack scratch (`2,304 B` / `~2.25 KiB`) for zero-alloc SIMD `verify_core`.
struct VerifyScratch {
    w_a: [[u8; N]; 32],
    w_b: [[u8; N]; 32],
    w_ctr: [u64; 32],
    ends: [[u8; N]; WOTS_LEN],
}

impl VerifyScratch {
    #[inline]
    fn new() -> Self {
        Self { w_a: [[0u8; N]; 32], w_b: [[0u8; N]; 32], w_ctr: [0u64; 32], ends: [[0u8; N]; WOTS_LEN] }
    }
}

#[inline]
fn read_node(slice: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&slice[..N]);
    out
}

/// 4-wave lockstep SIMD `WOTS_VerifyPK` (`89` active steps in 4 SIMD waves + batched `QuadFold64`).
#[inline]
fn wots_verify_pk(sc: &mut VerifyScratch, pub_th: &Compressor, digest: &[u8; N], sig_layer: &[u8], layer: u8, pos: u64) -> [u8; N] {
    debug_assert_eq!(sig_layer.len(), WOTS_LAYER_LEN);
    for c in 0..WOTS_LEN {
        sc.ends[c] = read_node(&sig_layer[c * N..(c + 1) * N]);
    }
    let (b4, b3, b2, b1) = wots_mt_buckets(digest);
    let ch_base = t_wots_chain(layer, pos, 0, 0);
    let ctr = |c: u8, step: u8| ch_base | ((c as u64) << 2) | (step as u64);

    #[cfg(target_arch = "aarch64")]
    {
        // 22 + 22 + 22 + 23 = 89 exact steps -> exact 2x NEON p11 groups on waves 1..3!
        for i in 0..6 {
            sc.w_a[i] = sc.ends[b4[i] as usize];
            sc.w_ctr[i] = ctr(b4[i], 0);
        }
        for i in 0..9 {
            sc.w_a[6 + i] = sc.ends[b3[i] as usize];
            sc.w_ctr[6 + i] = ctr(b3[i], 1);
        }
        for i in 0..7 {
            sc.w_a[15 + i] = sc.ends[b2[i] as usize];
            sc.w_ctr[15 + i] = ctr(b2[i], 2);
        }
        pub_th.compress_many_at_trunc16(&sc.w_a[..22], &sc.w_ctr[..22], &mut sc.w_b[..22]);
        // Wave 2 (22): b4@1 (0..6), b3@2 (6..15), b2[7..12]@2 (15..20), b1[0..2]@3 (20..22)
        for i in 0..6 {
            sc.w_ctr[i] = ctr(b4[i], 1);
        }
        for i in 0..9 {
            sc.w_ctr[6 + i] = ctr(b3[i], 2);
        }
        for i in 0..7 {
            sc.ends[b2[i] as usize] = sc.w_b[15 + i];
        }
        for i in 0..5 {
            sc.w_b[15 + i] = sc.ends[b2[7 + i] as usize];
            sc.w_ctr[15 + i] = ctr(b2[7 + i], 2);
        }
        for i in 0..2 {
            sc.w_b[20 + i] = sc.ends[b1[i] as usize];
            sc.w_ctr[20 + i] = ctr(b1[i], 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..22], &sc.w_ctr[..22], &mut sc.w_a[..22]);
        for i in 0..2 {
            sc.ends[b1[i] as usize] = sc.w_a[20 + i];
        }
        for i in 0..5 {
            sc.ends[b2[7 + i] as usize] = sc.w_a[15 + i];
        }
        // Wave 3 (22): b4@2 (0..6), b3@3 (6..15), b2[0..7]@3 (15..22)
        for i in 0..6 {
            sc.w_ctr[i] = ctr(b4[i], 2);
        }
        for i in 0..9 {
            sc.w_ctr[6 + i] = ctr(b3[i], 3);
        }
        for i in 0..7 {
            sc.w_a[15 + i] = sc.ends[b2[i] as usize];
            sc.w_ctr[15 + i] = ctr(b2[i], 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_a[..22], &sc.w_ctr[..22], &mut sc.w_b[..22]);
        for i in 0..9 {
            sc.ends[b3[i] as usize] = sc.w_b[6 + i];
        }
        for i in 0..7 {
            sc.ends[b2[i] as usize] = sc.w_b[15 + i];
        }
        // Wave 4 (23): b4@3 (0..6), b2[7..12]@3 (6..11), b1[2..14]@3 (11..23)
        for i in 0..6 {
            sc.w_ctr[i] = ctr(b4[i], 3);
        }
        for i in 0..5 {
            sc.w_b[6 + i] = sc.ends[b2[7 + i] as usize];
            sc.w_ctr[6 + i] = ctr(b2[7 + i], 3);
        }
        for i in 0..12 {
            sc.w_b[11 + i] = sc.ends[b1[2 + i] as usize];
            sc.w_ctr[11 + i] = ctr(b1[2 + i], 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..23], &sc.w_ctr[..23], &mut sc.w_a[..23]);
        for i in 0..6 {
            sc.ends[b4[i] as usize] = sc.w_a[i];
        }
        for i in 0..5 {
            sc.ends[b2[7 + i] as usize] = sc.w_a[6 + i];
        }
        for i in 0..12 {
            sc.ends[b1[2 + i] as usize] = sc.w_a[11 + i];
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        // 32 + 32 + 16 + 9 = 89 exact steps -> exact x32/x16 AVX-512 & p8/p9 AVX2 waves!
        for i in 0..6 {
            sc.w_a[i] = sc.ends[b4[i] as usize];
            sc.w_ctr[i] = ctr(b4[i], 0);
        }
        for i in 0..9 {
            sc.w_a[6 + i] = sc.ends[b3[i] as usize];
            sc.w_ctr[6 + i] = ctr(b3[i], 1);
        }
        for i in 0..12 {
            sc.w_a[15 + i] = sc.ends[b2[i] as usize];
            sc.w_ctr[15 + i] = ctr(b2[i], 2);
        }
        for i in 0..5 {
            sc.w_a[27 + i] = sc.ends[b1[i] as usize];
            sc.w_ctr[27 + i] = ctr(b1[i], 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_a[..32], &sc.w_ctr[..32], &mut sc.w_b[..32]);
        for i in 0..5 {
            sc.ends[b1[i] as usize] = sc.w_b[27 + i];
        }

        // Wave 2 (32): b4@1 (0..6), b3@2 (6..15), b2@3 (15..27), b1[5..10]@3 (27..32)
        for i in 0..6 {
            sc.w_ctr[i] = ctr(b4[i], 1);
        }
        for i in 0..9 {
            sc.w_ctr[6 + i] = ctr(b3[i], 2);
        }
        for i in 0..12 {
            sc.w_ctr[15 + i] = ctr(b2[i], 3);
        }
        for i in 0..5 {
            sc.w_b[27 + i] = sc.ends[b1[5 + i] as usize];
            sc.w_ctr[27 + i] = ctr(b1[5 + i], 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..32], &sc.w_ctr[..32], &mut sc.w_a[..32]);
        for i in 0..12 {
            sc.ends[b2[i] as usize] = sc.w_a[15 + i];
        }
        for i in 0..5 {
            sc.ends[b1[5 + i] as usize] = sc.w_a[27 + i];
        }

        // Wave 3 (16): b4@2 (0..6), b3@3 (6..15), b1[10]@3 (15)
        for i in 0..6 {
            sc.w_ctr[i] = ctr(b4[i], 2);
        }
        for i in 0..9 {
            sc.w_ctr[6 + i] = ctr(b3[i], 3);
        }
        sc.w_a[15] = sc.ends[b1[10] as usize];
        sc.w_ctr[15] = ctr(b1[10], 3);
        pub_th.compress_many_at_trunc16(&sc.w_a[..16], &sc.w_ctr[..16], &mut sc.w_b[..16]);
        for i in 0..9 {
            sc.ends[b3[i] as usize] = sc.w_b[6 + i];
        }
        sc.ends[b1[10] as usize] = sc.w_b[15];

        // Wave 4 (9): b4@3 (0..6), b1[11..14]@3 (6..9)
        for i in 0..6 {
            sc.w_ctr[i] = ctr(b4[i], 3);
        }
        for i in 0..3 {
            sc.w_b[6 + i] = sc.ends[b1[11 + i] as usize];
            sc.w_ctr[6 + i] = ctr(b1[11 + i], 3);
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..9], &sc.w_ctr[..9], &mut sc.w_a[..9]);
        for i in 0..6 {
            sc.ends[b4[i] as usize] = sc.w_a[i];
        }
        for i in 0..3 {
            sc.ends[b1[11 + i] as usize] = sc.w_a[6 + i];
        }
    }

    quadfold64(pub_th, layer, pos, &sc.ends)
}

/// Core Option 3 + Design X verification: reconstructs the candidate top-layer Merkle root
/// from `(hdr, x, sig)` using level-major 11-way SIMD FORS + 4-wave LPT SIMD WOTS-MT + binary-heap HT.
///
/// Caller must already have validated `hdr` via [`parse_and_validate_header`] and initialized
/// `blake3-servil-core`.
pub fn reconstruct_root_from_x(pub_th: &Compressor, hdr: &ParsedHeader, x: &[u8; 32], sig: &[u8]) -> [u8; N] {
    let (xs, j) = parse_selector(x, hdr.shape, hdr.e_hi);
    let mut off = hdr.shape.header_len();

    // 1. Unified binary FORS F2(11 x 2^12), level-major wire order (11 leaves + 12 levels x 11).
    let mut leaves_in = [[0u8; N]; FORS_K];
    let mut leaf_ctrs = [0u64; FORS_K];
    for i in 0..FORS_K {
        leaves_in[i] = read_node(&sig[off + i * N..off + (i + 1) * N]);
        leaf_ctrs[i] = t_fors_leaf(j, i as u8, xs[i]);
    }
    off += FORS_K * N;

    let mut y = [[0u8; N]; FORS_K];
    pub_th.compress_many_at_trunc16(&leaves_in, &leaf_ctrs, &mut y);

    let mut idx = xs;
    let mut pairs = [[0u8; 32]; FORS_K];
    let mut node_ctrs = [0u64; FORS_K];
    let mut next_y = [[0u8; N]; FORS_K];
    let fors_node_base = t_fors(3, j, 0, 0);
    for h in 1..=FORS_A {
        let heap_level = 1u16 << (FORS_A - h);
        for i in 0..FORS_K {
            let sib = &sig[off..off + N];
            off += N;
            if (idx[i] & 1) == 0 {
                pairs[i][0..N].copy_from_slice(&y[i]);
                pairs[i][N..32].copy_from_slice(sib);
            } else {
                pairs[i][0..N].copy_from_slice(sib);
                pairs[i][N..32].copy_from_slice(&y[i]);
            }
            idx[i] >>= 1;
            node_ctrs[i] = fors_node_base | ((i as u64) << 12) | u64::from(heap_level | idx[i]);
        }
        pub_th.compress_many_at_trunc16(&pairs, &node_ctrs, &mut next_y);
        y = next_y;
    }

    let mut cur = fold11(pub_th, j, &y);

    // 2. Self-describing hypertree (d in 1..=4, h_l in 1..=40, H in 8..=46).
    let mut sc = VerifyScratch::new();
    let mut rem = j;
    for l in 0..hdr.shape.layers() {
        let hl = hdr.shape.height(l);
        let leaf_mask = (1u64 << hl) - 1;
        let leaf = rem & leaf_mask;
        let tree = rem >> hl;
        let pos = (tree << hl) | leaf;
        rem = tree;

        let wots_sig = &sig[off..off + WOTS_LAYER_LEN];
        off += WOTS_LAYER_LEN;
        cur = wots_verify_pk(&mut sc, pub_th, &cur, wots_sig, l as u8, pos);

        let auth_len = usize::from(hl) * N;
        cur = walk_ht_path(pub_th, &cur, &sig[off..off + auth_len], l as u8, tree, hl, leaf);
        off += auth_len;
    }
    debug_assert_eq!(off, sig.len());
    cur
}

/// Full `VerifyCore(VK, hdr, X, sig) -> bool`: reconstructs the candidate top-layer Merkle root
/// from pre-derived selector digest `x` and checks the 24-byte `H_VK` commitment in constant time.
///
/// Callers are responsible for deriving `x` from `(P, VK, R, shape4, e_hi, ctxFrame(ctx, M))`;
/// this function checks signature reconstruction and verifying-key commitment from `x` rather than
/// re-hashing the raw message.
#[inline]
pub fn verify_core_from_x(pub_th: &Compressor, vk: &[u8; VERIFYING_KEY_LEN], hdr: &ParsedHeader, x: &[u8; 32], sig: &[u8]) -> bool {
    let root = reconstruct_root_from_x(pub_th, hdr, x, sig);
    let candidate_vk = compute_vk(&hdr.p, &root, hdr.shape.to_bytes());
    ct_eq(&candidate_vk, vk)
}

/// Verify a single parsed signature against `(vk, ctx, msg)` on the stack (`0 B` heap).
#[inline]
pub fn verify_parsed(vk: &[u8; VERIFYING_KEY_LEN], hdr: &ParsedHeader, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let pub_th = Compressor::new(Mode::Keyed(&hdr.p)).on_this_core();
    let k_msg = derive_k_msg(&pub_th, vk, &hdr.r, hdr.shape, hdr.e_hi);
    let d_msg = hash_framed_slice::<0>(&k_msg, ctx, msg);
    let x = derive_x(&pub_th, &d_msg, &hdr.r);
    verify_core_from_x(&pub_th, vk, hdr, &x, sig)
}

/// Maximum number of same-`(P, shape)` signatures verified together in one
/// zero-allocation single-core SIMD lockstep batch.
///
/// Sized to match each architecture's SIMD lane width and L1D cache: `16` on
/// x86-64 (saturating 16/32-lane AVX-512 and 8-lane AVX2 `HT`/`QuadFold64`
/// waves) and `4` on AArch64 (saturating 4-lane NEON `x4_one_block` / `4 x 11`
/// FORS while keeping the stack frame under `16 KiB` in L1D).
#[cfg(target_arch = "x86_64")]
pub(crate) const VERIFY_BATCH_CAP: usize = 16;
#[cfg(target_arch = "aarch64")]
pub(crate) const VERIFY_BATCH_CAP: usize = 4;

/// Stack scratch for single-core SIMD batch verification of up to `VERIFY_BATCH_CAP`
/// signatures sharing `(P, shape)` (`0 B` heap, `#![no_std]`, `#![forbid(unsafe_code)]`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
struct BatchWotsScratch {
    w_a: [[u8; N]; 41 * VERIFY_BATCH_CAP],
    w_b: [[u8; N]; 41 * VERIFY_BATCH_CAP],
    w_ctr: [u64; 41 * VERIFY_BATCH_CAP],
    ends: [[[u8; N]; WOTS_LEN]; VERIFY_BATCH_CAP],
    mid16: [[u8; N]; 16 * VERIFY_BATCH_CAP],
    mid4: [[u8; N]; 4 * VERIFY_BATCH_CAP],
    qf_ctr: [u64; 16 * VERIFY_BATCH_CAP],
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl BatchWotsScratch {
    #[inline]
    fn new() -> Self {
        Self {
            w_a: [[0u8; N]; 41 * VERIFY_BATCH_CAP],
            w_b: [[0u8; N]; 41 * VERIFY_BATCH_CAP],
            w_ctr: [0u64; 41 * VERIFY_BATCH_CAP],
            ends: [[[0u8; N]; WOTS_LEN]; VERIFY_BATCH_CAP],
            mid16: [[0u8; N]; 16 * VERIFY_BATCH_CAP],
            mid4: [[0u8; N]; 4 * VERIFY_BATCH_CAP],
            qf_ctr: [0u64; 16 * VERIFY_BATCH_CAP],
        }
    }
}

/// Verify `2..=VERIFY_BATCH_CAP` pre-validated signatures sharing `(hdr.p, hdr.shape)`
/// against one `(ctx, msg)` in single-core SIMD lockstep (`0 B` heap).
///
/// Every verification stage with fixed 16/32/64-byte inputs (short `D_MSG`, `X`,
/// level-major `FORS`, `Fold11` `g0`/`g1`, 4-wave `WOTS-MT`, `QuadFold64`, `HT`
/// Merkle paths, and plain `H_VK`) runs across all `b` signatures via
/// `blake3-servil-core` SIMD kernels on the calling core; `K_MSG` (60 B) and
/// `Fold11` `g2`/`top` (48 B) run per-slot.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn verify_parsed_same_key_batch(vks: &[[u8; VERIFYING_KEY_LEN]], hdrs: &[ParsedHeader], sigs: &[&[u8]], ctx: &[u8], msg: &[u8]) -> bool {
    let b = vks.len();
    debug_assert!((2..=VERIFY_BATCH_CAP).contains(&b));
    debug_assert_eq!(hdrs.len(), b);
    debug_assert_eq!(sigs.len(), b);
    let shape = hdrs[0].shape;
    let shape4 = shape.to_bytes();
    debug_assert!(hdrs.iter().all(|h| h.p == hdrs[0].p && h.shape == shape));

    let pub_th = Compressor::new(Mode::Keyed(&hdrs[0].p)).on_this_core();

    // 1. K_MSG derivation (`b` 60-byte compressions; `compress_many_at` requires 16/32/64 B).
    let mut k_msgs = [[0u8; KEY_LEN]; VERIFY_BATCH_CAP];
    for k in 0..b {
        k_msgs[k] = derive_k_msg(&pub_th, &vks[k], &hdrs[k].r, shape, hdrs[k].e_hi);
    }

    // 2. Batched D_MSG (single-block multi-key SIMD when framed <= 64 B, else keyed tree hash).
    let mut d_msgs = [[0u8; 32]; VERIFY_BATCH_CAP];
    let framed_len = 2 + ctx.len() + msg.len();
    if framed_len <= 64 {
        let mut blk = [0u8; 64];
        blk[0] = 0x00;
        blk[1] = ctx.len() as u8;
        blk[2..2 + ctx.len()].copy_from_slice(ctx);
        blk[2 + ctx.len()..framed_len].copy_from_slice(msg);
        blake3_servil_core::throughput::hash_many_keyed_one(&k_msgs[..b], &blk[..framed_len], &mut d_msgs[..b]);
    } else {
        for k in 0..b {
            d_msgs[k] = hash_framed_slice::<0>(&k_msgs[k], ctx, msg);
        }
    }

    // 3. Batched X derivation (`b` 64-byte compressions).
    let mut x_in = [[0u8; 64]; VERIFY_BATCH_CAP];
    for k in 0..b {
        x_in[k][0..32].copy_from_slice(&d_msgs[k]);
        x_in[k][32..64].copy_from_slice(&hdrs[k].r);
    }
    let x_ctrs = [T_H_MSG_X; VERIFY_BATCH_CAP];
    let mut xs_raw = [[0u8; 32]; VERIFY_BATCH_CAP];
    pub_th.compress_many_at(&x_in[..b], &x_ctrs[..b], &mut xs_raw[..b]);

    // 4. Batched FORS (`b * 11` lanes per level).
    let mut idx = [[0u16; FORS_K]; VERIFY_BATCH_CAP];
    let mut js = [0u64; VERIFY_BATCH_CAP];
    for k in 0..b {
        let (sel, j) = parse_selector(&xs_raw[k], shape, hdrs[k].e_hi);
        idx[k] = sel;
        js[k] = j;
    }
    let mut off = shape.header_len();
    let total_fors = b * FORS_K;
    let mut leaves_in = [[0u8; N]; FORS_K * VERIFY_BATCH_CAP];
    let mut leaf_ctrs = [0u64; FORS_K * VERIFY_BATCH_CAP];
    for k in 0..b {
        for i in 0..FORS_K {
            let slot = k * FORS_K + i;
            leaves_in[slot] = read_node(&sigs[k][off + i * N..off + (i + 1) * N]);
            leaf_ctrs[slot] = t_fors_leaf(js[k], i as u8, idx[k][i]);
        }
    }
    off += FORS_K * N;

    let mut y = [[0u8; N]; FORS_K * VERIFY_BATCH_CAP];
    pub_th.compress_many_at_trunc16(&leaves_in[..total_fors], &leaf_ctrs[..total_fors], &mut y[..total_fors]);

    let mut pairs = [[0u8; 32]; FORS_K * VERIFY_BATCH_CAP];
    let mut node_ctrs = [0u64; FORS_K * VERIFY_BATCH_CAP];
    let mut next_y = [[0u8; N]; FORS_K * VERIFY_BATCH_CAP];
    let mut fors_node_bases = [0u64; VERIFY_BATCH_CAP];
    for k in 0..b {
        fors_node_bases[k] = t_fors(3, js[k], 0, 0);
    }
    for h in 1..=FORS_A {
        let heap_level = 1u16 << (FORS_A - h);
        for k in 0..b {
            let base = fors_node_bases[k];
            for i in 0..FORS_K {
                let slot = k * FORS_K + i;
                let sib = &sigs[k][off + i * N..off + (i + 1) * N];
                if (idx[k][i] & 1) == 0 {
                    pairs[slot][0..N].copy_from_slice(&y[slot]);
                    pairs[slot][N..32].copy_from_slice(sib);
                } else {
                    pairs[slot][0..N].copy_from_slice(sib);
                    pairs[slot][N..32].copy_from_slice(&y[slot]);
                }
                idx[k][i] >>= 1;
                node_ctrs[slot] = base | ((i as u64) << 12) | u64::from(heap_level | idx[k][i]);
            }
        }
        off += FORS_K * N;
        pub_th.compress_many_at_trunc16(&pairs[..total_fors], &node_ctrs[..total_fors], &mut next_y[..total_fors]);
        y[..total_fors].copy_from_slice(&next_y[..total_fors]);
    }

    // 5. Fold11 (`2*b` 64-byte g0/g1 batched in SIMD; 48-byte g2/top per-slot).
    let mut g01_in = [[0u8; 64]; 2 * VERIFY_BATCH_CAP];
    let mut g01_ctr = [0u64; 2 * VERIFY_BATCH_CAP];
    let mut g01_out = [[0u8; N]; 2 * VERIFY_BATCH_CAP];
    for k in 0..b {
        let base = k * FORS_K;
        for j_idx in 0..4 {
            g01_in[2 * k][j_idx * 16..(j_idx + 1) * 16].copy_from_slice(&y[base + j_idx]);
            g01_in[2 * k + 1][j_idx * 16..(j_idx + 1) * 16].copy_from_slice(&y[base + 4 + j_idx]);
        }
        g01_ctr[2 * k] = t_fors_fold(js[k], 0);
        g01_ctr[2 * k + 1] = t_fors_fold(js[k], 1);
    }
    pub_th.compress_many_at_trunc16(&g01_in[..2 * b], &g01_ctr[..2 * b], &mut g01_out[..2 * b]);

    let mut cur = [[0u8; N]; VERIFY_BATCH_CAP];
    for k in 0..b {
        let base = k * FORS_K;
        let mut g2_in = [0u8; 48];
        g2_in[0..16].copy_from_slice(&y[base + 8]);
        g2_in[16..32].copy_from_slice(&y[base + 9]);
        g2_in[32..48].copy_from_slice(&y[base + 10]);
        let g2 = compress_at_16(&pub_th, &g2_in, t_fors_fold(js[k], 2));
        let mut top_in = [0u8; 48];
        top_in[0..16].copy_from_slice(&g01_out[2 * k]);
        top_in[16..32].copy_from_slice(&g01_out[2 * k + 1]);
        top_in[32..48].copy_from_slice(&g2);
        cur[k] = compress_at_16(&pub_th, &top_in, t_fors_fold(js[k], 3));
    }

    // 6. Batched hypertree (`d` layers: 4-wave WOTS-MT + QuadFold64 + `b`-wide HT path).
    let mut sc = BatchWotsScratch::new();
    let mut rem = js;
    let mut ht_pairs = [[0u8; 32]; VERIFY_BATCH_CAP];
    let mut ht_ctrs = [0u64; VERIFY_BATCH_CAP];
    let mut next_cur = [[0u8; N]; VERIFY_BATCH_CAP];

    for l in 0..shape.layers() {
        let hl = shape.height(l);
        let leaf_mask = (1u64 << hl) - 1;
        let mut leaf = [0u64; VERIFY_BATCH_CAP];
        let mut tree = [0u64; VERIFY_BATCH_CAP];
        let mut pos = [0u64; VERIFY_BATCH_CAP];
        let mut b4 = [[0u8; 6]; VERIFY_BATCH_CAP];
        let mut b3 = [[0u8; 9]; VERIFY_BATCH_CAP];
        let mut b2 = [[0u8; 12]; VERIFY_BATCH_CAP];
        let mut b1 = [[0u8; 14]; VERIFY_BATCH_CAP];

        for k in 0..b {
            leaf[k] = rem[k] & leaf_mask;
            tree[k] = rem[k] >> hl;
            pos[k] = (tree[k] << hl) | leaf[k];
            rem[k] = tree[k];

            let wots_sig = &sigs[k][off..off + WOTS_LAYER_LEN];
            for c in 0..WOTS_LEN {
                sc.ends[k][c] = read_node(&wots_sig[c * N..(c + 1) * N]);
            }
            let (k4, k3, k2, k1) = wots_mt_buckets(&cur[k]);
            b4[k] = k4;
            b3[k] = k3;
            b2[k] = k2;
            b1[k] = k1;
        }
        off += WOTS_LAYER_LEN;

        // Lay out active chains grouped by remaining steps across all `b` signatures:
        // [0..6b) = b4 (4 steps), [6b..15b) = b3 (3 steps), [15b..27b) = b2 (2 steps), [27b..41b) = b1 (1 step).
        // Each wave simply shrinks the active prefix and increments counters by +1 in place.
        let n4 = 6 * b;
        let n3 = 15 * b;
        let n2 = 27 * b;
        let n1 = 41 * b;
        for k in 0..b {
            let ch_base = t_wots_chain(l as u8, pos[k], 0, 0);
            for i in 0..6 {
                let c = b4[k][i];
                let slot = k * 6 + i;
                sc.w_a[slot] = sc.ends[k][c as usize];
                sc.w_ctr[slot] = ch_base | ((c as u64) << 2);
            }
            for i in 0..9 {
                let c = b3[k][i];
                let slot = n4 + k * 9 + i;
                sc.w_a[slot] = sc.ends[k][c as usize];
                sc.w_ctr[slot] = ch_base | ((c as u64) << 2) | 1;
            }
            for i in 0..12 {
                let c = b2[k][i];
                let slot = n3 + k * 12 + i;
                sc.w_a[slot] = sc.ends[k][c as usize];
                sc.w_ctr[slot] = ch_base | ((c as u64) << 2) | 2;
            }
            for i in 0..14 {
                let c = b1[k][i];
                let slot = n2 + k * 14 + i;
                sc.w_a[slot] = sc.ends[k][c as usize];
                sc.w_ctr[slot] = ch_base | ((c as u64) << 2) | 3;
            }
        }

        // Wave 1 (41*b): finishes b1.
        pub_th.compress_many_at_trunc16(&sc.w_a[..n1], &sc.w_ctr[..n1], &mut sc.w_b[..n1]);
        for k in 0..b {
            for i in 0..14 {
                sc.ends[k][b1[k][i] as usize] = sc.w_b[n2 + k * 14 + i];
            }
        }

        // Wave 2 (27*b): finishes b2.
        for c in &mut sc.w_ctr[..n2] {
            *c += 1;
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..n2], &sc.w_ctr[..n2], &mut sc.w_a[..n2]);
        for k in 0..b {
            for i in 0..12 {
                sc.ends[k][b2[k][i] as usize] = sc.w_a[n3 + k * 12 + i];
            }
        }

        // Wave 3 (15*b): finishes b3.
        for c in &mut sc.w_ctr[..n3] {
            *c += 1;
        }
        pub_th.compress_many_at_trunc16(&sc.w_a[..n3], &sc.w_ctr[..n3], &mut sc.w_b[..n3]);
        for k in 0..b {
            for i in 0..9 {
                sc.ends[k][b3[k][i] as usize] = sc.w_b[n4 + k * 9 + i];
            }
        }

        // Wave 4 (6*b): finishes b4.
        for c in &mut sc.w_ctr[..n4] {
            *c += 1;
        }
        pub_th.compress_many_at_trunc16(&sc.w_b[..n4], &sc.w_ctr[..n4], &mut sc.w_a[..n4]);
        for k in 0..b {
            for i in 0..6 {
                sc.ends[k][b4[k][i] as usize] = sc.w_a[k * 6 + i];
            }
        }

        // Batched QuadFold64 (`16*b -> 4*b -> b`, zero scalar calls).
        let (blk0, rem0) = sc.ends[..b].as_flattened().as_flattened().as_chunks::<64>();
        debug_assert!(rem0.is_empty() && blk0.len() == 16 * b);
        for k in 0..b {
            let base = t_wots_fold(l as u8, pos[k], 0);
            for i in 0..16 {
                sc.qf_ctr[k * 16 + i] = base | (i as u64);
            }
        }
        pub_th.compress_many_at_trunc16(blk0, &sc.qf_ctr[..16 * b], &mut sc.mid16[..16 * b]);

        let (blk1, rem1) = sc.mid16[..16 * b].as_flattened().as_chunks::<64>();
        debug_assert!(rem1.is_empty() && blk1.len() == 4 * b);
        for k in 0..b {
            let base = t_wots_fold(l as u8, pos[k], 0);
            for i in 0..4 {
                sc.qf_ctr[k * 4 + i] = base | (16 + i as u64);
            }
        }
        pub_th.compress_many_at_trunc16(blk1, &sc.qf_ctr[..4 * b], &mut sc.mid4[..4 * b]);

        let (blk2, rem2) = sc.mid4[..4 * b].as_flattened().as_chunks::<64>();
        debug_assert!(rem2.is_empty() && blk2.len() == b);
        for k in 0..b {
            sc.qf_ctr[k] = t_wots_fold(l as u8, pos[k], 20);
        }
        pub_th.compress_many_at_trunc16(blk2, &sc.qf_ctr[..b], &mut cur[..b]);

        // Batched HT Merkle path (`hl` waves of `b`-wide SIMD).
        let mut u = leaf;
        for h in 1..=hl {
            let sib_off = off + usize::from(h - 1) * N;
            for k in 0..b {
                let sib = &sigs[k][sib_off..sib_off + N];
                if (u[k] & 1) == 0 {
                    ht_pairs[k][0..N].copy_from_slice(&cur[k]);
                    ht_pairs[k][N..32].copy_from_slice(sib);
                } else {
                    ht_pairs[k][0..N].copy_from_slice(sib);
                    ht_pairs[k][N..32].copy_from_slice(&cur[k]);
                }
                u[k] >>= 1;
                ht_ctrs[k] = t_ht_node(l as u8, tree[k], hl, h, u[k]);
            }
            pub_th.compress_many_at_trunc16(&ht_pairs[..b], &ht_ctrs[..b], &mut next_cur[..b]);
            cur[..b].copy_from_slice(&next_cur[..b]);
        }
        off += usize::from(hl) * N;
    }
    debug_assert!(sigs.iter().all(|s| s.len() == off));

    // 7. Batched plain H_VK commitment (`b` 64-byte counter-0 plain compressions) + ct_eq.
    let mut vk_blocks = [[0u8; 64]; VERIFY_BATCH_CAP];
    for k in 0..b {
        vk_blocks[k] = build_vk_block(&hdrs[k].p, &cur[k], shape4);
    }
    let zero_ctrs = [0u64; VERIFY_BATCH_CAP];
    let mut vk_hashes = [[0u8; 32]; VERIFY_BATCH_CAP];
    Compressor::new(Mode::Plain).on_this_core().compress_many_at(&vk_blocks[..b], &zero_ctrs[..b], &mut vk_hashes[..b]);

    let mut all_ok = true;
    for k in 0..b {
        let mut cand = [0u8; VERIFYING_KEY_LEN];
        cand.copy_from_slice(&vk_hashes[k][..VERIFYING_KEY_LEN]);
        all_ok &= ct_eq(&cand, &vks[k]);
    }
    all_ok
}

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod tests {
    use super::*;

    #[test]
    fn verify_parsed_same_key_batch_matches_single_and_rejects_tampers() {
        ensure_init();
        // Compact 1-layer H=8 shape (`sig_len = 68 + 11*13*16 + 1024 + 8*16 = 3508 B`).
        let shape = Shape::new(&[8], false).unwrap();
        let sig_len = shape.sig_len();
        let p = [0x5Au8; KEY_LEN];
        let ctx = b"BLINCS-unit";

        // Build `VERIFY_BATCH_CAP` distinct synthetic signatures sharing `(p, shape)` with exact valid VKs.
        let mut sig_bufs = [[0u8; 3508]; VERIFY_BATCH_CAP];
        let mut hdrs = [ParsedHeader { shape, e_hi: 0, p, r: [0u8; SALT_LEN] }; VERIFY_BATCH_CAP];
        for (k, (buf, hdr)) in sig_bufs.iter_mut().zip(hdrs.iter_mut()).enumerate() {
            assert_eq!(buf.len(), sig_len);
            buf[0..4].copy_from_slice(&shape.to_bytes());
            buf[4..36].copy_from_slice(&p);
            for (j, byte) in buf[36..].iter_mut().enumerate() {
                *byte = ((k as u8).wrapping_mul(37) ^ (j as u8).wrapping_mul(13)).wrapping_add(1);
            }
            *hdr = parse_and_validate_header(buf).unwrap();
        }

        for msg in [b"short-32-byte-digest-0123456789!".as_slice(), &[0xC3u8; 256]] {
            let vks: [[u8; VERIFYING_KEY_LEN]; VERIFY_BATCH_CAP] = core::array::from_fn(|k| [k as u8; VERIFYING_KEY_LEN]);
            let sig_refs: [&[u8]; VERIFY_BATCH_CAP] = core::array::from_fn(|k| sig_bufs[k].as_slice());
            for b in 2..=VERIFY_BATCH_CAP {
                let single_all_ok = (0..b).all(|k| verify_parsed(&vks[k], &hdrs[k], ctx, msg, sig_refs[k]));
                let batch_ok = verify_parsed_same_key_batch(&vks[..b], &hdrs[..b], &sig_refs[..b], ctx, msg);
                assert_eq!(batch_ok, single_all_ok);
                assert!(!batch_ok, "random synthetic sig must fail verification");
            }
        }
    }
}
