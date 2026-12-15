use crate::engine::{Dispatch, HashEngine};
use blake3_servil_core::{Hash, initialize};
#[cfg(feature = "std")]
use blake3_servil_core::{Mode, convenience};

/// Normative suite identifier for next-generation `BLINCS-128` (`SLINCS-128[BLAKE3]`,
/// rev `2026-12-10-r2`: `q = 10^9`, `U = 10^{15}` -> `133.05 b` FORS occupancy, `64 B`
/// indivisible keypair seed `sk_seed || P`, `48 B` verifying key `P || root`, `6,656 B`
/// single-pass streaming signature, `d = 3 [8, 8, 14]`, `H = 30`, table-free `WOTS-MT`
/// `w = 5, L = 64, S = 89` with zero grinding, `FORS 16 x 2^{11}`, `32 B` folded Dual PRF,
/// hardcoded 4-ary `QuadFold`, and 12 disjoint 58-bit standard-BLAKE3 counter tweaks).
pub const SUITE_NAME: &str = "SLINCS-128[BLAKE3]";
/// Byte length of an indivisible keypair seed (`64` bytes: `sk_seed(32) || P(32)`).
pub const SEED_LEN: usize = 64;
/// Byte length of a [`crate::SignetId`] verifying key (`48` bytes: `P(32) || root(16)`).
pub const SIGNET_ID_LEN: usize = 48;

pub(crate) const N: usize = 16;
pub(crate) const KEY_LEN: usize = 32;
pub(crate) const SALT_LEN: usize = 32;

// Hypertree: 3 binary Merkle layers [8, 8, 14], H = 30 bits (2^30 FORS slots).
pub(crate) const HT_LAYERS: usize = 3;
pub(crate) const H_L0: usize = 8;
pub(crate) const H_L1: usize = 8;
pub(crate) const H_L2: usize = 14;
#[cfg(feature = "std")]
pub(crate) const L0_LEAVES: usize = 1 << H_L0;
#[cfg(feature = "std")]
pub(crate) const L1_LEAVES: usize = 1 << H_L1;
pub(crate) const L2_LEAVES: usize = 1 << H_L2;
pub(crate) const HYPER_BITS: usize = H_L0 + H_L1 + H_L2;
pub(crate) const HYPER_MASK: u32 = (1u32 << HYPER_BITS) - 1;

// Host L2 full binary-heap cache (`h = 0..=14`, 1-based slots `1..32_768`, 512 KiB).
#[cfg(feature = "std")]
pub(crate) const HOST_TOP_SLOTS: usize = 2 * L2_LEAVES;

// Embedded `CompactSignet` L2 upper binary-heap cache (`h = 7..=14`, 1-based slots `1..256`, 4 KiB).
pub(crate) const COMPACT_CACHE_MIN_H: usize = 7;
pub(crate) const COMPACT_CACHE_SUB_LEAVES: usize = 1 << COMPACT_CACHE_MIN_H;
pub(crate) const COMPACT_CACHE_SLOTS: usize = 1 << (H_L2 - COMPACT_CACHE_MIN_H + 1);
/// Byte length of [`crate::CompactSignet`]'s indexed top-layer Merkle cache (`4,096` bytes; slot 0 unused, slot 1 = root).
pub const TOP_CACHE_LEN: usize = COMPACT_CACHE_SLOTS * N;

/// Map layer-2 node `(h, u)` (`h in 0..=14`, `u < 2^(14 - h)`) to canonical 1-based binary-heap
/// slot `2^(14 - h) + u` (`1` = root at `h = 14, u = 0`).
#[inline]
pub(crate) const fn top_heap_slot(h: usize, u: usize) -> usize {
    (1usize << (H_L2 - h)) + u
}

// Table-free bit-sliced fixed-type multinomial Winternitz (`WOTS-MT`):
// w = 5 (steps 0..4), L = 64 chains (32 32-byte folded Dual PRF pairs), fixed multiplicities
// (23, 14, 12, 9, 6), exact verifier step sum S = 89, exact signer sum 167, zero grinding.
pub(crate) const WOTS_W: usize = 5;
pub(crate) const WOTS_STEPS: u8 = 4;
pub(crate) const WOTS_LEN: usize = 64;
pub(crate) const WOTS_QUADS: usize = WOTS_LEN / 4;
pub(crate) const WOTS_VERIFY_SUM: u16 = 89;

// Pure FORS forest: k = 16 binary trees of height a = 11 (2,048 leaves/tree, 32,768 leaves,
// 1,024 32-byte folded Dual PRF pairs per tree = 16,384 pairs total, no grinding).
pub(crate) const FORS_K: usize = 16;
pub(crate) const FORS_A: usize = 11;
pub(crate) const FORS_T: usize = 1 << FORS_A;
pub(crate) const FORS_MASK: u16 = (1u16 << FORS_A) - 1;
pub(crate) const FORS_QUADS_PER_TREE: usize = FORS_T / 4;
pub(crate) const FORS_RECORD_LEN: usize = (1 + FORS_A) * N; // 192 B per tree
pub(crate) const FORS_SECTION_LEN: usize = FORS_K * FORS_RECORD_LEN; // 3,072 B

// Single-pass forward-streaming wire layout (`6,656 B`, zero padding bytes):
//   [0,    32)   : R (32 B hedged salt)
//   [32,   3104) : FORS (16 x 192 B records: s_i(16) || auth_{i,1..11}(176))
//   [3104, 4128) : L0 WOTS-MT (64 x 16 B = 1,024 B)
//   [4128, 4256) : L0 auth path (8 x 16 B = 128 B)
//   [4256, 5280) : L1 WOTS-MT (64 x 16 B = 1,024 B)
//   [5280, 5408) : L1 auth path (8 x 16 B = 128 B)
//   [5408, 6432) : L2 WOTS-MT (64 x 16 B = 1,024 B)
//   [6432, 6656) : L2 auth path (14 x 16 B = 224 B)
pub(crate) const WOTS_LAYER_LEN: usize = WOTS_LEN * N;
pub(crate) const WIRE_SALT_OFF: usize = 0;
pub(crate) const WIRE_FORS_OFF: usize = WIRE_SALT_OFF + SALT_LEN;
pub(crate) const WIRE_L0_WOTS_OFF: usize = WIRE_FORS_OFF + FORS_SECTION_LEN;
pub(crate) const WIRE_L0_AUTH_OFF: usize = WIRE_L0_WOTS_OFF + WOTS_LAYER_LEN;
pub(crate) const WIRE_L1_WOTS_OFF: usize = WIRE_L0_AUTH_OFF + H_L0 * N;
pub(crate) const WIRE_L1_AUTH_OFF: usize = WIRE_L1_WOTS_OFF + WOTS_LAYER_LEN;
pub(crate) const WIRE_L2_WOTS_OFF: usize = WIRE_L1_AUTH_OFF + H_L1 * N;
pub(crate) const WIRE_L2_AUTH_OFF: usize = WIRE_L2_WOTS_OFF + WOTS_LAYER_LEN;
/// Byte length of a `BLINCS-128` (`SLINCS-128[BLAKE3]`) [`crate::Imprint`] (`6,656` bytes).
pub const IMPRINT_LEN: usize = WIRE_L2_AUTH_OFF + H_L2 * N;

// 12 disjoint 4-bit counter-tweak domains in bits [57:54] (bits [63:58] = 0 -> 2^54 <= t < 2^58,
// bit-for-bit identical to standard unmodified keyed BLAKE3 XOF sought to byte offset 64*t).
pub(crate) const DOM_K_MSG: u64 = 0x1;
pub(crate) const DOM_H_MSG_FIN: u64 = 0x2;
pub(crate) const DOM_KDF_SALT: u64 = 0x3;
pub(crate) const DOM_FORS_PRF: u64 = 0x4;
pub(crate) const DOM_FORS_LEAF: u64 = 0x5;
pub(crate) const DOM_FORS_NODE: u64 = 0x6;
pub(crate) const DOM_FORS_QUAD: u64 = 0x7;
pub(crate) const DOM_WOTS_PRF: u64 = 0x8;
pub(crate) const DOM_WOTS_CHAIN: u64 = 0x9;
pub(crate) const DOM_WOTS_QUAD: u64 = 0xA;
pub(crate) const DOM_HT_NODE: u64 = 0xB;
pub(crate) const DOM_SK_PRF: u64 = 0xC;
pub(crate) const MAX_STD_XOF_COUNTER: u64 = 1u64 << 58;

#[inline]
pub(crate) const fn t_k_msg() -> u64 {
    DOM_K_MSG << 54
}

#[inline]
pub(crate) const fn t_h_msg_fin() -> u64 {
    DOM_H_MSG_FIN << 54
}

#[inline]
pub(crate) const fn t_kdf_salt() -> u64 {
    DOM_KDF_SALT << 54
}

#[inline]
pub(crate) const fn t_fors_prf(j: u32, tree: u8, pair: u16) -> u64 {
    (DOM_FORS_PRF << 54) | ((j as u64) << 14) | ((tree as u64) << 10) | (pair as u64)
}

#[inline]
pub(crate) const fn t_fors_leaf(j: u32, tree: u8, leaf: u16) -> u64 {
    (DOM_FORS_LEAF << 54) | ((j as u64) << 15) | ((tree as u64) << 11) | (leaf as u64)
}

#[inline]
pub(crate) const fn t_fors_node(j: u32, tree: u8, h: u8, u: u16) -> u64 {
    (DOM_FORS_NODE << 54) | ((j as u64) << 19) | ((tree as u64) << 15) | ((h as u64) << 11) | (u as u64)
}

#[inline]
pub(crate) const fn t_fors_quad(j: u32, lvl: u8, q: u8) -> u64 {
    (DOM_FORS_QUAD << 54) | ((j as u64) << 4) | ((lvl as u64) << 2) | (q as u64)
}

#[inline]
pub(crate) const fn t_wots_prf(layer: u8, tree: u32, leaf: u16, pair: u8) -> u64 {
    (DOM_WOTS_PRF << 54) | ((layer as u64) << 41) | ((tree as u64) << 19) | ((leaf as u64) << 5) | (pair as u64)
}

#[inline]
pub(crate) const fn t_wots_chain(layer: u8, tree: u32, leaf: u16, c: u8, step: u8) -> u64 {
    (DOM_WOTS_CHAIN << 54) | ((layer as u64) << 44) | ((tree as u64) << 22) | ((leaf as u64) << 8) | ((c as u64) << 2) | (step as u64)
}

#[inline]
pub(crate) const fn t_wots_quad(layer: u8, tree: u32, leaf: u16, lvl: u8, q: u8) -> u64 {
    (DOM_WOTS_QUAD << 54) | ((layer as u64) << 42) | ((tree as u64) << 20) | ((leaf as u64) << 6) | ((lvl as u64) << 4) | (q as u64)
}

#[inline]
pub(crate) const fn t_ht_node(layer: u8, tree: u32, h: u8, u: u16) -> u64 {
    (DOM_HT_NODE << 54) | ((layer as u64) << 40) | ((tree as u64) << 18) | ((h as u64) << 14) | (u as u64)
}

#[inline]
pub(crate) const fn t_sk_prf() -> u64 {
    DOM_SK_PRF << 54
}

const _: () = {
    assert!(SEED_LEN == 64 && SIGNET_ID_LEN == 48);
    assert!(HYPER_BITS == 30 && H_L0 == 8 && H_L1 == 8 && H_L2 == 14);
    assert!(COMPACT_CACHE_SLOTS == 256 && TOP_CACHE_LEN == 4_096);
    assert!(top_heap_slot(H_L2, 0) == 1);
    assert!(WOTS_W == (WOTS_STEPS as usize) + 1 && WOTS_LEN == 64 && WOTS_QUADS == 16 && WOTS_VERIFY_SUM == 89);
    assert!(FORS_K == 16 && FORS_A == 11 && FORS_T == 2_048 && FORS_RECORD_LEN == 192 && FORS_SECTION_LEN == 3_072);
    assert!(WIRE_SALT_OFF == 0 && WIRE_FORS_OFF == 32 && WIRE_L0_WOTS_OFF == 3_104 && WIRE_L0_AUTH_OFF == 4_128);
    assert!(WIRE_L1_WOTS_OFF == 4_256 && WIRE_L1_AUTH_OFF == 5_280 && WIRE_L2_WOTS_OFF == 5_408 && WIRE_L2_AUTH_OFF == 6_432);
    assert!(IMPRINT_LEN == 6_656);
    assert!(t_sk_prf() < MAX_STD_XOF_COUNTER);
    assert!(t_fors_prf(HYPER_MASK, 15, 1_023) < MAX_STD_XOF_COUNTER);
    assert!(t_fors_leaf(HYPER_MASK, 15, 2_047) < MAX_STD_XOF_COUNTER);
    assert!(t_fors_node(HYPER_MASK, 15, 11, 1_023) < MAX_STD_XOF_COUNTER);
    assert!(t_fors_quad(HYPER_MASK, 1, 0) < MAX_STD_XOF_COUNTER);
    assert!(t_wots_prf(2, (1u32 << 22) - 1, 16_383, 31) < MAX_STD_XOF_COUNTER);
    assert!(t_wots_chain(2, (1u32 << 22) - 1, 16_383, 63, 3) < MAX_STD_XOF_COUNTER);
    assert!(t_wots_quad(2, (1u32 << 22) - 1, 16_383, 2, 0) < MAX_STD_XOF_COUNTER);
    assert!(t_ht_node(2, (1u32 << 22) - 1, 14, 8_191) < MAX_STD_XOF_COUNTER);
};

// Local host `Randomness` ratchet contexts (not part of the wire signature protocol).
#[cfg(feature = "std")]
pub(crate) const CTX_MIX: &str = "BLINCS 2026-12-08 randomness: mix";
#[cfg(feature = "std")]
pub(crate) const CTX_NEXT_SEED: &str = "BLINCS 2026-12-08 randomness: next seed";
#[cfg(feature = "std")]
pub(crate) const CTX_RUN_KEY: &str = "BLINCS 2026-12-08 randomness: key of this run";
#[cfg(feature = "std")]
pub(crate) const CTX_KEYGEN_KEY: &str = "BLINCS 2026-12-08 randomness: keygen key";

#[inline]
pub(crate) fn ensure_init() {
    initialize();
}

#[cfg(feature = "std")]
#[inline]
pub(crate) fn derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    *convenience::hash_with(Mode::DeriveKey(context), material).as_bytes()
}

#[cfg(feature = "std")]
#[inline]
pub(crate) fn first_n(full: &[u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// Signer-side public key parameters (`P(32)` and `root(16)` forming canonical 48 B `PK`).
#[derive(Clone, Copy)]
pub(crate) struct PublicKey {
    p: [u8; KEY_LEN],
    root: [u8; N],
}

impl PublicKey {
    #[inline]
    pub(crate) fn new(p: [u8; KEY_LEN], root: [u8; N]) -> Self {
        ensure_init();
        Self { p, root }
    }

    #[inline]
    pub(crate) fn root(&self) -> &[u8; N] {
        &self.root
    }

    #[inline]
    pub(crate) fn pk_bytes(&self) -> [u8; SIGNET_ID_LEN] {
        let mut out = [0u8; SIGNET_ID_LEN];
        out[..KEY_LEN].copy_from_slice(&self.p);
        out[KEY_LEN..].copy_from_slice(&self.root);
        out
    }

    #[inline]
    pub(crate) fn engine(&self, dispatch: Dispatch) -> HashEngine {
        HashEngine::new(self.p, dispatch)
    }

    #[inline]
    pub(crate) fn derive_k_msg(&self, r: &[u8; SALT_LEN]) -> [u8; 32] {
        self.engine(Dispatch::OnCore).compress_at(r, t_k_msg())
    }

    #[inline]
    pub(crate) fn finalize_h_msg(&self, d_msg: &[u8; 32]) -> [u8; 32] {
        self.engine(Dispatch::OnCore).compress_at(d_msg, t_h_msg_fin())
    }
}

/// Secret signing material encapsulating every secret-domain BLAKE3 call (`0x3`, `0x4`, `0x8`, `0xC`):
/// `sk_seed` keys only empty-input 32-byte folded Dual PRF (`0x4`, `0x8`) and `P` (`0xC -> sk_prf`);
/// `sk_prf` keys only `opt_rand` (`0x3 -> K_salt`). Upper XOF bytes `32..63` are never read anywhere.
#[derive(Clone)]
pub(crate) struct SecretKey {
    sk_seed: [u8; KEY_LEN],
    sk_prf: [u8; KEY_LEN],
}

impl SecretKey {
    pub(crate) fn from_keypair_seed(keypair_seed: &[u8; SEED_LEN]) -> (Self, [u8; KEY_LEN]) {
        ensure_init();
        let mut sk_seed = [0u8; KEY_LEN];
        let mut p = [0u8; KEY_LEN];
        sk_seed.copy_from_slice(&keypair_seed[..KEY_LEN]);
        p.copy_from_slice(&keypair_seed[KEY_LEN..]);
        let sk_prf = HashEngine::new(sk_seed, Dispatch::OnCore).compress_at(&p, t_sk_prf());
        (Self { sk_seed, sk_prf }, p)
    }

    #[cfg(all(test, feature = "std"))]
    #[inline]
    pub(crate) fn sk_prf(&self) -> &[u8; KEY_LEN] {
        &self.sk_prf
    }

    /// Derive the 32-byte hedged salt key `K_salt = B3Xof_32(sk_prf, opt_rand, 0x3 << 54)`.
    #[inline]
    pub(crate) fn derive_k_salt(&self, opt_rand: &[u8; 32]) -> [u8; 32] {
        HashEngine::new(self.sk_prf, Dispatch::OnCore).compress_at(opt_rand, t_kdf_salt())
    }

    #[inline]
    fn fill_dual_prf(&self, start_t: u64, out_leaves: &mut [[u8; N]]) {
        let (pairs, rem) = out_leaves.as_flattened_mut().as_chunks_mut::<32>();
        assert!(rem.is_empty());
        #[cfg(feature = "std")]
        let dispatch = if pairs.len() >= 16 { Dispatch::Bulk } else { Dispatch::OnCore };
        #[cfg(not(feature = "std"))]
        let dispatch = Dispatch::OnCore;
        HashEngine::new(self.sk_seed, dispatch).compress_counter_range_empty_32(start_t, pairs);
    }

    /// Generate `out_leaves.len()` (multiple of 2) consecutive `FORS_PRF` secrets starting at
    /// `(j, tree, start_pair)` via 32-byte folded BLAKE3 outputs (`2 x 16 B` per call).
    #[inline]
    pub(crate) fn fors_prf_range(&self, j: u32, tree: u8, start_pair: u16, out_leaves: &mut [[u8; N]]) {
        self.fill_dual_prf(t_fors_prf(j, tree, start_pair), out_leaves);
    }

    /// Generate `out_leaves.len()` (multiple of 2) consecutive `WOTS_PRF` secrets starting at
    /// `(layer, tree, leaf_start, start_pair)` via 32-byte folded BLAKE3 outputs (`2 x 16 B` per call).
    #[inline]
    pub(crate) fn wots_prf_range(&self, layer: u8, tree: u32, leaf_start: u16, start_pair: u8, out_leaves: &mut [[u8; N]]) {
        self.fill_dual_prf(t_wots_prf(layer, tree, leaf_start, start_pair), out_leaves);
    }
}

/// Hypertree coordinates derived from the 30-bit FORS slot index `J in [0, 2^30)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HtCoords {
    pub(crate) j: u32,
    pub(crate) tree: [u32; HT_LAYERS],
    pub(crate) leaf: [u16; HT_LAYERS],
}

impl HtCoords {
    #[inline]
    pub(crate) fn from_j(j: u32) -> Self {
        let j = j & HYPER_MASK;
        let leaf0 = u16::try_from(j & 0xFF).expect("leaf0 < 256");
        let tree0 = j >> H_L0;
        let leaf1 = u16::try_from(tree0 & 0xFF).expect("leaf1 < 256");
        let tree1 = tree0 >> H_L1;
        let leaf2 = u16::try_from(tree1).expect("leaf2 < 16384");
        let tree2 = 0u32;
        Self { j, tree: [tree0, tree1, tree2], leaf: [leaf0, leaf1, leaf2] }
    }
}

/// Constant-time equality over two 16-byte digests via `blake3-servil-core`'s branchless `Hash::eq`.
#[inline]
pub(crate) fn ct_eq_16(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x[..N].copy_from_slice(a);
    y[..N].copy_from_slice(b);
    Hash::from_bytes(x) == y
}

/// Constant-time equality over two 32-byte digests via `blake3-servil-core`'s branchless `Hash::eq`.
#[inline]
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    Hash::from_bytes(*a) == *b
}

/// Constant-time equality over two 48-byte verifying keys (`P(32) || root(16)`).
#[inline]
pub(crate) fn ct_eq_48(a: &[u8; SIGNET_ID_LEN], b: &[u8; SIGNET_ID_LEN]) -> bool {
    let mut a0 = [0u8; 32];
    let mut b0 = [0u8; 32];
    a0.copy_from_slice(&a[..32]);
    b0.copy_from_slice(&b[..32]);
    let mut a1 = [0u8; N];
    let mut b1 = [0u8; N];
    a1.copy_from_slice(&a[32..]);
    b1.copy_from_slice(&b[32..]);
    ct_eq_32(&a0, &b0) & ct_eq_16(&a1, &b1)
}
