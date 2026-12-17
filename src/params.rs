use crate::engine::{Dispatch, HashEngine};
use blake3_servil_core::{Hash, initialize};
#[cfg(feature = "std")]
use blake3_servil_core::{Mode, convenience};

// Re-export the single-owner public protocol constants, 8 public counter-tweak domains, and
// constant-time helpers from standalone `blincs-verify`.
pub(crate) use blincs_verify::__internal::{
    FORS_A, FORS_K, FORS_RECORD_LEN, H_L0, H_L1, H_L2, HT_LAYERS, HYPER_MASK, KEY_LEN, N, SALT_LEN, WIRE_FORS_OFF, WIRE_L0_AUTH_OFF, WIRE_L0_WOTS_OFF,
    WIRE_L1_AUTH_OFF, WIRE_L1_WOTS_OFF, WIRE_L2_AUTH_OFF, WIRE_L2_WOTS_OFF, WIRE_SALT_OFF, WOTS_LAYER_LEN, WOTS_LEN, WOTS_STEPS, ct_eq_16, ct_eq_48,
    t_fors_leaf, t_fors_node, t_fors_quad, t_h_msg_fin, t_ht_node, t_k_msg, t_wots_chain, t_wots_quad,
};
pub(crate) use blincs_verify::{IMPRINT_LEN, SIGNET_ID_LEN};

/// Byte length of an indivisible keypair seed (`64` bytes: `sk_seed(32) || P(32)`).
pub const SEED_LEN: usize = 64;

#[cfg(feature = "std")]
pub(crate) const L0_LEAVES: usize = 1 << H_L0;
#[cfg(feature = "std")]
pub(crate) const L1_LEAVES: usize = 1 << H_L1;
pub(crate) const L2_LEAVES: usize = 1 << H_L2;
pub(crate) const HYPER_BITS: usize = H_L0 + H_L1 + H_L2;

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

pub(crate) const WOTS_W: usize = 5;
pub(crate) const WOTS_QUADS: usize = WOTS_LEN / 4;
pub(crate) const WOTS_VERIFY_SUM: u16 = 89;

pub(crate) const FORS_T: usize = 1 << FORS_A;
pub(crate) const FORS_QUADS_PER_TREE: usize = FORS_T / 4;
pub(crate) const FORS_SECTION_LEN: usize = FORS_K * FORS_RECORD_LEN; // 3,072 B

// The 4 secret counter-tweak domains (owned exclusively by `SecretKey` in this module;
// the 8 public domains live in standalone `blincs-verify`).
pub(crate) const DOM_KDF_SALT: u64 = 0x3;
pub(crate) const DOM_FORS_PRF: u64 = 0x4;
pub(crate) const DOM_WOTS_PRF: u64 = 0x8;
pub(crate) const DOM_SK_PRF: u64 = 0xC;
pub(crate) const MAX_STD_XOF_COUNTER: u64 = 1u64 << 58;

#[inline]
pub(crate) const fn t_kdf_salt() -> u64 {
    DOM_KDF_SALT << 54
}

#[inline]
pub(crate) const fn t_fors_prf(j: u32, tree: u8, pair: u16) -> u64 {
    (DOM_FORS_PRF << 54) | ((j as u64) << 14) | ((tree as u64) << 10) | (pair as u64)
}

#[inline]
pub(crate) const fn t_wots_prf(layer: u8, tree: u32, leaf: u16, pair: u8) -> u64 {
    (DOM_WOTS_PRF << 54) | ((layer as u64) << 41) | ((tree as u64) << 19) | ((leaf as u64) << 5) | (pair as u64)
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

/// Constant-time equality over two 32-byte digests via `blake3-servil-core`'s branchless `Hash::eq`.
#[inline]
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    Hash::from_bytes(*a) == *b
}
