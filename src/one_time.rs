//! Table-free `WOTS-MT` (`w = 5, L = 64, S = 89`, hardcoded 4-ary `QuadFold64`), 3-layer
//! `[8, 8, 14]` hypertree with `512 KiB` cached top layer (`h = 0..=14`), single-pass `6,656 B`
//! wire packing, and zero-copy 4-wave ping-pong verification for `BLINCS-128` (`SLINCS-128[BLAKE3]`).

#[cfg(feature = "std")]
use crate::InvalidImprint;
#[cfg(not(target_arch = "arm"))]
use crate::coding::wots_mt_unrank_active;
use crate::coding::{parse_selector, wots_mt_unrank};
#[cfg(feature = "std")]
use crate::content::hash_message_slice;
#[cfg(feature = "std")]
use crate::engine::Dispatch;
use crate::engine::HashEngine;
use crate::few_time::fold_fors_quad;
#[cfg(any(feature = "std", not(target_arch = "arm")))]
use crate::params::WOTS_LEN;
use crate::params::{
    FORS_A, FORS_K, FORS_RECORD_LEN, H_L0, H_L1, H_L2, HT_LAYERS, HtCoords, IMPRINT_LEN, N, SecretKey, WIRE_FORS_OFF, WIRE_L0_AUTH_OFF, WIRE_L0_WOTS_OFF,
    WIRE_L1_AUTH_OFF, WIRE_L1_WOTS_OFF, WIRE_L2_AUTH_OFF, WIRE_L2_WOTS_OFF, WOTS_LAYER_LEN, WOTS_STEPS, ct_eq_16, t_fors_leaf, t_fors_node, t_ht_node,
    t_wots_chain, t_wots_quad,
};
#[cfg(feature = "std")]
use crate::params::{HOST_TOP_SLOTS, L0_LEAVES, L1_LEAVES, L2_LEAVES, PublicKey, SALT_LEN, WIRE_SALT_OFF, t_fors_quad, t_h_msg_fin, t_k_msg, top_heap_slot};
#[cfg(feature = "std")]
use std::cell::RefCell;

#[cfg(feature = "std")]
const HOST_WOTS_TILE: usize = 256;

#[cfg(feature = "std")]
struct WotsTileScratch {
    raw: Vec<[u8; N]>,
    cur: Vec<[u8; N]>,
    mid0: Vec<[u8; N]>,
    mid1: Vec<[u8; N]>,
    ctrs: Vec<u64>,
}

#[cfg(feature = "std")]
thread_local! {
    static WOTS_SCRATCH: RefCell<Option<WotsTileScratch>> = const { RefCell::new(None) };
}

#[cfg(feature = "std")]
impl WotsTileScratch {
    fn new() -> Self {
        Self {
            raw: vec![[0u8; N]; HOST_WOTS_TILE * WOTS_LEN],
            cur: vec![[0u8; N]; HOST_WOTS_TILE * WOTS_LEN],
            mid0: vec![[0u8; N]; HOST_WOTS_TILE * 16],
            mid1: vec![[0u8; N]; HOST_WOTS_TILE * 4],
            ctrs: vec![0u64; HOST_WOTS_TILE * 16],
        }
    }

    #[inline]
    fn with<R>(f: impl FnOnce(&mut Self) -> R) -> R {
        WOTS_SCRATCH.with(|cell| {
            let mut slot = cell.borrow_mut();
            let s = slot.get_or_insert_with(Self::new);
            f(s)
        })
    }
}

/// Host cached top-layer Merkle tree (`h = 0..=14`, binary-heap slots `1..32_768`, `512 KiB`),
/// eliminating top-layer WOTS leaf recomputation from every signing call.
#[cfg(feature = "std")]
#[derive(Clone)]
pub(crate) struct TopCache {
    nodes: Vec<[u8; N]>,
}

#[cfg(feature = "std")]
impl TopCache {
    #[inline]
    pub(crate) fn root(&self) -> [u8; N] {
        self.nodes[1]
    }

    #[inline]
    pub(crate) fn node(&self, h: usize, u: usize) -> [u8; N] {
        self.nodes[top_heap_slot(h, u)]
    }

    /// Extract all 14 authentication siblings for `leaf_idx` in `O(H_L2)` lookups and verify
    /// Cache Rules C1 (root binding) and C3 (extracted path hashes from `leaf_idx` to `expected_root`).
    pub(crate) fn auth_verified(&self, pub_oc: &HashEngine, leaf_idx: usize, expected_root: &[u8; N]) -> [[u8; N]; H_L2] {
        assert!(ct_eq_16(&self.nodes[1], expected_root), "BLINCS L2 cache C1 root mismatch");
        let mut auth = [[0u8; N]; H_L2];
        let mut idx = leaf_idx;
        for (h, slot) in auth.iter_mut().enumerate() {
            *slot = self.node(h, idx ^ 1);
            idx >>= 1;
        }
        let leaf = self.node(0, leaf_idx);
        let root = pub_oc.compress_merkle_path(&leaf, &auth, u32::try_from(leaf_idx).expect("leaf < 16384"), t_ht_node(2, 0, 1, 0), 1u64 << 14);
        assert!(ct_eq_16(&root, expected_root), "BLINCS L2 cache C3 path integrity mismatch");
        auth
    }
}

/// Compute `count` (`<= HOST_WOTS_TILE`) contiguous `WOTS-MT` public leaves inside `(layer, tree)`
/// starting at `leaf_start`, optionally performing zero-waste `WOTS_SignCapture` on relative leaf
/// `capture_rel` (`digest` -> `sig_out`) in the same pass.
#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
fn gen_wots_leaves_tile(
    sc: &mut WotsTileScratch,
    sk: &SecretKey,
    pub_bulk: &HashEngine,
    pub_oc: &HashEngine,
    layer: u8,
    tree: u32,
    leaf_start: u16,
    count: usize,
    capture: Option<(usize, &[u8; N], &mut [u8])>,
    leaves_out: &mut [[u8; N]],
) {
    assert!(count <= HOST_WOTS_TILE && leaves_out.len() == count);
    let n_chains = count * WOTS_LEN;
    sk.wots_prf_range(layer, tree, leaf_start, 0, &mut sc.raw[..n_chains]);

    if let Some((rel, digest, sig_out)) = capture {
        assert!(rel < count && sig_out.len() == WOTS_LAYER_LEN);
        let v = wots_mt_unrank(digest);
        if rel > 0 {
            let prefix = rel * WOTS_LEN;
            pub_bulk.compress_chains_16_strided(
                &sc.raw[..prefix],
                t_wots_chain(layer, tree, leaf_start, 0, 0),
                4,
                u32::from(WOTS_STEPS),
                &mut sc.cur[..prefix],
            );
        }
        // Active leaf `WOTS_SignCapture`: 4 x 64-lane SIMD waves (0 wasted compressions!).
        let rel_leaf = leaf_start + u16::try_from(rel).expect("rel < 256");
        let base_off = rel * WOTS_LEN;
        let mut a = [[0u8; N]; WOTS_LEN];
        let mut b = [[0u8; N]; WOTS_LEN];
        a.copy_from_slice(&sc.raw[base_off..base_off + WOTS_LEN]);
        let mut in_a = true;
        for step in 0..WOTS_STEPS {
            let cut_match = WOTS_STEPS - step;
            let src = if in_a { &a } else { &b };
            for (c, &vc) in v.iter().enumerate() {
                if vc == cut_match {
                    sig_out[c * N..(c + 1) * N].copy_from_slice(&src[c]);
                }
            }
            let ctr = t_wots_chain(layer, tree, rel_leaf, 0, step);
            if in_a {
                pub_oc.compress_chains_16_strided(&a, ctr, 4, 1, &mut b);
            } else {
                pub_oc.compress_chains_16_strided(&b, ctr, 4, 1, &mut a);
            }
            in_a = !in_a;
        }
        // After 4 steps (even), final endpoints sit in `a`; capture `v[c] == 0` (`cut == 4`).
        assert!(in_a);
        for (c, &vc) in v.iter().enumerate() {
            if vc == 0 {
                sig_out[c * N..(c + 1) * N].copy_from_slice(&a[c]);
            }
        }
        sc.cur[base_off..base_off + WOTS_LEN].copy_from_slice(&a);

        if rel + 1 < count {
            let start_off = (rel + 1) * WOTS_LEN;
            let next_leaf = leaf_start + u16::try_from(rel + 1).expect("rel + 1 <= 256");
            pub_bulk.compress_chains_16_strided(
                &sc.raw[start_off..n_chains],
                t_wots_chain(layer, tree, next_leaf, 0, 0),
                4,
                u32::from(WOTS_STEPS),
                &mut sc.cur[start_off..n_chains],
            );
        }
    } else {
        pub_bulk.compress_chains_16_strided(
            &sc.raw[..n_chains],
            t_wots_chain(layer, tree, leaf_start, 0, 0),
            4,
            u32::from(WOTS_STEPS),
            &mut sc.cur[..n_chains],
        );
    }

    // Hardcoded 4-ary `QuadFold64` (`0xA WOTS_QUAD`: 64 -> 16 -> 4 -> 1 per leaf).
    let n0 = count * 16;
    for i in 0..count {
        let leaf = leaf_start + u16::try_from(i).expect("i < 256");
        let base = t_wots_quad(layer, tree, leaf, 0, 0);
        let dst = &mut sc.ctrs[i * 16..(i + 1) * 16];
        for (q, slot) in dst.iter_mut().enumerate() {
            *slot = base + u64::try_from(q).expect("q < 16");
        }
    }
    let (blk0, rem0) = sc.cur[..n_chains].as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    pub_bulk.compress_many(blk0, &sc.ctrs[..n0], &mut sc.mid0[..n0]);

    let n1 = count * 4;
    for i in 0..count {
        let leaf = leaf_start + u16::try_from(i).expect("i < 256");
        let base = t_wots_quad(layer, tree, leaf, 1, 0);
        let dst = &mut sc.ctrs[i * 4..(i + 1) * 4];
        dst[0] = base;
        dst[1] = base + 1;
        dst[2] = base + 2;
        dst[3] = base + 3;
    }
    let (blk1, rem1) = sc.mid0[..n0].as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    pub_bulk.compress_many(blk1, &sc.ctrs[..n1], &mut sc.mid1[..n1]);

    for (i, ctr) in sc.ctrs.iter_mut().take(count).enumerate() {
        let leaf = leaf_start + u16::try_from(i).expect("i < 256");
        *ctr = t_wots_quad(layer, tree, leaf, 2, 0);
    }
    let (blk2, rem2) = sc.mid1[..n1].as_flattened().as_chunks::<64>();
    assert!(rem2.is_empty());
    pub_bulk.compress_many(blk2, &sc.ctrs[..count], leaves_out);
}

/// Build the host's `512 KiB` L2 Merkle tree (`16,384` `WOTS-MT` leaves, storing `h = 0..=14`).
#[cfg(feature = "std")]
pub(crate) fn build_top_cache(sk: &SecretKey, p: [u8; 32]) -> TopCache {
    let pub_bulk = HashEngine::new(p, Dispatch::Bulk);
    let pub_oc = HashEngine::new(p, Dispatch::OnCore);
    let mut nodes = vec![[0u8; N]; HOST_TOP_SLOTS];
    let mut tile_leaves = vec![[0u8; N]; HOST_WOTS_TILE];
    let mut tile_parents = vec![[0u8; N]; HOST_WOTS_TILE / 2];

    WotsTileScratch::with(|sc| {
        for chunk_idx in 0..(L2_LEAVES / HOST_WOTS_TILE) {
            let leaf_start = u16::try_from(chunk_idx * HOST_WOTS_TILE).expect("leaf_start < 16384");
            gen_wots_leaves_tile(sc, sk, &pub_bulk, &pub_oc, 2, 0, leaf_start, HOST_WOTS_TILE, None, &mut tile_leaves);
            let h0_dst = top_heap_slot(0, chunk_idx * HOST_WOTS_TILE);
            nodes[h0_dst..h0_dst + HOST_WOTS_TILE].copy_from_slice(&tile_leaves);

            let (pairs, rem) = tile_leaves.as_flattened().as_chunks::<32>();
            assert!(rem.is_empty());
            let base_u = u16::try_from(chunk_idx * (HOST_WOTS_TILE / 2)).expect("base_u < 8192");
            pub_bulk.compress_many_32_seq(pairs, t_ht_node(2, 0, 1, base_u), &mut tile_parents);
            let h1_dst = top_heap_slot(1, usize::from(base_u));
            nodes[h1_dst..h1_dst + HOST_WOTS_TILE / 2].copy_from_slice(&tile_parents);
        }
    });

    let mut next_lvl = vec![[0u8; N]; L2_LEAVES / 4];
    for h in 2..=H_L2 {
        let n_parents = 1usize << (H_L2 - h);
        let child_off = top_heap_slot(h - 1, 0);
        let parent_off = top_heap_slot(h, 0);
        let (pairs, rem) = nodes[child_off..child_off + 2 * n_parents].as_flattened().as_chunks::<32>();
        assert!(rem.is_empty());
        let eng = if n_parents >= 128 { &pub_bulk } else { &pub_oc };
        eng.compress_many_32_seq(pairs, t_ht_node(2, 0, u8::try_from(h).expect("h <= 14"), 0), &mut next_lvl[..n_parents]);
        nodes[parent_off..parent_off + n_parents].copy_from_slice(&next_lvl[..n_parents]);
    }
    TopCache { nodes }
}

/// Build one 256-leaf dynamic hypertree layer (`L0` or `L1`) with zero-waste `WOTS_SignCapture`,
/// writing its `1,024 B` WOTS-MT signature and `128 B` auth path directly into `out`, and
/// returning the subtree root.
#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
fn build_dyn_layer_256(
    sc: &mut WotsTileScratch,
    sk: &SecretKey,
    pub_bulk: &HashEngine,
    pub_oc: &HashEngine,
    layer: u8,
    tree: u32,
    leaf: usize,
    digest: &[u8; N],
    wots_out: &mut [u8],
    auth_out: &mut [u8],
) -> [u8; N] {
    assert_eq!(L0_LEAVES, 256);
    assert_eq!(L1_LEAVES, 256);
    assert_eq!(auth_out.len(), 8 * N);
    let mut a = [[0u8; N]; 256];
    let mut b = [[0u8; N]; 128];

    gen_wots_leaves_tile(sc, sk, pub_bulk, pub_oc, layer, tree, 0, 256, Some((leaf, digest, wots_out)), &mut a);

    let mut stride = 256usize;
    let mut in_a = true;
    for h in 0..8usize {
        let np = stride / 2;
        let h_u8 = u8::try_from(h + 1).expect("h + 1 <= 8");
        let sib_idx = (leaf >> h) ^ 1;
        let eng = if np >= 128 { pub_bulk } else { pub_oc };
        if in_a {
            auth_out[h * N..(h + 1) * N].copy_from_slice(&a[sib_idx]);
            let (pairs, rem) = a[..stride].as_flattened().as_chunks::<32>();
            assert!(rem.is_empty());
            eng.compress_many_32_seq(pairs, t_ht_node(layer, tree, h_u8, 0), &mut b[..np]);
        } else {
            auth_out[h * N..(h + 1) * N].copy_from_slice(&b[sib_idx]);
            let (pairs, rem) = b[..stride].as_flattened().as_chunks::<32>();
            assert!(rem.is_empty());
            eng.compress_many_32_seq(pairs, t_ht_node(layer, tree, h_u8, 0), &mut a[..np]);
        }
        in_a = !in_a;
        stride = np;
    }
    assert!(in_a && stride == 1);
    a[0]
}

/// Sign one `WOTS-MT` layer (`16` PRF + `167` exact chain compressions) directly into `sig_out`
/// via 4 exact-step SIMD bucket calls (`steps = 1, 2, 3, 4`).
#[cfg(feature = "std")]
fn wots_sign_host_layer(sk: &SecretKey, pub_oc: &HashEngine, layer: u8, tree: u32, leaf: u16, digest: &[u8; N], sig_out: &mut [u8]) {
    assert_eq!(sig_out.len(), WOTS_LAYER_LEN);
    let v = wots_mt_unrank(digest);
    let mut prf = [[0u8; N]; WOTS_LEN];
    sk.wots_prf_range(layer, tree, leaf, 0, &mut prf);

    let mut in_b = [[[0u8; N]; WOTS_LEN]; 4];
    let mut ctr_b = [[0u64; WOTS_LEN]; 4];
    let mut pos_b = [[0u8; WOTS_LEN]; 4];
    let mut len_b = [0usize; 4];

    for (c, &vc) in v.iter().enumerate() {
        let cut = usize::from(WOTS_STEPS - vc);
        if cut == 0 {
            sig_out[c * N..(c + 1) * N].copy_from_slice(&prf[c]);
        } else {
            let b = cut - 1;
            let idx = len_b[b];
            in_b[b][idx] = prf[c];
            ctr_b[b][idx] = t_wots_chain(layer, tree, leaf, u8::try_from(c).expect("c < 64"), 0);
            pos_b[b][idx] = u8::try_from(c).expect("c < 64");
            len_b[b] = idx + 1;
        }
    }

    let mut out_b = [[0u8; N]; WOTS_LEN];
    for b in 0..4usize {
        let n = len_b[b];
        if n > 0 {
            pub_oc.compress_chains_16(&in_b[b][..n], &ctr_b[b][..n], u32::try_from(b + 1).expect("steps <= 4"), &mut out_b[..n]);
            for i in 0..n {
                let c = usize::from(pos_b[b][i]);
                sig_out[c * N..(c + 1) * N].copy_from_slice(&out_b[i]);
            }
        }
    }
}

/// Host 3-layer hypertree signing writing L0/L1/L2 WOTS-MT signatures and auth paths directly into `out`.
#[cfg(feature = "std")]
pub(crate) fn sign_hypertree_host(sk: &SecretKey, pk: &PublicKey, top_cache: &TopCache, coords: HtCoords, val0: &[u8; N], out: &mut [u8; IMPRINT_LEN]) {
    let pub_bulk = pk.engine(Dispatch::Bulk);
    let pub_oc = pk.engine(Dispatch::OnCore);

    let (val1, val2) = WotsTileScratch::with(|sc| {
        let (l0_wots, rest) = out[WIRE_L0_WOTS_OFF..].split_at_mut(WOTS_LAYER_LEN);
        let (l0_auth, rest) = rest.split_at_mut(H_L0 * N);
        let v1 = build_dyn_layer_256(sc, sk, &pub_bulk, &pub_oc, 0, coords.tree[0], usize::from(coords.leaf[0]), val0, l0_wots, l0_auth);

        let (l1_wots, rest) = rest.split_at_mut(WOTS_LAYER_LEN);
        let (l1_auth, _) = rest.split_at_mut(H_L1 * N);
        let v2 = build_dyn_layer_256(sc, sk, &pub_bulk, &pub_oc, 1, coords.tree[1], usize::from(coords.leaf[1]), &v1, l1_wots, l1_auth);
        (v1, v2)
    });
    let _ = val1;

    wots_sign_host_layer(sk, &pub_oc, 2, 0, coords.leaf[2], &val2, &mut out[WIRE_L2_WOTS_OFF..WIRE_L2_WOTS_OFF + WOTS_LAYER_LEN]);
    let auth_l2 = top_cache.auth_verified(&pub_oc, usize::from(coords.leaf[2]), pk.root());
    out[WIRE_L2_AUTH_OFF..WIRE_L2_AUTH_OFF + H_L2 * N].copy_from_slice(auth_l2.as_flattened());
}

/// Compute a single `WOTS-MT` public leaf at `(layer, tree, leaf)` with minimal stack (`#![no_std]`).
pub(crate) fn wots_pk_single(sk: &SecretKey, pub_eng: &HashEngine, layer: u8, tree: u32, leaf: u16) -> [u8; N] {
    let mut quad4 = [[0u8; N]; 4];
    let mut pk4 = [[0u8; N]; 4];
    let mut mid16 = [[0u8; N]; 16];
    let base0 = t_wots_quad(layer, tree, leaf, 0, 0);

    for (q, slot) in mid16.iter_mut().enumerate() {
        let q_u8 = u8::try_from(q).expect("q < 16");
        let p_u8 = u8::try_from(q * 2).expect("pair < 32");
        let c_base = u8::try_from(q * 4).expect("c < 64");
        sk.wots_prf_range(layer, tree, leaf, p_u8, &mut quad4);
        pub_eng.compress_chains_16_strided(&quad4, t_wots_chain(layer, tree, leaf, c_base, 0), 4, u32::from(WOTS_STEPS), &mut pk4);
        *slot = pub_eng.compress_at_n(pk4.as_flattened(), base0 + u64::from(q_u8));
    }

    let base1 = t_wots_quad(layer, tree, leaf, 1, 0);
    let ctr1 = [base1, base1 + 1, base1 + 2, base1 + 3];
    let (blk1, rem1) = mid16.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    let mut mid4 = [[0u8; N]; 4];
    pub_eng.compress_many(blk1, &ctr1, &mut mid4);
    pub_eng.compress_at_n(mid4.as_flattened(), t_wots_quad(layer, tree, leaf, 2, 0))
}

/// Compute both `(wpk, sig)` in one pass (`WOTS_SignCapture`) with minimal stack (`#![no_std]`),
/// stepping each 4-chain quad in parallel (4-lane Helium MVE aligned on Cortex-M55).
pub(crate) fn wots_sign_capture_single(
    sk: &SecretKey,
    pub_eng: &HashEngine,
    layer: u8,
    tree: u32,
    leaf: u16,
    digest: &[u8; N],
    out_wire: &mut [u8],
) -> [u8; N] {
    assert_eq!(out_wire.len(), WOTS_LAYER_LEN);
    let v = wots_mt_unrank(digest);
    let mut quad_a = [[0u8; N]; 4];
    let mut quad_b = [[0u8; N]; 4];
    let mut mid16 = [[0u8; N]; 16];
    let base0 = t_wots_quad(layer, tree, leaf, 0, 0);

    for (q, slot) in mid16.iter_mut().enumerate() {
        let q_u8 = u8::try_from(q).expect("q < 16");
        let p_u8 = u8::try_from(q * 2).expect("pair < 32");
        let c_base = u8::try_from(q * 4).expect("c < 64");
        sk.wots_prf_range(layer, tree, leaf, p_u8, &mut quad_a);
        let mut in_a = true;
        for step in 0..WOTS_STEPS {
            let cut_match = WOTS_STEPS - step;
            let src = if in_a { &quad_a } else { &quad_b };
            for (k, elem) in src.iter().enumerate() {
                let c = q * 4 + k;
                if v[c] == cut_match {
                    out_wire[c * N..(c + 1) * N].copy_from_slice(elem);
                }
            }
            let ctr = t_wots_chain(layer, tree, leaf, c_base, step);
            if in_a {
                pub_eng.compress_chains_16_strided(&quad_a, ctr, 4, 1, &mut quad_b);
            } else {
                pub_eng.compress_chains_16_strided(&quad_b, ctr, 4, 1, &mut quad_a);
            }
            in_a = !in_a;
        }
        // After 4 steps (even), final endpoints sit in `quad_a`.
        assert!(in_a);
        for (k, elem) in quad_a.iter().enumerate() {
            let c = q * 4 + k;
            if v[c] == 0 {
                out_wire[c * N..(c + 1) * N].copy_from_slice(elem);
            }
        }
        *slot = pub_eng.compress_at_n(quad_a.as_flattened(), base0 + u64::from(q_u8));
    }

    let base1 = t_wots_quad(layer, tree, leaf, 1, 0);
    let ctr1 = [base1, base1 + 1, base1 + 2, base1 + 3];
    let (blk1, rem1) = mid16.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    let mut mid4 = [[0u8; N]; 4];
    pub_eng.compress_many(blk1, &ctr1, &mut mid4);
    pub_eng.compress_at_n(mid4.as_flattened(), t_wots_quad(layer, tree, leaf, 2, 0))
}

#[inline]
pub(crate) fn pack_merkle_pair(dst: &mut [u8; 32], cur: &[u8; N], sib: &[u8; N], bit: usize) {
    let off_cur = (bit & 1) * N;
    let off_sib = N - off_cur;
    dst[off_cur..off_cur + N].copy_from_slice(cur);
    dst[off_sib..off_sib + N].copy_from_slice(sib);
}

/// Core single-pass verification of a `6,656 B` `BLINCS-128` (`SLINCS-128[BLAKE3]`) signature
/// given prepared `pub_eng` (keyed by `P`), `expected_root = PK[32..48]`, and `X = H_MSG_FIN`.
/// Executes exactly `557` compressions (`560` including `K_MSG`, `H_MSG`, `H_MSG_FIN`).
pub(crate) fn verify_core(pub_eng: &HashEngine, expected_root: &[u8; N], x: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
    let sel = parse_selector(x);
    let coords = HtCoords::from_j(sel.j);
    let (sig_chunks, sig_rem) = sig.as_chunks::<N>();
    assert!(sig_rem.is_empty());

    // 1. FORS: fused 16-lane leaves + 11-level Merkle climb + QuadFold16 (197 compressions).
    let mut fors_indices = [0u32; FORS_K];
    let mut fors_leaf_ctrs = [0u64; FORS_K];
    let mut fors_node_bases = [0u64; FORS_K];
    for (i, &fidx) in sel.fors_idx.iter().enumerate() {
        let i_u8 = u8::try_from(i).expect("i < 16");
        fors_indices[i] = u32::from(fidx);
        fors_leaf_ctrs[i] = t_fors_leaf(coords.j, i_u8, fidx);
        fors_node_bases[i] = t_fors_node(coords.j, i_u8, 1, 0);
    }
    let mut cur_fors = [[0u8; N]; FORS_K];
    pub_eng.compress_merkle_paths(
        &sig_chunks[WIRE_FORS_OFF / N..WIRE_FORS_OFF / N + FORS_K * (FORS_RECORD_LEN / N)],
        FORS_RECORD_LEN / N,
        FORS_A,
        &fors_indices,
        Some(&fors_leaf_ctrs),
        &fors_node_bases,
        1u64 << 11,
        &mut cur_fors,
    );
    let mut cur = fold_fors_quad(pub_eng, coords.j, &cur_fors);

    // 2. Three sequential hypertree layers [8, 8, 14] (each: 89 WOTS + 21 QuadFold64 + h_l HT).
    #[cfg(not(target_arch = "arm"))]
    let mut wots_sc = WotsVerifyScratch::new();
    let layer_meta: [(usize, usize, usize); HT_LAYERS] =
        [(WIRE_L0_WOTS_OFF, WIRE_L0_AUTH_OFF, H_L0), (WIRE_L1_WOTS_OFF, WIRE_L1_AUTH_OFF, H_L1), (WIRE_L2_WOTS_OFF, WIRE_L2_AUTH_OFF, H_L2)];
    for (l, &(wots_off, auth_off, height)) in layer_meta.iter().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let tree = coords.tree[l];
        let leaf = coords.leaf[l];
        #[cfg(not(target_arch = "arm"))]
        let node = verify_wots_layer_with(&mut wots_sc, pub_eng, l_u8, tree, leaf, &cur, &sig[wots_off..wots_off + WOTS_LAYER_LEN]);
        #[cfg(target_arch = "arm")]
        let node = verify_wots_layer_low_stack(pub_eng, l_u8, tree, leaf, &cur, &sig[wots_off..wots_off + WOTS_LAYER_LEN]);
        let auth_chunk = auth_off / N;
        cur = pub_eng.compress_merkle_path(&node, &sig_chunks[auth_chunk..auth_chunk + height], u32::from(leaf), t_ht_node(l_u8, tree, 1, 0), 1u64 << 14);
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

/// Critical-path-balanced 4-wave `WOTS-MT` layer verification (`89` chain compressions + `21`
/// `QuadFold64` = `110` compressions exact, zero wasted padding slots):
/// - `aarch64` (NEON `p11 = 11` lanes): `22 -> 22 -> 22 -> 23` (`8` `p11` calls + `1` scalar vs `10` `p11` calls).
/// - `x86_64` / other (AVX-512 `32/16`, AVX2 `9/8`): `32 -> 32 -> 16 -> 9` (`2 x32 + 2 x16`, zero dead pads).
#[cfg(all(test, feature = "std", not(target_arch = "arm")))]
#[inline]
pub(crate) fn verify_wots_layer(pub_eng: &HashEngine, layer: u8, tree: u32, leaf: u16, digest: &[u8; N], wots_wire: &[u8]) -> [u8; N] {
    let mut sc = WotsVerifyScratch::new();
    verify_wots_layer_with(&mut sc, pub_eng, layer, tree, leaf, digest, wots_wire)
}

#[cfg(not(target_arch = "arm"))]
#[inline]
fn verify_wots_layer_with(sc: &mut WotsVerifyScratch, pub_eng: &HashEngine, layer: u8, tree: u32, leaf: u16, digest: &[u8; N], wots_wire: &[u8]) -> [u8; N] {
    let (wots_chunks, rem) = wots_wire.as_chunks::<N>();
    assert!(rem.is_empty() && wots_chunks.len() == WOTS_LEN);
    let w_dst = wots_mt_unrank_active(digest);

    // Fixed bucket layout: v=4 ([0..6]), v=3 ([6..15]), v=2 ([15..27]), v=1 ([27..41]), v=0 (23).
    sc.endpoints.copy_from_slice(wots_chunks);
    let chain_base = t_wots_chain(layer, tree, leaf, 0, 0);

    #[cfg(target_arch = "aarch64")]
    {
        // 22 -> 22 -> 22 -> 23 schedule aligned to 11-lane NEON p11 (cuts 30 -> 24 p11 calls/verify).
        for (s, &c_u8) in w_dst[0..6].iter().enumerate() {
            sc.w_a[s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[s] = chain_base | (u64::from(c_u8) << 2);
        }
        for (s, &c_u8) in w_dst[6..15].iter().enumerate() {
            sc.w_a[6 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[6 + s] = chain_base | (u64::from(c_u8) << 2) | 1;
        }
        for (s, &c_u8) in w_dst[15..22].iter().enumerate() {
            sc.w_a[15 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[15 + s] = chain_base | (u64::from(c_u8) << 2) | 2;
        }
        // Wave 0 (22): v4@0, v3@1, v2[0..7]@2
        pub_eng.compress_many(&sc.w_a[..22], &sc.w_ctr[..22], &mut sc.w_b[..22]);
        for ctr in &mut sc.w_ctr[..22] {
            *ctr += 1;
        }
        // Wave 1 (22): v4@1, v3@2, v2[0..7]@3 (done)
        pub_eng.compress_many(&sc.w_b[..22], &sc.w_ctr[..22], &mut sc.w_a[..22]);
        for (&c_u8, &val) in w_dst[15..22].iter().zip(&sc.w_a[15..22]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for ctr in &mut sc.w_ctr[..15] {
            *ctr += 1;
        }
        // Wave 2 (22): v4@2, v3@3 (done), v2[7..12]@2, v1[0..2]@3 (done)
        for (s, &c_u8) in w_dst[22..27].iter().enumerate() {
            sc.w_a[15 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[15 + s] = chain_base | (u64::from(c_u8) << 2) | 2;
        }
        for (s, &c_u8) in w_dst[27..29].iter().enumerate() {
            sc.w_a[20 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[20 + s] = chain_base | (u64::from(c_u8) << 2) | 3;
        }
        pub_eng.compress_many(&sc.w_a[..22], &sc.w_ctr[..22], &mut sc.w_b[..22]);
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
            sc.w_ctr[11 + s] = chain_base | (u64::from(c_u8) << 2) | 3;
        }
        // Wave 3 (23 = 2 x 11 + 1): v4@3, v2[7..12]@3, v1[2..14]@3 (all done)
        pub_eng.compress_many(&sc.w_b[..23], &sc.w_ctr[..23], &mut sc.w_a[..23]);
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
        // 32 -> 32 -> 16 -> 9 schedule aligned to AVX-512 (32/16) & AVX2 (9/8): zero dead pads.
        for (s, &c_u8) in w_dst[0..6].iter().enumerate() {
            sc.w_a[s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[s] = chain_base | (u64::from(c_u8) << 2);
        }
        for (s, &c_u8) in w_dst[6..15].iter().enumerate() {
            sc.w_a[6 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[6 + s] = chain_base | (u64::from(c_u8) << 2) | 1;
        }
        for (s, &c_u8) in w_dst[15..27].iter().enumerate() {
            sc.w_a[15 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[15 + s] = chain_base | (u64::from(c_u8) << 2) | 2;
        }
        for (s, &c_u8) in w_dst[27..32].iter().enumerate() {
            sc.w_a[27 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[27 + s] = chain_base | (u64::from(c_u8) << 2) | 3;
        }
        // Wave 0 (32): v4@0, v3@1, v2@2, v1[0..5]@3 (done)
        pub_eng.compress_many(&sc.w_a[..32], &sc.w_ctr[..32], &mut sc.w_b[..32]);
        for (&c_u8, &val) in w_dst[27..32].iter().zip(&sc.w_b[27..32]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for ctr in &mut sc.w_ctr[..27] {
            *ctr += 1;
        }
        for (s, &c_u8) in w_dst[32..37].iter().enumerate() {
            sc.w_b[27 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[27 + s] = chain_base | (u64::from(c_u8) << 2) | 3;
        }
        // Wave 1 (32): v4@1, v3@2, v2@3 (done), v1[5..10]@3 (done)
        pub_eng.compress_many(&sc.w_b[..32], &sc.w_ctr[..32], &mut sc.w_a[..32]);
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
        sc.w_ctr[15] = chain_base | (u64::from(w_dst[37]) << 2) | 3;
        // Wave 2 (16): v4@2, v3@3 (done), v1[10]@3 (done)
        pub_eng.compress_many(&sc.w_a[..16], &sc.w_ctr[..16], &mut sc.w_b[..16]);
        for (&c_u8, &val) in w_dst[6..15].iter().zip(&sc.w_b[6..15]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        sc.endpoints[usize::from(w_dst[37])] = sc.w_b[15];
        for ctr in &mut sc.w_ctr[..6] {
            *ctr += 1;
        }
        for (s, &c_u8) in w_dst[38..41].iter().enumerate() {
            sc.w_b[6 + s] = wots_chunks[usize::from(c_u8)];
            sc.w_ctr[6 + s] = chain_base | (u64::from(c_u8) << 2) | 3;
        }
        // Wave 3 (9): v4@3 (done), v1[11..14]@3 (done)
        pub_eng.compress_many(&sc.w_b[..9], &sc.w_ctr[..9], &mut sc.w_a[..9]);
        for (&c_u8, &val) in w_dst[0..6].iter().zip(&sc.w_a[0..6]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
        for (&c_u8, &val) in w_dst[38..41].iter().zip(&sc.w_a[6..9]) {
            sc.endpoints[usize::from(c_u8)] = val;
        }
    }

    // QuadFold64: 16 -> 4 -> 1 (16-lane lvl 0 uses Bulk SME2 on Apple M4/M6, saving ~410 ns/verify).
    let base0 = t_wots_quad(layer, tree, leaf, 0, 0);
    for (q, slot) in sc.w_ctr.iter_mut().take(16).enumerate() {
        *slot = base0 + u64::try_from(q).expect("q < 16");
    }
    let (blk0, rem0) = sc.endpoints.as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    pub_eng.compress_many(blk0, &sc.w_ctr[..16], &mut sc.mid16);

    let base1 = t_wots_quad(layer, tree, leaf, 1, 0);
    let ctr4 = [base1, base1 + 1, base1 + 2, base1 + 3];
    let (blk4, rem1) = sc.mid16.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    pub_eng.compress_many(blk4, &ctr4, &mut sc.mid4);
    pub_eng.compress_at_n(sc.mid4.as_flattened(), t_wots_quad(layer, tree, leaf, 2, 0))
}

/// Low-stack `WOTS-MT` layer verification for 32-bit ARM targets (Cortex-M33/M55): processes
/// 16 chains (`256 B` = 4 `QuadFold64` quads) in 4-lane MVE-aligned mini-waves.
#[cfg(any(target_arch = "arm", all(test, feature = "std")))]
#[inline(never)]
pub(crate) fn verify_wots_layer_low_stack(pub_eng: &HashEngine, layer: u8, tree: u32, leaf: u16, digest: &[u8; N], wots_wire: &[u8]) -> [u8; N] {
    let v = wots_mt_unrank(digest);
    let mut mid4 = [[0u8; N]; 4];
    let mut grp = [[0u8; N]; 16];
    let mut step_in = [[0u8; N]; 16];
    let mut step_ctr = [0u64; 16];
    let mut step_idx = [0u8; 16];
    let mut step_out = [[0u8; N]; 16];

    for (g, mid_slot) in mid4.iter_mut().enumerate() {
        let c_base = g * 16;
        for (k, slot) in grp.iter_mut().enumerate() {
            let off = (c_base + k) * N;
            slot.copy_from_slice(&wots_wire[off..off + N]);
        }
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
                pub_eng.compress_many(&step_in[..cnt], &step_ctr[..cnt], &mut step_out[..cnt]);
                for i in 0..cnt {
                    grp[usize::from(step_idx[i])] = step_out[i];
                }
            }
        }
        let (blk0, rem0) = grp.as_flattened().as_chunks::<64>();
        assert!(rem0.is_empty());
        let base0 = t_wots_quad(layer, tree, leaf, 0, u8::try_from(g * 4).expect("q < 16"));
        let ctr0 = [base0, base0 + 1, base0 + 2, base0 + 3];
        let mut q4 = [[0u8; N]; 4];
        pub_eng.compress_many(blk0, &ctr0, &mut q4);
        *mid_slot = pub_eng.compress_at_n(q4.as_flattened(), t_wots_quad(layer, tree, leaf, 1, u8::try_from(g).expect("g < 4")));
    }
    pub_eng.compress_at_n(mid4.as_flattened(), t_wots_quad(layer, tree, leaf, 2, 0))
}

#[cfg(all(feature = "std", not(target_arch = "arm")))]
const BATCH_VERIFY_TILE: usize = 32;

#[cfg(all(feature = "std", not(target_arch = "arm")))]
struct BatchVerifyScratch {
    salts: [[u8; SALT_LEN]; BATCH_VERIFY_TILE],
    k_msgs: [[u8; 32]; BATCH_VERIFY_TILE],
    d_msgs: [[u8; 32]; BATCH_VERIFY_TILE],
    x_arr: [[u8; 32]; BATCH_VERIFY_TILE],
    coords: [HtCoords; BATCH_VERIFY_TILE],
    fors_idx: [[u16; FORS_K]; BATCH_VERIFY_TILE],
    fors_in: [[u8; N]; BATCH_VERIFY_TILE * FORS_K],
    fors_ctr: [u64; BATCH_VERIFY_TILE * FORS_K],
    cur_f: [[u8; N]; BATCH_VERIFY_TILE * FORS_K],
    m_in: [[u8; 32]; BATCH_VERIFY_TILE * FORS_K],
    m_ctr: [u64; BATCH_VERIFY_TILE * FORS_K],
    fq_mid: [[u8; N]; BATCH_VERIFY_TILE * 4],
    fq_ctr: [u64; BATCH_VERIFY_TILE * 4],
    cur: [[u8; N]; BATCH_VERIFY_TILE],
    endpoints: [[u8; N]; BATCH_VERIFY_TILE * WOTS_LEN],
    w_a: [[u8; N]; BATCH_VERIFY_TILE * 41],
    w_b: [[u8; N]; BATCH_VERIFY_TILE * 41],
    w_ctr: [u64; BATCH_VERIFY_TILE * 41],
    w_dsts: [[u8; 41]; BATCH_VERIFY_TILE],
    q_mid0: [[u8; N]; BATCH_VERIFY_TILE * 16],
    q_mid1: [[u8; N]; BATCH_VERIFY_TILE * 4],
    q_ctr: [u64; BATCH_VERIFY_TILE * 16],
    h_in: [[u8; 32]; BATCH_VERIFY_TILE],
    h_ctr: [u64; BATCH_VERIFY_TILE],
}

#[cfg(all(feature = "std", not(target_arch = "arm")))]
impl BatchVerifyScratch {
    fn new_boxed() -> Box<Self> {
        Box::new(Self {
            salts: [[0u8; SALT_LEN]; BATCH_VERIFY_TILE],
            k_msgs: [[0u8; 32]; BATCH_VERIFY_TILE],
            d_msgs: [[0u8; 32]; BATCH_VERIFY_TILE],
            x_arr: [[0u8; 32]; BATCH_VERIFY_TILE],
            coords: [HtCoords::from_j(0); BATCH_VERIFY_TILE],
            fors_idx: [[0u16; FORS_K]; BATCH_VERIFY_TILE],
            fors_in: [[0u8; N]; BATCH_VERIFY_TILE * FORS_K],
            fors_ctr: [0u64; BATCH_VERIFY_TILE * FORS_K],
            cur_f: [[0u8; N]; BATCH_VERIFY_TILE * FORS_K],
            m_in: [[0u8; 32]; BATCH_VERIFY_TILE * FORS_K],
            m_ctr: [0u64; BATCH_VERIFY_TILE * FORS_K],
            fq_mid: [[0u8; N]; BATCH_VERIFY_TILE * 4],
            fq_ctr: [0u64; BATCH_VERIFY_TILE * 4],
            cur: [[0u8; N]; BATCH_VERIFY_TILE],
            endpoints: [[0u8; N]; BATCH_VERIFY_TILE * WOTS_LEN],
            w_a: [[0u8; N]; BATCH_VERIFY_TILE * 41],
            w_b: [[0u8; N]; BATCH_VERIFY_TILE * 41],
            w_ctr: [0u64; BATCH_VERIFY_TILE * 41],
            w_dsts: [[0u8; 41]; BATCH_VERIFY_TILE],
            q_mid0: [[0u8; N]; BATCH_VERIFY_TILE * 16],
            q_mid1: [[0u8; N]; BATCH_VERIFY_TILE * 4],
            q_ctr: [0u64; BATCH_VERIFY_TILE * 16],
            h_in: [[0u8; 32]; BATCH_VERIFY_TILE],
            h_ctr: [0u64; BATCH_VERIFY_TILE],
        })
    }
}

#[cfg(all(feature = "std", not(target_arch = "arm")))]
thread_local! {
    static BATCH_VERIFY_SCRATCH: RefCell<Option<Box<BatchVerifyScratch>>> = const { RefCell::new(None) };
}

/// SIMD-tiled same-key batch verification (`B <= 32` per tile, zero per-call heap allocations
/// after warm-up). Every signature is checked independently with constant-time root comparison.
#[cfg(all(feature = "std", not(target_arch = "arm")))]
pub(crate) fn verify_batch_core(p: [u8; 32], expected_root: &[u8; N], items: &[(&[u8], &[u8; IMPRINT_LEN])], out: &mut [Result<(), InvalidImprint>]) {
    assert_eq!(items.len(), out.len());
    let pub_bulk = HashEngine::new(p, Dispatch::Bulk);
    BATCH_VERIFY_SCRATCH.with(|cell| {
        let mut slot = cell.borrow_mut();
        let sc = slot.get_or_insert_with(BatchVerifyScratch::new_boxed);
        for (item_chunk, out_chunk) in items.chunks(BATCH_VERIFY_TILE).zip(out.chunks_mut(BATCH_VERIFY_TILE)) {
            verify_batch_tile(sc, &pub_bulk, expected_root, item_chunk, out_chunk);
        }
    });
}

#[cfg(all(feature = "std", not(target_arch = "arm")))]
#[inline(never)]
fn verify_batch_tile(
    sc: &mut BatchVerifyScratch,
    pub_bulk: &HashEngine,
    expected_root: &[u8; N],
    items: &[(&[u8], &[u8; IMPRINT_LEN])],
    out: &mut [Result<(), InvalidImprint>],
) {
    let b = items.len();
    assert!((1..=BATCH_VERIFY_TILE).contains(&b) && out.len() == b);

    // 1. Batched K_MSG -> per-message H_MSG -> batched H_MSG_FIN.
    for (s, &(_, sig)) in items.iter().enumerate() {
        sc.salts[s].copy_from_slice(&sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        sc.h_ctr[s] = t_k_msg();
    }
    pub_bulk.compress_many_32(&sc.salts[..b], &sc.h_ctr[..b], &mut sc.k_msgs[..b]);
    for (s, &(msg, _)) in items.iter().enumerate() {
        sc.d_msgs[s] = hash_message_slice(&sc.k_msgs[s], msg);
        sc.h_ctr[s] = t_h_msg_fin();
    }
    pub_bulk.compress_many_32(&sc.d_msgs[..b], &sc.h_ctr[..b], &mut sc.x_arr[..b]);

    for s in 0..b {
        let sel = parse_selector(&sc.x_arr[s]);
        sc.coords[s] = HtCoords::from_j(sel.j);
        sc.fors_idx[s] = sel.fors_idx;
    }

    // 2. FORS across all b * 16 trees in parallel + batched QuadFold16 (4*b -> b).
    let n_fors = b * FORS_K;
    for (s, &(_, sig)) in items.iter().enumerate() {
        let (sig_chunks, sig_rem) = sig.as_chunks::<N>();
        assert!(sig_rem.is_empty());
        let j = sc.coords[s].j;
        for (i, &fidx) in sc.fors_idx[s].iter().enumerate() {
            let k = s * FORS_K + i;
            sc.fors_in[k] = sig_chunks[(WIRE_FORS_OFF + i * FORS_RECORD_LEN) / N];
            sc.fors_ctr[k] = t_fors_leaf(j, u8::try_from(i).expect("i < 16"), fidx);
        }
    }
    pub_bulk.compress_many(&sc.fors_in[..n_fors], &sc.fors_ctr[..n_fors], &mut sc.cur_f[..n_fors]);

    for h in 0..FORS_A {
        let h_u8 = u8::try_from(h + 1).expect("h + 1 <= 11");
        for (s, &(_, sig)) in items.iter().enumerate() {
            let (sig_chunks, sig_rem) = sig.as_chunks::<N>();
            assert!(sig_rem.is_empty());
            let j = sc.coords[s].j;
            for (i, &fidx) in sc.fors_idx[s].iter().enumerate() {
                let k = s * FORS_K + i;
                let idx = usize::from(fidx) >> h;
                let sib_chunk = (WIRE_FORS_OFF + i * FORS_RECORD_LEN) / N + 1 + h;
                pack_merkle_pair(&mut sc.m_in[k], &sc.cur_f[k], &sig_chunks[sib_chunk], idx & 1);
                sc.m_ctr[k] = t_fors_node(j, u8::try_from(i).expect("i < 16"), h_u8, u16::try_from(idx >> 1).expect("u < 1024"));
            }
        }
        pub_bulk.compress_many(&sc.m_in[..n_fors], &sc.m_ctr[..n_fors], &mut sc.cur_f[..n_fors]);
    }

    for s in 0..b {
        let base = t_fors_quad(sc.coords[s].j, 0, 0);
        for q in 0..4usize {
            sc.fq_ctr[4 * s + q] = base + u64::try_from(q).expect("q < 4");
        }
    }
    let (fq_blk0, rem0) = sc.cur_f[..n_fors].as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    pub_bulk.compress_many(fq_blk0, &sc.fq_ctr[..4 * b], &mut sc.fq_mid[..4 * b]);
    for s in 0..b {
        sc.fq_ctr[s] = t_fors_quad(sc.coords[s].j, 1, 0);
    }
    let (fq_blk1, rem1) = sc.fq_mid[..4 * b].as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    pub_bulk.compress_many(fq_blk1, &sc.fq_ctr[..b], &mut sc.cur[..b]);

    // 3. Three hypertree layers [8, 8, 14]: zero-memmove bucket-contiguous WOTS waves +
    //    batched QuadFold64 (16*b -> 4*b -> b) + b-lane parallel HT auth-path waves.
    let layer_meta: [(usize, usize, usize); HT_LAYERS] =
        [(WIRE_L0_WOTS_OFF, WIRE_L0_AUTH_OFF, H_L0), (WIRE_L1_WOTS_OFF, WIRE_L1_AUTH_OFF, H_L1), (WIRE_L2_WOTS_OFF, WIRE_L2_AUTH_OFF, H_L2)];
    for (l, &(wots_off, auth_off, height)) in layer_meta.iter().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        for (s, &(_, sig)) in items.iter().enumerate() {
            let dst = wots_mt_unrank_active(&sc.cur[s]);
            sc.w_dsts[s] = dst;
            let (wc, rem) = sig[wots_off..wots_off + WOTS_LAYER_LEN].as_chunks::<N>();
            assert!(rem.is_empty() && wc.len() == WOTS_LEN);
            sc.endpoints[s * WOTS_LEN..(s + 1) * WOTS_LEN].copy_from_slice(wc);
            let cbase = t_wots_chain(l_u8, sc.coords[s].tree[l], sc.coords[s].leaf[l], 0, 0);
            for (k, &c_u8) in dst[0..6].iter().enumerate() {
                sc.w_a[s * 6 + k] = wc[usize::from(c_u8)];
                sc.w_ctr[s * 6 + k] = cbase | (u64::from(c_u8) << 2);
            }
            for (k, &c_u8) in dst[6..15].iter().enumerate() {
                sc.w_b[6 * b + s * 9 + k] = wc[usize::from(c_u8)];
                sc.w_ctr[6 * b + s * 9 + k] = cbase | (u64::from(c_u8) << 2) | 1;
            }
            for (k, &c_u8) in dst[15..27].iter().enumerate() {
                sc.w_a[15 * b + s * 12 + k] = wc[usize::from(c_u8)];
                sc.w_ctr[15 * b + s * 12 + k] = cbase | (u64::from(c_u8) << 2) | 2;
            }
            for (k, &c_u8) in dst[27..41].iter().enumerate() {
                sc.w_b[27 * b + s * 14 + k] = wc[usize::from(c_u8)];
                sc.w_ctr[27 * b + s * 14 + k] = cbase | (u64::from(c_u8) << 2) | 3;
            }
        }
        pub_bulk.compress_many(&sc.w_a[..6 * b], &sc.w_ctr[..6 * b], &mut sc.w_b[..6 * b]);
        for ctr in &mut sc.w_ctr[..6 * b] {
            *ctr += 1;
        }
        pub_bulk.compress_many(&sc.w_b[..15 * b], &sc.w_ctr[..15 * b], &mut sc.w_a[..15 * b]);
        for ctr in &mut sc.w_ctr[..15 * b] {
            *ctr += 1;
        }
        pub_bulk.compress_many(&sc.w_a[..27 * b], &sc.w_ctr[..27 * b], &mut sc.w_b[..27 * b]);
        for ctr in &mut sc.w_ctr[..27 * b] {
            *ctr += 1;
        }
        pub_bulk.compress_many(&sc.w_b[..41 * b], &sc.w_ctr[..41 * b], &mut sc.w_a[..41 * b]);
        for s in 0..b {
            let ep = &mut sc.endpoints[s * WOTS_LEN..(s + 1) * WOTS_LEN];
            for (k, &c_u8) in sc.w_dsts[s][0..6].iter().enumerate() {
                ep[usize::from(c_u8)] = sc.w_a[s * 6 + k];
            }
            for (k, &c_u8) in sc.w_dsts[s][6..15].iter().enumerate() {
                ep[usize::from(c_u8)] = sc.w_a[6 * b + s * 9 + k];
            }
            for (k, &c_u8) in sc.w_dsts[s][15..27].iter().enumerate() {
                ep[usize::from(c_u8)] = sc.w_a[15 * b + s * 12 + k];
            }
            for (k, &c_u8) in sc.w_dsts[s][27..41].iter().enumerate() {
                ep[usize::from(c_u8)] = sc.w_a[27 * b + s * 14 + k];
            }
        }

        // QuadFold64: 16*b -> 4*b -> b.
        for s in 0..b {
            let qb = t_wots_quad(l_u8, sc.coords[s].tree[l], sc.coords[s].leaf[l], 0, 0);
            for q in 0..16usize {
                sc.q_ctr[s * 16 + q] = qb + u64::try_from(q).expect("q < 16");
            }
        }
        let (qb0, qrem0) = sc.endpoints[..b * WOTS_LEN].as_flattened().as_chunks::<64>();
        assert!(qrem0.is_empty());
        pub_bulk.compress_many(qb0, &sc.q_ctr[..16 * b], &mut sc.q_mid0[..16 * b]);
        for s in 0..b {
            let qb = t_wots_quad(l_u8, sc.coords[s].tree[l], sc.coords[s].leaf[l], 1, 0);
            for q in 0..4usize {
                sc.q_ctr[s * 4 + q] = qb + u64::try_from(q).expect("q < 4");
            }
        }
        let (qb1, qrem1) = sc.q_mid0[..16 * b].as_flattened().as_chunks::<64>();
        assert!(qrem1.is_empty());
        pub_bulk.compress_many(qb1, &sc.q_ctr[..4 * b], &mut sc.q_mid1[..4 * b]);
        for s in 0..b {
            sc.q_ctr[s] = t_wots_quad(l_u8, sc.coords[s].tree[l], sc.coords[s].leaf[l], 2, 0);
        }
        let (qb2, qrem2) = sc.q_mid1[..4 * b].as_flattened().as_chunks::<64>();
        assert!(qrem2.is_empty());
        pub_bulk.compress_many(qb2, &sc.q_ctr[..b], &mut sc.cur[..b]);

        // Hypertree auth path: `height` waves of `b` lanes in parallel.
        let auth_chunk = auth_off / N;
        for h in 0..height {
            let h_u8 = u8::try_from(h + 1).expect("h + 1 <= 14");
            for (s, &(_, sig)) in items.iter().enumerate() {
                let (sig_chunks, sig_rem) = sig.as_chunks::<N>();
                assert!(sig_rem.is_empty());
                let idx = usize::from(sc.coords[s].leaf[l]) >> h;
                pack_merkle_pair(&mut sc.h_in[s], &sc.cur[s], &sig_chunks[auth_chunk + h], idx & 1);
                sc.h_ctr[s] = t_ht_node(l_u8, sc.coords[s].tree[l], h_u8, u16::try_from(idx >> 1).expect("u < 8192"));
            }
            pub_bulk.compress_many(&sc.h_in[..b], &sc.h_ctr[..b], &mut sc.cur[..b]);
        }
    }

    for (s, dst) in out.iter_mut().enumerate() {
        *dst = if ct_eq_16(&sc.cur[s], expected_root) { Ok(()) } else { Err(InvalidImprint) };
    }
}
