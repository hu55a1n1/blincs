//! Pure `FORS` (`k = 16` trees of height `a = 11`, `2,048` leaves/tree, `32,768` leaves total)
//! and hardcoded 4-ary `QuadFold16` (`0x7 FORS_QUAD`: `16 -> 4 -> 1`) for BLINCS
//! (`SLINCS-128[BLAKE3]`).
//!
//! Host signing processes 4 trees per fused PRF+LEAF chunk (`8,192` leaves = `128 KiB` raw +
//! `128 KiB` cur, L2-hot), reduces each tree down to height `h = 4` (`128` nodes/tree), and fuses
//! all `16` trees across the top seven levels (`1,024 -> ... -> 16`) before `QuadFold16`.
//!
//! Embedded `#![no_std]` signing (`fors_sign_compact`) streams 4 leaves (`2 x 32 B` folded Dual
//! PRF blocks; upper XOF bytes are never read, native 4-lane Cortex-M55 MVE alignment) through an
//! `11`-slot (`176 B` pending slots + `16 B` root) Merkle accumulator.

use crate::VerifyingKey;
use crate::compact::MerkleStack;
use crate::engine::{Dispatch, HashEngine};
#[cfg(feature = "std")]
use crate::params::FORS_T;
use crate::params::{FORS_A, FORS_K, FORS_QUADS_PER_TREE, FORS_RECORD_LEN, N, SIGNATURE_LEN, SecretKey, WIRE_FORS_OFF, t_fors_leaf, t_fors_node};
#[cfg(feature = "std")]
use std::cell::RefCell;

/// Hardcoded 4-ary `QuadFold16`: fold the 16 FORS tree roots (`16 -> 4 -> 1`) into `val_0`
/// (5 single-block `64 B` compressions under `0x7 FORS_QUAD`).
#[inline]
pub(crate) fn fold_fors_quad(pub_eng: &HashEngine, j: u32, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    blincs_verify::__internal::fold_fors_quad(pub_eng.hasher(), j, roots)
}

#[cfg(feature = "std")]
const FORS_CHUNK_TREES: usize = 4;

#[cfg(feature = "std")]
struct ForsTreeScratch {
    raw: Box<[[u8; N]]>,
    cur: Box<[[u8; N]]>,
    next: Box<[[u8; N]]>,
    tree_cur: Box<[[u8; N]]>,
    top_a: Box<[[u8; N]]>,
    top_b: Box<[[u8; N]]>,
    top_ctrs: Box<[u64]>,
}

#[cfg(feature = "std")]
thread_local! {
    static FORS_SCRATCH: RefCell<Option<ForsTreeScratch>> = const { RefCell::new(None) };
}

#[cfg(feature = "std")]
impl ForsTreeScratch {
    fn new() -> Self {
        Self {
            raw: vec![[0u8; N]; FORS_CHUNK_TREES * FORS_T].into_boxed_slice(),
            cur: vec![[0u8; N]; FORS_CHUNK_TREES * FORS_T].into_boxed_slice(),
            next: vec![[0u8; N]; FORS_T / 2].into_boxed_slice(),
            tree_cur: vec![[0u8; N]; FORS_T / 4].into_boxed_slice(),
            top_a: vec![[0u8; N]; FORS_K * 128].into_boxed_slice(),
            top_b: vec![[0u8; N]; FORS_K * 64].into_boxed_slice(),
            top_ctrs: vec![0u64; FORS_K * 64].into_boxed_slice(),
        }
    }

    #[inline]
    fn with<R>(f: impl FnOnce(&mut Self) -> R) -> R {
        FORS_SCRATCH.with(|cell| {
            let mut slot = cell.borrow_mut();
            let s = slot.get_or_insert_with(Self::new);
            f(s)
        })
    }
}

/// Host FORS signing over all `32,768` leaves, writing the 16 contiguous `192 B` FORS wire
/// records directly into `out[32..3104)` and returning `val_0 = QuadFold16(roots)`.
#[cfg(feature = "std")]
pub(crate) fn fors_sign_host(sk: &SecretKey, vk: &VerifyingKey, j: u32, fors_idx: &[u16; FORS_K], out: &mut [u8; SIGNATURE_LEN]) -> [u8; N] {
    let pub_bulk = vk.engine(Dispatch::Bulk);
    let pub_oc = vk.engine(Dispatch::OnCore);
    let mut roots = [[0u8; N]; FORS_K];

    ForsTreeScratch::with(|sc| {
        // Phase 1: Process 4 trees per fused PRF+LEAF chunk (`8,192` contiguous leaves = `128 KiB`
        // raw + `128 KiB` cur, cutting SME2 transitions 4x and eliminating 14-lane per-tree tails
        // on Apple M4/M6 while staying L2-hot on x86-64), then reduce each tree down to h = 4.
        for chunk in 0..(FORS_K / FORS_CHUNK_TREES) {
            let base_tree = chunk * FORS_CHUNK_TREES;
            let base_tree_u8 = u8::try_from(base_tree).expect("tree < 16");
            sk.fors_prf_range(j, base_tree_u8, 0, &mut sc.raw);
            pub_bulk.compress_chains_16_strided(&sc.raw, t_fors_leaf(j, base_tree_u8, 0), 1, 1, &mut sc.cur);

            for rel in 0..FORS_CHUNK_TREES {
                let i = base_tree + rel;
                let i_u8 = u8::try_from(i).expect("i < 16");
                let target = usize::from(fors_idx[i]);
                let rec_base = WIRE_FORS_OFF + i * FORS_RECORD_LEN;
                let leaf_off = rel * FORS_T;

                out[rec_base..rec_base + N].copy_from_slice(&sc.raw[leaf_off + target]);

                // h = 0: 2,048 leaves in `sc.cur[leaf_off..]` -> 1,024 parents in `sc.next[..1024]`.
                let sib0 = target ^ 1;
                out[rec_base + N..rec_base + 2 * N].copy_from_slice(&sc.cur[leaf_off + sib0]);
                let (pairs0, rem0) = sc.cur[leaf_off..leaf_off + FORS_T].as_flattened().as_chunks::<32>();
                assert!(rem0.is_empty());
                pub_bulk.compress_many_32_seq(pairs0, t_fors_node(j, i_u8, 1, 0), &mut sc.next);

                // h = 1..4: pointer-swap ping-pong `sc.next` <-> `sc.tree_cur` (1024 -> 512 -> 256 -> 128).
                let mut stride = FORS_T / 2;
                let (mut src, mut dst) = (&mut *sc.next, &mut *sc.tree_cur);
                for h in 1..4usize {
                    let np = stride / 2;
                    let h_u8 = u8::try_from(h + 1).expect("h + 1 <= 4");
                    let auth_off = rec_base + (1 + h) * N;
                    let sib_idx = (target >> h) ^ 1;
                    out[auth_off..auth_off + N].copy_from_slice(&src[sib_idx]);
                    let (pairs, rem) = src[..stride].as_flattened().as_chunks::<32>();
                    assert!(rem.is_empty());
                    pub_bulk.compress_many_32_seq(pairs, t_fors_node(j, i_u8, h_u8, 0), &mut dst[..np]);
                    core::mem::swap(&mut src, &mut dst);
                    stride = np;
                }
                assert_eq!(stride, 128);
                sc.top_a[i * 128..(i + 1) * 128].copy_from_slice(&src[..128]);
            }
        }

        // Phase 2: Unified cross-tree SIMD waves across all 16 trees for h = 4..11
        // (1024 -> 512 -> 256 -> 128 -> 64 -> 32 -> 16). Waves < 128 stay OnCore to avoid
        // paying SME2 entry/exit on tiny batches on Apple M4/M6.
        let mut per_tree = 128usize;
        let (mut src, mut dst) = (&mut *sc.top_a, &mut *sc.top_b);
        for h in 4..FORS_A {
            let np = per_tree / 2;
            let tot = FORS_K * np;
            let h_u8 = u8::try_from(h + 1).expect("h + 1 <= 11");
            for i in 0..FORS_K {
                let i_u8 = u8::try_from(i).expect("i < 16");
                let base_ctr = t_fors_node(j, i_u8, h_u8, 0);
                for u in 0..np {
                    sc.top_ctrs[i * np + u] = base_ctr + u64::try_from(u).expect("u < 64");
                }
            }
            for (i, &target_u16) in fors_idx.iter().enumerate() {
                let sib_idx = (usize::from(target_u16) >> h) ^ 1;
                let auth_off = WIRE_FORS_OFF + i * FORS_RECORD_LEN + (1 + h) * N;
                out[auth_off..auth_off + N].copy_from_slice(&src[i * per_tree + sib_idx]);
            }
            let eng = if tot >= 128 { &pub_bulk } else { &pub_oc };
            let (pairs, rem) = src[..FORS_K * per_tree].as_flattened().as_chunks::<32>();
            assert!(rem.is_empty());
            eng.compress_many(pairs, &sc.top_ctrs[..tot], &mut dst[..tot]);
            core::mem::swap(&mut src, &mut dst);
            per_tree = np;
        }
        assert_eq!(per_tree, 1);
        roots.copy_from_slice(&src[..FORS_K]);
    });

    fold_fors_quad(&pub_oc, j, &roots)
}

/// Zero-allocation `#![no_std]` FORS signing for [`crate::CompactSigningKey`]: streams each of the 16
/// `2,048`-leaf trees in 4-leaf mini-batches (`2 x 32 B` folded Dual PRF blocks; upper XOF bytes
/// are never read) through an `11`-slot (`176 B`) Merkle stack, writing the 16 contiguous `192 B`
/// records directly into `out`.
pub(crate) fn fors_sign_compact(sk: &SecretKey, vk: &VerifyingKey, j: u32, fors_idx: &[u16; FORS_K], out: &mut [u8; SIGNATURE_LEN]) -> [u8; N] {
    let pub_eng = vk.engine(Dispatch::OnCore);
    let mut roots = [[0u8; N]; FORS_K];

    for (i, &target_u16) in fors_idx.iter().enumerate() {
        let i_u8 = u8::try_from(i).expect("i < 16");
        let target = usize::from(target_u16);
        let rec_base = WIRE_FORS_OFF + i * FORS_RECORD_LEN;
        let mut stack = MerkleStack::<FORS_A>::new();
        let mut raw4 = [[0u8; N]; 4];
        let mut leaf4 = [[0u8; N]; 4];

        for quad in 0..FORS_QUADS_PER_TREE {
            let local_base = quad * 4;
            sk.fors_prf_range(j, i_u8, u16::try_from(quad * 2).expect("pair < 1024"), &mut raw4);
            for (k, raw_leaf) in raw4.iter().enumerate() {
                if local_base + k == target {
                    out[rec_base..rec_base + N].copy_from_slice(raw_leaf);
                }
            }
            let leaf_u16 = u16::try_from(local_base).expect("leaf < 2048");
            pub_eng.compress_chains_16_strided(&raw4, t_fors_leaf(j, i_u8, leaf_u16), 1, 1, &mut leaf4);

            for (k, &leaf_node) in leaf4.iter().enumerate() {
                stack.push(
                    &pub_eng,
                    local_base + k,
                    leaf_node,
                    |parent_h, parent_u| t_fors_node(j, i_u8, u8::try_from(parent_h).expect("h <= 11"), u16::try_from(parent_u).expect("u < 1024")),
                    |h, idx, cur| {
                        if h < FORS_A && idx == ((target >> h) ^ 1) {
                            let off = rec_base + (1 + h) * N;
                            out[off..off + N].copy_from_slice(cur);
                        }
                    },
                );
            }
        }
        roots[i] = stack.root();
    }

    fold_fors_quad(&pub_eng, j, &roots)
}
