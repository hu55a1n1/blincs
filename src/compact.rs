//! Zero-allocation `#![no_std]` signer (`CompactSignet`) for Cortex-M33/M55 and other
//! RAM-constrained environments (`4 KiB` Flash top-tree cache `h = 7..=14`, `16,384` top-layer leaves).
//!
//! Produces **bit-for-bit identical** keys and `6,656 B` signatures to host `Signet` for the
//! same `(keypair_seed, opt_rand, message)`.

use crate::coding::parse_selector;
use crate::engine::{Dispatch, HashEngine};
use crate::few_time::fors_sign_compact;
use crate::one_time::{wots_pk_single, wots_sign_capture_single};
use crate::params::{
    COMPACT_CACHE_MIN_H, COMPACT_CACHE_SLOTS, COMPACT_CACHE_SUB_LEAVES, H_L0, H_L1, H_L2, HtCoords, IMPRINT_LEN, L2_LEAVES, N, SALT_LEN, SEED_LEN, SecretKey,
    WIRE_L0_AUTH_OFF, WIRE_L0_WOTS_OFF, WIRE_L1_AUTH_OFF, WIRE_L1_WOTS_OFF, WIRE_L2_AUTH_OFF, WIRE_L2_WOTS_OFF, WIRE_SALT_OFF, WOTS_LAYER_LEN, ct_eq_16,
    ct_eq_32, ensure_init, t_ht_node, top_heap_slot,
};
use crate::{ImprintError, SignetId, Sink, finalize_signed_imprint};

/// Streaming height-`H` binary Merkle accumulator (`16 * H` bytes of stack, zero heap).
/// Shared across `CompactSignet` keygen, compact hypertree subtrees, and compact FORS trees.
pub(crate) struct MerkleStack<const H: usize> {
    slots: [[u8; N]; H],
    root: [u8; N],
}

impl<const H: usize> MerkleStack<H> {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self { slots: [[0u8; N]; H], root: [0u8; N] }
    }

    #[inline(always)]
    pub(crate) fn push(
        &mut self,
        pub_eng: &HashEngine,
        local_idx: usize,
        mut node: [u8; N],
        parent_ctr: impl Fn(usize, usize) -> u64,
        mut on_node: impl FnMut(usize, usize, &[u8; N]),
    ) {
        let mut idx = local_idx;
        for (h, slot) in self.slots.iter_mut().enumerate() {
            on_node(h, idx, &node);
            if (idx & 1) == 0 {
                *slot = node;
                return;
            }
            let mut pair = [0u8; 32];
            pair[..N].copy_from_slice(slot);
            pair[N..].copy_from_slice(&node);
            let parent_local = idx >> 1;
            let parent_h = h + 1;
            node = pub_eng.compress_at_n(&pair, parent_ctr(parent_h, parent_local));
            idx = parent_local;
            if parent_h == H {
                on_node(parent_h, idx, &node);
                self.root = node;
            }
        }
    }

    #[inline]
    pub(crate) const fn root(&self) -> [u8; N] {
        self.root
    }
}

/// Number of 16-byte slots in [`CompactSignet`]'s indexed top-layer (`h = 7..=14`) Merkle cache
/// (`256` slots = `4,096` bytes; slot `1` is `root`, slot `0` is unused).
pub const TOP_CACHE_SLOTS: usize = COMPACT_CACHE_SLOTS;

/// Zero-allocation `#![no_std]` BLINCS (`SLINCS-128[BLAKE3]`) signing key.
///
/// Key generation streams all `16,384` top-layer leaves through a 14-node (`224 B`) Merkle stack,
/// optionally writing the `255` upper internal nodes (`h = 7..=14`, `4 KiB`) to external Flash
/// via [`CompactSignet::from_seed_with_cache_writer`]. Signing recomputes only the `128`-leaf L2
/// subtree below `h = 7`, enforces Cache Rules C1 (root), C2 (`h = 7` subtree root), and C3
/// (extracted L2 path hashes to `PK[32..48]`), and runs pre-release `verify_core`.
#[derive(Clone)]
pub struct CompactSignet {
    seed: [u8; SEED_LEN],
    sk: SecretKey,
    id: SignetId,
}

/// Error returned by [`CompactSignet::try_from_seed_and_id`] when `id[0..32]` does not match
/// `seed[32..64]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedIdMismatch;

impl core::fmt::Display for SeedIdMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CompactSignet verifying key pk_seed does not match keypair seed")
    }
}

impl core::error::Error for SeedIdMismatch {}

impl CompactSignet {
    /// Derive a `CompactSignet` from an indivisible 64-byte keypair seed (`sk_seed || P`) without
    /// storing a Flash cache.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self::from_seed_with_cache_writer(seed, |_, _| {})
    }

    /// Derive a `CompactSignet` from an indivisible 64-byte keypair seed (`sk_seed || P`), emitting
    /// every layer-2 cache node at heights `h = 7..=14` (`slot in 1..256`) to `emit_cache_node`.
    pub fn from_seed_with_cache_writer(seed: &[u8; SEED_LEN], mut emit_cache_node: impl FnMut(usize, &[u8; N])) -> Self {
        ensure_init();
        let (sk, p) = SecretKey::from_keypair_seed(seed);
        let pub_eng = HashEngine::new(p, Dispatch::OnCore);

        let mut tree = MerkleStack::<H_L2>::new();
        for leaf in 0..L2_LEAVES {
            let node = wots_pk_single(&sk, &pub_eng, 2, 0, u16::try_from(leaf).expect("leaf < 16384"));
            tree.push(
                &pub_eng,
                leaf,
                node,
                |h, u| t_ht_node(2, 0, u8::try_from(h).expect("h <= 14"), u16::try_from(u).expect("u < 8192")),
                |h, u, cur| {
                    if h >= COMPACT_CACHE_MIN_H {
                        emit_cache_node(top_heap_slot(h, u), cur);
                    }
                },
            );
        }

        let id = SignetId::from_parts(p, tree.root());
        Self { seed: *seed, sk, id }
    }

    /// Fallibly reconstruct a `CompactSignet` instantaneously from a persisted `(keypair_seed, id)`
    /// pair without recomputing layer 2, returning `Err(`[`SeedIdMismatch`]`)` if `id[0..32]` does not
    /// equal `keypair_seed[32..64]`.
    pub fn try_from_seed_and_id(seed: &[u8; SEED_LEN], id: SignetId) -> Result<Self, SeedIdMismatch> {
        ensure_init();
        let (sk, p) = SecretKey::from_keypair_seed(seed);
        if !ct_eq_32(&p, id.p()) {
            return Err(SeedIdMismatch);
        }
        Ok(Self { seed: *seed, sk, id })
    }

    /// Reconstruct a `CompactSignet` instantaneously from a persisted `(keypair_seed, id)` pair
    /// without recomputing layer 2. Panics if `id[0..32] != keypair_seed[32..64]` (use
    /// [`CompactSignet::try_from_seed_and_id`] to return an error on that prefix mismatch);
    /// any root mismatch fails closed on cache C1/C2/C3 and pre-release `verify_core`.
    pub fn from_seed_and_id(seed: &[u8; SEED_LEN], id: SignetId) -> Self {
        Self::try_from_seed_and_id(seed, id).expect("CompactSignet: PK[0..32) != keypair_seed[32..64)")
    }

    /// The indivisible 64-byte keypair seed (`sk_seed(32) || P(32)`).
    #[inline]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 48-byte verifying key (`SignetId = P(32) || root(16)`).
    #[inline]
    pub fn id(&self) -> SignetId {
        self.id
    }

    /// Sign an in-memory `message` into `out` using caller-supplied `opt_rand` and a reader for
    /// the `4 KiB` top-layer cache (`h = 7..=14`).
    ///
    /// Production callers must draw 32 fresh bytes for `opt_rand` from a 256-bit-strength
    /// cryptographic RBG on every call and abort on any RNG error or incomplete fill.
    ///
    /// **Crash-Only contract:** build with `panic = "abort"` and never catch unwinds:
    ///
    /// ```compile_fail
    /// use blincs::{CompactSignet, IMPRINT_LEN};
    ///
    /// fn cannot_catch_unwind(sk: &CompactSignet, out: &mut [u8; IMPRINT_LEN]) {
    ///     let _ = std::panic::catch_unwind(|| sk.imprint_into(&[0u8; 32], b"hi", |_| [0u8; 16], out));
    /// }
    /// ```
    pub fn imprint_into(&self, opt_rand: &[u8; 32], message: &[u8], read_cache_node: impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        let (r, x) = crate::content::derive_r_x_from_slice(&self.sk, &self.id, opt_rand, message);
        self.sign_from_r_x(&r, &x, &read_cache_node, out);
    }

    /// Stream-sign a message provided by `feed` into `out` (two passes with fail-closed `H_SALT` recheck).
    pub fn imprint_with_into<E>(
        &self,
        opt_rand: &[u8; 32],
        feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
        read_cache_node: impl Fn(usize) -> [u8; N],
        out: &mut [u8; IMPRINT_LEN],
    ) -> Result<(), ImprintError<E>> {
        let (r, x) = crate::content::derive_r_x_from_stream(&self.sk, &self.id, opt_rand, feed)?;
        self.sign_from_r_x(&r, &x, &read_cache_node, out);
        Ok(())
    }

    fn sign_from_r_x(&self, r: &[u8; SALT_LEN], x: &[u8; 32], read_cache_node: &impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        finalize_signed_imprint(&self.id, x, out, |buf| self.sign_once(r, x, read_cache_node, buf));
    }

    #[inline(never)]
    fn sign_once(&self, r: &[u8; SALT_LEN], x: &[u8; 32], read_cache_node: &impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        // C1: Root binding on load.
        let cached_root = read_cache_node(1);
        assert!(ct_eq_16(&cached_root, self.id.root()), "CompactSignet L2 cache C1 root mismatch");

        let pub_eng = self.id.engine(Dispatch::OnCore);
        let sel = parse_selector(x);
        let coords = HtCoords::from_j(sel.j);

        // 1. Write 32 B salt R and stream FORS (16 x 192 B records) directly into `out`.
        out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);
        let val0 = fors_sign_compact(&self.sk, &self.id, coords.j, &sel.fors_idx, out);

        // 2. Stream L0 (256 leaves) with zero-waste WOTS_SignCapture.
        let (val1, auth_l0) = stream_subtree_compact::<H_L0>(
            &self.sk,
            &pub_eng,
            0,
            coords.tree[0],
            0,
            usize::from(coords.leaf[0]),
            &val0,
            &mut out[WIRE_L0_WOTS_OFF..WIRE_L0_WOTS_OFF + WOTS_LAYER_LEN],
        );
        out[WIRE_L0_AUTH_OFF..WIRE_L0_AUTH_OFF + H_L0 * N].copy_from_slice(auth_l0.as_flattened());

        // 3. Stream L1 (256 leaves) with zero-waste WOTS_SignCapture.
        let (val2, auth_l1) = stream_subtree_compact::<H_L1>(
            &self.sk,
            &pub_eng,
            1,
            coords.tree[1],
            0,
            usize::from(coords.leaf[1]),
            &val1,
            &mut out[WIRE_L1_WOTS_OFF..WIRE_L1_WOTS_OFF + WOTS_LAYER_LEN],
        );
        out[WIRE_L1_AUTH_OFF..WIRE_L1_AUTH_OFF + H_L1 * N].copy_from_slice(auth_l1.as_flattened());

        // 4. L2: stream the 128-leaf subtree under `h = 7`, verify C2 (`h = 7` root) and C3
        //    (upper cached siblings hash to `PK[32..48]`), and emit all 14 L2 siblings.
        let leaf2 = usize::from(coords.leaf[2]);
        let sub_base = leaf2 & !(COMPACT_CACHE_SUB_LEAVES - 1);
        let sub_local = leaf2 & (COMPACT_CACHE_SUB_LEAVES - 1);
        let (sub_root, auth_l2_lo) = stream_subtree_compact::<COMPACT_CACHE_MIN_H>(
            &self.sk,
            &pub_eng,
            2,
            0,
            sub_base,
            sub_local,
            &val2,
            &mut out[WIRE_L2_WOTS_OFF..WIRE_L2_WOTS_OFF + WOTS_LAYER_LEN],
        );
        let cached_h7 = read_cache_node(top_heap_slot(COMPACT_CACHE_MIN_H, leaf2 >> COMPACT_CACHE_MIN_H));
        assert!(ct_eq_16(&sub_root, &cached_h7), "CompactSignet L2 cache C2 subtree mismatch at h=7");
        out[WIRE_L2_AUTH_OFF..WIRE_L2_AUTH_OFF + COMPACT_CACHE_MIN_H * N].copy_from_slice(auth_l2_lo.as_flattened());

        let mut auth_hi = [[0u8; N]; H_L2 - COMPACT_CACHE_MIN_H];
        let mut idx = leaf2 >> COMPACT_CACHE_MIN_H;
        for (rel, slot) in auth_hi.iter_mut().enumerate() {
            let h = COMPACT_CACHE_MIN_H + rel;
            *slot = read_cache_node(top_heap_slot(h, idx ^ 1));
            idx >>= 1;
        }
        out[WIRE_L2_AUTH_OFF + COMPACT_CACHE_MIN_H * N..WIRE_L2_AUTH_OFF + H_L2 * N].copy_from_slice(auth_hi.as_flattened());
        let cur = pub_eng.compress_merkle_path(
            &sub_root,
            &auth_hi,
            u32::try_from(leaf2 >> COMPACT_CACHE_MIN_H).expect("u < 128"),
            t_ht_node(2, 0, u8::try_from(COMPACT_CACHE_MIN_H + 1).expect("h <= 14"), 0),
            1u64 << 14,
        );
        assert!(ct_eq_16(&cur, self.id.root()), "CompactSignet L2 cache C3 path integrity mismatch");
    }
}

/// Stream a `2^H`-leaf hypertree subtree starting at `leaf_offset`, running `WOTS_SignCapture`
/// on `local_target` and returning `(subtree_root, auth_path[0..H])`.
#[allow(clippy::too_many_arguments)]
fn stream_subtree_compact<const H: usize>(
    sk: &SecretKey,
    pub_eng: &HashEngine,
    layer: u8,
    tree: u32,
    leaf_offset: usize,
    local_target: usize,
    digest: &[u8; N],
    wots_out: &mut [u8],
) -> ([u8; N], [[u8; N]; H]) {
    let leaves = 1usize << H;
    let mut stack = MerkleStack::<H>::new();
    let mut sibs = [[0u8; N]; H];

    for local in 0..leaves {
        let abs_leaf = u16::try_from(leaf_offset + local).expect("leaf < 16384");
        let node = if local == local_target {
            wots_sign_capture_single(sk, pub_eng, layer, tree, abs_leaf, digest, wots_out)
        } else {
            wots_pk_single(sk, pub_eng, layer, tree, abs_leaf)
        };
        stack.push(
            pub_eng,
            local,
            node,
            |parent_h, parent_local| {
                let parent_u = (leaf_offset >> parent_h) + parent_local;
                t_ht_node(layer, tree, u8::try_from(parent_h).expect("h <= 14"), u16::try_from(parent_u).expect("u < 8192"))
            },
            |h, idx, cur| {
                if h < H && idx == ((local_target >> h) ^ 1) {
                    sibs[h] = *cur;
                }
            },
        );
    }

    (stack.root(), sibs)
}
