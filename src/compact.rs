//! Zero-allocation `#![no_std]` signer (`CompactSignet`) for Cortex-M33/M55 and other
//! RAM-constrained environments (`4 KiB` Flash top-tree cache `h = 7..=14`, `16,384` top-layer leaves).
//!
//! Produces **bit-for-bit identical** keys and `6,656 B` signatures to host `Signet` for the
//! same `(keypair_seed, opt_rand, message)`.

use crate::coding::parse_selector;
use crate::engine::{Dispatch, HashEngine};
use crate::few_time::fors_sign_compact;
use crate::one_time::{pack_merkle_pair, verify_core, wots_pk_single, wots_sign_capture_single};
use crate::params::{
    COMPACT_CACHE_MIN_H, COMPACT_CACHE_SLOTS, COMPACT_CACHE_SUB_LEAVES, H_L0, H_L1, H_L2, HtCoords, IMPRINT_LEN, KEY_LEN, L2_LEAVES, N, PublicKey, SALT_LEN,
    SEED_LEN, SecretKey, WIRE_L0_AUTH_OFF, WIRE_L0_WOTS_OFF, WIRE_L1_AUTH_OFF, WIRE_L1_WOTS_OFF, WIRE_L2_AUTH_OFF, WIRE_L2_WOTS_OFF, WIRE_SALT_OFF,
    WOTS_LAYER_LEN, ct_eq_16, ct_eq_32, ensure_init, t_ht_node, top_heap_slot,
};
use crate::{ImprintError, SignetId, Sink};

/// Number of 16-byte slots in [`CompactSignet`]'s indexed top-layer (`h = 7..=14`) Merkle cache
/// (`256` slots = `4,096` bytes; slot `1` is `root`, slot `0` is unused).
pub const TOP_CACHE_SLOTS: usize = COMPACT_CACHE_SLOTS;

/// Zero-allocation `#![no_std]` `BLINCS-128` (`SLINCS-128[BLAKE3]`) signing key.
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
    pk: PublicKey,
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

        let mut stack = [[0u8; N]; H_L2];
        let mut root = [0u8; N];
        for leaf in 0..L2_LEAVES {
            let mut node = wots_pk_single(&sk, &pub_eng, 2, 0, u16::try_from(leaf).expect("leaf < 16384"));
            let mut idx = leaf;
            for (h, slot) in stack.iter_mut().enumerate() {
                if (idx & 1) == 0 {
                    *slot = node;
                    break;
                }
                let mut pair = [0u8; 32];
                pair[..N].copy_from_slice(slot);
                pair[N..].copy_from_slice(&node);
                let parent_u = idx >> 1;
                let parent_h = h + 1;
                node = pub_eng.compress_at_n(&pair, t_ht_node(2, 0, u8::try_from(parent_h).expect("h <= 14"), u16::try_from(parent_u).expect("u < 8192")));
                if parent_h >= COMPACT_CACHE_MIN_H {
                    emit_cache_node(top_heap_slot(parent_h, parent_u), &node);
                }
                idx = parent_u;
                if parent_h == H_L2 {
                    root = node;
                }
            }
        }

        let pk = PublicKey::new(p, root);
        Self { seed: *seed, sk, pk }
    }

    /// Fallibly reconstruct a `CompactSignet` instantaneously from a persisted `(keypair_seed, id)`
    /// pair without recomputing layer 2, returning `Err(`[`SeedIdMismatch`]`)` if `id[0..32]` does not
    /// equal `keypair_seed[32..64]`.
    pub fn try_from_seed_and_id(seed: &[u8; SEED_LEN], id: SignetId) -> Result<Self, SeedIdMismatch> {
        ensure_init();
        let (sk, p) = SecretKey::from_keypair_seed(seed);
        let mut id_p = [0u8; KEY_LEN];
        let mut id_root = [0u8; N];
        id_p.copy_from_slice(&id.as_bytes()[..KEY_LEN]);
        id_root.copy_from_slice(&id.as_bytes()[KEY_LEN..]);
        if !ct_eq_32(&p, &id_p) {
            return Err(SeedIdMismatch);
        }
        let pk = PublicKey::new(p, id_root);
        Ok(Self { seed: *seed, sk, pk })
    }

    /// Reconstruct a `CompactSignet` instantaneously from a persisted `(keypair_seed, id)` pair
    /// without recomputing layer 2. Panics if `id[0..32] != keypair_seed[32..64]` (use
    /// [`CompactSignet::try_from_seed_and_id`] for fallible construction from untrusted storage);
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
        SignetId::from_bytes(&self.pk.pk_bytes())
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
        let (r, x) = crate::content::derive_r_x_from_slice(&self.sk, &self.pk, opt_rand, message);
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
        let (r, x) = crate::content::derive_r_x_from_stream(&self.sk, &self.pk, opt_rand, feed)?;
        self.sign_from_r_x(&r, &x, &read_cache_node, out);
        Ok(())
    }

    fn sign_from_r_x(&self, r: &[u8; SALT_LEN], x: &[u8; 32], read_cache_node: &impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        self.sign_once(r, x, read_cache_node, out);
        #[cfg(feature = "glitch-hardening")]
        {
            let mut second = [0u8; IMPRINT_LEN];
            self.sign_once(r, x, read_cache_node, &mut second);
            let second = core::hint::black_box(&second);
            let mut diff = 0u8;
            for i in 0..IMPRINT_LEN {
                diff |= out[i] ^ second[i];
            }
            assert_eq!(core::hint::black_box(diff), 0, "BLINCS glitch-hardening: two signing passes disagreed");
        }
        let pub_eng = self.pk.engine(Dispatch::OnCore);
        assert!(verify_core(&pub_eng, self.pk.root(), x, out), "BLINCS pre-release self-verify failed");
    }

    #[inline(never)]
    fn sign_once(&self, r: &[u8; SALT_LEN], x: &[u8; 32], read_cache_node: &impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        // C1: Root binding on load.
        let cached_root = read_cache_node(1);
        assert!(ct_eq_16(&cached_root, self.pk.root()), "CompactSignet L2 cache C1 root mismatch");

        let pub_eng = self.pk.engine(Dispatch::OnCore);
        let sel = parse_selector(x);
        let coords = HtCoords::from_j(sel.j);

        // 1. Write 32 B salt R and stream FORS (16 x 192 B records) directly into `out`.
        out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);
        let val0 = fors_sign_compact(&self.sk, &self.pk, coords.j, &sel.fors_idx, out);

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

        let mut cur = sub_root;
        let mut idx = leaf2 >> COMPACT_CACHE_MIN_H;
        for h in COMPACT_CACHE_MIN_H..H_L2 {
            let sib = read_cache_node(top_heap_slot(h, idx ^ 1));
            out[WIRE_L2_AUTH_OFF + h * N..WIRE_L2_AUTH_OFF + (h + 1) * N].copy_from_slice(&sib);
            let mut pair = [0u8; 32];
            pack_merkle_pair(&mut pair, &cur, &sib, idx & 1);
            idx >>= 1;
            cur = pub_eng.compress_at_n(&pair, t_ht_node(2, 0, u8::try_from(h + 1).expect("h <= 14"), u16::try_from(idx).expect("u < 128")));
        }
        assert!(ct_eq_16(&cur, self.pk.root()), "CompactSignet L2 cache C3 path integrity mismatch");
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
    let mut stack = [[0u8; N]; H];
    let mut sibs = [[0u8; N]; H];
    let mut root = [0u8; N];

    for local in 0..leaves {
        let abs_leaf = u16::try_from(leaf_offset + local).expect("leaf < 16384");
        let mut node = if local == local_target {
            wots_sign_capture_single(sk, pub_eng, layer, tree, abs_leaf, digest, wots_out)
        } else {
            wots_pk_single(sk, pub_eng, layer, tree, abs_leaf)
        };
        let mut idx = local;
        for h in 0..H {
            if idx == ((local_target >> h) ^ 1) {
                sibs[h] = node;
            }
            if (idx & 1) == 0 {
                stack[h] = node;
                break;
            }
            let mut pair = [0u8; 32];
            pair[..N].copy_from_slice(&stack[h]);
            pair[N..].copy_from_slice(&node);
            let parent_local = idx >> 1;
            let parent_h = h + 1;
            let parent_u = (leaf_offset >> parent_h) + parent_local;
            node = pub_eng.compress_at_n(&pair, t_ht_node(layer, tree, u8::try_from(parent_h).expect("h <= 14"), u16::try_from(parent_u).expect("u < 8192")));
            idx = parent_local;
            if parent_h == H {
                root = node;
            }
        }
    }

    (root, sibs)
}
