//! Internal `BLINCS-128` (`SLINCS-128[BLAKE3]`) hashing engine wrapping `blake3-servil-core`'s
//! Z3-proved 64-bit counter-tweak single-block primitives behind one narrow boundary.

use crate::params::{N, WOTS_STEPS};
use blake3_servil_core::Mode;
use blake3_servil_core::throughput::TreeHasher;

/// Execution dispatch policy for single-threaded `blake3-servil-core` batch operations.
///
/// Both modes execute strictly on the calling thread (`blake3-servil-core` never spawns worker
/// threads); `Bulk` permits wide SIMD execution units (AVX-512 / SME2) on the calling core
/// whereas `OnCore` stays on lightweight on-core SIMD (`TreeHasher::on_this_core`).
#[derive(Clone, Copy)]
pub(crate) enum Dispatch {
    /// Wide bulk signing/keygen waves on the calling thread (AVX-512 / SME2 when available).
    #[cfg(feature = "std")]
    Bulk,
    /// Small on-core verification and active-chain waves (`TreeHasher::on_this_core`).
    OnCore,
}

/// Prepared keyed hashing engine for all 12 structured `BLINCS-128` counter-tweak domains (`0x1..0xC`).
pub(crate) struct HashEngine {
    hasher: TreeHasher,
}

impl HashEngine {
    #[inline]
    pub(crate) fn new(key: [u8; 32], dispatch: Dispatch) -> Self {
        let bulk = TreeHasher::new(Mode::Keyed(&key));
        let hasher = match dispatch {
            #[cfg(feature = "std")]
            Dispatch::Bulk => bulk,
            Dispatch::OnCore => bulk.on_this_core(),
        };
        Self { hasher }
    }

    /// Compress one single-block (`<= 64 B`) input at exact counter `t` (`flags = 0x1B`).
    #[inline]
    pub(crate) fn compress_at(&self, input: &[u8], counter: u64) -> [u8; 32] {
        *self.hasher.compress_at(input, counter).as_bytes()
    }

    /// Compress one single-block (`<= 64 B`) input at exact counter `t`, truncated to 16 bytes.
    #[inline]
    pub(crate) fn compress_at_n(&self, input: &[u8], counter: u64) -> [u8; N] {
        let full = self.compress_at(input, counter);
        let mut out = [0u8; N];
        out.copy_from_slice(&full[..N]);
        out
    }

    /// Compress an empty single-block input (`0 B`) at consecutive 64-bit counters
    /// `start_counter..start_counter + out.len()` into 32-byte folded digests (`0x4`/`0x8` Dual PRF).
    #[inline]
    pub(crate) fn compress_counter_range_empty_32(&self, start_counter: u64, out: &mut [[u8; 32]]) {
        self.hasher.compress_counter_range(&[], start_counter, out);
    }

    /// Compress `inputs.len()` fixed-width (`16`, `32`, or `64` B) inputs with per-lane 64-bit
    /// counters into 16-byte digests.
    #[inline]
    pub(crate) fn compress_many<const B: usize>(&self, inputs: &[[u8; B]], counters: &[u64], out: &mut [[u8; N]]) {
        assert_eq!(inputs.len(), out.len());
        assert_eq!(counters.len(), out.len());
        self.hasher.compress_many_at_trunc16(inputs, counters, out);
    }

    /// Compress `inputs.len()` fixed-width (`16`, `32`, or `64` B) inputs with per-lane 64-bit
    /// counters into full 32-byte digests.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn compress_many_32<const B: usize>(&self, inputs: &[[u8; B]], counters: &[u64], out: &mut [[u8; 32]]) {
        assert_eq!(inputs.len(), out.len());
        assert_eq!(counters.len(), out.len());
        for ((inp, &ctr), dst) in inputs.iter().zip(counters.iter()).zip(out.iter_mut()) {
            *dst = self.compress_at(inp, ctr);
        }
    }

    /// Walk one binary Merkle authentication path of `auth_path.len()` levels starting at `leaf`
    /// and `leaf_index`, advancing the per-level counter by `level_stride` from `base_counter`.
    #[inline]
    pub(crate) fn compress_merkle_path(&self, leaf: &[u8; N], auth_path: &[[u8; N]], leaf_index: u32, base_counter: u64, level_stride: u64) -> [u8; N] {
        self.hasher.compress_merkle_path_trunc16(leaf, auth_path, leaf_index, base_counter, level_stride)
    }

    /// Walk `out.len()` parallel binary Merkle paths of uniform `height` stored at fixed
    /// `record_stride` slots in `records` using this engine's configured SIMD backend.
    ///
    /// Keeping Verify strictly `OnCore` (`NEON` on Apple M4/M6) avoids the `-740 MHz` core
    /// downclock and pipeline-drain penalty measured when entering streaming `SME2` inside short
    /// interleaved verify calls (`11.22 us` @ 4048 MHz vs `~8.7 us` @ 4787 MHz on Apple M6).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub(crate) fn compress_merkle_paths(
        &self,
        records: &[[u8; N]],
        record_stride: usize,
        height: usize,
        indices: &[u32],
        leaf_counters: Option<&[u64]>,
        node_base_counters: &[u64],
        level_stride: u64,
        out: &mut [[u8; N]],
    ) {
        self.hasher.compress_merkle_paths_trunc16(records, record_stride, height, indices, leaf_counters, node_base_counters, level_stride, out);
    }

    /// Compress `inputs.len()` 32-byte inputs at consecutive 64-bit counters `start..start+inputs.len()`
    /// into 16-byte digests without materializing a counter array.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn compress_many_32_seq(&self, inputs: &[[u8; 32]], start_counter: u64, out: &mut [[u8; N]]) {
        assert_eq!(inputs.len(), out.len());
        self.hasher.compress_many_32_sequential_trunc16(inputs, start_counter, out);
    }

    /// Advance `init.len()` 16-byte Winternitz chains by `steps` fixed iterations, incrementing each
    /// lane's 64-bit counter by `1` on each step.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn compress_chains_16(&self, init: &[[u8; 16]], base_counters: &[u64], steps: u32, out: &mut [[u8; N]]) {
        assert_eq!(init.len(), out.len());
        assert_eq!(base_counters.len(), out.len());
        assert!(steps <= u32::from(WOTS_STEPS));
        self.hasher.compress_chains_16_trunc16(init, base_counters, steps, out);
    }

    /// Advance `init.len()` 16-byte chains by `steps` fixed iterations where lane `i` begins at
    /// `start_counter + i * lane_stride` and increments its counter by `1` on each step.
    #[inline]
    pub(crate) fn compress_chains_16_strided(&self, init: &[[u8; 16]], start_counter: u64, lane_stride: u32, steps: u32, out: &mut [[u8; N]]) {
        assert_eq!(init.len(), out.len());
        assert!(steps <= u32::from(WOTS_STEPS));
        self.hasher.compress_chains_16_strided_trunc16(init, start_counter, lane_stride, steps, out);
    }
}
