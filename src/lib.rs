//! BLINCS — stateless post-quantum digital signatures in Rust (`SLINCS-128[BLAKE3]`).
//!
//! **Pre-1.0 experimental software:** wire formats and APIs may change before 1.0. See
//! `SECURITY.md` for details.
//!
//! - **Sizes:** 48-byte verifying key ([`SignetId`] = `P(32) || root(16)`), 6,656-byte single-pass
//!   forward-streaming signature ([`Imprint`]), indivisible 64-byte keypair seed
//!   (`Signet::seed` = `sk_seed(32) || P(32)`).
//! - **Standard BLAKE3:** every internal domain (`0x1..=0xC`) is an unmodified keyed BLAKE3 XOF
//!   compression at 58-bit counter `t in [2^54, 2^58)` (`flags = 0x1B`), bit-for-bit identical to
//!   `b3sum --keyed --raw --seek (64 * t)`.
//! - **Constant compression counts (zero grinding):** verifying a `0..=64 B` message takes exactly
//!   `560` BLAKE3 compressions; full-cache (`512 KiB`) signing takes `240,831` compressions
//!   (cached `sk_prf`; `240,832` without `sk_prf` caching).
//! - **Signing budget:** budgeted for `10^9` signatures per key (`133.05` bits FORS occupancy at
//!   `U = 10^{15}` keys, `143.45` bits single-user; graceful degradation to `69.65` bits at `100x`
//!   overrun `10^{11}` signatures across `10^{15}` keys).
//! - **Threading & memory:** `Signet` and `Randomness` are `Send + Sync` and execute strictly on
//!   the calling thread (zero background threads). Crash-Only lifecycle (zero `Drop` impls).
//! - **Platform support:** `std` (`Signet`, `Randomness`) supports Linux (`getrandom(2)` +
//!   `O_NOFOLLOW`), macOS (`getentropy(2)` + `O_NOFOLLOW`), and Windows (`BCryptGenRandom` +
//!   `FILE_FLAG_OPEN_REPARSE_POINT`). Embedded `#![no_std]` (`default-features = false` for
//!   [`CompactSignet`] with `4 KiB` Flash cache `h = 7..=14`, or standalone `#![forbid(unsafe_code)]`
//!   `blincs-verify` with `0 B` lookup tables) builds on `x86_64`, `aarch64`, `riscv64`, and Arm
//!   Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`).
//!
//! Applications sharing one verifying key across protocols should prepend an unambiguous protocol
//! tag to `message` before signing or verifying. Enable Cargo feature **`glitch-hardening`** (off
//! by default) to execute two independent signing passes and check constant-time equality before
//! pre-release `verify_core`.
//!
//! ```no_run
//! use std::io::ErrorKind;
//! use blincs::{Randomness, Signet, SignetId};
//!
//! match Randomness::create("/var/lib/myapp/blincs.salt") {
//!     Ok(()) => {}
//!     Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
//!     Err(e) => return Err(e.into()),
//! }
//! let randomness = Randomness::initialize("/var/lib/myapp/blincs.salt")?;
//!
//! let publisher = Signet::generate(&randomness)?;
//! let seed = *publisher.seed();
//! let expected_publisher: SignetId = publisher.id();
//!
//! let publisher = Signet::from_seed(&seed);
//! let imprint = publisher.imprint(&randomness, b"hello, world");
//! expected_publisher.verify(b"hello, world", &imprint)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

mod coding;
mod compact;
mod content;
mod engine;
mod few_time;
mod one_time;
mod params;
#[cfg(feature = "std")]
mod randomness;

#[cfg(all(test, feature = "std"))]
mod test;

pub use compact::{CompactSignet, SeedIdMismatch, TOP_CACHE_SLOTS};
pub use content::Sink;
pub use params::{IMPRINT_LEN, SEED_LEN, SIGNET_ID_LEN, SUITE_NAME, TOP_CACHE_LEN};
#[cfg(feature = "std")]
pub use randomness::Randomness;

#[cfg(feature = "std")]
use coding::parse_selector;
use content::{hash_message_slice, hash_message_with};
use core::array::TryFromSliceError;
use core::error::Error;
use core::fmt;
use engine::{Dispatch, HashEngine};
#[cfg(feature = "std")]
use few_time::fors_sign_host;
#[cfg(all(feature = "std", not(target_arch = "arm")))]
use one_time::verify_batch_core;
use one_time::verify_core;
#[cfg(feature = "std")]
use one_time::{TopCache, build_top_cache, sign_hypertree_host};
#[cfg(feature = "std")]
use params::{HtCoords, PublicKey, SecretKey};
use params::{KEY_LEN, N, SALT_LEN, WIRE_SALT_OFF, ct_eq_48, ensure_init, t_h_msg_fin, t_k_msg};
#[cfg(feature = "std")]
use std::io;

/// Error returned when a signature ([`Imprint`]) does not verify under a [`SignetId`] and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidImprint;

impl fmt::Display for InvalidImprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid BLINCS-128 imprint")
    }
}

impl Error for InvalidImprint {}

/// Error returned by [`SignetId::verify_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError<E> {
    /// The imprint did not verify against the streamed message.
    InvalidImprint,
    /// The streamed message exceeded `u64::MAX` bytes.
    StreamTooLong,
    /// The caller's message producer returned an error.
    Producer(E),
}

impl<E: fmt::Display> fmt::Display for VerifyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidImprint => f.write_str("invalid BLINCS-128 imprint"),
            Self::StreamTooLong => f.write_str("streamed message exceeds u64::MAX bytes"),
            Self::Producer(e) => write!(f, "message producer failed: {e}"),
        }
    }
}

impl<E: Error + 'static> Error for VerifyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Producer(e) => Some(e),
            Self::InvalidImprint | Self::StreamTooLong => None,
        }
    }
}

/// Error returned by `Signet::imprint_with` and [`CompactSignet::imprint_with_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImprintError<E> {
    /// The caller's producer returned different bytes on pass 2 than on pass 1.
    StreamChanged,
    /// The streamed message exceeded `u64::MAX` bytes.
    StreamTooLong,
    /// The caller's message producer returned an error.
    Producer(E),
}

impl<E: fmt::Display> fmt::Display for ImprintError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StreamChanged => f.write_str("stream changed between signing passes"),
            Self::StreamTooLong => f.write_str("streamed message exceeds u64::MAX bytes"),
            Self::Producer(e) => write!(f, "message producer failed: {e}"),
        }
    }
}

impl<E: Error + 'static> Error for ImprintError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Producer(e) => Some(e),
            Self::StreamChanged | Self::StreamTooLong => None,
        }
    }
}

/// A 6,656-byte `BLINCS-128` (`SLINCS-128[BLAKE3]`) stateless signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Imprint([u8; IMPRINT_LEN]);

impl Imprint {
    /// Construct an `Imprint` from its exact 6,656-byte wire encoding.
    #[inline]
    pub fn from_bytes(bytes: &[u8; IMPRINT_LEN]) -> Self {
        Self(*bytes)
    }

    /// View the exact 6,656-byte wire encoding.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; IMPRINT_LEN] {
        &self.0
    }
}

impl AsRef<[u8]> for Imprint {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Imprint {
    type Error = TryFromSliceError;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        let arr: &[u8; IMPRINT_LEN] = slice.try_into()?;
        Ok(Self(*arr))
    }
}

impl fmt::Debug for Imprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Imprint").field(&format_args!("{} bytes", IMPRINT_LEN)).finish()
    }
}

/// A 48-byte `BLINCS-128` (`SLINCS-128[BLAKE3]`) verifying key (`PK = P(32) || root(16)`).
#[derive(Clone, Copy)]
pub struct SignetId {
    bytes: [u8; SIGNET_ID_LEN],
}

impl SignetId {
    /// Construct a `SignetId` from its 48-byte canonical wire encoding (`P(32) || root(16)`).
    #[inline]
    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        ensure_init();
        Self { bytes: *bytes }
    }

    /// View the 48-byte canonical wire encoding (`P(32) || root(16)`).
    #[inline]
    pub fn as_bytes(&self) -> &[u8; SIGNET_ID_LEN] {
        &self.bytes
    }

    #[inline]
    fn split(&self) -> ([u8; KEY_LEN], [u8; N]) {
        let mut p = [0u8; KEY_LEN];
        let mut root = [0u8; N];
        p.copy_from_slice(&self.bytes[..KEY_LEN]);
        root.copy_from_slice(&self.bytes[KEY_LEN..]);
        (p, root)
    }

    /// Verify an [`Imprint`] over an in-memory `message`.
    #[inline]
    pub fn verify(&self, message: &[u8], imprint: &Imprint) -> Result<(), InvalidImprint> {
        self.verify_bytes(message, &imprint.0)
    }

    /// Verify a raw 6,656-byte wire signature over an in-memory `message`.
    pub fn verify_bytes(&self, message: &[u8], sig: &[u8; IMPRINT_LEN]) -> Result<(), InvalidImprint> {
        let (p, root) = self.split();
        let pub_eng = HashEngine::new(p, Dispatch::OnCore);
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let k_msg = pub_eng.compress_at(&r, t_k_msg());
        let d_msg = hash_message_slice(&k_msg, message);
        let x = pub_eng.compress_at(&d_msg, t_h_msg_fin());
        if verify_core(&pub_eng, &root, &x, sig) { Ok(()) } else { Err(InvalidImprint) }
    }

    /// Verify an [`Imprint`] over a streamed message in a single forward pass.
    pub fn verify_with<E>(&self, imprint: &Imprint, feed: impl for<'s> FnMut(&mut Sink<'s>) -> Result<(), E>) -> Result<(), VerifyError<E>> {
        let (p, root) = self.split();
        let pub_eng = HashEngine::new(p, Dispatch::OnCore);
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&imprint.0[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let k_msg = pub_eng.compress_at(&r, t_k_msg());
        let Some((d_msg, _)) = hash_message_with(&k_msg, feed).map_err(VerifyError::Producer)? else {
            return Err(VerifyError::StreamTooLong);
        };
        let x = pub_eng.compress_at(&d_msg, t_h_msg_fin());
        if verify_core(&pub_eng, &root, &x, &imprint.0) { Ok(()) } else { Err(VerifyError::InvalidImprint) }
    }

    /// Verify a batch of `(message, imprint)` pairs under this [`SignetId`], writing each
    /// independent result (`Ok(())` or `Err(InvalidImprint)`) into `out`.
    ///
    /// Executes in `32`-signature SIMD-wide tiles over crash-only thread-local scratch (zero
    /// per-call heap allocations after warm-up), checking every signature independently with
    /// constant-time root comparison so an invalid entry never affects or masks any other entry.
    ///
    /// # Panics
    /// Panics if `out.len() != items.len()`.
    #[cfg(feature = "std")]
    pub fn verify_batch_into(&self, items: &[(&[u8], &Imprint)], out: &mut [Result<(), InvalidImprint>]) {
        assert_eq!(out.len(), items.len(), "verify_batch_into output slice length must match items length");
        #[cfg(not(target_arch = "arm"))]
        {
            if items.len() < 4 {
                for (&(msg, imp), dst) in items.iter().zip(out.iter_mut()) {
                    *dst = self.verify(msg, imp);
                }
                return;
            }
            let (p, root) = self.split();
            // Stream in fixed 32-item stack views (zero heap allocation).
            let mut raw = [(&[][..], &[0u8; IMPRINT_LEN]); 32];
            for (item_chunk, out_chunk) in items.chunks(32).zip(out.chunks_mut(32)) {
                let n = item_chunk.len();
                for (dst, &(msg, imp)) in raw[..n].iter_mut().zip(item_chunk.iter()) {
                    *dst = (msg, &imp.0);
                }
                verify_batch_core(p, &root, &raw[..n], out_chunk);
            }
        }
        #[cfg(target_arch = "arm")]
        {
            for (&(msg, imp), dst) in items.iter().zip(out.iter_mut()) {
                *dst = self.verify(msg, imp);
            }
        }
    }

    /// Verify a batch of `(message, imprint)` pairs under this [`SignetId`], returning an
    /// independent `Result<(), InvalidImprint>` for every entry.
    #[cfg(feature = "std")]
    pub fn verify_batch(&self, items: &[(&[u8], &Imprint)]) -> Vec<Result<(), InvalidImprint>> {
        let mut out = vec![Err(InvalidImprint); items.len()];
        self.verify_batch_into(items, &mut out);
        out
    }
}

impl PartialEq for SignetId {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_48(&self.bytes, &other.bytes)
    }
}

impl Eq for SignetId {}

impl AsRef<[u8]> for SignetId {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl TryFrom<&[u8]> for SignetId {
    type Error = TryFromSliceError;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        let arr: &[u8; SIGNET_ID_LEN] = slice.try_into()?;
        Ok(Self::from_bytes(arr))
    }
}

impl fmt::Debug for SignetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SignetId").field(&self.bytes).finish()
    }
}

/// Host `BLINCS-128` (`SLINCS-128[BLAKE3]`) signing key holding the indivisible 64-byte keypair
/// seed `(sk_seed || P)` and `512 KiB` cached top-layer Merkle tree (`h = 0..=14`).
#[cfg(feature = "std")]
#[derive(Clone)]
pub struct Signet {
    seed: [u8; SEED_LEN],
    sk: SecretKey,
    pk: PublicKey,
    top_cache: TopCache,
}

#[cfg(feature = "std")]
impl Signet {
    /// Generate a fresh `Signet` by drawing 64 fresh bytes `(sk_seed || P)` from `randomness`.
    pub fn generate(randomness: &Randomness) -> io::Result<Self> {
        ensure_init();
        let seed = randomness.draw_for_keygen_64()?;
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive a `Signet` (and build its `512 KiB` L2 cache) from an indivisible
    /// 64-byte keypair seed `(sk_seed || P)`.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        ensure_init();
        let (sk, p) = SecretKey::from_keypair_seed(seed);
        let top_cache = build_top_cache(&sk, p);
        let root = top_cache.root();
        let pk = PublicKey::new(p, root);
        Self { seed: *seed, sk, pk, top_cache }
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

    /// Sign an in-memory `message` with hedged randomness from `randomness`.
    ///
    /// **Crash-Only contract:** signing panics immediately on an OS CSPRNG error, cache C1/C3
    /// mismatch, `glitch-hardening` pass mismatch, or pre-release `verify_core` mismatch. Build
    /// production signers with `panic = "abort"` and never wrap signing in `catch_unwind`.
    pub fn imprint(&self, randomness: &Randomness, message: &[u8]) -> Imprint {
        let opt_rand = randomness.draw();
        self.imprint_with_opt_rand(&opt_rand, message)
    }

    /// Stream-sign a message provided by `feed` (`feed` is invoked twice and verified fail-closed
    /// under `K_salt` to reject concurrent stream mutation).
    pub fn imprint_with<E>(&self, randomness: &Randomness, feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>) -> Result<Imprint, ImprintError<E>> {
        let opt_rand = randomness.draw();
        let (r, x) = crate::content::derive_r_x_from_stream(&self.sk, &self.pk, &opt_rand, feed)?;
        Ok(self.sign_from_r_x(&r, &x))
    }

    pub(crate) fn imprint_with_opt_rand(&self, opt_rand: &[u8; 32], message: &[u8]) -> Imprint {
        let (r, x) = crate::content::derive_r_x_from_slice(&self.sk, &self.pk, opt_rand, message);
        self.sign_from_r_x(&r, &x)
    }

    fn sign_from_r_x(&self, r: &[u8; SALT_LEN], x: &[u8; 32]) -> Imprint {
        let mut out = [0u8; IMPRINT_LEN];
        self.sign_once(r, x, &mut out);
        #[cfg(feature = "glitch-hardening")]
        {
            let mut second = [0u8; IMPRINT_LEN];
            self.sign_once(r, x, &mut second);
            let second = core::hint::black_box(&second);
            let mut diff = 0u8;
            for i in 0..IMPRINT_LEN {
                diff |= out[i] ^ second[i];
            }
            assert_eq!(core::hint::black_box(diff), 0, "BLINCS glitch-hardening: two signing passes disagreed");
        }
        let pub_eng = self.pk.engine(Dispatch::OnCore);
        assert!(verify_core(&pub_eng, self.pk.root(), x, &out), "BLINCS pre-release self-verify failed");
        Imprint(out)
    }

    #[inline(never)]
    fn sign_once(&self, r: &[u8; SALT_LEN], x: &[u8; 32], out: &mut [u8; IMPRINT_LEN]) {
        let sel = parse_selector(x);
        let coords = HtCoords::from_j(sel.j);
        out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);
        let val0 = fors_sign_host(&self.sk, &self.pk, coords.j, &sel.fors_idx, out);
        sign_hypertree_host(&self.sk, &self.pk, &self.top_cache, coords, &val0, out);
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for Signet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signet").field("id", &self.id()).finish_non_exhaustive()
    }
}
