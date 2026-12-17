//! BLINCS — stateless post-quantum digital signatures in Rust (`SLINCS-128[BLAKE3]`).
//!
//! **Pre-1.0 experimental software:** wire formats and APIs may change before 1.0. See
//! `SECURITY.md` for details.
//!
//! - **Sizes:** 48-byte verifying key ([`VerifyingKey`] = `P(32) || root(16)`), 6,656-byte single-pass
//!   forward-streaming signature ([`Signature`]), indivisible 64-byte keypair seed
//!   (`SigningKey::seed` = `sk_seed(32) || P(32)`).
//! - **Standard BLAKE3:** every internal domain (`0x1..=0xC`) is an unmodified keyed BLAKE3 XOF
//!   compression at 58-bit counter `t in [2^54, 2^58)` (`flags = 0x1B`), bit-for-bit identical to
//!   `b3sum --keyed --raw --seek (64 * t)`.
//! - **Constant compression counts (zero grinding):** verifying a `0..=64 B` message takes exactly
//!   `560` BLAKE3 compressions; full-cache (`512 KiB`) signature construction takes `240,831`
//!   compressions with cached `sk_prf` (`240,832` without `sk_prf` caching), plus `+14` C3 path
//!   validation and `+557` mandatory pre-release `verify_core` (`241,402` end-to-end default host
//!   signing compressions, excluding RNG and optional `glitch-hardening`).
//! - **Signing budget:** budgeted for `10^9` signatures per key (`133.21` bits FORS occupancy at
//!   `U = 10^{15}` keys, `143.45` bits single-user; graceful degradation to `69.65` bits at `100x`
//!   overrun `10^{11}` signatures across `10^{15}` keys).
//! - **Threading & memory:** `SigningKey` and `Randomness` are `Send + Sync` and execute strictly on
//!   the calling thread (zero background threads). Crash-Only lifecycle (zero `Drop` impls).
//! - **Platform support:** `std` (`SigningKey`, `Randomness`) supports Linux (`getrandom(2)` +
//!   `O_NOFOLLOW`), macOS (`getentropy(2)` + `O_NOFOLLOW`), and Windows (`BCryptGenRandom` +
//!   `FILE_FLAG_OPEN_REPARSE_POINT`). Embedded `#![no_std]` (`default-features = false` for
//!   [`CompactSigningKey`] with `4 KiB` Flash cache `h = 7..=14`, or standalone `#![forbid(unsafe_code)]`
//!   `blincs-verify` with `0 B` lookup tables) builds on `x86_64`, `aarch64`, `riscv64`, and Arm
//!   Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`).
//!
//! Applications sharing one verifying key across protocols should prepend an unambiguous protocol
//! tag to `message` before signing or verifying. Enable Cargo feature **`glitch-hardening`** (off
//! by default) to execute two independent signing passes and check constant-time equality before
//! pre-release `verify_core`.
//!
//! ```no_run
//! # #[cfg(feature = "std")]
//! # {
//! use std::io::ErrorKind;
//! use blincs::{Randomness, SigningKey, VerifyingKey};
//!
//! match Randomness::create("/var/lib/myapp/blincs.salt") {
//!     Ok(()) => {}
//!     Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
//!     Err(e) => return Err(e.into()),
//! }
//! let randomness = Randomness::initialize("/var/lib/myapp/blincs.salt")?;
//!
//! let publisher = SigningKey::generate(&randomness);
//! let seed = *publisher.seed();
//! let expected_publisher: VerifyingKey = publisher.verifying_key();
//!
//! let publisher = SigningKey::from_seed(&seed);
//! let signature = publisher.sign(&randomness, b"hello, world");
//! expected_publisher.verify(b"hello, world", &signature)?;
//! # }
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

pub use blincs_verify::{InvalidSignature, SIGNATURE_LEN, SUITE_NAME, Sink, StreamVerifyError, VERIFYING_KEY_LEN, VerifyError};
pub use compact::CompactSigningKey;
pub use params::{SEED_LEN, TOP_CACHE_LEN, TOP_CACHE_SLOTS};
#[cfg(feature = "std")]
pub use randomness::Randomness;

#[cfg(feature = "std")]
use coding::parse_selector;
use content::hash_message_slice;
use core::error::Error;
use core::fmt;
use engine::{Dispatch, HashEngine};
#[cfg(feature = "std")]
use few_time::fors_sign_host;
use one_time::verify_core;
#[cfg(feature = "std")]
use one_time::{TopCache, build_top_cache, sign_hypertree_host};
#[cfg(feature = "std")]
use params::{HtCoords, SecretKey};
use params::{KEY_LEN, N, SALT_LEN, WIRE_SALT_OFF, ct_eq_48, ensure_init, t_h_msg_fin, t_k_msg};

/// Error returned by `SigningKey::sign_with` and [`CompactSigningKey::sign_with_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError<E> {
    /// The caller's producer returned different bytes on pass 2 than on pass 1.
    StreamChanged,
    /// The caller's message producer returned an error.
    Producer(E),
}

impl<E: fmt::Display> fmt::Display for SignError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StreamChanged => f.write_str("stream changed between signing passes"),
            Self::Producer(e) => write!(f, "message producer failed: {e}"),
        }
    }
}

impl<E: Error + 'static> Error for SignError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Producer(e) => Some(e),
            Self::StreamChanged => None,
        }
    }
}

/// A 6,656-byte BLINCS (`SLINCS-128[BLAKE3]`) stateless signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl Signature {
    /// Construct a `Signature` from its exact 6,656-byte wire encoding.
    #[inline]
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        Self(*bytes)
    }

    /// View the exact 6,656-byte wire encoding.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

impl AsRef<[u8]> for Signature {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Signature").field(&format_args!("{} bytes", SIGNATURE_LEN)).finish()
    }
}

/// A 48-byte BLINCS (`SLINCS-128[BLAKE3]`) verifying key (`PK = P(32) || root(16)`).
#[derive(Clone, Copy)]
pub struct VerifyingKey {
    bytes: [u8; VERIFYING_KEY_LEN],
}

impl VerifyingKey {
    /// Construct a `VerifyingKey` from its 48-byte canonical wire encoding (`P(32) || root(16)`).
    #[inline]
    pub fn from_bytes(bytes: &[u8; VERIFYING_KEY_LEN]) -> Self {
        ensure_init();
        Self { bytes: *bytes }
    }

    /// View the 48-byte canonical wire encoding (`P(32) || root(16)`).
    #[inline]
    pub fn as_bytes(&self) -> &[u8; VERIFYING_KEY_LEN] {
        &self.bytes
    }

    #[inline]
    pub(crate) fn from_parts(p: [u8; KEY_LEN], root: [u8; N]) -> Self {
        ensure_init();
        let mut bytes = [0u8; VERIFYING_KEY_LEN];
        bytes[..KEY_LEN].copy_from_slice(&p);
        bytes[KEY_LEN..].copy_from_slice(&root);
        Self { bytes }
    }

    #[inline]
    pub(crate) fn p(&self) -> &[u8; KEY_LEN] {
        self.bytes[..KEY_LEN].try_into().unwrap()
    }

    /// View the 16-byte layer-2 Merkle root (`PK[32..48]`).
    #[inline]
    pub fn root(&self) -> &[u8; N] {
        self.bytes[KEY_LEN..].try_into().unwrap()
    }

    #[inline]
    pub(crate) fn engine(&self, dispatch: Dispatch) -> HashEngine {
        HashEngine::new(*self.p(), dispatch)
    }

    #[inline]
    pub(crate) fn derive_k_msg(&self, r: &[u8; SALT_LEN]) -> [u8; 32] {
        self.engine(Dispatch::OnCore).compress_at(r, t_k_msg())
    }

    #[inline]
    pub(crate) fn finalize_h_msg(&self, d_msg: &[u8; 32]) -> [u8; 32] {
        self.engine(Dispatch::OnCore).compress_at(d_msg, t_h_msg_fin())
    }

    /// Verify a [`Signature`] over an in-memory `message`.
    #[inline]
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), InvalidSignature> {
        self.verify_bytes(message, &signature.0)
    }

    /// Verify a raw 6,656-byte wire signature over an in-memory `message`.
    pub fn verify_bytes(&self, message: &[u8], sig: &[u8; SIGNATURE_LEN]) -> Result<(), InvalidSignature> {
        let pub_eng = self.engine(Dispatch::OnCore);
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let k_msg = pub_eng.compress_at(&r, t_k_msg());
        let d_msg = hash_message_slice(&k_msg, message);
        let x = pub_eng.compress_at(&d_msg, t_h_msg_fin());
        if verify_core(&pub_eng, self.root(), &x, sig) { Ok(()) } else { Err(InvalidSignature) }
    }

    /// Verify a [`Signature`] over a streamed message in a single forward pass.
    pub fn verify_with<E>(&self, signature: &Signature, feed: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), E>) -> Result<(), VerifyError<E>> {
        let pub_eng = self.engine(Dispatch::OnCore);
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&signature.0[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let k_msg = pub_eng.compress_at(&r, t_k_msg());
        let (d_msg, _) = blincs_verify::__internal::hash_message_with(&k_msg, feed).map_err(VerifyError::Producer)?;
        let x = pub_eng.compress_at(&d_msg, t_h_msg_fin());
        if verify_core(&pub_eng, self.root(), &x, &signature.0) { Ok(()) } else { Err(VerifyError::InvalidSignature) }
    }

    /// Single-pass forward-streaming verification consuming a `6,656 B` wire signature
    /// monotonically via `read_exact` (zero full-signature buffer) while streaming the message
    /// into [`Sink`] (delegating to standalone `blincs_verify::VerifyingKey::verify_streaming`).
    ///
    /// Callback order: reads the 32-byte salt `R`, invokes `feed_message` once, then reads the
    /// remaining `6,624` signature bytes monotonically. It stops at byte `6,656` without probing
    /// for EOF; if the framing must contain only one signature, check for trailing bytes yourself.
    pub fn verify_streaming<R, M>(
        &self,
        read_exact: impl FnMut(&mut [u8]) -> Result<(), R>,
        feed_message: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), M>,
    ) -> Result<(), StreamVerifyError<R, M>> {
        blincs_verify::VerifyingKey::from_bytes(&self.bytes).verify_streaming(read_exact, feed_message)
    }
}

impl From<blincs_verify::VerifyingKey> for VerifyingKey {
    #[inline]
    fn from(vk: blincs_verify::VerifyingKey) -> Self {
        Self::from_bytes(vk.as_bytes())
    }
}

impl From<VerifyingKey> for blincs_verify::VerifyingKey {
    #[inline]
    fn from(vk: VerifyingKey) -> Self {
        blincs_verify::VerifyingKey::from_bytes(vk.as_bytes())
    }
}

/// Shared crash-only signature release policy for both `SigningKey` and `CompactSigningKey`:
/// runs `sign_once` (twice with buffer reset between passes and constant-time 32-byte BLAKE3
/// digest comparison under `glitch-hardening`, avoiding a second 6,656 B signature buffer)
/// followed by mandatory pre-release `verify_core`. Wipes `out` before panicking on any failure
/// so a rejected or faulted signature is never left behind in a caller-owned buffer.
#[inline]
pub(crate) fn finalize_signature(vk: &VerifyingKey, x: &[u8; 32], out: &mut [u8; SIGNATURE_LEN], sign_once: impl Fn(&mut [u8; SIGNATURE_LEN])) {
    sign_once(out);
    #[cfg(feature = "glitch-hardening")]
    {
        let digest1 = *blake3_servil_core::convenience::hash(core::hint::black_box(&out[..])).as_bytes();
        out.fill(0);
        let out_pass2 = core::hint::black_box(&mut *out);
        sign_once(out_pass2);
        let digest2 = *blake3_servil_core::convenience::hash(core::hint::black_box(&out_pass2[..])).as_bytes();
        if !crate::params::ct_eq_32(&digest1, &digest2) {
            out.fill(0);
            core::hint::black_box(&mut *out);
            panic!("BLINCS glitch-hardening: two signing passes disagreed");
        }
    }
    let pub_eng = vk.engine(Dispatch::OnCore);
    if !verify_core(&pub_eng, vk.root(), x, out) {
        out.fill(0);
        core::hint::black_box(&mut *out);
        panic!("BLINCS pre-release self-verify failed");
    }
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

/// Host BLINCS (`SLINCS-128[BLAKE3]`) signing key holding the indivisible 64-byte keypair
/// seed `(sk_seed || P)` and `512 KiB` cached top-layer Merkle tree (`h = 0..=14`).
#[cfg(feature = "std")]
#[derive(Clone)]
pub struct SigningKey {
    seed: [u8; SEED_LEN],
    sk: SecretKey,
    vk: VerifyingKey,
    top_cache: TopCache,
}

#[cfg(feature = "std")]
impl SigningKey {
    /// Generate a fresh `SigningKey` by drawing 64 fresh bytes `(sk_seed || P)` from `randomness`.
    ///
    /// **Crash-Only contract:** panics immediately if the OS CSPRNG reports an error.
    pub fn generate(randomness: &Randomness) -> Self {
        ensure_init();
        let seed = randomness.draw_for_keygen_64();
        Self::from_seed(&seed)
    }

    /// Deterministically derive a `SigningKey` (and build its `512 KiB` L2 cache) from an indivisible
    /// 64-byte keypair seed `(sk_seed || P)`.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        ensure_init();
        let (sk, p) = SecretKey::from_keypair_seed(seed);
        let top_cache = build_top_cache(&sk, p);
        let vk = VerifyingKey::from_parts(p, top_cache.root());
        Self { seed: *seed, sk, vk, top_cache }
    }

    /// The indivisible 64-byte keypair seed (`sk_seed(32) || P(32)`).
    #[inline]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 48-byte verifying key (`VerifyingKey = P(32) || root(16)`).
    #[inline]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.vk
    }

    /// Sign an in-memory `message` with hedged randomness from `randomness`.
    ///
    /// **Crash-Only contract:** signing panics immediately on an OS CSPRNG error, cache C1/C3
    /// mismatch, `glitch-hardening` pass mismatch, or pre-release `verify_core` mismatch. Build
    /// production signers with `panic = "abort"` and never wrap signing in `catch_unwind`.
    pub fn sign(&self, randomness: &Randomness, message: &[u8]) -> Signature {
        let opt_rand = randomness.draw();
        let (r, d_msg, x) = crate::content::derive_r_x_from_slice(&self.sk, &self.vk, &opt_rand, message);
        randomness.mix_entropy(&d_msg);
        self.sign_from_r_x(&r, &x)
    }

    /// Stream-sign a message provided by `feed` (`feed` is invoked twice and verified fail-closed
    /// under `K_salt` to reject concurrent stream mutation).
    ///
    /// The higher-ranked `for<'s>` callback bound prevents nested callbacks from swapping two
    /// sinks across independently scoped invocations, and the `Fn` bound (required because `feed`
    /// runs twice) prevents directly capturing a `&mut` reader across passes in safe Rust:
    ///
    /// ```compile_fail
    /// use blincs::{Randomness, SigningKey};
    ///
    /// fn cannot_swap(sk: &SigningKey, rng: &Randomness) {
    ///     let _ = sk.sign_with(rng, |outer| {
    ///         let _ = sk.sign_with(rng, |inner| {
    ///             std::mem::swap(outer, inner);
    ///             Ok::<(), std::io::Error>(())
    ///         });
    ///         Ok::<(), std::io::Error>(())
    ///     });
    /// }
    /// ```
    /// ```compile_fail
    /// use blincs::{Randomness, SigningKey};
    ///
    /// fn cannot_capture_mut_reader(sk: &SigningKey, rng: &Randomness, mut cursor: std::io::Cursor<&[u8]>) {
    ///     let _ = sk.sign_with(rng, |sink| {
    ///         std::io::copy(&mut cursor, sink)?;
    ///         Ok::<(), std::io::Error>(())
    ///     });
    /// }
    /// ```
    pub fn sign_with<E>(&self, randomness: &Randomness, feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>) -> Result<Signature, SignError<E>> {
        let opt_rand = randomness.draw();
        let (r, d_msg, x) = crate::content::derive_r_x_from_stream(&self.sk, &self.vk, &opt_rand, feed)?;
        randomness.mix_entropy(&d_msg);
        Ok(self.sign_from_r_x(&r, &x))
    }

    #[cfg(test)]
    pub(crate) fn sign_with_opt_rand(&self, opt_rand: &[u8; 32], message: &[u8]) -> Signature {
        let (r, _, x) = crate::content::derive_r_x_from_slice(&self.sk, &self.vk, opt_rand, message);
        self.sign_from_r_x(&r, &x)
    }

    fn sign_from_r_x(&self, r: &[u8; SALT_LEN], x: &[u8; 32]) -> Signature {
        let mut out = [0u8; SIGNATURE_LEN];
        finalize_signature(&self.vk, x, &mut out, |buf| self.sign_once(r, x, buf));
        Signature(out)
    }

    #[inline(never)]
    fn sign_once(&self, r: &[u8; SALT_LEN], x: &[u8; 32], out: &mut [u8; SIGNATURE_LEN]) {
        let sel = parse_selector(x);
        let coords = HtCoords::from_j(sel.j);
        out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);
        let val0 = fors_sign_host(&self.sk, &self.vk, coords.j, &sel.fors_idx, out);
        sign_hypertree_host(&self.sk, &self.vk, &self.top_cache, coords, &val0, out);
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey").field("verifying_key", &self.verifying_key()).finish_non_exhaustive()
    }
}
