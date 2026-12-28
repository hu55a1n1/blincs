> **Specification status:** [`BLINCS_SPEC.pdf` on `blincs-paper` `main`](https://github.com/servil-software-factory/blincs-paper/blob/main/BLINCS_SPEC.pdf) is **deprecated** (older `48 B` VK / `6,656 B` signature revision) and does **not** match this codebase. The **current BLINCS definition** implemented here (**Option 3 + Design X**) is in [**`servil-software-factory/blincs-paper#162`**](https://github.com/servil-software-factory/blincs-paper/issues/162) (starting at the [Option 3 decision update](https://github.com/servil-software-factory/blincs-paper/issues/162#issuecomment-8016152182) and [Design X lock](https://github.com/servil-software-factory/blincs-paper/issues/162#issuecomment-8018365011)), alongside the executable oracle [`reference/blincs.py`](reference/blincs.py) and [`test_vectors/`](test_vectors/README.md).

# BLINCS (`blincs` & `blincs-verify`)

This repository implements **BLINCS** (**Option 3 + Design X**, strictly Volatile-side signing with a unified `#![no_std]` verifier) in Rust. **SLINCS** is a framework for stateless post-quantum signatures, and **BLINCS** instantiates it with unmodified keyed BLAKE3 (`24`-byte verifying keys / 39-character lowercase RFC 4648 Base32, `5,972`-byte canonical Volatile `[10, 10, 14]` signatures, `515` short-message Verify compressions, and a `10^9`-signature per-key signing budget). For the current protocol definition see [`servil-software-factory/blincs-paper#162`](https://github.com/servil-software-factory/blincs-paper/issues/162) (the older PDFs on the [BLINCS portal](https://servil-software-factory.github.io/blincs-paper/) are superseded pending updated publication).

## Contract

What callers and operators may rely on — and what stays internal (full operator obligations and timing guarantees live in [`SECURITY.md`](SECURITY.md); wire format lives in [`blincs-paper#162`](https://github.com/servil-software-factory/blincs-paper/issues/162) and [`reference/blincs.py`](reference/blincs.py)):

- **Wire format & verification:** `VerifyingKey::verify` and `blincs-verify` fail closed (`Result<(), VerifyError>`) on every malformed header, context mismatch (`ctx.len() <= 255`), or invalid signature across `8 <= H <= 46`, with zero heap allocations and zero lookup tables.
- **Signing & fail-stop safety:** Every signing entry point runs mandatory pre-release `VerifyCore` before returning a signature. On an internal self-check or cache invariant failure, the process terminates immediately with zero fail-stop I/O (crash-only: `std::process::abort()` under `std`, trapping panic under `#![no_std]`). Streaming `sign_with` reads the input twice and returns `Err(SignError::StreamChanged)` if bytes or length change between passes; messages exceeding `u64::MAX` bytes panic immediately.
- **Caller obligations:** Authenticate `VerifyingKey` out-of-band, stay within `10^9` total signatures per key across all replicas, provision `blincs.salt` privately (or supply fresh 32-byte TRNG entropy to `CompactSigningKey`), and build production signers with `panic = "abort"` (see [`SECURITY.md`](SECURITY.md)).
- **What stays internal:** Pre-1.0 Rust APIs may evolve between minor releases; internal top-tree cache layouts (`TopCache`), private helper modules, and diagnostic error prose are internal implementation details rather than stable contracts.

## Rust API Terminology

| Rust type | Protocol object | Size / Role |
|---|---|---|
| `SigningKey` | Host wide-SIMD Volatile signing key | 32-byte master seed + 512 KiB RAM cache |
| `CompactSigningKey` | `#![no_std]` zero-alloc Volatile signing key | 32-byte master seed + 4 KiB external cache |
| `VerifyingKey` | Hashed verifying key (`H_VK`) | 24 bytes (39-char lowercase Base32) |
| `Signature` | Owned BLINCS wire signature | 5,972 bytes for canonical `[10, 10, 14]` |
| `Verifier` | Streaming single-pass verifier | Zero-alloc stack state (`std::io::Write` with `std`) |
| `quorum` | Weighted-threshold quorum & batch verifier | Generic `Threshold`, `WeightedKey`, `IndexedSignature` |

## Quick Start

A signing host keeps **two separate private files**:
1. **Your signing key seed** (32 bytes, from `sk.seed()`) — keep secret and back up with your other key material.
2. **A per-host randomness state file** (`blincs.salt`, 32 bytes, `0600` on Unix) — provision once with `Randomness::create`, then rotate on every process startup with `Randomness::initialize`.

```rust
use std::io::ErrorKind;
use blincs::{Randomness, SEED_LEN, Signature, SigningKey, VERIFYING_KEY_LEN, VerifyingKey};

fn open_randomness(path: &str) -> std::io::Result<Randomness> {
    match Randomness::create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    Randomness::initialize(path)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rng = open_randomness("/var/lib/myapp/blincs.salt")?;

    // First-time key generation: persist `saved_seed` privately, distribute `pinned_vk`.
    let sk = SigningKey::generate(&rng);
    let saved_seed: [u8; SEED_LEN] = *sk.seed();
    let pinned_vk: [u8; VERIFYING_KEY_LEN] = *sk.verifying_key().as_bytes();

    // On restart, reload the same signing key from its 32-byte master seed:
    let sk = SigningKey::from_seed(&saved_seed);

    // Sign an in-memory message with explicit context framing (0..=255 B ctx):
    let ctx = b"myapp-v1";
    let message = b"hello, world";
    let sig: Signature = sk.sign(&rng, ctx, message);

    // Verify against a pinned or authenticated VerifyingKey:
    let expected = VerifyingKey::from_bytes(pinned_vk);
    expected.verify(ctx, message, sig.as_bytes())?;
    Ok(())
}
```

## RustCrypto `signature` Traits

Turn on the Cargo feature `signature` of `blincs`, and add the crate `signature` 3 as a dependency of your crate.

With Cargo features `signature` and `std`, `VerifyingKey` implements `signature::Verifier<Signature>` and `Signature` implements `signature::SignatureEncoding`.

The trait path verifies with the empty context: `signature::Verifier::verify(&vk, message, &sig)` returns `Ok(())` exactly when `VerifyingKey::verify(&vk, b"", message, sig.as_bytes())` returns `Ok(())`. Sign with `ctx = b""` for a verifier on this path. Each protocol that uses one key on this path shares that one context domain.

The crate docs in [`src/lib.rs`](src/lib.rs) give the generic example, the name rule (`blincs::Verifier` and `signature::Verifier`) and the method-selection rule.

## Why `Randomness` Hedges the Platform CSPRNG

Host signing hedges the platform CSPRNG with an in-process BLAKE3 ratchet and a persistent seed file (`blincs.salt`), which strictly dominates relying on the platform CSPRNG alone and preserves full OS entropy whenever the platform CSPRNG is healthy. Read-only or bare-metal hosts with a hardware TRNG can instead pass caller-drawn 32-byte randomness via `#![no_std]` `CompactSigningKey::sign_into`. For the full logical-dominance argument and historical evidence, see the `Randomness` rationale in [`src/randomness.rs`](src/randomness.rs).

## Weighted Quorum & Batch Verification (`blincs::quorum` / `blincs_verify::quorum`)

The `quorum` module provides generic weighted-threshold verification (`Threshold::StrictTwoThirds`, `AtLeastTwoThirds`, `StrictMajority`, `AtLeast(NonZeroU128)`), upfront `O(1)` header/duplicate pre-screening, descending-weight scheduling, and dual-direction short-circuiting, alongside a fail-fast `verify_batch` helper and a `#![no_std]` zero-allocation `verify_quorum_no_alloc` entry point.

## Runtime Profile & Platforms

- **Memory:** Host `SigningKey` keeps a `512 KiB` rebuildable top-layer Merkle cache (`h = 0..=14`) plus reusable thread-local scratch. `VerifyingKey::verify` and `crates/blincs-verify` are stack-only (`0 B` heap, `0 B` lookup tables). `#![no_std]` `CompactSigningKey` uses `0 B` heap and a `4 KiB` external Flash cache (`COMPACT_CACHE_LEN`).
- **Streaming & `#![no_std]`:** `SigningKey::sign_with` calls the message closure twice and returns `Err(SignError::StreamChanged)` if the stream changes between passes; `VerifyingKey::verifier` returns a single-pass `Verifier` (`std::io::Write` under `std`).
- **Platforms:** Host (`std`): Linux (`x86_64`, `aarch64`, `riscv64`), macOS (`aarch64`), Windows (`x86_64`). `#![no_std]`: bare-metal `x86_64`, `aarch64`, `riscv64`, and Arm Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`).
- **Signing budget & fault hardening:** Rotate each key within **10^9 (one billion) signatures** across all replicas, and see [`SECURITY.md`](SECURITY.md) for randomness, `glitch-hardening`, and crash-only rules.

## Documentation

- [Current BLINCS Definition (`blincs-paper#162`)](https://github.com/servil-software-factory/blincs-paper/issues/162) — Option 3 + Design X specification thread ([`BLINCS_SPEC.pdf` on `main`](https://github.com/servil-software-factory/blincs-paper/blob/main/BLINCS_SPEC.pdf) and the [BLINCS portal](https://servil-software-factory.github.io/blincs-paper/) describe the deprecated earlier revision)
- [`reference/blincs.py`](reference/blincs.py) & [`test_vectors/README.md`](test_vectors/README.md) — executable Option 3 + Design X reference oracle and KATs
- [Live Benchmarks (`bench-sigs`)](https://servil-software-factory.github.io/bench-sigs/) — multi-host timings and Cortex-M footprint
- [`SECURITY.md`](SECURITY.md) — Rust operator obligations and timing contracts
- [`QUALITY.md`](QUALITY.md) — verification layers and planted-fault controls
