# BLINCS (`blincs` & `blincs-verify`)

This repository implements **BLINCS** in Rust. **SLINCS** is a framework for stateless post-quantum signatures, and **BLINCS** instantiates it with keyed BLAKE3 (48-byte verifying keys, 6,656-byte signatures, and 10^9 signatures per key). For the design rationale, normative specification, formal proofs, and benchmarks, see the [BLINCS portal](https://servil-software-factory.github.io/blincs-paper/).

## Rust API Terminology

| Rust type | Protocol object | Size |
|---|---|---|
| `SigningKey` | Signing key (derived from `sk_seed \|\| P`) | 64-byte seed |
| `VerifyingKey` | Verifying key (`VK = P \|\| root`) | 48 bytes |
| `Signature` | Signature | 6,656 bytes |

## Quick Start

A signing host keeps **two separate private files**:
1. **Your signing key seed** (64 bytes, from `publisher.seed()`) — keep secret and back up with your other key material.
2. **A per-host randomness state file** (`blincs.salt`, 32 bytes, `0600` on Unix) — provision once with `Randomness::create`, then rotate on every process startup with `Randomness::initialize`.

```rust
use std::io::ErrorKind;
use blincs::{Randomness, SEED_LEN, SIGNATURE_LEN, Signature, SigningKey, VERIFYING_KEY_LEN, VerifyingKey};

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
    let publisher = SigningKey::generate(&rng);
    let saved_seed: [u8; SEED_LEN] = *publisher.seed();
    let pinned_vk: [u8; VERIFYING_KEY_LEN] = *publisher.verifying_key().as_bytes();

    // On restart, reload the same signing key from its 64-byte seed:
    let publisher = SigningKey::from_seed(&saved_seed);

    // Sign an in-memory message (produces a 6,656-byte Signature):
    let message = b"hello, world";
    let wire = publisher.sign(&rng, message).as_bytes().to_vec();
    assert_eq!(wire.len(), SIGNATURE_LEN);

    // Verify against an expected VerifyingKey obtained from a pinned or authenticated channel:
    let expected = VerifyingKey::from_bytes(&pinned_vk);
    let wire_arr: &[u8; SIGNATURE_LEN] = wire.as_slice().try_into()?;
    let signature = Signature::from_bytes(wire_arr);
    expected.verify(message, &signature)?;
    Ok(())
}
```

## RustCrypto `signature` Traits

```toml
[dependencies]
blincs = { version = "0.1", features = ["signature"] }
signature = "3"
```

`blincs` enables the `rand_core` feature of `signature` for the build.

Opt-in Cargo feature `signature` gives `Verifier<Signature>` for `VerifyingKey`, `SignatureEncoding` for `Signature` and, together with `std`, `RandomizedSigner<Signature>` for `SigningKey`.

`RandomizedSigner` takes `opt_rand` from the caller's RNG and runs outside `Randomness`. `SigningKey::sign` with `Randomness` (Quick Start) is the recommended host path. Read the "Randomness and OS RNG failure" bullet of [`SECURITY.md`](SECURITY.md) before use; it also covers Cargo feature unification.

```rust
use signature::{RandomizedSigner, SignatureEncoding, Verifier, rand_core::CryptoRng};

fn sign_and_check<K, V, S>(key: &K, vk: &V, rng: &mut impl CryptoRng, message: &[u8]) -> Result<S, signature::Error>
where
    K: RandomizedSigner<S>,
    V: Verifier<S>,
    S: SignatureEncoding,
{
    let signature: S = key.try_sign_with_rng(rng, message)?;
    vk.verify(message, &signature)?;
    let bytes = signature.to_bytes();
    let decoded = S::try_from(bytes.as_ref()).map_err(|_| signature::Error::new())?;
    vk.verify(message, &decoded)?;
    Ok(decoded)
}
```

Method-call syntax on a concrete `VerifyingKey` selects the inherent `verify`, which returns `Result<(), InvalidSignature>`. Generic code bound on `V: Verifier<S>` selects the trait method, and concrete code selects it with `Verifier::verify(&vk, message, &signature)`.

## Runtime Profile & Platforms

- **Memory:** Host `SigningKey` keeps a `512 KiB` rebuildable layer-2 Merkle cache (`TopCache`, `h = 0..=14`) plus reusable thread-local scratch. `VerifyingKey::verify` and `crates/blincs-verify` are stack-only (`0 B` heap, `0 B` lookup tables). `#![no_std]` `CompactSigningKey` uses `0 B` heap and a `4 KiB` external Flash cache.
- **Streaming & `#![no_std]`:** `SigningKey::sign_with` calls the message closure twice and returns `Err(SignError::StreamChanged)` if the stream changes between passes; `VerifyingKey::verify_with` and `crates/blincs-verify` (`#![forbid(unsafe_code)]`) verify in one forward pass (`VerifyingKey::verify_streaming` needs `0 B` signature buffer).
- **Platforms:** Host (`std`): Linux (`x86_64`, `aarch64`, `riscv64`), macOS (`aarch64`), Windows (`x86_64`). `#![no_std]`: bare-metal `x86_64`, `aarch64`, `riscv64`, and Arm Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`).
- **Signing budget & fault hardening:** Rotate each key within **10^9 (one billion) signatures** across all replicas, and see [`SECURITY.md`](SECURITY.md) for randomness, `glitch-hardening`, and crash-only rules.

## Documentation

- [BLINCS Portal & Papers](https://servil-software-factory.github.io/blincs-paper/) — design rationale, normative specification, formal proofs, and comparison
- [Live Benchmarks (`bench-sigs`)](https://servil-software-factory.github.io/bench-sigs/) — multi-host timings and Cortex-M footprint
- [`SECURITY.md`](SECURITY.md) — Rust operator obligations and timing contracts
- [`QUALITY.md`](QUALITY.md) — verification layers and planted-fault controls
