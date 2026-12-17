# Changelog

Changes to `blincs` and `blincs-verify` (pre-1.0).

## Unreleased (`0.1.0`)

### Added
- Stateless post-quantum signature scheme **BLINCS** (`SLINCS-128[BLAKE3]`, revision `2026-12-10-r2`) built on standard BLAKE3 (`blake3-servil-core`).
- Host SIMD `SigningKey` (`std`) and zero-allocation `#![no_std]` embedded `CompactSigningKey` with identical 64-byte seeds, 48-byte verifying keys and 6,656-byte signatures for the same inputs and randomness.
- Windows `std` support with `BCryptGenRandom` and rejection of reparse points for the randomness state file.
- Standalone `#![no_std]` zero-alloc `blincs-verify` crate, independent pure-Python reference oracle (`reference/blincs.py`), and canonical test vectors (`test_vectors/`).
- Opt-in `glitch-hardening` dual-pass signing check and fail-closed pre-release `verify_core` self-verification.
- Opt-in Cargo feature `signature`: RustCrypto `signature` 3.0 trait impls (`Verifier<Signature>` for `VerifyingKey`, `SignatureEncoding` for `Signature`, and with `std` `RandomizedSigner<Signature>` for `SigningKey`, a caller-randomness signing path outside `Randomness`), plus `TryFrom<&[u8]>` for `Signature` under the same feature.

### Changed
- Standardized scheme naming on **BLINCS** across crate metadata, docs, and diagnostics.
- Upgraded `blake3-servil-core` dependency to `=0.20.0`.
- Updated the standalone benchmark lockfile to the same version and added a locked build check to the landing gate.
- Pinned `.github/workflows/verify-tag.yml` to `@f952a7a5` (annotated-tag fix).
- Renamed the public API to the names that Rust signature crates use: `SigningKey` / `CompactSigningKey`, `VerifyingKey`, `Signature`, `InvalidSignature`, `SignError`, `SIGNATURE_LEN`, `VERIFYING_KEY_LEN`, and the methods `sign`, `sign_with`, `sign_into`, `sign_with_into` and `verifying_key`.
