# Changelog

All notable changes to `blincs` (`PID = 0x62`, pre-1.0 experimental) are documented in this file.

## Unreleased (`0.1.0`)

### Added
- Stateless post-quantum signature scheme **BLINCS** (`PID = 0x62`, suite `BLINCS-BLAKE3-q1e9-128-w4c72-f16a11-t4-7-7-14`) built on standard BLAKE3 (`blake3-servil-core`).
- Host SIMD `Signet` (`std`) and zero-allocation `#![no_std]` embedded `CompactSignet` with bit-for-bit identical keys and `6,728`-byte wire signatures (`Imprint`).
- Standalone `#![no_std]` zero-alloc `blincs-verify` crate, independent pure-Python reference oracle (`reference/blincs.py`), and canonical test vectors (`test_vectors/`).
- Opt-in `glitch-hardening` dual-pass signing check and fail-closed pre-release `verify_core` self-verification.

### Changed
- Standardized scheme naming on **BLINCS** across crate metadata, docs, and diagnostics.
- Upgraded `blake3-servil-core` dependency to `=0.20.0`.
- Extracted shared `SeedMaterial` and `finalize_signed_output` signing safety wrapper across `Signet` and `CompactSignet`.
- Pinned `.github/workflows/verify-tag.yml` to `@f952a7a5` (annotated-tag fix).
