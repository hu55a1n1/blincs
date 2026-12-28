# Contributing to `blincs` (`BLINCS`, Option 3 + Design X)

**`blincs`** implements **BLINCS** (Option 3 + Design X, strictly Volatile-side signing) stateless post-quantum digital signatures on standard BLAKE3, accompanied by standalone `#![no_std]` verifier crate `crates/blincs-verify` (including generic weighted quorum/batch verification in `blincs_verify::quorum`) and independent pure-Python reference `reference/blincs.py`, following the Servil Software Factory Manual ([Chapter 1: Philosophy](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md) and [Chapter 4: Causal Testing](https://github.com/servil-software-factory/.github/blob/main/manual/04-causal-testing.md)).

## Repository layout

```text
QUALITY.md              Verification layers, Causal Testing, and reproduction commands
SECURITY.md             Threat model, operational boundaries, and verified KAT digests
src/
  lib.rs                Public API (SigningKey, Signature, MalformedSignature, SignError, re-exports)
  params.rs             Option 3 + Design X parameters, host shape limits, SecretKey isolation
  content.rs            Context-framed keyed-BLAKE3 (HPRF / H_MSG) for slices & 2-pass streams
  few_time.rs           Unified binary FORS F2(11 x 2^12) signer (host wide-SIMD + compact streaming)
  one_time.rs           WOTS-MT (w=5, L=64, S=89) & hypertree signer, 512 KiB host TopCache
  compact.rs            Zero-allocation #![no_std] CompactSigningKey (4 KiB Flash cache h=7..=14)
  randomness.rs         Atomic 32-byte state file (create, initialize), OS CSPRNG FFI, fast-key-erasure ratchet
crates/
  blincs-verify/        Standalone #![no_std], #![forbid(unsafe_code)], zero-alloc verifier + generic quorum module
tests/
  integration.rs        End-to-end host, compact, streaming, randomness, and quorum tests
  kats_and_quorum.rs    All 6 Option 3 + Design X KATs, header negatives, exact u128 quorum & short-circuit proofs
  no_std_compact.rs     #![no_std] zero-alloc CompactSigningKey + VerifyingKey roundtrip test
reference/
  blake3.py             From-spec pure-Python BLAKE3 (35 official test vectors)
  blincs.py             Independent Python oracle for all 6 Option 3 + Design X KATs + negative tamper controls
test_vectors/           Checked-in canonical Option 3 + Design X KAT vectors (SHA-256 + BLAKE3 recorded)
tools/
  cargo_lock_hashsets.py BLAKE3 + SHA-256 hashset verification over Cargo.lock
  controls.py           Handcrafted planted-fault positive controls (executed inside a disposable copy)
  domain_sep.py         Static Design X domain, #![forbid(unsafe_code)], SecretKey & Volatile boundary check
  land.py               Exact-commit landing gate
bench/                  Standalone benchmark crate using bench-hashes' `clocks`
audits/                 Unedited cross-family review reports
```

## Engineering practices

- **Simplicity & immediate deletion:** prefer one clear mechanism with the fewest runtime cases and fewest new concepts. Finish changes in one landing and delete superseded code immediately.
- **Types carry their rules:** keep invariants behind private fields, checked constructors, and purpose-built newtypes so invalid states are unwriteable; fail stop in release builds on broken invariants.
- **Minimal audited `unsafe` / minimal third-party deps:** root `blincs` enforces `#![deny(unsafe_code)]` (allowing only the audited Linux `getrandom(2)` / macOS `getentropy(2)` / Windows `BCryptGenRandom` FFI wrapper in `src/randomness.rs`), while `crates/blincs-verify` enforces `#![forbid(unsafe_code)]`, with `[workspace.lints]` denying `unused_must_use`, `unreachable_patterns`, and `clippy::correctness`. In a build with default features, `blake3-servil-core` is the only direct third-party dependency of both crates. Opt-in Cargo feature `signature` adds the RustCrypto crate `signature` 3 to `blincs`. `crates/blincs-verify` depends on `blake3-servil-core` only.
- **Causal Testing (SSF Manual Ch. 2):** deterministic `RED -> GREEN` split checks via [`cargo-causal`](https://github.com/servil-software-factory/cargo-causal) plus single-round cross-family AI semantic fault planting (Rule 2) and handcrafted planted-fault controls (`tools/controls.py`). Declare a `Causal-Mode:` commit trailer (or PR-body line) when a commit is not a standard bug fix (`fix`, `api`, `perf`, `refactor`).
- **Terminology:** the algorithm is **BLINCS** (Option 3 + Design X); the crates are **`blincs`** and **`blincs-verify`**; the Rust types use standard cryptographic names: **`SigningKey`** / **`CompactSigningKey`**, **`VerifyingKey`** (24-byte `H_VK` / 39-char Base32), **`Signature`**, **`Verifier`**, **`SignError`**, **`VerifyError`**, **`Randomness`**, and generic weighted quorum types in **`quorum`** (`Threshold`, `WeightedKey`, `IndexedSignature`, `QuorumOutcome`).
- **Two hashes:** whenever recording or checking a file digest, record both SHA-256 and BLAKE3.
- **Measurement:** time changes with `bench/` or [`bench-sigs`](https://servil-software-factory.github.io/bench-sigs/) (`clocks`: wall time, core cycles, clock speed, and background load together) on quiet dedicated hardware.

## Gates before landing a commit

The landing gate also checks the separate `bench/` workspace with `cargo check --locked --manifest-path bench/Cargo.toml` (no measurements). When updating the core dependency, refresh both lockfiles. Install [`cargo-nextest`](https://nexte.st), then run:

```sh
python3 tools/land.py
cargo causal --base origin/main --locked
```
