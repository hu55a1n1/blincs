# Contributing to `blincs` (`BLINCS`, `SLINCS-128[BLAKE3]`)

**`blincs`** implements **BLINCS** (`SLINCS-128[BLAKE3]`, rev `2026-12-10-r2`) stateless post-quantum digital signatures on standard BLAKE3, accompanied by standalone `#![no_std]` verifier crate `crates/blincs-verify` and independent pure-Python reference `reference/blincs.py`, following the Servil Software Factory Manual ([Chapter 1: Philosophy, Strategy, Style](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md) and [Chapter 2: Causal Testing](https://github.com/servil-software-factory/.github/blob/main/manual/02-causal-testing.md)).

## Repository layout

```text
QUALITY.md              Verification layers, Causal Testing, and reproduction commands
SECURITY.md             Threat model, operational boundaries, and verified KAT digests
src/
  lib.rs                Public API (SigningKey, VerifyingKey, Signature, Sink, InvalidSignature, VerifyError, SignError)
  params.rs             Suite constants (SLINCS-128[BLAKE3]), 12 counter-tweak domains (0x1..=0xC), SecretKey, PublicKey
  engine.rs             Internal BLAKE3 engine wrapping blake3-servil-core counter-tweak primitives
  coding.rs             Zero-table WOTS-MT (w=5, L=64, S=89) combinadic unranking and selector codec
  content.rs            Raw keyed-BLAKE3 message hashing (K_MSG, H_MSG, H_MSG_FIN) for slices & streaming Sink
  few_time.rs           16×2^11 FORS forest signer (silicon-tuned host + 4-leaf compact) and 4-ary QuadFold16
  one_time.rs           3-layer [8,8,14] hypertree, 512 KiB host TopCache (h=0..=14), ping-pong verify_core
  compact.rs            Zero-allocation #![no_std] CompactSigningKey (4 KiB Flash cache h=7..=14)
  randomness.rs         Atomic 32-byte state file (create, initialize), OS CSPRNG FFI, and fast-key-erasure ratcheting opt_rand
  test.rs               Domain separation, host/compact KAT parity, tamper, streaming and low-stack path equivalence
crates/
  blincs-verify/        Standalone #![no_std], #![forbid(unsafe_code)], zero-alloc, zero-table verifier (slice + streaming)
tests/
  integration.rs        Public API tests and cross-crate blincs / blincs-verify verification
reference/
  blake3.py             From-spec pure-Python BLAKE3 (35 official test vectors including 64 B / 128 B XOF)
  blincs.py             Python oracle for 14 domain, 5 chunk, 1 WOTS-MT and 3 end-to-end vectors plus 87 negatives
test_vectors/           Checked-in canonical 6,656-byte BLINCS (SLINCS-128[BLAKE3]) KAT vectors (SHA-256 + BLAKE3 recorded)
tools/
  cargo_lock_hashsets.py BLAKE3 + SHA-256 hashset verification over Cargo.lock
  controls.py           Handcrafted planted-fault positive controls (executed inside a disposable copy)
  domain_sep.py         Static SPEC-table & key-role boundary check (12 DOM_* 0x1..=0xC)
  land.py               Exact-commit landing gate
bench/                  Standalone benchmark crate using bench-hashes' `clocks`
audits/                 Unedited cross-family review reports
```

## Engineering practices

- **Simplicity & immediate deletion:** prefer one clear mechanism with the fewest runtime cases and fewest new concepts. Finish changes in one landing and delete superseded code immediately.
- **Types carry their rules:** keep invariants behind private fields, checked constructors, and purpose-built newtypes so invalid states are unwriteable; fail stop in release builds on broken invariants.
- **Crash-only:** zero explicit `Drop` implementations and no shutdown hooks; verification uses only stack buffers (zero heap allocation, zero lookup tables).
- **Minimal audited `unsafe` / zero default third-party deps:** root `blincs` enforces `#![deny(unsafe_code)]` (allowing only the audited Linux `getrandom(2)` / macOS `getentropy(2)` / Windows `BCryptGenRandom` FFI wrapper in `src/randomness.rs`), while `crates/blincs-verify` enforces `#![forbid(unsafe_code)]`, with `[workspace.lints]` denying `unused_must_use`, `unreachable_patterns`, and `clippy::correctness`. In a build with default features, `blake3-servil-core` is the only third-party dependency of both crates. Opt-in Cargo feature `signature` adds RustCrypto `signature` 3.0 and its one dependency `rand_core` to `blincs`. Cargo enables the feature for the whole build when one dependent asks for it. `crates/blincs-verify` depends on `blake3-servil-core` only.
- **Causal Testing (SSF Manual Ch. 2):** deterministic `RED -> GREEN` split checks via [`cargo-causal`](https://github.com/servil-software-factory/cargo-causal) plus single-round cross-family AI semantic fault planting (Rule 2) and handcrafted planted-fault controls (`tools/controls.py`). Declare a `Causal-Mode:` commit trailer (or PR-body line) when a commit is not a standard bug fix (`fix`, `api`, `perf`, `refactor`).
- **Terminology:** the algorithm is **BLINCS** (`SLINCS-128[BLAKE3]`, rev `2026-12-10-r2`); the crates are **`blincs`** and **`blincs-verify`**; the Rust types are **`SigningKey`** / **`CompactSigningKey`** (signing key), **`VerifyingKey`** (48-byte verifying key `P || root`), **`Signature`** (6,656-byte signature), **`Sink`**, and **`Randomness`**.
- **Two hashes:** whenever recording or checking a file digest, record both SHA-256 and BLAKE3.
- **Measurement:** time changes with `bench/` or [`bench-sigs`](https://github.com/servil-software-factory/bench-sigs) (`clocks`: wall time, core cycles, clock speed, empirical p99 Sign, and background load together) on quiet dedicated hardware.

## Gates before landing a commit

The landing gate also checks the separate `bench/` workspace with `cargo check --locked --manifest-path bench/Cargo.toml` (no measurements). When updating the core dependency, refresh both lockfiles. Install [`cargo-nextest`](https://nexte.st), then run:

```sh
python3 tools/land.py
cargo causal --base origin/main --locked
```
