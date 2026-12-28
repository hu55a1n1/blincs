> **Specification status:** [`BLINCS_SPEC.pdf` on `blincs-paper` `main`](https://github.com/servil-software-factory/blincs-paper/blob/main/BLINCS_SPEC.pdf) is **deprecated** (older `48 B` VK / `6,656 B` signature revision). The **current BLINCS definition** implemented here (**Option 3 + Design X**) is in [**`servil-software-factory/blincs-paper#162`**](https://github.com/servil-software-factory/blincs-paper/issues/162) (starting at the [Option 3 decision update](https://github.com/servil-software-factory/blincs-paper/issues/162#issuecomment-8016152182) and [Design X lock](https://github.com/servil-software-factory/blincs-paper/issues/162#issuecomment-8018365011)).

# How we check `blincs`

`blincs` implements **BLINCS** (**Option 3 + Design X**, strictly Volatile-side signing; [current definition (`blincs-paper#162`)](https://github.com/servil-software-factory/blincs-paper/issues/162), executable oracle in [`reference/blincs.py`](reference/blincs.py), canonical KATs in [`test_vectors/`](test_vectors/README.md)) on top of a single third-party runtime dependency: `blake3-servil-core`. The companion verifier crate `crates/blincs-verify` is `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation, and lookup-table-free across `x86_64`, `aarch64`, `riscv64`, and Arm Cortex-M33/M55.

Verification fails closed (`Result<(), VerifyError>`). Signing verifies every generated signature before returning it; if an internal self-check or cache invariant fails, execution aborts immediately (`std::process::abort()` under `std`, panic/trap under `#![no_std]`) rather than returning a damaged signature or continuing under corrupted state.

## Run the checks

Install [`cargo-nextest`](https://nexte.st), then run the landing gate and causal check:

```sh
python3 tools/land.py
cargo causal --base origin/main --locked
```

Linux CI runs the full landing gate, Python oracle, planted-fault controls, and `cargo-causal`. macOS and Windows x86-64 CI also exercise native randomness APIs, workspace tests (default and `glitch-hardening`), `#![no_std]` builds, and doctests.

## What we check, and where each check stops

| Layer | How we check it | Where it stops |
|---|---|---|
| Specification conformance | Rust integration suites (`tests/integration.rs`, `tests/kats_and_quorum.rs`, `tests/no_std_compact.rs`) and the independent pure-Python oracle [`reference/blincs.py`](reference/blincs.py) (on top of [`reference/blake3.py`](reference/blake3.py), verified against all 35 official BLAKE3 test vectors) verify all 6 canonical Option 3 + Design X KATs across `8 <= H <= 46` plus bit-flip, header, `e_hi`, Base32, and context tamper cases. | Cryptographic assumptions of BLINCS and BLAKE3. |
| Domain separation & Volatile boundary | [`tools/domain_sep.py`](tools/domain_sep.py) verifies all 4 `Randomness` ratchet contexts, all 10 Design X tweak constructors, active `#![forbid(unsafe_code)]` in `crates/blincs-verify`, `SecretKey` isolation inside `src/params.rs`, and the strictly Volatile-only boundary. | Static checks on source structure; runtime behavior is covered by tests and proofs. |
| Memory safety & minimal supply chain | Root `blincs` enforces `#![deny(unsafe_code)]` (allowing only the OS CSPRNG FFI wrapper in `src/randomness.rs`); `crates/blincs-verify` enforces `#![forbid(unsafe_code)]`; `cargo-deny`, `cargo-vet`, and dual SHA-256 + BLAKE3 lockfile hashsets (`tools/cargo_lock_hashsets.py`) lock down `blake3-servil-core` and the opt-in `signature` crate; Cortex-M33 and Cortex-M55 bare-metal release builds run in CI. | The Rust compiler, OS CSPRNG syscalls, and standard-library destructors. |
| Quorum, allocations & planted faults | Integration and unit tests check upfront header validation, exact `u128` quorum arithmetic (up to `u128::MAX`) against an exhaustive `2^6` oracle across all 4 `Threshold` modes, steady-state zero-scratch-allocation signing and zero-allocation `verify_batch` (`tests/sign_allocs.rs`), host/`CompactSigningKey` bit-exact parity, and `Randomness` state-file guards (rotation, no-overwrite `create`, exact 32-byte length, Unix `O_NOFOLLOW`/`O_NONBLOCK`/hardlink/mode checks, and the Windows reparse-attribute rejection predicate). [`tools/controls.py`](tools/controls.py) defines 19 planted faults (15 cross-platform, 3 Unix-only, and 1 x86_64/aarch64-only) in a disposable copy and confirms each active mutant compiles and fails its designated test assertion. | Code paths and schedules outside the tests and planted controls; rotation atomicity and live Windows reparse-point filesystem calls are not directly exercised by tests. |
| Pre-release self-check & glitch hardening | `CompactSigningKey::from_seed_and_cache` verifies sentinel `cache[0]`, all 127 internal upper-tree Merkle links (`h = 8..=14`), and root commitment `H_VK` at load time; every signing entry point runs mandatory `VerifyCore` before releasing a signature, aborting immediately with zero fail-stop I/O on any mismatch ([Manual Chapter 3: Crash-only fault handling](https://github.com/servil-software-factory/.github/blob/main/manual/03-crash-only.md)). Opt-in `glitch-hardening` runs two independent tree-signing passes and compares outputs in constant time before `VerifyCore`. | Faults occurring inside `H_MSG` before `VerifyCore` are not re-hashed by an extra message pass; production callers should build with `panic = "abort"` and treat abnormally terminated output buffers as unspecified. |
| BLAKE3 proofs & silicon benchmarks | `blake3-servil-core` proves assembled compression kernels against `c2sp/BLAKE3/` via Z3 across x86-64, AArch64 (NEON/SME2), RISC-V, and Arm Cortex-M ([proof scope](https://github.com/servil-software-factory/BLAKE3/blob/next/tools/verify/README.md)) and verifies core Rust API wrappers in Lean 4.36.0 ([Rust-to-C2SP API proof scope](https://github.com/servil-software-factory/BLAKE3/blob/next/tools/verify/api/README.md)). [`bench-sigs`](https://servil-software-factory.github.io/bench-sigs/) and `bench/` measure wall time, cycles, frequency, and host load on dedicated silicon. | Symbolic ISA models, compiler/toolchain codegen outside proved kernels, and hardware outside the measured hosts. |
| Correctness & security audits | Every change goes through independent cross-family AI review; before releases, multiple independent model families run [simplicity](https://github.com/servil-software-factory/.github/blob/main/manual/simplicity-audit-prompt.md) and [pre-registered security audits](https://github.com/servil-software-factory/.github/blob/main/manual/07-preregistered-audits.md) with prompts, target commits, and unedited transcripts published (see [`audits/2026-12-17-post-simplify/REPORT.md`](audits/2026-12-17-post-simplify/REPORT.md)). | What the models notice with those prompts; audits work alongside tests, planted faults, and formal proofs. |

## How we work

The Servil Software Factory Manual explains the methods behind this page:

1. [Philosophy](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md)
2. [Contracts, modes, and shifting obligation to callers](https://github.com/servil-software-factory/.github/blob/main/manual/02-contracts-and-caller-obligations.md)
3. [Crash-only fault handling](https://github.com/servil-software-factory/.github/blob/main/manual/03-crash-only.md)
4. [Causal testing](https://github.com/servil-software-factory/.github/blob/main/manual/04-causal-testing.md)
5. [Supply chain](https://github.com/servil-software-factory/.github/blob/main/manual/05-supply-chain.md)
6. [Compiler checks and lints](https://github.com/servil-software-factory/.github/blob/main/manual/06-compiler-checks-and-lints.md)
7. [Pre-registered audits](https://github.com/servil-software-factory/.github/blob/main/manual/07-preregistered-audits.md)
8. [Formal verification](https://github.com/servil-software-factory/.github/blob/main/manual/08-formal-verification.md)
