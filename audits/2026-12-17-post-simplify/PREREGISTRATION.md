# Pre-Registration: 2026-12-17-post-simplify Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/blincs
- **Release:** `2026-12-17-post-simplify`
- **Base ref:** [`af3e4f93375447c8e58d27d600cf0bb6747d3464`](https://github.com/servil-software-factory/blincs/tree/af3e4f93375447c8e58d27d600cf0bb6747d3464)
- **Candidate commit:** [`a8e4ac421c7611b7816747439b03ca69f9bbb8dd`](https://github.com/servil-software-factory/blincs/tree/a8e4ac421c7611b7816747439b03ca69f9bbb8dd)
- **Canonical `git-bolt` BLAKE3 ID:** `5d720446b9f951e773b6eda95bef82da751fe449f2625312ea9f2d807dabab18`
- **Machine-readable manifest:** [`manifest.json`](manifest.json)
- **Locked prompt digests:** [`prompts.json`](prompts.json)

## Pre-Registered Models & Parameters
| Model ID | Max Tokens | Reasoning Budget / Effort | Reserved Output | Temperature |
|---|---:|---|---:|---|
| `anthropic/claude-fable-5.2` | `128,000` | `max_tokens=64,000` | `32,000` | `0.2` |
| `google/gemini-4-neon` | `256,000` | `effort=high` | `32,000` | `0.2` |
| `openai/gpt-6.3-astra` | `128,000` | `effort=high` | `32,000` | `0.2` |

## Deterministic Prompt Partitions
| Partition | Mode | Template | Bytes | SHA-256 | BLAKE3 |
|---|---|---|---:|---|---|
| `p1-verifier-and-protocol-core` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 84014 | `d0b17168f0a912769871b0f54918fe883ecbe4439ae2e4356e668901de71ecb5` | `875cc7d45cc277c336fa8e1b238cb35b8bf4c9705591d221240f2ec06eb38a2b` |
| `p2-signers-randomness-and-controls` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 97884 | `5e54135c251b6c18385fafe96380a7464a69a0d59c30cbbd1f2b709e0e5cac9d` | `f8e0dde8a81df23c80b4fd51459f03b0fa4194ce2306d8d2fd4d646277317683` |

## Exact Context Files per Partition
- **`p1-verifier-and-protocol-core`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/SPEC.md)
  - [`SECURITY.md`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/SECURITY.md)
  - [`crates/blincs-verify/Cargo.toml`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/crates/blincs-verify/Cargo.toml)
  - [`crates/blincs-verify/src/lib.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/crates/blincs-verify/src/lib.rs)
  - [`src/params.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/params.rs)
  - [`src/coding.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/coding.rs)
  - [`src/engine.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/engine.rs)
  - [`src/content.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/content.rs)
- **`p2-signers-randomness-and-controls`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/SPEC.md)
  - [`SECURITY.md`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/SECURITY.md)
  - [`Cargo.toml`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/Cargo.toml)
  - [`src/lib.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/lib.rs)
  - [`src/compact.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/compact.rs)
  - [`src/few_time.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/few_time.rs)
  - [`src/one_time.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/one_time.rs)
  - [`src/randomness.rs`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/src/randomness.rs)
  - [`tools/domain_sep.py`](https://github.com/servil-software-factory/blincs/blob/a8e4ac421c7611b7816747439b03ca69f9bbb8dd/tools/domain_sep.py)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release security, correctness, and specification-conformance audit of `blincs` (and its standalone `#![no_std]`, `#![forbid(unsafe_code)]` verifier crate `blincs-verify`), implementing the **BLINCS** (`SLINCS-128[BLAKE3]`) stateless hash-based signature scheme.

This audit targets the simplified post-#50 / post-#57 codebase (`{{RELEASE}}`, commit `{{CANDIDATE_COMMIT}}`) immediately after consolidating `blincs` onto single-owner `blincs-verify`, removing unused same-key batch verification, unifying internal Merkle/WOTS/PRF kernels, moving `#![no_std]` streaming `Sink` + `VerifyError` + symmetric `verify`/`verify_with`/`verify_streaming` into `blincs-verify`, replacing `CompactSignet::from_seed_and_id` with infallible `from_seed_and_root`, making `Signet::generate` and `Sink` `u64::MAX` overflow crash-only, and switching `glitch-hardening` to 32-byte BLAKE3 digest comparison with buffer zeroing between passes.

Target under review:
- Repository: {{REPOSITORY}}
- Audit ID: {{RELEASE}}
- Pre-simplification reference commit: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID (H1): {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Design Assumptions & Properties to Review
BLINCS (`SLINCS-128[BLAKE3]`) specifies a frozen 48 B verifying key (`P(32) || root(16)`), 64 B indivisible keypair seed (`sk_seed(32) || P(32)`), 6,656 B single-pass forward-streaming signature, 12 disjoint single-block keyed-BLAKE3 counter-tweak domains (`0x1..=0xC` in bits `[57:54]`, strictly reading only standard 32 B folded output bytes `0..32`), `WOTS-MT` (`w=5, L=64, S=89`, fixed bucket counts `(23, 14, 12, 9, 6)`, table-free CNS unranking in `blincs-verify` / ARM and L1D-tabled host unranking on non-ARM `std`), `16 x 2^11` FORS forest, `[8, 8, 14]` 3-layer hypertree, hardcoded 4-ary `QuadFold`, mandatory layer-2 cache validation (C1/C2/C3) + mandatory pre-release `verify_core`, two-pass `H_SALT` recheck on streamed signing, and a persisted-state + OS CSPRNG + fast-key-erasure BLAKE3 ratchet in `src/randomness.rs`.

Audit EVERY file in this partition carefully with fresh eyes — looking for concrete cryptographic, memory-safety, soundness, and operational defects across:

1. **Cryptographic & protocol soundness (`SPEC.md`):** Domain separation and counter-tweak bit-packing (any field overflow, wrap, aliasing, or secret-key domain misuse across `0x1..=0xC` and raw `H_SALT`/`H_MSG`), strict 32 B folded-output adherence, `WOTS-MT` CNS unranking and bucket partitioning parity across all verification/signing schedules (x86 32/32/16/9, AArch64 22/22/22/23, ARM/Cortex-M 16-chain low-stack, streaming), FORS/QuadFold/hypertree index & sibling-order bugs, constant-time root/digest/key comparison and side-channel boundaries on secret inputs.
2. **Memory safety, FFI & unsafe code (`src/randomness.rs`, `#![forbid(unsafe_code)]` in `blincs-verify`):** Every `unsafe` block and syscall wrapper (`getrandom`, `getentropy`, `BCryptGenRandom`, `O_NOFOLLOW`, `O_NONBLOCK`, `EINTR`/short-read handling, ABI/pointer/alignment/lifetime soundness on Linux, macOS, FreeBSD, Windows), panics/integer overflows/out-of-bounds slices on adversarial or malformed inputs, and feature-flag (`std`, `no_std`, `glitch-hardening`, `arm`/`aarch64`/`x86_64`) compilation or behavioral mismatches.
3. **Streaming & error-handling soundness:** `Sink` `u64` cumulative length overflow check (`checked_add`), two-pass `H_SALT` mutation detection in `derive_r_x_from_stream` / `hash_message_with_recheck`, single-pass exact-6,656 B consumption in `verify_streaming`, `StreamVerifyError::Reader(R)` vs `Message(M)` separation, and lifetime/re-entrancy hazards.
4. **Signer cache, fault-hardening & key-lifecycle security:** Layer-2 `TopCache` and `CompactSignet` `4 KiB` Flash cache validation (C1, C2, C3, `top_heap_slot` indexing), `finalize_signed_imprint` (`glitch-hardening` pass-1 32 B BLAKE3 digest + buffer reset + pass-2 32 B BLAKE3 digest + `ct_eq_32` + pre-release `verify_core`), secret key exposure (`Debug`, error strings), and `Randomness` persisted-file lifecycle (symlink/TOCTOU/permission checks, atomic staging/link/rename, `fork`/snapshot/concurrency hazards, ratchet counter exhaustion, backtracking resistance).
5. **Static checks & claim accuracy (`SECURITY.md`, `tools/domain_sep.py`):** Any gap between stated security guarantees in `SECURITY.md` and actual code behavior, or any flaw in `tools/domain_sep.py`'s regex/parsing that could let a domain collision or `SecretKey` boundary violation slip past CI.

### Output Format
- Focus strictly on **concrete, high-signal security, correctness, reliability, and spec-conformance defects** (skip purely cosmetic style nits).
- For each finding, provide:
  - **ID & Severity** (`Critical` / `High` / `Medium` / `Low`)
  - **Location** (exact file path, function/symbol, and quoting the offending code)
  - **Concrete Failure Mode** (step-by-step exploit, trigger, or edge case)
  - **Minimal Defensive Fix** (exact recommended change)
- If you find zero concrete defects in this partition, state `PASS — no concrete defects found.` clearly.

=== SOURCE FILES FOR PARTITION {{PARTITION_NAME}} ===
{{CONTEXT}}
```

## Reproduce Exact Prompts
Using [`servil-software-factory/.github/tools/audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py):
```sh
python3 audit_run.py build --manifest audits/2026-12-17-post-simplify/manifest.json --repo . --out-dir audits/2026-12-17-post-simplify
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.
