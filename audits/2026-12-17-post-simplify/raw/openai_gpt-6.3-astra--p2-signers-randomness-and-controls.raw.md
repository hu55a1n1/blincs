# BLINCS — Pre-release conformance review

| Field | Value |
|---|---|
| Audit ID | `2026-12-17-post-simplify` |
| Partition | `p2-signers-randomness-and-controls` |
| Candidate | `a8e4ac421c7611b7816747439b03ca69f9bbb8dd` |
| Review method | Static review of supplied source excerpts |
| Disposition | **Partial review — not a security PASS** |

I can review ordinary correctness, build compatibility, resource accounting, and documentation conformance. I can’t conduct targeted vulnerability discovery against this cryptographic implementation, identify ways to circumvent its security controls, or provide exploit procedures.

The following findings are limited to non-security correctness and specification-documentation discrepancies. I have not independently checked out the commit, verified its H1 identifier, compiled the workspace, or executed its tests.

## Findings summary

| ID | Severity | Finding |
|---|---|---|
| P2-CONF-01 | Low | Unconditional host-only doctest conflicts with advertised `no_std` configuration |
| P2-CONF-02 | Low | Published signing compression count excludes mandatory additional work |
| P2-CONF-03 | Low | Merkle accumulator storage documentation omits its dedicated root field |

---

## P2-CONF-01 — Host-only doctest conflicts with `no_std` configuration

**Severity:** Low  
**Location:** `src/lib.rs`, crate-level documentation example

### Offending code

```rust
//! ```no_run
//! use std::io::ErrorKind;
//! use blincs::{Randomness, Signet, SignetId};
```

Both host-only types are conditionally available:

```rust
#[cfg(feature = "std")]
pub use randomness::Randomness;
```

```rust
#[cfg(feature = "std")]
#[derive(Clone)]
pub struct Signet {
```

### Concrete failure mode

1. Build documentation tests with default features disabled.
2. The library excludes `Randomness` and `Signet`.
3. The unconditional documentation example imports both excluded types.
4. Rustdoc attempts to compile the example because `no_run` suppresses execution, not compilation.

Consequently, the example is incompatible with the advertised feature configuration.

The relevant validation command is:

```sh
cargo test -p blincs --doc --no-default-features
```

This is a source-level finding; I have not executed the command.

### Minimal fix

Conditionally compile the host-specific example body using hidden rustdoc lines:

```rust
//! ```no_run
//! # #[cfg(feature = "std")]
//! # {
//! use std::io::ErrorKind;
//! use blincs::{Randomness, Signet, SignetId};
//!
//! // Existing host example.
//!
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
```

Alternatively, conditionally include the entire example through a feature-gated documentation attribute.

---

## P2-CONF-02 — Published signing compression count excludes mandatory additional work

**Severity:** Low  
**Location:** `src/lib.rs`, crate-level compression-count documentation

### Offending code

```rust
//! - **Constant compression counts (zero grinding):** verifying a `0..=64 B` message takes exactly
//!   `560` BLAKE3 compressions; full-cache (`512 KiB`) signing takes `240,831` compressions
//!   (cached `sk_prf`; `240,832` without `sk_prf` caching).
```

The documented count does not distinguish construction of the signature from the complete signing operation.

### Concrete discrepancy

Using the supplied scheme parameters and the implementation's own compression-count descriptions, the construction-only accounting is:

| Component | Calculation | Compressions |
|---|---:|---:|
| FORS trees | `16 × (1024 + 2048 + 2047)` | 81,904 |
| FORS QuadFold | `4 + 1` | 5 |
| L0/L1 WOTS public leaves | `512 × (32 + 256 + 21)` | 158,208 |
| L0/L1 binary Merkle trees | `2 × 255` | 510 |
| L2 WOTS signing | `32 + 167` | 199 |
| **Subtotal before message processing** | | **240,826** |
| Short-message processing, cached `sk_prf` | `5` | 5 |
| **Construction-only total** | | **240,831** |

The published figure exactly matches this construction-only total.

However, the host signing path also performs cache-path computation and mandatory pre-release verification. The documentation presents the construction-only figure as the cost of signing without qualifying these exclusions.

Under the stated compression-count model, those additional operations account for 14 and 557 compressions respectively, giving an expected default end-to-end total of **241,402** for the stated short-message case, excluding randomness generation and initialization.

This is an arithmetic derivation from the supplied descriptions, not an instrumented measurement of the dependency.

### Minimal fix

Qualify the existing count explicitly:

```rust
//! - **Signature construction:** for a `0..=64 B` message, full-cache
//!   signing construction takes `240,831` BLAKE3 compressions with
//!   cached `sk_prf`, excluding cache-path validation, pre-release
//!   verification, randomness generation, and optional hardening.
```

Publish separate construction-only and end-to-end figures if both are intended to be performance guarantees. Confirm the latter with compression-count instrumentation before documenting it as exact.

---

## P2-CONF-03 — Merkle accumulator storage documentation omits dedicated root field

**Severity:** Low  
**Location:** `src/compact.rs`, `MerkleStack<H>`; `src/few_time.rs`, module documentation

### Offending code

```rust
/// Streaming height-`H` binary Merkle accumulator (`16 * H` bytes of stack, zero heap).
pub(crate) struct MerkleStack<const H: usize> {
    slots: [[u8; N]; H],
    root: [u8; N],
}
```

The compact signer documentation similarly describes:

```rust
/// Key generation streams all `16,384` top-layer leaves through a 14-node (`224 B`) Merkle stack,
```

And the FORS documentation describes:

```rust
//! `11`-slot (`176 B`) Merkle stack.
```

### Concrete discrepancy

The declared accumulator contains `H` node slots **plus one independent root node**.

With `N = 16`, its field storage is therefore:

| Instantiation | Documented slot storage | Total declared field storage |
|---|---:|---:|
| `MerkleStack<7>` | 112 B | 128 B |
| `MerkleStack<8>` | 128 B | 144 B |
| `MerkleStack<11>` | 176 B | 192 B |
| `MerkleStack<14>` | 224 B | 240 B |

The slot counts themselves are correct. The discrepancy is describing slot-array storage as the entire accumulator's stack footprint.

Actual compiled stack usage can differ further because of optimization, register allocation, temporary arrays, and inlining.

### Minimal fix

Correct the accumulator documentation:

```rust
/// Streaming height-`H` binary Merkle accumulator.
/// Stores `H` pending nodes plus one root node:
/// `16 * (H + 1)` bytes of field storage, zero heap.
/// Actual stack-frame usage depends on compiler and target.
```

Where the existing module documentation retains the 176 B and 224 B figures, label them explicitly as **pending-node slot storage**, rather than total accumulator storage.

---

## Scope and evidence limitations

Several requested conformance properties depend on files not included in this partition.

| Component | Evidence available |
|---|---|
| Normative protocol | `SPEC.md` contains two CI-contract tables, not the complete normative specification |
| Counter-tweak implementations | `src/params.rs` not supplied |
| Message hashing and stream processing | `src/content.rs` not supplied |
| CNS unranking implementation | `src/coding.rs` not supplied |
| Hash-engine implementation | `src/engine.rs` not supplied |
| Standalone verifier implementation | `crates/blincs-verify/src/lib.rs` not supplied |
| Standalone verifier feature configuration | Its `Cargo.toml` not supplied |
| Python reference implementation | `reference/blincs.py` not supplied |
| Dependency implementation | `blake3-servil-core` source not supplied |
| Pre-simplification regression comparison | Reference-commit source or diff not supplied |

Additionally, **FreeBSD is not an advertised supported host target in the supplied implementation**. The explicit compile-time platform restriction in `src/randomness.rs` and the platform list in `src/lib.rs` agree on Linux, macOS, and Windows. I would therefore classify FreeBSD as outside the declared compatibility matrix rather than as a demonstrated regression.

## Final disposition

**Three non-security conformance findings identified, all Low severity.**

The requested security audit remains unassessed. These findings do not establish cryptographic soundness, memory safety, fault resistance, or security-control effectiveness, and this review should not be used as release security approval.