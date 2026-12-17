# BLINCS — Pre-release review

| Field | Value |
|---|---|
| Audit ID | `2026-12-17-post-simplify` |
| Candidate | `a8e4ac421c7611b7816747439b03ca69f9bbb8dd` |
| Partition | `p1-verifier-and-protocol-core` |
| Review method | Static inspection of supplied source excerpts |
| Status | **Incomplete — not a security clearance** |

I can review ordinary Rust correctness, compilation portability, API consistency, and non-security specification conformance. I can’t conduct targeted vulnerability discovery or provide exploit procedures against this specific cryptographic implementation.

Within the permitted scope, there is a concrete target-configuration compilation defect.

## P1-001 — ARM unit-test configuration references an unavailable function

**Severity:** Low — build correctness and test portability

**Location:** `crates/blincs-verify/src/lib.rs`

- `verify_wots_slice`
- `tests::arm_low_stack_wots_matches_wide_slice_path`

### Offending code

The wide verification helper is compiled exclusively for non-ARM test builds:

```rust
#[cfg(all(test, not(target_arch = "arm")))]
#[inline]
fn verify_wots_slice(
    pub_th: &TreeHasher,
    layer: u8,
    tree: u32,
    leaf: u16,
    digest: &[u8; N],
    wots_wire: &[u8],
) -> [u8; N] {
```

However, its caller has no corresponding architecture restriction:

```rust
#[test]
fn arm_low_stack_wots_matches_wide_slice_path() {
```

The test subsequently calls:

```rust
let wide = verify_wots_slice(&pub_th, 1, 1000, 123, &digest, &wire);
let low = verify_wots_slice_low_stack(&pub_th, 1, 1000, 123, &digest, &wire);
assert_eq!(wide, low);
```

### Concrete failure mode

1. Compile the verifier's unit-test configuration for a 32-bit ARM target supporting a Rust test harness.
2. Both `cfg(test)` and `cfg(target_arch = "arm")` evaluate to true.
3. The compiler excludes `verify_wots_slice` because its configuration requires `not(target_arch = "arm")`.
4. The compiler includes `arm_low_stack_wots_matches_wide_slice_path`.
5. The remaining call references an unavailable function, producing an unresolved-function compilation error (`E0425`).

This is a test-build defect, not evidence of a production verification failure. AArch64 is unaffected because Rust identifies it using the separate `aarch64` architecture value.

### Minimal defensive fix

Apply the architecture restriction to the differential test:

```diff
 #[cfg(test)]
 mod tests {
     use super::*;

+    #[cfg(not(target_arch = "arm"))]
     #[test]
     fn arm_low_stack_wots_matches_wide_slice_path() {
```

This preserves the existing wide-versus-low-stack comparison on supported hosts without requiring the wide implementation to be compiled on 32-bit ARM.

For actual ARM test coverage, retain a separate target-independent known-answer test using published conformance vectors.

---

## Review limitations

The supplied partition contains eight files. Several components explicitly named in the requested audit are not included:

| Requested component | Source availability |
|---|---|
| Standalone verifier | Supplied |
| Protocol parameters and hashing wrappers | Supplied |
| Host CNS coding implementation | Supplied |
| Streaming message derivation | Supplied |
| `src/randomness.rs` | Not supplied |
| `TopCache` validation implementation | Not supplied |
| `CompactSignet` implementation | Not supplied |
| `finalize_signed_imprint` | Not supplied |
| `tools/domain_sep.py` | Not supplied |
| Root workspace manifest and feature definitions | Not supplied |
| `blake3-servil-core` implementation | Not supplied |
| Normative `BLINCS_SPEC.pdf` | Referenced, not supplied |

Additionally, `SPEC.md` explicitly identifies itself as a CI contract containing two tables rather than the complete normative specification.

I have not executed Cargo builds, independently retrieved either Git commit, verified the stated BLAKE3 repository identifier, or run conformance vectors.

**Disposition:** One concrete build-portability defect identified. The requested `PASS — no concrete defects found.` disposition would not be justified.