# Audit 2026-12-17-post-simplify — partition p1-verifier-and-protocol-core

**Verdict: no Critical, High, or Medium defects found; five Low findings (one compile break in tests, four hardening or claim-accuracy gaps).** Nothing was compiled or run; this is a source-level review, and all arithmetic below was done by hand.

Three things limit this verdict:
- `tools/domain_sep.py` and `src/randomness.rs` were not in the partition, so items 2 (FFI/unsafe), most of 4 (cache, `finalize_signed_imprint`, `Randomness` lifecycle), and the tool half of 5 are not covered.
- `blake3-servil-core` internals are assumed: the level-counter schedule of `compress_merkle_path(s)_trunc16`, the equivalence of `compress_at(m, 0)` to the standard keyed hash, and the constant-time `Hash::eq`.
- The signer's callers of the tweak functions and PRF ranges are outside this partition.

## Findings

### P1-01 — Low — `blincs-verify` unit tests do not compile on 32-bit ARM

**Location:** `crates/blincs-verify/src/lib.rs`, `verify_wots_slice` and `tests::arm_low_stack_wots_matches_wide_slice_path`.

```rust
#[cfg(all(test, not(target_arch = "arm")))]
fn verify_wots_slice(...)
...
#[test]
fn arm_low_stack_wots_matches_wide_slice_path() {
    ...
    let wide = verify_wots_slice(&pub_th, 1, 1000, 123, &digest, &wire);
```

**Failure mode:**
1. The helper is compiled out on `target_arch = "arm"`, but the test that calls it is not gated.
2. `cargo test -p blincs-verify --target armv7-…` or `thumbv7em-…` fails with E0425, so no unit test in the crate can run on ARM.
3. The ARM-only code is therefore never exercised by this crate's own tests on any target. That code is the runtime-loop CNS variant in `wots_mt_unrank_masks` and the ARM arm of `verify_slice_from_x`.
4. The host parity test does not close the gap, because it runs both paths over the same macro-variant masks.

**Fix:**
- Gate the parity test with `#[cfg(not(target_arch = "arm"))]`.
- Factor the ARM loop variant into an always-compiled function (`#[cfg(any(target_arch = "arm", test))]`).
- Add a host test that compares the loop variant against the macro variant, and against `coding::wots_mt_unrank_masks_fast`, over random and edge digests (all-zero, all-`0xFF`, each rank at its maximum).

### P1-02 — Low — Compile-time tweak checks cannot detect field overlap or domain aliasing

**Location:** `src/params.rs`, the `const _` block; `SecretKey::fill_dual_prf`; `src/engine.rs`, `compress_chains_16`.

```rust
assert!(t_wots_chain(2, (1u32 << 22) - 1, 16_383, 63, 3) < MAX_STD_XOF_COUNTER);
...
assert!(steps <= u32::from(WOTS_STEPS));
```

**Failure mode:**
1. Every assert only checks `t < 2^58`. Any domain nibble `0x0..=0xF` satisfies that, so the checks pass for every field layout that does not carry past bit 57.
2. A future shift typo that overlaps two fields, or carries a field into bits `[57:54]` and so aliases another domain, still compiles.
3. The constructors take `u8`/`u16`/`u32` arguments wider than their fields, with no mask or `debug_assert`.
4. `fill_dual_prf` does not check that `start_t + pairs.len()` stays inside the intended field.
5. `compress_chains_16` checks `steps <= 4` but not `start_step + steps <= 4`. A chain started at step 2 and advanced 3 steps would silently use chain `c+1`'s step-0 tweak.

Today's shifts and the verifier's call sites are correct; this is a missing guard, not a live collision.

**Fix:** In the `const` block (or in `blincs-verify`, where `DOM_*` are private), assert for each constructor that:
- `t(max…) >> 54 == DOM_X`;
- `t(max_a, 0, …) & t(0, max_b, …) == 0` for each pair of fields.

Add `debug_assert!((ctr & 3) + steps <= 4)` per lane in `compress_chains_16`, and an end-of-range check in `fill_dual_prf`.

### P1-03 — Low — "~1 KiB stack" claim for `verify_streaming` is understated

**Location:** `crates/blincs-verify/src/lib.rs`, module doc ("~1 KiB stack for Cortex-M33/M55") and `stream_wots_layer`.

**Failure mode:**
1. `stream_wots_layer` alone holds 1,072 B of locals: `v` 64, `mid4` 64, `grp` 256, `step_in` 256, `step_ctr` 128, `step_idx` 16, `step_out` 256, `q_ctr` 32.
2. The live `verify_streaming` frame adds roughly 300 B or more, before any BLAKE3 kernel frame.
3. The earlier `hash_message_with` frame holds a `convenience::Hasher` of unknown size, which may be the real peak.
4. An integrator who sizes a Cortex-M stack from the doc figure can overflow it, which on MPU-less parts means silent memory corruption.

**Fix:** Measure with `-Z emit-stack-sizes` or `cargo-call-stack` on `thumbv8m.main` and publish the measured peak. Optionally reuse `step_in`/`step_out` ping-pong to save 256 B.

### P1-04 — Low — `SECURITY.md` overstates how secret bytes are handled

**Location:** `SECURITY.md` ("Secret bytes are copied or hashed only by `blake3-servil-core`"; "Memory retention"), against `src/params.rs`.

```rust
sk_seed.copy_from_slice(&keypair_seed[..KEY_LEN]);
HashEngine::new(self.sk_seed, dispatch)
HashEngine::new(self.sk_prf, Dispatch::OnCore)
```

**Failure mode:**
1. Rust code copies `sk_seed` and `sk_prf` by value on every PRF and salt call.
2. Each call builds a fresh keyed `TreeHasher` in a transient frame, and nothing erases it.
3. `K_salt` is likewise copied into `convenience::Hasher` frames inside `blincs-verify`.
4. Key material therefore persists in dead stack frames, which is beyond the three retention locations the document lists.

These copies are constant-time; the problem is the accuracy of the claim, not a timing leak.

**Fix:** Reword the claim to "secret-dependent branches and indices occur only in…" and mention transient stack copies under Memory retention. Alternatively, hold one prepared engine per key inside `SecretKey` and pass keys by reference.

### P1-05 — Low — Single-owner claim is not fully true

**Location:** `src/params.rs`, `HtCoords::from_j`; `src/content.rs`, `hash_message_slice`.

**Failure mode:**
1. `HtCoords::from_j` re-implements `blincs_verify::ht_coords`, which is not exported through `__internal`.
2. Raw `H_MSG` dispatch (the 64 B or less `compress_at(m, 0)` fast path) exists three times: in `SignetId::verify`, in `hash_message_slice`, and in the `Sink` path.
3. The copies are identical today, but an edit to one silently splits signer and verifier.
4. `verify_core` would catch a signer-side divergence only as a panic at signing time.

**Fix:** Export `ht_coords` and one `hash_message_slice` from `__internal` and delete the duplicates.

## Checked and found correct

- **Tweak layouts:** all twelve layouts in `SPEC.md` match the code, and fields are disjoint at maximum legitimate values.
- **Selector and coordinates:** `parse_selector` reads at most byte 22 for FORS and bytes 22..26 for `J`; `ht_coords` splits `J` as 8/8/14.
- **Wire layout:** offsets sum to 6,656, and `verify_streaming` consumes exactly 6,656 bytes in order.
- **CNS unranking:**
  - Rank widths 57/35/24/12 are below C(64,23), C(41,14), C(27,12), C(15,9) respectively, so every digest unranks to exactly (23, 14, 12, 9, 6) and the `assert!`/`expect` calls are unreachable.
  - No intermediate product overflows, and the narrowing to `u32` at x = 26 is within its stated bounds.
  - The Newton inverses converge in the iterations used.
  - The host tables (`BINOM`, `C15_9`, `BYTE_POS`, `step2_binom`) are bit-for-bit equivalent to the table-free path.
- **WOTS schedules:** the x86 32/32/16/9 and AArch64 22/22/22/23 waves apply the correct step counters to every bucket and write every endpoint once; the 16-chain chunked path uses the same QuadFold indices.
- **Sibling order and node indices:** consistent in `order_pair`, `stream_fors` and `stream_ht_path`.
- **Comparisons:** `ct_eq_16` and `ct_eq_48` are non-short-circuit.
- **Streaming:** `Sink` uses `checked_add`, the `for<'s>` bound prevents swapping sinks across invocations, and `derive_r_x_from_stream` passes keys in the right order and checks both length and salt.
- **Secrets:** `SecretKey` has no `Debug`.

## Cross-partition items to confirm

- **`derive_k_msg` / `finalize_h_msg`:** `content.rs` calls these on `SignetId`, but `blincs_verify::SignetId` has no such methods and no extension trait is imported. Confirm how `crate::SignetId` is defined.
- **`black_box` claim:** `SECURITY.md` promises `core::hint::black_box` barriers around the glitch comparison, but `ct_eq_32` has none. Confirm they exist in `finalize_signed_imprint`.
- **Context-string table:** `SPEC.md` says both tables are checked against `params.rs` and `blincs-verify/src/lib.rs`, but the four randomness context strings appear in neither file. Confirm the tool actually reads `src/randomness.rs`.
- **Secret-key rows:** the `SPEC.md` table uses key `S` for both the `sk_seed` and `sk_prf` rows. Confirm the tool can tell a swap of the `0x3` and `0xC` keys.
- **Shared unranking:** per the comments in `coding.rs`, host `verify_core` uses the same table-driven unranking as the signer. A persistent table corruption would therefore pass self-verification; passing the table-free `blincs_verify` unranker to `verify_core` would restore independence.