### Audit Summary — Partition `p2-signers-randomness-and-controls`

We audited `SPEC.md`, `SECURITY.md`, `Cargo.toml`, `src/lib.rs`, `src/compact.rs`, `src/few_time.rs`, `src/one_time.rs`, `src/randomness.rs`, and `tools/domain_sep.py` at commit `a8e4ac421c7611b7816747439b03ca69f9bbb8dd`.

No cryptographic protocol, counter-tweak bit-packing, Merkle/FORS/WOTS indexing, or `unsafe` FFI/syscall soundness defects were found in the core signing kernels or `src/randomness.rs` (Linux/macOS/Windows RNG syscalls, `unix_abi` constants across supported Linux architectures and macOS, `O_NOFOLLOW`/`O_NONBLOCK`/`FILE_FLAG_OPEN_REPARSE_POINT`, atomic staging/publish, and BLAKE3 fast-key-erasure ratcheting all check out).

We identified **3 concrete defects** across fault hardening (`glitch-hardening` / pre-release self-verification), caller-buffer scrubbing on fail-stop panic, and CI static enforcement (`tools/domain_sep.py`).

---

### Finding P2-01 — `High`
**`(R, X)` message-hashing stage sits outside both `glitch-hardening` passes and pre-release `verify_core`**

- **Location:**
  - `src/lib.rs`: `finalize_signed_imprint`, `Signet::imprint_with_opt_rand`, `Signet::imprint_with`
  - `src/compact.rs`: `CompactSignet::imprint_into`, `CompactSignet::imprint_with_into`

  ```rust
  // src/compact.rs (same structure in src/lib.rs Signet::imprint_with_opt_rand / imprint_with)
  pub fn imprint_into(&self, opt_rand: &[u8; 32], message: &[u8], read_cache_node: impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
      let (r, x) = crate::content::derive_r_x_from_slice(&self.sk, &self.id, opt_rand, message);
      self.sign_from_r_x(&r, &x, &read_cache_node, out);
  }
  ```
  ```rust
  // src/lib.rs
  pub(crate) fn finalize_signed_imprint(id: &SignetId, x: &[u8; 32], out: &mut [u8; IMPRINT_LEN], sign_once: impl Fn(&mut [u8; IMPRINT_LEN])) {
      sign_once(out);
      #[cfg(feature = "glitch-hardening")]
      {
          let digest1 = *blake3_servil_core::convenience::hash(core::hint::black_box(&out[..])).as_bytes();
          out.fill(0);
          let out_pass2 = core::hint::black_box(&mut *out);
          sign_once(out_pass2);
          let digest2 = *blake3_servil_core::convenience::hash(core::hint::black_box(&out_pass2[..])).as_bytes();
          assert!(crate::params::ct_eq_32(&digest1, &digest2), "BLINCS glitch-hardening: two signing passes disagreed");
      }
      let pub_eng = id.engine(Dispatch::OnCore);
      assert!(verify_core(&pub_eng, id.root(), x, out), "BLINCS pre-release self-verify failed");
  }
  ```

- **Concrete Failure Mode:**
  `glitch-hardening` is recommended for physically exposed signers (e.g., Cortex-M / HSM deployments using `CompactSignet`) to execute two independent signing passes before pre-release verification. However, `(r, x)` derivation (`0x3 KDF_SALT`, `H_SALT`, `0x1 K_MSG`, `H_MSG`, `0x2 H_MSG_FIN`) runs **only once** before `finalize_signed_imprint`, and pre-release `verify_core` verifies against the precomputed `x` rather than re-deriving `x` from `(out[0..32], message)`:
  1. **Fault-induced WOTS-MT one-time leaf reuse:** `x` directly supplies both the 30-bit hypertree leaf selector `J` and the 176-bit `fors_idx` vector. On physically exposed hardware (e.g., a 32-bit Cortex-M target), a transient glitch during `derive_r_x_from_slice` / `derive_r_x_from_stream` (or when storing `x`) that zeroes/fixes the 30-bit `J` word of `x` while leaving `fors_idx` random across two signing calls causes the signer to target the **same L0 WOTS-MT leaf `J`** with two distinct `val_0` digests. Because pass 1, pass 2, and `verify_core` all consume the same already-faulted `x`, neither `glitch-hardening` nor pre-release self-verification detects the fault, and the signer releases two valid WOTS-MT signatures under the same one-time keypair.
  2. **Silent release of invalid signatures:** Any transient fault corrupting `r` after `K_msg` is derived, or corrupting `K_msg`/`D_msg`/`x`, is copied identically across both `glitch-hardening` passes and accepted by `verify_core(&pub_eng, id.root(), x, out)`, releasing a signature that fails `SignetId::verify(message, &imprint)`.

- **Minimal Defensive Fix:**
  - For slice signing (`Signet::imprint_with_opt_rand`, `CompactSignet::imprint_into`): run `derive_r_x_from_slice` inside each pass under `glitch-hardening` (checking `ct_eq_32(&r1, &r2) && ct_eq_32(&x1, &x2)` behind `black_box`), and in pre-release self-verification re-derive `x_verify` from `(&out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN], message)` (i.e., `id.verify_bytes(message, out).is_ok()`) instead of passing the cached `x`.
  - For streaming signing (`Signet::imprint_with`, `CompactSignet::imprint_with_into`): under `glitch-hardening`, execute a second independent `derive_r_x_from_stream` pass (since `feed` is already `Fn` and repeatable) and assert `ct_eq_32(&r1, &r2) && ct_eq_32(&x1, &x2)` before pass 2, and verify `ct_eq_32(&r1, &out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN])` before `verify_core`.

---

### Finding P2-02 — `Medium`
**`tools/domain_sep.py` static `SecretKey` boundary check and `#[cfg(test)]` stripper have concrete bypasses**

- **Location:**
  - `tools/domain_sep.py`: `strip_cfg_test_items` (lines 20–41), `check_static` step 4 (lines 139–148), and `main` (lines 176–184)

  ```python
  # tools/domain_sep.py:24-40
  if re.match(r"^\s*#\[cfg\(test\)\]\s*$", lines[i]):
      i += 1
      if i < len(lines) and ";" in lines[i] and "{" not in lines[i]:
          i += 1
          continue
      depth = 0
      started = False
      while i < len(lines):
          depth += lines[i].count("{") - lines[i].count("}")
          if lines[i].count("{") > 0:
              started = True
          i += 1
          if started and depth <= 0:
              break
      continue
  ```
  ```python
  # tools/domain_sep.py:141-143
  sec_impl = re.search(r"impl\s+SecretKey\s*\{(.*?)\n\}", params_src, re.S)
  if not sec_impl or re.search(r"\bfn\s+(?:engine|hasher)\b|->\s*(?:HashEngine|TreeHasher)\b", sec_impl.group(1)):
      errors.append("SecretKey must not expose a raw HashEngine/TreeHasher (use narrow secret-domain methods)")
  ```

- **Concrete Failure Mode:**
  Several concrete regressions silently pass `tools/domain_sep.py` in CI:
  1. **Multiple `impl SecretKey` blocks:** `re.search` inspects only the **first** `impl SecretKey { ... }` block in `src/params.rs`. A second `impl SecretKey` block (or one in another module) exposing `fn engine(&self) -> HashEngine` is ignored completely.
  2. **Reference, path-qualified, wrapped, raw-key, or field leaks on `SecretKey`:** Even inside the first `impl SecretKey` block, `->\s*(?:HashEngine|TreeHasher)\b` fails to match `-> &HashEngine`, `-> &TreeHasher`, `-> crate::engine::HashEngine`, `-> Option<HashEngine>`, or raw key exposure (`-> &[u8; 32]`, `-> [u8; 32]`). Similarly, making a field of `struct SecretKey` `pub(crate)` (e.g., `pub(crate) sk_seed` or `pub(crate) prf_eng`) is unchecked.
  3. **`strip_cfg_test_items` silently drops production code:**
     - If any `#[cfg(test)]` block contains a string literal or comment with an unbalanced `{` (e.g., `"{{"` or `// {`), `depth` never reaches `<= 0` and the loop consumes the entire remainder of the file, hiding any subsequent `DOM_*` secret-domain reference in that file.
     - If `#[cfg(test)]` is followed by another attribute (e.g., `#[allow(dead_code)]`) above a semicolon-terminated item (`use ...;` / `const ...;`), line 26 checks only the attribute line, falls into the brace loop, and swallows the next non-test `{ ... }` item.
  4. **Unscanned paths / literal forms:** `main()` only reads flat `src/*.rs` (excluding subdirectories and `crates/blincs-verify/src` from step 4), and step 2 only matches bare `const DOM_...: u64 = (0x...|digits);` in `src/params.rs` and `crates/blincs-verify/src/lib.rs`, missing stray `const DOM_*` declarations in other files or `Mode::DeriveKey(...)` calls outside `src/randomness.rs`.

- **Minimal Defensive Fix:**
  - Use `re.finditer` across **all** shipped Rust files (`src/**` and `crates/blincs-verify/src/**`) to inspect every `impl SecretKey` block; check `struct SecretKey` has no `pub`/`pub(...)` fields; and reject any method signature mentioning `HashEngine`, `TreeHasher`, `KEY_LEN`, or `[u8; 32]` in its return type (including references/paths/generics) unless explicitly allowlisted.
  - In `strip_cfg_test_items`, strip comments and string/char literals before brace counting, skip stacked `#[...]` attributes before testing for `;` vs `{`, and raise an error if EOF is reached with `depth != 0`.
  - Scan all shipped Rust files for `const DOM_` and `Mode::DeriveKey(` so stray domain tags or derivation contexts cannot be added outside `src/params.rs`, `crates/blincs-verify/src/lib.rs`, and `src/randomness.rs`.

---

### Finding P2-03 — `Low`
**`CompactSignet::imprint_into` / `imprint_with_into` leaves partial or faulted signature bytes in caller's `out` buffer on panic**

- **Location:**
  - `src/lib.rs`: `finalize_signed_imprint` (lines 260–277)
  - `src/compact.rs`: `CompactSignet::sign_once` (lines 213–249)

  ```rust
  // src/compact.rs
  assert!(ct_eq_16(&sub_root, &cached_h7), "CompactSignet L2 cache C2 subtree mismatch at h=7");
  ...
  assert!(ct_eq_16(&cur, self.id.root()), "CompactSignet L2 cache C3 path integrity mismatch");

  // src/lib.rs
  assert!(crate::params::ct_eq_32(&digest1, &digest2), "BLINCS glitch-hardening: two signing passes disagreed");
  ...
  assert!(verify_core(&pub_eng, id.root(), x, out), "BLINCS pre-release self-verify failed");
  ```

- **Concrete Failure Mode:**
  `CompactSignet::sign_once` writes `R`, FORS, L0/L1/L2 WOTS-MT signatures, and authentication paths directly into the caller-supplied `out: &mut [u8; IMPRINT_LEN]` before checking C2, C3, `glitch-hardening` pass equality, and `verify_core`. When any of those checks fails and triggers `assert!`, the faulted or partially computed signature (potentially containing a faulted WOTS-MT signature) remains resident in `out`. While `SECURITY.md` instructs operators to compile with `panic = "abort"` and never inspect `out` after a panic, on `#![no_std]` Cortex-M targets `out` is frequently a static or shared TX/DMA buffer whose contents may be dumped or flushed by a panic handler, debug probe, or reset-recovery routine before memory is cleared.

- **Minimal Defensive Fix:**
  Zero `out` immediately before panicking on any post-write integrity failure in `CompactSignet::sign_once` (C2, C3) and `finalize_signed_imprint` (`glitch-hardening` mismatch and `verify_core` mismatch), e.g.:
  ```rust
  if !crate::params::ct_eq_32(&digest1, &digest2) {
      out.fill(0);
      panic!("BLINCS glitch-hardening: two signing passes disagreed");
  }
  if !verify_core(&pub_eng, id.root(), x, out) {
      out.fill(0);
      panic!("BLINCS pre-release self-verify failed");
  }
  ```
  (and likewise `out.fill(0)` before panicking on C2/C3 mismatches in `CompactSignet::sign_once`, using a volatile or `black_box(out)` barrier so the compiler cannot dead-store-eliminate the wipe before aborting).