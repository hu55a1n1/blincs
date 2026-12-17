# Audit `2026-12-17-post-simplify` — partition p2-signers-randomness-and-controls

**Verdict: not a PASS.** I found no Critical or High defects, but there are 4 Medium and 4 Low findings below.

This is a source-reading audit; nothing was compiled or run. `src/params.rs`, `src/content.rs`, `src/coding.rs`, `src/engine.rs` and `crates/blincs-verify` are outside this partition, so anything depending on them is listed under "Needs confirmation" rather than as a finding.

---

## P2-01 — Medium — Fail-stop leaves the rejected signature in the caller's `out` buffer

**Location:** `src/lib.rs`, `finalize_signed_imprint`; `src/compact.rs`, `CompactSignet::sign_once` (C2/C3 asserts).

```rust
sign_once(out);
...
sign_once(out_pass2);
let digest2 = ...;
assert!(crate::params::ct_eq_32(&digest1, &digest2), "BLINCS glitch-hardening: two signing passes disagreed");
...
assert!(verify_core(&pub_eng, id.root(), x, out), "BLINCS pre-release self-verify failed");
```

**Failure mode:**
1. `CompactSignet::imprint_into` signs directly into the caller's `out`, so "pre-release" checks run after the bytes are already in caller-visible memory.
2. With `glitch-hardening`, an attacker glitches pass 2 inside a non-target WOTS leaf of the L0 or L1 subtree. The auth path and subtree root are consistently wrong, so the next layer's one-time key signs a second, different root.
3. The digest compare fires and panics, but `out` still holds the pass-2 signature. That signature is cryptographically valid and is exactly the WOTS-reuse material the countermeasure exists to withhold.
4. The same applies to a `verify_core` failure (a next-layer WOTS signature over a faulted root sits in `out`) and to C2/C3 panics (a partial signature, including the L2 WOTS signature, is already written).
5. With `panic = "abort"` on Cortex-M, RAM survives a warm reset. A static, no-init, DMA or transport buffer therefore still contains the signature.

`SECURITY.md` pushes this onto the operator ("never inspect caller-supplied buffers … after a panic"). The `compile_fail` doctest in `compact.rs` gives false assurance: `AssertUnwindSafe` defeats it.

**Fix:** wipe before failing.

```rust
#[cfg(feature = "glitch-hardening")]
if !crate::params::ct_eq_32(&digest1, &digest2) { out.fill(0); panic!("BLINCS glitch-hardening: two signing passes disagreed"); }
...
if !verify_core(&pub_eng, id.root(), x, out) { out.fill(0); panic!("BLINCS pre-release self-verify failed"); }
```

Do the same for C1/C2/C3 in `CompactSignet::sign_once`, either with `out.fill(0)` before each panic or by returning `bool` so `finalize_signed_imprint` wipes centrally.

---

## P2-02 — Medium — `verify_core` cannot detect the dangerous fault class, and default builds have no other check

**Location:** `src/lib.rs`, `finalize_signed_imprint` (non-`glitch-hardening` path); `SECURITY.md` "Fault hardening" bullet; `src/one_time.rs`, `build_dyn_layer_256` / `gen_wots_leaves_tile`.

**Failure mode:**
1. A transient fault (Rowhammer, non-ECC bit flip, glitch) corrupts any non-target leaf or internal node while the 256-leaf L0 or L1 tree is rebuilt. On the host this includes a flip in the roughly 0.5 MiB thread-local `sc.raw`/`sc.cur`.
2. The emitted auth path and root `val1'`/`val2'` are self-consistent, and the next layer signs the wrong root with its one-time WOTS-MT key.
3. `verify_core` recomputes the same wrong root from the signature and reaches the cached L2 root, so it accepts.
4. One such signature plus any honest signature through the same L1 leaf (L0 fault) or L2 leaf (L1 fault) gives two WOTS-MT signatures under one key. This is the standard route to hypertree forgery.

`verify_core` only catches faults that make the signature invalid. `SECURITY.md` and the `Signet::imprint` docs present it as the default fault protection and reserve `glitch-hardening` for "physically exposed hardware", but remote-fault settings such as shared hosts are equally affected.

A further limit even with `glitch-hardening`: both passes share `r`, `x`, `sk` and the same scratch memory, so a persistent fault (stuck bit, corrupted code or constant) reproduces identically and passes.

**Fix:** state in `SECURITY.md` and rustdoc that `verify_core` does not detect valid-but-faulted signatures and that `glitch-hardening` is the only countermeasure. Consider enabling it by default for `CompactSignet`, and recommend it for non-ECC or multi-tenant hosts.

---

## P2-03 — Medium — `strip_cfg_test_items` can hide production code from the secret-domain scan

**Location:** `tools/domain_sep.py`, `strip_cfg_test_items`.

```python
if i < len(lines) and ";" in lines[i] and "{" not in lines[i]:
    i += 1; continue
depth = 0; started = False
while i < len(lines):
    depth += lines[i].count("{") - lines[i].count("}")
    if lines[i].count("{") > 0: started = True
    i += 1
    if started and depth <= 0: break
```

**Failure mode (two triggers):**
- **Brace-less test item preceded by another attribute or doc line.** The loop keeps consuming until it has swallowed the next braced item, which is production code:
  ```rust
  #[cfg(test)]
  #[allow(dead_code)]
  const T: u8 = 0;

  pub(crate) fn leak(e: &HashEngine) { /* uses DOM_FORS_PRF */ }   // stripped, never scanned
  ```
- **Unbalanced brace in a string, char or comment inside a test item.** For example `assert!(s.contains('{'));` leaves `depth` at 1 or more forever, so everything to end of file is stripped. This matters for mid-file `#[cfg(test)]` items such as `Randomness::from_keys_at`.

Either way, a secret-domain reference after that point passes CI.

**Fix:** stop stripping by brace-counting. Either scan the whole file and keep test code free of secret `DOM_*` names, or use a real tokenizer that skips strings, chars and comments and consumes attribute lines before deciding between a `;` item and a `{}` item. Add self-tests for both triggers.

---

## P2-04 — Medium — the "SecretKey never exports raw key/HashEngine" check is a bypassable deny-list

**Location:** `tools/domain_sep.py`, `check_static` step 4.

```python
sec_impl = re.search(r"impl\s+SecretKey\s*\{(.*?)\n\}", params_src, re.S)
if not sec_impl or re.search(r"\bfn\s+(?:engine|hasher)\b|->\s*(?:HashEngine|TreeHasher)\b", sec_impl.group(1)):
```

**Failure mode — each of these passes CI:**
- `fn prf_engine(&self) -> &HashEngine`: the name is not exactly `engine`, and the `&` defeats `->\s*HashEngine`.
- `-> Option<HashEngine>`, `-> crate::engine::HashEngine`, or a tuple return.
- `pub(crate) fn key(&self) -> &[u8; 32]`, or `pub(crate)` fields on the struct.
- Anything in a second `impl SecretKey { … }` block or a trait impl (`AsRef`, `Deref`, derived `Debug`); only the first inherent block is inspected.
- Raw secret bytes outside `SecretKey` entirely: `Signet.seed` and `CompactSignet.seed` hold `sk_seed` in the clear. `HashEngine::new(self.seed[..32]…, …)` with a public `t_*` tweak in `lib.rs` or `compact.rs` is invisible, because step 4 only looks for secret `DOM_*` names.

The printed "SecretKey boundary" PASS overstates what is enforced.

**Fix:** switch to an allow-list. Across all `impl … SecretKey` blocks, permit only the known method names, and reject any `HashEngine`/`TreeHasher` token or `[u8; 32]`/`&[u8]` return type in their signatures. Require private fields. Flag any `HashEngine::new(` whose argument is not `p`/`*self.p()`. Better still, enforce the boundary in Rust (private module, private fields, `compile_fail` tests).

---

## P2-05 — Low — `domain_sep.py` coverage is narrower than `SPEC.md` and its PASS line claim

**Location:** `tools/domain_sep.py`, `main` / `check_static`; `SPEC.md` header.

- **Layouts are never checked.** Only `const DOM_X: u64 = <tag>;` declarations are compared. The `<< 54` placement, each `t_*` function's field shifts, and which `DOM_*` each `t_*` uses are unchecked, so the "Counter `t` Layout", "Input" and "Out" columns are not CI-enforced. For example, `t_fors_quad` built with `DOM_FORS_NODE`, or `tree << 18` changed to `<< 17`, would pass.
- **The role column is tautological.** `dom_role(name)` derives S/P from the tool's own sets, not from the key actually used in code.
- **The scan is shallow.** `os.listdir(SRC_DIR)` is non-recursive, so `src/**/mod.rs` is skipped. `crates/blincs-verify/src` is never scanned for secret-domain use, and numeric literals such as `0x4 << 54` are not caught.
- **Regexes match inside comments and ignore `cfg`.** A commented-out const counts as a declaration.

**Fix:** use `os.walk` over both crates. Parse each `t_*` body and assert it references exactly its own `DOM_*` and the `SPEC.md` shift tuple. Alternatively, add a Rust test that sweeps min/max field values and asserts `t >> 54 == dom`, `t < 2^58` and field injectivity. Strip comments before matching.

---

## P2-06 — Low — `CompactSignet::from_seed_and_root` returns an unvalidated verifying key

**Location:** `src/compact.rs`.

```rust
let id = SignetId::from_parts(p, *root);
Self { seed: *seed, sk, id }
```

**Failure mode:** a corrupted or stale persisted `root` makes `id()` return a wrong 48-byte key with no error. It can be exported, enrolled or attested before the first signing call. The fail-closed behaviour (C1) only appears at signing, and then permanently bricks signing.

**Fix:** add `from_seed_and_root_checked(seed, root, read_cache_node)` that asserts `ct_eq_16(&read_cache_node(1), root)` at construction. Otherwise, document that `id()` is untrusted until one imprint has succeeded.

---

## P2-07 — Low — `Randomness` hardening gaps

**Location:** `src/randomness.rs`, `ratchet_into` and `open_private_regular_file`.

- **Stack residue weakens backtracking resistance.** `input` (OS bytes) and `xof_buf` (new key plus output) are never wiped, and `Mode::Keyed(key)` copies the old key into hasher state on the stack. After draw *n*, dead stack can still hold `key_{n-1}` and `opt_rand_n`, so "overwriting the in-memory key on every draw" is best-effort. **Fix:** volatile-zero `input` and `xof_buf` before return, and soften the doc claim.
- **Only mode bits are checked.** `meta.permissions().mode() & 0o077` does not check `st_uid` or `st_nlink`. A privileged signer will accept a `0600` file owned by, or hard-linked for, another principal who knows the prior seed. That defeats the state file's purpose in the one case it exists for, OS RNG failure. **Fix:** require `meta.nlink() == 1` and that `meta.uid()` equals the uid of the freshly created temp file (no FFI needed).

---

## P2-08 — Low — `SECURITY.md` and doc claim inaccuracies

- **"Secret bytes are copied or hashed only by `blake3-servil-core`"** is false as written. Rust code copies secrets directly:
  - `out[..].copy_from_slice(&sc.raw[leaf_off + target])` and `a.copy_from_slice(&sc.raw[..])`;
  - `in_b[b][idx] = prf[c]`;
  - `Self { seed: *seed, .. }`;
  - `key.copy_from_slice(&xof_buf[..32])`.

  These are data-independent `memcpy`s with public indices, so the fix is to reword the claim.
- **"Scratch remains … until the thread or process exits"** understates retention. The thread-local `Vec`/`Box` scratch is freed unzeroed at thread exit, so its contents persist in the allocator. After `from_seed` it holds WOTS chain secrets for L2 leaves 16128..16383; after signing it holds the L1-tree chain secrets and the FORS secrets of trees 12–15. A dropped `Signet` likewise leaves its seed in freed memory.
- **"Constant-time digest comparison uses … `Hash::eq`"**: this partition calls `params::ct_eq_16/32/48` on raw arrays. Confirm they wrap `Hash::eq` or fix the text.

---

## Needs confirmation in other partitions

- **Dummy decoder on 32-bit ARM.** `verify_core` passes `|_| [0u8; 41]` when `target_arch = "arm"`. Confirm `blincs-verify` never calls the injected decoder under exactly that `cfg`. This includes `std` builds on 32-bit ARM Linux, which `unix_abi` explicitly supports. A `cfg` mismatch would make every verify and self-verify fail.
- **`glitch-hardening` on `no_std`.** `blake3_servil_core::convenience::hash` must be available with `default-features = false`.
- **Streaming and recheck logic.** `derive_r_x_from_stream`, the `Sink` `checked_add`, and the `H_SALT` recheck are not visible here.

## Checked and found clean

- **`SPEC.md` layouts.** All 12 counter layouts fit in bits `[53:0]` with no field overlap for J (30 bits), tree (22 bits), leaf (14 bits) and the remaining fields. The four `CTX_*` strings match.
- **Signer call sites.** Strided counters carry correctly across chain, leaf and tree boundaries. FORS and WOTS PRF pair indexing agrees between host and compact. `WOTS_SignCapture` (host tile and compact) agrees with `wots_sign_host_layer`: both emit `H^(4−v)`.
- **Merkle and cache indexing.** `MerkleStack::push`, the FORS ping-pong buffers, `build_top_cache` heap layout, C1/C2/C3 and `top_heap_slot` use are consistent, and all 6,656 bytes are written on every path.
- **`unsafe` FFI.** The `getrandom`, `getentropy` and `BCryptGenRandom` signatures match their ABIs; EINTR and short reads are handled; pointer arithmetic is in bounds. `O_NOFOLLOW`, `O_NONBLOCK` and `ELOOP` are correct for every listed architecture. FreeBSD and other targets hit `compile_error!`, consistent with the docs.
- **State-file lifecycle.** Metadata is checked on the opened fd, temp files use `create_new` with `0600`, the successor is durable before `run_key` is returned, and `create` publishes with no-replace `hard_link`. The ratchet has distinct keys per role and a checked counter.
- **Secret exposure.** No secrets appear in `Debug` output or panic strings.