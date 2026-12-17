#!/usr/bin/env python3
"""Planted-fault positive controls for BLINCS (SLINCS-128[BLAKE3]).

Runs all mutations inside a disposable temporary copy (sharing target/ for speed),
so the main repository checkout is never modified even if interrupted.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONTROLS = [
    (
        "WOTS-MT Pascal diagonal transition computes exact CNS subset",
        "crates/blincs-verify/src/lib.rs",
        "fn cns_step_u64(x: u32, tz: u32, inv: u64, c: &mut u64, m: &mut u32, r: &mut u64, pm: &mut u64) {\n    let pick = (*m > 0) && (*r >= *c);\n    let fac = if pick { *m } else { x.wrapping_sub(*m) };",
        "fn cns_step_u64(x: u32, tz: u32, inv: u64, c: &mut u64, m: &mut u32, r: &mut u64, pm: &mut u64) {\n    let pick = (*m > 0) && (*r >= *c);\n    let fac = if pick { m.saturating_sub(1) } else { x.wrapping_sub(*m) };",
        "fast_wots_mt_unrank_matches_naive_and_kat_and_antichain",
        [],
    ),
    (
        "VerifyingKey::verify_bytes enforces verify_core() result",
        "src/lib.rs",
        "        if verify_core(&pub_eng, self.root(), &x, sig) { Ok(()) } else { Err(InvalidSignature) }",
        "        let _ = (&pub_eng, &x, sig);\n        Ok(())",
        "exhaustive_negative_tamper_and_cache_rules",
        [],
    ),
    (
        "derive_r_x_from_stream rejects producer mutating length or bytes across passes",
        "src/content.rs",
        "    if len1 != recheck.total_bytes || !ct_eq_32(&r, &recheck.recheck_salt) {\n        return Err(SignError::StreamChanged);\n    }",
        "    let _ = (len1, recheck.total_bytes, recheck.recheck_salt);",
        "streaming_sign_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "Streaming Sink::update feeds bytes into Hasher",
        "crates/blincs-verify/src/lib.rs",
        "        self.push(bytes);",
        "        let _ = bytes;",
        "streaming_sign_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "Streaming Sink::write feeds bytes into Hasher",
        "crates/blincs-verify/src/lib.rs",
        "        self.push(buf);",
        "        let _ = buf;",
        "sink_write_feeds_exact_bytes",
        ["-p", "blincs-verify", "--features", "std"],
    ),
    (
        "Randomness::initialize atomically rejects symlinks via O_NOFOLLOW",
        "src/randomness.rs",
        "    let file = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path).map_err(|e| {",
        "    let file = OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path).map_err(|e| {",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "Randomness::initialize rejects non-private file permissions (mode & 0o077 != 0)",
        "src/randomness.rs",
        "    if meta.permissions().mode() & 0o077 != 0 {",
        "    if false {",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "Randomness::create refuses to overwrite existing state file via hard_link",
        "src/randomness.rs",
        "        let link_res = fs::hard_link(&tmp, path);",
        "        let link_res = fs::rename(&tmp, path);",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "blincs-verify streaming enforces constant-time root equality check",
        "crates/blincs-verify/src/lib.rs",
        "        if ct_eq_16(&cur, &root) { Ok(()) } else { Err(StreamVerifyError::InvalidSignature) }",
        "        let _ = (cur, root);\n        Ok(())",
        "canonical_blincs_v2_kat_vectors_verify_slice_and_streaming_and_87_negatives",
        ["-p", "blincs-verify"],
    ),
    (
        "blincs-verify slice verify enforces constant-time root equality check",
        "crates/blincs-verify/src/lib.rs",
        "    ct_eq_16(&cur, expected_root)\n}",
        "    let _ = (cur, expected_root);\n    true\n}",
        "canonical_blincs_v2_kat_vectors_verify_slice_and_streaming_and_87_negatives",
        ["-p", "blincs-verify"],
    ),
    (
        "CompactSigningKey enforces C1 root binding on load",
        "src/compact.rs",
        '        if !ct_eq_16(&cached_root, self.vk.root()) {\n            out.fill(0);\n            core::hint::black_box(&mut *out);\n            panic!("CompactSigningKey L2 cache C1 root mismatch");\n        }',
        "        let _ = cached_root;",
        "exhaustive_negative_tamper_and_cache_rules",
        [],
    ),
    (
        "CompactSigningKey enforces C2 h=7 pruned-subtree check",
        "src/compact.rs",
        '        if !ct_eq_16(&sub_root, &cached_h7) {\n            out.fill(0);\n            core::hint::black_box(&mut *out);\n            panic!("CompactSigningKey L2 cache C2 subtree mismatch at h=7");\n        }',
        "        let _ = cached_h7;",
        "exhaustive_negative_tamper_and_cache_rules",
        [],
    ),
    (
        "CompactSigningKey enforces C3 upper-cache path integrity against PK root",
        "src/compact.rs",
        '        if !ct_eq_16(&cur, self.vk.root()) {\n            out.fill(0);\n            core::hint::black_box(&mut *out);\n            panic!("CompactSigningKey L2 cache C3 path integrity mismatch");\n        }',
        "        let _ = cur;",
        "exhaustive_negative_tamper_and_cache_rules",
        [],
    ),
    (
        "CompactSigningKey::sign_with_into routes through derive_r_x_from_stream recheck",
        "src/compact.rs",
        "        let (r, _, x) = crate::content::derive_r_x_from_stream(&self.sk, &self.vk, opt_rand, feed)?;",
        "        let _ = feed;\n        let (r, x) = ([0u8; 32], [0u8; 32]);",
        "streaming_sign_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "blincs-verify shared 16-chain low-stack/streaming WOTS executes exact step predicate",
        "crates/blincs-verify/src/lib.rs",
        "            if v[c] >= min_v {\n                step_in[cnt] = elem;",
        "            if v[c] > min_v {\n                step_in[cnt] = elem;",
        "arm_low_stack_wots_matches_wide_slice_path",
        ["-p", "blincs-verify", "--lib"],
    ),
    (
        "Sink::push aborts on u64::MAX byte overflow via checked_add",
        "crates/blincs-verify/src/lib.rs",
        '            u64::try_from(bytes.len()).ok().and_then(|n| self.total_bytes.checked_add(n)).expect("BLINCS: streamed message exceeds u64::MAX bytes");',
        "            self.total_bytes.wrapping_add(u64::try_from(bytes.len()).unwrap_or(0));",
        "sink_update_overflow_aborts_fail_closed",
        ["-p", "blincs-verify", "--lib"],
    ),
    (
        "partition_active_buckets places active buckets in exact (b4, b3, b2, b1) wave order",
        "crates/blincs-verify/src/lib.rs",
        "    active[0..6].copy_from_slice(&b4[..6]);\n    active[6..15].copy_from_slice(&b3[..9]);",
        "    active[0..6].copy_from_slice(&b3[..6]);\n    active[6..15].copy_from_slice(&b3[..9]);",
        "canonical_blincs_v2_kat_exact_byte_for_byte_match_and_87_negatives",
        [],
    ),
    (
        "wots_mt_unrank_active 2-step BINOM transition computes exact second-bit threshold",
        "src/coding.rs",
        "    let c1 = if p0 { c1p } else { c1s };",
        "    let c1 = if p0 { c1s } else { c1p };",
        "wots_mt_unrank_active_matches_wots_mt_unrank_exhaustive",
        [],
    ),
    (
        "streaming verification leaves the next frame unread",
        "crates/blincs-verify/src/lib.rs",
        "        if ct_eq_16(&cur, &root) { Ok(()) } else { Err(StreamVerifyError::InvalidSignature) }",
        "        let _ = read_exact(&mut [0u8; 1]);\n        if ct_eq_16(&cur, &root) { Ok(()) } else { Err(StreamVerifyError::InvalidSignature) }",
        "canonical_blincs_v2_kat_vectors_verify_slice_and_streaming_and_87_negatives",
        ["-p", "blincs-verify"],
    ),
    (
        "signature::Verifier::verify enforces the verify_bytes() result",
        "src/lib.rs",
        "        self.verify_bytes(msg, &signature.0).map_err(|InvalidSignature| signature::Error::new())",
        "        let _ = (msg, signature);\n        Ok(())",
        "signature_traits_match_kat_with_one_32_byte_draw",
        ["--features", "signature"],
    ),
    (
        "RandomizedSigner::try_sign_with_rng returns Err on RNG failure",
        "src/lib.rs",
        "        rng.try_fill_bytes(&mut opt_rand).map_err(|_| signature::Error::new())?;",
        "        let _ = rng.try_fill_bytes(&mut opt_rand);",
        "signature_traits_rng_error_gives_err",
        ["--features", "signature"],
    ),
    (
        "RandomizedSigner::try_sign_with_rng uses the 32 RNG bytes as opt_rand",
        "src/lib.rs",
        "        rng.try_fill_bytes(&mut opt_rand).map_err(|_| signature::Error::new())?;",
        "        let _ = (&rng, &mut opt_rand);",
        "signature_traits_match_kat_with_one_32_byte_draw",
        ["--features", "signature"],
    ),
    (
        "RandomizedSigner::try_sign_with_rng returns Err on RNG failure before any use of the secret key",
        "src/lib.rs",
        "        rng.try_fill_bytes(&mut opt_rand).map_err(|_| signature::Error::new())?;",
        "        let filled = rng.try_fill_bytes(&mut opt_rand);\n        let _ = self.sign_with_opt_rand(&opt_rand, msg);\n        filled.map_err(|_| signature::Error::new())?;",
        "signature_traits_rng_error_gives_err",
        ["--features", "signature"],
    ),
]


def run_control(tmp_root, target_dir, idx, desc, rel_path, old, new, test_name, extra_args):
    path = os.path.join(tmp_root, rel_path)
    with open(path, encoding="utf-8") as f:
        orig = f.read()
    count = orig.count(old)
    if count != 1:
        print(f"[ERROR] Control {idx}: expected 1 match in {rel_path}, found {count}: {desc}", file=sys.stderr)
        return False
    mutated = orig.replace(old, new, 1)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(mutated)
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = target_dir
        cmd = ["cargo", "test", *extra_args, test_name]
        proc = subprocess.run(cmd, cwd=tmp_root, env=env, capture_output=True, text=True, timeout=180)
        combined = proc.stdout + "\n" + proc.stderr
        if proc.returncode == 0:
            print(f"[FAIL ] Control {idx}: planted fault SURVIVED {test_name}: {desc}", file=sys.stderr)
            return False
        if "test result: FAILED" not in combined:
            print(f"[ERROR] Control {idx}: build/non-test failure (not a test failure): {combined[-300:]}", file=sys.stderr)
            return False
        print(f"[PASS ] Control {idx:2d}: caught by {test_name} — {desc}")
        return True
    finally:
        with open(path, "w", encoding="utf-8") as f:
            f.write(orig)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", type=int, choices=range(1, len(CONTROLS) + 1), help="Run a single 1-based control index")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="blincs_controls_") as td:
        work = os.path.join(td, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("target", ".git", "__pycache__"))
        target_dir = os.path.join(td, "target")
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = target_dir
        base = subprocess.run(["cargo", "test", "--workspace"], cwd=work, env=env, capture_output=True, text=True, timeout=180)
        if base.returncode != 0:
            print(f"controls.py: unmutated baseline FAILED:\n{base.stdout}\n{base.stderr}", file=sys.stderr)
            return 1
        selected = [(i, c) for i, c in enumerate(CONTROLS, 1) if args.only is None or i == args.only]
        ok = True
        for i, (desc, rel_path, old, new, test_name, extra_args) in selected:
            if not run_control(work, target_dir, i, desc, rel_path, old, new, test_name, extra_args):
                ok = False
        if not ok:
            print("controls.py: FAILED", file=sys.stderr)
            return 1
        print(f"controls.py: PASS ({len(selected)}/{len(selected)} planted faults caught)")
        return 0


if __name__ == "__main__":
    sys.exit(main())
