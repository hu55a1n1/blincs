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
        "src/coding.rs",
        "fn cns_step_u64(x: u32, tz: u32, inv: u64, c: &mut u64, m: &mut u32, r: &mut u64, pm: &mut u64) {\n    let pick = (*m > 0) && (*r >= *c);\n    let fac = if pick { *m } else { x.wrapping_sub(*m) };",
        "fn cns_step_u64(x: u32, tz: u32, inv: u64, c: &mut u64, m: &mut u32, r: &mut u64, pm: &mut u64) {\n    let pick = (*m > 0) && (*r >= *c);\n    let fac = if pick { m.saturating_sub(1) } else { x.wrapping_sub(*m) };",
        "fast_wots_mt_unrank_matches_naive_and_kat_and_antichain",
        [],
    ),
    (
        "SignetId::verify_bytes enforces verify_core() result",
        "src/lib.rs",
        "        if verify_core(&pub_eng, &root, &x, sig) { Ok(()) } else { Err(InvalidImprint) }",
        "        let _ = (&pub_eng, &root, &x, sig);\n        Ok(())",
        "exhaustive_negative_tamper_and_cache_rules",
        [],
    ),
    (
        "derive_r_x_from_stream rejects producer mutating length or bytes across passes",
        "src/content.rs",
        "    if len1 != recheck.total_bytes || !ct_eq_32(&r, &recheck.recheck_salt) {\n        return Err(ImprintError::StreamChanged);\n    }",
        "    let _ = (len1, recheck.total_bytes, recheck.recheck_salt);",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "Streaming Sink::update feeds bytes into Hasher",
        "src/content.rs",
        "        let _ = self.push(bytes);",
        "        let _ = bytes;",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "Streaming Sink::write feeds bytes into Hasher",
        "src/content.rs",
        "        if !self.push(buf) {",
        "        let _ = buf;\n        if false {",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "Randomness::initialize atomically rejects symlinks via O_NOFOLLOW",
        "src/randomness.rs",
        "        OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path).map_err(|e| {",
        "        OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path).map_err(|e| {",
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
        "        if ct_eq_16(&cur, &root) { Ok(()) } else { Err(StreamVerifyError::InvalidImprint) }",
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
        "Host verify_core enforces constant-time root equality check",
        "src/one_time.rs",
        "    ct_eq_16(&cur, expected_root)\n}",
        "    let _ = (cur, expected_root);\n    true\n}",
        "canonical_blincs_v2_kat_exact_byte_for_byte_match_and_87_negatives",
        [],
    ),
    (
        "CompactSignet enforces C1 root binding on load",
        "src/compact.rs",
        '        assert!(ct_eq_16(&cached_root, self.pk.root()), "CompactSignet L2 cache C1 root mismatch");',
        "        let _ = cached_root;",
        "exhaustive_negative_tamper_and_cache_rules",
        [],
    ),
    (
        "CompactSignet enforces C2 h=7 pruned-subtree check",
        "src/compact.rs",
        '        assert!(ct_eq_16(&sub_root, &cached_h7), "CompactSignet L2 cache C2 subtree mismatch at h=7");',
        "        let _ = cached_h7;",
        "exhaustive_negative_tamper_and_cache_rules",
        [],
    ),
    (
        "CompactSignet enforces C3 upper-cache path integrity against PK root",
        "src/compact.rs",
        '        assert!(ct_eq_16(&cur, self.pk.root()), "CompactSignet L2 cache C3 path integrity mismatch");',
        "        let _ = cur;",
        "exhaustive_negative_tamper_and_cache_rules",
        [],
    ),
    (
        "CompactSignet::imprint_with_into routes through derive_r_x_from_stream recheck",
        "src/compact.rs",
        "        let (r, x) = crate::content::derive_r_x_from_stream(&self.sk, &self.pk, opt_rand, feed)?;",
        "        let _ = feed;\n        let (r, x) = ([0u8; 32], [0u8; 32]);",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "ARM low-stack verify_wots_layer_low_stack executes exact WOTS-MT chain steps",
        "src/one_time.rs",
        "                if v[c] >= min_v {",
        "                if v[c] > min_v {",
        "arm_low_stack_wots_matches_host_pingpong",
        [],
    ),
    (
        "blincs-verify ARM low-stack verify_wots_slice_low_stack executes exact WOTS-MT step predicate",
        "crates/blincs-verify/src/lib.rs",
        "        for (k, g) in grp.iter_mut().enumerate() {\n            let off = (c_base + k) * N;\n            g.copy_from_slice(&wots_wire[off..off + N]);\n        }\n        for step in 0..WOTS_STEPS {\n            let min_v = WOTS_STEPS - step;\n            let mut cnt = 0usize;\n            for (k, &elem) in grp.iter().enumerate() {\n                let c = c_base + k;\n                if v[c] >= min_v {",
        "        for (k, g) in grp.iter_mut().enumerate() {\n            let off = (c_base + k) * N;\n            g.copy_from_slice(&wots_wire[off..off + N]);\n        }\n        for step in 0..WOTS_STEPS {\n            let min_v = WOTS_STEPS - step;\n            let mut cnt = 0usize;\n            for (k, &elem) in grp.iter().enumerate() {\n                let c = c_base + k;\n                if v[c] > min_v {",
        "arm_low_stack_wots_matches_wide_slice_path",
        ["-p", "blincs-verify", "--lib"],
    ),
    (
        "CompactSignet::try_from_seed_and_id rejects mismatched pk_seed",
        "src/compact.rs",
        "        if !ct_eq_32(&p, &id_p) {\n            return Err(SeedIdMismatch);\n        }",
        "        let _ = id_p;",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "hash_message_with checks sink.overflowed before propagating Write error",
        "src/content.rs",
        "    let mut sink = Sink::new(&mut primary, None);\n    let res = produce(&mut sink);\n    let (overflowed, total_bytes) = (sink.overflowed, sink.total_bytes);\n    if overflowed {\n        return Ok(None);\n    }\n    res?;",
        "    let mut sink = Sink::new(&mut primary, None);\n    produce(&mut sink)?;\n    let (overflowed, total_bytes) = (sink.overflowed, sink.total_bytes);\n    if overflowed {\n        return Ok(None);\n    }",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "wots_mt_unrank_active places active buckets in exact (b4, b3, b2, b1) wave order",
        "src/coding.rs",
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
        "verify_batch_tile enforces constant-time per-signature root equality check",
        "src/one_time.rs",
        "    for (s, dst) in out.iter_mut().enumerate() {\n        *dst = if ct_eq_16(&sc.cur[s], expected_root) { Ok(()) } else { Err(InvalidImprint) };\n    }",
        "    for dst in out.iter_mut() {\n        *dst = Ok(());\n    }",
        "verify_batch_matches_single_verify_across_sizes_and_tamper",
        [],
    ),
    (
        "streaming verification leaves the next frame unread",
        "crates/blincs-verify/src/lib.rs",
        "        if ct_eq_16(&cur, &root) { Ok(()) } else { Err(StreamVerifyError::InvalidImprint) }",
        "        let _ = read_exact(&mut [0u8; 1]);\n        if ct_eq_16(&cur, &root) { Ok(()) } else { Err(StreamVerifyError::InvalidImprint) }",
        "canonical_blincs_v2_kat_vectors_verify_slice_and_streaming_and_87_negatives",
        ["-p", "blincs-verify"],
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
