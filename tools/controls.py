#!/usr/bin/env python3
"""Planted-fault positive controls for BLINCS Option 3 + Design X and weighted quorum verification."""

from pathlib import Path
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
BUILD_TIMEOUT_SECS = 180
TEST_TIMEOUT_SECS = 60

# (name, rel_path, old, new, cargo_target_args, exact_test_name, expected_diag, unix_only)
CONTROLS = [
    (
        "VerifyCore enforces constant-time 24-byte H_VK commitment match",
        "crates/blincs-verify/src/verify_core.rs",
        "    ct_eq(&candidate_vk, vk)",
        "    let _ = (&candidate_vk, vk);\n    true",
        ["--test", "kats_and_quorum"],
        "verify_all_six_canonical_option3_designx_kats_slice_and_stream",
        "bit flip at ",
        False,
    ),
    (
        "Header validation rejects non-canonical e_hi >= 2^(H - h_0 - 13)",
        "crates/blincs-verify/src/verify_core.rs",
        "        if e >= shape.e_hi_limit() {\n            return None;\n        }",
        "        let _ = (e, shape.e_hi_limit());",
        ["--test", "kats_and_quorum"],
        "shape4_and_header_upfront_negative_controls",
        "InvalidHeader",
        False,
    ),
    (
        "Threshold::StrictTwoThirds enforces strict > (not >=) at exact 2/3 boundary",
        "crates/blincs-verify/src/quorum.rs",
        "                Some(2 * q + (2 * r) / 3 + 1)",
        "                Some(2 * q + (2 * r + 2) / 3)",
        ["--test", "kats_and_quorum"],
        "quorum_thresholds_exact_u128_and_dual_short_circuit",
        "StrictTwoThirds",
        False,
    ),
    (
        "verify_quorum rejects duplicate signer submissions upfront",
        "crates/blincs-verify/src/quorum.rs",
        "    if seen[item.signer_index] {\n        return None;\n    }",
        "    if false && seen[item.signer_index] {\n        return None;\n    }",
        ["--test", "kats_and_quorum"],
        "quorum_thresholds_exact_u128_and_dual_short_circuit",
        "duplicate signer must be rejected upfront",
        False,
    ),
    (
        "Streaming signing rejects message mutation between pass 1 and pass 2",
        "src/content.rs",
        "    if len1 != len2 || !ct_eq(&d_salt1, &d_salt2) {\n        return Err(SignError::StreamChanged);\n    }",
        "    let _ = (len1, len2, ct_eq(&d_salt1, &d_salt2));",
        ["--test", "integration"],
        "host_randomness_sign_streaming_and_quorum_end_to_end",
        "StreamChanged",
        False,
    ),
    (
        "CompactSigningKey::from_seed_and_cache verifies all 127 internal Merkle parent links",
        "src/compact.rs",
        "                if !ct_eq(&parent, &cache[slot]) {\n                    return Err(InvalidCompactCache);\n                }",
        "                let _ = (&parent, &cache[slot]);",
        ["--test", "integration"],
        "compact_signing_key_matches_host_signing_key_bit_for_bit_on_volatile_10_10_14",
        "corrupted compact cache slot",
        False,
    ),
    (
        "Detected runtime cache/VerifyCore faults abort instead of unwinding",
        "src/params.rs",
        "        std::process::abort()",
        "        panic!(\"BLINCS fatal integrity fault\")",
        ["--lib"],
        "compact::tests::compact_cache_fault_aborts_without_unwinding",
        "cache fault must abort the process rather than unwind",
        False,
    ),
    (
        "VerifyingKey::from_base32 rejects non-zero trailing padding bits",
        "crates/blincs-verify/src/coding.rs",
        "    if (bit_buf & 0x7) != 0 {\n        return None;\n    }",
        "    let _ = bit_buf;",
        ["--test", "kats_and_quorum"],
        "shape4_and_header_upfront_negative_controls",
        "from_base32",
        False,
    ),
    (
        "Shape::validate_parts enforces has_e_hi = 1 geometry shield",
        "crates/blincs-verify/src/shape.rs",
        "        if has_e_hi && (h_arr[0] < 18 || total_height <= h_arr[0] + 13) {\n            return Err(InvalidShape::InvalidEHiGeometry);\n        }",
        "        let _ = (has_e_hi, h_arr[0], total_height);",
        ["--test", "kats_and_quorum"],
        "shape4_and_header_upfront_negative_controls",
        "InvalidEHiGeometry",
        False,
    ),
    (
        "verify_batch reports malformed trailing headers before earlier invalid signatures",
        "crates/blincs-verify/src/quorum.rs",
        "    if items.iter().any(|&(_, sig)| parse_and_validate_header(sig).is_none()) {\n        return Err(VerifyError::InvalidHeader);\n    }",
        "    if false && items.iter().any(|&(_, sig)| parse_and_validate_header(sig).is_none()) {\n        return Err(VerifyError::InvalidHeader);\n    }",
        ["--test", "kats_and_quorum"],
        "quorum_thresholds_exact_u128_and_dual_short_circuit",
        "verify_batch must report InvalidHeader before InvalidSignature",
        False,
    ),
    (
        "CompactSigningKey::from_seed_and_cache rejects non-zero sentinel slot cache[0]",
        "src/compact.rs",
        "        if !ct_eq(&cache[0], &[0u8; N]) {\n            return Err(InvalidCompactCache);\n        }",
        "        let _ = &cache[0];",
        ["--test", "integration"],
        "compact_signing_key_matches_host_signing_key_bit_for_bit_on_volatile_10_10_14",
        "corrupted compact cache slot 0",
        False,
    ),
    (
        "CompactSigningKey::from_seed_and_cache enforces H_VK commitment match",
        "src/compact.rs",
        "        if !ct_eq(&derived_vk, verifying_key.as_bytes()) {\n            return Err(InvalidCompactCache);\n        }",
        "        let _ = (&derived_vk, verifying_key);",
        ["--test", "integration"],
        "compact_signing_key_matches_host_signing_key_bit_for_bit_on_volatile_10_10_14",
        "mismatched VerifyingKey must fail from_seed_and_cache",
        False,
    ),
    (
        "Randomness::initialize rejects oversized (> 32 B) state files instead of truncating",
        "src/randomness.rs",
        "    if filled != SEED_FILE_LEN {",
        "    if filled < SEED_FILE_LEN {",
        ["--test", "integration"],
        "randomness_state_file_security_guards_and_rotation",
        "state file long.salt (33 B) must be rejected",
        False,
    ),
    (
        "Randomness::initialize rejects Unix symlinks via O_NOFOLLOW",
        "src/randomness.rs",
        "    let file = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path).map_err(|e| {",
        "    let file = OpenOptions::new().read(true).custom_flags(O_NONBLOCK | (O_NOFOLLOW & 0)).open(path).map_err(|e| {",
        ["--test", "integration"],
        "randomness_state_file_security_guards_and_rotation",
        "symlink must be rejected via O_NOFOLLOW",
        True,
    ),
    (
        "Randomness::initialize rejects extra hard links (st_nlink != 1)",
        "src/randomness.rs",
        "    if meta.nlink() != 1 {\n        return Err(io::Error::new(ErrorKind::PermissionDenied, \"BLINCS randomness state file must not have extra hard links\"));\n    }",
        "    if false && meta.nlink() != 1 {\n        return Err(io::Error::new(ErrorKind::PermissionDenied, \"BLINCS randomness state file must not have extra hard links\"));\n    }",
        ["--test", "integration"],
        "randomness_state_file_security_guards_and_rotation",
        "extra hard link must be rejected",
        True,
    ),
    (
        "Randomness::initialize rejects group/world permissions (mode & 0o077 != 0)",
        "src/randomness.rs",
        "    if meta.permissions().mode() & 0o077 != 0 {\n        return Err(io::Error::new(ErrorKind::PermissionDenied, \"BLINCS randomness state file must have no group or world permission bits\"));\n    }",
        "    if false && meta.permissions().mode() & 0o077 != 0 {\n        return Err(io::Error::new(ErrorKind::PermissionDenied, \"BLINCS randomness state file must have no group or world permission bits\"));\n    }",
        ["--test", "integration"],
        "randomness_state_file_security_guards_and_rotation",
        "mode 0640 must be rejected",
        True,
    ),
    (
        "signature::Verifier::verify enforces the VerifyingKey::verify result",
        "src/lib.rs",
        "            VerifyingKey::verify(self, b\"\", msg, sig.as_bytes()).map_err(|_| signature::Error::new())",
        "            let _ = (msg, sig);\n            Ok(())",
        ["--features", "signature", "--test", "integration"],
        "signature_traits_verify_with_empty_context_and_encode",
        "trait verify must reject one flipped byte",
        False,
    ),
    (
        "signature::Verifier::verify binds the empty context",
        "src/lib.rs",
        "            VerifyingKey::verify(self, b\"\", msg, sig.as_bytes()).map_err(|_| signature::Error::new())",
        "            VerifyingKey::verify(self, b\"x\", msg, sig.as_bytes()).map_err(|_| signature::Error::new())",
        ["--features", "signature", "--test", "integration"],
        "signature_traits_verify_with_empty_context_and_encode",
        "trait verify must accept an empty-context signature",
        False,
    ),
]

if platform.machine().lower() in ("x86_64", "amd64", "aarch64", "arm64"):
    CONTROLS.append(
        (
            "verify_parsed_same_key_batch enforces every slot's H_VK commitment match",
            "crates/blincs-verify/src/verify_core.rs",
            "    let mut all_ok = true;\n    for k in 0..b {\n        let mut cand = [0u8; VERIFYING_KEY_LEN];\n        cand.copy_from_slice(&vk_hashes[k][..VERIFYING_KEY_LEN]);\n        all_ok &= ct_eq(&cand, &vks[k]);\n    }\n    all_ok",
            "    let mut cand = [0u8; VERIFYING_KEY_LEN];\n    cand.copy_from_slice(&vk_hashes[0][..VERIFYING_KEY_LEN]);\n    ct_eq(&cand, &vks[0])",
            ["--test", "kats_and_quorum"],
            "verify_batch_distinct_salts_mixed_keys_long_messages_and_single_bit_tampers",
            "batched same-key verify must reject single-bit tamper",
            False,
        )
    )


def run_bounded(cmd, cwd, env, timeout_secs, label):
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=(os.name == "posix"),
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_secs)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            proc.kill()
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", "<timed out draining killed subprocess pipes>"
        sys.exit(f"CONTROL TIMEOUT ({label}): exceeded {timeout_secs}s\n{stdout}\n{stderr}")
    return proc.returncode, stdout, stderr


def main():
    active = [c for c in CONTROLS if not c[7] or os.name == "posix"]
    with tempfile.TemporaryDirectory(prefix="blincs-controls-") as td:
        work = Path(td) / "repo"
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(".git", "target"))
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(Path(td) / "target")

        # 1. Verify unmodified baseline compiles and passes EVERY exact test used by active controls.
        seen_tests = []
        for _name, _rel, _old, _new, target_args, test_name, _diag, _unix_only in active:
            key = (tuple(target_args), test_name)
            if key not in seen_tests:
                seen_tests.append(key)

        for target_args, test_name in seen_tests:
            rc, out, err = run_bounded(
                ["cargo", "test", "--release", "--locked", *target_args, "--", "--exact", test_name],
                work,
                env,
                BUILD_TIMEOUT_SECS,
                f"baseline {test_name}",
            )
            if (
                rc != 0
                or "running 1 test" not in out
                or f"test {test_name} ... ok" not in out
                or "test result: ok. 1 passed; 0 failed;" not in out
            ):
                sys.exit(f"CONTROL BASELINE FAIL ({test_name}):\n{out}\n{err}")

        # 2. Plant each fault, verify it compiles cleanly (--no-run), then verify the designated test assertion fails.
        for name, rel, old, new, target_args, test_name, expected_diag, _unix_only in active:
            fpath = work / rel
            orig = fpath.read_text(encoding="utf-8")
            count = orig.count(old)
            if count != 1:
                sys.exit(f"CONTROL SETUP FAIL ({name}): expected 1 occurrence in {rel}, found {count}")
            try:
                fpath.write_text(orig.replace(old, new, 1), encoding="utf-8")
                comp_rc, comp_out, comp_err = run_bounded(
                    ["cargo", "test", "--release", "--locked", "--no-run", *target_args],
                    work,
                    env,
                    BUILD_TIMEOUT_SECS,
                    f"compile {name}",
                )
                if comp_rc != 0:
                    sys.exit(f"CONTROL COMPILE FAIL ({name}): mutant did not compile:\n{comp_out}\n{comp_err}")
                rc, out, err = run_bounded(
                    ["cargo", "test", "--release", "--locked", *target_args, "--", "--exact", test_name],
                    work,
                    env,
                    TEST_TIMEOUT_SECS,
                    f"run {name}",
                )
                if rc == 0:
                    sys.exit(f"CONTROL MISSED ({name}): test {test_name} passed with fault planted!")
                if (
                    "running 1 test" not in out
                    or f"test {test_name} ... FAILED" not in out
                    or "test result: FAILED. 0 passed; 1 failed;" not in out
                ):
                    sys.exit(f"CONTROL INFRA FAIL ({name}): non-zero exit ({rc}) without designated failure of {test_name}:\n{out}\n{err}")
                combined = out + "\n" + err
                if expected_diag not in combined:
                    sys.exit(
                        f"CONTROL ATTRIBUTION FAIL ({name}): {test_name} failed without expected diagnostic {expected_diag!r}:\n{out}\n{err}"
                    )
            finally:
                fpath.write_text(orig, encoding="utf-8")
            print(f"  [CAUGHT] {name}")

    print(f"controls: all {len(active)}/{len(active)} planted faults compiled and failed their designated test assertions!")


if __name__ == "__main__":
    main()
