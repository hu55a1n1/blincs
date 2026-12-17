#!/usr/bin/env python3
"""Static domain-separation and key-role boundary check for BLINCS (SLINCS-128[BLAKE3])."""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "src")

SECRET_DOMS = {"KDF_SALT", "FORS_PRF", "WOTS_PRF", "SK_PRF"}
PUB_DOMS = {"K_MSG", "H_MSG_FIN", "FORS_LEAF", "FORS_NODE", "FORS_QUAD", "WOTS_CHAIN", "WOTS_QUAD", "HT_NODE"}
ALL_DOMS = SECRET_DOMS | PUB_DOMS


def dom_role(name):
    return "S" if name in SECRET_DOMS else "P"


def strip_cfg_test_items(src):
    out = []
    lines = src.splitlines()
    i = 0
    while i < len(lines):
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
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def parse_spec_contexts(spec_text):
    m = re.search(r"## (?:\d+\.\s+)?Key-[Dd]erivation [Cc]ontexts(.*?)(?=\n## |\Z)", spec_text, re.S)
    if not m:
        return None, ["Key-derivation contexts table not found in SPEC.md"]
    rows = re.findall(r'^\|\s*`([A-Z0-9_]+)`\s*\|\s*`"([^"]+)"`\s*\|', m.group(1), re.M)
    out, errs = {}, []
    for name, val in rows:
        if name in out:
            errs.append(f"duplicate SPEC.md context row for {name}")
        out[name] = val
    return out, errs


def parse_spec_domains(spec_text):
    m = re.search(r"## (?:\d+\.\s+)?Keyed BLAKE3 Counter-Tweak Domains(.*?)(?=\n## |\Z)", spec_text, re.S)
    if not m:
        return None, ["Keyed BLAKE3 Counter-Tweak Domains table not found in SPEC.md"]
    rows = re.findall(r"^\|\s*`(S|P)`\s*\|\s*`0x([0-9A-Fa-f]+)\s+([A-Z0-9_]+)`\s*\|", m.group(1), re.M)
    out, errs = {}, []
    for role, tag_hex, name in rows:
        tag = int(tag_hex, 16)
        if tag in out:
            errs.append(f"duplicate SPEC.md domain tag 0x{tag:x}")
        out[tag] = (name, role)
    return out, errs


def check_static(params_src, spec_text, shipped_sources, verify_src=None, randomness_src=None):
    errors = []

    # 1. Exact 1-to-1 CTX_* equality between src/randomness.rs and SPEC.md (4 local Randomness contexts).
    ctx_src = randomness_src if randomness_src is not None else shipped_sources.get("src/randomness.rs", params_src)
    ctxs = re.findall(r'const\s+CTX_([A-Z0-9_]+)\s*:\s*&str\s*=\s*"([^"]+)";', ctx_src)
    if len(ctxs) != 4:
        errors.append(f"expected 4 CTX_* constants in src/randomness.rs, found {len(ctxs)}")
    rust_ctx_map, seen_vals = {}, {}
    for name, val in ctxs:
        if val in seen_vals:
            errors.append(f"duplicate context string {val!r} for CTX_{name} and CTX_{seen_vals[val]}")
        seen_vals[val] = name
        rust_ctx_map[name] = val

    spec_ctx_map, spec_ctx_errs = parse_spec_contexts(spec_text)
    errors.extend(spec_ctx_errs)
    if spec_ctx_map is not None and rust_ctx_map != spec_ctx_map:
        errors.append(f"src/randomness.rs CTX_* map != SPEC.md table (rust={sorted(rust_ctx_map.items())}, spec={sorted(spec_ctx_map.items())})")

    # 2. Single-owner DOM_* split:
    #    - `crates/blincs-verify/src/lib.rs` defines the exact 8 public (`P`) domains.
    #    - `src/params.rs` defines the exact 4 secret (`S`) domains (and re-exports the 8 public ones).
    #    Their disjoint union must match `SPEC.md`'s 12 domains (`0x1..=0xC`) 1-to-1.
    sec_doms = re.findall(r"const\s+DOM_([A-Z0-9_]+)\s*:\s*u64\s*=\s*(0x[0-9A-Fa-f]+|\d+);", params_src)
    sec_names = {n for n, _ in sec_doms}
    if sec_names != SECRET_DOMS:
        errors.append(f"src/params.rs secret DOM_* {sorted(sec_names)} != expected {sorted(SECRET_DOMS)}")

    pub_doms = []
    if verify_src is not None:
        pub_doms = re.findall(r"const\s+DOM_([A-Z0-9_]+)\s*:\s*u64\s*=\s*(0x[0-9A-Fa-f]+|\d+);", verify_src)
        pub_names = {n for n, _ in pub_doms}
        if pub_names != PUB_DOMS:
            errors.append(f"blincs-verify public DOM_* {sorted(pub_names)} != expected {sorted(PUB_DOMS)}")

    rust_dom_map = {}
    for name, raw_tag in sec_doms + pub_doms:
        tag = int(raw_tag, 0)
        if not (1 <= tag <= 0xC):
            errors.append(f"DOM_{name} tag 0x{tag:x} outside 0x1..=0xC")
        if tag in rust_dom_map:
            errors.append(f"duplicate DOM_* tag 0x{tag:x} for {name} and {rust_dom_map[tag]}")
        rust_dom_map[tag] = (name, dom_role(name))

    spec_dom_map, spec_dom_errs = parse_spec_domains(spec_text)
    errors.extend(spec_dom_errs)
    if spec_dom_map is not None and rust_dom_map != spec_dom_map:
        errors.append(f"Rust DOM_* table != SPEC.md table (rust={rust_dom_map}, spec={spec_dom_map})")

    # 3. Also verify reference/blincs.py defines the exact same 12 DOM_* constants as SPEC.md
    #    (strict 1-to-1 equality: no missing file, no duplicate names or numeric tags).
    ref_path = os.path.join(ROOT, "reference", "blincs.py")
    if not os.path.isfile(ref_path):
        errors.append("reference/blincs.py missing")
    elif spec_dom_map is not None:
        ref_src = open(ref_path, encoding="utf-8").read()
        py_decls = re.findall(r"^DOM_([A-Z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+|\d+)\b", ref_src, re.M)
        py_doms = {}
        seen_py_names = set()
        for n, t_str in py_decls:
            t_val = int(t_str, 0)
            if n in seen_py_names:
                errors.append(f"duplicate Python DOM_{n} declaration in reference/blincs.py")
            seen_py_names.add(n)
            if t_val in py_doms:
                errors.append(f"duplicate Python DOM value 0x{t_val:X} in reference/blincs.py")
            py_doms[t_val] = (n, dom_role(n))
        if len(py_decls) != len(spec_dom_map) or py_doms != spec_dom_map:
            errors.append(f"reference/blincs.py DOM_* {py_doms} != SPEC.md {spec_dom_map}")

    # 4. Structural key-role boundary: SecretKey never exports raw key/HashEngine, and secret
    # DOM_* tags appear ONLY inside src/params.rs.
    sec_impl = re.search(r"impl\s+SecretKey\s*\{(.*?)\n\}", params_src, re.S)
    if not sec_impl or re.search(r"\bfn\s+(?:engine|hasher)\b|->\s*(?:HashEngine|TreeHasher)\b", sec_impl.group(1)):
        errors.append("SecretKey must not expose a raw HashEngine/TreeHasher (use narrow secret-domain methods)")
    for rel, src in shipped_sources.items():
        code = strip_cfg_test_items(src)
        for name in re.findall(r"\bDOM_([A-Z0-9_]+)\b", code):
            if name in SECRET_DOMS and rel != "src/params.rs":
                errors.append(f"{rel}: secret domain DOM_{name} referenced outside SecretKey in src/params.rs")

    return errors


def self_test(params_src, spec_text, shipped_sources, verify_src):
    bad_ctx_src = shipped_sources["src/randomness.rs"].replace(
        '"BLINCS 2026-12-08 randomness: next seed"',
        '"BLINCS 2026-12-08 randomness: mix"',
        1,
    )
    if not any("duplicate context string" in e for e in check_static(params_src, spec_text, shipped_sources, verify_src, randomness_src=bad_ctx_src)):
        raise RuntimeError("self-test failed: duplicate CTX diagnostic not triggered")

    bad_dom = params_src.replace("DOM_SK_PRF: u64 = 0xC;", "DOM_SK_PRF: u64 = 0xB;", 1)
    if not any("duplicate DOM_* tag" in e for e in check_static(bad_dom, spec_text, shipped_sources, verify_src)):
        raise RuntimeError("self-test failed: duplicate DOM tag diagnostic not triggered")

    bad_role = dict(shipped_sources)
    bad_role["src/few_time.rs"] = bad_role["src/few_time.rs"] + "\nlet _ = DOM_FORS_PRF;\n"
    if not check_static(params_src, spec_text, bad_role, verify_src):
        raise RuntimeError("self-test failed: secret-domain boundary leak escaped")


def main():
    params_src = open(os.path.join(SRC_DIR, "params.rs")).read()
    spec_text = open(os.path.join(ROOT, "SPEC.md")).read()
    verify_src = open(os.path.join(ROOT, "crates", "blincs-verify", "src", "lib.rs")).read()
    shipped = {
        f"src/{fn}": open(os.path.join(SRC_DIR, fn)).read()
        for fn in sorted(os.listdir(SRC_DIR))
        if fn.endswith(".rs")
    }
    self_test(params_src, spec_text, shipped, verify_src)
    errs = check_static(params_src, spec_text, shipped, verify_src)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    print("domain_sep.py: PASS (4 CTX_* + 12 DOM_* 0x1..=0xC + blincs-verify 8-domain parity + SecretKey boundary + 3 self-tests)")


if __name__ == "__main__":
    main()
