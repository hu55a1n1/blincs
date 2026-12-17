#!/usr/bin/env python3
"""Static domain-separation and key-role boundary check for BLINCS (SLINCS-128[BLAKE3])."""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "src")
VERIFY_SRC_DIR = os.path.join(ROOT, "crates", "blincs-verify", "src")

SECRET_DOMS = {"KDF_SALT", "FORS_PRF", "WOTS_PRF", "SK_PRF"}
PUB_DOMS = {"K_MSG", "H_MSG_FIN", "FORS_LEAF", "FORS_NODE", "FORS_QUAD", "WOTS_CHAIN", "WOTS_QUAD", "HT_NODE"}
ALL_DOMS = SECRET_DOMS | PUB_DOMS
ALLOWED_SECRET_KEY_METHODS = {"from_keypair_seed", "derive_k_salt", "fill_dual_prf", "fors_prf_range", "wots_prf_range"}


def dom_role(name):
    return "S" if name in SECRET_DOMS else "P"


def strip_rust_comments_and_literals(src, keep_strings=False):
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if (c == "r" or (c == "b" and nxt == "r")) and i + 1 < n:
            j = i + (2 if c == "b" else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                start = i
                j += 1
                end_pat = '"' + ("#" * hashes)
                end_idx = src.find(end_pat, j)
                end_idx = n if end_idx == -1 else end_idx + len(end_pat)
                seg = src[start:end_idx]
                out.append(seg if keep_strings else ("\n" * seg.count("\n") + " "))
                i = end_idx
                continue
        if c == '"' or (c == "b" and nxt == '"'):
            start = i
            i += 2 if c == "b" else 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            seg = src[start:i]
            out.append(seg if keep_strings else ("\n" * seg.count("\n") + " "))
            continue
        if c == "'" and not keep_strings:
            if i + 2 < n and src[i + 1] == "\\":
                end_q = src.find("'", i + 3)
                if end_q != -1 and end_q - i <= 8 and "\n" not in src[i:end_q]:
                    out.append(" ")
                    i = end_q + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append(" ")
                i += 3
                continue
        out.append(c)
        i += 1
    return "".join(out)


def strip_cfg_test_items(src):
    clean = strip_rust_comments_and_literals(src, keep_strings=False)
    lines = clean.splitlines()
    out = []
    i = 0
    while i < len(lines):
        if re.match(r"^\s*#\[cfg\(\s*(?:test|all\(\s*test\b[^)]*\))\s*\)\]\s*$", lines[i]):
            i += 1
            while i < len(lines) and (not lines[i].strip() or re.match(r"^\s*#\[.*\]\s*$", lines[i])):
                i += 1
            if i < len(lines) and ";" in lines[i] and "{" not in lines[i]:
                i += 1
                continue
            depth = 0
            started = False
            while i < len(lines):
                opens, closes = lines[i].count("{"), lines[i].count("}")
                depth += opens - closes
                if opens > 0:
                    started = True
                i += 1
                if started and depth <= 0:
                    break
            if started and depth != 0:
                raise ValueError("unbalanced braces while stripping #[cfg(test)] item")
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def extract_brace_blocks(clean_src, header_pattern):
    blocks = []
    for m in re.finditer(header_pattern, clean_src):
        pos = m.end() - 1
        depth, start, i = 0, pos + 1, pos
        while i < len(clean_src):
            if clean_src[i] == "{":
                depth += 1
            elif clean_src[i] == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(clean_src[start:i])
                    break
            i += 1
    return blocks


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
    ctx_src_raw = randomness_src if randomness_src is not None else shipped_sources.get("src/randomness.rs", params_src)
    ctx_src = strip_rust_comments_and_literals(ctx_src_raw, keep_strings=True)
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
    params_clean = strip_rust_comments_and_literals(params_src, keep_strings=False)
    sec_doms = re.findall(r"const\s+DOM_([A-Z0-9_]+)\s*:\s*u64\s*=\s*(0x[0-9A-Fa-f]+|\d+);", params_clean)
    sec_names = {n for n, _ in sec_doms}
    if sec_names != SECRET_DOMS:
        errors.append(f"src/params.rs secret DOM_* {sorted(sec_names)} != expected {sorted(SECRET_DOMS)}")

    pub_doms = []
    if verify_src is not None:
        verify_clean = strip_rust_comments_and_literals(verify_src, keep_strings=False)
        pub_doms = re.findall(r"const\s+DOM_([A-Z0-9_]+)\s*:\s*u64\s*=\s*(0x[0-9A-Fa-f]+|\d+);", verify_clean)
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

    # 4. Structural key-role boundary across ALL shipped Rust files (both crates):
    struct_blocks = extract_brace_blocks(params_clean, r"\bstruct\s+SecretKey\s*\{")
    if len(struct_blocks) != 1:
        errors.append(f"expected exactly 1 struct SecretKey definition in src/params.rs, found {len(struct_blocks)}")
    elif re.search(r"\bpub\b", struct_blocks[0]):
        errors.append("struct SecretKey must keep all fields strictly private (no pub/pub(...) fields)")

    total_impls = 0
    for rel, src in shipped_sources.items():
        if rel == "src/test.rs":
            continue
        try:
            code = strip_cfg_test_items(src)
        except ValueError as e:
            errors.append(f"{rel}: {e}")
            continue
        for body in extract_brace_blocks(code, r"\bimpl\b[^{]*\bSecretKey\b[^{]*\{"):
            total_impls += 1
            for m in re.finditer(r"\bfn\s+([A-Za-z0-9_]+)\s*\([^)]*\)\s*(?:->\s*([^\{;]+))?", body):
                fn_name, ret_ty = m.group(1), (m.group(2) or "")
                if fn_name not in ALLOWED_SECRET_KEY_METHODS:
                    errors.append(f"{rel}: unexpected SecretKey method `{fn_name}` outside allowlist")
                if re.search(r"\b(?:HashEngine|TreeHasher)\b", ret_ty):
                    errors.append(f"{rel}: SecretKey::{fn_name} must not expose HashEngine/TreeHasher")
                if fn_name not in ("from_keypair_seed", "derive_k_salt") and re.search(r"&\s*\[u8|\bKEY_LEN\b", ret_ty):
                    errors.append(f"{rel}: SecretKey::{fn_name} must not expose raw key bytes")
        for name in re.findall(r"\bDOM_([A-Z0-9_]+)\b", code):
            if name in SECRET_DOMS and rel != "src/params.rs":
                errors.append(f"{rel}: secret domain DOM_{name} referenced outside SecretKey in src/params.rs")
        if rel not in ("src/params.rs", "crates/blincs-verify/src/lib.rs"):
            for stray in re.findall(r"\bconst\s+DOM_([A-Z0-9_]+)\b", code):
                errors.append(f"{rel}: stray const DOM_{stray} declared outside single-owner files")
        if rel != "src/randomness.rs" and re.search(r"\bMode::DeriveKey\s*\(", code):
            errors.append(f"{rel}: Mode::DeriveKey(...) used outside src/randomness.rs")
    if total_impls == 0:
        errors.append("no `impl SecretKey` block found")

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

    bad_stacked = dict(shipped_sources)
    bad_stacked["src/few_time.rs"] += "\n#[cfg(test)]\n#[allow(dead_code)]\nconst T: u8 = 0;\npub(crate) fn leak() { let _ = DOM_FORS_PRF; }\n"
    if not check_static(params_src, spec_text, bad_stacked, verify_src):
        raise RuntimeError("self-test failed: stacked-attribute #[cfg(test)] bypass escaped")

    bad_brace = dict(shipped_sources)
    bad_brace["src/few_time.rs"] += "\n#[cfg(test)]\nfn t() { let _ = '{'; let _ = \"{{\"; }\npub(crate) fn leak2() { let _ = DOM_WOTS_PRF; }\n"
    if not check_static(params_src, spec_text, bad_brace, verify_src):
        raise RuntimeError("self-test failed: unbalanced-brace literal in #[cfg(test)] bypass escaped")

    bad_impl2 = dict(shipped_sources)
    bad_impl2["src/params.rs"] += "\nimpl SecretKey { pub(crate) fn prf_eng(&self) -> &HashEngine { todo!() } }\n"
    if not check_static(bad_impl2["src/params.rs"], spec_text, bad_impl2, verify_src):
        raise RuntimeError("self-test failed: second impl SecretKey bypass escaped")

    bad_pub_field = params_src.replace("sk_seed: [u8; KEY_LEN],", "pub(crate) sk_seed: [u8; KEY_LEN],", 1)
    bad_pub_sources = dict(shipped_sources)
    bad_pub_sources["src/params.rs"] = bad_pub_field
    if not check_static(bad_pub_field, spec_text, bad_pub_sources, verify_src):
        raise RuntimeError("self-test failed: pub(crate) SecretKey field bypass escaped")


def collect_rust_sources(base_dir):
    out = {}
    for dirpath, _, filenames in os.walk(base_dir):
        for fn in sorted(filenames):
            if fn.endswith(".rs"):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, ROOT).replace(os.sep, "/")
                out[rel] = open(full, encoding="utf-8").read()
    return out


def main():
    params_src = open(os.path.join(SRC_DIR, "params.rs"), encoding="utf-8").read()
    spec_text = open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8").read()
    verify_src = open(os.path.join(VERIFY_SRC_DIR, "lib.rs"), encoding="utf-8").read()
    shipped = {}
    shipped.update(collect_rust_sources(SRC_DIR))
    shipped.update(collect_rust_sources(VERIFY_SRC_DIR))
    self_test(params_src, spec_text, shipped, verify_src)
    errs = check_static(params_src, spec_text, shipped, verify_src)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    print("domain_sep.py: PASS (4 CTX_* + 12 DOM_* 0x1..=0xC + blincs-verify 8-domain parity + SecretKey allowlist + 7 self-tests)")


if __name__ == "__main__":
    main()
