#!/usr/bin/env python3
"""
BLINCS (SLINCS-128[BLAKE3], rev 2026-12-10-r2) Reference Implementation & Verifier
Parameters:
  - Keypair seed: 64 B indivisible (SK_seed [32 B] || P [32 B])
  - Verifying key: 48 B (P [32 B] || root [16 B])
  - Signature: 6,656 B fixed, single-pass forward-streaming
  - Hypertree: 3 layers [8, 8, 14] (H = 30), 2-ary Merkle
  - FORS: k = 16, a = 11 (2-ary Merkle + hardcoded 4-ary QuadFold 16->4->1)
  - WOTS-MT: w = 5, L = 64, fixed buckets (23, 14, 12, 9, 6), S = 89,
    pure u64 bit-slices [57, 35, 24, 12] via Combinatorial Number System (0 B ROM tables)
    + hardcoded 4-ary QuadFold 64->16->4->1
  - 12 disjoint 58-bit domains (dom in bits [57:54], 0 < t < 2^58, flags = 0x1B, <= 32 B folded output)
  - Verify (|M| <= 64 B): 560 BLAKE3 compressions exact; Sign (512 KiB cache): 240,832 exact
"""
import json, hashlib, os, random, struct, subprocess, sys, tempfile

IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, PARENT, ROOT, KEYED_HASH = 1, 2, 4, 8, 16
FLAGS_SINGLE_XOF = KEYED_HASH | CHUNK_START | CHUNK_END | ROOT  # 0x1B (27)

COMP_COUNT = 0

def _rotr(x, n):
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF

def _g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr(s[b] ^ s[c], 7)

def b3_compress(cv_words, block_bytes, counter_t, block_len, flags):
    global COMP_COUNT
    COMP_COUNT += 1
    assert 0 <= counter_t < (1 << 58), f"t out of <2^58 stock XOF range: {counter_t:#x}"
    assert len(block_bytes) <= 64
    padded = block_bytes + b"\x00" * (64 - len(block_bytes))
    m = list(struct.unpack("<16I", padded))
    s = list(cv_words) + [
        IV[0], IV[1], IV[2], IV[3],
        counter_t & 0xFFFFFFFF, (counter_t >> 32) & 0xFFFFFFFF,
        block_len, flags,
    ]
    for r in range(7):
        _g(s, 0, 4,  8, 12, m[0],  m[1])
        _g(s, 1, 5,  9, 13, m[2],  m[3])
        _g(s, 2, 6, 10, 14, m[4],  m[5])
        _g(s, 3, 7, 11, 15, m[6],  m[7])
        _g(s, 0, 5, 10, 15, m[8],  m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7,  8, 13, m[12], m[13])
        _g(s, 3, 4,  9, 14, m[14], m[15])
        if r < 6:
            m = [m[p] for p in MSG_PERM]
    out = [0] * 16
    for i in range(8):
        out[i] = s[i] ^ s[i + 8]
        out[i + 8] = s[i + 8] ^ cv_words[i]
    return struct.pack("<16I", *out)

def b3_xof_single(key_words, msg_bytes, t, out_len=16):
    """Exact unmodified keyed BLAKE3 XOF at byte seek 64*t (t < 2^58), |msg| <= 64 B, out_len <= 32 B."""
    assert out_len <= 32, f"r2 forbids reading upper XOF bytes 32..63 (got out_len={out_len})"
    return b3_compress(key_words, msg_bytes, t, len(msg_bytes), FLAGS_SINGLE_XOF)[:out_len]

def b3_hash_unkeyed(msg_bytes, out_len=32):
    return b3_hash_tree(IV, msg_bytes, 0, out_len)

def b3_keyed_hash(key_words, msg_bytes, out_len=32):
    return b3_hash_tree(key_words, msg_bytes, KEYED_HASH, out_len)

def b3_hash_tree(key_words, msg_bytes, base_flag, out_len=32):
    if len(msg_bytes) <= 64:
        return b3_compress(key_words, msg_bytes, 0, len(msg_bytes),
                           base_flag | CHUNK_START | CHUNK_END | ROOT)[:out_len]
    def compress_chunk(chunk, chunk_idx, is_root):
        cv = list(key_words)
        n_blocks = (len(chunk) + 63) // 64
        for bi in range(n_blocks):
            blk = chunk[bi * 64 : (bi + 1) * 64]
            fl = base_flag | (CHUNK_START if bi == 0 else 0)
            if bi == n_blocks - 1:
                fl |= CHUNK_END | (ROOT if is_root else 0)
            out = b3_compress(cv, blk, chunk_idx, len(blk), fl)
            if bi == n_blocks - 1 and is_root:
                return out[:out_len]
            cv = list(struct.unpack("<8I", out[:32]))
        return struct.pack("<8I", *cv)
    chunks = [msg_bytes[i : i + 1024] for i in range(0, len(msg_bytes), 1024)]
    if len(chunks) == 1:
        return compress_chunk(chunks[0], 0, True)
    stack = []
    for ci, ch in enumerate(chunks):
        cv_bytes = compress_chunk(ch, ci, False)
        total = ci + 1
        while (total & 1) == 0:
            left = stack.pop()
            is_final = (ci == len(chunks) - 1 and len(stack) == 0)
            fl = base_flag | PARENT | (ROOT if is_final else 0)
            out = b3_compress(key_words, left + cv_bytes, 0, 64, fl)
            if is_final:
                return out[:out_len]
            cv_bytes = out[:32]
            total >>= 1
        stack.append(cv_bytes)
    while len(stack) > 1:
        right = stack.pop()
        left = stack.pop()
        is_final = (len(stack) == 0)
        fl = base_flag | PARENT | (ROOT if is_final else 0)
        out = b3_compress(key_words, left + right, 0, 64, fl)
        if is_final:
            return out[:out_len]
        stack.append(out[:32])
    return stack[0][:out_len]

# --- 58-bit Counter-Tweak Domains (dom in bits [57:54], payload in [53:0], 0 < t < 2^58) ---
DOM_K_MSG      = 0x1  # P, R (32 B) -> K_msg (32 B)
DOM_H_MSG_FIN  = 0x2  # P, D_msg (32 B) -> digest32 (32 B)
DOM_KDF_SALT  = 0x3  # SK_prf, opt_rand (32 B) -> K_salt (32 B)
DOM_FORS_PRF  = 0x4  # SK_seed, "" (0 B) -> 2 x 16 B FORS secrets (32 B folded)
DOM_FORS_LEAF = 0x5  # P, sk (16 B) -> leaf (16 B)
DOM_FORS_NODE = 0x6  # P, L||R (32 B) -> node (16 B)
DOM_FORS_QUAD = 0x7  # P, 4x16 B (64 B) -> fold node (16 B)
DOM_WOTS_PRF  = 0x8  # SK_seed, "" (0 B) -> 2 x 16 B WOTS secrets (32 B folded)
DOM_WOTS_CHAIN   = 0x9  # P, x (16 B) -> next chain node (16 B)
DOM_WOTS_QUAD = 0xA  # P, 4x16 B (64 B) -> fold node (16 B)
DOM_HT_NODE   = 0xB  # P, L||R (32 B) -> node (16 B)
DOM_SK_PRF    = 0xC  # SK_seed, P (32 B) -> SK_prf (32 B)

LAYERS = (8, 8, 14)
S1_BUCKETS, S1_SLICES, S1_SUM = (23, 14, 12, 9, 6), (57, 35, 24, 12), 89

def t_simple(dom):
    assert dom in (DOM_K_MSG, DOM_H_MSG_FIN, DOM_KDF_SALT, DOM_SK_PRF)
    return dom << 54

def t_fors_prf(ht_idx, tree_i, pair):
    assert 0 <= ht_idx < (1 << 30) and 0 <= tree_i < 16 and 0 <= pair < 1024
    return (DOM_FORS_PRF << 54) | (ht_idx << 14) | (tree_i << 10) | pair

def t_fors_leaf(ht_idx, tree_i, leaf_i):
    assert 0 <= ht_idx < (1 << 30) and 0 <= tree_i < 16 and 0 <= leaf_i < 2048
    return (DOM_FORS_LEAF << 54) | (ht_idx << 15) | (tree_i << 11) | leaf_i

def t_fors_node(ht_idx, tree_i, h, node_i):
    assert 0 <= ht_idx < (1 << 30) and 0 <= tree_i < 16 and 1 <= h <= 11 and 0 <= node_i < (2048 >> h)
    return (DOM_FORS_NODE << 54) | (ht_idx << 19) | (tree_i << 15) | (h << 11) | node_i

def t_fors_quad(ht_idx, lvl, grp):
    assert 0 <= ht_idx < (1 << 30) and lvl in (0, 1) and 0 <= grp < (4 if lvl == 0 else 1)
    return (DOM_FORS_QUAD << 54) | (ht_idx << 4) | (lvl << 2) | grp

def t_wots_prf(layer, tree_i, leaf_i, pair):
    assert 0 <= layer < 3 and 0 <= tree_i < (1 << 22) and 0 <= leaf_i < (1 << 14) and 0 <= pair < 32
    return (DOM_WOTS_PRF << 54) | (layer << 41) | (tree_i << 19) | (leaf_i << 5) | pair

def t_wots_chain(layer, tree_i, leaf_i, chain_i, step):
    assert 0 <= layer < 3 and 0 <= tree_i < (1 << 22) and 0 <= leaf_i < (1 << 14)
    assert 0 <= chain_i < 64 and 0 <= step < 4
    return (DOM_WOTS_CHAIN << 54) | (layer << 44) | (tree_i << 22) | (leaf_i << 8) | (chain_i << 2) | step

def t_wots_quad(layer, tree_i, leaf_i, lvl, grp):
    assert 0 <= layer < 3 and 0 <= tree_i < (1 << 22) and 0 <= leaf_i < (1 << 14)
    assert 0 <= lvl <= 2 and 0 <= grp < (16 >> (2 * lvl))
    return (DOM_WOTS_QUAD << 54) | (layer << 42) | (tree_i << 20) | (leaf_i << 6) | (lvl << 4) | grp

def t_ht_node(layer, tree_i, h, node_i):
    assert 0 <= layer < 3 and 0 <= tree_i < (1 << 22) and 1 <= h <= LAYERS[layer]
    assert 0 <= node_i < ((1 << LAYERS[layer]) >> h)
    return (DOM_HT_NODE << 54) | (layer << 40) | (tree_i << 18) | (h << 14) | node_i

def comb_u64(n, k):
    """On-the-fly integer binomial C(n, k); max intermediate fits in uint64 (< 2^62)."""
    if k < 0 or k > n:
        return 0
    if k > n - k:
        k = n - k
    res = 1
    for i in range(1, k + 1):
        res = (res * (n - k + i)) // i
    return res

def unrank_comb(n, k, r):
    """Combinatorial Number System: r = sum_{j=0}^{k-1} C(p_j, j+1), 0 <= p_0 < ... < p_{k-1} < n."""
    assert 0 <= r < comb_u64(n, k)
    p, top = [0] * k, n - 1
    for j in range(k - 1, -1, -1):
        m = j + 1
        x = top
        c = comb_u64(x, m)
        while c > r:
            c = (c * (x - m)) // x
            x -= 1
        p[j] = x
        r -= c
        top = x - 1
    assert r == 0
    return p

def rank_comb(n, k, chosen):
    assert len(chosen) == k and all(0 <= chosen[i] < n for i in range(k))
    assert all(chosen[i] < chosen[i + 1] for i in range(k - 1))
    return sum(comb_u64(pj, j + 1) for j, pj in enumerate(chosen))

def wots_mt_unrank(digest16):
    val = int.from_bytes(digest16, "little")
    digits, avail, bit_pos = [-1] * 64, list(range(64)), 0
    for d_val, (cnt, nb) in enumerate(zip(S1_BUCKETS[:-1], S1_SLICES)):
        r = (val >> bit_pos) & ((1 << nb) - 1)
        bit_pos += nb
        picks = unrank_comb(len(avail), cnt, r)
        pick_set = set(picks)
        for p in picks:
            digits[avail[p]] = d_val
        avail = [avail[i] for i in range(len(avail)) if i not in pick_set]
    assert len(avail) == S1_BUCKETS[-1]
    for idx in avail:
        digits[idx] = 4
    return digits

def wots_mt_rank(digits):
    assert len(digits) == 64
    avail, val, bit_pos = list(range(64)), 0, 0
    for d_val, (cnt, nb) in enumerate(zip(S1_BUCKETS[:-1], S1_SLICES)):
        picks = [i for i, idx in enumerate(avail) if digits[idx] == d_val]
        assert len(picks) == cnt
        r = rank_comb(len(avail), cnt, picks)
        assert r < (1 << nb)
        val |= (r << bit_pos)
        bit_pos += nb
        pick_set = set(picks)
        avail = [avail[i] for i in range(len(avail)) if i not in pick_set]
    assert len(avail) == S1_BUCKETS[-1] and all(digits[idx] == 4 for idx in avail)
    return val.to_bytes(16, "little")

def quad_fold_64(P_w, nodes64, layer, tree_idx, leaf_idx):
    assert len(nodes64) == 64
    lvl1 = [b3_xof_single(P_w, b"".join(nodes64[4*i : 4*i+4]),
                          t_wots_quad(layer, tree_idx, leaf_idx, 0, i), 16) for i in range(16)]
    lvl2 = [b3_xof_single(P_w, b"".join(lvl1[4*i : 4*i+4]),
                          t_wots_quad(layer, tree_idx, leaf_idx, 1, i), 16) for i in range(4)]
    return b3_xof_single(P_w, b"".join(lvl2),
                         t_wots_quad(layer, tree_idx, leaf_idx, 2, 0), 16)

def quad_fold_16(P_w, roots16, ht_idx):
    assert len(roots16) == 16
    lvl1 = [b3_xof_single(P_w, b"".join(roots16[4*i : 4*i+4]),
                          t_fors_quad(ht_idx, 0, i), 16) for i in range(4)]
    return b3_xof_single(P_w, b"".join(lvl1),
                         t_fors_quad(ht_idx, 1, 0), 16)

def wots_pk(SK_w, P_w, layer, tree_idx, leaf_idx):
    endpoints = []
    for p in range(32):
        raw32 = b3_xof_single(SK_w, b"", t_wots_prf(layer, tree_idx, leaf_idx, p), 32)
        for j in range(2):
            ci = 2 * p + j
            x = raw32[16*j : 16*(j+1)]
            for step in range(4):
                x = b3_xof_single(P_w, x, t_wots_chain(layer, tree_idx, leaf_idx, ci, step), 16)
            endpoints.append(x)
    return quad_fold_64(P_w, endpoints, layer, tree_idx, leaf_idx)

def wots_sign(SK_w, P_w, digest16, layer, tree_idx, leaf_idx):
    v = wots_mt_unrank(digest16)
    sig = []
    for p in range(32):
        raw32 = b3_xof_single(SK_w, b"", t_wots_prf(layer, tree_idx, leaf_idx, p), 32)
        for j in range(2):
            ci = 2 * p + j
            x = raw32[16*j : 16*(j+1)]
            for step in range(4 - v[ci]):
                x = b3_xof_single(P_w, x, t_wots_chain(layer, tree_idx, leaf_idx, ci, step), 16)
            sig.append(x)
    return b"".join(sig)

def wots_verify_pk(P_w, digest16, sig_bytes, layer, tree_idx, leaf_idx):
    v = wots_mt_unrank(digest16)
    endpoints = []
    for ci in range(64):
        x = sig_bytes[16*ci : 16*(ci+1)]
        for step in range(4 - v[ci], 4):
            x = b3_xof_single(P_w, x, t_wots_chain(layer, tree_idx, leaf_idx, ci, step), 16)
        endpoints.append(x)
    return quad_fold_64(P_w, endpoints, layer, tree_idx, leaf_idx)

def build_merkle_2(P_w, leaves, addr_fn):
    layers = [list(leaves)]
    h = 1
    while len(layers[-1]) > 1:
        cur = layers[-1]
        layers.append([b3_xof_single(P_w, cur[2*i] + cur[2*i+1], addr_fn(h, i), 16) for i in range(len(cur)//2)])
        h += 1
    return layers

def auth_path_2(layers, idx):
    path = []
    for lv in range(len(layers) - 1):
        path.append(layers[lv][idx ^ 1])
        idx >>= 1
    return b"".join(path)

def verify_merkle_2(P_w, leaf, idx, path_bytes, height, addr_fn):
    cur = leaf
    for h in range(1, height + 1):
        sib = path_bytes[16*(h-1) : 16*h]
        blk = (sib + cur) if (idx & 1) else (cur + sib)
        cur = b3_xof_single(P_w, blk, addr_fn(h, idx >> 1), 16)
        idx >>= 1
    return cur

def fors_sign_and_pk(SK_w, P_w, ht_idx, indices16):
    roots, sig_parts = [], []
    for ti in range(16):
        sks, leaves = [], []
        for p in range(1024):
            raw32 = b3_xof_single(SK_w, b"", t_fors_prf(ht_idx, ti, p), 32)
            for j in range(2):
                li = 2 * p + j
                sk_l = raw32[16*j : 16*(j+1)]
                sks.append(sk_l)
                leaves.append(b3_xof_single(P_w, sk_l, t_fors_leaf(ht_idx, ti, li), 16))
        tree = build_merkle_2(P_w, leaves, lambda h, node_i, t=ti: t_fors_node(ht_idx, t, h, node_i))
        roots.append(tree[-1][0])
        sel = indices16[ti]
        sig_parts.append(sks[sel])
        sig_parts.append(auth_path_2(tree, sel))
    return b"".join(sig_parts), quad_fold_16(P_w, roots, ht_idx)

def fors_verify_pk(P_w, ht_idx, indices16, fors_sig_bytes):
    roots, stride = [], 16 * 12
    for ti in range(16):
        chunk = fors_sig_bytes[ti*stride : (ti+1)*stride]
        sel = indices16[ti]
        leaf = b3_xof_single(P_w, chunk[:16], t_fors_leaf(ht_idx, ti, sel), 16)
        roots.append(verify_merkle_2(P_w, leaf, sel, chunk[16:], 11,
                                     lambda h, node_i, t=ti: t_fors_node(ht_idx, t, h, node_i)))
    return quad_fold_16(P_w, roots, ht_idx)

def derive_sk_prf(SK_w, P_bytes):
    return b3_xof_single(SK_w, P_bytes, t_simple(DOM_SK_PRF), 32)

def derive_R(SK_prf_bytes, opt_rand32, msg_bytes):
    K_salt = b3_xof_single(struct.unpack("<8I", SK_prf_bytes), opt_rand32, t_simple(DOM_KDF_SALT), 32)
    return b3_keyed_hash(struct.unpack("<8I", K_salt), msg_bytes, 32)

def h_msg(P_w, R32, msg_bytes):
    K_msg = b3_xof_single(P_w, R32, t_simple(DOM_K_MSG), 32)
    D_msg = b3_keyed_hash(struct.unpack("<8I", K_msg), msg_bytes, 32)
    digest32 = b3_xof_single(P_w, D_msg, t_simple(DOM_H_MSG_FIN), 32)
    bits = int.from_bytes(digest32, "little")
    return [(bits >> (11 * i)) & 0x7FF for i in range(16)], (bits >> 176) & ((1 << 30) - 1), D_msg, digest32

def build_ht_subtree_with_sig(SK_w, P_w, layer, tree_idx, height, sig_leaf_i=None, digest16=None):
    leaves, wsig = [], None
    for li in range(1 << height):
        if li == sig_leaf_i:
            v = wots_mt_unrank(digest16)
            sig_nodes, endpoints = [], []
            for p in range(32):
                raw32 = b3_xof_single(SK_w, b"", t_wots_prf(layer, tree_idx, li, p), 32)
                for j in range(2):
                    ci = 2 * p + j
                    x = raw32[16*j : 16*(j+1)]
                    cut = 4 - v[ci]
                    for step in range(4):
                        if step == cut:
                            sig_nodes.append(x)
                        x = b3_xof_single(P_w, x, t_wots_chain(layer, tree_idx, li, ci, step), 16)
                    if cut == 4:
                        sig_nodes.append(x)
                    endpoints.append(x)
            wsig = b"".join(sig_nodes)
            leaves.append(quad_fold_64(P_w, endpoints, layer, tree_idx, li))
        else:
            leaves.append(wots_pk(SK_w, P_w, layer, tree_idx, li))
    return build_merkle_2(P_w, leaves, lambda h, node_i: t_ht_node(layer, tree_idx, h, node_i)), wsig

def sign_with_top_cache(keypair_seed64, top_tree_layers, msg_bytes, opt_rand=None):
    assert len(keypair_seed64) == 64
    if opt_rand is None:
        opt_rand = os.urandom(32)
    assert len(opt_rand) == 32
    SK_seed, P_bytes = keypair_seed64[:32], keypair_seed64[32:]
    SK_w, P_w = struct.unpack("<8I", SK_seed), struct.unpack("<8I", P_bytes)
    SK_prf = derive_sk_prf(SK_w, P_bytes)
    R = derive_R(SK_prf, opt_rand, msg_bytes)
    fors_indices, ht_idx, _, _ = h_msg(P_w, R, msg_bytes)
    fors_sig, cur_root = fors_sign_and_pk(SK_w, P_w, ht_idx, fors_indices)
    parts, rem_idx = [R, fors_sig], ht_idx
    for ell, h in enumerate(LAYERS):
        leaf_i, tree_i = rem_idx & ((1 << h) - 1), rem_idx >> h
        if ell == 2:
            wsig = wots_sign(SK_w, P_w, cur_root, ell, tree_i, leaf_i)
            tree = top_tree_layers
        else:
            tree, wsig = build_ht_subtree_with_sig(SK_w, P_w, ell, tree_i, h, leaf_i, cur_root)
        parts.append(wsig)
        parts.append(auth_path_2(tree, leaf_i))
        cur_root = tree[-1][0]
        rem_idx = tree_i
    return b"".join(parts)

def verify(pk48, msg_bytes, sig_bytes):
    if len(pk48) != 48 or len(sig_bytes) != 6656:
        return False
    P_bytes, PK_root = pk48[:32], pk48[32:]
    P_w = struct.unpack("<8I", P_bytes)
    fors_indices, ht_idx, _, _ = h_msg(P_w, sig_bytes[:32], msg_bytes)
    cur_root = fors_verify_pk(P_w, ht_idx, fors_indices, sig_bytes[32 : 32 + 3072])
    pos, rem_idx = 32 + 3072, ht_idx
    for ell, h in enumerate(LAYERS):
        leaf_i, tree_i = rem_idx & ((1 << h) - 1), rem_idx >> h
        wsig = sig_bytes[pos : pos + 1024]; pos += 1024
        apath = sig_bytes[pos : pos + 16 * h]; pos += 16 * h
        wpk = wots_verify_pk(P_w, cur_root, wsig, ell, tree_i, leaf_i)
        cur_root = verify_merkle_2(P_w, wpk, leaf_i, apath, h,
                                   lambda lv, node_i, l=ell, ti=tree_i: t_ht_node(l, ti, lv, node_i))
        rem_idx = tree_i
    assert pos == 6656
    return cur_root == PK_root

def verify_kat_json(kat_path):
    global COMP_COUNT
    with open(kat_path, "r") as f:
        kat = json.load(f)
    for d in kat["domain_kats"]:
        kw = struct.unpack("<8I", bytes.fromhex(d["key"]))
        inp = bytes.fromhex(d["input"])
        if d["mode"] == "xof":
            got = b3_xof_single(kw, inp, int(d["counter_t_hex"], 16), d["out_len"])
        else:
            got = b3_keyed_hash(kw, inp, d["out_len"])
        assert got.hex() == d["output"], f"Domain KAT mismatch on {d['name']}"
    for c in kat["chunk_kats"]:
        kw = struct.unpack("<8I", bytes.fromhex(c["key"]))
        msg = bytes(i % 251 for i in range(c["msg_len"]))
        COMP_COUNT = 0
        got = b3_keyed_hash(kw, msg, 32)
        assert got.hex() == c["output"] and COMP_COUNT == c["compressions"]
    w = kat["wots_mt_kat"]
    v = wots_mt_unrank(bytes.fromhex(w["digest16"]))
    assert v == w["digits"] and sum(v) == 89 and wots_mt_rank(v).hex() == w["digest16"]
    kp = bytes.fromhex(kat["keypair_seed"])
    pk = bytes.fromhex(kat["pk"])
    SK_w, P_w = struct.unpack("<8I", kp[:32]), struct.unpack("<8I", kp[32:])
    assert derive_sk_prf(SK_w, kp[32:]).hex() == kat["sk_prf"]
    assert wots_pk(SK_w, P_w, 2, 0, 0).hex() == kat["l2_leaf0"]
    assert wots_pk(SK_w, P_w, 2, 0, 1).hex() == kat["l2_leaf1"]
    for vec in kat["vectors"]:
        msg = bytes.fromhex(vec["msg_hex"])
        sig = bytes.fromhex(vec["sig_hex"])
        assert len(sig) == 6656
        assert b3_hash_unkeyed(sig, 32).hex() == vec["sig_blake3"]
        assert hashlib.sha256(sig).hexdigest() == vec["sig_sha256"]
        opt = bytes.fromhex(vec["opt_rand"])
        R = derive_R(bytes.fromhex(kat["sk_prf"]), opt, msg)
        assert R.hex() == vec["R"] and sig[:32] == R
        fi, hi, dmsg, dig32 = h_msg(P_w, R, msg)
        assert fi == vec["fors_indices"] and hi == vec["ht_idx"]
        assert dmsg.hex() == vec["D_msg"] and dig32.hex() == vec["digest32"]
        COMP_COUNT = 0
        ok = verify(pk, msg, sig)
        assert ok and COMP_COUNT == vec["verify_comps"], f"Vec {vec['id']}: ok={ok}, comps={COMP_COUNT}"
        fsig, v0 = fors_sign_and_pk(SK_w, P_w, hi, fi)
        assert fsig == sig[32:3104] and v0.hex() == vec["fors_root"]
        t0, wsig0 = build_ht_subtree_with_sig(SK_w, P_w, 0, hi >> 8, 8, hi & 0xFF, v0)
        assert wsig0 == sig[3104:4128] and auth_path_2(t0, hi & 0xFF) == sig[4128:4256]
        assert t0[-1][0].hex() == vec["l0_root"]
        t1, wsig1 = build_ht_subtree_with_sig(SK_w, P_w, 1, hi >> 16, 8, (hi >> 8) & 0xFF, t0[-1][0])
        assert wsig1 == sig[4256:5280] and auth_path_2(t1, (hi >> 8) & 0xFF) == sig[5280:5408]
        assert t1[-1][0].hex() == vec["l1_root"]
        wsig2 = wots_sign(SK_w, P_w, t1[-1][0], 2, 0, hi >> 16)
        assert wsig2 == sig[5408:6432]
        assert not verify(pk[:-1], msg, sig)
        assert not verify(pk + b"\x00", msg, sig)
        assert not verify(pk, msg, sig[:-1])
        assert not verify(pk, msg, sig + b"\x00")
        for off in [0, 15, 31, 32, 47, 48, 223, 224, 1500, 3103, 3104, 4127, 4128, 4255,
                    4256, 5279, 5280, 5407, 5408, 6431, 6432, 6655]:
            bad = bytearray(sig); bad[off] ^= 0x01
            assert not verify(pk, msg, bytes(bad))
        bad_pk = bytearray(pk); bad_pk[0] ^= 1
        assert not verify(bytes(bad_pk), msg, sig)
        bad_pk2 = bytearray(pk); bad_pk2[32] ^= 1
        assert not verify(bytes(bad_pk2), msg, sig)
        if len(msg) > 0:
            bad_m = bytearray(msg); bad_m[0] ^= 1
            assert not verify(pk, bytes(bad_m), sig)
        else:
            assert not verify(pk, b"\x00", sig)
    print(f"[PASS] Full Python cross-verification of {kat_path}: "
          f"{len(kat['domain_kats'])} domain + {len(kat['chunk_kats'])} chunk + 1 WOTS-MT + "
          f"{len(kat['vectors'])} E2E (Sign+Verify) + {len(kat['vectors'])*29} negative tests!")

def self_test():
    global COMP_COUNT
    key = bytes(range(32))
    key_w = struct.unpack("<8I", key)
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        kf = tf.name
    try:
        for t in [0, 1, 987654321012345, (1 << 58) - 1]:
            msg = bytes((i * 7 + t) & 0xFF for i in range(64))
            with open(kf, "wb") as f:
                f.write(msg)
            p = subprocess.run(["b3sum", "--keyed", "--raw", "--seek", str(64 * t), "-l", "32", kf],
                               input=key, capture_output=True, check=True)
            assert b3_xof_single(key_w, msg, t, 32) == p.stdout
    finally:
        if os.path.exists(kf):
            os.remove(kf)
    print("[PASS] Stock b3sum --keyed --raw --seek 64*t -l 32 bit-for-bit match (4/4 incl. t = 2^58 - 1)!")

    rng = random.Random(20261210)
    prev = None
    for _ in range(25000):
        d16 = rng.randbytes(16)
        v = wots_mt_unrank(d16)
        assert sum(v) == 89
        for val in range(5):
            assert v.count(val) == S1_BUCKETS[val]
        assert wots_mt_rank(v) == d16
        if prev is not None and prev[0] != d16:
            assert any(v[i] < prev[1][i] for i in range(64))
        prev = (d16, v)
    print("[PASS] WOTS-MT S1 [57,35,24,12]: 25,000/25,000 exact Rank/Unrank + fixed buckets + antichain!")

    kp_seed = bytes(range(0x00, 0x20)) + bytes(range(0x40, 0x60))
    SK_w, P_w = struct.unpack("<8I", kp_seed[:32]), struct.unpack("<8I", kp_seed[32:])
    msg = b"BLINCS test message (<= 64 B single block)"
    opt = bytes(range(0x80, 0xA0))
    R = derive_R(derive_sk_prf(SK_w, kp_seed[32:]), opt, msg)
    _, ht_idx, _, _ = h_msg(P_w, R, msg)
    l2_leaf = ht_idx >> 16
    leaves = [bytes([i & 0xFF]) * 16 for i in range(1 << 14)]
    leaves[l2_leaf] = wots_pk(SK_w, P_w, 2, 0, l2_leaf)
    top_tree = build_merkle_2(P_w, leaves, lambda h, ni: t_ht_node(2, 0, h, ni))
    pk48 = kp_seed[32:] + top_tree[-1][0]

    COMP_COUNT = 0
    sig = sign_with_top_cache(kp_seed, top_tree, msg, opt_rand=opt)
    sc = COMP_COUNT
    assert len(sig) == 6656 and sc == 240832, f"Sign mismatch: len={len(sig)}, comps={sc}"

    COMP_COUNT = 0
    ok = verify(pk48, msg, sig)
    vc = COMP_COUNT
    assert ok and vc == 560, f"Verify mismatch: ok={ok}, comps={vc}"
    print(f"[PASS] End-to-end Sign -> Verify: PK=48 B | Sig=6,656 B | Sign={sc:,} EXACT | Verify={vc} EXACT!")

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify-kat":
        verify_kat_json(sys.argv[2])
    else:
        self_test()
