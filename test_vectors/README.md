# Canonical BLINCS (`SLINCS-128[BLAKE3]`, `rev 2026-12-10-r2`) Test Vectors

Canonical byte-for-byte test vectors for **BLINCS** (`SLINCS-128[BLAKE3]`, `rev 2026-12-10-r2`, `64 B` seed, `48 B` verifying key `P || root`, `[8, 8, 14]` hypertree, `16 × 2^{11}` FORS, `32 B` folded Dual PRF on `0x4`/`0x8`, zero-grinding zero-table `WOTS-MT` `w = 5, L = 64, S = 89`, 4-ary `64 B` single-block `WOTS_QUAD`/`FORS_QUAD`, standard BLAKE3 keyed compression `t < 2^{58}`, `6,656`-byte fixed wire layout).

The three end-to-end vectors in `blincs_v2_kat.json` are checked across five paths:
1. Host `blincs::SigningKey`
2. `#![no_std]` `blincs::CompactSigningKey`
3. `#![no_std]` `blincs_verify::VerifyingKey::verify` (slice)
4. `#![no_std]` `blincs_verify::VerifyingKey::verify_streaming` (forward-streaming `0 -> 6,656 B`)
5. Independent pure-Python standard-BLAKE3 oracle [`reference/blincs.py`](../reference/blincs.py)

## `blincs_v2_kat.json`

- **SHA-256:** `f2a8d7e4235166fdfaa677e485e45e3ab5ed11b23de1ea829a4465437a5d6cb3`
- **BLAKE3:**  `8a2b93ad1a2194066dc03da1949619ab2fea13c69cee84fdd7f932e3596b2aae`
- **Vectors (`3 × 6,656 B`):** empty (`0 B`), short ASCII (`28 B`), and multi-chunk (`1,025 B`), plus 87 negative conformance cases (29 per vector) across every wire section.
