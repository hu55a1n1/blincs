# BLINCS Domain & Context Tables (CI Contract)

The normative specification for **BLINCS** is [`BLINCS_SPEC.pdf`](https://servil-software-factory.github.io/blincs-paper/BLINCS_SPEC.pdf). This file retains only the two tables checked statically by `tools/domain_sep.py` against `src/params.rs` and `crates/blincs-verify/src/lib.rs`.

## Key-Derivation Contexts

Local host `Randomness` ratchet contexts (not part of the wire protocol):

| Constant | Context String |
|---|---|
| `MIX` | `"BLINCS 2026-12-08 randomness: mix"` |
| `NEXT_SEED` | `"BLINCS 2026-12-08 randomness: next seed"` |
| `RUN_KEY` | `"BLINCS 2026-12-08 randomness: key of this run"` |
| `KEYGEN_KEY` | `"BLINCS 2026-12-08 randomness: keygen key"` |

## Keyed BLAKE3 Counter-Tweak Domains

| Key | Domain | Counter `t` Layout (bits `[53:0]`; bits `[57:54] = dom`) | Input `B` | Out |
|---|---|---|---|---|
| `P` | `0x1 K_MSG` | `0` | `R` (32 B) | 32 B |
| `P` | `0x2 H_MSG_FIN` | `0` | `D_msg` (32 B) | 32 B |
| `S` | `0x3 KDF_SALT` | `0` (`sk_prf` key) | `opt_rand` (32 B) | 32 B |
| `S` | `0x4 FORS_PRF` | `(J << 14) \| (i << 10) \| pair` | `""` (0 B) | 32 B |
| `P` | `0x5 FORS_LEAF` | `(J << 15) \| (i << 11) \| g` | `s` (16 B) | 16 B |
| `P` | `0x6 FORS_NODE` | `(J << 19) \| (i << 15) \| (h << 11) \| u` | `L \|\| R` (32 B) | 16 B |
| `P` | `0x7 FORS_QUAD` | `(J << 4) \| (lvl << 2) \| q` | `4 x 16 B` (64 B) | 16 B |
| `S` | `0x8 WOTS_PRF` | `(l << 41) \| (tree << 19) \| (leaf << 5) \| pair` | `""` (0 B) | 32 B |
| `P` | `0x9 WOTS_CHAIN` | `(l << 44) \| (tree << 22) \| (leaf << 8) \| (c << 2) \| step` | `x` (16 B) | 16 B |
| `P` | `0xA WOTS_QUAD` | `(l << 42) \| (tree << 20) \| (leaf << 6) \| (lvl << 4) \| q` | `4 x 16 B` (64 B) | 16 B |
| `P` | `0xB HT_NODE` | `(l << 40) \| (tree << 18) \| (h << 14) \| u` | `L \|\| R` (32 B) | 16 B |
| `S` | `0xC SK_PRF` | `0` (`sk_seed` key) | `P` (32 B) | 32 B |
