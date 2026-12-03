# Ambiguities found by `sponge12_check.py`

Written from spec 01 §1.1–1.2, 04 §4.2/§4.5, 05 §5.10 and D45/D46/D57 only (no Rust source, no
other refimpl module). Every m1b/m9 vector the checker covers matched on the first run; the
items below are the places where the spec text alone left a choice. The vectors confirm the
choice where noted.

| # | Spec location | Question | Resolution |
|---|---|---|---|
| A1 | 04 §4.5 `s_i = Sponge12([DS_STMT, len(statement)] ‖ …)` | Is `len` the number of field elements or of bytes? | Field elements (62 for 2→2, 110 for 8→2). Confirmed by m1b `statements[].hash`. Suggest writing "number of field elements". |
| A2 | 04 §4.5 "Merkle root … padded with the zero 12-element digest to a power of two" | Is the padding applied at the leaf level, and how are `m = 0`/`m = 1` handled? | Leaves are padded with `Z_0` to the next power of two; `m = 0` gives `Z_0` and `m = 1` gives `s_1` (01 §1.2 conventions). This is the same root as the D57 recursion tree (unpaired leaf `node(s_a, Z_0)`, missing right subtree at level `k` = `Z_{k−1}`); the checker computes it both ways. Confirmed by m1b `roots` (m = 0, 1, 2, 3, 5). |
| A3 | m1b `statements.roots[]` (vector format, not spec) | Which statements does a root entry with count `m` cover? | The first `m` entries of `statements.statements`, in order. Not documented in `docs/testing.md`; confirmed only by the values matching. |
| A4 | 01 §1.2 `Sponge12` | Overwrite absorption with a partial chunk and no padding is not injective on its own: from the all-zero state `Sponge12(x) = Sponge12(x ‖ 0^k)` whenever both fit in the first chunk, and `Sponge12([]) = 0^12`. | Not a bug as used: the spec says callers bind the length; `s_i` prefixes `len`, tree nodes are always 24 elements, `S_E'` always 14. Worth an explicit note that every new use of `Sponge12` must have fixed length or a length prefix. |
| A5 | 04 §4.1 Fiat–Shamir row vs 04 §4.5 / 05 §5.10 | 4.1 writes the epoch statement as `S_E ‖ E ‖ S_E' ‖ pd_agg`, 4.5/5.10 as `S_E ‖ limbs16(E) ‖ S_E' ‖ limbs16(pd_agg)`. | Read 4.1 as shorthand; the 44-element layout of 4.5 is normative (12 + 4 + 12 + 16). Suggest using `limbs16` in 4.1 too. |
| A6 | 04 §4.5 `limbs16(pd_agg)` | `pd_agg` is a digest (8 field elements); are the limbs taken from its bytes or from its elements? | From its 32 canonical bytes (16 limbs, little-endian). Both readings give the same limbs (each 4-byte LE element = 2 LE limbs). `pd_agg` must be canonical (05 §5.10). |
| A7 | 04 §4.5 `limbs16(E)`, 05 §5.10 `epoch : varint` | Range of `E`. | `E` is a u64 (4 limbs); the varint decoder rejects values ≥ 2^64. The spec README defines varint as canonical LEB128 without a width bound. |
| A8 | 04 §4.5 "Decoding is bounded (`MAX_EPOCH_PROOF_BYTES` …)" | The numeric value is not in the spec. | 16 MiB, inferred from the m9 `epoch_proof_invalid` case "proof length 16 MiB + 1". Suggest stating the constant in 05 §5.1. |
| A9 | D57 "`EpochStatement` carries `m` and `S_E`" | No byte or field encoding of an `EpochStatement` object is specified, and no vector file contains a 44-element epoch statement, `Z_k` for k ≥ 1, or `d(m)`. | The checker implements the 44-element vector and `d(m)` from 04 §4.5 and runs structural self-checks only (layout, limb ranges, `d(m)` for small `m` and `2^24`). **Gap:** suggest adding an `epoch_statement` section (inputs `E`, `pd_agg`, the statement hashes; outputs `S_E`, `S_E'`, `d(m)`, the 44 elements) to `m1b.json`. |
| A10 | 04 §4.2 `fee : 4 limbs` | The fee in the statement is the implied fee (03 §3.5); the vectors give it directly. | Encoded with the 01 §1.1 u64 limbs; values ≥ 2^64 are rejected. |

## Follow-ups

- A1: 04 §4.5 now says "number of field elements".
- A3: the vector convention (a root or case with count `m` covers the first `m` statements) is
  documented in `docs/testing.md` ("Vector-format conventions").
- A4: 01 §1.2 now lists every use of `Sponge12` with its length binding, and requires a fixed
  length or a length prefix for new uses.
- A5: 04 §4.1 now writes the epoch statement with `limbs16` as in 04 §4.5.
- A8: `MAX_EPOCH_PROOF_BYTES` is in the 05 §5.1 table (the value of
  `kd_core::types::MAX_EPOCH_PROOF_BYTES`): 16 MiB at the time, 1 600 000 since D71,
  2 000 000 since D126.
- A9: `crates/kd-epoch/tests/vectors/epoch_statement.json` (generated from the node's verifier,
  `EpochVerifier::expected_statement`) has `Z_0 … Z_24`, `d(m)` and 44-element statements; the
  checker's `epoch_vectors` section recomputes them from the spec functions above (no Rust
  logic copied).
- D64 (one protocol sponge): the checker now implements `H(ds, x) = first_w(Sponge12([ds,
  len(x)] ‖ x))` from 01 §1.2, `DS_STMTNODE = 18` for statement-tree nodes and the
  length-bound `S_E' = H(DS_STMTROOT, S_E ‖ [m])` of 04 §4.5, and checks the new m1b `sponge`
  section and the permutation-count table of 01 §1.2. No new ambiguity: the spec now states the
  output width per `ds`, the length bound `len(x) < 2^24` and that `len` counts field elements
  (A1, A4 are resolved by the definition of `H` itself).
