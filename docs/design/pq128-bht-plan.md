# pq128-bht: implementation plan of option A

Status: **plan and record** of the implementation of option A (D368–D375).
Scope and fixed points: `docs/design/pq128-bht.md` §1, §2, §4 (option A;
owner decision 2026-12-05: every collision property ≥ 2^128 in the BHT model). Labels:
**measured** (where, how) / **computed** (from what) / **assumed**. Bits per element 30.989.

## 1. Decisions (D368–D375; D376–D379 reserved for the epoch part)

Fixed beforehand (not reopened): permutation π (width 24, Poseidon1, D191), option A,
MD2 nodes, the widths below. Each decision lands with its spec text.

| D-id | Decision | Spec |
|---|---|---|
| D368 | **`H` = rate 11 / capacity 13.** `H(ds, x)`: absorb `[ds, len(x)] ‖ x` in 11-element blocks (overwrite, no padding, zero initial state); output = first `w` elements of the final state for `w ≤ 11`; for `w = 13` the textbook second squeeze (11 elements, one more π, 2 elements), exactly `kd_circuit::q128::RateSqueezeSponge<π, 24, 11, 13>`. Permutations `⌈(2 + len)/11⌉ + [w > 11]`. `Sponge12` stays only as the V1 benchmark hash inside proofs (not a protocol hash). Collision `min(p^{w/2}, p^{13/2})`: BHT 2^134.3 for `w = 13`. | 01 §1.2 |
| D369 | **Wide digest 11 → 13 elements (52 B)**: `ok`, `pd`, `cm`, note-tree and nullifier-tree leaves and nodes, `note_root`, `nf_root`. Digest stays 9 (`sk`, `ak`, `nk`, `rho`, `rcm`, `nf`: preimage-only or self-harm-only collisions). | 01 §1.1, 02, 03, 05 §5.3, 08 §8.2 |
| D370 | **Proof digest 12 → 13 elements (52 B)**: `state_root`, header records, `P_E`, `A_E`, queue digests, payee digest `Y`, running-state digest, `vk`/`VK_C`, mock statement hashes. | 01 §1.1, 04 §4.5, 05 §5.3 |
| D371 | **MD2 tree node** `[RISK]`: `f(x) = first13(π(x) + x)` on 24 elements; `node(a, b) = f(f(a ‖ b[0..11]) ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8)` (two permutations, fixed length); nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (one permutation). `DS_NODE` = 33 from the reserved range. Collision argument in 01 §1.2; project-specific, external review (08 §8.6). | 01 §1.2, 05 §5.3, 08 §8.6 |
| D372 | **Formats follow the widths**: addresses (`pd`/`ok` 52 B), `cm` 52 B on chain, header (`state_root` 52 B), `σ` 47 elements / 188 B, node/chain statements, coinbase and epoch-proof bounds, snapshot entries. | 01 §1.6, 02, 03 §3.5–3.6, 05 §5.2–5.3, 06 |
| D373 | **Transaction-circuit layout for 13-element wide digests and MD2** (registers, input/output schedule, selector factorisation; target 2→2 at 4 096 rows). | 04 §4.2–4.3 |
| D374 | **`WITNESS_MAX` and weights re-measured** (D48 procedure, 1 000 proofs per shape) on the D373 AIR. | 03 §3.5, 05 §5.1, 05 §5.8 |
| D375 | **Unchanged on purpose** (one place for the reasons): digest 9, auth-signature hashes, SHA3-384 ids; short ids, checksums, `vkey` SHA3-256 fingerprint and RPC `SHA-256(spki)` are not collision properties (§6). | 01 §1.1, §1.3, 08 §8.2 |

## 2. Constants and widths (file:line, old → new)

| Item | Lives in | Old → new | Spec / D |
|---|---|---|---|
| `RATE` / `CAPACITY` of `H` | `kd-crypto/src/poseidon.rs:87-89` | 12 / 12 → **11 / 13** (`SPONGE12_RATE` stays 12 for `sponge12`) | 01 §1.2, D368 |
| `WIDE_LEN` / `WIDE_BYTES` | `poseidon.rs:95,99`, `kd-core/src/field.rs:15` | 11 / 44 → **13 / 52** | 01 §1.1, D369 |
| `PROOF_DIGEST_LEN` / `_BYTES` | `poseidon.rs:101,103`, `kd-core/src/field.rs:22` | 12 / 48 → **13 / 52** | 01 §1.1, D370 |
| `h2` → MD2 `node` + `nf_leaf` | `poseidon.rs:556-564`, `kd-core/src/crypto.rs:104-107`, `kd-core/src/tree.rs:15`, `kd-consensus/src/imt.rs:49-51`, `sigma.rs:113-125` (`widen`) | one π `first11` → MD2 (2 π) / leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (1 π) | 01 §1.2, 05 §5.3, D371 |
| `DS_NODE` | `poseidon.rs` (new) | — → **33** (from reserved 33–39) | 01 §1.2, D371 |
| `PD_LEN`, address payloads | `kd-crypto/src/address.rs:32-52,150-152` | 44 → **52**; full 1260 → **1268**, deposit/IVK/mining 76 → **84**, FVK 137 (unchanged) | 01 §1.6, 02, D372 |
| `tx_statement_len` | `kd-core/src/statement.rs:11-14`, `kd-circuit/src/layout.rs` `pv` | 72 / 126 → **78 / 132** (`1 + 13 + 9·n + 26 + 4 + 16`) | 04 §4.2, D373 |
| `CHAIN_STATEMENT_LEN` | `kd-core/src/statement.rs:82`, `kd-epoch/src/statement.rs:36,62,82` | 56 → **58** (4 + 4·13 + 2, no `0^2` tail; §3) | 04 §4.5, D372 |
| `SIGMA_LEN` / `SIGMA_BYTES` | `kd-consensus/src/sigma.rs:31-34`, `kd-p2p/src/snapshot.rs:48-50,223`, `kd-epoch/src/native/rho.rs:20` | 42 / 168 → **47 / 188** | 05 §5.3, 06 §6.7, D372 |
| `MAX_HEADER_BYTES` / `MIN_` | `kd-core/src/types.rs:35-37` | 327 / 255 → **331 / 259** | 05 §5.2, D372 |
| `MAX_COINBASE_BYTES` | `kd-core/src/types.rs:39` | 55 391 → **63 583** (+8 B × 1 024 outputs) | 03 §3.6, D372 |
| `MAX_EPOCH_PROOF_OBJECT_BYTES` | `kd-core/src/types.rs:43` | 6 624 334 → **6 625 350** (+8 B × 127 payees) | 06 §6.7, D372 |
| `DIGEST12_BYTES` (overlay manifest) | `kd-agg-net/src/manifest.rs:25` | 48 → **52** (renamed `PROOF_DIGEST_BYTES`) | 06 §6.12, D372 |
| `TRACE_WIDTH`, `R`, `RB`, `BIT`, `DM` | `kd-circuit/src/layout.rs:5-86` | 88 → **88** (R stays 22; `RB` = R[13..22], `BIT` = R[15]) | 04 §4.3, D373 |
| `INPUT_BLOCKS`, `PERMS_PER_INPUT/OUTPUT`, `OUTPUT_BLOCKS` | `layout.rs:103-115` | 16 / 43 / 4 / 2 → **28 / 79 / 7 / 3** (§5) | 04 §4.3, D373 |
| `WITNESS_MAX`, weight pins | `kd-consensus/src/params.rs:52,367`, `weight.rs:151-180` | measured (D374) | 05 §5.1, D374 |
| tx sizes | 03 §3.5 table, `kd-core` types tests | 195 / 1 315 / 411 → **211 / 1 331 / 427** | 03 §3.5, D372 |

## 3. Hash geometry (01 §1.2, permutations old → new)

`H` absorbs `2 + len(x)` at rate 11: permutations `⌈(2 + len)/11⌉ + [w = 13]` (computed).

| Use | `len(x)` old → new | Permutations old → new | Output |
|---|---|---|---|
| `ak`, `nk` | 9 | 1 → 1 | digest 9 |
| `ok = H(DS_OK, [t] ‖ X ‖ nk)` | 19 | 2 → 3 | **wide 13** |
| `pd = H(DS_PD, ok ‖ d)` | 15 → 17 | 2 → 3 | **wide 13** |
| `cm = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)` | 33 → 35 | 3 → 5 | **wide 13** |
| `nf = H(DS_NF, nk ‖ rho)` | 18 | 2 → 2 | digest 9 |
| `rho = H(DS_RHO, nf_0 ‖ [j])` | 10 | 1 → **2** (12 > 11) | digest 9 |
| coinbase `rho`, `rcm` | 5 | 1 → 1 | digest 9 |
| `s_i` (mock verifiers; statement 78 / 132) | 72 / 126 → 78 / 132 | 7 / 11 → 8 / 13 | proof 13 |
| statement-tree / queue-tree / record-tree node `H(ds, l ‖ r)` | 24 → 26 | 3 → 4 | proof 13 |
| `S_E' = H(DS_STMTROOT, S_E ‖ [m])` | 13 → 14 | 2 → 3 | proof 13 |
| `R_h = H(DS_STATE, limbs16_u64(h) ‖ σ)` (σ 42 → 47) | 46 → 51 | 4 → 6 | proof 13 |
| queue head `H(DS_CBQ, limbs16_u64(j) ‖ [n])` | 5 | 1 → 2 | proof 13 |
| `rec_h` (`R_h` 12 → 13) | 77 → 78 | 7 → 9 | proof 13 |
| `A_E = H(DS_HIST, A ‖ P ‖ limbs16_u64(E))` | 28 → 30 | 3 → 4 | proof 13 |
| `Y`: task / padded upper or chain / unpadded upper | 11 / 23 / 35 → 13 / 26 / 39 | 2 / 3 / 4 → 3 / 4 / 5 | proof 13 |
| queue step `H(DS_CBQSTEP, q ‖ cm)` | 23 → 26 | 3 → 4 | proof 13 |
| `D(ρ)` (σ 47, `q_new`/`q_mat` 13; measured in `d65_vectors.rs`) | 99 → 106 | 9 → 11 | proof 13 |
| root-key list (23 × 13) | 299 | 26 → 29 | proof 13 |
| `vk = H(DS_VK, K)` | 13 | 2 → 3 | proof 13 |
| note-tree / nullifier-tree node (MD2) | 26 | 1 → **2** | wide 13 |
| nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` | 9 + 1 + 9 | 1 → 1 | wide 13 |

Node and chain statements (epoch, 04 §4.5): `D_in ‖ D_out ‖ P ‖ limbs16_u64(E) ‖ Y ‖ [c] ‖ [d]` and
`limbs16_u64(E) ‖ R ‖ A ‖ vk ‖ Y ‖ [n] ‖ [d]` grow from 4·12 + 4 + 2 (+ `0^2`) = 56 to
4·13 + 4 + 2 = 58 elements. Whether a zero tail is kept (60) is decided with the epoch relations (D376–D379);
kd-core and the kd-epoch stopgap use 58 without the tail.

## 4. Byte formats

Computed from the widths (wide and proof digests 52 B):

| Object | Old | New |
|---|---|---|
| `pd`, `ok`, `cm`, note/nf roots, `state_root`, `Y`, `A_E`, `P_E`, `D_j`, `q_j` | 44 / 48 B | **52 B** |
| full address / deposit / IVK / mining key payload | 1 260 / 76 / 76 / 76 B | **1 268 / 84 / 84 / 84 B** |
| characters (mainnet) `kdf` / `kdd` / `kdv` / `kdm` (`3 + 1 + ⌈8·(x+8)/5⌉ + 6`) | 2 039 / 145 / 145 / 145 | **2 052 / 158 / 158 / 158** |
| FVK (`ok` recomputed, D172) | 137 B / 242 | unchanged |
| output plain / first contact | 60 / 1 180 B | **68 / 1 188 B** |
| tx 2→2 plain / one first contact / 8→2 plain | 195 / 1 315 / 411 B | **211 / 1 331 / 427 B** |
| header min / max | 255 / 327 B | **259 / 331 B** (xmrig blob limit 408 B) |
| `σ` | 42 el. / 168 B | **47 el. / 188 B** |
| coinbase bound (1 024 outputs) | 55 391 B | **63 583 B** |
| epoch-proof object bound (127 payees) | 6 624 334 B | **6 625 350 B** |
| snapshot frontier entry / nullifier chunk root / stale queue slot | 44 / 44 / 48 B | **52 B** each |
| overlay manifest digests, P2Pool `SideData.pd` | 48 / 44 B | **52 B** |
| node / chain statement | 56 el. | **58 el.** |
| tx statement | 72 / 126 el. | **78 / 132 el.** |

## 5. Transaction AIR (kd-circuit)

Design (D373; implemented in `crates/kd-circuit/src/layout.rs`, `air.rs`, `trace/generate.rs`).
Computed from spec 01 §1.2 (rate 11, squeeze for 13-element outputs):

- **Registers stay 22 cells, trace width stays 88**: `R_a = R[0..13]` (sk; `X[8]` in `R_a[12]`; the
  13-element squeeze digests `ok`, `pd`, `cm`), `R_b = R[13..22]` (nk, rho, rho_out: 9 elements).
  Merkle rows: `FF = R[0..13]` (feed-forward), `C2 = R[13..15]` (MD2 carry), `BIT = R[15]`.
  Range-check rows keep `S ‖ A ‖ R[0..16]` (64 bit cells).
- **Squeeze digests**: at `SQ.0` `R_a[0..11] = S[0..11]` (the absorbed state's rate), at `SQ.4`
  `R_a[11..13] = A[0..2]`; the digest is `R_a` from `SQ.0` on (prover writes it ahead, the `SQ.4`
  check pins it).
- **Input segment, 28 blocks (79 permutations)**: blocks 0–4 `NK AK OK1 | OK2 OK3 PD1 | PD2 PD3 NF1 |
  NF2 CM1 CM2 | CM3 CM4 CM5`; blocks 5–24 Merkle levels 0–29, `MA(l) MB(l)` alternating, period 2
  blocks = 3 levels; block 25 `MA30 MB30 MA31`; block 26 `MB31 idle idle | range check`; block 27
  idle. 28 (not 27) blocks so that every input's Merkle blocks have the same parity.
- **MD2 level**: `MA.0`: `FF = S[0..13]`, `BIT` boolean; `MA.4`: next `S[0..13] = A + FF` (`h1`);
  `MB.0`: `FF = S[0..13]`, `S[13..15] = C2`, `S[15] = DS_NODE`, `S[16..24] = 0`; `MB.4`: node `A + FF`
  placed by the next bit: `bit = 0` ⇒ next `S[0..13]`; `bit = 1` ⇒ next `S[13..24]` and next
  `C2` (= `right[11..13]`, carried to `MB.0`; free sibling cells when `bit = 0`).
- **Output segment, 3 blocks**: `RHO1 RHO2 CM1 | CM2 CM3 CM4 | CM5 idle idle | range check`.
- **Selector regions** (each a full-height indicator column): head, message chains, checksum,
  *path + input 0 hash* (12 blocks, period 256), *junction i* = input `i−1` blocks 25–27 + input
  `i` blocks 0–4 (8 blocks, period 128), **Merkle** = blocks 5–24 of every input (period 32),
  *final* = last input blocks 25–27 + outputs + tail (11 blocks, period 256). 2→2: 7 regions,
  8→2: 13.
- **Rows (computed)**: 2→2 = 3 056 + 2·448 + 2·48 + 32 = **4 080 ≤ 4 096**; 8→2 = 3 056 + 8·448 +
  128 = **6 768 ≤ 8 192**. Measured numbers: §7.

## 6. Not changed, and why

- **Digest (9 el.)**: `sk`, `ak`, `nk` (preimage only, Grover 2^139), `rho`, `rcm`, `nf` (a collision
  makes one note unspendable and only its author can aim it; 07 §7.7). `pq128-bht.md` §1 rows 8–9.
- **Authorization signature** `F`, `N`, `A`, leaf `acc` (9), `μ` (11): forgery needs a (second)
  preimage of a given value; `μ` second preimage Grover 2^132. Row 10.
- **SHA3-384 ids**: BHT 2^128 exactly. Row 13.
- **Short ids, `addr-checksum`, seed checksum**: not collision properties (salted per block and
  connection with full-id fallback; checksums detect errors). Row 16.
- **`vkey` fingerprint SHA3-256**: the keys are pinned in consensus through `VK_C` (13-element `vk`
  after D370), so a fingerprint collision needs one party choosing both keys; the move to SHA3-384
  is left to the epoch rekey (row 14). RPC `SHA-256(spki)`: impersonation needs a
  second preimage (row 17). P2Pool SHA3-256 labels: non-consensus (row 15).
- **In-proof hashing** (Q128, D350/D361): already capacity 13 and 13-element digests.

## 7. Work log and status

| Unit | Status / measured |
|---|---|
| plan | written |
| spec 01 + kd-crypto + kd-core, vectors m1a/m1b/authsig | build box tests green; python checkers PASS |
| kd-consensus (σ 47, nf leaf, VK_C) | green; genesis `R_0` reproduced by `d65_ref.py` |
| transaction AIR (D373) | 4 080 / 6 768 rows used of 4 096 / 8 192; 1 247 / 1 301 constraints; 285 queries → 128.3 bits (computed) |
| D48 sample (D374) | largest 1 069 598 / 1 176 006 B, `WITNESS_MAX` 1 180 468 / 1 297 613 (measured, build box, 1 000 per shape); prove median 1 185 / 2 805 ms, verify median 91 / 98 ms |
| kd-p2p, kd-agg-net, node, wallet, pools, storage | compile + tests; m9_p2p / p2pool vectors regenerated |
| refimpl tests + vectors | `pytest refimpl/tests` 97 passed |
| kd-epoch | done in the epoch step (`docs/design/pq128-bht-epoch.md`); no stopgap needed |

Open points: (1) kd-agg-net griefing simulation was seed-sensitive (design §14 bound exceeded by
7/37 seeds before D368, 4/37 with D368–D375); since fixed (engine bug: fresh-id re-claims restarted
the claim age, steal ties went by task index; now 0/400 seeds, the test asserts seeds 1–64). (2) kd-node tests that
load the pinned epoch keys fail until the epoch keygen (D376–D379). (3) MD2 node `[RISK]`:
external review (08 §8.6 Q19).
