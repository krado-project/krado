# 01 — Cryptographic primitives

## 1.1 Field and encodings

`F` is a 31-bit prime field. It is **KoalaBear**, `p = 2^31 − 2^24 + 1` (Plonky3; chosen over Stwo's M31 by the benchmark of roadmap step 3, D19). The proof system uses an extension field `K ⊇ F` of size ≥ 2^124 for challenges.

| Item | Size | Use |
|---|---|---|
| **digest** | 9 field elements, 36 bytes, ~278 bits | keys (`sk`, `ak`, `nk`), `rho`, `rcm`, nullifiers (D337). Only preimage resistance or self-harm-only collisions depend on it (table below, D369) |
| **wide digest** | 13 field elements, 52 bytes, ~403 bits | owner keys `ok`, payment destinations `pd` (D338), note commitments `cm`, note-tree nodes, nullifier-tree leaves and nodes (05 §5.3) (D337, D369) |
| **proof digest** | 13 field elements, 52 bytes, ~403 bits | `state_root` and the epoch-circuit digests (header records, `P_E`, `A_E`, running-state digests, coinbase queue, payee digests `Y`, node keys `vk`; 05 §5.3, 04 §4.5, D68, D70, D370); the hashes of the D57 epoch statement, superseded by D65 and now used only by mock verifiers: `s_i`, statement-tree nodes, `S_E`, `S_E'` (D46, D64). Merkle digests inside transaction and node proofs are 13 elements too (04 §4.1, D350, D361) |

The split follows what a collision would break (D35):

| Property | Needs | Classical | Quantum |
|---|---|---|---|
| Binding of `cm`, note tree, nullifier tree (a collision ⇒ inflation) | collision resistance of wide digests and of the MD2 node (§1.2) | ~2^201 | ~2^134 (BHT, qRAM); ~2^161 (Chailloux–Naya-Plasencia–Schrottenloher, small quantum memory) |
| No double spend by a note's own owner: two key sets with one `ok` or one `pd` would open one `cm` with two nullifiers (D338) | collision resistance of wide digests (`ok`, `pd`) | ~2^201 | ~2^134 (BHT); ~2^161 (CNS) |
| Binding of STARK Merkle commitments, `state_root` and epoch-circuit digests | collision resistance of proof digests and of the capacity of `H` (13 elements) | ~2^201 | ~2^134 (BHT); ~2^161 (CNS) |
| Spending authority (`sk` from `ak`/`nk`), forging a `pd` | preimage of digests | ~2^278 (`ak`, `nk`); ≥ 2^201 for multi-permutation inputs such as `pd` (capacity bound of `H`, §1.2) | ~2^139 (Grover) |
| Opening one of ≤ 2^33 tree nodes without a collision | multi-target preimage of wide digests | ~2^370 | ~2^185 |
| Nullifier / `rho` collision (a collision only makes one note unspendable; see 07 §7.7) | collision of digests | ~2^139 | ~2^93 (BHT), ~2^112 (CNS): not targeted, self-harm only (D369) |

Security target: **128 bits classical and 2^128 quantum work** for every property that protects funds, supply or state (D337–D344, D368–D371): Grover for preimages and keys, **BHT** (Brassard–Høyer–Tapp with quantum RAM, `2^{n/3}` for an `n`-bit output, a sponge `min(output, capacity)/3`) for collisions (owner decision 2026-12-05; CNS figures, which assume no quantum RAM, are reported). Collisions of 9-element digests (`nf`, `rho`, `rcm`) are not targeted: they harm only their author (07 §7.7, D369). The STARK term is the QROM bound of 04 §4.1.

### Encodings

- **Field element → bytes:** 4 bytes, little-endian, canonical (value < p). Decoders MUST reject non-canonical encodings.
- **Variable-length bytes → field elements:** the byte length as one element (lengths ≥ 2^24 are invalid), then the bytes in 3-byte chunks, each read as a 24-bit little-endian integer (always < p), last chunk zero-padded.
- **Fixed-length bytes → field elements** (used for `txid` and `block_id` in statements): 3-byte chunks without a length element; 48 bytes → **16** elements (D340).
- **u64 value → limbs:** 4 field elements, each < 2^16, little-endian limb order.

## 1.2 Poseidon (in-circuit hash)

A **single permutation** `π` of width 24 over `F` (D36): the original **Poseidon** (Poseidon1; Grassi, Khovratovich, Rechberger, Roy, Schofnegger, USENIX Security 2021, ePrint 2019/458) as the **authors' reference instance**: exactly the parameters their script `generate_params_poseidon.sage` (reference repository `https://extgit.iaik.tugraz.at/krypto/hadeshash`, commit `053a1390ebf248d40124f0084ccc8efa0c7317f5`) produces for `1 0 31 24 3 128 0x7f000001` (`GF(p)`, S-box `x^α`, `n = 31`, `t = 24`, `α = 3`, 128 bits; D191). S-box `x^3`, **R_F = 8, R_P = 23** (the script's round-number rule including its margins: `R_F = 6 + 2`, `R_P = ⌈1.075 · 21⌉`). From the script's Grain LFSR (field type 1, S-box type 0, `n = 31`, `t = 24`, `R_F = 8`, `R_P = 23`): first the 31 × 24 round constants `C[r][i]` (24 in every round, partial rounds included; each a 31-bit draw, redrawn while `≥ p`), then the **Cauchy matrix** `M[i][j] = 1/(x_i + y_j)` from 48 further draws reduced mod `p` (`x_0 … x_23` first, then `y_0 … y_23`; the script redraws on a repeated point or a zero `x_i + y_j`, and on a failure of its subspace-trail Algorithms 1–3; this matrix is accepted at the first draw). `M` is applied in every round. Rounds, in this order, with state `x = (x_0 … x_23)` and no linear layer before the first round:

```text
r = 0 … 3     full:     x_i ← (x_i + C[r][i])^3 for all i;             x ← M · x
r = 4 … 26    partial:  x_i ← x_i + C[r][i] for all i;  x_0 ← x_0^3;    x ← M · x
r = 27 … 30   full:     x_i ← (x_i + C[r][i])^3 for all i;             x ← M · x
```

Implementations may evaluate the partial rounds through the equivalent sparse factorisation of the Poseidon paper's Appendix B; the textbook form above is normative. `C`, `x`, `y` and the rows of `M` are exported in `crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json` with test vectors; `refimpl/poseidon_params/` reproduces the script's parameter file byte for byte. `M` is MDS by construction (every square submatrix of a Cauchy matrix with distinct points and non-zero sums is a non-singular Cauchy matrix). Plonky3's KoalaBear width-24 Poseidon1 instance has the same round constants but a circulant matrix that is **not** MDS over KoalaBear (`docs/reviews/poseidon1-mds-provenance.md`) and is not used. Implementations MUST NOT reduce rounds or change constants and MUST pass the reference test vectors (forks have shipped wrong round numbers).

| Name | Construction |
|---|---|
| `f(x)` (tree compression; D371) | `x` 24 elements: `f(x) = first13(π(x) + x)` — today's compression with feed-forward, truncated to 13 elements; not a sponge |
| `node(a, b)` (note tree, nullifier tree; **MD2**, D371) `[RISK]` | `a, b` wide digests (13 elements each, 26 > 24 inputs): `h1 = f(a ‖ b[0..11])`, `node(a, b) = f(h1 ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8)` — fixed length, always two permutations. Project-specific: needs external review (08 §8.6) |
| `Sponge12(x[])` (V1 benchmark hash only) | Plonky3's `PaddingFreeSponge<π, 24, 12, 12>`: rate 12 (`state[0..12]`), capacity 12, **overwrite** absorption, no padding, zero initial state; `x` in chunks of 12, a final partial chunk of `r < 12` elements replaces only `state[0..r]`; output `state[0..12]`. Since D368 no protocol hash and no proof of the protocol uses it (it remains the leaf hash of the V1 benchmark configuration). |
| `Sponge11(x[])` (the sponge primitive; D368) | `RateSqueezeSponge<π, 24, 11, 13>` (`kd_circuit::q128`): rate 11 (`state[0..11]`), capacity 13 (`state[11..24]`), **overwrite** absorption, no padding. The state starts all zero. `x` is consumed in chunks of 11; element `i` of a chunk **replaces** `state[i]`; after a full chunk `π` is applied. A final partial chunk of `r < 11` elements replaces only `state[0..r]` (`state[r..11]` keep their previous values) and is then permuted. If `x` ends exactly at a chunk boundary no further permutation is applied; for empty `x` none at all. Output of width `w`: for `w ≤ 11` `state[0..w]`; for `11 < w ≤ 22` the **squeeze**: `state[0..11]`, then `π` once more and `state[0..w−11]` of the new state (never more than the rate from one permutation output). Not injective on its own (`Sponge11(x) = Sponge11(x ‖ 0^k)` within one chunk); the protocol uses it only through `H`. With 13-element outputs it is the Merkle leaf hash inside transaction proofs (04 §4.1, D350). |
| `H(ds, x[])` (every other protocol hash; D64, D368) | `H(ds, x) = Sponge11_w([ds, len(x)] ‖ x)`: the domain constant `ds` and the number of elements `len(x)` are the first two absorbed elements, then `x`. `w` is the output width of `ds` (table below): 9 (digest) or 13 (wide digest and proof digest). The encoded input has at least two elements, so at least one permutation is applied. `len(x)` MUST be `< 2^24`. |
`H` absorbs `2 + len(x)` elements and takes `⌈(2 + len(x)) / 11⌉` permutations, plus one for the squeeze when `w = 13` (D368). Every use (02–04):

| Use | `ds` | `len(x)` | Permutations | Output |
|---|---|---|---|---|
| `ak = H(DS_AK, sk)`, `nk = H(DS_NK, sk)` | 1, 2 | 9 | 1 | digest |
| `ok = H(DS_OK, [owner_type] ‖ ak ‖ nk)` | 3 | 19 | 3 | **wide** |
| `pd = H(DS_PD, ok ‖ d)` | 4 | 17 | 3 | **wide** |
| `cm = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)` | 5 | 35 | 5 | wide |
| `nf = H(DS_NF, nk ‖ rho)` | 6 | 18 | 2 | digest |
| `rho = H(DS_RHO, nf_0 ‖ [j])` | 7 | 10 | 2 | digest |
| coinbase `rho`, `rcm` (`limbs(h) ‖ [k]`) | 8, 9 | 5 | 1 | digest |
| `s_i = H(DS_STMT, statement)` (04 §4.5) | 16 | 78 (2→2) / 132 (8→2) | 9 / 14 | proof digest |
| statement-tree node `H(DS_STMTNODE, left ‖ right)` | 18 | 26 | 4 | proof digest |
| `S_E' = H(DS_STMTROOT, S_E ‖ [m])` | 17 | 14 | 3 | proof digest |
| state root `R_h = H(DS_STATE, limbs16_u64(h) ‖ σ_h)` (05 §5.3; 47-element `σ`, D132, D372) | 19 | 51 | 6 | proof digest |
| nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (05 §5.3; `f`, not `H`; D371) | 20 | — | 1 | wide |
| note-tree and nullifier-tree node `node(a, b)` (MD2; `DS_NODE` in the second block) | 33 | — | 2 | wide |
| queue head `H(DS_CBQ, limbs16_u64(j) ‖ [n])` (05 §5.3) | 21 | 5 | 2 | proof digest |
| header record `rec_h = H(DS_PREC, …)` (04 §4.5.1; 16-element `block_id`, D340; 13-element `R_h`) | 22 | 78 | 9 | proof digest |
| header accumulator `A_E = H(DS_HIST, A_{E−1} ‖ P_E ‖ limbs16_u64(E))` | 23 | 30 | 4 | proof digest |
| positional payee digest `Y` (04 §4.5.7): task `H(DS_PAYEE, pd)`, padded upper or chain `H(DS_PAYEE, pd ‖ Y_child)`, unpadded upper `H(DS_PAYEE, pd ‖ Y_L ‖ Y_R)` | 24 | 13 / 26 / 39 | 3 / 4 / 5 | proof digest |
| queue step `H(DS_CBQSTEP, q ‖ cm_k)` (05 §5.3) | 26 | 26 | 4 | proof digest |
| queue-tree node `H(DS_CBQNODE, left ‖ right)` | 27 | 26 | 4 | proof digest |
| record-tree node `H(DS_PRECNODE, left ‖ right)` (04 §4.5.1) | 28 | 26 | 4 | proof digest |
| running-state digest `D(ρ) = H(DS_RUNSTATE, …)` (04 §4.5.3, in-circuit; length set by the epoch part, D376–D379) | 29 | 04 §4.5.3 | `⌈(2 + len)/11⌉ + 1` | proof digest |
| root-commitment list `H(DS_ROOTKEYS, commit(I_2) ‖ … ‖ commit(I_24))` (04 §4.5.4, in-circuit; 13-element commitments, D360) | 31 | 299 | 29 | proof digest |
| node-key digest `vk = H(DS_VK, K)` of a 13-element preprocessing commitment (04 §4.5.4: `VK_C`, the chain step's `prev` key; native and in-circuit; D360) | 32 | 13 | 3 | proof digest |

`ds` is a domain-separation constant:

| Constant | Value | Purpose | Output |
|---|---|---|---|
| `DS_AK` | 1 | `ak = H(DS_AK, sk)` | digest |
| `DS_NK` | 2 | `nk = H(DS_NK, sk)` | digest |
| `DS_OK` | 3 | owner key | **wide** (D338) |
| `DS_PD` | 4 | payment destination | **wide** (D338) |
| `DS_CM` | 5 | note commitment | **wide** |
| `DS_NF` | 6 | nullifier | digest |
| `DS_RHO` | 7 | output rho | digest |
| `DS_CBRHO` | 8 | coinbase rho | digest |
| `DS_CBRCM` | 9 | coinbase rcm | digest |
| `DS_STMT` | 16 | transaction statement hash `s_i` of the D57 epoch statement; superseded by D65, used only by mock verifiers | **proof digest** |
| `DS_STMTROOT` | 17 | epoch statement root `S_E'` (D57); superseded by D65, used only by mock verifiers | **proof digest** |
| `DS_STMTNODE` | 18 | statement-tree node (D57, D64); superseded by D65, used only by mock verifiers | **proof digest** |
| `DS_STATE` | 19 | state root `R_h` (05 §5.3; D65) | **proof digest** |
| `DS_NFLEAF` | 20 | nullifier-tree leaf tag inside `f` (05 §5.3; D69, D371; an element of the `f` input, not an `H` domain) | — |
| `DS_CBQ` | 21 | coinbase-maturity queue digest `q_j` (05 §5.3; D68) | **proof digest** |
| `DS_PREC` | 22 | header record `rec_h` (04 §4.5; D70) | **proof digest** |
| `DS_HIST` | 23 | header accumulator `A_E` (04 §4.5; D70) | **proof digest** |
| `DS_PAYEE` | 24 | positional payee digest `Y` of a payee position or of the chain statement (04 §4.5.7; D76, D83; inputs of 13, 26 or 39 elements) | **proof digest** |
| `DS_PAYEE_CH` | 25 | retired, reserved (was the challenge hash of the D77 payee-list merge, superseded by D83); MUST NOT be reused | — |
| `DS_CBQSTEP` | 26 | coinbase-queue chaining step `q ← S12(DS_CBQSTEP, q ‖ cm_k)` (05 §5.3; D68, D64) | **proof digest** |
| `DS_CBQNODE` | 27 | node of the coinbase-queue tree `cbq_root` (05 §5.3; D68, D64) | **proof digest** |
| `DS_PRECNODE` | 28 | node of the header-record tree `P_E` (04 §4.5; D70, D64) | **proof digest** |
| `DS_RUNSTATE` | 29 | running-state digest `D(ρ)` of the transition relations (04 §4.5.3; D82) | **proof digest** |
| `DS_REGLEAF` | 30 | retired, reserved (was the leaf of the registry tree, D105, removed with the registry by D132); MUST NOT be reused | — |
| `DS_ROOTKEYS` | 31 | in-circuit pin of the list of the 23 root commitments `commit(I_2) … commit(I_24)` in `B` and `C` (04 §4.5.4; D89; 299 elements since D360) | **proof digest** |
| `DS_VK` | 32 | digest of a node relation's 13-element preprocessing commitment: `VK_C` and the chain step's `prev` key (04 §4.5.4; D360) | **proof digest** |
| `DS_NODE` | 33 | note-tree and nullifier-tree node: element 15 of the second `f` block of `node(a, b)` (MD2, D371; not an `H` domain) | — |
| — | 34–39 | reserved | |
| — | 40–45 | retired, reserved (were the authorization signature's `DS_SIGMSG`, `DS_WCHAIN`, `DS_WLEAF`, `DS_XNODE`, `DS_AUTH`, `DS_WSK`, D152, removed with owner type 1 by D390); MUST NOT be reused | — |
| — | 46–63 | reserved | |

`S12(ds, x)` in 04 §4.5 and 05 §5.3 (D65) denotes `H(ds, x)` with a 13-element (proof-digest) output; the name is historical (12 elements before D370). The epoch statement of D57 (superseded by D65, which is implemented; its hashes are used only by mock verifiers) is `s_i = H(DS_STMT, statement)`, statement-tree nodes `H(DS_STMTNODE, left ‖ right)`, `S_E` their root over `s_1 … s_m` padded with `0^13` to a power of two (`Z_0 = 0^13`, `Z_{k+1} = node(Z_k, Z_k)`; `m = 0`: `0^13`, `m = 1`: `s_1`) and `S_E' = H(DS_STMTROOT, S_E ‖ [m])`, with the 46-element public statement `S_E ‖ limbs16(E) ‖ S_E' ‖ limbs16(pd_agg)` (the `kd-epoch` relations before D65). D64 requires domain and length binding for every protocol use; every D65 hash (state root, queue, record and accumulator trees, payee lists, running state) is an `H` with its own constant (table above, D82).

Rules for `H`: `ds = 0` and the values 10–15 are reserved and never used; each `ds` is used with exactly one output width (the table above), because a shorter output is a prefix of a longer one. A new use MUST take a new `ds`. The permutation's round structure (4 full + 23 partial + 4 full rounds, 24 constants per round, the Cauchy matrix `M` in every round, no initial linear layer) is the one above and is repeated in the `structure` field of the constants file `crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json`.

**Security of `H`** (π modelled as an ideal permutation; D368). The encoding `e(ds, x) = [ds, len(x)] ‖ x` is injective, and `ds` and `len(x)` are in the first chunk, so two different inputs either differ in the first chunk or have the same length, hence the same number of permutations and the same size `r` of the final chunk. Let `H(ds, x) = H(ds', x')` with `(ds, x) ≠ (ds', x')`. For `w = 13` equal outputs mean equal first 11 elements after absorption and equal first 2 elements after the squeeze permutation; the squeeze input is the absorbed state, so either the two absorbed states agree on their first 11 elements but differ in the capacity (then the squeeze is a 2-element collision of two different π inputs together with an 11-element collision of the absorbed states: at least the 13-element output bound below), or they are equal. Compare the inputs of the last absorbing permutations. If they differ, the first `min(w, 11)` output elements (and for `w = 13` two more after the squeeze) of two different π inputs are equal: an output collision, ~`p^{w/2}` work (2^139 for digests, 2^201 for 13-element outputs). If they are equal, so are their 13-element capacities; going back one permutation at a time, either two different π inputs give equal 13-element capacities (~`p^{13/2}` ≈ 2^201), or one chain reaches its zero initial capacity while the other has a π output with zero capacity (a capacity preimage, ~`p^13` ≈ 2^403), or every permutation input is equal, which (equal first chunks ⇒ equal `len`, equal `r`) means `e(ds, x) = e(ds', x')`. Hence generic collision resistance is `min(p^{w/2}, p^{13/2})`: 2^139 for 9-element and 2^201 for 13-element outputs; preimage resistance is `min(p^w, p^{13/2})` ≥ 2^201 for 13-element outputs (2^278 for the one-permutation `ak`, `nk`). Quantum, **BHT** (`2^{n/3}`, qRAM; the target since D368): **2^134.3** for 13-element outputs and for the capacity, 2^92.7 for 9-element digests (not targeted, §1.1); CNS (`2^{2n/5}`): 2^161.2 / 2^111.6; Grover: 2^139 for the preimage of a 9-element digest. The partial final chunk keeps `state[r..11]` instead of zero padding; this is harmless because `r` is fixed by `len(x)` in the first chunk. Domain separation: every use has its own `ds`, including the statement hash, the statement-tree nodes and `S_E'` (so none of them can equal another except by a collision); a domain constant in the rate and an IV in the capacity are both standard ways to separate domains (the rate form was chosen because the epoch circuit's permutation table pins the initial capacity of a sponge to zero, D64). Tree nodes and nullifier-tree leaves use `f`, not `H` (below); they are never compared with `H` outputs except at the note-tree leaves, where the leaf is the `cm` computed in the circuit and the depth is fixed (32). The Merkle leaves and the Fiat–Shamir challenger inside proofs (04 §4.1) are proof-system internals; their digests are never compared with protocol digests.

**Security of the tree nodes** (MD2, D371, `[RISK]`: a project-specific construction, needs external review, 08 §8.6). `f(x) = first13(π(x) + x)` is a truncated Davies–Meyer-style compression with feed-forward on a public permutation; for an ideal π, finding `x ≠ x'` with `f(x) = f(x')` takes ~`p^{13/2}` queries (2^201 classical, BHT 2^134.3, CNS 2^161.2), and a preimage of a given 13-element value ~`p^13` (Grover 2^201). Collision of `node`: let `node(a, b) = node(a', b')` with `(a, b) ≠ (a', b')`. The second-block inputs are `h1 ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8` and the primed one; if they differ, this is an `f` collision. Otherwise `h1 = h1'` and `b[11..13] = b'[11..13]`; then `(a, b[0..11]) ≠ (a', b'[0..11])` (else the inputs were equal), so `f(a ‖ b[0..11]) = f(a' ‖ b'[0..11])` is an `f` collision. Both blocks always run (fixed length, no length strengthening needed). Hence a node collision costs an `f` collision: 2^134.3 BHT. Separation: a node's second block has `DS_NODE = 33` at position 15 and zeros at 16–23, a nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` has `DS_NFLEAF = 20` at position 9 and its own zero tail, and a node's first block carries a full child (13 elements) followed by 11 elements of the other; since the trees have fixed depth (note tree 32, nullifier tree 05 §5.3) a leaf is never compared with a node of another level. Multi-target opening of one of ≤ 2^33 nodes: a second preimage of `f` (feed-forward keeps it one-way), ~`p^13 / 2^33` ≈ 2^370 classical, ~2^185 Grover.

Conventions: indices absorbed as `[j]`, `[k]`, `[m]` are single field elements (`< p`); `len(x)` is one field element; the statement Merkle root `S_E` (04 §4.5) over `m = 0` statements is the zero 13-element proof digest (one zero leaf), for `m = 1` it is `s_1`.

Poseidon is used **only** where a circuit needs it. Chain-level hashes use SHA3-384 (§1.3).

## 1.3 SHAKE256 / SHA3-384 (outside circuits)

Used for key derivation, channel secrets, tags, masks, seed checksums, and all chain-level hashes: `txid`, `wtxid`, `block_id`, epoch proof ids and the Merkle roots of block data (05 §5.2). Chain-level hashes are **SHA3-384** (48 bytes; CNS collision 2^153.6, BHT 2^128; D340).

```
KDF(label, inputs..., outlen) = SHAKE256( "krado/v1/" || label || 0x00 || enc(inputs) )[0..outlen]
```

`enc` prefixes every input with its length as 4-byte little-endian `u32`. `label` is ASCII. The KDF labels are given with their uses (02 §2.2, 03); `auth-nsk`, `auth-sign` and `auth-rho`, the labels of owner type 1, are retired with it (D390) and MUST NOT be reused. Integer inputs (account `a`, indices `i`, `j`, counter `n`, output index) are encoded as 4-byte little-endian `u32`; byte strings (secrets, nullifiers, digests) as their canonical bytes.

Labelled hashes: `SHA3-384("krado/v1/<label>" ‖ data)`, 48 bytes (D340); a use that needs fewer bytes takes a prefix (`seed-checksum`, `addr-checksum`, `shortid`). Exception: the two non-consensus P2Pool labels `p2pool-side` and `p2pool-split` keep SHA3-256 (06 §6.12). The complete list of labels (it MUST stay prefix-free, §1.6):

| Label | Use |
|---|---|
| `txid`, `wtxid` | transaction ids (03 §3.5) |
| `block` | `block_id` (05 §5.2) |
| `epoch` | `epoch_proof_id` (05 §5.10) |
| `coinbase` | coinbase leaf of `tx_root` (05 §5.2) |
| `registry` | **retired, reserved** (was the `reg_key` of a full address in the short-address registry, removed by D132); MUST NOT be reused |
| `seed-checksum` | seed checksum (02 §2.1) |
| `addr-checksum` | 8-byte checksum inside long string encodings (§1.6; D103, D108) |
| `bucket-offset` | **retired, reserved** (was the per-epoch offset of the registry buckets, D106; removed by D109); MUST NOT be reused |
| `leaf`, `node`, `root` | SHA3 Merkle roots of block data (05 §5.2) |
| `shortid` | compact-block short ids (06 §6.7) |
| `vkey` | fingerprints of the epoch verifier keys (04 §4.5.5); renamed from `epoch-key`, of which `epoch` was a prefix (D108) |
| `p2pool-side` | P2Pool side-data commitment in the coinbase `extra_nonce` (06 §6.12.2; non-consensus, D164) |
| `p2pool-split` | seed of the P2Pool payout split (06 §6.12.5; non-consensus, D166) |

`KDF_F(label, inputs..., n)` derives `n` field elements: take `8·n` output bytes, read each 8-byte chunk as a u64 and reduce mod p (bias < 2^-32 per element).

## 1.4 KEM — X-Wing

X-Wing (ML-KEM-768 + X25519, IETF draft `draft-connolly-cfrg-xwing-kem`):

| Item | Bytes |
|---|---|
| Public key | 1216 |
| Ciphertext | 1120 |
| Shared secret | 32 |
| Decapsulation key (seed form) | 32 |

- Key generation MUST be deterministic from a 32-byte seed (X-Wing seed form).
- Encapsulation uses the derandomised interface with 64 bytes of randomness built as in 03 §3.3 (includes fresh RNG output; MUST never repeat).
- Implementations SHOULD use a formally verified ML-KEM implementation (e.g. libcrux).
- Public keys received from addresses MUST pass the FIPS 203 encapsulation-key check.
- KEM security protects **privacy only** (amounts, linkage). It never protects funds.

## 1.5 Symmetric encryption

No AEAD is used on chain. The only encrypted on-chain value is the 8-byte value field, encrypted by XOR with a KDF mask; integrity is provided by recomputing the note commitment (03 §3.2). The P2P transport is TLS 1.3 with the hybrid `X25519MLKEM768` key exchange (06 §6.1).

## 1.6 Address encoding

bech32m without the 90-character limit (as in Zcash unified addresses). Every encoded object is a **long encoding** (payload longer than 48 bytes): the payload first gets an 8-byte checksum appended and is then permuted with F4Jumble, so that a partial match of the string does not imply a partial match of the key (D103). Human-readable parts *(provisional, replaced when the project is named)*:

| HRP | Object | Payload | Encoded payload (with checksum) | Characters (mainnet) |
|---|---|---|---|---|
| `kdf` | full address (02 §2.4) | 1 268 B | 1 276 B, jumbled | 2 052 |
| `kdd` | deposit address (02 §2.5) | 84 B | 92 B, jumbled | 158 |
| `kdv` | incoming viewing key | 84 B | 92 B, jumbled | 158 |
| `kdx` | full viewing key (02 §2.3, §2.8; D172, D390: `[0] ‖ view ‖ out ‖ ak ‖ nk`) | 137 B | 145 B, jumbled | 242 |
| `kdm` | mining key (02 §2.7; D167) | 84 B | 92 B, jumbled | 158 |

Testnet HRPs append `t` (e.g. `kdft`; one character more). The HRPs `kds` / `kdst` (the former short address) are retired and reserved; decoders reject them like any unknown HRP (D132). Character count = `len(hrp) + 1 + ⌈8 · len(encoded payload) / 5⌉ + 6`.

Not an address: the HRP `kdn` is the **short** encoding of a node's RPC key fingerprint (06 §6.11, D160): plain bech32m of its 32 bytes (62 characters), without payload checksum, F4Jumble or testnet suffix. The rules of this section apply to the long encodings above only.

Details:
- **Payload checksum** (D103, D108). For a long encoding with HRP `hrp` (as written, testnet suffix included) and payload `x`:
  ```
  chk     = SHA3-384("krado/v1/addr-checksum" ‖ u8(len(hrp)) ‖ hrp ‖ x)[0..8]
  encoded = bech32m(hrp, F4Jumble(x ‖ chk))
  ```
  The checksum binds the object type and network as well as the payload. bech32m guarantees error detection only up to 90 characters; for the long strings its 30-bit checksum still catches random errors with probability `1 − 2^-30`, and `chk` adds 64 bits (an undetected error, e.g. from a transcription or a faulty QR decoder, has probability ≈ 2^-94), which matters because a corrupted full address with a valid-looking key would silently burn the payment. Because `chk` is appended **before** F4Jumble, it is spread over the whole string like the rest of the payload. The checksum exists only in the string encoding: every other use of a payload (e.g. the full address hashed into first-contact randomness, 03 §3.3) takes the payload `x` without it.
- F4Jumble is the ZIP 316 algorithm applied to the bytes `x ‖ chk` only; unlike Zcash unified addresses **no HRP padding** is appended (the bech32m checksum and `chk` already cover the HRP).
- Payloads (D342, D372): full address 1268 B (`pd` 52 B ‖ X-Wing key 1216 B), deposit address 84 B, IVK 84 B (`view_a ‖ ok_a`), FVK 137 B (`[t] ‖ view_a ‖ out_a ‖ ak_a ‖ nk_a`, `ak_a` and `nk_a` 36 B each, with the owner-type byte `t = 0`, the only accepted value since D390; `ok_a` is recomputed; D172, 02 §2.8), mining key 84 B (`ok_a ‖ mine_a`, 02 §2.7). `pd` and `ok` are wide digests (52 B, D338, D369).
- Decoding of a long encoding: bech32m checksum and HRP, exact encoded length (payload + 8), F4Jumble⁻¹, then recompute `chk` and compare it with the last 8 bytes; a mismatch makes the string invalid (decoders MUST verify it). Address decoders MUST check, in addition to HRP, both checksums and exact length: every embedded digest is canonical (`pd`, `ok`, `ak`, `nk`; the `ok_a` of a mining key), the owner-type byte of a full viewing key is 0 (1 and 2 are reserved and, like every other value, rejected; D172, D390), and the X-Wing public key of a full address passes the FIPS 203 encapsulation-key check. Address decoders (wallet level) additionally reject a full address whose X25519 half is a small-order point, i.e. for which X25519 with any clamped scalar gives the all-zero output (such an address cannot be paid with an implementation that rejects all-zero X25519 secrets) (D52).
- All labels of labelled SHA3 hashes (§1.3) are prefix-free (no label is a prefix of another; `epoch-key` violated this and was renamed `vkey`, D108); new labels MUST keep this property and be added to the table of §1.3.
- `varint` decoding reads one value from a stream; every enclosing structure MUST consume exactly its own bytes (trailing bytes make the structure invalid).
