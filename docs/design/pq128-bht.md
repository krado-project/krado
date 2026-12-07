# pq128-bht: the cost of 2^128 collision resistance in the BHT model

Status: design study (doc only, nothing changed), written before D368. Question of the owner:
every collision-resistance property at 2^128 in the BHT model (quantum collision search with qRAM:
2^(n/3) for an n-bit output; a sponge: min(output, capacity)/3), not only CNS (2n/5). What does it cost?
Labels: **measured** (where, how) / **computed** (formula given) / **assumed**.

## 1. Inventory: every hash output and capacity against BHT

Model (BHT, needs qRAM): collision of an n-bit output 2^(n/3); a sponge min(output, capacity)/3.
KoalaBear `p = 2^31 − 2^24 + 1`, log2 p = 30.99 (spec/01-primitives.md:5). Computed, n·30.99/3:
13 el. 402.9 b → **134.3**; 12 el. 371.9 b → 124.0; 11 el. 340.9 b → 113.6; 9 el. 278.9 b → 93.0.
Today `H` = `Sponge12` rate 12 / capacity 12 (spec/01-primitives.md:48-49, crates/kd-crypto/src/poseidon.rs:85-89),
so every `H` collision is capped at 124.0 whatever its output width (spec/01-primitives.md:121).

| # | output / capacity (where) | size | BHT today | a collision breaks | must move |
|---|---|---|---|---|---|
| 1 | capacity of `H` (01 §1.2:48) | 12 el. | 124.0 | caps rows 2, 5, 6 | **yes → 13** |
| 2 | `cm` (01:58) | wide 11 | 113.6 | supply: one leaf opened as two notes | **yes** |
| 3 | note-tree node `H2` (01:47) | wide 11 | 113.6 | supply: membership of a note never created | **yes** |
| 4 | nullifier-tree leaf and node `H2` (01:66, 05 §5.3:141) | wide 11 | 113.6 | double spend: forged non-membership | **yes** |
| 5 | `ok`, `pd` (01:56-57) | wide 11 | 113.6 | owner double spend, one `cm` with two `nf` (D338, 08 §8.2:24) | **yes** |
| 6 | proof digests: `R_h` (state_root), `rec_h`, record tree `P_E`, `A_E`, queue `q_j`/`cbq_root`, `D(ρ)`, payee `Y`, root-key list, `vk`/`VK_C` (01:65-76) | 12 | 124.0 | forged state or history in epoch/chain proofs; `Y`: redirected epoch rewards; `VK_C`: key substitution | **yes → 13** |
| 7 | `s_i`, statement nodes, `S_E'` (01:62-64) | 12 | 124.0 | mock verifiers only (D65) | follows `H`, no cost |
| 8 | `nf`, `rho`, coinbase `rho`/`rcm` (01:59-61) | digest 9 | 93.0 | one note unspendable, nothing else: 07 §7.7 (spec/07-wallet.md:89) credits only the first of two notes with one `rho`; a cross-owner `nf` collision needs the victim's secret `nk`; an output `rho = H(nf_0 ‖ [j])` is fixed by the paying transaction, so only the payer can aim it, at his own payment (01:22 says the same) | no (self-harm) |
| 9 | `ak`, `nk` (01:55); spending authority | digest 9 | preimage, Grover 139 | theft needs a preimage, not a collision | no |
| 10 | auth signature `F`, leaf `acc`, `N`, `A` (9 el.), `μ` (11 el.) (01:126-131) | 9 / 11 | second preimage: `μ` 264-bit Grover 132; chains 279-bit one-way | a forger needs a (second) preimage of a given root or digest; `ρ` is a secret KDF output of the signer, so a collision is useful only to the signer against himself; two transactions with one `txid` need a SHA3-384 collision (row 13) | no |
| 11 | in-proof Merkle + Fiat–Shamir (q128.rs:153-157 `RateSqueezeSponge<π,24,11,13>`, capacity 13) | 13 | 134.3 (`κ/3` 134.28, q128.md:57) | forged transaction proofs | already |
| 12 | epoch node proofs (Q128 node geometry, D361) | 13 | 134.3 | forged epoch/chain proofs | already |
| 13 | SHA3-384 `txid`, `wtxid`, `block_id`, `epoch_proof_id`, block-data roots (01:149) | 384 b | 128.0 | chain linkage; `txid` → signature reuse | meets 128 exactly, stays |
| 14 | `vkey` fingerprint `SHA3-256("krado/v1/vkey" ‖ key)` (spec/04-circuit.md:270) | 256 b | 85.3 | only if one party chooses both keys; the keys are pinned in consensus by `VK_C` (row 6, D360) | optional → SHA3-384 (one line; also breaks the "labelled hashes are SHA3-384" rule of 01:157) |
| 15 | SHA3-256 `p2pool-side`, `p2pool-split` (01:157) | 256 b | 85.3 | non-consensus; the committing miner's own ambiguity | no |
| 16 | prefixes: `shortid` 6 B, `addr-checksum` 8 B, seed checksum | 48 / 64 b | — | not collision properties: short ids are salted per block and connection with full-id fallback (06 §6.7:139); checksums detect errors | no |
| 17 | RPC key fingerprint `SHA-256(spki)` (06 §6.11:377) | 256 b | 85.3 | impersonation needs a second preimage of a pinned key (Grover 128) | no |

Result: rows 1–6 move: **one sponge capacity (12 → 13) and two widths (wide 11 → 13, proof digest
12 → 13)**; `digest` (9) stays. Today `H` collisions are bounded by `min(p^{w/2}, p^{c/2})`; with
c = 13 and w = 13 both terms give 134.3. Merkle nodes over two 13-element children take 26 inputs:
more than the width 24 minus a capacity, and more than 24 at all — the cost driver of §2 and §3.


## 2. Option A — keep width 24, rate 11 / capacity 13, 13-element digests

Every `H` becomes the sponge already used inside proofs (q128.rs:153-157): rate 11 (`state[0..11]`),
capacity 13, overwrite absorption as today; output `w ≤ 11` from the final state, `w = 13` takes 11,
applies π once more and takes 2 (the `RateSqueezeSponge` squeeze). Wide and proof digests become
13 elements; `digest` stays 9. Permutations = `⌈(2 + len)/11⌉ + [w > 11]` (computed; today `⌈(2 + len)/12⌉`).

| use (01 §1.2) | len today → A | out | perms today | perms A | A' (no squeeze) |
|---|---|---|---|---|---|
| `ak`, `nk` | 9 | 9 | 1 | 1 | 1 |
| `ok` = t ‖ ak ‖ nk | 19 | 13 | 2 | 3 | 2 |
| `pd` = ok ‖ d | 15 → 17 | 13 | 2 | 3 | 2 |
| `cm` = pd ‖ v ‖ rho ‖ rcm | 33 → 35 | 13 | 3 | 5 | 4 |
| `nf` = nk ‖ rho | 18 | 9 | 2 | 2 | 2 |
| `rho` = nf_0 ‖ [j] | 10 | 9 | 1 | **2** (12 > 11) | 2 |
| coinbase `rho`, `rcm` | 5 | 9 | 1 | 1 | 1 |
| `R_h` = h ‖ σ (σ 42 → 47) | 46 → 51 | 13 | 4 | 6 | 5 |
| `rec_h` (`R_h` 12 → 13) | 77 → 78 | 13 | 7 | 9 | 8 |
| `A_E` = A ‖ P ‖ E | 28 → 30 | 13 | 3 | 4 | 3 |
| `Y`: task / chain / upper | 11 / 23 / 35 → 13 / 26 / 39 | 13 | 2 / 3 / 4 | 3 / 4 / 5 | 2 / 3 / 4 |
| queue step `q ‖ cm`, tree nodes `l ‖ r` | 23 / 24 → 26 | 13 | 3 | 4 | 3 |
| `D(ρ)` (σ 47; acc 53 → ~55, assumed) | 99 → ~106 | 13 | 9 | 11 | 10 |
| root-key list | 299 | 13 | 26 | 29 | 28 |
| `vk` = H(DS_VK, K) | 13 | 13 | 2 | 3 | 2 |

A' outputs `first13` of the final state (2 capacity elements exposed). The collision argument of
spec/01-primitives.md:121 holds unchanged for any `w ≤ 24` (an output collision of two different
π inputs costs `p^{w/2}`, else a capacity collision `p^{13/2}`), and preimage resistance stays
`≥ p^{11/2}`-class; what is lost is the indifferentiability of the stock sponge that D350 kept for
the in-proof hash. A' saves one permutation per wide/proof-digest hash; the counts below take A.

**Merkle node over two 13-element children (26 inputs > 24).** Three designs (computed):

| design | perms | security argument |
|---|---|---|
| sponge over 26 + squeeze (q128's `CompressionFunctionFromHasher`, q128.md:16) | 4 (3 without squeeze) | sponge bound `min(p^{13/2}, p^{13/2})` |
| **MD2**: `h1 = f(a ‖ b[0..11])`, `node = f(h1 ‖ b[11..13] ‖ [DS] ‖ 0^8)`, `f(x) = first13(π(x) + x)` | **2** | clean: equal nodes ⇒ an `f` collision in block 2, else equal `h1` and `b[11..13]` ⇒ an `f` collision in block 1, else equal inputs — the argument of `H` above with `f` (truncated feed-forward permutation, `~q²/p^13`) as the step; fixed length, so no strengthening |
| one permutation | — | impossible: 26 > 24 |

MD2 is today's `H2` compression used twice; it keeps the feed-forward (one-wayness for the
multi-target opening bound of 01:21). The nullifier-tree **leaf** `(v, u)` has 9 + 9 + tag = 19 ≤ 24
inputs: one `f` call, 1 permutation (as today). Note-tree and nullifier-tree nodes: 2 (today 1).

**Per transaction (A).** Counting model of experiments/lattice-tx/census.py with the layout
constants of crates/kd-circuit/src/layout.rs: slot 191 blocks = 568 permutations (spec/04-circuit.md:119:
1 + 2·273 + 20 + 1), input `PERMS_PER_INPUT = 11 + 32` (layout.rs:113), output 4 (layout.rs:115),
3 permutations per 16-row block (layout.rs:94-99), input segment 16 blocks (layout.rs:103), output 2,
tail 2. The slot (9-element digests, `μ` 11 elements) does not change. Computed:

| | today | A | A' |
|---|---|---|---|
| input: hashes + Merkle | 11 + 32·1 = 43 | 15 + 32·2 = **79** | 12 + 64 = 76 |
| output (`rho`, `cm`) | 1 + 3 = 4 | 2 + 5 = 7 | 2 + 4 = 6 |
| permutations 2→2 / 8→2 | 662 / 920 | **740 / 1 214** | 732 / 1 196 |
| blocks per input / output | 16 / 2 | 27 / 3 (tight) | 26 / 2 |
| used rows 2→2 = 3 056 + 2·16·in + 2·16·out + 32 | 3 664 | 4 048 | 3 984 |
| used rows 8→2 | 5 200 | 6 640 | 6 480 |
| trace height 2→2 / 8→2 | 4 096 / 8 192 | 4 096 / 8 192 (48 rows spare) | 4 096 / 8 192 |

The catch is the selector factorisation (layout.rs:41-53): the input patterns have period 256 =
16 blocks, a power of two. A 27-block input does not fit a power-of-two period; the simple fix
(pad the input to 32 blocks, period 512) gives 3 056 + 2·512 + 96 + 32 = **4 208 rows → 8 192**
for 2→2 (8→2: 7 248 → 8 192). Keeping 4 096 needs the Merkle levels as their own region with a
short pattern (MD2: 3 levels per 2 blocks, period 32) — a redesign of the factorisation, not a
constant change. **Whether 2→2 stays at 4 096 is the largest open number of option A.**

Columns (computed): the registers `R_a`, `R_b` (layout.rs:67-72) hold a 13-element child and the
two MD2 carry elements: R 22 → 26, trace width 88 → 92, committed 104 → 108.

Proof and weight (computed from q128.md §6 on the build box, 1 000 proofs: largest 1 065 698 / 1 177 462 B,
prove 1 232.8 / 2 264.1 ms, verify 109.45 / 125.69 ms). Heights unchanged ⇒ Merkle paths, FRI and
final polynomial unchanged (digests are 13 elements already); each extra committed column adds
285 queries · 4 B in the query rows plus 2 · 16 · 4 B out-of-domain values = 1 268 B.
`WITNESS_MAX = ⌈1.1·⌈(L + 5)/4096⌉·4096⌉` (q128.md:191); `nominal = 16·|Tx| + ⌈WITNESS_MAX/4⌉`
(pq128-consensus.md:58, PERM_MULT 16, WITNESS_DISCOUNT 4); per block `⌊Z / nominal⌋`, Z = 4 000 000.

| | today (measured / D351) | A, 2→2 at 4 096 | A, 2→2 padded to 8 192 |
|---|---|---|---|
| largest proof 2→2 / 8→2 | 1 065 698 / 1 177 462 | 1 070 770 / 1 182 534 | ≈ 1 182 534 / 1 182 534 |
| `WITNESS_MAX` | 1 175 962 / 1 297 613 | 1 180 468 / 1 302 119 | 1 302 119 / 1 302 119 |
| prove (12 thr) 2→2 / 8→2 | 1 233 / 2 264 ms | ≈ 1 280 / 2 350 ms | ≈ 2 350 / 2 350 ms |
| verify 2→2 / 8→2 | 109 / 126 ms | ≈ 111 / 128 ms | ≈ 128 / 128 ms |
| tx bytes plain 2→2 / fc / 8→2 | 195 / 1 315 / 411 | 211 / 1 331 / 427 | same |
| tx per block at Z (2→2 / fc / 8→2) | 13 / 12 / 12 | 13 / 12 / 12 | 12 / 11 / 12 |

Prove and verify scale (assumed) with committed columns × height (108/104 = +3.8 %), on the same
heights; the extra 78 / 294 permutations sit in rows that are already in the trace (padding today).
Tx bytes: `cm` 44 → 52 B per output (+16 per transaction; §4).

## 3. Option B — a wider Poseidon1 instance (t = 28 or t = 32)

Parameters (measured: refimpl/poseidon_params/generate_params_poseidon.py, the byte-exact port of the
authors' `generate_params_poseidon.sage`, run locally `1 0 31 <t> 3 128 0x7f000001`; output `p28.txt` (not kept),
p32.txt, not committed):

| t | R_F | R_P | S-boxes `8t + R_P` | constants | Cauchy matrix, Algorithms 1–3 | matrix mults `31…39 · t²` |
|---|---|---|---|---|---|---|
| 24 (today, 01 §1.2) | 8 | 23 | 215 | 744 | pass, first draw | 31 · 576 = 17 856 |
| **28** | 8 | 26 | 250 (×1.16) | 952 | **pass, first draw** (`[True, 0]`, `[True, None]` ×2) | 34 · 784 = 26 656 (×1.49) |
| 32 | 8 | 31 | 287 (×1.33) | 1 248 | **pass, first draw** | 39 · 1 024 = 39 936 (×2.24) |

AIR cost per permutation (computed from crates/kd-circuit/src/poseidon.rs:10-24): 5 rows, state block
`S` and auxiliary block `A` of t cells each (24 → 28 / 32), partial-round S-box outputs in `A`
(needs `R_P < t`: 26 < 28, 31 < 32 hold), constraints per permutation row ∝ t, each a dense
t-term linear form (∝ t² terms). Rows per permutation unchanged.

Constructions (B28): `H` = sponge rate 15 / capacity 13, output 13 from the final state (no squeeze);
node and nullifier-tree leaf `= first13(π28(a ‖ b ‖ 0^2) + (a ‖ b ‖ 0^2))` — **one permutation**, the
`H2` argument of D337 unchanged. B32: rate 19 / capacity 13; node 26 + 6 zeros.
Permutations per use `⌈(2 + len)/rate⌉` (computed): B28 `ak`/`nk` 1, `ok` 2, `pd` 2, `cm` 3, `nf` 2,
`rho` 1 — exactly today's counts; B32 `pd` 1, `cm` 2, the rest as B28. Epoch hashes (B28): `R_h` 4,
`rec_h` 6, `D(ρ)` 8, root-key list 21, `vk` 1.

| per transaction (computed) | today | B28 | B32 |
|---|---|---|---|
| input / output permutations | 43 / 4 | 43 / 4 | 41 / 3 |
| permutations 2→2 / 8→2 | 662 / 920 | 662 / 920 | 654 / 900 |
| used rows, heights | 3 664 / 5 200 → 4 096 / 8 192 | same (layout unchanged) | same |
| trace width (S t, A t, R 26, DM, V 4, ACC 4, AR 9) | 88 | 100 | 108 |
| committed columns (+16 random codewords) | 104 | 116 | 124 |
| largest proof 2→2 / 8→2 (+1 268 B per column) | 1 065 698 / 1 177 462 | 1 080 914 / 1 192 678 | 1 091 058 / 1 202 822 |
| `WITNESS_MAX` | 1 175 962 / 1 297 613 | 1 189 479 / 1 315 636 | 1 202 996 / 1 324 647 |
| tx per block at Z (2→2 / fc / 8→2) | 13 / 12 / 12 | 13 / 12 / **11** | 13 / 12 / **11** |
| prove / verify (assumed ∝ columns, + constraint terms) | 1 233 / 2 264 ms; 109 / 126 ms | ≈ +12–20 % | ≈ +20–35 % |

The signature slot uses `π` too: with one instance in the AIR its `F`, `N`, `A`, `μ` move to t = 28
(zero-padded inputs, new functions, same counts; or the AIR carries two instances — more selectors).

**Outside the AIR (B):**
- kd-crypto: a second permutation (or a replaced one) with its constants file and vectors; every `H`,
  `H2` call site; the 24-wide SIMD paths (kd-crypto poseidon.rs) re-tuned.
- Plonky3 carries KoalaBear Poseidon1 constants for widths 16 and 24 only (`KOALABEAR_POSEIDON1_RC_16/24`,
  verified by grep in vendor/plonky3): t = 28 constants come from krado, like the matrix today.
- Recursion: `vendor/plonky3-recursion/poseidon1-circuit-air` is generic in `WIDTH` (air.rs:71, columns.rs:61),
  but the circuit side pins configurations (`circuit/src/ops/poseidon1_perm/config.rs`: `KOALA_BEAR_D4_W24` etc.)
  and the krado patches 0003, 0007, 0008, 0018 are written for width 24 ("w24-capacity-inputs"):
  a new `KOALA_BEAR_D4_W28` config and the capacity-input patches redone — a new patch series.
- In-proof hashing: with t = 28 the proofs' own Merkle trees can use the stock
  `TruncatedPermutation<π28, 2, 13, 28>` (node 1 π instead of 4, q128.rs:37 explains why 24 cannot)
  and a rate-15 leaf sponge without squeeze; patches 0015/0017 (rate-squeeze gadget) and the
  unreviewed `RateSqueezeSponge` drop out. Proof **bytes unchanged** (13-element digests either way);
  hashing work per proof falls (assumed: node hashing ÷4, leaf ÷1.4); in-circuit verification in the
  epoch leaves falls the same way — the one real gain of B.
- Vectors: all `H`/`H2`/π vectors, refimpl, wallet and address vectors regenerate (also under A).
- Provenance: a D191-style review (docs/reviews/poseidon1-mds-provenance.md) of the t = 28 parameter file
  and matrix; an instance nobody else deploys — external review cost is that of a new primitive
  instance, while A only changes modes of the reviewed t = 24 instance.

## 4. Both options: formats, epoch circuits, keys, size of the work

Formats (computed; both options move wide and proof digests to 13 elements, 52 B):

| item | today | A and B |
|---|---|---|
| `pd`, `ok`, `cm`, note/nf roots | 44 B | 52 B |
| full address payload / characters (01 §1.6:204, `3 + 1 + ⌈8·(x+8)/5⌉ + 6`) | 1 260 B / 2 039 | 1 268 B / 2 052 |
| deposit address, IVK, mining key (each carries one `ok`/`pd`) | 76 B / 145 | 84 B / 158 |
| FVK (`ok` recomputed, D172) | 137 B / 242 | unchanged |
| tx bytes plain 2→2 / one first contact / 8→2 (`cm` per output) | 195 / 1 315 / 411 | 211 / 1 331 / 427 |
| header (`state_root` 12 → 13 el.) | 255 / 277 / 327 B | 259 / 281 / 331 B (fits the 408-byte `rx/2` blob) |
| state vector σ (05 §5.3:133) | 42 el. / 168 B | 13 + 4 + 13 + 4 + 13 = 47 el. / 188 B |
| nullifier-tree leaf `(v, u)` | `H2` of 9 + tag ‖ 9, 1 π | same input (19 ≤ 24), 13-element output, 1 π |
| nullifier/note-tree node, native | 1 π | A: 2 π (MD2); B28: 1 π (of t = 28) |
| seed, `nf`, keys, SHA3 ids | 26 words, 9 el., 48 B | unchanged |

Native cost: an insertion into the depth-40 nullifier tree hashes ~2 · 40 nodes; A doubles the
permutations of tree maintenance in `apply_block`/undo (assumed small next to proof verification:
≤ 300 tx per block, ~160 π per insertion), B28 makes each permutation ~1.5× dearer.

Epoch circuits (D360–D363, patches 0013–0018):
- Both: every relation changes (leaf: the transaction AIR it verifies has new width/hashes; `σ` 47,
  `rec_h` 78, `D(ρ)` 106, `Y`, queue and record trees with 13-element digests and new `H`), so new
  preprocessing, new keys (the D360–D363 epoch keygen measured 2 h 38 min, 93.5 GB on the build box) and a new `VK_C`
  (crates/kd-consensus/src/params.rs `VK_C`; label `vkey` fingerprints follow).
- A: 0013 (degree-16 circuits), 0014 (challenger rate 11), 0015/0017 (rate-squeeze MMCS gadget and FRI
  wiring) are reused as they are — the protocol sponge becomes the gadget already there; 0018
  (w24 capacity inputs) is reused with new input lengths; 0016 (Q128 node artifacts) regenerated.
  The in-circuit `H` changes from a rate-12 to the rate-11 table mode (capacity 13), plus the MD2
  node: a protocol-level patch over 0018, no new primitive.
- B: 0013 stays; a new width-28 configuration of the recursion's Poseidon1 circuit (the AIR is
  generic, the configs and 0003/0007/0008/0018 are not); 0014/0015/0017 replaced by stock
  `DuplexChallenger<π28, 28, 15>` / `TruncatedPermutation` if in-proof hashing moves to t = 28, which
  also changes the transaction proof profile (new soundness run, `κ` stays 13 elements).

Size of the work (in the units of the PQ128 wave: formats D337–D344, consensus D350–D352, epoch
D360–D363; assumed, by analogy):
- **A**: ≈ one formats unit (widths 11/12 → 13, `H` rate 11, MD2, vectors, refimpl, spec 01–08) +
  an AIR change inside the consensus unit (registers 22 → 26, input schedule/factorisation, new D48
  sample) + an epoch unit without new vendored primitives (relations, rekey). ≈ 2.5 units.
- **B28**: everything of A except the factorisation problem, plus a new primitive instance (constants,
  vectors, provenance review, SIMD), a new recursion patch series for width 28, and (optional) a new
  in-proof hash profile. ≈ 3.5–4 units, and the external-review item of a new instance.

## 5. Recommendation and the smallest experiment

| (computed unless marked) | today | A (t = 24, MD2 nodes) | B28 (t = 28) |
|---|---|---|---|
| weakest BHT collision | 113.6 (wide), 124.0 (`H` capacity, proof digests) | 134.3 | 134.3 |
| permutations 2→2 / 8→2 | 662 / 920 | 740 / 1 214 | 662 / 920 (each ×1.16 S-boxes) |
| trace height 2→2 / 8→2 | 4 096 / 8 192 | 4 096 / 8 192 **if** the input factorisation is redesigned, else 8 192 / 8 192 | 4 096 / 8 192 |
| committed columns | 104 | 108 | 116 |
| `WITNESS_MAX` 2→2 / 8→2 | 1 175 962 / 1 297 613 | 1 180 468 / 1 302 119 (padded: 1 302 119 both) | 1 189 479 / 1 315 636 |
| tx per block at Z (2→2 / fc / 8→2) | 13 / 12 / 12 | 13 / 12 / 12 (padded: 12 / 11 / 12) | 13 / 12 / 11 |
| new primitive instance / review | — | no | yes |
| work (PQ128-wave units, assumed) | — | ≈ 2.5 | ≈ 3.5–4 |

**Recommendation: option A.** The BHT target costs the transaction almost nothing in proof bytes
(+0.4 %, +4 columns) because the proofs already use 13-element digests and capacity 13 (D350, D361);
the cost is in permutations (+12 % / +32 %), which land in rows that are padding today. A reuses the
reviewed width-24 instance and the rate-11 / capacity-13 machinery already in kd-circuit (q128.rs) and
in the recursion (patches 0014/0015/0017), so the epoch side needs no new vendored primitive. B buys
one-permutation nodes (and cheaper in-proof Merkle hashing) for a new instance with its own
provenance and external review, a new recursion patch series, +12 columns and one fewer 8→2 per block.
Within A, take MD2 (2 π, clean `H2`-style argument) for all tree nodes; A' (`first13` without squeeze)
saves 1 π per wide hash but leaves the stock sponge's indifferentiability — not worth the analysis.
Also move the `vkey` fingerprint to SHA3-384 (row 14) for uniformity; `digest` (9) stays (row 8).

What decides A's price is one number: **does the 2→2 trace stay at 4 096 rows** (4 048 used of 4 096)
once the input segment has 79 permutations? If it does not, 2→2 proofs take the 8→2 size and time
(+11 % bytes, ~×1.9 prove; one plain 2→2 fewer per block).

**Smallest experiment** (one worktree, kd-circuit only, no spec): change the AIR to 13-element wide
digests with MD2 Merkle nodes and the rate-11 `H` inside the input/output segments (registers 22 → 26),
try a factorisation with the Merkle levels as a separate period-32 region, then run
`crates/kd-circuit/scripts/witness_max.sh` with `ITERS=50` on the build box for both shapes. It replaces the
computed height, columns, largest proof and prove/verify times of §2 by measured ones; consensus,
wallet and epoch stay untouched until the owner decides. A cheaper first proxy (an hour): today's AIR
with 4 extra committed columns at 4 096 / 8 192 rows measures the byte and time slope assumed in §2–§3.

